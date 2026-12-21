#!/usr/bin/env python3
"""Exercise rustfs/rustfs#10307 with real beta.7 buckets and a candidate binary."""

import argparse
import json
from pathlib import Path
import secrets
import subprocess
import tempfile
from types import SimpleNamespace
from uuid import UUID

if __package__:
    from .lib.s3_sigv4 import CaseFailed, SigV4Client, require_error, require_status, xml_find_text
    from .local_rustfs import HOST, local_rustfs
else:
    from lib.s3_sigv4 import CaseFailed, SigV4Client, require_error, require_status, xml_find_text
    from local_rustfs import HOST, local_rustfs


CASE = "admin.delete-residue-legacy-upgrade"
BASE = "/rustfs/admin/v4/heal/delete-residue"
KEY = "seed.bin"
VERSIONING = (
    b'<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
    b"<Status>Enabled</Status></VersioningConfiguration>"
)
# List can initialize an incarnation and mask failures in inspect. Give each first call its own bucket.
BUCKETS = {
    f"legacy-{first}-{mode}": (first, mode == "versioned")
    for first in ("list", "inspect")
    for mode in ("plain", "versioned")
}


def payload(bucket):
    return bucket.encode() + bytes(range(256)) * 1024


def seed(client, bucket, versioned):
    require_status(client.request("PUT", f"/{bucket}"), 200, f"create {bucket}")
    if versioned:
        response = client.request("PUT", f"/{bucket}", query={"versioning": ""},
                                  headers={"Content-Type": "application/xml"}, body=VERSIONING)
        require_status(response, (200, 204), f"enable versioning on {bucket}")
    response = client.request("PUT", f"/{bucket}/{KEY}", body=payload(bucket))
    require_status(response, 200, f"seed {bucket}")
    version = response.header("x-amz-version-id") if versioned else None
    if versioned and version in (None, "", "null"):
        raise CaseFailed(f"{bucket}: missing beta.7 version ID")
    check_object(client, bucket, version)
    return version


def check_object(client, bucket, version):
    response = client.request("GET", f"/{bucket}/{KEY}")
    require_status(response, 200, f"read {bucket}")
    if response.body != payload(bucket):
        raise CaseFailed(f"{bucket}: seed object bytes changed")
    if version and response.header("x-amz-version-id") != version:
        raise CaseFailed(f"{bucket}: seed version ID changed")
    config = client.request("GET", f"/{bucket}", query={"versioning": ""})
    require_status(config, 200, f"read versioning on {bucket}")
    if xml_find_text(config.xml(), "Status") != ("Enabled" if version else None):
        raise CaseFailed(f"{bucket}: unexpected versioning state")


def target(bucket):
    return {"bucket": bucket, "object": KEY, "pool": 0, "set": 0}


def read_incarnation(client, bucket, operation):
    if operation == "list":
        response = client.request("GET", BASE, query={"bucket": bucket, "limit": "32"})
        expected = {"bucket": bucket, "sourceStatus": "scanned", "incompleteSources": 0,
                    "source": {"pool": 0, "set": 0, "drive": 0}, "candidates": [], "nextCursor": None}
    else:
        response = client.request("GET", f"{BASE}/inspect", query=target(bucket))
        expected = {**target(bucket), "reason": "no_legacy_residue", "transactions": [], "reclaimed": 0}
    label = f"{bucket} {operation}"
    require_status(response, 200, label)
    data = response.json()
    if (not isinstance(data, dict) or data.get("complete") is not True or data.get("fingerprint") is not None
            or any(key not in data or data[key] != value for key, value in expected.items())):
        raise CaseFailed(f"{label}: unexpected clean-object report {data!r}")
    identity = data.get("incarnation")
    try:
        parsed = UUID(str(identity))
    except ValueError as exc:
        raise CaseFailed(f"{label}: invalid incarnation {identity!r}") from exc
    if not parsed.int or str(parsed) != identity:
        raise CaseFailed(f"{label}: expected a non-nil canonical incarnation, got {identity!r}")
    return identity


def verify_bucket(client, metadata, bucket, first, version, previous=None):
    sidecar = metadata / bucket / ".bucket-incarnation"
    if previous is None and sidecar.exists():
        raise CaseFailed(f"{bucket}: already initialized before first {first}")
    if previous is not None and not (sidecar / "xl.meta").is_file():
        raise CaseFailed(f"{bucket}: missing incarnation after restart")

    identity = read_incarnation(client, bucket, first)
    if not (sidecar / "xl.meta").is_file():
        raise CaseFailed(f"{bucket}: first {first} did not persist the incarnation")
    if previous is not None and previous != identity:
        raise CaseFailed(f"{bucket}: incarnation changed across restart")
    second = "inspect" if first == "list" else "list"
    if read_incarnation(client, bucket, second) != identity:
        raise CaseFailed(f"{bucket}: list and inspect returned different incarnations")

    if previous is None:
        body = {**target(bucket), "expectedFingerprint": "0" * 64}
        response = client.request("POST", f"{BASE}/discard", headers={"Content-Type": "application/json"},
                                  body=json.dumps(body).encode())
        require_error(response, 412, ["PreconditionFailed"], f"{bucket} discard without matching evidence")
    check_object(client, bucket, version)
    return identity


def run(beta7, candidate):
    version = subprocess.run([str(beta7.resolve()), "--version"], check=True, capture_output=True, text=True, timeout=15)
    if version.stdout.splitlines()[:1] != ["rustfs 1.0.0-beta.7"]:
        raise CaseFailed("Use the RustFS 1.0.0-beta.7 binary to create the fixture")
    credentials = SimpleNamespace(access_key="admin10307", secret_key=secrets.token_hex(16))
    env = {"NO_PROXY": "*", "no_proxy": "*"}
    with tempfile.TemporaryDirectory(prefix="rustfs-10307-") as tmp:
        root = Path(tmp)
        metadata = root / "data" / ".rustfs.sys" / "buckets"
        with local_rustfs(beta7, credentials, root, env) as port:
            client = SigV4Client(f"http://{HOST}:{port}", credentials.access_key, credentials.secret_key)
            versions = {bucket: seed(client, bucket, versioned) for bucket, (_, versioned) in BUCKETS.items()}
        for bucket in BUCKETS:
            directory = metadata / bucket
            if not (directory / ".metadata.bin" / "xl.meta").is_file() or (directory / ".bucket-incarnation").exists():
                raise CaseFailed(f"{bucket}: expected beta.7 metadata without an incarnation")

        # A cold scanner can migrate a bucket immediately after readiness.
        # Keep the admin request as the first operation that can create its identity.
        env["RUSTFS_SCANNER_ENABLED"] = "false"
        identities = {}
        for phase in ("upgrade", "restart"):
            with local_rustfs(candidate, credentials, root, env) as port:
                client = SigV4Client(f"http://{HOST}:{port}", credentials.access_key, credentials.secret_key)
                for bucket, (first, _) in BUCKETS.items():
                    identity = verify_bucket(client, metadata, bucket, first, versions[bucket], identities.get(bucket))
                    identities[bucket] = identity
                    print(json.dumps({"case": CASE, "phase": phase, "bucket": bucket, "first": first,
                                      "incarnation": identity, "versionId": versions[bucket]}), flush=True)
            if len(set(identities.values())) != len(BUCKETS):
                raise CaseFailed(f"{phase}: distinct buckets share an incarnation")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--beta7-bin", type=Path, required=True)
    parser.add_argument("--rustfs-bin", type=Path, required=True)
    parser.add_argument("--ecstore-test-bin", type=Path, help="Also check on-disk legacy reservation ownership")
    args = parser.parse_args()
    run(args.beta7_bin, args.rustfs_bin)
    if args.ecstore_test_bin is not None:
        if __package__:
            from .storage_cleanup_regressions import run as run_storage
        else:
            from storage_cleanup_regressions import run as run_storage
        run_storage(CASE, args.ecstore_test_bin)
    print(json.dumps({"case": CASE, "status": "passed"}))
