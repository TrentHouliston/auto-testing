#!/usr/bin/env python3
"""Verify ZIP compression compatibility for bucket metadata on a disposable RustFS server."""

from __future__ import annotations

import argparse
from io import BytesIO
import json
from pathlib import Path
import secrets
import sys
import tempfile
from types import SimpleNamespace
from zipfile import ZIP_BZIP2, ZIP_DEFLATED, ZIP_STORED, BadZipFile, ZipFile

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.lib.s3_sigv4 import CaseFailed, SigV4Client, require_status, xml_find_all, xml_find_text
from scripts.local_rustfs import HOST, local_rustfs


METHODS = {"Stored": ZIP_STORED, "Deflate": ZIP_DEFLATED, "BZIP2": ZIP_BZIP2}
VERSIONING = (
    b'<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
    b"<Status>Enabled</Status></VersioningConfiguration>"
)
KEY = "two-versions"


def archive(bucket: str, method: int) -> bytes:
    stream = BytesIO()
    with ZipFile(stream, "w", compression=method) as archive_file:
        archive_file.writestr(f"{bucket}/versioning.xml", VERSIONING)
    return stream.getvalue()


def verify_config(client: SigV4Client, bucket: str) -> None:
    versioning = client.request("GET", f"/{bucket}", query={"versioning": ""})
    require_status(versioning, 200, f"GetBucketVersioning {bucket}")
    if xml_find_text(versioning.xml(), "Status") != "Enabled":
        raise CaseFailed(f"{bucket}: imported versioning did not take effect")

    exported = client.request("GET", "/rustfs/admin/v3/export-bucket-metadata", query={"bucket": bucket})
    require_status(exported, 200, f"ExportBucketMetadata {bucket}")
    member = f"{bucket}/versioning.xml"
    try:
        with ZipFile(BytesIO(exported.body)) as archive_file:
            if archive_file.namelist().count(member) != 1 or archive_file.read(member) != VERSIONING:
                raise CaseFailed(f"{bucket}: exported archive did not preserve the imported versioning.xml")
    except BadZipFile as error:
        raise CaseFailed(f"{bucket}: exported bucket metadata is not a valid ZIP: {error}") from error


def put_versions(client: SigV4Client, bucket: str) -> dict[str, bytes]:
    versions = {}
    for payload in (b"first-version", b"second-version"):
        response = client.request("PUT", f"/{bucket}/{KEY}", body=payload)
        require_status(response, 200, f"PutObject {bucket}/{KEY}")
        version = response.header("x-amz-version-id")
        if not version or version == "null" or version in versions:
            raise CaseFailed(f"{bucket}: PUT did not create a distinct non-null version")
        versions[version] = payload
    return versions


def verify_versions(client: SigV4Client, bucket: str, versions: dict[str, bytes]) -> None:
    listed = client.request("GET", f"/{bucket}", query={"versions": "", "prefix": KEY})
    require_status(listed, 200, f"ListObjectVersions {bucket}/{KEY}")
    root = listed.xml()
    found = [(xml_find_text(item, "Key"), xml_find_text(item, "VersionId")) for item in xml_find_all(root, "Version")]
    expected = {(KEY, version) for version in versions}
    if len(found) != len(expected) or set(found) != expected:
        raise CaseFailed(f"{bucket}: ListObjectVersions did not return the two written versions")
    for version, payload in versions.items():
        result = client.request("GET", f"/{bucket}/{KEY}", query={"versionId": version})
        require_status(result, 200, f"GetObject {bucket}/{KEY} version {version}")
        if result.body != payload:
            raise CaseFailed(f"{bucket}: incorrect object bytes for version {version}")


def exercise(binary: Path, volume: Path) -> dict:
    credentials = SimpleNamespace(access_key="local-metadata-zip", secret_key=secrets.token_hex(24))
    buckets = {}
    with local_rustfs(binary, credentials, volume, {}) as port:
        client = SigV4Client(f"http://{HOST}:{port}", credentials.access_key, credentials.secret_key)
        for name, method in METHODS.items():
            bucket = f"metadata-zip-{name.lower()}"
            require_status(client.request("PUT", f"/{bucket}"), (200, 204), f"CreateBucket {bucket}")
            initial = client.request("GET", f"/{bucket}", query={"versioning": ""})
            require_status(initial, 200, f"GetBucketVersioning {bucket} before import")
            if xml_find_text(initial.xml(), "Status") == "Enabled":
                raise CaseFailed(f"{bucket}: fresh bucket already has versioning enabled")

            imported = client.request(
                "PUT", "/rustfs/admin/v3/import-bucket-metadata", query={"bucket": bucket},
                headers={"Content-Type": "application/zip"}, body=archive(bucket, method),
            )
            require_status(imported, 200, f"ImportBucketMetadata {name}")
            verify_config(client, bucket)
            versions = put_versions(client, bucket)
            verify_versions(client, bucket, versions)
            buckets[bucket] = versions

    with local_rustfs(binary, credentials, volume, {}) as port:
        client = SigV4Client(f"http://{HOST}:{port}", credentials.access_key, credentials.secret_key)
        for bucket, versions in buckets.items():
            verify_config(client, bucket)
            verify_versions(client, bucket, versions)
    return {"case_id": "admin.bucket-metadata-zip-compression", "methods": list(METHODS), "restart_verified": True}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rustfs-bin", type=Path, required=True)
    args = parser.parse_args()
    try:
        with tempfile.TemporaryDirectory(prefix="rustfs-metadata-zip-") as temporary:
            result = exercise(args.rustfs_bin, Path(temporary))
    except (CaseFailed, OSError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
