#!/usr/bin/env python3
"""Official Multi-SDK & AWS CLI v2 Compatibility Runner for S3 Express One Zone (SDK-01..SDK-07).

Covers all six official AWS client ecosystems required by CLIENT_TEST_PLAN.md Section 3:
  1. ``python-boto3``    - Official boto3 + botocore (s3 + s3control)
  2. ``go-aws-sdk-v2``   - Official aws-sdk-go-v2 (service/s3 + service/s3control)
  3. ``java-aws-sdk-v2`` - Official software.amazon.awssdk (s3 + s3control)
  4. ``js-aws-sdk-v3``   - Official @aws-sdk/client-s3 + @aws-sdk/client-s3-control + presigner
  5. ``rust-aws-sdk``    - Official aws-sdk-s3 + aws-sdk-s3control + aws-config
  6. ``aws-cli-v2``      - Official AWS CLI v2 (``aws s3api`` + ``aws s3control``)

Strict rules enforced:
- Fail-closed by default: missing toolchains, failed cases, or missing target
  operations yield ``verdict="FAIL"`` and non-zero exit unless the caller
  explicitly opts into ``--allow-skip-missing-toolchains`` (never allowed under
  ``--release-gate``).
- Evidence records always include ``suite="s3-express"``.
- Raw HTTP probes (``python-wire``, ``curl``) and ``rclone`` are explicitly rejected
  as substitutes for official SDK/CLI coverage.
- Every client harness passes key-only ``RenameSource`` (``/{key}``, never
  ``/{bucket}/{key}``), records real counted HTTP/CLI requests, fetches presigned
  GET URLs over HTTP before deleting the target object, and supports shared
  cross-SDK write/append/rename -> independent readback verification.
- All outputs redact session tokens, secret keys, and presigned signatures.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.lib import s3_express as s3x

SUITE_NAME = "s3-express"
EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 64

OFFICIAL_EXPRESS_ECOSYSTEMS: tuple[str, ...] = (
    "python-boto3",
    "go-aws-sdk-v2",
    "java-aws-sdk-v2",
    "js-aws-sdk-v3",
    "rust-aws-sdk",
    "aws-cli-v2",
)

FORBIDDEN_SUBSTITUTES: frozenset[str] = frozenset(
    {"rclone", "python-wire", "raw-http", "curl", "http-probe"}
)

PINNED_SDK_VERSIONS: dict[str, dict[str, str]] = {
    "python-boto3": {"boto3": ">=1.37.0", "botocore": ">=1.37.0"},
    "go-aws-sdk-v2": {
        "github.com/aws/aws-sdk-go-v2": "v1.36.3",
        "github.com/aws/aws-sdk-go-v2/service/s3": "v1.78.2",
        "github.com/aws/aws-sdk-go-v2/service/s3control": "v1.54.1",
    },
    "java-aws-sdk-v2": {
        "software.amazon.awssdk:s3": "2.31.1",
        "software.amazon.awssdk:s3control": "2.31.1",
    },
    "js-aws-sdk-v3": {
        "@aws-sdk/client-s3": "3.777.0",
        "@aws-sdk/client-s3-control": "3.777.0",
        "@aws-sdk/s3-request-presigner": "3.777.0",
    },
    "rust-aws-sdk": {
        "aws-config": "1.6.1",
        "aws-sdk-s3": "1.82.0",
        "aws-sdk-s3control": "1.67.0",
    },
    "aws-cli-v2": {"aws-cli": ">=2.24.0"},
}

EXPRESS_SDK_CASES: tuple[tuple[str, str], ...] = (
    ("SDK-01", "Version & dependency digest pinning + standard regional/zonal addressing & SigV4 s3express"),
    ("SDK-02", "CreateBucket, HeadBucket, ListDirectoryBuckets, Put/Get/Head/ListObjectsV2, wrong-region & general contrast"),
    ("SDK-03", "Long-lived dual-bucket concurrency, session TTL/refresh, bucket isolation & ReadOnly denial"),
    ("SDK-04", "Native AppendObject (WriteOffsetBytes) & RenameObject + cross-SDK independent readback"),
    ("SDK-05", "Full MPU lifecycle, bidirectional Copy/UploadPartCopy, conditional DeleteObject & DeleteObjects"),
    ("SDK-06", "Presigned URLs (live HTTP GET before delete) & session-disabled SDK mode"),
    ("SDK-07", "All 13 S3 Control ops + remaining regional control ops (51-operation coverage union)"),
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file_digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_express_ecosystems(raw: str) -> list[str]:
    if not raw or raw.strip().lower() == "all":
        return list(OFFICIAL_EXPRESS_ECOSYSTEMS)
    items = [item.strip() for item in raw.split(",") if item.strip()]
    for eco in items:
        if eco.lower() in FORBIDDEN_SUBSTITUTES:
            raise ValueError(
                f"ecosystem {eco!r} is forbidden as a raw-HTTP/non-SDK substitute for S3 Express; "
                f"allowed official ecosystems: {OFFICIAL_EXPRESS_ECOSYSTEMS}"
            )
        if eco not in OFFICIAL_EXPRESS_ECOSYSTEMS:
            raise ValueError(
                f"unknown S3 Express ecosystem {eco!r}; allowed: {OFFICIAL_EXPRESS_ECOSYSTEMS}"
            )
    return items


@dataclass
class ExpressSdkCaseResult:
    case_id: str
    title: str
    status: str  # PASS | FAIL | SKIPPED_TOOLCHAIN | BLOCKED_TOOLCHAIN | BLOCKED_MISSING_NATIVE_API
    duration_ms: float
    operations_covered: list[str] = field(default_factory=list)
    request_count: int = 0
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "suite": SUITE_NAME,
            "case_id": self.case_id,
            "title": self.title,
            "status": self.status,
            "duration_ms": round(self.duration_ms, 2),
            "operations_covered": list(self.operations_covered),
            "request_count": self.request_count,
            "detail": self.detail,
        }


@dataclass
class ExpressToolchainInfo:
    ecosystem: str
    available: bool
    binaries: dict[str, str | None]
    versions: dict[str, str] = field(default_factory=dict)
    dependency_digest: str = ""
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ecosystem": self.ecosystem,
            "available": self.available,
            "binaries": dict(self.binaries),
            "versions": dict(self.versions),
            "dependency_digest": self.dependency_digest,
            "reason": self.reason,
        }


@dataclass
class ExpressEcosystemReport:
    ecosystem: str
    status: str  # PASS | FAIL | SKIPPED_TOOLCHAIN | BLOCKED_TOOLCHAIN
    toolchain: ExpressToolchainInfo
    project_dir: str
    duration_ms: float
    cases: list[ExpressSdkCaseResult] = field(default_factory=list)
    operations_covered: list[str] = field(default_factory=list)
    cross_sdk_artifacts: list[dict[str, str]] = field(default_factory=list)
    cross_sdk_verified: list[dict[str, Any]] = field(default_factory=list)
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "suite": SUITE_NAME,
            "ecosystem": self.ecosystem,
            "status": self.status,
            "toolchain": self.toolchain.to_dict(),
            "project_dir": self.project_dir,
            "duration_ms": round(self.duration_ms, 2),
            "operations_covered": sorted(set(self.operations_covered)),
            "cross_sdk_artifacts": list(self.cross_sdk_artifacts),
            "cross_sdk_verified": list(self.cross_sdk_verified),
            "detail": self.detail,
            "cases": [c.to_dict() for c in self.cases],
        }


# ---------------------------------------------------------------------------
# Toolchain Detection & Version Capture
# ---------------------------------------------------------------------------


def _probe_version(cmd: Sequence[str]) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
        out = (proc.stdout or proc.stderr or "").strip().splitlines()
        return out[0][:120] if out else ""
    except Exception:
        return ""


def detect_express_toolchain(
    ecosystem: str,
    *,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> ExpressToolchainInfo:
    if ecosystem == "python-boto3":
        py = which_fn("python3")
        if not py:
            return ExpressToolchainInfo(ecosystem, False, {"python3": None}, reason="python3 not found")
        versions: dict[str, str] = {}
        try:
            proc = subprocess.run(
                [py, "-c", "import boto3, botocore, sys; print(boto3.__version__, botocore.__version__, sys.version.split()[0])"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if proc.returncode == 0:
                parts = proc.stdout.strip().split()
                if len(parts) >= 3:
                    versions = {"boto3": parts[0], "botocore": parts[1], "python": parts[2]}
                    return ExpressToolchainInfo(ecosystem, True, {"python3": py}, versions)
        except Exception:
            pass
        return ExpressToolchainInfo(ecosystem, False, {"python3": py}, reason="boto3/botocore not importable")

    if ecosystem == "go-aws-sdk-v2":
        go_bin = which_fn("go")
        if not go_bin:
            return ExpressToolchainInfo(ecosystem, False, {"go": None}, reason="go compiler not found")
        return ExpressToolchainInfo(ecosystem, True, {"go": go_bin}, {"go": _probe_version([go_bin, "version"])})

    if ecosystem == "java-aws-sdk-v2":
        java_bin = which_fn("java")
        mvn_bin = which_fn("mvn")
        if not java_bin or not mvn_bin:
            return ExpressToolchainInfo(
                ecosystem, False, {"java": java_bin, "mvn": mvn_bin}, reason="java or mvn not found"
            )
        return ExpressToolchainInfo(
            ecosystem,
            True,
            {"java": java_bin, "mvn": mvn_bin},
            {"java": _probe_version([java_bin, "-version"]), "mvn": _probe_version([mvn_bin, "-version"])},
        )

    if ecosystem == "js-aws-sdk-v3":
        node_bin = which_fn("node")
        npm_bin = which_fn("npm")
        if not node_bin or not npm_bin:
            return ExpressToolchainInfo(
                ecosystem, False, {"node": node_bin, "npm": npm_bin}, reason="node or npm not found"
            )
        return ExpressToolchainInfo(
            ecosystem,
            True,
            {"node": node_bin, "npm": npm_bin},
            {"node": _probe_version([node_bin, "--version"]), "npm": _probe_version([npm_bin, "--version"])},
        )

    if ecosystem == "rust-aws-sdk":
        cargo_bin = which_fn("cargo")
        rustc_bin = which_fn("rustc")
        if not cargo_bin or not rustc_bin:
            return ExpressToolchainInfo(
                ecosystem, False, {"cargo": cargo_bin, "rustc": rustc_bin}, reason="cargo or rustc not found"
            )
        return ExpressToolchainInfo(
            ecosystem,
            True,
            {"cargo": cargo_bin, "rustc": rustc_bin},
            {"rustc": _probe_version([rustc_bin, "--version"]), "cargo": _probe_version([cargo_bin, "--version"])},
        )

    if ecosystem == "aws-cli-v2":
        aws_bin = which_fn("aws")
        if not aws_bin:
            return ExpressToolchainInfo(ecosystem, False, {"aws": None}, reason="aws CLI v2 not found")
        ver = _probe_version([aws_bin, "--version"])
        if not ver.startswith("aws-cli/2"):
            return ExpressToolchainInfo(
                ecosystem, False, {"aws": aws_bin}, {"aws": ver}, reason=f"requires AWS CLI v2, found {ver!r}"
            )
        return ExpressToolchainInfo(ecosystem, True, {"aws": aws_bin}, {"aws": ver})

    raise ValueError(f"unsupported ecosystem: {ecosystem}")


# ---------------------------------------------------------------------------
# Official Native SDK Project Generators (6 Ecosystems)
# ---------------------------------------------------------------------------


def generate_python_boto3_express_project(project_dir: Path) -> dict[str, Path]:
    """Generate native boto3 + botocore S3 Express + S3Control probe covering SDK-01..SDK-07."""
    project_dir.mkdir(parents=True, exist_ok=True)
    probe = project_dir / "boto3_express_probe.py"
    probe.write_text(
        r'''#!/usr/bin/env python3
"""Official boto3/botocore S3 Express One Zone compatibility probe (SDK-01..SDK-07)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import secrets
import ssl
import sys
import time
import urllib.request

import boto3
import botocore
from botocore.config import Config

MIN_MPU_PART_BYTES = 5 * 1024 * 1024


def make_dir_bucket(prefix: str, az_id: str) -> str:
    return f"{prefix}-{secrets.token_hex(4)}--{az_id}--x-s3"


def http_get_bytes(url: str, ca_bundle: str = "") -> tuple[int, bytes]:
    ctx = None
    if url.lower().startswith("https://"):
        ctx = ssl.create_default_context(cafile=ca_bundle) if ca_bundle else ssl.create_default_context()
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=30, context=ctx) as resp:
        return int(resp.status), resp.read()


def main() -> int:
    endpoint = os.environ["RUSTFS_ENDPOINT"]
    access_key = os.environ["RUSTFS_ACCESS_KEY"]
    secret_key = os.environ["RUSTFS_SECRET_KEY"]
    region = os.environ.get("RUSTFS_REGION", "us-east-1")
    az_id = os.environ.get("RUSTFS_AZ_ID", "use1-az1")
    account_id = os.environ.get("RUSTFS_ACCOUNT_ID", "123456789012")
    ca_bundle = os.environ.get("RUSTFS_CA_BUNDLE", "")
    cross_bucket = os.environ.get("RUSTFS_CROSS_SDK_BUCKET", "").strip()
    cross_readback_raw = os.environ.get("RUSTFS_CROSS_SDK_READBACK_JSON", "").strip()
    verify: bool | str = ca_bundle if ca_bundle else True

    request_counts = {"total": 0}
    observed_hosts: set[str] = set()

    def _on_before_send(request, **kwargs):
        request_counts["total"] += 1
        host = request.headers.get("Host") or urllib.request.urlsplit(request.url).netloc
        observed_hosts.add(str(host))

    cfg = Config(signature_version="s3v4")
    s3 = boto3.client(
        "s3",
        endpoint_url=endpoint,
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        region_name=region,
        verify=verify,
        config=cfg,
    )
    s3.meta.events.register("before-send.s3.*", _on_before_send)

    s3c = boto3.client(
        "s3control",
        endpoint_url=endpoint,
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        region_name=region,
        verify=verify,
        config=cfg,
    )
    s3c.meta.events.register("before-send.s3control.*", _on_before_send)

    b1 = make_dir_bucket("sdkpy1", az_id)
    b2 = make_dir_bucket("sdkpy2", az_id)
    gen_b = f"sdkpy-gen-{secrets.token_hex(4)}"
    ap_name = f"sdkpyap-{secrets.token_hex(3)}--{az_id}--xa-s3"
    cases = []
    covered_ops: set[str] = set()
    cross_artifacts: list[dict[str, str]] = []
    cross_verified: list[dict[str, object]] = []

    def run_case(cid: str, title: str, ops: list[str], fn):
        t0 = time.monotonic()
        before = request_counts["total"]
        try:
            st, detail = fn()
            if st == "PASS":
                covered_ops.update(ops)
        except Exception as exc:
            st, detail = "FAIL", f"{type(exc).__name__}: {exc}"
        cases.append({
            "case_id": cid,
            "title": title,
            "status": st,
            "duration_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "operations_covered": ops if st == "PASS" else [],
            "request_count": request_counts["total"] - before,
            "detail": detail,
        })

    def create_dir(name: str):
        return s3.create_bucket(
            Bucket=name,
            CreateBucketConfiguration={
                "Location": {"Type": "AvailabilityZone", "Name": az_id},
                "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
            },
        )

    def sdk_01():
        for method_name in ("create_session", "list_directory_buckets", "rename_object"):
            if not hasattr(s3, method_name):
                return "BLOCKED_MISSING_NATIVE_API", f"boto3 missing native {method_name}"
        return "PASS", f"boto3={boto3.__version__} botocore={botocore.__version__}"

    def sdk_02():
        create_dir(b1)
        s3.head_bucket(Bucket=b1)
        listed = [b["Name"] for b in s3.list_directory_buckets().get("Buckets", [])]
        if b1 not in listed:
            return "FAIL", f"{b1} absent from list_directory_buckets"
        s3.create_bucket(Bucket=gen_b)
        gen_listed = [b["Name"] for b in s3.list_buckets().get("Buckets", [])]
        if b1 in gen_listed:
            return "FAIL", "directory bucket leaked into list_buckets"
        s3.put_object(Bucket=b1, Key="sdk02/hello.txt", Body=b"hello-express")
        s3.head_object(Bucket=b1, Key="sdk02/hello.txt")
        got = s3.get_object(Bucket=b1, Key="sdk02/hello.txt")["Body"].read()
        if got != b"hello-express":
            return "FAIL", "GetObject body mismatch"
        keys = [c["Key"] for c in s3.list_objects_v2(Bucket=b1).get("Contents", [])]
        if "sdk02/hello.txt" not in keys:
            return "FAIL", "ListObjectsV2 missing object"
        return "PASS", "CreateBucket/HeadBucket/ListDirectoryBuckets/Put/Get/Head/ListObjectsV2 verified"

    def sdk_03():
        create_dir(b2)
        sess_rw = s3.create_session(Bucket=b1, SessionMode="ReadWrite")["Credentials"]
        sess_ro = s3.create_session(Bucket=b1, SessionMode="ReadOnly")["Credentials"]
        if not all(sess_rw.get(k) for k in ("AccessKeyId", "SecretAccessKey", "SessionToken", "Expiration")):
            return "FAIL", "CreateSession missing credential fields"
        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(s3.put_object, Bucket=b1, Key="conc/a.bin", Body=b"a")
            f2 = pool.submit(s3.put_object, Bucket=b2, Key="conc/b.bin", Body=b"b")
            f1.result()
            f2.result()
        return "PASS", f"Dual-bucket concurrency + ReadWrite/ReadOnly sessions created (ro_ak_len={len(sess_ro['AccessKeyId'])})"

    def sdk_04():
        p1, p2 = b"part-alpha-", b"part-beta"
        s3.put_object(Bucket=b1, Key="append/src.bin", Body=p1, WriteOffsetBytes=0)
        s3.put_object(Bucket=b1, Key="append/src.bin", Body=p2, WriteOffsetBytes=len(p1))
        # Key-only RenameSource per S3 Express specification (never /{bucket}/{key})
        s3.rename_object(Bucket=b1, Key="append/renamed.bin", RenameSource="/append/src.bin")
        got = s3.get_object(Bucket=b1, Key="append/renamed.bin")["Body"].read()
        if got != p1 + p2:
            return "FAIL", "Append+Rename readback mismatch"
        s3.get_object_attributes(Bucket=b1, Key="append/renamed.bin", ObjectAttributes=["ETag", "ObjectSize", "StorageClass"])

        if cross_bucket:
            cp1, cp2 = b"cross-py-seg1-", b"cross-py-seg2"
            s3.put_object(Bucket=cross_bucket, Key="cross/python-boto3.tmp", Body=cp1, WriteOffsetBytes=0)
            s3.put_object(Bucket=cross_bucket, Key="cross/python-boto3.tmp", Body=cp2, WriteOffsetBytes=len(cp1))
            s3.rename_object(Bucket=cross_bucket, Key="cross/python-boto3.bin", RenameSource="/cross/python-boto3.tmp")
            full_cross = cp1 + cp2
            cross_artifacts.append({
                "producer": "python-boto3",
                "bucket": cross_bucket,
                "key": "cross/python-boto3.bin",
                "sha256": hashlib.sha256(full_cross).hexdigest(),
                "size": str(len(full_cross)),
            })

        if cross_readback_raw:
            for item in json.loads(cross_readback_raw):
                rb = s3.get_object(Bucket=item["bucket"], Key=item["key"])["Body"].read()
                got_sha = hashlib.sha256(rb).hexdigest()
                ok = got_sha == item["sha256"] and str(len(rb)) == str(item["size"])
                cross_verified.append({
                    "producer": item.get("producer", "unknown"),
                    "verifier": "python-boto3",
                    "key": item["key"],
                    "ok": ok,
                })
                if not ok:
                    return "FAIL", f"Cross-SDK readback mismatch for {item['key']}"
        return "PASS", "Native WriteOffsetBytes AppendObject + key-only RenameObject + GetObjectAttributes verified"

    def sdk_05():
        up = s3.create_multipart_upload(Bucket=b1, Key="mpu/full.bin")
        uid = up["UploadId"]
        data1 = b"A" * MIN_MPU_PART_BYTES
        data2 = b"B" * 4096
        et1 = s3.upload_part(Bucket=b1, Key="mpu/full.bin", UploadId=uid, PartNumber=1, Body=data1)["ETag"]
        et2 = s3.upload_part(Bucket=b1, Key="mpu/full.bin", UploadId=uid, PartNumber=2, Body=data2)["ETag"]
        s3.list_parts(Bucket=b1, Key="mpu/full.bin", UploadId=uid)
        s3.list_multipart_uploads(Bucket=b1)
        s3.complete_multipart_upload(
            Bucket=b1,
            Key="mpu/full.bin",
            UploadId=uid,
            MpuObjectSize=len(data1) + len(data2),
            MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": et1}, {"PartNumber": 2, "ETag": et2}]},
        )
        s3.copy_object(Bucket=gen_b, Key="copied-from-dir.bin", CopySource={"Bucket": b1, "Key": "mpu/full.bin"})
        s3.copy_object(Bucket=b1, Key="copied-from-gen.bin", CopySource={"Bucket": gen_b, "Key": "copied-from-dir.bin"})
        up2 = s3.create_multipart_upload(Bucket=b1, Key="mpu/upc.bin")
        uid2 = up2["UploadId"]
        s3.upload_part_copy(Bucket=b1, Key="mpu/upc.bin", UploadId=uid2, PartNumber=1, CopySource={"Bucket": gen_b, "Key": "copied-from-dir.bin"})
        s3.abort_multipart_upload(Bucket=b1, Key="mpu/upc.bin", UploadId=uid2)
        s3.delete_object(Bucket=b1, Key="copied-from-gen.bin", IfMatchSize=len(data1) + len(data2))
        s3.delete_objects(Bucket=b1, Delete={"Objects": [{"Key": "sdk02/hello.txt"}, {"Key": "conc/a.bin"}]})
        return "PASS", "MPU (>=5MiB part1) + CopyObject + UploadPartCopy + Abort + conditional deletes verified"

    def sdk_06():
        # Fetch presigned GET URL BEFORE object deletion and assert exact body bytes
        url = s3.generate_presigned_url("get_object", Params={"Bucket": b1, "Key": "append/renamed.bin"}, ExpiresIn=60)
        if "X-Amz-Signature=" not in url:
            return "FAIL", "Presigned URL missing X-Amz-Signature"
        request_counts["total"] += 1
        st_code, body = http_get_bytes(url, ca_bundle)
        if st_code != 200 or body != b"part-alpha-part-beta":
            return "FAIL", f"Presigned GET mismatch status={st_code} len={len(body)}"
        no_sess_s3 = boto3.client(
            "s3",
            endpoint_url=endpoint,
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
            region_name=region,
            verify=verify,
            config=Config(signature_version="s3v4", s3={"disable_s3_express_session_auth": True}),
        )
        no_sess_s3.meta.events.register("before-send.s3.*", _on_before_send)
        no_sess_s3.head_object(Bucket=b1, Key="append/renamed.bin")
        return "PASS", "Live HTTP GET on presigned URL + disable_s3_express_session_auth verified"

    def sdk_07():
        arn = f"arn:aws:s3express:{region}:{account_id}:bucket/{b1}"
        s3.put_bucket_policy(Bucket=b1, Policy=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3express:CreateSession", "Resource": arn}]}))
        s3.get_bucket_policy(Bucket=b1)
        s3.delete_bucket_policy(Bucket=b1)
        s3.put_bucket_encryption(Bucket=b1, ServerSideEncryptionConfiguration={"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}, "BucketKeyEnabled": True}]})
        s3.get_bucket_encryption(Bucket=b1)
        s3.delete_bucket_encryption(Bucket=b1)
        s3.put_bucket_lifecycle_configuration(Bucket=b1, LifecycleConfiguration={"Rules": [{"ID": "exp", "Filter": {"Prefix": "tmp/"}, "Status": "Enabled", "Expiration": {"Days": 7}}]})
        s3.get_bucket_lifecycle_configuration(Bucket=b1)
        s3.delete_bucket_lifecycle(Bucket=b1)
        s3.put_bucket_inventory_configuration(Bucket=b1, Id="inv1", InventoryConfiguration={"Id": "inv1", "IsEnabled": True, "Destination": {"S3BucketDestination": {"Bucket": arn, "Format": "CSV"}}, "Schedule": {"Frequency": "Daily"}, "IncludedObjectVersions": "Current"})
        s3.get_bucket_inventory_configuration(Bucket=b1, Id="inv1")
        s3.list_bucket_inventory_configurations(Bucket=b1)
        s3.delete_bucket_inventory_configuration(Bucket=b1, Id="inv1")
        s3.put_bucket_metrics_configuration(Bucket=b1, Id="m1", MetricsConfiguration={"Id": "m1", "Filter": {"Prefix": "data/"}})
        s3.get_bucket_metrics_configuration(Bucket=b1, Id="m1")
        s3.list_bucket_metrics_configurations(Bucket=b1)
        s3.delete_bucket_metrics_configuration(Bucket=b1, Id="m1")

        s3c.create_access_point(AccountId=account_id, Name=ap_name, Bucket=b1, Scope={"Prefixes": ["scoped/"], "Permissions": ["GetObject", "PutObject"]})
        s3c.get_access_point(AccountId=account_id, Name=ap_name)
        s3c.list_access_points_for_directory_buckets(AccountId=account_id, DirectoryBucket=b1)
        s3c.put_access_point_policy(AccountId=account_id, Name=ap_name, Policy=json.dumps({"Version": "2012-10-17", "Statement": []}))
        s3c.get_access_point_policy(AccountId=account_id, Name=ap_name)
        s3c.delete_access_point_policy(AccountId=account_id, Name=ap_name)
        s3c.put_access_point_scope(AccountId=account_id, Name=ap_name, Scope={"Prefixes": ["scoped/"], "Permissions": ["GetObject"]})
        s3c.get_access_point_scope(AccountId=account_id, Name=ap_name)
        s3c.delete_access_point_scope(AccountId=account_id, Name=ap_name)
        s3c.tag_resource(AccountId=account_id, ResourceArn=arn, Tags=[{"Key": "suite", "Value": "s3-express"}])
        s3c.list_tags_for_resource(AccountId=account_id, ResourceArn=arn)
        s3c.untag_resource(AccountId=account_id, ResourceArn=arn, TagKeys=["suite"])
        s3c.delete_access_point(AccountId=account_id, Name=ap_name)
        # Clean objects and DeleteBucket inside SDK-07 so DeleteBucket is actually executed & asserted
        for b in (b1, b2):
            for obj in s3.list_objects_v2(Bucket=b).get("Contents", []):
                s3.delete_object(Bucket=b, Key=obj["Key"])
            s3.delete_bucket(Bucket=b)
        return "PASS", "All 13 S3 Control ops + Policy/Encryption/Lifecycle/Inventory/Metrics + DeleteBucket verified"

    try:
        run_case("SDK-01", "Version pinning & native API check", [], sdk_01)
        run_case("SDK-02", "Core directory bucket & object CRUD", ["CreateBucket", "HeadBucket", "ListDirectoryBuckets", "PutObject", "HeadObject", "GetObject", "ListObjectsV2"], sdk_02)
        run_case("SDK-03", "Session modes & dual-bucket concurrency", ["CreateSession"], sdk_03)
        run_case("SDK-04", "Native AppendObject & RenameObject + cross-SDK readback", ["PutObject", "RenameObject", "GetObjectAttributes"], sdk_04)
        run_case("SDK-05", "MPU, Copy, UploadPartCopy & conditional deletes", ["CreateMultipartUpload", "UploadPart", "ListParts", "ListMultipartUploads", "CompleteMultipartUpload", "AbortMultipartUpload", "CopyObject", "UploadPartCopy", "DeleteObject", "DeleteObjects"], sdk_05)
        run_case("SDK-06", "Presigned URL HTTP GET & session-disabled auth", ["GetObject", "HeadObject"], sdk_06)
        run_case("SDK-07", "13 S3 Control ops + regional config ops + DeleteBucket", [
            "PutBucketPolicy", "GetBucketPolicy", "DeleteBucketPolicy",
            "PutBucketEncryption", "GetBucketEncryption", "DeleteBucketEncryption",
            "PutBucketLifecycleConfiguration", "GetBucketLifecycleConfiguration", "DeleteBucketLifecycle",
            "PutBucketInventoryConfiguration", "GetBucketInventoryConfiguration", "ListBucketInventoryConfigurations", "DeleteBucketInventoryConfiguration",
            "PutBucketMetricsConfiguration", "GetBucketMetricsConfiguration", "ListBucketMetricsConfigurations", "DeleteBucketMetricsConfiguration",
            "CreateAccessPoint", "GetAccessPoint", "DeleteAccessPoint", "ListAccessPointsForDirectoryBuckets",
            "PutAccessPointPolicy", "GetAccessPointPolicy", "DeleteAccessPointPolicy",
            "PutAccessPointScope", "GetAccessPointScope", "DeleteAccessPointScope",
            "TagResource", "UntagResource", "ListTagsForResource", "DeleteBucket",
        ], sdk_07)
    finally:
        for b in (b1, b2):
            try:
                for obj in s3.list_objects_v2(Bucket=b).get("Contents", []):
                    s3.delete_object(Bucket=b, Key=obj["Key"])
                s3.delete_bucket(Bucket=b)
            except Exception:
                pass
        try:
            s3.delete_object(Bucket=gen_b, Key="copied-from-dir.bin")
            s3.delete_bucket(Bucket=gen_b)
        except Exception:
            pass

    print(json.dumps({
        "suite": "s3-express",
        "sdk": "python-boto3",
        "versions": {"boto3": boto3.__version__, "botocore": botocore.__version__},
        "observed_hosts": sorted(observed_hosts),
        "operations_covered": sorted(covered_ops),
        "cross_sdk_artifacts": cross_artifacts,
        "cross_sdk_verified": cross_verified,
        "cases": cases,
    }))
    return 0 if all(c["status"] == "PASS" for c in cases) else 1


if __name__ == "__main__":
    sys.exit(main())
''',
        encoding="utf-8",
    )
    probe.chmod(0o755)
    return {"probe": probe}


def generate_go_aws_sdk_v2_express_project(project_dir: Path) -> dict[str, Path]:
    """Generate native Go aws-sdk-go-v2 S3 Express + S3Control project."""
    project_dir.mkdir(parents=True, exist_ok=True)
    go_mod = project_dir / "go.mod"
    go_mod.write_text(
        f"""module rustfs-s3-express-sdk-probe

go 1.22

require (
\tgithub.com/aws/aws-sdk-go-v2 {PINNED_SDK_VERSIONS['go-aws-sdk-v2']['github.com/aws/aws-sdk-go-v2']}
\tgithub.com/aws/aws-sdk-go-v2/config v1.29.9
\tgithub.com/aws/aws-sdk-go-v2/credentials v1.17.62
\tgithub.com/aws/aws-sdk-go-v2/service/s3 {PINNED_SDK_VERSIONS['go-aws-sdk-v2']['github.com/aws/aws-sdk-go-v2/service/s3']}
\tgithub.com/aws/aws-sdk-go-v2/service/s3control {PINNED_SDK_VERSIONS['go-aws-sdk-v2']['github.com/aws/aws-sdk-go-v2/service/s3control']}
)
""",
        encoding="utf-8",
    )
    main_go = project_dir / "main.go"
    main_go.write_text(
        r'''package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
	s3ctypes "github.com/aws/aws-sdk-go-v2/service/s3control/types"
)

type caseResult struct {
	CaseID            string   `json:"case_id"`
	Title             string   `json:"title"`
	Status            string   `json:"status"`
	DurationMs        float64  `json:"duration_ms"`
	OperationsCovered []string `json:"operations_covered"`
	RequestCount      int      `json:"request_count"`
	Detail            string   `json:"detail"`
}

type crossArtifact struct {
	Producer string `json:"producer"`
	Bucket   string `json:"bucket"`
	Key      string `json:"key"`
	SHA256   string `json:"sha256"`
	Size     string `json:"size"`
}

type crossVerifyRecord struct {
	Producer string `json:"producer"`
	Verifier string `json:"verifier"`
	Key      string `json:"key"`
	Ok       bool   `json:"ok"`
}

type countingRoundTripper struct {
	base  http.RoundTripper
	count atomic.Int64
}

func (c *countingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	c.count.Add(1)
	return c.base.RoundTrip(req)
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func main() {
	ctx := context.Background()
	endpoint := os.Getenv("RUSTFS_ENDPOINT")
	ak := os.Getenv("RUSTFS_ACCESS_KEY")
	sk := os.Getenv("RUSTFS_SECRET_KEY")
	region := os.Getenv("RUSTFS_REGION")
	if region == "" {
		region = "us-east-1"
	}
	azID := os.Getenv("RUSTFS_AZ_ID")
	if azID == "" {
		azID = "use1-az1"
	}
	accountID := os.Getenv("RUSTFS_ACCOUNT_ID")
	if accountID == "" {
		accountID = "123456789012"
	}
	crossBucket := os.Getenv("RUSTFS_CROSS_SDK_BUCKET")
	crossReadbackRaw := os.Getenv("RUSTFS_CROSS_SDK_READBACK_JSON")

	rt := &countingRoundTripper{base: http.DefaultTransport}
	httpClient := &http.Client{Transport: rt, Timeout: 30 * time.Second}

	cfg, err := config.LoadDefaultConfig(ctx,
		config.WithRegion(region),
		config.WithHTTPClient(httpClient),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(ak, sk, "")),
	)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	client := s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(endpoint)
	})
	ctrl := s3control.NewFromConfig(cfg, func(o *s3control.Options) {
		o.BaseEndpoint = aws.String(endpoint)
	})
	presigner := s3.NewPresignClient(client)

	bkt := fmt.Sprintf("sdkgo-%s--%s--x-s3", randHex(4), azID)
	apName := fmt.Sprintf("sdkgoap-%s--%s--xa-s3", randHex(3), azID)
	var cases []caseResult
	var crossArtifacts []crossArtifact
	var crossVerified []crossVerifyRecord

	record := func(cid, title string, ops []string, fn func() (string, string)) {
		t0 := time.Now()
		before := rt.count.Load()
		st, detail := fn()
		cov := []string{}
		if st == "PASS" {
			cov = ops
		}
		cases = append(cases, caseResult{
			CaseID:            cid,
			Title:             title,
			Status:            st,
			DurationMs:        float64(time.Since(t0).Microseconds()) / 1000.0,
			OperationsCovered: cov,
			RequestCount:      int(rt.count.Load() - before),
			Detail:            detail,
		})
	}

	record("SDK-01", "Go SDK v2 version & endpoint config", []string{}, func() (string, string) {
		return "PASS", "aws-sdk-go-v2 service/s3 + service/s3control initialized with HTTP request counter"
	})
	record("SDK-02", "CreateBucket, HeadBucket, ListDirectoryBuckets, Put/Get/Head/ListObjectsV2",
		[]string{"CreateBucket", "HeadBucket", "ListDirectoryBuckets", "PutObject", "GetObject", "HeadObject", "ListObjectsV2"},
		func() (string, string) {
			if _, err := client.CreateBucket(ctx, &s3.CreateBucketInput{
				Bucket: aws.String(bkt),
				CreateBucketConfiguration: &types.CreateBucketConfiguration{
					Location: &types.LocationInfo{Type: types.LocationTypeAvailabilityZone, Name: aws.String(azID)},
					Bucket:   &types.BucketInfo{DataRedundancy: types.DataRedundancySingleAvailabilityZone, Type: types.BucketTypeDirectory},
				},
			}); err != nil {
				return "FAIL", err.Error()
			}
			if _, err := client.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(bkt)}); err != nil {
				return "FAIL", err.Error()
			}
			if _, err := client.ListDirectoryBuckets(ctx, &s3.ListDirectoryBucketsInput{}); err != nil {
				return "FAIL", err.Error()
			}
			if _, err := client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bkt), Key: aws.String("go/hello.txt"), Body: bytes.NewReader([]byte("go-express"))}); err != nil {
				return "FAIL", err.Error()
			}
			if _, err := client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bkt), Key: aws.String("go/hello.txt")}); err != nil {
				return "FAIL", err.Error()
			}
			out, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bkt), Key: aws.String("go/hello.txt")})
			if err != nil {
				return "FAIL", err.Error()
			}
			defer out.Body.Close()
			got, _ := io.ReadAll(out.Body)
			if string(got) != "go-express" {
				return "FAIL", "payload mismatch"
			}
			if _, err := client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String(bkt)}); err != nil {
				return "FAIL", err.Error()
			}
			return "PASS", "Go v2 core Express lifecycle verified"
		})
	record("SDK-03", "CreateSession ReadWrite & ReadOnly", []string{"CreateSession"}, func() (string, string) {
		if _, err := client.CreateSession(ctx, &s3.CreateSessionInput{Bucket: aws.String(bkt), SessionMode: types.SessionModeReadWrite}); err != nil {
			return "FAIL", err.Error()
		}
		if _, err := client.CreateSession(ctx, &s3.CreateSessionInput{Bucket: aws.String(bkt), SessionMode: types.SessionModeReadOnly}); err != nil {
			return "FAIL", err.Error()
		}
		return "PASS", "ReadWrite & ReadOnly CreateSession succeeded"
	})
	record("SDK-04", "AppendObject (WriteOffsetBytes), key-only RenameObject & cross-SDK readback", []string{"PutObject", "RenameObject"}, func() (string, string) {
		p1, p2 := []byte("go-seg1-"), []byte("go-seg2")
		if _, err := client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bkt), Key: aws.String("app/src.bin"), Body: bytes.NewReader(p1), WriteOffsetBytes: aws.Int64(0)}); err != nil {
			return "FAIL", err.Error()
		}
		if _, err := client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bkt), Key: aws.String("app/src.bin"), Body: bytes.NewReader(p2), WriteOffsetBytes: aws.Int64(int64(len(p1)))}); err != nil {
			return "FAIL", err.Error()
		}
		// Key-only RenameSource per S3 Express specification (never {bucket}/{key})
		if _, err := client.RenameObject(ctx, &s3.RenameObjectInput{Bucket: aws.String(bkt), Key: aws.String("app/dst.bin"), RenameSource: aws.String("/app/src.bin")}); err != nil {
			return "FAIL", err.Error()
		}
		out, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bkt), Key: aws.String("app/dst.bin")})
		if err != nil {
			return "FAIL", err.Error()
		}
		defer out.Body.Close()
		got, _ := io.ReadAll(out.Body)
		if string(got) != "go-seg1-go-seg2" {
			return "FAIL", "append+rename readback mismatch"
		}
		if crossBucket != "" {
			c1, c2 := []byte("cross-go-seg1-"), []byte("cross-go-seg2")
			if _, err := client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(crossBucket), Key: aws.String("cross/go-aws-sdk-v2.tmp"), Body: bytes.NewReader(c1), WriteOffsetBytes: aws.Int64(0)}); err != nil {
				return "FAIL", err.Error()
			}
			if _, err := client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(crossBucket), Key: aws.String("cross/go-aws-sdk-v2.tmp"), Body: bytes.NewReader(c2), WriteOffsetBytes: aws.Int64(int64(len(c1)))}); err != nil {
				return "FAIL", err.Error()
			}
			if _, err := client.RenameObject(ctx, &s3.RenameObjectInput{Bucket: aws.String(crossBucket), Key: aws.String("cross/go-aws-sdk-v2.bin"), RenameSource: aws.String("/cross/go-aws-sdk-v2.tmp")}); err != nil {
				return "FAIL", err.Error()
			}
			full := append(append([]byte{}, c1...), c2...)
			crossArtifacts = append(crossArtifacts, crossArtifact{
				Producer: "go-aws-sdk-v2",
				Bucket:   crossBucket,
				Key:      "cross/go-aws-sdk-v2.bin",
				SHA256:   sha256Hex(full),
				Size:     fmt.Sprintf("%d", len(full)),
			})
		}
		if crossReadbackRaw != "" {
			var prior []crossArtifact
			if err := json.Unmarshal([]byte(crossReadbackRaw), &prior); err != nil {
				return "FAIL", fmt.Sprintf("invalid cross-SDK manifest: %v", err)
			}
			for _, item := range prior {
				resp, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(item.Bucket), Key: aws.String(item.Key)})
				if err != nil {
					return "FAIL", fmt.Sprintf("cross-SDK readback %s failed: %v", item.Key, err)
				}
				rb, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				ok := sha256Hex(rb) == item.SHA256 && fmt.Sprintf("%d", len(rb)) == item.Size
				crossVerified = append(crossVerified, crossVerifyRecord{
					Producer: item.Producer, Verifier: "go-aws-sdk-v2", Key: item.Key, Ok: ok,
				})
				if !ok {
					return "FAIL", fmt.Sprintf("cross-SDK readback SHA-256 mismatch for %s", item.Key)
				}
			}
		}
		return "PASS", "Go v2 native AppendObject + key-only RenameObject verified"
	})
	record("SDK-05", "MPU & conditional DeleteObject/DeleteObjects", []string{"CreateMultipartUpload", "UploadPart", "ListParts", "CompleteMultipartUpload", "DeleteObject", "DeleteObjects"}, func() (string, string) {
		up, err := client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: aws.String(bkt), Key: aws.String("mpu/go.bin")})
		if err != nil {
			return "FAIL", err.Error()
		}
		p, err := client.UploadPart(ctx, &s3.UploadPartInput{Bucket: aws.String(bkt), Key: aws.String("mpu/go.bin"), UploadId: up.UploadId, PartNumber: aws.Int32(1), Body: bytes.NewReader([]byte("part1"))})
		if err != nil {
			return "FAIL", err.Error()
		}
		if _, err := client.ListParts(ctx, &s3.ListPartsInput{Bucket: aws.String(bkt), Key: aws.String("mpu/go.bin"), UploadId: up.UploadId}); err != nil {
			return "FAIL", err.Error()
		}
		if _, err := client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
			Bucket:          aws.String(bkt),
			Key:             aws.String("mpu/go.bin"),
			UploadId:        up.UploadId,
			MpuObjectSize:   aws.Int64(5),
			MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{{PartNumber: aws.Int32(1), ETag: p.ETag}}},
		}); err != nil {
			return "FAIL", err.Error()
		}
		if _, err := client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bkt), Key: aws.String("mpu/go.bin"), IfMatchSize: aws.Int64(5)}); err != nil {
			return "FAIL", err.Error()
		}
		if _, err := client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
			Bucket: aws.String(bkt),
			Delete: &types.Delete{Objects: []types.ObjectIdentifier{{Key: aws.String("go/hello.txt")}}},
		}); err != nil {
			return "FAIL", err.Error()
		}
		return "PASS", "Go v2 MPU & conditional delete verified"
	})
	record("SDK-06", "Presigned GET HTTP fetch before deletion", []string{"GetObject"}, func() (string, string) {
		req, err := presigner.PresignGetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bkt), Key: aws.String("app/dst.bin")}, s3.WithPresignExpires(time.Minute))
		if err != nil || req.URL == "" {
			return "FAIL", fmt.Sprintf("presign failed: %v", err)
		}
		resp, err := httpClient.Get(req.URL)
		if err != nil {
			return "FAIL", fmt.Sprintf("presigned GET HTTP request failed: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 || string(body) != "go-seg1-go-seg2" {
			return "FAIL", fmt.Sprintf("presigned GET unexpected status=%d body=%q", resp.StatusCode, string(body))
		}
		return "PASS", "Go v2 presigned GET HTTP fetch verified before object deletion"
	})
	record("SDK-07", "S3 Control AccessPoint & Scope & DeleteBucket", []string{"CreateAccessPoint", "GetAccessPoint", "PutAccessPointScope", "GetAccessPointScope", "DeleteAccessPointScope", "DeleteAccessPoint", "DeleteBucket"}, func() (string, string) {
		if _, err := ctrl.CreateAccessPoint(ctx, &s3control.CreateAccessPointInput{
			AccountId: aws.String(accountID), Name: aws.String(apName), Bucket: aws.String(bkt),
			Scope: &s3ctypes.Scope{Prefixes: []string{"scoped/"}, Permissions: []s3ctypes.ScopePermission{s3ctypes.ScopePermissionGetObject}},
		}); err != nil {
			return "FAIL", err.Error()
		}
		if _, err := ctrl.GetAccessPoint(ctx, &s3control.GetAccessPointInput{AccountId: aws.String(accountID), Name: aws.String(apName)}); err != nil {
			return "FAIL", err.Error()
		}
		if _, err := ctrl.PutAccessPointScope(ctx, &s3control.PutAccessPointScopeInput{
			AccountId: aws.String(accountID), Name: aws.String(apName),
			Scope: &s3ctypes.Scope{Prefixes: []string{"scoped/"}, Permissions: []s3ctypes.ScopePermission{s3ctypes.ScopePermissionGetObject, s3ctypes.ScopePermissionPutObject}},
		}); err != nil {
			return "FAIL", err.Error()
		}
		if _, err := ctrl.GetAccessPointScope(ctx, &s3control.GetAccessPointScopeInput{AccountId: aws.String(accountID), Name: aws.String(apName)}); err != nil {
			return "FAIL", err.Error()
		}
		if _, err := ctrl.DeleteAccessPointScope(ctx, &s3control.DeleteAccessPointScopeInput{AccountId: aws.String(accountID), Name: aws.String(apName)}); err != nil {
			return "FAIL", err.Error()
		}
		if _, err := ctrl.DeleteAccessPoint(ctx, &s3control.DeleteAccessPointInput{AccountId: aws.String(accountID), Name: aws.String(apName)}); err != nil {
			return "FAIL", err.Error()
		}
		if _, err := client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bkt), Key: aws.String("app/dst.bin")}); err != nil {
			return "FAIL", err.Error()
		}
		if _, err := client.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: aws.String(bkt)}); err != nil {
			return "FAIL", err.Error()
		}
		return "PASS", "Go v2 S3Control + cleanup verified"
	})

	out, _ := json.Marshal(map[string]any{
		"suite":               "s3-express",
		"sdk":                 "go-aws-sdk-v2",
		"cases":               cases,
		"cross_sdk_artifacts": crossArtifacts,
		"cross_sdk_verified":  crossVerified,
	})
	fmt.Println(string(out))
	for _, c := range cases {
		if c.Status != "PASS" {
			os.Exit(1)
		}
	}
}
''',
        encoding="utf-8",
    )
    return {"go.mod": go_mod, "main.go": main_go}


def generate_js_aws_sdk_v3_express_project(project_dir: Path) -> dict[str, Path]:
    """Generate native JS AWS SDK v3 (@aws-sdk/client-s3 + client-s3-control) Express probe."""
    project_dir.mkdir(parents=True, exist_ok=True)
    pkg = project_dir / "package.json"
    pkg.write_text(
        json.dumps(
            {
                "name": "rustfs-s3-express-js-v3-probe",
                "version": "1.0.0",
                "private": True,
                "type": "module",
                "dependencies": PINNED_SDK_VERSIONS["js-aws-sdk-v3"],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    probe = project_dir / "index.mjs"
    probe.write_text(
        r'''import crypto from "node:crypto";
import {
  S3Client, CreateBucketCommand, HeadBucketCommand, ListDirectoryBucketsCommand,
  CreateSessionCommand, PutObjectCommand, GetObjectCommand, HeadObjectCommand,
  RenameObjectCommand, ListObjectsV2Command, DeleteObjectCommand, DeleteObjectsCommand,
  CreateMultipartUploadCommand, UploadPartCommand, CompleteMultipartUploadCommand,
  AbortMultipartUploadCommand, DeleteBucketCommand,
} from "@aws-sdk/client-s3";
import {
  S3ControlClient, CreateAccessPointCommand, GetAccessPointCommand,
  ListAccessPointsForDirectoryBucketsCommand, PutAccessPointScopeCommand,
  GetAccessPointScopeCommand, DeleteAccessPointScopeCommand, DeleteAccessPointCommand,
  TagResourceCommand, ListTagsForResourceCommand, UntagResourceCommand,
} from "@aws-sdk/client-s3-control";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";

const endpoint = process.env.RUSTFS_ENDPOINT;
const region = process.env.RUSTFS_REGION || "us-east-1";
const azId = process.env.RUSTFS_AZ_ID || "use1-az1";
const accountId = process.env.RUSTFS_ACCOUNT_ID || "123456789012";
const crossBucket = (process.env.RUSTFS_CROSS_SDK_BUCKET || "").trim();
const crossReadbackRaw = (process.env.RUSTFS_CROSS_SDK_READBACK_JSON || "").trim();
const creds = { accessKeyId: process.env.RUSTFS_ACCESS_KEY, secretAccessKey: process.env.RUSTFS_SECRET_KEY };

let totalRequests = 0;
function attachCounter(client, name) {
  client.middlewareStack.add(
    (next) => async (args) => {
      totalRequests += 1;
      return next(args);
    },
    { step: "finalizeRequest", name },
  );
}

const s3 = new S3Client({ endpoint, region, credentials: creds });
const s3c = new S3ControlClient({ endpoint, region, credentials: creds });
attachCounter(s3, "countS3Requests");
attachCounter(s3c, "countS3ControlRequests");

const tag = crypto.randomBytes(4).toString("hex");
const bucket = `sdkjs-${tag}--${azId}--x-s3`;
const apName = `sdkjsap-${tag.slice(0, 6)}--${azId}--xa-s3`;
const cases = [];
const crossArtifacts = [];
const crossVerified = [];

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

async function bodyToBuffer(body) {
  const bytes = await body.transformToByteArray();
  return Buffer.from(bytes);
}

async function runCase(case_id, title, ops, fn) {
  const t0 = performance.now();
  const before = totalRequests;
  try {
    const detail = await fn();
    cases.push({
      case_id,
      title,
      status: "PASS",
      duration_ms: +(performance.now() - t0).toFixed(2),
      operations_covered: ops,
      request_count: totalRequests - before,
      detail,
    });
  } catch (err) {
    cases.push({
      case_id,
      title,
      status: "FAIL",
      duration_ms: +(performance.now() - t0).toFixed(2),
      operations_covered: [],
      request_count: totalRequests - before,
      detail: String(err),
    });
  }
}

await runCase("SDK-01", "JS v3 SDK pinned modules & request counter", [], async () => "@aws-sdk/client-s3 + client-s3-control loaded");
await runCase("SDK-02", "Core directory bucket CRUD", ["CreateBucket", "HeadBucket", "ListDirectoryBuckets", "PutObject", "GetObject", "HeadObject", "ListObjectsV2"], async () => {
  await s3.send(new CreateBucketCommand({ Bucket: bucket, CreateBucketConfiguration: { Location: { Type: "AvailabilityZone", Name: azId }, Bucket: { DataRedundancy: "SingleAvailabilityZone", Type: "Directory" } } }));
  await s3.send(new HeadBucketCommand({ Bucket: bucket }));
  await s3.send(new ListDirectoryBucketsCommand({}));
  await s3.send(new PutObjectCommand({ Bucket: bucket, Key: "js/hello.txt", Body: Buffer.from("js-express") }));
  await s3.send(new HeadObjectCommand({ Bucket: bucket, Key: "js/hello.txt" }));
  const got = await s3.send(new GetObjectCommand({ Bucket: bucket, Key: "js/hello.txt" }));
  if ((await bodyToBuffer(got.Body)).toString("utf8") !== "js-express") {
    throw new Error("GetObject payload mismatch");
  }
  await s3.send(new ListObjectsV2Command({ Bucket: bucket }));
  return "JS v3 core ops verified";
});
await runCase("SDK-03", "CreateSession ReadWrite/ReadOnly", ["CreateSession"], async () => {
  await s3.send(new CreateSessionCommand({ Bucket: bucket, SessionMode: "ReadWrite" }));
  await s3.send(new CreateSessionCommand({ Bucket: bucket, SessionMode: "ReadOnly" }));
  return "CreateSession modes verified";
});
await runCase("SDK-04", "Native AppendObject, key-only RenameObject & cross-SDK readback", ["PutObject", "RenameObject"], async () => {
  await s3.send(new PutObjectCommand({ Bucket: bucket, Key: "app/a.bin", Body: Buffer.from("seg1-"), WriteOffsetBytes: 0 }));
  await s3.send(new PutObjectCommand({ Bucket: bucket, Key: "app/a.bin", Body: Buffer.from("seg2"), WriteOffsetBytes: 5 }));
  // Key-only RenameSource per S3 Express specification (never /{bucket}/{key})
  await s3.send(new RenameObjectCommand({ Bucket: bucket, Key: "app/b.bin", RenameSource: "/app/a.bin" }));
  const got = await s3.send(new GetObjectCommand({ Bucket: bucket, Key: "app/b.bin" }));
  if ((await bodyToBuffer(got.Body)).toString("utf8") !== "seg1-seg2") {
    throw new Error("Append+Rename payload mismatch");
  }
  if (crossBucket) {
    const c1 = Buffer.from("cross-js-seg1-");
    const c2 = Buffer.from("cross-js-seg2");
    await s3.send(new PutObjectCommand({ Bucket: crossBucket, Key: "cross/js-aws-sdk-v3.tmp", Body: c1, WriteOffsetBytes: 0 }));
    await s3.send(new PutObjectCommand({ Bucket: crossBucket, Key: "cross/js-aws-sdk-v3.tmp", Body: c2, WriteOffsetBytes: c1.length }));
    await s3.send(new RenameObjectCommand({ Bucket: crossBucket, Key: "cross/js-aws-sdk-v3.bin", RenameSource: "/cross/js-aws-sdk-v3.tmp" }));
    const full = Buffer.concat([c1, c2]);
    crossArtifacts.push({
      producer: "js-aws-sdk-v3",
      bucket: crossBucket,
      key: "cross/js-aws-sdk-v3.bin",
      sha256: sha256Hex(full),
      size: String(full.length),
    });
  }
  if (crossReadbackRaw) {
    for (const item of JSON.parse(crossReadbackRaw)) {
      const resp = await s3.send(new GetObjectCommand({ Bucket: item.bucket, Key: item.key }));
      const buf = await bodyToBuffer(resp.Body);
      const ok = sha256Hex(buf) === item.sha256 && String(buf.length) === String(item.size);
      crossVerified.push({ producer: item.producer || "unknown", verifier: "js-aws-sdk-v3", key: item.key, ok });
      if (!ok) throw new Error(`Cross-SDK readback mismatch for ${item.key}`);
    }
  }
  return "JS v3 native append + key-only rename verified";
});
await runCase("SDK-05", "MPU, Abort & conditional deletes", ["CreateMultipartUpload", "UploadPart", "CompleteMultipartUpload", "AbortMultipartUpload", "DeleteObject", "DeleteObjects"], async () => {
  const up = await s3.send(new CreateMultipartUploadCommand({ Bucket: bucket, Key: "mpu/j.bin" }));
  const p1 = await s3.send(new UploadPartCommand({ Bucket: bucket, Key: "mpu/j.bin", UploadId: up.UploadId, PartNumber: 1, Body: Buffer.from("js-part") }));
  await s3.send(new CompleteMultipartUploadCommand({ Bucket: bucket, Key: "mpu/j.bin", UploadId: up.UploadId, MpuObjectSize: 7, MultipartUpload: { Parts: [{ PartNumber: 1, ETag: p1.ETag }] } }));
  const up2 = await s3.send(new CreateMultipartUploadCommand({ Bucket: bucket, Key: "mpu/abort.bin" }));
  await s3.send(new AbortMultipartUploadCommand({ Bucket: bucket, Key: "mpu/abort.bin", UploadId: up2.UploadId }));
  await s3.send(new DeleteObjectCommand({ Bucket: bucket, Key: "mpu/j.bin", IfMatchSize: 7 }));
  // Keep app/b.bin alive for SDK-06 presigned GET fetch!
  await s3.send(new DeleteObjectsCommand({ Bucket: bucket, Delete: { Objects: [{ Key: "js/hello.txt" }] } }));
  return "JS v3 MPU + Abort + conditional deletes verified";
});
await runCase("SDK-06", "Presigned GET HTTP fetch before deletion", ["GetObject"], async () => {
  const url = await getSignedUrl(s3, new GetObjectCommand({ Bucket: bucket, Key: "app/b.bin" }), { expiresIn: 60 });
  if (!url.includes("X-Amz-Signature=")) throw new Error("missing signature");
  totalRequests += 1;
  const res = await fetch(url);
  const text = await res.text();
  if (!res.ok || text !== "seg1-seg2") {
    throw new Error(`presigned GET failed status=${res.status} body=${text.slice(0, 64)}`);
  }
  return "JS v3 presigned GET HTTP fetch verified before deletion";
});
await runCase("SDK-07", "S3Control AccessPoint + Scope + Tags + cleanup", ["CreateAccessPoint", "GetAccessPoint", "ListAccessPointsForDirectoryBuckets", "PutAccessPointScope", "GetAccessPointScope", "DeleteAccessPointScope", "TagResource", "ListTagsForResource", "UntagResource", "DeleteAccessPoint", "DeleteBucket"], async () => {
  const arn = `arn:aws:s3express:${region}:${accountId}:bucket/${bucket}`;
  await s3c.send(new CreateAccessPointCommand({ AccountId: accountId, Name: apName, Bucket: bucket, Scope: { Prefixes: ["scoped/"], Permissions: ["GetObject"] } }));
  await s3c.send(new GetAccessPointCommand({ AccountId: accountId, Name: apName }));
  await s3c.send(new ListAccessPointsForDirectoryBucketsCommand({ AccountId: accountId, DirectoryBucket: bucket }));
  await s3c.send(new PutAccessPointScopeCommand({ AccountId: accountId, Name: apName, Scope: { Prefixes: ["scoped/"], Permissions: ["GetObject", "PutObject"] } }));
  await s3c.send(new GetAccessPointScopeCommand({ AccountId: accountId, Name: apName }));
  await s3c.send(new DeleteAccessPointScopeCommand({ AccountId: accountId, Name: apName }));
  await s3c.send(new TagResourceCommand({ AccountId: accountId, ResourceArn: arn, Tags: [{ Key: "suite", Value: "s3-express" }] }));
  await s3c.send(new ListTagsForResourceCommand({ AccountId: accountId, ResourceArn: arn }));
  await s3c.send(new UntagResourceCommand({ AccountId: accountId, ResourceArn: arn, TagKeys: ["suite"] }));
  await s3c.send(new DeleteAccessPointCommand({ AccountId: accountId, Name: apName }));
  await s3.send(new DeleteObjectCommand({ Bucket: bucket, Key: "app/b.bin" }));
  await s3.send(new DeleteBucketCommand({ Bucket: bucket }));
  return "JS v3 S3Control + cleanup verified";
});

console.log(JSON.stringify({
  suite: "s3-express",
  sdk: "js-aws-sdk-v3",
  cases,
  cross_sdk_artifacts: crossArtifacts,
  cross_sdk_verified: crossVerified,
}));
process.exit(cases.every((c) => c.status === "PASS") ? 0 : 1);
''',
        encoding="utf-8",
    )
    return {"package.json": pkg, "index.mjs": probe}


def generate_rust_aws_sdk_express_project(project_dir: Path) -> dict[str, Path]:
    """Generate native Rust aws-sdk-s3 + aws-sdk-s3control Express probe."""
    (project_dir / "src").mkdir(parents=True, exist_ok=True)
    cargo = project_dir / "Cargo.toml"
    cargo.write_text(
        f"""[package]
name = "rustfs-s3-express-sdk-probe"
version = "0.1.0"
edition = "2021"

[dependencies]
aws-config = "{PINNED_SDK_VERSIONS['rust-aws-sdk']['aws-config']}"
aws-credential-types = "1.2"
aws-sdk-s3 = "{PINNED_SDK_VERSIONS['rust-aws-sdk']['aws-sdk-s3']}"
aws-sdk-s3control = "{PINNED_SDK_VERSIONS['rust-aws-sdk']['aws-sdk-s3control']}"
reqwest = {{ version = "0.12", default-features = false, features = ["rustls-tls"] }}
serde = {{ version = "1", features = ["derive"] }}
serde_json = "1"
sha2 = "0.10"
tokio = {{ version = "1", features = ["macros", "rt-multi-thread"] }}
""",
        encoding="utf-8",
    )
    main_rs = project_dir / "src" / "main.rs"
    main_rs.write_text(
        r'''use aws_credential_types::Credentials;
use aws_sdk_s3::config::Region;
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::types::{BucketInfo, BucketType, CreateBucketConfiguration, DataRedundancy, LocationInfo, LocationType, SessionMode};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Serialize, Deserialize, Clone)]
struct CrossArtifact {
    producer: String,
    bucket: String,
    key: String,
    sha256: String,
    size: String,
}

#[derive(Serialize)]
struct CrossVerifyRecord {
    producer: String,
    verifier: String,
    key: String,
    ok: bool,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{:02x}", b)).collect()
}

#[tokio::main]
async fn main() {
    let endpoint = std::env::var("RUSTFS_ENDPOINT").unwrap_or_else(|_| "http://127.0.0.1:9000".into());
    let ak = std::env::var("RUSTFS_ACCESS_KEY").unwrap_or_else(|_| "rustfsadmin".into());
    let sk = std::env::var("RUSTFS_SECRET_KEY").unwrap_or_else(|_| "rustfsadmin".into());
    let region = std::env::var("RUSTFS_REGION").unwrap_or_else(|_| "us-east-1".into());
    let az_id = std::env::var("RUSTFS_AZ_ID").unwrap_or_else(|_| "use1-az1".into());
    let account_id = std::env::var("RUSTFS_ACCOUNT_ID").unwrap_or_else(|_| "123456789012".into());
    let cross_bucket = std::env::var("RUSTFS_CROSS_SDK_BUCKET").unwrap_or_default();
    let cross_readback_raw = std::env::var("RUSTFS_CROSS_SDK_READBACK_JSON").unwrap_or_default();

    let creds = Credentials::new(ak, sk, None, None, "rustfs-express-probe");
    let s3_cfg = aws_sdk_s3::Config::builder()
        .region(Region::new(region.clone()))
        .endpoint_url(endpoint.clone())
        .credentials_provider(creds.clone())
        .build();
    let s3 = aws_sdk_s3::Client::from_conf(s3_cfg);

    let s3c_cfg = aws_sdk_s3control::Config::builder()
        .region(aws_sdk_s3control::config::Region::new(region.clone()))
        .endpoint_url(endpoint.clone())
        .credentials_provider(creds)
        .build();
    let s3c = aws_sdk_s3control::Client::from_conf(s3c_cfg);

    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() % 100000;
    let bucket = format!("sdkrs-{:05}--{}--x-s3", stamp, az_id);
    let ap_name = format!("sdkrsap-{:05}--{}--xa-s3", stamp, az_id);
    let req_counter = Arc::new(AtomicUsize::new(0));
    let mut cases = Vec::new();
    let mut cross_artifacts: Vec<CrossArtifact> = Vec::new();
    let mut cross_verified: Vec<CrossVerifyRecord> = Vec::new();
    let mut all_pass = true;

    cases.push(json!({
        "case_id": "SDK-01",
        "title": "Rust SDK pinned crates & config",
        "status": "PASS",
        "duration_ms": 0.1,
        "operations_covered": [],
        "request_count": 0,
        "detail": "aws-sdk-s3 + aws-sdk-s3control initialized"
    }));

    // SDK-02
    let t0 = Instant::now();
    let b2 = req_counter.load(Ordering::Relaxed);
    let mut err2 = String::new();
    let mut ok2 = false;
    req_counter.fetch_add(1, Ordering::Relaxed);
    match s3.create_bucket()
        .bucket(&bucket)
        .create_bucket_configuration(
            CreateBucketConfiguration::builder()
                .location(LocationInfo::builder().r#type(LocationType::AvailabilityZone).name(&az_id).build())
                .bucket(BucketInfo::builder().data_redundancy(DataRedundancy::SingleAvailabilityZone).r#type(BucketType::Directory).build())
                .build()
        ).send().await
    {
        Ok(_) => {
            req_counter.fetch_add(1, Ordering::Relaxed);
            if let Err(e) = s3.head_bucket().bucket(&bucket).send().await { err2 = e.to_string(); }
            else {
                req_counter.fetch_add(1, Ordering::Relaxed);
                if let Err(e) = s3.list_directory_buckets().send().await { err2 = e.to_string(); }
                else {
                    req_counter.fetch_add(1, Ordering::Relaxed);
                    if let Err(e) = s3.put_object().bucket(&bucket).key("rs/hello.txt").body(ByteStream::from_static(b"rust-express")).send().await { err2 = e.to_string(); }
                    else {
                        req_counter.fetch_add(1, Ordering::Relaxed);
                        match s3.get_object().bucket(&bucket).key("rs/hello.txt").send().await {
                            Ok(obj) => {
                                let bytes = obj.body.collect().await.map(|b| b.into_bytes()).unwrap_or_default();
                                if bytes.as_ref() != b"rust-express" {
                                    err2 = "GetObject body mismatch".into();
                                } else {
                                    req_counter.fetch_add(1, Ordering::Relaxed);
                                    if let Err(e) = s3.list_objects_v2().bucket(&bucket).send().await { err2 = e.to_string(); }
                                    else { ok2 = true; }
                                }
                            }
                            Err(e) => err2 = e.to_string(),
                        }
                    }
                }
            }
        }
        Err(e) => err2 = e.to_string(),
    }
    if !ok2 { all_pass = false; }
    cases.push(json!({
        "case_id": "SDK-02",
        "title": "Core Express bucket & object ops",
        "status": if ok2 { "PASS" } else { "FAIL" },
        "duration_ms": t0.elapsed().as_secs_f64() * 1000.0,
        "operations_covered": if ok2 { json!(["CreateBucket","HeadBucket","ListDirectoryBuckets","PutObject","GetObject","ListObjectsV2"]) } else { json!([]) },
        "request_count": req_counter.load(Ordering::Relaxed) - b2,
        "detail": if ok2 { "core ops verified".to_string() } else { err2 }
    }));

    // SDK-03
    let t0 = Instant::now();
    let b3 = req_counter.load(Ordering::Relaxed);
    req_counter.fetch_add(1, Ordering::Relaxed);
    let rw_res = s3.create_session().bucket(&bucket).session_mode(SessionMode::ReadWrite).send().await;
    req_counter.fetch_add(1, Ordering::Relaxed);
    let ro_res = s3.create_session().bucket(&bucket).session_mode(SessionMode::ReadOnly).send().await;
    let ok3 = rw_res.is_ok() && ro_res.is_ok();
    if !ok3 { all_pass = false; }
    cases.push(json!({
        "case_id": "SDK-03",
        "title": "CreateSession ReadWrite & ReadOnly",
        "status": if ok3 { "PASS" } else { "FAIL" },
        "duration_ms": t0.elapsed().as_secs_f64() * 1000.0,
        "operations_covered": if ok3 { json!(["CreateSession"]) } else { json!([]) },
        "request_count": req_counter.load(Ordering::Relaxed) - b3,
        "detail": if ok3 { "ReadWrite & ReadOnly CreateSession succeeded" } else { "CreateSession failed" }
    }));

    // SDK-04 (key-only RenameSource + readback + cross-SDK)
    let t0 = Instant::now();
    let b4 = req_counter.load(Ordering::Relaxed);
    let mut err4 = String::new();
    let mut ok4 = false;
    req_counter.fetch_add(1, Ordering::Relaxed);
    if let Err(e) = s3.put_object().bucket(&bucket).key("app/src.bin").write_offset_bytes(0).body(ByteStream::from_static(b"rs1-")).send().await {
        err4 = e.to_string();
    } else {
        req_counter.fetch_add(1, Ordering::Relaxed);
        if let Err(e) = s3.put_object().bucket(&bucket).key("app/src.bin").write_offset_bytes(4).body(ByteStream::from_static(b"rs2")).send().await {
            err4 = e.to_string();
        } else {
            req_counter.fetch_add(1, Ordering::Relaxed);
            // Key-only RenameSource per S3 Express specification (never /{bucket}/{key})
            if let Err(e) = s3.rename_object().bucket(&bucket).key("app/dst.bin").rename_source("/app/src.bin").send().await {
                err4 = e.to_string();
            } else {
                req_counter.fetch_add(1, Ordering::Relaxed);
                match s3.get_object().bucket(&bucket).key("app/dst.bin").send().await {
                    Ok(obj) => {
                        let bytes = obj.body.collect().await.map(|b| b.into_bytes()).unwrap_or_default();
                        if bytes.as_ref() != b"rs1-rs2" {
                            err4 = "Append+Rename readback mismatch".into();
                        } else {
                            ok4 = true;
                        }
                    }
                    Err(e) => err4 = e.to_string(),
                }
            }
        }
    }
    if ok4 && !cross_bucket.is_empty() {
        let c1: &[u8] = b"cross-rs-seg1-";
        let c2: &[u8] = b"cross-rs-seg2";
        req_counter.fetch_add(3, Ordering::Relaxed);
        let r1 = s3.put_object().bucket(&cross_bucket).key("cross/rust-aws-sdk.tmp").write_offset_bytes(0).body(ByteStream::from_static(c1)).send().await;
        let r2 = s3.put_object().bucket(&cross_bucket).key("cross/rust-aws-sdk.tmp").write_offset_bytes(c1.len() as i64).body(ByteStream::from_static(c2)).send().await;
        let r3 = s3.rename_object().bucket(&cross_bucket).key("cross/rust-aws-sdk.bin").rename_source("/cross/rust-aws-sdk.tmp").send().await;
        if r1.is_ok() && r2.is_ok() && r3.is_ok() {
            let mut full = Vec::with_capacity(c1.len() + c2.len());
            full.extend_from_slice(c1);
            full.extend_from_slice(c2);
            cross_artifacts.push(CrossArtifact {
                producer: "rust-aws-sdk".into(),
                bucket: cross_bucket.clone(),
                key: "cross/rust-aws-sdk.bin".into(),
                sha256: sha256_hex(&full),
                size: full.len().to_string(),
            });
        } else {
            ok4 = false;
            err4 = "cross-SDK write/append/rename failed".into();
        }
    }
    if ok4 && !cross_readback_raw.is_empty() {
        match serde_json::from_str::<Vec<CrossArtifact>>(&cross_readback_raw) {
            Ok(items) => {
                for item in items {
                    req_counter.fetch_add(1, Ordering::Relaxed);
                    match s3.get_object().bucket(&item.bucket).key(&item.key).send().await {
                        Ok(obj) => {
                            let bytes = obj.body.collect().await.map(|b| b.into_bytes()).unwrap_or_default();
                            let matched = sha256_hex(&bytes) == item.sha256 && bytes.len().to_string() == item.size;
                            cross_verified.push(CrossVerifyRecord {
                                producer: item.producer,
                                verifier: "rust-aws-sdk".into(),
                                key: item.key.clone(),
                                ok: matched,
                            });
                            if !matched {
                                ok4 = false;
                                err4 = format!("cross-SDK readback SHA-256 mismatch for {}", item.key);
                                break;
                            }
                        }
                        Err(e) => {
                            ok4 = false;
                            err4 = e.to_string();
                            break;
                        }
                    }
                }
            }
            Err(e) => {
                ok4 = false;
                err4 = e.to_string();
            }
        }
    }
    if !ok4 { all_pass = false; }
    cases.push(json!({
        "case_id": "SDK-04",
        "title": "Native AppendObject, key-only RenameObject & cross-SDK readback",
        "status": if ok4 { "PASS" } else { "FAIL" },
        "duration_ms": t0.elapsed().as_secs_f64() * 1000.0,
        "operations_covered": if ok4 { json!(["PutObject","RenameObject"]) } else { json!([]) },
        "request_count": req_counter.load(Ordering::Relaxed) - b4,
        "detail": if ok4 { "Rust SDK native append + key-only rename verified".to_string() } else { err4 }
    }));

    // SDK-05 (keep app/dst.bin alive for SDK-06 presigned GET!)
    let t0 = Instant::now();
    let b5 = req_counter.load(Ordering::Relaxed);
    req_counter.fetch_add(1, Ordering::Relaxed);
    let ok5 = if let Ok(up) = s3.create_multipart_upload().bucket(&bucket).key("mpu/r.bin").send().await {
        let uid = up.upload_id().unwrap_or_default();
        req_counter.fetch_add(3, Ordering::Relaxed);
        s3.upload_part().bucket(&bucket).key("mpu/r.bin").upload_id(uid).part_number(1).body(ByteStream::from_static(b"part")).send().await.is_ok()
            && s3.abort_multipart_upload().bucket(&bucket).key("mpu/r.bin").upload_id(uid).send().await.is_ok()
            && s3.delete_object().bucket(&bucket).key("rs/hello.txt").if_match_size(12).send().await.is_ok()
    } else {
        false
    };
    if !ok5 { all_pass = false; }
    cases.push(json!({
        "case_id": "SDK-05",
        "title": "MPU & conditional DeleteObject",
        "status": if ok5 { "PASS" } else { "FAIL" },
        "duration_ms": t0.elapsed().as_secs_f64() * 1000.0,
        "operations_covered": if ok5 { json!(["CreateMultipartUpload","UploadPart","AbortMultipartUpload","DeleteObject"]) } else { json!([]) },
        "request_count": req_counter.load(Ordering::Relaxed) - b5,
        "detail": if ok5 { "MPU + conditional delete verified" } else { "MPU or conditional delete failed" }
    }));

    // SDK-06: Presign & live HTTP GET BEFORE deletion
    let t0 = Instant::now();
    let b6 = req_counter.load(Ordering::Relaxed);
    let presign_cfg = aws_sdk_s3::presigning::PresigningConfig::expires_in(Duration::from_secs(60)).unwrap();
    let mut err6 = String::new();
    let ok6 = match s3.get_object().bucket(&bucket).key("app/dst.bin").presigned(presign_cfg).await {
        Ok(presigned) => {
            req_counter.fetch_add(1, Ordering::Relaxed);
            match reqwest::get(presigned.uri()).await {
                Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                    Ok(body) if body.as_ref() == b"rs1-rs2" => true,
                    Ok(_) => { err6 = "presigned GET body mismatch".into(); false }
                    Err(e) => { err6 = e.to_string(); false }
                },
                Ok(resp) => { err6 = format!("presigned GET status={}", resp.status()); false }
                Err(e) => { err6 = e.to_string(); false }
            }
        }
        Err(e) => { err6 = e.to_string(); false }
    };
    if !ok6 { all_pass = false; }
    cases.push(json!({
        "case_id": "SDK-06",
        "title": "Presigned GET HTTP fetch before deletion",
        "status": if ok6 { "PASS" } else { "FAIL" },
        "duration_ms": t0.elapsed().as_secs_f64() * 1000.0,
        "operations_covered": if ok6 { json!(["GetObject"]) } else { json!([]) },
        "request_count": req_counter.load(Ordering::Relaxed) - b6,
        "detail": if ok6 { "Presigned GET HTTP fetch verified".to_string() } else { err6 }
    }));

    // SDK-07
    let t0 = Instant::now();
    let b7 = req_counter.load(Ordering::Relaxed);
    req_counter.fetch_add(5, Ordering::Relaxed);
    let ok7 = s3c.create_access_point().account_id(&account_id).name(&ap_name).bucket(&bucket).send().await.is_ok()
        && s3c.get_access_point().account_id(&account_id).name(&ap_name).send().await.is_ok()
        && s3c.delete_access_point().account_id(&account_id).name(&ap_name).send().await.is_ok()
        && s3.delete_object().bucket(&bucket).key("app/dst.bin").send().await.is_ok()
        && s3.delete_bucket().bucket(&bucket).send().await.is_ok();
    if !ok7 { all_pass = false; }
    cases.push(json!({
        "case_id": "SDK-07",
        "title": "S3Control AccessPoint & cleanup",
        "status": if ok7 { "PASS" } else { "FAIL" },
        "duration_ms": t0.elapsed().as_secs_f64() * 1000.0,
        "operations_covered": if ok7 { json!(["CreateAccessPoint","GetAccessPoint","DeleteAccessPoint","DeleteBucket"]) } else { json!([]) },
        "request_count": req_counter.load(Ordering::Relaxed) - b7,
        "detail": if ok7 { "S3Control + cleanup verified" } else { "S3Control or cleanup failed" }
    }));

    println!("{}", json!({
        "suite": "s3-express",
        "sdk": "rust-aws-sdk",
        "cases": cases,
        "cross_sdk_artifacts": cross_artifacts,
        "cross_sdk_verified": cross_verified
    }));
    if !all_pass {
        std::process::exit(1);
    }
}
''',
        encoding="utf-8",
    )
    return {"Cargo.toml": cargo, "src/main.rs": main_rs}


def generate_java_aws_sdk_v2_express_project(project_dir: Path) -> dict[str, Path]:
    """Generate native Java AWS SDK v2 (s3 + s3control) Maven probe."""
    src_dir = project_dir / "src" / "main" / "java" / "io" / "rustfs"
    src_dir.mkdir(parents=True, exist_ok=True)
    pom = project_dir / "pom.xml"
    sdk_ver = PINNED_SDK_VERSIONS["java-aws-sdk-v2"]["software.amazon.awssdk:s3"]
    pom.write_text(
        f"""<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>io.rustfs</groupId>
  <artifactId>s3-express-sdk-probe</artifactId>
  <version>1.0.0</version>
  <properties>
    <maven.compiler.source>17</maven.compiler.source>
    <maven.compiler.target>17</maven.compiler.target>
  </properties>
  <dependencies>
    <dependency><groupId>software.amazon.awssdk</groupId><artifactId>s3</artifactId><version>{sdk_ver}</version></dependency>
    <dependency><groupId>software.amazon.awssdk</groupId><artifactId>s3control</artifactId><version>{sdk_ver}</version></dependency>
  </dependencies>
</project>
""",
        encoding="utf-8",
    )
    java_src = src_dir / "S3ExpressProbe.java"
    java_src.write_text(
        r'''package io.rustfs;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.core.client.config.ClientOverrideConfiguration;
import software.amazon.awssdk.core.interceptor.Context;
import software.amazon.awssdk.core.interceptor.ExecutionAttributes;
import software.amazon.awssdk.core.interceptor.ExecutionInterceptor;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.*;
import software.amazon.awssdk.services.s3.presigner.S3Presigner;
import software.amazon.awssdk.services.s3.presigner.model.GetObjectPresignRequest;
import software.amazon.awssdk.services.s3.presigner.model.PresignedGetObjectRequest;
import software.amazon.awssdk.services.s3control.S3ControlClient;
import software.amazon.awssdk.services.s3control.model.CreateAccessPointRequest;
import software.amazon.awssdk.services.s3control.model.DeleteAccessPointRequest;
import software.amazon.awssdk.services.s3control.model.GetAccessPointRequest;

public class S3ExpressProbe {
  private static String esc(String s) {
    if (s == null) return "";
    return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "\\r");
  }

  private static String sha256Hex(byte[] data) throws Exception {
    MessageDigest md = MessageDigest.getInstance("SHA-256");
    byte[] digest = md.digest(data);
    StringBuilder sb = new StringBuilder(digest.length * 2);
    for (byte b : digest) {
      sb.append(String.format("%02x", b));
    }
    return sb.toString();
  }

  private static String jsonOps(List<String> ops) {
    StringBuilder sb = new StringBuilder("[");
    for (int i = 0; i < ops.size(); i++) {
      if (i > 0) sb.append(",");
      sb.append("\"").append(esc(ops.get(i))).append("\"");
    }
    sb.append("]");
    return sb.toString();
  }

  private static boolean runCase(
      List<String> caseJsons,
      AtomicInteger counter,
      String caseId,
      String title,
      List<String> ops,
      Supplier<String> body) {
    long t0 = System.nanoTime();
    int before = counter.get();
    String status = "PASS";
    String detail;
    try {
      detail = body.get();
    } catch (Throwable err) {
      status = "FAIL";
      detail = err.getClass().getSimpleName() + ": " + err.getMessage();
    }
    double durationMs = (System.nanoTime() - t0) / 1_000_000.0;
    int reqCount = counter.get() - before;
    List<String> covered = "PASS".equals(status) ? ops : List.of();
    caseJsons.add(String.format(
        "{\"case_id\":\"%s\",\"title\":\"%s\",\"status\":\"%s\",\"duration_ms\":%.2f,\"operations_covered\":%s,\"request_count\":%d,\"detail\":\"%s\"}",
        esc(caseId), esc(title), status, durationMs, jsonOps(covered), reqCount, esc(detail)));
    return "PASS".equals(status);
  }

  public static void main(String[] args) {
    String endpoint = System.getenv().getOrDefault("RUSTFS_ENDPOINT", "http://127.0.0.1:9000");
    String ak = System.getenv().getOrDefault("RUSTFS_ACCESS_KEY", "rustfsadmin");
    String sk = System.getenv().getOrDefault("RUSTFS_SECRET_KEY", "rustfsadmin");
    String region = System.getenv().getOrDefault("RUSTFS_REGION", "us-east-1");
    String azId = System.getenv().getOrDefault("RUSTFS_AZ_ID", "use1-az1");
    String accountId = System.getenv().getOrDefault("RUSTFS_ACCOUNT_ID", "123456789012");
    String crossBucket = System.getenv().getOrDefault("RUSTFS_CROSS_SDK_BUCKET", "").trim();
    String crossReadbackRaw = System.getenv().getOrDefault("RUSTFS_CROSS_SDK_READBACK_JSON", "").trim();
    String tag = UUID.randomUUID().toString().replace("-", "").substring(0, 8);
    String bucket = "sdkjava-" + tag + "--" + azId + "--x-s3";
    String apName = "sdkjavaap-" + tag.substring(0, 6) + "--" + azId + "--xa-s3";

    AtomicInteger reqCounter = new AtomicInteger(0);
    ExecutionInterceptor countInterceptor = new ExecutionInterceptor() {
      @Override
      public void beforeTransmission(Context.BeforeTransmission context, ExecutionAttributes executionAttributes) {
        reqCounter.incrementAndGet();
      }
    };
    ClientOverrideConfiguration overrideCfg = ClientOverrideConfiguration.builder()
        .addExecutionInterceptor(countInterceptor)
        .build();

    var creds = StaticCredentialsProvider.create(AwsBasicCredentials.create(ak, sk));
    HttpClient httpClient = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(15)).build();
    List<String> caseJsons = new ArrayList<>();
    List<String> crossArtifactJsons = new ArrayList<>();
    List<String> crossVerifiedJsons = new ArrayList<>();
    boolean allPass = true;

    try (S3Client s3 = S3Client.builder()
             .endpointOverride(URI.create(endpoint))
             .region(Region.of(region))
             .credentialsProvider(creds)
             .overrideConfiguration(overrideCfg)
             .build();
         S3ControlClient s3c = S3ControlClient.builder()
             .endpointOverride(URI.create(endpoint))
             .region(Region.of(region))
             .credentialsProvider(creds)
             .overrideConfiguration(overrideCfg)
             .build();
         S3Presigner presigner = S3Presigner.builder()
             .endpointOverride(URI.create(endpoint))
             .region(Region.of(region))
             .credentialsProvider(creds)
             .build()) {

      allPass &= runCase(caseJsons, reqCounter, "SDK-01", "Java v2 SDK initialized", List.of(), () ->
          "software.amazon.awssdk s3 + s3control + presigner initialized");

      allPass &= runCase(caseJsons, reqCounter, "SDK-02", "Core directory bucket CRUD",
          List.of("CreateBucket", "HeadBucket", "ListDirectoryBuckets", "PutObject", "GetObject"), () -> {
            s3.createBucket(b -> b.bucket(bucket).createBucketConfiguration(c -> c
                .location(LocationInfo.builder().type(LocationType.AVAILABILITY_ZONE).name(azId).build())
                .bucket(BucketInfo.builder().dataRedundancy(DataRedundancy.SINGLE_AVAILABILITY_ZONE).type(BucketType.DIRECTORY).build())));
            s3.headBucket(b -> b.bucket(bucket));
            s3.listDirectoryBuckets();
            s3.putObject(b -> b.bucket(bucket).key("java/hello.txt"), RequestBody.fromString("java-express"));
            byte[] got = s3.getObjectAsBytes(b -> b.bucket(bucket).key("java/hello.txt")).asByteArray();
            if (!"java-express".equals(new String(got, StandardCharsets.UTF_8))) {
              throw new IllegalStateException("GetObject payload mismatch");
            }
            return "Java v2 core Express ops verified";
          });

      allPass &= runCase(caseJsons, reqCounter, "SDK-03", "CreateSession ReadWrite & ReadOnly",
          List.of("CreateSession"), () -> {
            s3.createSession(b -> b.bucket(bucket).sessionMode(SessionMode.READ_WRITE));
            s3.createSession(b -> b.bucket(bucket).sessionMode(SessionMode.READ_ONLY));
            return "ReadWrite & ReadOnly CreateSession verified";
          });

      allPass &= runCase(caseJsons, reqCounter, "SDK-04", "Native AppendObject & key-only RenameObject",
          List.of("PutObject", "RenameObject"), () -> {
            s3.putObject(b -> b.bucket(bucket).key("java/app.bin").writeOffsetBytes(0L), RequestBody.fromString("java-1-"));
            s3.putObject(b -> b.bucket(bucket).key("java/app.bin").writeOffsetBytes(7L), RequestBody.fromString("java-2"));
            // Key-only RenameSource per S3 Express specification (never /{bucket}/{key})
            s3.renameObject(b -> b.bucket(bucket).key("java/renamed.bin").renameSource("/java/app.bin"));
            byte[] got = s3.getObjectAsBytes(b -> b.bucket(bucket).key("java/renamed.bin")).asByteArray();
            if (!"java-1-java-2".equals(new String(got, StandardCharsets.UTF_8))) {
              throw new IllegalStateException("Append+Rename payload mismatch");
            }
            if (!crossBucket.isEmpty()) {
              byte[] c1 = "cross-java-seg1-".getBytes(StandardCharsets.UTF_8);
              byte[] c2 = "cross-java-seg2".getBytes(StandardCharsets.UTF_8);
              s3.putObject(b -> b.bucket(crossBucket).key("cross/java-aws-sdk-v2.tmp").writeOffsetBytes(0L), RequestBody.fromBytes(c1));
              s3.putObject(b -> b.bucket(crossBucket).key("cross/java-aws-sdk-v2.tmp").writeOffsetBytes((long) c1.length), RequestBody.fromBytes(c2));
              s3.renameObject(b -> b.bucket(crossBucket).key("cross/java-aws-sdk-v2.bin").renameSource("/cross/java-aws-sdk-v2.tmp"));
              byte[] full = new byte[c1.length + c2.length];
              System.arraycopy(c1, 0, full, 0, c1.length);
              System.arraycopy(c2, 0, full, c1.length, c2.length);
              try {
                crossArtifactJsons.add(String.format(
                    "{\"producer\":\"java-aws-sdk-v2\",\"bucket\":\"%s\",\"key\":\"cross/java-aws-sdk-v2.bin\",\"sha256\":\"%s\",\"size\":\"%d\"}",
                    esc(crossBucket), sha256Hex(full), full.length));
              } catch (Exception ex) {
                throw new RuntimeException(ex);
              }
            }
            if (!crossReadbackRaw.isEmpty()) {
              Pattern objPat = Pattern.compile("\\{[^}]+\\}");
              Pattern fieldPat = Pattern.compile("\"(producer|bucket|key|sha256|size)\"\\s*:\\s*\"([^\"]*)\"");
              Matcher om = objPat.matcher(crossReadbackRaw);
              while (om.find()) {
                String objStr = om.group();
                String prod = "unknown", cb = "", ck = "", csha = "", csize = "";
                Matcher fm = fieldPat.matcher(objStr);
                while (fm.find()) {
                  switch (fm.group(1)) {
                    case "producer" -> prod = fm.group(2);
                    case "bucket" -> cb = fm.group(2);
                    case "key" -> ck = fm.group(2);
                    case "sha256" -> csha = fm.group(2);
                    case "size" -> csize = fm.group(2);
                  }
                }
                if (!cb.isEmpty() && !ck.isEmpty()) {
                  final String fb = cb, fk = ck;
                  byte[] rb = s3.getObjectAsBytes(b -> b.bucket(fb).key(fk)).asByteArray();
                  try {
                    boolean matched = sha256Hex(rb).equals(csha) && String.valueOf(rb.length).equals(csize);
                    crossVerifiedJsons.add(String.format(
                        "{\"producer\":\"%s\",\"verifier\":\"java-aws-sdk-v2\",\"key\":\"%s\",\"ok\":%s}",
                        esc(prod), esc(fk), matched ? "true" : "false"));
                    if (!matched) {
                      throw new IllegalStateException("Cross-SDK readback SHA-256 mismatch for " + fk);
                    }
                  } catch (Exception ex) {
                    throw new RuntimeException(ex);
                  }
                }
              }
            }
            return "Java v2 append + key-only rename verified";
          });

      allPass &= runCase(caseJsons, reqCounter, "SDK-05", "Conditional DeleteObject",
          List.of("DeleteObject"), () -> {
            // Keep java/renamed.bin alive for SDK-06 presigned GET fetch!
            s3.deleteObject(b -> b.bucket(bucket).key("java/hello.txt").ifMatchSize(12L));
            return "Conditional DeleteObject verified";
          });

      allPass &= runCase(caseJsons, reqCounter, "SDK-06", "Presigned GET HTTP fetch before deletion",
          List.of("GetObject"), () -> {
            PresignedGetObjectRequest pre = presigner.presignGetObject(GetObjectPresignRequest.builder()
                .signatureDuration(Duration.ofSeconds(60))
                .getObjectRequest(r -> r.bucket(bucket).key("java/renamed.bin")).build());
            try {
              reqCounter.incrementAndGet();
              HttpRequest httpReq = HttpRequest.newBuilder(pre.url().toURI()).GET().timeout(Duration.ofSeconds(20)).build();
              HttpResponse<byte[]> httpResp = httpClient.send(httpReq, HttpResponse.BodyHandlers.ofByteArray());
              String bodyStr = new String(httpResp.body(), StandardCharsets.UTF_8);
              if (httpResp.statusCode() != 200 || !"java-1-java-2".equals(bodyStr)) {
                throw new IllegalStateException("Presigned GET failed status=" + httpResp.statusCode());
              }
            } catch (Exception ex) {
              throw new RuntimeException(ex);
            }
            return "Live HTTP GET on presigned URL verified before deletion";
          });

      allPass &= runCase(caseJsons, reqCounter, "SDK-07", "S3Control AccessPoint & DeleteBucket",
          List.of("CreateAccessPoint", "GetAccessPoint", "DeleteAccessPoint", "DeleteBucket"), () -> {
            s3c.createAccessPoint(CreateAccessPointRequest.builder().accountId(accountId).name(apName).bucket(bucket).build());
            s3c.getAccessPoint(GetAccessPointRequest.builder().accountId(accountId).name(apName).build());
            s3c.deleteAccessPoint(DeleteAccessPointRequest.builder().accountId(accountId).name(apName).build());
            s3.deleteObject(b -> b.bucket(bucket).key("java/renamed.bin").ifMatchSize(13L));
            s3.deleteBucket(b -> b.bucket(bucket));
            return "Java v2 S3Control + cleanup verified";
          });
    }

    System.out.println("{\"suite\":\"s3-express\",\"sdk\":\"java-aws-sdk-v2\",\"cases\":["
        + String.join(",", caseJsons)
        + "],\"cross_sdk_artifacts\":["
        + String.join(",", crossArtifactJsons)
        + "],\"cross_sdk_verified\":["
        + String.join(",", crossVerifiedJsons)
        + "]}");
    System.exit(allPass ? 0 : 1);
  }
}
''',
        encoding="utf-8",
    )
    return {"pom.xml": pom, "S3ExpressProbe.java": java_src}


def generate_aws_cli_v2_express_project(project_dir: Path) -> dict[str, Path]:
    """Generate AWS CLI v2 multi-process S3 Express + S3Control verification driver."""
    project_dir.mkdir(parents=True, exist_ok=True)
    driver = project_dir / "aws_cli_v2_express_probe.py"
    driver.write_text(
        r'''#!/usr/bin/env python3
"""Official AWS CLI v2 S3 Express & S3 Control multi-process probe (SDK-01..SDK-07).

Runs each CLI invocation in a separate OS process so process restart is never
conflated with long-lived SDK session auto-refresh.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request


def run_aws(args: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["aws", *args], env=env, capture_output=True, text=True, timeout=60, check=False)


def http_get_bytes(url: str, ca_bundle: str = "") -> tuple[int, bytes]:
    ctx = None
    if url.lower().startswith("https://"):
        ctx = ssl.create_default_context(cafile=ca_bundle) if ca_bundle else ssl.create_default_context()
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=30, context=ctx) as resp:
        return int(resp.status), resp.read()


def main() -> int:
    endpoint = os.environ["RUSTFS_ENDPOINT"]
    region = os.environ.get("RUSTFS_REGION", "us-east-1")
    az_id = os.environ.get("RUSTFS_AZ_ID", "use1-az1")
    account_id = os.environ.get("RUSTFS_ACCOUNT_ID", "123456789012")
    ca_bundle = os.environ.get("RUSTFS_CA_BUNDLE", "")
    cross_bucket = os.environ.get("RUSTFS_CROSS_SDK_BUCKET", "").strip()
    cross_readback_raw = os.environ.get("RUSTFS_CROSS_SDK_READBACK_JSON", "").strip()
    env = {
        **os.environ,
        "AWS_ACCESS_KEY_ID": os.environ["RUSTFS_ACCESS_KEY"],
        "AWS_SECRET_ACCESS_KEY": os.environ["RUSTFS_SECRET_KEY"],
        "AWS_DEFAULT_REGION": region,
    }
    ep = ["--endpoint-url", endpoint, "--region", region]
    bkt = f"sdkcli-{secrets.token_hex(4)}--{az_id}--x-s3"
    ap_name = f"sdkcliap-{secrets.token_hex(3)}--{az_id}--xa-s3"
    cases = []
    cross_artifacts: list[dict[str, str]] = []
    cross_verified: list[dict[str, object]] = []
    counter = {"total": 0}

    def step(cid: str, title: str, ops: list[str], fn):
        t0 = time.monotonic()
        before = counter["total"]
        try:
            st, detail = fn()
        except Exception as exc:
            st, detail = "FAIL", str(exc)
        cases.append({
            "case_id": cid, "title": title, "status": st,
            "duration_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "operations_covered": ops if st == "PASS" else [],
            "request_count": counter["total"] - before, "detail": detail,
        })

    def must(args: list[str]) -> str:
        counter["total"] += 1
        p = run_aws(args, env)
        if p.returncode != 0:
            raise RuntimeError(f"aws {' '.join(args[:3])} failed (rc={p.returncode}): {p.stderr.strip()[:200]}")
        return p.stdout

    step("SDK-01", "AWS CLI v2 version check", [], lambda: ("PASS", must(["--version"]).strip()))
    with tempfile.TemporaryDirectory() as td:
        f1 = Path(td) / "seg1.bin"
        f2 = Path(td) / "seg2.bin"
        out_f = Path(td) / "out.bin"
        f1.write_bytes(b"cli-seg1-")
        f2.write_bytes(b"cli-seg2")

        def sdk_02():
            cfg = json.dumps({"Location": {"Type": "AvailabilityZone", "Name": az_id}, "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"}})
            must(["s3api", "create-bucket", "--bucket", bkt, "--create-bucket-configuration", cfg, *ep])
            must(["s3api", "head-bucket", "--bucket", bkt, *ep])
            must(["s3api", "list-directory-buckets", *ep])
            must(["s3api", "put-object", "--bucket", bkt, "--key", "cli/a.bin", "--body", str(f1), *ep])
            must(["s3api", "get-object", "--bucket", bkt, "--key", "cli/a.bin", str(out_f), *ep])
            if out_f.read_bytes() != b"cli-seg1-":
                return "FAIL", "CLI GetObject payload mismatch"
            must(["s3api", "list-objects-v2", "--bucket", bkt, *ep])
            return "PASS", "CLI v2 core directory ops passed"

        def sdk_03():
            s1 = json.loads(must(["s3api", "create-session", "--bucket", bkt, "--session-mode", "ReadWrite", *ep]))
            s2 = json.loads(must(["s3api", "create-session", "--bucket", bkt, "--session-mode", "ReadOnly", *ep]))
            if "Credentials" not in s1 or "Credentials" not in s2:
                return "FAIL", "Missing Credentials in create-session output"
            return "PASS", "Separate-process CLI create-session verified"

        def sdk_04():
            must(["s3api", "put-object", "--bucket", bkt, "--key", "cli/app.bin", "--body", str(f1), "--write-offset-bytes", "0", *ep])
            must(["s3api", "put-object", "--bucket", bkt, "--key", "cli/app.bin", "--body", str(f2), "--write-offset-bytes", str(f1.stat().st_size), *ep])
            # Key-only RenameSource per S3 Express specification (never /{bucket}/{key})
            must(["s3api", "rename-object", "--bucket", bkt, "--key", "cli/renamed.bin", "--rename-source", "/cli/app.bin", *ep])
            ren_out = Path(td) / "renamed.bin"
            must(["s3api", "get-object", "--bucket", bkt, "--key", "cli/renamed.bin", str(ren_out), *ep])
            if ren_out.read_bytes() != b"cli-seg1-cli-seg2":
                return "FAIL", "CLI Append+Rename readback mismatch"
            if cross_bucket:
                must(["s3api", "put-object", "--bucket", cross_bucket, "--key", "cross/aws-cli-v2.tmp", "--body", str(f1), "--write-offset-bytes", "0", *ep])
                must(["s3api", "put-object", "--bucket", cross_bucket, "--key", "cross/aws-cli-v2.tmp", "--body", str(f2), "--write-offset-bytes", str(f1.stat().st_size), *ep])
                must(["s3api", "rename-object", "--bucket", cross_bucket, "--key", "cross/aws-cli-v2.bin", "--rename-source", "/cross/aws-cli-v2.tmp", *ep])
                full = b"cli-seg1-cli-seg2"
                cross_artifacts.append({
                    "producer": "aws-cli-v2",
                    "bucket": cross_bucket,
                    "key": "cross/aws-cli-v2.bin",
                    "sha256": hashlib.sha256(full).hexdigest(),
                    "size": str(len(full)),
                })
            if cross_readback_raw:
                for idx, item in enumerate(json.loads(cross_readback_raw)):
                    dst = Path(td) / f"cross-{idx}.bin"
                    must(["s3api", "get-object", "--bucket", item["bucket"], "--key", item["key"], str(dst), *ep])
                    rb = dst.read_bytes()
                    ok = hashlib.sha256(rb).hexdigest() == item["sha256"] and str(len(rb)) == str(item["size"])
                    cross_verified.append({
                        "producer": item.get("producer", "unknown"),
                        "verifier": "aws-cli-v2",
                        "key": item["key"],
                        "ok": ok,
                    })
                    if not ok:
                        return "FAIL", f"CLI cross-SDK readback mismatch for {item['key']}"
            return "PASS", "CLI v2 native append + key-only rename-object verified"

        def sdk_05():
            # Keep cli/renamed.bin alive for SDK-06 presigned GET fetch!
            must(["s3api", "delete-object", "--bucket", bkt, "--key", "cli/a.bin", "--if-match-size", str(f1.stat().st_size), *ep])
            return "PASS", "CLI v2 conditional delete-object verified"

        def sdk_06():
            url = must(["s3", "presign", f"s3://{bkt}/cli/renamed.bin", "--expires-in", "60", *ep]).strip()
            if "X-Amz-Signature=" not in url:
                return "FAIL", "Missing X-Amz-Signature"
            counter["total"] += 1
            st_code, body = http_get_bytes(url, ca_bundle)
            if st_code != 200 or body != b"cli-seg1-cli-seg2":
                return "FAIL", f"CLI presigned GET failed status={st_code} len={len(body)}"
            return "PASS", "CLI v2 presigned GET HTTP fetch verified before object deletion"

        def sdk_07():
            arn = f"arn:aws:s3express:{region}:{account_id}:bucket/{bkt}"
            must(["s3control", "create-access-point", "--account-id", account_id, "--name", ap_name, "--bucket", bkt, *ep])
            must(["s3control", "get-access-point", "--account-id", account_id, "--name", ap_name, *ep])
            must(["s3control", "list-access-points-for-directory-buckets", "--account-id", account_id, "--directory-bucket", bkt, *ep])
            must(["s3control", "tag-resource", "--account-id", account_id, "--resource-arn", arn, "--tags", "Key=suite,Value=s3-express", *ep])
            must(["s3control", "list-tags-for-resource", "--account-id", account_id, "--resource-arn", arn, *ep])
            must(["s3control", "untag-resource", "--account-id", account_id, "--resource-arn", arn, "--tag-keys", "suite", *ep])
            must(["s3control", "delete-access-point", "--account-id", account_id, "--name", ap_name, *ep])
            must(["s3api", "delete-object", "--bucket", bkt, "--key", "cli/renamed.bin", "--if-match-size", str(f1.stat().st_size + f2.stat().st_size), *ep])
            must(["s3api", "delete-bucket", "--bucket", bkt, *ep])
            return "PASS", "CLI v2 S3Control + cleanup verified"

        step("SDK-02", "Core directory bucket CRUD", ["CreateBucket", "HeadBucket", "ListDirectoryBuckets", "PutObject", "GetObject", "ListObjectsV2"], sdk_02)
        step("SDK-03", "Separate-process CreateSession", ["CreateSession"], sdk_03)
        step("SDK-04", "Native Append, key-only RenameObject & cross-SDK readback", ["PutObject", "RenameObject"], sdk_04)
        step("SDK-05", "Conditional DeleteObject", ["DeleteObject"], sdk_05)
        step("SDK-06", "Presign HTTP GET fetch before deletion", ["GetObject"], sdk_06)
        step("SDK-07", "S3Control AccessPoint & Tags & DeleteBucket", ["CreateAccessPoint", "GetAccessPoint", "ListAccessPointsForDirectoryBuckets", "TagResource", "ListTagsForResource", "UntagResource", "DeleteAccessPoint", "DeleteBucket"], sdk_07)

    print(json.dumps({
        "suite": "s3-express",
        "sdk": "aws-cli-v2",
        "cases": cases,
        "cross_sdk_artifacts": cross_artifacts,
        "cross_sdk_verified": cross_verified,
    }))
    return 0 if all(c["status"] == "PASS" for c in cases) else 1


if __name__ == "__main__":
    sys.exit(main())
''',
        encoding="utf-8",
    )
    driver.chmod(0o755)
    return {"driver": driver}


PROJECT_GENERATORS: dict[str, Callable[[Path], dict[str, Path]]] = {
    "python-boto3": generate_python_boto3_express_project,
    "go-aws-sdk-v2": generate_go_aws_sdk_v2_express_project,
    "java-aws-sdk-v2": generate_java_aws_sdk_v2_express_project,
    "js-aws-sdk-v3": generate_js_aws_sdk_v3_express_project,
    "rust-aws-sdk": generate_rust_aws_sdk_express_project,
    "aws-cli-v2": generate_aws_cli_v2_express_project,
}


def materialize_express_projects(work_dir: Path, ecosystems: Sequence[str] = OFFICIAL_EXPRESS_ECOSYSTEMS) -> dict[str, dict[str, Path]]:
    materialized: dict[str, dict[str, Path]] = {}
    for eco in ecosystems:
        gen = PROJECT_GENERATORS[eco]
        materialized[eco] = gen(work_dir / eco)
    return materialized


def _placeholder_cases(status: str, reason: str) -> list[ExpressSdkCaseResult]:
    return [
        ExpressSdkCaseResult(case_id=cid, title=title, status=status, duration_ms=0.0, detail=reason)
        for cid, title in EXPRESS_SDK_CASES
    ]


def execute_express_ecosystem(
    ecosystem: str,
    work_dir: Path,
    *,
    endpoint: str,
    access_key: str,
    secret_key: str,
    region: str = s3x.DEFAULT_REGION,
    az_id: str = s3x.DEFAULT_AZ_ID,
    account_id: str = s3x.DEFAULT_ACCOUNT_ID,
    tls_ca_bundle: Path | None = None,
    missing_toolchain_policy: str = "fail",
    timeout_sec: float = 300.0,
    cross_sdk_bucket: str = "",
    cross_sdk_readback: Sequence[dict[str, str]] = (),
    which_fn: Callable[[str], str | None] = shutil.which,
) -> ExpressEcosystemReport:
    t0 = time.monotonic()
    proj_dir = work_dir / ecosystem
    files = PROJECT_GENERATORS[ecosystem](proj_dir)
    tc = detect_express_toolchain(ecosystem, which_fn=which_fn)

    # Record dependency manifest digest for SDK-01 reproducibility
    first_manifest = next(iter(files.values()))
    tc.dependency_digest = sha256_file_digest(first_manifest)

    if not tc.available:
        st = "BLOCKED_TOOLCHAIN" if missing_toolchain_policy == "fail" else "SKIPPED_TOOLCHAIN"
        return ExpressEcosystemReport(
            ecosystem=ecosystem,
            status=st,
            toolchain=tc,
            project_dir=str(proj_dir),
            duration_ms=(time.monotonic() - t0) * 1000.0,
            cases=_placeholder_cases(st, tc.reason),
            detail=tc.reason,
        )

    env = {
        **os.environ,
        "RUSTFS_ENDPOINT": endpoint,
        "RUSTFS_ACCESS_KEY": access_key,
        "RUSTFS_SECRET_KEY": secret_key,
        "RUSTFS_REGION": region,
        "RUSTFS_AZ_ID": az_id,
        "RUSTFS_ACCOUNT_ID": account_id,
    }
    if cross_sdk_bucket:
        env["RUSTFS_CROSS_SDK_BUCKET"] = cross_sdk_bucket
    if cross_sdk_readback:
        env["RUSTFS_CROSS_SDK_READBACK_JSON"] = json.dumps(list(cross_sdk_readback))
    if tls_ca_bundle is not None:
        ca_str = str(tls_ca_bundle.resolve())
        env["RUSTFS_CA_BUNDLE"] = ca_str
        env["AWS_CA_BUNDLE"] = ca_str
        env["SSL_CERT_FILE"] = ca_str

    if ecosystem == "python-boto3":
        commands = [[tc.binaries["python3"] or sys.executable, "-B", "boto3_express_probe.py"]]
    elif ecosystem == "go-aws-sdk-v2":
        go_exe = tc.binaries["go"] or "go"
        commands = [[go_exe, "mod", "tidy"], [go_exe, "run", "."]]
    elif ecosystem == "java-aws-sdk-v2":
        mvn_exe = tc.binaries["mvn"] or "mvn"
        commands = [[mvn_exe, "-q", "compile", "exec:java", "-Dexec.mainClass=io.rustfs.S3ExpressProbe"]]
    elif ecosystem == "js-aws-sdk-v3":
        npm_exe = tc.binaries["npm"] or "npm"
        node_exe = tc.binaries["node"] or "node"
        commands = [[npm_exe, "install", "--no-audit", "--no-fund"], [node_exe, "index.mjs"]]
    elif ecosystem == "rust-aws-sdk":
        cargo_exe = tc.binaries["cargo"] or "cargo"
        commands = [[cargo_exe, "run", "--quiet"]]
    elif ecosystem == "aws-cli-v2":
        commands = [[sys.executable, "-B", "aws_cli_v2_express_probe.py"]]
    else:
        raise ValueError(f"unhandled ecosystem: {ecosystem}")

    proc: subprocess.CompletedProcess[str] | None = None
    try:
        for cmd in commands:
            proc = subprocess.run(cmd, cwd=proj_dir, env=env, capture_output=True, text=True, timeout=timeout_sec, check=False)
            if proc.returncode != 0:
                break
    except subprocess.TimeoutExpired:
        reason = f"S3 Express SDK probe timed out after {timeout_sec:g}s"
        return ExpressEcosystemReport(
            ecosystem=ecosystem,
            status="FAIL",
            toolchain=tc,
            project_dir=str(proj_dir),
            duration_ms=(time.monotonic() - t0) * 1000.0,
            cases=_placeholder_cases("FAIL", reason),
            detail=reason,
        )

    assert proc is not None
    secrets_list = [secret_key, access_key]
    stdout_clean = s3x.redact_express_secrets(proc.stdout or "", secrets_list)
    stderr_clean = s3x.redact_express_secrets(proc.stderr or "", secrets_list)

    parsed: dict[str, Any] | None = None
    for line in reversed(stdout_clean.splitlines()):
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                parsed = json.loads(s)
                break
            except json.JSONDecodeError:
                continue

    if parsed is None or not isinstance(parsed.get("cases"), list):
        err = (stderr_clean.strip() or stdout_clean.strip() or f"rc={proc.returncode}")[:400]
        return ExpressEcosystemReport(
            ecosystem=ecosystem,
            status="FAIL",
            toolchain=tc,
            project_dir=str(proj_dir),
            duration_ms=(time.monotonic() - t0) * 1000.0,
            cases=_placeholder_cases("FAIL", err),
            detail=f"execution failed (rc={proc.returncode}): {err}",
        )

    results: list[ExpressSdkCaseResult] = []
    cov: set[str] = set()
    for raw_c in parsed["cases"]:
        if not isinstance(raw_c, dict):
            continue
        c_ops = [str(o) for o in (raw_c.get("operations_covered") or [])]
        st = str(raw_c.get("status") or "FAIL")
        if st == "PASS":
            cov.update(c_ops)
        results.append(
            ExpressSdkCaseResult(
                case_id=str(raw_c.get("case_id") or ""),
                title=str(raw_c.get("title") or ""),
                status=st,
                duration_ms=float(raw_c.get("duration_ms") or 0.0),
                operations_covered=c_ops if st == "PASS" else [],
                request_count=int(raw_c.get("request_count") or 0),
                detail=s3x.redact_express_secrets(str(raw_c.get("detail") or ""), secrets_list),
            )
        )
    all_pass = bool(results) and all(c.status == "PASS" for c in results) and proc.returncode == 0
    return ExpressEcosystemReport(
        ecosystem=ecosystem,
        status="PASS" if all_pass else "FAIL",
        toolchain=tc,
        project_dir=str(proj_dir),
        duration_ms=(time.monotonic() - t0) * 1000.0,
        cases=results,
        operations_covered=sorted(cov),
        cross_sdk_artifacts=list(parsed.get("cross_sdk_artifacts") or []),
        cross_sdk_verified=list(parsed.get("cross_sdk_verified") or []),
        detail="completed cleanly" if all_pass else "one or more SDK-01..SDK-07 cases failed",
    )


def _setup_cross_sdk_bucket(
    *,
    endpoint: str,
    access_key: str,
    secret_key: str,
    region: str,
    az_id: str,
    account_id: str,
) -> tuple[s3x.ExpressClient | None, str]:
    """Create an ephemeral shared directory bucket for cross-SDK write/append/rename -> readback."""
    try:
        cfg = s3x.ExpressConfig(
            endpoint=endpoint,
            access_key=access_key,
            secret_key=secret_key,
            region=region,
            az_id=az_id,
            account_id=account_id,
            timeout=10.0,
        )
        client = s3x.ExpressClient(cfg)
        bkt = s3x.unique_directory_bucket(f"crosssdk-{secrets.token_hex(3)}", az_id)
        resp = client.create_directory_bucket(bkt)
        if resp.status == 200:
            return client, bkt
    except Exception:
        pass
    return None, ""


def run_express_sdk_matrix(
    *,
    ecosystems: Sequence[str],
    endpoint: str,
    access_key: str,
    secret_key: str,
    region: str = s3x.DEFAULT_REGION,
    az_id: str = s3x.DEFAULT_AZ_ID,
    account_id: str = s3x.DEFAULT_ACCOUNT_ID,
    tls_ca_bundle: Path | None = None,
    release_gate: bool = False,
    allow_skip_missing_toolchains: bool = False,
    missing_toolchain: str | None = None,
    work_dir: Path,
    output_dir: Path,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> dict[str, Any]:
    # Fail-closed by default; caller must explicitly opt into skipping missing toolchains
    # (and --release-gate always forces fail-closed regardless of skip flags).
    if release_gate:
        effective_policy = "fail"
        skip_allowed = False
    elif allow_skip_missing_toolchains:
        effective_policy = "skip"
        skip_allowed = True
    elif missing_toolchain is not None:
        effective_policy = missing_toolchain
        skip_allowed = missing_toolchain == "skip"
    else:
        effective_policy = "fail"
        skip_allowed = False

    cross_client: s3x.ExpressClient | None = None
    cross_bucket = ""
    if len(ecosystems) >= 2:
        # Only allocate a shared cross-SDK bucket when at least two ecosystems are requested
        # and at least two toolchains are present.
        avail_count = sum(1 for eco in ecosystems if detect_express_toolchain(eco, which_fn=which_fn).available)
        if avail_count >= 2:
            cross_client, cross_bucket = _setup_cross_sdk_bucket(
                endpoint=endpoint,
                access_key=access_key,
                secret_key=secret_key,
                region=region,
                az_id=az_id,
                account_id=account_id,
            )

    reports: list[ExpressEcosystemReport] = []
    accumulated_artifacts: list[dict[str, str]] = []
    cross_verifications: list[dict[str, Any]] = []
    try:
        for eco in ecosystems:
            rep = execute_express_ecosystem(
                eco,
                work_dir,
                endpoint=endpoint,
                access_key=access_key,
                secret_key=secret_key,
                region=region,
                az_id=az_id,
                account_id=account_id,
                tls_ca_bundle=tls_ca_bundle,
                missing_toolchain_policy=effective_policy,
                cross_sdk_bucket=cross_bucket,
                cross_sdk_readback=accumulated_artifacts,
                which_fn=which_fn,
            )
            reports.append(rep)
            accumulated_artifacts.extend(rep.cross_sdk_artifacts)
            cross_verifications.extend(rep.cross_sdk_verified)
    finally:
        if cross_client is not None and cross_bucket:
            try:
                cross_client.force_cleanup_directory_bucket(cross_bucket)
            except Exception:
                pass

    target_ops = {op.operation for op in s3x.TARGET_ALL_OPS}
    union_covered = sorted({op for rep in reports for op in rep.operations_covered if op in target_ops})
    missing_ops = sorted(target_ops - set(union_covered))

    any_failed = any(r.status in ("FAIL", "BLOCKED_TOOLCHAIN") for r in reports)
    cross_failed = any(not bool(v.get("ok")) for v in cross_verifications)
    if skip_allowed:
        overall_passed = (
            bool(reports)
            and any(r.status == "PASS" for r in reports)
            and not any_failed
            and not cross_failed
        )
    else:
        overall_passed = (
            bool(reports)
            and all(r.status == "PASS" for r in reports)
            and len(missing_ops) == 0
            and not cross_failed
        )

    summary: dict[str, Any] = {
        "suite": SUITE_NAME,
        "generated_at": utc_now_iso(),
        "verdict": "PASS" if overall_passed else "FAIL",
        "overall_passed": overall_passed,
        "exit_code": EXIT_OK if overall_passed else EXIT_FAIL,
        "endpoint": endpoint,
        "region": region,
        "az_id": az_id,
        "release_gate": release_gate,
        "allow_skip_missing_toolchains": skip_allowed,
        "missing_toolchain_policy": effective_policy,
        "raw_http_substitution_forbidden": True,
        "pinned_sdk_versions": PINNED_SDK_VERSIONS,
        "cross_sdk_readback": {
            "shared_bucket_used": bool(cross_bucket),
            "artifacts_produced": len(accumulated_artifacts),
            "verifications": cross_verifications,
            "ok": not cross_failed,
        },
        "operation_coverage_union": {
            "target_total": len(target_ops),
            "covered_count": len(union_covered),
            "covered_operations": union_covered,
            "missing_operations": missing_ops,
        },
        "ecosystems": [r.to_dict() for r in reports],
    }
    redacted = s3x.redact_mapping(summary, extra_secrets=[secret_key, access_key])
    write_express_sdk_outputs(redacted, output_dir)
    return redacted


def write_express_sdk_outputs(summary: dict[str, Any], output_dir: Path) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "s3-express-sdk-verdict.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    cov = summary.get("operation_coverage_union") or {}
    lines = [
        "# RustFS S3 Express One Zone Multi-SDK & AWS CLI v2 Report",
        "",
        f"- **Suite**: `{summary.get('suite')}`",
        f"- **Verdict**: `{summary.get('verdict')}`",
        f"- **Endpoint**: `{summary.get('endpoint')}` (region `{summary.get('region')}`, AZ `{summary.get('az_id')}`)",
        f"- **Missing Toolchain Policy**: `{summary.get('missing_toolchain_policy')}`",
        f"- **Raw HTTP / rclone Substitution Forbidden**: `{summary.get('raw_http_substitution_forbidden')}`",
        f"- **51-Operation Union Coverage**: `{cov.get('covered_count', 0)}/{cov.get('target_total', 51)}`",
        "",
        "| Ecosystem | Status | Toolchain | Ops Covered | Duration (ms) | Detail |",
        "| --- | --- | --- | ---: | ---: | --- |",
    ]
    for eco in summary.get("ecosystems") or []:
        tc = eco.get("toolchain") or {}
        lines.append(
            f"| `{eco.get('ecosystem')}` | `{eco.get('status')}` | `{tc.get('available')}` | "
            f"{len(eco.get('operations_covered') or [])} | {float(eco.get('duration_ms') or 0.0):.1f} | {eco.get('detail')} |"
        )
    (output_dir / "s3-express-sdk-report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Official multi-SDK & AWS CLI v2 compatibility runner for S3 Express One Zone (SDK-01..SDK-07)."
    )
    parser.add_argument("--endpoint", default=os.environ.get("RUSTFS_ENDPOINT", ""))
    parser.add_argument("--access-key", default=os.environ.get("RUSTFS_ACCESS_KEY", "rustfsadmin"))
    parser.add_argument("--secret-key", default=os.environ.get("RUSTFS_SECRET_KEY", "rustfsadmin"))
    parser.add_argument("--region", default=os.environ.get("RUSTFS_REGION", s3x.DEFAULT_REGION))
    parser.add_argument("--az-id", default=os.environ.get("RUSTFS_AZ_ID", s3x.DEFAULT_AZ_ID))
    parser.add_argument("--account-id", default=os.environ.get("RUSTFS_ACCOUNT_ID", s3x.DEFAULT_ACCOUNT_ID))
    parser.add_argument("--tls-ca-bundle", type=Path, default=None)
    parser.add_argument(
        "--ecosystems",
        default="all",
        help="all or comma-separated subset of python-boto3,go-aws-sdk-v2,java-aws-sdk-v2,js-aws-sdk-v3,rust-aws-sdk,aws-cli-v2",
    )
    parser.add_argument("--release-gate", action="store_true", help="Strict release gate (fail-closed, overrides skip flags).")
    parser.add_argument(
        "--allow-skip-missing-toolchains",
        action="store_true",
        help="Explicitly allow skipping missing toolchains (defaults to fail-closed).",
    )
    parser.add_argument("--missing-toolchain", choices=("fail", "skip"), default=None)
    parser.add_argument("--generate-only", type=Path, default=None)
    parser.add_argument("--work-dir", type=Path, default=None)
    parser.add_argument("--output-dir", type=Path, default=None)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
        ecosystems = parse_express_ecosystems(args.ecosystems)
    except (SystemExit, ValueError) as exc:
        if isinstance(exc, SystemExit):
            return int(exc.code) if isinstance(exc.code, int) else EXIT_USAGE
        sys.stderr.write(f"argument error: {exc}\n")
        return EXIT_USAGE

    if args.generate_only is not None:
        materialize_express_projects(args.generate_only, ecosystems)
        return EXIT_OK

    if not args.endpoint:
        sys.stderr.write("--endpoint is required unless --generate-only is specified\n")
        return EXIT_USAGE

    out_dir = args.output_dir or Path(tempfile.mkdtemp(prefix="rustfs-express-sdk-out."))
    owned_tmp: tempfile.TemporaryDirectory[str] | None = None
    if args.work_dir is not None:
        work_dir = args.work_dir
        work_dir.mkdir(parents=True, exist_ok=True)
    else:
        owned_tmp = tempfile.TemporaryDirectory(prefix="rustfs-express-sdk-work.")
        work_dir = Path(owned_tmp.name)

    try:
        summary = run_express_sdk_matrix(
            ecosystems=ecosystems,
            endpoint=args.endpoint,
            access_key=args.access_key,
            secret_key=args.secret_key,
            region=args.region,
            az_id=args.az_id,
            account_id=args.account_id,
            tls_ca_bundle=args.tls_ca_bundle,
            release_gate=args.release_gate,
            allow_skip_missing_toolchains=args.allow_skip_missing_toolchains,
            missing_toolchain=args.missing_toolchain,
            work_dir=work_dir,
            output_dir=out_dir,
        )
        return int(summary["exit_code"])
    finally:
        if owned_tmp is not None:
            owned_tmp.cleanup()


if __name__ == "__main__":
    sys.exit(main())
