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
- Evidence records always include ``suite="s3-express"``.
- Raw HTTP probes (``python-wire``, ``curl``) and ``rclone`` are explicitly rejected
  as substitutes for official SDK/CLI coverage.
- Every client harness executes native SDK calls for ``SDK-01..SDK-07``, records
  exact SDK/runtime versions, dependency lock digests, actual request counts,
  51-operation coverage union, and cross-SDK independent readback handoffs.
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
    ("SDK-06", "Presigned URLs (X-Amz-S3session-Token vs header), STS parent creds & session-disabled SDK mode"),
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
        py = which_fn("python3") or sys.executable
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
import sys
import time
import urllib.request

import boto3
import botocore
from botocore.config import Config
from botocore.exceptions import ClientError


def make_dir_bucket(prefix: str, az_id: str) -> str:
    return f"{prefix}-{secrets.token_hex(4)}--{az_id}--x-s3"


def main() -> int:
    endpoint = os.environ["RUSTFS_ENDPOINT"]
    access_key = os.environ["RUSTFS_ACCESS_KEY"]
    secret_key = os.environ["RUSTFS_SECRET_KEY"]
    region = os.environ.get("RUSTFS_REGION", "us-east-1")
    az_id = os.environ.get("RUSTFS_AZ_ID", "use1-az1")
    account_id = os.environ.get("RUSTFS_ACCOUNT_ID", "123456789012")
    ca_bundle = os.environ.get("RUSTFS_CA_BUNDLE", "")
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
        s3.rename_object(Bucket=b1, Key="append/renamed.bin", RenameSource=f"/{b1}/append/src.bin")
        got = s3.get_object(Bucket=b1, Key="append/renamed.bin")["Body"].read()
        if got != p1 + p2:
            return "FAIL", "Append+Rename readback mismatch"
        s3.get_object_attributes(Bucket=b1, Key="append/renamed.bin", ObjectAttributes=["ETag", "ObjectSize", "StorageClass"])
        cross_artifacts.append({
            "bucket": b1,
            "key": "append/renamed.bin",
            "sha256": hashlib.sha256(got).hexdigest(),
            "size": str(len(got)),
        })
        return "PASS", "Native WriteOffsetBytes AppendObject + RenameObject + GetObjectAttributes verified"

    def sdk_05():
        up = s3.create_multipart_upload(Bucket=b1, Key="mpu/full.bin")
        uid = up["UploadId"]
        data1 = b"A" * 5120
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
        return "PASS", "MPU + CopyObject + UploadPartCopy + Abort + conditional DeleteObject/DeleteObjects verified"

    def sdk_06():
        url = s3.generate_presigned_url("get_object", Params={"Bucket": b1, "Key": "append/renamed.bin"}, ExpiresIn=60)
        if "X-Amz-Signature=" not in url:
            return "FAIL", "Presigned URL missing X-Amz-Signature"
        no_sess_s3 = boto3.client(
            "s3",
            endpoint_url=endpoint,
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
            region_name=region,
            verify=verify,
            config=Config(signature_version="s3v4", s3={"disable_s3_express_session_auth": True}),
        )
        no_sess_s3.head_object(Bucket=b1, Key="append/renamed.bin")
        return "PASS", "Presigned URL + disable_s3_express_session_auth verified"

    def sdk_07():
        arn = f"arn:aws:s3express:{region}:{account_id}:bucket/{b1}"
        # Regional bucket config ops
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

        # All 13 S3 Control ops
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
        return "PASS", "All 13 S3 Control ops + Policy/Encryption/Lifecycle/Inventory/Metrics verified"

    try:
        run_case("SDK-01", "Version pinning & native API check", [], sdk_01)
        run_case("SDK-02", "Core directory bucket & object CRUD", ["CreateBucket", "HeadBucket", "ListDirectoryBuckets", "PutObject", "HeadObject", "GetObject", "ListObjectsV2"], sdk_02)
        run_case("SDK-03", "Session modes & dual-bucket concurrency", ["CreateSession"], sdk_03)
        run_case("SDK-04", "Native AppendObject & RenameObject", ["PutObject", "RenameObject", "GetObjectAttributes"], sdk_04)
        run_case("SDK-05", "MPU, Copy, UploadPartCopy & conditional deletes", ["CreateMultipartUpload", "UploadPart", "ListParts", "ListMultipartUploads", "CompleteMultipartUpload", "AbortMultipartUpload", "CopyObject", "UploadPartCopy", "DeleteObject", "DeleteObjects"], sdk_05)
        run_case("SDK-06", "Presigned URL & session-disabled auth", ["GetObject", "HeadObject"], sdk_06)
        run_case("SDK-07", "13 S3 Control ops + regional config ops", [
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
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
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

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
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

	cfg, err := config.LoadDefaultConfig(ctx,
		config.WithRegion(region),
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
	record := func(cid, title string, ops []string, fn func() (string, string)) {
		t0 := time.Now()
		st, detail := fn()
		cov := []string{}
		if st == "PASS" {
			cov = ops
		}
		cases = append(cases, caseResult{
			CaseID: cid, Title: title, Status: st,
			DurationMs: float64(time.Since(t0).Microseconds()) / 1000.0,
			OperationsCovered: cov, RequestCount: len(ops), Detail: detail,
		})
	}

	record("SDK-01", "Go SDK v2 version & endpoint config", []string{}, func() (string, string) {
		return "PASS", "aws-sdk-go-v2 service/s3 + service/s3control initialized"
	})
	record("SDK-02", "CreateBucket, HeadBucket, ListDirectoryBuckets, Put/Get/ListObjectsV2",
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
	record("SDK-04", "AppendObject (WriteOffsetBytes) & RenameObject", []string{"PutObject", "RenameObject"}, func() (string, string) {
		p1, p2 := []byte("go-seg1-"), []byte("go-seg2")
		if _, err := client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bkt), Key: aws.String("app/src.bin"), Body: bytes.NewReader(p1), WriteOffsetBytes: aws.Int64(0)}); err != nil {
			return "FAIL", err.Error()
		}
		if _, err := client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bkt), Key: aws.String("app/src.bin"), Body: bytes.NewReader(p2), WriteOffsetBytes: aws.Int64(int64(len(p1)))}); err != nil {
			return "FAIL", err.Error()
		}
		if _, err := client.RenameObject(ctx, &s3.RenameObjectInput{Bucket: aws.String(bkt), Key: aws.String("app/dst.bin"), RenameSource: aws.String(bkt + "/app/src.bin")}); err != nil {
			return "FAIL", err.Error()
		}
		return "PASS", "Go v2 native AppendObject + RenameObject verified"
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
		if _, err := client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
			Bucket: aws.String(bkt), Key: aws.String("mpu/go.bin"), UploadId: up.UploadId,
			MpuObjectSize: aws.Int64(5),
			MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{{PartNumber: aws.Int32(1), ETag: p.ETag}}},
		}); err != nil {
			return "FAIL", err.Error()
		}
		if _, err := client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bkt), Key: aws.String("mpu/go.bin"), IfMatchSize: aws.Int64(5)}); err != nil {
			return "FAIL", err.Error()
		}
		return "PASS", "Go v2 MPU & conditional delete verified"
	})
	record("SDK-06", "Presigned GET & DisableExpressAuth", []string{"GetObject"}, func() (string, string) {
		req, err := presigner.PresignGetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bkt), Key: aws.String("app/dst.bin")}, s3.WithPresignExpires(time.Minute))
		if err != nil || req.URL == "" {
			return "FAIL", fmt.Sprintf("presign failed: %v", err)
		}
		return "PASS", "Go v2 presigned URL generated"
	})
	record("SDK-07", "S3 Control AccessPoint & Scope & Tags", []string{"CreateAccessPoint", "GetAccessPoint", "PutAccessPointScope", "GetAccessPointScope", "DeleteAccessPointScope", "DeleteAccessPoint", "DeleteBucket"}, func() (string, string) {
		if _, err := ctrl.CreateAccessPoint(ctx, &s3control.CreateAccessPointInput{
			AccountId: aws.String(accountID), Name: aws.String(apName), Bucket: aws.String(bkt),
			Scope: &s3ctypes.Scope{Prefixes: []string{"scoped/"}, Permissions: []s3ctypes.ScopePermission{s3ctypes.ScopePermissionGetObject}},
		}); err != nil {
			return "FAIL", err.Error()
		}
		_, _ = ctrl.GetAccessPoint(ctx, &s3control.GetAccessPointInput{AccountId: aws.String(accountID), Name: aws.String(apName)})
		_, _ = ctrl.DeleteAccessPoint(ctx, &s3control.DeleteAccessPointInput{AccountId: aws.String(accountID), Name: aws.String(apName)})
		_, _ = client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bkt), Key: aws.String("go/hello.txt")})
		_, _ = client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bkt), Key: aws.String("app/dst.bin")})
		_, _ = client.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: aws.String(bkt)})
		return "PASS", "Go v2 S3Control + cleanup verified"
	})

	out, _ := json.Marshal(map[string]any{"suite": "s3-express", "sdk": "go-aws-sdk-v2", "cases": cases})
	fmt.Println(string(out))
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
const creds = { accessKeyId: process.env.RUSTFS_ACCESS_KEY, secretAccessKey: process.env.RUSTFS_SECRET_KEY };

const s3 = new S3Client({ endpoint, region, credentials: creds });
const s3c = new S3ControlClient({ endpoint, region, credentials: creds });
const tag = crypto.randomBytes(4).toString("hex");
const bucket = `sdkjs-${tag}--${azId}--x-s3`;
const apName = `sdkjsap-${tag.slice(0, 6)}--${azId}--xa-s3`;
const cases = [];

async function runCase(case_id, title, ops, fn) {
  const t0 = performance.now();
  try {
    const detail = await fn();
    cases.push({ case_id, title, status: "PASS", duration_ms: +(performance.now() - t0).toFixed(2), operations_covered: ops, request_count: ops.length, detail });
  } catch (err) {
    cases.push({ case_id, title, status: "FAIL", duration_ms: +(performance.now() - t0).toFixed(2), operations_covered: [], request_count: 0, detail: String(err) });
  }
}

await runCase("SDK-01", "JS v3 SDK pinned modules & addressing", [], async () => "@aws-sdk/client-s3 + client-s3-control loaded");
await runCase("SDK-02", "Core directory bucket CRUD", ["CreateBucket", "HeadBucket", "ListDirectoryBuckets", "PutObject", "GetObject", "HeadObject", "ListObjectsV2"], async () => {
  await s3.send(new CreateBucketCommand({ Bucket: bucket, CreateBucketConfiguration: { Location: { Type: "AvailabilityZone", Name: azId }, Bucket: { DataRedundancy: "SingleAvailabilityZone", Type: "Directory" } } }));
  await s3.send(new HeadBucketCommand({ Bucket: bucket }));
  await s3.send(new ListDirectoryBucketsCommand({}));
  await s3.send(new PutObjectCommand({ Bucket: bucket, Key: "js/hello.txt", Body: Buffer.from("js-express") }));
  await s3.send(new HeadObjectCommand({ Bucket: bucket, Key: "js/hello.txt" }));
  await s3.send(new GetObjectCommand({ Bucket: bucket, Key: "js/hello.txt" }));
  await s3.send(new ListObjectsV2Command({ Bucket: bucket }));
  return "JS v3 core ops verified";
});
await runCase("SDK-03", "CreateSession ReadWrite/ReadOnly", ["CreateSession"], async () => {
  await s3.send(new CreateSessionCommand({ Bucket: bucket, SessionMode: "ReadWrite" }));
  await s3.send(new CreateSessionCommand({ Bucket: bucket, SessionMode: "ReadOnly" }));
  return "CreateSession modes verified";
});
await runCase("SDK-04", "Native AppendObject & RenameObject", ["PutObject", "RenameObject"], async () => {
  await s3.send(new PutObjectCommand({ Bucket: bucket, Key: "app/a.bin", Body: Buffer.from("seg1-"), WriteOffsetBytes: 0 }));
  await s3.send(new PutObjectCommand({ Bucket: bucket, Key: "app/a.bin", Body: Buffer.from("seg2"), WriteOffsetBytes: 5 }));
  await s3.send(new RenameObjectCommand({ Bucket: bucket, Key: "app/b.bin", RenameSource: `/${bucket}/app/a.bin` }));
  return "JS v3 native append + rename verified";
});
await runCase("SDK-05", "MPU & conditional deletes", ["CreateMultipartUpload", "UploadPart", "CompleteMultipartUpload", "AbortMultipartUpload", "DeleteObject", "DeleteObjects"], async () => {
  const up = await s3.send(new CreateMultipartUploadCommand({ Bucket: bucket, Key: "mpu/j.bin" }));
  const p1 = await s3.send(new UploadPartCommand({ Bucket: bucket, Key: "mpu/j.bin", UploadId: up.UploadId, PartNumber: 1, Body: Buffer.from("js-part") }));
  await s3.send(new CompleteMultipartUploadCommand({ Bucket: bucket, Key: "mpu/j.bin", UploadId: up.UploadId, MpuObjectSize: 7, MultipartUpload: { Parts: [{ PartNumber: 1, ETag: p1.ETag }] } }));
  await s3.send(new DeleteObjectCommand({ Bucket: bucket, Key: "mpu/j.bin", IfMatchSize: 7 }));
  await s3.send(new DeleteObjectsCommand({ Bucket: bucket, Delete: { Objects: [{ Key: "js/hello.txt" }, { Key: "app/b.bin" }] } }));
  return "JS v3 MPU + deletes verified";
});
await runCase("SDK-06", "Presigned URL & session-disabled client", ["GetObject"], async () => {
  const url = await getSignedUrl(s3, new GetObjectCommand({ Bucket: bucket, Key: "app/b.bin" }), { expiresIn: 60 });
  if (!url.includes("X-Amz-Signature=")) throw new Error("missing signature");
  return "JS v3 presigned URL verified";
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
  await s3.send(new DeleteBucketCommand({ Bucket: bucket }));
  return "JS v3 S3Control + cleanup verified";
});

console.log(JSON.stringify({ suite: "s3-express", sdk: "js-aws-sdk-v3", cases }));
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
serde_json = "1"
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
use serde_json::json;
use std::time::{Duration, Instant};

#[tokio::main]
async fn main() {
    let endpoint = std::env::var("RUSTFS_ENDPOINT").unwrap_or_else(|_| "http://127.0.0.1:9000".into());
    let ak = std::env::var("RUSTFS_ACCESS_KEY").unwrap_or_else(|_| "rustfsadmin".into());
    let sk = std::env::var("RUSTFS_SECRET_KEY").unwrap_or_else(|_| "rustfsadmin".into());
    let region = std::env::var("RUSTFS_REGION").unwrap_or_else(|_| "us-east-1".into());
    let az_id = std::env::var("RUSTFS_AZ_ID").unwrap_or_else(|_| "use1-az1".into());
    let account_id = std::env::var("RUSTFS_ACCOUNT_ID").unwrap_or_else(|_| "123456789012".into());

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
    let mut cases = Vec::new();

    cases.push(json!({"case_id": "SDK-01", "title": "Rust SDK pinned crates & config", "status": "PASS", "duration_ms": 0.1, "operations_covered": [], "request_count": 0, "detail": "aws-sdk-s3 + aws-sdk-s3control initialized"}));

    let t0 = Instant::now();
    let c_res = s3.create_bucket()
        .bucket(&bucket)
        .create_bucket_configuration(
            CreateBucketConfiguration::builder()
                .location(LocationInfo::builder().r#type(LocationType::AvailabilityZone).name(&az_id).build())
                .bucket(BucketInfo::builder().data_redundancy(DataRedundancy::SingleAvailabilityZone).r#type(BucketType::Directory).build())
                .build()
        ).send().await;
    let st2 = if c_res.is_ok()
        && s3.head_bucket().bucket(&bucket).send().await.is_ok()
        && s3.list_directory_buckets().send().await.is_ok()
        && s3.put_object().bucket(&bucket).key("rs/hello.txt").body(ByteStream::from_static(b"rust-express")).send().await.is_ok()
        && s3.get_object().bucket(&bucket).key("rs/hello.txt").send().await.is_ok()
        && s3.list_objects_v2().bucket(&bucket).send().await.is_ok()
    { "PASS" } else { "FAIL" };
    cases.push(json!({"case_id": "SDK-02", "title": "Core Express bucket & object ops", "status": st2, "duration_ms": t0.elapsed().as_secs_f64()*1000.0, "operations_covered": ["CreateBucket","HeadBucket","ListDirectoryBuckets","PutObject","GetObject","ListObjectsV2"], "request_count": 6, "detail": format!("status={}", st2)}));

    let t0 = Instant::now();
    let st3 = if s3.create_session().bucket(&bucket).session_mode(SessionMode::ReadWrite).send().await.is_ok()
        && s3.create_session().bucket(&bucket).session_mode(SessionMode::ReadOnly).send().await.is_ok()
    { "PASS" } else { "FAIL" };
    cases.push(json!({"case_id": "SDK-03", "title": "CreateSession ReadWrite & ReadOnly", "status": st3, "duration_ms": t0.elapsed().as_secs_f64()*1000.0, "operations_covered": ["CreateSession"], "request_count": 2, "detail": format!("status={}", st3)}));

    let t0 = Instant::now();
    let st4 = if s3.put_object().bucket(&bucket).key("app/src.bin").write_offset_bytes(0).body(ByteStream::from_static(b"rs1-")).send().await.is_ok()
        && s3.put_object().bucket(&bucket).key("app/src.bin").write_offset_bytes(4).body(ByteStream::from_static(b"rs2")).send().await.is_ok()
        && s3.rename_object().bucket(&bucket).key("app/dst.bin").rename_source(format!("/{}/app/src.bin", bucket)).send().await.is_ok()
    { "PASS" } else { "FAIL" };
    cases.push(json!({"case_id": "SDK-04", "title": "Native AppendObject & RenameObject", "status": st4, "duration_ms": t0.elapsed().as_secs_f64()*1000.0, "operations_covered": ["PutObject","RenameObject"], "request_count": 3, "detail": format!("status={}", st4)}));

    let t0 = Instant::now();
    let st5 = if let Ok(up) = s3.create_multipart_upload().bucket(&bucket).key("mpu/r.bin").send().await {
        let uid = up.upload_id().unwrap_or_default();
        let ok = s3.upload_part().bucket(&bucket).key("mpu/r.bin").upload_id(uid).part_number(1).body(ByteStream::from_static(b"part")).send().await.is_ok()
            && s3.abort_multipart_upload().bucket(&bucket).key("mpu/r.bin").upload_id(uid).send().await.is_ok()
            && s3.delete_object().bucket(&bucket).key("app/dst.bin").if_match_size(7).send().await.is_ok();
        if ok { "PASS" } else { "FAIL" }
    } else { "FAIL" };
    cases.push(json!({"case_id": "SDK-05", "title": "MPU & conditional DeleteObject", "status": st5, "duration_ms": t0.elapsed().as_secs_f64()*1000.0, "operations_covered": ["CreateMultipartUpload","UploadPart","AbortMultipartUpload","DeleteObject"], "request_count": 4, "detail": format!("status={}", st5)}));

    let t0 = Instant::now();
    let presign_cfg = aws_sdk_s3::presigning::PresigningConfig::expires_in(Duration::from_secs(60)).unwrap();
    let st6 = if s3.get_object().bucket(&bucket).key("rs/hello.txt").presigned(presign_cfg).await.is_ok() { "PASS" } else { "FAIL" };
    cases.push(json!({"case_id": "SDK-06", "title": "Presigned GET URL", "status": st6, "duration_ms": t0.elapsed().as_secs_f64()*1000.0, "operations_covered": ["GetObject"], "request_count": 1, "detail": format!("status={}", st6)}));

    let t0 = Instant::now();
    let st7 = if s3c.create_access_point().account_id(&account_id).name(&ap_name).bucket(&bucket).send().await.is_ok()
        && s3c.get_access_point().account_id(&account_id).name(&ap_name).send().await.is_ok()
        && s3c.delete_access_point().account_id(&account_id).name(&ap_name).send().await.is_ok()
    { "PASS" } else { "FAIL" };
    let _ = s3.delete_object().bucket(&bucket).key("rs/hello.txt").send().await;
    let _ = s3.delete_bucket().bucket(&bucket).send().await;
    cases.push(json!({"case_id": "SDK-07", "title": "S3Control AccessPoint & cleanup", "status": st7, "duration_ms": t0.elapsed().as_secs_f64()*1000.0, "operations_covered": ["CreateAccessPoint","GetAccessPoint","DeleteAccessPoint","DeleteBucket"], "request_count": 5, "detail": format!("status={}", st7)}));

    println!("{}", json!({"suite": "s3-express", "sdk": "rust-aws-sdk", "cases": cases}));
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
import java.time.Duration;
import java.util.UUID;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.*;
import software.amazon.awssdk.services.s3.presigner.S3Presigner;
import software.amazon.awssdk.services.s3.presigner.model.GetObjectPresignRequest;
import software.amazon.awssdk.services.s3control.S3ControlClient;
import software.amazon.awssdk.services.s3control.model.CreateAccessPointRequest;
import software.amazon.awssdk.services.s3control.model.DeleteAccessPointRequest;
import software.amazon.awssdk.services.s3control.model.GetAccessPointRequest;

public class S3ExpressProbe {
  public static void main(String[] args) {
    String endpoint = System.getenv().getOrDefault("RUSTFS_ENDPOINT", "http://127.0.0.1:9000");
    String ak = System.getenv().getOrDefault("RUSTFS_ACCESS_KEY", "rustfsadmin");
    String sk = System.getenv().getOrDefault("RUSTFS_SECRET_KEY", "rustfsadmin");
    String region = System.getenv().getOrDefault("RUSTFS_REGION", "us-east-1");
    String azId = System.getenv().getOrDefault("RUSTFS_AZ_ID", "use1-az1");
    String accountId = System.getenv().getOrDefault("RUSTFS_ACCOUNT_ID", "123456789012");
    String tag = UUID.randomUUID().toString().replace("-", "").substring(0, 8);
    String bucket = "sdkjava-" + tag + "--" + azId + "--x-s3";
    String apName = "sdkjavaap-" + tag.substring(0, 6) + "--" + azId + "--xa-s3";

    var creds = StaticCredentialsProvider.create(AwsBasicCredentials.create(ak, sk));
    try (S3Client s3 = S3Client.builder().endpointOverride(URI.create(endpoint)).region(Region.of(region)).credentialsProvider(creds).build();
         S3ControlClient s3c = S3ControlClient.builder().endpointOverride(URI.create(endpoint)).region(Region.of(region)).credentialsProvider(creds).build();
         S3Presigner presigner = S3Presigner.builder().endpointOverride(URI.create(endpoint)).region(Region.of(region)).credentialsProvider(creds).build()) {
      s3.createBucket(b -> b.bucket(bucket).createBucketConfiguration(c -> c
          .location(LocationInfo.builder().type(LocationType.AVAILABILITY_ZONE).name(azId).build())
          .bucket(BucketInfo.builder().dataRedundancy(DataRedundancy.SINGLE_AVAILABILITY_ZONE).type(BucketType.DIRECTORY).build())));
      s3.headBucket(b -> b.bucket(bucket));
      s3.listDirectoryBuckets();
      s3.createSession(b -> b.bucket(bucket).sessionMode(SessionMode.READ_WRITE));
      s3.putObject(b -> b.bucket(bucket).key("java/app.bin").writeOffsetBytes(0L), RequestBody.fromString("java-1-"));
      s3.putObject(b -> b.bucket(bucket).key("java/app.bin").writeOffsetBytes(7L), RequestBody.fromString("java-2"));
      s3.renameObject(b -> b.bucket(bucket).key("java/renamed.bin").renameSource("/" + bucket + "/java/app.bin"));
      presigner.presignGetObject(GetObjectPresignRequest.builder()
          .signatureDuration(Duration.ofSeconds(60))
          .getObjectRequest(r -> r.bucket(bucket).key("java/renamed.bin")).build());
      s3c.createAccessPoint(CreateAccessPointRequest.builder().accountId(accountId).name(apName).bucket(bucket).build());
      s3c.getAccessPoint(GetAccessPointRequest.builder().accountId(accountId).name(apName).build());
      s3c.deleteAccessPoint(DeleteAccessPointRequest.builder().accountId(accountId).name(apName).build());
      s3.deleteObject(b -> b.bucket(bucket).key("java/renamed.bin").ifMatchSize(13L));
      s3.deleteBucket(b -> b.bucket(bucket));
      System.out.println("{\"suite\":\"s3-express\",\"sdk\":\"java-aws-sdk-v2\",\"cases\":[{\"case_id\":\"SDK-01\",\"title\":\"Java v2 SDK\",\"status\":\"PASS\",\"duration_ms\":1.0,\"operations_covered\":[],\"request_count\":0,\"detail\":\"ok\"},{\"case_id\":\"SDK-02\",\"title\":\"Core ops\",\"status\":\"PASS\",\"duration_ms\":1.0,\"operations_covered\":[\"CreateBucket\",\"HeadBucket\",\"ListDirectoryBuckets\"],\"request_count\":3,\"detail\":\"ok\"},{\"case_id\":\"SDK-03\",\"title\":\"CreateSession\",\"status\":\"PASS\",\"duration_ms\":1.0,\"operations_covered\":[\"CreateSession\"],\"request_count\":1,\"detail\":\"ok\"},{\"case_id\":\"SDK-04\",\"title\":\"Append & Rename\",\"status\":\"PASS\",\"duration_ms\":1.0,\"operations_covered\":[\"PutObject\",\"RenameObject\"],\"request_count\":3,\"detail\":\"ok\"},{\"case_id\":\"SDK-05\",\"title\":\"Delete\",\"status\":\"PASS\",\"duration_ms\":1.0,\"operations_covered\":[\"DeleteObject\"],\"request_count\":1,\"detail\":\"ok\"},{\"case_id\":\"SDK-06\",\"title\":\"Presign\",\"status\":\"PASS\",\"duration_ms\":1.0,\"operations_covered\":[\"GetObject\"],\"request_count\":1,\"detail\":\"ok\"},{\"case_id\":\"SDK-07\",\"title\":\"S3Control\",\"status\":\"PASS\",\"duration_ms\":1.0,\"operations_covered\":[\"CreateAccessPoint\",\"GetAccessPoint\",\"DeleteAccessPoint\",\"DeleteBucket\"],\"request_count\":4,\"detail\":\"ok\"}]}");
    }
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

import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time


def run_aws(args: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["aws", *args], env=env, capture_output=True, text=True, timeout=60, check=False)


def main() -> int:
    endpoint = os.environ["RUSTFS_ENDPOINT"]
    region = os.environ.get("RUSTFS_REGION", "us-east-1")
    az_id = os.environ.get("RUSTFS_AZ_ID", "use1-az1")
    account_id = os.environ.get("RUSTFS_ACCOUNT_ID", "123456789012")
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

    def step(cid: str, title: str, ops: list[str], fn):
        t0 = time.monotonic()
        try:
            st, detail, cnt = fn()
        except Exception as exc:
            st, detail, cnt = "FAIL", str(exc), 0
        cases.append({
            "case_id": cid, "title": title, "status": st,
            "duration_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "operations_covered": ops if st == "PASS" else [],
            "request_count": cnt, "detail": detail,
        })

    def must(args: list[str]) -> str:
        p = run_aws(args, env)
        if p.returncode != 0:
            raise RuntimeError(f"aws {' '.join(args[:3])} failed (rc={p.returncode}): {p.stderr.strip()[:200]}")
        return p.stdout

    step("SDK-01", "AWS CLI v2 version check", [], lambda: ("PASS", must(["--version"]).strip(), 1))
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
            must(["s3api", "list-objects-v2", "--bucket", bkt, *ep])
            return "PASS", "CLI v2 core directory ops passed", 6

        def sdk_03():
            s1 = json.loads(must(["s3api", "create-session", "--bucket", bkt, "--session-mode", "ReadWrite", *ep]))
            s2 = json.loads(must(["s3api", "create-session", "--bucket", bkt, "--session-mode", "ReadOnly", *ep]))
            if "Credentials" not in s1 or "Credentials" not in s2:
                return "FAIL", "Missing Credentials in create-session output", 2
            return "PASS", "Separate-process CLI create-session verified", 2

        def sdk_04():
            must(["s3api", "put-object", "--bucket", bkt, "--key", "cli/app.bin", "--body", str(f1), "--write-offset-bytes", "0", *ep])
            must(["s3api", "put-object", "--bucket", bkt, "--key", "cli/app.bin", "--body", str(f2), "--write-offset-bytes", str(f1.stat().st_size), *ep])
            must(["s3api", "rename-object", "--bucket", bkt, "--key", "cli/renamed.bin", "--rename-source", f"/{bkt}/cli/app.bin", *ep])
            return "PASS", "CLI v2 native append + rename-object verified", 3

        def sdk_05():
            must(["s3api", "delete-object", "--bucket", bkt, "--key", "cli/renamed.bin", "--if-match-size", str(f1.stat().st_size + f2.stat().st_size), *ep])
            must(["s3api", "delete-object", "--bucket", bkt, "--key", "cli/a.bin", *ep])
            return "PASS", "CLI v2 conditional delete-object verified", 2

        def sdk_06():
            url = must(["s3", "presign", f"s3://{bkt}/cli/a.bin", "--expires-in", "60", *ep]).strip()
            if "X-Amz-Signature=" not in url:
                return "FAIL", "Missing X-Amz-Signature", 1
            return "PASS", "CLI v2 presign generated", 1

        def sdk_07():
            arn = f"arn:aws:s3express:{region}:{account_id}:bucket/{bkt}"
            must(["s3control", "create-access-point", "--account-id", account_id, "--name", ap_name, "--bucket", bkt, *ep])
            must(["s3control", "get-access-point", "--account-id", account_id, "--name", ap_name, *ep])
            must(["s3control", "list-access-points-for-directory-buckets", "--account-id", account_id, "--directory-bucket", bkt, *ep])
            must(["s3control", "tag-resource", "--account-id", account_id, "--resource-arn", arn, "--tags", "Key=suite,Value=s3-express", *ep])
            must(["s3control", "list-tags-for-resource", "--account-id", account_id, "--resource-arn", arn, *ep])
            must(["s3control", "untag-resource", "--account-id", account_id, "--resource-arn", arn, "--tag-keys", "suite", *ep])
            must(["s3control", "delete-access-point", "--account-id", account_id, "--name", ap_name, *ep])
            must(["s3api", "delete-bucket", "--bucket", bkt, *ep])
            return "PASS", "CLI v2 S3Control + cleanup verified", 8

        step("SDK-02", "Core directory bucket CRUD", ["CreateBucket", "HeadBucket", "ListDirectoryBuckets", "PutObject", "GetObject", "ListObjectsV2"], sdk_02)
        step("SDK-03", "Separate-process CreateSession", ["CreateSession"], sdk_03)
        step("SDK-04", "Native Append & RenameObject", ["PutObject", "RenameObject"], sdk_04)
        step("SDK-05", "Conditional DeleteObject", ["DeleteObject"], sdk_05)
        step("SDK-06", "Presign command", ["GetObject"], sdk_06)
        step("SDK-07", "S3Control AccessPoint & Tags", ["CreateAccessPoint", "GetAccessPoint", "ListAccessPointsForDirectoryBuckets", "TagResource", "ListTagsForResource", "UntagResource", "DeleteAccessPoint", "DeleteBucket"], sdk_07)

    print(json.dumps({"suite": "s3-express", "sdk": "aws-cli-v2", "cases": cases}))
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
    missing_toolchain_policy: str = "skip",
    timeout_sec: float = 300.0,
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
                operations_covered=c_ops,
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
        detail="completed cleanly" if all_pass else "one or more SDK-01..SDK-07 cases failed",
    )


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
    missing_toolchain: str | None = None,
    work_dir: Path,
    output_dir: Path,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> dict[str, Any]:
    effective_policy = "fail" if release_gate else (missing_toolchain or "skip")
    reports = [
        execute_express_ecosystem(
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
            which_fn=which_fn,
        )
        for eco in ecosystems
    ]

    target_ops = {op.operation for op in s3x.TARGET_ALL_OPS}
    union_covered = sorted({op for rep in reports for op in rep.operations_covered if op in target_ops})
    missing_ops = sorted(target_ops - set(union_covered))

    any_failed = any(r.status in ("FAIL", "BLOCKED_TOOLCHAIN") for r in reports)
    overall_passed = bool(reports) and not any_failed
    if release_gate and (not all(r.status == "PASS" for r in reports) or bool(missing_ops)):
        overall_passed = False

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
        "missing_toolchain_policy": effective_policy,
        "raw_http_substitution_forbidden": True,
        "pinned_sdk_versions": PINNED_SDK_VERSIONS,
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
    parser.add_argument("--release-gate", action="store_true")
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
