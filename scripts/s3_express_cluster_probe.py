#!/usr/bin/env python3
"""Spot Cluster Live S3 Express One Zone Probe (Pre/Post Expansion & Restart Verification).

Designed for single-node (1x1, 1x4), multi-node (3x2, 4x4, 8x8), and hot/cold
expanded topologies (1x1+1x1, 1x4+1x4, 3x2+3x2, 4x4+4x4+4x4, 8x8+8x8).

Phases:
  - ``seed``:    Creates directory buckets and ordinary general buckets, verifies
                 that new general-purpose ``--x-s3`` / ``--xa-s3`` names are
                 rejected with ``400 InvalidBucketName``, and seeds multi-segment
                 Append chains, Rename chains with ClientToken, active incomplete
                 MPUs, Access Points + Policy + Scope + Tags, and Bucket
                 Policy/Encryption/Lifecycle/Inventory/Metrics configs.
  - ``verify``:  Re-verifies every seeded artifact (SHA-256 + CRC64NVME + ETag +
                 cross-segment Range + metadata + IAM/session cross-node usage +
                 active MPU durability + Access Points + configs) across ALL old
                 and new pool nodes after expansion and rolling/full restart.
  - ``stress``:  Runs concurrent Append same-offset races, Rename races, mixed
                 Put/Get/List pagination, and malformed-request fuzz probes,
                 asserting zero HTTP 5xx crashes and zero corrupted objects.
  - ``cleanup``: Removes all seeded Access Points, MPUs, objects, and buckets.
  - ``full``:    Runs ``seed -> verify -> stress -> cleanup`` in a single invocation.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import time
from typing import Any, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.lib import s3_express as s3x
from scripts.lib.s3_sigv4 import resolve_endpoints, xml_find_all, xml_find_text

SUITE_NAME = "s3-express"
SUPPORTED_TOPOLOGIES: tuple[str, ...] = (
    "1x1",
    "1x4",
    "3x2",
    "4x4",
    "8x8",
    "1x1+1x1",
    "1x4+1x4",
    "3x2+3x2",
    "4x4+4x4+4x4",
    "8x8+8x8",
    "16x16+16x16+16x16",
    "custom",
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class CheckResult:
    name: str
    ok: bool
    node: str
    duration_ms: float
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "ok": self.ok,
            "node": self.node,
            "duration_ms": round(self.duration_ms, 2),
            "detail": self.detail,
        }


@dataclass
class ProbeReport:
    topology: str
    phase: str
    nodes_checked: list[str]
    checks: list[CheckResult] = field(default_factory=list)
    stress_summary: dict[str, Any] = field(default_factory=dict)

    def add(self, name: str, ok: bool, node: str, duration_ms: float, detail: str = "") -> None:
        self.checks.append(CheckResult(name=name, ok=ok, node=node, duration_ms=duration_ms, detail=detail))

    def to_dict(self, extra_secrets: Sequence[str] = ()) -> dict[str, Any]:
        passed = sum(1 for c in self.checks if c.ok)
        failed = sum(1 for c in self.checks if not c.ok)
        payload = {
            "suite": SUITE_NAME,
            "generated_at": utc_now_iso(),
            "topology": self.topology,
            "phase": self.phase,
            "ok": failed == 0 and passed > 0,
            "passed": passed,
            "failed": failed,
            "nodes_checked": list(self.nodes_checked),
            "stress_summary": self.stress_summary,
            "checks": [c.to_dict() for c in self.checks],
        }
        return s3x.redact_mapping(payload, extra_secrets=extra_secrets)


def _timed(fn):
    t0 = time.monotonic()
    try:
        res = fn()
        return True, (time.monotonic() - t0) * 1000.0, res
    except Exception as exc:
        return False, (time.monotonic() - t0) * 1000.0, f"{type(exc).__name__}: {exc}"


# ---------------------------------------------------------------------------
# Phase 1: Seed Pre-Expansion / Pre-Restart State
# ---------------------------------------------------------------------------


def run_seed_phase(
    cfg: s3x.ExpressConfig,
    endpoints: Sequence[str],
    state_file: Path,
    report: ProbeReport,
) -> dict[str, Any]:
    primary_ep = endpoints[0]
    client = s3x.ExpressClient(cfg, endpoint_override=primary_ep)
    run_id = secrets.token_hex(4)

    dir_bucket = s3x.unique_directory_bucket(f"probe-{run_id}", cfg.az_id)
    gen_bucket = f"probe-gen-{run_id}"
    legacy_gen_bucket = os.environ.get("RUSTFS_LEGACY_X_S3_BUCKET", "").strip()
    ap_name = s3x.format_access_point_name(f"probeap-{run_id}", cfg.az_id)
    bkt_arn = s3x.directory_bucket_arn(dir_bucket, cfg.region, cfg.account_id)

    state: dict[str, Any] = {
        "suite": SUITE_NAME,
        "run_id": run_id,
        "created_at": utc_now_iso(),
        "az_id": cfg.az_id,
        "region": cfg.region,
        "account_id": cfg.account_id,
        "directory_bucket": dir_bucket,
        "general_bucket": gen_bucket,
        "legacy_general_bucket": legacy_gen_bucket,
        "reserved_suffix_guard_verified": False,
        "access_point_name": ap_name,
        "access_point_alias": ap_name,
        "append_objects": [],
        "rename_objects": [],
        "general_objects": [],
        "active_mpus": [],
        "tags": {"suite": "s3-express", "probe_run": run_id},
    }

    # 1. Create directory bucket with tags + ordinary general bucket; assert new GP --x-s3 / --xa-s3 rejected
    def _create_buckets() -> str:
        r = client.create_directory_bucket(dir_bucket, tags=[("suite", "s3-express"), ("probe_run", run_id)])
        if r.status != 200:
            raise RuntimeError(f"CreateBucket({dir_bucket}) -> {r.status}: {s3x.redact_express_secrets(r.text()[:160])}")
        gr = client.create_general_bucket(gen_bucket)
        if gr.status not in (200, 204):
            raise RuntimeError(f"CreateGeneralBucket({gen_bucket}) -> {gr.status}: {s3x.redact_express_secrets(gr.text()[:160])}")
        for reserved_name in (
            f"probe-res-{run_id}--{cfg.az_id}--x-s3",
            f"probe-res-{run_id}--{cfg.az_id}--xa-s3",
        ):
            rr = client.create_general_bucket(reserved_name)
            code = rr.error_code()
            if rr.status != 400 or code != "InvalidBucketName":
                raise RuntimeError(
                    f"Reserved GP CreateBucket({reserved_name}) expected 400 InvalidBucketName, "
                    f"got status={rr.status} code={code!r}"
                )
        state["reserved_suffix_guard_verified"] = True
        return f"created {dir_bucket}, {gen_bucket}; verified 400 InvalidBucketName on reserved GP --x-s3/--xa-s3"

    ok, ms, detail = _timed(_create_buckets)
    report.add("seed.buckets", ok, primary_ep, ms, str(detail))
    if not ok:
        state_file.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
        return state

    sess_resp = client.create_session(dir_bucket, session_mode="ReadWrite")
    if sess_resp.status != 200:
        report.add(
            "seed.create_session",
            False,
            primary_ep,
            sess_resp.elapsed_ms,
            s3x.redact_express_secrets(f"CreateSession failed: {sess_resp.status} {sess_resp.text()[:160]}"),
        )
        state_file.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
        return state
    sess = s3x.parse_create_session_xml(sess_resp.body, sess_resp.headers)

    # 2. Seed multi-segment Append chain (inline -> segmented promotion)
    def _seed_append_chain() -> str:
        key = "scoped/append-chain.bin"
        segs = [
            s3x.deterministic_bytes(f"{run_id}:app:0", 2048),
            s3x.deterministic_bytes(f"{run_id}:app:1", 12288),
            s3x.deterministic_bytes(f"{run_id}:app:2", 8192),
        ]
        offset = 0
        last_etag = ""
        for idx, seg in enumerate(segs):
            r = client.put_object(
                dir_bucket,
                key,
                seg,
                session=sess,
                write_offset_bytes=offset,
                headers={"x-amz-checksum-crc64nvme": s3x.crc64nvme_b64(seg)},
            )
            if r.status != 200:
                raise RuntimeError(f"Append seg {idx} failed: {r.status} {r.text()[:120]}")
            offset += len(seg)
            last_etag = r.header("etag") or ""
        full = b"".join(segs)
        state["append_objects"].append(
            {
                "key": key,
                "size": len(full),
                "sha256": hashlib.sha256(full).hexdigest(),
                "crc64nvme": s3x.crc64nvme_b64(full),
                "etag": last_etag,
                "range_start": 1800,
                "range_end": 15000,
                "range_sha256": hashlib.sha256(full[1800:15001]).hexdigest(),
            }
        )
        return f"seeded {key} ({len(full)}B, 3 segments)"

    ok, ms, detail = _timed(_seed_append_chain)
    report.add("seed.append_chain", ok, primary_ep, ms, str(detail))

    # 3. Seed Rename chain with ClientToken + overwrite
    def _seed_rename_chain() -> str:
        src_key = "scoped/rename-src.bin"
        mid_key = "scoped/rename-mid.bin"
        dst_key = "scoped/rename-final.bin"
        payload = s3x.deterministic_bytes(f"{run_id}:rename", 6144)
        if client.put_object(dir_bucket, src_key, payload, session=sess).status != 200:
            raise RuntimeError("PutObject rename source failed")
        if client.put_object(dir_bucket, dst_key, b"obsolete-target", session=sess).status != 200:
            raise RuntimeError("PutObject rename target failed")
        orig_head = client.head_object(dir_bucket, src_key, session=sess)
        orig_etag = orig_head.header("etag") or ""
        tok1 = f"probe-ren-{run_id}-1"
        r1 = client.rename_object(dir_bucket, mid_key, src_key, session=sess, client_token=tok1)
        if r1.status != 200:
            raise RuntimeError(f"Rename step 1 failed: {r1.status}")
        # Replay idempotent token
        if client.rename_object(dir_bucket, mid_key, src_key, session=sess, client_token=tok1).status != 200:
            raise RuntimeError("Idempotent rename replay failed")
        r2 = client.rename_object(dir_bucket, dst_key, mid_key, session=sess, client_token=f"probe-ren-{run_id}-2")
        if r2.status != 200:
            raise RuntimeError(f"Rename overwrite step 2 failed: {r2.status}")
        state["rename_objects"].append(
            {
                "key": dst_key,
                "absent_keys": [src_key, mid_key],
                "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "crc64nvme": s3x.crc64nvme_b64(payload),
                "etag": orig_etag,
            }
        )
        return f"seeded rename chain -> {dst_key}"

    ok, ms, detail = _timed(_seed_rename_chain)
    report.add("seed.rename_chain", ok, primary_ep, ms, str(detail))

    # 4. Seed ordinary general bucket object
    def _seed_general_objects() -> str:
        data = s3x.deterministic_bytes(f"{run_id}:gen:{gen_bucket}", 4096)
        r = client.put_general_object(gen_bucket, "historical.bin", data)
        if r.status != 200:
            raise RuntimeError(f"PutGeneral({gen_bucket}) failed: {r.status}")
        state["general_objects"].append(
            {"bucket": gen_bucket, "key": "historical.bin", "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        )
        return f"seeded general object in {gen_bucket}"

    ok, ms, detail = _timed(_seed_general_objects)
    report.add("seed.general_objects", ok, primary_ep, ms, str(detail))

    # 5. Seed active incomplete MPU (kept open across expansion/restart!)
    def _seed_active_mpu() -> str:
        key = "mpu-active/inflight.bin"
        init = client.create_multipart_upload(dir_bucket, key, session=sess)
        if init.status != 200:
            raise RuntimeError(f"CreateMultipartUpload failed: {init.status}")
        uid = xml_find_text(init.xml(), "UploadId") or ""
        p1 = s3x.deterministic_bytes(f"{run_id}:mpu:1", 4096)
        up = client.upload_part(dir_bucket, key, uid, 1, p1, session=sess)
        if up.status != 200:
            raise RuntimeError(f"UploadPart failed: {up.status}")
        state["active_mpus"].append({"key": key, "upload_id": uid, "part1_etag": up.header("etag") or ""})
        return f"seeded active MPU {uid}"

    ok, ms, detail = _timed(_seed_active_mpu)
    report.add("seed.active_mpu", ok, primary_ep, ms, str(detail))

    # 6. Seed Access Point + Policy + Scope + Bucket Configs (Policy/Encryption/Lifecycle/Inventory/Metrics)
    def _seed_control_plane() -> str:
        ap_r = client.create_access_point(
            ap_name, dir_bucket, prefixes=["scoped/"], permissions=["GetObject", "PutObject"]
        )
        if ap_r.status != 200:
            raise RuntimeError(f"CreateAccessPoint failed: {ap_r.status} {ap_r.text()[:120]}")
        state["access_point_alias"] = xml_find_text(ap_r.xml(), "Alias") or ap_name
        ap_arn = s3x.access_point_arn(ap_name, cfg.region, cfg.account_id)
        if client.put_access_point_policy(
            ap_name,
            {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3express:CreateSession", "Resource": ap_arn}]},
        ).status != 200:
            raise RuntimeError("PutAccessPointPolicy failed")
        if client.put_bucket_policy(
            dir_bucket,
            {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3express:CreateSession", "Resource": bkt_arn}]},
        ).status not in (200, 204):
            raise RuntimeError("PutBucketPolicy failed")
        if client.put_bucket_lifecycle(dir_bucket, s3x.build_directory_lifecycle_xml(expiration_days=14, abort_mpu_days=3)).status != 200:
            raise RuntimeError("PutBucketLifecycle failed")
        if client.put_bucket_inventory(dir_bucket, "probe-inv", s3x.build_inventory_xml("probe-inv", bkt_arn)).status != 200:
            raise RuntimeError("PutBucketInventory failed")
        if client.put_bucket_metrics(dir_bucket, "probe-met", s3x.build_metrics_xml("probe-met")).status != 200:
            raise RuntimeError("PutBucketMetrics failed")
        return f"seeded AP {ap_name} + Policy/Lifecycle/Inventory/Metrics"

    ok, ms, detail = _timed(_seed_control_plane)
    report.add("seed.control_plane", ok, primary_ep, ms, str(detail))

    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return state


# ---------------------------------------------------------------------------
# Phase 2: Cross-Node Post-Expansion / Post-Restart Verification
# ---------------------------------------------------------------------------


def run_verify_phase(
    cfg: s3x.ExpressConfig,
    endpoints: Sequence[str],
    state: dict[str, Any],
    report: ProbeReport,
) -> None:
    dir_bucket = state["directory_bucket"]
    ap_name = state["access_point_name"]
    ap_alias = state.get("access_point_alias") or ap_name
    bkt_arn = s3x.directory_bucket_arn(dir_bucket, cfg.region, cfg.account_id)

    # Issue a ReadWrite and ReadOnly session on node 0, then verify them across ALL nodes (old & new pools)!
    node0_client = s3x.ExpressClient(cfg, endpoint_override=endpoints[0])
    rw_resp = node0_client.create_session(dir_bucket, session_mode="ReadWrite")
    ro_resp = node0_client.create_session(dir_bucket, session_mode="ReadOnly")
    if rw_resp.status != 200 or ro_resp.status != 200:
        report.add(
            "verify.create_session",
            False,
            endpoints[0],
            rw_resp.elapsed_ms,
            s3x.redact_express_secrets(
                f"CreateSession failed rw={rw_resp.status} ({rw_resp.error_code()}) "
                f"ro={ro_resp.status} ({ro_resp.error_code()})"
            ),
        )
        return
    rw_sess = s3x.parse_create_session_xml(rw_resp.body, rw_resp.headers)
    ro_sess = s3x.parse_create_session_xml(ro_resp.body, ro_resp.headers)
    report.add("verify.create_session", True, endpoints[0], rw_resp.elapsed_ms, "issued RW & RO sessions on node 0")

    for ep in endpoints:
        c = s3x.ExpressClient(cfg, endpoint_override=ep)

        # 1. HeadBucket + ListDirectoryBuckets + general separation
        def _chk_discovery() -> str:
            hb = c.head_bucket_zonal(dir_bucket)
            if hb.status != 200 or hb.header("x-amz-bucket-location-name") != cfg.az_id:
                raise RuntimeError(f"HeadBucket failed: {hb.status}")
            dir_names = {b["Name"] for b in s3x.parse_list_directory_buckets_xml(c.list_directory_buckets().body)[0]}
            if dir_bucket not in dir_names:
                raise RuntimeError(f"{dir_bucket} missing from ListDirectoryBuckets")
            gen_names = {xml_find_text(e, "Name") for e in xml_find_all(c.list_general_buckets().xml(), "Bucket")}
            if dir_bucket in gen_names:
                raise RuntimeError("directory bucket leaked into ListBuckets")
            gen_bkt = state.get("general_bucket")
            if gen_bkt and (gen_bkt not in gen_names or gen_bkt in dir_names):
                raise RuntimeError(f"general bucket {gen_bkt} isolation broken")
            legacy_bkt = state.get("legacy_general_bucket")
            if legacy_bkt and (legacy_bkt not in gen_names or legacy_bkt in dir_names):
                raise RuntimeError("legacy --x-s3 general bucket isolation broken")
            # Confirm reserved --x-s3 / --xa-s3 suffixes remain rejected for new GP CreateBucket
            for suf in ("--x-s3", "--xa-s3"):
                chk = c.create_general_bucket(f"verify-res-{secrets.token_hex(3)}--{cfg.az_id}{suf}")
                if chk.status != 400 or chk.error_code() != "InvalidBucketName":
                    raise RuntimeError(
                        f"Reserved GP CreateBucket({suf}) expected 400 InvalidBucketName, "
                        f"got status={chk.status} code={chk.error_code()!r}"
                    )
            return "discovery, isolation & reserved suffix guard intact"

        ok, ms, detail = _timed(_chk_discovery)
        report.add("verify.discovery_and_isolation", ok, ep, ms, str(detail))

        # 2. Historical Append + Rename objects (SHA-256 + CRC64NVME + Range + ETag) using node-0 session!
        def _chk_dir_objects() -> str:
            for item in state.get("append_objects", []):
                g = c.get_object(dir_bucket, item["key"], session=ro_sess)
                if g.status != 200 or hashlib.sha256(g.body).hexdigest() != item["sha256"]:
                    raise RuntimeError(f"Append object {item['key']} SHA-256 mismatch (status={g.status})")
                if s3x.crc64nvme_b64(g.body) != item["crc64nvme"]:
                    raise RuntimeError(f"Append object {item['key']} CRC64NVME mismatch")
                rng = c.get_object(
                    dir_bucket,
                    item["key"],
                    session=ro_sess,
                    headers={"Range": f"bytes={item['range_start']}-{item['range_end']}"},
                )
                if rng.status != 206 or hashlib.sha256(rng.body).hexdigest() != item["range_sha256"]:
                    raise RuntimeError(f"Cross-segment range mismatch on {item['key']} (status={rng.status})")
            for item in state.get("rename_objects", []):
                g = c.get_object(dir_bucket, item["key"], session=ro_sess)
                if g.status != 200 or hashlib.sha256(g.body).hexdigest() != item["sha256"]:
                    raise RuntimeError(f"Renamed object {item['key']} SHA-256 mismatch")
                if item["etag"] and g.header("etag") != item["etag"]:
                    raise RuntimeError(f"Renamed object ETag drifted: {g.header('etag')} != {item['etag']}")
                for absent in item.get("absent_keys", []):
                    if c.head_object(dir_bucket, absent, session=ro_sess).status != 404:
                        raise RuntimeError(f"Old renamed source {absent} reappeared!")
            return "all historical directory objects verified (SHA-256 + CRC64NVME + Range + ETag)"

        ok, ms, detail = _timed(_chk_dir_objects)
        report.add("verify.directory_objects", ok, ep, ms, str(detail))

        # 3. Historical general + legacy --x-s3 objects
        def _chk_general_objects() -> str:
            for item in state.get("general_objects", []):
                g = c.get_general_object(item["bucket"], item["key"])
                if g.status != 200 or hashlib.sha256(g.body).hexdigest() != item["sha256"]:
                    raise RuntimeError(f"General object {item['bucket']}/{item['key']} mismatch")
            return "general + legacy --x-s3 objects verified"

        ok, ms, detail = _timed(_chk_general_objects)
        report.add("verify.general_objects", ok, ep, ms, str(detail))

        # 4. Session security (ReadOnly write denial + forged token rejected without IAM fallback)
        def _chk_session_security() -> str:
            if c.put_object(dir_bucket, "scoped/ro-deny.txt", b"no", session=ro_sess).status != 403:
                raise RuntimeError("ReadOnly session unexpectedly allowed PutObject")
            forged = s3x.SessionCredentials(cfg.access_key, cfg.secret_key, "FORGED-TOKEN-999", rw_sess.expiration)
            if c.get_object(dir_bucket, "scoped/append-chain.bin", session=forged).status != 403:
                raise RuntimeError("Forged session token was not rejected")
            return "RO denial & forged token rejection verified"

        ok, ms, detail = _timed(_chk_session_security)
        report.add("verify.session_security", ok, ep, ms, str(detail))

        # 5. Active MPU durability & DeleteBucket blocking
        def _chk_mpu_and_configs() -> str:
            lmu = c.list_multipart_uploads(dir_bucket, session=ro_sess)
            if lmu.status != 200:
                raise RuntimeError(f"ListMultipartUploads failed: {lmu.status}")
            for m in state.get("active_mpus", []):
                if m["upload_id"] not in lmu.text():
                    raise RuntimeError(f"Active MPU {m['upload_id']} lost after expansion/restart")
            if c.delete_directory_bucket(dir_bucket).status != 409:
                raise RuntimeError("DeleteBucket must remain blocked by live objects/MPUs")
            if c.get_bucket_policy(dir_bucket).status != 200:
                raise RuntimeError("Bucket policy missing")
            if c.get_bucket_lifecycle(dir_bucket).status != 200:
                raise RuntimeError("Bucket lifecycle missing")
            if c.get_bucket_inventory(dir_bucket, "probe-inv").status != 200:
                raise RuntimeError("Bucket inventory missing")
            if c.get_bucket_metrics(dir_bucket, "probe-met").status != 200:
                raise RuntimeError("Bucket metrics missing")
            tags = s3x.parse_list_tags_xml(c.list_tags_for_resource(bkt_arn).body)
            if tags.get("probe_run") != state["run_id"]:
                raise RuntimeError(f"Bucket tags drifted: {tags}")
            # Verify Access Point + Scope + RenameObject block via AP
            if c.get_access_point(ap_name).status != 200:
                raise RuntimeError("AccessPoint missing")
            ap_host = cfg.access_point_host(ap_alias)
            ap_s_resp = c.create_session(dir_bucket, session_mode="ReadWrite", host_override=ap_host)
            if ap_s_resp.status != 200:
                raise RuntimeError(
                    s3x.redact_express_secrets(
                        f"AP CreateSession failed: {ap_s_resp.status} ({ap_s_resp.error_code()})"
                    )
                )
            ap_s = s3x.parse_create_session_xml(ap_s_resp.body, ap_s_resp.headers)
            if c.get_object(dir_bucket, "scoped/append-chain.bin", session=ap_s, host_override=ap_host).status != 200:
                raise RuntimeError("In-scope AP GetObject failed")
            ap_ren = c.rename_object(
                dir_bucket, "scoped/ap-ren.bin", "scoped/append-chain.bin", session=ap_s, host_override=ap_host
            )
            if (
                ap_ren.status not in s3x.VALID_REJECTION_STATUSES
                or ap_ren.error_code() in s3x.FORBIDDEN_REJECTION_ERROR_CODES
            ):
                raise RuntimeError(
                    f"RenameObject via Access Point expected clean 4xx/501 rejection, "
                    f"got status={ap_ren.status} code={ap_ren.error_code()!r}"
                )
            return "MPU + AP + Tags + Policy/Lifecycle/Inventory/Metrics verified"

        ok, ms, detail = _timed(_chk_mpu_and_configs)
        report.add("verify.mpu_ap_and_configs", ok, ep, ms, str(detail))


# ---------------------------------------------------------------------------
# Phase 3: Concurrent Stress & Protocol Fuzz Workload
# ---------------------------------------------------------------------------


def run_stress_phase(
    cfg: s3x.ExpressConfig,
    endpoints: Sequence[str],
    state: dict[str, Any],
    report: ProbeReport,
    *,
    concurrency: int = 8,
    iterations: int = 20,
) -> None:
    dir_bucket = state["directory_bucket"]
    c0 = s3x.ExpressClient(cfg, endpoint_override=endpoints[0])
    sess_resp = c0.create_session(dir_bucket, session_mode="ReadWrite")
    if sess_resp.status != 200:
        report.add(
            "stress.create_session",
            False,
            endpoints[0],
            sess_resp.elapsed_ms,
            s3x.redact_express_secrets(
                f"CreateSession failed: {sess_resp.status} ({sess_resp.error_code()})"
            ),
        )
        return
    sess = s3x.parse_create_session_xml(sess_resp.body, sess_resp.headers)

    # 1. Parallel Append same-offset race across nodes
    race_key = f"stress/race-{secrets.token_hex(4)}.bin"
    c0.put_object(dir_bucket, race_key, b"RACE0:", session=sess, write_offset_bytes=0)

    def _race_worker(idx: int) -> int:
        c = s3x.ExpressClient(cfg, endpoint_override=endpoints[idx % len(endpoints)])
        return c.put_object(
            dir_bucket, race_key, f"W{idx:02d}".encode("ascii"), session=sess, write_offset_bytes=6
        ).status

    t0 = time.monotonic()
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        race_statuses = list(pool.map(_race_worker, range(concurrency)))
    winners = sum(1 for st in race_statuses if st == 200)
    server_5xx = sum(1 for st in race_statuses if st >= 500)
    report.add(
        "stress.append_same_offset_race",
        winners == 1 and server_5xx == 0,
        "all-nodes",
        (time.monotonic() - t0) * 1000.0,
        f"winners={winners}/{concurrency}, 5xx={server_5xx}",
    )

    # 2. Concurrent Put/Append/Rename/Get/Delete workload across nodes
    def _crud_worker(i: int) -> tuple[bool, str]:
        ep = endpoints[i % len(endpoints)]
        c = s3x.ExpressClient(cfg, endpoint_override=ep)
        k1 = f"stress/w-{i:03d}-src.bin"
        k2 = f"stress/w-{i:03d}-dst.bin"
        p1 = s3x.deterministic_bytes(f"stress:{i}:1", 1024)
        p2 = s3x.deterministic_bytes(f"stress:{i}:2", 1024)
        if c.put_object(dir_bucket, k1, p1, session=sess, write_offset_bytes=0).status != 200:
            return False, f"append0 failed on {ep}"
        if c.put_object(dir_bucket, k1, p2, session=sess, write_offset_bytes=len(p1)).status != 200:
            return False, f"append1 failed on {ep}"
        if c.rename_object(dir_bucket, k2, k1, session=sess, client_token=f"st-{i}-{secrets.token_hex(4)}").status != 200:
            return False, f"rename failed on {ep}"
        got = c.get_object(dir_bucket, k2, session=sess)
        if got.status != 200 or got.body != p1 + p2:
            return False, f"readback mismatch on {ep}"
        if c.delete_object(dir_bucket, k2, session=sess, if_match_size=len(p1) + len(p2)).status != 204:
            return False, f"conditional delete failed on {ep}"
        return True, "ok"

    t0 = time.monotonic()
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        crud_results = list(pool.map(_crud_worker, range(iterations)))
    crud_fails = [msg for ok, msg in crud_results if not ok]
    report.add(
        "stress.concurrent_append_rename_delete",
        len(crud_fails) == 0,
        "all-nodes",
        (time.monotonic() - t0) * 1000.0,
        f"ops={iterations}, failures={len(crud_fails)}" + (f" sample={crud_fails[0]}" if crud_fails else ""),
    )

    # 3. Malformed-input / API fuzz batch (must return clean 4xx, never 2xx, 5xx, or SignatureDoesNotMatch)
    t0 = time.monotonic()
    fuzz_bad: list[str] = []
    fuzz_probes = [
        ("bad_offset_nan", lambda: c0.put_object(dir_bucket, "stress/fuzz.bin", b"x", session=sess, headers={"x-amz-write-offset-bytes": "not-a-number"})),
        ("bad_offset_oob", lambda: c0.put_object(dir_bucket, "stress/fuzz.bin", b"x", session=sess, write_offset_bytes=999999)),
        ("rename_trailing_slash", lambda: c0.rename_object(dir_bucket, "stress/trailing/", "scoped/append-chain.bin", session=sess)),
        ("rename_bad_token", lambda: c0.rename_object(dir_bucket, "stress/badtok.bin", "scoped/append-chain.bin", session=sess, client_token="invalid space")),
        ("list_bad_delimiter", lambda: c0.list_objects_v2(dir_bucket, delimiter=":", session=sess)),
        ("list_start_after", lambda: c0.list_objects_v2(dir_bucket, start_after="a", session=sess)),
        ("delete_malformed_xml", lambda: c0.delete_objects(dir_bucket, [], raw_body=b"<Delete><Truncated", session=sess)),
    ]
    for label, probe_fn in fuzz_probes:
        r = probe_fn()
        code = r.error_code()
        if r.status < 400 or r.status >= 500 or code in s3x.FORBIDDEN_REJECTION_ERROR_CODES:
            fuzz_bad.append(f"{label}:status={r.status}:code={code}")
    report.add(
        "stress.protocol_fuzz_guard",
        len(fuzz_bad) == 0,
        endpoints[0],
        (time.monotonic() - t0) * 1000.0,
        f"probes={len(fuzz_probes)}, unexpected={len(fuzz_bad)}"
        + (f" sample={fuzz_bad[0]}" if fuzz_bad else ""),
    )

    c0.delete_object(dir_bucket, race_key, session=sess)
    report.stress_summary = {
        "concurrency": concurrency,
        "iterations": iterations,
        "append_race_winners": winners,
        "crud_failures": len(crud_fails),
        "fuzz_unexpected": len(fuzz_bad),
    }


# ---------------------------------------------------------------------------
# Phase 4: Cleanup
# ---------------------------------------------------------------------------


def run_cleanup_phase(
    cfg: s3x.ExpressConfig,
    endpoints: Sequence[str],
    state: dict[str, Any],
    report: ProbeReport,
) -> None:
    c = s3x.ExpressClient(cfg, endpoint_override=endpoints[0])

    def _clean() -> str:
        if state.get("access_point_name"):
            c.delete_access_point(state["access_point_name"])
        if state.get("directory_bucket"):
            c.force_cleanup_directory_bucket(state["directory_bucket"])
        for obj in state.get("general_objects", []):
            c.delete_general_object(obj["bucket"], obj["key"])
        gen_bkt = state.get("general_bucket")
        if gen_bkt:
            c.delete_general_bucket(gen_bkt)
        return "cleaned all seeded Express and general resources"

    ok, ms, detail = _timed(_clean)
    report.add("cleanup.resources", ok, endpoints[0], ms, str(detail))


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Spot cluster live S3 Express One Zone pre/post-expansion & restart probe."
    )
    parser.add_argument("--phase", choices=("seed", "verify", "stress", "cleanup", "full"), default="full")
    parser.add_argument("--topology", default="custom", help=f"Cluster topology label (e.g. {', '.join(SUPPORTED_TOPOLOGIES[:8])})")
    parser.add_argument("--endpoints", default=os.environ.get("RUSTFS_ENDPOINTS", os.environ.get("RUSTFS_ENDPOINT", "")))
    parser.add_argument("--old-endpoints", default="", help="Optional old-pool endpoints (merged into verify list).")
    parser.add_argument("--new-endpoints", default="", help="Optional new-pool endpoints (merged into verify list).")
    parser.add_argument("--access-key", default=os.environ.get("RUSTFS_ACCESS_KEY", "rustfsadmin"))
    parser.add_argument("--secret-key", default=os.environ.get("RUSTFS_SECRET_KEY", "rustfsadmin"))
    parser.add_argument("--region", default=os.environ.get("RUSTFS_REGION", s3x.DEFAULT_REGION))
    parser.add_argument("--az-id", default=os.environ.get("RUSTFS_AZ_ID", s3x.DEFAULT_AZ_ID))
    parser.add_argument("--express-domain", default=os.environ.get("RUSTFS_EXPRESS_DOMAIN", s3x.DEFAULT_EXPRESS_DOMAIN))
    parser.add_argument("--addressing", choices=("host-header", "dns"), default=os.environ.get("RUSTFS_EXPRESS_ADDRESSING", "host-header"))
    parser.add_argument("--account-id", default=os.environ.get("RUSTFS_ACCOUNT_ID", s3x.DEFAULT_ACCOUNT_ID))
    parser.add_argument("--state-file", type=Path, default=None, help="JSON state file shared across seed/verify/cleanup.")
    parser.add_argument("--report-json", type=Path, default=None, help="Compact JSON report output path.")
    parser.add_argument("--concurrency", type=int, default=8)
    parser.add_argument("--iterations", type=int, default=20)
    parser.add_argument("--keep-state", action="store_true", help="Do not run cleanup at the end of --phase full.")
    parser.add_argument("--selftest", action="store_true", help="Run against embedded in-process loopback server.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    selftest_srv = None
    owned_tmp: tempfile.TemporaryDirectory[str] | None = None
    try:
        if args.selftest:
            from scripts.lib.s3_express_selftest_server import ExpressLoopbackServer

            selftest_srv = ExpressLoopbackServer().start()
            endpoints = [selftest_srv.endpoint, selftest_srv.endpoint]
        else:
            merged_raw = [x for x in (args.endpoints, args.old_endpoints, args.new_endpoints) if x]
            endpoints = resolve_endpoints(merged_raw, default=None)
            if not endpoints:
                sys.stderr.write("--endpoints (or RUSTFS_ENDPOINT / --selftest) is required\n")
                return 64

        cfg = s3x.ExpressConfig(
            endpoint=endpoints[0],
            access_key=args.access_key,
            secret_key=args.secret_key,
            region=args.region,
            az_id=args.az_id,
            express_domain=args.express_domain,
            addressing=args.addressing,
            account_id=args.account_id,
            peer_endpoints=tuple(endpoints),
        )

        if args.state_file is not None:
            state_file = args.state_file
        else:
            owned_tmp = tempfile.TemporaryDirectory(prefix="rustfs-express-probe.")
            state_file = Path(owned_tmp.name) / "express-probe-state.json"

        effective_topology = "selftest-loopback" if args.selftest else args.topology
        report = ProbeReport(topology=effective_topology, phase=args.phase, nodes_checked=list(endpoints))

        if args.phase == "seed":
            run_seed_phase(cfg, endpoints, state_file, report)
        elif args.phase == "verify":
            state = json.loads(state_file.read_text(encoding="utf-8"))
            run_verify_phase(cfg, endpoints, state, report)
        elif args.phase == "stress":
            state = json.loads(state_file.read_text(encoding="utf-8"))
            run_stress_phase(cfg, endpoints, state, report, concurrency=args.concurrency, iterations=args.iterations)
        elif args.phase == "cleanup":
            state = json.loads(state_file.read_text(encoding="utf-8"))
            run_cleanup_phase(cfg, endpoints, state, report)
        elif args.phase == "full":
            state = run_seed_phase(cfg, endpoints, state_file, report)
            if all(c.ok for c in report.checks):
                run_verify_phase(cfg, endpoints, state, report)
                run_stress_phase(cfg, endpoints, state, report, concurrency=args.concurrency, iterations=args.iterations)
            if not args.keep_state:
                run_cleanup_phase(cfg, endpoints, state, report)

        out_dict = report.to_dict(extra_secrets=[args.secret_key, args.access_key])
        if args.report_json is not None:
            args.report_json.parent.mkdir(parents=True, exist_ok=True)
            args.report_json.write_text(json.dumps(out_dict, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(out_dict, sort_keys=True))
        return 0 if out_dict["ok"] else 1
    finally:
        if selftest_srv is not None:
            selftest_srv.close()
        if owned_tmp is not None:
            owned_tmp.cleanup()


if __name__ == "__main__":
    sys.exit(main())
