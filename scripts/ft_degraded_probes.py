#!/usr/bin/env python3
"""Fault-tolerance and degraded-startup probe suite (FT-HEALTH-01..FT-LISTPARTS-DEGRADED-01).

Covers:
- FT-HEALTH-01 (#9815): /minio/health/cluster & /minio/health/cluster/read return 200
  with 1 peer down while quorum holds; /health/ready rejects pre-init and 100%-ENOSPC
  while DELETE still reclaims space.
- FT-DEGRADED-START-01 (#9350): 1x2 (data==parity) 1-drive loss read-only startup,
  single-node 4-drive 1 missing path startup, 4x4 1 missing local drive startup.
- FT-EC1-01 (#9474, #9480): 3x1 (EC:1) degraded missing-key DELETE never returns 500;
  stale pool.bin rejoin + second drive replacement recovery.
- FT-PARITY-UPGRADE-01 (#9675): opt-in write-time parity upgrade on offline drive
  survives a second node outage.
- FT-COPY-DEGRADED-01 (#8025): server-side CopyObject succeeds while 1 of 4 nodes is offline.
- FT-LISTPARTS-DEGRADED-01 (#10678): ListParts on 0-part uploads returns 200 with empty Parts
  while 1 node is offline, for uploads created before or during the outage.

Standard library only with pluggable fault-injection controller for both live
clusters and deterministic local mock verification.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any, Mapping, Protocol, Sequence

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.lib.s3_sigv4 import (
    CaseFailed,
    SigV4Client,
    deterministic_bytes,
    require_error,
    require_status,
    run_case_suite,
    sha256_hex,
    unique_bucket,
    xml_find_all,
    xml_find_text,
)


class FaultController(Protocol):
    """Abstract fault injection & topology lifecycle controller."""

    def inject_fault(self, action: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]: ...


@dataclass
class CommandFaultController:
    """Executes an operator-supplied fault-injection hook returning JSON."""

    hook_cmd: str | None = None

    def inject_fault(self, action: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        if not self.hook_cmd:
            raise CaseFailed(f"live fault action {action!r} requires --fault-hook-cmd")
        proc = subprocess.run(
            self.hook_cmd,
            shell=True,
            capture_output=True,
            text=True,
            timeout=120,
            env={
                **os.environ,
                "FT_ACTION": action,
                "FT_PARAMS_JSON": json.dumps(dict(params or {})),
            },
        )
        if proc.returncode != 0:
            raise CaseFailed(f"fault hook failed for {action}: {proc.stderr.strip()}")
        return json.loads(proc.stdout) if proc.stdout.strip() else {}


@dataclass
class FtProbeContext:
    client: SigV4Client
    controller: FaultController


def _set_state(ctx: FtProbeContext, state: str) -> dict[str, Any]:
    res = ctx.controller.inject_fault("set_state", {"state": state})
    if not isinstance(res, Mapping):
        raise CaseFailed(f"fault controller returned non-mapping for state {state!r}: {res!r}")
    if res.get("applied") is False or res.get("ok") is False:
        raise CaseFailed(f"fault controller did not apply state {state!r}: {res!r}")
    if "state" in res and res.get("state") != state:
        raise CaseFailed(f"fault controller reported state {res.get('state')!r}, expected {state!r}")
    return dict(res)


def case_ft_health_01(ctx: FtProbeContext) -> dict[str, Any]:
    """FT-HEALTH-01: cluster health 200 on 1-peer outage; /health/ready rejects pre-init & ENOSPC while DELETE works (#9815)."""
    client = ctx.client
    bucket = unique_bucket("ft-health")
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket ft-health")
    require_status(client.request("PUT", f"/{bucket}/reclaim.bin", body=b"space-holder"), 200, "PUT reclaim.bin")

    try:
        # 1. Pre-init readiness check must NOT prematurely return 200.
        ctx.controller.inject_fault("set_state", {"state": "pre_init"})
        pre_ready = client.request("GET", "/health/ready", sign=False)
        if pre_ready.status == 200:
            raise CaseFailed("pre-init /health/ready prematurely returned HTTP 200")
        require_status(pre_ready, (503, 500), "pre-init /health/ready")

        # 2. Single peer down while quorum holds -> /minio/health/cluster & /minio/health/cluster/read return 200 (#9815).
        ctx.controller.inject_fault("set_state", {"state": "one_peer_down_quorum_ok"})
        hc = client.request("GET", "/minio/health/cluster", sign=False)
        require_status(hc, 200, "/minio/health/cluster with 1 peer down & quorum ok")
        hcr = client.request("GET", "/minio/health/cluster/read", sign=False)
        require_status(hcr, 200, "/minio/health/cluster/read with 1 peer down & quorum ok")

        # 3. 100%-ENOSPC -> /health/ready rejects (503), PUT fails, DELETE still succeeds to free space.
        ctx.controller.inject_fault("set_state", {"state": "enospc_full"})
        enospc_ready = client.request("GET", "/health/ready", sign=False)
        if enospc_ready.status == 200:
            raise CaseFailed("100%-ENOSPC /health/ready returned 200 instead of 503")
        require_status(enospc_ready, 503, "ENOSPC /health/ready")

        put_full = client.request("PUT", f"/{bucket}/overflow.bin", body=b"too-full")
        if put_full.status == 200:
            raise CaseFailed("PUT succeeded despite 100%-ENOSPC state")

        del_reclaim = client.request("DELETE", f"/{bucket}/reclaim.bin")
        require_status(del_reclaim, (200, 204), "DELETE under ENOSPC must still reclaim space")
    finally:
        ctx.controller.inject_fault("set_state", {"state": "healthy"})

    return {
        "pre_init_status": pre_ready.status,
        "cluster_health_status": hc.status,
        "cluster_read_status": hcr.status,
        "enospc_ready_status": enospc_ready.status,
        "enospc_delete_status": del_reclaim.status,
    }


def case_ft_degraded_start_01(ctx: FtProbeContext) -> dict[str, Any]:
    """FT-DEGRADED-START-01: 1x2 read-only startup, 1x4 missing path startup, and 4x4 missing local drive startup (#9350)."""
    results: dict[str, Any] = {}

    # A: 1x2 (data==parity) with 1 drive lost starts read-only (GET 200, PUT rejected, no crash-loop).
    st_1x2 = ctx.controller.inject_fault("degraded_startup", {"topology": "1x2", "missing_drives": 1})
    if not st_1x2.get("started"):
        raise CaseFailed(f"1x2 degraded startup failed to start: {st_1x2!r}")
    ep_1x2 = st_1x2.get("endpoint") or ctx.client.endpoint
    c1 = SigV4Client(ep_1x2, ctx.client.access_key, ctx.client.secret_key, region=ctx.client.region)
    r_get = c1.request("GET", "/degraded-1x2/seed.bin")
    require_status(r_get, 200, "1x2 degraded startup read-only GET")
    if st_1x2.get("expected_sha256") and sha256_hex(r_get.body) != st_1x2["expected_sha256"]:
        raise CaseFailed("1x2 degraded GET returned corrupted bytes")
    r_put = c1.request("PUT", "/degraded-1x2/should-reject.bin", body=b"no-write-quorum")
    if r_put.status == 200:
        raise CaseFailed("1x2 with 1/2 drives lost accepted PUT instead of read-only refusal")
    results["1x2"] = {"started": True, "get": r_get.status, "put": r_put.status}

    # B: single-node 4-drive with 1 missing path starts cleanly and serves read+write.
    st_1x4 = ctx.controller.inject_fault("degraded_startup", {"topology": "1x4", "missing_drives": 1})
    if not st_1x4.get("started"):
        raise CaseFailed(f"1x4 missing-path startup failed: {st_1x4!r}")
    c2 = SigV4Client(st_1x4.get("endpoint") or ctx.client.endpoint, ctx.client.access_key, ctx.client.secret_key, region=ctx.client.region)
    payload_1x4 = deterministic_bytes("ft-1x4", 512)
    require_status(c2.request("PUT", "/degraded-1x4/write.bin", body=payload_1x4), 200, "1x4 degraded PUT")
    g_1x4 = c2.request("GET", "/degraded-1x4/write.bin")
    require_status(g_1x4, 200, "1x4 degraded GET")
    if sha256_hex(g_1x4.body) != sha256_hex(payload_1x4):
        raise CaseFailed("1x4 degraded readback mismatch")
    results["1x4"] = {"started": True, "put": 200, "get": 200}

    # C: 4x4 with 1 missing local drive starts cleanly and serves read+write.
    st_4x4 = ctx.controller.inject_fault("degraded_startup", {"topology": "4x4", "missing_drives": 1})
    if not st_4x4.get("started"):
        raise CaseFailed(f"4x4 missing local drive startup failed: {st_4x4!r}")
    c3 = SigV4Client(st_4x4.get("endpoint") or ctx.client.endpoint, ctx.client.access_key, ctx.client.secret_key, region=ctx.client.region)
    payload_4x4 = deterministic_bytes("ft-4x4", 512)
    require_status(c3.request("PUT", "/degraded-4x4/write.bin", body=payload_4x4), 200, "4x4 degraded PUT")
    g_4x4 = c3.request("GET", "/degraded-4x4/write.bin")
    require_status(g_4x4, 200, "4x4 degraded GET")
    if sha256_hex(g_4x4.body) != sha256_hex(payload_4x4):
        raise CaseFailed("4x4 degraded readback mismatch")
    results["4x4"] = {"started": True, "put": 200, "get": 200}

    return results


def case_ft_ec1_01(ctx: FtProbeContext) -> dict[str, Any]:
    """FT-EC1-01: 3x1 (EC:1) degraded missing-key DELETE never returns 500; stale pool.bin rejoin + 2nd drive replace (#9474, #9480)."""
    client = ctx.client
    bucket = unique_bucket("ft-ec1")
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket ft-ec1")
    payload = deterministic_bytes("ft-ec1-seed", 2048)
    require_status(client.request("PUT", f"/{bucket}/persist.bin", body=payload), 200, "PUT persist.bin")

    # 1. Take 1 drive offline in 3x1 (EC:1); DELETE missing key must NEVER return 500 (#9474).
    ctx.controller.inject_fault("ec1_offline_node", {"node": 2})
    del_missing = client.request("DELETE", f"/{bucket}/never-existed-key.txt")
    if del_missing.status >= 500:
        raise CaseFailed(f"3x1 EC:1 degraded missing-key DELETE returned HTTP {del_missing.status}")
    require_status(del_missing, (200, 204, 404), "3x1 EC:1 degraded missing-key DELETE")

    # 2. Advance pool.bin while node 2 is offline, rejoin node 2 with stale pool.bin, verify pool.bin sync,
    #    then replace/format node 3 drive and verify cluster survival + object readability (#9480).
    rejoin = ctx.controller.inject_fault("ec1_stale_poolbin_rejoin_and_replace", {"stale_node": 2, "replace_node": 3})
    if not rejoin.get("pool_bin_synced"):
        raise CaseFailed(f"stale pool.bin rejoin did not sync pool.bin before second drive replacement: {rejoin!r}")
    if not rejoin.get("cluster_alive"):
        raise CaseFailed(f"3x1 cluster died during second drive replacement after stale rejoin: {rejoin!r}")

    after_get = client.request("GET", f"/{bucket}/persist.bin")
    require_status(after_get, 200, "GET persist.bin after stale rejoin + second drive replace")
    if sha256_hex(after_get.body) != sha256_hex(payload):
        raise CaseFailed("object corrupted after EC:1 stale pool.bin rejoin + drive replacement")
    return {"missing_delete_status": del_missing.status, "rejoin": rejoin}


def case_ft_parity_upgrade_01(ctx: FtProbeContext) -> dict[str, Any]:
    """FT-PARITY-UPGRADE-01: Opt-in write-time parity upgrade on offline drive survives second node outage (#9675)."""
    client = ctx.client
    bucket = unique_bucket("ft-parity")
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket ft-parity")
    upgraded_payload = deterministic_bytes("parity-upgraded", 4096)
    control_payload = deterministic_bytes("parity-control", 4096)

    # First drive offline; write control object WITHOUT parity upgrade, and upgraded object WITH opt-in upgrade.
    ctx.controller.inject_fault("parity_setup", {"offline_drives": 1, "upgrade_enabled": False})
    require_status(client.request("PUT", f"/{bucket}/control.bin", body=control_payload), 200, "PUT control object")

    ctx.controller.inject_fault("parity_setup", {"offline_drives": 1, "upgrade_enabled": True})
    require_status(client.request("PUT", f"/{bucket}/upgraded.bin", body=upgraded_payload), 200, "PUT parity-upgraded object")

    # Induce second node outage exceeding baseline parity.
    ctx.controller.inject_fault("parity_second_node_outage", {"total_offline_drives": 5})
    try:
        up_get = client.request("GET", f"/{bucket}/upgraded.bin")
        require_status(up_get, 200, "GET parity-upgraded object under second node outage")
        if sha256_hex(up_get.body) != sha256_hex(upgraded_payload):
            raise CaseFailed("parity-upgraded object readback SHA-256 mismatch")

        ctrl_get = client.request("GET", f"/{bucket}/control.bin")
        if ctrl_get.status == 200:
            raise CaseFailed("control object without parity upgrade unexpectedly succeeded under double outage (vacuous fault)")
    finally:
        ctx.controller.inject_fault("set_state", {"state": "healthy"})

    return {"upgraded_get": up_get.status, "control_get": ctrl_get.status}


def case_ft_copy_degraded_01(ctx: FtProbeContext) -> dict[str, Any]:
    """FT-COPY-DEGRADED-01: Server-side CopyObject succeeds while 1 of 4 nodes is offline (#8025)."""
    client = ctx.client
    bucket = unique_bucket("ft-copy")
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket ft-copy")
    payload = deterministic_bytes("ft-copy-src", 8192)
    require_status(client.request("PUT", f"/{bucket}/src.bin", body=payload), 200, "PUT copy source")

    ctx.controller.inject_fault("set_state", {"state": "one_peer_down_quorum_ok"})
    try:
        copy_resp = client.request(
            "PUT",
            f"/{bucket}/dst.bin",
            headers={"x-amz-copy-source": f"/{bucket}/src.bin"},
        )
        require_status(copy_resp, 200, "server-side CopyObject with 1 of 4 nodes offline")
        etag = xml_find_text(copy_resp.xml(), "ETag")
        if not etag:
            raise CaseFailed("CopyObject under 1-node outage returned empty ETag")

        get_dst = client.request("GET", f"/{bucket}/dst.bin")
        require_status(get_dst, 200, "GET copied destination under 1-node outage")
        if sha256_hex(get_dst.body) != sha256_hex(payload):
            raise CaseFailed("copied object SHA-256 mismatch under 1-node outage")
    finally:
        ctx.controller.inject_fault("set_state", {"state": "healthy"})

    return {"bucket": bucket, "copy_etag": etag}


def case_ft_list_parts_degraded_01(ctx: FtProbeContext) -> dict[str, Any]:
    """FT-LISTPARTS-DEGRADED-01: ListParts on 0-part uploads returns 200 empty Parts while 1 node is offline (#10678)."""
    client = ctx.client
    bucket = unique_bucket("ft-listparts")
    pre_key = "pre-offline.bin"
    during_key = "degraded-new.bin"
    subq_key = "subquorum-check.bin"
    bucket_created = False
    pre_upload_id: str | None = None
    during_upload_id: str | None = None
    subq_upload_id: str | None = None
    created_pre_id: str | None = None
    created_during_id: str | None = None
    created_subq_id: str | None = None
    primary_exc: BaseException | None = None

    def create_upload(key: str, label: str) -> str:
        resp = client.request("POST", f"/{bucket}/{key}", query={"uploads": ""})
        require_status(resp, 200, label)
        upload_id = xml_find_text(resp.xml(), "UploadId")
        if not upload_id:
            raise CaseFailed(f"{label}: CreateMultipartUpload returned empty UploadId")
        return upload_id

    def assert_list_parts(
        key: str,
        upload_id: str,
        expected_parts: Sequence[tuple[str, str, int]],
        label: str,
    ) -> None:
        resp = client.request("GET", f"/{bucket}/{key}", query={"uploadId": upload_id})
        require_status(resp, 200, label)
        root = resp.xml()
        root_tag = root.tag.rsplit("}", 1)[-1]
        if root_tag != "ListPartsResult":
            raise CaseFailed(f"{label}: expected root XML tag 'ListPartsResult', got {root_tag!r}")
        resp_bucket = xml_find_text(root, "Bucket")
        if resp_bucket != bucket:
            raise CaseFailed(f"{label}: expected Bucket={bucket!r}, got {resp_bucket!r}")
        resp_key = xml_find_text(root, "Key")
        if resp_key != key:
            raise CaseFailed(f"{label}: expected Key={key!r}, got {resp_key!r}")
        resp_upload_id = xml_find_text(root, "UploadId")
        if resp_upload_id != upload_id:
            raise CaseFailed(f"{label}: expected UploadId={upload_id!r}, got {resp_upload_id!r}")
        is_truncated = xml_find_text(root, "IsTruncated")
        if is_truncated != "false":
            raise CaseFailed(f"{label}: expected IsTruncated='false', got {is_truncated!r}")
        actual_parts = [
            (
                xml_find_text(part, "PartNumber"),
                (xml_find_text(part, "ETag") or "").strip().strip('"'),
                xml_find_text(part, "Size"),
            )
            for part in xml_find_all(root, "Part")
        ]
        expected_tuples = [
            (part_num, etag.strip().strip('"'), str(size))
            for part_num, etag, size in expected_parts
        ]
        if actual_parts != expected_tuples:
            raise CaseFailed(f"{label}: expected parts {expected_tuples!r}, got {actual_parts!r}")

    try:
        require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket ft-listparts")
        bucket_created = True

        pre_upload_id = create_upload(pre_key, "CreateMultipartUpload before 1-node outage")
        created_pre_id = pre_upload_id
        subq_upload_id = create_upload(subq_key, "CreateMultipartUpload for sub-quorum outage check")
        created_subq_id = subq_upload_id

        _set_state(ctx, "one_peer_down_quorum_ok")

        # Both pre-existing and newly initiated 0-part uploads must return 200 with Parts=[] under 1-node loss.
        assert_list_parts(pre_key, pre_upload_id, [], "ListParts 0-part pre-outage upload")

        during_upload_id = create_upload(during_key, "CreateMultipartUpload while 1 node is offline")
        created_during_id = during_upload_id
        assert_list_parts(during_key, during_upload_id, [], "ListParts 0-part degraded upload")

        part1_payload = deterministic_bytes("ft-listparts-part1", 4096)
        up_resp = client.request(
            "PUT",
            f"/{bucket}/{during_key}",
            query={"partNumber": "1", "uploadId": during_upload_id},
            body=part1_payload,
        )
        require_status(up_resp, 200, "UploadPart 1 while 1 node is offline")
        part1_etag = up_resp.header("etag")
        if not part1_etag or not part1_etag.strip('"'):
            raise CaseFailed("UploadPart 1 returned empty ETag while 1 node is offline")

        assert_list_parts(
            during_key,
            during_upload_id,
            [("1", part1_etag, len(part1_payload))],
            "ListParts after UploadPart 1",
        )

        # Verify aborted uploads reject ListParts with 404 NoSuchUpload.
        for key, uid in ((pre_key, pre_upload_id), (during_key, during_upload_id)):
            abort_resp = client.request("DELETE", f"/{bucket}/{key}", query={"uploadId": uid})
            require_status(abort_resp, (200, 204), f"AbortMultipartUpload {key} while 1 node is offline")
            if uid == pre_upload_id:
                pre_upload_id = None
            else:
                during_upload_id = None
            aborted_list = client.request("GET", f"/{bucket}/{key}", query={"uploadId": uid})
            require_error(aborted_list, 404, ("NoSuchUpload",), f"ListParts after AbortMultipartUpload {key}")

        # Verify sub-quorum outage fails closed with 503 ServiceUnavailable instead of returning 200 [].
        _set_state(ctx, "quorum_lost")
        subq_resp = client.request("GET", f"/{bucket}/{subq_key}", query={"uploadId": subq_upload_id})
        require_error(subq_resp, 503, ("ServiceUnavailable",), "ListParts under sub-quorum outage")

        _set_state(ctx, "healthy")
        abort_subq = client.request("DELETE", f"/{bucket}/{subq_key}", query={"uploadId": subq_upload_id})
        require_status(abort_subq, (200, 204), f"AbortMultipartUpload {subq_key} after recovery")
        subq_upload_id = None
    except BaseException as exc:
        primary_exc = exc
        raise
    finally:
        restore_exc: Exception | None = None
        try:
            _set_state(ctx, "healthy")
        except Exception as exc:
            restore_exc = exc
        for key, uid in (
            (pre_key, pre_upload_id),
            (during_key, during_upload_id),
            (subq_key, subq_upload_id),
        ):
            if uid is not None:
                try:
                    client.request("DELETE", f"/{bucket}/{key}", query={"uploadId": uid})
                except Exception:
                    pass
        if bucket_created:
            try:
                client.request("DELETE", f"/{bucket}")
            except Exception:
                pass
        if primary_exc is None and restore_exc is not None:
            raise restore_exc

    return {
        "bucket": bucket,
        "pre_upload_id": created_pre_id,
        "during_upload_id": created_during_id,
        "subq_upload_id": created_subq_id,
    }


CASES = {
    "FT-HEALTH-01": ("ClusterHealthQuorumAndEnospcReadiness", case_ft_health_01),
    "FT-DEGRADED-START-01": ("DegradedDriveLossStartupMatrix", case_ft_degraded_start_01),
    "FT-EC1-01": ("Ec1DegradedDeleteAndStalePoolbinRejoin", case_ft_ec1_01),
    "FT-PARITY-UPGRADE-01": ("WriteTimeParityUpgradeSurvivesSecondOutage", case_ft_parity_upgrade_01),
    "FT-COPY-DEGRADED-01": ("ServerSideCopyObjectWithOneNodeOffline", case_ft_copy_degraded_01),
    "FT-LISTPARTS-DEGRADED-01": ("EmptyListPartsWithOneNodeOffline", case_ft_list_parts_degraded_01),
}


def _extra_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--fault-hook-cmd", default=os.environ.get("RUSTFS_FT_FAULT_HOOK_CMD"))


def _build_ctx(args: argparse.Namespace, client: SigV4Client) -> FtProbeContext:
    return FtProbeContext(client=client, controller=CommandFaultController(hook_cmd=args.fault_hook_cmd))


def main(argv: Sequence[str] | None = None) -> int:
    return run_case_suite("ft-degraded-probes", CASES, argv, extra_args=_extra_args, build_context=_build_ctx)


if __name__ == "__main__":
    raise SystemExit(main())
