#!/usr/bin/env python3
"""Unit & mutation tests for scripts/ft_degraded_probes.py (FT-HEALTH-01..FT-LISTPARTS-DEGRADED-01)."""

from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
import threading
import unittest
from typing import Any, Mapping
import urllib.parse

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.lib.s3_sigv4 import CaseFailed, SigV4Client, sha256_hex
from scripts import ft_degraded_probes as mod


class _MockFtCluster:
    def __init__(self, defect: str | None = None) -> None:
        self.defect = defect
        self.lock = threading.Lock()
        self.state = "healthy"
        self.objects: dict[str, bytes] = {
            "/degraded-1x2/seed.bin": b"1x2-readonly-seed-bytes",
        }
        self.parity_upgraded_keys: set[str] = set()
        self.parity_upgrade_enabled = False
        self.double_outage = False
        self.ec1_degraded = False
        self.uploads: dict[tuple[str, str], dict[int, tuple[str, int]]] = {}
        self.upload_seq = 0
        self.list_parts_xml_ns = False
        self.restore_healthy_raises = False
        self.restore_healthy_fail_on_call: int | None = None
        self.restore_healthy_calls = 0


def _make_handler(cluster: _MockFtCluster):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args):
            pass

        def _send(self, status: int, body: bytes = b"", headers: dict[str, str] | None = None):
            self.send_response(status)
            hdrs = dict(headers or {})
            hdrs["Content-Length"] = str(len(body))
            for k, v in hdrs.items():
                self.send_header(k, v)
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _parse_target(self) -> tuple[str, dict[str, list[str]]]:
            parsed = urllib.parse.urlsplit(self.path)
            return parsed.path, urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        def do_POST(self):
            clean_path, query = self._parse_target()
            with cluster.lock:
                if "uploads" in query:
                    if cluster.state == "one_peer_down_quorum_ok" and cluster.defect == "degraded_create_mpu_503":
                        self._send(503, b"<Error><Code>ServiceUnavailable</Code></Error>")
                        return
                    cluster.upload_seq += 1
                    upload_id = f"upload-{cluster.upload_seq}"
                    cluster.uploads[(clean_path, upload_id)] = {}
                    body = f"<InitiateMultipartUploadResult><UploadId>{upload_id}</UploadId></InitiateMultipartUploadResult>".encode()
                    self._send(200, body, {"Content-Type": "application/xml"})
                    return
                self._send(404)

        def do_GET(self):
            clean_path, query = self._parse_target()
            with cluster.lock:
                if "uploadId" in query:
                    upload_id = query["uploadId"][0]
                    trimmed = clean_path.lstrip("/")
                    bucket_name, _, key_name = trimmed.partition("/")
                    ns_attr = ' xmlns="http://s3.amazonaws.com/doc/2006-03-01/"' if cluster.list_parts_xml_ns else ""

                    def render_list_parts(part_rows: list[tuple[int, str, int]]) -> bytes:
                        resp_bucket = "wrong-bucket" if cluster.defect == "list_parts_wrong_bucket" else bucket_name
                        resp_key = "wrong-key.bin" if cluster.defect == "list_parts_wrong_key" else key_name
                        resp_uid = "wrong-upload-id" if cluster.defect == "list_parts_wrong_upload_id" else upload_id
                        next_marker = part_rows[-1][0] if part_rows else 0
                        chunks = [
                            f"<ListPartsResult{ns_attr}>",
                            f"<Bucket>{resp_bucket}</Bucket>",
                            f"<Key>{resp_key}</Key>",
                            f"<UploadId>{resp_uid}</UploadId>",
                        ]
                        if cluster.defect != "list_parts_missing_is_truncated":
                            trunc_val = "true" if cluster.defect == "list_parts_truncated_true" else "false"
                            chunks.append(f"<IsTruncated>{trunc_val}</IsTruncated>")
                        chunks.append(f"<NextPartNumberMarker>{next_marker}</NextPartNumberMarker>")
                        for part_num, part_etag, part_size in part_rows:
                            chunks.append(
                                f"<Part><PartNumber>{part_num}</PartNumber>"
                                f"<ETag>{part_etag}</ETag><Size>{part_size}</Size></Part>"
                            )
                        chunks.append("</ListPartsResult>")
                        return "".join(chunks).encode()

                    parts = cluster.uploads.get((clean_path, upload_id))
                    if parts is None:
                        if cluster.defect == "aborted_list_parts_200":
                            self._send(200, render_list_parts([]), {"Content-Type": "application/xml"})
                            return
                        self._send(404, b"<Error><Code>NoSuchUpload</Code></Error>")
                        return
                    if cluster.state == "quorum_lost":
                        if cluster.defect == "subquorum_empty_list_parts_200":
                            self._send(200, render_list_parts([]), {"Content-Type": "application/xml"})
                            return
                        self._send(503, b"<Error><Code>ServiceUnavailable</Code></Error>")
                        return
                    if cluster.state == "one_peer_down_quorum_ok":
                        if not parts and clean_path.endswith("/pre-offline.bin") and cluster.defect == "degraded_pre_empty_list_parts_503":
                            self._send(503, b"<Error><Code>ServiceUnavailable</Code></Error>")
                            return
                        if not parts and clean_path.endswith("/degraded-new.bin") and cluster.defect == "degraded_new_empty_list_parts_503":
                            self._send(503, b"<Error><Code>ServiceUnavailable</Code></Error>")
                            return
                        if parts and cluster.defect == "degraded_nonempty_list_parts_503":
                            self._send(503, b"<Error><Code>ServiceUnavailable</Code></Error>")
                            return
                    if cluster.defect == "list_parts_malformed_xml":
                        self._send(200, b"<ListPartsResult><IsTruncated>false", {"Content-Type": "application/xml"})
                        return
                    if cluster.defect == "list_parts_wrong_root_tag":
                        body = (
                            f"<ListBucketResult><Bucket>{bucket_name}</Bucket><Key>{key_name}</Key>"
                            f"<UploadId>{upload_id}</UploadId><IsTruncated>false</IsTruncated></ListBucketResult>"
                        ).encode()
                        self._send(200, body, {"Content-Type": "application/xml"})
                        return
                    if not parts and cluster.defect == "empty_list_parts_phantom_part":
                        self._send(
                            200,
                            render_list_parts([(1, '"deadbeef"', 123)]),
                            {"Content-Type": "application/xml"},
                        )
                        return
                    if parts and cluster.defect == "nonempty_list_parts_missing_part":
                        self._send(200, render_list_parts([]), {"Content-Type": "application/xml"})
                        return
                    rows: list[tuple[int, str, int]] = []
                    for part_num in sorted(parts):
                        etag, size = parts[part_num]
                        if cluster.defect == "list_parts_wrong_etag":
                            etag = '"00000000000000000000000000000000"'
                        if cluster.defect == "list_parts_wrong_size":
                            size += 1
                        rows.append((part_num, etag, size))
                    self._send(200, render_list_parts(rows), {"Content-Type": "application/xml"})
                    return
                if clean_path == "/health/ready":
                    if cluster.state == "pre_init":
                        self._send(200 if cluster.defect == "pre_init_200" else 503)
                        return
                    if cluster.state == "enospc_full":
                        self._send(200 if cluster.defect == "enospc_ready_200" else 503)
                        return
                    self._send(200)
                    return
                if clean_path in ("/minio/health/cluster", "/minio/health/cluster/read"):
                    if cluster.state == "one_peer_down_quorum_ok":
                        self._send(503 if cluster.defect == "cluster_health_503" else 200)
                        return
                    self._send(200)
                    return
                if clean_path not in cluster.objects:
                    self._send(404, b"<Error><Code>NoSuchKey</Code></Error>")
                    return
                if cluster.double_outage:
                    upgraded = clean_path in cluster.parity_upgraded_keys
                    if upgraded and cluster.defect == "parity_upgrade_fails_double_outage":
                        self._send(503)
                        return
                    if not upgraded and cluster.defect != "control_survives_double_outage":
                        self._send(503)
                        return
                data = cluster.objects[clean_path]
                if cluster.defect == "corrupt_copy" and clean_path.endswith("/dst.bin"):
                    data = b"wrong-copy-bytes"
                self._send(200, data)

        def do_PUT(self):
            clean_path, query = self._parse_target()
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(length) if length > 0 else b""
            with cluster.lock:
                if "uploadId" in query and "partNumber" in query:
                    if cluster.state == "one_peer_down_quorum_ok" and cluster.defect == "degraded_upload_part_503":
                        self._send(503, b"<Error><Code>ServiceUnavailable</Code></Error>")
                        return
                    upload_id = query["uploadId"][0]
                    part_num = int(query["partNumber"][0])
                    parts = cluster.uploads.get((clean_path, upload_id))
                    if parts is None:
                        self._send(404, b"<Error><Code>NoSuchUpload</Code></Error>")
                        return
                    etag = f'"{hashlib.md5(body).hexdigest()}"'
                    parts[part_num] = (etag, len(body))
                    self._send(200, headers={"ETag": etag})
                    return
                if "/" not in clean_path.lstrip("/"):
                    self._send(200)
                    return
                if cluster.state == "enospc_full":
                    self._send(200 if cluster.defect == "enospc_put_200" else 507)
                    return
                if clean_path.startswith("/degraded-1x2/"):
                    self._send(200 if cluster.defect == "1x2_accepts_put" else 503)
                    return
                copy_src = self.headers.get("x-amz-copy-source")
                if copy_src:
                    if cluster.state == "one_peer_down_quorum_ok" and cluster.defect == "degraded_copy_503":
                        self._send(503, b"<Error><Code>ServiceUnavailable</Code></Error>")
                        return
                    src_path = "/" + copy_src.lstrip("/")
                    src_data = cluster.objects.get(src_path)
                    if src_data is None:
                        self._send(404)
                        return
                    cluster.objects[clean_path] = src_data
                    etag = f'"{hashlib.md5(src_data).hexdigest()}"'
                    self._send(200, f"<CopyObjectResult><ETag>{etag}</ETag></CopyObjectResult>".encode())
                    return
                cluster.objects[clean_path] = body
                if cluster.parity_upgrade_enabled:
                    cluster.parity_upgraded_keys.add(clean_path)
                self._send(200)

        def do_DELETE(self):
            clean_path, query = self._parse_target()
            with cluster.lock:
                if "uploadId" in query:
                    if cluster.state == "one_peer_down_quorum_ok" and cluster.defect == "degraded_abort_mpu_503":
                        self._send(503, b"<Error><Code>ServiceUnavailable</Code></Error>")
                        return
                    upload_id = query["uploadId"][0]
                    if (clean_path, upload_id) not in cluster.uploads:
                        self._send(404, b"<Error><Code>NoSuchUpload</Code></Error>")
                        return
                    cluster.uploads.pop((clean_path, upload_id), None)
                    self._send(204)
                    return
                if cluster.state == "enospc_full" and cluster.defect == "enospc_delete_fails":
                    self._send(507)
                    return
                if cluster.ec1_degraded and clean_path not in cluster.objects:
                    if cluster.defect == "ec1_delete_missing_500":
                        self._send(500, b"<Error><Code>InternalError</Code></Error>")
                        return
                    self._send(204)
                    return
                cluster.objects.pop(clean_path, None)
                self._send(204)

    return Handler


class _MockFaultController:
    def __init__(self, cluster: _MockFtCluster, endpoint: str) -> None:
        self.cluster = cluster
        self.endpoint = endpoint

    def inject_fault(self, action: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        p = dict(params or {})
        with self.cluster.lock:
            if action == "set_state":
                requested = str(p["state"])
                if requested == "healthy":
                    self.cluster.restore_healthy_calls += 1
                    fail_on = self.cluster.restore_healthy_fail_on_call
                    if self.cluster.restore_healthy_raises or (
                        fail_on is not None and self.cluster.restore_healthy_calls == fail_on
                    ):
                        raise RuntimeError("simulated set_state(healthy) failure")
                if self.cluster.defect == "noop_fault_injection":
                    return {"state": self.cluster.state}
                self.cluster.state = requested
                if self.cluster.state == "healthy":
                    self.cluster.double_outage = False
                    self.cluster.ec1_degraded = False
                return {"state": self.cluster.state}
            if action == "degraded_startup":
                topo = p["topology"]
                if self.cluster.defect == f"fail_start_{topo}":
                    return {"started": False, "endpoint": self.endpoint}
                return {
                    "started": True,
                    "endpoint": self.endpoint,
                    "expected_sha256": sha256_hex(b"1x2-readonly-seed-bytes") if topo == "1x2" else None,
                }
            if action == "ec1_offline_node":
                self.cluster.ec1_degraded = True
                return {"offline": p["node"]}
            if action == "ec1_stale_poolbin_rejoin_and_replace":
                if self.cluster.defect == "ec1_poolbin_not_synced":
                    return {"pool_bin_synced": False, "cluster_alive": True}
                if self.cluster.defect == "ec1_cluster_died":
                    return {"pool_bin_synced": True, "cluster_alive": False}
                return {"pool_bin_synced": True, "cluster_alive": True}
            if action == "parity_setup":
                self.cluster.parity_upgrade_enabled = bool(p.get("upgrade_enabled"))
                return {"upgrade_enabled": self.cluster.parity_upgrade_enabled}
            if action == "parity_second_node_outage":
                self.cluster.double_outage = True
                return {"double_outage": True}
            return {}


class FtDegradedProbesTests(unittest.TestCase):
    def _run(
        self,
        case_id: str,
        defect: str | None = None,
        *,
        cluster: _MockFtCluster | None = None,
    ):
        cluster = cluster or _MockFtCluster(defect=defect)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(cluster))
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            ep = f"http://127.0.0.1:{srv.server_port}"
            ctx = mod.FtProbeContext(
                client=SigV4Client(ep, "ak", "sk"),
                controller=_MockFaultController(cluster, ep),
            )
            _, fn = mod.CASES[case_id]
            return fn(ctx)
        finally:
            srv.shutdown()
            srv.server_close()
            thread.join(timeout=2)

    def test_all_ft_cases_pass_against_compliant_stub(self):
        self.assertIn("FT-LISTPARTS-DEGRADED-01", mod.CASES)
        for cid in mod.CASES:
            with self.subTest(case=cid):
                res = self._run(cid)
                self.assertIsInstance(res, dict)

    def test_mutations_fail_every_ft_oracle(self):
        mutations = [
            ("FT-HEALTH-01", "pre_init_200"),
            ("FT-HEALTH-01", "cluster_health_503"),
            ("FT-HEALTH-01", "enospc_ready_200"),
            ("FT-HEALTH-01", "enospc_put_200"),
            ("FT-HEALTH-01", "enospc_delete_fails"),
            ("FT-DEGRADED-START-01", "fail_start_1x2"),
            ("FT-DEGRADED-START-01", "1x2_accepts_put"),
            ("FT-DEGRADED-START-01", "fail_start_1x4"),
            ("FT-DEGRADED-START-01", "fail_start_4x4"),
            ("FT-EC1-01", "ec1_delete_missing_500"),
            ("FT-EC1-01", "ec1_poolbin_not_synced"),
            ("FT-EC1-01", "ec1_cluster_died"),
            ("FT-PARITY-UPGRADE-01", "parity_upgrade_fails_double_outage"),
            ("FT-PARITY-UPGRADE-01", "control_survives_double_outage"),
            ("FT-COPY-DEGRADED-01", "degraded_copy_503"),
            ("FT-COPY-DEGRADED-01", "corrupt_copy"),
            ("FT-LISTPARTS-DEGRADED-01", "degraded_create_mpu_503"),
            ("FT-LISTPARTS-DEGRADED-01", "degraded_pre_empty_list_parts_503"),
            ("FT-LISTPARTS-DEGRADED-01", "degraded_new_empty_list_parts_503"),
            ("FT-LISTPARTS-DEGRADED-01", "empty_list_parts_phantom_part"),
            ("FT-LISTPARTS-DEGRADED-01", "degraded_upload_part_503"),
            ("FT-LISTPARTS-DEGRADED-01", "degraded_nonempty_list_parts_503"),
            ("FT-LISTPARTS-DEGRADED-01", "nonempty_list_parts_missing_part"),
            ("FT-LISTPARTS-DEGRADED-01", "degraded_abort_mpu_503"),
            ("FT-LISTPARTS-DEGRADED-01", "noop_fault_injection"),
            ("FT-LISTPARTS-DEGRADED-01", "list_parts_malformed_xml"),
            ("FT-LISTPARTS-DEGRADED-01", "list_parts_wrong_root_tag"),
            ("FT-LISTPARTS-DEGRADED-01", "list_parts_wrong_bucket"),
            ("FT-LISTPARTS-DEGRADED-01", "list_parts_wrong_key"),
            ("FT-LISTPARTS-DEGRADED-01", "list_parts_wrong_upload_id"),
            ("FT-LISTPARTS-DEGRADED-01", "list_parts_missing_is_truncated"),
            ("FT-LISTPARTS-DEGRADED-01", "list_parts_truncated_true"),
            ("FT-LISTPARTS-DEGRADED-01", "list_parts_wrong_etag"),
            ("FT-LISTPARTS-DEGRADED-01", "list_parts_wrong_size"),
            ("FT-LISTPARTS-DEGRADED-01", "aborted_list_parts_200"),
            ("FT-LISTPARTS-DEGRADED-01", "subquorum_empty_list_parts_200"),
        ]
        for cid, defect in mutations:
            with self.subTest(case=cid, defect=defect):
                with self.assertRaises(CaseFailed):
                    self._run(cid, defect=defect)

    def test_list_parts_accepts_s3_xml_namespace(self):
        cluster = _MockFtCluster()
        cluster.list_parts_xml_ns = True
        res = self._run("FT-LISTPARTS-DEGRADED-01", cluster=cluster)
        self.assertIsInstance(res, dict)
        self.assertEqual(cluster.uploads, {})

    def test_list_parts_preserves_primary_case_failed_when_restore_healthy_raises(self):
        cluster = _MockFtCluster(defect="subquorum_empty_list_parts_200")
        cluster.restore_healthy_raises = True
        with self.assertRaises(CaseFailed):
            self._run("FT-LISTPARTS-DEGRADED-01", cluster=cluster)
        self.assertGreaterEqual(cluster.restore_healthy_calls, 1)
        self.assertEqual(cluster.uploads, {})

    def test_list_parts_surfaces_restore_failure_when_no_primary_error(self):
        cluster = _MockFtCluster()
        cluster.restore_healthy_fail_on_call = 2
        with self.assertRaises(RuntimeError):
            self._run("FT-LISTPARTS-DEGRADED-01", cluster=cluster)
        self.assertEqual(cluster.restore_healthy_calls, 2)
        self.assertEqual(cluster.uploads, {})


if __name__ == "__main__":
    unittest.main()
