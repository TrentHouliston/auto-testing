#!/usr/bin/env python3
"""In-process HTTP/1.1 S3 Express One Zone & S3 Control loopback server for offline self-testing.

Used when ``RUSTFS_EXPRESS_SELFTEST=1`` is set or from ``test_s3_express_unit.py`` to
validate all request builders, SigV4 signers, XML codecs, concurrency assertions, and
E2E-01..E2E-11 client flows without requiring an external RustFS daemon.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import datetime
import email.utils
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import re
import secrets
import threading
import time
from typing import Any
import urllib.parse
import xml.etree.ElementTree as ET

from scripts.lib import s3_express as s3x
from scripts.lib.s3_sigv4 import (
    UNSIGNED_PAYLOAD,
    canonical_query_string,
    hmac_sha256,
    parse_query_pairs,
    sha256_hex,
    xml_find_all,
    xml_find_text,
)


@dataclass
class _StoredObj:
    data: bytes
    etag: str
    last_modified: datetime.datetime
    storage_class: str = "EXPRESS_ONEZONE"
    sse: str = "AES256"
    kms_key_id: str | None = None
    bucket_key_enabled: bool = True
    part_count: int = 1
    checksum_algorithm: str | None = None
    crc32_b64: str | None = None
    crc32c_b64: str | None = None
    crc64nvme_b64: str | None = None
    metadata: dict[str, str] = field(default_factory=dict)


@dataclass
class _MpuState:
    upload_id: str
    key: str
    initiated: datetime.datetime
    parts: dict[int, tuple[str, bytes]] = field(default_factory=dict)


@dataclass
class _DirBucket:
    name: str
    az_id: str
    region: str
    owner: str
    instance_id: str
    created: datetime.datetime
    objects: dict[str, _StoredObj] = field(default_factory=dict)
    mpus: dict[str, _MpuState] = field(default_factory=dict)
    policy: str | None = None
    encryption_alg: str = "AES256"
    encryption_kms_key: str | None = None
    bound_kms_key: str | None = None  # Immutable per bucket instance!
    bucket_key_enabled: bool = True
    lifecycle_xml: bytes | None = None
    inventories: dict[str, bytes] = field(default_factory=dict)
    metrics: dict[str, bytes] = field(default_factory=dict)
    tags: dict[str, str] = field(default_factory=dict)
    rename_tokens: dict[str, tuple[str, str, tuple[tuple[str, str | None], ...]]] = field(default_factory=dict)  # token -> (src, dst, conds)


@dataclass
class _AccessPoint:
    name: str
    bucket: str
    bucket_instance_id: str
    az_id: str
    account_id: str
    alias: str
    ap_instance_id: str
    policy: str | None = None
    scope_prefixes: list[str] = field(default_factory=list)
    scope_permissions: list[str] = field(default_factory=list)
    scope_version: int = 1
    tags: dict[str, str] = field(default_factory=dict)


@dataclass
class _SessionState:
    access_key_id: str
    secret_access_key: str
    session_token: str
    bucket_name: str
    bucket_instance_id: str
    ap_instance_id: str | None
    mode: str  # ReadWrite | ReadOnly
    parent_user: str
    expires_at: float
    sse_alg: str
    kms_key_id: str | None
    ap_scope_version: int = 0
    revoked: bool = False


class _HighBacklogThreadingHTTPServer(ThreadingHTTPServer):
    request_queue_size = 128
    daemon_threads = True


class ExpressLoopbackServer:
    """Thread-safe in-process S3 Express + S3 Control + General S3 simulator."""

    def __init__(
        self,
        *,
        access_key: str = "rustfsadmin",
        secret_key: str = "rustfsadmin",
        secondary_access_key: str = "expreader",
        secondary_secret_key: str = "expreadersecret",
        region: str = s3x.DEFAULT_REGION,
        az_id: str = s3x.DEFAULT_AZ_ID,
        express_domain: str = s3x.DEFAULT_EXPRESS_DOMAIN,
        account_id: str = s3x.DEFAULT_ACCOUNT_ID,
        max_append_parts: int = 10_000,
    ) -> None:
        self.region = region
        self.az_id = az_id
        self.express_domain = express_domain
        self.account_id = account_id
        self.max_append_parts = max_append_parts
        self.lock = threading.RLock()
        self.users: dict[str, dict[str, Any]] = {
            access_key: {"secret": secret_key, "enabled": True, "role": "admin"},
            secondary_access_key: {"secret": secondary_secret_key, "enabled": True, "role": "readonly"},
        }
        self.dir_buckets: dict[str, _DirBucket] = {}
        self.gen_buckets: dict[str, dict[str, _StoredObj]] = {}
        self.access_points: dict[str, _AccessPoint] = {}
        self.sessions: dict[str, _SessionState] = {}
        self.revocation_epoch = 0
        self.request_log: list[dict[str, str]] = []

        self._httpd = _HighBacklogThreadingHTTPServer(("127.0.0.1", 0), self._make_handler())
        self.port = int(self._httpd.server_address[1])
        self.endpoint = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def start(self) -> "ExpressLoopbackServer":
        self._thread.start()
        return self

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5.0)

    def __enter__(self) -> "ExpressLoopbackServer":
        return self.start()

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def disable_user(self, access_key: str) -> None:
        with self.lock:
            if access_key in self.users:
                self.users[access_key]["enabled"] = False

    def enable_user(self, access_key: str) -> None:
        with self.lock:
            if access_key in self.users:
                self.users[access_key]["enabled"] = True

    def revoke_all_sessions(self) -> None:
        with self.lock:
            self.revocation_epoch += 1
            for sess in self.sessions.values():
                sess.revoked = True

    def seed_legacy_general_bucket(self, name: str) -> None:
        """Pre-seed a legacy general-purpose bucket (e.g., pre-upgrade --x-s3 bucket)."""
        with self.lock:
            self.gen_buckets.setdefault(name, {})

    def _parse_sigv4_header(self, headers: Any) -> dict[str, str] | None:
        auth = headers.get("Authorization", "")
        m = re.match(
            r"^\s*AWS4-HMAC-SHA256\s+"
            r"Credential=([^/]+)/(\d{8})/([^/]+)/([^/]+)/aws4_request\s*,\s*"
            r"SignedHeaders=([^,]+)\s*,\s*"
            r"Signature=([0-9a-fA-F]{64})\s*$",
            auth,
        )
        if not m:
            return None
        return {
            "access_key": m.group(1),
            "date_stamp": m.group(2),
            "region": m.group(3),
            "service": m.group(4),
            "signed_headers": m.group(5).strip(),
            "signature": m.group(6).lower(),
        }

    def _verify_sigv4_hmac(
        self,
        method: str,
        wire_path: str,
        raw_query: str,
        headers: Any,
        body: bytes,
        sig_info: dict[str, str],
        secret_key: str,
    ) -> bool:
        amz_date = headers.get("x-amz-date", "")
        if not amz_date:
            return False
        signed_keys = [k.strip().lower() for k in sig_info["signed_headers"].split(";") if k.strip()]
        canonical_lines: list[str] = []
        for k in signed_keys:
            vals = headers.get_all(k) or []
            norm = ",".join(" ".join(v.split()) for v in vals)
            canonical_lines.append(f"{k}:{norm}\n")
        canonical_headers = "".join(canonical_lines)
        canonical_query = canonical_query_string(parse_query_pairs(raw_query))
        payload_hash = headers.get("x-amz-content-sha256")
        if payload_hash is None:
            payload_hash = sha256_hex(body)
        elif payload_hash != UNSIGNED_PAYLOAD and not payload_hash.startswith("STREAMING-"):
            if not hmac.compare_digest(payload_hash.lower(), sha256_hex(body)):
                return False
        canonical_req = "\n".join(
            [
                method.upper(),
                wire_path or "/",
                canonical_query,
                canonical_headers,
                ";".join(signed_keys),
                payload_hash,
            ]
        )
        scope = f"{sig_info['date_stamp']}/{sig_info['region']}/{sig_info['service']}/aws4_request"
        string_to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amz_date,
                scope,
                sha256_hex(canonical_req.encode("utf-8")),
            ]
        )
        k_date = hmac_sha256(("AWS4" + secret_key).encode("utf-8"), sig_info["date_stamp"])
        k_region = hmac_sha256(k_date, sig_info["region"])
        k_service = hmac_sha256(k_region, sig_info["service"])
        k_signing = hmac_sha256(k_service, "aws4_request")
        expected = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, sig_info["signature"])

    def _verify_presigned_hmac(
        self,
        method: str,
        wire_path: str,
        qpairs: list[tuple[str, str]],
        host: str,
        secret_key: str,
    ) -> bool:
        qmap = dict(qpairs)
        provided_sig = qmap.get("X-Amz-Signature", "").lower()
        cred = qmap.get("X-Amz-Credential", "")
        amz_date = qmap.get("X-Amz-Date", "")
        parts = cred.split("/")
        if len(parts) != 5 or not provided_sig or not amz_date:
            return False
        _ak, date_stamp, region, service, term = parts
        if term != "aws4_request":
            return False
        unsigned_pairs = [(k, v) for k, v in qpairs if k != "X-Amz-Signature"]
        canonical_req = "\n".join(
            [
                method.upper(),
                wire_path or "/",
                canonical_query_string(unsigned_pairs),
                f"host:{host}\n",
                "host",
                UNSIGNED_PAYLOAD,
            ]
        )
        scope = f"{date_stamp}/{region}/{service}/aws4_request"
        sts = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, sha256_hex(canonical_req.encode("utf-8"))])
        k_date = hmac_sha256(("AWS4" + secret_key).encode("utf-8"), date_stamp)
        k_region = hmac_sha256(k_date, region)
        k_service = hmac_sha256(k_region, service)
        k_signing = hmac_sha256(k_service, "aws4_request")
        expected = hmac.new(k_signing, sts.encode("utf-8"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, provided_sig)

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        srv = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                del format, args

            def _send(
                self,
                status: int,
                body: bytes = b"",
                headers: dict[str, str] | None = None,
            ) -> None:
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.send_header("x-amz-request-id", secrets.token_hex(8))
                if headers:
                    for hk, hv in headers.items():
                        self.send_header(hk, hv)
                self.end_headers()
                if body and self.command != "HEAD":
                    self.wfile.write(body)

            def _send_error(self, status: int, code: str, message: str = "") -> None:
                body = (
                    f'<?xml version="1.0" encoding="UTF-8"?>'
                    f"<Error><Code>{code}</Code><Message>{message or code}</Message></Error>"
                ).encode("utf-8")
                self._send(status, body, {"Content-Type": "application/xml"})

            def _read_body(self) -> bytes:
                clen = int(self.headers.get("Content-Length", "0") or "0")
                return self.rfile.read(clen) if clen > 0 else b""

            def _classify_host(self, host: str) -> tuple[str, dict[str, str]]:
                bare = host.split(":", 1)[0].lower()
                reg_prefix = "s3express-control."
                suffix = f".{srv.express_domain.lower()}"
                if bare.startswith(reg_prefix) and bare.endswith(suffix):
                    region = bare[len(reg_prefix) : -len(suffix)]
                    return "regional", {"region": region}
                m = re.match(
                    r"^([a-z0-9-]+)\.s3express-([a-z0-9-]+)\.([a-z0-9-]+)\." + re.escape(srv.express_domain.lower()) + "$",
                    bare,
                )
                if m:
                    return "zonal", {"target": m.group(1), "az_id": m.group(2), "region": m.group(3)}
                return "general", {"host": bare}

            def _auth_iam(self, body: bytes = b"") -> tuple[str | None, str | None]:
                split = urllib.parse.urlsplit(self.path)
                wire_path = split.path or "/"
                qpairs = parse_query_pairs(split.query)
                qmap = dict(qpairs)
                if qmap.get("X-Amz-Algorithm") == "AWS4-HMAC-SHA256":
                    cred = qmap.get("X-Amz-Credential", "")
                    parts = cred.split("/")
                    ak = parts[0] if len(parts) == 5 else ""
                    svc = parts[3] if len(parts) == 5 else ""
                    user = srv.users.get(ak)
                    if not user or not user["enabled"]:
                        self._send_error(403, "InvalidAccessKeyId", "Principal disabled or unknown")
                        return None, None
                    if not srv._verify_presigned_hmac(
                        self.command, wire_path, qpairs, self.headers.get("Host", ""), user["secret"]
                    ):
                        self._send_error(403, "SignatureDoesNotMatch", "Presigned signature mismatch")
                        return None, None
                    return ak, svc

                sig_info = srv._parse_sigv4_header(self.headers)
                if not sig_info:
                    self._send_error(403, "AccessDenied", "Missing or malformed AWS SigV4 Authorization")
                    return None, None
                ak = sig_info["access_key"]
                user = srv.users.get(ak)
                if not user or not user["enabled"]:
                    self._send_error(403, "InvalidAccessKeyId", "Principal disabled or unknown")
                    return None, None
                if not srv._verify_sigv4_hmac(
                    self.command, wire_path, split.query, self.headers, body, sig_info, user["secret"]
                ):
                    self._send_error(403, "SignatureDoesNotMatch", "SigV4 HMAC-SHA256 verification failed")
                    return None, None
                return ak, sig_info["service"]

            def _check_ap_scope_permission(self, ap: _AccessPoint, op_name: str) -> bool:
                if not ap.scope_permissions:
                    return True
                perms = set(ap.scope_permissions)
                required_map: dict[str, set[str]] = {
                    "PutObject": {"PutObject"},
                    "CreateMultipartUpload": {"PutObject"},
                    "UploadPart": {"PutObject"},
                    "CompleteMultipartUpload": {"PutObject"},
                    "AbortMultipartUpload": {"PutObject", "AbortMultipartUpload"},
                    "CopyObject": {"PutObject"},
                    "UploadPartCopy": {"PutObject"},
                    "GetObject": {"GetObject"},
                    "HeadObject": {"GetObject"},
                    "GetObjectAttributes": {"GetObject"},
                    "DeleteObject": {"DeleteObject"},
                    "DeleteObjects": {"DeleteObject"},
                    "ListObjectsV2": {"ListBucket"},
                    "ListMultipartUploads": {"ListBucketMultipartUploads", "ListBucket"},
                    "ListParts": {"ListBucketMultipartUploads", "ListBucket", "GetObject"},
                }
                req = required_map.get(op_name)
                if req is None:
                    return True
                if not (perms & req):
                    self._send_error(403, "AccessDenied", f"{op_name} denied by access point scope permissions")
                    return False
                return True

            def _auth_zonal_session_or_iam(
                self,
                bucket: _DirBucket,
                op_name: str,
                ap: _AccessPoint | None = None,
                body: bytes = b"",
            ) -> tuple[bool, _SessionState | None, str | None]:
                all_sess_hdrs = self.headers.get_all("x-amz-s3session-token") or []
                if len(all_sess_hdrs) > 1:
                    self._send_error(400, "InvalidArgument", "Duplicate x-amz-s3session-token header is not allowed")
                    return False, None, None
                split = urllib.parse.urlsplit(self.path)
                qpairs = parse_query_pairs(split.query)
                qmap = dict(qpairs)
                hdr_tok = all_sess_hdrs[0] if all_sess_hdrs else None
                qry_tok = qmap.get("X-Amz-S3session-Token")
                if hdr_tok is not None and qry_tok is not None:
                    self._send_error(400, "InvalidArgument", "Conflicting x-amz-s3session-token in header and query")
                    return False, None, None
                sess_tok = hdr_tok if hdr_tok is not None else qry_tok
                sts_tok = self.headers.get("x-amz-security-token") or qmap.get("X-Amz-Security-Token")
                if sess_tok is not None and sts_tok is not None:
                    self._send_error(400, "InvalidArgument", "Conflicting session token headers")
                    return False, None, None

                if sess_tok is not None:
                    if not sess_tok.strip():
                        self._send_error(400, "InvalidArgument", "Empty x-amz-s3session-token")
                        return False, None, None
                    sess = srv.sessions.get(sess_tok)
                    if not sess or sess.revoked or time.time() > sess.expires_at:
                        self._send_error(403, "ExpiredToken", "Invalid or expired Express session token")
                        return False, None, None
                    # Cryptographically verify SigV4 HMAC against session SecretAccessKey!
                    wire_path = split.path or "/"
                    if qry_tok is not None and qmap.get("X-Amz-Algorithm") == "AWS4-HMAC-SHA256":
                        if not srv._verify_presigned_hmac(
                            self.command, wire_path, qpairs, self.headers.get("Host", ""), sess.secret_access_key
                        ):
                            self._send_error(403, "SignatureDoesNotMatch", "Express presigned signature mismatch")
                            return False, None, None
                    else:
                        sig_info = srv._parse_sigv4_header(self.headers)
                        if not sig_info or sig_info["access_key"] != sess.access_key_id:
                            self._send_error(403, "InvalidAccessKeyId", "Session AccessKeyId mismatch")
                            return False, None, None
                        if not srv._verify_sigv4_hmac(
                            self.command, wire_path, split.query, self.headers, body, sig_info, sess.secret_access_key
                        ):
                            self._send_error(403, "SignatureDoesNotMatch", "Express session HMAC mismatch")
                            return False, None, None
                    parent = srv.users.get(sess.parent_user)
                    if not parent or not parent["enabled"]:
                        self._send_error(403, "InvalidAccessKeyId", "Parent principal disabled")
                        return False, None, None
                    if sess.bucket_name != bucket.name or sess.bucket_instance_id != bucket.instance_id:
                        self._send_error(403, "AccessDenied", "Session bound to another bucket instance")
                        return False, None, None
                    if ap is not None:
                        if sess.ap_instance_id != ap.ap_instance_id:
                            self._send_error(403, "AccessDenied", "Session bound to another access point instance")
                            return False, None, None
                        if sess.ap_scope_version != ap.scope_version:
                            self._send_error(
                                403,
                                "AccessDenied",
                                "S3 Express session was invalidated by an access point scope or policy update",
                            )
                            return False, None, None
                    elif sess.ap_instance_id is not None:
                        self._send_error(403, "AccessDenied", "Access point session token cannot target backing bucket directly")
                        return False, None, None
                    if sess.mode == "ReadOnly" and op_name not in s3x.READONLY_SESSION_OPS:
                        self._send_error(403, "AccessDenied", f"{op_name} denied for ReadOnly session")
                        return False, None, None
                    if ap is not None and not self._check_ap_scope_permission(ap, op_name):
                        return False, None, None
                    return True, sess, sess.parent_user

                # Fallback IAM-only auth (for IAM-authenticated zonal ops or session-disabled SDKs)
                ak, _ = self._auth_iam(body)
                if not ak:
                    return False, None, None
                if srv.users[ak]["role"] == "readonly" and op_name not in s3x.READONLY_SESSION_OPS and op_name != "HeadBucket":
                    self._send_error(403, "AccessDenied", "ReadOnly principal cannot write")
                    return False, None, None
                if ap is not None and not self._check_ap_scope_permission(ap, op_name):
                    return False, None, None
                return True, None, ak

            def _dispatch(self) -> None:
                body = self._read_body()
                host = self.headers.get("Host", "")
                split = urllib.parse.urlsplit(self.path)
                raw_path = split.path or "/"
                decoded_path = urllib.parse.unquote(raw_path)
                qpairs = parse_query_pairs(split.query)
                qmap = dict(qpairs)
                host_kind, host_info = self._classify_host(host)

                with srv.lock:
                    srv.request_log.append({"method": self.command, "host": host, "path": self.path})
                    if host_kind == "regional":
                        self._handle_regional(decoded_path, qpairs, qmap, body, host_info)
                    elif host_kind == "zonal":
                        self._handle_zonal(decoded_path, qpairs, qmap, body, host_info)
                    else:
                        self._handle_general(decoded_path, qpairs, qmap, body)

            # ---- Regional Control & S3 Control ----

            def _handle_regional(
                self,
                path: str,
                qpairs: list[tuple[str, str]],
                qmap: dict[str, str],
                body: bytes,
                info: dict[str, str],
            ) -> None:
                if self.headers.get("x-amz-s3session-token") is not None:
                    self._send_error(
                        403, "AccessDenied", "S3 Express zonal session tokens are not accepted on regional control endpoints"
                    )
                    return
                ak, _req_svc = self._auth_iam(body)
                if not ak:
                    return
                if path.startswith("/v20180820/"):
                    self._handle_s3control(path, qpairs, qmap, body, ak)
                    return

                # ListDirectoryBuckets: GET /
                if path == "/" and self.command == "GET":
                    if "list-type" in qmap:
                        self._send_error(400, "InvalidRequest", "ListObjectsV2 requires zonal endpoint")
                        return
                    owned = sorted(
                        (b for b in srv.dir_buckets.values() if b.region == info["region"] and b.owner == ak),
                        key=lambda b: b.name,
                    )
                    max_b = int(qmap["max-directory-buckets"]) if "max-directory-buckets" in qmap else 1000
                    start_idx = int(qmap["continuation-token"]) if "continuation-token" in qmap else 0
                    page = owned[start_idx : start_idx + max_b]
                    next_tok = str(start_idx + max_b) if (start_idx + max_b) < len(owned) else ""
                    xml_parts = [f'<ListAllMyDirectoryBucketsResult xmlns="{s3x.S3_XMLNS}"><Buckets>']
                    for b in page:
                        xml_parts.append(
                            f"<Bucket><Name>{b.name}</Name><CreationDate>{b.created.strftime('%Y-%m-%dT%H:%M:%SZ')}</CreationDate></Bucket>"
                        )
                    xml_parts.append("</Buckets>")
                    if next_tok:
                        xml_parts.append(f"<ContinuationToken>{next_tok}</ContinuationToken>")
                    xml_parts.append("</ListAllMyDirectoryBucketsResult>")
                    self._send(200, "".join(xml_parts).encode("utf-8"), {"Content-Type": "application/xml"})
                    return

                stripped = path.lstrip("/")
                if "/" in stripped:
                    self._send_error(400, "InvalidRequest", "Object operations require zonal endpoint")
                    return
                bucket_name = stripped

                if self.command == "HEAD":
                    self._send_error(400, "InvalidRequest", "HeadBucket requires zonal endpoint")
                    return

                # Reject unsupported / unclassified bucket subresources on directory buckets
                unsupported_q = {
                    "acl", "cors", "versioning", "website", "logging", "replication",
                    "object-lock", "tagging", "accelerate", "requestPayment", "notification",
                    "analytics", "intelligent-tiering", "ownershipControls", "policyStatus",
                    "publicAccessBlock", "location", "versions", "defaultStorageClass",
                    "abac", "metadataConfiguration", "metadataTable",
                    "metadataAnnotationTable", "metadataInventoryTable", "metadataJournalTable",
                }
                if any(k in qmap for k in unsupported_q):
                    self._send_error(501, "NotImplemented", "Operation not supported for directory buckets")
                    return

                # ListObjects v1 (GET /{bucket} without subresource) is unsupported on directory buckets
                if self.command == "GET" and not qmap:
                    self._send_error(501, "NotImplemented", "ListObjects is not supported on directory buckets")
                    return

                # CreateBucket
                if self.command == "PUT" and not qmap:
                    if srv.users[ak]["role"] == "readonly":
                        self._send_error(403, "AccessDenied", "Cannot create bucket")
                        return
                    ok_name, msg = s3x.validate_directory_bucket_name(bucket_name)
                    if not ok_name:
                        self._send_error(400, "InvalidBucketName", msg)
                        return
                    if not body:
                        self._send_error(400, "InvalidBucketConfiguration", "Missing CreateBucketConfiguration")
                        return
                    root = ET.fromstring(body)
                    loc_name = xml_find_text(root, "Name")
                    redundancy = xml_find_text(root, "DataRedundancy")
                    tags: dict[str, str] = {}
                    for te in xml_find_all(root, "Tag"):
                        tk = xml_find_text(te, "Key") or ""
                        tv = xml_find_text(te, "Value") or ""
                        if tk:
                            tags[tk] = tv
                    if loc_name != srv.az_id or not bucket_name.endswith(f"--{loc_name}--x-s3"):
                        self._send_error(400, "InvalidLocationConstraint", "AZ mismatch")
                        return
                    if redundancy != "SingleAvailabilityZone":
                        self._send_error(400, "InvalidArgument", "DataRedundancy must be SingleAvailabilityZone")
                        return
                    if bucket_name in srv.dir_buckets:
                        self._send_error(409, "BucketAlreadyOwnedByYou", "Bucket exists")
                        return
                    b = _DirBucket(
                        name=bucket_name,
                        az_id=loc_name,
                        region=info["region"],
                        owner=ak,
                        instance_id=secrets.token_hex(8),
                        created=datetime.datetime.now(datetime.timezone.utc),
                        tags=tags,
                    )
                    srv.dir_buckets[bucket_name] = b
                    arn = s3x.directory_bucket_arn(bucket_name, info["region"], srv.account_id)
                    self._send(200, b"", {"Location": f"/{bucket_name}", "x-amz-bucket-arn": arn})
                    return

                b = srv.dir_buckets.get(bucket_name)
                if not b:
                    self._send_error(404, "NoSuchBucket", "Directory bucket not found")
                    return

                # DeleteBucket
                if self.command == "DELETE" and not qmap:
                    if b.objects or b.mpus:
                        self._send_error(409, "BucketNotEmpty", "Bucket has live objects or active multipart uploads")
                        return
                    del srv.dir_buckets[bucket_name]
                    self._send(204)
                    return

                # Bucket Policy
                if "policy" in qmap:
                    if self.command == "PUT":
                        b.policy = body.decode("utf-8")
                        self._send(204)
                    elif self.command == "GET":
                        if not b.policy:
                            self._send_error(404, "NoSuchBucketPolicy", "No policy")
                        else:
                            self._send(200, b.policy.encode("utf-8"), {"Content-Type": "application/json"})
                    elif self.command == "DELETE":
                        b.policy = None
                        self._send(204)
                    return

                # Bucket Encryption
                if "encryption" in qmap:
                    if self.command == "PUT":
                        root = ET.fromstring(body)
                        alg = xml_find_text(root, "SSEAlgorithm") or ""
                        kms_key = xml_find_text(root, "KMSMasterKeyID")
                        if alg not in ("AES256", "aws:kms"):
                            self._send_error(400, "InvalidArgument", f"Unsupported SSE algorithm {alg}")
                            return
                        if alg == "aws:kms":
                            if not kms_key or kms_key.startswith("alias/") or kms_key == "aws/s3":
                                self._send_error(400, "InvalidArgument", "Alias or aws/s3 key rejected for directory bucket")
                                return
                            if b.bound_kms_key and b.bound_kms_key != kms_key:
                                self._send_error(400, "InvalidArgument", "Directory bucket KMS key is immutable per bucket instance")
                                return
                            b.bound_kms_key = kms_key
                            b.encryption_kms_key = kms_key
                        else:
                            b.encryption_kms_key = None
                        b.encryption_alg = alg
                        self._send(200)
                    elif self.command == "GET":
                        xml = s3x.build_bucket_encryption_xml(
                            b.encryption_alg,
                            kms_key_id=b.encryption_kms_key,
                            bucket_key_enabled=b.bucket_key_enabled,
                        )
                        self._send(200, xml, {"Content-Type": "application/xml"})
                    elif self.command == "DELETE":
                        # Reset to default AES256 while preserving immutable bound_kms_key!
                        b.encryption_alg = "AES256"
                        b.encryption_kms_key = None
                        self._send(204)
                    return

                # Bucket Lifecycle
                if "lifecycle" in qmap:
                    if self.command == "PUT":
                        root = ET.fromstring(body)
                        for forbidden in ("Transition", "NoncurrentVersionExpiration", "NoncurrentVersionTransition", "Tag"):
                            if xml_find_all(root, forbidden):
                                self._send_error(400, "InvalidArgument", f"Directory bucket lifecycle forbids {forbidden}")
                                return
                        b.lifecycle_xml = body
                        self._send(200)
                    elif self.command == "GET":
                        if not b.lifecycle_xml:
                            self._send_error(404, "NoSuchLifecycleConfiguration", "No lifecycle")
                        else:
                            self._send(200, b.lifecycle_xml, {"Content-Type": "application/xml"})
                    elif self.command == "DELETE":
                        b.lifecycle_xml = None
                        self._send(204)
                    return

                # Inventory (4 ops)
                if "inventory" in qmap:
                    cid = qmap.get("id", "")
                    if self.command == "PUT":
                        b.inventories[cid] = body
                        self._send(200)
                    elif self.command == "GET" and cid:
                        if cid not in b.inventories:
                            self._send_error(404, "NoSuchConfiguration", "No inventory config")
                        else:
                            self._send(200, b.inventories[cid], {"Content-Type": "application/xml"})
                    elif self.command == "GET":
                        inner = "".join(v.decode("utf-8") for v in b.inventories.values())
                        xml = f'<ListInventoryConfigurationsResult xmlns="{s3x.S3_XMLNS}">{inner}<IsTruncated>false</IsTruncated></ListInventoryConfigurationsResult>'
                        self._send(200, xml.encode("utf-8"), {"Content-Type": "application/xml"})
                    elif self.command == "DELETE":
                        b.inventories.pop(cid, None)
                        self._send(204)
                    return

                # Metrics (4 ops)
                if "metrics" in qmap:
                    cid = qmap.get("id", "")
                    if self.command == "PUT":
                        b.metrics[cid] = body
                        self._send(200)
                    elif self.command == "GET" and cid:
                        if cid not in b.metrics:
                            self._send_error(404, "NoSuchConfiguration", "No metrics config")
                        else:
                            self._send(200, b.metrics[cid], {"Content-Type": "application/xml"})
                    elif self.command == "GET":
                        inner = "".join(v.decode("utf-8") for v in b.metrics.values())
                        xml = f'<ListMetricsConfigurationsResult xmlns="{s3x.S3_XMLNS}">{inner}<IsTruncated>false</IsTruncated></ListMetricsConfigurationsResult>'
                        self._send(200, xml.encode("utf-8"), {"Content-Type": "application/xml"})
                    elif self.command == "DELETE":
                        b.metrics.pop(cid, None)
                        self._send(204)
                    return

                self._send_error(400, "InvalidRequest", "Unhandled regional request")

            def _handle_s3control(
                self,
                path: str,
                qpairs: list[tuple[str, str]],
                qmap: dict[str, str],
                body: bytes,
                ak: str,
            ) -> None:
                acct = self.headers.get("x-amz-account-id", "")
                if not acct:
                    self._send_error(400, "InvalidRequest", "Missing x-amz-account-id")
                    return
                if srv.users[ak]["role"] == "readonly" and self.command != "GET":
                    self._send_error(403, "AccessDenied", "ReadOnly principal cannot mutate S3 Control")
                    return

                # ListAccessPointsForDirectoryBuckets
                if path == "/v20180820/accesspointfordirectory" and self.command == "GET":
                    dir_bkt = qmap.get("directoryBucket")
                    items = [
                        ap for ap in srv.access_points.values()
                        if ap.account_id == acct and (not dir_bkt or ap.bucket == dir_bkt)
                    ]
                    items.sort(key=lambda a: a.name)
                    max_r = int(qmap["maxResults"]) if "maxResults" in qmap else 100
                    start = int(qmap["nextToken"]) if "nextToken" in qmap else 0
                    page = items[start : start + max_r]
                    nxt = str(start + max_r) if (start + max_r) < len(items) else ""
                    parts = [f'<ListAccessPointsForDirectoryBucketsResult xmlns="{s3x.S3CONTROL_XMLNS}"><AccessPointList>']
                    for ap in page:
                        parts.append(
                            f"<AccessPoint><Name>{ap.name}</Name><Bucket>{ap.bucket}</Bucket>"
                            f"<Alias>{ap.alias}</Alias><AccessPointArn>{s3x.access_point_arn(ap.name, srv.region, acct)}</AccessPointArn></AccessPoint>"
                        )
                    parts.append("</AccessPointList>")
                    if nxt:
                        parts.append(f"<NextToken>{nxt}</NextToken>")
                    parts.append("</ListAccessPointsForDirectoryBucketsResult>")
                    self._send(200, "".join(parts).encode("utf-8"), {"Content-Type": "application/xml"})
                    return

                # Resource Tags: /v20180820/tags/{arn}
                if path.startswith("/v20180820/tags/"):
                    arn = path[len("/v20180820/tags/") :]
                    target_tags: dict[str, str] | None = None
                    for b in srv.dir_buckets.values():
                        if s3x.directory_bucket_arn(b.name, b.region, srv.account_id) == arn:
                            target_tags = b.tags
                            break
                    if target_tags is None:
                        for ap in srv.access_points.values():
                            if s3x.access_point_arn(ap.name, srv.region, ap.account_id) == arn:
                                target_tags = ap.tags
                                break
                    if target_tags is None:
                        self._send_error(404, "NoSuchResource", "Resource ARN not found")
                        return
                    if self.command == "POST":
                        root = ET.fromstring(body)
                        for te in xml_find_all(root, "Tag"):
                            k = xml_find_text(te, "Key") or ""
                            v = xml_find_text(te, "Value") or ""
                            if k:
                                target_tags[k] = v
                        self._send(204)
                    elif self.command == "DELETE":
                        for k, v in qpairs:
                            if k == "tagKeys":
                                target_tags.pop(v, None)
                        self._send(204)
                    elif self.command == "GET":
                        items = "".join(f"<Tag><Key>{k}</Key><Value>{v}</Value></Tag>" for k, v in sorted(target_tags.items()))
                        xml = f'<ListTagsForResourceResult xmlns="{s3x.S3CONTROL_XMLNS}"><Tags>{items}</Tags></ListTagsForResourceResult>'
                        self._send(200, xml.encode("utf-8"), {"Content-Type": "application/xml"})
                    return

                # Access Point CRUD + Policy + Scope
                m = re.match(r"^/v20180820/accesspoint/([^/]+)(?:/(policy|scope))?$", path)
                if not m:
                    self._send_error(404, "NoSuchAccessPoint", "Invalid S3 Control path")
                    return
                ap_name, sub = m.group(1), m.group(2)

                if sub is None:
                    if self.command == "PUT":
                        root = ET.fromstring(body)
                        bucket_name = xml_find_text(root, "Bucket") or ""
                        b = srv.dir_buckets.get(bucket_name)
                        if not b:
                            self._send_error(404, "NoSuchBucket", "Directory bucket not found")
                            return
                        ok_ap, msg = s3x.validate_access_point_alias(ap_name)
                        if not ok_ap:
                            self._send_error(400, "InvalidAccessPointName", msg)
                            return
                        prefixes = [e.text or "" for e in xml_find_all(root, "Prefix")]
                        perms = [e.text or "" for e in xml_find_all(root, "Permission")]
                        ap = _AccessPoint(
                            name=ap_name,
                            bucket=bucket_name,
                            bucket_instance_id=b.instance_id,
                            az_id=b.az_id,
                            account_id=acct,
                            alias=ap_name,
                            ap_instance_id=secrets.token_hex(8),
                            scope_prefixes=prefixes,
                            scope_permissions=perms,
                        )
                        srv.access_points[ap_name] = ap
                        xml = (
                            f'<CreateAccessPointResult xmlns="{s3x.S3CONTROL_XMLNS}">'
                            f"<AccessPointArn>{s3x.access_point_arn(ap_name, srv.region, acct)}</AccessPointArn>"
                            f"<Alias>{ap.alias}</Alias></CreateAccessPointResult>"
                        )
                        self._send(200, xml.encode("utf-8"), {"Content-Type": "application/xml"})
                        return
                    ap = srv.access_points.get(ap_name)
                    if not ap:
                        self._send_error(404, "NoSuchAccessPoint", "Access point not found")
                        return
                    if self.command == "GET":
                        xml = (
                            f'<GetAccessPointResult xmlns="{s3x.S3CONTROL_XMLNS}">'
                            f"<Name>{ap.name}</Name><Bucket>{ap.bucket}</Bucket><Alias>{ap.alias}</Alias>"
                            f"<AccessPointArn>{s3x.access_point_arn(ap.name, srv.region, acct)}</AccessPointArn>"
                            "</GetAccessPointResult>"
                        )
                        self._send(200, xml.encode("utf-8"), {"Content-Type": "application/xml"})
                    elif self.command == "DELETE":
                        del srv.access_points[ap_name]
                        self._send(200)
                    return

                ap = srv.access_points.get(ap_name)
                if not ap:
                    self._send_error(404, "NoSuchAccessPoint", "Access point not found")
                    return
                if sub == "policy":
                    if self.command == "PUT":
                        root = ET.fromstring(body)
                        ap.policy = xml_find_text(root, "Policy") or ""
                        ap.scope_version += 1
                        self._send(200)
                    elif self.command == "GET":
                        if not ap.policy:
                            self._send_error(404, "NoSuchAccessPointPolicy", "No policy")
                        else:
                            xml = f'<GetAccessPointPolicyResult xmlns="{s3x.S3CONTROL_XMLNS}"><Policy>{s3x._xml_escape(ap.policy)}</Policy></GetAccessPointPolicyResult>'
                            self._send(200, xml.encode("utf-8"), {"Content-Type": "application/xml"})
                    elif self.command == "DELETE":
                        ap.policy = None
                        ap.scope_version += 1
                        self._send(200)
                    return
                if sub == "scope":
                    if self.command == "PUT":
                        root = ET.fromstring(body)
                        ap.scope_prefixes = [e.text or "" for e in xml_find_all(root, "Prefix")]
                        ap.scope_permissions = [e.text or "" for e in xml_find_all(root, "Permission")]
                        ap.scope_version += 1
                        self._send(200)
                    elif self.command == "GET":
                        px = "".join(f"<Prefix>{p}</Prefix>" for p in ap.scope_prefixes)
                        pm = "".join(f"<Permission>{p}</Permission>" for p in ap.scope_permissions)
                        xml = f'<GetAccessPointScopeResult xmlns="{s3x.S3CONTROL_XMLNS}"><Scope><Prefixes>{px}</Prefixes><Permissions>{pm}</Permissions></Scope></GetAccessPointScopeResult>'
                        self._send(200, xml.encode("utf-8"), {"Content-Type": "application/xml"})
                    elif self.command == "DELETE":
                        ap.scope_prefixes = []
                        ap.scope_permissions = []
                        ap.scope_version += 1
                        self._send(200)
                    return

            # ---- Zonal Data Plane ----

            def _handle_zonal(
                self,
                path: str,
                qpairs: list[tuple[str, str]],
                qmap: dict[str, str],
                body: bytes,
                info: dict[str, str],
            ) -> None:
                del qpairs
                target = info["target"]
                req_az = info["az_id"]
                ap: _AccessPoint | None = None
                if target.endswith("--xa-s3"):
                    ap = srv.access_points.get(target)
                    if not ap:
                        self._send_error(404, "NoSuchAccessPoint", "Access point alias not found")
                        return
                    b = srv.dir_buckets.get(ap.bucket)
                    if not b or b.instance_id != ap.bucket_instance_id:
                        self._send_error(404, "NoSuchBucket", "Backing bucket missing or recreated")
                        return
                else:
                    b = srv.dir_buckets.get(target)
                    if not b:
                        self._send_error(404, "NoSuchBucket", "Directory bucket not found")
                        return
                if b.az_id != req_az:
                    self._send_error(400, "InvalidRequest", "AZ mismatch between bucket and zonal endpoint")
                    return

                # Regional-only ops rejected on zonal endpoint
                if path == "/" and self.command in ("PUT", "DELETE") and not qmap:
                    self._send_error(400, "InvalidRequest", "Bucket lifecycle requires regional endpoint")
                    return

                # HeadBucket (IAM auth)
                if path == "/" and self.command == "HEAD" and not qmap:
                    ak, _ = self._auth_iam(body)
                    if not ak:
                        return
                    self._send(
                        200,
                        b"",
                        {
                            "x-amz-bucket-arn": s3x.directory_bucket_arn(b.name, b.region, srv.account_id),
                            "x-amz-bucket-location-name": b.az_id,
                            "x-amz-bucket-location-type": "AvailabilityZone",
                            "x-amz-bucket-region": b.region,
                        },
                    )
                    return

                # CreateSession (IAM auth)
                if path == "/" and self.command == "GET" and "session" in qmap:
                    ak, _ = self._auth_iam(body)
                    if not ak:
                        return
                    req_mode = self.headers.get("x-amz-create-session-mode")
                    role = srv.users[ak]["role"]
                    if req_mode is None:
                        mode = "ReadOnly" if role == "readonly" else "ReadWrite"
                    elif req_mode == "ReadWrite":
                        if role == "readonly":
                            self._send_error(403, "AccessDenied", "ReadOnly principal cannot create ReadWrite session")
                            return
                        mode = "ReadWrite"
                    elif req_mode == "ReadOnly":
                        mode = "ReadOnly"
                    else:
                        self._send_error(400, "InvalidArgument", f"Invalid session mode {req_mode}")
                        return
                    req_sse = self.headers.get("x-amz-server-side-encryption") or b.encryption_alg
                    req_kms = self.headers.get("x-amz-server-side-encryption-aws-kms-key-id") or b.encryption_kms_key
                    if req_sse not in ("AES256", "aws:kms"):
                        self._send_error(400, "InvalidArgument", "Unsupported session SSE algorithm")
                        return
                    if req_sse == "aws:kms" and b.bound_kms_key and req_kms and req_kms != b.bound_kms_key:
                        self._send_error(400, "InvalidArgument", "KMS key mismatch with bucket binding")
                        return
                    exp_ts = time.time() + 300.0
                    exp_iso = datetime.datetime.fromtimestamp(exp_ts, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    tok = "v1." + secrets.token_urlsafe(32)
                    sess = _SessionState(
                        access_key_id="ASIAX" + secrets.token_hex(10).upper(),
                        secret_access_key="EXPSK-" + secrets.token_urlsafe(24),
                        session_token=tok,
                        bucket_name=b.name,
                        bucket_instance_id=b.instance_id,
                        ap_instance_id=ap.ap_instance_id if ap else None,
                        ap_scope_version=ap.scope_version if ap else 0,
                        mode=mode,
                        parent_user=ak,
                        expires_at=exp_ts,
                        sse_alg=req_sse,
                        kms_key_id=req_kms,
                    )
                    srv.sessions[tok] = sess
                    xml = (
                        f'<CreateSessionResult xmlns="{s3x.S3_XMLNS}"><Credentials>'
                        f"<AccessKeyId>{sess.access_key_id}</AccessKeyId>"
                        f"<SecretAccessKey>{sess.secret_access_key}</SecretAccessKey>"
                        f"<SessionToken>{sess.session_token}</SessionToken>"
                        f"<Expiration>{exp_iso}</Expiration>"
                        "</Credentials></CreateSessionResult>"
                    )
                    hdrs = {"Content-Type": "application/xml", "x-amz-server-side-encryption": req_sse}
                    if req_kms:
                        hdrs["x-amz-server-side-encryption-aws-kms-key-id"] = req_kms
                    self._send(200, xml.encode("utf-8"), hdrs)
                    return

                # Bucket-level zonal ops: ListObjectsV2, ListMultipartUploads, DeleteObjects
                if path == "/":
                    if self.command == "GET" and qmap.get("list-type") == "2":
                        ok, _, _ = self._auth_zonal_session_or_iam(b, "ListObjectsV2", ap)
                        if not ok:
                            return
                        delim = qmap.get("delimiter")
                        prefix = qmap.get("prefix", "")
                        if "start-after" in qmap:
                            self._send_error(400, "InvalidArgument", "start-after is not supported for directory buckets")
                            return
                        if delim is not None and delim != "/":
                            self._send_error(400, "InvalidArgument", "Directory bucket ListObjectsV2 only supports delimiter '/'")
                            return
                        if delim == "/" and prefix and not prefix.endswith("/"):
                            self._send_error(400, "InvalidArgument", "Non-empty prefix must end with '/' when delimiter is '/'")
                            return
                        if ap and ap.scope_prefixes:
                            if not any(prefix.startswith(sp) for sp in ap.scope_prefixes):
                                self._send_error(403, "AccessDenied", "Prefix outside access point scope")
                                return
                        all_keys = sorted(k for k in b.objects if k.startswith(prefix))
                        mpu_keys = sorted(m.key for m in b.mpus.values() if m.key.startswith(prefix))
                        content_keys: list[str] = []
                        common_prefixes: set[str] = set()
                        if delim == "/":
                            for k in all_keys:
                                rest = k[len(prefix) :]
                                if "/" in rest:
                                    common_prefixes.add(prefix + rest.split("/", 1)[0] + "/")
                                else:
                                    content_keys.append(k)
                            for mk in mpu_keys:
                                rest = mk[len(prefix) :]
                                if "/" in rest:
                                    common_prefixes.add(prefix + rest.split("/", 1)[0] + "/")
                        else:
                            content_keys = all_keys
                        max_keys = int(qmap.get("max-keys", "1000"))
                        start = int(qmap.get("continuation-token", "0"))
                        if max_keys <= 0:
                            page_keys = []
                            is_trunc = False
                            next_tok = ""
                        else:
                            page_keys = content_keys[start : start + max_keys]
                            is_trunc = (start + max_keys) < len(content_keys)
                            next_tok = str(start + max_keys) if is_trunc else ""
                        parts = [
                            f'<ListBucketResult xmlns="{s3x.S3_XMLNS}"><Name>{b.name}</Name>',
                            f"<KeyCount>{len(page_keys)}</KeyCount><IsTruncated>{'true' if is_trunc else 'false'}</IsTruncated>",
                        ]
                        if next_tok:
                            parts.append(f"<NextContinuationToken>{next_tok}</NextContinuationToken>")
                        for k in page_keys:
                            obj = b.objects[k]
                            parts.append(
                                f"<Contents><Key>{s3x._xml_escape(k)}</Key><Size>{len(obj.data)}</Size>"
                                f"<ETag>{obj.etag}</ETag><StorageClass>{obj.storage_class}</StorageClass></Contents>"
                            )
                        for cp in sorted(common_prefixes):
                            parts.append(f"<CommonPrefixes><Prefix>{s3x._xml_escape(cp)}</Prefix></CommonPrefixes>")
                        parts.append("</ListBucketResult>")
                        self._send(200, "".join(parts).encode("utf-8"), {"Content-Type": "application/xml"})
                        return

                    if self.command == "GET" and "uploads" in qmap:
                        ok, _, _ = self._auth_zonal_session_or_iam(b, "ListMultipartUploads", ap)
                        if not ok:
                            return
                        ups = "".join(
                            f"<Upload><Key>{s3x._xml_escape(u.key)}</Key><UploadId>{u.upload_id}</UploadId></Upload>"
                            for u in b.mpus.values()
                        )
                        xml = f'<ListMultipartUploadsResult xmlns="{s3x.S3_XMLNS}"><Bucket>{b.name}</Bucket>{ups}</ListMultipartUploadsResult>'
                        self._send(200, xml.encode("utf-8"), {"Content-Type": "application/xml"})
                        return

                    if self.command == "POST" and "delete" in qmap:
                        ok, _, _ = self._auth_zonal_session_or_iam(b, "DeleteObjects", ap, body)
                        if not ok:
                            return
                        try:
                            root = ET.fromstring(body)
                        except ET.ParseError:
                            self._send_error(400, "MalformedXML", "Invalid Delete XML")
                            return
                        quiet = (xml_find_text(root, "Quiet") or "false").lower() == "true"
                        objs = xml_find_all(root, "Object")
                        if not objs:
                            self._send_error(400, "MalformedXML", "Empty Delete request")
                            return
                        for o in objs:
                            k = xml_find_text(o, "Key")
                            if k is None or k == "":
                                self._send_error(400, "UserKeyMustBeSpecified", "Empty object key rejected")
                                return
                        del_xml: list[str] = []
                        err_xml: list[str] = []
                        for o in objs:
                            k = xml_find_text(o, "Key") or ""
                            cond_etag = xml_find_text(o, "ETag")
                            cond_size = xml_find_text(o, "Size")
                            cond_mtime = xml_find_text(o, "LastModifiedTime")
                            cur = b.objects.get(k)
                            if cur is None:
                                if cond_etag is not None:
                                    err_xml.append(f"<Error><Key>{s3x._xml_escape(k)}</Key><Code>PreconditionFailed</Code><Message>ETag mismatch on missing key</Message></Error>")
                                else:
                                    if not quiet:
                                        del_xml.append(f"<Deleted><Key>{s3x._xml_escape(k)}</Key></Deleted>")
                                continue
                            failed = False
                            if cond_etag is not None:
                                norm_cond = cond_etag[1:-1] if len(cond_etag) >= 2 and cond_etag[0] == '"' and cond_etag[-1] == '"' else cond_etag
                                norm_cur = cur.etag[1:-1] if len(cur.etag) >= 2 and cur.etag[0] == '"' and cur.etag[-1] == '"' else cur.etag
                                if not norm_cond or norm_cond != norm_cur:
                                    failed = True
                            if cond_size is not None and int(cond_size) != len(cur.data):
                                failed = True
                            if cond_mtime is not None:
                                parsed_dt = email.utils.parsedate_to_datetime(cond_mtime)
                                if int(parsed_dt.timestamp()) != int(cur.last_modified.timestamp()):
                                    failed = True
                            if failed:
                                err_xml.append(f"<Error><Key>{s3x._xml_escape(k)}</Key><Code>PreconditionFailed</Code><Message>Conditional delete mismatch</Message></Error>")
                            else:
                                del b.objects[k]
                                if not quiet:
                                    del_xml.append(f"<Deleted><Key>{s3x._xml_escape(k)}</Key></Deleted>")
                        xml = f'<DeleteResult xmlns="{s3x.S3_XMLNS}">{"".join(del_xml)}{"".join(err_xml)}</DeleteResult>'
                        self._send(200, xml.encode("utf-8"), {"Content-Type": "application/xml"})
                        return

                    self._send_error(400, "InvalidRequest", "Unsupported bucket-root zonal operation")
                    return

                # Object-level zonal ops
                key = path.lstrip("/")

                # Unsupported object subresources
                if any(k in qmap for k in ("acl", "tagging", "legal-hold", "retention", "torrent", "restore", "select", "annotations", "encryption")):
                    self._send_error(501, "NotImplemented", "Object subresource unsupported on directory bucket")
                    return
                if self.command == "GET" and "part" in qmap:
                    self._send_error(501, "NotImplemented", "GetPart unsupported on directory bucket")
                    return

                # Access Point scope check
                if ap is not None:
                    if ap.scope_prefixes and not any(key.startswith(sp) for sp in ap.scope_prefixes):
                        self._send_error(403, "AccessDenied", "Key outside access point prefix scope")
                        return

                # RenameObject
                if self.command == "PUT" and "renameObject" in qmap:
                    if ap is not None:
                        self._send_error(403, "AccessDenied", "RenameObject is not permitted through an access point")
                        return
                    ok, _, _ = self._auth_zonal_session_or_iam(b, "RenameObject", ap, body)
                    if not ok:
                        return
                    src_raw = self.headers.get("x-amz-rename-source", "")
                    # Strip at most one leading protocol slash; NEVER strip `<bucket>/` prefixes!
                    without_leading = src_raw[1:] if src_raw.startswith("/") else src_raw
                    src_key = urllib.parse.unquote(without_leading)
                    if not src_key or src_key.endswith("/") or key.endswith("/"):
                        self._send_error(400, "InvalidArgument", "Trailing slash or empty key invalid for RenameObject")
                        return
                    # Capture all 8 conditional headers (4 destination + 4 source) for both
                    # idempotency parameter fingerprinting and precondition evaluation.
                    dst_if_match = self.headers.get("If-Match")
                    dst_if_none = self.headers.get("If-None-Match")
                    dst_if_mod = self.headers.get("If-Modified-Since")
                    dst_if_unmod = self.headers.get("If-Unmodified-Since")
                    src_if_match = self.headers.get("x-amz-rename-source-if-match")
                    src_if_none = self.headers.get("x-amz-rename-source-if-none-match")
                    src_if_mod = self.headers.get("x-amz-rename-source-if-modified-since")
                    src_if_unmod = self.headers.get("x-amz-rename-source-if-unmodified-since")
                    cond_fingerprint = (
                        ("if-match", dst_if_match),
                        ("if-none-match", dst_if_none),
                        ("if-modified-since", dst_if_mod),
                        ("if-unmodified-since", dst_if_unmod),
                        ("source-if-match", src_if_match),
                        ("source-if-none-match", src_if_none),
                        ("source-if-modified-since", src_if_mod),
                        ("source-if-unmodified-since", src_if_unmod),
                    )
                    client_tok = self.headers.get("x-amz-client-token")
                    if client_tok is not None:
                        if not (1 <= len(client_tok) <= 64) or any(not (33 <= ord(c) <= 126) for c in client_tok):
                            self._send_error(400, "InvalidArgument", "ClientToken must be 1..64 visible ASCII chars")
                            return
                        prev = b.rename_tokens.get(client_tok)
                        if prev is not None:
                            if prev == (src_key, key, cond_fingerprint):
                                self._send(200)
                                return
                            self._send_error(400, "IdempotentParameterMismatch", "ClientToken reused with different parameters")
                            return
                    src_obj = b.objects.get(src_key)
                    if src_obj is None:
                        self._send_error(404, "NoSuchKey", "Rename source not found")
                        return
                    dst_obj = b.objects.get(key)

                    if dst_if_none == "*" and dst_obj is not None:
                        self._send_error(412, "PreconditionFailed", "Destination exists with If-None-Match: *")
                        return
                    if dst_if_match and (dst_obj is None or dst_if_match.strip('"') != dst_obj.etag.strip('"')):
                        self._send_error(412, "PreconditionFailed", "Destination If-Match failed")
                        return
                    if dst_if_none and dst_if_none != "*" and dst_obj is not None and dst_if_none.strip('"') == dst_obj.etag.strip('"'):
                        self._send_error(412, "PreconditionFailed", "Destination If-None-Match failed")
                        return
                    if dst_if_mod and dst_obj is not None and int(dst_obj.last_modified.timestamp()) <= int(email.utils.parsedate_to_datetime(dst_if_mod).timestamp()):
                        self._send_error(412, "PreconditionFailed", "Destination If-Modified-Since failed")
                        return
                    if dst_if_unmod and dst_obj is not None and int(dst_obj.last_modified.timestamp()) > int(email.utils.parsedate_to_datetime(dst_if_unmod).timestamp()):
                        self._send_error(412, "PreconditionFailed", "Destination If-Unmodified-Since failed")
                        return
                    if src_if_match and src_if_match.strip('"') != src_obj.etag.strip('"'):
                        self._send_error(412, "PreconditionFailed", "Source If-Match failed")
                        return
                    if src_if_none and src_if_none.strip('"') == src_obj.etag.strip('"'):
                        self._send_error(412, "PreconditionFailed", "Source If-None-Match failed")
                        return
                    if src_if_mod and int(src_obj.last_modified.timestamp()) <= int(email.utils.parsedate_to_datetime(src_if_mod).timestamp()):
                        self._send_error(412, "PreconditionFailed", "Source If-Modified-Since failed")
                        return
                    if src_if_unmod and int(src_obj.last_modified.timestamp()) > int(email.utils.parsedate_to_datetime(src_if_unmod).timestamp()):
                        self._send_error(412, "PreconditionFailed", "Source If-Unmodified-Since failed")
                        return

                    # Perform atomic rename preserving ETag, mtime, encryption, checksum!
                    if src_key != key:
                        b.objects[key] = src_obj
                        del b.objects[src_key]
                    if client_tok is not None:
                        b.rename_tokens[client_tok] = (src_key, key, cond_fingerprint)
                    self._send(200)
                    return

                # CreateMultipartUpload
                if self.command == "POST" and "uploads" in qmap:
                    ok, _, _ = self._auth_zonal_session_or_iam(b, "CreateMultipartUpload", ap)
                    if not ok:
                        return
                    uid = "mpu-" + secrets.token_hex(8)
                    b.mpus[uid] = _MpuState(upload_id=uid, key=key, initiated=datetime.datetime.now(datetime.timezone.utc))
                    xml = f'<InitiateMultipartUploadResult xmlns="{s3x.S3_XMLNS}"><Bucket>{b.name}</Bucket><Key>{s3x._xml_escape(key)}</Key><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>'
                    self._send(200, xml.encode("utf-8"), {"Content-Type": "application/xml"})
                    return

                # UploadPart / UploadPartCopy
                if self.command == "PUT" and "uploadId" in qmap and "partNumber" in qmap:
                    uid = qmap["uploadId"]
                    pnum = int(qmap["partNumber"])
                    is_copy = "x-amz-copy-source" in self.headers
                    op_name = "UploadPartCopy" if is_copy else "UploadPart"
                    ok, _, _ = self._auth_zonal_session_or_iam(b, op_name, ap, body)
                    if not ok:
                        return
                    mpu = b.mpus.get(uid)
                    if not mpu or mpu.key != key:
                        self._send_error(404, "NoSuchUpload", "UploadId not found")
                        return
                    if is_copy:
                        src_data = self._resolve_copy_source(self.headers["x-amz-copy-source"], self.headers.get("x-amz-copy-source-range"))
                        if src_data is None:
                            self._send_error(404, "NoSuchKey", "Copy source not found")
                            return
                        etag = f'"{hashlib.md5(src_data).hexdigest()}"'
                        mpu.parts[pnum] = (etag, src_data)
                        xml = f'<CopyPartResult xmlns="{s3x.S3_XMLNS}"><ETag>{etag}</ETag></CopyPartResult>'
                        self._send(200, xml.encode("utf-8"), {"Content-Type": "application/xml"})
                        return
                    etag = f'"{hashlib.md5(body).hexdigest()}"'
                    mpu.parts[pnum] = (etag, body)
                    self._send(200, b"", {"ETag": etag})
                    return

                # ListParts
                if self.command == "GET" and "uploadId" in qmap:
                    ok, _, _ = self._auth_zonal_session_or_iam(b, "ListParts", ap)
                    if not ok:
                        return
                    mpu = b.mpus.get(qmap["uploadId"])
                    if not mpu or mpu.key != key:
                        self._send_error(404, "NoSuchUpload", "UploadId not found")
                        return
                    parts_xml = "".join(
                        f"<Part><PartNumber>{pn}</PartNumber><ETag>{et}</ETag><Size>{len(dat)}</Size></Part>"
                        for pn, (et, dat) in sorted(mpu.parts.items())
                    )
                    xml = f'<ListPartsResult xmlns="{s3x.S3_XMLNS}"><Bucket>{b.name}</Bucket><Key>{s3x._xml_escape(key)}</Key><UploadId>{mpu.upload_id}</UploadId>{parts_xml}</ListPartsResult>'
                    self._send(200, xml.encode("utf-8"), {"Content-Type": "application/xml"})
                    return

                # CompleteMultipartUpload
                if self.command == "POST" and "uploadId" in qmap:
                    ok, _, _ = self._auth_zonal_session_or_iam(b, "CompleteMultipartUpload", ap, body)
                    if not ok:
                        return
                    uid = qmap["uploadId"]
                    mpu = b.mpus.get(uid)
                    if not mpu or mpu.key != key:
                        self._send_error(404, "NoSuchUpload", "UploadId not found")
                        return
                    root = ET.fromstring(body)
                    req_parts = [
                        (int(xml_find_text(p, "PartNumber") or "0"), (xml_find_text(p, "ETag") or "").strip('"'))
                        for p in xml_find_all(root, "Part")
                    ]
                    expected_nums = list(range(1, len(req_parts) + 1))
                    if [p[0] for p in req_parts] != expected_nums:
                        self._send_error(400, "InvalidPartOrder", "Directory bucket MPU parts must be contiguous 1..N")
                        return
                    assembled = bytearray()
                    for idx, (pn, et) in enumerate(req_parts):
                        stored = mpu.parts.get(pn)
                        if not stored or stored[0].strip('"') != et:
                            self._send_error(400, "InvalidPart", f"Part {pn} missing or ETag mismatch")
                            return
                        if idx < len(req_parts) - 1 and len(stored[1]) < s3x.MIN_MPU_NON_FINAL_PART_BYTES:
                            self._send_error(
                                400,
                                "EntityTooSmall",
                                "Your proposed upload is smaller than the minimum allowed size (5 MiB)",
                            )
                            return
                        assembled.extend(stored[1])
                    decl_size = self.headers.get("x-amz-mp-object-size")
                    if decl_size is not None and int(decl_size) != len(assembled):
                        self._send_error(400, "InvalidRequest", "x-amz-mp-object-size mismatch")
                        return
                    final_bytes = bytes(assembled)
                    etag = f'"{hashlib.md5(final_bytes).hexdigest()}-{len(req_parts)}"'
                    b.objects[key] = _StoredObj(
                        data=final_bytes,
                        etag=etag,
                        last_modified=datetime.datetime.now(datetime.timezone.utc),
                        sse=b.encryption_alg,
                        kms_key_id=b.encryption_kms_key,
                        part_count=len(req_parts),
                        crc32_b64=s3x.crc32_b64(final_bytes),
                        crc32c_b64=s3x.crc32c_b64(final_bytes),
                        crc64nvme_b64=s3x.crc64nvme_b64(final_bytes),
                    )
                    del b.mpus[uid]
                    xml = (
                        f'<CompleteMultipartUploadResult xmlns="{s3x.S3_XMLNS}">'
                        f"<Bucket>{b.name}</Bucket><Key>{s3x._xml_escape(key)}</Key><ETag>{etag}</ETag>"
                        "</CompleteMultipartUploadResult>"
                    )
                    self._send(200, xml.encode("utf-8"), {"Content-Type": "application/xml"})
                    return

                # AbortMultipartUpload
                if self.command == "DELETE" and "uploadId" in qmap:
                    ok, _, _ = self._auth_zonal_session_or_iam(b, "AbortMultipartUpload", ap)
                    if not ok:
                        return
                    uid = qmap["uploadId"]
                    if uid not in b.mpus:
                        self._send_error(404, "NoSuchUpload", "UploadId not found")
                        return
                    del b.mpus[uid]
                    self._send(204)
                    return

                # CopyObject (directory destination)
                if self.command == "PUT" and "x-amz-copy-source" in self.headers:
                    if self.headers.get("x-amz-s3session-token") is not None:
                        self._send_error(
                            403,
                            "AccessDenied",
                            "CopyObject requires caller IAM credentials; single-bucket S3 Express session tokens are not accepted",
                        )
                        return
                    ok, _, _ = self._auth_zonal_session_or_iam(b, "CopyObject", ap, body)
                    if not ok:
                        return
                    src_data = self._resolve_copy_source(self.headers["x-amz-copy-source"])
                    if src_data is None:
                        self._send_error(404, "NoSuchKey", "Copy source not found")
                        return
                    etag = f'"{hashlib.md5(src_data).hexdigest()}"'
                    b.objects[key] = _StoredObj(
                        data=src_data,
                        etag=etag,
                        last_modified=datetime.datetime.now(datetime.timezone.utc),
                        sse=b.encryption_alg,
                        kms_key_id=b.encryption_kms_key,
                        part_count=1,  # Reset append part count on CopyObject!
                        crc32_b64=s3x.crc32_b64(src_data),
                        crc32c_b64=s3x.crc32c_b64(src_data),
                        crc64nvme_b64=s3x.crc64nvme_b64(src_data),
                    )
                    xml = f'<CopyObjectResult xmlns="{s3x.S3_XMLNS}"><ETag>{etag}</ETag></CopyObjectResult>'
                    self._send(200, xml.encode("utf-8"), {"Content-Type": "application/xml"})
                    return

                # PutObject / AppendObject
                if self.command == "PUT":
                    ok, sess, _ = self._auth_zonal_session_or_iam(b, "PutObject", ap, body)
                    if not ok:
                        return
                    if ap and ap.scope_permissions and "PutObject" not in ap.scope_permissions:
                        self._send_error(403, "AccessDenied", "PutObject denied by access point scope")
                        return
                    if "x-amz-server-side-encryption-customer-algorithm" in self.headers:
                        self._send_error(400, "InvalidArgument", "SSE-C is not supported on directory buckets")
                        return
                    req_sse = self.headers.get("x-amz-server-side-encryption")
                    if req_sse == "aws:kms:dsse":
                        self._send_error(400, "InvalidArgument", "DSSE-KMS is not supported on directory buckets")
                        return
                    if sess and req_sse and req_sse != sess.sse_alg:
                        self._send_error(400, "InvalidArgument", "PutObject SSE disagrees with session encryption")
                        return
                    if self.headers.get("x-amz-tagging"):
                        self._send_error(501, "NotImplemented", "Object tagging unsupported on directory buckets")
                        return

                    # Determine and validate requested checksum algorithm & digest
                    req_algs: list[str] = []
                    if "x-amz-checksum-crc32" in self.headers:
                        req_algs.append("CRC32")
                        if self.headers["x-amz-checksum-crc32"] != s3x.crc32_b64(body):
                            self._send_error(400, "BadDigest", "CRC32 mismatch")
                            return
                    if "x-amz-checksum-crc32c" in self.headers:
                        req_algs.append("CRC32C")
                        if self.headers["x-amz-checksum-crc32c"] != s3x.crc32c_b64(body):
                            self._send_error(400, "BadDigest", "CRC32C mismatch")
                            return
                    if "x-amz-checksum-crc64nvme" in self.headers:
                        req_algs.append("CRC64NVME")
                        if self.headers["x-amz-checksum-crc64nvme"] != s3x.crc64nvme_b64(body):
                            self._send_error(400, "BadDigest", "CRC64NVME mismatch")
                            return
                    if len(req_algs) > 1:
                        self._send_error(400, "InvalidRequest", "Multiple checksum algorithms specified")
                        return
                    req_alg: str | None = req_algs[0] if req_algs else None
                    if req_alg is None:
                        hdr_alg = (
                            self.headers.get("x-amz-sdk-checksum-algorithm")
                            or self.headers.get("x-amz-checksum-algorithm")
                        )
                        if hdr_alg:
                            req_alg = hdr_alg.strip().upper()

                    offset_raw = self.headers.get("x-amz-write-offset-bytes")
                    obj_checksum_alg: str | None = req_alg
                    if offset_raw is not None:
                        try:
                            offset = int(offset_raw)
                        except ValueError:
                            self._send_error(400, "InvalidArgument", "Invalid write offset")
                            return
                        existing = b.objects.get(key)
                        if existing is None:
                            if offset != 0:
                                self._send_error(400, "InvalidWriteOffset", "Missing key requires offset 0")
                                return
                            new_data = body
                            part_count = 1
                        else:
                            if offset != len(existing.data):
                                self._send_error(400, "InvalidWriteOffset", f"Expected offset {len(existing.data)}, got {offset}")
                                return
                            if existing.checksum_algorithm and req_alg and req_alg != existing.checksum_algorithm:
                                self._send_error(
                                    400,
                                    "InvalidRequest",
                                    f"Append checksum algorithm {req_alg} mismatches existing {existing.checksum_algorithm}",
                                )
                                return
                            if existing.part_count + 1 > srv.max_append_parts:
                                self._send_error(400, "TooManyParts", "Maximum 10000 parts exceeded")
                                return
                            new_data = existing.data + body
                            part_count = existing.part_count + 1
                            obj_checksum_alg = existing.checksum_algorithm or req_alg
                    else:
                        new_data = body
                        part_count = 1

                    etag = f'"{hashlib.md5(new_data).hexdigest()}-{part_count}"' if part_count > 1 else f'"{hashlib.md5(new_data).hexdigest()}"'
                    obj = _StoredObj(
                        data=new_data,
                        etag=etag,
                        last_modified=datetime.datetime.now(datetime.timezone.utc),
                        sse=req_sse or b.encryption_alg,
                        kms_key_id=self.headers.get("x-amz-server-side-encryption-aws-kms-key-id") or b.encryption_kms_key,
                        part_count=part_count,
                        checksum_algorithm=obj_checksum_alg,
                        crc32_b64=s3x.crc32_b64(new_data),
                        crc32c_b64=s3x.crc32c_b64(new_data),
                        crc64nvme_b64=s3x.crc64nvme_b64(new_data),
                    )
                    b.objects[key] = obj
                    resp_hdrs = {
                        "ETag": etag,
                        "x-amz-object-size": str(len(new_data)),
                        "x-amz-server-side-encryption": obj.sse,
                        "x-amz-checksum-crc32": obj.crc32_b64 or "",
                        "x-amz-checksum-crc32c": obj.crc32c_b64 or "",
                        "x-amz-checksum-crc64nvme": obj.crc64nvme_b64 or "",
                    }
                    if obj.kms_key_id:
                        resp_hdrs["x-amz-server-side-encryption-aws-kms-key-id"] = obj.kms_key_id
                    self._send(200, b"", resp_hdrs)
                    return

                # GetObjectAttributes
                if self.command == "GET" and "attributes" in qmap:
                    ok, _, _ = self._auth_zonal_session_or_iam(b, "GetObjectAttributes", ap)
                    if not ok:
                        return
                    obj = b.objects.get(key)
                    if not obj:
                        self._send_error(404, "NoSuchKey", "Key not found")
                        return
                    xml = (
                        f'<GetObjectAttributesResponse xmlns="{s3x.S3_XMLNS}">'
                        f"<ETag>{obj.etag.strip(chr(34))}</ETag>"
                        f"<StorageClass>{obj.storage_class}</StorageClass>"
                        f"<ObjectSize>{len(obj.data)}</ObjectSize>"
                        f"<Checksum><ChecksumCRC32>{obj.crc32_b64}</ChecksumCRC32>"
                        f"<ChecksumCRC32C>{obj.crc32c_b64}</ChecksumCRC32C>"
                        f"<ChecksumCRC64NVME>{obj.crc64nvme_b64}</ChecksumCRC64NVME></Checksum>"
                        "</GetObjectAttributesResponse>"
                    )
                    self._send(200, xml.encode("utf-8"), {"Content-Type": "application/xml"})
                    return

                # GetObject / HeadObject
                if self.command in ("GET", "HEAD"):
                    op_name = "HeadObject" if self.command == "HEAD" else "GetObject"
                    ok, _, _ = self._auth_zonal_session_or_iam(b, op_name, ap, body)
                    if not ok:
                        return
                    if ap and ap.scope_permissions and "GetObject" not in ap.scope_permissions and op_name == "GetObject":
                        self._send_error(403, "AccessDenied", "GetObject denied by access point scope")
                        return
                    obj = b.objects.get(key)
                    if not obj:
                        self._send_error(404, "NoSuchKey", "Key not found")
                        return
                    hdrs = {
                        "ETag": obj.etag,
                        "Last-Modified": s3x.format_http_date(obj.last_modified),
                        "x-amz-storage-class": obj.storage_class,
                        "x-amz-server-side-encryption": obj.sse,
                        "x-amz-checksum-crc32": obj.crc32_b64 or "",
                        "x-amz-checksum-crc32c": obj.crc32c_b64 or "",
                        "x-amz-checksum-crc64nvme": obj.crc64nvme_b64 or "",
                    }
                    if obj.kms_key_id:
                        hdrs["x-amz-server-side-encryption-aws-kms-key-id"] = obj.kms_key_id
                    if self.command == "HEAD":
                        hdrs["Content-Length"] = str(len(obj.data))
                        self.send_response(200)
                        for hk, hv in hdrs.items():
                            self.send_header(hk, hv)
                        self.send_header("Connection", "close")
                        self.end_headers()
                        return
                    rng = self.headers.get("Range")
                    if rng and rng.startswith("bytes="):
                        start_s, end_s = rng[6:].split("-", 1)
                        start = int(start_s)
                        end = int(end_s) if end_s else len(obj.data) - 1
                        chunk = obj.data[start : end + 1]
                        hdrs["Content-Range"] = f"bytes {start}-{end}/{len(obj.data)}"
                        self._send(206, chunk, hdrs)
                        return
                    self._send(200, obj.data, hdrs)
                    return

                # DeleteObject (conditional)
                if self.command == "DELETE":
                    ok, _, _ = self._auth_zonal_session_or_iam(b, "DeleteObject", ap)
                    if not ok:
                        return
                    cond_etag = self.headers.get("If-Match")
                    cond_size = self.headers.get("x-amz-if-match-size")
                    cond_mtime = self.headers.get("x-amz-if-match-last-modified-time")
                    obj = b.objects.get(key)
                    if obj is None:
                        if cond_etag is not None:
                            self._send_error(404, "NoSuchKey", "Conditional If-Match on missing object")
                            return
                        # AWS S3 Express rule: missing object + Size or LastModifiedTime condition -> 204!
                        self._send(204)
                        return
                    if cond_etag is not None and cond_etag != "*" and cond_etag.strip('"') != obj.etag.strip('"'):
                        self._send_error(412, "PreconditionFailed", "ETag mismatch")
                        return
                    if cond_size is not None and int(cond_size) != len(obj.data):
                        self._send_error(412, "PreconditionFailed", "Size mismatch")
                        return
                    if cond_mtime is not None:
                        parsed_dt = email.utils.parsedate_to_datetime(cond_mtime)
                        if int(parsed_dt.timestamp()) != int(obj.last_modified.timestamp()):
                            self._send_error(412, "PreconditionFailed", "LastModifiedTime mismatch")
                            return
                    del b.objects[key]
                    self._send(204)
                    return

            def _resolve_copy_source(self, raw_src: str, byte_range: str | None = None) -> bytes | None:
                cleaned = urllib.parse.unquote(raw_src).lstrip("/")
                if "/" not in cleaned:
                    return None
                src_bucket, src_key = cleaned.split("/", 1)
                data: bytes | None = None
                if src_bucket in srv.dir_buckets and src_key in srv.dir_buckets[src_bucket].objects:
                    data = srv.dir_buckets[src_bucket].objects[src_key].data
                elif src_bucket in srv.gen_buckets and src_key in srv.gen_buckets[src_bucket]:
                    data = srv.gen_buckets[src_bucket][src_key].data
                if data is None:
                    return None
                if byte_range and byte_range.startswith("bytes="):
                    s, e = byte_range[6:].split("-", 1)
                    return data[int(s) : int(e) + 1]
                return data

            # ---- General Purpose S3 Host ----

            def _handle_general(
                self,
                path: str,
                qpairs: list[tuple[str, str]],
                qmap: dict[str, str],
                body: bytes,
            ) -> None:
                del qpairs, qmap
                ak, _ = self._auth_iam(body)
                if not ak:
                    return
                if path == "/WriteGetObjectResponse":
                    self._send_error(501, "NotImplemented", "WriteGetObjectResponse unsupported")
                    return
                if path == "/" and self.command == "GET":
                    # General ListBuckets MUST NOT include directory buckets!
                    b_xml = "".join(
                        f"<Bucket><Name>{bn}</Name></Bucket>" for bn in sorted(srv.gen_buckets.keys())
                    )
                    xml = f'<ListAllMyBucketsResult xmlns="{s3x.S3_XMLNS}"><Buckets>{b_xml}</Buckets></ListAllMyBucketsResult>'
                    self._send(200, xml.encode("utf-8"), {"Content-Type": "application/xml"})
                    return
                stripped = path.lstrip("/")
                if "/" not in stripped:
                    bname = stripped
                    if self.command == "PUT":
                        if bname.endswith("--x-s3") or bname.endswith("--xa-s3"):
                            self._send_error(
                                400,
                                "InvalidBucketName",
                                "General-purpose buckets must not use reserved --x-s3 or --xa-s3 suffixes",
                            )
                            return
                        srv.gen_buckets.setdefault(bname, {})
                        self._send(200)
                    elif self.command == "HEAD":
                        self._send(200 if bname in srv.gen_buckets else 404)
                    elif self.command == "DELETE":
                        srv.gen_buckets.pop(bname, None)
                        self._send(204)
                    return
                bname, key = stripped.split("/", 1)
                if bname not in srv.gen_buckets:
                    self._send_error(404, "NoSuchBucket", "General bucket not found")
                    return
                if self.command == "PUT":
                    if "x-amz-copy-source" in self.headers:
                        src_data = self._resolve_copy_source(self.headers["x-amz-copy-source"])
                        if src_data is None:
                            self._send_error(404, "NoSuchKey", "Copy source not found")
                            return
                        etag = f'"{hashlib.md5(src_data).hexdigest()}"'
                        srv.gen_buckets[bname][key] = _StoredObj(
                            data=src_data,
                            etag=etag,
                            last_modified=datetime.datetime.now(datetime.timezone.utc),
                            storage_class="STANDARD",
                        )
                        xml = f'<CopyObjectResult xmlns="{s3x.S3_XMLNS}"><ETag>{etag}</ETag></CopyObjectResult>'
                        self._send(200, xml.encode("utf-8"), {"Content-Type": "application/xml"})
                        return
                    etag = f'"{hashlib.md5(body).hexdigest()}"'
                    srv.gen_buckets[bname][key] = _StoredObj(
                        data=body,
                        etag=etag,
                        last_modified=datetime.datetime.now(datetime.timezone.utc),
                        storage_class="STANDARD",
                    )
                    self._send(200, b"", {"ETag": etag})
                elif self.command == "GET":
                    obj = srv.gen_buckets[bname].get(key)
                    if not obj:
                        self._send_error(404, "NoSuchKey", "Not found")
                        return
                    self._send(200, obj.data, {"ETag": obj.etag, "x-amz-storage-class": "STANDARD"})
                elif self.command == "DELETE":
                    srv.gen_buckets[bname].pop(key, None)
                    self._send(204)

            def do_GET(self) -> None:
                self._dispatch()

            def do_PUT(self) -> None:
                self._dispatch()

            def do_POST(self) -> None:
                self._dispatch()

            def do_DELETE(self) -> None:
                self._dispatch()

            def do_HEAD(self) -> None:
                self._dispatch()

        return Handler
