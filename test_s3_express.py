#!/usr/bin/env python3
"""Comprehensive S3 Express One Zone Functional & Protocol E2E Test Suite (E2E-01..E2E-11).

Runnable via both ``unittest`` and ``pytest``:
  - Live cluster (host-header or Express DNS mode):
      RUSTFS_ENDPOINT=http://127.0.0.1:9000 python3 -B -m unittest -v test_s3_express.py
      RUSTFS_ENDPOINT=http://127.0.0.1:9000 pytest -v test_s3_express.py
  - Offline protocol self-test (embedded loopback simulator):
      RUSTFS_EXPRESS_SELFTEST=1 python3 -B -m unittest -v test_s3_express.py
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import datetime
import os
from pathlib import Path
import secrets
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.lib import s3_express as s3x
from scripts.lib.s3_express_selftest_server import ExpressLoopbackServer
from scripts.lib.s3_sigv4 import xml_find_all, xml_find_text


_SELFTEST_SERVER: ExpressLoopbackServer | None = None
_SHARED_CONFIG: s3x.ExpressConfig | None = None


def _ensure_environment() -> s3x.ExpressConfig | None:
    global _SELFTEST_SERVER, _SHARED_CONFIG
    if _SHARED_CONFIG is not None:
        return _SHARED_CONFIG

    if os.environ.get("RUSTFS_EXPRESS_SELFTEST", "0") == "1":
        _SELFTEST_SERVER = ExpressLoopbackServer(
            max_append_parts=int(os.environ.get("RUSTFS_EXPRESS_SELFTEST_MAX_PARTS", "8"))
        ).start()
        _SHARED_CONFIG = s3x.ExpressConfig(
            endpoint=_SELFTEST_SERVER.endpoint,
            access_key="rustfsadmin",
            secret_key="rustfsadmin",
            secondary_access_key="expreader",
            secondary_secret_key="expreadersecret",
            region=_SELFTEST_SERVER.region,
            az_id=_SELFTEST_SERVER.az_id,
            alt_az_id=s3x.DEFAULT_ALT_AZ_ID,
            express_domain=_SELFTEST_SERVER.express_domain,
            addressing="host-header",
            account_id=_SELFTEST_SERVER.account_id,
            peer_endpoints=(_SELFTEST_SERVER.endpoint, _SELFTEST_SERVER.endpoint),
            kms_key_id="arn:aws:kms:us-east-1:123456789012:key/11111111-1111-1111-1111-111111111111",
            kms_key_id_alt="arn:aws:kms:us-east-1:123456789012:key/22222222-2222-2222-2222-222222222222",
        )
        return _SHARED_CONFIG

    cfg = s3x.ExpressConfig.from_env()
    if not cfg.endpoint:
        return None
    _SHARED_CONFIG = cfg
    return _SHARED_CONFIG


def tearDownModule() -> None:
    global _SELFTEST_SERVER, _SHARED_CONFIG
    if _SELFTEST_SERVER is not None:
        _SELFTEST_SERVER.close()
        _SELFTEST_SERVER = None
    _SHARED_CONFIG = None


class ExpressTestCase(unittest.TestCase):
    """Base TestCase providing isolated directory/general buckets and deterministic cleanup."""

    cfg: s3x.ExpressConfig
    client: s3x.ExpressClient

    def setUp(self) -> None:
        cfg = _ensure_environment()
        if cfg is None:
            self.skipTest(
                "Set RUSTFS_ENDPOINT=<url> for live tests or RUSTFS_EXPRESS_SELFTEST=1 for loopback self-test"
            )
        self.cfg = cfg
        self.client = s3x.ExpressClient(cfg)
        self._dir_buckets_to_clean: list[str] = []
        self._gen_buckets_to_clean: list[str] = []
        self._aps_to_clean: list[str] = []

    def tearDown(self) -> None:
        for ap_name in reversed(self._aps_to_clean):
            try:
                self.client.delete_access_point(ap_name)
            except Exception:
                pass
        for bkt in reversed(self._dir_buckets_to_clean):
            self.client.force_cleanup_directory_bucket(bkt)
        for gbkt in reversed(self._gen_buckets_to_clean):
            try:
                self.client.delete_general_bucket(gbkt)
            except Exception:
                pass

    def make_dir_bucket(self, prefix: str = "e2e", *, tags: list[tuple[str, str]] | None = None) -> str:
        bucket = s3x.unique_directory_bucket(prefix, self.cfg.az_id)
        resp = self.client.create_directory_bucket(bucket, tags=tags)
        self.assertEqual(resp.status, 200, f"CreateBucket({bucket}) failed: {resp.status} {resp.text()}")
        self._dir_buckets_to_clean.append(bucket)
        return bucket

    def make_gen_bucket(self, prefix: str = "gen") -> str:
        bucket = f"{prefix}-{secrets.token_hex(4)}"
        resp = self.client.create_general_bucket(bucket)
        self.assertIn(resp.status, (200, 204), f"CreateGeneralBucket({bucket}) failed: {resp.status} {resp.text()}")
        self._gen_buckets_to_clean.append(bucket)
        return bucket

    def rw_session(self, bucket: str, **kwargs: object) -> s3x.SessionCredentials:
        resp = self.client.create_session(bucket, session_mode="ReadWrite", **kwargs)  # type: ignore[arg-type]
        self.assertEqual(
            resp.status,
            200,
            f"CreateSession(ReadWrite) failed: {resp.status} {s3x.redact_express_secrets(resp.text())}",
        )
        return s3x.parse_create_session_xml(resp.body, resp.headers)

    def ro_session(self, bucket: str, **kwargs: object) -> s3x.SessionCredentials:
        resp = self.client.create_session(bucket, session_mode="ReadOnly", **kwargs)  # type: ignore[arg-type]
        self.assertEqual(
            resp.status,
            200,
            f"CreateSession(ReadOnly) failed: {resp.status} {s3x.redact_express_secrets(resp.text())}",
        )
        return s3x.parse_create_session_xml(resp.body, resp.headers)

    def assert_rejected(
        self,
        resp: s3x.Response,
        *,
        allowed_statuses: tuple[int, ...] = (400, 403, 404, 405, 409, 412, 501),
        expected_code: str | None = None,
        msg: str = "",
    ) -> None:
        """Strictly verify a negative rejection without accepting 500/502/503/504 or SignatureDoesNotMatch."""
        code = resp.error_code()
        redacted = s3x.redact_express_secrets(resp.text())[:240]
        self.assertNotIn(
            resp.status,
            (500, 502, 503, 504),
            f"{msg}: server error HTTP {resp.status} (code={code!r}) must never pass as rejection: {redacted}",
        )
        self.assertIn(
            resp.status,
            allowed_statuses,
            f"{msg}: expected HTTP in {allowed_statuses}, got {resp.status} (code={code!r}): {redacted}",
        )
        self.assertNotIn(
            code,
            s3x.FORBIDDEN_REJECTION_ERROR_CODES,
            f"{msg}: unexpected auth/signing failure {code!r} (HTTP {resp.status}): {redacted}",
        )
        if expected_code is not None:
            self.assertEqual(
                code,
                expected_code,
                f"{msg}: expected error code {expected_code!r}, got {code!r} (HTTP {resp.status}): {redacted}",
            )


# ===========================================================================
# E2E-01: Regional CreateBucket, ListDirectoryBuckets, DeleteBucket, Zonal HeadBucket
# ===========================================================================


class TestE2E01DirectoryBucketLifecycle(ExpressTestCase):
    def test_e2e01_create_with_tags_and_zonal_head_bucket(self) -> None:
        bucket = s3x.unique_directory_bucket("e2e01-create", self.cfg.az_id)
        resp = self.client.create_directory_bucket(bucket, tags=[("env", "test"), ("suite", "s3-express")])
        self.assertEqual(resp.status, 200, resp.text())
        self._dir_buckets_to_clean.append(bucket)

        self.assertTrue(resp.header("location"), "CreateBucket must return Location header")
        arn = resp.header("x-amz-bucket-arn") or ""
        self.assertIn(f":bucket/{bucket}", arn)

        head = self.client.head_bucket_zonal(bucket)
        self.assertEqual(head.status, 200, f"Zonal HeadBucket failed: {head.status}")
        self.assertIn(f":bucket/{bucket}", head.header("x-amz-bucket-arn") or "")
        self.assertEqual(head.header("x-amz-bucket-location-name"), self.cfg.az_id)
        self.assertEqual(head.header("x-amz-bucket-location-type"), "AvailabilityZone")

        # Verify tags created atomically with CreateBucket
        tags_resp = self.client.list_tags_for_resource(
            s3x.directory_bucket_arn(bucket, self.cfg.region, self.cfg.account_id)
        )
        self.assertEqual(tags_resp.status, 200, tags_resp.text())
        parsed_tags = s3x.parse_list_tags_xml(tags_resp.body)
        self.assertEqual(parsed_tags.get("env"), "test")
        self.assertEqual(parsed_tags.get("suite"), "s3-express")

    def test_e2e01_list_directory_buckets_pagination_isolation_and_general_separation(self) -> None:
        dir_b1 = self.make_dir_bucket("e2e01-pg1")
        dir_b2 = self.make_dir_bucket("e2e01-pg2")
        dir_b3 = self.make_dir_bucket("e2e01-pg3")
        gen_b = self.make_gen_bucket("e2e01-gen")

        # Paginate with max-directory-buckets=2
        seen: list[str] = []
        tok: str | None = None
        pages = 0
        for _ in range(50):
            lr = self.client.list_directory_buckets(max_directory_buckets=2, continuation_token=tok)
            self.assertEqual(lr.status, 200, lr.text())
            buckets, tok = s3x.parse_list_directory_buckets_xml(lr.body)
            self.assertLessEqual(len(buckets), 2)
            seen.extend(b["Name"] for b in buckets)
            pages += 1
            if not tok:
                break
        self.assertGreaterEqual(pages, 2, "Expected multi-page directory bucket listing")
        self.assertEqual(len(seen), len(set(seen)), "Duplicate buckets across ListDirectoryBuckets pages")
        for b in (dir_b1, dir_b2, dir_b3):
            self.assertIn(b, seen)
        self.assertNotIn(gen_b, seen, "General bucket must never appear in ListDirectoryBuckets")

        # General ListBuckets must not include directory buckets
        gen_list = self.client.list_general_buckets()
        self.assertEqual(gen_list.status, 200, gen_list.text())
        gen_names = [xml_find_text(el, "Name") for el in xml_find_all(gen_list.xml(), "Bucket")]
        self.assertIn(gen_b, gen_names)
        for b in (dir_b1, dir_b2, dir_b3):
            self.assertNotIn(b, gen_names, "Directory bucket must not leak into general ListBuckets")

        # Region isolation: another region returns none of our created buckets
        other_region_resp = self.client.list_directory_buckets(region_override="eu-west-1")
        if other_region_resp.status == 200:
            other_buckets, _ = s3x.parse_list_directory_buckets_xml(other_region_resp.body)
            other_names = {b["Name"] for b in other_buckets}
            self.assertNotIn(dir_b1, other_names)

        # Owner isolation when secondary credentials are configured
        if self.cfg.secondary_access_key and self.cfg.secondary_secret_key:
            sec_client = self.client.with_credentials(
                self.cfg.secondary_access_key, self.cfg.secondary_secret_key
            )
            sec_list = sec_client.list_directory_buckets()
            if sec_list.status == 200:
                sec_names = {b["Name"] for b in s3x.parse_list_directory_buckets_xml(sec_list.body)[0]}
                self.assertNotIn(dir_b1, sec_names, "Owner isolation violated in ListDirectoryBuckets")

    def test_e2e01_delete_bucket_blocked_by_objects_and_active_mpu(self) -> None:
        bucket = self.make_dir_bucket("e2e01-del")
        sess = self.rw_session(bucket)

        # 1. Blocked by live object
        put_r = self.client.put_object(bucket, "live.txt", b"hello", session=sess)
        self.assertEqual(put_r.status, 200, put_r.text())
        del_blocked = self.client.delete_directory_bucket(bucket)
        self.assertEqual(del_blocked.status, 409, f"Expected 409 BucketNotEmpty, got {del_blocked.status}")
        self.assertEqual(del_blocked.error_code(), "BucketNotEmpty")

        self.assertEqual(self.client.delete_object(bucket, "live.txt", session=sess).status, 204)

        # 2. Blocked by active incomplete MPU
        init_r = self.client.create_multipart_upload(bucket, "pending/mpu.bin", session=sess)
        self.assertEqual(init_r.status, 200, init_r.text())
        upload_id = xml_find_text(init_r.xml(), "UploadId") or ""
        self.assertTrue(upload_id)

        del_mpu_blocked = self.client.delete_directory_bucket(bucket)
        self.assertEqual(del_mpu_blocked.status, 409, f"Active MPU must block DeleteBucket: {del_mpu_blocked.status}")
        self.assertEqual(del_mpu_blocked.error_code(), "BucketNotEmpty")

        # Abort MPU -> DeleteBucket now succeeds
        self.assertEqual(
            self.client.abort_multipart_upload(bucket, "pending/mpu.bin", upload_id, session=sess).status, 204
        )
        del_ok = self.client.delete_directory_bucket(bucket)
        self.assertIn(del_ok.status, (200, 204), del_ok.text())
        self._dir_buckets_to_clean.remove(bucket)

    def test_e2e01_wrong_endpoint_and_az_mismatch_rejected(self) -> None:
        bucket = self.make_dir_bucket("e2e01-ep")
        # HeadBucket sent to regional control endpoint must be rejected
        bad_head = self.client.raw_request(
            "HEAD", f"/{bucket}", host=self.cfg.regional_control_host(), service="s3express"
        )
        self.assert_rejected(bad_head, allowed_statuses=(400, 403, 404, 405), msg="HeadBucket on regional endpoint")

        # CreateBucket and DeleteBucket sent to zonal endpoint root (PUT / and DELETE /) must be rejected
        zonal_create = self.client.raw_request(
            "PUT",
            "/",
            host=self.cfg.zonal_bucket_host(bucket),
            headers={"Content-Type": "application/xml"},
            body=s3x.build_create_directory_bucket_xml(self.cfg.az_id),
            service="s3express",
        )
        self.assert_rejected(zonal_create, allowed_statuses=(400, 403, 405), msg="CreateBucket on zonal endpoint")
        zonal_delete = self.client.raw_request(
            "DELETE",
            "/",
            host=self.cfg.zonal_bucket_host(bucket),
            service="s3express",
        )
        self.assert_rejected(zonal_delete, allowed_statuses=(400, 403, 405), msg="DeleteBucket on zonal endpoint")

        # Zonal HeadBucket with wrong AZ host must be rejected
        wrong_az_head = self.client.head_bucket_zonal(bucket, az_id=self.cfg.alt_az_id)
        self.assert_rejected(wrong_az_head, allowed_statuses=(400, 403, 404), msg="Mismatched AZ zonal HeadBucket")

        # CreateBucket with mismatched AZ in body vs bucket name suffix
        bad_az_bucket = s3x.unique_directory_bucket("e2e01-azmis", self.cfg.az_id)
        bad_az_resp = self.client.create_directory_bucket(bad_az_bucket, az_id=self.cfg.alt_az_id)
        self.assert_rejected(bad_az_resp, allowed_statuses=(400,), msg="Bucket suffix vs Location.Name mismatch")


# ===========================================================================
# E2E-02: CreateSession, ReadOnly 6-Op Boundary, Cross-Node & Invalidation
# ===========================================================================


class TestE2E02SessionCredentialsAndAuth(ExpressTestCase):
    def test_e2e02_create_session_fields_ttl_and_default_mode(self) -> None:
        bucket = self.make_dir_bucket("e2e02-sess")

        # Explicit ReadWrite
        rw_resp = self.client.create_session(bucket, session_mode="ReadWrite")
        self.assertEqual(rw_resp.status, 200, s3x.redact_express_secrets(rw_resp.text()))
        rw = s3x.parse_create_session_xml(rw_resp.body, rw_resp.headers)
        self.assertTrue(rw.access_key_id and rw.secret_access_key and rw.session_token and rw.expiration)
        ttl = rw.ttl_seconds()
        self.assertGreater(ttl, 0, "Session expiration must be in the future")
        self.assertLessEqual(ttl, 330.0, f"Session TTL must be capped at ~5 min, got {ttl:.1f}s")

        # Omitted SessionMode defaults to ReadWrite for RW principal
        def_resp = self.client.create_session(bucket)
        self.assertEqual(def_resp.status, 200, s3x.redact_express_secrets(def_resp.text()))
        def_sess = s3x.parse_create_session_xml(def_resp.body, def_resp.headers)
        self.assertEqual(self.client.put_object(bucket, "default-rw.txt", b"ok", session=def_sess).status, 200)

        # Secondary ReadOnly principal omitting SessionMode falls back to ReadOnly
        if self.cfg.secondary_access_key and self.cfg.secondary_secret_key:
            sec = self.client.with_credentials(self.cfg.secondary_access_key, self.cfg.secondary_secret_key)
            sec_rw = sec.create_session(bucket, session_mode="ReadWrite")
            self.assertEqual(sec_rw.status, 403, "ReadOnly principal must be denied explicit ReadWrite session")
            sec_def = sec.create_session(bucket)
            self.assertEqual(
                sec_def.status,
                200,
                f"Default mode fallback to ReadOnly failed: {s3x.redact_express_secrets(sec_def.text())}",
            )
            sec_sess = s3x.parse_create_session_xml(sec_def.body, sec_def.headers)
            self.assertEqual(sec.get_object(bucket, "default-rw.txt", session=sec_sess).status, 200)
            self.assertEqual(sec.put_object(bucket, "deny.txt", b"no", session=sec_sess).status, 403)

    def test_e2e02_readonly_exact_six_ops_allowed_and_writes_denied(self) -> None:
        bucket = self.make_dir_bucket("e2e02-ro")
        rw = self.rw_session(bucket)
        ro = self.ro_session(bucket)

        # Seed object & active MPU using ReadWrite session
        self.assertEqual(self.client.put_object(bucket, "ro/file.bin", b"readonly-data", session=rw).status, 200)
        init = self.client.create_multipart_upload(bucket, "ro/mpu.bin", session=rw)
        self.assertEqual(init.status, 200, init.text())
        uid = xml_find_text(init.xml(), "UploadId") or ""
        self.assertEqual(self.client.upload_part(bucket, "ro/mpu.bin", uid, 1, b"part1", session=rw).status, 200)

        # Exact 6 ReadOnly ops MUST succeed
        self.assertEqual(self.client.get_object(bucket, "ro/file.bin", session=ro).status, 200)
        self.assertEqual(self.client.head_object(bucket, "ro/file.bin", session=ro).status, 200)
        self.assertEqual(self.client.list_objects_v2(bucket, session=ro).status, 200)
        self.assertEqual(self.client.get_object_attributes(bucket, "ro/file.bin", session=ro).status, 200)
        self.assertEqual(self.client.list_parts(bucket, "ro/mpu.bin", uid, session=ro).status, 200)
        self.assertEqual(self.client.list_multipart_uploads(bucket, session=ro).status, 200)

        # Write / mutate ops MUST be denied with 403
        self.assertEqual(self.client.put_object(bucket, "ro/blocked.bin", b"x", session=ro).status, 403)
        self.assertEqual(self.client.delete_object(bucket, "ro/file.bin", session=ro).status, 403)
        self.assertEqual(self.client.delete_objects(bucket, [{"Key": "ro/file.bin"}], session=ro).status, 403)
        self.assertEqual(self.client.rename_object(bucket, "ro/moved.bin", "ro/file.bin", session=ro).status, 403)
        self.assertEqual(self.client.create_multipart_upload(bucket, "ro/new-mpu", session=ro).status, 403)
        self.assertEqual(self.client.abort_multipart_upload(bucket, "ro/mpu.bin", uid, session=ro).status, 403)

        # Verify zero mutation occurred from denied ReadOnly writes
        check = self.client.get_object(bucket, "ro/file.bin", session=ro)
        self.assertEqual(check.status, 200)
        self.assertEqual(check.body, b"readonly-data")

    def test_e2e02_cross_node_usage_recreate_invalidation_and_no_fallback(self) -> None:
        bucket = self.make_dir_bucket("e2e02-xnode")
        sess = self.rw_session(bucket)

        # Use session on peer node if configured (Node 1 -> Node 2)
        peer_ep = self.cfg.peer_endpoints[1] if len(self.cfg.peer_endpoints) > 1 else self.cfg.endpoint
        peer_client = self.client.clone_for_endpoint(peer_ep)
        self.assertEqual(peer_client.put_object(bucket, "xnode.txt", b"node2-write", session=sess).status, 200)
        got = self.client.get_object(bucket, "xnode.txt", session=sess)
        self.assertEqual(got.status, 200)
        self.assertEqual(got.body, b"node2-write")

        # Bad/tampered session token MUST be rejected with NO fallback to IAM
        bad_sess = s3x.SessionCredentials(
            access_key_id=self.cfg.access_key,
            secret_access_key=self.cfg.secret_key,
            session_token="TAMPERED-INVALID-TOKEN-" + secrets.token_hex(8),
            expiration=sess.expiration,
        )
        bad_resp = self.client.get_object(bucket, "xnode.txt", session=bad_sess)
        self.assertEqual(bad_resp.status, 403, "Invalid session token must never fall back to IAM auth")

        # Conflicting STS + Express session token headers must be rejected
        conflict = self.client.raw_request(
            "GET",
            "/xnode.txt",
            host=self.cfg.zonal_bucket_host(bucket),
            service="s3express",
            access_key=sess.access_key_id,
            secret_key=sess.secret_access_key,
            s3_session_token=sess.session_token,
            sts_security_token="conflicting-sts-token",
        )
        self.assert_rejected(conflict, allowed_statuses=(400, 403), msg="Conflicting STS + S3Express tokens")

        # Bucket delete + recreate invalidates old bucket-instance session
        self.assertEqual(self.client.delete_object(bucket, "xnode.txt", session=sess).status, 204)
        self.assertEqual(self.client.delete_directory_bucket(bucket).status, 204)
        self.assertEqual(self.client.create_directory_bucket(bucket).status, 200)
        stale_put = self.client.put_object(bucket, "stale.txt", b"should-fail", session=sess)
        self.assert_rejected(stale_put, allowed_statuses=(403,), msg="Old session after bucket recreate")

        # Selftest-only revocation & parent disable verification
        if _SELFTEST_SERVER is not None:
            fresh = self.rw_session(bucket)
            self.assertEqual(self.client.put_object(bucket, "ok.txt", b"1", session=fresh).status, 200)
            _SELFTEST_SERVER.revoke_all_sessions()
            self.assertEqual(self.client.get_object(bucket, "ok.txt", session=fresh).status, 403)
            sec = self.client.with_credentials(self.cfg.secondary_access_key, self.cfg.secondary_secret_key)
            sec_s_resp = sec.create_session(bucket, session_mode="ReadOnly")
            self.assertEqual(sec_s_resp.status, 200, s3x.redact_express_secrets(sec_s_resp.text()))
            sec_s = s3x.parse_create_session_xml(sec_s_resp.body)
            _SELFTEST_SERVER.disable_user(self.cfg.secondary_access_key)
            try:
                self.assertEqual(sec.get_object(bucket, "ok.txt", session=sec_s).status, 403)
            finally:
                _SELFTEST_SERVER.enable_user(self.cfg.secondary_access_key)

    def test_e2e02_zonal_session_rejected_on_regional_ops_and_duplicate_token_header(self) -> None:
        bucket = self.make_dir_bucket("e2e02-regrej")
        sess = self.rw_session(bucket)
        self.assertEqual(self.client.put_object(bucket, "dup.txt", b"ok", session=sess).status, 200)

        # Zonal ReadWrite session token MUST be rejected on ALL regional control-plane ops
        bkt_arn = s3x.directory_bucket_arn(bucket, self.cfg.region, self.cfg.account_id)
        policy_doc = {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "s3express:CreateSession", "Resource": bkt_arn}
            ],
        }
        self.assert_rejected(
            self.client.put_bucket_policy(bucket, policy_doc, session=sess),
            allowed_statuses=(400, 403),
            msg="Zonal session token on PutBucketPolicy",
        )
        self.assert_rejected(
            self.client.delete_directory_bucket(bucket, session=sess),
            allowed_statuses=(400, 403),
            msg="Zonal session token on DeleteBucket",
        )
        self.assert_rejected(
            self.client.get_bucket_encryption(bucket, session=sess),
            allowed_statuses=(400, 403),
            msg="Zonal session token on GetBucketEncryption",
        )
        self.assert_rejected(
            self.client.list_directory_buckets(session=sess),
            allowed_statuses=(400, 403),
            msg="Zonal session token on ListDirectoryBuckets",
        )

        # Duplicate x-amz-s3session-token header on the wire MUST be rejected (400/403)
        dup_resp = self.client.raw_request(
            "GET",
            "/dup.txt",
            host=self.cfg.zonal_bucket_host(bucket),
            service="s3express",
            access_key=sess.access_key_id,
            secret_key=sess.secret_access_key,
            s3_session_token=sess.session_token,
            extra_raw_headers=[("x-amz-s3session-token", sess.session_token)],
        )
        self.assert_rejected(dup_resp, allowed_statuses=(400, 403), msg="Duplicate x-amz-s3session-token header")


# ===========================================================================
# E2E-03: All 13 S3 Control Ops, Scope Enforcement, AP Rename Block & Recreation
# ===========================================================================


class TestE2E03S3ControlAccessPointsAndTags(ExpressTestCase):
    def test_e2e03_all_13_s3control_ops_scope_and_recreation_isolation(self) -> None:
        bucket = self.make_dir_bucket("e2e03-bkt")
        bkt_arn = s3x.directory_bucket_arn(bucket, self.cfg.region, self.cfg.account_id)
        ap_name = s3x.format_access_point_name(f"ap-{secrets.token_hex(4)}", self.cfg.az_id)

        # 1. CreateAccessPoint
        cr = self.client.create_access_point(
            ap_name, bucket, prefixes=["scoped/"], permissions=["GetObject", "PutObject"]
        )
        self.assertEqual(cr.status, 200, cr.text())
        self._aps_to_clean.append(ap_name)
        ap_alias = xml_find_text(cr.xml(), "Alias") or ap_name
        ap_arn = xml_find_text(cr.xml(), "AccessPointArn") or s3x.access_point_arn(
            ap_name, self.cfg.region, self.cfg.account_id
        )

        # 2. GetAccessPoint
        gr = self.client.get_access_point(ap_name)
        self.assertEqual(gr.status, 200, gr.text())
        self.assertEqual(xml_find_text(gr.xml(), "Bucket"), bucket)

        # 3. ListAccessPointsForDirectoryBuckets
        lr = self.client.list_access_points_for_directory_buckets(directory_bucket=bucket, max_results=10)
        self.assertEqual(lr.status, 200, lr.text())
        aps, _ = s3x.parse_list_access_points_xml(lr.body)
        self.assertTrue(any(a["Name"] == ap_name for a in aps))

        # 4-6. Put/Get/DeleteAccessPointPolicy
        ap_policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "*"},
                    "Action": "s3express:CreateSession",
                    "Resource": ap_arn,
                }
            ],
        }
        self.assertEqual(self.client.put_access_point_policy(ap_name, ap_policy).status, 200)
        gp = self.client.get_access_point_policy(ap_name)
        self.assertEqual(gp.status, 200, gp.text())
        self.assertIn("CreateSession", gp.text())
        self.assertIn(self.client.delete_access_point_policy(ap_name).status, (200, 204))

        # 7-9. Put/Get/DeleteAccessPointScope (narrow to scoped/ prefix & GetObject+PutObject)
        self.assertEqual(
            self.client.put_access_point_scope(
                ap_name, prefixes=["scoped/"], permissions=["GetObject", "PutObject"]
            ).status,
            200,
        )
        gs = self.client.get_access_point_scope(ap_name)
        self.assertEqual(gs.status, 200, gs.text())
        self.assertIn("scoped/", gs.text())

        # Data ops via AP: allowed in scope, blocked out of scope, RenameObject ALWAYS blocked via AP
        ap_host = self.cfg.access_point_host(ap_alias)
        ap_sess_resp = self.client.create_session(bucket, session_mode="ReadWrite", host_override=ap_host)
        self.assertEqual(ap_sess_resp.status, 200, s3x.redact_express_secrets(ap_sess_resp.text()))
        ap_sess = s3x.parse_create_session_xml(ap_sess_resp.body, ap_sess_resp.headers)

        self.assertEqual(
            self.client.put_object(bucket, "scoped/in.txt", b"allowed", session=ap_sess, host_override=ap_host).status,
            200,
        )
        self.assertEqual(
            self.client.get_object(bucket, "scoped/in.txt", session=ap_sess, host_override=ap_host).body,
            b"allowed",
        )
        # Out-of-scope prefix blocked
        out_put = self.client.put_object(
            bucket, "other/denied.txt", b"blocked", session=ap_sess, host_override=ap_host
        )
        self.assert_rejected(out_put, allowed_statuses=(403,), msg="Out-of-scope prefix write via AP")

        # Narrow scope to GetObject only -> PutObject must fail
        self.assertEqual(
            self.client.put_access_point_scope(ap_name, prefixes=["scoped/"], permissions=["GetObject"]).status, 200
        )
        narrow_put = self.client.put_object(
            bucket, "scoped/write-denied.txt", b"no", session=ap_sess, host_override=ap_host
        )
        self.assert_rejected(narrow_put, allowed_statuses=(403,), msg="Scope narrowing to GetObject blocks PutObject")

        # RenameObject MUST be blocked via AP even for in-scope keys
        ap_rename = self.client.rename_object(
            bucket, "scoped/renamed.txt", "scoped/in.txt", session=ap_sess, host_override=ap_host
        )
        self.assert_rejected(
            ap_rename, allowed_statuses=(400, 403, 405, 501), msg="RenameObject blocked via Access Point"
        )

        self.assertIn(self.client.delete_access_point_scope(ap_name).status, (200, 204))

        # 10-12. TagResource, ListTagsForResource, UntagResource on both bucket ARN & AP ARN
        for res_arn in (bkt_arn, ap_arn):
            self.assertIn(self.client.tag_resource(res_arn, [("team", "storage"), ("tier", "express")]).status, (200, 204))
            lt = self.client.list_tags_for_resource(res_arn)
            self.assertEqual(lt.status, 200, lt.text())
            tags = s3x.parse_list_tags_xml(lt.body)
            self.assertEqual(tags.get("team"), "storage")
            self.assertEqual(tags.get("tier"), "express")
            self.assertIn(self.client.untag_resource(res_arn, ["tier"]).status, (200, 204))
            tags_after = s3x.parse_list_tags_xml(self.client.list_tags_for_resource(res_arn).body)
            self.assertNotIn("tier", tags_after)
            self.assertEqual(tags_after.get("team"), "storage")

        # 13. DeleteAccessPoint + alias recreation isolation
        self.assertIn(self.client.delete_access_point(ap_name).status, (200, 204))
        self.assertEqual(self.client.create_access_point(ap_name, bucket).status, 200)
        stale_ap_get = self.client.get_object(bucket, "scoped/in.txt", session=ap_sess, host_override=ap_host)
        self.assert_rejected(
            stale_ap_get, allowed_statuses=(403,), msg="Session from deleted AP alias on recreated AP instance"
        )

    def test_e2e03_ap_scope_1_to_1_permissions_backing_bucket_isolation_and_scope_xmlns(self) -> None:
        bucket = self.make_dir_bucket("e2e03-scp")
        rw = self.rw_session(bucket)
        self.assertEqual(self.client.put_object(bucket, "p1/seed.txt", b"seed", session=rw).status, 200)

        # CreateAccessPoint with explicit xmlns on <Scope> must preserve Scope cleanly
        ap_put_only = s3x.format_access_point_name(f"apput-{secrets.token_hex(3)}", self.cfg.az_id)
        cr = self.client.create_access_point(
            ap_put_only,
            bucket,
            prefixes=["p1/"],
            permissions=["PutObject"],
            scope_xmlns=s3x.S3CONTROL_XMLNS,
        )
        self.assertEqual(cr.status, 200, cr.text())
        self._aps_to_clean.append(ap_put_only)
        ap_alias = xml_find_text(cr.xml(), "Alias") or ap_put_only

        gs = self.client.get_access_point_scope(ap_put_only)
        self.assertEqual(gs.status, 200, gs.text())
        self.assertIn("p1/", gs.text())
        self.assertIn("PutObject", gs.text())

        ap_host = self.cfg.access_point_host(ap_alias)
        ap_sess_resp = self.client.create_session(bucket, session_mode="ReadWrite", host_override=ap_host)
        self.assertEqual(ap_sess_resp.status, 200, s3x.redact_express_secrets(ap_sess_resp.text()))
        ap_sess = s3x.parse_create_session_xml(ap_sess_resp.body, ap_sess_resp.headers)

        # AP with Permissions=["PutObject"] ONLY allows PutObject and DENIES DeleteObject
        self.assertEqual(
            self.client.put_object(bucket, "p1/new.txt", b"ok", session=ap_sess, host_override=ap_host).status, 200
        )
        del_denied = self.client.delete_object(bucket, "p1/new.txt", session=ap_sess, host_override=ap_host)
        self.assert_rejected(del_denied, allowed_statuses=(403,), msg="PutObject-only AP must deny DeleteObject")

        # AP session token presented directly to the backing directory bucket host MUST be rejected!
        direct_put = self.client.put_object(bucket, "p1/direct.txt", b"escape", session=ap_sess)
        self.assert_rejected(
            direct_put, allowed_statuses=(403,), msg="AP session token must be rejected on backing bucket host"
        )

        # Switch AP scope to Permissions=["ListBucket"] ONLY -> bumps scope_version & revokes stale AP sessions
        self.assertEqual(
            self.client.put_access_point_scope(ap_put_only, prefixes=["p1/"], permissions=["ListBucket"]).status, 200
        )
        stale_list = self.client.list_objects_v2(
            bucket, prefix="p1/", delimiter="/", session=ap_sess, host_override=ap_host
        )
        self.assert_rejected(
            stale_list,
            allowed_statuses=(403,),
            msg="Stale pre-update AP session must be revoked after PutAccessPointScope",
        )

        # Fresh AP session under the updated ListBucket-only scope allows ListObjectsV2 and denies GetObject
        ap_sess2_resp = self.client.create_session(bucket, session_mode="ReadWrite", host_override=ap_host)
        self.assertEqual(ap_sess2_resp.status, 200, s3x.redact_express_secrets(ap_sess2_resp.text()))
        ap_sess2 = s3x.parse_create_session_xml(ap_sess2_resp.body, ap_sess2_resp.headers)
        self.assertEqual(
            self.client.list_objects_v2(
                bucket, prefix="p1/", delimiter="/", session=ap_sess2, host_override=ap_host
            ).status,
            200,
        )
        get_denied = self.client.get_object(bucket, "p1/seed.txt", session=ap_sess2, host_override=ap_host)
        self.assert_rejected(get_denied, allowed_statuses=(403,), msg="ListBucket-only AP must deny GetObject")


# ===========================================================================
# E2E-04: Bucket Policy, Lifecycle, Inventory (4 ops), Metrics (4 ops)
# ===========================================================================


class TestE2E04BucketPolicyLifecycleInventoryMetrics(ExpressTestCase):
    def test_e2e04_bucket_policy_crud(self) -> None:
        bucket = self.make_dir_bucket("e2e04-pol")
        bkt_arn = s3x.directory_bucket_arn(bucket, self.cfg.region, self.cfg.account_id)
        doc = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AllowSession",
                    "Effect": "Allow",
                    "Principal": {"AWS": "*"},
                    "Action": "s3express:CreateSession",
                    "Resource": bkt_arn,
                }
            ],
        }
        self.assertIn(self.client.put_bucket_policy(bucket, doc).status, (200, 204))
        gp = self.client.get_bucket_policy(bucket)
        self.assertEqual(gp.status, 200, gp.text())
        self.assertIn("AllowSession", gp.text())
        self.assertIn(self.client.delete_bucket_policy(bucket).status, (200, 204))
        self.assertEqual(self.client.get_bucket_policy(bucket).status, 404)

    def test_e2e04_lifecycle_accepts_expiration_and_abort_rejects_unsupported_rules(self) -> None:
        bucket = self.make_dir_bucket("e2e04-lc")
        valid_xml = s3x.build_directory_lifecycle_xml(expiration_days=7, abort_mpu_days=2)
        self.assertEqual(self.client.put_bucket_lifecycle(bucket, valid_xml).status, 200)
        gl = self.client.get_bucket_lifecycle(bucket)
        self.assertEqual(gl.status, 200, gl.text())
        self.assertIn("expire-and-abort", gl.text())

        # Reject transitions, noncurrent version expiration, and tag filters
        for label, bad_xml in [
            ("transition", s3x.build_directory_lifecycle_xml(include_transition=True)),
            ("noncurrent", s3x.build_directory_lifecycle_xml(include_noncurrent=True)),
            ("tag_filter", s3x.build_directory_lifecycle_xml(include_tag_filter=True)),
        ]:
            res = self.client.put_bucket_lifecycle(bucket, bad_xml)
            self.assert_rejected(res, allowed_statuses=(400, 501), msg=f"Lifecycle rule with {label}")

        self.assertIn(self.client.delete_bucket_lifecycle(bucket).status, (200, 204))
        self.assertEqual(self.client.get_bucket_lifecycle(bucket).status, 404)

    def test_e2e04_inventory_and_metrics_all_eight_ops(self) -> None:
        bucket = self.make_dir_bucket("e2e04-im")
        dest_arn = s3x.directory_bucket_arn(bucket, self.cfg.region, self.cfg.account_id)

        # Inventory 4 ops
        inv_xml = s3x.build_inventory_xml("inv-daily", dest_arn)
        self.assertEqual(self.client.put_bucket_inventory(bucket, "inv-daily", inv_xml).status, 200)
        gi = self.client.get_bucket_inventory(bucket, "inv-daily")
        self.assertEqual(gi.status, 200, gi.text())
        self.assertIn("inv-daily", gi.text())
        li = self.client.list_bucket_inventory(bucket)
        self.assertEqual(li.status, 200, li.text())
        self.assertIn("inv-daily", li.text())
        self.assertIn(self.client.delete_bucket_inventory(bucket, "inv-daily").status, (200, 204))
        self.assertEqual(self.client.get_bucket_inventory(bucket, "inv-daily").status, 404)

        # Metrics 4 ops
        met_xml = s3x.build_metrics_xml("metrics-main")
        self.assertEqual(self.client.put_bucket_metrics(bucket, "metrics-main", met_xml).status, 200)
        gm = self.client.get_bucket_metrics(bucket, "metrics-main")
        self.assertEqual(gm.status, 200, gm.text())
        self.assertIn("metrics-main", gm.text())
        lm = self.client.list_bucket_metrics(bucket)
        self.assertEqual(lm.status, 200, lm.text())
        self.assertIn("metrics-main", lm.text())
        self.assertIn(self.client.delete_bucket_metrics(bucket, "metrics-main").status, (200, 204))
        self.assertEqual(self.client.get_bucket_metrics(bucket, "metrics-main").status, 404)


# ===========================================================================
# E2E-05: SSE-S3 Default, Immutable SSE-KMS Binding, Reject SSE-C / DSSE-KMS
# ===========================================================================


class TestE2E05EncryptionAndKmsBinding(ExpressTestCase):
    def test_e2e05_default_sses3_and_reject_ssec_and_dsse_kms(self) -> None:
        bucket = self.make_dir_bucket("e2e05-sse")
        ge = self.client.get_bucket_encryption(bucket)
        self.assertEqual(ge.status, 200, ge.text())
        self.assertIn("AES256", ge.text())

        sess = self.rw_session(bucket)
        put = self.client.put_object(bucket, "plain.bin", b"sse-s3-default", session=sess)
        self.assertEqual(put.status, 200, put.text())
        self.assertEqual(put.header("x-amz-server-side-encryption"), "AES256")

        # SSE-C rejected with zero side effects
        ssec_resp = self.client.put_object(
            bucket,
            "ssec.bin",
            b"blocked",
            session=sess,
            headers={
                "x-amz-server-side-encryption-customer-algorithm": "AES256",
                "x-amz-server-side-encryption-customer-key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "x-amz-server-side-encryption-customer-key-MD5": "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
            },
        )
        self.assert_rejected(ssec_resp, allowed_statuses=(400, 501), msg="SSE-C on directory bucket")
        self.assertEqual(self.client.head_object(bucket, "ssec.bin", session=sess).status, 404)

        # DSSE-KMS rejected
        dsse_resp = self.client.put_object(
            bucket,
            "dsse.bin",
            b"blocked",
            session=sess,
            headers={"x-amz-server-side-encryption": "aws:kms:dsse"},
        )
        self.assert_rejected(dsse_resp, allowed_statuses=(400, 501), msg="DSSE-KMS on directory bucket")
        self.assertEqual(self.client.head_object(bucket, "dsse.bin", session=sess).status, 404)

        # Session encryption mismatch rejected
        mismatch = self.client.put_object(
            bucket,
            "mismatch.bin",
            b"blocked",
            session=sess,
            headers={"x-amz-server-side-encryption": "aws:kms"},
        )
        self.assert_rejected(mismatch, allowed_statuses=(400, 403), msg="Mismatched PutObject SSE vs session SSE")

    def test_e2e05_kms_single_immutable_key_binding_and_alias_rejection(self) -> None:
        if not self.cfg.kms_key_id:
            self.skipTest("Set RUSTFS_KMS_KEY_ID to run SSE-KMS immutable binding test")
        bucket = self.make_dir_bucket("e2e05-kms")

        # Reject alias and aws/s3
        for forbidden_key in ("alias/my-express-key", "aws/s3"):
            bad = self.client.put_bucket_encryption(bucket, "aws:kms", kms_key_id=forbidden_key)
            self.assert_rejected(bad, allowed_statuses=(400,), msg=f"KMS key {forbidden_key!r}")

        # Bind primary KMS key
        ok = self.client.put_bucket_encryption(bucket, "aws:kms", kms_key_id=self.cfg.kms_key_id)
        self.assertEqual(ok.status, 200, ok.text())

        # DeleteBucketEncryption resets default to AES256, but immutable binding MUST survive!
        self.assertIn(self.client.delete_bucket_encryption(bucket).status, (200, 204))
        alt_key = self.cfg.kms_key_id_alt or (self.cfg.kms_key_id[:-4] + "9999")
        rebind_other = self.client.put_bucket_encryption(bucket, "aws:kms", kms_key_id=alt_key)
        self.assert_rejected(
            rebind_other,
            allowed_statuses=(400, 409),
            msg="Re-binding a different KMS key after DeleteBucketEncryption",
        )
        # Re-binding the SAME original key succeeds
        self.assertEqual(
            self.client.put_bucket_encryption(bucket, "aws:kms", kms_key_id=self.cfg.kms_key_id).status, 200
        )


# ===========================================================================
# E2E-06: AppendObject, Inline->Segmented Promotion, Concurrency & Checksums
# ===========================================================================


class TestE2E06AppendObjectAndChecksums(ExpressTestCase):
    def test_e2e06_append_from_zero_promotion_checksum_combine_and_ranges(self) -> None:
        bucket = self.make_dir_bucket("e2e06-app")
        sess = self.rw_session(bucket)

        # Non-zero offset on missing key -> InvalidWriteOffset
        bad_start = self.client.put_object(
            bucket, "logs/missing-offset.bin", b"nope", session=sess, write_offset_bytes=10
        )
        self.assert_rejected(
            bad_start, allowed_statuses=(400,), expected_code="InvalidWriteOffset", msg="Non-zero offset on missing key"
        )

        # Offset 0 creates object; append multiple segments crossing inline->segmented sizes
        # using a consistent checksum algorithm per object across all three CRC algorithms.
        seg1 = s3x.deterministic_bytes("e2e06-seg1", 4096)
        seg2 = s3x.deterministic_bytes("e2e06-seg2", 16384)
        seg3 = s3x.deterministic_bytes("e2e06-seg3", 8192)
        expected = seg1 + seg2 + seg3

        crc_cases = (
            ("crc64nvme", "logs/stream-crc64nvme.bin", "x-amz-checksum-crc64nvme", s3x.crc64nvme_b64),
            ("crc32c", "logs/stream-crc32c.bin", "x-amz-checksum-crc32c", s3x.crc32c_b64),
            ("crc32", "logs/stream-crc32.bin", "x-amz-checksum-crc32", s3x.crc32_b64),
        )

        for alg_label, key, hdr_name, checksum_fn in crc_cases:
            r1 = self.client.put_object(
                bucket,
                key,
                seg1,
                session=sess,
                write_offset_bytes=0,
                headers={hdr_name: checksum_fn(seg1)},
            )
            self.assertEqual(r1.status, 200, f"[{alg_label}] seg1 failed: {r1.text()}")
            self.assertEqual(r1.header("x-amz-object-size"), str(len(seg1)))

            r2 = self.client.put_object(
                bucket,
                key,
                seg2,
                session=sess,
                write_offset_bytes=len(seg1),
                headers={hdr_name: checksum_fn(seg2)},
            )
            self.assertEqual(r2.status, 200, f"[{alg_label}] seg2 failed: {r2.text()}")
            self.assertEqual(r2.header("x-amz-object-size"), str(len(seg1) + len(seg2)))

            r3 = self.client.put_object(
                bucket,
                key,
                seg3,
                session=sess,
                write_offset_bytes=len(seg1) + len(seg2),
                headers={hdr_name: checksum_fn(seg3)},
            )
            self.assertEqual(r3.status, 200, f"[{alg_label}] seg3 failed: {r3.text()}")
            self.assertEqual(r3.header("x-amz-object-size"), str(len(expected)))

            # Verify full-object GF(2) combined CRC matches full object bytes
            self.assertEqual(
                r3.header(hdr_name),
                checksum_fn(expected),
                f"[{alg_label}] combined {hdr_name} mismatch on final append response",
            )

            # Full readback + cross-segment Range readback (spanning seg1 -> seg2 -> seg3)
            full = self.client.get_object(bucket, key, session=sess)
            self.assertEqual(full.status, 200, f"[{alg_label}] full GetObject failed: {full.text()}")
            self.assertEqual(full.body, expected)

            rng = self.client.get_object(
                bucket,
                key,
                session=sess,
                headers={"Range": f"bytes={len(seg1) - 128}-{len(seg1) + len(seg2) + 127}"},
            )
            self.assertEqual(rng.status, 206, f"[{alg_label}] cross-segment Range failed: {rng.text()}")
            self.assertEqual(rng.body, expected[len(seg1) - 128 : len(seg1) + len(seg2) + 128])

        # Appending with a mismatched checksum algorithm onto an existing CRC64NVME object MUST fail with HTTP 400
        mismatch_payload = b"mismatched-crc-algorithm"
        bad_alg = self.client.put_object(
            bucket,
            "logs/stream-crc64nvme.bin",
            mismatch_payload,
            session=sess,
            write_offset_bytes=len(expected),
            headers={"x-amz-checksum-crc32c": s3x.crc32c_b64(mismatch_payload)},
        )
        self.assertEqual(
            bad_alg.status,
            400,
            f"Expected HTTP 400 on mismatched append checksum algorithm, got {bad_alg.status}: {bad_alg.text()}",
        )
        # Ensure zero mutation occurred after the rejected mismatched-algorithm append
        still_intact = self.client.get_object(bucket, "logs/stream-crc64nvme.bin", session=sess)
        self.assertEqual(still_intact.status, 200)
        self.assertEqual(still_intact.body, expected)

    def test_e2e06_concurrent_same_offset_race_at_most_one_wins(self) -> None:
        bucket = self.make_dir_bucket("e2e06-race")
        sess = self.rw_session(bucket)
        key = "race/target.bin"
        base = b"HEADER-"
        self.assertEqual(self.client.put_object(bucket, key, base, session=sess, write_offset_bytes=0).status, 200)

        payloads = [f"WORKER-{i:02d}-PAYLOAD".encode("ascii") for i in range(6)]

        def _append(data: bytes) -> int:
            return self.client.put_object(bucket, key, data, session=sess, write_offset_bytes=len(base)).status

        with ThreadPoolExecutor(max_workers=len(payloads)) as pool:
            statuses = list(pool.map(_append, payloads))

        winners = sum(1 for st in statuses if st == 200)
        self.assertEqual(winners, 1, f"Concurrent same-offset race must have exactly 1 winner, got statuses={statuses}")

        got = self.client.get_object(bucket, key, session=sess).body
        self.assertIn(got, [base + p for p in payloads], "Final bytes must match exactly one atomic winner")

    def test_e2e06_too_many_parts_boundary(self) -> None:
        max_parts = int(os.environ.get("RUSTFS_EXPRESS_SELFTEST_MAX_PARTS", "8")) if _SELFTEST_SERVER else int(os.environ.get("RUSTFS_EXPRESS_TEST_MAX_PARTS", "0"))
        if max_parts <= 0:
            self.skipTest("Set RUSTFS_EXPRESS_TEST_MAX_PARTS=10000 for live 10k-part boundary stress")
        bucket = self.make_dir_bucket("e2e06-maxp")
        sess = self.rw_session(bucket)
        key = "parts/limit.bin"
        offset = 0
        for i in range(max_parts):
            chunk = f"p{i:05d}".encode("ascii")
            r = self.client.put_object(bucket, key, chunk, session=sess, write_offset_bytes=offset)
            self.assertEqual(r.status, 200, f"Append {i + 1}/{max_parts} failed: {r.status} {r.text()}")
            offset += len(chunk)
        over = self.client.put_object(bucket, key, b"overflow", session=sess, write_offset_bytes=offset)
        self.assert_rejected(
            over, allowed_statuses=(400,), expected_code="TooManyParts", msg="Append exceeding max parts"
        )

    def test_e2e06_non_inline_append_without_per_append_checksum_preserves_combined_crc(self) -> None:
        """Non-inline (> 64 KiB) AppendObject without per-append checksum preserves exact combined CRC."""
        bucket = self.make_dir_bucket("e2e06-80k")
        sess = self.rw_session(bucket)
        seg1 = s3x.deterministic_bytes("e2e06-80k-s1", 80 * 1024)
        seg2 = s3x.deterministic_bytes("e2e06-80k-s2", 80 * 1024)
        expected = seg1 + seg2

        for alg_label, key, hdr_name, checksum_fn in (
            ("crc64nvme", "noninline/crc64.bin", "x-amz-checksum-crc64nvme", s3x.crc64nvme_b64),
            ("crc32c", "noninline/crc32c.bin", "x-amz-checksum-crc32c", s3x.crc32c_b64),
            ("crc32", "noninline/crc32.bin", "x-amz-checksum-crc32", s3x.crc32_b64),
        ):
            r1 = self.client.put_object(
                bucket, key, seg1, session=sess, write_offset_bytes=0, headers={hdr_name: checksum_fn(seg1)}
            )
            self.assertEqual(r1.status, 200, f"[{alg_label}] initial 80KiB put failed: {r1.text()}")
            # Append 80 KiB WITHOUT an explicit per-append checksum header
            r2 = self.client.put_object(bucket, key, seg2, session=sess, write_offset_bytes=len(seg1))
            self.assertEqual(r2.status, 200, f"[{alg_label}] 80KiB append without checksum failed: {r2.text()}")
            self.assertEqual(r2.header("x-amz-object-size"), str(len(expected)))
            self.assertEqual(
                r2.header(hdr_name),
                checksum_fn(expected),
                f"[{alg_label}] combined {hdr_name} not preserved across >64KiB append without checksum header",
            )
            got = self.client.get_object(bucket, key, session=sess, headers={"x-amz-checksum-mode": "ENABLED"})
            self.assertEqual(got.status, 200)
            self.assertEqual(got.body, expected)
            self.assertEqual(got.header(hdr_name), checksum_fn(expected))


# ===========================================================================
# E2E-07: RenameObject, All 8 Conditional Headers, ClientToken & Metadata Preservation
# ===========================================================================


class TestE2E07RenameObject(ExpressTestCase):
    def test_e2e07_rename_missing_overwrite_trailing_slash_and_metadata_preservation(self) -> None:
        bucket = self.make_dir_bucket("e2e07-ren")
        sess = self.rw_session(bucket)
        payload = s3x.deterministic_bytes("e2e07-src", 4096)

        put = self.client.put_object(bucket, "dir/src.bin", payload, session=sess)
        self.assertEqual(put.status, 200)
        orig_head = self.client.head_object(bucket, "dir/src.bin", session=sess)
        orig_etag = orig_head.header("etag")
        orig_mtime = orig_head.header("last-modified")
        orig_sse = orig_head.header("x-amz-server-side-encryption")
        orig_crc = orig_head.header("x-amz-checksum-crc64nvme")

        # Trailing slash rejected
        self.assert_rejected(
            self.client.rename_object(bucket, "dir/bad/", "dir/src.bin", session=sess),
            allowed_statuses=(400,),
            msg="Rename destination trailing slash",
        )
        self.assert_rejected(
            self.client.rename_object(bucket, "dir/dst.bin", "dir/src/", session=sess),
            allowed_statuses=(400,),
            msg="Rename source trailing slash",
        )

        # Rename to missing target
        r_ok = self.client.rename_object(bucket, "dir/dst.bin", "dir/src.bin", session=sess)
        self.assertEqual(r_ok.status, 200, r_ok.text())

        # Atomic visibility: source gone, target exists with preserved metadata
        self.assertEqual(self.client.head_object(bucket, "dir/src.bin", session=sess).status, 404)
        new_head = self.client.head_object(bucket, "dir/dst.bin", session=sess)
        self.assertEqual(new_head.status, 200)
        self.assertEqual(new_head.header("etag"), orig_etag)
        self.assertEqual(new_head.header("last-modified"), orig_mtime)
        self.assertEqual(new_head.header("x-amz-server-side-encryption"), orig_sse)
        if orig_crc:
            self.assertEqual(new_head.header("x-amz-checksum-crc64nvme"), orig_crc)
        self.assertEqual(self.client.get_object(bucket, "dir/dst.bin", session=sess).body, payload)

        # Listing sees only destination
        listed = s3x.parse_list_objects_v2_xml(self.client.list_objects_v2(bucket, session=sess).body)["Keys"]
        self.assertEqual(listed, ["dir/dst.bin"])

        # Overwrite existing target
        self.assertEqual(self.client.put_object(bucket, "dir/old.bin", b"old-content", session=sess).status, 200)
        self.assertEqual(self.client.rename_object(bucket, "dir/old.bin", "dir/dst.bin", session=sess).status, 200)
        self.assertEqual(self.client.get_object(bucket, "dir/old.bin", session=sess).body, payload)
        self.assertEqual(self.client.head_object(bucket, "dir/dst.bin", session=sess).status, 404)

        # Self-rename leaves object intact
        self_r = self.client.rename_object(bucket, "dir/old.bin", "dir/old.bin", session=sess)
        self.assertIn(self_r.status, (200, 204), self_r.text())
        self.assertEqual(self.client.get_object(bucket, "dir/old.bin", session=sess).body, payload)

    def test_e2e07_all_eight_conditional_headers_and_client_token_idempotency(self) -> None:
        bucket = self.make_dir_bucket("e2e07-cond")
        sess = self.rw_session(bucket)
        self.assertEqual(self.client.put_object(bucket, "a.txt", b"aaa", session=sess).status, 200)
        self.assertEqual(self.client.put_object(bucket, "b.txt", b"bbb", session=sess).status, 200)

        h_a = self.client.head_object(bucket, "a.txt", session=sess)
        etag_a = h_a.header("etag") or ""
        h_b = self.client.head_object(bucket, "b.txt", session=sess)
        etag_b = h_b.header("etag") or ""

        past = s3x.format_http_date(datetime.datetime(2020, 1, 1, tzinfo=datetime.timezone.utc))
        future = s3x.format_http_date(datetime.datetime(2099, 1, 1, tzinfo=datetime.timezone.utc))

        # 1. Destination If-None-Match: * on existing target -> 412
        self.assertEqual(
            self.client.rename_object(bucket, "b.txt", "a.txt", session=sess, headers={"If-None-Match": "*"}).status,
            412,
        )
        # 2. Destination If-Match mismatch -> 412
        self.assertEqual(
            self.client.rename_object(bucket, "b.txt", "a.txt", session=sess, headers={"If-Match": '"wrong"'}).status,
            412,
        )
        # 3. Destination If-None-Match matching target ETag -> 412
        self.assertEqual(
            self.client.rename_object(bucket, "b.txt", "a.txt", session=sess, headers={"If-None-Match": etag_b}).status,
            412,
        )
        # 4. Destination If-Modified-Since future -> 412
        self.assertEqual(
            self.client.rename_object(bucket, "b.txt", "a.txt", session=sess, headers={"If-Modified-Since": future}).status,
            412,
        )
        # 5. Destination If-Unmodified-Since past -> 412
        self.assertEqual(
            self.client.rename_object(bucket, "b.txt", "a.txt", session=sess, headers={"If-Unmodified-Since": past}).status,
            412,
        )
        # 6. Source If-Match mismatch -> 412
        self.assertEqual(
            self.client.rename_object(
                bucket, "c.txt", "a.txt", session=sess, headers={"x-amz-rename-source-if-match": '"wrong"'}
            ).status,
            412,
        )
        # 7. Source If-None-Match matching source ETag -> 412
        self.assertEqual(
            self.client.rename_object(
                bucket, "c.txt", "a.txt", session=sess, headers={"x-amz-rename-source-if-none-match": etag_a}
            ).status,
            412,
        )
        # 8. Source If-Modified-Since future & If-Unmodified-Since past -> 412
        self.assertEqual(
            self.client.rename_object(
                bucket, "c.txt", "a.txt", session=sess, headers={"x-amz-rename-source-if-modified-since": future}
            ).status,
            412,
        )
        self.assertEqual(
            self.client.rename_object(
                bucket, "c.txt", "a.txt", session=sess, headers={"x-amz-rename-source-if-unmodified-since": past}
            ).status,
            412,
        )

        # Invalid ClientToken (empty, >64 chars, whitespace/non-visible ASCII) rejected
        for bad_tok in ("", "x" * 65, "bad token with space"):
            res = self.client.rename_object(bucket, "c.txt", "a.txt", session=sess, client_token=bad_tok)
            self.assert_rejected(res, allowed_statuses=(400,), msg=f"Invalid ClientToken {bad_tok!r}")

        # Valid ClientToken: first call succeeds, identical replay returns 200, mutated params -> IdempotentParameterMismatch
        token = "tok-" + secrets.token_hex(8)
        cond_hdrs = {"x-amz-rename-source-if-match": etag_a}
        self.assertEqual(
            self.client.rename_object(
                bucket,
                "c.txt",
                "a.txt",
                session=sess,
                client_token=token,
                headers=cond_hdrs,
            ).status,
            200,
        )
        replay = self.client.rename_object(
            bucket,
            "c.txt",
            "a.txt",
            session=sess,
            client_token=token,
            headers=cond_hdrs,
        )
        self.assertEqual(replay.status, 200, f"Idempotent replay failed: {replay.status} {replay.text()}")

        # Omitting a conditional header on replay mutates request parameters -> exact IdempotentParameterMismatch
        cond_mismatch = self.client.rename_object(bucket, "c.txt", "a.txt", session=sess, client_token=token)
        self.assert_rejected(
            cond_mismatch,
            allowed_statuses=(400,),
            expected_code="IdempotentParameterMismatch",
            msg="ClientToken replay omitting conditional header",
        )

        mismatch = self.client.rename_object(bucket, "d.txt", "b.txt", session=sess, client_token=token)
        self.assert_rejected(
            mismatch,
            allowed_statuses=(400,),
            expected_code="IdempotentParameterMismatch",
            msg="ClientToken replay with different keys",
        )

    def test_e2e07_rename_preserves_key_starting_with_bucket_name(self) -> None:
        """RenameObject on a key literally starting with `<bucket_name>/report.parquet` MUST NOT strip `<bucket_name>/`."""
        bucket = self.make_dir_bucket("e2e07-bktpref")
        sess = self.rw_session(bucket)
        src_key = f"{bucket}/report.parquet"
        dst_key = f"{bucket}/report-renamed.parquet"
        payload = s3x.deterministic_bytes("bkt-pref-key", 2048)

        self.assertEqual(self.client.put_object(bucket, src_key, payload, session=sess).status, 200)
        # x-amz-rename-source carries the key only (with optional single leading '/'), never stripping `<bucket>/`
        ren = self.client.rename_object(bucket, dst_key, src_key, session=sess)
        self.assertEqual(ren.status, 200, f"Rename of key starting with bucket name failed: {ren.status} {ren.text()}")
        self.assertEqual(self.client.head_object(bucket, src_key, session=sess).status, 404)
        got = self.client.get_object(bucket, dst_key, session=sess)
        self.assertEqual(got.status, 200)
        self.assertEqual(got.body, payload)


# ===========================================================================
# E2E-08: Directory ListObjectsV2, Conditional DeleteObject & DeleteObjects
# ===========================================================================


class TestE2E08DirectoryListingAndConditionalDeletes(ExpressTestCase):
    def test_e2e08_directory_list_objects_v2_rules_mpu_prefixes_and_pagination(self) -> None:
        bucket = self.make_dir_bucket("e2e08-list")
        sess = self.rw_session(bucket)

        # Reject non-'/' delimiter, start-after, and non-trailing-slash prefix with delimiter='/'
        self.assert_rejected(
            self.client.list_objects_v2(bucket, delimiter="-", session=sess),
            allowed_statuses=(400,),
            msg="ListObjectsV2 non-'/' delimiter",
        )
        self.assert_rejected(
            self.client.list_objects_v2(bucket, start_after="a", session=sess),
            allowed_statuses=(400,),
            msg="ListObjectsV2 start-after on directory bucket",
        )
        self.assert_rejected(
            self.client.list_objects_v2(bucket, prefix="dir", delimiter="/", session=sess),
            allowed_statuses=(400,),
            msg="ListObjectsV2 non-trailing-slash prefix with delimiter '/'",
        )

        # Seed static object set + MPU-only directory
        expected_keys = [f"data/item-{i:02d}.bin" for i in range(5)]
        for k in expected_keys:
            self.assertEqual(self.client.put_object(bucket, k, b"v", session=sess).status, 200)

        mpu_init = self.client.create_multipart_upload(bucket, "mpu-only/pending.bin", session=sess)
        self.assertEqual(mpu_init.status, 200)
        uid = xml_find_text(mpu_init.xml(), "UploadId") or ""

        # Top-level delimiter='/' shows both data/ and mpu-only/ CommonPrefixes
        top = s3x.parse_list_objects_v2_xml(
            self.client.list_objects_v2(bucket, delimiter="/", session=sess).body
        )
        self.assertIn("data/", top["CommonPrefixes"])
        self.assertIn("mpu-only/", top["CommonPrefixes"])

        # Abort MPU -> empty mpu-only/ prefix cleaned up
        self.assertEqual(self.client.abort_multipart_upload(bucket, "mpu-only/pending.bin", uid, session=sess).status, 204)
        top_after = s3x.parse_list_objects_v2_xml(
            self.client.list_objects_v2(bucket, delimiter="/", session=sess).body
        )
        self.assertNotIn("mpu-only/", top_after["CommonPrefixes"])

        # Paginate static set with max-keys=2 -> exact set, zero duplicates/omissions
        collected: list[str] = []
        tok: str | None = None
        for _ in range(20):
            r = self.client.list_objects_v2(bucket, prefix="data/", delimiter="/", max_keys=2, continuation_token=tok, session=sess)
            self.assertEqual(r.status, 200, r.text())
            parsed = s3x.parse_list_objects_v2_xml(r.body)
            collected.extend(parsed["Keys"])
            if not parsed["IsTruncated"]:
                break
            tok = parsed["NextContinuationToken"]
        self.assertEqual(len(collected), len(expected_keys))
        self.assertEqual(set(collected), set(expected_keys))

        # max-keys=0 MUST return IsTruncated=false and NO NextContinuationToken
        zero_resp = self.client.list_objects_v2(bucket, prefix="data/", delimiter="/", max_keys=0, session=sess)
        self.assertEqual(zero_resp.status, 200, zero_resp.text())
        zero_parsed = s3x.parse_list_objects_v2_xml(zero_resp.body)
        self.assertEqual(zero_parsed["Keys"], [])
        self.assertFalse(zero_parsed["IsTruncated"], "ListObjectsV2 max-keys=0 must return IsTruncated=false")
        self.assertIsNone(zero_parsed["NextContinuationToken"], "ListObjectsV2 max-keys=0 must omit NextContinuationToken")

    def test_e2e08_conditional_delete_object_and_batch_delete_objects(self) -> None:
        bucket = self.make_dir_bucket("e2e08-del")
        sess = self.rw_session(bucket)

        # Missing object + Size or LastModifiedTime condition -> 204 (not 404/412!)
        self.assertEqual(
            self.client.delete_object(bucket, "absent-size.bin", session=sess, if_match_size=123).status, 204
        )
        self.assertEqual(
            self.client.delete_object(
                bucket,
                "absent-mtime.bin",
                session=sess,
                if_match_last_modified_time=s3x.format_http_date(datetime.datetime.now(datetime.timezone.utc)),
            ).status,
            204,
        )

        # Existing object conditional deletes
        self.assertEqual(self.client.put_object(bucket, "cond.bin", b"12345678", session=sess).status, 200)
        head = self.client.head_object(bucket, "cond.bin", session=sess)
        etag = head.header("etag") or ""
        mtime = head.header("last-modified") or ""

        self.assertEqual(self.client.delete_object(bucket, "cond.bin", session=sess, if_match_size=999).status, 412)
        self.assertEqual(self.client.delete_object(bucket, "cond.bin", session=sess, if_match='"bad"').status, 412)
        self.assertEqual(
            self.client.delete_object(
                bucket, "cond.bin", session=sess, if_match=etag, if_match_size=8, if_match_last_modified_time=mtime
            ).status,
            204,
        )
        self.assertEqual(self.client.head_object(bucket, "cond.bin", session=sess).status, 404)

        # DeleteObjects batch: mixed matching & mismatching per-object conditions + Quiet + blank-key validation
        self.assertEqual(self.client.put_object(bucket, "batch/ok.bin", b"abcd", session=sess).status, 200)
        self.assertEqual(self.client.put_object(bucket, "batch/keep.bin", b"efghij", session=sess).status, 200)
        ok_etag = self.client.head_object(bucket, "batch/ok.bin", session=sess).header("etag") or ""

        batch_resp = self.client.delete_objects(
            bucket,
            [
                {"Key": "batch/ok.bin", "ETag": ok_etag, "Size": 4},
                {"Key": "batch/keep.bin", "Size": 99999},
            ],
            session=sess,
        )
        self.assertEqual(batch_resp.status, 200, batch_resp.text())
        deleted, errors = s3x.parse_delete_objects_xml(batch_resp.body)
        self.assertEqual([d["Key"] for d in deleted], ["batch/ok.bin"])
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0]["Key"], "batch/keep.bin")
        self.assertEqual(self.client.head_object(bucket, "batch/keep.bin", session=sess).status, 200)

        # Quiet mode suppresses <Deleted> while returning <Error>
        quiet_resp = self.client.delete_objects(
            bucket, [{"Key": "batch/keep.bin", "Size": 6}], quiet=True, session=sess
        )
        self.assertEqual(quiet_resp.status, 200, quiet_resp.text())
        q_del, q_err = s3x.parse_delete_objects_xml(quiet_resp.body)
        self.assertEqual(q_del, [])
        self.assertEqual(q_err, [])

        # DeleteObjects with <ETag>""</ETag> MUST fail precondition and keep the object intact!
        self.assertEqual(self.client.put_object(bucket, "batch/empty-etag.bin", b"survive", session=sess).status, 200)
        empty_etag_resp = self.client.delete_objects(
            bucket, [{"Key": "batch/empty-etag.bin", "ETag": '""'}], session=sess
        )
        self.assertEqual(empty_etag_resp.status, 200, empty_etag_resp.text())
        ee_del, ee_err = s3x.parse_delete_objects_xml(empty_etag_resp.body)
        self.assertEqual(ee_del, [], 'DeleteObjects with <ETag>""</ETag> must not delete live object')
        self.assertEqual(len(ee_err), 1)
        self.assertEqual(ee_err[0]["Key"], "batch/empty-etag.bin")
        self.assertEqual(self.client.get_object(bucket, "batch/empty-etag.bin", session=sess).body, b"survive")

        # Whitespace key " " is a valid S3 key and MUST be accepted and deletable via DeleteObjects
        self.assertEqual(self.client.put_object(bucket, " ", b"space-key", session=sess).status, 200)
        space_del = self.client.delete_objects(bucket, [{"Key": " "}], session=sess)
        self.assertEqual(space_del.status, 200, space_del.text())
        sp_deleted, sp_errors = s3x.parse_delete_objects_xml(space_del.body)
        self.assertEqual(sp_errors, [], f"Whitespace key ' ' deletion failed: {sp_errors}")
        self.assertEqual([d["Key"] for d in sp_deleted], [" "])
        self.assertEqual(self.client.head_object(bucket, " ", session=sess).status, 404)

        # Empty key "" and malformed XML rejected at request level
        empty_resp = self.client.delete_objects(bucket, [{"Key": ""}], session=sess)
        self.assert_rejected(empty_resp, allowed_statuses=(400,), msg="Empty key in DeleteObjects")
        bad_xml_resp = self.client.delete_objects(bucket, [], raw_body=b"<Delete><Broken", session=sess)
        self.assert_rejected(bad_xml_resp, allowed_statuses=(400,), msg="Malformed DeleteObjects XML")


# ===========================================================================
# E2E-09: Full MPU Lifecycle & Bidirectional General <-> Directory Copy
# ===========================================================================


class TestE2E09MultipartUploadAndBidirectionalCopy(ExpressTestCase):
    def test_e2e09_full_mpu_lifecycle_contiguous_parts_and_size_guard(self) -> None:
        bucket = self.make_dir_bucket("e2e09-mpu")
        sess = self.rw_session(bucket)
        key = "mpu/assembled.bin"

        init = self.client.create_multipart_upload(bucket, key, session=sess)
        self.assertEqual(init.status, 200, init.text())
        uid = xml_find_text(init.xml(), "UploadId") or ""

        p1 = s3x.deterministic_bytes("mpu-p1", s3x.MIN_MPU_NON_FINAL_PART_BYTES)
        p2 = s3x.deterministic_bytes("mpu-p2", 4096)
        up1 = self.client.upload_part(bucket, key, uid, 1, p1, session=sess)
        up2 = self.client.upload_part(bucket, key, uid, 2, p2, session=sess)
        self.assertEqual(up1.status, 200)
        self.assertEqual(up2.status, 200)
        e1 = up1.header("etag") or ""
        e2 = up2.header("etag") or ""

        # ListParts & ListMultipartUploads
        lp = self.client.list_parts(bucket, key, uid, session=sess)
        self.assertEqual(lp.status, 200)
        self.assertEqual(len(xml_find_all(lp.xml(), "Part")), 2)
        lmu = self.client.list_multipart_uploads(bucket, session=sess)
        self.assertEqual(lmu.status, 200)
        self.assertIn(uid, lmu.text())

        # Non-contiguous part list rejected
        gap = self.client.complete_multipart_upload(bucket, key, uid, [(1, e1), (3, e2)], session=sess)
        self.assert_rejected(gap, allowed_statuses=(400,), msg="Non-contiguous MPU part numbers")

        # Wrong x-amz-mp-object-size rejected
        bad_sz = self.client.complete_multipart_upload(
            bucket, key, uid, [(1, e1), (2, e2)], mp_object_size=len(p1) + len(p2) + 1, session=sess
        )
        self.assert_rejected(bad_sz, allowed_statuses=(400,), msg="Mismatched x-amz-mp-object-size")

        # Exact contiguous complete succeeds
        comp = self.client.complete_multipart_upload(
            bucket, key, uid, [(1, e1), (2, e2)], mp_object_size=len(p1) + len(p2), session=sess
        )
        self.assertEqual(comp.status, 200, comp.text())
        parsed = s3x.parse_complete_mpu_xml(comp.body)
        self.assertIsNone(parsed["error_code"], f"Embedded CompleteMPU error: {parsed}")
        self.assertEqual(self.client.get_object(bucket, key, session=sess).body, p1 + p2)

    def test_e2e09_mpu_non_final_part_under_5mib_fails_entity_too_small(self) -> None:
        """Completing a 2-part MPU where non-final part 1 < 5 MiB MUST fail with 400 EntityTooSmall."""
        bucket = self.make_dir_bucket("e2e09-small")
        sess = self.rw_session(bucket)
        key = "mpu/too-small.bin"
        init = self.client.create_multipart_upload(bucket, key, session=sess)
        self.assertEqual(init.status, 200, init.text())
        uid = xml_find_text(init.xml(), "UploadId") or ""

        up1 = self.client.upload_part(bucket, key, uid, 1, s3x.deterministic_bytes("tiny-p1", 8192), session=sess)
        up2 = self.client.upload_part(bucket, key, uid, 2, s3x.deterministic_bytes("tiny-p2", 4096), session=sess)
        self.assertEqual(up1.status, 200)
        self.assertEqual(up2.status, 200)
        comp = self.client.complete_multipart_upload(
            bucket, key, uid, [(1, up1.header("etag") or ""), (2, up2.header("etag") or "")], session=sess
        )
        self.assert_rejected(
            comp,
            allowed_statuses=(400,),
            expected_code="EntityTooSmall",
            msg="Non-final MPU part < 5 MiB must fail with EntityTooSmall",
        )
        self.assertEqual(self.client.abort_multipart_upload(bucket, key, uid, session=sess).status, 204)

    def test_e2e09_bidirectional_copy_and_upload_part_copy(self) -> None:
        dir_b = self.make_dir_bucket("e2e09-dir")
        gen_b = self.make_gen_bucket("e2e09-gen")
        sess = self.rw_session(dir_b)

        part1_len = s3x.MIN_MPU_NON_FINAL_PART_BYTES
        part2_len = 4096
        gen_data = s3x.deterministic_bytes("gen-to-dir", part1_len + part2_len)
        self.assertEqual(self.client.put_general_object(gen_b, "src/gen.bin", gen_data).status, 200)

        # Cross-bucket CopyObject carrying a single-bucket S3 Express session token MUST be rejected!
        bad_copy = self.client.copy_object_to_directory(
            dir_b, "from-gen-sess.bin", f"/{gen_b}/src/gen.bin", session=sess
        )
        self.assert_rejected(
            bad_copy,
            allowed_statuses=(400, 403),
            msg="Cross-bucket CopyObject with single-bucket x-amz-s3session-token",
        )

        # General -> Directory CopyObject (IAM auth)
        cp1 = self.client.copy_object_to_directory(dir_b, "from-gen.bin", f"/{gen_b}/src/gen.bin")
        self.assertEqual(cp1.status, 200, cp1.text())
        self.assertEqual(self.client.get_object(dir_b, "from-gen.bin", session=sess).body, gen_data)

        # Directory -> General CopyObject
        cp2 = self.client.copy_object_to_general(gen_b, "from-dir.bin", f"/{dir_b}/from-gen.bin")
        self.assertEqual(cp2.status, 200, cp2.text())
        self.assertEqual(self.client.get_general_object(gen_b, "from-dir.bin").body, gen_data)

        # UploadPartCopy from general bucket into directory bucket MPU (5 MiB part 1 + 4 KiB part 2)
        init = self.client.create_multipart_upload(dir_b, "upc-out.bin", session=sess)
        self.assertEqual(init.status, 200)
        uid = xml_find_text(init.xml(), "UploadId") or ""
        upc1 = self.client.upload_part_copy(
            dir_b, "upc-out.bin", uid, 1, f"/{gen_b}/src/gen.bin", copy_source_range=f"bytes=0-{part1_len - 1}"
        )
        upc2 = self.client.upload_part_copy(
            dir_b,
            "upc-out.bin",
            uid,
            2,
            f"/{gen_b}/src/gen.bin",
            copy_source_range=f"bytes={part1_len}-{part1_len + part2_len - 1}",
        )
        self.assertEqual(upc1.status, 200, upc1.text())
        self.assertEqual(upc2.status, 200, upc2.text())
        e1 = xml_find_text(upc1.xml(), "ETag") or ""
        e2 = xml_find_text(upc2.xml(), "ETag") or ""
        comp = self.client.complete_multipart_upload(
            dir_b, "upc-out.bin", uid, [(1, e1), (2, e2)], mp_object_size=len(gen_data), session=sess
        )
        self.assertEqual(comp.status, 200, comp.text())
        self.assertEqual(self.client.get_object(dir_b, "upc-out.bin", session=sess).body, gen_data)

        # Clean general bucket objects before tearDown deletes bucket
        self.client.delete_general_object(gen_b, "src/gen.bin")
        self.client.delete_general_object(gen_b, "from-dir.bin")


# ===========================================================================
# E2E-10: Legacy --x-s3 General Bucket Preservation & 66 Unsupported Ops Matrix
# ===========================================================================


class TestE2E10LegacyCompatAndUnsupportedMatrix(ExpressTestCase):
    def test_e2e10_legacy_dash_x_s3_general_bucket_preserved(self) -> None:
        # New general-purpose CreateBucket with reserved --x-s3 or --xa-s3 suffix MUST be rejected (400 InvalidBucketName)
        for reserved_name in (
            f"new-gp-{secrets.token_hex(4)}--{self.cfg.az_id}--x-s3",
            f"new-gp-{secrets.token_hex(4)}--{self.cfg.az_id}--xa-s3",
        ):
            cr = self.client.create_general_bucket(reserved_name)
            self.assert_rejected(
                cr,
                allowed_statuses=(400,),
                expected_code="InvalidBucketName",
                msg=f"New general-purpose CreateBucket with reserved suffix {reserved_name}",
            )

        # If a pre-upgrade legacy --x-s3 general-purpose bucket is provided (or pre-seeded in selftest),
        # verify it stays readable/writable via general S3, isolated from ListDirectoryBuckets, and cannot issue sessions.
        legacy_name = os.environ.get("RUSTFS_LEGACY_X_S3_BUCKET", "").strip()
        if not legacy_name and _SELFTEST_SERVER is not None:
            legacy_name = f"legacy-preupgrade-{secrets.token_hex(4)}--{self.cfg.az_id}--x-s3"
            _SELFTEST_SERVER.seed_legacy_general_bucket(legacy_name)
            self._gen_buckets_to_clean.append(legacy_name)

        if legacy_name:
            probe_key = f"legacy-check-{secrets.token_hex(4)}.txt"
            self.assertEqual(self.client.put_general_object(legacy_name, probe_key, b"legacy-ok").status, 200)
            self.assertEqual(self.client.get_general_object(legacy_name, probe_key).body, b"legacy-ok")

            gen_names = [xml_find_text(e, "Name") for e in xml_find_all(self.client.list_general_buckets().xml(), "Bucket")]
            self.assertIn(legacy_name, gen_names)
            dir_names = [b["Name"] for b in s3x.parse_list_directory_buckets_xml(self.client.list_directory_buckets().body)[0]]
            self.assertNotIn(legacy_name, dir_names)

            sess_attempt = self.client.create_session(legacy_name)
            self.assert_rejected(
                sess_attempt,
                allowed_statuses=(400, 403, 404),
                msg="Legacy general bucket must not issue Express sessions",
            )
            self.client.delete_general_object(legacy_name, probe_key)

    def test_e2e10_all_66_unsupported_and_11_unclassified_ops_rejected_with_zero_side_effects(self) -> None:
        bucket = self.make_dir_bucket("e2e10-unsup")
        sess = self.rw_session(bucket)
        sentinel_data = b"sentinel-immutable-bytes"
        self.assertEqual(self.client.put_object(bucket, "sentinel.txt", sentinel_data, session=sess).status, 200)

        self.assertEqual(len(s3x.UNSUPPORTED_OPS), 66)
        self.assertEqual(len(s3x.UNCLASSIFIED_OPS), 11)

        failures: list[str] = []
        for spec in s3x.UNSUPPORTED_OPS + s3x.UNCLASSIFIED_OPS:
            if spec.operation == "ListBuckets":
                # ListBuckets succeeds on general endpoint and must exclude directory buckets
                r = self.client.list_general_buckets()
                if r.status != 200 or bucket in r.text():
                    failures.append(f"ListBuckets leaked directory bucket or failed: {r.status}")
                continue
            resp = self.client.probe_operation_on_directory(spec, bucket, "sentinel.txt", session=sess)
            code = resp.error_code()
            if resp.status not in s3x.UNSUPPORTED_REJECTION_STATUSES:
                failures.append(
                    f"{spec.operation} ({spec.classification}) returned HTTP {resp.status} "
                    f"(code={code!r}); expected one of {sorted(s3x.UNSUPPORTED_REJECTION_STATUSES)}"
                )
            elif code in s3x.FORBIDDEN_REJECTION_ERROR_CODES:
                failures.append(
                    f"{spec.operation} ({spec.classification}) failed with forbidden signing error {code!r}"
                )

        self.assertEqual(failures, [], f"Unsupported/unclassified rejections failed: {failures[:10]}")

        # Verify zero side effects on live object data and bucket membership
        got = self.client.get_object(bucket, "sentinel.txt", session=sess)
        self.assertEqual(got.status, 200)
        self.assertEqual(got.body, sentinel_data)


# ===========================================================================
# E2E-11: GetObject, HeadObject, GetObjectAttributes, Cross-Segment Ranges & Readback
# ===========================================================================


class TestE2E11ObjectReadsAndConsistency(ExpressTestCase):
    def test_e2e11_get_head_attributes_cross_segment_ranges_and_unversioned_semantics(self) -> None:
        bucket = self.make_dir_bucket("e2e11-read")
        sess = self.rw_session(bucket)

        s1 = s3x.deterministic_bytes("e2e11-s1", 3000)
        s2 = s3x.deterministic_bytes("e2e11-s2", 5000)
        full_data = s1 + s2

        self.assertEqual(self.client.put_object(bucket, "orig.bin", s1, session=sess, write_offset_bytes=0).status, 200)
        self.assertEqual(self.client.put_object(bucket, "orig.bin", s2, session=sess, write_offset_bytes=len(s1)).status, 200)
        self.assertEqual(self.client.rename_object(bucket, "final.bin", "orig.bin", session=sess).status, 200)

        head = self.client.head_object(bucket, "final.bin", session=sess)
        self.assertEqual(head.status, 200)
        self.assertEqual(head.header("content-length"), str(len(full_data)))
        self.assertEqual(head.header("x-amz-storage-class"), "EXPRESS_ONEZONE")
        self.assertIsNone(head.header("x-amz-version-id"), "Directory buckets must enforce unversioned semantics")

        get = self.client.get_object(bucket, "final.bin", session=sess)
        self.assertEqual(get.status, 200)
        self.assertEqual(get.body, full_data)
        self.assertEqual(get.header("etag"), head.header("etag"))

        attrs = self.client.get_object_attributes(bucket, "final.bin", session=sess)
        self.assertEqual(attrs.status, 200, attrs.text())
        self.assertEqual(xml_find_text(attrs.xml(), "ObjectSize"), str(len(full_data)))
        self.assertEqual(xml_find_text(attrs.xml(), "StorageClass"), "EXPRESS_ONEZONE")

        # Cross-segment Range read spanning s1 -> s2
        rng = self.client.get_object(bucket, "final.bin", session=sess, headers={"Range": "bytes=2500-3500"})
        self.assertEqual(rng.status, 206, rng.text())
        self.assertEqual(rng.header("content-range"), f"bytes 2500-3500/{len(full_data)}")
        self.assertEqual(rng.body, full_data[2500:3501])


if __name__ == "__main__":
    argv = list(sys.argv)
    if "--selftest" in argv:
        os.environ["RUSTFS_EXPRESS_SELFTEST"] = "1"
        argv.remove("--selftest")
    unittest.main(argv=argv)
