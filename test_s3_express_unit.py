#!/usr/bin/env python3
"""Offline unit, protocol contract, checksum, redaction, and runner tests for S3 Express One Zone.

Runs completely offline with zero external dependencies or live server required:
    python3 -B -m unittest -v test_s3_express_unit.py
"""

from __future__ import annotations

import ast
import datetime
import json
from pathlib import Path
import sys
import tempfile
import unittest
import urllib.parse

REPO_ROOT = Path(__file__).resolve().parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts import multi_sdk_compat_runner as msr
from scripts import s3_express_cluster_probe as probe
from scripts import s3_express_sdk_runner as sdk_runner
from scripts.lib import s3_express as s3x
import test_s3_express


class TestOperationMatrixCoverage(unittest.TestCase):
    def test_exact_128_operation_counts_and_sets(self) -> None:
        summary = s3x.operation_matrix_summary()
        self.assertEqual(summary["model"], 115)
        self.assertEqual(summary["target_s3_model"], 38)
        self.assertEqual(summary["target_regional"], 20)
        self.assertEqual(summary["target_zonal"], 18)
        self.assertEqual(summary["target_s3control"], 13)
        self.assertEqual(summary["total_target"], 51)
        self.assertEqual(summary["unsupported"], 66)
        self.assertEqual(summary["unclassified"], 11)
        self.assertEqual(summary["total_all"], 128)
        self.assertEqual(summary["readonly_session_ops"], 6)
        self.assertEqual(summary["access_point_allowed_ops"], 17)
        self.assertEqual(len(s3x.OPERATIONS_BY_NAME), 128, "Duplicate operation names detected in matrix")

        # RenameObject MUST NOT be permitted via directory bucket Access Points
        self.assertNotIn("RenameObject", s3x.ACCESS_POINT_ALLOWED_OPS)
        self.assertFalse(s3x.OPERATIONS_BY_NAME["RenameObject"].via_directory_access_point)
        ap_from_specs = {op.operation for op in s3x.TARGET_ZONAL_OPS if op.via_directory_access_point}
        self.assertEqual(ap_from_specs, s3x.ACCESS_POINT_ALLOWED_OPS)

        # Every unsupported & unclassified op has a concrete HTTP method
        for spec in s3x.UNSUPPORTED_OPS + s3x.UNCLASSIFIED_OPS:
            self.assertIn(spec.http_method, ("GET", "PUT", "POST", "DELETE", "HEAD"))

    def test_cross_check_against_reference_operation_matrix_json_if_present(self) -> None:
        ref_path = Path("/Users/kevin/Documents/s3-express-one-zone/OPERATION_MATRIX.json")
        if not ref_path.is_file():
            return
        data = json.loads(ref_path.read_text(encoding="utf-8"))
        ref_target_model = {o["operation"] for o in data["operations"] if o["classification"] == "target"}
        ref_unsupported = {o["operation"] for o in data["operations"] if o["classification"] == "unsupported"}
        ref_unclassified = {o["operation"] for o in data["operations"] if o["classification"] == "unclassified"}
        ref_outside = {o["operation"] for o in data["outside_model"]}

        self.assertEqual({o.operation for o in s3x.TARGET_REGIONAL_OPS + s3x.TARGET_ZONAL_OPS}, ref_target_model)
        self.assertEqual({o.operation for o in s3x.UNSUPPORTED_OPS}, ref_unsupported)
        self.assertEqual({o.operation for o in s3x.UNCLASSIFIED_OPS}, ref_unclassified)
        self.assertEqual({o.operation for o in s3x.TARGET_S3CONTROL_OPS}, ref_outside)

        # Verify endpoint classification matches 1-to-1 for every S3 model target
        for item in data["operations"]:
            if item["classification"] == "target":
                spec = s3x.OPERATIONS_BY_NAME[item["operation"]]
                self.assertEqual(spec.endpoint, item["endpoint"], f"Endpoint mismatch for {item['operation']}")
                self.assertEqual(
                    spec.via_directory_access_point,
                    bool(item.get("via_directory_access_point")),
                    f"AP flag mismatch for {item['operation']}",
                )

    def test_all_eleven_e2e_groups_present_in_test_s3_express(self) -> None:
        class_names = [name for name in dir(test_s3_express) if name.startswith("TestE2E")]
        for idx in range(1, 12):
            prefix = f"TestE2E{idx:02d}"
            self.assertTrue(
                any(cn.startswith(prefix) for cn in class_names),
                f"Missing E2E test class starting with {prefix}",
            )


class TestSigV4AndAddressing(unittest.TestCase):
    def test_bucket_and_ap_naming_validation(self) -> None:
        self.assertTrue(s3x.validate_directory_bucket_name("my-app-1--use1-az1--x-s3")[0])
        self.assertFalse(s3x.validate_directory_bucket_name("ab")[0])
        self.assertFalse(s3x.validate_directory_bucket_name("a" * 55 + "--use1-az1--x-s3")[0])
        self.assertFalse(s3x.validate_directory_bucket_name("MyApp--use1-az1--x-s3")[0])
        self.assertFalse(s3x.validate_directory_bucket_name("xn--foo--use1-az1--x-s3")[0])
        self.assertFalse(s3x.validate_directory_bucket_name("sthree-foo--use1-az1--x-s3")[0])
        self.assertFalse(s3x.validate_directory_bucket_name("amzn-s3-demo-foo--use1-az1--x-s3")[0])
        self.assertFalse(s3x.validate_directory_bucket_name("bad--double--use1-az1--x-s3")[0])
        self.assertFalse(s3x.validate_directory_bucket_name("trailing---use1-az1--x-s3")[0])
        self.assertFalse(s3x.validate_directory_bucket_name("trailing.--use1-az1--x-s3")[0])
        self.assertFalse(s3x.validate_directory_bucket_name("-leading--use1-az1--x-s3")[0])
        self.assertFalse(s3x.validate_directory_bucket_name("general-bucket")[0])

        self.assertTrue(s3x.validate_access_point_alias("my-ap-1--use1-az1--xa-s3")[0])
        self.assertFalse(s3x.validate_access_point_alias("my-ap-1--use1-az1--x-s3")[0])
        self.assertFalse(s3x.validate_access_point_alias("xn--ap--use1-az1--xa-s3")[0])
        self.assertFalse(s3x.validate_access_point_alias("sthree-ap--use1-az1--xa-s3")[0])
        self.assertFalse(s3x.validate_access_point_alias("amzn-s3-demo-ap--use1-az1--xa-s3")[0])
        self.assertFalse(s3x.validate_access_point_alias("bad--ap--use1-az1--xa-s3")[0])
        self.assertFalse(s3x.validate_access_point_alias("ap---use1-az1--xa-s3")[0])
        self.assertFalse(s3x.validate_access_point_alias("ap.--use1-az1--xa-s3")[0])
        self.assertFalse(s3x.validate_access_point_alias("ap--a--xa-s3")[0])

    def test_host_builders_match_express_spec(self) -> None:
        cfg = s3x.ExpressConfig(
            endpoint="http://127.0.0.1:9000",
            region="us-west-2",
            az_id="usw2-az1",
            express_domain="amazonaws.com",
        )
        self.assertEqual(cfg.regional_control_host(), "s3express-control.us-west-2.amazonaws.com")
        self.assertEqual(
            cfg.zonal_bucket_host("data--usw2-az1--x-s3"),
            "data--usw2-az1--x-s3.s3express-usw2-az1.us-west-2.amazonaws.com",
        )
        self.assertEqual(
            cfg.access_point_host("ap1--usw2-az1--xa-s3"),
            "ap1--usw2-az1--xa-s3.s3express-usw2-az1.us-west-2.amazonaws.com",
        )

    def test_sign_express_headers_s3express_and_s3control_and_s3(self) -> None:
        fixed_now = datetime.datetime(2026, 12, 13, 12, 0, 0, tzinfo=datetime.timezone.utc)
        for svc in ("s3express", "s3", "s3control"):
            hdrs = s3x.sign_express_headers(
                "PUT",
                "bkt--use1-az1--x-s3.s3express-use1-az1.us-east-1.amazonaws.com",
                "/dir/a b+c.bin",
                [("renameObject", "")],
                {"x-amz-write-offset-bytes": "0"},
                "AKIAEXAMPLE",
                "SECRETEXAMPLE",
                region="us-east-1",
                service=svc,
                payload_hash=s3x.sha256_hex(b"hello"),
                now=fixed_now,
                s3_session_token="EXPTOK-TEST-123" if svc == "s3express" else None,
            )
            self.assertIn(f"Credential=AKIAEXAMPLE/20261213/us-east-1/{svc}/aws4_request", hdrs["authorization"])
            self.assertIn("x-amz-content-sha256", hdrs)
            self.assertNotIn("x-amz-security-token", hdrs)
            if svc == "s3express":
                self.assertEqual(hdrs["x-amz-s3session-token"], "EXPTOK-TEST-123")
                self.assertIn("x-amz-s3session-token", hdrs["authorization"])

    def test_presign_express_url_carries_s3session_token(self) -> None:
        fixed_now = datetime.datetime(2026, 12, 13, 12, 0, 0, tzinfo=datetime.timezone.utc)
        url = s3x.presign_express_url(
            "https",
            "bkt--use1-az1--x-s3.s3express-use1-az1.us-east-1.amazonaws.com",
            "GET",
            "/folder/file.bin",
            "ASIAEXP123",
            "SECRET123",
            region="us-east-1",
            service="s3express",
            expires=180,
            s3_session_token="EXPTOK-PRESIGN-99",
            now=fixed_now,
        )
        parsed = urllib.parse.urlsplit(url)
        q = dict(urllib.parse.parse_qsl(parsed.query))
        self.assertEqual(parsed.path, "/folder/file.bin")
        self.assertEqual(q["X-Amz-Algorithm"], "AWS4-HMAC-SHA256")
        self.assertEqual(q["X-Amz-Expires"], "180")
        self.assertEqual(q["X-Amz-S3session-Token"], "EXPTOK-PRESIGN-99")
        self.assertIn("/s3express/aws4_request", q["X-Amz-Credential"])
        self.assertEqual(len(q["X-Amz-Signature"]), 64)


class TestXmlCodecsChecksumsAndRedaction(unittest.TestCase):
    def test_xml_builders_and_parsers_roundtrip(self) -> None:
        create_xml = s3x.build_create_directory_bucket_xml("use1-az1", tags=[("env", "ci")])
        self.assertIn(b"<DataRedundancy>SingleAvailabilityZone</DataRedundancy>", create_xml)
        self.assertIn(b"<Type>Directory</Type>", create_xml)
        self.assertIn(b"<Key>env</Key>", create_xml)

        sess_xml = (
            b"<CreateSessionResult><Credentials>"
            b"<AccessKeyId>ASIA1</AccessKeyId><SecretAccessKey>SK1</SecretAccessKey>"
            b"<SessionToken>TOK1</SessionToken><Expiration>2099-01-01T00:05:00Z</Expiration>"
            b"</Credentials></CreateSessionResult>"
        )
        sc = s3x.parse_create_session_xml(sess_xml, {"x-amz-server-side-encryption": "AES256"})
        self.assertEqual((sc.access_key_id, sc.secret_access_key, sc.session_token), ("ASIA1", "SK1", "TOK1"))
        self.assertEqual(sc.server_side_encryption, "AES256")
        with self.assertRaises(s3x.CaseFailed):
            s3x.parse_create_session_xml(b"<CreateSessionResult><Credentials><AccessKeyId>A</AccessKeyId></Credentials></CreateSessionResult>")

        del_xml = s3x.build_delete_objects_xml(
            [{"Key": "a.bin", "ETag": '"e1"', "Size": 10, "LastModifiedTime": "Sun, 13 Dec 2026 00:00:00 GMT"}],
            quiet=True,
        )
        self.assertIn(b"<Quiet>true</Quiet>", del_xml)
        self.assertIn(b"<Size>10</Size>", del_xml)

        deleted, errors = s3x.parse_delete_objects_xml(
            b"<DeleteResult><Deleted><Key>a.bin</Key></Deleted>"
            b"<Error><Key>b.bin</Key><Code>PreconditionFailed</Code><Message>mismatch</Message></Error></DeleteResult>"
        )
        self.assertEqual(deleted, [{"Key": "a.bin"}])
        self.assertEqual(errors[0]["Code"], "PreconditionFailed")

        # CompleteMultipartUpload HTTP 200 embedded <Error> detection
        embedded_err = s3x.parse_complete_mpu_xml(b"<Error><Code>InternalError</Code><Message>disk full</Message></Error>")
        self.assertEqual(embedded_err["error_code"], "InternalError")
        comp_ok = s3x.parse_complete_mpu_xml(b'<CompleteMultipartUploadResult><ETag>"abc-2"</ETag></CompleteMultipartUploadResult>')
        self.assertIsNone(comp_ok["error_code"])
        self.assertEqual(comp_ok["etag"], '"abc-2"')

    def test_crc32_crc32c_crc64nvme_standard_vectors_and_gf2_combine(self) -> None:
        vec = b"123456789"
        self.assertEqual(s3x.crc32_int(vec), 0xCBF43926)
        self.assertEqual(s3x.crc32c_int(vec), 0xE3069283)
        self.assertEqual(s3x.crc64nvme_int(vec), 0xAE8B14860A799888)

        # Verify exact GF(2) length-parameterized CRC combination across 3 appended segments
        seg1 = s3x.deterministic_bytes("c1", 137)
        seg2 = s3x.deterministic_bytes("c2", 4099)
        seg3 = s3x.deterministic_bytes("c3", 2500)
        full = seg1 + seg2 + seg3

        c32_12 = s3x.crc32_combine(s3x.crc32_int(seg1), s3x.crc32_int(seg2), len(seg2))
        self.assertEqual(s3x.crc32_combine(c32_12, s3x.crc32_int(seg3), len(seg3)), s3x.crc32_int(full))

        c32c_12 = s3x.crc32c_combine(s3x.crc32c_int(seg1), s3x.crc32c_int(seg2), len(seg2))
        self.assertEqual(s3x.crc32c_combine(c32c_12, s3x.crc32c_int(seg3), len(seg3)), s3x.crc32c_int(full))

        c64_12 = s3x.crc64nvme_combine(s3x.crc64nvme_int(seg1), s3x.crc64nvme_int(seg2), len(seg2))
        self.assertEqual(s3x.crc64nvme_combine(c64_12, s3x.crc64nvme_int(seg3), len(seg3)), s3x.crc64nvme_int(full))

    def test_strict_token_and_presigned_url_redaction(self) -> None:
        raw = (
            "x-amz-s3session-token: EXPTOK-SUPER-SECRET-TOKEN "
            "AccessKeyId=ASIAX0123456789ABCDEF0123 "
            "Token=v1.Base64UrlSessionTokenPayload_0123456789abcdef "
            "https://b.s3express-use1-az1.us-east-1.amazonaws.com/k?"
            "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=ASIAX0123456789ABCDEF0123%2F20261213%2Fus-east-1%2Fs3express%2Faws4_request&"
            "X-Amz-S3session-Token=TOK999&X-Amz-Signature=deadbeef0123456789abcdef01234567 "
            "<SecretAccessKey>MY_SECRET_ACCESS_KEY</SecretAccessKey>"
            "<SessionToken>MY_XML_SESSION_TOKEN</SessionToken>"
        )
        self.assertTrue(s3x.find_sensitive_leaks(raw), "Unredacted input must trigger leak detector")
        scrubbed = s3x.redact_express_secrets(raw, extra_secrets=["CUSTOM_SECRET_XYZ"])
        for forbidden in (
            "EXPTOK-SUPER-SECRET-TOKEN",
            "ASIAX0123456789ABCDEF0123",
            "v1.Base64UrlSessionTokenPayload_0123456789abcdef",
            "TOK999",
            "deadbeef0123456789abcdef01234567",
            "MY_SECRET_ACCESS_KEY",
            "MY_XML_SESSION_TOKEN",
        ):
            self.assertNotIn(forbidden, scrubbed)
        self.assertEqual(s3x.find_sensitive_leaks(scrubbed), [])

        nested = {
            "session_token": "raw-tok",
            "SecretAccessKey": "raw-sk",
            "presigned_url": "https://x/?X-Amz-Signature=abcdef0123456789",
            "detail": "Authorization Signature=1234567890abcdef",
        }
        redacted = s3x.redact_mapping(nested)
        self.assertEqual(redacted["session_token"], "<REDACTED>")
        self.assertEqual(redacted["SecretAccessKey"], "<REDACTED>")
        self.assertEqual(redacted["presigned_url"], "<REDACTED>")
        self.assertNotIn("1234567890abcdef", redacted["detail"])
        self.assertEqual(s3x.find_sensitive_leaks(json.dumps(redacted)), [])

    def test_selftest_server_verifies_real_sigv4_hmac_signatures(self) -> None:
        from scripts.lib.s3_express_selftest_server import ExpressLoopbackServer

        srv = ExpressLoopbackServer().start()
        try:
            good_cfg = s3x.ExpressConfig(
                endpoint=srv.endpoint,
                access_key="rustfsadmin",
                secret_key="rustfsadmin",
            )
            good_client = s3x.ExpressClient(good_cfg)
            self.assertEqual(good_client.list_directory_buckets().status, 200)

            bad_cfg = s3x.ExpressConfig(
                endpoint=srv.endpoint,
                access_key="rustfsadmin",
                secret_key="wrong-secret-key",
            )
            bad_client = s3x.ExpressClient(bad_cfg)
            bad_resp = bad_client.list_directory_buckets()
            self.assertEqual(bad_resp.status, 403)
            self.assertEqual(bad_resp.error_code(), "SignatureDoesNotMatch")

            # Also verify tampered presigned URL signature is rejected with 403 SignatureDoesNotMatch
            bkt = s3x.unique_directory_bucket("hmacchk", "use1-az1")
            self.assertEqual(good_client.create_directory_bucket(bkt).status, 200)
            sess = s3x.parse_create_session_xml(good_client.create_session(bkt).body)
            self.assertEqual(good_client.put_object(bkt, "k.txt", b"ok", session=sess).status, 200)
            zonal_host = good_cfg.zonal_bucket_host(bkt)
            signed = s3x.presign_express_url(
                "http",
                zonal_host,
                "GET",
                "/k.txt",
                sess.access_key_id,
                sess.secret_access_key,
                s3_session_token=sess.session_token,
            )
            tampered = signed[:-4] + ("0000" if not signed.endswith("0000") else "ffff")
            parsed = urllib.parse.urlsplit(tampered)
            tampered_resp = good_client.raw_request(
                "GET",
                parsed.path,
                query=parsed.query,
                host=zonal_host,
                sign=False,
            )
            self.assertEqual(tampered_resp.status, 403)
            self.assertEqual(tampered_resp.error_code(), "SignatureDoesNotMatch")
        finally:
            srv.close()


class TestSdkRunnerAndClusterProbeOffline(unittest.TestCase):
    def test_express_sdk_runner_forbids_raw_http_and_materializes_all_six_ecosystems(self) -> None:
        for bad in ("rclone", "python-wire", "raw-http", "curl"):
            with self.assertRaises(ValueError):
                sdk_runner.parse_express_ecosystems(bad)

        ecos = sdk_runner.parse_express_ecosystems("all")
        self.assertEqual(tuple(ecos), sdk_runner.OFFICIAL_EXPRESS_ECOSYSTEMS)
        self.assertEqual(len(ecos), 6)
        self.assertEqual([cid for cid, _ in sdk_runner.EXPRESS_SDK_CASES], [f"SDK-0{i}" for i in range(1, 8)])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rc = msr.main(["--suite", "s3-express", "--generate-only", str(root)])
            self.assertEqual(rc, 0)
            for eco in sdk_runner.OFFICIAL_EXPRESS_ECOSYSTEMS:
                self.assertTrue((root / eco).is_dir(), f"Missing generated project dir for {eco}")
            # Parse generated Python probes with AST to guarantee valid syntax
            py_src = (root / "python-boto3" / "boto3_express_probe.py").read_text(encoding="utf-8")
            cli_src = (root / "aws-cli-v2" / "aws_cli_v2_express_probe.py").read_text(encoding="utf-8")
            go_src = (root / "go-aws-sdk-v2" / "main.go").read_text(encoding="utf-8")
            js_src = (root / "js-aws-sdk-v3" / "index.mjs").read_text(encoding="utf-8")
            rs_src = (root / "rust-aws-sdk" / "src" / "main.rs").read_text(encoding="utf-8")
            java_src = (root / "java-aws-sdk-v2" / "src" / "main" / "java" / "io" / "rustfs" / "S3ExpressProbe.java").read_text(encoding="utf-8")
            ast.parse(py_src)
            ast.parse(cli_src)

            # Verify key-only RenameSource (never /{bucket}/{key}) across ALL 6 SDK/CLI templates
            self.assertIn('RenameSource="/append/src.bin"', py_src)
            self.assertNotIn('RenameSource=f"/{b1}/', py_src)
            self.assertIn('RenameSource: aws.String("/app/src.bin")', go_src)
            self.assertNotIn('bkt + "/app/src.bin"', go_src)
            self.assertIn('RenameSource: "/app/a.bin"', js_src)
            self.assertNotIn('/${bucket}/app/', js_src)
            self.assertIn('.rename_source("/app/src.bin")', rs_src)
            self.assertNotIn('format!("/{}/app/src.bin"', rs_src)
            self.assertIn('.renameSource("/java/app.bin")', java_src)
            self.assertNotIn('"/" + bucket + "/java/', java_src)
            self.assertIn('"--rename-source", "/cli/app.bin"', cli_src)
            self.assertNotIn('f"/{bkt}/cli/', cli_src)

            # Verify real request counting, live presign HTTP GET, and no hardcoded Java PASS string
            self.assertNotIn("RequestCount: len(ops)", go_src)
            self.assertIn("httpClient.Get(req.URL)", go_src)
            self.assertNotIn("request_count: ops.length", js_src)
            self.assertIn("await fetch(url)", js_src)
            self.assertIn("reqwest::get(presigned.uri())", rs_src)
            self.assertIn("httpClient.send(httpReq", java_src)
            self.assertNotIn('\"case_id\":\"SDK-02\",\"title\":\"Core ops\",\"status\":\"PASS\"', java_src)
            self.assertIn("http_get_bytes(url", py_src)
            self.assertIn("http_get_bytes(url", cli_src)

            # Verify FAIL-CLOSED DEFAULT even WITHOUT --release-gate when a toolchain is absent
            out_dir = root / "out"
            default_summary = sdk_runner.run_express_sdk_matrix(
                ecosystems=["aws-cli-v2"],
                endpoint="http://127.0.0.1:9000",
                access_key="ak-secret-1",
                secret_key="sk-secret-2",
                work_dir=root / "work-default",
                output_dir=out_dir,
                which_fn=lambda _name: None,
            )
            self.assertEqual(default_summary["suite"], "s3-express")
            self.assertTrue(default_summary["raw_http_substitution_forbidden"])
            self.assertEqual(default_summary["missing_toolchain_policy"], "fail")
            self.assertEqual(default_summary["verdict"], "FAIL")
            self.assertEqual(default_summary["exit_code"], 1)
            self.assertEqual(default_summary["ecosystems"][0]["status"], "BLOCKED_TOOLCHAIN")
            report_text = (out_dir / "s3-express-sdk-verdict.json").read_text(encoding="utf-8")
            self.assertNotIn("sk-secret-2", report_text)
            self.assertEqual(s3x.find_sensitive_leaks(report_text), [])

            # Even with explicit allow_skip_missing_toolchains=True, 100%-skipped must NOT pass
            skip_summary = sdk_runner.run_express_sdk_matrix(
                ecosystems=["aws-cli-v2"],
                endpoint="http://127.0.0.1:9000",
                access_key="ak-secret-1",
                secret_key="sk-secret-2",
                allow_skip_missing_toolchains=True,
                work_dir=root / "work-skip",
                output_dir=root / "out-skip",
                which_fn=lambda _name: None,
            )
            self.assertEqual(skip_summary["missing_toolchain_policy"], "skip")
            self.assertEqual(skip_summary["ecosystems"][0]["status"], "SKIPPED_TOOLCHAIN")
            self.assertEqual(skip_summary["verdict"], "FAIL")

    def test_cluster_probe_full_selftest_and_redacted_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            report_path = Path(td) / "probe-report.json"
            state_path = Path(td) / "probe-state.json"
            rc = probe.main(
                [
                    "--selftest",
                    "--phase",
                    "full",
                    "--topology",
                    "4x4+4x4+4x4",
                    "--concurrency",
                    "4",
                    "--iterations",
                    "6",
                    "--state-file",
                    str(state_path),
                    "--report-json",
                    str(report_path),
                ]
            )
            self.assertEqual(rc, 0)
            rep = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(rep["suite"], "s3-express")
            # --selftest MUST strictly tag topology as selftest-loopback (never spoof 4x4+4x4+4x4)
            self.assertEqual(rep["topology"], "selftest-loopback")
            self.assertTrue(rep["ok"])
            self.assertEqual(rep["failed"], 0)
            self.assertGreater(rep["passed"], 10)
            raw_json = report_path.read_text(encoding="utf-8")
            self.assertEqual(s3x.find_sensitive_leaks(raw_json), [])

    def test_console_e2e_spec_uses_real_capabilities_endpoint_and_strict_assertions(self) -> None:
        spec_path = REPO_ROOT / "console-e2e" / "tests" / "specs" / "s3-express.spec.ts"
        spec_text = spec_path.read_text(encoding="utf-8")
        self.assertIn("/rustfs/admin/v4/runtime/capabilities", spec_text)
        self.assertNotIn("/rustfs/admin/v3/s3express", spec_text)
        self.assertIn("RUSTFS_CONSOLE_URL", spec_text)
        self.assertNotIn("isVisible().catch(() => false)", spec_text)
        self.assertIn("directory_read_v1", spec_text)
        self.assertIn("directory_write_v1", spec_text)


if __name__ == "__main__":
    unittest.main()
