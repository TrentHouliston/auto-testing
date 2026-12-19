"""Regression tests for Console Bucket Settings batch permission queries (rustfs#10673)."""

import json
import os
from pathlib import Path
import unittest

from scripts.account_permissions_10673 import (
    BUCKET,
    PERMISSIONS_PATH,
    build_bucket_settings_checks,
    exercise,
    sigv4_headers,
    verify_permissions_response,
)


class AccountPermissions10673Tests(unittest.TestCase):
    def test_bucket_settings_batch_matches_exact_8_check_console_order(self):
        checks = build_bucket_settings_checks("repro-bucket", cors_action="s3:PutBucketCORS")
        self.assertEqual(
            [(item["id"], item["action"]) for item in checks],
            [
                ("0", "s3:PutBucketPolicy"),
                ("1", "s3:DeleteBucketPolicy"),
                ("2", "s3:PutBucketEncryption"),
                ("3", "s3:PutBucketCORS"),
                ("4", "s3:PutBucketTagging"),
                ("5", "s3:PutBucketVersioning"),
                ("6", "admin:SetBucketQuota"),
                ("7", "s3:PutBucketObjectLockConfiguration"),
            ],
        )
        self.assertNotIn("bucket", checks[6])
        self.assertEqual(checks[3]["authType"], "REST-HEADER")

    def test_sigv4_headers_sign_json_permissions_payload(self):
        payload = json.dumps({"checks": build_bucket_settings_checks()}).encode("utf-8")
        headers = sigv4_headers("127.0.0.1:9001", "rustfsadmin", "rustfsadmin", "POST", PERMISSIONS_PATH, payload)
        self.assertIn("Credential=rustfsadmin/", headers["Authorization"])
        self.assertEqual(headers["content-type"], "application/json")

    def test_permissions_verifier_accepts_all_allowed_and_rejects_400_or_denied(self):
        checks = build_bucket_settings_checks(BUCKET)
        ok_body = json.dumps({"results": [{"id": item["id"], "decision": "allowed"} for item in checks]}).encode("utf-8")
        parsed = verify_permissions_response(200, ok_body, checks)
        self.assertEqual(len(parsed["results"]), 8)

        with self.assertRaisesRegex(ValueError, "HTTP 400"):
            verify_permissions_response(
                400,
                b"<Error><Code>InvalidRequest</Code><Message>invalid permission action</Message></Error>",
                checks,
            )

        denied_results = [{"id": item["id"], "decision": "unknown" if item["id"] == "3" else "allowed"} for item in checks]
        with self.assertRaisesRegex(ValueError, "s3:PutBucketCORS"):
            verify_permissions_response(200, json.dumps({"results": denied_results}).encode("utf-8"), checks)

    @unittest.skipUnless(os.environ.get("RUSTFS_BIN"), "set RUSTFS_BIN to test a local RustFS binary")
    def test_bucket_settings_permissions_batch_on_local_binary(self):
        exercise(Path(os.environ["RUSTFS_BIN"]))


if __name__ == "__main__":
    unittest.main()
