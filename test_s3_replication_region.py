import os
from pathlib import Path
import unittest
from unittest.mock import Mock

from scripts.s3_replication_region import exercise, register, target_online


class ReplicationRegionTests(unittest.TestCase):
    def test_registration_distinguishes_omitted_empty_and_explicit_region(self):
        source = Mock()
        source.admin_json.return_value = Mock(status=200, json=lambda: "target-arn")
        for region in (None, "", "eu-west-2"):
            with self.subTest(region=region):
                register(source, "bucket", Mock(), region)
                payload = source.admin_json.call_args.kwargs["payload"]
                if region is None:
                    self.assertNotIn("region", payload)
                else:
                    self.assertEqual(payload["region"], region)

    def test_reload_rejects_rewritten_identity_and_requires_heartbeat(self):
        source = Mock()
        target = {"arn": "target-arn", "region": "", "isOnline": True}
        source.admin_json.return_value = Mock(status=200, json=lambda: [target])
        self.assertFalse(target_online(source, "bucket", "target-arn", None))
        target["lastOnline"] = "2026-01-01T00:00:00Z"
        self.assertTrue(target_online(source, "bucket", "target-arn", None))
        for arn, region in (("other", ""), ("target-arn", "us-east-1")):
            with self.assertRaisesRegex(AssertionError, "changed"):
                target_online(source, "bucket", arn, region)

    @unittest.skipUnless(os.environ.get("RUSTFS_BIN"), "set RUSTFS_BIN to run three local RustFS servers")
    def test_source_restart(self):
        exercise(Path(os.environ["RUSTFS_BIN"]))
