from http.client import RemoteDisconnected
import os
from pathlib import Path
import unittest
from unittest.mock import Mock

from scripts.multi_cluster_replication_chaos import HttpResponse, SigV4Client
from scripts.s3_replication_replay import DST, KEY, check_trace, check_versions, exercise, lost_reply


class ReplicationReplayTests(unittest.TestCase):
    def test_only_the_first_committed_reply_is_lost(self):
        target = Mock()
        target.request.side_effect = [
            HttpResponse(503, {}, b""),
            HttpResponse(200, {"x-amz-version-id": "first"}, b""),
            HttpResponse(200, {"x-amz-version-id": "duplicate"}, b""),
            HttpResponse(204, {}, b""),
        ]
        with lost_reply(target) as (endpoint, puts, deletes):
            client = SigV4Client(endpoint, "local", "test")
            path = f"/{DST}/{KEY}"
            self.assertEqual(client.request("PUT", path).status, 503)
            with self.assertRaises(RemoteDisconnected):
                client.request("PUT", path, query="versionId=source", body=b"bytes", headers={"x-amz-meta-id": "id"})
            target.request.assert_called_with("PUT", path, query="", body=b"bytes", headers={"x-amz-meta-id": "id"})
            self.assertEqual(client.request("PUT", path).status, 200)
            client.delete_object(DST, KEY, version_id="source")
        self.assertEqual(puts, ["first", "duplicate"])
        self.assertEqual(deletes, ["source"])
        with self.assertRaisesRegex(AssertionError, "one committed PUT"):
            check_trace(puts, ["first"], "first")

    def test_delete_retries_may_only_name_the_committed_replica(self):
        check_trace(["first"], ["first", "first"], "first")
        for deletes in ([], ["source"], ["first", "source"], ["seed", "first"]):
            with self.subTest(deletes=deletes), self.assertRaisesRegex(AssertionError, "only for first"):
                check_trace(["first"], deletes, "first")

    def test_matching_count_does_not_prove_the_right_version_survived(self):
        target = Mock()
        target.list_object_versions.return_value = {"versions": [{"version_id": "replica"}], "delete_markers": []}
        with self.assertRaises(AssertionError):
            check_versions(target, ["seed"])

    @unittest.skipUnless(os.environ.get("RUSTFS_BIN"), "set RUSTFS_BIN to run two local RustFS servers")
    def test_lost_reply_on_versioned_target(self):
        exercise(Path(os.environ["RUSTFS_BIN"]))
