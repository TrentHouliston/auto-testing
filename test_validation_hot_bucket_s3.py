"""Offline tests for the S3 workload and inventory in rustfs/rustfs#10810."""

import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from scripts.validation_scanner_usage import hot_bucket_s3 as fixture
from scripts.validation_scanner_usage.client import ProbeError


class FakeS3:
    def __init__(self):
        self.data = {}
        self.pages = []
        self.deletes = []
        self.close = Mock()

    def create_bucket(self, Bucket):
        if Bucket in self.data:
            raise RuntimeError("untrusted server message")
        self.data[Bucket] = {}
        return {"ResponseMetadata": {"HTTPStatusCode": 200}}

    def put_object(self, Bucket, Key, Body):
        self.data[Bucket][Key] = len(Body)
        return {}

    def list_objects_v2(self, Bucket, MaxKeys, Prefix="", ContinuationToken="0"):
        self.pages.append((Bucket, ContinuationToken))
        start = int(ContinuationToken)
        keys = sorted(k for k in self.data[Bucket] if k.startswith(Prefix))
        end = start + min(257, MaxKeys)
        page = {"Contents": [{"Key": key, "Size": self.data[Bucket][key]} for key in keys[start:end]],
                "IsTruncated": end < len(keys)}
        if page["IsTruncated"]:
            page["NextContinuationToken"] = str(end)
        return page

    def delete_objects(self, Bucket, Delete):
        self.deletes.append(Bucket)
        for row in Delete["Objects"]:
            del self.data[Bucket][row["Key"]]
        return {}

    def delete_bucket(self, Bucket):
        if self.data[Bucket]:
            raise RuntimeError("bucket not empty")
        del self.data[Bucket]
        return {}


ENDPOINT = "http://127.0.0.1:9000"


class HotBucketStoreTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.s3 = FakeS3()
        factory = patch.object(fixture, "_s3_client", return_value=self.s3)
        self.factory = factory.start()
        self.addCleanup(factory.stop)
        self.store = fixture.HotBucketStore(ENDPOINT, "us-east-1", 4, self.root)

    def manifest(self):
        return json.loads((self.root / "owned-buckets.json").read_text())

    def test_multiple_shards_restart_append_inventory_and_cleanup(self):
        store = self.store
        store.create()
        self.assertEqual(set(self.manifest()["buckets"]), {store.hot, store.cold})
        store.seed(1025, 13)
        prefixes = {key.rsplit("/", 1)[0] for key in self.s3.data[store.hot]}
        self.assertEqual(len(prefixes), 2)
        restarted = FakeS3()
        restarted.data = self.s3.data
        self.factory.return_value = restarted
        store.reconnect("http://127.0.0.1:9001")
        self.s3.close.assert_called_once_with()
        self.factory.assert_called_with("http://127.0.0.1:9001", "us-east-1", 4, None)
        for i in range(3):
            store.append(i, 13)
        self.assertEqual(prefixes, {key.rsplit("/", 1)[0] for key in restarted.data[store.hot]})
        self.assertEqual(store.verify(1025, 3, 13),
                         {"hot": {"count": 1028, "size": 13364}, "cold": {"count": 1, "size": 13}})
        self.assertIn((store.hot, "771"), restarted.pages)
        store.cleanup()
        self.assertEqual(restarted.deletes.count(store.hot), 4)
        self.assertEqual(restarted.data, {})
        self.assertEqual(self.manifest()["buckets"], [])
        store.cleanup()

    def test_seed_failure_stops_workers_and_allows_cleanup(self):
        store = self.store
        store.create()
        real_put = self.s3.put_object

        def fail_hot(**kwargs):
            if kwargs["Bucket"] == store.hot:
                raise TimeoutError("untrusted server message")
            return real_put(**kwargs)

        with patch.object(self.s3, "put_object", side_effect=fail_hot) as put:
            with self.assertRaisesRegex(ProbeError, "put_object") as failure:
                store.seed(1_320_000, 1)
            self.assertNotIn("untrusted", str(failure.exception))
            self.assertLessEqual(put.call_count, 1 + store.workers)
        store.cleanup()
        self.assertEqual(self.s3.data, {})

    def test_inventory_rejects_key_size_and_count_drift(self):
        store = self.store
        store.create()
        store.seed(1, 7)
        store.append(0, 7)
        with self.assertRaises(ValueError):
            store.append(0, 7)
        with self.assertRaises(ValueError):
            store.append(2, 7)
        for bucket in (store.hot, store.cold):
            original = self.s3.data[bucket].copy()
            first = min(original)
            for change in ("missing", "replaced", "extra", "wrong-size"):
                with self.subTest(bucket=bucket, change=change):
                    rows = self.s3.data[bucket] = original.copy()
                    if change in ("missing", "replaced"):
                        del rows[first]
                    if change in ("replaced", "extra"):
                        rows["unexpected"] = 7
                    if change == "wrong-size":
                        rows[first] = 8
                    with self.assertRaises(ProbeError) as failure:
                        store.verify(1, 1, 7)
                    self.assertEqual(failure.exception.verdict, "FAIL")
            self.s3.data[bucket] = original
        store.cleanup()

    def test_malformed_page_and_missing_continuation_fail_closed(self):
        store = self.store
        store.create()
        store.seed(1, 1)
        row = {"Key": next(iter(self.s3.data[store.hot])), "Size": 1}
        for page in ({}, {"Contents": [row], "IsTruncated": True},
                     {"Contents": [], "IsTruncated": True, "NextContinuationToken": "1"},
                     {"Contents": [dict(row, Size=True)], "IsTruncated": False}):
            with self.subTest(page=page), patch.object(self.s3, "list_objects_v2", return_value=page):
                with self.assertRaises(ProbeError):
                    store.verify(1, 0, 1)
        store.cleanup()

    def test_never_clean_up_an_unconfirmed_bucket(self):
        store = self.store
        self.s3.data[store.cold] = {"existing": 9}
        with self.assertRaises(ProbeError):
            store.create()
        self.assertEqual(self.manifest()["unconfirmed_creates"], [store.cold])
        with self.assertRaises(ProbeError) as failure:
            store.cleanup()
        self.assertEqual(failure.exception.cleanup_status, "FAIL")
        self.assertEqual(self.s3.data, {store.cold: {"existing": 9}})
        self.assertEqual(self.manifest()["buckets"], [])

    def test_lost_create_acknowledgement_is_recorded_without_deletion(self):
        store = self.store

        def no_receipt(Bucket):
            self.s3.data[Bucket] = {}
            return {}

        with patch.object(self.s3, "create_bucket", side_effect=no_receipt):
            with self.assertRaisesRegex(ProbeError, "confirm ownership"):
                store.create()
        with self.assertRaisesRegex(ProbeError, "Unconfirmed"):
            store.cleanup()
        self.assertEqual(self.manifest()["unconfirmed_creates"], [store.hot])
        self.assertIn(store.hot, self.s3.data)

    def test_partial_delete_failure_retains_only_the_failed_bucket(self):
        store = self.store
        store.create()
        store.seed(2, 1)
        delete = self.s3.delete_objects

        def fail_hot(**kwargs):
            if kwargs["Bucket"] == store.hot:
                return {"Errors": [{"Code": "AccessDenied"}]}
            return delete(**kwargs)

        with patch.object(self.s3, "delete_objects", side_effect=fail_hot):
            with self.assertRaisesRegex(ProbeError, "per-key"):
                store.cleanup()
        self.assertEqual(self.manifest()["buckets"], [store.hot])
        store.cleanup()
        self.assertEqual(self.s3.data, {})

    def test_foreign_key_survives_cleanup(self):
        store = self.store
        store.create()
        store.seed(1, 0)
        self.s3.data[store.hot]["foreign"] = 3
        with self.assertRaises(ProbeError):
            store.cleanup()
        self.assertEqual(self.s3.data, {store.hot: {"foreign": 3}})


class ClientConfigTests(unittest.TestCase):
    def test_explicit_credentials_path_style_and_bounded_requests(self):
        sdk = Mock()
        modules = {"boto3": sdk, "botocore": SimpleNamespace(), "botocore.config": SimpleNamespace(Config=dict)}
        env = {"RUSTFS_ACCESS_KEY": "fixture-access", "RUSTFS_SECRET_KEY": "fixture-secret",
               "AWS_SESSION_TOKEN": "fixture-session"}
        with patch.dict(sys.modules, modules), patch.dict(os.environ, env, clear=True):
            fixture._s3_client(ENDPOINT, "us-east-1", 12)
        options = sdk.client.call_args.kwargs
        self.assertEqual(options["endpoint_url"], ENDPOINT)
        self.assertEqual(options["aws_session_token"], env["AWS_SESSION_TOKEN"])
        self.assertEqual(options["aws_secret_access_key"], env["RUSTFS_SECRET_KEY"])
        config = options["config"]
        self.assertEqual(config["s3"]["addressing_style"], "path")
        self.assertEqual(config["max_pool_connections"], 12)
        self.assertEqual(config["retries"]["total_max_attempts"], 1)
        self.assertGreater(config["connect_timeout"], 0)
        self.assertGreater(config["read_timeout"], 0)

    def test_invalid_endpoint_missing_credentials_or_missing_sdk(self):
        with self.assertRaises(ValueError):
            fixture._s3_client("http://user:secret@example.invalid", "us-east-1", 1)
        with patch.dict(os.environ, {}, clear=True), self.assertRaisesRegex(ProbeError, "credentials"):
            fixture._s3_client(ENDPOINT, "us-east-1", 1)
        env = {"AWS_ACCESS_KEY_ID": "fixture-access", "AWS_SECRET_ACCESS_KEY": "fixture-secret"}
        with patch.dict(os.environ, env, clear=True), patch.dict(sys.modules, {"boto3": None}):
            with self.assertRaisesRegex(ProbeError, "boto3"):
                fixture._s3_client(ENDPOINT, "us-east-1", 1)


if __name__ == "__main__":
    unittest.main()
