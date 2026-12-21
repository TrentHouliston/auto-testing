"""Acceptance and rejection paths for the unversioned Rebalance delete case."""

from contextlib import nullcontext
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock

from botocore.exceptions import ClientError

from scripts.validation_pool import upgrade_expansion as upgrade, upgrade_rebalance_deletes as case
from scripts.validation_pool.expansion_gate import BUCKET, PoolSpec
from scripts.validation_pool.upgrade_integrity import Ledger, Object


def error(code, status):
    return ClientError({"Error": {"Code": code}, "ResponseMetadata": {"HTTPStatusCode": status}}, "S3")


def state(source):
    return {"id": "run", "pools": [
        {"id": 0, "status": source, "used": 0.4, "cleanupWarnings": {"count": 0}, "progress": {"objects": 1}},
        {"id": 1, "status": "None", "used": 0.1, "cleanupWarnings": {"count": 0}},
    ]}


class UnversionedDeleteTests(unittest.TestCase):
    def test_move_requires_per_key_fencing_and_retries_after_completion(self):
        self.assertIn(case.CASE, upgrade.FULL_CASES)
        self.assertEqual(upgrade.CASES[case.CASE], ("cold", "hot", "deletes"))
        cluster, s3 = Mock(), Mock()
        ledger = Ledger(plain={BUCKET: {}})
        cluster.s3.return_value = nullcontext(s3)
        cluster.admin.return_value = 200, {"id": "run"}
        cluster.admin_ok.side_effect = [state("Started")] * 3 + [state("Completed")]
        s3.get_bucket_versioning.return_value = {}
        data = {}

        def put(Key, Body, **_):
            group = roots[0 if cluster.admin.call_count == 0 else 1]
            for _, path in group:
                directory = path / BUCKET / Key
                directory.mkdir(parents=True)
                (directory / "xl.meta").touch()
            data[Key] = Body

        def get(Key, **_):
            if Key not in data:
                raise error("NoSuchKey", 404)
            return {"Body": BytesIO(data[Key])}

        def batch(Delete, **_):
            self.assertEqual(Delete, {"Objects": [{"Key": key} for key in case.BATCH_KEYS], "Quiet": False})
            active = s3.delete_objects.call_count == 1
            if not active:
                self.assertEqual(cluster.admin_ok.call_count, 4)
            deleted = [case.MISSING, case.TARGET] if active else case.BATCH_KEYS
            for key in deleted:
                data.pop(key, None)
            errors = [{"Key": key, "Code": "SlowDown"} for key in (case.BATCH, case.SOURCE)] if active else []
            return {"ResponseMetadata": {"HTTPStatusCode": 200},
                    "Deleted": [{"Key": key} for key in deleted], "Errors": errors}

        def single(Key, **_):
            self.assertEqual(Key, case.SINGLE)
            if s3.delete_object.call_count == 1:
                raise error("SlowDown", 503)
            del data[Key]
            return {"ResponseMetadata": {"HTTPStatusCode": 204}}

        s3.put_object.side_effect = put
        s3.get_object.side_effect = get
        s3.head_object.side_effect = error("NoSuchKey", 404)
        s3.delete_objects.side_effect = batch
        s3.delete_object.side_effect = single
        s3.list_objects_v2.side_effect = lambda **_: {"IsTruncated": False, "Contents": [{"Key": k} for k in sorted(data)]}
        s3.get_paginator.return_value.paginate.return_value = [{}]
        with TemporaryDirectory() as directory:
            cluster.evidence = Path(directory)
            roots = [[(name, Path(directory) / name)] for name in ("original", "added")]
            cluster.disk_roots.return_value = roots
            allocations = [(node, PoolSpec(1, 1, 0)) for node in (1, 2)]
            case.seed_source(s3, ledger)
            phases = {}
            self.assertEqual(upgrade.move(cluster, (1, 2), (2,), "deletes", ledger, 0, phases, allocations), "run")
            evidence = json.loads((cluster.evidence / f"{case.CASE}.json").read_text())
        self.assertTrue(phases["rebalanced"]["pass"], phases)
        self.assertEqual(evidence["active"]["metadataSlotsByPool"][case.BATCH], [1, 1])
        self.assertEqual(evidence["active"]["get"], evidence["beforeRetry"]["get"])
        self.assertEqual(evidence["retry"]["get"], dict.fromkeys(case.KEYS))
        self.assertEqual(ledger.absent[BUCKET], list(case.KEYS))
        # A stale GET after restart must fail even if HEAD and LIST still report absence.
        data[case.SINGLE] = b"v1"
        with self.assertRaisesRegex(AssertionError, "a deleted object is visible"):
            ledger.verify_endpoint(s3)

    def test_rejects_partial_or_moved_source_even_during_active_rebalance(self):
        with TemporaryDirectory() as directory:
            roots = [[(str(slot), Path(directory) / str(pool) / str(slot)) for slot in range(2)] for pool in range(2)]
            expected = {case.SINGLE: ("started", "none")}
            for group in roots:
                for _, root in group:
                    target = root / BUCKET / case.SINGLE
                    target.mkdir(parents=True)
                    (target / "xl.meta").touch()
            for _, source in roots[0]:
                (source / BUCKET / case.SINGLE / "xl.meta").unlink()
                with self.assertRaisesRegex(AssertionError, "expected one full set"):
                    case.check_placement(roots, 2, state("Started"), "run", expected, {})

    def test_batch_rejects_false_success_missing_duplicate_and_unrelated_errors(self):
        errors = [(case.BATCH, "SlowDown"), (case.SOURCE, "SlowDown")]
        deleted = [case.MISSING, case.TARGET]
        for successes, failures in (
            (sorted(case.BATCH_KEYS), []),
            (deleted, errors[:1]),
            (deleted, errors + errors[:1]),
            (deleted, [(case.BATCH, "AccessDenied"), errors[1]]),
            ([case.MISSING], errors + [(case.TARGET, "SlowDown")]),
        ):
            receipt = {"batch": {"status": 200, "deleted": successes, "errors": failures},
                       "single": {"status": 503, "code": "SlowDown"}}
            with self.subTest(receipt=receipt), self.assertRaisesRegex(AssertionError, "DeleteObjects"):
                case.check_receipts(receipt, active=True)

    def test_single_rejects_unrelated_503_and_success_during_rebalance(self):
        for status, code in ((503, "ServiceUnavailable"), (204, None)):
            receipt = {"batch": {"status": 200, "deleted": [case.MISSING, case.TARGET],
                                 "errors": [(case.BATCH, "SlowDown"), (case.SOURCE, "SlowDown")]},
                       "single": {"status": status, "code": code}}
            with self.subTest(status=status), self.assertRaisesRegex(AssertionError, "DeleteObject result"):
                case.check_receipts(receipt, active=True)

    def test_list_must_be_complete_and_empty_after_retry(self):
        s3 = Mock()
        s3.get_object.side_effect = error("NoSuchKey", 404)
        for listing in ({"IsTruncated": True}, {"IsTruncated": False, "Contents": [{"Key": case.SINGLE}]}):
            s3.list_objects_v2.return_value = listing
            with self.subTest(listing=listing), self.assertRaisesRegex(AssertionError, "Unexpected unversioned listing"):
                case.view(s3, {}, {})

    def test_stale_body_fails_even_with_unchanged_list_and_size(self):
        for key in (case.BATCH, case.SINGLE):
            s3 = Mock()
            s3.get_object.side_effect = lambda Key, **_: {"Body": BytesIO(b"v1" if Key == key else b"v2")}
            s3.list_objects_v2.return_value = {"IsTruncated": False, "Contents": [{"Key": k} for k in sorted(case.KEYS)]}
            with self.subTest(key=key), self.assertRaisesRegex(AssertionError, "Unexpected contents"):
                case.view(s3, dict.fromkeys(case.KEYS, Object.from_bytes(b"v2")), {})
