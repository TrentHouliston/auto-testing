"""Contract tests for the isolated legacy-origin return drain."""

from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess
import unittest
from unittest.mock import MagicMock, Mock, patch
from uuid import uuid4

from scripts.validation_pool import upgrade_expansion as upgrade, upgrade_origin as origin
from scripts.validation_pool import upgrade_origin_checkpoints as checkpoints
from scripts.validation_pool.expansion_gate import BUCKET, PoolSpec
from scripts.validation_pool.pool_status import PoolStatusError
from scripts.validation_pool.upgrade_integrity import Ledger, Object

EXAMPLE = Path(__file__).resolve().parents[3] / "examples/beta11-to-main-nightly.json"
PROFILE = PoolSpec(nodes=4, drives=2, parity=4)
KEY = "before/000"


def completed():
    return {"id": 1, "cmdline": "pool1", "status": "complete", "poolStatus": "decommissioned",
            "decommissionInfo": {"complete": True, "failed": False, "queued": False, "canceled": False,
                                 "objectsDecommissioned": 1, "bytesDecommissioned": origin.MIN_BYTES,
                                 "objectsDecommissionedFailed": 0, "bytesDecommissionedFailed": 0}}


def released():
    return {"version": 3, "sourcePoolIndex": 1, "complete": True, "released": True,
            "metadataCommittedDataBytes": 16, "terminalCommittedDataBytes": 16,
            "metadataConsumedPhysicalBytes": 32, "terminalConsumedPhysicalBytes": 32,
            "returnedObjects": 1, "returnedBytes": origin.MIN_BYTES,
            "committedDataBytes": 0, "consumedTargetPhysicalBytes": 0, "inflightTargetPhysicalBytes": 0,
            "pendingTargetPhysicalBytes": 0,
            "targets": [{"poolIndex": 0, "data": 4, "parity": 4, "consumedPhysicalBytes": 0,
                         "pendingPhysicalBytes": 0, "inflightPhysicalBytes": 0, "temporaryMutations": 0,
                         "pendingMutation": False}]}


class LegacyOriginReturnTests(unittest.TestCase):
    def test_isolated_case_requires_one_original_and_one_new_pool(self):
        self.assertNotIn(origin.ORIGIN_CASE, upgrade.FULL_CASES)
        self.assertEqual(list(upgrade.follow_up_contexts(origin.ORIGIN_CASE)), [])
        plan = upgrade.Plan.load(EXAMPLE, [origin.ORIGIN_CASE])
        self.assertEqual(plan.cases, (origin.ORIGIN_CASE,))
        self.assertEqual(upgrade.CASES[origin.ORIGIN_CASE], ("cold", "cold", "complete"))
        with TemporaryDirectory() as directory:
            path = Path(directory) / "plan.json"
            spec = json.loads(EXAMPLE.read_text())
            spec["pools"].append(spec["pools"][0])
            path.write_text(json.dumps(spec))
            with self.assertRaisesRegex(AssertionError, "exactly two"):
                upgrade.Plan.load(path, [origin.ORIGIN_CASE])

    @patch.object(origin, "read_proof")
    def test_requires_a_reader_built_from_target_commit(self, read):
        with self.assertRaises(AssertionError):
            origin.check_reader(None, "a" * 40)
        read.return_value = {"commit": "b" * 40}
        with self.assertRaises(AssertionError):
            origin.check_reader(EXAMPLE, "a" * 40)
        self.assertEqual(origin.check_reader(EXAMPLE, "b" * 40)["commit"], "b" * 40)

    @patch.object(origin, "create_fixture_bucket")
    def test_only_tagged_ordinary_puts_are_seeded(self, create):
        s3 = Mock()
        ledger = origin.seed_origins(s3, 1, 1024, {}, node=1)
        self.assertEqual(list(ledger.plain[BUCKET]), [KEY])
        self.assertEqual(ledger.plain[BUCKET][KEY].size, origin.MIN_BYTES)
        self.assertEqual(s3.put_object.call_args.kwargs["Tagging"], "fixture=retained")
        s3.create_multipart_upload.assert_not_called()

    def test_every_counter_must_explicitly_pass(self):
        origin.verify_capacity(released(), PROFILE, 1, origin.MIN_BYTES)
        for in_target in (True, False):
            document = released()
            row = document["targets"][0] if in_target else document
            for field in row:
                for replacement in (None, False, 1):
                    bad = deepcopy(document)
                    target = bad["targets"][0] if in_target else bad
                    if replacement is None:
                        del target[field]
                    elif type(row[field]) is type(replacement) and row[field] == replacement:
                        continue
                    else:
                        target[field] = replacement
                    with self.subTest(field=field, value=replacement), self.assertRaises(AssertionError):
                        origin.verify_capacity(bad, PROFILE, 1, origin.MIN_BYTES)

    def test_terminal_success_cannot_hide_failed_missing_or_unresolved_movement(self):
        self.assertTrue(origin.drain_complete(completed(), 1, origin.MIN_BYTES))
        for field, value in (("objectsDecommissionedFailed", 1), ("bytesDecommissionedFailed", 1),
                             ("unresolvedEntries", [{}]), ("objectsDecommissionedFailed", None),
                             ("bytesDecommissionedFailed", None), ("bytesDecommissioned", 3)):
            report = completed()
            if value is None:
                del report["decommissionInfo"][field]
            else:
                report["decommissionInfo"][field] = value
            with self.subTest(field=field), self.assertRaises((AssertionError, PoolStatusError)):
                origin.drain_complete(report, 1, origin.MIN_BYTES)

    @patch.object(origin, "read_proof")
    def test_exact_revision_different_directories_and_asymmetric_size_markers(self, read):
        saved = Mock(moved=(KEY,))
        saved.metadata_paths.return_value = list(range(PROFILE.stripe_width))
        records = {KEY: Object.from_bytes(b"legacy")}
        data_dir = str(uuid4())
        moved_dir = str(uuid4())
        saved.data_dir.side_effect = lambda index, key: (data_dir, moved_dir)[index]
        copies = [
            {"dataDir": moved_dir if index else data_dir, "logicalBodyRevision": data_dir if index else None,
             "actualSizePresent": bool(index), "moved": bool(index), "size": 6, "shardIndex": slot + 1,
             "distribution": list(range(1, 9)), "data": 4, "parity": 4}
            for index in (0, 1) for slot in range(PROFILE.stripe_width)
        ]

        def verify(rows):
            read.side_effect = rows
            origin.verify_lineage("reader", saved, records, (PROFILE, PROFILE))

        verify(copies)
        swapped = deepcopy(copies)
        swapped[0], swapped[1] = swapped[1], swapped[0]
        with self.assertRaises(AssertionError):
            verify(swapped)
        for slot, field, value in ((0, "actualSizePresent", True), (-1, "actualSizePresent", False),
                                   (-1, "moved", False), (-1, "dataDir", data_dir),
                                   (-1, "logicalBodyRevision", str(uuid4())), (-1, "shardIndex", 1)):
            changed = deepcopy(copies)
            changed[slot][field] = value
            with self.subTest(field=field), self.assertRaises(AssertionError):
                verify(changed)

    def exercise_return(self, evidence, *, failure=False):
        cluster = MagicMock(evidence=evidence, sandbox=evidence)
        nodes = tuple(range(1, 9))
        cluster.admin.return_value = (200, {})
        reports = [completed() for _ in nodes]
        if failure:
            reports[-1]["decommissionInfo"]["objectsDecommissionedFailed"] = 1
        cluster.admin_ok.side_effect = reports
        ledger = Mock(spec=Ledger, plain={BUCKET: {
            KEY: Object(origin.MIN_BYTES, "hash", "range"), "added/2": Object.from_bytes(b"new"),
        }})
        saved = Mock(moved=(KEY,))
        saved.verify_overlap.return_value = {"currentOverlapKeys": 1}
        saved.verify_retired.return_value = {"currentOverlapKeys": 0}
        phases = {"rebalanced": {"pass": True}}
        with (
            patch.object(origin, "snapshot", return_value=saved),
            patch.object(origin, "verify_lineage"),
            patch.object(origin, "wait_fixture_write_quorum"),
            patch.object(checkpoints, "capture"),
            patch.object(checkpoints, "read_capacity", return_value=released()) as read,
            patch.object(origin.pool, "geometry"),
        ):
            args = (cluster, nodes, nodes[:4], ((1, PROFILE), (5, PROFILE)), ("pool0", "pool1"),
                    ledger, 1, phases, "reader", lambda: "operation")
            if failure:
                with self.assertRaises(PoolStatusError):
                    origin.run_return(*args)
                cluster.stage.assert_not_called()
                read.assert_not_called()
                saved.verify_retired.assert_not_called()
            else:
                result = origin.run_return(*args)
                self.assertEqual(result, {"rebalanceId": "operation", "nodeCount": 4, "poolCount": 1})
                cluster.stage.assert_called_once_with(nodes[:4], "pool0", 8, 4)
                read.assert_called_once()
                saved.verify_retired.assert_called_once()
                self.assertTrue(phases["origin-capacity"]["pass"])
                self.assertIn("after-retirement/new-write", ledger.plain[BUCKET])
                self.assertEqual([call.args[1] for call in ledger.checkpoint.call_args_list],
                                 [nodes, nodes, nodes, nodes[:4], nodes[:4]])
            saved.restore_moved.assert_called_once()
            saved.verify_overlap.assert_called_once()
            cluster.admin.assert_called_once_with(1, "POST", "/pools/decommission?pool=1&by-id=true")
            self.assertEqual([call.args[0] for call in cluster.admin_ok.call_args_list], list(nodes))

    def test_restart_with_only_original_pool_after_clean_return(self):
        with TemporaryDirectory() as directory:
            self.exercise_return(Path(directory))

    def test_last_peer_failure_prevents_retirement(self):
        with TemporaryDirectory() as directory:
            self.exercise_return(Path(directory), failure=True)

    @patch.object(checkpoints, "read_heads", return_value=(b"a", b"b"))
    @patch.object(checkpoints, "ordered_roots", return_value=(0, 1))
    @patch.object(checkpoints.subprocess, "run")
    def test_nonmatching_snapshots_cannot_mask_a_failed_or_missing_checkpoint(self, run, roots, heads):
        def inspect(*results):
            run.side_effect = [subprocess.CompletedProcess([], code, json.dumps(result)) for code, result in results]
            return checkpoints.read_capacity("reader", ((0,), (1,)), 1, origin.MIN_BYTES, [(b"a", b"b")] * len(results))

        passed = (0, released())
        unmatched = (3, None)
        self.assertEqual(inspect(unmatched, passed, passed), released())
        for sequence in ((), (unmatched,), ((1, None), passed), (passed, (1, None)),
                         (passed, (0, released() | {"committedDataBytes": 1}))):
            with self.assertRaises(AssertionError):
                inspect(*sequence)
