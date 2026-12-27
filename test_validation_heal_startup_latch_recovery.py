import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.validation_heal.startup_latch_recovery import (
    verify_audit_kms_and_cutover_fence_recovery,
    verify_mrf_guarded_manifest_unknown_recovery,
    verify_replication_startup_resync_and_force_delete,
    verify_root_heal_startup_recovery,
    verify_scanner_dirty_journal_and_cleanup_pending,
)


class StartupLatchRecoveryValidationTests(unittest.TestCase):
    def test_bug1_guarded_manifest_unknown_passes_with_owner_rotation_and_fencing(self):
        result = verify_mrf_guarded_manifest_unknown_recovery(
            events=[{"target": "rustfs::heal::mrf", "state": "guarded_publication_unknown"}],
            summary_samples=[
                {"pid": 4100, "checkpointReadable": True, "checkpointOwner": "owner-a"},
                {"pid": 4100, "checkpointReadable": False, "checkpointOwner": "owner-a"},
                {"pid": 4100, "checkpointReadable": True, "checkpointOwner": "owner-b"},
            ],
            deferred_cas_outcomes=["mismatch", "mismatch"],
        )
        self.assertTrue(result["rotatedOwner"])
        self.assertEqual(result["fencedDeferredCasCount"], 2)

    def test_bug1_rejects_permanent_latch_or_unrotated_owner_or_late_cas_win(self):
        with self.assertRaisesRegex(ValueError, "permanently unreadable"):
            verify_mrf_guarded_manifest_unknown_recovery(
                events=[{"target": "rustfs::heal::mrf", "state": "guarded_publication_unknown"}],
                summary_samples=[
                    {"pid": 4100, "checkpointReadable": True, "checkpointOwner": "owner-a"},
                    {"pid": 4100, "checkpointReadable": False, "checkpointOwner": "owner-a"},
                    {"pid": 4100, "checkpointReadable": False, "checkpointOwner": "owner-a"},
                ],
                deferred_cas_outcomes=["mismatch"],
            )
        with self.assertRaisesRegex(ValueError, "fence broken"):
            verify_mrf_guarded_manifest_unknown_recovery(
                events=[{"target": "rustfs::heal::mrf", "state": "guarded_publication_unknown"}],
                summary_samples=[
                    {"pid": 4100, "checkpointReadable": True, "checkpointOwner": "owner-a"},
                    {"pid": 4100, "checkpointReadable": False, "checkpointOwner": "owner-a"},
                    {"pid": 4100, "checkpointReadable": True, "checkpointOwner": "owner-b"},
                ],
                deferred_cas_outcomes=["updated"],
            )

    def test_bug3_root_heal_recovery_passes_and_rejects_restart_or_unrecovered(self):
        result = verify_root_heal_startup_recovery(
            events=[
                {"state": "root_recovery_deferred"},
                {"state": "root_recovery_recovered"},
            ],
            task_observations=[{"taskId": "root-1", "status": "completed"}],
            pid_samples=[4200, 4200],
        )
        self.assertEqual(result["sameProcessPid"], 4200)

        with self.assertRaisesRegex(ValueError, "never retried and recovered"):
            verify_root_heal_startup_recovery(
                events=[{"state": "root_recovery_deferred"}],
                task_observations=[],
                pid_samples=[4200, 4200],
            )

    def test_bugs_4_and_5_replication_resync_and_force_delete_recovery(self):
        result = verify_replication_startup_resync_and_force_delete(
            reconcile_events=[{"result": "ok", "recovered": True}],
            resync_bucket_states={
                "healthy-bucket": {"recovered": True},
                "transient-bucket": {"recovered": True},
            },
            force_delete_events=[{"attempts": 2, "replayed": 1}],
            remote_orphan_present=False,
        )
        self.assertEqual(result["recoveredBuckets"], 2)
        self.assertEqual(result["forceDeleteReplayed"], 1)

        with self.assertRaisesRegex(ValueError, "remained unrecovered"):
            verify_replication_startup_resync_and_force_delete(
                reconcile_events=[{"result": "ok"}],
                resync_bucket_states={
                    "healthy-bucket": {"recovered": True},
                    "transient-bucket": {"recovered": False},
                },
                force_delete_events=[{"replayed": 1}],
                remote_orphan_present=False,
            )

        with self.assertRaisesRegex(ValueError, "abandoned"):
            verify_replication_startup_resync_and_force_delete(
                reconcile_events=[{"result": "ok"}],
                resync_bucket_states={
                    "healthy-bucket": {"recovered": True},
                    "transient-bucket": {"recovered": True},
                },
                force_delete_events=[{"replayed": 0}],
                remote_orphan_present=True,
            )

    def test_bugs_6_and_7_scanner_dirty_journal_and_cleanup_pending(self):
        result = verify_scanner_dirty_journal_and_cleanup_pending(
            journal_events=[
                {"state": "read_failed_deferred"},
                {"state": "replay_recovered"},
            ],
            recovered_journal_record={
                "owner": "node-a",
                "replay": {
                    "entries": [
                        {"bucket": "persisted-bucket"},
                        {"bucket": "live-bucket"},
                    ]
                },
            },
            scanner_status_samples=[{"state": "healthy"}],
            cleanup_marker_present_after_startup=False,
        )
        self.assertEqual(result["preservedDirtyBuckets"], ["live-bucket", "persisted-bucket"])

        with self.assertRaisesRegex(ValueError, "replay=null"):
            verify_scanner_dirty_journal_and_cleanup_pending(
                journal_events=[
                    {"state": "read_failed_deferred"},
                    {"state": "replay_recovered"},
                ],
                recovered_journal_record={"owner": "node-a", "replay": None},
                scanner_status_samples=[{"state": "healthy"}],
                cleanup_marker_present_after_startup=False,
            )

        with self.assertRaisesRegex(ValueError, "cleanup-pending"):
            verify_scanner_dirty_journal_and_cleanup_pending(
                journal_events=[
                    {"state": "read_failed_deferred"},
                    {"state": "replay_recovered"},
                ],
                recovered_journal_record={
                    "owner": "node-a",
                    "replay": {"entries": [{"bucket": "a"}, {"bucket": "b"}]},
                },
                scanner_status_samples=[{"state": "cleanup-pending"}],
                cleanup_marker_present_after_startup=True,
            )

    def test_bugs_8_and_9_audit_kms_and_cutover_fence(self):
        result = verify_audit_kms_and_cutover_fence_recovery(
            audit_events=[{"state": "start_failed"}, {"state": "recovered"}],
            kms_events=[{"state": "load_failed"}, {"state": "persisted_config_recovered"}],
            cutover_probe={
                "fenceArmedDuringTransientReadError": True,
                "crossGenerationWriteBlocked": True,
                "recoveredFenceMatchesPendingCommit": True,
            },
        )
        self.assertTrue(result["cutoverFenceFailClosedVerified"])

        with self.assertRaisesRegex(ValueError, "split-brain risk"):
            verify_audit_kms_and_cutover_fence_recovery(
                audit_events=[{"state": "start_failed"}, {"state": "recovered"}],
                kms_events=[{"state": "load_failed"}, {"state": "persisted_config_recovered"}],
                cutover_probe={
                    "fenceArmedDuringTransientReadError": False,
                    "crossGenerationWriteBlocked": False,
                    "recoveredFenceMatchesPendingCommit": False,
                },
            )


if __name__ == "__main__":
    unittest.main()
