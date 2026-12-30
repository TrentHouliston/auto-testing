"""Regression tests for rustfs/rustfs#10949 MRF startup checkpoint retry."""

import unittest

from scripts.validation_heal import mrf_startup_retry as suite


class MrfStartupCheckpointRetry10949Tests(unittest.TestCase):
    def sample_fixture(self):
        events = [
            {
                "target": "rustfs::heal::mrf",
                "level": "WARN",
                "message": "MRF committed replay checkpoint could not be inspected",
                "error": "MRF checkpoint storage is unavailable: disk read timeout",
            },
            {
                "target": "rustfs::heal::mrf",
                "level": "INFO",
                "message": "MRF committed replay checkpoint recovered after startup retry",
                "attempts": 2,
                "replayed": 1,
            },
        ]
        summaries = [
            {"pid": 4242, "checkpointReadable": False, "checkpointSequence": None},
            {"pid": 4242, "checkpointReadable": True, "checkpointSequence": 8},
        ]
        admissions = [
            {"duringFault": True, "accepted": False, "error": "Persistence"},
            {"duringFault": False, "accepted": True, "error": None},
        ]
        prior = [
            {
                "bucket": "rv-heal-0123456789abcdef",
                "key": "objects/prior.bin",
                "versionId": "018f0000-0000-7000-8000-000000000001",
                "bucketIncarnationId": "11111111-2222-4333-8444-555555555555",
            }
        ]
        after = prior + [
            {
                "bucket": "rv-heal-0123456789abcdef",
                "key": "objects/post-recovery.bin",
                "versionId": "018f0000-0000-7000-8000-000000000002",
                "bucketIncarnationId": "11111111-2222-4333-8444-555555555555",
            }
        ]
        return events, summaries, admissions, prior, after

    def test_transient_startup_checkpoint_failure_recovers_in_place_without_restart(self):
        events, summaries, admissions, prior, after = self.sample_fixture()
        verdict = suite.verify_transient_startup_checkpoint_recovery(
            events, summaries, admissions, prior, after
        )
        self.assertTrue(verdict["recoveredWithoutRestart"])
        self.assertEqual(verdict["sameProcessPid"], 4242)
        self.assertEqual(verdict["priorObligationsRetained"], 1)
        self.assertEqual(verdict["totalObligationsAfterRecovery"], 2)

    def guarded_fixture(self):
        owner = "11111111-2222-4333-8444-555555555555"
        events = [{
            "target": "rustfs::heal::mrf",
            "state": "guarded_publication_unknown",
            "owner": owner,
            "sequence": 9,
        }]
        summaries = [
            {
                "pid": 4242, "checkpointReadable": readable, "checkpointOwner": owner,
                "checkpointSequence": 8, "replayRetryTotal": {"failed": 2, "recovered": 1},
            }
            for readable in (True, False, False)
        ]
        summaries[-1]["observedAfterLateCommitWakeup"] = True
        admissions = [
            {"duringFault": True, "accepted": False, "error": "Persistence"},
            {"duringFault": False, "lateManifestCommitted": True, "accepted": False, "error": "Persistence"},
        ]
        return events, summaries, admissions

    def test_guarded_publication_unknown_does_not_restart_replay(self):
        verdict = suite.verify_guarded_publication_halt(*self.guarded_fixture())
        self.assertFalse(verdict["replayRestarted"])
        self.assertEqual(verdict["checkpointSequence"], 8)
        self.assertEqual(verdict["sameProcessPid"], 4242)

    def test_rejects_replay_or_incomplete_evidence_after_guarded_halt(self):
        for case, mutate in (
            ("wrong owner", lambda e, s, a: e[0].update(owner="another-node")),
            ("stale event", lambda e, s, a: e[0].update(sequence=8)),
            ("no wakeup", lambda e, s, a: s[-1].pop("observedAfterLateCommitWakeup")),
            ("unguarded", lambda e, s, a: e[0].update(state="publication_deferred")),
            ("unreadable at boot", lambda e, s, a: s[0].update(checkpointReadable=False)),
            ("restart", lambda e, s, a: s[-1].update(pid=9999)),
            ("transient recovery", lambda e, s, a: s[1].update(checkpointReadable=True)),
            ("late adoption", lambda e, s, a: s[-1].update(checkpointSequence=9)),
            ("missing counter", lambda e, s, a: s[-1].pop("replayRetryTotal")),
            ("silent retry", lambda e, s, a: s[-1]["replayRetryTotal"].update(failed=3)),
            ("silent recovery", lambda e, s, a: s[-1]["replayRetryTotal"].update(recovered=2)),
            ("retry log", lambda e, s, a: e.append(dict(e[0], state="retry_failed"))),
            ("recovery log", lambda e, s, a: e.append(dict(e[0], state="recovered"))),
            ("no late commit", lambda e, s, a: a[-1].pop("lateManifestCommitted")),
            ("false ACK", lambda e, s, a: a[-1].update(accepted=True)),
        ):
            with self.subTest(case=case):
                evidence = self.guarded_fixture()
                mutate(*evidence)
                with self.assertRaises(ValueError):
                    suite.verify_guarded_publication_halt(*evidence)

    def test_guarded_halt_cannot_pass_as_transient_startup_recovery(self):
        events, summaries, admissions, prior, after = self.sample_fixture()
        events.insert(1, self.guarded_fixture()[0][0])
        with self.assertRaisesRegex(ValueError, "guarded publication halt"):
            suite.verify_transient_startup_checkpoint_recovery(events, summaries, admissions, prior, after)

    def test_rejects_10949_wedged_latch_pid_restart_lost_legacy_obligation_and_corrupt_recovery(self):
        for case in (
            "wedged-unreadable-10949",
            "post-recovery-admission-still-disabled",
            "pid-restarted",
            "swallowed-legacy-error-no-fail-closed",
            "lost-prior-obligation",
            "false-ack-during-fault",
            "corrupt-crc-claimed-recovery",
            "missing-recovery-log",
        ):
            with self.subTest(case=case):
                events, summaries, admissions, prior, after = self.sample_fixture()
                if case == "wedged-unreadable-10949":
                    summaries[-1]["checkpointReadable"] = False
                elif case == "post-recovery-admission-still-disabled":
                    admissions[-1]["accepted"] = False
                elif case == "pid-restarted":
                    summaries[-1]["pid"] = 9999
                elif case == "swallowed-legacy-error-no-fail-closed":
                    summaries[0]["checkpointReadable"] = True
                elif case == "lost-prior-obligation":
                    after = after[1:]
                elif case == "false-ack-during-fault":
                    admissions[0]["accepted"] = True
                elif case == "corrupt-crc-claimed-recovery":
                    events[0]["error"] = "corrupt MRF checkpoint"
                elif case == "missing-recovery-log":
                    events = events[:1]
                with self.assertRaises(ValueError):
                    suite.verify_transient_startup_checkpoint_recovery(
                        events, summaries, admissions, prior, after
                    )


if __name__ == "__main__":
    unittest.main()
