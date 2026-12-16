"""Offline acceptance tests for the TIER-116..118 tier removal runner."""

import contextlib
import io
import json
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, call, patch

from scripts import tier_remove_long_proof as case
from scripts.lib.s3_sigv4 import CaseFailed, EndpointUnavailable, Response


def response(status=200, body=b""):
    return Response(status, "", {}, [], body, 0.0)


BLOCKED = response(409, b"<Error><Code>XMinioAdminTierBackendInUse</Code></Error>")
COLD_CONFIG = {"type": "rustfs", "rustfs": {
    "name": "COLD", "endpoint": "http://10.105.14.2:8123", "bucket": "cold-bucket",
    "prefix": "archive/", "region": "us-east-1", "storageClass": "", "secretKey": "REDACTED",
}}
COLD = response(body=json.dumps([COLD_CONFIG]).encode())
EMPTY = response(body=b"[]")
REMOTE = response(body=b"<ListBucketResult><KeyCount>0</KeyCount><IsTruncated>false</IsTruncated></ListBucketResult>")


@unittest.skipUnless(sys.platform == "linux", "Linux file lease contract")
class FileLeaseTests(unittest.TestCase):
    def test_read_waits_for_release_and_cleanup_restores_handler(self):
        previous = signal.getsignal(signal.SIGIO)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "xl.meta"
            path.write_bytes(case.PAYLOAD)
            with contextlib.ExitStack() as children:
                with case.hold_reads([path]) as pending:
                    reader = children.enter_context(subprocess.Popen(
                        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(open(sys.argv[1], 'rb').read())", str(path)],
                        stdout=subprocess.PIPE,
                    ))
                    deadline = time.monotonic() + 5
                    while case.fcntl.fcntl(pending[0], case.fcntl.F_GETLEASE) != case.fcntl.F_RDLCK:
                        self.assertIsNone(reader.poll(), "control was readable before lease release")
                        self.assertLess(time.monotonic(), deadline, "no read lease break observed")
                        time.sleep(0.01)
                    self.assertIsNone(reader.poll())
                self.assertEqual(signal.getsignal(signal.SIGIO), previous)
                self.assertEqual(reader.communicate(timeout=5)[0], case.PAYLOAD)
                self.assertEqual(reader.returncode, 0)


class ProofTests(unittest.TestCase):
    def setUp(self):
        self.source = Mock()
        self.source.request.side_effect = [BLOCKED, BLOCKED]
        self.executor = Mock()
        self.removal = self.executor.submit.return_value
        self.removal.done.return_value = False
        self.removal.result.return_value = response()
        self.clock = 0.0
        timer = Mock(monotonic=lambda: self.clock, sleep=self.advance)
        self.enterContext(patch.object(case, "time", timer))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.leases = self.enterContext(patch.object(case, "fcntl"))
        self.leases.fcntl.side_effect = self.lease_state
        self.enterContext(patch.object(case, "READ_DELAY", 450))

    def advance(self, seconds):
        self.clock += seconds

    def lease_state(self, stream, _op):
        if stream == self.streams[0]:
            return self.leases.F_RDLCK
        return self.leases.F_WRLCK

    def remove(self, opens=5):
        streams = self.streams = [io.BytesIO() for _ in range(opens)]
        with patch.object(case, "hold_reads", return_value=contextlib.nullcontext(streams)):
            case.remove_once(self.source, [], b"config", self.executor)

    def test_only_one_non_force_delete_with_early_and_late_fences(self):
        self.remove()
        self.executor.submit.assert_called_once_with(
            self.source.request, "DELETE", "/rustfs/admin/v3/tier/COLD", timeout=case.REMOVE_TIMEOUT
        )
        self.assertGreater(case.REMOVE_TIMEOUT, 900)
        self.assertGreater(self.clock, 900)
        self.assertEqual(self.source.request.call_args_list, [
            call("PUT", case.TIER, body=b"config", timeout=2),
            call("PUT", case.TIER, body=b"config", timeout=2),
        ])

    def test_success_without_an_open_strictly_after_ttl_fails(self):
        # Opens at 0, 450 and 900. Even a long final sleep proves nothing.
        with self.assertRaisesRegex(CaseFailed, "no proof"):
            self.remove(opens=3)
        self.assertEqual(self.source.request.call_count, 1)

    def test_completed_delete_before_first_open_fails(self):
        self.removal.done.return_value = True
        with self.assertRaisesRegex(CaseFailed, "no proof"):
            self.remove()
        self.source.request.assert_not_called()

    def test_already_queued_opens_do_not_prove_progress_after_expiry(self):
        self.leases.fcntl.side_effect = None
        self.leases.fcntl.return_value = self.leases.F_RDLCK
        with self.assertRaisesRegex(CaseFailed, "no proof"):
            self.remove()

    def test_no_metadata_progress_is_bounded(self):
        self.leases.fcntl.side_effect = None
        self.leases.fcntl.return_value = self.leases.F_WRLCK
        with self.assertRaisesRegex(CaseFailed, "no progress"):
            self.remove()
        self.assertLess(self.clock, 31)

    def test_wrong_conflict_or_lost_fence_fails(self):
        for probes in ([response(409, b"<Error><Code>Other</Code></Error>")], [BLOCKED, response()]):
            with self.subTest(probes=probes):
                self.source.request.side_effect = probes
                with self.assertRaises(CaseFailed):
                    self.remove()

    def test_preserves_original_500_when_recovery_also_drops_fence(self):
        self.source.request.side_effect = [BLOCKED, response(400)]
        self.removal.result.return_value = response(
            500, b"<Error><Code>TierRemoveFailed</Code>"
                 b"<Message>Remote tier mutation recovery changed before replacement</Message></Error>"
        )
        with self.assertRaisesRegex(CaseFailed, "changed before replacement"):
            self.remove()
        self.executor.submit.assert_called_once()

    def test_target_409_is_not_retried(self):
        self.removal.result.return_value = BLOCKED
        with self.assertRaisesRegex(CaseFailed, "got 409"):
            self.remove()
        self.executor.submit.assert_called_once()

    def test_client_timeout_cannot_pass_as_a_long_walk(self):
        self.removal.result.side_effect = EndpointUnavailable("client timeout")
        with self.assertRaisesRegex(EndpointUnavailable, "client timeout"):
            self.remove()


FIRST = "22881e95-bcbd-43e2-bb81-0fe572107201"
SECOND = "75c42fb8-951a-46eb-8aeb-3e3b2434be20"


def error_response(status, code):
    return response(status, f"<Error><Code>{code}</Code></Error>".encode())


def status_response(state, identity=FIRST, seq=1, idle=0, http=200, **overrides):
    data = {"mutationId": identity, "tier": "COLD", "kind": "remove", "state": state,
            "progressSeq": seq, "idleMillis": idle}
    data.update(overrides)
    return response(http, json.dumps(data).encode())


class IdleTimeoutTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.buckets = ["proof-0000", "proof-0001", "proof-0002"]
        self.clock = 0
        self.finish = 915.05
        self.second_ready = 15
        self.response_delays = {}
        self.result = error_response(504, "TierProofStalled")
        self.source = Mock()
        self.executor = Mock()
        self.removal = self.executor.submit.return_value
        self.removal.done.return_value = False
        self.removal.result.side_effect = self.wait
        self.executor.submit.side_effect = self.start
        self.nonce = "a" * 32
        self.enterContext(patch.object(case.secrets, "token_hex", return_value=self.nonce))
        self.enterContext(patch.object(case, "time", Mock(monotonic=lambda: self.clock, sleep=self.advance)))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.statuses = [
            status_response("scanning"),
            status_response("scanning", idle=15000),
            status_response("scanning", seq=2),
            status_response("scanning", seq=2, idle=890000),
            status_response("timed_out", seq=2, idle=900000),
            error_response(409, "TierMutationNotCancelable"),
        ]

    def advance(self, seconds):
        self.clock += seconds
        if self.clock >= self.second_ready and (self.directory / f"release.{self.nonce}.1").exists():
            self.reach(2)

    def reach(self, index):
        marker = {"nonce": self.nonce, "mutationId": FIRST, "bucket": self.buckets[index - 1],
                  "progressSeq": index}
        (self.directory / f"reached.{self.nonce}.{index}.json").write_text(json.dumps(marker))

    def start(self, *args, **kwargs):
        self.assertEqual(json.loads((self.directory / "arm.json").read_text()), {
            "nonce": self.nonce, "tier": "COLD", "buckets": self.buckets[:2],
        })
        self.reach(1)
        return self.removal

    def wait(self, timeout=float("inf")):
        self.assertFalse((self.directory / f"release.{self.nonce}.2").exists())
        if self.clock + timeout < self.finish:
            self.clock += timeout
            raise TimeoutError
        self.clock = self.finish
        return self.result, self.finish

    def exercise(self):
        def responses():
            for index, result in enumerate(self.statuses):
                self.clock += self.response_delays.get(index, 0)
                yield result

        self.source.request.side_effect = responses()
        case.stall_proof(self.source, self.buckets, self.directory, self.executor)

    def test_reset_then_full_idle_interval_and_exact_terminal_id(self):
        self.exercise()
        self.assertEqual(self.clock, self.finish)
        self.assertEqual(self.source.request.call_args_list, [
            *([call("GET", case.TIER + "/COLD/mutation", timeout=2)] * 4),
            call("GET", case.MUTATIONS + FIRST, timeout=2),
            call("DELETE", case.MUTATIONS + FIRST, timeout=2),
        ])
        self.executor.submit.assert_called_once()
        self.assertFalse((self.directory / "arm.json").exists())

    def test_absolute_deadline_fails_and_disarms_barrier(self):
        self.finish = 900
        with self.assertRaisesRegex(CaseFailed, "before the idle deadline"):
            self.exercise()
        self.assertTrue((self.directory / f"release.{self.nonce}.2").exists())
        self.assertFalse((self.directory / "arm.json").exists())

    def test_even_one_second_early_fails_despite_claimed_idle_time(self):
        self.finish = 914
        with self.assertRaisesRegex(CaseFailed, "900 seconds"):
            self.exercise()

    def test_time_spent_scanning_second_bucket_is_not_idle_time(self):
        self.second_ready = 30
        self.finish = 925
        with self.assertRaisesRegex(CaseFailed, "900 seconds"):
            self.exercise()

    def test_delayed_status_cannot_make_premature_timeout_pass(self):
        self.second_ready = 16
        self.statuses[2] = status_response("scanning", seq=2, idle=1000)
        self.response_delays[2] = 1.5
        self.finish = 915.5
        with self.assertRaisesRegex(CaseFailed, "900 seconds"):
            self.exercise()

    def test_delayed_status_allows_an_observed_full_idle_interval(self):
        self.second_ready = 16
        self.statuses[2] = status_response("scanning", seq=2, idle=1000)
        self.response_delays[2] = 1.5
        self.finish = 916.6
        self.exercise()

    def test_missing_timeout_has_a_bounded_wait(self):
        self.finish = 960
        with self.assertRaisesRegex(CaseFailed, "cleanup budget"):
            self.exercise()
        self.assertLess(self.clock, 946)

    def test_progress_did_not_reset_clock(self):
        self.statuses[2] = status_response("scanning", seq=2, idle=15000)
        with self.assertRaisesRegex(CaseFailed, "reset its idle clock"):
            self.exercise()

    def test_heartbeat_or_status_poll_cannot_count_as_progress(self):
        self.statuses[3] = status_response("scanning", seq=3, idle=1000)
        with self.assertRaisesRegex(CaseFailed, "reported progress"):
            self.exercise()

    def test_changed_mutation_or_stale_marker_is_rejected(self):
        self.statuses[2] = status_response("scanning", SECOND, seq=2)
        with self.assertRaisesRegex(CaseFailed, "barrier does not match"):
            self.exercise()

    def test_missing_hook_is_a_failure_even_if_delete_succeeds(self):
        self.executor.submit.side_effect = None
        self.removal.done.return_value = True
        self.finish, self.result = 0, response()
        with self.assertRaisesRegex(CaseFailed, "before barrier"):
            self.exercise()

    def test_wrong_timeout_code_fails(self):
        self.result = error_response(504, "GatewayTimeout")
        with self.assertRaisesRegex(CaseFailed, "TierProofStalled"):
            self.exercise()

    def test_timeout_cannot_be_replaced_by_a_late_cancellation(self):
        self.statuses[-1] = status_response("cancelled")
        with self.assertRaisesRegex(CaseFailed, "cancel after idle timeout"):
            self.exercise()

    def test_terminal_status_must_freeze_the_full_idle_interval(self):
        self.statuses[4] = status_response("timed_out", seq=2, idle=899999)
        with self.assertRaisesRegex(CaseFailed, "900 seconds"):
            self.exercise()


class CancelProofTests(unittest.TestCase):
    def setUp(self):
        self.source, self.executor = Mock(), Mock()
        self.removal = self.executor.submit.return_value
        self.removal.done.return_value = False
        self.removal.result.return_value = error_response(409, "TierMutationCancelled")
        self.statuses = [
            status_response("scanning"),
            error_response(404, "TierMutationNotFound"),
            status_response("scanning"),
            status_response("cancelling", http=202),
            status_response("cancelled"),
        ]
        self.retry = [
            status_response("scanning", SECOND),
            status_response("cancelled"),
            status_response("scanning", SECOND),
            status_response("committed", SECOND),
            error_response(409, "TierMutationNotCancelable"),
        ]
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.enterContext(patch.object(case, "hold_reads", side_effect=lambda paths: contextlib.nullcontext(paths)))
        leases = self.enterContext(patch.object(case, "fcntl"))
        leases.fcntl.return_value = leases.F_RDLCK
        self.enterContext(patch.object(case, "uuid4", return_value="6df85beb-27dc-4169-a440-03f99eca80a3"))

    def cancel(self):
        self.source.request.side_effect = self.statuses
        return case.cancel_proof(self.source, ["control"], self.executor)

    def replay(self):
        self.source.request.side_effect = self.retry
        self.removal.result.return_value = response()
        case.replay_cancel(self.source, ["control"], self.executor, FIRST)

    def test_only_the_observed_id_is_cancelled_and_a_replay_cannot_cancel_its_successor(self):
        self.assertEqual(self.cancel(), FIRST)
        self.replay()
        active = call("GET", case.TIER + "/COLD/mutation", timeout=2)
        cancel = call("DELETE", case.MUTATIONS + FIRST, timeout=2)
        self.assertEqual(self.source.request.call_args_list, [
            active, call("DELETE", case.MUTATIONS + str(case.uuid4()), timeout=2), active,
            cancel, call("GET", case.MUTATIONS + FIRST, timeout=2),
            active, cancel, active, call("GET", case.MUTATIONS + SECOND, timeout=2),
            call("DELETE", case.MUTATIONS + SECOND, timeout=2),
        ])
        self.assertEqual(self.executor.submit.call_args_list, [
            call(self.source.request, "DELETE", case.TIER + "/COLD", timeout=60),
        ] * 2)

    def test_missing_status_route_fails_before_cancellation(self):
        self.statuses[0] = error_response(501, "NotImplemented")
        with self.assertRaisesRegex(CaseFailed, "501"):
            self.cancel()
        self.source.request.assert_called_once()

    def test_invalid_identity_or_progress_fails_before_cancellation(self):
        for field, value in (("mutationId", "../other"), ("mutationId", "00000000-0000-0000-0000-000000000000"),
                             ("tier", "OTHER"), ("kind", "clear"), ("progressSeq", True), ("idleMillis", -1)):
            self.statuses[0] = status_response("scanning", **{field: value})
            with self.subTest(field=field, value=value), self.assertRaises(CaseFailed):
                self.cancel()
        self.assertTrue(all(c.args[0] == "GET" for c in self.source.request.call_args_list))

    def test_unknown_id_must_leave_original_task_scanning(self):
        self.statuses[2] = status_response("cancelling")
        with self.assertRaisesRegex(CaseFailed, "scanning"):
            self.cancel()

    def test_wrong_cancel_receipt_id_fails(self):
        self.statuses[3] = status_response("cancelling", SECOND, http=202)
        with self.assertRaisesRegex(CaseFailed, "mutation ID"):
            self.cancel()

    def test_generic_conflict_is_not_a_cancelled_remove(self):
        self.removal.result.return_value = BLOCKED
        with self.assertRaisesRegex(CaseFailed, "TierMutationCancelled"):
            self.cancel()

    def test_cancellation_must_finish(self):
        self.statuses[4] = status_response("scanning")
        with self.assertRaisesRegex(CaseFailed, "cancelled"):
            self.cancel()

    def test_replay_cannot_change_new_mutation(self):
        self.retry[2] = status_response("scanning", FIRST)
        with self.assertRaisesRegex(CaseFailed, "stale cancellation"):
            self.replay()

    def test_reusing_cancelled_identity_fails(self):
        self.retry[0] = status_response("scanning", FIRST)
        with self.assertRaisesRegex(CaseFailed, "reused"):
            self.replay()

    def test_commit_cannot_be_cancelled(self):
        self.retry[4] = status_response("cancelling", SECOND, http=202)
        with self.assertRaisesRegex(CaseFailed, "cancel after commit"):
            self.replay()


class ExitFixtureTests(unittest.TestCase):
    def exercise(self, case_id, *, retained=COLD, payload=case.PAYLOAD, active=None):
        target = Mock(endpoint="http://10.105.14.2:8123", access_key="fixture", secret_key="fixture")
        source, restarted = Mock(), Mock()
        target.request.side_effect = [response(), REMOTE, REMOTE, REMOTE]
        control = response(body=payload)
        source.request.side_effect = [
            response(), COLD, *([response()] * 6), active or error_response(404, "TierMutationNotFound"),
            retained, control, control, control, *([response()] if case_id == "TIER-117" else []), EMPTY,
        ]
        restarted.request.side_effect = [EMPTY, control, control, control]
        servers = [contextlib.nullcontext(client) for client in (target, source, restarted)]
        with (tempfile.TemporaryDirectory() as temp, patch.object(case, "server", side_effect=servers) as start,
              patch.object(case, "stall_proof") as stall, patch.object(case, "cancel_proof", return_value=FIRST) as cancel,
              patch.object(case, "replay_cancel") as replay, contextlib.redirect_stdout(io.StringIO())):
            case.run("rustfs", Path(temp), "10.105.14.2", case_id)
        self.assertEqual(target.request.call_count, 4)
        self.assertEqual(restarted.request.call_count, 4)
        self.assertEqual(start.call_args_list[1].args, start.call_args_list[2].args)
        self.assertNotIn("barrier_dir", start.call_args_list[0].kwargs)
        self.assertNotIn("barrier_dir", start.call_args_list[2].kwargs)
        if case_id == "TIER-117":
            self.assertEqual(start.call_args_list[1].kwargs["barrier_dir"], stall.call_args.args[2])
            self.assertEqual(source.request.call_args_list[-2], call("DELETE", case.TIER + "/COLD"))
            cancel.assert_not_called()
        else:
            cancel.assert_called_once()
            self.assertEqual(replay.call_args.args[-1], FIRST)
            stall.assert_not_called()

    def test_retry_before_restart_and_barrier_only_on_stalled_source(self):
        for case_id in ("TIER-117", "TIER-118"):
            with self.subTest(case_id=case_id):
                self.exercise(case_id)

    def test_failed_removal_must_keep_the_tier_and_controls_and_release_admission(self):
        for fault in ({"retained": EMPTY}, {"payload": b"wrong"}, {"active": status_response("scanning")}):
            with self.subTest(fault=fault), self.assertRaises(CaseFailed):
                self.exercise("TIER-117", **fault)

    def test_both_abort_cases_require_the_same_redacted_configuration(self):
        for case_id in ("TIER-117", "TIER-118"):
            for key, value in {
                "endpoint": "http://10.105.14.2:8124",
                "bucket": "other-bucket",
                "prefix": "different/",
                "region": "us-west-2",
                "storageClass": "STANDARD",
            }.items():
                changed = {**COLD_CONFIG, "rustfs": {**COLD_CONFIG["rustfs"], key: value}}
                retained = response(body=json.dumps([changed]).encode())
                with self.subTest(case_id=case_id, key=key), self.assertRaisesRegex(CaseFailed, "configuration changed"):
                    self.exercise(case_id, retained=retained)


class FixtureTests(unittest.TestCase):
    def exercise(self, *, after=EMPTY, payload=case.PAYLOAD, final_remote=REMOTE):
        target = Mock(endpoint="http://10.105.14.2:8123", access_key="fixture", secret_key="fixture")
        source, restarted = Mock(), Mock()
        target.request.side_effect = [response(), REMOTE, final_remote]
        source.request.side_effect = [response(), COLD, response(), response(), EMPTY]
        restarted.request.side_effect = [after, response(body=payload)]
        servers = [contextlib.nullcontext(client) for client in (target, source, restarted)]
        with (patch.object(case, "server", side_effect=servers) as start,
              patch.object(case, "BUCKETS", 1), patch.object(case, "remove_once") as remove,
              contextlib.redirect_stdout(io.StringIO())):
            case.run("rustfs", Path("fixture"), "10.105.14.2")
        remove.assert_called_once()
        self.assertEqual(start.call_args_list[1], start.call_args_list[2])
        self.assertEqual(start.call_args_list[1].kwargs["lock_acquire_timeout"], 1)
        self.assertNotIn("lock_acquire_timeout", start.call_args_list[0].kwargs)
        self.assertEqual(json.loads(remove.call_args.args[2])["rustfs"]["name"], "COLD")
        self.assertEqual(restarted.request.call_args_list, [
            call("GET", case.TIER), call("GET", "/proof-0000/control")
        ])

    def test_restart_uses_same_data_and_reads_control(self):
        self.exercise()

    def test_stale_or_malformed_list_after_restart_fails(self):
        for after in (COLD, response(body=b"{}"), response(body=b"null")):
            with self.subTest(after=after), self.assertRaisesRegex(CaseFailed, "tier list"):
                self.exercise(after=after)

    def test_control_loss_fails(self):
        with self.assertRaisesRegex(CaseFailed, "control bytes"):
            self.exercise(payload=b"wrong")

    def test_partial_page_is_not_evidence_of_an_empty_bucket(self):
        with self.assertRaisesRegex(CaseFailed, "empty remote"):
            self.exercise(final_remote=response(body=REMOTE.body.replace(b"false", b"true")))

    def test_unexpected_remote_object_fails(self):
        with self.assertRaisesRegex(CaseFailed, "empty remote"):
            self.exercise(final_remote=response(body=b"<ListBucketResult><KeyCount>1</KeyCount></ListBucketResult>"))


class FailureLogTests(unittest.TestCase):
    def exercise(self, failure):
        temporary_parent = Path(self.enterContext(tempfile.TemporaryDirectory()))
        diagnostics = io.StringIO()
        stdout = io.StringIO()

        def run_with_logs(binary, directory, target_host, case_id):
            for role in ("source", "target"):
                log_dir = directory / role
                log_dir.mkdir()
                (log_dir / "server.log").write_text(f"test secret from {role}")
                (log_dir / "private-config").write_text("test configuration")
            if failure:
                raise CaseFailed("missing proof progress")

        argv = ["tier_remove_long_proof.py", "--case", "TIER-117", "--target-host", "10.105.14.2"]
        with (patch.object(case.tempfile, "tempdir", str(temporary_parent)),
              patch.object(case.sys, "argv", argv),
              patch.object(case.sys, "platform", "linux"),
              patch.object(case.fcntl, "F_SETLEASE", 1024, create=True),
              patch.object(case.shutil, "which", return_value="/bin/rustfs"),
              patch.object(case, "run", side_effect=run_with_logs),
              contextlib.redirect_stderr(diagnostics),
              contextlib.redirect_stdout(stdout)):
            self.assertEqual(case.main(), int(failure))
        return temporary_parent, diagnostics.getvalue() + stdout.getvalue()

    def test_failed_case_keeps_only_private_logs_and_prints_their_location(self):
        parent, diagnostics = self.exercise(failure=True)
        private_dir, = parent.iterdir()
        self.assertIn(str(private_dir), diagnostics)
        self.assertIn("missing proof progress", diagnostics)
        self.assertNotIn("test secret", diagnostics)
        self.assertEqual(private_dir.stat().st_mode & 0o777, 0o700)
        self.assertEqual({path.name for path in private_dir.iterdir()}, {"source.log", "target.log"})
        for role in ("source", "target"):
            path = private_dir / f"{role}.log"
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(path.read_text(), f"test secret from {role}")

    def test_success_removes_fixture_without_retaining_logs(self):
        parent, _ = self.exercise(failure=False)
        self.assertFalse(list(parent.iterdir()))


if __name__ == "__main__":
    unittest.main()
