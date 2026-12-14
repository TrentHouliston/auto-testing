from subprocess import CompletedProcess
import unittest

from scripts.windows_e2e_child import IDENTITY_ERROR, check_result, ping, require_paused, worker


class WindowsChildChecks(unittest.TestCase):
    def test_wrong_pid_requires_the_specific_failure(self):
        check_result(CompletedProcess([], 1, stderr=IDENTITY_ERROR + b"\r\n"), "crash", True)
        for status, error in [(0, IDENTITY_ERROR), (1, b"Access denied"), (1, b"Missing helper")]:
            with self.subTest(status=status, error=error), self.assertRaises(RuntimeError):
                check_result(CompletedProcess([], status, stderr=error), "crash", True)

    def test_live_reply_and_eof_are_not_suspension(self):
        with worker() as proc:
            response = ping(proc, b"live\n")
            self.assertEqual(response.get(timeout=5), b"live\n")
            with self.assertRaisesRegex(RuntimeError, "suspended worker"):
                require_paused(ping(proc, b"still live\n"))
            proc.stdin.close()
            self.assertEqual(proc.wait(timeout=5), 0)
            response.put(proc.stdout.readline())
            with self.assertRaisesRegex(RuntimeError, "pipe closed"):
                require_paused(response)

    def test_failure_reaps_both_workers(self):
        with self.assertRaisesRegex(RuntimeError, "fixture failure"):
            with worker() as first, worker() as second:
                raise RuntimeError("fixture failure")
        self.assertIsNotNone(first.returncode)
        self.assertIsNotNone(second.returncode)
