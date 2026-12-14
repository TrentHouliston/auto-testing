import signal
import unittest
from unittest.mock import patch

from scripts.windows_e2e_interrupt import check_status, console_members


class InterruptChecks(unittest.TestCase):
    def test_console_members_must_fit_the_buffer(self):
        class Kernel:
            @staticmethod
            def GetConsoleProcessList(buf, size):
                return size + 1

        with self.assertRaisesRegex(RuntimeError, "console members"):
            console_members(Kernel)

    def test_only_the_expected_outcomes_pass(self):
        with patch.object(signal, "SIGBREAK", 21, create=True):
            for mode, code, received in [
                ("normal", 0, []),
                ("exception", 1, []),
                ("ctrl-c", 0xC000013A, ["ctrl-c"]),
                ("ctrl-break", 149, []),
            ]:
                with self.subTest(mode=mode):
                    check_status(mode, code, received)
                    with self.assertRaises(RuntimeError):
                        check_status(mode, int(not code), received)
            with self.assertRaises(RuntimeError):
                check_status("ctrl-c", 0xC000013A, [])
            for failure in (1, 2):
                with self.assertRaises(RuntimeError):
                    check_status("ctrl-c", failure, ["ctrl-c"])
            with self.assertRaises(RuntimeError):
                check_status("ctrl-break", 1, [])
