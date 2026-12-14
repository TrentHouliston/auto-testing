import unittest

from scripts.windows_e2e_node_stop import SHARED, UNCONFIRMED, check_reply


class NodeStopReplies(unittest.TestCase):
    def test_shared_console_may_be_rejected_before_the_question(self):
        for output in (b"", b"?"):
            check_reply(output, 1, SHARED + b"\r\n", SHARED)
        check_reply(b"?", 1, UNCONFIRMED + b"\r\n", UNCONFIRMED)
        check_reply(b"?", 0, b"", None)

    def test_unrelated_errors_and_missing_handshakes_fail(self):
        for reply in [
            (b"", 1, b"cannot attach to the E2E node console", SHARED),
            (b"?", 1, UNCONFIRMED, SHARED),
            (b"?", 0, SHARED, SHARED),
            (b"", 1, UNCONFIRMED, UNCONFIRMED),
            (b"", 0, b"", None),
            (b"?", 1, b"", None),
        ]:
            with self.subTest(reply=reply), self.assertRaises(RuntimeError):
                check_reply(*reply)
