import json
from subprocess import CompletedProcess
import unittest

from scripts.windows_e2e_receipt import MISMATCH, check_result, harness_path


class ReceiptChecks(unittest.TestCase):
    def test_only_the_test_executable_is_selected(self):
        def artifact(path, test):
            return json.dumps({
                "reason": "compiler-artifact", "target": {"name": "e2e_test"},
                "profile": {"test": test}, "executable": path,
            })

        other = artifact("other.exe", False)
        actual = artifact("actual.exe", True)
        self.assertEqual(harness_path("\n".join([other, actual])), "actual.exe")
        for lines in ([other], [actual, artifact("stale.exe", True)]):
            with self.assertRaises(RuntimeError):
                harness_path("\n".join(lines))

    def test_empty_filter_and_unrelated_failures_are_not_evidence(self):
        for code, output, error in [
            (0, "0 passed; 0 failed", None),
            (0, "11 passed; 0 failed", None),
            (1, "1 passed; 0 failed", None),
            (0, MISMATCH, MISMATCH),
            (1, "missing E2E run receipt", MISMATCH),
        ]:
            with self.subTest(output=output), self.assertRaises(RuntimeError):
                check_result("probe", CompletedProcess([], code, output), error)
