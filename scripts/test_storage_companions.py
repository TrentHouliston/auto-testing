"""Check the storage companions without running a server or using an endpoint."""

import os
from pathlib import Path
from subprocess import CompletedProcess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

if __package__:
    from . import macos_overwrite_restart as overwrite
    from . import storage_cleanup_regressions as storage
else:
    import macos_overwrite_restart as overwrite
    import storage_cleanup_regressions as storage


class OverwriteTests(unittest.TestCase):
    def test_backup_path_lengths(self):
        for root in (Path("/private/tmp/a/data"), Path("/private/tmp/a-longer-directory/data")):
            for length in (1017, 1036):
                key = overwrite.key_for(root, length)
                backup = root / overwrite.BUCKET / key / str(UUID(int=0)) / "xl.meta.bkp"
                self.assertEqual(len(os.fsencode(backup)), length)
                self.assertTrue(all(0 < len(part) < 256 for part in key.split("/")))

    def test_stale_contents_and_residue_fail_independently(self):
        with tempfile.TemporaryDirectory() as tmp:
            disk = Path(tmp)
            directory = disk / overwrite.BUCKET / "key"
            directory.mkdir(parents=True)
            (directory / "xl.meta").touch()
            client = Mock()
            client.request.return_value = SimpleNamespace(status=200, body=b"old")
            with self.assertRaisesRegex(overwrite.CaseFailed, "wrong object contents"):
                overwrite.verify(client, disk, 1017, "key", b"new", "restart")
            client.request.return_value.body = b"new"
            overwrite.verify(client, disk, 1017, "key", b"new", "restart")
            (directory / str(UUID(int=1))).mkdir()
            with self.assertRaisesRegex(overwrite.CaseFailed, "rollback residue"):
                overwrite.verify(client, disk, 1017, "key", b"new", "restart")


class NativeFixtureTests(unittest.TestCase):
    def test_missing_or_ignored_test_cannot_pass(self):
        case = "storage.overwrite-cleanup-restart"
        name = storage.CASES[case][0]
        listed = CompletedProcess([], 0, stdout=f"{name}: test\n")
        missing = CompletedProcess([], 0, stdout=f"{name}_other: test\n")
        ignored = CompletedProcess([], 0, stdout=f"running 1 test\ntest {name} ... ignored\n")
        for results in ([missing], [listed, ignored]):
            with patch.object(storage.subprocess, "run", side_effect=results), self.assertRaises(ValueError):
                storage.run(case, Path(__file__))

    def test_replaced_executable_cannot_pass(self):
        case = "admin.delete-residue-legacy-upgrade"
        results = []
        for name in storage.CASES[case]:
            results.append(CompletedProcess([], 0, stdout=f"{name}: test\n"))
            results.append(CompletedProcess([], 0, stdout=(
                f"running 1 test\ntest {name} ... ok\n"
                "test result: ok. 1 passed; 0 failed; 0 ignored;\n"
            )))
        with patch.object(storage.subprocess, "run", side_effect=results), patch.object(storage, "sha", side_effect=["a", "b"]):
            with self.assertRaisesRegex(RuntimeError, "binary changed"):
                storage.run(case, Path(__file__))


if __name__ == "__main__":
    unittest.main()
