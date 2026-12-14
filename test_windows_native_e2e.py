"""Exercise the Windows runner with simulated wrapper output on any host."""

from collections import Counter
from contextlib import chdir, redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

from scripts import windows_native_e2e as runner


class NativeWindowsTests(unittest.TestCase):
    def setUp(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        root = base / "source"
        root.mkdir()
        self.enterContext(chdir(root))
        self.enterContext(redirect_stdout(io.StringIO()))
        self.enterContext(redirect_stderr(io.StringIO()))
        self.target = base / "target"
        self.output = base / "evidence"
        self.enterContext(patch.dict(os.environ, {
            "CARGO_TARGET_DIR": str(self.target), "https_proxy": "invalid",
            "RUSTFS_E2E_BINARY_RECEIPT": "stale", "RUSTFS_ACCESS_KEY": "not-for-the-runner",
            runner.POOL_ROOTS: "", **{key: "" for key, _, _ in runner.PINS.values()},
        }))
        self.invoke = self.enterContext(patch.object(runner.subprocess, "call", side_effect=self.wrapper))

    def wrapper(self, command, *, env, **kwargs):
        self.assertNotIn("https_proxy", env)
        self.assertNotIn("RUSTFS_E2E_BINARY_RECEIPT", env)
        self.assertNotIn("RUSTFS_ACCESS_KEY", env)
        self.assertIn("127.0.0.1", env["NO_PROXY"])
        if command[2] == "build":
            self.assertEqual(command, [sys.executable, "scripts/e2e_binary.py", "build", "--features", "e2e-test-hooks"])
            directory = self.target / "debug"
            directory.mkdir(parents=True)
            runner.write_json(directory / "rustfs.exe.e2e.json", {
                "rustc": "host: x86_64-pc-windows-msvc\n", "source": {"head": "head"}, "binary_sha256": "digest",
            })
            return 0

        profile = command[command.index("--profile") + 1]
        self.assertEqual(command[:-1], [
            sys.executable, "scripts/e2e_binary.py", "run", "--features", "e2e-test-hooks", "--",
            sys.executable, "-I", "-S", "scripts/e2e_windows_ctrl_c.py", "--run",
            "cargo", "nextest", "run", "-p", "e2e_test", "--lib", "--profile", profile,
            "--locked", "--no-fail-fast", "-j", "1", "--no-tests", "fail", "--retries", "0", "-E",
        ])
        suite = ET.Element("testsuite")
        for name in re.findall(r"test\(=([\w:]+)\)", command[-1]):
            ET.SubElement(suite, "testcase", name=name)
        report = self.target / "nextest" / profile / "junit.xml"
        report.parent.mkdir(parents=True)
        ET.ElementTree(suite).write(report)
        return 0

    def summary(self):
        return json.loads((self.output / "summary.json").read_text())

    def test_original_profiles_and_shared_disk_rebuild(self):
        cases = [(p, n) for group in runner.GROUPS.values() for p, names in group.items() for n in names]
        self.assertEqual(Counter(p for p, _ in cases), {"ci": 3, "e2e-distributed": 20, "e2e-full": 6, "e2e-nightly": 5})
        self.assertEqual(len(set(cases)), 34)
        self.assertEqual({p for p, n in cases if "runtime_wiped_disk" in n}, {"e2e-full", "e2e-nightly"})

    def test_build_once_and_use_exact_selectors_across_profiles(self):
        self.assertEqual(runner.run(["proxy", "quorum", "disks"], self.output), 0)
        self.assertEqual(self.invoke.call_count, 4)
        profiles = self.summary()["profiles"]
        self.assertEqual(len(profiles["e2e-nightly"]["expected"]), 5)
        for profile in profiles:
            self.assertTrue((self.output / profile / "junit.xml").is_file())
        with self.assertRaises(FileExistsError):
            runner.run(["proxy"], self.output)

    def test_partial_selector_missing_skipped_duplicate_or_failed_cannot_pass(self):
        path = Path("report.xml")
        for child in ["", '<testcase name="b"><skipped/></testcase>', '<testcase name="a"/>',
                      '<testcase name="b"><failure/></testcase>', '<testcase name="b"><error/></testcase>',
                      '<testcase name="b"><flakyFailure/></testcase>', '<testcase name="other::b"/>']:
            with self.subTest(child=child):
                path.write_text(f'<testsuite><testcase name="a"/>{child}</testsuite>')
                self.assertTrue(any(runner.junit_result(path, ["a", "b"]).values()))

    def test_passing_xml_cannot_clear_earlier_wrapper_failure(self):
        def first_profile_fails(command, **kwargs):
            self.wrapper(command, **kwargs)
            return 37 if "ci" in command else 0

        self.invoke.side_effect = first_profile_fails
        self.assertEqual(runner.run(["proxy"], self.output), 1)
        results = self.summary()["profiles"]
        self.assertEqual(results["ci"]["exit"], 37)
        self.assertFalse(results["ci"]["passed"])
        self.assertTrue(results["e2e-nightly"]["passed"])

    def test_stale_junit_cannot_replace_a_missing_run(self):
        path = self.target / "nextest/e2e-full/junit.xml"
        path.parent.mkdir(parents=True)
        name = runner.GROUPS["handoff"]["e2e-full"][0]
        path.write_text(f'<testsuite><testcase name="{name}"/></testsuite>')
        self.invoke.side_effect = lambda cmd, **kw: self.wrapper(cmd, **kw) if cmd[2] == "build" else 0
        self.assertEqual(runner.run(["handoff"], self.output), 1)
        self.assertIn("stale", self.summary()["profiles"]["e2e-full"]["error"])
        self.assertTrue(path.is_file())

    def test_workspace_store_with_a_separate_cargo_target(self):
        relative = Path("nextest/e2e-full/junit.xml")
        stale = self.target / relative
        stale.parent.mkdir(parents=True)
        stale.write_text("<testsuite/>")

        def workspace_report(command, **kwargs):
            if command[2] == "build":
                return self.wrapper(command, **kwargs)
            with patch.object(self, "target", Path("target")):
                return self.wrapper(command, **kwargs)

        self.invoke.side_effect = workspace_report
        self.assertEqual(runner.run(["handoff"], self.output), 0)
        self.assertEqual(stale.read_text(), "<testsuite/>")
        self.assertEqual((self.output / "e2e-full/junit.xml").read_bytes(), (Path("target") / relative).read_bytes())

    def test_ambiguous_fresh_reports_fail(self):
        def duplicate(command, **kwargs):
            result = self.wrapper(command, **kwargs)
            if command[2] != "build":
                with patch.object(self, "target", Path("target")):
                    self.wrapper(command, **kwargs)
            return result

        self.invoke.side_effect = duplicate
        self.assertEqual(runner.run(["handoff"], self.output), 1)
        self.assertIn("multiple", self.summary()["profiles"]["e2e-full"]["error"])

    def test_wrong_binary_and_shared_volumes_block_only_their_groups(self):
        binary = Path.cwd() / "wrong.exe"
        binary.write_bytes(b"not the pinned release")
        for key, _, _ in runner.PINS.values():
            os.environ[key] = str(binary)
        roots = [Path.cwd() / str(i) for i in range(4)]
        for p in roots:
            p.mkdir()
        os.environ[runner.POOL_ROOTS] = os.pathsep.join(map(str, roots))
        self.assertEqual(runner.run(["parity", "upgrade", "topology", "audit"], self.output), 1)
        self.assertEqual(set(self.summary()["blocked"]), {"parity", "upgrade", "topology"})
        self.assertEqual(self.summary()["profiles"]["e2e-distributed"]["expected"], runner.GROUPS["audit"]["e2e-distributed"])
        self.assertTrue(all(p.is_dir() and not list(p.iterdir()) for p in roots))

    def test_build_failure_stops_before_using_any_previous_binary(self):
        self.invoke.side_effect = None
        self.invoke.return_value = 33
        self.assertEqual(runner.run(["proxy"], self.output), 1)
        self.assertEqual(self.invoke.call_count, 1)
        self.assertEqual(self.summary()["build_exit"], 33)
        self.assertFalse(self.summary()["passed"])

    def test_changed_sidecar_fails_even_after_complete_junit(self):
        def replaced(command, **kwargs):
            self.wrapper(command, **kwargs)
            if command[2] == "run":
                (self.target / "debug/rustfs.exe.e2e.json").write_text("{}")
            return 0

        self.invoke.side_effect = replaced
        self.assertEqual(runner.run(["audit"], self.output), 1)
        self.assertFalse(self.summary()["passed"])
        self.assertIn("identity", self.summary()["profiles"]["e2e-distributed"]["error"])

    def test_only_requested_historical_binary_is_needed(self):
        binary = Path.cwd() / "reference.exe"
        binary.write_bytes(b"test reference")
        key, version, _ = runner.PINS["parity"]
        os.environ[key] = str(binary)
        digest = runner.sha256(binary)
        with patch.dict(runner.PINS, {"parity": (key, version, digest)}):
            self.assertEqual(runner.run(["parity"], self.output), 0)
        self.assertEqual(self.summary()["historical_sha256"], {version: digest})
        self.assertEqual(self.invoke.call_args.kwargs["env"][key], str(binary))

    def test_replaced_upgrade_binary_during_build_blocks_only_upgrade(self):
        binary = Path.cwd() / "previous.exe"
        binary.write_bytes(b"pinned")
        key, version, _ = runner.PINS["upgrade"]
        os.environ[key] = str(binary)

        def replace_on_build(command, **kwargs):
            if command[2] == "build":
                binary.write_bytes(b"replacement")
            else:
                self.assertNotIn(key, kwargs["env"])
            return self.wrapper(command, **kwargs)

        self.invoke.side_effect = replace_on_build
        with patch.dict(runner.PINS, {"upgrade": (key, version, runner.sha256(binary))}):
            self.assertEqual(runner.run(["upgrade", "audit"], self.output), 1)
        summary = self.summary()
        self.assertIn("before e2e-distributed", summary["blocked"]["upgrade"])
        self.assertEqual(summary["profiles"]["e2e-distributed"]["expected"], runner.GROUPS["audit"]["e2e-distributed"])
        self.assertNotIn(version, summary["historical_sha256"])

    def test_missing_reference_after_passing_tests_fails_the_profile(self):
        binary = Path.cwd() / "reference.exe"
        binary.write_bytes(b"pinned")
        key, version, _ = runner.PINS["parity"]
        os.environ[key] = str(binary)

        def remove_after_test(command, **kwargs):
            self.wrapper(command, **kwargs)
            if command[2] == "run":
                binary.unlink()
            return 0

        self.invoke.side_effect = remove_after_test
        with patch.dict(runner.PINS, {"parity": (key, version, runner.sha256(binary))}):
            self.assertEqual(runner.run(["parity"], self.output), 1)
        summary = self.summary()
        self.assertIn("after e2e-full", summary["blocked"]["parity"])
        self.assertFalse(summary["profiles"]["e2e-full"]["passed"])
        self.assertNotIn(version, summary["historical_sha256"])

    def test_disk_fixture_cleanup_failure_stays_visible_after_nightly_passes(self):
        case = runner.GROUPS["disks"]["e2e-full"][0]

        def fail_cleanup(command, **kwargs):
            self.wrapper(command, **kwargs)
            if "e2e-full" in command:
                report = self.target / "nextest/e2e-full/junit.xml"
                xml = ET.parse(report)
                ET.SubElement(xml.find("testcase"), "failure").text = "private disk cleanup failed"
                xml.write(report)
                return 101
            return 0

        self.invoke.side_effect = fail_cleanup
        self.assertEqual(runner.run(["disks"], self.output), 1)
        profiles = self.summary()["profiles"]
        self.assertEqual(profiles["e2e-full"]["failed"], [case])
        self.assertEqual(profiles["e2e-full"]["exit"], 101)
        self.assertTrue(profiles["e2e-nightly"]["passed"])

    def test_cas_manifest_binds_both_clean_snapshots_to_build(self):
        snapshot = {"commit": "head", "tree": "tree", "lock_git_blob": "blob", "lock_sha256": "lock"}
        with patch.object(runner, "checkout", side_effect=[snapshot, snapshot]):
            self.assertEqual(runner.run(["cas"], self.output), 0)
        env = self.invoke.call_args.kwargs["env"]
        manifest = json.loads(Path(env["RUSTFS_E2E_STARTUP_CAS_BUILD_MANIFEST"]).read_text())
        self.assertEqual(manifest["binary_sha256"], "digest")
        self.assertEqual(manifest["target"], "x86_64-pc-windows-msvc")
        self.assertEqual(manifest["argv"], self.invoke.call_args_list[0].args[0])
        for k, value in snapshot.items():
            self.assertEqual(manifest[k], value)

    def test_cas_rejects_source_drift_before_launching_tests(self):
        with patch.object(runner, "checkout", side_effect=[{"commit": "head"}, {"commit": "changed"}]):
            with self.assertRaisesRegex(ValueError, "checkout changed"):
                runner.run(["cas"], self.output)
        self.assertEqual(self.invoke.call_count, 1)


if __name__ == "__main__":
    unittest.main()
