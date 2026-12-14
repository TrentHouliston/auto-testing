"""Pass a Python-issued Windows receipt to RustFS's own Rust test executable."""

import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile


TEST = "common::tests::explicit_binary_without_run_receipt_is_rejected"
RECEIPT = "RUSTFS_E2E_BINARY_RECEIPT"
MISMATCH = "E2E server differs from this run's verified binary"
VERBATIM = "\\\\?\\"


def harness_path(output):
    executables = set()
    for line in output.splitlines():
        if not line.startswith("{"):
            continue
        item = json.loads(line)
        if (item.get("reason") == "compiler-artifact" and item["target"]["name"] == "e2e_test"
                and item["profile"]["test"] and item.get("executable")):
            executables.add(item["executable"])
    if len(executables) != 1:
        raise RuntimeError("expected one e2e_test unit test executable from Cargo")
    return executables.pop()


def check_result(label, result, error):
    expected = error or "1 passed; 0 failed"
    matched = error in result.stdout if error else re.search(r"\b1 passed; 0 failed\b", result.stdout)
    if (result.returncode == 0) != (error is None) or not matched:
        raise RuntimeError(f"{label}: exit {result.returncode}, expected {expected!r}: {result.stdout[-1200:]}")
    print(f"PASS windows.e2e-receipt {label}", flush=True)


def junction(link, target):
    # Keep both paths out of the PowerShell program text.
    subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
         "New-Item -ItemType Junction -Path $env:LINK_PATH -Target $env:LINK_TARGET -ErrorAction Stop | Out-Null"],
        env=dict(os.environ, LINK_PATH=str(link), LINK_TARGET=str(target)), check=True, timeout=30,
    )


def inspect_receipt(executable, work, unc):
    issued = json.loads(Path(os.environ[RECEIPT]).read_text(encoding="utf-8"))
    binary = Path(os.environ["CARGO_BIN_EXE_rustfs"])

    def probe(label, patch=None, *, error=None, override=None, missing=False):
        env = dict(os.environ, RUSTFS_E2E_RECEIPT_TEST_CHILD="1")
        if override:
            env["CARGO_BIN_EXE_rustfs"] = override
        if missing:
            del env[RECEIPT]
        elif patch:
            path = work / f"{label}.json"
            path.write_text(json.dumps({**issued, **patch}), encoding="utf-8")
            env[RECEIPT] = str(path)
        result = subprocess.run(
            [executable, "--exact", TEST, "--nocapture"], env=env, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, encoding="utf-8", errors="replace", timeout=90,
        )
        check_result(label, result, error)

    probe("as-issued")
    paths = {key: issued[key].removeprefix(VERBATIM) for key in ("workspace", "binary")}
    probe("ordinary", paths)
    probe("verbatim", {key: VERBATIM + value for key, value in paths.items()})
    probe("case", {key: value.swapcase() for key, value in paths.items()})
    workspace_link, binary_link = work / "source link", work / "binary link"
    junction(workspace_link, Path.cwd())
    try:
        junction(binary_link, binary.parent)
        try:
            probe("junction", {"workspace": str(workspace_link), "binary": str(binary_link / binary.name)})
        finally:
            binary_link.rmdir()
    finally:
        workspace_link.rmdir()

    if unc:
        # Exercise the same local share on both sides, not share-to-drive equivalence.
        local = paths["binary"]
        if len(local) < 3 or local[1:3] != ":\\":
            raise RuntimeError("--unc requires a drive-letter binary path")
        share = "\\\\localhost\\" + local[0] + "$" + local[2:]
        with open(share, "rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        identity = json.loads(Path(str(binary) + ".e2e.json").read_text(encoding="utf-8"))
        if digest != identity["binary_sha256"]:
            raise RuntimeError("loopback share did not resolve to the candidate")
        probe("unc", {"binary": share}, override=share)
        probe("verbatim-unc", {"binary": VERBATIM + "UNC\\" + share[2:]}, override=share)

    probe("missing", missing=True, error="missing E2E run receipt")
    probe("schema", {"schema": 0}, error=MISMATCH)
    probe("relative", {"binary": binary.name}, error=MISMATCH)
    probe("other-workspace", {"workspace": str(work)}, error=MISMATCH)
    probe("other-executable", {"binary": executable}, error=MISMATCH)
    probe("size", {"size": issued["size"] + 1}, error=MISMATCH)
    probe("modified", {"modified_ns": issued["modified_ns"] + 100}, error=MISMATCH)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--unc", action="store_true", help="also require local administrative share access")
    parser.add_argument("--inspect", metavar="EXE", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("This case requires native Windows.")
    if args.inspect:
        with tempfile.TemporaryDirectory() as directory:
            inspect_receipt(args.inspect, Path(directory), args.unc)
        return

    build = subprocess.run(
        ["cargo", "test", "--locked", "-p", "e2e_test", "--lib", "--no-run",
         "--message-format=json-render-diagnostics"],
        stdout=subprocess.PIPE, encoding="utf-8", check=True,
    )
    command = [sys.executable, "scripts/e2e_binary.py", "run", "--features", "e2e-test-hooks", "--",
               sys.executable, str(Path(__file__).resolve()), "--inspect", harness_path(build.stdout)]
    if args.unc:
        command.append("--unc")
    subprocess.run(command, check=True)
    wrong_features = subprocess.run(
        [sys.executable, "scripts/e2e_binary.py", "run", "--features", "e2e-test-hooks,missing-feature",
         "--", sys.executable, "-c", "pass"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8", errors="replace", timeout=90,
    )
    check_result("wrong-features", wrong_features, "E2E binary build features/profile differ")


if __name__ == "__main__":
    main()
