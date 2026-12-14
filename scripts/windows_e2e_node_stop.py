"""Exercise RustFS's private-console stop helper from a Windows process group."""

import ctypes
import os
from pathlib import Path
from queue import Queue
import runpy
import signal
import subprocess
import sys
import tempfile
from threading import Thread
import time


PYTHON = [sys.executable, "-I", "-S"]
SELF = str(Path(__file__).resolve())
HELPER = "scripts/e2e_windows_ctrl_c.py"
UNCONFIRMED = b"RuntimeError: node ownership was not confirmed"
SHARED = b"RuntimeError: refusing Ctrl+C on a shared or unexpected console"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def fixture(work, name, shared_pid=None):
    kernel = ctypes.WinDLL("kernel32")
    expected = {os.getpid()}
    if shared_pid:
        require(kernel.AttachConsole(int(shared_pid)), "peer could not join the test console")
        expected.add(int(shared_pid))
    members = (ctypes.c_ulong * 2)()
    require(kernel.GetConsoleProcessList(members, len(members)) == len(expected)
            and set(members[:len(expected)]) == expected, "unexpected fixture console members")

    def received(*_):
        (work / f"{name}.signal").touch()
        raise SystemExit(0)

    signal.signal(signal.SIGINT, received)
    (work / f"{name}.ready").touch()
    deadline = time.monotonic() + 60
    while not (work / "done").exists():
        require(time.monotonic() < deadline, "fixture timed out")
        time.sleep(0.05)
    (work / f"{name}.done").touch()


def check_reply(output, status, stderr, rejection):
    if rejection is None:
        require(output == b"?" and status == 0, f"private stop failed: {stderr!r}")
        return
    # A persistently shared console is rejected before the ownership question.
    allowed = (b"", b"?") if rejection == SHARED else (b"?",)
    require(output in allowed and status != 0 and stderr.rstrip().endswith(rejection),
            f"expected {rejection!r}, got {output!r}, exit {status}: {stderr!r}")


def request(node, rejection=None):
    require(node.poll() is None, "fixture exited before attachment")
    command = [*PYTHON, HELPER, str(node.pid)]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          creationflags=subprocess.DETACHED_PROCESS) as helper:
        try:
            first = Queue()
            Thread(target=lambda: first.put(helper.stdout.read(1)), daemon=True).start()
            question = first.get(timeout=12)
            # Recheck the original process handle after attachment, before confirming.
            require(node.poll() is None, "fixture exited before confirmation")
            confirm = question == b"?" and rejection != UNCONFIRMED
            tail, stderr = helper.communicate(b"!" if confirm else b"", timeout=10)
            check_reply(question + tail, helper.returncode, stderr, rejection)
        finally:
            if helper.poll() is None:
                helper.kill()
                helper.wait(timeout=4)


def exercise(work):
    require(os.environ.get("RUSTFS_E2E_PYTHON") == sys.executable, "--run did not export its interpreter")
    children = {}
    try:
        for name in ("target", "sentinel", "shared", "peer"):
            command = [*PYTHON, SELF, name, str(work)]
            flags = subprocess.CREATE_NEW_CONSOLE
            if name == "peer":
                command.append(str(children["shared"].pid))
                flags = subprocess.DETACHED_PROCESS
            child = children[name] = subprocess.Popen(command, creationflags=flags)
            deadline = time.monotonic() + 10
            while not (work / f"{name}.ready").exists():
                require(child.poll() is None and time.monotonic() < deadline, f"{name} failed to start")
                time.sleep(0.05)

        request(children["target"], UNCONFIRMED)
        request(children["shared"], SHARED)
        require(all(p.poll() is None for p in children.values()) and not any(work.glob("*.signal")),
                "a rejected request interrupted a fixture")
        request(children["target"])
        require(children["target"].wait(timeout=8) == 0 and (work / "target.signal").exists(),
                "target did not handle Ctrl+C")
        require(all(children[n].poll() is None for n in ("sentinel", "shared", "peer")),
                "another fixture was interrupted")
    finally:
        (work / "done").touch()
        for child in children.values():
            try:
                child.wait(timeout=4)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=4)

    for name in ("sentinel", "shared", "peer"):
        require(children[name].returncode == 0 and (work / f"{name}.done").exists(),
                f"{name} did not exit cooperatively")
    require({p.name for p in work.glob("*.signal")} == {"target.signal"}, "unexpected Ctrl+C recipient")
    (work / "passed").touch()


def main():
    env = os.environ.copy()
    env.pop("RUSTFS_E2E_PYTHON", None)
    # Use the real runner's process group and keep a Job owner outside the
    # controller so even a hung launcher cannot leave console children behind.
    command_process = runpy.run_path("scripts/e2e_windows_job.py")["command_process"]
    with tempfile.TemporaryDirectory() as directory:
        command = [*PYTHON, HELPER, "--run", *PYTHON, SELF, "exercise", directory]
        with command_process(command, env=env) as job:
            require(job.process.wait(timeout=100) == 0, "cluster launcher failed")
        require((Path(directory) / "passed").is_file(), "--run did not finish the controller")
    print("PASS windows.e2e-node-stop")


if __name__ == "__main__":
    if os.name != "nt":
        sys.exit("This case requires native Windows.")
    if len(sys.argv) == 1:
        main()
    elif sys.argv[1] == "exercise":
        exercise(Path(sys.argv[2]))
    else:
        fixture(Path(sys.argv[2]), sys.argv[1], *sys.argv[3:])
