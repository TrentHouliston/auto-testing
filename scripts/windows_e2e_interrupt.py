"""Exercise scripts/e2e_binary.py run in a private Windows console."""

import ctypes
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time


PYTHON = sys.executable
SCRIPT = str(Path(__file__).resolve())
MODES = ("normal", "exception", "ctrl-c", "ctrl-break")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def payload(work, mode):
    # Leave a live descendant even on a clean exit. Bound its lifetime on a broken runner.
    child = subprocess.Popen([PYTHON, "-c", "import time; time.sleep(150)"], stdin=subprocess.DEVNULL)
    state = [os.getppid(), os.getpid(), child.pid, os.environ["RUSTFS_E2E_BINARY_RECEIPT"]]
    pending = work / "pending"
    pending.write_text(json.dumps(state), encoding="utf-8")
    pending.replace(work / "ready")
    deadline = time.monotonic() + 120
    while not (work / "finish").exists():
        require(time.monotonic() < deadline, "controller timed out")
        time.sleep(0.05)
    if mode == "exception":
        raise RuntimeError("intentional payload failure")


def console_members(kernel):
    buf = (ctypes.c_uint32 * 32)()
    count = kernel.GetConsoleProcessList(buf, len(buf))
    require(0 < count <= len(buf), "cannot identify console members")
    return set(buf[:count])


def check_status(mode, status, received):
    if mode == "ctrl-break":
        require(status == 128 + signal.SIGBREAK, "wrapper did not handle SIGBREAK")
    elif mode == "ctrl-c":
        # CPython reports an unhandled KeyboardInterrupt as STATUS_CONTROL_C_EXIT on Windows.
        require(received == ["ctrl-c"] and status == 0xC000013A, f"unexpected CTRL+C outcome: {received}, {status}")
    else:
        require(status == int(mode == "exception"), f"unexpected wrapper exit code {status}")


def controller(work, mode):
    import _winapi

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    require(console_members(kernel) == {os.getpid()}, "refusing to signal a shared console")
    require(kernel.SetConsoleCtrlHandler(None, False), "cannot enable CTRL+C handling")
    received = []
    signal.signal(signal.SIGINT, lambda *_: received.append("ctrl-c"))
    binary = (Path(os.environ.get("CARGO_TARGET_DIR", "target")) / "debug/rustfs.exe").resolve()
    lock = binary.with_name(binary.name + ".e2e.lock")
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if mode == "ctrl-break" else 0
    command = [PYTHON, "scripts/e2e_binary.py", "run", "--features", "e2e-test-hooks", "--",
               PYTHON, SCRIPT, "payload", str(work), mode]
    proc = subprocess.Popen(command, stdin=subprocess.DEVNULL, creationflags=flags)
    handles = []
    try:
        deadline = time.monotonic() + 120
        ready = work / "ready"
        while not ready.exists():
            require(proc.poll() is None and time.monotonic() < deadline, "wrapper payload did not start")
            time.sleep(0.05)
        launcher, parent, child, filename = json.loads(ready.read_text(encoding="utf-8"))
        receipt = Path(filename)
        require(receipt.is_file(), "missing run receipt")
        require(lock.read_text().strip() == f"pid={proc.pid}", "wrapper does not own the lock")
        for pid in (launcher, parent, child):
            handle = _winapi.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
            handles.append(handle)
            require(_winapi.WaitForSingleObject(handle, 0) == _winapi.WAIT_TIMEOUT, "premature exit")
        if mode == "ctrl-c":
            owned = {os.getpid(), proc.pid, launcher, parent, child}
            require(console_members(kernel) == owned, "refusing to signal an unexpected console member")
            require(kernel.GenerateConsoleCtrlEvent(signal.CTRL_C_EVENT, 0), "cannot deliver CTRL+C")
        elif mode == "ctrl-break":
            proc.send_signal(signal.CTRL_BREAK_EVENT)
        else:
            (work / "finish").touch()
        status = proc.wait(timeout=90)
        check_status(mode, status, received)
        for handle in handles:
            require(_winapi.WaitForSingleObject(handle, 0) == _winapi.WAIT_OBJECT_0, "surviving descendant")
        require(not lock.exists() and not receipt.parent.exists(), "leftover lock or receipt directory")
    finally:
        for handle in handles:
            _winapi.CloseHandle(handle)
        if proc.poll() is None:
            (work / "finish").touch(exist_ok=True)
            try:
                proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def run(mode):
    # The sentinel stays outside both the job and the dedicated console.
    with tempfile.TemporaryDirectory() as directory, subprocess.Popen(
        [PYTHON, "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE
    ) as sentinel:
        with tempfile.TemporaryFile() as log:
            result = subprocess.run(
                [PYTHON, "-u", SCRIPT, "controller", directory, mode],
                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                creationflags=subprocess.CREATE_NEW_CONSOLE, timeout=270,
            )
            if result.returncode:
                log.seek(0)
                raise RuntimeError(f"{mode} failed: {log.read().decode(errors='replace')}")
        require(sentinel.poll() is None, "unrelated sentinel was interrupted")
    print(f"PASS windows.e2e-interrupt {mode}", flush=True)


if __name__ == "__main__":
    if os.name != "nt":
        sys.exit("This case requires native Windows.")
    if len(sys.argv) == 1:
        for scenario in MODES:
            run(scenario)
    else:
        role, path, scenario = sys.argv[1:]
        {"controller": controller, "payload": payload}[role](Path(path), scenario)
