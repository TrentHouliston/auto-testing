"""Check the RustFS Windows child helper with two disposable echo processes."""

from contextlib import contextmanager
import os
from pathlib import Path
from queue import Empty, Queue
import subprocess
import sys
from threading import Thread


PYTHON = [sys.executable, "-I", "-S"]
ECHO = "import sys\nfor data in sys.stdin.buffer:\n    sys.stdout.buffer.write(data)"
IDENTITY_ERROR = b"RuntimeError: E2E child identity changed or the process already exited"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


@contextmanager
def worker():
    with subprocess.Popen([*PYTHON, "-u", "-c", ECHO], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=5)


def ping(proc, token):
    proc.stdin.write(token)
    proc.stdin.flush()
    response = Queue()
    Thread(target=lambda: response.put(proc.stdout.readline()), daemon=True).start()
    return response


def require_paused(response):
    try:
        response.get(timeout=0.5)
    except Empty:
        return
    raise RuntimeError("suspended worker replied or its pipe closed")


def check_result(result, action, wrong_pid):
    if wrong_pid:
        require(result.returncode != 0 and result.stderr.rstrip().endswith(IDENTITY_ERROR),
                f"expected a child identity rejection, got exit {result.returncode}: {result.stderr!r}")
    else:
        require(result.returncode == 0, f"failed to {action}: {result.stderr!r}")


def control(target, action, wrong_pid=None):
    # Match the Rust fixture's -c invocation. Pass the original handle in this parent.
    script = Path("scripts/e2e_windows_child.py").read_text(encoding="utf-8")
    command = [*PYTHON, "-c", script, str(int(target._handle)), str(wrong_pid or target.pid), action]
    result = subprocess.run(command, capture_output=True, timeout=10)
    check_result(result, action, wrong_pid is not None)


def main():
    with worker() as target, worker() as sentinel:
        for proc in (target, sentinel):
            require(ping(proc, b"ready\n").get(timeout=5) == b"ready\n", "worker unavailable")
        control(target, "crash", sentinel.pid)
        require(ping(target, b"valid\n").get(timeout=5) == b"valid\n", "wrong-PID request affected child")

        control(target, "suspend")
        pending = ping(target, b"resumed\n")
        require(ping(sentinel, b"alive\n").get(timeout=5) == b"alive\n", "sentinel stopped")
        require_paused(pending)
        control(target, "resume")
        require(pending.get(timeout=5) == b"resumed\n", "the same process did not resume")

        control(target, "crash")
        require(target.wait(timeout=5) == 0x52534653, "wrong injected exit status")
        require(ping(sentinel, b"after\n").get(timeout=5) == b"after\n", "crash affected sentinel")
        sentinel.stdin.close()
        require(sentinel.wait(timeout=5) == 0, "unrelated child did not exit normally")
    print("PASS windows.e2e-child")


if __name__ == "__main__":
    if os.name != "nt":
        sys.exit("This case requires native Windows.")
    main()
