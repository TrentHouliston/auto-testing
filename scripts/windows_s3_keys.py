"""Check Windows path-segment rejection on an isolated local RustFS volume."""

import argparse
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time

from lib.s3_sigv4 import CaseFailed, EndpointUnavailable, SigV4Client, require_error, require_status


CONTROLS = {
    "folder/end with space/file.txt": b"space",
    "folder/!@#$%^&()/file.txt": b"punctuation",
    "'quotes'/double/file.txt": b"quotes",
}
REJECTED = (
    "folder/end with space /file.txt",
    "folder/!@#$%^&*()/file.txt",
    "'quotes'/\"double\"/file.txt",
)


def verify_controls(client, bucket):
    listing = client.request("GET", bucket, query={"list-type": "2"})
    require_status(listing, 200, "ListObjectsV2")
    root = listing.xml()
    keys = [node.text for node in root.findall("{*}Contents/{*}Key")]
    if root.findtext("{*}IsTruncated") != "false" or sorted(keys) != sorted(CONTROLS):
        raise CaseFailed(f"expected only the control keys in a complete listing, got {keys!r}")
    for key, original in CONTROLS.items():
        response = client.request("GET", f"{bucket}/{key}")
        require_status(response, 200, f"GET {key}")
        if response.body != original:
            raise CaseFailed(f"control object changed: {key!r}")


def exercise(client):
    bucket = "/windows-key-positions"
    require_status(client.request("PUT", bucket), 200, "CreateBucket")
    for key, body in CONTROLS.items():
        require_status(client.request("PUT", f"{bucket}/{key}", body=body), 200, f"PUT {key}")
    verify_controls(client, bucket)
    for key in REJECTED:
        result = client.request("PUT", f"{bucket}/{key}", body=b"must not be stored")
        require_error(result, 400, ["InvalidArgument"], f"PUT {key}")
        verify_controls(client, bucket)
        print(f"PASS rejected {key!r} without changing the listing or control objects")


def run(binary):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{sock.getsockname()[1]}"
    client = SigV4Client(f"http://{address}", secrets.token_hex(9), secrets.token_hex(15), timeout=10)
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("RUSTFS_", "AWS_", "MINIO_"))}
    env.update(RUSTFS_ACCESS_KEY=client.access_key, RUSTFS_SECRET_KEY=client.secret_key,
               RUSTFS_CONSOLE_ENABLE="false", NO_PROXY="*")
    with tempfile.TemporaryDirectory() as root:
        disk = Path(root) / "disk"
        disk.mkdir()
        with subprocess.Popen([binary, "--address", address, disk], cwd=root, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as proc:
            try:
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline and proc.poll() is None:
                    try:
                        if client.request("GET", "/health/ready", sign=False, timeout=1).status == 200:
                            break
                    except EndpointUnavailable:
                        pass
                    time.sleep(0.1)
                else:
                    raise CaseFailed(f"RustFS failed to become ready (exit code {proc.poll()})")
                exercise(client)
            finally:
                if proc.poll() is None:
                    proc.kill()
                proc.wait(timeout=10)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("This case requires native Windows.")
    run(args.binary.resolve(strict=True))
    print("PASS windows.s3-key-positions")
