#!/usr/bin/env python3
"""S3C-1305 companion for macOS. Only starts a private, temporary RustFS."""

import argparse
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
from types import SimpleNamespace
from uuid import UUID

if __package__:
    from .lib.s3_sigv4 import CaseFailed, SigV4Client, require_status
    from .local_rustfs import HOST, local_rustfs
else:
    from lib.s3_sigv4 import CaseFailed, SigV4Client, require_status
    from local_rustfs import HOST, local_rustfs


BUCKET = "s3c1305-long"
LENGTHS = (1017, 1036)


def key_for(disk, length):
    # The rollback path adds one UUID directory and the .bkp suffix to xl.meta.
    base = disk / BUCKET
    size = length - len(os.fsencode(base / str(UUID(int=0)) / "xl.meta.bkp")) - 1
    segment = "s" * 95 + "/"
    if size < 8:
        raise CaseFailed("Temporary directory leaves too little space for a key")
    key = f"{length}/" + segment * ((size - 6) // len(segment))
    return key.ljust(size, "k")


def verify(client, disk, length, key, expected, phase):
    response = client.request("GET", f"/{BUCKET}/{key}")
    require_status(response, 200, f"{phase} GET at {length} bytes")
    if response.body != expected:
        raise CaseFailed(f"{phase}: wrong object contents at {length} bytes")
    # Inspect the parent, never the overlong backup path itself.
    if sorted(os.listdir(disk / BUCKET / key)) != ["xl.meta"]:
        raise CaseFailed(f"{phase}: unexpected rollback residue at {length} bytes")


def run(binary):
    if sys.platform != "darwin":
        raise CaseFailed("S3C-1305 long rollback paths require macOS")
    credentials = SimpleNamespace(access_key="overwrite1305", secret_key=secrets.token_hex(24))
    with tempfile.TemporaryDirectory(prefix="s3c1305-", dir="/private/tmp") as tmp:
        root = Path(tmp)
        disk = root / "data"
        keys = {length: key_for(disk, length) for length in LENGTHS}
        env = {"NO_PROXY": "*", "no_proxy": "*"}
        with local_rustfs(binary, credentials, root, env) as port:
            client = SigV4Client(f"http://{HOST}:{port}", credentials.access_key, credentials.secret_key)
            require_status(client.request("PUT", f"/{BUCKET}"), 200, "create bucket")
            for length, key in keys.items():
                for payload in (b"a" * 4096, b"b" * 4096):
                    response = client.request("PUT", f"/{BUCKET}/{key}", body=payload)
                    require_status(response, 200, f"PUT at {length} bytes")
                    verify(client, disk, length, key, payload, "write")
        with local_rustfs(binary, credentials, root, env) as port:
            client = SigV4Client(f"http://{HOST}:{port}", credentials.access_key, credentials.secret_key)
            for length, key in keys.items():
                verify(client, disk, length, key, b"b" * 4096, "restart")
                print(json.dumps({"case": "S3C-1305", "backupBytes": length,
                                  "checked": "write, overwrite, restart"}), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rustfs-bin", type=Path, required=True)
    run(parser.parse_args().rustfs_bin)
