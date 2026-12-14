"""Restart a 1.0.7 deployment with a four-drive pool and a six-drive pool."""

import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import subprocess
from types import SimpleNamespace

from .lib.s3_sigv4 import SigV4Client, require_status
from .local_rustfs import local_rustfs

POOLS = (("pool-a", 4), ("pool-b", 6))
BUCKET = "mixed-width-restart"
RECORDS = ("format.json", "pool.bin", "pool.bin.identity", "config/erasure-ec-lock.json",
           "format.json.bootstrap", "format.json.bootstrap.done")


@contextmanager
def disposable_volumes(root):
    root = root.resolve(strict=True)
    if any(char.isspace() for char in str(root)):
        raise ValueError("Volume paths must not contain whitespace")
    mounts = [root / pool / f"disk{i}" for pool, width in POOLS for i in range(1, width + 1)]
    if len({mount.stat().st_dev for mount in mounts}) != len(mounts):
        raise ValueError("Expected ten independent filesystems")
    name = "mixed-width-" + secrets.token_hex(12)
    drives = [mount / name for mount in mounts]
    with ExitStack() as cleanup:
        for drive in drives:
            drive.mkdir(mode=0o700)
            cleanup.callback(shutil.rmtree, drive)
        volumes = " ".join(str(root / pool / f"disk{{1...{width}}}" / name) for pool, width in POOLS)
        yield drives, volumes


def authority(drives):
    snapshot = {}
    for index, drive in enumerate(drives):
        system = drive / ".rustfs.sys"
        for record in RECORDS:
            path = system / record
            for file in ([path] if path.is_file() else path.rglob("*")):
                if file.is_file():
                    snapshot[index, str(file.relative_to(system))] = hashlib.sha256(file.read_bytes()).hexdigest()
    return snapshot


def check_layout(drives, keys):
    offset = 0
    keys_by_pool = []
    for pool, width in POOLS:
        members = drives[offset:offset + width]
        formats = [json.loads((drive / ".rustfs.sys/format.json").read_bytes())["xl"] for drive in members]
        expected = [fmt["this"] for fmt in formats]
        if len(set(expected)) != width or any(fmt["sets"] != [expected] for fmt in formats):
            raise RuntimeError(f"Unexpected {pool} disk membership")
        present = {key for key in keys if (members[0] / BUCKET / key / "xl.meta").is_file()}
        if not present:
            raise RuntimeError(f"No seeded object landed on {pool}")
        keys_by_pool.append(present)
        offset += width
    if set.union(*keys_by_pool) != set(keys) or set.intersection(*keys_by_pool):
        raise RuntimeError("Seeded objects do not map to exactly one pool")
    return [len(present) for present in keys_by_pool]


def run(source, candidate, mount_root, artifacts):
    version = subprocess.check_output([source, "--version"], text=True, timeout=10).splitlines()[0]
    if version != "rustfs 1.0.7":
        raise ValueError(f"Expected RustFS 1.0.7 as the source, got {version!r}")
    artifacts.mkdir(parents=True, exist_ok=False)
    credentials = SimpleNamespace(access_key=secrets.token_hex(12), secret_key=secrets.token_hex(24))
    objects = {f"object-{i:02d}": hashlib.shake_256(f"rustfs-object-{i}".encode()).digest(131072 + i)
               for i in range(24)}

    with disposable_volumes(mount_root) as (drives, volumes):
        def start(binary, phase):
            work = artifacts / phase
            work.mkdir()
            return local_rustfs(binary, credentials, work, {"RUSTFS_VOLUMES": volumes})

        def expect_refusal(phase, reason):
            before = authority(drives)
            try:
                with start(candidate, phase):
                    pass
            except RuntimeError as error:
                logs = artifacts / phase
                files = [logs / "server.log", *(logs / "logs").glob("rustfs.log*")]
                if not str(error).startswith("RustFS exited during startup") or not any(
                    reason in file.read_text(errors="replace") for file in files
                ):
                    raise RuntimeError(f"{phase}: expected startup refusal containing {reason!r}") from error
            else:
                raise RuntimeError(f"{phase}: candidate accepted an invalid layout")
            if authority(drives) != before:
                raise RuntimeError(f"{phase}: startup refusal changed pool metadata")

        def verify_objects(port, *, seed=False):
            client = SigV4Client(f"http://127.0.0.1:{port}", credentials.access_key, credentials.secret_key)
            if seed:
                require_status(client.request("PUT", f"/{BUCKET}"), 200, "create bucket")
            for key, body in objects.items():
                path = f"/{BUCKET}/{key}"
                if seed:
                    require_status(client.request("PUT", path, body=body), 200, f"seed {key}")
                response = client.request("GET", path)
                require_status(response, 200, f"read {key}")
                if response.body != body:
                    raise RuntimeError(f"Payload changed on {key}")

        expect_refusal("fresh", "erasure stripe width mismatch")
        with start(source, "seed") as port:
            verify_objects(port, seed=True)
        with start(source, "source-restart") as port:
            verify_objects(port)
        distribution = check_layout(drives, objects)
        before = authority(drives)
        for index in range(len(drives)):
            for path in ("format.json", "pool.bin/xl.meta", "pool.bin.identity/xl.meta"):
                if (index, path) not in before:
                    raise RuntimeError(f"Missing source record {index}/{path}")
        with start(candidate, "upgrade") as port:
            verify_objects(port)
        if authority(drives) != before:
            raise RuntimeError("Candidate changed the persisted pool metadata")

        for drive in drives:
            identity = drive / ".rustfs.sys/pool.bin.identity"
            identity.rename(identity.with_name("saved-pool-identity"))
        expect_refusal("missing-identity", "pool metadata")
        print(f"UPG-MIXED-WIDTH-RESTART PASS: {len(objects)} objects across pools {distribution}, "
              f"{len(before)} metadata files unchanged, fresh and unidentified layouts refused")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-bin", type=Path, required=True)
    parser.add_argument("--candidate-bin", type=Path, required=True)
    parser.add_argument("--mount-root", type=Path, required=True)
    parser.add_argument("--artifacts", type=Path, required=True)
    args = parser.parse_args()
    run(args.source_bin.resolve(), args.candidate_bin.resolve(), args.mount_root, args.artifacts.resolve())


if __name__ == "__main__":
    main()
