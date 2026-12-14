"""Observe the persisted handoff from system buckets to the sole fixture bucket."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import json
import os
import subprocess
from tempfile import TemporaryDirectory
from threading import Event

from .expansion_disk import _directory, _file, capture_pools


def ordered_roots(roots):
    result = []
    for disks, layout in zip(roots, capture_pools(roots), strict=True):
        members, = layout["sets"]
        result.extend(dict(disks)[endpoint] for endpoint in members)
    return result


def read_heads(drives):
    heads = []
    for drive in drives:
        with _directory(drive, ".rustfs.sys", "pool.bin") as directory:
            _, data = _file(directory, "xl.meta", retain=True)
        heads.append(data)
    return tuple(heads)


def record(drives, stopped):
    # Retain small immutable heads in memory only. Replacing one replica can
    # race the read. The native codec rejects torn and uncommitted generations.
    seen = {}
    retained = 0
    while not stopped.is_set():
        try:
            heads = read_heads(drives)
        except (FileNotFoundError, ValueError):
            stopped.wait(0.001)
            continue
        digest = tuple(hashlib.sha256(head).digest() for head in heads)
        if digest not in seen:
            retained += sum(map(len, heads))
            if retained > 32 * 1024 * 1024 or len(seen) >= 512:
                raise AssertionError("Exceeded the bounded return checkpoint capture")
            seen[digest] = heads
        stopped.wait(0.001)
    return list(seen.values())


@contextmanager
def capture(roots):
    drives = ordered_roots(roots)
    stopped = Event()
    with ThreadPoolExecutor(max_workers=1) as workers:
        future = workers.submit(record, drives, stopped)
        try:
            yield future
        finally:
            stopped.set()


def write_heads(directory, name, heads):
    paths = []
    for index, data in enumerate(heads):
        path = os.path.join(directory, f"{name}-{index}")
        with open(path, "wb") as handle:
            handle.write(data)
        paths.append(path)
    return paths


def read_capacity(reader, roots, count, size, snapshots):
    """Compare every matching handoff with the stopped, released reservation."""
    width = len(roots[0])
    terminal = read_heads(ordered_roots(roots))
    matched = None
    with TemporaryDirectory(prefix="return-checkpoint-") as directory:
        after = write_heads(directory, "terminal", terminal)
        for heads in snapshots:
            before = write_heads(directory, "checkpoint", heads)
            process = subprocess.run(
                [reader, "capacity", str(width), str(count), str(size), *before, *after],
                capture_output=True, check=False, timeout=60,
            )
            if process.returncode == 3:
                continue  # No committed system-to-user handoff in this sample.
            if process.returncode:
                raise AssertionError("Return reservation failed its offline capacity proof")
            proof = json.loads(process.stdout)
            if not isinstance(proof, dict) or (matched is not None and proof != matched):
                raise AssertionError("Conflicting return reservation proofs")
            matched = proof
    if matched is None:
        raise AssertionError("Missing the committed checkpoint before the fixture bucket drain")
    return matched
