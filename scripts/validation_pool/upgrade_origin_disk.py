"""Recreate an interrupted rebalance on the disposable two-pool upgrade fixture.

The caller stops every node for snapshot and restore. Only exact external
single-part copies are supported. The original files stay in private scratch,
outside the drives and evidence directory, until fixture teardown.
"""

from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import re
import shutil
import stat

from .expansion_disk import BUCKET, _directory, _file, _uuid, capture_object, capture_pools
from .pool_disk_probe import DIRECTORY_FLAGS


@contextmanager
def _child(parent, name, *, create=False, exclusive=False):
    if create:
        try:
            os.mkdir(name, mode=0o700, dir_fd=parent)
        except FileExistsError:
            if exclusive:
                raise
    fd = os.open(name, DIRECTORY_FLAGS, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def _regular(parent, name):
    info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("expected a private regular fixture file")


def _matches(parent, name, expected):
    receipt = _file(parent, name)[0]
    return all(receipt[field] == expected[field] for field in ("bytes", "sha256"))


def _copy(source, name, destination, output, expected):
    # The scratch filesystem and the per-drive mounts can be different.
    read_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    write_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(name, read_flags, dir_fd=source), "rb") as reader:
        info = os.fstat(reader.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != expected["bytes"]:
            raise ValueError("fixture file changed before copy")
        with os.fdopen(os.open(output, write_flags, 0o600, dir_fd=destination), "wb") as writer:
            shutil.copyfileobj(reader, writer)
    if not _matches(destination, output, expected):
        raise ValueError("copied fixture file differs from the snapshot")


def _shard_bytes(copies):
    return sum(row["parts"][0]["bytes"] for copy in copies.values() for row in copy["disks"])


def _data_dir(copy):
    return copy["disks"][0]["parts"][0]["dataDir"]


def _identity(root):
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("expected a physical fixture directory")
    return info.st_dev, info.st_ino


class _SavedOrigins:
    def __init__(self, roots, bucket, scratch):
        self.roots = roots
        self.bucket = bucket
        self.scratch = scratch
        self.formats = capture_pools(roots)
        self.drives = dict(disk for pool in roots for disk in pool)
        self.root_ids = {root: _identity(root) for root in self.drives.values()}
        self.originals = {}
        self.destinations = {}

    @property
    def moved(self):
        return tuple(self.destinations)

    def _check_drives(self):
        if any(_identity(root) != identity for root, identity in self.root_ids.items()):
            raise ValueError("fixture drive root was replaced")
        if capture_pools(self.roots) != self.formats:
            raise ValueError("fixture drive identity or slot changed")

    def _inspect(self, index, key):
        # capture_object intentionally ignores unrelated directory entries.
        # Here even one leftover shard or an empty object path disallows replay.
        present = False
        for _, root in self.roots[index]:
            opened = False
            try:
                with _directory(root, self.bucket, *key.split("/")) as directory:
                    opened = present = True
                    entries = set(os.listdir(directory))
                    if len(entries) != 2 or "xl.meta" not in entries:
                        raise ValueError("unexpected entries in the fixture object directory")
                    _regular(directory, "xl.meta")
                    data_dir = _uuid((entries - {"xl.meta"}).pop())
                    with _child(directory, data_dir) as parts:
                        if os.listdir(parts) != ["part.1"]:
                            raise ValueError("expected exactly one external part.1")
                        _regular(parts, "part.1")
            except FileNotFoundError:
                if opened:
                    raise
        if not present:
            return None
        return capture_object(
            self.roots[index:index + 1], self.bucket, key,
            formats=self.formats[index:index + 1], require_external=True,
        )

    def data_dir(self, index, key):
        return _data_dir((self.originals, self.destinations)[index][key])

    def metadata_paths(self, index, key):
        """Return metadata paths in physical slot order for the independent reader."""
        if index not in (0, 1) or key not in self.originals:
            raise ValueError("unknown fixture pool or key")
        self._check_drives()
        copy = self._inspect(index, key)
        if not copy:
            return ()
        return tuple(self.drives[row["endpoint"]] / self.bucket / key / "xl.meta" for row in copy["disks"])

    def _save(self, keys):
        with _directory(self.scratch) as backup:
            for key in keys:
                original = self._inspect(0, key)
                if not original or self._inspect(1, key):
                    raise ValueError("every original must be present only on P0")
                self.originals[key] = original
                for row in original["disks"]:
                    root = self.drives[row["endpoint"]]
                    stem = f"{key.split('/')[1]}-{row['slot']}"
                    with _directory(root, self.bucket, *key.split("/")) as directory:
                        _copy(directory, "xl.meta", backup, stem + ".meta", row["metadata"])
                        with _child(directory, _data_dir(original)) as parts:
                            _copy(parts, "part.1", backup, stem + ".part", row["parts"][0])

    def restore_moved(self):
        """Replay only proven P0 removals, after checking the entire batch."""
        if self.destinations:
            raise ValueError("origins have already been restored")
        self._check_drives()
        moved = {}
        pending = []
        with _directory(self.scratch) as backup:
            for key, original in self.originals.items():
                current, destination = self._inspect(0, key), self._inspect(1, key)
                if current == original and not destination:
                    continue
                if current or not destination or _data_dir(original) == _data_dir(destination):
                    raise ValueError("expected a complete move to a distinct P1 data directory")
                moved[key] = destination
                prefix, leaf = key.split("/")
                for row in original["disks"]:
                    stem = f"{leaf}-{row['slot']}"
                    part = row["parts"][0]
                    for name, expected in ((stem + ".meta", row["metadata"]), (stem + ".part", part)):
                        _regular(backup, name)
                        if not _matches(backup, name, expected):
                            raise ValueError("saved origin differs from its snapshot")
                    pending.append((prefix, leaf, stem, row))
            if not moved:
                raise ValueError("rebalance did not move any sampled object to P1")

            for prefix, leaf, stem, row in pending:
                root = self.drives[row["endpoint"]]
                part = row["parts"][0]
                with _directory(root) as drive, _child(drive, self.bucket, create=True) as bucket:
                    with _child(bucket, prefix, create=True) as parent:
                        with _child(parent, leaf, create=True, exclusive=True) as directory:
                            with _child(directory, part["dataDir"], create=True, exclusive=True) as parts:
                                _copy(backup, stem + ".part", parts, "part.1", part)
                            _copy(backup, stem + ".meta", directory, "xl.meta", row["metadata"])
        self.destinations = moved
        self.verify_overlap()

    def _verify(self, overlap):
        if not self.destinations:
            raise ValueError("no restored overlap to verify")
        self._check_drives()
        p0, p1 = {}, {}
        for key, original in self.originals.items():
            p0[key] = self._inspect(0, key)
            if p0[key] != original:
                raise ValueError("P0 no longer holds the exact original on its original slots")
            destination = self._inspect(1, key)
            if destination:
                p1[key] = destination
        if p1 != (self.destinations if overlap else {}):
            raise ValueError("P1 differs from the expected physical occupancy")
        return {
            "totalKeys": len(self.originals),
            "overlapKeys": len(self.destinations),
            "currentOverlapKeys": len(p1),
            "originalP0ShardBytes": _shard_bytes(self.originals),
            "currentP0ShardBytes": _shard_bytes(p0),
            "currentP1ShardBytes": _shard_bytes(p1),
        }

    def verify_overlap(self):
        return self._verify(True)

    def verify_retired(self):
        return self._verify(False)


def snapshot(roots, bucket, keys, scratch):
    """Save old single-PUT objects before rebalance on the stopped fixture."""
    roots = tuple(tuple(pool) for pool in roots)
    keys = tuple(keys)
    scratch = Path(scratch)
    if len(roots) != 2 or not BUCKET.fullmatch(bucket):
        raise ValueError("expected two fixture pools and a valid bucket")
    if not keys or len(set(keys)) != len(keys) or any(not re.fullmatch(r"before/[0-9]{3,}", key) for key in keys):
        raise ValueError("expected unique before/NNN fixture keys")
    sandbox = scratch.parent.resolve(strict=True)
    if any(sandbox not in root.resolve(strict=True).parents for pool in roots for _, root in pool):
        raise ValueError("scratch must be a new directory beside the fixture drives")
    saved = _SavedOrigins(roots, bucket, scratch)
    with _directory(sandbox) as parent:
        os.mkdir(scratch.name, mode=0o700, dir_fd=parent)
    saved._save(keys)
    return saved
