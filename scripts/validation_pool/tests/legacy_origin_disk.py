import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
import uuid

from scripts.validation_pool.upgrade_origin_disk import snapshot


BUCKET = "upgrade-fixtures"
KEYS = ("before/000", "before/001", "before/002")


class UpgradeOriginDiskTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.scratch = self.base / "private"
        self.deployment = str(uuid.uuid4())
        self.pools = [self.pool(0), self.pool(1)]
        self.origins = {key: self.put(0, key) for key in KEYS}

    def pool(self, index):
        sets = [[str(uuid.uuid4()) for _ in range(2)] for _ in range(2)]
        disks = []
        for row in sets:
            for disk in row:
                name = f"pool-{index}-disk-{len(disks)}"
                root = self.base / name
                info = {
                    "version": "1", "format": "xl", "id": self.deployment,
                    "xl": {"version": "3", "this": disk, "sets": sets, "distributionAlgo": "CRCMOD"},
                }
                (root / ".rustfs.sys").mkdir(parents=True)
                (root / ".rustfs.sys" / "format.json").write_text(json.dumps(info), encoding="utf-8")
                disks.append((name, root))
        return disks

    def paths(self, index, key):
        start = 2 * (int(key[-1]) % 2)
        return [root / BUCKET / key for _, root in self.pools[index][start:start + 2]]

    def put(self, index, key, data_dir=None):
        data_dir = data_dir or str(uuid.uuid4())
        for slot, path in enumerate(self.paths(index, key)):
            (path / data_dir).mkdir(parents=True)
            (path / "xl.meta").write_bytes(f"metadata-{key}-{index}-{slot}".encode())
            (path / data_dir / "part.1").write_bytes(bytes([index + slot]) * (16 + index))
        return data_dir

    def remove(self, index, key):
        for path in self.paths(index, key):
            shutil.rmtree(path)

    def move(self, key, data_dir=None):
        self.remove(0, key)
        return self.put(1, key, data_dir)

    def save(self, keys=KEYS):
        return snapshot([pool[::-1] for pool in self.pools], BUCKET, keys, self.scratch)

    def test_replays_all_moved_keys_and_verifies_physical_occupancy(self):
        saved = self.save()
        for key in KEYS[:2]:
            self.move(key)
        self.assertEqual(saved.metadata_paths(0, KEYS[0]), ())
        self.assertEqual(saved.metadata_paths(1, KEYS[2]), ())
        self.assertRaises(ValueError, saved.verify_retired)
        saved.restore_moved()
        self.assertEqual(saved.moved, KEYS[:2])
        self.assertRaises(ValueError, saved.restore_moved)
        expected = {
            "totalKeys": 3, "overlapKeys": 2, "currentOverlapKeys": 2,
            "originalP0ShardBytes": 96, "currentP0ShardBytes": 96, "currentP1ShardBytes": 68,
        }
        self.assertEqual(json.loads(json.dumps(saved.verify_overlap())), expected)
        for key in KEYS[:2]:
            for index in (0, 1):
                paths = tuple(path / "xl.meta" for path in self.paths(index, key))
                self.assertEqual(saved.metadata_paths(index, key), paths)
                for slot, path in enumerate(paths):
                    self.assertEqual(path.read_bytes(), f"metadata-{key}-{index}-{slot}".encode())
            self.remove(1, key)
        self.assertRaises(ValueError, saved.verify_overlap)
        self.assertEqual(saved.verify_retired(), {**expected, "currentOverlapKeys": 0, "currentP1ShardBytes": 0})

    def test_refuses_bad_inputs_and_existing_scratch(self):
        for keys in ((), ("../escape",), ("before/..",), (KEYS[0], KEYS[0])):
            self.assertRaises(ValueError, self.save, keys)
        self.assertRaises(ValueError, snapshot, self.pools[:1], BUCKET, KEYS, self.scratch)
        self.assertRaises(ValueError, snapshot, self.pools, "../escape", KEYS, self.scratch)
        self.assertRaises(ValueError, snapshot, self.pools, BUCKET, KEYS, self.pools[0][0][1] / "unsafe")
        self.scratch.mkdir()
        self.assertRaises(FileExistsError, self.save)

    def test_rejects_extra_part_or_shared_file(self):
        path = self.paths(0, KEYS[0])[0] / self.origins[KEYS[0]]
        (path / "part.2").write_bytes(b"unexpected")
        self.assertRaisesRegex(ValueError, "part.1", self.save)
        (path / "part.2").unlink()
        os.link(path / "part.1", self.base / "alias")
        self.assertRaisesRegex(ValueError, "private regular", snapshot, self.pools, BUCKET, KEYS, self.base / "other")

    def test_unchanged_or_preexisting_duplicate_is_not_a_move(self):
        saved = self.save()
        self.assertRaisesRegex(ValueError, "did not move", saved.restore_moved)
        self.put(1, KEYS[0])
        self.assertRaisesRegex(ValueError, "complete move", saved.restore_moved)
        self.remove(0, KEYS[0])
        self.remove(1, KEYS[0])
        self.assertRaisesRegex(ValueError, "complete move", saved.restore_moved)
        self.put(1, KEYS[0], self.origins[KEYS[0]])
        self.assertRaisesRegex(ValueError, "distinct", saved.restore_moved)

    def test_preflights_the_entire_batch_before_restoring_any_key(self):
        saved = self.save()
        for key in KEYS:
            self.move(key)
        last = self.paths(0, KEYS[-1])[1]
        last.mkdir()
        self.assertRaises(ValueError, saved.restore_moved)
        last.rmdir()
        saved_part = sorted(self.scratch.glob("*.part"))[-1]
        saved_part.write_bytes(b"X" * 16)
        self.assertRaisesRegex(ValueError, "snapshot", saved.restore_moved)
        self.assertFalse(any(path.exists() for key in KEYS for path in self.paths(0, key)))

    def test_rejects_partially_moved_set_and_changed_disk_mapping(self):
        saved = self.save()
        self.move(KEYS[0])
        shutil.rmtree(self.paths(1, KEYS[0])[0])
        self.assertRaisesRegex(ValueError, "every slot", saved.restore_moved)
        disks = [root / ".rustfs.sys" / "format.json" for _, root in self.pools[0][:2]]
        first, second = (path.read_bytes() for path in disks)
        disks[0].write_bytes(second)
        disks[1].write_bytes(first)
        self.assertRaisesRegex(ValueError, "drive identity", saved.restore_moved)

    def test_rejects_replaced_root_even_if_format_was_copied(self):
        saved = self.save()
        self.move(KEYS[0])
        root = self.pools[0][0][1]
        old = root.rename(self.base / "detached")
        shutil.copytree(old, root)
        self.assertRaisesRegex(ValueError, "drive root", saved.restore_moved)
        self.assertFalse(self.paths(0, KEYS[0])[0].exists())

    def test_streams_large_parts_and_recreates_cleaned_prefixes(self):
        key = KEYS[1]
        size = 4 * 1024 * 1024 + 128
        for path in self.paths(0, key):
            (path / self.origins[key] / "part.1").write_bytes(b"Z" * size)
        saved = self.save()
        self.move(key)
        for path in self.paths(0, key):
            path.parent.rmdir()
        saved.restore_moved()
        self.remove(1, key)
        self.assertEqual(saved.verify_retired()["currentP0ShardBytes"], 2 * size + 64)

    def test_never_writes_through_a_linked_parent(self):
        saved = self.save()
        self.move(KEYS[1])
        parent = self.paths(0, KEYS[1])[1].parent
        parent.rmdir()
        elsewhere = self.base / "elsewhere"
        elsewhere.mkdir()
        parent.symlink_to(elsewhere, target_is_directory=True)
        self.assertRaises(OSError, saved.restore_moved)
        self.assertFalse(list(elsewhere.iterdir()))
        self.assertFalse(self.paths(0, KEYS[1])[0].exists())

    def test_detects_changed_metadata_shards_and_residual_bytes(self):
        saved = self.save()
        destination = self.move(KEYS[0])
        saved.restore_moved()
        part = self.paths(1, KEYS[0])[0] / destination / "part.1"
        part.write_bytes(b"X" * 17)
        self.assertRaises(ValueError, saved.verify_overlap)
        self.assertRaises(ValueError, saved.verify_retired)
        self.remove(1, KEYS[0])
        directory = self.paths(0, KEYS[0])[0]
        for path in (directory / "xl.meta", directory / self.origins[KEYS[0]] / "part.1"):
            original = path.read_bytes()
            path.write_bytes(b"X" * len(original))
            self.assertRaises(ValueError, saved.verify_retired)
            path.write_bytes(original)
        residue = self.paths(1, KEYS[0])[0] / destination
        residue.mkdir(parents=True)
        (residue / "part.1").write_bytes(b"unreferenced")
        self.assertRaises(ValueError, saved.verify_retired)
