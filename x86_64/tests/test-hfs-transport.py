#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Validate actual formatter-generated regular files; never mount or repair."""
import argparse
import importlib.util
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
here = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("hfs_fixture", here/"make-hfs-transport.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class TestHFS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="xnu-hfs-test-", dir=ARGS.work_dir)
        cls.addClassCleanup(cls.temp.cleanup)
        cls.d = Path(cls.temp.name)
        cls.image = cls.d/"fixture.img"
        cls.result = m.generate(cls.image, ARGS.mkfs, ARGS.fsck)

    def test_metadata(self):
        meta = m.inspect(self.image)
        self.assertEqual(meta["volume_name"], m.LABEL)
        self.assertEqual(meta["bytes"], m.IMAGE_BYTES)
        self.assertEqual(meta["block_size"], 4096)
        self.assertEqual(meta["file_count"], 0)
        self.assertEqual(meta["btrees"]["catalog"]["leaf_records"], 2)
        self.assertTrue(meta["headers_match"] and meta["boot_blocks_zero"])
        self.assertTrue(self.result["fsck_no_write"])
        self.assertEqual(m.file_sha(self.image), self.result["sha256"])

    def test_repeatable_structure(self):
        path = self.d/"fresh.img"
        second = m.generate(path, ARGS.mkfs, ARGS.fsck)
        self.assertEqual(m.inspect(self.image), m.inspect(path))
        differ = []
        count = 0
        with self.image.open("rb") as a, path.open("rb") as b:
            off = 0
            while True:
                x, y = a.read(65536), b.read(65536)
                self.assertEqual(len(x), len(y))
                if not x:
                    break
                for i, (l, r) in enumerate(zip(x, y)):
                    if l != r:
                        count += 1
                        if len(differ) < 32:
                            differ.append(off+i)
                off += len(x)
        print("Formatter byte repeatability:", {"sha256_equal": self.result["sha256"] == second["sha256"],
                                                 "different_bytes": count,
                                                 "first_different_offsets": differ})

    def test_refuse_existing_and_unpinned(self):
        sentinel = self.d/"existing"
        sentinel.write_bytes(b"untouched")
        with self.assertRaises(ValueError):
            m.generate(sentinel, ARGS.mkfs, ARGS.fsck)
        self.assertEqual(sentinel.read_bytes(), b"untouched")
        link = self.d/"link"
        link.symlink_to(sentinel)
        with self.assertRaises(ValueError):
            m.generate(link, ARGS.mkfs, ARGS.fsck)
        self.assertTrue(link.is_symlink())
        with self.assertRaises(ValueError):
            m.inspect(link)
        wrong = self.d/"wrong"
        with self.assertRaises(ValueError):
            m.generate(wrong, sentinel, ARGS.fsck)
        self.assertFalse(wrong.exists())

    def modify(self, patches):
        # Operate solely on the test-owned regular image, restoring original
        # bytes after each negative case. Never call fsck on corrupt cases.
        fd = os.open(self.image, os.O_RDWR | os.O_NOFOLLOW)
        originals = []
        try:
            for off, value in patches:
                originals.append((off, os.pread(fd, len(value), off)))
                self.assertEqual(os.pwrite(fd, value, off), len(value))
            with self.assertRaises(ValueError):
                m.inspect(self.image)
        finally:
            for off, value in reversed(originals):
                os.pwrite(fd, value, off)
            os.close(fd)
        self.assertEqual(m.file_sha(self.image), self.result["sha256"])

    def test_reject_header_corruption(self):
        self.modify([(1024, b"XX")])
        self.modify([(0, b"\x01")])
        # First allocation extent extends outside volume (both header copies).
        off = 112 + 16
        self.modify([(1024+off, struct.pack(">I", 8192)),
                     (m.IMAGE_BYTES-1024+off, struct.pack(">I", 8192))])
        # Overlap allocation and extents files by pointing allocation at
        # extents file's first allocation block (both header copies).
        ext = m.inspect(self.image)["metadata_forks"]["extents"]["extents"][0][0]
        self.modify([(1024+off, struct.pack(">I", ext)),
                     (m.IMAGE_BYTES-1024+off, struct.pack(">I", ext))])

    def test_reject_catalog_and_bitmap_corruption(self):
        info = m.inspect(self.image)
        cat = info["metadata_forks"]["catalog"]["extents"][0][0] * m.BLOCK
        node_size = info["btrees"]["catalog"]["node_size"]
        # A nonempty pristine tree's root leaf is obtained from its header.
        with self.image.open("rb") as f:
            f.seek(cat+16)
            root = struct.unpack(">I", f.read(4))[0]
        self.modify([(cat + root*node_size + node_size-2, b"\0\0")])
        bit = info["metadata_forks"]["allocation"]["extents"][0][0]*m.BLOCK
        with self.image.open("rb") as f:
            f.seek(bit)
            original = f.read(1)[0]
        self.modify([(bit, bytes([original ^ 0x80]))])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mkfs", required=True, type=Path)
    parser.add_argument("--fsck", required=True, type=Path)
    parser.add_argument("--work-dir", required=True, type=Path)
    ARGS, rest = parser.parse_known_args()
    unittest.main(argv=[sys.argv[0], *rest], verbosity=2)
