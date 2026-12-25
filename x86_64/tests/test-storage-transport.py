#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Independent offline validation of the GPT+ext2 transport fixture."""
import importlib.util
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
import uuid
import zlib

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("generator", HERE / "make-storage-transport.py")
GENERATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GENERATOR)


def parse_gpt(data):
    """Bounded parser for the expected 512-byte-sector synthetic GPT shape."""
    def need(ok, what):
        if not ok:
            raise ValueError(what)
    need(len(data) == 4194304, "wrong fixture size")
    count = len(data) // 512
    need(data[510:512] == b"\x55\xaa" and data[450] == 0xee and
         struct.unpack_from("<II", data, 454) == (1, count - 1),
         "protective MBR")
    need(data[:446] == bytes(446) and data[462:510] == bytes(48),
         "unexpected MBR payload or partition")
    records = []
    for where in (1, count - 1):
        header = data[where * 512:(where + 1) * 512]
        sig, rev, hlen, checksum, reserved, current, other, first, last, guid, entries, n, esize, crc = (
            struct.unpack_from("<8sIIIIQQQQ16sQIII", header, 0))
        need(sig == b"EFI PART" and rev == 0x10000 and hlen == 92 and reserved == 0,
             "GPT header shape")
        need(current == where and other == count - where and
             first == 34 and last == count - 34 and n == 128 and esize == 128 and
             entries == (2 if where == 1 else count - 33), "GPT layout")
        chk = bytearray(header[:hlen]); chk[16:20] = bytes(4)
        need(zlib.crc32(chk) == checksum, "GPT header CRC")
        need(entries * 512 + n * esize <= len(data), "GPT table bounds")
        table = data[entries * 512:entries * 512 + n * esize]
        need(zlib.crc32(table) == crc, "GPT table CRC")
        need(table[128:] == bytes(len(table) - 128), "extra partition")
        ty, unique, start, end, attrs = struct.unpack_from("<16s16sQQQ", table, 0)
        need(ty == uuid.UUID("0fc63daf-8483-4772-8e79-3d69d8477de4").bytes_le,
             "partition type")
        need(first <= start <= end <= last and start == 2048 and end == 6143 and attrs == 0,
             "partition range")
        need(unique != bytes(16) and guid != bytes(16), "partition GUID")
        records.append((guid, first, last, table, start, end))
    need(records[0] == records[1], "primary/backup mismatch")
    _, _, _, _, start, end = records[0]
    return data[start * 512:(end + 1) * 512]


def check_ext2(part):
    if len(part) != 2097152 or struct.unpack_from("<H", part, 1080)[0] != 0xef53:
        raise ValueError("ext2 superblock magic/size")
    if struct.unpack_from("<I", part, 1028)[0] != 2048 or struct.unpack_from("<I", part, 1048)[0] != 0:
        raise ValueError("ext2 block geometry")
    if part[1144:1160].rstrip(b"\0") != b"XNU_TRANSPORT":
        raise ValueError("ext2 label")


@unittest.skipUnless(all(shutil.which(x) for x in ("mke2fs", "debugfs", "e2fsck")),
                     "e2fsprogs not installed")
class StorageFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = GENERATOR.generate()

    def test_repeatable(self):
        self.assertEqual(self.data, GENERATOR.generate())

    def test_partition_and_e2fsprogs(self):
        part = parse_gpt(self.data)
        check_ext2(part)
        with tempfile.TemporaryDirectory(prefix="xnu-storage-check-") as d:
            p = Path(d) / "partition"
            p.write_bytes(part)
            # A second open-source tool validates the actual filesystem and
            # reads only the known text file without mounting the volume.
            subprocess.run(["e2fsck", "-fn", str(p)], check=True,
                           capture_output=True, timeout=30)
            result = subprocess.run(["debugfs", "-R", "cat /README.txt", str(p)],
                                    check=True, capture_output=True, timeout=30)
            self.assertEqual(result.stdout, b"XNULinux transport fixture, not a bootable volume.\n")
            info = subprocess.run(["debugfs", "-R", "stat /README.txt", str(p)],
                                  check=True, capture_output=True, timeout=30,
                                  env=dict(os.environ, LC_ALL="C"))
            self.assertIn(b"Type: regular", info.stdout)
            self.assertIn(b"Mode:  0644", info.stdout)
            # Linux GPT tool independently verifies the full image when present.
            if shutil.which("sgdisk"):
                full = Path(d) / "whole.img"
                full.write_bytes(self.data)
                report = subprocess.run(["sgdisk", "-v", str(full)], check=True,
                                        capture_output=True, timeout=30,
                                        env=dict(os.environ, LC_ALL="C"))
                self.assertIn(b"No problems found", report.stdout)

    def test_corruption(self):
        for offset in (450, 512 + 16, 2 * 512, len(self.data) - 512 + 16):
            changed = bytearray(self.data)
            changed[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                parse_gpt(changed)
        part = bytearray(parse_gpt(self.data)); part[1080] ^= 1
        with self.assertRaises(ValueError):
            check_ext2(part)


if __name__ == "__main__":
    unittest.main()
