#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Compile the exact pure fixture-metadata helpers from patch 0042 on Linux.

This does NOT run the native storage stack, boot a VM, mount filesystems, or
check executable authorization. It exercises only the fixed-sector predicates
used after native reads, with original generated data and corrupted inputs.
"""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

X86 = Path(__file__).resolve().parents[1]
PATCH = X86 / "patches/0042-linux64-x86-native-storage-transport.patch"
GENERATOR = X86 / "tests/make-storage-transport.py"
SECTOR = 512


class StorageMetadataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        work = tempfile.TemporaryDirectory(prefix="xnu-storage-probe-test-")
        cls.addClassCleanup(work.cleanup)
        path = Path(work.name)
        patch = PATCH.read_text()
        begin, end = "+/* STORAGE_METADATA_BEGIN:", "+/* STORAGE_METADATA_END */"
        helpers = patch[patch.index(begin):patch.index(end)].splitlines()
        if not helpers or any(not line.startswith("+") for line in helpers):
            raise AssertionError("metadata helpers must be exact added C source")
        source = path / "probe.c"
        source.write_text(r'''
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
typedef int boolean_t;
#define TRUE 1
#define FALSE 0
''' + '\n'.join(line[1:] for line in helpers) + r'''
int main(int argc, char **argv) {
    uint8_t p[512];
    if (argc != 2 || fread(p, 1, sizeof(p), stdin) != sizeof(p) || fgetc(stdin) != EOF) return 2;
    switch (atoi(argv[1])) {
        case 0: return !mdev_storage_mbr(p);
        case 1: return !mdev_storage_gpt(p, FALSE);
        case 2: return !mdev_storage_gpt_entry(p);
        case 3: return !mdev_storage_ext2(p);
        case 5: return !mdev_storage_gpt(p, TRUE);
        default: return 2;
    }
}
''')
        cls.helper = path / "probe"
        subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror",
                        "-O2", str(source), "-o", str(cls.helper)], check=True, timeout=30)
        fixture = path / "generated.img"
        subprocess.run([sys.executable, "-B", str(GENERATOR), str(fixture)], check=True,
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=45)
        with fixture.open("rb") as f:
            cls.sectors = {}
            for i, lba in enumerate((0, 1, 2, 2050, 2051, 8191)):
                f.seek(lba * SECTOR)
                cls.sectors[i] = f.read(SECTOR)
                if len(cls.sectors[i]) != SECTOR:
                    raise AssertionError("short generated sector")

    def validate(self, kind, data):
        result = subprocess.run([self.helper, str(kind)], input=data,
                                capture_output=True, timeout=3)
        self.assertIn(result.returncode, (0, 1, 2), result.stderr)
        return result.returncode

    def corrupt(self, kind, offset, rehash_header=False):
        data = bytearray(self.sectors[kind])
        data[offset] ^= 0x01
        if rehash_header:
            data[16:20] = b"\0" * 4
            struct.pack_into("<I", data, 16, zlib.crc32(data[:92]))
        return data

    def test_exact_generated_metadata(self):
        for kind in (0, 1, 2, 3, 5):
            with self.subTest(kind=kind):
                self.assertEqual(self.validate(kind, self.sectors[kind]), 0)

    def test_mbr_not_bootable(self):
        for off in (0, 445, 446, 450, 454, 458, 510):
            with self.subTest(off=off):
                self.assertEqual(self.validate(0, self.corrupt(0, off)), 1)

    def test_primary_and_backup_header_crc(self):
        for kind in (1, 5):
            with self.subTest(kind=kind):
                self.assertEqual(self.validate(kind, self.corrupt(kind, 16)), 1)

    def test_header_fields_even_with_valid_crc(self):
        for kind in (1, 5):
            for off in (0, 8, 12, 20, 24, 32, 40, 48, 56, 72, 80, 84, 88):
                with self.subTest(kind=kind, off=off):
                    self.assertEqual(self.validate(kind, self.corrupt(kind, off, True)), 1)

    def test_primary_backup_not_interchangeable(self):
        self.assertEqual(self.validate(1, self.sectors[5]), 1)
        self.assertEqual(self.validate(5, self.sectors[1]), 1)

    def test_first_partition_entry(self):
        for off in (0, 16, 32, 40, 48, 56, 57):
            with self.subTest(off=off):
                self.assertEqual(self.validate(2, self.corrupt(2, off)), 1)

    def test_ext2_metadata(self):
        for off in (4, 8, 24, 56, 58, 88, 104, 120):
            with self.subTest(off=off):
                self.assertEqual(self.validate(3, self.corrupt(3, off)), 1)

    def test_exact_single_sector_input(self):
        for kind in (0, 1, 2, 3, 5):
            with self.subTest(kind=kind):
                self.assertEqual(self.validate(kind, self.sectors[kind][:-1]), 2)
                self.assertEqual(self.validate(kind, self.sectors[kind] + b"\0"), 2)


if __name__ == "__main__":
    unittest.main()
