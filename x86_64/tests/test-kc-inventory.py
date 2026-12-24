#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Synthetic metadata-only fileset inventory tests (no Apple code or assets)."""

import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/inventory-kc.py"
spec = importlib.util.spec_from_file_location("inventory_kc", SCRIPT)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
BASE = 0xFFFFFF8000100000
KERNEL = 0x1000
DRIVER = 0x3000
SIZE = 0x8000
CPU = 0x01000007


def lc(op, body):
    n = (8 + len(body) + 7) & ~7
    return struct.pack("<II", op, n) + body.ljust(n - 8, b"\0")


def header(ft, *commands, cpu=CPU, subtype=3):
    data = b"".join(commands)
    return struct.pack("<8I", 0xFEEDFACF, cpu, subtype, ft,
                       len(commands), len(data), 0, 0) + data


def entry(name, off, *, va=None):
    return lc(0x80000035, struct.pack("<QQII", BASE + off if va is None else va,
                                      off, 32, 0) + name + b"\0")


def section(name, seg, va, size, offset, flags=0):
    return struct.pack("<16s16sQQ8I", name, seg, va, size, offset, 12,
                       0, 0, flags, 0, 0, 0)


def segment(name, va, vs, off, fs, *sections):
    return lc(0x19, struct.pack("<16sQQQQIIII", name, va, vs, off, fs,
                               7, 5, len(sections), 0) + b"".join(sections))


def dylib(name, kind=0x0C):
    return lc(kind, struct.pack("<4I", 24, 0, 0x20003, 0x10000) + name + b"\0")


def ids(n):
    return lc(0x1B, bytes([n]) * 16)


def image(*, outer=None, kernel=None, driver=None):
    if outer is None:
        outer = header(12, segment(b"__TEXT", BASE, SIZE, 0, SIZE), ids(1),
                       entry(b"com.apple.kernel", KERNEL), entry(b"test.original.driver", DRIVER),
                       lc(0x80000034, struct.pack("<II", 0x7000, 32)))
    if kernel is None:
        kernel = header(2, ids(2),
                        segment(b"__TEXT", BASE + KERNEL, 4096, KERNEL, 4096,
                                section(b"__text", b"__TEXT", BASE + KERNEL + 0x800,
                                        8, KERNEL + 0x800)),
                        segment(b"__LINKEDIT", BASE + 0x6000, 4096, 0x6000, 4096),
                        lc(0x02, struct.pack("<4I", 0x6100, 1, 0x6200, 16)),
                        lc(0x32, struct.pack("<6I", 1, 0x1A0000, 0x1A0000, 1, 1, 0x180000)))
    if driver is None:
        driver = header(11, ids(3),
                        segment(b"__DATA", BASE + DRIVER, 8192, DRIVER, 4096,
                                section(b"__data", b"__DATA", BASE + DRIVER + 0x800,
                                        8, DRIVER + 0x800),
                                section(b"__bss", b"__DATA", BASE + DRIVER + 0x1000,
                                        4096, 0, 1)),
                        segment(b"__LINKEDIT", BASE + 0x6000, 4096, 0x6000, 4096),
                        dylib(b"test.original.library"),
                        lc(0x1D, struct.pack("<II", 0x6800, 64)))
    data = bytearray(b"\xA5" * SIZE)  # Payload sentinel must never be read.
    for pos, part in ((0, outer), (KERNEL, kernel), (DRIVER, driver)):
        data[pos:pos + len(part)] = part
    return data


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.file = Path(self.temp.name) / "original-test.kc"

    def write(self, data=None):
        self.file.write_bytes(image() if data is None else data)
        return self.file

    def reject(self, data, message, kind="boot"):
        self.write(data)
        old = self.file.read_bytes()
        with self.assertRaisesRegex(mod.InventoryError, message):
            mod.inventory(self.file, kind)
        self.assertEqual(self.file.read_bytes(), old)

    def test_inventory_metadata_only_and_cli(self):
        before = image()
        self.write(before)
        real_pread = os.pread
        reads = []

        def observe(fd, size, off):
            reads.append((off, size))
            return real_pread(fd, size, off)

        with patch.object(mod.os, "pread", side_effect=observe):
            result = mod.inventory(self.file)
        self.assertEqual(result["expected_kind"], "boot")
        self.assertEqual(result["collection"]["architecture"], "x86_64")
        self.assertEqual(result["collection"]["uuid"], "01010101-0101-0101-0101-010101010101")
        self.assertEqual(result["file_size"], SIZE)
        k, d = result["entries"]
        self.assertEqual(k["id"], "com.apple.kernel")
        self.assertEqual(k["uuid"], "02020202-0202-0202-0202-020202020202")
        self.assertEqual(d["id"], "test.original.driver")
        self.assertEqual(d["uuid"], "03030303-0303-0303-0303-030303030303")
        self.assertEqual(d["segments"][0]["sections"][1]["file_offset"], None)
        self.assertTrue(d["segments"][0]["sections"][1]["zero_fill"])
        self.assertEqual(k["segments"][1], d["segments"][1])  # native shared linkedit allowed
        self.assertEqual(d["dylib_commands"][0]["name"], "test.original.library")
        self.assertEqual(d["dylib_commands"][0]["current_version"], "2.0.3")
        self.assertEqual(k["build_versions"][0]["sdk"], "26.0.0")
        self.assertEqual(d["linkedit_commands"][0]["kind"], "code_signature")
        self.assertEqual(result["collection"]["linkedit_commands"][0]["kind"], "dyld_chained_fixups")
        expected = []
        for h in (result["collection"], k, d):
            expected += [(h["header_file_offset"], 32),
                         (h["header_file_offset"] + 32, h["load_command_bytes"])]
        self.assertEqual(reads, expected)
        self.assertEqual(result["load_command_bytes_read"], sum(size for _, size in expected))
        self.assertEqual(self.file.read_bytes(), before)
        run = subprocess.run([sys.executable, "-B", str(SCRIPT), "--json", str(self.file)],
                             capture_output=True, check=True, text=True)
        self.assertEqual(json.loads(run.stdout), result)
        run = subprocess.run([sys.executable, "-B", str(SCRIPT), str(self.file)],
                             capture_output=True, check=True, text=True)
        self.assertIn("test.original.driver", run.stdout)
        self.assertIn("authenticity", run.stdout)
        self.assertEqual(self.file.read_bytes(), before)

    def test_explicit_system_mode(self):
        # A separate, synthetic system collection contains drivers only. It
        # does not authenticate/validate any dependency on the boot fixture.
        outer = header(12, segment(b"__TEXT", BASE, SIZE, 0, SIZE), ids(9),
                       entry(b"test.original.system-driver", DRIVER))
        system_image = image(outer=outer)
        self.write(system_image)
        result = mod.inventory(self.file, "system")
        self.assertEqual(result["expected_kind"], "system")
        self.assertEqual(result["collection"]["uuid"], "09090909-0909-0909-0909-090909090909")
        self.assertEqual([e["id"] for e in result["entries"]], ["test.original.system-driver"])
        self.assertIn("pairing", " ".join(result["limitations"]))
        self.assertEqual(self.file.read_bytes(), system_image)
        cli = [sys.executable, "-B", str(SCRIPT), "--json", str(self.file)]
        run = subprocess.run(cli, capture_output=True, text=True)
        self.assertEqual(run.returncode, 2)  # default boot remains strict
        self.assertEqual(run.stdout, "")
        self.assertIn("no com.apple.kernel", run.stderr)
        run = subprocess.run(cli + ["--kind", "system"], capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(run.stdout), result)
        self.reject(image(), "unexpectedly contains com.apple.kernel", "system")
        self.reject(image(outer=outer, driver=header(11, segment(b"__BAD", BASE, 4096, SIZE, 1))),
                    "out-of-bounds", "system")
        self.reject(image(outer=outer, driver=header(11, ids(3), cpu=0x0100000C)),
                    "architecture differs", "system")
        self.reject(image(outer=header(12, entry(b"test.system", DRIVER),
                                        entry(b"test.system", KERNEL))),
                    "duplicate fileset entry identifier", "system")
        self.reject(image(outer=header(12, ids(9))), "no fileset entries", "system")
        self.reject(system_image, "unsupported collection kind", "unknown")

    def test_file_shape(self):
        self.reject(image()[:20], "out-of-bounds")
        self.reject(image(outer=header(2, ids(1))), "not MH_FILESET")
        a = image(); struct.pack_into("<I", a, 0, 0xCAFEBABE); self.reject(a, "thin little-endian")
        a = image(); struct.pack_into("<I", a, 16, 0xFFFFFFFF); self.reject(a, "oversized")
        a = image(); struct.pack_into("<I", a, 36, 4); self.reject(a, "invalid command length")
        a = image(); struct.pack_into("<I", a, 36, 0x10000000); self.reject(a, "out-of-bounds")
        self.reject(image(driver=header(11, ids(3), cpu=0x0100000C)), "architecture differs")

    def test_entries(self):
        self.reject(image(outer=header(12, entry(b"com.apple.kernel", KERNEL),
                                        entry(b"com.apple.kernel", DRIVER))), "duplicate fileset entry identifier")
        self.reject(image(outer=header(12, entry(b"com.apple.kernel", KERNEL),
                                        entry(b"test.driver", KERNEL))), "duplicate fileset entry header offset")
        self.reject(image(outer=header(12, entry(b"com.apple.kernel", KERNEL + 1))), "misaligned")
        self.reject(image(outer=header(12, entry(b"com.apple.kernel", 0))), "overlapping")
        self.reject(image(outer=header(12, entry(b"com.apple.kernel", SIZE - 16))), "out-of-bounds")
        self.reject(image(outer=header(12, entry(b"com.apple.kernel", KERNEL),
                                        entry(b"test.driver", KERNEL + 32))), "overlapping")
        self.reject(image(outer=header(12, entry(b"test.driver", DRIVER))), "no com.apple.kernel")
        self.reject(image(outer=header(12, ids(1))), "no fileset entries")
        self.reject(image(outer=header(12, lc(0x80000035, struct.pack("<QQII", BASE, KERNEL, 8, 0)))), "invalid string offset")
        self.reject(image(outer=header(12, lc(0x80000035, struct.pack("<QQII", BASE, KERNEL, 32, 0) + b"ABCDEFGH"))), "unterminated")
        self.reject(image(driver=header(12, entry(b"nested.driver", DRIVER))), "unexpected nested fileset")
        self.reject(image(driver=header(11, ids(3), ids(4))), "duplicate or invalid UUID")

    def test_segment_and_section_bounds(self):
        self.reject(image(driver=header(11, segment(b"__BAD", BASE, 4096, SIZE, 8))), "out-of-bounds")
        self.reject(image(driver=header(11, segment(b"__BAD", (1 << 64) - 8, 4096, DRIVER, 8))), "out-of-bounds")
        self.reject(image(driver=header(11, segment(b"__BAD", BASE, 7, DRIVER, 8))), "filesize exceeds")
        a = bytearray(segment(b"__BAD", BASE, 4096, DRIVER, 8)); struct.pack_into("<I", a, 64, 1)
        self.reject(image(driver=header(11, bytes(a))), "inconsistent section count")
        self.reject(image(driver=header(11, segment(b"__DATA", BASE, 4096, DRIVER, 4096,
                    section(b"__bad", b"__DATA", BASE + 4096, 1, DRIVER)))), "VM: out-of-bounds")
        self.reject(image(driver=header(11, segment(b"__DATA", BASE, 4096, DRIVER, 4096,
                    section(b"__bad", b"__DATA", BASE, 8, DRIVER - 1)))), "precedes file extent")
        self.reject(image(driver=header(11, segment(b"__DATA", BASE, 4096, DRIVER, 4096,
                    section(b"__bad", b"__DATA", BASE, 8, DRIVER + 4090)))), "file: out-of-bounds")
        ss = bytearray(section(b"__bad", b"__DATA", BASE, 8, DRIVER)); struct.pack_into("<II", ss, 56, SIZE - 1, 1)
        self.reject(image(driver=header(11, segment(b"__DATA", BASE, 4096, DRIVER, 4096, ss))), "relocations: out-of-bounds")

    def test_known_load_command_bounds(self):
        self.reject(image(driver=header(11, lc(0x1D, struct.pack("<II", SIZE - 5, 6)))), "out-of-bounds")
        self.reject(image(driver=header(11, lc(0x02, struct.pack("<4I", SIZE - 1, 1, 0, 0)))), "out-of-bounds")
        self.reject(image(driver=header(11, lc(0x0C, struct.pack("<4I", 0, 0, 0, 0)))), "invalid string offset")
        self.reject(image(driver=header(11, lc(0x32, struct.pack("<4I", 1, 0, 0, 1)))), "invalid build tool count")
        self.write()
        with patch.object(mod, "MAX_TOTAL_COMMAND_BYTES", 32):
            with self.assertRaisesRegex(mod.InventoryError, "byte budget"):
                mod.inventory(self.file)
        with patch.object(mod, "MAX_RECORDS", 1):
            with self.assertRaisesRegex(mod.InventoryError, "too many metadata records"):
                mod.inventory(self.file)

    def test_regular_file_only_and_failure_cli(self):
        self.write()
        link = self.file.with_name("link.kc")
        link.symlink_to(self.file)
        fifo = self.file.with_name("fifo")
        os.mkfifo(fifo)
        for bad in (self.file.parent, link, fifo):
            with self.assertRaisesRegex(mod.InventoryError, "regular file"):
                mod.inventory(bad)
        self.file.write_bytes(b"not a mach-o")
        run = subprocess.run([sys.executable, "-B", str(SCRIPT), "--json", str(self.file)],
                             capture_output=True, text=True, timeout=5)
        self.assertEqual(run.returncode, 2)
        self.assertEqual(run.stdout, "")
        self.assertIn("out-of-bounds", run.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
