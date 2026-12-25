#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Independently verify the fixed original Mach-O data-only FAT16 fixture.

Only generated/mutated ordinary bytes in memory are accepted by these tests.
The optional independent host format tools inspect those bytes via stdin.
No input file, mount, device access, executable object or system payload.
"""
import hashlib
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import unittest

HERE = Path(__file__).resolve().parent
# Independent literal expectations, not imported from the generator.
OBJECT_BYTES = 1208
OBJECT_SHA256 = "0cdb30f1162ee5f77cd05bd777f23b70b1c8fc1aed82ae916227bddde7201301"
IMAGE_BYTES = 16777216
IMAGE_SHA256 = "8b1bc001c8b6414ee839b98aafc5548b66e472f017a236c22fd11669b85d7ea0"
OLD_IMAGE_SHA256 = "469bf2cdffcb80ab0bd9e5153776e082b10b55a362c32186f1eda3085dc6e2c1"


def need(ok, message):
    if not ok:
        raise ValueError(message)


def validate_object(data):
    """Check actual bytes, exact bounded Mach-O *data* structure and contents.

    This is not a general Mach-O loader/parser or authorization mechanism.
    Only the strict original one-command one-section fixture is permitted.
    """
    need(len(data) == OBJECT_BYTES, "object size")
    magic, cpu, subtype, kind, ncmds, cmdbytes, flags, reserved = struct.unpack_from("<8I", data)
    need((magic, cpu, subtype, kind) == (0xfeedfacf, 0x01000007, 3, 1),
         "not original x86_64 MH_OBJECT")
    need(ncmds == 1 and cmdbytes == 152 and flags == reserved == 0,
         "unexpected load command table or header flags")
    cmd_start, cmd_end = 32, 32 + cmdbytes
    need(cmd_end <= len(data), "truncated load command table")
    cmd, size = struct.unpack_from("<II", data, cmd_start)
    need(cmd == 0x19 and size == cmdbytes and size >= 72 and size % 8 == 0,
         "not sole bounded LC_SEGMENT_64")
    name = data[40:56]
    vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, segflags = struct.unpack_from(
        "<QQQQIIII", data, 56)
    need(not any(name) and vmaddr == 0 and nsects == 1 and segflags == 0,
         "unexpected object segment")
    need(size == 72 + 80 * nsects and maxprot == initprot == 1,
         "segment not strictly read-only data")
    need(fileoff == cmd_end and fileoff <= len(data) and filesize <= len(data) - fileoff,
         "segment file range")
    need(vmsize == filesize == 1024 and filesize == len(data) - fileoff,
         "segment content size or unexpected trailing bytes")
    sec_start = cmd_start + 72
    need(sec_start + 80 == cmd_end, "truncated section")
    sectname = data[sec_start:sec_start + 16]
    segname = data[sec_start + 16:sec_start + 32]
    need(sectname == b"__const" + bytes(9) and segname == b"__DATA" + bytes(10),
         "not sole __DATA,__const")
    addr, length, offset, align, reloff, nreloc, secflags, r1, r2, r3 = struct.unpack_from(
        "<QQ8I", data, sec_start + 32)
    need(addr == vmaddr and length == filesize and offset == fileoff and align == 3,
         "section geometry")
    need(offset % (1 << align) == 0 and offset <= len(data) and length <= len(data) - offset,
         "section byte range")
    need(reloff == nreloc == secflags == r1 == r2 == r3 == 0,
         "unexpected relocation, executable section attribute, or reserved field")
    # Independent byte checks at true object offsets, including sector/cluster
    # boundaries. All gaps must be zero; no additional hidden content.
    markers = (
        (184, b"XNULinux original Mach-O data fixture.\n"),
        (512, b"DATA-BOUNDARY-1\n"),
        (1024, b"DATA-BOUNDARY-2\n"),
        (1195, b"END-OF-DATA.\n"),
    )
    cursor = offset
    for where, marker in markers:
        need(cursor <= where <= len(data) - len(marker) and
             not any(data[cursor:where]) and data[where:where + len(marker)] == marker,
             "wrong original data bytes")
        cursor = where + len(marker)
    need(cursor == len(data), "unexpected trailing data")
    return {"object_bytes": len(data), "filetype": kind, "ncmds": ncmds, "cmdbytes": cmdbytes,
            "fileoff": fileoff, "filesize": filesize, "maxprot": maxprot, "initprot": initprot,
            "section_flags": secflags}


def validate_image(data):
    """Derive FAT16 geometry and traverse the actual bounded two-cluster file."""
    need(len(data) == IMAGE_BYTES, "image size")
    view = memoryview(data)
    boot = view[:512]
    need(boot[:11] == b"\xeb\x3c\x90XNULINUX" and boot[510:] == b"\x55\xaa" and
         not any(boot[62:510]), "BPB signature or nonzero boot-code area")
    sector, spc, reserved, fats, entries, total, media, fat_size, spt, heads, hidden, total32 = (
        struct.unpack_from("<HBHBHHBHHHII", boot, 11))
    need((sector, spc, reserved, fats, entries, total, media, fat_size,
          spt, heads, hidden, total32) ==
         (512, 2, 1, 2, 512, 32768, 0xf8, 64, 32, 64, 0, 0), "BPB geometry")
    need(boot[36:39] == b"\x80\x00\x29" and struct.unpack_from("<I", boot, 39)[0] == 0x584e5546
         and boot[43:62] == b"XNUFATTEST FAT16   ", "extended BPB")
    fat_lba = reserved
    root_lba = fat_lba + fats * fat_size
    root_count = (entries * 32 + sector - 1) // sector
    data_lba = root_lba + root_count
    clusters = (total - data_lba) // spc
    need((root_lba, root_count, data_lba, clusters) == (129, 32, 161, 16303) and
         4085 <= clusters < 65525 and (clusters + 2) * 2 <= fat_size * sector,
         "FAT16 geometry")
    fat = view[fat_lba * sector:(fat_lba + fat_size) * sector]
    mirror = view[(fat_lba + fat_size) * sector:root_lba * sector]
    need(fat == mirror and struct.unpack_from("<2H", fat) == (0xfff8, 0xffff),
         "FAT mirror or dirty state")
    directory = view[root_lba * sector:data_lba * sector]

    def entry(rec, expected_name, attr, first, size):
        need(rec[:11] == expected_name and rec[11:14] == bytes((attr, 0, 0)),
             "directory name or attributes")
        need(struct.unpack_from("<7HI", rec, 14) == (0, 0x5821, 0x5821, 0, 0, 0x5821, first, size),
             "directory cluster, length, timestamps")

    entry(directory[:32], b"XNUFATTEST ", 0x08, 0, 0)
    entry(directory[32:64], b"MACHODATOBJ", 0x21, 2, OBJECT_BYTES)
    need(not any(directory[64:]), "unexpected root entry")
    first = struct.unpack_from("<H", directory, 32 + 26)[0]
    length = struct.unpack_from("<I", directory, 32 + 28)[0]
    required = (length + sector * spc - 1) // (sector * spc)
    need(required == 2, "wrong file cluster count")
    chain = []
    cl = first
    content = bytearray()
    for _ in range(required):
        need(2 <= cl < clusters + 2 and cl not in chain, "invalid or cyclic chain")
        chain.append(cl)
        lba = data_lba + (cl - 2) * spc
        need(lba < total and spc <= total - lba, "cluster past image end")
        content.extend(view[lba * sector:(lba + spc) * sector])
        cl = struct.unpack_from("<H", fat, 2 * cl)[0]
    need(chain == [2, 3] and cl == 0xffff and not any(fat[8:]),
         "unexpected FAT allocation or EOC")
    need(not any(content[length:]), "nonzero final cluster slack")
    obj = bytes(content[:length])
    validate_object(obj)
    need(not any(view[(data_lba + required * spc) * sector:]), "nonzero free sectors")
    return obj


class MachODataFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.generator = runpy.run_path(str(HERE / "make-macho-data-transport.py"))
        cls.obj = cls.generator["generate_object"]()
        cls.image = cls.generator["generate"]()

    def test_exact_pins_geometry_and_repeatability(self):
        self.assertEqual(validate_object(self.obj)["filesize"], 1024)
        self.assertEqual(validate_image(self.image), self.obj)
        self.assertEqual(hashlib.sha256(self.obj).hexdigest(), OBJECT_SHA256)
        self.assertEqual(hashlib.sha256(self.image).hexdigest(), IMAGE_SHA256)
        self.assertEqual(self.generator["generate_object"](), self.obj)
        self.assertEqual(self.generator["generate"](), self.image)
        old = runpy.run_path(str(HERE / "make-fat-transport.py"))["generate"]()
        self.assertEqual(hashlib.sha256(old).hexdigest(), OLD_IMAGE_SHA256)
        with self.assertRaises(ValueError):
            validate_image(old)

    def test_truncation_or_overrun(self):
        for size in (0, 31, 32, 103, 104, 183, 184, 511, 512, 1024, 1207):
            with self.subTest(size=size), self.assertRaises(ValueError):
                validate_object(self.obj[:size])
        with self.assertRaises(ValueError):
            validate_object(self.obj + b"\0")
        with self.assertRaises(ValueError):
            validate_image(self.image[:-1])

    def test_wrong_macho_metadata(self):
        for offset, fmt, value in (
            (0, "<I", 0xfeedface), (4, "<I", 0x0100000c), (8, "<I", 4),
            (12, "<I", 2),  # MH_EXECUTE
            (16, "<I", 2), (20, "<I", 0xffffffff), (24, "<I", 1), (28, "<I", 1),
            (32, "<I", 0x80000028),  # LC_MAIN
            (32, "<I", 0x5),  # LC_UNIXTHREAD
            (36, "<I", 0), (36, "<I", 151), (36, "<I", 0xffffffff), (40, "<B", 1),
            (56, "<Q", 1), (64, "<Q", 0xffffffffffffffff), (72, "<Q", 32),
            (72, "<Q", 0xffffffffffffffff), (80, "<Q", 0xffffffffffffffff),
            (88, "<I", 5), (92, "<I", 5), (96, "<I", 2), (100, "<I", 1),
            (104, "<B", 0x54), (120, "<B", 0x54),
            (136, "<Q", 1), (144, "<Q", 0xffffffffffffffff),
            (152, "<I", 183), (152, "<I", 0xffffffff), (156, "<I", 32),
            (160, "<I", 1), (164, "<I", 1), (168, "<I", 0x80000000),  # instructions
            (168, "<I", 0x400), (172, "<I", 1), (176, "<I", 1), (180, "<I", 1),
        ):
            corrupt = bytearray(self.obj)
            struct.pack_into(fmt, corrupt, offset, value)
            with self.subTest(offset=offset, value=value), self.assertRaises(ValueError):
                validate_object(corrupt)

    def test_wrong_payload_and_fat_metadata(self):
        for offset in (184, 250, 512, 1024, 1207):
            corrupt = bytearray(self.obj)
            corrupt[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                validate_object(corrupt)
        for offset in (0, 11, 62, 510, 512 + 4, 65 * 512 + 6, 129 * 512 + 32,
                       129 * 512 + 32 + 11, 129 * 512 + 32 + 26, 129 * 512 + 32 + 28,
                       129 * 512 + 64, 161 * 512, 163 * 512, 163 * 512 + 184,
                       len(self.image) - 1):
            corrupt = bytearray(self.image)
            corrupt[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                validate_image(corrupt)
        for bad in (0, 2, 0xffff):
            corrupt = bytearray(self.image)
            for lba in (1, 65):
                struct.pack_into("<H", corrupt, lba * 512 + 4, bad)
            with self.subTest(chain=bad), self.assertRaises(ValueError):
                validate_image(corrupt)

    def inspect(self, program, *args):
        path = shutil.which(program)
        if path is None:
            self.skipTest(f"{program} not installed")
        return subprocess.run([path, *args, "-"], input=self.obj, capture_output=True,
                              check=True, timeout=10).stdout

    def test_external_file_description(self):
        self.assertIn(b"Mach-O 64-bit x86_64 object", self.inspect("file"))

    def test_external_llvm_readobj_metadata(self):
        text = self.inspect("llvm-readobj", "--file-headers", "--sections")
        for value in (b"Magic64 (0xFEEDFACF)", b"CPU_SUBTYPE_X86_64_ALL",
                      b"Relocatable (0x1)", b"NumOfLoadCommands: 1", b"SizeOfLoadCommands: 152",
                      b"Name: __const", b"Segment: __DATA", b"Size: 0x400", b"Offset: 184",
                      b"RelocationCount: 0", b"Type: Regular (0x0)", b"Attributes [ (0x0)"):
            self.assertIn(value, text)
        self.assertNotIn(b"PureInstructions", text)

    def test_external_llvm_objdump_segment_permissions(self):
        text = self.inspect("llvm-objdump", "--macho", "--private-headers")
        for value in (b"MH_MAGIC_64", b"OBJECT", b"LC_SEGMENT_64", b"cmdsize 152", b"fileoff 184",
                      b"filesize 1024", b"maxprot r--", b"initprot r--", b"nsects 1",
                      b"sectname __const", b"segname __DATA", b"nreloc 0",
                      b"type S_REGULAR", b"attributes (none)"):
            self.assertIn(value, text)
        for command in (b"LC_MAIN", b"LC_THREAD", b"LC_UNIXTHREAD", b"LC_CODE_SIGNATURE"):
            self.assertNotIn(command, text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
