#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Independent strict metadata/content validation for the synthetic FAT16 volume.

The two pinned Arch checkers only receive a generated, private regular file.
No filesystem mount, system installation, real device or arbitrary image input.
"""
import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("generator", HERE / "make-fat-transport.py")
GENERATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GENERATOR)

# Independent literal expectations; do not take these from the generator.
EXPECTED_SHA = "469bf2cdffcb80ab0bd9e5153776e082b10b55a362c32186f1eda3085dc6e2c1"
EXPECTED_TEXT = b"XNULinux FAT16 fixture: read-only text sentinel.\n"
FSCK_PIN = (75880, "ad18ed36c1b265db08e873fd56f0203ad860f9c2417ceaf97e7c862375932ff5")
MTOOLS_PIN = (206128, "b24e08570bfab3ac8446fa1da87a163a73168b08bd481b846f8564a435b09b15")
ARGS = None


def need(ok, message):
    if not ok:
        raise ValueError(message)


def validate(data):
    """Parse bounded in-memory fixture, checking actual BPB-derived layout."""
    need(len(data) == 16777216, "image size")
    b = data[:512]
    need(b[:3] == b"\xeb\x3c\x90" and b[3:11] == b"XNULINUX"
         and b[510:] == b"\x55\xaa" and not any(b[62:510]),
         "BPB marker or unexpected boot code")
    sector, spc, reserved, fats, entries, total, media, fat_size, spt, heads, hidden, total32 = (
        struct.unpack_from("<HBHBHHBHHHII", b, 11))
    need((sector, spc, reserved, fats, entries, total, media, fat_size, spt, heads, hidden, total32) ==
         (512, 2, 1, 2, 512, 32768, 0xf8, 64, 32, 64, 0, 0), "BPB geometry")
    need(b[36:39] == b"\x80\x00\x29" and struct.unpack_from("<I", b, 39)[0] == 0x584e5546
         and b[43:54] == b"XNUFATTEST " and b[54:62] == b"FAT16   ", "extended BPB")
    root_lba = reserved + fats * fat_size
    root_sectors = (entries * 32 + sector - 1) // sector
    data_lba = root_lba + root_sectors
    cluster_count = (total - data_lba) // spc
    need((root_lba, root_sectors, data_lba, cluster_count) == (129, 32, 161, 16303)
         and 4085 <= cluster_count < 65525 and (cluster_count + 2) * 2 <= fat_size * sector,
         "not FAT16 geometry")
    fat_first = data[reserved * sector:(reserved + fat_size) * sector]
    fat_second = data[(reserved + fat_size) * sector:root_lba * sector]
    need(fat_first == fat_second and struct.unpack_from("<3H", fat_first) == (0xfff8, 0xffff, 0xffff)
         and not any(fat_first[6:]), "FAT copies, allocated cluster or clean state")
    directory = data[root_lba * sector:data_lba * sector]
    volume, entry = directory[:32], directory[32:64]
    def directory_entry(rec, name, attr, first, size):
        need(rec[:11] == name and rec[11:14] == bytes((attr, 0, 0)), "directory name/attributes")
        need(struct.unpack_from("<7HI", rec, 14) == (0, 0x5821, 0x5821, 0, 0, 0x5821, first, size),
             "directory timestamps/cluster/length")
    directory_entry(volume, b"XNUFATTEST ", 0x08, 0, 0)
    directory_entry(entry, b"SENTINELTXT", 0x21, 2, len(EXPECTED_TEXT))
    need(not any(directory[64:]), "unexpected root entries")
    start = (data_lba + (2 - 2) * spc) * sector
    end = start + len(EXPECTED_TEXT)
    need(data[start:end] == EXPECTED_TEXT and not any(memoryview(data)[end:]),
         "sentinel body/cluster tail/free sectors")
    return {"sector_bytes": sector, "cluster_sectors": spc, "data_lba": data_lba,
            "file": "SENTINEL.TXT", "file_bytes": len(EXPECTED_TEXT),
            "allocated_clusters": 1, "cluster_count": cluster_count}


def copy_pinned(source, dest, expected):
    before = os.lstat(source)
    need(stat.S_ISREG(before.st_mode) and before.st_size == expected[0], "not pinned tool size/type")
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        need(stat.S_ISREG(st.st_mode) and (st.st_dev, st.st_ino) == (before.st_dev, before.st_ino)
             and st.st_size == expected[0], "tool changed")
        data = stream.read(expected[0] + 1)
    need(len(data) == expected[0] and hashlib.sha256(data).hexdigest() == expected[1], "tool hash mismatch")
    with dest.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o500)
        stream.write(data)


def run_tool(cmd, cwd):
    result = subprocess.run(cmd, check=False, timeout=15, capture_output=True,
                            stdin=subprocess.DEVNULL, cwd=cwd,
                            env={"PATH": "/usr/bin", "HOME": str(cwd), "LC_ALL": "C", "TZ": "UTC",
                                 "MTOOLSRC": "/dev/null"})
    if result.returncode:
        raise ValueError(f"{Path(cmd[0]).name} exit {result.returncode}: "
                         f"{result.stderr.decode(errors='replace')[:1024]}")
    return result


class FATFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = GENERATOR.generate()

    def test_metadata_and_repeatability(self):
        self.assertEqual(validate(self.data)["file_bytes"], 49)
        self.assertEqual(hashlib.sha256(self.data).hexdigest(), EXPECTED_SHA)
        self.assertEqual(GENERATOR.generate(), self.data)

    def test_corruption(self):
        for offset in (0, 11, 62, 510, 512, 520, 65 * 512, 129 * 512,
                       129 * 512 + 32 + 11, 129 * 512 + 32 + 26,
                       129 * 512 + 64, 161 * 512, len(self.data) - 1):
            bad = bytearray(self.data)
            bad[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                validate(bad)

    def test_refuse_existing_and_symlinks(self):
        with tempfile.TemporaryDirectory(prefix="xnu-fat-output-", dir=ARGS.work_dir) as d:
            target = Path(d) / "existing"
            target.write_bytes(b"not an image")
            link = Path(d) / "symlink"
            link.symlink_to(target)
            for path in (target, link):
                with self.assertRaises(FileExistsError):
                    GENERATOR.publish(path)
            self.assertEqual(target.read_bytes(), b"not an image")
            with self.assertRaises(ValueError):
                copy_pinned(link, Path(d) / "tool", FSCK_PIN)

    def test_cli_and_independent_checkers(self):
        with tempfile.TemporaryDirectory(prefix="xnu-fat-check-", dir=ARGS.work_dir) as d:
            work = Path(d)
            fsck, mtype, mdir, image = (work / n for n in ("fsck.fat", "mtype", "mdir", "fixture.img"))
            copy_pinned(ARGS.fsck, fsck, FSCK_PIN)
            # The signed package's multicall executable dispatches by argv[0].
            # Two fresh, independently verified copies, never package symlinks.
            copy_pinned(ARGS.mtools, mtype, MTOOLS_PIN)
            copy_pinned(ARGS.mtools, mdir, MTOOLS_PIN)
            built = run_tool([sys.executable, str(HERE / "make-fat-transport.py"), str(image)], work)
            self.assertIn(EXPECTED_SHA.encode(), built.stdout)
            st = image.lstat()
            self.assertTrue(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size == len(self.data))
            self.assertEqual(image.read_bytes(), self.data)
            image.chmod(0o400)
            checked = run_tool([str(fsck), "-n", str(image)], work)
            self.assertIn(b"1/16303 clusters", checked.stdout)
            text = run_tool([str(mtype), "-i", str(image), "::SENTINEL.TXT"], work)
            self.assertEqual(text.stdout, EXPECTED_TEXT)
            listing = run_tool([str(mdir), "-b", "-i", str(image), "::"], work)
            self.assertEqual(listing.stdout.strip().upper(), b"::/SENTINEL.TXT")
            self.assertEqual(image.read_bytes(), self.data)
            after = image.lstat()
            self.assertEqual((after.st_dev, after.st_ino, after.st_size), (st.st_dev, st.st_ino, st.st_size))
            print("Independent fsck:", checked.stdout.decode().strip())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fsck", type=Path, required=True)
    parser.add_argument("--mtools", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    ARGS = parser.parse_args()
    ARGS.work_dir = GENERATOR.guard(ARGS.work_dir, extra=2 * 16777216)
    unittest.main(argv=[sys.argv[0]], verbosity=2)
