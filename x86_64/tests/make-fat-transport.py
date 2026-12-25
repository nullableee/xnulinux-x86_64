#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Generate a fixed original FAT16 test volume, never a bootable system.

The 16 MiB superfloppy contains no executable instructions in its boot-code
area and only one inert, read-only 8.3 text file. It has no partition table,
macOS files or system payload. FAT attributes are not POSIX executable modes.
No external tools are needed to construct it; independent checker tests use
verified open-source tools on private regular files. Never mount this image
or write it to a device. Native transport consumers must opt in and pin its
exact digest independently.
"""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import struct
import tempfile

SECTOR = 512
VOLUME_BYTES = 16 * 1024 * 1024
TOTAL_SECTORS = VOLUME_BYTES // SECTOR
CLUSTER_SECTORS = 2
FAT_SECTORS = 64
ROOT_ENTRIES = 512
ROOT_SECTORS = ROOT_ENTRIES * 32 // SECTOR
FAT1 = SECTOR
FAT2 = FAT1 + FAT_SECTORS * SECTOR
ROOT = FAT2 + FAT_SECTORS * SECTOR
DATA = ROOT + ROOT_SECTORS * SECTOR
VOLUME_LABEL = b"XNUFATTEST "
FILENAME = b"SENTINELTXT"
TEXT = b"XNULinux FAT16 fixture: read-only text sentinel.\n"
DOS_DATE = ((2024 - 1980) << 9) | (1 << 5) | 1
IMAGE_SHA256 = "469bf2cdffcb80ab0bd9e5153776e082b10b55a362c32186f1eda3085dc6e2c1"


def _entry(image, offset, name, attr, cluster, size):
    struct.pack_into("<11sBBB7HI", image, offset, name, attr, 0, 0,
                     0, DOS_DATE, DOS_DATE, 0, 0, DOS_DATE, cluster, size)


def generate():
    """Return exact, deterministic in-memory bytes, without file/device I/O."""
    image = bytearray(VOLUME_BYTES)
    # Standard short jump and BPB/extended BPB; ZERO boot-code area. The
    # signature marks a valid FAT boot sector, not a bootable operating system.
    image[:11] = b"\xeb\x3c\x90XNULINUX"
    struct.pack_into("<HBHBHHBHHHII", image, 11, SECTOR, CLUSTER_SECTORS,
                     1, 2, ROOT_ENTRIES, TOTAL_SECTORS, 0xf8,
                     FAT_SECTORS, 32, 64, 0, 0)
    struct.pack_into("<BBBI11s8s", image, 36, 0x80, 0, 0x29, 0x584e5546,
                     VOLUME_LABEL, b"FAT16   ")
    image[510:512] = b"\x55\xaa"
    # Clean reserved/media entries and one allocated cluster marked EOC.
    # Both FATs are identical; all other entries and all free sectors are zero.
    for fat in (FAT1, FAT2):
        struct.pack_into("<3H", image, fat, 0xfff8, 0xffff, 0xffff)
    _entry(image, ROOT, VOLUME_LABEL, 0x08, 0, 0)
    _entry(image, ROOT + 32, FILENAME, 0x21, 2, len(TEXT))
    image[DATA:DATA + len(TEXT)] = TEXT
    result = bytes(image)
    if hashlib.sha256(result).hexdigest() != IMAGE_SHA256:
        raise ValueError("unexpected generated FAT16 fixture digest")
    return result


def guard(parent, extra=VOLUME_BYTES):
    if os.geteuid() == 0:
        raise ValueError("run only as an unprivileged user")
    parent = Path(parent).resolve(strict=True)
    if not parent.is_dir() or any(parent.is_relative_to(Path(p))
                                  for p in ("/dev", "/proc", "/sys")):
        raise ValueError("expected ordinary output directory")
    if shutil.disk_usage(parent).free < (8 << 30) + extra:
        raise ValueError("insufficient disk reserve (keep at least 8 GiB free)")
    meminfo = Path("/proc/meminfo").read_text()
    available = [int(line.split()[1]) for line in meminfo.splitlines()
                 if line.startswith("MemAvailable:")]
    if len(available) != 1 or available[0] < (4 << 20):
        raise ValueError("insufficient available memory (need at least 4 GiB)")
    pressure = Path("/proc/pressure/memory").read_text()
    if not any(line.startswith("full avg10=0.00 ") for line in pressure.splitlines()):
        raise ValueError("memory pressure guard failed")
    return parent


def publish(output):
    output = Path(output)
    if not output.name or output.name in (".", ".."):
        raise ValueError("expected new file name")
    parent = guard(output.parent)
    dest = parent / output.name
    if os.path.lexists(dest):
        raise FileExistsError("refusing existing output")
    # Stage a fresh regular file in a private directory on the same filesystem
    # and publish with an exclusive hard link; no overwrite or symlink follow.
    with tempfile.TemporaryDirectory(prefix="xnu-fat-fixture-", dir=parent) as d:
        stage = Path(d) / "fixture.img"
        with stage.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(generate())
        os.link(stage, dest, follow_symlinks=False)
    return dest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new regular fixture file; never overwritten")
    args = parser.parse_args()
    publish(args.output)
    print(f"{VOLUME_BYTES} bytes; SHA256 {IMAGE_SHA256}")


if __name__ == "__main__":
    main()
