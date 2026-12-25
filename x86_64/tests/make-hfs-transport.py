#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Generate a pristine, nonbootable HFS+ metadata fixture in a new regular file.

Uses only the pinned Debian HFS formatter/checker supplied explicitly by the
caller. No package install, device, mount, boot code, executable file or Apple
system payload. The volume name is the marker. The formatter chooses dates
and a volume identifier; report the actual image SHA256 rather than pretending
its bytes are deterministic. Do not copy fixture images into the repository.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import stat
import struct
import subprocess
import tempfile

IMAGE_BYTES = 32 * 1024 * 1024
BLOCK = 4096
LABEL = "XNU_HFS_TEST"
PACKAGE_VERSION = "540.1.linux3-5+b1"
MKFS_PIN = (46176, "0c52565752260b1fb47c0140d660909583a77116b8293ccfb00a75051fba739f")
FSCK_PIN = (282160, "37343afb4453a12dee8eee5ad16ecbde88df0cbd153a4bd478fc780e80150f61")


def need(condition, message):
    if not condition:
        raise ValueError(message)


def unpack(fmt, data, off=0):
    need(0 <= off <= len(data) - struct.calcsize(fmt), "truncated metadata")
    return struct.unpack_from(fmt, data, off)


def pread(fd, off, count):
    need(0 <= count <= 65536 and 0 <= off <= IMAGE_BYTES - count,
         "fixture read out of bounds")
    data = os.pread(fd, count, off)
    need(len(data) == count, "short fixture read")
    return data


def open_regular(path):
    before = os.lstat(path)
    need(stat.S_ISREG(before.st_mode), "not a regular file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    after = os.fstat(fd)
    if not stat.S_ISREG(after.st_mode) or (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
        os.close(fd)
        raise ValueError("regular file changed before opening")
    return fd


def file_sha(path):
    with os.fdopen(open_regular(path), "rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


class Fork:
    """Pristine fork with inline extents only; no overflow dereference."""
    def __init__(self, fd, header, off, total):
        self.fd = fd
        self.logical, clump, allocated = unpack(">QII", header, off)
        self.extents = []
        ended = False
        for i in range(8):
            start, count = unpack(">II", header, off + 16 + 8*i)
            if count == 0:
                need(start == 0, "nonzero empty extent")
                ended = True
                continue
            need(not ended and 1 <= start < total - 1 and
                 count <= total - 1 - start, "invalid metadata extent")
            self.extents.append((start, count))
        need(sum(n for _, n in self.extents) == allocated and
             self.logical <= allocated * BLOCK and
             (allocated == 0) == (self.logical == 0),
             "invalid inline fork allocation")
        need(clump <= IMAGE_BYTES and clump % BLOCK == 0,
             "invalid fork clump size")

    def read(self, off, count):
        need(0 <= count <= 65536 and 0 <= off <= self.logical - count,
             "fork read out of bounds")
        result = bytearray()
        for start, n in self.extents:
            length = n * BLOCK
            if off >= length:
                off -= length
                continue
            take = min(count - len(result), length - off)
            if take == 0:
                break
            result.extend(pread(self.fd, start * BLOCK + off, take))
            off = 0
        need(len(result) == count, "short fork read")
        return bytes(result)


def btree(fork, empty):
    header = fork.read(0, 64)
    need(header[8] == 1 and unpack(">H", header, 10)[0] == 3,
         "missing B-tree header")
    depth, root, records, first, last, size, _, nodes, free = unpack(">H4I2H2I", header, 14)
    need(512 <= size <= 32768 and not (size & (size - 1)) and
         1 <= nodes <= fork.logical // size and nodes * size == fork.logical
         and free < nodes, "invalid B-tree geometry")
    if empty:
        need((depth, root, records, first, last) == (0, 0, 0, 0, 0),
             "expected empty pristine B-tree")
    else:
        need(depth == 1 and root == first == last and 0 < root < nodes
             and records == 2, "unexpected pristine catalog tree")
        leaf = fork.read(root * size, size)
        need(unpack(">II", leaf) == (0, 0) and leaf[8] == 0xff and
             leaf[9] == 1 and unpack(">H", leaf, 10)[0] == records,
             "invalid catalog leaf")
        offsets = [unpack(">H", leaf, size - 2*(i+1))[0] for i in range(records+1)]
        need(14 <= offsets[0] and offsets[-1] <= size - 2*(records+1)
             and all(a < b for a, b in zip(offsets, offsets[1:])),
             "invalid catalog offset table")
        found = set()
        for lo, hi in zip(offsets, offsets[1:]):
            rec = leaf[lo:hi]
            keylen, parent, chars = unpack(">HIH", rec)
            need(chars <= 255 and keylen == 6 + 2*chars and
                 2 + keylen + 2 <= len(rec), "invalid catalog key")
            name = rec[8:8+2*chars].decode("utf-16be")
            val = rec[2+keylen:]
            typ = unpack(">H", val)[0]
            if typ == 1:
                valence, cnid = unpack(">II", val, 4)
                need(parent == 1 and cnid == 2 and valence == 0 and
                     name == LABEL and len(val) >= 88,
                     "unexpected pristine root folder")
                found.add("root")
            elif typ == 3:
                realparent, n = unpack(">IH", val, 4)
                need(parent == 2 and name == "" and realparent == 1 and
                     10 + 2*n <= len(val) and
                     val[10:10+2*n].decode("utf-16be") == LABEL,
                     "unexpected pristine root thread")
                found.add("thread")
            else:
                raise ValueError("fixture must contain no file records")
        need(found == {"root", "thread"}, "missing pristine root/ thread")
    return {"node_size": size, "nodes": nodes, "free_nodes": free,
            "depth": depth, "leaf_records": records}


def inspect(path):
    """Independent metadata bounds/geometry check; does not mount HFS+."""
    fd = open_regular(path)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_size == IMAGE_BYTES,
             "expected exact-size synthetic regular file")
        need(pread(fd, 0, 1024) == bytes(1024), "nonzero boot blocks")
        vh = pread(fd, 1024, 512)
        need(vh == pread(fd, IMAGE_BYTES - 1024, 512), "volume headers differ")
        signature, version, attrs, _, journal = unpack(">HHIII", vh)
        need(signature == 0x482b and version == 4 and attrs & 0x100 and
             not attrs & 0x2000 and journal == 0,
             "not a clean non-journaled HFS+ volume")
        files, folders, block, total, free = unpack(">5I", vh, 32)
        need(files == folders == 0 and block == BLOCK and
             total * block == IMAGE_BYTES and 0 < free < total,
             "invalid pristine volume geometry")
        need(vh[80:104] == bytes(24), "unexpected blessed boot folder/file")
        names = ("allocation", "extents", "catalog", "attributes", "startup")
        forks = {name: Fork(fd, vh, 112 + i*80, total)
                 for i, name in enumerate(names)}
        need(all(forks[name].logical > 0 for name in names[:-1])
             and forks["startup"].logical == 0, "missing or unexpected metadata fork")
        ranges = sorted((start, start+n)
                        for f in forks.values() for start, n in f.extents)
        need(all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:])),
             "overlapping metadata extents")
        bitmap = forks["allocation"].read(0, (total + 7)//8)
        used = lambda n: bool(bitmap[n//8] & (0x80 >> (n%8)))
        need(used(0) and used(total-1) and
             sum(not used(i) for i in range(total)) == free,
             "allocation bitmap free-block mismatch")
        need(all(used(i) for lo, hi in ranges for i in range(lo, hi)),
             "metadata extent marked unallocated")
        trees = {name: btree(forks[name], name != "catalog")
                 for name in ("extents", "catalog", "attributes")}
        return {"volume_name": LABEL, "bytes": IMAGE_BYTES,
                "signature": "H+", "version": version,
                "attributes": attrs, "block_size": block,
                "total_blocks": total, "free_blocks": free,
                "file_count": files, "folder_count": folders,
                "boot_blocks_zero": True, "headers_match": True,
                "metadata_forks": {name: {"logical_size": f.logical,
                                          "extents": f.extents}
                                   for name, f in forks.items()},
                "btrees": trees}
    finally:
        os.close(fd)


def guard(parent):
    need(os.geteuid() != 0, "refuse to run as root")
    need(shutil.disk_usage(parent).free >= (8 << 30) + IMAGE_BYTES,
         "insufficient disk headroom")
    avail = int(next(l.split()[1] for l in Path("/proc/meminfo").read_text().splitlines()
                     if l.startswith("MemAvailable:")))
    need(avail >= 4 * 1024**2, "insufficient available memory")
    need("full avg10=0.00 " in Path("/proc/pressure/memory").read_text(),
         "memory pressure")


def copy_verified_tool(path, dest, pin):
    path = Path(path).resolve(strict=True)
    fd = open_regular(path)
    try:
        st = os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_size == pin[0],
             "unexpected formatter/checker file size")
        with os.fdopen(os.dup(fd), "rb") as f:
            data = f.read(pin[0]+1)
        need(len(data) == pin[0] and hashlib.sha256(data).hexdigest() == pin[1],
             "formatter/checker SHA256 mismatch")
        with dest.open("xb") as f:
            os.fchmod(f.fileno(), 0o700)
            f.write(data)
    finally:
        os.close(fd)


def child_limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (IMAGE_BYTES, IMAGE_BYTES))


def run_tool(args, env, cwd):
    result = subprocess.run(list(map(str, args)), env=env, cwd=cwd,
                            stdin=subprocess.DEVNULL, capture_output=True,
                            timeout=30, preexec_fn=child_limits)
    need(result.returncode == 0, "formatter/checker failed: " +
         (result.stdout + result.stderr)[-2048:].decode(errors="replace"))
    return result.stdout + result.stderr


def generate(output, mkfs, fsck):
    """Publish only a checked new fixture; formatter sees private regular file."""
    output = Path(output)
    parent = output.parent.resolve(strict=True)
    output = parent / output.name
    need(parent not in (Path("/dev"), Path("/proc"), Path("/sys")) and
         not any(root in parent.parents for root in
                 (Path("/dev"), Path("/proc"), Path("/sys"))),
         "refuse synthetic fixture in a device/pseudo filesystem")
    need(not os.path.lexists(output), "output already exists")
    guard(parent)
    with tempfile.TemporaryDirectory(prefix=".xnu-hfs-fixture-", dir=parent) as d:
        work = Path(d)
        fmt, chk = work/"mkfs.hfsplus", work/"fsck.hfsplus"
        copy_verified_tool(mkfs, fmt, MKFS_PIN)
        copy_verified_tool(fsck, chk, FSCK_PIN)
        image = work/"fixture.img"
        with image.open("xb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.truncate(IMAGE_BYTES)
            initial = os.fstat(f.fileno())
        need(stat.S_ISREG(initial.st_mode) and initial.st_nlink == 1,
             "fixture not an exclusive regular file")
        env = dict(PATH="/usr/bin:/bin", LC_ALL="C", TZ="UTC", HOME=d,
                   TMPDIR=d)
        run_tool([fmt, "-b", str(BLOCK), "-U", "0", "-G", "0",
                  "-M", "755", "-v", LABEL, image], env, work)
        current = image.lstat()
        need(stat.S_ISREG(current.st_mode) and current.st_nlink == 1 and
             (current.st_dev, current.st_ino) == (initial.st_dev, initial.st_ino)
             and current.st_size == IMAGE_BYTES, "formatter replaced fixture")
        meta = inspect(image)
        before = file_sha(image)
        checklog = run_tool([chk, "-fn", image], env, work)
        checked = image.lstat()
        need(b"NO WRITE" in checklog and b"appears to be OK" in checklog
             and stat.S_ISREG(checked.st_mode) and checked.st_nlink == 1
             and (checked.st_dev, checked.st_ino) == (initial.st_dev, initial.st_ino)
             and checked.st_size == IMAGE_BYTES and file_sha(image) == before,
             "read-only fsck confirmation or fixture hash failed")
        guard(parent)
        # Atomic exclusive publication via same-filesystem hard link; no
        # formatter invocation ever sees a caller-controlled output path.
        os.link(image, output, follow_symlinks=False)
        return {"scope": "pristine nonbootable HFS+ metadata fixture, no files or mount",
                "formatter_package_version": PACKAGE_VERSION,
                "sha256": before, "fsck_no_write": True, **meta}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mkfs", required=True, type=Path)
    parser.add_argument("--fsck", required=True, type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(generate(args.output, args.mkfs, args.fsck), indent=2))
    except (OSError, ValueError, subprocess.SubprocessError) as err:
        parser.exit(1, "hfs fixture: " + str(err) + "\n")


if __name__ == "__main__":
    main()
