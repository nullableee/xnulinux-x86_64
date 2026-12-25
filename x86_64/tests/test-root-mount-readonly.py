#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Check effective native root-mount flags after the full XNU patch series.

Requires the caller's own xnu-12377.121.6 source checkout. Only a temporary
copy of bsd/vfs/vfs_subr.c is modified. --legacy-0003-source accepts a checkout
where only historical patch 0003's changes to this file have been applied; it
reverses those changes in the temporary copy before replaying the full series.
This verifies source semantics; it neither builds nor boots a kernel.
"""
import argparse
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

X86 = Path(__file__).resolve().parents[1]
TARGET = "bsd/vfs/vfs_subr.c"
LEGACY = "mp->mnt_flag = (linux64_hook && strcmp(vfsp->vfc_name, \"hfs\") == 0 ? 0 : MNT_RDONLY) | MNT_ROOTFS;"
EXPECTED = ("mp->mnt_flag = MNT_RDONLY | MNT_ROOTFS;",
            "mp->mnt_flag |= vfsp->vfc_flags & MNT_VISFLAGMASK;")


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def root_allocator(text):
    start = text.index("\nvfs_rootmountalloc_internal(struct vfstable *vfsp, const char *devname)\n{")
    end = text.index("\n}\n", start)
    return text[start:end]


def check_default(text):
    function = root_allocator(text)
    require("linux64_hook" not in function, "host-specific root-mount policy remains")
    # Exactly these two statements initialize/add flags; the second is only
    # OR, so no vfc_flags can subsequently clear read-only or rootfs.
    found = re.findall(r"mp->mnt_flag\s*(?:=|\|=|&=|\^=)[^;]+;", function)
    require(tuple(found) == EXPECTED, f"unexpected root flags statements: {found}")


def numeric_flag(header, name):
    match = re.search(r"^#define\s+" + name + r"\s+(0x[0-9a-fA-F]+)\b", header, re.M)
    require(match is not None, f"missing numerical {name}")
    return int(match.group(1), 16)


def check_mockfs_config(xnu):
    conf = (xnu / "bsd/vfs/vfs_conf.c").read_text()
    entry = re.search(r'\.vfc_name\s*=\s*"mockfs",(?P<fields>.*?)\n\s*\}', conf, re.S)
    require(entry is not None, "no native MOCKFS entry")
    require(re.search(r"\.vfc_flags\s*=\s*MNT_LOCAL\s*,", entry.group("fields")),
            "native MOCKFS flags changed")
    header = (xnu / "bsd/sys/mount.h").read_text()
    policy = numeric_flag(header, "MNT_RDONLY") | numeric_flag(header, "MNT_ROOTFS")
    local = numeric_flag(header, "MNT_LOCAL")
    mask = re.search(r"^#define\s+MNT_VISFLAGMASK\s+\((.*?)\)", header, re.S | re.M)
    require(mask is not None and re.search(r"\bMNT_LOCAL\b", mask.group(1)),
            "MNT_LOCAL absent from native visible flags mask")
    require(policy == 0x4001 and policy & local == 0 and policy | local == 0x5001,
            "native root/MOCKFS flag values changed")


def replay(xnu, legacy):
    patches = sorted((X86 / "patches").glob("0*.patch"))
    legacy_patch = next(p for p in patches if p.name.startswith("0003-"))
    with tempfile.TemporaryDirectory(prefix="xnu-root-readonly-source-") as temp:
        scratch = Path(temp)
        dest = scratch / TARGET
        dest.parent.mkdir(parents=True)
        shutil.copyfile(xnu / TARGET, dest)
        def apply(patch, reverse=False):
            args = ["git", "apply", "--include=" + TARGET]
            if reverse:
                args.append("--reverse")
            subprocess.run([*args, str(patch)], cwd=scratch, check=True, timeout=10)
        if legacy:
            require(LEGACY in root_allocator(dest.read_text()), "expected legacy 0003 source")
            apply(legacy_patch, reverse=True)
        original = dest.read_bytes()
        check_default(dest.read_text())
        restored = False
        for patch in patches:
            apply(patch)
            if patch == legacy_patch:
                require(LEGACY in root_allocator(dest.read_text()), "0003 legacy behavior not reproduced")
            if patch.name.startswith("0031-"):
                check_default(dest.read_text())
                restored = True
        require(restored, "0031 upstream restoration not replayed")
        check_default(dest.read_text())
        require(dest.read_bytes() == original, "final VFS TU does not match pristine source byte-for-byte")
    check_mockfs_config(xnu)
    print(f"PASS: {len(patches)} patches replayed for {TARGET}; 0003 legacy exception removed by 0031; "
          "final TU is pristine, MNT_RDONLY|MNT_ROOTFS for every filesystem, native MOCKFS adds MNT_LOCAL (0x5001)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--xnu", required=True, type=Path)
    parser.add_argument("--legacy-0003-source", action="store_true")
    args = parser.parse_args()
    replay(args.xnu, args.legacy_0003_source)


if __name__ == "__main__":
    main()
