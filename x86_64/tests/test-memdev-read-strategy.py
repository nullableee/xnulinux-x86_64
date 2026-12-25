#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Host-only test of the actual synchronous read-only memory-disk strategy.

Compile the exact two functions introduced by patch 0031 against controlled
byte-array callbacks. Optional --xnu verifies the same functions in a fully
prepared source tree. No host files/devices, kernel module, VM or loader.
"""
import argparse
from pathlib import Path
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
PATCH = HERE.parent / "patches" / "0031-linux64-x86-readonly-host-ramdisk.patch"
DIFF = b"diff --git a/bsd/dev/memdev.c b/bsd/dev/memdev.c\n"


def functions(text):
    out = []
    for kind, name in ((b"int", b"mdev_host_read"), (b"void", b"mdev_host_strategy")):
        pattern = rb"(?m)^static " + kind + rb"\n" + name + rb"\("
        matches = list(re.finditer(pattern, text))
        if len(matches) != 1:
            raise SystemExit(f"Expected exactly one {name.decode()} definition")
        start = matches[0].start()
        end = text.index(b"\n}\n", start) + len(b"\n}\n")
        out.append(text[start:end])
    return b"\n".join(out)


def exact_patch_functions():
    pieces = PATCH.read_bytes().split(DIFF)
    if len(pieces) != 2:
        raise SystemExit("Expected exactly one memdev.c diff in patch 0031")
    lines = []
    in_hunk = False
    for line in pieces[1].splitlines(keepends=True):
        if line.startswith(b"diff --git "):
            break
        if line.startswith(b"@@ "):
            in_hunk = True
        elif in_hunk and line[:1] in (b" ", b"+"):
            lines.append(line[1:])
    return functions(b"".join(lines))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--xnu", type=Path, help="fully patched XNU tree (read-only exact-source comparison)")
    parser.add_argument("--cc", default="cc", help="native host compiler")
    parser.add_argument("--sanitize", action="store_true", help="enable address/undefined sanitizers")
    args = parser.parse_args()
    source = exact_patch_functions()
    if args.xnu is not None:
        prepared = functions((args.xnu / "bsd/dev/memdev.c").read_bytes())
        if prepared != source:
            raise SystemExit("Prepared native memdev functions differ from patch 0031")
        print("PASS: exact 0031 read/strategy functions match fully patched XNU", flush=True)
    with tempfile.TemporaryDirectory(prefix="xnu-memdev-read-strategy-") as directory:
        path = Path(directory)
        (path / "memdev-read-strategy.inc").write_bytes(source)
        flags = ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pedantic"]
        if args.sanitize:
            flags += ["-O1", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
        binary = path / "host-test"
        subprocess.run([args.cc, *flags, "-I", str(path),
                        str(HERE / "test-memdev-read-strategy.c"), "-o", str(binary)],
                       check=True, timeout=30, stdin=subprocess.DEVNULL)
        subprocess.run([str(binary)], check=True, timeout=10, stdin=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
