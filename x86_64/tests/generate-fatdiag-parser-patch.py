#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Emit or verify exact, deterministic XNU add-file patch for canonical parser.

This does not apply the patch, edit files, compile or access system devices.
The resulting parser copies must match the host-tested canonical source
bytes. Redirect stdout only to a reviewed, intended patch file.
"""
import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
DEST = "bsd/miscfs/xnufatdiag/"
NAMES = ("fat16-readonly-parser.c", "fat16-readonly-parser.h")


def render():
    chunks = []
    for name in NAMES:
        body = (HERE / name).read_bytes()
        if not body.endswith(b"\n") or b"\r" in body or b"\0" in body or len(body) > 65536:
            raise ValueError(f"invalid canonical source file {name}")
        path = (DEST + name).encode("ascii")
        lines = body.splitlines(keepends=True)
        chunks.append(b"diff --git a/" + path + b" b/" + path +
                      b"\nnew file mode 100644\n--- /dev/null\n+++ b/" + path +
                      f"\n@@ -0,0 +1,{len(lines)} @@\n".encode("ascii") +
                      b"".join(b"+" + line for line in lines))
    return b"".join(chunks)


def check(patch):
    expected = render()
    if patch.count(expected) != 1:
        raise ValueError("missing, duplicate, or changed canonical parser patch")
    for name in NAMES:
        path = (DEST + name).encode("ascii")
        if patch.count(b"diff --git a/" + path + b" b/" + path + b"\n") != 1:
            raise ValueError("unexpected duplicate canonical parser file")
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", type=Path)
    args = parser.parse_args()
    try:
        if args.check is not None:
            if not args.check.is_file() or args.check.stat().st_size > 512*1024:
                raise ValueError("invalid bounded patch input")
            check(args.check.read_bytes())
            print("PASS: native parser patch exactly matches both host-tested canonical source files")
        else:
            sys.stdout.buffer.write(render())
    except (OSError, ValueError) as exc:
        parser.exit(1, str(exc) + "\n")


if __name__ == "__main__":
    main()
