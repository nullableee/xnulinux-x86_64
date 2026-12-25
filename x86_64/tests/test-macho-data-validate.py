#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Exercise the actual data-only validator shipped in native patch 0044.

No disk device, external input, Mach-O loader, executable target or QEMU is
involved. Only the original generated inert object is sent to a tiny host
test executable in a temporary directory.
"""
import argparse
import hashlib
from pathlib import Path
import runpy
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
OBJECT_SHA256 = "0cdb30f1162ee5f77cd05bd777f23b70b1c8fc1aed82ae916227bddde7201301"
OBJECT_BYTES = 1208
PATCH_PATH = "0044-linux64-x86-xnumachodiag.patch"
HEADER_DIFF = (
    b"diff --git a/bsd/miscfs/xnufatdiag/macho-data-validate.h "
    b"b/bsd/miscfs/xnufatdiag/macho-data-validate.h\n"
)


def verify_native_header():
    """Reject drift between the tested copy and the patch's added header."""
    patch = (HERE.parent / "patches" / PATCH_PATH).read_bytes()
    pieces = patch.split(HEADER_DIFF)
    if len(pieces) != 2:
        raise SystemExit("Expected exactly one native validator header diff")
    tail = pieces[1].splitlines(keepends=True)
    end = next((i for i, line in enumerate(tail) if line.startswith(b"diff --git ")), len(tail))
    section = tail[:end]
    hunks = [i for i, line in enumerate(section) if line.startswith(b"@@ ")]
    if len(hunks) != 1:
        raise SystemExit("Expected a single new-file header hunk")
    start = hunks[0]
    added = section[start + 1:]
    if not added or not all(line.startswith(b"+") for line in added):
        raise SystemExit("Expected a fully added native validator header")
    if section[start] != f"@@ -0,0 +1,{len(added)} @@\n".encode():
        raise SystemExit("Native validator hunk size mismatch")
    if b"".join(line[1:] for line in added) != (HERE / "macho-data-validate.h").read_bytes():
        raise SystemExit("Native and host-test validator headers differ")
    print("PASS: native patch 0044 validator header exactly matches host-test copy", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cc", default="cc", help="native host compiler")
    parser.add_argument("--sanitize", action="store_true", help="enable address/undefined sanitizers")
    args = parser.parse_args()
    verify_native_header()
    data = runpy.run_path(str(HERE / "make-macho-data-transport.py"))["generate_object"]()
    if len(data) != OBJECT_BYTES or hashlib.sha256(data).hexdigest() != OBJECT_SHA256:
        raise SystemExit("Original inert fixture identity mismatch")
    with tempfile.TemporaryDirectory(prefix="xnu-macho-data-validator-") as directory:
        binary = Path(directory) / "host-test"
        flags = ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pedantic"]
        if args.sanitize:
            flags += ["-O1", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
        subprocess.run([args.cc, *flags, str(HERE / "test-macho-data-validate.c"),
                        "-o", str(binary)], check=True, timeout=30, stdin=subprocess.DEVNULL)
        subprocess.run([str(binary)], input=data, check=True, timeout=10)


if __name__ == "__main__":
    main()
