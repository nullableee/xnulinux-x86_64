#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Stage the pinned original-source firehose header and archive privately.

This is an experimental compile/link-input preparer, not a runtime test.
Never modify the default prepared XNU source, original input archive,
security-header stage or prior build. No linking, loading, or execution.
"""
import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import sys

# Reuse the strict, bounded source-tree copier's path and fingerprint rules.
sys.dont_write_bytecode = True
common = runpy.run_path(str(Path(__file__).with_name("stage-private-security-headers.py")))
plain_path = common["plain_path"]
regular = common["regular"]
snapshot = common["snapshot"]
fingerprint = common["fingerprint"]
require = common["require"]
REPO = common["REPO"]

HEADER = "EXTERNAL_HEADERS/os/firehose_buffer_private.h"
MAKEDEF = "makedefs/MakeInc.def"
STOCK_ARCHIVES = b"LD_KERNEL_ARCHIVES = $(LDFLAGS_KERNEL_SDK)\n"


@dataclass(frozen=True)
class Profile:
    stub: str
    header: str
    header_size: int
    archive: str
    archive_size: int


PIN = Profile(
    "26f4101dec7f23f4558099aba02670fcf26d75045f1805610091dc7e03f3b1a9",
    "14be8d31d66882894037431ec5df75a88e39e2100e8246a7df20ac2f708b6cb2",
    2582,
    "84cec280e97c841864d9bc2dfe32c6321819403c322f460d9fbd9a361e70a355",
    6048,
)


def pinned_blob(path, size, expected):
    with regular(path) as f:
        data = f.read(size + 1)
    require(len(data) == size and hashlib.sha256(data).hexdigest() == expected,
            "firehose input size or SHA-256 mismatch")
    return data


def separate(a, b):
    return a != b and a not in b.parents and b not in a.parents


def stage(source, header, archive, dest, archive_dest, source_sha, *, pin=PIN):
    source, header, archive = map(plain_path, (source, header, archive))
    dest, archive_dest = map(lambda p: plain_path(p, missing=True), (dest, archive_dest))
    require(re.fullmatch(r"[a-f0-9]{64}", source_sha) is not None, "invalid source pin")
    require(all(separate(source, p) for p in (header, archive))
            and separate(header, archive), "input paths overlap")
    for out in (dest, archive_dest):
        require(not os.path.lexists(out) and out.parent.is_dir(), "output must be new")
        require(all(separate(out, p) for p in (source, header, archive, REPO)),
                "output overlaps inputs or repository")
        require(all(not os.path.lexists(p / ".git") for p in out.parents),
                "output cannot be inside a Git checkout")
    require(separate(dest, archive_dest), "source and archive outputs overlap")
    require(re.fullmatch(r"[a-zA-Z0-9_./+-]+", str(archive_dest)) is not None,
            "archive link path contains unsafe characters")
    raw_archive = pinned_blob(archive, pin.archive_size, pin.archive)
    require(raw_archive.startswith(b"!<arch>\n"), "firehose input is not a regular archive")
    raw_header = pinned_blob(header, pin.header_size, pin.header)
    records = snapshot(source)
    require(fingerprint(records) == source_sha, "unapproved prepared source tree")
    require(all(records.get(p, [None])[0] == "file" for p in
                ("config/MASTER.x86_64", "makedefs/MakeInc.cmd", "libkern/os/log.c",
                 "bsd/kern/subr_log.c", "libkern/c++/OSKext.cpp", MAKEDEF, HEADER)),
            "not a prepared hosted XNU source tree")
    require(records[HEADER][3] == pin.stub, "exact historical firehose stub missing or changed")
    with regular(source / MAKEDEF) as f:
        definition = f.read(records[MAKEDEF][2] + 1)
    require(hashlib.sha256(definition).hexdigest() == records[MAKEDEF][3],
            "make definition changed during preparation")
    require(definition.count(STOCK_ARCHIVES) == 1, "unexpected hosted archive default")
    require(not any(b"-lfirehose_kernel" in line for line in definition.splitlines()
                    if not line.lstrip().startswith(b"#")),
            "unexpected preexisting firehose library selection")
    require(str(archive_dest).encode() not in definition, "archive path already present")
    # Keep upstream SDK archive selection and append the exact absolute
    # archive to the existing LD_KERNEL_ARCHIVES in the private source only.
    newdef = definition.replace(STOCK_ARCHIVES,
                                STOCK_ARCHIVES.rstrip(b"\n") + b" -Wl," +
                                str(archive_dest).encode() + b"\n", 1)
    replaces = {HEADER: (raw_header, 0o600), MAKEDEF: (newdef, records[MAKEDEF][1])}
    expected = dict(records)
    # All preflight validation before creating any output. No cleanup of
    # preexisting or failed output is attempted; a failed stage is not used.
    dest.mkdir(mode=0o700, exist_ok=False)
    dirs = sorted((p for p, r in records.items() if r[0] == "dir"), key=lambda p: p.count("/"))
    for rel in dirs:
        (dest / rel).mkdir(mode=0o700, exist_ok=False)
    for rel, r in records.items():
        if r[0] != "file" or rel in replaces:
            continue
        with regular(source / rel) as f, (dest / rel).open("xb") as out:
            data = f.read(r[2] + 1)
            require([len(data), hashlib.sha256(data).hexdigest()] == r[2:],
                    "source file changed during copy")
            out.write(data)
        (dest / rel).chmod(r[1])
    for rel, (blob, mode) in replaces.items():
        with (dest / rel).open("xb") as out:
            out.write(blob)
        (dest / rel).chmod(mode)
        expected[rel] = ["file", mode, len(blob), hashlib.sha256(blob).hexdigest()]
    for rel in reversed(dirs):
        (dest / rel).chmod(records[rel][1])
    require(snapshot(source) == records, "source changed during staging")
    require(snapshot(dest) == expected, "staged source differs from the two required changes")
    with archive_dest.open("xb") as out:
        out.write(raw_archive)
    archive_dest.chmod(0o600)
    pinned_blob(archive_dest, pin.archive_size, pin.archive)
    # A receipt is emitted only after all inputs and outputs were verified.
    # No local paths, private bytes, or runtime claims are included.
    return {"compile_link_inputs_only": True, "runtime_proven": False,
            "source_sha256": source_sha, "staged_source_sha256": fingerprint(expected),
            "header_sha256": pin.header, "archive_sha256": pin.archive,
            "header_bytes": pin.header_size, "archive_bytes": pin.archive_size,
            "changed_files": sorted(replaces)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "header", "archive", "destination", "archive_destination"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--source-sha256", required=True)
    a = parser.parse_args()
    try:
        receipt = stage(a.source, a.header, a.archive, a.destination,
                        a.archive_destination, a.source_sha256)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(2, f"private firehose stage: {error}\n")
    print(json.dumps(receipt, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
