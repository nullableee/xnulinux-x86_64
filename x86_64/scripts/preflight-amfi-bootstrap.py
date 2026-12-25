#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Read-only, fail-closed inventory of hosted XNU AMFI bootstrap prerequisites.

Classify only explicitly selected local x86_64 Mach-O header metadata and
known compile-only security headers in a supplied XNU source tree. Optional
compiler dependency records add source-level evidence. Section contents,
driver payloads and trust-cache bytes are never read. Selected source
headers are hashed without exposing their contents. No binary is loaded,
no trust verdict is inferred.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import stat
import sys

# Use the existing bounded load-command parser without reimplementing it.
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location(
    "hosted_kc_header_inventory", Path(__file__).with_name("inventory-kc.py"))
kc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kc)

MH_EXECUTE = 2
MAX_SOURCE_HEADER = 1024 * 1024
MAX_DEPENDENCIES = 8 * 1024 * 1024

# Exact contents of the compile-only *security* headers introduced by
# repository patches 0009 and 0010, not real Apple SDK interfaces.
STUBS = (
    ("0009", "EXTERNAL_HEADERS/TrustCache/API.h",
     "c8a5236495d10f69a93cd03dcbfa976b0bfa633935a64cc553faba11d7645430"),
    ("0010", "EXTERNAL_HEADERS/CodeSignature/Entitlements.h",
     "fc14025db43ed210e01e9e2ef459ac89ab6d91408598b8c171a842521b5bc0c0"),
    ("0010", "EXTERNAL_HEADERS/CoreEntitlements/V2/API.h",
     "540018785027cce3d354eb3a5ab2b098e94fc97a1a8712d3c4b3adf8fb05454e"),
    ("0010", "EXTERNAL_HEADERS/CoreEntitlements/V2/Kernel.h",
     "fcde47ed6d9466afc7520ba24c089f0948ee93cb58be0fed8024e1992b3793af"),
)


def open_regular(path):
    # The same inode-based, no-follow discipline as inventory-kc.py.
    checked = os.open(path, os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        kc.require(stat.S_ISREG(os.fstat(checked).st_mode),
                   "selected input is not a regular file")
        return os.open(f"/proc/self/fd/{checked}", os.O_RDONLY | os.O_CLOEXEC)
    finally:
        os.close(checked)


def header_inventory(path):
    fd = open_regular(path)
    try:
        reader = kc.FileReader(fd)
        h = kc.parse_header(reader, 0, "outer header")
        kc.require(h["architecture"] == "x86_64", "expected x86_64 Mach-O")
        kc.require(h["file_type"] in (MH_EXECUTE, kc.MH_FILESET),
                   "expected MH_EXECUTE or MH_FILESET")
        entries = h["fileset_entries"]
        ids = [e["id"] for e in entries]
        offsets = [e["header_file_offset"] for e in entries]
        if h["file_type"] == MH_EXECUTE:
            kc.require(not entries, "standalone header declares fileset entries")
            kind = "standalone_mh_execute"
        else:
            kc.require(entries, "fileset header has no entries")
            kc.require(len(ids) == len(set(ids)) and len(offsets) == len(set(offsets)),
                       "duplicate fileset entry identity or header offset")
            kind = ("fileset_with_kernel_entry" if "com.apple.kernel" in ids
                    else "fileset_without_kernel_entry")
        prelink = []
        segments = [s for s in h["segments"] if s["name"] == "__PRELINK_INFO"]
        kc.require(len(segments) <= 1, "duplicate __PRELINK_INFO segment")
        for seg in h["segments"]:
            for section in seg["sections"]:
                if section["name"] == "__info" and (
                        seg["name"] == "__PRELINK_INFO" or
                        section["segment"] == "__PRELINK_INFO"):
                    kc.require(seg["name"] == section["segment"] == "__PRELINK_INFO",
                               "inconsistent prelink section segment")
                    prelink.append(section)
        kc.require(len(prelink) <= 1, "duplicate __PRELINK_INFO,__info")
        size = prelink[0]["vm_size"] if prelink else None
        if size:
            kc.require(not prelink[0]["zero_fill"], "nonempty prelink metadata is not file-backed")
        section_state = ("absent" if size is None else "empty" if size == 0 else "nonempty")
        if kind == "standalone_mh_execute":
            route = {"absent": "missing_expected_prelink_section",
                     "empty": "requires_booter_memory_map",
                     "nonempty": "prelink_metadata_unverified"}[section_state]
        elif kind == "fileset_with_kernel_entry":
            route = ("primary_fileset_metadata_unverified" if size else
                     "primary_fileset_prelink_metadata_missing")
        else:
            route = "not_a_primary_kernel_collection_header"
        reader.verify_unchanged()
        return {
            "kind": kind, "file_type": h["file_type"], "architecture": h["architecture"],
            "file_size": reader.size, "outer_uuid": h["uuid"],
            "fileset_entry_count": len(entries),
            "outer_prelink_info": section_state, "outer_prelink_info_size": size,
            "bootstrap_metadata_route": route,
            "header_bytes_read": reader.command_bytes,
        }
    finally:
        os.close(fd)


def read_small_regular(path, max_size):
    fd = open_regular(path)
    try:
        reader = kc.FileReader(fd)
        kc.require(reader.size <= max_size, "selected source input exceeds byte limit")
        data = reader.read(0, reader.size, "selected source input")
        reader.verify_unchanged()
        return data
    finally:
        os.close(fd)


def stub_inventory(source, dependency_records):
    root = Path(source).resolve(strict=True)
    kc.require(root.is_dir(), "expected XNU source directory")
    # Require source identity markers so a random directory of missing files
    # cannot be mistaken for an inspected XNU checkout.
    for marker in ("osfmk/vm/vm_map.c", "libsa/bootstrap.cpp"):
        kc.require((root / marker).is_file(), "not an XNU source tree")
    kc.require(len(dependency_records) <= 16, "too many dependency records")
    dependencies = set()
    for path in dependency_records:
        raw = read_small_regular(path, MAX_DEPENDENCIES)
        # Ordinary compiler .d files are make-format, with continuations.
        # This is explicit source reference evidence, not a build attestation.
        try:
            dependencies.update(token.rstrip(":") for token in shlex.split(
                raw.decode("utf-8").replace("\\\n", " ")))
        except (ValueError, UnicodeError) as exc:
            raise kc.InventoryError("invalid dependency record text") from exc
    rows = []
    for patch, rel, expected in STUBS:
        path = root / rel
        try:
            raw = read_small_regular(path, MAX_SOURCE_HEADER)
        except FileNotFoundError:
            status = "absent"
        else:
            status = ("known_compile_only_stub" if hashlib.sha256(raw).hexdigest() == expected
                      else "different_unverified_header")
        rows.append({"patch": patch, "header": rel, "status": status,
                     "mentioned_in_dependency_record": str(path) in dependencies})
    return rows


def preflight(image, source, dependency_records=()):
    metadata = header_inventory(image)
    rows = stub_inventory(source, dependency_records)
    known = sum(r["status"] == "known_compile_only_stub" for r in rows)
    # No report path is permitted to say the stock security providers,
    # signature policy, runtime interfaces, trust-cache or user exec are ready.
    blockers = []
    if known:
        blockers.append("known_compile_only_security_headers_in_supplied_source")
    if metadata["bootstrap_metadata_route"] == "requires_booter_memory_map":
        blockers.append("standalone_image_has_no_prelinked_startup_extension_metadata")
    elif metadata["bootstrap_metadata_route"] in (
            "missing_expected_prelink_section", "primary_fileset_prelink_metadata_missing",
            "not_a_primary_kernel_collection_header"):
        blockers.append("expected_primary_bootstrap_metadata_missing")
    return {
        "report_version": 1,
        "image": metadata,
        "security_header_evidence": rows,
        "known_compile_only_security_header_count": known,
        "dependency_record_count": len(dependency_records),
        "observed_structural_blockers": blockers,
        "runtime_readiness": "not_established",
        "trust_or_exec_authorization_established": False,
        "limitations": [
            "Outer load-command metadata only: no fileset member or prelink payload parsing.",
            "An absent or different known stub is not evidence of genuine SDK ABI compatibility.",
            "Dependency record references and source header bytes do not attest selected kernel build identity.",
            "Actual device-tree, KC registration, provider interfaces, trust cache and policy were not evaluated.",
            "No stock KC or other executable was loaded.",
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path, help="explicit local Mach-O image")
    parser.add_argument("xnu_source", type=Path, help="explicit XNU source checkout")
    parser.add_argument("--dependency-record", type=Path, action="append", default=[],
                        help="optional explicit compiler .d record (repeatable)")
    args = parser.parse_args()
    try:
        report = preflight(args.image, args.xnu_source, args.dependency_record)
    except (OSError, ValueError, OverflowError) as exc:
        # Never output private source or image paths in the report.
        print("preflight could not read or validate the selected inputs: "
              + (str(exc) if isinstance(exc, kc.InventoryError) else type(exc).__name__),
              file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, ensure_ascii=True))
    # A complete read-only report, NOT runtime or policy readiness.
    return 0


if __name__ == "__main__":
    sys.exit(main())
