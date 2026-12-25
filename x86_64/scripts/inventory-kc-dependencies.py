#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Bounded offline declared AMFI/Image4 dependencies of a local BootKC.

Read load-command metadata and one explicitly named prelink plist section.
Do not read executable sections, resolve symbols, verify signatures or load
anything. The report describes declarations, not ABI or runtime compatibility.
"""
import argparse
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import xml.etree.ElementTree as ET

SPEC = importlib.util.spec_from_file_location(
    "kc_inventory", Path(__file__).with_name("inventory-kc.py"))
KC = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(KC)
Error = KC.InventoryError
check = KC.require

MAX_PLIST = 8 * 1024 * 1024
MAX_NODES = 262144
MAX_DEPTH = 64
MAX_BUNDLES = 4096
MAX_DEPS = 256
ROOTS = ("com.apple.driver.AppleMobileFileIntegrity",
         "com.apple.security.AppleImage4")
TEXT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+\-]{0,255}\Z")
# Apple XML plist's ordinary external declaration is known syntax, not an
# instruction to fetch a DTD. Remove exactly that declaration if present;
# refuse every unknown/internal DTD or entity declaration.
APPLE_DTD = re.compile(
    rb'<!DOCTYPE\s+plist\s+PUBLIC\s+"-//Apple(?: Computer)?//DTD PLIST 1\.0//EN"\s+'
    rb'"http://www\.apple\.com/DTDs/PropertyList-1\.0\.dtd"\s*>')
DTD_OR_ENTITY = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY)\b", re.I)


def as_dict(node, context):
    check(node is not None and node.tag == "dict" and len(node) % 2 == 0,
          f"{context}: malformed dictionary")
    result = {}
    for i in range(0, len(node), 2):
        k, v = node[i:i + 2]
        check(k.tag == "key" and not len(k) and k.text and len(k.text) <= 4096,
              f"{context}: malformed dictionary key")
        check(k.text not in result, f"{context}: duplicate dictionary key")
        result[k.text] = v
    return result


def parse_plist(raw):
    check(0 < len(raw) <= MAX_PLIST, "invalid prelink plist size")
    raw = raw.rstrip(b"\0")
    check(raw and b"\0" not in raw, "invalid padded XML plist")
    raw, n = APPLE_DTD.subn(b"", raw)
    check(n <= 1 and not DTD_OR_ENTITY.search(raw), "unsupported DTD/entity declaration")
    # Incrementally bound element count and nesting, including unselected
    # personalities/data. No plist values are deserialized into objects.
    depth = count = 0
    tree = ET.iterparse(io.BytesIO(raw), events=("start", "end"))
    for event, node in tree:
        if event == "start":
            depth += 1
            count += 1
            check(depth <= MAX_DEPTH and count <= MAX_NODES,
                  "prelink XML metadata exceeds structural budget")
            check("ID" not in node.attrib and "IDREF" not in node.attrib,
                  "shared XML object references unsupported")
        else:
            if node.tag == "dict":
                as_dict(node, "prelink XML")
            depth -= 1
    root = tree.root
    if root.tag == "plist":
        check(len(root) == 1, "invalid plist root")
        root = root[0]
    top = as_dict(root, "prelink plist")
    rows = top.get("_PrelinkInfoDictionary")
    check(rows is not None and rows.tag == "array" and 0 < len(rows) <= MAX_BUNDLES,
          "invalid or missing prelink info array")
    result = {}
    for node in rows:
        rec = as_dict(node, "prelink bundle")
        ident = scalar(rec.get("CFBundleIdentifier"), "bundle identifier")
        check(ident not in result, "duplicate prelink bundle identifier")
        result[ident] = rec
    return result


def scalar(node, context):
    check(node is not None and node.tag == "string" and not len(node) and
          node.text is not None and TEXT.fullmatch(node.text) is not None,
          f"{context}: invalid metadata string")
    return node.text


def describe(entries, fileset_ids):
    report = {}
    active = set()

    def visit(ident):
        check(ident not in active, "cyclic declared dependency")
        if ident in report:
            return
        check(len(active) < MAX_DEPTH, "declared dependency depth exceeds budget")
        rec = entries.get(ident)
        check(rec is not None, f"missing declared dependency metadata: {ident}")
        active.add(ident)
        deps = {}
        if "OSBundleLibraries" in rec:
            libs = as_dict(rec["OSBundleLibraries"], "declared libraries")
            check(len(libs) <= MAX_DEPS, "too many declared dependencies")
            for key, value in libs.items():
                check(TEXT.fullmatch(key) is not None, "invalid dependency identifier")
                deps[key] = scalar(value, "required dependency version")
                visit(key)
        kind = ("fileset_member" if ident in fileset_ids else
                "virtual_kpi_metadata" if ident.startswith("com.apple.kpi.") else
                "metadata_only")
        row = {"bundle": ident, "kind": kind, "version": scalar(
            rec.get("CFBundleVersion"), "bundle version"), "requires": deps}
        for key in ("OSBundleCompatibleVersion", "OSBundleRequired",
                    "DTSDKName", "DTSDKBuild", "DTPlatformVersion"):
            if key in rec:
                row[key] = scalar(rec[key], key)
        for key in ("AppleSecurityExtension", "AppleKernelExternalComponent"):
            if key in rec:
                v = rec[key]
                check(v.tag in ("true", "false") and not len(v) and not v.text,
                      f"{key}: expected boolean")
                row[key] = v.tag == "true"
        report[ident] = row
        active.remove(ident)

    for ident in ROOTS:
        check(ident in fileset_ids, f"missing declared root fileset member: {ident}")
        visit(ident)
    return [report[k] for k in sorted(report)]


def inventory(path):
    # Identical no-follow/regular-inode approach as inventory-kc.py. Use
    # one open descriptor for both metadata types and final stability check.
    checked = os.open(path, os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        check(stat.S_ISREG(os.fstat(checked).st_mode), "input must be a regular file")
        fd = os.open(f"/proc/self/fd/{checked}", os.O_RDONLY | os.O_CLOEXEC)
    finally:
        os.close(checked)
    try:
        r = KC.FileReader(fd)
        outer = KC.parse_header(r, 0, "collection")
        check(outer["file_type"] == KC.MH_FILESET and
              outer["architecture"] == "x86_64", "expected x86_64 BootKC fileset")
        ids = set()
        intervals = [(0, KC.HEADER.size + outer["load_command_bytes"])]
        for row in sorted(outer["fileset_entries"], key=lambda e: e["header_file_offset"]):
            ident, off = row["id"], row["header_file_offset"]
            check(ident not in ids and off >= intervals[-1][1],
                  "duplicate or overlapping Mach-O fileset entry")
            member = KC.parse_header(r, off, ident, outer["cpu_type"])
            check(member["file_type"] != KC.MH_FILESET, "nested fileset unsupported")
            intervals.append((off, off + KC.HEADER.size + member["load_command_bytes"]))
            ids.add(ident)
        check("com.apple.kernel" in ids, "missing boot kernel fileset member")
        segs = [x for x in outer["segments"] if x["name"] == "__PRELINK_INFO"]
        check(len(segs) == 1, "missing or ambiguous prelink info segment")
        sects = [x for x in segs[0]["sections"] if x["name"] == "__info"]
        check(len(sects) == 1, "missing or ambiguous prelink info section")
        sec = sects[0]
        offset, size = sec["file_offset"], sec["vm_size"]
        check(sec["segment"] == "__PRELINK_INFO" and offset is not None and
              0 < size <= MAX_PLIST, "invalid/bounded prelink section size")
        KC.span(offset, size, r.size, "prelink info section")
        check(not any(offset < end and start < offset + size
                      for start, end in intervals), "prelink info overlaps Mach-O headers")
        raw = os.pread(fd, size, offset)
        check(len(raw) == size, "short prelink metadata read")
        entries = parse_plist(raw)
        closure = describe(entries, ids)
        r.verify_unchanged()
        return {
            "scope": "declared metadata only; no signature, ABI, symbol resolution or runtime validation",
            "architecture": outer["architecture"],
            "collection_uuid": outer["uuid"],
            "fileset_entries": len(ids),
            "prelink_bundle_entries": len(entries),
            "prelink_metadata_bytes": size,
            "load_command_bytes_read": r.command_bytes,
            "roots": list(ROOTS),
            "declared_closure_size": len(closure),
            "declared_closure": closure,
            "separately_named_coreentitlements_or_trustcache": sorted(
                k for k in entries if any(s in k.lower() for s in ("coreentitlements", "trustcache"))),
            "limitations": [
                "Metadata-only IDs are not necessarily executable members.",
                "Absence of separately named libraries does not prove absence of implementation.",
                "Dependency version declarations and metadata presence do not prove compatibility.",
            ],
        }
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", help="explicit local x86_64 BootKC regular file")
    args = parser.parse_args()
    try:
        print(json.dumps(inventory(args.file), ensure_ascii=True, indent=2))
    except (Error, OSError, OverflowError, ET.ParseError) as err:
        parser.exit(2, f"KC dependency inventory: {err}\n")


if __name__ == "__main__":
    main()
