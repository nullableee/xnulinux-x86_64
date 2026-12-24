#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Read only load-command metadata from an explicitly named thin Mach-O fileset.

This is an inventory, not a loader, extractor, signature verifier or validator of
kext compatibility. File offsets in fileset members are collection-relative.
Shared segments (e.g. __LINKEDIT) are possible; their bytes are never read.
Boot collections require a kernel member; explicit system mode forbids one.
This distinguishes expected structural roles, not an authenticated KC pair.
"""

import argparse
import json
import os
import stat
import struct
import sys
import uuid


MH_MAGIC_64 = 0xFEEDFACF
MH_FILESET = 12
CPU_NAMES = {0x01000007: "x86_64", 0x0100000C: "arm64"}
LC_SEGMENT_64 = 0x19
LC_FILESET_ENTRY = 0x80000035
LC_UUID = 0x1B
LC_SYMTAB = 0x02
LC_DYLD_INFO = (0x22, 0x80000022)
LC_BUILD_VERSION = 0x32
LC_DYLIB = {
    0x0C: "load", 0x0D: "id", 0x80000018: "weak-load",
    0x8000001F: "reexport", 0x20: "lazy-load", 0x80000023: "upward-load",
}
LC_LINKEDIT = {
    0x1D: "code_signature", 0x1E: "segment_split_info",
    0x26: "function_starts", 0x29: "data_in_code", 0x2B: "dylib_code_sign_drs",
    0x2E: "linker_optimization_hint", 0x80000033: "dyld_exports_trie",
    0x80000034: "dyld_chained_fixups", 0x36: "atom_info", 0x37: "function_variants",
    0x38: "function_variant_fixups",
}
ZERO_FILL = {0x01, 0x0C, 0x12}
MAX_UINT64 = (1 << 64) - 1
MAX_COMMAND_BYTES = 16 * 1024 * 1024
MAX_TOTAL_COMMAND_BYTES = 64 * 1024 * 1024
MAX_COMMANDS = 16384
MAX_ENTRIES = 4096
MAX_RECORDS = 131072
MAX_STRING = 4096
HEADER = struct.Struct("<8I")
SEGMENT = struct.Struct("<II16sQQQQIIII")
SECTION = struct.Struct("<16s16sQQ8I")


class InventoryError(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise InventoryError(message)


def span(start, size, limit, context):
    require(0 <= start <= limit and 0 <= size <= limit - start,
            f"{context}: out-of-bounds range")


def fixed_name(raw):
    # Mach-O fixed-length segment names are byte fields, not filesystem paths.
    return raw.split(b"\0", 1)[0].decode("ascii", errors="backslashreplace")


def command_string(cmd, start, minimum, context):
    require(minimum <= start < len(cmd), f"{context}: invalid string offset")
    end = cmd.find(b"\0", start, min(len(cmd), start + MAX_STRING + 1))
    require(end > start, f"{context}: empty, unterminated or oversized string")
    try:
        result = cmd[start:end].decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise InventoryError(f"{context}: malformed string") from exc
    require(all(ord(ch) >= 0x20 and ord(ch) != 0x7f for ch in result),
            f"{context}: control character in string")
    return result


def packed_version(raw):
    return f"{raw >> 16}.{(raw >> 8) & 255}.{raw & 255}"


class FileReader:
    def __init__(self, fd):
        self.fd = fd
        self.before = os.fstat(fd)
        require(stat.S_ISREG(self.before.st_mode), "input must be a regular file")
        self.size = self.before.st_size
        self.command_bytes = 0
        self.records = 0

    def reserve_records(self, count, context):
        require(count <= MAX_RECORDS - self.records,
                f"{context}: too many metadata records")
        self.records += count

    def read(self, start, size, context):
        span(start, size, self.size, context)
        require(self.command_bytes + size <= MAX_TOTAL_COMMAND_BYTES,
                "load-command metadata exceeds total byte budget")
        self.command_bytes += size
        data = os.pread(self.fd, size, start)
        require(len(data) == size, f"{context}: short read or file changed")
        return data

    def verify_unchanged(self):
        after = os.fstat(self.fd)
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        require(all(getattr(self.before, k) == getattr(after, k) for k in fields),
                "input file changed during inventory")


def range_metadata(offset, size, limit, context):
    span(offset, size, limit, context)
    return {"file_offset": offset, "file_size": size}


def segment_metadata(cmd, reader, context):
    file_size = reader.size
    require(len(cmd) >= SEGMENT.size, f"{context}: short segment command")
    _, _, raw_name, va, vs, off, fs, maxprot, initprot, nsects, flags = SEGMENT.unpack_from(cmd)
    name = fixed_name(raw_name)
    context = f"{context}:{name}"
    require(len(cmd) == SEGMENT.size + nsects * SECTION.size,
            f"{context}: inconsistent section count")
    reader.reserve_records(nsects, context)
    span(va, vs, MAX_UINT64, f"{context} VM")
    require(fs <= vs, f"{context}: filesize exceeds vmsize")
    span(off, fs, file_size, f"{context} file")
    # A zero-fill section has no file bytes. All nonempty section VM ranges
    # must lie inside the enclosing segment, and all stored bytes inside its
    # file extent. Do not copy any of those bytes into the inventory.
    sections = []
    for i in range(nsects):
        s = SECTION.unpack_from(cmd, SEGMENT.size + i * SECTION.size)
        sect, seg, addr, size, offset, align, reloff, nreloc, sflags, *_ = s
        sectname = fixed_name(sect)
        sc = f"{context},{sectname}"
        zero = (sflags & 0xFF) in ZERO_FILL
        if size:
            require(va <= addr, f"{sc}: section precedes segment")
            span(addr - va, size, vs, f"{sc} VM")
            if not zero:
                require(off <= offset, f"{sc}: section precedes file extent")
                span(offset - off, size, fs, f"{sc} file")
        if nreloc:
            span(reloff, nreloc * 8, file_size, f"{sc} relocations")
        sections.append({"name": sectname, "segment": fixed_name(seg),
                         "vm_address": addr, "vm_size": size,
                         "file_offset": None if zero else offset,
                         "zero_fill": zero, "alignment_power": align,
                         "relocation_count": nreloc})
    return {"name": name, "vm_address": va, "vm_size": vs,
            "file_offset": off, "file_size": fs, "max_protection": maxprot,
            "initial_protection": initprot, "flags": flags, "sections": sections}


def parse_header(reader, fileoff, context, expected_cpu=None):
    require(fileoff % 8 == 0, f"{context}: misaligned Mach-O header")
    fields = HEADER.unpack(reader.read(fileoff, HEADER.size, context))
    magic, cpu, subtype, ft, count, command_size, flags, _ = fields
    require(magic == MH_MAGIC_64,
            f"{context}: expected thin little-endian Mach-O 64 (no fat/IMG4 wrapper)")
    require(expected_cpu is None or cpu == expected_cpu,
            f"{context}: member architecture differs from collection")
    require(count <= MAX_COMMANDS and command_size <= MAX_COMMAND_BYTES and
            command_size % 8 == 0 and count <= command_size // 8,
            f"{context}: invalid or oversized load-command table")
    reader.reserve_records(count, context)
    commands = reader.read(fileoff + HEADER.size, command_size, context)
    out = {"header_file_offset": fileoff, "architecture": CPU_NAMES.get(cpu, "unknown"),
           "cpu_type": cpu, "cpu_subtype": subtype, "file_type": ft, "flags": flags,
           "load_command_count": count, "load_command_bytes": command_size,
           "uuid": None, "segments": [], "dylib_commands": [], "linkedit_commands": [],
           "build_versions": [], "fileset_entries": []}
    cursor = 0
    for i in range(count):
        item = f"{context}: command {i}"
        span(cursor, 8, command_size, item)
        lc, length = struct.unpack_from("<II", commands, cursor)
        require(length >= 8 and length % 8 == 0, f"{item}: invalid command length")
        span(cursor, length, command_size, item)
        cmd = commands[cursor:cursor + length]
        if lc == LC_SEGMENT_64:
            out["segments"].append(segment_metadata(cmd, reader, item))
        elif lc == LC_UUID:
            require(length == 24 and out["uuid"] is None, f"{item}: duplicate or invalid UUID")
            out["uuid"] = str(uuid.UUID(bytes=cmd[8:24]))
        elif lc == LC_FILESET_ENTRY:
            require(ft == MH_FILESET and fileoff == 0, f"{item}: unexpected nested fileset entry")
            require(length >= 32, f"{item}: short fileset entry")
            va, off, identifier, reserved = struct.unpack_from("<QQII", cmd, 8)
            require(reserved == 0, f"{item}: nonzero reserved field")
            require(len(out["fileset_entries"]) < MAX_ENTRIES, "too many fileset entries")
            out["fileset_entries"].append({"id": command_string(cmd, identifier, 32, item),
                                           "vm_address": va, "header_file_offset": off})
        elif lc in LC_DYLIB:
            require(length >= 24, f"{item}: short dylib command")
            stringoff, timestamp, current, compatible = struct.unpack_from("<4I", cmd, 8)
            out["dylib_commands"].append({"kind": LC_DYLIB[lc],
                "name": command_string(cmd, stringoff, 24, item), "timestamp": timestamp,
                "current_version": packed_version(current),
                "compatibility_version": packed_version(compatible)})
        elif lc in LC_LINKEDIT:
            require(length == 16, f"{item}: invalid linkedit-data command")
            off, size = struct.unpack_from("<II", cmd, 8)
            out["linkedit_commands"].append({"kind": LC_LINKEDIT[lc],
                                             **range_metadata(off, size, reader.size, item)})
        elif lc == LC_SYMTAB:
            require(length == 24, f"{item}: invalid symbol-table command")
            symoff, nsyms, stroff, strsize = struct.unpack_from("<4I", cmd, 8)
            out["linkedit_commands"].append({"kind": "symbol_table", "symbol_count": nsyms,
                **range_metadata(symoff, nsyms * 16, reader.size, item),
                "string_table": range_metadata(stroff, strsize, reader.size, item)})
        elif lc in LC_DYLD_INFO:
            require(length == 48, f"{item}: invalid dyld-info command")
            for k, kind in enumerate(("rebase", "bind", "weak_bind", "lazy_bind", "export")):
                off, size = struct.unpack_from("<II", cmd, 8 + k * 8)
                out["linkedit_commands"].append({"kind": f"dyld_{kind}",
                                                 **range_metadata(off, size, reader.size, item)})
        elif lc == LC_BUILD_VERSION:
            require(length >= 24, f"{item}: short build version")
            platform, minimum, sdk, ntools = struct.unpack_from("<4I", cmd, 8)
            require(length == 24 + ntools * 8, f"{item}: invalid build tool count")
            reader.reserve_records(ntools, item)
            out["build_versions"].append({"platform": platform,
                "minimum_os": packed_version(minimum), "sdk": packed_version(sdk),
                "tools": [{"id": t, "version": packed_version(v)} for t, v in
                          (struct.unpack_from("<II", cmd, 24 + i * 8) for i in range(ntools))]})
        cursor += length
    require(cursor == command_size, f"{context}: trailing load-command bytes")
    return out


def inventory(path, kind="boot"):
    require(kind in ("boot", "system"), "unsupported collection kind")
    # Do not open a symlink, FIFO or device as a substitute for the regular
    # image file the caller selected. No writes or loading occur here.
    # O_PATH examines the inode without opening a device or FIFO for I/O;
    # reopen only that same checked regular inode read-only, not its name.
    checked = os.open(path, os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        require(stat.S_ISREG(os.fstat(checked).st_mode), "input must be a regular file")
        fd = os.open(f"/proc/self/fd/{checked}", os.O_RDONLY | os.O_CLOEXEC)
    finally:
        os.close(checked)
    try:
        reader = FileReader(fd)
        outer = parse_header(reader, 0, "collection")
        require(outer["file_type"] == MH_FILESET, "input is not MH_FILESET")
        require(outer["fileset_entries"], "collection has no fileset entries")
        entries = []
        ids, offsets = set(), set()
        # Distinct bounded headers: members cannot alias the outer load
        # commands or each other's headers. Their *segments* may share bytes.
        last_end = HEADER.size + outer["load_command_bytes"]
        for entry in sorted(outer["fileset_entries"], key=lambda e: e["header_file_offset"]):
            eid, off = entry["id"], entry["header_file_offset"]
            require(eid not in ids, "duplicate fileset entry identifier")
            require(off not in offsets, "duplicate fileset entry header offset")
            require(off >= last_end, f"{eid}: overlapping Mach-O header/commands")
            member = parse_header(reader, off, eid, outer["cpu_type"])
            require(member["file_type"] != MH_FILESET, f"{eid}: nested fileset unsupported")
            last_end = off + HEADER.size + member["load_command_bytes"]
            ids.add(eid)
            offsets.add(off)
            entries.append({"id": eid, "vm_address": entry["vm_address"], **member})
        if kind == "boot":
            require("com.apple.kernel" in ids, "boot collection has no com.apple.kernel entry")
        else:
            require("com.apple.kernel" not in ids,
                    "system collection unexpectedly contains com.apple.kernel")
        del outer["fileset_entries"]
        for entry in entries:
            del entry["fileset_entries"]
        reader.verify_unchanged()
        return {"inventory_version": 1, "expected_kind": kind, "file_size": reader.size, "collection": outer,
                "entries": entries, "load_command_bytes_read": reader.command_bytes,
                "limitations": ["No executable code, section payloads or prelink plists read.",
                    "Dylib commands are not a complete kext dependency graph; OSBundleLibraries is not parsed.",
                    "Expected kind is structural only; BootKC/SystemKC pairing and prelink UUIDs are not verified.",
                    "Signature/fixup ranges reported only; authenticity, relocations and compatibility not verified."]}
    finally:
        os.close(fd)


def print_summary(result):
    c = result["collection"]
    print(f"MH_FILESET ({result['expected_kind']}) {c['architecture']} cpu=0x{c['cpu_type']:08x} subtype=0x{c['cpu_subtype']:08x}")
    print(f"File bytes={result['file_size']} UUID={c['uuid'] or '-'} entries={len(result['entries'])}")
    for entry in result["entries"]:
        print(f"{entry['id']}  UUID={entry['uuid'] or '-'}  "
              f"fileoff=0x{entry['header_file_offset']:x} vmaddr=0x{entry['vm_address']:x}  "
              f"segments={len(entry['segments'])} dylib_commands={len(entry['dylib_commands'])}")
    print(f"Metadata bytes read: {result['load_command_bytes_read']}")
    for note in result["limitations"]:
        print(note)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", help="explicit regular Mach-O fileset file (never a device)")
    parser.add_argument("--kind", choices=("boot", "system"), default="boot",
                        help="expected structural role (default boot requires a kernel; system forbids one)")
    parser.add_argument("--json", action="store_true", help="emit complete parsed metadata as JSON")
    args = parser.parse_args(argv)
    try:
        result = inventory(args.file, args.kind)
    except (InventoryError, OSError, OverflowError) as exc:
        print(f"inventory: {exc}", file=sys.stderr)
        return 2
    if args.json:
        json.dump(result, sys.stdout, ensure_ascii=True, indent=2)
        print()
    else:
        print_summary(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
