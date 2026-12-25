#!/usr/bin/env python3
"""Read only selected paths from Tahoe's target-install post.bom metadata.

This uses the bounded seekable InstallAssistant reader (XAR -> raw UDIF ->
HFS+ -> OTA ZIP). A BOM entry is a manifest reference, not a recovered or
verified system file. No mount, installation, payload extraction or execution.
"""
import argparse
import array
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import stat
import struct
import sys
import xml.etree.ElementTree as ET
import zipfile
import zlib

# Dynamic sibling import must not create cache files.
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location(
    "install_inventory", Path(__file__).with_name("inventory-installassistant.py"))
install = importlib.util.module_from_spec(spec)
spec.loader.exec_module(install)

MIB = 1024 * 1024
CHUNK = 65536
MAX_PACKED = 20 * MIB
MAX_BOM = 64 * MIB
MAX_PACKAGE_READ = 24 * MIB
MAX_BLOCKS = 2_000_000
MAX_PATHS = 600_000
MAX_NODES = 4096
MAX_DEPTH = 256
MEMBER = "AssetData/post.bom"
TARGETS = (
    "./System/Library/KernelCollections/BootKernelExtensions.kc",
    "./System/Library/KernelCollections/SystemKernelExtensions.kc",
    "./sbin/launchd",
    "./usr/lib/dyld",
)
BASENAMES = {p.rsplit("/", 1)[-1].encode() for p in TARGETS}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def unpack(fmt, buf, off=0):
    check(0 <= off <= len(buf) - struct.calcsize(fmt), "truncated BOM structure")
    return struct.unpack_from(fmt, buf, off)


def inside(off, length, size):
    return 0 <= off <= size and 0 <= length <= size - off


class BOM:
    """Bounded parser of the BOMStore profile used by the target-install BOM."""

    def __init__(self, data):
        check(32 <= len(data) <= MAX_BOM, "invalid BOM size")
        self.data = memoryview(data)
        magic, version, self.nblocks, self.ioff, ilen, voff, vlen = unpack(
            ">8s6I", data)
        check(magic == b"BOMStore" and version == 1, "unsupported BOMStore")
        check(0 < self.nblocks <= MAX_BLOCKS and
              ilen in (4 + 8*self.nblocks, 8 + 8*self.nblocks) and
              inside(self.ioff, ilen, len(data)) and self.ioff >= 32 and
              inside(voff, vlen, len(data)) and 32 <= voff and voff + vlen <= self.ioff,
              "invalid BOM index or variable bounds")
        check(unpack(">I", data, self.ioff)[0] == self.nblocks,
              "BOM index count mismatch")
        self.voff = voff
        self.vend = voff + vlen
        vars = self.data[voff:self.vend]
        count = unpack(">I", vars)[0]
        check(0 < count <= 64, "invalid variable count")
        variables = {}
        pos = 4
        for _ in range(count):
            idx, length = unpack(">IB", vars, pos)
            pos += 5
            check(1 <= length <= 128 and inside(pos, length, vlen),
                  "invalid variable name length")
            name = bytes(vars[pos:pos+length])
            pos += length
            check(name.endswith(b"\0") and b"\0" not in name[:-1] and
                  name not in variables and 0 < idx < self.nblocks,
                  "invalid or duplicate variable")
            variables[name] = idx
        check(pos == vlen and b"Paths\0" in variables, "missing or incomplete Paths variable")
        self.tree = variables[b"Paths\0"]

    def block(self, idx):
        check(0 < idx < self.nblocks, "invalid BOM block reference")
        off, length = unpack(">II", self.data, self.ioff + 4 + 8*idx)
        check(length > 0 and 32 <= off and off + length <= self.ioff and
              (off + length <= self.voff or off >= self.vend),
              "invalid BOM data block range")
        return self.data[off:off+length]

    def leaves(self, root, size):
        # The observed Paths B-tree uses count+1 children in interior nodes,
        # count pairs in leaves. Traverse every child, not merely the leftmost
        # chain; require consistent forward/back leaf links.
        work = [(root, 0)]
        seen = set()
        leaves = []
        leaf_depth = None
        while work:
            idx, depth = work.pop()
            check(idx not in seen and len(seen) < MAX_NODES and depth < 16,
                  "invalid or excessive BOM tree")
            seen.add(idx)
            node = self.block(idx)
            check(len(node) == size, "BOM node size mismatch")
            leaf, count, forward, backward = unpack(">HHII", node)
            check(leaf in (0, 1) and 0 < count and
                  12 + 8*count + (4 if leaf == 0 else 0) <= size, "invalid BOM node")
            if leaf:
                if leaf_depth is None:
                    leaf_depth = depth
                check(depth == leaf_depth, "inconsistent BOM leaf depths")
                leaves.append((idx, forward, backward, count))
            else:
                check(len(seen)+len(work)+count+1 <= MAX_NODES,
                      "excessive BOM children")
                for i in reversed(range(count+1)):
                    work.append((unpack(">I", node, 12 + 8*i)[0], depth+1))
        check(bool(leaves), "empty BOM tree")
        for i, (idx, forward, backward, count) in enumerate(leaves):
            check(forward == (leaves[i+1][0] if i+1 < len(leaves) else 0)
                  and backward == (leaves[i-1][0] if i else 0),
                  "inconsistent BOM leaf links")
            yield self.block(idx), count

    def paths(self):
        tree = self.block(self.tree)
        magic, version, root, size, total = unpack(">4s4I", tree)
        check(len(tree) == 21 and magic == b"tree" and version == 1
              and 512 <= size <= 65536 and not size & (size-1)
              and 1 <= total <= MAX_PATHS, "unsupported BOM Paths tree")
        keys = array.array("I", [0]) * (total+1)
        parents = array.array("I", [0]) * (total+1)
        candidates = []
        observed = 0
        for leaf, count in self.leaves(root, size):
            check(observed + count <= total, "excessive BOM paths")
            for i in range(count):
                info, key = unpack(">II", leaf, 12 + 8*i)
                ref = self.block(info)
                check(len(ref) == 8, "invalid BOM path info")
                ident, _ = unpack(">II", ref)
                check(0 < ident <= total and not keys[ident], "duplicate or invalid BOM path ID")
                raw = self.block(key)
                check(6 <= len(raw) <= 4096, "invalid BOM path key length")
                parent = unpack(">I", raw)[0]
                name = bytes(raw[4:])
                check(name.endswith(b"\0") and b"\0" not in name[:-1]
                      and b"/" not in name and name != b"\0",
                      "invalid BOM path name")
                check((ident == 1 and parent == 0 and name == b".\0") or
                      (ident != 1 and 0 < parent <= total and parent != ident
                       and name not in (b".\0", b"..\0")),
                      "invalid BOM parent")
                keys[ident] = key
                parents[ident] = parent
                observed += 1
                if name[:-1] in BASENAMES:
                    check(len(candidates) < 4096, "excessive selected path candidates")
                    candidates.append(ident)
        check(observed == total and keys[1] != 0, "incomplete BOM paths")

        # Validate all parent chains using compact arrays, including cycles
        # away from the selected names. This is linear and bounded by MAX_PATHS.
        state = bytearray(total+1)
        depths = array.array("H", [0]) * (total+1)
        state[1] = 2
        for ident in range(2, total+1):
            cursor = ident
            chain = []
            while state[cursor] == 0:
                state[cursor] = 1
                chain.append(cursor)
                check(len(chain) <= MAX_DEPTH, "excessive BOM path depth")
                cursor = parents[cursor]
            check(state[cursor] == 2, "BOM parent cycle")
            depth = depths[cursor]
            for i in reversed(chain):
                depth += 1
                check(depth <= MAX_DEPTH, "excessive BOM path depth")
                depths[i] = depth
                state[i] = 2

        found = {p: False for p in TARGETS}
        target_bytes = {p.encode(): p for p in TARGETS}
        max_target = max(map(len, target_bytes))
        for ident in candidates:
            parts = []
            length = 0
            while ident:
                name = self.block(keys[ident])[4:-1]
                length += len(name) + bool(parts)
                if length > max_target:
                    break
                parts.append(bytes(name))
                ident = parents[ident]
            else:
                path = target_bytes.get(b"/".join(reversed(parts)))
                if path is not None:
                    check(not found[path], "duplicate selected BOM path")
                    found[path] = True
        return observed, found


def inspect_zip(view):
    """Read the selected metadata member in 64 KiB chunks, not OTA payload."""
    with zipfile.ZipFile(view) as z:
        names = z.namelist()
        check(len(names) <= 32768 and len(names) == len(set(names)),
              "duplicate or excessive ZIP entries")
        info = z.getinfo(MEMBER)
        check(32 <= info.file_size <= MAX_BOM and
              0 < info.compress_size <= MAX_PACKED and
              info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
              and not info.flag_bits & 1, "unsupported or oversized BOM member")
        buf = bytearray()
        with z.open(info) as reader:
            while True:
                data = reader.read(CHUNK)
                if not data:
                    break
                check(len(buf) + len(data) <= info.file_size, "BOM member overflow")
                buf.extend(data)
        check(len(buf) == info.file_size, "truncated BOM member")
        # ZipExtFile has now checked the member CRC at EOF.
        count, paths = BOM(buf).paths()
        return {
            "scope": "target-install BOM references only; corresponding files and runtime compatibility not verified",
            "member": MEMBER,
            "compressed_bytes": info.compress_size,
            "uncompressed_bytes": info.file_size,
            "zip_crc32_checked": True,
            "bom_path_records": count,
            "target_paths": paths,
        }


def inspect(pkg):
    _, _, _, _, view = install.open_ota(pkg)
    result = inspect_zip(view)
    result["package_bytes_read"] = pkg.bytes_read
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package")
    args = parser.parse_args()
    try:
        with open(args.package, "rb") as f:
            st = os.fstat(f.fileno())
            check(stat.S_ISREG(st.st_mode), "expected regular package file")
            print(json.dumps(inspect(install.Reader(f, st.st_size, MAX_PACKAGE_READ)),
                             indent=2))
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile,
            RuntimeError, NotImplementedError, ET.ParseError, plistlib.InvalidFileException,
            struct.error, zlib.error) as err:
        parser.exit(1, "post BOM inventory: " + str(err) + "\n")


if __name__ == "__main__":
    main()
