#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Check typed allocation metadata in the current x86_64 standalone link.

This is artifact sanity, not execution of kalloc's validation or allocation
policy. The record sizes/offsets correspond to xnu-12377.121.6 x86_64;
optionally verify the sizes against DWARF in the actual kalloc.o.
"""
import argparse
from collections import Counter
from pathlib import Path
import re
import struct
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("kernel", type=Path)
parser.add_argument("--kalloc-object", type=Path)
args = parser.parse_args()
blob = args.kernel.read_bytes()
header = struct.unpack_from("<8I", blob)
assert header[0] == 0xFEEDFACF and header[1] == 0x01000007
assert header[3] == 2 and header[6] & 1  # MH_EXECUTE and MH_NOUNDEFS
off = 32
cmdend = off + header[5]
assert cmdend <= len(blob)
segments = []
sections = {}
for _ in range(header[4]):
    assert off + 8 <= cmdend
    cmd, cmdsize = struct.unpack_from("<II", blob, off)
    assert 8 <= cmdsize <= cmdend - off
    assert cmd not in {0xc, 0xe, 0x80000018, 0x8000001f, 0x20, 0x80000023, 0x80000035}
    if cmd == 0x19:
        assert cmdsize >= 72
        n, va, vs, fo, fs, _, _, ns, _ = struct.unpack_from("<16sQQQQIIII", blob, off+8)
        name = n.rstrip(b"\0").decode()
        assert ns <= (cmdsize-72)//80 and fs <= vs and fo + fs <= len(blob)
        if name.startswith("__PRELINK"):
            assert fs == vs == 0
        segments.append((name, va, vs, fo, fs))
        for j in range(ns):
            sn, sg, addr, size, fileoff, align, _, _, flags, *_ = struct.unpack_from(
                "<16s16sQQIIIIIIII", blob, off+72+j*80)
            key = (name, sn.rstrip(b"\0").decode())
            assert sg.rstrip(b"\0").decode() == name
            assert key not in sections
            sections[key] = (addr, size, fileoff, align, flags, va, fs, fo)
    off += cmdsize
assert off == cmdend

def read_string(ptr):
    assert ptr != 0
    for name, va, vs, fo, fs in segments:
        if name == "__TEXT" and va <= ptr < va + fs:
            pos = fo + ptr - va
            end = blob.find(b"\0", pos, fo+fs)
            assert end >= pos
            return blob[pos:end]
    raise AssertionError(f"unmapped/nontext typed-site string pointer: {ptr:#x}")

def section_data(name):
    addr, size, fileoff, align, flags, va, fs, fo = sections["__DATA_CONST", name]
    assert size and align <= 12 and addr % (1 << align) == 0
    assert va <= addr and addr + size <= va + fs
    assert fileoff == fo + (addr-va) and fileoff+size <= len(blob)
    assert flags & 0xFF == 0  # S_REGULAR (file-backed)
    return addr, size, fileoff

# The final linker may strip the symbol names. The x86 Linux link retains
# their resolved pointer values in the GOT; all four boundaries must exist.
_, got_size, got_off = section_data("__got")
assert got_size % 8 == 0
got = set(struct.unpack_from(f"<{got_size//8}Q", blob, got_off))

if args.kalloc_object:
    for name, size in (("kalloc_type_view", 64), ("kalloc_type_var_view", 80)):
        dbg = subprocess.check_output(["llvm-dwarfdump", f"--name={name}",
                                       str(args.kalloc_object)], text=True)
        assert f'"{name}"' in dbg
        matches = re.findall(r"DW_AT_byte_size\s*\((0x[0-9a-fA-F]+)\)", dbg)
        assert matches and all(int(v, 16) == size for v in matches)
    undef = subprocess.check_output(["llvm-nm", "-u", str(args.kalloc_object)], text=True)
    for sec in ("__kalloc_type", "__kalloc_var"):
        for edge in ("start", "end"):
            assert f"section${edge}$__DATA_CONST${sec}" in undef

for name, stride, flag_off, size_off, sig_off, hdr_off in (
    ("__kalloc_type", 64, 40, 44, 32, None),
    ("__kalloc_var", 80, 72, 4, 64, 56),
):
    addr, size, fo = section_data(name)
    assert size % stride == 0 and {addr, addr+size} <= got
    counts = Counter()
    for rec in range(fo, fo+size, stride):
        u64 = lambda off: struct.unpack_from("<Q", blob, rec+off)[0]
        u32 = lambda off: struct.unpack_from("<I", blob, rec+off)[0]
        assert read_string(u64(16))  # nonempty allocation site name
        read_string(u64(sig_off))
        if hdr_off is not None:
            assert struct.unpack_from("<H", blob, rec)[0] == 1  # KT_V1
            if u64(hdr_off):
                read_string(u64(hdr_off))
        flags = u32(flag_off)
        assert flags & 0x60 == 0x60  # KT_CHANGED | KT_CHANGED2
        assert not flags & 0x8000   # no pre-marked KT_PROCESSED
        assert u32(size_off) > 0
        counts["vm" if flags & 0x10 else "data" if flags & 8 else "typed"] += 1
        counts["ptr_array"] += bool(flags & 0x80)
    assert counts["typed"] > 0
    print(f"{name}: {addr:#x}..{addr+size:#x}, {size//stride} x {stride} bytes; "
          f"typed={counts['typed']} data={counts['data']} vm={counts['vm']} "
          f"pointer-array={counts['ptr_array']}")
print("PASS: standalone Mach-O typed-allocation sections, linker bounds and record sanity")
