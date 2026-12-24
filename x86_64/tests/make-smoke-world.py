#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Wrap an original synthetic payload in public-format Mach-O.
No Apple code. The loader uses genuine bootstrap GDT/TSS/IDT storage and
converts the synthetic fake gate records, exactly as with a real image.
Only the first five HIB pages are file-backed; a private stack and a distinct
zero-filled alternate root at the end of HIB are also guest-owned.
"""
import argparse
from pathlib import Path
import struct

TEXT = 0xffffff8000200000
HIB = TEXT - 0x100000
ENTRY_OFFSET = 0x300
TRAP_OFFSET = 0xfe0
PAGE = 0x1000
HOOK_OFFSET = PAGE
DATA_VARS = 40
DATA_SIZE = DATA_VARS + 4 * 184
BOUNCE = TEXT + 2 * PAGE
GUARD = BOUNCE + PAGE
DESC_OFFSET = 2 * PAGE
DESC_SIZE = 5 * PAGE
ALT_ROOT = TEXT - PAGE


def descriptor_payload():
    desc = bytearray(DESC_SIZE)
    # Flat ring-0 long code and writable data, real hardware encodings.
    # The loader alone initializes the 16-byte TSS descriptor at slot 0x40.
    struct.pack_into('<Q', desc, 0x08, 0x00af9a000000ffff)
    struct.pack_into('<Q', desc, 0x10, 0x00cf92000000ffff)
    # x86_64 TSS is 104 bytes. The I/O bitmap is beyond its inclusive limit.
    struct.pack_into('<H', desc, PAGE + 102, 0xfff)
    # Apple fake_descriptor64 record (public layout), not a ready-made IDT
    # descriptor. All 32 early vectors use the real synthetic trap target.
    for vector in range(32):
        struct.pack_into('<QII', desc, 2*PAGE + 16*vector,
                         TEXT + TRAP_OFFSET, (0x8e << 24) | 8, 0)
    return bytes(desc)


def generate(payload):
    if len(payload) != PAGE - ENTRY_OFFSET + DATA_SIZE or payload[PAGE-ENTRY_OFFSET:PAGE-ENTRY_OFFSET+DATA_VARS] != bytes(DATA_VARS):
        raise ValueError("unexpected payload size or symbol layout")
    if payload[TRAP_OFFSET-ENTRY_OFFSET:TRAP_OFFSET-ENTRY_OFFSET+4] != bytes.fromhex('faf4ebfd'):
        raise ValueError("invalid synthetic trap target")
    strings = bytearray(b'\0')
    symbols = bytearray()
    # n_sect values follow the command order, including HIB zero-fill section.
    entries = (
        ('_master_gdt', HIB, 1), ('_master_ktss64', HIB+PAGE, 1),
        ('_master_boot_idt64', HIB+2*PAGE, 1), ('_master_idt64', HIB+3*PAGE, 1),
        ('_master_ldt', HIB+4*PAGE, 1), ('_linux64_smoke_alt_root', ALT_ROOT, 2),
        ('_vstart', TEXT+ENTRY_OFFSET, 3), ('_vstart_trap_handler', TEXT+TRAP_OFFSET, 3),
        ('_linux64_hook', TEXT+HOOK_OFFSET, 4), ('_linux64_slide', TEXT+HOOK_OFFSET+8, 4),
        ('_linux64_rng_bounce', BOUNCE, 5),
    )
    for name, addr, section in entries:
        symbols += struct.pack('<IBBHQ', len(strings), 0x0f, section, 0, addr)
        strings += name.encode('ascii') + b'\0'
    segfmt = '<II16sQQQQIIII'
    sectfmt = '<16s16sQQIIIIIIII'
    hib = struct.pack(segfmt, 0x19, 72+2*80, b'__HIB', HIB, TEXT-HIB,
                      DESC_OFFSET, DESC_SIZE, 3, 3, 2, 0)
    descsect = struct.pack(sectfmt, b'__desc', b'__HIB', HIB, DESC_SIZE,
                           DESC_OFFSET, 12, 0, 0, 0, 0, 0, 0)
    rootsect = struct.pack(sectfmt, b'__altroot', b'__HIB', ALT_ROOT, PAGE,
                           0, 12, 0, 0, 1, 0, 0, 0)
    text = struct.pack(segfmt, 0x19, 72+80, b'__TEXT', TEXT, PAGE,
                       0, PAGE, 5, 5, 1, 0)
    sect = struct.pack(sectfmt, b'__smoke', b'__TEXT',
                       TEXT+ENTRY_OFFSET, PAGE-ENTRY_OFFSET, ENTRY_OFFSET, 4,
                       0, 0, 0x80000400, 0, 0, 0)
    data = struct.pack(segfmt, 0x19, 72+3*80, b'__DATA', TEXT+PAGE, 3*PAGE,
                       PAGE, DATA_SIZE, 3, 3, 3, 0)
    dsect = struct.pack(sectfmt, b'__data', b'__DATA',
                        TEXT+PAGE, DATA_SIZE, PAGE, 3, 0, 0, 0, 0, 0, 0)
    # Dedicated registered guest reply page, followed by a separate
    # owned guard page. Neither is backed by extra file bytes.
    bounce = struct.pack(sectfmt, b'__linux64rng', b'__DATA', BOUNCE, PAGE,
                         0, 12, 0, 0, 1, 0, 0, 0)
    guard = struct.pack(sectfmt, b'__rngguard', b'__DATA', GUARD, PAGE,
                        0, 12, 0, 0, 1, 0, 0, 0)
    symoff = DESC_OFFSET + DESC_SIZE
    sym = struct.pack('<IIIIII', 2, 24, symoff, len(entries), symoff+len(symbols), len(strings))
    commands = hib + descsect + rootsect + text + sect + data + dsect + bounce + guard + sym
    header = struct.pack('<IIIIIIII', 0xfeedfacf, 0x01000007, 3, 2, 4,
                         len(commands), 1, 0)
    assert len(header) + len(commands) < ENTRY_OFFSET
    out = bytearray(symoff)
    out[:len(header+commands)] = header+commands
    out[ENTRY_OFFSET:ENTRY_OFFSET+len(payload)] = payload
    out[DESC_OFFSET:symoff] = descriptor_payload()
    return bytes(out+symbols+strings)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('payload', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    args.output.write_bytes(generate(args.payload.read_bytes()))


if __name__ == '__main__':
    main()
