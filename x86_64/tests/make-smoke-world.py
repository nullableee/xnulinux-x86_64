#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Put the original smoke-world payload into a tiny, public-format Mach-O.
No system image or Apple code. XNU's parser requires a nonzero __HIB->__TEXT
delta, so the zero-filled synthetic __HIB is one MiB preceding __TEXT.
"""
import argparse
from pathlib import Path
import struct

TEXT = 0xffffff8000200000
HIB = TEXT - 0x100000
ENTRY_OFFSET = 0x200
HOOK_OFFSET = ENTRY_OFFSET + 0x600
PAGE = 0x1000

def generate(payload):
    if len(payload) != 0x610 or payload[0x600:] != bytes(16):
        raise ValueError("unexpected payload size or symbol layout")
    strings = bytearray(b'\0')
    symbols = bytearray()
    for name, addr in (('_vstart', TEXT + ENTRY_OFFSET),
                       ('_linux64_hook', TEXT + HOOK_OFFSET),
                       ('_linux64_slide', TEXT + HOOK_OFFSET + 8)):
        symbols += struct.pack('<IBBHQ', len(strings), 0x0f, 1, 0, addr)
        strings += name.encode('ascii') + b'\0'
    segfmt = '<II16sQQQQIIII'
    hib = struct.pack(segfmt, 0x19, 72, b'__HIB', HIB, TEXT-HIB,
                      0, 0, 3, 3, 0, 0)
    text = struct.pack(segfmt, 0x19, 72+80, b'__TEXT', TEXT, PAGE,
                       0, PAGE, 7, 7, 1, 0)
    sect = struct.pack('<16s16sQQIIIIIIII', b'__smoke', b'__TEXT',
                       TEXT+ENTRY_OFFSET, len(payload), ENTRY_OFFSET, 4,
                       0, 0, 0, 0, 0, 0)
    sym = struct.pack('<IIIIII', 2, 24, PAGE, 3, PAGE+len(symbols), len(strings))
    commands = hib + text + sect + sym
    header = struct.pack('<IIIIIIII', 0xfeedfacf, 0x01000007, 3, 2, 3,
                         len(commands), 1, 0)
    assert len(header) + len(commands) < ENTRY_OFFSET
    out = bytearray(PAGE)
    out[:len(header+commands)] = header+commands
    out[ENTRY_OFFSET:ENTRY_OFFSET+len(payload)] = payload
    return bytes(out+symbols+strings)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('payload', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    args.output.write_bytes(generate(args.payload.read_bytes()))

if __name__ == '__main__':
    main()
