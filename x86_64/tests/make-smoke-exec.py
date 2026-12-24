#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original, deterministic DEVELOPMENT-only x86_64 Mach-O root fixture.

No SDK objects, Apple executable, external image, libraries or dyld.  The
native x86_64 loader accepts static LC_UNIXTHREAD executables.  The only
instructions request the ordinary getpid syscall, then wait.  Do not execute
this file on the host. A real user-return experiment needs a separate reviewed
guest task/IRQ ownership gate; the current stage test stops before exec.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

PAGE = 4096
BYTES = 65536
TEXT = 0x100000000
TEXT_BYTES = 2 * PAGE
ENTRY = TEXT + PAGE
SYSCALL_RIP = ENTRY + 5
RETURN_RIP = ENTRY + 7
# mov eax, SYSCALL_CONSTRUCT_UNIX(SYS_getpid); syscall; nop; jmp self.
# No exit (PID 1), no memory or external resource modification.
CODE = bytes.fromhex('b8 14 00 00 02 0f 05 90 eb fe')
IDENT = b'org.xnulinux.smoke.exec\0'
CD_VERSION = 0x20400  # standard exec segment CodeDirectory fields
CD_HEADER = 88
CD_HASH_SIZE = 32
CD_HASH_TYPE = 2  # SHA-256
CD_HASH_OFFSET = (CD_HEADER + len(IDENT) + 3) & ~3
CD_LENGTH = CD_HASH_OFFSET + (TEXT_BYTES // PAGE) * CD_HASH_SIZE
SIGNATURE_BYTES = 20 + CD_LENGTH  # SuperBlob header and one slot index


def segment(name, vmaddr, vmsize, fileoff, filesize, prot, sections=b''):
    assert len(sections) % 80 == 0
    return struct.pack('<II16sQQQQIIII', 0x19, 72 + len(sections), name,
                       vmaddr, vmsize, fileoff, filesize, prot, prot,
                       len(sections) // 80, 0) + sections


def signature(text):
    """Standard ad-hoc (not Apple/platform/trust-cache) CodeDirectory."""
    assert len(text) == TEXT_BYTES
    cd = struct.pack('>9I4BI', 0xfade0c02, CD_LENGTH, CD_VERSION, 2,
                     CD_HASH_OFFSET, CD_HEADER, 0, TEXT_BYTES // PAGE,
                     TEXT_BYTES, CD_HASH_SIZE, CD_HASH_TYPE, 0, 12, 0)
    # scatterOffset, teamOffset, spare3, codeLimit64, execSegBase,
    # execSegLimit and execSegFlags (MAIN_BINARY only).
    cd += struct.pack('>IIIQQQQ', 0, 0, 0, 0, 0, TEXT_BYTES, 1)
    assert len(cd) == CD_HEADER
    cd += IDENT + bytes(CD_HASH_OFFSET - CD_HEADER - len(IDENT))
    for offset in range(0, TEXT_BYTES, PAGE):
        cd += hashlib.sha256(text[offset:offset+PAGE]).digest()
    assert len(cd) == CD_LENGTH
    return struct.pack('>5I', 0xfade0cc0, SIGNATURE_BYTES, 1, 0, 20) + cd


def generate():
    image = bytearray(BYTES)
    text_section = struct.pack('<16s16sQQIIIIIIII', b'__text', b'__TEXT',
                               ENTRY, len(CODE), PAGE, 4, 0, 0, 0x80000400, 0, 0, 0)
    # x86_THREAD_STATE64 count42 (21 u64 slots). Native thread_userstack
    # chooses its normal default when RSP=0; native setstate applies user
    # selector and RFLAGS policy. Never enter ring 3 directly from FKI.
    regs = [0] * 21
    regs[16] = ENTRY
    regs[17] = 0x202
    regs[18] = 0x2b
    thread = struct.pack('<4I21Q', 5, 184, 4, 42, *regs)
    commands = (
        segment(b'__PAGEZERO', 0, TEXT, 0, 0, 0),
        segment(b'__TEXT', TEXT, TEXT_BYTES, 0, TEXT_BYTES, 5, text_section),
        segment(b'__LINKEDIT', TEXT + TEXT_BYTES, PAGE, TEXT_BYTES, PAGE, 1),
        thread,
        # LC_BUILD_VERSION: MACOS, minos/sdk 26.0, no tool records.
        struct.pack('<6I', 0x32, 24, 1, 0x1a0000, 0x1a0000, 0),
        struct.pack('<4I', 0x1d, 16, TEXT_BYTES, SIGNATURE_BYTES),
    )
    load_commands = b''.join(commands)
    # MH_NOUNDEFS; no MH_DYLDLINK/MH_PIE or dynamic loader.
    header = struct.pack('<8I', 0xfeedfacf, 0x01000007, 3, 2,
                         len(commands), len(load_commands), 1, 0)
    assert len(header) + len(load_commands) < PAGE
    image[:len(header + load_commands)] = header + load_commands
    image[PAGE:PAGE+len(CODE)] = CODE
    sig = signature(bytes(image[:TEXT_BYTES]))
    assert len(sig) == SIGNATURE_BYTES < PAGE
    image[TEXT_BYTES:TEXT_BYTES+len(sig)] = sig
    # Remaining archive capacity is deterministic zero; never execute it.
    return bytes(image)


def manifest():
    image = generate()
    return {'version': 1, 'bytes': BYTES,
            'sha256': hashlib.sha256(image).hexdigest(),
            'entry': ENTRY, 'syscall_rip': SYSCALL_RIP, 'return_rip': RETURN_RIP,
            'entry_bytes': CODE.hex(), 'code_signature_offset': TEXT_BYTES,
            'code_signature_bytes': SIGNATURE_BYTES,
            'syscall_number': 0x02000014, 'expected_result': 1}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('output', type=Path, help='fresh locally generated test fixture')
    p.add_argument('--manifest', type=Path)
    ns = p.parse_args()
    # Refuse to overwrite an existing file, including an unrelated user's
    # path. Normal harness generates entirely in memory in a private dir.
    with ns.output.open('xb') as f:
        f.write(generate())
    if ns.manifest:
        with ns.manifest.open('x') as f:
            json.dump(manifest(), f, indent=2, sort_keys=True)
            f.write('\n')


if __name__ == '__main__':
    main()
