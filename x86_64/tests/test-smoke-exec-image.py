#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent validation of the generated original synthetic MOCKFS medium.
Analyze bytes only: independent concrete Mach-O and CodeDirectory layout,
whole-image pin, real SHA-256 slots and adversarial mutations. No execution,
Apple executable, external image, trust-cache or kernel-loader claim.
"""
import hashlib
from pathlib import Path
import runpy
import re
import struct

base = Path(__file__).resolve().parents[1]
mod = runpy.run_path(str(base / "tests/make-smoke-exec.py"))
image = mod["generate"]()
manifest = mod["manifest"]()
# Deliberately independent of generator constants and helper functions.
EXPECTED_SHA = '83c8a0099ee4d4268161e968dfe0c73e70187b72fb8b486fd4ea623b5685c82c'
PAGE, TOTAL = 4096, 65536
TEXT, RIP = 0x100000000, 0x100001000


def require(ok, why):
    if not ok:
        raise ValueError(why)


def unpack(fmt, data, at):
    need = struct.calcsize(fmt)
    require(0 <= at <= len(data) and need <= len(data) - at, 'truncated structure')
    return struct.unpack_from(fmt, data, at)


def validate(data, *, pin=True):
    require(len(data) == TOTAL, 'exact 64KiB medium')
    # First parse structure, then authenticate entire medium. This parser is
    # deliberately a strict known original artifact schema, not a Mach-O
    # loader and not an acceptance rule for general executable images.
    magic, cpu, subtype, typ, ncmds, sz, flags, reserved = unpack('<8I', data, 0)
    require((magic,cpu,subtype,typ,ncmds,flags,reserved) == (0xfeedfacf,0x1000007,3,2,6,1,0), 'known static x86_64 executable')
    require(32 <= 32 + sz <= PAGE, 'load commands fit first page')
    off, end = 32, 32 + sz
    expected = [0x19,0x19,0x19,5,0x32,0x1d]
    segments = []
    for i, wanted in enumerate(expected):
        cmd, size = unpack('<II',data,off)
        require(cmd == wanted and size >= 8 and size % 8 == 0 and size <= end-off, 'bounded ordered load command')
        if cmd == 0x19:
            require(size >= 72, 'segment header')
            name, va, vs, fo, fs, maximum, initial, nsects, segflags = unpack('<16sQQQQIIII',data,off+8)
            name = name.rstrip(b'\0')
            require(size == 72+nsects*80 and not segflags, 'segment/section geometry')
            require(va%PAGE == vs%PAGE == fo%PAGE == fs%PAGE == 0 and fo <= TOTAL and fs <= TOTAL-fo and fs <= vs, 'aligned file/VM span')
            require(va <= 0x7fffffffffff and vs <= 0x800000000000-va, 'bounded user VA')
            require(initial == maximum and (initial & 6) != 6, 'no W+X or broadenable permissions')
            exact = [(b'__PAGEZERO',0,TEXT,0,0,0,0), (b'__TEXT',TEXT,8192,0,8192,5,1), (b'__LINKEDIT',TEXT+8192,PAGE,8192,PAGE,1,0)][i]
            require((name,va,vs,fo,fs,initial,nsects)==exact,'known PAGEZERO/RX TEXT/R-only LINKEDIT spans')
            if nsects:
                sn, sg, addr, length, fileoff, align, reloff, nreloc, sf, r1, r2, r3 = unpack('<16s16sQQIIIIIIII',data,off+72)
                require((sn.rstrip(b'\0'),sg.rstrip(b'\0'),addr,length,fileoff,align,reloff,nreloc,sf,r1,r2,r3)==
                    (b'__text',b'__TEXT',RIP,10,PAGE,4,0,0,0x80000400,0,0,0),'sole original text section')
                require(va <= addr < va+vs and length <= va+vs-addr and fo <= fileoff < fo+fs and length <= fo+fs-fileoff,'section containment')
            segments.append((va,vs,fo,fs))
        elif cmd == 5:
            require(size==184 and unpack('<II',data,off+8)==(4,42),'LC_UNIXTHREAD x86_THREAD_STATE64')
            regs=unpack('<21Q',data,off+16)
            require(regs==(0,)*16+(RIP,0x202,0x2b,0,0),'only original safe user entry/flags/selectors, default stack')
        elif cmd == 0x32:
            require(size==24 and unpack('<4I',data,off+8)==(1,0x1a0000,0x1a0000,0),'native macOS platform, no tooling records')
        else:
            require(size==16,'signature command size')
            sig, sigsize=unpack('<II',data,off+8)
            require(sig==8192 and sigsize==196 and sigsize<=PAGE and sig+sigsize<=TOTAL,'signature in R-only LINKEDIT')
        off+=size
    require(off==end,'exact command count/length')
    for a,b in zip(segments,segments[1:]):
        require(a[0]+a[1]<=b[0] and a[2]+a[3]<=b[2],'nonoverlapping ordered segments')
    code=bytes.fromhex('b8 14 00 00 02 0f 05 90 eb fe')
    require(data[PAGE:PAGE+len(code)]==code,'original getpid+loop code, not an external executable')
    require(not any(data[end:PAGE]) and not any(data[PAGE+len(code):8192]),'deterministic text padding')
    require(unpack('>5I',data,sig)==(0xfade0cc0,sigsize,1,0,20),'one embedded CodeDirectory only; no CMS/entitlements/trust claims')
    cd=sig+20
    expected_cd=(0xfade0c02,176,0x20400,2,112,88,0,2,8192,32,2,0,12,0)
    require(unpack('>9I4BI',data,cd)==expected_cd,'ad-hoc/SHA256 two native page slots')
    require(unpack('>IIIQQQQ',data,cd+44)==(0,0,0,0,0,8192,1),'no team, scatter, extra code limit or platform/privileged exec flags')
    ident=b'org.xnulinux.smoke.exec\0'
    require(data[cd+88:cd+112]==ident+bytes(24-len(ident)),'known identifier')
    for page in range(2):
        digest=hashlib.sha256(data[page*PAGE:(page+1)*PAGE]).digest()
        require(data[cd+112+32*page:cd+144+32*page]==digest,'real SHA256 CodeDirectory slot')
    require(not any(data[sig+sigsize:]),'deterministic unused capacity')
    sha=hashlib.sha256(data).hexdigest()
    require(not pin or sha==EXPECTED_SHA,'whole-media pin matches')
    return sha


assert isinstance(image,bytes) and image==mod['generate']()
assert validate(image)==EXPECTED_SHA
pin_header=(base/"fki-ko/fki_smoke_exec.h").read_text()
source_pin=pin_header.split("fki_smoke_exec_sha256[32]",1)[1].split("}",1)[0]
assert bytes(int(x,16) for x in re.findall(r"0x([0-9a-f]{2})\b",source_pin)).hex()==EXPECTED_SHA
assert manifest=={'version':1,'bytes':TOTAL,'sha256':EXPECTED_SHA,'entry':RIP,
    'syscall_rip':RIP+5,'return_rip':RIP+7,'entry_bytes':'b8140000020f0590ebfe',
    'code_signature_offset':8192,'code_signature_bytes':196,'syscall_number':0x02000014,'expected_result':1}


def malformed(data, *, pin=True):
    try:
        validate(data,pin=pin)
    except ValueError:
        return
    raise AssertionError('malformed/noncanonical image accepted')


def mutate(off,value):
    bad=bytearray(image)
    bad[off:off+len(value)]=value
    return bad


malformed(image[:-1]); malformed(image+b'\0')
malformed(bytes((n*37+(n>>9)*11+0x5a)&255 for n in range(TOTAL)))
# First-page fields and load commands. Even recomputed page digests do not
# turn these into allowed original-case images. The source protocol gates
# all bytes by the whole-image digest, not only a structural inspection.
for byte in (0,4,8,12,16,20,24,28,32,36,32+24,104+24,104+64,104+60,104+72,104+72+32,104+72+48,104+72+56,
             256+24,256+64,328,328+4,328+8,328+12,328+16+16*8,328+16+17*8,328+16+18*8,512,512+8,536,536+8,536+12,
             4096,4096+5,4096+7,4106):
    bad=mutate(byte,bytes([image[byte]^0x80]))
    for page in range(2):
        bad[8192+20+112+32*page:8192+20+144+32*page]=hashlib.sha256(bad[page*PAGE:(page+1)*PAGE]).digest()
    malformed(bad,pin=False)
# Independent signature slot/header/index/identifier/permission mutation,
# untrusted signature substitutes and whole-medium padding corruption.
for byte in (8192,8196,8200,8204,8208,8212,8216,8220,8224,8228,8232,8236,8240,8244,8248,8249,8250,8251,8252,
             8256,8260,8264,8268,8276,8284,8292,8300,8310,8323,8324,8355,8356,8387,8388,65535):
    malformed(mutate(byte,bytes([image[byte]^1])),pin=False)
# Byte-by-byte mutation of the entire bounded header, original code,
# complete signature, final sector, plus a page from every remaining block.
for offset in list(range(552))+list(range(4096,4106))+list(range(8192,8388))+list(range(65024,65536))+list(range(12288,65024,4096)):
    malformed(mutate(offset,bytes([image[offset]^1])))

print('PASS: independent original static x86_64 Mach-O geometry, exact entry and real ad-hoc SHA-256 CodeDirectory/page hashes, whole-media pin and malformed image rejection')
