#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Direct native GPT/ext2 transport evidence; neither mounting nor execution.

The DEVELOPMENT-only probe copies six actual buffer-cache sectors into a
fixed witness, records native DKIOC and EOF results, closes the vnode, and
calls a fail-stop completion function. GDB observes only these exact
symbols; Python independently validates the prepared original fixture and
compares every witnessed sector against it. No arbitrary disk is accepted.
"""

import hashlib
import os
import stat
import re
import struct
import zlib

SYMBOL = '_mdev_storage_probe_complete'
GUARDS = ('_vfs_mountroot', '_bsdinit_task', '_load_init_program')
PREFIX = '_linux64_smoke_storage_'
FIXTURE_BYTES = 4 * 1024 * 1024
FIXTURE_SHA256 = '815bdc7685cd4abf1bf06a702e20cbcaab4c694588b83a5c2ebd0ad53038f2a2'
FILE = 'lib/firmware/xnulinux-smoke-storage-transport.bin'
MARKER = 'xnulinux-smoke-storage-transport'
BEGIN = 'XNUSMOKE:REAL_STORAGE_FIXTURE_BEGIN'
LBAS = (0, 1, 2, 2050, 2051, 8191)
SECTOR = 512
DATA_BYTES = len(LBAS) * SECTOR
BASE = 0xffffff8000000000
END = BASE + (1 << 32)
FIELDS = tuple((n.upper(), PREFIX + n, w) for n, w in (
    ('verified', 4), ('dev', 4), ('md0', 4), ('bytes', 8), ('block_size', 4),
    ('block_count', 8), ('writable', 4), ('checks', 4), ('eof_resid', 4))) + (
    ('ROOTVNODE', '_rootvnode', 8), ('ROOTVP', '_rootvp', 8), ('INITPROC', '_initproc', 8))


def require(ok, why):
    if not ok:
        raise RuntimeError(why)


def module_sha(path):
    # The runner has already checked the module inputs. Bound the exact open
    # descriptor independently, too, including a replaced path/FIFO/device.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        before = os.fstat(f.fileno())
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= 64*1024*1024,
                'storage module is not a bounded regular file')
        digest = hashlib.sha256(); remaining = before.st_size
        while remaining:
            data = f.read(min(remaining, 1024*1024))
            require(data, 'truncated storage module')
            digest.update(data); remaining -= len(data)
        require(not f.read(1), 'storage module grew while hashing')
        after = os.fstat(f.fileno())
        fields = ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns')
        require(all(getattr(before,k)==getattr(after,k) for k in fields), 'storage module changed while hashing')
    return digest.hexdigest()


def reference_hashes(data):
    require(len(data) == FIXTURE_BYTES and hashlib.sha256(data).hexdigest() == FIXTURE_SHA256,
            'unrecognized original storage transport image')
    return [hashlib.sha256(data[lba * SECTOR:(lba + 1) * SECTOR]).hexdigest() for lba in LBAS]


def layout(symbols, resolve):
    fields = tuple((n, resolve(symbols, s), w) for n, s, w in FIELDS)
    target = resolve(symbols, SYMBOL, True)
    guards = tuple(resolve(symbols, name, True) for name in GUARDS)
    result = {'fields': fields, 'sectors': resolve(symbols, PREFIX + 'sectors'),
              'target': target, 'guards': guards}
    validate_layout(result)
    return result


def validate_layout(config):
    fields = config['fields']
    require([(n, w) for n, _, w in fields] == [(n, w) for n, _, w in FIELDS],
            'invalid storage witness field list')
    require(type(config['sectors']) is int and config['sectors'] % 8 == 0,
            'unaligned storage payload witness')
    spans = sorted([(a, w) for _, a, w in fields] + [(config['sectors'], DATA_BYTES)])
    require(all(type(a) is int and BASE <= a <= END - w and a % min(w, 8) == 0 for a, w in spans) and
            all(a + w <= b for (a, w), (b, _) in zip(spans, spans[1:])),
            'out-of-bounds or overlapping storage observations')
    targets = (config['target'], *config['guards'])
    require(len(targets) == 4 and len(set(targets)) == 4 and
            all(type(a) is int and BASE <= a < END for a in targets) and
            all(not (d <= a < d+w) for a in targets for d, w in spans),
            'invalid storage completion or guard addresses')
    require(sum(w for _, w in spans) <= 4096, 'storage observation exceeds 4096-byte budget')
    return sum(w for _, w in spans)


def kernel_sections(f):
    raw = f.read(32)
    require(len(raw) == 32, 'short hosted Mach-O header')
    magic, cpu, _, kind, count, size, _, _ = struct.unpack('<8I', raw)
    require((magic, cpu, kind) == (0xfeedfacf, 0x01000007, 2) and
            0 < count <= 4096 and 8*count <= size <= 1024*1024 and size % 8 == 0,
            'unexpected hosted x86_64 Mach-O layout')
    commands = f.read(size)
    require(len(commands) == size, 'short hosted Mach-O load commands')
    off, sections = 0, []
    for _ in range(count):
        require(off <= size - 8, 'truncated Mach-O command')
        kind, length = struct.unpack_from('<II', commands, off)
        require(8 <= length <= size-off and length % 8 == 0, 'malformed Mach-O command')
        if kind == 0x19:
            require(length >= 72, 'short Mach-O segment')
            _, _, seg, start, span, _, _, maxprot, initprot, nsects, _ = struct.unpack_from('<II16sQQQQIIII', commands, off)
            require(length == 72+nsects*80 and len(sections)+nsects <= 4096 and start+span <= (1 << 64),
                    'malformed Mach-O section table')
            for i in range(nsects):
                name, sseg, address, width, *_ = struct.unpack_from('<16s16sQQIIIIIIII', commands, off+72+i*80)
                require(seg == sseg and start <= address <= start+span and width <= start+span-address,
                        'Mach-O section lies outside segment')
                sections.append((seg.rstrip(b'\0'), name.rstrip(b'\0'), address, width, maxprot, initprot))
        off += length
    require(off == size, 'extra Mach-O command bytes')
    return sections


def verify_sections(sections, config):
    validate_layout(config)
    def one(addr, width):
        matches = [s for s in sections if s[2] <= addr and addr + width <= s[2] + s[3]]
        require(len(matches) == 1, 'storage observation is not in exactly one Mach-O section')
        return matches[0]
    for addr, width in [(a, w) for _, a, w in config['fields']] + [(config['sectors'], DATA_BYTES)]:
        seg, name, _, _, maxprot, initprot = one(addr, width)
        require(seg == b'__DATA' and name in (b'__data', b'__common', b'__bss') and
                maxprot == initprot == 3, 'storage witness is not writable non-executable data')
    for addr in (config['target'], *config['guards']):
        seg, name, _, _, maxprot, initprot = one(addr, 1)
        require((seg, name, maxprot, initprot) == (b'__TEXT', b'__text', 5, 5),
                'storage breakpoint is not executable non-writable text')


def verify_kernel(path, config):
    with path.open('rb') as f:
        verify_sections(kernel_sections(f), config)


def observations(config):
    validate_layout(config)
    lines = ['  if $cs != 8 || ($eflags & 0x200) != 0', '    set $xnustage_ok = 0', '  end']
    for name, addr, width in config['fields']:
        fmt, ctype = ('%08x', 'unsigned int') if width == 4 else ('%016llx', 'unsigned long long')
        lines.append(f'  printf "XNUSTAGE:STORAGE_{name} 0x{fmt}\\n", *({ctype}*)0x{addr:x}')
    for i in range(len(LBAS)):
        for j in range(SECTOR // 8):
            addr = config['sectors'] + i*SECTOR + j*8
            lines.append(f'  printf "XNUSTAGE:STORAGE_SECTOR_{i}_{j} 0x%016llx\\n", *(unsigned long long*)0x{addr:x}')
    return lines


def validate_sectors(sectors):
    mbr, primary, entry, ext0, ext1, backup = sectors
    require(mbr[:446] == bytes(446) and mbr[450] == 0xee and mbr[510:512] == b'\x55\xaa' and
            struct.unpack_from('<II', mbr, 454) == (1, 8191), 'invalid protective MBR witness')
    headers = []
    for header, where, other, table in ((primary,1,8191,2), (backup,8191,1,8159)):
        sig, rev, hlen, checksum, reserved, current, alternate, first, last, guid, entries, n, esize, crc = struct.unpack_from('<8sIIIIQQQQ16sQIII', header)
        check = bytearray(header[:92]); check[16:20] = bytes(4)
        require((sig, rev, hlen, reserved, current, alternate, first, last, entries, n, esize) ==
                (b'EFI PART', 0x10000, 92, 0, where, other, 34, 8158, table, 128, 128) and
                checksum == zlib.crc32(check), 'invalid GPT header witness')
        headers.append((guid, crc))
    require(headers[0] == headers[1] and headers[0][0] != bytes(16), 'primary/backup GPT disagreement')
    require(entry[:16] == bytes.fromhex('af3dc60f838472478e793d69d8477de4') and
            entry[16:32] != bytes(16) and struct.unpack_from('<QQQ', entry, 32) == (2048,6143,0),
            'unexpected GPT partition entry witness')
    superblock = ext0 + ext1
    require(struct.unpack_from('<H', superblock, 56)[0] == 0xef53 and
            struct.unpack_from('<I', superblock, 4)[0] == 2048 and
            struct.unpack_from('<I', superblock, 24)[0] == 0 and
            superblock[120:136].rstrip(b'\0') == b'XNU_TRANSPORT', 'invalid ext2 superblock witness')


def prove(serial, debugger, qmp, addr, expected_hashes, observer, disk_upcall, failures, markers):
    require(isinstance(expected_hashes, list) and len(expected_hashes) == len(LBAS) and
            all(isinstance(s, str) and re.fullmatch(r'[0-9a-f]{64}', s) for s in expected_hashes),
            'missing authenticated fixture sector references')
    lines = serial.splitlines()
    require(not any(failures.search(line) or re.search(r'\bdropped=[1-9][0-9]*\s*$', line) or
                    re.search(r'(?i)load_init_program:|Process 1 exec of|first user entry at|\bupcall(?:#[0-9]+|:) call=9100(?:\s|$)', line)
                    for line in lines), 'guest failure, late execution or dropped storage trace')
    begin = [i for i, line in enumerate(lines) if line == BEGIN]
    require(len(begin) == 1 and not any(line in ('XNUSMOKE:REAL_DISK_FIXTURE_BEGIN', 'XNUSMOKE:REAL_EXEC_FIXTURE_BEGIN') for line in lines),
            'missing/duplicate or conflicting storage fixture marker')
    calls = []
    for i, line in enumerate(lines):
        if line.startswith('[') and re.search(r'\bupcall: call=99[45](?:\s|$)', line):
            match = disk_upcall.fullmatch(line)
            require(match is not None, 'malformed synchronous host storage trace')
            calls.append((i, int(match[1]), int(match[2],16), int(match[3],16)))
    wanted = [(995,8,0)] + [(994,lba*SECTOR,SECTOR) for lba in LBAS]
    require([call[1:] for call in calls] == wanted and begin[0] < calls[0][0],
            'incorrect ordered native storage reads (including unexpected EOF host I/O)')
    require([line.strip() for line in debugger.splitlines() if line.strip() in markers] == ['XNUSTAGE:BREAKPOINT_REACHED'],
            'missing or conflicting exact completion breakpoint verdict')
    observed = {name: observer(debugger, 'XNUSTAGE:STORAGE_'+name, width*2) for name, _, width in FIELDS}
    dev = observed['DEV']
    require(dev == observed['MD0'] and 0 < dev >> 24 < 255 and dev & 0xffffff == 0 and
            observed['VERIFIED'] == 1 and observed['CHECKS'] == 0x7f and
            observed['BYTES'] == FIXTURE_BYTES and observed['BLOCK_SIZE'] == 512 and
            observed['BLOCK_COUNT'] == 8192 and observed['WRITABLE'] == 0 and
            observed['EOF_RESID'] == 512 and not any(observed[k] for k in ('ROOTVNODE','ROOTVP','INITPROC')),
            'native md0 geometry, EOF, cleanup or pre-mount witness not established')
    sectors = [b''.join(struct.pack('<Q', observer(debugger, f'XNUSTAGE:STORAGE_SECTOR_{i}_{j}', 16))
                        for j in range(SECTOR//8)) for i in range(len(LBAS))]
    actual = [hashlib.sha256(sector).hexdigest() for sector in sectors]
    require(actual == expected_hashes, 'guest sector bytes differ from authenticated original fixture')
    validate_sectors(sectors)
    cpus = re.findall(r'^CPU#([0-9]+)\s*$', qmp, re.M)
    rip = re.findall(r'^RIP=([0-9a-fA-F]{16}) RFL=([0-9a-fA-F]{8}) .*?\bCPL=([0-9]+)\b', qmp, re.M)
    cs = re.findall(r'^CS =([0-9a-fA-F]{4}) ', qmp, re.M)
    ss = re.findall(r'^SS =([0-9a-fA-F]{4}) ', qmp, re.M)
    require(cpus == ['0'] and len(rip) == 1 and cs == ['0008'] and ss == ['0010'] and
            int(rip[0][0],16) == addr and not (int(rip[0][1],16) & 0x200) and rip[0][2] == '0',
            'QMP actual completion RIP/BSP/CPL/selector/IF mismatch')
    return {'native_md0': True, 'geometry': {'bytes': FIXTURE_BYTES, 'block_size': 512, 'block_count': 8192, 'writable': False},
            'device': dev, 'eof_residual': 512, 'native_close_verified': True,
            'sector_lbas': list(LBAS), 'sector_sha256': actual, 'compared_bytes': DATA_BYTES,
            'host_reads': [{'offset': a, 'length': b} for _, _, a, b in calls[1:]],
            'stop': SYMBOL, 'stop_address': hex(addr), 'hardware_cpl': 0, 'hardware_if': 0,
            'before_mount': True, 'user_executed': False}
