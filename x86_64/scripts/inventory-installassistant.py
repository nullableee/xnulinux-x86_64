#!/usr/bin/env python3
"""Read bounded metadata from an InstallAssistant XAR -> UDIF -> HFS+ -> OTA ZIP.

No mounts, extraction, network or execution. This inventory does not verify
signatures or the integrity of payloads. Unsupported layouts fail explicitly.
"""
import argparse
import bisect
import io
import json
import os
import plistlib
import struct
import sys
import xml.etree.ElementTree as ET
import zipfile
import zlib

MIB = 1024 * 1024
MAX_READ = 4 * MIB
MAX_BUDGET = 12 * MIB
MAX_NODES = 128
OTA = 'com_apple_MobileAsset_MacSoftwareUpdate'
BOOT_KC = 'AssetData/boot/System/Library/KernelCollections/BootKernelExtensions.kc'


class Invalid(ValueError):
    """Unsupported layout or a failed size/structure check."""


def check(ok, message):
    if not ok:
        raise Invalid(message)


def in_bounds(pos, size, total):
    return pos >= 0 and size >= 0 and pos <= total and size <= total - pos


def unpack(fmt, buf, pos):
    size = struct.calcsize(fmt)
    check(in_bounds(pos, size, len(buf)), 'truncated structure')
    return struct.unpack_from(fmt, buf, pos)


def u16(buf, pos):
    return unpack('>H', buf, pos)[0]


def u32(buf, pos):
    return unpack('>I', buf, pos)[0]


def u64(buf, pos):
    return unpack('>Q', buf, pos)[0]


class Reader:
    def __init__(self, source, size, budget=MAX_BUDGET):
        self.source = source
        self.size = size
        self.budget = budget
        self.bytes_read = 0

    def get(self, off, count):
        check(in_bounds(off, count, self.size), 'file range outside package')
        check(count <= MAX_READ and self.bytes_read + count <= self.budget, 'metadata read budget exceeded')
        self.source.seek(off)
        data = self.source.read(count)
        check(len(data) == count, 'short read')
        self.bytes_read += count
        return data


def inflate(data, size):
    check(0 <= size <= MAX_READ, 'inflated metadata too large')
    stream = zlib.decompressobj()
    out = stream.decompress(data, size + 1)
    check(len(out) == size and stream.eof and not stream.unused_data and not stream.unconsumed_tail,
          'invalid compressed metadata size or end')
    return out


def xmlsafe(data):
    check(b'<!ENTITY' not in data.upper(), 'XML entity declarations unsupported')
    return data


def xar(pkg):
    magic, hlen, version, zlen, plainlen, _ = unpack('>4sHHQQI', pkg.get(0, 28), 0)
    check(magic == b'xar!' and version == 1 and 28 <= hlen <= 4096 and 0 < zlen <= MAX_READ, 'invalid XAR header')
    root = ET.fromstring(xmlsafe(inflate(pkg.get(hlen, zlen), plainlen)))
    check(root.tag == 'xar' and len(root.findall('toc')) == 1, 'missing XAR TOC')
    rows = {}
    ranges = []
    for entry in root.find('toc').findall('file'):
        name = entry.findtext('name')
        check(len(rows) < 128 and name and '/' not in name and name not in ('.', '..') and name not in rows,
              'invalid, duplicate or excessive XAR names')
        check(entry.findtext('type') == 'file' and entry.find('file') is None, 'expected a flat XAR package')
        d = entry.find('data')
        check(d is not None, 'missing XAR entry data')
        vals = [d.findtext(key, '') for key in ('offset', 'length', 'size')]
        check(all(s.isascii() and s.isdecimal() and len(s) <= 20 for s in vals), 'invalid entry size')
        off, ln, size = map(int, vals)
        off += hlen + zlen
        check(in_bounds(off, ln, pkg.size), 'XAR entry outside package')
        encoding = d.find('encoding')
        check(encoding is not None, 'missing XAR encoding')
        rows[name] = (off, ln, size, encoding.get('style'))
        ranges.append((off, off + ln))
    ranges.sort()
    check(all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:])), 'overlapping XAR files')
    return rows


class HFSVolume:
    """UDIF raw/zero/skip blocks in a single HFS+ data partition."""
    def __init__(self, reader, extent):
        self.reader = reader
        self.base, length, size, enc = extent
        check(enc == 'application/octet-stream' and length == size and size >= 512,
              'SharedSupport.dmg not stored or too small')
        trailer = reader.get(self.base + size - 512, 512)
        check(trailer[:4] == b'koly' and u32(trailer, 4) == 4 and u32(trailer, 8) == 512, 'not UDIF v4')
        data_off, data_len = unpack('>QQ', trailer, 24)
        xml_off, xml_len = unpack('>QQ', trailer, 216)
        rs_off, rs_len = unpack('>QQ', trailer, 40)
        regions = sorted((start, start+ln) for start, ln in
                         ((data_off, data_len), (rs_off, rs_len), (xml_off, xml_len)) if ln)
        check(data_len > 0 and 0 < xml_len <= MAX_READ
              and all(end <= size-512 for start, end in regions)
              and all(a[1] <= b[0] for a, b in zip(regions, regions[1:])),
              'invalid or overlapping UDIF data/metadata ranges')
        plist = plistlib.loads(xmlsafe(reader.get(self.base + xml_off, xml_len)))
        maps = [x['Data'] for x in plist['resource-fork']['blkx'] if '(Apple_HFS :' in x['Name']]
        check(len(maps) == 1, 'expected one HFS+ partition')
        d = maps[0]
        check(d[:4] == b'mish' and u32(d, 4) == 1, 'invalid BLKX')
        self.lba, count, delta = unpack('>QQQ', d, 8)
        check(count and in_bounds(self.lba, count, u64(trailer, 492)), 'invalid partition sectors')
        self.size = count * 512
        num = u32(d, 200)
        check(0 < num <= 8192 and len(d) == 204 + 40*num, 'invalid run table')
        self.runs = []
        end = 0
        for i in range(num):
            typ, _, sector, cnt, off, stored = unpack('>IIQQQQ', d, 204+40*i)
            if typ == 0xffffffff:
                check(i == num-1 and cnt == 0, 'bad end of BLKX')
                break
            check(typ in (0, 1, 2) and cnt > 0 and sector == end and cnt <= count-sector, 'unsupported or invalid UDIF run')
            check((typ == 1 and stored == cnt*512 and in_bounds(delta+off, stored, data_len))
                  or (typ != 1 and stored == 0), 'invalid run storage')
            self.runs.append((sector*512, cnt*512, self.base+data_off+delta+off if typ == 1 else None))
            end += cnt
        else:
            raise Invalid('missing BLKX end')
        check(end == count, 'incomplete partition map')
        self.starts = [r[0] for r in self.runs]
        self.header = self.read(1024, 512)
        self.blocksize = u32(self.header, 40)
        self.blocks = u32(self.header, 44)
        check(self.header[:4] == b'H+\0\4' and 512 <= self.blocksize <= 65536
              and not self.blocksize & (self.blocksize-1) and 0 < self.blocks <= self.size//self.blocksize,
              'invalid HFS+ header or volume allocation block count')

    def read(self, pos, n):
        check(in_bounds(pos, n, self.size) and n <= MAX_READ, 'HFS volume range outside bounds')
        out = bytearray()
        while n:
            start, length, off = self.runs[bisect.bisect_right(self.starts, pos)-1]
            rel = pos-start
            q = min(n, length-rel)
            check(q > 0, 'UDIF run failed to advance')
            out += self.reader.get(off+rel, q) if off is not None else bytes(q)
            n -= q
            pos += q
        return bytes(out)


class Fork(io.RawIOBase):
    """Bounded seek/read view over up to eight inline HFS+ extents."""
    def __init__(self, volume, desc, bs):
        self.volume = volume
        self.size = u64(desc, 0)
        self.pos = 0
        self.extents = []
        total = u32(desc, 12)
        check(bs == volume.blocksize and total <= volume.blocks, 'invalid HFS fork allocation count')
        ended = False
        for i in range(8):
            start, count = unpack('>II', desc, 16+8*i)
            if not count:
                check(start == 0, 'noncanonical empty HFS extent')
                ended = True
                continue
            check(not ended and in_bounds(start, count, volume.blocks), 'invalid HFS extent')
            self.extents.append((start*bs, count*bs))
        ordered = sorted(self.extents)
        check(all(a[0]+a[1] <= b[0] for a,b in zip(ordered, ordered[1:])), 'overlapping HFS fork extents')
        check(self.size <= total*bs and total*bs == sum(n for _, n in self.extents),
              'invalid allocation count or non-inline HFS fork extents')

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=0):
        if whence not in (0, 1, 2):
            raise OSError('invalid seek')
        new = (0, self.pos, self.size)[whence] + offset
        if not 0 <= new <= self.size:
            raise OSError('out of fork bounds')
        self.pos = new
        return new

    def read(self, n=-1):
        n = self.size-self.pos if n < 0 else min(n, self.size-self.pos)
        check(0 <= n <= MAX_READ, 'excessive HFS fork read')
        out = bytearray()
        at = self.pos
        for start, count in self.extents:
            if at >= count:
                at -= count
                continue
            take = min(n-len(out), count-at)
            if not take:
                break
            out += self.volume.read(start+at, take)
            at = 0
        check(len(out) == n, 'incomplete fork read')
        self.pos += n
        return bytes(out)


def catalog(vol):
    header = vol.header
    bs = vol.blocksize
    cat = Fork(vol, header[272:352], bs)
    head = cat.read(512)
    check(head[8] == 1, 'missing B-tree header node')
    node, final = unpack('>II', head, 24)
    ns = u16(head, 32)
    check(512 <= ns <= 65536 and not ns & (ns-1), 'invalid B-tree node size')
    seen = set()
    rows = {}
    prev = 0
    while node:
        check(node not in seen and len(seen) < MAX_NODES and in_bounds(node*ns, ns, cat.size),
              'invalid or excessive catalog leaves')
        cat.seek(node*ns)
        buf = cat.read(ns)
        check(buf[8] == 255 and u32(buf, 4) == prev, 'invalid leaf links/type')
        seen.add(node)
        num = u16(buf, 10)
        check(num+1 <= (ns-14)//2, 'invalid offset table')
        offsets = [u16(buf, ns-2*(i+1)) for i in range(num+1)]
        check(14 <= offsets[0] and offsets[-1] <= ns-2*(num+1)
              and all(a < b for a,b in zip(offsets, offsets[1:])), 'invalid leaf record ranges')
        for lo, hi in zip(offsets, offsets[1:]):
            rec = buf[lo:hi]
            ln, parent, chars = unpack('>HIH', rec, 0)
            check(chars <= 255 and ln == 6 + 2*chars and 2+ln+2 <= len(rec), 'invalid catalog key')
            name = rec[8:8+2*chars].decode('utf-16be')
            dat = rec[2+ln:]
            typ = u16(dat, 0)
            if typ not in (1, 2):
                check(typ in (3, 4), 'invalid record type')
                continue
            cn = u32(dat, 8)
            check(cn not in rows and len(rows) < 16384 and (typ == 1 or len(dat) >= 168),
                  'duplicate or invalid HFS catalog record')
            rows[cn] = (parent, name, dat[88:168] if typ == 2 else None)
        prev, node = node, u32(buf, 0)
    check(prev == final and 2 in rows and rows[2][2] is None, 'incomplete catalog')
    files = {}
    for _, (parent, name, desc) in rows.items():
        if desc is None:
            continue
        parts = [name]
        visited = set()
        while parent != 2:
            check(parent in rows and parent not in visited and len(visited)<32 and rows[parent][2] is None,
                  'invalid parent directory')
            visited.add(parent)
            parent, sub, _ = rows[parent]
            parts.append(sub)
        check(all(a and '/' not in a and a not in ('.','..') for a in parts), 'invalid file path')
        path = '/'.join(reversed(parts))
        check(path not in files, 'duplicate path')
        files[path] = desc
    return bs, files


def open_ota(pkg):
    """Return parsed rows, volume, block size, HFS catalog and seekable update ZIP fork."""
    rows = xar(pkg)
    vol = HFSVolume(pkg, rows['SharedSupport.dmg'])
    bs, files = catalog(vol)
    zips = [v for k,v in files.items() if k.startswith(OTA+'/') and k.count('/') == 1 and k.endswith('.zip')]
    check(len(zips) == 1, 'expected one OTA update zip')
    return rows, vol, bs, files, Fork(vol, zips[0], bs)


def inspect(pkg):
    rows, vol, bs, files, view = open_ota(pkg)
    offset, length, size, encoding = rows['PackageInfo']
    check(encoding == 'application/x-gzip' and length <= 65536 and size <= 131072, 'unsupported PackageInfo')
    pi = ET.fromstring(xmlsafe(inflate(pkg.get(offset, length), size)))
    manifest = Fork(vol, files[OTA+'/'+OTA+'.xml'], bs)
    attrs = plistlib.loads(xmlsafe(manifest.read()))['Assets']
    check(isinstance(attrs,list) and 0 < len(attrs) <= 4096, 'invalid asset list')
    versions = sorted(set((a['OSVersion'],a['Build']) for a in attrs))
    with zipfile.ZipFile(view) as z:
        names = z.namelist()
        check(len(names)==len(set(names)) and len(names)<=32768, 'duplicate or excessive ZIP entries')
        info_meta = z.getinfo('AssetData/Info.plist')
        codecs = (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
        check(info_meta.compress_type in codecs and info_meta.file_size <= 65536
              and info_meta.compress_size <= 65536, 'oversize or unsupported OTA Info.plist')
        info = plistlib.loads(xmlsafe(z.read(info_meta)))
        check((info.get('ProductVersion'), info.get('Build')) in versions, 'OTA/manifest build mismatch')
        intel = []
        for path, role in (
                ('AssetData/usr/standalone/update/ramdisk/x86_64SURamDisk.dmg', 'software update ramdisk'),
                ('AssetData/payloadv2/basesystem_patches/x86_64BaseSystem.dmg', 'BaseSystem patch'),
                ('AssetData/payloadv2/image_patches/cryptex-system-x86_64', 'system cryptex patch')):
            if path not in names:
                continue
            entry = z.getinfo(path)
            check(entry.compress_type in codecs and entry.file_size >= 8, 'unsupported Intel asset entry')
            with z.open(entry) as asset:
                head = asset.read(8)
            fmt = head.decode('ascii') if head in (b'BXDIFF50', b'RIDIFF10') else 'unclassified'
            intel.append({'path':path,'role':role,'size':entry.file_size,'header_format':fmt})

        kc = z.getinfo(BOOT_KC)
        check(32 <= kc.file_size <= 512*MIB and kc.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED),
              'unsupported kernelcollection')
        with z.open(kc) as data:
            mh = unpack('<IiiIIIII', data.read(32), 0)
        check(mh[0] == 0xfeedfacf and mh[1] == 0x1000007 and mh[3] == 12
              and 0 < 8*mh[4] <= mh[5] <= kc.file_size-32,
              'expected a bounded Intel Mach-O 64-bit fileset header')
        kcentry = {'path':kc.filename,'size':kc.file_size,'compressed':kc.compress_size,
                   'macho_magic':hex(mh[0]),'cpu_type':hex(mh[1]),'cpu_subtype':mh[2],
                   'file_type':mh[3],'load_commands':mh[4],'load_command_bytes':mh[5]}
        return {'scope':'metadata only; signatures, full member checksums and runtime compatibility not verified',
                'package_size':pkg.size,'xar_files':{k:{'offset':x[0],'stored':x[1],'size':x[2],'encoding':x[3]}
                                                      for k,x in sorted(rows.items())},
                'identifier':pi.get('identifier'),'package_version':pi.get('version'),'hfs_file_count':len(files),
                'manifest_assets':len(attrs),'manifest_versions':versions,'product_version':info['ProductVersion'],
                'build':info['Build'],'product_type':info.get('ProductType'),'update_zip_bytes':view.size,
                'update_zip_entries':len(names),'intel_assets':intel,
                'boot_kc':kcentry,'system_kc_direct_members':[s for s in names if s.endswith('/SystemKernelExtensions.kc')],
                'package_bytes_read':pkg.bytes_read}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('package')
    args = parser.parse_args()
    try:
        with open(args.package, 'rb') as f:
            print(json.dumps(inspect(Reader(f, os.fstat(f.fileno()).st_size)), indent=2))
    except (OSError, ValueError, KeyError, TypeError, ET.ParseError, plistlib.InvalidFileException,
            zipfile.BadZipFile, struct.error, zlib.error, NotImplementedError) as err:
        parser.exit(1, 'installassistant inventory: '+str(err)+'\n')


if __name__ == '__main__':
    main()
