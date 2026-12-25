#!/usr/bin/env python3
"""Offline synthetic fixtures for inventory-installassistant.py (no Apple data)."""
import importlib.util
import io
from pathlib import Path
import plistlib
import struct
import unittest
import xml.etree.ElementTree as ET
import zipfile
import zlib

spec = importlib.util.spec_from_file_location('install_inventory', Path(__file__).resolve().parents[1] / 'inventory-installassistant.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def desc(pos, n, blocks):
    d = bytearray(80)
    struct.pack_into('>QII', d, 0, n, 0, blocks)
    struct.pack_into('>II', d, 16, pos, blocks)
    return d


def record(parent, name, ident, fork=None):
    rawname = name.encode('utf-16be')
    key = struct.pack('>HIH', len(rawname)+6, parent, len(rawname)//2) + rawname
    data = bytearray(88 if fork is None else 168)
    struct.pack_into('>H', data, 0, 1 if fork is None else 2)
    struct.pack_into('>I', data, 8, ident)
    if fork is not None:
        data[88:168] = fork
    return key+data


def genfixture(*, cpu=0x1000007, reported='test-build', loop=False, block_type=1,
               xml_codec=zipfile.ZIP_DEFLATED, overlap_regions=False, alloc_blocks=8,
               bad_fork=False, overlap_extents=False):
    aux = {'ProductVersion':'1.2','Build':reported,'ProductType':'TestMachine'}
    zipbuf = io.BytesIO()
    with zipfile.ZipFile(zipbuf,'w',compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr('AssetData/Info.plist', plistlib.dumps(aux),compress_type=xml_codec)
        z.writestr(m.BOOT_KC, struct.pack('<IiiIIIII',0xfeedfacf,cpu,3,12,1,8,0,0)+bytes(8))
        z.writestr('AssetData/usr/standalone/update/ramdisk/x86_64SURamDisk.dmg', b'testdata')
        z.writestr('AssetData/payloadv2/basesystem_patches/x86_64BaseSystem.dmg', b'BXDIFF50patch')
        z.writestr('AssetData/payloadv2/image_patches/cryptex-system-x86_64', b'RIDIFF10patch')
    zdata = zipbuf.getvalue()
    meta = plistlib.dumps({'Assets':[{'Build':'test-build','OSVersion':'1.2'}]})
    bs = 4096
    vol = bytearray(bs*8)
    vol[1024:1028] = b'H+\0\4'
    struct.pack_into('>II', vol, 1064, bs, alloc_blocks)
    catdesc = desc(1,2*bs,2)
    if bad_fork:
        struct.pack_into('>I',catdesc,12,3)
    if overlap_extents:
        struct.pack_into('>IIII',catdesc,16,1,1,1,1)
    vol[1296:1376] = catdesc
    cat = memoryview(vol)[bs:3*bs]
    cat[8]=1
    struct.pack_into('>II',cat,24,1,1)
    struct.pack_into('>H',cat,32,bs)
    leaf=cat[bs:]
    struct.pack_into('>I',leaf,0,int(loop))
    leaf[8] = 255
    rows = [record(1,'TestVolume',2),record(2,m.OTA,20),
            record(20,m.OTA+'.xml',21,desc(3,len(meta),1)),
            record(20,'fixture.zip',22,desc(4,len(zdata),1))]
    struct.pack_into('>H',leaf,10,len(rows))
    cursor=14
    for i,row in enumerate(rows):
        struct.pack_into('>H',leaf,bs-2*(i+1),cursor)
        leaf[cursor:cursor+len(row)]=row
        cursor+=len(row)
    struct.pack_into('>H',leaf,bs-2*(len(rows)+1),cursor)
    vol[3*bs:3*bs+len(meta)] = meta
    vol[4*bs:4*bs+len(zdata)] = zdata
    table=bytearray(204)
    table[:8] = b'mish\0\0\0\1'
    end=len(vol)//512
    struct.pack_into('>QQQ',table,8,0,end,0)
    struct.pack_into('>I',table,200,2)
    table.extend(struct.pack('>IIQQQQ',block_type,0,0,end,0,len(vol)))
    table.extend(struct.pack('>IIQQQQ',0xffffffff,0,end,0,0,0))
    pl=plistlib.dumps({'resource-fork':{'blkx':[{'Name':'disk image (Apple_HFS : 0)','Data':bytes(table)}]}})
    trailer=bytearray(512)
    struct.pack_into('>4sII',trailer,0,b'koly',4,512)
    struct.pack_into('>QQ',trailer,24,0,len(vol)+int(overlap_regions))
    struct.pack_into('>QQ',trailer,216,len(vol),len(pl))
    struct.pack_into('>Q',trailer,492,end)
    dmg=bytes(vol)+pl+trailer
    pkginfo=b'<pkg-info identifier="test.inventory" version="1"/>'
    pi=zlib.compress(pkginfo)
    root=ET.Element('xar')
    top=ET.SubElement(root,'toc')
    for name,offset,ln,sz,enc in [('PackageInfo',0,len(pi),len(pkginfo),'application/x-gzip'),
                                  ('SharedSupport.dmg',len(pi),len(dmg),len(dmg),'application/octet-stream')]:
        e=ET.SubElement(top,'file')
        ET.SubElement(e,'name').text=name
        ET.SubElement(e,'type').text='file'
        d=ET.SubElement(e,'data')
        for k,v in [('offset',offset),('length',ln),('size',sz)]:
            ET.SubElement(d,k).text=str(v)
        ET.SubElement(d,'encoding',style=enc)
    toc=ET.tostring(root)
    ct=zlib.compress(toc)
    return struct.pack('>4sHHQQI',b'xar!',28,1,len(ct),len(toc),1)+ct+pi+dmg


def run(data,budget=m.MAX_BUDGET):
    return m.inspect(m.Reader(io.BytesIO(data),len(data),budget))


class TestInventory(unittest.TestCase):
    def test_end_to_end(self):
        blob=genfixture()
        got=run(blob)
        self.assertEqual(got['identifier'],'test.inventory')
        self.assertEqual(got['boot_kc']['size'],40)
        self.assertEqual(got['manifest_versions'],[('1.2','test-build')])
        self.assertEqual(got['update_zip_entries'],5)
        self.assertEqual([x['header_format'] for x in got['intel_assets']],['unclassified','BXDIFF50','RIDIFF10'])
        self.assertLess(got['package_bytes_read'],len(blob))

    def test_udif_overlapping_regions(self):
        with self.assertRaisesRegex(m.Invalid,'overlapping UDIF'):
            run(genfixture(overlap_regions=True))

    def test_hfs_volume_block_count(self):
        for count in (9,0):
            with self.subTest(count=count), self.assertRaisesRegex(m.Invalid,'volume allocation block count'):
                run(genfixture(alloc_blocks=count))
        with self.assertRaisesRegex(m.Invalid,'invalid HFS extent'):
            run(genfixture(alloc_blocks=4))

    def test_hfs_fork_accounting(self):
        with self.assertRaisesRegex(m.Invalid,'allocation count'):
            run(genfixture(bad_fork=True))
        with self.assertRaisesRegex(m.Invalid,'overlapping HFS fork extents'):
            run(genfixture(overlap_extents=True))

    def test_zip_plist_codec(self):
        with self.assertRaisesRegex(m.Invalid,'unsupported OTA Info.plist'):
            run(genfixture(xml_codec=zipfile.ZIP_BZIP2))

    def test_budget(self):
        with self.assertRaisesRegex(m.Invalid, 'budget'):
            run(genfixture(),100)

    def test_truncated_xar(self):
        for n in (1,28,30,-100):
            with self.subTest(n=n), self.assertRaises(m.Invalid):
                run(genfixture()[:n])

    def test_mismatch(self):
        with self.assertRaisesRegex(m.Invalid,'mismatch'):
            run(genfixture(reported='different'))

    def test_wrong_cpu(self):
        with self.assertRaisesRegex(m.Invalid,'Intel'):
            run(genfixture(cpu=0x100000c))

    def test_catalog_cycle(self):
        with self.assertRaisesRegex(m.Invalid, 'leaves'):
            run(genfixture(loop=True))

    def test_unknown_run(self):
        with self.assertRaisesRegex(m.Invalid,'UDIF run'):
            run(genfixture(block_type=0x80000007))

    def test_xml_and_zlib_limits(self):
        with self.assertRaises(m.Invalid):
            m.xmlsafe(b'<!DOCTYPE test [<!ENTITY x "test">]>')
        bad=zlib.compress(b'A'*16384)
        for size in (1,m.MAX_READ+1):
            with self.assertRaises(m.Invalid):
                m.inflate(bad,size)
        with self.assertRaises(m.Invalid):
            m.inflate(bad+b'junk',16384)


if __name__ == '__main__':
    unittest.main()
