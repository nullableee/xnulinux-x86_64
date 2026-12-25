#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure synthetic integration tests. No VM, device, filesystem mount or writes."""

import hashlib
import importlib.util
import io
from pathlib import Path
import struct
import sys
import types
import unittest
from unittest.mock import patch
import zlib

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('stage', Path(__file__).resolve().parents[1] / 'scripts/qemu-stage-break.py')
h = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h)
s = h.storage
TEXT, DATA = s.BASE + 0x100000, s.BASE + 0x200000


def fixture_layout():
    symbols = {symbol: [('B', DATA+i*16)] for i, (_, symbol, _) in enumerate(s.FIELDS)}
    symbols[s.PREFIX+'sectors'] = [('B', DATA+0x1000)]
    symbols.update({symbol: [('T', TEXT+i*16)] for i, symbol in enumerate((s.SYMBOL,*s.GUARDS))})
    return s.layout(symbols,h.resolve)


def segment(seg, sec, base, size, prot):
    return (struct.pack('<II16sQQQQIIII', 0x19,152,seg,base,size,0,size,prot,prot,1,0) +
            struct.pack('<16s16sQQIIIIIIII',sec,seg,base,size,0,3,0,0,0,0,0,0))


def macho(data_prot=3,text_prot=5):
    cmds = segment(b'__DATA',b'__data',DATA,0x4000,data_prot)+segment(b'__TEXT',b'__text',TEXT,0x1000,text_prot)
    return io.BytesIO(struct.pack('<8I',0xfeedfacf,0x01000007,3,2,2,len(cmds),0,0)+cmds)


def fixture_sectors():
    # Deliberately only the geometry-related metadata shape; this test is not
    # the runtime generated fixture (whose full SHA is separately enforced).
    mbr, entry, ext0, ext1 = bytearray(512),bytearray(512),bytearray(512),bytearray(512)
    mbr[450]=0xee;struct.pack_into('<II',mbr,454,1,8191);mbr[510:]=b'\x55\xaa'
    entry[:16]=bytes.fromhex('af3dc60f838472478e793d69d8477de4');entry[16:32]=b'e'*16
    struct.pack_into('<QQQ',entry,32,2048,6143,0)
    def gpt(where, other, table):
        block=bytearray(512)
        struct.pack_into('<8sIIIIQQQQ16sQIII',block,0,b'EFI PART',0x10000,92,0,0,where,other,34,8158,b'g'*16,table,128,128,0x12345678)
        struct.pack_into('<I',block,16,zlib.crc32(block[:92]))
        return block
    struct.pack_into('<I',ext0,4,2048);struct.pack_into('<H',ext0,56,0xef53)
    ext0[120:133]=b'XNU_TRANSPORT';ext1[127]=0x9a
    return tuple(map(bytes,(mbr,gpt(1,8191,2),entry,ext0,ext1,gpt(8191,1,8159))))


def sample():
    sectors=fixture_sectors();refs=[hashlib.sha256(block).hexdigest() for block in sectors]
    values={name:0 for name,_,_ in s.FIELDS};values.update(DEV=0x01000000,MD0=0x01000000,
        VERIFIED=1,CHECKS=0x7f,BYTES=s.FIXTURE_BYTES,BLOCK_SIZE=512,BLOCK_COUNT=8192,EOF_RESID=512)
    debug=[f'XNUSTAGE:STORAGE_{name} 0x{values[name]:0{width*2}x}' for name,_,width in s.FIELDS]
    debug += [f'XNUSTAGE:STORAGE_SECTOR_{i}_{j} 0x{struct.unpack_from("<Q",block,8*j)[0]:016x}'
              for i,block in enumerate(sectors) for j in range(64)]
    debug.append('XNUSTAGE:BREAKPOINT_REACHED')
    calls=[(995,8,0)]+[(994,lba*512,512) for lba in s.LBAS]
    serial=[s.BEGIN]+[f'[{i:6d}.000001][    T1] upcall: call={c} a1=0x{a:x} a2=0x{b:x} preempt=0x0 nmi=0 irqoff=0'
                      for i,(c,a,b) in enumerate(calls)]
    qmp=f'\nCPU#0\nRIP={TEXT:016x} RFL=00000046 [---Z-P-] CPL=0 II=0\nCS =0008 0000000000000000 ffffffff\nSS =0010 0000000000000000 ffffffff\n'
    return serial,debug,qmp,refs


def prove(serial,debug,qmp,refs):
    return s.prove('\n'.join(serial),'\n'.join(debug),qmp,TEXT,refs,h.debugger_observation,h.DISK_UPCALL,h.RAMDISK_FAILURE,h.MARKERS)


def cpio(entries):
    data=bytearray()
    for i,(name,mode,payload,rdev,uid) in enumerate(entries+[('TRAILER!!!',0,b'',(0,0),0)],1):
        n=name.encode()+b'\0';header=(i,mode,uid,0,1,0,len(payload),0,0,*rdev,len(n),0)
        data.extend(b'070701'+b''.join(f'{v:08x}'.encode() for v in header));data.extend(n)
        data.extend(bytes(-len(data)%4));data.extend(payload);data.extend(bytes(-len(data)%4))
    return bytes(data)


class MemoryPath:
    def __init__(self, data): self.data=data
    def stat(self): return types.SimpleNamespace(st_size=len(self.data))
    def open(self, mode):
        if mode!='rb': raise AssertionError('not read-only')
        return io.BytesIO(self.data)


class StorageTransport(unittest.TestCase):
    def test_exact_mode_and_debugger_config(self):
        self.assertEqual(h.select_stage_mode(False,None,storage_transport_fixture=True),('--real-storage-transport',s.SYMBOL))
        with self.assertRaises(RuntimeError): h.select_stage_mode(False,'_vfs_mountroot',storage_transport_fixture=True)
        with self.assertRaises(RuntimeError): h.select_stage_mode(True,None,storage_transport_fixture=True)
        layout=fixture_layout();self.assertLessEqual(s.validate_layout(layout),4096)
        gdb=h.gdb_commands(Path('/tmp/example/gdb.sock'),TEXT,[],storage_transport=layout)
        self.assertEqual(gdb.count('\ncontinue\n'),1);self.assertEqual(gdb.count('hbreak *'),4)
        for addr in [TEXT,*layout['guards']]:self.assertIn(f'hbreak *0x{addr:x}',gdb)
        self.assertEqual(gdb.count('printf "XNUSTAGE:STORAGE_SECTOR_'),384)
        for line in gdb.splitlines():self.assertNotRegex(line,r'^\s*(?:detach|quit|step|next|jump|call|run|set\s+\*)\b')
        for bad in ({**layout,'sectors':DATA},{**layout,'guards':(TEXT,TEXT+8,TEXT+16)},{**layout,'target':TEXT+1}):
            with self.assertRaises(RuntimeError):h.gdb_commands(Path('/tmp/example/gdb.sock'),TEXT,[],storage_transport=bad)
        with self.assertRaises(RuntimeError):h.gdb_commands(Path('/tmp/example/gdb.sock'),TEXT,[("_x=0",DATA,0)],storage_transport=layout)

    def test_bounded_module_hash(self):
        self.assertEqual(s.module_sha(Path(__file__)),hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
        with self.assertRaises(RuntimeError):s.module_sha(Path('/dev/zero'))

    def test_kernel_sections(self):
        layout=fixture_layout();sections=s.kernel_sections(macho());s.verify_sections(sections,layout)
        for dp,tp in [(7,5),(1,5),(3,3),(3,7)]:
            with self.subTest(data=dp,text=tp),self.assertRaises(RuntimeError):s.verify_sections(s.kernel_sections(macho(dp,tp)),layout)
        with self.assertRaises(RuntimeError):s.kernel_sections(io.BytesIO(b'\0'*32))
        with self.assertRaises(RuntimeError):s.verify_sections(sections+[sections[0]],layout)
        with self.assertRaises(RuntimeError):s.verify_sections([(b'__DATA',b'__data',DATA,0x1000+3071,3,3),sections[1]],layout)

    def test_native_complete_and_exact_all_bytes(self):
        serial,debug,qmp,refs=sample();p=prove(serial,debug,qmp,refs)
        self.assertEqual(p['geometry'],{'bytes':4194304,'block_size':512,'block_count':8192,'writable':False})
        self.assertEqual(p['sector_lbas'],list(s.LBAS));self.assertEqual(p['sector_sha256'],refs)
        self.assertEqual(p['compared_bytes'],3072);self.assertEqual(p['eof_residual'],512)
        self.assertTrue(p['before_mount']);self.assertFalse(p['user_executed']);self.assertTrue(p['native_close_verified'])
        for i in range(len(s.LBAS)):
            bad=debug.copy();k=len(s.FIELDS)+i*64+63;bad[k]=bad[k][:-1]+('1' if bad[k][-1]=='0' else '0')
            with self.subTest(sector=i),self.assertRaisesRegex(RuntimeError,'sector bytes differ'):prove(serial,bad,qmp,refs)

    def test_reject_bad_native_and_host_witness(self):
        serial,debug,qmp,refs=sample()
        for key in ('VERIFIED','CHECKS','DEV','MD0','BYTES','BLOCK_SIZE','BLOCK_COUNT','WRITABLE','EOF_RESID','ROOTVNODE','ROOTVP','INITPROC'):
            bad=debug.copy();k=next(i for i,v in enumerate(bad) if v.startswith('XNUSTAGE:STORAGE_'+key+' '))
            bad[k]=bad[k][:-1]+('1' if bad[k][-1]=='0' else '0')
            with self.subTest(key=key),self.assertRaises(RuntimeError):prove(serial,bad,qmp,refs)
        for bad in (debug[1:],debug+[debug[0]],debug+['XNUSTAGE:WRONG_RIP'],debug[:-1]):
            with self.assertRaises(RuntimeError):prove(serial,bad,qmp,refs)
        for bad in (serial[1:],serial[:-1],serial+[serial[-1]],serial+[s.BEGIN],serial+[serial[-1].replace('a1=0x3ffe00','a1=0x400000')],serial[:2]+serial[2:4][::-1]+serial[4:],serial+["XNUSMOKE:REAL_LOAD_RETURN errno=125"],serial+["upcall#123 call=9100 ret=0x0"],serial+['dropped=1']):
            with self.assertRaises(RuntimeError):prove(bad,debug,qmp,refs)
        for bad in (qmp.replace('CPL=0','CPL=3'),qmp.replace('00000046','00000246'),qmp.replace('SS =0010','SS =0023'),qmp.replace('CS =0008','CS =002b'),qmp.replace('CPU#0','CPU#1'),qmp.replace(f'RIP={TEXT:016x}',f'RIP={TEXT+1:016x}')):
            with self.assertRaises(RuntimeError):prove(serial,debug,bad,refs)
        with self.assertRaises(RuntimeError):prove(serial,debug,qmp,['0'*64]*6)

    def test_authenticate_transport_only_cpio(self):
        fixture=bytearray(s.FIXTURE_BYTES)
        for lba,block in zip(s.LBAS,fixture_sectors()):fixture[lba*512:(lba+1)*512]=block
        fixture=bytes(fixture);pin=hashlib.sha256(fixture).hexdigest()
        firmware=b'original test hosted kernel';kernel_sha=hashlib.sha256(firmware).hexdigest()
        modules={'fki_x86.ko':b'fki original test','xnu_x86.ko':b'xnu original test'}
        hashes={k:hashlib.sha256(v).hexdigest() for k,v in modules.items()}
        paths={s.FILE:fixture,'lib/firmware/xnulinux-hosted-real.kernel':firmware,**modules}
        entries=[]
        for name in sorted(h.STORAGE_ENTRIES):
            if name in ('dev','proc','sys','home','home/spotlight','lib','lib/firmware'):mode,payload,rdev=0o040755,b'',(0,0)
            elif name=='dev/console':mode,payload,rdev=0o020600,b'',(5,1)
            elif name=='init':mode,payload,rdev=0o100755,b'original test init',(0,0)
            elif name in paths:mode,payload,rdev=0o100400,paths[name],(0,0)
            else:mode,payload,rdev=0o100444,b'',(0,0)
            entries.append((name,mode,payload,rdev,0))
        with self.assertRaises(RuntimeError):s.reference_hashes(fixture)
        with patch.object(s,'FIXTURE_SHA256',pin):
            result=h.check_storage_initramfs(MemoryPath(cpio(entries)),kernel_sha,hashes)
            self.assertEqual(result['size'],4194304);self.assertEqual(result['module_sha256'],hashes)
            self.assertEqual(result['sector_sha256'],sample()[-1]);self.assertEqual(result['sha256'],pin)
            for name,newmode,newdata,rdev,uid in [('init',0o120777,b'bad',(0,0),0),('dev/console',0o020600,b'',(8,0),0),('dev',0o040755,b'',(0,0),1000),('fki_x86.ko',0o100400,b'changed',(0,0),0),(s.MARKER,0o100444,b'x',(0,0),0),(s.FILE,0o100400,fixture[:-1]+b'\x01',(0,0),0)]:
                bad=[(n,newmode,newdata,rdev,uid) if n==name else (n,*tail) for n,*tail in entries]
                with self.subTest(name=name),self.assertRaises(RuntimeError):h.check_storage_initramfs(MemoryPath(cpio(bad)),kernel_sha,hashes)
            with self.assertRaises(RuntimeError):h.check_storage_initramfs(MemoryPath(cpio(entries+[('extra',0o100400,b'x',(0,0),0)])),kernel_sha,hashes)


if __name__=='__main__':
    unittest.main(verbosity=2)
