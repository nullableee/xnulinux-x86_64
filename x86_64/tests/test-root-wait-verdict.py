#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure verdict/MI/parser checks for diskless root wait. No real GDB/QEMU."""
from copy import deepcopy
import hashlib
import importlib.util
from pathlib import Path
import stat
import sys
import tempfile

sys.dont_write_bytecode=True
path=Path(__file__).resolve().parents[1]/'scripts/qemu-root-wait.py'
spec=importlib.util.spec_from_file_location('rootwait',path)
r=importlib.util.module_from_spec(spec); sys.modules[spec.name]=r; spec.loader.exec_module(r)


def good_serial():
    e=r.SerialEvidence(resume_entry=10.)
    e.line('xnu log: Waiting on {"IOResourceMatch":"boot-media"}', 12.)
    e.line('XNUSMOKE:REAL_LIVE phase=24 phase_arg=0x1000 hook_stage=2 upcalls=100 last=0x32b tag=0x0 ring=1/1 dropped=0', 13.)
    e.line(r.WAIT_LINE,72.)
    e.line('upcall#200 call=810 ret=0xffffff8000000000 a1=0x1000 a2=0x0',73.)
    e.line(r.WAIT_LINE+'\r',132.)
    e.line('upcall#301 call=810 ret=0xffffff8000000000 a1=0x1000 a2=0x0',133.)
    return e


samples=[]
for ordinal,(symbol,t,count) in enumerate(((r.ROOT_SYMBOL,9.,1),(r.TIMER_SYMBOL,73.5,2),(r.TIMER_SYMBOL,133.5,3))):
    samples.append({'ordinal':ordinal,'symbol':symbol,'time':t,'registers':{'rip':0xffffff8000100000,'cs':8,'cr3':0x12345000},
                    'qmp_status':{'running':False},'rootvnode':0,'rootdev':0,'timer_pops':100*count,
                    'machine_idle':100*count,'switches':count,'upcalls':100*count,'idle_calls':count,'sched_tick':200*count,'live_seen':True})
cleanup={'status_before_stop':{'running':False},'status_after_stop':{'running':False},'qemu_exit':0}
assert r.evaluate(good_serial(),samples,cleanup,True)[0]=='PASS_DISKLESS_ROOT_WAIT'
for metric in ('timer_pops','machine_idle','switches','upcalls'):
    bad=deepcopy(samples); bad[2][metric]=bad[1][metric]
    assert r.evaluate(good_serial(),bad,cleanup,True)[0]=='INCOMPLETE'
for key,value in (('rootvnode',0xdead),('rootdev',123)):
    bad=deepcopy(samples);bad[2][key]=value
    assert r.evaluate(good_serial(),bad,cleanup,True)[0]=='FAIL'
for key,value in (('cs',16),('cr3',0x12346000)):
    bad=deepcopy(samples);bad[2]['registers'][key]=value
    assert r.evaluate(good_serial(),bad,cleanup,True)[0]=='FAIL'
bad=deepcopy(samples);bad[2]['qmp_status']['running']=True
assert r.evaluate(good_serial(),bad,cleanup,True)[0]=='FAIL'
bad=deepcopy(samples);bad[1]['time']=133
assert r.evaluate(good_serial(),bad,cleanup,True)[0]=='INCOMPLETE'
for n in (0,1,2):assert r.evaluate(good_serial(),samples[:n],cleanup,True)[0]=='INCOMPLETE'
e=good_serial();e.waits.pop();assert r.evaluate(e,samples,cleanup,True)[0]=='INCOMPLETE'
e=good_serial();e.waits[1]=e.waits[0]+1;assert r.evaluate(e,samples,cleanup,True)[0]=='INCOMPLETE'
e=good_serial();e.waits[0]=1;assert r.evaluate(e,samples,cleanup,True)[0]=='FAIL'
e=good_serial();e.matches=[];assert r.evaluate(e,samples,cleanup,True)[0]=='INCOMPLETE'
e=good_serial();e.live_seen=False;assert r.evaluate(e,samples,cleanup,True)[0]=='INCOMPLETE'
for badline in ('xnu log: panic: LINUX64: unhandled kernel trap vector 14',
                'Kernel panic - not syncing: error','xnu86: vstart returned 1','XNUSMOKE:REAL_LOAD_RETURN errno=0',
                'xnu: bounded AES rejected (-22)','xnu: bounded RAMDISK rejected (-22)','XNUSMOKE:REAL_FILE_RELAY_CAPPED',
                'xnu log: Got boot device = /fake','xnu log: BSD root: sd0',
                'XNUSMOKE:REAL_LIVE phase=24 upcalls=301 ring=4/4 dropped=1',
                'phase: 24 upcalls=301 ring=4/4 dropped=1'):
    e=good_serial();e.line(badline,134)
    assert r.evaluate(e,samples,cleanup,True)[0]=='FAIL',badline
assert r.evaluate(good_serial(),samples,cleanup,False)[0]=='FAIL'
for item in ({'qemu_exit':1},{'cleanup_error':'QMP error'},{'status_before_stop':{'running':True}}):
    bad=cleanup|item
    assert r.evaluate(good_serial(),samples,bad,True)[0]=='FAIL'
e=r.SerialEvidence();e.line('quoted '+r.WAIT_LINE,1.);e.line(r.WAIT_LINE+' (partial)',2.)
assert not e.waits
line='upcall#12 call=810 ret=0x1234 a1=0x1000 a2=0x0'
e.line(line,3.);e.line(line,4.);assert e.idle_calls==1 and e.upcalls==12
assert r.parse_register('done,value="0xffffff8000100000"')==0xffffff8000100000
assert r.parse_register('done,value="0x8"')==8
assert r.parse_register('done,value="16"')==16
# Real QEMU/GDB MI evidence from the first hardware-stop run. No raw number
# was printed for CR3; QMP independently reported 0x12e86000.
assert r.parse_register('done,value="[ PDBR=77446 PCID=0 ]"','cr3')==0x12e86000
assert r.parse_register('done,value="[ PDBR=77446 PCID=1 ]"','cr3')==0x12e86001
for value,reg in (('[ PDBR=77446 PCID=0 ]','rip'),('[ PDBR=0 PCID=0 ]','cr3'),
                  ('[ PDBR=1099511627776 PCID=0 ]','cr3'),('[ PDBR=77446 PCID=4096 ]','cr3'),
                  ('[ PDBR=77446 PCID=0 X=1 ]','cr3')):
    try:r.parse_register(f'done,value="{value}"',reg)
    except RuntimeError:pass
    else:raise AssertionError((value,reg))
assert r.parse_memory('done,memory=[{begin="0x1000",offset="0x0000",end="0x1004",contents="01020304"}]',0x1000,4)==b'\1\2\3\4'
for response,address,width in [('done,memory=[{begin="0x1000",offset="0x0",end="0x1004",contents="0102"}]',0x1000,4),
                               ('done,memory=[{begin="0x1000",offset="0x0",end="0x1004",contents="01020304"}]',0x1001,4),
                               ('done,memory=[]',0x1000,4)]:
    try:r.parse_memory(response,address,width)
    except RuntimeError:pass
    else:raise AssertionError(response)


def make_archive(path,names):
    kernel=b'public synthetic kernel fixture'; buf=bytearray()
    for ino,name in enumerate(names+['TRAILER!!!'],1):
        rawname=name.encode()+b'\0'; content=kernel if name=='lib/firmware/xnulinux-hosted-real.kernel' else b''
        fields=(ino,stat.S_IFREG|0o400,0,0,1,0,len(content),0,0,0,0,len(rawname),0)
        buf+=b'070701'+b''.join(f'{x:08x}'.encode() for x in fields)+rawname
        buf+=bytes((-len(buf))%4);buf+=content;buf+=bytes((-len(buf))%4)
    path.write_bytes(buf+bytes((-len(buf))%512));return hashlib.sha256(kernel).hexdigest()
with tempfile.TemporaryDirectory(prefix='test-root-wait-') as name:
    q=Path(name)/'fixture.cpio';names=sorted(r.DISKLESS_ENTRIES)
    digest=make_archive(q,names);assert r.check_diskless_initramfs(q,digest)==names
    for bad in (names+['lib/firmware/xnulinux-smoke-ramdisk.bin'],names+['xnulinux-smoke-ramdisk'],names+[names[0]],names[:-1]):
        digest=make_archive(q,bad)
        try:r.check_diskless_initramfs(q,digest)
        except RuntimeError:pass
        else:raise AssertionError(bad)
    digest=make_archive(q,names)
    try:r.check_diskless_initramfs(q,'0'*64)
    except RuntimeError:pass
    else:raise AssertionError('hash mismatch accepted')
print('PASS: diskless root observation requires two distinct native waits and advancing actual counters, exact stop state, clean teardown; rejects bad MI replies/extra disk or firmware entries')
