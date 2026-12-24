#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
import importlib.util
import pathlib
import re
import unittest
import sys

sys.dont_write_bytecode=True

spec=importlib.util.spec_from_file_location('harness',str(pathlib.Path(__file__).resolve().parents[1]/'scripts/qemu-stage-break.py'))
h=importlib.util.module_from_spec(spec);spec.loader.exec_module(h)
p=h.pid1

# Synthetic proof in safe canonical address-space and independently formatted
# QMP register fixture. No VM, device or real guest data accessed in tests.
def sample():
    a=p.BASE+0x10000000
    v={k:0 for k in p.FIELDS}
    v.update(PROC=a, KERNPROC=a+0x2000, PROC_SIZE=0x800, PROC_PID=1, PROC_LFLAG=2,
        TASK=a+0x800, ARG_TASK=a+0x800, WAKE_FLAGS=3, THREAD=a+0x4000, THREAD_RO=a+0x5000,
        THREAD_RO_THREAD=a+0x4000, THREAD_RO_PROC=a, THREAD_RO_TASK=a+0x800,
        THREAD_MAP=a+0x6000, TASK_MAP=a+0x6000, MAP_OWNER=a+0x800,
        THREAD_STATE=9, THREAD_CONT=p.CONT, THREAD_WAIT_EVENT=a+0x868,
        TASK_ACTIVE=1,TASK_IPC_ACTIVE=1,TASK_THREAD_COUNT=1,TASK_ACTIVE_COUNT=1,TASK_FLAGS=0x800000,TASK_RETURN_FLAGS=7,
        KERNEL_TASK=a+0x7000,KERNEL_MAP=a+0x8000,KERNEL_PMAP=a+0x9000,KERNEL_MAP_PMAP=a+0x9000,
        PMAP=a+0xa000,PMAP_CR3=0x12000000,PMAP_UCR3=0x12001000,KERNEL_CR3=0xac88000,
        PMAP_PML4=a+0xb000,PMAP_UPML4=a+0xc000,PMAP_EPTP=0,PMAP_MODE=1)
    q='\nRBX={THREAD:016x} R14={TASK:016x} RDI={ARG_TASK:016x} RSI={WAKE_FLAGS:016x}\nCR3={KERNEL_CR3:016x}\n'.format(**v)
    d='\n'.join(f'XNUSTAGE:PID1_{k} 0x{x:0{p.FIELDS[k]*2}x}' for k,x in v.items())
    return v,q,d

class Test(unittest.TestCase):
    def test_valid(self):
        _,q,d=sample(); out=p.evidence(d,q,h.debugger_observation)
        self.assertTrue(out['before_wake']); self.assertFalse(out['user_executed']);self.assertEqual(out['pid'],1)
    def test_negative_fields(self):
        for k,bad in [('PROC_PID',2),('PROC_SIZE',0x808),('PROC_LFLAG',0),('KERNPROC',sample()[0]['PROC']),('ARG_TASK',0),
            ('TASK_ACTIVE',0),('TASK_IPC_ACTIVE',0),('TASK_THREAD_COUNT',2),('TASK_ACTIVE_COUNT',0),('TASK_FLAGS',0),
            ('TASK_RETURN_FLAGS',6),('THREAD_RO_THREAD',sample()[0]['THREAD_RO']),('THREAD_RO_PROC',sample()[0]['KERNPROC']),
            ('THREAD_RO_TASK',sample()[0]['KERNEL_TASK']),('THREAD_STATE',0),('THREAD_STATE',5),('THREAD_STATE',0x101),('THREAD_STATE',0x11),
            ('THREAD_WAIT_EVENT',0),('THREAD_CONT',p.CONT+1),('THREAD_MAP',sample()[0]['KERNEL_MAP']),('MAP_OWNER',sample()[0]['KERNEL_TASK']),
            ('PMAP',sample()[0]['KERNEL_PMAP']),('PMAP_CR3',0),('PMAP_UCR3',sample()[0]['PMAP_CR3']),('PMAP_UCR3',1),
            ('PMAP_MODE',0),('PMAP_EPTP',1),('PMAP_PML4',0),('PMAP_UPML4',sample()[0]['PMAP_PML4']),('KERNEL_MAP_PMAP',sample()[0]['PMAP'])]:
            with self.subTest(field=k,bad=bad):
                v,q,_=sample(); v[k]=bad
                with self.assertRaises(RuntimeError):p.validate(v,q)
    def test_bad_qmp(self):
        v,q,_=sample()
        for bad in (q.replace('CR3=000000000ac88000','CR3=0000000012000000'),q+'CR3=000000000ac88000',q.replace('RBX=','RXX='),q.replace('RSI=0000000000000003','RSI=0000000000000002')):
            with self.assertRaises(RuntimeError):p.validate(v,bad)
    def test_bad_observations(self):
        _,q,d=sample()
        for bad in ('\n'.join(d.splitlines()[1:]),d+'\n'+d.splitlines()[0],d.replace('PID1_PROC_PID 0x00000001','PID1_PROC_PID 0x1')):
            with self.assertRaises(RuntimeError):p.evidence(bad,q,h.debugger_observation)
    def test_pin(self):
        syms={k:[('T' if k in p.TEXT else 'S',a)] for k,a in p.FIXED_SYMBOLS.items()}
        self.assertEqual(p.verify_symbols(syms,h.resolve,p.SHA),p.STOP)
        with self.assertRaises(RuntimeError):p.verify_symbols(syms,h.resolve,'0'*64)
        for k in syms:
            copy=dict(syms);copy[k]=[(syms[k][0][0],syms[k][0][1]+8)]
            with self.subTest(sym=k),self.assertRaises(RuntimeError):p.verify_symbols(copy,h.resolve,p.SHA)
    def test_exclusive_mode(self):
        self.assertEqual(h.select_stage_mode(False,None,False,True),('--real-exec-ramdisk',p.SYMBOL))
        self.assertEqual(h.select_stage_mode(False,p.SYMBOL,False,True),('--real-exec-ramdisk',p.SYMBOL))
        self.assertEqual(h.select_stage_mode(False,None,True),('--real-exec-ramdisk','_bsdinit_task'))
        self.assertEqual(h.select_stage_mode(False,None),('--real','_i386_vm_init'))
        for r,s,e,pre in [(True,None,False,True),(False,None,True,True),(True,None,True,True),
                           (False,'_bsdinit_task',False,True),(False,'_load_init_program',False,True),
                           (False,p.SYMBOL,True,False)]:
            with self.assertRaises(RuntimeError):h.select_stage_mode(r,s,e,pre)
    def test_command_is_only_single_resume_then_read(self):
        syms={k:[('T' if k in p.TEXT else 'S',a)] for k,a in p.FIXED_SYMBOLS.items()}
        for i,(_,name,width) in enumerate(h.MOCKFS_FIELDS):syms.setdefault(name,[('S',p.BASE+0x200000+i*8)])
        m=h.resolve_mockfs_addresses(syms,p.SYMBOL)
        c=h.gdb_commands(pathlib.Path('/tmp/private/gdb.sock'),p.STOP,[],mockfs=m,pid1_prewake=True)
        default=h.gdb_commands(pathlib.Path('/tmp/private/gdb.sock'),p.STOP,[],mockfs=m)
        self.assertNotIn('XNUSTAGE:PID1_',default)
        for addr,guards in [(p.ENTRY,m),(p.STOP,{**m,'guard':p.FIXED_SYMBOLS['_load_init_program']+8}),
                            (p.STOP,{**m,'late_guard':None}),(p.STOP,None)]:
            with self.assertRaises(RuntimeError):h.gdb_commands(pathlib.Path('/tmp/private/gdb.sock'),addr,[],mockfs=guards,pid1_prewake=True)
        self.assertEqual(len(re.findall(r'^hbreak ',c,re.M)),3); self.assertEqual(c.count('\ncontinue\n'),1)
        self.assertIn(f'hbreak *0x{p.STOP:x}',c)
        self.assertIn(f'hbreak *0x{p.FIXED_SYMBOLS["_bsdinit_task"]:x}',c)
        self.assertIn(f'hbreak *0x{p.FIXED_SYMBOLS["_load_init_program"]:x}',c)
        for line in c.splitlines():
            self.assertNotRegex(line,r'^\s*(?:detach|quit|step|next|jump|call|run|set\s+\*)\b')
            self.assertNotRegex(line,r'^\s*set\s+\$(?!p1_|xnustage_ok)')
        self.assertEqual(set(re.findall(r'printf "XNUSTAGE:PID1_([A-Z0-9_]+)',c)),set(p.FIELDS))
        self.assertLessEqual(sum(p.FIELDS.values()),4096)
        self.assertIn('if ($p1_THREAD >=',c);self.assertIn('if ($p1_PMAP >=',c)

class RegisteredRoots(unittest.TestCase):
    def sample(self):
        profile=p.ROOTS
        v,q,_=sample()
        v.update(THREAD_CONT=profile.symbols['_task_wait_to_return'],
            ARENA_BASE=0x9a00000,ARENA_END=0x19a00000,KC_BASE=0x9b00000,BOOT_START=0xac00000,BOOT_LIMIT=0xb400000,
            FIXTURE_ENABLED=1,REGION_COUNT=2,REGION0_BASE=0x9b00,REGION0_END=0xb3ff,REGION0_TYPE=7,REGION0_ATTR=8,
            REGION1_BASE=0xb400,REGION1_END=0x199ff,REGION1_TYPE=7,REGION1_ATTR=8)
        debug='\n'.join(f'XNUSTAGE:PID1_{k} 0x{x:0{p.field_widths(profile)[k]*2}x}' for k,x in v.items())
        return v,q,debug

    def test_exact_profiles_and_new_symbols(self):
        self.assertEqual(p.profile_for(p.SHA),p.ORIGINAL)
        self.assertEqual(p.profile_for(p.ROOTS_SHA),p.ROOTS)
        self.assertIsNone(p.ORIGINAL.host_module_hashes)
        self.assertEqual(len(p.ROOTS.host_module_hashes),2)
        profile=p.ROOTS
        syms={k:[('T' if k in p.TEXT else 'S',a)] for k,a in profile.symbols.items()}
        self.assertEqual(p.verify_symbols(syms,h.resolve,profile.sha),profile.stop)
        with self.assertRaises(RuntimeError):p.verify_symbols(syms,h.resolve,p.SHA)
        old_syms={k:[('T' if k in p.TEXT else 'S',a)] for k,a in p.ORIGINAL.symbols.items()}
        with self.assertRaises(RuntimeError):p.verify_symbols(old_syms,h.resolve,profile.sha)
        for k in syms:
            bad=dict(syms);bad[k]=[(syms[k][0][0],syms[k][0][1]+8)]
            with self.subTest(sym=k),self.assertRaises(RuntimeError):p.verify_symbols(bad,h.resolve,profile.sha)
        with self.assertRaises(RuntimeError):p.profile_for('0'*64)

    def test_new_direct_arena_and_managed_ranges(self):
        profile=p.ROOTS;v,q,d=self.sample();out=p.evidence(d,q,h.debugger_observation,profile)
        self.assertEqual(out['kernel_sha256'],profile.sha)
        self.assertEqual(out['arena']['free_start'],v['BOOT_LIMIT'])
        self.assertFalse(out['user_executed']);self.assertTrue(out['before_wake'])
        with self.assertRaises(RuntimeError):p.validate(v,q,p.ORIGINAL)
        for name,value in [('BOOT_LIMIT',0xb500000),('ARENA_END',0x11e00000),('FIXTURE_ENABLED',0),('REGION_COUNT',0),
            ('REGION_COUNT',3),('REGION1_TYPE',0),('REGION1_ATTR',0),('REGION1_END',0x11fff),('REGION0_BASE',0x9800),
            ('KERNEL_CR3',0xb500000),('PMAP_CR3',0xb300000),('ARENA_BASE',0x9a01000),('KC_BASE',0xac00000)]:
            with self.subTest(field=name),self.assertRaises(RuntimeError):p.validate({**v,name:value},q,profile)
        with self.assertRaises(RuntimeError):p.evidence(d,q,h.debugger_observation,p.ORIGINAL)

    def test_new_gdb_commands_and_guard(self):
        profile=p.ROOTS
        syms={k:[('T' if k in p.TEXT else 'S',a)] for k,a in profile.symbols.items()}
        for i,(_,name,width) in enumerate(h.MOCKFS_FIELDS):syms.setdefault(name,[('S',p.BASE+0x200000+i*8)])
        m=h.resolve_mockfs_addresses(syms,p.SYMBOL)
        c=h.gdb_commands(pathlib.Path('/tmp/private/gdb.sock'),profile.stop,[],mockfs=m,pid1_prewake=True,pid1_profile=profile)
        self.assertEqual(c.count('\ncontinue\n'),1)
        self.assertEqual(len(re.findall(r'^hbreak ',c,re.M)),3)
        for addr in (profile.stop,profile.symbols['_bsdinit_task'],profile.symbols['_load_init_program']):self.assertIn(f'hbreak *0x{addr:x}',c)
        self.assertIn('XNUSTAGE:PID1_ARENA_BASE',c)
        self.assertIn('XNUSTAGE:PID1_REGION1_ATTR',c)
        self.assertEqual(set(re.findall(r'printf "XNUSTAGE:PID1_([A-Z0-9_]+)',c)),set(p.ROOTS_FIELDS))
        with self.assertRaises(RuntimeError):h.gdb_commands(pathlib.Path('/tmp/private/gdb.sock'),profile.stop,[],mockfs=m,pid1_prewake=True)
        with self.assertRaises(RuntimeError):h.gdb_commands(pathlib.Path('/tmp/private/gdb.sock'),p.STOP,[],mockfs=m,pid1_prewake=True,pid1_profile=profile)

if __name__=='__main__':unittest.main(verbosity=2)
