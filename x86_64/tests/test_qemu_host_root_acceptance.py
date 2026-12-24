#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure host acceptance/arena proof fixtures, no VM or process launches."""
import unittest
import importlib.util
import sys
from pathlib import Path
sys.dont_write_bytecode=True
spec=importlib.util.spec_from_file_location('hostroot',Path(__file__).resolve().parents[1]/'scripts/qemu_host_root_acceptance.py')
h=importlib.util.module_from_spec(spec);spec.loader.exec_module(h)

K=0xac88000; F=0x12000000; U=0x12001000

def line(s,i):return f'[{i:6d}.000001][    T1] {s}'
def call(c,a,b):return f'upcall: call={c} a1=0x{a:x} a2=0x{b:x} preempt=0x0 nmi=0 irqoff=0'
def ack(op,f,u,caller=K,kernel=K,gen=None):return f'xnu: PMAP_{op} verified full=0x{f:x} restricted=0x{u:x} caller=0x{caller:x} kernel=0x{kernel:x}'+('' if gen is None else f' generation={gen}')
def proof():return {'kernel_sha256':h.KERNEL_SHA,'before_wake':True,'user_executed':False,'observations':{'PMAP_CR3':F,'PMAP_UCR3':U,'KERNEL_CR3':K},'qmp_registers':{'CR3':K},'arena':{'base':0x9a00000,'end':0x19a00000,'kc':0x9b00000,'scratch':0xac00000,'free_start':0xb400000}}
def serial(parts):return '\n'.join(line(s,i) for i,s in enumerate(parts))
def base():return ['xnu86: owned arena pa=0x9a00000..0x19a00000 (256 MiB), KC=0x9b00000, scratch=0xac00000, free tail=230 MiB',call(210,K,0),f'xnu: task root registry pinned kernel=0x{K:x}',call(844,1,0),call(846,F,U),ack('REGISTER',F,U,gen=1)]
class Test(unittest.TestCase):
 def test_valid(self):
    log=serial(base());out=h.prove(log,proof());self.assertTrue(out['host_verified']);self.assertEqual(out['host_generation'],1)
    self.assertEqual(h.prove(log+'\n'+base()[-1],proof()),out)
 def test_missing_and_duplicate(self):
    for i in range(len(base())):
      with self.subTest(i=i),self.assertRaises(RuntimeError):h.prove(serial(base()[:i]+base()[i+1:]),proof())
    for i in range(len(base())):
      with self.subTest(dup=i),self.assertRaises(RuntimeError):h.prove(serial(base()[:i]+[base()[i]]+base()[i:]),proof())
 def test_contradictions(self):
    for s in (ack('REGISTER',F,U+4096,gen=1),ack('REGISTER',F,U,caller=U,gen=1),ack('REGISTER',F,U,kernel=F,gen=1),ack('REGISTER',F,U,gen=2),ack('REGISTER',F,U),base()[-1]+' garbage'):
      with self.subTest(s=s),self.assertRaises(RuntimeError):h.prove(serial(base()[:-1]+[s]),proof())
    for s in ('xnu: PMAP_REGISTER rejected (-1)','xnu: captured root rejected (-5)','xnu: task root registry pin rejected (-22)','dropped=1',ack('REGISTER',F,U,gen=1)+'\n'+ack('REGISTER',F,U,gen=1)):
      with self.subTest(s=s),self.assertRaises(RuntimeError):h.prove(serial(base())+'\n'+s,proof())
 def test_unregistered(self):
    with self.assertRaises(RuntimeError):h.prove(serial(base()+[call(847,F,U),ack('UNREGISTER',F,U)]),proof())
    other=(F+8192,U+8192); extra=[call(846,*other),ack('REGISTER',*other,gen=2),call(847,*other),ack('UNREGISTER',*other)];self.assertEqual(h.prove(serial(base()+extra),proof())['active_pairs'],1)
    with self.assertRaises(RuntimeError):h.prove(serial(base()+extra+[call(846,*other),ack('REGISTER',*other,gen=2)]),proof())
 def test_bad_precondition(self):
    for p in ({**proof(),'before_wake':False},{**proof(),'user_executed':True},{**proof(),'qmp_registers':{'CR3':F}},{**proof(),'arena':{**proof()['arena'],'base':0x9800000}},{**proof(),'kernel_sha256':'e8ccb9db4801b302437e92f4efe28bceca12693b4d5b22a4e65734cce16e8083'}):
      with self.assertRaises(RuntimeError):h.prove(serial(base()),p)
if __name__=='__main__':unittest.main(verbosity=2)
