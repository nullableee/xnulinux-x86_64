#!/usr/bin/env python3
import importlib.util,re,unittest
from pathlib import Path
import sys
SCRIPTS=Path(__file__).resolve().parents[1]/'scripts'
sys.path.insert(0,str(SCRIPTS))
import qemu_pid1_ast_entry as p
spec=importlib.util.spec_from_file_location('stage',SCRIPTS/'qemu-stage-break.py');h=importlib.util.module_from_spec(spec);spec.loader.exec_module(h)
K=0xac88000; F=0x12000000; U=0x12001000

def sample(profile=p.OLD):
 symbols=p.symbols_for(profile)
 a=p.BASE+0x10000000;v={k:0 for k in p.FIELDS};v.update(
    CPU_DATA=symbols['_scdatas'],CPU_MASTER=symbols['_scdatas'],CPU_SELF=symbols['_scdatas'],CPU_SHADOW=symbols['_cpshadows'],CPU_RUNNING=1,
    PROC=a,KERNPROC=a+0x2000,PROC_SIZE=0x800,PROC_PID=1,PROC_LFLAG=2,TASK=a+0x800,
    KERNEL_TASK=a+0x7000,KERNEL_MAP=a+0x8000,KERNEL_PMAP=a+0x9000,KERNEL_MAP_PMAP=a+0x9000,
    KSTACK_SIZE=0x4000,CPU_STACK=a+0x10000,THREAD_STACK=a+0x10000,CPU_STACK_TOP=a+0x14000,RSP=a+0x13ff0-8,R12=a+0x13ff0,R15=a+0x15000,STACK_RA=p.return_address(profile),RCX=0x1234,RDI=19,RSI=23,HOOK=0xffffffffc0100000,BOOT_CPU_ID=0,REAL_NCPUS=1,MAX_NCPUS=1,CPU_PHYS_NUMBER=17,APIC_FORWARD=17,VIF_SLOT=17,APIC_REVERSE=0,VIRTUAL_IF=0,
    THREAD=a+0x4000,THREAD_RO=a+0x5000,THREAD_RO_THREAD=a+0x4000,THREAD_RO_PROC=a,THREAD_RO_TASK=a+0x800,THREAD_MAP=a+0x6000,TASK_MAP=a+0x6000,MAP_OWNER=a+0x800,
    THREAD_STATE=4,THREAD_AST=0x80,CPU_AST=0x80,THREAD_ISS=a+0x15000,SAVED_FLAVOR=0xf,SAVED_CS=0x2b,SAVED_SS=0x23,SAVED_RFLAGS=0x200,
    TASK_ACTIVE=1,TASK_IPC_ACTIVE=1,TASK_THREAD_COUNT=1,TASK_ACTIVE_COUNT=1,TASK_FLAGS=0x800000,TASK_RETURN_FLAGS=7,
    PMAP=a+0xa000,PMAP_CR3=F,PMAP_UCR3=U,KERNEL_CR3=K,PMAP_PML4=a+0xb000,PMAP_UPML4=a+0xc000,PMAP_MODE=1,
    CPU_TASK_MAP=1,SHADOW_TASK_MAP=1,CPU_ACTIVE_CR3=K,CPU_TASK_CR3=F,CPU_KERNEL_CR3=K,CPU_UCR3=U,SHADOW_TASK_CR3=F,SHADOW_KERNEL_CR3=K,SHADOW_UCR3=U,
    ARENA_BASE=0x9a00000,ARENA_END=0x19a00000,KC_BASE=0x9b00000,BOOT_START=0xac00000,BOOT_LIMIT=0xb400000,FIXTURE_ENABLED=1,
    REGION_COUNT=2,REGION0_BASE=0x9b00,REGION0_END=0xb3ff,REGION0_TYPE=7,REGION0_ATTR=8,REGION1_BASE=0xb400,REGION1_END=0x199ff,REGION1_TYPE=7,REGION1_ATTR=8)
 q='\nCPU#0\n'+ ' '.join(f'{k}={v[k]:016x}' for k in ('RSP','RBP','R12','R15','RCX','RDI','RSI'))+f'\nRIP={p.STOP:016x} RFL=00000082 [--S----] CPL=0 II=0\nCS =0008 0000000000000000 ffffffff\nSS =0010 0000000000000000 ffffffff\nGS =0000 {v["CPU_DATA"]:016x} 00000000 00000000\nCR3={F:016x}\n'
 debug='\n'.join(f'XNUSTAGE:ASTENTRY_{k} 0x{x:0{p.FIELDS[k]*2}x}' for k,x in v.items());return v,q,debug

def serial(parts):return '\n'.join(f'[{i:6d}.000001][    T1] {s}' for i,s in enumerate(parts))
def call(c,a,b):return f'upcall: call={c} a1=0x{a:x} a2=0x{b:x} preempt=0x0 nmi=0 irqoff=0'
def ack(op,f,u,caller=K,kernel=K,gen=None):return f'xnu: PMAP_{op} verified full=0x{f:x} restricted=0x{u:x} caller=0x{caller:x} kernel=0x{kernel:x}'+('' if gen is None else f' generation={gen}')
def lifecycle():return ['xnu86: owned arena pa=0x9a00000..0x19a00000 (256 MiB), KC=0x9b00000, scratch=0xac00000, free tail=230 MiB',call(210,K,0),f'xnu: task root registry pinned kernel=0x{K:x}',call(844,1,0),call(846,F,U),ack('REGISTER',F,U,gen=1)]

class Test(unittest.TestCase):
 def test_valid(self):
    v,q,d=sample();proof=p.evidence(d,q,h.debugger_observation);self.assertEqual(proof['pid'],1);self.assertTrue(proof['ast_entry']);self.assertTrue(proof['before_ast_body']);self.assertTrue(proof['ast_interrupt_assertion_would_pass']);self.assertEqual(proof['virtual_if_slot'],17);self.assertFalse(proof['before_wake']);self.assertFalse(proof['user_executed']);self.assertEqual(proof['qmp_registers']['CR3'],F)
    # Native save-frame user selectors are recorded, not hardware CPL3.
    self.assertEqual(proof['observations']['SAVED_CS'],0x2b);self.assertEqual(proof['hardware_cpl'],0)
 def test_vif_one_is_diagnostic_not_assertion_execution(self):
    v,q,d=sample();v['VIRTUAL_IF']=1;proof=p.validate(v,q)
    self.assertTrue(proof['ast_entry']);self.assertTrue(proof['before_ast_body']);self.assertFalse(proof['ast_interrupt_assertion_would_pass']);self.assertEqual(proof['hardware_if'],0);self.assertEqual(proof['virtual_if'],1)
    self.assertTrue(h.root_acceptance.prove(serial(lifecycle()),proof,ast=True)['host_verified'])
 def test_bad_fields(self):
    v,q,_=sample()
    for key,bad in [('CPU_DATA',v['CPU_DATA']+8),('CPU_SELF',0),('CPU_MASTER',0),('CPU_SHADOW',0),('CPU_NUMBER',1),('CPU_INT_STATE',1),('CPU_PREEMPT',1),('CPU_INT_LEVEL',1),('CPU_RUNNING',0),('R12',0),('R15',0),('RBP',1),('VIF_SLOT',0),('CPU_PHYS_NUMBER',256),('APIC_FORWARD',0),('APIC_REVERSE',1),('VIRTUAL_IF',2),('HOOK',0),('REAL_NCPUS',2),('MAX_NCPUS',2),('BOOT_CPU_ID',1),('STACK_RA',p.return_address(p.OLD)+1),('CPU_STACK_TOP',v['CPU_STACK_TOP']+8),('THREAD_STACK',0),('KSTACK_SIZE',0),('PROC_PID',2),('PROC_LFLAG',0),('PROC_SIZE',0x808),('TASK_ACTIVE_COUNT',2),('TASK_IPC_ACTIVE',0),('TASK_RETURN_FLAGS',8),('THREAD_RO_TASK',v['KERNEL_TASK']),('THREAD_MAP',v['KERNEL_MAP']),('THREAD_STATE',1),('THREAD_STATE',5),('THREAD_WAIT_EVENT',1),('THREAD_WAIT_RESULT',1),('THREAD_CONT',p.STOP),('THREAD_PARAM',1),('THREAD_AST',0),('CPU_AST',0),('SAVED_FLAVOR',14),('SAVED_RIP',1),('SAVED_RSP',1),('SAVED_RFLAGS',0x202),('PMAP_MODE',0),('CPU_TASK_MAP',0),('PMAP_EPTP',1),('PMAP_PAGEZERO',1),('NO_SHARED_CR3',1),('CPU_PAGEZERO',1),('PMAP_CR3',K),('CPU_TASK_CR3',K),('CPU_UCR3',F),('SHADOW_TASK_CR3',K),('SHADOW_UCR3',F),('BOOT_LIMIT',0xb500000),('FIXTURE_ENABLED',0),('REGION1_TYPE',0),('REGION1_END',0x11fff)]:
        with self.subTest(field=key),self.assertRaises(RuntimeError):p.validate({**v,key:bad},q)
 def test_wrong_hardware(self):
    v,q,d=sample()
    for bad in (q.replace(f'CR3={F:016x}',f'CR3={K:016x}'),q.replace(f'CR3={F:016x}',f'CR3={U:016x}'),q.replace('CPL=0','CPL=3'),q.replace('CS =0008','CS =002b'),q.replace('RFL=00000082','RFL=00000282'),q.replace('SS =0010','SS =0023'),q.replace(f'GS =0000 {v["CPU_DATA"]:016x}','GS =0000 ffffff8000100000'),q.replace(f'RIP={p.STOP:016x}',f'RIP={p.guards(p.OLD)["late_guard"]:016x}'),q+'\nCPU#1\n'):
        with self.assertRaises(RuntimeError):p.validate(v,bad)
    with self.assertRaises(RuntimeError):p.evidence(d+'\n'+d.splitlines()[0],q,h.debugger_observation)
 def test_exact_pins_and_four_breakpoints(self):
    syms={k:[('T' if k in p.text_for(p.OLD) else 'S',a)] for k,a in p.symbols_for(p.OLD).items()};self.assertEqual(p.verify_symbols(syms,h.resolve,p.OLD.sha),p.STOP)
    with self.assertRaises(RuntimeError):p.verify_symbols(syms,h.resolve,'0'*64)
    for key in syms:
        bad=dict(syms);bad[key]=[(syms[key][0][0],syms[key][0][1]+8)]
        with self.subTest(key=key),self.assertRaises(RuntimeError):p.verify_symbols(bad,h.resolve,p.OLD.sha)
    for i,(_,name,width) in enumerate(h.MOCKFS_FIELDS):syms.setdefault(name,[('S',p.BASE+0x200000+i*8)])
    m=h.resolve_mockfs_addresses(syms,p.SYMBOL);c=h.gdb_commands(Path('/tmp/private/gdb.sock'),p.STOP,[],mockfs=m,pid1_ast_entry=True,pid1_profile=h.ast.OLD)
    self.assertEqual(c.count('\ncontinue\n'),1);self.assertEqual(len(re.findall(r'^hbreak ',c,re.M)),4)
    for addr in [p.STOP,*p.guards(p.OLD).values()]:self.assertIn(f'hbreak *0x{addr:x}',c)
    self.assertEqual(set(re.findall(r'printf "XNUSTAGE:ASTENTRY_([A-Z0-9_]+)',c)),set(p.FIELDS))
    for line in c.splitlines():self.assertNotRegex(line,r'^\s*(?:detach|quit|step|next|jump|call|run|set\s+\*)\b');self.assertNotRegex(line,r'^\s*set\s+\$(?!ast_|xnustage_ok)')
    for key in p.guards(p.OLD):
        with self.assertRaises(RuntimeError):h.gdb_commands(Path('/tmp/private/gdb.sock'),p.STOP,[],mockfs={**m,key:None},pid1_ast_entry=True,pid1_profile=h.ast.OLD)
 def test_patched_profile_and_certification(self):
    for profile in (p.OLD,p.FIXED):
        syms={k:[('T' if k in p.text_for(profile) else 'S',a)] for k,a in p.symbols_for(profile).items()}
        self.assertEqual(p.verify_symbols(syms,h.resolve,profile.sha),p.STOP)
        for k in syms:
            bad=dict(syms);bad[k]=[(syms[k][0][0],syms[k][0][1]+8)]
            with self.subTest(key=k,profile=profile.sha),self.assertRaises(RuntimeError):p.verify_symbols(bad,h.resolve,profile.sha)
        for i,(_,name,width) in enumerate(h.MOCKFS_FIELDS):syms.setdefault(name,[('S',p.BASE+0x200000+i*8)])
        m=h.resolve_mockfs_addresses(syms,p.SYMBOL);c=h.gdb_commands(Path('/tmp/private/gdb.sock'),p.STOP,[],mockfs=m,pid1_ast_entry=True,pid1_profile=profile)
        self.assertEqual(c.count('\ncontinue\n'),1);self.assertEqual(len(re.findall(r'^hbreak ',c,re.M)),4)
        for address in [p.STOP,*p.guards(profile).values()]:self.assertIn(f'hbreak *0x{address:x}',c)
        v,q,d=sample(profile);proof=p.evidence(d,q,h.debugger_observation,profile);host=h.root_acceptance.prove(serial(lifecycle()),proof,ast=True)
        p.require_corrected(proof,host,profile)
        self.assertEqual(proof['kernel_sha256'],profile.sha)
        self.assertEqual(proof['observations']['STACK_RA'],p.return_address(profile))
        v['VIRTUAL_IF']=1;proof=p.validate(v,q,profile);host=h.root_acceptance.prove(serial(lifecycle()),proof,ast=True)
        if profile==p.FIXED:
            with self.assertRaisesRegex(RuntimeError,'correction not certified'):p.require_corrected(proof,host,profile)
        else:p.require_corrected(proof,host,profile)
        with self.assertRaises(RuntimeError):h.root_acceptance.prove(serial(lifecycle()),proof,ring0=True,ast=True)
    with self.assertRaises(RuntimeError):p.profile_for('0'*64)
    with self.assertRaises(RuntimeError):h.pid1.profile_for(p.FIXED.sha)
 def test_same_run_host_acceptance(self):
    _,q,d=sample();proof=p.evidence(d,q,h.debugger_observation);out=h.root_acceptance.prove(serial(lifecycle()),proof,ast=True);self.assertTrue(out['host_verified']);self.assertEqual(out['active_full_cr3'],hex(F));self.assertFalse(out['before_wake'])
    for i in range(len(lifecycle())):
        with self.subTest(missing=i),self.assertRaises(RuntimeError):h.root_acceptance.prove(serial(lifecycle()[:i]+lifecycle()[i+1:]),proof,ast=True)
    for bad in (lifecycle()[:-1]+[ack('REGISTER',F,U+4096,gen=1)],lifecycle()[:-1]+[ack('REGISTER',F,U,kernel=F,gen=1)],lifecycle()+[call(847,F,U),ack('UNREGISTER',F,U)],lifecycle()+['xnu: captured root rejected (-1)']):
        with self.assertRaises(RuntimeError):h.root_acceptance.prove(serial(bad),proof,ast=True)
    for bad in ({**proof,'before_wake':True},{**proof,'ast_entry':False},{**proof,'before_ast_body':False},{**proof,'user_executed':True},{**proof,'qmp_registers':{**proof['qmp_registers'],'CR3':K}}):
        with self.assertRaises(RuntimeError):h.root_acceptance.prove(serial(lifecycle()),bad,ast=True)
if __name__=='__main__':unittest.main(verbosity=2)
