#!/usr/bin/env python3
import importlib.util,re,unittest
from pathlib import Path
import sys
SCRIPTS=Path(__file__).resolve().parents[1]/'scripts'
sys.path.insert(0,str(SCRIPTS))
import qemu_pid1_entitlement_entry as p
spec=importlib.util.spec_from_file_location('stage',SCRIPTS/'qemu-stage-break.py');h=importlib.util.module_from_spec(spec);spec.loader.exec_module(h)
K=0xac88000; F=0x12000000; U=0x12001000

def sample():
 a=p.BASE+0x10000000;v={k:0 for k in p.FIELDS};v.update(
    CPU_DATA=p.SYMS['_scdatas'],CPU_MASTER=p.SYMS['_scdatas'],CPU_SELF=p.SYMS['_scdatas'],CPU_SHADOW=p.SYMS['_cpshadows'],CPU_RUNNING=1,
    PROC=a,KERNPROC=a+0x2000,PROC_SIZE=0x800,PROC_PID=1,PROC_LFLAG=2,TASK=a+0x800,
    KERNEL_TASK=a+0x7000,KERNEL_MAP=a+0x8000,KERNEL_PMAP=a+0x9000,KERNEL_MAP_PMAP=a+0x9000,
    KSTACK_SIZE=0x4000,CPU_STACK=a+0x10000,THREAD_STACK=a+0x10000,CPU_STACK_TOP=a+0x14000,RSP=a+0x13db0-0x58,RBP=a+0x13db0,R12=a+0x13ff0,R15=a+0x4000,RBX=a,RAX=0,STACK_RA=p.RA,VALIDATION_FRAME_RA=p.VALIDATION_RA,HOST_FRAME=a+0x13f00,HOST_FRAME_RA=p.HOST_RA,UX_FRAME=a+0x13f20,UX_FRAME_RA=p.UX_RA,BSDINIT_FRAME=a+0x13f40,BSDINIT_FRAME_RA=p.BSDINIT_RA,BSD_FRAME=a+0x13f80,BSD_FRAME_RA=p.BSD_AST_RA,AST_FRAME=a+0x13fb0,AST_FRAME_RA=p.AST_RA,AST_SAVED_ISS=a+0x15000,BSD_AST_REASON=0x80,BSD_INIT_DONE=1,POST_ARGS=0,UX_HANDLER_PORT=a+0x16000,REQUEST_PORT=a+0x16000,HOST_REQUEST_PORT=a+0x16000,REQUEST_MASK=0x9fe,REQUEST_BEHAVIOR=0x80000001,HOST_SAVED_R14=p.SYMS["_realhost"],UX_EXC_PORT=0,UX_EXC_FLAVOR=0,UX_EXC_BEHAVIOR=0x80000001,WIRE_COUNT_ON_BOOT=512,WIRE_COUNT=532,EXEC_LOG_HANDLE=0,LOCK_TRACE=0,PROC_COMM=0x74696e69,PROC_NAME=0x74696e69,RCX=0x1234,RDI=p.ENTITLEMENT,RSI=23,HOOK=0xffffffffc0100000,BOOT_CPU_ID=0,REAL_NCPUS=1,MAX_NCPUS=1,CPU_PHYS_NUMBER=17,APIC_FORWARD=17,VIF_SLOT=17,APIC_REVERSE=0,VIRTUAL_IF=1,
    THREAD=a+0x4000,THREAD_RO=a+0x5000,THREAD_RO_THREAD=a+0x4000,THREAD_RO_PROC=a,THREAD_RO_TASK=a+0x800,THREAD_MAP=a+0x6000,TASK_MAP=a+0x6000,MAP_OWNER=a+0x800,
    THREAD_STATE=4,THREAD_AST=0,CPU_AST=0,THREAD_ISS=a+0x15000,SAVED_FLAVOR=0xf,SAVED_CS=0x2b,SAVED_SS=0x23,SAVED_RFLAGS=0x200,
    TASK_ACTIVE=1,TASK_IPC_ACTIVE=1,TASK_THREAD_COUNT=1,TASK_ACTIVE_COUNT=1,TASK_FLAGS=0x800000,TASK_RETURN_FLAGS=4,
    PMAP=a+0xa000,PMAP_CR3=F,PMAP_UCR3=U,KERNEL_CR3=K,PMAP_PML4=a+0xb000,PMAP_UPML4=a+0xc000,PMAP_MODE=1,
    CPU_TASK_MAP=1,SHADOW_TASK_MAP=1,CPU_ACTIVE_CR3=K,CPU_TASK_CR3=F,CPU_KERNEL_CR3=K,CPU_UCR3=U,SHADOW_TASK_CR3=F,SHADOW_KERNEL_CR3=K,SHADOW_UCR3=U,
    ARENA_BASE=0x9a00000,ARENA_END=0x19a00000,KC_BASE=0x9b00000,BOOT_START=0xac00000,BOOT_LIMIT=0xb400000,FIXTURE_ENABLED=1,
    REGION_COUNT=2,REGION0_BASE=0x9b00,REGION0_END=0xb3ff,REGION0_TYPE=7,REGION0_ATTR=8,REGION1_BASE=0xb400,REGION1_END=0x199ff,REGION1_TYPE=7,REGION1_ATTR=8)
 for i,off in enumerate((0,8,16,24,32,36)):v['ENTITLEMENT_'+str(i)]=int.from_bytes(p.ENTITLEMENT_BYTES[off:off+(8 if i<4 else 4 if i==4 else 1)],'little')
 q='\nCPU#0\n'+ ' '.join(f'{k}={v[k]:016x}' for k in ('RSP','RBP','R12','R15','RBX','RAX','RCX','RDI','RSI'))+f'\nRIP={p.STOP:016x} RFL=00000082 [--S----] CPL=0 II=0\nCS =0008 0000000000000000 ffffffff\nSS =0010 0000000000000000 ffffffff\nGS =0000 {v["CPU_DATA"]:016x} 00000000 00000000\nCR3={F:016x}\n'
 debug='\n'.join(f'XNUSTAGE:ENTITLEMENTENTRY_{k} 0x{x:0{p.FIELDS[k]*2}x}' for k,x in v.items());return v,q,debug

def serial(parts):return '\n'.join(f'[{i:6d}.000001][    T1] {s}' for i,s in enumerate(parts))
def call(c,a,b):return f'upcall: call={c} a1=0x{a:x} a2=0x{b:x} preempt=0x0 nmi=0 irqoff=0'
def ack(op,f,u,caller=K,kernel=K,gen=None):return f'xnu: PMAP_{op} verified full=0x{f:x} restricted=0x{u:x} caller=0x{caller:x} kernel=0x{kernel:x}'+('' if gen is None else f' generation={gen}')
def lifecycle():return ['xnu86: owned arena pa=0x9a00000..0x19a00000 (256 MiB), KC=0x9b00000, scratch=0xac00000, free tail=230 MiB',call(210,K,0),f'xnu: task root registry pinned kernel=0x{K:x}',call(844,1,0),call(846,F,U),ack('REGISTER',F,U,gen=1)]

class Test(unittest.TestCase):
 def test_valid(self):
    v,q,d=sample();proof=p.evidence(d,q,h.debugger_observation)
    self.assertTrue(proof['entitlement_entry']);self.assertTrue(proof['before_load_body']);self.assertTrue(proof['ast_handler_entered']);self.assertTrue(proof['before_entitlement_body']);self.assertTrue(proof['missing_amfi_interface']);self.assertEqual(proof['entitlement'],p.ENTITLEMENT_BYTES[:-1].decode());self.assertTrue(proof['bsd_ast_interrupts_unmasked']);self.assertFalse(proof['user_executed']);self.assertEqual(proof['hardware_if'],0);self.assertEqual(proof['virtual_if'],1);self.assertEqual(proof['qmp_registers']['CR3'],F)
    host=h.root_acceptance.prove(serial(lifecycle()),proof,entitlement_entry=True);p.require_entitlement_entry(proof,host)
    self.assertTrue(host['host_verified']);self.assertTrue(host['entitlement_entry'])
 def test_present_provider_keeps_diagnostic_not_missing_provider_certification(self):
    v,q,d=sample();v['AMFI']=v['PROC'];proof=p.validate(v,q);host=h.root_acceptance.prove(serial(lifecycle()),proof,entitlement_entry=True)
    self.assertFalse(proof['missing_amfi_interface'])
    with self.assertRaises(RuntimeError):p.require_entitlement_entry(proof,host)
 def test_frames_native_graph_and_apic(self):
    v,q,d=sample()
    for key,bad in [('BSD_INIT_DONE',0),('BSD_AST_REASON',0),('RSP',v['RSP']+8),('RBP',v['RBP']+8),('RDI',v['PROC']+8),('UX_HANDLER_PORT',0),('REQUEST_PORT',0),('HOST_REQUEST_PORT',0),('REQUEST_MASK',0),('REQUEST_BEHAVIOR',1),('REQUEST_TASK',1),('REQUEST_HARDENED',1),('HOST_SAVED_R15',1),('HOST_SAVED_R14',1),('ENTITLEMENT_0',0),('ENTITLEMENT_5',1),('VALIDATION_FRAME_RA',0),('HOST_FRAME',0),('HOST_FRAME_RA',0),('UX_FRAME',0),('UX_FRAME_RA',0),('BSDINIT_FRAME',0),('EXEC_LOG_HANDLE',1),('LOCK_TRACE',1),('PROC_COMM',0),('PROC_NAME',0),('PROC_COMM_NUL',1),('PROC_NAME_NUL',1),('STACK_RA',p.RA+1),('BSDINIT_FRAME_RA',p.BSDINIT_RA+1),('BSD_FRAME',v['BSD_FRAME']+8),('BSD_FRAME_RA',p.BSD_AST_RA+1),('AST_FRAME',v['AST_FRAME']+8),('AST_FRAME_PREV',1),('AST_FRAME_RA',p.AST_RA+1),('AST_SAVED_ISS',v['THREAD_ISS']+8),('CPU_STACK_TOP',v['RBP']),('THREAD_STACK',0),('CPU_DATA',0),('CPU_SELF',0),('CPU_INT_LEVEL',1),('CPU_PREEMPT',1),('CPU_PHYS_NUMBER',256),('APIC_FORWARD',0),('APIC_REVERSE',1),('VIF_SLOT',0),('VIRTUAL_IF',2),('TASK_RETURN_FLAGS',5),('THREAD_AST',0x80),('CPU_AST',0x80),('THREAD_STATE',1),('PROC_PID',2),('SAVED_RIP',1),('SAVED_RSP',1),('SAVED_RFLAGS',0x202),('PMAP_CR3',K),('CPU_TASK_CR3',K),('CPU_UCR3',F),('REGION1_END',0x11fff),('FIXTURE_ENABLED',0)]:
        with self.subTest(field=key),self.assertRaises(RuntimeError):p.validate({**v,key:bad},q)
 def test_wrong_hardware(self):
    v,q,d=sample()
    for bad in (q.replace(f'CR3={F:016x}',f'CR3={K:016x}'),q.replace(f'CR3={F:016x}',f'CR3={U:016x}'),q.replace('CPL=0','CPL=3'),q.replace('CS =0008','CS =002b'),q.replace('RFL=00000082','RFL=00000282'),q.replace('SS =0010','SS =0023'),q.replace(f'GS =0000 {v["CPU_DATA"]:016x}','GS =0000 ffffff8000100000'),q.replace(f'RIP={p.STOP:016x}',f'RIP={p.GUARDS["late_guard"]:016x}'),q+'\nCPU#1\n'):
        with self.assertRaises(RuntimeError):p.validate(v,bad)
    with self.assertRaises(RuntimeError):p.evidence(d+'\n'+d.splitlines()[0],q,h.debugger_observation)
 def test_exact_pins_and_four_breakpoints(self):
    syms={k:[('T' if k in p.TEXT else 'S',a)] for k,a in p.SYMS.items()};self.assertEqual(p.verify_symbols(syms,h.resolve,p.SHA),p.STOP)
    with self.assertRaises(RuntimeError):p.verify_symbols(syms,h.resolve,'0'*64)
    for key in syms:
        bad=dict(syms);bad[key]=[(syms[key][0][0],syms[key][0][1]+8)]
        with self.subTest(key=key),self.assertRaises(RuntimeError):p.verify_symbols(bad,h.resolve,p.SHA)
    for i,(_,name,width) in enumerate(h.MOCKFS_FIELDS):syms.setdefault(name,[('S',p.BASE+0x200000+i*8)])
    m=h.resolve_mockfs_addresses(syms,p.SYMBOL);c=h.gdb_commands(Path('/tmp/private/gdb.sock'),p.STOP,[],mockfs=m,pid1_entitlement_entry=True,pid1_profile=h.entitlement.PROFILE)
    self.assertEqual(c.count('\ncontinue\n'),1);self.assertEqual(len(re.findall(r'^hbreak ',c,re.M)),4)
    for addr in [p.STOP,*p.GUARDS.values()]:self.assertIn(f'hbreak *0x{addr:x}',c)
    self.assertEqual(set(re.findall(r'printf "XNUSTAGE:ENTITLEMENTENTRY_([A-Z0-9_]+)',c)),set(p.FIELDS))
    for line in c.splitlines():self.assertNotRegex(line,r'^\s*(?:detach|quit|step|next|jump|call|run|set\s+\*)\b');self.assertNotRegex(line,r'^\s*set\s+\$(?!ast_|xnustage_ok)')
    for key in p.GUARDS:
        with self.assertRaises(RuntimeError):h.gdb_commands(Path('/tmp/private/gdb.sock'),p.STOP,[],mockfs={**m,key:None},pid1_entitlement_entry=True,pid1_profile=h.entitlement.PROFILE)
 def test_same_run_host_acceptance(self):
    _,q,d=sample();proof=p.evidence(d,q,h.debugger_observation);out=h.root_acceptance.prove(serial(lifecycle()),proof,entitlement_entry=True);self.assertTrue(out['host_verified']);self.assertEqual(out['active_full_cr3'],hex(F));self.assertFalse(out['before_wake'])
    for i in range(len(lifecycle())):
        with self.subTest(missing=i),self.assertRaises(RuntimeError):h.root_acceptance.prove(serial(lifecycle()[:i]+lifecycle()[i+1:]),proof,entitlement_entry=True)
    for bad in (lifecycle()[:-1]+[ack('REGISTER',F,U+4096,gen=1)],lifecycle()[:-1]+[ack('REGISTER',F,U,kernel=F,gen=1)],lifecycle()+[call(847,F,U),ack('UNREGISTER',F,U)],lifecycle()+['xnu: captured root rejected (-1)']):
        with self.assertRaises(RuntimeError):h.root_acceptance.prove(serial(bad),proof,entitlement_entry=True)
    for bad in ({**proof,'before_wake':True},{**proof,'entitlement_entry':False},{**proof,'before_load_body':False},{**proof,'ast_handler_entered':False},{**proof,'user_executed':True},{**proof,'qmp_registers':{**proof['qmp_registers'],'CR3':K}}):
        with self.assertRaises(RuntimeError):h.root_acceptance.prove(serial(lifecycle()),bad,entitlement_entry=True)
 def test_interleaved_host_journal_never_certifies_direct_proof(self):
    # Reproduce the observed failure mode with a valid later PID1 pair:
    # an earlier synchronous ack embedded in an observer line cannot be
    # promoted to an authoritative journal record or repaired from ring text.
    _,q,d=sample();proof=p.evidence(d,q,h.debugger_observation)
    prefix=lifecycle()[:4];old_f=F+0x2000;old_u=U+0x2000
    history=prefix+[call(846,old_f,old_u),ack('REGISTER',old_f,old_u,gen=1),call(846,F,U),ack('REGISTER',F,U,gen=2)]
    lines=serial(history).splitlines()
    self.assertTrue(h.root_acceptance.prove('\n'.join(lines),proof,entitlement_entry=True)['host_verified'])
    lines[5]='phase: 24 partial ring record '+lines[5]
    lines.append(ack('REGISTER',old_f,old_u,gen=1))
    with self.assertRaisesRegex(RuntimeError,'invalid or interleaved root lifecycle call'):
        h.root_acceptance.prove('\n'.join(lines),proof,entitlement_entry=True)
    self.assertTrue(proof['missing_amfi_interface']);self.assertTrue(proof['before_entitlement_body'])
    self.assertFalse(proof['user_executed'])
    with self.assertRaises(RuntimeError):p.require_entitlement_entry(proof,{})
if __name__=='__main__':unittest.main(verbosity=2)
