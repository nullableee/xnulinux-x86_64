#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact native PID1 AST entry before virtual interrupt assertion."""
import re
import importlib.util
from pathlib import Path
from types import MappingProxyType

# Explicit sibling load works when the stage controller itself is loaded by
# a pure test via importlib, without modifying Python's global import path.
_spec = importlib.util.spec_from_file_location("qemu_pid1_prewake", Path(__file__).resolve().with_name("qemu_pid1_prewake.py"))
common = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(common)

# AST-only exact profiles. The patched profile is not exposed as a
# pre-wake/Ring0 fixture until those exact boundaries have been tested.
OLD = common.ROOTS
FIXED = common.ROOTS._replace(
    sha='12e2f5746a782f87b0db54d5844914d171d8072588a91d69dcc088b8f4214b3c',
    entry=0xffffff8000903430, stop=0xffffff80009034d4,
    symbols=MappingProxyType({**common.ROOTS.symbols,
        '_bsd_utaskbootstrap':0xffffff8000903430,
        '_bsdinit_task':0xffffff80009034e0,
        '_load_init_program':0xffffff800093a710}))
PROFILES=MappingProxyType({p.sha:p for p in (OLD,FIXED)})
SYMBOL='_ast_taken_user'
STOP=0xffffff8000345ca0
# Exact linked native code and globals reviewed independently. No arbitrary
# address/offset selection, no debug guest function execution or mutation.
EXTRA_SYMBOLS={
    '_thread_bootstrap_return':0xffffff8000583c35,
    '_ret_to_user':0xffffff80005a4460,
    '_return_to_user':0xffffff80005a4450,
    '_call_continuation':0xffffff8000585760,
    '_current_thread':0xffffff8000584fe0,
    '_cpu_data_ptr':0xffffff8000e89e10,
    '_cpu_data_master':0xffffff8000e89e00,
    '_scdatas':0xffffff8000e1de00,
    '_cpshadows':0xffffff800010d000,
    '_no_shared_cr3':0xffffff8000f4eb04,
    '_pmap_pcid_ncpus':0xffffff8000f50588,
    '_kernel_stack_size':0xffffff800111dff0,
    '_ast_taken_user':0xffffff8000345ca0,
    '_return_from_trap':0xffffff80005a45d0,
    '_thread_exception_return':0xffffff8000583c3a,
    '_ml_get_interrupts_enabled':0xffffff80005846b0,
    '_linux64_x86_apic_id':0xffffff800057ece0,
    '_i386_smp_init':0xffffff800059d3c0,
    '_linux64_hook':0xffffff8001071670,
    '_linux64_vint':0xffffff8001071680,
    '_boot_cpu_id':0xffffff800111d8b8,
    '_real_ncpus':0xffffff8000e8a010,
    '_max_ncpus':0xffffff8000e8a014,
    '_cpu_to_lapic':0xffffff80010721d0,
    '_lapic_to_cpu':0xffffff80010722d0,
}
BASE_TEXT=common.TEXT|{'_thread_bootstrap_return','_ret_to_user','_return_to_user','_call_continuation','_current_thread','_ast_taken_user','_return_from_trap','_thread_exception_return','_ml_get_interrupts_enabled','_linux64_x86_apic_id','_i386_smp_init'}
def profile_for(expected):
    require(expected in PROFILES,'AST entry fixture requires exact audited 0040/0041 kernel SHA')
    return PROFILES[expected]

def symbols_for(profile):
    require(profile==profile_for(profile.sha),'unauthenticated AST profile')
    result={**profile.symbols,**EXTRA_SYMBOLS}
    if profile==FIXED:result['_ml_set_interrupts_enabled']=0xffffff80005844f0
    return result

def text_for(profile):
    return BASE_TEXT | ({'_ml_set_interrupts_enabled'} if profile==FIXED else set())

def return_address(profile):
    require(profile==profile_for(profile.sha),'unauthenticated AST profile')
    return 0xffffff80005a4681 if profile==FIXED else 0xffffff80005a465d

def guards(profile):
    syms=symbols_for(profile)
    return {'guard':syms['_load_init_program'],'late_guard':syms['_return_to_user'],'return_guard':syms['_ret_to_user']}
BASE=common.BASE;MAXPTR=common.MAXPTR;GUEST_RAM=common.GUEST_RAM

def require(ok,why):
    if not ok:raise RuntimeError(why)

def verify_symbols(symbols,resolve,expected):
    profile=profile_for(expected)
    for name,address in symbols_for(profile).items():
        require(resolve(symbols,name,name in text_for(profile))==address,'pinned AST entry symbol mismatch: '+name)
    return STOP

def observations(profile=OLD):
    SYMS=symbols_for(profile)
    fields={};lines=[];level=1
    def line(s):lines.append('  '*level+s)
    def emit(name,width,expr):
        require(name not in fields,'duplicate AST entry field')
        fields[name]=width;ctype={1:'unsigned char',4:'unsigned int',8:'unsigned long long'}[width]; fmt={1:'%02x',4:'%08x',8:'%016llx'}[width]
        line(f'set $ast_{name} = ({ctype})({expr})')
        line(f'printf "XNUSTAGE:ASTENTRY_{name} 0x{fmt}\\n", $ast_{name}')
    def mem(name,width,base,off=0):
        ctype={1:'unsigned char',4:'unsigned int',8:'unsigned long long'}[width]
        emit(name,width,f'*({ctype}*)({base} + 0x{off:x})')
    def ptr_guard(*names,extra=None):
        nonlocal level
        tests=[f'$ast_{n} >= 0x{BASE:x} && $ast_{n} <= 0x{MAXPTR:x} && ($ast_{n} & 7) == 0' for n in names]
        if extra:tests.append(extra)
        line('if '+' && '.join('('+t+')' for t in tests));level+=1
    def end_guard():
        nonlocal level
        level-=1;line('else');level+=1;line('set $xnustage_ok = 0');level-=1;line('end')
    for reg in ('rsp','rbp','r12','r15','rcx','rdi','rsi'):emit(reg.upper(),8,'$'+reg)
    fixed=[('CPU_DATA','_cpu_data_ptr',8),('CPU_MASTER','_cpu_data_master',8),('PROC','_initproc',8),('KERNPROC','_kernproc',8),('PROC_SIZE','_proc_struct_size',8),('KERNEL_TASK','_kernel_task',8),('KERNEL_MAP','_kernel_map',8),('KERNEL_PMAP','_kernel_pmap',8),('KSTACK_SIZE','_kernel_stack_size',8),('NO_SHARED_CR3','_no_shared_cr3',4),('PCID_NCPUS','_pmap_pcid_ncpus',4),('HOOK','_linux64_hook',8),('BOOT_CPU_ID','_boot_cpu_id',4),('REAL_NCPUS','_real_ncpus',4),('MAX_NCPUS','_max_ncpus',4),('APIC_FORWARD','_cpu_to_lapic',4),('ARENA_BASE','_hosted_ram_base',8),('ARENA_END','_hosted_ram_end',8),('KC_BASE','_hosted_kc_base',8),('BOOT_START','_hosted_boot_start',8),('BOOT_LIMIT','_hosted_boot_limit',8),('FIXTURE_ENABLED','_linux64_task_root_fixture_enabled',4),('REGION_COUNT','_pmap_memory_region_count',4)]
    for name,sym,width in fixed:mem(name,width,hex(SYMS[sym]))
    for i in range(2):
        base=hex(SYMS['_pmap_memory_regions']+i*0x28)
        for name,width,off in [('BASE',4,0),('END',4,0x14),('TYPE',4,0x18),('ATTR',8,0x20)]:mem(f'REGION{i}_{name}',width,base,off)
    # The CPU data pointers are static verified BSP objects, not arbitrary
    # guest pointers. Fail-stop before dynamic reads on any discrepancy.
    ptr_guard('CPU_DATA','PROC','KERNPROC','KERNEL_TASK','KERNEL_MAP','KERNEL_PMAP','RSP',extra=f'$ast_CPU_DATA==0x{SYMS["_scdatas"]:x} && $ast_CPU_MASTER==$ast_CPU_DATA && $ast_PROC_SIZE==0x800')
    emit('TASK',8,'$ast_PROC + $ast_PROC_SIZE')
    for name,width,off in [('CPU_SELF',8,0),('THREAD',8,0x10),('CPU_NUMBER',4,0x20),('CPU_INT_STATE',8,0x28),('CPU_STACK',8,0x30),('CPU_STACK_TOP',8,0x38),('CPU_AST',4,0x50),('CPU_INT_LEVEL',4,0x54),('CPU_PREEMPT',4,0x58),('CPU_RUNNING',4,0x5c),('CPU_ACTIVE_CR3',8,0xc0),('CPU_TASK_MAP',4,0xe0),('CPU_TASK_CR3',8,0xe8),('CPU_KERNEL_CR3',8,0xf0),('CPU_UCR3',8,0xf8),('CPU_PAGEZERO',4,0x108),('CPU_SHADOW',8,0x140),('CPU_PHYS_NUMBER',4,0x1ab0)]:mem(name,width,'$ast_CPU_DATA',off)
    # Stack return address only while stopped and on actual per-CPU stack.
    ptr_guard('THREAD','TASK','CPU_STACK','CPU_STACK_TOP','CPU_SHADOW','R12',extra=f'$ast_CPU_SELF==$ast_CPU_DATA && $ast_CPU_SHADOW==0x{SYMS["_cpshadows"]:x} && $ast_RSP+8==($ast_R12 & 0xfffffffffffffff0) && $ast_CPU_PHYS_NUMBER<256 && $ast_APIC_FORWARD==$ast_CPU_PHYS_NUMBER')
    # The exact prior software SMP init obtains CPUID leaf1 initial APIC ID,
    # writes cpu_phys_number and the two inverse APIC maps. Its getter masks
    # that ID to 8 bits and reads one u32 in this fixed 256-entry VIF array.
    # No guest CPUID/function call or write is performed here.
    emit('VIF_SLOT',4,'$ast_CPU_PHYS_NUMBER & 255')
    emit('APIC_REVERSE',4,f'*(unsigned int*)(0x{SYMS["_lapic_to_cpu"]:x} + 4*$ast_VIF_SLOT)')
    emit('VIRTUAL_IF',4,f'*(unsigned int*)(0x{SYMS["_linux64_vint"]:x} + 4*$ast_VIF_SLOT)')
    mem('STACK_RA',8,'$ast_RSP')
    for name,width,off in [('SHADOW_TASK_MAP',4,0xe0),('SHADOW_KERNEL_CR3',8,0xf0),('SHADOW_UCR3',8,0xf8),('SHADOW_TASK_CR3',8,0x100)]:mem(name,width,'$ast_CPU_SHADOW',off)
    for name,width,base,off in [('PROC_PID',4,'PROC',0x60),('PROC_LFLAG',4,'PROC',0x4c0),('TASK_ACTIVE',1,'TASK',0x30),('TASK_IPC_ACTIVE',1,'TASK',0x31),('TASK_MAP',8,'TASK',0x48),('TASK_THREAD_COUNT',4,'TASK',0x98),('TASK_ACTIVE_COUNT',4,'TASK',0x9c),('TASK_FLAGS',4,'TASK',0x590),('TASK_RETURN_FLAGS',1,'TASK',0x5b4),('THREAD_WAIT_EVENT',8,'THREAD',0x20),('THREAD_WAIT_RESULT',4,'THREAD',0x78),('THREAD_CONT',8,'THREAD',0x80),('THREAD_PARAM',8,'THREAD',0x88),('THREAD_STACK',8,'THREAD',0x90),('THREAD_ISS',8,'THREAD',0xa0),('THREAD_STATE',4,'THREAD',0x468),('THREAD_RO',8,'THREAD',0x6c8),('THREAD_MAP',8,'THREAD',0x6d0),('THREAD_AST',4,'THREAD',0x6ec),('KERNEL_CR3',8,'KERNEL_PMAP',0x40),('KERNEL_MAP_PMAP',8,'KERNEL_MAP',0x58)]:mem(name,width,'$ast_'+base,off)
    ptr_guard('THREAD_RO','THREAD_MAP','TASK_MAP','KERNEL_MAP_PMAP','THREAD_ISS','THREAD_STACK')
    for name,width,off in [('SAVED_FLAVOR',4,0),('SAVED_RIP',8,0xb8),('SAVED_CS',8,0xc0),('SAVED_RFLAGS',8,0xc8),('SAVED_RSP',8,0xd0),('SAVED_SS',8,0xd8)]:mem(name,width,'$ast_THREAD_ISS',off)
    for name,width,base,off in [('THREAD_RO_THREAD',8,'THREAD_RO',0),('THREAD_RO_PROC',8,'THREAD_RO',0x18),('THREAD_RO_TASK',8,'THREAD_RO',0x28),('MAP_OWNER',8,'TASK_MAP',0xc0),('PMAP',8,'TASK_MAP',0x58)]:mem(name,width,'$ast_'+base,off)
    ptr_guard('PMAP')
    for name,width,off in [('PMAP_CR3',8,0x40),('PMAP_UCR3',8,0x48),('PMAP_PML4',8,0x50),('PMAP_UPML4',8,0x58),('PMAP_EPTP',8,0x60),('PMAP_MODE',4,0x68),('PMAP_PAGEZERO',4,0x6c)]:mem(name,width,'$ast_PMAP',off)
    end_guard();end_guard();end_guard();end_guard()
    require(sum(fields.values())<=4096,'oversized AST entry proof')
    return lines,fields
_,FIELDS=observations()

def validate(v,qmp,profile=OLD):
    SYMS=symbols_for(profile);RA=return_address(profile)
    require(set(v)==set(FIELDS) and all(type(x) is int and 0<=x<1<<(8*FIELDS[k]) for k,x in v.items()),'missing or malformed AST entry observations')
    ptrs=('CPU_DATA','CPU_MASTER','CPU_SELF','CPU_SHADOW','THREAD','TASK','PROC','KERNPROC','KERNEL_TASK','KERNEL_MAP','KERNEL_PMAP','CPU_STACK','CPU_STACK_TOP','THREAD_STACK','THREAD_ISS','THREAD_RO','THREAD_RO_THREAD','THREAD_RO_PROC','THREAD_RO_TASK','THREAD_MAP','TASK_MAP','MAP_OWNER','PMAP','PMAP_PML4','PMAP_UPML4','KERNEL_MAP_PMAP','RSP','R12')
    require(all(common.pointer(v[k]) for k in ptrs),'invalid canonical kernel pointer')
    require(v['CPU_DATA']==v['CPU_MASTER']==v['CPU_SELF']==SYMS['_scdatas'] and v['CPU_SHADOW']==SYMS['_cpshadows'] and v['CPU_NUMBER']==0 and v['CPU_INT_STATE']==v['CPU_PREEMPT']==v['CPU_INT_LEVEL']==0 and v['CPU_RUNNING']!=0,'native BSP active CPU state not proven')
    require(v['RBP']==0 and v['R15']==v['THREAD_ISS'] and v['STACK_RA']==RA and v['CPU_STACK']==v['THREAD_STACK'] and v['RSP']+8==v['R12']&~15 and 0<v['KSTACK_SIZE']<=65536 and v['KSTACK_SIZE']%4096==0 and v['THREAD_STACK']<=v['RSP']<=v['R12']<=v['CPU_STACK_TOP']<=v['THREAD_STACK']+v['KSTACK_SIZE'],'native AST caller/active kernel stack not proven')
    require(v['HOOK']!=0 and v['BOOT_CPU_ID']==0 and v['REAL_NCPUS']==v['MAX_NCPUS']==1 and 0<=v['CPU_PHYS_NUMBER']<256 and v['APIC_FORWARD']==v['CPU_PHYS_NUMBER']==v['VIF_SLOT'] and v['APIC_REVERSE']==v['CPU_NUMBER']==0 and v['VIRTUAL_IF'] in (0,1),'native CPUID-derived BSP/APIC slot or virtual IF invalid')
    require(v['PROC']!=v['KERNPROC'] and v['PROC_PID']==1 and v['PROC_LFLAG']&2 and v['PROC_SIZE']==0x800 and v['TASK']==v['PROC']+v['PROC_SIZE'] and v['TASK']!=v['KERNEL_TASK'],'current task not native initproc PID1')
    require(v['TASK_FLAGS']&0x800000 and v['TASK_ACTIVE']==v['TASK_IPC_ACTIVE']==1 and v['TASK_THREAD_COUNT']==v['TASK_ACTIVE_COUNT']==1 and v['TASK_RETURN_FLAGS']&~7==0,'native PID1 active task/IPC invalid')
    require(v['THREAD_RO_THREAD']==v['THREAD'] and v['THREAD_RO_PROC']==v['PROC'] and v['THREAD_RO_TASK']==v['TASK'] and v['THREAD_MAP']==v['TASK_MAP'] and v['THREAD_STATE']==4 and v['THREAD_WAIT_EVENT']==v['THREAD_WAIT_RESULT']==v['THREAD_CONT']==v['THREAD_PARAM']==0 and v['THREAD_AST']&0x80 and v['CPU_AST']&0x80 and v['SAVED_FLAVOR']==0xf and v['SAVED_CS']==0x2b and v['SAVED_SS']==0x23 and v['SAVED_RIP']==v['SAVED_RSP']==0 and v['SAVED_RFLAGS']==0x200,'native running child/pending BSD AST and still-unloaded saved state not proven')
    require(v['MAP_OWNER']==v['TASK'] and v['TASK_MAP']!=v['KERNEL_MAP'] and v['KERNEL_MAP_PMAP']==v['KERNEL_PMAP'] and v['PMAP']!=v['KERNEL_PMAP'] and v['PMAP_MODE']==v['CPU_TASK_MAP']==v['SHADOW_TASK_MAP']==1 and v['PMAP_EPTP']==v['PMAP_PAGEZERO']==v['CPU_PAGEZERO']==v['NO_SHARED_CR3']==0 and v['PMAP_PML4']%4096==v['PMAP_UPML4']%4096==0 and v['PMAP_PML4']!=v['PMAP_UPML4'],'native independent 64-bit task map not proven')
    full,restricted,kernel=(v[k] for k in ('PMAP_CR3','PMAP_UCR3','KERNEL_CR3'));require(len({full,restricted,kernel})==3 and all(common.phys(x) for x in (full,restricted,kernel)),'invalid physical kernel/task roots')
    require(v['CPU_TASK_CR3']==full and v['CPU_UCR3']==restricted and v['CPU_KERNEL_CR3']==v['SHADOW_KERNEL_CR3']==kernel and v['SHADOW_TASK_CR3']&0x000ffffffffff000==full and v['SHADOW_UCR3']&0x000ffffffffff000==restricted,'native CPU and shadow root records disagree')
    # CPU_ACTIVE_CR3 is only native software cache state; the actual current
    # hardware CR3 is independently read from QMP below.
    base,end,kc,boot,limit=(v[x] for x in ('ARENA_BASE','ARENA_END','KC_BASE','BOOT_START','BOOT_LIMIT'));require(0<base<kc<boot<limit<end<=GUEST_RAM and not (base|end)&((2<<20)-1) and not (kc|boot|limit)&4095 and limit-boot==8<<20 and end-limit>=64<<20 and boot<=kernel<=limit-4096 and all(limit<=x<=end-4096 for x in (full,restricted)) and v['FIXTURE_ENABLED']==1,'owned arena does not contain exact roots')
    require(1<=v['REGION_COUNT']<=2,'unexpected native managed RAM region count');managed=[]
    for i in range(v['REGION_COUNT']):
        lo,hi,kind,attr=(v[f'REGION{i}_{x}'] for x in ('BASE','END','TYPE','ATTR'));require(kc//4096<=lo<=hi<end//4096 and kind==7 and attr==8 and (not managed or managed[-1][1]<lo),'native managed memory region invalid');managed.append((lo,hi))
    require(all(any(lo<=x//4096<=hi for lo,hi in managed) for x in (full,restricted,kernel)),'native managed memory lacks actual roots')
    regs={k:common.qmp_value(qmp,k) for k in ('RSP','RBP','R12','R15','RCX','RDI','RSI','CR3')}
    gs=re.findall(r'^GS =([0-9a-fA-F]{4}) ([0-9a-fA-F]{16}) ',qmp,re.M);ss=re.findall(r'^SS =([0-9a-fA-F]{4}) ',qmp,re.M)
    cpus=re.findall(r'^CPU#([0-9]+)\s*$',qmp,re.M);rip=re.findall(r'^RIP=([0-9a-fA-F]{16}) RFL=([0-9a-fA-F]{8}) .*?\bCPL=([0-9]+)\b',qmp,re.M);cs=re.findall(r'^CS =([0-9a-fA-F]{4}) ',qmp,re.M)
    require(cpus==['0'] and len(rip)==1 and int(rip[0][0],16)==STOP and int(rip[0][1],16)&0x200==0 and rip[0][2]=='0' and cs==['0008'] and ss==['0010'] and gs==[('0000',f'{v["CPU_DATA"]:016x}')] and all(regs[k]==v[k] for k in ('RSP','RBP','R12','R15','RCX','RDI','RSI')) and regs['CR3']==full,'QMP actual CPL0/GS/AST caller/full-root hardware state disagrees')
    return {'pid':1,'kernel_sha256':profile.sha,'stop':hex(STOP),'ast_entry':True,'before_wake':False,'before_ast_body':True,'user_executed':False,'hardware_cpl':0,'hardware_if':0,'virtual_if':v['VIRTUAL_IF'],'virtual_if_slot':v['VIF_SLOT'],'ast_interrupt_assertion_would_pass':v['VIRTUAL_IF']==0,'native_full_cr3':hex(full),'native_kernel_cr3':hex(kernel),'native_restricted_cr3':hex(restricted),'qmp_registers':regs,'arena':{'base':base,'end':end,'kc':kc,'scratch':boot,'free_start':limit,'managed_regions':managed},'observations':v}

def require_corrected(proof,host,profile):
    require(profile==profile_for(profile.sha) and proof.get('kernel_sha256')==profile.sha and proof.get('ast_entry') is True and proof.get('before_ast_body') is True and proof.get('user_executed') is False and proof.get('hardware_cpl')==0 and host.get('host_verified') is True and host.get('active_full_cr3')==proof.get('native_full_cr3'),'AST certification requires exact stopped native/host proof')
    if profile==FIXED:
        require(proof.get('hardware_if')==0 and proof.get('virtual_if')==0 and proof.get('ast_interrupt_assertion_would_pass') is True,'0041 correction not certified: native AST entry still has nonzero virtual or hardware IF')

def evidence(debugger,qmp,observer,profile=OLD):
    return validate({k:observer(debugger,'XNUSTAGE:ASTENTRY_'+k,w*2) for k,w in FIELDS.items()},qmp,profile)
