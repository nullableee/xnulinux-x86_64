#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact native PID1 entitlement-query diagnostic, before body/provider call."""
import re
import importlib.util
from pathlib import Path

# Explicit sibling load works when the stage controller itself is loaded by
# a pure test via importlib, without modifying Python's global import path.
_spec = importlib.util.spec_from_file_location("qemu_pid1_ast_entry", Path(__file__).resolve().with_name("qemu_pid1_ast_entry.py"))
ast = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ast)
common=ast.common
PROFILE=ast.FIXED
SHA=PROFILE.sha
SYMBOL='_IOCurrentTaskHasEntitlement'
STOP=0xffffff8000c033a0
ENTITLEMENT=0xffffff8000c7098c
ENTITLEMENT_BYTES=b'com.apple.private.set-exception-port\0'
# Exact static symbols from the independently audited linked image. This is
# a read-only diagnosis of absent AMFI, not an entitlement implementation.
SYMS={**ast.symbols_for(PROFILE),
    '_bsd_ast':0xffffff8000962840,
    '_bsd_ast.bsd_init_done':0xffffff8001108320,
    '_IOCurrentTaskHasEntitlement':STOP,
    '_set_exception_ports_validation':0xffffff800035fb50,
    '_host_set_exception_ports':0xffffff80003587f0,
    '_ux_handler_setup':0xffffff80003d31c0,
    '_current_task':0xffffff80003a88a0,
    '_get_bsdtask_info':0xffffff80003ec090,
    '_amfi':0xffffff80011719e8,
    '_kernel_post_args':0xffffff8000f129c8,
    '_ux_handler_port':0xffffff80011222d8,
    '_realhost':0xffffff8000ebe328,
    '_vm_page_wire_count_on_boot':0xffffff8000f48090,
    '_vm_page_wire_count':0xffffff8000f4a298,
    '_exec_log_handle':0xffffff800108f228,
    '_lock_trace':0xffffff800108e500,
}
TEXT=ast.text_for(PROFILE)|{'_bsd_ast','_IOCurrentTaskHasEntitlement','_set_exception_ports_validation','_host_set_exception_ports','_ux_handler_setup','_current_task','_get_bsdtask_info'}
RA=0xffffff800035fc5e
VALIDATION_RA=0xffffff800035894a
HOST_RA=0xffffff80003d3207
UX_RA=0xffffff8000903523
BSDINIT_RA=0xffffff8000962be0
BSD_AST_RA=0xffffff8000345dc6
AST_RA=0xffffff80005a4681
GUARDS={'guard':SYMS['_load_init_program'],'late_guard':SYMS['_return_to_user'],'return_guard':SYMS['_ret_to_user']}
BASE=common.BASE;MAXPTR=common.MAXPTR;GUEST_RAM=common.GUEST_RAM

def require(ok,why):
    if not ok:raise RuntimeError(why)

def verify_symbols(symbols,resolve,expected):
    require(expected==SHA,'Entitlement entry fixture requires exact audited 0041/12e2f574 kernel SHA')
    for name,address in SYMS.items():
        require(resolve(symbols,name,name in TEXT)==address,'pinned AST entry symbol mismatch: '+name)
    return STOP

def observations():
    fields={};lines=[];level=1
    def line(s):lines.append('  '*level+s)
    def emit(name,width,expr):
        require(name not in fields,'duplicate AST entry field')
        fields[name]=width;ctype={1:'unsigned char',4:'unsigned int',8:'unsigned long long'}[width]; fmt={1:'%02x',4:'%08x',8:'%016llx'}[width]
        line(f'set $ast_{name} = ({ctype})({expr})')
        line(f'printf "XNUSTAGE:ENTITLEMENTENTRY_{name} 0x{fmt}\\n", $ast_{name}')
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
    for reg in ('rsp','rbp','r12','r15','rbx','rax','rcx','rdi','rsi'):emit(reg.upper(),8,'$'+reg)
    fixed=[('CPU_DATA','_cpu_data_ptr',8),('CPU_MASTER','_cpu_data_master',8),('PROC','_initproc',8),('KERNPROC','_kernproc',8),('PROC_SIZE','_proc_struct_size',8),('KERNEL_TASK','_kernel_task',8),('KERNEL_MAP','_kernel_map',8),('KERNEL_PMAP','_kernel_pmap',8),('KSTACK_SIZE','_kernel_stack_size',8),('NO_SHARED_CR3','_no_shared_cr3',4),('PCID_NCPUS','_pmap_pcid_ncpus',4),('HOOK','_linux64_hook',8),('BOOT_CPU_ID','_boot_cpu_id',4),('REAL_NCPUS','_real_ncpus',4),('MAX_NCPUS','_max_ncpus',4),('APIC_FORWARD','_cpu_to_lapic',4),('ARENA_BASE','_hosted_ram_base',8),('ARENA_END','_hosted_ram_end',8),('KC_BASE','_hosted_kc_base',8),('BOOT_START','_hosted_boot_start',8),('BOOT_LIMIT','_hosted_boot_limit',8),('FIXTURE_ENABLED','_linux64_task_root_fixture_enabled',4),('BSD_INIT_DONE','_bsd_ast.bsd_init_done',1),('POST_ARGS','_kernel_post_args',8),('UX_HANDLER_PORT','_ux_handler_port',8),('WIRE_COUNT_ON_BOOT','_vm_page_wire_count_on_boot',4),('WIRE_COUNT','_vm_page_wire_count',4),('EXEC_LOG_HANDLE','_exec_log_handle',8),('LOCK_TRACE','_lock_trace',4),('AMFI','_amfi',8),('REGION_COUNT','_pmap_memory_region_count',4)]
    for name,sym,width in fixed:mem(name,width,hex(SYMS[sym]))
    for name,width,off in [('UX_EXC_PORT',8,0x150),('UX_EXC_FLAVOR',4,0x158),('UX_EXC_BEHAVIOR',4,0x15c)]:mem(name,width,hex(SYMS['_realhost']),off)
    # Exact immutable linked C-string, no arbitrary pointer/string traversal.
    for i,off in enumerate((0,8,16,24,32,36)):mem('ENTITLEMENT_'+str(i),8 if i<4 else 4 if i==4 else 1,hex(ENTITLEMENT),off)
    for i in range(2):
        base=hex(SYMS['_pmap_memory_regions']+i*0x28)
        for name,width,off in [('BASE',4,0),('END',4,0x14),('TYPE',4,0x18),('ATTR',8,0x20)]:mem(f'REGION{i}_{name}',width,base,off)
    # The CPU data pointers are static verified BSP objects, not arbitrary
    # guest pointers. Fail-stop before dynamic reads on any discrepancy.
    ptr_guard('CPU_DATA','PROC','KERNPROC','KERNEL_TASK','KERNEL_MAP','KERNEL_PMAP','RSP',extra=f'$ast_CPU_DATA==0x{SYMS["_scdatas"]:x} && $ast_CPU_MASTER==$ast_CPU_DATA && $ast_PROC_SIZE==0x800')
    emit('TASK',8,'$ast_PROC + $ast_PROC_SIZE')
    for name,width,off in [('CPU_SELF',8,0),('THREAD',8,0x10),('CPU_NUMBER',4,0x20),('CPU_INT_STATE',8,0x28),('CPU_STACK',8,0x30),('CPU_STACK_TOP',8,0x38),('CPU_AST',4,0x50),('CPU_INT_LEVEL',4,0x54),('CPU_PREEMPT',4,0x58),('CPU_RUNNING',4,0x5c),('CPU_ACTIVE_CR3',8,0xc0),('CPU_TASK_MAP',4,0xe0),('CPU_TASK_CR3',8,0xe8),('CPU_KERNEL_CR3',8,0xf0),('CPU_UCR3',8,0xf8),('CPU_PAGEZERO',4,0x108),('CPU_SHADOW',8,0x140),('CPU_PHYS_NUMBER',4,0x1ab0)]:mem(name,width,'$ast_CPU_DATA',off)
    # Stack return address only while stopped and on actual per-CPU stack.
    ptr_guard('THREAD','TASK','CPU_STACK','CPU_STACK_TOP','CPU_SHADOW','RBP',extra=f'$ast_CPU_SELF==$ast_CPU_DATA && $ast_CPU_SHADOW==0x{SYMS["_cpshadows"]:x} && $ast_RSP+0x58==$ast_RBP && ($ast_RSP & 15)==8 && $ast_CPU_STACK<=$ast_RSP && $ast_RBP+0x210<=$ast_CPU_STACK_TOP && $ast_CPU_STACK_TOP<=$ast_CPU_STACK+0x10000 && $ast_CPU_PHYS_NUMBER<256 && $ast_APIC_FORWARD==$ast_CPU_PHYS_NUMBER')
    # The exact prior software SMP init obtains CPUID leaf1 initial APIC ID,
    # writes cpu_phys_number and the two inverse APIC maps. Its getter masks
    # that ID to 8 bits and reads one u32 in this fixed 256-entry VIF array.
    # No guest CPUID/function call or write is performed here.
    emit('VIF_SLOT',4,'$ast_CPU_PHYS_NUMBER & 255')
    emit('APIC_REVERSE',4,f'*(unsigned int*)(0x{SYMS["_lapic_to_cpu"]:x} + 4*$ast_VIF_SLOT)')
    emit('VIRTUAL_IF',4,f'*(unsigned int*)(0x{SYMS["_linux64_vint"]:x} + 4*$ast_VIF_SLOT)')
    mem('STACK_RA',8,'$ast_RSP')
    # Frame offsets derived from this exact linked image. All reads stay
    # within the validated current kernel stack; no linked-pointer traversal.
    for name,off in [('VALIDATION_FRAME_RA',8),('HOST_FRAME',0),('HOST_FRAME_RA',0x158),('UX_FRAME',0x150),('UX_FRAME_RA',0x178),('BSDINIT_FRAME',0x170),('BSDINIT_FRAME_RA',0x198),('BSD_FRAME',0x190),('BSD_FRAME_RA',0x1d8),('AST_FRAME',0x1d0),('BSD_AST_REASON',0x1c8),('AST_FRAME_PREV',0x200),('AST_FRAME_RA',0x208),('AST_SAVED_ISS',0x1f8)]:mem(name,8,'$ast_RBP',off)
    for name,width,off in [('REQUEST_TASK',8,0x38),('REQUEST_PORT',8,0x50),('REQUEST_MASK',4,0x2c),('REQUEST_BEHAVIOR',4,0x40),('REQUEST_HARDENED',4,0x44),('HOST_SAVED_R15',8,8),('HOST_SAVED_R14',8,0x10)]:emit(name,width,f'*({ {4:"unsigned int",8:"unsigned long long"}[width]}*)($ast_RBP-0x{off:x})')
    mem('HOST_REQUEST_PORT',8,'$ast_RBP',0x20)
    for name,width,off in [('PROC_COMM',4,0x624),('PROC_COMM_NUL',1,0x628),('PROC_NAME',4,0x635),('PROC_NAME_NUL',1,0x639)]:mem(name,width,'$ast_PROC',off)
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

def validate(v,qmp):
    require(set(v)==set(FIELDS) and all(type(x) is int and 0<=x<1<<(8*FIELDS[k]) for k,x in v.items()),'missing or malformed AST entry observations')
    ptrs=('CPU_DATA','CPU_MASTER','CPU_SELF','CPU_SHADOW','THREAD','TASK','PROC','KERNPROC','KERNEL_TASK','KERNEL_MAP','KERNEL_PMAP','CPU_STACK','CPU_STACK_TOP','THREAD_STACK','THREAD_ISS','THREAD_RO','THREAD_RO_THREAD','THREAD_RO_PROC','THREAD_RO_TASK','THREAD_MAP','TASK_MAP','MAP_OWNER','PMAP','PMAP_PML4','PMAP_UPML4','KERNEL_MAP_PMAP','RSP','RBP','HOST_FRAME','UX_FRAME','BSDINIT_FRAME','BSD_FRAME','AST_FRAME','UX_HANDLER_PORT')
    require(all(common.pointer(v[k]) for k in ptrs),'invalid canonical kernel pointer')
    require(v['CPU_DATA']==v['CPU_MASTER']==v['CPU_SELF']==SYMS['_scdatas'] and v['CPU_SHADOW']==SYMS['_cpshadows'] and v['CPU_NUMBER']==0 and v['CPU_INT_STATE']==v['CPU_PREEMPT']==v['CPU_INT_LEVEL']==0 and v['CPU_RUNNING']!=0,'native BSP active CPU state not proven')
    require(v['STACK_RA']==RA and v['RSP']+0x58==v['RBP'] and v['RSP']%16==8 and v['VALIDATION_FRAME_RA']==VALIDATION_RA and v['HOST_FRAME']==v['RBP']+0x150 and v['HOST_FRAME_RA']==HOST_RA and v['UX_FRAME']==v['HOST_FRAME']+0x20 and v['UX_FRAME_RA']==UX_RA and v['BSDINIT_FRAME']==v['UX_FRAME']+0x20 and v['BSDINIT_FRAME_RA']==BSDINIT_RA and v['BSD_FRAME']==v['BSDINIT_FRAME']+0x40 and v['BSD_FRAME_RA']==BSD_AST_RA and v['AST_FRAME']==v['BSD_FRAME']+0x30 and v['AST_FRAME_PREV']==0 and v['AST_FRAME_RA']==AST_RA and v['AST_SAVED_ISS']==v['THREAD_ISS'] and v['BSD_AST_REASON']&0x80 and v['RDI']==ENTITLEMENT and v['BSD_INIT_DONE']==1 and v['REQUEST_TASK']==0 and v['REQUEST_PORT']==v['UX_HANDLER_PORT'] and v['REQUEST_MASK']==0x9fe and v['REQUEST_BEHAVIOR']==0x80000001 and v['REQUEST_HARDENED']==0 and v['HOST_SAVED_R15']==0 and v['HOST_SAVED_R14']==SYMS['_realhost'] and v['HOST_REQUEST_PORT']==v['REQUEST_PORT'] and v['PROC_COMM']==v['PROC_NAME']==0x74696e69 and v['PROC_COMM_NUL']==v['PROC_NAME_NUL']==0 and v['EXEC_LOG_HANDLE']==v['LOCK_TRACE']==0 and v['CPU_STACK']==v['THREAD_STACK'] and 0<v['KSTACK_SIZE']<=65536 and v['KSTACK_SIZE']%4096==0 and v['THREAD_STACK']<=v['RSP']<=v['RBP']<=v['AST_FRAME'] and v['AST_FRAME']+16<=v['CPU_STACK_TOP']<=v['THREAD_STACK']+v['KSTACK_SIZE'],'native UX exception-validation call chain, arguments or active stack not proven')
    require(b''.join(v['ENTITLEMENT_'+str(i)].to_bytes(w,'little') for i,w in enumerate((8,8,8,8,4,1)))==ENTITLEMENT_BYTES,'linked static entitlement name mismatch')
    require(v['HOOK']!=0 and v['BOOT_CPU_ID']==0 and v['REAL_NCPUS']==v['MAX_NCPUS']==1 and 0<=v['CPU_PHYS_NUMBER']<256 and v['APIC_FORWARD']==v['CPU_PHYS_NUMBER']==v['VIF_SLOT'] and v['APIC_REVERSE']==v['CPU_NUMBER']==0 and v['VIRTUAL_IF'] in (0,1),'native CPUID-derived BSP/APIC slot or virtual IF invalid')
    require(v['PROC']!=v['KERNPROC'] and v['PROC_PID']==1 and v['PROC_LFLAG']&2 and v['PROC_SIZE']==0x800 and v['TASK']==v['PROC']+v['PROC_SIZE'] and v['TASK']!=v['KERNEL_TASK'],'current task not native initproc PID1')
    require(v['TASK_FLAGS']&0x800000 and v['TASK_ACTIVE']==v['TASK_IPC_ACTIVE']==1 and v['TASK_THREAD_COUNT']==v['TASK_ACTIVE_COUNT']==1 and v['TASK_RETURN_FLAGS']&~7==0 and v['TASK_RETURN_FLAGS']&3==0,'native PID1 active task/IPC invalid')
    require(v['THREAD_RO_THREAD']==v['THREAD'] and v['THREAD_RO_PROC']==v['PROC'] and v['THREAD_RO_TASK']==v['TASK'] and v['THREAD_MAP']==v['TASK_MAP'] and v['THREAD_STATE']==4 and v['THREAD_WAIT_EVENT']==v['THREAD_WAIT_RESULT']==v['THREAD_CONT']==v['THREAD_PARAM']==0 and v['THREAD_AST']&0x80==0 and v['CPU_AST']&0x80==0 and v['SAVED_FLAVOR']==0xf and v['SAVED_CS']==0x2b and v['SAVED_SS']==0x23 and v['SAVED_RIP']==v['SAVED_RSP']==0 and v['SAVED_RFLAGS']==0x200,'native running child/consumed BSD AST and still-unloaded saved state not proven')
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
    regs={k:common.qmp_value(qmp,k) for k in ('RSP','RBP','R12','R15','RBX','RAX','RCX','RDI','RSI','CR3')}
    gs=re.findall(r'^GS =([0-9a-fA-F]{4}) ([0-9a-fA-F]{16}) ',qmp,re.M);ss=re.findall(r'^SS =([0-9a-fA-F]{4}) ',qmp,re.M)
    cpus=re.findall(r'^CPU#([0-9]+)\s*$',qmp,re.M);rip=re.findall(r'^RIP=([0-9a-fA-F]{16}) RFL=([0-9a-fA-F]{8}) .*?\bCPL=([0-9]+)\b',qmp,re.M);cs=re.findall(r'^CS =([0-9a-fA-F]{4}) ',qmp,re.M)
    require(cpus==['0'] and len(rip)==1 and int(rip[0][0],16)==STOP and int(rip[0][1],16)&0x200==0 and rip[0][2]=='0' and cs==['0008'] and ss==['0010'] and gs==[('0000',f'{v["CPU_DATA"]:016x}')] and all(regs[k]==v[k] for k in ('RSP','RBP','R12','R15','RBX','RAX','RCX','RDI','RSI')) and regs['CR3']==full,'QMP actual CPL0/GS/AST caller/full-root hardware state disagrees')
    return {'pid':1,'kernel_sha256':SHA,'stop':hex(STOP),'entitlement_entry':True,'before_wake':False,'ast_handler_entered':True,'before_entitlement_body':True,'before_load_body':True,'entitlement':ENTITLEMENT_BYTES[:-1].decode('ascii'),'amfi_interface':hex(v['AMFI']),'missing_amfi_interface':v['AMFI']==0,'user_executed':False,'hardware_cpl':0,'hardware_if':0,'virtual_if':v['VIRTUAL_IF'],'virtual_if_slot':v['VIF_SLOT'],'bsd_ast_interrupts_unmasked':v['VIRTUAL_IF']==1,'native_full_cr3':hex(full),'native_kernel_cr3':hex(kernel),'native_restricted_cr3':hex(restricted),'qmp_registers':regs,'arena':{'base':base,'end':end,'kc':kc,'scratch':boot,'free_start':limit,'managed_regions':managed},'observations':v}

def require_entitlement_entry(proof,host):
    # The observed graph and same-run registration remain valuable evidence
    # even when VIF is wrong; that observation is NOT certification.
    require(proof.get('kernel_sha256')==SHA and proof.get('entitlement_entry') is True and proof.get('ast_handler_entered') is True and proof.get('before_entitlement_body') is True and proof.get('before_load_body') is True and proof.get('user_executed') is False and proof.get('hardware_cpl')==0 and host.get('host_verified') is True and host.get('active_full_cr3')==proof.get('native_full_cr3'),'Entitlement diagnostic requires exact stopped native/host proof')
    require(proof.get('hardware_if')==0 and proof.get('virtual_if') in (0,1) and proof.get('missing_amfi_interface') is True,'exact missing-AMFI diagnosis not certified: interface present or interrupt state invalid')

def evidence(debugger,qmp,observer):
    return validate({k:observer(debugger,'XNUSTAGE:ENTITLEMENTENTRY_'+k,w*2) for k,w in FIELDS.items()},qmp)
