#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only PID1 bootstrap evidence, exact e8ccb9db artifact only."""
import re

SHA = 'e8ccb9db4801b302437e92f4efe28bceca12693b4d5b22a4e65734cce16e8083'
SYMBOL = '_bsd_utaskbootstrap'
ENTRY = 0xffffff8000903b20
STOP = 0xffffff8000903bc4
WAKE = 0xffffff80003a95c0
CONT = 0xffffff80003a9790
BASE = 0xffffff8000000000
MAXPTR = 0xffffffffffffe000
GUEST_RAM = 768 * 1024 * 1024
# All addresses and offsets audited from the pinned kernel disassembly, not
# inferred using Linux's structure ABI. STOP precedes POP RBX and the only
# final JMP _task_clear_return_wait, with RDI/R14=task, RBX=thread, ESI=3.
FIXED_SYMBOLS = {
    '_bsd_utaskbootstrap': ENTRY, '_task_clear_return_wait': WAKE,
    '_task_wait_to_return': CONT, '_bsdinit_task': 0xffffff8000903bd0,
    '_load_init_program': 0xffffff800093ae00,
    '_initproc': 0xffffff800108e5d8, '_kernproc': 0xffffff8001141c18,
    '_proc_struct_size': 0xffffff8000ea51e0, '_kernel_task': 0xffffff8001121610,
    '_kernel_map': 0xffffff8001127760, '_kernel_pmap': 0xffffff8001129c20,
}
TEXT = {'_bsd_utaskbootstrap', '_task_clear_return_wait', '_task_wait_to_return', '_bsdinit_task', '_load_init_program'}
POINTERS = ('THREAD','TASK','ARG_TASK','PROC','KERNPROC','KERNEL_TASK','KERNEL_MAP','KERNEL_PMAP',
    'THREAD_RO','THREAD_RO_THREAD','THREAD_RO_PROC','THREAD_RO_TASK','THREAD_MAP','TASK_MAP','MAP_OWNER','PMAP',
    'PMAP_PML4','PMAP_UPML4','KERNEL_MAP_PMAP')
PHYS = ('PMAP_CR3','PMAP_UCR3','KERNEL_CR3')

def req(ok,msg):
    if not ok: raise RuntimeError(msg)

def verify_symbols(symbols,resolve,expected):
    req(expected==SHA,'pre-wake fixture requires exact e8ccb9db kernel SHA')
    for name,address in FIXED_SYMBOLS.items():
        req(resolve(symbols,name,name in TEXT)==address,'pinned pre-wake symbol mismatch: '+name)
    return STOP

def pointer(value):
    return BASE<=value<=MAXPTR and value%8==0

def phys(value):
    return 0<value<GUEST_RAM and value%4096==0

def observations():
    # Pointer bounds guard every dynamic dereference, no writes to real guest
    # registers/memory and no inferior calls. All assignments are convenience
    # variables in GDB. Bounded reads besides the root observations.
    fields={}; lines=[]; level=1
    def line(s): lines.append('  '*level+s)
    def emit(name,width,expr):
        req(name not in fields,'duplicate observation')
        fields[name]=width
        ctype={1:'unsigned char',4:'unsigned int',8:'unsigned long long'}[width]
        fmt={1:'%02x',4:'%08x',8:'%016llx'}[width]
        line(f'set $p1_{name} = ({ctype})({expr})')
        line(f'printf "XNUSTAGE:PID1_{name} 0x{fmt}\\n", $p1_{name}')
    def memory(name,width,base,offset=0):
        ctype={1:'unsigned char',4:'unsigned int',8:'unsigned long long'}[width]
        emit(name,width,f'*({ctype}*)({base} + 0x{offset:x})')
    def ptr_guard(*names):
        nonlocal level
        tests=[f'$p1_{n} >= 0x{BASE:x} && $p1_{n} <= 0x{MAXPTR:x} && ($p1_{n} & 7) == 0' for n in names]
        line('if '+ ' && '.join('('+t+')' for t in tests)); level+=1
    def end_guard():
        nonlocal level
        level-=1; line('else'); level+=1; line('set $xnustage_ok = 0'); level-=1; line('end')
    for name,reg,width in [('THREAD','rbx',8),('TASK','r14',8),('ARG_TASK','rdi',8),('WAKE_FLAGS','esi',4)]: emit(name,width,'$'+reg)
    for name,sym in [('PROC','_initproc'),('KERNPROC','_kernproc'),('PROC_SIZE','_proc_struct_size'),('KERNEL_TASK','_kernel_task'),('KERNEL_MAP','_kernel_map'),('KERNEL_PMAP','_kernel_pmap')]:
        memory(name,8,hex(FIXED_SYMBOLS[sym]))
    ptr_guard('THREAD','TASK','ARG_TASK','PROC','KERNPROC','KERNEL_TASK','KERNEL_MAP','KERNEL_PMAP')
    for name,width,base,off in [
        ('PROC_PID',4,'PROC',0x60),('PROC_LFLAG',4,'PROC',0x4c0),
        ('TASK_ACTIVE',1,'TASK',0x30),('TASK_IPC_ACTIVE',1,'TASK',0x31),('TASK_MAP',8,'TASK',0x48),
        ('TASK_THREAD_COUNT',4,'TASK',0x98),('TASK_ACTIVE_COUNT',4,'TASK',0x9c),('TASK_FLAGS',4,'TASK',0x590),
        ('TASK_RETURN_FLAGS',1,'TASK',0x5b4),('THREAD_RO',8,'THREAD',0x6c8),('THREAD_MAP',8,'THREAD',0x6d0),
        ('THREAD_STATE',4,'THREAD',0x468),('THREAD_CONT',8,'THREAD',0x80),('THREAD_WAIT_EVENT',8,'THREAD',0x20),
        ('KERNEL_CR3',8,'KERNEL_PMAP',0x40),('KERNEL_MAP_PMAP',8,'KERNEL_MAP',0x58)]:
        memory(name,width,'$p1_'+base,off)
    ptr_guard('THREAD_RO','THREAD_MAP','TASK_MAP','KERNEL_MAP_PMAP')
    for name,width,base,off in [('THREAD_RO_THREAD',8,'THREAD_RO',0),('THREAD_RO_PROC',8,'THREAD_RO',0x18),('THREAD_RO_TASK',8,'THREAD_RO',0x28),
        ('MAP_OWNER',8,'TASK_MAP',0xc0),('PMAP',8,'TASK_MAP',0x58)]: memory(name,width,'$p1_'+base,off)
    ptr_guard('PMAP')
    for name,width,off in [('PMAP_CR3',8,0x40),('PMAP_UCR3',8,0x48),('PMAP_PML4',8,0x50),('PMAP_UPML4',8,0x58),('PMAP_EPTP',8,0x60),('PMAP_MODE',4,0x68)]:
        memory(name,width,'$p1_PMAP',off)
    end_guard(); end_guard(); end_guard()
    req(sum(fields.values())<=4096,'oversized PID1 observations')
    return lines,fields

# Generate fields from the actual emitted command list, not a separately edited list.
_,FIELDS=observations()

def qmp_value(text,name,width=16):
    hits=re.findall(r'(?<![A-Z0-9_])'+re.escape(name)+rf'=([0-9a-fA-F]{{{width}}})(?![0-9a-fA-F])',text)
    req(len(hits)==1,'missing or duplicate QMP '+name)
    return int(hits[0],16)

def validate(values,qmp):
    req(set(values)==set(FIELDS),'missing or extra PID1 field')
    req(all(type(v) is int and 0<=v<1<<(8*FIELDS[k]) for k,v in values.items()),'invalid field width')
    req(all(pointer(values[k]) for k in POINTERS),'invalid kernel pointer in PID1 proof')
    req(all(phys(values[k]) for k in PHYS),'invalid physical root in PID1 proof')
    v=values
    req(v['PROC']!=v['KERNPROC'] and v['PROC_PID']==1 and v['PROC_LFLAG']&2 and
        v['PROC_SIZE']==0x800 and
        v['TASK']==v['ARG_TASK']==v['PROC']+v['PROC_SIZE'] and v['TASK']!=v['KERNEL_TASK'],
        'PID1 task/proc identity not proven')
    req(v['WAKE_FLAGS']==3 and v['TASK_FLAGS']&0x800000 and v['TASK_ACTIVE']==v['TASK_IPC_ACTIVE']==1 and
        v['TASK_THREAD_COUNT']==v['TASK_ACTIVE_COUNT']==1 and v['TASK_RETURN_FLAGS']&1,
        'PID1 task readiness or still-blocked return-wait not proven')
    req(v['THREAD_RO_THREAD']==v['THREAD'] and v['THREAD_RO_PROC']==v['PROC'] and v['THREAD_RO_TASK']==v['TASK'] and
        v['THREAD_MAP']==v['TASK_MAP'] and v['THREAD_STATE']&1 and not v['THREAD_STATE']&0x134 and
        v['THREAD_CONT']==CONT and v['THREAD_WAIT_EVENT']==v['TASK']+0x68,
        'PID1 blocked child thread linkage/continuation not proven')
    req(v['MAP_OWNER']==v['TASK'] and v['TASK_MAP']!=v['KERNEL_MAP'] and
        v['KERNEL_MAP_PMAP']==v['KERNEL_PMAP'] and v['PMAP']!=v['KERNEL_PMAP'] and
        v['PMAP_MODE']==1 and v['PMAP_EPTP']==0 and len({v[k] for k in PHYS})==3 and
        v['PMAP_PML4']%4096==v['PMAP_UPML4']%4096==0 and v['PMAP_PML4']!=v['PMAP_UPML4'],
        'PID1 independent 64-bit user address space not proven')
    qmpregs={name:qmp_value(qmp,name) for name in ('RBX','R14','RDI','RSI','CR3')}
    req(qmpregs['RBX']==v['THREAD'] and qmpregs['R14']==v['TASK'] and qmpregs['RDI']==v['ARG_TASK'] and
        qmpregs['RSI']==v['WAKE_FLAGS'] and (qmpregs['CR3']&~0xfff)==v['KERNEL_CR3'],
        'independent QMP registers do not prove pre-wake kernel context')
    return {'pid':1,'kernel_sha256':SHA,'stop':hex(STOP),'before_wake':True,'user_executed':False,
        'thread_blocked':True,'ipc_active':True,'native_separate_pmap':True,'kernel_cr3':hex(v['KERNEL_CR3']),
        'child_cr3':hex(v['PMAP_CR3']),'child_ucr3':hex(v['PMAP_UCR3']),'qmp_registers':qmpregs,'observations':v}

def evidence(debugger,qmp,debugger_observation):
    values={name:debugger_observation(debugger,'XNUSTAGE:PID1_'+name,width*2) for name,width in FIELDS.items()}
    return validate(values,qmp)
