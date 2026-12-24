#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only PID1 bootstrap evidence, only exact disassembly-audited artifacts."""
import re
from typing import NamedTuple
from types import MappingProxyType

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
# Both profiles independently pin linked instructions and all observed global
# addresses. The first is the original native PID1 readiness regression. The
# second additionally requires the exact paired host modules and validates
# their synchronous root registration against native allocator geometry.
ROOTS_SHA = 'ca264e855710281f39bf644b561588a9c3fbc20fb929e073332ec0d23399518a'
ROOTS_FIXED_SYMBOLS = {
    '_bsd_utaskbootstrap': 0xffffff8000903410,
    '_task_clear_return_wait': 0xffffff80003a85c0,
    '_task_wait_to_return': 0xffffff80003a8790,
    '_bsdinit_task': 0xffffff80009034c0,
    '_load_init_program': 0xffffff800093a6f0,
    '_initproc': 0xffffff800108e5d8,
    '_kernproc': 0xffffff8001142c18,
    '_proc_struct_size': 0xffffff8000ea51e0,
    '_kernel_task': 0xffffff8001121610,
    '_kernel_map': 0xffffff8001127760,
    '_kernel_pmap': 0xffffff8001129c20,
    '_hosted_ram_base': 0xffffff80010efe50,
    '_hosted_ram_end': 0xffffff80010efe60,
    '_hosted_kc_base': 0xffffff80010efe58,
    '_hosted_boot_start': 0xffffff80010efe68,
    '_hosted_boot_limit': 0xffffff80010efe78,
    '_linux64_task_root_fixture_enabled': 0xffffff8001129c3c,
    '_pmap_memory_region_count': 0xffffff8000f50180,
    '_pmap_memory_regions': 0xffffff8000f4ed80,
}

class Artifact(NamedTuple):
    sha: str
    entry: int
    stop: int
    symbols: object
    host_registration: bool
    host_module_hashes: tuple | None

ORIGINAL = Artifact(SHA,ENTRY,STOP,MappingProxyType(FIXED_SYMBOLS),False,None)
ROOTS = Artifact(ROOTS_SHA,0xffffff8000903410,0xffffff80009034b4,MappingProxyType(ROOTS_FIXED_SYMBOLS),True,
    ('7c1c63966464ec54776029aeddeea393e33300536766208bf14a51bc704d6a2a',
     'e4b991ca0aa376f88755dc65966b0d1ae6486fce527a22e157dbbdea1893613b'))
ARTIFACTS = MappingProxyType({a.sha:a for a in (ORIGINAL,ROOTS)})

TEXT = {'_bsd_utaskbootstrap', '_task_clear_return_wait', '_task_wait_to_return', '_bsdinit_task', '_load_init_program'}
POINTERS = ('THREAD','TASK','ARG_TASK','PROC','KERNPROC','KERNEL_TASK','KERNEL_MAP','KERNEL_PMAP',
    'THREAD_RO','THREAD_RO_THREAD','THREAD_RO_PROC','THREAD_RO_TASK','THREAD_MAP','TASK_MAP','MAP_OWNER','PMAP',
    'PMAP_PML4','PMAP_UPML4','KERNEL_MAP_PMAP')
PHYS = ('PMAP_CR3','PMAP_UCR3','KERNEL_CR3')

def req(ok,msg):
    if not ok: raise RuntimeError(msg)

def profile_for(expected):
    req(expected in ARTIFACTS,'pre-wake fixture requires an exact audited kernel SHA')
    return ARTIFACTS[expected]

def verify_symbols(symbols,resolve,expected):
    profile=profile_for(expected)
    for name,address in profile.symbols.items():
        req(resolve(symbols,name,name in TEXT)==address,'pinned pre-wake symbol mismatch: '+name)
    return profile.stop

def pointer(value):
    return BASE<=value<=MAXPTR and value%8==0

def phys(value):
    return 0<value<GUEST_RAM and value%4096==0

def observations(profile=ORIGINAL):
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
        memory(name,8,hex(profile.symbols[sym]))
    if profile.host_registration:
        for name,sym,width in [('ARENA_BASE','_hosted_ram_base',8),('ARENA_END','_hosted_ram_end',8),('KC_BASE','_hosted_kc_base',8),('BOOT_START','_hosted_boot_start',8),('BOOT_LIMIT','_hosted_boot_limit',8),('FIXTURE_ENABLED','_linux64_task_root_fixture_enabled',4),('REGION_COUNT','_pmap_memory_region_count',4)]:
            memory(name,width,hex(profile.symbols[sym]))
        # Native hosted ELF/Mach geometry is two EFI descriptors; VM may split
        # the one conventional region at first_avail, yielding one/two records.
        # Both reads stay in the authenticated static 128-element array.
        for i in range(2):
            region=hex(profile.symbols['_pmap_memory_regions']+i*0x28)
            for name,width,off in [('BASE',4,0),('END',4,0x14),('TYPE',4,0x18),('ATTR',8,0x20)]:
                memory('REGION'+str(i)+'_'+name,width,region,off)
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
_,FIELDS=observations(ORIGINAL)
_,ROOTS_FIELDS=observations(ROOTS)

def field_widths(profile=ORIGINAL):
    return ROOTS_FIELDS if profile.host_registration else FIELDS

def qmp_value(text,name,width=16):
    hits=re.findall(r'(?<![A-Z0-9_])'+re.escape(name)+rf'=([0-9a-fA-F]{{{width}}})(?![0-9a-fA-F])',text)
    req(len(hits)==1,'missing or duplicate QMP '+name)
    return int(hits[0],16)

def validate(values,qmp,profile=ORIGINAL):
    fields=field_widths(profile)
    req(set(values)==set(fields),'missing or extra PID1 field')
    req(all(type(v) is int and 0<=v<1<<(8*fields[k]) for k,v in values.items()),'invalid field width')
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
        v['THREAD_CONT']==profile.symbols['_task_wait_to_return'] and v['THREAD_WAIT_EVENT']==v['TASK']+0x68,
        'PID1 blocked child thread linkage/continuation not proven')
    req(v['MAP_OWNER']==v['TASK'] and v['TASK_MAP']!=v['KERNEL_MAP'] and
        v['KERNEL_MAP_PMAP']==v['KERNEL_PMAP'] and v['PMAP']!=v['KERNEL_PMAP'] and
        v['PMAP_MODE']==1 and v['PMAP_EPTP']==0 and len({v[k] for k in PHYS})==3 and
        v['PMAP_PML4']%4096==v['PMAP_UPML4']%4096==0 and v['PMAP_PML4']!=v['PMAP_UPML4'],
        'PID1 independent 64-bit user address space not proven')
    arena=None
    if profile.host_registration:
        base,end,kc,boot,limit=(v[x] for x in ('ARENA_BASE','ARENA_END','KC_BASE','BOOT_START','BOOT_LIMIT'))
        need_arena=(0<base<kc<boot<limit<end<=GUEST_RAM and not (base|end)&((2<<20)-1) and not (kc|boot|limit)&4095 and
            limit-boot==8<<20 and end-limit>=64<<20 and boot<=v['KERNEL_CR3']<=limit-4096 and
            all(limit<=v[x]<=end-4096 for x in ('PMAP_CR3','PMAP_UCR3')) and v['FIXTURE_ENABLED']==1)
        req(need_arena,'actual guest arena/scratch/free-tail or pmap fixture enable not proven')
        req(1<=v['REGION_COUNT']<=2,'unexpected native managed pmap memory region count')
        managed=[]
        for i in range(v['REGION_COUNT']):
            lo,hi,kind,attr=(v[f'REGION{i}_{x}'] for x in ('BASE','END','TYPE','ATTR'))
            req(kc//4096<=lo<=hi<end//4096 and kind==7 and attr==8 and (not managed or managed[-1][1]<lo),
                'native managed pmap region not conventional owned RAM')
            managed.append((lo,hi))
        req(all(any(lo<=v[x]//4096<=hi for lo,hi in managed) for x in ('KERNEL_CR3','PMAP_CR3','PMAP_UCR3')),
            'physical roots absent native managed regions')
        arena={'base':base,'end':end,'kc':kc,'scratch':boot,'free_start':limit,'managed_regions':managed}
    qmpregs={name:qmp_value(qmp,name) for name in ('RBX','R14','RDI','RSI','CR3')}
    req(qmpregs['RBX']==v['THREAD'] and qmpregs['R14']==v['TASK'] and qmpregs['RDI']==v['ARG_TASK'] and
        qmpregs['RSI']==v['WAKE_FLAGS'] and (qmpregs['CR3']&~0xfff)==v['KERNEL_CR3'],
        'independent QMP registers do not prove pre-wake kernel context')
    result={'pid':1,'kernel_sha256':profile.sha,'stop':hex(profile.stop),'before_wake':True,'user_executed':False,
        'thread_blocked':True,'ipc_active':True,'native_separate_pmap':True,'kernel_cr3':hex(v['KERNEL_CR3']),
        'child_cr3':hex(v['PMAP_CR3']),'child_ucr3':hex(v['PMAP_UCR3']),'qmp_registers':qmpregs,'observations':v}
    if arena is not None:result['arena']=arena
    return result

def evidence(debugger,qmp,debugger_observation,profile=ORIGINAL):
    values={name:debugger_observation(debugger,'XNUSTAGE:PID1_'+name,width*2) for name,width in field_widths(profile).items()}
    return validate(values,qmp,profile)
