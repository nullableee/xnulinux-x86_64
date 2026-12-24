#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host/native root registration correlation, pre-wake, first Ring0 activation, AST/BSD init or entitlement entry, no user execution."""
import collections
import re

# Linux printk has a timestamp and task id; the optional asynchronous trace
# ring copies the same text without prefix and may drain after all-stop.
PREFIX=r'\[\s*[0-9]+\.[0-9]{6}\]\[\s*T[0-9]+\] '
ARENA=re.compile(r'xnu86: owned arena pa=0x([0-9a-f]{1,16})\.\.0x([0-9a-f]{1,16}) \(([0-9]+) MiB\), KC=0x([0-9a-f]{1,16}), scratch=0x([0-9a-f]{1,16}), free tail=([0-9]+) MiB')
PIN=re.compile(r'xnu: task root registry pinned kernel=0x([0-9a-f]{1,16})')
ACK=re.compile(r'xnu: PMAP_(REGISTER|UNREGISTER) verified full=0x([0-9a-f]{1,16}) restricted=0x([0-9a-f]{1,16}) caller=0x([0-9a-f]{1,16}) kernel=0x([0-9a-f]{1,16})(?: generation=([0-9]+))?')
CALL=re.compile(r'upcall: call=(210|844|846|847) a1=0x([0-9a-f]{1,16}) a2=0x([0-9a-f]{1,16}) preempt=0x0 nmi=0 irqoff=0')
BAD=re.compile(r'xnu: (?:PMAP_(?:REGISTER|UNREGISTER) rejected|captured root rejected|task root registry pin rejected|invalid KERNEL_TABLES request)')
INTEREST=re.compile(r'(?:xnu: (?:task root registry pinned|PMAP_(?:REGISTER|UNREGISTER))|\bupcall: call=(?:210|844|846|847)(?:\s|$))')
GUEST_RAM=768*1024*1024
KERNEL_SHA='ca264e855710281f39bf644b561588a9c3fbc20fb929e073332ec0d23399518a'
FIXED_AST_SHA='12e2f5746a782f87b0db54d5844914d171d8072588a91d69dcc088b8f4214b3c'

def need(ok,why):
    if not ok:raise RuntimeError(why)
def phys(x):return type(x) is int and 0<x<GUEST_RAM and x%4096==0

def prove(serial,pid1_proof,*,ring0=False,ast=False,bsdinit=False,entitlement_entry=False):
    need(sum(map(bool,(ring0,ast,bsdinit,entitlement_entry)))<=1,'conflicting registered-root proof modes')
    need(pid1_proof.get('kernel_sha256') in ((FIXED_AST_SHA,) if bsdinit or entitlement_entry else (KERNEL_SHA,FIXED_AST_SHA) if ast else (KERNEL_SHA,)) and pid1_proof.get('user_executed') is False and isinstance(pid1_proof.get('arena'),dict),'requires authenticated stopped 0040 PID1/arena proof')
    if entitlement_entry:
        need(pid1_proof.get('entitlement_entry') is True and pid1_proof.get('before_wake') is False and pid1_proof.get('ast_handler_entered') is True and pid1_proof.get('before_entitlement_body') is True and pid1_proof.get('before_load_body') is True and pid1_proof.get('hardware_cpl')==0 and pid1_proof.get('hardware_if')==0 and pid1_proof.get('virtual_if') in (0,1),'requires authenticated stopped 0041 native entitlement entry proof')
    elif bsdinit:
        need(pid1_proof.get('bsdinit_entry') is True and pid1_proof.get('before_wake') is False and pid1_proof.get('ast_handler_entered') is True and pid1_proof.get('before_bsdinit_body') is True and pid1_proof.get('hardware_cpl')==0 and pid1_proof.get('hardware_if')==0 and pid1_proof.get('virtual_if') in (0,1),'requires authenticated stopped 0041 BSD init entry proof')
    elif ast:
        need(pid1_proof.get('ast_entry') is True and pid1_proof.get('before_wake') is False and pid1_proof.get('before_ast_body') is True and pid1_proof.get('hardware_cpl')==0 and pid1_proof.get('hardware_if')==0 and pid1_proof.get('virtual_if') in (0,1),'requires authenticated stopped 0040/0041 AST entry proof')
    elif ring0:
        need(pid1_proof.get('ring0_scheduled') is True and pid1_proof.get('before_wake') is False and pid1_proof.get('before_continuation_body') is True and pid1_proof.get('before_ast') is True and pid1_proof.get('hardware_cpl')==0,'requires authenticated stopped 0040 first Ring0 proof')
    else:
        need(pid1_proof.get('before_wake') is True,'requires authenticated stopped 0040 pre-wake proof')
    v=pid1_proof['observations'];q=pid1_proof['qmp_registers'];key=(v['PMAP_CR3'],v['PMAP_UCR3']);kernel=v['KERNEL_CR3']
    active_ok=q['CR3']==key[0] if ring0 or ast or bsdinit or entitlement_entry else q['CR3']&~0xfff==kernel
    need(len(set((*key,kernel)))==3 and all(phys(p) for p in (*key,kernel)) and active_ok,'PID1 physical roots invalid or actual CR3 mismatch')
    lines=serial.splitlines();need(not any(BAD.search(l) or re.search(r'\bdropped=[1-9][0-9]*\s*$',l) for l in lines),'host rejected root proof or dropped trace')
    arenas=[]
    for i,line in enumerate(lines):
        m=re.match(PREFIX,line)
        if m and 'xnu86: owned arena' in line[m.end():]:
            found=ARENA.fullmatch(line[m.end():]);need(found,'malformed synchronous owned arena log');arenas.append((i,found.groups()))
    need(len(arenas)==1,'missing or duplicate host owned arena geometry')
    arena_index,geo=arenas[0];base,end,size,kc,scratch,free=(int(x,10 if i in (2,5) else 16) for i,x in enumerate(geo));free_start=scratch+(8<<20)
    need(0<base<kc<scratch<free_start<end<=GUEST_RAM and (base|end)&((2<<20)-1)==0 and (kc|scratch)&4095==0 and
         end-base==size<<20 and end-free_start>=64<<20 and (end-free_start)>>20==free,'host arena range or free-tail geometry invalid')
    direct=pid1_proof['arena'];need((base,end,kc,scratch,free_start)==tuple(direct[k] for k in ('base','end','kc','scratch','free_start')),
        'host loader arena differs from native direct owned RAM globals')
    need(scratch<=kernel<=free_start-4096 and all(free_start<=x<=end-4096 for x in key),'registered root outside exact owned scratch/free tail')

    # Authoritative timestamped records are serialized with the actual
    # synchronous Linux upcall. Unprefixed ring copies are corroborative only.
    boot=None;ready=False;pending=None;active={};generation=0;events=[];acks=collections.Counter();ringacks=collections.Counter();calls=[];pin_seen=False
    for index,line in enumerate(lines):
        m=re.match(PREFIX,line)
        if m is None:
            if line.startswith('xnu: PMAP_'):
                need(ACK.fullmatch(line),'malformed async PMAP marker');ringacks[line]+=1
            continue
        body=line[m.end():];c=CALL.fullmatch(body);p=PIN.fullmatch(body);a=ACK.fullmatch(body)
        if not (c or p or a):
            need(not INTEREST.search(body),'malformed synchronous root lifecycle marker');continue
        if c:
            call=int(c[1]);arg1,arg2=map(lambda x:int(x,16),c.groups()[1:]);calls.append((call,arg1,arg2))
            if call==210:
                need(index>arena_index and boot is None and not pin_seen and arg1==kernel and arg2==0,'wrong or duplicate kernel-root call210');boot=arg1
            elif call==844:
                need(pin_seen and not ready and (arg1,arg2)==(1,0),'wrong or duplicate descriptor-ready call844');ready=True
            else:
                need(ready and pending is None and all(phys(x) for x in (arg1,arg2)) and arg1!=arg2,'invalid or interleaved root lifecycle call');pending=(call,arg1,arg2)
            continue
        if p:
            need(boot==kernel and not pin_seen and not ready and int(p[1],16)==kernel,'wrong or duplicate root registry kernel pin');pin_seen=True;continue
        op,full,restricted,caller,hostkernel,gen=a.groups();full,restricted,caller,hostkernel=(int(x,16) for x in (full,restricted,caller,hostkernel));pair=(full,restricted)
        need(ready and pending==(846 if op=='REGISTER' else 847,*pair) and hostkernel==kernel and
             all(phys(x) for x in (full,restricted,caller,hostkernel)),'host root acknowledgement does not match pending scalar call');pending=None
        # All roots must be kernel or previously accepted full roots at call
        # time; restricted roots are never valid CPL0 callers.
        need(caller==kernel or caller in {k[0] for k in active},'host root lifecycle caller was not previously verified')
        if op=='REGISTER':
            need(len(set((*pair,kernel)))==3 and not any(set(pair)&set(old) for old in active) and gen is not None and int(gen)==generation+1,'invalid registration generation or reused live root');generation=int(gen);active[pair]={'caller':caller,'kernel':hostkernel,'generation':generation};events.append(('register',pair,generation))
        else:
            need(gen is None and pair in active and caller not in pair,'invalid or active root unregistration');del active[pair];events.append(('unregister',pair,None))
        acks[body]+=1
    need(all(ringacks[k]<=acks[k] for k in ringacks),'asynchronous root acknowledgement contradicts synchronous record')
    need(pin_seen and ready and pending is None and key in active,'missing live host acceptance for exact PID1 root pair')
    need(active[key]['caller']==kernel and active[key]['kernel']==kernel,'PID1 initial root registration was not under captured kernel CR3')
    result={'native_kernel_root':hex(kernel),'native_full_root':hex(key[0]),'native_restricted_root':hex(key[1]),'host_generation':active[key]['generation'],'host_verified':True,'before_wake':not (ring0 or ast or bsdinit or entitlement_entry),'arena':{'base':hex(base),'end':hex(end),'kc':hex(kc),'scratch':hex(scratch),'free_start':hex(free_start),'size_mib':size,'free_tail_mib':free},'registration_caller':hex(active[key]['caller']),'verified_lifecycle_events':len(events),'active_pairs':len(active),'synchronous_scalar_calls':len(calls)}
    if ring0:result.update(ring0_scheduled=True,active_full_cr3=hex(key[0]))
    if ast:result.update(ast_entry=True,active_full_cr3=hex(key[0]))
    if bsdinit:result.update(bsdinit_entry=True,active_full_cr3=hex(key[0]))
    if entitlement_entry:result.update(entitlement_entry=True,active_full_cr3=hex(key[0]))
    return result
