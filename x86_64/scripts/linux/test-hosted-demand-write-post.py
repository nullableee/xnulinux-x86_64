#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Exercise actual 0029 bounded pre-walk/post-proof and post-vm_fault routing.

The native pmap traversal APIs are mocked by four synthetic entries. Check
that child lookup never occurs after a denied parent, physical-frame width
is never truncated, access is effectively supervisor RW/NX, the exact wired
PPN is retained, and VIF is masked for every query but restored on return.
The real VM map entry/object proof is tested separately; no active page
mapping, allocator, VM or interrupt is used here.
"""
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
patch = root / 'patches/0029-linux64-x86-owned-iokit-pageable-write.patch'
new = '\n'.join(line[1:] for line in patch.read_text().splitlines() if line.startswith(' ') or (line.startswith('+') and not line.startswith('+++')))


def grab(pattern):
    m = re.search(pattern, new, re.M | re.S)
    if m is None:
        raise SystemExit('Missing production helper/route: ' + pattern)
    return m.group()


helpers = '\n'.join(grab(r'^static boolean_t\n' + name + r'\(.*?^\}') for name in (
    'linux64_guest_table_writable', 'linux64_guest_translation_missing', 'linux64_guest_missing_write_repaired'))
branch = grab(r'^\t\tif \(linux64_hook && hosted_missing_ppn != 0\) \{.*?^\t\t\}')

preamble = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define TRUE true
#define FALSE false
#define PAGE_SHIFT 12
#define PG_FRAME 0x000fffffffffF000ULL
#define INTEL_PTE_VALID 1ULL
#define INTEL_PTE_WRITE 2ULL
#define INTEL_PTE_USER 4ULL
#define INTEL_PTE_PS 0x80ULL
#define INTEL_PTE_NX (1ULL<<63)
#define VM_PROT_NONE 0
#define VM_PROT_READ 1
#define VM_PROT_WRITE 2
#define VM_PROT_EXECUTE 4
#define KERN_SUCCESS 0
#define KERN_FAILURE 5
#define KERN_PROTECTION_FAILURE 2
#define PF UINT32_C(0x45678)
#define OTHER UINT32_C(0x45679)
#define ROOT UINT64_C(0x1000000)
#define VA UINT64_C(0xffffffad7a1b4000)
#define P_W (INTEL_PTE_VALID|INTEL_PTE_WRITE)
#define LEAF_BITS (P_W|INTEL_PTE_NX)
#define FRAME(p) ((uint64_t)(p)<<PAGE_SHIFT)
typedef bool boolean_t;
typedef uint32_t ppnum_t;
typedef uint64_t vm_map_offset_t;
typedef uint64_t pt_entry_t;
typedef uint32_t vm_prot_t;
typedef int kern_return_t;
struct pmap { uint64_t pm_cr3; };
static struct pmap kp;
static struct pmap *kernel_pmap;
static uint64_t cr3;
static unsigned linux64_vint[2], linux64_hook;
static uint64_t entry[4];
static bool is_null[4];
static unsigned walked, ownership_reads, cr3_reads, find_calls, prot_calls;
static ppnum_t find_ppn;
static kern_return_t prot_result;
static vm_prot_t reported_prot;
static unsigned common_returns, terminal_faults;
static unsigned linux64_cpu_slot(void) { return 1; }
static uint64_t get_cr3_base(void) { assert(linux64_vint[1]==0); ++cr3_reads; return cr3; }
static bool owned(ppnum_t p) { return p==PF || p==OTHER || p==0x101 || p==0x102 || p==0x103; }
static bool pmap_valid_page(ppnum_t p) { assert(linux64_vint[1]==0); ++ownership_reads; return owned(p); }
static const uint64_t *walk(unsigned level,struct pmap *map,uint64_t va) {
    assert(map==kernel_pmap && map==&kp && va==VA && linux64_vint[1]==0);
    assert(walked==level);
    /* The fixture forbids every attempt to follow a truly missing,
       non-writable, oversized, malformed or unowned ancestor. */
    for(unsigned i=0;i<level;i++) {
        uint64_t frame=(entry[i]&PG_FRAME)>>PAGE_SHIFT;
        assert(!is_null[i] && (entry[i]&(P_W|INTEL_PTE_PS))==P_W && frame!=0 && frame<=UINT32_MAX && owned((ppnum_t)frame));
    }
    ++walked;
    return is_null[level]?NULL:&entry[level];
}
static const uint64_t *pmap64_pml4(struct pmap *p,uint64_t va){return walk(0,p,va);}
static const uint64_t *pmap64_pdpt(struct pmap *p,uint64_t va){return walk(1,p,va);}
static const uint64_t *pmap_pde(struct pmap *p,uint64_t va){return walk(2,p,va);}
static const pt_entry_t *pmap_pte(struct pmap *p,uint64_t va){return walk(3,p,va);}
static ppnum_t pmap_find_phys_nofault(struct pmap *p,uint64_t va){
    assert(p==kernel_pmap && va==VA && walked==4 && !linux64_vint[1]);
    ++find_calls; return find_ppn;
}
static kern_return_t pmap_get_prot(struct pmap *p,uint64_t va,vm_prot_t *prot){
    assert(p==kernel_pmap && va==VA && walked==4 && !linux64_vint[1]);
    assert(find_calls==1); ++prot_calls; *prot=reported_prot; return prot_result;
}
'''
route = r'''
/* Exact new post-vm_fault branch, with the old native continuation modeled.
 * Initial map-entry qualification and actual vm_fault are separate tests. */
static kern_return_t route_model(kern_return_t result,ppnum_t hosted_missing_ppn)
{
    const vm_map_offset_t vaddr=VA;
    kern_return_t fault_result=result;
@BRANCH@
    if(result==KERN_SUCCESS) goto common_return;
    goto debugger_entry;
common_return:
    ++common_returns; return KERN_SUCCESS;
debugger_entry:
    ++terminal_faults; return fault_result;
}
'''.replace('@BRANCH@',branch)
body = r'''
static void reset(bool missing)
{
    kp.pm_cr3=ROOT; kernel_pmap=&kp; cr3=ROOT;
    linux64_vint[0]=0x55; linux64_vint[1]=missing?0:1; linux64_hook=1;
    memset(is_null,0,sizeof(is_null));
    for(unsigned i=0;i<3;i++) entry[i]=FRAME(0x101+i)|P_W|INTEL_PTE_USER|0x60; /* native upper U allowed */
    entry[3]=missing?0:FRAME(PF)|LEAF_BITS|0x60;
    walked=ownership_reads=cr3_reads=find_calls=prot_calls=common_returns=terminal_faults=0;
    find_ppn=PF; prot_result=KERN_SUCCESS; reported_prot=VM_PROT_READ|VM_PROT_WRITE;
}
static void check_missing(bool yes,unsigned walks)
{
    uint64_t original[4]; memcpy(original,entry,sizeof(entry));
    assert(linux64_guest_translation_missing(VA)==yes && walked==walks);
    assert(!memcmp(original,entry,sizeof(entry)) && linux64_vint[0]==0x55 && linux64_vint[1]==0);
    assert(!find_calls&&!prot_calls&&!cr3_reads);
}
static void check_repaired(bool yes,ppnum_t expected,unsigned walks,unsigned finds,unsigned prots)
{
    uint64_t original[4]; memcpy(original,entry,sizeof(entry));
    unsigned vif=linux64_vint[1];
    assert(linux64_guest_missing_write_repaired(VA,expected)==yes);
    assert(walked==walks && find_calls==finds && prot_calls==prots);
    assert(!memcmp(original,entry,sizeof(entry)) && linux64_vint[0]==0x55 && linux64_vint[1]==vif);
}
int main(void)
{
    /* Preflight accepts zero only, at any level, and must not chase
       encoded nonpresent/compressed, read-only, large or unowned parents. */
    for(unsigned i=0;i<4;i++) {
        reset(true); entry[i]=0; check_missing(true,i+1);
        reset(true); is_null[i]=true; check_missing(false,i+1);
        reset(true); entry[i]&=~INTEL_PTE_VALID; entry[i]|=FRAME(0x1234); check_missing(false,i+1);
        reset(true); entry[i]=FRAME(0x1234)|P_W; check_missing(false,i+1);
    }
    for(unsigned i=0;i<3;i++) {
        reset(true); entry[i]&=~INTEL_PTE_WRITE; check_missing(false,i+1);
        reset(true); entry[i]|=INTEL_PTE_PS; check_missing(false,i+1);
        reset(true); entry[i]=P_W; check_missing(false,i+1);
        reset(true); entry[i]|=FRAME(UINT64_C(1)<<32); check_missing(false,i+1);
    }
    reset(false); linux64_vint[1]=0;check_missing(false,4); /* already present */

    /* Postproof accepts exact resident owned PFN with supervisor RW/NX
       and writable native upper levels even when upper U/S bits are set. */
    reset(false); check_repaired(true,PF,4,1,1);
    reset(false); entry[0]&=~INTEL_PTE_USER; entry[1]|=INTEL_PTE_NX; check_repaired(true,PF,4,1,1);
    reset(false); linux64_vint[1]=0; check_repaired(false,PF,0,0,0);
    reset(false); linux64_vint[1]=2; check_repaired(false,PF,0,0,0);
    reset(false); kernel_pmap=NULL; check_repaired(false,PF,0,0,0);
    reset(false); check_repaired(false,0,0,0,0);
    reset(false); check_repaired(false,0xdead,0,0,0);
    reset(false); cr3+=4096; check_repaired(false,PF,0,0,0);
    for(unsigned i=0;i<4;i++) {
        reset(false); is_null[i]=true; check_repaired(false,PF,i+1,0,0);
        reset(false); entry[i]&=~INTEL_PTE_VALID; check_repaired(false,PF,i+1,0,0);
        reset(false); entry[i]&=~INTEL_PTE_WRITE; check_repaired(false,PF,i+1,0,0);
        reset(false); entry[i]=P_W; check_repaired(false,PF,i+1,0,0);
        reset(false); entry[i]|=FRAME(UINT64_C(1)<<32); check_repaired(false,PF,i+1,0,0);
        reset(false); entry[i]=FRAME(0xdead)|P_W|INTEL_PTE_NX; check_repaired(false,PF,i+1,0,0);
    }
    for(unsigned i=0;i<3;i++){reset(false);entry[i]|=INTEL_PTE_PS;check_repaired(false,PF,i+1,0,0);}
    reset(false); entry[3]|=INTEL_PTE_USER; check_repaired(false,PF,4,0,0);
    reset(false); entry[3]&=~INTEL_PTE_NX; check_repaired(false,PF,4,0,0);
    reset(false); entry[3]=FRAME(OTHER)|LEAF_BITS; check_repaired(false,PF,4,0,0);
    reset(false); find_ppn=OTHER; check_repaired(false,PF,4,1,0);
    reset(false); find_ppn=0; check_repaired(false,PF,4,1,0);
    reset(false); prot_result=KERN_FAILURE; check_repaired(false,PF,4,1,1);
    reset(false); reported_prot=VM_PROT_READ; check_repaired(false,PF,4,1,1);
    reset(false); reported_prot|=VM_PROT_EXECUTE; check_repaired(false,PF,4,1,1);

    /* The actual new trap routing must never return after a nominal
       VM success if the post-proof failed. Failed VM skips the walker. */
    reset(false); assert(route_model(KERN_SUCCESS,PF)==KERN_SUCCESS && common_returns==1&&!terminal_faults&&walked==4&&linux64_vint[1]==1);
    reset(false); entry[3]=FRAME(OTHER)|LEAF_BITS; assert(route_model(KERN_SUCCESS,PF)==KERN_FAILURE && !common_returns&&terminal_faults==1&&walked==4);
    reset(false); assert(route_model(KERN_PROTECTION_FAILURE,PF)==KERN_PROTECTION_FAILURE && !common_returns&&terminal_faults==1&&!walked);
    reset(false); assert(route_model(KERN_SUCCESS,0)==KERN_SUCCESS && common_returns==1&&!terminal_faults&&!walked); /* original E3 path */
    reset(false); linux64_hook=0;assert(route_model(KERN_SUCCESS,PF)==KERN_SUCCESS && common_returns==1&&!terminal_faults&&!walked); /* non-hosted */
    puts("PASS: exact 0029 genuinely empty walk, no unowned/large/truncated frames; post native fault exact wired PFN/supervisor RW-NX, all upper W, VIF restored, no false common_return");
    return 0;
}
'''
with tempfile.TemporaryDirectory(prefix='xnu-demand-write-post-') as name:
    src = Path(name) / 'probe.c'
    exe = Path(name) / 'probe'
    src.write_text(preamble + '\n' + helpers + route + body)
    subprocess.run(shlex.split(os.environ.get('CC','cc')) + ['-std=c11','-O2','-Wall','-Wextra','-Werror','-fsanitize=undefined',str(src),'-o',str(exe)],check=True)
    subprocess.run([str(exe)],check=True)
