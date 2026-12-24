#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Exercise native XNU kmem startup placement under the 0032 hosted VA cap.

Actual kmem_init, fuzz, claim sizing/shuffle/readjust/placement functions
from the pinned XNU source run against a pure sparse interval-map model.
No physical allocator, page tables, module, QEMU or live Linux mappings.
The host-map cap helper's malformed-input tests live in a separate fixture.
"""
import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('xnu_source',type=Path)
a=p.parse_args()
s=a.xnu_source/'osfmk'
repo=Path(__file__).resolve().parents[2]
vm=(s/'vm/vm_kern.c').read_text()
pmap=(s/'x86_64/pmap.c').read_text()
resident=(s/'vm/vm_resident.c').read_text()

def fn(source, signature):
    start=source.index(signature)
    return source[start:source.index('\n}',start)+2]

# Pull the exact nominal x86 address constants from source, not a Linux
# address literal or an arbitrary reduction to a smaller fake kernel map.
param=(s/'mach/i386/vm_param.h').read_text()
macros=[]
for name in ('VM_MIN_KERNEL_ADDRESS','VM_MIN_KERNEL_AND_KEXT_ADDRESS','VM_MAX_KERNEL_ADDRESS','VM_MAX_KERNEL_ADDRESS_EFI32'):
    m=re.search(r'^#define\s+'+name+r'\s+.+$',param,re.M)
    assert m, name
    macros.append(m.group())

funcs='\n'.join(fn(vm,sig) for sig in (
    'static vm_map_size_t\nkmem_claim_to_allocation_size(',
    'static vm_map_size_t\nkmem_allocation_to_claim_size(',
    'static struct mach_vm_range\nkmem_fuzz_start(',
    'void\nkmem_shuffle(',
    'static void\nkmem_shuffle_claims(',
    'static void\nkmem_readjust_ranges(',
    'static void\nkmem_add_extra_claims(',
    'static void\nkmem_scramble_ranges(',
    'void\nkmem_init('))
assert not re.search(r'linux64|host_map',funcs), 'unexpected hosted changes to the native placer'
# Actual IOKit fixed submap is initialized to its selected claim's start
# and end and replaces that reserved entry, not an independent arbitrary
# address. Check the relationship against the real consumer.
iokit=(a.xnu_source/'iokit/Kernel/IOLib.cpp').read_text()
assert 'KMEM_RANGE_REGISTER_STATIC(gIOKitPageableFixed,' in iokit
assert re.search(r'gIOKitPageableMap\.map = kmem_suballoc\(kernel_map,\s*&gIOKitPageableFixedRange.min_address,\s*kIOPageableMapSize,\s*VM_MAP_CREATE_DEFAULT,\s*VM_FLAGS_FIXED \| VM_FLAGS_OVERWRITE,',iokit)
assert 'gIOKitPageableMap.end     = gIOKitPageableFixedRange.max_address;' in iokit
assert 'kIOPageableMaxAllocSize = 512ULL * 1024 * 1024' in iokit and 'kIOPageableMapSize      = 8ULL * kIOPageableMaxAllocSize' in iokit

preamble=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#define PAGE_SIZE UINT64_C(4096)
#define PAGE_MASK (PAGE_SIZE-1)
#define GB (UINT64_C(1024)*1024*1024)
#define MB (UINT64_C(1024)*1024)
#define KB UINT64_C(1024)
#define trunc_page(v) ((v)&~PAGE_MASK)
#define round_page(v) trunc_page((v)+PAGE_MASK)
#define ptoa(v) ((uint64_t)(v)*PAGE_SIZE)
#define vm_map_round_page(v,mask) (((v)+(mask))&~(mask))
#define vm_map_trunc_page(v,mask) ((v)&~(mask))
#define VM_MAP_PAGE_MASK(map) PAGE_MASK
#define KMEM_MAX_CLAIMS 50
#define KMEM_RANGE_ID_NUM_PTR 3
#define ZSECURITY_CONFIG(x) 1
#define KC_NONE 0
#define KC_NO_ENTRY 1
#define KC_NO_MOVE 2
#define KERN_SUCCESS 0
#define KERN_NO_SPACE 3
#define VM_MAP_CREATE_DEFAULT 0
#define VM_MAP_KERNEL_FLAGS_NONE 0
#define VM_MAP_KERNEL_FLAGS_FIXED() 1
#define VM_OBJECT_NULL NULL
#define FALSE 0
#define VM_PROT_NONE 0
#define VM_INHERIT_DEFAULT 0
#define DEVELOPMENT 0
#define DEBUG 0
#define MACH_ASSERT 0

typedef uint64_t vm_offset_t,vm_map_offset_t,vm_map_address_t,vm_map_size_t;
typedef int kern_return_t;
@MACROS@
struct mach_vm_range { uint64_t min_address,max_address; };
struct kmem_range_startup_spec { const char *kc_name;struct mach_vm_range *kc_range;uint64_t kc_size;unsigned kc_flags; };
static struct kmem_range_startup_spec kmem_claims[KMEM_MAX_CLAIMS];
static uint32_t kmem_claim_count;
enum {KMEM_RANGE_ID_IO,KMEM_RANGE_ID_PTR_0,KMEM_RANGE_ID_PTR_1,KMEM_RANGE_ID_PTR_2,KMEM_RANGE_ID_DATA_PRIVATE,KMEM_RANGE_ID_DATA_SHARED,RANGE_COUNT};
static struct mach_vm_range ranges[RANGE_COUNT];
static uint64_t ptr_range_size,data_range_size,shared_data_range_size;
static struct mach_vm_range *kmem_range(int id) {assert(id>=0&&id<RANGE_COUNT);return &ranges[id];}
static uint64_t mach_vm_range_size(const struct mach_vm_range *r) {assert(r->min_address<=r->max_address);return r->max_address-r->min_address;}

/* Sparse ordered intervals only: a reserve or claim is a pair of VAs, not
 * allocated memory. Fail immediately on wrap, unaligned VA, overlap, an
 * out-of-map entry, or an unexpected unlocked operation. */
struct map { uint64_t lo,hi;bool locked;unsigned n;struct mach_vm_range e[128]; };
static struct map store,*kernel_map;
static unsigned created,wire_limits,kext_calls;
static uint64_t rng_state,force_fuzz;
static unsigned rng_mode;
static uint64_t early_random(void) {if(force_fuzz!=UINT64_MAX)return force_fuzz; rng_state^=rng_state<<13;rng_state^=rng_state>>7;rng_state^=rng_state<<17;return rng_state;}
static uint16_t kmem_get_random16(uint16_t upper){ if(rng_mode==1)return upper;if(rng_mode==2)return 0;uint64_t old=force_fuzz;force_fuzz=UINT64_MAX;uint16_t out=(uint16_t)(early_random()%(upper+1));force_fuzz=old;return out; }
static void panic(const char *fmt,...) __attribute__((noreturn));
static void panic(const char *fmt,...) {va_list ap;va_start(ap,fmt);vfprintf(stderr,fmt,ap);va_end(ap);fputc('\n',stderr);abort();}
static void *pmap_kernel(void){return &store;}
static uint64_t vm_map_min(struct map *m){assert(m==&store);return m->lo;}
static uint64_t vm_map_max(struct map *m){assert(m==&store);return m->hi;}
static void vm_map_ilk_lock(struct map *m){assert(m==&store&&!m->locked);m->locked=true;}
static void vm_map_ilk_unlock(struct map *m){assert(m==&store&&m->locked);m->locked=false;}
static void vm_map_will_allocate_early_map(struct map **m){assert(m==&kernel_map&&!kernel_map);}
static struct map *vm_map_create_options(void *p,uint64_t lo,uint64_t hi,int flags){
    assert(p==&store && flags==0 && !created++ && hi>lo && !((lo|hi)&PAGE_MASK));
    memset(&store,0,sizeof(store));store.lo=lo;store.hi=hi;return &store;
}
static void insert(uint64_t lo,uint64_t hi){
    assert(lo<hi && lo>=store.lo && hi<=store.hi && !((lo|hi)&PAGE_MASK));
    assert(store.n<sizeof(store.e)/sizeof(store.e[0]));unsigned pos=0;
    while(pos<store.n && store.e[pos].min_address<lo)++pos;
    if(pos)assert(store.e[pos-1].max_address<=lo);
    if(pos<store.n)assert(hi<=store.e[pos].min_address);
    memmove(store.e+pos+1,store.e+pos,(store.n-pos)*sizeof(store.e[0]));
    store.e[pos]=(struct mach_vm_range){lo,hi};++store.n;
}
static int vm_map_enter(struct map*m,uint64_t*start,uint64_t size,uint64_t offset,int flags,void*obj,uint64_t objoff,int copy,int prot,int maxprot,int inherit){
    assert(m==&store&&!m->locked && !offset && flags==1 && !obj && !objoff && !copy && !prot && !maxprot && !inherit);
    assert(size<=UINT64_MAX-*start);insert(*start,*start+size);return KERN_SUCCESS;
}
static void kmem_set_user_wire_limits(void){++wire_limits;}
static void kext_alloc_init(void){assert(kernel_map==&store && !store.locked);++kext_calls;}
static void kmem_insert_entry(uint64_t lo,uint64_t hi,bool guard){(void)guard;assert(store.locked);insert(lo,hi);}
typedef struct {uint64_t start;} vm_map_store_rsv_t;
#define vmsr_start(rsv) ((rsv).start)
static uint64_t vm_map_store_lookup_hole(struct map*m,uint64_t at,uint64_t end){
    assert(m==&store && m->locked && at>=m->lo && at<=end && end<=m->hi);
    for(unsigned i=0;i<m->n;i++){
        if(at<m->e[i].min_address)return (m->e[i].min_address<end?m->e[i].min_address:end)-at;
        if(at<m->e[i].max_address)return 0;
    }return end-at;
}
static int vm_map_store_find_space(struct map*m,struct mach_vm_range range,int flags,uint64_t size,uint64_t mask,vm_map_store_rsv_t*rsv){
    assert(m==&store && m->locked && !flags && mask==0 && size==PAGE_SIZE);
    uint64_t at=range.min_address;
    for(unsigned i=0;i<m->n&&at<range.max_address;i++){
        uint64_t end=m->e[i].min_address;
        if(end>range.max_address)end=range.max_address;
        if(at<=end && end-at>=size){rsv->start=at;return KERN_SUCCESS;}
        if(at<m->e[i].max_address)at=m->e[i].max_address;
    }
    if(at<=range.max_address && range.max_address-at>=size){rsv->start=at;return KERN_SUCCESS;}
    return KERN_NO_SPACE;
}
'''.replace('@MACROS@','\n'.join(macros))

body=r'''
/* Fixed claim geometry from a real DEVELOPMENT x86_64 boot (slightly
 * varying pmap_struct per case): all 10 startup claims + native kmem IO,
 * 3 pointer and 2 data claims are placed by actual source functions. */
static const struct {const char*name;uint64_t size;} fixed[]={
    {"mb",64*MB},{"zones",128*GB},{"bufferhdr",392*KB},{"zone_meta",512*MB},
    {"bsd_pageable",33*MB+8*KB},{"compressor",2*GB},{"ipc_kernel_copy_map",8*MB},
    {"pmap_struct",2304*KB},{"ipc_kernel_map",64*MB},{"gIOKitPageableFixed",4*GB}
};
enum {N_FIXED=sizeof(fixed)/sizeof(fixed[0]),N_CLAIMS=N_FIXED+RANGE_COUNT};
static struct mach_vm_range claim_fixed[N_FIXED];
static bool first_seen[N_CLAIMS],last_seen[N_CLAIMS];
static unsigned claim_index(const struct mach_vm_range *r){
    for(unsigned i=0;i<N_FIXED;i++)if(r==&claim_fixed[i])return i;
    for(unsigned i=0;i<RANGE_COUNT;i++)if(r==&ranges[i])return N_FIXED+i;
    abort();
}
static bool overlaps(uint64_t lo,uint64_t hi,uint64_t page){return lo<page+PAGE_SIZE && page<hi;}
static unsigned trial(uint64_t cap,uint64_t start,uint64_t seed,unsigned mode,uint64_t fuzz,const uint64_t*hosts,unsigned count,bool native, bool reserve_hole, bool restricted){
    assert(!(cap&PAGE_MASK)&&!(start&PAGE_MASK)&&cap>start);
    kernel_map=NULL;created=wire_limits=kext_calls=0;rng_state=seed;force_fuzz=fuzz;rng_mode=mode;
    memset(kmem_claims,0,sizeof(kmem_claims));memset(claim_fixed,0,sizeof(claim_fixed));memset(ranges,0,sizeof(ranges));
    kmem_claim_count=N_FIXED;
    for(unsigned i=0;i<N_FIXED;i++)kmem_claims[i]=(struct kmem_range_startup_spec){fixed[i].name,&claim_fixed[i],fixed[i].size,KC_NONE};
    if(seed&1)kmem_claims[7].kc_size=3380*KB;
    /* Guarded initial bootstrap prefix, then native map creation. */
    kmem_init(start,cap);
    assert(created==1 && wire_limits==1 && store.lo==VM_MIN_KERNEL_AND_KEXT_ADDRESS && store.hi==cap && store.n==1 && store.e[0].max_address==start);
    if(reserve_hole){uint64_t a=start+16*MB;insert(a,a+PAGE_SIZE);}
    if(restricted)claim_fixed[1].min_address=start+2*GB; /* native maximum-start constraint */
    kmem_scramble_ranges();
    assert(kext_calls==1 && !store.locked && kmem_claim_count==N_CLAIMS);
    uint64_t low=start+(reserve_hole?16*MB+PAGE_SIZE:0)+ptoa((fuzz&0x1ff)+1);
    uint64_t prev=low,total=0;unsigned low_index=0,last_index=0,intersections=0;
    for(unsigned i=0;i<kmem_claim_count;i++){
        struct kmem_range_startup_spec sp=kmem_claims[i];uint64_t lo=sp.kc_range->min_address,hi=sp.kc_range->max_address;
        assert(hi>lo && lo>=low && hi<=cap && !((lo|hi|sp.kc_size)&PAGE_MASK));
        assert(lo==prev && hi-lo==sp.kc_size && total<=cap-low-sp.kc_size);
        assert(kmem_claim_to_allocation_size(sp.kc_size,i==kmem_claim_count-1)==sp.kc_size);
        prev=hi;total+=sp.kc_size;
        if(i==0)low_index=claim_index(sp.kc_range);if(i+1==kmem_claim_count)last_index=claim_index(sp.kc_range);
        for(unsigned j=0;j<count;j++)if(overlaps(lo,hi,hosts[j]))++intersections;
    }
    /* All claim sizes are nonnegative, their sum fits the single available
     * hole and the actual x86 claim padding is zero. Therefore every
     * permutation gives prefix sums <= cap, not merely sampled shuffles. */
    assert(prev==low+total && total<=cap-low && cap-prev<2*PAGE_SIZE);
    if(!native){assert(!intersections);first_seen[low_index]=true;last_seen[last_index]=true;}
    if(restricted)assert(claim_fixed[1].min_address<=start+2*GB);
    assert(claim_fixed[9].max_address-claim_fixed[9].min_address==4*GB);
    return intersections;
}
'''
