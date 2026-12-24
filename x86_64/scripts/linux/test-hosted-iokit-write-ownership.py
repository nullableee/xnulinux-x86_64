#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Compile actual 0029 ownership and repaired-PTE predicates. Model the
real kernel map -> IOKit pageable permanent transparent submap -> leaf ->
internal object -> resident wired page and exact four-level translation.
All memory and lock state are synthetic; no kernel, VM, allocation/fault
repair or host physical access. Separate from trap routing tests.
"""
import os
from pathlib import Path
import subprocess
import tempfile

root=Path(__file__).resolve().parents[2]
patch=(root/"patches/0029-linux64-x86-owned-iokit-pageable-write.patch").read_text()
added="\n".join(l[1:] for l in patch.splitlines() if l.startswith("+") and not l.startswith("+++"))
start=added.index("extern kern_return_t IOIteratePageableMaps")
end=added.index("\n}\n",added.index("linux64_guest_missing_write_repaired(",start))+2
impl=added[start:end]
for forbidden in ("pmap_enter(","pmap_protect(","vm_fault(","kmem_alloc(","vm_page_alloc(","pmap_remove("):
    assert forbidden not in impl

preamble=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stddef.h>
#define TRUE true
#define FALSE false
#define T_PAGE_FAULT 14
#define T_PF_WRITE 2
#define KERNEL64_CS 8
#define EFL_IF 0x200
#define STARTUP_SUB_EARLY_BOOT 40
#define KERN_SUCCESS 0
#define KERN_FAILURE 5
#define VM_PROT_NONE 0
#define VM_PROT_READ 1
#define VM_PROT_WRITE 2
#define VM_PROT_EXECUTE 4
#define PAGE_SHIFT 12
#define PAGE_SIZE 4096ULL
#define PAGE_MASK (PAGE_SIZE-1)
#define LINUX64_HOST_MAP_MAX 128
#define KM_MIN 0xffffff8000000000ULL
#define KM_MAX 0xffffffffffffe000ULL
#define IO_MIN 0xffffffad7a000000ULL
#define IO_MAX (IO_MIN+0x200000ULL)
#define FAULT_PAGE 0xffffffad7a1b4000ULL
#define FAULT_VA (FAULT_PAGE+0x2aULL)
#define LEAF_START (FAULT_PAGE-2*PAGE_SIZE)
#define LEAF_END (FAULT_PAGE+2*PAGE_SIZE)
#define LEAF_OFFSET (3*PAGE_SIZE)
#define PAGE_OFFSET (LEAF_OFFSET+2*PAGE_SIZE)
#define CR3 0x500000ULL
#define OWNED_PPN 0x551u
#define TBL1 0x510u
#define TBL2 0x520u
#define TBL3 0x530u
#define INTEL_PTE_VALID 1ULL
#define INTEL_PTE_WRITE 2ULL
#define INTEL_PTE_USER 4ULL
#define INTEL_PTE_PS 0x80ULL
#define INTEL_PTE_NX (1ULL<<63)
#define PG_FRAME 0x000ffffffffff000ULL
#define i386_btop(pa) ((pa)>>12)
#define FRAME(ppn) ((uint64_t)(ppn)<<12)
#define PW (INTEL_PTE_VALID|INTEL_PTE_WRITE)
#define trunc_page_64(x) ((x)&~PAGE_MASK)

typedef bool boolean_t;
typedef uint32_t ppnum_t;
typedef int kern_return_t;
typedef uint64_t vm_map_offset_t,vm_object_offset_t,vm_size_t,pt_entry_t;
typedef unsigned int vm_prot_t;
typedef struct pmap { uint64_t pm_cr3; } *pmap_t;
typedef struct lock { bool held,fail; } lck_rw_t;
typedef struct vm_map_entry *vm_map_entry_t;
typedef struct vm_map *vm_map_t;
typedef struct vm_object *vm_object_t;
typedef struct vm_page *vm_page_t;
struct vm_map { pmap_t pmap; uint64_t min,max; unsigned int sealed;bool terminated,never_faults; lck_rw_t ilock; vm_map_entry_t lookup; };
struct vm_map_entry { bool is_sub_map,vme_atomic,vme_permanent; uint64_t vme_start,vme_end,offset;
    vm_map_t submap; vm_object_t object; struct {bool vmel_valid;} vme_lock;
    bool held,fail,needs_copy,no_cache,superpage_size,used_for_jit; vm_prot_t protection,max_protection; };
struct vm_object { bool internal,alive,terminating,private,pageout,phys_contiguous,nophyscache;vm_object_t shadow;
    uint64_t vo_size;bool held,fail;vm_page_t resident; };
struct vm_page { bool wired,vmp_busy,vmp_absent,vmp_error; ppnum_t ppn; };
typedef struct thread { vm_map_t map; unsigned int rwlock_count;void *vm_map_lock_ctx_held; } *thread_t;
typedef struct { uint64_t cr2; struct { uint64_t trapno,err,cs,rflags; } isf; } x86_saved_state64_t;
typedef struct { bool cpu_running; void *cpu_int_state; thread_t cpu_active_thread; } cpu_data_t;
typedef struct { struct { unsigned int count;uint64_t va[LINUX64_HOST_MAP_MAX],pa[LINUX64_HOST_MAP_MAX]; } host_map; } boot_args;
#define VM_MAP_NULL ((vm_map_t)0)
#define VM_MAP_ENTRY_NULL ((vm_map_entry_t)0)
#define VM_OBJECT_NULL ((vm_object_t)0)
#define VM_PAGE_NULL ((vm_page_t)0)
#define THREAD_NULL ((thread_t)0)
static struct pmap kp,other_pmap;
static struct vm_map km,io,other_map;
static struct vm_map_entry parent,leaf;
static struct vm_object obj,other_obj;
static struct vm_page resident;
static struct thread th,other_thread;
static cpu_data_t cpu;
static x86_saved_state64_t state;
static boot_args ba;
static struct { void *bootArgs; } PE_state;
static vm_map_t kernel_map,reported_map;
static pmap_t kernel_pmap;
static uint64_t active_cr3;
static unsigned int startup_phase,interrupt_level,linux64_vint[1];
static kern_return_t iterate_status,prot_status;
static ppnum_t mapped_ppn;
static vm_prot_t mapped_prot;
static unsigned int iterates,map_attempts,map_locks,map_unlocks,lookups,entry_attempts,entry_locks,entry_unlocks;
static unsigned int object_attempts,object_locks,object_unlocks,page_lookups,finds,prot_lookups,validity_checks;
static vm_object_offset_t lookup_offset,expected_offset;
static uint64_t tables[4];
static unsigned int walk_at,null_at;
static unsigned int linux64_cpu_slot(void) {return 0;}
static int get_interrupt_level(void) {return (int)interrupt_level;}
static uint64_t get_cr3_base(void) {return active_cr3;}
static cpu_data_t *current_cpu_datap(void) {return &cpu;}
static pmap_t vm_map_pmap(vm_map_t m) {assert(m);return m->pmap;}
static uint64_t vm_map_min(vm_map_t m) {assert(m);return m->min;}
static uint64_t vm_map_max(vm_map_t m) {assert(m);return m->max;}
static bool vm_map_is_sealed_or_will_be_sealed(vm_map_t m) {return m->sealed!=0;}
#define VME_OFFSET(e) ((e)->offset)
#define VME_SUBMAP(e) ((e)->submap)
#define VME_OBJECT(e) ((e)->object)
#define VM_PAGE_WIRED(p) ((p)->wired)
#define VM_PAGE_GET_PHYS_PAGE(p) ((p)->ppn)
static kern_return_t IOIteratePageableMaps(vm_size_t n,kern_return_t(*fn)(vm_map_t,void*),void *ref) {
    assert(n==PAGE_SIZE&&!linux64_vint[0]&&!km.ilock.held&&!io.ilock.held);iterates++;
    if(iterate_status)return iterate_status;
    return fn(reported_map,ref);
}
static bool lck_rw_try_lock_shared(lck_rw_t *l) {
    assert(!linux64_vint[0]&&(l==&km.ilock||l==&io.ilock)&&!l->held);
    assert(!leaf.held&&!obj.held&&!km.ilock.held&&!io.ilock.held);
    map_attempts++;if(l->fail)return false;l->held=true;th.rwlock_count++;map_locks++;return true;
}
static void vm_map_ilk_unlock_shared(vm_map_t m) {
    assert(!linux64_vint[0]&&m->ilock.held&&!obj.held);m->ilock.held=false;
    assert(th.rwlock_count>0);th.rwlock_count--;map_unlocks++;
}
static vm_map_entry_t vm_map_lookup(vm_map_t m,uint64_t va) {
    assert(!linux64_vint[0]&&m->ilock.held&&va==trunc_page_64(state.cr2));lookups++;return m->lookup;
}
static bool vm_entry_try_lock_shared(vm_map_entry_t e) {
    assert(!linux64_vint[0]&&e==&leaf&&e->vme_lock.vmel_valid&&!e->is_sub_map&&!e->held&&io.ilock.held&&!km.ilock.held);
    entry_attempts++;if(e->fail)return false;e->held=true;th.rwlock_count++;entry_locks++;return true;
}
static void vm_entry_unlock_shared(vm_map_t m,vm_map_entry_t e) {
    assert(!linux64_vint[0]&&m==&io&&e==&leaf&&e->held&&!obj.held&&!m->ilock.held);
    assert(th.rwlock_count>0);th.rwlock_count--;e->held=false;entry_unlocks++;
}
static bool _vm_object_lock_try(vm_object_t o) {
    assert(!linux64_vint[0]&&o==&obj&&leaf.held&&!km.ilock.held&&!io.ilock.held&&!o->held);
    object_attempts++;if(o->fail)return false;o->held=true;th.rwlock_count++;object_locks++;return true;
}
static void vm_object_unlock(vm_object_t o) {
    assert(!linux64_vint[0]&&o==&obj&&o->held&&leaf.held);o->held=false;
    assert(th.rwlock_count>0);th.rwlock_count--;object_unlocks++;
}
static vm_page_t vm_page_lookup(vm_object_t o,vm_object_offset_t off) {
    assert(!linux64_vint[0]&&o==&obj&&o->held&&leaf.held&&!io.ilock.held);
    assert((off&PAGE_MASK)==0);page_lookups++;lookup_offset=off;
    return off==expected_offset?o->resident:VM_PAGE_NULL;
}
static ppnum_t pmap_find_phys_nofault(pmap_t m,uint64_t va) {
    assert(!linux64_vint[0]&&m==&kp&&trunc_page_64(va)==trunc_page_64(state.cr2));finds++;return mapped_ppn;
}
static kern_return_t pmap_get_prot(pmap_t m,uint64_t va,vm_prot_t *prot) {
    assert(!linux64_vint[0]&&m==&kp&&trunc_page_64(va)==trunc_page_64(state.cr2));prot_lookups++;
    if(prot_status==KERN_SUCCESS)*prot=mapped_prot;
    return prot_status;
}
static bool pmap_valid_page(ppnum_t p) {validity_checks++;return p>=0x500u&&p<=0x5ffu;}
static const uint64_t *walk(pmap_t m,uint64_t va,unsigned int level) {
    assert(!linux64_vint[0]&&m==&kp&&trunc_page_64(va)==trunc_page_64(state.cr2)&&walk_at==level);walk_at++;
    return null_at==level?NULL:&tables[level];
}
static const uint64_t *pmap64_pml4(pmap_t m,uint64_t va){return walk(m,va,0);}
static const uint64_t *pmap64_pdpt(pmap_t m,uint64_t va){return walk(m,va,1);}
static const uint64_t *pmap_pde(pmap_t m,uint64_t va){return walk(m,va,2);}
static const uint64_t *pmap_pte(pmap_t m,uint64_t va){return walk(m,va,3);}
'''
source=preamble+"\n"+impl+r'''
static void reset(void) {
    memset(&kp,0,sizeof(kp));memset(&other_pmap,0,sizeof(other_pmap));memset(&km,0,sizeof(km));memset(&io,0,sizeof(io));memset(&other_map,0,sizeof(other_map));
    memset(&parent,0,sizeof(parent));memset(&leaf,0,sizeof(leaf));memset(&obj,0,sizeof(obj));memset(&other_obj,0,sizeof(other_obj));memset(&resident,0,sizeof(resident));
    memset(&th,0,sizeof(th));memset(&other_thread,0,sizeof(other_thread));memset(&cpu,0,sizeof(cpu));memset(&state,0,sizeof(state));memset(&ba,0,sizeof(ba));
    kernel_map=&km;kernel_pmap=&kp;reported_map=&io;kp.pm_cr3=active_cr3=CR3;
    km.pmap=io.pmap=other_map.pmap=&kp;km.min=KM_MIN;km.max=KM_MAX;km.lookup=&parent;
    io.min=IO_MIN;io.max=IO_MAX;io.lookup=&leaf;
    parent.is_sub_map=parent.vme_atomic=parent.vme_permanent=true;
    parent.vme_start=parent.offset=IO_MIN;parent.vme_end=IO_MAX;parent.submap=&io;
    leaf.vme_start=LEAF_START;leaf.vme_end=LEAF_END;leaf.offset=LEAF_OFFSET;leaf.object=&obj;leaf.vme_lock.vmel_valid=true;
    leaf.protection=VM_PROT_READ|VM_PROT_WRITE;leaf.max_protection=VM_PROT_READ|VM_PROT_WRITE|VM_PROT_EXECUTE;
    obj.internal=obj.alive=true;obj.vo_size=PAGE_OFFSET+2*PAGE_SIZE;obj.resident=&resident;
    resident.wired=true;resident.ppn=OWNED_PPN;
    state.cr2=FAULT_VA;state.isf.trapno=T_PAGE_FAULT;state.isf.err=T_PF_WRITE;state.isf.cs=KERNEL64_CS;
    th.map=&km;cpu.cpu_running=true;cpu.cpu_active_thread=&th;
    PE_state.bootArgs=&ba;ba.host_map.count=1;ba.host_map.va[0]=0xffffffffc1000000ULL;ba.host_map.pa[0]=0x90000000ULL;
    startup_phase=STARTUP_SUB_EARLY_BOOT;interrupt_level=0;linux64_vint[0]=0;
    iterate_status=KERN_SUCCESS;mapped_ppn=0;prot_status=KERN_FAILURE;mapped_prot=VM_PROT_NONE;
    expected_offset=PAGE_OFFSET;lookup_offset=0;walk_at=0;null_at=99;
    tables[0]=FRAME(TBL1)|PW|INTEL_PTE_USER;tables[1]=FRAME(TBL2)|PW|INTEL_PTE_USER;
    tables[2]=FRAME(TBL3)|PW|INTEL_PTE_USER;tables[3]=0;
    iterates=map_attempts=map_locks=map_unlocks=lookups=entry_attempts=entry_locks=entry_unlocks=0;
    object_attempts=object_locks=object_unlocks=page_lookups=finds=prot_lookups=validity_checks=0;
}
static void expect_ppn(ppnum_t expected) {
    struct vm_map k=km,i=io;struct vm_map_entry p=parent,l=leaf;struct vm_object o=obj;
    struct vm_page r=resident;struct thread t=th;boot_args b=ba;uint64_t before[4];memcpy(before,tables,sizeof(before));
    assert(linux64_guest_missing_write_fault(&state,&th,true,0)==expected);
    assert(map_locks==map_unlocks&&entry_locks==entry_unlocks&&object_locks==object_unlocks);
    assert(!memcmp(&k,&km,sizeof(k))&&!memcmp(&i,&io,sizeof(i))&&!memcmp(&p,&parent,sizeof(p))&&!memcmp(&l,&leaf,sizeof(l)));
    assert(!memcmp(&o,&obj,sizeof(o))&&!memcmp(&r,&resident,sizeof(r))&&!memcmp(&t,&th,sizeof(t))&&!memcmp(&b,&ba,sizeof(b)));
    assert(!memcmp(before,tables,sizeof(before))&&!linux64_vint[0]);
    if(expected)assert(lookup_offset==expected_offset&&map_locks==2&&entry_locks==1&&object_locks==1&&page_lookups==1);
}
#define BAD(change) do{reset();change;expect_ppn(0);}while(0)
static void prepare_repair(void) {
    reset();tables[3]=FRAME(OWNED_PPN)|PW|INTEL_PTE_NX;linux64_vint[0]=1;mapped_ppn=OWNED_PPN;prot_status=KERN_SUCCESS;mapped_prot=VM_PROT_READ|VM_PROT_WRITE;
}
static void repaired(bool expected,ppnum_t wanted,unsigned int levels) {
    unsigned int vif=linux64_vint[0];uint64_t before[4];memcpy(before,tables,sizeof(before));
    assert(linux64_guest_missing_write_repaired(state.cr2,wanted)==expected);
    assert(walk_at==levels&&linux64_vint[0]==vif&&!memcmp(before,tables,sizeof(before)));
}
int main(void) {
    reset();expect_ppn(OWNED_PPN);
    reset();state.cr2=FAULT_PAGE+PAGE_MASK;expect_ppn(OWNED_PPN);
    reset();ba.host_map.va[0]=IO_MAX;expect_ppn(OWNED_PPN);
    reset();leaf.offset=0;expected_offset=2*PAGE_SIZE;expect_ppn(OWNED_PPN);
    reset();obj.vo_size=PAGE_OFFSET+PAGE_SIZE;expect_ppn(OWNED_PPN);
    // Host span/root/map and exact native transparent-submap constraints.
    BAD(PE_state.bootArgs=NULL);BAD(ba.host_map.count=0);BAD(ba.host_map.count=LINUX64_HOST_MAP_MAX+1);
    BAD(ba.host_map.va[0]=IO_MIN);BAD(ba.host_map.va[0]=IO_MAX-PAGE_SIZE);BAD(ba.host_map.va[0]=FAULT_PAGE);
    BAD(ba.host_map.va[0]=0x100000);BAD(ba.host_map.va[0]|=1);
    BAD(ba.host_map.count=2;ba.host_map.va[1]=IO_MIN+PAGE_SIZE);
    BAD(km.sealed=1);BAD(km.sealed=2);BAD(km.terminated=true);BAD(kernel_map=NULL);BAD(kernel_pmap=NULL);
    BAD(km.max=FAULT_VA+1);BAD(km.min=FAULT_VA);BAD(active_cr3=CR3+PAGE_SIZE);
    BAD(iterate_status=KERN_FAILURE);BAD(reported_map=NULL);BAD(reported_map=&km);BAD(io.pmap=&other_pmap);
    BAD(io.sealed=1);BAD(io.sealed=2);BAD(io.terminated=true);BAD(io.min=io.max);BAD(io.min=FAULT_PAGE+PAGE_SIZE);BAD(io.max=FAULT_PAGE);
    BAD(io.min+=1);BAD(io.max-=1);BAD(io.max=KM_MAX+PAGE_SIZE);BAD(io.min=KM_MIN-PAGE_SIZE);
    BAD(mapped_ppn=OWNED_PPN);BAD(mapped_ppn=0xdead);BAD(prot_status=KERN_SUCCESS);
    BAD(km.lookup=NULL);BAD(parent.is_sub_map=false);BAD(parent.vme_atomic=false);BAD(parent.vme_permanent=false);
    BAD(parent.vme_start+=PAGE_SIZE);BAD(parent.vme_end-=PAGE_SIZE);BAD(parent.offset+=PAGE_SIZE);BAD(parent.submap=&other_map);
    // An actual zero at any table level can be a missing mapping; an
    // inaccessible pointer, encoded non-present PTE, high/truncated or
    // unmanaged PFN must never be followed or offered to VM.
    for(unsigned int i=0;i<4;i++) {
        reset();tables[i]=0;expect_ppn(OWNED_PPN);assert(walk_at==i+1);
        reset();null_at=i;expect_ppn(0);assert(walk_at==i+1&&!finds&&!prot_lookups&&!map_attempts);
        reset();tables[i]=INTEL_PTE_NX;expect_ppn(0);assert(walk_at==i+1&&!finds&&!map_attempts);
    }
    for(unsigned int i=0;i<3;i++) {
        reset();tables[i]&=~INTEL_PTE_WRITE;expect_ppn(0);assert(walk_at==i+1&&!finds&&!map_attempts);
        reset();tables[i]|=INTEL_PTE_PS;expect_ppn(0);assert(walk_at==i+1&&!finds&&!map_attempts);
        reset();tables[i]=(tables[i]&~PG_FRAME)|FRAME(0xdead);expect_ppn(0);assert(walk_at==i+1&&!finds&&!map_attempts);
        reset();tables[i]|=1ULL<<44;expect_ppn(0);assert(walk_at==i+1&&!finds&&!map_attempts);
    }
    BAD(tables[3]=FRAME(OWNED_PPN)|PW|INTEL_PTE_NX);assert(!finds&&!map_attempts);
    // Every failed acquisition and leaf permission/geometry case rolls back.
    BAD(km.ilock.fail=true);assert(map_attempts==1&&!map_locks&&!lookups);
    BAD(io.ilock.fail=true);assert(map_attempts==2&&map_locks==1&&map_unlocks==1&&lookups==1);
    BAD(io.lookup=NULL);assert(map_locks==2&&!entry_attempts);
    BAD(leaf.is_sub_map=true);assert(!entry_attempts);
    BAD(leaf.vme_lock.vmel_valid=false);assert(!entry_attempts);
    BAD(leaf.fail=true);assert(entry_attempts==1&&!entry_locks&&!object_attempts);
    BAD(leaf.vme_start=FAULT_PAGE+1);BAD(leaf.vme_end=FAULT_PAGE+PAGE_SIZE-1);
    BAD(leaf.protection=VM_PROT_READ);BAD(leaf.protection=VM_PROT_WRITE);BAD(leaf.protection|=VM_PROT_EXECUTE);
    BAD(leaf.max_protection=VM_PROT_READ|VM_PROT_EXECUTE);BAD(leaf.max_protection=VM_PROT_WRITE);
    BAD(leaf.needs_copy=true);BAD(leaf.no_cache=true);BAD(leaf.superpage_size=true);BAD(leaf.used_for_jit=true);
    BAD(leaf.offset=UINT64_MAX-PAGE_SIZE+1);BAD(leaf.offset|=1);
    BAD(leaf.object=NULL);assert(!object_attempts);
    BAD(obj.fail=true);assert(object_attempts==1&&!object_locks&&entry_locks==1&&entry_unlocks==1);
    // Only direct internal, live, non-device backing with a resident wired
    // exact owned PFN qualifies. No demand allocation or pager operation.
    BAD(obj.internal=false);BAD(obj.alive=false);BAD(obj.terminating=true);BAD(obj.private=true);BAD(obj.pageout=true);
    BAD(obj.phys_contiguous=true);BAD(obj.nophyscache=true);BAD(obj.shadow=&other_obj);
    BAD(obj.vo_size=PAGE_OFFSET-1);BAD(obj.vo_size=PAGE_OFFSET+PAGE_SIZE-1);BAD(expected_offset=0);
    BAD(obj.resident=NULL);BAD(resident.wired=false);BAD(resident.vmp_busy=true);BAD(resident.vmp_absent=true);
    BAD(resident.vmp_error=true);BAD(resident.ppn=0);BAD(resident.ppn=0xdead);
    BAD(th.rwlock_count=2);assert(!iterates&&!map_attempts);BAD(th.vm_map_lock_ctx_held=&obj);assert(!iterates&&!map_attempts);
    // Post-fault proof: exact owned frame, effective supervisor RW/NX and
    // bounded intermediate page tables. Upper U/S is allowed by hardware;
    // U/S in the leaf is not. Never hold or leak the virtual IF mask.
    prepare_repair();repaired(true,OWNED_PPN,4);
    prepare_repair();tables[0]|=INTEL_PTE_NX;repaired(true,OWNED_PPN,4);
    prepare_repair();repaired(false,0,0);
    prepare_repair();repaired(false,0xdead,0);
    prepare_repair();linux64_vint[0]=0;repaired(false,OWNED_PPN,0);
    prepare_repair();linux64_vint[0]=2;repaired(false,OWNED_PPN,0);
    prepare_repair();active_cr3+=PAGE_SIZE;repaired(false,OWNED_PPN,0);
    prepare_repair();kernel_pmap=NULL;repaired(false,OWNED_PPN,0);
    for(unsigned int i=0;i<4;i++){prepare_repair();null_at=i;repaired(false,OWNED_PPN,i+1);}
    for(unsigned int i=0;i<3;i++) {
        prepare_repair();tables[i]&=~INTEL_PTE_VALID;repaired(false,OWNED_PPN,i+1);
        prepare_repair();tables[i]&=~INTEL_PTE_WRITE;repaired(false,OWNED_PPN,i+1);
        prepare_repair();tables[i]|=INTEL_PTE_PS;repaired(false,OWNED_PPN,i+1);
        prepare_repair();tables[i]=(tables[i]&~PG_FRAME)|FRAME(0xdead);repaired(false,OWNED_PPN,i+1);
        prepare_repair();tables[i]&=~PG_FRAME;repaired(false,OWNED_PPN,i+1);
        prepare_repair();tables[i]|=1ULL<<44;repaired(false,OWNED_PPN,i+1);
    }
    prepare_repair();tables[3]&=~INTEL_PTE_VALID;repaired(false,OWNED_PPN,4);
    prepare_repair();tables[3]&=~INTEL_PTE_WRITE;repaired(false,OWNED_PPN,4);
    prepare_repair();tables[3]&=~INTEL_PTE_NX;repaired(false,OWNED_PPN,4);
    prepare_repair();tables[3]|=INTEL_PTE_USER;repaired(false,OWNED_PPN,4);
    prepare_repair();tables[3]=(tables[3]&~PG_FRAME)|FRAME(OWNED_PPN+1);repaired(false,OWNED_PPN,4);
    prepare_repair();tables[3]|=1ULL<<44;repaired(false,OWNED_PPN,4);
    prepare_repair();mapped_ppn=OWNED_PPN+1;repaired(false,OWNED_PPN,4);
    prepare_repair();mapped_ppn=0;repaired(false,OWNED_PPN,4);
    prepare_repair();prot_status=KERN_FAILURE;repaired(false,OWNED_PPN,4);
    prepare_repair();mapped_prot=VM_PROT_READ;repaired(false,OWNED_PPN,4);
    prepare_repair();mapped_prot|=VM_PROT_EXECUTE;repaired(false,OWNED_PPN,4);
    puts("PASS: native IOKit submap ownership, try-lock rollback, exact resident wired frame, host-hole rejection, effective repaired supervisor RW/NX");
    return 0;
}
'''
with tempfile.TemporaryDirectory(prefix="xnu-iokit-fault-proof-") as temp:
    c=Path(temp)/"fixture.c";b=Path(temp)/"fixture";c.write_text(source)
    subprocess.run([os.environ.get("CC","cc"),"-std=gnu11","-O2","-Wall","-Wextra","-Werror","-fsanitize=undefined",str(c),"-o",str(b)],check=True)
    subprocess.run([str(b)],check=True)
