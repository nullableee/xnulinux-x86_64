#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Exercise the native commpage alias permission contract using XNU source.

The actual commpage_allocate is executed with small VM/IPC mocks; actual
vm_map_protect, vm_map_lookup_object_and_lock_entry, vm_fault_enter_prepare,
and pmap permission-building fragments drive the fixture's PTE model. This
is not an execution of native vm_fault, a replacement pager, or a hardware
trap/ownership proof. It specifically checks the source-level contract that
hosted trap handling must preserve. The actual 0030 prefault helper then
uses these native VM/PTE mock boundaries before hosted pointer publication.
"""
import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("xnu_source", type=Path)
a = p.parse_args()
s = a.xnu_source / "osfmk"


def part(t, start, end):
    n = t.index(start)
    return t[n:t.index(end, n)]


def fn(t, start):
    return part(t, start, "\n}") + "\n}"


commpage_source = (s / "i386/commpage/commpage.c").read_text()
commpage = fn(commpage_source, "static  void*\ncommpage_allocate(")
# 0030's actual helper and insertion, without changing the staged tree.
patch30 = (Path(__file__).resolve().parents[2] / "patches/0030-linux64-x86-commpage-prefault.patch").read_text()
new30 = "\n".join(line[1:] for line in patch30.splitlines() if line.startswith(" ") or (line.startswith("+") and not line.startswith("+++")))
prefault = fn(new30, "static void\nlinux64_commpage_prefault(")
if "linux64_commpage_prefault(" not in commpage:
    hook30 = part(new30, "\tif (linux64_hook) {", "\n\t}\n") + "\n\t}"
    needle = "\tassert(kr == KERN_SUCCESS);"
    assert commpage.count(needle) == 1
    commpage = commpage.replace(needle, needle + "\n\n" + hook30)
assert "linux64_commpage_prefault(kernel_addr, area_used);" in commpage
vmprotect = part((s / "vm/vm_map.c").read_text(), "\t\t\tprot = entry->protection;\n\t\t\tif (entry->is_sub_map || (VME_OBJECT(entry) == NULL)", "\n\t\t\tif (override_nx")
fault = (s / "vm/vm_fault.c").read_text()
permission = part(fault, "\tprot = (*entry)->protection;", "\tassert(VME_OBJECT(*entry) != VM_OBJECT_NULL);")
prepare = part(fault, "\tif (*type_of_fault == DBG_ZERO_FILL_FAULT)", "\tif (m->vmp_pmapped == FALSE)")
protection = (s / "x86_64/pmap.c").read_text().split("\nvoid\npmap_protect_options(", 1)[1]
nx = part(protection, "\tif ((prot & VM_PROT_EXECUTE)", "\tPMAP_LOCK_EXCLUSIVE(map);")
protect_bits = part(protection, "\t\t\t\tclear_bits = 0;", "\t\t\t\tpmap_update_pte(")
enter = (s / "i386/pmap_x86_common.c").read_text().split("\npmap_enter_options(\n", 1)[1]
enter_nx = part(enter, "\tif ((prot & VM_PROT_EXECUTE)", "\tpvh_new = PV_HASHED_ENTRY_NULL;")
remap = part(enter, "\t\ttemplate = pa_to_pte(pa);", "\t\tif (wired)")
newmap = part(enter.split("Step 3) Enter the mapping.", 1)[1], "\ttemplate = pa_to_pte(pa);", "\tif (wired)")

# Extract the exact architecture constants and PTE helper functions used.
defines = []
for path, names in (
        ("mach/vm_prot.h", "VM_PROT_NONE VM_PROT_READ VM_PROT_WRITE VM_PROT_EXECUTE VM_PROT_ALL VM_PROT_DEFAULT VM_PROT_UEXEC"),
        ("mach/vm_inherit.h", "VM_INHERIT_NONE VM_INHERIT_SHARE"),
        ("mach/memory_object_types.h", "MEMORY_OBJECT_COPY_NONE"),
        ("mach/kern_return.h", "KERN_SUCCESS KERN_PROTECTION_FAILURE"),
        ("vm/memory_types.h", "VM_MEM_NOT_CACHEABLE VM_MEM_GUARDED VM_WIMG_USE_DEFAULT"),
        ("i386/pmap.h", "INTEL_PTE_VALID INTEL_PTE_WRITE INTEL_PTE_USER INTEL_PTE_NX INTEL_PTE_PAT INTEL_PTE_NCACHE INTEL_PTE_MOD INTEL_PTE_WIRED INTEL_EPT_IPAT INTEL_EPT_READ INTEL_EPT_WRITE INTEL_EPT_EX INTEL_EPT_UEX INTEL_EPT_MOD PTE_READ PTE_WRITE PTE_MOD"),
        ("i386/pmap_internal.h", "PHYS_MODIFIED")):
    raw = (s / path).read_text()
    for name in names.split():
        m = re.search(r"^#define\s+" + name + r"(?=\s|\()[^\n]+$", raw, re.M)
        if m is None:
            raise SystemExit("Missing XNU constant " + name)
        defines.append(m.group())
pt = (s / "i386/pmap.h").read_text()
helpers = "\n".join(fn(pt, "static inline pt_entry_t\n" + n + "(") for n in ("pte_remove_ex", "pte_set_ex", "pte_set_uex"))

prefix = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <setjmp.h>
#define TRUE 1
#define FALSE 0
#define DEVELOPMENT 0
#define DEBUG 0
#define VM_OBJECT_ACCESS_TRACKING 0
#define __probable(x) (x)
#define __improbable(x) (x)
#define DTRACE_VM2(...) ((void)0)
#define DTRACE_VM3(...) ((void)0)
#define PMAP_OPTIONS_PROTECT_IMMEDIATE 0x1000
#define DBG_ZERO_FILL_FAULT 1
#define PMAP_OPTIONS_TRANSLATED_ALLOW_EXECUTE 0
#define VM_KERN_MEMORY_OSFMK 42
#define VM_KERN_MEMORY_NONE 0
#define THREAD_UNINT 0
#define PAGE_SIZE 4096ULL
#define PAGE_MASK (PAGE_SIZE-1)
#define VM_MAP_ENTRY_NULL NULL
#define VM_MAP_KERNEL_FLAGS_ANYWHERE(...) ((vm_map_kernel_flags_t){.vmkf_map_jit = false})
#define VM_MAP_KERNEL_FLAGS_FIXED() ((vm_map_kernel_flags_t){.fixed = true})
#define VME_OBJECT(e) ((e)->obj)
#define VME_ALIAS(e) (0)
#define IS_MANAGED_PAGE(p) ((p) == 1 || (p) == 2)
#define pa_index(pa) ((unsigned)(((pa) - base_pa) >> 12) + 1)
#define pa_to_pte(pa) (pa)

typedef int vm_prot_t;
typedef int kern_return_t;
typedef int boolean_t;
typedef uint32_t ppnum_t;
typedef int vm_inherit_t;
typedef uint64_t mach_vm_offset_t;
typedef uint64_t vm_size_t;
typedef uint64_t pt_entry_t;
typedef uint64_t addr64_t;
typedef struct { bool vmkf_map_jit, fixed; } vm_map_kernel_flags_t;
struct object { int copy_strategy; bool code_signed; };
struct map_entry { struct object *obj; vm_prot_t protection, max_protection; bool is_sub_map; };
typedef struct map_entry *vm_map_entry_t;
struct map { struct map_entry entry; bool wired; pt_entry_t pte; uint64_t pm_cr3; };
typedef struct map *vm_map_t;
typedef struct map *pmap_t;
typedef struct thread { vm_map_t map; } *thread_t;
#define THREAD_NULL ((thread_t)0)
typedef struct object *ipc_port_t;
struct page { bool vmp_wpmapped; };
struct fault { bool fi_change_wiring; unsigned pmap_options; };
static struct object backing, compressor;
static struct object *compressor_object = &compressor;
static struct map kmap, umap;
static vm_map_t kernel_map = &kmap, kernel_pmap = &kmap;
static const uint64_t base_pa = 0x18a3000, kva = 0xffffff8000400000ULL;
static bool pmap_ept_support_ad = true;
static uint8_t pmap_phys_attributes[3];
static unsigned stage, vm_map_pmap_options, locks, flushes;
static uint32_t backing_data;
static unsigned long linux64_hook;
static struct thread th;
static thread_t active_thread;
static bool virtual_irq, published, expect_panic, wrong_map_pmap;
static unsigned preempt, irq_level, fault_count, find_count, prot_count;
static uint64_t live_cr3, map_span;
static pt_entry_t second_pte;
static enum { FAULT_OK, FAULT_ERROR, FAULT_FRAME_CHANGED, FAULT_STILL_RO, FAULT_EXEC, FAULT_PROT_ERROR } fault_case;
static jmp_buf panic_env;
static char panic_msg[256];
static _Noreturn void panic(const char *fmt,...) {
    va_list ap; va_start(ap,fmt); vsnprintf(panic_msg,sizeof(panic_msg),fmt,ap); va_end(ap);
    if(expect_panic) longjmp(panic_env,1);
    fprintf(stderr,"Unexpected panic: %s\n",panic_msg); abort();
}
static bool ml_get_interrupts_enabled(void) { return virtual_irq; }
static int get_preemption_level(void) { return preempt; }
static int get_interrupt_level(void) { return irq_level; }
static thread_t current_thread(void) { return active_thread; }
static pmap_t vm_map_pmap(vm_map_t m) { assert(m==kernel_map); return wrong_map_pmap?&umap:&kmap; }
static uint64_t get_cr3_base(void) { return live_cr3; }
static uint64_t vm_map_min(vm_map_t m) { assert(m==kernel_map); return kva; }
static uint64_t vm_map_max(vm_map_t m) { assert(m==kernel_map); return kva+map_span; }
static bool override_nx(vm_map_t m, int alias) { (void)m; (void)alias; return false; }
static bool pmap_has_prot_policy(pmap_t m, unsigned flags, vm_prot_t prot) { (void)m; (void)flags; (void)prot; return false; }
static void vm_fault_unlock_ctx(int a, int b) { (void)a; (void)b; }
static void log_stack_execution_failure(addr64_t a, vm_prot_t p) { (void)a; (void)p; }
static void vm_object_lock_assert_exclusive(struct object *o) { assert(o == &backing); }
static uint64_t pmap_get_cache_attributes(unsigned p, bool is_ept) { assert(IS_MANAGED_PAGE(p) && !is_ept); return 0; }
'''
wrappers = r'''
static pt_entry_t *fixture_pte(pmap_t m,uint64_t addr) {
    assert(m==kernel_pmap && !published && addr>=kva && addr<kva+map_span);
    assert(addr==kva || addr==kva+PAGE_SIZE);
    return addr==kva?&m->pte:&second_pte;
}
static ppnum_t pmap_find_phys_nofault(pmap_t m,uint64_t addr) {
    pt_entry_t pte=*fixture_pte(m,addr);
    ++find_count;
    return (pte & INTEL_PTE_VALID)? (ppnum_t)((pte & 0x000ffffffffff000ULL)>>12):0;
}
static bool pmap_valid_page(ppnum_t ppn) { return ppn==(base_pa>>12)||ppn==(base_pa>>12)+1; }
static kern_return_t pmap_get_prot(pmap_t m,uint64_t addr,vm_prot_t *prot) {
    pt_entry_t pte=*fixture_pte(m,addr);
    ++prot_count;
    if(fault_case==FAULT_PROT_ERROR) return KERN_PROTECTION_FAILURE;
    *prot=(pte & INTEL_PTE_VALID ? VM_PROT_READ : 0) |
          (pte & INTEL_PTE_WRITE ? VM_PROT_WRITE : 0) |
          (pte & INTEL_PTE_NX ? 0 : VM_PROT_EXECUTE);
    return KERN_SUCCESS;
}

static pt_entry_t build_pte(pmap_t pmap, uint64_t pa, vm_prot_t prot, bool remapping, bool wired)
{
    const bool is_ept = false, old_pa_locked = false;
    const unsigned flags = 0, pai = pa_index(pa);
    bool set_NX;
    pt_entry_t template;
    assert((pa == base_pa || pa == base_pa+PAGE_SIZE) && IS_MANAGED_PAGE(pai));
@ENTER_NX@
    if (remapping) {
@REMAP@
    } else {
@NEWMAP@
    }
    if (wired) template |= INTEL_PTE_WIRED;
    return template;
}
static void pte_protect(pmap_t map, vm_prot_t prot, unsigned options)
{
    const bool is_ept = false;
    bool set_NX;
    uint64_t clear_bits, set_bits;
    (void)options;
@NX@
@PROTECT_BITS@
    map->pte = (map->pte & ~clear_bits) | set_bits;
    ++flushes;
}
static void vm_map_protect_model(vm_map_entry_t entry, vm_map_t map, vm_prot_t new_prot)
{
    vm_prot_t prot;
    unsigned pmap_options = 0;
    entry->protection = new_prot; /* actual vm_map_protect entry assignment */
@VMPROTECT@
    vm_map_pmap_options = pmap_options;
    pte_protect(map, prot, pmap_options);
}
static kern_return_t native_lookup_permission(vm_map_t original_map, vm_prot_t fault_type, vm_prot_t *out)
{
    vm_map_entry_t e = &original_map->entry, *entry = &e;
    vm_prot_t prot;
    const bool mask_protections = false;
    const uint64_t vaddr = kva;
    const int ctx = 0, vml_ctx_for_vaddr = 0;
@PERMISSION@
    *out = prot;
    return KERN_SUCCESS;
}
static vm_prot_t fault_prepare_model(vm_map_t pmap, vm_prot_t requested, vm_prot_t fault_type)
{
    const uint64_t vaddr = kva;
    struct page page = { .vmp_wpmapped = false }, *m = &page;
    struct fault fi = {0}, *fault_info = &fi;
    struct object *object = &backing;
    int type = 0, *type_of_fault = &type;
    bool cs_bypass = false;
    vm_prot_t *prot = &requested;
@PREPARE@
    return requested;
}
static kern_return_t vm_fault(vm_map_t map,uint64_t addr,vm_prot_t prot,bool wired,int tag,int wait,void *arg,int unused) {
    vm_prot_t effective=0;
    assert(linux64_hook && !published && virtual_irq && !preempt && !irq_level);
    assert(map==kernel_map && prot==VM_PROT_DEFAULT && !wired && tag==VM_KERN_MEMORY_NONE && wait==THREAD_UNINT && !arg && !unused);
    pt_entry_t *pte=fixture_pte(map,addr);
    assert(stage==6 && map->entry.obj==&backing && map->wired && !(*pte & INTEL_PTE_WRITE));
    ++fault_count;
    if(fault_case==FAULT_ERROR) return KERN_PROTECTION_FAILURE;
    assert(native_lookup_permission(map,prot,&effective)==KERN_SUCCESS);
    assert(fault_prepare_model(map,effective,VM_PROT_WRITE)==VM_PROT_DEFAULT);
    if(fault_case==FAULT_STILL_RO) return KERN_SUCCESS;
    if(fault_case==FAULT_EXEC) effective |= VM_PROT_EXECUTE;
    *pte=build_pte(map,base_pa+((addr==kva+PAGE_SIZE || fault_case==FAULT_FRAME_CHANGED)?PAGE_SIZE:0),effective,true,true);
    return KERN_SUCCESS;
}
static kern_return_t mach_vm_map_kernel(vm_map_t map, mach_vm_offset_t *addr,
    vm_size_t size, unsigned mask, vm_map_kernel_flags_t flags, ipc_port_t handle,
    unsigned off, bool copy, vm_prot_t cur, vm_prot_t max, vm_inherit_t inherit)
{
    assert(size == 4096 && !mask && !off && !copy);
    if (map == kernel_map) {
        assert(stage++ == 0 && !*addr && !flags.fixed && !handle);
        assert(cur == VM_PROT_ALL && max == VM_PROT_ALL && inherit == VM_INHERIT_NONE);
        *addr = kva;
        map->entry = (struct map_entry){&backing,cur,max,false};
    } else {
        assert(stage++ == 3 && map == &umap && !*addr && flags.fixed && handle == &backing);
        assert(backing.copy_strategy == MEMORY_OBJECT_COPY_NONE);
        assert(cur == max && !(cur & VM_PROT_WRITE) && inherit == VM_INHERIT_SHARE);
        assert(flags.vmkf_map_jit == !!(cur & VM_PROT_EXECUTE));
        map->entry = (struct map_entry){handle,cur,max,false};
        map->pte = build_pte(map,base_pa,cur,false,false);
    }
    return KERN_SUCCESS;
}
static kern_return_t vm_map_wire_kernel(vm_map_t map, uint64_t start, uint64_t end,
    vm_prot_t prot, unsigned tag, bool user_wire)
{
    assert(stage++ == 1 && map == kernel_map && start == kva && end == kva+4096);
    assert(prot == VM_PROT_DEFAULT && tag == VM_KERN_MEMORY_OSFMK && !user_wire);
    map->wired = true;
    map->pte = build_pte(map,base_pa,map->entry.protection,false,true);
    return KERN_SUCCESS;
}
static void vm_map_ilk_lock(vm_map_t map) { assert(map == kernel_map && ++locks == 1); }
static void vm_map_ilk_unlock(vm_map_t map) { assert(map == kernel_map && locks-- == 1); }
static vm_map_entry_t vm_map_lookup(vm_map_t map, uint64_t addr) { assert(map == kernel_map && addr == kva && locks == 1); return &map->entry; }
static kern_return_t mach_make_memory_entry(vm_map_t map, vm_size_t *size, uint64_t addr,
    vm_prot_t prot, ipc_port_t *handle, ipc_port_t parent)
{
    assert(stage++ == 2 && map == kernel_map && *size == 4096 && addr == kva && !parent);
    assert(map->wired && map->entry.obj == &backing && backing.copy_strategy == MEMORY_OBJECT_COPY_NONE && !locks);
    assert((prot & VM_PROT_READ) && !(prot & VM_PROT_WRITE));
    *handle = &backing;
    return KERN_SUCCESS;
}
static void ipc_port_release(ipc_port_t handle) { assert(stage++ == 4 && handle == &backing); }
static kern_return_t vm_protect(vm_map_t map, uint64_t addr, uint64_t size, bool set_max, vm_prot_t prot)
{
    assert(stage++ == 5 && map == kernel_map && addr == kva && size == 4096 && !set_max);
    assert(prot == VM_PROT_DEFAULT && backing.copy_strategy == MEMORY_OBJECT_COPY_NONE);
    vm_map_protect_model(&map->entry,map,prot);
    return KERN_SUCCESS;
}
'''
for token, source in (("@ENTER_NX@", enter_nx), ("@REMAP@", remap), ("@NEWMAP@", newmap),
                      ("@NX@", nx), ("@PROTECT_BITS@", protect_bits), ("@VMPROTECT@", vmprotect),
                      ("@PERMISSION@", permission), ("@PREPARE@", prepare)):
    wrappers = wrappers.replace(token, source)

main = r'''
static void reset(bool hosted)
{
    memset(&kmap,0,sizeof(kmap)); memset(&umap,0,sizeof(umap));
    kernel_map=&kmap; kernel_pmap=&kmap; kmap.pm_cr3=0x12345000; live_cr3=kmap.pm_cr3;
    map_span=PAGE_SIZE; second_pte=0;
    th.map=kernel_map; active_thread=&th;
    backing.copy_strategy=99; stage=locks=flushes=0;
    vm_map_pmap_options=~0U; backing_data=0;
    linux64_hook=hosted; virtual_irq=true; published=expect_panic=wrong_map_pmap=false;
    preempt=irq_level=fault_count=find_count=prot_count=0; fault_case=FAULT_OK;
}
static void run(vm_prot_t uperm,bool hosted)
{
    vm_prot_t effective = VM_PROT_NONE;
    pt_entry_t user_before;
    reset(hosted);
    assert((uintptr_t)commpage_allocate(&umap,4096,uperm) == kva);
    published=true;
    assert(fault_count==(hosted?1U:0U) && find_count==(hosted?2U:0U) && prot_count==(hosted?1U:0U));
    assert(stage == 6 && locks == 0 && flushes == 1 && vm_map_pmap_options == 0);
    assert(backing.copy_strategy == MEMORY_OBJECT_COPY_NONE && kmap.wired);
    assert(kmap.entry.obj == umap.entry.obj && kmap.entry.obj == &backing);
    assert(kmap.entry.protection == VM_PROT_DEFAULT);
    assert(kmap.pte == (base_pa | INTEL_PTE_VALID | INTEL_PTE_NX | INTEL_PTE_WIRED | (hosted?INTEL_PTE_WRITE:0)));
    user_before = base_pa | INTEL_PTE_VALID | INTEL_PTE_USER |
        ((uperm & VM_PROT_EXECUTE) ? 0 : INTEL_PTE_NX);
    assert(umap.entry.protection == uperm && umap.entry.max_protection == uperm && umap.pte == user_before);
    /* The first write is a real protection fault: permissions cannot be
       globally inferred from the physical page or the other map. */
    assert(native_lookup_permission(&umap,VM_PROT_WRITE,&effective) == KERN_PROTECTION_FAILURE);
    assert(native_lookup_permission(&kmap,VM_PROT_EXECUTE,&effective) == KERN_PROTECTION_FAILURE);
    if (!(uperm & VM_PROT_EXECUTE))
        assert(native_lookup_permission(&umap,VM_PROT_EXECUTE,&effective) == KERN_PROTECTION_FAILURE);
    else
        assert(native_lookup_permission(&umap,VM_PROT_EXECUTE,&effective) == KERN_SUCCESS);
    /* A read may not grant implicit write when vmp_wpmapped is false. */
    assert(native_lookup_permission(&kmap,VM_PROT_READ,&effective) == KERN_SUCCESS);
    assert(fault_prepare_model(&kmap,effective,VM_PROT_READ) == VM_PROT_READ);
    assert(native_lookup_permission(&kmap,VM_PROT_WRITE,&effective) == KERN_SUCCESS);
    assert(fault_prepare_model(&kmap,effective,VM_PROT_WRITE) == VM_PROT_DEFAULT);
    /* Model a successful, authorized same-PFN vm_fault completion, rather
       than shortcutting the native lookup or force-setting WRITE. */
    if(!hosted) kmap.pte = build_pte(&kmap,base_pa,effective,true,true);
    assert(kmap.pte == (base_pa | INTEL_PTE_VALID | INTEL_PTE_NX | INTEL_PTE_WRITE | INTEL_PTE_WIRED));
    assert(umap.pte == user_before && !(umap.pte & INTEL_PTE_WRITE));
    assert(kmap.entry.obj == umap.entry.obj);
    assert(kmap.pte & INTEL_PTE_WRITE); backing_data = 0xabcd1234;
    assert(umap.pte & INTEL_PTE_VALID); assert(backing_data == 0xabcd1234);
    /* pmap_protect alone cannot silently grant write/exec to a user alias. */
    pte_protect(&umap,VM_PROT_ALL,0);
    assert(umap.pte == user_before);
}
#define DENY(call,why) do { expect_panic=true; if(setjmp(panic_env)==0) { call; abort(); } expect_panic=false; assert(strstr(panic_msg,why) && !published); } while(0)
static void bad_context(void)
{
    reset(true); virtual_irq=false; DENY(linux64_commpage_prefault(kva,PAGE_SIZE),"context/range"); assert(!find_count&&!fault_count);
    reset(true); preempt=1; DENY(linux64_commpage_prefault(kva,PAGE_SIZE),"context/range"); assert(!find_count&&!fault_count);
    reset(true); irq_level=1; DENY(linux64_commpage_prefault(kva,PAGE_SIZE),"context/range"); assert(!find_count&&!fault_count);
    reset(true); active_thread=NULL; DENY(linux64_commpage_prefault(kva,PAGE_SIZE),"context/range");
    reset(true); kernel_map=NULL; DENY(linux64_commpage_prefault(kva,PAGE_SIZE),"context/range");
    reset(true); th.map=&umap; DENY(linux64_commpage_prefault(kva,PAGE_SIZE),"context/range");
    reset(true); wrong_map_pmap=true; DENY(linux64_commpage_prefault(kva,PAGE_SIZE),"context/range");
    reset(true); live_cr3+=PAGE_SIZE; DENY(linux64_commpage_prefault(kva,PAGE_SIZE),"context/range");
    reset(true); DENY(linux64_commpage_prefault(kva,0),"context/range");
    reset(true); DENY(linux64_commpage_prefault(kva+1,PAGE_SIZE),"context/range");
    reset(true); DENY(linux64_commpage_prefault(kva,PAGE_SIZE-1),"context/range");
    reset(true); DENY(linux64_commpage_prefault(kva-PAGE_SIZE,PAGE_SIZE),"context/range");
    reset(true); DENY(linux64_commpage_prefault(kva,2*PAGE_SIZE),"context/range");
    reset(true); DENY(linux64_commpage_prefault(UINT64_MAX-PAGE_MASK,PAGE_SIZE),"context/range");
    reset(true); DENY(linux64_commpage_prefault(kva,PAGE_SIZE),"missing owned backing"); assert(find_count==1&&!fault_count);
    reset(true); kmap.pte=0x12345000|INTEL_PTE_VALID; DENY(linux64_commpage_prefault(kva,PAGE_SIZE),"missing owned backing"); assert(find_count==1&&!fault_count);
    for(volatile int problem=FAULT_ERROR;problem<=FAULT_PROT_ERROR;problem++) {
        reset(true); fault_case=problem;
        DENY((void)commpage_allocate(&umap,PAGE_SIZE,VM_PROT_READ), problem==FAULT_ERROR?"prefault failed":"changed backing or permissions");
        assert(stage==6 && fault_count==1 && umap.pte==(base_pa|INTEL_PTE_VALID|INTEL_PTE_USER|INTEL_PTE_NX));
    }
}
static void two_pages(bool missing_second)
{
    reset(true); map_span=2*PAGE_SIZE;
    stage=6; kmap.entry=(struct map_entry){&backing,VM_PROT_DEFAULT,VM_PROT_ALL,false};
    backing.copy_strategy=MEMORY_OBJECT_COPY_NONE; kmap.wired=true;
    kmap.pte=base_pa|INTEL_PTE_VALID|INTEL_PTE_NX|INTEL_PTE_WIRED;
    second_pte=missing_second?0:((base_pa+PAGE_SIZE)|INTEL_PTE_VALID|INTEL_PTE_NX|INTEL_PTE_WIRED);
    if(missing_second){
        DENY(linux64_commpage_prefault(kva,2*PAGE_SIZE),"missing owned backing");
        assert(fault_count==1 && find_count==3 && prot_count==1 && !second_pte);
    } else {
        linux64_commpage_prefault(kva,2*PAGE_SIZE);
        assert(fault_count==2 && find_count==4 && prot_count==2);
        assert(second_pte==((base_pa+PAGE_SIZE)|INTEL_PTE_VALID|INTEL_PTE_WRITE|INTEL_PTE_NX|INTEL_PTE_WIRED));
    }
    assert(kmap.pte==(base_pa|INTEL_PTE_VALID|INTEL_PTE_WRITE|INTEL_PTE_NX|INTEL_PTE_WIRED) && !published);
}
int main(void)
{
    run(VM_PROT_READ,false);
    run(VM_PROT_READ | VM_PROT_EXECUTE,false);
    run(VM_PROT_READ,true);
    run(VM_PROT_READ | VM_PROT_EXECUTE,true);
    bad_context();
    two_pages(false);
    two_pages(true);
    puts("PASS: native commpage delayed fault unchanged; actual hosted 0030 eager native fault before publication, same PFN/RW-NX and user RO-NX/RX preserved; invalid context/result panics");
    return 0;
}
'''
with tempfile.TemporaryDirectory(prefix="xnu-commpage-alias-") as d:
    src = Path(d) / "fixture.c"
    exe = Path(d) / "fixture"
    src.write_text(prefix + "\n" + "\n".join(defines) + "\n" + helpers + wrappers + "\n" + prefault + "\n" + commpage + main)
    subprocess.run(shlex.split(os.environ.get("CC", "cc")) + ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fsanitize=undefined", str(src), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
