#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Test 0020's actual hosted guard and page-size/WP policy.
Model unchanged XNU reclamation/protection with instrumented operations;
compare against pre-patch native policy. No actual pmap or VM operation.
"""
import os
from pathlib import Path
import re
import subprocess
import tempfile

patch = Path(__file__).resolve().parents[2] / "patches/0020-linux64-x86-hosted-lowmem-finalize.patch"
lines = patch.read_text().splitlines()

def side(mark):
    return "\n".join(line[1:] for line in lines if line.startswith(" ") or
                     (line.startswith(mark) and not line.startswith(mark * 3)))

post, pre = side("+"), side("-")

def grab(pattern, source):
    m = re.search(pattern, source, re.M | re.S)
    if m is None:
        raise SystemExit("Cannot find expected 0020 source: " + pattern)
    return m.group()

guard = grab(r"^\tif \(linux64_hook &&\n\t    \(pmap_memory_region_count.*?^\t\}$", post)
release = grab(r"^\tif \(!linux64_hook \|\| released_PT_cnt != 0\).*?^\t\}$", post)
native_release = grab(r"^\tpmap_free_early_PT\(released_PT_ppn, released_PT_cnt\);$", pre)

# Restore the unchanged lines between the two policy hunks.
hole = '\t\tif (PE_parse_boot_argn("-kernel_text_ps_4K",\n\t\t}'
interior = """\t\tif (PE_parse_boot_argn("-kernel_text_ps_4K",
		    &kernel_text_ps_4K,
		    sizeof(kernel_text_ps_4K))) {
			kprintf(" but will be mapped with 4K pages\\n");
		} else {
			kprintf(" and will be mapped with 2M pages\\n");
		}"""

def policy(source, pattern):
    s = grab(pattern + r".*?^#endif$", source)
    assert s.count(hole) == 1
    return s.replace(hole, interior)

host_policy = policy(post, r"^\tif \(linux64_hook\) \{\n\t\t/\* Keep the validated")
native_policy = policy(pre, r"^\tif \(\(stext & I386_LPGMASK\) == 0")

prologue = r"""
#include <assert.h>
#include <setjmp.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TRUE true
#define FALSE false
#define PAGE_SIZE 4096ULL
#define I386_LPGMASK ((2ULL<<20)-1)
#define KERNEL_BASE UINT64_C(0xffffff8000000000)
#define LOWGLOBAL_ALIAS (KERNEL_BASE+0x2000)
#define EFI_MEMORY_KERN_RESERVED (1ULL<<62)
#define INTEL_PTE_WRITE 2ULL
#define INTEL_PTE_VALID 1ULL
#define MIN(a,b) ((a)<(b)?(a):(b))
#define MAX(a,b) ((a)>(b)?(a):(b))
#define kprintf(...) ((void)0)

typedef uint64_t vm_offset_t;
typedef uint64_t vm_map_offset_t;
typedef uint64_t pt_entry_t;
static unsigned long linux64_hook;
static unsigned int pmap_memory_region_count, vm_kernel_base_page;
static struct { unsigned int base,end,alloc_up; uint64_t attribute; } pmap_memory_regions[2];
static vm_offset_t vm_kernel_base, stext, etext, sdata, eHIB;
static unsigned int released_PT_ppn, released_PT_cnt;
static bool kernel_text_ps_4K;
#if DEVELOPMENT || DEBUG
static bool wpkernel;
#else
static const bool wpkernel=TRUE;
#endif
static bool override_4k_present, override_4k_value, override_wp_present, override_wp_value;
static pt_entry_t text_ptes[3];
static void *kernel_pmap;
static jmp_buf panic_env;
static int expect_panic;

static struct observations {
    unsigned int legacy_frees,padding_frees,remove_calls,pt_release_calls;
    unsigned int last_ppn,last_cnt,parse_4k,parse_wp,promotions,text_writes;
} seen;

static _Noreturn void panic(const char *msg) {
    if(expect_panic && !strcmp(msg,"Invalid Linux64 hosted low-memory layout"))
        longjmp(panic_env,1);
    fprintf(stderr,"Unexpected panic: %s\n",msg);
    abort();
}
static bool PE_parse_boot_argn(const char *name,bool *out,size_t bytes) {
    assert(bytes==sizeof(bool));
    if(!strcmp(name,"-kernel_text_ps_4K")) {
        seen.parse_4k++;
        if(override_4k_present) *out=override_4k_value;
        return override_4k_present;
    }
    assert(!strcmp(name,"wpkernel")); seen.parse_wp++;
    if(override_wp_present) *out=override_wp_value;
    return override_wp_present;
}
static vm_offset_t i386_ptob(unsigned int ppn) { return (vm_offset_t)ppn*PAGE_SIZE; }
static vm_offset_t ml_static_ptovirt(vm_offset_t pa) { return KERNEL_BASE+pa; }
static void ml_static_mfree(vm_offset_t va,vm_offset_t len) {
    assert(len && !(va&(PAGE_SIZE-1)) && !(len&(PAGE_SIZE-1)));
    if(va==eHIB || va==etext) seen.padding_frees++;
    else seen.legacy_frees++;
}
static void pmap_remove(void *map,vm_offset_t lo,vm_offset_t hi) {
    assert(map==kernel_pmap && lo==LOWGLOBAL_ALIAS+PAGE_SIZE && hi==vm_kernel_base);
    assert(lo<=hi);
    seen.remove_calls++;
}
static void pmap_free_early_PT(unsigned int ppn,unsigned int cnt) {
    seen.pt_release_calls++; seen.last_ppn=ppn; seen.last_cnt=cnt;
}
static pt_entry_t *pmap_pte(void *map,vm_map_offset_t va) {
    assert(map==kernel_pmap && va>=stext && va<etext);
    return &text_ptes[(va-stext)/PAGE_SIZE];
}
static void pmap_store_pte(bool unused,pt_entry_t *pte,pt_entry_t value) {
    assert(!unused); *pte=value; seen.text_writes++;
}

/* Unchanged relevant low-memory reclamation loop. */
static void legacy_lowmem(void) {
    for(int i=0;pmap_memory_regions[i].end<vm_kernel_base_page;i++) {
        assert((unsigned int)i<pmap_memory_region_count);
        vm_offset_t pbase=i386_ptob(pmap_memory_regions[i].base);
        vm_offset_t pend=i386_ptob(pmap_memory_regions[i].end+1);
        if(pmap_memory_regions[i].attribute&EFI_MEMORY_KERN_RESERVED) continue;
        if(pbase>=0xc0000 && pend<=0x100000) continue;
        if(pbase<0xc0000 && pend>0x100000) {
            ml_static_mfree(ml_static_ptovirt(pbase),0xc0000-pbase);
            pbase=0x100000;
        }
        if(pbase<0xc0000) pend=MIN(pend,0xc0000);
        if(pend>0x100000) pbase=MAX(pbase,0x100000);
        ml_static_mfree(ml_static_ptovirt(pbase),pend-pbase);
    }
    pmap_remove(kernel_pmap,LOWGLOBAL_ALIAS+PAGE_SIZE,vm_kernel_base);
}

/* Same branch conditions and PTE WP loop as the unchanged downstream
 * source; record (rather than execute) native PDE promotion. */
static void protect_text(void) {
    if(kernel_text_ps_4K && wpkernel) {
        for(vm_offset_t myva=stext;myva<etext;myva+=PAGE_SIZE) {
            pt_entry_t *ptep=pmap_pte(kernel_pmap,(vm_map_offset_t)myva);
            if(ptep) pmap_store_pte(FALSE,ptep,*ptep&~INTEL_PTE_WRITE);
        }
    }
    if(!kernel_text_ps_4K) {
        ml_static_mfree(eHIB,stext-eHIB);
        ml_static_mfree(etext,sdata-etext);
        for(vm_offset_t myva=stext;myva<sdata;myva+=(2ULL<<20)) seen.promotions++;
    }
}
"""

patched = "\nstatic void run_patched(void) {\n" + guard + "\nlegacy_lowmem();\n" + release + "\n" + host_policy + "\nprotect_text();\n}\n"
baseline = "\nstatic void run_native_baseline(void) {\nlegacy_lowmem();\n" + native_release + "\n" + native_policy + "\nprotect_text();\n}\n"
tests = r"""
#define EXPECT_PANIC(expr) do { \
    expect_panic=1; \
    if(setjmp(panic_env)==0) { expr; abort(); } \
    expect_panic=0; \
    assert(!seen.legacy_frees && !seen.padding_frees && !seen.remove_calls && \
        !seen.pt_release_calls && !seen.text_writes && !seen.promotions); \
} while(0)

static void reset(bool hosted) {
    memset(&seen,0,sizeof(seen));
    linux64_hook=hosted;
    vm_kernel_base_page=0x7fa1;
    vm_kernel_base=KERNEL_BASE+0x100000;
    stext=KERNEL_BASE+0x200000;
    etext=stext+3*PAGE_SIZE;
    sdata=KERNEL_BASE+0x400000;
    eHIB=KERNEL_BASE+0x1c4000;
    pmap_memory_region_count=2;
    pmap_memory_regions[0].base=0x7ea1;
    pmap_memory_regions[0].end=0x9850;
    pmap_memory_regions[0].alloc_up=0x9851;
    pmap_memory_regions[0].attribute=0;
    pmap_memory_regions[1].base=0x9851;
    pmap_memory_regions[1].end=0x20000;
    pmap_memory_regions[1].alloc_up=0x9851;
    pmap_memory_regions[1].attribute=0;
    released_PT_ppn=released_PT_cnt=0;
    override_4k_present=override_4k_value=override_wp_present=override_wp_value=false;
    kernel_text_ps_4K=true;
#if DEVELOPMENT || DEBUG
    wpkernel=true;
#endif
    for(unsigned int i=0;i<3;i++) text_ptes[i]=((0x7fa1ULL+i)<<12)|3;
}

static void assert_hosted_protected(unsigned int count) {
    assert(!seen.legacy_frees && !seen.padding_frees && !seen.promotions);
    assert(seen.remove_calls==1 && seen.pt_release_calls==(count?1:0));
    if(count) assert(seen.last_ppn==released_PT_ppn && seen.last_cnt==count);
    assert(!seen.parse_4k && !seen.parse_wp);
    assert(kernel_text_ps_4K && wpkernel && seen.text_writes==3);
    for(unsigned int i=0;i<3;i++) assert(text_ptes[i]==(((0x7fa1ULL+i)<<12)|1));
}

static void native_setup(unsigned int mode) {
    reset(false);
    /* Lower region reclaimable in native firmware layout. */
    pmap_memory_regions[0].base=0x40;
    pmap_memory_regions[0].end=0x80;
    pmap_memory_regions[0].alloc_up=0x81;
    pmap_memory_regions[1].base=0x7ea1;
    pmap_memory_regions[1].end=0x9850;
    pmap_memory_regions[1].alloc_up=0x9851;
    if(mode&1) { override_4k_present=true; override_4k_value=true; }
    if(mode&2) { override_wp_present=true; override_wp_value=false; }
    if(mode&4) { released_PT_ppn=0x9810; released_PT_cnt=2; }
}
static void compare_native(unsigned int mode) {
    native_setup(mode); run_native_baseline();
    struct observations expected=seen;
    bool expected_4k=kernel_text_ps_4K,expected_wp=wpkernel;
    pt_entry_t expected_ptes[3];
    memcpy(expected_ptes,text_ptes,sizeof(expected_ptes));
    assert(expected.legacy_frees==1 && expected.remove_calls==1 && expected.pt_release_calls==1);
    native_setup(mode); run_patched();
    assert(memcmp(&expected,&seen,sizeof(seen))==0);
    assert(expected_4k==kernel_text_ps_4K && expected_wp==wpkernel);
    assert(memcmp(expected_ptes,text_ptes,sizeof(expected_ptes))==0);
}

int main(void) {
    reset(true);
    kernel_text_ps_4K=false;
#if DEVELOPMENT || DEBUG
    wpkernel=false;
#endif
    override_4k_present=override_wp_present=true;
    override_4k_value=override_wp_value=false;
    run_patched(); assert_hosted_protected(0);
    reset(true); released_PT_ppn=0x9810; released_PT_cnt=2;
    run_patched(); assert_hosted_protected(2);

    reset(true); pmap_memory_region_count=0; EXPECT_PANIC(run_patched());
    reset(true); pmap_memory_regions[0].base=vm_kernel_base_page+1; EXPECT_PANIC(run_patched());
    reset(true); pmap_memory_regions[0].end=vm_kernel_base_page-1; EXPECT_PANIC(run_patched());
    reset(true); pmap_memory_regions[0].alloc_up=pmap_memory_regions[0].end; EXPECT_PANIC(run_patched());
    reset(true); vm_kernel_base=LOWGLOBAL_ALIAS; EXPECT_PANIC(run_patched());

    for(unsigned int mode=0;mode<8;mode++) compare_native(mode);
    printf("PASS: hosted lowmem protection, no sentinel/legacy release, native policy unchanged (development=%d debug=%d)\n",DEVELOPMENT,DEBUG);
    return 0;
}
"""

with tempfile.TemporaryDirectory(prefix="xnu-lowmem-") as directory:
    src = Path(directory) / "fixture.c"
    exe = Path(directory) / "fixture"
    src.write_text(prologue + patched + baseline + tests)
    for dev, debug in ((1, 0), (0, 1), (0, 0)):
        subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-O2",
                        "-Wall", "-Wextra", "-Werror",
                        f"-DDEVELOPMENT={dev}", f"-DDEBUG={debug}",
                        str(src), "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True)
