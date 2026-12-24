#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Exercise the actual 0019 bootstrap bounds and mappings with guard pages.

A disposable userspace fixture models XNU's low PA/temporary aliases. It
does not install page tables, access machine physical memory or start a VM.
"""
import os
from pathlib import Path
import re
import subprocess
import tempfile

patch = Path(__file__).resolve().parents[2] / "patches/0019-linux64-x86-owned-bootstrap-ram.patch"
post = "\n".join(line[1:] for line in patch.read_text().splitlines()
                 if (line.startswith("+") and not line.startswith("+++")) or line.startswith(" "))

def grab(pattern):
    match = re.search(pattern, post, re.M | re.S)
    if not match:
        raise SystemExit("Cannot find expected 0019 source: " + pattern)
    return match.group()

decls = grab(r"#define HOSTED_BOOTSTRAP_BYTES[^\n]*\nstatic uint64_t hosted_ram_base.*?^static uint64_t hosted_boot_start, hosted_boot_limit;")
alloc = "static void *\n" + grab(r"^ALLOCPAGES\(int npages\)\n\{.*?tmp \+= VM_MIN_KERNEL_ADDRESS & ~LOW_4GB_MASK;") + "\n\treturn (void *)tmp;\n}\n"
span = grab(r"^static boolean_t\nhosted_span\(.*?^\}")
validate = grab(r"^static void\nhosted_validate_ram_layout\(void\)\n\{.*?^\}")
mapping = grab(r"^static void\nhosted_map_static_boot_image\(void\)\n\{.*?^\}")
sparse = grab(r"^\tfor \(i = 0; i < NPDPG; i\+\+\) \{.*?^\t\}")
scratch = grab(r"^\t\tfillkpt\(KPTphys, INTEL_PTE_WRITE, hosted_boot_start,.*?\);")
host_guard = grab(r"^\t\t\tif \(linux64_hook\) \{\n\t\t\t\tif \(va < 0xffff800000000000ULL.*?^\t\t\t\}")
highest = grab(r"highest_physaddr = linux64_hook \? hosted_ram_end :\n\t    kernelBootArgs->PhysicalMemorySize \+ 4 \* GB;")
native_map = grab(r"^\tif \(linux64_hook\) \{\n\t\thosted_map_static_boot_image\(\);.*?^\t\}$")
prologue = r"""
#define _GNU_SOURCE
#include <assert.h>
#include <setjmp.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>

#define PAGE_SHIFT 12
#define PAGE_SIZE (1ULL << PAGE_SHIFT)
#define PAGE_MASK (PAGE_SIZE-1)
#define KERNEL_BASE UINT64_C(0xffffff8000000000)
#define VM_MIN_KERNEL_ADDRESS KERNEL_BASE
#define LOW_4GB_MASK UINT64_C(0xffffffff)
#define ID_MAP_VTOP(x) ((void *)((uintptr_t)(x) & LOW_4GB_MASK))
#define NKPT 500
#define NPDPG 512
#define PTE_PER_PAGE 512
#define NBPD (2ULL << 20)
#define I386_LPGMASK (NBPD-1)
#define GB (1ULL << 30)
#define INTEL_PTE_PS 0x80ULL
#define INTEL_PTE_VALID 1ULL
#define INTEL_PTE_WRITE 2ULL
#define INTEL_PTE_NX (1ULL<<63)
#define EFI_MEMORY_WB 8ULL
#define KERNEL_DBLMAP_PML4_INDEX 493
#define kEfiReservedMemoryType 0
#define kEfiConventionalMemory 7
#define BASE (256ULL<<20)
#define SIZE (128ULL<<20)
#define END (BASE+SIZE)
#define HIB_VA (KERNEL_BASE+0x100000)
#define TEXT_VA (KERNEL_BASE+0x200000)
#define KC_PA (BASE+0x100000)
#define IMAGE 0x178a768ULL
#define IMAGE_ALIGNED ((IMAGE+PAGE_MASK)&~PAGE_MASK)
#define START (KC_PA+IMAGE_ALIGNED)
#define LIMIT (START+(8ULL<<20))
#define pte_to_pa(p) ((p)&UINT64_C(0x000ffffffffff000))
#define round_page_64(n) (((uint64_t)(n)+PAGE_MASK)&~PAGE_MASK)

typedef bool boolean_t;
typedef uint64_t pt_entry_t;
typedef struct { uint64_t vmaddr,vmsize; } kernel_segment_command_t;
typedef struct {
    uint32_t Type, Pad;
    uint64_t PhysicalStart, VirtualStart, NumberOfPages, Attribute;
} EfiMemoryRange;
typedef struct {
    uint32_t kaddr, ksize;
    uint64_t bootMemStart, bootMemSize, PhysicalMemorySize;
    uint32_t MemoryMap, MemoryMapSize, MemoryMapDescriptorSize,
             MemoryMapDescriptorVersion, deviceTreeP, deviceTreeLength;
    unsigned char padding[4040];
} boot_args;

#define _mh_execute_header (*(const unsigned int *)TEXT_VA)
static boot_args *kernelBootArgs;
static char *physfree;
static unsigned long linux64_hook = 1;
static kernel_segment_command_t segment, *hib_fixture;
static pt_entry_t *KPTphys;
static unsigned int kernPhysPML4Index=490, kernPhysPML4EntryCount=1;
static int walked;
static jmp_buf panic_env;
static int expected_panic;

static _Noreturn void panic(const char *msg) {
    if (expected_panic) longjmp(panic_env,1);
    fprintf(stderr,"Unexpected panic: %s\n",msg);
    abort();
}
static kernel_segment_command_t *getsegbynamefromheader(
    const unsigned int *h, const char *name) {
    assert((uintptr_t)h==TEXT_VA && !strcmp(name,"__HIB"));
    return hib_fixture;
}
static uintptr_t ml_static_ptovirt(uintptr_t pa) { return pa; }
static unsigned long hosted_hib_pte_index(uintptr_t va) {
    assert(va>=KERNEL_BASE && !(va&PAGE_MASK));
    assert(((va-KERNEL_BASE)>>PAGE_SHIFT)<NKPT*PTE_PER_PAGE);
    return (va-KERNEL_BASE)>>PAGE_SHIFT;
}
static void fillkpt(pt_entry_t *base,int prot,uintptr_t src,int index,int count) {
    for(int i=0;i<count;i++) {
        base[index] = src | prot | INTEL_PTE_VALID;
        src += PAGE_SIZE;
        index++;
    }
}
"""
# The extracted ALLOCPAGES returns the real XNU high alias. Strip it only
# in the userspace physmap-loop harness, where the guard-mapped low address
# is the corresponding accessible pointer.
glue = "\nstatic void map_used_scratch(void) {\n" + scratch + "\n}\n"
glue += "\nstatic void map_initial(void) {\n" + native_map + "\n}\n"
glue += r"""
static pt_entry_t *map_phys(uint64_t *physStart) {
    unsigned i;
    pt_entry_t *physmapL2=(void*)((uintptr_t)ALLOCPAGES(1)&LOW_4GB_MASK);
""" + sparse + "\nreturn physmapL2;\n}\n"
glue += r"""
static uint64_t physmap_highest(void) {
    uint64_t highest_physaddr;
""" + highest + "\nreturn highest_physaddr;\n}\n"
glue += r"""
static void check_host_alias(uint64_t va,uint64_t pa) {
    uint64_t pml4_i=(va>>39)&511;
    for(unsigned int h=0;h<1;h++) {
""" + host_guard + "\n\twalked++;\n}\n}\n"
tests = r"""
#define EXPECT_PANIC(expr) do { \
    expected_panic=1; \
    if(setjmp(panic_env)==0) { expr; abort(); } \
    expected_panic=0; \
} while(0)

static EfiMemoryRange *ranges(void) { return (void *)(BASE+2*PAGE_SIZE); }

static void reset(void) {
    linux64_hook=1;
    kernelBootArgs=(void *)BASE;
    *kernelBootArgs=(boot_args){
        .kaddr=KC_PA+0x100000, .ksize=IMAGE-0x100000,
        .bootMemStart=START, .bootMemSize=END-START,
        .PhysicalMemorySize=SIZE, .MemoryMap=BASE+2*PAGE_SIZE,
        .MemoryMapSize=2*sizeof(EfiMemoryRange),
        .MemoryMapDescriptorSize=sizeof(EfiMemoryRange),
        .MemoryMapDescriptorVersion=1,
        .deviceTreeP=BASE+3*PAGE_SIZE, .deviceTreeLength=392,
    };
    ranges()[0]=(EfiMemoryRange){.Type=kEfiReservedMemoryType,
        .PhysicalStart=BASE,.NumberOfPages=(KC_PA-BASE)/PAGE_SIZE,.Attribute=EFI_MEMORY_WB};
    ranges()[1]=(EfiMemoryRange){.Type=kEfiConventionalMemory,
        .PhysicalStart=KC_PA,.NumberOfPages=(END-KC_PA)/PAGE_SIZE,.Attribute=EFI_MEMORY_WB};
    segment=(kernel_segment_command_t){HIB_VA,0xc4000};
    hib_fixture=&segment;
    physfree=(char *)START;
    memset(KPTphys,0,NKPT*PAGE_SIZE);
    walked=0;
}

static void good(void) {
    reset(); hosted_validate_ram_layout();
    assert(hosted_ram_base==BASE && hosted_ram_end==END);
    assert(hosted_kc_base==KC_PA && hosted_kc_va==HIB_VA);
    assert(hosted_boot_start==START && hosted_boot_limit==LIMIT);
}

static void assert_byte_range(const void *p, size_t len, unsigned char byte) {
    const unsigned char *b=p;
    for(size_t i=0;i<len;i++) assert(b[i]==byte);
}

#define REJECT_ARG(field,value) do { \
    reset(); kernelBootArgs->field=(value); \
    EXPECT_PANIC(hosted_validate_ram_layout()); \
    assert(physfree==(char *)START); \
} while(0)

#define REJECT_EFI(index,field,value) do { \
    reset(); ranges()[index].field=(value); \
    EXPECT_PANIC(hosted_validate_ram_layout()); \
} while(0)

int main(void) {
    /* Actual inaccessible guard pages border the scratch write window.
     * Reserve only virtual address space for the fixture image/free tail. */
    unsigned char *arena=mmap((void *)(BASE-PAGE_SIZE),SIZE+2*PAGE_SIZE,
        PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
    assert(arena==(void *)(BASE-PAGE_SIZE));
    assert(mprotect((void *)BASE,4*PAGE_SIZE,PROT_READ|PROT_WRITE)==0);
    assert(mprotect((void *)START,LIMIT-START,PROT_READ|PROT_WRITE)==0);
    void *pte_space=mmap(NULL,(NKPT+2)*PAGE_SIZE,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(pte_space!=MAP_FAILED);
    KPTphys=(void *)((char *)pte_space+PAGE_SIZE);
    assert(mprotect(KPTphys,NKPT*PAGE_SIZE,PROT_READ|PROT_WRITE)==0);

    good();
    REJECT_ARG(PhysicalMemorySize,0);
    REJECT_ARG(PhysicalMemorySize,END+PAGE_SIZE);
    REJECT_ARG(PhysicalMemorySize,SIZE-PAGE_SIZE);
    REJECT_ARG(bootMemSize,HOSTED_BOOTSTRAP_BYTES-PAGE_SIZE);
    REJECT_ARG(bootMemSize,UINT64_MAX);
    REJECT_ARG(bootMemSize,0x40000000);
    REJECT_ARG(bootMemStart,START+PAGE_SIZE);
    REJECT_ARG(bootMemStart,START+1);
    REJECT_ARG(kaddr,KC_PA);
    REJECT_ARG(kaddr,KC_PA+0x100000+1);
    REJECT_ARG(ksize,0);
    REJECT_ARG(MemoryMap,BASE-PAGE_SIZE);
    REJECT_ARG(MemoryMap,KC_PA);
    REJECT_ARG(MemoryMap,BASE+2*PAGE_SIZE+1);
    REJECT_ARG(MemoryMapSize,3*sizeof(EfiMemoryRange));
    REJECT_ARG(MemoryMapDescriptorSize,8);
    REJECT_ARG(MemoryMapDescriptorVersion,2);
    REJECT_ARG(deviceTreeP,KC_PA);
    REJECT_ARG(deviceTreeLength,0);
    reset(); hib_fixture=NULL; EXPECT_PANIC(hosted_validate_ram_layout());
    reset(); segment.vmsize=2*0x100000; EXPECT_PANIC(hosted_validate_ram_layout());
    reset(); physfree++; EXPECT_PANIC(hosted_validate_ram_layout());
    reset(); kernelBootArgs=NULL; EXPECT_PANIC(hosted_validate_ram_layout());

    REJECT_EFI(0,Type,kEfiConventionalMemory);
    REJECT_EFI(1,Type,kEfiReservedMemoryType);
    REJECT_EFI(0,PhysicalStart,BASE-PAGE_SIZE);
    REJECT_EFI(1,PhysicalStart,KC_PA-PAGE_SIZE);
    REJECT_EFI(0,VirtualStart,BASE);
    REJECT_EFI(1,VirtualStart,KC_PA);
    REJECT_EFI(0,NumberOfPages,1);
    REJECT_EFI(1,NumberOfPages,UINT64_MAX);
    REJECT_EFI(0,Attribute,0xf);
    REJECT_EFI(1,Attribute,0xf);
    REJECT_EFI(0,Pad,1);
    REJECT_EFI(1,Pad,1);

    good();
    memset((void *)START,0xaa,LIMIT-START);
    assert((uintptr_t)ALLOCPAGES(2)==KERNEL_BASE+START);
    assert(physfree==(char *)(START+2*PAGE_SIZE));
    assert_byte_range((void *)START,2*PAGE_SIZE,0);
    assert_byte_range((void *)(START+2*PAGE_SIZE),LIMIT-START-2*PAGE_SIZE,0xaa);
    char *old=physfree;
    EXPECT_PANIC((void)ALLOCPAGES(0)); assert(physfree==old);
    EXPECT_PANIC((void)ALLOCPAGES(-1)); assert(physfree==old);
    EXPECT_PANIC((void)ALLOCPAGES(0x7fffffff)); assert(physfree==old);
    physfree=(char *)(START-PAGE_SIZE); EXPECT_PANIC((void)ALLOCPAGES(1));
    assert(physfree==(char *)(START-PAGE_SIZE));
    physfree=(char *)(LIMIT-PAGE_SIZE);
    EXPECT_PANIC((void)ALLOCPAGES(2)); assert(physfree==(char *)(LIMIT-PAGE_SIZE));
    assert((uintptr_t)ALLOCPAGES(1)==KERNEL_BASE+LIMIT-PAGE_SIZE);
    assert(physfree==(char *)LIMIT);
    EXPECT_PANIC((void)ALLOCPAGES(1)); assert(physfree==(char *)LIMIT);
    assert_byte_range((void *)(LIMIT-PAGE_SIZE),PAGE_SIZE,0);

    good(); map_initial();
    physfree=(char *)(START+3*PAGE_SIZE);
    map_used_scratch();
    /* Compare every bootstrap PTE, including the formerly duplicated KC
     * static aliases, the gap below TEXT, and the untouched free tail. */
    for(uint64_t i=0;i<NKPT*PTE_PER_PAGE;i++) {
        uint64_t va=i*PAGE_SIZE, pa=0;
        if(va>=BASE && va<KC_PA) pa=va;
        if(va>=HIB_VA-KERNEL_BASE && va<HIB_VA-KERNEL_BASE+IMAGE_ALIGNED)
            pa=KC_PA+va-(HIB_VA-KERNEL_BASE);
        if(va>=START && va<(uintptr_t)physfree) pa=va;
        assert(KPTphys[i]==(pa ? (pa|INTEL_PTE_VALID|INTEL_PTE_WRITE) : 0));
    }
    assert(!KPTphys[KC_PA>>PAGE_SHIFT]);
    assert(!KPTphys[(LIMIT-PAGE_SIZE)>>PAGE_SHIFT]);

    good();
    uint64_t start=0;
    pt_entry_t *leaf=map_phys(&start);
    assert(start==GB && physmap_highest()==END);
    for(unsigned int i=0;i<NPDPG;i++) {
        uint64_t pa=(uint64_t)i*NBPD;
        assert(leaf[i]==((pa>=BASE && pa<END) ?
            (pa|INTEL_PTE_VALID|INTEL_PTE_WRITE|INTEL_PTE_NX|INTEL_PTE_PS) : 0));
    }

    good(); map_initial();
    check_host_alias(KERNEL_BASE+BASE,BASE); assert(walked==0);
    EXPECT_PANIC(check_host_alias(KERNEL_BASE+BASE,BASE+PAGE_SIZE));
    EXPECT_PANIC(check_host_alias(HIB_VA,KC_PA));
    EXPECT_PANIC(check_host_alias(KERNEL_BASE+START,START));
    EXPECT_PANIC(check_host_alias(UINT64_C(0xffffffffc0604000),BASE));
    EXPECT_PANIC(check_host_alias(KERNEL_BASE+BASE+1,BASE));
    EXPECT_PANIC(check_host_alias(0x1000,0x1000));
    EXPECT_PANIC(check_host_alias(UINT64_C(0xffffffffc0604000),0));
    EXPECT_PANIC(check_host_alias(UINT64_C(0xfffff68000000000),0x12000));
    EXPECT_PANIC(check_host_alias(UINT64_C(0xfffff50000000000),0x12000));
    check_host_alias(UINT64_C(0xffffffffc0604000),0x12000); assert(walked==1);

    /* Non-hosted paths keep their original native identity map and full
     * physmap leaves (fixture-only memory, not real native physical RAM). */
    good(); linux64_hook=0;
    physfree=(char *)BASE; /* outside hosted scratch but mapped in fixture */
    assert((uintptr_t)ALLOCPAGES(1)==KERNEL_BASE+BASE);
    good(); linux64_hook=0; physfree=(char *)(START+PAGE_SIZE);
    map_initial();
    assert(KPTphys[1]==(PAGE_SIZE|INTEL_PTE_VALID|INTEL_PTE_WRITE));
    assert(KPTphys[(TEXT_VA-KERNEL_BASE)>>PAGE_SHIFT]==(KC_PA+0x100000+3));
    start=0; leaf=map_phys(&start);
    for(unsigned int i=0;i<NPDPG;i++)
        assert(leaf[i]==((uint64_t)i*NBPD|INTEL_PTE_VALID|INTEL_PTE_WRITE|INTEL_PTE_NX|INTEL_PTE_PS));
    assert(physmap_highest()==SIZE+4*GB);
    check_host_alias(0x1000,0); assert(walked==1);

    assert(munmap(pte_space,(NKPT+2)*PAGE_SIZE)==0);
    assert(munmap(arena,SIZE+2*PAGE_SIZE)==0);
    puts("PASS: strict arena validation, bounded scratch writes, sparse physical leaves, unique static aliases and native branch");
    return 0;
}
"""

with tempfile.TemporaryDirectory(prefix="xnu-owned-ram-") as directory:
    src = Path(directory) / "fixture.c"
    exe = Path(directory) / "fixture"
    src.write_text("\n".join([prologue, decls, alloc, span, validate, mapping, glue, tests]))
    subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-O2",
                    "-Wall", "-Wextra", "-Werror", str(src), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
