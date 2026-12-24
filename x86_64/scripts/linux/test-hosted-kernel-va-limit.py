#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Compile the actual 0032 cap derivation and exercise the immutable host
ledger with malicious/malformed bounds. No allocator, VM, real mappings or
physical access. The independent allocator-placement fixture tests behavior
of native randomized claims inside the resulting span.
"""
import os
from pathlib import Path
import re
import subprocess
import tempfile

root=Path(__file__).resolve().parents[2]
patch=next((root/"patches").glob("0032-*.patch")).read_text()
added="\n".join(l[1:] for l in patch.splitlines() if l.startswith("+") and not l.startswith("+++"))
m=re.search(r"(?m)^static boolean_t\s*\nlinux64_kernel_va_limit\(",added)
assert m,"actual bound helper absent"
impl=added[m.start():added.index("\n}\n",m.start())+2]
w=re.search(r"(?m)^static vm_offset_t\s*\nlinux64_hosted_virtual_end\(",added)
assert w
impl += "\n"+added[w.start():added.index("\n}\n",w.start())+2]
macros="\n".join(re.findall(r"(?m)^#define LINUX64_.*(?:\\\n[^\n]*)?",added[:m.start()]))
assert "pmap_enter(" not in impl and "vm_map_enter(" not in impl

preamble=r'''
#include <assert.h>
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <setjmp.h>
#define TRUE true
#define FALSE false
#define PAGE_SHIFT 12
#define GB (1ULL<<30)
#define MB (1ULL<<20)
#define PAGE_SIZE (1ULL<<PAGE_SHIFT)
#define PAGE_MASK (PAGE_SIZE-1)
#define I386_LPGBYTES (2ULL<<20)
#define I386_LPGMASK (I386_LPGBYTES-1)
#define KERNEL_BASE 0xffffff8000000000ULL
#define VM_MIN_KERNEL_ADDRESS KERNEL_BASE
#define VM_MIN_KERNEL_AND_KEXT_ADDRESS 0xffffff7f80000000ULL
#define VM_MAX_KERNEL_ADDRESS 0xffffffffffffefffULL
#define VM_MAX_KERNEL_ADDRESS_EFI32 0xffffff80ffffefffULL
#define PG_FRAME 0x000ffffffffff000ULL
#define NKPT 500u
#define PTE_PER_PAGE 512u
#define LINUX64_HOST_MAP_MAX 128u
#define trunc_page(a) ((uint64_t)(a)&~PAGE_MASK)
#define trunc_page_64(a) trunc_page(a)
#define RAM_BASE 0x09200000ULL
#define KC_BASE 0x09300000ULL
#define RAM_END 0x11200000ULL
#define START (KERNEL_BASE+0x0b400000ULL)
#define MIN_SPAN (256ULL<<30)
#define NATIVE_PAGE_END trunc_page(VM_MAX_KERNEL_ADDRESS)
#define STATIC_END (KERNEL_BASE+(uint64_t)NKPT*PTE_PER_PAGE*PAGE_SIZE)
#define HOST_TEXT 0xffffffff81000000ULL
#define HOST_MODULE 0xffffffffc1000000ULL
#define HOST_VMALLOC 0xffffc90001234000ULL
#define OUT_SENTINEL 0xfedcba9876543210ULL

typedef bool boolean_t;
typedef uint64_t vm_offset_t;
typedef struct linux64_host_map {
    uint32_t count,pad;uint64_t va[LINUX64_HOST_MAP_MAX],pa[LINUX64_HOST_MAP_MAX];
} linux64_host_map_t;
#define kBootArgsEfiMode64 64
#define TEXT_VA (KERNEL_BASE+2*MB)
#define HIB_VA (KERNEL_BASE+MB)
#define BOOT_START 0x0aa8d000ULL
#define WRAPPER_START (KERNEL_BASE+0x0af00000ULL)
#define round_page_64(n) (((uint64_t)(n)+PAGE_MASK)&~PAGE_MASK)
typedef struct {unsigned int efiMode;uint64_t PhysicalMemorySize,bootMemSize,bootMemStart;uint32_t kaddr,ksize;linux64_host_map_t host_map;} boot_args;
typedef struct {uint64_t vmaddr,vmsize;} kernel_segment_command_t;
typedef struct {uint32_t magic;} kernel_mach_header_t;
#define _mh_execute_header (*(kernel_mach_header_t *)(uintptr_t)TEXT_VA)
static kernel_segment_command_t hib;
static bool missing_hib;
static const kernel_segment_command_t *getsegbynamefromheader(const kernel_mach_header_t *hdr,const char *name){
    assert((uintptr_t)hdr==TEXT_VA&&!strcmp(name,"__HIB"));return missing_hib?NULL:&hib;
}
static jmp_buf panic_env;
static bool panic_expected;
static _Noreturn void panic(const char *text,...){if(panic_expected)longjmp(panic_env,1);fprintf(stderr,"Unexpected panic: %s\n",text);abort();}
'''
source=preamble+"\n"+macros+"\n"+impl+r'''
static linux64_host_map_t map;
static void pair(unsigned int i,uint64_t va,uint64_t pa){assert(i<LINUX64_HOST_MAP_MAX);map.va[i]=va;map.pa[i]=pa;if(map.count<=i)map.count=i+1;}
static void reset(void){memset(&map,0,sizeof(map));
    // Real smoke boot metadata addresses from loader trace; all are in
    // the reserved arena prefix and below the final static boot cursor.
    pair(0,KERNEL_BASE+RAM_BASE,RAM_BASE);
    pair(1,KERNEL_BASE+RAM_BASE+2*PAGE_SIZE,RAM_BASE+2*PAGE_SIZE);
    pair(2,KERNEL_BASE+RAM_BASE+3*PAGE_SIZE,RAM_BASE+3*PAGE_SIZE);
    pair(3,HOST_MODULE+7*PAGE_SIZE,0x42000000ULL);
    pair(4,HOST_TEXT+5*PAGE_SIZE,0x43000000ULL);
    pair(5,HOST_VMALLOC,0x44000000ULL);
}
static void expect(const linux64_host_map_t *m,uint64_t start,uint64_t native_end,uint64_t ram_base,uint64_t kc_base,uint64_t ram_end,bool success,uint64_t limit) {
    linux64_host_map_t before={0};if(m)before=*m;uint64_t out=OUT_SENTINEL;
    assert(linux64_kernel_va_limit(m,start,native_end,ram_base,kc_base,ram_end,&out)==success);
    if(m)assert(!memcmp(m,&before,sizeof(before)));
    if(!success){assert(out==OUT_SENTINEL);return;}
    assert(out==limit&&!(out&PAGE_MASK)&&out>=start&&out-start>=MIN_SPAN&&out<=trunc_page(native_end));
    // Every explicit host mapping's page lies outside the allocable interval.
    // Low canonical metadata is already reserved, not available to allocate.
    for(unsigned int i=0;i<m->count;i++)assert(m->va[i]<start||m->va[i]>=out);
}
#define GOOD(cap) expect(&map,START,VM_MAX_KERNEL_ADDRESS,RAM_BASE,KC_BASE,RAM_END,true,cap)
#define BAD(change) do{reset();change;expect(&map,START,VM_MAX_KERNEL_ADDRESS,RAM_BASE,KC_BASE,RAM_END,false,0);}while(0)
static boot_args ba;
static uint64_t wrapper_start;
static void reset_wrapper(void){
    reset();memset(&ba,0,sizeof(ba));ba.efiMode=kBootArgsEfiMode64;
    ba.PhysicalMemorySize=RAM_END-RAM_BASE;ba.bootMemStart=BOOT_START;ba.bootMemSize=RAM_END-BOOT_START;
    ba.kaddr=KC_BASE+MB;ba.ksize=0x168c688;ba.host_map=map;
    assert(round_page_64((uint64_t)ba.kaddr+ba.ksize)==BOOT_START);
    hib.vmaddr=HIB_VA;hib.vmsize=0xc4000;missing_hib=false;wrapper_start=WRAPPER_START;
}
static void wrapper_ok(uint64_t expected){boot_args before=ba;assert(linux64_hosted_virtual_end(&ba,wrapper_start,VM_MAX_KERNEL_ADDRESS)==expected);assert(!memcmp(&ba,&before,sizeof(ba)));}
static void wrapper_bad(const boot_args *args){
    panic_expected=true;
    if(!setjmp(panic_env)){(void)linux64_hosted_virtual_end(args,wrapper_start,VM_MAX_KERNEL_ADDRESS);abort();}
    panic_expected=false;
}
#define BAD_WRAP(change) do{reset_wrapper();change;wrapper_bad(&ba);}while(0)
static uint64_t rng=0x963c4f82abcde123ULL;
static uint64_t next64(void){rng^=rng<<13;rng^=rng>>7;rng^=rng<<17;return rng;}
int main(void){
    reset();GOOD(HOST_TEXT); // minimum in-domain page, rounded down to 2MiB
    // Outside map and below static cursor do not move the cap; the last
    // canonical page whose exclusive end would overflow is explicitly rejected.
    reset();map.count=3;GOOD(NATIVE_PAGE_END);
    reset();map.count=3;pair(3,HOST_VMALLOC,0x44000000ULL);GOOD(NATIVE_PAGE_END);
    reset();map.count=3;pair(3,0xffff800000000000ULL,0x44000000ULL);GOOD(NATIVE_PAGE_END);
    reset();map.count=3;pair(3,NATIVE_PAGE_END,0x44000000ULL);GOOD(NATIVE_PAGE_END);
    BAD(map.count=3;pair(3,UINT64_MAX&~PAGE_MASK,0x44000000ULL));
    // 2MiB rounding protects future large-page population as well as a
    // single PTE. A bridge page immediately following the minimum allowed
    // span is fine, and the previous page rounds below the supported span.
    reset();map.count=3;pair(3,START+MIN_SPAN,0x44000000ULL);GOOD(START+MIN_SPAN);
    reset();map.count=3;pair(3,START+MIN_SPAN+PAGE_SIZE,0x44000000ULL);GOOD(START+MIN_SPAN);
    reset();map.count=3;pair(3,START+MIN_SPAN+I386_LPGBYTES-PAGE_SIZE,0x44000000ULL);GOOD(START+MIN_SPAN);
    BAD(map.count=3;pair(3,START+MIN_SPAN-PAGE_SIZE,0x44000000ULL));
    BAD(map.count=3;pair(3,START,0x44000000ULL));
    reset();map.count=3;expect(&map,START,START+MIN_SPAN,RAM_BASE,KC_BASE,RAM_END,true,START+MIN_SPAN);
    reset();map.count=3;expect(&map,START,START+MIN_SPAN-1,RAM_BASE,KC_BASE,RAM_END,false,0);
    reset();map.count=3;pair(3,HOST_TEXT,0x44000000ULL);
    expect(&map,START,START+MIN_SPAN,RAM_BASE,KC_BASE,RAM_END,true,START+MIN_SPAN);
    // Validate full immutable ledger and actual arena geometry, including
    // zero/overflow/misalignment/null and exact metadata prefix identity.
    expect(NULL,START,VM_MAX_KERNEL_ADDRESS,RAM_BASE,KC_BASE,RAM_END,false,0);
    reset();assert(!linux64_kernel_va_limit(&map,START,VM_MAX_KERNEL_ADDRESS,RAM_BASE,KC_BASE,RAM_END,NULL));
    BAD(map.count=0);BAD(map.count=LINUX64_HOST_MAP_MAX+1);BAD(map.pad=1);
    BAD(map.va[4]=0);BAD(map.va[4]=0x7ffffffff000ULL);BAD(map.va[4]=0x0000800000000000ULL);
    BAD(map.va[4]=0xffff7ffffffff000ULL);BAD(map.va[4]|=1);BAD(map.pa[4]|=1);BAD(map.pa[4]=0);
    BAD(map.pa[4]=PG_FRAME+PAGE_SIZE);BAD(map.pa[4]=UINT64_MAX&~PAGE_MASK);
    reset();map.pa[5]=PG_FRAME;GOOD(HOST_TEXT);
    BAD(map.va[4]=map.va[3]);BAD(map.va[4]=map.va[3];map.pa[4]=map.pa[3]);
    reset();map.pa[4]=map.pa[3];GOOD(HOST_TEXT); // physical aliases allowed, exact VA distinct
    BAD(map.va[1]=map.va[0]); // duplicate metadata even before allocator
    BAD(map.va[0]+=PAGE_SIZE);BAD(map.pa[0]+=PAGE_SIZE);BAD(map.va[0]=KERNEL_BASE+RAM_BASE-PAGE_SIZE;map.pa[0]=RAM_BASE-PAGE_SIZE);
    BAD(map.va[0]=KERNEL_BASE+KC_BASE;map.pa[0]=KC_BASE);
    reset();map.va[0]=KERNEL_BASE+KC_BASE-PAGE_SIZE;map.pa[0]=KC_BASE-PAGE_SIZE;GOOD(HOST_TEXT);
    // External in-boot/kernel basement cannot be discarded as "below start";
    // kext's fixed overwrite could later overwrite it. External PAs may
    // never point into guest-owned conventional RAM or reserved prefix.
    BAD(map.va[3]=VM_MIN_KERNEL_AND_KEXT_ADDRESS);BAD(map.va[3]=KERNEL_BASE-PAGE_SIZE);
    BAD(map.va[3]=KERNEL_BASE+PAGE_SIZE);BAD(map.va[3]=START-PAGE_SIZE);BAD(map.va[3]=STATIC_END-PAGE_SIZE);
    BAD(map.va[3]=STATIC_END); // still far below the required dynamic span
    BAD(map.pa[3]=RAM_BASE);BAD(map.pa[3]=KC_BASE);BAD(map.pa[3]=RAM_END-PAGE_SIZE);
    BAD(map.va[3]=HOST_VMALLOC+PAGE_SIZE;map.pa[3]=RAM_BASE);
    reset();map.pa[3]=RAM_END;GOOD(HOST_TEXT);
    reset();expect(&map,START+1,VM_MAX_KERNEL_ADDRESS,RAM_BASE,KC_BASE,RAM_END,false,0);
    reset();expect(&map,KERNEL_BASE-PAGE_SIZE,VM_MAX_KERNEL_ADDRESS,RAM_BASE,KC_BASE,RAM_END,false,0);
    reset();expect(&map,KERNEL_BASE+KC_BASE-PAGE_SIZE,VM_MAX_KERNEL_ADDRESS,RAM_BASE,KC_BASE,RAM_END,false,0);
    reset();expect(&map,KERNEL_BASE+RAM_END,VM_MAX_KERNEL_ADDRESS,RAM_BASE,KC_BASE,RAM_END,false,0);
    reset();expect(&map,UINT64_MAX,VM_MAX_KERNEL_ADDRESS,RAM_BASE,KC_BASE,RAM_END,false,0);
    reset();expect(&map,START,UINT64_MAX,RAM_BASE,KC_BASE,RAM_END,false,0);
    reset();expect(&map,START,VM_MAX_KERNEL_ADDRESS_EFI32,RAM_BASE,KC_BASE,RAM_END,false,0);
    reset();expect(&map,START,START-PAGE_SIZE,RAM_BASE,KC_BASE,RAM_END,false,0);
    reset();expect(&map,START,VM_MAX_KERNEL_ADDRESS,0,KC_BASE,RAM_END,false,0);
    reset();expect(&map,START,VM_MAX_KERNEL_ADDRESS,RAM_BASE+PAGE_SIZE,KC_BASE,RAM_END,false,0);
    reset();expect(&map,START,VM_MAX_KERNEL_ADDRESS,RAM_BASE,KC_BASE+1,RAM_END,false,0);
    reset();expect(&map,START,VM_MAX_KERNEL_ADDRESS,RAM_BASE,KC_BASE,RAM_END-PAGE_SIZE,false,0);
    reset();expect(&map,START,VM_MAX_KERNEL_ADDRESS,RAM_BASE,RAM_BASE,RAM_END,false,0);
    reset();expect(&map,START,VM_MAX_KERNEL_ADDRESS,RAM_BASE,RAM_END,RAM_END,false,0);
    reset();expect(&map,START,VM_MAX_KERNEL_ADDRESS,RAM_BASE,KC_BASE,UINT64_MAX,false,0);
    reset();expect(&map,START,VM_MAX_KERNEL_ADDRESS,RAM_BASE,KC_BASE,(uint64_t)NKPT*PTE_PER_PAGE*PAGE_SIZE+I386_LPGBYTES,false,0);
    // Max count, varying order, no hidden dependence on VA order or PA.
    reset();map.count=3;for(unsigned int i=3;i<LINUX64_HOST_MAP_MAX;i++)pair(i,HOST_TEXT+i*PAGE_SIZE,0x44000000ULL+i*PAGE_SIZE);GOOD(HOST_TEXT);
    for(unsigned int i=0;i<map.count/2;i++){
        unsigned int j=map.count-1-i;uint64_t t=map.va[i];map.va[i]=map.va[j];map.va[j]=t;t=map.pa[i];map.pa[i]=map.pa[j];map.pa[j]=t;
    }
    GOOD(HOST_TEXT);
    // Deterministic adversarial ledger permutations with independent min
    // computation only. Allocator randomized placement is a separate test.
    for(unsigned int trial=0;trial<1000;trial++) {
        reset();map.count=3;uint64_t low=NATIVE_PAGE_END;
        unsigned int count=1+(unsigned int)(next64()%30);
        for(unsigned int i=0;i<count;i++){
            uint64_t blocks=((NATIVE_PAGE_END-(START+MIN_SPAN))>>21);
            uint64_t va=START+MIN_SPAN+(next64()%blocks)*I386_LPGBYTES;
            // Fixed unique intra-large-page offset prevents duplicate VA.
            va+=(i+1)*PAGE_SIZE;
            if(va>=NATIVE_PAGE_END)va=START+MIN_SPAN+(i+1)*PAGE_SIZE;
            pair(3+i,va,0x45000000ULL+(i+1)*PAGE_SIZE);
            if((va&~I386_LPGMASK)<low)low=va&~I386_LPGMASK;
        }
        GOOD(low);
    }
    // The actual wrapper reconstructs arena base/end and HIB physical
    // start from 0019 boot args. TEXT kaddr is +1MiB; a fake metadata
    // alias in that HIB/TEXT gap must never become harmless prefix data.
    reset_wrapper();wrapper_ok(HOST_TEXT);
    reset_wrapper();wrapper_start=KERNEL_BASE+BOOT_START;wrapper_ok(HOST_TEXT);
    reset_wrapper();wrapper_start=KERNEL_BASE+BOOT_START+8*MB;wrapper_ok(HOST_TEXT);
    reset_wrapper();wrapper_bad(NULL);
    BAD_WRAP(ba.efiMode=32);BAD_WRAP(ba.PhysicalMemorySize=0);BAD_WRAP(ba.PhysicalMemorySize=RAM_END+PAGE_SIZE);
    BAD_WRAP(ba.PhysicalMemorySize--);BAD_WRAP(ba.bootMemSize=8*MB-PAGE_SIZE);BAD_WRAP(ba.bootMemStart=UINT64_MAX-PAGE_SIZE+1);
    BAD_WRAP(ba.bootMemStart|=1);BAD_WRAP(ba.bootMemSize|=1);BAD_WRAP(ba.ksize=0);BAD_WRAP(ba.ksize+=PAGE_SIZE);
    BAD_WRAP(wrapper_start=KERNEL_BASE+BOOT_START-PAGE_SIZE);BAD_WRAP(wrapper_start=KERNEL_BASE+BOOT_START+8*MB+PAGE_SIZE);
    BAD_WRAP(wrapper_start=KERNEL_BASE-PAGE_SIZE);BAD_WRAP(wrapper_start++);
    BAD_WRAP(missing_hib=true);BAD_WRAP(hib.vmaddr=TEXT_VA);BAD_WRAP(hib.vmaddr=KERNEL_BASE-PAGE_SIZE);BAD_WRAP(hib.vmaddr|=1);
    BAD_WRAP(hib.vmsize=0);BAD_WRAP(hib.vmsize=MB+PAGE_SIZE);
    BAD_WRAP(ba.host_map.va[0]=KERNEL_BASE+KC_BASE;ba.host_map.pa[0]=KC_BASE);
    BAD_WRAP(ba.host_map.va[0]=KERNEL_BASE+KC_BASE+PAGE_SIZE;ba.host_map.pa[0]=KC_BASE+PAGE_SIZE);
    assert(!missing_hib);
    puts("PASS: actual hosted kernel VA cap and 0019 arena/HIB wrapper, full ledger/arena and canonical/physical/duplicate validation, 2MiB exclusion, sufficient native span");
    return 0;
}
'''
with tempfile.TemporaryDirectory(prefix="xnu-kernel-va-limit-") as temp:
    c=Path(temp)/"fixture.c";b=Path(temp)/"fixture";c.write_text(source)
    subprocess.run([os.environ.get("CC","cc"),"-std=gnu11","-O2","-Wall","-Wextra","-Werror","-fsanitize=undefined",str(c),"-o",str(b)],check=True)
    subprocess.run([str(b)],check=True)
