#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Compile actual 0032 io_map from in-memory patch replay. Fake pmap and
kmem calls record spans only; never perform any device/physical mapping.
Verify cap and headroom checked both before rounding and allocation,
unaligned physical offset consumes full VA extent, and native/late routing
is unchanged.
"""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile
root=Path(__file__).resolve().parents[2]
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument("--source-root",type=Path,
    default=Path(os.environ.get("XNU_SOURCE_ROOT",str(Path.home()/"w/build/xnulinux-linux-cross/source"))))
args=parser.parse_args()
patch=(root/"patches/0032-linux64-x86-reserve-host-virtual-mappings.patch").read_text()
part=patch.split("diff --git a/osfmk/i386/io_map.c b/osfmk/i386/io_map.c\n",1)[1]
orig=(args.source_root/"osfmk/i386/io_map.c").read_text();cursor=0
for hunk in re.split(r"^@@ .*? @@.*\n",part,flags=re.M)[1:]:
    lines=hunk.splitlines(keepends=True)
    before="".join(l[1:] for l in lines if l.startswith((" ","-")))
    after="".join(l[1:] for l in lines if l.startswith((" ","+")))
    at=orig.index(before,cursor);orig=orig[:at]+after+orig[at+len(before):];cursor=at+len(after)
start=orig.index("vm_offset_t\nio_map(");impl=orig[start:orig.index("\n}\n",start)+2]
source=r'''
#include <assert.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <setjmp.h>
#define GB (1ULL<<30)
#define PAGE_SIZE 4096ULL
#define PAGE_MASK (PAGE_SIZE-1)
#define trunc_page(n) ((uint64_t)(n)&~PAGE_MASK)
#define round_page(n) (((uint64_t)(n)+PAGE_MASK)&~PAGE_MASK)
#define STARTUP_SUB_KMEM 40
#define KMA_NOFAIL 1
#define KMA_PAGEABLE 2
#define KMA_IO 4
#define KMA_PERMANENT 8
#define VM_KERN_MEMORY_IOKIT 17
#define START 0xffffff800af00000ULL
#define CAP 0xffffffff81000000ULL
#define MIN_SPAN (256ULL*GB)
#define LATE 0xffffffaa00000000ULL
typedef uint64_t vm_map_offset_t,vm_size_t,vm_offset_t;
typedef unsigned int vm_prot_t,kma_flags_t;
static unsigned long linux64_hook;
static unsigned int startup_phase;
static vm_offset_t virtual_avail,virtual_end;
static struct { uint64_t start,pa,end,size;unsigned int flags,prot,kma; } observed;
static unsigned int bd_calls,late_calls,allocs;
static int kernel_map;
static bool panic_expected;
static jmp_buf panic_env;
static uint64_t expected_before_panic;
static _Noreturn void panic(const char *text,...){
    if(panic_expected)longjmp(panic_env,1);
    fprintf(stderr,"Unexpected panic: %s\n",text);abort();
}
static void pmap_map_bd(vm_offset_t start,vm_offset_t pa,vm_offset_t end,vm_prot_t prot,unsigned int flags){
    assert(startup_phase<STARTUP_SUB_KMEM);bd_calls++;
    observed.start=start;observed.pa=pa;observed.end=end;observed.prot=prot;observed.flags=flags;
}
static int kmem_alloc(int map,vm_offset_t *out,vm_size_t bytes,kma_flags_t opts,int tag){
    assert(map==kernel_map&&tag==VM_KERN_MEMORY_IOKIT&&startup_phase>=STARTUP_SUB_KMEM);allocs++;observed.size=bytes;observed.kma=opts;*out=LATE;return 0;
}
static void pmap_map(vm_offset_t start,vm_offset_t pa,vm_offset_t end,vm_prot_t prot,unsigned int flags){
    assert(startup_phase>=STARTUP_SUB_KMEM);late_calls++;observed.start=start;observed.pa=pa;observed.end=end;observed.prot=prot;observed.flags=flags;
}
''' + impl + r'''
static void reset(bool hosted,bool late,uint64_t start,uint64_t end){
    linux64_hook=hosted;startup_phase=STARTUP_SUB_KMEM-(late?0:1);virtual_avail=start;virtual_end=end;
    bd_calls=late_calls=allocs=0;observed.start=observed.pa=observed.end=observed.size=0;observed.flags=observed.prot=observed.kma=0;
}
static void expect_panic(uint64_t pa,uint64_t size){
    expected_before_panic=virtual_avail;panic_expected=true;
    if(!setjmp(panic_env)){(void)io_map(pa,size,7,3,false);abort();}
    panic_expected=false;assert(virtual_avail==expected_before_panic&&!bd_calls&&!late_calls&&!allocs);
}
int main(void){
    reset(true,false,START,CAP);uint64_t result=io_map(0x100001,4096,7,3,false);
    assert(result==START+1&&virtual_avail==START+2*PAGE_SIZE&&bd_calls==1&&!allocs&&!late_calls);
    assert(observed.start==START&&observed.pa==0x100000&&observed.end==0x102000&&observed.flags==7&&observed.prot==3);
    // Consecutive requests no longer overlap when the physical offset
    // increases the rounded mapped extent by another page.
    result=io_map(0x200000,1,7,3,false);assert(result==START+2*PAGE_SIZE&&virtual_avail==START+3*PAGE_SIZE&&bd_calls==2);
    reset(true,false,START,CAP);result=io_map(0x100001,4095,7,3,false);
    assert(result==START+1&&virtual_avail==START+PAGE_SIZE&&observed.end==0x101000&&bd_calls==1);
    reset(true,false,CAP-MIN_SPAN-2*PAGE_SIZE,CAP);result=io_map(0x100001,PAGE_SIZE,7,3,false);
    assert(result==CAP-MIN_SPAN-2*PAGE_SIZE+1&&virtual_avail==CAP-MIN_SPAN&&bd_calls==1);
    reset(true,false,CAP-MIN_SPAN-PAGE_SIZE,CAP);expect_panic(0x100001,PAGE_SIZE);
    reset(true,false,CAP-MIN_SPAN,CAP);expect_panic(0x100000,1);
    reset(true,false,CAP-MIN_SPAN+PAGE_SIZE,CAP);expect_panic(0x100000,1);
    reset(true,false,CAP,CAP);expect_panic(0x100000,1);
    reset(true,false,CAP+PAGE_SIZE,CAP);expect_panic(0x100000,1);
    reset(true,false,START+1,CAP);expect_panic(0x100000,1);
    reset(true,false,START,CAP);expect_panic(0x100000,0);
    reset(true,false,START,CAP);expect_panic(0x100001,UINT64_MAX);
    reset(true,false,START,CAP);expect_panic(0x100000,UINT64_MAX-PAGE_MASK+1);
    reset(true,false,START,CAP);expect_panic(UINT64_MAX&~PAGE_MASK,PAGE_SIZE);
    // Native uses its previous round_page(size) update, even with a
    // physical start offset; this patch only changes the hosted path.
    reset(false,false,START,CAP);result=io_map(0x100001,4096,7,3,false);
    assert(result==START+1&&virtual_avail==START+PAGE_SIZE&&observed.end==0x102000&&bd_calls==1);
    // After kernel_map exists both modes use native allocation/pmap APIs,
    // including the same permanent/unmappable semantics, not early VA.
    for(int hosted=0;hosted<=1;hosted++)for(int unmappable=0;unmappable<=1;unmappable++){
        reset(hosted,true,START,CAP);result=io_map(0x100001,4096,7,3,unmappable);
        assert(result==LATE+1&&virtual_avail==START&&!bd_calls&&late_calls==1&&allocs==1);
        assert(observed.start==LATE&&observed.pa==0x100000&&observed.end==0x102000&&observed.size==8192&&observed.flags==7&&observed.prot==3);
        assert(observed.kma==(KMA_NOFAIL|KMA_PAGEABLE|KMA_IO|(unmappable?0:KMA_PERMANENT)));
    }
    puts("PASS: actual 0032 hosted early IO VA bound, offset/alignment/overflow and 256GiB headroom, native and late routes unchanged");return 0;
}
'''
with tempfile.TemporaryDirectory(prefix="xnu-early-io-proof-") as temp:
    c=Path(temp)/"fixture.c";b=Path(temp)/"fixture";c.write_text(source)
    subprocess.run([os.environ.get("CC","cc"),"-std=gnu11","-O2","-Wall","-Wextra","-Werror","-fsanitize=undefined",str(c),"-o",str(b)],check=True)
    subprocess.run([str(b)],check=True)
