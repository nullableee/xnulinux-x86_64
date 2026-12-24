#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Compile 0021's actual bounded standalone classifier and parser route.
The fixture instruments the existing typed-view copy, not the allocator
algorithm itself. No loaded kernel, Mach-O execution or privileged access.
"""
import os
from pathlib import Path
import re
import subprocess
import tempfile

patch = Path(__file__).resolve().parents[2] / "patches/0021-linux64-x86-standalone-kalloc-views.patch"
added = "\n".join(line[1:] for line in patch.read_text().splitlines()
                  if line.startswith("+") and not line.startswith("+++"))

def grab(pattern):
    match = re.search(pattern, added, re.M | re.S)
    if not match:
        raise SystemExit("Cannot find expected 0021 source: " + pattern)
    return match.group()

helper = grab(r"^static bool\nkalloc_hosted_standalone_bounds\(.*?^\}")
route = grab(r"^\tif \(linux64_hook && kc_format == KCFormatDynamic\) \{.*?^\t\}")
prologue = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

/* Current x86_64 Mach-O wire ABI and kalloc object layout. */
#define MH_MAGIC_64 0xfeedfacfU
#define CPU_TYPE_X86_64 0x01000007U
#define MH_EXECUTE 2U
#define MH_NOUNDEFS 1U
#define MH_DYLDLINK 4U
#define MH_DYLIB_IN_CACHE 0x80000000U
#define MH_FILESET 0xcU
#define LC_SEGMENT_64 0x19U
#define LC_DYSYMTAB 0xbU
#define LC_SYMTAB 2U
#define LC_BUILD_VERSION 0x32U
#define LC_SOURCE_VERSION 0x2aU
#define LC_UNIXTHREAD 5U
#define LC_UUID 0x1bU
#define LC_FUNCTION_STARTS 0x26U
#define LC_SEGMENT_SPLIT_INFO 0x1eU
#define LC_DATA_IN_CODE 0x29U
#define LC_LOAD_DYLIB 0xcU
#define LC_FILESET_ENTRY 0x80000035U
#define LC_DYLD_CHAINED_FIXUPS 0x80000034U
#define SECTION_TYPE 0xffU
#define S_REGULAR 0U
#define KCKindPrimary 1
#define KTV_FIXED 1
#define KTV_VAR 2
#define KCFormatDynamic 2
#define KCFormatStatic 1
#define KCFormatFileset 3
#define KCFormatKCGEN 4
#define KALLOC_TYPE_SEGMENT "__DATA_CONST"
#define KALLOC_TYPE_SECTION(type) ((type)==KTV_FIXED?"__kalloc_type":"__kalloc_var")
#define kernel_mach_header_is_in_fileset(mh) ((mh)->flags&MH_DYLIB_IN_CACHE)
typedef uintptr_t vm_offset_t;
typedef size_t vm_size_t;
typedef uint16_t kalloc_type_variant_t;
typedef struct mach_header_64 {
    uint32_t magic,cputype,cpusubtype,filetype,ncmds,sizeofcmds,flags,reserved;
} kernel_mach_header_t;
struct load_command { uint32_t cmd,cmdsize; };
struct segment_command_64 {
    uint32_t cmd,cmdsize;
    char segname[16];
    uint64_t vmaddr,vmsize,fileoff,filesize;
    uint32_t maxprot,initprot,nsects,flags;
};
struct section_64 {
    char sectname[16],segname[16];
    uint64_t addr,size;
    uint32_t offset,align,reloff,nreloc,flags,reserved1,reserved2,reserved3;
};
struct dysymtab_command {
    uint32_t cmd,cmdsize,ilocalsym,nlocalsym,iextdefsym,nextdefsym,iundefsym,
       nundefsym,tocoff,ntoc,modtaboff,nmodtab,extrefsymoff,nextrefsyms,
       indirectsymoff,nindirectsyms,extreloff,nextrel,locreloff,nlocrel;
};
struct kalloc_type_view { uint64_t opaque[8]; };
struct kalloc_type_var_view { uint64_t opaque[10]; };
_Static_assert(sizeof(kernel_mach_header_t)==32,"header");
_Static_assert(sizeof(struct segment_command_64)==72,"segment");
_Static_assert(sizeof(struct section_64)==80,"section");
_Static_assert(sizeof(struct dysymtab_command)==80,"dysymtab");

static _Alignas(4096) unsigned char blob[16384];
#define _mh_execute_header (*(kernel_mach_header_t *)blob)
static kernel_mach_header_t *primary;
static uintptr_t vm_kernel_base,vm_kernel_top,vm_kernel_slide,linux64_slide;
static uintptr_t fixed_start,fixed_end,var_start,var_end;
#define fixed_sec_start fixed_start
#define fixed_sec_end fixed_end
#define var_sec_start var_start
#define var_sec_end var_end
#define kalloc_type_var(type,field) ((type)==KTV_FIXED?fixed_##field:var_##field)
#define kalloc_type_func(type,func) ((type)==KTV_FIXED?sizeof(struct kalloc_type_view):sizeof(struct kalloc_type_var_view))

static unsigned long linux64_hook;
static unsigned int copies,fell_through,expect_panic;
static int kc_format;
static jmp_buf panic_env;
static kernel_mach_header_t *PE_get_kc_header(int kind) {
    assert(kind==KCKindPrimary);
    return primary;
}
static _Noreturn void panic(const char *msg) {
    if(expect_panic && !strcmp(msg,"kalloc_type_view_parse: invalid Linux64 standalone kernel layout"))
        longjmp(panic_env,1);
    fprintf(stderr,"Unexpected panic: %s\n",msg);
    abort();
}
static void kalloc_type_view_copy(kalloc_type_variant_t type,vm_offset_t start,
    vm_offset_t end,uint64_t *cur_count,bool slide,const char *uuid)
{
    assert(type==KTV_FIXED || type==KTV_VAR);
    assert(start==kalloc_type_var(type,start) && end==kalloc_type_var(type,end));
    assert(!slide && uuid==NULL && *cur_count==0);
    copies++;
    *cur_count=(end-start)/kalloc_type_func(type,view_sz);
}
"""
# The extracted branch is surrounded only by the original parse locals;
# the old static/fileset/KCGEN/error continuation has one observing stub.
driver = r"""
static uint64_t parse(kalloc_type_variant_t type) {
    uint64_t cur_count=0;
""" + route + r"""
    fell_through++;
    return UINT64_MAX;
}
"""
tests = r"""
static struct segment_command_64 *text_seg,*data_seg,*prelink;
static struct section_64 *fixed,*var,*prelink_sec;
static struct dysymtab_command *ds;
static struct load_command *uuidcmd;

static void *command(uint32_t cmd,uint32_t bytes) {
    kernel_mach_header_t *mh=&_mh_execute_header;
    struct load_command *lc=(void *)(blob+sizeof(*mh)+mh->sizeofcmds);
    assert(mh->sizeofcmds+bytes<4096-sizeof(*mh));
    lc->cmd=cmd;
    lc->cmdsize=bytes;
    mh->ncmds++;
    mh->sizeofcmds+=bytes;
    return lc;
}
static struct segment_command_64 *seg(const char *name,uint64_t offset,
    uint64_t size,unsigned int nsects)
{
    struct segment_command_64 *s=command(LC_SEGMENT_64,
        sizeof(*s)+nsects*sizeof(struct section_64));
    strcpy(s->segname,name);
    s->vmaddr=(uintptr_t)(blob+offset);
    s->vmsize=s->filesize=size;
    s->fileoff=offset;
    s->nsects=nsects;
    return s;
}
static void section(struct section_64 *s,const char *name,const char *owner,
    uint32_t offset,uint64_t bytes)
{
    strcpy(s->sectname,name); strcpy(s->segname,owner);
    s->addr=(uintptr_t)(blob+offset); s->offset=offset;
    s->size=bytes; s->align=4;
}

static void reset(void) {
    memset(blob,0,sizeof(blob));
    _mh_execute_header.magic=MH_MAGIC_64;
    _mh_execute_header.cputype=CPU_TYPE_X86_64;
    _mh_execute_header.filetype=MH_EXECUTE;
    _mh_execute_header.flags=MH_NOUNDEFS|0x200000;
    vm_kernel_base=(uintptr_t)blob;
    vm_kernel_top=(uintptr_t)(blob+sizeof(blob));
    vm_kernel_slide=linux64_slide=0;
    primary=NULL;
    linux64_hook=1; kc_format=KCFormatDynamic;
    copies=fell_through=0;
    text_seg=seg("__TEXT",0,4096,0);
    data_seg=seg("__DATA_CONST",4096,4096,2);
    fixed=(void *)(data_seg+1); var=fixed+1;
    section(fixed,"__kalloc_type","__DATA_CONST",0x1100,3*64);
    section(var,"__kalloc_var","__DATA_CONST",0x1300,4*80);
    fixed_start=fixed->addr; fixed_end=fixed_start+fixed->size;
    var_start=var->addr; var_end=var_start+var->size;
    prelink=seg("__PRELINK_TEXT",0x3000,0,1);
    prelink_sec=(void *)(prelink+1);
    section(prelink_sec,"__text","__PRELINK_TEXT",0x3000,0);
    ds=command(LC_DYSYMTAB,sizeof(*ds));
    uuidcmd=command(LC_UUID,24);
}

#define REJECT(change) do { \
    reset(); change; \
    uintptr_t a=0,b=0; \
    assert(!kalloc_hosted_standalone_bounds(KTV_FIXED,&a,&b)); \
} while(0)

int main(void) {
    uintptr_t a=0,b=0;
    reset();
    assert(kalloc_hosted_standalone_bounds(KTV_FIXED,&a,&b));
    assert(a==fixed_start && b==fixed_end);
    assert(kalloc_hosted_standalone_bounds(KTV_VAR,&a,&b));
    assert(a==var_start && b==var_end);
    primary=&_mh_execute_header;
    assert(parse(KTV_FIXED)==3 && copies==1 && fell_through==0);
    assert(parse(KTV_VAR)==4 && copies==2 && fell_through==0);
    assert(!kalloc_hosted_standalone_bounds(9,&a,&b));

    REJECT(primary=(void *)(blob+4096));
    REJECT(vm_kernel_slide=4096);
    REJECT(linux64_slide=4096);
    REJECT(vm_kernel_base=(uintptr_t)(blob+1));
    REJECT(vm_kernel_top=(uintptr_t)(blob+1));
    REJECT(_mh_execute_header.magic=0);
    REJECT(_mh_execute_header.cputype=0);
    REJECT(_mh_execute_header.filetype=MH_FILESET);
    REJECT(_mh_execute_header.flags &= ~MH_NOUNDEFS);
    REJECT(_mh_execute_header.flags |= MH_DYLDLINK);
    REJECT(_mh_execute_header.flags |= MH_DYLIB_IN_CACHE);
    REJECT(_mh_execute_header.ncmds=UINT32_MAX);
    REJECT(_mh_execute_header.sizeofcmds=UINT32_MAX);
    REJECT(_mh_execute_header.sizeofcmds+=8); /* trailing junk */
    REJECT(text_seg->cmdsize=0);
    REJECT(text_seg->cmdsize=9);
    REJECT(text_seg->cmdsize=UINT32_MAX-7);
    REJECT(data_seg->nsects=1);
    REJECT(data_seg->nsects=UINT32_MAX);
    REJECT(ds->cmdsize=8);
    REJECT(ds->nundefsym=1);
    REJECT(ds->nextrel=1);
    REJECT(uuidcmd->cmd=LC_LOAD_DYLIB);
    REJECT(uuidcmd->cmd=LC_FILESET_ENTRY);
    REJECT(uuidcmd->cmd=LC_DYLD_CHAINED_FIXUPS);
    REJECT(prelink->vmsize=1);
    REJECT(prelink->filesize=1);
    REJECT(prelink_sec->size=1);
    REJECT(text_seg->vmaddr++);
    REJECT(text_seg->fileoff=4096);
    REJECT(text_seg->filesize=1);
    REJECT(text_seg->filesize=text_seg->vmsize+1);
    REJECT(strcpy(text_seg->segname,"__NOTTEXT"));
    REJECT(strcpy(data_seg->segname,"__DATA"));
    REJECT(strcpy(fixed->segname,"__DATA"));
    REJECT(strcpy(fixed->sectname,"__notfound"));
    REJECT(strcpy(var->sectname,"__kalloc_type")); /* duplicate */
    REJECT(fixed_end=fixed_start);
    REJECT(fixed_start++);
    REJECT(fixed_end+=64);
    REJECT(fixed->size--);
    REJECT(fixed->size=65; fixed_end=fixed_start+65); /* bad stride */
    REJECT(fixed->align=64);
    REJECT(fixed->align=12); /* not 4KiB aligned */
    REJECT(fixed->flags=1); /* not S_REGULAR */
    REJECT(fixed->nreloc=1);
    REJECT(data_seg->vmaddr=fixed->addr+1);
    REJECT(data_seg->filesize=data_seg->vmsize+1);
    REJECT(data_seg->filesize=0);
    REJECT(fixed->offset++);
    REJECT(fixed->offset=0);

    /* Fail closed instead of silently skipping typed-zone initialization. */
    reset(); ds->nundefsym=1; expect_panic=1;
    if(setjmp(panic_env)==0) { (void)parse(KTV_FIXED); abort(); }
    expect_panic=0; assert(copies==0 && fell_through==0);

    /* Only the hosted dynamic standalone case is changed. */
    reset(); linux64_hook=0;
    ds->nundefsym=1;
    assert(parse(KTV_FIXED)==UINT64_MAX && copies==0 && fell_through==1);
    reset(); kc_format=KCFormatFileset;
    assert(parse(KTV_VAR)==UINT64_MAX && copies==0 && fell_through==1);
    reset(); kc_format=KCFormatStatic;
    assert(parse(KTV_FIXED)==UINT64_MAX && copies==0 && fell_through==1);
    reset(); kc_format=KCFormatKCGEN;
    assert(parse(KTV_FIXED)==UINT64_MAX && copies==0 && fell_through==1);
    puts("PASS: standalone hosted Mach-O bounds, both actual typed-view copy routes, malformed rejection and original continuation");
    return 0;
}
"""

with tempfile.TemporaryDirectory(prefix="xnu-kalloc-") as directory:
    src = Path(directory) / "fixture.c"
    exe = Path(directory) / "fixture"
    src.write_text("\n".join([prologue, helper, driver, tests]))
    subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-O2",
                    "-Wall", "-Wextra", "-Werror", str(src), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
