#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Compile actual FKI bounded reply dispatch, entropy/clock callbacks and
registration/teardown with mocked Linux task/physical-page services. No VM,
real entropy, privileged instructions or guest-pointer access.
"""
import hashlib
import os
import shutil
from pathlib import Path
import runpy
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
hook = (root / "fki-ko/xnu_hook_x86.c").read_text()


def function(prefix):
    start = hook.index(prefix)
    return hook[start:hook.index("\n}", start) + 2]


reg_start = hook.index("static union {\n\tstruct {")
registration = hook[reg_start:hook.index("} kernel_tables_registration __aligned(PAGE_SIZE);", reg_start) + len("} kernel_tables_registration __aligned(PAGE_SIZE);")]
funcs = "\n".join(function(prefix) for prefix in (
    "static bool kernel_tables_page_private(",
    "static bool fki_smoke_backing_matches(",
    "static int fki_smoke_disk_open(",
    "static void fki_smoke_disk_close(",
    "int xnu_hook_set_kernel_tables_verify(",
    "static int fki_root_proof_pa(",
    "static const struct fki_x86_state *fki_bounded_capture(",
    "static int fki_fill_random(",
    "static int fki_fill_wallclock(",
    "static long fki_bounded_reply(",
    "static long fki_bounded_disk(",
))
start = hook.index("\tcase LINUX64_CALL_RANDOM:", hook.index("long xnu_hook_x86("))
cases = hook[start:hook.index("\tcase LINUX64_CALL_AES_CBC:", start)]
start = hook.index("\tcase LINUX64_CALL_RAMDISK_SIZE:", hook.index("long xnu_hook_x86("))
cases += hook[start:hook.index("\n\n", start)]
assert "hx(" not in funcs and "hx(" not in cases

preamble = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include "fki_rng_bounce.h"
#include "fki_disk_bounce.h"
#include "fki_smoke_exec.h"
#include "fki_task_roots.h"
#include <openssl/sha.h>
#define SHA256_DIGEST_SIZE SHA256_DIGEST_LENGTH
#define PAGE_SIZE 4096UL
#define PAGE_MASK (~(PAGE_SIZE-1))
#define __aligned(x) __attribute__((aligned(x)))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x)=(v))
#define smp_store_release(p,v) (*(p)=(v))
#define min_t(type,a,b) ((type)(a)<(type)(b)?(type)(a):(type)(b))
#define NSEC_PER_SEC 1000000000L
#define RNG_OFFSET (6*PAGE_SIZE)
#define KC_BYTES (12*PAGE_SIZE)
#define IMG_BYTES (8*PAGE_SIZE)
#define KC_PA 0x10100000ULL
#define BOOT_PA 0x28000000ULL
#define ARENA_PA 0x10000000ULL
#define ARENA_BYTES (128ULL<<20)
#define KC_OFFSET (KC_PA-ARENA_PA)
#define EXEC_KC_BYTES (IMG_BYTES+XNU_TR_SCRATCH)

typedef uint64_t __le64;
struct timespec64 { int64_t tv_sec; long tv_nsec; };
struct page { uint64_t pa; };
static uint64_t cpu_to_le64(uint64_t x) { return x; } /* x86_64 fixture */
/* Only the observed KC pages are touched here; the rest of the real-size
 * synthetic BSS arena supplies actual checked address arithmetic. The
 * lifecycle fixture separately exercises its full page-table registry. */
static _Alignas(2097152) unsigned char arena[ARENA_BYTES];
#define kc (*(unsigned char (*)[KC_BYTES])(arena+KC_OFFSET))
static _Alignas(4096) unsigned char copy_page[PAGE_SIZE], desc_page[PAGE_SIZE], task_registry_page[PAGE_SIZE];
static struct page registry_phys={0x30003000ULL};
static bool registry_live, registry_alloc_fail;
static unsigned int registry_allocs,registry_frees;
static _Alignas(4096) unsigned char disk_pages[FKI_SMOKE_FAT_DIAG_BYTES];
static struct page disk_phys[FKI_SMOKE_FAT_DIAG_BYTES/PAGE_SIZE];
static bool disk_live, fw_live, disk_alloc_fail, device_live, fetched_exec, fetched_storage, fetched_fat;
static unsigned char exact_exec[FKI_SMOKE_EXEC_BYTES];
static unsigned char exact_storage[FKI_SMOKE_STORAGE_TRANSPORT_BYTES];
static unsigned char exact_fat[FKI_SMOKE_FAT_DIAG_BYTES];
static size_t active_disk_bytes;
static bool storage_available;
static unsigned int sha_calls;
static int device_error;
static unsigned int device_registers, device_unregisters;
static unsigned int disk_allocs,disk_frees,fw_requests,fw_releases,disk_lookups,info_logs;
static int missing_disk_page;
static enum { FW_GOOD,FW_MISSING,FW_SHORT,FW_LONG,FW_WRONG_BUFFER,FW_WRONG_PATTERN,FW_NULL_HANDLE,FW_NO_OUTPUT,FW_POST_RELEASE_CORRUPTED, FW_WRONG_MEDIUM, FW_TAMPER_HEADER, FW_TAMPER_CODE, FW_TAMPER_SIGNATURE } fw_mode;
struct firmware { const unsigned char *data; size_t size; };static struct firmware fw;
struct device { unsigned int initialized; }; static struct device fw_dev;
#define IS_ERR(p) ((uintptr_t)(p)>=(uintptr_t)-4095)
#define PTR_ERR(p) ((long)(intptr_t)(p))
static unsigned char expected[KC_BYTES];
static struct page reg_phys={0x30000000ULL}, copy_phys={0x30001000ULL}, desc_phys={0x30002000ULL};
static bool copy_live, alloc_fail, entropy_ready, capture_valid;
static unsigned int copies, frees, resets, wipes, traces, errors, entropy_calls, clock_calls, verifies;
static unsigned int entropy_seed;
static struct timespec64 clock_value;
static struct fki_x86_state capture;
static struct xnu_kernel_tables_snapshot input;
static int mapping_error;
static char last_trace[128], last_error[128];
'''
source = preamble + "\n" + registration + r'''
static bool is_disk_address(const void *va) { return (uintptr_t)va>=(uintptr_t)disk_pages &&
    (uintptr_t)va-(uintptr_t)disk_pages<active_disk_bytes; }
static bool is_vmalloc_or_module_addr(void *va) { return va==&kernel_tables_registration || va==copy_page || va==task_registry_page || is_disk_address(va); }
static bool virt_addr_valid(void *va) { return va==desc_page; }
static struct page *vmalloc_to_page(void *va) {
    if(va==&kernel_tables_registration) return &reg_phys;
    if(va==copy_page && copy_live) return &copy_phys;
    if(va==task_registry_page && registry_live)return &registry_phys;
    if(is_disk_address(va) && disk_live) {
        unsigned int i=(unsigned int)(((uintptr_t)va-(uintptr_t)disk_pages)/PAGE_SIZE);
        assert(i<sizeof(disk_phys)/sizeof(disk_phys[0]));disk_lookups++;
        return (int)i==missing_disk_page?NULL:&disk_phys[i];
    }
    return NULL;
}
static struct page *virt_to_page(void *va) { assert(va==desc_page); return &desc_phys; }
static uint64_t page_to_phys(struct page *p) { assert(p); return p->pa; }
static void *vzalloc(size_t n) {
    if(n==sizeof(struct xnu_task_root_registry)){
        assert(copy_live&&!registry_live&&!disk_live&&!fw_live);
        if(registry_alloc_fail)return NULL;
        registry_live=true;registry_allocs++;memset(task_registry_page,0,sizeof(task_registry_page));return task_registry_page;
    }
    if(n==FKI_SMOKE_DISK_BYTES||n==FKI_SMOKE_STORAGE_TRANSPORT_BYTES||n==FKI_SMOKE_FAT_DIAG_BYTES) {
        assert(copy_live&&!disk_live&&!fw_live);
        if(disk_alloc_fail)return NULL;
        disk_live=true;disk_allocs++;active_disk_bytes=n;memset(disk_pages,0,n);return disk_pages;
    }
    assert(!copy_live && n<=PAGE_SIZE);
    if(alloc_fail) return NULL;
    copy_live=true; copies++; memset(copy_page,0,sizeof(copy_page)); return copy_page;
}
static void vfree(const void *p) {
    if(!p)return;
    if(p==disk_pages) {
        assert(disk_live&&!fw_live&&!device_live&&!kernel_tables_registration.state.smoke_disk);
        disk_live=false;active_disk_bytes=0;disk_frees++;return;
    }
    if(p==task_registry_page){
        assert(registry_live&&!kernel_tables_registration.state.task_roots);
        registry_live=false;registry_frees++;return;
    }
    assert(copy_live && p==copy_page&&!disk_live&&!registry_live);copy_live=false;frees++;
}
static unsigned char expected_pattern(unsigned int off) {return (unsigned char)((off*37u+(off>>9)*11u+0x5au)&255u);}
static unsigned char expected_disk(unsigned int off) {return fetched_fat?exact_fat[off]:fetched_storage?exact_storage[off]:fetched_exec?exact_exec[off]:expected_pattern(off);}
static void sha256(const unsigned char *data,unsigned long bytes,unsigned char *out){
    assert(data&&bytes==(fetched_fat?FKI_SMOKE_FAT_DIAG_BYTES:fetched_storage?FKI_SMOKE_STORAGE_TRANSPORT_BYTES:FKI_SMOKE_EXEC_BYTES)&&out);sha_calls++;assert(SHA256(data,bytes,out)==out);
}
static struct device *root_device_register(const char *name) {
    assert(!strcmp(name,"xnulinux-smoke-ramdisk")&&!device_live&&!fw_live&&disk_live&&disk_lookups==active_disk_bytes/PAGE_SIZE);
    device_registers++;
    if(device_error==1)return NULL;
    if(device_error)return (struct device *)(intptr_t)device_error;
    device_live=true;fw_dev.initialized=1;return &fw_dev;
}
static void root_device_unregister(struct device *dev) {
    assert(dev==&fw_dev&&dev->initialized&&device_live&&!fw_live&&disk_live);
    device_live=false;fw_dev.initialized=0;device_unregisters++;
    if(fw_mode==FW_POST_RELEASE_CORRUPTED)disk_pages[0]^=1;
}
static int request_firmware_into_buf(const struct firmware **out,const char *name,struct device *dev,void *buf,size_t bytes) {
    assert(out&&(!strcmp(name,FKI_SMOKE_DISK_NAME)||!strcmp(name,FKI_SMOKE_EXEC_NAME)||!strcmp(name,FKI_SMOKE_STORAGE_TRANSPORT_NAME)||!strcmp(name,FKI_SMOKE_FAT_DIAG_NAME))&&dev==&fw_dev&&dev->initialized&&buf==disk_pages&&bytes==active_disk_bytes);
    assert(disk_live&&!fw_live&&device_live&&disk_lookups==active_disk_bytes/PAGE_SIZE&&!kernel_tables_registration.state.smoke_disk);fw_requests++;
    fetched_exec=!strcmp(name,FKI_SMOKE_EXEC_NAME);assert(fetched_exec==(bool)input.smoke_exec_ramdisk);
    fetched_storage=!strcmp(name,FKI_SMOKE_STORAGE_TRANSPORT_NAME);
    fetched_fat=!strcmp(name,FKI_SMOKE_FAT_DIAG_NAME);
    assert(fetched_storage==(bool)input.smoke_storage_transport&&fetched_fat==(bool)input.smoke_fat_diag&&
        bytes==(fetched_fat?FKI_SMOKE_FAT_DIAG_BYTES:fetched_storage?FKI_SMOKE_STORAGE_TRANSPORT_BYTES:FKI_SMOKE_DISK_BYTES));
    if(fw_mode==FW_MISSING)return -ENOENT;
    if(fw_mode==FW_NULL_HANDLE){*out=NULL;return 0;}
    if(fw_mode==FW_NO_OUTPUT)return 0;
    fw_live=true;fw.data=disk_pages;fw.size=active_disk_bytes;
    for(unsigned int i=0;i<active_disk_bytes;i++)disk_pages[i]=expected_disk(i);
    if(fw_mode==FW_SHORT)fw.size--;
    if(fw_mode==FW_LONG)fw.size++;
    if(fw_mode==FW_WRONG_BUFFER)fw.data=kc;
    if(fw_mode==FW_WRONG_PATTERN)disk_pages[active_disk_bytes-1]^=1;
    if(fw_mode==FW_WRONG_MEDIUM){
        for(unsigned int i=0;i<active_disk_bytes;i++)
            disk_pages[i]=fetched_fat||fetched_storage||fetched_exec?expected_pattern(i):exact_exec[i];
    }
    if(fw_mode==FW_TAMPER_HEADER)disk_pages[0]^=1;
    if(fw_mode==FW_TAMPER_CODE)disk_pages[4096]^=1;
    if(fw_mode==FW_TAMPER_SIGNATURE)disk_pages[8192+20+112]^=1;
    *out=&fw;return 0;
}
static void release_firmware(const struct firmware *p) {assert(fw_live&&device_live&&p==&fw);fw_live=false;fw_releases++;}
static void pr_info(const char *fmt,...) {
    assert(!strcmp(fmt,fetched_fat?"xnu: synthetic read-only FAT diagnostic registered (%u bytes, SHA256 verified)\n":fetched_storage?"xnu: synthetic read-only storage transport registered (%u bytes, SHA256 verified)\n":fetched_exec?"xnu: synthetic read-only smoke executable registered (%u bytes, SHA256 verified)\n":"xnu: synthetic read-only smoke ramdisk registered (%u bytes)\n"));info_logs++;
}
static void *fki_desc_private_page(void) { return desc_page; }
static void fki_desc_private_reset(void) { capture_valid=false; resets++; }
static const struct fki_x86_state *fki_desc_last_guest(void) { return capture_valid?&capture:NULL; }
static void memzero_explicit(void *p,size_t n) {
    assert(!kernel_tables_registration.state.ledger && !kernel_tables_registration.state.verify);
    assert(copy_live && p==kc+RNG_OFFSET && n==PAGE_SIZE);
    memset(p,0,n); wipes++;
}
static void pr_err(const char *fmt,...) {
    va_list ap; va_start(ap,fmt); vsnprintf(last_error,sizeof(last_error),fmt,ap); va_end(ap); errors++;
}
void fki_trace_push(const char *s,unsigned long n) { assert(n<sizeof(last_trace)); memcpy(last_trace,s,n); last_trace[n]=0; traces++; }
static bool rng_is_initialized(void) { return entropy_ready; }
static unsigned char sample(unsigned int i) { return (unsigned char)(entropy_seed+29*i); }
static void get_random_bytes(void *buf,unsigned int n) {
    assert(entropy_ready && buf==kc+RNG_OFFSET+8 && n>0 && n<=LINUX64_REPLY_MAX_BYTES);
    for(unsigned int i=0;i<n;i++) ((unsigned char *)buf)[i]=sample(i);
    entropy_calls++;
}
static void ktime_get_real_ts64(struct timespec64 *out) { clock_calls++; *out=clock_value; }
static int kernel_verify(const struct xnu_kernel_tables_snapshot *p,unsigned long pa) { (void)p;(void)pa; return 0; }
static int desc_verify(const struct xnu_kernel_tables_snapshot *p,struct fki_x86_state *s,uint64_t pa,unsigned int stage) { (void)p;(void)s;(void)pa;(void)stage; return 0; }
static int rng_verify(const struct xnu_kernel_tables_snapshot *p,const struct fki_x86_state *s,uint64_t pa,unsigned int stage) {
    assert(p==(const void *)copy_page && copy_live && pa==kernel_tables_registration.state.tables_root && stage==kernel_tables_registration.state.desc_stage);
    if(s!=&capture){
        /* Certified full task roots use a local proof copy only. Check it
         * agrees with the actual private captured state except CR3. */
        struct fki_x86_state expected_state=capture;expected_state.cr3=pa;
        assert(capture.cr3!=pa&&stage==XNU_DESC_STAGE_READY&&!memcmp(s,&expected_state,sizeof(*s)));
    }
    verifies++; return mapping_error;
}
''' + funcs + r'''
static long fixture_hook(unsigned long call,unsigned long a1,unsigned long a2) {
    switch(call) {
''' + cases + r'''
    default: abort();
    }
}
static void reset(void) {
    assert(!copy_live && !disk_live&&!fw_live&&!device_live&&!registry_live&&!kernel_tables_registration.state.smoke_disk && !kernel_tables_registration.state.verify && !kernel_tables_registration.state.ledger && !kernel_tables_registration.state.task_roots);
    memset(kc,0xa5,sizeof(kc)); memset(kc+RNG_OFFSET,0,PAGE_SIZE);
    memset(&input,0,sizeof(input)); memset(&capture,0,sizeof(capture));
    input.kc_va=kc; input.kc_pa=KC_PA; input.kc_size=KC_BYTES; input.tail_offset=IMG_BYTES;
    input.arena_va=arena;input.arena_pa=ARENA_PA; input.arena_size=ARENA_BYTES;
    input.expected.count=1; input.expected.va[0]=0xffffffffc1000000ULL; input.expected.pa[0]=0x40000000ULL;
    input.desc.image_base=0xffffff8000100000ULL; input.desc.image_size=IMG_BYTES;
    input.desc.gdt=0; input.desc.tss=PAGE_SIZE; input.desc.early_idt=2*PAGE_SIZE;
    input.desc.idt=3*PAGE_SIZE; input.desc.ldt=4*PAGE_SIZE; input.desc.smoke_root=5*PAGE_SIZE;
    input.desc.boot_pt_pa=BOOT_PA;
    input.rng_offset=RNG_OFFSET; input.verify_desc=desc_verify; input.verify_rng=rng_verify;
    capture.cr3=BOOT_PA; capture.cs=8; capture_valid=false;
    alloc_fail=false; entropy_ready=true; entropy_seed=117; mapping_error=0;
    disk_alloc_fail=registry_alloc_fail=false;missing_disk_page=-1;fw_mode=FW_GOOD;
    registry_allocs=registry_frees=0;registry_phys.pa=0x30003000ULL;
    device_error=0;device_registers=device_unregisters=0;
    disk_allocs=disk_frees=fw_requests=fw_releases=disk_lookups=info_logs=sha_calls=0;fetched_exec=fetched_storage=fetched_fat=false;assert(!active_disk_bytes);
    for(unsigned int i=0;i<sizeof(disk_phys)/sizeof(disk_phys[0]);i++)disk_phys[i].pa=0x30010000ULL+i*PAGE_SIZE;
    clock_value=(struct timespec64){1798131234,987654321};
    copies=frees=resets=wipes=traces=errors=entropy_calls=clock_calls=verifies=0;
    memset(last_trace,0,sizeof(last_trace)); memset(last_error,0,sizeof(last_error));
    memcpy(expected,kc,sizeof(kc));
}
static void choose_exec(void){input.smoke_exec_ramdisk=1;input.kc_size=EXEC_KC_BYTES;}
static void choose_fat(void){input.smoke_fat_diag=1;input.desc.smoke_root=0;}
static void register_valid(void) {
    assert(xnu_hook_set_kernel_tables_verify(kernel_verify,&input)==0);
    assert(copy_live && copies==1 && resets==1 && !wipes);
    assert(kernel_tables_registration.state.ledger==(const void *)copy_page);
    assert(kernel_tables_registration.state.ledger!=&input);
    capture_valid=true;
}
static void clear_reply(void) { memset(kc+RNG_OFFSET,0,PAGE_SIZE); memcpy(expected,kc,sizeof(kc)); }
static void expect_reject(unsigned long call,unsigned long a1,unsigned long a2) {
    memcpy(expected,kc,sizeof(kc));
    unsigned int e=entropy_calls,c=clock_calls,t=traces;
    assert(fixture_hook(call,a1,a2)==1);
    assert(!memcmp(expected,kc,sizeof(kc)) && entropy_calls==e && clock_calls==c);
    assert(traces==t+1 && strstr(last_trace,"bounded ") && strstr(last_trace,"rejected (") && !strcmp(last_trace,last_error));
}
static void expect_mailbox_zero(void) {
    for(unsigned int i=0;i<PAGE_SIZE;i++) assert(!kc[RNG_OFFSET+i]);
}
static void unregister_valid(void) {
    memcpy(expected,kc,sizeof(kc)); memset(expected+RNG_OFFSET,0,PAGE_SIZE);
    assert(xnu_hook_set_kernel_tables_verify(NULL,NULL)==0);
    assert(!copy_live && !disk_live&&!fw_live&&!device_live&&!registry_live&&!kernel_tables_registration.state.task_roots&&!kernel_tables_registration.state.smoke_disk && disk_allocs==disk_frees && copies==frees && registry_allocs==registry_frees && wipes==1 && resets==2);
    assert(!memcmp(kc,expected,sizeof(kc)));
    assert(!kernel_tables_registration.state.verify && !kernel_tables_registration.state.ledger);
    expect_mailbox_zero();
}
static void descriptor_ready(void) {
    capture.cr3=KC_PA+IMG_BYTES;
    kernel_tables_registration.state.tables_root=capture.cr3;
    kernel_tables_registration.state.desc_stage=XNU_DESC_STAGE_READY;
    /* Existing descriptor metadata is mocked, but the new EXEC root
     * registration and canonical bridge proof must be real. Construct
     * the bounded boot table tree and pin it BEFORE the native basement
     * (PML4 510) is allocated, as in call210. No fake registry phase. */
    struct xnu_task_root_registry *r=kernel_tables_registration.state.task_roots;
    if(r){
        const struct xnu_kernel_tables_snapshot *l=kernel_tables_registration.state.ledger;
        uint64_t pa=capture.cr3;
        uint64_t *pml4=(uint64_t *)(arena+pa-ARENA_PA);
        uint64_t *pdpt=pml4+512,*pde=pdpt+512,*pte=pde+512;
        memset(pml4,0,8*PAGE_SIZE);
        pml4[XNU_TR_KERNEL]=(pa+PAGE_SIZE)|3;
        pml4[XNU_TR_PHYSMAP]=(pa+4*PAGE_SIZE)|3|XNU_TR_NX;
        pml4[XNU_TR_DBLMAP]=(pa+5*PAGE_SIZE)|3;
        assert(l->expected.count==1&&((l->expected.va[0]>>39)&511)==XNU_TR_KERNEL);
        uint64_t va=l->expected.va[0];
        pdpt[(va>>30)&511]=(pa+2*PAGE_SIZE)|3;
        pde[(va>>21)&511]=(pa+3*PAGE_SIZE)|3;
        pte[(va>>12)&511]=l->expected.pa[0]|3;
        assert(!xnu_tr_pin_boot(r,l,l->arena_va,pa,pa,XNU_DESC_STAGE_TABLES));
        pml4[XNU_TR_KEXT]=(pa+6*PAGE_SIZE)|7;
        assert(!xnu_tr_pinned_kernel_live(r));
    }
}
static void register_full_fixture(void){
    struct xnu_task_root_registry *r=kernel_tables_registration.state.task_roots;
    const struct xnu_kernel_tables_snapshot *l=kernel_tables_registration.state.ledger;
    uint64_t kernel=kernel_tables_registration.state.tables_root;
    uint64_t full=ARENA_PA+(120ULL<<20),restricted=full+PAGE_SIZE;
    uint64_t *f=(void *)(arena+full-ARENA_PA),*u=f+512;
    assert(!xnu_tr_init(r,l,l->arena_va,kernel,kernel,XNU_DESC_STAGE_READY));
    memset(f,0,2*PAGE_SIZE);
    for(unsigned int i=256;i<512;i++)f[i]=r->high[i-256];
    u[XNU_TR_DBLMAP]=r->high[XNU_TR_DBLMAP-256];
    assert(!xnu_tr_register(r,kernel,kernel,full,restricted));
    // Native low branch is shared by the two roots, top-level exact.
    f[0]=u[0]=(restricted+PAGE_SIZE)|7;
    capture.cr3=full;
    uint64_t proven=0;assert(!fki_root_proof_pa(&capture,&proven)&&proven==kernel);
    assert(capture.cr3==full&&r->count==1);
}
static void disk_reply(unsigned long call,unsigned long a1,unsigned long a2,bool present,int64_t status) {
    clear_reply();uint64_t token=((uint64_t)call<<32)|(call==LINUX64_CALL_RAMDISK_SIZE?8:8+a2);
    memcpy(expected+RNG_OFFSET,&token,8);
    uint64_t payload=call==LINUX64_CALL_RAMDISK_SIZE?(present?active_disk_bytes:0):(uint64_t)status;
    memcpy(expected+RNG_OFFSET+8,&payload,8);
    if(call==LINUX64_CALL_RAMDISK_RW&&!status)for(unsigned int i=0;i<a2;i++)expected[RNG_OFFSET+16+i]=expected_disk((unsigned int)a1+i);
    unsigned int req=fw_requests,rel=fw_releases,t=traces,e=errors;
    unsigned int dr=device_registers,du=device_unregisters;
    assert(fixture_hook(call,a1,a2)==0);
    assert(fw_requests==req&&fw_releases==rel&&device_registers==dr&&device_unregisters==du&&!device_live&&traces==t&&errors==e&&!memcmp(expected,kc,sizeof(kc)));
}
static void disk_registration_fail(int error,unsigned int allocations,unsigned int requests,unsigned int releases) {
    assert(xnu_hook_set_kernel_tables_verify(kernel_verify,&input)==error);
    assert(!copy_live&&!disk_live&&!fw_live&&!device_live&&!registry_live&&!kernel_tables_registration.state.ledger&&!kernel_tables_registration.state.smoke_disk&&!kernel_tables_registration.state.verify&&!kernel_tables_registration.state.task_roots);
    assert(copies==frees&&registry_allocs==registry_frees&&disk_allocs==allocations&&disk_frees==allocations&&fw_requests==requests&&fw_releases==releases&&!wipes&&!info_logs);
    assert(device_registers==requests+(device_error?1u:0u)&&device_unregisters==requests);
    assert(!memcmp(expected,kc,sizeof(kc)));
}
int main(int argc,char **argv) {
    assert(argc==3||argc==4);FILE *fp=fopen(argv[1],"rb");assert(fp&&fread(exact_exec,1,sizeof(exact_exec),fp)==sizeof(exact_exec)&&fgetc(fp)==EOF&&!fclose(fp));
    fp=fopen(argv[2],"rb");assert(fp&&fread(exact_fat,1,sizeof(exact_fat),fp)==sizeof(exact_fat)&&fgetc(fp)==EOF&&!fclose(fp));
    if(argc==4) {
        fp=fopen(argv[3],"rb");
        assert(fp&&fread(exact_storage,1,sizeof(exact_storage),fp)==sizeof(exact_storage)&&fgetc(fp)==EOF&&!fclose(fp));
        storage_available=true;
    }
    reset(); expect_reject(LINUX64_CALL_RANDOM,8,0); assert(!verifies && !copies);
    reset(); input.verify_rng=NULL; assert(xnu_hook_set_kernel_tables_verify(kernel_verify,&input)==-EINVAL && !copy_live && !copies && !wipes);
    reset(); input.rng_offset=PAGE_SIZE; assert(xnu_hook_set_kernel_tables_verify(kernel_verify,&input)==-EINVAL && !copies && !wipes);
    reset(); alloc_fail=true; assert(xnu_hook_set_kernel_tables_verify(kernel_verify,&input)==-ENOMEM && !copy_live && !copies && !wipes);
    reset(); input.expected.pa[0]=reg_phys.pa; assert(xnu_hook_set_kernel_tables_verify(kernel_verify,&input)==-EACCES && !copy_live && copies==1 && frees==1 && !wipes);
    reset(); input.expected.pa[0]=copy_phys.pa; assert(xnu_hook_set_kernel_tables_verify(kernel_verify,&input)==-EACCES && !copy_live && copies==1 && frees==1 && !wipes);
    reset(); input.expected.pa[0]=desc_phys.pa; assert(xnu_hook_set_kernel_tables_verify(kernel_verify,&input)==-EACCES && !copy_live && copies==1 && frees==1 && !wipes);
    reset(); input.expected.va[0]=(uintptr_t)desc_page; assert(xnu_hook_set_kernel_tables_verify(kernel_verify,&input)==-EINVAL && !copy_live && !copies && !wipes);
    assert(!memcmp(expected,kc,sizeof(kc)));

    reset(); register_valid();
    assert(xnu_hook_set_kernel_tables_verify(kernel_verify,&input)==-EBUSY && copies==1);
    assert(xnu_hook_set_kernel_tables_verify(NULL,&input)==-EINVAL && copy_live);
    /* A caller can mutate its own ledger after registration without affecting
     * the private immutable host copy used to identify the real page. */
    input.rng_offset=0; input.verify_rng=NULL; input.kc_va=NULL;
    entropy_ready=false; expect_reject(LINUX64_CALL_RANDOM,8,0); assert(!verifies);
    entropy_ready=true;
    expect_reject(LINUX64_CALL_RANDOM,(unsigned long)(kc+RNG_OFFSET),8); /* legacy pointer ABI */
    expect_reject(LINUX64_CALL_RANDOM,0,0);
    expect_reject(LINUX64_CALL_RANDOM,LINUX64_REPLY_MAX_BYTES+1,0);
    expect_reject(LINUX64_CALL_WALLCLOCK,15,0);
    expect_reject(LINUX64_CALL_WALLCLOCK,17,0);
    expect_reject(LINUX64_CALL_WALLCLOCK,16,1);
    mapping_error=-EACCES; expect_reject(LINUX64_CALL_RANDOM,8,0); mapping_error=0;
    capture_valid=false; expect_reject(LINUX64_CALL_RANDOM,8,0); capture_valid=true;

    /* Entropy data stays exclusively in the mailbox. Status is exactly 0;
     * even data that begins nonzero/all possible byte values cannot leak
     * through the return register or bounded error diagnostics. */
    for(unsigned int seed=0;seed<256;seed++) {
        clear_reply(); entropy_seed=seed;
        assert(fixture_hook(LINUX64_CALL_RANDOM,32,0)==0);
        uint64_t token=((uint64_t)LINUX64_CALL_RANDOM<<32)|32;
        memcpy(expected+RNG_OFFSET,&token,8);
        for(unsigned int i=0;i<32;i++) expected[RNG_OFFSET+8+i]=sample(i);
        assert(!memcmp(expected,kc,sizeof(kc)));
    }
    expect_reject(LINUX64_CALL_RANDOM,1,0); /* unconsumed token */
    clear_reply(); unsigned int t=traces; entropy_ready=false; /* wallclock independent of entropy readiness */
    assert(fixture_hook(LINUX64_CALL_WALLCLOCK,16,0)==0 && traces==t && clock_calls==1);
    uint64_t token=((uint64_t)LINUX64_CALL_WALLCLOCK<<32)|16;
    memcpy(expected+RNG_OFFSET,&token,8); memcpy(expected+RNG_OFFSET+8,&clock_value.tv_sec,8); memcpy(expected+RNG_OFFSET+16,&clock_value.tv_nsec,8);
    assert(!memcmp(expected,kc,sizeof(kc)));
    clear_reply(); clock_value.tv_sec=-1; unsigned int c=clock_calls;
    assert(fixture_hook(LINUX64_CALL_WALLCLOCK,16,0)==1 && clock_calls==c+1 && !memcmp(expected,kc,sizeof(kc)));
    clock_value.tv_sec=1798131234; clock_value.tv_nsec=-1;
    assert(fixture_hook(LINUX64_CALL_WALLCLOCK,16,0)==1 && !memcmp(expected,kc,sizeof(kc)));
    clock_value.tv_nsec=NSEC_PER_SEC;
    assert(fixture_hook(LINUX64_CALL_WALLCLOCK,16,0)==1 && !memcmp(expected,kc,sizeof(kc)));
    clear_reply(); entropy_ready=true; assert(fixture_hook(LINUX64_CALL_RANDOM,LINUX64_REPLY_MAX_BYTES,0)==0);
    /* Abort before guest consumes response. Teardown must wipe completion,
     * every secret byte and the unused remainder, but leave neighbors intact. */
    unregister_valid(); expect_reject(LINUX64_CALL_RANDOM,8,0);
    assert(xnu_hook_set_kernel_tables_verify(NULL,NULL)==0 && wipes==1);
    /* Read-only backing must be positively private and match every
     * deterministic fixture byte before publishing an immutable pointer. */
    reset();input.smoke_ramdisk=2;disk_registration_fail(-EINVAL,0,0,0);
    reset();input.smoke_ramdisk=1;alloc_fail=true;disk_registration_fail(-ENOMEM,0,0,0);
    reset();input.smoke_ramdisk=1;disk_alloc_fail=true;disk_registration_fail(-ENOMEM,0,0,0);
    reset();input.smoke_ramdisk=1;input.expected.pa[0]=disk_phys[0].pa;disk_registration_fail(-EACCES,1,0,0);
    reset();input.smoke_ramdisk=1;input.expected.pa[0]=disk_phys[15].pa;disk_registration_fail(-EACCES,1,0,0);
    reset();input.smoke_ramdisk=1;disk_phys[15].pa=input.arena_pa;disk_registration_fail(-EACCES,1,0,0);
    reset();input.smoke_ramdisk=1;missing_disk_page=15;disk_registration_fail(-EACCES,1,0,0);
    reset();input.smoke_ramdisk=1;device_error=-ENOMEM;disk_registration_fail(-ENOMEM,1,0,0);
    reset();input.smoke_ramdisk=1;device_error=-EEXIST;disk_registration_fail(-EEXIST,1,0,0);
    reset();input.smoke_ramdisk=1;device_error=1;disk_registration_fail(-ENODEV,1,0,0);
    reset();input.smoke_ramdisk=1;fw_mode=FW_MISSING;disk_registration_fail(-ENOENT,1,1,0);
    reset();input.smoke_ramdisk=1;fw_mode=FW_NULL_HANDLE;disk_registration_fail(-ENOEXEC,1,1,0);
    reset();input.smoke_ramdisk=1;fw_mode=FW_NO_OUTPUT;disk_registration_fail(-ENOEXEC,1,1,0);
    reset();input.smoke_ramdisk=1;fw_mode=FW_POST_RELEASE_CORRUPTED;disk_registration_fail(-ENOEXEC,1,1,1);
    for(int m=FW_SHORT;m<=FW_WRONG_PATTERN;m++) {
        reset();input.smoke_ramdisk=1;fw_mode=m;disk_registration_fail(-ENOEXEC,1,1,1);
    }
    reset();register_valid();assert(!disk_live&&!fw_requests&&!info_logs);
    expect_reject(LINUX64_CALL_RAMDISK_SIZE,8,0); // descriptor state not READY yet
    descriptor_ready();disk_reply(LINUX64_CALL_RAMDISK_SIZE,8,0,false,0);
    disk_reply(LINUX64_CALL_RAMDISK_RW,0,512,false,-ENXIO);unregister_valid();
    reset();input.smoke_ramdisk=1;register_valid();assert(disk_live&&disk_allocs==1&&disk_lookups==16&&fw_requests==1&&fw_releases==1&&!fw_live&&!device_live&&device_registers==1&&device_unregisters==1&&info_logs==1);
    assert(kernel_tables_registration.state.smoke_disk==disk_pages);
    // Caller cannot change copied media policy after registration.
    input.smoke_ramdisk=0;descriptor_ready();disk_reply(LINUX64_CALL_RAMDISK_SIZE,8,0,true,0);
    disk_reply(LINUX64_CALL_RAMDISK_RW,511,512,true,0);expect_reject(LINUX64_CALL_RAMDISK_RW,511,512);
    disk_reply(LINUX64_CALL_RAMDISK_RW,65535,1,true,0);
    disk_reply(LINUX64_CALL_RAMDISK_RW,UINT64_MAX,512,true,-EINVAL);
    clear_reply();expect_reject(LINUX64_CALL_RAMDISK_RW,0,0);expect_reject(LINUX64_CALL_RAMDISK_RW,0,513);
    expect_reject(LINUX64_CALL_RAMDISK_SIZE,(unsigned long)(kc+RNG_OFFSET),0);
    for(unsigned int i=0;i<active_disk_bytes;i++)assert(disk_pages[i]==expected_disk(i));
    disk_reply(LINUX64_CALL_RAMDISK_RW,0,512,true,0);unregister_valid();
    assert(disk_allocs==1&&disk_frees==1&&fw_requests==1&&fw_releases==1);
    expect_reject(LINUX64_CALL_RAMDISK_SIZE,8,0);
    assert(xnu_hook_set_kernel_tables_verify(NULL,NULL)==0&&disk_frees==1&&wipes==1);
    // Distinct exact executable backing, genuine SHA256 via system crypto
    // oracle in this userspace fixture. FKI production invokes Linux sha256.
    reset();choose_exec();input.smoke_ramdisk=1;disk_registration_fail(-EINVAL,0,0,0);assert(!sha_calls);
    reset();choose_exec();input.smoke_exec_ramdisk=2;disk_registration_fail(-EINVAL,0,0,0);assert(!sha_calls);
    reset();choose_exec();registry_alloc_fail=true;disk_registration_fail(-ENOMEM,0,0,0);assert(!sha_calls&&!registry_allocs);
    reset();choose_exec();input.expected.pa[0]=registry_phys.pa;disk_registration_fail(-EACCES,0,0,0);assert(!sha_calls&&registry_allocs==1&&registry_frees==1);
    reset();choose_exec();input.kc_size=KC_BYTES;disk_registration_fail(-EINVAL,0,0,0);assert(!sha_calls&&!registry_allocs);
    reset();choose_exec();disk_alloc_fail=true;disk_registration_fail(-ENOMEM,0,0,0);assert(!sha_calls);
    reset();choose_exec();missing_disk_page=15;disk_registration_fail(-EACCES,1,0,0);assert(!sha_calls);
    reset();choose_exec();fw_mode=FW_MISSING;disk_registration_fail(-ENOENT,1,1,0);assert(!sha_calls);
    for(int m=FW_SHORT;m<=FW_WRONG_BUFFER;m++) {reset();choose_exec();fw_mode=m;disk_registration_fail(-ENOEXEC,1,1,1);assert(!sha_calls);}
    for(int m=FW_WRONG_MEDIUM;m<=FW_TAMPER_SIGNATURE;m++){reset();choose_exec();fw_mode=m;disk_registration_fail(-ENOEXEC,1,1,1);assert(sha_calls==1);}
    reset();choose_exec();fw_mode=FW_POST_RELEASE_CORRUPTED;disk_registration_fail(-ENOEXEC,1,1,1);assert(sha_calls==2);
    reset();input.smoke_ramdisk=1;fw_mode=FW_WRONG_MEDIUM;disk_registration_fail(-ENOEXEC,1,1,1);assert(!sha_calls);
    reset();choose_exec();register_valid();assert(sha_calls==2&&fetched_exec&&disk_live&&registry_live&&registry_allocs==1&&kernel_tables_registration.state.task_roots==(void*)task_registry_page&&disk_lookups==16&&fw_requests==1&&fw_releases==1&&!memcmp(disk_pages,exact_exec,active_disk_bytes));
    assert(!kernel_tables_registration.state.ledger->smoke_ramdisk&&kernel_tables_registration.state.ledger->smoke_exec_ramdisk==1);
    input.smoke_exec_ramdisk=0;input.smoke_ramdisk=1;descriptor_ready();disk_reply(LINUX64_CALL_RAMDISK_SIZE,8,0,true,0);
    for(unsigned int off=0;off<FKI_SMOKE_EXEC_BYTES;off+=512)disk_reply(LINUX64_CALL_RAMDISK_RW,off,512,true,0);
    // Exercise positively certified full-root canonical projection through
    // both actual entropy and disk dispatch, not just the root helper.
    register_full_fixture();uint64_t full=capture.cr3,kernel=kernel_tables_registration.state.tables_root;
    disk_reply(LINUX64_CALL_RAMDISK_RW,4096,512,true,0);assert(capture.cr3==full);
    clear_reply();assert(fixture_hook(LINUX64_CALL_RANDOM,32,0)==0&&capture.cr3==full);
    uint64_t full_token=((uint64_t)LINUX64_CALL_RANDOM<<32)|32;
    memcpy(expected+RNG_OFFSET,&full_token,8);for(unsigned int i=0;i<32;i++)expected[RNG_OFFSET+8+i]=sample(i);
    assert(!memcmp(expected,kc,sizeof(kc)));
    clear_reply();capture.cr3=full+PAGE_SIZE;expect_reject(LINUX64_CALL_RANDOM,8,0);
    expect_reject(LINUX64_CALL_RAMDISK_SIZE,8,0);capture.cr3=full;capture.cs=0x2b;
    expect_reject(LINUX64_CALL_RANDOM,8,0);capture.cs=8;
    capture.cr3=full+5*PAGE_SIZE;expect_reject(LINUX64_CALL_RAMDISK_SIZE,8,0);
    capture.cr3=kernel;assert(!xnu_tr_unregister(kernel_tables_registration.state.task_roots,kernel,kernel,full,full+PAGE_SIZE));
    capture.cr3=full;expect_reject(LINUX64_CALL_RAMDISK_SIZE,8,0);capture.cr3=kernel;
    disk_reply(LINUX64_CALL_RAMDISK_RW,UINT64_MAX,512,true,-EINVAL);assert(sha_calls==2&&!memcmp(disk_pages,exact_exec,active_disk_bytes));
    unregister_valid();assert(disk_frees==1&&sha_calls==2&&fw_requests==1&&fw_releases==1);
    /* Distinct 4MiB non-executable transport: old fixtures and registry
     * cannot be selected at once; every backing page must be private. */
    reset();input.smoke_storage_transport=2;disk_registration_fail(-EINVAL,0,0,0);
    reset();input.smoke_storage_transport=1;input.smoke_ramdisk=1;disk_registration_fail(-EINVAL,0,0,0);
    reset();input.smoke_storage_transport=1;input.smoke_exec_ramdisk=1;disk_registration_fail(-EINVAL,0,0,0);
    reset();input.smoke_storage_transport=1;disk_alloc_fail=true;disk_registration_fail(-ENOMEM,0,0,0);
    const unsigned int storage_pages[]={0,512,1023};
    for(unsigned int i=0;i<sizeof(storage_pages)/sizeof(storage_pages[0]);i++){
        const unsigned int k=storage_pages[i];
        reset();input.smoke_storage_transport=1;missing_disk_page=(int)k;disk_registration_fail(-EACCES,1,0,0);
        reset();input.smoke_storage_transport=1;input.expected.pa[0]=disk_phys[k].pa;disk_registration_fail(-EACCES,1,0,0);
        reset();input.smoke_storage_transport=1;disk_phys[k].pa=input.arena_pa;disk_registration_fail(-EACCES,1,0,0);
    }
    reset();input.smoke_storage_transport=1;fw_mode=FW_MISSING;disk_registration_fail(-ENOENT,1,1,0);
    for(int m=FW_SHORT;m<=FW_WRONG_BUFFER;m++){
        reset();input.smoke_storage_transport=1;fw_mode=m;disk_registration_fail(-ENOEXEC,1,1,1);assert(!sha_calls);
    }
    reset();input.smoke_storage_transport=1;fw_mode=FW_WRONG_MEDIUM;disk_registration_fail(-ENOEXEC,1,1,1);assert(sha_calls==1);
    if(storage_available){
        reset();input.smoke_storage_transport=1;fw_mode=FW_WRONG_PATTERN;disk_registration_fail(-ENOEXEC,1,1,1);assert(sha_calls==1);
        reset();input.smoke_storage_transport=1;fw_mode=FW_POST_RELEASE_CORRUPTED;disk_registration_fail(-ENOEXEC,1,1,1);assert(sha_calls==2);
        reset();input.smoke_storage_transport=1;register_valid();
        assert(fetched_storage&&!fetched_exec&&disk_live&&sha_calls==2&&disk_lookups==1024&&active_disk_bytes==sizeof(exact_storage)&&!registry_live&&!kernel_tables_registration.state.task_roots&&fw_requests==1&&fw_releases==1&&!memcmp(disk_pages,exact_storage,active_disk_bytes));
        input.smoke_storage_transport=0;input.smoke_exec_ramdisk=1; /* immutable copied policy */
        capture.cr3=KC_PA+5*PAGE_SIZE;expect_reject(LINUX64_CALL_RAMDISK_SIZE,8,0);
        expect_reject(LINUX64_CALL_RAMDISK_RW,0,512);
        descriptor_ready();disk_reply(LINUX64_CALL_RAMDISK_SIZE,8,0,true,0);
        disk_reply(LINUX64_CALL_RAMDISK_RW,65535,512,true,0);
        disk_reply(LINUX64_CALL_RAMDISK_RW,1049600,512,true,0);
        disk_reply(LINUX64_CALL_RAMDISK_RW,sizeof(exact_storage)-512,512,true,0);
        disk_reply(LINUX64_CALL_RAMDISK_RW,sizeof(exact_storage)-1,1,true,0);
        disk_reply(LINUX64_CALL_RAMDISK_RW,sizeof(exact_storage)-1,2,true,-EINVAL);
        disk_reply(LINUX64_CALL_RAMDISK_RW,UINT64_MAX,512,true,-EINVAL);
        assert(sha_calls==2&&!memcmp(disk_pages,exact_storage,active_disk_bytes));
        unregister_valid();assert(disk_allocs==1&&disk_frees==1&&fw_requests==1&&fw_releases==1&&!registry_allocs);
        puts("PASS: actual FKI 4 MiB storage transport registration, 1024 page ownership, exact pin/release recheck, bounded READY read-only dispatch");
    }
    /* Exact original FAT diagnostic must remain a separate READY-only
     * nonbootable medium; all 4096 backing pages individually checked. */
    reset();choose_fat();input.smoke_fat_diag=2;disk_registration_fail(-EINVAL,0,0,0);
    reset();choose_fat();input.smoke_ramdisk=1;disk_registration_fail(-EINVAL,0,0,0);
    reset();choose_fat();input.smoke_exec_ramdisk=1;disk_registration_fail(-EINVAL,0,0,0);
    reset();choose_fat();input.smoke_storage_transport=1;disk_registration_fail(-EINVAL,0,0,0);
    reset();choose_fat();input.desc.smoke_root=5*PAGE_SIZE;disk_registration_fail(-EINVAL,0,0,0);
    reset();choose_fat();disk_alloc_fail=true;disk_registration_fail(-ENOMEM,0,0,0);
    const unsigned int fat_pages[]={0,2048,4095};
    for(unsigned int i=0;i<sizeof(fat_pages)/sizeof(fat_pages[0]);i++) {
        const unsigned int k=fat_pages[i];
        reset();choose_fat();missing_disk_page=(int)k;disk_registration_fail(-EACCES,1,0,0);assert(disk_lookups==k+1);
        reset();choose_fat();input.expected.pa[0]=disk_phys[k].pa;disk_registration_fail(-EACCES,1,0,0);assert(disk_lookups==k+1);
        reset();choose_fat();disk_phys[k].pa=input.arena_pa;disk_registration_fail(-EACCES,1,0,0);assert(disk_lookups==k+1);
    }
    reset();choose_fat();fw_mode=FW_MISSING;disk_registration_fail(-ENOENT,1,1,0);
    reset();choose_fat();fw_mode=FW_NULL_HANDLE;disk_registration_fail(-ENOEXEC,1,1,0);
    reset();choose_fat();fw_mode=FW_NO_OUTPUT;disk_registration_fail(-ENOEXEC,1,1,0);
    for(int m=FW_SHORT;m<=FW_WRONG_BUFFER;m++) {
        reset();choose_fat();fw_mode=m;disk_registration_fail(-ENOEXEC,1,1,1);assert(!sha_calls);
    }
    reset();choose_fat();fw_mode=FW_WRONG_MEDIUM;disk_registration_fail(-ENOEXEC,1,1,1);assert(sha_calls==1);
    reset();choose_fat();fw_mode=FW_TAMPER_HEADER;disk_registration_fail(-ENOEXEC,1,1,1);assert(sha_calls==1);
    reset();choose_fat();fw_mode=FW_WRONG_PATTERN;disk_registration_fail(-ENOEXEC,1,1,1);assert(sha_calls==1);
    reset();choose_fat();fw_mode=FW_POST_RELEASE_CORRUPTED;disk_registration_fail(-ENOEXEC,1,1,1);assert(sha_calls==2);
    reset();choose_fat();register_valid();
    assert(fetched_fat&&!fetched_storage&&!fetched_exec&&disk_live&&sha_calls==2&&disk_lookups==4096&&active_disk_bytes==sizeof(exact_fat)&&!registry_live&&!kernel_tables_registration.state.task_roots&&fw_requests==1&&fw_releases==1&&!memcmp(disk_pages,exact_fat,active_disk_bytes));
    input.smoke_fat_diag=0;input.smoke_exec_ramdisk=1;input.desc.smoke_root=5*PAGE_SIZE; /* immutable copied policy */
    expect_reject(LINUX64_CALL_RAMDISK_SIZE,8,0);
    capture.cr3=KC_PA+5*PAGE_SIZE;expect_reject(LINUX64_CALL_RAMDISK_SIZE,8,0);
    expect_reject(LINUX64_CALL_RAMDISK_RW,0,512);
    capture.cr3=KC_PA+IMG_BYTES;kernel_tables_registration.state.tables_root=capture.cr3;
    kernel_tables_registration.state.desc_stage=XNU_DESC_STAGE_TABLES;
    expect_reject(LINUX64_CALL_RAMDISK_SIZE,8,0);
    expect_reject(LINUX64_CALL_RAMDISK_RW,0,512);
    descriptor_ready();disk_reply(LINUX64_CALL_RAMDISK_SIZE,8,0,true,0);
    const unsigned int fat_offsets[]={0,512,33280,65535,65536,66048,82432,4194303,4194304,sizeof(exact_fat)-512,sizeof(exact_fat)-1};
    for(unsigned int i=0;i<sizeof(fat_offsets)/sizeof(fat_offsets[0]);i++)
        disk_reply(LINUX64_CALL_RAMDISK_RW,fat_offsets[i],fat_offsets[i]==sizeof(exact_fat)-1?1:512,true,0);
    disk_reply(LINUX64_CALL_RAMDISK_RW,sizeof(exact_fat)-1,2,true,-EINVAL);
    disk_reply(LINUX64_CALL_RAMDISK_RW,sizeof(exact_fat),1,true,-EINVAL);
    disk_reply(LINUX64_CALL_RAMDISK_RW,UINT64_MAX,512,true,-EINVAL);
    clear_reply();expect_reject(LINUX64_CALL_RAMDISK_RW,0,513);
    assert(sha_calls==2&&!memcmp(disk_pages,exact_fat,active_disk_bytes));
    unregister_valid();assert(disk_allocs==1&&disk_frees==1&&fw_requests==1&&fw_releases==1&&!registry_allocs);
    puts("PASS: actual FKI 16 MiB FAT diagnostic registration, 4096 page ownership, exact pin/release recheck, bounded READY read-only dispatch");
    puts("PASS: actual FKI RNG/UTC/disk dispatch, private immutable ledger/sector and original executable backing, SHA256 gate and firmware rollback, quiescent full mailbox wipe");
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="xnu-reply-dispatch-") as temp:
    cfile = Path(temp) / "test.c"
    binary = Path(temp) / "test"
    cfile.write_text(source)
    original=Path(temp)/"original-macho.bin"
    original.write_bytes(runpy.run_path(str(root/"tests/make-smoke-exec.py"))["generate"]())
    subprocess.run([os.environ.get("CC", "cc"), "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-O2", "-fsanitize=undefined", "-I", str(root / "fki-ko"), str(cfile), "-o", str(binary),"-lcrypto"], check=True)
    fat=Path(temp)/"fat.bin"
    data=runpy.run_path(str(root/"tests/make-fat-transport.py"))["generate"]()
    assert len(data)==16777216 and hashlib.sha256(data).hexdigest()=="469bf2cdffcb80ab0bd9e5153776e082b10b55a362c32186f1eda3085dc6e2c1"
    fat.write_bytes(data);del data
    args=[str(binary),str(original),str(fat)]
    tools=("mke2fs","debugfs")
    if all(shutil.which(x) and "1.47.4 (" in subprocess.run([x,"-V"],capture_output=True,text=True,check=True).stderr for x in tools):
        storage=Path(temp)/"transport.bin"
        data=runpy.run_path(str(root/"tests/make-storage-transport.py"))["generate"]()
        assert len(data)==4194304 and hashlib.sha256(data).hexdigest()=="815bdc7685cd4abf1bf06a702e20cbcaab4c694588b83a5c2ebd0ad53038f2a2"
        storage.write_bytes(data);args.append(str(storage))
    else:
        print("SKIP transport positive fixture: e2fsprogs 1.47.4 required")
    subprocess.run(args, check=True)
