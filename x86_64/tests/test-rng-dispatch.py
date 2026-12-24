#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Compile actual FKI bounded reply dispatch, entropy/clock callbacks and
registration/teardown with mocked Linux task/physical-page services. No VM,
real entropy, privileged instructions or guest-pointer access.
"""
import os
from pathlib import Path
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
    "int xnu_hook_set_kernel_tables_verify(",
    "static int fki_fill_random(",
    "static int fki_fill_wallclock(",
    "static long fki_bounded_reply(",
))
start = hook.index("\tcase LINUX64_CALL_RANDOM:", hook.index("long xnu_hook_x86("))
cases = hook[start:hook.index("\tcase LINUX64_CALL_CONSOLE_WRITE:", start)]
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

typedef uint64_t __le64;
struct timespec64 { int64_t tv_sec; long tv_nsec; };
struct page { uint64_t pa; };
static uint64_t cpu_to_le64(uint64_t x) { return x; } /* x86_64 fixture */
static _Alignas(4096) unsigned char kc[KC_BYTES], copy_page[PAGE_SIZE], desc_page[PAGE_SIZE];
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
static bool is_vmalloc_or_module_addr(void *va) { return va==&kernel_tables_registration || va==copy_page; }
static bool virt_addr_valid(void *va) { return va==desc_page; }
static struct page *vmalloc_to_page(void *va) {
    if(va==&kernel_tables_registration) return &reg_phys;
    if(va==copy_page && copy_live) return &copy_phys;
    return NULL;
}
static struct page *virt_to_page(void *va) { assert(va==desc_page); return &desc_phys; }
static uint64_t page_to_phys(struct page *p) { assert(p); return p->pa; }
static void *vzalloc(size_t n) {
    assert(!copy_live && n<=PAGE_SIZE);
    if(alloc_fail) return NULL;
    copy_live=true; copies++; memset(copy_page,0,sizeof(copy_page)); return copy_page;
}
static void vfree(void *p) { if(!p) return; assert(copy_live && p==copy_page); copy_live=false; frees++; }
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
    assert(p==(const void *)copy_page && copy_live && s==&capture && pa==0 && stage==XNU_DESC_STAGE_BOOT);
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
    assert(!copy_live && !kernel_tables_registration.state.verify && !kernel_tables_registration.state.ledger);
    memset(kc,0xa5,sizeof(kc)); memset(kc+RNG_OFFSET,0,PAGE_SIZE);
    memset(&input,0,sizeof(input)); memset(&capture,0,sizeof(capture));
    input.kc_va=kc; input.kc_pa=KC_PA; input.kc_size=KC_BYTES; input.tail_offset=IMG_BYTES;
    input.arena_pa=0x10000000ULL; input.arena_size=128ULL<<20;
    input.expected.count=1; input.expected.va[0]=0xffffffffc1000000ULL; input.expected.pa[0]=0x40000000ULL;
    input.desc.image_base=0xffffff8000100000ULL; input.desc.image_size=IMG_BYTES;
    input.desc.gdt=0; input.desc.tss=PAGE_SIZE; input.desc.early_idt=2*PAGE_SIZE;
    input.desc.idt=3*PAGE_SIZE; input.desc.ldt=4*PAGE_SIZE; input.desc.smoke_root=5*PAGE_SIZE;
    input.desc.boot_pt_pa=BOOT_PA;
    input.rng_offset=RNG_OFFSET; input.verify_desc=desc_verify; input.verify_rng=rng_verify;
    capture.cr3=BOOT_PA; capture_valid=false;
    alloc_fail=false; entropy_ready=true; entropy_seed=117; mapping_error=0;
    clock_value=(struct timespec64){1798131234,987654321};
    copies=frees=resets=wipes=traces=errors=entropy_calls=clock_calls=verifies=0;
    memset(last_trace,0,sizeof(last_trace)); memset(last_error,0,sizeof(last_error));
    memcpy(expected,kc,sizeof(kc));
}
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
    assert(!copy_live && copies==frees && wipes==1 && resets==2);
    assert(!memcmp(kc,expected,sizeof(kc)));
    assert(!kernel_tables_registration.state.verify && !kernel_tables_registration.state.ledger);
    expect_mailbox_zero();
}
int main(void) {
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
    puts("PASS: actual FKI RNG/UTC status and entropy gate, private immutable ledger, failure rollback, quiescent full mailbox wipe");
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="xnu-reply-dispatch-") as temp:
    cfile = Path(temp) / "test.c"
    binary = Path(temp) / "test"
    cfile.write_text(source)
    subprocess.run([os.environ.get("CC", "cc"), "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-O2", "-fsanitize=undefined", "-I", str(root / "fki-ko"), str(cfile), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
