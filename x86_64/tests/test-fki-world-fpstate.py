#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the actual FKI FP-state orchestration and validators using a
synthetic register file, guarded host/guest allocations and mock hardware.
Also inspect the assembled MSR capture/reload instructions.
No privileged instructions, module loading, real IRQs, guest code or VM.
The assembly descriptor/CR3/GS switch itself is mocked at its C boundaries;
this tests orchestration and private-state ownership, not hardware correctness.
"""
import os
import re
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
mod = (root / "fki-ko/fki_x86_mod.c").read_text()


def function(prefix):
    start = mod.index(prefix)
    return mod[start:mod.index("\n}", start) + 2]


start = mod.index("union {\n    struct {\n        struct fki_x86_state host;")
end_marker = "} fki_desc_host_state __aligned(PAGE_SIZE);"
private_state = mod[start:mod.index(end_marker, start) + len(end_marker)]
functions = "\n".join(function(prefix) for prefix in (
    "const void *fki_desc_private_page(",
    "void fki_desc_private_reset(",
    "const struct fki_x86_state *fki_desc_last_guest(",
    "static bool x86_guest_controls_ok(",
    "unsigned long fki_x86_enter_prep(",
    "int fki_x86_leave_finish(",
))
# All privileged operations must be replaced at the C-call boundary, not
# silently hidden inside extracted code.
assert "asm volatile" not in functions

source = r'''
#define _GNU_SOURCE
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "fki_xstate_validate.h"
#include "fki_desc_prepare.h"
#define PAGE_SIZE 4096UL
#define __aligned(n) __attribute__((aligned(n)))
#define HOST_MASK (FKI_XSTATE_AVX_MASK | FKI_XSTATE_PKRU)
#define GUEST_MASK FKI_XSTATE_AVX_MASK
#define HOST_BYTES 840U
#define GUEST_BYTES 832U
#define HOST_CR0 (FKI_DESC_CR0_REQUIRED | FKI_XSTATE_CR0_TS)
#define HOST_CR4 FKI_XSTATE_CR4_OSXSAVE
#define IRQ_IF 0x200UL
''' + private_state + r'''
_Static_assert(sizeof(fki_desc_host_state.s) <= PAGE_SIZE,"private page");
_Static_assert(offsetof(typeof(fki_desc_host_state.s),host)==0,"private assembly host state");
struct guarded { unsigned char *reservation, *image; };
static struct guarded host, guest;
static struct fki_xstate_caps cpu_caps;
static struct fki_x86_state hw, expected_host, foreign, saved;
static unsigned char live_fp[PAGE_SIZE], expected_host_fp[PAGE_SIZE];
static unsigned long irq_flags, expected_cookie;
static unsigned preempt, errors, checks, tss_resets;
static bool host_descriptors, irq_masked, bad_guest_live, bad_guest_desc;
static char events[128];
static unsigned nevents;

static void event(char c) {
    assert(nevents+1<sizeof(events));events[nevents++]=c;events[nevents]=0;
}
static void events_are(const char *s) {
    if(strcmp(events,s))fprintf(stderr,"expected transition %s, actual %s\n",s,events);
    assert(!strcmp(events,s));nevents=0;events[0]=0;++checks;
}
static struct guarded guard_alloc(void) {
    void *p=mmap(NULL,3*PAGE_SIZE,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(p!=MAP_FAILED);struct guarded b={p,(unsigned char*)p+PAGE_SIZE};
    assert(!mprotect(b.image,PAGE_SIZE,PROT_READ|PROT_WRITE));return b;
}
static void guard_free(struct guarded b) {assert(!munmap(b.reservation,3*PAGE_SIZE));}
static void put_le(unsigned char *p, fki_u64 v,unsigned n) {
    for(unsigned i=0;i<n;i++)p[i]=(unsigned char)(v>>(i*8));
}
/* Genuine standard-layout header geometry; a synthetic SSE/AVX/PKRU data
 * pattern. It is never passed to a real XSAVE/XRSTOR instruction. */
static void make_fp(unsigned char *p,unsigned seed,fki_u64 mask) {
    memset(p,0,PAGE_SIZE);put_le(p,0x037f,2);put_le(p+24,0x1f80,4);
    put_le(p+28,0xffbf,4);put_le(p+512,mask,8);
    for(unsigned i=160;i<416;i++)p[i]=(unsigned char)(seed*19u+i*11u);
    for(unsigned i=576;i<832;i++)p[i]=(unsigned char)(seed*37u+i*7u);
    if(mask&FKI_XSTATE_PKRU)put_le(p+832,0x10203040u+seed,4);
}
static void make_caps(void) {
    memset(&cpu_caps,0,sizeof(cpu_caps));cpu_caps.max_basic_leaf=0xd;
    cpu_caps.leaf1_ecx=FKI_XSTATE_CPUID_XSAVE|FKI_XSTATE_CPUID_OSXSAVE;
    cpu_caps.supported_xcr0=HOST_MASK;cpu_caps.live_xcr0=HOST_MASK;
    cpu_caps.current_bytes=cpu_caps.max_bytes=HOST_BYTES;
    cpu_caps.cr0=HOST_CR0;cpu_caps.cr4=HOST_CR4;
    cpu_caps.component[2]=(struct fki_xstate_component){256,576,0,0};
    cpu_caps.component[9]=(struct fki_xstate_component){8,832,0,0};
}
/* Compare architectural scalar identity separately from the loader's
 * software fields (validated alias, XSAVE addresses and sizes). */
static void scalar_same(const struct fki_x86_state *a,const struct fki_x86_state *b) {
#define EQ(x) assert(a->x==b->x)
    EQ(cr3);EQ(cr0);EQ(cr4);EQ(xcr0);EQ(idt_base);EQ(idt_limit);
    EQ(gdt_base);EQ(gdt_limit);EQ(cs);EQ(ss);EQ(tr);EQ(ldtr);
    EQ(fs_base);EQ(gs_base);EQ(kernel_gs_base);EQ(ds);EQ(es);EQ(fs_sel);EQ(gs_sel);
    EQ(star);EQ(lstar);EQ(cstar);EQ(sfmask);EQ(sysenter_cs);EQ(sysenter_esp);EQ(sysenter_eip);
#undef EQ
}
static void verify_restored(void) {
    assert(host_descriptors);scalar_same(&hw,&expected_host);
    assert(!memcmp(live_fp,expected_host_fp,PAGE_SIZE));
}
static void host_interval(unsigned seed) {
    assert(!preempt&&!irq_masked);host_descriptors=true;
    hw=(struct fki_x86_state){.cr0=HOST_CR0,.cr4=HOST_CR4,.xcr0=HOST_MASK,
        .cr3=0x100000ULL+(fki_u64)seed*PAGE_SIZE,.cs=0x10,.ss=0x18,.tr=0x40,
        .gdt_base=0xfffffe0000000000ULL+(fki_u64)seed*PAGE_SIZE,.gdt_limit=127,
        .idt_base=0xfffffe0010000000ULL+(fki_u64)seed*PAGE_SIZE,.idt_limit=4095,
        .fs_base=0x42000000ULL+seed*0x1000ULL,
        .gs_base=0xffff888001000000ULL+seed*0x1000ULL,
        .kernel_gs_base=0x43000000ULL+seed*0x1000ULL,
        .star=0x0023001000000000ULL,.lstar=0xffffffff81000000ULL+seed*16,
        .cstar=0xffffffff82000000ULL+seed*16,.sfmask=0x300|(seed&3u),
        .sysenter_cs=0x10,.sysenter_esp=0xffff888008000000ULL+seed*0x1000ULL,
        .sysenter_eip=0xffffffff83000000ULL+seed*16};
    make_fp(live_fp,seed,HOST_MASK);expected_host=hw;memcpy(expected_host_fp,live_fp,PAGE_SIZE);
    irq_flags=expected_cookie=IRQ_IF|2UL|((seed&3u)<<6);
}
static void preempt_disable(void) {assert(!preempt&&!irq_masked&&host_descriptors);++preempt;event('D');}
static void preempt_enable(void) {assert(preempt==1&&!irq_masked&&irq_flags==expected_cookie);--preempt;event('d');}
static unsigned long mock_irq_save(void) {assert(preempt==1&&!irq_masked&&irq_flags==expected_cookie);irq_masked=true;irq_flags&=~IRQ_IF;event('I');return expected_cookie;}
#define local_irq_save(flags) ((flags)=mock_irq_save())
static void local_irq_restore(unsigned long flags) {
    assert(preempt==1&&irq_masked&&flags==expected_cookie);verify_restored();
    irq_flags=flags;irq_masked=false;event('i');
}
static void mock_tss_restored(bool invalid) {assert(!invalid&&preempt==1&&irq_masked);verify_restored();++tss_resets;event('T');}
#define this_cpu_write(field,value) mock_tss_restored(value)
void fki_x86_phase_set(unsigned long phase,unsigned long arg) {
    assert(!arg);switch(phase){case 2: event('2');break;case 4: event('4');break;
    case 30: event('L');break;case 32: event('E');break;default:abort();}
}
static void pr_err(const char *msg,int err) {assert(msg&&err<0&&!preempt&&!irq_masked);++errors;}
static void locked(void) {assert(preempt==1&&irq_masked);}
static void fki_x86_capture_state_asm(struct fki_x86_state *h) {
    locked();assert(host_descriptors&&h==&fki_desc_host_state.s.host);
    *h=hw;h->gdt_rw_base=h->tss_access=0;event('C');
}
/* Descriptor alias and physical backing ownership require the real Linux
 * kernel. Mock only their decision, and accept exactly these two separately
 * guarded, live allocations. Actual xstate layout validation is unmocked. */
static int x86_host_desc_prepare(struct fki_x86_state *h) {
    locked();assert(host_descriptors);scalar_same(h,&expected_host);
    h->gdt_rw_base=h->gdt_base+0x10000000ULL;h->tss_access=0x89;return 0;
}
static int fki_desc_buffers_private(const void *h,unsigned long hs,const void *g,unsigned long gs) {
    locked();return h==host.image&&g==guest.image&&hs==PAGE_SIZE&&gs==PAGE_SIZE;
}
static int fki_desc_check_guest(struct fki_x86_state *g) {
    locked();assert(host_descriptors&&g==&foreign);
    if(bad_guest_desc)return -EINVAL;
    if(!g->cr3||(g->cr3&(PAGE_SIZE-1))||g->cs!=8||g->ss!=0x10)return -EINVAL;
    g->gdt_rw_base=g->gdt_base;g->tss_access=0x89;return 0;
}
static int x86_xstate_caps_collect(struct fki_xstate_caps *c,struct fki_xstate_plan *p) {
    locked();assert(host_descriptors);*c=cpu_caps;c->cr0=hw.cr0;c->cr4=hw.cr4;
    c->live_xcr0=hw.xcr0;return fki_xstate_plan_build(c,p);
}
static int x86_xstate_live(const struct fki_xstate_caps *c,const struct fki_xstate_plan *p,struct fki_xstate_live *v,int is_guest) {
    locked();*v=(struct fki_xstate_live){.xcr0=hw.xcr0,.cr0=hw.cr0,.cr4=hw.cr4};
    int err=fki_xstate_mask_bytes(c,hw.xcr0,&v->current_bytes);if(err)return err;
    if(is_guest&&bad_guest_live)v->current_bytes--;
    return fki_xstate_runtime_check(c,p,v,is_guest);
}
static void x86_clear_ts(void) {locked();hw.cr0&=~FKI_XSTATE_CR0_TS;event('t');}
static void x86_write_cr0_raw(fki_u64 value) {locked();assert((value&FKI_DESC_CR0_REQUIRED)==FKI_DESC_CR0_REQUIRED);hw.cr0=value;event('w');}
static void x86_write_cr4_raw(fki_u64 value) {locked();assert(value==HOST_CR4);hw.cr4=value;event('v');}
static void x86_xsetbv0(fki_u64 mask) {locked();assert(mask==HOST_MASK||mask==GUEST_MASK);hw.xcr0=mask;event(mask==HOST_MASK?'h':'g');}
static void x86_xsave(void *b,fki_u64 mask) {
    locked();assert(host_descriptors&&!(hw.cr0&FKI_XSTATE_CR0_TS)&&mask==hw.xcr0);
    unsigned n=mask==HOST_MASK?HOST_BYTES:GUEST_BYTES;
    assert(mask==HOST_MASK?b==host.image:mask==GUEST_MASK&&b==guest.image);
    for(unsigned i=0;i<PAGE_SIZE;i++)assert(!((unsigned char*)b)[i]);
    memcpy(b,live_fp,n);event(mask==HOST_MASK?'S':'s');
}
static void x86_xrstor(const void *b,fki_u64 mask) {
    locked();assert(host_descriptors&&!(hw.cr0&FKI_XSTATE_CR0_TS)&&mask==hw.xcr0);
    assert(mask==HOST_MASK?b==host.image:mask==GUEST_MASK&&b==guest.image);
    unsigned n=mask==HOST_MASK?HOST_BYTES:GUEST_BYTES;
    memset(live_fp,0,PAGE_SIZE);memcpy(live_fp,b,n);event(mask==HOST_MASK?'R':'r');
}
''' + functions + r'''
static void reset(unsigned seed) {
    assert(!preempt&&!irq_masked);fki_desc_private_reset();assert(!fki_desc_last_guest());
    assert(fki_desc_private_page()==&fki_desc_host_state);
    for(unsigned i=0;i<PAGE_SIZE;i++)assert(!fki_desc_host_state.page[i]);
    nevents=errors=tss_resets=0;events[0]=0;bad_guest_live=bad_guest_desc=false;
    host_interval(seed);memset(host.image,0xa5,PAGE_SIZE);make_fp(guest.image,79,GUEST_MASK);
    saved=(struct fki_x86_state){.xsave_va=(uintptr_t)host.image,.xsave_size=PAGE_SIZE};
    foreign=(struct fki_x86_state){.cr3=0x200000ULL,.gdt_base=0xffffff8000100000ULL,
        .idt_base=0xffffff8000200000ULL,.gdt_limit=127,.idt_limit=4095,
        .cs=8,.ss=0x10,.tr=0x40,.xcr0=GUEST_MASK,.gs_base=0xffffff8000300000ULL,
        .fs_base=0x1234000ULL,.kernel_gs_base=0xffffff8000400000ULL,
        .xsave_va=(uintptr_t)guest.image,.xsave_size=PAGE_SIZE};
}
/* The assembly boundary is simulated only as scalar assignment. We do not
 * run a guest instruction. Preserve the FP/control state the real C code
 * has already set up, and observe a synthetic hardware capture on leave. */
static void guest_interval(unsigned seed) {
    locked();assert(host_descriptors&&hw.xcr0==GUEST_MASK&&hw.cr0==foreign.cr0&&hw.cr4==foreign.cr4);
    assert(!memcmp(live_fp,guest.image,PAGE_SIZE));
    hw=foreign;host_descriptors=false;
    hw.cr3=0x300000ULL+(fki_u64)seed*PAGE_SIZE;hw.gs_base=0xffffff8000500000ULL+seed*PAGE_SIZE;
    hw.fs_base=0x7654000ULL+seed*PAGE_SIZE;hw.kernel_gs_base=0xffffff8000600000ULL+seed*PAGE_SIZE;
    hw.star=0x001b000800000000ULL;
    hw.lstar=0xffffff8000200000ULL+seed*16;
    hw.cstar=0xffffff8000300000ULL+seed*16;
    hw.sfmask=0x44700|(seed&3u);
    hw.sysenter_cs=8;
    hw.sysenter_esp=0xffffff8000700000ULL+seed*PAGE_SIZE;
    hw.sysenter_eip=0xffffff8000400000ULL+seed*16;
    hw.cr0|=FKI_XSTATE_CR0_TS;make_fp(live_fp,seed,GUEST_MASK);
}
static struct fki_x86_state mock_leave_capture(void) {
    locked();assert(!host_descriptors);foreign=hw;
    struct fki_x86_state actual=foreign;
    /* Real assembly restores private Linux scalar owners first, while
     * CR0/CR4/XCR0 and FP state are owned by the forthcoming C finish. */
    hw=fki_desc_host_state.s.host;host_descriptors=true;
    hw.cr0=foreign.cr0;hw.cr4=foreign.cr4;hw.xcr0=foreign.xcr0;
    return actual;
}
static void expect_entry_ok(void) {
    struct fki_x86_state bridge_before=saved;
    assert(fki_x86_enter_prep(&foreign,&saved)==expected_cookie);
    bridge_before.cr3=expected_host.cr3;assert(!memcmp(&saved,&bridge_before,sizeof(saved)));
    assert(!memcmp(host.image,expected_host_fp,PAGE_SIZE));
    scalar_same(&fki_desc_host_state.s.host,&expected_host);
    events_are("DI2CtSgr4w");
}
static void expect_reject(const char *order) {
    assert(fki_x86_enter_prep(&foreign,&saved)==FKI_X86_ENTER_FAILED);
    assert(!preempt&&!irq_masked&&irq_flags==expected_cookie);verify_restored();
    events_are(order);assert(errors>0);
}
static void finish_valid(unsigned seed) {
    guest_interval(seed);struct fki_x86_state capture=mock_leave_capture();
    unsigned char guest_fp[PAGE_SIZE];memcpy(guest_fp,live_fp,PAGE_SIZE);
    /* A caller-visible shared saved object and return cookie do not choose
     * the private Linux restore buffer, flags or guest buffer on leave. */
    saved.cr3=1;saved.gs_base=1;
    saved.star=saved.lstar=saved.cstar=saved.sfmask=1;
    saved.sysenter_cs=saved.sysenter_esp=saved.sysenter_eip=1;
    saved.xsave_va=(uintptr_t)host.reservation;saved.xsave_size=1;
    foreign.xsave_va=(uintptr_t)guest.reservation;foreign.xsave_size=1;
    assert(!fki_x86_leave_finish(~expected_cookie,&saved,&foreign));
    events_are("LtswvhRwTidE");verify_restored();assert(!preempt&&!irq_masked);
    assert(!memcmp(guest.image,guest_fp,PAGE_SIZE));
    const struct fki_x86_state *g=fki_desc_last_guest();assert(g&&g!=&foreign);scalar_same(g,&capture);
    assert(g->xsave_va==(uintptr_t)guest.image&&g->xsave_size==PAGE_SIZE);
    assert(fki_desc_host_state.s.host_buffer==(uintptr_t)host.image&&fki_desc_host_state.s.guest_buffer==(uintptr_t)guest.image);
}
int main(void) {
    assert(sysconf(_SC_PAGESIZE)==PAGE_SIZE);host=guard_alloc();guest=guard_alloc();make_caps();
    reset(1);assert(fki_x86_enter_prep(NULL,&saved)==FKI_X86_ENTER_FAILED);
    assert(fki_x86_enter_prep(&foreign,NULL)==FKI_X86_ENTER_FAILED);events_are("");
    reset(2);saved.xsave_va=(uintptr_t)host.reservation;expect_reject("DI2Cid");
    reset(3);foreign.xsave_va=(uintptr_t)guest.reservation;expect_reject("DI2Cid");
    reset(4);foreign.xsave_va=(uintptr_t)host.image;expect_reject("DI2Cid");
    reset(5);foreign.xsave_size=PAGE_SIZE-1;expect_reject("DI2Cid");
    reset(6);bad_guest_desc=true;expect_reject("DI2Cid");
    reset(7);put_le(guest.image+512,HOST_MASK,8);expect_reject("DI2CtSwid");
    reset(8);guest.image[575]=1;expect_reject("DI2CtSwid");
    reset(9);put_le(guest.image+24,0x80000000u,4);expect_reject("DI2CtSwid");
    reset(10);bad_guest_live=true;expect_reject("DI2CtSghRwid");
    /* Distinct mask, register image and Linux scalar context every time.
     * The next entry consumes the prior private guest capture rather than
     * edited shared register fields, but refreshes the Linux snapshot. */
    reset(11);expect_entry_ok();finish_valid(91);
    for(unsigned i=12;i<16;i++) {
        struct fki_x86_state prev=*fki_desc_last_guest();host_interval(i);
        saved.xsave_va=(uintptr_t)host.image;saved.xsave_size=PAGE_SIZE;
        foreign.xsave_va=(uintptr_t)guest.image;foreign.xsave_size=PAGE_SIZE;
        foreign.cr3=1;foreign.gs_base=1;foreign.fs_base=1;foreign.xcr0=1;
        foreign.star=foreign.lstar=foreign.cstar=foreign.sfmask=1;
        foreign.sysenter_cs=foreign.sysenter_esp=foreign.sysenter_eip=1;
        expect_entry_ok();scalar_same(&foreign,&prev);finish_valid(i+90);
    }
    assert(tss_resets==5&&!errors);
    /* Changed shared buffer identity on re-entry is rejected before any
     * speculative save or load, including the unmapped guard pointer. */
    host_interval(16);saved.xsave_va=(uintptr_t)host.reservation;saved.xsave_size=PAGE_SIZE;
    foreign.xsave_va=(uintptr_t)guest.image;foreign.xsave_size=PAGE_SIZE;expect_reject("DI2Cid");
    /* Invalid captured controls or invalid volatile geometry: no guest
     * XSAVE; exact private Linux mask, FPU bytes, CRs and IRQ cookie still
     * restored. With no valid capture, no next guest entry is admitted. */
    for(unsigned mode=0;mode<2;mode++) {
        reset(17+mode);expect_entry_ok();guest_interval(101+mode);
        if(!mode)hw.cr4|=1ULL<<23;else bad_guest_live=true;
        (void)mock_leave_capture();unsigned char old_guest[PAGE_SIZE];memcpy(old_guest,guest.image,PAGE_SIZE);
        saved.xsave_va=(uintptr_t)host.reservation;foreign.xsave_va=(uintptr_t)guest.reservation;
        assert(fki_x86_leave_finish(~expected_cookie,&saved,&foreign)==-EOPNOTSUPP);
        events_are("LwvhRwTidE");verify_restored();assert(!memcmp(guest.image,old_guest,PAGE_SIZE));
        assert(!fki_desc_last_guest()&&!preempt&&!irq_masked&&tss_resets==1&&errors==1);
        host_interval(20+mode);saved.xsave_va=(uintptr_t)host.image;saved.xsave_size=PAGE_SIZE;
        foreign.xsave_va=(uintptr_t)guest.image;foreign.xsave_size=PAGE_SIZE;expect_reject("DI2Cid");
    }
    guard_free(guest);guard_free(host);
    printf("PASS: actual FKI FP orchestration, %u ordered normal/re-entry/rejected transitions; mock hardware only\n",checks);
    return 0;
}
'''

def check_assembled_syscall_state(work):
    assembly = root / "fki-ko" / "fki_x86_state.S"
    obj = work / "fki_x86_state.o"
    subprocess.run([os.environ.get("CC", "cc"), "-c", str(assembly), "-o", str(obj)], check=True)
    layout = assembly.with_name("fki_x86_layout.h").read_text()
    offsets = {name: int(offset) for name, offset in re.findall(
        r"^#define\s+(FS_\w+)\s+(\d+)$", layout, re.M)}
    registers = {
        0xC0000081: "FS_STAR",
        0xC0000082: "FS_LSTAR",
        0xC0000083: "FS_CSTAR",
        0xC0000084: "FS_SFMASK",
        0x174: "FS_SYSENTER_CS",
        0x175: "FS_SYSENTER_ESP",
        0x176: "FS_SYSENTER_EIP",
    }
    for symbol, opcode in (("fki_x86_capture_state_asm", "rdmsr"),
                           ("fki_x86_load_state_asm", "wrmsr")):
        disassembly = subprocess.check_output(
            [os.environ.get("OBJDUMP", "objdump"), "-d", "--no-show-raw-insn",
             f"--disassemble={symbol}", str(obj)],
            text=True,
            env={**os.environ, "LC_ALL": "C"},
        )
        instructions = [re.sub(r"\s+", "", inst) for inst in
                        re.findall(r"^\s*[0-9a-f]+:\s+([^\n]+)$", disassembly, re.M)]
        assert instructions, f"no instructions for {symbol}"
        for register, field in registers.items():
            offset = offsets[field]
            select = f"mov${register:#x},%ecx"
            assert instructions.count(select) == 1, (symbol, field, "MSR selection")
            if opcode == "rdmsr":
                expected = [select, opcode, f"mov%eax,{offset:#x}(%rdi)",
                            f"mov%edx,{offset + 4:#x}(%rdi)"]
            else:
                expected = [select, f"mov{offset:#x}(%rdi),%eax",
                            f"mov{offset + 4:#x}(%rdi),%edx", opcode]
            index = instructions.index(select)
            assert instructions[index:index + len(expected)] == expected, (symbol, field)
            if opcode == "wrmsr":
                last_gdt = max(i for i, inst in enumerate(instructions) if inst.startswith("lgdt"))
                first_idt = next(i for i, inst in enumerate(instructions) if inst.startswith("lidt"))
                assert last_gdt < index and index + len(expected) <= first_idt, (symbol, field)
    print("PASS: assembled FKI saves and reloads all seven syscall/SYSENTER MSRs in their ABI slots")


with tempfile.TemporaryDirectory(prefix="xnu-world-fpstate-") as temp:
    check_assembled_syscall_state(Path(temp))
    cfile = Path(temp) / "test.c"
    binary = Path(temp) / "test"
    cfile.write_text(source)
    subprocess.run([os.environ.get("CC", "cc"), "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
                    "-fsanitize=undefined", "-I", str(root / "fki-ko"), str(cfile), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
