#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise actual host task-root/descriptor/reply dispatch with a guarded
anonymous owned arena and fake hardware snapshots. Uses the real existing
scratch bridge and image-mailbox walkers. No VM, module or privileged code.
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
registration = hook[reg_start:hook.index("} kernel_tables_registration __aligned(PAGE_SIZE);", reg_start)
                    + len("} kernel_tables_registration __aligned(PAGE_SIZE);")]
funcs = "\n".join(function(prefix) for prefix in (
    "static int fki_root_proof_pa(",
    "static const struct fki_x86_state *fki_bounded_capture(",
    "int fki_desc_check_guest(",
    "static long fki_task_pair(",
))
hook_start = hook.index("long xnu_hook_x86(")
guard_start = hook.index("\tuint64_t proof_pa;", hook_start)
guard_end = hook.index("\n\txnu_upcall_last", guard_start)
guard = hook[guard_start:guard_end]
assert guard_end < hook.index("hx(a1)", hook_start)
case_start = hook.index("\tcase LINUX64_CALL_USER_ENTER:", hook_start)
cases = hook[case_start:hook.index("\n\tcase LINUX64_CALL_CPU_START:", case_start)]
assert "hx(" not in funcs and "hx(" not in cases
source = r'''
#define main pure_task_root_test_main
#include "test-task-roots.c"
#undef main
#include <stdarg.h>
#include <stdbool.h>
#include "fki.h"
#include "guest_rng_verify.h"
#include "fki_disk_bounce.h"
#define PAGE_SIZE 4096UL
#define __aligned(x) __attribute__((aligned(x)))
#define READ_ONCE(x) (x)
#define smp_load_acquire(p) (*(p))
#define min_t(type,a,b) ((type)(a)<(type)(b)?(type)(a):(type)(b))
typedef uint64_t __le64;
static uint64_t cpu_to_le64(uint64_t v) { return v; }
''' + registration + r'''
static _Alignas(4096) unsigned char boot_pt[PAGE_SIZE];
static struct fki_x86_state actual;
static bool capture_valid;
static unsigned root_side_effects, desc_checks, n_user_enter, traces;
static char last_trace[192], last_info[192], last_error[192];
static const struct fki_x86_state *fki_desc_last_guest(void) {
    return capture_valid ? &actual : NULL;
}
static void pr_err(const char *fmt,...) {
    va_list ap;va_start(ap,fmt);vsnprintf(last_error,sizeof(last_error),fmt,ap);va_end(ap);
}
static void pr_info(const char *fmt,...) {
    va_list ap;va_start(ap,fmt);vsnprintf(last_info,sizeof(last_info),fmt,ap);va_end(ap);
}
void fki_trace_push(const char *s,unsigned long n) {
    assert(n<sizeof(last_trace));memcpy(last_trace,s,n);last_trace[n]=0;traces++;
}
static int real_kernel_proof(const struct xnu_kernel_tables_snapshot *l,unsigned long pa) {
    assert(l==kernel_tables_registration.state.ledger);
    return xnu_verify_boot_tables(l->kc_va,l->kc_pa,l->kc_size,l->tail_offset,
        actual.cr3,pa,&l->expected,NULL);
}
static int desc_mock(const struct xnu_kernel_tables_snapshot *l,
    struct fki_x86_state *state,uint64_t pa,unsigned int stage) {
    assert(l==kernel_tables_registration.state.ledger && stage==XNU_DESC_STAGE_READY);
    assert(pa==KERNEL_ROOT && state->cr3==KERNEL_ROOT && state->cs==8);
    desc_checks++;
    state->gdt_rw_base=0x1234;state->tss_access=0x89;
    /* A proof copy cannot overwrite the actual capture's other fields. */
    if(actual.cr3!=KERNEL_ROOT) {
        state->cr3=0xdead000;state->cs=0x23;state->fs_base=0x9999;
    }
    return 0;
}
''' + funcs + r'''
static long fixture_hook(unsigned long call,unsigned long a1,unsigned long a2) {
''' + guard + r'''
    /* Represents all original dispatcher side-effects after root proof:
     * telemetry, scalar logs, and especially legacy pointer translation. */
    root_side_effects++;
    switch(call) {
''' + cases + r'''
    case LINUX64_CALL_LOG_WORD: return 0;
    default: abort();
    }
}

#define MAILBOX_OFF (7*P)
#define MAILBOX_VA (0xffffff8000100000ULL+MAILBOX_OFF)
#define F FREE
#define U (FREE+P)
#define F2 (FREE+2*P)
#define U2 (FREE+3*P)

static unsigned char *mailbox(struct fixture *f) {
    return (unsigned char *)raw_page(f,KC_PA+MAILBOX_OFF);
}
static uint64_t *mailbox_leaf;
static void setup_dispatch(struct fixture *f) {
    setup(f);
    /* Add one exact known image mailbox leaf to the fixture's real scratch
     * tree, retaining its original explicit host-map aliases. */
    for(unsigned i=0;i<=f->scratch_count;i++)
        assert(mprotect(raw_page(f,SCRATCH+i*P),P,PROT_READ|PROT_WRITE)==0);
    mailbox_leaf=map4(f,MAILBOX_VA,KC_PA+MAILBOX_OFF);
    for(unsigned i=0;i<=f->scratch_count;i++)ro(raw_page(f,SCRATCH+i*P));
    (void)page(f,KC_PA+MAILBOX_OFF);
    f->l.desc=(struct xnu_descriptor_layout){
        .boot_pt_va=boot_pt,.boot_pt_pa=0x70000000ULL,.boot_pt_size=P,
        .image_base=0xffffff8000100000ULL,.image_size=DUMMY_IMAGE,
        .gdt=0,.tss=P,.early_idt=2*P,.idt=3*P,.ldt=4*P
    };
    f->l.rng_offset=MAILBOX_OFF; f->l.verify_rng=xnu_rng_verify_guest;
    f->l.verify_desc=desc_mock;
    memset(&kernel_tables_registration,0,sizeof(kernel_tables_registration));
    kernel_tables_registration.state.ledger=&f->l;
    kernel_tables_registration.state.task_roots=&f->r;
    kernel_tables_registration.state.verify=real_kernel_proof;
    actual=(struct fki_x86_state){.cr3=f->l.desc.boot_pt_pa,.cs=8};
    capture_valid=true;root_side_effects=desc_checks=n_user_enter=traces=0;
    memset(last_trace,0,sizeof(last_trace));memset(last_info,0,sizeof(last_info));
    memset(last_error,0,sizeof(last_error));
}
static void clear_mailbox(struct fixture *f) {
    memset(mailbox(f),0,P);
}
static void expect_pair_ack(struct fixture *f,unsigned long call,uint64_t a1,uint64_t a2) {
    uint64_t *r=(uint64_t *)mailbox(f);
    assert(r[0]==(((uint64_t)call<<32)|LINUX64_PMAP_PAIR_BYTES));
    assert(r[1]==a1&&r[2]==a2);
    for(unsigned i=LINUX64_REPLY_HEADER_SIZE+LINUX64_PMAP_PAIR_BYTES;i<P;i++)
        assert(mailbox(f)[i]==0);
}
static void deny_pair(struct fixture *f,unsigned long call,uint64_t a1,uint64_t a2) {
    struct xnu_task_root_registry before=f->r;
    unsigned char before_page[P];
    memcpy(before_page,mailbox(f),P);
    assert(fixture_hook(call,a1,a2)==1);
    assert(!memcmp(before_page,mailbox(f),P));
    assert(!memcmp(&before,&f->r,sizeof(before)));
}
static void deny_before_dispatch(struct fixture *f,uint64_t cr3,uint64_t cs) {
    unsigned before=root_side_effects;
    actual.cr3=cr3;actual.cs=cs;
    assert(fixture_hook(LINUX64_CALL_LOG_WORD,0,0)==1);
    assert(root_side_effects==before);
    assert(strstr(last_error,"captured root rejected"));
    (void)f;actual.cs=8;
}

int main(void) {
    assert(pure_task_root_test_main()==0);
    struct fixture f;
    setup_dispatch(&f);
    deny_pair(&f,LINUX64_CALL_PMAP_REGISTER,F,U); /* BOOT */
    actual.cr3=KERNEL_ROOT;
    assert(fixture_hook(LINUX64_CALL_KERNEL_TABLES,KERNEL_ROOT+P,0)==1);
    assert(!f.r.phase);
    assert(fixture_hook(LINUX64_CALL_KERNEL_TABLES,KERNEL_ROOT,1)==1);
    assert(!f.r.phase);
    assert(fixture_hook(LINUX64_CALL_KERNEL_TABLES,KERNEL_ROOT,0)==0);
    assert(f.r.phase==XNU_TR_PINNED);
    assert(kernel_tables_registration.state.desc_stage==XNU_DESC_STAGE_TABLES);
    assert(strstr(last_info,"task root registry pinned kernel=0x"));
    deny_pair(&f,LINUX64_CALL_PMAP_REGISTER,F,U); /* TABLES */
    assert(fixture_hook(LINUX64_CALL_DESC_READY,1,0)==0);
    assert(kernel_tables_registration.state.desc_stage==XNU_DESC_STAGE_READY);
    change(raw_page(&f,KERNEL_ROOT),XNU_TR_KEXT,(END-P)|7);
    make_pair(&f,F,U);make_pair(&f,F2,U2);

    /* A stale reply token or malformed first request must not mutate
     * registry state, including the first PINNED->READY phase. */
    ((uint64_t *)mailbox(&f))[0]=1;
    deny_pair(&f,LINUX64_CALL_PMAP_REGISTER,F,U);
    clear_mailbox(&f);
    deny_pair(&f,LINUX64_CALL_PMAP_REGISTER,KC_PA,U);
    deny_pair(&f,LINUX64_CALL_PMAP_UNREGISTER,F,U);
    assert(f.r.phase==XNU_TR_PINNED&&!f.r.count);
    deny_before_dispatch(&f,F,8);
    actual.cr3=KERNEL_ROOT;
    assert(fixture_hook(LINUX64_CALL_PMAP_REGISTER,F,U)==0);
    assert(f.r.phase==XNU_TR_READY&&f.r.count==1&&f.r.last_generation==1);
    expect_pair_ack(&f,LINUX64_CALL_PMAP_REGISTER,F,U);
    assert(strstr(last_info,"PMAP_REGISTER verified full="));
    assert(strstr(last_info,"generation=1"));
    deny_pair(&f,LINUX64_CALL_PMAP_REGISTER,F2,U2); /* stale token */
    clear_mailbox(&f);

    /* Captured full root accepted, proof-only canonical copy used by
     * existing validators, actual hardware resume root never overwritten. */
    actual.cr3=F; actual.fs_base=0x1111;
    struct fki_x86_state proof, saved_actual=actual;
    const struct fki_x86_state *bounded=fki_bounded_capture(&proof);
    assert(bounded==&proof&&proof.cr3==KERNEL_ROOT&&actual.cr3==F);
    assert(!memcmp(&actual,&saved_actual,sizeof(actual)));
    assert(fki_desc_check_guest(&actual)==0);
    assert(actual.cr3==F&&actual.cs==8&&actual.fs_base==0x1111);
    assert(actual.gdt_rw_base==0x1234&&actual.tss_access==0x89);
    struct xnu_task_root_cert old;
    assert(xnu_tr_certify(&f.r,F,&old)==0);
    assert(fixture_hook(LINUX64_CALL_LOG_WORD,0,0)==0);
    deny_pair(&f,LINUX64_CALL_PMAP_UNREGISTER,F,U); /* active/pending */
    deny_before_dispatch(&f,U,8); /* restricted root never host caller */
    deny_before_dispatch(&f,F2,8); /* unregistered */
    deny_before_dispatch(&f,F,0x2b); /* no CPL3 entry */
    actual.cr3=F;
    assert(fixture_hook(LINUX64_CALL_USER_ENTER,0x100001000ULL,0)==1&&!n_user_enter);

    /* Corruption of the copied full high topology or restricted upper
     * half is denied before dispatcher side effects. */
    uint64_t *fr=raw_page(&f,F), *ur=raw_page(&f,U);
    uint64_t full_bridge=fr[SLOT(STACK_VA)];
    change(fr,SLOT(STACK_VA),0);
    deny_before_dispatch(&f,F,8);
    assert(!fki_bounded_capture(&proof));
    change(fr,SLOT(STACK_VA),full_bridge);
    change(ur,SLOT(STACK_VA),full_bridge);
    deny_before_dispatch(&f,F,8);
    change(ur,SLOT(STACK_VA),0);
    change(fr,1,(FREE+0x100000)|7);
    deny_before_dispatch(&f,F,8); /* low pair mismatch */
    change(ur,1,(FREE+0x100000)|7);
    actual.cr3=F;
    assert(fixture_hook(LINUX64_CALL_LOG_WORD,0,0)==0);
    change(fr,1,0);change(ur,1,0);

    /* Actual canonical mailbox leaf verifier remains mandatory from a
     * dynamic root. Corrupt only that leaf: bridge cert still passes. */
    uint64_t orig=*mailbox_leaf;
    uint64_t *mt=(void *)((uintptr_t)mailbox_leaf&~(P-1));
    unsigned mi=(unsigned)(mailbox_leaf-mt);
    change(mt,mi,(KC_PA+MAILBOX_OFF+P)|3);
    assert(fki_bounded_capture(&proof)==&proof);
    deny_pair(&f,LINUX64_CALL_PMAP_REGISTER,F2,U2);
    change(mt,mi,orig);
    assert(fixture_hook(LINUX64_CALL_PMAP_REGISTER,F2,U2)==0);
    expect_pair_ack(&f,LINUX64_CALL_PMAP_REGISTER,F2,U2);
    assert(f.r.count==2);
    clear_mailbox(&f);

    actual.cr3=KERNEL_ROOT;
    deny_pair(&f,LINUX64_CALL_PMAP_UNREGISTER,F,U2);
    assert(fixture_hook(LINUX64_CALL_PMAP_UNREGISTER,F,U)==0);
    expect_pair_ack(&f,LINUX64_CALL_PMAP_UNREGISTER,F,U);
    assert(strstr(last_info,"PMAP_UNREGISTER verified full="));
    clear_mailbox(&f);
    deny_before_dispatch(&f,F,8);
    actual.cr3=KERNEL_ROOT;
    assert(fixture_hook(LINUX64_CALL_PMAP_REGISTER,F,U)==0);
    expect_pair_ack(&f,LINUX64_CALL_PMAP_REGISTER,F,U);
    assert(f.r.last_generation==3);
    BAD(xnu_tr_cert_still_current(&f.r,&old,F));
    clear_mailbox(&f);

    /* No task policy/no registry means the new operations fail. Preserve
     * canonical legacy call identity; no dynamic root acceptance. */
    kernel_tables_registration.state.task_roots=NULL;
    f.l.smoke_exec_ramdisk=0;
    deny_pair(&f,LINUX64_CALL_PMAP_REGISTER,F,U);
    deny_pair(&f,LINUX64_CALL_PMAP_UNREGISTER,F,U);
    deny_before_dispatch(&f,F,8);
    actual.cr3=KERNEL_ROOT;
    assert(fki_bounded_capture(&proof)==&actual);
    /* Storage transport must never opt into dynamic task roots or user
     * entry, including while its real canonical kernel root is valid. */
    f.l.smoke_storage_transport=1;
    deny_pair(&f,LINUX64_CALL_PMAP_REGISTER,F,U);
    deny_pair(&f,LINUX64_CALL_PMAP_UNREGISTER,F,U);
    assert(actual.cr3==KERNEL_ROOT);
    assert(fixture_hook(LINUX64_CALL_USER_ENTER,0x100001000ULL,0)==1&&!n_user_enter);
    assert(strstr(last_error,"prohibited for storage transport fixture"));
    kernel_tables_registration.state.task_roots=&f.r;
    deny_before_dispatch(&f,KERNEL_ROOT,8);
    kernel_tables_registration.state.task_roots=NULL;
    f.l.smoke_storage_transport=0;
    /* Both independent FAT-backed diagnostics must reject user entry, task
     * register/unregister and an alternate root, even with a valid kernel root. */
    unsigned int *diagnostics[]={&f.l.smoke_fat_diag,&f.l.smoke_macho_diag};
    for (unsigned int i=0;i<sizeof(diagnostics)/sizeof(diagnostics[0]);i++) {
        *diagnostics[i]=1;
        deny_pair(&f,LINUX64_CALL_PMAP_REGISTER,F,U);
        deny_pair(&f,LINUX64_CALL_PMAP_UNREGISTER,F,U);
        assert(actual.cr3==KERNEL_ROOT);
        assert(fixture_hook(LINUX64_CALL_USER_ENTER,0x100001000ULL,0)==1&&!n_user_enter);
        assert(strstr(last_error,"prohibited for FAT diagnostic fixture"));
        kernel_tables_registration.state.task_roots=&f.r;
        deny_before_dispatch(&f,KERNEL_ROOT,8);
        kernel_tables_registration.state.task_roots=NULL;
        f.l.desc.smoke_root=5*P;deny_before_dispatch(&f,KERNEL_ROOT,8);
        f.l.desc.smoke_root=0;
        *diagnostics[i]=0;
    }
    assert(fixture_hook(LINUX64_CALL_USER_ENTER,0x100001000ULL,0)==0&&n_user_enter==1);
    capture_valid=false;
    unsigned before=root_side_effects;
    assert(fixture_hook(LINUX64_CALL_LOG_WORD,0,0)==1);
    assert(root_side_effects==before);

    xnu_tr_reset_quiescent(&f.r);
    memset(&kernel_tables_registration,0,sizeof(kernel_tables_registration));
    close_fixture(&f);
    puts("PASS actual call210 pin / 844 readiness / 846-847 mailbox acks, root gating before dispatch and proof-only descriptor copy");
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="xnu-task-root-dispatch-") as temp:
    cfile = Path(temp) / "test.c"
    binary = Path(temp) / "test"
    cfile.write_text(source)
    subprocess.run([os.environ.get("CC", "cc"), "-std=gnu11", "-Wall", "-Wextra",
                    "-Werror", "-O2", "-fsanitize=undefined",
                    "-fno-sanitize-recover=all", "-I", str(root / "tests"),
                    "-I", str(root / "fki-ko"), "-I", str(root / "xnu-ko"),
                    str(cfile), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
