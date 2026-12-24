#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Exercise 0025's actual eligibility predicate and virtual-IF/fatal routing.
Model the unchanged native vm_fault, recovery table and trap-dispatch boundaries
with counters. No real PF, page-table mutation or VM; the actual commpage/PTE
transition is checked separately.
"""
import os
from pathlib import Path
import re
import subprocess
import tempfile

patch = (Path(__file__).resolve().parents[2] /
         "patches/0025-linux64-x86-owned-vm-protection-fault.patch")
lines = patch.read_text().splitlines()
new = "\n".join(line[1:] for line in lines if line.startswith(" ") or
                (line.startswith("+") and not line.startswith("+++")))


def grab(pat):
    m = re.search(pat, new, re.M | re.S)
    if m is None:
        raise SystemExit("Missing expected 0025 source: " + pat)
    return m.group()


eligible = grab(r"^static boolean_t\nlinux64_guest_write_fault\(.*?^\}")
fatal = grab(r"^static void __dead2\nlinux64_fatal_trap\(.*?^\}")
entry = grab(r"^\tif \(linux64_hook\) \{\n\t\t/\* The hardware interrupt gate.*?^\t\}")
restore = grab(r"^\tif \(linux64_hook\) \{\n\t\t/\* Restore the virtual flag itself.*?^\t\}\s+else \{.*?^\t\}")
fatal_pf = grab(r"^\t\tif \(linux64_hook && type == T_PAGE_FAULT\).*?^\t\t\}")
common_return = grab(r"^\tif \(linux64_hook\) \{\n\t\t/\* A recovery prologue.*?^\t\}")
users = re.findall(r"^\t\tif \(linux64_hook && \(type == T_PAGE_FAULT \|\| type == T_GENERAL_PROTECTION \|\|\n.*?linux64_fatal_trap\(TRUE,.*?^\t\t\}", new, re.M | re.S)
assert len(users) == 2
# The patch must not alter vm_fault/pmap permission changes or add host pointer
# upcalls. Its C helpers must diagnose using scalars in the fatal panic path.
assert not any(re.search(r"\b(vm_fault\s*\(|pmap_enter\s*\(|pmap_protect\s*\(|linux64_(kernel|user)_fault\s*\()", line) for line in lines if line.startswith("+") and not line.startswith("+++"))
assert all("struct linux64_x86_fault" not in line for line in lines if line.startswith("+") and not line.startswith("+++"))

preamble = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <setjmp.h>

#define __dead2 __attribute__((noreturn))
#define TRUE true
#define FALSE false
#define T_PAGE_FAULT 14
#define T_GENERAL_PROTECTION 13
#define T_INVALID_OPCODE 6
#define T_STACK_FAULT 12
#define T_NO_FPU 7
#define T_PF_PROT 1
#define T_PF_WRITE 2
#define T_PF_USER 4
#define T_PF_RSVD 8
#define T_PF_EXECUTE 16
#define EFL_IF 0x200
#define KERNEL64_CS 8
#define STARTUP_SUB_THREAD_CALL 30
#define STARTUP_SUB_EARLY_BOOT 40
#define KERN_SUCCESS 0
#define KERN_FAILURE 5
#define KERN_PROTECTION_FAILURE 2
#define VM_PROT_READ 1
#define VM_PROT_WRITE 2
#define VM_PROT_EXECUTE 4
#define VM_KERN_MEMORY_NONE 0
#define THREAD_UNINT 0
#define VM_MAX_USER_PAGE_ADDRESS 0x00007fffffffffffULL
#define VM_MIN 0xffffff8080000000ULL
#define VM_MAX 0xffffff80a0000000ULL
#define GUEST_CR3 0x11223000ULL
#define VALID_PPN 0x34567U

typedef bool boolean_t;
typedef uint32_t ppnum_t;
typedef int kern_return_t;
typedef uint64_t vm_offset_t;
typedef uint64_t user_addr_t;
typedef unsigned int vm_prot_t;
typedef struct pmap { uint64_t pm_cr3; } *pmap_t;
typedef struct vm_map { pmap_t pmap; uint64_t min,max; } *vm_map_t;
typedef struct thread { vm_map_t map; bool recover; } *thread_t;
#define THREAD_NULL ((thread_t)0)
typedef struct { uint64_t cr2; struct { uint64_t trapno,err,cs,rflags,rip,rsp; } isf; } x86_saved_state64_t;
typedef struct { uint32_t err,cr2,eip,uesp,efl; } x86_saved_state32_t;
typedef struct { bool cpu_running; void *cpu_int_state; thread_t cpu_active_thread; } cpu_data_t;
static unsigned long linux64_hook;
static unsigned int linux64_vint[1];
static unsigned int startup_phase, interrupt_level;
static struct pmap kp, wrong_pmap;
static struct vm_map km, um;
static struct thread th, other;
static cpu_data_t cpu;
static pmap_t kernel_pmap;
static vm_map_t kernel_map;
static uint64_t active_cr3;
static ppnum_t mapped_ppn;
static bool owned_page, native_if;
static unsigned int finds, validity_checks, masks, real_enables, vm_faults, recovery_calls, native_fatals, fp_traps;
static int vm_result;
static bool early_recovery, late_recovery;
static jmp_buf panic_env;
static bool expect_panic;
static char last_panic[512];
static _Noreturn void panic(const char *fmt,...) {
    va_list ap; va_start(ap,fmt); vsnprintf(last_panic,sizeof(last_panic),fmt,ap); va_end(ap);
    if(expect_panic) longjmp(panic_env,1);
    fprintf(stderr,"Unexpected panic: %s\n",last_panic); abort();
}
static unsigned int linux64_cpu_slot(void) { return 0; }
static int get_interrupt_level(void) { return (int)interrupt_level; }
static uint64_t get_cr3_base(void) { return active_cr3; }
static cpu_data_t *current_cpu_datap(void) { return &cpu; }
static pmap_t vm_map_pmap(vm_map_t m) { assert(m); return m->pmap; }
static uint64_t vm_map_min(vm_map_t m) { assert(m); return m->min; }
static uint64_t vm_map_max(vm_map_t m) { assert(m); return m->max; }
static ppnum_t pmap_find_phys_nofault(pmap_t m,uint64_t va) { assert(m==kernel_pmap && va>=VM_MIN && va<VM_MAX); finds++; return mapped_ppn; }
static bool pmap_valid_page(ppnum_t ppn) { assert(ppn==mapped_ppn && ppn!=0); validity_checks++; return owned_page && ppn==VALID_PPN; }
static bool ml_set_interrupts_enabled(bool enable) {
    if(linux64_hook) {
        /* Exception prologue/epilogue must never enable/poll through this
         * function; only direct software VIF writes restore the state. */
        assert(!enable); bool was=linux64_vint[0]!=0; linux64_vint[0]=0; masks++; return was;
    }
    bool was=native_if; native_if=enable; real_enables++; return was;
}
static kern_return_t vm_fault(vm_map_t map,uint64_t va,vm_prot_t prot,bool wired,int tag,int wait,void *arg,int unused) {
    assert(map==kernel_map && va==VM_MIN+0x1000 && prot==(VM_PROT_READ|VM_PROT_WRITE));
    assert(!wired && tag==VM_KERN_MEMORY_NONE && wait==THREAD_UNINT && !arg && !unused);
    assert(!linux64_hook || (linux64_vint[0] || startup_phase<STARTUP_SUB_EARLY_BOOT));
    vm_faults++; return vm_result;
}
"""
source = preamble + "\n" + eligible + "\n" + fatal + r"""
/* Exact new prologue/restore/fatal/return snippets stitched into the original
 * native flow's relevant VM and recovery boundaries. */
static void kernel_trap_model(x86_saved_state64_t *saved_state,thread_t thread,int trap_pl) {
    int type=(int)saved_state->isf.trapno;
    int code=(int)saved_state->isf.err;
    bool intr=(saved_state->isf.rflags&EFL_IF)!=0;
    kern_return_t fault_result=KERN_SUCCESS;
    vm_map_t map=kernel_map;
    user_addr_t vaddr=saved_state->cr2;
""" + entry + r"""
    /* DTrace/recovery can return before the ordinary interrupt restore. */
    if(early_recovery) { recovery_calls++; goto common_return; }
""" + restore + r"""
    switch(type) {
    case T_NO_FPU: fp_traps++; goto common_return;
    case T_PAGE_FAULT: {
        vm_prot_t prot=VM_PROT_READ;
        if(code&T_PF_WRITE) prot|=VM_PROT_WRITE;
        if(code&T_PF_EXECUTE) prot|=VM_PROT_EXECUTE;
        if(!intr && startup_phase>=STARTUP_SUB_EARLY_BOOT) { fault_result=KERN_FAILURE; break; }
        fault_result=vm_fault(map,vaddr,prot,FALSE,VM_KERN_MEMORY_NONE,THREAD_UNINT,NULL,0);
        if(fault_result==KERN_SUCCESS) goto common_return;
        if(late_recovery) { recovery_calls++; goto common_return; }
        break;
    }
    default: break;
    }
    {
""" + fatal_pf + r"""
        native_fatals++; return;
    }
common_return:
""" + common_return + r"""
    return;
}
static void user_trap64_model(x86_saved_state64_t *regs) {
    int type=(int)regs->isf.trapno;
""" + users[0] + r"""
    native_fatals++;
}
static void user_trap32_model(x86_saved_state32_t *regs,int type) {
""" + users[1] + r"""
    native_fatals++;
}
static x86_saved_state64_t state;
static void reset(void) {
    memset(&state,0,sizeof(state));
    state.cr2=VM_MIN+0x1000; state.isf.trapno=T_PAGE_FAULT; state.isf.err=3; state.isf.cs=KERNEL64_CS;
    state.isf.rflags=0x46; state.isf.rip=0xffffff8000123456ULL; state.isf.rsp=0xffffff8080008000ULL;
    kp.pm_cr3=GUEST_CR3; wrong_pmap.pm_cr3=0x22223000; kernel_pmap=&kp;
    km=(struct vm_map){&kp,VM_MIN,VM_MAX}; um=(struct vm_map){&wrong_pmap,0,VM_MAX_USER_PAGE_ADDRESS}; kernel_map=&km;
    th=(struct thread){&km,false}; other=(struct thread){&um,false};
    cpu=(cpu_data_t){true,NULL,&th}; active_cr3=GUEST_CR3;
    linux64_hook=1; linux64_vint[0]=1; startup_phase=STARTUP_SUB_EARLY_BOOT; interrupt_level=0;
    mapped_ppn=VALID_PPN; owned_page=true; native_if=false; vm_result=KERN_SUCCESS;
    finds=validity_checks=masks=real_enables=vm_faults=recovery_calls=native_fatals=fp_traps=0;
    early_recovery=late_recovery=expect_panic=false;
    memset(last_panic,0,sizeof(last_panic));
}
static void denied(thread_t t,int intr,int pl,unsigned int expected_find,unsigned int expected_valid) {
    uint64_t raw=state.isf.rflags;
    /* Eligibility itself is side-effect-free, aside from bounded lookup. */
    assert(!linux64_guest_write_fault(&state,t,intr,pl));
    assert(finds==expected_find && validity_checks==expected_valid && state.isf.rflags==raw && !vm_faults && linux64_vint[0]==1);
}
#define DENY(expr,text) do { expect_panic=true; if(setjmp(panic_env)==0) { expr; abort(); } expect_panic=false; assert(strstr(last_panic,text)); } while(0)

int main(void) {
    reset(); assert(linux64_guest_write_fault(&state,&th,true,0) && finds==1 && validity_checks==1);
    reset(); state.isf.trapno=T_GENERAL_PROTECTION; denied(&th,true,0,0,0);
    for(unsigned int err=0;err<128;err++) if(err!=3) { reset(); state.isf.err=err; denied(&th,true,0,0,0); }
    reset(); state.isf.err=(1ULL<<48)|3; denied(&th,true,0,0,0);
    reset(); state.isf.cs=0x10; denied(&th,true,0,0,0);
    reset(); state.isf.cs=0x2b; denied(&th,true,0,0,0);
    reset(); state.isf.rflags|=EFL_IF; denied(&th,true,0,0,0);
    reset(); startup_phase=STARTUP_SUB_THREAD_CALL-1; denied(&th,true,0,0,0);
    reset(); denied(&th,false,0,0,0);
    reset(); denied(&th,true,1,0,0);
    reset(); denied(&th,true,-1,0,0);
    reset(); interrupt_level=1; denied(&th,true,0,0,0);
    reset(); denied(NULL,true,0,0,0);
    reset(); kernel_map=NULL; denied(&th,true,0,0,0);
    reset(); th.map=&um; denied(&th,true,0,0,0);
    reset(); km.pmap=&wrong_pmap; denied(&th,true,0,0,0);
    reset(); state.cr2=VM_MIN-1; denied(&th,true,0,0,0);
    reset(); state.cr2=VM_MAX; denied(&th,true,0,0,0);
    reset(); state.cr2=0x7fff; denied(&th,true,0,0,0);
    reset(); active_cr3=GUEST_CR3+4096; denied(&th,true,0,0,0);
    reset(); cpu.cpu_running=false; denied(&th,true,0,0,0);
    reset(); cpu.cpu_active_thread=&other; denied(&th,true,0,0,0);
    reset(); cpu.cpu_int_state=&state; denied(&th,true,0,0,0);
    reset(); mapped_ppn=0; denied(&th,true,0,1,0);
    reset(); mapped_ppn=0xaaaa; denied(&th,true,0,1,1);
    reset(); owned_page=false; denied(&th,true,0,1,1);
    reset(); startup_phase=STARTUP_SUB_THREAD_CALL; assert(linux64_guest_write_fault(&state,&th,false,0));
    reset(); state.cr2=VM_MIN; assert(linux64_guest_write_fault(&state,&th,true,0));
    reset(); state.cr2=VM_MAX-1; assert(linux64_guest_write_fault(&state,&th,true,0));

    /* Actual hosted route reaches ordinary VM with virtual IF restored and
     * saved physical IF remains clear; no host upcall/synthetic PTE write. */
    reset(); kernel_trap_model(&state,&th,0); assert(vm_faults==1 && masks==1 && !native_fatals && !real_enables && linux64_vint[0]==1 && state.isf.rflags==0x46);
    reset(); startup_phase=STARTUP_SUB_THREAD_CALL; linux64_vint[0]=0; kernel_trap_model(&state,&th,0); assert(vm_faults==1 && masks==1 && linux64_vint[0]==0 && state.isf.rflags==0x46);
    reset(); early_recovery=true; kernel_trap_model(&state,&th,0); assert(!vm_faults && recovery_calls==1 && linux64_vint[0]==1);
    reset(); vm_result=KERN_PROTECTION_FAILURE; late_recovery=true; kernel_trap_model(&state,&th,0); assert(vm_faults==1 && recovery_calls==1 && linux64_vint[0]==1);
    reset(); vm_result=KERN_PROTECTION_FAILURE; DENY(kernel_trap_model(&state,&th,0),"unhandled kernel trap vector 14 error 0x3"); assert(vm_faults==1 && masks==2 && !linux64_vint[0] && strstr(last_panic,"vm_result 2") && strstr(last_panic,"cr2 0xffffff8080001000")); assert(state.isf.rflags==0x46);
    reset(); owned_page=false; DENY(kernel_trap_model(&state,&th,0),"vm_result 5"); assert(!vm_faults && masks==1 && !linux64_vint[0]);
    reset(); linux64_vint[0]=0; DENY(kernel_trap_model(&state,&th,0),"vector 14"); assert(!vm_faults && masks==1 && !linux64_vint[0]);
    reset(); state.isf.trapno=T_INVALID_OPCODE; DENY(kernel_trap_model(&state,&th,0),"vector 6"); assert(!vm_faults && !linux64_vint[0]);
    reset(); state.isf.trapno=T_STACK_FAULT; DENY(kernel_trap_model(&state,&th,0),"vector 12"); assert(!vm_faults && !linux64_vint[0]);
    reset(); state.isf.trapno=T_GENERAL_PROTECTION; DENY(kernel_trap_model(&state,&th,0),"vector 13"); assert(!vm_faults && !linux64_vint[0]);
    reset(); state.isf.trapno=T_NO_FPU; kernel_trap_model(&state,&th,0); assert(fp_traps==1 && linux64_vint[0]==1 && state.isf.rflags==0x46);

    /* User exceptions are explicitly terminal (real ring3 not ready), with
     * complete scalar frame data, not a pointer into a guest-only stack. */
    reset(); DENY(user_trap64_model(&state),"unhandled user trap vector 14 error 0x3"); assert(strstr(last_panic,"rip 0xffffff8000123456"));
    reset(); x86_saved_state32_t regs={7,0xdead,0x1234,0x8765,0x202}; DENY(user_trap32_model(&regs,T_PAGE_FAULT),"unhandled user trap vector 14 error 0x7"); assert(strstr(last_panic,"cr2 0xdead rip 0x1234 rsp 0x8765 rflags 0x202"));

    /* Native behavior unaffected by the hosted eligibility predicate. */
    reset(); linux64_hook=0; state.isf.rflags|=EFL_IF; owned_page=false; kernel_trap_model(&state,&th,0); assert(vm_faults==1 && real_enables==1 && native_if && !finds && !masks);
    reset(); linux64_hook=0; state.isf.rflags|=EFL_IF; vm_result=KERN_PROTECTION_FAILURE; kernel_trap_model(&state,&th,0); assert(vm_faults==1 && native_fatals==1 && !masks);
    reset(); linux64_hook=0; user_trap64_model(&state); user_trap32_model(&regs,T_PAGE_FAULT); assert(native_fatals==2 && !masks);
    puts("PASS: hosted guest-owned write-protection faults take native VM path; VIF independent of real IF; denied/fatal paths scalar-only");
    return 0;
}
"""

with tempfile.TemporaryDirectory(prefix="xnulinux-vm-fault-") as tmp:
    cfile = Path(tmp) / "test.c"
    executable = Path(tmp) / "test"
    cfile.write_text(source)
    subprocess.run([os.environ.get("CC", "cc"), "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-O2", "-fsanitize=undefined", str(cfile), "-o", str(executable)], check=True)
    subprocess.run([str(executable)], check=True)
