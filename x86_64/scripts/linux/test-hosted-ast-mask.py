#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Exercise the actual 0041 canonical AST mask sequence in a tiny host fixture.

Only the privileged CLI instruction is replaced with an observable mock.
Use the upstream x86_64 CCALL macros and the actual 0023 hosted disable branch;
no guest, privileged instructions, kernel or user image are executed.
"""
import argparse
import hashlib
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("xnu_source", type=Path)
args = parser.parse_args()
source = args.xnu_source.resolve()
patch = root / "patches/0041-linux64-x86-native-ast-interrupt-mask.patch"
contents = patch.read_bytes()
assert hashlib.sha256(contents).hexdigest() == "ddab2a0f02a6339fc4bf77a3c78afce277d43d3dcfe731dee10042f8e31b9d4e"
lines = contents.decode().splitlines(keepends=True)
assert lines[0].strip() == "--- a/osfmk/x86_64/idt64.s"
assert lines[1].strip() == "+++ b/osfmk/x86_64/idt64.s"
assert len([line for line in lines if line.startswith("@@")]) == 1
assert not any(line.startswith("-") for line in lines[3:])
old = "".join(line[1:] for line in lines[3:] if line.startswith(" "))
new = "".join(line[1:] for line in lines[3:] if line.startswith((" ", "+")))
original = (source / "osfmk/x86_64/idt64.s").read_text()
assert original.count(old) == 1, "Not the genuine native AST boundary"
assert old == "\tjmp\tEXT(return_to_user)\n2:\n\n\txorq\t%rbp, %rbp\t\t/* clear framepointer */\n\tCCALL(ast_taken_user)\t\t/* handle all ASTs (enables interrupts, may return via continuation) */\n\n"

def instructions(text):
    return re.sub(r"/\*.*?\*/", "", text, flags=re.S).split("2:\n", 1)[1]

native = instructions(old)
hosted = instructions(new)
# Check only the explicit mask branch was inserted, with no saved-state
# memory write, return instruction, raw interrupt-enable, other entry jump,
# or user-frame modification. Execute every non-privileged operation below.
assert [line.strip() for line in hosted.splitlines() if line.strip()] == [
    "cmpq\t$0, EXT(linux64_hook)(%rip)", "je\tL_ast_irq_state_ready", "cli",
    "xorq\t%rbp, %rbp", "CCALL1(ml_set_interrupts_enabled, $0)",
    "L_ast_irq_state_ready:", "xorq\t%rbp, %rbp", "CCALL(ast_taken_user)",
]
assert hosted.count("\tcli\n") == 1
hosted = hosted.replace(
    "\tcli\n",
    "\t/* CLI mock: observe physical mask, never execute a privileged instruction */\n"
    "\tmovl $0, raw_if(%rip)\n\tincl cli_calls(%rip)\n",
)

# Extract the exact hosted FALSE path of ml_set_interrupts_enabled from 0023,
# rather than reimplementing its APIC-keyed virtual mask logic. The remainder
# of the kernel function cannot execute in this fixture.
irq_patch = (root / "patches/0023-linux64-x86-cooperative-interrupts.patch")
if not irq_patch.is_file():
    irq_patch, = (root / "patches").glob("0023-*.patch")
irq_text = irq_patch.read_text()
disable = re.search(
    r"(?m)^( \t\tunsigned int slot = linux64_cpu_slot\(\);\n"
    r" \t\tboolean_t was = linux64_vint\[slot\] \? TRUE : FALSE;\n)"
    r".*?(^\+\t\tif \(!enable\) \{\n\+\t\t\tlinux64_vint\[slot\] = 0;\n"
    r"\+\t\t\treturn was;\n\+\t\t\})",
    irq_text,
    re.S | re.M,
)
assert disable, "Missing genuine hosted disable branch"
disable_code = "\n".join(line[1:] for line in
    (disable.group(1) + disable.group(2)).splitlines())

asm_head = r"""
#define __NO_UNDERSCORES__ 1
#include <i386/asm.h>
.text

/* Test-only caller preserving the host C ABI, with both possible initial
 * 8-byte stack alignments. R15 models the native saved ISS pointer. The actual
 * AST boundary itself is copied verbatim except the instrumented CLI above. */
.macro before
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    movq %rdi,%r15
    movl %esi,%ebx
    andl $8,%ebx
    subq %rbx,%rsp
    movq %rsp,%r14
    movq %rsp,pre_rsp(%rip)
    movl $0x13572468,%r13d
    movl $0x12345678,%ebp
.endm
.macro after
    movq %rsp,post_rsp(%rip)
    movq %rbp,post_rbp(%rip)
    movq %r15,post_iss(%rip)
    movq %r13,post_r13(%rip)
    movq %rbx,post_rbx(%rip)
    movq %r14,%rsp
    addq %rbx,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret
.endm
.globl test_original
test_original:
    before
"""
asm_mid = r"""
    after
.globl test_patched
test_patched:
    before
"""
asm_tail = r"""
    after

/* Capture real ABI-entry RSP/RBP/R15 before the C compiler's prologue.
 * Tail-jump into the test callbacks so the genuine CCALL returns normally. */
.globl ml_set_interrupts_enabled
ml_set_interrupts_enabled:
    movq %rsp,%rax
    andl $15,%eax
    movl %eax,mask_alignment(%rip)
    movq %rbp,mask_rbp(%rip)
    movq %r15,mask_iss(%rip)
    jmp mask_callback

.globl ast_taken_user
ast_taken_user:
    movq %rsp,%rax
    andl $15,%eax
    movl %eax,ast_alignment(%rip)
    movq %rbp,ast_rbp(%rip)
    movq %r15,ast_iss(%rip)
    jmp ast_callback
.section .note.GNU-stack,"",@progbits
"""
c_head = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

extern void test_original(const void *, unsigned);
extern void test_patched(const void *, unsigned);

typedef int boolean_t;
#define FALSE 0
#define TRUE 1
uint64_t linux64_hook;
unsigned raw_if, cli_calls;
unsigned mask_alignment, ast_alignment;
uintptr_t mask_iss, ast_iss, mask_rbp, ast_rbp;
uintptr_t pre_rsp, post_rsp, post_rbp, post_iss, post_r13, post_rbx;
static unsigned linux64_vint[256], slot;
static unsigned mask_calls, ast_calls, trace, expected_old;
static unsigned linux64_cpu_slot(void) { return slot; }
boolean_t mask_callback(boolean_t enable) {
    assert(linux64_hook && !raw_if && cli_calls == 1 && !trace);
    assert(enable == FALSE && mask_alignment == 8 && !mask_rbp);
    assert(linux64_vint[slot] == expected_old);
    ++mask_calls;
    trace = 1;
"""
c_tail = r"""
    /* The actual FALSE branch above must return before polling/enabling. */
    assert(0);
    return TRUE;
}

void ast_callback(void) {
    assert(!raw_if && ast_alignment == 8 && !ast_rbp);
    assert(ast_iss != 0 && ast_iss == post_r15_expected);
    if (linux64_hook) {
        assert(trace == 1 && mask_calls == 1 && cli_calls == 1);
        assert(mask_iss == ast_iss && !linux64_vint[slot]);
        /* Model the existing AST routine enabling VIF before return.
         * A repeated native AST dispatch must mask it again. */
        linux64_vint[slot] = 1;
    } else {
        assert(!trace && !mask_calls && !cli_calls);
    }
    ++ast_calls;
    trace = 2;
}

static void run(void (*fn)(const void *,unsigned), const void *iss,
    uint64_t hook, unsigned apic, unsigned vif, unsigned incoming_if, unsigned off) {
    linux64_hook = hook;
    slot = apic;
    expected_old = vif;
    for (unsigned i=0; i<256; ++i) linux64_vint[i] = 0x100u+i;
    linux64_vint[slot] = vif;
    raw_if = incoming_if;
    cli_calls = mask_calls = ast_calls = trace = 0;
    mask_alignment = ast_alignment = 0;
    mask_rbp = ast_rbp = ~0ULL;
    mask_iss = ast_iss = pre_rsp = post_rsp = post_iss = 0;
    post_r15_expected = (uintptr_t)iss;
    fn(iss,off);
    assert(ast_calls == 1 && trace == 2);
    assert(pre_rsp == post_rsp && (pre_rsp & 15) == (8u-off));
    assert(!post_rbp && post_iss == (uintptr_t)iss);
    assert(post_r13 == 0x13572468 && post_rbx == off);
    assert(linux64_vint[slot] == (hook ? 1u : vif));
    for (unsigned i=0; i<256; ++i) {
        if(i != slot) assert(linux64_vint[i] == 0x100u+i);
    }
    if (!hook) {
        assert(!mask_iss && !mask_calls && !cli_calls);
    } else {
        assert(mask_calls == 1 && cli_calls == 1);
    }
}
int main(void) {
    long pagesz = sysconf(_SC_PAGESIZE);
    assert(pagesz > 0);
    size_t n = (size_t)pagesz;
    unsigned char *iss = mmap(NULL,n,PROT_READ|PROT_WRITE,
        MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(iss != MAP_FAILED);
    memset(iss,0x5a,n);
    assert(!mprotect(iss,n,PROT_READ)); /* no saved-state mutation permitted */
    for (unsigned off=0; off<=8; off+=8) {
        for (unsigned v=0; v<=1; ++v) {
            /* The actual original branch and patched native path obey all
             * identical call-stack, register and no-mask assertions. */
            run(test_original,iss,0,0,v,0,off);
            run(test_patched,iss,0,0,v,0,off);
            for (unsigned apic=0; apic<256; apic+=127) {
                run(test_patched,iss,1,apic,v,0,off);
                /* Explicit CLI remains first, even if an earlier physical
                 * mask is absent in this synthetic (not live) model. */
                run(test_patched,iss,0x100000000ULL,apic,v,1,off);
                /* AST enabled VIF in previous invocation, so an identical
                 * repeated dispatch must mask the actual slot again. */
                assert(linux64_vint[apic] == 1);
                run(test_patched,iss,1,apic,linux64_vint[apic],0,off);
            }
            run(test_patched,iss,1,255,v,0,off);
        }
    }
    for (size_t i=0;i<n;++i) assert(iss[i] == 0x5a);
    assert(!munmap(iss,n));
    puts("PASS: actual 0041 native AST branch, hosted CLI/API mask order, APIC slot, repeated AST, aligned ABI and immutable saved state");
    return 0;
}
"""
# The synthetic callback's expected pointer is not part of kernel code.
c_head = c_head.replace("static unsigned mask_calls,", "static uintptr_t post_r15_expected;\nstatic unsigned mask_calls,")
with tempfile.TemporaryDirectory(prefix="xnu-hosted-ast-mask.") as td:
    work = Path(td)
    (work / "boundary.S").write_text(asm_head + native + asm_mid + hosted + asm_tail)
    (work / "test.c").write_text(c_head + disable_code + "\n" + c_tail)
    exe = work / "test"
    cmd = shlex.split(os.environ.get("CC", "cc")) + [
        "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-I", str(source / "osfmk"),
        str(work / "boundary.S"), str(work / "test.c"), "-o", str(exe),
    ]
    subprocess.run(cmd, check=True)
    subprocess.run([exe], check=True)
