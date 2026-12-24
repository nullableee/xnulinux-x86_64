#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Tiny extracted-source test of 0024 cache-ownership gates.

Supply a staged XNU checkout. Copy only mtrr.c to a temporary directory
and obtain both original and patched versions. Execute each actual
mutation guard up to its first native operation, replacing the native
continuation with a marker. Compile all of the actual pat_init body, using
CPUID/PAT-read/interrupt and mutation mocks. No physical MSR or cache
control operation is executed.
"""
import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
patch = root / "patches/0024-linux64-x86-host-cache-ownership.patch"
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("xnu_source", type=Path)
args = parser.parse_args()
i386 = args.xnu_source / "osfmk/i386"


def function(text, prefix):
    start = text.index(prefix)
    return text[start:text.index("\n}", start) + 2]


def guard(text, prefix, boundary, continuation):
    body = function(text, prefix)
    return body[:body.index(boundary)] + continuation + "\n}"


def extracted(text):
    return "\n".join((
        guard(text, "void\nmtrr_init(", "\t/* use a lock",
              "\t++native_init;"),
        guard(text, "static void\nmtrr_update_action(", "\tcr0 = get_cr0();",
              "\tif (cache_control_type == CACHE_CONTROL_PAT) ++pat_actions;\n"
              "\telse ++mtrr_actions;"),
        guard(text, "kern_return_t\nmtrr_update_all_cpus(", "\tMTRR_LOCK();",
              "\t++native_all; return KERN_SUCCESS;"),
        guard(text, "kern_return_t\nmtrr_update_cpu(", "\tMTRR_LOCK();",
              "\t++native_cpu; return KERN_SUCCESS;"),
        guard(text, "kern_return_t\nmtrr_range_add(", "\t/* check memory type",
              "\t++native_add; return KERN_SUCCESS;"),
        guard(text, "kern_return_t\nmtrr_range_remove(", "\tMTRR_LOCK();",
              "\t++native_remove; return KERN_SUCCESS;"),
        function(text, "void\npat_init("),
    ))


# Use real XNU architectural constants, not mock encodings.
mt = (i386 / "mtrr.h").read_text()
mtrr_types = re.search(r"enum \{\n\s*MTRR_TYPE_UNCACHEABLE\b.*?\n};", mt, re.S)
if not mtrr_types:
    raise SystemExit("Missing MTRR type enum")
defines = []
for path, names in (
    (i386 / "cpuid.h", ("CPUID_FEATURE_MTRR", "CPUID_FEATURE_PAT")),
    (i386 / "proc_reg.h", ("MSR_IA32_CR_PAT",)),
    (args.xnu_source / "osfmk/mach/kern_return.h",
        ("KERN_SUCCESS", "KERN_NO_SPACE", "KERN_FAILURE", "KERN_NOT_SUPPORTED")),
):
    source = path.read_text()
    for name in names:
        define = re.search(r"^#define " + name + r"\s+[^\n]+$", source, re.M)
        if not define:
            raise SystemExit("Missing XNU constant: " + name)
        defines.append(define.group())

prologue = r'''
#include <assert.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define _Bit(n) (1ULL << (n))
#define TRUE 1
#define FALSE 0
#define DBG(...) ((void)0)
#define CACHE_CONTROL_MTRR NULL
#define CACHE_CONTROL_PAT ((void *)1)
typedef int boolean_t;
typedef int kern_return_t;
typedef uint64_t addr64_t;
typedef struct mtrr_var_range mtrr_var_range_t;

static int linux64_hook;
static boolean_t mtrr_initialized;
static uint64_t features, pat_value;
static boolean_t irq_state = TRUE;
static unsigned cpuid_reads, pat_reads, irq_calls;
static unsigned native_init, native_all, native_cpu, native_add, native_remove;
static unsigned pat_actions, mtrr_actions;
static const char *expected_panic;
static jmp_buf panic_env;
'''

mocks = r'''
#if TEST_HOSTED
static _Noreturn void panic(const char *msg) {
    if (expected_panic && strstr(msg, expected_panic)) longjmp(panic_env, 1);
    fprintf(stderr, "Unexpected panic: %s\n", msg);
    abort();
}
#endif
static uint64_t cpuid_features(void) { ++cpuid_reads; return features; }
static uint64_t rdmsr64(unsigned msr) {
    /* The only permitted hosted physical operation here is a read of
     * the real PAT after CPUID established its presence. */
    assert(msr == MSR_IA32_CR_PAT && (features & CPUID_FEATURE_PAT));
    ++pat_reads;
    return pat_value;
}
static boolean_t ml_set_interrupts_enabled(boolean_t enable) {
    assert(!linux64_hook);
    boolean_t old = irq_state;
    irq_state = enable;
    ++irq_calls;
    return old;
}
'''

tests = r'''
static void clear_counts(void) {
    native_init = native_all = native_cpu = native_add = native_remove = 0;
    pat_actions = mtrr_actions = cpuid_reads = pat_reads = irq_calls = 0;
    irq_state = TRUE;
}
static void check_mutators(int expected) {
    assert(mtrr_update_cpu() == expected);
    assert(mtrr_update_all_cpus() == expected);
    assert(mtrr_range_add(0x100000, 4096, MTRR_TYPE_WRITEBACK) == expected);
    assert(mtrr_range_remove(0x100000, 4096, MTRR_TYPE_WRITECOMBINE) == expected);
}

#if TEST_HOSTED
static void no_native(void) {
    assert(!native_init && !native_all && !native_cpu && !native_add && !native_remove);
    assert(!pat_actions && !mtrr_actions && !irq_calls && irq_state);
}
static void rejected_action(void *type) {
    expected_panic = "LINUX64: physical PAT/MTRR update is not supported";
    if (setjmp(panic_env) == 0) {
        mtrr_update_action(type);
        abort();
    }
    expected_panic = NULL;
}
static void rejected_pat(void) {
    expected_panic = "LINUX64: host PAT index zero is not write-back";
    if (setjmp(panic_env) == 0) { pat_init(); abort(); }
    expected_panic = NULL;
}
static void test_hosted(void) {
    linux64_hook = 1;
    clear_counts();
    features = CPUID_FEATURE_MTRR | CPUID_FEATURE_PAT;
    mtrr_initialized = FALSE;
    mtrr_init();
    assert(!mtrr_initialized && !cpuid_reads);
    check_mutators(KERN_NOT_SUPPORTED);
    /* Even a stale initialized flag may not bypass the hosted gate. */
    mtrr_initialized = TRUE;
    mtrr_init();
    check_mutators(KERN_NOT_SUPPORTED);
    assert(mtrr_initialized);
    rejected_action(CACHE_CONTROL_MTRR);
    rejected_action(CACHE_CONTROL_PAT);
    assert(!cpuid_reads && !pat_reads);
    no_native();

    features = CPUID_FEATURE_MTRR;
    pat_init(); /* CPUID without PAT must never read MSR_IA32_CR_PAT. */
    assert(cpuid_reads == 1 && pat_reads == 0);
    features |= CPUID_FEATURE_PAT;
    /* PAT0 actual WB, PA6 arbitrary: hosted never changes another index. */
    pat_value = UINT64_C(0x0007010600070106);
    pat_init();
    pat_value = UINT64_C(0xff00000000000006);
    pat_init();
    assert(cpuid_reads == 3 && pat_reads == 2);
    no_native();

    /* Require the full byte to be the genuine WB encoding. A reserved
     * high bit combined with low WB bits is not valid WB. */
    for (unsigned index0 = 0; index0 < 256; ++index0) {
        if (index0 == MTRR_TYPE_WRITEBACK) continue;
        pat_value = UINT64_C(0x0007010600070100) | index0;
        rejected_pat();
        no_native();
    }
    assert(cpuid_reads == 258 && pat_reads == 257);
    puts("PASS: hosted cache guards reject all mutators; only CPUID-gated actual PAT0 WB accepted (all 255 other bytes rejected)");
}
#endif

static void test_native(void) {
    linux64_hook = 0;
    clear_counts();
    features = CPUID_FEATURE_MTRR | CPUID_FEATURE_PAT;
    mtrr_initialized = FALSE;
    mtrr_init();
    assert(native_init == 1 && cpuid_reads == 1);
    mtrr_initialized = TRUE;
    mtrr_init();
    assert(native_init == 1 && cpuid_reads == 1);
    check_mutators(KERN_SUCCESS);
    assert(native_all == 1 && native_cpu == 1 && native_add == 1 && native_remove == 1);
    mtrr_initialized = FALSE;
    check_mutators(KERN_NOT_SUPPORTED);
    assert(native_all == 1 && native_cpu == 1 && native_add == 1 && native_remove == 1);
    features = 0;
    mtrr_init();
    assert(native_init == 1 && cpuid_reads == 2);
    pat_init();
    assert(cpuid_reads == 3 && !pat_reads && !irq_calls);
    features = CPUID_FEATURE_PAT;
    pat_value = UINT64_C(1) << 48; /* PA6 already WC; native skips action */
    pat_init();
    assert(pat_reads == 1 && irq_calls == 2 && !pat_actions && irq_state);
    pat_value = 0; /* PA6 not WC, native requests its update */
    pat_init();
    assert(pat_reads == 2 && irq_calls == 4 && pat_actions == 1 && irq_state);
    mtrr_update_action(CACHE_CONTROL_MTRR);
    assert(mtrr_actions == 1);
    printf("NATIVE: cpuid=%u pat_read=%u irq=%u pat_action=%u mtrr_action=%u init=%u all=%u cpu=%u add=%u remove=%u\n",
           cpuid_reads, pat_reads, irq_calls, pat_actions, mtrr_actions,
           native_init, native_all, native_cpu, native_add, native_remove);
}

int main(void) {
#if TEST_HOSTED
    test_hosted();
#endif
    test_native();
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="xnu-host-cache-ownership.") as td:
    work = Path(td)
    copy = work / "osfmk/i386/mtrr.c"
    copy.parent.mkdir(parents=True)
    copy.write_text((i386 / "mtrr.c").read_text())
    check = subprocess.run(["git", "apply", "--no-index", "--check", str(patch)],
                           cwd=work, capture_output=True)
    if check.returncode:
        # The user's staged tree may already include 0024. Reverse only
        # inside scratch, to compare the original native guard paths.
        subprocess.run(["git", "apply", "--no-index", "--reverse", str(patch)],
                       cwd=work, check=True)
    original = copy.read_text()
    subprocess.run(["git", "apply", "--no-index", str(patch)], cwd=work, check=True)
    patched = copy.read_text()
    compare = []
    for hosted, text in enumerate((original, patched)):
        probe = work / f"probe_{hosted}.c"
        exe = work / f"probe_{hosted}"
        probe.write_text(prologue + "\n".join(defines) + "\n" + mtrr_types.group() +
                         "\n" + mocks + extracted(text) + "\n" + tests)
        subprocess.run(
            shlex.split(os.environ.get("CC", "cc")) + [
                "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-variable", "-Wno-unused-parameter",
                "-fsanitize=undefined", "-fno-sanitize-recover=all",
                f"-DTEST_HOSTED={hosted}", str(probe), "-o", str(exe),
            ], check=True,
        )
        output = subprocess.check_output([str(exe)], text=True)
        print(output, end="")
        compare.append(next(line for line in output.splitlines() if line.startswith("NATIVE:")))
    assert compare[0] == compare[1], "Covered native cache guards/PAT continuation differ"
    print("PASS: original/patched native cache guard and PAT continuation match")
