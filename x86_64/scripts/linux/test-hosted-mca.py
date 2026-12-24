#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Compile the complete original and patch-0016 MCA source against mocks.

Supply an unpatched XNU 12377.121.6 checkout or its original source tarball.
Only machine_check.c/.h are copied into a temporary directory, and only their
includes are replaced by test dependencies. Neither binary executes privileged
instructions. Both run the same native qualification/initialization/save/dump
tests; the patched binary also exhaustively exercises hosted entry points.
"""
import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess
import tarfile
import tempfile


patch = (
    Path(__file__).resolve().parents[2]
    / "patches/0016-linux64-x86-hosted-mca-ownership.patch"
)
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("xnu_source", type=Path, help="original XNU checkout or .tar.gz")
args = parser.parse_args()
files = ("osfmk/i386/machine_check.c", "osfmk/i386/machine_check.h")
if args.xnu_source.is_dir():
    originals = {name: (args.xnu_source / name).read_text() for name in files}
else:
    originals = {}
    with tarfile.open(args.xnu_source, "r:*") as archive:
        for member in archive:
            for name in files:
                if member.name.endswith("/" + name) or member.name == name:
                    if not member.isfile():
                        raise SystemExit("Expected an ordinary XNU source file")
                    with archive.extractfile(member) as content:
                        originals[name] = content.read().decode()
            if len(originals) == len(files):
                break
    if len(originals) != len(files):
        raise SystemExit("Missing machine_check.c/.h in XNU source archive")

# The original Apple source is read from the user's existing source tree;
# this test does not distribute it, or fabricate an imitation MCA policy.
def no_includes(source):
    return re.sub(r"^#include .*\n", "", source, flags=re.M)


prologue = r'''
#include <assert.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define KERNEL_PRIVATE 1
#define DEVELOPMENT 1
#define DEBUG 1
#define FALSE 0
#define TRUE 1
#define CPUID_FEATURE_MCE (UINT64_C(1) << 7)
#define CPUID_FEATURE_MCA (UINT64_C(1) << 14)
#define CPUID_MODEL_HASWELL 0x3c
#define CPUID_MODEL_HASWELL_ULT 0x45
#define CPUID_MODEL_CRYSTALWELL 0x46
#define CR4_MCE 0x40
#define ZALIGN_PTR 0
#define VM_KERN_MEMORY_CPU 0
#define LCK_GRP_NULL NULL
#define decl_simple_lock_data(storage, var) storage unsigned int var

typedef int boolean_t;
typedef size_t vm_size_t;
typedef struct { struct mca_state *cpu_mca_state; unsigned cpu_number; } cpu_data_t;
typedef struct {
    uint64_t cpuid_features;
    uint32_t cpuid_family, cpuid_model, cpuid_stepping, cpuid_microcode_version;
    uint32_t cpuid_signature;
    const char *cpuid_brand_string;
} i386_cpu_info_t;

static int linux64_hook;
static i386_cpu_info_t info = {
    CPUID_FEATURE_MCE | CPUID_FEATURE_MCA, 6, CPUID_MODEL_HASWELL, 2, 0,
    0, "test CPU only"
};
static cpu_data_t boot_cpu;
static struct { struct mca_state *mca_state; } package;
#define x86_package() (&package)
static const unsigned boot_cpu_id = 0, real_ncpus = 1;
static const uint64_t LockTimeOut = 100;
static unsigned cpuid_reads, msr_reads, cr4_reads, cr4_writes, lock_inits;
static unsigned lock_acquires, lock_releases, allocs, injections, logs;
static unsigned int msr_writes;
static struct { unsigned reg; uint64_t val; } writes[32];
static uint64_t cr4 = 0x200;
static uint64_t now;
static const char *expected_panic;
static jmp_buf panic_env;
'''

mocks = r'''
/* Never permit hosted hardware discovery, physical MSR or CR4 access,
 * MCA lock use, allocation or LAPIC machine-check injection. These
 * hooks make violations deterministic rather than touching the real CPU. */
static _Noreturn void panic(const char *msg) {
    if (expected_panic && strstr(msg, expected_panic)) longjmp(panic_env, 1);
    fprintf(stderr, "Unexpected panic: %s\n", msg);
    abort();
}
static i386_cpu_info_t *cpuid_info(void) {
    assert(!linux64_hook); ++cpuid_reads; return &info;
}
static uint64_t rdmsr64(unsigned reg) {
    assert(!linux64_hook);
    ++msr_reads;
    if (reg == IA32_MCG_CAP) return 3 | (1 << 8) | (1 << 10);
    if (reg == IA32_MCG_STATUS) return 1;
    if (reg == IA32_MCi_STATUS(0))
        return (UINT64_C(1) << 63) | (UINT64_C(1) << 58) | (UINT64_C(1) << 59);
    return 0;
}
static void wrmsr64(unsigned reg, uint64_t val) {
    assert(!linux64_hook && msr_writes < sizeof(writes)/sizeof(writes[0]));
    writes[msr_writes].reg = reg; writes[msr_writes++].val = val;
}
static uint64_t get_cr4(void) {
    assert(!linux64_hook); ++cr4_reads; return cr4;
}
static void set_cr4(uint64_t value) {
    assert(!linux64_hook); ++cr4_writes; cr4 = value;
}
static void simple_lock_init(unsigned *lock, int mode) {
    assert(!linux64_hook && mode == 0); ++lock_inits; *lock = 1;
}
static void simple_lock(unsigned *lock, void *group) {
    assert(!linux64_hook && *lock == 1 && group == NULL); ++lock_acquires; *lock = 2;
}
static void simple_unlock(unsigned *lock) {
    assert(!linux64_hook && *lock == 2); ++lock_releases; *lock = 1;
}
static void *zalloc_permanent_tag(size_t size, int align, int tag) {
    assert(!linux64_hook && align == ZALIGN_PTR && tag == VM_KERN_MEMORY_CPU);
    ++allocs; return calloc(1, size);
}
static cpu_data_t *cpu_datap(unsigned int id) {
    assert(id == 0); return &boot_cpu;
}
static cpu_data_t *current_cpu_datap(void) { return &boot_cpu; }
static int ml_get_interrupts_enabled(void) { return 0; }
static int get_preemption_level(void) { return 1; }
static uint64_t mach_absolute_time(void) { assert(!linux64_hook); return ++now; }
static void cpu_pause(void) { assert(!"Unexpected MCA dump wait"); }
static void paniclog_append_noflush(const char *format, ...) {
    assert(format != NULL); ++logs;
}
void lapic_trigger_MC(void) {
    assert(!linux64_hook); ++injections;
}
'''

tests = r'''
static void check_unowned(void) {
    assert(!mca_initialized && !mca_MCE_present && !mca_MCA_present &&
           !mca_cmci_present && !mca_control_MSR_present);
    assert(mca_family == 0 && mca_error_bank_count == 0 && ia32_mcg_cap.u64 == 0);
    assert(mca_lock == 0 && cpuid_reads == 0 && msr_reads == 0 && msr_writes == 0);
    assert(cr4 == 0x200 && !cr4_reads && !cr4_writes);
    assert(!lock_inits && !lock_acquires && !lock_releases && !allocs && !injections);
}

#if TEST_HOSTED
static void test_hosted(void) {
    /* Haswell pre-C0 advertises both features. Native would panic here,
     * but hosted must never qualify or program the shared hardware. */
    linux64_hook = 1;
    assert(mca_is_cmci_present() == FALSE);
    mca_cpu_init();
    mca_cpu_init();
    mca_cpu_alloc(&boot_cpu);
    assert(boot_cpu.cpu_mca_state == NULL);
    mca_dump();
    assert(mca_dump_state == CLEAR);

    /* A save notification or a stale non-null snapshot cannot make
     * hosted code start reading the physical error MSRs. */
    mca_state_t snapshot = {0};
    boot_cpu.cpu_mca_state = &snapshot;
    mca_dump_state = DUMPING;
    mca_check_save();
    mca_save_state(&snapshot);
    mca_dump();
    assert(!snapshot.mca_is_saved && !snapshot.mca_is_valid);
    assert(!snapshot.mca_mcg_ctl && !snapshot.mca_mcg_status.u64);
    assert(mca_dump_state == DUMPING);
    mca_dump_state = CLEAR;
    boot_cpu.cpu_mca_state = NULL;

    /* Debug-requested machine check must not touch the real LAPIC.
     * An explicit not-supported panic is required; pretending to
     * raise a physical #MC is not. */
    expected_panic = "LINUX64: native machine-check injection is not supported";
    if (setjmp(panic_env) == 0) {
        mca_exception_panic();
        abort();
    }
    expected_panic = NULL;
    check_unowned();
    linux64_hook = 0;
    puts("PASS: hosted MCA entry points are unowned and perform no native hardware operations");
}
#endif

static void expect_native_rejection(void) {
    if (setjmp(panic_env) == 0) {
        mca_cpu_init();
        abort();
    }
    assert(!mca_initialized && !msr_reads && !msr_writes && !cr4_writes && !lock_inits);
}

static void test_native(void) {
    static const unsigned models[] = {
        CPUID_MODEL_HASWELL, CPUID_MODEL_HASWELL_ULT, CPUID_MODEL_CRYSTALWELL
    };
    expected_panic = "Haswell pre-C0 steppings are not supported";
    for (unsigned i = 0; i < sizeof(models)/sizeof(models[0]); ++i) {
        info.cpuid_model = models[i];
        info.cpuid_stepping = i == 0 ? 2 : 0;
        expect_native_rejection();
    }
    expected_panic = NULL;
    assert(cpuid_reads == 12);

    info.cpuid_model = CPUID_MODEL_HASWELL;
    info.cpuid_stepping = 3;
    mca_cpu_init();
    assert(mca_initialized && mca_MCE_present && mca_MCA_present &&
           mca_control_MSR_present && mca_is_cmci_present());
    assert(mca_family == 6 && mca_error_bank_count == 3 && lock_inits == 1);
    assert(msr_reads == 1 && msr_writes == 6 && cpuid_reads == 16);
    assert(writes[0].reg == IA32_MCG_CTL && writes[0].val == IA32_MCG_CTL_ENABLE);
    for (unsigned i = 1; i < 3; ++i)
        assert(writes[i].reg == IA32_MCi_CTL(i) && writes[i].val == UINT64_MAX);
    for (unsigned i = 0; i < 3; ++i)
        assert(writes[3+i].reg == IA32_MCi_STATUS(i) && writes[3+i].val == 0);
    assert(cr4_reads == 1 && cr4_writes == 1 && cr4 == (0x200 | CR4_MCE));

    /* Native reinitialization of this CPU programs the same bank set;
     * does not rediscover global capabilities. */
    mca_cpu_init();
    assert(msr_reads == 1 && msr_writes == 12 && cpuid_reads == 16 && lock_inits == 1);
    assert(cr4_reads == 2 && cr4_writes == 2);
    for (unsigned i = 0; i < 6; ++i)
        assert(writes[i].reg == writes[6+i].reg && writes[i].val == writes[6+i].val);

    mca_cpu_alloc(&boot_cpu);
    assert(allocs == 1 && boot_cpu.cpu_mca_state);
    mca_dump();
    assert(mca_dump_state == DUMPED && lock_acquires == 1 && lock_releases == 1);
    assert(boot_cpu.cpu_mca_state->mca_is_saved && boot_cpu.cpu_mca_state->mca_is_valid);
    assert(logs > 0 && msr_reads > 1);
    mca_exception_panic();
    assert(injections == 1);
    printf("NATIVE: cpuid=%u msr_read=%u msr_write=%u cr4_write=%u init=%u alloc=%u dump=%u injection=%u\n",
           cpuid_reads, msr_reads, msr_writes, cr4_writes, lock_inits, allocs,
           lock_acquires, injections);
    free(boot_cpu.cpu_mca_state);
}

int main(void) {
    check_unowned();
#if TEST_HOSTED
    test_hosted();
#endif
    test_native();
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="xnu-hosted-mca-test.") as td:
    work = Path(td)
    for name in files:
        dest = work / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(originals[name])
    subprocess.run(["git", "apply", "--no-index", "--check", str(patch)], cwd=work, check=True)
    subprocess.run(["git", "apply", "--no-index", str(patch)], cwd=work, check=True)
    header = no_includes(originals[files[1]])
    compare = []
    for hosted in (0, 1):
        implementation = (
            (work / files[0]).read_text() if hosted else originals[files[0]]
        )
        source = work / f"probe_{hosted}.c"
        binary = work / f"probe_{hosted}"
        source.write_text(
            prologue + header + "\n" + mocks + "\n" +
            no_includes(implementation) + "\n" + tests
        )
        subprocess.run(
            shlex.split(os.environ.get("CC", "cc")) + [
                "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-variable", "-fsanitize=undefined",
                "-fno-sanitize-recover=all", f"-DTEST_HOSTED={hosted}",
                str(source), "-o", str(binary),
            ], check=True,
        )
        output = subprocess.check_output([str(binary)], text=True)
        print(output, end="")
        compare.append(next(line for line in output.splitlines() if line.startswith("NATIVE:")))
    assert compare[0] == compare[1], "Covered native behavior differs after patch"
    print("PASS: patched/unpatched native qualification and MCA operations match")
