#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Host-side regression for the actual HIB mapping helpers in patch 0014.

This tests address arithmetic and PTE selection only, not real CPU paging.
Run on Linux with a native C compiler; no XNU rebuild or guest is needed.
"""
import os
from pathlib import Path
import re
import subprocess
import tempfile


patch = Path(__file__).resolve().parents[2] / "patches/0014-linux64-x86-hib-double-map.patch"
added = "\n".join(line[1:] for line in patch.read_text().splitlines()
                  if line.startswith("+") and not line.startswith("+++"))
helpers = re.search(
    r"static unsigned long\nhosted_hib_pte_index\(.*?\n}\n"
    r"\nstatic void\nhosted_hib_map\(.*?\n}\n"
    r"\nstatic uintptr_t\nhosted_hib_page_pa\(.*?\n}",
    added, re.S,
)
if helpers is None:
    raise SystemExit("Cannot find HIB helpers in patch")

# Model only their dependencies: the boot_args/segment fields, kernel
# base and bootstrap PTE geometry. Values match the observed x86_64 guest.
prologue = r'''
#include <assert.h>
#include <setjmp.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KERNEL_BASE UINT64_C(0xffffff8000000000)
#define TEXT_VA     (KERNEL_BASE + UINT64_C(0x200000))
#define HIB_VA      (KERNEL_BASE + UINT64_C(0x100000))
#define KC_PA       UINT64_C(0x7ea1000)
#define TEXT_PA     (KC_PA + UINT64_C(0x100000))
#define PAGE_SHIFT 12
#define PAGE_SIZE 4096
#define PAGE_MASK (PAGE_SIZE-1)
#define NKPT 500
#define PTE_PER_PAGE 512
#define INTEL_PTE_VALID UINT64_C(0x1)
#define INTEL_PTE_WRITE UINT64_C(0x2)
#define INTEL_PTE_NX (UINT64_C(1)<<63)
#define pte_to_pa(p) ((p)&UINT64_C(0x000ffffffffff000))
#define round_page_64(n) (((uint64_t)(n) + PAGE_MASK) & ~(uint64_t)PAGE_MASK)

typedef uint64_t pt_entry_t;
typedef struct { uint64_t vmaddr, vmsize; } kernel_segment_command_t;
typedef struct { uint32_t kaddr; } boot_args;
struct mach_header_64 { unsigned unused; };
#define _mh_execute_header (*(const struct mach_header_64 *)TEXT_VA)

static pt_entry_t KPTphys[NKPT * PTE_PER_PAGE];
static boot_args args = { TEXT_PA }, *kernelBootArgs = &args;
static kernel_segment_command_t segment = { HIB_VA, 0xc3001 };
static kernel_segment_command_t *hib = &segment;
static jmp_buf panic_env;
static int expected_panic;

static _Noreturn void panic(const char *msg) {
    if (expected_panic) longjmp(panic_env, 1);
    fprintf(stderr, "Unexpected panic: %s\n", msg);
    abort();
}

static kernel_segment_command_t *getsegbynamefromheader(
    const struct mach_header_64 *h, const char *name) {
    assert((uintptr_t)h == TEXT_VA);
    assert(strcmp(name, "__HIB") == 0);
    return hib;
}

static void fillkpt(pt_entry_t *base, int prot, uintptr_t pa, int index, int count) {
    for (int i = 0; i < count; i++, index++, pa += PAGE_SIZE)
        base[index] = pa | prot | INTEL_PTE_VALID;
}
'''

tests = r'''
#define EXPECT_PANIC(expr) do { \
    expected_panic = 1; \
    if (setjmp(panic_env) == 0) { expr; abort(); } \
    expected_panic = 0; \
} while (0)

int main(void) {
    fillkpt(KPTphys, INTEL_PTE_WRITE, 0, 0, NKPT * PTE_PER_PAGE);
    fillkpt(KPTphys, INTEL_PTE_WRITE, TEXT_PA, 0x200, 1);
    hosted_hib_map();
    assert(hosted_hib_page_pa(HIB_VA) == KC_PA);
    /* Earlier hardcoded host_map did not cover this page. */
    assert(hosted_hib_page_pa(HIB_VA + 0x40000) == KC_PA + 0x40000);
    assert(hosted_hib_page_pa(HIB_VA + 0xa6000) == UINT64_C(0x7f47000));
    assert(hosted_hib_page_pa(HIB_VA + 0xc3000) == KC_PA + 0xc3000);
    assert(hosted_hib_page_pa(HIB_VA - PAGE_SIZE) == 0xff000);
    assert(hosted_hib_page_pa(HIB_VA + 0xc4000) == 0x1c4000);
    assert(hosted_hib_page_pa(TEXT_VA) == TEXT_PA);
    /* Double map reads the final canonical frame, ignoring PTE flags. */
    KPTphys[0x1a6] = 0x12345000 | INTEL_PTE_WRITE | INTEL_PTE_NX | INTEL_PTE_VALID;
    assert(hosted_hib_page_pa(HIB_VA + 0xa6000) == 0x12345000);
    KPTphys[0x1a6] &= ~INTEL_PTE_VALID;
    EXPECT_PANIC(hosted_hib_page_pa(HIB_VA + 0xa6000));
    EXPECT_PANIC(hosted_hib_pte_index(HIB_VA + 1));
    EXPECT_PANIC(hosted_hib_pte_index(KERNEL_BASE - PAGE_SIZE));
    EXPECT_PANIC(hosted_hib_pte_index(KERNEL_BASE + (uint64_t)NKPT * PTE_PER_PAGE * PAGE_SIZE));
    kernelBootArgs = NULL;
    EXPECT_PANIC(hosted_hib_map());
    kernelBootArgs = &args;
    args.kaddr = 0;
    EXPECT_PANIC(hosted_hib_map());
    args.kaddr = 0x80000;
    EXPECT_PANIC(hosted_hib_map());
    args.kaddr = TEXT_PA + 1;
    EXPECT_PANIC(hosted_hib_map());
    args.kaddr = TEXT_PA;
    hib = NULL;
    EXPECT_PANIC(hosted_hib_map());
    hib = &segment;
    segment.vmaddr = HIB_VA + 1;
    EXPECT_PANIC(hosted_hib_map());
    segment.vmaddr = TEXT_VA;
    EXPECT_PANIC(hosted_hib_map());
    segment.vmaddr = HIB_VA;
    segment.vmsize = 0;
    EXPECT_PANIC(hosted_hib_map());
    segment.vmsize = 0x100001;
    EXPECT_PANIC(hosted_hib_map());
    puts("PASS: relocated HIB pages, final canonical double-map PTEs and malformed-input rejection");
}
'''

with tempfile.TemporaryDirectory(prefix="xnu-hib-map-") as tmp:
    src = Path(tmp) / "probe.c"
    exe = Path(tmp) / "probe"
    src.write_text(prologue + "\n" + helpers.group() + "\n" + tests)
    subprocess.run([os.environ.get("HOST_CC", "cc"), "-std=c11", "-O2",
                    "-Wall", "-Wextra", "-Werror", str(src), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
