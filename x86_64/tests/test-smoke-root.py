#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare the synthetic smoke root constructor to the actual loader algorithm.

The synthetic payload can no longer read the Linux-owned original root through
a low identity alias. Its pure assembly constructor must reproduce the root
entries from the bootstrap layout and host_map insertion order, without
dereferencing the physical CR3. This runs only the pure constructor in
userspace, not the privileged synthetic guest entry or a VM.
"""
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
loader = (root / "xnu-ko/xnu_main_x86.c").read_text()


def function(start_text):
    start = loader.index(start_text)
    return loader[start:loader.index("\n}", start) + 2]


# The oracle uses the actual loader's root slot setup and child allocation
# code, not duplicate magic indices chosen to agree with the smoke assembly.
names = (
    "PML4_KERNEL_INDEX", "PT_E_PRESENT", "PT_E_WRITABLE",
    "HOST_PDPT_PAGES", "HOST_PDE_PAGES", "HOST_PTE_PAGES",
    "PT_PML4", "PT_PDPT_ID", "PT_PDE_ID", "PT_PDPT_K", "PT_PDE_K",
    "PT_HOST_PDPT", "PT_HOST_PDE", "PT_HOST_PTE", "PT_PTE_K",
)
definitions = []
for name in names:
    match = re.search(r"^#define " + name + r"\s+[^\n]+$", loader, re.M)
    if not match:
        raise SystemExit("Missing loader constant: " + name)
    definitions.append(match.group())
root_entries = []
for idx in ("0", "PML4_KERNEL_INDEX"):
    match = re.search(r"pt->pml4\[" + idx + r"\] =\s+[^;]+;", loader)
    if not match:
        raise SystemExit("Missing loader root entry " + idx)
    root_entries.append(match.group())
helpers = "\n".join(function(prefix) for prefix in (
    "static u64_t *pt_page_va(",
    "static u64_t pt_page_pa(",
    "static u64_t *pt_child_table(",
))

prologue = r'''
#include <assert.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "boot_args_x86_64.h"
#include "smoke-pt-layout.h"
typedef unsigned long long u64_t;
#define PAGE_SHIFT 12
#define PAGE_SIZE (1ULL << PAGE_SHIFT)
#define PAGE_MASK (~(PAGE_SIZE-1))
'''

mocks = r'''
_Static_assert(SMOKE_PT_PAGE_SIZE == PAGE_SIZE, "page size drift");
_Static_assert(SMOKE_PT_ENTRIES == PAGE_SIZE / sizeof(uint64_t), "entry count drift");
_Static_assert(SMOKE_PT_KERNEL_SLOT == PML4_KERNEL_INDEX, "kernel PML4 slot drift");
_Static_assert(SMOKE_PT_PDPT_ID == PT_PDPT_ID, "identity PDPT drift");
_Static_assert(SMOKE_PT_PDPT_K == PT_PDPT_K, "kernel PDPT drift");
_Static_assert(SMOKE_PT_HOST_PDPT_FIRST == PT_HOST_PDPT, "host PDPT pool drift");
_Static_assert(SMOKE_PT_HOST_PDPT_COUNT == HOST_PDPT_PAGES, "host PDPT count drift");
_Static_assert((PT_E_PRESENT | PT_E_WRITABLE) == 3, "root flags drift");
_Static_assert(SMOKE_HOST_MAP_MAX == LINUX64_HOST_MAP_MAX, "host map capacity drift");
_Static_assert(SMOKE_BA_KADDR_OFFSET == offsetof(struct x86_boot_args, kaddr), "kaddr ABI drift");
_Static_assert(SMOKE_BA_HOST_MAP_OFFSET == offsetof(struct x86_boot_args, host_map), "host_map ABI drift");
_Static_assert(SMOKE_HOST_MAP_VA_OFFSET == offsetof(struct linux64_host_map, va), "host VA ABI drift");

struct init_pt {
    u64_t *pml4;
    struct { void *va; } region;
    u64_t *host_pdpt[HOST_PDPT_PAGES];
    unsigned n_host_pdpt;
};
static _Alignas(4096) u64_t loader_tables[PT_HOST_PDPT + HOST_PDPT_PAGES][512];
static _Alignas(4096) struct {
    u64_t before[512], root[512], after[512];
} pages;
static const u64_t marker = UINT64_C(0xa6a6deadbeef5a5a);
static struct linux64_host_map map;
/* No host mapping exists at this fake PA. Dereferencing the old CR3
 * in userspace would fault, just like it did in the isolated guest. */
static const u64_t old_root = 0x7400000;

extern int smoke_build_root(u64_t *out, u64_t old_cr3,
    const struct linux64_host_map *map);
'''

expected = r'''
static u64_t *expected_root(u64_t pa, const struct linux64_host_map *m) {
    struct init_pt state = {0}, *pt = &state;
    memset(loader_tables, 0, sizeof(loader_tables));
    pt->region.va = loader_tables;
    pt->pml4 = loader_tables[0];
''' + "\n".join(root_entries) + r'''
    for (unsigned i = 0; i < m->count; ++i) {
        unsigned long slot = (m->va[i] >> 39) & 511;
        assert(slot >= 256);
        assert(pt_child_table(pt, pa, pt->pml4, slot, pt->host_pdpt,
            &pt->n_host_pdpt, HOST_PDPT_PAGES, PT_HOST_PDPT));
    }
    return pt->pml4;
}
'''

tests = r'''
static void mark_pages(void) {
    for (unsigned i = 0; i < 512; ++i)
        pages.before[i] = pages.root[i] = pages.after[i] = marker;
}
static void check_guards(void) {
    for (unsigned i = 0; i < 512; ++i)
        assert(pages.before[i] == marker && pages.after[i] == marker);
}
static void add(unsigned slot, unsigned page) {
    assert(map.count < LINUX64_HOST_MAP_MAX && slot < 512);
    uint64_t va = ((uint64_t)slot << 39) | ((uint64_t)page << 12);
    if (slot >= 256) va |= UINT64_C(0xffff000000000000);
    map.va[map.count] = va;
    map.pa[map.count] = 0x1000ULL * (map.count + 1);
    ++map.count;
}
static void good(void) {
    mark_pages();
    assert(smoke_build_root(pages.root, old_root, &map) == 0);
    check_guards();
    assert(memcmp(pages.root, expected_root(old_root, &map), sizeof(pages.root)) == 0);
}
static void bad(int error) {
    mark_pages();
    assert(smoke_build_root(pages.root, old_root, &map) == error);
    check_guards();
}
int main(void) {
    memset(&map, 0, sizeof(map));
    bad(-EINVAL); /* empty host map is not a valid shared bootstrap */
    add(511, 1);
    good(); /* fixed identity and kernel slots only */
    assert(smoke_build_root(NULL, old_root, &map) == -EINVAL);
    assert(smoke_build_root(pages.root, old_root, NULL) == -EINVAL);
    assert(smoke_build_root(pages.root + 1, old_root, &map) == -EINVAL);
    assert(smoke_build_root(pages.root, 0, &map) == -EINVAL);
    assert(smoke_build_root(pages.root, old_root + 1, &map) == -EINVAL);
    assert(smoke_build_root(pages.root, 0xfffff000ULL, &map) == -EINVAL);
    assert(smoke_build_root(pages.root, 0x100000000ULL, &map) == -EINVAL);
    check_guards();

    /* Static BA/EFI/DT aliases in slot 511 occur first, then host
     * stack/code/global slots in first-use order, including duplicates. */
    add(511, 1); add(511, 2); add(511, 3);
    add(509, 10); add(300, 20); add(509, 11); add(493, 30);
    add(511, 4); add(300, 21);
    good();

    memset(&map, 0, sizeof(map));
    for (unsigned i = 0; i < LINUX64_HOST_MAP_MAX; ++i)
        add((i & 1) ? 511 : 256 + ((i/2) % HOST_PDPT_PAGES), i);
    good(); /* exact host_map capacity and all host PDPT slots exhausted */

    memset(&map, 0, sizeof(map));
    for (unsigned i = 0; i < HOST_PDPT_PAGES + 1; ++i)
        add(300+i, i);
    bad(-ENOSPC); /* no ninth PDPT in the loader allocation */

    memset(&map, 0, sizeof(map));
    map.count = LINUX64_HOST_MAP_MAX + 1;
    bad(-EINVAL); /* do not read beyond host_map */
    memset(&map, 0, sizeof(map));
    add(0, 1);
    bad(-EINVAL); /* host_map must not replace the identity root entry */
    memset(&map, 0, sizeof(map));
    add(255, 1);
    bad(-EINVAL); /* low-half slot is not a shared host kernel mapping */

    memset(&map, 0, sizeof(map));
    add(300, 1);
    ++map.va[0];
    bad(-EINVAL); /* unaligned host VA */
    map.va[0] = (uint64_t)300 << 39;
    bad(-EINVAL); /* noncanonical host VA, despite high PML4 index */

    puts("PASS: synthetic root matches actual loader allocation order without reading original CR3; bounds checked");
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="xnu-smoke-root.") as td:
    probe = Path(td) / "probe.c"
    probe.write_text(prologue + "\n".join(definitions) + "\n" +
                     mocks + helpers + "\n" + expected + tests)
    cc = shlex.split(os.environ.get("CC", "cc"))
    for private in (False, True):
        obj = Path(td) / ("private.o" if private else "shared.o")
        exe = Path(td) / ("private" if private else "shared")
        flags = ["-DSMOKE_PRIVATE_STACK"] if private else []
        subprocess.run(cc + ["-c", *flags, str(root / "tests/qemu-smoke-world.S"),
                             "-o", str(obj)], check=True)
        subprocess.run(cc + [
            "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-Wno-unused-parameter", "-I", str(root / "include"),
            "-I", str(root / "tests"),
            "-fsanitize=undefined", "-fno-sanitize-recover=all",
            str(probe), str(obj), "-o", str(exe),
        ], check=True)
        subprocess.run([str(exe)], check=True)
