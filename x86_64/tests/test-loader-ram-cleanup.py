#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Fault-inject the actual loader acquisition, views and init cleanup path.

Compile the checked-out loader functions verbatim, replacing only their
external firmware, metadata I/O, host allocation and world-run dependencies.
The RAM arena uses inaccessible synthetic addresses: its zero/copy operations
are checked but never performed on actual memory.
"""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
source = (root / "xnu-ko/xnu_main_x86.c").read_text()


def function(start_text):
    start = source.index(start_text)
    return source[start:source.index("\n}", start) + 2]


ownership = "\n".join(function(prefix) for prefix in (
    "static void ram_view(",
    "static int acquire_guest_ram(",
    "static void release_guest_ram(",
))
init = function("static int __init xnu_x86_init(")

prologue = r'''
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "macho_x86.h"
#include "ram_arena.h"

#define __init
#define PAGE_SIZE (4096UL)
#define XNU_VM_MIN_KERNEL XNU_RAM_KERNEL_VA
#define BOOT_PT_WINDOW XNU_RAM_LIMIT
#define KC_EXTRA_BYTES XNU_RAM_SCRATCH
#define ALIGN(n,a) (((n)+(a)-1)&~((a)-1))
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define GFP_KERNEL 0
#define LINUX64_DT_SIZE 392
#define LINUX64_DT_MEMORY_MAP_SIZE 448
#define MiB (1ULL << 20)
#define VLOW (XNU_RAM_KERNEL_VA + MiB)
#define IMG (24 * MiB)
#define FAKE_VA UINT64_C(0x0000100000000000)
#define FAKE_PA (128 * MiB + PAGE_SIZE)

static char *image = "mock.kernel", *boot_line = "-v", *cmdline_copy;
static int ram_mb = 128, nr_cpus = 1, allow_unhosted, kprintf_probe;
static int conservative_boot = 1;
static int smoke_ramdisk, smoke_exec_ramdisk, smoke_storage_transport, smoke_fat_diag;
static int smoke_macho_diag, smoke_dt_memory_map;
enum fat_declaration { FAT_ABSENT, FAT_VALID, FAT_BAD };
static enum fat_declaration fat_decl, macho_decl;
enum storage_fault {
    STORAGE_OK, STORAGE_NO_WITNESS, STORAGE_UNALIGNED_WITNESS,
    STORAGE_OUT_OF_RANGE_WITNESS, STORAGE_NO_STOP, STORAGE_OUT_OF_RANGE_STOP,
    STORAGE_ALIAS_STOP, STORAGE_NONEXEC_STOP, STORAGE_ALTROOT, STORAGE_FILESET
};
static enum storage_fault storage_missing;
#define STORAGE_WITNESS (VLOW + 2 * MiB + 4)
#define STORAGE_STOP (VLOW + MiB + PAGE_SIZE)
static struct xnu_image_x86 img;
static struct fki_region ram_owner, efi_region;
static struct xnu_ram_layout ram_layout;
static struct { struct fki_region kc, ba, dt, pt, xsave, linux_xsave; } mem;
static struct x86_efi_memory_range efi_map[2];
static unsigned int efi_count;
static u64_t a_vstart, a_hook, a_slide, a_cpu_entry, a_vint, a_ipi;
static u64_t kc_phys, kc_virt, xnu_slide;
static struct x86_boot_args ba_storage;
static char cmd_storage[64];
static unsigned char firmware;
static struct symtab_lc fake_symtab;
static struct fki_region issued;
static int owner_live, blob_live, ba_live, cmd_live;
static unsigned allocs, releases, arena_zeroes, args_copies, runs, memory_maps;
typedef void *(*xnu_hook_translate_fn)(unsigned long va);
static xnu_hook_translate_fn translate;
static void *unrelated_translate(unsigned long v) { (void)v; return NULL; }

enum fail_stage {
    SUCCESS, FIRMWARE, PARSE, ABI, ALLOC, BAD_ALLOC, COPY,
    BA_ALLOC, CMD_ALLOC, EFI_MAP, DT_BUILD, BOOT_ARGS, TRANSLATE, RUN, RUN_ABORT, DT_MEMORY_MAP
};
static enum fail_stage failing;
static int reached;

static int fault(enum fail_stage stage) {
    if (failing != stage) return 0;
    ++reached;
    return 1;
}
static void fixture_log(const char *fmt, ...) { (void)fmt; }
#define pr_err fixture_log
#define pr_info fixture_log
#define debugf fixture_log

static int empty(const struct fki_region *r) {
    return !r->va && !r->pa && !r->size && !r->handle;
}
static int in_owner(uintptr_t p, uint64_t n) {
    uintptr_t base = (uintptr_t)issued.va;
    if (!owner_live || p < base || p-base > issued.size)
        return 0;
    return n <= issued.size - (p-base);
}
static void assert_view(const struct fki_region *view, uint64_t offset, uint64_t size) {
    assert(owner_live && view->handle == NULL && view->size == size);
    assert(view->pa == ram_layout.pa + offset);
    assert((uintptr_t)view->va == (uintptr_t)issued.va + ram_layout.pa-issued.pa + offset);
    assert(in_owner((uintptr_t)view->va, view->size));
    assert(offset <= ram_layout.size && size <= ram_layout.size-offset);
}
static void assert_views(void) {
    assert_view(&mem.ba, XNU_RAM_BA_OFFSET, XNU_RAM_BA_SIZE);
    assert_view(&efi_region, XNU_RAM_EFI_OFFSET, XNU_RAM_PAGE);
    assert_view(&mem.dt, XNU_RAM_DT_OFFSET, XNU_RAM_PAGE);
    assert_view(&mem.kc, ram_layout.kc_offset, ram_layout.kc_size);
}

int fki_x86_shared_alloc(unsigned long size, struct fki_region *r) {
    assert(!owner_live && empty(r) && size == (128 + 2) * MiB);
    ++allocs;
    if (fault(ALLOC)) return -ENOMEM;
    issued = (struct fki_region){
        (void *)(uintptr_t)FAKE_VA, fault(BAD_ALLOC) ? PAGE_SIZE : FAKE_PA,
        size, &issued
    };
    *r = issued;
    owner_live = 1;
    return 0;
}
void fki_x86_shared_free(struct fki_region *r) {
    assert(owner_live && r->va == issued.va && r->pa == issued.pa &&
           r->size == issued.size && r->handle == issued.handle);
    /* Actual release must invalidate every view and foreign translator
     * before giving the original allocation back to Linux. */
    assert(empty(&mem.ba) && empty(&mem.dt) && empty(&mem.kc) && empty(&efi_region));
    assert(!ram_layout.pa && !ram_layout.size);
    /* A rejected callback registration may leave another owner installed,
     * but must never retain this arena's translator. */
    assert(!translate || translate == unrelated_translate);
    owner_live = 0;
    ++releases;
    memset(r, 0, sizeof(*r));
}

static void *fake_memset(void *dst, int value, size_t size) {
    if (owner_live && (uintptr_t)dst >= (uintptr_t)issued.va &&
        (uintptr_t)dst - (uintptr_t)issued.va < issued.size) {
        assert(in_owner((uintptr_t)dst, size));
        assert((uintptr_t)dst == (uintptr_t)issued.va + ram_layout.pa-issued.pa);
        assert(value == 0 && size == ram_layout.size);
        ++arena_zeroes;
        return dst; /* never dereference the simulated arena */
    }
    return memset(dst, value, size);
}
static void *fake_memcpy(void *dst, const void *src, size_t size) {
    if (owner_live && (uintptr_t)dst >= (uintptr_t)issued.va &&
        (uintptr_t)dst - (uintptr_t)issued.va < issued.size) {
        assert(in_owner((uintptr_t)dst, size));
        assert(dst == mem.ba.va && size == sizeof(struct x86_boot_args));
        assert(src == &ba_storage);
        assert(ba_storage.boot_mem_start == ram_layout.pa + ram_layout.scratch_offset);
        assert(ba_storage.boot_mem_size == ram_layout.size - ram_layout.scratch_offset);
        assert(ba_storage.device_tree_p == mem.dt.pa && ba_storage.device_tree_length ==
            (smoke_dt_memory_map ? LINUX64_DT_MEMORY_MAP_SIZE : LINUX64_DT_SIZE));
        assert(memory_maps == (unsigned)smoke_dt_memory_map);
        ++args_copies;
        return dst;
    }
    return memcpy(dst, src, size);
}

int fki_blob_get(const char *name, const void **data, unsigned long *size, void **handle) {
    assert(name == image && !blob_live);
    if (fault(FIRMWARE)) return -ENOENT;
    *data = *handle = &firmware;
    *size = 1;
    blob_live = 1;
    return 0;
}
void fki_blob_put(void *handle) {
    if (!handle) return;
    assert(blob_live && handle == &firmware);
    blob_live = 0;
}
int macho_x86_load(struct xnu_image_x86 *out, const void *file,
    unsigned long size, unsigned long extra) {
    assert(blob_live && file == &firmware && size == 1 && extra == ~0UL);
    if (fault(PARSE)) return -ENOEXEC;
    memset(out, 0, sizeof(*out));
    out->symtab = &fake_symtab;
    out->filetype = storage_missing == STORAGE_FILESET ? MH_FILESET : MH_EXECUTE;
    out->vmlow = VLOW;
    out->vmhigh = VLOW + IMG;
    out->text_vmaddr = VLOW + MiB;
    return 0;
}
u64_t macho_x86_sym(struct xnu_image_x86 *p, const char *name) {
    assert(p == &img && name);
    if (!strcmp(name, "_linux64_smoke_storage_verified")) {
        assert(smoke_storage_transport);
        if (storage_missing == STORAGE_NO_WITNESS) return 0;
        if (storage_missing == STORAGE_UNALIGNED_WITNESS) return STORAGE_WITNESS + 1;
        if (storage_missing == STORAGE_OUT_OF_RANGE_WITNESS) return VLOW + IMG;
        return STORAGE_WITNESS;
    }
    if (!strcmp(name, "_mdev_storage_probe_complete")) {
        assert(smoke_storage_transport);
        if (storage_missing == STORAGE_NO_STOP) return 0;
        if (storage_missing == STORAGE_OUT_OF_RANGE_STOP) return VLOW + IMG;
        if (storage_missing == STORAGE_ALIAS_STOP) return STORAGE_WITNESS;
        return STORAGE_STOP;
    }
    if (!strcmp(name, "_linux64_smoke_alt_root"))
        return storage_missing == STORAGE_ALTROOT ? VLOW + PAGE_SIZE : 0;
    return VLOW + PAGE_SIZE;
}
int macho_x86_macho_diag_layout(const struct xnu_image_x86 *p, int selected) {
    assert(p == &img && blob_live && selected == smoke_macho_diag);
    return selected ? (macho_decl == FAT_VALID && p->filetype == MH_EXECUTE) : macho_decl == FAT_ABSENT;
}
int macho_x86_fat_diag_layout(const struct xnu_image_x86 *p, int selected) {
    assert(p == &img && blob_live && selected == smoke_fat_diag);
    /* The actual production symbol/section parser is tested separately in
     * macho-loader.c; here ensure every mode uses its declaration gate. */
    return selected ? (fat_decl == FAT_VALID && p->filetype == MH_EXECUTE) : fat_decl == FAT_ABSENT;
}
int macho_x86_boot_trap_span(const struct xnu_image_x86 *p, u64_t va) {
    assert(p == &img && va == STORAGE_STOP);
    return storage_missing != STORAGE_NONEXEC_STOP;
}
int macho_x86_hosted_layout(const struct xnu_image_x86 *p, u64_t v, u64_t h, u64_t s) {
    assert(p == &img && v && h && s);
    return !fault(ABI);
}
int macho_x86_copy(struct xnu_image_x86 *p, void *dst) {
    assert(p == &img && dst == mem.kc.va);
    assert_views();
    return fault(COPY) ? -EIO : 0;
}

static void *kzalloc(size_t size, int flags) {
    assert(size == sizeof(ba_storage) && flags == GFP_KERNEL && !ba_live);
    if (fault(BA_ALLOC)) return NULL;
    memset(&ba_storage, 0, sizeof(ba_storage));
    ba_live = 1;
    return &ba_storage;
}
static char *kstrdup(const char *text, int flags) {
    assert(text == boot_line && flags == GFP_KERNEL && !cmd_live);
    if (fault(CMD_ALLOC)) return NULL;
    strcpy(cmd_storage, text);
    cmd_live = 1;
    return cmd_storage;
}
static void kfree(void *p) {
    if (!p) return;
    if (p == &ba_storage) {
        assert(ba_live); ba_live = 0; return;
    }
    assert(p == cmd_storage && cmd_live);
    cmd_live = 0;
}
static int build_efi_map(void) {
    assert_views();
    if (fault(EFI_MAP)) return -EIO;
    return xnu_ram_efi_map(&ram_layout, efi_map, ARRAY_SIZE(efi_map), &efi_count);
}
static int build_device_tree(void) {
    assert_views();
    return fault(DT_BUILD) ? -EIO : 0;
}
static int insert_inert_memory_map(void *buffer, size_t capacity) {
    assert_views();
    assert(smoke_dt_memory_map && smoke_macho_diag && !memory_maps);
    assert(buffer == mem.dt.va && capacity == mem.dt.size);
    ++memory_maps;
    return fault(DT_MEMORY_MAP) ? -EINVAL : 0;
}
int linux64_boot_args_init(struct x86_boot_args *ba, uint64_t kernel_pa,
    uint32_t kernel_size, uint64_t kc_hdrs_vaddr, const char *command_line,
    uint32_t memory_map_pa, const struct x86_efi_memory_range *map,
    uint32_t map_count, uint32_t descriptor_size, uint64_t physical_memory_size,
    uint64_t apfs_key_pa, uint32_t apfs_key_size) {
    assert_views();
    assert(ba == &ba_storage && ba_live && cmd_live && command_line == cmd_storage);
    assert(kernel_pa == mem.kc.pa + MiB && kernel_size == IMG - MiB);
    assert(kc_hdrs_vaddr == img.text_vmaddr - XNU_VM_MIN_KERNEL);
    assert(memory_map_pa == efi_region.pa && map == efi_map && map_count == 2);
    assert(descriptor_size == sizeof(efi_map[0]) && physical_memory_size == ram_layout.size);
    assert(!apfs_key_pa && !apfs_key_size);
    return fault(BOOT_ARGS) ? -EIO : 0;
}
static void *xnu_va_translate(unsigned long v) { (void)v; return NULL; }
static int xnu_hook_set_translate(xnu_hook_translate_fn fn) {
    if (fn) {
        assert(owner_live && !translate && fn == xnu_va_translate);
        if (fault(TRANSLATE)) {
            translate = unrelated_translate;
            return -EBUSY;
        }
    } else {
        /* Clearing another client's callback would be an ownership bug. */
        assert(translate != unrelated_translate);
    }
    translate = fn;
    return 0;
}
static int run_xnu(u64_t kc, u64_t low, u64_t high, u64_t bytes, u64_t ba) {
    assert(owner_live && translate == xnu_va_translate && args_copies == 1);
    assert_views();
    assert(kc == mem.kc.pa && low == img.vmlow && high == img.vmhigh);
    assert(bytes == mem.kc.size && ba == mem.ba.pa);
    ++runs;
    if (fault(RUN_ABORT)) return -ECANCELED;
    return fault(RUN) ? -EIO : 0;
}

/* The extracted loader code itself will run these checked synthetic memory
 * operations, not real memset/memcpy of a huge physical RAM pool. */
#define memset fake_memset
#define memcpy fake_memcpy
'''

tests = r'''
static void check_empty(void) {
    assert(!owner_live && !blob_live && !ba_live && !cmd_live && !translate);
    assert(empty(&ram_owner) && empty(&mem.kc) && empty(&mem.ba) &&
           empty(&mem.dt) && empty(&efi_region));
    assert(!ram_layout.pa && !ram_layout.size);
}
static void test_stage(enum fail_stage stage) {
    check_empty();
    allocs = releases = arena_zeroes = args_copies = runs = memory_maps = 0;
    reached = 0;
    failing = stage;
    int rc = xnu_x86_init();
    assert(rc == 0 || rc < 0);
    if (stage == SUCCESS) {
        assert(rc == 0 && reached == 0 && runs == 1 && args_copies == 1);
    } else {
        assert(rc < 0 && reached == 1);
    }
    if (stage == RUN || stage == RUN_ABORT) {
        assert(runs == 1 && args_copies == 1);
        assert(rc == (stage == RUN_ABORT ? -ECANCELED : -EIO));
    }
    if (stage == DT_MEMORY_MAP) {
        assert(smoke_dt_memory_map && memory_maps == 1 && !runs && !args_copies);
        assert(rc == -EINVAL);
    }
    if (stage == TRANSLATE) {
        assert(translate == unrelated_translate);
        translate = NULL; /* restore fixture-only competing owner */
    }
    check_empty();
    if (stage == FIRMWARE || stage == PARSE || stage == ABI) {
        assert(allocs == 0 && releases == 0 && arena_zeroes == 0);
    } else if (stage == ALLOC) {
        assert(allocs == 1 && releases == 0 && arena_zeroes == 0);
    } else if (stage == BAD_ALLOC) {
        assert(allocs == 1 && releases == 1 && arena_zeroes == 0);
    } else {
        assert(allocs == 1 && releases == 1 && arena_zeroes == 1);
    }
    /* Idempotent teardown must not issue another physical release. */
    unsigned old_releases = releases;
    release_guest_ram();
    check_empty();
    assert(releases == old_releases);
}

int main(void) {
    /* Reject invalid configured RAM before calling the allocator (including
     * the 1GiB case that exceeds 500 bootstrap page directories). */
    static const int invalid_ram[] = { -1, 0, 1, 127, 1002, 1024 };
    for (unsigned i = 0; i < ARRAY_SIZE(invalid_ram); ++i) {
        ram_mb = invalid_ram[i];
        assert(xnu_x86_init() < 0 && !allocs);
        check_empty();
    }
    ram_mb = 128;
    smoke_ramdisk = smoke_exec_ramdisk = 1;
    assert(xnu_x86_init() == -EINVAL && !allocs);
    check_empty();
    smoke_ramdisk = smoke_exec_ramdisk = 0;
    for (enum fail_stage stage = FIRMWARE; stage <= RUN_ABORT; ++stage) test_stage(stage);
    test_stage(SUCCESS);
    smoke_ramdisk = 1; test_stage(SUCCESS); smoke_ramdisk = 0;
    smoke_exec_ramdisk = 1; test_stage(SUCCESS); smoke_exec_ramdisk = 0;

    /* Only the separately selected diagnostic may use the exact prepared
     * kernel name and transport boot line; no mixed fixtures or stale
     * boot argument, even before firmware or arena acquisition. */
    allocs = releases = arena_zeroes = args_copies = runs = 0;
    char *old_image = image, *old_line = boot_line;
    image = "xnulinux-hosted-real.kernel";
    boot_line = "-v mmio_uart=0 rd=md0 linux64-smoke-storage-transport";
    assert(xnu_x86_init() == -EINVAL && !allocs && !runs);
    check_empty();
    smoke_storage_transport = 1;
    smoke_ramdisk = 1;
    assert(xnu_x86_init() == -EINVAL && !allocs && !runs);
    check_empty();
    smoke_ramdisk = 0; smoke_exec_ramdisk = 1;
    assert(xnu_x86_init() == -EINVAL && !allocs && !runs);
    check_empty();
    smoke_ramdisk = 1;
    assert(xnu_x86_init() == -EINVAL && !allocs && !runs);
    check_empty();
    smoke_ramdisk = smoke_exec_ramdisk = 0;
    boot_line = old_line;
    assert(xnu_x86_init() == -EINVAL && !allocs && !runs);
    check_empty();
    boot_line = "-v mmio_uart=0 rd=md0 linux64-smoke-storage-transport linux64-smoke-exec";
    assert(xnu_x86_init() == -EINVAL && !allocs && !runs);
    check_empty();
    boot_line = "-v mmio_uart=0 rd=md0 linux64-smoke-storage-transport";
    image = old_image;
    assert(xnu_x86_init() == -EINVAL && !allocs && !runs);
    check_empty();
    image = "xnulinux-hosted-real.kernel";
    for (storage_missing = STORAGE_NO_WITNESS; storage_missing <= STORAGE_FILESET; ++storage_missing) {
        assert(xnu_x86_init() == -ENOEXEC && !allocs && !runs);
        check_empty();
    }
    storage_missing = STORAGE_OK;
    for (enum fail_stage stage = FIRMWARE; stage <= RUN_ABORT; ++stage) test_stage(stage);
    test_stage(SUCCESS);
    smoke_storage_transport = 0; image = old_image; boot_line = old_line;

    /* FAT diagnostic is isolated from every previous fixture. Alias and
     * boot argument alone are not authorization, and a renamed diagnostic
     * declaration cannot quietly enter an ordinary execution path. */
    allocs = releases = arena_zeroes = args_copies = runs = 0;
    image = "xnulinux-hosted-fatdiag.kernel";
    assert(xnu_x86_init() == -EINVAL && !allocs && !runs);
    check_empty();
    image = old_image;
    boot_line = "-v mmio_uart=0 rd=md0 linux64-smoke-fat-diag";
    assert(xnu_x86_init() == -EINVAL && !allocs && !runs);
    check_empty();
    boot_line = old_line;
    fat_decl = FAT_VALID;
    assert(xnu_x86_init() == -ENOEXEC && !allocs && !runs);
    check_empty();
    fat_decl = FAT_BAD;
    assert(xnu_x86_init() == -ENOEXEC && !allocs && !runs);
    check_empty();
    smoke_fat_diag = 1;
    image = "xnulinux-hosted-fatdiag.kernel";
    boot_line = "-v mmio_uart=0 rd=md0 linux64-smoke-fat-diag";
    smoke_ramdisk = 1;
    assert(xnu_x86_init() == -EINVAL && !allocs && !runs);
    check_empty();
    smoke_ramdisk = 0; smoke_exec_ramdisk = 1;
    assert(xnu_x86_init() == -EINVAL && !allocs && !runs);
    check_empty();
    smoke_exec_ramdisk = 0; smoke_storage_transport = 1;
    assert(xnu_x86_init() == -EINVAL && !allocs && !runs);
    check_empty();
    smoke_storage_transport = 0;
    image = old_image;
    assert(xnu_x86_init() == -EINVAL && !allocs && !runs);
    check_empty();
    image = "xnulinux-hosted-fatdiag.kernel";
    boot_line = old_line;
    assert(xnu_x86_init() == -EINVAL && !allocs && !runs);
    check_empty();
    boot_line = "-v mmio_uart=0 rd=md0 linux64-smoke-fat-diag linux64-smoke-exec";
    assert(xnu_x86_init() == -EINVAL && !allocs && !runs);
    check_empty();
    boot_line = "-v mmio_uart=0 rd=md1 linux64-smoke-fat-diag";
    assert(xnu_x86_init() == -EINVAL && !allocs && !runs);
    check_empty();
    boot_line = "-v mmio_uart=0 rd=md0 linux64-smoke-fat-diag";
    fat_decl = FAT_ABSENT;
    assert(xnu_x86_init() == -ENOEXEC && !allocs && !runs);
    check_empty();
    fat_decl = FAT_BAD;
    assert(xnu_x86_init() == -ENOEXEC && !allocs && !runs);
    check_empty();
    fat_decl = FAT_VALID;
    storage_missing = STORAGE_FILESET;
    assert(xnu_x86_init() == -ENOEXEC && !allocs && !runs);
    check_empty();
    storage_missing = STORAGE_ALTROOT;
    assert(xnu_x86_init() == -ENOEXEC && !allocs && !runs);
    check_empty();
    storage_missing = STORAGE_OK;
    for (enum fail_stage stage = FIRMWARE; stage <= RUN_ABORT; ++stage) test_stage(stage);
    test_stage(SUCCESS);
    smoke_fat_diag = 0; fat_decl = FAT_ABSENT;
    image = old_image; boot_line = old_line;

    /* Mach-O data has its own declaration, firmware alias and exact cmdline.
     * Each negative case runs the real module-init path, but no real module. */
    allocs = releases = arena_zeroes = args_copies = runs = 0;
    char *macho_image = "xnulinux-hosted-machodiag.kernel";
    char *macho_line = "-v mmio_uart=0 rd=md0 linux64-smoke-macho-diag";
    image = macho_image;
    assert(xnu_x86_init() == -EINVAL && !allocs && !runs); check_empty();
    image = old_image; boot_line = macho_line;
    assert(xnu_x86_init() == -EINVAL && !allocs && !runs); check_empty();
    boot_line = old_line; macho_decl = FAT_VALID;
    assert(xnu_x86_init() == -ENOEXEC && !allocs && !runs); check_empty();
    smoke_macho_diag = 1; image = macho_image;
    assert(xnu_x86_init() == -EINVAL && !allocs && !runs); check_empty();
    image = old_image; boot_line = macho_line;
    assert(xnu_x86_init() == -EINVAL && !allocs && !runs); check_empty();
    image = macho_image;
    boot_line = "-v mmio_uart=0 rd=md0 linux64-smoke-macho-diag extra";
    assert(xnu_x86_init() == -EINVAL && !allocs && !runs); check_empty();
    boot_line = macho_line;
    int *other[] = { &smoke_ramdisk, &smoke_exec_ramdisk, &smoke_storage_transport, &smoke_fat_diag };
    for (unsigned i = 0; i < ARRAY_SIZE(other); ++i) {
        *other[i] = 1;
        assert(xnu_x86_init() == -EINVAL && !allocs && !runs); check_empty();
        *other[i] = 0;
    }
    macho_decl = FAT_ABSENT;
    assert(xnu_x86_init() == -ENOEXEC && !allocs && !runs); check_empty();
    macho_decl = FAT_BAD;
    assert(xnu_x86_init() == -ENOEXEC && !allocs && !runs); check_empty();
    macho_decl = FAT_VALID; fat_decl = FAT_VALID;
    assert(xnu_x86_init() == -ENOEXEC && !allocs && !runs); check_empty();
    fat_decl = FAT_ABSENT; storage_missing = STORAGE_FILESET;
    assert(xnu_x86_init() == -ENOEXEC && !allocs && !runs); check_empty();
    storage_missing = STORAGE_ALTROOT;
    assert(xnu_x86_init() == -ENOEXEC && !allocs && !runs); check_empty();
    storage_missing = STORAGE_OK;
    for (enum fail_stage stage = FIRMWARE; stage <= RUN_ABORT; ++stage) test_stage(stage);
    test_stage(SUCCESS);
    /* New read-only memory-map option never independently chooses a disk,
     * a root, a boot line or executable path. The exact Mach-O mode and
     * all its existing declaration/address gates remain mandatory. */
    allocs = releases = arena_zeroes = args_copies = runs = memory_maps = 0;
    smoke_dt_memory_map = 1;
    for (unsigned i = 0; i < ARRAY_SIZE(other); ++i) {
        *other[i] = 1;
        assert(xnu_x86_init() == -EINVAL && !allocs && !runs && !memory_maps);
        check_empty();
        *other[i] = 0;
    }
    smoke_macho_diag = 0;
    assert(xnu_x86_init() == -EINVAL && !allocs && !runs && !memory_maps);
    check_empty();
    for (unsigned i = 0; i < ARRAY_SIZE(other); ++i) {
        *other[i] = 1;
        assert(xnu_x86_init() == -EINVAL && !allocs && !runs && !memory_maps);
        check_empty();
        *other[i] = 0;
    }
    smoke_macho_diag = 1;
    image = old_image;
    assert(xnu_x86_init() == -EINVAL && !allocs && !runs && !memory_maps);
    check_empty();
    image = macho_image;
    boot_line = old_line;
    assert(xnu_x86_init() == -EINVAL && !allocs && !runs && !memory_maps);
    check_empty();
    boot_line = macho_line;
    macho_decl = FAT_ABSENT;
    assert(xnu_x86_init() == -ENOEXEC && !allocs && !runs && !memory_maps);
    check_empty();
    macho_decl = FAT_VALID;
    storage_missing = STORAGE_ALTROOT;
    assert(xnu_x86_init() == -ENOEXEC && !allocs && !runs && !memory_maps);
    check_empty();
    storage_missing = STORAGE_OK;
    test_stage(DT_MEMORY_MAP);
    for (enum fail_stage stage = FIRMWARE; stage <= RUN_ABORT; ++stage) test_stage(stage);
    test_stage(SUCCESS);
    smoke_dt_memory_map = 0;
    smoke_macho_diag = 0; macho_decl = FAT_ABSENT;
    image = old_image; boot_line = old_line;
    test_stage(SUCCESS);
    puts("PASS: actual loader init tears down original arena and all views/callbacks on staged faults and success");
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="xnu-loader-ram-cleanup.") as td:
    src = Path(td) / "probe.c"
    exe = Path(td) / "probe"
    src.write_text(prologue + ownership + "\n" + init + "\n" + tests)
    subprocess.run(
        shlex.split(os.environ.get("CC", "cc")) + [
            "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-Wno-sign-compare", "-I", str(root / "xnu-ko"),
            "-fsanitize=undefined", "-fno-sanitize-recover=all",
            str(src), "-o", str(exe),
        ], check=True,
    )
    subprocess.run([str(exe)], check=True)
