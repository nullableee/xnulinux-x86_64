/* SPDX-License-Identifier: GPL-2.0-only */
/* Exercise the loader's actual arena geometry and EFI descriptors.
 * No RAM is allocated or dereferenced: physical values are test inputs. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../xnu-ko/ram_arena.h"

#define PAGE UINT64_C(4096)
#define MiB (UINT64_C(1) << 20)
#define ALIGN_2M (2 * MiB)
#define WINDOW (1000 * MiB)
#define VML UINT64_C(0xffffff8000100000)
#define IMAGE UINT64_C(0x178a768)
#define BASE (256 * MiB)
#define CANARY UINT64_C(0x1122334455667788)

struct guarded_map {
    uint64_t before;
    struct x86_efi_memory_range entry[2];
    uint64_t after;
};

static struct xnu_ram_layout valid_plan_at(uint64_t bytes, uint64_t image,
    uint64_t vmlow)
{
    struct xnu_ram_layout l = {0};
    assert(xnu_ram_plan(bytes, image, vmlow, vmlow + image, &l) == 0);
    l.pa = BASE;
    assert(l.size == bytes && l.image_size == image);
    assert(l.kc_offset >= 4 * PAGE && l.kc_offset % PAGE == 0);
    assert(l.link_mod == vmlow % ALIGN_2M);
    assert((l.pa + l.kc_offset) % ALIGN_2M == l.link_mod);
    assert(l.min_pa % ALIGN_2M == 0);
    assert(l.min_pa >= vmlow + image - XNU_RAM_KERNEL_VA + 8 * MiB);
    assert(XNU_RAM_BA_OFFSET + XNU_RAM_BA_SIZE <= XNU_RAM_EFI_OFFSET);
    assert(XNU_RAM_EFI_OFFSET + PAGE <= XNU_RAM_DT_OFFSET);
    assert(XNU_RAM_DT_OFFSET + PAGE <= l.kc_offset);
    assert(l.image_aligned == (image + PAGE - 1) / PAGE * PAGE);
    assert(l.image_aligned % PAGE == 0);
    assert(l.kc_size == l.image_aligned + 8 * MiB);
    assert(l.scratch_offset == l.kc_offset + l.image_aligned);
    assert(l.free_offset == l.kc_offset + l.kc_size);
    assert(l.free_offset < l.size && l.size - l.free_offset >= 64 * MiB);
    return l;
}

static struct xnu_ram_layout valid_plan(uint64_t bytes, uint64_t image)
{
    return valid_plan_at(bytes, image, VML);
}

static void check_map(const struct xnu_ram_layout *l)
{
    struct guarded_map m;
    memset(&m, 0xa5, sizeof(m));
    m.before = m.after = CANARY;
    unsigned int count = 0;
    struct xnu_ram_layout original = *l;
    assert(xnu_ram_efi_map(l, m.entry, 2, &count) == 0);
    assert(count == 2 && m.before == CANARY && m.after == CANARY);
    assert(memcmp(&original, l, sizeof(original)) == 0);

    const struct x86_efi_memory_range *r = m.entry;
    assert(r[0].type == X86_EFI_RESERVED_MEMORY_TYPE);
    assert(r[1].type == X86_EFI_CONVENTIONAL_MEMORY);
    assert(r[0].physical_start == l->pa);
    assert(r[0].number_of_pages == l->kc_offset / PAGE);
    assert(r[1].physical_start == l->pa + l->kc_offset);
    assert(r[1].number_of_pages == (l->size - l->kc_offset) / PAGE);

    /* A sorted, exhaustive partition of precisely the owned arena:
     * neither holes marked usable nor descriptors reaching outside it. */
    uint64_t next = l->pa;
    for (unsigned int i = 0; i < count; ++i) {
        assert(r[i].pad == 0 && r[i].virtual_start == 0);
        assert(r[i].attribute == UINT64_C(8)); /* write-back, non-runtime */
        assert(r[i].physical_start == next);
        assert(r[i].number_of_pages > 0);
        assert(r[i].number_of_pages <= (l->pa + l->size - next) / PAGE);
        next += r[i].number_of_pages * PAGE;
    }
    assert(next == l->pa + l->size);
    assert(r[0].number_of_pages + r[1].number_of_pages == l->size / PAGE);

    /* XNU uses first_avail to separate boot-allocated pages from free pages
     * within a conventional span. The copied image and every hypothetical
     * scratch-page first_avail are managed (not firmware-owned), and every
     * byte after the bootstrap scratch belongs to the free arena. */
    uint64_t managed = r[1].physical_start;
    uint64_t managed_end = managed + r[1].number_of_pages * PAGE;
    assert(managed == l->pa + l->kc_offset);
    assert(managed + l->image_aligned == l->pa + l->scratch_offset);
    for (uint64_t used = PAGE; used <= 8 * MiB; used += PAGE) {
        uint64_t first_avail = l->pa + l->scratch_offset + used;
        assert(first_avail > managed && first_avail <= managed_end);
        assert(managed_end - first_avail >= 64 * MiB);
    }
}

static void reject_plan(uint64_t bytes, uint64_t image, uint64_t lo, uint64_t hi)
{
    struct xnu_ram_layout l;
    memset(&l, 0xa5, sizeof(l));
    assert(xnu_ram_plan(bytes, image, lo, hi, &l) < 0);
}

static void reject_map(const struct xnu_ram_layout *l)
{
    struct guarded_map m;
    memset(&m, 0xa5, sizeof(m));
    m.before = m.after = CANARY;
    unsigned int count = 0;
    struct xnu_ram_layout original = *l;
    struct x86_efi_memory_range entries[2];
    memcpy(entries, m.entry, sizeof(entries));
    assert(xnu_ram_efi_map(l, m.entry, 2, &count) < 0);
    assert(count == 0 && m.before == CANARY && m.after == CANARY);
    assert(memcmp(entries, m.entry, sizeof(entries)) == 0);
    assert(memcmp(&original, l, sizeof(original)) == 0);
}

#define REJECT_FIELD(field, value) do { \
    struct xnu_ram_layout invalid = plan; \
    invalid.field = (value); \
    reject_map(&invalid); \
} while (0)

int main(void)
{
    struct xnu_ram_layout plan = valid_plan(256 * MiB, IMAGE);
    check_map(&plan);
    struct xnu_ram_layout l = valid_plan(256 * MiB, 24 * MiB);
    check_map(&l);
    l = valid_plan(256 * MiB, 24 * MiB + 1);
    check_map(&l);
    l = valid_plan(512 * MiB, IMAGE);
    check_map(&l);
    /* Images with low bits too close to the metadata must consume a
     * full extra aligned prefix, not overlap boot arguments or DT. */
    l = valid_plan_at(256 * MiB, IMAGE, XNU_RAM_KERNEL_VA + ALIGN_2M);
    assert(l.kc_offset == ALIGN_2M);
    check_map(&l);
    l = valid_plan_at(256 * MiB, IMAGE, XNU_RAM_KERNEL_VA + ALIGN_2M + PAGE);
    assert(l.kc_offset == ALIGN_2M + PAGE);
    check_map(&l);
    l = valid_plan_at(256 * MiB, IMAGE, XNU_RAM_KERNEL_VA + ALIGN_2M + 4*PAGE);
    assert(l.kc_offset == 4*PAGE);
    check_map(&l);
    l = plan;
    l.pa = WINDOW - l.size; /* end exactly at the bootstrap PT limit */
    check_map(&l);

    reject_plan(0, IMAGE, VML, VML + IMAGE);
    reject_plan(64 * MiB, IMAGE, VML, VML + IMAGE); /* no free >=64MiB */
    reject_plan(256 * MiB + 1, IMAGE, VML, VML + IMAGE);
    reject_plan(UINT64_MAX, IMAGE, VML, VML + IMAGE);
    reject_plan(WINDOW, IMAGE, VML, VML + IMAGE);
    reject_plan(256 * MiB, IMAGE, XNU_RAM_KERNEL_VA + WINDOW,
        XNU_RAM_KERNEL_VA + WINDOW + IMAGE);
    reject_plan(256 * MiB, 0, VML, VML);
    reject_plan(256 * MiB, IMAGE, VML, VML - PAGE);
    reject_plan(256 * MiB, IMAGE - 1, VML, VML + IMAGE);
    reject_plan(256 * MiB, IMAGE, VML + 1, VML + IMAGE + 1);
    reject_plan(256 * MiB, IMAGE, UINT64_C(0x100000), UINT64_C(0x100000) + IMAGE);
    reject_plan(256 * MiB, UINT64_MAX, VML, VML - 1);

    /* Impossible, inconsistent or overlapping geometry cannot be published
     * even if a caller bypasses the planner. */
    REJECT_FIELD(pa, 0);
    REJECT_FIELD(pa, BASE + PAGE);
    REJECT_FIELD(pa, plan.min_pa - ALIGN_2M);
    REJECT_FIELD(min_pa, plan.min_pa + PAGE);
    REJECT_FIELD(link_mod, ALIGN_2M);
    REJECT_FIELD(link_mod, 1);
    REJECT_FIELD(link_mod, UINT64_MAX);
    REJECT_FIELD(pa, WINDOW - plan.size + ALIGN_2M);
    REJECT_FIELD(pa, UINT64_MAX - ALIGN_2M + 1);
    REJECT_FIELD(size, 0);
    REJECT_FIELD(size, plan.size - PAGE);
    REJECT_FIELD(size, UINT64_MAX - ALIGN_2M + 1);
    REJECT_FIELD(kc_offset, 0);
    REJECT_FIELD(kc_offset, 3 * PAGE);
    REJECT_FIELD(kc_offset, plan.kc_offset + 1);
    REJECT_FIELD(kc_offset, plan.size);
    REJECT_FIELD(kc_offset, UINT64_MAX - PAGE + 1);
    REJECT_FIELD(image_size, 0);
    REJECT_FIELD(image_size, UINT64_MAX);
    REJECT_FIELD(image_aligned, plan.image_aligned - PAGE);
    REJECT_FIELD(image_aligned, UINT64_MAX);
    REJECT_FIELD(kc_size, plan.kc_size - PAGE);
    REJECT_FIELD(kc_size, plan.size);
    REJECT_FIELD(scratch_offset, plan.kc_offset); /* overlaps copied image */
    REJECT_FIELD(scratch_offset, plan.scratch_offset + PAGE);
    REJECT_FIELD(free_offset, plan.scratch_offset); /* overlaps scratch */
    REJECT_FIELD(free_offset, plan.free_offset + PAGE);
    REJECT_FIELD(free_offset, plan.size);
    REJECT_FIELD(free_offset, UINT64_MAX);

    /* Arena too small after metadata, image and scratch. */
    l = plan;
    l.size = (plan.free_offset + 64 * MiB - 1) / ALIGN_2M * ALIGN_2M;
    assert(l.size < plan.free_offset + 64 * MiB);
    reject_map(&l);

    /* Too-small output buffer must fail without reaching its guard word. */
    struct {
        struct x86_efi_memory_range entry;
        uint64_t after;
    } one = {.after = CANARY};
    unsigned int count = 0;
    assert(xnu_ram_efi_map(&plan, &one.entry, 1, &count) < 0);
    assert(count == 0 && one.after == CANARY);
    assert(xnu_ram_efi_map(NULL, &one.entry, 1, &count) < 0);
    assert(xnu_ram_efi_map(&plan, NULL, 2, &count) < 0);
    assert(xnu_ram_efi_map(&plan, &one.entry, 1, NULL) < 0);

    puts("PASS: actual owned EFI arena partition, reserved metadata, managed KC/scratch and bounds");
    return 0;
}
