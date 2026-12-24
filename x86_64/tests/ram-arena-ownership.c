/* SPDX-License-Identifier: GPL-2.0-only */
/* Exercise the loader's actual arena acquisition/release helper using
 * synthetic physical and virtual addresses. No RAM pool is allocated. */
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "../xnu-ko/ram_arena.h"

#define PAGE UINT64_C(4096)
#define MiB  UINT64_C(1048576)
#define BIG  (2 * MiB)
#define WINDOW (1000 * MiB)
#define XNUVA UINT64_C(0xffffff8000000000)
#define VLOW (XNUVA + MiB)
#define IMG UINT64_C(0x178a608)
#define VHIGH (VLOW + IMG)
#define TOTAL (128 * MiB)
#define OWN_PA (128 * MiB + PAGE)
#define OWN_VA UINT64_C(0x0000100000000000)

static struct fki_region issued;
static unsigned alloc_attempts, free_attempts, physical_releases;
static int live, fail;
static uint64_t requested, plan_pa, plan_va;
static int64_t size_delta;
static int no_handle;

static int empty(const struct fki_region *r)
{
    return !r->va && !r->pa && !r->size && !r->handle;
}

static int exact_owner(const struct fki_region *a, const struct fki_region *b)
{
    return a->va == b->va && a->pa == b->pa &&
        a->size == b->size && a->handle == b->handle;
}

static void reset(void)
{
    assert(!live);
    memset(&issued, 0, sizeof(issued));
    alloc_attempts = free_attempts = physical_releases = 0;
    requested = 0;
    plan_pa = OWN_PA;
    plan_va = OWN_VA;
    size_delta = 0;
    fail = no_handle = 0;
}

int fki_x86_shared_alloc(unsigned long size, struct fki_region *out)
{
    assert(out && empty(out) && !live);
    ++alloc_attempts;
    requested = size;
    if (fail)
        return fail;
    issued.va = (void *)(uintptr_t)plan_va;
    issued.pa = plan_pa;
    issued.size = (uint64_t)size + size_delta;
    issued.handle = no_handle ? NULL : &issued;
    *out = issued;
    live = 1;
    return 0;
}

void fki_x86_shared_free(struct fki_region *owner)
{
    if (!owner || empty(owner))
        return;
    ++free_attempts;
    /* Free must target the original allocation, with its exact size,
     * base and handle. An interior view, guessed size or duplicate free
     * is a real test failure, not a tolerated mock no-op. */
    assert(live && exact_owner(owner, &issued));
    ++physical_releases;
    live = 0;
    memset(owner, 0, sizeof(*owner));
}

static int acquire(struct fki_region *owner, struct xnu_ram_layout *layout)
{
    return xnu_ram_acquire(TOTAL, IMG, VLOW, VHIGH, owner, layout);
}

static void check_layout(const struct fki_region *owner,
    const struct xnu_ram_layout *layout, uint64_t total,
    uint64_t vmlow, uint64_t image_size)
{
    assert(live && exact_owner(owner, &issued) && owner->handle);
    assert(requested == total + BIG && owner->size == requested);
    assert(layout->pa >= owner->pa && !(layout->pa & (BIG - 1)));
    assert(layout->size == total && layout->pa <= WINDOW && total <= WINDOW - layout->pa);
    uint64_t skipped = layout->pa - owner->pa;
    assert(skipped < BIG && skipped <= owner->size);
    assert(layout->size <= owner->size - skipped);
    assert(layout->kc_offset >= 4 * PAGE && layout->kc_offset < layout->size);
    assert((layout->kc_offset & (BIG - 1)) == (vmlow & (BIG - 1)));
    assert(layout->image_size == image_size);
    assert(layout->image_aligned >= image_size && layout->image_aligned - image_size < PAGE);
    assert(!(layout->image_aligned & (PAGE - 1)));
    assert(layout->kc_size == layout->image_aligned + XNU_RAM_SCRATCH);
    assert(layout->kc_size <= layout->size - layout->kc_offset);
    assert(layout->scratch_offset == layout->kc_offset + layout->image_aligned);
    assert(layout->free_offset == layout->scratch_offset + XNU_RAM_SCRATCH);
    assert(XNU_RAM_BA_OFFSET + XNU_RAM_BA_SIZE <= XNU_RAM_EFI_OFFSET);
    assert(XNU_RAM_EFI_OFFSET + PAGE <= XNU_RAM_DT_OFFSET);
    assert(XNU_RAM_DT_OFFSET + PAGE <= layout->kc_offset);
    assert(layout->free_offset <= layout->size && layout->size - layout->free_offset >= 64 * MiB);

    /* Each validated view is inside the same original synthetic VA range
     * as its corresponding physical span. No test dereferences any of it. */
    assert(skipped <= UINTPTR_MAX - (uintptr_t)owner->va);
    uintptr_t carved = (uintptr_t)owner->va + skipped;
    assert(layout->size <= UINTPTR_MAX - carved);
    assert(carved + layout->kc_offset >= carved);
    assert(carved + layout->free_offset <= carved + layout->size);
}

static void release_twice(struct fki_region *owner, unsigned expected)
{
    xnu_ram_release(owner);
    assert(empty(owner) && !live && physical_releases == expected);
    xnu_ram_release(owner);
    assert(empty(owner) && !live && physical_releases == expected);
}

static void valid(uint64_t owner_pa, uint64_t vmlow, uint64_t image_size)
{
    struct fki_region owner = {0};
    struct xnu_ram_layout layout = {0};
    reset();
    plan_pa = owner_pa;
    assert(xnu_ram_acquire(TOTAL, image_size, vmlow, vmlow + image_size,
        &owner, &layout) == 0);
    check_layout(&owner, &layout, TOTAL, vmlow, image_size);
    /* Refusing acquisition over a live owner must leave its handle
     * available for the one and only real release. */
    const struct fki_region old = owner;
    const struct xnu_ram_layout old_layout = layout;
    assert(xnu_ram_acquire(TOTAL, image_size, vmlow, vmlow + image_size,
        &owner, &layout) != 0);
    assert(exact_owner(&owner, &old) && alloc_attempts == 1 && live);
    assert(memcmp(&layout, &old_layout, sizeof(layout)) == 0);
    release_twice(&owner, 1);
}

static void invalid_request(uint64_t total, uint64_t image_size,
    uint64_t low, uint64_t high)
{
    struct fki_region owner = {0};
    struct xnu_ram_layout layout = {0};
    reset();
    assert(xnu_ram_acquire(total, image_size, low, high, &owner, &layout) != 0);
    assert(empty(&owner) && !live && !layout.pa && !layout.size);
    /* Early parameter validation must not call a physical allocator. */
    assert(!alloc_attempts && !free_attempts);
}

static void invalid_return(void)
{
    struct fki_region owner = {0};
    struct xnu_ram_layout layout = {0};
    assert(acquire(&owner, &layout) != 0);
    assert(alloc_attempts == 1 && free_attempts == 1 && !live);
    assert(empty(&owner) && !layout.pa && !layout.size);
    release_twice(&owner, 1);
}

int main(void)
{
    /* Aligned owner, maximal carve prefix, and several linked modulo-2MiB
     * placements. The helper must never consume the 2MiB alignment slack
     * outside the advertised arena size. */
    valid(128 * MiB, VLOW, IMG);
    valid(OWN_PA, VLOW, IMG);
    valid(OWN_PA, XNUVA + 2 * MiB, IMG);
    valid(OWN_PA, XNUVA + MiB + PAGE, IMG);
    valid(WINDOW - TOTAL - BIG + PAGE, VLOW, IMG); /* carved end == WINDOW */

    invalid_request(0, IMG, VLOW, VHIGH);
    invalid_request(TOTAL + PAGE, IMG, VLOW, VHIGH);
    invalid_request(64 * MiB, IMG, VLOW, VHIGH);
    invalid_request(1024 * MiB, IMG, VLOW, VHIGH);
    invalid_request(UINT64_MAX & ~(BIG - 1), IMG, VLOW, VHIGH);
    invalid_request(TOTAL, 0, VLOW, VLOW);
    invalid_request(TOTAL, IMG, XNUVA - PAGE, XNUVA - PAGE + IMG);
    invalid_request(TOTAL, IMG, VLOW, VLOW - PAGE);
    invalid_request(TOTAL, IMG, VLOW + 1, VHIGH + 1);
    invalid_request(TOTAL, IMG, VLOW, VHIGH + PAGE);

    /* Allocator error returns no owner. No release of an unallocated pool. */
    struct fki_region owner = {0};
    struct xnu_ram_layout layout = {0};
    reset();
    fail = -ENOMEM;
    assert(acquire(&owner, &layout) != 0);
    assert(alloc_attempts == 1 && !free_attempts && !live);
    assert(empty(&owner) && !layout.pa && !layout.size);
    release_twice(&owner, 0);

    /* Bad successful allocator returns must roll back exactly once. */
    reset(); plan_pa = PAGE; invalid_return();
    reset(); plan_pa = OWN_PA + 1; invalid_return();
    reset(); plan_pa = WINDOW - TOTAL + PAGE; invalid_return();
    reset(); plan_pa = UINT64_MAX - PAGE + 1; invalid_return();
    reset(); plan_va = OWN_VA + 1; invalid_return();
    reset(); plan_va = UINT64_MAX - PAGE + 1; invalid_return();
    reset(); size_delta = -(int64_t)PAGE; invalid_return();
    reset(); size_delta = PAGE; invalid_return();
    reset(); no_handle = 1; invalid_return();

    puts("PASS: actual RAM arena acquire/release tracks only original owners, cap and window, fail rollback");
    return 0;
}
