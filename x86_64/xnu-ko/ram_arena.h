/* SPDX-License-Identifier: APSL-2.0 */
/* One Linux-owned contiguous arena for the current hosted XNU boot. */
#ifndef XNU_RAM_ARENA_H
#define XNU_RAM_ARENA_H

#include "../include/boot_args_x86_64.h"
#include "../fki-ko/fki.h"
#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/stddef.h>
#else
#include <errno.h>
#include <stddef.h>
#endif

#define XNU_RAM_PAGE       4096ULL
#define XNU_RAM_ALIGN      (2ULL << 20)
/* XNU's existing NKPT=500 bootstrap PTs cover 1000MiB, not a full GiB. */
#define XNU_RAM_LIMIT      (1000ULL << 20)
#define XNU_RAM_SCRATCH    (8ULL << 20)
#define XNU_RAM_MIN_FREE   (64ULL << 20)
#define XNU_RAM_KERNEL_VA  0xffffff8000000000ULL
#define XNU_RAM_BA_OFFSET  0ULL
#define XNU_RAM_BA_SIZE    (2 * XNU_RAM_PAGE)
#define XNU_RAM_EFI_OFFSET XNU_RAM_BA_SIZE
#define XNU_RAM_DT_OFFSET  (XNU_RAM_EFI_OFFSET + XNU_RAM_PAGE)
#define XNU_RAM_PREFIX_MIN (XNU_RAM_DT_OFFSET + XNU_RAM_PAGE)

/* All offsets are from the aligned, exposed arena (not the backing
 * allocation). Only owner has a freeable handle; layout contains no
 * pointers and is safe to exercise without real allocations. */
struct xnu_ram_layout {
	uint64_t pa, size;
	uint64_t kc_offset, image_size, image_aligned, kc_size;
	uint64_t scratch_offset, free_offset;
	uint64_t min_pa, link_mod;
};

static inline int
xnu_ram_plan(uint64_t total, uint64_t image_size, uint64_t vmlow,
    uint64_t vmhigh, struct xnu_ram_layout *layout)
{
	struct xnu_ram_layout plan = { 0 };
	uint64_t link_end;

	if (!layout || !image_size || !total ||
	    (total & (XNU_RAM_ALIGN - 1)) || total > XNU_RAM_LIMIT ||
	    vmlow < XNU_RAM_KERNEL_VA || (vmlow & (XNU_RAM_PAGE - 1)) ||
	    vmhigh <= vmlow || vmhigh - vmlow != image_size ||
	    vmhigh - XNU_RAM_KERNEL_VA > XNU_RAM_LIMIT - XNU_RAM_SCRATCH)
		return -EINVAL;
	link_end = vmhigh - XNU_RAM_KERNEL_VA;
	plan.min_pa = (link_end + XNU_RAM_SCRATCH + XNU_RAM_ALIGN - 1) &
	    ~(XNU_RAM_ALIGN - 1);
	/* No overlap between the real arena's static aliases and the linked
	 * kernel image/scratch virtual footprint. */
	if (plan.min_pa > XNU_RAM_LIMIT - total)
		return -ERANGE;
	plan.size = total;
	plan.image_size = image_size;
	plan.image_aligned = (image_size + XNU_RAM_PAGE - 1) &
	    ~(XNU_RAM_PAGE - 1);
	plan.link_mod = vmlow & (XNU_RAM_ALIGN - 1);
	/* Preserve KC PA/VA congruence for any aligned large text mapping,
	 * while reserving enough space for BA/EFI/DT in the prefix. */
	plan.kc_offset = plan.link_mod;
	if (plan.kc_offset < XNU_RAM_PREFIX_MIN)
		plan.kc_offset += XNU_RAM_ALIGN;
	plan.kc_size = plan.image_aligned + XNU_RAM_SCRATCH;
	plan.scratch_offset = plan.kc_offset + plan.image_aligned;
	plan.free_offset = plan.kc_offset + plan.kc_size;
	if (plan.free_offset > total ||
	    total - plan.free_offset < XNU_RAM_MIN_FREE)
		return -ENOMEM;
	*layout = plan;
	return 0;
}

static inline void
xnu_ram_release(struct fki_region *owner)
{
	if (owner) {
		if (owner->va || owner->handle || owner->pa || owner->size)
			fki_x86_shared_free(owner);
		*owner = (struct fki_region){ 0 };
	}
}

static inline int
xnu_ram_acquire(uint64_t total, uint64_t image_size, uint64_t vmlow,
    uint64_t vmhigh, struct fki_region *owner, struct xnu_ram_layout *layout)
{
	struct fki_region tmp = { 0 };
	struct xnu_ram_layout plan;
	uint64_t offset;
	int err;

	if (!owner || !layout || owner->va || owner->handle ||
	    owner->pa || owner->size)
		return -EINVAL;
	*layout = (struct xnu_ram_layout){ 0 };
	err = xnu_ram_plan(total, image_size, vmlow, vmhigh, &plan);
	if (err)
		return err;
	/* One bounded allocation; the extra 2MiB only permits aligning the
	 * exposed arena. Never retry by silently reducing guest capacity. */
	err = fki_x86_shared_alloc(total + XNU_RAM_ALIGN, &tmp);
	if (err)
		goto fail;
	if (!tmp.va || !tmp.handle || !tmp.pa ||
	    ((tmp.pa | (uintptr_t)tmp.va) & (XNU_RAM_PAGE - 1)) ||
	    tmp.size != total + XNU_RAM_ALIGN ||
	    tmp.pa > XNU_RAM_LIMIT ||
	    tmp.size > (uint64_t)(~(uintptr_t)0) - (uintptr_t)tmp.va) {
		err = -ERANGE;
		goto fail;
	}
	offset = (XNU_RAM_ALIGN - (tmp.pa & (XNU_RAM_ALIGN - 1))) &
	    (XNU_RAM_ALIGN - 1);
	plan.pa = tmp.pa + offset;
	if (offset > tmp.size || total > tmp.size - offset ||
	    plan.pa < plan.min_pa || plan.pa > XNU_RAM_LIMIT - total) {
		err = -ERANGE;
		goto fail;
	}
	*owner = tmp;
	*layout = plan;
	return 0;
fail:
	xnu_ram_release(&tmp);
	return err;
}

static inline int
xnu_ram_efi_map(const struct xnu_ram_layout *layout,
    struct x86_efi_memory_range *map, unsigned int cap, unsigned int *count)
{
	uint64_t expected_offset;

	if (count)
		*count = 0;
	if (!layout || !map || !count || cap < 2)
		return -EINVAL;
	expected_offset = layout->link_mod;
	if (expected_offset < XNU_RAM_PREFIX_MIN)
		expected_offset += XNU_RAM_ALIGN;
	if (!layout->pa || !layout->size ||
	    ((layout->pa | layout->size | layout->min_pa) &
	    (XNU_RAM_ALIGN - 1)) ||
	    layout->size > XNU_RAM_LIMIT ||
	    layout->pa > XNU_RAM_LIMIT - layout->size ||
	    layout->pa < layout->min_pa ||
	    layout->link_mod >= XNU_RAM_ALIGN ||
	    (layout->link_mod & (XNU_RAM_PAGE - 1)) ||
	    layout->kc_offset != expected_offset ||
	    !layout->image_size || layout->image_size > layout->size ||
	    layout->image_aligned != ((layout->image_size + XNU_RAM_PAGE - 1) &
	    ~(XNU_RAM_PAGE - 1)) ||
	    layout->kc_size != layout->image_aligned + XNU_RAM_SCRATCH ||
	    layout->scratch_offset != layout->kc_offset + layout->image_aligned ||
	    layout->free_offset != layout->kc_offset + layout->kc_size ||
	    layout->free_offset > layout->size ||
	    layout->size - layout->free_offset < XNU_RAM_MIN_FREE)
		return -EINVAL;
	/* One managed span includes KC and scratch, since XNU marks the part
	 * below first_avail as occupied. Linux allocations outside this span
	 * are not reported as usable. Non-runtime EFI virtual addresses are
	 * zero; the explicit bootstrap tables own the real mappings. */
	map[0] = (struct x86_efi_memory_range) {
		.type = X86_EFI_RESERVED_MEMORY_TYPE,
		.physical_start = layout->pa,
		.number_of_pages = layout->kc_offset / XNU_RAM_PAGE,
		.attribute = 0x8, /* EFI_MEMORY_WB */
	};
	map[1] = (struct x86_efi_memory_range) {
		.type = X86_EFI_CONVENTIONAL_MEMORY,
		.physical_start = layout->pa + layout->kc_offset,
		.number_of_pages = (layout->size - layout->kc_offset) / XNU_RAM_PAGE,
		.attribute = 0x8,
	};
	*count = 2;
	return 0;
}

#endif
