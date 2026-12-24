/* SPDX-License-Identifier: APSL-2.0 */
/* Verify the shared bootstrap translations without following arbitrary PAs. */
#ifndef XNU_BOOT_PT_VERIFY_H
#define XNU_BOOT_PT_VERIFY_H

#include "../include/boot_args_x86_64.h"
#ifdef __KERNEL__
#include <linux/compiler.h>
#include <linux/errno.h>
#include <linux/stddef.h>
#else
#include <stddef.h>
#include <errno.h>
#endif

#define XNU_BOOT_PT_PAGE 4096ULL
#define XNU_BOOT_PT_PFN  0x000ffffffffff000ULL
/* All bootstrap host_map entries are supervisor, writable, and not NX.
 * The hardware may have set Accessed/Dirty; no other flag is installed. */
#define XNU_BOOT_PT_FLAGS 0x063ULL /* Present, Write, Accessed, Dirty */

/* Restrict *every* table page to the allocated, non-image KC tail. The
 * address is a host-owned base plus a checked offset, never a guest VA or
 * a physical-to-virtual mapping of arbitrary host memory. */
static inline const uint64_t *
xnu_boot_pt_table(const void *kc_va, uint64_t kc_pa, uint64_t kc_size,
    uint64_t tail_offset, uint64_t pa)
{
	uint64_t offset;

	if ((pa & (XNU_BOOT_PT_PAGE - 1)) || pa < kc_pa)
		return NULL;
	offset = pa - kc_pa;
	if (kc_size < XNU_BOOT_PT_PAGE || offset < tail_offset ||
	    offset > kc_size - XNU_BOOT_PT_PAGE)
		return NULL;
	return (const uint64_t *)((const unsigned char *)kc_va + (size_t)offset);
}

/* The boot contract uses raw, page-aligned CR3 and four-level x86_64
 * paging. Check the trusted loader's expected mappings against the live
 * guest CR3 captured on upcall entry. This is only an acknowledgement of
 * those mappings, not validation of arbitrary guest address spaces. */
static inline int
xnu_verify_boot_tables(const void *kc_va, uint64_t kc_pa, uint64_t kc_size,
    uint64_t tail_offset, uint64_t captured_cr3, uint64_t requested_cr3,
    const struct linux64_host_map *map, uint64_t *bad_va)
{
	unsigned int i;

	if (bad_va)
		*bad_va = 0;
	if (!kc_va || !map || !map->count ||
	    map->count > LINUX64_HOST_MAP_MAX ||
	    ((uintptr_t)kc_va & (XNU_BOOT_PT_PAGE - 1)) ||
	    ((kc_pa | kc_size | tail_offset) & (XNU_BOOT_PT_PAGE - 1)) ||
	    kc_size < XNU_BOOT_PT_PAGE ||
	    tail_offset > kc_size - XNU_BOOT_PT_PAGE ||
	    kc_pa > XNU_BOOT_PT_PFN ||
	    kc_size - XNU_BOOT_PT_PAGE > XNU_BOOT_PT_PFN - kc_pa ||
	    kc_size > (uint64_t)(~(uintptr_t)0) - (uintptr_t)kc_va)
		return -EINVAL;
	if (!requested_cr3 || requested_cr3 != captured_cr3 ||
	    (requested_cr3 & ~XNU_BOOT_PT_PFN))
		return -EINVAL;
	if (!xnu_boot_pt_table(kc_va, kc_pa, kc_size, tail_offset, requested_cr3))
		return -ERANGE;

	for (i = 0; i < map->count; i++) {
		uint64_t va = map->va[i], expected_pa = map->pa[i];
		uint64_t table_pa = requested_cr3;
		int shift;

		if (bad_va)
			*bad_va = va;
		/* All shared mappings must be in the canonical kernel half. */
		if (va < 0xffff800000000000ULL ||
		    (va & (XNU_BOOT_PT_PAGE - 1)) ||
		    !expected_pa || (expected_pa & ~XNU_BOOT_PT_PFN))
			return -EINVAL;

		for (shift = 39; shift >= 12; shift -= 9) {
			const uint64_t *table = xnu_boot_pt_table(kc_va, kc_pa,
			    kc_size, tail_offset, table_pa);
			uint64_t entry;

			if (!table)
				return -ERANGE;
#ifdef __KERNEL__
			entry = READ_ONCE(table[(va >> shift) & 0x1ffULL]);
#else
			entry = table[(va >> shift) & 0x1ffULL];
#endif
			/* Reject missing/readonly, user, NX, large-page, reserved,
			 * PAT or unexpected software/cache attributes. In the boot
			 * mapping builder only Present/Write (+ hardware A/D) occur. */
			if ((entry & 3ULL) != 3ULL ||
			    (entry & ~(XNU_BOOT_PT_PFN | XNU_BOOT_PT_FLAGS)))
				return -EACCES;
			table_pa = entry & XNU_BOOT_PT_PFN;
		}
		if (table_pa != expected_pa)
			return -EFAULT;
	}
	if (bad_va)
		*bad_va = 0;
	return 0;
}

#endif
