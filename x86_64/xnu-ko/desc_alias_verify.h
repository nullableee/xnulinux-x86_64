/* SPDX-License-Identifier: APSL-2.0 */
#ifndef XNU_DESC_ALIAS_VERIFY_H
#define XNU_DESC_ALIAS_VERIFY_H

#include "boot_pt_verify.h"
#include "../include/kernel_tables_snapshot.h"

/* A bounded BSP bootstrap descriptor proof, not a general guest memory
 * translator. Current GDT/TSS/LDT/IDT objects are at most one page.
 * Allow a short cross-page span without accepting an unbounded limit. */
#define XNU_DESC_ALIAS_MAX_SIZE (4ULL * XNU_BOOT_PT_PAGE)
#define XNU_DESC_PTE_PRESENT   0x001ULL
#define XNU_DESC_PTE_WRITABLE  0x002ULL
#define XNU_DESC_PTE_ACCESSED  0x020ULL
#define XNU_DESC_PTE_DIRTY     0x040ULL
#define XNU_DESC_PTE_NX        (1ULL << 63)
#define XNU_DESC_PTE_FLAGS     (XNU_DESC_PTE_PRESENT | XNU_DESC_PTE_WRITABLE | \
    XNU_DESC_PTE_ACCESSED | XNU_DESC_PTE_DIRTY | XNU_DESC_PTE_NX)

/*
 * Prove that a guest descriptor alias maps EXACTLY a trusted object in the
 * copied KC image. image_offset and span must come from the loader's
 * validated symbol/descriptor extent, not an unchecked guest address or
 * descriptor limit. The current CR3 must be the one captured at upcall
 * entry. All intermediate tables are read from the ledger's owned scratch
 * tail, never via a guest VA or a general physical mapping.
 *
 * This is intentionally separate from the executable bridge-mapping check:
 * both canonical and double-mapped descriptor data must be present,
 * supervisor and writable, but NX is permitted. For the DBLMAP data alias,
 * require_nx=1 additionally proves effective NX on every covered page.
 * The bootstrap canonical copy may not yet be NX, so require_nx=0 accepts
 * either state for that alias. No large pages, unexpected memory-type
 * attributes or software flags are accepted in these bootstrap tables.
 */
static inline int
xnu_verify_boot_image_alias(const struct xnu_kernel_tables_snapshot *ledger,
    uint64_t captured_cr3, uint64_t alias_va, uint64_t image_offset,
    uint64_t span, int require_nx)
{
	uint64_t va, last_va, expected_pa;

	if (!xnu_kernel_tables_layout_valid(ledger) ||
	    ((uintptr_t)ledger->kc_va & (XNU_BOOT_PT_PAGE - 1)) ||
	    ledger->kc_pa > XNU_BOOT_PT_PFN ||
	    ledger->kc_size - XNU_BOOT_PT_PAGE >
	    XNU_BOOT_PT_PFN - ledger->kc_pa ||
	    ledger->kc_size > (uint64_t)(~(uintptr_t)0) -
	    (uintptr_t)ledger->kc_va ||
	    (require_nx != 0 && require_nx != 1) ||
	    !span || span > XNU_DESC_ALIAS_MAX_SIZE ||
	    image_offset >= ledger->tail_offset ||
	    span > ledger->tail_offset - image_offset ||
	    alias_va < 0xffff800000000000ULL ||
	    span - 1 > ~(uint64_t)0 - alias_va ||
	    ((alias_va ^ image_offset) & (XNU_BOOT_PT_PAGE - 1)) ||
	    !captured_cr3 || (captured_cr3 & ~XNU_BOOT_PT_PFN))
		return -EINVAL;

	va = alias_va & ~(XNU_BOOT_PT_PAGE - 1);
	last_va = (alias_va + span - 1) & ~(XNU_BOOT_PT_PAGE - 1);
	expected_pa = ledger->kc_pa +
	    (image_offset & ~(XNU_BOOT_PT_PAGE - 1));

	for (;;) {
		uint64_t table_pa = captured_cr3;
		int effective_nx = 0;
		int shift;

		for (shift = 39; shift >= 12; shift -= 9) {
			const uint64_t *table = xnu_boot_pt_table(ledger->kc_va,
			    ledger->kc_pa, ledger->kc_size,
			    ledger->tail_offset, table_pa);
			uint64_t entry;

			if (!table)
				return -ERANGE;
#ifdef __KERNEL__
			entry = READ_ONCE(table[(va >> shift) & 0x1ffULL]);
#else
			entry = table[(va >> shift) & 0x1ffULL];
#endif
			if ((entry & (XNU_DESC_PTE_PRESENT | XNU_DESC_PTE_WRITABLE)) !=
			    (XNU_DESC_PTE_PRESENT | XNU_DESC_PTE_WRITABLE) ||
			    (entry & ~(XNU_BOOT_PT_PFN | XNU_DESC_PTE_FLAGS)))
				return -EACCES;
			if (entry & XNU_DESC_PTE_NX)
				effective_nx = 1;
			table_pa = entry & XNU_BOOT_PT_PFN;
		}
		if (table_pa != expected_pa)
			return -EFAULT;
		if (require_nx && !effective_nx)
			return -EACCES;
		if (va == last_va)
			break;
		va += XNU_BOOT_PT_PAGE;
		expected_pa += XNU_BOOT_PT_PAGE;
	}
	return 0;
}

#endif
