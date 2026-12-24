/* SPDX-License-Identifier: APSL-2.0 */
/* Host-only proof of the bounded descriptor alias walk. No privileged
 * instructions, physical memory reads, or live page-table modifications. */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "../xnu-ko/desc_alias_verify.h"

#define PG XNU_BOOT_PT_PAGE
#define P_W (XNU_DESC_PTE_PRESENT | XNU_DESC_PTE_WRITABLE)
#define NX XNU_DESC_PTE_NX
#define CANON 0xffffff8000100000ULL
#define DBLMAP 0xfffff6a000000000ULL
#define SLOT(va, shift) (((va) >> (shift)) & 511ULL)

enum {
	IMAGE = 4,
	ROOT = IMAGE,
	PDPT_C, PD_C, PT_C,
	PDPT_A, PD_A, PT_A,
	NPAGES
};

static _Alignas(4096) uint64_t kc[NPAGES][512];
static unsigned char unchanged[sizeof(kc)];
static struct xnu_kernel_tables_snapshot ledger;

static uint64_t page_pa(unsigned int i)
{
	return ledger.kc_pa + i * PG;
}

static void map_image(uint64_t va, unsigned int pdpt, unsigned int pd,
    unsigned int pt, uint64_t leaf_flags)
{
	unsigned int i;

	kc[ROOT][SLOT(va, 39)] = page_pa(pdpt) | P_W;
	kc[pdpt][SLOT(va, 30)] = page_pa(pd) | P_W;
	kc[pd][SLOT(va, 21)] = page_pa(pt) | P_W;
	for (i = 0; i < IMAGE; i++)
		kc[pt][SLOT(va + i * PG, 12)] = page_pa(i) | leaf_flags;
}

static void expect(int result, uint64_t root, uint64_t va, uint64_t off,
    uint64_t span, int nx)
{
	memcpy(unchanged, kc, sizeof(kc));
	assert(xnu_verify_boot_image_alias(&ledger, root, va, off, span, nx) == result);
	assert(memcmp(unchanged, kc, sizeof(kc)) == 0);
}

int main(void)
{
	uint64_t root, save, save2;
	const uint64_t off = PG - 16, span = 32; /* crosses a page */
	unsigned int alias_slot = SLOT(DBLMAP, 12);
	struct xnu_kernel_tables_snapshot good;

	ledger.kc_va = kc;
	ledger.arena_pa = 0x10000000ULL;
	ledger.arena_size = 128ULL << 20;
	ledger.kc_pa = ledger.arena_pa + 0x100000;
	ledger.kc_size = sizeof(kc);
	ledger.tail_offset = IMAGE * PG;
	ledger.expected.count = 1;
	ledger.expected.va[0] = 0xffffffffc1000000ULL;
	ledger.expected.pa[0] = 0x1000000;
	good = ledger;
	root = page_pa(ROOT);
	map_image(CANON, PDPT_C, PD_C, PT_C, P_W);
	map_image(DBLMAP, PDPT_A, PD_A, PT_A,
	    P_W | NX | XNU_DESC_PTE_ACCESSED | XNU_DESC_PTE_DIRTY);

	/* Valid canonical and data aliases map the same actual KC frames.
	 * Every covered page must be NX if requested, including the last. */
	expect(0, root, CANON + off, off, span, 0);
	expect(-EACCES, root, CANON + off, off, span, 1);
	expect(0, root, DBLMAP + off, off, span, 1);
	expect(0, root, DBLMAP, 0, IMAGE * PG, 1);
	expect(0, root, DBLMAP + IMAGE * PG - 1, IMAGE * PG - 1, 1, 1);

	save = kc[PT_A][alias_slot + 1];
	kc[PT_A][alias_slot + 1] &= ~NX;
	expect(-EACCES, root, DBLMAP + off, off, span, 1);
	/* An NX ancestor is equally effective. */
	save2 = kc[PDPT_A][SLOT(DBLMAP, 30)];
	kc[PDPT_A][SLOT(DBLMAP, 30)] |= NX;
	expect(0, root, DBLMAP + off, off, span, 1);
	kc[PDPT_A][SLOT(DBLMAP, 30)] = save2;
	kc[PT_A][alias_slot + 1] = page_pa(2) | P_W | NX;
	expect(-EFAULT, root, DBLMAP + off, off, span, 1);

	/* Reserved, user, readonly, cache/PAT and not-present leaf flags. */
	kc[PT_A][alias_slot + 1] = save | 4ULL;
	expect(-EACCES, root, DBLMAP + off, off, span, 1);
	kc[PT_A][alias_slot + 1] = save & ~XNU_DESC_PTE_WRITABLE;
	expect(-EACCES, root, DBLMAP + off, off, span, 1);
	kc[PT_A][alias_slot + 1] = save & ~XNU_DESC_PTE_PRESENT;
	expect(-EACCES, root, DBLMAP + off, off, span, 1);
	kc[PT_A][alias_slot + 1] = save | 0x80ULL;
	expect(-EACCES, root, DBLMAP + off, off, span, 1);
	kc[PT_A][alias_slot + 1] = save | 0x10ULL;
	expect(-EACCES, root, DBLMAP + off, off, span, 1);
	kc[PT_A][alias_slot + 1] = save | (1ULL << 62);
	expect(-EACCES, root, DBLMAP + off, off, span, 1);
	kc[PT_A][alias_slot + 1] = save;

	/* No large intermediate entries and no tables in image bytes or
	 * outside the scratch view, even when the PA is still in the arena. */
	save = kc[PD_A][SLOT(DBLMAP, 21)];
	kc[PD_A][SLOT(DBLMAP, 21)] |= 0x80;
	expect(-EACCES, root, DBLMAP + off, off, span, 1);
	kc[PD_A][SLOT(DBLMAP, 21)] = page_pa(0) | P_W;
	expect(-ERANGE, root, DBLMAP + off, off, span, 1);
	kc[PD_A][SLOT(DBLMAP, 21)] = page_pa(NPAGES) | P_W;
	expect(-ERANGE, root, DBLMAP + off, off, span, 1);
	kc[PD_A][SLOT(DBLMAP, 21)] = save;
	expect(-ERANGE, page_pa(0), DBLMAP + off, off, span, 1);
	expect(-ERANGE, page_pa(NPAGES), DBLMAP + off, off, span, 1);
	expect(-EINVAL, root | 1, DBLMAP + off, off, span, 1);
	expect(-EINVAL, root | NX, DBLMAP + off, off, span, 1);
	expect(-EINVAL, 0, DBLMAP + off, off, span, 1);

	/* Fail closed on malformed alias and scope before any table read. */
	expect(-EINVAL, root, off, off, span, 1);
	expect(-EINVAL, root, 0xffff7fff00000000ULL + off, off, span, 1);
	expect(-EINVAL, root, DBLMAP + off + 1, off, span, 1);
	expect(-EINVAL, root, DBLMAP + off, off, 0, 1);
	expect(-EINVAL, root, DBLMAP, 0, XNU_DESC_ALIAS_MAX_SIZE + 1, 1);
	expect(-EINVAL, root, DBLMAP + IMAGE * PG - 8, IMAGE * PG - 8, 16, 1);
	expect(-EINVAL, root, ~(uint64_t)0 - 7, PG - 8, 16, 1);
	expect(-EINVAL, root, DBLMAP, IMAGE * PG, 1, 1);
	expect(-EINVAL, root, DBLMAP, 0, 1, 2);

	ledger.kc_va = NULL;
	expect(-EINVAL, root, DBLMAP + off, off, span, 1);
	ledger = good;
	ledger.kc_va = (const void *)(~(uintptr_t)0 - (PG - 1));
	expect(-EINVAL, root, DBLMAP + off, off, span, 1);
	ledger = good;
	ledger.tail_offset = ledger.kc_size;
	expect(-EINVAL, root, DBLMAP + off, off, span, 1);
	ledger = good;
	ledger.kc_pa = ledger.arena_pa - PG;
	expect(-EINVAL, root, DBLMAP + off, off, span, 1);
	ledger = good;

	/* The descriptor proof does not change the bridge proof: a valid
	 * NX descriptor alias still fails the executable host-map gate. */
	ledger.expected.va[0] = DBLMAP;
	ledger.expected.pa[0] = page_pa(0);
	assert(xnu_verify_boot_tables(kc, ledger.kc_pa, ledger.kc_size,
	    ledger.tail_offset, root, root, &ledger.expected, NULL) != 0);
	assert(xnu_verify_boot_image_alias(&ledger, root, DBLMAP, 0, 1, 1) == 0);
	puts("PASS: descriptor aliases resolve exact KC PFNs with effective NX, bounded read-only walks");
	return 0;
}
