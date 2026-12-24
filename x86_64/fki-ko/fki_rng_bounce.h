/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FKI_RNG_BOUNCE_H
#define FKI_RNG_BOUNCE_H

#include "fki.h"
#include "../include/kernel_tables_snapshot.h"
#include "../include/linux64_abi_x86_64.h"
#ifdef __KERNEL__
#include <linux/errno.h>
#else
#include <errno.h>
#endif

/* The single reply mailbox is an exact page inside the copied image, not
 * the metadata prefix, scratch tail, world stacks, or a bridge alias. The
 * loader has additionally checked its named writable Mach-O section. */
static inline int
fki_rng_bounce_layout_valid(const struct xnu_kernel_tables_snapshot *l)
{
	const struct xnu_descriptor_layout *d;
	uint64_t off, va, pa;
	unsigned int i;

	if (!xnu_kernel_tables_layout_valid(l) || !l->verify_rng ||
	    ((uintptr_t)l->kc_va & (LINUX64_REPLY_PAGE_SIZE - 1U)) ||
	    l->kc_size > (uint64_t)(~(uintptr_t)0) - (uintptr_t)l->kc_va)
		return 0;
	d = &l->desc;
	off = l->rng_offset;
	if (!off || ((off | d->image_base) & (LINUX64_REPLY_PAGE_SIZE - 1U)) ||
	    !d->image_size || d->image_size > l->tail_offset ||
	    d->image_base < 0xffff800000000000ULL ||
	    d->image_size > ~(uint64_t)0 - d->image_base ||
	    off >= d->image_size || LINUX64_REPLY_PAGE_SIZE > d->image_size - off ||
	    off == (d->gdt & ~4095ULL) || off == (d->tss & ~4095ULL) ||
	    off == (d->early_idt & ~4095ULL) || off == (d->idt & ~4095ULL) ||
	    off == (d->ldt & ~4095ULL) || off == (d->smoke_root & ~4095ULL))
		return 0;
	va = d->image_base + off;
	pa = l->kc_pa + off;
	for (i = 0; i < l->expected.count; ++i)
		if (!l->expected.pa[i] || l->expected.va[i] < 0xffff800000000000ULL ||
		    ((l->expected.va[i] | l->expected.pa[i]) & 4095ULL) ||
		    l->expected.va[i] == va || l->expected.pa[i] == pa)
			return 0;
	return 1;
}

/* The guest is parked on its single BSP and Linux owns the CPU. `capture`
 * is a private hardware snapshot of the gate, not a guest-provided address.
 * Verify the exact fixed page's live root/PFN/writability before accessing
 * even the completion word. On rejection do not change the page or output. */
static inline int
fki_reply_slot(const struct xnu_kernel_tables_snapshot *l,
    const struct fki_x86_state *capture, uint64_t tables_root,
    unsigned int stage, unsigned char **out)
{
	unsigned char *page;
	int err;
	if (!capture || !out || stage > XNU_DESC_STAGE_READY ||
	    !fki_rng_bounce_layout_valid(l))
		return -EINVAL;
	if (stage == XNU_DESC_STAGE_BOOT) {
		if (tables_root || !l->desc.boot_pt_pa ||
		    (capture->cr3 != l->desc.boot_pt_pa &&
		    (!l->desc.smoke_root || l->desc.smoke_root >= l->desc.image_size ||
		    capture->cr3 != l->kc_pa + l->desc.smoke_root)))
			return -EINVAL;
	} else if (!tables_root || capture->cr3 != tables_root) {
		return -EINVAL;
	}
	err = l->verify_rng(l, capture, tables_root, stage);
	if (err)
		return err;
	page = (unsigned char *)l->kc_va + l->rng_offset;
	if (__atomic_load_n((uint64_t *)page, __ATOMIC_ACQUIRE))
		return -EBUSY;
	*out = page;
	return 0;
}

/* A host fill callback must validate its own inputs before its first write.
 * No write, including the completion word, occurs on any invalid request. */
static inline int
fki_rng_bounce(const struct xnu_kernel_tables_snapshot *l,
    const struct fki_x86_state *capture, uint64_t tables_root,
    unsigned int stage, unsigned long call, unsigned long a1, unsigned long a2,
    int (*fill)(void *, unsigned int))
{
	unsigned char *page;
	int err;

	if (!fill || a2 || !a1 ||
	    (call != LINUX64_CALL_RANDOM && call != LINUX64_CALL_WALLCLOCK) ||
	    a1 > LINUX64_REPLY_MAX_BYTES ||
	    (call == LINUX64_CALL_WALLCLOCK && a1 != LINUX64_WALLCLOCK_BYTES))
		return -EINVAL;
	err = fki_reply_slot(l, capture, tables_root, stage, &page);
	if (err)
		return err;
	err = fill(page + LINUX64_REPLY_HEADER_SIZE, (unsigned int)a1);
	if (err)
		return err;
	/* Ensure real payload writes are visible before guest observes success.
	 * The exact token also detects old hosts that ignored scalar requests. */
	__atomic_store_n((uint64_t *)page, ((uint64_t)call << 32) | a1, __ATOMIC_RELEASE);
	return 0;
}

#endif
