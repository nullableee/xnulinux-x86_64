/* SPDX-License-Identifier: APSL-2.0 */
#ifndef XNU_GUEST_DESC_VERIFY_H
#define XNU_GUEST_DESC_VERIFY_H

#include "guest_desc_bootstrap.h"
#include "desc_alias_verify.h"
#include "../fki-ko/fki.h"

/* The booter's initial tables are separately owned by its own contiguous
 * allocation, deliberately outside guest RAM and absent from guest mappings.
 * Later guest tables live only in the KC scratch. The one explicitly named
 * synthetic image root may reuse the initial lower-level tables only after
 * every PML4 slot matches the still-owned original (except hardware A/D). */
static inline int
xnu_desc_layout_valid(const struct xnu_kernel_tables_snapshot *l)
{
	const struct xnu_descriptor_layout *d;
	uint64_t off[5], span[5];
	unsigned int i, j;

	if (!xnu_kernel_tables_layout_valid(l) || ((uintptr_t)l->kc_va & 4095ULL) ||
	    l->kc_size > (uint64_t)(~(uintptr_t)0) - (uintptr_t)l->kc_va ||
	    l->kc_pa > XNU_BOOT_PT_PFN ||
	    l->kc_size - 4096ULL > XNU_BOOT_PT_PFN - l->kc_pa)
		return 0;
	d = &l->desc;
	if (!d->boot_pt_va || ((uintptr_t)d->boot_pt_va & 4095ULL) ||
	    !d->boot_pt_pa || ((d->boot_pt_pa | d->boot_pt_size | d->image_base) & 4095ULL) ||
	    d->boot_pt_size < 4096ULL || d->boot_pt_size > 8 * 1024 * 1024ULL ||
	    d->boot_pt_pa > XNU_BOOT_PT_PFN ||
	    d->boot_pt_size - 4096ULL > XNU_BOOT_PT_PFN - d->boot_pt_pa ||
	    d->boot_pt_size > (uint64_t)(~(uintptr_t)0) - (uintptr_t)d->boot_pt_va ||
	    (d->boot_pt_pa < l->arena_pa + l->arena_size &&
	    l->arena_pa < d->boot_pt_pa + d->boot_pt_size) ||
	    d->image_base < 0xffff800000000000ULL || !d->image_size ||
	    d->image_size > l->tail_offset || d->image_size > ~(uint64_t)0 - d->image_base)
		return 0;
	off[0] = d->gdt; span[0] = XNU_GDT_SIZE;
	off[1] = d->tss; span[1] = XNU_TSS_SIZE;
	off[2] = d->early_idt; span[2] = XNU_IDT_SIZE;
	off[3] = d->idt; span[3] = XNU_IDT_SIZE;
	off[4] = d->ldt; span[4] = XNU_LDT_SIZE;
	for (i = 0; i < 5; ++i) {
		if ((off[i] & 4095ULL) || off[i] >= d->image_size ||
		    span[i] > d->image_size - off[i])
			return 0;
		for (j = 0; j < i; ++j)
			if (off[i] == off[j])
				return 0;
		if (d->smoke_root && off[i] == d->smoke_root)
			return 0;
	}
	if (d->smoke_root && ((d->smoke_root & 4095ULL) ||
	    d->smoke_root >= d->image_size || 4096ULL > d->image_size - d->smoke_root))
		return 0;
	for (i = 0; i < l->expected.count; ++i)
		if (l->expected.pa[i] >= d->boot_pt_pa &&
		    l->expected.pa[i] - d->boot_pt_pa < d->boot_pt_size)
			return 0;
	return 1;
}

static inline uint64_t xnu_desc_read_pte(const uint64_t *p)
{
#ifdef __KERNEL__
	return READ_ONCE(*p);
#else
	return *p;
#endif
}

static inline int
xnu_desc_boot_alias(const struct xnu_kernel_tables_snapshot *l, uint64_t root,
    uint64_t off, uint64_t span)
{
	const struct xnu_descriptor_layout *d = &l->desc;
	const uint64_t *pml4 = d->boot_pt_va;
	uint64_t page, end, va;

	/* Caller has already validated layout and exact offsets. */
	if (root != d->boot_pt_pa) {
		const uint64_t *clone;
		unsigned int i;
		if (!d->smoke_root || root != l->kc_pa + d->smoke_root)
			return -EINVAL;
		clone = (const uint64_t *)((const unsigned char *)l->kc_va + d->smoke_root);
		for (i = 0; i < 512; ++i)
			if ((xnu_desc_read_pte(clone + i) ^ xnu_desc_read_pte(pml4 + i)) & ~0x60ULL)
				return -EACCES;
		pml4 = clone;
	}
	page = off & ~4095ULL;
	end = (off + span - 1) & ~4095ULL;
	for (;;) {
		uint64_t pa = 0;
		const uint64_t *table = pml4;
		int shift;
		va = d->image_base + page;
		for (shift = 39; shift >= 12; shift -= 9) {
			uint64_t entry = xnu_desc_read_pte(table + ((va >> shift) & 511ULL));
			if ((entry & 3ULL) != 3ULL || (entry & ~(XNU_BOOT_PT_PFN | XNU_BOOT_PT_FLAGS)))
				return -EACCES;
			pa = entry & XNU_BOOT_PT_PFN;
			if (shift > 12) {
				table = xnu_boot_pt_table(d->boot_pt_va, d->boot_pt_pa,
				    d->boot_pt_size, 0, pa);
				if (!table)
					return -ERANGE;
			}
		}
		if (pa != l->kc_pa + page)
			return -EFAULT;
		if (page == end)
			return 0;
		page += 4096ULL;
	}
}

/* Verify actual captured descriptors before reentry. Stage TABLES requires
 * the exact call-210 verified root, but the canonical early descriptors are
 * still in use. Stage READY uses the same root and the actual DBLMAP aliases,
 * and verifies a single consistent displacement for all four objects. Never
 * turn a guest pointer into a host pointer, and never write a busy descriptor
 * until the assembly is in the verified target CR3 with its own writable GDT. */
static inline int
xnu_desc_verify_guest(const struct xnu_kernel_tables_snapshot *l,
    struct fki_x86_state *s, uint64_t tables_root, unsigned int stage)
{
	const struct xnu_descriptor_layout *d;
	const unsigned char *gdt, *task, *ldt;
	struct fki_tss_descriptor tss;
	uint64_t alias_base, tss_va, ldt_va, gdt_rw;
	int err;

	if (!s || !xnu_desc_layout_valid(l) || stage > XNU_DESC_STAGE_READY ||
	    s->gdt_limit != XNU_GDT_SIZE - 1 || s->cs != XNU_GUEST_CS ||
	    (s->ss && s->ss != XNU_GUEST_SS) || s->tr != XNU_GUEST_TR ||
	    s->ds || s->es || s->fs_sel || s->gs_sel)
		return -EINVAL;
	d = &l->desc;
	gdt_rw = d->image_base + d->gdt;
	gdt = (const unsigned char *)l->kc_va + d->gdt;
	task = gdt + XNU_GUEST_TR;
	if (!fki_gdt_code64_ok(gdt + XNU_GUEST_CS) ||
	    !fki_gdt_stack_ok(gdt + XNU_GUEST_SS) ||
	    !fki_gdt_tss_decode(task, &tss) || tss.limit != XNU_TSS_SIZE - 1 ||
	    (s->tss_access == 0 ? task[5] != 0x8bU :
	    (s->tss_access != 0x89U || task[5] != 0x89U)))
		return -EINVAL;
	if (stage == XNU_DESC_STAGE_BOOT || stage == XNU_DESC_STAGE_TABLES) {
		if (s->gdt_base != gdt_rw || s->idt_base != d->image_base + d->early_idt ||
		    s->idt_limit != XNU_IDT_SIZE - 1 || s->ldtr ||
		    tss.base != d->image_base + d->tss)
			return -EINVAL;
		if (stage == XNU_DESC_STAGE_BOOT) {
			if (tables_root)
				return -EINVAL;
			err = xnu_desc_boot_alias(l, s->cr3, d->gdt, XNU_GDT_SIZE);
			if (!err) err = xnu_desc_boot_alias(l, s->cr3, d->tss, XNU_TSS_SIZE);
			if (!err) err = xnu_desc_boot_alias(l, s->cr3, d->early_idt, XNU_IDT_SIZE);
		} else {
			if (!tables_root || s->cr3 != tables_root)
				return -EINVAL;
			err = xnu_verify_boot_image_alias(l, s->cr3, gdt_rw, d->gdt, XNU_GDT_SIZE, 0);
			if (!err) err = xnu_verify_boot_image_alias(l, s->cr3, tss.base, d->tss, XNU_TSS_SIZE, 0);
			if (!err) err = xnu_verify_boot_image_alias(l, s->cr3, s->idt_base, d->early_idt, XNU_IDT_SIZE, 0);
		}
	} else {
		if (!tables_root || s->cr3 != tables_root ||
		    s->ldtr != XNU_GUEST_LDTR || s->idt_limit != XNU_IDT_SIZE ||
		    s->gdt_base == gdt_rw || s->gdt_base < d->gdt)
			return -EINVAL;
		alias_base = s->gdt_base - d->gdt;
		if (alias_base < 0xffff800000000000ULL ||
		    d->image_size > ~(uint64_t)0 - alias_base)
			return -EINVAL;
		tss_va = alias_base + d->tss;
		ldt_va = alias_base + d->ldt;
		ldt = gdt + XNU_GUEST_LDTR;
		if (s->idt_base != alias_base + d->idt || tss.base != tss_va ||
		    !fki_gdt_ldt_ok(ldt) || fki_sys_desc_base(ldt) != ldt_va ||
		    fki_sys_desc_limit(ldt) != XNU_LDT_SIZE - 1)
			return -EINVAL;
		/* Verify both the actual loaded alias and the canonical writable
		 * GDT used for busy-bit transition. Descriptor bytes are shared
		 * physically, not trusted merely because selectors match. */
		err = xnu_verify_boot_image_alias(l, s->cr3, gdt_rw, d->gdt, XNU_GDT_SIZE, 0);
		if (!err) err = xnu_verify_boot_image_alias(l, s->cr3, s->gdt_base, d->gdt, XNU_GDT_SIZE, 1);
		if (!err) err = xnu_verify_boot_image_alias(l, s->cr3, tss_va, d->tss, XNU_TSS_SIZE, 1);
		if (!err) err = xnu_verify_boot_image_alias(l, s->cr3, ldt_va, d->ldt, XNU_LDT_SIZE, 1);
		if (!err) err = xnu_verify_boot_image_alias(l, s->cr3, s->idt_base, d->idt, XNU_IDT_SIZE, 1);
	}
	if (err)
		return err;
	s->gdt_rw_base = gdt_rw;
	s->tss_access = tss.available_access;
	return 0;
}
#endif
