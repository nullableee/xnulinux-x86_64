/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _FKI_DESC_PREPARE_H
#define _FKI_DESC_PREPARE_H

#include "fki_desc_validate.h"

/* Capture under the real Linux CR3/GS, on the pinned CPU, with maskable
 * IRQs and preemption off. These are hardware observations, not the shared
 * foreign-world state. The trusted aliases below come from Linux's own
 * get_cpu_gdt_{rw,ro}() and get_cpu_entry_area(), never the guest. */
struct fki_host_desc_capture {
	fki_u64 gdt_base, gdt_limit, cs, ss, tr, ldtr, cr0;
};

struct fki_host_desc_expect {
	const unsigned char *gdt_rw, *gdt_ro;
	unsigned int gdt_bytes, cs, ss, tr, ldtr;
	fki_u64 tss_base;
	unsigned int tss_limit;
};

/* This is a validated plan, not an instruction to switch descriptors.
 * Retain in Linux-owned memory until the matching leave. Do not infer the
 * hidden TSS cache from the selector: LTR is needed after foreign execution
 * even if STR returns the same integer. */
struct fki_desc_restore_plan {
	fki_u64 gdt_base, gdt_rw_base, gdt_limit, cs, ss, tr, ldtr;
	fki_u64 tss_access, cr0;
};

/* x86-64 kernel must have PE, NE, WP and PG; EM would make SIMD context
 * handling invalid. TS may be set: handle it separately around XSAVE. */
#define FKI_DESC_CR0_REQUIRED 0x80010021ULL
#define FKI_DESC_CR0_EM       0x00000004ULL

/* Host aliases are already-known readable Linux memory. This helper never
 * dereferences observed GDTR.base. Reject limits/selector values before any
 * table lookup, and compare the distinct RO and RW aliases' bytes (sanity
 * check; actual alias ownership comes from the kernel's per-CPU API).
 * On rejection leave `out` untouched. No CPU operations or mutation. */
static inline int
fki_host_desc_prepare(const struct fki_host_desc_capture *s,
    const struct fki_host_desc_expect *e, struct fki_desc_restore_plan *out)
{
	struct fki_desc_restore_plan plan;
	struct fki_tss_descriptor tss;
	const unsigned char *code, *stack, *task, *ldt;
	unsigned int i;

	if (!s || !e || !out || !e->gdt_rw || !e->gdt_ro ||
	    !e->gdt_bytes || e->gdt_bytes > 4096U ||
	    (e->gdt_bytes & 7U) || s->gdt_limit != e->gdt_bytes - 1U ||
	    (s->gdt_base != (fki_u64)(unsigned long)e->gdt_rw &&
	    s->gdt_base != (fki_u64)(unsigned long)e->gdt_ro) ||
	    !fki_desc_canonical_48((fki_u64)(unsigned long)e->gdt_rw) ||
	    !fki_desc_canonical_48((fki_u64)(unsigned long)e->gdt_ro) ||
	    s->cs != e->cs || (s->ss && s->ss != e->ss) ||
	    s->tr != e->tr || (s->ldtr && s->ldtr != e->ldtr) ||
	    (s->cr0 & FKI_DESC_CR0_REQUIRED) != FKI_DESC_CR0_REQUIRED ||
	    (s->cr0 & FKI_DESC_CR0_EM))
		return 0;
	/* On x86-64 Linux, both aliases of this GDT are page-aligned and
	 * the entire table fits in that one per-CPU page. Trusted aliases
	 * can also be the same pointer on a compatible implementation. */
	if (((unsigned long)e->gdt_rw | (unsigned long)e->gdt_ro) & 4095UL)
		return 0;
	for (i = 0; i < e->gdt_bytes; i++)
		if (e->gdt_rw[i] != e->gdt_ro[i])
			return 0;
	code = fki_gdt_slot(e->gdt_rw, e->gdt_bytes, s->gdt_limit, s->cs, 8);
	stack = fki_gdt_slot(e->gdt_rw, e->gdt_bytes, s->gdt_limit, e->ss, 8);
	task = fki_gdt_slot(e->gdt_rw, e->gdt_bytes, s->gdt_limit, s->tr, 16);
	if (!fki_gdt_code64_ok(code) || !fki_gdt_stack_ok(stack) ||
	    !fki_gdt_tss_decode(task, &tss) || task[5] != 0x8bU ||
	    tss.base != e->tss_base || tss.limit != e->tss_limit)
		return 0;
	if (s->ldtr) {
		ldt = fki_gdt_slot(e->gdt_rw, e->gdt_bytes, s->gdt_limit,
		    s->ldtr, 16);
		if (!fki_gdt_ldt_ok(ldt))
			return 0;
	}
	plan.gdt_base = s->gdt_base;
	plan.gdt_rw_base = (fki_u64)(unsigned long)e->gdt_rw;
	plan.gdt_limit = s->gdt_limit;
	plan.cs = s->cs;
	plan.ss = s->ss;
	plan.tr = s->tr;
	plan.ldtr = s->ldtr;
	plan.tss_access = tss.available_access;
	plan.cr0 = s->cr0;
	*out = plan;
	return 1;
}
#endif
