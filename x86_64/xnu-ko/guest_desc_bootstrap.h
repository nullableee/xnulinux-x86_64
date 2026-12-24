/* SPDX-License-Identifier: APSL-2.0 */
#ifndef XNU_GUEST_DESC_BOOTSTRAP_H
#define XNU_GUEST_DESC_BOOTSTRAP_H

#include "../fki-ko/fki_desc_validate.h"

#define XNU_GDT_SIZE 152U
#define XNU_TSS_SIZE 104U
#define XNU_IDT_SIZE 4096U
#define XNU_LDT_SIZE 24U
#define XNU_GUEST_CS 0x08U
#define XNU_GUEST_SS 0x10U
#define XNU_GUEST_TR 0x40U
#define XNU_GUEST_LDTR 0x30U

static inline fki_u64 xnu_desc_get_le(const unsigned char *p, unsigned int n)
{
	fki_u64 x = 0;
	unsigned int i;
	for (i = 0; i < n; ++i)
		x |= (fki_u64)p[i] << (8U * i);
	return x;
}

static inline void xnu_desc_put_le(unsigned char *p, unsigned int n, fki_u64 x)
{
	unsigned int i;
	for (i = 0; i < n; ++i)
		p[i] = (unsigned char)(x >> (8U * i));
}

/* Convert only the exact linked XNU boot IDT, whose fake gates all target
 * vstart_trap_handler, before the first guest instruction. Build a real
 * canonical TSS descriptor so an early hosted upcall can reload TR too.
 * Native code still does its own early fix_desc64; the hosted source path
 * recognizes these prebuilt tables. No instruction or control-flow patch. */
static inline int xnu_desc_init_bootstrap(unsigned char *gdt, unsigned char *tss,
    unsigned char *idt, fki_u64 tss_va, fki_u64 trap_va)
{
	unsigned int i;
	unsigned char *task;

	if (!gdt || !tss || !idt || tss_va < 0xffff800000000000ULL ||
	    trap_va < 0xffff800000000000ULL ||
	    !fki_gdt_code64_ok(gdt + XNU_GUEST_CS) ||
	    !fki_gdt_stack_ok(gdt + XNU_GUEST_SS) ||
	    xnu_desc_get_le(tss + XNU_TSS_SIZE - 2, 2) != 0xfffU)
		return 0;
	for (i = 0; i < XNU_TSS_SIZE - 2; ++i)
		if (tss[i])
			return 0;
	for (i = 0; i < 16; ++i)
		if (gdt[XNU_GUEST_TR + i] || gdt[XNU_GUEST_LDTR + i])
			return 0;
	for (i = 0; i < 32; ++i) {
		const unsigned char *d = idt + 16 * i;
		if (xnu_desc_get_le(d, 8) != trap_va ||
		    xnu_desc_get_le(d + 8, 4) != 0x8e000008U ||
		    xnu_desc_get_le(d + 12, 4))
			return 0;
	}
	for (i = 32 * 16; i < XNU_IDT_SIZE; ++i)
		if (idt[i])
			return 0;
	/* All expected preconditions checked; now write only descriptor bytes. */
	task = gdt + XNU_GUEST_TR;
	xnu_desc_put_le(task, 2, XNU_TSS_SIZE - 1);
	xnu_desc_put_le(task + 2, 3, tss_va);
	task[5] = 0x89;
	task[6] = 0;
	task[7] = (unsigned char)(tss_va >> 24);
	xnu_desc_put_le(task + 8, 4, tss_va >> 32);
	for (i = 0; i < 32; ++i) {
		unsigned char *d = idt + 16 * i;
		xnu_desc_put_le(d, 2, trap_va);
		xnu_desc_put_le(d + 2, 2, XNU_GUEST_CS);
		d[4] = 0;
		d[5] = 0x8e;
		xnu_desc_put_le(d + 6, 2, trap_va >> 16);
		xnu_desc_put_le(d + 8, 4, trap_va >> 32);
		xnu_desc_put_le(d + 12, 4, 0);
	}
	return 1;
}
#endif
