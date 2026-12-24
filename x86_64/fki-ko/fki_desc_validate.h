/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _FKI_DESC_VALIDATE_H
#define _FKI_DESC_VALIDATE_H

/* Pure descriptor checks for the future world-state reload path. They do not
 * access CPU state, prove that aliases are equivalent, or perform any reload.
 * Call them only on a readable snapshot of the selected world's GDT. */
#include "fki.h"

struct fki_tss_descriptor {
	fki_u64 base;
	unsigned int limit;
	unsigned char available_access;
};

/* GDTR.limit is inclusive, not a byte count. Only ring-0 GDT selectors can
 * identify the kernel's code, stack or system descriptors in this contract. */
static inline const unsigned char *
fki_gdt_slot(const unsigned char *gdt, unsigned int bytes,
    unsigned int gdtr_limit, unsigned int sel, unsigned int width)
{
	if (!gdt || !sel || (sel & 7U) || sel > 0xffffU ||
	    gdtr_limit > 0xffffU || (width != 8U && width != 16U) ||
	    sel >= bytes || width > bytes - sel || sel > gdtr_limit ||
	    width - 1U > gdtr_limit - sel)
		return 0;
	return gdt + sel;
}

static inline int
fki_gdt_code64_ok(const unsigned char *d)
{
	/* Present, DPL0, S=1, executable nonconforming, long (L=1, D=0). */
	return d && (d[5] & 0xfcU) == 0x98U && (d[6] & 0x60U) == 0x20U;
}

static inline int
fki_gdt_stack_ok(const unsigned char *d)
{
	/* Present, DPL0, writable data. Permit accessed and expand-down bits. */
	return d && (d[5] & 0xfaU) == 0x92U && !(d[6] & 0x20U);
}

static inline fki_u64
fki_sys_desc_base(const unsigned char *d)
{
	return (fki_u64)d[2] | ((fki_u64)d[3] << 8) |
	    ((fki_u64)d[4] << 16) | ((fki_u64)d[7] << 24) |
	    ((fki_u64)d[8] << 32) | ((fki_u64)d[9] << 40) |
	    ((fki_u64)d[10] << 48) | ((fki_u64)d[11] << 56);
}

static inline int
fki_desc_canonical_48(fki_u64 v)
{
	fki_u64 upper = v >> 47;
	return upper == 0 || upper == 0x1ffffU;
}

static inline unsigned int
fki_sys_desc_limit(const unsigned char *d)
{
	unsigned int lim = d[0] | ((unsigned int)d[1] << 8) |
	    ((unsigned int)(d[6] & 0xfU) << 16);
	return d[6] & 0x80U ? (lim << 12) | 0xfffU : lim;
}

static inline int
fki_sys_desc_reserved_ok(const unsigned char *d)
{
	return d && !(d[6] & 0x60U) &&
	    !(d[12] | d[13] | d[14] | d[15]) &&
	    fki_desc_canonical_48(fki_sys_desc_base(d));
}

static inline int
fki_gdt_tss_decode(const unsigned char *d, struct fki_tss_descriptor *out)
{
	/* Only a real present 64-bit TSS can be made available for LTR.
	 * Bits 5..6 (DPL), S, and every type bit except busy are checked. */
	if (!out || !fki_sys_desc_reserved_ok(d) ||
	    (d[5] & 0xfdU) != 0x89U ||
	    fki_sys_desc_limit(d) < 0x67U)
		return 0;
	out->base = fki_sys_desc_base(d);
	out->limit = fki_sys_desc_limit(d);
	out->available_access = d[5] & ~2U;
	return 1;
}

static inline int
fki_gdt_ldt_ok(const unsigned char *d)
{
	return fki_sys_desc_reserved_ok(d) && d[5] == 0x82U;
}

#endif
