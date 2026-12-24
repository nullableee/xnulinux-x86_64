/* SPDX-License-Identifier: GPL-2.0-only */
/* Unprivileged fixture: these are synthetic descriptor snapshots matching
 * the widths/selectors and observed limits of the two x86_64 worlds. No
 * LGDT/LTR, kernel module, physical memory or VM is used. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../fki-ko/fki_desc_validate.h"

static void real_segment(unsigned char *d, unsigned access, unsigned flags)
{
	memset(d, 0, 8);
	d[0] = d[1] = 0xff;
	d[5] = access;
	d[6] = 0x0f | flags;
}

static void system_segment(unsigned char *d, fki_u64 base, unsigned lim,
    unsigned access)
{
	memset(d, 0, 16);
	d[0] = lim;
	d[1] = lim >> 8;
	d[2] = base;
	d[3] = base >> 8;
	d[4] = base >> 16;
	d[5] = access;
	d[6] = (lim >> 16) & 0xf;
	d[7] = base >> 24;
	for (unsigned int i = 0; i < 4; ++i)
		d[8 + i] = base >> (32 + 8 * i);
}

int main(void)
{
	unsigned char linux_gdt[128] = {0}, xnu_gdt[152] = {0};
	const fki_u64 linux_tss = UINT64_C(0xfffffe5932bab000);
	const fki_u64 xnu_tss = UINT64_C(0xfffff6a7400a9000);
	struct fki_tss_descriptor host, guest;

	real_segment(linux_gdt + 0x10, 0x9b, 0xa0);
	real_segment(linux_gdt + 0x18, 0x93, 0xc0);
	real_segment(xnu_gdt + 0x08, 0x9a, 0xa0);
	real_segment(xnu_gdt + 0x10, 0x92, 0xc0);
	assert(fki_gdt_code64_ok(fki_gdt_slot(linux_gdt, sizeof(linux_gdt),
	    0x7f, 0x10, 8)));
	assert(fki_gdt_stack_ok(fki_gdt_slot(linux_gdt, sizeof(linux_gdt),
	    0x7f, 0x18, 8)));
	assert(fki_gdt_code64_ok(fki_gdt_slot(xnu_gdt, sizeof(xnu_gdt),
	    0x97, 0x08, 8)));
	assert(fki_gdt_stack_ok(fki_gdt_slot(xnu_gdt, sizeof(xnu_gdt),
	    0x97, 0x10, 8)));
	/* Linux's CS number identifies XNU's *stack* segment, not its code. */
	assert(!fki_gdt_code64_ok(xnu_gdt + 0x10));
	assert(!fki_gdt_stack_ok(linux_gdt + 0x10));
	/* Boot GDT contains no owned TSS/LDT; cached host STR cannot be replayed. */
	assert(!fki_gdt_tss_decode(xnu_gdt + 0x40, &guest));
	assert(!fki_gdt_ldt_ok(xnu_gdt + 0x30));

	system_segment(linux_gdt + 0x40, linux_tss, 0x4087, 0x8b);
	system_segment(xnu_gdt + 0x40, xnu_tss, 0x67, 0x8b);
	system_segment(xnu_gdt + 0x30, xnu_tss + 0x1000, 0x17, 0x82);
	assert(fki_gdt_tss_decode(fki_gdt_slot(linux_gdt, sizeof(linux_gdt),
	    0x7f, 0x40, 16), &host));
	assert(fki_gdt_tss_decode(fki_gdt_slot(xnu_gdt, sizeof(xnu_gdt),
	    0x97, 0x40, 16), &guest));
	/* Both STR results are 0x40 but their hidden cache bases differ. */
	assert(host.base == linux_tss && host.limit == 0x4087);
	assert(guest.base == xnu_tss && guest.limit == 0x67);
	assert(host.base != guest.base);
	/* Clearing busy is specific to the validated TSS access byte. The
	 * snapshot itself remains unchanged; a future restore must use the
	 * verified writable alias, not a RO GDTR mapping. */
	assert(host.available_access == 0x89 && guest.available_access == 0x89);
	assert(linux_gdt[0x45] == 0x8b && xnu_gdt[0x45] == 0x8b);
	assert(fki_gdt_ldt_ok(fki_gdt_slot(xnu_gdt, sizeof(xnu_gdt),
	    0x97, 0x30, 16)));

	assert(!fki_gdt_slot(xnu_gdt, sizeof(xnu_gdt), 0x4e, 0x40, 16));
	assert(fki_gdt_slot(xnu_gdt, sizeof(xnu_gdt), 0x4f, 0x40, 16));
	assert(!fki_gdt_slot(xnu_gdt, 0x4f, 0x97, 0x40, 16));
	assert(!fki_gdt_slot(xnu_gdt, sizeof(xnu_gdt), 0x97, 0x44, 16));
	assert(!fki_gdt_slot(xnu_gdt, sizeof(xnu_gdt), 0x97, 0x43, 16));
	xnu_gdt[0x45] = 0x89;
	assert(fki_gdt_tss_decode(xnu_gdt + 0x40, &guest));
	xnu_gdt[0x45] = 0x09;
	assert(!fki_gdt_tss_decode(xnu_gdt + 0x40, &guest));
	xnu_gdt[0x45] = 0x89;
	xnu_gdt[0x4c] = 1;
	assert(!fki_gdt_tss_decode(xnu_gdt + 0x40, &guest));
	system_segment(xnu_gdt + 0x40, xnu_tss, 0x66, 0x89);
	assert(!fki_gdt_tss_decode(xnu_gdt + 0x40, &guest));
	system_segment(xnu_gdt + 0x40, UINT64_C(0x0000800000000000), 0x67, 0x89);
	assert(!fki_gdt_tss_decode(xnu_gdt + 0x40, &guest));
	puts("PASS: descriptor ownership, same-selector distinct TSS bases, bootstrap and bounded GDT checks (unprivileged fixture)");
	return 0;
}
