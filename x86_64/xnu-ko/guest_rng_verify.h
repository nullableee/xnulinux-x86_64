/* SPDX-License-Identifier: APSL-2.0 */
#ifndef XNU_GUEST_RNG_VERIFY_H
#define XNU_GUEST_RNG_VERIFY_H

#include "guest_desc_verify.h"
#include "../fki-ko/fki_rng_bounce.h"

/* Verify exactly the registered page using the existing immutable bounded
 * boot table proof. During BOOT the initial loader-owned tables are outside
 * the guest arena; later only call-210's verified scratch root is accepted.
 * Canonical image data must be present, supervisor and writable. NX may be
 * present or absent in the existing static early image mappings. No guest
 * pointer is read or converted to a host pointer. */
static inline int
xnu_rng_verify_guest(const struct xnu_kernel_tables_snapshot *l,
    const struct fki_x86_state *capture, uint64_t tables_root, unsigned int stage)
{
	if (!capture || !xnu_desc_layout_valid(l) || !fki_rng_bounce_layout_valid(l))
		return -EINVAL;
	if (stage == XNU_DESC_STAGE_BOOT) {
		if (tables_root)
			return -EINVAL;
		return xnu_desc_boot_alias(l, capture->cr3, l->rng_offset,
		    LINUX64_REPLY_PAGE_SIZE);
	}
	if ((stage != XNU_DESC_STAGE_TABLES && stage != XNU_DESC_STAGE_READY) ||
	    !tables_root || tables_root != capture->cr3)
		return -EINVAL;
	return xnu_verify_boot_image_alias(l, capture->cr3,
	    l->desc.image_base + l->rng_offset, l->rng_offset,
	    LINUX64_REPLY_PAGE_SIZE, 0);
}
#endif
