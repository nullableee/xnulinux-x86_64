/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _FKI_XSTATE_VALIDATE_H
#define _FKI_XSTATE_VALIDATE_H

/*
 * Pure, conservative standard (non-compacted) XSAVE geometry and restore
 * validation for the hosted x86 BSP. No privileged instructions here.
 *
 * The caller must collect a coherent, same-CPU CPUID/XGETBV/MSR snapshot
 * with preemption disabled and safe MSR reads. All component offsets come
 * from CPUID.0Dh,n (n >= 2), never from the guest. The caller must own the
 * backing allocations; numeric capacity/alignment checks cannot prove that.
 * This is not a supervisor XSAVES, CET, AMX/XFD or arbitrary future-feature
 * implementation. Reject those active configurations rather than risk
 * corrupting the Linux task's FPU state.
 */
#include "fki.h"
#ifdef __KERNEL__
#include <linux/errno.h>
#else
#include <errno.h>
#endif

#define FKI_XSTATE_BIT(n)           (1ULL << (n))
#define FKI_XSTATE_X87              FKI_XSTATE_BIT(0)
#define FKI_XSTATE_SSE              FKI_XSTATE_BIT(1)
#define FKI_XSTATE_AVX              FKI_XSTATE_BIT(2)
#define FKI_XSTATE_MPX              (FKI_XSTATE_BIT(3) | FKI_XSTATE_BIT(4))
#define FKI_XSTATE_AVX512           (FKI_XSTATE_BIT(5) | FKI_XSTATE_BIT(6) | FKI_XSTATE_BIT(7))
#define FKI_XSTATE_PKRU             FKI_XSTATE_BIT(9)
#define FKI_XSTATE_TILECFG          FKI_XSTATE_BIT(17)
#define FKI_XSTATE_TILEDATA         FKI_XSTATE_BIT(18)
#define FKI_XSTATE_FP_MASK          (FKI_XSTATE_X87 | FKI_XSTATE_SSE)
#define FKI_XSTATE_AVX_MASK         (FKI_XSTATE_FP_MASK | FKI_XSTATE_AVX)
#define FKI_XSTATE_AVX512_MASK      (FKI_XSTATE_AVX_MASK | FKI_XSTATE_AVX512)
#define FKI_XSTATE_HOST_MASK        (FKI_XSTATE_AVX512_MASK | FKI_XSTATE_MPX | FKI_XSTATE_PKRU)
#define FKI_XSTATE_GUEST_MASK       FKI_XSTATE_AVX512_MASK

#define FKI_XSTATE_CPUID_XSAVE      (1U << 26) /* CPUID.1:ECX */
#define FKI_XSTATE_CPUID_OSXSAVE    (1U << 27)
#define FKI_XSTATE_CPUID_XSAVES     (1U << 3)  /* CPUID.D.1:EAX */
#define FKI_XSTATE_CPUID_XFD        (1U << 4)
#define FKI_XSTATE_CR0_EM           FKI_XSTATE_BIT(2)
#define FKI_XSTATE_CR0_TS           FKI_XSTATE_BIT(3)
#define FKI_XSTATE_CR4_OSXSAVE      FKI_XSTATE_BIT(18)
#define FKI_XSTATE_CR4_CET          FKI_XSTATE_BIT(23)
#define FKI_XSTATE_COMP_SUPERVISOR  (1U << 0)  /* CPUID.D.n:ECX */
#define FKI_XSTATE_COMP_ALIGN64     (1U << 1)  /* compacted format only */
#define FKI_XSTATE_COMP_XFD         (1U << 2)
#define FKI_XSTATE_COMP_FLAGS       (FKI_XSTATE_COMP_SUPERVISOR | FKI_XSTATE_COMP_ALIGN64 | FKI_XSTATE_COMP_XFD)
#define FKI_XSTATE_LEGACY_BYTES     512U
#define FKI_XSTATE_HEADER_BYTES     64U
#define FKI_XSTATE_MIN_BYTES        (FKI_XSTATE_LEGACY_BYTES + FKI_XSTATE_HEADER_BYTES)
#define FKI_XSTATE_ALIGN            64U
#define FKI_XSTATE_ALLOC_ALIGN      4096U
/* Explicit bootstrap resource bound; reject an implausibly large CPUID
 * rather than overflow an allocation or silently truncate the XSAVE area. */
#define FKI_XSTATE_MAX_BYTES        (64U * 1024U)
#define FKI_XSTATE_MXCSR_DEFAULT    0xffbfU

struct fki_xstate_component {
	unsigned int size;       /* CPUID.D.n:EAX */
	unsigned int offset;     /* CPUID.D.n:EBX (standard layout) */
	unsigned int flags;      /* CPUID.D.n:ECX */
	unsigned int reserved;   /* CPUID.D.n:EDX */
};

struct fki_xstate_caps {
	unsigned int max_basic_leaf;
	unsigned int leaf1_ecx;
	unsigned int leafd1_eax;
	unsigned int current_bytes; /* CPUID.D.0:EBX, for live_xcr0 */
	unsigned int max_bytes;     /* CPUID.D.0:ECX, all supported XCR0 */
	fki_u64 supported_xcr0;     /* CPUID.D.0:EDX:EAX */
	fki_u64 live_xcr0;          /* XGETBV(0), only if enabled */
	fki_u64 supported_xss;      /* CPUID.D.1:EDX:ECX */
	fki_u64 live_xss;            /* IA32_XSS if XSAVES enumerated */
	fki_u64 live_xfd;            /* IA32_XFD if XFD enumerated */
	fki_u64 live_xfd_err;        /* IA32_XFD_ERR if XFD enumerated */
	fki_u64 cr0;
	fki_u64 cr4;
	/* A failed/not-attempted safe MSR read is not proof of zero. */
	unsigned int xss_known;
	unsigned int xfd_known;
	struct fki_xstate_component component[64];
};

/* Fresh scalar snapshot just before each save, or after XSETBV when the
 * restore target mask is installed. The CPUID geometry is fixed by caps;
 * volatile control/MSR state must be sampled anew on the pinned CPU. */
struct fki_xstate_live {
	fki_u64 xcr0;
	fki_u64 cr0;
	fki_u64 cr4;
	fki_u64 xss;
	fki_u64 xfd;
	fki_u64 xfd_err;
	unsigned int current_bytes;
	unsigned int xss_known;
	unsigned int xfd_known;
};

struct fki_xstate_plan {
	fki_u64 supported_xcr0;
	fki_u64 host_xcr0;         /* exact Linux mask captured before entry */
	fki_u64 guest_max_xcr0;    /* largest known XNU FP/AVX/AVX512 mask */
	unsigned int host_bytes;
	unsigned int max_bytes;
	unsigned int allocation_bytes; /* page rounded; >= all supported states */
};

/* Dependency rules for architectural XCR0 (not XSTATE_BV, whose individual
 * components may independently be in their initial state). Unknown features
 * are not accepted as active by the narrower host/guest policy below. */
static inline int
fki_xstate_mask_arch_ok(fki_u64 mask)
{
	if (!(mask & FKI_XSTATE_X87) || (mask & FKI_XSTATE_BIT(63)))
		return 0;
	if ((mask & FKI_XSTATE_AVX) && !(mask & FKI_XSTATE_SSE))
		return 0;
	if ((mask & FKI_XSTATE_MPX) &&
	    (mask & FKI_XSTATE_MPX) != FKI_XSTATE_MPX)
		return 0;
	if ((mask & FKI_XSTATE_AVX512) &&
	    ((mask & FKI_XSTATE_AVX512_MASK) != FKI_XSTATE_AVX512_MASK))
		return 0;
	if ((mask & FKI_XSTATE_TILEDATA) && !(mask & FKI_XSTATE_TILECFG))
		return 0;
	return 1;
}

/* Size of the standard-format image for a subset of the enumerated user
 * features, including the mandatory XSAVE legacy + header area. This must
 * agree with CPUID.D.0:EBX after installing that XCR0. */
static inline int
fki_xstate_mask_bytes(const struct fki_xstate_caps *caps, fki_u64 mask,
    unsigned int *bytes)
{
	unsigned int end = FKI_XSTATE_MIN_BYTES, n;

	if (!caps || !bytes || !fki_xstate_mask_arch_ok(mask) ||
	    (mask & ~caps->supported_xcr0) ||
	    caps->max_bytes < FKI_XSTATE_MIN_BYTES ||
	    caps->max_bytes > FKI_XSTATE_MAX_BYTES)
		return -EINVAL;
	for (n = 2; n < 63; n++) {
		const struct fki_xstate_component *c;
		unsigned int limit;

		if (!(mask & FKI_XSTATE_BIT(n)))
			continue;
		c = &caps->component[n];
		if (!c->size || c->offset < FKI_XSTATE_MIN_BYTES ||
		    c->offset > caps->max_bytes ||
		    c->size > caps->max_bytes - c->offset ||
		    c->reserved || (c->flags & ~FKI_XSTATE_COMP_FLAGS) ||
		    (c->flags & FKI_XSTATE_COMP_SUPERVISOR) ||
		    ((c->flags & FKI_XSTATE_COMP_XFD) &&
		    !(caps->leafd1_eax & FKI_XSTATE_CPUID_XFD)))
			return -EINVAL;
		limit = c->offset + c->size;
		if (limit > end)
			end = limit;
	}
	*bytes = end;
	return 0;
}

/* TS is valid guest state: the caller records it, executes CLTS only for
 * raw XSAVE/XRSTOR, and restores the selected world's CR0 after the save
 * or restore. EM, inactive OSXSAVE and active unsupported CET/XSS/XFD are
 * not safe in this standard-format bridge. */
static inline int
fki_xstate_controls_check(const struct fki_xstate_caps *caps, fki_u64 cr0,
    fki_u64 cr4, unsigned int xss_known, fki_u64 xss,
    unsigned int xfd_known, fki_u64 xfd, fki_u64 xfd_err)
{
	if (!caps || xss_known > 1 || xfd_known > 1)
		return -EINVAL;
	if ((cr0 & FKI_XSTATE_CR0_EM) || !(cr4 & FKI_XSTATE_CR4_OSXSAVE) ||
	    (cr4 & FKI_XSTATE_CR4_CET))
		return -EOPNOTSUPP;
	if (caps->leafd1_eax & FKI_XSTATE_CPUID_XSAVES) {
		if (!xss_known || xss)
			return -EOPNOTSUPP;
	} else if (caps->supported_xss || xss) {
		return -EINVAL;
	}
	if (caps->leafd1_eax & FKI_XSTATE_CPUID_XFD) {
		if (!xfd_known || xfd || xfd_err)
			return -EOPNOTSUPP;
	} else if (xfd || xfd_err) {
		return -EINVAL;
	}
	return 0;
}

static inline int
fki_xstate_plan_build(const struct fki_xstate_caps *caps,
    struct fki_xstate_plan *out)
{
	struct fki_xstate_plan plan = {0};
	unsigned int max, live, i, j;
	int err;

	if (!caps || !out)
		return -EINVAL;
	if (caps->max_basic_leaf < 0xdU ||
	    (caps->leaf1_ecx & (FKI_XSTATE_CPUID_XSAVE |
	    FKI_XSTATE_CPUID_OSXSAVE)) != (FKI_XSTATE_CPUID_XSAVE |
	    FKI_XSTATE_CPUID_OSXSAVE))
		return -EOPNOTSUPP;
	if ((caps->supported_xcr0 & FKI_XSTATE_FP_MASK) !=
	    FKI_XSTATE_FP_MASK ||
	    (caps->live_xcr0 & FKI_XSTATE_FP_MASK) != FKI_XSTATE_FP_MASK ||
	    !fki_xstate_mask_arch_ok(caps->supported_xcr0) ||
	    !fki_xstate_mask_arch_ok(caps->live_xcr0) ||
	    (caps->live_xcr0 & ~caps->supported_xcr0) ||
	    (caps->supported_xcr0 & caps->supported_xss) ||
	    (caps->supported_xss & FKI_XSTATE_BIT(63)))
		return -EINVAL;
	if (caps->live_xcr0 & ~FKI_XSTATE_HOST_MASK)
		return -EOPNOTSUPP;

	/* Enumerated but inactive capability is fine; absent MSR read is not. */
	err = fki_xstate_controls_check(caps, caps->cr0, caps->cr4,
	    caps->xss_known, caps->live_xss, caps->xfd_known,
	    caps->live_xfd, caps->live_xfd_err);
	if (err)
		return err;
	if (caps->current_bytes < FKI_XSTATE_MIN_BYTES ||
	    caps->max_bytes < caps->current_bytes ||
	    caps->max_bytes > FKI_XSTATE_MAX_BYTES)
		return -ERANGE;
	err = fki_xstate_mask_bytes(caps, caps->supported_xcr0, &max);
	if (err)
		return err;
	err = fki_xstate_mask_bytes(caps, caps->live_xcr0, &live);
	if (err)
		return err;
	if (max != caps->max_bytes || live != caps->current_bytes)
		return -EINVAL;

	/* Standard-layout state components may be sparse, but must never
	 * overlap either other components or the architectural header. */
	for (i = 2; i < 63; i++) {
		const struct fki_xstate_component *a = &caps->component[i];

		if (!(caps->supported_xcr0 & FKI_XSTATE_BIT(i)))
			continue;
		for (j = i + 1; j < 63; j++) {
			const struct fki_xstate_component *b = &caps->component[j];

			if (!(caps->supported_xcr0 & FKI_XSTATE_BIT(j)))
				continue;
			if (a->offset < b->offset + b->size &&
			    b->offset < a->offset + a->size)
				return -EINVAL;
		}
	}

	plan.supported_xcr0 = caps->supported_xcr0;
	plan.host_xcr0 = caps->live_xcr0;
	plan.guest_max_xcr0 = caps->supported_xcr0 & FKI_XSTATE_GUEST_MASK;
	plan.host_bytes = live;
	plan.max_bytes = max;
	plan.allocation_bytes = (max + FKI_XSTATE_ALLOC_ALIGN - 1U) &
	    ~(FKI_XSTATE_ALLOC_ALIGN - 1U);
	*out = plan;
	return 0;
}

/* Runtime state geometry before saving or after installing a new XCR0.
 * A different host mask means the original plan no longer describes this
 * CPU's live context; do not silently reuse the old host image. */
static inline int
fki_xstate_world_bytes(const struct fki_xstate_caps *caps,
    const struct fki_xstate_plan *plan, fki_u64 mask, int guest,
    unsigned int *bytes)
{
	unsigned int expected;
	int err;

	if (!caps || !plan || !bytes || (guest != 0 && guest != 1) ||
	    plan->supported_xcr0 != caps->supported_xcr0 ||
	    plan->host_xcr0 != caps->live_xcr0 ||
	    plan->host_bytes != caps->current_bytes ||
	    plan->max_bytes != caps->max_bytes ||
	    caps->max_bytes < FKI_XSTATE_MIN_BYTES ||
	    caps->max_bytes > FKI_XSTATE_MAX_BYTES ||
	    plan->allocation_bytes != ((caps->max_bytes +
	    FKI_XSTATE_ALLOC_ALIGN - 1U) & ~(FKI_XSTATE_ALLOC_ALIGN - 1U)) ||
	    plan->guest_max_xcr0 != (caps->supported_xcr0 & FKI_XSTATE_GUEST_MASK))
		return -EINVAL;
	if (guest) {
		if ((mask != FKI_XSTATE_FP_MASK && mask != FKI_XSTATE_AVX_MASK &&
		    mask != FKI_XSTATE_AVX512_MASK) ||
		    (mask & ~plan->guest_max_xcr0))
			return -EOPNOTSUPP;
	} else if (mask != plan->host_xcr0 ||
	    (mask & ~FKI_XSTATE_HOST_MASK)) {
		return -EOPNOTSUPP;
	}
	err = fki_xstate_mask_bytes(caps, mask, &expected);
	if (err)
		return err;
	if (!guest && expected != plan->host_bytes)
		return -EINVAL;
	*bytes = expected;
	return 0;
}

/* Recheck actual, volatile host or guest state before any privileged save or
 * restore. A caller must sample CPUID.D.0:EBX from the same runtime mask,
 * and pass the still-set TS bit here before CLTS. A stale XCR0, MSR read,
 * unsupported control state or footprint is an error, not a way to shrink
 * the allocation or skip preserving the registers. */
static inline int
fki_xstate_runtime_check(const struct fki_xstate_caps *caps,
    const struct fki_xstate_plan *plan, const struct fki_xstate_live *live,
    int guest)
{
	unsigned int bytes;
	int err;

	if (!live)
		return -EINVAL;
	err = fki_xstate_world_bytes(caps, plan, live->xcr0, guest, &bytes);
	if (err)
		return err;
	err = fki_xstate_controls_check(caps, live->cr0, live->cr4,
	    live->xss_known, live->xss, live->xfd_known, live->xfd,
	    live->xfd_err);
	if (err)
		return err;
	return live->current_bytes == bytes ? 0 : -EINVAL;
}

/* The supplied buffer must be a live host-owned allocation. Capacity is
 * the allocation size, not a byte count guessed from XSTATE_BV. Compare
 * runtime CPUID.D.0:EBX with the mask's checked standard-format footprint.
 */
static inline int
fki_xstate_buffer_check(const struct fki_xstate_caps *caps,
    const struct fki_xstate_plan *plan, fki_u64 mask, int guest,
    unsigned int runtime_bytes, const void *buffer, fki_u64 capacity)
{
	unsigned int bytes;
	fki_u64 addr = (fki_u64)(unsigned long)buffer;
	int err = fki_xstate_world_bytes(caps, plan, mask, guest, &bytes);

	if (err)
		return err;
	if (!buffer || (addr & (FKI_XSTATE_ALIGN - 1U)) ||
	    capacity > ~(fki_u64)0 - addr)
		return -EINVAL;
	if (capacity < plan->allocation_bytes)
		return -ENOSPC;
	if (runtime_bytes != bytes || runtime_bytes > capacity)
		return -EINVAL;
	return 0;
}

static inline fki_u64
fki_xstate_load_le(const unsigned char *p, unsigned int n)
{
	fki_u64 value = 0;
	unsigned int i;

	for (i = 0; i < n; i++)
		value |= (fki_u64)p[i] << (8U * i);
	return value;
}

/* Validate a host-owned standard-format image before XRSTOR. The caller
 * still must install the desired XCR0 and verify live CPUID.D.0:EBX. No
 * XSTATE_BV dependency test: XSTATE_BV may omit independently initial
 * components even though the XCR0 mask itself has required dependencies.
 * MXCSR_MASK is from the actual CPU's FXSAVE image (0 => architectural
 * fallback); bit positions above 15 are reserved.
 */
static inline int
fki_xstate_restore_check(const struct fki_xstate_caps *caps,
    const struct fki_xstate_plan *plan, fki_u64 mask, int guest,
    unsigned int runtime_bytes, const void *buffer, fki_u64 capacity,
    unsigned int mxcsr_mask)
{
	const unsigned char *p = buffer;
	unsigned int i;
	int err = fki_xstate_buffer_check(caps, plan, mask, guest,
	    runtime_bytes, buffer, capacity);

	if (err)
		return err;
	if (fki_xstate_load_le(p + FKI_XSTATE_LEGACY_BYTES, 8) & ~mask ||
	    fki_xstate_load_le(p + FKI_XSTATE_LEGACY_BYTES + 8U, 8))
		return -EINVAL;
	for (i = FKI_XSTATE_LEGACY_BYTES + 16U; i < FKI_XSTATE_MIN_BYTES; i++) {
		if (p[i])
			return -EINVAL;
	}
	if (mxcsr_mask & ~0xffffU)
		return -EINVAL;
	if (!mxcsr_mask)
		mxcsr_mask = FKI_XSTATE_MXCSR_DEFAULT;
	if (fki_xstate_load_le(p + 24U, 4) & ~(fki_u64)mxcsr_mask)
		return -EINVAL;
	return 0;
}

#endif
