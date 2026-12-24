/* SPDX-License-Identifier: GPL-2.0-only */
/* Synthetic CPUID/MSR and XSAVE fixtures; never execute privileged instructions. */
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

#include "../fki-ko/fki_xstate_validate.h"

#define BIT(n) FKI_XSTATE_BIT(n)
static _Alignas(4096) unsigned char image[FKI_XSTATE_MAX_BYTES];
static struct fki_xstate_caps caps;
static struct fki_xstate_plan plan;

static void component(unsigned int bit, unsigned int off, unsigned int size,
    unsigned int flags)
{
	caps.component[bit] = (struct fki_xstate_component){size, off, flags, 0};
	caps.supported_xcr0 |= BIT(bit);
}

static void basic(void)
{
	memset(&caps, 0, sizeof(caps));
	caps.max_basic_leaf = 0xd;
	caps.leaf1_ecx = FKI_XSTATE_CPUID_XSAVE | FKI_XSTATE_CPUID_OSXSAVE;
	caps.cr4 = FKI_XSTATE_CR4_OSXSAVE;
	caps.live_xcr0 = caps.supported_xcr0 = FKI_XSTATE_FP_MASK;
	caps.current_bytes = caps.max_bytes = FKI_XSTATE_MIN_BYTES;
}

static void extended(void)
{
	/* Actual standard-layout style offsets: sparse MPX and AVX512; PKRU
	 * is a separate host-only component. XSAVE max > live when features
	 * are enumerated but inactive. */
	basic();
	component(2, 576, 256, 0);
	component(3, 960, 64, 0);
	component(4, 1024, 64, 0);
	component(5, 1088, 64, 0);
	component(6, 1152, 512, 0);
	component(7, 1664, 1024, 0);
	component(9, 2688, 8, 0);
	caps.live_xcr0 = FKI_XSTATE_AVX_MASK | FKI_XSTATE_PKRU;
	caps.current_bytes = caps.max_bytes = 2696;
}

static void expect(int code)
{
	struct fki_xstate_plan p, original;

	memset(&p, 0x55, sizeof(p));
	memcpy(&original, &p, sizeof(p));
	assert(fki_xstate_plan_build(&caps, &p) == code);
	if (code)
		assert(memcmp(&p, &original, sizeof(p)) == 0);
}

static void write_le(unsigned int offset, fki_u64 value, unsigned int n)
{
	unsigned int i;

	for (i = 0; i < n; i++)
		image[offset + i] = (unsigned char)(value >> (8U * i));
}

int main(void)
{
	unsigned int bytes = 0;
	struct fki_xstate_caps good;
	struct fki_xstate_plan saved_plan;
	struct fki_xstate_live live;
	fki_u64 host;

	basic();
	assert(fki_xstate_plan_build(&caps, &plan) == 0);
	assert(plan.host_xcr0 == FKI_XSTATE_FP_MASK &&
	    plan.guest_max_xcr0 == FKI_XSTATE_FP_MASK &&
	    plan.host_bytes == 576 && plan.max_bytes == 576 &&
	    plan.allocation_bytes == 4096);
	assert(fki_xstate_world_bytes(&caps, &plan, FKI_XSTATE_FP_MASK, 1, &bytes) == 0 && bytes == 576);
	assert(fki_xstate_world_bytes(&caps, &plan, FKI_XSTATE_AVX_MASK, 1, &bytes) == -EOPNOTSUPP);

	extended();
	assert(fki_xstate_plan_build(&caps, &plan) == 0);
	host = caps.live_xcr0;
	assert(plan.max_bytes == 2696 && plan.allocation_bytes == 4096 && plan.guest_max_xcr0 == FKI_XSTATE_AVX512_MASK);
	assert(fki_xstate_world_bytes(&caps, &plan, host, 0, &bytes) == 0 && bytes == 2696);
	assert(fki_xstate_world_bytes(&caps, &plan, FKI_XSTATE_AVX_MASK, 1, &bytes) == 0 && bytes == 832);
	assert(fki_xstate_world_bytes(&caps, &plan, FKI_XSTATE_AVX512_MASK, 1, &bytes) == 0 && bytes == 2688);
	assert(fki_xstate_world_bytes(&caps, &plan, FKI_XSTATE_FP_MASK, 0, &bytes) == -EOPNOTSUPP);
	assert(fki_xstate_world_bytes(&caps, &plan, host, 1, &bytes) == -EOPNOTSUPP);
	assert(fki_xstate_world_bytes(&caps, &plan, FKI_XSTATE_AVX_MASK | BIT(5), 1, &bytes) == -EOPNOTSUPP);
	assert(fki_xstate_world_bytes(&caps, &plan, FKI_XSTATE_FP_MASK, -1, &bytes) == -EINVAL);
	assert(fki_xstate_buffer_check(&caps, &plan, host, 0, 2696, image, 4096) == 0);
	assert(fki_xstate_buffer_check(&caps, &plan, host, 0, 2696, image+1, 4096) == -EINVAL);
	assert(fki_xstate_buffer_check(&caps, &plan, host, 0, 2696, image, 4095) == -ENOSPC);
	assert(fki_xstate_buffer_check(&caps, &plan, host, 0, 2695, image, 4096) == -EINVAL);
	assert(fki_xstate_buffer_check(&caps, &plan, host, 0, 2696, NULL, 4096) == -EINVAL);
	assert(fki_xstate_buffer_check(&caps, &plan, host, 0, 2696, image, ~(fki_u64)0) == -EINVAL);
	saved_plan = plan;
	plan.allocation_bytes = 2048;
	assert(fki_xstate_buffer_check(&caps, &plan, host, 0, 2696, image, sizeof(image)) == -EINVAL);
	plan = saved_plan;

	/* Exact standard XSAVE header checks. An independent init component
	 * may be omitted in XSTATE_BV even while XCR0 has all dependencies. */
	memset(image, 0, sizeof(image));
	write_le(24, 0x1f80, 4);
	write_le(512, BIT(5), 8);
	assert(fki_xstate_restore_check(&caps, &plan, FKI_XSTATE_AVX512_MASK, 1, 2688, image, 4096, 0) == 0);
	assert(fki_xstate_restore_check(&caps, &plan, FKI_XSTATE_AVX_MASK, 1, 832, image, 4096, 0) == -EINVAL);
	write_le(512, BIT(9), 8);
	assert(fki_xstate_restore_check(&caps, &plan, host, 0, 2696, image, 4096, 0) == 0);
	write_le(520, BIT(63), 8);
	assert(fki_xstate_restore_check(&caps, &plan, host, 0, 2696, image, 4096, 0) == -EINVAL);
	write_le(520, 0, 8);
	image[575] = 1;
	assert(fki_xstate_restore_check(&caps, &plan, host, 0, 2696, image, 4096, 0) == -EINVAL);
	image[575] = 0;
	write_le(24, 0x80000000U, 4);
	assert(fki_xstate_restore_check(&caps, &plan, host, 0, 2696, image, 4096, 0xffff) == -EINVAL);
	write_le(24, 0x1f80, 4);
	assert(fki_xstate_restore_check(&caps, &plan, host, 0, 2696, image, 4096, UINT_MAX) == -EINVAL);
	assert(fki_xstate_restore_check(&caps, &plan, host, 0, 2696, image, 4096, 0xffbf) == 0);

	good = caps;
	caps.max_basic_leaf = 12; expect(-EOPNOTSUPP); caps = good;
	caps.leaf1_ecx &= ~FKI_XSTATE_CPUID_OSXSAVE; expect(-EOPNOTSUPP); caps = good;
	caps.cr4 = 0; expect(-EOPNOTSUPP); caps = good;
	caps.cr0 = FKI_XSTATE_CR0_TS; expect(0); caps = good;
	caps.cr0 = FKI_XSTATE_CR0_EM; expect(-EOPNOTSUPP); caps = good;
	caps.cr4 |= FKI_XSTATE_CR4_CET; expect(-EOPNOTSUPP); caps = good;
	caps.live_xcr0 &= ~FKI_XSTATE_X87; expect(-EINVAL); caps = good;
	caps.live_xcr0 &= ~FKI_XSTATE_SSE; expect(-EINVAL); caps = good;
	caps.live_xcr0 |= BIT(3); expect(-EINVAL); caps = good;
	caps.live_xcr0 |= BIT(5); expect(-EINVAL); caps = good;
	caps.live_xcr0 |= BIT(10); expect(-EINVAL); caps = good;
	caps.supported_xcr0 |= BIT(63); expect(-EINVAL); caps = good;
	caps.supported_xcr0 &= ~BIT(7); expect(-EINVAL); caps = good;
	caps.supported_xss = BIT(2); expect(-EINVAL); caps = good;
	caps.supported_xss = BIT(63); expect(-EINVAL); caps = good;
	caps.current_bytes = 575; expect(-ERANGE); caps = good;
	caps.max_bytes = caps.current_bytes - 1; expect(-ERANGE); caps = good;
	caps.max_bytes = FKI_XSTATE_MAX_BYTES + 1; expect(-ERANGE); caps = good;
	caps.max_bytes++; expect(-EINVAL); caps = good;
	caps.current_bytes--; expect(-EINVAL); caps = good;
	caps.component[2].offset = 575; expect(-EINVAL); caps = good;
	caps.component[2].size = 0; expect(-EINVAL); caps = good;
	caps.component[2].size = UINT_MAX; expect(-EINVAL); caps = good;
	caps.component[2].offset = UINT_MAX; expect(-EINVAL); caps = good;
	caps.component[2].offset = 1000; expect(-EINVAL); caps = good; /* overlaps MPX */
	caps.component[2].flags = FKI_XSTATE_COMP_SUPERVISOR; expect(-EINVAL); caps = good;
	caps.component[2].flags = 0x80000000U; expect(-EINVAL); caps = good;
	caps.component[2].flags = FKI_XSTATE_COMP_XFD; expect(-EINVAL); caps = good;
	caps.component[2].reserved = 1; expect(-EINVAL); caps = good;

	/* Enumerated supervisor capability is not necessarily active, but
	 * safe-zero read confirmation is mandatory. */
	caps.leafd1_eax = FKI_XSTATE_CPUID_XSAVES;
	caps.supported_xss = BIT(11) | BIT(12);
	expect(-EOPNOTSUPP);
	caps.xss_known = 1; expect(0);
	caps.live_xss = BIT(11); expect(-EOPNOTSUPP);
	caps = good;
	caps.leafd1_eax = FKI_XSTATE_CPUID_XFD;
	expect(-EOPNOTSUPP);
	caps.xfd_known = 1; expect(0);
	caps.live_xfd = BIT(18); expect(-EOPNOTSUPP);
	caps.live_xfd = 0; caps.live_xfd_err = BIT(18); expect(-EOPNOTSUPP);
	caps = good;
	caps.live_xfd = 1; expect(-EINVAL); caps = good;
	caps.live_xss = 1; expect(-EINVAL); caps = good;

	/* Revalidate volatile state at each handoff, before CLTS. A valid
	 * guest lazy-FPU TS bit is not rejected or lost. */
	caps.leafd1_eax = FKI_XSTATE_CPUID_XFD | FKI_XSTATE_CPUID_XSAVES;
	caps.supported_xss = BIT(11);
	caps.xfd_known = caps.xss_known = 1;
	assert(fki_xstate_plan_build(&caps, &plan) == 0);
	memset(&live, 0, sizeof(live));
	live.xcr0 = host;
	live.current_bytes = 2696;
	live.cr4 = FKI_XSTATE_CR4_OSXSAVE;
	live.xss_known = live.xfd_known = 1;
	assert(fki_xstate_runtime_check(&caps, &plan, &live, 0) == 0);
	live.xfd = 1; assert(fki_xstate_runtime_check(&caps, &plan, &live, 0) == -EOPNOTSUPP); live.xfd = 0;
	live.xss = BIT(11); assert(fki_xstate_runtime_check(&caps, &plan, &live, 0) == -EOPNOTSUPP); live.xss = 0;
	live.xss_known = 0; assert(fki_xstate_runtime_check(&caps, &plan, &live, 0) == -EOPNOTSUPP); live.xss_known = 1;
	live.current_bytes--; assert(fki_xstate_runtime_check(&caps, &plan, &live, 0) == -EINVAL); live.current_bytes++;
	live.xcr0 = FKI_XSTATE_AVX_MASK;
	live.current_bytes = 832;
	assert(fki_xstate_runtime_check(&caps, &plan, &live, 0) == -EOPNOTSUPP);
	live.cr0 = FKI_XSTATE_CR0_TS;
	assert(fki_xstate_runtime_check(&caps, &plan, &live, 1) == 0);
	live.cr0 |= FKI_XSTATE_CR0_EM;
	assert(fki_xstate_runtime_check(&caps, &plan, &live, 1) == -EOPNOTSUPP);
	live.cr0 = FKI_XSTATE_CR0_TS;
	live.cr4 |= FKI_XSTATE_CR4_CET;
	assert(fki_xstate_runtime_check(&caps, &plan, &live, 1) == -EOPNOTSUPP);
	caps = good;

	/* A CPU can enumerate more standard user components than either
	 * world can activate. Allocate for maximum geometry (not 4096 or
	 * the current EBX), then reject unsupported *active* features. */
	caps.leafd1_eax = FKI_XSTATE_CPUID_XFD;
	caps.xfd_known = 1;
	component(17, 2752, 64, FKI_XSTATE_COMP_ALIGN64);
	component(18, 2816, 8192, FKI_XSTATE_COMP_ALIGN64 | FKI_XSTATE_COMP_XFD);
	caps.max_bytes = 11008;
	assert(fki_xstate_plan_build(&caps, &plan) == 0);
	assert(plan.host_bytes == 2696 && plan.allocation_bytes == 12288);
	assert(fki_xstate_buffer_check(&caps, &plan, host, 0, 2696, image, 4096) == -ENOSPC);
	assert(fki_xstate_buffer_check(&caps, &plan, host, 0, 2696, image, 12288) == 0);
	caps.live_xcr0 |= BIT(17) | BIT(18);
	caps.current_bytes = caps.max_bytes;
	expect(-EOPNOTSUPP); /* AMX active, not supported by this bridge */
	caps.live_xcr0 &= ~BIT(17); expect(-EINVAL);
	caps = good;
	component(20, 65000, 536, 0); /* unknown inactive, bounded layout */
	caps.max_bytes = FKI_XSTATE_MAX_BYTES;
	assert(fki_xstate_plan_build(&caps, &plan) == 0);
	assert(plan.allocation_bytes == FKI_XSTATE_MAX_BYTES);
	caps.live_xcr0 |= BIT(20); caps.current_bytes = caps.max_bytes;
	expect(-EOPNOTSUPP);

	puts("PASS: standard XSAVE geometry, XCR0 dependencies, dynamic buffer and fail-closed restore validation");
	return 0;
}
