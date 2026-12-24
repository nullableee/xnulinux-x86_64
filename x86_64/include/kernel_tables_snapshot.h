/* SPDX-License-Identifier: MIT */
/* Host-side immutable ledger of one synchronous call-210 verification run. */
#ifndef XNU_KERNEL_TABLES_SNAPSHOT_H
#define XNU_KERNEL_TABLES_SNAPSHOT_H

#include "boot_args_x86_64.h"

struct xnu_kernel_tables_snapshot {
	const void *kc_va;
	uint64_t kc_pa, kc_size, tail_offset;
	uint64_t arena_pa, arena_size;
	struct linux64_host_map expected;
};

/* The boot page-table walk is restricted to the KC scratch view inside the
 * actual owned arena. No mutable loader metadata is consulted on upcall. */
static inline int
xnu_kernel_tables_layout_valid(const struct xnu_kernel_tables_snapshot *ledger)
{
	return ledger && ledger->kc_va && ledger->arena_pa && ledger->arena_size &&
	    !((ledger->arena_pa | ledger->arena_size | ledger->kc_pa |
	    ledger->kc_size | ledger->tail_offset) & 4095ULL) &&
	    ledger->arena_size <= ~(uint64_t)0 - ledger->arena_pa &&
	    ledger->kc_size >= 4096ULL && ledger->kc_size <= ledger->arena_size &&
	    ledger->kc_pa >= ledger->arena_pa &&
	    ledger->kc_pa - ledger->arena_pa <= ledger->arena_size - ledger->kc_size &&
	    ledger->tail_offset <= ledger->kc_size - 4096ULL &&
	    ledger->expected.count && ledger->expected.count <= LINUX64_HOST_MAP_MAX;
}

/* Inputs are page-aligned VA/PA pairs. Reject any physical page in the
 * exposed arena and overlap with either explicit host alias, including the
 * same physical page at a different shared VA. This is a bootstrap-map
 * ownership check, not a malicious-ring-0 isolation boundary. */
static inline int
xnu_kernel_tables_page_shared(const struct xnu_kernel_tables_snapshot *ledger,
    uint64_t va, uint64_t pa)
{
	unsigned int i;

	if (!xnu_kernel_tables_layout_valid(ledger) || !pa ||
	    ((va | pa) & 4095ULL) ||
	    (pa >= ledger->arena_pa && pa - ledger->arena_pa < ledger->arena_size))
		return 1;
	for (i = 0; i < ledger->expected.count; i++) {
		if (!ledger->expected.pa[i] ||
		    ((ledger->expected.va[i] | ledger->expected.pa[i]) & 4095ULL) ||
		    ledger->expected.va[i] == va || ledger->expected.pa[i] == pa)
			return 1;
	}
	return 0;
}

typedef int (*xnu_hook_kernel_tables_fn)(
    const struct xnu_kernel_tables_snapshot *ledger, unsigned long pa);

/* FKI owns a private copy until the quiescent unregister call. */
int xnu_hook_set_kernel_tables_verify(xnu_hook_kernel_tables_fn fn,
    const struct xnu_kernel_tables_snapshot *ledger);

#endif
