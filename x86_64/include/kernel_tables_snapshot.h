/* SPDX-License-Identifier: MIT */
/* Host-side immutable ledger of one synchronous call-210 verification run. */
#ifndef XNU_KERNEL_TABLES_SNAPSHOT_H
#define XNU_KERNEL_TABLES_SNAPSHOT_H

#include "boot_args_x86_64.h"

struct fki_x86_state;
struct xnu_kernel_tables_snapshot;

/* The private loader-created root and exact copied descriptor-object offsets.
 * These addresses/lengths are validated once by the loader, not supplied by an
 * upcall. A synthetic clone is opt-in only for an explicitly identified test
 * fixture; its exact root entries are compared to the loader's root. */
struct xnu_descriptor_layout {
    const void *boot_pt_va;
    uint64_t boot_pt_pa, boot_pt_size, image_base, image_size;
    uint64_t gdt, tss, early_idt, idt, ldt, smoke_root;
};

typedef int (*xnu_hook_desc_verify_fn)(
    const struct xnu_kernel_tables_snapshot *ledger,
    struct fki_x86_state *state, uint64_t tables_root, unsigned int stage);

/* Verified canonical reply mailbox, fixed by the copied image rather than
 * supplied by a guest request. The host never writes an arbitrary guest VA. */
typedef int (*xnu_hook_rng_verify_fn)(
    const struct xnu_kernel_tables_snapshot *ledger,
    const struct fki_x86_state *state, uint64_t tables_root, unsigned int stage);

#define XNU_DESC_STAGE_BOOT 0U
#define XNU_DESC_STAGE_TABLES 1U
#define XNU_DESC_STAGE_READY 2U

struct xnu_kernel_tables_snapshot {
	const void *kc_va;
	/* Immutable host-only base of the exact exposed carved arena, not
	 * a guest pointer or a physical-to-virtual conversion. */
	const void *arena_va;
	uint64_t kc_pa, kc_size, tail_offset;
	uint64_t arena_pa, arena_size;
	struct linux64_host_map expected;
	struct xnu_descriptor_layout desc;
	xnu_hook_desc_verify_fn verify_desc;
	uint64_t rng_offset;
	xnu_hook_rng_verify_fn verify_rng;
	/* Loader-only explicit opt-in to a fixed synthetic read-only fixture. */
	unsigned int smoke_ramdisk;
	/* Distinct opt-in original static Mach-O development fixture. */
	unsigned int smoke_exec_ramdisk;
	/* Distinct opt-in original non-executable storage transport fixture. */
	unsigned int smoke_storage_transport;
	/* Distinct opt-in original nonbootable FAT16 diagnostic fixture. */
	unsigned int smoke_fat_diag;
	unsigned int smoke_macho_diag;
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
