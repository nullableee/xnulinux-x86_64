/* SPDX-License-Identifier: MIT */
/*
 * EXPERIMENTAL: one READY BSP, original exec fixture only.
 * Root registration and upper-level alias proof; NOT a user-return gate,
 * malicious-guest isolation, or permission to execute a task/user CR3.
 *
 * The caller must be the synchronous FKI host gate with interrupts restored
 * and foreign execution parked. The registry/ledger are verified private
 * Linux pages; the immutable arena pointer is derived from the genuine
 * loader-owned allocation, not from any guest argument. Neither host pointer
 * provenance nor pmap lifetime can be proven by arithmetic alone.
 *
 * Every guest-request field is an integer physical frame, not a pointer.
 * All reads use only two predetermined host views of the owned arena:
 *   canonical interim table tree (KC scratch) for existing bridge proof,
 *   full/restricted PML4 pages (strict free tail beyond KC scratch).
 * No walk of arbitrary lower-half descendants and no physical-to-virtual
 * conversion of guest-supplied values. No page-table writes.
 */
#ifndef FKI_TASK_ROOTS_H
#define FKI_TASK_ROOTS_H

#include "../include/kernel_tables_snapshot.h"
#include "../xnu-ko/boot_pt_verify.h"
#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/compiler.h>
#else
#include <errno.h>
#endif

#define XNU_TR_PAGE          4096ULL
#define XNU_TR_ALIGN         (2ULL << 20)
#define XNU_TR_ARENA_LIMIT   (1000ULL << 20)
#define XNU_TR_SCRATCH       (8ULL << 20)
#define XNU_TR_MIN_FREE      (64ULL << 20)
#define XNU_TR_PFN           XNU_BOOT_PT_PFN
#define XNU_TR_AD            0x60ULL
#define XNU_TR_PW            0x03ULL
#define XNU_TR_USER          0x04ULL
#define XNU_TR_NX            (1ULL << 63)
#define XNU_TR_DBLMAP        493U
/* Current hosted arena endpoint <=1000MiB and source phys_random_L3 is u8;
 * <512 PDPT slots even with native four-GiB MMIO allowance. Exactly one
 * physmap PML4 at KERNEL_KEXTS_INDEX - 1. KASAN is disabled in this build. */
#define XNU_TR_PHYSMAP       509U
#define XNU_TR_KEXT          510U
#define XNU_TR_KERNEL        511U
#define XNU_TR_PAIRS         64U
#define XNU_TR_KIND_KERNEL   1U
#define XNU_TR_KIND_FULL     2U
#define XNU_TR_PINNED        1U
#define XNU_TR_READY         2U

struct xnu_task_root_view {
    const struct xnu_kernel_tables_snapshot *ledger; /* immutable, private */
    const unsigned char *arena_va; /* exact aligned carved owner view */
    uint64_t arena_pa, arena_size, free_start, kernel_root;
};

struct xnu_task_root_pair {
    uint64_t full, restricted, generation;
};

struct xnu_task_root_cert {
    uint64_t actual_root, canonical_root, generation;
    unsigned int kind;
};

/* Allocate one page of private host memory before foreign execution. Reset
 * only at quiescent teardown, after the last callback; certs are ephemeral
 * within a single run, never retained across teardown. */
struct xnu_task_root_registry {
    struct xnu_task_root_view view;
    uint64_t high[256]; /* frozen normalized canonical upper PML4 topology */
    struct xnu_task_root_pair pairs[XNU_TR_PAIRS];
    uint64_t last_generation;
    unsigned int count, phase;
};
_Static_assert(sizeof(struct xnu_task_root_registry) <= XNU_TR_PAGE,
    "task root registry must fit one verified private host page");

static inline uint64_t
xnu_tr_read(const uint64_t *p)
{
#ifdef __KERNEL__
    return READ_ONCE(*p);
#else
    return *p;
#endif
}

static inline int
xnu_tr_page_in(uint64_t base, uint64_t size, uint64_t pa)
{
    return pa && !(pa & ~XNU_TR_PFN) && pa >= base &&
        size >= XNU_TR_PAGE && pa - base <= size - XNU_TR_PAGE;
}

/* This may only be called after xnu_tr_view_make checked the full view.
 * In particular, pa cannot be a host PFN outside the owned arena. */
static inline const uint64_t *
xnu_tr_arena_page(const struct xnu_task_root_view *v, uint64_t pa)
{
    if (!v || !xnu_tr_page_in(v->arena_pa, v->arena_size, pa))
        return NULL;
    return (const uint64_t *)(v->arena_va + (size_t)(pa - v->arena_pa));
}

static inline int
xnu_tr_free_page(const struct xnu_task_root_view *v, uint64_t pa)
{
    return v && pa >= v->free_start &&
        xnu_tr_page_in(v->arena_pa, v->arena_size, pa);
}

/* Only the explicit original-exec fixture receives a dynamic root registry.
 * The loader has already proved arena_va against its actual allocation;
 * check the immutable copied geometry and bridge ledger before publication. */
static inline int
xnu_tr_layout_check(const struct xnu_kernel_tables_snapshot *l,
    const void *arena_va)
{
    uint64_t kc_offset;
    unsigned int i, j;
    if (!xnu_kernel_tables_layout_valid(l) ||
        l->smoke_exec_ramdisk != 1 || l->smoke_ramdisk || l->smoke_storage_transport ||
        l->smoke_fat_diag || l->smoke_macho_diag ||
        !arena_va || l->arena_va != arena_va ||
        ((uintptr_t)arena_va & (XNU_TR_PAGE - 1)) ||
        ((l->arena_pa | l->arena_size) & (XNU_TR_ALIGN - 1)) ||
        l->arena_size > XNU_TR_ARENA_LIMIT ||
        l->arena_pa > XNU_TR_ARENA_LIMIT - l->arena_size ||
        l->arena_size > (uint64_t)(~(uintptr_t)0) - (uintptr_t)arena_va ||
        l->kc_size - l->tail_offset != XNU_TR_SCRATCH ||
        !l->tail_offset || (l->expected.pad != 0))
        return -EINVAL;
    kc_offset = l->kc_pa - l->arena_pa;
    if ((uintptr_t)l->kc_va != (uintptr_t)arena_va + kc_offset ||
        kc_offset < 4 * XNU_TR_PAGE ||
        l->arena_size - kc_offset - l->kc_size < XNU_TR_MIN_FREE)
        return -ERANGE;

    /* Old call210 proves the bridge leaves. Reject malformed or duplicate
     * VA records first, and allow physical overlap only for the existing
     * exact reserved metadata identity aliases; no guest-owned data alias. */
    for (i = 0; i < l->expected.count; ++i) {
        uint64_t va = l->expected.va[i], pa = l->expected.pa[i];
        unsigned int slot = (unsigned int)((va >> 39) & 511ULL);
        if (va < 0xffff800000000000ULL || va > ~(uint64_t)0 - XNU_TR_PAGE ||
            (va & (XNU_TR_PAGE - 1)) ||
            !pa || (pa & ~XNU_TR_PFN) ||
            slot == XNU_TR_DBLMAP || slot == 494U || slot == 495U ||
            slot == XNU_TR_PHYSMAP ||
            slot == XNU_TR_KEXT)
            return -EINVAL;
        if (xnu_tr_page_in(l->arena_pa, l->arena_size, pa) &&
            (pa >= l->kc_pa || va != 0xffffff8000000000ULL + pa))
            return -EACCES;
        for (j = 0; j < i; ++j)
            if (l->expected.va[j] == va)
                return -EINVAL;
    }

    return 0;
}

/* Host-only arguments, copied from the original allocation and the exact
 * call210 acknowledged root. Pin immediately after successful verification;
 * complete the registry only after native slot510 allocation and before
 * the first task pmap activation. */
static inline int
xnu_tr_view_make(struct xnu_task_root_view *out,
    const struct xnu_kernel_tables_snapshot *l, const void *arena_va,
    uint64_t kernel_root, uint64_t captured_root, unsigned int stage)
{
    struct xnu_task_root_view v;
    int err;
    if (!out ||
        (stage != XNU_DESC_STAGE_TABLES && stage != XNU_DESC_STAGE_READY) ||
        captured_root != kernel_root)
        return -EINVAL;
    err = xnu_tr_layout_check(l, arena_va);
    if (err)
        return err;
    if (!xnu_tr_page_in(l->kc_pa + l->tail_offset,
        l->kc_size - l->tail_offset, kernel_root))
        return -ERANGE;

    v = (struct xnu_task_root_view) {
        .ledger = l, .arena_va = arena_va,
        .arena_pa = l->arena_pa, .arena_size = l->arena_size,
        .free_start = l->kc_pa + l->kc_size, .kernel_root = kernel_root,
    };
    *out = v;
    return 0;
}

static inline int
xnu_tr_expected_high(const struct xnu_kernel_tables_snapshot *l,
    unsigned int slot)
{
    unsigned int i;
    if (slot == XNU_TR_DBLMAP || slot == XNU_TR_PHYSMAP ||
        slot == XNU_TR_KEXT || slot == XNU_TR_KERNEL)
        return 1;
    for (i = 0; i < l->expected.count; ++i)
        if (((l->expected.va[i] >> 39) & 511ULL) == slot)
            return 1;
    return 0;
}

static inline int
xnu_tr_bridge_proof(const struct xnu_task_root_view *v)
{
    const struct xnu_kernel_tables_snapshot *l = v->ledger;
    /* Existing actual-source verifier follows only owned scratch pages and
     * insists all explicit alias PFNs/flags still match. No permission
     * relaxation if an alias's live flags change after bootstrap. */
    return xnu_verify_boot_tables(l->kc_va, l->kc_pa, l->kc_size,
        l->tail_offset, v->kernel_root, v->kernel_root, &l->expected, NULL);
}

static inline int
xnu_tr_kernel_shape(const struct xnu_task_root_view *v, int kext_ready)
{
    const struct xnu_kernel_tables_snapshot *l = v->ledger;
    const uint64_t *root = xnu_tr_arena_page(v, v->kernel_root);
    unsigned int i, j;
    if (!root)
        return -ERANGE;
    for (i = 0; i < 256; ++i)
        if (xnu_tr_read(root + i))
            return -EACCES;
    for (i = 256; i < 512; ++i) {
        uint64_t e = xnu_tr_read(root + i), flags = XNU_TR_PW;
        uint64_t child = e & XNU_TR_PFN;
        if (!xnu_tr_expected_high(l, i) ||
            (i == XNU_TR_KEXT && !kext_ready)) {
            if (e)
                return -EACCES;
            continue;
        }
        /* Native pmap_expand_pml4 sets U/S at KEXT basement's top entry;
         * lower kernel leaves remain supervisor. DBLMAP uses supervisor
         * write/ref; PHYSMAP NX at every level; bridge entries P/RW. */
        if (i == XNU_TR_KEXT)
            flags |= XNU_TR_USER;
        if (i == XNU_TR_PHYSMAP)
            flags |= XNU_TR_NX;
        if ((e & ~(XNU_TR_PFN | XNU_TR_AD)) != flags ||
            !child || child == v->kernel_root)
            return -EACCES;
        if (i == XNU_TR_KEXT) {
            /* The native basement PDPT is dynamically allocated and can
             * be reclaimed scratch, but not image or reserved metadata. */
            if (child < l->kc_pa + l->tail_offset ||
                !xnu_tr_page_in(v->arena_pa, v->arena_size, child))
                return -ERANGE;
        } else if (!xnu_tr_page_in(l->kc_pa + l->tail_offset,
            l->kc_size - l->tail_offset, child)) {
            return -ERANGE;
        }
        for (j = 256; j < i; ++j)
            if ((xnu_tr_read(root + j) & XNU_TR_PFN) == child)
                return -EACCES;
    }
    return xnu_tr_bridge_proof(v);
}

/* Run immediately after successful call210, while still on the private
 * Linux gate and before returning to the guest. Stage TABLES means the
 * root already passed the old exact host-map acknowledgement. Slot510
 * is not allocated yet. Freeze every other canonical upper entry now. */
static inline int
xnu_tr_pin_boot(struct xnu_task_root_registry *r,
    const struct xnu_kernel_tables_snapshot *l, const void *arena_va,
    uint64_t kernel_root, uint64_t captured_root, unsigned int stage)
{
    struct xnu_task_root_view v;
    const uint64_t *root;
    unsigned int i;
    int err;
    if (!r || r->view.ledger || r->count || r->last_generation || r->phase)
        return -EBUSY;
    if (stage != XNU_DESC_STAGE_TABLES)
        return -EINVAL;
    for (i = 0; i < XNU_TR_PAIRS; ++i)
        if (r->pairs[i].full || r->pairs[i].restricted || r->pairs[i].generation)
            return -EBUSY;
    err = xnu_tr_view_make(&v, l, arena_va, kernel_root, captured_root, stage);
    if (!err)
        err = xnu_tr_kernel_shape(&v, 0);
    if (err)
        return err;
    root = xnu_tr_arena_page(&v, kernel_root);
    /* All checks completed. Only private registry bytes are written. */
    r->view = v;
    for (i = 256; i < 512; ++i)
        r->high[i - 256] = xnu_tr_read(root + i) & ~XNU_TR_AD;
    r->phase = XNU_TR_PINNED;
    return 0;
}

/* Between call210 and native first task creation, the only allowed
 * topology change is adding the native KEXT basement. Keep every other
 * pinned top-level frame and exact bridge leaf proof live. */
static inline int
xnu_tr_pinned_kernel_live(const struct xnu_task_root_registry *r)
{
    const uint64_t *root;
    unsigned int i;
    int err;
    if (!r || r->phase != XNU_TR_PINNED || !r->view.ledger)
        return -EINVAL;
    root = xnu_tr_arena_page(&r->view, r->view.kernel_root);
    if (!root)
        return -ERANGE;
    err = xnu_tr_kernel_shape(&r->view,
        xnu_tr_read(root + XNU_TR_KEXT) != 0);
    if (err)
        return err;
    for (i = 256; i < 512; ++i) {
        uint64_t e = xnu_tr_read(root + i), expected = r->high[i - 256];
        if (i == XNU_TR_KEXT)
            continue;
        if (expected ? ((e & ~XNU_TR_AD) != expected) : (e != 0))
            return -EACCES;
    }
    return 0;
}

/* First native task registration, still under canonical kernel CR3,
 * after pmap_init created the single native basement PDPT. No replacement
 * of an originally pinned bridge subtree is permitted even if its required
 * leaf translations happen to match again. */
static inline int
xnu_tr_init(struct xnu_task_root_registry *r,
    const struct xnu_kernel_tables_snapshot *l, const void *arena_va,
    uint64_t kernel_root, uint64_t captured_root, unsigned int stage)
{
    struct xnu_task_root_view v;
    const uint64_t *root;
    unsigned int i;
    int err;
    if (!r || r->phase != XNU_TR_PINNED || r->count || r->last_generation ||
        !r->view.ledger || r->view.ledger != l || r->view.arena_va != arena_va ||
        r->view.kernel_root != kernel_root || stage != XNU_DESC_STAGE_READY)
        return -EINVAL;
    err = xnu_tr_view_make(&v, l, arena_va, kernel_root, captured_root, stage);
    if (!err)
        err = xnu_tr_pinned_kernel_live(r);
    if (!err)
        err = xnu_tr_kernel_shape(&v, 1);
    if (err)
        return err;
    if (v.arena_pa != r->view.arena_pa || v.arena_size != r->view.arena_size ||
        v.free_start != r->view.free_start)
        return -EINVAL;
    root = xnu_tr_arena_page(&v, kernel_root);
    for (i = 256; i < 512; ++i) {
        uint64_t e = xnu_tr_read(root + i), expected = r->high[i - 256];
        if (i == XNU_TR_KEXT)
            continue;
        if (expected ? ((e & ~XNU_TR_AD) != expected) : (e != 0))
            return -EACCES;
    }
    r->high[XNU_TR_KEXT - 256] = xnu_tr_read(root + XNU_TR_KEXT) & ~XNU_TR_AD;
    r->phase = XNU_TR_READY;
    return 0;
}

static inline int
xnu_tr_kernel_live(const struct xnu_task_root_registry *r)
{
    const uint64_t *root;
    unsigned int i;
    if (!r || !r->view.ledger || r->phase != XNU_TR_READY)
        return -EINVAL;
    root = xnu_tr_arena_page(&r->view, r->view.kernel_root);
    if (!root)
        return -ERANGE;
    for (i = 0; i < 256; ++i)
        if (xnu_tr_read(root + i))
            return -EACCES;
    for (i = 256; i < 512; ++i) {
        uint64_t e = xnu_tr_read(root + i), expected = r->high[i - 256];
        if (expected ? ((e & ~XNU_TR_AD) != expected) : (e != 0))
            return -EACCES;
    }
    /* Even identical PML4 entries are not proof that descendants persisted. */
    return xnu_tr_bridge_proof(&r->view);
}

static inline int
xnu_tr_is_root(const struct xnu_task_root_registry *r, uint64_t pa)
{
    unsigned int i;
    if (pa == r->view.kernel_root)
        return 1;
    for (i = 0; i < XNU_TR_PAIRS; ++i)
        if (r->pairs[i].generation &&
            (pa == r->pairs[i].full || pa == r->pairs[i].restricted))
            return 1;
    return 0;
}

static inline int
xnu_tr_is_high_child(const struct xnu_task_root_registry *r, uint64_t pa)
{
    unsigned int i;
    for (i = 0; i < 256; ++i)
        if ((r->high[i] & XNU_TR_PFN) == pa)
            return 1;
    return 0;
}

static inline int
xnu_tr_pair_shape(const struct xnu_task_root_registry *r,
    uint64_t full, uint64_t restricted, int fresh)
{
    const uint64_t *f, *u;
    unsigned int i, j;
    if (full == restricted || !xnu_tr_free_page(&r->view, full) ||
        !xnu_tr_free_page(&r->view, restricted) ||
        xnu_tr_is_high_child(r, full) || xnu_tr_is_high_child(r, restricted))
        return -ERANGE;
    f = xnu_tr_arena_page(&r->view, full);
    u = xnu_tr_arena_page(&r->view, restricted);
    for (i = 256; i < 512; ++i) {
        uint64_t e = xnu_tr_read(f + i), ue = xnu_tr_read(u + i);
        uint64_t expected = r->high[i - 256];
        if (expected ? ((e & ~XNU_TR_AD) != expected) : (e != 0))
            return -EACCES;
        /* Native restricted pm_upml4 exposes only DBLMAP, not canonical
         * kernel, physmap, or any extra bridge top-level slot. */
        if (i == XNU_TR_DBLMAP) {
            if ((ue & ~XNU_TR_AD) != expected)
                return -EACCES;
        } else if (ue) {
            return -EACCES;
        }
    }
    /* Real pmap_expand_pml4 mirrors a newly linked upper user child
     * into both roots. Validate only these top-level entries here.
     * Complete descendant proof is a separate, mandatory pre-user gate. */
    for (i = 0; i < 256; ++i) {
        uint64_t e = xnu_tr_read(f + i), ue = xnu_tr_read(u + i);
        uint64_t child = e & XNU_TR_PFN;
        if (!e && !ue)
            continue;
        if (fresh || (e & ~XNU_TR_AD) != (ue & ~XNU_TR_AD) ||
            (e & ~(XNU_TR_PFN | XNU_TR_AD)) != (XNU_TR_PW | XNU_TR_USER) ||
            !xnu_tr_free_page(&r->view, child) || child == full ||
            child == restricted || xnu_tr_is_root(r, child) ||
            xnu_tr_is_high_child(r, child))
            return -EACCES;
        for (j = 0; j < i; ++j)
            if ((xnu_tr_read(f + j) & XNU_TR_PFN) == child)
                return -EACCES;
    }
    return 0;
}

/* Use the privately captured actual CR3, never a request parameter. On
 * success the canonical root is ONLY a proof root for existing descriptor /
 * mailbox / bridge walkers. Keep actual_root for hardware reentry. A
 * restricted root is never a host-gate caller. */
static inline int
xnu_tr_certify(const struct xnu_task_root_registry *r, uint64_t actual_root,
    struct xnu_task_root_cert *out)
{
    unsigned int i;
    int err;
    if (!out || !r || !r->view.ledger || r->phase != XNU_TR_READY || !actual_root ||
        (actual_root & ~XNU_TR_PFN))
        return -EINVAL;
    err = xnu_tr_kernel_live(r);
    if (err)
        return err;
    if (actual_root == r->view.kernel_root) {
        *out = (struct xnu_task_root_cert) {
            .actual_root = actual_root, .canonical_root = actual_root,
            .generation = 0, .kind = XNU_TR_KIND_KERNEL,
        };
        return 0;
    }
    for (i = 0; i < XNU_TR_PAIRS; ++i) {
        const struct xnu_task_root_pair *p = r->pairs + i;
        if (p->generation && p->restricted == actual_root)
            return -EACCES;
        if (p->generation && p->full == actual_root) {
            err = xnu_tr_pair_shape(r, p->full, p->restricted, 0);
            if (err)
                return err;
            *out = (struct xnu_task_root_cert) {
                .actual_root = actual_root, .canonical_root = r->view.kernel_root,
                .generation = p->generation, .kind = XNU_TR_KIND_FULL,
            };
            return 0;
        }
    }
    return -ENOENT;
}

static inline int
xnu_tr_cert_still_current(const struct xnu_task_root_registry *r,
    const struct xnu_task_root_cert *old, uint64_t actual_root)
{
    struct xnu_task_root_cert now;
    int err;
    if (!old)
        return -EINVAL;
    err = xnu_tr_certify(r, actual_root, &now);
    if (err)
        return err;
    return now.actual_root == old->actual_root &&
        now.canonical_root == old->canonical_root && now.kind == old->kind &&
        now.generation == old->generation ? 0 : -ESTALE;
}

static inline int
xnu_tr_private_call_ok(const struct xnu_task_root_registry *r,
    uint64_t captured, uint64_t pending)
{
    struct xnu_task_root_cert c;
    int err = xnu_tr_certify(r, captured, &c);
    if (!err && pending && pending != captured)
        err = xnu_tr_certify(r, pending, &c);
    return err;
}

/* Scalar PMAP_REGISTER(full_pa, restricted_pa). captured and pending
 * are private gate state, not guest args. Single BSP, no nested entry;
 * caller aborts on any errno. Guest only requests after new roots are fully
 * initialized, before they can receive a user branch or be activated. */
static inline int
xnu_tr_register(struct xnu_task_root_registry *r, uint64_t captured,
    uint64_t pending, uint64_t full, uint64_t restricted)
{
    unsigned int i, j, slot = XNU_TR_PAIRS;
    int err;
    err = xnu_tr_private_call_ok(r, captured, pending);
    if (err)
        return err;
    if (!xnu_tr_free_page(&r->view, full) ||
        !xnu_tr_free_page(&r->view, restricted) || full == restricted)
        return -ERANGE;
    if (full == captured || restricted == captured || full == pending ||
        restricted == pending || xnu_tr_is_root(r, full) ||
        xnu_tr_is_root(r, restricted))
        return -EBUSY;

    for (i = 0; i < XNU_TR_PAIRS; ++i) {
        const struct xnu_task_root_pair *p = r->pairs + i;
        const uint64_t *f, *u;
        if (!p->generation) {
            if (slot == XNU_TR_PAIRS)
                slot = i;
            continue;
        }
        /* A new root may not reuse any currently visible registered PDPT
         * frame. No descendant-table-type claim is made by this test. */
        f = xnu_tr_arena_page(&r->view, p->full);
        u = xnu_tr_arena_page(&r->view, p->restricted);
        if (!f || !u)
            return -ERANGE;
        for (j = 0; j < 256; ++j) {
            uint64_t fe = xnu_tr_read(f + j), ue = xnu_tr_read(u + j);
            if (((fe & 1ULL) &&
                ((fe & XNU_TR_PFN) == full || (fe & XNU_TR_PFN) == restricted)) ||
                ((ue & 1ULL) &&
                ((ue & XNU_TR_PFN) == full || (ue & XNU_TR_PFN) == restricted)))
                return -EBUSY;
        }
    }
    if (slot == XNU_TR_PAIRS || r->count >= XNU_TR_PAIRS)
        return -ENOSPC;
    if (r->last_generation == ~(uint64_t)0)
        return -EOVERFLOW;
    err = xnu_tr_pair_shape(r, full, restricted, 1);
    if (err)
        return err;
    r->pairs[slot] = (struct xnu_task_root_pair) {
        .full = full, .restricted = restricted,
        .generation = r->last_generation + 1,
    };
    ++r->last_generation;
    ++r->count;
    return 0;
}

/* Scalar PMAP_UNREGISTER(full_pa, restricted_pa). Must follow guest
 * native inactive/refcount/TLB lifetime proof and precede both zfree calls.
 * A mismatched pair cannot remove a different registration. Current/pending
 * full or restricted roots (hardware ownership) may never retire. */
static inline int
xnu_tr_unregister(struct xnu_task_root_registry *r, uint64_t captured,
    uint64_t pending, uint64_t full, uint64_t restricted)
{
    unsigned int i;
    int err = xnu_tr_private_call_ok(r, captured, pending);
    if (err)
        return err;
    if (full == captured || restricted == captured || full == pending ||
        restricted == pending)
        return -EBUSY;
    for (i = 0; i < XNU_TR_PAIRS; ++i) {
        struct xnu_task_root_pair *p = r->pairs + i;
        if (p->generation && p->full == full && p->restricted == restricted) {
            *p = (struct xnu_task_root_pair) { 0 };
            --r->count;
            return 0;
        }
    }
    return -ENOENT;
}

/* Sole teardown operation. Caller guarantees guest stopped and no remaining
 * callback/certificate. Never called by a guest request. */
static inline void
xnu_tr_reset_quiescent(struct xnu_task_root_registry *r)
{
    if (r)
        *r = (struct xnu_task_root_registry) { 0 };
}

#endif
