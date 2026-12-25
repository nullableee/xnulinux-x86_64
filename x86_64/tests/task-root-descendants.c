/* SPDX-License-Identifier: APSL-2.0
 * Offline topology oracle for ONE synthetic layout. Every PTE is just a
 * number in private process memory. Data PFNs remain PROT_NONE, including
 * the RX-shaped one. No production verifier, user entry or native pmap.
 */
#define main previous_task_root_suite
#include "test-task-roots.c"
#undef main

enum role { ROOT, PDPT, PD, TEXT_PT, STACK_PT, TEXT, STACK, END_ROLE };
static const uint64_t full = FREE, restricted = FREE + P;
static const uint64_t pa[END_ROLE] = {
    [PDPT] = FREE + 4*P, [PD] = FREE + 5*P,
    [TEXT_PT] = FREE + 6*P, [STACK_PT] = FREE + 7*P,
    [TEXT] = FREE + 8*P, [STACK] = FREE + 9*P,
};
enum { PRESENT = 1, WRITE = 2 };
#define UR (PRESENT | XNU_TR_USER)
#define UW (UR | WRITE)

/* Sparse, exhaustive low-half manifest; full and restricted must expose
 * exactly these paths. Fixed slots model a text VA 0x400000 and stack VA
 * 0x807000. Independent fixture construction below. No general VA walker.
 */
static enum role child(enum role table, unsigned i)
{
    switch (table) {
    case ROOT: return i == 0 ? PDPT : END_ROLE;
    case PDPT: return i == 0 ? PD : END_ROLE;
    case PD: return i == 2 ? TEXT_PT : i == 4 ? STACK_PT : END_ROLE;
    case TEXT_PT: return i == 0 ? TEXT : END_ROLE;
    case STACK_PT: return i == 7 ? STACK : END_ROLE;
    default: return END_ROLE;
    }
}

struct observations { uint64_t text_pa, stack_pa; };
struct walk {
    const struct xnu_task_root_registry *r;
    struct observations result;
    unsigned seen;
};

static int owned(const struct xnu_task_root_registry *r, enum role role,
                 uint64_t p)
{
    if (role <= ROOT || role >= END_ROLE || p != pa[role] ||
        !xnu_tr_free_page(&r->view, p) || xnu_tr_is_root(r, p) ||
        xnu_tr_is_high_child(r, p))
        return 0;
    const struct linux64_host_map *bridge = &r->view.ledger->expected;
    for (unsigned i = 0; i < bridge->count; i++)
        if (bridge->pa[i] == p)
            return 0;
    return 1;
}

/* Only call for the actual registered roots or explicitly owned table
 * roles. Leaf PFNs are compared, never converted to C pointers. Reject
 * unknown slots (even nonpresent garbage), unknown flags and PS entries.
 */
static int scan(struct walk *w, enum role role, uint64_t p, unsigned level,
                int parent_w, int parent_nx)
{
    if (level > 3 || role > STACK_PT ||
        (role != ROOT && !owned(w->r, role, p)))
        return -EINVAL;
    const uint64_t *table = xnu_tr_arena_page(&w->r->view, p);
    if (!table)
        return -ERANGE;
    unsigned slots = role == ROOT ? 256 : 512;
    for (unsigned i = 0; i < slots; i++) {
        uint64_t e = xnu_tr_read(table + i);
        enum role expected = child(role, i);
        if (expected == END_ROLE) {
            if (e)
                return -EACCES;
            continue;
        }
        uint64_t pp = e & XNU_TR_PFN;
        if ((e & UR) != UR ||
            (e & ~(XNU_TR_PFN | XNU_TR_AD | UW | XNU_TR_NX)) ||
            !owned(w->r, expected, pp) || (w->seen & (1U << expected)))
            return -EACCES;
        w->seen |= 1U << expected;
        int writable = parent_w && (e & WRITE);
        int nx = parent_nx || (e & XNU_TR_NX);
        if (expected == TEXT || expected == STACK) {
            if (level != 3)
                return -EINVAL;
            if (expected == TEXT) {
                if ((e & WRITE) || writable || nx)
                    return -EACCES;
                w->result.text_pa = pp;
            } else {
                if (!writable || !(e & XNU_TR_NX) || !nx)
                    return -EACCES;
                w->result.stack_pa = pp;
            }
        } else {
            int err = scan(w, expected, pp, level+1, writable, nx);
            if (err)
                return err;
        }
    }
    return 0;
}

static int observe(const struct xnu_task_root_registry *r,
                   const struct xnu_task_root_cert *saved,
                   struct observations *out)
{
    /* A restricted CR3 is private registry data, never a caller or a
     * substitute for an actual full-root certificate. */
    if (xnu_tr_cert_still_current(r, saved, full) ||
        saved->kind != XNU_TR_KIND_FULL)
        return -EACCES;
    const struct xnu_task_root_pair *pair = NULL;
    for (unsigned i = 0; i < XNU_TR_PAIRS; i++)
        if (r->pairs[i].generation == saved->generation &&
            r->pairs[i].full == full)
            pair = &r->pairs[i];
    if (!pair || pair->restricted != restricted)
        return -EACCES;
    struct walk a = { .r = r }, b = { .r = r };
    unsigned all = ((1U << END_ROLE) - 1U) & ~(1U << ROOT);
    if (scan(&a, ROOT, full, 0, 1, 0) ||
        scan(&b, ROOT, pair->restricted, 0, 1, 0) ||
        a.seen != all || b.seen != all ||
        a.result.text_pa != b.result.text_pa ||
        a.result.stack_pa != b.result.stack_pa ||
        xnu_tr_cert_still_current(r, saved, full))
        return -EACCES;
    *out = a.result;
    return 0;
}

static void link_roots(struct fixture *f)
{
    change(raw_page(f, full), 0, pa[PDPT] | UW | XNU_TR_AD);
    change(raw_page(f, restricted), 0, pa[PDPT] | UW);
}
static void populate(struct fixture *f)
{
    const enum role pages[] = {PDPT, PD, TEXT_PT, STACK_PT};
    for (unsigned i = 0; i < sizeof(pages)/sizeof(pages[0]); i++)
        ro(page(f, pa[pages[i]]));
    change(raw_page(f, pa[PDPT]), 0, pa[PD] | UW);
    change(raw_page(f, pa[PD]), 2, pa[TEXT_PT] | UW);
    change(raw_page(f, pa[PD]), 4, pa[STACK_PT] | UW);
    change(raw_page(f, pa[TEXT_PT]), 0, pa[TEXT] | UR);
    change(raw_page(f, pa[STACK_PT]), 7, pa[STACK] | UW | XNU_TR_NX);
    link_roots(f);
}

static unsigned denied;
static void reject(const struct fixture *f, const struct xnu_task_root_cert *cert)
{
    struct observations out = {0xfeed, 0xbeef};
    assert(observe(&f->r, cert, &out) < 0);
    assert(out.text_pa == 0xfeed && out.stack_pa == 0xbeef);
    ++denied;
}
static void succeeds(const struct fixture *f, const struct xnu_task_root_cert *c)
{
    struct observations out = {0};
    assert(!observe(&f->r, c, &out));
    assert(out.text_pa == pa[TEXT] && out.stack_pa == pa[STACK]);
}
int main(void)
{
    struct fixture f;
    struct xnu_task_root_cert cert, newer;
    setup(&f);
    READY(&f);
    make_pair(&f, full, restricted);
    OK(REGISTER(&f, full, restricted));
    OK(xnu_tr_certify(&f.r, full, &cert));
    CERT_BAD(&f, restricted);
    populate(&f);
    succeeds(&f, &cert);
    uint64_t *dp = raw_page(&f, pa[PDPT]), *pd = raw_page(&f, pa[PD]);
    uint64_t *t = raw_page(&f, pa[TEXT_PT]), *s = raw_page(&f, pa[STACK_PT]);
    uint64_t *fr = raw_page(&f, full), *ur = raw_page(&f, restricted);
#define MUTATE(table, idx, expr) do { \
    uint64_t keep = (table)[idx]; change(table, idx, (expr)); \
    reject(&f, &cert); change(table, idx, keep); \
} while (0)
    MUTATE(dp, 0, dp[0] & ~PRESENT);
    MUTATE(dp, 0, dp[0] & ~XNU_TR_USER);
    MUTATE(dp, 0, dp[0] | 0x80);
    MUTATE(pd, 2, pd[2] | XNU_TR_NX);
    MUTATE(pd, 4, pd[4] & ~WRITE);
    MUTATE(pd, 4, pd[4] & ~XNU_TR_USER);
    MUTATE(pd, 2, pd[2] | 0x80);
    MUTATE(pd, 2, pa[PDPT] | UW);             /* cycle */
    MUTATE(pd, 4, pa[TEXT_PT] | UW);          /* extra path to same table */
    MUTATE(pd, 2, pa[STACK] | UW);            /* data mistaken for table */
    MUTATE(pd, 2, (FREE + 31*P) | UW);        /* unowned PROT_NONE */
    MUTATE(dp, 0, f.l.expected.pa[0] | UW);   /* host PFN as table */
    MUTATE(t, 0, t[0] | WRITE);               /* W+X */
    MUTATE(t, 0, t[0] | XNU_TR_NX);
    MUTATE(s, 7, s[7] & ~WRITE);
    MUTATE(s, 7, s[7] & ~XNU_TR_NX);
    MUTATE(s, 7, s[7] & ~XNU_TR_USER);
    MUTATE(s, 7, s[7] | (1ULL << 62));       /* unmodelled flags */
    MUTATE(t, 0, pa[STACK] | UR);             /* stack also aliased as text */
    MUTATE(t, 0, pa[TEXT_PT] | UR);           /* table as data */
    MUTATE(t, 0, restricted | UR);             /* registry root as data */
    MUTATE(t, 0, SCRATCH | UR);
    MUTATE(t, 0, f.l.expected.pa[0] | UR);    /* host bridge stack */
    MUTATE(t, 0, f.l.expected.pa[2] | UR);    /* metadata bridge in arena */
    MUTATE(t, 1, pa[TEXT] | UR);              /* second alias anywhere */
    MUTATE(dp, 400, f.l.expected.pa[1] | UW);
    MUTATE(pd, 420, 0x20);                    /* unknown nonpresent bits */
    MUTATE(fr, 0, (FREE + 32*P) | UW);        /* split full/restricted */
    MUTATE(ur, SLOT(STACK_VA), fr[SLOT(STACK_VA)]);
    change(pd, 4, pd[4] | XNU_TR_NX);         /* inherited NX on stack */
    succeeds(&f, &cert);
    change(pd, 4, pd[4] & ~XNU_TR_NX);
    change(t, 0, t[0] | XNU_TR_AD);           /* live A/D are benign */
    succeeds(&f, &cert);
    OK(UNREGISTER(&f, full, restricted));
    reject(&f, &cert);
    make_pair(&f, full, restricted);
    OK(REGISTER(&f, full, restricted));
    link_roots(&f);
    OK(xnu_tr_certify(&f.r, full, &newer));
    assert(newer.generation != cert.generation);
    reject(&f, &cert);
    succeeds(&f, &newer);
    OK(UNREGISTER(&f, full, restricted));
    close_fixture(&f);
    printf("PASS synthetic owned low-half topology: two inert PFNs, %u negative cases; no VM, no executable mappings or native Ring 3 proof\n", denied);
    return 0;
}
