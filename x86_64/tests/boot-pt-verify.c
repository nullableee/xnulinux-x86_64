/* SPDX-License-Identifier: GPL-2.0-only */
/* Exercise the loader's actual call-210 helper; no privileged paging or VM. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../xnu-ko/boot_pt_verify.h"
#include "../include/kernel_tables_snapshot.h"

#define PAGE UINT64_C(4096)
#define WORDS (PAGE / sizeof(uint64_t))
#define NPAGE 10
#define BASE UINT64_C(0x7ea1000)
#define SIZE (NPAGE * PAGE)
#define TAIL (2 * PAGE)
#define ROOT (BASE + TAIL)
#define V0 UINT64_C(0xffffffffc0604000)
#define V1 UINT64_C(0xffffd45cc0578000)
#define P0 UINT64_C(0x02468000)
#define P1 UINT64_C(0x134ec000)

#define PRESENT UINT64_C(1)
#define WRITE UINT64_C(2)
#define USER UINT64_C(4)
#define ACCESSED UINT64_C(0x20)
#define DIRTY UINT64_C(0x40)
#define PS_PAT UINT64_C(0x80)
#define NX (UINT64_C(1) << 63)

static _Alignas(4096) uint64_t kc[NPAGE][WORDS];
static unsigned char snapshot[sizeof(kc)];
static struct linux64_host_map map;

static unsigned int index_at(uint64_t va, unsigned int level)
{
    return (va >> (12 + (level - 1) * 9)) & 511u;
}

static uint64_t *entry(unsigned int page, uint64_t va, unsigned int level)
{
    return &kc[page][index_at(va, level)];
}

static uint64_t table(unsigned int page)
{
    return (BASE + page * PAGE) | PRESENT | WRITE;
}

static void reset(void)
{
    memset(kc, 0, sizeof(kc));
    memset(&map, 0, sizeof(map));
    /* Distinct L4 branches for module text and host vmalloc stack.
     * The final PT in the second branch lies exactly at the region's end. */
    *entry(2, V0, 4) = table(3);
    *entry(3, V0, 3) = table(4);
    *entry(4, V0, 2) = table(5);
    *entry(5, V0, 1) = P0 | PRESENT | WRITE;
    *entry(2, V1, 4) = table(7);
    *entry(7, V1, 3) = table(8);
    *entry(8, V1, 2) = table(9);
    *entry(9, V1, 1) = P1 | PRESENT | WRITE;
    map.count = 2;
    map.va[0] = V0;
    map.va[1] = V1;
    map.pa[0] = P0;
    map.pa[1] = P1;
    /* Unused image content must not change or be treated as tables. */
    memset(&kc[0], 0xa5, PAGE);
}

static void check(const void *view, uint64_t base, uint64_t size,
    uint64_t tail, uint64_t captured, uint64_t requested, int ok,
    uint64_t expected_bad)
{
    struct linux64_host_map old_map = map;
    uint64_t bad = UINT64_MAX;
    memcpy(snapshot, kc, sizeof(kc));
    int rc = xnu_verify_boot_tables(view, base, size, tail, captured,
        requested, &map, &bad);
    assert((ok && rc == 0) || (!ok && rc < 0));
    if (!ok) {
        assert(bad == expected_bad);
    }
    assert(memcmp(snapshot, kc, sizeof(kc)) == 0);
    assert(memcmp(&old_map, &map, sizeof(map)) == 0);
}

static void good(void)
{
    check(kc, BASE, SIZE, TAIL, ROOT, ROOT, 1, 0);
}

static void bad_va(uint64_t va)
{
    check(kc, BASE, SIZE, TAIL, ROOT, ROOT, 0, va);
}

static void bad_view(const void *view, uint64_t base, uint64_t size,
    uint64_t tail, uint64_t captured, uint64_t requested)
{
    check(view, base, size, tail, captured, requested, 0, 0);
}

static void test_private_ledger(void)
{
    const uint64_t private_va = UINT64_C(0xffffd45cc0600000);
    const uint64_t private_pa = UINT64_C(0x19000000);
    struct xnu_kernel_tables_snapshot loader, owned;
    uint64_t bad = UINT64_MAX;

    reset();
    loader = (struct xnu_kernel_tables_snapshot){
        .kc_va = kc, .kc_pa = BASE, .kc_size = SIZE,
        .tail_offset = TAIL, .arena_pa = BASE, .arena_size = SIZE,
        .expected = map,
    };
    /* FKI copies this entire value, not any pointer to the mutable map. */
    memcpy(&owned, &loader, sizeof(owned));
    assert(!xnu_kernel_tables_page_shared(&owned, private_va, private_pa));
    assert(xnu_kernel_tables_layout_valid(&owned));
    assert(xnu_kernel_tables_page_shared(&owned, private_va, ROOT));
    assert(xnu_kernel_tables_page_shared(&owned, V0, private_pa));
    assert(xnu_kernel_tables_page_shared(&owned, private_va, P1));
    assert(xnu_kernel_tables_page_shared(&owned, private_va + 1, private_pa));
    assert(xnu_kernel_tables_page_shared(&owned, private_va, 0));
    assert(xnu_kernel_tables_page_shared(NULL, private_va, private_pa));
    loader.kc_pa -= PAGE;
    assert(!xnu_kernel_tables_layout_valid(&loader));

    /* Simulate corruption of the loader's mapped BSS after publication. */
    memset(&loader, 0xff, sizeof(loader));
    memset(&map, 0xff, sizeof(map));
    assert(xnu_kernel_tables_page_shared(&loader, private_va, private_pa));
    assert(!xnu_kernel_tables_page_shared(&owned, private_va, private_pa));
    assert(xnu_verify_boot_tables(owned.kc_va, owned.kc_pa, owned.kc_size,
        owned.tail_offset, ROOT, ROOT, &owned.expected, &bad) == 0);
    assert(bad == 0);
    /* A changed PTE is still compared with the immutable expected PA. */
    *entry(9, V1, 1) = private_pa | PRESENT | WRITE;
    assert(xnu_verify_boot_tables(owned.kc_va, owned.kc_pa, owned.kc_size,
        owned.tail_offset, ROOT, ROOT, &owned.expected, &bad) < 0);
    assert(bad == V1);
}

int main(void)
{
    reset();
    good();
    assert(xnu_verify_boot_tables(kc, BASE, SIZE, TAIL, ROOT, ROOT,
        &map, NULL) == 0);

    /* A real CPU will set accessed and dirty bits in present entries. */
    *entry(2, V0, 4) |= ACCESSED;
    *entry(3, V0, 3) |= ACCESSED;
    *entry(4, V0, 2) |= ACCESSED;
    *entry(5, V0, 1) |= ACCESSED | DIRTY;
    good();

    /* Invalid root operands are rejected before walking a guest-controlled PA. */
    assert(xnu_verify_boot_tables(kc, BASE, SIZE, TAIL, ROOT, ROOT,
        NULL, NULL) < 0);
    bad_view(NULL, BASE, SIZE, TAIL, ROOT, ROOT);
    bad_view((const char *)kc + 1, BASE, SIZE, TAIL, ROOT, ROOT);
    bad_view(kc, BASE + 1, SIZE, TAIL, ROOT, ROOT);
    bad_view(kc, BASE, SIZE - 1, TAIL, ROOT, ROOT);
    bad_view(kc, BASE, SIZE, TAIL + 1, ROOT, ROOT);
    bad_view(kc, BASE, SIZE, SIZE, ROOT, ROOT);
    bad_view(kc, BASE, SIZE, SIZE + PAGE, ROOT, ROOT);
    bad_view(kc, BASE, SIZE, TAIL, ROOT, ROOT + PAGE);
    bad_view(kc, BASE, SIZE, TAIL, ROOT + 1, ROOT + 1);
    bad_view(kc, BASE, SIZE, TAIL, BASE + PAGE, BASE + PAGE);
    bad_view(kc, BASE, SIZE, TAIL, BASE + SIZE, BASE + SIZE);
    bad_view(kc, BASE, SIZE, TAIL, 0, 0);
    bad_view(kc, UINT64_MAX - PAGE + 1, SIZE, TAIL,
        UINT64_MAX - PAGE + 1, UINT64_MAX - PAGE + 1);

    /* Intermediate PA validation is required at every level. */
    for (unsigned int level = 4; level >= 2; --level) {
        unsigned int p = 6 - level;
        reset();
        *entry(p, V0, level) = table(1); /* before PT tail */
        bad_va(V0);
        reset();
        *entry(p, V0, level) = table(NPAGE); /* one past allocation */
        bad_va(V0);
        reset();
        *entry(p, V0, level) |= PS_PAT; /* not a 4KB table */
        bad_va(V0);
    }

    /* Every level must be present, supervisor-only, writable, and executable.
     * The second mapping is deliberate: reject it even if the first is fine. */
    for (unsigned int level = 4; level >= 1; --level) {
        unsigned int p = level == 4 ? 2 : 10 - level;
        reset();
        *entry(p, V1, level) &= ~PRESENT;
        bad_va(V1);
        reset();
        *entry(p, V1, level) &= ~WRITE;
        bad_va(V1);
        reset();
        *entry(p, V1, level) |= USER;
        bad_va(V1);
        reset();
        *entry(p, V1, level) |= NX;
        bad_va(V1);
        reset();
        /* Cache flags and reserved/high software bits are not in host_map. */
        *entry(p, V1, level) |= UINT64_C(0x10);
        bad_va(V1);
        reset();
        *entry(p, V1, level) |= UINT64_C(1) << 52;
        bad_va(V1);
    }
    reset();
    *entry(9, V1, 1) |= PS_PAT; /* leaf PAT not set by bootstrap builder */
    bad_va(V1);

    reset();
    *entry(9, V1, 1) = (P1 + PAGE) | PRESENT | WRITE;
    bad_va(V1);
    reset();
    map.pa[1] += 1;
    bad_va(V1);
    reset();
    map.va[1] += 1;
    bad_va(V1 + 1);
    reset();
    map.va[1] = UINT64_C(0x0000800000000000); /* noncanonical */
    bad_va(map.va[1]);
    reset();
    map.va[1] = UINT64_C(0xffff7ffffffff000); /* noncanonical */
    bad_va(map.va[1]);
    reset();
    map.va[1] = UINT64_C(0x7fffffffe000); /* canonical user half */
    bad_va(map.va[1]);
    reset();
    map.pa[1] = 0;
    bad_va(V1);
    reset();
    map.pa[1] |= UINT64_C(1) << 52;
    bad_va(V1);

    reset();
    map.count = 0;
    bad_view(kc, BASE, SIZE, TAIL, ROOT, ROOT);
    reset();
    map.count = LINUX64_HOST_MAP_MAX + 1;
    bad_view(kc, BASE, SIZE, TAIL, ROOT, ROOT);

    reset();
    good();
    test_private_ledger();
    puts("PASS: verified call-210 PML4 walk, exact PFNs/flags, ownership/bounds and read-only validation");
    return 0;
}
