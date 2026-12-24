/* SPDX-License-Identifier: GPL-2.0-only */
/* Exercise the actual range helper with inaccessible guard pages. */
#define _GNU_SOURCE
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>
#include "../xnu-ko/stack_watch_window.h"

static void rejected(uint64_t base, uint64_t bytes, uint64_t rsp)
{
    struct xnu_stack_watch_window out = {0x1234, 42};
    assert(!xnu_stack_watch_range(base, bytes, rsp, &out));
    assert(out.offset == 0x1234 && out.words == 42);
}

static void accepted(const uint64_t *owned, uint64_t bytes, uint64_t rsp)
{
    uint64_t base = (uint64_t)(uintptr_t)owned;
    struct xnu_stack_watch_window out;
    uint64_t expected = rsp - base > XNU_STACK_WATCH_BACK ?
        rsp - base - XNU_STACK_WATCH_BACK : 0;
    uint64_t count = (bytes - expected) / sizeof(*owned);
    if (count > XNU_STACK_WATCH_WORDS)
        count = XNU_STACK_WATCH_WORDS;
    assert(xnu_stack_watch_range(base, bytes, rsp, &out));
    assert(out.offset == expected && out.words == count && out.words > 0);
    assert(out.offset <= bytes && out.words <= (bytes - out.offset) / sizeof(*owned));
    /* Touch exactly the returned interval. A mistaken pointer or an
     * overread at either allocation boundary faults on a guard page. */
    const uint64_t *window = (const uint64_t *)((const char *)owned + out.offset);
    for (unsigned i = 0; i < out.words; ++i)
        assert(window[i] == UINT64_C(0x1234567887654321));
}

int main(void)
{
    const long page = sysconf(_SC_PAGESIZE);
    assert(page > 0 && page % sizeof(uint64_t) == 0);
    const size_t bytes = 4 * (size_t)page;
    unsigned char *map = mmap(NULL, bytes + 2 * page, PROT_NONE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(map != MAP_FAILED);
    uint64_t *owned = (uint64_t *)(map + page);
    const uint64_t base = (uint64_t)(uintptr_t)owned;
    assert(mprotect(owned, bytes, PROT_READ | PROT_WRITE) == 0);
    for (size_t i = 0; i < bytes / sizeof(*owned); ++i)
        owned[i] = UINT64_C(0x1234567887654321);
    /* Every aligned parked RSP in the mapped stack, including both edges. */
    for (size_t offset = 0; offset < bytes; offset += sizeof(*owned))
        accepted(owned, bytes, base + offset);
    accepted((const uint64_t *)((const char *)owned + bytes - 8), 8,
        base + bytes - 8);

    rejected(base, bytes, base - 8);
    rejected(base, bytes, base + bytes);
    rejected(base, bytes, base + bytes + 8);
    rejected(base, bytes, base + 1);
    rejected(base, bytes, 0);
    rejected(base, bytes, UINT64_MAX & ~UINT64_C(7));
    rejected(base, 0, base);
    rejected(base, 7, base);
    rejected(base, bytes - 1, base);
    rejected(base + 1, bytes, base + 8);
    rejected(0, bytes, 8);
    rejected(UINT64_MAX - 0xfff, 0x1000, UINT64_MAX - 0x7ff);
    assert(!xnu_stack_watch_range(base, bytes, base, NULL));

    /* Exact faulting private RSP in the real hosted run. The old
     * arithmetic treated it as a valid pointer far outside vmalloc. */
    rejected(UINT64_C(0xffffce04c0569000), 0x4000,
        UINT64_C(0xffffff80001be550));
    rejected(UINT64_C(0xffffce04c0569000), 0x4000,
        UINT64_C(0xffffff80001fefd8)); /* isolated private-stack fixture */
    assert(munmap(map, bytes + 2 * page) == 0);
    puts("PASS: watchdog windows stay within the owned stack and reject guest-private RSPs");
    return 0;
}
