/* SPDX-License-Identifier: APSL-2.0
 * Host-only known-answer harness. Never linked into the target kernel.
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef unsigned __int128 u128;
extern u128 __udivti3(u128, u128);
extern u128 __udivmodti4(u128, u128, u128 *);

static u128 join(uint64_t a, uint64_t b)
{
    return ((u128)a << 64) | (u128)b;
}

int main(int argc, char **argv)
{
    if (argc != 3)
        return 2;
    char *end;
    errno = 0;
    unsigned long expected = strtoul(argv[2], &end, 10);
    if (errno || *end || !expected || expected > 1000000)
        return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f)
        return 3;
    uint64_t w[8];
    unsigned long count = 0;
    size_t bytes;
    while ((bytes = fread(w, 1, sizeof(w), f)) != 0) {
        if (bytes != sizeof(w) || count >= expected)
            return 5;
        u128 a = join(w[0], w[1]), b = join(w[2], w[3]);
        u128 expected_q = join(w[4], w[5]), expected_r = join(w[6], w[7]);
        if (!b)
            return 5;
        struct { u128 lo; u128 rem; u128 hi; } data;
        u128 lo = join(0xabcdef0123456789ULL, 0x76543210fedcba98ULL), hi = ~lo;
        data.lo = lo;
        data.hi = hi;
        data.rem = ~(u128)0;
        u128 q = __udivti3(a, b), q2 = __udivmodti4(a, b, &data.rem),
             q3 = __udivmodti4(a, b, NULL);
        if (q != expected_q || q2 != expected_q || q3 != expected_q ||
            data.rem != expected_r || data.lo != lo || data.hi != hi) {
            fprintf(stderr, "unsigned division KAT mismatch at %lu\n", count);
            return 4;
        }
        ++count;
    }
    if (!feof(f) || ferror(f) || count != expected || fclose(f) != 0)
        return 5;
    printf("PASS %lu independently computed quotient/remainder vectors, null remainder, canaries\n", count);
    return 0;
}
