#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Exercise the actual XNU hosted TSC calibration and DT parser from patch 0015.

Compiles the added source, unchanged, with only its kernel/DT dependencies
mocked. Test authentic integer conversion factors, invalid input handling and
conditional selection of the hosted path. No XNU/kernel build or VM required.
The host's measured tsc_khz and propagation to real XNU require separate tests.
"""
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile


patch = (
    Path(__file__).resolve().parents[2]
    / "patches/0015-linux64-x86-hosted-tsc-calibration.patch"
)
patch_text = patch.read_text()
added = "\n".join(
    line[1:] for line in patch_text.splitlines()
    if line.startswith("+") and not line.startswith("+++")
)
helpers = re.search(
    r"static boolean_t\nlinux64_tsc_calibrate\(.*?\n}\n"
    r"\nstatic void\nlinux64_tsc_init\(.*?\n}",
    added, re.S,
)
guard = re.search(
    r"\tif \(linux64_hook\) \{\n\t\tlinux64_tsc_init\(\);\n"
    r"\t\treturn;\n\t}",
    added,
)
if helpers is None or guard is None:
    raise SystemExit("Cannot find hosted calibration, DT parser and dispatch guard")
if any(line.startswith("-") and not line.startswith("---")
       for line in patch_text.splitlines()):
    raise SystemExit("Expected hosted-only additions, not changes to native TSC code")
if sys.byteorder != "little":
    raise SystemExit("This fixture mirrors the x86_64 little-endian DT ABI")

prologue = r'''
#include <assert.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int boolean_t;
typedef void *DTEntry;
#define TRUE 1
#define FALSE 0
#define kSuccess 0
#define kilo (1000ULL)
#define Mega (kilo * kilo)
#define Giga (kilo * Mega)

static uint64_t tscFreq, busFreq, tscFCvtt2n, tscFCvtn2t;
static uint64_t busFCvtt2n, busFCvtn2t, tscGranularity, bus2tsc;
static uint64_t *const fields[] = {
    &tscFreq, &busFreq, &tscFCvtt2n, &tscFCvtn2t,
    &busFCvtt2n, &busFCvtn2t, &tscGranularity, &bus2tsc
};

static int linux64_hook, native_calls, lookup_calls, property_calls;
static int missing_entry, missing_property, null_property;
static unsigned size = sizeof(uint64_t);
static _Alignas(8) unsigned char storage[24];
static unsigned char *const dt_data = storage + 4; /* only 4-byte aligned */
static jmp_buf panic_env;
static int expected_panic;

static _Noreturn void panic(const char *msg) {
    if (expected_panic) {
        assert(strncmp(msg, "tsc_init:", 9) == 0);
        longjmp(panic_env, 1);
    }
    fprintf(stderr, "Unexpected panic: %s\n", msg);
    abort();
}

static int SecureDTLookupEntry(DTEntry start, const char *path, DTEntry *entry) {
    assert(start == NULL && strcmp(path, "/efi/platform") == 0);
    ++lookup_calls;
    if (missing_entry) return 1;
    *entry = storage;
    return kSuccess;
}

static int SecureDTGetProperty(DTEntry entry, const char *name,
                               const void **value, unsigned *length) {
    assert(entry == storage && strcmp(name, "Linux64TSCFrequency") == 0);
    ++property_calls;
    if (missing_property) return 1;
    *value = null_property ? NULL : dt_data;
    *length = size;
    return kSuccess;
}

static void dt_frequency(uint64_t hz) {
    for (unsigned i = 0; i < sizeof(hz); ++i)
        dt_data[i] = (uint8_t)(hz >> (i * 8));
}

static void seed_fields(void) {
    for (unsigned i = 0; i < sizeof(fields)/sizeof(fields[0]); ++i)
        *fields[i] = UINT64_C(0xaabbccddee000000) + i;
}

static void check_unchanged(void) {
    for (unsigned i = 0; i < sizeof(fields)/sizeof(fields[0]); ++i)
        assert(*fields[i] == UINT64_C(0xaabbccddee000000) + i);
}
'''

# Reuse the actual added guard, with a marker in place of the unmodified
# native body; this checks dispatch, not native hardware calibration.
dispatch = "static void fixture_tsc_init(void) {\n" + guard.group() + """
    ++native_calls;
}
"""

tests = r'''
/* Oracle for the stock x86_64 tmrCvt semantics: unsigned Q32 multiply
 * with the documented unity fast path (integer 1, not 1 << 32). */
static uint64_t q32_cvt(uint64_t value, uint64_t factor) {
    return factor == 1 ? value : (uint64_t)(((__uint128_t)value * factor) >> 32);
}

static void check_frequency(uint64_t hz) {
    const uint64_t q32 = UINT64_C(1) << 32;
    const uint64_t nanoseconds = 1000000000;
    const uint64_t expected_t2n =
        (uint64_t)(((__uint128_t)nanoseconds * q32) / hz);
    const uint64_t expected_n2t =
        (uint64_t)((((__uint128_t)q32 * q32) - 1) / expected_t2n);

    assert(tscFreq == hz && busFreq == hz);
    assert(tscFCvtt2n == expected_t2n && busFCvtt2n == expected_t2n);
    assert(tscFCvtn2t == expected_n2t && busFCvtn2t == expected_n2t);
    assert(tscGranularity == 1 && bus2tsc == 1);

    /* A real second of TSC ticks becomes a second, up to loss bounded
     * by one Q32 truncation. No guessed FSB ratio can satisfy this for
     * all of the frequencies under test. */
    uint64_t second = q32_cvt(hz, tscFCvtt2n);
    assert(second <= nanoseconds);
    assert(nanoseconds - second <= hz / q32 + 1);

    uint64_t bus_ticks = q32_cvt(nanoseconds, busFCvtn2t);
    uint64_t tsc_ticks = q32_cvt(nanoseconds, tscFCvtn2t);
    assert(bus_ticks == tsc_ticks && q32_cvt(bus_ticks, bus2tsc) == tsc_ticks);

    /* Exact conversion factors are already checked above. This extra
     * round-trip bounds the real time error by two integral TSC ticks
     * plus two nanoseconds for the final integer truncation. */
    uint64_t back = q32_cvt(tsc_ticks, tscFCvtt2n);
    assert(back <= nanoseconds && nanoseconds - back <= 2 * nanoseconds / hz + 2);

    /* One-year sized tick samples are unnecessary here; a minute is
     * enough to catch unit mismatches or accidental 32-bit arithmetic. */
    uint64_t minute = q32_cvt(60 * hz, tscFCvtt2n);
    assert(minute <= 60 * nanoseconds);
    assert(60 * nanoseconds - minute <= 60 * hz / q32 + 1);
}

static void expect_panic(void) {
    seed_fields();
    const int old_native = native_calls;
    expected_panic = 1;
    if (setjmp(panic_env) == 0) {
        fixture_tsc_init();
        fprintf(stderr, "Malformed hosted frequency was accepted\n");
        abort();
    }
    expected_panic = 0;
    assert(native_calls == old_native);
    check_unchanged();
}

int main(void) {
    static const uint64_t good[] = {
        UINT64_C(1000000), UINT64_C(100000000), UINT64_C(1000000000),
        UINT64_C(2500000000), UINT64_C(3187868000), /* observed QEMU TSC */
        UINT64_C(4294968000), /* just above UINT32_MAX Hz */
        UINT64_C(5500000000), UINT64_C(100000000000)
    };
    static const uint64_t wrong[] = {
        0, 1, 999999, UINT64_C(100000000001), UINT64_MAX
    };
    static const unsigned wrong_sizes[] = {0, 4, 7, 9, 16};

    /* Native dispatch must not query the Linux-only DT property. */
    seed_fields();
    linux64_hook = 0;
    missing_entry = 1;
    fixture_tsc_init();
    assert(native_calls == 1 && lookup_calls == 0 && property_calls == 0);
    check_unchanged();
    linux64_hook = 1;
    missing_entry = 0;

    /* Helpers parse actual little-endian bytes from 4-but-not-8-aligned DT. */
    assert(((uintptr_t)dt_data & 7) == 4);
    for (unsigned i = 0; i < sizeof(good)/sizeof(good[0]); ++i) {
        seed_fields();
        assert(linux64_tsc_calibrate(good[i]) == TRUE);
        check_frequency(good[i]);
        seed_fields();
        dt_frequency(good[i]);
        fixture_tsc_init();
        check_frequency(good[i]);
    }
    for (unsigned i = 0; i < sizeof(wrong)/sizeof(wrong[0]); ++i) {
        seed_fields();
        assert(linux64_tsc_calibrate(wrong[i]) == FALSE);
        check_unchanged();
        dt_frequency(wrong[i]);
        expect_panic();
    }
    dt_frequency(good[4]);
    missing_entry = 1; expect_panic(); missing_entry = 0;
    missing_property = 1; expect_panic(); missing_property = 0;
    null_property = 1; expect_panic(); null_property = 0;
    for (unsigned i = 0; i < sizeof(wrong_sizes)/sizeof(wrong_sizes[0]); ++i) {
        size = wrong_sizes[i];
        expect_panic();
    }

    /* Recover after malformed input and demonstrate hosted-only routing. */
    size = sizeof(uint64_t);
    fixture_tsc_init();
    check_frequency(good[4]);
    assert(native_calls == 1);
    puts("PASS: hosted TSC 8 frequencies, fixed-point clock arithmetic, 13 malformed DT inputs, native dispatch");
}
'''

with tempfile.TemporaryDirectory(prefix="xnu-hosted-tsc-test.") as td:
    source = Path(td) / "probe.c"
    binary = Path(td) / "probe"
    source.write_text(prologue + helpers.group() + "\n" + dispatch + tests)
    subprocess.run(
        shlex.split(os.environ.get("CC", "cc")) + [
            "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=undefined", "-fno-sanitize-recover=all",
            str(source), "-o", str(binary),
        ], check=True,
    )
    subprocess.run([str(binary)], check=True)
