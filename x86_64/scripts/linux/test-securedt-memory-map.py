#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Host-only discovery of an inert name-only device-tree node.

Compile the real hosted DT builder and exact pinned XNU SecureDT routines
against fixed, ordinary data buffers. Test a separate 448-byte copy of the
unchanged 392-byte baseline, with only /chosen/memory-map: name added.
No device addresses, booter driver descriptors, trust data, register access,
native IOKit publication, kext registration or execution are involved.
"""
import argparse
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import tempfile


def pinned(path, digest):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"{path.name}: unexpected XNU 12377.121.6 source digest")
    return data.decode("utf-8")


def fragment(source, start, end):
    if source.count(start) != 1:
        raise ValueError(f"expected exactly one fragment starting {start!r}")
    first = source.index(start)
    return source[first:source.index(end, first)]


def function(source, start):
    return fragment(source, start, "\n}") + "\n}"


def property_bytes(name, value):
    return struct.pack("<32sI", name.encode("ascii"), len(value)) + value + (
        b"\0" * ((-len(value)) % 4))


def node(name, properties=(), children=()):
    props = [("name", name.encode("ascii") + b"\0"), *properties]
    return (struct.pack("<II", len(props), len(children))
            + b"".join(property_bytes(key, value) for key, value in props)
            + b"".join(children))


def expected_tree(khz, with_memory_map=False):
    """Independent wire-format oracle, including NULs, counts and padding."""
    memory_children = (node("memory-map"),) if with_memory_map else ()
    chosen = node("chosen", (("random-seed", b"\x42" * 64),), memory_children)
    platform = node("platform", (
        ("Linux64TSCFrequency", struct.pack("<Q", khz * 1000)),
        ("Linux64CPUCount", struct.pack("<I", 1)),
    ))
    return node("root", children=(chosen, node("efi", children=(platform,))))


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("xnu_source", type=Path)
args = parser.parse_args()
pexpert = args.xnu_source / "pexpert"
stock = pinned(pexpert / "gen/device_tree.c",
               "8dccf6192ddaf4c77e504912a44883447a2eae23e3c7f149e0b0997042903614")
header = pinned(pexpert / "pexpert/device_tree.h",
                "4778156e16addc5cd631be849e6cb72c2eed7c6de6346e3638e5e5756a31e37c")
loader = Path(__file__).resolve().parents[2] / "xnu-ko/xnu_main_x86.c"
builder = fragment(loader.read_text(), "struct linux64_dt_name_prop {",
                   "/* Only called after FKI successfully verifies and holds")

# These complete hashes were checked against the pinned OSS source archive.
types = fragment(header, "enum {\n\tkDTPathNameSeparator", "#ifndef __MWERKS__")
support = fragment(stock, "SECURITY_READ_ONLY_LATE(static int) DTInitialized;",
                   "bool\nSecureDTIsLockedDown(")
api = "\n".join(function(stock, start) for start in (
    "int\nSecureDTLookupEntry(",
    "int\nSecureDTInitEntryIterator(",
    "int\nSecureDTIterateEntries(",
    "static int\nSecureDTGetPropertyInternal(",
    "int\nSecureDTGetProperty(",
    "int\nSecureDTInitPropertyIterator(",
    "int\nSecureDTIterateProperties(",
))

prologue = r'''
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Fixed native x86_64 ABI on an ordinary host. These mocks are not a
 * lockdown or trust test. Neither loader nor parser touches hardware. */
typedef uint64_t u64_t;
typedef uint32_t u32_t;
typedef uint64_t __le64;
typedef uint32_t __le32;
typedef uintptr_t vm_offset_t;
typedef uintptr_t vm_size_t;
#define READ_ONCE(v) (v)
#define cpu_to_le64(v) (v)
#define cpu_to_le32(v) (v)
#define pr_err(...) ((void)0)
#define pr_info(...) ((void)0)
#define SECURITY_READ_ONLY_LATE(decl) decl
#define os_add3_overflow(a, b, c, out) \
    (__builtin_add_overflow((a), (b), (out)) || \
     __builtin_add_overflow(*(out), (c), (out)))

static unsigned int tsc_khz;
enum { BASE_BYTES = 392, EXTRA_BYTES = 56, FIXTURE_BYTES = 448 };
static union { uint64_t align; unsigned char bytes[BASE_BYTES]; } baseline;
static union { uint64_t align; unsigned char bytes[FIXTURE_BYTES]; } fixture;
static struct { struct { void *va; size_t size; } dt; } mem;
static void *memchr_inv(const void *p, int value, size_t size)
{
    const unsigned char *b = p;
    for (size_t i = 0; i < size; ++i)
        if (b[i] != (unsigned char)value) return (void *)(b+i);
    return NULL;
}
static void get_random_bytes(unsigned char *dst, size_t size)
{
    memset(dst, 0x42, size); /* deterministic test-only seed */
}
static _Noreturn void panic(const char *fmt, ...)
{
    fprintf(stderr, "unexpected stock SecureDT panic: %s\n", fmt);
    abort();
}
'''

declaration = r'''
int SecureDTGetProperty(const DTEntry entry, const char *propertyName,
    void const **propertyValue, unsigned int *propertySize);
_Static_assert(sizeof(DeviceTreeNode) == 8, "node layout");
_Static_assert(sizeof(DeviceTreeNodeProperty) == 36, "property layout");
'''

driver = r'''
/* Exercise the actual opt-in insertion helper on an isolated copy. */
static void base_copy(void)
{
    memset(fixture.bytes, 0, sizeof(fixture.bytes));
    memcpy(fixture.bytes, baseline.bytes, sizeof(baseline.bytes));
}

static void rejected(size_t capacity)
{
    unsigned char before[FIXTURE_BYTES];
    memcpy(before, fixture.bytes, sizeof(before));
    assert(insert_inert_memory_map(fixture.bytes, capacity) == -EINVAL);
    assert(memcmp(before, fixture.bytes, sizeof(before)) == 0);
}

static void make_fixture(void)
{
    _Static_assert(BASE_BYTES == LINUX64_DT_SIZE, "baseline size");
    _Static_assert(FIXTURE_BYTES == LINUX64_DT_MEMORY_MAP_SIZE, "fixture size");
    _Static_assert(EXTRA_BYTES == FIXTURE_BYTES - BASE_BYTES, "inert node size");

    /* Every actual baseline geometry field is checked, plus capacity, zero
     * scratch and duplicate insertion; no malformed data reaches SecureDT. */
    static const size_t geometry[] = {
        offsetof(struct linux64_dt_root, n_properties),
        offsetof(struct linux64_dt_root, n_children),
        offsetof(struct linux64_dt_root, name.length),
        offsetof(struct linux64_dt_root, chosen.n_properties),
        offsetof(struct linux64_dt_root, chosen.n_children),
        offsetof(struct linux64_dt_root, chosen.name.length),
        offsetof(struct linux64_dt_root, chosen.seed.length),
        offsetof(struct linux64_dt_root, efi.n_properties),
        offsetof(struct linux64_dt_root, efi.n_children),
        offsetof(struct linux64_dt_root, efi.name.length),
        offsetof(struct linux64_dt_root, efi.platform.n_properties),
        offsetof(struct linux64_dt_root, efi.platform.n_children),
        offsetof(struct linux64_dt_root, efi.platform.name.length),
        offsetof(struct linux64_dt_root, efi.platform.frequency.length),
        offsetof(struct linux64_dt_root, efi.platform.cpu_count.length),
    };
    assert(insert_inert_memory_map(NULL, FIXTURE_BYTES) == -EINVAL);
    base_copy();
    rejected(0);
    rejected(BASE_BYTES);
    rejected(FIXTURE_BYTES - 1);
    for (size_t i = 0; i < sizeof(geometry)/sizeof(geometry[0]); ++i) {
        base_copy();
        fixture.bytes[geometry[i]] ^= 1;
        rejected(FIXTURE_BYTES);
    }
    base_copy();
    fixture.bytes[FIXTURE_BYTES - 1] = 1;
    rejected(FIXTURE_BYTES);

    base_copy();
    assert(insert_inert_memory_map(fixture.bytes, sizeof(fixture.bytes)) == 0);
    rejected(FIXTURE_BYTES); /* cannot insert twice */
}

static DTEntry lookup(DTEntry start, const char *path)
{
    DTEntry result = NULL;
    assert(SecureDTLookupEntry(start, path, &result) == kSuccess && result);
    return result;
}

static void absent(DTEntry start, const char *path)
{
    DTEntry result = NULL;
    assert(SecureDTLookupEntry(start, path, &result) == kError && !result);
}

static void prop_equals(DTEntry entry, const char *key,
                        const void *expected, unsigned int size)
{
    const void *value = NULL;
    unsigned int length = 0;
    assert(SecureDTGetProperty(entry, key, &value, &length) == kSuccess);
    assert(value && length == size && memcmp(value, expected, size) == 0);
}

static void props_equal_names(DTEntry entry, const char *const *names, size_t count)
{
    OpaqueDTPropertyIterator iter;
    const char *name = NULL;
    assert(SecureDTInitPropertyIterator(entry, &iter) == kSuccess);
    for (size_t i = 0; i < count; ++i) {
        assert(SecureDTIterateProperties(&iter, &name) == kSuccess);
        assert(name && strcmp(name, names[i]) == 0);
    }
    assert(SecureDTIterateProperties(&iter, &name) == kIterationDone && !name);
}

static void check_tree(const unsigned char *bytes, size_t len, int has_map)
{
    const char *const chosen_props[] = {"name", "random-seed"};
    const char *const platform_props[] = {
        "name", "Linux64TSCFrequency", "Linux64CPUCount"};
    const char *const map_props[] = {"name"};
    unsigned char seed[64];
    uint64_t hz = (uint64_t)tsc_khz * 1000;
    uint32_t cpus = 1;
    memset(seed, 0x42, sizeof(seed));

    SecureDTInit(bytes, len);
    DTEntry root = lookup(NULL, "/");
    DTEntry chosen = lookup(NULL, "/chosen");
    DTEntry efi = lookup(NULL, "/efi");
    DTEntry platform = lookup(NULL, "/efi/platform");
    assert(lookup(root, "chosen") == chosen && lookup(efi, "platform") == platform);
    absent(root, "/no-such-node");
    absent(NULL, "/chosen/not-present");
    assert(lookup(NULL, "/") == root);
    prop_equals(chosen, "random-seed", seed, sizeof(seed));
    prop_equals(platform, "Linux64TSCFrequency", &hz, sizeof(hz));
    prop_equals(platform, "Linux64CPUCount", &cpus, sizeof(cpus));
    props_equal_names(chosen, chosen_props, 2);
    props_equal_names(platform, platform_props, 3);

    OpaqueDTEntryIterator iter;
    DTEntry item = NULL;
    assert(SecureDTInitEntryIterator(root, &iter) == kSuccess);
    assert(SecureDTIterateEntries(&iter, &item) == kSuccess && item == chosen);
    assert(SecureDTIterateEntries(&iter, &item) == kSuccess && item == efi);
    assert(SecureDTIterateEntries(&iter, &item) == kIterationDone && !item);
    assert(SecureDTInitEntryIterator(chosen, &iter) == kSuccess);

    if (has_map) {
        DTEntry map = lookup(NULL, "/chosen/memory-map");
        assert(lookup(chosen, "memory-map") == map);
        assert(SecureDTIterateEntries(&iter, &item) == kSuccess && item == map);
        assert(SecureDTIterateEntries(&iter, &item) == kIterationDone && !item);
        prop_equals(map, "name", "memory-map", sizeof("memory-map"));
        props_equal_names(map, map_props, 1);
        assert(SecureDTInitEntryIterator(map, &iter) == kSuccess);
        assert(SecureDTIterateEntries(&iter, &item) == kIterationDone && !item);
        const void *value = NULL;
        unsigned int size = 0;
        assert(SecureDTGetProperty(map, "not-present", &value, &size) == kError);
        absent(map, "not-present");
    } else {
        absent(NULL, "/chosen/memory-map");
        assert(SecureDTIterateEntries(&iter, &item) == kIterationDone && !item);
    }
}

int main(void)
{
    static const unsigned frequencies[] = {1000, 3187868, 100000000};
    for (size_t i = 0; i < sizeof(frequencies)/sizeof(frequencies[0]); ++i) {
        tsc_khz = frequencies[i];
        mem.dt.va = baseline.bytes;
        mem.dt.size = sizeof(baseline.bytes);
        assert(build_device_tree() == 0);

        unsigned char before[BASE_BYTES];
        memcpy(before, baseline.bytes, sizeof(before));
        SecureDTInit(NULL, 0);
        absent(NULL, "/");
        check_tree(baseline.bytes, sizeof(baseline.bytes), 0);
        make_fixture();
        unsigned char saved[FIXTURE_BYTES];
        memcpy(saved, fixture.bytes, sizeof(saved));
        check_tree(fixture.bytes, sizeof(fixture.bytes), 1);
        assert(memcmp(saved, fixture.bytes, sizeof(saved)) == 0);
        assert(memcmp(before, baseline.bytes, sizeof(before)) == 0);
        check_tree(baseline.bytes, sizeof(baseline.bytes), 0); /* no state carryover */
        assert(memcmp(before, baseline.bytes, sizeof(before)) == 0);

        assert(fwrite(baseline.bytes, 1, sizeof(baseline.bytes), stdout)
            == sizeof(baseline.bytes));
        assert(fwrite(fixture.bytes, 1, sizeof(fixture.bytes), stdout)
            == sizeof(fixture.bytes));
    }
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="xnu-securedt-memory-map-") as tmp:
    c, exe = Path(tmp) / "probe.c", Path(tmp) / "probe"
    c.write_text("\n".join((prologue, types, declaration, builder, support, api, driver)))
    subprocess.run([os.environ.get("HOST_CC", "cc"), "-std=c11", "-Wall", "-Wextra",
                    "-Werror", str(c), "-o", str(exe)], check=True)
    actual = subprocess.check_output([str(exe)])
    oracle = b""
    for khz in (1000, 3187868, 100000000):
        base, expanded = expected_tree(khz), expected_tree(khz, True)
        assert len(base) == 392 and len(expanded) == 448
        oracle += base + expanded
    assert actual == oracle, "hosted baseline or inert fixture wire bytes differ"
print("PASS: real hosted builder + pinned stock SecureDT lookup/iteration; "
      "392-byte baseline unchanged, 448-byte inert name-only fixture, 3 calibrations")
print("Host-only structural test; no IOKit registry, booter descriptors, kext or trust initialization")
