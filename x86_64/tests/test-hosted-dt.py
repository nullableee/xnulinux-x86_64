#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Verify the actual loader's flattened DT builder on a native x86_64 host.

Extract the small allocation-independent builder and provide a preallocated
metadata-page fixture and random seed source. Walk every
node using XNU's 4-byte-padded flattened format, not a C struct cast.
"""
import errno
import os
from pathlib import Path
import struct
import subprocess
import tempfile


loader = Path(__file__).resolve().parents[1] / "xnu-ko/xnu_main_x86.c"
source = loader.read_text()
start = source.index("struct linux64_dt_name_prop {")
end = source.index("/* ---- XNU globals", start)
builder = source[start:end]

prologue = r'''
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "boot_args_x86_64.h"

typedef uint64_t u64_t;
typedef uint32_t u32_t;
typedef uint64_t __le64;
typedef uint32_t __le32;
#define READ_ONCE(value) (value)
#define cpu_to_le64(value) (value) /* this is an x86_64 native fixture */
#define cpu_to_le32(value) (value)
#define pr_err(...) ((void)0)
#define pr_info(...) ((void)0)

static unsigned int tsc_khz;
static union { uint64_t align; unsigned char bytes[4096]; } storage;
static struct x86_boot_args boot_args;
static struct { struct { void *va; size_t size; uint64_t pa; } dt, ba; } mem;
static void *memchr_inv(const void *p, int c, size_t len)
{
    const unsigned char *b = p;
    for (size_t i = 0; i < len; ++i)
        if (b[i] != (unsigned char)c) return (void *)(b+i);
    return NULL;
}

static void get_random_bytes(unsigned char *dst, size_t size)
{
    memset(dst, 0x42, size);
}
'''

driver = r'''
int main(int argc, char **argv)
{
    assert(argc == 2 || argc == 3);
    tsc_khz = (unsigned int)strtoul(argv[1], NULL, 10);
    memset(storage.bytes, 0xab, sizeof(storage.bytes));
    mem.dt.va = storage.bytes;
    mem.dt.size = sizeof(storage.bytes);
    int rc = build_device_tree();
    if (rc) {
        for (size_t i = 0; i < sizeof(storage.bytes); ++i)
            assert(storage.bytes[i] == 0xab);
        return -rc;
    }
    size_t size = LINUX64_DT_SIZE;
    if (argc == 3 && !strcmp(argv[2], "memory-map")) {
        size = LINUX64_DT_MEMORY_MAP_SIZE;
        memset(storage.bytes + LINUX64_DT_SIZE, 0, size - LINUX64_DT_SIZE);
        assert(insert_inert_memory_map(mem.dt.va, mem.dt.size) == 0);
    } else if (argc == 3) {
        unsigned char before[sizeof(storage.bytes)];
        struct x86_boot_args before_ba;
        memset(&boot_args, 0, sizeof(boot_args));
        mem.dt.pa = 0x12345000;
        mem.ba.va = &boot_args;
        mem.ba.size = sizeof(boot_args);
        boot_args.device_tree_p = mem.dt.pa;
        boot_args.device_tree_length = LINUX64_DT_SIZE;
        memset(storage.bytes + LINUX64_DT_SIZE, 0, 40);
        int mode = atoi(argv[2]);
        switch (mode) {
        case 0: break;
        case 1: boot_args.device_tree_p++; break;
        case 2: boot_args.device_tree_length++; break;
        case 3: ((struct linux64_dt_root *)storage.bytes)->efi.platform.n_properties++; break;
        case 4: ((struct linux64_dt_root *)storage.bytes)->efi.platform.n_children++; break;
        case 5: mem.dt.size = LINUX64_DT_SIZE+39; break;
        case 6: mem.ba.size--; break;
        case 7: storage.bytes[LINUX64_DT_SIZE+39] = 9; break;
        default: assert(0);
        }
        memcpy(before, storage.bytes, sizeof(before));
        before_ba = boot_args;
        if (mode) {
            assert(publish_verified_smoke_exec() == -EINVAL);
            assert(!memcmp(before, storage.bytes, sizeof(before)));
            assert(!memcmp(&before_ba, &boot_args, sizeof(before_ba)));
            return 0;
        }
        assert(publish_verified_smoke_exec() == 0);
        size = boot_args.device_tree_length;
        assert(size == LINUX64_DT_SIZE+40);
        memcpy(before, storage.bytes, sizeof(before));
        before_ba = boot_args;
        assert(publish_verified_smoke_exec() == -EINVAL); /* no second property */
        assert(!memcmp(before, storage.bytes, sizeof(before)));
        assert(!memcmp(&before_ba, &boot_args, sizeof(before_ba)));
    }
    for (size_t i = size; i < sizeof(storage.bytes); ++i)
        assert(storage.bytes[i] == 0xab);
    assert(fwrite(mem.dt.va, 1, size, stdout) == size);
    return 0;
}
'''


def walk(blob, pos=0, prefix=""):
    """Return full path -> properties and first byte after the subtree."""
    nprops, nchildren = struct.unpack_from("<II", blob, pos)
    pos += 8
    props = {}
    for _ in range(nprops):
        key, size = struct.unpack_from("<32sI", blob, pos)
        key = key.split(b"\0", 1)[0].decode("ascii")
        pos += 36
        padded = (size + 3) & ~3
        assert key not in props and pos + padded <= len(blob)
        props[key] = blob[pos:pos + size]
        assert blob[pos + size:pos + padded] == b"\0" * (padded - size)
        pos += padded
    name = props["name"]
    assert name.endswith(b"\0")
    path = prefix + "/" + name[:-1].decode("ascii")
    tree = {path: props}
    for _ in range(nchildren):
        subtree, pos = walk(blob, pos, path)
        assert tree.keys().isdisjoint(subtree.keys())
        tree.update(subtree)
    return tree, pos


with tempfile.TemporaryDirectory(prefix="xnu-hosted-dt-") as tmp:
    c = Path(tmp) / "probe.c"
    exe = Path(tmp) / "probe"
    c.write_text(prologue + builder + driver)
    subprocess.run([os.environ.get("HOST_CC", "cc"), "-std=c11",
                    "-Wall", "-Wextra", "-Werror", "-I", str(loader.parent.parent / "include"),
                    str(c), "-o", str(exe)], check=True)
    for khz in (1000, 3187868, 100000000):
        blob = subprocess.check_output([str(exe), str(khz)])
        tree, end = walk(blob)
        assert end == len(blob) == 392
        assert set(tree) == {"/root", "/root/chosen", "/root/efi", "/root/efi/platform"}
        assert tree["/root/chosen"]["random-seed"] == b"\x42" * 64
        props = tree["/root/efi/platform"]
        assert set(props) == {"name", "Linux64TSCFrequency", "Linux64CPUCount"}
        assert props["Linux64TSCFrequency"] == struct.pack("<Q", khz * 1000)
        assert props["Linux64CPUCount"] == struct.pack("<I", 1)
    blob = subprocess.check_output([str(exe), "3187868", "0"])
    tree, end = walk(blob)
    assert end == len(blob) == 432
    props = tree["/root/efi/platform"]
    assert set(props) == {"name", "Linux64TSCFrequency", "Linux64CPUCount", "Linux64SmokeExecRamdisk"}
    assert props["Linux64SmokeExecRamdisk"] == struct.pack("<I", 1)
    expanded = subprocess.check_output([str(exe), "3187868", "memory-map"])
    tree, end = walk(expanded)
    assert end == len(expanded) == 448
    assert tree["/root/chosen/memory-map"] == {"name": b"memory-map\0"}
    baseline = subprocess.check_output([str(exe), "3187868"])
    baseline_tree, end = walk(baseline)
    assert end == len(baseline) == 392
    del tree["/root/chosen/memory-map"]
    assert tree == baseline_tree
    assert expanded[:56] == baseline[:56] and expanded[60:204] == baseline[60:204]
    assert expanded[260:] == baseline[204:]
    for failure in range(1, 8):
        assert not subprocess.check_output([str(exe), "3187868", str(failure)])
    for khz in (0, 999, 100000001, 4294967295):
        result = subprocess.run([str(exe), str(khz)], capture_output=True)
        assert result.returncode == errno.EINVAL and not result.stdout

print("PASS: actual loader DT builder emits padded nodes, exact calibrated Hz, and one guest CPU; invalid TSC rejected")
