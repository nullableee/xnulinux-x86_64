#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Verify the actual loader's flattened DT builder on a native x86_64 host.

Extract the small allocation-independent builder and provide fixture
implementations of kernel allocation and random seed sources. Walk every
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
static struct { struct { void *va; } dt; } mem;
static unsigned int dt_backing, allocations;

static int shared_alloc_above(uint64_t pa, size_t size, void *out, void *backing)
{
    (void)pa;
    (void)out;
    (void)backing;
    assert(size <= sizeof(storage.bytes));
    allocations++;
    mem.dt.va = storage.bytes;
    memset(storage.bytes, 0xab, sizeof(storage.bytes));
    return 0;
}

static void get_random_bytes(unsigned char *dst, size_t size)
{
    memset(dst, 0x42, size);
}
'''

driver = r'''
int main(int argc, char **argv)
{
    assert(argc == 2);
    tsc_khz = (unsigned int)strtoul(argv[1], NULL, 10);
    int rc = build_device_tree(0);
    if (rc) {
        assert(allocations == 0);
        return -rc;
    }
    assert(allocations == 1);
    assert(fwrite(mem.dt.va, 1, LINUX64_DT_SIZE, stdout) == LINUX64_DT_SIZE);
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
                    "-Wall", "-Wextra", "-Werror", str(c), "-o", str(exe)], check=True)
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
    for khz in (0, 999, 100000001, 4294967295):
        result = subprocess.run([str(exe), str(khz)], capture_output=True)
        assert result.returncode == errno.EINVAL and not result.stdout

print("PASS: actual loader DT builder emits padded nodes, exact calibrated Hz, and one guest CPU; invalid TSC rejected")
