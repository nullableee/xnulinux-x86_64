#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Stock VM read/write wrapper regression; no native user memory or privilege.

Compile the exact XNU 12377.121.6 wrappers and vm_sanitize_get_kr extracted
from an existing source checkout. Their lower-level sanitizer, copyin/
copyout and map/reference operations are explicit mocks. This checks caller/
flag selection, sanitized argument forwarding, error conversion, and ordered
cleanup. It does NOT test actual VM sanitization, fault handling, PTEs,
SMAP, physical CR3 changes, native copyio or arbitrary user access.
"""
import argparse
import hashlib
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("xnu_source", type=Path)
args = parser.parse_args()
vm = args.xnu_source / "osfmk/vm"


def function(path, start, digest):
    source = path.read_text()
    if source.count(start) != 1:
        raise ValueError(f"{path.name}: expected one {start.splitlines()[-1]}")
    first = source.index(start)
    body = source[first:source.index("\n}", first) + 2]
    if hashlib.sha256(body.encode()).hexdigest() != digest:
        raise ValueError(f"{path.name}: unexpected stock {start.splitlines()[-1]} digest")
    return body


# These four fragments were compared against the unmodified pinned source
# archive; refuse changed implementations rather than testing a stale copy.
fragments = "\n".join((
    function(vm / "vm_sanitize_internal.h", "static inline\nkern_return_t\nvm_sanitize_get_kr(",
             "5653dc850b5d8a02af51978fe1ca419478d39dfb04335c7f7c6edd2dea2c73ad"),
    function(vm / "vm_map.c",
             "static __attribute__((always_inline, warn_unused_result))\nkern_return_t\nvm_map_rw_user_sanitize(",
             "6ee58e5f65de1ba64162937e8c896236a0a47e483a108f85f295d0181833c078"),
    function(vm / "vm_map.c", "kern_return_t\nvm_map_write_user(",
             "d02f472d2667df74ea34f58126befceb6fbf3cea9b93ec2a4b0e2b57e012a494"),
    function(vm / "vm_map.c", "kern_return_t\nvm_map_read_user(",
             "c9fbaf096e4892d60b343e25cddb505f44905b0196a3e87443e1e25a55a516a8"),
))

source = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

typedef int kern_return_t;
#define KERN_SUCCESS 0
#define KERN_INVALID_ADDRESS 1
#define KERN_PROTECTION_FAILURE 2
#define KERN_INVALID_ARGUMENT 4
/* Match the stock internal success-without-continuation sentinel. */
#define VM_ERR_RETURN_NOW ((0x8 << 26) | 1)
#define __improbable(x) (x)
typedef struct { uint64_t value; } vm_map_address_ut;
typedef struct { uint64_t value; } vm_size_ut;
typedef uint64_t vm_map_address_t, vm_map_size_t;
typedef enum { VM_SANITIZE_CALLER_VM_MAP_WRITE_USER = 11,
               VM_SANITIZE_CALLER_VM_MAP_READ_USER = 12 } vm_sanitize_caller_t;
typedef unsigned int vm_sanitize_flags_t;
#define VM_SANITIZE_FLAGS_SIZE_ZERO_FALLTHROUGH 0x00000008u
#define VM_SANITIZE_FLAGS_GET_UNALIGNED_VALUES 0x00000010u
#define VM_SANITIZE_FLAGS_CHECK_ADDR_RANGE 0x00000200u

/* No machine mappings: only two ordinary data arrays. An address is a
 * numeric fixture key and is never dereferenced or cast to a pointer. */
enum { DATA_BYTES = 8192, BUF_BYTES = 32 };
#define BASE UINT64_C(0x100000000)
typedef struct map {
    unsigned refs;
    unsigned char data[DATA_BYTES];
} *vm_map_t;
typedef struct {
    vm_map_t old_map, target;
    unsigned cookie;
} vm_map_switch_context_t;
enum { COOKIE = 0x5a17 };
static struct map maps[2];
static vm_map_t active, caller, target;
static bool write_mode;
static unsigned char *expected_buf;
static uint64_t raw_addr, raw_size, safe_addr, safe_size;
static int sanitize_status, copy_status;
static char events[16];
static unsigned event_count, checks;
static void event(char e) {
    assert(event_count + 1 < sizeof(events));
    events[event_count++] = e;
    events[event_count] = 0;
}

/* Mock only the boundary below the actual vm_map_rw_user_sanitize.
 * Its supplied outputs/errors are fixtures; actual validation of raw
 * address, alignment, range and overflow is NOT under test here. */
static kern_return_t vm_sanitize_addr_size(vm_map_address_ut address,
    vm_size_ut size, vm_sanitize_caller_t api, vm_map_t map,
    vm_sanitize_flags_t flags, vm_map_address_t *out_addr,
    vm_map_address_t *out_end, vm_map_size_t *out_size)
{
    assert(active == caller && map == target);
    assert(address.value == raw_addr && size.value == raw_size);
    assert(api == (write_mode ? VM_SANITIZE_CALLER_VM_MAP_WRITE_USER :
                                VM_SANITIZE_CALLER_VM_MAP_READ_USER));
    assert(flags == (VM_SANITIZE_FLAGS_SIZE_ZERO_FALLTHROUGH |
                     VM_SANITIZE_FLAGS_GET_UNALIGNED_VALUES |
                     VM_SANITIZE_FLAGS_CHECK_ADDR_RANGE));
    event('S');
    if (sanitize_status)
        return sanitize_status;
    assert(safe_addr >= BASE && safe_addr - BASE <= DATA_BYTES);
    assert(safe_size <= DATA_BYTES - (safe_addr - BASE));
    *out_addr = safe_addr;
    *out_end = safe_addr + safe_size;
    *out_size = safe_size;
    return KERN_SUCCESS;
}
static vm_map_t current_map(void) { event('C'); return active; }
static void vm_map_reference(vm_map_t map) {
    assert(active == caller && map == target && map != active && map->refs == 1);
    ++map->refs;
    event('R');
}
static vm_map_switch_context_t vm_map_switch_to(vm_map_t map) {
    assert(active == caller && map == target && map != active && map->refs == 2);
    vm_map_switch_context_t ctx = {active, map, COOKIE};
    active = map;
    event('T');
    return ctx;
}
static void vm_map_switch_back(vm_map_switch_context_t ctx) {
    assert(ctx.cookie == COOKIE && ctx.old_map == caller && ctx.target == target);
    assert(active == target && target != caller && target->refs == 2);
    active = ctx.old_map;
    event('B');
}
static void vm_map_deallocate(vm_map_t map) {
    assert(active == caller && map == target && map != active && map->refs == 2);
    --map->refs;
    event('D');
}
static int fixture_copy(uint64_t a, void *b, uint64_t n, bool out) {
    assert(active == target && out == write_mode);
    assert(active->refs == (target == caller ? 1u : 2u));
    assert(a == safe_addr && n == safe_size && b == expected_buf);
    event(out ? 'O' : 'I');
    /* Model a lower-level copy failure before any bytes are touched.
     * Real copyio can partially copy before EFAULT; no atomicity claim. */
    if (copy_status)
        return copy_status;
    if (out)
        memcpy(active->data + (a - BASE), b, (size_t)n);
    else
        memcpy(b, active->data + (a - BASE), (size_t)n);
    return 0;
}
static int copyin(uint64_t a, void *b, uint64_t n) {
    return fixture_copy(a, b, n, false);
}
static int copyout(void *b, uint64_t a, uint64_t n) {
    return fixture_copy(a, b, n, true);
}
''' + fragments + r'''
static void run(bool out, bool same, int sanitize_rc, int copy_rc,
    bool empty, bool rewrite_output)
{
    unsigned char buffer[BUF_BYTES], expected[BUF_BYTES];
    unsigned char initial[2][DATA_BYTES], final[2][DATA_BYTES];
    write_mode = out;
    caller = &maps[0];
    target = same ? caller : &maps[1];
    active = caller;
    sanitize_status = sanitize_rc;
    copy_status = copy_rc;
    for (unsigned m = 0; m < 2; ++m) {
        maps[m].refs = 1;
        for (unsigned i = 0; i < DATA_BYTES; ++i)
            maps[m].data[i] = (unsigned char)(m * 67u + i * 19u + (i >> 5));
        memcpy(initial[m], maps[m].data, DATA_BYTES);
        memcpy(final[m], initial[m], DATA_BYTES);
    }
    for (unsigned i = 0; i < BUF_BYTES; ++i)
        buffer[i] = (unsigned char)(0xb0u + i);
    memcpy(expected, buffer, sizeof(expected));
    expected_buf = buffer + 7;
    /* Unaligned range crossing the numeric page boundary of the data
     * model. The substitute sanitizer outputs may deliberately differ
     * from the raw inputs to check forwarding, not real x86 behavior. */
    safe_addr = BASE + 4093;
    safe_size = empty ? 0 : 11;
    raw_addr = rewrite_output ? BASE + 13 : safe_addr;
    raw_size = rewrite_output ? 4 : safe_size;
    if (sanitize_rc &&
        sanitize_rc != VM_ERR_RETURN_NOW) {
        raw_addr = UINT64_MAX - 2;
        raw_size = 99;
    }
    event_count = 0;
    events[0] = 0;
    kern_return_t rc = out ? vm_map_write_user(target, expected_buf,
                    (vm_map_address_ut){raw_addr}, (vm_size_ut){raw_size}) :
                    vm_map_read_user(target, (vm_map_address_ut){raw_addr},
                    expected_buf, (vm_size_ut){raw_size});
    const unsigned selected = same ? 0 : 1;
    if (sanitize_rc) {
        assert(!strcmp(events, "S"));
        assert(rc == (sanitize_rc == VM_ERR_RETURN_NOW ? KERN_SUCCESS : sanitize_rc));
    } else {
        const char *order = out ? (same ? "SCO" : "SCRTOBD") :
                                  (same ? "SCI" : "SCRTIBD");
        assert(!strcmp(events, order));
        assert(rc == (copy_rc ? KERN_INVALID_ADDRESS : KERN_SUCCESS));
        if (!copy_rc) {
            if (out)
                memcpy(final[selected] + (safe_addr - BASE), expected_buf, (size_t)safe_size);
            else
                memcpy(expected + 7, initial[selected] + (safe_addr - BASE), (size_t)safe_size);
        }
    }
    assert(active == caller && maps[0].refs == 1 && maps[1].refs == 1);
    assert(!memcmp(buffer, expected, BUF_BYTES));
    for (unsigned m = 0; m < 2; ++m)
        assert(!memcmp(maps[m].data, final[m], DATA_BYTES));
    ++checks;
}
int main(void)
{
    for (unsigned out = 0; out < 2; ++out) {
        for (unsigned same = 0; same < 2; ++same) {
            run(out, same, 0, 0, false, false);
            run(out, same, 0, 0, false, true);
            run(out, same, 0, 0, true, false);
            run(out, same, 0, EFAULT, false, false);
            run(out, same, 0, EPERM, false, false);
            run(out, same, KERN_INVALID_ADDRESS, 0, false, false);
            run(out, same, KERN_INVALID_ARGUMENT, 0, false, false);
            run(out, same, KERN_PROTECTION_FAILURE, 0, false, false);
            run(out, same, VM_ERR_RETURN_NOW, 0, true, false);
        }
    }
    printf("PASS: %u exact stock VM read/write wrapper cases; modeled copy result, map/ref restoration, sanitizer flags and status; no real user memory or hardware\n", checks);
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="xnu-vm-map-rw-user-") as tmp:
    cfile = Path(tmp) / "probe.c"
    binary = Path(tmp) / "probe"
    cfile.write_text(source)
    subprocess.run(shlex.split(os.environ.get("CC", "clang")) + [
        "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-fsanitize=undefined", "-fno-sanitize-recover=all",
        str(cfile), "-o", str(binary),
    ], check=True)
    subprocess.run([str(binary)], check=True)
