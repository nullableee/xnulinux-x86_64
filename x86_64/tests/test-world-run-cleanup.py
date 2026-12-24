#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Exercise the actual run_xnu status/cleanup paths against resource mocks.

No kernel modules, physical memory allocation, privileged instructions or VM.
The synchronous world call is the only simulated execution result. The
checked-out loader itself must map normal/aborted runs to the expected errno,
stop its watchdog, unregister its verification callback and release the
bootstrap tables, XSAVE blocks and saved CPU affinity on every path.
"""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
loader = (root / "xnu-ko/xnu_main_x86.c").read_text()
start = loader.index("static int run_xnu(")
implementation = loader[start:loader.index("\n}", start) + 2]

prologue = r'''
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "macho_x86.h"
#include "ram_arena.h"
#include "world_x86.h"
#include "linux64_abi_x86_64.h"
#include "kernel_tables_snapshot.h"

#define XNU_VM_MIN_KERNEL XNU_RAM_KERNEL_VA
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x) = (v))
#define IS_ERR(x) ((uintptr_t)(x) >= (uintptr_t)-4095)
#define PAGE_SIZE 4096UL
#define IMAGE_SIZE 4096UL
#define KC_SIZE (2 * IMAGE_SIZE)
#define KC_PA 0x8100000ULL
#define ARENA_PA 0x8000000ULL
#define ARENA_SIZE (128ULL << 20)
#define VLOW (XNU_RAM_KERNEL_VA + 0x100000ULL)
#define VHIGH (VLOW + IMAGE_SIZE)
#define ROOT_PA 0x12345000ULL

struct init_pt { int marker; };
struct task_struct { int marker; };
struct xnu_stack_watchdog_ctx { const void *host; u64_t bytes, top; };
static struct { struct fki_region kc, ba, dt, xsave, linux_xsave; } mem;
static struct fki_region efi_region;
static struct xnu_ram_layout ram_layout;
static struct linux64_host_map host_map_store;
static struct xnu_world_x86 worlds[1];
struct xnu_world_x86 *xnu_worlds_x86[LINUX64_X86_CPU_SLOTS];
static u64_t xnu_upcall_va;
unsigned long xnu_host_cr3_x86;
static u64_t a_vstart = VLOW + 32;
static volatile int xnu_run_active;
static int smoke_exec_ramdisk, exec_fixture;
static unsigned publish_calls;

static _Alignas(4096) unsigned char boot_stack[16*1024];
static _Alignas(4096) unsigned char kc_storage[KC_SIZE];
static _Alignas(4096) unsigned char xsave_storage[2][64*1024];
static unsigned long xsave_geometry = 12288;
static unsigned xstate_sizes, xstate_inits;
static struct x86_boot_args ba_storage;
static struct task_struct watchdog_task;
static struct xnu_stack_watchdog_ctx *watchdog_ctx;
static int affinity_token;
static int stack_live, thread_live, pt_live, xsave_live[2], binding_live, snapshot_live;
static unsigned world_calls, xsave_allocs, xsave_frees, stack_frees, thread_joins;
static unsigned pt_frees, affinity_restores, snapshot_unregisters, setup_calls;
static unsigned cpu_get, cpu_put, logs_enter;
static long simulated_r;
static int restore_rc;

enum stage { NONE, STACK, THREAD, HOST_MAP, INITIAL_PT, BIND,
    XSAVE_GEOMETRY, BAD_XSAVE_GEOMETRY, XSAVE_FIRST, XSAVE_INIT, BAD_XSAVE_MASK,
    XSAVE_SECOND, SETUP, DESCRIPTORS, APIC, GLOBALS, SNAPSHOT, EXEC_DT };
static enum stage failed;
static int hits;

static int fault(enum stage s) {
    if (failed != s) return 0;
    ++hits;
    return 1;
}
static void mock_log(const char *fmt, ...) { assert(fmt != NULL); }
#define pr_err mock_log
#define pr_info mock_log
#define debugf mock_log
static void logs(const char *line) { assert(strstr(line, "entering vstart")); ++logs_enter; }

static void *vmalloc(u64_t bytes) {
    assert(!stack_live && bytes == sizeof(boot_stack));
    if (fault(STACK)) return NULL;
    stack_live = 1;
    return boot_stack;
}
static void vfree(void *p) {
    assert(stack_live && p == boot_stack && !thread_live && !pt_live &&
           !xsave_live[0] && !xsave_live[1] && !binding_live && !snapshot_live);
    stack_live = 0;
    ++stack_frees;
}
static int xnu_stack_watchdog(void *arg) { (void)arg; assert(0); return 0; }
static struct task_struct *kthread_run(int (*fn)(void *), void *ctx, const char *name) {
    assert(fn == xnu_stack_watchdog && stack_live && !thread_live &&
           strcmp(name, "xnu-stack") == 0);
    if (fault(THREAD)) return (void *)(uintptr_t)-ENOMEM;
    watchdog_ctx = ctx;
    assert(watchdog_ctx->host == boot_stack && watchdog_ctx->bytes == sizeof(boot_stack));
    assert(watchdog_ctx->top == (uintptr_t)boot_stack + sizeof(boot_stack) - 16);
    thread_live = 1;
    return &watchdog_task;
}
static int kthread_stop(struct task_struct *thread) {
    assert(thread == &watchdog_task && stack_live && thread_live);
    assert(watchdog_ctx->host == boot_stack && !xnu_run_active && !snapshot_live);
    thread_live = 0;
    watchdog_ctx = NULL;
    ++thread_joins;
    return 0;
}

void xnu_world_hook_trampoline_x86(void) { assert(0); }
static u64_t x86_read_cr3(void) { return 0x123000ULL; }
static int record_host_map(u64_t va, u64_t pa) {
    assert(stack_live && !pt_live && va == (XNU_VM_MIN_KERNEL | pa));
    if (fault(HOST_MAP)) return -ENOSPC;
    assert(host_map_store.count < LINUX64_HOST_MAP_MAX);
    host_map_store.va[host_map_store.count] = va;
    host_map_store.pa[host_map_store.count++] = pa;
    return 0;
}
static int build_init_pt(struct init_pt *pt, u64_t kc, u64_t low,
    u64_t high, u64_t base, u64_t end, u64_t stack, u64_t size,
    u64_t *out) {
    assert(stack_live && !pt_live && kc == KC_PA && low == VLOW && high == VHIGH);
    assert(base == ARENA_PA && end == ARENA_PA + ARENA_SIZE);
    assert(stack == (uintptr_t)boot_stack && size == sizeof(boot_stack) &&
           host_map_store.count == 3);
    if (fault(INITIAL_PT)) return -ENOMEM;
    pt->marker = 1;
    pt_live = 1;
    *out = ROOT_PA;
    return 0;
}
static void free_init_pt(struct init_pt *pt) {
    assert(pt_live && pt->marker == 1 && stack_live && !thread_live &&
           !xsave_live[0] && !xsave_live[1] && !binding_live && !snapshot_live);
    pt_live = 0;
    ++pt_frees;
}

int fki_x86_shared_alloc(unsigned long size, struct fki_region *r) {
    assert(pt_live && binding_live && size == xsave_geometry &&
           size <= sizeof(xsave_storage[0]) && !r->handle && xstate_sizes == 1);
    unsigned i = (r == &mem.xsave) ? 0 : 1;
    assert(r == (i ? &mem.linux_xsave : &mem.xsave) && !xsave_live[i]);
    if (fault(i ? XSAVE_SECOND : XSAVE_FIRST)) return -ENOMEM;
    memset(xsave_storage[i], 0xa5, size); /* prove initialization, not allocator residue */
    *r = (struct fki_region){xsave_storage[i], 0x30000000ULL + sizeof(xsave_storage[0])*i, size, &xsave_live[i]};
    xsave_live[i] = 1;
    ++xsave_allocs;
    return 0;
}
void fki_x86_shared_free(struct fki_region *r) {
    unsigned i = (r == &mem.xsave) ? 0 : 1;
    assert(r == (i ? &mem.linux_xsave : &mem.xsave) && pt_live &&
           stack_live && !thread_live && !binding_live && !snapshot_live);
    if (!r->handle) { assert(!r->va && !r->pa && !r->size && !xsave_live[i]); return; }
    assert(xsave_live[i] && r->handle == &xsave_live[i] &&
           r->va == xsave_storage[i] && r->size == xsave_geometry);
    xsave_live[i] = 0;
    memset(r, 0, sizeof(*r));
    ++xsave_frees;
}
int fki_x86_fpstate_size(unsigned long *bytes) {
    assert(binding_live && pt_live && !xsave_live[0] && !xsave_live[1]);
    ++xstate_sizes;
    if (fault(XSAVE_GEOMETRY)) return -EOPNOTSUPP;
    *bytes = fault(BAD_XSAVE_GEOMETRY) ? 4097 : xsave_geometry;
    return 0;
}
int fki_x86_fpstate_init(void *p, unsigned long bytes, fki_u64 *mask) {
    assert(p == xsave_storage[0] && binding_live && xsave_live[0] && !xsave_live[1] && bytes == xsave_geometry);
    ++xstate_inits;
    if (fault(XSAVE_INIT)) return -EOPNOTSUPP;
    if (fault(BAD_XSAVE_MASK)) { *mask = 1; return 0; }
    memset(p, 0, bytes);
    xsave_storage[0][0] = 0x7f; xsave_storage[0][1] = 0x03;
    xsave_storage[0][24] = 0x80; xsave_storage[0][25] = 0x1f;
    *mask = 7;
    return 0;
}
static int get_cpu(void) { ++cpu_get; return 0; }
static void put_cpu(void) { ++cpu_put; }
int fki_bind_cpu_saved(int cpu, void **saved) {
    assert(cpu == 0 && !binding_live && !*saved && cpu_get == cpu_put &&
           pt_live && !xsave_live[0] && !xsave_live[1] && !xstate_sizes);
    if (fault(BIND)) return -EBUSY;
    *saved = &affinity_token;
    binding_live = 1;
    return 0;
}
int fki_restore_cpu_binding(void *cookie) {
    assert(cookie == &affinity_token && binding_live && !thread_live && !snapshot_live);
    binding_live = 0;
    ++affinity_restores;
    return restore_rc;
}
static int setup_world(struct xnu_world_x86 *w, int cpu, u64_t cr3, u64_t top,
    u64_t xsave, u64_t size, u64_t linux_xsave, u64_t linux_size) {
    ++setup_calls;
    assert(w == &worlds[0] && cpu == 0 && binding_live && cr3 == ROOT_PA);
    assert(top == (uintptr_t)boot_stack + sizeof(boot_stack) - 16);
    assert(xsave == (uintptr_t)xsave_storage[0] && linux_xsave == (uintptr_t)xsave_storage[1]);
    assert(size == xsave_geometry && linux_size == xsave_geometry && xstate_inits == 1);
    assert(xsave_storage[0][0] == 0x7f && xsave_storage[0][1] == 3 &&
           xsave_storage[0][24] == 0x80 && xsave_storage[0][25] == 0x1f);
    for (unsigned long i = 0; i < xsave_geometry; i++) assert(!xsave_storage[1][i]);
    memset(w, 0, sizeof(*w));
    return fault(SETUP) ? -EIO : 0;
}
static int setup_guest_descriptors(struct xnu_world_x86 *w, struct xnu_descriptor_layout *desc, const struct init_pt *pt) {
    assert(w == &worlds[0] && w->xnu_state.xcr0 == 7 && binding_live && pt_live && pt->marker == 1);
    if (fault(DESCRIPTORS)) return -ENOEXEC;
    memset(desc, 0, sizeof(*desc));
    desc->image_size = IMAGE_SIZE;
    return 0;
}
int fki_x86_cpu_apic_id(int cpu, fki_u64 *apic) {
    assert(cpu == 0 && binding_live);
    if (fault(APIC)) return -EIO;
    /* In userspace fki_u64 is uint64_t, while the kernel typedef and
     * u64_t are unsigned long long. Copy identical 64-bit object bytes. */
    const uint64_t id = 7;
    memcpy(apic, &id, sizeof(id));
    return 0;
}
static int write_xnu_globals(void) {
    assert(xnu_worlds_x86[7] == &worlds[0] && binding_live);
    return fault(GLOBALS) ? -EIO : 0;
}
static int register_kernel_tables_snapshot(const struct xnu_descriptor_layout *desc) {
    assert(!snapshot_live && binding_live && pt_live && desc->image_size == IMAGE_SIZE);
    if (fault(SNAPSHOT)) return -EBUSY;
    snapshot_live = 1;
    return 0;
}
static int publish_verified_smoke_exec(void) {
    assert(smoke_exec_ramdisk && snapshot_live && binding_live && !xnu_run_active && !world_calls);
    ++publish_calls;
    return fault(EXEC_DT) ? -EINVAL : 0;
}
int xnu_hook_set_kernel_tables_verify(xnu_hook_kernel_tables_fn fn,
    const struct xnu_kernel_tables_snapshot *ledger) {
    assert(!fn && !ledger && snapshot_live && !xnu_run_active && binding_live);
    snapshot_live = 0;
    ++snapshot_unregisters;
    return 0;
}
long xnu_world_call_x86(struct xnu_world_x86 *w, unsigned long fn, unsigned long arg) {
    assert(w == &worlds[0] && fn == a_vstart && arg == mem.ba.pa);
    assert(pt_live && binding_live && snapshot_live && stack_live);
    assert(xsave_live[0] && xsave_live[1] && xnu_run_active && w->xnu_state.xcr0 == 7);
    assert(host_map_store.count == 3 && ba_storage.host_map.count == 3);
    assert(publish_calls == (unsigned)smoke_exec_ramdisk);
    ++world_calls;
    return simulated_r;
}
'''

tests = r'''
static void check_empty(void) {
    assert(!stack_live && !thread_live && !pt_live && !binding_live &&
           !snapshot_live && !xsave_live[0] && !xsave_live[1] && !xnu_run_active);
    assert(!mem.xsave.va && !mem.linux_xsave.va);
}
static void test(enum stage stage, long result, int restore, int expected, int entered) {
    check_empty();
    world_calls = xsave_allocs = xsave_frees = stack_frees = thread_joins = 0;
    pt_frees = affinity_restores = snapshot_unregisters = setup_calls = 0;
    cpu_get = cpu_put = logs_enter = xstate_sizes = xstate_inits = 0;
    failed = stage;
    smoke_exec_ramdisk = exec_fixture || stage == EXEC_DT;
    publish_calls = 0;
    hits = 0;
    simulated_r = result;
    restore_rc = restore;
    memset(&host_map_store, 0, sizeof(host_map_store));
    memset(&ba_storage, 0, sizeof(ba_storage));
    memset(xnu_worlds_x86, 0, sizeof(xnu_worlds_x86));
    mem.kc = (struct fki_region){kc_storage, KC_PA, KC_SIZE, NULL};
    mem.ba = (struct fki_region){&ba_storage, ARENA_PA, sizeof(ba_storage), NULL};
    mem.dt.pa = ARENA_PA + 3*PAGE_SIZE;
    efi_region.pa = ARENA_PA + 2*PAGE_SIZE;
    ram_layout.pa = ARENA_PA;
    ram_layout.size = ARENA_SIZE;

    int rc = run_xnu(KC_PA, VLOW, VHIGH, KC_SIZE, mem.ba.pa);
    if (rc != expected) {
        fprintf(stderr, "stage=%d result=%ld restore=%d: rc=%d expected=%d\n",
            stage, result, restore, rc, expected);
        abort();
    }
    check_empty();
    assert(hits == (stage != NONE) && world_calls == (unsigned)entered);
    assert(snapshot_unregisters == world_calls + (stage == EXEC_DT) && logs_enter == world_calls);
    assert(publish_calls == (unsigned)(smoke_exec_ramdisk && (entered || stage == EXEC_DT)));
    assert(xsave_frees == xsave_allocs && cpu_get == cpu_put);
    assert(stack_frees == (stage != STACK));
    assert(thread_joins == (stage != STACK && stage != THREAD));
    assert(pt_frees == (stage != STACK && stage != HOST_MAP && stage != INITIAL_PT));
    assert(affinity_restores == (stage == NONE || stage == THREAD || stage > BIND));
    assert(xstate_sizes == (stage == NONE || stage == THREAD || stage > BIND));
    assert(xstate_inits == (stage == NONE || stage == THREAD || stage > XSAVE_FIRST));
}
int main(void) {
    test(NONE, 0, 0, 0, 1);
    test(NONE, 1, 0, -ECANCELED, 1);
    /* Any nonzero world status is not a successful module initialization. */
    test(NONE, -1, 0, -ECANCELED, 1);
    test(NONE, 42, 0, -ECANCELED, 1);
    test(NONE, 0, -EIO, -EIO, 1);
    test(NONE, 1, -EIO, -ECANCELED, 1); /* preserve earlier abort status */
    test(STACK, 0, 0, -ENOMEM, 0);
    test(THREAD, 0, 0, 0, 1); /* watchdog optional, all resources cleaned */
    test(THREAD, 1, 0, -ECANCELED, 1);
    test(HOST_MAP, 0, 0, -ENOSPC, 0);
    test(INITIAL_PT, 0, 0, -ENOMEM, 0);
    test(BIND, 0, 0, -EBUSY, 0);
    test(XSAVE_GEOMETRY, 0, -EPERM, -EOPNOTSUPP, 0);
    test(BAD_XSAVE_GEOMETRY, 0, 0, -EINVAL, 0);
    test(XSAVE_FIRST, 0, 0, -ENOMEM, 0);
    test(XSAVE_INIT, 0, 0, -EOPNOTSUPP, 0);
    test(BAD_XSAVE_MASK, 0, 0, -EINVAL, 0);
    test(XSAVE_SECOND, 0, 0, -ENOMEM, 0);
    test(SETUP, 0, -EPERM, -EIO, 0);
    test(DESCRIPTORS, 0, 0, -ENOEXEC, 0); /* preserve setup failure */
    test(APIC, 0, 0, -EINVAL, 0);
    test(GLOBALS, 0, 0, -EIO, 0);
    test(SNAPSHOT, 0, 0, -EBUSY, 0);
    exec_fixture = 1;
    test(NONE, 0, 0, 0, 1); test(NONE, 1, 0, -ECANCELED, 1);
    test(SNAPSHOT, 0, 0, -EBUSY, 0); test(EXEC_DT, 0, 0, -EINVAL, 0);
    exec_fixture = 0;
    xsave_geometry = 4096; test(NONE, 0, 0, 0, 1);
    xsave_geometry = 64*1024; test(NONE, 0, 0, 0, 1);
    puts("PASS: actual world return errno, dynamic XSAVE+clean guest image, normal/abort cleanup and affinity restore precedence");
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="xnu-world-run-cleanup.") as td:
    src = Path(td) / "probe.c"
    exe = Path(td) / "probe"
    src.write_text(prologue + "\n" + implementation + "\n" + tests)
    subprocess.run(
        shlex.split(os.environ.get("CC", "cc")) + [
            "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-Wno-incompatible-pointer-types", # userspace fki_u64 typedef
            "-I", str(root / "xnu-ko"), "-I", str(root / "include"),
            "-fsanitize=undefined", "-fno-sanitize-recover=all",
            str(src), "-o", str(exe),
        ], check=True,
    )
    subprocess.run([str(exe)], check=True)
