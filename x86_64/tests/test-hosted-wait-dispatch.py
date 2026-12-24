#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Test actual scalar hosted IDLE/PREEMPTED and fail-closed BSP CPU callbacks.

Compile the checked-out helper bodies and exact hook switch cases with mock
Linux context/time operations. Nothing sleeps, schedules, reads guest
pointers or touches physical interrupt hardware in this native fixture.
"""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
fki = (root / "fki-ko/fki_x86_mod.c").read_text()
hook = (root / "fki-ko/xnu_hook_x86.c").read_text()


def function(start_text):
    start = fki.index(start_text)
    return fki[start:fki.index("\n}", start) + 2]


helpers = "\n".join(function(prefix) for prefix in (
    "static bool fki_x86_sleepable_context(",
    "int fki_x86_idle_ns(",
    "int fki_x86_yield(",
))
cases = hook[hook.index("\tcase LINUX64_CALL_IDLE:"):hook.index("\tcase LINUX64_CALL_RANDOM:")]
cases += hook[hook.index("\tcase LINUX64_CALL_CPU_START:"):hook.index("\tcase LINUX64_CALL_SITE_TAG:")]
dispatch = r'''
static long fixture_hook(unsigned long call, unsigned long a1, unsigned long a2) {
    switch (call) {
''' + cases + r'''
    default: abort();
    }
}
'''

prologue = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include "linux64_abi_x86_64.h"

typedef uint64_t fki_u64;
typedef int64_t ktime_t;
#define min_t(type,a,b) ((type)(a) < (type)(b) ? (type)(a) : (type)(b))
#define TASK_UNINTERRUPTIBLE 2
#define TASK_RUNNING 0
#define HRTIMER_MODE_REL 1

static int task_context = 1, atomic_context, irqoff;
static int current_state = TASK_RUNNING;
static unsigned sleeps, yields, state_changes, conversions, errors;
static ktime_t last_delay;
static int schedule_result;

static int in_task(void) { return task_context; }
static int in_atomic(void) { return atomic_context; }
static int irqs_disabled(void) { return irqoff; }
static ktime_t ns_to_ktime(fki_u64 ns) {
    assert(task_context && !atomic_context && !irqoff && ns <= LINUX64_IDLE_MAX_NS);
    ++conversions;
    return (ktime_t)ns;
}
static void set_current_state(int state) {
    assert(state == TASK_UNINTERRUPTIBLE && current_state == TASK_RUNNING);
    current_state = state;
    ++state_changes;
}
static int schedule_hrtimeout_range(ktime_t *delay, unsigned long slack, int mode) {
    assert(task_context && !atomic_context && !irqoff);
    assert(current_state == TASK_UNINTERRUPTIBLE && !slack && mode == HRTIMER_MODE_REL);
    assert(*delay > 0 && (uint64_t)*delay <= LINUX64_IDLE_MAX_NS);
    last_delay = *delay;
    ++sleeps;
    return schedule_result;
}
static void __set_current_state(int state) {
    assert(state == TASK_RUNNING && current_state == TASK_UNINTERRUPTIBLE);
    current_state = state;
    ++state_changes;
}
static int cond_resched(void) {
    assert(task_context && !atomic_context && !irqoff && current_state == TASK_RUNNING);
    ++yields;
    return 0;
}
static void pr_err(const char *msg, ...) { assert(msg != NULL); ++errors; }
'''

tests = r'''
static void unchanged(unsigned old_sleeps, unsigned old_yields) {
    assert(sleeps == old_sleeps && yields == old_yields);
    assert(current_state == TASK_RUNNING && state_changes == 2 * sleeps &&
           conversions == sleeps);
}
int main(void) {
    assert(fki_x86_idle_ns(0) == 0);
    unchanged(0, 0);
    static const uint64_t intervals[] = {
        1, 123456, LINUX64_IDLE_MAX_NS, LINUX64_IDLE_MAX_NS + 1, UINT64_MAX
    };
    for (unsigned i = 0; i < sizeof(intervals)/sizeof(intervals[0]); ++i) {
        /* Even an early wake is only a return to the guest: no synthetic
         * interrupt, no fabricated elapsed time, task state restored. */
        schedule_result = i & 1 ? -EINTR : 0;
        assert(fki_x86_idle_ns(intervals[i]) == 0);
        assert(last_delay == (intervals[i] > LINUX64_IDLE_MAX_NS ?
            LINUX64_IDLE_MAX_NS : intervals[i]));
        unchanged(i+1, 0);
    }
    assert(fki_x86_yield() == 0);
    unsigned old_sleeps = sleeps, old_yields = yields;
    for (unsigned mask = 1; mask < 8; ++mask) {
        task_context = !(mask & 1);
        atomic_context = !!(mask & 2);
        irqoff = !!(mask & 4);
        assert(fki_x86_idle_ns(0) == -EWOULDBLOCK);
        assert(fki_x86_idle_ns(1000) == -EWOULDBLOCK);
        assert(fki_x86_yield() == -EWOULDBLOCK);
        assert(fixture_hook(LINUX64_CALL_IDLE, 1000, 0) == 1);
        assert(fixture_hook(LINUX64_CALL_PREEMPTED, 1, 0) == 1);
        unchanged(old_sleeps, old_yields);
    }
    task_context = 1;
    atomic_context = irqoff = 0;

    /* Old interface passed a guest wake pointer in a2. New scalar
     * boundary must reject it without trying to translate/dereference. */
    assert(fixture_hook(LINUX64_CALL_IDLE, 1000, UINT64_MAX) == 1);
    assert(fixture_hook(LINUX64_CALL_PREEMPTED, 2, 0) == 1);
    assert(fixture_hook(LINUX64_CALL_PREEMPTED, 0, 1) == 1);
    assert(fixture_hook(LINUX64_CALL_PREEMPTED, UINT64_MAX, 0) == 1);
    assert(fixture_hook(LINUX64_CALL_CPU_START, 7, 0) == 1);
    assert(fixture_hook(LINUX64_CALL_CPU_HALT, 0, 0) == 1);
    assert(fixture_hook(LINUX64_CALL_IPI, 7, 0) == 1);
    unchanged(old_sleeps, old_yields);

    assert(fixture_hook(LINUX64_CALL_IDLE, 0, 0) == 0);
    unchanged(old_sleeps, old_yields);
    assert(fixture_hook(LINUX64_CALL_IDLE, UINT64_MAX, 0) == 0);
    assert(last_delay == LINUX64_IDLE_MAX_NS);
    assert(fixture_hook(LINUX64_CALL_PREEMPTED, 0, 0) == 0);
    assert(fixture_hook(LINUX64_CALL_PREEMPTED, 1, 0) == 0);
    unchanged(old_sleeps+1, old_yields+2);
    assert(errors > 0);
    puts("PASS: actual host scalar waits/yield bound and context checks, unsupported BSP callbacks fail closed");
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="xnu-hosted-wait.") as td:
    src = Path(td) / "probe.c"
    exe = Path(td) / "probe"
    src.write_text(prologue + helpers + "\n" + dispatch + tests)
    subprocess.run(
        shlex.split(os.environ.get("CC", "cc")) + [
            "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-Wno-sign-compare", "-I", str(root / "include"),
            "-fsanitize=undefined", "-fno-sanitize-recover=all",
            str(src), "-o", str(exe),
        ], check=True,
    )
    subprocess.run([str(exe)], check=True)
