#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Exercise actual 0023 virtual IF, timer/IPI polling and scalar idle.

Supply the staged XNU checkout with preceding patches. Copy only 0023's
affected source files into a temporary directory, apply the patch there if
needed, and compile the actual hosted functions with deterministic CPU,
time, preemption and callback mocks. No physical IRQ instructions or VM.
"""
import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
patch = root / "patches/0023-linux64-x86-cooperative-events.patch"
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("xnu_source", type=Path)
args = parser.parse_args()
source_paths = re.findall(r"^diff --git a/(\S+) b/\S+$", patch.read_text(), re.M)


def function(text, prefix):
    start = text.index(prefix)
    return text[start:text.index("\n}", start) + 2]


events = (args.xnu_source / "osfmk/i386/mp_events.h").read_text()
event_defs = re.search(
    r"typedef enum \{\n\s*MP_TLB_FLUSH\b.*?\} mp_event_t;",
    events, re.S,
)
if not event_defs:
    raise SystemExit("Cannot find authentic XNU MP event enum")

prologue = r'''
#include <assert.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "linux64_abi_x86_64.h"

typedef int boolean_t;
#define FALSE 0
#define TRUE 1
#define EFL_IF 0x200
#define AST_URGENT 0x10
#define T_PREEMPT 0xff
#define NSEC_PER_MSEC 1000000ULL
#define NSEC_PER_SEC 1000000000ULL
#define MIN(a,b) ((a)<(b)?(a):(b))
#define __improbable(x) (x)

static unsigned long linux64_hook = 1;
static const unsigned slot = 7; /* actual hosted APIC slot, logical BSP is 0 */
static unsigned int linux64_vint[LINUX64_X86_CPU_SLOTS];
static unsigned int linux64_ipi_pending[LINUX64_X86_CPU_SLOTS];
static unsigned long linux64_dbg[LINUX64_NCOUNTERS];
static boolean_t is_clock_configured = TRUE;
typedef struct { void *idle_thread; } fake_processor;
static int idle_token;
static fake_processor processor = { &idle_token };
typedef struct {
    boolean_t cpu_running;
    void *cpu_active_thread, *cpu_int_state;
    fake_processor *cpu_processor;
    volatile int cpu_signals;
    unsigned int cpu_pending_ast;
    struct { uint64_t rtcPop; } lcpu;
} cpu_data_t;
static cpu_data_t bsp;
static int preempt;
static unsigned irq_level, host_yields, host_idles, handler_calls, timer_calls, ast_calls;
static unsigned preempt_disables, preempt_enables;
static uint64_t now, idle_ns;
static int requeue, recurse_timer;
static const char *expected_panic;
static jmp_buf panic_env;
'''

mocks = r'''
static _Noreturn void panic(const char *msg, ...) {
    if (expected_panic && strstr(msg, expected_panic)) longjmp(panic_env, 1);
    fprintf(stderr, "Unexpected panic: %s\n", msg);
    abort();
}
static unsigned linux64_cpu_slot(void) { return slot; }
static unsigned linux64_x86_apic_id(void) { return slot; }
static cpu_data_t *current_cpu_datap(void) { return &bsp; }
static unsigned get_interrupt_level(void) { return irq_level; }
static int get_preemption_level(void) { return preempt; }
static unsigned int *ast_pending(void) { return &bsp.cpu_pending_ast; }
static int actual_idle_thread(void) {
    return bsp.cpu_processor && bsp.cpu_active_thread == bsp.cpu_processor->idle_thread;
}
static void mp_disable_preemption(void) {
    assert((preempt == 0 || (preempt == 1 && actual_idle_thread())) &&
           !linux64_vint[slot] && !irq_level);
    ++preempt; ++preempt_disables;
}
static void mp_enable_preemption_no_check(void) {
    assert((preempt == 1 || (preempt == 2 && actual_idle_thread())) &&
           !linux64_vint[slot]);
    --preempt; ++preempt_enables;
}
uint64_t mach_absolute_time(void) { return now; }
static void linux64_count(unsigned c) { assert(c < LINUX64_NCOUNTERS); ++linux64_dbg[c]; }
static unsigned long linux64_call2(enum linux64_call call, unsigned long a1, unsigned long a2) {
    assert(linux64_hook && !linux64_vint[slot] && !irq_level && !a2);
    if (call == LINUX64_CALL_PREEMPTED) {
        assert(a1 == 1 && preempt == 0);
        ++host_yields;
    } else if (call == LINUX64_CALL_IDLE) {
        assert(a1 <= NSEC_PER_SEC);
        ++host_idles;
        idle_ns = a1;
    } else {
        /* No physical or remote IPI upcall is supported. */
        assert(0);
    }
    return 0;
}
static void ast_taken_kernel(void) {
    assert(!linux64_vint[slot] && !preempt && !irq_level);
    assert(bsp.cpu_pending_ast & AST_URGENT);
    bsp.cpu_pending_ast &= ~AST_URGENT;
    ++ast_calls;
}
static int cpu_signal_handler(void *regs) {
    const unsigned int allowed = (1U << MP_TLB_FLUSH) | (1U << MP_CALL);
    assert(!regs && !linux64_vint[slot] && !irq_level &&
           (preempt == 1 || (preempt == 2 && actual_idle_thread())));
    assert(bsp.cpu_signals && !((unsigned)bsp.cpu_signals & ~allowed));
    int bit = (bsp.cpu_signals & (1U << MP_TLB_FLUSH)) ?
        MP_TLB_FLUSH : MP_CALL;
    bsp.cpu_signals &= ~(1U << bit); /* native NULL-state handler consumes one */
    if (requeue) bsp.cpu_signals |= 1U << bit;
    ++handler_calls;
    return 0;
}
void linux64_x86_timer(void);
void linux64_ipi_take(void);
void timer_intr(int user_mode, uint64_t rip) {
    assert(!user_mode && !rip && !linux64_vint[slot] &&
           (preempt == 1 || (preempt == 2 && actual_idle_thread())));
    assert(is_clock_configured && bsp.cpu_processor && bsp.lcpu.rtcPop <= now);
    ++timer_calls;
    if (recurse_timer) {
        unsigned old_timer = timer_calls, old_ipi = handler_calls;
        linux64_x86_timer();
        linux64_ipi_take();
        assert(timer_calls == old_timer && handler_calls == old_ipi);
    }
    bsp.lcpu.rtcPop = 0;
}
static void absolutetime_to_nanoseconds(uint64_t absolute, uint64_t *ns) {
    *ns = absolute; /* calibrated x86 hosted absolute time is nanoseconds */
}
static unsigned long physical_flags(void) {
    unsigned long flags;
    __asm__ volatile ("pushf; pop %0" : "=r"(flags));
    return flags;
}
'''

tests = r'''
static void balanced_at(int level) {
    assert(preempt == level && preempt_disables == preempt_enables && !linux64_poll_active[slot]);
    assert(linux64_dbg[LINUX64_CTR_RTCLOCK] == timer_calls);
    assert(linux64_dbg[LINUX64_CTR_IPI] == handler_calls);
}
static void balanced(void) { balanced_at(0); }
static void irq_work(uint64_t deadline, unsigned events) {
    bsp.lcpu.rtcPop = deadline;
    bsp.cpu_signals = events;
    linux64_ipi_pending[slot] = !!events;
    bsp.cpu_pending_ast = AST_URGENT;
}
int main(void) {
    const unsigned long real_if = physical_flags() & EFL_IF;
    const unsigned call_bit = 1U << MP_CALL;
    const unsigned tlb_bit = 1U << MP_TLB_FLUSH;

    /* Native getter is a safe userspace read. Hosted getter must instead
     * use the logical per-slot flag even though physical IF is unrelated. */
    linux64_hook = 0;
    assert(ml_get_interrupts_enabled() == !!real_if);
    linux64_hook = 1;
    bsp.cpu_running = TRUE;
    bsp.cpu_processor = &processor; /* no real processor state */
    linux64_vint[0] = 1;      /* another APIC slot must remain unchanged */
    assert(ml_get_interrupts_enabled() == FALSE);
    assert(ml_set_interrupts_enabled(TRUE) == FALSE);
    assert(ml_get_interrupts_enabled() == TRUE);
    assert(ml_set_interrupts_enabled(TRUE) == TRUE);
    assert(ml_set_interrupts_enabled(FALSE) == TRUE);
    assert(!host_yields && !timer_calls && !handler_calls && !ast_calls);
    assert(linux64_vint[0] == 1 && !linux64_vint[slot]);

    /* First active-BSP boundary, due timer, two actual pending bits, AST.
     * Each must run exactly once and only with logical IF disabled. */
    bsp.cpu_active_thread = &bsp;
    now = 100000;
    irq_work(50000, tlb_bit | call_bit);
    recurse_timer = 1; /* nested timer/IPI polls must defer */
    assert(ml_set_interrupts_enabled(TRUE) == FALSE);
    recurse_timer = 0;
    assert(ml_get_interrupts_enabled() && host_yields == 1 &&
           timer_calls == 1 && handler_calls == 2 && ast_calls == 1);
    assert(!bsp.cpu_signals && !linux64_ipi_pending[slot] && !bsp.cpu_pending_ast);
    balanced();

    /* Throttled host yielding must not throttle actual timer/IPI/AST work.
     * Already-enabled is idempotent; disable/enable drives another poll. */
    ++now;
    irq_work(now, call_bit);
    assert(ml_set_interrupts_enabled(TRUE) == TRUE);
    assert(timer_calls == 1 && handler_calls == 2 && ast_calls == 1);
    assert(ml_set_interrupts_enabled(FALSE) == TRUE);
    assert(ml_set_interrupts_enabled(TRUE) == FALSE);
    assert(host_yields == 1 && timer_calls == 2 && handler_calls == 3 && ast_calls == 2);
    balanced();
    assert(ml_set_interrupts_enabled(FALSE) == TRUE);
    now = 50000; /* clock going back resets yield throttle, no wrapped wait */
    assert(ml_set_interrupts_enabled(TRUE) == FALSE);
    assert(host_yields == 2);

    /* A preempt-off region can set VIF but must defer callbacks. Once
     * preempt=0, kernel_preempt_check is a software polling boundary. */
    preempt = 1;
    irq_work(now, tlb_bit);
    assert(ml_set_interrupts_enabled(FALSE) == TRUE);
    assert(ml_set_interrupts_enabled(TRUE) == FALSE);
    assert(timer_calls == 2 && handler_calls == 3 && ast_calls == 2 &&
           linux64_ipi_pending[slot] && bsp.lcpu.rtcPop == now);
    preempt = 0;
    kernel_preempt_check();
    assert(ml_get_interrupts_enabled() && timer_calls == 3 &&
           handler_calls == 4 && ast_calls == 3);
    balanced();

    now += 100000;
    unsigned old_yields = host_yields;
    kernel_preempt_check(); /* no pending work, no gratuitous yield */
    assert(host_yields == old_yields);
    ml_set_interrupts_enabled(FALSE);
    irq_work(now, call_bit);
    kernel_preempt_check(); /* virtual IF disabled: leave work pending */
    assert(timer_calls == 3 && handler_calls == 4 && linux64_ipi_pending[slot]);
    bsp.cpu_int_state = &bsp;
    ml_set_interrupts_enabled(TRUE); /* exception frame: callbacks forbidden */
    assert(timer_calls == 3 && handler_calls == 4);
    kernel_preempt_check();
    assert(timer_calls == 3 && handler_calls == 4);
    bsp.cpu_int_state = NULL;
    kernel_preempt_check();
    assert(timer_calls == 4 && handler_calls == 5 && ast_calls == 4);
    balanced();

    /* Wake-only hints are not events, and the APIC slot is not logical 0. */
    ml_set_interrupts_enabled(FALSE);
    linux64_ipi_pending[0] = 0x55;
    linux64_ipi_pending[slot] = 1;
    unsigned old_handlers = handler_calls;
    linux64_cpu_signal(slot); /* self wake no-op, no host IPI */
    linux64_x86_ipi();
    assert(!linux64_ipi_pending[slot] && linux64_ipi_pending[0] == 0x55 &&
           handler_calls == old_handlers);
    balanced();

    /* Drain actual software bits, bound adversarial requeue, retain pending
     * if the work remains. Do not send a synchronous IPI to ourselves. */
    bsp.cpu_signals = call_bit;
    requeue = 1;
    linux64_ipi_take();
    assert(handler_calls == old_handlers + 16 && bsp.cpu_signals == call_bit &&
           linux64_ipi_pending[slot] == 1);
    balanced();
    requeue = 0;
    linux64_ipi_take();
    assert(handler_calls == old_handlers + 17 && !bsp.cpu_signals &&
           !linux64_ipi_pending[slot]);
    balanced();

    /* Canceled/infinite/future timers and invalid clock/processor contexts
     * cannot synthesize callbacks. Only a genuinely due deadline expires. */
    unsigned old_timers = timer_calls;
    bsp.lcpu.rtcPop = 0; linux64_x86_timer();
    bsp.lcpu.rtcPop = UINT64_MAX; linux64_x86_timer();
    bsp.lcpu.rtcPop = now + 1; linux64_x86_timer();
    bsp.lcpu.rtcPop = now;
    is_clock_configured = FALSE; linux64_x86_timer(); is_clock_configured = TRUE;
    bsp.cpu_processor = NULL; linux64_x86_timer(); bsp.cpu_processor = &processor;
    assert(timer_calls == old_timers);
    linux64_x86_timer();
    assert(timer_calls == old_timers + 1);
    balanced();

    /* Scalar IDLE: default, relative deadline, bounded duration, due and
     * pending-work zero delays. Common VIF enable, not duplicate polling. */
    bsp.lcpu.rtcPop = 0;
    fixture_machine_idle();
    assert(idle_ns == NSEC_PER_MSEC && ml_get_interrupts_enabled() && host_idles == 1);
    bsp.lcpu.rtcPop = now + 12345;
    fixture_machine_idle();
    assert(idle_ns == 12345 && ml_get_interrupts_enabled() && host_idles == 2);
    bsp.lcpu.rtcPop = now + 2 * NSEC_PER_SEC;
    fixture_machine_idle();
    assert(idle_ns == NSEC_PER_SEC && host_idles == 3);
    old_timers = timer_calls;
    bsp.lcpu.rtcPop = now;
    fixture_machine_idle();
    assert(!idle_ns && host_idles == 4 && timer_calls == old_timers + 1);
    bsp.lcpu.rtcPop = now + NSEC_PER_SEC;
    bsp.cpu_signals = tlb_bit;
    linux64_ipi_pending[slot] = 1;
    old_handlers = handler_calls;
    fixture_machine_idle();
    assert(!idle_ns && host_idles == 5 && handler_calls == old_handlers + 1);
    assert(linux64_dbg[LINUX64_CTR_MACHINE_IDLE] == host_idles);
    assert(ml_get_interrupts_enabled() && linux64_vint[0] == 1);
    assert((physical_flags() & EFL_IF) == real_if);
    balanced();

    /* XNU's real idle_thread enters machine_idle with one preemption
     * reference. Only that exact thread/level may poll; callbacks hold
     * level 2 temporarily, restore level 1, and neither yield nor AST. */
    bsp.cpu_active_thread = &idle_token;
    preempt = 1;
    now += 100000;
    irq_work(now, call_bit);
    old_timers = timer_calls;
    old_handlers = handler_calls;
    old_yields = host_yields;
    unsigned old_asts = ast_calls;
    fixture_machine_idle();
    assert(host_idles == 6 && idle_ns == 0 && ml_get_interrupts_enabled());
    assert(timer_calls == old_timers + 1 && handler_calls == old_handlers + 1);
    assert(host_yields == old_yields && ast_calls == old_asts &&
           (bsp.cpu_pending_ast & AST_URGENT));
    balanced_at(1);

    /* A deeper preemption hold is unsafe even on this idle thread. */
    preempt = 2;
    irq_work(now, tlb_bit);
    ml_set_interrupts_enabled(FALSE);
    ml_set_interrupts_enabled(TRUE);
    assert(timer_calls == old_timers + 1 && handler_calls == old_handlers + 1 &&
           linux64_ipi_pending[slot] && bsp.lcpu.rtcPop == now);
    balanced_at(2);
    /* Simulate returning to a normal kernel thread and releasing the
     * surrounding scheduler preemption refs, then process queued work. */
    bsp.cpu_active_thread = &bsp;
    preempt = 0;
    kernel_preempt_check();
    assert(timer_calls == old_timers + 2 && handler_calls == old_handlers + 2 &&
           ast_calls == old_asts + 1 && !bsp.cpu_pending_ast);
    balanced();

    expected_panic = "Linux64 remote CPU wake not supported";
    if (setjmp(panic_env) == 0) { linux64_cpu_signal(slot+1); abort(); }
    expected_panic = NULL;

    /* Unsupported actual signal bits terminate rather than delivering a
     * fabricated saved state. Do this last since a real panic never returns. */
    ml_set_interrupts_enabled(FALSE);
    bsp.cpu_signals = 1U << MP_KDP;
    linux64_ipi_pending[slot] = 1;
    old_handlers = handler_calls;
    expected_panic = "Linux64 unsupported local CPU signals";
    if (setjmp(panic_env) == 0) { linux64_ipi_take(); abort(); }
    assert(handler_calls == old_handlers && (physical_flags() & EFL_IF) == real_if);
    puts("PASS: actual 0023 virtual IF, safe timer/IPI/AST polls, bounded drain, scalar idle and native IF unchanged");
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="xnu-hosted-cooperative-events.") as td:
    work = Path(td)
    for name in source_paths:
        dest = work / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text((args.xnu_source / name).read_text())
    check = subprocess.run(["git", "apply", "--no-index", "--check", str(patch)],
                           cwd=work, capture_output=True)
    if check.returncode == 0:
        subprocess.run(["git", "apply", "--no-index", str(patch)], cwd=work, check=True)
    else:
        subprocess.run(["git", "apply", "--no-index", "--reverse", "--check", str(patch)],
                       cwd=work, check=True)
    machine = (work / "osfmk/i386/machine_routines.c").read_text()
    linux64 = (work / "osfmk/i386/linux64_x86.c").read_text()
    pm = (work / "osfmk/i386/pmCPU.c").read_text()
    poll_data = re.search(r"^static unsigned int linux64_poll_active\[[^\n]+;", linux64, re.M)
    if poll_data is None:
        raise SystemExit("Missing actual cooperative poll guard")
    linux_functions = "\n".join(function(linux64, prefix) for prefix in (
        "void\nlinux64_cpu_signal(",
        "static boolean_t\nlinux64_poll_enter(",
        "static void\nlinux64_poll_leave(",
        "void\nlinux64_ipi_take(",
        "void\nlinux64_x86_ipi(",
        "void\nlinux64_x86_timer(",
    ))
    machine_functions = "\n".join(function(machine, prefix) for prefix in (
        "boolean_t\nml_get_interrupts_enabled(",
        "boolean_t\nml_set_interrupts_enabled(",
        "void\nkernel_preempt_check(",
    ))
    idle = function(pm, "void\nmachine_idle(")
    begin = idle.index("\tif (linux64_hook) {")
    hosted_idle = idle[begin:idle.index("\n\t}", begin) + 3]
    idle_wrapper = ("static void fixture_machine_idle(void) {\n"
                    "cpu_data_t *my_cpu = current_cpu_datap(); uint64_t ctime;\n"
                    + hosted_idle + "\n abort();\n}\n")
    src = work / "probe.c"
    exe = work / "probe"
    src.write_text(
        prologue + event_defs.group() + "\n" + mocks + poll_data.group() + "\n" +
        linux_functions + "\n" + machine_functions + "\n" + idle_wrapper + tests
    )
    subprocess.run(
        shlex.split(os.environ.get("CC", "cc")) + [
            "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-I", str(root / "include"),
            "-fsanitize=undefined", "-fno-sanitize-recover=all",
            str(src), "-o", str(exe),
        ], check=True,
    )
    subprocess.run([str(exe)], check=True)
