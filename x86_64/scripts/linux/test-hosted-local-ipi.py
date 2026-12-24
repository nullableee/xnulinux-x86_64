#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Test 0022's actual BSP-only software IPI policy without real LAPIC access.

Supply the staged XNU checkout with the preceding patches. Apply 0022 only to
temporary copies if needed, then compile i386_signal_cpu and i386_cpu_IPI
against mocked CPU data/physical interrupt and timeout operations.
"""
import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
patch = root / "patches/0022-linux64-x86-bsp-software-smp-timer.patch"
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
sync_defs = re.search(r"typedef enum \{ SYNC, ASYNC, NOSYNC \} mp_sync_t;", events)
if not event_defs or not sync_defs:
    raise SystemExit("Cannot find authentic XNU MP event enums")

prologue = r'''
#include <assert.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int boolean_t;
#define FALSE 0
#define TRUE 1
#define LINUX64_X86_CPU_SLOTS 256
#define LAPIC_VECTOR(v) (0x42)
static int linux64_hook = 1;
static const unsigned boot_cpu_id = 0;
static const unsigned slot = 7; /* actual BSP APIC ID, not logical CPU number */
static unsigned int linux64_ipi_pending[LINUX64_X86_CPU_SLOTS];
typedef struct { volatile int cpu_signals; boolean_t cpu_running; } cpu_data_t;
static cpu_data_t bsp = {0, TRUE};
static unsigned physical_ipis, datap_reads, hosted_bitsets, spins;
static const char *expected_panic;
static jmp_buf panic_env;
'''

mocks = r'''
static _Noreturn void panic(const char *msg) {
    if (expected_panic && strstr(msg, expected_panic)) longjmp(panic_env, 1);
    fprintf(stderr, "Unexpected panic: %s\n", msg);
    abort();
}
static int cpu_number(void) { return 0; }
static unsigned linux64_cpu_slot(void) { return slot; }
static cpu_data_t *current_cpu_datap(void) { return &bsp; }
static cpu_data_t *cpu_datap(int cpu) {
    assert(cpu == 0); ++datap_reads; return &bsp;
}
static void i_bit_set(unsigned event, volatile int *word) {
    if (linux64_hook) ++hosted_bitsets;
    *word |= (int)(1U << event);
}
static int i_bit(unsigned event, volatile int *word) {
    return (*word & (int)(1U << event)) != 0;
}
static int machine_timeout_suspended(void) { assert(!linux64_hook); return 0; }
static uint64_t rdtsc64(void) { assert(!linux64_hook); return ++spins; }
static void cpu_pause(void) { assert(!linux64_hook); ++spins; }
static void lapic_send_ipi(int cpu, int vector) {
    assert(!linux64_hook && cpu == 0 && vector == LAPIC_VECTOR(INTERPROCESSOR));
    ++physical_ipis;
}
#define KERNEL_DEBUG(...) ((void)0)
#define DBGLOG(...) ((void)0)
#define DBG(...) ((void)0)
'''

tests = r'''
static void reject(int direct, int cpu, mp_event_t event, mp_sync_t mode,
    const char *why) {
    int old_signals = bsp.cpu_signals;
    unsigned old_pending = linux64_ipi_pending[slot];
    unsigned old_reads = datap_reads, old_set = hosted_bitsets;
    expected_panic = why;
    if (setjmp(panic_env) == 0) {
        if (direct) i386_cpu_IPI(cpu);
        else i386_signal_cpu(cpu, event, mode);
        fprintf(stderr, "Hosted unsupported IPI accepted\n");
        abort();
    }
    expected_panic = NULL;
    assert(bsp.cpu_signals == old_signals && linux64_ipi_pending[slot] == old_pending);
    assert(datap_reads == old_reads && hosted_bitsets == old_set);
    assert(!physical_ipis && !spins);
}

int main(void) {
    linux64_ipi_pending[0] = 0x55;
    i386_cpu_IPI(0);
    assert(!linux64_ipi_pending[slot] && !physical_ipis);
    bsp.cpu_signals = 1U << MP_TLB_FLUSH;
    i386_cpu_IPI(0);
    assert(linux64_ipi_pending[slot] == 1 && linux64_ipi_pending[0] == 0x55);
    assert(bsp.cpu_signals == (1U << MP_TLB_FLUSH));
    linux64_ipi_pending[slot] = 0;
    bsp.cpu_signals = 0;
    i386_signal_cpu(0, MP_CALL, ASYNC);
    assert(linux64_ipi_pending[slot] == 1 && bsp.cpu_signals == (1U << MP_CALL));
    i386_signal_cpu(0, MP_TLB_FLUSH, NOSYNC);
    assert(linux64_ipi_pending[slot] == 1 &&
           bsp.cpu_signals == ((1U << MP_CALL) | (1U << MP_TLB_FLUSH)));

    reject(0, 0, MP_CALL, SYNC, "Unsupported Linux64 hosted CPU signal request");
    reject(0, 1, MP_TLB_FLUSH, ASYNC, "Unsupported Linux64 hosted CPU signal request");
    reject(0, 0, MP_AST, NOSYNC, "Unsupported Linux64 hosted CPU signal request");
    reject(0, 0, MP_KDP, ASYNC, "Unsupported Linux64 hosted CPU signal request");
    reject(0, 0, MP_CALL_PM, ASYNC, "Unsupported Linux64 hosted CPU signal request");
    reject(1, 1, MP_CALL, ASYNC, "Linux64 hosted remote CPU IPI");
    bsp.cpu_signals = 1U << MP_KDP;
    reject(1, 0, MP_KDP, ASYNC, "Unsupported Linux64 hosted CPU signal");
    bsp.cpu_signals = 0;
    linux64_ipi_pending[slot] = 0;
    bsp.cpu_running = FALSE;
    i386_signal_cpu(0, MP_CALL, ASYNC);
    assert(!bsp.cpu_signals && !linux64_ipi_pending[slot]);
    assert(!physical_ipis && !spins);

    /* Stock native paths should still generate hardware IPI requests.
     * Here the actual native call is intercepted by a pure mock. */
    linux64_hook = 0;
    bsp.cpu_running = TRUE;
    i386_cpu_IPI(0);
    i386_signal_cpu(0, MP_CALL, ASYNC);
    assert(physical_ipis == 2 && bsp.cpu_signals == (1U << MP_CALL));
    assert(!linux64_ipi_pending[slot]);
    puts("PASS: actual 0022 local TLB/CALL defer, unsupported remote/SYNC events reject; native IPI preserved");
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="xnu-hosted-local-ipi.") as td:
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
    mp = (work / "osfmk/i386/mp.c").read_text()
    native = (work / "osfmk/i386/mp_native.c").read_text()
    source = work / "probe.c"
    exe = work / "probe"
    source.write_text(prologue + event_defs.group() + "\n" + sync_defs.group() +
        "\n" + mocks + function(native, "void\ni386_cpu_IPI(") +
        "\n" + function(mp, "void\ni386_signal_cpu(") + "\n" + tests)
    subprocess.run(
        shlex.split(os.environ.get("CC", "cc")) + [
            "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=undefined", "-fno-sanitize-recover=all",
            str(source), "-o", str(exe),
        ], check=True,
    )
    subprocess.run([str(exe)], check=True)
