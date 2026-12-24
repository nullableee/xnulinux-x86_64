/* SPDX-License-Identifier: APSL-2.0 */
/* Unprivileged test of the actual assembly's two stacks. Mock FKI and
 * the privileged CR3 instructions. The guest stack is PROT_NONE during the
 * host interval, so a misplaced stack access faults rather than passing due
 * to both stacks sharing this process's address space. This does NOT
 * validate actual CPU state, IRQs or XNU. */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include "../xnu-ko/world_x86.h"

volatile unsigned long fki_x86_phase, fki_x86_phase_arg, xnu_site3_hook_pre;
unsigned long xnu_host_cr3_x86, xnu_doublemap_pdpt_pa_x86, xnu_upcall_ret;
struct xnu_world_x86 *xnu_worlds_x86[256];
static struct xnu_world_x86 world;
enum { guest_size = 65536 };
static char *guest;
static unsigned guest_parked, switch_count;
static uintptr_t host_lo, host_hi;
static unsigned enter_count, leave_count, hook_count, returned, abort_run, errors;
static unsigned enter_attempts, reject_attempt, reject_leave;

/* Internal gate continuation uses r8 (fifth SysV argument) for the mock
 * live guest CR3, skipping only the trampoline's privileged read. */
extern void test_upcall(unsigned long, unsigned long, unsigned long,
    unsigned long, unsigned long)
    __asm__("xnu_world_upcall_x86");

static void check(int ok, const char *why)
{
	if (!ok) { fprintf(stderr, "FAIL: %s\n", why); ++errors; }
}
static void check_host_stack(const char *where)
{
	volatile char local;
	uintptr_t sp = (uintptr_t)&local;
	check(sp >= host_lo && sp < host_hi, where);
}
static void guest_access(int permit)
{
	if (mprotect(guest, guest_size, permit ? PROT_READ | PROT_WRITE : PROT_NONE)) {
		perror("mprotect guest stack");
		exit(2);
	}
	guest_parked = !permit;
}

/* This callback replaces the raw MOV to CR3, immediately after the gate
 * selects the Linux RSP and saves the guest return address. */
void xnu_world_test_switch_cr3(unsigned long host_cr3)
{
	check_host_stack("CR3 switched on non-Linux stack");
	check(!guest_parked, "guest stack was already inaccessible at CR3 switch");
	check(host_cr3 == 0x800000UL + enter_count * 0x1000UL,
	    "switch uses latest saved Linux CR3");
	check(host_cr3 == world.linux_state.cr3, "switch uses per-world CR3");
	unsigned long expected_guest_cr3 = (!abort_run && hook_count == 2U)
	    ? 0x3000UL : 0x1000UL * (hook_count + 2U);
	check(world.xnu_state.cr3 == expected_guest_cr3, "parked live guest CR3");
	check(world.xnu_rsp >= (uintptr_t)guest &&
	    world.xnu_rsp < (uintptr_t)(guest + guest_size),
	    "guest RSP parked before host CR3 switch");
	++switch_count;
	guest_access(0);
}

unsigned long fki_x86_enter(struct fki_x86_state *f, struct fki_x86_state *s)
{
	check_host_stack("enter called on non-Linux stack");
	check(f == &world.xnu_state && s == &world.linux_state, "enter state order");
	if (enter_count) {
		check(f->cr3 == 0x1000UL * (enter_count + 1U),
		    "re-enter with most recently parked guest CR3");
		check(guest_parked, "host retained guest stack exclusion before enter");
	}
	if (++enter_attempts == reject_attempt)
		return FKI_X86_ENTER_FAILED;
	/* Pretend Linux switched its mm between calls. Resuming the guest
	 * re-enables access only once the real assembly calls enter. */
	s->cr3 = 0x800000UL + (++enter_count) * 0x1000UL;
	guest_access(1);
	return enter_count;
}
int fki_x86_leave(unsigned long cookie, struct fki_x86_state *s,
    struct fki_x86_state *f)
{
	check_host_stack("leave called on non-Linux stack");
	check(f == &world.xnu_state && s == &world.linux_state, "leave state order");
	check(cookie == ++leave_count, "leave cookie");
	check(guest_parked && switch_count == leave_count,
	    "leave reached only after guest stack becomes inaccessible");
	return leave_count == reject_leave ? -1 : 0;
}
long xnu_hook_x86(unsigned long call, unsigned long a1, unsigned long a2)
{
	check_host_stack("host hook called on non-Linux stack");
	check(call == 101 && a1 == 202 && a2 == 303, "upcall arguments");
	check(guest_parked, "guest-only stack is inaccessible to host hook");
	check(xnu_upcall_ret != 0, "guest return address captured before CR3");
	++hook_count;
	return abort_run;
}
static void foreign_body(unsigned long arg)
{
	volatile unsigned long guard = 0xabc123;
	uintptr_t sp = (uintptr_t)&guard;
	check(sp >= (uintptr_t)guest && sp < (uintptr_t)(guest + guest_size), "guest stack");
	check(arg == 404, "downcall argument");
	for (unsigned n = 0; n < 2; ++n) {
		test_upcall(101, 202, 303, 0, (n + 2U) * 0x1000UL);
		check(guard == 0xabc123, "guest frame survives upcall");
		++returned;
	}
}
int main(void)
{
	pthread_attr_t attr;
	void *base;
	size_t bytes;
	if (pthread_getattr_np(pthread_self(), &attr) ||
	    pthread_attr_getstack(&attr, &base, &bytes) || pthread_attr_destroy(&attr)) {
		fputs("could not determine Linux thread stack\n", stderr);
		return 2;
	}
	host_lo = (uintptr_t)base;
	host_hi = host_lo + bytes;
	guest = mmap(NULL, guest_size, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (guest == MAP_FAILED) { perror("mmap guest stack"); return 2; }
	/* CPUID's real APIC ID can change on an unpinned test process. */
	for (unsigned i = 0; i < 256; ++i) xnu_worlds_x86[i] = &world;
	for (abort_run = 0; abort_run < 2; ++abort_run) {
		memset(&world, 0, sizeof world);
		enter_attempts = enter_count = leave_count = hook_count = returned = switch_count = 0;
		xnu_upcall_ret = 0;
		guest_access(1);
		world.xnu_rsp = (uintptr_t)(guest + guest_size);
		world.xnu_state.cr3 = 0x1000;
		long status = xnu_world_call_x86(&world, (unsigned long)foreign_body, 404);
		check(status == (long)abort_run, "downcall result");
		check(hook_count == (abort_run ? 1U : 2U), "number of host hooks");
		check(returned == (abort_run ? 0U : 2U), "guest resumed only on success");
		check(leave_count == enter_count && enter_count == returned + 1U, "balanced worlds");
		check(switch_count == leave_count && guest_parked,
		    "every host interval excludes the guest-private stack");
	}
	/* A proven-invalid descriptor reload or FPU state must stop on the
	 * host stack, without entering FKI leave for a world that never loaded.
	 * Test both the initial transition and a re-entry after a real upcall. */
	abort_run = 0;
	for (reject_attempt = 1; reject_attempt <= 2; reject_attempt++) {
		memset(&world, 0, sizeof world);
		enter_attempts = enter_count = leave_count = hook_count = returned = switch_count = 0;
		xnu_upcall_ret = 0;
		guest_access(1);
		world.xnu_rsp = (uintptr_t)(guest + guest_size);
		world.xnu_state.cr3 = 0x1000;
		long status = xnu_world_call_x86(&world, (unsigned long)foreign_body, 404);
		check(status == 1, "rejected preparation aborts the world");
		check(enter_attempts == reject_attempt, "no further enter after rejection");
		check(enter_count == reject_attempt - 1 && leave_count == enter_count,
		    "no leave for a rejected entry; previously loaded world balanced");
		check(hook_count == enter_count && !returned,
		    "no guest continuation after rejected preparation");
		check(switch_count == leave_count, "no false host CR3 switch");
		check(guest_parked == (reject_attempt == 2), "parked guest stack not reopened");
	}
	/* If captured guest state is invalid, host restore still completes,
	 * but neither a host hook nor a successful terminal return is allowed.
	 * Check refusal during an upcall and during the final normal return. */
	reject_attempt = 0;
	for (reject_leave = 1; reject_leave <= 3; reject_leave += 2) {
		memset(&world, 0, sizeof world);
		enter_attempts = enter_count = leave_count = hook_count = returned = switch_count = 0;
		xnu_upcall_ret = 0;
		guest_access(1);
		world.xnu_rsp = (uintptr_t)(guest + guest_size);
		world.xnu_state.cr3 = 0x1000;
		long status = xnu_world_call_x86(&world, (unsigned long)foreign_body, 404);
		check(status == 1, "invalid captured guest state aborts the world");
		check(enter_attempts == reject_leave && enter_count == leave_count,
		    "invalid-state leave restores host once, no guest re-entry");
		check(hook_count == reject_leave - 1 && returned == hook_count,
		    "invalid-state upcall cannot reach host hook or guest continuation");
		check(switch_count == leave_count && guest_parked,
		    "invalid-state leave still excludes guest stack in host");
	}
	munmap(guest, guest_size);
	if (errors) return 1;
	puts("PASS: guest stack exclusion, live CR3, normal/abort, rejected initial/re-entry and invalid capture (mocked FKI)");
	return 0;
}
