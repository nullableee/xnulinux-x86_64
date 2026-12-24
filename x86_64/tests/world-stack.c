/* SPDX-License-Identifier: APSL-2.0 */
/* Unprivileged test of the actual assembly's two stacks. Mock only FKI and
 * the hook handler. Skip the trampoline's CR3 write by calling the upcall
 * after that instruction: this does NOT validate CPU state, IRQs, or XNU. */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../xnu-ko/world_x86.h"

volatile unsigned long fki_x86_phase, fki_x86_phase_arg, xnu_site3_hook_pre;
unsigned long xnu_host_cr3_x86, xnu_doublemap_pdpt_pa_x86, xnu_upcall_ret;
struct xnu_world_x86 *xnu_worlds_x86[256];
static struct xnu_world_x86 world;
static _Alignas(16) char guest[65536];
static uintptr_t host_lo, host_hi;
static unsigned enter_count, leave_count, hook_count, returned, abort_run, errors;

/* Internal gate continuation uses r8 (fifth SysV argument) for CR3. */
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
unsigned long fki_x86_enter(const struct fki_x86_state *f, struct fki_x86_state *s)
{
	check_host_stack("enter called on non-Linux stack");
	check(f == &world.xnu_state && s == &world.linux_state, "enter state order");
	if (enter_count)
		check(f->cr3 == 0x1000UL * (enter_count + 1U),
		    "re-enter with most recently parked guest CR3");
	return ++enter_count;
}
void fki_x86_leave(unsigned long cookie, struct fki_x86_state *s,
    struct fki_x86_state *f)
{
	check_host_stack("leave called on non-Linux stack");
	check(f == &world.xnu_state && s == &world.linux_state, "leave state order");
	check(cookie == ++leave_count, "leave cookie");
}
long xnu_hook_x86(unsigned long call, unsigned long a1, unsigned long a2)
{
	check_host_stack("host hook called on non-Linux stack");
	check(call == 101 && a1 == 202 && a2 == 303, "upcall arguments");
	++hook_count;
	return abort_run;
}
static void foreign_body(unsigned long arg)
{
	volatile unsigned long guard = 0xabc123;
	uintptr_t sp = (uintptr_t)&guard;
	check(sp >= (uintptr_t)guest && sp < (uintptr_t)(guest + sizeof guest), "guest stack");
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
	/* CPUID's real APIC ID can change on an unpinned test process. */
	for (unsigned i = 0; i < 256; ++i) xnu_worlds_x86[i] = &world;
	for (abort_run = 0; abort_run < 2; ++abort_run) {
		memset(&world, 0, sizeof world);
		enter_count = leave_count = hook_count = returned = 0;
		world.xnu_rsp = (uintptr_t)(guest + sizeof guest);
		world.xnu_state.cr3 = 0x1000;
		long status = xnu_world_call_x86(&world, (unsigned long)foreign_body, 404);
		check(status == (long)abort_run, "downcall result");
		check(hook_count == (abort_run ? 1U : 2U), "number of host hooks");
		check(returned == (abort_run ? 0U : 2U), "guest resumed only on success");
		check(leave_count == enter_count && enter_count == returned + 1U, "balanced worlds");
	}
	if (errors) return 1;
	puts("PASS: host stack on initial, resumed and aborted world calls (mocked FKI)");
	return 0;
}
