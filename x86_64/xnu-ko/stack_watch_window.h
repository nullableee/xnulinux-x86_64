/* SPDX-License-Identifier: APSL-2.0 */
/* A parked foreign RSP is data, never a host memory access authority. */
#ifndef XNU_STACK_WATCH_WINDOW_H
#define XNU_STACK_WATCH_WINDOW_H
#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stdbool.h>
#include <stdint.h>
#endif

#define XNU_STACK_WATCH_BACK 2048ULL
#define XNU_STACK_WATCH_WORDS 320U

struct xnu_stack_watch_window {
	uint64_t offset;             /* relative to owned host allocation */
	unsigned int words;         /* all complete 64-bit words */
};

static inline bool
xnu_stack_watch_range(uint64_t alloc_base, uint64_t alloc_bytes, uint64_t rsp,
    struct xnu_stack_watch_window *window)
{
	uint64_t offset, words;

	/* Reject wrapped, empty, unaligned ranges and untrusted guest pointers.
	 * In particular, never subtract alloc_base from an out-of-range RSP. */
	if (!window || !alloc_base || alloc_bytes < sizeof(uint64_t) ||
	    ((alloc_base | alloc_bytes | rsp) & (sizeof(uint64_t) - 1)) ||
	    alloc_bytes > ~(uint64_t)0 - alloc_base || rsp < alloc_base)
		return false;
	offset = rsp - alloc_base;
	if (offset >= alloc_bytes)
		return false;

	offset = offset > XNU_STACK_WATCH_BACK ?
	    offset - XNU_STACK_WATCH_BACK : 0;
	words = (alloc_bytes - offset) / sizeof(uint64_t);
	if (words > XNU_STACK_WATCH_WORDS)
		words = XNU_STACK_WATCH_WORDS;

	window->offset = offset;
	window->words = (unsigned int)words;
	return true;
}

#endif
