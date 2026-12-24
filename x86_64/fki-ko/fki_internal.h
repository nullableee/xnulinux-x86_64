/* SPDX-License-Identifier: GPL-2.0-only */
/* Shared between FKI-X86's own files (not part of fki.h). */
#ifndef FKI_X86_INTERNAL_H
#define FKI_X86_INTERNAL_H
/* Run fn(arg) where Linux may use its own stack, IRQs and preemption. */
void fki_linux_runs_ext(void (*fn)(void *), void *arg);
int fki_hostcall_init(void);
void fki_hostcall_exit(void);
typedef void *(*xnu_hook_translate_fn)(unsigned long va);
int xnu_hook_set_translate(xnu_hook_translate_fn fn);
#include "../include/kernel_tables_snapshot.h"
/* Linux-only descriptor registration/capture. */
unsigned long fki_x86_enter_prep(struct fki_x86_state *foreign, struct fki_x86_state *saved);
int fki_x86_leave_finish(unsigned long cookie, struct fki_x86_state *saved, struct fki_x86_state *foreign);
const void *fki_desc_private_page(void);
void fki_desc_private_reset(void);
const struct fki_x86_state *fki_desc_last_guest(void);
int fki_desc_check_guest(struct fki_x86_state *state);
int fki_desc_buffers_private(const void *host, unsigned long host_size,
    const void *guest, unsigned long guest_size);
#endif
