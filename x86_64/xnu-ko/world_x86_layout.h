/* SPDX-License-Identifier: APSL-2.0 */
#ifndef _XNU_WORLD_X86_LAYOUT_H
#define _XNU_WORLD_X86_LAYOUT_H
#include "../fki-ko/fki_x86_layout.h"
/* Offsets used by world_x86.S. Keep in sync with the struct below. */
#define XW_LINUX_RBX        0
#define XW_LINUX_RBP        8
#define XW_LINUX_R12       16
#define XW_LINUX_R13       24
#define XW_LINUX_R14       32
#define XW_LINUX_R15       40
#define XW_LINUX_RSP       48
#define XW_XNU_RBX         56
#define XW_XNU_RBP         64
#define XW_XNU_R12         72
#define XW_XNU_R13         80
#define XW_XNU_R14         88
#define XW_XNU_R15         96
#define XW_XNU_RSP        104
#define XW_LINUX_STATE    112
#define XW_XNU_STATE      (XW_LINUX_STATE + FS_SIZE)
#define XW_XNU_STACK_TOP  (XW_XNU_STATE + FS_SIZE)
#define XW_ENTRY_RIP      (XW_XNU_STACK_TOP + 8)
#define XW_ENTRY_ARG      (XW_ENTRY_RIP + 8)
#define XW_HOOK_COOKIE    (XW_ENTRY_ARG + 8)
#define XW_FAULT_RIP      (XW_HOOK_COOKIE + 8)
#define XW_RUNNING        (XW_FAULT_RIP + 8)
#define XW_HOOK_CALL      (XW_RUNNING + 8)
#define XW_HOOK_A1        (XW_HOOK_CALL + 8)
#define XW_HOOK_A2        (XW_HOOK_A1 + 8)
#define XW_RUN_RESULT     (XW_HOOK_A2 + 8)

#endif
