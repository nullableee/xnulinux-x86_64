/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _FKI_X86_LAYOUT_H
#define _FKI_X86_LAYOUT_H
/* No C declarations: included by the real .S files and checked in fki.h. */
#define FS_CR3               0
#define FS_IDT_BASE          8
#define FS_GDT_BASE          16
#define FS_IDT_LIMIT         24
#define FS_GDT_LIMIT         32
#define FS_TR                40
#define FS_GS_BASE           48
#define FS_KERNEL_GS_BASE    56
#define FS_STAR              64
#define FS_LSTAR             72
#define FS_CSTAR             80
#define FS_SFMASK            88
#define FS_XSAVE_VA          96
#define FS_XSAVE_SIZE        104
#define FS_CS                112
#define FS_SS                120
#define FS_LDTR              128
#define FS_GDT_RW_BASE       136
#define FS_TSS_ACCESS        144
#define FS_CR0               152
#define FS_CR4               160
#define FS_XCR0              168
#define FS_FS_BASE           176
#define FS_DS                184
#define FS_ES                192
#define FS_FS_SEL            200
#define FS_GS_SEL            208
#define FS_SYSENTER_CS       216
#define FS_SYSENTER_ESP      224
#define FS_SYSENTER_EIP      232
#define FS_SIZE              240
#endif
