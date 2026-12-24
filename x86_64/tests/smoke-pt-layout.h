/* SPDX-License-Identifier: GPL-2.0-only */
/* Synthetic fixture view of the existing build_init_pt() layout.
 * The native fixture checks these constants against the loader and
 * boot_args definitions. No real loader mappings are added for tests. */
#ifndef XNU_SMOKE_PT_LAYOUT_H
#define XNU_SMOKE_PT_LAYOUT_H

#define SMOKE_PT_PAGE_SIZE       4096
#define SMOKE_PT_ENTRIES         512
#define SMOKE_PT_KERNEL_SLOT     511
#define SMOKE_PT_PDPT_ID         1
#define SMOKE_PT_PDPT_K          3
#define SMOKE_PT_HOST_PDPT_FIRST 5
#define SMOKE_PT_HOST_PDPT_COUNT 8
#define SMOKE_BA_KADDR_OFFSET    1080
#define SMOKE_BA_HOST_MAP_OFFSET 1328
#define SMOKE_HOST_MAP_VA_OFFSET 8
#define SMOKE_HOST_MAP_MAX       128

#endif
