/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FKI_DISK_BOUNCE_H
#define FKI_DISK_BOUNCE_H

#include "fki_rng_bounce.h"
#include "fki_smoke_storage_transport.h"
#include "fki_smoke_fat_diag.h"
#ifdef __KERNEL__
#include <linux/string.h>
#else
#include <string.h>
#endif

/* One explicitly opted-in, deterministic fixture; not a host block device
 * or a guest-selected path. Its exact bytes are verified before entry. */
#define FKI_SMOKE_DISK_NAME "xnulinux-smoke-ramdisk.bin"
#define FKI_SMOKE_DISK_BYTES 65536u
static inline unsigned char fki_smoke_disk_byte(unsigned int offset)
{
	return (unsigned char)((offset * 37u + (offset >> 9) * 11u + 0x5au) & 0xffu);
}

/* Only one immutable generated medium may be registered at a time.
 * Separate flags distinguish the two 64KiB fixtures, 4MiB non-executable
 * transport, and 16MiB nonbootable FAT diagnostic. No FAT alternate root. */
static inline int
fki_fat_diagnostic(const struct xnu_kernel_tables_snapshot *l)
{
	return l->smoke_fat_diag || l->smoke_macho_diag;
}

static inline int
fki_disk_policy_valid(const struct xnu_kernel_tables_snapshot *l)
{
	return l && l->smoke_ramdisk <= 1 && l->smoke_exec_ramdisk <= 1 &&
	    l->smoke_storage_transport <= 1 && l->smoke_fat_diag <= 1 &&
	    l->smoke_macho_diag <= 1 &&
	    l->smoke_ramdisk + l->smoke_exec_ramdisk + l->smoke_storage_transport +
	    l->smoke_fat_diag + l->smoke_macho_diag <= 1 &&
	    (!fki_fat_diagnostic(l) || !l->desc.smoke_root);
}

/* Derived solely from validated, immutable host policy, never guest bytes. */
static inline unsigned int
fki_disk_fixture_bytes(const struct xnu_kernel_tables_snapshot *l)
{
	if (!fki_disk_policy_valid(l))
		return 0;
	if (fki_fat_diagnostic(l))
		return FKI_SMOKE_FAT_DIAG_BYTES;
	if (l->smoke_storage_transport)
		return FKI_SMOKE_STORAGE_TRANSPORT_BYTES;
	return (l->smoke_ramdisk || l->smoke_exec_ramdisk) ? FKI_SMOKE_DISK_BYTES : 0;
}

static inline int fki_smoke_disk_pattern(const unsigned char *disk,
    unsigned long bytes)
{
	unsigned int i;
	if (!disk || bytes != FKI_SMOKE_DISK_BYTES)
		return 0;
	for (i = 0; i < FKI_SMOKE_DISK_BYTES; ++i)
		if (disk[i] != fki_smoke_disk_byte(i))
			return 0;
	return 1;
}

/* The protocol is explicitly little-endian, including a signed 64-bit
 * two's-complement status. Never expose a host pointer or file handle. */
static inline void fki_disk_store_le64(unsigned char *dst, uint64_t value)
{
	unsigned int i;
	for (i = 0; i < 8; ++i)
		dst[i] = (unsigned char)(value >> (i * 8));
}

_Static_assert(LINUX64_RAMDISK_SIZE_BYTES == 8u, "disk size reply");
_Static_assert(LINUX64_RAMDISK_STATUS_BYTES == 8u, "disk status reply");
_Static_assert(LINUX64_RAMDISK_DATA_OFFSET == LINUX64_REPLY_HEADER_SIZE +
    LINUX64_RAMDISK_STATUS_BYTES, "disk payload offset");
_Static_assert(LINUX64_RAMDISK_DATA_OFFSET + LINUX64_RAMDISK_MAX_READ <=
    LINUX64_REPLY_PAGE_SIZE, "disk reply fits page");

/* A non-NULL disk is only the immutable host-owned exact-size backing from
 * the private FKI registration. Registration has positively verified that
 * every backing page is absent from both guest RAM and explicit bridges.
 * The guest is parked, not concurrently accessing the mailbox. Real guests
 * must have reached the descriptor-ready stage; the only early exception
 * is the exact verified original synthetic alternate-root fixture; the
 * storage transport and FAT diagnostic media are READY-only. */
static inline int
fki_disk_bounce(const struct xnu_kernel_tables_snapshot *l,
    const struct fki_x86_state *capture, uint64_t tables_root,
    unsigned int stage, unsigned long call, unsigned long a1, unsigned long a2,
    const unsigned char *disk)
{
	unsigned char *page;
	uint64_t payload, status = 0;
	unsigned int bytes = fki_disk_fixture_bytes(l);
	int err;

	if (!fki_disk_policy_valid(l) || !capture ||
	    !!bytes != !!disk ||
	    (stage != XNU_DESC_STAGE_READY &&
	    (l->smoke_storage_transport || fki_fat_diagnostic(l) ||
	    stage != XNU_DESC_STAGE_BOOT || !l->desc.smoke_root ||
	    l->desc.smoke_root >= l->desc.image_size ||
	    l->desc.smoke_root > ~(uint64_t)0 - l->kc_pa ||
	    capture->cr3 != l->kc_pa + l->desc.smoke_root)))
		return -EINVAL;
	if (call == LINUX64_CALL_RAMDISK_SIZE) {
		if (a1 != LINUX64_RAMDISK_SIZE_BYTES || a2)
			return -EINVAL;
		payload = LINUX64_RAMDISK_SIZE_BYTES;
	} else if (call == LINUX64_CALL_RAMDISK_RW) {
		if (!a2 || a2 > LINUX64_RAMDISK_MAX_READ)
			return -EINVAL;
		payload = LINUX64_RAMDISK_STATUS_BYTES + a2;
	} else {
		return -EINVAL;
	}

	/* No guest address argument is ever dereferenced. In particular a
	 * legacy RW-request pointer is only an invalid byte offset, never an
	 * address. Must validate the fixed page before any mailbox access. */
	err = fki_reply_slot(l, capture, tables_root, stage, &page);
	if (err)
		return err;
	if (call == LINUX64_CALL_RAMDISK_SIZE) {
		fki_disk_store_le64(page + LINUX64_REPLY_HEADER_SIZE,
		    bytes);
	} else {
		/* Byte offset/length arithmetic is subtract-first and bounded;
		 * invalid media/range are ordinary replies, not host reads. */
		if (!disk)
			status = 0ULL - LINUX64_RAMDISK_ENXIO;
		else if (a1 > bytes || a2 > bytes - a1)
			status = 0ULL - LINUX64_RAMDISK_EINVAL;
		if (status)
			memset(page + LINUX64_RAMDISK_DATA_OFFSET, 0, a2);
		else
			memcpy(page + LINUX64_RAMDISK_DATA_OFFSET, disk + a1, a2);
		fki_disk_store_le64(page + LINUX64_REPLY_HEADER_SIZE, status);
	}
	/* A completed token includes the exact payload byte count. Both
	 * successful reads and valid disk errors publish exactly one token. */
	__atomic_store_n((uint64_t *)page, ((uint64_t)call << 32) | payload,
	    __ATOMIC_RELEASE);
	return 0;
}
#endif
