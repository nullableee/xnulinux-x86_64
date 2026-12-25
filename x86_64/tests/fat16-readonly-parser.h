/* SPDX-License-Identifier: APSL-2.0 */
#ifndef XNU_FAT16_READONLY_PARSER_H
#define XNU_FAT16_READONLY_PARSER_H

#include <stddef.h>
#include <stdint.h>

/* Original source-level diagnostic reader, not an XNU filesystem driver.
 * The caller must authenticate the immutable fixture before parsing. No
 * filesystem namespace, mount, permissions, device access or execution.
 * Supports only small clean unpartitioned FAT16 test volumes, 512-byte
 * sectors, two FAT copies, root-directory regular 8.3 read-only files.
 */
#define XNU_FAT16_SECTOR_BYTES 512u
#define XNU_FAT16_MAX_SECTORS 32768u
#define XNU_FAT16_MAX_FILE_BYTES 4096u
#define XNU_FAT16_MAX_READS 128u

struct xnu_fat16_reader {
    void *context;
    /* Read exactly one bounded sector into out. Nonzero is a failure. */
    int (*read_sector)(void *context, uint32_t lba,
                       uint8_t out[XNU_FAT16_SECTOR_BYTES]);
    uint32_t sectors;
};

enum xnu_fat16_result {
    XNU_FAT16_OK = 0,
    XNU_FAT16_INVALID,
    XNU_FAT16_IO,
    XNU_FAT16_NOT_FOUND,
    XNU_FAT16_NO_SPACE
};

/* name is an 11-byte uppercase, space-padded DOS short name, not a path.
 * On error *actual is set to zero; on I/O failure during file reads, any
 * bytes already copied by this function are cleared. Does not verify SHA
 * or authenticate origin; this is only an independent structural reader.
 */
/* Structurally inspect the sole read-only root file. Like read_short, this
 * does not authenticate the fixture. The caller must pin immutable bytes.
 * Metadata is published only on success, without reading file contents. */
struct xnu_fat16_metadata {
    uint8_t name[11];
    uint8_t attributes;
    uint16_t first_cluster;
    uint32_t size;
    uint32_t sectors_per_cluster;
    uint32_t data_lba;
    uint32_t sector_count;
    uint32_t cluster_count;
};

enum xnu_fat16_result
xnu_fat16_inspect(const struct xnu_fat16_reader *reader,
                   struct xnu_fat16_metadata *metadata);

enum xnu_fat16_result
xnu_fat16_read_short(const struct xnu_fat16_reader *reader,
                     const uint8_t name[11], uint8_t *out, size_t capacity,
                     size_t *actual);

#endif
