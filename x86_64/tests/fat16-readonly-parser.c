/* SPDX-License-Identifier: APSL-2.0 */
#include "fat16-readonly-parser.h"

struct volume {
    const struct xnu_fat16_reader *reader;
    uint32_t reads, spc, fatsz, fat1, fat2, root, root_sectors, data, clusters;
};

static uint16_t le16(const uint8_t *p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t le32(const uint8_t *p)
{
    return p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
        ((uint32_t)p[3] << 24);
}

static int equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        if (a[i] != b[i]) return 0;
    return 1;
}

static int zero(const uint8_t *a, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        if (a[i] != 0) return 0;
    return 1;
}

static int short_name_valid(const uint8_t *name)
{
    /* Deliberately narrow portable test profile, no aliases, long names,
     * path separators, Unicode, case conversion, or special DOS characters. */
    int pad = 0;
    if (name[0] == ' ') return 0;
    for (unsigned i = 0; i < 11; ++i) {
        uint8_t ch = name[i];
        if (i == 8) pad = 0;
        if (ch == ' ') { pad = 1; continue; }
        if (pad || !((ch >= 'A' && ch <= 'Z') ||
                     (ch >= '0' && ch <= '9') || ch == '_' || ch == '-'))
            return 0;
    }
    return 1;
}

static enum xnu_fat16_result
sector(struct volume *v, uint32_t lba, uint8_t *data)
{
    if (lba >= v->reader->sectors || v->reads >= XNU_FAT16_MAX_READS)
        return XNU_FAT16_INVALID;
    ++v->reads;
    return v->reader->read_sector(v->reader->context, lba, data) == 0 ?
        XNU_FAT16_OK : XNU_FAT16_IO;
}

static int cluster_valid(const struct volume *v, uint16_t cl)
{
    return cl >= 2 && (uint32_t)cl < v->clusters + 2u;
}

static enum xnu_fat16_result
read_geometry(struct volume *v)
{
    uint8_t b[XNU_FAT16_SECTOR_BYTES];
    enum xnu_fat16_result r = sector(v, 0, b);
    if (r != XNU_FAT16_OK) return r;
    /* This is a data-only superfloppy, not a partition parser. Require the
     * known FAT boot/BPB shape and an entirely empty boot-code area. */
    if (b[0] != 0xeb || b[2] != 0x90 || le16(b+510) != 0xaa55u ||
        le16(b+11) != XNU_FAT16_SECTOR_BYTES || b[16] != 2 ||
        b[21] != 0xf8 || b[38] != 0x29 || le32(b+28) || le32(b+32) ||
        !equal(b+54, (const uint8_t *)"FAT16   ", 8) ||
        !zero(b+62, 448))
        return XNU_FAT16_INVALID;
    uint32_t total = le16(b+19), root_entries = le16(b+17);
    v->spc = b[13];
    v->fat1 = le16(b+14);
    v->fatsz = le16(b+22);
    if (total != v->reader->sectors || v->spc == 0 || v->spc > 8 ||
        (v->spc & (v->spc - 1)) || v->fat1 == 0 || v->fat1 > 16 ||
        v->fatsz == 0 || v->fatsz > 128 ||
        root_entries == 0 || root_entries > 1024 || root_entries % 16)
        return XNU_FAT16_INVALID;
    /* Every add/multiply below has operands bounded above. In particular
     * metadata sizes are independent of any offsets supplied by the caller. */
    v->fat2 = v->fat1 + v->fatsz;
    v->root = v->fat2 + v->fatsz;
    v->root_sectors = root_entries / 16;
    v->data = v->root + v->root_sectors;
    if (v->data >= total) return XNU_FAT16_INVALID;
    v->clusters = (total - v->data) / v->spc;
    if (v->clusters < 4085 || v->clusters >= 65525 ||
        (v->clusters + 2) * 2 > v->fatsz * XNU_FAT16_SECTOR_BYTES)
        return XNU_FAT16_INVALID;
    return XNU_FAT16_OK;
}

/* Read a FAT16 entry from both copies; never follow inconsistent FATs.
 * Only entries used by this targeted read are compared, not the whole FAT. */
static enum xnu_fat16_result
fat_entry(struct volume *v, uint16_t cl, uint16_t *value)
{
    uint8_t b[XNU_FAT16_SECTOR_BYTES];
    uint32_t offset = (uint32_t)cl * 2;
    uint32_t s = offset / XNU_FAT16_SECTOR_BYTES, p = offset % XNU_FAT16_SECTOR_BYTES;
    if (s >= v->fatsz) return XNU_FAT16_INVALID;
    enum xnu_fat16_result r = sector(v, v->fat1 + s, b);
    if (r != XNU_FAT16_OK) return r;
    uint16_t first = le16(b+p);
    r = sector(v, v->fat2 + s, b);
    if (r != XNU_FAT16_OK) return r;
    if (le16(b+p) != first) return XNU_FAT16_INVALID;
    *value = first;
    return XNU_FAT16_OK;
}

static enum xnu_fat16_result
lookup_single(struct volume *v, struct xnu_fat16_metadata *metadata)
{
    uint8_t b[XNU_FAT16_SECTOR_BYTES];
    int end = 0, found = 0, labels = 0;
    for (uint32_t i = 0; i < v->root_sectors; ++i) {
        enum xnu_fat16_result r = sector(v, v->root+i, b);
        if (r != XNU_FAT16_OK) return r;
        for (unsigned j = 0; j < XNU_FAT16_SECTOR_BYTES; j += 32) {
            const uint8_t *e = b+j;
            if (e[0] == 0) end = 1;
            if (end) {
                /* The generated test profile has no stale directory data. */
                if (!zero(e, 32)) return XNU_FAT16_INVALID;
                continue;
            }
            uint8_t attr = e[11];
            uint16_t cl = le16(e+26);
            uint32_t sz = le32(e+28);
            if (e[0] == 0xe5 || le16(e+20) || !short_name_valid(e))
                return XNU_FAT16_INVALID;
            if (attr == 0x08) {
                if (++labels > 1 || cl || sz) return XNU_FAT16_INVALID;
                continue;
            }
            /* No LFN, subdirectories or deleted entries. Names are inert
             * short-name bytes, never host device names. Read-only regular
             * files only; FAT attributes are not POSIX execution permissions.
             * This diagnostic profile contains exactly one root file. */
            if (found || !(attr & 1) || (attr & 0xd8) ||
                !cluster_valid(v, cl) || !sz)
                return XNU_FAT16_INVALID;
            found = 1;
            for (unsigned k = 0; k < sizeof(metadata->name); ++k)
                metadata->name[k] = e[k];
            metadata->first_cluster = cl;
            metadata->attributes = attr;
            metadata->size = sz;
        }
    }
    return found ? XNU_FAT16_OK : XNU_FAT16_NOT_FOUND;
}

#define MAX_CHAIN (XNU_FAT16_MAX_FILE_BYTES / XNU_FAT16_SECTOR_BYTES)

/* Both public entry points share exactly this validation. No mount, device
 * manipulation, or authority decision occurs here. */
static enum xnu_fat16_result
prepare(struct volume *v, struct xnu_fat16_metadata *metadata,
        uint16_t chain[MAX_CHAIN], uint32_t *chain_count)
{
    if (!v->reader || !v->reader->read_sector || !v->reader->sectors ||
        v->reader->sectors > XNU_FAT16_MAX_SECTORS)
        return XNU_FAT16_INVALID;
    enum xnu_fat16_result r = read_geometry(v);
    if (r != XNU_FAT16_OK) return r;
    uint16_t next = 0;
    r = fat_entry(v, 0, &next);
    if (r != XNU_FAT16_OK) return r;
    if (next != 0xfff8) return XNU_FAT16_INVALID;
    r = fat_entry(v, 1, &next);
    if (r != XNU_FAT16_OK) return r;
    if (next != 0xffff) return XNU_FAT16_INVALID;
    r = lookup_single(v, metadata);
    if (r != XNU_FAT16_OK) return r;
    if (metadata->size > XNU_FAT16_MAX_FILE_BYTES) return XNU_FAT16_NO_SPACE;
    uint32_t per_cluster = v->spc * XNU_FAT16_SECTOR_BYTES;
    uint32_t count = (metadata->size + per_cluster - 1) / per_cluster;
    if (!count || count > MAX_CHAIN) return XNU_FAT16_INVALID;
    uint16_t cl = metadata->first_cluster;
    for (uint32_t i = 0; i < count; ++i) {
        if (!cluster_valid(v, cl)) return XNU_FAT16_INVALID;
        for (uint32_t j = 0; j < i; ++j)
            if (chain[j] == cl) return XNU_FAT16_INVALID;
        chain[i] = cl;
        r = fat_entry(v, cl, &next);
        if (r != XNU_FAT16_OK) return r;
        if (i+1 == count) {
            if (next < 0xfff8) return XNU_FAT16_INVALID;
        } else if (!cluster_valid(v, next)) {
            return XNU_FAT16_INVALID;
        }
        cl = next;
    }
    metadata->sectors_per_cluster = v->spc;
    metadata->data_lba = v->data;
    metadata->sector_count = v->reader->sectors;
    metadata->cluster_count = v->clusters;
    *chain_count = count;
    return XNU_FAT16_OK;
}

enum xnu_fat16_result
xnu_fat16_inspect(const struct xnu_fat16_reader *reader,
                  struct xnu_fat16_metadata *metadata)
{
    if (!metadata) return XNU_FAT16_INVALID;
    struct xnu_fat16_metadata local = {0};
    *metadata = local;
    struct volume v = {.reader = reader};
    uint16_t chain[MAX_CHAIN];
    uint32_t count = 0;
    enum xnu_fat16_result r = prepare(&v, &local, chain, &count);
    if (r == XNU_FAT16_OK) *metadata = local;
    return r;
}

enum xnu_fat16_result
xnu_fat16_read_short(const struct xnu_fat16_reader *reader,
                    const uint8_t name[11], uint8_t *out, size_t capacity,
                    size_t *actual)
{
    if (!actual) return XNU_FAT16_INVALID;
    *actual = 0;
    if (!name || !out || !short_name_valid(name)) return XNU_FAT16_INVALID;
    struct xnu_fat16_metadata metadata = {0};
    struct volume v = {.reader = reader};
    uint16_t chain[MAX_CHAIN];
    uint32_t count = 0;
    enum xnu_fat16_result r = prepare(&v, &metadata, chain, &count);
    if (r != XNU_FAT16_OK) return r;
    if (!equal(metadata.name, name, sizeof(metadata.name))) return XNU_FAT16_NOT_FOUND;
    uint32_t length = metadata.size;
    if (length > capacity) return XNU_FAT16_NO_SPACE;
    uint8_t b[XNU_FAT16_SECTOR_BYTES];
    size_t written = 0;
    for (uint32_t i = 0; i < count && written < length; ++i) {
        /* cluster_valid guarantees the complete cluster is in the volume. */
        uint32_t lba = v.data + ((uint32_t)chain[i] - 2) * v.spc;
        if (lba < v.data || lba >= reader->sectors ||
            v.spc > reader->sectors - lba) {
            r = XNU_FAT16_INVALID;
            goto failed;
        }
        for (uint32_t j = 0; j < v.spc && written < length; ++j) {
            r = sector(&v, lba+j, b);
            if (r != XNU_FAT16_OK) goto failed;
            size_t n = length - written;
            if (n > sizeof(b)) n = sizeof(b);
            for (size_t k = 0; k < n; ++k)
                out[written+k] = b[k];
            written += n;
        }
    }
    if (written != length) {
        r = XNU_FAT16_INVALID;
        goto failed;
    }
    *actual = written;
    return XNU_FAT16_OK;
failed:
    for (size_t i = 0; i < written; ++i) out[i] = 0;
    return r;
}
