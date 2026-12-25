/* SPDX-License-Identifier: APSL-2.0 */
/* Host-only tests; the exact original generated fixture arrives via stdin.
 * No disk paths, mounts, device operations, or executable payload. */
#include "fat16-readonly-parser.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SECTOR XNU_FAT16_SECTOR_BYTES
#define SECTORS 32768u
#define SIZE (SECTOR * SECTORS)
#define FAT1 SECTOR
#define FAT2 (65u * SECTOR)
#define ROOT (129u * SECTOR)
#define ENTRY (ROOT + 32u)
#define DATA (161u * SECTOR)

static const uint8_t target[11] = {'S','E','N','T','I','N','E','L','T','X','T'};
static const uint8_t missing[11] = {'A','B','S','E','N','T',' ',' ','T','X','T'};
static const uint8_t invalid_name[11] = {'A','/','B',' ',' ',' ',' ',' ','T','X','T'};
static const uint8_t sentinel[] = "XNULinux FAT16 fixture: read-only text sentinel.\n";

struct medium {
    uint8_t *bytes;
    uint32_t reads, fail_lba;
};

static int read_sector(void *context, uint32_t lba, uint8_t *out)
{
    struct medium *m = context;
    assert(lba < SECTORS && ++m->reads <= XNU_FAT16_MAX_READS);
    if (lba == m->fail_lba) return -1;
    memcpy(out, m->bytes + lba*SECTOR, SECTOR);
    return 0;
}

static struct medium m;
static struct xnu_fat16_reader reader;
static uint8_t result[XNU_FAT16_MAX_FILE_BYTES+2];

static void fill_result(void)
{
    memset(result, 0xa5, sizeof(result));
    m.reads = 0;
}

static void check_failure(const uint8_t *name, size_t cap, enum xnu_fat16_result expected)
{
    size_t actual = 99999;
    fill_result();
    assert(xnu_fat16_read_short(&reader, name, result+1, cap, &actual) == expected);
    assert(actual == 0 && result[0] == 0xa5 && result[sizeof(result)-1] == 0xa5);
    for (size_t i = 1; i < sizeof(result)-1; ++i)
        assert(result[i] == 0xa5);
}

static void corrupt_byte(size_t off, uint8_t val, enum xnu_fat16_result expected)
{
    uint8_t old = m.bytes[off];
    assert(old != val);
    m.bytes[off] = val;
    check_failure(target, sizeof(result)-2, expected);
    m.bytes[off] = old;
}

static void set16(size_t off, uint16_t val)
{
    m.bytes[off] = (uint8_t)val;
    m.bytes[off+1] = (uint8_t)(val >> 8);
}

static void set32(size_t off, uint32_t val)
{
    set16(off, (uint16_t)val);
    set16(off+2, (uint16_t)(val >> 16));
}

static void fat16(unsigned cluster, uint16_t val)
{
    set16(FAT1 + 2*cluster, val);
    set16(FAT2 + 2*cluster, val);
}

int main(void)
{
    m.bytes = malloc(SIZE);
    assert(m.bytes && fread(m.bytes, 1, SIZE, stdin) == SIZE && fgetc(stdin) == EOF);
    m.fail_lba = UINT32_MAX;
    reader = (struct xnu_fat16_reader){&m, read_sector, SECTORS};
    size_t actual = 0;
    fill_result();
    assert(xnu_fat16_read_short(&reader, target, result+1, sizeof(sentinel)-1, &actual) == XNU_FAT16_OK);
    assert(actual == sizeof(sentinel)-1 && !memcmp(result+1,sentinel,actual));
    assert(result[0] == 0xa5 && result[1+actual] == 0xa5);
    assert(m.reads <= XNU_FAT16_MAX_READS);
    struct xnu_fat16_metadata meta;
    m.fail_lba = 161; /* inspecting metadata must not read file contents */
    m.reads = 0;
    assert(xnu_fat16_inspect(&reader, &meta) == XNU_FAT16_OK);
    assert(!memcmp(meta.name,target,11) && meta.attributes == 0x21 &&
           meta.first_cluster == 2 && meta.size == sizeof(sentinel)-1 &&
           meta.sectors_per_cluster == 2 && meta.data_lba == 161 &&
           meta.sector_count == SECTORS && meta.cluster_count == 16303);
    m.fail_lba = UINT32_MAX;
    /* The metadata name derives from actual bytes, not a constant. */
    memcpy(m.bytes+ENTRY, missing, 11);
    m.reads = 0;
    assert(xnu_fat16_inspect(&reader,&meta) == XNU_FAT16_OK &&
           !memcmp(meta.name,missing,11));
    check_failure(target, sizeof(result)-2, XNU_FAT16_NOT_FOUND);
    memcpy(m.bytes+ENTRY, target, 11);
    puts("PASS: generated original read-only FAT16 sentinel, bounded reads and actual metadata");

    check_failure(missing, sizeof(result)-2, XNU_FAT16_NOT_FOUND);
    check_failure(invalid_name, sizeof(result)-2, XNU_FAT16_INVALID);
    check_failure(target, sizeof(sentinel)-2, XNU_FAT16_NO_SPACE);
    reader.sectors = SECTORS+1;
    check_failure(target, sizeof(result)-2, XNU_FAT16_INVALID);
    assert(m.reads == 0);
    reader.sectors = SECTORS-1;
    check_failure(target, sizeof(result)-2, XNU_FAT16_INVALID);
    reader.sectors = SECTORS;

    /* BPB, boot signature, boot-code area, multiple geometry bounds. */
    corrupt_byte(510, 0, XNU_FAT16_INVALID);
    corrupt_byte(62, 0x90, XNU_FAT16_INVALID);
    corrupt_byte(12, 1, XNU_FAT16_INVALID);
    corrupt_byte(13, 3, XNU_FAT16_INVALID);
    corrupt_byte(14, 0, XNU_FAT16_INVALID);
    corrupt_byte(16, 1, XNU_FAT16_INVALID);
    corrupt_byte(18, 0, XNU_FAT16_INVALID);
    corrupt_byte(20, 0xff, XNU_FAT16_INVALID);
    corrupt_byte(22, 1, XNU_FAT16_INVALID);
    corrupt_byte(28, 1, XNU_FAT16_INVALID);
    corrupt_byte(32, 1, XNU_FAT16_INVALID);
    corrupt_byte(54, 'X', XNU_FAT16_INVALID);

    /* FAT mirror, clean/media entries, root directory and file bounds. */
    corrupt_byte(FAT2, 0, XNU_FAT16_INVALID);
    corrupt_byte(FAT2+4, 0, XNU_FAT16_INVALID);
    fat16(0, 0xfff0);
    check_failure(target, sizeof(result)-2, XNU_FAT16_INVALID);
    fat16(0, 0xfff8);
    fat16(1, 0x7fff);
    check_failure(target, sizeof(result)-2, XNU_FAT16_INVALID);
    fat16(1, 0xffff);
    corrupt_byte(ENTRY, 0xe5, XNU_FAT16_INVALID);
    corrupt_byte(ENTRY+11, 0x20, XNU_FAT16_INVALID);
    corrupt_byte(ENTRY+11, 0x0f, XNU_FAT16_INVALID);
    corrupt_byte(ENTRY+11, 0x11, XNU_FAT16_INVALID);
    corrupt_byte(ENTRY+20, 1, XNU_FAT16_INVALID);
    corrupt_byte(ENTRY+26, 1, XNU_FAT16_INVALID);
    corrupt_byte(ENTRY+27, 0xff, XNU_FAT16_INVALID);
    set32(ENTRY+28, 0xffffffffu);
    check_failure(target, sizeof(result)-2, XNU_FAT16_NO_SPACE);
    set32(ENTRY+28, 0);
    check_failure(target, sizeof(result)-2, XNU_FAT16_INVALID);
    set32(ENTRY+28, sizeof(sentinel)-1);
    memcpy(m.bytes+ENTRY+32, m.bytes+ENTRY, 32);
    check_failure(target, sizeof(result)-2, XNU_FAT16_INVALID);
    /* A second distinct file also invalidates the one-file profile. */
    memcpy(m.bytes+ENTRY+32, missing, 11);
    check_failure(target, sizeof(result)-2, XNU_FAT16_INVALID);
    memset(&meta, 0xa5, sizeof(meta));
    m.reads = 0;
    assert(xnu_fat16_inspect(&reader, &meta) == XNU_FAT16_INVALID);
    for (unsigned i = 0; i < sizeof(meta.name); ++i) assert(!meta.name[i]);
    assert(!meta.attributes && !meta.first_cluster && !meta.size &&
           !meta.sectors_per_cluster && !meta.data_lba &&
           !meta.sector_count && !meta.cluster_count);
    memset(m.bytes+ENTRY+32, 0, 32);
    corrupt_byte(DATA-1, 0x01, XNU_FAT16_INVALID);

    /* All invalid continuation classes fail, including a one-cluster
     * allocated chain that unexpectedly continues or loops back. */
    const uint16_t bad_next[] = {0, 1, 2, 3, 0x8000, 0xfff0, 0xfff7};
    for (size_t i = 0; i < sizeof(bad_next)/sizeof(bad_next[0]); ++i) {
        fat16(2, bad_next[i]);
        check_failure(target, sizeof(result)-2, XNU_FAT16_INVALID);
    }
    fat16(2, 0xffff);
    m.fail_lba = 0;
    check_failure(target, sizeof(result)-2, XNU_FAT16_IO);
    m.fail_lba = 65;
    check_failure(target, sizeof(result)-2, XNU_FAT16_IO);
    m.fail_lba = 161;
    check_failure(target, sizeof(result)-2, XNU_FAT16_IO);
    m.fail_lba = UINT32_MAX;
    puts("PASS: malformed BPB, boot-code, mirror, chain, name, bounds and callback rejection");

    /* Mutate only this private in-memory test fixture to model an original
     * two-cluster file; no updated bytes are persisted or authenticated. */
    const unsigned size = 1337;
    set32(ENTRY+28, size);
    check_failure(target, sizeof(result)-2, XNU_FAT16_INVALID); /* early EOC */
    fat16(2, 3);
    fat16(3, 2);
    check_failure(target, sizeof(result)-2, XNU_FAT16_INVALID); /* cycle */
    fat16(3, 4);
    check_failure(target, sizeof(result)-2, XNU_FAT16_INVALID); /* extra cluster */
    fat16(3, 0xffff);
    m.reads = 0;
    assert(xnu_fat16_inspect(&reader, &meta) == XNU_FAT16_OK);
    assert(meta.size == size && meta.first_cluster == 2);
    for (unsigned i = 0; i < size; ++i) m.bytes[DATA+i] = (uint8_t)(i*17u+9u);
    fill_result();
    assert(xnu_fat16_read_short(&reader,target,result+1,size,&actual) == XNU_FAT16_OK);
    assert(actual == size && !memcmp(result+1,m.bytes+DATA,size));
    assert(result[0] == 0xa5 && result[1+size] == 0xa5);
    m.fail_lba = 162;
    fill_result();
    assert(xnu_fat16_read_short(&reader,target,result+1,size,&actual) == XNU_FAT16_IO);
    assert(actual == 0 && result[0] == 0xa5);
    for (size_t i = 1; i <= SECTOR; ++i) assert(result[i] == 0);
    for (size_t i = SECTOR+1; i < sizeof(result); ++i) assert(result[i] == 0xa5);
    puts("PASS: multi-cluster bounded content, exact EOF, surplus/cycle rejection and failed-I/O rollback");
    free(m.bytes);
    return 0;
}
