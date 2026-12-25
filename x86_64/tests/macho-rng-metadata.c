/* SPDX-License-Identifier: MIT */
/* Test the existing semantic validator using original data-only metadata.
 * File-backed page declaration, exact file offsets and initial permissions.
 * This is not a hardware NX/ownership proof. No copy, execution or mappings.
 * Compile with scripts/test-macho-rng-metadata.sh. */
#include "../xnu-ko/macho_x86.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

enum { PAGE = 4096, FILE_BYTES = 3 * PAGE };
#define DATA_VA 0xffffff8000200000ULL
#define MAIL_VA (DATA_VA + PAGE)
#define MAIL_OFFSET (2 * PAGE)

static unsigned int allocation_calls, free_calls, checks;

int fki_region_alloc(unsigned long size, struct fki_region *r)
{
    (void)size;
    (void)r;
    allocation_calls++;
    return -ENOSYS;
}
void fki_region_free(struct fki_region *r)
{
    (void)r;
    free_calls++;
}

struct fixture {
    _Alignas(8) unsigned char b[FILE_BYTES];
};
struct metadata {
    struct seg64 *seg;
    struct sect64 *mail;
};

static struct metadata reset(struct fixture *f)
{
    struct mh64 *mh;
    struct seg64 *seg;
    struct sect64 *sec;
    struct metadata metadata;

    memset(f, 0, sizeof(*f));
    mh = (void *)f->b;
    mh->magic = MH_MAGIC_64;
    mh->cputype = CPU_TYPE_X86_64;
    mh->filetype = MH_EXECUTE;
    mh->ncmds = 1;
    mh->sizeofcmds = sizeof(*seg) + 3 * sizeof(*sec);
    seg = (void *)(mh + 1);
    seg->cmd = LC_SEGMENT_64;
    seg->cmdsize = mh->sizeofcmds;
    strcpy(seg->segname, "__DATA");
    seg->vmaddr = DATA_VA;
    seg->vmsize = 3 * PAGE;
    seg->fileoff = PAGE;
    seg->filesize = 2 * PAGE;
    seg->maxprot = seg->initprot = 3;
    seg->nsects = 3;
    sec = (void *)(seg + 1);
    for (unsigned int i = 0; i < 3; i++) {
        strcpy(sec[i].segname, "__DATA");
        sec[i].addr = DATA_VA + i * PAGE;
        sec[i].size = PAGE;
        sec[i].align = 12;
    }
    strcpy(sec[0].sectname, "__preceding");
    sec[0].offset = PAGE;
    strcpy(sec[1].sectname, "__linux64rng");
    sec[1].offset = MAIL_OFFSET;
    /* The two file-backed pages sit exactly at the parent's extent; the
     * independent following page is zero-fill, with no file bytes. */
    strcpy(sec[2].sectname, "__following");
    sec[2].flags = 1;

    metadata.seg = seg;
    metadata.mail = &sec[1];
    return metadata;
}

static void check(const struct fixture *f, u64_t va, int expected,
    const char *description)
{
    struct fixture original;
    struct xnu_image_x86 image = {0};
    int actual;

    memcpy(&original, f, sizeof(original));
    /* Every mutated command table remains structurally in-bounds; semantic
     * acceptance/rejection must come from the dedicated span verifier. */
    assert(!macho_x86_load(&image, f->b, sizeof(f->b), ~0UL));
    actual = !!macho_x86_rng_span(&image, va);
    if (actual != expected)
        fprintf(stderr, "%s: expected %d, got %d\n",
            description, expected, actual);
    assert(actual == expected);
    assert(!allocation_calls && !free_calls);
    assert(!image.region.va && !image.slide);
    assert(!memcmp(&original, f, sizeof(original)));
    checks++;
}

int main(void)
{
    struct fixture f = {0};
    struct metadata m = reset(&f);

    /* Valid file-backed declaration ending exactly at both segment and
     * file end. Adjacent sections touching boundaries do not overlap it. */
    assert(m.mail->offset + m.mail->size == FILE_BYTES);
    assert(m.seg->fileoff + m.seg->filesize == FILE_BYTES);
    check(&f, MAIL_VA, 1, "exact file end");
    check(&f, DATA_VA, 0, "neighbor before");
    check(&f, MAIL_VA + PAGE, 0, "neighbor after");
    check(&f, MAIL_VA + 1, 0, "unaligned query");
    check(&f, ~0ULL - (PAGE - 1), 0, "wrapping page end");

    m = reset(&f);
    m.mail->flags = 0x10000000; /* S_ATTR_NO_DEAD_STRIP */
    check(&f, MAIL_VA, 1, "ordinary data with no-dead-strip");

    /* Wrong byte ranges even if the command table and whole segment fit. */
    m = reset(&f);
    m.seg->filesize--;
    check(&f, MAIL_VA, 0, "one byte absent from file extent");
    m = reset(&f);
    m.mail->offset--;
    check(&f, MAIL_VA, 0, "section offset one byte before page");
    m = reset(&f);
    m.mail->offset++;
    check(&f, MAIL_VA, 0, "section offset one byte past page");
    m = reset(&f);
    m.mail->offset = PAGE;
    check(&f, MAIL_VA, 0, "offset aliases preceding file page");
    m = reset(&f);
    m.mail->offset = 0;
    check(&f, MAIL_VA, 0, "offset aliases file header");
    m = reset(&f);
    m.seg->fileoff = 0;
    check(&f, MAIL_VA, 0, "segment-relative offset inconsistent");

    /* A reply page must declare exactly writable, non-executable data. */
    const u32_t wrong_prot[] = {0, 1, 5, 7};
    for (unsigned int i = 0; i < sizeof(wrong_prot)/sizeof(wrong_prot[0]); i++) {
        m = reset(&f);
        m.seg->maxprot = m.seg->initprot = wrong_prot[i];
        check(&f, MAIL_VA, 0, "wrong initial segment protections");
    }
    const u32_t wrong_flags[] = {0x80000000U, 0x400U, 2U, 0x12U};
    for (unsigned int i = 0; i < sizeof(wrong_flags)/sizeof(wrong_flags[0]); i++) {
        m = reset(&f);
        m.mail->flags = wrong_flags[i];
        check(&f, MAIL_VA, 0, "non-regular-data section flags");
    }
    m = reset(&f);
    m.mail->size--;
    check(&f, MAIL_VA, 0, "short section");
    m = reset(&f);
    m.mail->size++;
    check(&f, MAIL_VA, 0, "oversized section");
    m = reset(&f);
    m.mail->addr++;
    check(&f, MAIL_VA, 0, "section not at requested page start");

    printf("PASS: %u file-backed synthetic reply-page metadata checks; no copy or allocation\n",
        checks);
    return 0;
}
