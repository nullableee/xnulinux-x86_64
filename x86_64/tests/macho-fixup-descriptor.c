/* SPDX-License-Identifier: MIT */
/* Test bounds of public LC_DYLD_CHAINED_FIXUPS load-command descriptors.
 * No payload parsing, fixup application, copy, executable image or VM. */
#include "../xnu-ko/macho_x86.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

#define FIXUP_CMD 0x80000034U
#define VM 0x100000ULL
enum { FILE_BYTES = 4096, MEMBER_OFF = 1024, METADATA_BYTES = 32 };

struct fixture {
    _Alignas(8) unsigned char b[FILE_BYTES];
};
struct test_descriptor {
    u32_t cmd, cmdsize, dataoff, datasize;
};
static unsigned int allocation_calls, free_calls, checks, failures;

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

static struct mh64 *header(struct fixture *f, unsigned int off, u32_t type)
{
    struct mh64 *h = (void *)(f->b + off);
    *h = (struct mh64){
        .magic = MH_MAGIC_64, .cputype = CPU_TYPE_X86_64, .filetype = type
    };
    return h;
}

static void *command(struct mh64 *h, u32_t type, u32_t size)
{
    struct lc *lc = (void *)((char *)(h + 1) + h->sizeofcmds);
    lc->cmd = type;
    lc->cmdsize = size;
    h->sizeofcmds += size;
    h->ncmds++;
    return lc;
}

static struct mh64 *outer(struct fixture *f, u32_t type)
{
    struct mh64 *h;
    struct seg64 *seg;

    memset(f, 0, sizeof(*f));
    h = header(f, 0, type);
    seg = command(h, LC_SEGMENT_64, sizeof(*seg));
    strcpy(seg->segname, "__DATA");
    seg->vmaddr = VM;
    seg->vmsize = FILE_BYTES;
    seg->filesize = FILE_BYTES;
    seg->maxprot = seg->initprot = 1;
    return h;
}

static struct mh64 *fileset(struct fixture *f, struct mh64 **member)
{
    struct mh64 *h = outer(f, MH_FILESET);
    struct fileset_entry_lc *entry = command(h, LC_FILESET_ENTRY, 56);
    entry->vmaddr = VM + MEMBER_OFF;
    entry->fileoff = MEMBER_OFF;
    entry->entry_id = sizeof(*entry);
    strcpy((char *)entry + entry->entry_id, "com.apple.kernel");
    *member = header(f, MEMBER_OFF, MH_EXECUTE);
    /* An empty symbol table descriptor suffices for the parser's structural
     * kernel-member selection. No symbols or code are used. */
    command(*member, LC_SYMTAB, sizeof(struct symtab_lc));
    return h;
}

static void descriptor(struct mh64 *h, u32_t cmdsize, u32_t dataoff,
    u32_t datasize)
{
    struct test_descriptor *d = command(h, FIXUP_CMD, cmdsize);
    if (cmdsize >= sizeof(*d)) {
        d->dataoff = dataoff;
        d->datasize = datasize;
    }
}

static void check(const struct fixture *f, int expected, const char *description)
{
    struct xnu_image_x86 image = {0};
    struct fixture original;
    int status;

    memcpy(&original, f, sizeof(original));
    status = macho_x86_load(&image, f->b, sizeof(f->b), ~0UL);
    if (status != expected) {
        fprintf(stderr, "%s: expected %d, got %d\n",
            description, expected, status);
        failures++;
    }
    assert(!allocation_calls && !free_calls);
    assert(!image.region.va && !image.slide);
    assert(!memcmp(f, &original, sizeof(original)));
    checks++;
}

int main(void)
{
    struct fixture f = {0};
    struct mh64 *h, *member;
    const u32_t off = FILE_BYTES - METADATA_BYTES;

    /* Descriptor-only tests: the purported payload bytes are all zero,
     * not validated or interpreted. */
    h = outer(&f, MH_EXECUTE);
    check(&f, 0, "standalone without chained descriptor");
    descriptor(h, 16, off, METADATA_BYTES);
    check(&f, 0, "bounded standalone descriptor");

    h = fileset(&f, &member);
    descriptor(h, 16, off, METADATA_BYTES);
    check(&f, 0, "bounded outer fileset descriptor");
    descriptor(member, 16, off, METADATA_BYTES);
    check(&f, 0, "bounded embedded descriptor (absolute offset)");

    h = outer(&f, MH_EXECUTE);
    descriptor(h, 8, 0, 0);
    check(&f, -ENOEXEC, "short descriptor");
    h = outer(&f, MH_EXECUTE);
    descriptor(h, 24, off, METADATA_BYTES);
    check(&f, -ENOEXEC, "oversized descriptor");
    h = outer(&f, MH_EXECUTE);
    descriptor(h, 16, FILE_BYTES - 1, METADATA_BYTES);
    check(&f, -ENOEXEC, "descriptor crosses EOF");
    h = outer(&f, MH_EXECUTE);
    descriptor(h, 16, 0xfffffff0U, METADATA_BYTES);
    check(&f, -ENOEXEC, "descriptor range would overflow 32-bit");
    h = outer(&f, MH_EXECUTE);
    descriptor(h, 16, FILE_BYTES + 1, 0);
    check(&f, -ENOEXEC, "empty descriptor beyond EOF");
    h = outer(&f, MH_EXECUTE);
    descriptor(h, 16, off, METADATA_BYTES);
    descriptor(h, 16, off, METADATA_BYTES);
    check(&f, -ENOEXEC, "duplicate descriptors");

    h = fileset(&f, &member);
    descriptor(h, 16, off, METADATA_BYTES + 1);
    check(&f, -ENOEXEC, "outer descriptor one byte beyond EOF");
    h = fileset(&f, &member);
    descriptor(member, 8, 0, 0);
    check(&f, -ENOEXEC, "short embedded descriptor");
    h = fileset(&f, &member);
    descriptor(member, 16, off, METADATA_BYTES + 1);
    check(&f, -ENOEXEC, "embedded descriptor crosses EOF");
    h = fileset(&f, &member);
    descriptor(member, 16, off, METADATA_BYTES);
    descriptor(member, 16, off, METADATA_BYTES);
    check(&f, -ENOEXEC, "duplicate embedded descriptors");

    printf("%s: %u/%u chained-fixup descriptor checks; no copy or allocation\n",
        failures ? "FAIL" : "PASS", checks - failures, checks);
    return failures != 0;
}
