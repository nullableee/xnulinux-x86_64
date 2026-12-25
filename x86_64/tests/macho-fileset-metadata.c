/* SPDX-License-Identifier: MIT */
/* Synthetic public Mach-O header metadata only. Never copy or load an image.
 * No executable payloads, stock kernel collection, modules, or VM required.
 * Compile with scripts/test-macho-fileset-metadata.sh. */
#include "../xnu-ko/macho_x86.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

static unsigned int allocation_calls, free_calls, checks;

/* Parse-only mode must never reach either of these stubs. */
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

enum {
    FILE_BYTES = 4096,
    MEMBER_BYTES = 1024,
    KERNEL_OFF = 1024,
    DECOY_OFF = 2048,
    SYM_REL = 512,
    STR_REL = 544,
    MARK_REL = 608,
    ENTRY_BYTES = 64
};
#define VM 0x100000ULL
static const char marker_name[] = "_fixture_marker";
static const char kernel_id[] = "com.apple.kernel";
static const char decoy_id[] = "com.apple.kernel.unrelated";

struct fixture {
    _Alignas(8) unsigned char b[FILE_BYTES];
};
struct members {
    struct fileset_entry_lc *kernel;
    struct fileset_entry_lc *decoy;
    const struct symtab_lc *kernel_symtab;
};

static struct mh64 *header(struct fixture *f, unsigned int off, u32_t type)
{
    struct mh64 *h = (void *)(f->b + off);
    *h = (struct mh64){
        .magic = MH_MAGIC_64,
        .cputype = CPU_TYPE_X86_64,
        .filetype = type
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

static void set_id(struct fileset_entry_lc *fe, const char *id)
{
    char *dst = (char *)fe + fe->entry_id;
    size_t size = fe->cmdsize - fe->entry_id;
    assert(strlen(id) < size);
    memset(dst, 0, size);
    memcpy(dst, id, strlen(id));
}

static struct fileset_entry_lc *entry(struct mh64 *outer, unsigned int off,
    const char *id)
{
    struct fileset_entry_lc *fe = command(outer, LC_FILESET_ENTRY, ENTRY_BYTES);
    fe->vmaddr = VM + off;
    fe->fileoff = off;
    fe->entry_id = sizeof(*fe);
    set_id(fe, id);
    return fe;
}

/* Same marker name in each member, but distinct values. Offsets in embedded
 * metadata are collection-relative. All segments and sections are read-only;
 * the only section contains an inert byte. */
static struct symtab_lc *member(struct fixture *f, unsigned int off)
{
    struct mh64 *h = header(f, off, MH_EXECUTE);
    struct seg64 *seg = command(h, LC_SEGMENT_64,
        sizeof(struct seg64) + sizeof(struct sect64));
    struct sect64 *sec = (void *)(seg + 1);
    struct symtab_lc *st = command(h, LC_SYMTAB, sizeof(*st));
    struct nlist64 *n = (void *)(f->b + off + SYM_REL);

    strcpy(seg->segname, "__DATA");
    seg->vmaddr = VM + off;
    seg->vmsize = MEMBER_BYTES;
    seg->fileoff = off;
    seg->filesize = MEMBER_BYTES;
    seg->maxprot = seg->initprot = 1;
    seg->nsects = 1;
    strcpy(sec->segname, "__DATA");
    strcpy(sec->sectname, "__const");
    sec->addr = VM + off + MARK_REL;
    sec->size = 1;
    sec->offset = off + MARK_REL;
    st->symoff = off + SYM_REL;
    st->nsyms = 1;
    st->stroff = off + STR_REL;
    st->strsize = 1 + sizeof(marker_name);
    memcpy(f->b + st->stroff + 1, marker_name, sizeof(marker_name));
    n->n_type = 0x0f; /* N_SECT | N_EXT */
    n->n_strx = 1;
    n->n_sect = 1;
    n->n_value = sec->addr;
    return st;
}

static struct members collection(struct fixture *f, int decoy_first)
{
    struct mh64 *outer;
    struct seg64 *seg;
    struct members m;

    memset(f, 0, sizeof(*f));
    outer = header(f, 0, MH_FILESET);
    seg = command(outer, LC_SEGMENT_64, sizeof(*seg));
    strcpy(seg->segname, "__TEXT");
    seg->vmaddr = VM;
    seg->vmsize = FILE_BYTES;
    seg->filesize = FILE_BYTES;
    seg->maxprot = seg->initprot = 1;
    if (decoy_first)
        m.decoy = entry(outer, DECOY_OFF, decoy_id);
    m.kernel = entry(outer, KERNEL_OFF, kernel_id);
    if (!decoy_first)
        m.decoy = entry(outer, DECOY_OFF, decoy_id);
    m.kernel_symtab = member(f, KERNEL_OFF);
    member(f, DECOY_OFF);
    return m;
}

static int parse(const struct fixture *f, struct xnu_image_x86 *img)
{
    struct fixture original;
    int status;

    memcpy(&original, f, sizeof(original));
    memset(img, 0, sizeof(*img));
    status = macho_x86_load(img, f->b, sizeof(f->b), ~0UL);
    assert(!allocation_calls && !free_calls);
    assert(!img->region.va && !img->slide);
    assert(!memcmp(f, &original, sizeof(original)));
    return status;
}

static void selected(const struct fixture *f, const struct members *m)
{
    struct xnu_image_x86 img;

    assert(!parse(f, &img));
    assert(img.filetype == MH_FILESET && img.kernel_mh == VM + KERNEL_OFF);
    assert(img.symtab == m->kernel_symtab);
    assert(macho_x86_sym(&img, marker_name) == VM + KERNEL_OFF + MARK_REL);
    checks++;
}

static void rejected(const struct fixture *f, const char *reason)
{
    struct xnu_image_x86 img;
    int status = parse(f, &img);

    if (status != -ENOEXEC)
        fprintf(stderr, "Expected rejection (%s), got %d\n", reason, status);
    assert(status == -ENOEXEC);
    checks++;
}

int main(void)
{
    struct fixture f = {0};
    struct xnu_image_x86 img;
    struct members m;
    const struct symtab_lc *st;

    /* Positive selection uses exact identity and is independent of order. */
    m = collection(&f, 0);
    selected(&f, &m);
    m = collection(&f, 1);
    selected(&f, &m);

    /* A standalone image never acquires the fileset kernel identity. */
    memset(&f, 0, sizeof(f));
    st = member(&f, 0);
    assert(!parse(&f, &img));
    assert(img.filetype == MH_EXECUTE && !img.kernel_mh);
    assert(img.symtab == st);
    assert(macho_x86_sym(&img, marker_name) == VM + MARK_REL);
    checks++;

    /* Distinct duplicate targets in either order are ambiguous. */
    m = collection(&f, 0);
    set_id(m.decoy, kernel_id);
    rejected(&f, "duplicate kernel, kernel first");
    m = collection(&f, 1);
    set_id(m.decoy, kernel_id);
    rejected(&f, "duplicate kernel, decoy first");

    /* Even identical references are duplicate declarations. */
    m = collection(&f, 0);
    set_id(m.decoy, kernel_id);
    m.decoy->fileoff = m.kernel->fileoff;
    m.decoy->vmaddr = m.kernel->vmaddr;
    rejected(&f, "duplicate identical kernel reference");

    m = collection(&f, 0);
    set_id(m.kernel, "org.example.notkernel");
    rejected(&f, "no exact kernel identity");
    m = collection(&f, 0);
    m.kernel->cmdsize = sizeof(*m.kernel) - 8;
    rejected(&f, "undersized entry command");
    m = collection(&f, 0);
    m.kernel->cmdsize--;
    rejected(&f, "unaligned entry command");
    m = collection(&f, 0);
    m.kernel->cmdsize = FILE_BYTES;
    rejected(&f, "oversized entry command");

    m = collection(&f, 0);
    m.kernel->entry_id = sizeof(*m.kernel) - 1;
    rejected(&f, "entry ID before fixed fields end");
    m = collection(&f, 0);
    m.kernel->entry_id = m.kernel->cmdsize;
    rejected(&f, "entry ID outside command");
    m = collection(&f, 0);
    memset((char *)m.kernel + m.kernel->entry_id, 'x',
        m.kernel->cmdsize - m.kernel->entry_id);
    rejected(&f, "unterminated entry ID");

    m = collection(&f, 0);
    m.kernel->fileoff++;
    rejected(&f, "unaligned embedded header");
    m = collection(&f, 0);
    m.kernel->fileoff = FILE_BYTES - 16;
    rejected(&f, "truncated embedded header");

    printf("PASS: %u synthetic fileset metadata checks; no copy or allocation\n",
        checks);
    return 0;
}
