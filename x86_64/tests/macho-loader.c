/* SPDX-License-Identifier: MIT */
/* Test the production parser using small, synthetic public-format files.
 * No Apple firmware, kernel privileges or module loader required.
 * Compile with scripts/test-macho-loader.sh. */
#include "../xnu-ko/macho_x86.h"
#include <assert.h>
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int allocs;
int fki_region_alloc(unsigned long size, struct fki_region *r)
{
	r->va = calloc(1, size);
	if (!r->va)
		return -ENOMEM;
	allocs++;
	r->size = size;
	return 0;
}
void fki_region_free(struct fki_region *r)
{
	free(r->va);
	memset(r, 0, sizeof(*r));
	allocs--;
}

enum { FILE_BYTES = 1024, EMBED = 384, SYMOFF = 704, STROFF = 736 };
#define VM 0xffffff8000100000ULL
struct fixture { _Alignas(8) unsigned char b[FILE_BYTES]; };

static struct mh64 *header(struct fixture *f, int off, unsigned int type)
{
	struct mh64 *h = (void *)(f->b + off);
	*h = (struct mh64){ .magic = MH_MAGIC_64, .cputype = CPU_TYPE_X86_64,
			.filetype = type };
	return h;
}

static void *command(struct mh64 *h, unsigned int type, unsigned int len)
{
	struct lc *l = (void *)((char *)(h + 1) + h->sizeofcmds);
	l->cmd = type;
	l->cmdsize = len;
	h->sizeofcmds += len;
	h->ncmds++;
	return l;
}

static void segment(struct mh64 *h)
{
	struct seg64 *seg = command(h, LC_SEGMENT_64, sizeof(*seg));
	strcpy(seg->segname, "__TEXT");
	seg->vmaddr = VM;
	seg->vmsize = 4096;
	seg->filesize = FILE_BYTES;
}

static void symbols(struct fixture *f, struct mh64 *h)
{
	struct symtab_lc *syms = command(h, LC_SYMTAB, sizeof(*syms));
	struct nlist64 *n = (void *)(f->b + SYMOFF);
	syms->symoff = SYMOFF; syms->nsyms = 1;
	syms->stroff = STROFF; syms->strsize = 9;
	memcpy(f->b + STROFF, "\0_vstart\0", 9);
	n->n_type = 0x0f; n->n_sect = 1;
	n->n_strx = 1; n->n_value = VM + EMBED;
}

static struct fileset_entry_lc *collection(struct fixture *f)
{
	struct mh64 *h = header(f, 0, MH_FILESET);
	struct fileset_entry_lc *fe;
	segment(h);
	fe = command(h, LC_FILESET_ENTRY, 56);
	fe->vmaddr = VM + EMBED;
	fe->fileoff = EMBED;
	fe->entry_id = sizeof(*fe);
	strcpy((char *)fe + fe->entry_id, "com.apple.kernel");
	symbols(f, header(f, EMBED, MH_EXECUTE));
	return fe;
}

static struct seg64 *test_section(struct mh64 *h, const char *name,
    u32_t prot, u64_t va, u64_t sect_size)
{
	struct seg64 *s = command(h, LC_SEGMENT_64, sizeof(*s) + sizeof(struct sect64));
	struct sect64 *sec = (void *)(s + 1);
	strcpy(s->segname, name); s->vmaddr = va; s->vmsize = 0x1000;
	s->maxprot = s->initprot = prot; s->nsects = 1;
	strcpy(sec->segname, name); sec->addr = va; sec->size = sect_size;
	return s;
}

static void test_hosted_layout(void)
{
	struct fixture f = {0};
	struct xnu_image_x86 img = {0};
	struct mh64 *h = header(&f, 0, MH_EXECUTE);
	u64_t d = VM + 0x1000;
	struct seg64 *data;

	test_section(h, "__TEXT", 5, VM, 64);
	data = test_section(h, "__DATA", 3, d, 23);
	assert(!macho_x86_load(&img, f.b, sizeof(f.b), ~0UL));
	assert(macho_x86_hosted_layout(&img, VM, d, d+8));
	assert(!macho_x86_hosted_layout(&img, VM+64, d, d+8)); /* outside section */
	assert(!macho_x86_hosted_layout(&img, d, d, d+8)); /* nonexec entry */
	assert(!macho_x86_hosted_layout(&img, VM, VM, d+8)); /* text write */
	assert(!macho_x86_hosted_layout(&img, VM, d, d)); /* overlapping slots */
	assert(!macho_x86_hosted_layout(&img, VM, d, d+1)); /* misaligned */
	assert(!macho_x86_hosted_layout(&img, VM, d, d+16)); /* 8th byte outside */
	data->initprot = 7;
	assert(!macho_x86_hosted_layout(&img, VM, d, d+8)); /* W+X data */
}

static void test_fat_diag_layout(void)
{
    struct fixture f = {0};
    struct xnu_image_x86 img = {0};
    struct mh64 *h = header(&f, 0, MH_EXECUTE);
    const u64_t d = VM + 0x1000, entry = VM + 512;
    struct seg64 *text = test_section(h, "__TEXT", 5, VM, 64);
    struct seg64 *data = test_section(h, "__DATA", 3, d, 16);
    struct sect64 *ts = (void *)(text + 1), *ds = (void *)(data + 1);
    struct symtab_lc *syms = command(h, LC_SYMTAB, sizeof(*syms));
    struct nlist64 *n = (void *)(f.b + SYMOFF);
    static const char names[] = "\0_linux64_smoke_fat_diag_verified\0_xnufatdiag_probe_complete";
    static const char first[] = "_linux64_smoke_fat_diag_verified";
    const unsigned int string_offset = 800;

    text->filesize = 640;
    strcpy(ts->sectname, "__text"); ts->addr = entry; ts->offset = 512;
    ts->flags = 0x80000400U;
    strcpy(ds->sectname, "__common"); ds->flags = 1;
    syms->nsyms = 2; syms->symoff = SYMOFF;
    syms->stroff = string_offset; syms->strsize = sizeof(names);
    memcpy(f.b + string_offset, names, sizeof(names));
    n[0] = (struct nlist64){ .n_strx = 1, .n_type = 0x0f, .n_sect = 2, .n_value = d + 4 };
    n[1] = (struct nlist64){ .n_strx = 1 + sizeof(first), .n_type = 0x0f, .n_sect = 1, .n_value = entry };
    assert(!macho_x86_load(&img, f.b, sizeof(f.b), ~0UL));
    assert(macho_x86_fat_diag_layout(&img, 1));
    assert(!macho_x86_fat_diag_layout(&img, 0));
    assert(!macho_x86_fat_diag_layout(&img, 2));
    syms->nsyms = 0;
    assert(macho_x86_fat_diag_layout(&img, 0));
    assert(!macho_x86_fat_diag_layout(&img, 1));
    syms->nsyms = 1;
    assert(!macho_x86_fat_diag_layout(&img, 1));
    assert(!macho_x86_fat_diag_layout(&img, 0));
    syms->nsyms = 2;
    n[0].n_strx = 1 + sizeof(first); /* missing witness, duplicate stop */
    assert(!macho_x86_fat_diag_layout(&img, 1));
    n[0].n_strx = 1;
    n[2] = n[0]; syms->nsyms = 3;
    assert(!macho_x86_fat_diag_layout(&img, 1));
    syms->nsyms = 2;
    n[0].n_type = 0x01; /* undefined declaration cannot be a witness */
    assert(!macho_x86_fat_diag_layout(&img, 1));
    assert(!macho_x86_fat_diag_layout(&img, 0));
    n[0].n_type = 0x0f;
    n[0].n_sect = 1;
    assert(!macho_x86_fat_diag_layout(&img, 1));
    n[0].n_sect = 2;
    n[0].n_value = d + 5;
    assert(!macho_x86_fat_diag_layout(&img, 1));
    n[0].n_value = d + 16;
    assert(!macho_x86_fat_diag_layout(&img, 1));
    n[0].n_value = d + 4;
    ds->size = 7; /* fourth witness byte outside the section */
    assert(!macho_x86_fat_diag_layout(&img, 1));
    ds->size = 16;
    data->maxprot = 7;
    assert(!macho_x86_fat_diag_layout(&img, 1));
    data->maxprot = 3; data->initprot = 7;
    assert(!macho_x86_fat_diag_layout(&img, 1));
    data->initprot = 3;
    strcpy(ds->sectname, "__unrelated");
    assert(!macho_x86_fat_diag_layout(&img, 1));
    strcpy(ds->sectname, "__common"); ds->flags = 0x80000401U;
    assert(!macho_x86_fat_diag_layout(&img, 1));
    ds->flags = 1;
    n[1].n_value = d + 4; /* alias witness */
    assert(!macho_x86_fat_diag_layout(&img, 1));
    n[1].n_value = entry + 64;
    assert(!macho_x86_fat_diag_layout(&img, 1));
    n[1].n_value = entry;
    text->initprot = 3;
    assert(!macho_x86_fat_diag_layout(&img, 1));
    text->initprot = 5;
    ts->flags = 0;
    assert(!macho_x86_fat_diag_layout(&img, 1));
    ts->flags = 0x80000400U;
    ts->offset = 513;
    assert(!macho_x86_fat_diag_layout(&img, 1));
    ts->offset = 512;
    text->filesize = 512;
    assert(!macho_x86_fat_diag_layout(&img, 1));
    text->filesize = 640;
    img.filetype = MH_FILESET;
    assert(!macho_x86_fat_diag_layout(&img, 1));
    img.filetype = MH_EXECUTE;
    assert(macho_x86_fat_diag_layout(&img, 1));

    static const char macho_names[] =
        "\0_linux64_smoke_macho_diag_verified\0_xnumachodiag_probe_complete";
    static const char macho_witness[] = "_linux64_smoke_macho_diag_verified";
    assert(macho_x86_macho_diag_layout(&img, 0));
    assert(!macho_x86_macho_diag_layout(&img, 1));
    syms->strsize = sizeof(macho_names);
    memcpy(f.b + string_offset, macho_names, sizeof(macho_names));
    n[1].n_strx = 1 + sizeof(macho_witness);
    assert(macho_x86_macho_diag_layout(&img, 1));
    assert(!macho_x86_macho_diag_layout(&img, 0));
    assert(!macho_x86_fat_diag_layout(&img, 1));
    n[0].n_type = 0x01;
    assert(!macho_x86_macho_diag_layout(&img, 1));
    assert(!macho_x86_macho_diag_layout(&img, 0));
    n[0].n_type = 0x0f;
    syms->strsize = sizeof(names);
    memcpy(f.b + string_offset, names, sizeof(names));
    n[1].n_strx = 1 + sizeof(first);

    /* An overlapping section in another segment cannot supply the same
     * diagnostic symbol, even though its declared section is still good. */
    test_section(h, "__DATA", 3, d, 16);
    assert(!macho_x86_load(&img, f.b, sizeof(f.b), ~0UL));
    assert(!macho_x86_fat_diag_layout(&img, 1));
}

static void check_hosted_file(const char *path)
{
	struct xnu_image_x86 img = {0};
	FILE *fp = fopen(path, "rb");
	long size;
	unsigned char *file;
	assert(fp && !fseek(fp, 0, SEEK_END));
	size = ftell(fp);
	assert(size > 0 && size <= 128*1024*1024 && !fseek(fp, 0, SEEK_SET));
	file = malloc((size_t)size);
	assert(file && fread(file, 1, (size_t)size, fp) == (size_t)size);
	assert(!fclose(fp));
	assert(!macho_x86_load(&img, file, (size_t)size, ~0UL));
	assert(macho_x86_hosted_layout(&img, macho_x86_sym(&img, "_vstart"),
	    macho_x86_sym(&img, "_linux64_hook"), macho_x86_sym(&img, "_linux64_slide")));
	free(file);
	puts("PASS: provided Mach-O has conservative hosted ABI layout");
}

int main(int argc, char **argv)
{
	struct fixture f = {0};
	struct xnu_image_x86 img = {0};
	struct mh64 *h = header(&f, 0, MH_EXECUTE);
	struct lc *thread;
	u32_t *t;
	u64_t rip = VM + EMBED;
	struct fileset_entry_lc *fe;
	_Static_assert(offsetof(struct fileset_entry_lc, fileoff) == 16, "fileoff");
	_Static_assert(offsetof(struct fileset_entry_lc, entry_id) == 24, "entry_id");
	segment(h);
	symbols(&f, h);
	thread = command(h, LC_UNIXTHREAD, sizeof(*thread) + (4 + 2 + 42) * 4);
	t = (void *)(thread + 1);
	t[0] = 77; t[1] = 2;  /* unrelated flavor before x86_THREAD_STATE64 */
	t[4] = 4; t[5] = 42; memcpy(t + 6 + 2 * 16, &rip, sizeof(rip));
	assert(macho_x86_load(&img, f.b, sizeof(f.b), ~0UL) == 0);
	assert(img.entry == rip && img.text_vmaddr == VM);
	assert(macho_x86_sym(&img, "_vstart") == rip);
	assert(macho_x86_load(&img, f.b, sizeof(f.b), 128) == 0);
	assert(allocs == 1 && !memcmp(img.region.va, f.b, sizeof(f.b)));
	assert(macho_x86_sym(&img, "_vstart") == (u64_t)img.region.va + EMBED);
	fki_region_free(&img.region);
	assert(macho_x86_load(&img, f.b, sizeof(*h) - 1, ~0UL) == -ENOEXEC);
	assert(allocs == 0);

	memset(&f, 0, sizeof(f));
	fe = collection(&f);
	assert(macho_x86_load(&img, f.b, sizeof(f.b), ~0UL) == 0);
	assert(img.kernel_mh == VM + EMBED);
	assert(macho_x86_sym(&img, "_vstart") == VM + EMBED);
	/* A nonzero high word is not an alias for the small valid offset. */
	fe->fileoff += 1ULL << 32;
	assert(macho_x86_load(&img, f.b, sizeof(f.b), ~0UL) == -ENOEXEC);
	fe->fileoff = EMBED;
	assert(macho_x86_load(&img, f.b, SYMOFF, ~0UL) == -ENOEXEC);
	test_hosted_layout();
	test_fat_diag_layout();
	assert(argc <= 2);
	if (argc == 2)
		check_hosted_file(argv[1]);
	puts("PASS: x86_64 thin/fileset parsing, copying, RIP, symbols, bounds, hosted RX/RW layout, FAT diagnostic declarations");
	return 0;
}
