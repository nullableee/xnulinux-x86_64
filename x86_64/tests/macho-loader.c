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

int main(void)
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
	puts("PASS: x86_64 thin/fileset parsing, copied image, thread RIP, symbols, and bounds");
	return 0;
}
