/* SPDX-License-Identifier: APSL-2.0 */
/* Mach-O parsing and loading for the x86_64 XNU kernel collection. */
#include "macho_x86.h"

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/string.h>
#else
/* The userspace format test uses the same parser as the module. */
#include <errno.h>
#include <string.h>
#endif

#define FOR_EACH_LC(img, l) \
	for (const struct lc *l = (const void *)((img)->file + sizeof(struct mh64)), \
	    *_e = (const void *)((img)->file + sizeof(struct mh64) + \
	          ((const struct mh64 *)(img)->file)->sizeofcmds); \
	     l < _e; l = (const void *)((const char *)l + l->cmdsize))

/* Guard offsets before forming pointers, including those in embedded kernels.
 * Fileset kernel offsets for segment bytes and symbol tables are absolute
 * offsets into the collection, not relative to the embedded header. */
static int fits(u64_t off, u64_t len, u64_t size)
{
	return off <= size && len <= size - off;
}

static int check_commands(const unsigned char *file, unsigned long size,
    u64_t header)
{
	const struct mh64 *mh;
	u32_t i, left, chained_fixups = 0;
	const unsigned char *p;

	if ((header & 7) || !fits(header, sizeof(*mh), size))
		return -ENOEXEC;
	mh = (const void *)(file + header);
	if (mh->magic != MH_MAGIC_64 || mh->cputype != CPU_TYPE_X86_64 ||
	    !fits(header + sizeof(*mh), mh->sizeofcmds, size))
		return -ENOEXEC;
	left = mh->sizeofcmds;
	p = (const unsigned char *)(mh + 1);
	for (i = 0; i < mh->ncmds; i++) {
		const struct lc *lc;
		if (left < sizeof(*lc))
			return -ENOEXEC;
		lc = (const void *)p;
		if (lc->cmdsize < sizeof(*lc) || (lc->cmdsize & 7) ||
		    lc->cmdsize > left)
			return -ENOEXEC;
		switch (lc->cmd) {
		case LC_SEGMENT_64: {
			const struct seg64 *seg = (const void *)p;
			if (lc->cmdsize < sizeof(*seg) ||
			    seg->nsects > (lc->cmdsize - sizeof(*seg)) / sizeof(struct sect64) ||
			    seg->filesize > seg->vmsize ||
			    !fits(seg->vmaddr, seg->vmsize, ~0ULL) ||
			    (seg->filesize && !fits(seg->fileoff, seg->filesize, size)))
				return -ENOEXEC;
			break;
		}
		case LC_SYMTAB: {
			const struct symtab_lc *st = (const void *)p;
			if (lc->cmdsize < sizeof(*st) ||
			    !fits(st->symoff, (u64_t)st->nsyms * sizeof(struct nlist64), size) ||
			    !fits(st->stroff, st->strsize, size))
				return -ENOEXEC;
			break;
		}
		case LC_DYLD_CHAINED_FIXUPS: {
			const struct linkedit_data_lc *d = (const void *)p;

			/* Descriptor bounds only. No payload interpretation or rebasing. */
			if (lc->cmdsize != sizeof(*d) || ++chained_fixups != 1 ||
			    !fits(d->dataoff, d->datasize, size))
				return -ENOEXEC;
			break;
		}
		case LC_UNIXTHREAD: {
			const u32_t *t = (const void *)(lc + 1);
			u32_t words = (lc->cmdsize - sizeof(*lc)) / sizeof(*t);
			while (words) {
				if (words < 2 || t[1] > words - 2 ||
				    (t[0] == 4 && t[1] != 42))
					return -ENOEXEC;
				words -= t[1] + 2;
				t += t[1] + 2;
			}
			break;
		}
		case LC_FILESET_ENTRY: {
			const struct fileset_entry_lc *fe = (const void *)p;
			if (lc->cmdsize < sizeof(*fe) || fe->entry_id < sizeof(*fe) ||
			    fe->entry_id >= fe->cmdsize ||
			    !memchr(p + fe->entry_id, 0, fe->cmdsize - fe->entry_id))
				return -ENOEXEC;
			break;
		}
		}
		left -= lc->cmdsize;
		p += lc->cmdsize;
	}
	return left ? -ENOEXEC : 0;
}

int macho_x86_load(struct xnu_image_x86 *img, const void *file,
    unsigned long size, unsigned long extra)
{
	const struct mh64 *mh = file;
	int err;

	if (!img || !file || check_commands(file, size, 0))
		return -ENOEXEC;

	img->file = file;
	img->file_size = size;
	img->vmlow = ~0ULL;
	img->vmhigh = 0;
	img->slide = 0;
	img->entry = 0;
	img->kernel_mh = 0;
	img->text_vmaddr = 0;
	img->symtab = NULL;

	FOR_EACH_LC(img, l) {
		if (l->cmd == LC_SEGMENT_64) {
			const struct seg64 *s = (const void *)l;
			if (!s->vmsize || !strncmp(s->segname, "__PAGEZERO", 16))
				continue;
			if (!strncmp(s->segname, "__TEXT", 16) && !img->text_vmaddr)
				img->text_vmaddr = s->vmaddr;
			if (s->vmaddr < img->vmlow)
				img->vmlow = s->vmaddr;
			if (s->vmaddr + s->vmsize > img->vmhigh)
				img->vmhigh = s->vmaddr + s->vmsize;
		} else if (l->cmd == LC_SYMTAB) {
			img->symtab = (const void *)l;
		} else if (l->cmd == LC_UNIXTHREAD) {
			/* x86_THREAD_STATE64 flavor, natural_t count; RIP is
			 * the 17th 64-bit word. Other flavors may precede it. */
			const u32_t *t = (const void *)(l + 1);
			u32_t words = (l->cmdsize - sizeof(*l)) / sizeof(*t);
			while (words) {
				if (t[0] == 4) {
					memcpy(&img->entry, t + 2 + 2 * 16, sizeof(img->entry));
					break;
				}
				words -= t[1] + 2;
				t += t[1] + 2;
			}
		}
	}
	if (img->vmhigh <= img->vmlow)
		return -8;
	img->filetype = mh->filetype;

	if (mh->filetype == MH_FILESET) {
		unsigned int kernel_entries = 0;

		img->symtab = NULL;
		FOR_EACH_LC(img, l) {
			const struct fileset_entry_lc *fe;
			const struct mh64 *kh;
			const struct lc *kl;
			unsigned int i;

			if (l->cmd != LC_FILESET_ENTRY)
				continue;
			fe = (const void *)l;
			if (strcmp((const char *)fe + fe->entry_id, "com.apple.kernel"))
				continue;
			/* An ambiguous kernel identity must not be resolved by entry order. */
			if (++kernel_entries != 1)
				return -ENOEXEC;
			if (check_commands(file, size, fe->fileoff))
				return -8;
			img->kernel_mh = fe->vmaddr;
			kh = (const void *)((const char *)file + fe->fileoff);
			kl = (const void *)(kh + 1);
			for (i = 0; i < kh->ncmds; i++,
			     kl = (const void *)((const char *)kl + kl->cmdsize))
				if (kl->cmd == LC_SYMTAB)
					img->symtab = (const void *)kl;
		}
		if (!img->kernel_mh || !img->symtab)
			return -8;
	}
	if (extra == ~0UL)
		return 0; /* parse only */

	if (!fits(img->vmhigh - img->vmlow, extra, ~0UL))
		return -EOVERFLOW;
	err = fki_region_alloc(img->vmhigh - img->vmlow + extra, &img->region);
	if (err)
		return err;
	img->slide = (u64_t)img->region.va - img->vmlow;
	err = macho_x86_copy(img, img->region.va);
	if (err)
		fki_region_free(&img->region);
	return err;
}

int macho_x86_copy(struct xnu_image_x86 *img, void *dst)
{
	FOR_EACH_LC(img, l) {
		const struct seg64 *s = (const void *)l;

		if (l->cmd != LC_SEGMENT_64)
			continue;
		if (!s->vmsize || !s->filesize ||
		    !strncmp(s->segname, "__PAGEZERO", 16))
			continue;
		if (!fits(s->fileoff, s->filesize, img->file_size))
			return -8;
		memcpy((char *)dst + (s->vmaddr - img->vmlow),
		    img->file + s->fileoff, s->filesize);
	}
	return 0;
}

u64_t macho_x86_sym(struct xnu_image_x86 *img, const char *name)
{
	const struct symtab_lc *st = img->symtab;
	const struct nlist64 *nl;
	const char *strs;
	unsigned int i;

	if (!st)
		return 0;
	nl = (const void *)(img->file + st->symoff);
	strs = (const char *)img->file + st->stroff;
	for (i = 0; i < st->nsyms; i++) {
		if ((nl[i].n_type & 0x0e) != 0x0e ||
		    nl[i].n_strx >= st->strsize)
			continue; /* N_SECT */
		if (strlen(name) < st->strsize - nl[i].n_strx &&
		    !memcmp(strs + nl[i].n_strx, name, strlen(name) + 1))
			return nl[i].n_value + img->slide;
	}
	return 0;
}

/* Require the complete range inside a named segment AND a matching section.
 * The parsed image is still unslid here. This disallows writing to executable
 * pages, to holes, to the extra boot workspace, or across a section boundary. */
static int in_named_section(const struct xnu_image_x86 *img, const char *name,
    u32_t prot, u64_t va, u64_t size)
{
	FOR_EACH_LC(img, l) {
		const struct seg64 *seg = (const void *)l;
		const struct sect64 *sec;
		u32_t i;

		if (l->cmd != LC_SEGMENT_64 || seg->initprot != prot ||
		    strncmp(seg->segname, name, sizeof(seg->segname)) ||
		    va < seg->vmaddr || !fits(va - seg->vmaddr, size, seg->vmsize))
			continue;
		sec = (const void *)(seg + 1);
		for (i = 0; i < seg->nsects; i++, sec++)
			if (!strncmp(sec->segname, name, sizeof(sec->segname)) &&
			    va >= sec->addr && fits(va - sec->addr, size, sec->size))
				return 1;
	}
	return 0;
}

/* Descriptor bootstrap writes must remain entirely in the actual __HIB,__desc
 * data section, never the adjacent executable trampoline or a segment hole. */
int macho_x86_hib_desc_span(const struct xnu_image_x86 *img, u64_t va, u64_t size)
{
    FOR_EACH_LC(img, l) {
        const struct seg64 *seg = (const void *)l;
        const struct sect64 *sec;
        u32_t i;

        if (l->cmd != LC_SEGMENT_64 || !(seg->initprot & 2) ||
            strncmp(seg->segname, "__HIB", sizeof(seg->segname)) ||
            va < seg->vmaddr || !fits(va - seg->vmaddr, size, seg->vmsize))
            continue;
        sec = (const void *)(seg + 1);
        for (i = 0; i < seg->nsects; i++, sec++)
            if (!strncmp(sec->segname, "__HIB", sizeof(sec->segname)) &&
                !strncmp(sec->sectname, "__desc", sizeof(sec->sectname)) &&
                va >= sec->addr && fits(va - sec->addr, size, sec->size))
                return 1;
    }
    return 0;
}

/* Explicit, original smoke image clone; not a generic guest-created root. */
int macho_x86_hib_altroot_span(const struct xnu_image_x86 *img, u64_t va)
{
    FOR_EACH_LC(img, l) {
        const struct seg64 *seg = (const void *)l;
        const struct sect64 *sec;
        u32_t i;
        if (l->cmd != LC_SEGMENT_64 || !(seg->initprot & 2) ||
            strncmp(seg->segname, "__HIB", sizeof(seg->segname)) ||
            va < seg->vmaddr || !fits(va - seg->vmaddr, 4096, seg->vmsize))
            continue;
        sec = (const void *)(seg + 1);
        for (i = 0; i < seg->nsects; i++, sec++)
            if (!strncmp(sec->segname, "__HIB", sizeof(sec->segname)) &&
                !strncmp(sec->sectname, "__altroot", sizeof(sec->sectname)) &&
                va == sec->addr && sec->size == 4096 && (sec->flags & 0xffU) == 1)
                return 1;
    }
    return 0;
}

/* One page exactly, with no neighboring object in the same section. This
 * provides a positive image declaration for the bounded host reply mailbox. */
int macho_x86_rng_span(const struct xnu_image_x86 *img, u64_t va)
{
    unsigned int matched = 0, containing = 0;
    if (!img || !img->file || (va & 4095ULL) || va > ~0ULL - 4096)
        return 0;
    FOR_EACH_LC(img, l) {
        const struct seg64 *seg = (const void *)l;
        const struct sect64 *sec;
        u32_t i;
        int overlaps;
        if (l->cmd != LC_SEGMENT_64)
            continue;
        if (!fits(seg->vmaddr, seg->vmsize, ~0ULL))
            return 0;
        overlaps = seg->vmsize && va < seg->vmaddr + seg->vmsize &&
            seg->vmaddr < va + 4096;
        if (overlaps && (++containing != 1 || seg->initprot != 3 ||
            strncmp(seg->segname, "__DATA", sizeof(seg->segname)) ||
            va < seg->vmaddr || !fits(va - seg->vmaddr, 4096, seg->vmsize)))
            return 0;
        sec = (const void *)(seg + 1);
        for (i = 0; i < seg->nsects; i++, sec++) {
            /* Check every nonempty section, including sections in other
             * segments. A forged out-of-segment section cannot claim this
             * page. Zero-size linker markers legitimately occupy no bytes. */
            if (!sec->size)
                continue;
            if (sec->addr < seg->vmaddr ||
                !fits(sec->addr - seg->vmaddr, sec->size, seg->vmsize))
                return 0;
            if (va >= sec->addr + sec->size || sec->addr >= va + 4096)
                continue;
            if (!overlaps || strncmp(sec->segname, "__DATA", sizeof(sec->segname)) ||
                strncmp(sec->sectname, "__linux64rng", sizeof(sec->sectname)) ||
                va != sec->addr || sec->size != 4096 || sec->align < 12 ||
                (sec->flags & ~0x10000001U) || ++matched != 1)
                return 0;
            if (!(sec->flags & 1U) &&
                (!fits(va - seg->vmaddr, 4096, seg->filesize) ||
                sec->offset != seg->fileoff + (va - seg->vmaddr)))
                return 0;
        }
    }
    return containing == 1 && matched == 1;
}

int macho_x86_boot_trap_span(const struct xnu_image_x86 *img, u64_t va)
{
    FOR_EACH_LC(img, l) {
        const struct seg64 *seg = (const void *)l;
        const struct sect64 *sec;
        u32_t i;
        if (l->cmd != LC_SEGMENT_64 || !(seg->initprot & 4) ||
            va < seg->vmaddr || !fits(va - seg->vmaddr, 1, seg->vmsize))
            continue;
        sec = (const void *)(seg + 1);
        for (i = 0; i < seg->nsects; i++, sec++)
            if (va >= sec->addr && fits(va - sec->addr, 1, sec->size) &&
                (sec->flags & 0x80000400U)) /* instructions */
                return 1;
    }
    return 0;
}

int macho_x86_hosted_layout(const struct xnu_image_x86 *img, u64_t entry,
    u64_t hook, u64_t slide)
{
	return img && img->file && !img->slide && entry && hook && slide &&
	    hook != slide && !((hook | slide) & 7) &&
	    in_named_section(img, "__TEXT", 5 /* r-x */, entry, 1) &&
	    in_named_section(img, "__DATA", 3 /* rw- */, hook, 8) &&
	    in_named_section(img, "__DATA", 3 /* rw- */, slide, 8);
}

/* The opt-in diagnostic requires each linked symbol to describe its actual
 * section. Only the diagnostic path applies these stricter metadata checks;
 * these are not an authenticity verifier, and the loader never writes either
 * symbol. The controller also binds the reviewed DEVELOPMENT artifact digest. */
static int fat_diag_span(const struct xnu_image_x86 *img,
    const struct nlist64 *sym, int witness)
{
    const u64_t va = sym->n_value, bytes = witness ? 4 : 1;
    const char *segment = witness ? "__DATA" : "__TEXT";
    const u32_t prot = witness ? 3 : 5;
    unsigned int section_index = 0, containing = 0, matched = 0;

    if ((sym->n_type & 0xeeU) != 0x0eU || !sym->n_sect ||
        !va || va < img->vmlow || va >= img->vmhigh ||
        bytes > img->vmhigh - va || (witness && (va & 3)))
        return 0;

    FOR_EACH_LC(img, l) {
        const struct seg64 *seg = (const void *)l;
        const struct sect64 *sec;
        u32_t i;
        int overlaps;

        if (l->cmd != LC_SEGMENT_64)
            continue;
        overlaps = seg->vmsize && va < seg->vmaddr + seg->vmsize &&
            seg->vmaddr < va + bytes;
        if (overlaps && (++containing != 1 ||
            strncmp(seg->segname, segment, sizeof(seg->segname)) ||
            seg->initprot != prot || seg->maxprot != prot ||
            va < seg->vmaddr || !fits(va - seg->vmaddr, bytes, seg->vmsize)))
            return 0;
        sec = (const void *)(seg + 1);
        for (i = 0; i < seg->nsects; i++, sec++) {
            ++section_index;
            if (!sec->size)
                continue;
            if (sec->addr < seg->vmaddr ||
                !fits(sec->addr - seg->vmaddr, sec->size, seg->vmsize))
                return 0;
            if (va >= sec->addr + sec->size || sec->addr >= va + bytes)
                continue;
            if (!overlaps || ++matched != 1 || section_index != sym->n_sect ||
                strncmp(sec->segname, segment, sizeof(sec->segname)) ||
                va < sec->addr || !fits(va - sec->addr, bytes, sec->size))
                return 0;
            if (witness) {
                if ((strncmp(sec->sectname, "__data", sizeof(sec->sectname)) &&
                    strncmp(sec->sectname, "__common", sizeof(sec->sectname)) &&
                    strncmp(sec->sectname, "__bss", sizeof(sec->sectname))) ||
                    (sec->flags & 0x80000400U) || (sec->flags & 0xffU) > 1)
                    return 0;
            } else if (strncmp(sec->sectname, "__text", sizeof(sec->sectname)) ||
                !(sec->flags & 0x80000400U) || (sec->flags & 0xffU)) {
                return 0;
            }
            /* Regular bytes (including the terminal instruction) have to
             * be present in the copied segment, not a VM-only tail or hole. */
            if (!(sec->flags & 0xffU) &&
                (!fits(sec->addr - seg->vmaddr, sec->size, seg->filesize) ||
                sec->offset != seg->fileoff + (sec->addr - seg->vmaddr)))
                return 0;
        }
    }
    return containing == 1 && matched == 1;
}

static int diagnostic_layout(const struct xnu_image_x86 *img, int selected,
    const char *witness_name, size_t witness_len, const char *complete_name,
    size_t complete_len)
{
    const struct symtab_lc *st;
    const struct nlist64 *nl, *witness = NULL, *complete = NULL;
    const char *strs;
    unsigned int i, symtabs = 0;

    if (!img || !img->file || !img->symtab || img->slide ||
        (selected != 0 && selected != 1))
        return 0;
    st = img->symtab;
    nl = (const void *)(img->file + st->symoff);
    strs = (const char *)img->file + st->stroff;
    for (i = 0; i < st->nsyms; i++) {
        const u32_t x = nl[i].n_strx;
        const struct nlist64 **slot = NULL;

        if (x >= st->strsize)
            continue;
        if (witness_len <= st->strsize - x &&
            !memcmp(strs + x, witness_name, witness_len))
            slot = &witness;
        else if (complete_len <= st->strsize - x &&
            !memcmp(strs + x, complete_name, complete_len))
            slot = &complete;
        if (!slot)
            continue;
        /* Recognize the declaration even if renamed, incomplete, duplicate
         * or undefined. Ordinary boot must not enter this diagnostic image. */
        if (!selected || *slot)
            return 0;
        *slot = &nl[i];
    }
    if (!selected)
        return 1;
    if (img->filetype != MH_EXECUTE || !witness || !complete ||
        img->vmhigh <= img->vmlow)
        return 0;
    FOR_EACH_LC(img, l) {
        if (l->cmd == LC_SYMTAB && ++symtabs != 1)
            return 0;
    }
    return symtabs == 1 && fat_diag_span(img, witness, 1) &&
        fat_diag_span(img, complete, 0) &&
        (complete->n_value < witness->n_value ||
        complete->n_value - witness->n_value >= 4);
}

int macho_x86_fat_diag_layout(const struct xnu_image_x86 *img, int selected)
{
    static const char witness[] = "_linux64_smoke_fat_diag_verified";
    static const char complete[] = "_xnufatdiag_probe_complete";

    return diagnostic_layout(img, selected, witness, sizeof(witness),
        complete, sizeof(complete));
}

int macho_x86_macho_diag_layout(const struct xnu_image_x86 *img, int selected)
{
    static const char witness[] = "_linux64_smoke_macho_diag_verified";
    static const char complete[] = "_xnumachodiag_probe_complete";

    return diagnostic_layout(img, selected, witness, sizeof(witness),
        complete, sizeof(complete));
}

/* Slide the in-memory Mach-O load commands, as iBoot does for a static KC. */
int macho_x86_slide_header(struct xnu_image_x86 *img, u64_t *mh_unslid)
{
	u64_t mh_vm = 0;
	unsigned char *mh;
	const struct mh64 *h;
	struct lc *l, *e;
	int n = 0;

	FOR_EACH_LC(img, l) {
		const struct seg64 *s = (const struct seg64 *)l;
		if (l->cmd == LC_SEGMENT_64 && !strncmp(s->segname, "__TEXT", 16) &&
		    s->fileoff == 0)
			mh_vm = s->vmaddr;
	}
	if (!mh_vm)
		return -8;
	*mh_unslid = mh_vm;
	mh = (unsigned char *)(mh_vm + img->slide);
	h = (const void *)mh;
	l = (void *)(mh + sizeof(struct mh64));
	e = (void *)(mh + sizeof(struct mh64) + h->sizeofcmds);
	for (; l < e; l = (void *)((char *)l + l->cmdsize)) {
		struct seg64 *sg = (void *)l;
		struct sect64 *sc;
		unsigned int i;

		if (l->cmd != LC_SEGMENT_64 || !sg->vmsize)
			continue;
		sg->vmaddr += img->slide;
		sc = (void *)(sg + 1);
		for (i = 0; i < sg->nsects; i++)
			sc[i].addr += img->slide;
		n++;
	}
	return n;
}
