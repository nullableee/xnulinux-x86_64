#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Validate all synthetic guest descriptor payloads through actual loader parser
and descriptor conversion, without executing any privileged guest instruction.
"""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
tests = root / 'tests'
cc = shlex.split(os.environ.get('CC', 'cc'))
probe = r'''
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "macho_x86.h"
#include "guest_desc_bootstrap.h"
#define HIB UINT64_C(0xffffff8000100000)
#define TEXT (HIB+0x100000)
#define PG 4096
int fki_region_alloc(unsigned long s, struct fki_region *r) { (void)s; (void)r; abort(); }
void fki_region_free(struct fki_region *r) { (void)r; abort(); }
static struct seg64 *segment(unsigned char *file, const char *name)
{
    struct mh64 *mh=(void *)file;
    struct lc *lc=(void *)(mh+1);
    for (unsigned i=0;i<mh->ncmds;i++,lc=(void *)((unsigned char *)lc+lc->cmdsize)) {
        if (lc->cmd==LC_SEGMENT_64) {
            struct seg64 *seg=(void *)lc;
            if (!strncmp(seg->segname,name,sizeof(seg->segname))) return seg;
        }
    }
    abort();
}
static struct sect64 *section(struct seg64 *seg,const char *name)
{
    struct sect64 *sec=(void *)(seg+1);
    for (unsigned i=0;i<seg->nsects;i++,sec++)
        if (!strncmp(sec->sectname,name,sizeof(sec->sectname))) return sec;
    abort();
}
static void malformed_mailbox_sections(const unsigned char *file,size_t size,uint64_t bounce)
{
    unsigned char *copy=malloc(size); assert(copy);
    for (unsigned choice=0;choice<7;choice++) {
        struct xnu_image_x86 mutated={0};
        memcpy(copy,file,size);
        struct seg64 *text=segment(copy,"__TEXT"), *data=segment(copy,"__DATA");
        struct sect64 *smoke=section(text,"__smoke"), *mail=section(data,"__linux64rng"), *guard=section(data,"__rngguard");
        switch (choice) {
        case 0: /* Nonempty section in remote __TEXT claims mailbox PA without parent containing it. */
            smoke->addr=bounce; smoke->size=PG; break;
        case 1: /* Two apparently exact mailbox sections in one DATA segment. */
            *guard=*mail; break;
        case 2: /* Partial overlap of independent DATA section by one byte. */
            guard->addr=bounce+PG-1; guard->size=1; break;
        case 3: /* Second segment claims exact same VA page. */
            text->vmaddr=bounce; smoke->addr=bounce; smoke->size=PG; break;
        case 4: /* Dishonest file-backed declaration (no page in segment file bytes). */
            mail->flags=0; break;
        case 5: /* Alignment too weak for dedicated page. */
            mail->align=11; break;
        case 6: /* Zero-size linker marker occupies no bytes; deliberate acceptance. */
            guard->addr=UINT64_MAX; guard->size=0; break;
        }
        /* All mutations preserve structural header/load-command bounds. The
         * dedicated mailbox semantic verifier itself must reject 0..5. */
        assert(!macho_x86_load(&mutated,copy,size,~0UL));
        assert(!!macho_x86_rng_span(&mutated,bounce)==(choice==6));
    }
    free(copy);
}
int main(int argc, char **argv)
{
    assert(argc==2);
    FILE *f=fopen(argv[1],"rb"); assert(f && !fseek(f,0,SEEK_END));
    long n=ftell(f); assert(n>0 && n < 128*1024 && !fseek(f,0,SEEK_SET));
    unsigned char *file=malloc(n); assert(file && fread(file,1,n,f)==(size_t)n && !fclose(f));
    struct xnu_image_x86 image={0};
    assert(!macho_x86_load(&image,file,n,~0UL));
    assert(image.vmlow==HIB && image.vmhigh==TEXT+4*PG && image.text_vmaddr==TEXT);
    uint64_t gdt=macho_x86_sym(&image,"_master_gdt"), tss=macho_x86_sym(&image,"_master_ktss64");
    uint64_t idt=macho_x86_sym(&image,"_master_boot_idt64"), fullidt=macho_x86_sym(&image,"_master_idt64");
    uint64_t ldt=macho_x86_sym(&image,"_master_ldt"), trap=macho_x86_sym(&image,"_vstart_trap_handler");
    uint64_t alt=macho_x86_sym(&image,"_linux64_smoke_alt_root"), entry=macho_x86_sym(&image,"_vstart");
    assert(gdt==HIB && tss==HIB+PG && idt==HIB+2*PG && fullidt==HIB+3*PG && ldt==HIB+4*PG);
    assert(trap==TEXT+0xfe0 && alt==TEXT-PG && entry==TEXT+0x300);
    uint64_t bounce=macho_x86_sym(&image,"_linux64_rng_bounce");
    assert(bounce==TEXT+2*PG);
    assert(macho_x86_rng_span(&image,bounce));
    assert(!macho_x86_rng_span(&image,bounce-1));
    assert(!macho_x86_rng_span(&image,bounce+PG));
    assert(!macho_x86_rng_span(&image,TEXT+PG));
    malformed_mailbox_sections(file,(size_t)n,bounce);
    assert(macho_x86_hosted_layout(&image,entry,macho_x86_sym(&image,"_linux64_hook"),macho_x86_sym(&image,"_linux64_slide")));
    assert(macho_x86_hib_desc_span(&image,gdt,XNU_GDT_SIZE));
    assert(macho_x86_hib_desc_span(&image,tss,XNU_TSS_SIZE));
    assert(macho_x86_hib_desc_span(&image,idt,XNU_IDT_SIZE));
    assert(macho_x86_hib_desc_span(&image,fullidt,XNU_IDT_SIZE));
    assert(macho_x86_hib_desc_span(&image,ldt,XNU_LDT_SIZE));
    assert(!macho_x86_hib_desc_span(&image,alt,PG));
    assert(!macho_x86_hib_desc_span(&image,HIB+5*PG-1,2));
    assert(macho_x86_hib_altroot_span(&image,alt));
    assert(!macho_x86_hib_altroot_span(&image,alt-1));
    assert(!macho_x86_hib_altroot_span(&image,gdt));
    assert(macho_x86_boot_trap_span(&image,trap));
    assert(!macho_x86_boot_trap_span(&image,gdt));
    size_t bytes=image.vmhigh-image.vmlow;
    unsigned char *mem=calloc(1,bytes), *old=malloc(bytes);
    assert(mem && old && !macho_x86_copy(&image,mem));
    memcpy(old,mem,bytes);
    assert(xnu_desc_init_bootstrap(mem+gdt-HIB,mem+tss-HIB,mem+idt-HIB,tss,trap));
    struct fki_tss_descriptor decoded;
    const unsigned char *td=mem+gdt-HIB+XNU_GUEST_TR;
    assert(td[5]==0x89 && fki_gdt_tss_decode(td,&decoded) && decoded.base==tss && decoded.limit==103);
    const unsigned char *gate=mem+idt-HIB;
    for (unsigned i=0;i<32;i++,gate+=16) {
        uint64_t handler=xnu_desc_get_le(gate,2) | xnu_desc_get_le(gate+6,2)<<16 | xnu_desc_get_le(gate+8,4)<<32;
        assert(handler==trap && xnu_desc_get_le(gate+2,2)==8 && gate[4]==0 && gate[5]==0x8e && !xnu_desc_get_le(gate+12,4));
    }
    /* Exactly these TSS descriptor and boot gate ranges may change. */
    for (size_t i=0;i<bytes;i++)
        if (!(i>=gdt-HIB+XNU_GUEST_TR && i<gdt-HIB+XNU_GUEST_TR+16) &&
            !(i>=idt-HIB && i<idt-HIB+32*16)) assert(mem[i]==old[i]);
    for (unsigned i=0;i<PG;i++) assert(!mem[alt-HIB+i]);
    assert(mem[trap-HIB]==0xfa && mem[trap-HIB+1]==0xf4);
    for (unsigned i=0;i<2*PG;i++) assert(!mem[bounce-HIB+i]);
    assert(!xnu_desc_init_bootstrap(mem+gdt-HIB,mem+tss-HIB,mem+idt-HIB,tss,trap)); /* not idempotent on converted gate records */
    free(old); free(mem); free(file);
    puts("PASS: Mach-O descriptor/alternate root/bootstrap conversion + malformed/overlapping mailbox sections");
    return 0;
}
'''
with tempfile.TemporaryDirectory(prefix='xnu-smoke-desc-') as name:
    work = Path(name)
    source = work / 'probe.c'
    executable = work / 'probe'
    source.write_text(probe)
    subprocess.run(cc + ['-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-fsanitize=undefined', '-I'+str(root / 'xnu-ko'), str(source), str(root / 'xnu-ko/macho_x86.c'), '-o', str(executable)], check=True)
    for flags in ([], ['-DSMOKE_NORMAL_RETURN'], ['-DSMOKE_PRIVATE_STACK'], ['-DSMOKE_PRIVATE_STACK','-DSMOKE_NORMAL_RETURN'], ['-DSMOKE_PRIVATE_STACK','-DSMOKE_RNG_INVALID'], ['-DSMOKE_PRIVATE_STACK','-DSMOKE_CLOCK_INVALID'], ['-DSMOKE_PRIVATE_STACK','-DSMOKE_AES_INVALID'], ['-DSMOKE_PRIVATE_STACK','-DSMOKE_NORMAL_RETURN','-DSMOKE_DISK_TEST','-DSMOKE_DISK_PRESENT'], ['-DSMOKE_PRIVATE_STACK','-DSMOKE_NORMAL_RETURN','-DSMOKE_DISK_TEST'], ['-DSMOKE_PRIVATE_STACK','-DSMOKE_DISK_TEST','-DSMOKE_DISK_PRESENT','-DSMOKE_DISK_INVALID']):
        obj, raw, image = (work / i for i in ('world.o', 'world.bin', 'world.kernel'))
        subprocess.run(cc + ['-c', *flags, str(tests / 'qemu-smoke-world.S'), '-o', str(obj)], check=True)
        assert 'There are no relocations' in subprocess.check_output(['readelf', '-rW', str(obj)], text=True)
        subprocess.run(['objcopy', '-O', 'binary', '-j', '.text', str(obj), str(raw)], check=True)
        subprocess.run(['python3', '-B', str(tests / 'make-smoke-world.py'), str(raw), str(image)], check=True)
        subprocess.run([str(executable), str(image)], check=True)
