/* SPDX-License-Identifier: GPL-2.0-only */
/* Unprivileged test of pure capture/restore-plan validation. Does not read
 * privileged registers, trust synthetic aliases as real Linux ownership,
 * or perform any descriptor reload. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../fki-ko/fki_desc_prepare.h"

#define PG 4096
#define CS 0x10U
#define SS 0x18U
#define TR 0x40U
#define LDTR 0x30U
#define TSS UINT64_C(0xfffffe5932bab000)
#define TSSLIM 0x4087U
#define GDT_BYTES 128U
#define CR0_TS (1ULL << 3)
static _Alignas(PG) unsigned char rw[PG], ro[PG], saved_rw[PG], saved_ro[PG];
static struct fki_host_desc_capture cap;
static struct fki_host_desc_expect expect;

static void real_segment(unsigned char *d, unsigned access, unsigned flags)
{
    memset(d, 0, 8);
    d[0] = d[1] = 0xff;
    d[5] = access; d[6] = 0x0f | flags;
}
static void system_segment(unsigned char *d, fki_u64 base, unsigned lim,
    unsigned access)
{
    memset(d, 0, 16);
    d[0] = lim; d[1] = lim >> 8; d[2] = base; d[3] = base >> 8;
    d[4] = base >> 16; d[5] = access; d[6] = (lim >> 16) & 0xf;
    d[7] = base >> 24;
    for (unsigned i = 0; i < 4; ++i) d[8+i] = base >> (32 + 8*i);
}
static void reset(void)
{
    memset(rw, 0, sizeof(rw));
    real_segment(rw+CS, 0x9b, 0xa0);
    real_segment(rw+SS, 0x93, 0xc0);
    system_segment(rw+TR, TSS, TSSLIM, 0x8b);
    system_segment(rw+LDTR, TSS+0x6000, 0x17, 0x82);
    memcpy(ro, rw, sizeof(ro));
    cap = (struct fki_host_desc_capture){
        .gdt_base = (uintptr_t)ro, .gdt_limit = GDT_BYTES-1,
        .cs = CS, .ss = SS, .tr = TR, .ldtr = 0, .cr0 = FKI_DESC_CR0_REQUIRED
    };
    expect = (struct fki_host_desc_expect){
        .gdt_rw = rw, .gdt_ro = ro, .gdt_bytes = GDT_BYTES,
        .cs = CS, .ss = SS, .tr = TR, .ldtr = LDTR,
        .tss_base = TSS, .tss_limit = TSSLIM
    };
}
static void check(int valid)
{
    struct fki_host_desc_capture oldcap = cap;
    struct fki_host_desc_expect oldexpect = expect;
    struct fki_desc_restore_plan out, before;
    memcpy(saved_rw,rw,sizeof(rw)); memcpy(saved_ro,ro,sizeof(ro));
    memset(&out,0x55,sizeof(out)); memcpy(&before,&out,sizeof(out));
    assert(fki_host_desc_prepare(&cap,&expect,&out) == valid);
    assert(memcmp(rw,saved_rw,sizeof(rw)) == 0 && memcmp(ro,saved_ro,sizeof(ro)) == 0);
    assert(memcmp(&cap,&oldcap,sizeof(cap)) == 0 && memcmp(&expect,&oldexpect,sizeof(expect)) == 0);
    if (!valid) {
        assert(memcmp(&out,&before,sizeof(out)) == 0);
        return;
    }
    assert(out.gdt_base == cap.gdt_base && out.gdt_limit == cap.gdt_limit);
    assert(out.gdt_rw_base == (uintptr_t)expect.gdt_rw);
    assert(out.cs == cap.cs && out.ss == cap.ss && out.tr == cap.tr && out.ldtr == cap.ldtr);
    assert(out.cr0 == cap.cr0 && out.tss_access == 0x89);
    /* Do not clear the live busy TSS bit in the validation phase. */
    assert(rw[TR+5] == 0x8b && ro[TR+5] == 0x8b);
}
static void mutate(unsigned off, unsigned char byte)
{
    rw[off] = ro[off] = byte;
}
int main(void)
{
    struct fki_desc_restore_plan out, before;
    reset(); check(1);                    /* normal RO Linux GDTR */
    cap.gdt_base = (uintptr_t)rw; check(1); /* compatible active RW alias */
    expect.gdt_ro = rw; check(1);          /* Linux implementation may use same alias */
    reset(); cap.ss = 0; check(1);        /* legal null long-mode kernel SS */
    cap.ldtr = LDTR; check(1);             /* captured valid loaded LDT */
    cap.cr0 |= CR0_TS; check(1);           /* save exact observed CR0 incl TS */

    /* Invalid capture cannot force dereference of an untrusted GDTR. */
    reset(); cap.gdt_base = UINT64_C(0xfffff6a7400a9000); check(0);
    reset(); cap.gdt_base = 1; check(0);
    reset(); cap.gdt_limit = 0xffff; check(0);
    reset(); cap.gdt_limit--; check(0);
    reset(); cap.cs = 0x08; check(0);      /* XNU code selector, not Linux */
    reset(); cap.cs = UINT64_C(0x100000010); check(0); /* no truncation */
    reset(); cap.ss = 0x10; check(0);      /* XNU stack selector */
    reset(); cap.tr = 0; check(0);
    reset(); cap.ldtr = 0x20; check(0);
    reset(); cap.ldtr = LDTR | 4; check(0);
    reset(); cap.ldtr = UINT64_C(0x100000030); check(0);
    for (unsigned i=0; i<64; i++) {
        if (FKI_DESC_CR0_REQUIRED & (1ULL<<i)) {
            reset(); cap.cr0 &= ~(1ULL<<i); check(0);
        }
    }
    reset(); cap.cr0 |= FKI_DESC_CR0_EM; check(0);

    /* Trusted expectations must still be internally valid. Aliases supplied
       to this pure function are known readable by its caller; noncanonical
       and misaligned candidates are rejected before byte comparison. */
    reset(); expect.gdt_ro = NULL; check(0);
    reset(); expect.gdt_rw = NULL; check(0);
    reset(); expect.gdt_ro++; cap.gdt_base = (uintptr_t)expect.gdt_ro; check(0);
    reset(); expect.gdt_rw = (void *)UINT64_C(0x0000800000000000); check(0);
    reset(); expect.gdt_bytes=0; check(0);
    reset(); expect.gdt_bytes=PG+8; cap.gdt_limit=PG+7; check(0);
    reset(); expect.gdt_bytes=GDT_BYTES-1; cap.gdt_limit=GDT_BYTES-2; check(0);
    reset(); expect.gdt_bytes=TR+8; cap.gdt_limit=TR+7; check(0); /* split TSS */
    reset(); expect.gdt_bytes=TR+16; cap.gdt_limit=TR+15; check(1); /* inclusive limit */
    reset(); expect.gdt_bytes=PG; cap.gdt_limit=PG-1; check(1); /* whole page */
    reset(); ro[GDT_BYTES-1] = 1; check(0); /* compare complete live table */
    reset(); expect.tss_base += PG; check(0);
    reset(); expect.tss_limit--; check(0);

    /* Equal selector values do not prove equal hidden cache state; busy
       must belong to Linux's exact expected descriptor, not XNU's TSS. */
    reset(); system_segment(rw+TR,UINT64_C(0xfffff6a7400a9000),0x67,0x8b);
    memcpy(ro,rw,sizeof(ro)); check(0);
    reset(); mutate(TR+5,0x89); check(0); /* not active/busy */
    reset(); mutate(TR+5,0x8a); check(0);
    reset(); mutate(TR+5,0xab); check(0);
    reset(); mutate(TR+12,1); check(0);
    reset(); mutate(CS+5,0x93); check(0);
    reset(); mutate(CS+6,0xc0); check(0); /* no 64-bit code */
    reset(); mutate(SS+5,0x91); check(0);
    reset(); mutate(SS+5,0xf3); check(0); /* ring 3 data */
    reset(); mutate(SS+6,0xa0); check(0); /* L bit on stack */
    reset(); cap.ldtr=LDTR; mutate(LDTR+5,0x02); check(0);
    reset(); cap.ldtr=LDTR; mutate(LDTR+12,1); check(0);
    reset(); mutate(LDTR+5,0); check(1); /* unloaded LDT ignored */
    reset(); expect.tr = TR|3; cap.tr = expect.tr; check(0);
    reset(); expect.cs = CS|4; cap.cs = expect.cs; check(0);

    reset(); memset(&out,0xa5,sizeof(out)); memcpy(&before,&out,sizeof(out));
    assert(!fki_host_desc_prepare(NULL,&expect,&out));
    assert(!fki_host_desc_prepare(&cap,NULL,&out));
    assert(!fki_host_desc_prepare(&cap,&expect,NULL));
    assert(!memcmp(&out,&before,sizeof(out)));
    puts("PASS: host descriptor plan requires exact Linux aliases/selectors/TSS/CR0; failures and validation never mutate input or live busy state");
    return 0;
}
