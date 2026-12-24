/* SPDX-License-Identifier: APSL-2.0 */
/* Exercise the pure guest descriptor stage verifier over synthetic owned
 * page-table regions. No privileged instructions, live tables or host PA
 * access. The production bounded walk and descriptor validators run here. */
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include "../xnu-ko/guest_desc_verify.h"
#define PG XNU_BOOT_PT_PAGE
#define CANON UINT64_C(0xffffff8000100000)
#define DBLMAP UINT64_C(0xfffff6a000000000)
#define BOOT_PA UINT64_C(0x04000000)
#define ARENA_PA UINT64_C(0x10000000)
#define KC_PA (ARENA_PA+0x100000)
#define SLOT(va, shift) (((va)>>(shift))&511ULL)
#define NX XNU_DESC_PTE_NX
#define PW 3ULL
#define AD 0x60ULL
enum { GDT, TSS, EARLY_IDT, IDT, LDT, CLONE, IMAGE, ROOT=IMAGE, C_PDPT, C_PD, C_PT, A_PDPT, A_PD, A_PT, PAGES };
static _Alignas(4096) uint64_t kc[PAGES][512], boot[4][512];
static unsigned char saved_kc[sizeof(kc)], saved_boot[sizeof(boot)];
static struct xnu_kernel_tables_snapshot ledger;
static struct fki_x86_state state;
static uint64_t root_pa(unsigned page) { return KC_PA+page*PG; }
static unsigned char *gdt(void) { return (unsigned char *)kc[GDT]; }
static void sysdesc(unsigned selector,uint64_t base,unsigned limit,unsigned access)
{
    unsigned char *d=gdt()+selector;
    memset(d,0,16);
    xnu_desc_put_le(d,2,limit);
    xnu_desc_put_le(d+2,3,base);
    d[5]=access; d[6]=(limit>>16)&15; d[7]=base>>24;
    xnu_desc_put_le(d+8,4,base>>32);
}
static void map_region(uint64_t table[][512],uint64_t pa,uint64_t va,unsigned root,unsigned pdpt,unsigned pd,unsigned pt,uint64_t flags)
{
    table[root][SLOT(va,39)]=(pa+pdpt*PG)|PW;
    table[pdpt][SLOT(va,30)]=(pa+pd*PG)|PW;
    table[pd][SLOT(va,21)]=(pa+pt*PG)|PW;
    for (unsigned i=0;i<IMAGE;i++) table[pt][SLOT(va+i*PG,12)]=root_pa(i)|flags;
}
static void reset(unsigned stage, bool initial)
{
    memset(kc,0,sizeof(kc)); memset(boot,0,sizeof(boot));
    memset(&ledger,0,sizeof(ledger)); memset(&state,0,sizeof(state));
    ledger.kc_va=kc; ledger.kc_pa=KC_PA; ledger.kc_size=sizeof(kc); ledger.tail_offset=IMAGE*PG;
    ledger.arena_pa=ARENA_PA; ledger.arena_size=128ULL<<20;
    ledger.expected.count=1; ledger.expected.pa[0]=0x1000000; ledger.expected.va[0]=0xffffffffc1000000ULL;
    ledger.desc=(struct xnu_descriptor_layout){.boot_pt_va=boot,.boot_pt_pa=BOOT_PA,.boot_pt_size=sizeof(boot),.image_base=CANON,.image_size=IMAGE*PG,.gdt=GDT*PG,.tss=TSS*PG,.early_idt=EARLY_IDT*PG,.idt=IDT*PG,.ldt=LDT*PG,.smoke_root=CLONE*PG};
    xnu_desc_put_le(gdt()+XNU_GUEST_CS,8,UINT64_C(0x00af9a000000ffff));
    xnu_desc_put_le(gdt()+XNU_GUEST_SS,8,UINT64_C(0x00cf92000000ffff));
    sysdesc(XNU_GUEST_TR,(stage==XNU_DESC_STAGE_READY?DBLMAP:CANON)+TSS*PG,XNU_TSS_SIZE-1,initial?0x89:0x8b);
    state.cs=XNU_GUEST_CS; state.ss=XNU_GUEST_SS; state.tr=XNU_GUEST_TR;
    state.gdt_limit=XNU_GDT_SIZE-1; state.tss_access=initial?0x89:0;
    state.gdt_rw_base=0xdeadbeef;
    state.gdt_base=(stage==XNU_DESC_STAGE_READY?DBLMAP:CANON)+GDT*PG;
    state.idt_base=(stage==XNU_DESC_STAGE_READY?DBLMAP+IDT*PG:CANON+EARLY_IDT*PG);
    state.idt_limit=stage==XNU_DESC_STAGE_READY?XNU_IDT_SIZE:XNU_IDT_SIZE-1;
    state.cr3=stage==XNU_DESC_STAGE_BOOT?BOOT_PA:root_pa(ROOT);
    if(stage==XNU_DESC_STAGE_READY) { state.ldtr=XNU_GUEST_LDTR; sysdesc(XNU_GUEST_LDTR,DBLMAP+LDT*PG,XNU_LDT_SIZE-1,0x82); }
    map_region(boot,BOOT_PA,CANON,0,1,2,3,PW);
    memcpy(kc[CLONE],boot[0],PG);
    map_region(kc,KC_PA,CANON,ROOT,C_PDPT,C_PD,C_PT,PW);
    map_region(kc,KC_PA,DBLMAP,ROOT,A_PDPT,A_PD,A_PT,PW|NX|AD);
}
static void check(unsigned stage,uint64_t verified_root,bool yes)
{
    struct fki_x86_state before;
    memcpy(&before,&state,sizeof(state));
    memcpy(saved_kc,kc,sizeof(kc)); memcpy(saved_boot,boot,sizeof(boot));
    int ret=xnu_desc_verify_guest(&ledger,&state,verified_root,stage);
    if(yes){assert(ret==0 && state.gdt_rw_base==CANON+GDT*PG && state.tss_access==0x89);before.gdt_rw_base=state.gdt_rw_base;before.tss_access=state.tss_access;}
    else assert(ret<0);
    assert(!memcmp(&before,&state,sizeof(state)) && !memcmp(saved_kc,kc,sizeof(kc)) && !memcmp(saved_boot,boot,sizeof(boot)));
}
#define B XNU_DESC_STAGE_BOOT
#define T XNU_DESC_STAGE_TABLES
#define R XNU_DESC_STAGE_READY
int main(void)
{
    reset(B,true); check(B,0,true); /* initial available TSS */
    reset(B,false); check(B,0,true); /* captured busy TSS */
    reset(B,false); state.cr3=root_pa(CLONE); check(B,0,true);
    reset(B,false); state.cr3=root_pa(CLONE); kc[CLONE][SLOT(CANON,39)]|=AD; check(B,0,true);
    reset(B,false); state.cr3=root_pa(CLONE); kc[CLONE][240]=0x1003; check(B,0,false);
    reset(B,false); state.cr3=root_pa(CLONE); ledger.desc.smoke_root=0; check(B,0,false);
    reset(B,false); state.cr3=root_pa(ROOT); check(B,0,false);
    reset(B,false); check(B,root_pa(ROOT),false);
    reset(B,false); state.cr3|=1; check(B,0,false);
    reset(B,false); boot[3][SLOT(CANON+TSS*PG,12)] = root_pa(IDT)|PW;check(B,0,false);
    reset(B,false); boot[2][SLOT(CANON,21)] = root_pa(C_PT)|PW;check(B,0,false);
    reset(B,false); boot[3][SLOT(CANON,12)] &=~2ULL;check(B,0,false);
    reset(B,false); gdt()[XNU_GUEST_TR+5]=0x89;check(B,0,false); /* captured state not active */
    reset(B,true); gdt()[XNU_GUEST_TR+5]=0x8b;check(B,0,false);
    reset(B,false); state.tss_access=0xff;check(B,0,false);
    reset(B,false); state.cs=0x10;check(B,0,false);
    reset(B,false); state.ss=0x18;check(B,0,false);
    reset(B,false); state.ss=0;check(B,0,true);
    reset(B,false); state.ldtr=XNU_GUEST_LDTR;check(B,0,false);
    reset(B,false); state.idt_limit++;check(B,0,false);
    reset(B,false); state.ds=1;check(B,0,false);
    reset(B,false); state.es=1;check(B,0,false);
    reset(B,false); state.fs_sel=1;check(B,0,false);
    reset(B,false); state.gs_sel=1;check(B,0,false);
    reset(B,false); state.gdt_limit--;check(B,0,false);
    reset(B,false); ledger.desc.tss=ledger.desc.gdt;check(B,0,false);
    reset(B,false); ledger.desc.early_idt=ledger.desc.image_size;check(B,0,false);
    reset(B,false); ledger.desc.ldt++;check(B,0,false);
    reset(B,false); ledger.desc.boot_pt_pa=ledger.arena_pa;check(B,0,false);
    reset(B,false); ledger.expected.pa[0]=BOOT_PA;check(B,0,false);
    reset(B,false); ledger.desc.smoke_root=ledger.desc.gdt+PG;check(B,0,false);
    reset(B,false); check(3,0,false);
    reset(T,false); check(T,root_pa(ROOT),true);
    reset(T,false); check(T,0,false);
    reset(T,false); check(T,root_pa(ROOT)+PG,false);
    reset(T,false); state.cr3=root_pa(CLONE);check(T,state.cr3,false);
    reset(T,false); state.gdt_base=DBLMAP;check(T,root_pa(ROOT),false);
    reset(T,false); kc[C_PT][SLOT(CANON+EARLY_IDT*PG,12)] = root_pa(IDT)|PW;check(T,root_pa(ROOT),false);
    reset(R,false); check(R,root_pa(ROOT),true);
    reset(R,false); state.idt_limit--;check(R,root_pa(ROOT),false);
    reset(R,false); state.ldtr=0;check(R,root_pa(ROOT),false);
    reset(R,false); state.gdt_base=CANON;check(R,root_pa(ROOT),false);
    reset(R,false); state.idt_base+=PG;check(R,root_pa(ROOT),false);
    reset(R,false); sysdesc(XNU_GUEST_LDTR,CANON+LDT*PG,XNU_LDT_SIZE-1,0x82);check(R,root_pa(ROOT),false);
    reset(R,false); sysdesc(XNU_GUEST_LDTR,DBLMAP+LDT*PG,XNU_LDT_SIZE,0x82);check(R,root_pa(ROOT),false);
    reset(R,false); sysdesc(XNU_GUEST_TR,CANON+TSS*PG,XNU_TSS_SIZE-1,0x8b);check(R,root_pa(ROOT),false);
    for(unsigned i=GDT;i<=LDT;i++){
        if(i==EARLY_IDT)continue;
        reset(R,false);kc[A_PT][SLOT(DBLMAP+i*PG,12)] &=~NX;check(R,root_pa(ROOT),false);
        reset(R,false);kc[A_PT][SLOT(DBLMAP+i*PG,12)] &=~2ULL;check(R,root_pa(ROOT),false);
        reset(R,false);kc[A_PT][SLOT(DBLMAP+i*PG,12)] = root_pa(CLONE)|PW|NX;check(R,root_pa(ROOT),false);
    }
    reset(R,false);kc[C_PT][SLOT(CANON+GDT*PG,12)] &=~2ULL;check(R,root_pa(ROOT),false);
    reset(R,false);kc[A_PT][SLOT(DBLMAP+IDT*PG,12)] |=4;check(R,root_pa(ROOT),false);
    puts("PASS: guest descriptor BOOT/clone/TABLES/READY ownership, exact stage roots, TSS state, canonical RW and uniform NX DBLMAP; no mutation on failure");
    return 0;
}
