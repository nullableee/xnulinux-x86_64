/* Private host userspace fixture. Real repo snapshot + boot-PT verifier. */
#define _GNU_SOURCE
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <stdint.h>
#include "fki_task_roots.h"

#define P XNU_TR_PAGE
#define MB (1ULL << 20)
#define A_PA 0x08000000ULL
#define A_SIZE (128ULL * MB)
#define DUMMY_IMAGE (16ULL * MB)
#define KC_PA (A_PA + MB)
#define KC_SIZE (DUMMY_IMAGE + XNU_TR_SCRATCH)
#define SCRATCH (KC_PA + DUMMY_IMAGE)
#define FREE (KC_PA + KC_SIZE)
#define END (A_PA + A_SIZE)
#define KERNEL_ROOT SCRATCH
#define STACK_VA 0xffffcbbd40010000ULL
#define MODULE_VA 0xffffffffc0607000ULL
#define METADATA_VA (0xffffff8000000000ULL+A_PA)
#define SLOT(v) (((v)>>39)&511ULL)

struct fixture {
    unsigned char *guard, *arena;
    struct xnu_kernel_tables_snapshot l;
    struct xnu_task_root_registry r;
    unsigned int scratch_count;
    uint64_t *stack_leaf;
};

static uint64_t *raw_page(struct fixture *f, uint64_t pa)
{
    assert(pa>=A_PA && pa<END && !(pa&(P-1)));
    return (uint64_t *)(f->arena+(pa-A_PA));
}
static uint64_t *page(struct fixture *f, uint64_t pa)
{
    uint64_t *v=raw_page(f,pa);
    assert(mprotect(v,P,PROT_READ|PROT_WRITE)==0);
    memset(v,0,P);
    return v;
}
static void ro(uint64_t *p)
{
    assert(mprotect(p,P,PROT_READ)==0);
}
static void change(uint64_t *p, unsigned int i, uint64_t val)
{
    assert(i<512);
    assert(mprotect(p,P,PROT_READ|PROT_WRITE)==0);
    p[i]=val;
    ro(p);
}
static uint64_t alloc_scratch(struct fixture *f)
{
    uint64_t pa=SCRATCH+P*(++f->scratch_count);
    assert(pa+P<=FREE);
    (void)page(f,pa);
    return pa;
}
static uint64_t *map4(struct fixture *f, uint64_t va, uint64_t pa)
{
    uint64_t *t=raw_page(f,KERNEL_ROOT);
    int sh;
    for(sh=39; sh>12; sh-=9) {
        uint64_t *entry=t+((va>>sh)&511);
        if (!*entry)
            *entry=alloc_scratch(f)|3;
        assert((*entry&~XNU_TR_PFN)==3);
        t=raw_page(f,*entry&XNU_TR_PFN);
    }
    t[(va>>12)&511]=pa|3;
    return t+((va>>12)&511);
}
static void setup(struct fixture *f)
{
    memset(f,0,sizeof(*f));
    f->guard=mmap(NULL,A_SIZE+2*P,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(f->guard!=MAP_FAILED);
    f->arena=f->guard+P;
    f->l=(struct xnu_kernel_tables_snapshot){
        .kc_va=raw_page(f,KC_PA),.arena_va=f->arena,.kc_pa=KC_PA,.kc_size=KC_SIZE,
        .tail_offset=DUMMY_IMAGE,.arena_pa=A_PA,.arena_size=A_SIZE,
        .smoke_exec_ramdisk=1,.expected={
            .count=3,.va={STACK_VA,MODULE_VA,METADATA_VA},
            .pa={0x60000000ULL,0x60001000ULL,A_PA}
        }
    };
    (void)page(f,KERNEL_ROOT);
    f->stack_leaf=map4(f,STACK_VA,f->l.expected.pa[0]);
    (void)map4(f,MODULE_VA,f->l.expected.pa[1]);
    (void)map4(f,METADATA_VA,f->l.expected.pa[2]);
    uint64_t *k=raw_page(f,KERNEL_ROOT);
    k[XNU_TR_DBLMAP]=alloc_scratch(f)|3|XNU_TR_AD;
    k[XNU_TR_PHYSMAP]=alloc_scratch(f)|3|XNU_TR_NX;
    /* Native pmap_expand_pml4 basement may use a reclaimed scratch or
     * allocated managed tail frame. No dereference of this PDPT. */
    k[XNU_TR_KEXT]=0;
    for(unsigned int i=0;i<=f->scratch_count;i++)
        ro(raw_page(f,SCRATCH+i*P));
}
static void close_fixture(struct fixture *f)
{
    assert(munmap(f->guard,A_SIZE+2*P)==0);
}
static void make_pair(struct fixture *f, uint64_t fa, uint64_t ua)
{
    uint64_t *fr=page(f,fa), *ur=page(f,ua);
    const uint64_t *k=raw_page(f,KERNEL_ROOT);
    memcpy(fr+256,k+256,256*sizeof(uint64_t));
    ur[XNU_TR_DBLMAP]=k[XNU_TR_DBLMAP];
    /* Each root can acquire A/D independently. */
    fr[SLOT(STACK_VA)]^=XNU_TR_AD;
    ur[XNU_TR_DBLMAP]^=XNU_TR_AD;
    ro(fr);
    ro(ur);
}

static unsigned checks;
#define OK(expr) do {int e=(expr); if(e) {fprintf(stderr,"line %d %s -> %d\n",__LINE__,#expr,e);abort();} checks++;} while(0)
#define BAD(expr) do {int e=(expr); if(!e) {fprintf(stderr,"line %d unexpectedly accepted %s\n",__LINE__,#expr);abort();} checks++;} while(0)
#define REG_BAD(f,expr) do {struct xnu_task_root_registry before=(f)->r; BAD(expr);assert(!memcmp(&before,&(f)->r,sizeof(before)));} while(0)
#define CERT_BAD(f,cr3) do {struct xnu_task_root_cert c, before;memset(&c,0xa5,sizeof(c));before=c;BAD(xnu_tr_certify(&(f)->r,(cr3),&c));assert(!memcmp(&c,&before,sizeof(c)));}while(0)
#define PIN(f) xnu_tr_pin_boot(&(f)->r,&(f)->l,(f)->arena,KERNEL_ROOT,KERNEL_ROOT,XNU_DESC_STAGE_TABLES)
#define INIT(f) xnu_tr_init(&(f)->r,&(f)->l,(f)->arena,KERNEL_ROOT,KERNEL_ROOT,XNU_DESC_STAGE_READY)
#define READY(f) do { OK(PIN(f)); change(raw_page((f),KERNEL_ROOT),XNU_TR_KEXT,(END-P)|7); OK(INIT(f)); }while(0)
#define REGISTER(f,fa,ua) xnu_tr_register(&(f)->r,KERNEL_ROOT,KERNEL_ROOT,(fa),(ua))
#define UNREGISTER(f,fa,ua) xnu_tr_unregister(&(f)->r,KERNEL_ROOT,KERNEL_ROOT,(fa),(ua))

static void geometry_and_kernel(void)
{
    struct fixture f;
    setup(&f);
    struct xnu_kernel_tables_snapshot good = f.l;
    struct xnu_task_root_registry z={0};
    uint64_t *k=raw_page(&f,KERNEL_ROOT);

    REG_BAD(&f,xnu_tr_pin_boot(&f.r,&f.l,f.arena,KERNEL_ROOT,KERNEL_ROOT,XNU_DESC_STAGE_BOOT));
    REG_BAD(&f,xnu_tr_pin_boot(&f.r,&f.l,f.arena,KERNEL_ROOT,KERNEL_ROOT,XNU_DESC_STAGE_READY));
    REG_BAD(&f,xnu_tr_pin_boot(&f.r,&f.l,f.arena,KERNEL_ROOT,KERNEL_ROOT+P,XNU_DESC_STAGE_TABLES));
    REG_BAD(&f,xnu_tr_pin_boot(&f.r,&f.l,f.arena,KERNEL_ROOT+1,KERNEL_ROOT+1,XNU_DESC_STAGE_TABLES));
    REG_BAD(&f,xnu_tr_pin_boot(&f.r,&f.l,f.arena,FREE,FREE,XNU_DESC_STAGE_TABLES));
    REG_BAD(&f,xnu_tr_pin_boot(&f.r,&f.l,f.arena,KC_PA,KC_PA,XNU_DESC_STAGE_TABLES));
    REG_BAD(&f,xnu_tr_pin_boot(&f.r,&f.l,f.arena,END,END,XNU_DESC_STAGE_TABLES));
    REG_BAD(&f,xnu_tr_pin_boot(&f.r,&f.l,NULL,KERNEL_ROOT,KERNEL_ROOT,XNU_DESC_STAGE_TABLES));
    REG_BAD(&f,xnu_tr_pin_boot(&f.r,&f.l,f.arena+P,KERNEL_ROOT,KERNEL_ROOT,XNU_DESC_STAGE_TABLES));
    REG_BAD(&f,xnu_tr_pin_boot(&f.r,&f.l,(void *)(UINTPTR_MAX-P+1),KERNEL_ROOT,KERNEL_ROOT,XNU_DESC_STAGE_TABLES));

#define L_BAD(mutate) do {f.l=good;mutate;REG_BAD(&f,PIN(&f));f.l=good;}while(0)
    L_BAD(f.l.smoke_exec_ramdisk=0);
    L_BAD(f.l.smoke_exec_ramdisk=2);
    L_BAD(f.l.smoke_ramdisk=1);
    L_BAD(f.l.smoke_storage_transport=1);
    L_BAD(f.l.smoke_fat_diag=1);
    L_BAD(f.l.smoke_fat_diag=2);
    L_BAD(f.l.arena_size=0);
    L_BAD(f.l.arena_size=UINT64_MAX);
    L_BAD(f.l.arena_size=32*MB);
    L_BAD(f.l.arena_pa+=P);
    L_BAD(f.l.arena_pa=XNU_TR_ARENA_LIMIT);
    L_BAD(f.l.kc_size+=P);
    L_BAD(f.l.kc_va=(void *)((uintptr_t)f.l.kc_va+P));
    L_BAD(f.l.expected.count=0);
    L_BAD(f.l.expected.count=LINUX64_HOST_MAP_MAX+1);
    L_BAD(f.l.expected.pad=1);
    L_BAD(f.l.expected.va[0]=0x1000);
    L_BAD(f.l.expected.va[0]=STACK_VA+1);
    L_BAD(f.l.expected.va[0]=UINT64_MAX & ~(P-1));
    L_BAD(f.l.expected.va[0]=((uint64_t)494<<39)|0xffff000000000000ULL);
    L_BAD(f.l.expected.va[0]=((uint64_t)495<<39)|0xffff000000000000ULL);
    L_BAD(f.l.expected.pa[0]=0);
    L_BAD(f.l.expected.pa[0]=A_PA-1);
    L_BAD(f.l.expected.pa[0]=KC_PA);
    L_BAD(f.l.expected.pa[0]=A_PA);
    L_BAD(f.l.expected.va[0]=f.l.expected.va[1]);
    L_BAD(f.l.expected.va[0]=((uint64_t)XNU_TR_DBLMAP<<39)|0xffff000000000000ULL);
    L_BAD(f.l.expected.va[0]=((uint64_t)XNU_TR_PHYSMAP<<39)|0xffff000000000000ULL);
    L_BAD(f.l.expected.va[0]=((uint64_t)XNU_TR_KEXT<<39)|0xffff000000000000ULL);
#undef L_BAD

#define P_BAD(i,value) do {uint64_t keep=k[(i)];change(k,(i),(value));REG_BAD(&f,PIN(&f));change(k,(i),keep);}while(0)
    P_BAD(0,3|FREE);
    P_BAD(256,0x20);
    P_BAD(300,3|SCRATCH);
    P_BAD(SLOT(STACK_VA),0);
    P_BAD(SLOT(STACK_VA),k[SLOT(STACK_VA)]|XNU_TR_USER);
    P_BAD(SLOT(STACK_VA),k[SLOT(STACK_VA)]|XNU_TR_NX);
    P_BAD(SLOT(STACK_VA),FREE|3);
    P_BAD(SLOT(STACK_VA),0x60000000ULL|3);
    P_BAD(SLOT(STACK_VA),k[XNU_TR_KERNEL]&~XNU_TR_AD);
    P_BAD(XNU_TR_KERNEL,KERNEL_ROOT|3);
    P_BAD(XNU_TR_DBLMAP,0);
    P_BAD(XNU_TR_DBLMAP,k[XNU_TR_DBLMAP]|XNU_TR_NX);
    P_BAD(XNU_TR_PHYSMAP,k[XNU_TR_PHYSMAP]&~XNU_TR_NX);
    P_BAD(XNU_TR_KEXT,(END-P)|7);
    P_BAD(XNU_TR_KEXT,KC_PA|7);
    P_BAD(XNU_TR_KEXT,0x60000000ULL|7);
#undef P_BAD
    /* Even matching upper tree topology is insufficient: use real old leaf verifier. */
    uint64_t stack_old=*f.stack_leaf;
    uint64_t *stack_table=(void *)((uintptr_t)f.stack_leaf&~(P-1));
    unsigned si=(unsigned)(f.stack_leaf-stack_table);
    change(stack_table,si,0x60002003ULL);
    REG_BAD(&f,PIN(&f));
    change(stack_table,si,stack_old);
    assert(!memcmp(&f.r,&z,sizeof(z)));
    REG_BAD(&f,INIT(&f)); /* no initial pin */
    OK(PIN(&f));
    OK(xnu_tr_pinned_kernel_live(&f.r));
    CERT_BAD(&f,KERNEL_ROOT); /* no task certificate before slot510 proof */
    REG_BAD(&f,PIN(&f));
    REG_BAD(&f,INIT(&f)); /* slot510 not yet allocated */
    change(k,XNU_TR_KEXT,(END-P)|3);
    BAD(xnu_tr_pinned_kernel_live(&f.r));
    REG_BAD(&f,INIT(&f)); /* missing native U/S */
    change(k,XNU_TR_KEXT,KC_PA|7);
    REG_BAD(&f,INIT(&f)); /* image, not managed table area */
    change(k,XNU_TR_KEXT,(END-P)|7);
    /* A replacement extra PDPT can have identical exact leaf translations,
     * but must fail the call210 top-level pin. */
    uint64_t old_extra=k[SLOT(STACK_VA)];
    uint64_t clone_pa=alloc_scratch(&f);
    uint64_t *clone=raw_page(&f,clone_pa);
    memcpy(clone,raw_page(&f,old_extra&XNU_TR_PFN),P);
    ro(clone);
    change(k,SLOT(STACK_VA),clone_pa|3);
    OK(xnu_tr_bridge_proof(&f.r.view));
    BAD(xnu_tr_pinned_kernel_live(&f.r));
    REG_BAD(&f,INIT(&f));
    change(k,SLOT(STACK_VA),old_extra^XNU_TR_AD);
    OK(INIT(&f));
    REG_BAD(&f,INIT(&f));
    struct xnu_task_root_cert c;
    OK(xnu_tr_certify(&f.r,KERNEL_ROOT,&c));
    assert(c.kind==XNU_TR_KIND_KERNEL && c.generation==0 && c.actual_root==KERNEL_ROOT && c.canonical_root==KERNEL_ROOT);
    OK(xnu_tr_cert_still_current(&f.r,&c,KERNEL_ROOT));
    change(k,SLOT(STACK_VA),k[SLOT(STACK_VA)]^XNU_TR_AD);
    OK(xnu_tr_cert_still_current(&f.r,&c,KERNEL_ROOT));
    change(k,SLOT(STACK_VA),k[SLOT(STACK_VA)]|XNU_TR_USER);
    CERT_BAD(&f,KERNEL_ROOT);
    change(k,SLOT(STACK_VA),k[SLOT(STACK_VA)]&~XNU_TR_USER);
    change(k,XNU_TR_KERNEL,k[XNU_TR_KERNEL]^P);
    CERT_BAD(&f,KERNEL_ROOT);
    change(k,XNU_TR_KERNEL,k[XNU_TR_KERNEL]^P);
    change(stack_table,si,stack_old|4);
    CERT_BAD(&f,KERNEL_ROOT);
    change(stack_table,si,stack_old);
    OK(xnu_tr_cert_still_current(&f.r,&c,KERNEL_ROOT));
    xnu_tr_reset_quiescent(&f.r);
    assert(!memcmp(&f.r,&z,sizeof(z)));
    CERT_BAD(&f,KERNEL_ROOT);
    close_fixture(&f);
}

static void pair_lifecycle(void)
{
    struct fixture f;
    setup(&f);
    const uint64_t F=FREE, U=FREE+P, F2=FREE+2*P, U2=FREE+3*P,
        CHILD=FREE+0x100000, TOP=FREE+0x200000;
    uint64_t *fr,*ur;
    struct xnu_task_root_cert c, other;
    READY(&f);
    make_pair(&f,F,U);
    make_pair(&f,F2,U2);
    fr=raw_page(&f,F);
    ur=raw_page(&f,U);

    /* Unknown roots remain unmapped (PROT_NONE) and must not be dereferenced. */
    CERT_BAD(&f,F);
    CERT_BAD(&f,CHILD);
    CERT_BAD(&f,END);
    CERT_BAD(&f,0x60000000ULL);
    CERT_BAD(&f,0);
    CERT_BAD(&f,F|1);
    CERT_BAD(&f,F|XNU_TR_NX);
    REG_BAD(&f,REGISTER(&f,F,F));
    REG_BAD(&f,REGISTER(&f,KERNEL_ROOT,U));
    REG_BAD(&f,REGISTER(&f,KC_PA,U));
    REG_BAD(&f,REGISTER(&f,A_PA,U));
    REG_BAD(&f,REGISTER(&f,FREE-P,U));
    REG_BAD(&f,REGISTER(&f,F,FREE-P));
    REG_BAD(&f,REGISTER(&f,F,0x60000000ULL));
    REG_BAD(&f,REGISTER(&f,F,END));
    REG_BAD(&f,REGISTER(&f,F+1,U));
    REG_BAD(&f,REGISTER(&f,F,U|XNU_TR_NX));
    REG_BAD(&f,REGISTER(&f,F,END-P)); /* native basement PDPT */
    REG_BAD(&f,xnu_tr_register(&f.r,F,0,F2,U2));
    REG_BAD(&f,xnu_tr_register(&f.r,KERNEL_ROOT,F2,F,U));

#define F_BAD(i,value) do{uint64_t keep=fr[(i)];change(fr,(i),(value));REG_BAD(&f,REGISTER(&f,F,U));change(fr,(i),keep);}while(0)
#define U_BAD(i,value) do{uint64_t keep=ur[(i)];change(ur,(i),(value));REG_BAD(&f,REGISTER(&f,F,U));change(ur,(i),keep);}while(0)
    F_BAD(0,CHILD|7);
    F_BAD(0,0x20);
    F_BAD(XNU_TR_KERNEL,0);
    F_BAD(SLOT(STACK_VA),0);
    F_BAD(SLOT(STACK_VA),fr[SLOT(STACK_VA)]|XNU_TR_USER);
    F_BAD(XNU_TR_DBLMAP,fr[XNU_TR_DBLMAP]^P);
    F_BAD(XNU_TR_PHYSMAP,fr[XNU_TR_PHYSMAP]&~XNU_TR_NX);
    F_BAD(300,TOP|3);
    U_BAD(0,CHILD|7);
    U_BAD(XNU_TR_KERNEL,fr[XNU_TR_KERNEL]);
    U_BAD(XNU_TR_PHYSMAP,fr[XNU_TR_PHYSMAP]);
    U_BAD(SLOT(STACK_VA),fr[SLOT(STACK_VA)]);
    U_BAD(XNU_TR_KEXT,fr[XNU_TR_KEXT]);
    U_BAD(XNU_TR_DBLMAP,ur[XNU_TR_DBLMAP]|XNU_TR_USER);
    U_BAD(XNU_TR_DBLMAP,0);
#undef F_BAD
#undef U_BAD

    OK(REGISTER(&f,F,U));
    assert(f.r.count==1 && f.r.last_generation==1);
    OK(xnu_tr_certify(&f.r,F,&c));
    assert(c.kind==XNU_TR_KIND_FULL && c.generation==1 && c.actual_root==F && c.canonical_root==KERNEL_ROOT);
    CERT_BAD(&f,U);
    REG_BAD(&f,REGISTER(&f,U,F2));
    REG_BAD(&f,REGISTER(&f,F2,F));
    REG_BAD(&f,REGISTER(&f,F,U));
    REG_BAD(&f,UNREGISTER(&f,U,F));
    REG_BAD(&f,UNREGISTER(&f,F,U2));
    REG_BAD(&f,xnu_tr_unregister(&f.r,F,0,F,U));
    REG_BAD(&f,xnu_tr_unregister(&f.r,KERNEL_ROOT,F,F,U));
    REG_BAD(&f,xnu_tr_unregister(&f.r,KERNEL_ROOT,U,F,U));

    /* Real user PML4 entries are mirrored. The child page stays PROT_NONE:
     * this stage must never dereference descendants, even on valid shape. */
    change(fr,0,CHILD|7|XNU_TR_AD);
    CERT_BAD(&f,F);
    change(ur,0,CHILD|7);
    OK(xnu_tr_cert_still_current(&f.r,&c,F));
    change(ur,0,CHILD|7|XNU_TR_NX);
    CERT_BAD(&f,F);
    change(ur,0,CHILD|7);
    change(fr,1,CHILD|7);
    change(ur,1,CHILD|7);
    CERT_BAD(&f,F); /* duplicate top-level child */
    change(fr,1,0);
    change(ur,1,0);
    change(fr,0,U|7);
    change(ur,0,U|7);
    CERT_BAD(&f,F);
    change(fr,0,A_PA|7);
    change(ur,0,A_PA|7);
    CERT_BAD(&f,F);
    change(fr,0,KC_PA|7);
    change(ur,0,KC_PA|7);
    CERT_BAD(&f,F);
    change(fr,0,(FREE-P)|7);
    change(ur,0,(FREE-P)|7);
    CERT_BAD(&f,F);
    change(fr,0,TOP|3);
    change(ur,0,TOP|3);
    CERT_BAD(&f,F);
    change(fr,0,0x60000000ULL|7);
    change(ur,0,0x60000000ULL|7);
    CERT_BAD(&f,F);
    change(fr,0,TOP|7|0x80);
    change(ur,0,TOP|7|0x80);
    CERT_BAD(&f,F);
    change(fr,0,CHILD|7);
    change(ur,0,CHILD|7);
    OK(xnu_tr_cert_still_current(&f.r,&c,F));

    /* No new root may reuse a registered pair's top-level child. No read
     * of candidate CHILD was needed; it is still intentionally inaccessible. */
    REG_BAD(&f,REGISTER(&f,CHILD,U2));
    REG_BAD(&f,REGISTER(&f,F2,CHILD));
    OK(xnu_tr_register(&f.r,F,F,F2,U2));
    OK(xnu_tr_certify(&f.r,F2,&other));
    assert(other.generation==2 && f.r.count==2);
    BAD(xnu_tr_cert_still_current(&f.r,&c,F2));
    REG_BAD(&f,xnu_tr_unregister(&f.r,F2,F,F,U));
    OK(xnu_tr_unregister(&f.r,F2,F2,F,U));
    CERT_BAD(&f,F);
    change(fr,0,0);
    change(ur,0,0);
    OK(REGISTER(&f,F,U));
    OK(xnu_tr_certify(&f.r,F,&other));
    assert(other.generation==3);
    BAD(xnu_tr_cert_still_current(&f.r,&c,F));
    OK(UNREGISTER(&f,F,U));
    OK(UNREGISTER(&f,F2,U2));
    assert(f.r.count==0 && f.r.last_generation==3);
    close_fixture(&f);
}

static void capacity(void)
{
    struct fixture f;
    setup(&f);
    READY(&f);
    for(unsigned i=0;i<XNU_TR_PAIRS;i++) {
        uint64_t fa=FREE+2*P*i,ua=fa+P;
        make_pair(&f,fa,ua);
        OK(REGISTER(&f,fa,ua));
        assert(f.r.count==i+1 && f.r.last_generation==i+1);
    }
    uint64_t fa=FREE+2*P*XNU_TR_PAIRS, ua=fa+P;
    make_pair(&f,fa,ua);
    REG_BAD(&f,REGISTER(&f,fa,ua));
    OK(UNREGISTER(&f,FREE,FREE+P));
    OK(REGISTER(&f,fa,ua));
    assert(f.r.count==XNU_TR_PAIRS && f.r.last_generation==XNU_TR_PAIRS+1);
    OK(UNREGISTER(&f,fa,ua));
    f.r.last_generation=UINT64_MAX;
    REG_BAD(&f,REGISTER(&f,fa,ua));
    xnu_tr_reset_quiescent(&f.r);
    assert(!f.r.count && !f.r.last_generation && !f.r.view.ledger);
    close_fixture(&f);
}
int main(void)
{
    geometry_and_kernel();
    pair_lifecycle();
    capacity();
    printf("PASS %u checks, real scratch bridge walker + guarded read-only arena, root registry %zu bytes; no descendant reads or VM\n",checks,sizeof(struct xnu_task_root_registry));
    return 0;
}
