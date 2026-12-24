/* SPDX-License-Identifier: APSL-2.0 */
#define _GNU_SOURCE
/* Test the actual host dispatcher guard and live guest-root verifier, using
 * synthetic page tables and two distinct userspace mappings of the same
 * owned arena file. This is not a VM or an isolation boundary. */
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "../fki-ko/fki_rng_bounce.h"
#include "../xnu-ko/guest_rng_verify.h"

#define PG 4096ULL
#define RW 3ULL
#define NX (1ULL<<63)
#define VA 0xffffff8000100000ULL
#define KC_PA 0x10100000ULL
#define BOOT_PA 0x30000000ULL
#define SLOT(va, shift) (((va)>>(shift))&511ULL)
#define RNG_PAGE 6U
#define TOKEN_BYTES 8U
#define PAYLOAD_BYTES (PG-TOKEN_BYTES)
#define CLONE_PAGE 5U
#define IMAGE_PAGES 9U
#define ROOT_PAGE IMAGE_PAGES
#define KC_PAGES (IMAGE_PAGES+4U)
#define KC_BYTES (KC_PAGES*PG)
#define BOOT_BYTES (4*PG)

static unsigned char *host, *guest;
static void *host_reservation, *guest_reservation;
static _Alignas(4096) uint64_t boot_pt[4][512];
static unsigned char saved[KC_BYTES], boot_saved[BOOT_BYTES];
static struct xnu_kernel_tables_snapshot ledger;
static struct fki_x86_state capture;
static unsigned int fills, expected_len, pattern_seed;
static uint64_t *leaf_boot, *leaf_live;

static void *guarded_alias(int fd, void **reservation)
{
    void *base=mmap(NULL, KC_BYTES+2*PG, PROT_NONE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    assert(base!=MAP_FAILED);
    void *p=mmap((unsigned char *)base+PG, KC_BYTES, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_FIXED, fd, 0);
    assert(p!=(void *)MAP_FAILED && p==(unsigned char *)base+PG);
    *reservation=base;
    return p;
}

static unsigned char pattern(unsigned int i) { return (unsigned char)(pattern_seed + 37U*i + (i>>8)); }
static int fill(void *buf,unsigned int len)
{
    assert(buf==host+RNG_PAGE*PG+TOKEN_BYTES && len==expected_len && len>0 && len<=PAYLOAD_BYTES);
    ++fills;
    for(unsigned int i=0;i<len;i++) ((unsigned char *)buf)[i]=pattern(i);
    return 0;
}
static int never_fill(void *buf,unsigned int len) { (void)buf; (void)len; abort(); }
static int fail_fill(void *buf,unsigned int len) {
    assert(buf==host+RNG_PAGE*PG+TOKEN_BYTES && len==16);
    return -ERANGE; /* trusted callback rejects before any write */
}
static int deny_mapping(const struct xnu_kernel_tables_snapshot *l,const struct fki_x86_state *state,uint64_t root,unsigned int stage)
{
    (void)l; (void)state; (void)root; (void)stage;
    return -EFAULT;
}

static void map_all(uint64_t *pml4,uint64_t base_pa,uint64_t *pdpt,uint64_t *pd,uint64_t *pt,uint64_t leaf_flags)
{
    pml4[SLOT(VA,39)]=(base_pa+PG)|RW;
    pdpt[SLOT(VA,30)]=(base_pa+2*PG)|RW;
    pd[SLOT(VA,21)]=(base_pa+3*PG)|RW;
    for(unsigned int i=0;i<IMAGE_PAGES;i++) pt[SLOT(VA+i*PG,12)]=(KC_PA+i*PG)|leaf_flags;
}
static void reset(void)
{
    assert(!mprotect(host,KC_BYTES,PROT_READ|PROT_WRITE));
    assert(!mprotect(guest,KC_BYTES,PROT_READ|PROT_WRITE));
    memset(host,0xa5,KC_BYTES); memset(boot_pt,0,sizeof(boot_pt));
    memset(host+ROOT_PAGE*PG,0,4*PG);
    memset(&ledger,0,sizeof(ledger)); memset(&capture,0,sizeof(capture));
    ledger.kc_va=host; ledger.kc_pa=KC_PA; ledger.kc_size=KC_BYTES;
    ledger.tail_offset=IMAGE_PAGES*PG; ledger.arena_pa=0x10000000ULL; ledger.arena_size=128ULL<<20;
    ledger.expected.count=1; ledger.expected.va[0]=0xffffffffc1000000ULL; ledger.expected.pa[0]=0x40000000ULL;
    ledger.desc.boot_pt_va=boot_pt; ledger.desc.boot_pt_pa=BOOT_PA; ledger.desc.boot_pt_size=BOOT_BYTES;
    ledger.desc.image_base=VA; ledger.desc.image_size=IMAGE_PAGES*PG;
    ledger.desc.gdt=0; ledger.desc.tss=PG; ledger.desc.early_idt=2*PG;
    ledger.desc.idt=3*PG; ledger.desc.ldt=4*PG; ledger.desc.smoke_root=CLONE_PAGE*PG;
    ledger.rng_offset=RNG_PAGE*PG; ledger.verify_rng=xnu_rng_verify_guest;
    map_all(boot_pt[0],BOOT_PA,boot_pt[1],boot_pt[2],boot_pt[3],RW);
    uint64_t *live=(uint64_t *)(host+ROOT_PAGE*PG);
    map_all(live,KC_PA+ROOT_PAGE*PG,live+512,live+1024,live+1536,RW|NX);
    leaf_boot=&boot_pt[3][SLOT(VA+RNG_PAGE*PG,12)];
    leaf_live=&live[1536+SLOT(VA+RNG_PAGE*PG,12)];
    memcpy(host+CLONE_PAGE*PG,boot_pt[0],PG);
    memset(host+RNG_PAGE*PG,0,TOKEN_BYTES);
    capture.cr3=BOOT_PA;
    fills=expected_len=0; pattern_seed=23;
    assert(xnu_desc_layout_valid(&ledger));
}

static void expect(int success,const struct xnu_kernel_tables_snapshot *l,const struct fki_x86_state *s,uint64_t root,unsigned int stage,unsigned long call,unsigned long a1,unsigned long a2,int (*writer)(void *,unsigned int))
{
    memcpy(saved,host,KC_BYTES); memcpy(boot_saved,boot_pt,BOOT_BYTES);
    unsigned int previous=fills;
    expected_len=(unsigned int)a1;
    /* Simulate guest-only virtual addresses being inaccessible in Linux's
     * CR3. The registered host alias remains writable. */
    assert(!mprotect(guest,KC_BYTES,PROT_NONE));
    int rc=fki_rng_bounce(l,s,root,stage,call,a1,a2,writer);
    assert(!mprotect(guest,KC_BYTES,PROT_READ|PROT_WRITE));
    if(success) {
        assert(rc==0 && fills==previous+1);
        uint64_t completion=((uint64_t)call<<32)|a1;
        memcpy(saved+RNG_PAGE*PG,&completion,TOKEN_BYTES);
        for(unsigned int i=0;i<a1;i++) saved[RNG_PAGE*PG+TOKEN_BYTES+i]=pattern(i);
    } else assert(rc<0 && fills==previous);
    /* Complete arena, including adjacent descriptor pages and every table,
     * is unchanged except the exact requested prefix of the dedicated page. */
    assert(!memcmp(saved,host,KC_BYTES));
    assert(!memcmp(saved,guest,KC_BYTES));
    assert(!memcmp(boot_saved,boot_pt,BOOT_BYTES));
}
#define OK(n,root,stage) expect(1,&ledger,&capture,root,stage,LINUX64_CALL_RANDOM,n,0,fill)
#define BAD(n,a2,root,stage) expect(0,&ledger,&capture,root,stage,LINUX64_CALL_RANDOM,n,a2,never_fill)

int main(void)
{
    int fd=memfd_create("rng-bounce-fixture",MFD_CLOEXEC);
    assert(fd>=0 && !ftruncate(fd,KC_BYTES));
    host=guarded_alias(fd,&host_reservation);
    guest=guarded_alias(fd,&guest_reservation);
    assert(host!=guest && !close(fd));

    /* Realistic request lengths. Random material only in shared memory,
     * never status; changing the deterministic test entropy cannot change
     * the success code. */
    const unsigned int lengths[]={1,8,16,32,64,128,255,257,PAYLOAD_BYTES-1,PAYLOAD_BYTES};
    for(unsigned int i=0;i<sizeof(lengths)/sizeof(lengths[0]);i++) {
        reset(); pattern_seed=i+1; OK(lengths[i],0,XNU_DESC_STAGE_BOOT);
    }
    reset(); capture.cr3=KC_PA+CLONE_PAGE*PG; OK(PAYLOAD_BYTES,0,XNU_DESC_STAGE_BOOT);
    reset(); uint64_t live=KC_PA+ROOT_PAGE*PG; capture.cr3=live; OK(257,live,XNU_DESC_STAGE_TABLES);
    reset(); capture.cr3=live; OK(PAYLOAD_BYTES,live,XNU_DESC_STAGE_READY);
    reset(); capture.cr3=live; *leaf_live&=~NX; OK(16,live,XNU_DESC_STAGE_READY);
    reset(); capture.cr3=live; *leaf_live|=0x60; OK(8,live,XNU_DESC_STAGE_READY);

    reset(); BAD(0,0,0,XNU_DESC_STAGE_BOOT); BAD(PAYLOAD_BYTES+1,0,0,XNU_DESC_STAGE_BOOT); BAD(PG,0,0,XNU_DESC_STAGE_BOOT);
    BAD(ULONG_MAX,0,0,XNU_DESC_STAGE_BOOT); BAD(1,1,0,XNU_DESC_STAGE_BOOT);
    BAD((unsigned long)(guest+RNG_PAGE*PG),8,0,XNU_DESC_STAGE_BOOT); /* old pointer ABI */
    BAD((unsigned long)(host+RNG_PAGE*PG),8,0,XNU_DESC_STAGE_BOOT);
    BAD(8,0,0,XNU_DESC_STAGE_READY+1);
    expect(0,NULL,&capture,0,XNU_DESC_STAGE_BOOT,LINUX64_CALL_RANDOM,8,0,never_fill);
    expect(0,&ledger,NULL,0,XNU_DESC_STAGE_BOOT,LINUX64_CALL_RANDOM,8,0,never_fill);
    expect(0,&ledger,&capture,0,XNU_DESC_STAGE_BOOT,LINUX64_CALL_RANDOM,8,0,NULL);
    ledger.verify_rng=NULL; BAD(8,0,0,XNU_DESC_STAGE_BOOT);
    reset(); ledger.verify_rng=deny_mapping; BAD(8,0,0,XNU_DESC_STAGE_BOOT);

    reset(); expect(1,&ledger,&capture,0,XNU_DESC_STAGE_BOOT,LINUX64_CALL_WALLCLOCK,16,0,fill);
    /* Completion token is not entropy and never returned as status. A stale
     * or duplicate request cannot overwrite an unconsumed result. */
    BAD(8,0,0,XNU_DESC_STAGE_BOOT);
    reset(); expect(0,&ledger,&capture,0,XNU_DESC_STAGE_BOOT,LINUX64_CALL_WALLCLOCK,15,0,never_fill);
    expect(0,&ledger,&capture,0,XNU_DESC_STAGE_BOOT,LINUX64_CALL_WALLCLOCK,17,0,never_fill);
    expect(0,&ledger,&capture,0,XNU_DESC_STAGE_BOOT,LINUX64_CALL_WALLCLOCK,16,1,never_fill);
    expect(0,&ledger,&capture,0,XNU_DESC_STAGE_BOOT,0,8,0,never_fill);
    expect(0,&ledger,&capture,0,XNU_DESC_STAGE_BOOT,ULONG_MAX,8,0,never_fill);
    reset(); host[RNG_PAGE*PG]=0xff; BAD(8,0,0,XNU_DESC_STAGE_BOOT);
    reset(); host[RNG_PAGE*PG+7]=0xff; BAD(8,0,0,XNU_DESC_STAGE_BOOT);

    reset(); expect(0,&ledger,&capture,0,XNU_DESC_STAGE_BOOT,LINUX64_CALL_WALLCLOCK,16,0,fail_fill);
    assert(fki_rng_bounce(&ledger,&capture,0,XNU_DESC_STAGE_BOOT,LINUX64_CALL_WALLCLOCK,16,0,fail_fill)==-ERANGE);
    assert(!memcmp(saved,host,KC_BYTES));

    /* BOOT only accepts the trusted root or explicitly proven clone. */
    reset(); BAD(8,0,live,XNU_DESC_STAGE_BOOT);
    capture.cr3=BOOT_PA+PG; BAD(8,0,0,XNU_DESC_STAGE_BOOT);
    capture.cr3=BOOT_PA|1; BAD(8,0,0,XNU_DESC_STAGE_BOOT);
    capture.cr3=KC_PA+CLONE_PAGE*PG;
    ((uint64_t *)(host+CLONE_PAGE*PG))[0]^=1; BAD(8,0,0,XNU_DESC_STAGE_BOOT);
    reset(); capture.cr3=KC_PA+CLONE_PAGE*PG; ledger.desc.smoke_root=0; BAD(8,0,0,XNU_DESC_STAGE_BOOT);
    reset(); capture.cr3=live; BAD(8,0,0,XNU_DESC_STAGE_TABLES); BAD(8,0,live+PG,XNU_DESC_STAGE_READY);
    capture.cr3=BOOT_PA; BAD(8,0,BOOT_PA,XNU_DESC_STAGE_READY); /* wrong table allocation */

    /* Incorrect physical mapping, user/readonly/invalid/cache/large-page
     * entries, and table pointers outside the owned bootstrap allocations. */
    const uint64_t bad_bits[]={4,8,16,0x80,0x100,1ULL<<62};
    for(unsigned int i=0;i<sizeof(bad_bits)/sizeof(bad_bits[0]);i++) {
        reset(); *leaf_boot|=bad_bits[i]; BAD(8,0,0,XNU_DESC_STAGE_BOOT);
        reset(); capture.cr3=live; *leaf_live|=bad_bits[i]; BAD(8,0,live,XNU_DESC_STAGE_READY);
    }
    reset(); *leaf_boot|=NX; BAD(8,0,0,XNU_DESC_STAGE_BOOT);
    reset(); *leaf_boot&=~1ULL; BAD(8,0,0,XNU_DESC_STAGE_BOOT);
    reset(); *leaf_boot&=~2ULL; BAD(8,0,0,XNU_DESC_STAGE_BOOT);
    reset(); *leaf_boot=(KC_PA+(RNG_PAGE+1)*PG)|RW; BAD(8,0,0,XNU_DESC_STAGE_BOOT);
    reset(); *leaf_boot=ledger.expected.pa[0]|RW; BAD(8,0,0,XNU_DESC_STAGE_BOOT);
    reset(); boot_pt[0][SLOT(VA,39)]=KC_PA|RW; BAD(8,0,0,XNU_DESC_STAGE_BOOT);
    reset(); boot_pt[2][SLOT(VA,21)]|=0x80; BAD(8,0,0,XNU_DESC_STAGE_BOOT);
    reset(); capture.cr3=live; *leaf_live&=~2ULL; BAD(8,0,live,XNU_DESC_STAGE_READY);
    reset(); capture.cr3=live; *leaf_live=(KC_PA+RNG_PAGE*PG+PG)|RW|NX; BAD(8,0,live,XNU_DESC_STAGE_READY);
    reset(); capture.cr3=live; ((uint64_t *)(host+ROOT_PAGE*PG))[SLOT(VA,39)]=BOOT_PA|RW; BAD(8,0,live,XNU_DESC_STAGE_READY);

    /* Exactly one dedicated contained page, never a descriptor, cloned
     * root, scratch/table page or any explicit host-map alias. */
    const uint64_t bad_offsets[]={0,PG,2*PG,3*PG,4*PG,CLONE_PAGE*PG,RNG_PAGE*PG+1,IMAGE_PAGES*PG,UINT64_MAX};
    for(unsigned int i=0;i<sizeof(bad_offsets)/sizeof(bad_offsets[0]);i++) {
        reset(); ledger.rng_offset=bad_offsets[i]; BAD(8,0,0,XNU_DESC_STAGE_BOOT);
    }
    reset(); ledger.desc.image_size=RNG_PAGE*PG+PG-1; BAD(8,0,0,XNU_DESC_STAGE_BOOT);
    reset(); ledger.tail_offset=RNG_PAGE*PG; BAD(8,0,0,XNU_DESC_STAGE_BOOT);
    reset(); ledger.kc_va=host+1; BAD(8,0,0,XNU_DESC_STAGE_BOOT);
    reset(); ledger.expected.va[0]=VA+RNG_PAGE*PG; BAD(8,0,0,XNU_DESC_STAGE_BOOT);
    reset(); ledger.expected.pa[0]=KC_PA+RNG_PAGE*PG; BAD(8,0,0,XNU_DESC_STAGE_BOOT);
    reset(); ledger.kc_pa=ledger.arena_pa-PG; BAD(8,0,0,XNU_DESC_STAGE_BOOT);

    assert(!munmap(guest_reservation,KC_BYTES+2*PG));
    assert(!munmap(host_reservation,KC_BYTES+2*PG));
    puts("PASS: RNG shared bounce live-root validation, distinct domains, exact bounded fill and no writes on rejection");
    return 0;
}
