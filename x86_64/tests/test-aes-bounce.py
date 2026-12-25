#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Exercise the actual bounded AES host implementation with a deterministic
OpenSSL EVP stand-in for the Linux kernel AES primitive. This uses synthetic
page tables and guarded *distinct* aliases, never a guest pointer, real disk,
entropy, or privileged execution. NIST SP 800-38A known-answer tests and EVP
CBC (separate from the production CBC chaining) verify both directions.
"""
import os
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
hook = (root/"fki-ko/xnu_hook_x86.c").read_text()
def extract(prefix):
    start = hook.index(prefix)
    return hook[start:hook.index("\n}",start)+2]
dispatch = "\n".join(extract(prefix) for prefix in (
    "static int fki_root_proof_pa(", "static const struct fki_x86_state *fki_bounded_capture(",
    "static int fki_aes_prepare(", "static void fki_aes_encrypt_block(",
    "static void fki_aes_decrypt_block(", "static void fki_aes_clear(",
    "static long fki_bounded_aes(",
))
start = hook.index("\tcase LINUX64_CALL_AES_CBC:",hook.index("long xnu_hook_x86("))
case = hook[start:hook.index("\n\n",start)]
assert "hx(" not in dispatch and "hx(" not in case
# Reuse the already-tested real bounded page-table fixture, not a bypassing
# verifier callback. Its own main is compiled under a distinct name.
source = r'''
#define main rng_fixture_main
#include "rng-bounce.c"
#undef main
#undef BAD
#undef OK
#include <openssl/evp.h>
#include <stdbool.h>
#include <stdarg.h>
#include "fki_aes_bounce.h"
#include "fki_disk_bounce.h"
#include "fki_task_roots.h"
#define KOFF 8u
#define IOFF 40u
#define DOFF 56u
#define MAXBLOCKS 32u
#define AES_ID 845u
#define DECRYPT 0x100u
_Static_assert(LINUX64_CALL_AES_CBC == AES_ID,"AES scalar code");

/* The Linux AES block primitive is replaced only for this userspace
 * fixture; real encryption/decryption is performed by OpenSSL EVP. The
 * production CBC loop (including chaining and in-place copy) is untouched. */
struct test_aes_key { unsigned char raw[32]; unsigned int len; };
static struct test_aes_key ctx;
static unsigned int prepares,encrypts,decrypts,clears;
static bool fail_prepare;
static int contains(const void *p,const unsigned char *base,size_t len) {
    uintptr_t x=(uintptr_t)p,b=(uintptr_t)base; return x>=b && x-b<len;
}
static void private_pointer(const void *p) {
    assert(p && !contains(p,host,KC_BYTES) && !contains(p,guest,KC_BYTES));
}
static const EVP_CIPHER *cipher(unsigned int n,bool cbc) {
    if(n==16) return cbc?EVP_aes_128_cbc():EVP_aes_128_ecb();
    if(n==24) return cbc?EVP_aes_192_cbc():EVP_aes_192_ecb();
    assert(n==32); return cbc?EVP_aes_256_cbc():EVP_aes_256_ecb();
}
static void evp_crypt(unsigned int len,bool dec,bool cbc,const unsigned char *key,
    const unsigned char *iv,const unsigned char *in,unsigned char *out,unsigned int bytes) {
    EVP_CIPHER_CTX *e=EVP_CIPHER_CTX_new(); int n=0,m=0; unsigned char tail[16];
    assert(e && EVP_CipherInit_ex(e,cipher(len,cbc),NULL,key,iv,!dec)==1);
    assert(EVP_CIPHER_CTX_set_padding(e,0)==1);
    assert(EVP_CipherUpdate(e,out,&n,in,(int)bytes)==1 && n==(int)bytes);
    assert(EVP_CipherFinal_ex(e,tail,&m)==1 && !m);
    EVP_CIPHER_CTX_free(e);
}
static int prepare(void *p,const unsigned char *key,unsigned int keylen) {
    struct test_aes_key *k=p;
    assert(k==&ctx); private_pointer(key); prepares++;
    assert(keylen==16||keylen==24||keylen==32);
    memset(k,0,sizeof(*k)); memcpy(k->raw,key,keylen); k->len=keylen;
    return fail_prepare?-EINVAL:0;
}
static void encrypt(const void *p,unsigned char *out,const unsigned char *in) {
    const struct test_aes_key *k=p; assert(k==&ctx); private_pointer(out);private_pointer(in);
    encrypts++; evp_crypt(k->len,false,false,k->raw,NULL,in,out,16);
}
static void decrypt(const void *p,unsigned char *out,const unsigned char *in) {
    const struct test_aes_key *k=p; assert(k==&ctx); private_pointer(out);private_pointer(in);
    decrypts++; evp_crypt(k->len,true,false,k->raw,NULL,in,out,16);
}
static void clear(void *p) {
    assert(p==&ctx); memset(p,0,sizeof(ctx));clears++;
}
static const struct fki_aes_ops ops={prepare,encrypt,decrypt,clear};
/* Compile the production Linux-library callback adapter and dispatch too.
 * Mock only the kernel primitive and private registration (the exact live
 * mapping proof is still exercised through the real immutable ledger). */
#define READ_ONCE(x) (x)
#define min_t(T,a,b) ((T)(a)<(T)(b)?(T)(a):(T)(b))
struct aes_key { unsigned char raw[32]; unsigned int len; };
static struct { struct { const struct xnu_kernel_tables_snapshot *ledger;
    uint64_t tables_root; unsigned int desc_stage; struct xnu_task_root_registry *task_roots; } state; } kernel_tables_registration;
static unsigned int trace_count, error_count;
static const struct fki_x86_state *fki_desc_last_guest(void) { return &capture; }
static int aes_preparekey(struct aes_key *k,const unsigned char *key,size_t len) {
    private_pointer(k);private_pointer(key);assert(len==16||len==24||len==32);
    memcpy(k->raw,key,len);k->len=(unsigned int)len;prepares++;
    return fail_prepare?-EINVAL:0;
}
static void aes_encrypt(const struct aes_key *k,unsigned char *out,const unsigned char *in) {
    private_pointer(k);private_pointer(out);private_pointer(in);encrypts++;
    evp_crypt(k->len,false,false,k->raw,NULL,in,out,16);
}
static void aes_decrypt(const struct aes_key *k,unsigned char *out,const unsigned char *in) {
    private_pointer(k);private_pointer(out);private_pointer(in);decrypts++;
    evp_crypt(k->len,true,false,k->raw,NULL,in,out,16);
}
static void memzero_explicit(void *p,size_t n) {
    private_pointer(p);assert(n==sizeof(struct aes_key));memset(p,0,n);clears++;
}
static void pr_err(const char *fmt,...) {
    assert(!strcmp(fmt,"xnu: bounded AES rejected (%d)\n"));error_count++;
}
void fki_trace_push(const char *p,unsigned long n) {
    int err;char guard;
    assert(n==strlen(p) && sscanf(p,"xnu: bounded AES rejected (%d)\n%c",&err,&guard)==1 && err<0);
    trace_count++;
}
/* ACTUAL_DISPATCH */
static long dispatcher(unsigned long call,unsigned long a1,unsigned long a2) {
    switch(call) {
    /* ACTUAL_CASE */
    default:abort();
    }
}
static long dispatch_aes(unsigned long a1,unsigned long a2,uint64_t root,unsigned int stage) {
    kernel_tables_registration.state.ledger=&ledger;
    kernel_tables_registration.state.tables_root=root;
    kernel_tables_registration.state.desc_stage=stage;
    assert(!mprotect(guest,KC_BYTES,PROT_NONE));
    long status=dispatcher(AES_ID,a1,a2);
    assert(!mprotect(guest,KC_BYTES,PROT_READ|PROT_WRITE));
    return status;
}
static unsigned char *page(void) { return host+RNG_PAGE*PG; }
static void aes_reset(void) {
    reset(); capture.cs=8; memset(&ctx,0,sizeof(ctx)); prepares=encrypts=decrypts=clears=0; fail_prepare=false;
}
static unsigned int hexval(char c) {
    if(c>='0'&&c<='9') return (unsigned int)(c-'0');
    if(c>='a'&&c<='f') return (unsigned int)(c-'a'+10);
    abort();
}
static void unhex(unsigned char *dst,size_t bytes,const char *s) {
    assert(strlen(s)==2*bytes);
    for(size_t i=0;i<bytes;i++) dst[i]=(unsigned char)((hexval(s[2*i])<<4)|hexval(s[2*i+1]));
}
static void request(unsigned int keylen,const unsigned char *key,const unsigned char *iv,
    unsigned int blocks,const unsigned char *input) {
    assert(blocks<=MAXBLOCKS); memset(page(),0,DOFF);
    memcpy(page()+KOFF,key,keylen); if(iv) memcpy(page()+IOFF,iv,16);
    memcpy(page()+DOFF,input,blocks*16u);
}
static int call_aes(const struct xnu_kernel_tables_snapshot *l,const struct fki_x86_state *state,
    uint64_t root,unsigned int stage,unsigned long a1,unsigned long a2,void *key,const struct fki_aes_ops *api) {
    assert(!mprotect(guest,KC_BYTES,PROT_NONE));
    int rc=fki_aes_bounce(l,state,root,stage,a1,a2,key,api);
    assert(!mprotect(guest,KC_BYTES,PROT_READ|PROT_WRITE)); return rc;
}
static void expect_aes(int success,unsigned int keylen,bool dec,unsigned int blocks,
    const unsigned char *output,uint64_t root,unsigned int stage) {
    memcpy(saved,host,KC_BYTES); memcpy(boot_saved,boot_pt,BOOT_BYTES);
    unsigned int p=prepares,e=encrypts,d=decrypts,c=clears;
    int rc=call_aes(&ledger,&capture,root,stage,keylen|(dec?DECRYPT:0),blocks,&ctx,&ops);
    unsigned char *s=saved+RNG_PAGE*PG; uint64_t token=((uint64_t)AES_ID<<32)|(blocks*16u);
    assert(prepares==p+1 && clears==c+1);
    memset(s+KOFF,0,DOFF-KOFF);
    if(success) {
        assert(!rc && encrypts==e+(dec?0:blocks) && decrypts==d+(dec?blocks:0));
        memcpy(s,&token,8); memcpy(s+DOFF,output,blocks*16u);
    } else {
        assert(rc<0 && encrypts==e && decrypts==d); memset(s+DOFF,0,blocks*16u);
    }
    struct test_aes_key zero={0}; assert(!memcmp(&ctx,&zero,sizeof(zero)));
    assert(!memcmp(saved,host,KC_BYTES) && !memcmp(saved,guest,KC_BYTES));
    assert(!memcmp(boot_saved,boot_pt,BOOT_BYTES));
}
static void reject(const struct xnu_kernel_tables_snapshot *l,const struct fki_x86_state *state,
    uint64_t root,unsigned int stage,unsigned long a1,unsigned long a2,void *key,const struct fki_aes_ops *api) {
    memcpy(saved,host,KC_BYTES); memcpy(boot_saved,boot_pt,BOOT_BYTES);
    unsigned int p=prepares,e=encrypts,d=decrypts,c=clears;
    assert(call_aes(l,state,root,stage,a1,a2,key,api)<0);
    assert(prepares==p && encrypts==e && decrypts==d && clears==c);
    assert(!memcmp(saved,host,KC_BYTES) && !memcmp(saved,guest,KC_BYTES));
    assert(!memcmp(boot_saved,boot_pt,BOOT_BYTES));
}
#define BAD(a1,a2) reject(&ledger,&capture,0,XNU_DESC_STAGE_BOOT,a1,a2,&ctx,&ops)

/* NIST SP 800-38A F.2: AES CBC examples, all key sizes. NIST CSRC example
 * document AES_CBC.pdf; ECB single-block examples from FIPS 197 Appendix C. */
static const char *ecb_answer[]={
    "69c4e0d86a7b0430d8cdb78070b4c55a",
    "dda97ca4864cdfe06eaf70a0ec0d7191",
    "8ea2b7ca516745bfeafc49904b496089"};
static const char *cbc_keys[]={"2b7e151628aed2a6abf7158809cf4f3c",
    "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
    "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"};
static const char *cbc_plain="6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef"
    "f69f2445df4f9b17ad2b417be66c3710";
static const char *cbc_answer[]={
    "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"
    "73bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7",
    "4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a"
    "571b242012fb7ae07fa9baac3df102e008b0e27988598881d920a9e64f5615cd",
    "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d"
    "39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b"};
int main(void) {
    int fd=memfd_create("aes-bounce-fixture",MFD_CLOEXEC);
    assert(fd>=0 && !ftruncate(fd,KC_BYTES));
    host=guarded_alias(fd,&host_reservation); guest=guarded_alias(fd,&guest_reservation);
    assert(host!=guest && !close(fd));
    unsigned char key[32],iv[16],plain[512],answer[512],check[512];
    uint64_t live=KC_PA+ROOT_PAGE*PG;
    for(unsigned int i=0;i<3;i++) {
        unsigned int n=16+8*i;
        for(unsigned int j=0;j<n;j++) key[j]=(unsigned char)j;
        unhex(plain,16,"00112233445566778899aabbccddeeff");unhex(answer,16,ecb_answer[i]);
        aes_reset(); request(n,key,NULL,1,plain); expect_aes(1,n,false,1,answer,0,XNU_DESC_STAGE_BOOT);
        aes_reset();request(n,key,NULL,1,answer);expect_aes(1,n,true,1,plain,0,XNU_DESC_STAGE_BOOT);
        unhex(key,n,cbc_keys[i]);unhex(iv,16,"000102030405060708090a0b0c0d0e0f");
        unhex(plain,64,cbc_plain);unhex(answer,64,cbc_answer[i]);
        evp_crypt(n,false,true,key,iv,plain,check,64); assert(!memcmp(answer,check,64));
        aes_reset();capture.cr3=live; request(n,key,iv,4,plain);expect_aes(1,n,false,4,answer,live,XNU_DESC_STAGE_READY);
        aes_reset();capture.cr3=live;request(n,key,iv,4,answer);expect_aes(1,n,true,4,plain,live,XNU_DESC_STAGE_READY);
        for(unsigned int blocks=1;blocks<=32;blocks++) {
            for(unsigned int j=0;j<blocks*16;j++) plain[j]=(unsigned char)(j*31u+blocks+i);
            evp_crypt(n,false,true,key,iv,plain,answer,blocks*16);
            aes_reset();request(n,key,iv,blocks,plain);expect_aes(1,n,false,blocks,answer,0,XNU_DESC_STAGE_BOOT);
            aes_reset();request(n,key,iv,blocks,answer);expect_aes(1,n,true,blocks,plain,0,XNU_DESC_STAGE_BOOT);
        }
    }
    aes_reset();request(16,key,iv,1,plain);
    const unsigned long bad_keys[]={0,1,15,17,23,25,31,33,128,192,256,512,ULONG_MAX,0x101UL,0x210UL,0x10000UL|16UL};
    for(unsigned int i=0;i<sizeof(bad_keys)/sizeof(bad_keys[0]);i++) BAD(bad_keys[i],1);
    BAD(16,0);BAD(24,33);BAD(32,ULONG_MAX);BAD((unsigned long)(guest+RNG_PAGE*PG),1);
    reject(NULL,&capture,0,XNU_DESC_STAGE_BOOT,16,1,&ctx,&ops);
    reject(&ledger,NULL,0,XNU_DESC_STAGE_BOOT,16,1,&ctx,&ops);
    reject(&ledger,&capture,0,XNU_DESC_STAGE_BOOT,16,1,NULL,&ops);
    reject(&ledger,&capture,0,XNU_DESC_STAGE_BOOT,16,1,&ctx,NULL);
    struct fki_aes_ops incomplete=ops;incomplete.clear=NULL;
    reject(&ledger,&capture,0,XNU_DESC_STAGE_BOOT,16,1,&ctx,&incomplete);
    capture.cr3=BOOT_PA+PG;BAD(16,1);
    aes_reset();request(16,key,iv,1,plain);*leaf_boot&=~2ULL;BAD(16,1);
    aes_reset();request(16,key,iv,1,plain);*leaf_boot=ledger.expected.pa[0]|RW;BAD(16,1);
    aes_reset();request(16,key,iv,1,plain);capture.cr3=live;*leaf_live|=4;
    reject(&ledger,&capture,live,XNU_DESC_STAGE_READY,16,1,&ctx,&ops);
    aes_reset();request(16,key,iv,1,plain);ledger.rng_offset=PG;BAD(16,1);
    aes_reset();request(16,key,iv,1,plain);ledger.expected.pa[0]=KC_PA+RNG_PAGE*PG;BAD(16,1);
    aes_reset();request(16,key,iv,1,plain);page()[0]=1;BAD(16,1);
    aes_reset();request(16,key,iv,1,plain);page()[KOFF+16]=1;
    memcpy(saved,host,KC_BYTES); memset(saved+RNG_PAGE*PG+KOFF,0,DOFF-KOFF+16);
    assert(call_aes(&ledger,&capture,0,XNU_DESC_STAGE_BOOT,16,1,&ctx,&ops)<0);
    assert(!prepares && !encrypts && !decrypts && !memcmp(saved,host,KC_BYTES));
    aes_reset();request(16,key,iv,1,plain);fail_prepare=true;expect_aes(0,16,false,1,NULL,0,XNU_DESC_STAGE_BOOT);
    /* Production dispatch status is independent of ciphertext and does
     * not leak payload in traces. Context cleared even for invalid shape. */
    aes_reset();request(32,key,iv,32,plain);evp_crypt(32,false,true,key,iv,plain,answer,512);
    memcpy(saved,host,KC_BYTES);uint64_t token=((uint64_t)AES_ID<<32)|512;
    memcpy(saved+RNG_PAGE*PG,&token,8);memset(saved+RNG_PAGE*PG+KOFF,0,DOFF-KOFF);
    memcpy(saved+RNG_PAGE*PG+DOFF,answer,512);
    assert(dispatch_aes(32,32,0,XNU_DESC_STAGE_BOOT)==0 && !trace_count && !error_count);
    assert(prepares==1 && encrypts==32 && !decrypts && clears==2 && !memcmp(saved,host,KC_BYTES));
    assert(dispatch_aes(32,32,0,XNU_DESC_STAGE_BOOT)==1 && trace_count==1 && error_count==1);
    assert(prepares==1 && encrypts==32 && clears==3 && !memcmp(saved,host,KC_BYTES));
    aes_reset();request(16,key,iv,1,plain);memcpy(saved,host,KC_BYTES);
    assert(dispatch_aes(16,0,0,XNU_DESC_STAGE_BOOT)==1 && !prepares && !encrypts && !decrypts && clears==1);
    assert(trace_count==2 && error_count==2 && !memcmp(saved,host,KC_BYTES));
    aes_reset();request(16,key,iv,1,plain);fail_prepare=true;memcpy(saved,host,KC_BYTES);
    memset(saved+RNG_PAGE*PG+KOFF,0,DOFF-KOFF+16);
    assert(dispatch_aes(16,1,0,XNU_DESC_STAGE_BOOT)==1 && prepares==1 && clears==2);
    assert(trace_count==3 && error_count==3 && !encrypts && !decrypts && !memcmp(saved,host,KC_BYTES));
    assert(!munmap(guest_reservation,KC_BYTES+2*PG));assert(!munmap(host_reservation,KC_BYTES+2*PG));
    puts("PASS: AES host page ownership, NIST ECB/CBC all key widths, differential 1..32 blocks, malformed shape/no-write and cleanup");
    return 0;
}
'''
source=source.replace("/* ACTUAL_DISPATCH */",dispatch).replace("/* ACTUAL_CASE */",case)

with tempfile.TemporaryDirectory(prefix="xnu-aes-bounce-") as temp:
    cfile = Path(temp)/"fixture.c"
    binary = Path(temp)/"fixture"
    cfile.write_text(source)
    subprocess.run([os.environ.get("CC","cc"),"-std=gnu11","-O2","-Wall","-Wextra","-Werror",
                    "-fsanitize=undefined","-I",str(root/"fki-ko"),"-I",str(root/"tests"),str(cfile),"-lcrypto","-o",str(binary)],check=True)
    subprocess.run([str(binary)],check=True)
