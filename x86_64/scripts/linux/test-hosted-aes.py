#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Exercise actual 0028 guest AES helpers and complete patched corecrypto
wrappers, with OpenSSL EVP as the host test oracle. Source argument is the
unmodified XNU checkout; patch is replayed only in memory. Guarded mmap
aliases simulate the world switch; a real userspace destination fault checks
that mailbox ownership and virtual IF were restored before the store.
No VM, privilege, real entropy, or persistent secrets.
"""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--source-root",type=Path,
    default=Path(os.environ.get("XNU_SOURCE_ROOT",str(Path.home()/"w/build/xnulinux-linux-cross/source"))))
args = parser.parse_args()
patch=(root/"patches/0028-linux64-x86-hosted-aes-cbc.patch").read_text()
old=(root/"patches/0027-linux64-x86-bounded-host-replies.patch").read_text()
added="\n".join(l[1:] for l in old.splitlines() if l.startswith("+") and not l.startswith("+++"))
start=added.index("#define LINUX64_REPLY_PAGE_BYTES")
end=added.index("\n}\n",added.index("linux64_read_wallclock(__UINT64_TYPE__ out[2])",start))+2
machine=added[start:end]
machine,n=re.subn(r"struct linux64_reply_page linux64_rng_bounce\n\s*__attribute__\(\(aligned\(4096\), section\(\"__DATA,__linux64rng\"\), used\)\) = \{ 0 \};",
    '#define linux64_rng_bounce (*(struct linux64_reply_page *)guest_page)',machine)
assert n==1
added="\n".join(l[1:] for l in patch.splitlines() if l.startswith("+") and not l.startswith("+++"))
start=added.index("/* AES shares the already verified")
end=added.index("\n}\n",added.index("linux64_aes_cbc_chunk(unsigned int key_len",start))+2
machine += "\n"+added[start:end]

# Replay only the exact corresponding patch hunk in memory; no new native
# provider behavior is substituted in the wrapper itself. Validate context.
wrappers=(args.source_root/"libkern/crypto/corecrypto_aes.c").read_text()
part=patch.split("diff --git a/libkern/crypto/corecrypto_aes.c ",1)[1]
hunks=re.split(r"^@@ .*? @@.*\n",part,flags=re.M)[1:]
assert len(hunks)>=20
cursor=0
for hunk in hunks:
    lines=hunk.splitlines(keepends=True)
    before="".join(l[1:] for l in lines if l.startswith((" ","-")))
    after="".join(l[1:] for l in lines if l.startswith((" ","+")))
    at=wrappers.index(before,cursor)
    wrappers=wrappers[:at]+after+wrappers[at+len(before):]
    cursor=at+len(after)
wrappers=re.sub(r"^#include .*\n","",wrappers,flags=re.M)

source=r'''
#define _GNU_SOURCE
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <signal.h>
#include <setjmp.h>
#include <limits.h>
#include <openssl/evp.h>
#include "linux64_abi_x86_64.h"
#define PG 4096u
#define AES_BLOCK_SIZE 16u
#define TRUE true
#define FALSE false
#define aes_good 0
#define aes_error -1
#define AES_ID 845u
#define KOFF 8u
#define IOFF 40u
#define DOFF 56u
#define DECRYPT 0x100u
#define MAXBLOCKS 32u
#define MAX_BYTES (257*AES_BLOCK_SIZE)
typedef bool boolean_t;
typedef int aes_rval;
/* Exact x86_64 legacy context extent: cccbc_ctx is 16-byte aligned; the
 * 280-byte declared capacity is rounded up to 288 by cc_ctx_decl. */
typedef struct { _Alignas(16) unsigned char ctx[288]; } aes_encrypt_ctx;
typedef struct { _Alignas(16) unsigned char ctx[288]; } aes_decrypt_ctx;
typedef struct { _Alignas(16) unsigned char dummy[256]; } ccgcm_ctx;
struct ccmode_cbc {size_t size,block_size;};
struct ccmode_gcm {size_t size;};
struct crypto_functions {
    const struct ccmode_cbc *ccaes_cbc_encrypt,*ccaes_cbc_decrypt;
    const struct ccmode_gcm *ccaes_gcm_encrypt,*ccaes_gcm_decrypt;
    int (*ccgcm_init_with_iv_fn)(const struct ccmode_gcm*,ccgcm_ctx*,int,const void*,const void*);
    int (*ccgcm_inc_iv_fn)(const struct ccmode_gcm*,ccgcm_ctx*,void*);
};
static struct crypto_functions *g_crypto_funcs;
#define cccbc_iv_decl(n,iv) unsigned char iv[n]
#define cc_ctx_sizeof(T,n) ((n+sizeof(T)-1)/sizeof(T)*sizeof(T))
static unsigned int native_inits,native_ivs,native_updates,native_gcms;
static const struct ccmode_cbc native_enc={32,16},native_dec={32,16};
static const struct ccmode_gcm native_gcm={256};
static int cccbc_init(const struct ccmode_cbc *m,void *cx,int key_len,const void *key) {
    assert(m==&native_enc||m==&native_dec);assert(cx&&key&&key_len==16);native_inits++;return 17;
}
static int cccbc_set_iv(const struct ccmode_cbc *m,void *dst,const void *iv) {
    assert(m==&native_enc||m==&native_dec);native_ivs++;
    if(iv) memcpy(dst,iv,16);else memset(dst,0,16);return 0;
}
static int cccbc_update(const struct ccmode_cbc *m,const void *cx,void *iv,size_t blocks,const void *in,void *out) {
    assert(m==&native_enc||m==&native_dec);assert(cx&&iv&&blocks&&in&&out);native_updates++;return 19;
}
/* The GCM stubs exercise unchanged provider routing only, never pretend a
 * hosted GCM operation succeeds. Every absent-provider case must return
 * before entering these functions. */
static int cccgm_hit(const struct ccmode_gcm *m) { assert(m==&native_gcm);native_gcms++;return 23; }
static int ccgcm_init(const struct ccmode_gcm*m,ccgcm_ctx*c,int n,const void*k){(void)c;(void)n;(void)k;return cccgm_hit(m);}
static int ccgcm_init_iv(const struct ccmode_gcm*m,ccgcm_ctx*c,int n,const void*k,const void*i){(void)i;return ccgcm_init(m,c,n,k);}
static int ccgcm_set_iv(const struct ccmode_gcm*m,ccgcm_ctx*c,size_t n,const void*i){(void)c;(void)n;(void)i;return cccgm_hit(m);}
static int ccgcm_reset(const struct ccmode_gcm*m,ccgcm_ctx*c){(void)c;return cccgm_hit(m);}
static int ccgcm_inc_iv(const struct ccmode_gcm*m,ccgcm_ctx*c,void*i){(void)c;(void)i;return cccgm_hit(m);}
static int ccgcm_aad(const struct ccmode_gcm*m,ccgcm_ctx*c,size_t n,const void*i){return ccgcm_set_iv(m,c,n,i);}
static int ccgcm_update(const struct ccmode_gcm*m,ccgcm_ctx*c,size_t n,const void*i,void*o){(void)o;return ccgcm_set_iv(m,c,n,i);}
static int ccgcm_finalize(const struct ccmode_gcm*m,ccgcm_ctx*c,size_t n,void*t){return ccgcm_set_iv(m,c,n,t);}
static struct crypto_functions native_provider={&native_enc,&native_dec,&native_gcm,&native_gcm,ccgcm_init_iv,ccgcm_inc_iv};
static unsigned long linux64_hook=1;
static unsigned int linux64_vint[1]={1};
static unsigned int linux64_cpu_slot(void) { return 0; }
static unsigned long linux64_call2(enum linux64_call call,unsigned long a1,unsigned long a2);
static unsigned char *guest_page,*host_page,*destination,*protected_input;
static void *guest_reserved,*host_reserved,*dest_reserved,*input_reserved;
static unsigned int calls, prior, recorded[128], recorded_keys[128];
static unsigned int bad_on_call;
static enum mode { GOOD, NO_TOKEN, WRONG_TOKEN, DIRTY_KEY, DIRTY_IV } mode;
static jmp_buf panic_env;
static bool panic_expected;
static volatile sig_atomic_t fault_seen;
static unsigned char *fault_page;
static char last_panic[128];
static _Noreturn void panic(const char *text,...) {
    snprintf(last_panic,sizeof(last_panic),"%s",text);
    if(panic_expected) longjmp(panic_env,1);
    fprintf(stderr,"Unexpected panic: %s\n",text);abort();
}
''' + machine + "\n" + wrappers + r'''
static const EVP_CIPHER *cipher(unsigned int n) {
    if(n==16)return EVP_aes_128_cbc();
    if(n==24)return EVP_aes_192_cbc();
    assert(n==32);return EVP_aes_256_cbc();
}
static void oracle_crypt(unsigned int n,bool dec,const unsigned char *key,const unsigned char *iv,
    const unsigned char *in,unsigned char *out,unsigned int bytes) {
    EVP_CIPHER_CTX *e=EVP_CIPHER_CTX_new();int a=0,b=0;unsigned char extra[16],zero[16]={0};
    assert(e && EVP_CipherInit_ex(e,cipher(n),NULL,key,iv?iv:zero,!dec)==1);
    assert(EVP_CIPHER_CTX_set_padding(e,0)==1);
    assert(EVP_CipherUpdate(e,out,&a,in,(int)bytes)==1&&a==(int)bytes);
    assert(EVP_CipherFinal_ex(e,extra,&b)==1&&!b);EVP_CIPHER_CTX_free(e);
}
static int allzero(const void*p,size_t n) {const unsigned char*q=p;while(n--)if(*q++)return 0;return 1;}
static unsigned long linux64_call2(enum linux64_call call,unsigned long a1,unsigned long a2) {
    assert(linux64_hook && linux64_reply_busy==1 && linux64_vint[0]==0);
    assert(call==LINUX64_CALL_AES_CBC&&a2>0&&a2<=32 && !(a1&~(DECRYPT|0xffu)) && calls<128);
    unsigned int keylen=(unsigned int)(a1&0xffu),bytes=(unsigned int)a2*16;
    assert(keylen==16||keylen==24||keylen==32);
    assert(linux64_rng_bounce.completed==0);
    recorded[calls]=(unsigned int)a2;recorded_keys[calls]=(unsigned int)a1;calls++;
    assert(!mprotect(guest_page,PG,PROT_NONE));
    assert(allzero(host_page+KOFF+keylen,32-keylen));
    assert(allzero(host_page+DOFF+bytes,PG-DOFF-bytes));
    unsigned char tmp[512];oracle_crypt(keylen,!!(a1&DECRYPT),host_page+KOFF,host_page+IOFF,host_page+DOFF,tmp,bytes);
    memcpy(host_page+DOFF,tmp,bytes);memset(host_page+KOFF,0,DOFF-KOFF);
    uint64_t token=((uint64_t)AES_ID<<32)|bytes;
    if(calls==bad_on_call) {
        if(mode==NO_TOKEN)token=0;else if(mode==WRONG_TOKEN)token^=1;
        else if(mode==DIRTY_KEY)host_page[KOFF]=1;else if(mode==DIRTY_IV)host_page[IOFF]=1;
    }
    __atomic_store_n((uint64_t*)host_page,token,__ATOMIC_RELEASE);
    assert(!mprotect(guest_page,PG,PROT_READ|PROT_WRITE));
    return 0xfeedUL; /* scratch status isn't a data return */
}
static void *guarded(int fd,size_t n,void **base) {
    *base=mmap(NULL,n+2*PG,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(*base!=MAP_FAILED);
    void *p=mmap((unsigned char*)*base+PG,n,PROT_READ|PROT_WRITE,MAP_FIXED|(fd>=0?MAP_SHARED:MAP_ANONYMOUS|MAP_PRIVATE),fd,0);
    assert(p!=(void*)MAP_FAILED&&p==(unsigned char*)*base+PG);return p;
}
static void reset(unsigned int vif) {
    assert(!mprotect(guest_page,PG,PROT_READ|PROT_WRITE));
    assert(!mprotect(destination,2*PG,PROT_READ|PROT_WRITE));
    assert(!mprotect(protected_input,2*PG,PROT_READ|PROT_WRITE));
    memset(host_page,0,PG);memset(destination,0x55,2*PG);memset(protected_input,0x33,2*PG);
    calls=bad_on_call=0;mode=GOOD;linux64_hook=1;g_crypto_funcs=NULL;
    linux64_reply_busy=0;prior=linux64_vint[0]=vif;fault_seen=0;fault_page=NULL;
    native_inits=native_ivs=native_updates=native_gcms=0;
}
static void clean(void) {assert(!linux64_reply_busy&&linux64_vint[0]==prior&&allzero(host_page,PG));}
static void fault_handler(int signal,siginfo_t *info,void *u) {
    (void)u;assert(signal==SIGSEGV&&fault_page&&info->si_addr>=(void*)fault_page&&info->si_addr<(void*)(fault_page+PG));
    clean();fault_seen++;assert(!mprotect(fault_page,PG,PROT_READ|PROT_WRITE));
}
static unsigned int hv(char c){if(c>='0'&&c<='9')return (unsigned int)(c-'0');assert(c>='a'&&c<='f');return (unsigned int)(c-'a'+10);}
static void unhex(unsigned char*d,size_t n,const char*s){assert(strlen(s)==2*n);for(size_t i=0;i<n;i++)d[i]=(unsigned char)((hv(s[2*i])<<4)|hv(s[2*i+1]));}
static const char*ecb_answer[]={"69c4e0d86a7b0430d8cdb78070b4c55a","dda97ca4864cdfe06eaf70a0ec0d7191","8ea2b7ca516745bfeafc49904b496089"};
static const char*cbc_keys[]={"2b7e151628aed2a6abf7158809cf4f3c","8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b","603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"};
static const char*cbc_plain="6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";
static const char*cbc_answer[]={
    "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b273bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7",
    "4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a571b242012fb7ae07fa9baac3df102e008b0e27988598881d920a9e64f5615cd",
    "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b"};
#define PANICS(stmt,needle) do { panic_expected=true; if(!setjmp(panic_env)){stmt;abort();} panic_expected=false;assert(strstr(last_panic,needle)); } while(0)

int main(void) {
    int fd=memfd_create("guest-aes-fixture",MFD_CLOEXEC);assert(fd>=0&&!ftruncate(fd,PG));
    guest_page=guarded(fd,PG,&guest_reserved);host_page=guarded(fd,PG,&host_reserved);assert(guest_page!=host_page&&!close(fd));
    destination=guarded(-1,2*PG,&dest_reserved);protected_input=guarded(-1,2*PG,&input_reserved);
    struct sigaction sa={0};sa.sa_sigaction=fault_handler;sa.sa_flags=SA_SIGINFO;sigemptyset(&sa.sa_mask);assert(!sigaction(SIGSEGV,&sa,NULL));
    unsigned char key[32],iv[16],iv_copy[16],plain[MAX_BYTES+2],answer[MAX_BYTES+2],check[MAX_BYTES+2];
    struct { unsigned char pre[16];aes_encrypt_ctx enc;unsigned char between[16];aes_decrypt_ctx dec;unsigned char post[16]; } ctx;
    unsigned char saved_enc[sizeof(ctx.enc)],saved_dec[sizeof(ctx.dec)];
    for(unsigned int i=0;i<3;i++) {
        unsigned int n=16+8*i;
        reset(i&1);memset(&ctx,0xa5,sizeof(ctx));for(unsigned int j=0;j<n;j++)key[j]=(unsigned char)j;
        unhex(plain,16,"00112233445566778899aabbccddeeff");unhex(answer,16,ecb_answer[i]);
        assert(!aes_encrypt_key(key,(int)n,&ctx.enc));assert(!aes_decrypt_key(key,(int)(n*8),&ctx.dec));
        assert(calls==2&&recorded[0]==1&&recorded[1]==1&&recorded_keys[0]==n&&recorded_keys[1]==(n|DECRYPT));clean();
        assert(!aes_encrypt(plain,check,&ctx.enc)&&!memcmp(check,answer,16));
        assert(!aes_decrypt(answer,check,&ctx.dec)&&!memcmp(check,plain,16));clean();
        unhex(key,n,cbc_keys[i]);unhex(iv,16,"000102030405060708090a0b0c0d0e0f");memcpy(iv_copy,iv,16);
        assert(!aes_encrypt_key(key,(int)(n*8),&ctx.enc));assert(!aes_decrypt_key(key,(int)n,&ctx.dec));
        memcpy(saved_enc,&ctx.enc,sizeof(saved_enc));memcpy(saved_dec,&ctx.dec,sizeof(saved_dec));
        unhex(plain,64,cbc_plain);unhex(answer,64,cbc_answer[i]);
        assert(!aes_encrypt_cbc(plain,iv,4,check,&ctx.enc)&&!memcmp(check,answer,64));
        assert(!aes_decrypt_cbc(answer,iv,4,check,&ctx.dec)&&!memcmp(check,plain,64));
        assert(!memcmp(iv,iv_copy,16));clean();
        const unsigned int blocks[]={1,2,31,32,33,63,64,65,257};
        for(unsigned int j=0;j<sizeof(blocks)/sizeof(blocks[0]);j++) {
            unsigned int b=blocks[j],bytes=b*16;calls=0;
            for(unsigned int k=0;k<bytes;k++)plain[k+1]=(unsigned char)(k*17+b+i);
            memset(check,0xee,sizeof(check));oracle_crypt(n,false,key,iv,plain+1,answer+1,bytes);
            assert(!aes_encrypt_cbc(plain+1,iv,b,check+1,&ctx.enc)&&!memcmp(check+1,answer+1,bytes));
            assert(check[0]==0xee&&check[bytes+1]==0xee&&calls==(b+31)/32);
            for(unsigned int k=0;k<calls;k++)assert(recorded[k]==(b-k*32>32?32:b-k*32)&&recorded_keys[k]==n);
            calls=0;assert(!aes_decrypt_cbc(check+1,iv,b,check+1,&ctx.dec)&&!memcmp(check+1,plain+1,bytes));
            assert(check[0]==0xee&&check[bytes+1]==0xee&&calls==(b+31)/32);
            for(unsigned int k=0;k<calls;k++)assert(recorded_keys[k]==(n|DECRYPT));
            calls=0;assert(!aes_encrypt_cbc(check+1,iv,b,check+1,&ctx.enc)&&!memcmp(check+1,answer+1,bytes));
            calls=0;assert(!aes_decrypt_cbc(check+1,iv,b,plain+1,&ctx.dec));
            assert(!memcmp(iv,iv_copy,16)&&!memcmp(saved_enc,&ctx.enc,sizeof(saved_enc))&&!memcmp(saved_dec,&ctx.dec,sizeof(saved_dec)));
            clean();
        }
        for(unsigned int j=0;j<16;j++)assert(ctx.pre[j]==0xa5&&ctx.between[j]==0xa5&&ctx.post[j]==0xa5);
    }
    /* Valid context zero-block no-op; invalid contexts, malformed key
     * lengths/pointers and partial overlap must not touch output or host. */
    reset(1);memset(key,0x12,32);memset(plain,0x25,64);memset(iv,0x34,16);
    assert(!aes_encrypt_key128(key,&ctx.enc));assert(!aes_decrypt_key256(key,&ctx.dec));
    unsigned int before=calls;assert(!aes_encrypt_cbc(NULL,NULL,0,NULL,&ctx.enc)&&calls==before);
    unsigned char unchanged[64];memset(unchanged,0x91,sizeof(unchanged));
    assert(aes_encrypt_cbc(plain,iv,2,plain+1,&ctx.enc)==aes_error);
    assert(aes_encrypt_cbc(plain,iv,2,(unsigned char*)&ctx.enc,&ctx.enc)==aes_error);
    assert(aes_encrypt_cbc(plain,iv,1,guest_page,&ctx.enc)==aes_error);
    assert(aes_encrypt_cbc(plain,iv,1,(void*)(UINTPTR_MAX-7),&ctx.enc)==aes_error);
    assert(aes_encrypt_cbc((void*)(UINTPTR_MAX-7),iv,1,unchanged,&ctx.enc)==aes_error);
    assert(aes_encrypt_cbc(plain,guest_page,1,unchanged,&ctx.enc)==aes_error);
    assert(aes_encrypt_cbc(plain,iv,1,unchanged,(void*)&ctx.dec)==aes_error);
    struct linux64_aes_context bad;memcpy(&bad,&ctx.enc,sizeof(bad));bad.magic^=1;memcpy(&ctx.enc,&bad,sizeof(bad));
    assert(aes_encrypt_cbc(plain,iv,1,unchanged,&ctx.enc)==aes_error&&calls==before);
    for(unsigned int j=0;j<sizeof(unchanged);j++)assert(unchanged[j]==0x91);
    const int invalid[]={-1,0,15,17,23,25,31,33,127,129,191,193,255,257,INT_MAX};
    for(unsigned int j=0;j<sizeof(invalid)/sizeof(invalid[0]);j++) {
        assert(!aes_encrypt_key128(key,&ctx.enc));before=calls;
        assert(aes_encrypt_key(key,invalid[j],&ctx.enc)==aes_error&&allzero(&ctx.enc,sizeof(ctx.enc))&&calls==before);
    }
    assert(!aes_encrypt_key128(key,&ctx.enc));before=calls;
    assert(aes_encrypt_key128(guest_page,&ctx.enc)==aes_error&&allzero(&ctx.enc,sizeof(ctx.enc))&&calls==before);
    clean();
    /* Real userspace faults prove both source staging and destination copy
     * happen before/after ownership, never with the shared mailbox busy. */
    reset(1);assert(!aes_encrypt_key128(key,&ctx.enc));memcpy(protected_input,plain,16);
    fault_page=protected_input;assert(!mprotect(fault_page,PG,PROT_NONE));
    assert(!aes_encrypt_cbc(protected_input,iv,1,destination,&ctx.enc)&&fault_seen==1);clean();
    oracle_crypt(16,false,key,iv,plain,answer,16);assert(!memcmp(destination,answer,16));
    fault_page=destination;assert(!mprotect(fault_page,PG,PROT_NONE));
    assert(!aes_encrypt_cbc(plain,iv,1,destination,&ctx.enc)&&fault_seen==2);clean();
    assert(!memcmp(destination,answer,16));
    /* Malformed completion, uncleared key/IV, old host, stale mailbox,
     * recursive claim and direct invalid scalar shape fail closed. */
    for(unsigned int j=NO_TOKEN;j<=DIRTY_IV;j++) {
        reset(1);assert(!aes_encrypt_key128(key,&ctx.enc));mode=(enum mode)j;bad_on_call=calls+1;
        PANICS(aes_encrypt_cbc(plain,iv,1,destination,&ctx.enc),"missing or invalid AES reply");
        clean();for(unsigned int k=0;k<16;k++)assert(destination[k]==0x55);
    }
    reset(1);mode=NO_TOKEN;bad_on_call=1;PANICS(aes_encrypt_key128(key,&ctx.enc),"missing or invalid AES reply");
    clean();assert(allzero(&ctx.enc,sizeof(ctx.enc)));
    reset(1);host_page[0]=1;PANICS(linux64_aes_cbc_chunk(16,0,key,iv,plain,destination,1),"stale AES reply");
    assert(host_page[0]==1&&!linux64_reply_busy&&linux64_vint[0]==1&&!calls);
    reset(1);linux64_reply_busy=1;PANICS(linux64_aes_cbc_chunk(16,0,key,iv,plain,destination,1),"recursive AES request");assert(!calls);
    reset(1);PANICS(linux64_aes_cbc_chunk(15,0,key,iv,plain,destination,1),"invalid AES request shape");clean();
    PANICS(linux64_aes_cbc_chunk(16,0,key,iv,plain,destination,33),"invalid AES request shape");clean();
    PANICS(linux64_aes_cbc_chunk(16,2,key,iv,plain,destination,1),"invalid AES request shape");clean();
    PANICS(linux64_aes_cbc_chunk(16,0,key,iv,plain,guest_page,1),"invalid AES buffer");clean();
    assert(!calls);
    /* No global fake crypto registration, and absent GCM explicitly fails. */
    reset(1);ccgcm_ctx g;memset(&g,0x87,sizeof(g));memset(check,0x59,16);
    assert(aes_encrypt_key_gcm(key,16,&g)==aes_error&&aes_decrypt_key_gcm(key,16,&g)==aes_error);
    assert(aes_encrypt_key_with_iv_gcm(key,16,iv,&g)==aes_error&&aes_decrypt_key_with_iv_gcm(key,16,iv,&g)==aes_error);
    assert(aes_encrypt_set_iv_gcm(iv,16,&g)==aes_error&&aes_decrypt_set_iv_gcm(iv,16,&g)==aes_error);
    assert(aes_encrypt_reset_gcm(&g)==aes_error&&aes_decrypt_reset_gcm(&g)==aes_error);
    assert(aes_encrypt_inc_iv_gcm(check,&g)==aes_error&&aes_decrypt_inc_iv_gcm(check,&g)==aes_error);
    assert(aes_encrypt_aad_gcm(plain,16,&g)==aes_error&&aes_decrypt_aad_gcm(plain,16,&g)==aes_error);
    assert(aes_encrypt_gcm(plain,16,check,&g)==aes_error&&aes_decrypt_gcm(plain,16,check,&g)==aes_error);
    assert(aes_encrypt_finalize_gcm(check,16,&g)==aes_error&&aes_decrypt_finalize_gcm(check,16,&g)==aes_error);
    assert(!aes_encrypt_get_ctx_size_gcm()&&!aes_decrypt_get_ctx_size_gcm()&&!g_crypto_funcs&&!native_gcms&&!calls);
    for(unsigned int j=0;j<sizeof(g);j++)assert(g.dummy[j]==0x87);
    for(unsigned int j=0;j<16;j++)assert(check[j]==0x59);
    // Real provider registration does not reinterpret existing hosted CBC contexts.
    assert(!aes_encrypt_key128(key,&ctx.enc));g_crypto_funcs=&native_provider;
    assert(!aes_encrypt_cbc(plain,iv,1,check,&ctx.enc)&&calls==2&&!native_inits&&!native_updates);
    linux64_hook=0;before=calls;assert(aes_encrypt_key128(key,&ctx.enc)==17&&aes_decrypt_key128(key,&ctx.dec)==17);
    assert(aes_encrypt(plain,check,&ctx.enc)==19&&aes_decrypt(plain,check,&ctx.dec)==19);
    assert(native_inits==2&&native_ivs==2&&native_updates==2&&calls==before);
    assert(aes_encrypt_key_gcm(key,16,&g)==23&&aes_decrypt_key_gcm(key,16,&g)==23&&native_gcms==2);
    assert(aes_encrypt_get_ctx_size_gcm()==sizeof(g)&&aes_decrypt_get_ctx_size_gcm()==sizeof(g));
    puts("PASS: guest AES actual wrapper CBC/ECB, NIST all widths, chunk/in-place, invalid contexts, shared cleanup before VM copy, native routing and absent GCM");
    return 0;
}
'''
with tempfile.TemporaryDirectory(prefix="xnu-guest-aes-") as temp:
    c=Path(temp)/"fixture.c";b=Path(temp)/"fixture";c.write_text(source)
    subprocess.run([os.environ.get("CC","cc"),"-std=gnu11","-O2","-Wall","-Wextra","-Werror",
                    "-fsanitize=undefined","-I",str(root/"include"),str(c),"-lcrypto","-o",str(b)],check=True)
    subprocess.run([str(b)],check=True)
