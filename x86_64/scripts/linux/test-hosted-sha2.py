#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Compile the actual 0039 libkern SHA2 wrappers and unmodified linked XNU
portable LTC digest routines against their real corecrypto headers. Check
NIST/independent hashlib answers, streaming and context ABI, fixed hosted
provider selection, native registration route, invalid state and lengths.
No host kernel, VM, custom digest algorithm, trust-cache or fake digests.
"""
import argparse
import hashlib
import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--source-root", type=Path, default=Path(os.environ.get(
    "XNU_SOURCE_ROOT", str(Path.home() / "w/build/xnulinux-linux-cross/source"))))
args = parser.parse_args()
src = (args.source_root / "libkern/crypto/corecrypto_sha2.c").read_text()
patch = next((root / "patches").glob("0039-*.patch")).read_text()
cursor = 0
for hunk in re.split(r"^@@ .*? @@.*\n", patch, flags=re.M)[1:]:
    lines = hunk.splitlines(keepends=True)
    before = "".join(l[1:] for l in lines if l.startswith((" ", "-")))
    after = "".join(l[1:] for l in lines if l.startswith((" ", "+")))
    pos = src.index(before, cursor)
    src = src[:pos] + after + src[pos+len(before):]
    cursor = pos + len(after)
wrappers = src[src.index("#if defined(CRYPTO_SHA2)"):src.index("\n#else\n\n/* As these are part of the KPI")]+"\n#endif\n"
assert "g_crypto_funcs =" not in wrappers, 'never install a partial provider'

# The actual source-linked portable .c files, not a local reimplementation.
crypto_files = ["ccdigest_init.c", "ccdigest_update.c", "ccdigest_final_64be.c", "ccsha256_ltc_di.c",
    "ccsha256_ltc_compress.c", "ccsha256_K.c", "ccsha256_initial_state.c", "ccsha512_ltc_di.c",
    "ccsha512_ltc_compress.c", "ccsha512_K.c", "ccsha512_initial_state.c", "cc_clear.c"]
lengths = [0,1,3,7,31,32,55,56,57,63,64,65,95,111,112,113,127,128,129,191,255,256,257,511,512,513,4095,4096,4097,65536,1_000_000]
def expected(data):
    return ','.join('"'+hashlib.new(name,data).hexdigest()+'"' for name in ('sha256','sha384','sha512'))
def sample(n):
    return bytes((i*37+(i>>9)*11+0x5a)&255 for i in range(n))
vector_table = "static const struct vector cases[] = {\n" + "\n".join(
    "{%du,%s},"%(n,expected(sample(n))) for n in lengths)+"\n};\n"
# Independent fixed standard known-answer constants cannot silently change
# with an oracle bug. Python also generates boundary/streaming expectations.
assert hashlib.sha256(b'abc').hexdigest() == 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
assert hashlib.sha512(b'abc').hexdigest() == 'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f'
assert hashlib.sha256(b'a'*1_000_000).hexdigest() == 'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0'
assert hashlib.sha512(b'a'*1_000_000).hexdigest() == 'e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b'
extra = '\n'.join('static const struct vector %s={%du,%s};'%(name,len(data),expected(data)) for name,data in
    [('empty',b''),('abc',b'abc'),('abcdef',b'abcdef'),('million_a',b'a'*1_000_000)])

preamble = r'''
#include <assert.h>
#include <stdint.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define __enum_decl(name,type,...) typedef enum name __VA_ARGS__ name
#include <libkern/crypto/register_crypto.h>
#include <libkern/crypto/sha2.h>
#include <corecrypto/ccsha2.h>
#include "ccsha2_internal.h"
#define CRYPTO_SHA2 1
static unsigned long linux64_hook;
static crypto_functions_t g_crypto_funcs;
static jmp_buf panic_env;
static bool panic_expected;
static unsigned int panic_count;
static char panic_text[160];
static _Noreturn void panic(const char *fmt,...) {
    va_list ap;va_start(ap,fmt);vsnprintf(panic_text,sizeof(panic_text),fmt,ap);va_end(ap);
    panic_count++;if(panic_expected)longjmp(panic_env,1);
    fprintf(stderr,"Unexpected panic: %s\n",panic_text);abort();
}
struct vector {size_t size;const char *sha256,*sha384,*sha512;};
'''

body = r'''
static struct ccdigest_info provider256,provider384,provider512;
static struct crypto_functions provider;
static unsigned int provider_init_calls,provider_update_calls,provider_final_calls;
// Native-provider fixture uses the same genuine upstream SHA-512 compression
// with the standard distinct FIPS SHA-384 IV and output size. It does NOT
// add SHA-384 to the hosted production kernel or just truncate SHA-512.
static const uint64_t sha384_iv[8]={
    UINT64_C(0xcbbb9d5dc1059ed8),UINT64_C(0x629a292a367cd507),UINT64_C(0x9159015a3070dd17),UINT64_C(0x152fecd8f70e5939),
    UINT64_C(0x67332667ffc00b31),UINT64_C(0x8eb44a8768581511),UINT64_C(0xdb0c2e0d64f98fa7),UINT64_C(0x47b5481dbefa4fa4)};
static void native_init(const struct ccdigest_info *di,ccdigest_ctx_t ctx){
    assert(di==&provider256||di==&provider384||di==&provider512);provider_init_calls++;ccdigest_init(di,ctx);
}
static void native_update(const struct ccdigest_info *di,ccdigest_ctx_t ctx,unsigned long len,const void *data){
    assert(di==&provider256||di==&provider384||di==&provider512);provider_update_calls++;ccdigest_update(di,ctx,len,data);
}
static void native_final(const struct ccdigest_info *di,ccdigest_ctx_t ctx,unsigned char *out){
    assert(di==&provider256||di==&provider384||di==&provider512);provider_final_calls++;
    if(di==&provider256)ccsha256_ltc_di.final(di,ctx,out);else ccsha512_ltc_di.final(di,ctx,out);
}
static void native_finalize_table_slot(const struct ccdigest_info *di,ccdigest_ctx_t ctx,void *out){
    // Native public SHA wrappers use descriptor.final not this table slot.
    (void)di;(void)ctx;(void)out;abort();
}
static void populate_provider(void){
    provider256=ccsha256_ltc_di;provider512=ccsha512_ltc_di;provider384=ccsha512_ltc_di;
    provider384.output_size=48;provider384.initial_state=sha384_iv;
    provider256.final=provider384.final=provider512.final=native_final;
    provider=(struct crypto_functions){.ccsha256_di=&provider256,.ccsha384_di=&provider384,.ccsha512_di=&provider512,
        .ccdigest_init_fn=native_init,.ccdigest_update_fn=native_update,.ccdigest_final_fn=native_finalize_table_slot};
}
static void clear_counts(void){provider_init_calls=provider_update_calls=provider_final_calls=0;}

union context { SHA256_CTX sha256;SHA384_CTX sha384;SHA512_CTX sha512; };
struct guarded { uint64_t before[2];union context c;uint64_t after[2]; };
static struct guarded guarded,original;
static unsigned char output[96],old_output[96];
static unsigned char input[1000020];
static unsigned char smoke[65536];
static const struct ccdigest_info *base_di(unsigned int bits){return bits==256?&ccsha256_ltc_di:&ccsha512_ltc_di;}
static size_t capacity(unsigned int bits){return bits==256?sizeof(SHA256_CTX):sizeof(SHA512_CTX);}
static size_t digest_bytes(unsigned int bits){return bits/8;}
static ccdigest_ctx_t ctx_ptr(unsigned int bits){return bits==256?guarded.c.sha256.ctx:guarded.c.sha512.ctx;}
static const char *answer(unsigned int bits,const struct vector *v){return bits==256?v->sha256:(bits==384?v->sha384:v->sha512);}
static void init(unsigned int bits){
    if(bits==256)SHA256_Init(&guarded.c.sha256);else if(bits==384)SHA384_Init(&guarded.c.sha384);else SHA512_Init(&guarded.c.sha512);
}
static void update(unsigned int bits,const void *data,size_t len){
    if(bits==256)SHA256_Update(&guarded.c.sha256,data,len);else if(bits==384)SHA384_Update(&guarded.c.sha384,data,len);else SHA512_Update(&guarded.c.sha512,data,len);
}
static void final(unsigned int bits,void *out){
    if(bits==256)SHA256_Final(out,&guarded.c.sha256);else if(bits==384)SHA384_Final(out,&guarded.c.sha384);else SHA512_Final(out,&guarded.c.sha512);
}
static void guard_check(unsigned int bits){
    const unsigned char *p=(const unsigned char*)&guarded;
    size_t off=(const unsigned char*)&guarded.c-p;
    for(size_t i=0;i<off;i++)assert(p[i]==0xa5);
    for(size_t i=off+capacity(bits);i<sizeof(guarded);i++)assert(p[i]==0xa5);
}
static void check_digest(unsigned int bits,const char *hex){
    assert(strlen(hex)==2*digest_bytes(bits));
    char got[129];for(size_t i=0;i<digest_bytes(bits);i++)snprintf(got+2*i,3,"%02x",output[16+i]);
    assert(!strcmp(got,hex));
    for(size_t i=0;i<16;i++)assert(output[i]==0x55);
    for(size_t i=16+digest_bytes(bits);i<sizeof(output);i++)assert(output[i]==0x55);
    guard_check(bits);
}
static void digest_final_and_compare(unsigned int bits,const struct vector *v){
    memcpy(&original,&guarded,sizeof(guarded));memset(output,0x55,sizeof(output));
    final(bits,output+16);check_digest(bits,answer(bits,v));
    // Existing native finalizers clone their source context. Repeated final
    // is identical, and additional Update is legal afterwards.
    assert(!memcmp(&guarded,&original,sizeof(guarded)));
    memset(output,0x55,sizeof(output));final(bits,output+16);check_digest(bits,answer(bits,v));
    assert(!memcmp(&guarded,&original,sizeof(guarded)));
}
static void test_vector(unsigned int bits,const struct vector *v,unsigned int split,const unsigned char *data){
    memset(&guarded,0xa5,sizeof(guarded));init(bits);guard_check(bits);
    update(bits,NULL,0);size_t pos=0;
    while(pos<v->size){
        size_t remaining=v->size-pos;
        size_t chunk=split==0?remaining:(split==1?1+((pos*17+57)%257):1);
        if(chunk>remaining)chunk=remaining;
        update(bits,data+pos,chunk);pos+=chunk;
        if(split==1&&!(pos%11))update(bits,NULL,0);
    }
    update(bits,NULL,0);digest_final_and_compare(bits,v);
}
static void run_vectors(unsigned int bits){
    for(size_t i=0;i<sizeof(cases)/sizeof(cases[0]);i++){
        test_vector(bits,&cases[i],0,input+1);test_vector(bits,&cases[i],1,input+1);
        if(cases[i].size<=4097)test_vector(bits,&cases[i],2,input+1);
    }
    test_vector(bits,&empty,0,NULL);test_vector(bits,&abc,0,(const unsigned char*)"abc");
    memset(&guarded,0xa5,sizeof(guarded));init(bits);update(bits,"abc",3);digest_final_and_compare(bits,&abc);
    update(bits,"def",3);digest_final_and_compare(bits,&abcdef);
}

#define PANIC_ONLY(expr,needle) do{ \
    unsigned int pn=panic_count;panic_expected=true;panic_text[0]=0; \
    if(setjmp(panic_env)==0){expr;assert(!"expected panic did not occur");} \
    panic_expected=false;assert(panic_count==pn+1&&strstr(panic_text,needle)); \
}while(0)
#define PANICS(expr,needle) do{ \
    memcpy(&original,&guarded,sizeof(guarded));memcpy(old_output,output,sizeof(output)); \
    PANIC_ONLY(expr,needle);assert(!memcmp(&guarded,&original,sizeof(guarded))&&!memcmp(output,old_output,sizeof(output))); \
}while(0)

static void test_negative(unsigned int bits){
    const struct ccdigest_info *di=base_di(bits);size_t cap=capacity(bits);ccdigest_ctx_t ctx=ctx_ptr(bits);
    memset(&guarded,0xa5,sizeof(guarded));memset(output,0x55,sizeof(output));init(bits);
    struct ccdigest_info bad_di=*di;
    PANICS(linux64_sha2_init(&bad_di,ctx,cap),"unsupported portable SHA2 descriptor");
    PANICS(linux64_sha2_init(NULL,ctx,cap),"unsupported portable SHA2 descriptor");
    PANICS(linux64_sha2_init(di,NULL,cap),"invalid portable SHA2 context");
    PANICS(linux64_sha2_init(di,(ccdigest_ctx_t)((uintptr_t)ctx+1),cap),"invalid portable SHA2 context");
    PANICS(linux64_sha2_init(di,ctx,ccdigest_di_size(di)-1),"invalid portable SHA2 context");
    PANICS(linux64_sha2_init(di,ctx,SIZE_MAX),"invalid portable SHA2 context");
    PANICS(linux64_sha2_init(di,(ccdigest_ctx_t)(UINTPTR_MAX&~(uintptr_t)7),cap),"invalid portable SHA2 context");
    if(bits==256){PANICS(SHA256_Init(NULL),"invalid portable SHA2 context");PANICS(SHA256_Update(NULL,NULL,0),"invalid portable SHA2 context");PANICS(SHA256_Final(output+16,NULL),"invalid portable SHA2 context");}
    else{PANICS(SHA512_Init(NULL),"invalid portable SHA2 context");PANICS(SHA512_Update(NULL,NULL,0),"invalid portable SHA2 context");PANICS(SHA512_Final(output+16,NULL),"invalid portable SHA2 context");}
    PANICS(update(bits,NULL,1),"invalid portable SHA2 input span");
    PANICS(update(bits,(void *)(UINTPTR_MAX-2),4),"invalid portable SHA2 input span");
    PANICS(update(bits,input,SIZE_MAX),"invalid or overflowing portable SHA2 length");
    PANICS(final(bits,NULL),"invalid portable SHA2 output span");
    PANICS(final(bits,(void *)(UINTPTR_MAX-1)),"invalid portable SHA2 output span");
    ccdigest_num(di,ctx)=(unsigned int)di->block_size;
    PANICS(update(bits,input,1),"invalid or overflowing portable SHA2 length");
    PANICS(final(bits,output+16),"invalid or overflowing portable SHA2 length");
    init(bits);ccdigest_nbits(di,ctx)=1;
    PANICS(update(bits,NULL,0),"invalid or overflowing portable SHA2 length");
    PANICS(final(bits,output+16),"invalid or overflowing portable SHA2 length");
    init(bits);ccdigest_nbits(di,ctx)=UINT64_MAX&~((uint64_t)di->block_size*8-1);
    const uint64_t remaining=(UINT64_MAX-ccdigest_nbits(di,ctx))/8;
    assert(remaining==di->block_size-1);
    ccdigest_num(di,ctx)=(unsigned int)remaining;
    linux64_sha2_check_length(di,ctx,0); // last representable bit count alone is accepted
    PANICS(update(bits,input,1),"invalid or overflowing portable SHA2 length");
    ccdigest_num(di,ctx)=0;
    PANICS(update(bits,input,(size_t)remaining+1),"invalid or overflowing portable SHA2 length");
    // Reinitialization recovers actual valid state, no partial fake digest.
    init(bits);update(bits,"abc",3);digest_final_and_compare(bits,&abc);
}
static void negative_sha384(void){
    memset(&guarded,0xa5,sizeof(guarded));memset(output,0x55,sizeof(output));
    g_crypto_funcs=NULL;clear_counts();
    PANICS(init(384),"SHA384 requires");PANICS(update(384,"abc",3),"SHA384 requires");PANICS(final(384,output+16),"SHA384 requires");
    g_crypto_funcs=&provider;provider.ccsha384_di=NULL;PANICS(init(384),"SHA384 requires");populate_provider();
    provider.ccdigest_init_fn=NULL;PANICS(update(384,"abc",3),"SHA384 requires");populate_provider();
    provider.ccdigest_update_fn=NULL;PANICS(final(384,output+16),"SHA384 requires");populate_provider();
    provider384.output_size=64;PANICS(init(384),"invalid registered SHA384 descriptor");populate_provider();
    provider384.state_size=SIZE_MAX;PANICS(init(384),"invalid registered SHA384 descriptor");populate_provider();
    provider384.block_size=64;PANICS(update(384,"abc",3),"invalid registered SHA384 descriptor");populate_provider();
    provider384.initial_state=NULL;PANICS(init(384),"invalid registered SHA384 descriptor");populate_provider();
    provider384.compress=NULL;PANICS(update(384,"abc",3),"invalid registered SHA384 descriptor");populate_provider();
    provider384.final=NULL;PANICS(final(384,output+16),"invalid registered SHA384 descriptor");populate_provider();
    assert(!provider_init_calls&&!provider_update_calls&&!provider_final_calls);
    // Actual genuine SHA384 descriptor/provider route allowed (not a fake
    // SHA512 truncation), same native public ABI.
    test_vector(384,&abc,0,(const unsigned char*)"abc");
    assert(provider_init_calls==1&&provider_update_calls==3&&provider_final_calls==2);
}
static void test_smoke_hashes(const char *file){
    FILE *f=fopen(file,"rb");assert(f&&fread(smoke,1,sizeof(smoke),f)==sizeof(smoke)&&fgetc(f)==EOF&&!fclose(f));
    const unsigned int cd_hash_slots=8192+20+112;
    for(unsigned int page=0;page<2;page++){
        memset(&guarded,0xa5,sizeof(guarded));init(256);update(256,smoke+page*4096,4096);
        memset(output,0x55,sizeof(output));final(256,output+16);
        assert(!memcmp(output+16,smoke+cd_hash_slots+page*32,32));guard_check(256);
    }
    memset(&guarded,0xa5,sizeof(guarded));init(256);update(256,smoke,sizeof(smoke));
    memset(output,0x55,sizeof(output));final(256,output+16);
    check_digest(256,"83c8a0099ee4d4268161e968dfe0c73e70187b72fb8b486fd4ea623b5685c82c");
}
int main(int argc,char **argv){
    assert(argc==2);
    _Static_assert(offsetof(SHA256_CTX,ctx)==0&&offsetof(SHA512_CTX,ctx)==0,"context member offset");
    assert(sizeof(SHA256_CTX)>=ccdigest_di_size(&ccsha256_ltc_di)&&sizeof(SHA512_CTX)>=ccdigest_di_size(&ccsha512_ltc_di));
    assert(ccsha256_ltc_di.output_size==32&&ccsha256_ltc_di.block_size==64&&ccsha256_ltc_di.state_size==32);
    assert(ccsha512_ltc_di.output_size==64&&ccsha512_ltc_di.block_size==128&&ccsha512_ltc_di.state_size==64);
    for(size_t i=0;i<sizeof(input)-1;i++)input[1+i]=(unsigned char)((i*37+(i>>9)*11+0x5a)&255);
    populate_provider();clear_counts();linux64_hook=1;g_crypto_funcs=NULL;
    run_vectors(256);run_vectors(512);test_smoke_hashes(argv[1]);
    memset(input+1,'a',1000000);test_vector(256,&million_a,1,input+1);test_vector(512,&million_a,1,input+1);
    assert(!g_crypto_funcs&&!provider_init_calls&&!provider_update_calls&&!provider_final_calls);
    test_negative(256);test_negative(512);
    // Install a genuine provider mid-context. Hosted SHA256/512 persist
    // with actual portable descriptors and never switch context format.
    for(unsigned int bits=256;bits<=512;bits+=256){
        g_crypto_funcs=NULL;memset(&guarded,0xa5,sizeof(guarded));init(bits);update(bits,"abc",3);
        g_crypto_funcs=&provider;update(bits,"def",3);digest_final_and_compare(bits,&abcdef);
        test_vector(bits,&abc,0,(const unsigned char*)"abc");
    }
    assert(g_crypto_funcs==&provider&&!provider_init_calls&&!provider_update_calls&&!provider_final_calls);
    negative_sha384();
    // Native registration/provider semantics are unchanged. Use actual
    // native wrapper routing and genuine primitive-backed fixture records.
    linux64_hook=0;g_crypto_funcs=&provider;clear_counts();
    for(unsigned int bits=256;bits<=512;bits+=128)test_vector(bits,&abc,0,(const unsigned char*)"abc");
    assert(provider_init_calls==3&&provider_update_calls==9&&provider_final_calls==6);
    for(size_t i=0;i<sizeof(input)-1;i++)input[1+i]=(unsigned char)((i*37+(i>>9)*11+0x5a)&255);
    clear_counts();test_vector(384,&cases[sizeof(cases)/sizeof(cases[0])-1],1,input+1);
    assert(provider_init_calls==1&&provider_update_calls>1&&provider_final_calls==2);
    puts("PASS: actual linked portable LTC SHA256/512 and public wrapper KAT/streaming/context boundaries, strict unsupported SHA384, genuine native provider and fixed hosted selection");return 0;
}
'''
source = preamble + "\n" + wrappers + "\n" + vector_table + "\n" + extra + "\n" + body
with tempfile.TemporaryDirectory(prefix="xnu-native-portable-sha2-") as temp:
    temp=Path(temp);c=temp/"fixture.c";b=temp/"fixture";c.write_text(source)
    smoke_image=temp/"original-macho.bin"
    smoke_image.write_bytes(runpy.run_path(str(root/"tests/make-smoke-exec.py"))["generate"]())
    src_root=args.source_root.resolve();ccsrc=src_root/"osfmk/corecrypto"
    subprocess.run([os.environ.get("CLANG","clang"),"-std=gnu11","-O2","-Wall","-Wextra","-Werror",
        "-fsanitize=address,undefined","-I",str(src_root/"EXTERNAL_HEADERS"),"-I",str(src_root/"libkern"),"-I",str(ccsrc),
        str(c),*[str(ccsrc/name) for name in crypto_files],"-o",str(b)],check=True)
    subprocess.run([str(b),str(smoke_image)],check=True)
