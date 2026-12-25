#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Isolated test of native open-source CodeDirectory metadata and page integrity.

The generated original image is data only. Extract XNU's existing
cs_validate_blob/codedirectory/csblob, hashes and cs_validate_hash from
ubc_subr.c, use the actual cs_blobs.h layouts and the already linked portable
LTC SHA256 implementation + 0039 wrapper. Added raw in-memory data-only
metadata tests exercise truncated SHA256, hierarchical SHA256, mixed
algorithm declarations and the explicit missing-SHA384 provider refusal.
Do not construct a production
code-signing blob, attach one to a vnode, register AMFI or a policy, set any
authorization flag, change security settings, or execute the image.
"""
import argparse
import hashlib
import os
from pathlib import Path
import re
import runpy
import shlex
import signal
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("xnu_source", type=Path)
source = parser.parse_args().xnu_source.resolve()
ubc = (source / "bsd/kern/ubc_subr.c").read_text()
native = ubc[ubc.index("static boolean_t\ncs_valid_range("):
             ubc.index("/*\n * cs_find_blob_bytes")]
hash_start = ubc.index("static boolean_t\ncs_validate_hash(")
native_hash = ubc[hash_start:ubc.index("\n}", hash_start) + 2]
assert "CS_VALIDATE_TAINTED" in native_hash and "CS_VALIDATE_NX" in native_hash
assert "amfi" not in native and "amfi" not in native_hash
# Use *only* the actual parser and hash check; do not extract ubc_cs_blob_add,
# cs_validate_range (which can have boot-policy exemptions), or any exec path.
for forbidden in ("ubc_cs_blob_add(", "cs_validate_range(", "CS_VALID", "CS_CONFIG_INTEGRITY_SKIP"):
    assert forbidden not in native
assert "CS_CONFIG_INTEGRITY_SKIP" not in native_hash

# Native cs_hash erases the SHA context type through a function pointer
# cast, which is ABI-compatible on x86_64 but checked by UBSan's indirect-call
# type sanitizer. Adapt only fixture dispatch signatures; the native parser,
# hash comparison, and crypto functions below remain unchanged. No production
# table registration or replacement, and no fabricated SHA384 implementation.
for algorithm, entries in (("SHA256", 2), ("SHA384", 1)):
    for native_action, action in (("Init", "init"), ("Update", "update"), ("Final", "final")):
        native_name = f"(cs_md_{action}){algorithm}_{native_action}"
        adapter = f"fixture_{algorithm.lower()}_{action}"
        assert native.count(native_name) == entries
        native = native.replace(native_name, adapter)

# Use the real native 0039 SHA2 wrappers and exact portable LTC implementation
# as independently validated by test-hosted-sha2.py. Never install a provider.
sha_src = (source / "libkern/crypto/corecrypto_sha2.c").read_text()
patch = next((root / "patches").glob("0039-*.patch")).read_text()
cursor = 0
for hunk in re.split(r"^@@ .*? @@.*\n", patch, flags=re.M)[1:]:
    lines = hunk.splitlines(keepends=True)
    before = "".join(l[1:] for l in lines if l.startswith((" ", "-")))
    after = "".join(l[1:] for l in lines if l.startswith((" ", "+")))
    pos = sha_src.index(before, cursor)
    sha_src = sha_src[:pos] + after + sha_src[pos + len(before):]
    cursor = pos + len(after)
sha_wrappers = sha_src[sha_src.index("#if defined(CRYPTO_SHA2)"):
                       sha_src.index("\n#else\n\n/* As these are part of the KPI")] + "\n#endif\n"
assert "g_crypto_funcs =" not in sha_wrappers
assert "linux64: SHA384 requires a registered crypto provider" in sha_wrappers
crypto_files = [
    "ccdigest_init.c", "ccdigest_update.c", "ccdigest_final_64be.c",
    "ccsha256_ltc_di.c", "ccsha256_ltc_compress.c", "ccsha256_K.c",
    "ccsha256_initial_state.c", "ccsha512_ltc_di.c", "ccsha512_ltc_compress.c",
    "ccsha512_K.c", "ccsha512_initial_state.c", "cc_clear.c",
]
# Extract the actual SHA1 context declaration to keep the native union
# layout. SHA1 isn't used by the original SHA256 image. Test-only abort
# functions below make an unexpected invocation fail, never fabricate a hash.
sha1_header = (source / "libkern/libkern/crypto/sha1.h").read_text()
sha1_context = re.search(r"typedef struct sha1_ctxt \{.*?\} SHA1_CTX;", sha1_header, re.S)
assert sha1_context
taint_defs = "\n".join(re.findall(
    r"^#define CS_VALIDATE_(?:TAINTED|NX)\s+0x[0-9a-fA-F]+",
    (source / "osfmk/vm/vm_protos.h").read_text(), re.M))
assert "CS_VALIDATE_TAINTED" in taint_defs and "CS_VALIDATE_NX" in taint_defs

image = runpy.run_path(str(root / "tests/make-smoke-exec.py"))["generate"]()
assert len(image) == 65536
assert hashlib.sha256(image).hexdigest() == "83c8a0099ee4d4268161e968dfe0c73e70187b72fb8b486fd4ea623b5685c82c"

# Independent oracle for the additional two arbitrary data pages (not
# instructions, not a Mach-O executable, never written to a file). Pin the
# full SHA256 answers, not just the first 20 bytes, to detect oracle drift.
pattern = bytes((i * 37 + (i >> 7) * 13 + 0x5a) & 255 for i in range(8192))
known = ("f15e39c6679738f9100b4d452cba709e5186c898db75d049bb6d828f6276d44f",
         "6267249d321876e78a50c816ba856259774ec4f82dc0bd67af4bfa1fc7bf1f24",
         "88ac90bc6b8c0abb40e8321a03d0d77f27972eb1977875cfbdc20d5cfcfb3308")
assert tuple(hashlib.sha256(x).hexdigest() for x in
             (pattern[:4096], pattern[4096:], pattern[4096:4096+128])) == known
oracle = "static const uint8_t known_truncated[3][20] = {\n" + "\n".join(
    "{" + ",".join(str(b) for b in bytes.fromhex(h)[:20]) + "}," for h in known) + "\n};"

# Independent hierarchical oracle: SHA256 of the concatenated SHA256
# digests of the constituent data chunks (including a last short chunk).
# Keep it on the same inert pattern, not the original Mach-O bytes.
def hierarchical_digest(data):
    return hashlib.sha256(b"".join(
        hashlib.sha256(data[i:i+1024]).digest()
        for i in range(0, len(data), 1024))).hexdigest()


hierarchical_known = (
    "41248a737b171e53698ababe015e635a788d3a812d2c3f63bb240c5d6e622799",
    "e66b9d366d1ec928963cb2801ee92ffaf6e67af55883c76f539acfcf2a3a793c",
    "8c44695dbd5a68bb250c23549196959bf284681410e861a9bce15b95f506306c",
)
assert tuple(hierarchical_digest(x) for x in
             (pattern[:4096], pattern[4096:], pattern[4096:4096+1280])) == hierarchical_known
oracle += "\nstatic const uint8_t known_hierarchical[3][32] = {\n" + "\n".join(
    "{" + ",".join(str(b) for b in bytes.fromhex(h)) + "}," for h in hierarchical_known) + "\n};"

preamble = r'''
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/types.h>

/* Kernel header portability declarations used by the existing SHA2 test. */
#define __enum_decl(name,type,...) typedef enum name __VA_ARGS__ name
#include <libkern/crypto/register_crypto.h>
#include <libkern/crypto/sha2.h>
#include <corecrypto/ccsha2.h>
#include "ccsha2_internal.h"
#include <kern/cs_blobs.h>

#define CRYPTO_SHA2 1
#define PAGE_SHIFT 12
#define PAGE_SHIFT_4K 12
#ifndef EBADEXEC
#define EBADEXEC 85 /* fixture errno number; compare result symbolically */
#endif
#define FALSE 0
#define TRUE 1
#define MIN(a,b) ((a)<(b)?(a):(b))
#define CAST_DOWN(type,value) ((type)(uintptr_t)(value))
typedef int boolean_t;
typedef unsigned long vm_size_t;
typedef unsigned long vm_offset_t;
typedef unsigned long long memory_object_offset_t;
typedef void *memory_object_t;
static unsigned long linux64_hook = 1;
static crypto_functions_t g_crypto_funcs = NULL;
static int cs_debug;
static _Noreturn void panic(const char *msg,...) {
    va_list ap;va_start(ap,msg);vfprintf(stderr,msg,ap);va_end(ap);
    fputc('\n',stderr);abort();
}
'''
sha_adapters = r'''
static void fixture_sha256_init(void *ctx) { SHA256_Init((SHA256_CTX *)ctx); }
static void fixture_sha256_update(void *ctx,const void *data,size_t len) {
    SHA256_Update((SHA256_CTX *)ctx,data,len);
}
static void fixture_sha256_final(void *digest,void *ctx) {
    SHA256_Final(digest,(SHA256_CTX *)ctx);
}
static void fixture_sha384_init(void *ctx) { SHA384_Init((SHA384_CTX *)ctx); }
static void fixture_sha384_update(void *ctx,const void *data,size_t len) {
    SHA384_Update((SHA384_CTX *)ctx,data,len);
}
static void fixture_sha384_final(void *digest,void *ctx) {
    SHA384_Final(digest,(SHA384_CTX *)ctx);
}
'''
sha1_abort = r'''
#define SHA_DIGEST_LENGTH 20
static _Noreturn void SHA1Init(SHA1_CTX *ctx) {(void)ctx;abort();}
static _Noreturn void SHA1Update(SHA1_CTX *ctx,const void *data,size_t len) {
    (void)ctx;(void)data;(void)len;abort();
}
static _Noreturn void SHA1Final(void *digest,SHA1_CTX *ctx) {
    (void)digest;(void)ctx;abort();
}
'''
hash_view = r'''
/* Fixture-only projection of the fields that the native hash routine reads.
 * Not the production cs_blob ABI: deliberately no vnode, signing flags,
 * entitlement, trust, platform or policy fields. Never installed anywhere. */
struct cs_blob {
    struct cs_blob *csb_next;
    off_t csb_base_offset,csb_start_offset,csb_end_offset;
    vm_size_t csb_mem_size;
    vm_offset_t csb_mem_offset;
    void *csb_mem_kaddr;
    const struct cs_hash *csb_hashtype;
    int csb_hash_pageshift,csb_hash_firstlevel_pageshift;
    const CS_CodeDirectory *csb_cd;
};
unsigned long cs_validate_page_no_hash,cs_validate_page_bad_hash;
'''
body = r'''
enum { PAGE=4096, SIG=8192, SIG_BYTES=196, CD=20, CD_BYTES=176, TOTAL=65536 };
#define CDOFF(field) offsetof(CS_CodeDirectory,field)
static unsigned malformed_checks;
static const CS_CodeDirectory *parse(const uint8_t *sig,size_t n) {
    const CS_CodeDirectory *cd=NULL;
    const CS_GenericBlob *ent=NULL,*der=NULL;
    assert(cs_validate_csblob(sig,n,&cd,&ent,&der)==0);
    assert(cd && !ent && !der);
    return cd;
}
static void malformed(const uint8_t *sig,size_t n) {
    const CS_CodeDirectory *cd=NULL;
    const CS_GenericBlob *ent=NULL,*der=NULL;
    assert(cs_validate_csblob(sig,n,&cd,&ent,&der)==EBADEXEC);
    ++malformed_checks;
}
static void set32(uint8_t *buf,size_t offset,uint32_t value) {
    uint32_t be=htonl(value);memcpy(buf+offset,&be,4);
}
/* Each nonzero truncation occupies exactly its declared host allocation,
 * with ASan's right redzone at the logical endpoint. For zero bytes, pass
 * NULL explicitly; the native short-length guard must not dereference it.
 * A second pass shortens advertised lengths too, to exercise nested
 * parser bounds rather than only the outer length check. */
static void test_truncations(const uint8_t *sig) {
    malformed(NULL,0);
    for(size_t n=1;n<SIG_BYTES;n++) {
        uint8_t *truncated=malloc(n);
        assert(truncated);
        memcpy(truncated,sig,n);
        malformed(truncated,n);
        if(n>=sizeof(CS_GenericBlob)) {
            set32(truncated,4,(uint32_t)n);
            malformed(truncated,n);
            if(n>=CD+sizeof(CS_GenericBlob)) {
                set32(truncated,CD+4,(uint32_t)(n-CD));
                malformed(truncated,n);
            }
        }
        free(truncated);
    }
    for(size_t n=1;n<CD_BYTES;n++) {
        uint8_t *truncated=malloc(n);
        assert(truncated);
        memcpy(truncated,sig+CD,n);
        malformed(truncated,n);
        if(n>=sizeof(CS_GenericBlob)) {
            set32(truncated,4,(uint32_t)n);
            malformed(truncated,n);
        }
        free(truncated);
    }
}
static void bad32(const uint8_t *sig,size_t offset,uint32_t value) {
    uint8_t copy[SIG_BYTES];memcpy(copy,sig,sizeof(copy));
    set32(copy,offset,value);malformed(copy,sizeof(copy));
}
static void bad8(const uint8_t *sig,size_t offset,uint8_t value) {
    uint8_t copy[SIG_BYTES];memcpy(copy,sig,sizeof(copy));
    copy[offset]=value;malformed(copy,sizeof(copy));
}
static struct cs_blob view(const uint8_t *sig,const CS_CodeDirectory *cd) {
    assert(cd==(const CS_CodeDirectory *)(sig+CD));
    assert(ntohl(cd->flags)==CS_ADHOC && cd->platform==0);
    assert(cd->hashType==CS_HASHTYPE_SHA256 && cd->hashSize==32 && cd->pageSize==12);
    assert(ntohl(cd->nSpecialSlots)==0 && ntohl(cd->nCodeSlots)==2);
    return (struct cs_blob){.csb_end_offset=SIG,.csb_mem_size=SIG_BYTES,
        .csb_mem_kaddr=(void *)sig,.csb_cd=cd,.csb_hashtype=cs_find_md(cd->hashType),
        .csb_hash_pageshift=cd->pageSize};
}
static void page(struct cs_blob *v,memory_object_offset_t offset,const void *data,
    boolean_t expected,unsigned expected_taint,vm_size_t expected_bytes) {
    vm_size_t bytes=0;unsigned taint=~0u;
    unsigned long missing=cs_validate_page_no_hash,bad=cs_validate_page_bad_hash;
    boolean_t validated=cs_validate_hash(v,NULL,offset,data,&bytes,&taint);
    assert(validated==expected && taint==expected_taint && bytes==expected_bytes);
    assert(cs_validate_page_no_hash==missing+(!expected));
    assert(cs_validate_page_bad_hash==bad+!!(expected_taint&CS_VALIDATE_TAINTED));
}
/* Copies of public-format metadata consumed only by the isolated parser.
 * These never acquire an owner, policy, entitlement or executable status.
 * Exercise exact bounds, repeated entries, and arithmetic overflow; no
 * valid production signature is generated or written. */
static void test_more_malformed(const uint8_t *sig) {
    unsigned before=malformed_checks;
    static const uint32_t bad_offsets[]={SIG_BYTES+1,UINT32_MAX,UINT32_MAX-7};
    for(size_t i=0;i<sizeof(bad_offsets)/sizeof(bad_offsets[0]);i++) {
        bad32(sig,4,bad_offsets[i]);
        bad32(sig,16,bad_offsets[i]);
        bad32(sig,CD+CDOFF(length),bad_offsets[i]);
        bad32(sig,CD+CDOFF(hashOffset),bad_offsets[i]);
        bad32(sig,CD+CDOFF(identOffset),bad_offsets[i]);
        bad32(sig,CD+CDOFF(scatterOffset),bad_offsets[i]);
        bad32(sig,CD+CDOFF(teamOffset),bad_offsets[i]);
    }
    bad32(sig,8,0); /* no primary directory */
    bad32(sig,8,(SIG_BYTES-12)/8+1); /* overflowing index array */
    bad32(sig,CD+CDOFF(nSpecialSlots),UINT32_MAX-1);
    bad32(sig,CD+CDOFF(nCodeSlots),UINT32_MAX-1);
    bad32(sig,CD+CDOFF(nCodeSlots),3); /* one additional hash outside exact buffer */
    bad32(sig,CD+CDOFF(identOffset),CD_BYTES);
    bad32(sig,CD+CDOFF(teamOffset),CD_BYTES);

    /* Distinct underlying copies of the same hash declaration must be
     * rejected just as duplicate pointers are; no mixed rank selection. */
    uint8_t twice[28+2*CD_BYTES];
    memcpy(twice,sig,20);
    memcpy(twice+28,sig+CD,CD_BYTES);
    memcpy(twice+28+CD_BYTES,sig+CD,CD_BYTES);
    set32(twice,4,sizeof(twice));set32(twice,8,2);
    set32(twice,16,28);set32(twice,20,CSSLOT_ALTERNATE_CODEDIRECTORIES);
    set32(twice,24,28+CD_BYTES);
    malformed(twice,sizeof(twice));
    set32(twice,20,CSSLOT_CODEDIRECTORY); /* repeated primary */
    malformed(twice,sizeof(twice));
    set32(twice,8,1);set32(twice,12,CSSLOT_ALTERNATE_CODEDIRECTORIES);
    malformed(twice,sizeof(twice)); /* only alternate; missing primary */

    uint8_t scatter[CD_BYTES+2*sizeof(SC_Scatter)]={0};
    memcpy(scatter,sig+CD,CD_BYTES);
    set32(scatter,CDOFF(length),sizeof(scatter));
    set32(scatter,CDOFF(scatterOffset),CD_BYTES);
    set32(scatter,CD_BYTES+offsetof(SC_Scatter,count),UINT32_MAX);
    set32(scatter,CD_BYTES+sizeof(SC_Scatter)+offsetof(SC_Scatter,count),1);
    malformed(scatter,sizeof(scatter)); /* native nPages accumulation overflow */
    set32(scatter,CD_BYTES+offsetof(SC_Scatter,count),1);
    malformed(scatter,sizeof(scatter)); /* no zero-count terminator */
    set32(scatter,CDOFF(length),sizeof(scatter)-1);
    malformed(scatter,sizeof(scatter)-1); /* truncated last scatter record */

    /* Keep the header/identifier/ordinary hash slots in bounds so the
     * native linkage range checks are actually reached on malformed input. */
    uint8_t linkage[256]={0};
    memcpy(linkage,sig+CD,88);
    set32(linkage,CDOFF(version),CS_SUPPORTSLINKAGE);
    set32(linkage,CDOFF(length),sizeof(linkage));
    set32(linkage,CDOFF(identOffset),sizeof(CS_CodeDirectory));
    memcpy(linkage+sizeof(CS_CodeDirectory),"data-only",sizeof("data-only"));
    set32(linkage,CDOFF(hashOffset),128);
    linkage[CDOFF(linkageHashType)]=CS_HASHTYPE_SHA256;
    set32(linkage,CDOFF(linkageOffset),UINT32_MAX);
    set32(linkage,CDOFF(linkageSize),1);
    malformed(linkage,sizeof(linkage));
    set32(linkage,CDOFF(linkageOffset),sizeof(linkage)-1);
    set32(linkage,CDOFF(linkageSize),UINT32_MAX);
    malformed(linkage,sizeof(linkage));
    printf("PASS: %u additional deterministic malformed, duplicate and overflow metadata cases\n",
        malformed_checks-before);
}

/* The extra data pages are an arbitrary counter pattern, not an executable.
 * This raw directory-shaped byte array is stack-local metadata used only by
 * the extracted parser. It is never serialized, attached or authorized. */
static void data_directory(uint8_t *raw,size_t len,const uint8_t *sig,
    uint8_t type,uint8_t width) {
    assert(len>=CD_BYTES || len==112+2*CS_SHA256_TRUNCATED_LEN);
    memset(raw,0,len);
    memcpy(raw,sig+CD,88);
    set32(raw,CDOFF(flags),0);
    set32(raw,CDOFF(length),(uint32_t)len);
    memset(raw+88,0,24);
    memcpy(raw+88,"data-only",sizeof("data-only"));
    raw[CDOFF(hashType)]=type;
    raw[CDOFF(hashSize)]=width;
    assert(raw[CDOFF(platform)]==0 && !g_crypto_funcs);
}
static struct cs_blob data_view(uint8_t *raw,size_t len,const CS_CodeDirectory *cd) {
    assert(cd==(const CS_CodeDirectory *)raw && ntohl(cd->flags)==0 && !cd->platform);
    return (struct cs_blob){.csb_end_offset=SIG,.csb_mem_size=len,
        .csb_mem_kaddr=raw,.csb_cd=cd,.csb_hashtype=cs_find_md(cd->hashType),
        .csb_hash_pageshift=cd->pageSize};
}
static void fill_data(uint8_t *data) {
    for(size_t i=0;i<2*PAGE;i++)data[i]=(uint8_t)(i*37+(i>>7)*13+0x5a);
}
static void test_mixed_algorithm_metadata(const uint8_t *sig) {
    /* Two different hash declarations, not a signed image. Leave every
     * digest byte zero; use only the native metadata parser. The strongest
     * declaration should be selected irrespective of primary/alternate
     * role or index order, but a malformed declaration must be rejected. */
    enum { IDX=28,FULL=112+2*SHA256_DIGEST_LENGTH,
        TRUNC=112+2*CS_SHA256_TRUNCATED_LEN,RAW=IDX+FULL+TRUNC };
    _Alignas(CS_CodeDirectory) uint8_t raw[RAW];
    memset(raw,0,sizeof(raw));
    memcpy(raw,sig,sizeof(CS_SuperBlob));
    set32(raw,4,sizeof(raw));set32(raw,8,2);
    data_directory(raw+IDX,FULL,sig,CS_HASHTYPE_SHA256,SHA256_DIGEST_LENGTH);
    data_directory(raw+IDX+FULL,TRUNC,sig,CS_HASHTYPE_SHA256_TRUNCATED,
        CS_SHA256_TRUNCATED_LEN);
    for(unsigned strong_primary=0;strong_primary<2;strong_primary++){
        for(unsigned strongest_first=0;strongest_first<2;strongest_first++){
            size_t full_index=strongest_first?12:20;
            size_t truncated_index=strongest_first?20:12;
            set32(raw,full_index,strong_primary?CSSLOT_CODEDIRECTORY:
                CSSLOT_ALTERNATE_CODEDIRECTORIES);
            set32(raw,full_index+4,IDX);
            set32(raw,truncated_index,strong_primary?CSSLOT_ALTERNATE_CODEDIRECTORIES:
                CSSLOT_CODEDIRECTORY);
            set32(raw,truncated_index+4,IDX+FULL);
            assert(parse(raw,sizeof(raw))==(const CS_CodeDirectory *)(raw+IDX));
            size_t alternate=strong_primary?IDX+FULL:IDX;
            uint8_t old=raw[alternate+CDOFF(hashSize)];
            raw[alternate+CDOFF(hashSize)]=old-1;
            malformed(raw,sizeof(raw));
            raw[alternate+CDOFF(hashSize)]=old;
            assert(parse(raw,sizeof(raw))==(const CS_CodeDirectory *)(raw+IDX));
        }
    }
    assert(!g_crypto_funcs);
    puts("PASS: native metadata-only SHA256 versus truncated SHA256 rank selection in four arrangements; malformed alternate rejected");
}
static void test_hierarchical_sha256(const uint8_t *sig) {
    enum { WIDTH=SHA256_DIGEST_LENGTH,RAW=112+2*WIDTH,
        FIRST_SHIFT=10,FIRST=1<<FIRST_SHIFT,PARTIAL=1280,BASE=3*PAGE };
    _Alignas(CS_CodeDirectory) uint8_t raw[RAW];
    uint8_t data[2*PAGE],changed[PAGE];
    data_directory(raw,sizeof(raw),sig,CS_HASHTYPE_SHA256,WIDTH);
    fill_data(data);
    memcpy(raw+112,known_hierarchical[0],WIDTH);
    memcpy(raw+112+WIDTH,known_hierarchical[1],WIDTH);
    struct cs_blob v=data_view(raw,sizeof(raw),parse(raw,sizeof(raw)));
    v.csb_hash_firstlevel_pageshift=FIRST_SHIFT;
    page(&v,0,data,TRUE,0,PAGE);
    page(&v,PAGE,data+PAGE,TRUE,0,PAGE);
    for(unsigned i=0;i<2;i++){
        for(unsigned j=0;j<PAGE/FIRST;j++){
            memcpy(changed,data+i*PAGE,PAGE);
            changed[j*FIRST+9]^=1;
            page(&v,i*PAGE,changed,TRUE,CS_VALIDATE_TAINTED,PAGE);
        }
    }

    /* Exercise the independent range and base-offset handling without
     * any vnode, authorization or process state. */
    v.csb_base_offset=BASE;
    page(&v,BASE,data,TRUE,0,PAGE);
    page(&v,BASE+PAGE,data+PAGE,TRUE,0,PAGE);
    page(&v,BASE-PAGE,data,FALSE,0,0);
    page(&v,BASE+2*PAGE,data,FALSE,0,0);
    v.csb_start_offset=PAGE;
    page(&v,BASE,data,FALSE,0,0);
    page(&v,BASE+PAGE,data+PAGE,TRUE,0,PAGE);

    /* A final short component is included in the hierarchical digest;
     * even a matching partial page must retain the native NX result. */
    set32(raw,CDOFF(codeLimit),PAGE+PARTIAL);
    v=data_view(raw,sizeof(raw),parse(raw,sizeof(raw)));
    v.csb_hash_firstlevel_pageshift=FIRST_SHIFT;
    page(&v,PAGE,data+PAGE,TRUE,CS_VALIDATE_NX|CS_VALIDATE_TAINTED,PAGE);
    memcpy(raw+112+WIDTH,known_hierarchical[2],WIDTH);
    page(&v,PAGE,data+PAGE,TRUE,CS_VALIDATE_NX,PAGE);
    memcpy(changed,data+PAGE,PAGE);changed[PARTIAL-1]^=1;
    page(&v,PAGE,changed,TRUE,CS_VALIDATE_NX|CS_VALIDATE_TAINTED,PAGE);
    assert(!g_crypto_funcs);
    puts("PASS: native hierarchical SHA256 inert data, eight subpage mutations, file-offset ranges and short final component NX/taint");
}
static void test_truncated_sha256(const uint8_t *sig) {
    enum { WIDTH=CS_SHA256_TRUNCATED_LEN, RAW=112+2*WIDTH };
    uint8_t raw[RAW],data[2*PAGE],changed[PAGE];
    data_directory(raw,sizeof(raw),sig,CS_HASHTYPE_SHA256_TRUNCATED,WIDTH);
    fill_data(data);
    memcpy(raw+112,known_truncated[0],WIDTH);
    memcpy(raw+112+WIDTH,known_truncated[1],WIDTH);
    struct cs_blob v=data_view(raw,sizeof(raw),parse(raw,sizeof(raw)));
    assert(v.csb_hashtype->cs_type==CS_HASHTYPE_SHA256_TRUNCATED);
    assert(v.csb_hashtype->cs_size==20 && v.csb_hashtype->cs_digest_size==32);
    page(&v,0,data,TRUE,0,PAGE);
    page(&v,PAGE,data+PAGE,TRUE,0,PAGE);
    memcpy(changed,data+PAGE,PAGE);changed[9]^=1;
    page(&v,PAGE,changed,TRUE,CS_VALIDATE_TAINTED,PAGE);
    raw[112+WIDTH-1]^=1; /* last byte of the effective digest must be compared */
    page(&v,0,data,TRUE,CS_VALIDATE_TAINTED,PAGE);
    page(&v,PAGE,data+PAGE,TRUE,0,PAGE);
    raw[112+WIDTH-1]^=1;
    page(&v,0,data,TRUE,0,PAGE);
    raw[CDOFF(hashSize)]=WIDTH+1;
    malformed(raw,sizeof(raw));
    raw[CDOFF(hashSize)]=WIDTH-1;
    malformed(raw,sizeof(raw));
    raw[CDOFF(hashSize)]=WIDTH;
    set32(raw,CDOFF(codeLimit),PAGE+128);
    v=data_view(raw,sizeof(raw),parse(raw,sizeof(raw)));
    page(&v,PAGE,data+PAGE,TRUE,CS_VALIDATE_TAINTED|CS_VALIDATE_NX,PAGE);
    memcpy(raw+112+WIDTH,known_truncated[2],WIDTH);
    page(&v,PAGE,data+PAGE,TRUE,CS_VALIDATE_NX,PAGE);
    assert(!g_crypto_funcs);
    puts("PASS: genuine native SHA256-truncated arbitrary data pages, exact 20-byte known answers and taint/NX checks");
}
static void sha384_metadata(uint8_t *raw,size_t len,const uint8_t *sig) {
    data_directory(raw,len,sig,CS_HASHTYPE_SHA384,SHA384_DIGEST_LENGTH);
    /* Zero digest bytes are intentionally not a hash answer. A valid
     * structural parse is not a successful cryptographic verification. */
    const CS_CodeDirectory *cd=parse(raw,len);
    const struct cs_hash *h=cs_find_md(cd->hashType);
    assert(h && h->cs_size==48 && h->cs_digest_size==48 && !g_crypto_funcs);
}
static void test_sha384_metadata(const uint8_t *sig) {
    uint8_t raw[112+2*SHA384_DIGEST_LENGTH];
    sha384_metadata(raw,sizeof(raw),sig);
    raw[CDOFF(hashSize)]=SHA384_DIGEST_LENGTH-1;
    malformed(raw,sizeof(raw));
    raw[CDOFF(hashSize)]=SHA384_DIGEST_LENGTH+1;
    malformed(raw,sizeof(raw));
    puts("PASS: SHA384 structural metadata only, correct 48-byte declaration; provider absent");
}
static void missing_sha384_provider(const uint8_t *sig) {
    /* A separate test process expects a real terminal native panic, not a
     * fabricated SHA384 descriptor or a resumed hash operation. Suppress
     * core files for this isolated child only. */
    struct rlimit no_core={0,0};
    assert(setrlimit(RLIMIT_CORE,&no_core)==0);
    uint8_t raw[112+2*SHA384_DIGEST_LENGTH],data[2*PAGE];
    sha384_metadata(raw,sizeof(raw),sig);
    struct cs_blob v=data_view(raw,sizeof(raw),parse(raw,sizeof(raw)));
    fill_data(data);
    page(&v,0,data,FALSE,0,0);
    assert(!"missing SHA384 provider unexpectedly returned");
}
int main(int argc,char **argv) {
    assert((argc==2 || argc==3) && !g_crypto_funcs);
    /* Real XNU header offsets including the versioned 0x20400 metadata. */
    _Static_assert(offsetof(CS_CodeDirectory,hashOffset)==16,"hash offset");
    _Static_assert(offsetof(CS_CodeDirectory,identOffset)==20,"identifier offset");
    _Static_assert(offsetof(CS_CodeDirectory,nSpecialSlots)==24,"special slots");
    _Static_assert(offsetof(CS_CodeDirectory,nCodeSlots)==28,"code slots");
    _Static_assert(offsetof(CS_CodeDirectory,hashSize)==36,"hash metadata");
    _Static_assert(offsetof(CS_CodeDirectory,end_withExecSeg)==88,"version 0x20400");
    (void)oop_jit_conversion;
    uint8_t *media=mmap(NULL,TOTAL,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(media!=MAP_FAILED);
    FILE *f=fopen(argv[1],"rb");
    assert(f && fread(media,1,TOTAL,f)==TOTAL && fgetc(f)==EOF && !fclose(f));
    assert(!mprotect(media,TOTAL,PROT_READ));
    const uint8_t *sig=media+SIG;
    const CS_CodeDirectory *cd=parse(sig,SIG_BYTES);
    assert(cd==(const CS_CodeDirectory *)(sig+CD));
    assert(ntohl(cd->version)==0x20400 && ntohl(cd->length)==CD_BYTES);
    assert(ntohl(cd->hashOffset)==112 && ntohl(cd->identOffset)==88);
    assert(ntohl(cd->codeLimit)==SIG);
    assert(!strcmp((const char *)cd+ntohl(cd->identOffset),"org.xnulinux.smoke.exec"));
    /* Native parser also accepts a raw CodeDirectory as metadata. */
    assert(parse(sig+CD,CD_BYTES)==cd);
    assert(!g_crypto_funcs);

    if(argc==3){
        assert(!strcmp(argv[2],"--missing-sha384-provider"));
        missing_sha384_provider(sig);
        abort();
    }
    /* Adversarial structural copies, never attached anywhere. */
    test_truncations(sig);
    bad32(sig,0,0);bad32(sig,4,SIG_BYTES+1);bad32(sig,4,8);
    bad32(sig,8,UINT32_MAX);bad32(sig,12,CSSLOT_ENTITLEMENTS);
    bad32(sig,12,CSSLOT_DER_ENTITLEMENTS);bad32(sig,12,99);
    bad32(sig,16,SIG_BYTES+1);bad32(sig,16,SIG_BYTES);
    bad32(sig,CD,0);bad32(sig,CD+4,CD_BYTES+1);bad32(sig,CD+4,8);
    bad32(sig,CD+16,CD_BYTES+1);bad32(sig,CD+20,0);
    bad32(sig,CD+20,CD_BYTES+1);bad32(sig,CD+24,UINT32_MAX);
    bad32(sig,CD+28,UINT32_MAX);
    bad8(sig,CD+36,31);bad8(sig,CD+37,0xff);bad8(sig,CD+39,0);
    bad32(sig,CD+44,CD_BYTES+1);bad32(sig,CD+48,CD_BYTES+1);
    uint8_t copy[SIG_BYTES];memcpy(copy,sig,sizeof(copy));
    set32(copy,CD+20,CD_BYTES-1);copy[sizeof(copy)-1]=0x41;
    malformed(copy,sizeof(copy)); /* unterminated identifier */
    uint8_t duplicate[28+CD_BYTES];
    memcpy(duplicate,sig,20);memcpy(duplicate+28,sig+CD,CD_BYTES);
    set32(duplicate,4,sizeof(duplicate));set32(duplicate,8,2);
    set32(duplicate,16,28);set32(duplicate,20,CSSLOT_ALTERNATE_CODEDIRECTORIES);
    set32(duplicate,24,28);malformed(duplicate,sizeof(duplicate));

    /* Real native hash calculation through verified hosted SHA256/LTC.
     * validated=true only means a hash was found; taint is independent.
     * Both original code pages must have zero taint. */
    struct cs_blob v=view(sig,cd);
    page(&v,0,media,TRUE,0,PAGE);
    page(&v,PAGE,media+PAGE,TRUE,0,PAGE);
    uint8_t changed[PAGE];
    for(unsigned i=0;i<2;i++){
        memcpy(changed,media+i*PAGE,PAGE);changed[9]^=1;
        page(&v,i*PAGE,changed,TRUE,CS_VALIDATE_TAINTED,PAGE);
    }
    memcpy(copy,sig,sizeof(copy));copy[CD+112+32]^=1;
    struct cs_blob altered=view(copy,parse(copy,sizeof(copy)));
    page(&altered,0,media,TRUE,0,PAGE);
    page(&altered,PAGE,media+PAGE,TRUE,CS_VALIDATE_TAINTED,PAGE);
    /* No hash is not successful validation, even if taint is clear. */
    page(&v,SIG,media+SIG,FALSE,0,0);
    struct cs_blob absent=v;absent.csb_mem_kaddr=NULL;
    page(&absent,0,media,FALSE,0,0);
    /* Native partial-page codeLimit handling also marks NX. The unchanged
     * full-page hash must not validate the truncated bytes as clean. */
    memcpy(copy,sig,sizeof(copy));
    set32(copy,CD+32,PAGE+128);
    altered=view(copy,parse(copy,sizeof(copy)));
    page(&altered,PAGE,media+PAGE,TRUE,CS_VALIDATE_NX|CS_VALIDATE_TAINTED,PAGE);
    assert(cs_validate_page_no_hash==2 && cs_validate_page_bad_hash==4);
    test_more_malformed(sig);
    test_truncated_sha256(sig);
    test_mixed_algorithm_metadata(sig);
    test_hierarchical_sha256(sig);
    test_sha384_metadata(sig);
    assert(!g_crypto_funcs && !munmap(media,TOTAL));
    puts("PASS: native CodeDirectory structural parser and genuine SHA256 page integrity; malformed metadata rejected, altered pages tainted, missing hashes not validated, partial page NX (no authorization/exec)");
    return 0;
}
'''
full = "\n".join((preamble, sha_wrappers, sha_adapters, sha1_context.group(),
                  sha1_abort, native, taint_defs, hash_view, native_hash, oracle, body))
with tempfile.TemporaryDirectory(prefix="xnu-native-codedirectory-integrity.") as td:
    work = Path(td)
    fixture = work / "fixture.c"
    fixture.write_text(full)
    original = work / "original-data.bin"
    original.write_bytes(image)
    exe = work / "fixture"
    ccsrc = source / "osfmk/corecrypto"
    cmd = shlex.split(os.environ.get("CLANG", "clang")) + [
        "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-UNDEBUG",
        "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
        "-I", str(source / "EXTERNAL_HEADERS"), "-I", str(source / "libkern"),
        "-I", str(source / "osfmk"), "-I", str(ccsrc),
        str(fixture), *[str(ccsrc / name) for name in crypto_files], "-o", str(exe),
    ]
    subprocess.run(cmd, check=True)
    env = {**os.environ, "ASAN_OPTIONS": "halt_on_error=1:disable_coredump=1",
           "UBSAN_OPTIONS": "halt_on_error=1"}
    subprocess.run([str(exe), str(original)], check=True, env=env)
    refusal = subprocess.run([str(exe), str(original), "--missing-sha384-provider"],
                             env=env, cwd=work, capture_output=True, text=True)
    assert refusal.returncode == -signal.SIGABRT, (refusal.returncode, refusal.stderr)
    assert refusal.stderr == "linux64: SHA384 requires a registered crypto provider\n", refusal.stderr
    print("PASS: genuine native SHA384 request aborts on the missing registered provider; no SHA384 digest or trust verdict")
