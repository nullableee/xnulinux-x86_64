#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Isolated test of native open-source CodeDirectory metadata and page integrity.

The generated original image is data only. Extract XNU's existing
cs_validate_blob/codedirectory/csblob, hashes and cs_validate_hash from
ubc_subr.c, use the actual cs_blobs.h layouts and the already linked portable
LTC SHA256 implementation + 0039 wrapper. Do not construct a production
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

# Native cs_hash deliberately erases SHA256_CTX* to void* through a function
# pointer cast (ABI-compatible on x86_64, but ISO C's indirect-call type
# sanitizer correctly reports it). Keep the actual parser and hash routine
# intact, adapting only the two fixture SHA256 table entries to type-correct
# host callback signatures. This does not test the original indirect-call
# cast and is not a change to any production dispatch table.
for native_name, adapter in (
    ("(cs_md_init)SHA256_Init", "fixture_sha256_init"),
    ("(cs_md_update)SHA256_Update", "fixture_sha256_update"),
    ("(cs_md_final)SHA256_Final", "fixture_sha256_final"),
):
    assert native.count(native_name) == 2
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
sha256_adapters = r'''
static void fixture_sha256_init(void *ctx) { SHA256_Init((SHA256_CTX *)ctx); }
static void fixture_sha256_update(void *ctx,const void *data,size_t len) {
    SHA256_Update((SHA256_CTX *)ctx,data,len);
}
static void fixture_sha256_final(void *digest,void *ctx) {
    SHA256_Final(digest,(SHA256_CTX *)ctx);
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
int main(int argc,char **argv) {
    assert(argc==2 && !g_crypto_funcs);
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
    assert(!g_crypto_funcs && !munmap(media,TOTAL));
    puts("PASS: native CodeDirectory structural parser and genuine SHA256 page integrity; malformed metadata rejected, altered pages tainted, missing hashes not validated, partial page NX (no authorization/exec)");
    return 0;
}
'''
full = "\n".join((preamble, sha_wrappers, sha256_adapters, sha1_context.group(),
                  sha1_abort, native, taint_defs, hash_view, native_hash, body))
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
    subprocess.run([str(exe), str(original)], check=True, env={
        **os.environ, "ASAN_OPTIONS": "halt_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })
