#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Exercise the actual bounded read-only 994/995 reply helper with a
synthetic immutable 64 KiB sector pattern, original Mach-O medium, and
fixed non-executable 4 MiB transport plus both nonbootable 16 MiB FAT
diagnostics (text and Mach-O data). Use actual bounded mailbox walk
and separately protected guest/host aliases; deliberately make the backing
PROT_READ and guard it. No device, filesystem, host file, VM or privilege.
"""
import hashlib
import os
import shutil
from pathlib import Path
import runpy
import subprocess
import tempfile

root=Path(__file__).resolve().parents[1]
source=r'''
#define main rng_fixture_main
#include "rng-bounce.c"
#undef main
#undef BAD
#undef OK
#include "fki_disk_bounce.h"
#include "fki_smoke_exec.h"
#include <stdbool.h>
#define DISK_BYTES 65536u
#define MAX_READ 512u
#define SIZE_CALL 995u
#define READ_CALL 994u
_Static_assert(LINUX64_CALL_RAMDISK_SIZE==SIZE_CALL && LINUX64_CALL_RAMDISK_RW==READ_CALL,"disk ABI");
_Static_assert(LINUX64_RAMDISK_SIZE_BYTES==8 && LINUX64_RAMDISK_STATUS_BYTES==8 && LINUX64_RAMDISK_MAX_READ==MAX_READ,"disk geometry");
_Static_assert(FKI_SMOKE_DISK_BYTES==DISK_BYTES,"exact synthetic disk");
static unsigned char *disk;
static unsigned char exec_expected[DISK_BYTES];
static bool is_exec, is_transport, is_fat, is_macho_diag;
static unsigned char transport_expected[FKI_SMOKE_STORAGE_TRANSPORT_BYTES];
static unsigned char fat_expected[FKI_SMOKE_FAT_DIAG_BYTES];
static void *disk_reserved;
static unsigned char expected_byte(uint64_t n) {return is_fat?fat_expected[n]:is_transport?transport_expected[n]:is_exec?exec_expected[n]:(unsigned char)((n*37u+(n>>9)*11u+0x5au)&255u);}
static void disk_reset(void) {
    reset();ledger.smoke_ramdisk=!is_exec&&!is_transport&&!is_fat;
    ledger.smoke_exec_ramdisk=is_exec;ledger.smoke_storage_transport=is_transport;
    ledger.smoke_fat_diag=is_fat&&!is_macho_diag;
    ledger.smoke_macho_diag=is_macho_diag;
    if(is_fat)ledger.desc.smoke_root=0;
    capture.cr3=KC_PA+ROOT_PAGE*PG;
}
static int invoke(const struct xnu_kernel_tables_snapshot *l,const struct fki_x86_state *state,
    uint64_t root,unsigned int stage,unsigned long call,unsigned long a1,unsigned long a2,const unsigned char *image) {
    assert(!mprotect(guest,KC_BYTES,PROT_NONE));
    int rc=fki_disk_bounce(l,state,root,stage,call,a1,a2,image);
    assert(!mprotect(guest,KC_BYTES,PROT_READ|PROT_WRITE));
    return rc;
}
static void put64(unsigned char *dst,uint64_t x) {for(unsigned int i=0;i<8;i++)dst[i]=(unsigned char)(x>>(8*i));}
static void expect_size(const unsigned char *image,uint64_t root,unsigned int stage) {
    memcpy(saved,host,KC_BYTES);memcpy(boot_saved,boot_pt,BOOT_BYTES);
    unsigned char *s=saved+RNG_PAGE*PG;
    put64(s,((uint64_t)SIZE_CALL<<32)|8);put64(s+8,image?(is_fat?FKI_SMOKE_FAT_DIAG_BYTES:is_transport?FKI_SMOKE_STORAGE_TRANSPORT_BYTES:DISK_BYTES):0);
    assert(!invoke(&ledger,&capture,root,stage,SIZE_CALL,8,0,image));
    assert(!memcmp(saved,host,KC_BYTES)&&!memcmp(saved,guest,KC_BYTES)&&!memcmp(boot_saved,boot_pt,BOOT_BYTES));
}
static void expect_read(const unsigned char *image,uint64_t off,unsigned int len,int64_t status,uint64_t root,unsigned int stage) {
    memcpy(saved,host,KC_BYTES);memcpy(boot_saved,boot_pt,BOOT_BYTES);
    unsigned char *s=saved+RNG_PAGE*PG;
    put64(s,((uint64_t)READ_CALL<<32)|(8+len));put64(s+8,(uint64_t)status);
    for(unsigned int i=0;i<len;i++)s[16+i]=status?0:expected_byte(off+i);
    assert(!invoke(&ledger,&capture,root,stage,READ_CALL,off,len,image));
    assert(!memcmp(saved,host,KC_BYTES)&&!memcmp(saved,guest,KC_BYTES)&&!memcmp(boot_saved,boot_pt,BOOT_BYTES));
}
static void reject(const struct xnu_kernel_tables_snapshot *l,const struct fki_x86_state *state,
    uint64_t root,unsigned int stage,unsigned long call,unsigned long a1,unsigned long a2,const unsigned char *image) {
    memcpy(saved,host,KC_BYTES);memcpy(boot_saved,boot_pt,BOOT_BYTES);
    assert(invoke(l,state,root,stage,call,a1,a2,image)<0);
    assert(!memcmp(saved,host,KC_BYTES)&&!memcmp(saved,guest,KC_BYTES)&&!memcmp(boot_saved,boot_pt,BOOT_BYTES));
}
#define LIVE (KC_PA+ROOT_PAGE*PG)
#define BAD(call,a1,a2) reject(&ledger,&capture,LIVE,XNU_DESC_STAGE_READY,call,a1,a2,disk)
#define BAD_READ(a1,a2) BAD(READ_CALL,a1,a2)
static void test_fat_backing(const char *path,bool macho);

int main(int argc,char **argv) {
    assert(argc==4||argc==5);FILE *fp=fopen(argv[1],"rb");assert(fp&&fread(exec_expected,1,DISK_BYTES,fp)==DISK_BYTES&&fgetc(fp)==EOF&&!fclose(fp));
    int fd=memfd_create("disk-mailbox-fixture",MFD_CLOEXEC);
    assert(fd>=0&&!ftruncate(fd,KC_BYTES));host=guarded_alias(fd,&host_reservation);guest=guarded_alias(fd,&guest_reservation);
    assert(host!=guest&&!close(fd));
    disk_reserved=mmap(NULL,DISK_BYTES+2*PG,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(disk_reserved!=MAP_FAILED);disk=(unsigned char *)disk_reserved+PG;
    assert(!mprotect(disk,DISK_BYTES,PROT_READ|PROT_WRITE));
    for(unsigned int i=0;i<DISK_BYTES;i++)disk[i]=expected_byte(i);
    assert(!mprotect(disk,DISK_BYTES,PROT_READ));
    disk_reset();expect_size(disk,LIVE,XNU_DESC_STAGE_READY);
    BAD_READ(0,1); /* cannot overwrite an unconsumed completion */
    disk_reset();ledger.smoke_ramdisk=0;expect_size(NULL,LIVE,XNU_DESC_STAGE_READY);
    disk_reset();expect_read(disk,0,1,0,LIVE,XNU_DESC_STAGE_READY);
    disk_reset();expect_read(disk,DISK_BYTES-1,1,0,LIVE,XNU_DESC_STAGE_READY);
    disk_reset();expect_read(disk,DISK_BYTES-MAX_READ,MAX_READ,0,LIVE,XNU_DESC_STAGE_READY);
    disk_reset();expect_read(disk,511,2,0,LIVE,XNU_DESC_STAGE_READY);
    disk_reset();expect_read(disk,511,MAX_READ,0,LIVE,XNU_DESC_STAGE_READY);
    disk_reset();*leaf_live&=~NX;expect_read(disk,17,7,0,LIVE,XNU_DESC_STAGE_READY);
    for(unsigned int sector=0;sector<DISK_BYTES/MAX_READ;sector++) {
        disk_reset();expect_read(disk,sector*MAX_READ,MAX_READ,0,LIVE,XNU_DESC_STAGE_READY);
    }
    disk_reset();expect_read(disk,DISK_BYTES,1,-EINVAL,LIVE,XNU_DESC_STAGE_READY);
    disk_reset();expect_read(disk,DISK_BYTES-1,2,-EINVAL,LIVE,XNU_DESC_STAGE_READY);
    disk_reset();expect_read(disk,DISK_BYTES-511,MAX_READ,-EINVAL,LIVE,XNU_DESC_STAGE_READY);
    disk_reset();expect_read(disk,UINT64_MAX,MAX_READ,-EINVAL,LIVE,XNU_DESC_STAGE_READY);
    disk_reset();expect_read(disk,UINT64_MAX-510,MAX_READ,-EINVAL,LIVE,XNU_DESC_STAGE_READY);
    disk_reset();ledger.smoke_ramdisk=0;expect_read(NULL,0,MAX_READ,-ENXIO,LIVE,XNU_DESC_STAGE_READY);
    disk_reset();ledger.smoke_ramdisk=0;expect_read(NULL,UINT64_MAX,1,-ENXIO,LIVE,XNU_DESC_STAGE_READY);
    disk_reset();ledger.smoke_ramdisk=0;BAD_READ(0,1);
    disk_reset();reject(&ledger,&capture,LIVE,XNU_DESC_STAGE_READY,READ_CALL,0,1,NULL);
    disk_reset();ledger.smoke_ramdisk=2;BAD_READ(0,1);
    assert(fki_smoke_disk_pattern(disk,DISK_BYTES)&&!fki_smoke_disk_pattern(disk,DISK_BYTES-1)&&!fki_smoke_disk_pattern(NULL,DISK_BYTES));
    // Exact synthetic boot clone allowed; normal early BOOT or TABLES roots
    // must not expose the disk before descriptor ownership has been proved.
    disk_reset();capture.cr3=KC_PA+CLONE_PAGE*PG;expect_size(disk,0,XNU_DESC_STAGE_BOOT);
    disk_reset();capture.cr3=KC_PA+CLONE_PAGE*PG;expect_read(disk,1,512,0,0,XNU_DESC_STAGE_BOOT);
    disk_reset();capture.cr3=BOOT_PA;reject(&ledger,&capture,0,XNU_DESC_STAGE_BOOT,READ_CALL,0,1,disk);
    disk_reset();capture.cr3=KC_PA+CLONE_PAGE*PG;((uint64_t*)(host+CLONE_PAGE*PG))[0]^=1;
    reject(&ledger,&capture,0,XNU_DESC_STAGE_BOOT,READ_CALL,0,1,disk);
    disk_reset();reject(&ledger,&capture,LIVE,XNU_DESC_STAGE_TABLES,READ_CALL,0,1,disk);
    disk_reset();reject(&ledger,&capture,LIVE,XNU_DESC_STAGE_READY+1,READ_CALL,0,1,disk);
    disk_reset();BAD_READ(0,0);BAD_READ(0,MAX_READ+1);BAD_READ(0,ULONG_MAX);
    BAD(SIZE_CALL,0,0);BAD(SIZE_CALL,7,0);BAD(SIZE_CALL,9,0);BAD(SIZE_CALL,8,1);
    BAD(SIZE_CALL,(unsigned long)(guest+RNG_PAGE*PG),0);BAD(0,8,0);BAD(ULONG_MAX,8,0);
    reject(NULL,&capture,LIVE,XNU_DESC_STAGE_READY,READ_CALL,0,1,disk);
    reject(&ledger,NULL,LIVE,XNU_DESC_STAGE_READY,READ_CALL,0,1,disk);
    // Wrong root/permissions/PFN and overlapping registered mailbox must
    // reject before any backing read, data status or token publication.
    disk_reset();capture.cr3=LIVE+PG;BAD_READ(0,1);
    disk_reset();*leaf_live&=~2ULL;BAD_READ(0,1);
    disk_reset();*leaf_live|=4;BAD_READ(0,1);
    disk_reset();*leaf_live=(KC_PA+(RNG_PAGE+1)*PG)|RW|NX;BAD_READ(0,1);
    disk_reset();*leaf_live=ledger.expected.pa[0]|RW|NX;BAD_READ(0,1);
    disk_reset();ledger.rng_offset=PG;BAD_READ(0,1);
    disk_reset();ledger.expected.pa[0]=KC_PA+RNG_PAGE*PG;BAD_READ(0,1);
    disk_reset();ledger.verify_rng=NULL;BAD_READ(0,1);
    disk_reset();host[RNG_PAGE*PG+7]=0xff;BAD_READ(0,1);
    // Immutable source verified independently after every legitimate and
    // rejected request. PROT_READ would trap even one accidental write.
    for(unsigned int i=0;i<DISK_BYTES;i++)assert(disk[i]==expected_byte(i));
    // A second separately opted-in image uses the identical readonly ABI.
    // Registration verified the full original bytes; bounce does not expose
    // filesystem or code policy and cannot overwrite either medium.
    assert(!mprotect(disk,DISK_BYTES,PROT_READ|PROT_WRITE));
    memcpy(disk,exec_expected,DISK_BYTES);is_exec=true;
    assert(!mprotect(disk,DISK_BYTES,PROT_READ));
    disk_reset();assert(fki_disk_policy_valid(&ledger));expect_size(disk,LIVE,XNU_DESC_STAGE_READY);
    for(unsigned int sector=0;sector<DISK_BYTES/MAX_READ;sector++) {
        disk_reset();expect_read(disk,sector*MAX_READ,MAX_READ,0,LIVE,XNU_DESC_STAGE_READY);
    }
    disk_reset();expect_read(disk,511,512,0,LIVE,XNU_DESC_STAGE_READY);
    disk_reset();expect_read(disk,UINT64_MAX,512,-EINVAL,LIVE,XNU_DESC_STAGE_READY);
    disk_reset();ledger.smoke_ramdisk=1;assert(!fki_disk_policy_valid(&ledger));BAD_READ(0,1);
    disk_reset();ledger.smoke_exec_ramdisk=2;assert(!fki_disk_policy_valid(&ledger));BAD_READ(0,1);
    disk_reset();ledger.smoke_exec_ramdisk=0;BAD_READ(0,1);
    disk_reset();reject(&ledger,&capture,LIVE,XNU_DESC_STAGE_READY,READ_CALL,0,1,NULL);
    disk_reset();capture.cr3=BOOT_PA;reject(&ledger,&capture,0,XNU_DESC_STAGE_BOOT,READ_CALL,0,1,disk);
    disk_reset();*leaf_live&=~2ULL;BAD_READ(0,1);
    disk_reset();host[RNG_PAGE*PG+7]=0xff;BAD_READ(0,1);
    assert(!memcmp(disk,exec_expected,DISK_BYTES));
    assert(!munmap(disk_reserved,DISK_BYTES+2*PG));
    // Reject invalid or conflicting transport selections independently of
    // whether the exact formatter version is installed.
    disk_reset();ledger.smoke_storage_transport=1;assert(!fki_disk_policy_valid(&ledger));
    disk_reset();ledger.smoke_storage_transport=2;assert(!fki_disk_policy_valid(&ledger));
    disk_reset();ledger.smoke_exec_ramdisk=0;ledger.smoke_storage_transport=1;
    assert(fki_disk_policy_valid(&ledger)&&fki_disk_fixture_bytes(&ledger)==FKI_SMOKE_STORAGE_TRANSPORT_BYTES);
    ledger.smoke_ramdisk=1;assert(!fki_disk_policy_valid(&ledger));
    if(argc==5) {
        fp=fopen(argv[4],"rb");
        assert(fp&&fread(transport_expected,1,sizeof(transport_expected),fp)==sizeof(transport_expected)&&fgetc(fp)==EOF&&!fclose(fp));
        const unsigned int bytes=sizeof(transport_expected);
        disk_reserved=mmap(NULL,bytes+2*PG,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
        assert(disk_reserved!=MAP_FAILED);disk=(unsigned char *)disk_reserved+PG;
        assert(!mprotect(disk,bytes,PROT_READ|PROT_WRITE));
        memcpy(disk,transport_expected,bytes);is_exec=false;is_transport=true;
        assert(!mprotect(disk,bytes,PROT_READ));
        disk_reset();expect_size(disk,LIVE,XNU_DESC_STAGE_READY);
        // Actual protective MBR, GPT header/table, ext2 superblock and
        // backup GPT sectors; cross the old fixture limit and final page.
        const unsigned int offsets[]={0,511,512,1024,65535,65536,1049600,bytes-512,bytes-1};
        for(unsigned int i=0;i<sizeof(offsets)/sizeof(offsets[0]);i++) {
            disk_reset();expect_read(disk,offsets[i],offsets[i]==bytes-1?1:512,0,LIVE,XNU_DESC_STAGE_READY);
        }
        disk_reset();expect_read(disk,bytes-1,2,-EINVAL,LIVE,XNU_DESC_STAGE_READY);
        disk_reset();expect_read(disk,bytes,1,-EINVAL,LIVE,XNU_DESC_STAGE_READY);
        disk_reset();expect_read(disk,UINT64_MAX,512,-EINVAL,LIVE,XNU_DESC_STAGE_READY);
        disk_reset();capture.cr3=KC_PA+CLONE_PAGE*PG;
        reject(&ledger,&capture,0,XNU_DESC_STAGE_BOOT,SIZE_CALL,8,0,disk);
        reject(&ledger,&capture,0,XNU_DESC_STAGE_BOOT,READ_CALL,0,1,disk);
        disk_reset();reject(&ledger,&capture,LIVE,XNU_DESC_STAGE_TABLES,READ_CALL,0,1,disk);
        disk_reset();ledger.smoke_storage_transport=0;BAD_READ(0,1);
        disk_reset();reject(&ledger,&capture,LIVE,XNU_DESC_STAGE_READY,READ_CALL,0,1,NULL);
        disk_reset();ledger.smoke_ramdisk=1;BAD_READ(0,1);
        disk_reset();*leaf_live&=~2ULL;BAD_READ(0,1);
        disk_reset();host[RNG_PAGE*PG+7]=0xff;BAD_READ(0,1);
        assert(!memcmp(disk,transport_expected,bytes));
        assert(!munmap(disk_reserved,bytes+2*PG));
        puts("PASS: fixed 4 MiB transport disk bounds, READY-only mailbox, guarded immutable backing");
    }
    test_fat_backing(argv[2],false);
    test_fat_backing(argv[3],true);
    assert(!munmap(guest_reservation,KC_BYTES+2*PG));assert(!munmap(host_reservation,KC_BYTES+2*PG));
    puts("PASS: read-only synthetic disk scalar size/read, exact sectors/ranges/errors and token, live mapping/clone proof, immutable backing");return 0;
}

static void test_fat_backing(const char *path,bool macho) {
    // A real generated FAT16 superfloppy is a separate immutable medium.
    FILE *fp=fopen(path,"rb");assert(fp&&fread(fat_expected,1,sizeof(fat_expected),fp)==sizeof(fat_expected)&&fgetc(fp)==EOF&&!fclose(fp));
    const unsigned int fat_bytes=sizeof(fat_expected);
    disk_reserved=mmap(NULL,fat_bytes+2*PG,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(disk_reserved!=MAP_FAILED);disk=(unsigned char *)disk_reserved+PG;
    assert(!mprotect(disk,fat_bytes,PROT_READ|PROT_WRITE));
    memcpy(disk,fat_expected,fat_bytes);is_exec=is_transport=false;is_fat=true;is_macho_diag=macho;
    assert(!mprotect(disk,fat_bytes,PROT_READ));
    disk_reset();assert(fki_disk_policy_valid(&ledger)&&fki_disk_fixture_bytes(&ledger)==fat_bytes);
    expect_size(disk,LIVE,XNU_DESC_STAGE_READY);
    // BPB, both FATs, root directory, sentinel data, old fixture limits,
    // cross-page ranges and final sector retain the exact supplied bytes.
    const unsigned int fat_offsets[]={0,511,512,4095,32768,33280,65535,65536,66048,82432,4*1024*1024-1,4*1024*1024,fat_bytes-512,fat_bytes-1};
    for(unsigned int i=0;i<sizeof(fat_offsets)/sizeof(fat_offsets[0]);i++) {
        disk_reset();expect_read(disk,fat_offsets[i],fat_offsets[i]==fat_bytes-1?1:512,0,LIVE,XNU_DESC_STAGE_READY);
    }
    if (macho) {
        /* Start of the generated object, command/payload boundary and the
         * second FAT cluster. Compare data against the immutable pinned image. */
        const unsigned int file=82432;
        assert(!memcmp(fat_expected+file,"\xcf\xfa\xed\xfe",4));
        disk_reset();expect_read(disk,file,32,0,LIVE,XNU_DESC_STAGE_READY);
        disk_reset();expect_read(disk,file+183,2,0,LIVE,XNU_DESC_STAGE_READY);
        disk_reset();expect_read(disk,file+1023,2,0,LIVE,XNU_DESC_STAGE_READY);
        disk_reset();expect_read(disk,file+1207,1,0,LIVE,XNU_DESC_STAGE_READY);
    }
    disk_reset();expect_read(disk,fat_bytes-1,2,-EINVAL,LIVE,XNU_DESC_STAGE_READY);
    disk_reset();expect_read(disk,fat_bytes,1,-EINVAL,LIVE,XNU_DESC_STAGE_READY);
    disk_reset();expect_read(disk,UINT64_MAX,512,-EINVAL,LIVE,XNU_DESC_STAGE_READY);
    disk_reset();BAD_READ(0,0);BAD_READ(0,513);BAD_READ(0,ULONG_MAX);
    disk_reset();capture.cr3=BOOT_PA;
    reject(&ledger,&capture,0,XNU_DESC_STAGE_BOOT,SIZE_CALL,8,0,disk);
    reject(&ledger,&capture,0,XNU_DESC_STAGE_BOOT,READ_CALL,0,1,disk);
    disk_reset();reject(&ledger,&capture,LIVE,XNU_DESC_STAGE_TABLES,READ_CALL,0,1,disk);
    disk_reset();ledger.desc.smoke_root=CLONE_PAGE*PG;capture.cr3=KC_PA+CLONE_PAGE*PG;
    assert(!fki_disk_policy_valid(&ledger));
    reject(&ledger,&capture,0,XNU_DESC_STAGE_BOOT,READ_CALL,0,1,disk);
    disk_reset();ledger.desc.smoke_root=CLONE_PAGE*PG;BAD_READ(0,1);
    unsigned int *selected=macho?&ledger.smoke_macho_diag:&ledger.smoke_fat_diag;
    unsigned int *other=macho?&ledger.smoke_fat_diag:&ledger.smoke_macho_diag;
    disk_reset();*selected=2;BAD_READ(0,1);
    disk_reset();*selected=0;BAD_READ(0,1);
    disk_reset();*other=1;assert(!fki_disk_policy_valid(&ledger));BAD_READ(0,1);
    disk_reset();ledger.smoke_ramdisk=1;BAD_READ(0,1);
    disk_reset();ledger.smoke_exec_ramdisk=1;BAD_READ(0,1);
    disk_reset();ledger.smoke_storage_transport=1;BAD_READ(0,1);
    disk_reset();reject(&ledger,&capture,LIVE,XNU_DESC_STAGE_READY,READ_CALL,0,1,NULL);
    disk_reset();*leaf_live&=~2ULL;BAD_READ(0,1);
    disk_reset();host[RNG_PAGE*PG+7]=0xff;BAD_READ(0,1);
    assert(!memcmp(disk,fat_expected,fat_bytes));
    assert(!munmap(disk_reserved,fat_bytes+2*PG));
    printf("PASS: fixed 16 MiB %s diagnostic bounds, no alternate root, READY-only mailbox, guarded immutable backing\n",
           macho ? "Mach-O data" : "FAT text");
}
'''
with tempfile.TemporaryDirectory(prefix="xnu-disk-bounce-") as temp:
    c=Path(temp)/"fixture.c";b=Path(temp)/"fixture";c.write_text(source)
    original=Path(temp)/"original-macho.bin"
    original.write_bytes(runpy.run_path(str(root/"tests/make-smoke-exec.py"))["generate"]())
    subprocess.run([os.environ.get("CC","cc"),"-std=gnu11","-O2","-Wall","-Wextra","-Werror","-fsanitize=undefined",
        "-I",str(root/"fki-ko"),"-I",str(root/"tests"),str(c),"-o",str(b)],check=True)
    fat=Path(temp)/"fat.bin"
    data=runpy.run_path(str(root/"tests/make-fat-transport.py"))["generate"]()
    assert len(data)==16777216 and hashlib.sha256(data).hexdigest()=="469bf2cdffcb80ab0bd9e5153776e082b10b55a362c32186f1eda3085dc6e2c1"
    fat.write_bytes(data);del data
    macho=Path(temp)/"macho-data.bin"
    data=runpy.run_path(str(root/"tests/make-macho-data-transport.py"))["generate"]()
    assert len(data)==16777216 and hashlib.sha256(data).hexdigest()=="8b1bc001c8b6414ee839b98aafc5548b66e472f017a236c22fd11669b85d7ea0"
    macho.write_bytes(data);del data
    args=[str(b),str(original),str(fat),str(macho)]
    # Keep the older test independent of e2fsprogs installations. An
    # installed pinned toolchain must reproduce the real fixed digest.
    tools=("mke2fs","debugfs")
    if all(shutil.which(x) and "1.47.4 (" in subprocess.run([x,"-V"],capture_output=True,text=True,check=True).stderr for x in tools):
        storage=Path(temp)/"transport.bin"
        data=runpy.run_path(str(root/"tests/make-storage-transport.py"))["generate"]()
        assert len(data)==4194304 and hashlib.sha256(data).hexdigest()=="815bdc7685cd4abf1bf06a702e20cbcaab4c694588b83a5c2ebd0ad53038f2a2"
        storage.write_bytes(data);args.append(str(storage))
    else:
        print("SKIP transport positive fixture: e2fsprogs 1.47.4 required")
    subprocess.run(args,check=True)
