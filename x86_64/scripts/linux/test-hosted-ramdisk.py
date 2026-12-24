#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Compile actual 0031/0035 guest mailbox and memory-device code in userspace.
Replay patch hunks against the supplied XNU checkout in memory. The host
reply is a deterministic synthetic 64 KiB pattern, with two guarded aliases
and inaccessible guest address during the mock world switch. Test actual
strategy/raw/ioctl/registration code with mocked BSD buffer and devfs APIs.
No device, filesystem, kernel, VM, real disk or privilege.
"""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile

root=Path(__file__).resolve().parents[2]
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument("--source-root",type=Path,
    default=Path(os.environ.get("XNU_SOURCE_ROOT",str(Path.home()/"w/build/xnulinux-linux-cross/source"))))
args=parser.parse_args()
patch=next((root/"patches").glob("0031-*.patch")).read_text()
witness_patch=(root/"patches/0035-linux64-x86-ramdisk-smoke-witness.patch").read_text()
old=(root/"patches/0027-linux64-x86-bounded-host-replies.patch").read_text()
def added_text(t):
    return "\n".join(l[1:] for l in t.splitlines() if l.startswith("+") and not l.startswith("+++"))
added=added_text(old)
start=added.index("#define LINUX64_REPLY_PAGE_BYTES")
end=added.index("\n}\n",added.index("linux64_read_wallclock(__UINT64_TYPE__ out[2])",start))+2
machine=added[start:end]
machine,n=re.subn(r"struct linux64_reply_page linux64_rng_bounce\n\s*__attribute__\(\(aligned\(4096\), section\(\"__DATA,__linux64rng\"\), used\)\) = \{ 0 \};",
    '#define linux64_rng_bounce (*(struct linux64_reply_page *)guest_page)',machine)
assert n==1

def patch_part(path,doc=patch):
    return doc.split(f"diff --git a/{path} b/{path}\n",1)[1].split("\ndiff --git ",1)[0]

machine += "\n"+added_text(patch_part("osfmk/i386/linux64_x86.c"))

def replay(path):
    source=(args.source_root/path).read_text()
    for doc in ((patch,witness_patch) if path=="bsd/dev/memdev.c" else (patch,)):
        part=patch_part(path,doc);cursor=0
        for hunk in re.split(r"^@@ .*? @@.*\n",part,flags=re.M)[1:]:
            lines=hunk.splitlines(keepends=True)
            before="".join(l[1:] for l in lines if l.startswith((" ","-")))
            after="".join(l[1:] for l in lines if l.startswith((" ","+")))
            # The last patch part may lack a trailing newline introduced by split.
            if not before.endswith("\n"):
                before+="\n";after+="\n"
            at=source.index(before,cursor)
            source=source[:at]+after+source[at+len(before):];cursor=at+len(after)
    return source

memdev=replay("bsd/dev/memdev.c")
witness=re.search(r"(?m)^volatile uint32_t linux64_smoke_ramdisk_verified = 0;$",memdev).group(0)
# Keep all changed routines and unchanged native paths from the actual patched file.
def function(name):
    m=re.search(r"(?m)^(?:static\s+)?(?:int|void|dev_t)\s*\n"+re.escape(name)+r"\(",memdev)
    assert m, name
    return memdev[m.start():memdev.index("\n}",m.start())+2]
start=memdev.index("struct mdev {\n")
end=memdev.index("int mdevCMajor = -1;",start)+len("int mdevCMajor = -1;")
memdefs=memdev[start:end]
functions="\n".join(function(n) for n in ("mdev_host_read","mdev_host_strategy","mdevopen","mdevrw","mdevstrategy","mdevioctl","mdevadd_internal","mdevadd","mdevlookup"))
functions += "\n#if DEVELOPMENT\n"+function("mdev_smoke_verify")+"\n#endif\n"
functions += "\n".join(function(n) for n in ("mdevadd_host","mdevremoveall","mdevgetrange"))
assert "mdev_host_call(" not in functions and "struct mdev_host_req" not in functions
vfs=replay("bsd/vfs/vfs_subr.c")
assert "mp->mnt_flag = MNT_RDONLY | MNT_ROOTFS;" in vfs
assert "linux64_hook && strcmp(vfsp->vfc_name, \"hfs\")" not in vfs

preamble=r'''
#define _GNU_SOURCE
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <setjmp.h>
#include "linux64_abi_x86_64.h"
#define PG 4096u
#define DISK_BYTES 65536u
#define MAX_READ 512u
#define TRUE true
#define FALSE false
#define __unused __attribute__((unused))
#define __private_extern__
#define NB_MAX_MDEVICES 16
#define DEV_BSIZE 512
#define FREAD 1
#define FWRITE 2
#define B_READ 1
#define UID_ROOT 0
#define GID_OPERATOR 5
#define DEVFS_BLOCK 1
#define DEVFS_CHAR 2
#define MIN(a,b) ((a)<(b)?(a):(b))
#define min(a,b) MIN(a,b)
#define imin(a,b) MIN(a,b)
#define powerof2(x) ((x)!=0 && ((x)&((x)-1))==0)
#define PAGE_SIZE PG
#define PAGE_MASK (PG-1)
#define dev_t xnu_dev_t
#undef minor
#undef major
#undef makedev
#define minor(dev) ((int)((uint32_t)(dev)&0x00ffffff))
#define major(dev) ((int)(((uint32_t)(dev))>>24))
#define makedev(major,minor) ((dev_t)(((uint32_t)(major)<<24)|(uint32_t)(minor)))
typedef int32_t xnu_dev_t;
typedef bool boolean_t;
typedef uint64_t addr64_t;
typedef int64_t daddr64_t;
typedef uintptr_t vm_offset_t;
typedef uint32_t ppnum_t;
struct proc {int dummy;};
typedef struct { boolean_t mi_mdev,mi_phys;uint32_t mi_base;uint64_t mi_size; } dk_memdev_info_t;
enum {DKIOCGETMAXBLOCKCOUNTREAD=1,DKIOCGETMAXBLOCKCOUNTWRITE,DKIOCGETMAXSEGMENTCOUNTREAD,
      DKIOCGETMAXSEGMENTCOUNTWRITE,DKIOCGETBLOCKSIZE,DKIOCSETBLOCKSIZE,DKIOCISWRITABLE,
      DKIOCGETBLOCKCOUNT,DKIOCGETMEMDEVINFO};
enum uio_seg { UIO_USERSPACE,UIO_USERSPACE32,UIO_USERSPACE64,UIO_PHYS_USERSPACE,
    UIO_PHYS_USERSPACE32,UIO_PHYS_USERSPACE64 };
#define UIO_READ 0
#define UIO_WRITE 1
struct uio {int64_t uio_offset,resid;enum uio_seg uio_segflg;int rw;unsigned char *user;unsigned int moved;};
struct buf {dev_t dev;int64_t blkno;uint32_t count,resid,flags;int error;unsigned char *dst;unsigned int mapped,unmapped,done,count_changes;};
static unsigned long linux64_hook=1;
static unsigned int linux64_vint[1]={1};
static unsigned int linux64_cpu_slot(void) {return 0;}
static unsigned long linux64_call2(enum linux64_call call,unsigned long a1,unsigned long a2);
static unsigned char *guest_page,*host_page,*destination,*native_ram;
static void *guest_reserved,*host_reserved,*dest_reserved,*native_reserved;
static unsigned int prior,reads,sizes,calls,recorded_len[256],bad_on_call;
static uint64_t recorded_off[256],media_size;
static enum mode { GOOD,NO_TOKEN,WRONG_TOKEN,UNKNOWN_STATUS,DIRTY_ERROR,FORCE_ENXIO,FORCE_EINVAL } mode;
static jmp_buf panic_env;
static bool panic_expected;
static volatile sig_atomic_t fault_seen;
static char last_panic[128];
static _Noreturn void panic(const char *text,...) {
    snprintf(last_panic,sizeof(last_panic),"%s",text);
    if(panic_expected)longjmp(panic_env,1);
    fprintf(stderr,"Unexpected panic: %s\n",text);abort();
}
static unsigned int uiomoves,uiomove_fail_at,uiomove_partial;
static unsigned int map_fail,unmap_fail,devfs_attempts,devfs_fail_at,devfs_removes,devfs_active,bdev_fail,cdev_fail;
static unsigned int native_moves,native_phys_ops;
static int node_ids[64],node_perms[64];static bool nodes_live[64];
static int mdevopen(dev_t dev,int flags,int devtype,struct proc *p);
static void mdevstrategy(struct buf *bp);
static bool smoke_arg;
static unsigned int proof_passes;
static int mdevbdevsw,mdevcdevsw;
static int bdevsw_add(int requested,const void *sw){assert(requested==-1&&sw==&mdevbdevsw);return bdev_fail?-1:12;}
static int cdevsw_add_with_bdev(int requested,const void *sw,int bdev){assert(requested==-1&&sw==&mdevcdevsw&&bdev==12);return cdev_fail?-1:13;}
static void *devfs_make_node(dev_t dev,int type,int uid,int gid,int permissions,const char *name,...) {
    assert(uid==UID_ROOT&&gid==GID_OPERATOR&&(type==DEVFS_BLOCK||type==DEVFS_CHAR)&&name);
    assert(permissions==0400||permissions==0600);
    // The host slot is Read-only and not yet initialized even if opening
    // is attempted synchronously as either devfs node is being published.
    if(permissions==0400)assert(mdevopen(dev,FWRITE,0,NULL)==ENXIO&&mdevopen(dev,FREAD,0,NULL)==ENXIO);
    unsigned int n=++devfs_attempts;assert(n<64);node_perms[n]=permissions;if(n==devfs_fail_at)return NULL;
    assert(!nodes_live[n]);nodes_live[n]=true;devfs_active++;return &node_ids[n];
}
static void devfs_remove(void *p){unsigned int n=(unsigned int)((int *)p-node_ids);assert(n<64&&nodes_live[n]);nodes_live[n]=false;devfs_active--;devfs_removes++;}
static int proc_suser(struct proc *p){(void)p;return 0;}
static int64_t uio_resid(struct uio *u){return u->resid;}
static int uio_rw(struct uio *u){return u->rw;}
static int uiomove(const void *src,int count,struct uio *u) {
    assert(count>=0&&u->rw==UIO_READ&&count<=u->resid);uiomoves++;
    int n=count,status=0;if(uiomoves==uiomove_fail_at){n=(int)MIN(uiomove_partial,(unsigned int)count);status=EFAULT;}
    memcpy(u->user+u->moved,src,(size_t)n);u->moved+=(unsigned int)n;u->uio_offset+=n;u->resid-=n;return status;
}
static int uiomove64(addr64_t addr,int count,struct uio *u) {
    native_moves++;assert(count>=0&&count<=u->resid);
    if(u->rw==UIO_READ)memcpy(u->user+u->moved,(void *)(uintptr_t)addr,(size_t)count);
    else memcpy((void *)(uintptr_t)addr,u->user+u->moved,(size_t)count);
    u->moved+=(unsigned int)count;u->uio_offset+=count;u->resid-=count;return 0;
}
static dev_t buf_device(struct buf *b){return b->dev;}
static int64_t buf_blkno(struct buf *b){return b->blkno;}
static uint32_t buf_count(struct buf *b){return b->count;}
static uint32_t buf_flags(struct buf *b){return b->flags;}
static void buf_setcount(struct buf *b,uint32_t n){b->count=n;b->count_changes++;}
static void buf_seterror(struct buf *b,int e){assert(e);b->error=e;}
static void buf_setresid(struct buf *b,uint32_t n){b->resid=n;}
static int buf_map(struct buf *b,caddr_t *p){assert(!b->mapped&&!b->done);b->mapped++;if(map_fail)return EIO;caddr_t mapped=(caddr_t)b->dst;memcpy(p,&mapped,sizeof(mapped));return 0;}
static int buf_unmap(struct buf *b){assert(b->mapped==1&&!b->unmapped&&!b->done&&!map_fail);b->unmapped++;return unmap_fail?EIO:0;}
static void buf_biodone(struct buf *b){assert(!b->done);b->done++;}
static int kernel_pmap;
static ppnum_t pmap_find_phys(int p,addr64_t va){(void)p;(void)va;native_phys_ops++;abort();}
static void bcopy_phys(addr64_t a,addr64_t b,unsigned int n){(void)a;(void)b;(void)n;native_phys_ops++;abort();}
static void mapping_set_mod(ppnum_t pp){(void)pp;native_phys_ops++;abort();}
static __unused int PE_parse_boot_argn(const char *name,void *arg,int size){assert(!strcmp(name,"linux64-smoke-ramdisk")&&!arg&&!size);return smoke_arg;}
#if DEVELOPMENT
/* WITNESS_DECL */
struct vnode_fixture {dev_t dev;bool live;};
typedef struct vnode_fixture *vnode_t;
typedef struct buf *buf_t;
#define NULLVP ((vnode_t)0)
#define NOCRED NULL
static struct vnode_fixture proof_vnode;
static struct buf proof_buf;
static unsigned char proof_data[DEV_BSIZE];
static bool proof_live,proof_invalid;
static unsigned int proof_opens,proof_reads,proof_invalidates,proof_releases,proof_closes;
static enum { PROOF_GOOD,PROOF_OPEN_FAIL,PROOF_BAD_BYTES,PROOF_SHORT,PROOF_BAD_COUNT,PROOF_NO_DATA,PROOF_NULL_BUF,PROOF_CLOSE_FAIL } proof_mode;
static int bdevvp(dev_t dev,vnode_t *vp) {
    assert(!proof_vnode.live&&!proof_live&&!linux64_smoke_ramdisk_verified);proof_opens++;
    if(proof_mode==PROOF_OPEN_FAIL){*vp=NULLVP;return EIO;}
    assert(!mdevopen(dev,FREAD,0,NULL));proof_vnode=(struct vnode_fixture){dev,true};*vp=&proof_vnode;return 0;
}
static int buf_meta_bread(vnode_t vp,daddr64_t sector,int n,void *cred,buf_t *bp) {
    assert(vp==&proof_vnode&&vp->live&&!cred&&n==DEV_BSIZE&&!proof_live&&!proof_invalid&&!linux64_smoke_ramdisk_verified);
    assert((proof_reads==0&&sector==0)||(proof_reads==1&&sector==127));proof_reads++;
    if(proof_mode==PROOF_NULL_BUF){*bp=NULL;return 0;}
    proof_buf=(struct buf){.dev=vp->dev,.blkno=sector,.count=DEV_BSIZE,.flags=B_READ,.dst=proof_data};proof_live=true;
    mdevstrategy(&proof_buf);assert(proof_buf.done==1&&!linux64_smoke_ramdisk_verified);*bp=&proof_buf;
    if(proof_mode==PROOF_BAD_BYTES)proof_data[DEV_BSIZE-1]^=1;
    if(proof_mode==PROOF_SHORT)proof_buf.resid=1;
    if(proof_mode==PROOF_BAD_COUNT)proof_buf.count--;
    if(proof_mode==PROOF_NO_DATA)proof_buf.dst=NULL;
    return proof_buf.error;
}
static uint32_t buf_resid(buf_t bp){return bp->resid;}
static int buf_error(buf_t bp){return bp->error;}
static uintptr_t buf_dataptr(buf_t bp){return (uintptr_t)bp->dst;}
static void buf_markinvalid(buf_t bp){assert(bp==&proof_buf&&proof_live&&!proof_invalid&&!linux64_smoke_ramdisk_verified);proof_invalid=true;proof_invalidates++;}
static void buf_brelse(buf_t bp){assert(bp==&proof_buf&&proof_live&&proof_invalid&&!linux64_smoke_ramdisk_verified);proof_live=proof_invalid=false;proof_releases++;}
static void *vfs_context_kernel(void){return &proof_vnode;}
static int vnode_close(vnode_t vp,int flags,void *ctx){assert(vp==&proof_vnode&&vp->live&&!proof_live&&flags==FREAD&&ctx==vp&&!linux64_smoke_ramdisk_verified);vp->live=false;proof_closes++;return proof_mode==PROOF_CLOSE_FAIL?EIO:0;}
#endif
/* Native source printf has Darwin's uint64_t formatting convention, not
 * the Linux fixture ABI. Suppress fixture boot chatter, not return codes. */
static int test_log(const char *fmt,...){if(!strcmp(fmt,"LINUX64: native md0 read-only first/last sector proof PASS (1024 bytes)\n")) {
#if DEVELOPMENT
    assert(linux64_smoke_ramdisk_verified==1&&proof_reads==2&&proof_invalidates==2&&proof_releases==2&&proof_closes==1&&!proof_vnode.live&&!proof_live);
#else
    abort();
#endif
    proof_passes++;
}return 0;}
#define printf test_log
'''
source=preamble.replace("/* WITNESS_DECL */",witness)+"\n"+machine+"\n"+memdefs+"\n"+functions+r'''
#undef printf
static unsigned char expected_byte(uint64_t n){return (unsigned char)((n*37u+(n>>9)*11u+0x5au)&255u);}
static int allzero(const void *p,size_t n){const unsigned char *q=p;while(n--)if(*q++)return 0;return 1;}
static void put64(unsigned char *dst,uint64_t x){for(unsigned int i=0;i<8;i++)dst[i]=(unsigned char)(x>>(i*8));}
static unsigned long linux64_call2(enum linux64_call call,unsigned long a1,unsigned long a2) {
    assert(linux64_hook&&linux64_reply_busy==1&&linux64_vint[0]==0&&linux64_rng_bounce.completed==0);
    assert(allzero(host_page,PG));calls++;
    assert(!mprotect(guest_page,PG,PROT_NONE));
    uint64_t payload;
    if(call==LINUX64_CALL_RAMDISK_SIZE) {
        assert(a1==8&&!a2);sizes++;payload=8;put64(host_page+8,media_size);
    } else {
        assert(call==LINUX64_CALL_RAMDISK_RW&&a2>0&&a2<=MAX_READ&&reads<256);
        recorded_off[reads]=a1;recorded_len[reads]=(unsigned int)a2;reads++;
        int64_t status=!media_size?-LINUX64_RAMDISK_ENXIO:
            (a1>media_size||a2>media_size-a1)?-LINUX64_RAMDISK_EINVAL:0;
        if(calls==bad_on_call) {
            if(mode==UNKNOWN_STATUS)status=-77;
            if(mode==DIRTY_ERROR||mode==FORCE_ENXIO)status=-LINUX64_RAMDISK_ENXIO;
            if(mode==FORCE_EINVAL)status=-LINUX64_RAMDISK_EINVAL;
        }
        payload=8+a2;put64(host_page+8,(uint64_t)status);
        for(unsigned int i=0;i<a2;i++)host_page[16+i]=status?0:expected_byte(a1+i);
        if(calls==bad_on_call&&mode==DIRTY_ERROR)host_page[16]=1;
    }
    uint64_t token=((uint64_t)call<<32)|payload;
    if(calls==bad_on_call&&mode==NO_TOKEN)token=0;
    if(calls==bad_on_call&&mode==WRONG_TOKEN)token^=1;
    __atomic_store_n((uint64_t*)host_page,token,__ATOMIC_RELEASE);
    assert(!mprotect(guest_page,PG,PROT_READ|PROT_WRITE));
    return 0xfeedUL;
}
static void *guarded(int fd,size_t n,void **base) {
    *base=mmap(NULL,n+2*PG,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(*base!=MAP_FAILED);
    void *p=mmap((unsigned char*)*base+PG,n,PROT_READ|PROT_WRITE,MAP_FIXED|(fd>=0?MAP_SHARED:MAP_ANONYMOUS|MAP_PRIVATE),fd,0);
    assert(p!=(void*)MAP_FAILED&&p==(unsigned char*)*base+PG);return p;
}
static void reset(unsigned int vif) {
    assert(!mprotect(guest_page,PG,PROT_READ|PROT_WRITE));assert(!mprotect(destination,2*PG,PROT_READ|PROT_WRITE));
    memset(host_page,0,PG);memset(destination,0x55,2*PG);memset(native_ram,0x77,PG);
    memset(mdev,0,sizeof(mdev));memset(nodes_live,0,sizeof(nodes_live));mdevBMajor=mdevCMajor=-1;
    calls=reads=sizes=bad_on_call=0;mode=GOOD;media_size=DISK_BYTES;linux64_hook=1;
    linux64_reply_busy=0;prior=linux64_vint[0]=vif;fault_seen=0;
    uiomoves=uiomove_fail_at=uiomove_partial=map_fail=unmap_fail=devfs_attempts=devfs_fail_at=devfs_removes=devfs_active=bdev_fail=cdev_fail=0;
    native_moves=native_phys_ops=0;smoke_arg=false;proof_passes=0;
#if DEVELOPMENT
    linux64_smoke_ramdisk_verified=0;proof_vnode.live=proof_live=proof_invalid=false;proof_opens=proof_reads=proof_invalidates=proof_releases=proof_closes=0;proof_mode=PROOF_GOOD;
#endif
}
static void clean(void){assert(!linux64_reply_busy&&linux64_vint[0]==prior&&allzero(host_page,PG));}
static void fault_handler(int signal,siginfo_t *info,void *ctx){(void)ctx;assert(signal==SIGSEGV&&info->si_addr>=(void*)destination&&info->si_addr<(void*)(destination+PG));clean();fault_seen++;assert(!mprotect(destination,PG,PROT_READ|PROT_WRITE));}
static void check_bytes(uint64_t off,unsigned int count){for(unsigned int i=0;i<count;i++)assert(destination[i]==expected_byte(off+i));assert(destination[count]==0x55);}
static dev_t make_disk(void){dev_t d=mdevadd_host();assert(d!=(dev_t)-1&&minor(d)==0&&sizes==1&&devfs_active==2&&node_perms[1]==0400&&node_perms[2]==0400);assert(mdev[0].mdFlags==(mdHost|mdRO|mdInited)&&mdev[0].mdBase==0&&mdev[0].mdSize==DISK_BYTES/PG&&mdev[0].mdSecsize==DEV_BSIZE);clean();return d;}
static struct buf newbuf(dev_t dev,int64_t block,uint32_t count,uint32_t flags){return (struct buf){.dev=dev,.blkno=block,.count=count,.flags=flags,.dst=destination};}
static struct uio newuio(int64_t off,int64_t resid,int rw){return (struct uio){.uio_offset=off,.resid=resid,.uio_segflg=UIO_USERSPACE64,.rw=rw,.user=destination};}
#define PANICS(stmt) do{panic_expected=true;if(!setjmp(panic_env)){stmt;abort();}panic_expected=false;}while(0)
int main(void) {
    int fd=memfd_create("guest-ramdisk-fixture",MFD_CLOEXEC);assert(fd>=0&&!ftruncate(fd,PG));
    guest_page=guarded(fd,PG,&guest_reserved);host_page=guarded(fd,PG,&host_reserved);assert(guest_page!=host_page&&!close(fd));
    destination=guarded(-1,2*PG,&dest_reserved);native_ram=guarded(-1,PG,&native_reserved);
    struct sigaction sa={0};sa.sa_sigaction=fault_handler;sa.sa_flags=SA_SIGINFO;sigemptyset(&sa.sa_mask);assert(!sigaction(SIGSEGV,&sa,NULL));
    // Machine ABI independently: size, ordinary read, errors, cleanup before
    // any guest-only destination faults. No guest pointers ever in a1/a2.
    reset(1);assert(linux64_ramdisk_size()==DISK_BYTES&&sizes==1);clean();
    assert(!linux64_ramdisk_read(511,destination,512));check_bytes(511,512);clean();
    reset(0);assert(!linux64_ramdisk_read(DISK_BYTES-1,destination,1));check_bytes(DISK_BYTES-1,1);clean();
    reset(1);media_size=0;assert(!linux64_ramdisk_size());assert(linux64_ramdisk_read(0,destination,512)==ENXIO);clean();
    for(unsigned int i=0;i<512;i++)assert(destination[i]==0x55);
    reset(1);assert(linux64_ramdisk_read(DISK_BYTES-1,destination,2)==EINVAL);clean();assert(destination[0]==0x55);
    reset(1);assert(linux64_ramdisk_read(UINT64_MAX,destination,1)==EINVAL);clean();assert(destination[0]==0x55);
    reset(1);assert(!mprotect(destination,PG,PROT_NONE));assert(!linux64_ramdisk_read(17,destination,512)&&fault_seen==1);clean();check_bytes(17,512);
    for(unsigned int m=NO_TOKEN;m<=DIRTY_ERROR;m++){
        reset(1);mode=(enum mode)m;bad_on_call=1;PANICS(linux64_ramdisk_read(0,destination,512));clean();assert(destination[0]==0x55);
    }
    reset(1);assert(!linux64_ramdisk_read(0,NULL,0)&&!calls);
    assert(linux64_ramdisk_read(0,destination,513)==EINVAL&&!calls);
    assert(linux64_ramdisk_read(0,guest_page,1)==EINVAL&&!calls);
    assert(linux64_ramdisk_read(0,(void*)(UINTPTR_MAX-3),8)==EINVAL&&!calls);
    assert(linux64_ramdisk_read(UINT64_MAX,destination,4)==EINVAL&&!calls);clean();
    host_page[0]=1;PANICS(linux64_ramdisk_read(0,destination,1));assert(host_page[0]==1&&!calls);
    reset(1);linux64_reply_busy=1;PANICS(linux64_ramdisk_read(0,destination,1));assert(!calls);
    reset(1);linux64_hook=0;assert(!linux64_ramdisk_size()&&linux64_ramdisk_read(0,destination,1)==ENXIO&&!calls);clean();
    // Honest disk device registration. Absence and malformed size never
    // publish a pseudo-device; blocked registration cleans up node refs.
    reset(1);media_size=0;assert(mdevadd_host()==(dev_t)-1&&!devfs_attempts&&!mdev[0].mdFlags);
    reset(1);media_size=DISK_BYTES-1;PANICS(mdevadd_host());assert(!devfs_attempts&&!mdev[0].mdFlags);
    reset(1);media_size=((uint64_t)UINT32_MAX+1)*PG;PANICS(mdevadd_host());assert(!devfs_attempts&&!mdev[0].mdFlags);
    reset(1);bdev_fail=1;assert(mdevadd_host()==(dev_t)-1&&!devfs_attempts&&!mdev[0].mdFlags);
    reset(1);cdev_fail=1;assert(mdevadd_host()==(dev_t)-1&&!devfs_attempts&&!mdev[0].mdFlags);
    reset(1);devfs_fail_at=1;assert(mdevadd_host()==(dev_t)-1&&!devfs_active&&!(mdev[0].mdFlags&mdInited));
    reset(1);devfs_fail_at=2;assert(mdevadd_host()==(dev_t)-1&&!devfs_active&&devfs_removes==1&&!(mdev[0].mdFlags&mdInited));
    reset(1);dev_t d=make_disk();assert(mdevopen(d,FWRITE,0,NULL)!=0&&!mdevopen(d,0,0,NULL));
    uint64_t base=123,size=456;assert(mdevgetrange(0,&base,&size)!=0&&!base&&!size);
    dk_memdev_info_t info;memset(&info,0xaa,sizeof(info));assert(mdevioctl(d,DKIOCGETMEMDEVINFO,(caddr_t)&info,0,NULL,0)==ENOTTY);
    uint32_t n32=0xffffffffu;uint64_t n64=0xffffffffu;
    assert(!mdevioctl(d,DKIOCISWRITABLE,(caddr_t)&n32,0,NULL,0)&&!n32);
    assert(!mdevioctl(d,DKIOCGETMAXBLOCKCOUNTWRITE,(caddr_t)&n64,0,NULL,0)&&!n64);
    n64=123;assert(!mdevioctl(d,DKIOCGETMAXSEGMENTCOUNTWRITE,(caddr_t)&n64,0,NULL,0)&&!n64);
    assert(!mdevioctl(d,DKIOCGETBLOCKCOUNT,(caddr_t)&n64,0,NULL,0)&&n64==DISK_BYTES/512);
    const uint32_t invalid[]={0,511,513,768,4097,8192,UINT32_MAX};
    for(unsigned int i=0;i<sizeof(invalid)/sizeof(invalid[0]);i++){n32=invalid[i];assert(mdevioctl(d,DKIOCSETBLOCKSIZE,(caddr_t)&n32,0,NULL,0)!=0&&mdev[0].mdSecsize==512);}
    n32=4096;assert(!mdevioctl(d,DKIOCSETBLOCKSIZE,(caddr_t)&n32,0,NULL,0)&&mdev[0].mdSecsize==4096);
    assert(!mdevioctl(d,DKIOCGETBLOCKCOUNT,(caddr_t)&n64,0,NULL,0)&&n64==DISK_BYTES/4096);
    mdevremoveall();assert(!devfs_active&&devfs_removes==2&&!mdev[0].mdFlags);
    // Native host-backed strategy: exact residual and once-only completion,
    // including failed read after one successful chunk and EOF trimming.
    reset(1);d=make_disk();struct buf b=newbuf(d,1,1536,B_READ);mdevstrategy(&b);
    assert(!b.error&&b.done==1&&b.mapped==1&&b.unmapped==1&&!b.resid&&b.count==1536&&!b.count_changes&&reads==3);
    check_bytes(512,1536);assert(recorded_off[0]==512&&recorded_off[1]==1024&&recorded_off[2]==1536&&recorded_len[2]==512);clean();
    reset(1);d=make_disk();b=newbuf(d,127,1024,B_READ);mdevstrategy(&b);
    assert(!b.error&&b.done==1&&b.mapped==1&&b.unmapped==1&&b.resid==512&&b.count==1024&&!b.count_changes&&reads==1);check_bytes(65024,512);
    reset(1);d=make_disk();b=newbuf(d,128,512,B_READ);mdevstrategy(&b);assert(!b.error&&b.done==1&&!b.mapped&&!b.unmapped&&b.resid==512&&!reads);
    reset(1);d=make_disk();b=newbuf(d,129,512,B_READ);mdevstrategy(&b);assert(b.error==EINVAL&&b.done==1&&!b.mapped&&b.resid==512&&!reads);
    reset(1);d=make_disk();b=newbuf(d,-1,512,B_READ);mdevstrategy(&b);assert(b.error==EINVAL&&b.done==1&&!b.mapped&&b.resid==512&&!reads);
    reset(1);d=make_disk();b=newbuf(d,INT64_MAX,512,B_READ);mdevstrategy(&b);assert(b.error==EINVAL&&b.done==1&&!b.mapped&&b.resid==512&&!reads);
    reset(1);d=make_disk();b=newbuf(d,0,512,0);mdevstrategy(&b);assert(b.error==EROFS&&b.done==1&&!b.mapped&&b.resid==512&&!reads);
    reset(1);d=make_disk();b=newbuf(d,0,512,B_READ);map_fail=1;mdevstrategy(&b);assert(b.error&&b.done==1&&b.mapped==1&&!b.unmapped&&b.resid==512&&!reads);
    reset(1);d=make_disk();b=newbuf(d,0,512,B_READ);unmap_fail=1;mdevstrategy(&b);assert(b.error==EIO&&b.done==1&&b.mapped==1&&b.unmapped==1&&!b.resid&&reads==1);
    reset(1);d=make_disk();b=newbuf(d,0,1536,B_READ);mode=FORCE_ENXIO;bad_on_call=calls+2;mdevstrategy(&b);
    assert(b.error==ENXIO&&b.done==1&&b.mapped==1&&b.unmapped==1&&b.resid==1024&&b.count==1536&&reads==2);check_bytes(0,512);clean();
    // Raw UIO read, partial user-copy error and host error; writes never
    // enter even the first host request or user copy.
    reset(1);d=make_disk();struct uio u=newuio(511,1025,UIO_READ);assert(!mdevrw(d,&u,0)&&!u.resid&&u.uio_offset==1536&&reads==3&&uiomoves==3);check_bytes(511,1025);clean();
    reset(1);d=make_disk();u=newuio(DISK_BYTES-7,16,UIO_READ);assert(!mdevrw(d,&u,0)&&u.resid==9&&u.uio_offset==DISK_BYTES&&reads==1&&uiomoves==1);check_bytes(DISK_BYTES-7,7);
    reset(1);d=make_disk();u=newuio(0,1024,UIO_WRITE);assert(mdevrw(d,&u,0)==EROFS&&u.resid==1024&&!reads&&!uiomoves);
    reset(1);d=make_disk();u=newuio(-1,20,UIO_READ);assert(mdevrw(d,&u,0)==EINVAL&&!reads&&!uiomoves);
    reset(1);d=make_disk();u=newuio(0,-1,UIO_READ);assert(mdevrw(d,&u,0)==EINVAL&&!reads&&!uiomoves);
    reset(1);d=make_disk();u=newuio(0,1536,UIO_READ);mode=FORCE_EINVAL;bad_on_call=calls+2;
    assert(mdevrw(d,&u,0)==EINVAL&&u.resid==1024&&u.uio_offset==512&&reads==2&&uiomoves==1);check_bytes(0,512);
    reset(1);d=make_disk();u=newuio(0,1536,UIO_READ);uiomove_fail_at=2;uiomove_partial=13;
    assert(mdevrw(d,&u,0)==EFAULT&&u.resid==1536-525&&u.uio_offset==525&&reads==2&&uiomoves==2);check_bytes(0,525);
    // Explicit DEVELOPMENT probe must go through real strategy for both
    // first and last sectors; all opened/returned native objects are closed
    // or invalidated/released even when the proof detects failure.
#if DEVELOPMENT
    reset(1);linux64_smoke_ramdisk_verified=1;d=make_disk();assert(!linux64_smoke_ramdisk_verified&&!proof_passes); // default discovery clears stale evidence
    reset(1);linux64_smoke_ramdisk_verified=1;linux64_hook=0;assert(mdevadd_host()==(dev_t)-1&&!linux64_smoke_ramdisk_verified&&!calls);
    reset(1);linux64_smoke_ramdisk_verified=1;smoke_arg=true;d=make_disk();assert(linux64_smoke_ramdisk_verified==1&&proof_passes==1&&proof_opens==1&&proof_reads==2&&proof_invalidates==2&&proof_releases==2&&proof_closes==1);
    assert(reads==2&&recorded_off[0]==0&&recorded_off[1]==DISK_BYTES-512&&recorded_len[0]==512&&recorded_len[1]==512);
    for(int pm=PROOF_OPEN_FAIL;pm<=PROOF_CLOSE_FAIL;pm++) {
        reset(1);linux64_smoke_ramdisk_verified=1;smoke_arg=true;proof_mode=pm;PANICS(mdevadd_host());assert(!linux64_smoke_ramdisk_verified&&!proof_passes&&!proof_vnode.live&&!proof_live);
        if(pm==PROOF_OPEN_FAIL)assert(!proof_reads&&!proof_closes);
        else if(pm==PROOF_NULL_BUF)assert(proof_reads==1&&!proof_invalidates&&!proof_releases&&proof_closes==1);
        else if(pm==PROOF_CLOSE_FAIL)assert(proof_reads==2&&proof_invalidates==2&&proof_releases==2&&proof_closes==1);
        else assert(proof_reads==1&&proof_invalidates==1&&proof_releases==1&&proof_closes==1);
    }
    reset(1);linux64_smoke_ramdisk_verified=1;smoke_arg=true;mode=FORCE_EINVAL;bad_on_call=3;PANICS(mdevadd_host());assert(proof_reads==2&&proof_invalidates==2&&proof_releases==2&&proof_closes==1&&!proof_passes&&!linux64_smoke_ramdisk_verified);
    reset(1);linux64_smoke_ramdisk_verified=1;smoke_arg=true;media_size=0;PANICS(mdevadd_host());assert(!devfs_active&&!proof_opens&&!proof_passes&&!linux64_smoke_ramdisk_verified);
    reset(1);linux64_smoke_ramdisk_verified=1;smoke_arg=true;devfs_fail_at=2;PANICS(mdevadd_host());assert(!devfs_active&&!proof_opens&&!proof_passes&&!linux64_smoke_ramdisk_verified);
    reset(1);linux64_smoke_ramdisk_verified=1;smoke_arg=true;media_size=DISK_BYTES-1;PANICS(mdevadd_host());assert(!devfs_active&&!proof_opens&&!proof_passes&&!linux64_smoke_ramdisk_verified);
    reset(1);linux64_smoke_ramdisk_verified=1;smoke_arg=true;media_size=DISK_BYTES/2;PANICS(mdevadd_host());assert(!proof_opens&&!proof_passes&&!linux64_smoke_ramdisk_verified);
#endif
    // Native virtual RAM device behavior retained; it neither calls the
    // hosted mailbox nor gets read-only flags or fake memory reporting.
    reset(1);linux64_hook=0;d=mdevadd(-1,(uint64_t)(uintptr_t)native_ram/PG,1,0);assert(d!=(dev_t)-1&&mdev[0].mdFlags==mdInited);
    assert(!mdevgetrange(0,&base,&size)&&base==(uint64_t)(uintptr_t)native_ram&&size==PG);
    n32=0;assert(!mdevioctl(d,DKIOCISWRITABLE,(caddr_t)&n32,0,NULL,0)&&n32==1);
    memset(&info,0,sizeof(info));assert(!mdevioctl(d,DKIOCGETMEMDEVINFO,(caddr_t)&info,0,NULL,0)&&info.mi_mdev&&!info.mi_phys&&info.mi_size==1);
    u=newuio(5,16,UIO_READ);assert(!mdevrw(d,&u,0)&&native_moves==1&&!u.resid);for(unsigned int i=0;i<16;i++)assert(destination[i]==0x77);
    memset(destination,0x99,16);u=newuio(5,16,UIO_WRITE);assert(!mdevrw(d,&u,0)&&native_moves==2&&!u.resid);for(unsigned int i=5;i<21;i++)assert(native_ram[i]==0x99);
    b=newbuf(d,0,512,B_READ);mdevstrategy(&b);assert(!b.error&&!b.resid&&b.done==1&&b.mapped==1&&b.unmapped==1&&!calls);
    memset(destination,0x36,512);b=newbuf(d,0,512,0);mdevstrategy(&b);assert(!b.error&&!b.resid&&b.done==1&&!memcmp(destination,native_ram,512)&&!calls&&!native_phys_ops);
    mdevremoveall();assert(!devfs_active&&!mdev[0].mdFlags);
    puts("PASS: guest read-only 994/995 mailbox and DEVELOPMENT witness cleanup, honest md device registration/ioctls, exact BSD raw/strategy residual/error/EOF, native RAM unaffected");return 0;
}
'''
with tempfile.TemporaryDirectory(prefix="xnu-guest-ramdisk-") as temp:
    c=Path(temp)/"fixture.c";b=Path(temp)/"fixture";c.write_text(source)
    # Native pre-existing signed UIO arithmetic in memdev triggers GCC's
    # sign-compare here; all other warning diagnostics remain errors.
    for development in (0,1):
        subprocess.run([os.environ.get("CC","cc"),"-std=gnu11",f"-DDEVELOPMENT={development}","-O2","-Wall","-Wextra","-Werror","-Wno-sign-compare","-fsanitize=undefined",
            "-I",str(root/"include"),str(c),"-o",str(b)],check=True)
        subprocess.run([str(b)],check=True)
        symbols=subprocess.check_output([os.environ.get("NM","nm"),"-g",str(b)],text=True)
        assert bool(re.search(r"(?m)\blinux64_smoke_ramdisk_verified$",symbols))==bool(development), "witness must be DEVELOPMENT-only"
