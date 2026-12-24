#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Exercise actual Apple MOCKFS tree/VFS operations, opt-in and witness.
Replay the source patch in memory; compile exact C implementations with a
small synthetic block-device and vnode/UBC/buffer-control stand-in. This
fixture proves source behavior, not an actual mount, exec, or userspace run.
No device, privilege, kernel, VM, real disk, or third-party executable.
"""
import argparse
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


def replay(path, patches):
    src = (args.source_root / path).read_text()
    for patch in patches:
        marker = f"diff --git a/{path} b/{path}\n"
        if marker not in patch:
            continue
        part = patch.split(marker, 1)[1].split("\ndiff --git ", 1)[0]
        cursor = 0
        for hunk in re.split(r"^@@ .*? @@.*\n", part, flags=re.M)[1:]:
            lines = hunk.splitlines(keepends=True)
            before = "".join(l[1:] for l in lines if l.startswith((" ", "-")))
            after = "".join(l[1:] for l in lines if l.startswith((" ", "+")))
            if not before.endswith("\n"):
                before += "\n"
                after += "\n"
            at = src.index(before, cursor)
            src = src[:at] + after + src[at + len(before):]
            cursor = at + len(after)
    return src


def function(src, name):
    m = re.search(r"(?m)^(?:static\s+)?(?:int|void|bool|boolean_t)\s*\n" + re.escape(name) + r"\(", src)
    assert m, name
    return src[m.start():src.index("\n}", m.start()) + 2]


# Actual unchanged Apple native implementation, reconstructed with only the
# hosted patch if present. All VM/UBC calls remain visible to the harness.
patches = [next((root / "patches").glob(f"{n}-*.patch")).read_text() for n in ("0036", "0038")]
base = "bsd/miscfs/mockfs/"
fsnode_src = replay(base + "mockfs_fsnode.c", patches)
vfs_src = replay(base + "mockfs_vfsops.c", patches)
vn_src = replay(base + "mockfs_vnops.c", patches)
fsnode_defs = (args.source_root / (base + "mockfs_fsnode.h")).read_text()
fsnode_defs = fsnode_defs[fsnode_defs.index("enum mockfs_fsnode_type {"):fsnode_defs.index("/*\n * See mockfs_fsnode.c")]
mount_defs = (args.source_root / (base + "mockfs.h")).read_text()
mount_defs = mount_defs[mount_defs.index("struct mockfs_mount {"):mount_defs.index("#endif /* MOCKFS */")]

preamble = r'''
#define _GNU_SOURCE
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <errno.h>
#include <limits.h>
#define __unused __attribute__((unused))
#define Z_WAITOK 1
#define Z_ZERO 2
#define Z_NOFAIL 4
#define LCK_ATTR_NULL NULL
#define MOCKFS 1
#define TRUE true
#define FALSE false
#define B_READ 1
#define FREAD 1
#define VDIR 2
#define VREG 1
#define VBLK 3
#define VREAD 0400
#define VWRITE 0200
#define VEXEC 0100
#define LOOKUP 0
#define CREATE 1
#define VNODE_READ 1
#define VNODE_WRITE 2
#define VNODE_BLOCKMAP_NO_TRACK 4
#define MNT_RDONLY 1u
#define MNT_ROOTFS 0x4000u
#define MNT_FORCE 0x80000u
#define FORCECLOSE 8u
#define DEV_BSIZE 512u
#define PAGE_SHIFT 12u
#define PAGE_SIZE 4096u
#define DISK_BYTES 65536u
#define DKIOCGETMEMDEVINFO 0x5355
#define DKIOCISWRITABLE 0x5356
#define NOCRED NULL
#define VNCREATE_FLAVOR 1
#define VNFS_CANTCACHE 1
#define VNFS_NOCACHE 2
#define VCREATESIZE sizeof(struct vnode_fsparam)
#define VROOT 1
#define NULLVP NULL
#define SECURITY_READ_ONLY_LATE(type) type
#define __startup_func
#define STARTUP(a,b,c)
#define VATTR_RETURN(v,k,val) do{(v)->k=(val);}while(0)
#define LCK_GRP_DECLARE(name,description) int name
#define MH_MAGIC_64 0xfeedfacfu
#define CPU_TYPE_X86_64 0x01000007
#define MH_EXECUTE 2u
#define MH_NOUNDEFS 1u
#define CPU_SUBTYPE_X86_64_ALL 3
#define MH_DYLDLINK 4u
#define MH_PIE 0x200000u
#define VM_PROT_READ 1
#define VM_PROT_WRITE 2
#define VM_PROT_EXECUTE 4
#define LC_SEGMENT_64 0x19u
#define LC_UNIXTHREAD 5u
#define LC_CODE_SIGNATURE 0x1du
#define EBADMACHO 88
#define EAUTH 80
#define kSuccess 0
#define kError 1
typedef bool boolean_t;
typedef int32_t xnu_dev_t;
#define dev_t xnu_dev_t
#undef major
#undef minor
#undef makedev
#define major(dev) ((uint32_t)(dev)>>24)
#define minor(dev) ((uint32_t)(dev)&0xffffffu)
#define makedev(ma,mi) ((dev_t)((uint32_t)(ma)<<24)|(uint32_t)(mi))
typedef int64_t daddr64_t;
typedef struct mount *mount_t;
typedef struct vnode *vnode_t;
typedef void *vfs_context_t;
typedef void *memory_object_control_t;
typedef void *upl_t;
typedef uint32_t upl_offset_t;
typedef void *DTEntry;
typedef struct { bool initialized,locked; } lck_mtx_t;
typedef struct { boolean_t mi_mdev,mi_phys; uint32_t mi_base; uint64_t mi_size; } dk_memdev_info_t;
struct specinfo { uint64_t si_devsize; };
struct vnode { unsigned int v_type,v_flag,iocount; void *v_data; mount_t v_mount;
    struct specinfo *v_specinfo; dev_t v_rdev; };
struct vfstable { const char *vfc_name; int vfc_typenum; };
struct mount { void *mnt_data; vnode_t mnt_devvp; uint32_t mnt_flag,mnt_devblocksize;
    struct vfstable *mnt_vtable; struct { char f_fstypename[16]; } mnt_vfsstat; };
struct proc { struct { vnode_t fd_cdir; } p_fd; };
static struct {mount_t tqh_first;} mountlist;
static vnode_t rootvnode,rootvp;
static char rootdevice[16];static struct proc native_kernproc,*kernproc;
static struct vfstable actual_vfs;
struct vnode_attr { unsigned int va_mode,va_nlink; uint64_t va_fileid,va_total_size,va_total_alloc,va_data_size,va_data_alloc; };
struct componentname { int cn_nameiop; char *cn_nameptr; size_t cn_namelen; };
struct uio { uint64_t off; size_t resid; unsigned char *dst; };
struct buf { vnode_t vnode; unsigned int flags,count,resid,blkno; unsigned char *data; int error; unsigned int invalid,released,done; };
typedef struct buf *buf_t;
struct vnop_lookup_args { vnode_t a_dvp; vnode_t *a_vpp; struct componentname *a_cnp; vfs_context_t a_context; };
struct vnop_getattr_args { vnode_t a_vp; struct vnode_attr *a_vap; };
struct vnop_read_args { vnode_t a_vp; struct uio *a_uio; int a_ioflag; };
struct vnop_reclaim_args { vnode_t a_vp; };
struct vnop_strategy_args { buf_t a_bp; };
struct vnop_pagein_args { vnode_t a_vp; upl_t a_pl; upl_offset_t a_pl_offset; off_t a_f_offset; size_t a_size; int a_flags; };
struct vnop_blockmap_args { vnode_t a_vp; off_t a_foffset; size_t a_size; daddr64_t *a_bpn; size_t *a_run; void *a_poff; int a_flags; vfs_context_t a_context; };
struct vnode_fsparam { mount_t vnfs_mp; unsigned int vnfs_vtype; const char *vnfs_str;
    vnode_t vnfs_dvp; void *vnfs_fsnode,*vnfs_vops; bool vnfs_markroot,vnfs_marksystem;
    dev_t vnfs_rdev; uint64_t vnfs_filesize; void *vnfs_cnp; unsigned int vnfs_flags; };
struct mach_header_64 { uint32_t magic; int32_t cputype,cpusubtype; uint32_t filetype,ncmds,sizeofcmds,flags,reserved; };
struct load_command { uint32_t cmd,cmdsize; };
static unsigned long linux64_hook=1;
static dev_t rootdev;
static unsigned int allocated,freed,lock_init_count,lock_destroy_count,creations,gets,puts_count;
static unsigned int physmaps,ioctls,reads,pageins,strategies,blockmaps,device_reads,device_writes;
static unsigned int proof_reads,proof_release,proof_invalidate,alloc_size;
static bool memdev_info_supported,fail_data_io,fail_vflush,fail_mount_alloc;
static unsigned int create_attempts,adopt_attempts,fail_create,fail_adopt;
static struct {void *p;size_t bytes;} live_allocations[8];
static bool exec_arg,pattern_arg,dt_entry,dt_prop,dt_null;
static unsigned int dt_size,dt_value;
static int proof_error;
static bool proof_null,proof_wrong_count,proof_short,proof_no_data,proof_bad_error;
static unsigned int dt_lookups;
static struct buf proof_buffer;
static struct mount mnt;
static struct vnode blockdev;
static struct specinfo blockinfo;
static unsigned char media[DISK_BYTES];
static vnode_t vnodes[4];
static unsigned int unused_vnodeops;
#define mockfs_vnodeop_p (&unused_vnodeops)
int mockfs_blockmap(struct vnop_blockmap_args *);
int mockfs_strategy(struct vnop_strategy_args *);
int mockfs_reclaim(struct vnop_reclaim_args *);
static void panic(const char *msg,...) __attribute__((noreturn));
static void panic(const char *msg,...) { fprintf(stderr,"Unexpected panic: %s\n",msg);abort(); }
static void *fixture_alloc(size_t size,unsigned int flags){
    if(fail_mount_alloc&&!(flags&Z_NOFAIL))return NULL;
    void *p=calloc(1,size);assert(p);allocated++;alloc_size+=(unsigned int)size;
    for(unsigned int i=0;i<8;i++)if(!live_allocations[i].p){live_allocations[i].p=p;live_allocations[i].bytes=size;return p;}
    abort();
}
static void fixture_free(void *p,size_t size){
    assert(p);for(unsigned int i=0;i<8;i++)if(live_allocations[i].p==p){assert(live_allocations[i].bytes==size);live_allocations[i].p=NULL;live_allocations[i].bytes=0;free(p);freed++;return;}
    abort();
}
#define kalloc_type(type,flags) fixture_alloc(sizeof(type),flags)
#define kfree_type(type,p) fixture_free((p),sizeof(type))
static void lck_mtx_init(lck_mtx_t *l,int *group,const void *attr){assert(group&&!attr&&!l->initialized&&!l->locked);l->initialized=true;lock_init_count++;}
static void lck_mtx_destroy(lck_mtx_t *l,int *group){assert(group&&l->initialized&&!l->locked);l->initialized=false;lock_destroy_count++;}
static void lck_mtx_lock(lck_mtx_t *l){assert(l->initialized&&!l->locked);l->locked=true;}
static void lck_mtx_unlock(lck_mtx_t *l){assert(l->initialized&&l->locked);l->locked=false;}
static int vnode_get(vnode_t v){assert(v);v->iocount++;gets++;return 0;}
static void vnode_put(vnode_t v){assert(v&&v->iocount);v->iocount--;puts_count++;}
static void *vnode_fsnode(vnode_t v){return v->v_data;}
static void vnode_clearfsnode(vnode_t v){assert(v->v_data);v->v_data=NULL;}
static vnode_t buf_vnode(buf_t bp){return bp->vnode;}
static unsigned int buf_flags(buf_t bp){return bp->flags;}
static void buf_seterror(buf_t bp,int e){bp->error=e;}
static void buf_setresid(buf_t bp,unsigned int r){bp->resid=r;}
static unsigned int buf_count(buf_t bp){return bp->count;}
static unsigned int buf_resid(buf_t bp){return bp->resid;}
static int buf_error(buf_t bp){return bp->error;}
static bool vnode_isblk(vnode_t v){return v&&v->v_type==VBLK;}
static bool vnode_isdir(vnode_t v){return v&&v->v_type==VDIR;}
static bool vnode_isvroot(vnode_t v){return v&&(v->v_flag&VROOT);}
static unsigned int vnode_vtype(vnode_t v){return v->v_type;}
static dev_t vnode_specrdev(vnode_t v){return v->v_rdev;}
static void biodone(buf_t bp){bp->done++;}
static void *buf_dataptr(buf_t bp){return bp->data;}
static void buf_markinvalid(buf_t bp){assert(bp==&proof_buffer&&!bp->released);bp->invalid++;proof_invalidate++;}
static void buf_brelse(buf_t bp){assert(bp==&proof_buffer&&bp->invalid&&!bp->released);bp->released++;proof_release++;}
static int buf_meta_bread(vnode_t v,int64_t block,unsigned int sz,void *cred,buf_t *out){
    assert(v==&blockdev&&!block&&sz==DEV_BSIZE&&!cred&&out);
    proof_reads++; memset(&proof_buffer,0,sizeof(proof_buffer));
    proof_buffer.vnode=v;proof_buffer.count=proof_wrong_count?DEV_BSIZE-1:DEV_BSIZE;
    proof_buffer.resid=proof_short?1:0;proof_buffer.error=proof_bad_error?EIO:0;proof_buffer.data=proof_no_data?NULL:media;
    *out=proof_null?NULL:&proof_buffer;return proof_error;
}
static int VNOP_IOCTL(vnode_t v,unsigned long cmd,caddr_t data,int flags,void *ctx){
    assert(v==&blockdev&&!flags&&!ctx);ioctls++;
    if(cmd==DKIOCGETMEMDEVINFO){
        if(!memdev_info_supported)return ENOTTY;
        dk_memdev_info_t *info=(void *)data;*info=(dk_memdev_info_t){.mi_mdev=true,.mi_base=32,.mi_size=DISK_BYTES};return 0;
    }
    if(cmd==DKIOCISWRITABLE){*(uint32_t *)data=0;return 0;}
    abort();
}
static boolean_t PE_parse_boot_argn(const char *key,void *data,int n){
    assert(!data&&!n);if(!strcmp(key,"linux64-smoke-exec"))return exec_arg;
    assert(!strcmp(key,"linux64-smoke-ramdisk"));return pattern_arg;
}
static int SecureDTLookupEntry(DTEntry start,const char *path,DTEntry *out){
    assert(!start&&!strcmp(path,"/efi/platform")&&out);dt_lookups++;if(!dt_entry)return kError;*out=(DTEntry)(uintptr_t)1;return kSuccess;
}
static int SecureDTGetProperty(DTEntry node,const char *key,const void **out,unsigned int *sz){
    assert(node==(DTEntry)(uintptr_t)1&&!strcmp(key,"Linux64SmokeExecRamdisk")&&out&&sz);if(!dt_prop)return kError;
    *out=dt_null?NULL:&dt_value;*sz=dt_size;return kSuccess;
}
'''

# Extract actual host-only validation and root witness as authored.
# Actual mdev ownership predicate and early DT startup/mount gate, all
# replayed from the exact patch. Do not duplicate their acceptance logic.
mempatches = [next((root / "patches").glob(f"{n}-*.patch")).read_text()
              for n in ("0031", "0035", "0036")]
memsrc = replay("bsd/dev/memdev.c", mempatches)
memdefs = memsrc[memsrc.index("struct mdev {\n"):memsrc.index("static int      mdevioctl(", memsrc.index("struct mdev {\n"))]
gate = vfs_src[vfs_src.index("#if DEVELOPMENT && defined(__x86_64__)\n/* Set only by native startup"):vfs_src.index("int mockfs_mountroot(mount_t mp, vnode_t rvp, __unused vfs_context_t ctx);")]
witness_src = replay("bsd/kern/bsd_init.c", [next((root / "patches").glob("0037-*.patch")).read_text()])
witness = witness_src[witness_src.index("#if DEVELOPMENT && defined(__x86_64__)\n/* Read-only debugger observations"):witness_src.index('#define RAMDEV "md0"')]
assert "set_rootvnode(init_rootvnode);\n\tlck_rw_unlock_exclusive(&rootvnode_rw_lock);\n\tinit_rootvnode = NULLVP;  /* use rootvnode after this point */\n#if DEVELOPMENT && defined(__x86_64__)\n\tlinux64_smoke_mockfs_record();" in witness_src
mem_gate = "#if DEVELOPMENT && defined(__x86_64__)\n" + function(memsrc, "mdev_smoke_exec_device") + "\n#endif\n"
fsnode_functions = "\n".join(function(fsnode_src,n) for n in ("mockfs_fsnode_create", "mockfs_fsnode_destroy",
    "mockfs_fsnode_adopt", "mockfs_fsnode_orphan", "mockfs_fsnode_child_by_type", "mockfs_fsnode_vnode", "mockfs_fsnode_drop_vnode"))
fsnode_prototypes = "\n".join(re.search(r"(?m)^int "+name+r"\([^\n]*\);", (args.source_root/(base+"mockfs_fsnode.h")).read_text()).group(0)
    for name in ("mockfs_fsnode_create", "mockfs_fsnode_destroy", "mockfs_fsnode_adopt", "mockfs_fsnode_orphan",
                 "mockfs_fsnode_child_by_type", "mockfs_fsnode_vnode", "mockfs_fsnode_drop_vnode"))
# Inject only the documented helper return failures at their real mountroot
# call boundaries. Successful calls always run the actual helpers; actual
# Z_NOFAIL allocation cannot be made to return NULL by the fixture.
assert "kalloc_type(struct mockfs_fsnode," in fsnode_src and "kfree_type(struct mockfs_fsnode," in fsnode_src
assert "kalloc_type(mockfs_fsnode_t," not in fsnode_src and "kfree_type(mockfs_fsnode_t," not in fsnode_src
mount_injection = r'''static int inject_create(mount_t m,uint8_t type,mockfs_fsnode_t *result){
    create_attempts++;if(create_attempts==fail_create){assert(!*result);return ENOMEM;}
    return mockfs_fsnode_create(m,type,result);
}
static int inject_adopt(mockfs_fsnode_t parent,mockfs_fsnode_t child){
    adopt_attempts++;if(adopt_attempts==fail_adopt)return EINVAL;
    return mockfs_fsnode_adopt(parent,child);
}
#define mockfs_fsnode_create inject_create
#define mockfs_fsnode_adopt inject_adopt
'''
vfs_functions = mount_injection + "\n" + function(vfs_src,"mockfs_mountroot") + "\n#undef mockfs_fsnode_create\n#undef mockfs_fsnode_adopt\n" + "\n".join(function(vfs_src,n) for n in ("mockfs_unmount", "mockfs_root", "mockfs_sync"))
vn_functions = "\n".join(function(vn_src,n) for n in ("mockfs_lookup", "mockfs_getattr", "mockfs_read", "mockfs_reclaim", "mockfs_strategy", "mockfs_pagein", "mockfs_blockmap"))
# Native readonly dispatch remains the source's actual err_write/err_pageout;
# actual md0 write EROFS is tested separately by test-hosted-ramdisk.py.
assert re.search(r"&vnop_write_desc,\s*\.opve_impl\s*=\s*\(VOPFUNC\) err_write", vn_src)
assert re.search(r"&vnop_pageout_desc,\s*\.opve_impl\s*=\s*\(VOPFUNC\) err_pageout", vn_src)

mocks = r'''
#define NB_MAX_MDEVICES 16
static LCK_GRP_DECLARE(mockfs_mtx_grp,"mockfs-mutex");
static int vnode_create(int flavor,size_t bytes,struct vnode_fsparam *param,vnode_t *out){
    assert(flavor==VNCREATE_FLAVOR&&bytes==VCREATESIZE&&param&&out);
    assert(param->vnfs_mp==&mnt&&param->vnfs_fsnode&&param->vnfs_vops==mockfs_vnodeop_p);
    assert(param->vnfs_flags==(VNFS_CANTCACHE|VNFS_NOCACHE)&&!param->vnfs_marksystem);
    assert(param->vnfs_rdev==0&&!param->vnfs_cnp&&!strcmp(param->vnfs_str,"mockfs"));
    mockfs_fsnode_t node=param->vnfs_fsnode; assert(node->mnt==&mnt&&node->type<3&&!vnodes[node->type]);
    assert(param->vnfs_filesize==node->size);
    if(node->type==MOCKFS_ROOT)assert(!param->vnfs_dvp&&param->vnfs_markroot&&param->vnfs_vtype==VDIR);
    else assert(param->vnfs_dvp==node->parent->vp&&!param->vnfs_markroot&&param->vnfs_vtype==(node->type==MOCKFS_FILE?VREG:VDIR));
    vnode_t v=calloc(1,sizeof(*v));assert(v);creations++;
    v->v_type=param->vnfs_vtype;v->v_flag=param->vnfs_markroot?VROOT:0;v->iocount=1;v->v_data=node;v->v_mount=&mnt;
    *out=vnodes[node->type]=v;return 0;
}
static memory_object_control_t ubc_getobject(vnode_t v,int flags){assert(v&&v->v_type==VREG&&!flags);return v;}
static int pager_map_to_phys_contiguous(memory_object_control_t ctrl,unsigned int offset,uint64_t pa,uint64_t size){
    assert(ctrl==vnodes[MOCKFS_FILE]&&!offset&&pa==(32u<<PAGE_SHIFT)&&size==DISK_BYTES);physmaps++;return 0;
}
static vnode_t vfs_devvp(mount_t m){assert(m==&mnt);if(!m->mnt_devvp)return NULL;
    (void)vnode_get(m->mnt_devvp);return m->mnt_devvp;
}
static int buf_strategy(vnode_t dvp,struct vnop_strategy_args *ap){
    assert(dvp==&blockdev&&ap->a_bp&&ap->a_bp->vnode->v_type==VREG);strategies++;
    buf_t bp=ap->a_bp;
    /* Real md0 readonly strategy is independently source-tested. This
     * stand-in records forwarded reads and denies every attempted write. */
    if(!(bp->flags&B_READ)){bp->resid=bp->count;bp->error=EROFS;biodone(bp);return EROFS;}
    if(fail_data_io){bp->resid=bp->count;bp->error=EIO;biodone(bp);return EIO;}
    size_t off=(size_t)bp->blkno*DEV_BSIZE;
    if(off>DISK_BYTES||bp->count>DISK_BYTES-off){bp->resid=bp->count;bp->error=EINVAL;biodone(bp);return EINVAL;}
    assert(bp->data);memcpy(bp->data,media+off,bp->count);bp->resid=0;device_reads++;biodone(bp);return 0;
}
static int fixture_block_read(vnode_t v,uint64_t offset,size_t size,unsigned char *dst){
    assert(v&&offset%DEV_BSIZE==0&&size<=UINT_MAX&&size>0);
    daddr64_t sector=-1;size_t run=0;
    struct vnop_blockmap_args map={.a_vp=v,.a_foffset=(off_t)offset,.a_size=size,.a_bpn=&sector,.a_run=&run,.a_flags=VNODE_READ|VNODE_BLOCKMAP_NO_TRACK};
    int rc=mockfs_blockmap(&map);blockmaps++;if(rc)return rc;
    assert(sector==(daddr64_t)(offset/DEV_BSIZE)&&run==DISK_BYTES-offset);
    struct buf bp={.vnode=v,.flags=B_READ,.count=(unsigned int)size,.resid=(unsigned int)size,.blkno=(unsigned int)sector,.data=dst};
    rc=mockfs_strategy(&(struct vnop_strategy_args){.a_bp=&bp});
    assert(bp.done==1&&bp.error==rc&&bp.resid==(rc?size:0));return rc;
}
static int cluster_read(vnode_t v,struct uio *u,uint64_t file_size,int flags){
    assert(v&&u&&file_size==DISK_BYTES&&!flags);reads++;
    if(u->off>=file_size)return 0;
    size_t to_read=u->resid;if(to_read>file_size-u->off)to_read=(size_t)(file_size-u->off);
    if(!to_read)return 0;
    int rc=fixture_block_read(v,u->off,to_read,u->dst);
    if(!rc){u->off+=to_read;u->resid-=to_read;u->dst+=to_read;}
    return rc;
}
static int cluster_pagein(vnode_t v,upl_t pl,upl_offset_t poff,off_t foff,size_t size,uint64_t file_size,int flags){
    assert(v&&pl&&file_size==DISK_BYTES&&!flags&&foff>=0);pageins++;
    return fixture_block_read(v,(uint64_t)foff,size,(unsigned char *)pl+poff);
}
static int vflush(mount_t m,vnode_t skip,int flags){
    assert(m==&mnt&&!skip&&flags==FORCECLOSE);if(fail_vflush)return EBUSY;
    for(unsigned int i=0;i<3;i++)if(vnodes[i]){
        assert(!vnodes[i]->iocount&&vnodes[i]->v_data);
        assert(!mockfs_reclaim(&(struct vnop_reclaim_args){.a_vp=vnodes[i]}));
        assert(!vnodes[i]->v_data);free(vnodes[i]);vnodes[i]=NULL;
    }
    return 0;
}
'''

cases = r'''
static unsigned char exact_media[DISK_BYTES];
static void reset(void){
    assert(!mnt.mnt_data&&allocated==freed&&lock_init_count==lock_destroy_count&&!blockdev.iocount);
    for(unsigned int i=0;i<8;i++)assert(!live_allocations[i].p);
    for(unsigned int i=0;i<3;i++)assert(!vnodes[i]);
    memset(&mnt,0,sizeof(mnt));memset(&blockdev,0,sizeof(blockdev));
    memset(mdev,0,sizeof(mdev));memcpy(media,exact_media,sizeof(media));
    rootdev=makedev(7,0);mdev[0].mdFlags=mdHost|mdRO|mdInited;
    mdev[0].mdBDev=rootdev;mdev[0].mdCDev=makedev(8,0);mdev[0].mdSize=16;mdev[0].mdSecsize=DEV_BSIZE;
    mdev[0].mdbdevb=&mdev[0];mdev[0].mdcdevb=&mdev[1];
    blockinfo.si_devsize=DISK_BYTES;blockdev.v_type=VBLK;blockdev.v_specinfo=&blockinfo;blockdev.v_rdev=rootdev;
    mnt.mnt_devvp=&blockdev;mnt.mnt_devblocksize=DEV_BSIZE;mnt.mnt_flag=MNT_RDONLY|MNT_ROOTFS;
    linux64_hook=1;exec_arg=dt_entry=dt_prop=true;pattern_arg=dt_null=false;dt_size=4;dt_value=1;
    memdev_info_supported=fail_data_io=fail_vflush=fail_mount_alloc=false;proof_error=0;
    create_attempts=adopt_attempts=fail_create=fail_adopt=0;
    proof_null=proof_wrong_count=proof_short=proof_no_data=proof_bad_error=false;
    allocated=freed=lock_init_count=lock_destroy_count=creations=gets=puts_count=0;
    physmaps=ioctls=reads=pageins=strategies=blockmaps=device_reads=device_writes=0;
    proof_reads=proof_release=proof_invalidate=alloc_size=dt_lookups=0;
#if DEVELOPMENT && defined(__x86_64__)
    linux64_mockfs_smoke_enabled=0;
#endif
}
static vnode_t lookup(vnode_t dir,const char *name,int op,int error){
    char text[64];size_t n=strlen(name);assert(n<sizeof(text)-1);
    memcpy(text,name,n);text[n]='/';text[n+1]=0;
    struct componentname cnp={.cn_nameiop=op,.cn_nameptr=text,.cn_namelen=n};
    vnode_t result=NULL;
    struct vnop_lookup_args args={.a_dvp=dir,.a_vpp=&result,.a_cnp=&cnp};
    assert(mockfs_lookup(&args)==error&&!memcmp(text,name,n)&&text[n]=='/'&&text[n+1]==0);
    assert((result!=NULL)==(error==0));return result;
}
#if DEVELOPMENT && defined(__x86_64__)
static void witness_success(vnode_t dir){
    linux64_smoke_mockfs_record();
    assert(linux64_smoke_mockfs_verified==1&&linux64_smoke_mockfs_rootvnode==(uintptr_t)dir&&linux64_smoke_mockfs_mount==(uintptr_t)&mnt&&linux64_smoke_mockfs_devvp==(uintptr_t)&blockdev);
    assert(linux64_smoke_mockfs_mount_flags==mnt.mnt_flag&&linux64_smoke_mockfs_fs_type==0x6d6f636b&&linux64_smoke_mockfs_vnode_type==VDIR&&linux64_smoke_mockfs_rootdev==(uint32_t)rootdev);
}
static void witness_invalid(void){
    linux64_smoke_mockfs_record();
    assert(!linux64_smoke_mockfs_verified&&!linux64_smoke_mockfs_rootvnode&&!linux64_smoke_mockfs_mount&&!linux64_smoke_mockfs_devvp&&!linux64_smoke_mockfs_mount_flags&&!linux64_smoke_mockfs_fs_type&&!linux64_smoke_mockfs_vnode_type&&!linux64_smoke_mockfs_rootdev);
}
#define BAD_WITNESS(change,restore) do{witness_success(dir);change;witness_invalid();restore;witness_success(dir);}while(0)
static void prove_witness(vnode_t dir){
    // Feed the REAL vnode produced by extracted VFS_ROOT, not a stand-in
    // pointer or only the md0 device. Native global publication is modeled.
    mountlist.tqh_first=&mnt;rootvnode=dir;rootvp=&blockdev;
    kernproc=&native_kernproc;kernproc->p_fd.fd_cdir=dir;
    strcpy(rootdevice,"md0");strcpy(mnt.mnt_vfsstat.f_fstypename,"mockfs");
    actual_vfs=(struct vfstable){.vfc_name="mockfs",.vfc_typenum=0x6d6f636b};mnt.mnt_vtable=&actual_vfs;
    if(linux64_hook){
        witness_success(dir);
        void *node=dir->v_data,*mount_data=mnt.mnt_data;
        struct specinfo *si=blockdev.v_specinfo;
        BAD_WITNESS(linux64_hook=0,linux64_hook=1);
        BAD_WITNESS(exec_arg=false,exec_arg=true);BAD_WITNESS(pattern_arg=true,pattern_arg=false);
        BAD_WITNESS(mountlist.tqh_first=NULL,mountlist.tqh_first=&mnt);
        BAD_WITNESS(rootvnode=NULL,rootvnode=dir);BAD_WITNESS(dir->v_mount=NULL,dir->v_mount=&mnt);
        BAD_WITNESS(dir->v_type=VREG,dir->v_type=VDIR);BAD_WITNESS(dir->v_flag=0,dir->v_flag=VROOT);
        BAD_WITNESS(dir->v_data=NULL,dir->v_data=node);BAD_WITNESS(kernproc=NULL,kernproc=&native_kernproc);
        BAD_WITNESS(kernproc->p_fd.fd_cdir=NULL,kernproc->p_fd.fd_cdir=dir);
        BAD_WITNESS(mnt.mnt_data=NULL,mnt.mnt_data=mount_data);BAD_WITNESS(mnt.mnt_vtable=NULL,mnt.mnt_vtable=&actual_vfs);
        BAD_WITNESS(mnt.mnt_flag=MNT_ROOTFS,mnt.mnt_flag=MNT_ROOTFS|MNT_RDONLY);
        BAD_WITNESS(mnt.mnt_flag=MNT_RDONLY,mnt.mnt_flag=MNT_ROOTFS|MNT_RDONLY);
        BAD_WITNESS(strcpy(mnt.mnt_vfsstat.f_fstypename,"mockfsX"),strcpy(mnt.mnt_vfsstat.f_fstypename,"mockfs"));
        BAD_WITNESS(actual_vfs.vfc_name="apfs",actual_vfs.vfc_name="mockfs");
        BAD_WITNESS(actual_vfs.vfc_typenum=1,actual_vfs.vfc_typenum=0x6d6f636b);
        BAD_WITNESS(rootvp=NULL,rootvp=&blockdev);BAD_WITNESS(rootvp=dir,rootvp=&blockdev);
        BAD_WITNESS(blockdev.v_type=VDIR,blockdev.v_type=VBLK);
        BAD_WITNESS(blockdev.v_specinfo=NULL,blockdev.v_specinfo=si);
        BAD_WITNESS(blockdev.v_rdev=(dev_t)-1,blockdev.v_rdev=rootdev);
        BAD_WITNESS(strcpy(rootdevice,"md00"),strcpy(rootdevice,"md0"));
        BAD_WITNESS(mdev[0].mdFlags|=mdPhys,mdev[0].mdFlags&=~mdPhys);
        BAD_WITNESS(mdev[0].mdSize++,mdev[0].mdSize--);
    } else witness_invalid();
    // Proof is observational, not consulted by real vnode/read methods.
    assert(mnt.mnt_data&&dir->v_data&&mnt.mnt_devvp==&blockdev&&dir->v_mount==&mnt);
    mountlist.tqh_first=NULL;rootvnode=rootvp=NULL;kernproc=NULL;
    witness_invalid();
}
#endif
static void prove_tree(bool memory_backed){
    assert(mnt.mnt_data&&allocated==4&&!freed&&lock_init_count==1&&!lock_destroy_count&&ioctls==1);
    assert(alloc_size==sizeof(struct mockfs_mount)+3*sizeof(struct mockfs_fsnode)&&create_attempts==3&&adopt_attempts==2);
    mockfs_mount_t mp=mnt.mnt_data;assert(mp->mockfs_memory_backed==memory_backed&&!mp->mockfs_physical_memory);
    assert(mockfs_fsnode_destroy(mp->mockfs_root)==EINVAL); /* never free published root */
    assert(mp->mockfs_root->type==MOCKFS_ROOT&&mp->mockfs_root->size==0&&!mp->mockfs_root->parent);
    assert(mp->mockfs_root->child_a->type==MOCKFS_DEV&&mp->mockfs_root->child_b->type==MOCKFS_FILE);
    assert(mp->mockfs_root->child_a->size==0&&mp->mockfs_root->child_b->size==DISK_BYTES);
    assert(mp->mockfs_root->child_a->parent==mp->mockfs_root&&mp->mockfs_root->child_b->parent==mp->mockfs_root);
    vnode_t dir=NULL;assert(!mockfs_root(&mnt,&dir,NULL)&&dir->v_type==VDIR&&(dir->v_flag&VROOT));
#if DEVELOPMENT && defined(__x86_64__)
    prove_witness(dir);
#endif
    vnode_t sbin=lookup(dir,"sbin",LOOKUP,0);assert(sbin==dir);
    vnode_t dev=lookup(dir,"dev",LOOKUP,0),file=lookup(sbin,"launchd",LOOKUP,0);
    assert(dev!=dir&&dev->v_type==VDIR&&file->v_type==VREG&&creations==3);
    assert(lookup(dir,"launchd",LOOKUP,0)==file);vnode_put(file);
    lookup(dir,"launchdX",LOOKUP,ENOENT);lookup(dir,"devil",LOOKUP,ENOENT);
    lookup(dir,"missing",LOOKUP,ENOENT);lookup(dir,"launchd",CREATE,ENOENT);
    lookup(dev,"launchd",LOOKUP,ENOENT);lookup(file,"dev",LOOKUP,ENOENT);
    struct vnode_attr a;assert(!mockfs_getattr(&(struct vnop_getattr_args){.a_vp=file,.a_vap=&a}));
    assert(a.va_data_size==DISK_BYTES&&a.va_total_size==DISK_BYTES&&a.va_data_alloc==DISK_BYTES&&a.va_nlink==1&&a.va_fileid==MOCKFS_FILE&&(a.va_mode&VEXEC));
    assert(!mockfs_getattr(&(struct vnop_getattr_args){.a_vp=dev,.a_vap=&a})&&!a.va_data_size&&a.va_fileid==MOCKFS_DEV);
    assert((mnt.mnt_flag&(MNT_RDONLY|MNT_ROOTFS))==(MNT_RDONLY|MNT_ROOTFS));
    assert(physmaps==(memory_backed?1u:0u));
    if(!memory_backed){
        unsigned char dest[PAGE_SIZE+32];memset(dest,0x55,sizeof(dest));
        struct uio u={.off=0,.resid=DEV_BSIZE,.dst=dest+16};
        struct vnop_read_args args={.a_vp=file,.a_uio=&u};
        assert(!mockfs_read(&args)&&u.off==DEV_BSIZE&&!u.resid&&!memcmp(dest+16,exact_media,DEV_BSIZE));
        for(unsigned int i=0;i<16;i++)assert(dest[i]==0x55);
        for(unsigned int i=16+DEV_BSIZE;i<sizeof(dest);i++)assert(dest[i]==0x55);
        assert(reads==1&&blockmaps==1&&strategies==1&&device_reads==1);
        assert(!mockfs_pagein(&(struct vnop_pagein_args){.a_vp=file,.a_pl=dest,.a_pl_offset=16,.a_f_offset=PAGE_SIZE,.a_size=PAGE_SIZE}));
        assert(!memcmp(dest+16,exact_media+PAGE_SIZE,PAGE_SIZE));
        assert(pageins==1&&blockmaps==2&&strategies==2&&device_reads==2&&!physmaps);
        u=(struct uio){.off=DISK_BYTES-DEV_BSIZE,.resid=2*DEV_BSIZE,.dst=dest+16};
        assert(!mockfs_read(&args)&&u.off==DISK_BYTES&&u.resid==DEV_BSIZE&&!memcmp(dest+16,exact_media+DISK_BYTES-DEV_BSIZE,DEV_BSIZE));
        unsigned int n=device_reads;assert(!mockfs_read(&args)&&u.resid==DEV_BSIZE&&device_reads==n);
        fail_data_io=true;u=(struct uio){.off=0,.resid=DEV_BSIZE,.dst=dest+16};
        assert(mockfs_read(&args)==EIO&&!u.off&&u.resid==DEV_BSIZE&&device_reads==n);fail_data_io=false;
        args.a_vp=dir;assert(mockfs_read(&args)==ENOTSUP&&!u.off&&u.resid==DEV_BSIZE&&device_reads==n);
        struct buf write={.vnode=file,.count=DEV_BSIZE,.resid=DEV_BSIZE,.data=dest};
        assert(mockfs_strategy(&(struct vnop_strategy_args){.a_bp=&write})==EROFS&&write.error==EROFS&&write.resid==DEV_BSIZE&&write.done==1&&!device_writes);
        assert(!memcmp(media,exact_media,DISK_BYTES));
        // Missing real bdev produces EIO, no fake backing or physical map.
        mnt.mnt_devvp=NULL;assert(mockfs_strategy(&(struct vnop_strategy_args){.a_bp=&write})==EIO);mnt.mnt_devvp=&blockdev;
    }
    assert(!mockfs_sync(&mnt,0,NULL));vnode_put(file);vnode_put(dev);vnode_put(sbin);vnode_put(dir);
    assert(!blockdev.iocount);
    fail_vflush=true;assert(mockfs_unmount(&mnt,MNT_FORCE,NULL)==EBUSY&&mnt.mnt_data&&!freed);fail_vflush=false;
    assert(!mockfs_unmount(&mnt,MNT_FORCE,NULL)&&!mnt.mnt_data&&allocated==freed&&lock_init_count==lock_destroy_count);
}
#if DEVELOPMENT && defined(__x86_64__)
static void expect_gate_failure(int expected,bool read_expected,bool buffer_expected){
    assert(mockfs_mountroot(&mnt,&blockdev,NULL)==expected);
    assert(!mnt.mnt_data&&!allocated&&!freed&&!lock_init_count&&!ioctls&&!creations);
    assert(proof_reads==(read_expected?1u:0u)&&proof_release==(buffer_expected?1u:0u)&&proof_invalidate==proof_release);
}
#define DENIED(change) do{reset();linux64_mockfs_smoke_init();change;expect_gate_failure(ENODEV,false,false);}while(0)
#define NOROOT(change) do{reset();change;linux64_mockfs_smoke_init();assert(!linux64_mockfs_smoke_enabled);expect_gate_failure(ENODEV,false,false);}while(0)
#define BADHEADER(change) do{reset();linux64_mockfs_smoke_init();change;expect_gate_failure(ENOEXEC,true,true);}while(0)
#define BADREAD(change,err,hasbuf) do{reset();linux64_mockfs_smoke_init();change;expect_gate_failure(err,true,hasbuf);}while(0)
#endif
static void rollback_test(bool hosted){
    for(unsigned int scenario=0;scenario<6;scenario++){
        reset();linux64_hook=hosted;
#if DEVELOPMENT && defined(__x86_64__)
        if(hosted)linux64_mockfs_smoke_init();
#else
        assert(!hosted);
#endif
        int rc=ENOMEM;
        if(scenario==0)fail_mount_alloc=true;
        else if(scenario<=3)fail_create=scenario;
        else {fail_adopt=scenario-3;rc=EINVAL;}
        assert(mockfs_mountroot(&mnt,&blockdev,NULL)==rc);
        assert(!mnt.mnt_data&&allocated==freed&&lock_init_count==lock_destroy_count&&creations==0&&!gets&&!puts_count);
        assert(lock_init_count==(scenario?1u:0u));
        assert(allocated==(scenario==0?0u:(scenario<=3?scenario:4u)));
        assert(create_attempts==(scenario==0?0u:(scenario<=3?scenario:3u)));
        assert(adopt_attempts==(scenario<=3?0u:scenario-3));
        assert(alloc_size==(scenario==0?0u:sizeof(struct mockfs_mount)+(allocated-1)*sizeof(struct mockfs_fsnode)));
        assert(ioctls==(scenario<=3?0u:1u));
        for(unsigned int n=0;n<8;n++)assert(!live_allocations[n].p);
    }
}
static void fsnode_bad_inputs(void){
    reset();mockfs_fsnode_t a=NULL,b=NULL,c=NULL,d=NULL;
    assert(mockfs_fsnode_create(NULL,MOCKFS_ROOT,&a)==EINVAL&&!a&&!allocated);
    assert(mockfs_fsnode_create(&mnt,MOCKFS_ROOT,NULL)==EINVAL&&!allocated);
    assert(mockfs_fsnode_create(&mnt,99,&a)==EINVAL&&!a&&!allocated);
    assert(!mockfs_fsnode_create(&mnt,MOCKFS_ROOT,&a)&&!mockfs_fsnode_create(&mnt,MOCKFS_DEV,&b)&&!mockfs_fsnode_create(&mnt,MOCKFS_FILE,&c));
    struct mount foreign={0};assert(!mockfs_fsnode_create(&foreign,MOCKFS_DEV,&d));
    assert(alloc_size==4*sizeof(struct mockfs_fsnode)&&allocated==4&&sizeof(struct mockfs_fsnode)>sizeof(mockfs_fsnode_t));
    assert(mockfs_fsnode_adopt(NULL,b)==EINVAL&&mockfs_fsnode_adopt(a,NULL)==EINVAL&&mockfs_fsnode_adopt(a,a)==EINVAL&&!a->child_a);
    assert(mockfs_fsnode_adopt(a,d)==EINVAL&&!d->parent&&!a->child_a);
    assert(!mockfs_fsnode_adopt(a,b)&&b->parent==a&&a->child_a==b);
    assert(mockfs_fsnode_adopt(c,b)==EINVAL&&b->parent==a&&!c->child_a);
    assert(!mockfs_fsnode_adopt(a,c)&&a->child_b==c&&c->parent==a);
    assert(mockfs_fsnode_adopt(a,b)==EINVAL&&a->child_a==b); /* existing parent */
    // Unpublished rollback destroys genuine allocated nodes and orphans
    // both children with no fabricated mount publication required.
    assert(!mnt.mnt_data&&!mockfs_fsnode_destroy(b)&&!a->child_a);
    assert(!mockfs_fsnode_destroy(c)&&!a->child_b);
    assert(!mockfs_fsnode_destroy(a)&&!mockfs_fsnode_destroy(d)&&allocated==freed);
    assert(mockfs_fsnode_destroy(NULL)==EINVAL);
}
int main(int argc,char **argv){
    assert(argc==2);FILE *f=fopen(argv[1],"rb");assert(f&&fread(exact_media,1,sizeof(exact_media),f)==sizeof(exact_media)&&fgetc(f)==EOF&&!fclose(f));
#if DEVELOPMENT && defined(__x86_64__)
    reset();linux64_mockfs_smoke_init();assert(linux64_mockfs_smoke_enabled==1&&dt_lookups==1);
    // IOKit consumes the DT after the actual startup cache is established.
    dt_entry=dt_prop=false;dt_value=0;
    assert(!mockfs_mountroot(&mnt,&blockdev,NULL)&&dt_lookups==1&&proof_reads==1&&proof_release==1&&proof_invalidate==1);
    prove_tree(false);
    NOROOT(exec_arg=false);NOROOT(pattern_arg=true);NOROOT(dt_entry=false);NOROOT(dt_prop=false);NOROOT(dt_null=true);NOROOT(dt_size=3);NOROOT(dt_size=8);NOROOT(dt_value=0);NOROOT(dt_value=2);
    DENIED(exec_arg=false);DENIED(pattern_arg=true);DENIED(mnt.mnt_devvp=NULL);DENIED(mnt.mnt_flag=MNT_ROOTFS);DENIED(mnt.mnt_flag=MNT_RDONLY);
    DENIED(blockdev.v_type=VREG);DENIED(blockdev.v_specinfo=NULL);DENIED(blockinfo.si_devsize=0);DENIED(blockinfo.si_devsize=DISK_BYTES-1);
    DENIED(blockdev.v_rdev=makedev(7,1));DENIED(rootdev=(dev_t)-1;blockdev.v_rdev=rootdev);
    DENIED(rootdev=makedev(7,1);blockdev.v_rdev=rootdev;mdev[0].mdBDev=rootdev);DENIED(mdev[0].mdBDev=makedev(8,0));
    DENIED(mdev[0].mdFlags&=~mdInited);DENIED(mdev[0].mdFlags&=~mdRO);DENIED(mdev[0].mdFlags&=~mdHost);DENIED(mdev[0].mdFlags|=mdPhys);
    DENIED(mdev[0].mdFlags|=16);DENIED(mdev[0].mdBase=1);DENIED(mdev[0].mdSize=0);DENIED(mdev[0].mdSize=15);DENIED(mdev[0].mdSize=17);
    DENIED(mdev[0].mdSecsize=4096);DENIED(mdev[0].mdbdevb=NULL);DENIED(mdev[0].mdcdevb=NULL);
    reset();linux64_mockfs_smoke_init();assert(linux64_mockfs_smoke_validate(NULL,&blockdev)==ENODEV&&linux64_mockfs_smoke_validate(&mnt,NULL)==ENODEV&&!proof_reads&&!allocated);
    BADHEADER(media[0]^=1);BADHEADER(media[4]^=1);BADHEADER(media[8]^=1);BADHEADER(media[12]^=1);BADHEADER(media[16]^=1);BADHEADER(media[20]^=1);BADHEADER(media[24]^=4);BADHEADER(media[28]^=1);
    BADHEADER(for(unsigned int i=0;i<DISK_BYTES;i++)media[i]=(unsigned char)((i*37u+(i>>9)*11u+0x5a)&255u));
    BADREAD(proof_error=EIO,EIO,true);BADREAD(proof_error=ENXIO;proof_null=true,ENXIO,false);
    BADREAD(proof_null=true,EIO,false);BADREAD(proof_wrong_count=true,EIO,true);BADREAD(proof_short=true,EIO,true);BADREAD(proof_no_data=true,EIO,true);BADREAD(proof_bad_error=true,EIO,true);
#elif defined(__x86_64__)
    reset();assert(mockfs_mountroot(&mnt,&blockdev,NULL)==ENOTSUP&&!mnt.mnt_data&&!allocated&&!proof_reads&&!dt_lookups&&!ioctls);
#endif
    rollback_test(false);
#if DEVELOPMENT && defined(__x86_64__)
    rollback_test(true);
#endif
    fsnode_bad_inputs();
    // Native successful behavior remains upstream, including its deliberate
    // memory-backed optimization; no hosted verification or fake device.
    reset();linux64_hook=0;exec_arg=false;dt_entry=false;
    assert(!mockfs_mountroot(&mnt,&blockdev,NULL)&&!proof_reads&&!dt_lookups);prove_tree(false);
    reset();linux64_hook=0;memdev_info_supported=true;
    assert(!mockfs_mountroot(&mnt,&blockdev,NULL)&&!proof_reads&&!dt_lookups);prove_tree(true);
    puts("PASS: actual native MOCKFS three-vnode tree, lookup/attributes/read/pagein/block strategy/readonly policy+unmount; hosted mode/DT/device/header/I/O gate and witness; correct typed allocation, native/hosted rollback and DEVELOPMENT only");return 0;
}
'''
source = preamble + "\n" + fsnode_defs + "\n" + mount_defs + "\n" + fsnode_prototypes + "\n#define NB_MAX_MDEVICES 16\n" + memdefs + "\n" + mocks + "\n" + mem_gate + "\n" + gate + "\n" + witness + "\n" + fsnode_functions + "\n" + vfs_functions + "\n" + vn_functions + "\n" + cases
# Preserve both build modes. Native RELEASE is tested with actual hosted
# ENOTSUP and unmodified Apple native paths; debug-only functions omitted.
with tempfile.TemporaryDirectory(prefix="xnu-native-mockfs-") as temp:
    temp=Path(temp);c=temp/"fixture.c";b=temp/"fixture";media_file=temp/"original-macho.bin"
    c.write_text(source)
    media_file.write_bytes(runpy.run_path(str(root/"tests/make-smoke-exec.py"))["generate"]())
    for dev in (0,1):
        subprocess.run([os.environ.get("CC","cc"),"-std=gnu11",f"-DDEVELOPMENT={dev}","-O2","-Wall","-Wextra","-Werror",
            "-Wno-unused-function","-Wno-unused-variable","-Wno-unused-but-set-variable","-fsanitize=address,undefined",str(c),"-o",str(b)],check=True)
        subprocess.run([str(b),str(media_file)],check=True)
        symbols=subprocess.check_output([os.environ.get("NM","nm"),"-g",str(b)],text=True)
        assert ("linux64_smoke_mockfs_verified" in symbols)==bool(dev)
        assert ("mdev_smoke_exec_device" in symbols)==bool(dev)
