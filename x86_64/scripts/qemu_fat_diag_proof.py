#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only staged evidence for one original DEVELOPMENT FAT16 diagnostic.

This does not certify Apple's filesystem drivers, root trust, or user code.
A reviewed, exact linked-image profile is mandatory; this module accepts no
runtime profile selection. Each bounded GDB observation is guarded before
any dereference; the same declared checks are replayed independently after
QMP has stopped and destroyed the VM. Never continue on a failed stage.
"""
from dataclasses import dataclass
import hashlib
import re
import struct

from qemu_storage_transport import kernel_sections
from qemu_host_root_acceptance import PREFIX as HOST_PREFIX, ARENA, CALL, BAD

IMAGE_SHA = '469bf2cdffcb80ab0bd9e5153776e082b10b55a362c32186f1eda3085dc6e2c1'
IMAGE_BYTES = 16 * 1024 * 1024
FILENAME = b'SENTINEL.TXT\0'
MISSING = b'MISSING.TXT\0'
TEXT = b'XNULinux FAT16 fixture: read-only text sentinel.\n'
FSNAME = b'xnufatdiag\0'
FSTYPE = 24  # dedicated static native type after FT_BINDFS
MOUNT_REQUIRED = 0x501d  # RDONLY|NOEXEC|NOSUID|NODEV|LOCAL|ROOTFS
BOOT_LINE = '-v mmio_uart=0 rd=md0 linux64-smoke-fat-diag'
BEGIN = 'XNUSMOKE:REAL_FAT_DIAG_BEGIN'
FILE = 'lib/firmware/xnulinux-smoke-fat-diag.bin'
KERNEL = 'lib/firmware/xnulinux-hosted-fatdiag.kernel'
MARKER = 'xnulinux-smoke-fat-diag'
BASE, END, MAXPTR = 0xffffff8000000000, 0xffffff8100000000, 0xffffffffffffe000
GUARDS = ('_bsd_utaskbootstrap', '_return_to_user', '_ret_to_user')
TERMINAL = '_xnufatdiag_probe_complete'
PROBE = '_xnufatdiag_probe_root'
WITNESS = '_linux64_smoke_fat_diag_'
WITNESSES = {'verified': 4, 'mount': 8, 'rootvnode': 8, 'devvp': 8, 'filevnode': 8,
             'mount_flags': 4, 'rootdev': 4, 'fstype': 4, 'file_vtype': 4, 'root_vtype': 4,
             'file_mode': 4, 'filesize': 8, 'bytes': 4, 'read_resid': 4, 'eof_resid': 4,
             'missing_errno': 4, 'close_errno': 4, 'block_size': 4, 'block_count': 8, 'writable': 4}
# Exact profile offsets must be independently derived from the exact native
# object's compiler layout and cross-checked against linked native getters.
OFFSETS = frozenset('''mount_next mount_vtable mount_op mount_flags mount_covered mount_devvp mount_data mount_fsname
 vfc_name vfc_type vfc_refcount vfc_ops vfc_mountroot vfc_vfsflags vfsops_root
 vnode_mount vnode_data vnode_op vnode_type vnode_flag vnode_id vnode_parent vnode_spec vnode_writecount vnode_iocount vnode_usecount
 spec_rdev spec_flags
 ni_dirp ni_segflg ni_op ni_rootdir ni_dvp ni_vp ni_flag ni_cn_op ni_cn_flags ni_cn_ctx ni_cn_ndp
 context_cred dm_mount dm_name dm_meta_name dm_meta_attr dm_meta_cluster dm_meta_size dm_meta_spc dm_meta_data_lba dm_meta_sectors dm_meta_clusters node_dm node_isroot node_vp node_vid cpu_self cpu_thread cpu_number cpu_stack cpu_stack_top thread_stack thread_ro thread_map thread_ro_thread thread_ro_task pmap_cr3 cpu_kernel_cr3'''.split())
GLOBALS = frozenset((' _rootdevice _rootdev _rootvp _rootvnode _initproc _mountlist _vfs_context0 _kernproc'
                      ' _kernel_task _kernel_map _kernel_pmap _kernel_stack_size _scdatas _cpu_data_ptr _cpu_data_master'
                      ' _amfi _linux64_task_root_fixture_enabled _hosted_ram_base _hosted_ram_end'
                      ' _hosted_kc_base _hosted_boot_start _hosted_boot_limit').split())
CALLS = {'MOUNT': ('_vfs_mountroot', '_bsd_init'), 'ROOT': ('_VFS_ROOT', '_bsd_init'),
         'OPEN': ('_vn_open_auth', PROBE), 'READ': ('_vn_rdwr', PROBE), 'EOF': ('_vn_rdwr', PROBE),
         'MISSING': ('_namei', PROBE), 'CLOSE': ('_vn_close', PROBE)}
PHASES = tuple(x for k in CALLS for x in (k + '_IN', k + '_OUT')) + ('TERMINAL',)
FAILED = 'XNUSTAGE:EXPECTATION_FAILED'
REACHED = 'XNUSTAGE:BREAKPOINT_REACHED'


def need(ok, why):
    if not ok:
        raise RuntimeError(why)


def reference_bytes(data):
    """Independent exact image binding + BPB/dir-derived payload location."""
    need(type(data) is bytes and len(data) == IMAGE_BYTES and hashlib.sha256(data).hexdigest() == IMAGE_SHA,
         'unexpected FAT diagnostic payload')
    sector, spc, reserved, fats, entries, total, _, fat_size = struct.unpack_from('<HBHBHHBH', data, 11)
    need((sector, spc, reserved, fats, entries, total, fat_size) == (512, 2, 1, 2, 512, 32768, 64), 'FAT geometry mismatch')
    root = reserved + fats * fat_size
    first_data = root + (entries * 32 + sector - 1) // sector
    entry = data[root * sector + 32:root * sector + 64]
    cluster, size = struct.unpack_from('<HI', entry, 26)
    need(entry[:11] == b'SENTINELTXT' and entry[11] == 0x21 and cluster == 2 and size == len(TEXT), 'FAT directory mismatch')
    start = (first_data + (cluster - 2) * spc) * sector
    result = data[start:start + size]
    need(result == TEXT, 'FAT reference bytes differ')
    return result


def digest(x):
    return isinstance(x, str) and re.fullmatch(r'[0-9a-f]{64}', x) and x != '0' * 64


def text_symbols(p):
    return set(GUARDS) | {TERMINAL, PROBE, p['mount_callback'], p['root_callback']} | {n for c in CALLS.values() for n in c}


def data_symbols(p):
    return set(GLOBALS) | {p['vfsops_symbol'], p['vnodeops_symbol'], WITNESS + 'content'} | {WITNESS + n for n in WITNESSES}


def validate_profile(p):
    need(type(p) is dict, 'no reviewed exact FAT diagnostic artifact profile; build/review required before runtime')
    keys = {'kernel_sha', 'kernel_size', 'linux_sha', 'modules', 'symbols', 'returns', 'offsets', 'caller_ranges',
            'mount_callback', 'root_callback', 'vfsops_symbol', 'vnodeops_symbol', 'host_io', 'source_pins'}
    need(set(p) == keys, 'exact FAT diagnostic profile fields mismatch')
    need(digest(p['kernel_sha']) and digest(p['linux_sha']) and type(p['kernel_size']) is int and 0 < p['kernel_size'] <= 128 << 20,
         'invalid artifact pin')
    need(type(p['modules']) in (tuple, list) and len(p['modules']) == 2 and all(digest(x) for x in p['modules']), 'invalid module pins')
    syms = p['symbols']; off = p['offsets']; ret = p['returns']; ranges = p['caller_ranges']
    required = text_symbols(p) | data_symbols(p)
    need(set(syms) == required and all(re.fullmatch(r'_[A-Za-z0-9_.$]+', n) and type(v) is int and BASE <= v < END for n, v in syms.items()), 'invalid pinned symbol set')
    need(len(set(syms.values())) == len(syms), 'pinned symbol addresses overlap')
    need(set(off) == OFFSETS and all(type(i) is int and 0 <= i <= 8192 for i in off.values()), 'native object layout not independently pinned')
    need(set(ret) == set(CALLS) and set(ranges) == {'_bsd_init', PROBE}, 'exact callsites/ranges missing')
    for phase, (_, caller) in CALLS.items():
        start, end = ranges[caller]
        need(start == syms[caller] and start < ret[phase] - 5 < ret[phase] < end <= END and end - start <= 65536, 'return address outside audited caller')
    need(len(set(ret.values())) == len(ret) and not set(ret.values()) & set(syms.values()), 'return targets collide')
    need(type(p['source_pins']) is dict and p['source_pins'] and all(isinstance(n, str) and re.fullmatch(r'[A-Za-z0-9_./-]+', n) and not n.startswith('/') and '..' not in n.split('/') and digest(v) for n,v in p['source_pins'].items()), 'source identity pins required')
    need({'x86_64/scripts/qemu-smoke.sh','x86_64/tests/qemu-smoke-init.c','x86_64/tests/make-fat-transport.py','x86_64/patches/0043-linux64-x86-xnufatdiag.patch','x86_64/tests/fat16-readonly-parser.c','x86_64/tests/fat16-readonly-parser.h','x86_64/scripts/qemu-stage-break.py','x86_64/scripts/qemu-fat-diag.py','x86_64/scripts/qemu_fat_diag_proof.py'}.issubset(p['source_pins']), 'exact native, runner and controller source pins required')
    io = p['host_io']
    need(type(io) in (tuple, list) and 1 <= len(io) <= 1024 and all(type(x) in (tuple,list) and len(x)==3 and all(type(y) is int for y in x) for x in io), 'exact bounded host I/O sequence required')
    need(tuple(io[0]) == (995,8,0) and all((c==995 and (a,b)==(8,0)) or (c==994 and 0<=a<IMAGE_BYTES and 0<b<=128*1024 and not ((a|b)&511) and a+b<=IMAGE_BYTES) for c,a,b in io), 'unsafe storage operation in pin')
    # The source parser's metadata and payload reads must be covered by actual transport.
    need(all(any(c==994 and a<=lba*512 and (lba+1)*512<=a+b for c,a,b in io) for lba in (0,1,65,129,161)), 'missing actual FAT metadata or data read')
    return p


def verify_kernel(path, p, resolve, symbols):
    validate_profile(p)
    with path.open('rb') as f:
        actual = f.read(p['kernel_size'] + 1)
    need(len(actual) == p['kernel_size'] and hashlib.sha256(actual).hexdigest() == p['kernel_sha'], 'exact linked FAT diagnostic image changed')
    for n, a in p['symbols'].items():
        need(resolve(symbols, n, n in text_symbols(p)) == a, 'linked symbol mismatch '+n)
    with path.open('rb') as f:
        sections = kernel_sections(f)
    def section(a, width):
        hits = [s for s in sections if s[2] <= a and a + width <= s[2] + s[3]]
        need(len(hits) == 1, 'linked range outside an exact Mach-O section')
        return hits[0]
    for a in [p['symbols'][n] for n in text_symbols(p)] + list(p['returns'].values()):
        s = section(a, 1); need((s[0],s[1],s[4],s[5]) == (b'__TEXT',b'__text',5,5), 'non-executable or writable target')
    for n in data_symbols(p):
        w = 56 if n == WITNESS+'content' else WITNESSES.get(n[len(WITNESS):],1) if n.startswith(WITNESS) else 1
        a = p['symbols'][n]; s = section(a,w)
        need(s[5]&1 and not (s[4]&4 or s[5]&4), 'data observed in executable segment')
        if n.startswith(WITNESS):need(s[0]==b'__DATA' and s[1] in (b'__data',b'__common',b'__bss') and s[4]==s[5]==3 and a % min(8,w)==0, 'non-native witness section/alignment')
    spans=sorted((p['symbols'][WITNESS+n],w) for n,w in {**WITNESSES,'content':56}.items())
    need(all(a+w<=b for (a,w),(b,_) in zip(spans,spans[1:])), 'overlapping witness globals')
    h=struct.unpack_from('<8I',actual); i=32; segs=[]
    for _ in range(h[4]):
        cmd,n=struct.unpack_from('<II',actual,i)
        if cmd==0x19:
            x=struct.unpack_from('<II16sQQQQIIII',actual,i);segs.append((x[3],x[5],x[6]))
        i+=n
    for k,(callee,_) in CALLS.items():
        va=p['returns'][k]-5; matches=[fo+va-ba for ba,fo,fs in segs if ba<=va and va+5<=ba+fs]
        need(len(matches)==1 and matches[0]+5<=len(actual),'return instruction not file backed')
        off=matches[0];need(actual[off]==0xe8 and va+5+struct.unpack_from('<i',actual,off+1)[0]==p['symbols'][callee], 'return not linked direct native call '+k)
    return True


# Small declarative observation expressions; GDB and offline validation share
# only this fixed schema, never an evaluator or expression from a caller.
@dataclass(frozen=True)
class E:
    op: str
    args: tuple
    def gdb(self):
        if self.op=='v': return '$fd_'+self.args[0]
        if self.op=='c': return hex(self.args[0])
        a,b=self.args
        return '('+a.gdb()+' '+self.op+' '+b.gdb()+')'
    def eval(self, values):
        if self.op=='v':return values[self.args[0]]
        if self.op=='c':return self.args[0]
        a,b=(x.eval(values) for x in self.args)
        return {'+':lambda:a+b,'-':lambda:a-b,'&':lambda:a&b,'==':lambda:a==b,'!=':lambda:a!=b,'<=':lambda:a<=b,'<':lambda:a<b,'&&':lambda:bool(a and b)}[self.op]()
    def __add__(self,b):return E('+',(self,expr(b)))
    def __sub__(self,b):return E('-',(self,expr(b)))
    def __and__(self,b):return E('&',(self,expr(b)))
    def eq(self,b):return E('==',(self,expr(b)))
    def ne(self,b):return E('!=',(self,expr(b)))
    def le(self,b):return E('<=',(self,expr(b)))
    def lt(self,b):return E('<',(self,expr(b)))


def expr(a):return a if isinstance(a,E) else E('c',(a,))
def V(n):return E('v',(n,))


class Plan:
    def __init__(self):self.stages={};self.widths={}
    def stage(self,n,target):
        self.phase=n;self.stages[n]=(target,[])
    def append(self,op):self.stages[self.phase][1].append(op)
    def check(self,*conditions):
        for c in conditions:self.append(('check',c))
    def pointer(self,a,align=8,span=1):
        self.check(expr(BASE).le(a),expr(a).le(MAXPTR-span),(expr(a)&(align-1)).eq(0))
    def field(self,n,w,source,kind):
        key=self.phase+'_'+n;need(key not in self.widths and w in (1,2,4,8),'duplicate/bad phase observation')
        self.widths[key]=w;self.append(('read',key,w,kind,source));return V(key)
    def reg(self,n,reg,w=8):return self.field(n,w,reg,'reg')
    def mem(self,n,a,w=8,dynamic=False):
        if dynamic:self.pointer(a,1,w)
        return self.field(n,w,expr(a),'mem')
    def bytes(self,n,a,want,dynamic=False):
        for i,b in enumerate(want):self.check(self.mem(n+'_'+str(i),expr(a)+i,1,dynamic).eq(b))
    def compare_bytes(self,n,a,want,dynamic=False):
        # Bounded disjoint 8/4/2/1 byte words; compare every original byte.
        pos=0
        for w in (8,4,2,1):
            while pos+w<=len(want):
                self.check(self.mem(n+'_'+str(pos),expr(a)+pos,w,dynamic).eq(int.from_bytes(want[pos:pos+w],'little')));pos+=w


def build_plan(p, reference=TEXT):
    validate_profile(p);need(reference==TEXT,'wrong pinned FAT reference text')
    s=p['symbols'];o=p['offsets'];pl=Plan();r=lambda phase,name:V(phase+'_'+name)
    def obj(n,b,off,w=8):return pl.mem(n,expr(b)+o[off],w,True)
    def glob(n,key,w=8):return pl.mem(n,s[key],w)
    def phase(k,entry):
        name=k+('_IN' if entry else '_OUT');target=s[CALLS[k][0]] if entry else p['returns'][k]
        pl.stage(name,target);base_stage(target)
        rsp=pl.reg('RSP','rsp');pl.pointer(rsp)
        if k!='MOUNT' or not entry:
            pl.check(r('MOUNT_IN','STACK').le(rsp),rsp.le(r('MOUNT_IN','STACK_TOP')-8),obj('ACTIVE_THREAD',s['_scdatas'],'cpu_thread').eq(r('MOUNT_IN','THREAD')))
        if entry:
            ra=pl.mem('RA',rsp,8,True);pl.check(ra.eq(p['returns'][k]))
        else:
            pl.check(rsp.eq(r(k+'_IN','RSP')+8))
            pl.check(pl.reg('RET','rax',4).eq(2 if k=='MISSING' else 0))
    def base_stage(target):
        pl.check(pl.reg('RIP','rip').eq(target),pl.reg('CS','cs',4).eq(8),(pl.reg('FLAGS','eflags',4)&0x200).eq(0),glob('INITPROC','_initproc').eq(0))
    def kernel_thread(prefix=''):
        cpu=glob(prefix+'CPU','_cpu_data_ptr');pl.check(cpu.eq(s['_scdatas']),glob(prefix+'CPU_MASTER','_cpu_data_master').eq(cpu))
        pl.check(obj(prefix+'CPU_SELF',cpu,'cpu_self').eq(cpu), obj(prefix+'CPU_NO',cpu,'cpu_number',4).eq(0))
        t=obj(prefix+'THREAD',cpu,'cpu_thread');pl.pointer(t);ro=obj(prefix+'RO',t,'thread_ro');pl.pointer(ro)
        kt=glob(prefix+'KERNEL_TASK','_kernel_task');km=glob(prefix+'KERNEL_MAP','_kernel_map');pl.pointer(kt);pl.pointer(km)
        pl.check(obj(prefix+'RO_THREAD',ro,'thread_ro_thread').eq(t),obj(prefix+'RO_TASK',ro,'thread_ro_task').eq(kt),obj(prefix+'THREAD_MAP',t,'thread_map').eq(km))
        stack=obj(prefix+'STACK',cpu,'cpu_stack');top=obj(prefix+'STACK_TOP',cpu,'cpu_stack_top');sz=glob(prefix+'KSTACK_SIZE','_kernel_stack_size');pl.pointer(stack);pl.pointer(top)
        pl.check(obj(prefix+'THREAD_STACK',t,'thread_stack').eq(stack),stack.lt(top),top.le(stack+sz),expr(0).lt(sz),sz.le(65536),(sz&4095).eq(0))
        return cpu,t
    def stackarg(a,span=1,align=1):
        pl.pointer(a,align,span);pl.check(r('MOUNT_IN','STACK').le(a),expr(a).le(r('MOUNT_IN','STACK_TOP')-span))
    def mount_fields(m, pre):
        pl.pointer(m);d=obj('DEV',m,'mount_devvp');vt=obj('VTABLE',m,'mount_vtable');op=obj('OPS',m,'mount_op');flags=obj('MFLAGS',m,'mount_flags',4)
        pl.check(op.eq(s[p['vfsops_symbol']]),(flags&MOUNT_REQUIRED).eq(MOUNT_REQUIRED),obj('NEXT',m,'mount_next').eq(0),obj('COVERED',m,'mount_covered').eq(0),pl.mem('MOUNTLIST_LAST',s['_mountlist']+8).eq(m+o['mount_next']))
        data=obj('MOUNT_DATA',m,'mount_data');pl.pointer(data);pl.pointer(vt);pl.pointer(d)
        pl.check(obj('VFC_OPS',vt,'vfc_ops').eq(op),obj('VFC_MOUNTROOT',vt,'vfc_mountroot').eq(s[p['mount_callback']]),obj('VFC_TYPE',vt,'vfc_type',4).eq(FSTYPE),obj('VFC_REFS',vt,'vfc_refcount',4).eq(1))
        pl.check((obj('VFC_VFSFLAGS',vt,'vfc_vfsflags',4)&0x1000).eq(0),obj('VFS_ROOT_OP',op,'vfsops_root').eq(s[p['root_callback']]))
        pl.compare_bytes('VFC_NAME',vt+o['vfc_name'],FSNAME,True);pl.compare_bytes('MNT_NAME',m+o['mount_fsname'],FSNAME,True)
        pl.check(glob('ROOTVP','_rootvp').eq(d),obj('DEV_TYPE',d,'vnode_type',1).eq(3))
        sp=obj('SPEC',d,'vnode_spec');pl.pointer(sp);pl.check(obj('RDEV',sp,'spec_rdev',4).eq(r('MOUNT_IN','ROOTDEV')),(obj('SPEC_FLAGS',sp,'spec_flags')&1).eq(1))
        pl.check(obj('DM_MOUNT',data,'dm_mount').eq(m))
        pl.compare_bytes('DM_NAME',data+o['dm_name'],FILENAME,True);pl.compare_bytes('DM_SHORT_NAME',data+o['dm_meta_name'],b'SENTINELTXT',True)
        for n,k,w,e in [('ATTR','dm_meta_attr',1,0x21),('CLUSTER','dm_meta_cluster',2,2),('SIZE','dm_meta_size',4,49),('SPC','dm_meta_spc',4,2),('DATA_LBA','dm_meta_data_lba',4,161),('SECTORS','dm_meta_sectors',4,32768),('CLUSTERS','dm_meta_clusters',4,16303)]:pl.check(obj('DM_'+n,data,k,w).eq(e))
        if not pre:pl.check(d.eq(r('MOUNT_OUT','DEV')),vt.eq(r('MOUNT_OUT','VTABLE')),data.eq(r('MOUNT_OUT','MOUNT_DATA')))
        return d,flags
    def vnode(prefix, v, typ, mount, *, root=None):
        pl.pointer(v);pl.check(obj(prefix+'TYPE',v,'vnode_type',1).eq(typ),obj(prefix+'MOUNT',v,'vnode_mount').eq(mount))
        vid=obj(prefix+'ID',v,'vnode_id',4);data=obj(prefix+'DATA',v,'vnode_data');pl.pointer(data)
        pl.check(obj(prefix+'NODE_DM',data,'node_dm').eq(r('MOUNT_OUT','MOUNT_DATA')),obj(prefix+'NODE_ROOT',data,'node_isroot',1).eq(1 if root is None else 0),obj(prefix+'NODE_VP',data,'node_vp').eq(v),obj(prefix+'NODE_VID',data,'node_vid',4).eq(vid))
        ops=obj(prefix+'OPS',v,'vnode_op');pl.check(ops.eq(glob(prefix+'EXPECTED_OPS',p['vnodeops_symbol'])))
        pl.pointer(ops);flags=obj(prefix+'FLAG',v,'vnode_flag',4)
        pl.check((flags&1).eq(1 if root is None else 0),obj(prefix+'WRITECOUNT',v,'vnode_writecount',4).eq(0))
        if root is not None:pl.check(obj(prefix+'PARENT',v,'vnode_parent').eq(root),v.ne(root))
        return vid,data
    phase('MOUNT',True);kernel_thread();stackarg(r('MOUNT_IN','RSP'),8,8);glob('AMFI','_amfi');dev=glob('ROOTDEV','_rootdev',4)
    pl.check((dev&0xffffff).eq(0),expr(0).lt(dev),dev.lt(0xff000000),glob('ROOTVP','_rootvp').eq(0),glob('ROOTVNODE','_rootvnode').eq(0))
    pl.compare_bytes('ROOTNAME',s['_rootdevice'],b'md0\0')
    phase('MOUNT',False);mnt=glob('MOUNT','_mountlist');mount_fields(mnt,True);pl.check(glob('ROOTVNODE','_rootvnode').eq(0))
    phase('ROOT',True);pl.check(pl.reg('MOUNT','rdi').eq(mnt),pl.reg('CTX','rdx').eq(s['_vfs_context0']))
    out=pl.reg('OUTPTR','rsi');stackarg(out,8,8);pl.check(pl.mem('OUT_INITIAL',out,8,True).eq(0))
    phase('ROOT',False);root=pl.mem('ROOT',out,8,True);vnode('V_',root,2,mnt);pl.check(glob('ROOTVNODE','_rootvnode').eq(0))
    def nd_fields(nd,path,op):
        stackarg(nd,max(o[k]+8 for k in ('ni_dirp','ni_segflg','ni_op','ni_rootdir','ni_dvp','ni_vp','ni_flag','ni_cn_op','ni_cn_flags','ni_cn_ctx','ni_cn_ndp')),8);pl.check(obj('ND_ROOT',nd,'ni_rootdir').eq(root),obj('ND_DVP',nd,'ni_dvp').eq(root),obj('ND_FLAGS',nd,'ni_flag',4).eq(0x2000),obj('ND_SEG',nd,'ni_segflg',4).eq(2),obj('ND_OP',nd,'ni_op',4).eq(op),obj('CN_OP',nd,'ni_cn_op',4).eq(0),obj('CN_FLAGS',nd,'ni_cn_flags',4).eq(0x400100),obj('CN_CTX',nd,'ni_cn_ctx').eq(s['_vfs_context0']),obj('CN_ND',nd,'ni_cn_ndp').eq(nd))
        ptr=obj('PATHPTR',nd,'ni_dirp');pl.pointer(ptr,1,len(path));pl.compare_bytes('PATH',ptr,path,True)
    phase('OPEN',True);pl.check(glob('ROOTVNODE','_rootvnode').eq(root));nd=pl.reg('ND','rdi');nd_fields(nd,FILENAME,4)
    fmode=pl.reg('FMODEPTR','rsi');stackarg(fmode,4,4);pl.check(pl.mem('FMODE',fmode,4,True).eq(0x20000001),pl.reg('AUTHVP','rcx').eq(0));stackarg(pl.reg('ATTR','rdx'),8,8)
    phase('OPEN',False);file=pl.mem('FILE',nd+o['ni_vp'],8,True);vid,fdata=vnode('V_',file,1,mnt,root=root);pl.check(fdata.ne(r('ROOT_OUT','V_DATA')))
    pl.check(obj('IOCOUNT',file,'vnode_iocount',4).ne(0),pl.mem('FMODE',fmode,4,True).eq(0x20000001))
    def read_phase(k,len_,offset,payload):
        phase(k,True)
        pl.check(pl.reg('RW','rdi',4).eq(0),pl.reg('FILE','rsi').eq(file),pl.reg('LEN','rcx',4).eq(len_),pl.reg('OFFSET','r8').eq(offset),pl.reg('SEG','r9',4).eq(2))
        b=pl.reg('BUF','rdx');stackarg(b,len_);pl.compare_bytes('BEFORE',b,bytes([0xa5])*len_,True)
        rsp=r(k+'_IN','RSP');pl.check(pl.mem('IOFLAGS',rsp+8,4,True).eq(0),pl.mem('CRED',rsp+16,8,True).eq(pl.mem('EXPECTED_CRED',s['_vfs_context0']+o['context_cred'])))
        pl.pointer(r(k+'_IN','EXPECTED_CRED'));pl.check(pl.mem('PROC',rsp+32,8,True).eq(glob('KERNPROC','_kernproc')));pl.pointer(r(k+'_IN','KERNPROC'))
        resid=pl.mem('RESIDPTR',rsp+24,8,True);stackarg(resid,4,4)
        phase(k,False);pl.check(pl.mem('RESID',resid,4,True).eq(0 if k=='READ' else 1));pl.compare_bytes('AFTER',b,payload,True)
    read_phase('READ',49,0,reference);read_phase('EOF',1,49,b'\xa5')
    phase('MISSING',True);md=pl.reg('ND','rdi');nd_fields(md,MISSING,0)
    phase('MISSING',False);pl.check(obj('NO_FILE',md,'ni_vp').eq(0))
    phase('CLOSE',True);pl.check(pl.reg('FILE','rdi').eq(file),pl.reg('FMODE','rsi',4).eq(0x20000001),pl.reg('CTX','rdx').eq(s['_vfs_context0']))
    use=obj('USECOUNT',file,'vnode_usecount',4);pl.check(expr(0).lt(use),obj('IOCOUNT',file,'vnode_iocount',4).ne(0),obj('WRITECOUNT',file,'vnode_writecount',4).eq(0))
    phase('CLOSE',False);pl.check(obj('USECOUNT',file,'vnode_usecount',4).eq(use-1),obj('IOCOUNT',file,'vnode_iocount',4).ne(0),obj('WRITECOUNT',file,'vnode_writecount',4).eq(0))
    pl.stage('TERMINAL',s[TERMINAL]);base_stage(s[TERMINAL]);cpu,t=kernel_thread();pl.check(t.eq(r('MOUNT_IN','THREAD')))
    stackarg(pl.reg('RSP','rsp'),8,8);pl.reg('RBP','rbp');pl.check(r('TERMINAL','STACK').eq(r('MOUNT_IN','STACK')),r('TERMINAL','STACK_TOP').eq(r('MOUNT_IN','STACK_TOP')));pl.check(glob('ROOTVNODE','_rootvnode').eq(root),glob('MOUNT','_mountlist').eq(mnt),glob('ROOTDEV','_rootdev',4).eq(dev),glob('TASK_ROOT','_linux64_task_root_fixture_enabled',4).eq(0),glob('AMFI','_amfi').eq(r('MOUNT_IN','AMFI')))
    d,flags=mount_fields(mnt,False);rv,rd=vnode('R_',root,2,mnt);fv,fd=vnode('F_',file,1,mnt,root=root)
    pl.check(rv.eq(r('ROOT_OUT','V_ID')),rd.eq(r('ROOT_OUT','V_DATA')),fv.eq(vid),fd.eq(fdata),obj('FILE_IOCOUNT',file,'vnode_iocount',4).ne(0))
    expected={'verified':1,'mount':mnt,'rootvnode':root,'devvp':d,'filevnode':file,'mount_flags':flags,'rootdev':dev,'fstype':FSTYPE,'file_vtype':1,'root_vtype':2,'file_mode':0o444,'filesize':49,'bytes':49,'read_resid':0,'eof_resid':1,'missing_errno':2,'close_errno':0,'block_size':512,'block_count':32768,'writable':0}
    for n,w in WITNESSES.items():pl.check(glob('W_'+n,WITNESS+n,w).eq(expected[n]))
    pl.compare_bytes('W_CONTENT',s[WITNESS+'content'],reference.ljust(56,b'\0'))
    kp=glob('KPMAP','_kernel_pmap');pl.pointer(kp);cr3=obj('CR3',kp,'pmap_cr3');pl.check(obj('CPU_CR3',cpu,'cpu_kernel_cr3').eq(cr3),(cr3&4095).eq(0))
    base=glob('ARENA_BASE','_hosted_ram_base');end=glob('ARENA_END','_hosted_ram_end');kc=glob('KC_BASE','_hosted_kc_base');boot=glob('BOOT_START','_hosted_boot_start');limit=glob('BOOT_LIMIT','_hosted_boot_limit')
    pl.check(expr(0).lt(base),base.lt(kc),kc.lt(boot),boot.le(cr3),cr3.le(limit-4096),limit.lt(end),end.le(768<<20),(limit-boot).eq(8<<20))
    need(tuple(pl.stages)==PHASES and sum(pl.widths.values())<=4096,'native FAT observation bound exceeded')
    return pl


TYPES={1:'unsigned char',2:'unsigned short',4:'unsigned int',8:'unsigned long long'}
def gdb_commands(p,sock,reference=TEXT):
    need(re.fullmatch(r'/tmp/[A-Za-z0-9_/.-]+',str(sock)), 'invalid private GDB Unix socket')
    plan=build_plan(p,reference); lines=['set pagination off','set confirm off','set width 0','set architecture i386:x86-64','set remotetimeout 10',f'target remote {sock}','set $fd_ok=1']
    active=1
    for i,(phase,(target,ops)) in enumerate(plan.stages.items()):
        lines+=['if $fd_ok',f'  hbreak *0x{target:x}']
        if i==0:lines += [f'  hbreak *0x{p["symbols"][g]:x}' for g in GUARDS]
        lines+=['  continue',f'  if $rip != 0x{target:x}','    set $fd_ok=0','  end']
        for op in ops:
            if op[0]=='check':lines += ['  if $fd_ok',f'    if !({op[1].gdb()})','      set $fd_ok=0','    end','  end']
            else:
                _,key,w,kind,value=op;ctype=TYPES[w];source='$'+value if kind=='reg' else f'*({ctype}*)({value.gdb()})';fmt='%016llx' if w==8 else f'%0{w*2}x'
                lines += ['  if $fd_ok',f'    set $fd_{key}=({ctype})({source})',f'    printf "XNUSTAGE:FAT_{key} 0x{fmt}\\n", $fd_{key}','  end']
        lines+=['  if $fd_ok',f'    echo \\nXNUSTAGE:FAT_STAGE_OK {phase}\\n']
        if i!=len(plan.stages)-1:lines.append(f'    delete {active}')
        lines += ['  end','end']; active=5 if i==0 else active+1
    lines += ['if $fd_ok',r'  echo \nXNUSTAGE:BREAKPOINT_REACHED\n','else',r'  echo \nXNUSTAGE:EXPECTATION_FAILED\n','end']
    return '\n'.join(lines)+'\n'


def prove_native(p,debugger,qmp,observer,reference=TEXT):
    plan=build_plan(p,reference)
    marks=[l.strip() for l in debugger.splitlines() if l.strip().startswith('XNUSTAGE:FAT_STAGE_OK ') or l.strip() in (REACHED,FAILED,'XNUSTAGE:WRONG_RIP')]
    need(marks==[f'XNUSTAGE:FAT_STAGE_OK {ph}' for ph in PHASES]+[REACHED],'missing/duplicate/out-of-order FAT hardware stop or failed guard')
    # All observations are exact width and uniquely named. Unknown labels
    # cannot be substituted for an expected native field.
    values={n:observer(debugger,'XNUSTAGE:FAT_'+n,w*2) for n,w in plan.widths.items()}
    for phase,(_,ops) in plan.stages.items():
        for op in ops:
            if op[0]=='check':need(op[1].eval(values),'native FAT phase check failed: '+phase+' '+op[1].gdb())
    cpus=re.findall(r'^CPU#([0-9]+)\s*$',qmp,re.M);rip=re.findall(r'^RIP=([0-9a-fA-F]{16}) RFL=([0-9a-fA-F]{8}) .*?\bCPL=([0-9]+)\b',qmp,re.M)
    cs=re.findall(r'^CS =([0-9a-fA-F]{4}) ',qmp,re.M);ss=re.findall(r'^SS =([0-9a-fA-F]{4}) ',qmp,re.M)
    gs=re.findall(r'^GS =([0-9a-fA-F]{4}) ([0-9a-fA-F]{16}) ',qmp,re.M)
    need(cpus==['0'] and len(rip)==1 and int(rip[0][0],16)==p['symbols'][TERMINAL] and not int(rip[0][1],16)&0x200 and rip[0][2]=='0' and cs==['0008'] and ss==['0010'] and gs==[('0000',f'{values["TERMINAL_CPU"]:016x}')], 'QMP terminal CPL0/BSP/selector/IF mismatch')
    for n in ('CR3','RSP','RBP'):
        obs=re.findall(r'\b'+n+r'=([0-9a-fA-F]{16})(?:\s|$)',qmp)
        need(len(obs)==1 and (int(obs[0],16)&~0xfff if n=='CR3' else int(obs[0],16))==values['TERMINAL_'+n], 'QMP actual '+n+' mismatch')
    return {'native_vfs_mount':True,'native_root':True,'authorized_kernel_lookup_read':True,'read_bytes':49,'eof_residual':1,'missing_errno':2,'closed':True,'fixture_sha256':IMAGE_SHA,'kernel_sha256':p['kernel_sha'],'kernel_root':hex(values['TERMINAL_CR3']),'hardware_cpl':0,'hardware_if':0,'before_pid1':True,'user_executed':False,'root_trust_proven':False,'observed_bytes':sum(plan.widths.values()),'observations':values}


def prove_host(p,serial,native,disk_upcall,failures):
    lines=serial.splitlines();need(sum(l==BEGIN for l in lines)==1,'missing/duplicate FAT diagnostic boot marker')
    need(not any(failures.search(l) or BAD.search(l) or re.search(r'\bdropped=[1-9][0-9]*\s*$',l) or re.search(r'(?i)load_init_program:|Process 1 exec of|first user entry at|\bupcall(?:#[0-9]+|:) call=(846|847|9100)(?:\s|$)|task root registry pinned|PMAP_(?:REGISTER|UNREGISTER)',l) or (l.startswith('XNUSMOKE:REAL_') and l.endswith('_BEGIN') and l not in (BEGIN,'XNUSMOKE:REAL_BEGIN')) for l in lines),'failure/user/foreign-mode/registry trace')
    disks=[];calls=[];arenas=[];start=lines.index(BEGIN)
    for i,l in enumerate(lines):
        m=re.match(HOST_PREFIX,l)
        if not m:continue
        body=l[m.end():]
        if 'xnu86: owned arena' in body:
            a=ARENA.fullmatch(body);need(a,'malformed synchronous arena record');arenas.append((i,a.groups()))
        if re.search(r'\bupcall: call=(210|844)(?:\s|$)',body):
            c=CALL.fullmatch(body);need(c,'malformed host kernel-root call');calls.append((i,int(c[1]),int(c[2],16),int(c[3],16)))
        if re.search(r'\bupcall: call=99[45](?:\s|$)',body):
            d=disk_upcall.fullmatch(l);need(d,'malformed synchronous FAT I/O');disks.append((i,int(d[1]),int(d[2],16),int(d[3],16)))
    need([tuple(x[1:]) for x in disks]==[tuple(x) for x in p['host_io']] and start<disks[0][0], 'unexpected FAT host I/O sequence')
    obs=native['observations'];k=int(native['kernel_root'],16);need(len(arenas)==1,'absent/duplicate authoritative arena')
    index,geo=arenas[0];base,end,size,kc,scratch,free=(int(x,10 if i in (2,5) else 16) for i,x in enumerate(geo))
    need((base,end,kc,scratch,scratch+(8<<20))==tuple(obs['TERMINAL_'+n] for n in ('ARENA_BASE','ARENA_END','KC_BASE','BOOT_START','BOOT_LIMIT')) and end-base==size<<20 and (base|end)&((2<<20)-1)==0 and (end-scratch-(8<<20))>>20==free,'host arena differs from native actual owned RAM')
    need(len(calls)==2 and index<calls[0][0]<calls[1][0]<disks[0][0] and calls[0][1:]==(210,k,0) and calls[1][1:]==(844,1,0),'host native kernel tables/descriptor readiness mismatch')
    return {'native_storage':True,'exact_host_io':len(disks),'diskless_qemu':True,'kernel_tables_verified':True,'kernel_root':hex(k)}
