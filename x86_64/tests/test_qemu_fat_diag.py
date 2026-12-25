#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure synthetic parser tests: no QEMU, compilation, guest or real media."""
import hashlib
import importlib.util
from pathlib import Path
import re
import stat
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'scripts'))
import qemu_fat_diag_proof as p
from qemu_fat_diag_profile import AUDITED_PROFILE

def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

c=load('fat_ctl',HERE.parent/'scripts/qemu-fat-diag.py')
h=c.common()
gen=load('fat_gen',HERE/'make-fat-transport.py')


def profile():
    # Synthetic layout only; never supplied to controller CLI.
    a={'kernel_sha':'1'*64,'kernel_size':123,'linux_sha':'2'*64,'modules':['3'*64,'4'*64],
       'mount_callback':'_xnufatdiag_mountroot','root_callback':'_fatdiag_root',
       'vfsops_symbol':'_xnufatdiag_vfsops','vnodeops_symbol':'_fatdiag_vnodeops'}
    a['symbols']={n:p.BASE+(i+1)*0x1000 for i,n in enumerate(sorted(p.text_symbols(a)|p.data_symbols(a)))}
    a['caller_ranges']={n:[a['symbols'][n],a['symbols'][n]+0x1000] for n in ('_bsd_init',p.PROBE)}
    a['returns']={k:a['symbols'][owner]+0x10*(i+1) for i,(k,(_,owner)) in enumerate(p.CALLS.items())}
    a['offsets']={n:8*i for i,n in enumerate(sorted(p.OFFSETS))}
    a['source_pins']={n:'5'*64 for n in ('x86_64/scripts/qemu-smoke.sh','x86_64/tests/qemu-smoke-init.c','x86_64/tests/make-fat-transport.py','x86_64/patches/0043-linux64-x86-xnufatdiag.patch','x86_64/tests/fat16-readonly-parser.c','x86_64/tests/fat16-readonly-parser.h','x86_64/scripts/qemu-stage-break.py','x86_64/scripts/qemu-fat-diag.py','x86_64/scripts/qemu_fat_diag_proof.py')}
    a['host_io']=[(995,8,0)]+[(994,512*lba,512) for lba in (0,1,65,129,161)]
    return a


def words(prefix,data):
    v={};i=0
    for w in (8,4,2,1):
        while i+w<=len(data):v[f'{prefix}_{i}']=int.from_bytes(data[i:i+w],'little');i+=w
    return v


def sample(a):
    s=a['symbols'];o=a['offsets'];plan=p.build_plan(a)
    a0=0xffffff9000000000; stack=a0+0x10000; top=stack+0x4000; sp=stack+0x1800
    kt,km,t,ro,m,dev,vt,dm,ds,rv,fv,rd,fd,ops,kproc,cred,kpm=(a0+i*0x1000 for i in range(1,18))
    # Stack separate from synthetic heap addresses, and all objects distinct.
    stack=a0+0x20000;top=stack+0x4000;sp=stack+0x1800
    rdev=0x1000000;cr3=0x0ac88000
    st={'CPU':s['_scdatas'],'CPU_MASTER':s['_scdatas'],'CPU_SELF':s['_scdatas'],'CPU_NO':0,'THREAD':t,'RO':ro,'KERNEL_TASK':kt,'KERNEL_MAP':km,'RO_THREAD':t,'RO_TASK':kt,'THREAD_MAP':km,'STACK':stack,'STACK_TOP':top,'KSTACK_SIZE':0x4000,'THREAD_STACK':stack}
    mnt={'MOUNT':m,'DEV':dev,'VTABLE':vt,'OPS':s[a['vfsops_symbol']],'MFLAGS':p.MOUNT_REQUIRED,'NEXT':0,'COVERED':0,'MOUNTLIST_LAST':m+o['mount_next'],'MOUNT_DATA':dm,
         'VFC_OPS':s[a['vfsops_symbol']],'VFC_MOUNTROOT':s[a['mount_callback']],'VFC_TYPE':24,'VFC_REFS':1,'VFC_VFSFLAGS':2,'VFS_ROOT_OP':s[a['root_callback']],
         'ROOTVP':dev,'DEV_TYPE':3,'SPEC':ds,'RDEV':rdev,'SPEC_FLAGS':1,'DM_MOUNT':m,'DM_ATTR':0x21,'DM_CLUSTER':2,'DM_SIZE':49,'DM_SPC':2,'DM_DATA_LBA':161,'DM_SECTORS':32768,'DM_CLUSTERS':16303,
         **words('VFC_NAME',p.FSNAME),**words('MNT_NAME',p.FSNAME),**words('DM_NAME',p.FILENAME),**words('DM_SHORT_NAME',b'SENTINELTXT')}
    def vnode(prefix,root):
        v,dt,idx,typ=(rv,rd,1,2) if root else (fv,fd,2,1)
        z={'TYPE':typ,'MOUNT':m,'ID':idx,'DATA':dt,'NODE_DM':dm,'NODE_ROOT':int(root),'NODE_VP':v,'NODE_VID':idx,'OPS':ops,'EXPECTED_OPS':ops,'FLAG':int(root),'WRITECOUNT':0}
        if not root:z['PARENT']=rv
        return {prefix+k:value for k,value in z.items()}
    def nameidata(ptr,path,op):
        return {'ND':ptr,'ND_ROOT':rv,'ND_DVP':rv,'ND_FLAGS':0x2000,'ND_SEG':2,'ND_OP':op,'CN_OP':0,'CN_FLAGS':0x400100,'CN_CTX':s['_vfs_context0'],'CN_ND':ptr,'PATHPTR':p.BASE+0x100,'PATH_0':int.from_bytes(path[:8],'little'),**{k:v for k,v in words('PATH',path).items() if k!='PATH_0'}}
    extra={
      'MOUNT_IN':{**st,'AMFI':0,'ROOTDEV':rdev,'ROOTVP':0,'ROOTVNODE':0,**words('ROOTNAME',b'md0\0')},
      'MOUNT_OUT':{**mnt,'ROOTVNODE':0},
      'ROOT_IN':{'MOUNT':m,'CTX':s['_vfs_context0'],'OUTPTR':stack+0x3000,'OUT_INITIAL':0},
      'ROOT_OUT':{'ROOT':rv,**vnode('V_',True),'ROOTVNODE':0},
      'OPEN_IN':{'ROOTVNODE':rv,**nameidata(stack+0x2800,p.FILENAME,4),'FMODEPTR':stack+0x3200,'FMODE':0x20000001,'AUTHVP':0,'ATTR':stack+0x3300},
      'OPEN_OUT':{'FILE':fv,**vnode('V_',False),'IOCOUNT':1,'FMODE':0x20000001},
      'READ_IN':{'RW':0,'FILE':fv,'LEN':49,'OFFSET':0,'SEG':2,'BUF':stack+0x3400,**words('BEFORE',bytes([0xa5])*49), 'IOFLAGS':0,'CRED':cred,'EXPECTED_CRED':cred,'PROC':kproc,'KERNPROC':kproc,'RESIDPTR':stack+0x3500},
      'READ_OUT':{'RESID':0,**words('AFTER',p.TEXT)},
      'EOF_IN':{'RW':0,'FILE':fv,'LEN':1,'OFFSET':49,'SEG':2,'BUF':stack+0x3600,**words('BEFORE',b'\xa5'),'IOFLAGS':0,'CRED':cred,'EXPECTED_CRED':cred,'PROC':kproc,'KERNPROC':kproc,'RESIDPTR':stack+0x3700},
      'EOF_OUT':{'RESID':1,**words('AFTER',b'\xa5')},
      'MISSING_IN':nameidata(stack+0x2000,p.MISSING,0),'MISSING_OUT':{'NO_FILE':0},
      'CLOSE_IN':{'FILE':fv,'FMODE':0x20000001,'CTX':s['_vfs_context0'],'USECOUNT':1,'IOCOUNT':1,'WRITECOUNT':0},'CLOSE_OUT':{'USECOUNT':0,'IOCOUNT':1,'WRITECOUNT':0},
      'TERMINAL':{**st,**mnt,**vnode('R_',True),**vnode('F_',False),'RSP':sp,'RBP':sp+0x18,'ROOTVNODE':rv,'ROOTDEV':rdev,'TASK_ROOT':0,'AMFI':0,'FILE_IOCOUNT':1,'KPMAP':kpm,'CR3':cr3,'CPU_CR3':cr3,
                  'ARENA_BASE':0x9a00000,'ARENA_END':0x11a00000,'KC_BASE':0x9b00000,'BOOT_START':0xac00000,'BOOT_LIMIT':0xb400000,
                  **words('W_CONTENT',p.TEXT.ljust(56,b'\0'))}}
    witness={'verified':1,'mount':m,'rootvnode':rv,'devvp':dev,'filevnode':fv,'mount_flags':p.MOUNT_REQUIRED,'rootdev':rdev,'fstype':24,'file_vtype':1,'root_vtype':2,'file_mode':0o444,'filesize':49,'bytes':49,'read_resid':0,'eof_resid':1,'missing_errno':2,'close_errno':0,'block_size':512,'block_count':32768,'writable':0}
    extra['TERMINAL'].update({'W_'+n:v for n,v in witness.items()})
    out={}
    for ph,(target,_) in plan.stages.items():
        data={'RIP':target,'CS':8,'FLAGS':2,'INITPROC':0,**extra[ph]}
        if ph!='TERMINAL':
            mode=ph.split('_')[-1];k=ph.rsplit('_',1)[0];data['RSP']=sp if mode=='IN' else sp+8
            if mode=='IN':data['RA']=a['returns'][k]
            else:data['RET']=2 if k=='MISSING' else 0
            if ph!='MOUNT_IN':data['ACTIVE_THREAD']=t
        out.update({ph+'_'+k:v for k,v in data.items()})
    assert set(out)==set(plan.widths),(set(out)-set(plan.widths),set(plan.widths)-set(out))
    return out


def debugger(a,v):
    plan=p.build_plan(a);out=[]
    for phase in p.PHASES:
        out.extend(f'XNUSTAGE:FAT_{n} 0x{v[n]:0{w*2}x}' for n,w in plan.widths.items() if n.startswith(phase+'_'))
        out.append('XNUSTAGE:FAT_STAGE_OK '+phase)
    return '\n'.join(out+[p.REACHED])


def qmp(a,v):
    return f'''CPU#0
RSP={v['TERMINAL_RSP']:016x} RBP={v['TERMINAL_RBP']:016x}
RIP={a['symbols'][p.TERMINAL]:016x} RFL=00000082 [--S----] CPL=0 II=0
CS =0008 0000000000000000 ffffffff
SS =0010 0000000000000000 ffffffff
GS =0000 {v['TERMINAL_CPU']:016x} 00000000 00000000
CR3={v['TERMINAL_CR3']:016x}
'''


def serial(a,v):
    def call(i,c,x,y):return f'[{i:5}.000001][    T1] upcall: call={c} a1=0x{x:x} a2=0x{y:x} preempt=0x0 nmi=0 irqoff=0'
    return '\n'.join(['XNUSMOKE:REAL_BEGIN',p.BEGIN,'[    1.000001][    T1] xnu86: owned arena pa=0x9a00000..0x11a00000 (128 MiB), KC=0x9b00000, scratch=0xac00000, free tail=102 MiB',call(2,210,v['TERMINAL_CR3'],0),call(3,844,1,0)]+[call(i+4,*x) for i,x in enumerate(a['host_io'])])


class Test(unittest.TestCase):
    def setUp(self):self.a=profile();self.v=sample(self.a);self.d=debugger(self.a,self.v);self.q=qmp(self.a,self.v)
    def proof(self,d=None,q=None):return p.prove_native(self.a,self.d if d is None else d,self.q if q is None else q,h.debugger_observation)
    def test_exact_native_and_host(self):
        n=self.proof();self.assertTrue(n['native_vfs_mount'] and n['authorized_kernel_lookup_read'] and n['before_pid1']);self.assertFalse(n['user_executed'] or n['root_trust_proven']);self.assertEqual(n['read_bytes'],49)
        self.assertTrue(p.prove_host(self.a,serial(self.a,self.v),n,h.DISK_UPCALL,h.RAMDISK_FAILURE)['kernel_tables_verified'])
    def test_phase_fail_closed(self):
        for field,bad in [('MOUNT_IN_ROOTDEV',0),('MOUNT_OUT_MFLAGS',0x501c),('MOUNT_OUT_VFC_TYPE',2),('MOUNT_OUT_DM_SIZE',50),('MOUNT_OUT_DEV_TYPE',1),('ROOT_OUT_V_MOUNT',0),('ROOT_OUT_V_NODE_ROOT',0),('OPEN_IN_ND_FLAGS',0),('OPEN_IN_CN_FLAGS',0x400900),('OPEN_IN_FMODE',0x20000003),('OPEN_IN_AUTHVP',1),('OPEN_OUT_RET',13),('OPEN_OUT_V_PARENT',0),('READ_IN_IOFLAGS',0x8000),('READ_IN_LEN',48),('READ_IN_BEFORE_0',0),('READ_IN_PROC',0),('READ_OUT_AFTER_0',0),('READ_OUT_RESID',1),('EOF_IN_OFFSET',48),('EOF_OUT_RESID',0),('EOF_OUT_AFTER_0',0),('MISSING_OUT_RET',0),('CLOSE_OUT_RET',5),('CLOSE_OUT_USECOUNT',1),('TERMINAL_INITPROC',1),('TERMINAL_W_verified',0),('TERMINAL_F_NODE_VP',0),('TERMINAL_W_CONTENT_48',0),('TERMINAL_W_mount_flags',0)]:
            with self.subTest(field=field),self.assertRaises(RuntimeError):self.proof(debugger(self.a,{**self.v,field:bad}))
    def test_marker_and_qmp_fail_closed(self):
        for d in (self.d.replace('XNUSTAGE:FAT_STAGE_OK ROOT_IN',''),self.d+'\nXNUSTAGE:FAT_STAGE_OK OPEN_IN',self.d.replace('XNUSTAGE:FAT_READ_OUT_RESID','wrong prefix'),self.d+'\nXNUSTAGE:EXPECTATION_FAILED'):
            with self.assertRaises(RuntimeError):self.proof(d)
        for q in (self.q.replace('CPL=0','CPL=3'),self.q.replace('RFL=00000082','RFL=00000282'),self.q.replace('SS =0010','SS =002b'),self.q.replace('CR3=000000000ac88000','CR3=000000000ac89000')):
            with self.assertRaises(RuntimeError):self.proof(q=q)
    def test_host_fail_closed(self):
        n=self.proof();s=serial(self.a,self.v)
        for bad in (s+'\nXNUSMOKE:REAL_EXEC_FIXTURE_BEGIN',s+'\nxnu: first user entry at 0x1',s+'\ndropped=1',s.replace('call=994','call=995',1),s.replace('a2=0x200 preempt','a2=0x80000200 preempt',1),s.replace('upcall: call=844','broken upcall: call=844'),s.replace('a1=0xac88000','a1=0xac89000')):
            with self.assertRaises(RuntimeError):p.prove_host(self.a,bad,n,h.DISK_UPCALL,h.RAMDISK_FAILURE)
    def test_exact_profile_and_commands(self):
        with self.assertRaises(RuntimeError):p.validate_profile(None)
        for broken in ({**self.a,'host_io':[(995,8,0)]},{**self.a,'offsets':{}},{**self.a,'source_pins':{}},{**self.a,'kernel_sha':'0'*64}):
            with self.assertRaises(RuntimeError):p.validate_profile(broken)
        x=p.gdb_commands(self.a,'/tmp/fat-test/gdb.sock')
        self.assertEqual(len(re.findall(r'^\s*continue$',x,re.M)),len(p.PHASES));self.assertEqual(len(re.findall(r'^\s*hbreak ',x,re.M)),len(p.PHASES)+3);self.assertEqual(len(re.findall(r'^\s*delete ',x,re.M)),len(p.PHASES)-1)
        for g in p.GUARDS:self.assertIn(f'hbreak *0x{self.a["symbols"][g]:x}',x)
        self.assertLessEqual(sum(p.build_plan(self.a).widths.values()),4096)
        for line in x.splitlines():self.assertNotRegex(line,r'^\s*(?:detach|quit|step|next|jump|call|run|set\s+\*)\b');self.assertNotRegex(line,r'^\s*set\s+\$(?!fd_)')
        with self.assertRaises(RuntimeError):p.gdb_commands(self.a,'/dev/null')
    def test_verified_disk_work_parent(self):
        with tempfile.TemporaryDirectory() as td:
            parent=Path(td)
            with patch.object(c,'local_disk_mount',return_value=('ext4','/dev/test')):
                self.assertEqual(c.verified_work_parent(parent),parent)
                parent.chmod(0o755)
                with self.assertRaises(RuntimeError):c.verified_work_parent(parent)
                parent.chmod(0o700)
                real=parent/'real';real.mkdir(mode=0o700);link=parent/'link';link.symlink_to(real,target_is_directory=True)
                with self.assertRaises(RuntimeError):c.verified_work_parent(link)
            for fake in (('tmpfs','tmpfs'),('nfs','remote'),('overlay','overlay'),('ext4','no-device')):
                with patch.object(c,'local_disk_mount',return_value=fake),self.assertRaises(RuntimeError):c.verified_work_parent(parent)
    def test_exact_archive(self):
        orig=gen.generate();self.assertEqual(p.reference_bytes(orig),p.TEXT)
        with self.assertRaises(RuntimeError):p.reference_bytes(orig[:-1]+b'\1')
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);init=d/'init';hdr=bytearray(64);hdr[:6]=b'\x7fELF\x02\x01';struct.pack_into('<H',hdr,18,62);init.write_bytes(bytes(hdr)+p.BOOT_LINE.encode()+b'\0'+p.BEGIN.encode()+b'\0')
            b={p.KERNEL:b'kernel',p.FILE:orig,'fki_x86.ko':b'fki','xnu_x86.ko':b'xnu','init':init.read_bytes()};digest=lambda x:hashlib.sha256(x).hexdigest();a={**self.a,'kernel_sha':digest(b[p.KERNEL]),'modules':[digest(b['fki_x86.ko']),digest(b['xnu_x86.ko'])]}
            ar=d/'initramfs'
            def write(extra=False,alias=False):
                with ar.open('wb') as f:
                    def pad():f.write(bytes((-f.tell())&3))
                    def ent(n,mode,data=b'',dev=(0,0)):
                        name=n.encode()+b'\0';hdr=(1,mode,0,0,1,0,len(data),0,0,*dev,len(name),0);f.write(b'070701'+b''.join(f'{v:08x}'.encode() for v in hdr));f.write(name);pad();f.write(data);pad()
                    for n in sorted(c.DIRECTORIES):ent(n,stat.S_IFDIR|0o755)
                    for n in sorted(c.MARKERS):ent(n,stat.S_IFREG|0o444)
                    ent('dev/console',stat.S_IFCHR|0o600,dev=(5,1))
                    for n,data in b.items():ent('lib/firmware/xnulinux-hosted-real.kernel' if alias and n==p.KERNEL else n,stat.S_IFREG|(0o755 if n=='init' else 0o400),data)
                    if extra:ent('external.img',stat.S_IFREG|0o400,b'bad')
                    ent('TRAILER!!!',0);f.write(bytes((-f.tell())%512))
                return ar
            self.assertEqual(c.check_archive(write(),init,a)[1],p.TEXT)
            with self.assertRaises(RuntimeError):c.check_archive(write(extra=True),init,a)
            with self.assertRaises(RuntimeError):c.check_archive(write(alias=True),init,a)
            with self.assertRaises(RuntimeError):c.check_archive(write(),init,{**a,'kernel_sha':'0'*64})

if __name__=='__main__':unittest.main(verbosity=2)
