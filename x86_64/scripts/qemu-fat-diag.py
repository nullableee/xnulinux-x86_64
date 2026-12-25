#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One exact original FAT16 DEVELOPMENT diagnostic; no external media or user code.

The immutable source profile is populated after independent native artifact
review. --check only verifies inputs and callsites. No arbitrary kernel SHA,
profile, target address, guest read, boot line, external image or QEMU
option is accepted. An absent profile deliberately refuses any runtime.
"""
import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import struct
import subprocess as sp
import sys
import tempfile
import time

import qemu_fat_diag_proof as p
from qemu_fat_diag_profile import AUDITED_PROFILE

HERE=Path(__file__).resolve().parent
REPO=HERE.parent.parent
DIRECTORIES={'dev','proc','sys','home','home/spotlight','lib','lib/firmware'}
MARKERS={'xnulinux-smoke-initramfs','xnulinux-smoke-real',p.MARKER}
FILES={'init','fki_x86.ko','xnu_x86.ko',p.KERNEL,p.FILE}
ENTRIES=DIRECTORIES|MARKERS|FILES|{'dev/console'}


def need(ok,why):
    if not ok:raise RuntimeError(why)


def bounded_read(path,maximum):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        pre=os.fstat(f.fileno());need(stat.S_ISREG(pre.st_mode) and 0<pre.st_size<=maximum,'invalid bounded regular input')
        data=f.read(pre.st_size+1);post=os.fstat(f.fileno())
        need(len(data)==pre.st_size and all(getattr(pre,x)==getattr(post,x) for x in ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns')), 'input changed during read')
    return data


def sha(path,maximum=128<<20):
    # Chunked exact descriptor hashing, no FIFO/device or unbounded read.
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        pre=os.fstat(f.fileno());need(stat.S_ISREG(pre.st_mode) and 0<pre.st_size<=maximum,'invalid bounded regular input')
        digest=hashlib.sha256();left=pre.st_size
        while left:
            b=f.read(min(1<<20,left));need(b,'short input');digest.update(b);left-=len(b)
        need(not f.read(1),'input grew');post=os.fstat(f.fileno())
        need(all(getattr(pre,x)==getattr(post,x) for x in ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns')), 'input changed during hashing')
        return digest.hexdigest()


def verify_sources(profile):
    for name,digest in profile['source_pins'].items():
        source=REPO/name
        need(source.resolve(strict=True).is_relative_to(REPO) and not source.is_symlink() and sha(source,32<<20)==digest,'reviewed source changed: '+name)


def verify_inputs(profile,kernel,linux,fki,xnu):
    need(sha(kernel)==profile['kernel_sha'] and kernel.stat().st_size==profile['kernel_size'] and sha(linux)==profile['linux_sha'] and (sha(fki,64<<20),sha(xnu,64<<20))==tuple(profile['modules']), 'exact reviewed artifact mismatch')


def check_archive(path,init,profile):
    # Never extract. Exact entries, types, ownership, digests and original
    # generated 16 MiB media; the only char device is the guest console.
    init_data=bounded_read(init,16<<20)
    need(len(init_data)>=64 and init_data[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<H',init_data,18)[0]==62 and init_data.count(p.BOOT_LINE.encode())==1 and init_data.count(p.BEGIN.encode())==1,'wrong built guest init/bootline/marker')
    expected={p.KERNEL:profile['kernel_sha'],p.FILE:p.IMAGE_SHA,'fki_x86.ko':profile['modules'][0],'xnu_x86.ko':profile['modules'][1],'init':hashlib.sha256(init_data).hexdigest()}
    found=set();hashes={};reference=None
    ar=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(ar,'rb') as f:
        before=os.fstat(f.fileno());size=before.st_size;need(stat.S_ISREG(before.st_mode) and 0<size<=256<<20,'invalid bounded initramfs')
        def pad():
            n=(-f.tell())&3;need(f.read(n)==bytes(n),'invalid archive pad')
        while True:
            hdr=f.read(110);need(len(hdr)==110 and hdr[:6]==b'070701' and re.fullmatch(rb'[0-9a-fA-F]{104}',hdr[6:]),'malformed newc header')
            fields=[int(hdr[i:i+8],16) for i in range(6,110,8)];mode,n,rmaj,rmin,nn=fields[1],fields[6],fields[9],fields[10],fields[11]
            need(fields[2:6]==[0,0,1,0] and fields[7:9]==[0,0] and fields[12]==0 and 1<=nn<=512 and n<=size,'unsafe archive metadata')
            raw=f.read(nn);need(len(raw)==nn and raw[-1:]==b'\0' and b'\0' not in raw[:-1],'invalid archive path');name=raw[:-1].decode('ascii');pad()
            if name=='TRAILER!!!':
                need(mode==0 and n==0 and rmaj==rmin==0 and found==ENTRIES and hashes==expected and reference==p.TEXT,'archive content mismatch')
                trailing=f.read(512);need(not any(trailing) and not f.read(1),'unexpected archive trailing bytes')
                after=os.fstat(f.fileno());need(all(getattr(before,x)==getattr(after,x) for x in ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns')),'prepared initramfs changed')
                return {'diskless':True,'entries':sorted(found),'hashes':hashes,'file_bytes':len(reference)},reference
            need(name in ENTRIES and name not in found,'unexpected/duplicate archive entry: '+name);found.add(name)
            if name in DIRECTORIES:need(mode==(stat.S_IFDIR|0o755) and n==0 and rmaj==rmin==0,'wrong archive directory')
            elif name in MARKERS:need(mode==(stat.S_IFREG|0o444) and n==0 and rmaj==rmin==0,'wrong archive marker')
            elif name=='dev/console':need(mode==(stat.S_IFCHR|0o600) and n==0 and (rmaj,rmin)==(5,1),'unexpected archive device')
            else:
                need(mode==(stat.S_IFREG|(0o755 if name=='init' else 0o400)) and rmaj==rmin==0 and 0<n<=size-f.tell(),'bad archive payload')
                if name==p.FILE:
                    need(n==p.IMAGE_BYTES,'wrong original FAT fixture size');data=f.read(n);reference=p.reference_bytes(data);d=hashlib.sha256(data).hexdigest()
                else:
                    digest=hashlib.sha256();left=n
                    while left:
                        b=f.read(min(1<<20,left));need(b,'short archive payload');digest.update(b);left-=len(b)
                    d=digest.hexdigest()
                need(d==expected[name],'archive payload digest mismatch '+name);hashes[name]=d
            pad()


def local_disk_mount(directory):
    # Inspect only mount table metadata. No file/device contents are read.
    # Choose the deepest containing mount, rejecting tmpfs, network and
    # overlay mounts rather than using a misleading disk-space check.
    def decode(s):return re.sub(r'\\([0-7]{3})',lambda m:chr(int(m[1],8)),s)
    matches=[]
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        left,sep,right=line.partition(' - ')
        if not sep:continue
        lf=left.split();rf=right.split()
        if len(lf)<6 or len(rf)<2:continue
        point=Path(decode(lf[4]))
        if directory.is_relative_to(point):matches.append((len(point.parts),rf[0],decode(rf[1])))
    need(matches,'work parent has no identifiable local filesystem')
    _,kind,source=max(matches,key=lambda x:x[0]);return kind,source


def verified_work_parent(path):
    path=Path(path).absolute();resolved=path.resolve(strict=True);st=os.lstat(path)
    need(resolved==path and stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and st.st_mode&0o077==0,
         'work parent must be an existing private owned directory without symlinks')
    kind,source=local_disk_mount(path)
    need(kind in ('ext2','ext3','ext4','xfs','btrfs','f2fs','bcachefs') and source.startswith('/dev/'),
         'work parent must be on a local disk-backed filesystem, not tmpfs/network/overlay')
    need(os.access(path,os.R_OK|os.W_OK|os.X_OK),'private work parent not writable')
    return path


def cleanup_socket_dir(directory,paths):
    # Only the two exact private sockets created for our VM/GDB; never
    # recursively remove a path or follow links. Caller destroys VM first.
    for path in paths:
        if os.path.lexists(path):
            need(path.parent==directory and stat.S_ISSOCK(os.lstat(path).st_mode),'unexpected private socket entry')
            path.unlink()
    directory.rmdir()


def resource_guard(directory):
    avail=[int(l.split()[1]) for l in Path('/proc/meminfo').read_text().splitlines() if l.startswith('MemAvailable:')]
    need(len(avail)==1 and avail[0]>=4718592,'need at least 4.5 GiB MemAvailable')
    need(any(l.startswith('full avg10=0.00 ') for l in Path('/proc/pressure/memory').read_text().splitlines()),'nonzero full memory pressure')
    need(shutil.disk_usage(directory).free>=8<<30,'need at least 8 GiB free disk')


def common():
    spec=importlib.util.spec_from_file_location('qemu_stage_common',HERE/'qemu-stage-break.py')
    h=importlib.util.module_from_spec(spec);spec.loader.exec_module(h);return h


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--fat-diag-fixture',action='store_true',required=True);ap.add_argument('--check',action='store_true');ap.add_argument('--timeout',type=int,default=220);ap.add_argument('--work-parent',type=Path,required=True,help='existing private owned local disk directory for bounded generated work/evidence')
    for n in ('hosted_kernel','linux_bzimage','fki','xnu'):ap.add_argument(n,type=Path)
    o=ap.parse_args();need(os.geteuid()!=0 and sys.platform=='linux','ordinary Linux user only')
    profile=p.validate_profile(AUDITED_PROFILE);verify_sources(profile);h=common();parent=verified_work_parent(o.work_parent);resource_guard(parent)
    need(30<=o.timeout<=240,'FAT diagnostic --timeout must be 30..240 seconds');budget=o.timeout;deadline=time.monotonic()+budget;signal.signal(signal.SIGTERM,h.interrupted)
    kernel,linux,fki,xnu=[v.resolve(strict=True) for v in (o.hosted_kernel,o.linux_bzimage,o.fki,o.xnu)]
    verify_inputs(profile,kernel,linux,fki,xnu);env=dict(os.environ,LC_ALL='C',DEBUGINFOD_URLS='')
    args=['--real-fat-diag',kernel,profile['kernel_sha'],linux,fki,xnu]
    print(h.bounded_command(['bash',HERE/'qemu-smoke.sh','--check',*args],env,h.remaining_timeout(deadline,30)),end='',flush=True)
    nm=shutil.which('llvm-nm');need(nm,'llvm-nm missing');symbols=h.symbol_map(h.bounded_command([nm,'--defined-only','--format=posix',kernel],env,h.remaining_timeout(deadline,15)))
    p.verify_kernel(kernel,profile,h.resolve,symbols);verify_sources(profile);verify_inputs(profile,kernel,linux,fki,xnu)
    print('Exact reviewed native FAT diagnostic; stopped stages:',', '.join(p.PHASES),flush=True)
    if o.check:print('PASS immutable source/artifact/symbol/callsite and private disk resource validation only; no VM or compilation.');return 0
    for tool in ('qemu-system-x86_64','gdb'):need(shutil.which(tool),f'missing {tool}')
    resource_guard(parent)
    work=Path(tempfile.mkdtemp(prefix='xnufatdiag-',dir=parent));env['TMPDIR']=str(work);print('Private stage evidence:',work,flush=True)
    prep=h.bounded_command(['bash',HERE/'qemu-smoke.sh','--prepare',*args],env,h.remaining_timeout(deadline,60));(work/'prepare.log').write_text(prep)
    fields=re.findall(r'^Prepared: (.+)$',prep,re.M);need(len(fields)==1,'unexpected prepared archive result');initrd=Path(fields[0]).resolve(strict=True)
    need(initrd.is_relative_to(work) and initrd.is_file(),'initramfs escaped private work')
    archive,ref=check_archive(initrd,initrd.parent/'init',profile)
    verify_sources(profile);verify_inputs(profile,kernel,linux,fki,xnu);resource_guard(work)
    # UNIX sockets alone live in a short fresh 0700 /tmp directory, to
    # respect sockaddr_un length; all archives, staging and logs use disk.
    socket_dir=Path(tempfile.mkdtemp(prefix='xnufatdiag-sock-',dir='/tmp'));sock=socket_dir/'gdb.sock';qmp_path=socket_dir/'qmp.sock';gdbscript=work/'break.gdb';gdbscript.write_text(p.gdb_commands(profile,sock,ref))
    e={'kernel_sha256':profile['kernel_sha'],'archive':archive,'work_timeout_seconds':budget,'fixture_sha256':p.IMAGE_SHA};vm=gdb=qmp=marker=None
    try:
        h.remaining_timeout(deadline,1)
        with (work/'serial.log').open('wb') as serial:
            vm=h.spawn(['qemu-system-x86_64','-no-user-config','-nodefaults','-machine','q35,accel=tcg','-cpu','Haswell-noTSX','-smp','2','-m','768M','-display','none','-monitor','none','-serial','stdio','-nic','none','-no-reboot','-kernel',linux,'-initrd',initrd,'-append','console=ttyS0,115200 rdinit=/init loglevel=7 panic=1 panic_on_warn=1 no5lvl','-S','-gdb',f'unix:{sock},server=on,wait=off','-qmp',f'unix:{qmp_path},server=on,wait=off'],env=env,stdin=sp.DEVNULL,stdout=serial,stderr=sp.STDOUT)
        h.wait_socket(qmp_path,vm,deadline);qmp=h.QMP(qmp_path,deadline=deadline)
        need(qmp.command('query-status').get('running') is False,'QEMU not initially stopped')
        e['qmp_blocks_before']=qmp.command('query-block');need(e['qmp_blocks_before']==[],'unexpected QEMU disk')
        h.wait_socket(sock,vm,deadline)
        with (work/'gdb-stop.log').open('wb') as out:gdb=h.spawn(['gdb','-nx','-nh','-q','-iex','set auto-load off','-x',gdbscript],env=env,stdin=sp.PIPE,stdout=out,stderr=sp.STDOUT)
        progress=0;last_progress=time.monotonic()
        while time.monotonic()<deadline:
            marker=h.read_marker(work/'gdb-stop.log')
            if marker:break
            raw=(work/'gdb-stop.log').read_text(errors='replace')
            stages=re.findall(r'^XNUSTAGE:FAT_STAGE_OK ([A-Z_]+)$',raw,re.M)
            need(stages==list(p.PHASES[:len(stages)]) and len(stages)>=progress,'unexpected/duplicate FAT progress marker')
            if len(stages)>progress:progress=len(stages);last_progress=time.monotonic()
            need(time.monotonic()-last_progress<(90 if progress==0 else 35),'FAT stage progress deadline exceeded')
            need(vm.poll() is None and gdb.poll() is None,'VM/GDB exited before terminal guard')
            time.sleep(.10)
        need(marker,'timeout reaching native terminal');e['marker']=marker
        need(vm.poll() is None and gdb.poll() is None and qmp.command('query-status').get('running') is False,'terminal target did not stop VM')
        e['qmp_blocks_after']=qmp.command('query-block');need(e['qmp_blocks_after']==[],'unexpected disk at terminal')
    except (Exception,KeyboardInterrupt) as ex:e['failure']=str(ex) or 'interrupted'
    finally:
        signal.signal(signal.SIGTERM,signal.SIG_IGN);signal.signal(signal.SIGINT,signal.SIG_IGN)
        e.update(h.stop_and_destroy(vm,qmp,qmp_path));need(vm is None or vm.poll() is not None,'VM remains live; do not release GDB')
        h.terminate_exact(gdb)
        if gdb is not None and gdb.stdin is not None:gdb.stdin.close()
        try:cleanup_socket_dir(socket_dir,(sock,qmp_path))
        except (RuntimeError,OSError) as ex:e['cleanup_error']=e.get('cleanup_error',str(ex))
        h.publish_result(work/'result.json',e)
        if marker==p.REACHED and 'failure' not in e:
            try:
                e['native_proof']=p.prove_native(profile,(work/'gdb-stop.log').read_text(errors='replace'),e.get('registers',''),h.debugger_observation,ref)
                e['host_proof']=p.prove_host(profile,(work/'serial.log').read_text(errors='replace'),e['native_proof'],h.DISK_UPCALL,h.RAMDISK_FAILURE)
            except (RuntimeError,OSError) as ex:e['failure']=str(ex)
        h.publish_result(work/'result.json',e)
    passed=(marker==p.REACHED and 'failure' not in e and 'cleanup_error' not in e and e.get('qmp_blocks_before')==e.get('qmp_blocks_after')==[] and e.get('status_before_stop',{}).get('running') is False and e.get('status_after_stop',{}).get('running') is False and e.get('qemu_exit')==0 and e.get('native_proof',{}).get('authorized_kernel_lookup_read') is True and e.get('host_proof',{}).get('kernel_tables_verified') is True)
    print('PASS: native diagnostic FAT16 mount, normal authorized kernel lookup/read, EOF and missing path; stopped before PID1; no user execution or root trust claim.' if passed else 'INCOMPLETE: no certified native FAT16 diagnostic verdict.',work)
    return 0 if passed else 1


if __name__=='__main__':
    try:sys.exit(main())
    except (RuntimeError,OSError,ValueError,sp.SubprocessError,KeyboardInterrupt) as ex:print('STOP:',ex,file=sys.stderr);sys.exit(1)
