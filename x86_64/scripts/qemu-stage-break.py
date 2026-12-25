#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded, isolated XNU stage-break diagnostic. Never load host modules."""
import argparse
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import resource
import runpy
import shutil
import signal
import socket
import subprocess as sp
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
# Explicit sibling import also works for tests that load this script via
# importlib rather than executing it from the scripts directory.
_pid1_spec = importlib.util.spec_from_file_location("qemu_pid1_prewake", HERE/"qemu_pid1_prewake.py")
pid1 = importlib.util.module_from_spec(_pid1_spec)
_pid1_spec.loader.exec_module(pid1)
_host_root_spec = importlib.util.spec_from_file_location("qemu_host_root_acceptance", HERE/"qemu_host_root_acceptance.py")
root_acceptance = importlib.util.module_from_spec(_host_root_spec)
_host_root_spec.loader.exec_module(root_acceptance)
_ring0_spec = importlib.util.spec_from_file_location("qemu_pid1_ring0", HERE/"qemu_pid1_ring0.py")
ring0 = importlib.util.module_from_spec(_ring0_spec)
_ring0_spec.loader.exec_module(ring0)
_ast_spec = importlib.util.spec_from_file_location("qemu_pid1_ast_entry", HERE/"qemu_pid1_ast_entry.py")
ast = importlib.util.module_from_spec(_ast_spec)
_ast_spec.loader.exec_module(ast)
_bsdinit_spec=importlib.util.spec_from_file_location("qemu_pid1_bsdinit_entry", HERE/"qemu_pid1_bsdinit_entry.py")
bsdinit=importlib.util.module_from_spec(_bsdinit_spec)
_bsdinit_spec.loader.exec_module(bsdinit)
_entitlement_spec=importlib.util.spec_from_file_location("qemu_pid1_entitlement_entry", HERE/"qemu_pid1_entitlement_entry.py")
entitlement=importlib.util.module_from_spec(_entitlement_spec)
_entitlement_spec.loader.exec_module(entitlement)
_storage_spec = importlib.util.spec_from_file_location("qemu_storage_transport", HERE/"qemu_storage_transport.py")
storage = importlib.util.module_from_spec(_storage_spec)
_storage_spec.loader.exec_module(storage)
LIMIT = 64 * 1024 * 1024
BASE = 0xffffff8000000000
END = BASE + (1 << 32)
MARKERS = {
    "XNUSTAGE:BREAKPOINT_REACHED": True,
    "XNUSTAGE:WRONG_RIP": False,
    "XNUSTAGE:EXPECTATION_FAILED": False,
}
RAMDISK_SYMBOL = "_vfs_mountroot"
EXEC_RAMDISK_SYMBOL = "_bsdinit_task"
EXEC_RAMDISK_EARLY_SYMBOL = "_devfs_kernel_mount"
EXEC_RAMDISK_GUARD = "_load_init_program"
# A bounded *overall* work deadline leaves time for QMP stop/quit, exact
# child cleanup and evidence flush before a 160-second outer service limit.
MAX_WORK_SECONDS = 130
QMP_CLEANUP_SECONDS = 10
EXEC_RAMDISK_FILE = "lib/firmware/xnulinux-smoke-exec-ramdisk.bin"
EXEC_RAMDISK_MARKER = "xnulinux-smoke-exec-ramdisk"
# Exact original, generated smoke executable digest; updated only when the
# audited deterministic fixture generator changes.
EXEC_RAMDISK_SHA256 = "83c8a0099ee4d4268161e968dfe0c73e70187b72fb8b486fd4ea623b5685c82c"
EXEC_RAMDISK_MANIFEST = {"version":1,"bytes":65536,"sha256":EXEC_RAMDISK_SHA256,
    "entry":4294971392,"syscall_rip":4294971397,"return_rip":4294971399,
    "entry_bytes":"b8140000020f0590ebfe","code_signature_offset":8192,
    "code_signature_bytes":196,"syscall_number":33554452,"expected_result":1}
MOCKFS_FIELDS = (
    ("VERIFIED","_linux64_smoke_mockfs_verified",4),
    ("ROOTVNODE","_linux64_smoke_mockfs_rootvnode",8),
    ("MOUNT","_linux64_smoke_mockfs_mount",8),
    ("DEVVP","_linux64_smoke_mockfs_devvp",8),
    ("FLAGS","_linux64_smoke_mockfs_mount_flags",4),
    ("FSTYPE","_linux64_smoke_mockfs_fs_type",4),
    ("VNODE_TYPE","_linux64_smoke_mockfs_vnode_type",4),
    ("ROOTDEV","_linux64_smoke_mockfs_rootdev",4),
    ("LIVE_ROOTVNODE","_rootvnode",8),("LIVE_ROOTVP","_rootvp",8),
    ("LIVE_MOUNT","_mountlist",8),("LIVE_ROOTDEV","_rootdev",4),
    ("LIVE_ROOTDEVICE","_rootdevice",4))
RAMDISK_WITNESS = "_linux64_smoke_ramdisk_verified"
RAMDISK_FILE = "lib/firmware/xnulinux-smoke-ramdisk.bin"
RAMDISK_MARKER = "xnulinux-smoke-ramdisk"
RAMDISK_ENTRIES = {"dev", "proc", "sys", "home", "home/spotlight", "dev/console", "init",
    "xnulinux-smoke-initramfs", "fki_x86.ko", "xnu_x86.ko", "lib", "lib/firmware",
    "lib/firmware/xnulinux-hosted-real.kernel", "xnulinux-smoke-real", RAMDISK_FILE, RAMDISK_MARKER}
EXEC_RAMDISK_ENTRIES = (RAMDISK_ENTRIES - {RAMDISK_FILE,RAMDISK_MARKER}) | {EXEC_RAMDISK_FILE,EXEC_RAMDISK_MARKER}
STORAGE_ENTRIES = (RAMDISK_ENTRIES - {RAMDISK_FILE,RAMDISK_MARKER}) | {storage.FILE,storage.MARKER}
SECTOR_PROOF = "xnu log: LINUX64: native md0 read-only first/last sector proof PASS (1024 bytes)"
ROOT_SELECTION = re.compile(r"^xnu log: BSD root: md0, major ([0-9]{1,3}), minor 0$")
RAMDISK_FAILURE = re.compile(r"(?i)(?:\bLINUX64: unhandled\b|\bxnu(?::| log:)\s*panic:|"
    r"Kernel panic - not syncing:|LINUX64 smoke disk:|bounded (?:AES|RANDOM|WALLCLOCK|RAMDISK) rejected|"
    r"real_file_relay_capped|XNUSMOKE:REAL_LOAD_RETURN|xnu86: vstart returned\s+(?:-|[1-9])|"
    r"setconf: IOFindBSDRoot returned an error|Still waiting for root device|\bTriple fault\b)")


def require(ok, why):
    if not ok:
        raise RuntimeError(why)

def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def symbol_map(output):
    result = {}
    for line in output.splitlines():
        fields = line.split()
        if len(fields) >= 3 and re.fullmatch(r"[0-9a-fA-F]+", fields[2]):
            result.setdefault(fields[0], []).append((fields[1], int(fields[2], 16)))
    return result

def resolve(symbols, name, text=False):
    require(re.fullmatch(r"_[A-Za-z0-9_.$]+", name), "invalid symbol name")
    entries = symbols.get(name, [])
    require(len(entries) == 1, f"missing or ambiguous symbol: {name}")
    kind, addr = entries[0]
    allowed = "Tt" if text else "BDRSbdrs"
    require(kind in allowed and BASE <= addr < END, f"invalid section/address: {name}")
    return addr

def parse_expect(spec, symbols):
    match = re.fullmatch(r"(_[A-Za-z0-9_.$]+)(?:\+(0x[0-9a-fA-F]+|[0-9]+))?=(0x[0-9a-fA-F]+|[0-9]+)", spec)
    require(match, f"invalid --expect-u32: {spec}")
    name, disp, value = match.groups()
    toint = lambda s: int(s, 16 if s.startswith("0x") else 10)
    offset = toint(disp) if disp else 0
    value = toint(value)
    addr = resolve(symbols, name) + offset
    require(offset <= 256 and addr % 4 == 0 and addr + 4 <= END and value < 2**32,
            f"unsafe u32 offset/value: {spec}")
    return (spec, addr, value)

def parse_read(spec, symbols, width):
    """Bounded observation of guest data relative to an authenticated symbol."""
    require(width in (4, 8), "invalid observation width")
    match = re.fullmatch(r"(_[A-Za-z0-9_.$]+)(?:\+(0x[0-9a-fA-F]+|[0-9]+))?(?::([0-9]+))?", spec)
    require(match, f"invalid --read-u{width * 8}: {spec}")
    name, disp, amount = match.groups()
    offset = int(disp, 16 if disp.startswith("0x") else 10) if disp else 0
    count = int(amount) if amount else 1
    addr = resolve(symbols, name) + offset
    require(1 <= count <= 64 and offset + width * count <= 4096 and
            addr % width == 0 and addr + width * count <= END,
            f"unsafe observation range: {spec}")
    return (spec, addr, width, count)

def select_stage_mode(ramdisk_fixture, symbol, exec_ramdisk_fixture=False, pid1_prewake_fixture=False,pid1_ring0_fixture=False,pid1_ast_entry_fixture=False,pid1_bsdinit_entry_fixture=False,pid1_entitlement_entry_fixture=False,storage_transport_fixture=False):
    """Opt-in fixtures allow only explicitly audited pre-exec stage stops."""
    require(sum(map(bool,(ramdisk_fixture,exec_ramdisk_fixture,pid1_prewake_fixture,pid1_ring0_fixture,pid1_ast_entry_fixture,pid1_bsdinit_entry_fixture,pid1_entitlement_entry_fixture,storage_transport_fixture)))<=1,
            "disk fixture modes are mutually exclusive")
    if storage_transport_fixture:
        require(symbol is None or symbol==storage.SYMBOL,"--storage-transport-fixture requires exact native completion entry")
        return "--real-storage-transport",storage.SYMBOL
    if pid1_entitlement_entry_fixture:
        require(symbol is None or symbol==entitlement.SYMBOL,"--pid1-entitlement-entry-fixture requires pinned _IOCurrentTaskHasEntitlement entry")
        return "--real-exec-ramdisk",entitlement.SYMBOL
    if pid1_bsdinit_entry_fixture:
        require(symbol is None or symbol==bsdinit.SYMBOL,"--pid1-bsdinit-entry-fixture requires pinned _bsdinit_task entry")
        return "--real-exec-ramdisk",bsdinit.SYMBOL
    if pid1_ast_entry_fixture:
        require(symbol is None or symbol==ast.SYMBOL,"--pid1-ast-entry-fixture requires pinned _ast_taken_user entry")
        return "--real-exec-ramdisk",ast.SYMBOL
    if pid1_ring0_fixture:
        require(symbol is None or symbol==ring0.SYMBOL,"--pid1-ring0-fixture requires pinned _task_wait_to_return entry")
        return "--real-exec-ramdisk",ring0.SYMBOL
    if pid1_prewake_fixture:
        require(symbol is None or symbol==pid1.SYMBOL,
                "--pid1-prewake-fixture requires the pinned _bsd_utaskbootstrap pre-wake instruction")
        return "--real-exec-ramdisk",pid1.SYMBOL
    if exec_ramdisk_fixture:
        require(symbol is None or symbol in (EXEC_RAMDISK_SYMBOL,EXEC_RAMDISK_EARLY_SYMBOL),
                "--exec-ramdisk-fixture requires _bsdinit_task or post-witness _devfs_kernel_mount")
        return "--real-exec-ramdisk",symbol or EXEC_RAMDISK_SYMBOL
    if ramdisk_fixture:
        require(symbol is None or symbol == RAMDISK_SYMBOL,
                "--ramdisk-fixture requires the pre-mount _vfs_mountroot breakpoint")
        return "--real-ramdisk", RAMDISK_SYMBOL
    return "--real", symbol or "_i386_vm_init"


def validate_ramdisk_addresses(ramdisk):
    require(len(ramdisk)==4,"missing guest ramdisk observation addresses")
    dev,vnode,rootdevice,verified=ramdisk
    spans=sorted(((dev,4),(vnode,8),(rootdevice,4),(verified,4)))
    require(all(BASE<=a<=END-w and a%w==0 for a,w in spans) and
            all(a+w<=b for (a,w),(b,_) in zip(spans,spans[1:])),
            "invalid guest ramdisk observation addresses")
    return ramdisk


def resolve_ramdisk_addresses(symbols):
    return validate_ramdisk_addresses((parse_read("_rootdev",symbols,4)[1],
        parse_read("_rootvnode",symbols,8)[1],parse_read("_rootdevice",symbols,4)[1],
        parse_read(RAMDISK_WITNESS,symbols,4)[1]))


def resolve_mockfs_addresses(symbols, stage_symbol=EXEC_RAMDISK_SYMBOL, *, pid1_bsdinit_entry=False):
    require(stage_symbol in (EXEC_RAMDISK_SYMBOL,EXEC_RAMDISK_EARLY_SYMBOL,pid1.SYMBOL,ring0.SYMBOL,ast.SYMBOL,entitlement.SYMBOL),"unsupported MOCKFS stop")
    fields=tuple((name,parse_read(symbol,symbols,width)[1],width) for name,symbol,width in MOCKFS_FIELDS)
    spans=sorted((addr,width) for _,addr,width in fields)
    require(all(a+w<=b for (a,w),(b,_) in zip(spans,spans[1:])),"overlapping MOCKFS witness/live symbols")
    guard=resolve(symbols,EXEC_RAMDISK_GUARD,True)
    # For the earlier stop, falling through to PID 1 setup instead of devfs
    # is also a terminal failure, never permission to continue further.
    late_guard=resolve(symbols,EXEC_RAMDISK_SYMBOL,True) if stage_symbol in (EXEC_RAMDISK_EARLY_SYMBOL,pid1.SYMBOL) else None
    if stage_symbol==ring0.SYMBOL:
        late_guard=resolve(symbols,"_thread_bootstrap_return",True)
    if stage_symbol in (ast.SYMBOL,entitlement.SYMBOL) or pid1_bsdinit_entry:
        require(not pid1_bsdinit_entry or stage_symbol==bsdinit.SYMBOL,"wrong native BSD init stop")
        late_guard=resolve(symbols,"_return_to_user",True)
    result={"guard":guard,"late_guard":late_guard,"fields":fields,"bytes":sum(width for _,_,width in fields)}
    if stage_symbol in (ring0.SYMBOL,ast.SYMBOL,entitlement.SYMBOL) or pid1_bsdinit_entry:result["return_guard"]=resolve(symbols,"_ret_to_user",True)
    return result


def mockfs_gdb_observations(mockfs):
    fields=mockfs["fields"]
    require([(name,width) for name,_,width in fields]==[(name,width) for name,_,width in MOCKFS_FIELDS],
            "missing or malformed MOCKFS witness fields")
    spans=sorted((addr,width) for _,addr,width in fields)
    require(all(BASE<=a<=END-w and a%w==0 for a,w in spans) and
            all(a+w<=b for (a,w),(b,_) in zip(spans,spans[1:])),"unsafe MOCKFS observation address")
    byname={name:addr for name,addr,_ in fields}
    lines=["  if $cs != 8 || ($eflags & 0x200) != 0","    set $xnustage_ok = 0","  end",
           f"  if *(unsigned int*)0x{byname['VERIFIED']:x} != 1", "    set $xnustage_ok = 0", "  end"]
    for name,addr,width in fields:
        fmt,ctype=("%08x","unsigned int") if width==4 else ("%016llx","unsigned long long")
        lines.append(f'  printf "XNUSTAGE:MOCKFS_{name} 0x{fmt}\\n", *({ctype}*)0x{addr:x}')
    return lines


def check_disk_initramfs(path, expected, *, file, marker, entries, payload_sha, payload=None,
                         storage_module_hashes=None):
    """Inspect newc only: exact names, read-only fixture and trusted generated
    hash, archived kernel SHA. No extraction or block-device access."""
    size = path.stat().st_size
    require(0 < size <= 256 * 1024 * 1024, "bad ramdisk initramfs size")
    found = set()
    firmware_sha = fixture_sha = None
    sector_hashes = None
    module_hashes = {}
    transport = storage_module_hashes is not None
    payload_size = storage.FIXTURE_BYTES if transport else 65536
    if transport:
        require(set(storage_module_hashes)=={"fki_x86.ko","xnu_x86.ko"} and
                all(re.fullmatch(r"[0-9a-f]{64}",sha) for sha in storage_module_hashes.values()),
                "missing exact storage module digests")
    require(re.fullmatch(r"[0-9a-f]{64}",payload_sha or ""),"missing trusted generated fixture SHA")
    with path.open("rb") as f:
        def pad():
            count = (-f.tell()) & 3
            require(f.read(count) == bytes(count), "invalid cpio padding")
        while True:
            h = f.read(110)
            require(len(h) == 110 and h[:6] == b"070701" and re.fullmatch(rb"[0-9a-fA-F]{104}", h[6:]),
                    "invalid cpio header")
            fields = [int(h[i:i+8], 16) for i in range(6,110,8)]
            mode, n, namesize = fields[1], fields[6], fields[11]
            require(1 <= namesize <= 512 and n <= size, "invalid cpio sizes")
            name = f.read(namesize)
            require(len(name)==namesize and name[-1:]==b"\0" and b"\0" not in name[:-1], "invalid cpio name")
            name=name[:-1].decode("ascii")
            pad()
            require(n <= size - f.tell(), "cpio payload outside archive")
            if transport:
                # The dedicated generated archive has no symlinks, writable
                # disk payload, arbitrary device nodes, or untrusted ownership.
                require(fields[2:6]==[0,0,1,0] and fields[7:9]==[0,0] and fields[12]==0,
                        "unexpected storage archive owner/link/device/mtime fields")
                require(fields[9:11]==([5,1] if name=="dev/console" else [0,0]),"unexpected storage archive device")
                if name in {"dev","proc","sys","home","home/spotlight","lib","lib/firmware"}:
                    require(mode==0o040755 and n==0,"invalid storage archive directory")
                elif name=="dev/console":
                    require(mode==0o020600 and n==0,"invalid storage archive console")
                elif name=="init":
                    require(mode==0o100755 and n>0,"invalid storage archive init")
                elif name in {marker,"xnulinux-smoke-initramfs","xnulinux-smoke-real"}:
                    require(mode==0o100444 and n==0,"invalid storage archive marker")
                elif name=="TRAILER!!!":
                    require(mode==0 and n==0,"invalid storage archive trailer")
                else:
                    require(mode==0o100400 and n>0,"invalid storage archive data file")
            if name == "TRAILER!!!":
                require(n==0 and found==entries and firmware_sha==expected and fixture_sha is not None,
                        "missing fixture, unexpected archive content, or kernel SHA mismatch")
                require(not any(f.read()), "extra data after cpio trailer")
                result={"entries": sorted(found), "size": payload_size, "sha256": fixture_sha}
                if transport:
                    require(module_hashes==storage_module_hashes and sector_hashes is not None,
                            "storage archive module or fixture evidence missing")
                    result.update(module_sha256=module_hashes,sector_sha256=sector_hashes)
                return result
            require(name in entries and name not in found, f"unexpected/duplicate fixture archive entry: {name}")
            found.add(name)
            if name == file:
                require(mode & 0o170000 == 0o100000 and mode & 0o222 == 0 and n == payload_size,
                        "fixture is not exact read-only regular 4MiB storage payload" if transport else
                        "fixture is not exact read-only regular 64KiB payload")
                content=f.read(n)
                require(len(content)==payload_size,"truncated ramdisk fixture")
                fixture_sha=hashlib.sha256(content).hexdigest()
                require(fixture_sha==payload_sha and (payload is None or content==payload),"ramdisk fixture bytes/hash mismatch")
                if transport:
                    sector_hashes=storage.reference_hashes(content)
            elif name == marker:
                require(mode & 0o170000 == 0o100000 and mode & 0o222 == 0 and n == 0, "bad explicit ramdisk marker")
            elif name == "lib/firmware/xnulinux-hosted-real.kernel" or (transport and name in storage_module_hashes):
                require(mode & 0o170000 == 0o100000,"hosted kernel is not an archive regular file")
                digest=hashlib.sha256()
                while n:
                    chunk=f.read(min(n,1024*1024))
                    require(chunk,"truncated hosted kernel archive entry")
                    digest.update(chunk); n-=len(chunk)
                if name=="lib/firmware/xnulinux-hosted-real.kernel":
                    firmware_sha=digest.hexdigest()
                else:
                    module_hashes[name]=digest.hexdigest()
                    require(module_hashes[name]==storage_module_hashes[name],"storage archive module identity mismatch")
            else:
                f.seek(n,os.SEEK_CUR)
            pad()


def check_ramdisk_initramfs(path,expected):
    pattern=bytes((i*37 + (i >> 9)*11 + 0x5a) & 255 for i in range(65536))
    return check_disk_initramfs(path,expected,file=RAMDISK_FILE,marker=RAMDISK_MARKER,
        entries=RAMDISK_ENTRIES,payload_sha=hashlib.sha256(pattern).hexdigest(),payload=pattern)


def check_exec_ramdisk_initramfs(path,expected):
    return check_disk_initramfs(path,expected,file=EXEC_RAMDISK_FILE,marker=EXEC_RAMDISK_MARKER,
        entries=EXEC_RAMDISK_ENTRIES,payload_sha=EXEC_RAMDISK_SHA256)


def check_storage_initramfs(path,expected,module_hashes):
    return check_disk_initramfs(path,expected,file=storage.FILE,marker=storage.MARKER,
        entries=STORAGE_ENTRIES,payload_sha=storage.FIXTURE_SHA256,storage_module_hashes=module_hashes)


def check_exec_generator():
    generator=HERE.parent/"tests/make-smoke-exec.py"
    require(generator.is_file(),"missing original smoke executable generator")
    module=runpy.run_path(str(generator),run_name="xnustage_exec_fixture")
    payload=module["generate"](); manifest=module["manifest"]()
    require(type(payload) is bytes and len(payload)==65536 and hashlib.sha256(payload).hexdigest()==EXEC_RAMDISK_SHA256 and
            manifest==EXEC_RAMDISK_MANIFEST,"original executable generator no longer matches pinned fixture")
    return manifest


def check_exec_manifest(path):
    require(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<=4096,"missing or unsafe generated executable manifest")
    def unique(pairs):
        result={}
        for k,v in pairs:
            require(k not in result,"duplicate generated manifest key")
            result[k]=v
        return result
    try:
        value=json.loads(path.read_text(encoding="utf-8"),object_pairs_hook=unique)
    except (ValueError,UnicodeError) as exc:
        raise RuntimeError("invalid generated executable manifest") from exc
    require(isinstance(value,dict) and value==EXEC_RAMDISK_MANIFEST and all(type(value[k]) is type(v) for k,v in EXEC_RAMDISK_MANIFEST.items()),
            "generated executable manifest differs from pinned original fixture")
    return value


DISK_UPCALL = re.compile(r"^\[\s*[0-9]+\.[0-9]{6}\]\[\s*T[0-9]+\] upcall: call=(99[45]) a1=0x([0-9a-f]+) a2=0x([0-9a-f]+) preempt=0x0 nmi=0 irqoff=0$")


def debugger_observation(debugger_text,name,width):
    values=[]
    for line in debugger_text.splitlines():
        # A malformed or duplicate printed observation is not a valid
        # witness, even if a separate exact line claims success.
        if re.match(re.escape(name)+r"(?:\s|$)",line):
            match=re.fullmatch(re.escape(name)+rf" 0x([0-9a-fA-F]{{{width}}})",line)
            require(match is not None,"malformed debugger observation: "+name)
            values.append(int(match[1],16))
    require(len(values)==1,"missing/duplicate debugger observation: "+name)
    return values[0]

def ramdisk_stage_evidence(serial_text, debugger_text):
    """Require the real fixture, synchronous scalar reads, and stopped guest
    completion witness. The guest log ring may not drain before an all-stop
    hardware breakpoint, so native text is corroboration only. Never resume
    the mount or accept human-readable text instead of the direct witness.
    """
    lines=serial_text.splitlines()
    require(not any(RAMDISK_FAILURE.search(line) or re.search(r"\bdropped=[1-9][0-9]*\s*$",line) for line in lines),
            "guest failure, contradictory root state or dropped trace in ramdisk stage")
    begin=[i for i,line in enumerate(lines) if line=="XNUSMOKE:REAL_DISK_FIXTURE_BEGIN"]
    require(len(begin)==1,"missing/duplicate fixture begin marker")
    calls=[]
    for i,line in enumerate(lines):
        if re.search(r"\bupcall: call=99[45](?:\s|$)",line) and line.startswith("["):
            match=DISK_UPCALL.fullmatch(line)
            require(match is not None,"malformed host RAMDISK scalar trace")
            calls.append((i,int(match[1]),int(match[2],16),int(match[3],16)))
    require([call[1:] for call in calls]==[(995,8,0),(994,0,512),(994,65024,512)] and begin[0]<calls[0][0],
            "missing, malformed, duplicate or out-of-order host size/first/last sector reads")



    markers=[line.strip() for line in debugger_text.splitlines() if line.strip() in MARKERS]
    require(markers==["XNUSTAGE:BREAKPOINT_REACHED"],"missing or contradictory stopped-breakpoint verdict")
    verified=debugger_observation(debugger_text,"XNUSTAGE:RAMDISK_VERIFIED",8)
    rootdevice=debugger_observation(debugger_text,"XNUSTAGE:RAMDISK_ROOTDEVICE",8)
    rootdev=debugger_observation(debugger_text,"XNUSTAGE:RAMDISK_ROOTDEV",8)
    rootvnode=debugger_observation(debugger_text,"XNUSTAGE:RAMDISK_ROOTVNODE",16)
    major=rootdev>>24
    require(verified==1 and rootdevice==0x0030646d and 0<major<255 and rootdev&0xffffff==0 and rootvnode==0,
            "native sector-comparison witness or md0 pre-mount root state not proven")

    proof=[i for i,line in enumerate(lines) if line.startswith("xnu log: LINUX64: native md0 read-only first/last sector proof")]
    require(len(proof)<=1 and (not proof or (lines[proof[0]]==SECTOR_PROOF and proof[0]>calls[-1][0])),
            "contradictory/duplicate/out-of-order native sector proof log")
    roots=[i for i,line in enumerate(lines) if line.startswith("xnu log: BSD root:")]
    require(len(roots)<=1,"contradictory/duplicate BSD root log")
    if roots:
        match=ROOT_SELECTION.fullmatch(lines[roots[0]])
        require(match is not None and int(match[1])==major and roots[0]>(proof[0] if proof else calls[-1][0]),
                "native root log contradicts stopped md0 state or sector order")
    return {"sector_proof_bytes":1024,"proof_symbol":RAMDISK_WITNESS,"proof_value":verified,
            "host_reads":[{"offset":call[2],"length":call[3]} for call in calls[1:]],
            "sector_log_seen":bool(proof),"root_log_seen":bool(roots),"root":"md0","major":major,"minor":0,
            "rootdev":rootdev,"rootvnode":rootvnode,"before_mount":True}


def mockfs_stage_evidence(serial_text,debugger_text,qmp_registers,addr,stage_symbol=EXEC_RAMDISK_SYMBOL,pid1_profile=pid1.ORIGINAL):
    """Certify native mounted root, not exec or user mode, from actual direct
    guest witness, live root globals and synchronous host block reads."""
    require(stage_symbol in (EXEC_RAMDISK_SYMBOL,EXEC_RAMDISK_EARLY_SYMBOL,pid1.SYMBOL,ring0.SYMBOL,ast.SYMBOL,entitlement.SYMBOL),"unsupported MOCKFS proof stage")
    if stage_symbol==pid1.SYMBOL:
        require(addr==pid1_profile.stop,"wrong pinned PID1 pre-wake address")
    if stage_symbol==ring0.SYMBOL:
        require(addr==ring0.STOP and pid1_profile.host_registration,"wrong pinned PID1 Ring0 address/profile")
    if stage_symbol==ast.SYMBOL:
        require(addr==ast.STOP and pid1_profile==ast.profile_for(pid1_profile.sha),"wrong pinned PID1 AST entry address/profile")
    if stage_symbol==entitlement.SYMBOL:
        require(addr==entitlement.STOP and pid1_profile==entitlement.PROFILE,"wrong pinned PID1 entitlement entry address/profile")
    lines=serial_text.splitlines()
    require(not any(RAMDISK_FAILURE.search(line) or re.search(r"\bdropped=[1-9][0-9]*\s*$",line) for line in lines),
            "guest failure, contradictory root state or dropped trace in MOCKFS stage")
    require(not any(line=="XNUSMOKE:REAL_DISK_FIXTURE_BEGIN" or line==SECTOR_PROOF or
            re.search(r"(?i)load_init_program:|Process 1 exec of|first user entry at|\bupcall(?:#[0-9]+|:) call=9100(?:\s|$)",line)
            for line in lines),"unexpected pattern fixture or pre-exec stop violation")
    begin=[i for i,line in enumerate(lines) if line=="XNUSMOKE:REAL_EXEC_FIXTURE_BEGIN"]
    require(len(begin)==1,"missing/duplicate original executable fixture begin")
    calls=[]
    for i,line in enumerate(lines):
        if re.search(r"\bupcall: call=99[45](?:\s|$)",line) and line.startswith("["):
            match=DISK_UPCALL.fullmatch(line)
            require(match is not None,"malformed host RAMDISK scalar trace")
            calls.append((i,int(match[1]),int(match[2],16),int(match[3],16)))
    require(len(calls)>=2 and begin[0]<calls[0][0] and calls[0][1:]==(995,8,0) and
            all(call==994 and 0<n<=512 and 0<=off<=65536-n for _,call,off,n in calls[1:]) and
            any(call[1:]==(994,0,512) for call in calls[1:]),
            "missing/malformed host size or actual native 512-byte executable header read")
    markers=[line.strip() for line in debugger_text.splitlines() if line.strip() in MARKERS]
    require(markers==["XNUSTAGE:BREAKPOINT_REACHED"],"missing or contradictory stopped-breakpoint verdict")
    values={name:debugger_observation(debugger_text,"XNUSTAGE:MOCKFS_"+name,width*2) for name,_,width in MOCKFS_FIELDS}
    rootdev=values["ROOTDEV"]; major=rootdev>>24
    require(values["VERIFIED"]==1 and values["FSTYPE"]==0x6d6f636b and values["VNODE_TYPE"]==2 and
            (values["FLAGS"] & 0x4001)==0x4001 and 0<major<255 and rootdev&0xffffff==0 and
            values["LIVE_ROOTDEVICE"]==0x0030646d and values["LIVE_ROOTDEV"]==rootdev,
            "native read-only MOCKFS rootfs/type/device witness missing or contradictory")
    # The source witness stores these actual pointers only after native
    # mount succeeds and VFS_ROOT/set_rootvnode publish the root. Ensure
    # the current source globals at this later breakpoint still match.
    ptrs=(values["ROOTVNODE"],values["MOUNT"],values["DEVVP"])
    require(len(set(ptrs))==3 and all(BASE<=ptr<=0xffffffffffffe000 and ptr%8==0 for ptr in ptrs) and
            values["ROOTVNODE"]==values["LIVE_ROOTVNODE"] and values["MOUNT"]==values["LIVE_MOUNT"] and
            values["DEVVP"]==values["LIVE_ROOTVP"],"live root vnode/mount/device changed after native mount witness")
    roots=[i for i,line in enumerate(lines) if line.startswith("xnu log: BSD root:")]
    require(len(roots)<=1,"contradictory/duplicate BSD root log")
    if roots:
        match=ROOT_SELECTION.fullmatch(lines[roots[0]])
        require(match is not None and int(match[1])==major and roots[0]>calls[0][0],"native root log contradicts live md0 root")
    # Independent QMP register confirmation from the stopped VM before quit.
    # Kernel CS, CPL0 and raw IF=0 at an exact audited native stop; no guessed user
    # entry, no continue and no syscall/user-execution claim.
    cpus=re.findall(r"^CPU#([0-9]+)\s*$",qmp_registers,re.M)
    rip=re.findall(r"^RIP=([0-9a-fA-F]{16}) RFL=([0-9a-fA-F]{8}) .*?\bCPL=([0-9]+)\b",qmp_registers,re.M)
    cs=re.findall(r"^CS =([0-9a-fA-F]{4}) ",qmp_registers,re.M)
    require(cpus==["0"] and len(rip)==1 and len(cs)==1 and int(rip[0][0],16)==addr and
            int(rip[0][1],16)&0x200==0 and rip[0][2]=="0" and int(cs[0],16)==8,
            "QMP kernel CPU/RIP/selector/physical IF disagree with pre-exec breakpoint")
    return {"proof_symbol":"_linux64_smoke_mockfs_verified","proof_value":1,"filesystem":"mockfs",
            "mount_flags":values["FLAGS"],"root":"md0","rootdev":rootdev,"rootvnode":values["ROOTVNODE"],
            "rootvp":values["DEVVP"],"root_mount":values["MOUNT"],"major":major,"minor":0,
            "host_reads":[{"offset":off,"length":n} for _,_,off,n in calls[1:]],
            "root_log_seen":bool(roots),"native_mount_completed":True,"stop_symbol":stage_symbol,"before_user_exec":True,"user_executed":False}


def gdb_commands(sock, addr, expectations, reads=(), ramdisk=None, mockfs=None, *, pid1_prewake=False,pid1_ring0=False,pid1_ast_entry=False,pid1_bsdinit_entry=False,pid1_entitlement_entry=False,pid1_profile=pid1.ORIGINAL,storage_transport=None):
    # No quit/detach/continue after the breakpoint! The orchestration process
    # holds stdin open and destroys the VM over QMP before releasing GDB.
    require(re.fullmatch(r"/tmp/[A-Za-z0-9_/.-]+", str(sock)), "unsafe UNIX socket path")
    require(sum(map(bool,(pid1_prewake,pid1_ring0,pid1_ast_entry,pid1_bsdinit_entry,pid1_entitlement_entry)))<=1,"PID1 diagnostic modes are mutually exclusive")
    if pid1_entitlement_entry:
        require(ramdisk is None and mockfs is not None and addr==entitlement.STOP and not reads and pid1_profile==entitlement.PROFILE and all(mockfs.get(k)==v for k,v in entitlement.GUARDS.items()),"invalid exact PID1 entitlement breakpoint/guard/read configuration")
    if pid1_bsdinit_entry:
        require(ramdisk is None and mockfs is not None and addr==bsdinit.STOP and not reads and pid1_profile==bsdinit.PROFILE and all(mockfs.get(k)==v for k,v in bsdinit.GUARDS.items()),"invalid exact PID1 BSD init breakpoint/guard/read configuration")
    if pid1_ast_entry:
        require(ramdisk is None and mockfs is not None and addr==ast.STOP and not reads and pid1_profile==ast.profile_for(pid1_profile.sha) and all(mockfs.get(k)==v for k,v in ast.guards(pid1_profile).items()),"invalid exact PID1 AST breakpoint/guard/read configuration")
    if pid1_ring0:
        require(ramdisk is None and mockfs is not None and addr==ring0.STOP and not reads and pid1_profile.host_registration and
                all(mockfs.get(k)==v for k,v in ring0.GUARDS.items()),
                "invalid exact Ring0 breakpoint/guard/read configuration")
    if pid1_prewake:
        require(ramdisk is None and mockfs is not None and addr==pid1_profile.stop and not reads and
                mockfs.get("guard")==pid1_profile.symbols[EXEC_RAMDISK_GUARD] and
                mockfs.get("late_guard")==pid1_profile.symbols[EXEC_RAMDISK_SYMBOL],
                "invalid PID1 pre-wake breakpoint/guard/read configuration")
    if storage_transport is not None:
        require(ramdisk is None and mockfs is None and not any((pid1_prewake,pid1_ring0,pid1_ast_entry,pid1_bsdinit_entry,pid1_entitlement_entry))
                and not expectations and not reads and addr==storage_transport["target"],
                "invalid storage completion configuration")
        storage.validate_layout(storage_transport)
    lines = ["set pagination off", "set confirm off", "set width 0",
             "set architecture i386:x86-64", "set remotetimeout 10",
             f"target remote {sock}", f"hbreak *0x{addr:x}"]
    if storage_transport is not None:
        lines.extend(f"hbreak *0x{guard:x}" for guard in storage_transport["guards"])
    if mockfs is not None:
        require(ramdisk is None,"mutually exclusive disk observations")
        guard=mockfs["guard"]
        require(BASE<=guard<END and guard!=addr,"invalid pre-exec guard breakpoint")
        lines.append(f"hbreak *0x{guard:x}")
        late_guard=mockfs.get("late_guard")
        if late_guard is not None:
            require(BASE<=late_guard<END and late_guard not in (guard,addr),"invalid late pre-exec guard breakpoint")
            lines.append(f"hbreak *0x{late_guard:x}")
        return_guard=mockfs.get("return_guard")
        if return_guard is not None:
            require((pid1_ring0 or pid1_ast_entry or pid1_bsdinit_entry or pid1_entitlement_entry) and BASE<=return_guard<END and return_guard not in (guard,late_guard,addr),
                    "invalid final user-return guard")
            lines.append(f"hbreak *0x{return_guard:x}")
    lines += ["continue", f"if $rip != 0x{addr:x}", r"  echo \nXNUSTAGE:WRONG_RIP\n",
             "else", "  info registers", "  set $xnustage_ok = 1"]
    for spec, a, width, count in reads:
        # Numeric, bounded GDB examine command only; no assignment/guest mutation.
        lines.append(f"  x/{count}{'w' if width == 4 else 'g'}x 0x{a:x}")
    for spec, a, v in expectations:
        lines += [f"  x/wx 0x{a:x}", f"  if *(unsigned int*)0x{a:x} != {v}",
                  "    set $xnustage_ok = 0", "  end"]
    if ramdisk is not None:
        dev, vnode, rootdevice, verified = validate_ramdisk_addresses(ramdisk)
        lines += ["  if $cs != 8", "    set $xnustage_ok = 0", "  end",
                  f"  if *(unsigned int*)0x{verified:x} != 1", "    set $xnustage_ok = 0", "  end",
                  f"  if *(unsigned int*)0x{rootdevice:x} != 0x0030646d", "    set $xnustage_ok = 0", "  end",
                  f'  printf "XNUSTAGE:RAMDISK_VERIFIED 0x%08x\\n", *(unsigned int*)0x{verified:x}',
                  f'  printf "XNUSTAGE:RAMDISK_ROOTDEVICE 0x%08x\\n", *(unsigned int*)0x{rootdevice:x}',
                  f'  printf "XNUSTAGE:RAMDISK_ROOTDEV 0x%08x\\n", *(unsigned int*)0x{dev:x}',
                  f'  printf "XNUSTAGE:RAMDISK_ROOTVNODE 0x%016llx\\n", *(unsigned long long*)0x{vnode:x}']
    if mockfs is not None:
        lines += mockfs_gdb_observations(mockfs)
    if pid1_prewake:
        lines += pid1.observations(pid1_profile)[0]
    if pid1_ring0:
        lines += ring0.observations()[0]
    if pid1_ast_entry:
        lines += ast.observations(pid1_profile)[0]
    if pid1_bsdinit_entry:
        lines += bsdinit.observations()[0]
    if pid1_entitlement_entry:
        lines += entitlement.observations()[0]
    if storage_transport is not None:
        lines += storage.observations(storage_transport)
    lines += ["  if $xnustage_ok", r"    echo \nXNUSTAGE:BREAKPOINT_REACHED\n",
              "  else", r"    echo \nXNUSTAGE:EXPECTATION_FAILED\n", "  end", "end"]
    return "\n".join(lines) + "\n"

def read_marker(log):
    # Exact output line, not a quoted command or a substring of guest data.
    for line in log.read_text(errors="replace").splitlines():
        if line.strip() in MARKERS:
            return line.strip()
    return None

def child_setup(parent):
    """Linux-only: a killed controller must not orphan a running VM."""
    def setup():
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
            os._exit(127)
        resource.setrlimit(resource.RLIMIT_FSIZE, (LIMIT, LIMIT))
    return setup

def spawn(argv, **kwargs):
    return sp.Popen(list(map(str, argv)), start_new_session=True,
                    preexec_fn=child_setup(os.getpid()), **kwargs)

def terminate_exact(proc):
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=3)
    except sp.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)

def work_budget(value, fixture):
    """Bound total setup + guest wait, independently of outer service runtime."""
    if value is None:
        return MAX_WORK_SECONDS if fixture else 120
    require(type(value) is int and 30<=value<=MAX_WORK_SECONDS,
            f"--timeout must be 30..{MAX_WORK_SECONDS} seconds")
    return value

def remaining_timeout(deadline, cap, now=None):
    now=time.monotonic() if now is None else now
    remaining=deadline-now
    require(remaining>0,"overall stage work deadline elapsed")
    return min(cap,remaining)

def bounded_command(argv, env, timeout):
    proc = spawn(argv, env=env, stdin=sp.DEVNULL, stdout=sp.PIPE,
                 stderr=sp.STDOUT, text=True)
    try:
        output = proc.communicate(timeout=timeout)[0]
        require(proc.returncode == 0, f"validation/preparation failed:\n{output}")
        return output
    finally:
        if proc.poll() is None:
            # A private subprocess group: only the compiler/validator we started.
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5)

def wait_socket(path, proc, stop):
    while time.monotonic() < stop:
        require(proc.poll() is None, "QEMU exited while opening debugger sockets")
        if path.is_socket():
            return
        time.sleep(0.05)
    raise RuntimeError("timeout opening private debugger sockets")

class QMP:
    def __init__(self, path, deadline=None):
        self.deadline=deadline
        self.sock = socket.socket(socket.AF_UNIX)
        try:
            self._set_timeout()
            self.sock.connect(str(path))
            self.reader = self.sock.makefile("rb")
            greeting = self._recv()
            require("QMP" in greeting, "bad QMP greeting")
            self.id = 0
            self.command("qmp_capabilities")
        except BaseException:
            self.close()
            raise

    def _set_timeout(self):
        self.sock.settimeout(3 if self.deadline is None else remaining_timeout(self.deadline,3))

    def _recv(self):
        self._set_timeout()
        line = self.reader.readline(1 << 20)
        require(line, "QMP disconnected")
        return json.loads(line)

    def command(self, name, arguments=None):
        self.id += 1
        msg = {"execute": name, "id": self.id}
        if arguments is not None:
            msg["arguments"] = arguments
        self._set_timeout()
        self.sock.sendall(json.dumps(msg).encode() + b"\n")
        while True:
            reply = self._recv()
            if reply.get("id") != self.id:
                continue
            require("error" not in reply, f"QMP {name}: {reply.get('error')}")
            require("return" in reply, "malformed QMP response")
            return reply["return"]

    def close(self):
        if hasattr(self, "reader"):
            self.reader.close()
        self.sock.close()

def stop_and_destroy(vm, qmp, qmp_path):
    """Never release GDB until QEMU is dead. Do not send guest continue."""
    if vm is None or vm.poll() is not None:
        return {}
    evidence = {}
    try:
        cleanup_deadline=time.monotonic()+QMP_CLEANUP_SECONDS
        if qmp is None:
            qmp = QMP(qmp_path,deadline=cleanup_deadline)
        elif isinstance(qmp,QMP):
            qmp.deadline=cleanup_deadline
        evidence["status_before_stop"] = qmp.command("query-status")
        qmp.command("stop")
        evidence["status_after_stop"] = qmp.command("query-status")
        require(evidence["status_after_stop"].get("running") is False,
                "QMP did not confirm stopped VM")
        evidence["registers"] = qmp.command("human-monitor-command",
                                             {"command-line": "info registers"})
        try:
            qmp.command("quit")
        except (RuntimeError, OSError):
            # Some QEMU versions close the monitor before replying to quit.
            pass
        vm.wait(timeout=remaining_timeout(cleanup_deadline,4))
        evidence["qemu_exit"] = vm.returncode
    except Exception as exc:
        evidence["cleanup_error"] = str(exc)
    finally:
        # Even if QMP is unavailable no debugger detach can resume the VM.
        terminate_exact(vm)
        if qmp is not None:
            qmp.close()
    return evidence

def publish_result(path,evidence):
    # Keep the previous complete cleanup record if proof serialization is
    # interrupted by an outer supervisor. Same private directory, atomic rename.
    temp=path.with_suffix(".json.tmp")
    temp.write_text(json.dumps(evidence,indent=2)+"\n")
    os.replace(temp,path)

def interrupted(signum, frame):
    raise KeyboardInterrupt

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="validate inputs/symbols only; no VM or compilation")
    parser.add_argument("--trace", action="store_true", help="optional interrupt/guest-error trace (64 MiB child file limit)")
    fixture=parser.add_mutually_exclusive_group()
    fixture.add_argument("--storage-transport-fixture",action="store_true",help="original generated nonbootable 4MiB GPT/ext2 transport, exact native completion breakpoint before mount or user execution")
    fixture.add_argument("--ramdisk-fixture", action="store_true", help="only generated 64KiB pattern; stop before _vfs_mountroot")
    fixture.add_argument("--exec-ramdisk-fixture", action="store_true", help="only generated static 64KiB Mach-O; certify native MOCKFS then stop at pre-exec _bsdinit_task or earlier _devfs_kernel_mount, no user execution")
    fixture.add_argument("--pid1-prewake-fixture",action="store_true",help="exact audited DEVELOPMENT artifacts only: native MOCKFS and PID1 task/blocked-thread proof, stop just before task wake; new artifact also proves host root registration; no user execution")
    fixture.add_argument("--pid1-ring0-fixture",action="store_true",help="exact audited registered-root artifact only: stop at first native PID1 _task_wait_to_return instruction, verify actual active full CR3; no continuation body, AST or user execution")
    fixture.add_argument("--pid1-ast-entry-fixture",action="store_true",help="exact audited 0040/0041 registered-root artifacts: observe native PID1 _ast_taken_user entry before assertion; original diagnostic records mismatch, patched kernel requires IF=VIF=0; no user execution")
    fixture.add_argument("--pid1-bsdinit-entry-fixture",action="store_true",help="exact audited 0041 artifact: native PID1 _bsdinit_task entry, verify BSD AST caller/active full root before body/load/user execution")
    fixture.add_argument("--pid1-entitlement-entry-fixture",action="store_true",help="exact audited 0041 artifact: read-only native PID1 entitlement-entry diagnosis before body/provider or user execution; requires intact host root journal for full certification")
    parser.add_argument("--symbol", default=None, help="exact XNU text symbol (default _i386_vm_init; ramdisk requires _vfs_mountroot, exec ramdisk allows _bsdinit_task or _devfs_kernel_mount, PID1 pre-wake requires pinned _bsd_utaskbootstrap, Ring0 requires pinned _task_wait_to_return, AST requires pinned _ast_taken_user)")
    parser.add_argument("--timeout",type=int,default=None,metavar="SECONDS",
                        help="overall setup + guest wait deadline 30..130s (default 130 fixtures, 120 other), excluding bounded cleanup")
    parser.add_argument("--expect-u32", action="append", default=[], metavar="SYMBOL[+OFFSET]=VALUE",
                        help="read and compare a guest uint32 while stopped (repeatable)")
    parser.add_argument("--read-u32", action="append", default=[], metavar="SYMBOL[+OFFSET][:COUNT]",
                        help="observe 1..64 guest uint32 words while stopped, read-only (repeatable)")
    parser.add_argument("--read-u64", action="append", default=[], metavar="SYMBOL[+OFFSET][:COUNT]",
                        help="observe 1..64 guest uint64 words while stopped, read-only (repeatable)")
    parser.add_argument("hosted_kernel", type=Path)
    parser.add_argument("sha256")
    parser.add_argument("linux_bzimage", type=Path)
    parser.add_argument("fki", type=Path)
    parser.add_argument("xnu", type=Path)
    opts = parser.parse_args()
    pid1_fixture=opts.pid1_prewake_fixture or opts.pid1_ring0_fixture or opts.pid1_ast_entry_fixture or opts.pid1_bsdinit_entry_fixture or opts.pid1_entitlement_entry_fixture
    exec_fixture=opts.exec_ramdisk_fixture or pid1_fixture
    budget=work_budget(opts.timeout,opts.ramdisk_fixture or exec_fixture or opts.storage_transport_fixture)
    deadline=time.monotonic()+budget
    require(os.geteuid() != 0 and sys.platform == "linux", "run as an ordinary Linux user")
    signal.signal(signal.SIGTERM, interrupted)
    require(re.fullmatch(r"[0-9a-fA-F]{64}", opts.sha256), "expected trusted SHA256")
    expected = opts.sha256.lower()
    pid1_profile=ast.profile_for(expected) if opts.pid1_ast_entry_fixture or opts.pid1_bsdinit_entry_fixture or opts.pid1_entitlement_entry_fixture else pid1.profile_for(expected) if pid1_fixture else pid1.ORIGINAL
    if opts.pid1_entitlement_entry_fixture:
        require(expected==entitlement.SHA,"Entitlement entry requires exact 0041 registered-root kernel SHA")
    if opts.pid1_bsdinit_entry_fixture:
        require(expected==bsdinit.SHA,"BSD init requires exact 0041 registered-root kernel SHA")
    if opts.pid1_ring0_fixture:
        require(expected==ring0.SHA,"Ring0 fixture requires exact audited registered-root kernel SHA")
    firmware, linux, fki, xnu = [p.resolve(strict=True) for p in (opts.hosted_kernel, opts.linux_bzimage, opts.fki, opts.xnu)]
    env = dict(os.environ, LC_ALL="C", DEBUGINFOD_URLS="")
    prepare_mode, opts.symbol = select_stage_mode(opts.ramdisk_fixture, opts.symbol, opts.exec_ramdisk_fixture,opts.pid1_prewake_fixture,opts.pid1_ring0_fixture,opts.pid1_ast_entry_fixture,opts.pid1_bsdinit_entry_fixture,opts.pid1_entitlement_entry_fixture,opts.storage_transport_fixture)
    if opts.storage_transport_fixture:
        require(not (opts.expect_u32 or opts.read_u32 or opts.read_u64 or opts.trace),
                "storage fixture requires only fixed native observations and no trace")
    if pid1_fixture:
        if pid1_profile.host_module_hashes is not None:
            require((sha(fki),sha(xnu))==pid1_profile.host_module_hashes,
                    "PID1 host-registration fixture requires exact paired host modules")
        require(not (opts.expect_u32 or opts.read_u32 or opts.read_u64 or opts.trace),
                "PID1 pre-wake fixture permits only pinned observations and no trace")
    stage_args = [prepare_mode, firmware, expected, linux, fki, xnu]
    check = bounded_command(["bash", HERE/"qemu-smoke.sh", "--check", *stage_args], env, remaining_timeout(deadline,30))
    print(check, end="", flush=True)
    if opts.storage_transport_fixture:
        storage_modules={"fki_x86.ko":storage.module_sha(fki),"xnu_x86.ko":storage.module_sha(xnu)}
    nm = shutil.which("llvm-nm")
    require(nm is not None, "install llvm-nm")
    require(sha(firmware) == expected, "hosted kernel SHA changed before symbol lookup")
    symbols = symbol_map(bounded_command([nm, "--defined-only", "--format=posix", firmware], env, remaining_timeout(deadline,15)))
    require(sha(firmware) == expected, "hosted kernel SHA changed during symbol lookup")
    addr = entitlement.verify_symbols(symbols,resolve,expected) if opts.pid1_entitlement_entry_fixture else bsdinit.verify_symbols(symbols,resolve,expected) if opts.pid1_bsdinit_entry_fixture else ast.verify_symbols(symbols,resolve,expected) if opts.pid1_ast_entry_fixture else ring0.verify_symbols(symbols,resolve,expected) if opts.pid1_ring0_fixture else pid1.verify_symbols(symbols,resolve,expected) if opts.pid1_prewake_fixture else resolve(symbols, opts.symbol, True)
    expectations = [parse_expect(spec, symbols) for spec in opts.expect_u32]
    ramdisk = mockfs = storage_transport = None
    if opts.storage_transport_fixture:
        storage_transport=storage.layout(symbols,resolve)
        require(addr==storage_transport["target"],"storage completion address mismatch")
        storage.verify_kernel(firmware,storage_transport)
        require(sha(firmware)==expected,"storage kernel SHA changed during section validation")
    if opts.ramdisk_fixture:
        expectations.append(parse_expect("_rootdevice=0x0030646d", symbols)) # "md0\0" little-endian
        expectations.append(parse_expect(RAMDISK_WITNESS+"=1",symbols))
        ramdisk=resolve_ramdisk_addresses(symbols)
    if exec_fixture:
        check_exec_generator()
        mockfs=resolve_mockfs_addresses(symbols,opts.symbol,pid1_bsdinit_entry=opts.pid1_bsdinit_entry_fixture)
        print(f"Pre-exec guard: {EXEC_RAMDISK_GUARD}=0x{mockfs['guard']:x}",flush=True)
        if mockfs["late_guard"] is not None:
            guard_name="_return_to_user" if opts.pid1_ast_entry_fixture or opts.pid1_bsdinit_entry_fixture or opts.pid1_entitlement_entry_fixture else "_thread_bootstrap_return" if opts.pid1_ring0_fixture else EXEC_RAMDISK_SYMBOL
            print(f"Late stop guard: {guard_name}=0x{mockfs['late_guard']:x}",flush=True)
        if mockfs.get("return_guard") is not None:
            print(f"Final user-return guard: _ret_to_user=0x{mockfs['return_guard']:x}",flush=True)
        expectations.append(parse_expect("_rootdevice=0x0030646d",symbols))
    reads = ([parse_read(spec, symbols, 4) for spec in opts.read_u32] +
             [parse_read(spec, symbols, 8) for spec in opts.read_u64])
    require(sum(width * count for _, _, width, count in reads) + 4 * len(expectations) + (20 if ramdisk else 0) + (mockfs["bytes"] if mockfs else 0) + (sum(pid1.field_widths(pid1_profile).values()) if opts.pid1_prewake_fixture else 0) + (sum(ring0.FIELDS.values()) if opts.pid1_ring0_fixture else 0) + (sum(ast.FIELDS.values()) if opts.pid1_ast_entry_fixture else 0) + (sum(bsdinit.FIELDS.values()) if opts.pid1_bsdinit_entry_fixture else 0) + (sum(entitlement.FIELDS.values()) if opts.pid1_entitlement_entry_fixture else 0) + (storage.validate_layout(storage_transport) if storage_transport is not None else 0) <= 4096,
            "guest observation exceeds 4096 total bytes")
    stop_label=opts.symbol+f"+0x{pid1_profile.stop-pid1_profile.entry:x}" if opts.pid1_prewake_fixture else opts.symbol
    print(f"Breakpoint: {stop_label}=0x{addr:x}", flush=True)
    for spec, a, width, count in reads:
        print(f"Read-only {spec}: {count} u{width * 8} at 0x{a:x}", flush=True)
    for spec, a, v in expectations:
        print(f"Expected {spec} at 0x{a:x}", flush=True)
    if opts.check:
        print("PASS input/symbol validation only; no VM.")
        return 0
    for tool in ("qemu-system-x86_64", "gdb"):
        require(shutil.which(tool), f"missing {tool}")
    work = Path(tempfile.mkdtemp(prefix="xnustage-", dir="/tmp"))
    env["TMPDIR"] = str(work)
    print("Private stage evidence:", work, flush=True)
    prep = bounded_command(["bash", HERE/"qemu-smoke.sh", "--prepare", *stage_args], env, remaining_timeout(deadline,60))
    (work/"prepare.log").write_text(prep)
    matches = re.findall(r"^Prepared: (.+)$", prep, re.M)
    require(len(matches) == 1, "unexpected initramfs preparation output")
    initramfs = Path(matches[0]).resolve(strict=True)
    require(initramfs.is_relative_to(work) and initramfs.is_file(), "initramfs escaped private work dir")
    require(sha(firmware) == expected, "hosted kernel SHA changed before boot")
    fixture_manifest=check_ramdisk_initramfs(initramfs,expected) if opts.ramdisk_fixture else None
    if opts.storage_transport_fixture:
        fixture_manifest=check_storage_initramfs(initramfs,expected,storage_modules)
    if exec_fixture:
        fixture_manifest=check_exec_ramdisk_initramfs(initramfs,expected)
        fixture_manifest["generated_manifest"]=check_exec_manifest(initramfs.parent/"smoke-exec-manifest.json")
    sock = work/"gdb.sock"
    qmp_path = work/"qmp.sock"
    commands = work/"break.gdb"
    commands.write_text(gdb_commands(sock, addr, expectations, reads, ramdisk, mockfs,pid1_prewake=opts.pid1_prewake_fixture,pid1_ring0=opts.pid1_ring0_fixture,pid1_ast_entry=opts.pid1_ast_entry_fixture,pid1_bsdinit_entry=opts.pid1_bsdinit_entry_fixture,pid1_entitlement_entry=opts.pid1_entitlement_entry_fixture,pid1_profile=pid1_profile,storage_transport=storage_transport))
    evidence = {"kernel_sha256": expected, "symbol": opts.symbol, "address": hex(addr),
                "expectations": expectations, "reads": reads, "work_timeout_seconds":budget}
    if fixture_manifest is not None:
        evidence["storage_transport_fixture" if opts.storage_transport_fixture else "exec_ramdisk_fixture" if exec_fixture else "ramdisk_fixture"]=fixture_manifest
    if opts.pid1_prewake_fixture:
        evidence["pid1_prewake_fixture"]=True
        evidence["stop_instruction"]=stop_label
    if opts.pid1_ring0_fixture:
        evidence["pid1_ring0_fixture"]=True
        evidence["stop_instruction"]=stop_label
    if opts.pid1_ast_entry_fixture:
        evidence["pid1_ast_entry_fixture"]=True
        evidence["stop_instruction"]=stop_label
    if opts.pid1_bsdinit_entry_fixture:
        evidence["pid1_bsdinit_entry_fixture"]=True
        evidence["stop_instruction"]=stop_label
    if opts.pid1_entitlement_entry_fixture:
        evidence["pid1_entitlement_entry_fixture"]=True
        evidence["stop_instruction"]=stop_label
    vm = gdb = qmp = marker = None
    try:
        stop = deadline
        remaining_timeout(stop,1)
        trace_args = ["-d", "int,cpu_reset,guest_errors", "-D", work/"qemu-debug.log"] if opts.trace else []
        with (work/"serial.log").open("wb") as serial:
            vm = spawn(["qemu-system-x86_64", "-no-user-config", "-nodefaults",
                "-machine", "q35,accel=tcg", "-cpu", "Haswell-noTSX", "-smp", "2", "-m", "768M",
                "-display", "none", "-monitor", "none", "-serial", "stdio", "-nic", "none", "-no-reboot",
                "-kernel", linux, "-initrd", initramfs,
                "-append", "console=ttyS0,115200 rdinit=/init loglevel=7 panic=1 panic_on_warn=1 no5lvl",
                "-S", "-gdb", f"unix:{sock},server=on,wait=off", "-qmp", f"unix:{qmp_path},server=on,wait=off",
                *trace_args],
                env=env, stdin=sp.DEVNULL, stdout=serial, stderr=sp.STDOUT)
        wait_socket(qmp_path, vm, stop)
        qmp = QMP(qmp_path,deadline=stop)
        require(qmp.command("query-status").get("running") is False, "QEMU not initially paused")
        if opts.ramdisk_fixture or exec_fixture or opts.storage_transport_fixture:
            disks=qmp.command("query-block")
            require(isinstance(disks,list) and all(isinstance(d,dict) and not d.get("inserted") for d in disks),
                    "ramdisk fixture must not have QEMU block media")
            if opts.storage_transport_fixture:
                require(disks==[],"storage fixture requires zero QEMU block devices")
            evidence["qmp_block_devices"]=disks
        wait_socket(sock, vm, stop)
        with (work/"gdb-stop.log").open("wb") as gout:
            gdb = spawn(["gdb", "-nx", "-nh", "-q", "-iex", "set auto-load off",
                         "-x", commands], env=env, stdin=sp.PIPE, stdout=gout, stderr=sp.STDOUT)
        while time.monotonic() < stop:
            marker = read_marker(work/"gdb-stop.log")
            if marker:
                break
            require(vm.poll() is None and gdb.poll() is None, "QEMU or debugger exited before breakpoint")
            time.sleep(0.10)
        require(marker, "timed out waiting for stage breakpoint")
        evidence["marker"] = marker
        require(vm.poll() is None and gdb.poll() is None, "VM or debugger exited before stop verification")
        require(qmp.command("query-status").get("running") is False, "breakpoint did not stop VM")
        if opts.storage_transport_fixture:
            require(qmp.command("query-block")==[],"unexpected QEMU block devices at storage breakpoint")
    except (Exception, KeyboardInterrupt) as exc:
        evidence["failure"] = str(exc) or "interrupted"
    finally:
        # Protect cleanup from a second SIGTERM/SIGINT. Exact processes only.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        evidence.update(stop_and_destroy(vm, qmp, qmp_path))
        require(vm is None or vm.poll() is not None, "VM remains live; do not release GDB")
        terminate_exact(gdb)
        if gdb is not None and gdb.stdin is not None:
            gdb.stdin.close()
        # Persist cleanup evidence before potentially parsing a large serial
        # trace. An external kill during proof cannot erase the stop record,
        # and such a preliminary result never claims fixture certification.
        publish_result(work/"result.json",evidence)
        if opts.storage_transport_fixture and marker == "XNUSTAGE:BREAKPOINT_REACHED" and "failure" not in evidence:
            try:
                evidence["storage_transport_proof"]=storage.prove((work/"serial.log").read_text(errors="replace"),
                    (work/"gdb-stop.log").read_text(errors="replace"),evidence.get("registers",""),addr,
                    fixture_manifest["sector_sha256"],debugger_observation,DISK_UPCALL,RAMDISK_FAILURE,MARKERS)
            except (RuntimeError,OSError) as exc:
                evidence["failure"]=str(exc)
        if opts.ramdisk_fixture and marker == "XNUSTAGE:BREAKPOINT_REACHED" and "failure" not in evidence:
            try:
                evidence["ramdisk_proof"]=ramdisk_stage_evidence((work/"serial.log").read_text(errors="replace"),
                                                               (work/"gdb-stop.log").read_text(errors="replace"))
            except (RuntimeError,OSError) as exc:
                evidence["failure"]=str(exc)
        if exec_fixture and marker == "XNUSTAGE:BREAKPOINT_REACHED" and "failure" not in evidence:
            try:
                evidence["mockfs_proof"]=mockfs_stage_evidence((work/"serial.log").read_text(errors="replace"),
                    (work/"gdb-stop.log").read_text(errors="replace"),evidence.get("registers",""),addr,opts.symbol,pid1_profile)
                if opts.pid1_prewake_fixture:
                    evidence["pid1_prewake_proof"]=pid1.evidence((work/"gdb-stop.log").read_text(errors="replace"),
                        evidence.get("registers",""),debugger_observation,pid1_profile)
                    if pid1_profile.host_registration:
                        evidence["host_root_acceptance"]=root_acceptance.prove((work/"serial.log").read_text(errors="replace"),evidence["pid1_prewake_proof"])
                if opts.pid1_ring0_fixture:
                    evidence["pid1_ring0_proof"]=ring0.evidence((work/"gdb-stop.log").read_text(errors="replace"),
                        evidence.get("registers",""),debugger_observation)
                    evidence["host_root_acceptance"]=root_acceptance.prove((work/"serial.log").read_text(errors="replace"),
                        evidence["pid1_ring0_proof"],ring0=True)
                if opts.pid1_ast_entry_fixture:
                    evidence["pid1_ast_entry_proof"]=ast.evidence((work/"gdb-stop.log").read_text(errors="replace"),evidence.get("registers",""),debugger_observation,pid1_profile)
                    evidence["host_root_acceptance"]=root_acceptance.prove((work/"serial.log").read_text(errors="replace"),evidence["pid1_ast_entry_proof"],ast=True)
                    ast.require_corrected(evidence["pid1_ast_entry_proof"],evidence["host_root_acceptance"],pid1_profile)
                if opts.pid1_bsdinit_entry_fixture:
                    evidence["pid1_bsdinit_entry_proof"]=bsdinit.evidence((work/"gdb-stop.log").read_text(errors="replace"),evidence.get("registers",""),debugger_observation)
                    evidence["host_root_acceptance"]=root_acceptance.prove((work/"serial.log").read_text(errors="replace"),evidence["pid1_bsdinit_entry_proof"],bsdinit=True)
                    bsdinit.require_bsdinit(evidence["pid1_bsdinit_entry_proof"],evidence["host_root_acceptance"])
                if opts.pid1_entitlement_entry_fixture:
                    # Preserve direct native evidence even if the authoritative
                    # journal is interleaved or incomplete. That failure MUST
                    # remain an overall INCOMPLETE result (no combined PASS).
                    evidence["pid1_entitlement_entry_proof"]=entitlement.evidence((work/"gdb-stop.log").read_text(errors="replace"),evidence.get("registers",""),debugger_observation)
                    evidence["host_root_acceptance"]=root_acceptance.prove((work/"serial.log").read_text(errors="replace"),evidence["pid1_entitlement_entry_proof"],entitlement_entry=True)
                    entitlement.require_entitlement_entry(evidence["pid1_entitlement_entry_proof"],evidence["host_root_acceptance"])
            except (RuntimeError,OSError) as exc:
                evidence["failure"]=str(exc)
        publish_result(work/"result.json",evidence)
    passed = (marker == "XNUSTAGE:BREAKPOINT_REACHED" and "failure" not in evidence
              and "cleanup_error" not in evidence
              and evidence.get("status_before_stop", {}).get("running") is False
              and evidence.get("status_after_stop", {}).get("running") is False
              and evidence.get("qemu_exit") == 0)
    if opts.storage_transport_fixture and passed:
        require(evidence.get("storage_transport_proof",{}).get("before_mount") is True,"missing native storage transport proof")
        print("PASS: native md0 DKIOC geometry, exact GPT/ext2 sectors and EOF residual; stopped before mount or any user execution.",work)
    elif opts.ramdisk_fixture and passed:
        require(evidence.get("ramdisk_proof",{}).get("before_mount") is True,"missing pre-mount proof")
        print("PASS: native md0 first/last sector proof and root selection; stopped before vfs_mountroot, no filesystem mounted.",work)
    elif opts.pid1_entitlement_entry_fixture and passed:
        require(evidence.get("mockfs_proof",{}).get("before_user_exec") is True,"missing native mount proof")
        require(evidence.get("pid1_entitlement_entry_proof",{}).get("entitlement_entry") is True,"missing native entitlement entry proof")
        require(evidence.get("host_root_acceptance",{}).get("host_verified") is True,"missing active native PID1 roots")
        print("PASS 0041 native entitlement-entry diagnosis: missing AMFI interface and exact caller, stopped before query or user execution.",work)
    elif opts.pid1_bsdinit_entry_fixture and passed:
        require(evidence.get("mockfs_proof",{}).get("before_user_exec") is True,"missing native mount proof")
        require(evidence.get("pid1_bsdinit_entry_proof",{}).get("bsdinit_entry") is True,"missing native BSD init entry proof")
        require(evidence.get("host_root_acceptance",{}).get("host_verified") is True,"missing active native PID1 roots")
        print("PASS 0041 native BSD init entered under registered full root, before init body/load or any user execution.",work)
    elif opts.pid1_ast_entry_fixture and passed:
        require(evidence.get("mockfs_proof",{}).get("before_user_exec") is True,"missing native mount proof")
        require(evidence.get("pid1_ast_entry_proof",{}).get("ast_entry") is True,"missing exact native PID1 AST entry proof")
        require(evidence.get("host_root_acceptance",{}).get("host_verified") is True,"missing exact host acceptance of active native PID1 roots")
        proof=evidence["pid1_ast_entry_proof"]
        mode="0041 correction" if pid1_profile==ast.FIXED else "original diagnostic"
        print(f"PASS {mode}: stopped at native PID1 AST entry before assertion/body or any user execution; raw IF={proof['hardware_if']}, virtual IF={proof['virtual_if']} (BSP slot {proof['virtual_if_slot']}); interrupt assertion would {'PASS' if proof['ast_interrupt_assertion_would_pass'] else 'FAIL'}, not executed.",work)
    elif opts.pid1_ring0_fixture and passed:
        require(evidence.get("mockfs_proof",{}).get("before_user_exec") is True,"missing native mount proof")
        require(evidence.get("pid1_ring0_proof",{}).get("ring0_scheduled") is True,"missing scheduled Ring0 PID1 proof")
        require(evidence.get("host_root_acceptance",{}).get("host_verified") is True,"missing exact host acceptance of active native PID1 roots")
        print("PASS: native PID1 first Ring0 continuation entered under independently host-registered full CR3 in owned RAM; stopped before continuation body, AST or any user execution.",work)
    elif opts.pid1_prewake_fixture and passed:
        require(evidence.get("mockfs_proof",{}).get("before_user_exec") is True,"missing native mount proof")
        require(evidence.get("pid1_prewake_proof",{}).get("before_wake") is True,"missing PID1 pre-wake proof")
        if pid1_profile.host_registration:
            require(evidence.get("host_root_acceptance",{}).get("host_verified") is True,"missing exact host acceptance of native PID1 roots")
            print("PASS: native MOCKFS mounted; PID1 task/blocked thread and independently host-verified pmap roots created within exact owned arena, stopped before native final wake/CR3 switch. No user program executed.",work)
        else:
            print("PASS: native MOCKFS mounted; PID1 task/blocked thread and independent pmap created, stopped before native final wake/CR3 switch. No user program executed.",work)
    elif opts.exec_ramdisk_fixture and passed:
        require(evidence.get("mockfs_proof",{}).get("before_user_exec") is True,"missing native mount proof")
        print(f"PASS: native read-only MOCKFS mounted on md0; stopped at {opts.symbol} before loading PID 1. No user program executed.",work)
    else:
        print("PASS: verified hardware breakpoint and powered off while stopped." if passed
              else "INCOMPLETE: no certified stage stop; inspect evidence.", work)
    return 0 if passed else 1

if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, OSError, sp.SubprocessError, KeyboardInterrupt) as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        sys.exit(1)
