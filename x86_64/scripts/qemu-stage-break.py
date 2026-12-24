#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded, isolated XNU stage-break diagnostic. Never load host modules."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import shutil
import signal
import socket
import subprocess as sp
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
LIMIT = 64 * 1024 * 1024
BASE = 0xffffff8000000000
END = BASE + (1 << 32)
MARKERS = {
    "XNUSTAGE:BREAKPOINT_REACHED": True,
    "XNUSTAGE:WRONG_RIP": False,
    "XNUSTAGE:EXPECTATION_FAILED": False,
}
RAMDISK_SYMBOL = "_vfs_mountroot"
RAMDISK_WITNESS = "_linux64_smoke_ramdisk_verified"
RAMDISK_FILE = "lib/firmware/xnulinux-smoke-ramdisk.bin"
RAMDISK_MARKER = "xnulinux-smoke-ramdisk"
RAMDISK_ENTRIES = {"dev", "proc", "sys", "home", "home/spotlight", "dev/console", "init",
    "xnulinux-smoke-initramfs", "fki_x86.ko", "xnu_x86.ko", "lib", "lib/firmware",
    "lib/firmware/xnulinux-hosted-real.kernel", "xnulinux-smoke-real", RAMDISK_FILE, RAMDISK_MARKER}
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

def select_stage_mode(ramdisk_fixture, symbol):
    """The only opt-in disk mode is a pre-mount hardware stop."""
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


def check_ramdisk_initramfs(path, expected):
    """Check exact names and original generated read-only bytes; no host
    disk path, extraction or block-device access. Re-hash archived XNU."""
    size = path.stat().st_size
    require(0 < size <= 256 * 1024 * 1024, "bad ramdisk initramfs size")
    found = set()
    firmware_sha = fixture_sha = None
    pattern = bytes((i*37 + (i >> 9)*11 + 0x5a) & 255 for i in range(65536))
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
            if name == "TRAILER!!!":
                require(n==0 and found==RAMDISK_ENTRIES and firmware_sha==expected and fixture_sha is not None,
                        "missing fixture, unexpected archive content, or kernel SHA mismatch")
                require(not any(f.read()), "extra data after cpio trailer")
                return {"entries": sorted(found), "size": len(pattern), "sha256": fixture_sha}
            require(name in RAMDISK_ENTRIES and name not in found, f"unexpected/duplicate fixture archive entry: {name}")
            found.add(name)
            if name == RAMDISK_FILE:
                require(mode & 0o170000 == 0o100000 and mode & 0o222 == 0 and n == len(pattern),
                        "fixture is not exact read-only regular 64KiB payload")
                payload=f.read(n)
                require(payload == pattern, "ramdisk fixture pattern mismatch")
                fixture_sha=hashlib.sha256(payload).hexdigest()
            elif name == RAMDISK_MARKER:
                require(mode & 0o170000 == 0o100000 and mode & 0o222 == 0 and n == 0, "bad explicit ramdisk marker")
            elif name == "lib/firmware/xnulinux-hosted-real.kernel":
                require(mode & 0o170000 == 0o100000,"hosted kernel is not an archive regular file")
                digest=hashlib.sha256()
                while n:
                    chunk=f.read(min(n,1024*1024))
                    require(chunk,"truncated hosted kernel archive entry")
                    digest.update(chunk); n-=len(chunk)
                firmware_sha=digest.hexdigest()
            else:
                f.seek(n,os.SEEK_CUR)
            pad()


DISK_UPCALL = re.compile(r"^\[\s*[0-9]+\.[0-9]{6}\]\[\s*T[0-9]+\] upcall: call=(99[45]) a1=0x([0-9a-f]+) a2=0x([0-9a-f]+) preempt=0x0 nmi=0 irqoff=0$")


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

    def observation(name,width):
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

    markers=[line.strip() for line in debugger_text.splitlines() if line.strip() in MARKERS]
    require(markers==["XNUSTAGE:BREAKPOINT_REACHED"],"missing or contradictory stopped-breakpoint verdict")
    verified=observation("XNUSTAGE:RAMDISK_VERIFIED",8)
    rootdevice=observation("XNUSTAGE:RAMDISK_ROOTDEVICE",8)
    rootdev=observation("XNUSTAGE:RAMDISK_ROOTDEV",8)
    rootvnode=observation("XNUSTAGE:RAMDISK_ROOTVNODE",16)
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


def gdb_commands(sock, addr, expectations, reads=(), ramdisk=None):
    # No quit/detach/continue after the breakpoint! The orchestration process
    # holds stdin open and destroys the VM over QMP before releasing GDB.
    require(re.fullmatch(r"/tmp/[A-Za-z0-9_/.-]+", str(sock)), "unsafe UNIX socket path")
    lines = ["set pagination off", "set confirm off", "set width 0",
             "set architecture i386:x86-64", "set remotetimeout 10",
             f"target remote {sock}", f"hbreak *0x{addr:x}", "continue",
             f"if $rip != 0x{addr:x}", r"  echo \nXNUSTAGE:WRONG_RIP\n",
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
    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(3)
        try:
            self.sock.connect(str(path))
            self.reader = self.sock.makefile("rb")
            greeting = self._recv()
            require("QMP" in greeting, "bad QMP greeting")
            self.id = 0
            self.command("qmp_capabilities")
        except BaseException:
            self.close()
            raise

    def _recv(self):
        line = self.reader.readline(1 << 20)
        require(line, "QMP disconnected")
        return json.loads(line)

    def command(self, name, arguments=None):
        self.id += 1
        msg = {"execute": name, "id": self.id}
        if arguments is not None:
            msg["arguments"] = arguments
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
        if qmp is None:
            qmp = QMP(qmp_path)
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
        vm.wait(timeout=4)
        evidence["qemu_exit"] = vm.returncode
    except Exception as exc:
        evidence["cleanup_error"] = str(exc)
    finally:
        # Even if QMP is unavailable no debugger detach can resume the VM.
        terminate_exact(vm)
        if qmp is not None:
            qmp.close()
    return evidence

def interrupted(signum, frame):
    raise KeyboardInterrupt

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="validate inputs/symbols only; no VM or compilation")
    parser.add_argument("--trace", action="store_true", help="optional interrupt/guest-error trace (64 MiB child file limit)")
    parser.add_argument("--ramdisk-fixture", action="store_true", help="only generated 64KiB read-only RAM disk; stop at _vfs_mountroot before mount")
    parser.add_argument("--symbol", default=None, help="exact XNU text symbol (default _i386_vm_init; ramdisk requires _vfs_mountroot)")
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
    require(os.geteuid() != 0 and sys.platform == "linux", "run as an ordinary Linux user")
    signal.signal(signal.SIGTERM, interrupted)
    require(re.fullmatch(r"[0-9a-fA-F]{64}", opts.sha256), "expected trusted SHA256")
    expected = opts.sha256.lower()
    firmware, linux, fki, xnu = [p.resolve(strict=True) for p in (opts.hosted_kernel, opts.linux_bzimage, opts.fki, opts.xnu)]
    env = dict(os.environ, LC_ALL="C", DEBUGINFOD_URLS="")
    prepare_mode, opts.symbol = select_stage_mode(opts.ramdisk_fixture, opts.symbol)
    stage_args = [prepare_mode, firmware, expected, linux, fki, xnu]
    check = bounded_command(["bash", HERE/"qemu-smoke.sh", "--check", *stage_args], env, 30)
    print(check, end="", flush=True)
    nm = shutil.which("llvm-nm")
    require(nm is not None, "install llvm-nm")
    require(sha(firmware) == expected, "hosted kernel SHA changed before symbol lookup")
    symbols = symbol_map(bounded_command([nm, "--defined-only", "--format=posix", firmware], env, 15))
    require(sha(firmware) == expected, "hosted kernel SHA changed during symbol lookup")
    addr = resolve(symbols, opts.symbol, True)
    expectations = [parse_expect(spec, symbols) for spec in opts.expect_u32]
    ramdisk = None
    if opts.ramdisk_fixture:
        expectations.append(parse_expect("_rootdevice=0x0030646d", symbols)) # "md0\0" little-endian
        expectations.append(parse_expect(RAMDISK_WITNESS+"=1",symbols))
        ramdisk=resolve_ramdisk_addresses(symbols)
    reads = ([parse_read(spec, symbols, 4) for spec in opts.read_u32] +
             [parse_read(spec, symbols, 8) for spec in opts.read_u64])
    require(sum(width * count for _, _, width, count in reads) + 4 * len(expectations) + (20 if ramdisk else 0) <= 4096,
            "guest observation exceeds 4096 total bytes")
    print(f"Breakpoint: {opts.symbol}=0x{addr:x}", flush=True)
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
    prep = bounded_command(["bash", HERE/"qemu-smoke.sh", "--prepare", *stage_args], env, 60)
    (work/"prepare.log").write_text(prep)
    matches = re.findall(r"^Prepared: (.+)$", prep, re.M)
    require(len(matches) == 1, "unexpected initramfs preparation output")
    initramfs = Path(matches[0]).resolve(strict=True)
    require(initramfs.is_relative_to(work) and initramfs.is_file(), "initramfs escaped private work dir")
    require(sha(firmware) == expected, "hosted kernel SHA changed before boot")
    fixture_manifest=check_ramdisk_initramfs(initramfs,expected) if opts.ramdisk_fixture else None
    sock = work/"gdb.sock"
    qmp_path = work/"qmp.sock"
    commands = work/"break.gdb"
    commands.write_text(gdb_commands(sock, addr, expectations, reads, ramdisk))
    evidence = {"kernel_sha256": expected, "symbol": opts.symbol, "address": hex(addr),
                "expectations": expectations, "reads": reads}
    if fixture_manifest is not None:
        evidence["ramdisk_fixture"]=fixture_manifest
    vm = gdb = qmp = marker = None
    try:
        stop = time.monotonic() + (180 if opts.ramdisk_fixture else 120)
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
        qmp = QMP(qmp_path)
        require(qmp.command("query-status").get("running") is False, "QEMU not initially paused")
        if opts.ramdisk_fixture:
            disks=qmp.command("query-block")
            require(isinstance(disks,list) and all(isinstance(d,dict) and not d.get("inserted") for d in disks),
                    "ramdisk fixture must not have QEMU block media")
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
        if opts.ramdisk_fixture and marker == "XNUSTAGE:BREAKPOINT_REACHED" and "failure" not in evidence:
            try:
                evidence["ramdisk_proof"]=ramdisk_stage_evidence((work/"serial.log").read_text(errors="replace"),
                                                               (work/"gdb-stop.log").read_text(errors="replace"))
            except (RuntimeError,OSError) as exc:
                evidence["failure"]=str(exc)
        (work/"result.json").write_text(json.dumps(evidence, indent=2)+"\n")
    passed = (marker == "XNUSTAGE:BREAKPOINT_REACHED" and "failure" not in evidence
              and "cleanup_error" not in evidence
              and evidence.get("status_before_stop", {}).get("running") is False
              and evidence.get("status_after_stop", {}).get("running") is False
              and evidence.get("qemu_exit") == 0)
    if opts.ramdisk_fixture and passed:
        require(evidence.get("ramdisk_proof",{}).get("before_mount") is True,"missing pre-mount proof")
        print("PASS: native md0 first/last sector proof and root selection; stopped before vfs_mountroot, no filesystem mounted.",work)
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
