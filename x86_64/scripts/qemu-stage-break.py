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

def gdb_commands(sock, addr, expectations, reads=()):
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
    parser.add_argument("--symbol", default="_i386_vm_init", help="exact XNU text symbol (default stops before VM allocation)")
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
    stage_args = ["--real", firmware, expected, linux, fki, xnu]
    check = bounded_command(["bash", HERE/"qemu-smoke.sh", "--check", *stage_args], env, 30)
    print(check, end="", flush=True)
    nm = shutil.which("llvm-nm")
    require(nm is not None, "install llvm-nm")
    require(sha(firmware) == expected, "hosted kernel SHA changed before symbol lookup")
    symbols = symbol_map(bounded_command([nm, "--defined-only", "--format=posix", firmware], env, 15))
    require(sha(firmware) == expected, "hosted kernel SHA changed during symbol lookup")
    addr = resolve(symbols, opts.symbol, True)
    expectations = [parse_expect(spec, symbols) for spec in opts.expect_u32]
    reads = ([parse_read(spec, symbols, 4) for spec in opts.read_u32] +
             [parse_read(spec, symbols, 8) for spec in opts.read_u64])
    require(sum(width * count for _, _, width, count in reads) + 4 * len(expectations) <= 4096,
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
    sock = work/"gdb.sock"
    qmp_path = work/"qmp.sock"
    commands = work/"break.gdb"
    commands.write_text(gdb_commands(sock, addr, expectations, reads))
    evidence = {"kernel_sha256": expected, "symbol": opts.symbol, "address": hex(addr),
                "expectations": expectations, "reads": reads}
    vm = gdb = qmp = marker = None
    try:
        stop = time.monotonic() + 120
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
        (work/"result.json").write_text(json.dumps(evidence, indent=2)+"\n")
    passed = (marker == "XNUSTAGE:BREAKPOINT_REACHED" and "failure" not in evidence
              and "cleanup_error" not in evidence
              and evidence.get("status_before_stop", {}).get("running") is False
              and evidence.get("status_after_stop", {}).get("running") is False
              and evidence.get("qemu_exit") == 0)
    print("PASS: verified hardware breakpoint and powered off while stopped." if passed
          else "INCOMPLETE: no certified stage stop; inspect evidence.", work)
    return 0 if passed else 1

if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, OSError, sp.SubprocessError, KeyboardInterrupt) as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        sys.exit(1)
