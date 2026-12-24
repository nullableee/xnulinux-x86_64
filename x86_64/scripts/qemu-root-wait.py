#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded diskless root-discovery stability observation, not a macOS boot test.

Reuse the conservative real initramfs and private QMP/GDB lifecycle. Hardware
breakpoints certify IOFindBSDRoot entry and two later native guest timer
observations. The ordinary missing-root interval is not shortened or faked.
No host modules, host disk images, guest networking, full interrupt trace,
or guest memory writes. A successful result explicitly means no root device.
"""
import argparse
import collections
from dataclasses import dataclass, field
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import struct
import subprocess as sp
import sys
import tempfile
import time

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('xnustage', HERE/'qemu-stage-break.py')
stage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stage)
require = stage.require
ROOT_SYMBOL = '_IOFindBSDRoot'
TIMER_SYMBOL = '_linux64_x86_timer'
# Native linux64 ABI counter indices. Slot 3 HOST_IDLE isn't incremented by
# the current guest. MACHINE_IDLE, SWITCHES and RTCLOCK actually are.
DATA_SYMBOLS = {'_linux64_dbg': 128, '_sched_tick': 4, '_rootvnode': 8,
                '_rootdev': 4, '_max_ncpus': 4, '_max_cpus_from_firmware': 4}
WAIT_LINE = 'xnu log: Still waiting for root device'
MATCH_PREFIX = 'xnu log: Waiting on '
MIN_WAIT_GAP = 30.0  # DEVELOPMENT source interval is 60s; reject rapid duplicates.
FATAL = re.compile(r'(?i)(?:\bLINUX64: unhandled\b|\bxnu(?::| log:)\s*panic:|Kernel panic - not syncing:|'
                   r'xnu86: vstart returned\s+(?:-|[1-9])|XNUSMOKE:REAL_LOAD_RETURN|'
                   r'XNUSMOKE:REAL_OBSERVER_(?:FAILED|END)|XNUSMOKE:REAL_FILE_RELAY_CAPPED|'
                   r'\bbounded (?:RANDOM|WALLCLOCK|AES|RAMDISK|DISK|READ|SIZE) rejected\b|'
                   r'\bTriple fault\b|\brcu:.*stall)')
ROOT_FOUND = re.compile(r'^xnu log: (?:Got boot device\b|setconf: IOFindBSDRoot returned an error|'
                        r'BSD root:|Root device mounted|Failed to mount root device)')
LIVE = re.compile(r'^XNUSMOKE:REAL_LIVE .*?\bupcalls=(\d+)\b.*?\bdropped=(\d+)\s*$')
UPCALL = re.compile(r'^upcall#(\d+) call=(\d+) .*?$')
PHASE_DROP = re.compile(r'^phase: .*?\bdropped=(\d+)\s*$')
DISKLESS_ENTRIES = {
    'dev','proc','sys','home','home/spotlight','dev/console','init',
    'xnulinux-smoke-initramfs','fki_x86.ko','xnu_x86.ko','lib','lib/firmware',
    'lib/firmware/xnulinux-hosted-real.kernel','xnulinux-smoke-real',
}



def check_diskless_initramfs(path, expected):
    """Strictly inventory the generated newc stream, not just QEMU disks.
    No opt-in RAM disk or other firmware file may be present, and the exact
    archived kernel hash must still match. No extraction to the host."""
    found = set()
    firmware_sha = None
    limit = path.stat().st_size
    require(0 < limit <= 256 * 1024 * 1024, 'initramfs size outside bound')
    with path.open('rb') as f:
        def padding():
            size = (-f.tell()) & 3
            require(f.read(size) == b'\0' * size, 'malformed newc padding')
        while True:
            header = f.read(110)
            require(len(header) == 110 and header[:6] == b'070701' and
                    re.fullmatch(rb'[0-9a-fA-F]{104}', header[6:]), 'malformed newc header')
            fields = [int(header[i:i+8],16) for i in range(6,110,8)]
            mode, size, namesize = fields[1], fields[6], fields[11]
            require(1 <= namesize <= 512 and size <= limit, 'bad newc size/name')
            rawname = f.read(namesize)
            require(len(rawname)==namesize and rawname[-1:]==b'\0' and b'\0' not in rawname[:-1], 'bad newc name')
            name = rawname[:-1].decode('ascii')
            padding()
            require(size <= limit - f.tell(), 'newc payload outside archive')
            if name == 'TRAILER!!!':
                require(size==0 and found==DISKLESS_ENTRIES and firmware_sha==expected, 'incomplete diskless initramfs or kernel hash mismatch')
                require(not any(f.read()), 'excess data after newc trailer')
                break
            require(name in DISKLESS_ENTRIES and name not in found, f'unexpected or duplicate initramfs entry: {name}')
            found.add(name)
            if name == 'lib/firmware/xnulinux-hosted-real.kernel':
                require(mode & 0o170000 == 0o100000, 'kernel archive entry not regular file')
                dig = hashlib.sha256()
                remaining = size
                while remaining:
                    chunk = f.read(min(remaining, 1024*1024))
                    require(chunk, 'truncated archived kernel')
                    dig.update(chunk); remaining -= len(chunk)
                firmware_sha = dig.hexdigest()
            else:
                f.seek(size, os.SEEK_CUR)
            padding()
    return sorted(found)


class Deadline(RuntimeError):
    pass


@dataclass
class SerialEvidence:
    matches: list = field(default_factory=list)
    waits: list = field(default_factory=list)
    faults: list = field(default_factory=list)
    root_found: list = field(default_factory=list)
    upcalls: int = 0
    dropped: int = 0
    live_seen: bool = False
    idle_calls: int = 0
    idle_last: int = 0
    resume_entry: float | None = None

    def line(self, line, stamp):
        """Only complete lines from this private serial stream are evidence."""
        line = line.rstrip('\r')
        if line.startswith(MATCH_PREFIX) and len(line) > len(MATCH_PREFIX):
            self.matches.append({'time': stamp, 'text': line[:512]})
        if line == WAIT_LINE:
            self.waits.append(stamp)
        if FATAL.search(line):
            self.faults.append({'time': stamp, 'text': line[:512]})
        if ROOT_FOUND.search(line):
            self.root_found.append({'time': stamp, 'text': line[:512]})
        m = LIVE.fullmatch(line)
        if m:
            self.live_seen = True
            count, dropped = map(int, m.groups())
            self.upcalls = max(self.upcalls, count)
            self.dropped = max(self.dropped, dropped)
        m = PHASE_DROP.fullmatch(line)
        if m:
            self.dropped = max(self.dropped, int(m.group(1)))
        m = UPCALL.fullmatch(line)
        if m:
            count, call = map(int, m.groups())
            self.upcalls = max(self.upcalls, count)
            if call == 810 and count > self.idle_last:
                self.idle_last = count
                self.idle_calls += 1

    def assert_clean(self):
        require(not self.faults, f'fatal guest evidence: {self.faults[-1:] or None}')
        require(not self.root_found, f'unexpected root device evidence: {self.root_found[-1:] or None}')
        require(self.dropped == 0, 'FKI live trace reports dropped records')


class SerialTail:
    def __init__(self, path, evidence, start):
        self.path = path
        self.evidence = evidence
        self.start = start
        self.offset = 0
        self.pending = b''

    def refresh(self):
        try:
            with self.path.open('rb') as f:
                f.seek(0, os.SEEK_END)
                require(f.tell() >= self.offset, 'serial evidence was truncated')
                f.seek(self.offset)
                data = f.read(1024 * 1024)
                self.offset += len(data)
        except FileNotFoundError:
            return
        self.pending += data
        # No partial lines or substring matching; cap a malformed stream.
        lines = self.pending.split(b'\n')
        self.pending = lines.pop()
        require(len(self.pending) <= 64 * 1024, 'oversize partial serial line')
        now = time.monotonic() - self.start
        for line in lines:
            require(len(line) <= 64 * 1024, 'oversize serial line')
            self.evidence.line(line.decode('utf-8', errors='replace'), now)


class MI:
    """Minimal tokenized GDB/MI controller over pipes; no guest eval writes."""
    def __init__(self, proc, log, heartbeat):
        self.proc = proc
        self.log = log
        self.heartbeat = heartbeat
        self.seq = 0
        self.selector = selectors.DefaultSelector()
        self.selector.register(proc.stdout, selectors.EVENT_READ)
        self.pending = b''
        self.results = {}
        self.stops = collections.deque()

    def pump(self, deadline):
        self.heartbeat()
        if time.monotonic() >= deadline:
            raise Deadline('deadline waiting for GDB/MI')
        require(self.proc.poll() is None, 'GDB exited while VM is live')
        if not self.selector.select(min(0.20, max(0, deadline - time.monotonic()))):
            return
        data = os.read(self.proc.stdout.fileno(), 65536)
        require(data, 'GDB/MI closed output unexpectedly')
        self.log.write(data)
        self.log.flush()
        require(self.log.tell() <= stage.LIMIT, 'GDB log exceeded bound')
        self.pending += data
        lines = self.pending.split(b'\n')
        self.pending = lines.pop()
        require(len(self.pending) <= 1024 * 1024, 'oversize GDB/MI record')
        for raw in lines:
            line = raw.decode('utf-8', errors='replace').rstrip('\r')
            m = re.fullmatch(r'(\d+)\^(.*)', line)
            if m:
                token = int(m.group(1))
                require(token not in self.results, 'duplicate GDB/MI reply')
                self.results[token] = m.group(2)
            elif line.startswith('*stopped,'):
                self.stops.append(line)

    def command(self, command, deadline, accepted=('done',)):
        require('\n' not in command and '\r' not in command, 'unsafe GDB command')
        self.seq += 1
        token = self.seq
        self.proc.stdin.write(f'{token}{command}\n'.encode('ascii'))
        self.proc.stdin.flush()
        while token not in self.results:
            self.pump(deadline)
        result = self.results.pop(token)
        status = result.split(',', 1)[0]
        require(status in accepted, f'GDB {command}: {result[:2048]}')
        return result

    def wait_stop(self, deadline):
        while not self.stops:
            self.pump(deadline)
        stop = self.stops.popleft()
        require(not self.stops, 'multiple unexpected GDB stop events')
        return stop

    def insert_hw(self, addr, deadline):
        reply = self.command(f'-break-insert -h *0x{addr:x}', deadline)
        m = re.search(r'\bbkpt=\{number="(\d+)",type="hw breakpoint",[^}]*\baddr="(0x[0-9a-fA-F]+)"', reply)
        require(m and int(m.group(2), 16) == addr, f'not an exact hardware breakpoint: {reply}')
        return int(m.group(1))

    def delete(self, number, deadline):
        self.command(f'-break-delete {number}', deadline)

    def resume(self, deadline):
        require(not self.stops, 'unexpected queued GDB stop before continue')
        self.command('-exec-continue --all', deadline, ('running',))

    def interrupt(self, deadline):
        require(not self.stops, 'unexpected GDB stop before requested interrupt')
        self.command('-exec-interrupt --all', deadline)
        stop = self.wait_stop(deadline)
        require('reason="signal-received"' in stop and 'signal-name="SIGINT"' in stop,
                f'not the requested debugger interrupt: {stop[:1024]}')
        return stop

    def register(self, name, deadline):
        require(name in ('rip', 'cs', 'cr3'), 'unapproved guest register')
        reply = self.command(f'-data-evaluate-expression "${name}"', deadline)
        return parse_register(reply,name)

    def memory(self, address, width, deadline):
        require(stage.BASE <= address < stage.END and 0 < width <= 128 and address + width <= stage.END,
                'unapproved guest observation')
        reply = self.command(f'-data-read-memory-bytes 0x{address:x} {width}', deadline)
        return parse_memory(reply, address, width)

    def close(self):
        self.selector.close()


def parse_register(reply, name=None):
    m = re.fullmatch(r'done,value="(0x[0-9a-fA-F]+|[0-9]+)(?: [^"\r\n]*)?"', reply)
    if m:
        val = m.group(1)
        return int(val, 16 if val.startswith('0x') else 10)
    # QEMU's CR3 register description is a GDB flags type. GDB/MI may
    # print *only* its decoded fields, observed on real hardware-breakpoint
    # stop as `[ PDBR=77446 PCID=0 ]`. Decode that exact bounded form rather
    # than guessing any absent register. sample() still independently
    # compares the reconstructed value with CPU0's raw QMP CR3 and rejects
    # unsupported nonzero PCID or unaligned root.
    if name == 'cr3':
        flags = re.fullmatch(r'done,value="\[ PDBR=(\d{1,13}) PCID=(\d{1,4}) \]"', reply)
        if flags:
            base, pcid = map(int, flags.groups())
            require(0 < base < (1<<40) and pcid < (1<<12), 'CR3 decoded fields outside architectural bounds')
            return (base << 12) | pcid
    raise RuntimeError(f'invalid guest register reply: {reply[:512]}')


def parse_memory(reply, address, width):
    m = re.fullmatch(r'done,memory=\[\{begin="(0x[0-9a-fA-F]+)",offset="(0x[0-9a-fA-F]+)",end="(0x[0-9a-fA-F]+)",contents="([0-9a-fA-F]+)"\}\]', reply)
    require(m, 'invalid/partial GDB memory reply')
    begin, offset, end = (int(m.group(i), 16) for i in (1, 2, 3))
    contents = bytes.fromhex(m.group(4))
    require(begin == address and offset == 0 and end == address + width and len(contents) == width,
            'GDB read returned incorrect address/size')
    return contents


def qmp_stopped(qmp):
    status = qmp.command('query-status')
    require(status.get('running') is False, 'QEMU not stopped for observation')
    return status


def qmp_cpu0_identity(qmp):
    # The current QMP human monitor defaults to CPU0; independently match
    # its actual RIP/CS/CR3 to the GDB stop, and retain only those scalars.
    raw = qmp.command('human-monitor-command', {'command-line': 'info registers'})
    require(re.search(r'^CPU#0\s*$', raw, re.M), 'QMP selected the wrong CPU')
    regs = {}
    for key in ('RIP', 'CS', 'CR3'):
        m = re.search(r'\b' + key + r'\s*=([0-9a-fA-F]+)', raw)
        require(m, f'missing QMP register {key}')
        regs[key.lower()] = int(m.group(1), 16)
    return regs


def sample(mi, qmp, addresses, stop, bp, symbol, serial, tail, deadline, start, ordinal):
    require(re.search(r'\breason="breakpoint-hit"', stop) and re.search(r'\bbkptno="' + str(bp) + r'"', stop),
            f'wrong breakpoint stop: {stop[:768]}')
    status = qmp_stopped(qmp)
    regs = {name: mi.register(name, deadline) for name in ('rip', 'cs', 'cr3')}
    require(regs['rip'] == addresses[symbol] and regs['cs'] == 8 and regs['cr3'] != 0 and regs['cr3'] & 4095 == 0,
            'not the exact hosted kernel breakpoint/CR3')
    require(qmp_cpu0_identity(qmp) == regs, 'GDB stop not the pinned guest CPU0')
    vals = {name: mi.memory(addresses[name], width, deadline) for name,width in DATA_SYMBOLS.items()}
    counters = struct.unpack('<16Q', vals['_linux64_dbg'])
    u32 = lambda n: struct.unpack('<I', vals[n])[0]
    u64 = lambda n: struct.unpack('<Q', vals[n])[0]
    tail.refresh(); serial.assert_clean()
    require(u32('_max_ncpus') == u32('_max_cpus_from_firmware') == 1, 'guest not a single BSP')
    require(u64('_rootvnode') == 0, 'diskless root vnode unexpectedly exists')
    result = {'ordinal': ordinal, 'symbol': symbol, 'time': time.monotonic()-start,
              'registers': regs, 'qmp_status': status, 'rootvnode': u64('_rootvnode'),
              'rootdev': u32('_rootdev'), 'timer_pops': counters[7], 'machine_idle': counters[1],
              'switches': counters[4], 'sched_tick': u32('_sched_tick'),
              'upcalls': serial.upcalls, 'idle_calls': serial.idle_calls, 'live_seen': serial.live_seen}
    print('XNUROOTWAIT:SAMPLE', json.dumps(result, sort_keys=True), flush=True)
    return result


def evaluate(serial, samples, cleanup, no_disk):
    """Positive result means two natural timeout cycles on a diskless guest.
    It does not mean a root was mounted or the OS booted to userland."""
    if serial.faults or serial.root_found or serial.dropped:
        return 'FAIL', 'fatal, contradictory root, or dropped trace evidence'
    if not no_disk:
        return 'FAIL', 'no positive proof of diskless QMP configuration'
    if len(samples) != 3 or len(serial.waits) < 2 or not serial.matches:
        return 'INCOMPLETE', 'need root entry + matching + two native wait cycles and timer samples'
    a,b,c = samples
    if serial.resume_entry is None or any(w < serial.resume_entry for w in serial.waits):
        return 'FAIL', 'wait line before verified root entry/resume'
    if not any(serial.resume_entry <= m['time'] <= serial.waits[0] for m in serial.matches):
        return 'INCOMPLETE', 'no matching-service marker before first wait'
    if serial.waits[1] - serial.waits[0] < MIN_WAIT_GAP:
        return 'INCOMPLETE', 'native wait records too close to certify two distinct timeout cycles'
    if not (a['symbol'] == ROOT_SYMBOL and b['symbol'] == c['symbol'] == TIMER_SYMBOL and
            a['time'] <= serial.resume_entry <= serial.waits[0] <= b['time'] < serial.waits[1] <= c['time']):
        return 'INCOMPLETE', 'missing correctly interleaved timer observations after both waits'
    for item in samples:
        if (item['registers']['cs'] != 8 or item['registers']['cr3'] != a['registers']['cr3'] or
                item['rootvnode'] or item['rootdev'] != a['rootdev'] or item['qmp_status'].get('running') is not False):
            return 'FAIL', 'root state, CPU/CR3, or stop evidence changed'
    for previous, current in ((a,b),(b,c)):
        for metric in ('timer_pops','machine_idle','switches','upcalls'):
            if current[metric] <= previous[metric]:
                return 'INCOMPLETE', f'no forward evidence for {metric} in a native timeout window'
        if current['sched_tick'] < previous['sched_tick'] or current['idle_calls'] < previous['idle_calls']:
            return 'FAIL', 'guest counter regressed'
    if not serial.live_seen:
        return 'INCOMPLETE', 'no live host observer evidence'
    if ('cleanup_error' in cleanup or cleanup.get('qemu_exit') != 0 or
            cleanup.get('status_before_stop',{}).get('running') is not False or
            cleanup.get('status_after_stop',{}).get('running') is not False):
        return 'FAIL', 'no confirmed intentional paused QMP shutdown'
    return 'PASS_DISKLESS_ROOT_WAIT', 'two native missing-root intervals and advancing guest timer/idle/thread counters; root remains absent'


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--check', action='store_true', help='validate SHA, modules and symbols without compilation or VM')
    p.add_argument('--seconds', type=int, default=240, help='VM wall-time limit, 60..240 s (default 240)')
    p.add_argument('hosted_kernel', type=Path)
    p.add_argument('sha256')
    p.add_argument('linux_bzimage', type=Path)
    p.add_argument('fki', type=Path)
    p.add_argument('xnu', type=Path)
    opts=p.parse_args()
    require(os.geteuid()!=0 and sys.platform=='linux', 'run as ordinary Linux user')
    require(60 <= opts.seconds <= 240, 'VM wall budget must be 60..240 s')
    require(re.fullmatch(r'[0-9a-fA-F]{64}',opts.sha256), 'trusted SHA256 required')
    expected=opts.sha256.lower()
    firmware,linux,fki,xnu=(v.resolve(strict=True) for v in (opts.hosted_kernel,opts.linux_bzimage,opts.fki,opts.xnu))
    env=dict(os.environ,LC_ALL='C',DEBUGINFOD_URLS='')
    args=['--real',firmware,expected,linux,fki,xnu]
    print(stage.bounded_command(['bash',HERE/'qemu-smoke.sh','--check',*args],env,30),end='',flush=True)
    require(stage.sha(firmware)==expected,'kernel SHA changed before symbol lookup')
    nm=shutil.which('llvm-nm'); require(nm,'missing llvm-nm')
    symbols=stage.symbol_map(stage.bounded_command([nm,'--defined-only','--format=posix',firmware],env,15))
    addresses={n:stage.resolve(symbols,n,n in (ROOT_SYMBOL,TIMER_SYMBOL)) for n in (ROOT_SYMBOL,TIMER_SYMBOL,*DATA_SYMBOLS)}
    require(stage.sha(firmware)==expected,'kernel SHA changed during symbol lookup')
    for n,addr in addresses.items():
        print(f'{n}=0x{addr:x}',flush=True)
    if opts.check:
        print('PASS: input and symbol validation only; no VM.')
        return 0
    for program in ('qemu-system-x86_64','gdb'):
        require(shutil.which(program),f'missing {program}')
    signal.signal(signal.SIGTERM,stage.interrupted)
    work=Path(tempfile.mkdtemp(prefix='xnurootwait-',dir='/tmp'))
    env['TMPDIR']=str(work)
    print('Private diskless root-wait evidence:',work,flush=True)
    prep=stage.bounded_command(['bash',HERE/'qemu-smoke.sh','--prepare',*args],env,60)
    (work/'prepare.log').write_text(prep)
    matches=re.findall(r'^Prepared: (.+)$',prep,re.M)
    require(len(matches)==1,'unexpected initramfs preparation output')
    ramfs=Path(matches[0]).resolve(strict=True)
    require(ramfs.is_relative_to(work) and ramfs.is_file(),'initramfs escaped private work dir')
    require(stage.sha(firmware)==expected,'kernel SHA changed before boot')
    archive_entries=check_diskless_initramfs(ramfs,expected)
    sock=work/'gdb.sock'; qmp_path=work/'qmp.sock'
    require(re.fullmatch(r'/tmp/[A-Za-z0-9_/.-]+',str(sock)), 'unsafe private GDB socket')
    report={'kernel_sha256':expected,'symbols':addresses,'wall_budget_seconds':opts.seconds,'samples':[],
            'diskless_initramfs_entries':archive_entries}
    serial=SerialEvidence(); samples=report['samples']
    vm=gdb=qmp=mi=None; no_disk=False; cleanup={}; fail=None; timedout=False
    start=time.monotonic(); deadline=start+opts.seconds
    tail=SerialTail(work/'serial.log',serial,start)
    try:
        command=['qemu-system-x86_64','-no-user-config','-nodefaults','-machine','q35,accel=tcg',
                 '-cpu','Haswell-noTSX','-smp','2','-m','768M','-display','none','-monitor','none',
                 '-serial','stdio','-nic','none','-no-reboot','-kernel',linux,'-initrd',ramfs,
                 '-append','console=ttyS0,115200 rdinit=/init loglevel=7 panic=1 panic_on_warn=1 no5lvl',
                 '-S','-gdb',f'unix:{sock},server=on,wait=off','-qmp',f'unix:{qmp_path},server=on,wait=off']
        with (work/'serial.log').open('wb') as stdout:
            vm=stage.spawn(command,env=env,stdin=sp.DEVNULL,stdout=stdout,stderr=sp.STDOUT)
        stage.wait_socket(qmp_path,vm,deadline)
        qmp=stage.QMP(qmp_path);qmp_stopped(qmp)
        block=qmp.command('query-block')
        require(isinstance(block,list) and all(isinstance(d,dict) and not d.get('inserted') for d in block), 'attached guest block media')
        no_disk=True; report['qmp_block_devices']=block
        cpus=qmp.command('query-cpus-fast')
        require(len(cpus)==2 and {c['cpu-index'] for c in cpus}=={0,1},'unexpected guest CPU config')
        report['qmp_cpus']=sorted(c['cpu-index'] for c in cpus)
        stage.wait_socket(sock,vm,deadline)
        gdb=stage.spawn(['gdb','-nx','-nh','-q','-iex','set auto-load off','--interpreter=mi2'],
                        env=env,stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.STDOUT)
        def heartbeat():
            tail.refresh(); serial.assert_clean()
            require(vm.poll() is None,'unexpected QEMU exit during root observation')
        with (work/'gdb-mi.log').open('wb') as log:
            mi=MI(gdb,log,heartbeat)
            for setting in ('mi-async on','pagination off','confirm off','width 0','architecture i386:x86-64','remotetimeout 10'):
                mi.command('-gdb-set '+setting,deadline)
            mi.command('-target-select remote '+str(sock),deadline,('connected','done'))
            # Remote attachment itself may produce an initial all-stop MI
            # event before/after ^connected. Consume ONLY that unarmed
            # startup stop while QMP confirms the VM is still paused.
            qmp_stopped(qmp)
            attach_end=min(deadline,time.monotonic()+0.40)
            while time.monotonic()<attach_end:
                try: mi.pump(attach_end)
                except Deadline: break
            require(len(mi.stops)<=1, 'unexpected extra attach stops')
            if mi.stops:
                initial=mi.stops.popleft()
                require('breakpoint-hit' not in initial and 'bkptno=' not in initial, 'unexpected initial breakpoint stop')
            bp=mi.insert_hw(addresses[ROOT_SYMBOL],deadline)
            mi.resume(deadline)
            stop=mi.wait_stop(deadline)
            samples.append(sample(mi,qmp,addresses,stop,bp,ROOT_SYMBOL,serial,tail,deadline,start,0))
            require(not serial.waits,'native wait before root breakpoint was resumed')
            mi.delete(bp,deadline)
            serial.resume_entry=time.monotonic()-start
            mi.resume(deadline)
            for window in (1,2):
                # Wait for one more complete native warning. No high-rate
                # breakpoints, no tracing interrupt streams, no guest edits.
                while len(serial.waits)<window:
                    if time.monotonic()>=deadline:
                        raise Deadline('wall deadline before two native root wait cycles')
                    mi.pump(deadline)
                    require(not mi.stops,'unexpected stop during native root wait')
                print(f'XNUROOTWAIT:NATIVE_WAIT {window} at {serial.waits[window-1]:.3f}s',flush=True)
                mi.interrupt(deadline)
                qmp_stopped(qmp)
                bp=mi.insert_hw(addresses[TIMER_SYMBOL],deadline)
                mi.resume(deadline)
                stop=mi.wait_stop(deadline)
                samples.append(sample(mi,qmp,addresses,stop,bp,TIMER_SYMBOL,serial,tail,deadline,start,window))
                mi.delete(bp,deadline)
                if window<2:
                    mi.resume(deadline)
            # Final breakpoint certified and VM still paused. Never send
            # another continue/detach/quit to GDB. Destroy VM first via QMP.
    except Deadline as exc:
        timedout=True; fail=str(exc)
    except (Exception,KeyboardInterrupt) as exc:
        fail=str(exc) or 'interrupted'
    finally:
        signal.signal(signal.SIGTERM,signal.SIG_IGN)
        signal.signal(signal.SIGINT,signal.SIG_IGN)
        cleanup=stage.stop_and_destroy(vm,qmp,qmp_path)
        cleanup.pop('registers',None)  # don't persist unneeded live GPR/vector contents
        require(vm is None or vm.poll() is not None,'VM remains live; do not release GDB')
        if mi is not None: mi.close()
        stage.terminate_exact(gdb)
        if gdb is not None:
            if gdb.stdin is not None: gdb.stdin.close()
            if gdb.stdout is not None: gdb.stdout.close()
        if qmp is not None: qmp.close()
        # Drain final bounded serial data after shutdown; a late panic or
        # unexpected loader return can invalidate even apparently good samples.
        for _ in range(64):
            before=tail.offset
            try: tail.refresh()
            except RuntimeError as exc:
                fail=str(exc); timedout=False; break
            if tail.offset==before: break
        result,reason=evaluate(serial,samples,cleanup,no_disk)
        if fail:
            result='INCOMPLETE' if (timedout and not serial.faults and not serial.root_found and not serial.dropped and 'cleanup_error' not in cleanup) else 'FAIL'
            reason=fail
        report.update({'result':result,'reason':reason,'no_attached_block_media':no_disk,
                       'serial':serial.__dict__,'cleanup':cleanup,'wall_elapsed_seconds':time.monotonic()-start})
        (work/'result.json').write_text(json.dumps(report,indent=2)+'\n')
        print(f'XNUROOTWAIT:{result}: {reason}. Evidence {work}',flush=True)
    return 0 if result=='PASS_DISKLESS_ROOT_WAIT' else 2 if result=='INCOMPLETE' else 1


if __name__=='__main__':
    try:
        sys.exit(main())
    except (RuntimeError,OSError,sp.SubprocessError,KeyboardInterrupt) as exc:
        print(f'XNUROOTWAIT:STOP: {exc}',file=sys.stderr)
        sys.exit(1)
