#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Unprivileged Linux guest smoke tests. No host module loads or guest disks.
set -euo pipefail
export LC_ALL=C
usage() {
cat <<'HELP'
Usage: qemu-smoke.sh [--check | --prepare] [--world | --world-return | --world-private-stack | --world-private-stack-return | --world-syscall-msr | --world-rng-invalid | --world-clock-invalid | --world-aes-invalid | --world-disk | --world-disk-absent | --world-disk-invalid | --real HOSTED_KERNEL SHA256 | --real-ramdisk HOSTED_KERNEL SHA256 | --real-exec-ramdisk HOSTED_KERNEL SHA256 | --real-storage-transport HOSTED_KERNEL SHA256 | --real-fat-diag HOSTED_KERNEL SHA256 | --real-macho-diag HOSTED_KERNEL SHA256 | --real-macho-diag-memory-map HOSTED_KERNEL SHA256] LINUX_BZIMAGE FKI_X86.KO XNU_X86.KO

By default, boot an isolated x86_64 Linux guest with two vCPUs and 512 MiB using
QEMU TCG. The guest loads FKI and checks that the XNU loader reports exactly
the expected missing-firmware error. The default does NOT execute XNU.
No network, disk, host kernel module loads, SDK or firmware required.
Use two uncompressed modules built for the supplied x86_64 kernel.
Requires Bash, Python 3.11+, modinfo, native static C toolchain, QEMU and timeout.
--check validates inputs only; no compilation or guest run.
--prepare also builds the disposable initramfs but does not start QEMU.
--world additionally executes an original synthetic Mach-O payload (two
SITE_TAG upcalls, scalar LOG_WORD/flush and foreign abort, no XNU code).
--world-return tests two upcalls followed by normal return instead.
--world-private-stack / --world-private-stack-return additionally switch
the fixture onto an XNU-only high virtual stack, verify CR3, stack pointer,
canaries, registers and multiple completed hooks, then test abort / return.
These modes retain QEMU exception diagnostics for negative reproduction.
--world-syscall-msr uses the private-stack normal-return fixture to exercise
seven real syscall/SYSENTER MSRs through the cooperative round trip. It
requires CONFIG_X86_MSR=y in the disposable Linux kernel and uses 512 MiB.
Synthetic modes cover bounded RANDOM/WALLCLOCK replies and genuine AES KATs.
--world-rng-invalid / --world-clock-invalid / --world-aes-invalid run the private-stack variant
then issue one malformed request and require a clean ECANCELED abort.
--world-disk tests the same private-stack fixture plus a generated 64 KiB
read-only ramdisk, exact first/last sector and cross-sector bytes, bounds,
and normal unload. --world-disk-absent verifies no media; --world-disk-invalid
requires a clean abort on an oversized scalar read after all positive checks.
All synthetic-world modes need objcopy.
--real is a diagnostic run, not a boot-success test. Pack an explicitly
supplied, locally built hosted XNU in the guest initramfs after checking its
trusted SHA256 and x86_64 Mach-O header. Only a loader offering conservative_boot
is accepted; no instruction rewriting. Uses 2 emulated Intel Haswell-noTSX
vCPUs and 768 MiB RAM (not a test on AMD hardware);
bounded to 120 seconds. No host firmware installs, host mounts or networking.
--real-ramdisk explicitly adds ONLY the same generated synthetic 64 KiB
read-only sector fixture via initramfs firmware and asks XNU to test md0.
It is not a filesystem, root mount or macOS boot-success claim. No host disk,
external storage image, or user path is accepted; --real remains diskless.
--real-exec-ramdisk is a separate generated original static x86_64 Mach-O
fixture for DEVELOPMENT MOCKFS mount/exec-stage inspection. It includes no
Apple userland or external disk image. Requires --check or --prepare only;
never runs QEMU directly, since the current approved witness stops before
native user execution. Use the reviewed staged hardware-breakpoint harness.
--real-storage-transport prepares ONLY the original nonbootable 4 MiB GPT +
ext2 fixture with a text sentinel (e2fsprogs 1.47.4 pin). Requires --check or
--prepare; only the staged hardware-breakpoint harness may boot it, stopping
at _mdev_storage_probe_complete before returning to root discovery or any
filesystem mount. No user-supplied media,
Apple userland, host device, mount, partition write or execution is accepted.
--real-fat-diag prepares ONLY the original nonbootable 16 MiB FAT16 text
fixture for the dedicated source-built xnufatdiag DEVELOPMENT diagnostic.
Requires --check or --prepare; only the staged hardware-breakpoint controller
may run the dedicated kernel alias, stopping at _xnufatdiag_probe_complete
before PID1 or user execution. This is not Apple msdosfs or a macOS root.
No external image, host disk, host mount, network or proprietary files.
--real-macho-diag prepares ONLY the separate original 16 MiB inert FAT16
volume with one non-executable 1,208-byte x86_64 MH_OBJECT data file. This
uses an opt-in source-built xnufatdiag metadata/read diagnostic, no Apple
userland, executable sections, host media or filesystem mounting on the host.
Requires --check or --prepare only; the independently reviewed staged
controller must stop the dedicated kernel before PID1 or user execution.
--real-macho-diag-memory-map prepares that same non-executable diagnostic
with a name-only /chosen/memory-map discovery fixture. No driver addresses,
driver data, manifest or trust metadata are provided. Requires --check or
--prepare; a separate reviewed controller must stop at early registry lookup
before native kext/provider activation, root mount or PID1.
Serial output and test artifacts are in a fresh private directory under TMPDIR.
HELP
}
case "${1:-}" in -h|--help) usage; exit 0;; esac
mode=run
case "${1:-}" in --check) mode=check; shift;; --prepare) mode=prepare; shift;; esac
world=none
private_stack=0
syscall_msr=0
invalid_bounce=none
disk_test=none
firmware=
expected=
case "${1:-}" in --world) world=abort; shift;; --world-return) world=return; shift;;
    --world-private-stack) world=abort; private_stack=1; shift;;
    --world-private-stack-return) world=return; private_stack=1; shift;;
    --world-syscall-msr) world=return; private_stack=1; syscall_msr=1; shift;;
    --world-rng-invalid) world=abort; private_stack=1; invalid_bounce=rng; shift;;
    --world-clock-invalid) world=abort; private_stack=1; invalid_bounce=clock; shift;;
    --world-aes-invalid) world=abort; private_stack=1; invalid_bounce=aes; shift;;
    --world-disk) world=return; private_stack=1; disk_test=present; shift;;
    --world-disk-absent) world=return; private_stack=1; disk_test=absent; shift;;
    --world-disk-invalid) world=abort; private_stack=1; disk_test=present; invalid_bounce=disk; shift;;
    --real|--real-ramdisk|--real-exec-ramdisk|--real-storage-transport|--real-fat-diag|--real-macho-diag|--real-macho-diag-memory-map) [[ $# -ge 3 ]] || { usage >&2; exit 2; }
        [[ $1 != --real-ramdisk ]] || disk_test=present
        [[ $1 != --real-exec-ramdisk ]] || disk_test=exec
        [[ $1 != --real-storage-transport ]] || disk_test=transport
        [[ $1 != --real-fat-diag ]] || disk_test=fatdiag
        [[ $1 != --real-macho-diag ]] || disk_test=machodiag
        [[ $1 != --real-macho-diag-memory-map ]] || disk_test=machodiag-dtmap
        world=real; firmware="$(realpath -e -- "$2")"; expected=${3,,}; shift 3;;
esac
[[ $# == 3 ]] || { usage >&2; exit 2; }
if [[ $mode == run ]]; then
    case "$disk_test" in
        exec)
            echo 'Executable MOCKFS fixture requires --check or --prepare and a staged pre-exec hardware breakpoint; direct execution is not approved.' >&2
            exit 2;;
        transport)
            echo 'Storage transport fixture requires --check or --prepare and a staged pre-mount hardware breakpoint; direct execution is not approved.' >&2
            exit 2;;
        fatdiag)
            echo 'FAT16 diagnostic fixture requires --check or --prepare and a staged pre-PID1 hardware breakpoint; direct execution is not approved.' >&2
            exit 2;;
        machodiag)
            echo 'Mach-O data diagnostic fixture requires --check or --prepare and a staged pre-PID1 hardware breakpoint; direct execution is not approved.' >&2
            exit 2;;
        machodiag-dtmap)
            echo 'Inert memory-map diagnostic requires --check or --prepare and a staged early registry observation; direct execution is not approved.' >&2
            exit 2;;
    esac
fi
# Refuse to run the emulator or compiler as the real machine's root.
(( EUID != 0 )) || { echo 'Run as an ordinary user, not root.' >&2; exit 2; }
here="$(cd -- "$(dirname -- "$0")" && pwd)"
kernel="$(realpath -e -- "$1")"
fki="$(realpath -e -- "$2")"
xnu="$(realpath -e -- "$3")"
for f in "$kernel" "$fki" "$xnu"; do
    [[ -f "$f" && -r "$f" ]] || { echo "Unreadable regular file: $f" >&2; exit 2; }
done
release="$(python3 - "$kernel" "$fki" "$xnu" <<'PY'
import os, struct, sys
def stop(msg):
    raise SystemExit(msg)
with open(sys.argv[1], 'rb') as f:
    h = f.read(0x270)
    if len(h) != 0x270 or h[0x202:0x206] != b'HdrS' or not h[0x236] & 1:
        stop("Expected an x86_64 Linux bzImage with a boot protocol header")
    off = struct.unpack_from('<H', h, 0x20e)[0]
    if not off: stop("Missing bzImage kernel version")
    f.seek(0x200 + off)
    version = f.read(512).split(b'\0', 1)[0].split()
    if not version: stop("Empty bzImage kernel version")
    print(version[0].decode('ascii'))
for p in sys.argv[2:]:
    with open(p, 'rb') as f: h = f.read(20)
    if (len(h) != 20 or h[:6] != b'\x7fELF\x02\x01' or
        struct.unpack_from('<HH', h, 16) != (1, 62)):
        stop(f"Expected an uncompressed x86_64 ELF relocatable module: {p}")
    if os.path.getsize(p) > 64*1024*1024: stop("Oversize module")
PY
)"
for var in fki xnu; do
    module="${!var}"
    [[ "$(modinfo -F name "$module")" == "${var}_x86" ]] ||
        { echo "Wrong module: $module" >&2; exit 2; }
    version="$(modinfo -F vermagic "$module")"
    [[ "${version%% *}" == "$release" ]] ||
        { echo "Wrong module release: ${version%% *}; kernel: $release" >&2; exit 2; }
done
if [[ $world == real ]]; then
    [[ -f $firmware && -r $firmware && $expected =~ ^[0-9a-f]{64}$ ]] ||
        { echo 'Real mode requires a readable kernel and its trusted 64-digit SHA256' >&2; exit 2; }
    # Validate in check-only mode too. Repeat the digest on the exact bytes
    # placed into the archive to fail closed if an input changed meanwhile.
    python3 - "$firmware" "$expected" <<'VALIDATE'
import hashlib, os, struct, sys
with open(sys.argv[1], 'rb') as f:
    size = os.fstat(f.fileno()).st_size
    if not 32 <= size <= 128*1024*1024:
        sys.exit('Hosted kernel size outside 32 B..128 MiB')
    magic, cpu, subtype, kind = struct.unpack('<IIII', f.read(16))
    if (magic, cpu, kind) != (0xfeedfacf, 0x01000007, 2):
        sys.exit('Hosted kernel must be a thin x86_64 Mach-O executable')
    f.seek(0)
    if hashlib.file_digest(f, 'sha256').hexdigest() != sys.argv[2]:
        sys.exit('Hosted kernel SHA256 mismatch')
VALIDATE
    parms="$(modinfo -F parmtype "$xnu")"
    grep -Eq '^conservative_boot:(bool|int)$' <<<"$parms" ||
        { echo 'Refusing older loader: conservative_boot parameter missing' >&2; exit 2; }
    echo "Real XNU SHA256: $expected"
fi
if [[ $disk_test != none ]]; then
    parms="$(modinfo -F parmtype "$xnu")"
    disk_parm=smoke_ramdisk
    [[ $disk_test != exec ]] || disk_parm=smoke_exec_ramdisk
    [[ $disk_test != transport ]] || disk_parm=smoke_storage_transport
    [[ $disk_test != fatdiag ]] || disk_parm=smoke_fat_diag
    [[ $disk_test != machodiag && $disk_test != machodiag-dtmap ]] || disk_parm=smoke_macho_diag
    grep -Eq "^${disk_parm}:(bool|int)$" <<<"$parms" ||
        { echo "Refusing older loader: $disk_parm parameter missing" >&2; exit 2; }
    if [[ $disk_test == machodiag-dtmap ]]; then
        grep -Eq '^smoke_dt_memory_map:bool$' <<<"$parms" ||
            { echo 'Refusing older loader: smoke_dt_memory_map parameter missing' >&2; exit 2; }
    fi
fi
if [[ $disk_test == transport ]]; then
    for tool in mke2fs debugfs; do
        command -v "$tool" >/dev/null || { echo "Storage fixture requires $tool" >&2; exit 2; }
    done
fi
echo "Inputs: x86_64 Linux $release and matching fki_x86/xnu_x86 modules"
[[ $mode != check ]] || exit 0
umask 077
work="$(mktemp -d -- "${TMPDIR:-/tmp}/xnulinux-qemu.XXXXXXXX")"
echo "Private work dir: $work"
init_flags=()
(( syscall_msr == 0 )) || init_flags+=(-DSMOKE_SYSCALL_MSRS)
cc -static -Os -Wall -Wextra -Werror "${init_flags[@]}" "$here/../tests/qemu-smoke-init.c" -o "$work/init"
if [[ $world == abort || $world == return ]]; then
    flags=()
    [[ $world != return ]] || flags+=(-DSMOKE_NORMAL_RETURN)
    (( private_stack == 0 )) || flags+=(-DSMOKE_PRIVATE_STACK)
    (( syscall_msr == 0 )) || flags+=(-DSMOKE_SYSCALL_MSRS)
    [[ $invalid_bounce != rng ]] || flags+=(-DSMOKE_RNG_INVALID)
    [[ $invalid_bounce != clock ]] || flags+=(-DSMOKE_CLOCK_INVALID)
    [[ $invalid_bounce != aes ]] || flags+=(-DSMOKE_AES_INVALID)
    [[ $disk_test == none ]] || flags+=(-DSMOKE_DISK_TEST)
    [[ $disk_test != present ]] || flags+=(-DSMOKE_DISK_PRESENT)
    [[ $invalid_bounce != disk ]] || flags+=(-DSMOKE_DISK_INVALID)
    cc -c "${flags[@]}" "$here/../tests/qemu-smoke-world.S" -o "$work/world.o"
    objcopy -O binary -j .text "$work/world.o" "$work/world.bin"
    python3 "$here/../tests/make-smoke-world.py" "$work/world.bin" "$work/world.kernel"
fi
python3 - "$work" "$fki" "$xnu" "$world" "$firmware" "$expected" "$private_stack" "$invalid_bounce" "$disk_test" "$here/../tests/make-smoke-exec.py" "$here/../tests/make-storage-transport.py" "$here/../tests/make-fat-transport.py" "$here/../tests/make-macho-data-transport.py" <<'PY'
# Write a tiny newc (root-owned *inside the archive*), including /dev/console
# without ever making a device node on the host.
from pathlib import Path
import hashlib, stat, sys
w = Path(sys.argv[1])
if sys.argv[9] == 'transport' and (sys.argv[4] != 'real' or sys.argv[7:9] != ['0', 'none']):
    sys.exit('Storage transport fixture requires a real development kernel without other modes')
if sys.argv[9] == 'fatdiag' and (sys.argv[4] != 'real' or sys.argv[7:9] != ['0', 'none']):
    sys.exit('FAT16 diagnostic fixture requires a real development kernel without other modes')
if sys.argv[9] in ('machodiag', 'machodiag-dtmap') and (sys.argv[4] != 'real' or sys.argv[7:9] != ['0', 'none']):
    sys.exit('Mach-O data diagnostic fixture requires a real development kernel without other modes')
with (w/'initramfs.cpio').open('wb') as out:
    ino = 0
    def pad(): out.write(b'\0' * (-out.tell() % 4))
    def entry(name, mode, data=b'', rdev=(0,0)):
        global ino
        ino += 1
        n = name.encode() + b'\0'
        hdr = (ino,mode,0,0,1,0,len(data),0,0,*rdev,len(n),0)
        out.write(b'070701'+b''.join(f'{v:08x}'.encode() for v in hdr))
        out.write(n); pad(); out.write(data); pad()
    for name in ('dev','proc','sys','home','home/spotlight'):
        entry(name, stat.S_IFDIR | 0o755)
    entry('dev/console', stat.S_IFCHR | 0o600, rdev=(5,1))
    entry('init', stat.S_IFREG | 0o755, (w/'init').read_bytes())
    entry('xnulinux-smoke-initramfs', stat.S_IFREG | 0o444)
    for name, path in zip(('fki_x86.ko','xnu_x86.ko'), sys.argv[2:4]):
        entry(name, stat.S_IFREG | 0o400, Path(path).read_bytes())
    if sys.argv[4] != 'none':
        for name in ('lib','lib/firmware'):
            entry(name, stat.S_IFDIR | 0o755)
        if sys.argv[4] == 'real':
            with open(sys.argv[5], 'rb') as f:
                data = f.read(128*1024*1024+1)
            if len(data) > 128*1024*1024 or hashlib.sha256(data).hexdigest() != sys.argv[6]:
                sys.exit('Hosted kernel changed before archiving')
            hosted = {'fatdiag': 'xnulinux-hosted-fatdiag.kernel',
                      'machodiag': 'xnulinux-hosted-machodiag.kernel',
                      'machodiag-dtmap': 'xnulinux-hosted-machodiag.kernel'}.get(
                          sys.argv[9], 'xnulinux-hosted-real.kernel')
            entry('lib/firmware/'+hosted, stat.S_IFREG | 0o400, data)
            entry('xnulinux-smoke-real', stat.S_IFREG | 0o444)
        else:
            entry('lib/firmware/xnulinux-smoke-world.kernel', stat.S_IFREG | 0o400, (w/'world.kernel').read_bytes())
            entry('xnulinux-smoke-world-'+sys.argv[4], stat.S_IFREG | 0o444)
            if sys.argv[7] == '1':
                entry('xnulinux-smoke-world-private-stack', stat.S_IFREG | 0o444)
            if sys.argv[8] != 'none':
                entry('xnulinux-smoke-world-'+sys.argv[8]+'-invalid', stat.S_IFREG | 0o444)
        if sys.argv[9] == 'present':
            # Original deterministic sector pattern, not an external image.
            # Create only archive bytes; never read/create a host disk file.
            data = bytes((i*37 + (i >> 9)*11 + 0x5a) & 255 for i in range(65536))
            entry('lib/firmware/xnulinux-smoke-ramdisk.bin', stat.S_IFREG | 0o400, data)
            entry('xnulinux-smoke-ramdisk', stat.S_IFREG | 0o444)
        elif sys.argv[9] == 'exec':
            # Original deterministic fixture generated in memory from the
            # fixed repository script, not a disk/path supplied by the user.
            import json, runpy
            if sys.argv[4] != 'real':
                sys.exit('Executable fixture requires a real development kernel')
            fixture = runpy.run_path(sys.argv[10])
            data, manifest = fixture['generate'](), fixture['manifest']()
            pin = '83c8a0099ee4d4268161e968dfe0c73e70187b72fb8b486fd4ea623b5685c82c'
            if (len(data) != 65536 or manifest['bytes'] != len(data) or
                    hashlib.sha256(data).hexdigest() != pin or manifest['sha256'] != pin):
                sys.exit('Original executable fixture SHA256 mismatch')
            entry('lib/firmware/xnulinux-smoke-exec-ramdisk.bin', stat.S_IFREG | 0o400, data)
            entry('xnulinux-smoke-exec-ramdisk', stat.S_IFREG | 0o444)
            with (w/'smoke-exec-manifest.json').open('x') as meta:
                json.dump(manifest, meta, indent=2, sort_keys=True)
                meta.write('\n')
        elif sys.argv[9] == 'transport':
            # Deliberately separate from 64 KiB smoke pattern and executable
            # fixtures. The one known generator formats only fresh private
            # regular files; never accept an external image/path.
            import runpy
            fixture = runpy.run_path(sys.argv[11], run_name="xnusmoke_transport_fixture")
            data = fixture['generate']()
            pin = '815bdc7685cd4abf1bf06a702e20cbcaab4c694588b83a5c2ebd0ad53038f2a2'
            if (type(data) is not bytes or len(data) != 4*1024*1024 or
                    hashlib.sha256(data).hexdigest() != pin):
                sys.exit('Original storage transport fixture SHA256 mismatch (requires audited e2fsprogs output)')
            entry('lib/firmware/xnulinux-smoke-storage-transport.bin', stat.S_IFREG | 0o400, data)
            entry('xnulinux-smoke-storage-transport', stat.S_IFREG | 0o444)
        elif sys.argv[9] == 'fatdiag':
            # Generated original FAT16 bytes only; no external image or
            # arbitrary filesystem, and no existing smoke fixture alias.
            import runpy
            fixture = runpy.run_path(sys.argv[12], run_name="xnusmoke_fatdiag_fixture")
            data = fixture['generate']()
            pin = '469bf2cdffcb80ab0bd9e5153776e082b10b55a362c32186f1eda3085dc6e2c1'
            if (type(data) is not bytes or len(data) != 16*1024*1024 or
                    hashlib.sha256(data).hexdigest() != pin):
                sys.exit('Original FAT16 diagnostic fixture SHA256 mismatch')
            entry('lib/firmware/xnulinux-smoke-fat-diag.bin', stat.S_IFREG | 0o400, data)
            entry('xnulinux-smoke-fat-diag', stat.S_IFREG | 0o444)
        elif sys.argv[9] in ('machodiag', 'machodiag-dtmap'):
            # Separate original inert FAT16 volume with non-executable
            # MH_OBJECT data only; generated in memory, never from a path
            # to an external filesystem, device, or executable object.
            import runpy
            fixture = runpy.run_path(sys.argv[13], run_name="xnusmoke_machodiag_fixture")
            data = fixture['generate']()
            pin = '8b1bc001c8b6414ee839b98aafc5548b66e472f017a236c22fd11669b85d7ea0'
            if (type(data) is not bytes or len(data) != 16*1024*1024 or
                    hashlib.sha256(data).hexdigest() != pin):
                sys.exit('Original Mach-O data diagnostic fixture SHA256 mismatch')
            entry('lib/firmware/xnulinux-smoke-macho-diag.bin', stat.S_IFREG | 0o400, data)
            entry('xnulinux-smoke-macho-diag', stat.S_IFREG | 0o444)
            if sys.argv[9] == 'machodiag-dtmap':
                entry('xnulinux-smoke-dt-memory-map', stat.S_IFREG | 0o444)
        if sys.argv[4] != 'real' and sys.argv[9] != 'none':
            entry('xnulinux-smoke-world-disk-test', stat.S_IFREG | 0o444)
    entry('TRAILER!!!', 0)
    out.write(b'\0' * (-out.tell() % 512))
PY
[[ $mode != prepare ]] || { echo "Prepared: $work/initramfs.cpio"; exit 0; }
log="$work/serial.log"
# No KVM, external firmware, network, guest disks, shared directories or user QEMU config.
cpu=max
memory=512M
# Both synthetic world fixtures and real XNU now reserve a genuine 128MiB
# contiguous arena in Linux. Leave enough guest RAM for the Linux kernel
# and its allocations; do not silently shrink the requested XNU arena.
if [[ $world != none ]]; then
    # The actual state gate rejects unsupported active xstate (e.g. AMX).
    cpu=Haswell-noTSX
    memory=768M
fi
(( syscall_msr == 0 )) || memory=512M
extra=()
if [[ $world == real ]]; then
    cpu=Haswell-noTSX
    memory=768M
    extra=(-d int,cpu_reset,guest_errors -D "$work/qemu-debug.log")
    echo "REAL: conservative loader, $cpu, 2 vCPUs, $memory. Live serial: $log"
elif (( private_stack )); then
    extra=(-d int,cpu_reset,guest_errors -D "$work/qemu-debug.log")
    echo "PRIVATE STACK: fixture VA 0xffffff80001fefe0. Exception log: $work/qemu-debug.log"
fi
rc=0
(ulimit -f 65536; timeout --kill-after=5s 120s qemu-system-x86_64 \
    -no-user-config -nodefaults -machine q35,accel=tcg -cpu "$cpu" -smp 2 -m "$memory" "${extra[@]}" \
    -display none -monitor none -serial stdio -nic none -no-reboot \
    -kernel "$kernel" -initrd "$work/initramfs.cpio" \
    -append 'console=ttyS0,115200 rdinit=/init loglevel=7 panic=1 panic_on_warn=1 no5lvl' \
    >"$log" 2>&1) || rc=$?
if [[ $world == real ]]; then
    echo "Real XNU evidence: $log (QEMU exit $rc; diagnostic: $work/qemu-debug.log)"
    # These are guest-side messages, not the Linux loader's optimistic
    # "entering vstart" banner. A heartbeat or clean QEMU exit is not proof.
    if ! grep -Ea 'xnu] xnu: (vstart entry|slide kc hdrs|slide done|PE_init_platform|Idle_PTs_init)' "$log" | tail -8; then
        echo 'No XNU-side milestone captured on serial.'
    fi
    if (( rc != 0 )); then
        echo 'INCOMPLETE: timeout or QEMU error; inspect serial for the last observed stage.' >&2
        exit "$rc"
    fi
    if grep -Ea 'xnu: panic:|Kernel panic - not syncing:|xnu86: vstart returned (-|[1-9])' "$log" >/dev/null; then
        echo 'STOP: a guest panic or XNU abort was observed. See serial evidence.' >&2
        exit 1
    fi
    if ! grep -Ea '^XNUSMOKE:REAL_LOAD_RETURN errno=0[[:space:]]*$' "$log" >/dev/null; then
        echo 'INCOMPLETE: no successful loader return recorded. A reset is not a boot.' >&2
        exit 1
    fi
    echo 'Loader returned; inspect serial for XNU-side milestones. This does not certify a macOS boot.'
    exit 0
fi
if (( rc != 0 )); then
    echo "FAIL: guest timeout or emulator failure. See $log" >&2; exit 1
fi
# ENOENT alone can also mean unresolved module symbols; require the loader's
# own diagnostic and the guest PASS, not merely a clean QEMU exit.
for marker in 'XNUSMOKE:FKI_READY' 'xnu86: cannot load xnulinux-smoke-absent.kernel from firmware (-2)' 'XNUSMOKE:LOADER_ENOENT' 'XNUSMOKE:PASS'; do
    grep -Fq -- "$marker" "$log" ||
        { echo "FAIL: missing '$marker'. See $log" >&2; exit 1; }
done
if grep -Fq -- 'XNUSMOKE:TRACE_RING_READY' "$log"; then
    echo "PASS: first live FKI trace record drained to guest file"
else
    echo "NOTE: first-record marker missing (older FKI build or trace failure)"
fi
echo "PASS: FKI initialized; XNU loader rejected absent firmware before execution. See $log"

if [[ $world != none ]]; then
    if (( syscall_msr )); then
        for marker in 'site tag done a1=0x58530c' 'XNUSMOKE:LINUX_MSR_RESTORED'; do
            grep -Fq -- "$marker" "$log" ||
                { echo "FAIL: missing syscall MSR witness '$marker'. See $log" >&2; exit 1; }
        done
        echo 'PASS: seven syscall/SYSENTER MSRs persisted over IDLE/PREEMPTED and Linux values were restored.'
    fi
    for marker in 'XNUSMOKE:WORLD_BEGIN' 'site tag done a1=0x585301' 'site tag done a1=0x585302' 'site tag done a1=0x585304' 'site tag done a1=0x585305' 'site tag done a1=0x585308' 'site tag done a1=0x58530a' 'XNUSMOKE:WORLD_UNLOADED' 'XNUSMOKE:WORLD_COMPLETE'; do
        grep -Fq -- "$marker" "$log" ||
            { echo "FAIL: missing '$marker'. See $log" >&2; exit 1; }
    done
    if (( private_stack )); then
        for marker in 'XNUSMOKE:PRIVATE_STACK_BEGIN' 'site tag done a1=0x585300' 'site tag done a1=0x585303'; do
            grep -Fq -- "$marker" "$log" ||
                { echo "FAIL: missing private-stack control/completion '$marker'. See $log and $work/qemu-debug.log" >&2; exit 1; }
        done
    fi
    if ! grep -Ea '^xnu log: XNUSMOKE LOG OK[[:space:]]*$' "$log" >/dev/null; then
        echo "FAIL: exact scalar LOG_WORD roundtrip missing. See $log" >&2; exit 1
    fi
    if ! grep -Ea '^upcall#[0-9]+ call=810 ret=0x[0-9a-f]+ a1=0xf4240 a2=0x0[[:space:]]*$' "$log" >/dev/null ||
       ! grep -Ea '^upcall#[0-9]+ call=811 ret=0x[0-9a-f]+ a1=0x1 a2=0x0[[:space:]]*$' "$log" >/dev/null; then
        echo "FAIL: cooperative scalar IDLE/PREEMPTED roundtrips missing. See $log" >&2; exit 1
    fi
    if ! grep -Ea '^upcall#[0-9]+ call=822 ret=0x[0-9a-f]+ a1=0x1 a2=0x0[[:space:]]*$' "$log" >/dev/null ||
       ! grep -Ea '^upcall#[0-9]+ call=822 ret=0x[0-9a-f]+ a1=0xff8 a2=0x0[[:space:]]*$' "$log" >/dev/null ||
       ! grep -Ea '^upcall#[0-9]+ call=812 ret=0x[0-9a-f]+ a1=0x10 a2=0x0[[:space:]]*$' "$log" >/dev/null; then
        echo "FAIL: missing bounded RNG/WALLCLOCK requests. See $log" >&2; exit 1
    fi
    # AES CBC encrypt/decrypt with each key width; ECB is exactly one block
    # and zero IV. The completed KAT tag proves comparisons and wipe checks.
    for spec in 10:4 110:4 18:4 118:4 20:4 120:4 10:1 110:1; do
        a1=${spec%:*}; a2=${spec#*:}
        grep -Ea "^upcall#[0-9]+ call=845 ret=0x[0-9a-f]+ a1=0x$a1 a2=0x$a2[[:space:]]*$" "$log" >/dev/null ||
            { echo "FAIL: missing AES KAT request $spec. See $log" >&2; exit 1; }
    done
    if [[ $disk_test != none ]]; then
        for marker in 'XNUSMOKE:DISK_TEST_BEGIN' 'site tag done a1=0x58530b'; do
            grep -Fq -- "$marker" "$log" ||
                { echo "FAIL: missing disk fixture evidence '$marker'. See $log" >&2; exit 1; }
        done
        grep -Ea '^upcall#[0-9]+ call=995 ret=0x[0-9a-f]+ a1=0x8 a2=0x0[[:space:]]*$' "$log" >/dev/null ||
            { echo "FAIL: missing bounded disk size request. See $log" >&2; exit 1; }
        if [[ $disk_test == present ]]; then
            grep -Fq -- 'xnu: synthetic read-only smoke ramdisk registered (65536 bytes)' "$log" ||
                { echo "FAIL: generated disk registration missing. See $log" >&2; exit 1; }
            specs=(0:200 fe00:200 1ff:3 10000:1 ffff:2 ffffffffffffffff:1)
        else
            if grep -Fq -- 'xnu: synthetic read-only smoke ramdisk registered' "$log"; then
                echo "FAIL: diskless fixture registered a disk. See $log" >&2; exit 1
            fi
            specs=(0:200 ffffffffffffffff:1)
        fi
        for spec in "${specs[@]}"; do
            a1=${spec%:*}; a2=${spec#*:}
            grep -Ea "^upcall#[0-9]+ call=994 ret=0x[0-9a-f]+ a1=0x$a1 a2=0x$a2[[:space:]]*$" "$log" >/dev/null ||
                { echo "FAIL: missing bounded disk read request $spec. See $log" >&2; exit 1; }
        done
    fi
    if [[ $world == return ]]; then
        for marker in 'xnu86: vstart returned 0' 'XNUSMOKE:WORLD_RETURN_OK'; do
            grep -Fq -- "$marker" "$log" ||
                { echo "FAIL: synthetic normal return missing '$marker'. See $log" >&2; exit 1; }
        done
        grep -Ea '^XNUSMOKE:WORLD_LOAD_RETURN errno=0[[:space:]]*$' "$log" >/dev/null ||
            { echo "FAIL: missing successful module init. See $log" >&2; exit 1; }
    else
        case "$invalid_bounce" in
            none) reason='xnu: panic: XNUSMOKE synthetic abort after two tags';;
            rng) reason='xnu: bounded RANDOM rejected (-22)'; invalid_call=822; invalid_len=ff9; invalid_a2=0;;
            clock) reason='xnu: bounded WALLCLOCK rejected (-22)'; invalid_call=812; invalid_len=f; invalid_a2=0;;
            aes) reason='xnu: bounded AES rejected (-22)'; invalid_call=845; invalid_len=10; invalid_a2=21;;
            disk) reason='xnu: bounded RAMDISK rejected (-22)'; invalid_call=994; invalid_len=0; invalid_a2=201;;
            *) echo "FAIL: unexpected invalid-bounce mode" >&2; exit 1;;
        esac
        if [[ $invalid_bounce != none ]]; then
            grep -Fq -- 'site tag done a1=0x585309' "$log" &&
              grep -Ea "^upcall#[0-9]+ call=$invalid_call ret=0x[0-9a-f]+ a1=0x$invalid_len a2=0x$invalid_a2[[:space:]]*$" "$log" >/dev/null &&
              ! grep -Fq -- 'xnu: panic: XNUSMOKE synthetic abort after two tags' "$log" ||
                { echo "FAIL: malformed bounded request did not reach expected abort path. See $log" >&2; exit 1; }
        fi
        for marker in 'xnu86: vstart returned 1' "$reason" 'XNUSMOKE:WORLD_ABORT_ECANCELED'; do
            grep -Fq -- "$marker" "$log" ||
                { echo "FAIL: missing '$marker'. See $log" >&2; exit 1; }
        done
        grep -Ea '^XNUSMOKE:WORLD_LOAD_RETURN errno=125[[:space:]]*$' "$log" >/dev/null ||
            { echo "FAIL: abort must fail module init with ECANCELED. See $log" >&2; exit 1; }
    fi
    if grep -Fq -- 'XNUSMOKE synthetic register check FAILED' "$log"; then
        echo "FAIL: foreign register corruption. See $log" >&2; exit 1
    fi
    echo "PASS: synthetic foreign entry, both SITE_TAGs, scalar LOG_WORD/flush and $world verified (no Apple code)."
    echo "PASS: scalar IDLE and PREEMPTED returned with guest CR3, stack and callee-saved registers intact."
    echo "PASS: bounded RNG/WALLCLOCK reply payloads, exact token and guard bytes checked."
    echo "PASS: actual Linux AES-128/192/256 encrypt/decrypt known-answer vectors, key/IV erasure and response guards checked."
    [[ $disk_test == none ]] || echo "PASS: bounded read-only synthetic disk ($disk_test), exact response and guard checks."
    [[ $invalid_bounce == none ]] || echo "PASS: malformed $invalid_bounce request rejected before guest resumed."
    if (( private_stack )); then
        echo 'PASS: private guest high stack survived the hook round trips.'
    fi
fi
