#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Unprivileged Linux guest smoke test: no Apple firmware, host module loads or disks.
set -euo pipefail
export LC_ALL=C
usage() {
cat <<'HELP'
Usage: qemu-smoke.sh [--check | --prepare] [--world | --world-return] LINUX_BZIMAGE FKI_X86.KO XNU_X86.KO

Boot an isolated x86_64 Linux guest with two vCPUs and 512 MiB RAM using
QEMU TCG. The guest loads FKI and checks that the XNU loader reports exactly
the expected missing-firmware error. This does NOT execute XNU or boot macOS.
No network, disk, host kernel module loads, SDK or firmware required.
Use two uncompressed modules built for the supplied x86_64 kernel.
Requires Bash, Python 3, modinfo, native static C toolchain, QEMU and timeout.
--check validates file formats, module identities and kernel release only.
--prepare also builds the disposable initramfs but does not start QEMU.
--world additionally executes an original synthetic Mach-O payload (two
SITE_TAG upcalls and foreign abort, no XNU code). --world-return tests
two upcalls followed by normal return instead. Both need objcopy.
Serial output and test artifacts are in a fresh private directory under TMPDIR.
HELP
}
case "${1:-}" in -h|--help) usage; exit 0;; esac
mode=run
case "${1:-}" in --check) mode=check; shift;; --prepare) mode=prepare; shift;; esac
world=none
case "${1:-}" in --world) world=abort; shift;; --world-return) world=return; shift;; esac
[[ $# == 3 ]] || { usage >&2; exit 2; }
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
echo "Inputs: x86_64 Linux $release and matching fki_x86/xnu_x86 modules"
[[ $mode != check ]] || exit 0
umask 077
work="$(mktemp -d -- "${TMPDIR:-/tmp}/xnulinux-qemu.XXXXXXXX")"
echo "Private work dir: $work"
cc -static -Os -Wall -Wextra -Werror "$here/../tests/qemu-smoke-init.c" -o "$work/init"
if [[ $world != none ]]; then
    flags=()
    [[ $world != return ]] || flags+=(-DSMOKE_NORMAL_RETURN)
    cc -c "${flags[@]}" "$here/../tests/qemu-smoke-world.S" -o "$work/world.o"
    objcopy -O binary -j .text "$work/world.o" "$work/world.bin"
    python3 "$here/../tests/make-smoke-world.py" "$work/world.bin" "$work/world.kernel"
fi
python3 - "$work" "$fki" "$xnu" "$world" <<'PY'
# Write a tiny newc (root-owned *inside the archive*), including /dev/console
# without ever making a device node on the host.
from pathlib import Path
import stat, sys
w = Path(sys.argv[1])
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
        entry('lib/firmware/xnulinux-smoke-world.kernel', stat.S_IFREG | 0o400, (w/'world.kernel').read_bytes())
        entry('xnulinux-smoke-world-'+sys.argv[4], stat.S_IFREG | 0o444)
    entry('TRAILER!!!', 0)
    out.write(b'\0' * (-out.tell() % 512))
PY
[[ $mode != prepare ]] || { echo "Prepared: $work/initramfs.cpio"; exit 0; }
log="$work/serial.log"
# No KVM, external firmware, network, guest disks, shared directories or user QEMU config.
if ! timeout --kill-after=5s 120s qemu-system-x86_64 \
    -no-user-config -nodefaults -machine q35,accel=tcg -cpu max -smp 2 -m 512M \
    -display none -monitor none -serial stdio -nic none -no-reboot \
    -kernel "$kernel" -initrd "$work/initramfs.cpio" \
    -append 'console=ttyS0,115200 rdinit=/init loglevel=7 panic=1 panic_on_warn=1 no5lvl' \
    >"$log" 2>&1; then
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
    for marker in 'XNUSMOKE:WORLD_BEGIN' 'site tag done a1=0x585301' 'site tag done a1=0x585302' 'XNUSMOKE:WORLD_COMPLETE'; do
        grep -Fq -- "$marker" "$log" ||
            { echo "FAIL: missing '$marker'. See $log" >&2; exit 1; }
    done
    if [[ $world == return ]]; then
        grep -Fq -- 'xnu86: vstart returned 0' "$log" ||
            { echo "FAIL: synthetic normal return missing. See $log" >&2; exit 1; }
    else
        for marker in 'xnu86: vstart returned 1' 'xnu: panic: XNUSMOKE synthetic abort after two tags'; do
            grep -Fq -- "$marker" "$log" ||
                { echo "FAIL: missing '$marker'. See $log" >&2; exit 1; }
        done
    fi
    if grep -Fq -- 'XNUSMOKE synthetic register check FAILED' "$log"; then
        echo "FAIL: foreign register corruption. See $log" >&2; exit 1
    fi
    echo "PASS: synthetic foreign entry, both host upcalls and $world verified (no Apple code)."
fi
