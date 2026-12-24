#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Build the two AMD64 modules only. Never installs or loads anything.
set -euo pipefail
export LC_ALL=C

die() { printf 'build-linux-modules: %s\n' "$*" >&2; exit 1; }
[[ $# == 0 ]] || die 'usage: KDIR=/path/to/prepared/guest/headers [EXPECTED_RELEASE=...] ./build-linux-modules.sh'
: "${KDIR:?set KDIR to the prepared x86_64 guest kernel build directory}"
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
kdir=$(cd -- "$KDIR" && pwd -P) || die "cannot open KDIR=$KDIR"
for f in Makefile include/config/auto.conf include/config/kernel.release Module.symvers; do
    [[ -s "$kdir/$f" ]] || die "missing or empty $kdir/$f (prepared distro kernel headers required)"
done
grep -qx 'CONFIG_X86_64=y' "$kdir/include/config/auto.conf" || die 'KDIR does not target x86_64'
grep -qx 'CONFIG_MODULES=y' "$kdir/include/config/auto.conf" || die 'KDIR does not support loadable modules'
read -r release < "$kdir/include/config/kernel.release"
[[ -n "$release" && "$release" != *" "* ]] || die 'invalid kernel.release'
[[ -z "${EXPECTED_RELEASE:-}" || "$EXPECTED_RELEASE" == "$release" ]] || die "expected $EXPECTED_RELEASE; headers are $release"
for tool in make modinfo readelf; do command -v "$tool" >/dev/null || die "missing tool: $tool"; done

printf 'Building for %s (KDIR=%s), one job; no installation or module loading.\n' "$release" "$kdir"
make -j1 -C "$kdir" M="$root/fki-ko" modules
make -j1 -C "$kdir" M="$root/xnu-ko" KBUILD_EXTRA_SYMBOLS="$root/fki-ko/Module.symvers" modules
for ko in "$root/fki-ko/fki_x86.ko" "$root/xnu-ko/xnu_x86.ko"; do
    header=$(readelf -h "$ko")
    grep -Eq 'Class:[[:space:]]+ELF64$' <<<"$header" || die "not ELF64: $ko"
    grep -Eq 'Machine:[[:space:]]+Advanced Micro Devices X86-64$' <<<"$header" || die "not AMD64: $ko"
    magic=$(modinfo -F vermagic "$ko")
    [[ "${magic%% *}" == "$release" ]] || die "$ko vermagic: $magic; expected $release"
done
deps=$(modinfo -F depends "$root/xnu-ko/xnu_x86.ko")
[[ ",$deps," == *,fki_x86,* ]] || die 'xnu_x86.ko does not depend on fki_x86'
printf 'PASS: both AMD64 modules have vermagic %s; xnu_x86 depends on fki_x86. This is not a boot test.\n' "$release"
