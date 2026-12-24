#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Build the public cross-platform MIG 138 source in an isolated user directory.
# XNU 12377 requires -mach_msg2; older MIG versions cannot generate the modern
# kernel server ABI. Never discard that option as a workaround.
set -euo pipefail

rev=f337e600741638896fb6056ce87c6479f74b89a3
repo=https://github.com/markmentovai/bootstrap_cmds.git
[[ $# == 1 || $# == 2 ]] || { echo "Usage: $0 PRIVATE_BUILD_DIRECTORY [XNU_SOURCE]" >&2; exit 2; }
(( EUID != 0 )) || { echo 'Run as an ordinary user, not root.' >&2; exit 2; }
[[ $(uname -s) == Linux ]] || { echo 'This bootstrap is intended for Linux.' >&2; exit 2; }
for t in git make autoreconf automake bison flex cc nice ionice awk; do
    command -v "$t" >/dev/null || { echo "Required host tool missing: $t" >&2; exit 2; }
done
low() { nice -n 15 ionice -c3 "$@"; }
guard() {
    local available
    available=$(awk '/^MemAvailable:/{print $2; exit}' /proc/meminfo)
    [[ $available =~ ^[0-9]+$ && $available -ge 4194304 ]] ||
        { echo 'At least 4 GiB available memory required before compiling.' >&2; exit 1; }
}
umask 077
mkdir -p -- "$1"
root=$(realpath -e -- "$1")
src="$root/source"
obj="$root/obj"
prefix="$root/install"
if [[ ! -e "$src" ]]; then
    git init -q "$src"
    git -C "$src" fetch --quiet --depth=1 "$repo" "$rev"
    git -C "$src" -c advice.detachedHead=false checkout -q FETCH_HEAD
fi
[[ $(git -C "$src" rev-parse HEAD) == "$rev" ]] ||
    { echo "Unexpected MIG source revision, expected $rev" >&2; exit 2; }
git -C "$src" diff --quiet HEAD -- ||
    { echo 'Tracked MIG source is modified; refusing to build.' >&2; exit 2; }
guard
(cd "$src" && low autoreconf --install)
mkdir -p "$obj"
guard
(cd "$obj" && low "$src/configure" --prefix="$prefix" "CC=${CC:-cc}")
guard
low make -C "$obj" -j1
low make -C "$obj" -j1 install

# Upstream's driver pipeline otherwise checks only migcom's exit status.
# Activate pipefail on our private installed copy, not the tracked source.
# Avoid -e: the upstream realpath shell helper intentionally returns 1.
sed -i '2i set -o pipefail' "$prefix/bin/mig"
[[ "$(env MIGCOM="$prefix/bin/migcom" "$prefix/bin/mig" -version)" == bootstrap_cmds-138 ]]

# Optional compatibility gate using the supplied unmodified/patched XNU
# tree's exact definitions, no SDK and no executing target objects.
if [[ $# == 2 ]]; then
    for t in clang python3; do
        command -v "$t" >/dev/null || { echo "Required test tool missing: $t" >&2; exit 2; }
    done
    xnu=$(realpath -e -- "$2")
    probe=$(mktemp -d "$root/probe.XXXXXXXX")
    (
        cd "$probe"
        for name in task mach_vm vm_map mach_port; do
            env -u SDKROOT MIGCC="$(command -v clang)" MIGCOM="$prefix/bin/migcom" \
                "$prefix/bin/mig" -target x86_64-apple-macos26.0 -arch x86_64 \
                -novouchers -nostdinc -I"$xnu/osfmk" -I"$xnu/bsd" -I"$xnu/EXTERNAL_HEADERS" \
                -DMACH_KERNEL_PRIVATE -DKERNEL=1 -DKERNEL_PRIVATE=1 -DKERNEL_SERVER=1 -mach_msg2 \
                -header /dev/null -user /dev/null -sheader "${name}_server.h" -server "${name}_server.c" \
                "$xnu/osfmk/mach/$name.defs"
            [[ -s ${name}_server.h && -s ${name}_server.c ]]
            grep -q 'mig_kern_routine_t' "${name}_server.c"
        done
        python3 "$xnu/tools/vm_sanitize_enforcement.py" task_server.c mach_vm_server.c vm_map_server.c mach_port_server.c
    )
    echo "XNU KernelServer -mach_msg2 and VM sanitization verification PASS: $probe"
fi
echo "MIG 138 at $prefix/bin/mig"
echo "MIGCOM at $prefix/bin/migcom"
