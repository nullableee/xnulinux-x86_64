#!/usr/bin/env bash
# SPDX-License-Identifier: APSL-2.0
# Structural verification for an explicitly trusted freestanding compiler-rt
# archive; the actual kernel-shaped arithmetic link probe is separate.
set -euo pipefail
export LC_ALL=C
die() { printf 'compiler builtins: %s\n' "$*" >&2; exit 1; }
[[ $# == 2 && $1 == /* && -f $1 && ! -L $1 &&
   $2 =~ ^[[:xdigit:]]{64}$ ]] || die 'expected absolute regular archive and its trusted SHA256'
archive=$(realpath -e -- "$1")
size=$(stat -c %s -- "$archive")
(( size > 8 && size <= 16*1024*1024 )) || die 'archive size out of bounds'
digest=$(sha256sum < "$archive")
[[ ${digest%% *} == "${2,,}" ]] || die 'SHA256 mismatch'
[[ $(head -c 8 -- "$archive") == '!<arch>' ]] ||
    die 'not a self-contained, single-architecture ar archive'
members=$(llvm-ar t "$archive") || die 'cannot inspect archive members'
count=$(awk '
    !/^[a-zA-Z0-9_.+-]+[.]o$/ || seen[$0]++ { bad=1 }
    END { if (bad || NR < 1 || NR > 64) exit 1; print NR }
' <<< "$members") || die 'invalid, duplicate or unbounded archive member list'
llvm-readobj --file-headers "$archive" | awk -v n="$count" '
    /^Format:/ { objects++; if ($0 != "Format: Mach-O 64-bit x86-64") bad=1 }
    /^  CpuSubType:/ { if ($0 ~ /CPU_SUBTYPE_X86_64_ALL/) base++ }
    /^  FileType:/ { if ($0 ~ /Relocatable/) reloc++ }
    END { exit !(n && !bad && objects == n && reloc == n && base == n) }
' || die 'every member must be a baseline x86_64 Mach-O relocatable'
symbols=$(llvm-nm --arch=x86_64 --format=posix --defined-only --extern-only "$archive") ||
    die 'cannot inspect archive symbols'
for name in udivti3 udivmodti4; do
    awk -v sym="___$name" '$1 == sym { defs++; if ($2 == "T") text++ }
        END { exit !(defs == 1 && text == 1) }' <<< "$symbols" ||
        die "missing or ambiguous Darwin builtin text symbol: $name"
done
# This initial arithmetic-only runtime must be self-contained. No userspace
# dependency, profile-provider substitution or unresolved helper is accepted.
undefined=$(llvm-nm -ju "$archive") || die 'cannot inspect undefined symbols'
defined=$(llvm-nm -jg --defined-only "$archive") || die 'cannot inspect external definitions'
net_undefined=$(comm -23 \
    <(awk 'NF && !/:$/ {print}' <<< "$undefined" | sort -u) \
    <(awk 'NF && !/:$/ {print}' <<< "$defined" | sort -u))
[[ -z $net_undefined ]] || die 'unexpected external dependency in freestanding builtin archive'
printf 'PASS: trusted SHA256, %d Mach-O x86_64 members, required arithmetic exports, no external dependencies\n' "$count"
