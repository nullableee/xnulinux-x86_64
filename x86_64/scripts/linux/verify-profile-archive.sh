#!/usr/bin/env bash
# SPDX-License-Identifier: APSL-2.0
# Validate a trusted, source-built compiler-rt archive before putting it into XNU.
set -euo pipefail
export LC_ALL=C
die() { printf 'profile runtime: %s\n' "$*" >&2; exit 1; }
[[ $# == 2 && -f $1 && $2 =~ ^[[:xdigit:]]{64}$ ]] || die 'expected archive and its trusted SHA256'
archive=$(realpath -e -- "$1")
digest=$(sha256sum < "$archive")
[[ ${digest%% *} == "${2,,}" ]] || die 'SHA256 mismatch'
# Reject thin archives: their members are external files outside the digest.
# Accept only regular ar containing actual Darwin x86-64 relocatable objects.
[[ $(head -c 8 -- "$archive") == '!<arch>' ]] || die 'not a self-contained, single-architecture ar archive'
members=$(llvm-ar t "$archive" | awk 'END {print NR}')
llvm-readobj --file-headers "$archive" | awk -v n="$members" '
    /^Format:/ { objects++; if ($0 != "Format: Mach-O 64-bit x86-64") bad=1 }
    /^  CpuSubType:/ { if ($0 ~ /CPU_SUBTYPE_X86_64_ALL/) base++ }
    /^  FileType:/ { if ($0 ~ /Relocatable/) reloc++ }
    END { exit !(n && !bad && objects == n && reloc == n && base == n) }
' || die 'every archive member must be a baseline x86_64 Mach-O relocatable'
symbols=$(llvm-nm --arch=x86_64 --format=posix --defined-only --extern-only "$archive")
for name in get_size_for_buffer_internal write_buffer_internal get_num_bitmap_bytes get_num_vtable; do
    awk -v sym="___llvm_profile_$name" '$1 == sym { defs++; if ($2 == "T") text++ }
        END { exit !(defs == 1 && text == 1) }' <<< "$symbols" || die "missing or ambiguous Darwin profile text symbol: $name"
done
# The names above exist in both v10 and v11 runtimes. Read the actual
# uint64_t in the defining object, not a string or the source's version.
# The pinned freestanding compiler-rt build puts this one variable in a
# dedicated member. Verify the symbol points at precisely the displayed bytes.
version_obj=InstrProfilingVersionVar.o
awk '$1 == "___llvm_profile_raw_version" { defs++; if ($2 == "D") data++ }
    END { exit !(defs == 1 && data == 1) }' <<< "$symbols" || die 'missing or ambiguous raw-version definition'
llvm-ar t "$archive" | awk -v member="$version_obj" '$0 == member { n++ } END { exit !(n == 1) }' ||
    die 'expected one dedicated raw-version member'
llvm-ar p "$archive" "$version_obj" | llvm-objdump --macho --full-contents --section=__DATA,__data --syms - |
    awk '
        $0 == "Contents of (__DATA,__data) section" { data=1; next }
        $0 == "SYMBOL TABLE:" { data=0; next }
        data && NF {
            rows++
            if (NF == 9 && tolower($2) == "0a" && $3 $4 $5 $6 $7 $8 $9 == "00000000000000")
                addr="@" $1
        }
        !data && $NF == "___llvm_profile_raw_version" && / O __DATA,__data / { sym="@" $1 }
        END { exit !(rows == 1 && addr != "" && sym == addr) }
    ' || die 'raw profile version is not 10 (Darwin 25.5 x86_64 ABI)'
printf 'PASS: checked SHA256, %d Mach-O x86_64 members, required PGO exports and raw profile v10\n' "$members"
