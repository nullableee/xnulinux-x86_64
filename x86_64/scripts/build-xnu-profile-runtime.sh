#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Rebuild the six freestanding compiler-rt profile objects used by XNU, not the
# hosted file/atexit runtime. LLVM 20.1.8 matches the Darwin 25.5 raw v10 ABI.
set -euo pipefail
export LC_ALL=C
unset CPATH C_INCLUDE_PATH MACOSX_DEPLOYMENT_TARGET SDKROOT
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
rev=87f0227cb60147a26a1eeb4fb06e3b505e9c7261 # llvmorg-20.1.8, peeled commit
target=x86_64-apple-macos26.0
die() { echo "xnu-profile: $*" >&2; exit 1; }
usage() {
    echo 'Usage: build-xnu-profile-runtime.sh NEW_PREFIX XNU_CLANG_PREFIX DARWIN_SDK [LLVM_SOURCE_ROOT]'
    echo 'Use a user-owned build directory. Optional offline LLVM source root contains compiler-rt/.'
    echo 'Output: libxnu_profile.a and libxnu_profile.a.sha256; no install or kernel build.'
}
if [[ ${1:-} == --help ]]; then usage; exit 0; fi
[[ $# == 3 || $# == 4 ]] || { usage >&2; exit 2; }
(( EUID != 0 )) || die 'run as an ordinary user'
out=$(realpath -m -- "$1")
prefix=$(realpath -e -- "$2")
sdk=$(realpath -e -- "$3")
upstream=
[[ $# == 3 ]] || upstream=$(realpath -e -- "$4")
[[ -f $sdk/usr/include/string.h ]] || die 'a Darwin SDK with public C headers is required'
[[ ! -e $out && ! -L $out ]] || die "refusing to overwrite existing output: $out"
case "$out" in /|/bin|/bin/*|/lib*|/sbin|/sbin/*|/usr|/usr/*|/etc|/etc/*|/boot|/boot/*|/opt|/opt/*) die 'choose a private output directory';; esac
for t in realpath sha256sum python3 llvm-ar llvm-nm llvm-readobj llvm-objdump; do
    command -v "$t" >/dev/null || die "missing $t"
done
bash "$here/build-xnu-clang-linux.sh" --verify --output "$prefix"
mkdir -p -- "$(dirname -- "$out")"
stage=$(mktemp -d -- "$(dirname -- "$out")/.xnu-profile.XXXXXXXX")
trap '[[ ! -d $stage ]] || rm -rf -- "$stage"' EXIT
mkdir -p "$stage/src" "$stage/obj"
cd "$stage"
cp -- "$here/linux/profile-llvmorg-20.1.8.sha256" SOURCES.sha256
# Fetch the exact source closure, not the multi-gigabyte llvm-project checkout.
# Validate even offline inputs and reject extraneous local headers by building
# from a clean staging tree. Never execute upstream scripts.
while read -r hash path; do
    mkdir -p -- "src/$(dirname -- "$path")"
    if [[ -n $upstream ]]; then
        cp -- "$upstream/$path" "src/$path"
    else
        curl --proto '=https' --proto-redir '=https' -fSsL --retry 3 --max-time 60 \
            "https://raw.githubusercontent.com/llvm/llvm-project/$rev/$path" -o "src/$path"
    fi
done < SOURCES.sha256
(cd src && sha256sum -c ../SOURCES.sha256)
cp -- src/compiler-rt/LICENSE.TXT LICENSE.TXT
clang=$prefix/bin/clang
flags=(--target="$target" -isysroot "$sdk" -I"$stage/src/compiler-rt/include" -std=c11 -O2 -mkernel
       -ffreestanding -mno-red-zone -mno-sse -mno-sse2 -mno-mmx -msoft-float -fno-stack-protector
       -DKERNEL_USE=1 -Werror=implicit-function-declaration)
# The symbol names by themselves are insufficient: older Darwin runtimes
# export them with different argument counts. Match both typed declarations.
"$clang" "${flags[@]}" -Isrc/compiler-rt/lib/profile -fsyntax-only -x c - <<'ABI'
#include "InstrProfilingInternal.h"
typedef const __llvm_profile_data *D;
typedef const char *C;
typedef const VTableProfData *V;
typedef uint64_t (*size_fn)(D,D,C,C,C,C,C,C,V,V,C,C);
typedef int (*write_fn)(char *,D,D,C,C,C,C,C,C);
_Static_assert(INSTR_PROF_RAW_VERSION == 10, "raw profile version must be 10");
_Static_assert(__builtin_types_compatible_p(__typeof__(&__llvm_profile_get_size_for_buffer_internal),size_fn),
               "size ABI must accept the 12 XNU range pointers");
_Static_assert(__builtin_types_compatible_p(__typeof__(&__llvm_profile_write_buffer_internal),write_fn),
               "writer ABI must accept a buffer and 8 XNU range pointers");
ABI
names=(InstrProfiling InstrProfilingBuffer InstrProfilingInternal InstrProfilingPlatformDarwin InstrProfilingVersionVar InstrProfilingWriter)
for n in "${names[@]}"; do
    "$clang" "${flags[@]}" -MD -MF "obj/$n.d" -c "src/compiler-rt/lib/profile/$n.c" -o "obj/$n.o"
done
# Record the exact SDK and Clang headers that entered the build; hash them
# without copying/distributing any SDK contents. No implicit Linux headers.
python3 - "$sdk" "$("$clang" -print-resource-dir)" <<'PY'
import hashlib, pathlib, shlex, sys
roots = [(pathlib.Path('src').resolve(), 'src'), (pathlib.Path(sys.argv[1]).resolve(), 'sdk'),
         (pathlib.Path(sys.argv[2]).resolve(), 'clang-resource')]
records = {}
for dep in pathlib.Path('obj').glob('*.d'):
    raw = dep.read_text().replace('\\\n',' ')
    for token in shlex.split(raw.partition(':')[2]):
        path = pathlib.Path(token).resolve(strict=True)
        for root, name in roots:
            if path.is_relative_to(root):
                records[name + '/' + str(path.relative_to(root))] = hashlib.sha256(path.read_bytes()).hexdigest()
                break
        else:
            raise SystemExit('unexpected dependency outside SDK, verified compiler and source: ' + str(path))
pathlib.Path('HEADERS.sha256').write_text(''.join(f'{v}  {k}\n' for k,v in sorted(records.items())))
PY
llvm-ar --format=darwin rcsD libxnu_profile.a obj/*.o
sha256sum libxnu_profile.a > libxnu_profile.a.sha256
read -r digest _ < libxnu_profile.a.sha256
bash "$here/linux/verify-profile-archive.sh" libxnu_profile.a "$digest"
# Net undefined symbols must all be satisfied by XNU memory helpers or the
# Darwin linker's section boundaries, never a userland host runtime.
llvm-nm -ju libxnu_profile.a | awk 'NF && !/:$/ {print}' | sort -u > obj/undef
llvm-nm -jg --defined-only libxnu_profile.a | awk 'NF && !/:$/ {print}' | sort -u > obj/defs
comm -23 obj/undef obj/defs > UNDEFINED.txt
while IFS= read -r sym; do
    case "$sym" in
      ___bzero|_memcpy|_memset) continue;;
    esac
    [[ $sym =~ ^section\$(start|end)\$__DATA\$__llvm_(prf_(bits|cnts|data|names|vnds|vns|vtab)|orderfile)$ ]] || die "unexpected external: $sym"
done < UNDEFINED.txt
{
    echo "llvm_source_revision=$rev"
    echo "source_tag=llvmorg-20.1.8"
    echo "target=$target"
    echo "raw_profile_version=10"
    echo "clang_sha256=$(sha256sum < "$clang" | cut -d' ' -f1)"
    "$clang" --version | sed -n '1p'
    llvm-ar --version | sed -n '1,2p'
    printf 'compile_flags: '; printf '%q ' "${flags[@]}"; printf '\n'
} > BUILD-INFO.txt
mv -Tn -- "$stage" "$out"
[[ ! -e $stage ]] || die 'another process created the destination'
printf 'XNU_PROFILE_RUNTIME=%q\nXNU_PROFILE_RUNTIME_SHA256=%s\n' "$out/libxnu_profile.a" "$digest"
