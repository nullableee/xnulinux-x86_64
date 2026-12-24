#!/usr/bin/env bash
# SPDX-License-Identifier: APSL-2.0
# Build the SDK-free Clang front end and X86 backend needed by modern XNU.
# Use an Ubuntu CI runner for this large build, not an interactive workstation.
set -euo pipefail

LLVM_REV=58c46bae21181fb4240cf964461bea738d96d50e
UNIXNU_REV=6a8a3639b16b2bae452034e3701b03d8d9a4b111
PATCH_SHA256=7c9f2cb16ff1cc045d246fa6d1b6fbe6c90dc1540839a4219a0045219792dba9
LICENSE_SHA256=5b1d3d911103cb0f41641ec0964c5ac1f7e229f57aa072b6ac38bae913a1307b
TARGET=x86_64-apple-macos26.5
# The UniXNU patch implements the actual XNU allocator type-signature traits
# through Clang AST type/layout analysis (not constant-valued compatibility
# macros). It adds source under Apache-2.0 WITH LLVM-exception. UniXNU's
# repository is BSD-2-Clause-Patent. Preserve both notices.
PATCH_BASE="https://raw.githubusercontent.com/UniXNU/UniXNU/$UNIXNU_REV"
JOBS=${JOBS:-2}
MIN_FREE_GIB=${MIN_FREE_GIB:-12}
output=
work_root=${RUNNER_TEMP:-/var/tmp}
verify_only=0

die() { echo "xnu-clang: $*" >&2; exit 1; }
usage() {
    cat <<'HELP'
Usage: build-xnu-clang-linux.sh --output PREFIX [--work-root DIR] [--verify]
       build-xnu-clang-linux.sh PREFIX [WORK_ROOT]
       build-xnu-clang-linux.sh --help

Build pinned public LLVM/Clang sources with the pinned UniXNU XNU-type-trait
patch, on a Linux x86_64 host. Installs only Clang and its resource headers to
PREFIX. If PREFIX is a valid, matching cache, runs its regression and exits.
--verify checks an existing installation without downloading or building.
JOBS defaults to 2, MIN_FREE_GIB to 12, HOST_CC/HOST_CXX to host clang/clang++.
Requires a writable private build directory on disk; never installs packages,
writes /usr/bin, loads modules, or downloads Apple binaries/SDKs.
HELP
}
while (($#)); do
    case "$1" in
        --output) (($# >= 2)) || die "missing --output value"; [[ -z $output ]] || die "duplicate output"; output=$2; shift 2 ;;
        --work-root) (($# >= 2)) || die "missing --work-root value"; work_root=$2; shift 2 ;;
        --verify) verify_only=1; shift ;;
        -h|--help) usage; exit 0 ;;
        -*) die "unknown option: $1" ;;
        *) if [[ -z $output ]]; then output=$1; elif [[ $work_root == "${RUNNER_TEMP:-/var/tmp}" ]]; then work_root=$1; else die "too many arguments"; fi; shift ;;
    esac
done
[[ -n $output ]] || { usage >&2; exit 2; }
[[ $(uname -sm) == 'Linux x86_64' ]] || die "requires x86_64 Linux"
[[ $JOBS =~ ^[1-8]$ ]] || die "JOBS must be 1..8 (default 2)"
[[ $MIN_FREE_GIB =~ ^[1-9][0-9]?$ ]] || die "MIN_FREE_GIB must be 1..99"
for tool in realpath cmp sha256sum python3; do
    command -v "$tool" >/dev/null || die "missing $tool"
done
output=$(realpath -m -- "$output")
# Never allow installation over a system directory or any existing tree.
[[ $output != / && $output != /usr && $output != /usr/* &&
   $output != /bin && $output != /bin/* && $output != /sbin && $output != /sbin/* &&
   $output != /lib && $output != /lib/* && $output != /lib64 && $output != /lib64/* ]] ||
    die "choose a private output prefix"

manifest() {
    printf '%s\n' \
        "LLVM_REV=$LLVM_REV" "UNIXNU_REV=$UNIXNU_REV" \
        "PATCH_SHA256=$PATCH_SHA256" "LICENSE_SHA256=$LICENSE_SHA256" \
        "LLVM_TARGETS_TO_BUILD=X86" "LLVM_ENABLE_ASSERTIONS=ON" \
        "TEST_TARGET=$TARGET"
}

# The semantic checks are deliberately stronger than __has_builtin: a real
# implementation must distinguish pointers/data, handle layouts, annotations
# and reject an incompatible type, in both languages XNU uses.
verify_compiler() {
    local prefix=$1 clang cxx resource
    clang="$prefix/bin/clang"; cxx="$prefix/bin/clang++"
    [[ -x $clang && -x $cxx ]] || die "incomplete Clang install: $prefix"
    resource=$("$clang" -print-resource-dir)
    [[ -f $resource/include/stdint.h && -f $resource/include/stddef.h ]] ||
        die "compiler resource headers missing: $resource"
    cmp -s "$prefix/share/xnu-clang-build/manifest" <(manifest) ||
        die "compiler pin/variant mismatch: $prefix"
    "$clang" -target "$TARGET" -mkernel -Werror=unknown-attributes -fsyntax-only -x c - <<'C'
#if !__has_builtin(__builtin_xnu_type_summary) || !__has_builtin(__builtin_xnu_type_signature) || !__has_builtin(__builtin_xnu_types_compatible)
#error Missing modern XNU type traits
#endif
struct mixed { void *p; unsigned long n; };
struct __attribute__((packed)) overlapped { unsigned int n; void *p; };
typedef unsigned long pointer_value __attribute__((xnu_usage_semantics("pointer")));
_Static_assert(sizeof(void *) == 8, "wrong target width");
_Static_assert(__builtin_xnu_type_summary(void *) == 2, "pointer");
_Static_assert(__builtin_xnu_type_summary(unsigned long) == 4, "data");
_Static_assert(__builtin_xnu_type_summary(struct mixed) == 6, "mixed layout");
_Static_assert(__builtin_xnu_type_summary(struct overlapped) == 10, "overlap");
_Static_assert(__builtin_xnu_type_summary(pointer_value) == 2, "annotation");
_Static_assert(__builtin_xnu_types_compatible(void *, int *), "same pointer layout");
_Static_assert(!__builtin_xnu_types_compatible(void *, unsigned long), "different layout");
const char *signature = __builtin_xnu_type_signature(struct mixed);
C
    "$cxx" -target "$TARGET" -mkernel -std=c++17 -Werror=unknown-attributes -fsyntax-only -x c++ - <<'CXX'
struct Mixed { void *p; unsigned long n; };
struct Polymorphic { virtual void f(); unsigned long n; };
struct Derived : Polymorphic { void *p; };
template <class T> constexpr unsigned long summary() { return __builtin_xnu_type_summary(T); }
template <class T> constexpr const char *sig() { return __builtin_xnu_type_signature(T); }
static_assert(summary<Mixed>() == 6, "template-instantiated summary");
static_assert(summary<Polymorphic>() == 6 && sig<Polymorphic>()[0] == '1', "vtable pointer");
static_assert(summary<Derived>() == 6, "inherited vtable pointer");
static_assert(summary<void *[2]>() == 2, "array layout");
static_assert(sig<Mixed>()[0] == '1' && sig<Mixed>()[1] == '2' && sig<Mixed>()[2] == 0,
              "signature contents");
static_assert(!__builtin_xnu_types_compatible(void *, unsigned long), "different layout");
CXX
    # Compile a tiny actual Mach-O object. No SDK, no linking or execution.
    "$clang" -target "$TARGET" -mkernel -ffreestanding -c -x c -o - - <<'C' |
#include <stdint.h>
_Static_assert(sizeof(uintptr_t) == 8, "resource header ABI");
void xnu_clang_probe(void) {}
C
        python3 -c 'import struct,sys; b=sys.stdin.buffer.read(); assert len(b)>=32 and struct.unpack_from("<4I",b)[:2]==(0xfeedfacf,0x1000007) and struct.unpack_from("<4I",b)[3]==1, "not Mach-O x86_64 object"'
    "$clang" --version
    echo "XNU_CLANG_VERIFIED: $prefix"
}

if [[ -e "$output" ]]; then
    verify_compiler "$output"
    exit 0
fi
((verify_only == 0)) || die "no existing compiler at $output"

for tool in git curl cmake ninja clang clang++ ld.lld df; do
    command -v "$tool" >/dev/null || die "missing build tool: $tool"
done
host_cc=$(command -v "${HOST_CC:-clang}") || die "HOST_CC unavailable"
host_cxx=$(command -v "${HOST_CXX:-clang++}") || die "HOST_CXX unavailable"
mkdir -p -- "$work_root" "$(dirname -- "$output")"
work_root=$(realpath -- "$work_root")
[[ $(stat -f -c %T "$work_root") != tmpfs ]] || die "use disk-backed build directory, not tmpfs"
free_kib=$(df -Pk -- "$work_root" | awk 'END {print $4}')
[[ $free_kib =~ ^[0-9]+$ && $free_kib -ge $((MIN_FREE_GIB * 1024 * 1024)) ]] ||
    die "need at least ${MIN_FREE_GIB} GiB free in $work_root"
work=$(mktemp -d -- "$work_root/xnu-clang-work.XXXXXXXX")
stage=
cleanup() {
    # These are private paths created by mktemp above, not caller source trees.
    rm -rf -- "$work"
    [[ -z $stage ]] || rm -rf -- "$stage"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
stage=$(mktemp -d -- "$(dirname -- "$output")/.xnu-clang-stage.XXXXXXXX")
mkdir -p "$stage/share/xnu-clang-build"

echo "LLVM $LLVM_REV, UniXNU $UNIXNU_REV; JOBS=$JOBS"
curl -fLSs --retry 3 --connect-timeout 15 --max-time 120 \
    "$PATCH_BASE/scripts/linux/llvm-xnu-builtin-type.patch" -o "$work/xnu-type-traits.patch"
printf '%s  %s\n' "$PATCH_SHA256" "$work/xnu-type-traits.patch" | sha256sum --check -
curl -fLSs --retry 3 --connect-timeout 15 --max-time 120 \
    "$PATCH_BASE/LICENSE" -o "$stage/share/xnu-clang-build/UniXNU-LICENSE"
printf '%s  %s\n' "$LICENSE_SHA256" "$stage/share/xnu-clang-build/UniXNU-LICENSE" | sha256sum --check -

# Shallow sparse checkout avoids unrelated LLVM targets and projects on disk.
src="$work/llvm-project"
git init -q "$src"
git -C "$src" remote add origin https://github.com/llvm/llvm-project.git
git -C "$src" sparse-checkout init --cone
# LLVM 24 unconditionally imports llvm-libc-common-utilities from
# cmake/Modules/FindLibcCommonUtils.cmake, even when building just Clang.
# It consumes libc's shared source headers; this does NOT enable the libc
# runtime, compiler-rt, libc++ or other unrelated projects.
git -C "$src" sparse-checkout set clang llvm cmake third-party libc
git -C "$src" fetch --no-tags --depth=1 --filter=blob:none origin "$LLVM_REV"
git -C "$src" checkout --detach FETCH_HEAD
[[ $(git -C "$src" rev-parse HEAD) == "$LLVM_REV" ]] || die "LLVM commit mismatch"
git -C "$src" apply --check "$work/xnu-type-traits.patch"
git -C "$src" apply "$work/xnu-type-traits.patch"
cp -- "$src/llvm/LICENSE.TXT" "$stage/share/xnu-clang-build/LLVM-LICENSE"
cp -- "$src/clang/LICENSE.TXT" "$stage/share/xnu-clang-build/Clang-LICENSE"
cp -- "$work/xnu-type-traits.patch" "$stage/share/xnu-clang-build/llvm-xnu-builtin-type.patch"

cmake -S "$src/llvm" -B "$work/build" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    "-DCMAKE_C_COMPILER=$host_cc" "-DCMAKE_CXX_COMPILER=$host_cxx" \
    "-DCMAKE_INSTALL_PREFIX=$stage" \
    -DLLVM_ENABLE_PROJECTS=clang -DLLVM_TARGETS_TO_BUILD=X86 \
    -DLLVM_ENABLE_RUNTIMES= -DLLVM_INCLUDE_RUNTIMES=OFF \
    -DCLANG_ENABLE_CIR=OFF -DLLVM_ENABLE_BINDINGS=OFF \
    -DLLVM_ENABLE_ASSERTIONS=ON -DLLVM_USE_LINKER=lld \
    -DLLVM_INCLUDE_TESTS=OFF -DLLVM_INCLUDE_EXAMPLES=OFF \
    -DLLVM_INCLUDE_BENCHMARKS=OFF -DLLVM_INCLUDE_DOCS=OFF \
    -DCLANG_ENABLE_STATIC_ANALYZER=OFF -DCLANG_ENABLE_ARCMT=OFF \
    -DLLVM_PARALLEL_LINK_JOBS=1 -DLLVM_PARALLEL_COMPILE_JOBS="$JOBS"
cmake --build "$work/build" --parallel "$JOBS" --target install-clang install-clang-resource-headers
[[ -x $stage/bin/clang ]] || die "Clang missing from install"
# The clang driver uses argv[0] to choose C vs C++ mode.
[[ -x $stage/bin/clang++ ]] || ln -s clang "$stage/bin/clang++"
manifest > "$stage/share/xnu-clang-build/manifest"
"$stage/bin/clang" --version > "$stage/share/xnu-clang-build/clang-version.txt"
"$host_cc" --version > "$stage/share/xnu-clang-build/host-cc-version.txt"
"$host_cxx" --version > "$stage/share/xnu-clang-build/host-cxx-version.txt"
verify_compiler "$stage"
[[ ! -e $output ]] || die "output appeared during build"
mv -T -- "$stage" "$output"
stage=
# Ensure the installed resource headers and driver remain usable after the move.
verify_compiler "$output"
