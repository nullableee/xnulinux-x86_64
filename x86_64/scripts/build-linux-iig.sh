#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Bootstrap the public MIT-licensed portable DriverKit IIG generator.
# Neither an Apple SDK nor an executable from another OS is downloaded.
set -euo pipefail

REV=ea6d147d668ca15d490da638012243fcd705f30d
BASE="https://raw.githubusercontent.com/Nyktis/iig-port/$REV"
VERSION=DriverKit-440
output=
source_dir=
mode=build
check_path=

die() { printf 'linux-iig: %s\n' "$*" >&2; exit 1; }
usage() {
    cat <<'HELP'
Usage: build-linux-iig.sh --output PRIVATE_PREFIX [--source PINNED_SOURCE_DIR]
       build-linux-iig.sh --output PRIVATE_PREFIX --verify
       build-linux-iig.sh --check-source PINNED_SOURCE_DIR
       build-linux-iig.sh --check-executable /path/to/iig

Build pinned public iig-port sources using native Linux x86_64 C++17 and the
host libclang C API. The output parent must be an existing, user-owned writable
directory. Creates PREFIX atomically, retaining source files, LICENSE, NOTICE,
README, toolchain details and checksums. Existing prefixes are verified, never
overwritten. No package installation, SDK download or proprietary tools.
--source reuses an existing exact source bundle (REVISION and SHA256SUMS plus
four pinned source files), without network access. Otherwise download only those
four pinned files. The upstream test/fixture archive is not needed.
--verify checks the cache manifest, source/binary digests, native ELF, version
and an actual synthetic interface generation; never compiles or downloads.
--check-source and --check-executable are separate read-only provenance and
functional checks for existing source and executable files. They do not attest
that an externally built executable came from the pinned source.

Dependencies: bash, coreutils, binutils (readelf), grep, awk and util-linux.
Building also requires curl (unless --source), a native C++17 compiler,
llvm-config and libclang development headers/link library (on Arch Linux:
clang and llvm; on Debian-family distros: clang, llvm-dev, libclang-dev).
HOST_CXX defaults to clang++, LLVM_CONFIG to llvm-config. Uses one low-priority
compiler process with optimization disabled, requiring 4 GiB available memory.
This generator is an independent implementation, not Apple's iig. The smoke
check is not a full DriverKit RPC ABI conformance test.
HELP
}
while (($#)); do
    case "$1" in
        --output) (($# >= 2)) && [[ -z $output && -n $2 && $2 != -* ]] || die 'invalid --output'; output=$2; shift 2 ;;
        --source) (($# >= 2)) && [[ -z $source_dir && -n $2 && $2 != -* ]] || die 'invalid --source'; source_dir=$2; shift 2 ;;
        --verify) [[ $mode == build ]] || die 'conflicting operation'; mode=verify; shift ;;
        --check-source|--check-executable)
            (($# >= 2)) && [[ $mode == build && -n $2 && $2 != -* ]] || die 'invalid check operation'
            mode=${1#--}; check_path=$2; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        -*) die "unknown option: $1" ;;
        *) die "unexpected argument: $1" ;;
    esac
done
[[ $(uname -sm) == 'Linux x86_64' ]] || die 'requires Linux x86_64'
(( EUID != 0 )) || die 'run as an ordinary user, not root'
for tool in realpath sha256sum cmp grep cat; do
    command -v "$tool" >/dev/null || die "missing host dependency: $tool"
done
umask 077

source_manifest() {
    cat <<'SUMS'
d0184312dfa77dc83c41f5cead494ddde9bf822597a38e79e22d476ae68ad194  iig.cpp
1d2c6bcc7276e2dd1ec9d884a23be4e11374818d22872887ece97eca9341eecc  LICENSE
c72e4f31d5809ebf714ce6b7b2f6a24bc8fa999d13030c614a7dcd39b6ebba86  NOTICE
0cab547f85f95614067b6a8d2ba8af258682c205584bbc2b8c5ac68d59e2bab2  README
SUMS
}
manifest() {
    printf '%s\n' "IIG_REPOSITORY=https://github.com/Nyktis/iig-port" \
        "IIG_REVISION=$REV" "IIG_VERSION=$VERSION" "HOST=Linux x86_64" \
        'BUILD_FLAGS=-O0 -std=c++17' 'LICENSE=MIT'
    source_manifest
}
verify_source() {
    local src=$1 name
    [[ -d $src ]] || die "source directory missing: $src"
    for name in iig.cpp LICENSE NOTICE README REVISION SHA256SUMS; do
        [[ -f $src/$name && ! -L $src/$name ]] || die "missing regular source file: $src/$name"
    done
    cmp -s "$src/REVISION" <(printf '%s\n' "$REV") || die "wrong iig-port revision: $src"
    cmp -s "$src/SHA256SUMS" <(source_manifest) || die "wrong source manifest: $src"
    # Use hardcoded names and checksums rather than trusting a supplied manifest.
    (cd "$src" && sha256sum --strict --check <(source_manifest)) || die "source checksum mismatch: $src"
}
verify_executable() {
    local binary=$1 elf
    for tool in readelf mktemp rm; do
        command -v "$tool" >/dev/null || die "missing verification dependency: $tool"
    done
    [[ -f $binary && -x $binary && ! -L $binary ]] || die "native executable missing: $binary"
    elf=$(LC_ALL=C readelf -h -- "$binary") || die "not an ELF executable: $binary"
    grep -Eq 'Class:[[:space:]]+ELF64$' <<<"$elf" &&
        grep -Eq 'Machine:.*X86-64$' <<<"$elf" || die 'wrong host executable architecture'
    [[ $("$binary" --version) == "$VERSION" ]] || die 'wrong generator version'
    # A standalone original interface exercises libclang parsing, ID generation,
    # dispatch and request validation. Not an exhaustive wire-ABI proof.
    (
        probe=$(mktemp -d -- "${TMPDIR:-/tmp}/iig-smoke.XXXXXXXX") || exit 1
        trap 'rm -rf -- "$probe"' EXIT
        cat > "$probe/Probe.iig" <<'IIG' || exit 1
typedef int kern_return_t;
class __attribute__((annotate("kernel"))) Probe {
public:
  kern_return_t Ping(unsigned value);
};
IIG
        "$binary" --def "$probe/Probe.iig" --header "$probe/Probe.h" \
            --impl "$probe/Probe.iig.cpp" --framework-name DriverKit -- \
            --target=x86_64-apple-macos26.0 -x c++ -std=c++17 -nostdinc || exit 1
        grep -Eq '^#define Probe_Ping_ID[[:space:]]+0xb1a7af3f53623d30ULL$' "$probe/Probe.h" || exit 1
        grep -Fq 'struct Probe_Ping_Msg_With_Content' "$probe/Probe.iig.cpp" || exit 1
        grep -Fq 'case Probe_Ping_ID:' "$probe/Probe.iig.cpp" || exit 1
        grep -Fq 'rpc.sendSize < sizeof(Probe_Ping_Msg_With_Content)' "$probe/Probe.iig.cpp" || exit 1
        printf '%s\n' 'class Broken {' > "$probe/Broken.iig" || exit 1
        if "$binary" --def "$probe/Broken.iig" --header "$probe/Broken.h" \
            --impl "$probe/Broken.iig.cpp" -- -x c++ -std=c++17 -nostdinc > /dev/null 2>&1; then
            die 'invalid interface generation unexpectedly succeeded'
        fi
        [[ ! -e $probe/Broken.h && ! -e $probe/Broken.iig.cpp ]]
    ) || die 'generator smoke test failed'
}
verify_install() {
    local prefix=$1 name
    [[ -d $prefix && ! -L $prefix/source && ! -L $prefix/bin ]] || die "invalid prefix: $prefix"
    for name in build-manifest build-info install.sha256; do
        [[ -f $prefix/$name && -s $prefix/$name && ! -L $prefix/$name ]] || die "missing build record: $prefix/$name"
    done
    cmp -s "$prefix/build-manifest" <(manifest) || die "build manifest mismatch: $prefix"
    verify_source "$prefix/source"
    [[ -f $prefix/bin/iig && ! -L $prefix/bin/iig && -x $prefix/bin/iig ]] || die "missing regular executable: $prefix/bin/iig"
    cmp -s "$prefix/install.sha256" <(cd "$prefix" && sha256sum bin/iig build-info) || die "installation checksum mismatch: $prefix"
    verify_executable "$prefix/bin/iig"
    printf 'LINUX_IIG_VERIFIED: %s/bin/iig\n' "$prefix"
}

case "$mode" in
    check-source|check-executable)
        [[ -z $output && -z $source_dir ]] || die 'check modes do not take --output or --source'
        check_path=$(realpath -e -- "$check_path") || die 'check path does not exist'
        if [[ $mode == check-source ]]; then
            verify_source "$check_path"
            printf 'LINUX_IIG_SOURCE_VERIFIED: %s\n' "$check_path"
        else
            verify_executable "$check_path"
            printf 'LINUX_IIG_FUNCTIONAL_CHECK_PASSED: %s\n' "$check_path"
        fi
        exit 0 ;;
esac
[[ -n $output ]] || { usage >&2; exit 2; }
[[ $mode != verify || -z $source_dir ]] || die '--verify does not take --source'
output=$(realpath -m -- "$output")
# Never install into a system location. Reuse an existing installation only
# after verifying it; an unrelated tree is never adopted or overwritten.
case "$output" in
    /|/bin|/bin/*|/boot|/boot/*|/dev|/dev/*|/etc|/etc/*|/lib|/lib/*|/lib64|/lib64/*|/opt|/opt/*|/proc|/proc/*|/run|/run/*|/sbin|/sbin/*|/sys|/sys/*|/usr|/usr/*|/var/lib|/var/lib/*)
        die 'choose a private output prefix' ;;
esac
if [[ -e $output || -L $output ]]; then
    [[ -z $source_dir ]] || die 'existing PREFIX cannot be replaced with --source'
    verify_install "$output"
    exit 0
fi
[[ $mode == build ]] || die "no existing installation: $output"
for tool in awk cp dirname mkdir mktemp mv rm nice ionice readelf; do
    command -v "$tool" >/dev/null || die "missing build dependency: $tool"
done
parent=$(dirname -- "$output")
[[ -d $parent && -O $parent && -w $parent ]] || die "output parent must be user-owned and writable: $parent"
if [[ -n $source_dir ]]; then
    source_dir=$(realpath -e -- "$source_dir") || die 'source directory does not exist'
    verify_source "$source_dir"
else
    command -v curl >/dev/null || die 'missing curl (or use --source)'
fi
host_cxx=$(command -v "${HOST_CXX:-clang++}") || die 'HOST_CXX unavailable'
llvm_config=$(command -v "${LLVM_CONFIG:-llvm-config}") || die 'LLVM_CONFIG unavailable'
[[ $host_cxx == /* && $llvm_config == /* ]] || die 'use absolute paths or PATH-installed host tools'
llvm_inc=$("$llvm_config" --includedir)
llvm_lib=$("$llvm_config" --libdir)
[[ -f $llvm_inc/clang-c/Index.h ]] || die "libclang development headers missing: $llvm_inc/clang-c/Index.h"
[[ -f $llvm_lib/libclang.so ]] || die "libclang link library missing: $llvm_lib/libclang.so"
[[ $llvm_inc != *[[:space:]]* && $llvm_lib != *[[:space:]]* ]] || die 'LLVM installation path contains whitespace'
# llvm-config emits compiler/linker flags as space-separated arguments. Do not
# eval its output. Retain the selected libclang's runtime search path privately.
flags=$("$llvm_config" --cxxflags)
read -r -a cxxflags <<<"${flags//$'\n'/ }"
flags=$("$llvm_config" --ldflags)
read -r -a ldflags <<<"${flags//$'\n'/ }"

stage=$(mktemp -d -- "$parent/.iig-bootstrap.XXXXXXXX")
trap '[[ -z $stage ]] || rm -rf -- "$stage"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -- "$stage/source" "$stage/bin"
for name in iig.cpp LICENSE NOTICE README; do
    if [[ -n $source_dir ]]; then
        cp -- "$source_dir/$name" "$stage/source/$name"
    else
        curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
            --retry 2 --connect-timeout 15 --max-time 120 \
            "$BASE/$name" --output "$stage/source/$name"
    fi
done
printf '%s\n' "$REV" > "$stage/source/REVISION"
source_manifest > "$stage/source/SHA256SUMS"
verify_source "$stage/source"
available=$(awk '/^MemAvailable:/{print $2; exit}' /proc/meminfo)
[[ $available =~ ^[0-9]+$ && $available -ge 4194304 ]] || die 'at least 4 GiB available memory required before compiling'
(
    cd "$stage/source"
    nice -n 15 ionice -c3 "$host_cxx" "${cxxflags[@]}" -O0 -std=c++17 \
        "${ldflags[@]}" iig.cpp -lclang -Xlinker -rpath -Xlinker "$llvm_lib" -o ../bin/iig
)
manifest > "$stage/build-manifest"
{
    printf 'HOST_CXX=%s\nLLVM_CONFIG=%s\n' "$host_cxx" "$llvm_config"
    "$host_cxx" --version
    printf 'LLVM_VERSION=%s\nLLVM_LIBRARY_DIR=%s\n' "$("$llvm_config" --version)" "$llvm_lib"
    printf 'COMPILE_COMMAND='; printf '%q ' "$host_cxx" "${cxxflags[@]}" -O0 -std=c++17 \
        "${ldflags[@]}" iig.cpp -lclang -Xlinker -rpath -Xlinker "$llvm_lib" -o ../bin/iig
    printf '\n'
} > "$stage/build-info"
(cd "$stage" && sha256sum bin/iig build-info) > "$stage/install.sha256"
verify_install "$stage"
# GNU mv -n never clobbers a prefix created concurrently. Confirm that the
# staging directory actually moved; its cleanup trap owns only this path.
mv -T -n -- "$stage" "$output"
[[ ! -e $stage ]] || die "output appeared during build: $output"
stage=
printf 'LINUX_IIG_INSTALLED: %s/bin/iig\n' "$output"
