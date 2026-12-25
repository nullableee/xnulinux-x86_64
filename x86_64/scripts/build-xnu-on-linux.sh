#!/usr/bin/env bash
# SPDX-License-Identifier: APSL-2.0
# Experimental Linux host cross-build. Explicit local, trusted inputs only.
set -euo pipefail
export LC_ALL=C
ulimit -c 0
here=$(cd -- "$(dirname -- "$0")" && pwd)
usage() {
    cat <<'HELP'
Usage: build-xnu-on-linux.sh [--check | --build] PATCHED_XNU BUILD_DIR TOOLCHAIN_USR SDK_DIR
--check (default) tests native ELF host tools, Darwin Mach-O and MIG tool routing,
                  and checks XNU-specific compiler builtins. Exit 3 = blocker.
--build           only starts make after every preflight gate passes.

Use a freshly prepared xnu-12377.121.6 source tree with this project's patches
and source-built, trusted Darwin tools/SDK provided by the caller. This script
never fetches or installs tools, edits the source tree, loads host modules, or
copies firmware. Output and logs go into a new private subdirectory of BUILD_DIR.
It uses the SDK's real version; an older open Darwin SDK is not macOS 26's SDK.
HOST_CC selects an ELF-producing native C compiler (default: clang).
TARGET_CLANG/TARGET_CLANGXX select the Darwin-target capable compiler drivers
(default: clang/clang++). A normal upstream Clang without XNU allocator type
builtins is NOT sufficient. MIG_TOOL/MIGCOM_TOOL can point to a compatible
native MIG pair (including -mach_msg2 support). TARGET_LD (or DARWIN_LD)
selects a kernel-capable Darwin linker; use TARGET_LD_LIBRARY_PATH if that
linker needs private host libraries. XNU_HOST_MACHO_HEADERS and
XNU_HOST_MACHO_LIBDIR select native cctools headers/libraries for Linux SETUP
utilities. HOST_TCSH can select a locally provided tcsh. Build resource usage
is limited to one make job.
XNU_PROFILE_RUNTIME and XNU_PROFILE_RUNTIME_SHA256 select a verified, pinned
single-architecture Mach-O compiler-rt profile archive for the target compiler.
The 10.15 SDK's libcc_kext implements an incompatible older PGO ABI. Build
the compatible archive with build-xnu-profile-runtime.sh first.
Optional XNU_BUILTINS_RUNTIME and XNU_BUILTINS_RUNTIME_SHA256 select a
trusted freestanding x86_64 Mach-O compiler-rt arithmetic archive. This is
separate from the PGO runtime. Its digest, required 128-bit division exports,
self-contained objects, actual kernel-shaped link and explicit absolute
linker forwarding must all pass. Omit both to retain the SDK libcc_kext path.
A requested but invalid archive never falls back to the SDK runtime.
Optional XNU_FIREHOSE_KERNEL_ARCHIVE, XNU_FIREHOSE_KERNEL_HEADER and
XNU_FIREHOSE_SOURCE_SHA256 must be set together. The pinned source-built
firehose candidate and generated header are verified, and only a new private
copy of PATCHED_XNU gets the genuine header and absolute archive argument.
Obtain the prepared source fingerprint with
scripts/linux/stage-private-security-headers.py fingerprint PATCHED_XNU.
Default builds keep the historical firehose stub. This opt-in prepares
compile/link inputs; it makes no claim of runtime availability.

IIG_BUNDLE selects the unpacked verified Xcode-generated source bundle. No
implicit fallback to the old local placeholder iig-linux is allowed.
Alternatively, IIG_TOOL and IIG_TOOL_SHA256 select an explicit verified native
IIG candidate; IIG_REFERENCE_KERNEL and IIG_REFERENCE_KERNEL_SHA256 provide
an authenticated same-tag Apple-built XNU for the native RPC ID gate.
Optional IIG_RESOURCE_DIR selects its host Clang resource directory.
Native IIG preflight proves generated pairs and IDs, not complete Apple ABI.
XNU_LINUX_MOCKFS=1 enables the upstream MOCKFS option for this DEVELOPMENT
smoke build only, using a private MASTER config copy. Default 0 keeps normal
configuration. Runtime mounting requires the separate explicit smoke gate.
XNU_LINUX_FAT_DIAG=1 selects a dedicated DEVELOPMENT-only xnufatdiag
fixture kernel using the same private MOCKFS baseline plus XNUFATDIAG.
XNU_LINUX_MACHO_DIAG=1 selects the source-patched Mach-O data diagnostic
using the same filesystem baseline plus XNUMACHODIAG. The FAT and Mach-O
modes are mutually exclusive. Both default to 0.
HELP
}
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
mode=check
case "${1:-}" in
    -h|--help) usage; exit 0 ;;
    --check) shift ;;
    --build) mode=build; shift ;;
esac
[[ $# == 4 ]] || { usage >&2; exit 2; }
builtins=0
if [[ -n ${XNU_BUILTINS_RUNTIME:-} || -n ${XNU_BUILTINS_RUNTIME_SHA256:-} ]]; then
    [[ ${XNU_BUILTINS_RUNTIME:-} == /* && -f ${XNU_BUILTINS_RUNTIME:-} &&
       -r ${XNU_BUILTINS_RUNTIME:-} && ! -L ${XNU_BUILTINS_RUNTIME:-} &&
       ${XNU_BUILTINS_RUNTIME_SHA256:-} =~ ^[[:xdigit:]]{64}$ ]] ||
        fail 'Set absolute XNU_BUILTINS_RUNTIME and its trusted XNU_BUILTINS_RUNTIME_SHA256 together.'
    builtins=1
fi
firehose=0
if [[ -n ${XNU_FIREHOSE_KERNEL_ARCHIVE:-} || -n ${XNU_FIREHOSE_KERNEL_HEADER:-} ||
      -n ${XNU_FIREHOSE_SOURCE_SHA256:-} ]]; then
    [[ -n ${XNU_FIREHOSE_KERNEL_ARCHIVE:-} && -n ${XNU_FIREHOSE_KERNEL_HEADER:-} &&
       ${XNU_FIREHOSE_SOURCE_SHA256:-} =~ ^[a-f0-9]{64}$ ]] ||
        fail 'Set all three pinned firehose opt-in inputs, including the source fingerprint.'
    firehose=1
fi
mockfs=${XNU_LINUX_MOCKFS:-0}
[[ $mockfs == 0 || $mockfs == 1 ]] || fail 'XNU_LINUX_MOCKFS must be 0 or 1.'
fat_diag=${XNU_LINUX_FAT_DIAG:-0}
[[ $fat_diag == 0 || $fat_diag == 1 ]] || fail 'XNU_LINUX_FAT_DIAG must be 0 or 1.'
macho_diag=${XNU_LINUX_MACHO_DIAG:-0}
[[ $macho_diag == 0 || $macho_diag == 1 ]] || fail 'XNU_LINUX_MACHO_DIAG must be 0 or 1.'
[[ $fat_diag == 0 || $macho_diag == 0 ]] || fail 'Select only one dedicated diagnostic.'
if [[ $fat_diag == 1 || $macho_diag == 1 ]]; then
    mockfs=1
fi
[[ $(uname -s) == Linux && $(uname -m) == x86_64 && $EUID != 0 ]] || fail 'Use an ordinary user on x86_64 Linux.'
src=$(realpath -e -- "$1")
build=$(realpath -m -- "$2")
tc=$(realpath -e -- "$3")
sdk=$(realpath -e -- "$4")
for p in "$src" "$build" "$tc" "$sdk"; do
    [[ $p != / && $p != *[[:space:]]* ]] || fail "Unsupported root/whitespace path: $p"
done
[[ -f $src/config/MASTER.x86_64 && -f $src/makedefs/MakeInc.cmd ]] || fail 'Not an XNU source tree.'
[[ -f $src/EXTERNAL_HEADERS/linux64/linux64.h || -f $src/osfmk/i386/linux64_x86.c ]] || {
    # The patch series includes source breadcrumbs and linux64_hook; don't
    # accidentally cross-build an unmodified upstream tree.
    grep -q 'linux64_hook' "$src/osfmk/i386/i386_init.c" || fail 'Expected patched hosted XNU sources.'
}
[[ -d $tc/bin && -d $sdk/usr/include ]] || fail 'Expected local toolchain usr/ and SDK directory.'
for p in "$src" "$tc" "$sdk"; do
    case "$build/" in "$p/"*) fail 'Build directory must be outside source, toolchain and SDK.' ;; esac
    case "$p/" in "$build/"*) fail 'Build directory must not enclose source, toolchain or SDK.' ;; esac
done
for t in realpath file python3 make sha256sum nice ionice timeout find awk gawk llvm-ar llvm-nm llvm-readobj llvm-objdump git; do
    command -v "$t" >/dev/null || fail "Missing host utility: $t"
done
# Preserve executable names for clang++ symlinks; the driver uses argv[0].
host_cc=$(command -v -- "${HOST_CC:-clang}") || fail 'Host compiler not found.'
target_cc=$(command -v -- "${TARGET_CLANG:-clang}") || fail 'Target Clang not found.'
target_cxx=$(command -v -- "${TARGET_CLANGXX:-clang++}") || fail 'Target Clang++ not found.'
for t in "$host_cc" "$target_cc" "$target_cxx"; do
    [[ $t == /* && -x $t && $t != *[[:space:]]* ]] || fail "Expected absolute executable compiler path: $t"
done
for t in lipo nm strip libtool otool unifdef dsymutil nmedit ar ranlib codesign_allocate; do
    [[ -x $tc/bin/$t ]] || fail "Missing local Darwin tool: $tc/bin/$t"
done
target_ld=$(command -v -- "${TARGET_LD:-${DARWIN_LD:-$tc/bin/ld64}}") || fail 'Kernel-capable Darwin linker not found.'
[[ $target_ld == /* && -x $target_ld && $target_ld != *[[:space:]]* ]] || fail 'Expected an absolute Darwin linker path.'
mig_tool=$(command -v -- "${MIG_TOOL:-$tc/bin/mig}") || fail 'Missing local MIG wrapper.'
if [[ -n ${MIGCOM_TOOL:-} ]]; then
    migcom=$(command -v -- "$MIGCOM_TOOL") || fail 'Missing requested migcom.'
else
    migcom=$tc/libexec/migcom
    [[ -x $migcom ]] || migcom=$tc/bin/migcom
fi
for t in "$mig_tool" "$migcom"; do
    [[ $t == /* && -x $t && $t != *[[:space:]]* ]] || fail "Expected absolute executable MIG path: $t"
done
version=$(python3 - "$sdk" <<'PY'
import json, pathlib, re, sys
p = pathlib.Path(sys.argv[1]) / 'SDKSettings.json'
v = json.loads(p.read_text())['Version']
if not isinstance(v, str) or not re.fullmatch(r'[0-9]+\.[0-9]+(?:\.[0-9]+)?', v):
    raise SystemExit('SDKSettings.json has no valid Version')
print(v)
PY
)
mkdir -p -- "$build"
umask 077
run=$(mktemp -d -- "$build/linux-xnu.XXXXXXXX")
echo "Private output: $run"
mkdir -p "$run/bin" "$run/probe" "$run/tmp"
firehose_stage=
if (( firehose )); then
    firehose_stage="$run/probe/libfirehose_kernel.a"
    original_source="$src"
    python3 "$here/linux/stage-private-firehose.py" "$original_source" \
        "$XNU_FIREHOSE_KERNEL_HEADER" "$XNU_FIREHOSE_KERNEL_ARCHIVE" \
        "$run/source-firehose" "$firehose_stage" \
        --source-sha256 "$XNU_FIREHOSE_SOURCE_SHA256" > "$run/firehose-stage.json" ||
        fail 'Unable to stage pinned private firehose compile/link inputs.'
    src="$run/source-firehose"
fi
mockfs_master=
if [[ $mockfs == 1 ]]; then
    mockfs_master="$run/mockfs-config"
    config_args=()
    [[ $fat_diag == 0 ]] || config_args+=(--fat-diag)
    [[ $macho_diag == 0 ]] || config_args+=(--macho-diag)
    python3 "$here/linux/stage-mockfs-config.py" "$src/config" "$mockfs_master" "${config_args[@]}" > "$run/mockfs-config.json" \
        || fail 'Unable to stage private development filesystem configuration.'
fi
export TMPDIR="$run/tmp"
export XNU_LINUX_TC="$tc" XNU_LINUX_SDK="$sdk" XNU_LINUX_SDK_VERSION="$version"
export XNU_LINUX_TARGET_CC="$target_cc" XNU_LINUX_TARGET_CXX="$target_cxx" XNU_LINUX_MIGCOM="$migcom" XNU_LINUX_MIG="$mig_tool"
export XNU_LINUX_WRAPPERS="$run/bin" XNU_LINUX_LD="$target_ld"
export XNU_LINUX_LD_LIBRARY_PATH="${TARGET_LD_LIBRARY_PATH:-${LD_LIBRARY_PATH:-}}"
cat > "$run/bin/darwin-ld" <<'WRAPPER'
#!/usr/bin/env bash
set -euo pipefail
if [[ -n $XNU_LINUX_LD_LIBRARY_PATH ]]; then
    export LD_LIBRARY_PATH="$XNU_LINUX_LD_LIBRARY_PATH"
fi
exec "$XNU_LINUX_LD" "$@"
WRAPPER
chmod 700 "$run/bin/darwin-ld"
# Explicit Darwin target for the target compiler, never for native SETUP tools.
# Direct the link driver to the native Mach-O linker, not the Linux ELF linker.
cat > "$run/bin/darwin-clang" <<'WRAPPER'
#!/usr/bin/env bash
set -euo pipefail
case ${0##*/} in darwin-clang++) driver=$XNU_LINUX_TARGET_CXX ;; *) driver=$XNU_LINUX_TARGET_CC ;; esac
link=(--ld-path="$XNU_LINUX_WRAPPERS/darwin-ld")
codegen=no
no_backend=no
dtor_flags=()
for arg in "$@"; do
    case "$arg" in
        -c|-S) link=(); codegen=yes ;;
        -E|-fsyntax-only|-M|-MM|-emit-llvm) link=(); no_backend=yes ;;
    esac
done
# XNU unloads KLD by walking Mach-O terminators. On Darwin LLVM can lower
# llvm.global_dtors to userspace __cxa_atexit instead. Keep real terminators.
if [[ ${0##*/} == darwin-clang++ && $codegen == yes && $no_backend == no ]]; then
    dtor_flags=(-mllvm -disable-atexit-based-global-dtor-lowering)
fi
exec "$driver" --target=x86_64-apple-darwin "${link[@]}" "${dtor_flags[@]}" "$@"
WRAPPER
chmod 700 "$run/bin/darwin-clang"
ln -s darwin-clang "$run/bin/darwin-clang++"
# Minimal explicit xcrun-compatible resolver for MakeInc.cmd. Return the actual
# SDK version and fail for unknown tools/modes; do not pretend to have Xcode.
cat > "$run/bin/xcrun" <<'WRAPPER'
#!/usr/bin/env bash
set -euo pipefail
while (($#)); do
    case "$1" in
        -sdk|--sdk) [[ $# -ge 2 ]] || exit 2; shift 2 ;;
        -verbose|--verbose) shift ;;
        -show-sdk-path|--show-sdk-path) printf '%s\n' "$XNU_LINUX_SDK"; exit 0 ;;
        -show-sdk-version|--show-sdk-version) printf '%s\n' "$XNU_LINUX_SDK_VERSION"; exit 0 ;;
        -show-sdk-platform-path|--show-sdk-platform-path) dirname "$(dirname "$(dirname "$XNU_LINUX_SDK")")"; exit 0 ;;
        -find|--find)
            [[ $# -eq 2 ]] || exit 2
            case "$2" in
                clang|cc) p=$XNU_LINUX_WRAPPERS/darwin-clang ;;
                clang++|c++) p=$XNU_LINUX_WRAPPERS/darwin-clang++ ;;
                migcom) p=$XNU_LINUX_MIGCOM ;;
                mig) p=$XNU_LINUX_MIG ;;
                ld) p=$XNU_LINUX_WRAPPERS/darwin-ld ;;
                iig) p=${XNU_LINUX_IIG:-} ;;
                ar|ranlib|lipo|nm|strip|libtool|otool|nmedit|unifdef|dsymutil|codesign_allocate|ctf_insert|ctfconvert|ctfmerge|ctfdump) p=$XNU_LINUX_TC/bin/$2 ;;
                gm4) p=$(command -v m4) ;;
                git|python3|flex|bison|gawk|tcsh) p=$(command -v "$2") ;;
                objdump) p=$(command -v llvm-objdump) ;;
                *) exit 1 ;;
            esac
            [[ -x $p ]] || exit 1
            printf '%s\n' "$p"; exit 0 ;;
        *) exit 1 ;;
    esac
done
exit 1
WRAPPER
chmod 700 "$run/bin/xcrun"
# doconf is a tcsh script that calls literal `unifdef` (not $(UNIFDEF)).
# Expose only this already-validated tool via the private PATH; adding the
# complete Darwin prefix would shadow native host compiler/system tools.
ln -s -- "$tc/bin/unifdef" "$run/bin/unifdef"
export PATH="$run/bin:$PATH"
export MIGCC="$run/bin/darwin-clang" MIGCOM="$migcom" SDKROOT="$sdk"
{
    printf 'source=%s\ntoolchain=%s\nsdk=%s\nsdk_version=%s\nhost_cc=%s\ntarget_c=%s\ntarget_cxx=%s\nlinker=%s\nmig=%s\nmigcom=%s\n' "$src" "$tc" "$sdk" "$version" "$host_cc" "$target_cc" "$target_cxx" "$target_ld" "$mig_tool" "$migcom"
    "$host_cc" --version
    "$target_cc" --version
    "$target_cxx" --version
    sha256sum "$src/config/MASTER.x86_64" "$src/osfmk/i386/i386_init.c" "$sdk/SDKSettings.json"
    printf 'development_mockfs=%s\ndevelopment_fat_diag=%s\ndevelopment_macho_diag=%s\n' "$mockfs" "$fat_diag" "$macho_diag"
    if (( firehose )); then
        printf 'firehose_private_inputs=1\n'
        sha256sum "$run/firehose-stage.json" "$firehose_stage" "$src/EXTERNAL_HEADERS/os/firehose_buffer_private.h"
    fi
    if [[ -n $mockfs_master ]]; then
        sha256sum "$run/mockfs-config.json" "$mockfs_master/MASTER" "$mockfs_master/MASTER.x86_64"
    fi
} > "$run/inputs.txt"
cat "$run/inputs.txt"
[[ $("$run/bin/xcrun" --sdk "$sdk" --show-sdk-version) == "$version" ]] || fail 'SDK resolver mismatch.'
[[ $("$run/bin/xcrun" --sdk "$sdk" --find migcom) == "$migcom" ]] || fail 'MIG resolver mismatch.'
# Verify the actual text-mode preprocessor operation used by doconf, including
# its successful changed-output exit status (1) rather than treating it as a
# failure under set -e.
[[ $(command -v unifdef) == "$run/bin/unifdef" ]] || fail 'Private unifdef PATH mismatch.'
printf '#ifdef XNU_UNIFDEF_TEST\nselected\n#else\nrejected\n#endif\n' > "$run/probe/unifdef.input"
rc=0
unifdef -t -DXNU_UNIFDEF_TEST - < "$run/probe/unifdef.input" > "$run/probe/unifdef.output" 2> "$run/probe/unifdef.log" || rc=$?
(( rc == 0 || rc == 1 )) || fail "unifdef failed: $run/probe/unifdef.log"
printf 'selected\n' | cmp -s - "$run/probe/unifdef.output" || fail 'unifdef conditional selection failed.'
echo 'PASS: private native unifdef on PATH (doconf stdin/text semantics)'
# Test native host compiler without its Darwin SDK flags and execute only our
# own trivial ELF program. Never execute the Darwin-target test output.
printf 'int main(void) { return 0; }\n' > "$run/probe/host.c"
"$host_cc" "$run/probe/host.c" -o "$run/probe/host" > "$run/probe/host.log" 2>&1 || fail "Host compiler failed: $run/probe/host.log"
file -b "$run/probe/host" | grep -q 'ELF 64-bit.*x86-64' || fail 'Host compiler did not produce x86_64 ELF.'
"$run/probe/host"
echo 'PASS: native Linux host compiler (ELF x86_64)'
printf 'int xnulinux_test(void) { return 0; }\n' > "$run/probe/target.c"
"$MIGCC" -mmacosx-version-min=26.0 -isysroot "$sdk" -ffreestanding -c "$run/probe/target.c" -o "$run/probe/target.o" > "$run/probe/target.log" 2>&1 || fail "Darwin compiler failed: $run/probe/target.log"
file -b "$run/probe/target.o" | grep -q 'Mach-O 64-bit x86_64' || fail 'Target compiler did not produce x86_64 Mach-O.'
echo 'PASS: Darwin C compiler (Mach-O x86_64)'
# Test the kernel-shaped link rather than a dyld executable or ld64 -r,
# which does not exercise XNU's required fixed HIB/TEXT layout.
blockers=0
blocked() { echo "BLOCKER: $*" >&2; blockers=$((blockers + 1)); }
archive="$sdk/usr/local/lib/kernel/libcc_kext.a"
builtin_link_arg=-lcc_kext
if (( builtins )); then
    # Stage the exact trusted archive before verifying and forwarding it.
    # An opt-in failure cannot silently select an old SDK archive.
    builtin_stage="$run/probe/libxnu_builtins.a"
    builtin_link_arg="-Wl,$builtin_stage"
    archive=
    if [[ $builtin_stage =~ ^[a-zA-Z0-9_./+-]+$ ]] &&
        cp -- "$XNU_BUILTINS_RUNTIME" "$builtin_stage" &&
        bash "$here/linux/verify-builtins-archive.sh" "$builtin_stage" "$XNU_BUILTINS_RUNTIME_SHA256" > "$run/probe/builtins-archive.log" 2>&1 &&
        "$run/bin/darwin-clang++" -### -fapple-kext -nostdlib -mmacosx-version-min=26.0 "$run/probe/target.o" \
            "$builtin_link_arg" -o "$run/probe/unused-builtins" > "$run/probe/builtins-driver.log" 2>&1 &&
        awk -v ld="\"$run/bin/darwin-ld\"" -v archive="\"$builtin_stage\"" \
            '$1 == ld { for (i=2; i<=NF; i++) {
                if ($i == archive) forwarded++
                if ($i == "-lcc_kext" || $i == "\"-lcc_kext\"") fallback++
            } } END { exit !(forwarded == 1 && !fallback) }' "$run/probe/builtins-driver.log"; then
        archive="$builtin_stage"
        printf 'builtins_runtime=%s\nbuiltins_runtime_sha256=%s\n' "$builtin_stage" "${XNU_BUILTINS_RUNTIME_SHA256,,}" >> "$run/inputs.txt"
        echo 'PASS: freestanding arithmetic archive verified and forwarded to Darwin linker exactly once'
    else
        blocked "Requested builtin runtime validation or linker forwarding failed: $run/probe/builtins-*.log"
    fi
fi
if [[ -s $archive ]]; then
    if bash "$here/test-linux-macho-toolchain.sh" "$target_cxx" "$run/bin/darwin-ld" "$archive" > "$run/probe/link.log" 2>&1; then
        tail -8 "$run/probe/link.log"
    else
        blocked "Kernel-shaped Mach-O link or compiler runtime failed: $run/probe/link.log"
    fi
elif (( ! builtins )); then
    blocked 'Missing Mach-O libcc_kext.a in SDK; supply a separately verified freestanding builtins archive.'
fi
# Never let -lcc_kext silently substitute an older PGO implementation.
# Copy into this private run before checking its digest and link that same copy.
profile_stage="$run/probe/libxnu_profile.a"
if [[ -z ${XNU_PROFILE_RUNTIME:-} || ! -f $XNU_PROFILE_RUNTIME || ! -r $XNU_PROFILE_RUNTIME ||
      ! ${XNU_PROFILE_RUNTIME_SHA256:-} =~ ^[[:xdigit:]]{64}$ ]]; then
    blocked 'Set XNU_PROFILE_RUNTIME and XNU_PROFILE_RUNTIME_SHA256 for the pinned Darwin compiler-rt (build-xnu-profile-runtime.sh).'
elif [[ ! $profile_stage =~ ^[a-zA-Z0-9_./+-]+$ ]]; then
    blocked 'Profile runtime link argument needs a build path with only letters, digits, dot, slash, plus, underscore or hyphen.'
elif cp -- "$XNU_PROFILE_RUNTIME" "$profile_stage" &&
     bash "$here/linux/verify-profile-archive.sh" "$profile_stage" "$XNU_PROFILE_RUNTIME_SHA256" > "$run/probe/profile-archive.log" 2>&1 &&
     "$run/bin/darwin-clang++" -### -fapple-kext -nostdlib -mmacosx-version-min=26.0 "$run/probe/target.o" \
         "-Wl,$profile_stage" "$builtin_link_arg" -o "$run/probe/unused" > "$run/probe/profile-driver.log" 2>&1 &&
     awk -v ld="\"$run/bin/darwin-ld\"" -v archive="\"$profile_stage\"" \
         '$1 == ld { for (i=2; i<=NF; i++) if ($i == archive) forwarded++ }
          END { exit !(forwarded == 1) }' "$run/probe/profile-driver.log"; then
    printf 'profile_runtime=%s\nprofile_runtime_sha256=%s\n' "$profile_stage" "${XNU_PROFILE_RUNTIME_SHA256,,}" >> "$run/inputs.txt"
    echo 'PASS: pinned x86_64 Mach-O v10 profile runtime and driver-to-linker archive forwarding'
else
    blocked "Profile runtime digest, Mach-O symbols or linker forwarding failed: $run/probe/profile-*.log"
fi
# In the opt-in source copy, prove the absolute pinned archive is forwarded
# to the same Darwin linker. Do not execute anything during this driver check.
if (( firehose )); then
    if "$run/bin/darwin-clang++" -### -fapple-kext -nostdlib -mmacosx-version-min=26.0 "$run/probe/target.o" \
            "-Wl,$firehose_stage" -o "$run/probe/unused-firehose" > "$run/probe/firehose-driver.log" 2>&1 &&
        awk -v ld="\"$run/bin/darwin-ld\"" -v archive="\"$firehose_stage\"" \
            '$1 == ld { for (i=2; i<=NF; i++) if ($i == archive) forwarded++ }
             END { exit !(forwarded == 1) }' "$run/probe/firehose-driver.log"; then
        echo 'PASS: pinned x86_64 firehose archive forwarded to Darwin linker exactly once'
    else
        blocked "Private firehose linker forwarding failed: $run/probe/firehose-driver.log"
    fi
fi
cat > "$run/probe/probe.defs" <<'DEFS'
subsystem Probe 43000;
#include <mach/std_types.defs>
routine probe(server: mach_port_t);
DEFS
"$mig_tool" -arch x86_64 -cc "$MIGCC" -migcom "$migcom" -isysroot "$sdk" \
    -I"$src/osfmk" -header "$run/probe/probe.h" -user "$run/probe/probeUser.c" -server "$run/probe/probeServer.c" \
    "$run/probe/probe.defs" > "$run/probe/mig.log" 2>&1 || fail "MIG failed: $run/probe/mig.log"
for f in probe.h probeUser.c probeServer.c; do
    [[ -s $run/probe/$f ]] || fail "MIG did not generate $f; inspect $run/probe/mig.log"
done
echo 'PASS: MIG preprocessor + native migcom generate real interface code'
# Current XNU also requires the mach_msg2 server generation mode. It is not
# safe to silently drop the option merely to get an older MIG to compile.
if (
    cd "$run/probe" || exit 1
    for name in task mach_vm vm_map mach_port; do
        env -u SDKROOT "$mig_tool" -target x86_64-apple-macos26.0 -arch x86_64 -cc "$MIGCC" -migcom "$migcom" -nostdinc \
            -novouchers -I"$src/osfmk" -I"$src/bsd" -I"$src/EXTERNAL_HEADERS" -DMACH_KERNEL_PRIVATE -DKERNEL=1 -DKERNEL_PRIVATE=1 -DKERNEL_SERVER=1 \
            -mach_msg2 -header /dev/null -user /dev/null -sheader "${name}_server.h" -server "${name}_server.c" \
            "$src/osfmk/mach/$name.defs" || exit 1
        [[ -s ${name}_server.c && -s ${name}_server.h ]] || exit 1
        grep -q 'mig_kern_routine_t' "${name}_server.c" || exit 1
    done
    # Check each VM interface independently through the stock XNU validator.
    python3 "$src/tools/vm_sanitize_enforcement.py" mach_vm_server.c || exit 1
    python3 "$src/tools/vm_sanitize_enforcement.py" vm_map_server.c || exit 1
) > "$run/probe/mig-msg2.log" 2>&1; then
    echo 'PASS: four mach_msg2 MIG server interfaces and stock VM sanitization checks'
else
    blocked "The MIG pair has not demonstrated required mach_msg2 server generation: $run/probe/mig-msg2.log"
fi
# The native Linux build lacks Apple's /usr/bin/plutil. Test actual source
# symbol-list generation and binary plist conversion without skipping KPIs.
plutil="$here/linux/plutil.py"
if (
    cd "$run/probe" || exit 1
    for name in BSDKernel Mach; do
        "$src/config/generate_symbolset_plist.sh" "$name.plist" \
            "$src/config/System.kext/PlugIns/$name.kext/Info.plist" \
            "$src/config/$name.exports" "$src/config/$name.x86_64.exports" || exit 1
        "$plutil" -lint -s "$name.plist" || exit 1
    done
    "$src/config/generate_combined_symbolsets_plist.sh" symbolsets.xml.plist BSDKernel.plist Mach.plist || exit 1
    "$plutil" -convert binary1 -o symbolsets.plist symbolsets.xml.plist || exit 1
    python3 - <<'PY_PLIST' || exit 1
import plistlib
from pathlib import Path
xml = plistlib.loads(Path('symbolsets.xml.plist').read_bytes())
binary = Path('symbolsets.plist').read_bytes()
assert binary.startswith(b'bplist00') and plistlib.loads(binary) == xml
assert len(xml['SymbolsSets']) == 2 and all(x['Symbols'] for x in xml['SymbolsSets'])
assert xml['WeakRefFallbackSymbol']['SymbolName'] == '_gOSKextUnresolved'
PY_PLIST
) > "$run/probe/plutil.log" 2>&1; then
    echo 'PASS: actual XNU KPI symbolset generation and lossless binary plist conversion'
else
    blocked "Native plist processing failed: $run/probe/plutil.log"
fi
# XNU kalloc's real compiler builtins distinguish pointer-containing, scalar,
# and mixed types. A substitute macro pretending all types are data would
# compile while destroying allocator semantics, so fail here instead.
cat > "$run/probe/types.c" <<'TYPES'
#if !__has_builtin(__builtin_xnu_type_summary) || !__has_builtin(__builtin_xnu_type_signature) || !__has_builtin(__builtin_xnu_types_compatible)
#error XNU allocator type builtins are required
#endif
struct pointer_only { void *p; };
struct scalar_only { unsigned long i; };
struct mixed { void *p; unsigned long i; };
#define SUMMARY(t) (__builtin_xnu_type_summary(t) & 0xffffu)
#define ASSERT(c) _Static_assert(c, #c)
ASSERT(SUMMARY(struct pointer_only) & (1u << 1));
ASSERT(SUMMARY(struct scalar_only) & (1u << 2));
ASSERT(SUMMARY(struct pointer_only) != SUMMARY(struct scalar_only));
ASSERT((SUMMARY(struct mixed) & ((1u << 1) | (1u << 2))) == ((1u << 1) | (1u << 2)));
ASSERT(__builtin_xnu_types_compatible(unsigned long, unsigned long));
ASSERT(!__builtin_xnu_types_compatible(unsigned long, void *));
const char *const signature = __builtin_xnu_type_signature(struct mixed);
TYPES
if "$MIGCC" -mkernel -mmacosx-version-min=26.0 -isysroot "$sdk" -c "$run/probe/types.c" -o "$run/probe/types.o" > "$run/probe/types-c.log" 2>&1 &&
   "$run/bin/darwin-clang++" -x c++ -mkernel -mmacosx-version-min=26.0 -isysroot "$sdk" -c "$run/probe/types.c" -o "$run/probe/types-cxx.o" > "$run/probe/types-cxx.log" 2>&1; then
    echo 'PASS: XNU allocator type builtins (C/C++)'
else
    blocked "The target compiler needs actual XNU allocator type builtins; logs: $run/probe/types-*.log."
fi
# Match libsa/bootstrap.cpp's always_destroy under XNU's no-default-dtors policy.
cat > "$run/probe/kld-dtor.cpp" <<'KLD_DTOR'
struct KldLifetime { KldLifetime(); ~KldLifetime(); };
[[clang::always_destroy]] static KldLifetime bootstrap;
KLD_DTOR
if "$run/bin/darwin-clang++" -std=c++20 -mkernel -fapple-kext -fno-exceptions -fno-rtti \
       -fc++-static-destructors=none -O2 -mmacosx-version-min=26.0 -isysroot "$sdk" \
       -c "$run/probe/kld-dtor.cpp" -o "$run/probe/kld-dtor.o" > "$run/probe/kld-dtor.log" 2>&1 &&
   llvm-objdump --macho --reloc "$run/probe/kld-dtor.o" > "$run/probe/kld-dtor.reloc" &&
   llvm-nm -u "$run/probe/kld-dtor.o" > "$run/probe/kld-dtor.undef" &&
   grep -Eq 'Relocation information \(__DATA,__mod_term_func\) 1 entr' "$run/probe/kld-dtor.reloc" &&
   grep -Eq 'KldLifetimeD[12]Ev$' "$run/probe/kld-dtor.undef" &&
   ! grep -Eq 'atexit$' "$run/probe/kld-dtor.undef"; then
    echo 'PASS: KLD destructor is retained through Mach-O __mod_term_func without atexit'
else
    blocked "KLD C++ destructor lowering failed; inspect $run/probe/kld-dtor.*"
fi
# Validate the actual patched x86 trap header with the selected compiler.
# This is a byte-level code generation test only; never execute a trap.
if bash "$here/linux/test-ud1.sh" "$src" "$MIGCC" "$run/bin/darwin-clang++" "$run/probe/ud1" > "$run/probe/ud1.log" 2>&1; then
    tail -1 "$run/probe/ud1.log"
else
    blocked "The XNU UD1 trap encoding test failed: $run/probe/ud1.log"
fi
for t in bison flex m4 perl; do
    command -v "$t" >/dev/null || blocked "Missing native host tool: $t"
done
host_tcsh=$(command -v -- "${HOST_TCSH:-tcsh}" || true)
if [[ -x $host_tcsh ]] && "$host_tcsh" -f -c 'exit 0' > "$run/probe/tcsh.log" 2>&1; then
    echo 'PASS: native tcsh'
else
    blocked 'Missing or unusable native host tcsh; set HOST_TCSH to a locally provided executable.'
fi
host_headers=${XNU_HOST_MACHO_HEADERS:-}
host_libdir=${XNU_HOST_MACHO_LIBDIR:-$tc/lib}
[[ -f $host_headers/mach-o/loader.h && -f $host_headers/stuff/bytesex.h ]] || blocked 'Set XNU_HOST_MACHO_HEADERS to native cctools headers (mach-o/loader.h and stuff/bytesex.h required).'
[[ -s $host_libdir/libmacho.a && -s $host_libdir/libstuff.a ]] || blocked 'Set XNU_HOST_MACHO_LIBDIR to native cctools libmacho.a/libstuff.a directory.'
if (( ! builtins )) && [[ -f $sdk/usr/local/lib/kernel/libcc_kext.a ]] && ! "$tc/bin/lipo" -archs "$sdk/usr/local/lib/kernel/libcc_kext.a" | grep -qw x86_64; then
    blocked 'SDK libcc_kext.a has no x86_64 slice.'
fi
# Apple makefiles still have Darwin-specific host SETUP utility recipes.
# Until a dedicated Linux host compatibility patch is in the caller's source,
# a successful tiny toolchain test is not a full kernel-build prerequisite.
if ! grep -q 'XNU_HOST_PLATFORM' "$src/SETUP/config/Makefile"; then
    blocked 'Source lacks Linux-native SETUP utility compatibility. Do not feed Darwin host flags to the ELF compiler.'
fi
if ! grep -q 'XNU_TARGET_DEPLOYMENT_VERSION' "$src/makedefs/MakeInc.def"; then
    blocked 'Source build rules need a separate target deployment version (26.0) without falsifying SDKVERSION.'
fi
# The old ravynOS iig-linux writes raw DSL/empty implementation comments. Do
# not discover it automatically, even if it is executable. Either replay an
# exact authenticated Xcode-generated source bundle or explicitly validate a
# native candidate against the known Apple-built XNU artifact.
iig_replay="$here/linux/iig-replay.py"
iig_selected=
if ! grep -Fq 'ifeq ($(XNU_REAL_IIG),1)' "$src/iokit/Makefile"; then
    blocked 'Source lacks Linux-only restoration of real DriverKit header export (driverkit-export.patch).'
fi
if [[ -n ${IIG_BUNDLE:-} && -n ${IIG_TOOL:-} ]]; then
    blocked 'Specify IIG_BUNDLE or IIG_TOOL, not both.'
elif [[ -n ${IIG_BUNDLE:-} ]]; then
    if iig_bundle=$(realpath -e -- "$IIG_BUNDLE") &&
       "$iig_replay" --verify "$src" "$iig_bundle" > "$run/probe/iig.log" 2>&1; then
        manifest_sha=$(sed -n 's/^.*manifest SHA256 //p' "$run/probe/iig.log")
        if [[ $manifest_sha =~ ^[0-9a-f]{64}$ ]]; then
            export XNU_IIG_SOURCE="$src" XNU_IIG_BUNDLE="$iig_bundle" XNU_IIG_OUTPUT_ROOT="$run/obj"
            export XNU_IIG_MANIFEST_SHA256="$manifest_sha"
            iig_selected="$iig_replay"
            cat "$run/probe/iig.log"
            printf 'iig_source=bundle\niig_manifest_sha256=%s\n' "$manifest_sha" >> "$run/inputs.txt"
        else
            blocked 'IIG manifest verification did not return a digest.'
        fi
    else
        blocked "IIG generated-source bundle validation failed: $run/probe/iig.log"
    fi
elif [[ -n ${IIG_TOOL:-} ]]; then
    candidate=$(command -v -- "$IIG_TOOL" || true)
    if [[ $candidate != /* || ! -x $candidate || $candidate == *[[:space:]]* || ! ${IIG_TOOL_SHA256:-} =~ ^[0-9a-f]{64}$ ]] ||
       ! printf '%s  %s\n' "$IIG_TOOL_SHA256" "$candidate" | sha256sum -c - > "$run/probe/iig-tool-sha.log" 2>&1; then
        blocked 'IIG_TOOL needs an absolute, executable verified native generator and expected IIG_TOOL_SHA256.'
    elif [[ -z ${IIG_REFERENCE_KERNEL:-} || ! ${IIG_REFERENCE_KERNEL_SHA256:-} =~ ^[0-9a-f]{64}$ ]]; then
        blocked 'Native IIG requires IIG_REFERENCE_KERNEL and IIG_REFERENCE_KERNEL_SHA256 for an authenticated same-tag Apple-built kernel.'
    else
        export XNU_IIG_NATIVE_TOOL="$candidate"
        export XNU_IIG_RESOURCE_DIR="${IIG_RESOURCE_DIR:-$("$host_cc" -print-resource-dir)}"
        cat > "$run/bin/native-iig" <<'WRAPPER'
#!/usr/bin/env bash
set -euo pipefail
# A source-built Linux IIG uses the host Clang resource headers but targets
# Darwin. Append those two flags after the IIG/compiler argument delimiter.
[[ " $* " == *" -- "* ]] || exit 2
exec "$XNU_IIG_NATIVE_TOOL" "$@" --target=x86_64-apple-macos26.0 -resource-dir "$XNU_IIG_RESOURCE_DIR"
WRAPPER
        chmod 700 "$run/bin/native-iig"
        probe_iig="$run/probe/native-iig"
        mkdir -p "$probe_iig/bsd/sys" "$probe_iig/iokit/DriverKit" "$probe_iig/iokit/Tests/TestServices"
        if [[ -d $XNU_IIG_RESOURCE_DIR/include ]] && (
            # Use real, freshly generated XNU setup headers, not another
            # build's stale exported headers or a dummy symbol-alias file.
            "$src/bsd/sys/make_posix_availability.sh" "$probe_iig/bsd/sys/_posix_availability.h" || exit 1
            "$src/bsd/sys/make_symbol_aliasing.sh" "$sdk" "$probe_iig/bsd/sys/_symbol_aliasing.h" || exit 1
            flags=(-I"$src/iokit" -I"$src/osfmk" -I"$src/bsd" -I"$probe_iig/bsd" -I"$src/EXTERNAL_HEADERS" -isysroot "$sdk"
                   -x c++ -std=gnu++2b -D__IIG=1 -DDRIVERKIT_PRIVATE=1 -DPRIVATE_WIFI_ONLY=1 -DXNU_PLATFORM_MacOSX)
            for definition in "$src"/iokit/DriverKit/*.iig "$src"/iokit/Tests/TestServices/*.iig; do
                rel=${definition#"$src/"}
                stem=${rel%.iig}
                extra=()
                [[ $rel != iokit/DriverKit/* ]] || extra=(--framework-name DriverKit)
                "$run/bin/native-iig" --def "$definition" --header "$probe_iig/$stem.h" \
                    --impl "$probe_iig/$stem.iig.cpp" "${extra[@]}" -- "${flags[@]}" || exit 1
            done
            "$iig_replay" --verify-native "$src" "$probe_iig" "$IIG_REFERENCE_KERNEL" "$IIG_REFERENCE_KERNEL_SHA256" || exit 1
        ) > "$run/probe/iig.log" 2>&1; then
            iig_selected="$run/bin/native-iig"
            tail -1 "$run/probe/iig.log"
            printf 'iig_source=native-provisional\niig_tool=%s\niig_tool_sha256=%s\niig_reference_kernel_sha256=%s\n' \
                "$candidate" "$IIG_TOOL_SHA256" "$IIG_REFERENCE_KERNEL_SHA256" >> "$run/inputs.txt"
        else
            blocked "Native IIG semantic/reference-ID verification failed: $run/probe/iig.log"
        fi
    fi
else
    blocked 'Verified IIG_BUNDLE or explicit IIG_TOOL with expected tool/reference kernel SHA256 required; old iig-linux is not valid.'
fi
export XNU_LINUX_IIG="$iig_selected"
printf 'Preflight: %d blocker(s).\n' "$blockers"
(( blockers == 0 )) || exit 3
[[ $mode == build ]] || { echo 'PASS: preflight only; no full kernel build attempted.'; exit 0; }
# The laptop is interactive and previously hit severe memory pressure. Skip
# the expensive build rather than trigger swapping or disk exhaustion.
mem_available=$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)
mem_total=$(awk '/^MemTotal:/{print $2}' /proc/meminfo)
disk_available=$(df -Pk "$run" | awk 'END{print $4}')
(( mem_available >= 6*1024*1024 )) || fail 'Need at least 6 GiB MemAvailable for the one-job kernel build.'
(( disk_available >= 12*1024*1024 )) || fail 'Need at least 12 GiB free build storage.'
mkdir -p "$run/obj" "$run/sym" "$run/dst"
# Command-line overrides avoid Darwin-specific xcrun/sysctl discovery in the
# unmodified top-level makefiles. SDKVERSION remains the real SDK version.
opts=(
    SHELL=/bin/bash XNU_HOST_PLATFORM=Linux XNU_REAL_IIG=1 ARCH_CONFIGS=X86_64 KERNEL_CONFIGS=DEVELOPMENT
    RC_DARWIN_KERNEL_VERSION=25.5.0 RC_ProjectSourceVersion=12377.121.6
    BUILD_LTO=0 BUILD_WERROR=0 BUILD_DSYM=0 DO_CTFMERGE=0
    MAKEJOBS=-j1 KERNEL_BUILDS_IN_PARALLEL=1 SYSCTL_HW_PHYSICALCPU=1 SYSCTL_HW_LOGICALCPU=1
    MEMORY_SIZE="$((mem_total * 1024))" HOST_OS_VERSION="$(uname -r)"
    SDKROOT="$sdk" SDKROOT_RESOLVED="$sdk" SDKVERSION="$version" XNU_TARGET_DEPLOYMENT_VERSION=26.0 HOST_SDKROOT=/ HOST_SDKROOT_RESOLVED=/
    PLATFORM=MacOSX PLATFORM_FOR_CONFIG=MacOSX XCRUN="$run/bin/xcrun"
    CC="$MIGCC" CXX="$run/bin/darwin-clang++" HOST_CC="$host_cc"
    MIG="$mig_tool" MIGCC="$MIGCC" MIGCOM="$migcom"
    XNU_HOST_MACHO_HEADERS="$host_headers" XNU_HOST_MACHO_LIBDIR="$host_libdir" XNU_HOST_TCSH="$host_tcsh"
    STRIP="$tc/bin/strip" LIPO="$tc/bin/lipo" LIBTOOL="$tc/bin/libtool" OTOOL="$tc/bin/otool" NM="$tc/bin/nm"
    UNIFDEF="$tc/bin/unifdef" DSYMUTIL="$tc/bin/dsymutil" NMEDIT="$tc/bin/nmedit"
    HOST_FLEX="$(command -v flex)" HOST_BISON="$(command -v bison)" HOST_GM4="$(command -v m4)"
    PYTHON="$(command -v python3)" GIT="$(command -v git)" AWK="$(command -v gawk)" PLUTIL="$plutil"
    OBJROOT="$run/obj" SYMROOT="$run/sym" DSTROOT="$run/dst"
)
# A command-line variable is inherited by recursive component makes and
# overrides each upstream MASTERCONFDIR assignment. Normal builds retain the
# pristine source config; opt-in is scoped to this fixed DEVELOPMENT build.
if [[ -n $mockfs_master ]]; then
    opts+=("MASTERCONFDIR=$mockfs_master")
fi
# Keep the real PGO runtime separate from the selected arithmetic archive.
# Defaults retain -lcc_kext; an opt-in uses only the verified absolute archive.
# Do not override other SDK archives or the opt-in firehose source staging.
opts+=("LD_KERNEL_LIBS=-Wl,$profile_stage $builtin_link_arg" IIG="$iig_selected")
printf '%q ' make -j1 -C "$src" build "${opts[@]}" > "$run/make-command.txt"
printf '\n' >> "$run/make-command.txt"
log="$run/xnu-build.log"
echo "Starting single-job experimental kernel build: $log"
rc=0
timeout --kill-after=15s 120m nice -n 15 ionice -c3 env -u MAKEFLAGS -u MFLAGS \
    make -j1 -C "$src" build "${opts[@]}" > "$log" 2>&1 || rc=$?
if (( rc != 0 )); then
    echo "Kernel build failed (exit $rc); full log: $log" >&2
    grep -E 'error:|Error |Undefined symbols|ld:' "$log" | tail -40 | cut -c1-1000 >&2 || true
    exit "$rc"
fi
kernel=$(find "$run/obj" "$run/sym" "$run/dst" -type f \( -name kernel -o -name kernel.development \) -print -quit)
[[ -n $kernel ]] || fail "No kernel output found; see $log"
file -b "$kernel" | grep -q 'Mach-O 64-bit x86_64 executable' || fail 'Built kernel has wrong format.'
[[ $("$tc/bin/lipo" -archs "$kernel") == x86_64 ]] || fail 'Built kernel has unexpected architecture set.'
"$tc/bin/nm" "$kernel" > "$run/kernel-symbols.txt"
for sym in _vstart _linux64_hook _linux64_slide; do
    grep -q " $sym$" "$run/kernel-symbols.txt" || fail "Missing hosted kernel symbol $sym"
done
artifact=xnu-hosted.kernel
if [[ $fat_diag == 1 ]]; then
    artifact=xnulinux-hosted-fatdiag.kernel
elif [[ $macho_diag == 1 ]]; then
    artifact=xnulinux-hosted-machodiag.kernel
fi
for declaration in \
    "$fat_diag:_linux64_smoke_fat_diag_verified" "$fat_diag:_xnufatdiag_probe_complete" \
    "$macho_diag:_linux64_smoke_macho_diag_verified" "$macho_diag:_xnumachodiag_probe_complete"; do
    selected=${declaration%%:*}
    sym=${declaration#*:}
    if grep -q " $sym$" "$run/kernel-symbols.txt"; then
        [[ $selected == 1 ]] || fail "Unexpected diagnostic symbol $sym in $artifact"
    else
        [[ $selected == 0 ]] || fail "Missing diagnostic symbol $sym in $artifact"
    fi
done
cp -- "$kernel" "$run/$artifact"
sha256sum "$run/$artifact" > "$run/$artifact.sha256"
cat "$run/$artifact.sha256"
echo "PASS: built hosted x86_64 Mach-O; not boot-tested. Output: $run/$artifact"
