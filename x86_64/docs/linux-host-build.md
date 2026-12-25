# Experimental XNU build on Linux (x86_64)

**Current status, 2026-12-25:** a clean Linux build of the hosted 0044
DEVELOPMENT_X86_64 diagnostic kernel passed using the official macOS 26.5
SDK (25F70), verified 25F71 KDK headers, pinned profile and arithmetic
runtimes, and a source-built firehose archive. See the [verified build
record](tahoe-storage-and-kdk.md#clean-hosted-0044-build-with-the-official-sdk-265)
and [native regression](native-machodiag-evidence.md). This is not a
working macOS userland, AMFI registration or Ring 3 proof.

**Historical first link, 2026-12-24:** native Linux compilation and final
linking of the actual `xnu-12377.121.6` DEVELOPMENT_X86_64 kernel succeeded in a staged retry
using its existing Linux-built object tree and the fixes in `0ec8811`.
The resulting Mach-O entered `vstart` in the isolated Linux/QEMU guest
and completed early platform initialization. The first boot faulted in CPU
descriptor setup; the subsequent patch 0014 image successfully loaded LDT/TSS
and moved the blocker to the stack used during the XNU-to-Linux world switch.
See [boot debugging](boot-debug.md) for both boot results. This is not a
successful XNU boot or working macOS userland.

The prior macOS 15 ARM/Xcode 26.3 job produced a verified same-tag kernel
([run 51558739923](https://github.com/nullableee/xnulinux-x86_64/actions/runs/51558739923)).
Keep that workflow as the tested build fallback. The recipe below records
the earlier SDK 10.15 toolchain/preflight; its historical workstation paths
(including the old linker location) must not be used literally on a new
machine. For the authenticated SDK 26.5 build, use the matching private
inputs documented in the verified build record and the arithmetic runtime
builder below.

## Inputs and provenance

* Official open XNU sources, tag `xnu-12377.121.6` (Darwin 25.5.0). The local
  downloaded archive `~/w/build/xnulinux-linux-cross/xnu-12377.121.6.tar.gz`
  has SHA256 `3898466e5f4ba16c6e2ea291987e097792349a0b34dda89191c4b5e8da29118c`.
  Source: <https://github.com/apple-oss-distributions/xnu/tree/xnu-12377.121.6>.
* Apply the repository's existing `x86_64/patches/0001-*` through `0014-*`
  in lexical order, then apply [`host-setup.patch`](../scripts/linux/host-setup.patch)
  and [`driverkit-export.patch`](../scripts/linux/driverkit-export.patch).
  Neither Linux-only patch belongs to the shared hosted-XNU series used by
  the macOS workflow. The former provides native ELF host utilities, separates
  target deployment version from SDK version, and preserves the x86 UD1
  trap wire encoding under upstream Clang. The latter restores real DriverKit
  header exports only on Linux with `XNU_REAL_IIG=1`, which the Linux wrapper
  sets after IIG verification.
* The existing locally built open-source ravynOS toolchain and SDK supply
  the Darwin tools, headers, and `libcc_kext.a`. Its SDK metadata says 10.15;
  it is not the Apple macOS 26 SDK. Keep `SDKVERSION=10.15` for that SDK and
  `XNU_TARGET_DEPLOYMENT_VERSION=26.0` separately. No Apple binary SDK or
  unauthorized third-party SDK archive is required for these tests.
* Use a source-built native Darwin-compatible `ld64` known to accept XNU's
  high-address kernel layout. The older `ld64` copied into the default local
  prefix aborts on a simple object link; the separately built DarwinOS-fork
  toolchain below passed the kernel-shaped link test. Plain `ld.lld` is an
  ELF linker; even `ld64.lld` is not automatically a replacement for the
  required static kernel flags.
* Native modern MIG 138 from [markmentovai/bootstrap_cmds](https://github.com/markmentovai/bootstrap_cmds/tree/f337e600741638896fb6056ce87c6479f74b89a3),
  pinned revision `f337e600741638896fb6056ce87c6479f74b89a3`, built by
  `x86_64/scripts/build-linux-mig.sh`. Do not remove `-mach_msg2` to make an
  older incompatible MIG work. Generated VM interfaces must pass XNU's stock
  sanitization check.
* The native `tcsh` test used the official signed Arch package
  `tcsh-6.24.16-1-x86_64.pkg.tar.zst`, SHA256
  `f2e0c7f903aad02d31e45b4047ac995113074c3312f7bc1cca09aaaa5aebb91a`, extracted
  into a private directory after GPG verification. Nothing was installed into
  the host system.
* XNU's allocator requires real Clang type-trait builtins: type summary,
  type signature and type compatibility. Normal local Clang 23.1.7 does not
  provide them. [`build-xnu-clang-linux.sh`](../scripts/build-xnu-clang-linux.sh)
  builds pinned open LLVM `58c46bae21181fb4240cf964461bea738d96d50e` with the
  actual [UniXNU implementation](https://github.com/UniXNU/UniXNU/tree/6a8a3639b16b2bae452034e3701b03d8d9a4b111)
  (not constant-valued builtin macros), then verifies the resulting compiler.
  The verified compiler artifact came from Ubuntu
  [run 51576192996](https://github.com/nullableee/xnulinux-x86_64/actions/runs/51576192996).
* Darwin 25.5's kernel profiling ABI requires raw profile format v10 and the
  XNU-compatible size/writer function signatures. The ravynOS SDK's
  `libcc_kext.a` is insufficient for those profile symbols. Use
  [`build-xnu-profile-runtime.sh`](../scripts/build-xnu-profile-runtime.sh) to
  compile the six freestanding compiler-rt profile objects from
  `llvmorg-20.1.8` (peeled commit `87f0227cb60147a26a1eeb4fb06e3b505e9c7261`),
  with hashed source/header provenance and the verified Darwin-target
  compiler. This is not the userspace file/atexit profile runtime. The
  wrapper requires the archive and its SHA256 and verifies the copy it links
  ahead of `-lcc_kext`. Do not substitute newer raw v11 code simply because
  it exports similarly named functions.
* The Linux C++ wrapper preserves KLD global destructors as real Mach-O
  `__mod_term_func` entries using
  `-mllvm -disable-atexit-based-global-dtor-lowering` for target code
  generation. A userspace `___cxa_atexit` dependency is not a valid kernel
  implementation, nor is dropping the destructor.
* DriverKit interface generation requires real IIG header and implementation
  output. The old local `iig-linux` emits unprocessed DSL and placeholders;
  it is **not** a supported generator. There are two mutually exclusive routes:
  a verified Xcode-generated source bundle, or an explicit, source-built
  provisional native generator. The tested [Nyktis/iig-port](https://github.com/Nyktis/iig-port/tree/ea6d147d668ca15d490da638012243fcd705f30d)
  is MIT-licensed, pinned at `ea6d147d668ca15d490da638012243fcd705f30d`
  (DriverKit-440); its `iig.cpp` SHA256 is
  `d0184312dfa77dc83c41f5cead494ddde9bf822597a38e79e22d476ae68ad194`.
  [`build-linux-iig.sh`](../scripts/build-linux-iig.sh) builds and verifies
  it in a private prefix using native C++17 and libclang. This independent
  implementation is not Apple's IIG and complete DriverKit ABI equivalence
  has not been established.

The Linux workflow is inspired by the public comparator's [pinned toolchain
recipe](https://github.com/4sakenme/xnulinux-x86_64/blob/fe983eed5a5a969e6258801a04a8aab1f000969e/scripts/x86_64/build-toolchain-x86_64.sh)
and [PureDarwin build recipe](https://github.com/4sakenme/xnulinux-x86_64/blob/fe983eed5a5a969e6258801a04a8aab1f000969e/scripts/x86_64/build-xnu-x86_64.sh).
Their public-source Linux method is valuable, but their RELEASE kernel and
host ABI are different; this route keeps our XNU sources and DEVELOPMENT ABI.

## Reproduce the local preflight

The currently prepared source and tools already exist on the Arch workstation.
Run from the existing repository. The command creates a new private test
output directory, compiles only tiny fixtures, and does not install or load
anything into the workstation kernel.

```bash
cd ~/w/xnulinux-x86_64
root="$HOME/w/build/xnulinux-linux-cross"
base="$HOME/w/build/Developer/Platforms/ravynOS.platform/Developer"
tc="$base/Toolchains/Default.xctoolchain/usr"
sdk="$base/SDKs/ravynOS.sdk"
linker="$HOME/w/DarwinOS-fork/build/boot/ravyn-toolchain/Default.xctoolchain/usr"
libs="$HOME/w/DarwinOS-fork/build/ps2-test"
mig="$root/mig-bootstrap/install/bin"
prefix="$root/compiler-ci-51576192996/xnu-clang"
x86_64/scripts/build-xnu-clang-linux.sh --verify --output "$prefix"
export TARGET_CLANG="$prefix/bin/clang"
export TARGET_CLANGXX="$prefix/bin/clang++"
export TARGET_LD="$linker/bin/ld64"
export TARGET_LD_LIBRARY_PATH="$linker/lib:$libs:$libs/host-lib/usr/lib"
export MIG_TOOL="$mig/mig" MIGCOM_TOOL="$mig/migcom"
export XNU_HOST_MACHO_HEADERS="$HOME/w/DarwinOS-fork/Developer/Default.xctoolchain/include"
export XNU_HOST_MACHO_LIBDIR="$tc/lib"
export HOST_TCSH="$root/tcsh-tool/root/usr/bin/tcsh"

# Verified freestanding compiler-rt raw v10 archive from the native link.
export XNU_PROFILE_RUNTIME="$root/profile-runtime-v10/libxnu_profile.a"
export XNU_PROFILE_RUNTIME_SHA256=3c9019666e697a5ce5f4a7b7f6d6c411e58c33fedccb9d08ff5d526236b91a5f

# Explicit native IIG candidate already verified on this workstation.
unset IIG_BUNDLE
export IIG_TOOL="$root/iig-bootstrap/bin/iig"
export IIG_TOOL_SHA256=20b3399d28db800a0aa9d78012e1667ed7f14f97c643a68cf1a194c42535e9ff
export IIG_REFERENCE_KERNEL="$HOME/w/build/xnulinux-hosted-51558739923/xnu-hosted.kernel"
export IIG_REFERENCE_KERNEL_SHA256=3285747841aab0ed85d8e70a4b424849c5c68945198290b437be1a8c132ceff3
nice -n 15 ionice -c3 x86_64/scripts/build-xnu-on-linux.sh --check \
    "$root/source" "$root/preflight" "$tc" "$sdk"
```

The original preflight passed with these tools and patched Clang 24,
including native IIG and allocator traits. The two subsequent link fixes
also have individually verified archive and destructor tests. A fresh
preflight with the new mandatory profile gate must pass before starting a
new full build. The following is prerequisite evidence:

* Native x86_64 ELF host compiler; separate Mach-O target compiler.
* Kernel-shaped Mach-O high-address `__HIB`/`__TEXT`, `LC_UNIXTHREAD`,
  `LC_SEGMENT_SPLIT_INFO` and no dynamic loader or unresolved symbols; the
  SDK's x86_64 `libcc_kext.a` supplies 128-bit division. This uses a small
  original fixture, not actual XNU execution.
* MIG generates ordinary interface code and all four actual XNU `task`,
  `mach_vm`, `vm_map`, `mach_port` `-mach_msg2` kernel server interfaces from
  the XNU headers without an SDK. The stock VM sanitization checker passes
  independently for `mach_vm` and `vm_map`.
* Native `tcsh`, native cctools archives and explicit Linux source build rules.
  All six actual SETUP utilities compiled as Linux ELF independently, in
  `~/w/build/xnulinux-linux-cross/host-setup-test`. Top-level `make -j1 setup`
  also passed in a separate object tree, generating version/availability
  headers and sanitizer denylists. Actual `doconf` processed all eight
  DEVELOPMENT_X86_64 subsystem configurations.

* Patched Clang provides the required allocator builtins in both C and C++;
  the explicit x86 UD1 trap fixture preserves all tested trap IDs and decoder
  layout.
* The pinned profile archive passed x86_64 Mach-O, raw v10 ABI and required
  symbol checks. Recompiling the actual `libsa/bootstrap.cpp` preserved its
  KLD destructor in `__mod_term_func` without `___cxa_atexit`.
* Strict plist conversion and symbol-set checks use a native `plistlib`
  implementation independent of Apple tooling.
* Native IIG generated 19 real header/implementation pairs (18 DriverKit and
  one TestDextRematch). All 107 distinct emitted RPC ID constants were found
  in the SHA256-verified reference kernel from run 51558739923. Independent
  syntax checks passed for all 19 pairs; OSAction and IOUserServer compiled
  objects had the same defined external symbol sets as the reference, with
  38 OSAction vtable slots. Actual DriverKit export copied all 18 generated
  headers byte-for-byte, rather than exporting the older external stubs.

Evidence: `~/w/build/xnulinux-linux-cross/preflight/linux-xnu.VyIvi2N3/`
(`inputs.txt` and `probe/*.log`, before the new profile/dtor gates).
Matching IIG IDs, syntax and sampled symbols does not establish the full
RPC wire ABI, even though the kernel now links.

For a fresh prepared source tree from the same authorized official archive,
use a new directory, verify the recorded hash, unpack once, and apply patches
exactly once (do not reset or overwrite an existing working tree):

```bash
printf '%s  %s\n' \
  3898466e5f4ba16c6e2ea291987e097792349a0b34dda89191c4b5e8da29118c \
  "$root/xnu-12377.121.6.tar.gz" | sha256sum -c -
repo="$PWD"
prepared=$(mktemp -d "$root/source.XXXXXXXX")
tar -xzf "$root/xnu-12377.121.6.tar.gz" -C "$prepared" --strip-components=1
(
    set -e
    for p in "$repo"/x86_64/patches/0*.patch \
        "$repo"/x86_64/scripts/linux/host-setup.patch \
        "$repo"/x86_64/scripts/linux/driverkit-export.patch; do
        git -C "$prepared" apply --check "$p"
        git -C "$prepared" apply "$p"
    done
)
```

The Linux MIG bootstrap can be reproduced separately using
`x86_64/scripts/build-linux-mig.sh "$root/mig-bootstrap-new" "$prepared"`;
it fetches the pinned public source, builds with one job, and runs its MIG
compatibility checks. Do not fetch an arbitrary prebuilt MIG.

## Prepare IIG inputs

### Preferred exact Xcode-generated source replay

The macOS workflow publishes `xnu-iig-generated` separately from the kernel
and build log. It records the exact XNU tag and revision, architecture and
configuration, common patch digests, workflow run/revision, Xcode/SDK/IIG
provenance and SHA256 values for every definition, header and generated
implementation. It uploads **generated source only**, no Xcode executables
or SDK files. This is a fallback to genuine generation without running Apple
IIG on Linux; the collector's first run is
[51586219845](https://github.com/nullableee/xnulinux-x86_64/actions/runs/51586219845).
Use a successful, trusted artifact from the corresponding workflow revision.

Unpack the artifact into a private directory containing `manifest.json` and
the `iokit/` tree. Use that exact directory:

```bash
bundle="$root/xnu-iig-generated"
x86_64/scripts/linux/iig-replay.py --verify "$root/source" "$bundle"
unset IIG_TOOL IIG_TOOL_SHA256 IIG_REFERENCE_KERNEL IIG_REFERENCE_KERNEL_SHA256
export IIG_BUNDLE="$bundle"
```

The importer verifies the source and patch hashes, all 19 expected pairs,
genuine generation markers and required RPC constructs. It rejects missing,
extra, changed, raw/stub or symlinked entries and restricts replay to matching
outputs in the private object directory. The manifest digest is frozen at
preflight. A changed input requires a new genuine generated bundle.

### Independent native generator, provisional ABI

For a fresh Linux generator installation (native libclang development headers
and libraries must already be available), use the pinned bootstrap in a new
private prefix:

```bash
iig_prefix="$root/iig-native-new"
x86_64/scripts/build-linux-iig.sh --output "$iig_prefix"
x86_64/scripts/build-linux-iig.sh --output "$iig_prefix" --verify
unset IIG_BUNDLE
export IIG_TOOL="$iig_prefix/bin/iig"
export IIG_TOOL_SHA256="$(awk '$2 == "bin/iig" {print $1}' "$iig_prefix/install.sha256")"
# Keep the independently authenticated reference kernel variables above.
```

The bootstrap supports `--source /path/to/verified-pinned-source-bundle` for
offline source reuse, and records the exact revision, MIT license, source
hashes, build information and installed binary hash. Its semantic fixture is
an independent tool check; the kernel wrapper additionally re-generates
all 19 actual interfaces and compares their RPC IDs against the authenticated
same-tag Mach-O. Use the actual verified binary SHA256 for the installed
prefix, not the digest of a different compiled binary. If a separate libclang
resource directory is needed, set `IIG_RESOURCE_DIR` to the corresponding
host resource directory. Neither route allows fallback to the old placeholder
IIG or a raw generated header.

## Prepare the pinned profile runtime

To build the archive from scratch using the verified compiler and Darwin SDK,
choose a new output prefix (the builder refuses to replace an existing one):

```bash
profile="$root/profile-runtime-v10-new"
nice -n 15 ionice -c3 x86_64/scripts/build-xnu-profile-runtime.sh \
    "$profile" "$prefix" "$sdk"
export XNU_PROFILE_RUNTIME="$profile/libxnu_profile.a"
read -r XNU_PROFILE_RUNTIME_SHA256 _ < "$profile/libxnu_profile.a.sha256"
export XNU_PROFILE_RUNTIME_SHA256
```

An optional fourth argument supplies an offline LLVM source root containing
`compiler-rt/`; the same pinned source hashes are enforced. The builder
records the source revision, compiler/SDK header hashes and archive digest.
Both `XNU_PROFILE_RUNTIME` and `XNU_PROFILE_RUNTIME_SHA256` are mandatory for
the Linux kernel wrapper, including its preflight. The runtime archive is
copied privately and digest-checked before the linker may use it.

## Prepare the pinned unsigned arithmetic runtime (official SDK 26.5)

The authentic public SDK 26.5 does not contain `libcc_kext.a`. Rebuild the
required unsigned 128-bit division routines from the exact public LLVM
revision `58c46bae21181fb4240cf964461bea738d96d50e` and the verified XNU
Clang prefix. The source builder is deliberately offline: provide a local
source root containing the two pinned C files, four local headers and
`compiler-rt/LICENSE.TXT` (listed with exact hashes in the script). A complete
LLVM checkout is unnecessary. Use a new private destination outside the
source, compiler and Git checkout:

```bash
# llvm_src is the local authenticated public LLVM source root.
builtins="$root/builtins-runtime-new"
nice -n 15 ionice -c3 python3 x86_64/scripts/build-xnu-builtins-runtime.py \
    "$builtins" "$prefix" "$llvm_src"
export XNU_BUILTINS_RUNTIME="$builtins/libxnu_builtins.a"
read -r XNU_BUILTINS_RUNTIME_SHA256 _ < "$builtins/libxnu_builtins.a.sha256"
export XNU_BUILTINS_RUNTIME_SHA256
```

This produces two independently compiled byte-identical Darwin archives
(1,320 bytes, SHA-256
`d94f95ff961b260f29f8bee55eaef43eeb2d413288f8d4edf5bafd314b739f16`),
checks the exact six compiler resource headers and dependency closure,
verifies both Mach-O objects and the self-contained archive, and runs an
independent host-only ELF arithmetic known-answer fixture (156,306 cases,
including optional remainder and memory canaries). The target Mach-O code
is never executed. No kernel compilation, SDK extraction, package installation
or security-provider activation is performed. This arithmetic-only archive
complements, rather than replaces, the separately pinned profile runtime.
The build wrapper's opt-in selects it instead of `-lcc_kext` for SDK 26.5.
The SDK/KDK and source-built firehose provenance remain separate prerequisites.

## Optional input inventory for the verified 0044 / SDK 26.5 route

Keep a digest-only receipt alongside private preflight/build records. The
standalone helper records the exact public XNU archive, ordered public patch
hashes, the two pinned SDK version/build metadata files, four runtime inputs,
and explicitly selected tool and native cctools archive identities. It runs
no tool binary or kernel, and does not change the default build wrapper.
Supply the actual resolved tool paths from the chosen preflight (including
its provisional native IIG generator):

```bash
receipt_dir=$(mktemp -d "$root/build-input-inventory.XXXXXXXX")
python3 x86_64/scripts/linux/build-input-receipt.py \
    --source-archive "$root/xnu-12377.121.6.tar.gz" \
    --sdk-root "$sdk" --cctools-root "$tc" --host-libs "$XNU_HOST_MACHO_LIBDIR" \
    --profile-runtime "$XNU_PROFILE_RUNTIME" --builtins-runtime "$XNU_BUILTINS_RUNTIME" \
    --firehose-archive "$XNU_FIREHOSE_KERNEL_ARCHIVE" \
    --firehose-header "$XNU_FIREHOSE_KERNEL_HEADER" \
    --tool "host_cc=$host_cc" --tool "target_c=$TARGET_CLANG" \
    --tool "target_cxx=$TARGET_CLANGXX" --tool "linker=$TARGET_LD" \
    --tool "mig=$MIG_TOOL" --tool "migcom=$MIGCOM_TOOL" --tool "iig=$IIG_TOOL" \
    > "$receipt_dir/receipt.json"
```

Use `--help` for optional, allow-listed tool roles and `--prior ROLE=PATH`
for the digest of already-verified local SDK/KDK/staging metadata. The
helper is deliberately pinned to this build route and rejects a different
source archive, patch count, SDK metadata or runtime archive. The receipt
contains only stable role names, version/build metadata, sizes and hashes;
no local paths or private file content. Keep it with the private build
records. It is an input inventory, **not** signature re-verification of the
whole SDK, proof that a patch was applied or a declared file used by a past
build, a full dependency closure, byte-reproducible kernel result, or a
runtime/security-provider attestation. Those checks remain separate.

## Full build, with verified compiler, IIG and profile inputs

Verify the successful compiler CI run's identity and artifact checksum before
extracting only the compiler package into a private user directory. The
compiler workflow uploads `xnu-clang-linux-x86_64.tar.gz` and its SHA256 with
`xnu-clang-linux-build-log` separately, even on failure. The extracted prefix
must pass the script's compiler verification (including semantic traits):

```bash
# Use the exports from the preflight, chosen IIG route and profile runtime above.
x86_64/scripts/build-xnu-clang-linux.sh --verify --output "$prefix"
x86_64/scripts/build-xnu-on-linux.sh --check "$root/source" "$root/preflight" "$tc" "$sdk"
```

Only after preflight is green and the local resource budget permits, run:

```bash
x86_64/scripts/build-xnu-on-linux.sh --build "$root/source" "$root/builds" "$tc" "$sdk"
```

The Linux kernel builder uses one make job, low CPU/I/O priority, a 120-minute
bound, at least 6 GiB MemAvailable and at least 12 GiB free build storage. It
writes a fresh isolated object/symbol/destination tree, compiler log, input
manifest and exact make command. It does not change packages, global tool
settings, source, SDK, host firmware or the host kernel. Preserve the build log
for diagnostics. On successful compilation, require an x86_64 Mach-O executable
with `_vstart`, `_linux64_hook`, `_linux64_slide` and SHA256 in the private
output directory. Then run the existing real-kernel isolated QEMU harness with
that exact artifact; do not enable historical hard-coded probes on a new build.

## Native link and first QEMU boot evidence

The 2026-12-24 staged native retry reused the complete
DEVELOPMENT_X86_64 Linux-built object tree, rebuilt the actual KLD bootstrap
object, and linked with the pinned v10 archive using the recorded link inputs.
It produced the hosted x86_64 Mach-O with the required hosted symbols and
without unresolved symbols. This is the artifact associated with the link
fixes in `0ec8811`, not a kernel downloaded from the macOS workflow.

* Image: `xnu-hosted.kernel`, 24,438,280 bytes.
* SHA256: `cb752836d28f12fac4f2f23b500d141f3b5a45c84f165fbfbce6f17de7c5b290`.
* Local evidence: `$root/kernel-build/linux-xnu.1u9BZyQB/retry-v10-staged/`
  (compiler log, link argv, filelist, symbols and SHA256).
* First boot evidence:
  `~/w/build/xnulinux-smoke-20261224/real-xnu/linux-native-v10-1532Z/`.
  The exact native artifact reached `vstart`, slid the kernel headers,
  reported `PE_init_platform done` and entered `Idle_PTs_init`. QEMU's CPU
  trace subsequently reports `#GP(0x30)` at `lldtw` in `cpu_desc_load`,
  followed by a double/triple fault. The early descriptor mapping is the
  original blocker. The HIB-patched staged image (24,438,384 bytes,
  SHA256 `909b7a125c2efd91db4823c80f606b8de7507f15b0317722d135c25ade15a337`)
  then loaded both LDT and TSS but faulted at the first push in the host upcall
  prologue after changing CR3. See [current boot evidence](boot-debug.md).
  No macOS userland or graphics was demonstrated.

For later CI integration, keep toolchain construction in a separate
Ubuntu-hosted job keyed by compiler script/revision and Linux runner
architecture. Its verified artifact/cache can feed XNU builds. Start the new
kernel CI by explicit dispatch, bound work and retain full logs/artifact on a
real failure. The existing macOS workflow remains the known-good fallback for the previously
verified build. A Linux-focused commit may explicitly use `[skip macos]` to
avoid another automatic macOS runner allocation; manual dispatch still runs
and cross-platform verification of the new source changes remains separate.
