# Experimental XNU build on Linux (x86_64)

**Status, 2026-12-24:** this is a second build route, not a successful Linux
kernel build yet. The prior macOS 15 ARM/Xcode 26.3 job produced a verified
`xnu-12377.121.6` DEVELOPMENT_X86_64 Mach-O
([run 51558739923](https://github.com/nullableee/xnulinux-x86_64/actions/runs/51558739923)).
Keep that workflow as the tested fallback until the Linux route also builds and
its artifact passes the isolated guest checks. Neither a compiler smoke test
nor a successful link alone proves that XNU boots or macOS userland works.

## Inputs and provenance

* Official open XNU sources, tag `xnu-12377.121.6` (Darwin 25.5.0). The local
  downloaded archive `~/w/build/xnulinux-linux-cross/xnu-12377.121.6.tar.gz`
  has SHA256 `3898466e5f4ba16c6e2ea291987e097792349a0b34dda89191c4b5e8da29118c`.
  Source: <https://github.com/apple-oss-distributions/xnu/tree/xnu-12377.121.6>.
* Apply the repository's existing `x86_64/patches/0001-*` through `0013-*`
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

# Explicit native IIG candidate already verified on this workstation.
unset IIG_BUNDLE
export IIG_TOOL="$root/iig-bootstrap/bin/iig"
export IIG_TOOL_SHA256=20b3399d28db800a0aa9d78012e1667ed7f14f97c643a68cf1a194c42535e9ff
export IIG_REFERENCE_KERNEL="$HOME/w/build/xnulinux-hosted-51558739923/xnu-hosted.kernel"
export IIG_REFERENCE_KERNEL_SHA256=3285747841aab0ed85d8e70a4b424849c5c68945198290b437be1a8c132ceff3
nice -n 15 ionice -c3 x86_64/scripts/build-xnu-on-linux.sh --check \
    "$root/source" "$root/preflight" "$tc" "$sdk"
```

Verified result with these exact inputs and patched Clang 24: **all preflight
gates passed**, including native IIG and allocator traits. The following is
prerequisite evidence, not proof of a complete kernel build or boot:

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
(`inputs.txt` and `probe/*.log`). Full native XNU compilation is still under
test; earlier compile attempts exposed source/SDK compatibility issues not
covered by the preflight. In particular matching IIG IDs, syntax and sampled
symbols does not establish the full RPC wire ABI.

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

## Full build, with verified compiler and IIG inputs

Verify the successful compiler CI run's identity and artifact checksum before
extracting only the compiler package into a private user directory. The
compiler workflow uploads `xnu-clang-linux-x86_64.tar.gz` and its SHA256 with
`xnu-clang-linux-build-log` separately, even on failure. The extracted prefix
must pass the script's compiler verification (including semantic traits):

```bash
# Use the exports from the preflight and the chosen IIG route above.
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

For later CI integration, keep toolchain construction in a separate
Ubuntu-hosted job keyed by compiler script/revision and Linux runner
architecture. Its verified artifact/cache can feed XNU builds. Start the new
kernel CI by explicit dispatch, bound work and retain full logs/artifact on a
real failure. The existing macOS workflow remains the known-good fallback.
