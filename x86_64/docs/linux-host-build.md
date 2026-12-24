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
  in lexical order. The extra [`host-setup.patch`](../scripts/linux/host-setup.patch)
  is for native Linux build compatibility, **not** part of the shared hosted-XNU
  patch series used by the macOS workflow. It implements ELF host-utility
  rules and separates target deployment version from SDK version.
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
  The initial Ubuntu compiler CI is
  [run 51573173059](https://github.com/nullableee/xnulinux-x86_64/actions/runs/51573173059)
  (commit `c049d2b0a87d2a5afb4639cfe1109fd468902832`); its Build stage started
  11:14:31 UTC. It had not completed when this note was written.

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
export TARGET_LD="$linker/bin/ld64"
export TARGET_LD_LIBRARY_PATH="$linker/lib:$libs:$libs/host-lib/usr/lib"
export MIG_TOOL="$mig/mig" MIGCOM_TOOL="$mig/migcom"
export XNU_HOST_MACHO_HEADERS="$HOME/w/DarwinOS-fork/Developer/Default.xctoolchain/include"
export XNU_HOST_MACHO_LIBDIR="$tc/lib"
export HOST_TCSH="$root/tcsh-tool/root/usr/bin/tcsh"
nice -n 15 ionice -c3 x86_64/scripts/build-xnu-on-linux.sh --check \
    "$root/source" "$root/preflight" "$tc" "$sdk"
```

Verified result with the above inputs and system Clang: **one blocker, exit 3**.
The following passed:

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

The remaining observed blocker is the required XNU allocator builtins in both
C and C++. Logs: `~/w/build/xnulinux-linux-cross/preflight/linux-xnu.u9bGYtCJ/`
(`inputs.txt` and `probe/*.log`). There may be further source/SDK compatibility
issues when the full XNU build is first attempted; the preflight cannot
establish that an older open Darwin SDK covers every dependency.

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
for p in "$repo"/x86_64/patches/0*.patch "$repo"/x86_64/scripts/linux/host-setup.patch; do
    git -C "$prepared" apply --check "$p" && git -C "$prepared" apply "$p" || break
done
```

The Linux MIG bootstrap can be reproduced separately using
`x86_64/scripts/build-linux-mig.sh "$root/mig-bootstrap-new" "$prepared"`;
it fetches the pinned public source, builds with one job, and runs its MIG
compatibility checks. Do not fetch an arbitrary prebuilt MIG.

## Full build, after the compiler artifact is available

Verify the successful compiler CI run's identity and artifact checksum before
extracting only the compiler package into a private user directory. The
compiler workflow uploads `xnu-clang-linux-x86_64.tar.gz` and its SHA256 with
`xnu-clang-linux-build-log` separately, even on failure. The extracted prefix
must pass the script's compiler verification (including semantic traits):

```bash
prefix="$root/xnu-clang"
x86_64/scripts/build-xnu-clang-linux.sh --verify --output "$prefix"
export TARGET_CLANG="$prefix/bin/clang"
export TARGET_CLANGXX="$prefix/bin/clang++"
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
