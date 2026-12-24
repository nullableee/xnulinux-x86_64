# Native Linux host setup utilities

These are Linux-only build compatibility patches. Keep both
`host-setup.patch` and `driverkit-export.patch` outside `x86_64/patches/0*.patch`;
the macOS CI path must not apply them. Apply both, in this order, after the
project's normal 0001–0013 series to an isolated copy of the exact official
`xnu-12377.121.6` tree:

```sh
git -C "$XNU_SRC" apply --check "$REPO/x86_64/scripts/linux/host-setup.patch"
git -C "$XNU_SRC" apply "$REPO/x86_64/scripts/linux/host-setup.patch"
git -C "$XNU_SRC" apply --check "$REPO/x86_64/scripts/linux/driverkit-export.patch"
git -C "$XNU_SRC" apply "$REPO/x86_64/scripts/linux/driverkit-export.patch"
```

Linux `SETUP` executables are built as native ELF AMD64 with the ordinary Linux
compiler, without macOS deployment flags or Darwin code signing. Target
kernel compilation still uses a separate Mach-O Clang wrapper. The Linux host
utilities link libbsd, libuuid, libstdc++ and the Linux-native open cctools
`libmacho.a` / `libstuff.a` for `kextsymboltool`. BSD and Mach-O headers are
used only for the host tools; glibc's headers retain priority. `installfile`
uses an EINTR/short-write-safe data-only copy in Linux and retains the original
atomically renamed destination, explicit mode and timestamp handling.

The explicit make selectors are:

```sh
XNU_HOST_PLATFORM=Linux
XNU_HOST_MACHO_HEADERS=/path/to/open/cctools/include
XNU_HOST_MACHO_LIBDIR=/path/to/linux/toolchain/usr/lib
XNU_HOST_TCSH=/path/to/tcsh
XNU_TARGET_DEPLOYMENT_VERSION=26.0
```

The last selector is independent of `SDKVERSION`, which remains the actual
SDK's version. `DOCONF_CMD` invokes the selected tcsh directly on Linux; no
`/bin/csh` symlink or change to the host filesystem is required. The exact
native `config` and `unifdef` generate the DEVELOPMENT_X86_64 subsystem
Makefiles. See `../../docs/linux-host-build.md` for the integrated tool routing
and build instructions.

## Real DriverKit header export

The separate `driverkit-export.patch` restores DriverKit to the exported
headers when both `XNU_HOST_PLATFORM=Linux` and `XNU_REAL_IIG=1` are set.
This prevents using the incomplete earlier external-header fallback in actual
kernel compilation. The integrated Linux wrapper sets the latter selector
only after passing its full IIG preflight: either validated Xcode-generated
sources (`IIG_BUNDLE`), or an explicitly verified native generator
(`IIG_TOOL`, `IIG_TOOL_SHA256`, `IIG_REFERENCE_KERNEL`,
`IIG_REFERENCE_KERNEL_SHA256`). Never set it to bypass the gate or use the
old placeholder `iig-linux`.

The exact-tag test with pinned open-source Nyktis/iig-port produced 19 genuine
native generated pairs, all 107 emitted RPC IDs found in the separately
authenticated Apple-built kernel, and all 18 real DriverKit headers exported
byte-for-byte. The native implementation remains provisional; this is not
proof that the full generated RPC ABI matches Apple IIG.

If independently validating export rules with genuine generated outputs,
disable GNU make's implicit rules (`make -r`); the normal top-level build does
this already. See [the integrated Linux build instructions](../../docs/linux-host-build.md)
for exact IIG input preparation, pinned tool/bootstrap, SHA256 and verification
commands. The host-utility-only test below does not invoke IIG and deliberately
sets its tool command empty.

## Independently verifying the host utilities

Use the same explicit native/target tool assignments as the Linux build
wrapper. Each target has a separate object directory. For example, given the
real ravynOS SDK and cctools `usr` paths in `SDK` and `TC`, an existing exact
source tree in `XNU_SRC`, its Linux host patch already applied, and the open
cctools headers in `MACHO_HEADERS`:

```bash
# All Xcode-specific command discovery is overridden; none of these commands
# installs packages, compiles the kernel or loads a kernel module.
args=(
  SRCROOT="$XNU_SRC" ARCH_CONFIGS=X86_64 CURRENT_ARCH_CONFIG=X86_64
  CURRENT_KERNEL_CONFIG=DEVELOPMENT CURRENT_MACHINE_CONFIG=NONE
  PLATFORM=MacOSX PLATFORM_FOR_CONFIG=MacOSX SDKROOT_RESOLVED="$SDK"
  HOST_SDKROOT_RESOLVED=/ SDKVERSION=10.15 XNU_TARGET_DEPLOYMENT_VERSION=26.0
  XCRUN="$TC/bin/xcrun" 'CC=/usr/bin/clang --target=x86_64-apple-darwin'
  'CXX=/usr/bin/clang++ --target=x86_64-apple-darwin'
  MIG="$TC/bin/mig" MIGCOM="$TC/libexec/migcom" MIGCC=/usr/bin/clang IIG=''
  STRIP="$TC/bin/strip" LIPO="$TC/bin/lipo" LIBTOOL="$TC/bin/libtool"
  OTOOL=/usr/bin/llvm-otool NM="$TC/bin/nm" UNIFDEF="$TC/bin/unifdef"
  DSYMUTIL=/usr/bin/dsymutil NMEDIT="$TC/bin/nmedit" GIT=/usr/bin/git
  SCAN_BUILD='' CTFINSERT="$TC/bin/ctf_insert" CTFCONVERT="$TC/bin/ctfconvert"
  CTFMERGE="$TC/bin/ctfmerge" CTFDUMP="$TC/bin/ctfdump" DOCC=''
  PYTHON=/usr/bin/python3 OBJDUMP=/usr/bin/llvm-objdump
  HOST_OS_VERSION=10.15 HOST_CC=/usr/bin/clang HOST_FLEX=/usr/bin/flex
  HOST_BISON=/usr/bin/bison HOST_GM4=/usr/bin/m4
  HOST_CODESIGN_ALLOCATE="$TC/bin/codesign_allocate"
  BUILD_DSYM=0 DO_CTFMERGE=0 XNU_HOST_PLATFORM=Linux
  XNU_HOST_MACHO_HEADERS="$MACHO_HEADERS" XNU_HOST_MACHO_LIBDIR="$TC/lib"
  XNU_HOST_TCSH="$TCSH"
)
# OUT is a new, dedicated build directory, not the source tree.
for tool in config decomment installfile replacecontents setsegname kextsymboltool; do
  mkdir -p "$OUT/$tool"
  nice -n15 ionice -c3 make -j1 -C "$OUT/$tool" \
    -f "$XNU_SRC/SETUP/$tool/Makefile" "$tool" "${args[@]}" \
    SOURCE="$XNU_SRC/SETUP/$tool" VPATH="$XNU_SRC/SETUP/$tool" \
    TARGET="$OUT/$tool" OBJROOT="$OUT" SYMROOT="$OUT/sym" DSTROOT="$OUT/dst"
  file "$OUT/$tool/$tool"
done
```

Use the actual SDK metadata for `SDKVERSION=10.15` in this example. The
build-host-only invocation of the local SDK-aware XCRUN is not used to
compile the native utilities, and every tool required by this test is
explicitly specified. Prerequisites include native clang, bison, flex, GNU
make, m4, libbsd/libuuid development files and cctools' open Mach-O headers and
Linux archives. A tcsh executable is required for configuration generation.
A package can be independently verified and extracted into a dedicated prefix;
no host installation is needed.

Verified on Arch Linux with clang 23.1.7: all six exact-tag utilities compiled
as ELF x86_64. `installfile` copied binary fixture bytes, replaced an existing
file and set mode 0640; `replacecontents` retained the modification time for
identical content; `decomment` filtered comments/whitespace; `setsegname`
renamed a Mach-O section's segment; `kextsymboltool` generated a two-symbol
Mach-O KEXT bundle. The actual `doconf` with native `config`, tcsh and unifdef
generated all eight subsystem DEVELOPMENT_X86_64 Makefiles (bsd, iokit,
libkern, libsa, osfmk, pexpert, san and security). A complete one-job top-level
`make setup` also succeeded with `SYSCTL_HW_PHYSICALCPU=1`,
`SYSCTL_HW_LOGICALCPU=1`, `MEMORY_SIZE=4294967296`,
`KERNEL_BUILDS_IN_PARALLEL=1`, `ARCH_CONFIGS=X86_64`,
`KERNEL_CONFIGS=DEVELOPMENT`, `RC_DARWIN_KERNEL_VERSION=25.5.0`,
`RC_ProjectSourceVersion=12377.121.6`, and `MAKEJOBS=-j1`. It built all six
utilities and generated the sanitizer denylists, bsd/sys availability headers
and xnuVersion. Remaining Darwin sysctl queries emitted harmless warnings.
These checks are build-host prerequisite gates, **not** a successful kernel
build or boot.
