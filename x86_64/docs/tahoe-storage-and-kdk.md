# Matching Tahoe system access, KDK and storage budget

Status (2026-12-25): metadata assessment and verification of the matching
KDK archive. No real volume was mounted or changed, and no KDK kernel or
other proprietary executable was loaded or run.

## Exact target versus references

Current native development targets macOS Tahoe 26.5, build **25F71**, and
XNU `12377.121.6`. The existing independent dual-boot reference is 26.7.2,
build **25G332**; it is not an interchangeable SystemKC, userland, dyld cache
or debug kit for 25F71. Keep reference evidence clearly labelled by build.

The exact downloaded `InstallAssistant.pkg` is 18,301,186,017 bytes with
SHA-256 `8595a18de4f57fbfabf9c7adda627fbdce9ac3c950022f8a3e409503656acc7f`.
The already verified [offline inventory](tahoe-26.5-offline-inventory.md)
proves the target installer version, direct BootKC member and target-install
manifest paths. Direct BootKC is 67,551,232 bytes. SystemKC
(361,873,408 bytes) was read from `payload.005` and its declared BootKC
link matched. The sizes of `/sbin/launchd` (1,239,616 bytes) and
`/usr/lib/dyld` (2,374,000 bytes) come from the target BOM.
The 53 packed OTA payload segments total about 8.06 GB. Do not assume that
an installer/update asset is an independently mountable complete system
root, or attempt to reconstruct missing sealed-system components by mixing
versions or bypassing verification.

For genuine system integration, prefer an authorized, normally installed
exact 25F71 system/snapshot on separate storage. Verify OS build and x86-64
architecture, BootKC/SystemKC identities including Mach-O UUIDs, actual
system files and matching dyld cache/library identities through narrowly
scoped read-only inspection. Preserve native loading/trust requirements.
A complete clean installation needs substantially more room than the three
manifest-listed files; a dedicated 64–128 GiB external workspace, preferably
128 GiB for an installed system and working headroom, is a planning
recommendation, not an Apple minimum or a request to alter a disk. Select
or modify no storage without the owner's explicit authorization.

## Exact Kernel Debug Kit and signed metadata

Apple's [kernel-debugging documentation](https://developer.apple.com/documentation/apple-silicon/debugging-a-custom-kernel-extension)
describes the KDK as a separate download with debug/custom kernels, symbol
information and debugging instructions. Apple DTS confirms that KDK symbol
files are [specific to the system release](https://developer.apple.com/forums/thread/782023).
The official [Apple Developer downloads](https://developer.apple.com/download/more/)
require sign-in for access. The exact 26.5/25F71 KDK DMG was obtained from
the public third-party [Dortania release mirror, tag 25F71](https://github.com/dortania/KdkSupportPkg/releases/tag/25F71).
A direct official Apple download link was not independently verified.
The mirror's identity alone is not evidence of Apple provenance; the
inner package's signature and signed member hashes were checked
independently.

| Artifact | Size (bytes) | Digest |
| --- | ---: | --- |
| `Kernel_Debug_Kit_26.5_build_25F71.dmg` carrier | 1,179,313,408 | SHA-256 `90ed319cd1ba6e23d1eefcee89fa1b10743f4cf60b85208ae52aa9f45543c7aa` |
| Inner XAR package | 1,170,914,586 | SHA-256 `77a1d5cf816ba191165651cc56eb692e31ce2350c6b2c6f09ec8ec0e21649b8e` |
| Signed compressed XAR TOC | — | SHA-1 `59008800962291020456930acbe47d707cce9000` |

Offline verification confirmed the Apple Software Update signer and
certificate chain anchored to the independently pinned [Apple Root CA](https://support.apple.com/en-us/126047),
SHA-256 `b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024`.
All 164 contiguous signed members matched their declared SHA-1 values.
The component payloads and inventories in that signed TOC include:

| Signed XAR member | Size (bytes) | SHA-1 |
| --- | ---: | --- |
| `KDK.pkg/Payload` | 1,166,994,076 | `51b340e3ee887632ab980c8a4c1ef785cdad419f` |
| `KDK.pkg/Bom` | 989,075 | `726202b95aeedb165baf03ffcf33924ae156377a` |
| `KDK_SDK.pkg/Payload` | 141,264 | `01f41bf4362316f3f0f108390e4bfac50c844e9b` |
| `KDK_SDK.pkg/Bom` | 38,361 | `f96110cf5519e8faa857ee7c3d1343eff11be0c9` |

The 20 trailing bytes not referenced by the signed TOC are separately
recorded (SHA-256
`49d75bacc9dc4d65256299e27c70d5fd8ddd217988893518bfe0abb491bfa1e5`).
The carrier and full package digests are receipts; the signature
verification covers the declared inner package contents, not a separately
authenticated DMG signature. Certificate revocation and macOS-native
package assessment have not been performed.

Signed PackageInfo identifies the KDK and KDK SDK components for build
25F71, installing into the named `KDK_26.5_25F71.kdk` bundle. The main
BOM lists 8,002 paths and the SDK BOM lists 57. Four missing authentic
header inputs are named in these verified inventories:

| Component | Signed BOM pathname |
| --- | --- |
| Main KDK | `System/Library/KernelSupport/CoreEntitlements/V2/Kernel.h` |
| KDK SDK | `System/Library/Frameworks/Kernel.framework/Versions/A/PrivateHeaders/platform/TrustCache/API.h` |
| KDK SDK | `System/Library/Frameworks/Kernel.framework/Versions/A/PrivateHeaders/platform/CoreEntitlements/V2/API.h` |
| KDK SDK | `System/Library/Frameworks/Kernel.framework/Versions/A/PrivateHeaders/platform/CodeSignature/Entitlements.h` |

## Exact DEVELOPMENT reference metadata

The matching signed package's `kernel.development` was subsequently
extracted privately for **metadata only**: 28,052,200 bytes, SHA-256
`6e0a507f4c25468edbee7b205dc6b3e92a9a0d245b8ebace76287185a1141bbc`,
x86_64 MH_EXECUTE, UUID `AB4067E1-8122-3A6A-9880-9D849D1B82EF`,
Darwin 25.5.0 / `xnu_development-12377.121.6~2/DEVELOPMENT_X86_64`,
minimum macOS/SDK 26.5.0. The separately inspected RELEASE and RELEASE
dSYM headers share UUID `AB956DA9-C0C4-3C62-B5AD-5D3FCCB651A3`;
this is not the DEVELOPMENT UUID. The signed BOM does not list a
matching DEVELOPMENT dSYM. Its reference contains a compressed
827,229-byte Apple CTF version 4 section (`__CTF,__ctf`), but no available decoder for
that format or successful type-layout comparison has been established.
Only the DEVELOPMENT reference was retained privately, without executing
it, dumping symbols or extracting the full dSYM.

## Selective header extraction and compile-only evidence

The verified package/Payload hashes were rechecked during targeted
extraction. Only the four requested regular headers and their 11 KDK
header dependencies were written to a private build directory outside the
repository: 15 files total (106,878 bytes). An independent recheck matched
the recorded size and SHA-256 of every extracted file. This selective
header extraction wrote no binaries; no full payload was expanded on
disk and no installation or mount was performed.

| Target header | Size (bytes) | SHA-256 |
| --- | ---: | --- |
| `CoreEntitlements/V2/Kernel.h` | 5,244 | `e786a99b0221e67e501ad0229596b80ff6bb6fc95a7c9c23f092750bbcd28658` |
| `CoreEntitlements/V2/API.h` | 18,827 | `59944799a945890bb2da3cc8aaf22357e14de3ea86e4d1ec48f96a7e8a5e94bb` |
| `TrustCache/API.h` | 11,815 | `34d0f866ff814d868f3c78c4618135423ab47d90da60277ff2807319a9a32ea5` |
| `CodeSignature/Entitlements.h` | 6,870 | `550aa5b2def745e6b376108e1646945efb1968a92d87d6e8ea5c1de5173e48e3` |

Six source-only clang-24 checks across `amfi.c`,
`kern_trustcache.c` and `kern_exec.c` passed (preprocessing/dependency
trace and syntax-only on each). The three translation
units subsequently emitted actual x86_64 MH_OBJECT candidates using
their captured native compiler flags, with the authenticated header
include root prepended, an isolated output location and diagnostic
include tracing. The following candidate size, header and SHA-256
identities were independently checked:

| Candidate | Size (bytes) | SHA-256 | KDK / public CE headers |
| --- | ---: | --- | --- |
| `amfi.o` | 31,768 | `a6beb2808197edde104bc82180fce17876cc6482cf4007312fe7cb4192e30a8e` | 13 / 11 |
| `kern_trustcache.o` | 86,008 | `20b019af61180cfef9f89586d86194506c9b34e27d9d2250ebc51b483e488137` | 13 / 11 |
| `kern_exec.o` | 355,360 | `157cbc8f60bd33f36824c16974a6b6a7aaea776e76f0ad5584cad037a41a2960` | 15 / 11 |

The same 11 legacy CoreEntitlements companions in all three include
traces were byte-identical to public XNU sources. None of the targeted
old header stubs or unverified vendor substitutes appeared in these
traces. Existing compiler warning policy was retained (not a warning-free
build); original stage objects retained their hashes and timestamps.
This proves successful isolated compilation of these open-source units
against the selected genuine declarations. It does not prove a complete
kernel build, linking all dependent units, private runtime ABI
compatibility, provider registration, native exec or Ring 3. No header
contents, proprietary binaries or candidate objects are included in Git.

A further **43/43** affected consumer units, including C++,
compiled as isolated x86_64 MH_OBJECT candidates from the recorded
native baseline, using genuine header inputs. Their combined size is
13,448,632 bytes; all 43 candidate sizes, hashes and MH_OBJECT headers
were independently rechecked. Of these 43, 41 exactly matched their
original object digests, while `kern_codesigning.o` and `necp_client.o`
changed. This is 46 successful isolated objects including the initial
three. The observed consumer closure has 49 units: three units modified
by later bring-up patches were not rebuilt in this isolated experiment.
It is not a full build, link or runtime ABI conclusion.

The matching open-source [macOS 26.5 release manifest](https://github.com/apple-oss-distributions/distribution-macOS/blob/macos-265/release.json)
also identifies [libdispatch-1542.100.32](https://github.com/apple-oss-distributions/libdispatch/tree/libdispatch-1542.100.32).
Its official source tag was verified: tag object
`864af86588ec6acda18662e36c09e812ff679ad4`, commit
`701f4d1a24ae9c6863901bbbb22624b7d1b87321`, tree
`75c9833f8d74ea68c3542a17efa0a8f35d53b111`. Repository integrity and
specific source blob hashes passed. The pinned XNU README describes
the libfirehose_kernel build dependency. A candidate was subsequently
built from that exact public source, using the pinned Clang24 target
compiler and clean XNU export headers plus authenticated SDK 26.5
`TargetConditionals.h`. The dependency audit found 217 headers
(4 exact libdispatch, 211 exact public XNU including export aliases,
one existing trap encoding patch and one signed SDK header), no targeted
stub/old-SDK fallback. Repeated compilation and deterministic Darwin
archive generation produced byte-identical results:

| Candidate | Size (bytes) | SHA-256 |
| --- | ---: | --- |
| `libfirehose_kernel.a` | 6,048 | `84cec280e97c841864d9bc2dfe32c6321819403c322f460d9fbd9a361e70a355` |
| Generated `os/firehose_buffer_private.h` | 2,582 | `14be8d31d66882894037431ec5df75a88e39e2100e8246a7df20ac2f708b6cb2` |

Five required C exports and the three genuine additional exports
were present; all 11 undefined imports matched definitions by name in
the clean hosted kernel. This is a symbol-only match, not an ABI,
lifecycle or runtime check. The opt-in pinned private staging script
and its 12 new tests passed, alongside 10 previous stage tests and
shell syntax checks. The subsequent clean kernel link using these
inputs and its native initialization configuration are recorded below;
the complete firehose logging service has not been tested.

## Authenticated official SDK 26.5

Apple software catalog product `047-91568`, posted May 11, 2026,
identifies the matching CLTools 26.5 x86_64/arm64 distribution.
The minimal official SDK package, `CLTools_macOSNMOS_SDK.pkg`, was
downloaded from Apple's software update CDN: 61,622,368 bytes,
SHA-256 `5f044578cd78a3a9b9c965a42d56bad609ee5d252e1d4e6aa7c42fc3f35fee7b`,
SHA-1 `3e195763b9ee5d16ee79730a257f5a19dd463184`.
The signed compressed XAR TOC SHA-1
`11da64b5de1ec8776a16af7aa65b47c410bc8960` matched the catalog;
RSA verification confirmed the Apple Software Update signer and the
same independently pinned Apple Root CA. All three signed members
matched, including Payload and BOM:

| Signed member | Size (bytes) | SHA-256 |
| --- | ---: | --- |
| Payload | 56,070,504 | `636067ec79b17c417cf07a22caf9b0e147766dc52e4ce3658365c52835a4778e` |
| Bom | 5,547,474 | `fa839f7a5be67f1b64f2452c24f273610c712f5ba6f604846d9d48cb04b4db11` |
| PackageInfo | 289 | `6c163052ed5622a7b0a2e72ce2387b32d14540387e6f0a60575e0dd1bf827815` |

PackageInfo version `26.5.0.0.1777544065` and signed SDKSettings/
SystemVersion establish SDK **26.5 build 25F70**, not OS 25F71.
The 20 unreferenced trailing bytes and online revocation/macOS-native
assessment are not claimed verified by the inner signature.
See [Apple Command Line Tools documentation](https://developer.apple.com/documentation/xcode/installing-the-command-line-tools/)
and [Xcode 26.5 release](https://developer.apple.com/news/releases/release-20260511n/).

The full SDK input was expanded privately and read-only without
installation: 32,350 regular files (765,903,872 bytes total),
7,451 contained symbolic links, and 9,934 directories plus its virtual
root. All regular files matched independently checked signed BOM and
payload metadata; links were confined to the SDK. Receipt manifest
SHA-256 `53265128c7cbe81f0bfe47ddc3f1e307345ee154ddd5c0077c8b2fcd6cafc2b4`.
The precise signed inventory still lacks `libcc_kext`,
`AppleFeatures`, `availability.pl`, `libclang_rt*.a/.tbd`,
`usr/local/include`, private platform/iBoot headers and other kernel
inputs. This is an authentic public SDK, not a complete internal
kernel SDK. The next clean build combined the public SDK with the
authenticated KDK headers and verified public-source runtime inputs.

## Clean hosted 0044 build with genuine KDK headers

A separate clean private source stage applied the verified hosted
patch sequence through 0044 and selected the authentic KDK header set.
The first build attempt found a missing native host cctools `libc.h`.
Restoring the 88 pinned public host headers from the existing ravynOS
toolchain release, commit `04d903b97e3d6a13792a2701c284d99441803ec8`,
resolved this build input without replacing the recovered linker.
The preflight reported zero blockers.

The retry **passed full compilation and linking** of the
DEVELOPMENT_X86_64 Mach-O diagnostic kernel (0044 configuration), with
1,000 `.o` and 130 `.cpo` files. Its new artifact is 24,471,768 bytes,
SHA-256 `25c875807d4e6022400b22d15a560977ba3092dfe05da97c3a5c7ba0f0a49d43`.
The recorded service runtime was 6m 58.442s, peak memory 1.1 GiB,
swap 0. Artifact size, SHA-256 and object counts were independently
checked.

This still uses the previous general-purpose SDK with metadata 10.15
and selected authenticated 25F71 KDK headers; it is not a full Apple
26.5 SDK build or a proof of native provider runtime compatibility.
The successful incremental 0044 diagnostic artifact from the earlier
QEMU run has a different hash and is distinct from this new clean
build. A separate QEMU native data-only regression on the new artifact
subsequently passed every required witness and readback hash; the
terminal stop was CPL0 before PID 1 with NOEXEC still enforced.
No AMFI registration, native exec or CPL3 test was established.
[0044 runtime evidence](native-machodiag-evidence.md#clean-kdk-header-kernel-independent-native-regression).

## Clean hosted 0044 build with the official SDK 26.5

The public SDK lacks the `libcc_kext` input used by the earlier SDK.
The required unsigned 128-bit division builtins were compiled
directly from the matching public
[LLVM compiler-rt revision](https://github.com/llvm/llvm-project/tree/58c46bae21181fb4240cf964461bea738d96d50e)
`58c46bae21181fb4240cf964461bea738d96d50e`: two C sources, four
local headers and the license, with the pinned compiler's resource
headers but no system includes or older SDK. The freestanding
x86_64-Apple-Mach-O archive passed 156,306 quotient/remainder
known-answer cases and an independent identical-byte rebuild.
Its exact size is 1,320 bytes, SHA-256
`d94f95ff961b260f29f8bee55eaef43eeb2d413288f8d4edf5bafd314b739f16`.
This is genuine compiler runtime code, with zero net undefined
imports inside the archive; no fallback `-lcc_kext` is used.

The clean build selected the read-only Apple public SDK 26.5 (25F70),
the private verified 25F71 KDK header subset, the source-built
firehose archive/header, the verified builtins archive and the
previous pinned profile runtime. Preflight reported zero blockers.
Full compilation and linking **PASS**: 1,014 `.o` and 130 `.cpo`
files in the complete object tree, kernel size 24,472,760 bytes,
SHA-256 `5780bb664150be3ec2930072a87dbcd7ab0b039ec02e99303be3388e1f5b4cbc`.
The build ran 7m 19.218s, peak service memory 1.3 GiB, swap 0.
Independent checks matched the artifact hash/size, full object counts
and empty undefined-symbol list, and verified the identical builtins
archives. The final image is a new hosted DEVELOPMENT diagnostic
artifact, not a loaded Apple kernel collection. The subsequent
native 0044 read-only diagnostic passed all 31 witnesses under QEMU,
with execution denied and a CPL0 stop before PID 1; the serial
initialization shows Firehose configured with 16 chunks and 8 IO
pages, rather than the old illegal 1/1 configuration. This does not
establish full logging service, compatible private runtime ABI,
native AMFI, trusted userland exec or CPL3 execution.
[Separate native regression](native-machodiag-evidence.md#official-sdk-265-and-source-built-firehose-native-regression).

## Offline identity comparison of the linked kernel outputs

No target OS installation is needed for this specific comparison. On
2026-12-25 the three retained files were independently rehashed and inspected
using only their bounded Mach-O header and load-command tables. The public
[Mach-O loader declarations in XNU 12377.121.6](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/EXTERNAL_HEADERS/mach-o/loader.h)
define the separate `minos` and `sdk` fields of `LC_BUILD_VERSION`.
Each file is thin x86_64 (CPU subtype 3), `MH_EXECUTE` (file type 2),
and declares platform 1 (macOS).

| Exact artifact | UUID | Declared minimum OS | Declared SDK | Load commands / bytes |
| --- | --- | --- | --- | --- |
| Authenticated KDK 25F71 DEVELOPMENT reference (28,052,200 bytes) | `ab4067e1-8122-3a6a-9880-9d849d1b82ef` | 26.5.0 | 26.5.0 | 22 / 5,000 |
| Clean hosted 0044 with KDK headers and earlier compatibility SDK (24,471,768 bytes) | `467bc4a7-6bf5-3fb2-9470-4f34b2addcdb` | 26.0.0 | 26.0.0 | 21 / 5,568 |
| Clean hosted 0044 with genuine SDK 26.5 and Firehose (24,472,760 bytes) | `11788117-32fb-317f-b9dc-1578829433a0` | 26.0.0 | 26.5.0 | 21 / 5,568 |

The respective SHA-256 digests are
`6e0a507f4c25468edbee7b205dc6b3e92a9a0d245b8ebace76287185a1141bbc`,
`25c875807d4e6022400b22d15a560977ba3092dfe05da97c3a5c7ba0f0a49d43` and
`5780bb664150be3ec2930072a87dbcd7ab0b039ec02e99303be3388e1f5b4cbc`.
All three report a zero-size `__PRELINK_INFO,__info` section and
no `LC_FILESET_ENTRY`, `LC_DYLD_CHAINED_FIXUPS` or `LC_CODE_SIGNATURE`
load command. These are structural observations of the standalone files,
not a signature/trust verdict; the KDK enclosing package provenance is a
separate verified input.

The latest hosted output therefore declares SDK 26.5, not just in the
build receipt but also in the linked image. Its minimum OS remains 26.0,
as intentionally selected by the hosted build recipe. The earlier image
declared SDK 26.0 even though its actual compatibility SDK was 10.15:
linker version fields alone do not authenticate the input toolchain or SDK.
The matching Apple DEVELOPMENT reference is also a standalone kernel, not
an assembled kernel collection. Neither its UUID nor its debug symbols
are identities of the separately linked hosted kernel. No executable
payload, relocation chain, private symbol data or signature payload was
needed or examined for this comparison.

### What can continue without installing Tahoe

The already authorized exact installer, KDK and SDK can support offline
checks of package provenance, declared collection pairing, architecture,
build-output identity and public source-level ABI declarations. Continue
independent compile-only compatibility checks and the bounded native
open-source diagnostics on those inputs; keep results for the tested
artifact/configuration rather than treating them as proof of Apple
provider compatibility. The successful inert native booter-map discovery
also establishes a loading-interface prerequisite without any installed
macOS root or kext registration.

If an authorized, already installed exact 25F71 environment on a
compatible Mac becomes available, it can provide a separate read-only
reference for the actual installed snapshot, native collection metadata,
and Apple tooling's compatibility reports. This does not require
installing an OS on this development laptop, importing an externally
supplied system image, or running proprietary components in the hosted
kernel. Merely having those reference reports would not authorize
execution or establish an equivalent boot policy here.

### Metadata-only reference receipt

If such a reference machine is already authorized and available, the next
useful input is a small, read-only report (not a system image or file
export). Compare only the following fields; record a missing field as
unknown rather than substituting a value from a different build:

| Reference field | Existing evidence to compare |
| --- | --- |
| Installed OS version/build, architecture and Darwin/XNU variant | Tahoe 26.5 / 25F71, Intel `x86_64`, Darwin 25.5.0, `xnu-12377.121.6~2/RELEASE_X86_64` in the installer BootKC. The separate KDK DEVELOPMENT reference is a different variant. |
| Genuine kernel-version declaration (`System.kext` `CFBundleVersion`) and associated SDK/KDK identity | The hosted build's generated `xnuVersion` is 25.5.0; the public SDK is 26.5 build 25F70 and lacks the version-declaration plist, while the verified KDK is 25F71. The installed declaration is not measured. |
| Xcode, SDK, KDK and native collection-tool version/build | The public SDK and KDK receipts are verified separately; matching native tooling on an installed reference is not measured. |
| Actual installed BootKC/SystemKC identities, declared pairing and dependency report | The installer pair declares matching `_PrelinkKCID`/`_BootKCID` `9f33ce3e-6cb5-8e7c-9133-1e316dc29bc6`. This is not a measurement of an installed pair. See the [offline dependency inventory](tahoe-26.5-kc-dependency-inventory.md). |
| Installed snapshot identity and existing native compatibility/verification report, if available | Neither is established by the installer manifest, standalone KDK or hosted diagnostic image. |

Apple's [pinned XNU version documentation](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/doc/building/xnu_version.md)
explains the normal derivation of the kernel build version from SDK/KDK
`System.kext` metadata. A matching version string is a compatibility
clue, not proof of ABI equivalence, provenance, authorization or provider
registration. The separate offline build-input receipt likewise records
`full_dependency_closure_verified: false`, `runtime_or_abi_verified: false`,
`previous_build_usage_verified: false` and `native_iig_provisional: true`.

Use only an existing, appropriately authorized reference and report
format/version/identity/status metadata. Do not collect proprietary code,
private symbols or security material, change boot or security settings,
or generate or modify collections for this receipt. The separate 25G332
system cannot supply installed 25F71 measurements. If no exact installed
reference exists, this comparison remains blocked; the verified offline
inputs still support public-source compile-only and isolated diagnostic
work, not a claim of compatible executable authorization or macOS
readiness.

Apple's [exact XNU Intel development README](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/README.md#intel-mac-install-and-run)
describes generating the boot and system collections together on the
target device with its native tooling. Its custom-kernel install route
requires changing security policy, so it is not evidence of a supported
unchanged-trust handoff to this Linux-hosted kernel. Without the matching
native environment and an appropriate supported trust context, actual
assembled-KC compatibility, the installed system snapshot, genuine
AMFI/entitlement/Image4 provider registration and a normal executable
authorization remain unresolved. Do not treat compilation, an exact
standalone reference, the stock installer pair or synthetic data as a
replacement for those requirements.

## What the Kernel Debug Kit does not prove

A matching KDK may be useful for symbolication, UUID comparison, studying
native debug structure/ABI information or resolving a concrete development
question. It does not by itself establish an individually verified runtime
SystemKC, sealed root, launchd, dyld shared cache or a complete compatible
SDK. Even a
same-build debug binary must have its relevant architecture/UUID verified;
its symbols are not automatically those of the hosted kernel. The open-source
XNU build and bounded synthetic VFS diagnostics can continue without an
unnecessary speculative KDK download.

Further targeted assessment can use the already verified package identity
and exact digests above. On Linux, prefer bounded read-only archive listing
with existing tools; select only the actually required authorized metadata
or header entries, not an entire KDK installation.
Stream only bounded, actually needed metadata/symbol/header entries when
supported; a compressed DMG or nested payload may require additional scratch
or a different seekable reader. Do not assume the installer-specific
raw-UDIF/HFS reader handles arbitrary KDK image compression. Do not install
or expand the entire KDK on the development host and never treat its debug
files as a replacement for validated system components. If the official
archive plus necessary scratch would exceed the reserved local budget, use
separate authorized storage or defer this optional task. Never use an
archive obtained from a mirror, or a debug kernel, as a shortcut around
native security checks. The matching artifact proves provenance of signed
package declarations, not native AMFI initialization or a successful
executable authorization.

## Remaining space and preservation priorities

The latest metadata check after the KDK download showed 11,476,312,064
bytes free on the Arch workspace filesystem (about 10.69 GiB). Keeping
the required 8 GiB reserve leaves about 2.69 GiB for new content and scratch
combined. The temporary
filesystem is memory-backed and must not be counted as additional durable
staging space; avoid extra memory pressure. Existing build runs additionally
require at least 4 GiB available memory, zero recent full-memory pressure,
one bounded low-priority heavy operation at a time, and no extra swap.

Preserve the exact installer and verified KDK archive, original open-source
checkout/objects, cached
compiler and SDK, recovered original linker and verified compatibility
libraries, pinned native profile archive, and successful kernel/module/test
artifacts. The restored linker prefix itself occupies only about 20.1 MiB;
its previous disappearance interrupted a reproducible build chain, so it is
not a cleanup target. The successful 0042/0043 kernel stages occupy about
51.6/105.5 MiB, and the paired module stages about 6.6/6.7 MiB. Keep these
and their receipts for reproducibility. The retained original toolchain
archive is a recovery asset, not expendable scratch.

If space ever becomes a concrete blocker, the following are project-created,
nonessential **candidates for separate review**, not permission to delete:

| Candidate | Allocated size (approx.) | Constraint |
| --- | ---: | --- |
| Old partial `InstallAssistant.pkg.curl-prefix` | 747 MiB | Full verified package now exists; no downloader was active. Confirm no resume/reference use and preserve the verified full archive. |
| Superseded initial private 0043 preparation | 0.8 MiB | Retain source/plan evidence if needed; not the successful kernel stage. |
| Failed UUID-only private 0043 relink stage | 29.4 MiB | Rejection evidence is documented; preserve any necessary metadata before considering removal. |
| Rejected alternate-link experiment | 12 KiB | No successful baseline or recovered toolchain is removed. |

These candidates together would free less than 0.8 GiB; they do not enable
full installer expansion. Successful same-basename baseline-reproduction
artifacts should remain intact; do not remove them just to gain modest
space. First prefer more storage and tightly scoped read-only inspection.
Any cleanup would require a separately agreed exact file list and provenance
check. No user volume, old project, package cache or unrelated file cleanup
is part of this plan.
