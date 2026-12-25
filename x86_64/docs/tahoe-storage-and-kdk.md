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

The main BOM also names `System/Library/Kernels/kernel.development`;
its architecture and UUID have not been verified. The inventory establishes
the presence of these file declarations in the matching signed package.
It does not establish that the specific headers have been read,
their transitive dependencies are available, or their ABI matches the
hosted build. No header contents or proprietary binaries are reproduced.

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

The next targeted assessment can use the already verified package identity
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
