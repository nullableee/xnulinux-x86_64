# Matching Tahoe system access, KDK and storage budget

Status (2026-12-25): metadata assessment only. No package was downloaded,
no file was deleted, no real volume was mounted or changed, and no new
system binaries were acquired for execution.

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

## What the Kernel Debug Kit would and would not provide

Apple's [kernel-debugging documentation](https://developer.apple.com/documentation/apple-silicon/debugging-a-custom-kernel-extension)
describes the KDK as a separate download with debug/custom kernels, symbol
information and debugging instructions. Apple DTS confirms that KDK symbol
files are [specific to the system release](https://developer.apple.com/forums/thread/782023).
The official [Apple Developer downloads](https://developer.apple.com/download/more/)
require sign-in for access. The exact 26.5/25F71 KDK availability and package
size were **not** verified from public official metadata, and no matching
KDK was found in the project build directories. Do not guess its download
size or substitute an adjacent build.

A matching KDK may be useful for symbolication, UUID comparison, studying
native debug structure/ABI information or resolving a concrete development
question. It does not by itself establish the actual installed SystemKC,
sealed root, launchd, dyld shared cache or all missing SDK headers. Even a
same-build debug binary must have its relevant architecture/UUID verified;
its symbols are not automatically those of the hosted kernel. The open-source
XNU build and bounded synthetic VFS diagnostics can continue without an
unnecessary speculative KDK download.

If a concrete blocker requires a KDK, first obtain the exact official package
identity, actual advertised download size and authorized access. Verify the
package provenance/signature and retain its exact digest. On Linux, start
with read-only archive listing using the existing 7-Zip/libarchive tooling;
inspect the DMG and inner package metadata before choosing any extraction.
Stream only bounded, actually needed metadata/symbol/header entries when
supported; a compressed DMG or nested payload may require additional scratch
or a different seekable reader. Do not assume the installer-specific
raw-UDIF/HFS reader handles arbitrary KDK image compression. Do not install
or expand the entire KDK on the development host and never treat its debug
files as a replacement for validated system components. If the official
archive plus necessary scratch would exceed the reserved local budget, use
separate authorized storage or defer this optional task. Never introduce
third-party mirror files or an unverified debug kernel as a trust shortcut.

## Remaining space and preservation priorities

The latest metadata check showed 12,156,502,016 bytes free on the Arch
workspace filesystem (about 11.32 GiB). Keeping the required 8 GiB reserve
leaves about 3.32 GiB for new content and scratch combined. The temporary
filesystem is memory-backed and must not be counted as additional durable
staging space; avoid extra memory pressure. Existing build runs additionally
require at least 4 GiB available memory, zero recent full-memory pressure,
one bounded low-priority heavy operation at a time, and no extra swap.

Preserve the exact installer, original open-source checkout/objects, cached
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
