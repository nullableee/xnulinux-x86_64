# Linux-hosted XNU: storage transport build evidence (2026-12-25)

This record concerns the independently generated, nonbootable 4 MiB GPT/ext2
transport fixture and the native DEVELOPMENT_X86_64 storage witness. It
documents the verified build and a separately gated, isolated native
metadata-read runtime test, not a filesystem mount, macOS root, AMFI
initialization or userland execution. No host kernel modules were installed
or loaded by these steps.

## Restored linker: provenance and reproducibility

The earlier native-link toolchain prefix became unavailable. A remaining
pdcctools linker in a different local toolchain had SHA-256
`2e99ce5a7b51baef7287dacce3a1754bfe87814bdf3f45a53062db76f81a0984`.
It aborted in the C++ `vector<ld::Fixup>::operator[]` assertion on an isolated
predecessor relink; it was rejected. This was not an XNU source regression.

The original linker was recovered from the cached public
[ravynOS Linux x86-64 toolchain 0.2 release](https://github.com/ravynsoft/ravynos/releases/tag/linux_tc_0.2).
The complete cached archive matched the size and published SHA-256 of the
GitHub release asset. Only the required members were streamed; the whole
toolchain was not extracted. The recovered linker matched its independently
recorded historical build-manifest hash **exactly**.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| [ravynOS_Toolchain_Linux_x86.tar.xz](https://github.com/ravynsoft/ravynos/releases/download/linux_tc_0.2/ravynOS_Toolchain_Linux_x86.tar.xz) | 306,465,196 | `beca3a4c290d62c168a5538c0df49b006ac9040dad02f79062cc752981c74289` |
| `Default.xctoolchain/usr/bin/ld64` | 7,116,944 | `de53385e87076bade04ac9ff665865c29d74eec8ef2e039d9013d3c2e9a3799f` |
| `Default.xctoolchain/usr/lib/libtapi.so.17` | 1,100,176 | `045e1b8e59a856fb84016e3e4549334eeefdc2b696a44cc431c607bd2612be30` |

The restored linker reports `PROJECT:pdcctools`, build
`02:10:33 Jun 12 2026`, x86_64/x86_64h/arm64/arm64e support and TAPI 2.0.0.
The GitHub release digest verifies the public artifact; the original linker
pin in historical manifests is the independent identity check.

Two missing host compatibility libraries were recovered from authenticated
distribution packages. These are compatible candidates whose ELF SONAMEs
match the actual linker dependencies; the historical library hashes were
not independently recorded, so the predecessor relink below is the required
functional equivalence gate.

- Arch Linux extra `libxml2-legacy 2.13.9-2` AMD64, package SHA-256
  `aac28a52e81422935e3bfa44044030640c5d525ad8f65a9672a3ab7139974652`.
  Verified the synced repository digest and the detached package signature
  using the existing Arch keyring (Andreas Radke). The real
  `libxml2.so.2.13.9` member has ELF SONAME `libxml2.so.2`, size 1,358,936
  bytes and SHA-256
  `7e05bdfecc5871ebb5628e501e94e7ea51af592dc8f285decb679177c45dda7f`.
- Debian bookworm
  [`libblocksruntime0 0.4.1-1.1` AMD64](https://packages.debian.org/bookworm/libs/libblocksruntime0),
  package SHA-256
  `7a602898f8d2599aa7a6a3021dff8120d06239274b415cd30dd458e1ebb75798`.
  The Debian `InRelease` signature verified with the published, pinned
  bookworm archive, trixie archive and bookworm release key fingerprints
  ([Debian archive key information](https://ftp-master.debian.org/keys.html)).
  The signed amd64 `Packages.xz` index (8,790,396 bytes, SHA-256
  `9e0b5aabb2465b3d2e7a7fe27f9913846277833f7a2826e7767acccff5b588c5`)
  authenticated the exact 6,810-byte package. Its
  `libBlocksRuntime.so.0.0.0` member has ELF SONAME
  `libBlocksRuntime.so.0`, size 10,360 bytes and SHA-256
  `3c0f231cab8e9d3fad958e330c3819de212941c8e513b5710028c3d7edfa534f`.

Arch's authenticated `libdispatch` package was inspected and rejected for
this dependency because its BlocksRuntime SONAME lacks `.0`; no
incompatible symlink or binary modification was used. The four restored
regular files live in a dedicated project-owned toolchain prefix, without
host package installation or system trust changes. The ELF dynamic loader
resolved all dependencies, including the host's existing OpenSSL 3 and
ncurses libraries, and the recovered `ld64 -v` succeeded.

For the existing local wrapper configuration, set
`XNU_LINUX_LD="$RESTORED_TOOLCHAIN/bin/ld64"` and
`XNU_LINUX_LD_LIBRARY_PATH="$RESTORED_TOOLCHAIN/lib"`, with the existing
pinned compiler, SDK and native v10 profile archive unchanged. Do not silently
substitute other linkers or skip the predecessor reproduction.

### Predecessor relink

The exact saved link argv and 1,124-entry filelist were reused, changing
only the private output pathname. The recovered linker and compatibility
libraries reproduced both the unstripped and stripped predecessor bytes:

| Artifact | Bytes | Expected and actual SHA-256 |
| --- | ---: | --- |
| `kernel.development.unstripped.noctf` | 29,346,256 | `99d3fa0d9db0f90029a2f0b1053b49bac45d2aa6faaf7d4cc499d4f0aa76fb12` |
| `xnu-hosted.kernel` | 24,458,992 | `12e2f5746a782f87b0db54d5844914d171d8072588a91d69dcc088b8f4214b3c` |

All 1,130 original link inputs (1,124 list entries, four extra objects
and two linker metadata inputs) were hashed before and after and unchanged.
The private reproduction used approximately 54 MB of output. This proves
exact predecessor-link reproducibility in the recovered environment, rather
than assuming compatibility on the basis of version strings.

## Incremental 0042 build

Only `bsd/dev/memdev.c` changed in the XNU source:
[0042-linux64-x86-native-storage-transport.patch](../patches/0042-linux64-x86-native-storage-transport.patch),
SHA-256 `b4f8720c5ec3977e2598f6e7422731bac86f3afb3c191e5cd2230696a2435d3f`.

The prior native compiler argv was replayed against the prior patched
`memdev.c` with its exact VFS-overlay configuration and private new object
and dependency paths. The old object reproduced byte-for-byte before
applying 0042 with zero patch fuzz in a new private stage. The new compile
changed only the overlay's `memdev.c` source binding, preserving the
original compiler arguments, native MOCKFS configuration and headers.
The compile dependency file matched its predecessor; all 381 effective
compile dependency files were hashed and unchanged.

| Artifact | SHA-256 |
| --- | --- |
| Reproduced predecessor `memdev.o` (40,048 bytes) | `63159771ec76203cf093e31dc8d264c17ac0e8dbcc828fdc0b30c00f72eb1365` |
| Patched source `memdev.c` | `432c8d57524248e0e30939937f3a9fb8feb3dcf6819c1b945c3ed74e057f123d` |
| New native `memdev.o` (62,592 bytes) | `e3bc6dc7d93004dddf8cef7bb3b3dd2cac0396b6e1aebdad31b04813642faf31` |
| New unstripped kernel | `bdd770f4b9fed8d677358ae1618a5fbb8b78bcfc8933ddbc4aae4ac6474695de` |
| New `xnu-hosted.kernel` (24,465,088 bytes) | `3d26ff7e5fe37f4b8fe19c7d7619676c55be712a45ef3b0332f11a666b07c8a4` |

The new link filelist replaced **only record 419 (one-based)**, retaining
all 1,124 entries in order. All 1,130 original link inputs and 381 original
compile dependencies remained unchanged. Existing defined external symbols
were preserved, and all newly referenced undefined providers were already
defined in the exact predecessor kernel. No dummy/as-if provider was used.
The linked output was verified as a thin Mach-O x86-64 executable exporting
`_mdev_storage_probe_complete` (text symbol) and all ten native
`_linux64_smoke_storage_*` witness globals.

For future reproduction, retain the previous native artifact/filelist/argv,
actual staged memdev source/overlay, source and dependency fingerprints,
linker/archive commitments, and new per-stage receipts. A new stage must
first reproduce its predecessor object and use new output names, never
overwrite the old staged objects or images. Run one bounded compile or link
at a time: one CPU core, low priority, at most 1 GiB memory, no additional
swap, with at least 4 GiB available memory and 8 GiB available storage and
zero recent full memory pressure before starting. The successful 0042
incremental stage used approximately 55 MB of private output. No full kernel
rebuild was necessary.

This evidence establishes the actual native build and expected symbol
presence only. Module testing and a separately gated, isolated native
metadata-read witness are distinct acceptance steps; nothing in this build
proves an ext2 or APFS filesystem mount, actual SystemKC/AMFI initialization,
CPL3, or launchd execution.

## Paired Linux modules (verified build)

The two modules were built in a private staged checkout using the prepared
Arch Linux x86_64 `7.3.9-arch1-1` kernel headers, with one Kbuild job at a
time. Original module artifacts remained unchanged; the new pair has the
exact vermagic `7.3.9-arch1-1 SMP preempt mod_unload`:

| New module | Bytes | SHA-256 |
| --- | ---: | --- |
| `fki_x86.ko` | 1,414,040 | `3cc884bdf37cbef1a9f03124db9f40d43d026c640225cb0875cc3a27de597220` |
| `xnu_x86.ko` | 724,424 | `068f2ee276e2bdcfbb7543c90040099414889db8c1c11deb32fc9f8ab5256d94` |

Build wall time was 12.761 s, peak memory 119.7 MiB, swap 0. No module
installation or host kernel load occurred.

## Isolated native storage transport (actual QEMU PASS)

The exact 0042 native kernel `3d26ff7e…c8a4` and the paired modules above
were loaded only inside the isolated Linux QEMU guest. The fixture generated
by [make-storage-transport.py](../tests/make-storage-transport.py) uses
e2fsprogs 1.47.4 and was authenticated against SHA-256
`815bdc7685cd4abf1bf06a702e20cbcaab4c694588b83a5c2ebd0ad53038f2a2`
at 4,194,304 bytes. No external block image attachment or host filesystem
mount was used; QMP `query-block` returned an empty list. The only medium
was the exact synthetic read-only firmware fixture; the serial log recorded
its registration and verified SHA-256.

The hardware breakpoint stopped at native
`_mdev_storage_probe_complete=0xffffff8000c60d90`, in CPU0 CPL0,
raw IF=0 (`RFL=2`), CS=0x8, SS=0x10. Both QMP status samples were
`debug` and not running, and controlled QEMU exit was 0. The direct GDB
witness recorded:

| Native observation | Result |
| --- | --- |
| `storage_verified` | 1 |
| device and md0 | both `0x01000000` |
| size / block size / block count | `0x400000` / `0x200` / `0x2000` |
| writable | 0 |
| checks, including successful native close | `0x7f` |
| exact-end EOF read residual | `0x200` (512 B) |
| live rootvnode / rootvp / initproc | all 0 |

All six 512-byte sectors were compared directly against the original
fixture, from 384 native 64-bit observations (3,072 bytes total):

| LBA | Offset | Metadata position |
| ---: | ---: | --- |
| 0 | `0x0` | protective MBR |
| 1 | `0x200` | primary GPT header |
| 2 | `0x400` | first primary GPT table sector |
| 2050 | `0x100400` | first half of ext2 superblock |
| 2051 | `0x100600` | second half of ext2 superblock |
| 8191 | `0x3ffe00` | backup GPT header |

The serial witness recorded one size call (995), followed by exactly these
six read calls (994) of 512 bytes, without an extra host read for native EOF.
This confirms native read-only md0 geometry, fixed GPT/ext2 metadata bytes,
bounded sector transport, EOF residual and close. It is not a comprehensive
GPT/ext2 parser or filesystem I/O/mount test.

Wall time 74.963 s; peak memory 587.5 MiB; swap 0. Evidence in the local
`linux-native-storage-transport-wmNJxQ8a` directory was checked against:

| Evidence | SHA-256 |
| --- | --- |
| `result.json` | `124b456966fdb7775379c8fdf85d2a7801d66c4a912e2745c99488ef969213e7` |
| `serial.log` | `b83fcf9ba6529c8440c4486fadf39b1551dc3157d03411685789a45c3fa9979c` |
| `gdb-stop.log` | `10ed601bfda58ff88c2e594e843cd4675c0f1da4f50e76ca6a9b21670675b3bb` |

The isolated guest stopped before root mount or any user execution. AMFI
was not observed in this test; it provides no new AMFI verdict. Native
APFS/macOS root access, trusted compatible SystemKC and userland execution
are separate, still unproven stages.

## Legacy 64 KiB native transport regression (actual QEMU PASS)

In a second independent, bounded QEMU run, the same new 0042 kernel and paired
modules passed the older 64 KiB sector fixture (SHA-256
`e4f5871b6366c2e9f39e64e5fa5133f3a6e85a72ab01906de0348039c96174eb`).
The existing direct native/host witness was not weakened: one synchronous
size call (995), then precisely two read calls (994) at offsets `0` and
`0xfe00`, each 512 bytes, proved 1,024 bytes.

The hardware stop was at the entry to `_vfs_mountroot`,
RIP `0xffffff80006225e0`, CPU0 CPL0, CS=0x8, SS=0x10,
`RFL=0x46` (raw IF=0). Direct GDB showed
`_linux64_smoke_ramdisk_verified=1`, `rootdevice=md0`
(`0x0030646d`), `rootdev=0x01000000`, and `rootvnode=0`.
QMP `query-block=[]`; both status samples were stopped `debug`.
The asynchronous sector/root log messages had not drained at the stop,
but the unchanged stricter direct GDB and synchronous host-call evidence
passed. QEMU exited cleanly with status 0.

Wall time 72.769 s, peak memory 571.5 MiB, swap 0. Evidence in the local
`linux-native-64k-regression-lBtJz3S8` directory was checked against:

| Evidence | SHA-256 |
| --- | --- |
| `result.json` | `80748339ec150798ba95c246e44a18c890c03e5063f49a937d253c5b86b63cd2` |
| `serial.log` | `00ab887670c14150f38b4b56e500ecb3084b692caff4a1e4c69f1847c6a86aca` |
| `gdb-stop.log` | `0a7f3c03b2a4dda05f46dfe18f244de4182246358fd960006955be6587250dc2` |

This is a regression proof for the previous read-only sector transport and
root-device selection, not a successful mount. The VM was stopped before
the first mount instruction or user execution. Both new and old witnesses
therefore pass on the same rebuilt artifacts, with no claim of actual
macOS root mounting or launchd execution.
