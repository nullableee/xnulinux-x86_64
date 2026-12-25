# Native FAT16 diagnostic: incremental build evidence (2026-12-25)

This is build-only evidence for the dedicated XNU DEVELOPMENT hosted
`xnufatdiag` filesystem. It is an original, source-built diagnostic driver,
not Apple's `msdosfs.kext`, APFS, or a macOS root filesystem. The only
intended medium is the exact [generated FAT16 fixture](fat-transport-fixture.md)
with one 49-byte inert text file. Independent native QEMU mount and VFS
read evidence is a separate acceptance step. No kernel module was installed
or loaded on the host, no real device was mounted, and no user code ran.

## Exact source and configuration

[0043-linux64-x86-xnufatdiag.patch](../patches/0043-linux64-x86-xnufatdiag.patch)
SHA-256:
`471ea6e83d9e854094ce950c58aafc01592fb3a88cd31c5ad549477f3a198950`.
Private `git apply --check` and application used the actual 0042 staged
predecessor source and the seven agreed paths only. The new filesystem
translation unit includes the same canonical parser tested by the host
suite; the patch's added parser files matched these exact bytes:

| Canonical file | SHA-256 |
| --- | --- |
| `fat16-readonly-parser.c` | `b884e22202a40bd9fc173d006cdfe706463e7f94d95c97fb9a8f3e137d3e9734` |
| `fat16-readonly-parser.h` | `10c19cfaa81544a758960c685af724b6439cea10b69901e4c20b337462c2b9a4` |

The full build configuration adds `XNUFATDIAG` to `config/MASTER` and the
optional `bsd/miscfs/xnufatdiag/xnufatdiag.c` object to `bsd/conf/files`.
`XNU_LINUX_FAT_DIAG=1` in
[build-xnu-on-linux.sh](../scripts/build-xnu-on-linux.sh) selects the separate
DEVELOPMENT diagnostic artifact `xnulinux-hosted-fatdiag.kernel` through a
private `FILESYS_DEV` specification. Default zero excludes the diagnostic;
normal artifact validation rejects its diagnostic symbols. The incremental
experiment below used the existing verified DEVELOPMENT object tree with
`-DXNUFATDIAG=1` only on the two changed and one newly added C translation
units, preserving the existing MOCKFS overlay. The full fresh configure/build
path was not repeated for this receipt.

## Exact predecessor control

The existing [0042 storage build and restored linker](storage-transport-build.md)
were the predecessor. Replay used the pinned original Clang 24 target driver,
SDK, native v10 profile archive and recovered `ld64` with its verified
compatibility libraries. No original source, object or tool was overwritten.

Both old C objects were recompiled with their original argv, cwd, VFS
source bindings and no diagnostic macro, using only new output/dependency
paths. Their exact object and dependency-file SHA-256 matched:

| Original replay | Bytes | SHA-256 |
| --- | ---: | --- |
| `vfs_conf.o` | 54,216 | `e2a7c230d78ca3ec4c0bb21d1ff11d02b79fea03992e37795f2f029c920bba87` |
| `bsd_init.o` | 193,256 | `c0a2e341abed2668f2808dde93794283e43b888cb0f88493aabb4660f52057a6` |
| `vfs_conf.d` | | `26e7d82f4efd50af8ab33d27bb7eb0f8c0abbb2d34cfe88af86a831bb9880580` |
| `bsd_init.d` | | `8e1aa8b7a3c1837c3e878a53015a744470c8529887305041b8d3f0d43a4a0e58` |

A first private predecessor relink used a different unstripped output leaf
name and correctly failed the exact SHA gate, despite having the same size
and identical non-UUID bytes. Its sole Mach-O `LC_UUID` differed at offset
5,320 (16 bytes); no diagnostic translation unit was compiled. No UUID was
masked, patched or normalized for acceptance. Repeating the unmodified link
with the original output leaf name `kernel.development.unstripped.noctf` in
a **new private directory**, then the original DEVELOPMENT strip command
(`-S`) to `xnu-hosted.kernel`, reproduced the whole predecessor bytes exactly:

| Predecessor artifact | Bytes | Expected and observed SHA-256 |
| --- | ---: | --- |
| Unstripped | 29,353,320 | `bdd770f4b9fed8d677358ae1618a5fbb8b78bcfc8933ddbc4aae4ac6474695de` |
| Stripped | 24,465,088 | `3d26ff7e5fe37f4b8fe19c7d7619676c55be712a45ef3b0332f11a666b07c8a4` |

Only after the exact whole-file baseline gate passed did the diagnostic
compile and link proceed.

## Native 0043 build

The existing `vfs_conf.c` and `bsd_init.c` were patched through a private
VFS overlay. The new `xnufatdiag.c` uses the ordinary BSD C compiler flags
and the exact canonical parser source in its own object. The three changed
or added objects were compiled serially:

| Native object | Bytes | SHA-256 |
| --- | ---: | --- |
| `vfs_conf.o` | 54,448 | `b2358c08d45545790389192403519259a3bb674bd4d081a53b135fb890efcf6c` |
| `bsd_init.o` | 193,912 | `b4a7c6da3564f2faf9e7016f2342b46ea6de929b7c59160e18887480a79bfbbc` |
| `xnufatdiag.o` | 112,680 | `be7f8c24336939ebceb6c7fd2a7d6766b3e3b37b8a2023aca93b259f3651d4b9` |

The link filelist changed from 1,124 to 1,125 records: only original records
435 (`vfs_conf.o`) and 668 (`bsd_init.o`) were replaced and one object was
inserted after original record 464 (`mockfs_vnops.o`), matching the config
file's order. All 1,130 original link inputs remained unchanged. The complete
1,831-path original/tool/source/dependency manifest (including 675 effective
predecessor compile dependencies), all frozen new staged sources, and 673
new effective compile dependency paths matched their recorded hashes.
No new undefined external provider was missing and no predecessor-defined
external symbol disappeared. The exact linked thin Mach-O x86-64 executable
and unstripped artifact are:

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Diagnostic kernel | 24,468,424 | `774406261f926b6076b2fb12043ea55a7577da74f61166886ff6afa23f7a2f22` |
| Unstripped kernel | | `ce2e03935326aabd8bc65f68c710ce13d87cf12389f58e055113551f760cbab6` |
| Diagnostic link filelist | | `ada6402ea6f98765b1083ec0bec89c74115c1ed3a9035b9e67cf51a09e274efc` |
| Private receipt (`receipt.json`) | | `1320444c11bd07a323c0a4378e2023bb4ee8f06574b4e5029012e66717e5b7d2` |
| Private plan (`plan.json`) | | `366eded662cf07a53f884d369e3eae391e489b2edfc62ba737fe40fd1ca57244` |

The private incremental build directory has the leaf name
`retry-fatdiag-0043.ti11u01x`. Its local stripped output leaf is
`xnu-hosted.kernel`; it is the dedicated diagnostic artifact identified by
the exact hash above, **not** an ordinary kernel release. Runtime packaging
must retain that distinction, authenticate its bytes, and reject ordinary
images or other media. Independent symbol inspection found
`_xnufatdiag_mountroot` at `0xffffff800066e6f0`,
`_xnufatdiag_probe_root` at `0xffffff800066ef30`,
`_xnufatdiag_probe_complete` at `0xffffff8000c604f0`, native VFS/vnode
operation descriptors, and `_linux64_smoke_fat_diag_*` witness globals
beginning at `0xffffff8001081a48`. Symbols establish native build presence,
not execution or successful filesystem registration/mount.

One bounded serial build job was used, with low-priority I/O, one CPU core,
1 GiB memory maximum, no additional swap, at least 4 GiB available memory,
at least 8 GiB free disk remaining, and zero recent full-memory pressure
before each compiler/linker invocation. The private completed stage used
112,563,452 bytes, including both exact predecessor artifacts and both new
kernel artifacts. Existing build stages and module artifacts were preserved.
No full rebuild, host module installation, device operation or VM run was
part of this kernel receipt.


## Paired Linux modules (verified private build)

The corresponding FKI and XNU Linux modules were built in a separate private
staged checkout with the matching Arch `7.3.9-arch1-1` headers. Both report
exact vermagic `7.3.9-arch1-1 SMP preempt mod_unload`:

| New module | Bytes | SHA-256 |
| --- | ---: | --- |
| `fki_x86.ko` | 1,419,696 | `54b0c2bc95facfd551415d4ab2f45ce87d3e754a7fb0d7b5bccaa453d17eb32d` |
| `xnu_x86.ko` | 742,960 | `ec38546f28741f4078db2b46d18b9832425aeb8b84372a7fa3f43c4c2c5c2de9` |

Wall time 5.702 s, peak memory 126.3 MiB, swap 0. The private stage leaf is
`xnulinux-fat-diag-modules.sJ3Baz1C`. All 42 current source inputs and exact
header inputs rechecked unchanged, as did both original checkout and both
prior 0042 module artifacts. Undefined-name checks found no missing provider
against the exact target/FKI exports; existing objtool warnings remain and
were not waived. No module was installed or loaded on the host. This
establishes matching module build evidence only. Actual isolated native VFS
mount, lookup/read and terminal-stop proof remains pending.
