# xnulinux-x86_64

**Experimental x86_64 XNU host port for Arch Linux.**

This fork of [AFK-surf/xnulinux](https://github.com/AFK-surf/xnulinux) adds a separate x86_64 implementation in `x86_64/`. The goal is to host the Intel XNU kernel and ultimately macOS 26 userspace on a minimal x86_64 Arch Linux host. The original ARM64 implementation is inherited from upstream; the x86_64 port is the active fork-specific work.

> **Experimental; run only inside an isolated test VM.** The x86_64 XNU kernel builds and links on Linux against the official macOS 26.5 SDK, verified KDK headers and source-built runtime dependencies. Native QEMU tests boot through kernel/BSD initialization, mount an original read-only FAT16 diagnostic root and read a data-only Mach-O object through XNU's real VFS. The latest run also observes native Firehose initialization. Execute access on the diagnostic mount is denied. Genuine AMFI registration, Ring 3, `launchd` and a complete macOS boot have **not** been demonstrated. [Native test evidence](x86_64/docs/native-machodiag-evidence.md).

## What this project is

The original ARM64 implementation builds XNU from Apple's published sources and runs it through a Linux kernel module (`xnu.ko`). A companion module (`fki.ko`, the Foreign Kernel Interface) provides access to Linux-managed resources such as CPUs, memory, timers, files and networking. The intended architecture hosts XNU on Linux CPUs rather than in a conventional guest-OS VM. The x86_64 port is currently validated inside isolated QEMU Linux VMs, not on physical hardware.

The upstream ARM64 demonstration targets an Apple Silicon Mac running an arm64 Linux VM and has also been demonstrated on NVIDIA DGX Spark. See the [upstream README](https://github.com/AFK-surf/xnulinux) for the original project's ARM64 screenshots, architecture and demonstrated configurations.

## This fork: x86_64 work in progress

The main fork-specific change is an independent x86_64 implementation in `x86_64/`. It is deliberately kept separate from the ARM64 implementation: it does not get included by the existing top-level `xnu-ko/`, `fki-ko/` or `xnu-patches/` build.

### Target

| Component | Current target |
|---|---|
| Host | x86_64 Arch Linux without a desktop environment, native kernel modules |
| XNU source | `xnu-12377.121.6` |
| XNU version | macOS 26.5 / Darwin 25.5 (Tahoe) |
| Guest userspace | macOS 26 Intel / x86_64 |
| Execution model | Linux/XNU ring-0 world switch; isolated QEMU validation for now |

### Implemented so far

- Separate x86_64 ABI headers and FKI-X86 host interface with bounded trace records.
- Linux/XNU world-switch implementation with private guest-stack round-trip regression tests, scalar panic reporting and cooperative BSP timer/idle/yield paths.
- Owned guest RAM arena, bounded bootstrap page tables and verified host-map transitions; native commpage fault handling and descriptor/XSAVE transitions on the cooperative bootstrap path.
- Read-only diagnostic disk/ramdisk transport and native VFS mount, vnode lookup/read, EOF, missing-file and close checks on FAT16. The latest native Mach-O data test read all 1,208 original bytes with a matching SHA-256 and denied execute access (`EACCES`) on the NOEXEC mount.
- Earlier native XNU BSD AST reached `bsdinit_task` for PID 1 at CPL0 on a separate MOCKFS fixture. A later attempt to reach `load_init_program` stopped at an entitlement query with AMFI unregistered; the latest FAT/Mach-O diagnostics deliberately stop before PID 1.
- Isolated synthetic CPL0 round trips verify syscall and SYSENTER MSR preservation through the Linux/XNU world switch. Native user-mode syscall entry, dispatch and return are not yet tested.
- XNU x86_64 patch series through `0044`, Linux-native toolchain, verified compiler/profile runtimes, official SDK 26.5 (25F70), exact KDK 25F71 headers and source-built libfirehose. A clean DEVELOPMENT kernel linked with no undefined symbols and passed the native data-only test; its serial log records Firehose initialization with 16 chunks and 8 IO pages.
- Bounded Mach-O and kernel-collection metadata parsing and hosted ABI validation. Intel 25F71 BootKC and SystemKC have matching declared collection identities; this is metadata evidence, not proof of native trusted loading or compatible private ABI.

These are implementation and build milestones, **not proof of a successful end-to-end boot**. A successful kernel build or module build does not establish that XNU can safely take over the CPU, reach user space, or run a complete macOS installation.

### Current blockers / not yet demonstrated

- Genuine compatible native boot context, trusted kernel-collection initialization and actual AMFI/CoreEntitlements/Image4 provider registration. The hosted test logs still report a missing booter memory-map and missing AMFI/Image4 interfaces. The exact KDK headers remove a compile-time input gap, but compilation and linking do not establish native provider runtime compatibility or authorization.
- A matching installed 25F71 system root/snapshot with its authenticated boot assets, APFS, dyld and the rest of macOS userspace. The installer and paired collection metadata are not a mounted system disk or trusted runtime.
- Real hardware Ring 3 transition and native syscall entry/return after the normal authorization gate; `launchd` and a usable graphical desktop. The existing diagnostic Mach-O file is data only and cannot be executed.
- Reliable asynchronous interrupt/timer delivery, general per-task page-table and CPU-state ownership, safe host-device paths and end-to-end validation outside the isolated QEMU configuration. A cooperative single-BSP timer is not an asynchronous interrupt implementation.

Graphics (framebuffer/i915 first, then Vulkan/Metal) is a later-stage task, not part of the current baseline.

For the detailed engineering checklist and known gaps, see:
- [Native FAT/Mach-O read-only diagnostics and latest SDK 26.5 run](x86_64/docs/native-machodiag-evidence.md)
- [Official SDK, KDK and clean Linux-hosted builds](x86_64/docs/tahoe-storage-and-kdk.md)
- [Native AMFI bootstrap requirements and remaining blockers](x86_64/docs/tahoe-25f71-amfi-bootstrap.md)
- [Ring 3 and syscall evidence](x86_64/docs/ring3-evidence.md)
- [Storage transport tests](x86_64/docs/storage-transport-build.md)
- [x86_64 implementation notes](x86_64/README.md)
- [x86_64 build prerequisites](x86_64/docs/build-prereqs.md)
- [Historical x86_64 boot milestones](x86_64/docs/boot-debug.md)

## Build status

The x86_64 build and validation tracks include:

| Track | What is checked | What that does not prove |
|---|---|---|
| Native Linux build | Full DEVELOPMENT Mach-O compile/link using the official SDK 26.5, verified KDK headers and source-built runtime inputs | Genuine compatible native security providers or usable macOS userland |
| `build-hosted-xnu-x86_64` | Applies the x86_64 patch series and builds the hosted x86_64 DEVELOPMENT kernel on macOS | Successful runtime boot or usable macOS userland |
| `modules` | Builds/checks the Linux kernel modules in CI | Correctness of the full XNU world switch at runtime |
| Isolated QEMU diagnostics | Native read-only FAT16/Mach-O VFS, bounded CPU/world-switch and kernel-only tests | Physical-hardware safety, full asynchronous execution or a macOS boot |

See [GitHub Actions](https://github.com/nullableee/xnulinux-x86_64/actions) for the latest run status and artifacts. Artifacts are temporary CI outputs, not a ready-to-install release.

## Upstream relationship

Upstream: [AFK-surf/xnulinux](https://github.com/AFK-surf/xnulinux)

The fork's `main` has diverged from upstream `main`; it contains fork-specific commits and is also missing upstream commits. The fork-specific additions are concentrated in `x86_64/` and the `build-hosted-xnu-x86_64` workflow.

The exact ahead/behind counts change as either branch moves, so use the live [branch comparison](https://github.com/nullableee/xnulinux-x86_64/compare/AFK-surf:main...main) for current numbers before rebasing or merging. This is not a clean, continuously synchronized mirror. In particular, do not assume upstream ARM64 changes are automatically present in this fork.

## Requirements and legal notes

The x86_64 path requires kernel headers matching the Linux test kernel, the toolchain, macOS 26 SDK, verified KDK header inputs and source-built runtime dependencies. See [build prerequisites](x86_64/docs/build-prereqs.md) and [the verified SDK/KDK build record](x86_64/docs/tahoe-storage-and-kdk.md). A compatible authorized macOS 26 Intel installation and its normal trust context are separate prerequisites for userland/runtime work.

No Apple operating-system binaries or macOS system disk are distributed in this repository. Use only software and system images you are entitled to use. XNU and related components remain subject to their respective upstream licenses; see [LICENSES/](LICENSES/) and the license notes in the relevant source directories.

This project is not affiliated with or endorsed by Apple. macOS, XNU and Metal are trademarks of Apple Inc.

## Repository map

| Path | Purpose |
|---|---|
| `x86_64/` | Experimental x86_64 port, host modules, XNU patches, scripts and audit notes |
| `fki-ko/`, `xnu-ko/`, `xnu-patches/` | Original ARM64 hosting implementation |
| `kexts/` | Hosted-system kernel extensions |
| `gpu/` | GPU/DRM bridge and Metal/Vulkan work |
| `scripts/`, `tools/` | Build, boot, disk and debugging tools |
| `docs/` | Original ARM64 design and production-gap notes |
| `LICENSES/` | License texts |

---

**Status summary (25 December 2026):** clean x86_64 Linux compile/link with SDK 26.5 and native read-only FAT16/Mach-O data regression: PASS. Native AMFI registration, trusted exec, CPL3, `launchd` and a complete Intel macOS boot: not yet demonstrated.
