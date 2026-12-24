# xnulinux

**XNU hosted by Linux — experimental kernel research project.**

This repository is a fork of [AFK-surf/xnulinux](https://github.com/AFK-surf/xnulinux). The upstream project hosts Apple's XNU kernel as a loadable module inside arm64 Linux. This fork keeps that ARM64 codebase as its baseline and adds a separate, experimental **x86_64 port** under `x86_64/`.

> **Experimental; run only inside an isolated test VM.** The x86_64 kernel now builds on Linux itself. Real QEMU tests reached VM bootstrap, the first kernel thread and `thread_daemon_init` after `sched_startup`. The latest measured blocker is a normal commpage write-protection fault that needs guest VM fault handling and correct CPU-state restoration. BSD initialization, `launchd`, the graphical desktop and safe direct execution on physical hardware have **not** been demonstrated. [Current boot evidence](x86_64/docs/boot-debug.md).

## What this project is

The original ARM64 implementation builds XNU from Apple's published sources and runs it as a Linux kernel module (`xnu.ko`). A companion module (`fki.ko`, the Foreign Kernel Interface) provides access to Linux-managed resources such as CPUs, memory, timers, files and networking. The design runs XNU directly on Linux CPUs; it is not a conventional virtual machine.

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
| Execution model | Linux/XNU ring-0 world switch; no hypervisor |

macOS 27 is Apple-silicon-only, so the x86_64 path targets macOS 26 rather than the ARM64 path's macOS 27 environment.

### Implemented so far

- Separate x86_64 ABI headers and FKI-X86 host interface with bounded trace records.
- Linux/XNU world-switch implementation with private guest-stack round-trip regression tests, scalar panic reporting and cooperative BSP timer/idle/yield paths.
- Owned guest RAM arena, bounded bootstrap page tables and verified host-map transitions; native commpage write-protection faults and descriptor/XSAVE transitions verified on the cooperative bootstrap path.
- XNU x86_64 patch series through `0035` with Linux-native compiler, MIG, IIG and verified profile runtime.
- Mach-O/kernel-collection loader and synthesized x86 boot-arguments code.
- Conservative loader: checks the hosted ABI entry and writable data slots without rewriting kernel instructions. Earlier binary probe traces are documented in the [historical boot notes](x86_64/docs/boot-debug.md).
- [Verified Actions build](https://github.com/nullableee/xnulinux-x86_64/actions/runs/51558739923) of the x86_64 DEVELOPMENT Mach-O on an Apple Silicon runner, followed by a native Linux build/link and repeated actual QEMU hardware-breakpoint milestones. See [Linux-hosted build notes](x86_64/docs/linux-host-build.md).

These are implementation and build milestones, **not proof of a successful end-to-end boot**. A successful kernel build or module build does not establish that XNU can safely take over the CPU, reach user space, or run a complete macOS installation.

### Current blockers / not yet demonstrated

- BSD initialization beyond entry: the bounded shared RNG/UTC mailbox now passes four isolated QEMU fixtures; actual XNU reaches `_bsd_init` and `_vfsinit` in QEMU. The hosted AES-CBC/ECB fallback uses actual Linux AES; TCP setup and later networking initialization advance. The Skywalk not-present fault is resolved through native VM for an existing wired IOKit page; actual XNU reaches `_nexus_init` and `_IOFindBSDRoot` (root-device discovery) in QEMU. General per-task and asynchronous descriptor/FPU ownership remains open.
- A complete x86_64 XNU boot through to a working macOS 26 userland.
- Reliable asynchronous interrupt/timer delivery, full ring-3 execution, per-task page-table ownership and safe host-device paths; disk/ramdisk calls are declared in the ABI but not yet implemented. A cooperative single-BSP timer is not an asynchronous interrupt implementation.
- A matching macOS 26 Intel system disk, its boot assets and APFS access.
- End-to-end validation of the loader, kernel collection and runtime on real supported hardware.

Graphics (framebuffer/i915 first, then Vulkan/Metal) is a later-stage task, not part of the current baseline.

For the detailed engineering checklist and known gaps, see:
- [x86_64 implementation notes](x86_64/README.md)
- [x86_64 porting audit and stage status](x86_64/docs/audit.md)
- [x86_64 build prerequisites](x86_64/docs/build-prereqs.md)
- [x86_64 early-boot debug notes](x86_64/docs/boot-debug.md)
- [Reproducible x86_64 baseline and next gate (2026-12-24)](x86_64/docs/resume-2026-12-24.md)

## Build status

The repository currently has two distinct build tracks:

| Track | What is checked | What that does not prove |
|---|---|---|
| `build-hosted-xnu-x86_64` | Applies the x86_64 patch series and builds the hosted x86_64 DEVELOPMENT kernel on macOS | Successful runtime boot or usable macOS userland |
| `modules` | Builds/checks the Linux kernel modules in CI | Correctness of the full XNU world switch at runtime |

See [GitHub Actions](https://github.com/nullableee/xnulinux-x86_64/actions) for the latest run status and artifacts. Artifacts are temporary CI outputs, not a ready-to-install release.

## Upstream relationship

Upstream: [AFK-surf/xnulinux](https://github.com/AFK-surf/xnulinux)

The fork's `main` has diverged from upstream `main`; it contains fork-specific commits and is also missing upstream commits. The fork-specific additions are concentrated in `x86_64/` and the `build-hosted-xnu-x86_64` workflow.

The exact ahead/behind counts change as either branch moves, so use the live [branch comparison](https://github.com/nullableee/xnulinux-x86_64/compare/AFK-surf:main...main) for current numbers before rebasing or merging. This is not a clean, continuously synchronized mirror. In particular, do not assume upstream ARM64 changes are automatically present in this fork.

## Requirements and legal notes

The x86_64 path requires an x86_64 Linux host with kernel headers matching the running kernel, plus the toolchain and macOS 26 SDK described in [build prerequisites](x86_64/docs/build-prereqs.md). A matching macOS 26 Intel installation is also needed for userland/runtime work.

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

**Status summary:** ARM64 is the inherited upstream implementation; x86_64 is the active experimental fork-specific WIP. The Linux-built kernel has executed `kernel_bootstrap_thread` and returned from `sched_startup` in QEMU; has recovered from native commpage write-protection faults and reached the actual `_bsd_init` entry after the RNG transport fix. It has also entered `_vfsinit`, initialized the MAC framework and basic IOKit, and scheduled the native DLIL network threads. The genuine Linux AES bridge passes known-answer tests and real TCP key setup. Native XNU reaches `_nexus_init` after resolving the Skywalk wired alias fault, and commpage aliases are prepared before publication. Native BSD registers and selects a synthetic read-only md0; real strategy reads verify first and last sectors. Hardware breakpoint at `_vfs_mountroot` with direct verified-sector witness and native md0 root selection is confirmed; A separate diskless run survived two native missing-root intervals with advancing scheduler, timer and idle counters. Root mounting itself and user space are not yet demonstrated. This is not a complete Intel macOS boot.
