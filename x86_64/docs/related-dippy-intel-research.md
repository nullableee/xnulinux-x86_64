# Related Dippy XNULINUX Intel research

Source-only comparison, 2026-12-25. The public [xnulinux-intel repository](https://github.com/Dippy1234/xnulinux-intel)
was reviewed at [83470f2db6f5b3e2282d7690e4ca8bfa5cfe1593](https://github.com/Dippy1234/xnulinux-intel/commit/83470f2db6f5b3e2282d7690e4ca8bfa5cfe1593),
branch `macos27-intel`, committed 2026-12-24 12:14:07 UTC (GitHub API).
Repository identity, selected open source and documentation were inspected.
No external build or runtime was independently reproduced.

## Same source baseline, different runtime and trust scope

The [pinned README](https://github.com/Dippy1234/xnulinux-intel/blob/83470f2db6f5b3e2282d7690e4ca8bfa5cfe1593/README.md)
reports macOS 27.2.1 (26B131) desktop operation on the maintainer's Intel
Core i7-11800H Razer Blade 15 with Linux 7.3. Its XNU source is explicitly
`12377.121.6` (26.5), which is precisely our open-source Tahoe baseline.
This is a hybrid of that Intel-compatible XNU and macOS 26 kexts with 27
userland and a translation layer for ARM-only applications, not a verified
native Intel implementation of a newer macOS 27 XNU. The maintainer states
that Apple software and a protected-program access component are omitted.
The ordinary protection/trust requirements therefore cannot be assumed
satisfied by this public source tree. We did not inspect the omitted
component or any method of circumventing authorization, and cannot use
this repository as a runnable or authorized macOS distribution.

The project shares AFK-surf ancestry, but its Linux/world switch ABI, virtual
memory model and build inputs differ. Its [build documentation](https://github.com/Dippy1234/xnulinux-intel/blob/83470f2db6f5b3e2282d7690e4ca8bfa5cfe1593/x86/xnu-build/README.md)
uses LLVM 21 and a 26.1 SDK-oriented header environment. Our exact Arch
7.3.9-arch1-1 hosted module pair, Clang 24 cross build, SDK fallback and
separately verified LLVM profile runtime are not interchangeable with
those artifacts. No code, kernel images, SDK, kext or desktop asset was
imported. Compare implementation contracts and independent tests instead.

## Three useful non-security engineering ideas

1. **World-switch and CPU ownership regressions.** The GPL-2.0-only
   stand-in kernel files [fxk.h](https://github.com/Dippy1234/xnulinux-intel/blob/83470f2db6f5b3e2282d7690e4ca8bfa5cfe1593/x86/fxk/fxk.h),
   [fxk_world.S](https://github.com/Dippy1234/xnulinux-intel/blob/83470f2db6f5b3e2282d7690e4ca8bfa5cfe1593/x86/fxk/fxk_world.S)
   and [fxk_main.c](https://github.com/Dippy1234/xnulinux-intel/blob/83470f2db6f5b3e2282d7690e4ca8bfa5cfe1593/x86/fxk/fxk_main.c)
   exercise repeated context round trips with per-CPU completion/error counts,
   state preservation, fault routing and host interrupt ownership. Their
   [test overview](https://github.com/Dippy1234/xnulinux-intel/blob/83470f2db6f5b3e2282d7690e4ca8bfa5cfe1593/x86/README.md)
   reports a small stand-in separate from XNU. Extend our existing descriptor,
   XSAVE, world-stack and register tests with independent before/after state
   comparisons, bounded repeated entry/return, real isolated timer/IRQ tests,
   and explicit quiescent cleanup. Do not copy their broader shared Linux
   high-half mapping, descriptor or interrupt assumptions into our explicitly
   bounded bridge/owned-root design; multiple CPUs and asynchronous host IRQs
   remain separate qualification milestones.
2. **Timer delivery without duplicate or lost events.** APSL-2.0 patch
   references [0019 hosted idle](https://github.com/Dippy1234/xnulinux-intel/blob/83470f2db6f5b3e2282d7690e4ca8bfa5cfe1593/x86/xnu-build/patches/0019-xnulinux-x86-hosted-idle.patch)
   and [0020 timer at interrupt enable](https://github.com/Dippy1234/xnulinux-intel/blob/83470f2db6f5b3e2282d7690e4ca8bfa5cfe1593/x86/xnu-build/patches/0020-xnulinux-x86-hosted-timer-at-interrupt-enable.patch)
   separate waiting on a host deadline from guest-side accounting of a due
   event, disarming a deadline to avoid delivering it twice. Our existing
   cooperative model already handles deadline waits and pending interrupts
   (see [boot debug](boot-debug.md)). Independently test no duplicate delivery,
   no missed deadline following an interrupt-disabled interval, and actual
   resumed thread context. Do not treat cooperative delivery as proof of
   preemption or transplant unqualified hardware interrupt handling.
3. **Nonblocking transport ownership.** APSL-2.0 patch references
   [0026 disk requests without stopping a CPU](https://github.com/Dippy1234/xnulinux-intel/blob/83470f2db6f5b3e2282d7690e4ca8bfa5cfe1593/x86/xnu-build/patches/0026-xnulinux-x86-disk-requests-without-stopping-the-cpu.patch)
   and [0031 concurrent disk requests](https://github.com/Dippy1234/xnulinux-intel/blob/83470f2db6f5b3e2282d7690e4ca8bfa5cfe1593/x86/xnu-build/patches/0031-xnulinux-x86-disk-requests-at-the-same-time.patch)
   describe asynchronous completion and per-request slots (up to eight at
   host interface version 13), instead of holding a CPU through I/O.
   Future original synthetic read-only tests can qualify bounded slots,
   request identity, completion and cancellation, while proving an interrupt
   or scheduling event still progresses. This does not justify importing
   their writable/shared-bounce interface. Our exact immutable 994/995
   diagnostic transport and 512-byte bounds remain unchanged; real disk and
   production concurrency require their own authorization and ownership review.

## Future graphics research

The public [Metal component README](https://github.com/Dippy1234/xnulinux-intel/blob/83470f2db6f5b3e2282d7690e4ca8bfa5cfe1593/gpu/xnu-cpu-metal/README.md)
identifies a Metal-to-Vulkan implementation using metal2vulkan for translation
and SPIR-V, with Mesa lavapipe for a CPU backend and a Venus/DRM remote path
for Linux GPUs. This is a useful architectural reference for our long-term
Metal-to-Vulkan plan, separate from the present root-storage milestone.
The reported GPU, WindowServer and Metal 4 capabilities are the maintainer's
results on particular devices; ray-tracing and Apple's ML encoders remain
unsupported on the Intel device described. The integrated proprietary plugin
path also has protection-policy requirements that our project will not relax.
Use independent, owned compute/render/transfer and synchronization fixtures
under ordinary Linux graphics permissions first; neither a synthetic graphics
test nor a successful renderer proves a macOS desktop or driver qualification.

The review confirmed these public file-level SPDX/license headings and roles
at the pinned revision (not license clearance for a new integration):

| Open reference | Declared license and scope |
| --- | --- |
| [xnudrmd.c](https://github.com/Dippy1234/xnulinux-intel/blob/83470f2db6f5b3e2282d7690e4ca8bfa5cfe1593/gpu/xnu-drm/xnudrmd.c), [xnudrmd_virgl.c](https://github.com/Dippy1234/xnulinux-intel/blob/83470f2db6f5b3e2282d7690e4ca8bfa5cfe1593/gpu/xnu-drm/xnudrmd_virgl.c) | GPL-2.0-only; Linux userspace DRM render-node access and virglrenderer/Venus bridge to host Vulkan. |
| [xnudrm_proto.h](https://github.com/Dippy1234/xnulinux-intel/blob/83470f2db6f5b3e2282d7690e4ca8bfa5cfe1593/gpu/xnu-drm/xnudrm_proto.h), [Darwin shim](https://github.com/Dippy1234/xnulinux-intel/blob/83470f2db6f5b3e2282d7690e4ca8bfa5cfe1593/gpu/xnu-drm/darwin/xnudrm.c) | MIT; little-endian wire protocol and Mesa Venus transport adaptation. |
| [XnuDrm.cpp](https://github.com/Dippy1234/xnulinux-intel/blob/83470f2db6f5b3e2282d7690e4ca8bfa5cfe1593/x86/kexts/XnuDrm/XnuDrm.cpp) | APSL-2.0; IOKit transport. Requires ordinary legitimate driver loading; no loading proposed. |
| [xnu-m2v C ABI](https://github.com/Dippy1234/xnulinux-intel/blob/83470f2db6f5b3e2282d7690e4ca8bfa5cfe1593/gpu/xnu-cpu-metal/src/xnu-m2v-bridge/include/xnu_m2v.h), [Rust manifest](https://github.com/Dippy1234/xnulinux-intel/blob/83470f2db6f5b3e2282d7690e4ca8bfa5cfe1593/gpu/xnu-cpu-metal/src/xnu-m2v-bridge/Cargo.toml) | GPL-2.0-or-later; Rust/C interface to metal2vulkan. |
| [Venus compute test](https://github.com/Dippy1234/xnulinux-intel/blob/83470f2db6f5b3e2282d7690e4ca8bfa5cfe1593/gpu/venus/test/compute.c) | GPL-2.0-only; standard Vulkan buffer dispatch, barrier, fence and independently compared readback. |

Upstream credits identify metal2vulkan (GPL-2.0-or-later / LGPL-3.0-or-later),
Mesa and virglrenderer (MIT), Vulkan-Loader (Apache-2.0), and a
UniXNU/AdrenoMetal-origin shim (BSD-2-Clause-Patent). Verify the individual
upstream revision/license before any reuse. These sources suggest testable
Linux-native graphics transport contracts; no full Metal conformance,
WindowServer startup or device integration is established for our project.

The [license map](https://github.com/Dippy1234/xnulinux-intel/blob/83470f2db6f5b3e2282d7690e4ca8bfa5cfe1593/LICENSE)
and [credits](https://github.com/Dippy1234/xnulinux-intel/blob/83470f2db6f5b3e2282d7690e4ca8bfa5cfe1593/CREDITS.md)
separate GPL Linux-side, APSL XNU-side and upstream components. License
headings and public access do not constitute a complete provenance review
or grant permission for new Apple software distribution. Any proposed
reuse must be reviewed per file against its original provenance and tested
against the exact Tahoe/Arch interfaces. Retain the original attribution
and applicable notices; no third-party source, data or binaries were copied.
