# Native trust prerequisites: Tahoe 26.5, x86_64

Read-only audit, 25 December 2026. This is a description of the current
evidence and requirements, not a way to initialize or replace a missing
security provider. No proprietary executable was inspected or run for this
audit, and no security-policy code was changed.

## Verified boundary

- The hosted DEVELOPMENT XNU `12377.121.6` build 0041 (SHA-256
  `12e2f5746a782f87b0db54d5844914d171d8072588a91d69dcc088b8f4214b3c`)
  reached native `bsdinit_task` entry for PID 1 with the synthetic
  read-only MOCKFS fixture. A later attempt to reach `load_init_program`
  aborted in a native entitlement query with AMFI unregistered. No
  successful native executable authorization, CPL3 execution, or launchd
  was established. See [boot-debug.md](boot-debug.md).
- Build 0042 subsequently passed the isolated nonbootable GPT/ext2
  transport fixture and the original 64-KiB sector regression. Both
  stopped before root mount or user execution. Neither supplies new
  evidence about AMFI or code-signing policy. See
  [storage-transport-build.md](storage-transport-build.md).
- Tahoe 26.5 (25F71) installer provenance was verified offline at the
  XAR layer, and both Intel BootKC and SystemKC were inventoried. The
  SystemKC `_BootKCID` matches the BootKC `_PrelinkKCID`. Stock BootKC has
  an embedded RELEASE XNU from the same base source version and contains
  AppleMobileFileIntegrity, AppleImage4 and APFS. Package integrity and
  bundle presence are not a native authorization decision, proof of
  component compatibility, or proof of the complete boot trust chain.
  The matching collection metadata is established; neither collection
  has been independently verified as a signed, compatible runtime
  artifact for this hosted kernel. An actual installed system root and
  userland have not been established. See
  [tahoe-26.5-offline-inventory.md](tahoe-26.5-offline-inventory.md).

## Native requirements still unproven

1. **Authentic supported boot environment.** Apple's published Intel boot
   architecture distinguishes T2-backed signed boot from non-T2
   integrity mechanisms. It does not establish that a custom Linux-hosted
   DEVELOPMENT kernel inherits the stock Apple RELEASE kernel's trust.
   Matching Darwin/XNU versions alone is insufficient.
2. **Compatible, trusted kernel collections and dependencies.** The
   ordinary XNU startup/OSKext lifecycle consumes boot-supplied extension
   metadata and initializes security components. Required collection
   provenance, a compatible kernel/SDK/private ABI, type and interface
   compatibility, dependency versions, and native initialization have not
   been proved for this hosted build. The open-source headers describe
   interfaces; they are not the actual Apple security implementations.
3. **Genuine provider state and intact native policy.** Upstream XNU's
   AMFI and CoreEntitlements v2 registrations are distinct, one-time
   interfaces established before late read-only protection; Image4 has
   its own interface. An authentic native boot must establish its normal
   trust and entitlement state, with no substitutes. On Intel, Apple
   documents Apple-signed operating-system content as a basis of
   platform privileges: a matching CodeDirectory digest is not by itself
   a native signing or authorization verdict. The existing independent
   malformed-blob/hash regression tests demonstrate integrity behavior
   only.
4. **Authentic root and userland.** A verified, compatible SystemKC and
   actual system-root files, including launchd and its loader/libraries,
   are distinct dependencies. They must be assessed by the normal
   compatible native signing and entitlement policy in a legitimate
   supported trust context before user execution. A successful synthetic
   disk read or mount establishes none of these.

The historical hosted patch set includes changes affecting boot trust and
security policy (notably 0003) and compile-time SDK/API stand-ins
(0009/0010). Even if a particular diagnostic did not exercise a legacy
policy relaxation, the production build cannot be represented as having
proved stock-native security equivalence. Presence of an interface or a
matching version must not be used as evidence of that equivalence.

The safe next checks are provenance and compatibility review against the
official unmodified source and matching supported build metadata, native
assessment of authentic signed artifacts in an authorized supported
environment, and checking that ordinary policy remains intact. Do not
advance the protected execution boundary on missing or ambiguous provider,
signature, entitlement, or trust evidence. No supported route to equivalent
Apple boot trust has been demonstrated for the current hosted kernel.

## Primary references

- [Apple Platform Security: Intel boot process](https://support.apple.com/guide/security/boot-process-sec5d0fab7c6/1/web/1)
- [Apple Platform Security: trust caches, including the Intel distinction](https://support.apple.com/guide/security/sec7d38fbf97/web)
- [Apple Developer: Code Signing Services](https://developer.apple.com/documentation/security/code-signing-services)
- XNU exact source tag:
  [AMFI registration](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/libkern/amfi/amfi.c),
  [AMFI/CoreEntitlements interface declarations](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/libkern/libkern/amfi/amfi.h),
  [Image4 interface](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/libkern/img4/interface.c),
  [startup extension lifecycle](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/libsa/bootstrap.cpp),
  [OSKext](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/libkern/c++/OSKext.cpp).
