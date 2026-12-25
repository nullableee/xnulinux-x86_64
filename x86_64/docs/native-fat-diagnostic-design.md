# Native FAT16 diagnostic filesystem: design review

Status: source-level design only. No driver implementation, native FAT mount,
path lookup, kernel build, or VM result is established by this document.
Proceed with native integration only after independent validation of the
original FAT16 parser and generated fixture.

## Scope and trust boundary

`xnufatdiag` would be a new, source-built, permanently resident filesystem
in a dedicated XNU DEVELOPMENT diagnostic image. It would expose only a
fixed, original FAT16 test volume as an isolated **diagnostic** filesystem
root. It is not Apple's `msdosfs.kext`, a bootable operating system, APFS,
a macOS system root, or evidence of equivalent Apple boot trust. It must
not be present in ordinary kernel builds, register automatically on real
media, or serve as a fallback root filesystem.

Use the [generated FAT16 fixture](fat-transport-fixture.md) only: exactly
16 MiB (32,768 sectors of 512 bytes), SHA-256
`469bf2cdffcb80ab0bd9e5153776e082b10b55a362c32186f1eda3085dc6e2c1`, with
identical FATs and one inert 49-byte `SENTINEL.TXT` file. No partition table,
boot payload, host files, proprietary content, or executable files. Both
controller and storage boundary must bind the exact dedicated artifact and
fixture, enforce immutable/read-only media and bounded offsets, and reject
any other input. The parser must derive file metadata and data from actual
bytes read through the bounded block-device interface, not emit the
expected marker or its contents from constants. Do not mount a real disk.

No AMFI, entitlement, KEXT loading, root authorization, code-signing, MAC,
KAUTH, vnode authorization, or user-execution policy changes are permitted.
Existing native policy remains in effect; if any operation is rejected,
record the rejection and stop. No substituted identity or trust provider.
See [native trust prerequisites](native-trust-prerequisites.md) for what
remains unproved in the hosted kernel.

## Why not use stock msdosfs?

The official macOS 26.5 source manifest identifies `msdosfs-788.100.31`.
The [stock-source feasibility audit](native-msdosfs-feasibility.md) confirms
that its native macOS build uses the ordinary OSKext lifecycle and real
load-tag retain/release for lifetime management, registers via `vfs_fsadd`,
and has no native root-mount implementation. The stock mount argument ABI
expects user-space local-device arguments. XNU does not generally support
ordinary in-kernel mount of that local-argument interface. Neither private
system mount paths nor a fake load-tag identity establish a legitimate
mount. Leave the stock driver and its requirements unchanged; its proper
native KEXT loading and ordinary secondary-volume mount are distinct future
tasks. A conventional secondary-volume mount also requires a genuine
pre-existing root/cover vnode namespace, which is not yet demonstrated for
macOS userland in this project.

## Native design to review after parser validation

1. **Separate build and registration.** A new filesystem name and distinct
   type in only the dedicated DEVELOPMENT source configuration. Static
   native `vfstable` registration and vnode operation descriptors are
   initialized by ordinary `vfsinit`. Built-in code does not become an
   Apple-signed KEXT by virtue of VFS registration. Keep normal kernel builds
   and existing smoke modes separate, with no change to any existing
   filesystem identity or policy.
2. **Real root-mount callback of the new filesystem.** Under the exclusive
   diagnostic configuration, normal XNU `vfs_mountroot` allocates the real
   mount, obtains the real root block vnode, dispatches the registered
   filesystem callback, and performs ordinary mount-list, device, metadata
   and labeling work. The callback must verify the exact bounded read-only
   fixture, parse genuine FAT16 metadata, allocate private filesystem state,
   and fail with an error on any mismatch. No direct/manual mount-list
   insertion, fabricated device or vnode identity, alternate filesystem
   fallback, or change to normal root selection. Record read-only mount,
   `MNT_NOEXEC`, `MNT_NOSUID` and `MNT_NODEV` flags, retain all normal checks,
   and reject attempts to change flags or media. A rejected mount is a
   failed diagnostic, not permission to proceed.
3. **VFS-derived namespace.** Supply the actual VFS root op, vnode creation,
   lookup/getattr/read and normal lifetime/cleanup operations. Create vnodes
   from verified directory entries and filesystem-owned node state using
   native `vnode_create`, with genuine parent, filesystem, file size and
   type. Directories are read/search-only (0555), ordinary files read-only
   (0444), and no executable, device, symlink, write or mutation operations
   are offered. Check return values and ownership on every step, reject
   unsupported operations, and reclaim real objects on error or teardown.
   No reuse of an executable-proxy/mock vnode as a FAT file.
4. **Constrained, normal path lookup and read.** Obtain the actual filesystem
   root from `VFS_ROOT` on the real mount. XNU supports an explicitly
   rooted name lookup (`NAMEI_ROOTDIR` is documented as confining lookup to
   the specified root); existing in-kernel code uses this in combination
   with the ordinary authorized open path. Scope a fixed sentinel lookup to
   this diagnostic root with no namespace crossing or symlink traversal,
   use normal authorization and read mediation, and compare the actual read
   bytes, file length, residual/EOF and mount/vnode relationships. This is
   an isolated namespace check, not a way to make the diagnostic root the
   trusted system root. No manual assignment of the global root vnode or
   change to normal root trust evaluation.
5. **Explicit terminal witness.** A bounded, exclusive pre-PID1 diagnostic
   controller must observe real mount/type/device/flags, authentic
   filesystem-derived vnode state, successful authorized path lookup and
   read results, and prove that the witness came from those actual results.
   Stop the isolated VM at the dedicated terminal diagnostic boundary; no
   init process, exec, launchd, user entry, disk writes, or progression into
   an operating-system boot path. Any missing or ambiguous evidence is
   failure, and the same stop boundary applies on failure. No claim of
   macOS root authentication follows even from a passing diagnostic.

## Required validation and regression gates

- Independently verify deterministic exact fixture bytes, geometry, both
  FAT copies and sentinel contents. Validate the parser with malformed
  geometry, arithmetic/offset bounds, mismatched FATs, invalid or cyclic
  chains, truncation, unexpected entries and attributes, and short/failed
  block reads. Reject any unsupported format. Test nonzero residual and
  EOF, immutability and zero out-of-volume reads/writes. Host parser tests
  alone do not prove native VFS behavior.
- Verify separate prepared DEVELOPMENT artifact identity, actual source and
  object identity, and opt-in mode. Missing or mixed diagnostic markers,
  unreviewed binaries or wrong fixture digest must be rejected before
  launch. Require hardware-observed terminal witness and verify actual
  kernel state, not log strings alone. Fail closed if policy denies an
  operation. Confirm no task/user-entry milestones in success or failure.
- Preserve the existing storage transport, root discovery, MOCKFS and
  other smoke gates unchanged; confirm ordinary configurations contain no
  diagnostic filesystem. No proprietary files or generated disk images are
  committed. No additional compiler, linker, or VM workload should run
  concurrently with an existing resource-intensive operation.

The actual driver, native compile/link, mount/label lifecycle, vnode
lifetime and authorized file read all remain unverified. A future PASS
would establish only native VFS operations and real FAT16 data reading on
one isolated generated fixture. It would not establish Apple `msdosfs`,
HFS+, APFS, compatible security providers, authenticated macOS root,
Ring 3 execution or launchd.

## Primary source references

Exact open XNU tag `xnu-12377.121.6`: [static VFS registration](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/vfs/vfs_conf.c),
[VFS initialization](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/vfs/vfs_init.c),
[normal VFS root mount, lookup and vnode interfaces](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/vfs/vfs_subr.c),
[scoped name lookup declaration](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/sys/namei.h),
[name lookup implementation](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/vfs/vfs_lookup.c),
[example of constrained authorized kernel open](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/vfs/vfs_exclave_fs.c),
[ordinary authorized open and read mediation](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/vfs/vfs_vnops.c),
[ordinary mount implementation](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/vfs/vfs_syscalls.c).

Official Apple [macOS 26.5 source manifest](https://github.com/apple-oss-distributions/distribution-macOS/blob/macos-265/release.json),
[stock msdosfs VFS lifecycle](https://github.com/apple-oss-distributions/msdosfs/blob/msdosfs-788.100.31/msdosfs.kextproj/msdosfs.kmodproj/msdosfs_vfsops.c).
