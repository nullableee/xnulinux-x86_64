# Native FAT16 diagnostic root and authorized kernel read: PASS (25 December 2026)

**A dedicated source-built `xnufatdiag` DEVELOPMENT kernel passed all
15 native hardware-stopped phases.** This is a deliberately bounded,
original read-only FAT16 diagnostic root, not Apple's `msdosfs.kext`,
HFS+, APFS, a macOS system root, root/code trust or a userland boot.
No PID 1, user code, syscall transition, or launchd is established.
The ordinary native root/authentication path was not changed to obtain a
trust verdict; the proof explicitly does not claim one. See the
[diagnostic design](native-fat-diagnostic-design.md), [fixture](fat-transport-fixture.md)
and [Ring 3 evidence boundary](ring3-evidence.md).

## Exact input and controller identities

| Artifact | SHA-256 |
| --- | --- |
| 0043 hosted XNU, 24,468,424 bytes | `774406261f926b6076b2fb12043ea55a7577da74f61166886ff6afa23f7a2f22` |
| FKI module | `54b0c2bc95facfd551415d4ab2f45ce87d3e754a7fb0d7b5bccaa453d17eb32d` |
| XNU module | `ec38546f28741f4078db2b46d18b9832425aeb8b84372a7fa3f43c4c2c5c2de9` |
| Linux 7.3.9-arch1-1 bzimage | `39a4c5b07638dd350a45afdf6745d7fda740d0f9b5ef0e264f116152de82698c` |
| Original 16 MiB FAT16 data-only image | `469bf2cdffcb80ab0bd9e5153776e082b10b55a362c32186f1eda3085dc6e2c1` |
| `0043-linux64-x86-xnufatdiag.patch` | `471ea6e83d9e854094ce950c58aafc01592fb3a88cd31c5ad549477f3a198950` |
| Exact immutable source profile | `7a5705edd652c1a44abf1a81fb765c63f6b27174b605d63e9bd566be3568c570` |
| Controller | `a31563b0487aaf8b16a1d7005b3ab21cab0c952665ccc636ffbc32a5031dc868` |
| Native/host proof parser | `655139016d751eaa313794ad29f01fb127674ecb09588f801b059a05ed3d9fe0` |

The immutable source profile binds exact linked native symbols, direct call
instructions and return addresses, writable/non-executable native witness
sections, actual compiled DWARF field offsets cross-checked across
independent objects, matching source identities, all archive entries and
four binary artifact hashes. The controller admits only the pinned
`--fat-diag-fixture` with the original fixture and dedicated kernel alias;
there is no caller-supplied digest/profile/symbol/bootline/address/guest
read/other media/QEMU option. Seven pure synthetic tests and the exact
read-only `--check` passed. Native and host observation replay after QMP
destruction matched the saved normalized result exactly.

## Actual native VFS and kernel authorization evidence

All fifteen stages used one reusable hardware target slot with three
permanent `_bsd_utaskbootstrap`, `_return_to_user` and `_ret_to_user` guards.
Every phase observed the expected stopped instruction, CPL0/CS8 and raw
IF0, native bootstrap thread and bounded native stack pointers. No GDB
guest-state write was used. Total direct observed bytes: 2,481.

| Native operation | Direct observed result |
| --- | --- |
| `vfs_mountroot` entry `0xffffff800061f5e0` | rootdevice `md0`, rootdev `0x01000000`, rootvp/rootvnode/initproc zero. |
| Normal call returned at `0xffffff80009021cb` | RAX=0, actual sole native mount `0xffffff8b829c3000`, VBLK dev `0xffffff99e8f57010`, mounted-on flag=1 and rdev matches. Native `mnt_vtable` and stats both name only `xnufatdiag`, type 24, flags `0x501d` (RDONLY, NOEXEC, NOSUID, NODEV, LOCAL, ROOTFS), next/covered null, reference count 1. Actual registered mount callback `0xffffff800066e6f0`, root callback `0xffffff800066ee50`, VFS ops `0xffffff8000e9d848`. |
| Normal `VFS_ROOT` `0xffffff8000652bc0` → `0xffffff8000902255` | RAX=0; returned VDIR root `0xffffff99e8f57bc0`, vid `0x22d5aa45`, VROOT bit set, real filesystem-owned node `0xffffff8b82a4bf70` and same actual mount, before ordinary rootvnode installation. |
| `vn_open_auth` `0xffffff800064cfc0` → `0xffffff800066f19a` | RAX=0, actual kernel context `0xffffff8001143cf0`, explicit `NAMEI_ROOTDIR=0x2000`, `USEDVP|NOCROSSMOUNT=0x400100`, fixed relative `SENTINEL.TXT`, `FREAD|O_NOFOLLOW_ANY=0x20000001` and authvp null. Both starting and root directories were the genuine root vnode. Returned VREG `0xffffff99e8f57120`, vid `0x2309685d`, same native mount, actual parent root and filesystem-owned node `0xffffff8b82a4bf90`, writecount 0. No lookup authorization skip flag or user identity substitution. |
| Ordinary `vn_rdwr` `0xffffff800064dd80` → `0xffffff800066f30b` | RAX=0 and residual 0; same actual file vnode, UIO_READ=0, UIO_SYSSPACE=2, length 49, offset 0, I/O flags 0 (no IO_NOAUTH), actual kernel credential and process matched. The very same native buffer changed from 49 bytes of `0xa5` to the exact original generated text `XNULinux FAT16 fixture: read-only text sentinel.\n`. |
| EOF `vn_rdwr` → `0xffffff800066f378` | RAX=0, offset 49, request length 1; residual 1 and live `0xa5` byte unchanged, no extra disk read. |
| Normal `namei` `0xffffff8000618f80` → `0xffffff800066f407` | Constrained `MISSING.TXT` lookup in same real root, RAX=2 (ENOENT), returned vnode null. |
| Ordinary `vn_close` `0xffffff800064dc70` → `0xffffff800066f446` | RAX=0, exact file usecount 1→0, writecount 0, iocount 1 retained only for terminal inspection. No later execution in diagnostic root. |
| Dedicated `_xnufatdiag_probe_complete` at `0xffffff8000c604f0` | Actual same root, device, mount, file vnode and filesystem-owned identities preserved. Native verified=1, mode `0444`, filesz/readbytes=49, read residual 0, EOF residual 1, missing errno 2 and close errno 0. The independent 56-byte terminal observation exactly contained the 49 original bytes plus 7 zero pad bytes. |

At mount and terminal the actual driver-owned parser state was read directly:
short name `SENTINELTXT`, derived `SENTINEL.TXT`, FAT attributes `0x21`,
cluster 2, file bytes 49, 2 sectors/cluster, data LBA 161, 32,768 sectors,
16,303 clusters. Native device geometry was 512 bytes/block, 32,768 blocks,
writable=0. All **80 exact synchronous host operations** matched (one size
request, 39 native metadata sector reads during mount, 39 repeated native
metadata reads and one data sector at LBA 161 during the ordinary read).
No alternate media, unexpected host I/O, dropped synchronous trace or disk
write was accepted. This binds actual filesystem metadata and file read to
the authenticated generated bytes, not a print or hand-filled vnode.

The normal native `vn_open_auth` and `vn_rdwr` paths were actually entered
and returned successfully with the ordinary constrained flags; the source
also uses native MAC and KAUTH calls for file attributes. This is native
**kernel-context** authorization on one inert test file, not a verdict on
an arbitrary user credential, AMFI, code signing, or macOS boot trust.

## Final boundary, resources, replay

QMP CPU#0 at RIP `0xffffff8000c604f0`, CS=`0x8`, SS=`0x10`, CPL0,
RFLAGS=`0x46`, physical IF=0. Live kernel CR3 `0xac8b000` matched native
pmap/CPU state and the authoritative host 210/844 kernel-table/descriptor
journal. Rootvnode is the diagnostic VDIR; initproc, AMFI and task-root
fixture remain zero. No PID 1 or user-return guard was reached. QMP block
lists were empty both before/after, debug all-stop confirmed, clean exit 0,
no cleanup error. The terminal has an unconditional fail-stop fallback.

The only actual VM run lasted 68.102 s, CPU 14.393 s, memory peak 672.7 MiB,
swap 0. Host MemAvailable before/after 5,548,316/5,636,988 KiB; full memory
pressure avg10=0.00 both readings. Disk reserve remained over 8 GiB. One
previous preflight stopped before QEMU because `/tmp` is a small tmpfs;
the corrected controller requires an independently checked local private
disk-backed work directory (0700) for generated archives/evidence. Only
two short private UNIX sockets use `/tmp`; they were cleaned after the
VM/GDB died. No resource guard was lowered.

The isolated 768 MiB TCG VM ran unprivileged with no network/disk/share/
host device, no external image, memory high 1,400 MiB/max 2 GiB/swap max 0,
CPU quota 150%, low CPU/idle I/O priority, finite 220-second work deadline,
90/35-second initial/subsequent phase deadlines and bounded service cleanup.
No original fixture or generated binary is committed.

Recorded result, serial and GDB SHA-256 respectively:
`14214e9435ba5832c9800d54c0e6cf95f515708de86982b78264f1ddba8cfc49`,
`4efa6a731fee94c5a1faa74a06a42aaf6a2d066442cf9523ac70b74367f73a5a`,
`1a821135cce70691e0f415c6b88696076a32d94284cd3431ec9d8f82f7fc83b3`.
Raw private evidence and personal machine paths are not included.

Lightweight reproduction of parser and exact immutable profile validation:

```sh
python3 -B x86_64/tests/test_qemu_fat_diag.py
python3 -B x86_64/scripts/qemu-fat-diag.py --fat-diag-fixture --check \
  --work-parent "$PRIVATE_DISK_WORKDIR" \
  "$XNU_KERNEL" "$LINUX_BZIMAGE" "$FKI_MODULE" "$XNU_MODULE"
```

This checks only the exact pinned reviewed artifacts and private resource
limits; it does not compile or launch a VM. A future native run requires
separately approved resource bounds and the same proof checks.

## Independent older transport regression with the new module pair

**PASS, pre-mount only.** A separate isolated QEMU run used the exact
prior 0042 kernel
`3d26ff7e5fe37f4b8fe19c7d7619676c55be712a45ef3b0332f11a666b07c8a4`
with the **new** FKI/XNU module and guest Linux identities listed above,
using the unchanged `--storage-transport-fixture` controller and the
original 4 MiB nonbootable GPT/ext2 transport image SHA-256
`815bdc7685cd4abf1bf06a702e20cbcaab4c694588b83a5c2ebd0ad53038f2a2`.
The old exact kernel preflight, dedicated fixture and archived module hashes
were all checked. This confirms the separate FAT diagnostic mode did not
break the original native read-only storage path.

Actual GDB observations at `_mdev_storage_probe_complete`
`0xffffff8000c60d90`: verified=1, checks=`0x7f`, dev=md0=`0x01000000`,
size=4,194,304, 512-byte blocks, 8,192 blocks, writable=0, EOF residual
512, native close verified. All 3,072 actual bytes matched the original
fixture at LBAs 0, 1, 2, 2050, 2051 and 8191; synchronous host reads were
exactly the six matching 512-byte sector offsets after the size request.
No EOF host read. `rootvnode`, `rootvp`, and `initproc` remained zero.
No mount, PID 1, exec or user instruction reached. QMP CPU#0 at the exact
completion RIP, CPL0, CS8, SS=`0x10`, raw IF0; zero QEMU block devices
(before and at stop), debug/all-stop confirmed, clean exit0. Exact offline
proof replay matched the stored native/host evidence.

Service runtime 66.640 s, CPU 13.486 s, peak memory 581.6 MiB, swap 0;
MemAvailable 5,271,012 / 5,610,288 KiB before/after, full PSI avg10=0.00.
Recorded result, serial and GDB SHA-256 respectively:
`59d2833303f5c8a5f0a7954dcb6bd5355b3ac6061a2a08a1c5f59495a8242556`,
`40072b4274ff58970092611b998cee35aa0b708b8d421b2094f2089780c50aeb`,
`92a673655afdfb39ca36904ee4c580f95016d8de98e4299371decceb2b37308a`.
The older fixture and proof were not altered, and no raw evidence is committed.
