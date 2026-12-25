# Native Mach-O data diagnostic

The dedicated x86_64 DEVELOPMENT kernel from patch 0044 mounted the original
read-only FAT16 fixture in QEMU and opened `MACHODAT.OBJ` through native
`vn_open_auth`. It read the 184-byte header and the 1,024-byte payload with
zero residual. The native libkern helpers found the single `LC_SEGMENT_64`
command and the `__DATA,__const` section at file offset 184. Both chunks
read back from guest memory matched the SHA-256 of the full original object.

The native vnode authorization query returned `EACCES` for execute access
on the `NOEXEC` mount. EOF left a one-byte residual, a missing-file lookup
returned `ENOENT`, and the ordinary vnode close succeeded.

A hardware breakpoint stopped CPU 0 at `_xnumachodiag_probe_complete`
(`0xffffff8000c60bf0`), at CPL 0 with interrupts disabled and `initproc`
still zero. Three additional hardware breakpoints guarded bootstrap and
return to userspace. QMP verified an empty block-device list before boot and
at the stop. QEMU exited with status 0. The service ran for 67.595 seconds
and used 565.9 MiB peak memory with zero swap.

This run checked terminal witnesses and the actual bytes read from guest
memory. The prior 0043 experiment also checked individual VFS callsites and
the complete disk journal. This 0044 run establishes native parsing of a
data-only `MH_OBJECT` before PID 1. Signed `MH_EXECUTE` activation, AMFI,
and the Ring 3 transition remain to be verified.

| Input | SHA-256 |
| --- | --- |
| 0044 patch | `67c4c718e65facc0cfb77fc83bd5abda1f259826b29c35fde67d37079663e353` |
| Hosted Mach-O diagnostic kernel (24,469,928 bytes) | `a4f714d115c06c7ec919682c7381d55d480cee615569a9d8316bc4bd55ad7dda` |
| Linux 7.3.9-arch1-1 bzImage | `39a4c5b07638dd350a45afdf6745d7fda740d0f9b5ef0e264f116152de82698c` |
| FKI module | `35ae68d46508c8e2b29ee4ba3892e6132fbc7422eec4d1ef511049fddd6f793f` |
| XNU module | `80aad47f6d73535765540ac70f7a84bbfff83497839f0a9b26d75df7fb3f49ae` |
| Initramfs | `665fbf337fa1218e06682b18677fece0371057c385ab6b5b998c441593d1d9a2` |
| Generated 16 MiB fixture | `8b1bc001c8b6414ee839b98aafc5548b66e472f017a236c22fd11669b85d7ea0` |
| The 1,208 original bytes and the bytes read at the stop | `0cdb30f1162ee5f77cd05bd777f23b70b1c8fc1aed82ae916227bddde7201301` |

The incremental build replayed the 0043 build commands with
`XNUMACHODIAG=1` for `bsd_init.c` and `xnufatdiag.c`, using the prior
`vfs_conf.o` and link inputs. The host smoke packer prepared the dedicated
initramfs with `--prepare --real-macho-diag`. Direct QEMU launch remains
rejected by that mode. The run used a private staged controller pinned to
the artifact hashes above.

The normal Linux build entry point can stage this configuration from a
prepared source tree with patch 0044 applied. Set `XNU_LINUX_MACHO_DIAG=1`
when invoking `scripts/build-xnu-on-linux.sh`. Native `doconf` and `config`
generated the expected compiler defines and object list in the Mach-O,
FAT16 text and MOCKFS configurations. The run above used the incremental
artifact. A subsequent clean build through this switch with verified KDK
headers passed compilation and linking, with a different kernel SHA-256;
that new artifact subsequently passed the separate regression below.
[Separate clean-build evidence](tahoe-storage-and-kdk.md#clean-hosted-0044-build-with-genuine-kdk-headers).

Recorded result, serial, and GDB log fingerprints, in that order:

- `852d3806bf2abef98cacbe4cc12d68b0e967f3f32cdec7ec264e78d9d25443bd`
- `25334a9ef14593ab8c992c811d88be25e6f400f699dfd34729505220334f9a40`
- `0fcdca640d4898276b8369a41451b8a6ec8cc29a94da2e456c5c8b813bdc7001`

## Clean KDK-header kernel: independent native regression

The new clean 0044 kernel SHA-256
`25c875807d4e6022400b22d15a560977ba3092dfe05da97c3a5c7ba0f0a49d43`
passed the same data-only diagnostic with independently pinned prior
modules, profile runtime/build inputs and fixture. All 31 required
terminal witness values matched, including 184 header bytes and 1,024
payload bytes read with zero residual, EOF residual 1, ENOENT 2, close
return 0 and NOEXEC execute-denial EACCES 13. The 1,208 bytes read from
guest memory independently matched the original SHA-256
`0cdb30f1162ee5f77cd05bd777f23b70b1c8fc1aed82ae916227bddde7201301`.

The terminal hardware stop was RIP `0xffffff8000c5ee50`, CPL0, CS8,
RFLAGS `0x46` (IF clear), `initproc=0`. QMP confirmed the empty block
device list and QEMU exited 0. This verifies the actual clean-built
kernel's native read-only Mach-O data path, not execution of an image.
The serial log still records `Can't read booter memory map.` and
`linux64: no image4/AMFI interface, trust cache runtime skipped`
(lines 647 and 699). AMFI and Ring 3 were not initialized or tested.

Result, serial and GDB log SHA-256, respectively:

- `fb5648a5bdd5f9efd0b3ecbe0cb27bb36892d5e94de532a6b5203df055a43884`
- `866531c49c4d79f4a3157fd1780d89aaa9a78dfbb282369b25172b23077ab8d4`
- `3ed3e1b783328da81c7fbd20dc14f6aaa798ca50c244dae73d0b0eac9fdea4f4`

## Official SDK 26.5 and source-built firehose: native regression

The second clean 0044 kernel SHA-256
`5780bb664150be3ec2930072a87dbcd7ab0b039ec02e99303be3388e1f5b4cbc`
(official SDK 26.5 plus verified KDK headers, compiler builtins and
source-built firehose) again passed all 31 required terminal witnesses.
The stop was RIP `0xffffff8000c5cd70`, CPL0, CS8, RFLAGS `0x46`
(IF clear), `initproc=0`. NOEXEC authorization query returned
EACCES 13; the 184-byte header and 1,024-byte payload read with zero
residual matched the original 1,208-byte SHA-256
`0cdb30f1162ee5f77cd05bd777f23b70b1c8fc1aed82ae916227bddde7201301`.
EOF, missing-name and close witnesses matched as in the earlier runs.
QMP block-device list was empty, QEMU exited 0; service duration
1m 7.615s, peak memory 567.1 MiB, swap 0.

The new serial initialization records
`Firehose configured: 16 chunks, 8 io pages` (line 594),
unlike the KDK-only run's `illegal firehose configuration 1/1,
using defaults` and 1 chunk/1 io page. This is native
initialization/configuration evidence, not proof of the complete
logging service or a userland client. The new serial still records
`Can't read booter memory map.` (line 639) and
`linux64: no image4/AMFI interface, trust cache runtime skipped`
(line 710). No AMFI registration, native exec or Ring 3 is established.

Result, serial and GDB log SHA-256, respectively:

- `8c8bc1a8b74693ce059b16484afdcb4f988a6835abb111f8f77f41f5b4ab72ce`
- `c4c63be2b1e184f3bb6df173e3e9f3a9588ed7d3726c4ddffecd9ce9a3e7e17e`
- `7b4ac371a534df45b31132afe10419024ca20b93960115b2f4b7ed255ed17b59`
