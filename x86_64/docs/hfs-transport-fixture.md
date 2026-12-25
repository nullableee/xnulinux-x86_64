# Synthetic HFS+ transport fixture

The [generator](../tests/make-hfs-transport.py) creates a **new, pristine,
nonbootable 32 MiB HFS+ regular file** with a volume-name marker
(`XNU_HFS_TEST`), not an operating-system root or a mounted volume.
It uses a verified independent HFS+ formatter rather than synthesizing
B-tree contents by hand. It creates no ordinary files, boot code, blessed
folder/file or journal. No real block devices, host mounts, system package
installation, macOS data or user execution are involved.

## Formatter provenance

The existing cached [Debian bookworm hfsprogs 540.1.linux3-5+b1 AMD64
package](https://packages.debian.org/bookworm/amd64/hfsprogs/download)
is the Darwin HFS formatter/checker port, distributed in Debian's
`non-free/otherosfs` section. Its actual SHA-256 and size matched both the
official Debian package page and the package record in the authenticated
Debian repository index. The saved signed bookworm `InRelease` was verified
again using the pinned Debian archive/release key chain, and the exact
`non-free/binary-amd64/Packages.xz` index (101,504 bytes; SHA-256
`8aacd1cb81b47407a43a8fa6a59b8de3da5e0336f612f7e9245d4ea380b8a49d`)
matched its signed digest. The package was already cached, not redownloaded;
both existing binary files also compared byte-for-byte with the package
members.

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `hfsprogs_540.1.linux3-5+b1_amd64.deb` | 156,640 | `705714dca92c95c646233b84e872366e95f7051015800e160834a4492a358b5c` |
| `sbin/mkfs.hfsplus` | 46,176 | `0c52565752260b1fb47c0140d660909583a77116b8293ccfb00a75051fba739f` |
| `sbin/fsck.hfsplus` | 282,160 | `37343afb4453a12dee8eee5ad16ecbde88df0cbd153a4bd478fc780e80150f61` |

The verifier accepts the caller's explicit tool paths only when their
exact sizes and SHA-256 values match those pins. It copies those checked
bytes into a short-lived private directory; it does not search for other
formatter binaries, fetch software or install it. The checker reports
`fsck_hfs (version 540.1-Linux)`.

## Usage and acceptance

From the repository, point `HFS_MKFS` and `HFS_FSCK` at the two verified
regular executable files and `PRIVATE_WORK` at an existing private
writable working directory with sufficient actual disk space:

```bash
python3 x86_64/tests/make-hfs-transport.py \
  --mkfs "$HFS_MKFS" --fsck "$HFS_FSCK" "$PRIVATE_WORK/new-fixture.hfs"

python3 x86_64/tests/test-hfs-transport.py \
  --mkfs "$HFS_MKFS" --fsck "$HFS_FSCK" --work-dir "$PRIVATE_WORK"
```

The proposed output must not already exist. The formatter sees only an
exclusively created, fixed-size regular file inside a new private directory.
The generator refuses root, checks disk/memory headroom, bounds the tool
runtime, verifies the fixture independently, invokes only `fsck.hfsplus -fn`
on this generated file, requires its no-write/OK confirmation and unchanged
whole-file SHA-256, then publishes the new file without overwriting anything.

The actual formatter test produced a clean non-journaled HFS+ volume with
4,096-byte allocation blocks, 8,192 allocation blocks, identical primary
and alternate volume headers, zero boot blocks and no ordinary-file
catalog entries. Independent checks cover inline metadata fork ranges,
overlap, allocation bitmap/free count, extents/catalog/attributes B-tree
bounds and the exact volume root folder/thread. The five lightweight
generator/validation tests passed, including bad-header/extent, malformed
catalog and bitmap rejection, output refusal and structural repeatability.

The structure of two separately generated fixtures matched exactly, but
their raw SHA-256 values differed. In the actual test, 24 differing bytes
were confined to volume-header timestamps and the 8-byte volume identifier
in both headers, plus root catalog timestamps. No random-number or clock
override, byte normalization or patched formatter was used to force
repeatability. The CLI reports the actual whole-file SHA-256 of each checked
generated instance. A future native transport runner must separately bind
that exact instance and digest, not claim a static reproducible image hash
or accept arbitrary system/disk images.

This is a generated-file-only fixture and validation result. It does not
demonstrate a native XNU HFS+ mount, much less an APFS/macOS root mount,
trusted platform initialization or launchd execution.
