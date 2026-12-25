# Synthetic FAT16 transport fixture

This standalone test fixture is a 16 MiB FAT16 volume (no partition table),
with one 49-byte inert read-only text file `SENTINEL.TXT`. This is not a
bootable image or a macOS root filesystem. FAT attributes are not POSIX
execute permissions; there are no executable files or boot-code payloads.
Nothing is mounted or written to a real device. Generate only new private
regular files and do not put generated images in the repository.

The pure-Python generator fixes every byte: 32768 sectors of 512 bytes,
two sectors per cluster, one reserved sector, two matching 64-sector FATs,
32 sectors of root directory, data starting at LBA 161. Both directory
entries use January 1, 2024 (DOS date, midnight), the volume ID is `584e5546`,
and only cluster 2 is allocated. The rest of the data area and boot-code
area are all zero. The exact SHA256 is
`469bf2cdffcb80ab0bd9e5153776e082b10b55a362c32186f1eda3085dc6e2c1`.
The generator rejects unexpected output and refuses overwrite. Native tests
must require this exact digest; no kernel policy or mounting claim is made.

```sh
python3 x86_64/tests/make-fat-transport.py /path/to/new-fat-fixture.img
```

The independent parser derives FAT16 geometry, checks both FATs and the
single root file's metadata and contents, and rejects unexpected bytes.
In addition, the tests accept explicitly supplied checker binaries, never
install or autodownload tools, and verify exact size and SHA256 before
copying them into a private directory. `fsck.fat -n` and `mtools mtype`/`mdir`
inspect only the generated read-only regular file, with matching final bytes.
The following official signed Arch packages were verified using the installed
Arch package keyring and synced repository package hashes:

| Package | Bytes | SHA256 |
| --- | ---: | --- |
| `dosfstools-4.2-5-x86_64.pkg.tar.zst` (core) | 138775 | `03a7d8bd939a80418d9744afad00c22b91c4b411bdf9662744647c383a0ec503` |
| `mtools-1:4.0.50-1-x86_64.pkg.tar.zst` (extra) | 221234 | `e96885823fa1e417ab3c6aaf541a6c5eaa361949e92a8de01517aa5f1ef5f4a0` |

`dosfstools` signature fingerprint is `E499C79F53C96A54E572FEE1C06086337C50773E`;
`mtools` signature fingerprint is `F00B96D15228013FFC9C9D0393B11DAA4C197E3D`.
Exact extracted tool members used by tests:

| Member | Bytes | SHA256 |
| --- | ---: | --- |
| `usr/bin/fsck.fat` | 75880 | `ad18ed36c1b265db08e873fd56f0203ad860f9c2417ceaf97e7c862375932ff5` |
| `usr/bin/mtools` | 206128 | `b24e08570bfab3ac8446fa1da87a163a73168b08bd481b846f8564a435b09b15` |

Run while no other heavy work is active, with at least 4 GiB available memory,
zero full-memory-pressure average, and at least 8 GiB free disk after staging:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 x86_64/tests/test-fat-transport.py \
  --fsck /path/to/verified/fsck.fat --mtools /path/to/verified/mtools \
  --work-dir /path/to/private/build
```

Independent format validation does not imply the XNU filesystem driver is
registered or a root mount is functional. That requires a separate native,
isolated, read-only filesystem test.
