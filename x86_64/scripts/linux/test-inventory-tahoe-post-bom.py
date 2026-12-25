#!/usr/bin/env python3
"""Small, synthetic BOM/ZIP fixtures; no macOS files needed."""
import importlib.util
import io
from pathlib import Path
import struct
import sys
import unittest
import zipfile

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location(
    "post_inventory", Path(__file__).resolve().parents[1] / "inventory-tahoe-post-bom.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def fixture(*, duplicate=False, cycle=False, bad_range=False, missing=False,
            linked=False, bad_tree=False, wrong_total=False):
    paths = [
        (0, "."), (1, "System"), (2, "Library"), (3, "KernelCollections"),
        (4, "BootKernelExtensions.kc"), (4, "SystemKernelExtensions.kc"),
        (1, "sbin"), (7, "launchd"), (1, "usr"), (9, "lib"),
        (10, "not-dyld" if missing else "dyld"), (1, "dyld"),
    ]
    blocks = [b""]
    entries = []
    if cycle:
        paths[-1] = (13, "dyld")
        paths.append((12, "loop"))
    if duplicate:
        paths[-1] = paths[-2]
    for ident, (parent, name) in enumerate(paths, 1):
        info = len(blocks)
        blocks.append(struct.pack(">II", ident, 0))
        key = len(blocks)
        blocks.append(struct.pack(">I", parent) + name.encode() + b"\0")
        entries.append((info, key))

    def leaf(rows, forward=0, backward=0):
        d = struct.pack(">HHII", 1, len(rows), forward, backward)
        d += b"".join(struct.pack(">II", *p) for p in rows)
        return d.ljust(512, b"\0")

    if linked or bad_tree:
        a = len(blocks)
        b = a + 1
        blocks.extend((leaf(entries[:6], b, 0),
                       leaf(entries[6:], 0, a if not bad_tree else 0)))
        node = len(blocks)
        blocks.append((struct.pack(">HHII", 0, 1, 0, 0) +
                       struct.pack(">IIII", a, 0, b, 0)).ljust(512, b"\0"))
    else:
        node = len(blocks)
        blocks.append(leaf(entries))
    tree = len(blocks)
    blocks.append(struct.pack(">4s4IB", b"tree", 1, node, 512,
                              len(paths)+int(wrong_total), 0))
    data = bytearray(32)
    voff = len(data)
    var = struct.pack(">IIB", 1, tree, 6) + b"Paths\0"
    data.extend(var)
    ranges = [(0, 0)]
    for block in blocks[1:]:
        ranges.append((len(data), len(block)))
        data.extend(block)
    if bad_range:
        ranges[2] = (voff, len(var))
    ioff = len(data)
    data.extend(struct.pack(">I", len(blocks)))
    for off, length in ranges:
        data.extend(struct.pack(">II", off, length))
    struct.pack_into(">8s6I", data, 0, b"BOMStore", 1, len(blocks), ioff,
                     len(data)-ioff, voff, len(var))
    return data


def zipped(blob, compression=zipfile.ZIP_DEFLATED):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compression) as z:
        z.writestr(m.MEMBER, blob)
    buf.seek(0)
    return buf


class TestPostBOM(unittest.TestCase):
    def test_selected(self):
        result = m.inspect_zip(zipped(fixture()))
        self.assertEqual(result["bom_path_records"], 12)
        self.assertTrue(all(result["target_paths"].values()))
        self.assertTrue(result["zip_crc32_checked"])

    def test_missing_even_if_leafname_elsewhere(self):
        _, paths = m.BOM(fixture(missing=True)).paths()
        self.assertFalse(paths["./usr/lib/dyld"])
        self.assertTrue(paths["./sbin/launchd"])

    def test_internal_tree(self):
        self.assertTrue(all(m.BOM(fixture(linked=True)).paths()[1].values()))

    def test_malformed(self):
        for kwargs in ({"cycle": True}, {"duplicate": True}, {"bad_range": True},
                       {"bad_tree": True}, {"wrong_total": True}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                m.BOM(fixture(**kwargs)).paths()

    def test_truncation(self):
        for n in (0, 31, 32, -1):
            with self.subTest(n=n), self.assertRaises(ValueError):
                m.BOM(fixture()[:n]).paths()

    def test_crc(self):
        data = bytearray(zipped(fixture(), zipfile.ZIP_STORED).getvalue())
        # Flip a byte in the selected member's data; don't update CRC.
        header = struct.unpack_from("<4s5H3I2H", data)
        start = 30 + header[-2] + header[-1]
        data[start] ^= 1
        with self.assertRaises(zipfile.BadZipFile):
            m.inspect_zip(io.BytesIO(data))

    def test_unsupported_codec(self):
        with self.assertRaises(ValueError):
            m.inspect_zip(zipped(fixture(), zipfile.ZIP_BZIP2))


if __name__ == "__main__":
    unittest.main()
