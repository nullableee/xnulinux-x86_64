#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Synthetic metadata-only dependency inventory tests; no Apple artifacts."""
import importlib.util
from pathlib import Path
import plistlib
import struct
import tempfile
import unittest
from uuid import UUID

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
SPEC = importlib.util.spec_from_file_location("deps", SCRIPTS / "inventory-kc-dependencies.py")
D = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(D)
AMFI, IMAGE4 = D.ROOTS
CORE = "test.original.component"
KPI = "com.apple.kpi.bsd"
PLIST_OFF = 0x10000
BASE = 0xffffff8000100000
CPU = 0x01000007


def lc(code, body):
    size = (len(body) + 15) & ~7
    return struct.pack("<II", code, size) + body.ljust(size - 8, b"\0")


def header(filetype, *commands):
    cmds = b"".join(commands)
    return struct.pack("<8I", 0xfeedfacf, CPU, 3, filetype, len(commands),
                       len(cmds), 0, 0) + cmds


def metadata():
    return [
        {"CFBundleIdentifier": AMFI, "CFBundleVersion": "1.0.5",
         "AppleSecurityExtension": True, "OSBundleLibraries": {IMAGE4: "3.0", CORE: "1"}},
        {"CFBundleIdentifier": IMAGE4, "CFBundleVersion": "7.0.0",
         "OSBundleLibraries": {CORE: "1", KPI: "18.0"}},
        {"CFBundleIdentifier": CORE, "CFBundleVersion": "1.0.0",
         "OSBundleLibraries": {KPI: "18.0"}, "IGNORED": "unselected metadata sentinel"},
        {"CFBundleIdentifier": KPI, "CFBundleVersion": "25.5.0"},
    ]


def xml(rows, **ids):
    return plistlib.dumps({"_PrelinkInfoDictionary": rows, **ids}, fmt=plistlib.FMT_XML)


def image(raw, *, fileids=("com.apple.kernel", AMFI, IMAGE4, CORE), offset=PLIST_OFF,
          declared=None, collection_uuid=None):
    n = len(raw) if declared is None else declared
    # A thin synthetic fileset with a single bounded metadata section and
    # header-only members; no instructions or signatures are present.
    section = struct.pack("<16s16sQQ8I", b"__info", b"__PRELINK_INFO",
                          BASE + offset, n, offset, 12, 0, 0, 0, 0, 0, 0)
    segment = lc(0x19, struct.pack("<16sQQQQIIII", b"__PRELINK_INFO", BASE + offset,
                                   n, offset, n, 1, 1, 1, 0) + section)
    commands = [segment]
    if collection_uuid is not None:
        commands.append(lc(0x1b, collection_uuid.bytes))
    for i, ident in enumerate(fileids, 1):
        off = i * 0x1000
        commands.append(lc(0x80000035, struct.pack("<QQII", BASE + off, off, 32, 0) +
                           ident.encode() + b"\0"))
    data = bytearray(PLIST_OFF + len(raw) + 4096)
    outer = header(12, *commands)
    data[:len(outer)] = outer
    for i in range(1, len(fileids) + 1):
        off = i * 0x1000
        data[off:off+32] = header(2 if i == 1 else 11)
    data[PLIST_OFF:PLIST_OFF + len(raw)] = raw
    return data


class MetadataTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.file = Path(self.temp.name) / "original-test.kc"

    def read(self, raw, **kwargs):
        self.file.write_bytes(image(raw, **kwargs))
        return D.inventory(self.file)

    def test_metadata_only(self):
        result = self.read(xml(metadata()))
        rows = {r["bundle"]: r for r in result["declared_closure"]}
        self.assertEqual(result["declared_closure_size"], 4)
        self.assertEqual(result["fileset_entries"], 4)
        self.assertEqual(rows[CORE]["kind"], "fileset_member")
        self.assertEqual(rows[KPI]["kind"], "virtual_kpi_metadata")
        self.assertTrue(rows[AMFI]["AppleSecurityExtension"])
        self.assertEqual(rows[IMAGE4]["requires"][KPI], "18.0")
        self.assertNotIn("unselected metadata sentinel", str(result))
        # Historical standard Apple Computer plist DTD is also inert.
        old_dtd = xml(metadata()).replace(b"-//Apple//DTD", b"-//Apple Computer//DTD")
        self.assertEqual(self.read(old_dtd)["declared_closure_size"], 4)

    def test_duplicate_keys_and_ids(self):
        raw = xml(metadata()).replace(b"<key>CFBundleVersion</key>",
            b"<key>CFBundleVersion</key><string>duplicate</string><key>CFBundleVersion</key>", 1)
        with self.assertRaisesRegex(D.Error, "duplicate dictionary key"):
            self.read(raw)
        with self.assertRaisesRegex(D.Error, "duplicate prelink"):
            self.read(xml(metadata() + [metadata()[0]]))
        with self.assertRaisesRegex(D.Error, "duplicate or overlapping"):
            self.read(xml(metadata()), fileids=("com.apple.kernel", AMFI, IMAGE4, AMFI))

    def test_missing_and_cyclic_dependencies(self):
        with self.assertRaisesRegex(D.Error, "missing declared dependency"):
            self.read(xml(metadata()[:-1]))
        rows = metadata()
        rows[-1]["OSBundleLibraries"] = {AMFI: "1"}
        with self.assertRaisesRegex(D.Error, "cyclic"):
            self.read(xml(rows))
        rows = metadata()
        rows[0]["OSBundleLibraries"][CORE] = 123
        with self.assertRaisesRegex(D.Error, "invalid metadata string"):
            self.read(xml(rows))
        with self.assertRaisesRegex(D.Error, "missing declared root fileset"):
            self.read(xml(metadata()), fileids=("com.apple.kernel", AMFI, CORE))

    def test_section_and_xml_bounds(self):
        with self.assertRaises(D.Error):
            self.read(xml(metadata()), declared=D.MAX_PLIST + 1)
        with self.assertRaisesRegex(D.Error, "overlaps Mach-O"):
            self.read(xml(metadata()), offset=0x1000)
        with self.assertRaisesRegex(D.Error, "DTD/entity"):
            D.parse_plist(b'<!DOCTYPE plist [<!ENTITY x "x">]><dict/>')
        with self.assertRaisesRegex(D.Error, "size"):
            D.parse_plist(bytes(D.MAX_PLIST + 1))
        with self.assertRaisesRegex(D.Error, "invalid padded XML"):
            D.parse_plist(b"<dict>\0</dict>")

    def test_system_link_uses_prelink_ids(self):
        boot_id = UUID("8a702d39-9489-4919-8c30-a6ab5a84be2c")
        header_id = UUID("177f659b-ae19-43eb-ad13-eae17eadd434")
        system_id = UUID("a36ef362-01cf-4bbd-9030-24b5ca3cddc8")
        system = self.file.with_name("system.kc")
        self.read(xml(metadata(), _PrelinkKCID=boot_id.bytes), collection_uuid=header_id)

        def write_system(**fields):
            system.write_bytes(image(xml([], **fields), fileids=(CORE,)))

        write_system(_BootKCID=boot_id.bytes, _PrelinkKCID=system_id.bytes)
        result = D.inventory(self.file, system)
        self.assertEqual(result["collection_uuid"], str(header_id))
        self.assertEqual(result["prelink_kc_id"], str(boot_id))
        self.assertEqual(result["system_kc"]["prelink_kc_id"], str(system_id))
        self.assertEqual(result["system_kc"]["boot_kc_id"], str(boot_id))
        self.assertTrue(result["system_kc"]["declared_boot_link_matches"])

        write_system(_BootKCID=header_id.bytes)
        with self.assertRaisesRegex(D.Error, "does not match"):
            D.inventory(self.file, system)
        write_system(_BootKCID=boot_id.bytes, _PageableKCID=system_id.bytes)
        with self.assertRaisesRegex(D.Error, "auxiliary KC"):
            D.inventory(self.file, system)
        write_system()
        with self.assertRaisesRegex(D.Error, "SystemKC is missing _BootKCID"):
            D.inventory(self.file, system)
        with self.assertRaisesRegex(D.Error, "contains the boot kernel"):
            D.inventory(self.file, self.file)

        self.read(xml(metadata()))
        write_system(_BootKCID=boot_id.bytes)
        self.assertIsNone(D.inventory(self.file)["prelink_kc_id"])
        with self.assertRaisesRegex(D.Error, "BootKC is missing _PrelinkKCID"):
            D.inventory(self.file, system)

    def test_bad_prelink_ids(self):
        for value in (b"", bytes(15), bytes(17), "8a702d39-9489-4919-8c30-a6ab5a84be2c"):
            with self.subTest(value=value), self.assertRaisesRegex(D.Error, "_PrelinkKCID"):
                self.read(xml(metadata(), _PrelinkKCID=value))
        raw = xml(metadata(), _PrelinkKCID=bytes(16)).replace(
            b"AAAAAAAAAAAAAAAAAAAAAA==", b"AAAAAAAAAAAAAAAAAAAAA?==")
        with self.assertRaisesRegex(D.Error, "invalid base64 UUID"):
            self.read(raw)

    def test_refuse_symlink(self):
        self.read(xml(metadata()))
        link = self.file.with_name("link")
        link.symlink_to(self.file)
        with self.assertRaisesRegex(D.Error, "regular file"):
            D.inventory(link)


if __name__ == "__main__":
    unittest.main()
