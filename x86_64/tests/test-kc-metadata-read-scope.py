#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Verify exact metadata-only KC pair reads using original inert fixtures.

No system collection, device-tree driver record, executable code, signature,
or policy is used. Even a matching declared pair is only an inventory.
"""
import os
from pathlib import Path
import runpy
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import UUID

sys.dont_write_bytecode = True
helpers = runpy.run_path(str(Path(__file__).with_name("test-kc-dependencies.py")))
D = helpers["D"]
image, xml, metadata = (helpers[k] for k in ("image", "xml", "metadata"))
AMFI, IMAGE4 = helpers["AMFI"], helpers["IMAGE4"]
CORE, PLIST_OFF = helpers["CORE"], helpers["PLIST_OFF"]
BOOT_ID = UUID("a78a9c31-1458-43df-ae17-ccf31a2aab07")
SYSTEM_ID = UUID("5962e221-824e-4329-904d-850d07a25240")
BOOT_HEADER_ID = UUID("d39ad704-c809-49b0-8edf-3843b7fb899e")
SYSTEM_HEADER_ID = UUID("e52d415c-a8fa-408b-b9f3-52cfb4b085bf")
BOOT_MEMBERS = ("com.apple.kernel", AMFI, IMAGE4, CORE)
SYSTEM_MEMBERS = (CORE,)


def expected_reads(blob, member_count, plist_size):
    # Independent offsets from the original synthetic fixture layout.
    # Header-only members have a zero-byte command table.
    result = [(0, 32), (32, struct.unpack_from("<I", blob, 20)[0])]
    for i in range(1, member_count + 1):
        off = i * 0x1000
        result.extend(((off, 32), (off + 32, 0)))
    result.append((PLIST_OFF, plist_size))
    return result


class ReadScopeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.boot = self.root / "inert-boot.kc"
        self.system = self.root / "inert-system.kc"
        self.boot_xml = xml(metadata(), _PrelinkKCID=BOOT_ID.bytes)
        self.boot_bytes = image(self.boot_xml, fileids=BOOT_MEMBERS,
                                collection_uuid=BOOT_HEADER_ID)
        self.boot.write_bytes(self.boot_bytes)
        self.write_system(BOOT_ID)

    def write_system(self, boot_id):
        self.system_xml = xml([], _PrelinkKCID=SYSTEM_ID.bytes,
                              _BootKCID=boot_id.bytes)
        self.system_bytes = image(self.system_xml, fileids=SYSTEM_MEMBERS,
                                  collection_uuid=SYSTEM_HEADER_ID)
        self.system.write_bytes(self.system_bytes)

    def observe_reads(self):
        identities = {}
        for label, path in (("boot", self.boot), ("system", self.system)):
            st = path.stat()
            identities[(st.st_dev, st.st_ino)] = label
        observed = {"boot": [], "system": []}
        real_read = os.pread

        def observer(fd, size, offset):
            st = os.fstat(fd)
            label = identities.get((st.st_dev, st.st_ino))
            self.assertIsNotNone(label, "unexpected file read during inventory")
            observed[label].append((offset, size))
            return real_read(fd, size, offset)

        return observed, patch.object(D.KC.os, "pread", side_effect=observer)

    def assert_scope(self, observed, system=True):
        self.assertEqual(observed["boot"], expected_reads(
            self.boot_bytes, len(BOOT_MEMBERS), len(self.boot_xml)))
        self.assertEqual(observed["system"], expected_reads(
            self.system_bytes, len(SYSTEM_MEMBERS), len(self.system_xml)) if system else [])

    def test_pair_only_reads_selected_metadata(self):
        before = (self.boot.read_bytes(), self.system.read_bytes())
        observed, spy = self.observe_reads()
        with spy:
            result = D.inventory(self.boot, self.system)
        self.assert_scope(observed)
        self.assertEqual((self.boot.read_bytes(), self.system.read_bytes()), before)
        self.assertTrue(result["system_kc"]["declared_boot_link_matches"])
        self.assertEqual(result["prelink_kc_id"], str(BOOT_ID))
        self.assertEqual(result["collection_uuid"], str(BOOT_HEADER_ID))
        self.assertIn("no signature", result["scope"])
        self.assertNotIn("unselected metadata sentinel", str(result))
        self.assertNotIn(str(self.root), str(result))

        # A separate arbitrary data region, not a Mach-O executable section,
        # is deliberately changed outside every authorized metadata read.
        original_marker = b"unrelated inert fixture data"
        for path in (self.boot, self.system):
            with path.open("r+b") as f:
                f.seek(PLIST_OFF - 128)
                f.write(original_marker)
        changed = (self.boot.read_bytes(), self.system.read_bytes())
        self.assertNotEqual(changed, before)
        observed, spy = self.observe_reads()
        with spy:
            self.assertEqual(D.inventory(self.boot, self.system), result)
        self.assert_scope(observed)
        self.assertEqual((self.boot.read_bytes(), self.system.read_bytes()), changed)
        self.assertNotIn(original_marker.decode(), str(result))

    def test_mismatch_refused_without_extra_reads(self):
        # Header UUID is deliberately distinct from the declared KCollect ID.
        self.write_system(BOOT_HEADER_ID)
        observed, spy = self.observe_reads()
        with spy, self.assertRaisesRegex(D.Error, "does not match"):
            D.inventory(self.boot, self.system)
        self.assert_scope(observed)

    def test_system_symlink_refused_before_reading_target(self):
        alias = self.root / "system-alias.kc"
        alias.symlink_to(self.system)
        observed, spy = self.observe_reads()
        with spy, self.assertRaisesRegex(D.Error, "regular file"):
            D.inventory(self.boot, alias)
        self.assert_scope(observed, system=False)

    def test_unselected_metadata_must_respect_structure_limits(self):
        rows = metadata()
        nested = "arbitrary inert string"
        for _ in range(D.MAX_DEPTH + 1):
            nested = [nested]
        rows[2]["IGNORED"] = nested
        with self.assertRaisesRegex(D.Error, "structural budget"):
            D.parse_plist(xml(rows))

        original = b"<string>unselected metadata sentinel</string>"
        self.assertIn(original, self.boot_xml)
        for attribute in (b'ID="test-only"', b'IDREF="test-only"'):
            decorated = b"<string " + attribute + b">unselected metadata sentinel</string>"
            raw = self.boot_xml.replace(original, decorated, 1)
            with self.subTest(attribute=attribute), self.assertRaisesRegex(
                    D.Error, "shared XML object references unsupported"):
                D.parse_plist(raw)


if __name__ == "__main__":
    unittest.main()
