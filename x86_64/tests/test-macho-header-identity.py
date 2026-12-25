#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Synthetic, inert outer-header tests: no executable, private SDK or KC input."""

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
SCRIPT = Path(__file__).resolve().parents[1] / "scripts/check-macho-header-identity.py"
spec = importlib.util.spec_from_file_location("macho_header_identity", SCRIPT)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

# Original fixture data; zeroed file offsets and no executable bytes.
# Numeric field constants independent of the comparator's implementation.
UUID = bytes(range(1, 17))
UUID_TEXT = "01020304-0506-0708-090a-0b0c0d0e0f10"
MIN = 0x001A0000
SDK = 0x001A0500
X86, ARM = 0x1000007, 0x100000C
UUID_CMD = struct.pack("<II16s", 27, 24, UUID)
BUILD_CMD = struct.pack("<8I", 50, 32, 1, MIN, SDK, 1, 3, 0x00180000)
LEGACY_CMD = struct.pack("<4I", 36, 16, MIN, SDK)
OPAQUE_CMD = struct.pack("<II8s", 0x80000034, 16, b"ignored!")
OPAQUE_TAIL = b"not a program\0" * 50


def fixture(*commands, cpu=X86, subtype=3, ft=1, **overrides):
    table = b"".join(commands)
    return struct.pack("<8I", overrides.get("magic", 0xFEEDFACF), cpu, subtype, ft,
                       overrides.get("count", len(commands)), overrides.get("size", len(table)),
                       0, 0) + table + OPAQUE_TAIL


def records(versions=None, **identity_overrides):
    inputs = {"source_tag": "example-source-v1", "source_commit": "1" * 40,
              "sdk_package_sha256": hashlib.sha256(b"original SDK marker").hexdigest(),
              "sdk_build": "example-build", "sdk_platform": 1, "sdk_version": "26.5.0"}
    if versions is None:
        versions = [{"platform": 1, "encoding": "LC_BUILD_VERSION",
                     "minimum_os": "26.0.0", "sdk": "26.5.0"}]
    identity = {"architecture": "x86_64", "cpu_subtype": 3, "file_type": 1,
                "uuid": UUID_TEXT, "versions": versions, **identity_overrides}
    return {"schema_version": 1, "identity": identity, "inputs": inputs}, {
        "schema_version": 1, "inputs": copy.deepcopy(inputs)}


class Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.image = self.root / "test fixture.bin"
        self.expected, self.receipt = records()

    def compare(self, blob, expected=None, receipt=None):
        self.image.write_bytes(blob)
        result = mod.compare(self.image, self.expected if expected is None else expected,
                             self.receipt if receipt is None else receipt)
        self.assertEqual(self.image.read_bytes(), blob)
        self.assertIs(result["source_provenance_authenticated"], False)
        self.assertIs(result["runtime_compatibility_established"], False)
        self.assertIs(result["trust_established"], False)
        self.assertNotIn(str(self.root), json.dumps(result))
        return result

    def test_exact_identity_and_read_scope(self):
        blob = fixture(UUID_CMD, OPAQUE_CMD, BUILD_CMD)
        observed = []
        real_read = os.pread

        def watch(fd, length, offset):
            observed.append((offset, length))
            return real_read(fd, length, offset)

        with patch.object(mod.os, "pread", side_effect=watch):
            result = self.compare(blob)
        # Header 32; UUID 24; ignored command envelope only; build metadata
        # 24 with tool subrecord omitted. No body/tail reads.
        self.assertEqual(observed, [(0, 32), (32, 8), (40, 16), (56, 8),
                                    (72, 8), (80, 16)])
        self.assertEqual(result["header_bytes_read"], 88)
        self.assertEqual(result["status"], "declared_metadata_agrees")
        self.assertEqual(result["image_identity"], self.expected["identity"])
        changed = bytearray(blob)
        changed[64:72] = b"changed!"
        changed[96:104] = b"toolinfo"
        changed[104:] = b"z" * (len(changed) - 104)
        self.assertEqual(self.compare(bytes(changed)), result)

    def test_arch_subtype_filetype_uuid_and_version_mismatches(self):
        for field, blob in (
                ("architecture", fixture(UUID_CMD, BUILD_CMD, cpu=ARM)),
                ("cpu_subtype", fixture(UUID_CMD, BUILD_CMD, subtype=8)),
                ("file_type", fixture(UUID_CMD, BUILD_CMD, ft=12)),
                ("uuid", fixture(struct.pack("<II16s", 27, 24, b"1" * 16), BUILD_CMD)),
                ("versions", fixture(UUID_CMD, struct.pack("<6I", 50, 24, 1, MIN + 1, SDK, 0)))):
            with self.subTest(field=field):
                report = self.compare(blob)
                self.assertEqual(report["status"], "declared_metadata_differs")
                self.assertEqual(report["header_mismatch_fields"], [field])

    def test_source_receipt_mismatch_and_sdk_relation(self):
        for field, value in (("source_tag", "different"), ("source_commit", "2" * 40),
                             ("sdk_package_sha256", "3" * 64), ("sdk_build", "different"),
                             ("sdk_version", "26.7.2"), ("sdk_platform", 2)):
            with self.subTest(field=field):
                receipt = copy.deepcopy(self.receipt)
                receipt["inputs"][field] = value
                report = self.compare(fixture(UUID_CMD, BUILD_CMD), receipt=receipt)
                self.assertEqual(report["status"], "declared_metadata_differs")
                self.assertEqual(report["input_receipt_mismatch_fields"], [field])
        expected, receipt = records()
        expected["inputs"]["sdk_version"] = receipt["inputs"]["sdk_version"] = "26.7.2"
        report = self.compare(fixture(UUID_CMD, BUILD_CMD), expected, receipt)
        self.assertEqual(report["input_receipt_mismatch_fields"], [])
        self.assertEqual(report["header_sdk_relation"], "differs")
        self.assertEqual(report["status"], "declared_metadata_differs")

    def test_legacy_and_multiple_distinct_platforms(self):
        legacy = [{"platform": 1, "encoding": "LC_VERSION_MIN",
                   "minimum_os": "26.0.0", "sdk": "26.5.0"}]
        expected, receipt = records(legacy)
        self.assertEqual(self.compare(fixture(UUID_CMD, LEGACY_CMD), expected, receipt)["status"],
                         "declared_metadata_agrees")
        legacy[0]["platform"] = 2
        expected["inputs"]["sdk_platform"] = receipt["inputs"]["sdk_platform"] = 2
        report = self.compare(fixture(UUID_CMD, struct.pack("<4I", 37, 16, MIN, SDK)), expected, receipt)
        self.assertEqual(report["header_sdk_relation"], "legacy_platform_family_only")
        self.assertEqual(report["status"], "incomplete")
        expected["inputs"]["sdk_version"] = receipt["inputs"]["sdk_version"] = "26.7.2"
        report = self.compare(fixture(UUID_CMD, struct.pack("<4I", 37, 16, MIN, SDK)), expected, receipt)
        self.assertEqual(report["header_sdk_relation"], "differs")
        self.assertEqual(report["status"], "declared_metadata_differs")
        platforms = [{"platform": p, "encoding": "LC_BUILD_VERSION", "minimum_os": "26.0.0",
                      "sdk": "26.5.0"} for p in (6, 1)]
        expected, receipt = records(platforms)
        report = self.compare(fixture(UUID_CMD, struct.pack("<6I", 50, 24, 6, MIN, SDK, 0),
                                      BUILD_CMD), expected, receipt)
        self.assertEqual(report["status"], "declared_metadata_agrees")
        self.assertEqual([r["platform"] for r in report["image_identity"]["versions"]], [1, 6])

    def test_incomplete_identity_is_not_success(self):
        expected, receipt = records([], uuid=None)
        report = self.compare(fixture(), expected, receipt)
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["header_sdk_relation"], "not_declared")
        expected, receipt = records([{"platform": 1, "encoding": "LC_BUILD_VERSION",
                                      "minimum_os": "26.0.0", "sdk": "0.0.0"}])
        report = self.compare(fixture(UUID_CMD, struct.pack("<6I", 50, 24, 1, MIN, 0, 0)), expected, receipt)
        self.assertEqual(report["status"], "incomplete")
        expected, receipt = records(uuid="00000000-0000-0000-0000-000000000000")
        report = self.compare(fixture(struct.pack("<II16s", 27, 24, b"\0" * 16), BUILD_CMD), expected, receipt)
        self.assertEqual(report["status"], "incomplete")

    def test_file_change_refused_and_no_fifo_open(self):
        blob = fixture(UUID_CMD, BUILD_CMD)
        self.image.write_bytes(blob)
        real_read = os.pread

        def watch(fd, length, offset):
            data = real_read(fd, length, offset)
            if offset == 32:
                # Mutate only synthetic tail, changing inode length regardless
                # of clock granularity; no metadata consistency claim possible.
                with self.image.open("ab") as fp:
                    fp.write(b"changed")
            return data

        with patch.object(mod.os, "pread", side_effect=watch), self.assertRaisesRegex(
                mod.IdentityError, "input changed"):
            mod.header_identity(self.image)
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        with self.assertRaisesRegex(mod.IdentityError, "not a regular file"):
            mod.header_identity(fifo)

    def test_malformed_headers_reject(self):
        bad = (b"\0" * 31, fixture(magic=0xCAFEBABE), fixture(cpu=7), fixture(size=0xFFFF_FFF8),
               fixture(size=10000), fixture(UUID_CMD, count=0), fixture(UUID_CMD, UUID_CMD),
               fixture(BUILD_CMD, LEGACY_CMD), fixture(BUILD_CMD, BUILD_CMD),
               fixture(struct.pack("<2I", 0x1B, 8)), fixture(struct.pack("<2I", 50, 8)),
               fixture(struct.pack("<6I", 50, 24, 1, MIN, SDK, 100)),
               fixture(struct.pack("<6I", 50, 24, 0, MIN, SDK, 0)),
               fixture(struct.pack("<2I", 36, 8)), fixture(struct.pack("<2I", 0x1234, 7)),
               fixture(struct.pack("<2I", 0x1234, 16)))
        for index, blob in enumerate(bad):
            with self.subTest(index=index), self.assertRaises(mod.IdentityError):
                self.compare(blob)

    def test_bad_record_fields_and_receipt_read_bounds(self):
        for field, value in (("source_commit", "oops"), ("sdk_version", "26.7.256"),
                             ("sdk_platform", True), ("sdk_build", "/secret/path"),
                             ("sdk_package_sha256", "2" * 63)):
            with self.subTest(field=field):
                receipt = copy.deepcopy(self.receipt)
                receipt["inputs"][field] = value
                with self.assertRaises(mod.IdentityError):
                    self.compare(fixture(UUID_CMD, BUILD_CMD), receipt=receipt)
        path = self.root / "receipt.json"
        for raw in (b'{"schema_version":1,"schema_version":1}', b"x" * (65536 + 1)):
            path.write_bytes(raw)
            with self.assertRaises(mod.IdentityError):
                mod.read_record(path)
        alias = self.root / "alias"
        alias.symlink_to(path)
        with self.assertRaises(mod.IdentityError):
            mod.read_record(alias)
        with self.assertRaises(mod.IdentityError):
            mod.header_identity(alias)

    def test_cli_mismatch_reject_and_path_privacy(self):
        expected_path, receipt_path = self.root / "expected.json", self.root / "record.json"
        expected_path.write_text(json.dumps(self.expected))
        receipt_path.write_text(json.dumps(self.receipt))
        args = [sys.executable, "-B", str(SCRIPT), str(self.image), str(expected_path), str(receipt_path)]
        self.image.write_bytes(fixture(UUID_CMD, BUILD_CMD))
        result = subprocess.run(args, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0)
        self.assertNotIn(str(self.root), result.stdout + result.stderr)
        self.image.write_bytes(fixture(UUID_CMD, BUILD_CMD, subtype=8))
        result = subprocess.run(args, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["status"], "declared_metadata_differs")
        receipt_path.unlink()
        result = subprocess.run(args, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(str(self.root), result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
