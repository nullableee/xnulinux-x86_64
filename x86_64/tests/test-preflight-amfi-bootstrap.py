#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Synthetic read-only AMFI bootstrap metadata report tests; no Apple code."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import runpy
import subprocess
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "scripts/preflight-amfi-bootstrap.py"
spec = importlib.util.spec_from_file_location("preflight_amfi", SCRIPT)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
# Reuse the existing synthetic Mach-O fixture builders, not real payloads.
helper = runpy.run_path(str(HERE / "test-kc-inventory.py"))
header, segment, section, entry = (helper[n] for n in ("header", "segment", "section", "entry"))
BASE, SIZE = helper["BASE"], helper["SIZE"]


def fixture(kind=2, prelink="empty", members=(), cpu=0x01000007,
            duplicate=False, zero=False, mismatch=False):
    commands = [segment(b"__TEXT", BASE, 4096, 0, 4096)]
    if prelink != "absent":
        size = 0 if prelink == "empty" else 32
        owner = b"__WRONG" if mismatch else b"__PRELINK_INFO"
        sect = section(b"__info", owner, BASE + 4096, size, 4096, int(zero))
        commands += [segment(b"__PRELINK_INFO", BASE + 4096, size, 4096, size,
                             *([sect, sect] if duplicate else [sect]))]
    commands += [entry(name, off) for name, off in members]
    blob = bytearray(b"\xa5" * SIZE)
    outer = header(kind, *commands, cpu=cpu)
    blob[:len(outer)] = outer
    return bytes(blob), len(outer)


class Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source tree"
        self.path = self.root / "fixture.macho"
        for name in ("osfmk/vm/vm_map.c", "libsa/bootstrap.cpp"):
            p = self.source / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("test-only source identity marker\n")
        # No copy or reimplementation of any actual SDK placeholders. Use
        # tiny original marker bytes to exercise exact digest classification.
        data = b"original synthetic header marker\n"
        self.known = data
        fake_sha = hashlib.sha256(data).hexdigest()
        self.fixture_stubs = tuple((patch_id, rel, fake_sha)
                                   for patch_id, rel, _ in mod.STUBS)
        self.patch_stubs = patch.object(mod, "STUBS", self.fixture_stubs)
        self.patch_stubs.start()
        self.addCleanup(self.patch_stubs.stop)

    def report(self, image, records=()):
        before, _ = image
        self.path.write_bytes(before)
        result = mod.preflight(self.path, self.source, records)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(result["runtime_readiness"], "not_established")
        self.assertIs(result["trust_or_exec_authorization_established"], False)
        self.assertNotIn(str(self.root), json.dumps(result))
        return result

    def reject(self, image, message):
        self.path.write_bytes(image[0])
        with self.assertRaisesRegex(mod.kc.InventoryError, message):
            mod.preflight(self.path, self.source)

    def test_standalone_empty_metadata_bytes_only(self):
        image = fixture()
        self.path.write_bytes(image[0])
        inode = self.path.stat().st_ino
        real = os.pread
        reads = []

        def observe(fd, size, offset):
            if os.fstat(fd).st_ino == inode:
                reads.append((offset, size))
            return real(fd, size, offset)

        with patch.object(mod.kc.os, "pread", side_effect=observe):
            result = mod.preflight(self.path, self.source)
        self.assertEqual(reads, [(0, 32), (32, image[1] - 32)])
        self.assertEqual(result["image"]["header_bytes_read"], image[1])
        self.assertEqual(result["image"]["kind"], "standalone_mh_execute")
        self.assertEqual(result["image"]["outer_prelink_info"], "empty")
        self.assertEqual(result["image"]["outer_prelink_info_size"], 0)
        self.assertEqual(result["image"]["bootstrap_metadata_route"], "requires_booter_memory_map")
        self.assertIn("standalone_image_has_no_prelinked_startup_extension_metadata",
                      result["observed_structural_blockers"])

    def test_standalone_absent_and_nonempty(self):
        for state, expected_size, route in (
                ("absent", None, "missing_expected_prelink_section"),
                ("nonempty", 32, "prelink_metadata_unverified")):
            result = self.report(fixture(prelink=state))
            self.assertEqual(result["image"]["outer_prelink_info"], state)
            self.assertEqual(result["image"]["outer_prelink_info_size"], expected_size)
            self.assertEqual(result["image"]["bootstrap_metadata_route"], route)

    def test_fileset_role_metadata_no_payload(self):
        for members, state in (
                ([(b"com.apple.kernel", 8192), (b"example.inert", 12288)],
                 "fileset_with_kernel_entry"),
                ([(b"example.inert", 8192)], "fileset_without_kernel_entry")):
            result = self.report(fixture(12, "nonempty", members))
            # The member header bytes in this fixture are intentionally not
            # executable/parseable. Only outer structural identity is claimed.
            self.assertEqual(result["image"]["kind"], state)
            self.assertEqual(result["image"]["fileset_entry_count"], len(members))
            self.assertEqual(result["image"]["outer_prelink_info_size"], 32)
        result = self.report(fixture(12, "empty", [(b"com.apple.kernel", 8192)]))
        self.assertEqual(result["image"]["bootstrap_metadata_route"],
                         "primary_fileset_prelink_metadata_missing")

    def test_header_rejections(self):
        self.reject(fixture(1), "expected MH_EXECUTE or MH_FILESET")
        self.reject(fixture(cpu=0x0100000C), "expected x86_64")
        self.reject(fixture(members=[(b"com.apple.kernel", 8192)]),
                    "unexpected nested fileset entry")
        self.reject(fixture(12), "fileset header has no entries")
        self.reject(fixture(12, members=[(b"com.apple.kernel", 8192),
                                       (b"com.apple.kernel", 12288)]),
                    "duplicate fileset entry")
        self.reject(fixture(12, members=[(b"com.apple.kernel", 8192),
                                       (b"example.inert", 8192)]),
                    "duplicate fileset entry")
        self.reject(fixture(duplicate=True), "duplicate __PRELINK_INFO,__info")
        self.reject(fixture(mismatch=True), "inconsistent prelink section")
        self.reject(fixture(prelink="nonempty", zero=True), "not file-backed")
        blob, length = fixture()
        data = bytearray(blob)
        struct.pack_into("<I", data, 32 + 4, 7)  # invalid command length
        self.reject((bytes(data), length), "invalid command length")
        data = bytearray(blob)
        struct.pack_into("<I", data, 20, 0xfffffff8)  # oversized table
        self.reject((bytes(data), length), "invalid or oversized load-command table")

    def test_exact_stub_digest_and_records(self):
        for _, rel, _ in self.fixture_stubs[:3]:
            p = self.source / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(self.known if rel != self.fixture_stubs[2][1]
                          else b"different synthetic header")
        record = self.root / "object.d"
        target = self.source / self.fixture_stubs[0][1]
        # Escaped space + continuation, exactly as compiler .d output.
        record.write_text("foo.o: \\\n " + str(target).replace(" ", "\\ ") + "\n")
        result = self.report(fixture(), [record])
        flags = result["security_header_evidence"]
        self.assertEqual([x["status"] for x in flags],
                         ["known_compile_only_stub", "known_compile_only_stub",
                          "different_unverified_header", "absent"])
        self.assertEqual([x["mentioned_in_dependency_record"] for x in flags],
                         [True, False, False, False])
        self.assertEqual(result["known_compile_only_security_header_count"], 2)
        self.assertIn("known_compile_only_security_headers_in_supplied_source",
                      result["observed_structural_blockers"])

    def test_nonregular_input_and_missing_source(self):
        self.path.write_bytes(fixture()[0])
        link = self.root / "alias"
        link.symlink_to(self.path)
        with self.assertRaisesRegex(mod.kc.InventoryError, "not a regular file"):
            mod.preflight(link, self.source)
        with self.assertRaisesRegex(mod.kc.InventoryError, "not an XNU source tree"):
            mod.preflight(self.path, self.root)

    def test_cli_no_stub_never_claims_ready(self):
        self.path.write_bytes(fixture(prelink="nonempty")[0])
        cp = subprocess.run([sys.executable, "-B", str(SCRIPT), str(self.path),
                             str(self.source)], capture_output=True, text=True, check=True)
        result = json.loads(cp.stdout)
        self.assertEqual(result["known_compile_only_security_header_count"], 0)
        self.assertEqual(result["runtime_readiness"], "not_established")
        self.assertIs(result["trust_or_exec_authorization_established"], False)
        self.assertNotIn(str(self.root), cp.stdout)


if __name__ == "__main__":
    unittest.main()
