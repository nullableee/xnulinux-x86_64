#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Synthetic-only tests. No KDK or XNU private material is read."""
import dataclasses
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "stage_private_security_headers", Path(__file__).with_name("stage-private-security-headers.py"))
s = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = s
spec.loader.exec_module(s)


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.source = self.base / "source"
        self.headers = self.base / "headers"
        self.archive = self.base / "source.tar.gz"
        self.image = self.base / "synthetic.dmg"
        self.dest = self.base / "staged"
        self.image.write_bytes(b"synthetic-image")
        for path in ("config/MASTER.x86_64", "makedefs/MakeInc.cmd", "libkern/amfi/amfi.c"):
            self.write(self.source / path, b"synthetic source")
        self.old = {}
        self.new = {}
        for i, rel in enumerate(sorted(s.HEADER_PATHS)):
            self.new[rel] = f"synthetic replacement {i}".encode()
            self.write(self.headers / rel, self.new[rel])
            if rel in s.STUBS:
                self.old[rel] = f"synthetic original {i}".encode()
                self.write(self.source / "EXTERNAL_HEADERS" / rel, self.old[rel])
        prefix = "xnu-xnu-12377.121.6/EXTERNAL_HEADERS/CoreEntitlements/"
        with tarfile.open(self.archive, "w:gz") as t:
            for name in sorted(s.CE_V1):
                blob = f"synthetic upstream {name}".encode()
                self.write(self.source / "EXTERNAL_HEADERS/CoreEntitlements" / name, blob)
                item = tarfile.TarInfo(prefix + name)
                item.size = len(blob)
                t.addfile(item, io.BytesIO(blob))
        package = hashlib.sha256(b"synthetic package").hexdigest()
        self.manifest = {
            "build": "25F71", "archive_sha256": s.digest(self.image),
            "package_sha256": package, "files": [
                {"path": p, "bytes": len(b), "sha256": hashlib.sha256(b).hexdigest()}
                for p, b in sorted(self.new.items())],
        }
        self.save_manifest()
        self.pin = s.Profile(
            s.digest(self.archive), s.digest(self.image), self.image.stat().st_size,
            s.digest(self.headers / "manifest.json"), package,
            {p: hashlib.sha256(b).hexdigest() for p, b in self.old.items()}, s.CE_V1)
        self.source_before = s.snapshot(self.source)
        self.source_sha = s.fingerprint(self.source_before)

    @staticmethod
    def write(path, blob):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(blob)

    def save_manifest(self):
        (self.headers / "manifest.json").write_text(json.dumps(self.manifest))

    def stage(self, **kw):
        return s.stage(self.source, self.archive, self.headers, self.image,
                       kw.get("dest", self.dest), kw.get("sha", self.source_sha),
                       pin=kw.get("pin", self.pin))

    def reject(self, **kw):
        with self.assertRaises((ValueError, OSError)):
            self.stage(**kw)

    def test_exact_fifteen_and_source_preserved(self):
        receipt = self.stage()
        self.assertTrue(receipt["compile_only"])
        self.assertFalse(receipt["provider_abi_or_activation_proven"])
        self.assertEqual(len(receipt["replaced_stubs"]), 4)
        self.assertEqual(len(receipt["added_headers"]), 11)
        self.assertEqual(s.snapshot(self.source), self.source_before)
        expected = set("EXTERNAL_HEADERS/" + p for p in self.new)
        after = s.snapshot(self.dest)
        changed = {p for p, record in after.items() if self.source_before.get(p) != record}
        self.assertEqual(changed, expected | {s.RECEIPT})
        for rel, data in self.new.items():
            path = self.dest / "EXTERNAL_HEADERS" / rel
            self.assertEqual(path.read_bytes(), data)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.reject()
        self.assertEqual(s.snapshot(self.dest), after)

    def test_manifest_digest(self):
        self.manifest["build"] = "25G332"
        self.save_manifest()
        self.reject()
        self.assertFalse(self.dest.exists())

    def test_duplicate_manifest_entry_even_if_digest_pinned(self):
        self.manifest["files"].append(self.manifest["files"][0])
        self.save_manifest()
        self.reject(pin=dataclasses.replace(self.pin, manifest=s.digest(self.headers / "manifest.json")))
        self.assertFalse(self.dest.exists())

    def test_header_tamper(self):
        (self.headers / "TrustCache/API.h").write_bytes(b"unexpected")
        self.reject()
        self.assertFalse(self.dest.exists())

    def test_wrong_archive(self):
        self.archive.write_bytes(b"unexpected")
        self.reject()
        self.assertFalse(self.dest.exists())

    def test_source_pin_and_known_stub(self):
        (self.source / "EXTERNAL_HEADERS/TrustCache/API.h").write_bytes(b"unexpected")
        self.reject()
        self.reject(sha=s.fingerprint(s.snapshot(self.source)))
        self.assertFalse(self.dest.exists())

    def test_transitive_collision_even_if_source_pinned(self):
        self.write(self.source / "EXTERNAL_HEADERS/CodeSignature/Return.h", b"existing")
        self.reject(sha=s.fingerprint(s.snapshot(self.source)))
        self.assertFalse(self.dest.exists())

    def test_public_ce_tamper(self):
        (self.source / "EXTERNAL_HEADERS/CoreEntitlements/Index.h").write_bytes(b"unexpected")
        self.reject(sha=s.fingerprint(s.snapshot(self.source)))
        self.assertFalse(self.dest.exists())

    def test_existing_destination_and_symlinks(self):
        self.dest.mkdir()
        sentinel = self.dest / "keep"
        sentinel.write_bytes(b"keep")
        self.reject()
        self.assertEqual(sentinel.read_bytes(), b"keep")
        link = self.base / "link"
        link.symlink_to(self.dest, target_is_directory=True)
        self.reject(dest=link / "new")
        self.assertFalse((self.dest / "new").exists())
        (self.source / "symlink").symlink_to(sentinel)
        self.reject(dest=self.base / "new")
        self.assertFalse((self.base / "new").exists())

    def test_git_and_nested_destination(self):
        self.reject(dest=self.source / "new")
        checkout = self.base / "checkout"
        (checkout / ".git").mkdir(parents=True)
        self.reject(dest=checkout / "new")
        self.assertFalse((checkout / "new").exists())


if __name__ == "__main__":
    unittest.main()
