#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Synthetic, metadata-only tests; no private files, archives or tools run."""
import hashlib
import json
from pathlib import Path
import plistlib
import runpy
import tempfile
import unittest

m = runpy.run_path(str(Path(__file__).with_name("build-input-receipt.py")))


def pin(data):
    return len(data), hashlib.sha256(data).hexdigest()


class Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="private-path-not-in-receipt.")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.repo = self.root / "public"
        self.sdk = self.root / "sdk"
        self.tc = self.root / "cctools"
        self.libs = self.root / "host-libs"
        self.blob = b"synthetic metadata: private-file-bytes-not-in-receipt"
        self.source = self.put("source.archive", self.blob)
        self.patch1 = self.put("public/x86_64/patches/0001-original.patch", b"public first")
        self.patch2 = self.put("public/x86_64/patches/0002-original.patch", b"public second")
        for name in m["HOST_PATCHES"]:
            self.put("public/x86_64/scripts/linux/" + name, b"public host patch")
        self.js = json.dumps({"Version": "26.5", "CanonicalName": "macosx26.5",
                              "Ignore": self.blob.decode()}).encode()
        self.pl = plistlib.dumps({"ProductVersion": "26.5", "ProductBuildVersion": "25F70",
                                  "ProductName": "macOS", "Ignore": self.blob.decode()})
        self.settings = self.put("sdk/" + m["SDK_JSON"], self.js)
        self.system = self.put("sdk/" + m["SDK_PLIST"], self.pl)
        self.tools = {role: self.put("tools/" + role, self.blob) for role in m["REQUIRED_TOOLS"]}
        self.tools["target_cxx"].unlink()
        self.tools["target_cxx"].symlink_to(self.tools["target_c"])
        for name in m["CCTOOLS"]:
            self.put("cctools/bin/" + name, self.blob)
        for name in m["HOST_LIBS"]:
            self.put("host-libs/" + name, self.blob)
        self.runtimes = {name: self.put("runtimes/" + name, self.blob)
                         for name in m["PIN"].runtimes}
        self.prior = {"sdk_extraction": self.put("prior/receipt", self.blob)}
        self.profile = m["Profile"](2, pin(self.blob), pin(self.js), pin(self.pl),
                                    {name: pin(self.blob) for name in self.runtimes})

    def put(self, rel, data):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return p

    def collect(self, **kw):
        return m["collect"](self.repo, self.source, self.sdk, self.tc, self.libs,
                            kw.get("tools", self.tools), self.runtimes,
                            kw.get("prior", self.prior), profile=kw.get("profile", self.profile))

    def test_receipt_is_deterministic_digest_only(self):
        record = self.collect()
        self.assertEqual(self.collect(), record)
        raw = json.dumps(record, sort_keys=True)
        self.assertNotIn(str(self.root), raw)
        self.assertNotIn(self.blob.decode(), raw)
        self.assertNotIn("original.patch", raw)
        self.assertEqual(record["sdk_metadata"]["version"], "26.5")
        self.assertEqual(record["sdk_metadata"]["build"], "25F70")
        self.assertEqual(record["tool_files"]["target_c"], record["tool_files"]["target_cxx"])
        self.assertFalse(record["tool_execution_performed"])
        self.assertFalse(record["previous_build_usage_verified"])
        self.assertFalse(record["sdk_metadata"]["full_sdk_verified_by_this_tool"])
        self.assertFalse(record["patches"]["application_proven_by_this_tool"])
        self.assertEqual([r["number"] for r in record["patches"]["ordered_shared"]], ["0001", "0002"])
        self.assertEqual(self.source.read_bytes(), self.blob)

    def test_source_and_runtime_pin_rejections(self):
        self.source.write_bytes(b"x" * len(self.blob))
        with self.assertRaisesRegex(ValueError, "public XNU archive: pinned SHA-256 mismatch"):
            self.collect()
        self.source.write_bytes(self.blob)
        self.runtimes["builtins"].write_bytes(self.blob[:-1])
        with self.assertRaisesRegex(ValueError, "runtime builtins: pinned size mismatch"):
            self.collect()

    def test_patch_sequence_missing_duplicate_and_extra(self):
        self.patch2.unlink()
        with self.assertRaisesRegex(ValueError, "unexpected public patch count"):
            self.collect()
        other = self.put("public/x86_64/patches/0001-duplicate.patch", b"another")
        with self.assertRaisesRegex(ValueError, "non-contiguous or duplicate"):
            self.collect()
        self.patch2.write_bytes(b"public second")
        with self.assertRaisesRegex(ValueError, "unexpected public patch count"):
            self.collect()
        other.unlink()
        self.assertEqual(len(self.collect()["patches"]["ordered_shared"]), 2)

    def test_patch_mutation_changes_receipt(self):
        before = self.collect()["patches"]
        self.patch1.write_bytes(b"changed public first")
        self.assertNotEqual(self.collect()["patches"], before)

    def test_sdk_exact_metadata_digest(self):
        self.settings.write_bytes(self.js.replace(b"26.5", b"26.7"))
        with self.assertRaisesRegex(ValueError, "SDKSettings: pinned SHA-256 mismatch"):
            self.collect()

    def test_sdk_inconsistent_build_even_when_digest_matches(self):
        wrong = plistlib.dumps({"ProductVersion": "26.5", "ProductBuildVersion": "25F71", "ProductName": "macOS"})
        self.system.write_bytes(wrong)
        profile = m["Profile"](2, pin(self.blob), pin(self.js), pin(wrong), self.profile.runtimes)
        with self.assertRaisesRegex(ValueError, "SDK metadata identity mismatch"):
            self.collect(profile=profile)

    def test_sdk_metadata_escape(self):
        self.settings.unlink()
        self.settings.symlink_to(self.put("outside-settings", self.js))
        with self.assertRaisesRegex(ValueError, "SDK metadata path escapes"):
            self.collect()

    def test_non_tool_symlink_rejected(self):
        self.runtimes["profile"].unlink()
        self.runtimes["profile"].symlink_to(self.source)
        with self.assertRaisesRegex(ValueError, "expected regular file"):
            self.collect()

    def test_source_special_or_unbounded(self):
        import os
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        with self.assertRaisesRegex(ValueError, "expected regular file"):
            m["file_record"](fifo, "known role", 100)
        with self.assertRaisesRegex(ValueError, "file size outside bound"):
            m["file_record"](self.source, "known role", 1)

    def test_parse_required_duplicate_unknown_roles(self):
        allowed = {"a", "b"}
        required = {"a"}
        self.assertEqual(m["parse_roles"](["a=/dev/null"], allowed, required, "role"), {"a": Path("/dev/null")})
        for entries in ([], ["c=/dev/null"], ["a=x", "a=y"], ["a="], ["a"]):
            with self.assertRaises(ValueError):
                m["parse_roles"](entries, allowed, required, "role")
        with self.assertRaisesRegex(ValueError, "unexpected tool role set"):
            self.collect(tools={})
        with self.assertRaisesRegex(ValueError, "unexpected prior-receipt role set"):
            self.collect(prior={"private path here": self.source})

    def test_missing_file_error_does_not_leak_path(self):
        self.source.unlink()
        with self.assertRaises(ValueError) as err:
            self.collect()
        self.assertNotIn(str(self.root), str(err.exception))
        self.assertIn("public XNU archive", str(err.exception))

    def test_capture_is_bounded(self):
        with self.assertRaisesRegex(ValueError, "capture bound exceeded"):
            m["file_record"](self.source, "known role", 65537, capture=True)


if __name__ == "__main__":
    unittest.main()
