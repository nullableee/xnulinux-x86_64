#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Offline unit tests for input/output guards and independent vector generation.

Only synthetic text fixtures exercise the helper functions. The integration
build is separate and requires the authenticated public LLVM source closure
and the verified XNU Clang installation; these tests never fake that proof.
"""
import hashlib
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

BUILDER = Path(__file__).resolve().parents[1] / "build-xnu-builtins-runtime.py"
m = runpy.run_path(str(BUILDER))


def pin(blob):
    return len(blob), hashlib.sha256(blob).hexdigest()


class Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.source = self.root / "source"
        self.source.mkdir()
        self.compiler = self.root / "compiler"
        self.compiler.mkdir()
        self.dest = self.root / "new"
        self.blob = b"synthetic metadata, not LLVM source\n"
        self.pins = {"dir/file.h": pin(self.blob)}
        self.file = self.source / "dir/file.h"
        self.file.parent.mkdir()
        self.file.write_bytes(self.blob)

    def test_exact_pinned_copy_and_extra_file_not_staged(self):
        (self.source / "other.h").write_bytes(b"not part of closure")
        data = m["read_pinned"](self.source, self.pins)
        self.assertEqual(data, {"dir/file.h": self.blob})
        m["stage_files"](self.dest, data)
        self.assertEqual((self.dest / "dir/file.h").read_bytes(), self.blob)
        self.assertFalse((self.dest / "other.h").exists())
        self.assertEqual(self.file.read_bytes(), self.blob)
        with self.assertRaises(FileExistsError):
            m["stage_files"](self.dest, data)

    def test_wrong_digest_and_size(self):
        self.file.write_bytes(b"x" * len(self.blob))
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            m["read_pinned"](self.source, self.pins)
        self.file.write_bytes(self.blob + b"x")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            m["read_pinned"](self.source, self.pins)
        self.assertFalse(self.dest.exists())

    def test_linked_source_file(self):
        self.file.unlink()
        target = self.root / "outside"
        target.write_bytes(self.blob)
        self.file.symlink_to(target)
        with self.assertRaisesRegex(ValueError, "not a regular input"):
            m["read_pinned"](self.source, self.pins)

    def test_linked_source_directory(self):
        self.file.parent.rename(self.root / "elsewhere")
        self.file.parent.symlink_to(self.root / "elsewhere", target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "linked input parent"):
            m["read_pinned"](self.source, self.pins)

    def test_special_source_file(self):
        self.file.unlink()
        os.mkfifo(self.file)
        with self.assertRaisesRegex(ValueError, "not a regular input"):
            m["read_pinned"](self.source, self.pins)

    def test_pin_traversal(self):
        with self.assertRaisesRegex(ValueError, "invalid pin path"):
            m["read_pinned"](self.source, {"../outside": pin(self.blob)})

    def test_new_destination(self):
        self.assertEqual(m["new_destination"](self.dest, self.source, self.compiler), self.dest)
        self.dest.mkdir()
        sentinel = self.dest / "preserve"
        sentinel.write_bytes(self.blob)
        with self.assertRaisesRegex(ValueError, "refusing overwrite"):
            m["new_destination"](self.dest, self.source, self.compiler)
        self.assertEqual(sentinel.read_bytes(), self.blob)

    def test_existing_broken_link(self):
        self.dest.symlink_to(self.root / "absent")
        with self.assertRaisesRegex(ValueError, "refusing overwrite"):
            m["new_destination"](self.dest, self.source, self.compiler)
        self.assertTrue(self.dest.is_symlink())

    def test_destination_overlap_and_git(self):
        for path in (self.source / "new", self.compiler / "new"):
            with self.assertRaisesRegex(ValueError, "overlaps"):
                m["new_destination"](path, self.source, self.compiler)
        (self.root / ".git").touch()
        with self.assertRaisesRegex(ValueError, "outside Git"):
            m["new_destination"](self.dest, self.source, self.compiler)

    def test_altered_archive_pin(self):
        self.file.write_bytes(b"not an archive")
        with self.assertRaisesRegex(ValueError, "nonreproducible output"):
            m["verified_output"](self.file, m["ARCHIVE_PIN"])

    def test_dependency_closure_exact_and_no_host_headers(self):
        resource = self.root / "resource"
        resource.mkdir()
        names = [self.source / p for p in m["SOURCE_PINS"] if p != "compiler-rt/LICENSE.TXT"]
        names += [resource / p for p in m["RESOURCE_PINS"]]
        for path in names:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        dep = self.root / "fixture.d"
        dep.write_text("x.o: " + " \\\n".join(map(str, names)) + "\n")
        m["check_dependencies"]([dep], self.source, resource)
        dep.write_text("x.o: " + " ".join(map(str, names[:-1])) + "\n")
        with self.assertRaisesRegex(ValueError, "does not cover"):
            m["check_dependencies"]([dep], self.source, resource)
        dep.write_text("x.o: " + " ".join(map(str, names + [self.file])) + "\n")
        with self.assertRaisesRegex(ValueError, "outside pinned"):
            m["check_dependencies"]([dep], self.source, resource)

    def test_environment_no_implicit_sdk_or_include(self):
        with patch.dict(os.environ, CPATH="/foreign", SDKROOT="/foreign", CCC_OVERRIDE_OPTIONS="bad"):
            env = m["clean_environment"]()
        for k in ("CPATH", "SDKROOT", "CCC_OVERRIDE_OPTIONS"):
            self.assertNotIn(k, env)
        self.assertEqual(env["LC_ALL"], "C")

    def test_vector_count_and_reference(self):
        vec = self.root / "vectors.bin"
        count = m["vectors"](vec)
        self.assertEqual(count, 156306)
        self.assertEqual(vec.stat().st_size, count * 64)
        with vec.open("rb") as f:
            for i in (0, 1000, count - 1):
                f.seek(i * 64)
                words = struct.unpack("<8Q", f.read(64))
                a, b, q, r = ((words[j] << 64) | words[j+1] for j in (0, 2, 4, 6))
                self.assertEqual(divmod(a, b), (q, r))

    @unittest.skipIf(os.geteuid() == 0, "CLI rejects root before validating input")
    def test_cli_missing_source_rejects_before_compiler_or_output(self):
        proc = subprocess.run([sys.executable, str(BUILDER), str(self.dest),
                               str(self.compiler), str(self.source)], capture_output=True, text=True)
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(self.dest.exists())
        self.assertNotIn("Private scratch", proc.stdout)


if __name__ == "__main__":
    unittest.main()
