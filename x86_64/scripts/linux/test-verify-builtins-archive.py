#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Synthetic verification-branch tests. No compiler builtin code is generated.

The fixture is an intentionally non-loadable marker file. Mock LLVM CLI
metadata responses exercise digest, target/format, symbol and import
rejections, not a purported working arithmetic archive.
"""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

VERIFY = Path(__file__).with_name("verify-builtins-archive.sh")


class Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.archive = self.root / "not-a-real-archive"
        self.archive.write_bytes(b"!<arch>\nsynthetic non-loadable marker")
        self.digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.tools = self.root / "tools"
        self.tools.mkdir()
        # Explicit test doubles, never used by the build. They only emit
        # original metadata strings; no symbols or machine code are written.
        scripts = {
            "llvm-ar": r'''#!/bin/sh
case "$CASE" in duplicate_member) printf 'fixture.o\nfixture.o\n';;
 bad_name) printf '../fixture.o\n';;
 *) printf 'fixture1.o\nfixture2.o\n';; esac
''',
            "llvm-readobj": r'''#!/bin/sh
obj() {
  printf 'Format: %s\n  CpuSubType: %s\n  FileType: %s\n' "$1" "$2" "$3"
}
obj "Mach-O 64-bit x86-64" CPU_SUBTYPE_X86_64_ALL Relocatable
case "$CASE" in
 wrong_arch) obj "ELF 64-bit x86-64" CPU_SUBTYPE_X86_64_ALL Relocatable;;
 wrong_subtype) obj "Mach-O 64-bit x86-64" CPU_SUBTYPE_X86_64_H Relocatable;;
 wrong_type) obj "Mach-O 64-bit x86-64" CPU_SUBTYPE_X86_64_ALL Executable;;
 missing_header) ;;
 *) obj "Mach-O 64-bit x86-64" CPU_SUBTYPE_X86_64_ALL Relocatable;;
esac
''',
            "llvm-nm": r'''#!/bin/sh
case "$1" in
 -ju)
   case "$CASE" in net_undefined) printf '_unapproved_dependency\n';;
 internal_undefined) printf '___udivmodti4\n';;
 nm_failure) exit 7;;
 esac;;
 -jg) printf '___udivti3\n___udivmodti4\n';;
 --arch=x86_64)
   case "$CASE" in
   missing_symbol) printf '___udivti3 T 0 1\n';;
   wrong_symbol_type) printf '___udivti3 D 0 1\n___udivmodti4 T 1 1\n';;
   duplicate_symbol) printf '___udivti3 T 0 1\n___udivti3 T 1 1\n___udivmodti4 T 2 1\n';;
   *) printf '___udivti3 T 0 1\n___udivmodti4 T 1 1\n';;
   esac;;
 *) exit 9;;
esac
''',
        }
        for name, script in scripts.items():
            f = self.tools / name
            f.write_text(script)
            f.chmod(0o700)

    def verify(self, case="ok", digest=None, archive=None):
        env = dict(os.environ, PATH=str(self.tools) + ":" + os.environ["PATH"], CASE=case)
        return subprocess.run(["bash", str(VERIFY), str(archive or self.archive),
                               digest or self.digest], text=True, capture_output=True, env=env)

    def reject(self, case, message):
        result = self.verify(case)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(message, result.stderr)

    def test_metadata_acceptance_paths(self):
        # This is intentionally not an actual archive-acceptance claim;
        # the test doubles provide controlled command outputs only.
        self.assertEqual(self.verify().returncode, 0)
        self.assertEqual(self.verify("internal_undefined").returncode, 0)

    def test_wrong_digest_precedes_tools(self):
        result = self.verify(digest="0" * 64)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SHA256 mismatch", result.stderr)

    def test_bad_magic(self):
        self.archive.write_bytes(b"!<thin>\nnot an archive")
        result = self.verify(digest=hashlib.sha256(self.archive.read_bytes()).hexdigest())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("self-contained", result.stderr)

    def test_archive_members(self):
        self.reject("duplicate_member", "invalid, duplicate or unbounded")
        self.reject("bad_name", "invalid, duplicate or unbounded")

    def test_object_format(self):
        for case in ("wrong_arch", "wrong_subtype", "wrong_type", "missing_header"):
            with self.subTest(case=case):
                self.reject(case, "baseline x86_64 Mach-O relocatable")

    def test_symbol_requirements(self):
        for case in ("missing_symbol", "wrong_symbol_type", "duplicate_symbol"):
            with self.subTest(case=case):
                self.reject(case, "missing or ambiguous Darwin builtin text symbol")

    def test_external_imports(self):
        self.reject("net_undefined", "unexpected external dependency")
        self.reject("nm_failure", "cannot inspect undefined symbols")

    def test_no_relative_or_symlink_input(self):
        symlink = self.root / "link"
        symlink.symlink_to(self.archive)
        self.assertNotEqual(self.verify(archive=symlink).returncode, 0)
        self.assertNotEqual(self.verify(archive=Path("relative")).returncode, 0)


if __name__ == "__main__":
    unittest.main()
