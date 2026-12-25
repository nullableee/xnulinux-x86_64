#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Pure regression for the private opt-in config staging, no build."""
import importlib.util
import pathlib
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("stage_mockfs", pathlib.Path(__file__).with_name("stage-mockfs-config.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class StageMockFS(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = pathlib.Path(self.tmp.name)
        self.src, self.dst = base / "source", base / "private"
        self.src.mkdir()
        (self.src / "MASTER").write_bytes(b"options\tMOCKFS\t# <mockfs>\noptions OTHER\n")
        (self.src / "MASTER.x86_64").write_bytes(b"# FILESYS_BASE = [ devfs ]\n#  FILESYS_DEV =    [ FILESYS_BASE config_iocount_trace ]\n# DEVELOPMENT = [ FILESYS_DEV ]\n# RELEASE = [ FILESYS_BASE ]\n")
        (self.src / "MASTER.arm64").write_bytes(b"# no change\n")
        (self.src / "other.exports").write_bytes(b"not a MASTER\n")

    def tearDown(self):
        self.tmp.cleanup()

    def test_exact_change_only(self):
        old = {p.name:p.read_bytes() for p in self.src.iterdir()}
        hashes = module.stage(self.src, self.dst)
        new = {p.name:p.read_bytes() for p in self.dst.iterdir()}
        self.assertEqual(set(new), {"MASTER", "MASTER.x86_64", "MASTER.arm64"})
        self.assertEqual(new["MASTER.x86_64"], old["MASTER.x86_64"].replace(b"config_iocount_trace ]", b"config_iocount_trace mockfs ]"))
        for name in ("MASTER", "MASTER.arm64"):
            self.assertEqual(new[name], old[name])
            self.assertEqual(hashes["input_sha256"][name], hashes["staged_sha256"][name])
        self.assertNotEqual(hashes["input_sha256"]["MASTER.x86_64"], hashes["staged_sha256"]["MASTER.x86_64"])
        self.assertEqual({p.name:p.read_bytes() for p in self.src.iterdir()}, old)
        with self.assertRaises(FileExistsError): module.stage(self.src, self.dst)

    def test_fat_diag_private_config_only(self):
        master = self.src / "MASTER"
        master.write_bytes(master.read_bytes() + b"options XNUFATDIAG # <xnufatdiag>\n")
        old = {p.name:p.read_bytes() for p in self.src.iterdir()}
        hashes = module.stage(self.src, self.dst, fat_diag=True)
        new = {p.name:p.read_bytes() for p in self.dst.iterdir()}
        self.assertEqual(new["MASTER.x86_64"], old["MASTER.x86_64"].replace(
            b"config_iocount_trace ]", b"config_iocount_trace mockfs xnufatdiag ]"))
        self.assertEqual(new["MASTER"], old["MASTER"])
        self.assertEqual(hashes["input_sha256"]["MASTER"], hashes["staged_sha256"]["MASTER"])
        self.assertEqual({p.name:p.read_bytes() for p in self.src.iterdir()}, old)
        other = self.dst.with_name("ordinary-mockfs")
        module.stage(self.src, other)
        self.assertNotIn(b"xnufatdiag", (other / "MASTER.x86_64").read_bytes())

    def test_fat_diag_missing_or_preselected_option_rejected(self):
        with self.assertRaises(ValueError):
            module.stage(self.src, self.dst, fat_diag=True)
        master = self.src / "MASTER"
        master.write_bytes(master.read_bytes() + b"options XNUFATDIAG # <xnufatdiag>\n")
        x86 = self.src / "MASTER.x86_64"
        x86.write_bytes(x86.read_bytes().replace(b"config_iocount_trace ]", b"config_iocount_trace xnufatdiag ]"))
        with self.assertRaises(ValueError):
            module.stage(self.src, self.dst, fat_diag=True)
        self.assertFalse(self.dst.exists())

    def test_macho_diag_requires_both_options_and_is_private(self):
        master = self.src / "MASTER"
        master.write_bytes(master.read_bytes() + b"options XNUFATDIAG # <xnufatdiag>\n")
        with self.assertRaisesRegex(ValueError, "XNUMACHODIAG"):
            module.stage(self.src, self.dst, macho_diag=True)
        master.write_bytes(master.read_bytes() + b"options XNUMACHODIAG # <xnumachodiag>\n")
        with self.assertRaisesRegex(ValueError, "only one"):
            module.stage(self.src, self.dst, fat_diag=True, macho_diag=True)
        x86 = self.src / "MASTER.x86_64"
        original = x86.read_bytes()
        module.stage(self.src, self.dst, macho_diag=True)
        self.assertEqual((self.dst / x86.name).read_bytes(), original.replace(
            b"config_iocount_trace ]", b"config_iocount_trace mockfs xnufatdiag xnumachodiag ]"))
        self.assertEqual(x86.read_bytes(), original)
        fat = self.dst.with_name("fat")
        module.stage(self.src, fat, fat_diag=True)
        self.assertNotIn(b"xnumachodiag", (fat / x86.name).read_bytes())
        x86.write_bytes(original.replace(
            b"config_iocount_trace ]", b"config_iocount_trace xnumachodiag ]"))
        with self.assertRaisesRegex(ValueError, "FILESYS_DEV"):
            module.stage(self.src, self.dst.with_name("other"), macho_diag=True)

    def test_reject_ambiguous_or_already_enabled(self):
        p = self.src / "MASTER.x86_64"
        orig = p.read_bytes()
        p.write_bytes(orig + b"# FILESYS_DEV = [ FILESYS_BASE ]\n")
        with self.assertRaises(ValueError): module.stage(self.src, self.dst)
        p.write_bytes(orig.replace(b"config_iocount_trace ]", b"config_iocount_trace mockfs ]"))
        with self.assertRaises(ValueError): module.stage(self.src, self.dst)
        self.assertFalse(self.dst.exists())

    def test_reject_source_target_and_symlink(self):
        with self.assertRaises(ValueError): module.stage(self.src, self.src / "child")
        (self.src / "MASTER.symlink").symlink_to(self.src / "MASTER")
        with self.assertRaises(ValueError): module.stage(self.src, self.dst)
        self.assertFalse(self.dst.exists())


if __name__ == "__main__":
    unittest.main()
