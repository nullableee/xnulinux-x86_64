#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Synthetic-only tests for opt-in private firehose staging (no real archive)."""
import dataclasses
import hashlib
import pathlib
import runpy
import tempfile
import unittest

m = runpy.run_path(str(pathlib.Path(__file__).with_name("stage-private-firehose.py")))
P = pathlib.Path


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = P(self.temp.name)
        self.src, self.dest = self.root / "source", self.root / "new-source"
        self.header, self.archive = self.root / "candidate-header", self.root / "candidate-archive"
        self.staged = self.root / "staged.a"
        old = b"original synthetic stub marker\n"
        new = b"original synthetic replacement marker\n"
        # This is deliberately not a kernel archive; tests exercise hash,
        # bounded copy and archive magic, never link or execute anything.
        data = b"!<arch>\n" + b"original synthetic archive fixture"
        self.pin = m["Profile"](sha(old), sha(new), len(new), sha(data), len(data))
        files = {
            "config/MASTER.x86_64": b"original synthetic config\n",
            "makedefs/MakeInc.cmd": b"original command config\n",
            m["MAKEDEF"]: (b"# comment: -lfirehose_kernel\n"
                           b"LD_KERNEL_ARCHIVES = $(LDFLAGS_KERNEL_SDK)\n"
                           b"LD_KERNEL_ARCHIVES += -lother_library\n"),
            "libkern/os/log.c": b"/* synthetic identity marker */\n",
            "bsd/kern/subr_log.c": b"/* synthetic identity marker */\n",
            "libkern/c++/OSKext.cpp": b"/* synthetic identity marker */\n",
            m["HEADER"]: old,
            "original-security-stage-receipt.json": b'{"test":"unchanged"}\n',
        }
        for rel, blob in files.items():
            f = self.src / rel
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(blob)
        self.header.write_bytes(new)
        self.archive.write_bytes(data)
        self.before = m["snapshot"](self.src)
        self.source_sha = m["fingerprint"](self.before)

    def invoke(self, **kw):
        return m["stage"](self.src, kw.get("header", self.header),
                          kw.get("archive", self.archive), kw.get("dest", self.dest),
                          kw.get("staged", self.staged), kw.get("source_sha", self.source_sha),
                          pin=kw.get("pin", self.pin))

    def reject(self, **kw):
        with self.assertRaises((ValueError, OSError)):
            self.invoke(**kw)

    def repin(self):
        return m["fingerprint"](m["snapshot"](self.src))

    def test_only_two_source_changes_and_absolute_archive(self):
        receipt = self.invoke()
        self.assertTrue(receipt["compile_link_inputs_only"])
        self.assertFalse(receipt["runtime_proven"])
        self.assertEqual(receipt["changed_files"], sorted((m["HEADER"], m["MAKEDEF"])))
        self.assertEqual(m["snapshot"](self.src), self.before)
        after = m["snapshot"](self.dest)
        self.assertEqual(set(after), set(self.before))
        changed = {key for key, row in after.items() if row != self.before[key]}
        self.assertEqual(changed, {m["HEADER"], m["MAKEDEF"]})
        self.assertEqual((self.dest / m["HEADER"]).read_bytes(), self.header.read_bytes())
        definition = (self.dest / m["MAKEDEF"]).read_text()
        self.assertIn("LD_KERNEL_ARCHIVES = $(LDFLAGS_KERNEL_SDK) -Wl," + str(self.staged), definition)
        self.assertIn("LD_KERNEL_ARCHIVES += -lother_library", definition)
        self.assertEqual(definition.count(str(self.staged)), 1)
        self.assertEqual(self.staged.read_bytes(), self.archive.read_bytes())
        self.assertEqual(m["fingerprint"](after), receipt["staged_source_sha256"])
        self.assertNotIn(str(self.root), str(receipt))
        self.reject()
        self.assertEqual(m["snapshot"](self.dest), after)

    def test_bad_source_pin(self):
        self.reject(source_sha="1" * 64)
        self.assertFalse(self.dest.exists())

    def test_bad_header(self):
        self.header.write_bytes(b"tampered")
        self.reject()
        self.assertFalse(self.dest.exists())

    def test_bad_archive(self):
        self.archive.write_bytes(b"tampered")
        self.reject()
        self.assertFalse(self.dest.exists())

    def test_wrong_magic_even_if_digest_matches(self):
        data = b"not archive"
        self.archive.write_bytes(data)
        self.reject(pin=dataclasses.replace(self.pin, archive=sha(data), archive_size=len(data)))
        self.assertFalse(self.dest.exists())

    def test_wrong_prior_stub_even_if_source_repinned(self):
        (self.src / m["HEADER"]).write_bytes(b"not original stub")
        self.reject(source_sha=self.repin())
        self.assertFalse(self.dest.exists())

    def test_duplicate_archive_default_even_if_source_repinned(self):
        f = self.src / m["MAKEDEF"]
        f.write_bytes(f.read_bytes() + m["STOCK_ARCHIVES"])
        self.reject(source_sha=self.repin())
        self.assertFalse(self.dest.exists())

    def test_preexisting_firehose_selection(self):
        f = self.src / m["MAKEDEF"]
        f.write_bytes(f.read_bytes() + b"LD_KERNEL_ARCHIVES += -lfirehose_kernel\n")
        self.reject(source_sha=self.repin())
        self.assertFalse(self.dest.exists())

    def test_symlink_inputs_and_output(self):
        symlink = self.root / "header-link"
        symlink.symlink_to(self.header)
        self.reject(header=symlink)
        self.dest.symlink_to(self.src)
        self.reject()
        self.assertEqual(m["snapshot"](self.src), self.before)

    def test_existing_archive_not_overwritten(self):
        self.staged.write_bytes(b"already here")
        self.reject()
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.staged.read_bytes(), b"already here")

    def test_output_overlap_and_special_link_path(self):
        self.reject(dest=self.src / "new")
        self.reject(staged=self.root / "bad comma,a")
        self.reject(staged=self.dest / "new.a")
        self.assertFalse(self.dest.exists())

    def test_no_private_outputs_in_git_checkout(self):
        git = self.root / "checkout"
        git.mkdir()
        (git / ".git").mkdir()
        self.reject(dest=git / "stage")
        self.assertFalse((git / "stage").exists())


if __name__ == "__main__":
    unittest.main()
