#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
import plistlib
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


PLUTIL = Path(__file__).resolve().parents[1] / 'scripts/linux/plutil.py'


class PlutilTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / 'input.plist'
        self.data = {
            'CFBundleVersion': '25.5.0', 'SymbolsSets': [
                {'Symbols': [{'SymbolName': '_demo'}, {'AliasTarget': '_other'}],
                 'Data': b'\x00\x01\xff', 'Bool': True, 'Num': 1234,
                 'Unicode': 'тест'}],
            'WeakRefFallbackSymbol': {'SymbolName': '_gOSKextUnresolved'},
        }
        self.source.write_bytes(plistlib.dumps(self.data, sort_keys=False))

    def invoke(self, *args, status=0):
        proc = subprocess.run([sys.executable, str(PLUTIL), *map(str, args)],
                              capture_output=True, text=True, timeout=5)
        self.assertEqual(proc.returncode, status, proc.stderr)
        return proc

    def test_lint(self):
        self.assertIn('OK', self.invoke('-lint', self.source).stdout)
        self.assertEqual(self.invoke('-lint', '-s', self.source).stdout, '')

    def test_convert_in_place(self):
        self.source.chmod(0o640)
        self.invoke('-convert', 'binary1', '-s', self.source)
        binary = self.source.read_bytes()
        self.assertTrue(binary.startswith(b'bplist00'))
        self.assertEqual(plistlib.loads(binary), self.data)
        self.assertEqual(stat.S_IMODE(self.source.stat().st_mode), 0o640)
        self.invoke('-lint', '-s', self.source)

    def test_convert_output(self):
        output = self.root / 'out.plist'
        before = self.source.read_bytes()
        self.invoke('-convert', 'binary1', '-o', output, self.source)
        self.assertEqual(self.source.read_bytes(), before)
        self.assertEqual(plistlib.loads(output.read_bytes()), self.data)
        self.invoke('-convert', 'binary1', '-o', output, output)
        self.assertEqual(plistlib.loads(output.read_bytes()), self.data)

    def test_failure_leaves_previous_files(self):
        output = self.root / 'out.plist'
        output.write_bytes(b'previous')
        self.source.write_bytes(b'invalid xml')
        self.invoke('-lint', '-s', self.source, status=1)
        self.invoke('-convert', 'binary1', '-o', output, self.source, status=1)
        self.assertEqual(output.read_bytes(), b'previous')
        self.invoke('-convert', 'binary1', '-s', self.source, status=1)
        self.assertEqual(self.source.read_bytes(), b'invalid xml')

    def test_duplicate_keys(self):
        self.source.write_bytes(b'<?xml version="1.0"?><plist version="1.0"><dict>'
                                b'<key>duplicate</key><string>a</string>'
                                b'<key>duplicate</key><string>b</string></dict></plist>')
        self.assertIn('duplicate plist key', self.invoke('-lint', self.source, status=1).stderr)

    def test_extract(self):
        self.assertEqual(self.invoke('-extract', 'CFBundleVersion', 'raw', '-n', self.source).stdout, '25.5.0')
        self.assertEqual(self.invoke('-extract', 'CFBundleVersion', 'raw', self.source).stdout, '25.5.0\n')
        self.invoke('-extract', 'NoSuchKey', 'raw', self.source, status=2)

    def test_strict_operations(self):
        self.invoke('-convert', 'xml1', self.source, status=2)
        self.invoke('-lint', '-bogus', self.source, status=2)
        self.invoke('-convert', 'binary1', '-o', status=2)
        self.invoke('-extract', 'CFBundleVersion', 'json1', self.source, status=2)

    def test_reject_symlink_output(self):
        output = self.root / 'out.plist'
        output.symlink_to(self.source)
        before = self.source.read_bytes()
        self.invoke('-convert', 'binary1', '-o', output, self.source, status=1)
        self.assertTrue(output.is_symlink())
        self.assertEqual(self.source.read_bytes(), before)


if __name__ == '__main__':
    unittest.main()
