#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Synthetic integrity/argument fixture tests (not an Apple ABI proof)."""
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


REPO = Path(__file__).resolve().parents[2]
REPLAY = REPO / 'x86_64/scripts/linux/iig-replay.py'
spec = importlib.util.spec_from_file_location('iig_replay', REPLAY)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def digest(data):
    return hashlib.sha256(data).hexdigest()


class ReplayTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / 'source'
        self.bundle = self.root / 'bundle'
        self.output = self.root / 'obj'
        self.output.mkdir()
        self.manifest = {
            'schema': 1, 'xnu_tag': mod.TAG, 'source_revision': mod.SOURCE_REVISION,
            'architecture': 'X86_64', 'kernel_config': 'DEVELOPMENT',
            'workflow_run_id': '1234567', 'workflow_revision': 'a' * 40,
            'patches_sha256': {p.name: digest(p.read_bytes()) for p in (REPO / 'x86_64/patches').glob('0*.patch')},
            'source_tree_diff_sha256': 'c' * 64,
            'generator': {'xcode': 'Xcode 26.3\nBuild version fixture', 'sdk_version': '26.4',
                          'iig_version': 'DriverKit-123 Jan 1 fixture', 'iig_header_version': 'DriverKit-123',
                          'iig_path': '/Applications/Xcode_26.3.app/Contents/Developer/usr/bin/iig',
                          'iig_sha256': 'b' * 64},
            'entries': [],
        }
        for rel in mod.EXPECTED:
            stem = Path(rel).stem
            inp = self.source / rel
            inp.parent.mkdir(parents=True, exist_ok=True)
            inp.write_text(f'// synthetic definition fixture: {stem}\n')
            h_rel = rel.removesuffix('.iig') + '.h'
            c_rel = rel.removesuffix('.iig') + '.iig.cpp'
            h, c = self.bundle / h_rel, self.bundle / c_rel
            h.parent.mkdir(parents=True, exist_ok=True)
            # Textual validator fixtures only, never compiled or executed.
            h.write_text(f'/* iig(DriverKit-123) generated from {stem}.iig */\n'
                         f'#define {stem}_Methods \\\n virtual int Dispatch(IORPC rpc);\n' + '/* synthetic fixture */\n' * 30)
            c.write_text(f'/* iig(DriverKit-123 Jan 1 fixture) generated from {stem}.iig */\n'
                         f'#define IIG_IMPLEMENTATION {stem}.iig\nint {stem}::Dispatch(IORPC rpc) {{ return 1; }}\n'
                         + '/* synthetic fixture */\n' * 30)
            self.manifest['entries'].append({'input': rel, 'input_sha256': digest(inp.read_bytes()),
                                              'header': h_rel, 'header_sha256': digest(h.read_bytes()),
                                              'impl': c_rel, 'impl_sha256': digest(c.read_bytes())})
        self.save_manifest()

    def save_manifest(self):
        (self.bundle / 'manifest.json').write_text(json.dumps(self.manifest))

    def call(self, *args, status=0, env=None):
        proc = subprocess.run([sys.executable, '-B', str(REPLAY), *map(str, args)],
                              capture_output=True, text=True, timeout=5, env=env)
        self.assertEqual(proc.returncode, status, proc.stderr)
        return proc

    def verify(self, status=0):
        return self.call('--verify', self.source, self.bundle, status=status)

    def replay(self, rel, status=0, bad_target=None, bad_framework=False, changed_manifest=False):
        stem = Path(rel).stem
        driverkit = rel.startswith('iokit/DriverKit/')
        parent = self.output / ('DriverKit' if driverkit else 'Tests/TestServices')
        parent.mkdir(parents=True, exist_ok=True)
        header = bad_target or parent / (stem + '.h')
        impl = parent / (stem + '.iig.cpp' + ('' if driverkit else '.tmp'))
        extra = ['--framework-name', 'DriverKit'] if driverkit != bad_framework else []
        env = dict(os.environ, XNU_IIG_SOURCE=str(self.source), XNU_IIG_BUNDLE=str(self.bundle),
                   XNU_IIG_OUTPUT_ROOT=str(self.output),
                   XNU_IIG_MANIFEST_SHA256='f' * 64 if changed_manifest else digest((self.bundle / 'manifest.json').read_bytes()))
        self.call('--def', self.source / rel, '--header', header, '--impl', impl, *extra, '--',
                  '-x', 'c++', '-std=gnu++2b', '-D__IIG=1', '-DDRIVERKIT_PRIVATE=1',
                  '-DPRIVATE_WIFI_ONLY=1', '-DXNU_PLATFORM_MacOSX', status=status, env=env)
        return header, impl

    def test_artifact_and_replay(self):
        self.assertIn('19 IIG source/output pairs', self.verify().stdout)
        for rel in ('iokit/DriverKit/OSAction.iig', 'iokit/Tests/TestServices/TestDextRematch.iig'):
            h, c = self.replay(rel)
            entry = next(x for x in self.manifest['entries'] if x['input'] == rel)
            self.assertEqual(h.read_bytes(), (self.bundle / entry['header']).read_bytes())
            self.assertEqual(c.read_bytes(), (self.bundle / entry['impl']).read_bytes())

    def test_input_hash(self):
        (self.source / mod.EXPECTED[0]).write_text('changed')
        self.assertIn('definition changed', self.verify(status=2).stderr)

    def test_output_hash(self):
        path = self.bundle / self.manifest['entries'][0]['header']
        path.write_text('wrong')
        self.assertIn('digest mismatch', self.verify(status=2).stderr)

    def test_extra_file(self):
        (self.bundle / 'SDK.bin').write_bytes(b'wrong')
        self.assertIn('additional files', self.verify(status=2).stderr)

    def test_symlink(self):
        path = self.bundle / self.manifest['entries'][0]['header']
        path.unlink()
        path.symlink_to(self.source / mod.EXPECTED[0])
        self.assertIn('symlink', self.verify(status=2).stderr)

    def test_expected_pair_count(self):
        self.manifest['entries'].pop()
        self.save_manifest()
        self.assertIn('19 generated pairs', self.verify(status=2).stderr)

    def test_path_escape(self):
        self.manifest['entries'][0]['header'] = '../other.h'
        self.save_manifest()
        self.assertIn('unexpected output paths', self.verify(status=2).stderr)

    def test_patches(self):
        first = next(iter(self.manifest['patches_sha256']))
        self.manifest['patches_sha256'][first] = 'f' * 64
        self.save_manifest()
        self.assertIn('patch hashes differ', self.verify(status=2).stderr)

    def test_placeholder_even_with_matching_hash(self):
        entry = self.manifest['entries'][0]
        f = self.bundle / entry['impl']
        f.write_text('/* iig(iig-linux) generated from raw */\n/* implementation generation is intentionally minimal */')
        entry['impl_sha256'] = digest(f.read_bytes())
        self.save_manifest()
        self.verify(status=2)

    def test_native_version_not_xcode_artifact(self):
        self.manifest['generator']['iig_version'] = 'DriverKit-123 portable fixture'
        self.save_manifest()
        self.assertIn('native portable IIG', self.verify(status=2).stderr)

    def test_replay_rejects_output_escape_and_wrong_framework(self):
        self.replay('iokit/DriverKit/OSAction.iig', status=2, bad_target=self.root / 'OSAction.h')
        self.assertFalse((self.root / 'OSAction.h').exists())
        self.replay('iokit/DriverKit/OSAction.iig', status=2, bad_framework=True)
        self.replay('iokit/DriverKit/OSAction.iig', status=2, changed_manifest=True)


if __name__ == '__main__':
    unittest.main()
