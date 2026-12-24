# SPDX-License-Identifier: MIT
"""Offline tests: synthesize records in the exact FKI file format."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / 'scripts' / 'summarize-boot-trace.py'


def run(data, *args):
    return subprocess.run([sys.executable, str(TOOL), '-', '--json', *args],
                          input=data, capture_output=True, text=True)


class TraceTests(unittest.TestCase):
    def test_only_latest_build_even_if_old_one_reached_kprintf(self):
        data = ('fki-x86: BUILD v2 old\n'
                'upcall#44 call=998 ret=0x12 kp=[kprintf initialized\n]\n'
                'fki-x86: BUILD v3 new\n'
                'phase: 75 upcall_hook arg=0x0 tag=0x48 stage=3 ring=1/0 dropped=2\n'
                'upcall#78 call=1001 ret=0x12 a1=0x48 a2=0x0\n')
        p = run(data, '--require-kprintf')
        self.assertEqual(p.returncode, 1)
        result = json.loads(p.stdout)
        self.assertEqual((result['last_site'], result['phase'], result['phase_sample_tag'],
                          result['dropped'], result['build_markers_seen']), (72, 75, 72, 2, 2))
        self.assertIsNone(result['last_site_done'])

    def test_pre_call_tag_or_spurious_message_is_not_success(self):
        data = ('fki-x86: BUILD v3\n'
                'upcall#13 call=1001 ret=0x12 a1=0x51 a2=0x0\nsite tag done a1=0x51\n'
                'upcall#55 call=123 ret=0x12 a1=0x42 a2=0x0\n'
                'upcall#99 call=998 ret=0x12 kp=[kprintf initialized_elsewhere]\n')
        p = run(data, '--require-kprintf')
        self.assertEqual(p.returncode, 1)
        result = json.loads(p.stdout)
        self.assertEqual((result['last_site'], result['last_site_done']), (81, 81))

    def test_fragment_requires_opt_in_and_matching_upcall(self):
        data = 'upcall#1 call=998 ret=0xa kp=[kprintf initialized\n]\n'
        self.assertEqual(run(data).returncode, 2)
        p = run(data, '--fragment', '--require-kprintf')
        self.assertEqual(p.returncode, 0)
        self.assertTrue(json.loads(p.stdout)['kprintf_initialized'])

    def test_old_phase_without_v3_drop_count(self):
        data = 'fki-x86: BUILD v2\nphase: 40 host_hook arg=0x0 tag=0x48 stage=1 ring=2/1\n'
        result = json.loads(run(data).stdout)
        self.assertEqual(result['hook_stage'], 1)
        self.assertIsNone(result['dropped'])


if __name__ == '__main__':
    unittest.main()
