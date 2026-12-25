#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic offline replay integration tests (no VM, package, logs or writes)."""

import copy
import importlib.util
import json
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
from test_qemu_pid1_bsdinit_entry import sample, serial, lifecycle
from test_qemu_pid1_ast_entry import sample as ast_sample

spec = importlib.util.spec_from_file_location('replay', Path(__file__).resolve().parents[1] / 'scripts/replay-native-stage.py')
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
h = mod.stage


def fixture(ast=False):
    # Reuse the synthetic native proof samples and add the original host-read
    # and direct MOCKFS witnesses as in test_qemu_stage_break.py.
    if ast:
        _, qmp, debug = ast_sample()
        width = 2 * h.ast.FIELDS['VIRTUAL_IF']
        debug = debug.replace(f'XNUSTAGE:ASTENTRY_VIRTUAL_IF 0x{0:0{width}x}',
                              f'XNUSTAGE:ASTENTRY_VIRTUAL_IF 0x{1:0{width}x}')
        profile, symbol, addr, key = h.ast.OLD, h.ast.SYMBOL, h.ast.STOP, 'pid1_ast_entry_proof'
        proof = h.ast.evidence(debug, qmp, h.debugger_observation, profile)
        mode = {'ast': True}
    else:
        _, qmp, debug = sample()
        profile, symbol, addr, key = h.bsdinit.PROFILE, h.bsdinit.SYMBOL, h.bsdinit.STOP, 'pid1_bsdinit_entry_proof'
        proof = h.bsdinit.evidence(debug, qmp, h.debugger_observation)
        mode = {'bsdinit': True}
    ptr = 0xffffff903ea00000
    values = {'VERIFIED': 1, 'ROOTVNODE': ptr, 'MOUNT': ptr + 0x10000, 'DEVVP': ptr + 0x20000,
              'FLAGS': 0x4001, 'FSTYPE': 0x6d6f636b, 'VNODE_TYPE': 2, 'ROOTDEV': 0x01000000,
              'LIVE_ROOTVNODE': ptr, 'LIVE_ROOTVP': ptr + 0x20000, 'LIVE_MOUNT': ptr + 0x10000,
              'LIVE_ROOTDEV': 0x01000000, 'LIVE_ROOTDEVICE': 0x0030646d}
    debug += '\n' + '\n'.join(f'XNUSTAGE:MOCKFS_{n} 0x{values[n]:0{w*2}x}'
                              for n, _, w in h.MOCKFS_FIELDS) + '\nXNUSTAGE:BREAKPOINT_REACHED\n'
    logs = ('XNUSMOKE:REAL_EXEC_FIXTURE_BEGIN\n'
            '[   63.817812][    T1] upcall: call=995 a1=0x8 a2=0x0 preempt=0x0 nmi=0 irqoff=0\n'
            '[   63.822225][    T1] upcall: call=994 a1=0x0 a2=0x200 preempt=0x0 nmi=0 irqoff=0\n'
            + serial(lifecycle()))
    record = {'kernel_sha256': profile.sha, 'symbol': symbol, 'address': hex(addr),
              'marker': 'XNUSTAGE:BREAKPOINT_REACHED', 'qemu_exit': 0,
              'status_before_stop': {'running': False}, 'status_after_stop': {'running': False},
              'registers': qmp, 'qmp_block_devices': [],
              'exec_ramdisk_fixture': {'size': 65536, 'sha256': h.EXEC_RAMDISK_SHA256,
                                       'generated_manifest': h.EXEC_RAMDISK_MANIFEST},
              'mockfs_proof': h.mockfs_stage_evidence(logs, debug, qmp, addr, symbol, profile),
              key: proof, 'host_root_acceptance': h.root_acceptance.prove(logs, proof, **mode)}
    return json.loads(json.dumps(record)), debug, logs


class ReplayTests(unittest.TestCase):
    def test_exact_saved_bsd_entry(self):
        record, debug, logs = fixture()
        result = mod.replay(record, debug, logs)
        self.assertEqual((result['mode'], result['pid'], result['host_generation']), ('bsdinit-entry', 1, 1))
        self.assertFalse(result['user_executed'])

    def test_old_ast_retains_diagnostic(self):
        record, debug, logs = fixture(ast=True)
        result = mod.replay(record, debug, logs)
        self.assertEqual(result['mode'], 'ast-original-diagnostic')
        self.assertFalse(result['ast_interrupt_assertion_would_pass'])

    def test_reject_incomplete_or_wrong_profile(self):
        record, debug, logs = fixture()
        for change in ({'failure': 'timeout'}, {'cleanup_error': 'error'}, {'qemu_exit': False},
                       {'status_before_stop': {'running': True}}, {'qmp_block_devices': ['disk']},
                       {'kernel_sha256': '0' * 64}, {'address': '0x1'}, {'symbol': '_load_init_program'}):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                mod.replay({**record, **change}, debug, logs)

    def test_reject_cached_proof_or_witness_tamper(self):
        record, debug, logs = fixture()
        for key in ('mockfs_proof', 'pid1_bsdinit_entry_proof', 'host_root_acceptance'):
            bad = copy.deepcopy(record)
            bad[key]['invented_claim'] = True
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, 'differs from saved verdict'):
                mod.replay(bad, debug, logs)
        with self.assertRaises(RuntimeError):
            mod.replay(record, debug + '\nXNUSTAGE:BREAKPOINT_REACHED', logs)
        with self.assertRaises(RuntimeError):
            mod.replay(record, debug, logs.replace('generation=1', 'generation=2'))
        with self.assertRaises(RuntimeError):
            mod.replay(record, debug, logs + '\nXNUSMOKE:REAL_LOAD_RETURN errno=125')

    def test_duplicate_json_and_nonregular_file(self):
        with self.assertRaisesRegex(RuntimeError, 'duplicate'):
            json.loads('{"x":1,"x":2}', object_pairs_hook=mod.unique)
        with self.assertRaisesRegex(RuntimeError, 'regular file'):
            mod.read_bounded(Path('/dev/null'))


if __name__ == '__main__':
    unittest.main(verbosity=2)
