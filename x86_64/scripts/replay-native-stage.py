#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Recheck saved native PID1 pre-exec stage evidence, without starting a VM.

Usage: python3 -B x86_64/scripts/replay-native-stage.py EVIDENCE_DIR [DIR ...]

Each directory must contain the original result.json, gdb-stop.log and
serial.log. The recorded SHA and native stop select an audited profile; the
existing parsers recompute the witness from the saved observations, not the
cached verdict. This checks internal consistency, not log provenance or a
fresh hardware/firmware authentication. No guest or package is executed.
"""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys

# Import our existing proof parsers without creating __pycache__ files.
sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location('stage', Path(__file__).resolve().with_name('qemu-stage-break.py'))
stage = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(stage)
LIMIT = 8 * 1024 * 1024


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def read_bounded(path):
    # Reject device files, FIFOs, symlinks, huge files and concurrent changes.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        before = os.fstat(f.fileno())
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= LIMIT,
                'evidence must be a nonempty bounded regular file: ' + path.name)
        data = f.read(before.st_size + 1)
        after = os.fstat(f.fileno())
        fields = ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
        require(len(data) == before.st_size and all(getattr(before, k) == getattr(after, k) for k in fields),
                'evidence changed during read: ' + path.name)
    return data.decode('utf-8', errors='replace')


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate evidence JSON key')
        result[key] = value
    return result


def compare(actual, recorded, label):
    # Canonical serialization preserves types (e.g. True != 1) and normalizes
    # tuples to the JSON arrays written by the captured-run controller.
    require(json.dumps(actual, sort_keys=True) == json.dumps(recorded, sort_keys=True),
            'recomputed ' + label + ' differs from saved verdict')


def replay(result, debugger, serial):
    require(isinstance(result, dict), 'result.json must be an object')
    require('failure' not in result and 'cleanup_error' not in result and
            result.get('marker') == 'XNUSTAGE:BREAKPOINT_REACHED' and
            type(result.get('qemu_exit')) is int and result['qemu_exit'] == 0 and
            result.get('qmp_block_devices') == [] and
            all(isinstance(result.get(k), dict) and result[k].get('running') is False
                for k in ('status_before_stop', 'status_after_stop')),
            'archived run is incomplete or does not show a clean stopped VM')
    fixture = result.get('exec_ramdisk_fixture')
    require(isinstance(fixture, dict), 'missing original executable fixture record')
    compare(stage.EXEC_RAMDISK_MANIFEST, fixture.get('generated_manifest'), 'fixture manifest')
    require(fixture.get('size') == 65536 and fixture.get('sha256') == stage.EXEC_RAMDISK_SHA256,
            'saved original fixture metadata mismatch')
    sha, symbol, qmp = (result.get(k) for k in ('kernel_sha256', 'symbol', 'registers'))
    require(isinstance(sha, str) and isinstance(symbol, str) and isinstance(qmp, str),
            'missing artifact SHA, symbol or QMP record')

    if symbol == stage.pid1.SYMBOL:
        profile = stage.pid1.profile_for(sha)
        key, addr = 'pid1_prewake_proof', profile.stop
        proof = stage.pid1.evidence(debugger, qmp, stage.debugger_observation, profile)
        host = stage.root_acceptance.prove(serial, proof) if profile.host_registration else None
        mode = 'prewake-registered' if profile.host_registration else 'prewake-original'
    elif symbol == stage.ring0.SYMBOL:
        require(sha == stage.ring0.SHA, 'wrong Ring0 artifact SHA')
        profile, key, addr = stage.pid1.ROOTS, 'pid1_ring0_proof', stage.ring0.STOP
        proof = stage.ring0.evidence(debugger, qmp, stage.debugger_observation)
        host = stage.root_acceptance.prove(serial, proof, ring0=True)
        mode = 'ring0'
    elif symbol == stage.ast.SYMBOL:
        profile = stage.ast.profile_for(sha)
        key, addr = 'pid1_ast_entry_proof', stage.ast.STOP
        proof = stage.ast.evidence(debugger, qmp, stage.debugger_observation, profile)
        host = stage.root_acceptance.prove(serial, proof, ast=True)
        stage.ast.require_corrected(proof, host, profile)
        mode = 'ast-corrected' if profile == stage.ast.FIXED else 'ast-original-diagnostic'
    elif symbol == stage.bsdinit.SYMBOL:
        require(sha == stage.bsdinit.SHA, 'wrong BSD entry artifact SHA')
        profile, key, addr = stage.bsdinit.PROFILE, 'pid1_bsdinit_entry_proof', stage.bsdinit.STOP
        proof = stage.bsdinit.evidence(debugger, qmp, stage.debugger_observation)
        host = stage.root_acceptance.prove(serial, proof, bsdinit=True)
        stage.bsdinit.require_bsdinit(proof, host)
        mode = 'bsdinit-entry'
    else:
        raise RuntimeError('unsupported archived PID1 stage')

    require(result.get('address') == hex(addr), 'saved breakpoint address does not match pinned profile')
    mockfs = stage.mockfs_stage_evidence(serial, debugger, qmp, addr, symbol, profile)
    require(mockfs['before_user_exec'] is True and proof['user_executed'] is False,
            'pre-exec witness missing')
    compare(mockfs, result.get('mockfs_proof'), 'MOCKFS proof')
    compare(proof, result.get(key), 'native PID1 proof')
    if host is not None:
        compare(host, result.get('host_root_acceptance'), 'host root proof')
    else:
        require('host_root_acceptance' not in result, 'unexpected host registration proof')
    summary = {'mode': mode, 'kernel_sha256': sha, 'stop': symbol, 'pid': proof['pid'],
               'user_executed': False, 'host_verified': host is not None}
    if host is not None:
        summary['host_generation'] = host['host_generation']
    if 'virtual_if' in proof:
        summary['virtual_if'] = proof['virtual_if']
    if 'ast_interrupt_assertion_would_pass' in proof:
        summary['ast_interrupt_assertion_would_pass'] = proof['ast_interrupt_assertion_would_pass']
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directories', nargs='+', type=Path)
    args = parser.parse_args(argv)
    ok = True
    for directory in args.directories:
        try:
            record = json.loads(read_bounded(directory / 'result.json'), object_pairs_hook=unique)
            result = replay(record, read_bounded(directory / 'gdb-stop.log'),
                            read_bounded(directory / 'serial.log'))
            print('REPLAY MATCH', directory, json.dumps(result, sort_keys=True))
        except (RuntimeError, ValueError, TypeError, KeyError, OSError, RecursionError) as exc:
            print(f'REPLAY INCOMPLETE {directory}: {exc}', file=sys.stderr)
            ok = False
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
