#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Summarize observed x86_64 early-boot markers; never load a module."""
import argparse
import json
import re
import sys
from pathlib import Path


BUILD = re.compile(r"^fki-x86: BUILD ([ -~]{1,120})$")
TAG = re.compile(r"^upcall#\d+ call=1001 ret=0x[0-9a-fA-F]+ a1=(0x[0-9a-fA-F]+) a2=")
DONE = re.compile(r"^site tag done a1=(0x[0-9a-fA-F]+)\s*$")
# A format string delivered to the hook (not merely the SITE_TAG before the call).
KPRINTF = re.compile(r"^upcall#\d+ call=998 ret=0x[0-9a-fA-F]+ kp=\[kprintf initialized(?:\]|\s*$)")
PHASE = re.compile(r"^phase: (\d+) (\w+)\b")
# Phase snapshots are sampled asynchronously and can precede older drained ring
# lines in the file. Do NOT infer a total execution order across these sources.
KNOWN = {
    71: "lldt returned", 72: "ltr returned (inside cpu_desc_load)",
    66: "cpu_desc_load returned", 83: "cpu_syscall_init entry",
    8: "cpu_syscall_init returned", 76: "i386_init entry",
    81: "before kprintf initialized (call not yet observed)",
}


def empty():
    return dict(build=None, last_site=None, last_site_done=None,
                phase=None, phase_name=None, phase_sample_tag=None, hook_stage=None,
                dropped=None, kprintf_initialized=False)


def analyse(lines, fragment=False):
    result = empty()
    builds = 0
    for raw in lines:
        line = raw.rstrip('\r\n')
        if match := BUILD.fullmatch(line):
            builds += 1
            result = empty()
            result['build'] = match[1]
            continue
        if not (builds or fragment):
            continue
        if match := TAG.match(line):
            result['last_site'] = int(match[1], 16)
        elif match := DONE.match(line):
            result['last_site_done'] = int(match[1], 16)
        elif KPRINTF.match(line):
            result['kprintf_initialized'] = True
        elif match := PHASE.match(line):
            result['phase'], result['phase_name'] = int(match[1]), match[2]
            fields = dict(re.findall(r"\b(tag|stage|dropped)=(0x[0-9a-fA-F]+|[0-9]+)\b", line))
            for field, key in [('tag', 'phase_sample_tag'), ('stage', 'hook_stage'), ('dropped', 'dropped')]:
                result[key] = int(fields[field], 0) if field in fields else None
    result['build_markers_seen'] = builds
    return result


def display(result):
    def describe(tag):
        if tag is None:
            return 'not observed'
        extra = KNOWN.get(tag)
        return f'{tag:#x} ({tag})' + (f': {extra}' if extra else '')
    print('Build:', result['build'] or 'unknown (fragment)')
    print('Last SITE_TAG entry:', describe(result['last_site']))
    print('Last SITE_TAG handler completion marker:', describe(result['last_site_done']))
    if result['phase'] is not None:
        print(f"Last sampled phase: {result['phase']} {result['phase_name']}; "
              f"sample tag={result['phase_sample_tag']}, hook stage={result['hook_stage']}, "
              f"ring drops={result['dropped']}")
    print('kprintf initialized upcall:', 'observed' if result['kprintf_initialized'] else 'not observed')
    print('Absent records do not identify a fault. This is not a macOS boot verdict.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('log', help='Readable xnu-boot.log or - to read stdin')
    parser.add_argument('--fragment', action='store_true',
                        help='Allow a known single-run fragment without BUILD (normally refused)')
    parser.add_argument('--json', action='store_true', help='Output observed evidence as JSON')
    parser.add_argument('--require-kprintf', action='store_true',
                        help='Exit 1 unless the kprintf initialized upcall is present')
    args = parser.parse_args()
    if args.log == '-':
        result = analyse(sys.stdin, args.fragment)
    else:
        try:
            with Path(args.log).open(encoding='utf-8', errors='replace') as stream:
                result = analyse(stream, args.fragment)
        except OSError as exc:
            parser.exit(2, f'{exc}\n')
    if not result['build_markers_seen'] and not args.fragment:
        parser.exit(2, 'No BUILD marker. Refusing to combine unidentified runs; '
                    'use --fragment only for a known single-run excerpt.\n')
    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        display(result)
    return int(args.require_kprintf and not result['kprintf_initialized'])


if __name__ == '__main__':
    sys.exit(main())
