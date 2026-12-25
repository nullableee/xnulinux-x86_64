#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure host tests of the exact calendar evidence oracle; no QEMU."""
from pathlib import Path
import runpy

m = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                       "scripts/linux/native_calendar_evidence.py"))
check, parse, capture = (m[k] for k in
                          ("verify_calendar", "parse_clock_records", "capture_host_time"))
NS = m["NS"]
epoch = 1_798_000_000
start = dict(utc_ns=epoch * NS, monotonic_before_ns=NS,
             monotonic_after_ns=NS + 1000)
stopped = dict(utc_ns=(epoch + 67) * NS, monotonic_before_ns=68 * NS,
               monotonic_after_ns=68 * NS + 1000)

assert check(start, stopped, epoch + 66, 500_000)["calendar_age_at_stop_ns"] == NS // 2
assert check(start, stopped, epoch + 67, 0)["guest_utc_ns"] == stopped["utc_ns"]
assert check(start, stopped, epoch + 69, 0)["calendar_age_at_stop_ns"] == -2 * NS
assert check(start, stopped, epoch + 57, 0)["calendar_age_at_stop_ns"] == 10 * NS
assert parse("other=8\nclock_boottime=1798000066\nclock_boottime_usec=500000\n") == (
    1798000066, 500000)
assert set(capture()) == set(start)

bad = [
    (start, stopped, 0, 0), (start, stopped, -1, 0),
    (start, stopped, epoch + 66, 1_000_000), (start, stopped, epoch + 66, -1),
    (start, stopped, epoch + 66, True), (start, stopped, True, 0),
    (start, stopped, 1 << 64, 0),
    (start, stopped, epoch - 3, 0),
    (start, stopped, epoch + 69, 1),
    (start, stopped, epoch + 56, 999_999),
    (start, stopped, epoch + 10, 0),
    (start, dict(stopped, utc_ns=stopped["utc_ns"] + NS), epoch + 66, 0),
    (start, dict(stopped, utc_ns=start["utc_ns"] - 1), epoch + 66, 0),
    (start, dict(stopped, monotonic_before_ns=0), epoch + 66, 0),
    (start, dict(stopped, monotonic_after_ns=stopped["monotonic_before_ns"] - 1),
     epoch + 66, 0),
    (dict(start, monotonic_after_ns=start["monotonic_before_ns"] + 50_000_001),
     stopped, epoch + 66, 0),
    (start, dict(stopped, monotonic_before_ns=200 * NS,
                 monotonic_after_ns=200 * NS), epoch + 66, 0),
    (dict(start, utc_ns=False), stopped, epoch + 66, 0),
    (dict(start, extra=0), stopped, epoch + 66, 0),
]
for case in bad:
    try:
        check(*case)
    except ValueError:
        pass
    else:
        raise AssertionError(f"invalid calendar evidence accepted: {case!r}")

records = [
    "", "clock_boottime=1", "clock_boottime_usec=0",
    "clock_boottime=-1\nclock_boottime_usec=0",
    "clock_boottime=1\nclock_boottime_usec=+0",
    "clock_boottime=1\nclock_boottime_usec=0x1",
    "clock_boottime=1\nclock_boottime_usec=0\nclock_boottime=2",
    "clock_boottime=1\nclock_boottime_usec=0\nclock_boottime_usec=1",
    "clock_boottime=123456789012345678901\nclock_boottime_usec=0",
    "clock_boottime=1\nclock_boottime_usec=0 trailing",
]
for text in records:
    try:
        parse(text)
    except ValueError:
        pass
    else:
        raise AssertionError(f"invalid clock records accepted: {text!r}")
print(f"PASS: calendar scalar/host bracket and exact record oracle; "
      f"{len(bad) + len(records)} negatives; no VM or RTC publication")
