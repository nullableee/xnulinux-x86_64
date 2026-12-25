#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Validate a narrow read-only calendar observation, not an RTC service.

A controller samples the external host before its isolated VM starts and
after its *existing* terminal hardware stop, then reads exactly the
stock uint64_t clock_boottime and uint32_t clock_boottime_usec. This
module validates only the supplied scalar evidence. No emulator, kernel
module, debugger, guest calls, writes or guest addresses are used here.
"""
import re
import time

NS = 1_000_000_000
MAX_SAMPLE_WIDTH_NS = 50_000_000
MAX_BRACKET_NS = 125 * NS
MAX_HOST_STEP_NS = 250_000_000
# The emulated RTC can quantize to whole seconds and the guest clocks
# need not share the exact external host epoch sample.
RTC_TOLERANCE_NS = 2 * NS
# In the retained data-only profile calendar initialization precedes the
# terminal by well below a second. Fail closed if that sample is stale.
MAX_CALENDAR_AGE_NS = 10 * NS


def need(ok, why):
    if not ok:
        raise ValueError(why)


def capture_host_time():
    """Bracket one host realtime reading using its monotonic clock."""
    before = time.monotonic_ns()
    utc = time.time_ns()
    after = time.monotonic_ns()
    sample = {"utc_ns": utc, "monotonic_before_ns": before,
              "monotonic_after_ns": after}
    validate_sample(sample)
    return sample


def validate_sample(sample):
    fields = {"utc_ns", "monotonic_before_ns", "monotonic_after_ns"}
    need(type(sample) is dict and set(sample) == fields and
         all(type(sample[k]) is int for k in fields),
         "host time sample must contain exact integer fields")
    need(0 < sample["utc_ns"] < 1 << 63 and
         0 <= sample["monotonic_before_ns"] <= sample["monotonic_after_ns"] <
         1 << 63, "invalid host realtime/monotonic sample")
    need(sample["monotonic_after_ns"] - sample["monotonic_before_ns"] <=
         MAX_SAMPLE_WIDTH_NS, "host time sampling window too wide")


def parse_clock_records(text):
    """Require one unambiguous bounded decimal record for each exact symbol."""
    names = ("clock_boottime", "clock_boottime_usec")
    result = {}
    for line in text.splitlines():
        for name in names:
            if not line.startswith(name + "="):
                continue
            need(name not in result, "duplicate calendar observation")
            value = line[len(name) + 1:]
            need(re.fullmatch(r"[0-9]{1,20}", value) is not None,
                 "invalid calendar observation")
            result[name] = int(value)
    need(set(result) == set(names), "missing calendar observation")
    return result[names[0]], result[names[1]]


def verify_calendar(start, stopped, seconds, microseconds):
    """Check stock calendar value against a bounded real-host UTC bracket.

    The controller must itself prove the expected hardware stop and source
    symbol identity. This function does not infer a runtime event from
    arbitrary timestamps or establish any RTC, NVRAM or userspace support.
    """
    validate_sample(start)
    validate_sample(stopped)
    start_low, start_high = (start["monotonic_before_ns"],
                             start["monotonic_after_ns"])
    stop_low, stop_high = (stopped["monotonic_before_ns"],
                           stopped["monotonic_after_ns"])
    need(start_high <= stop_low and stop_high - start_low <= MAX_BRACKET_NS,
         "out-of-order or excessively long host monotonic bracket")

    utc_delta = stopped["utc_ns"] - start["utc_ns"]
    need(utc_delta >= 0 and
         stop_low - start_high - MAX_HOST_STEP_NS <= utc_delta <=
         stop_high - start_low + MAX_HOST_STEP_NS,
         "host realtime changed relative to the monotonic bracket")

    need(type(seconds) is int and type(microseconds) is int and
         0 < seconds < 1 << 64 and 0 <= microseconds < 1_000_000,
         "invalid native calendar seconds or microseconds")
    guest_ns = seconds * NS + microseconds * 1000
    need(start["utc_ns"] - RTC_TOLERANCE_NS <= guest_ns <=
         stopped["utc_ns"] + RTC_TOLERANCE_NS,
         "native calendar is outside the bounded host UTC interval")
    age_ns = stopped["utc_ns"] - guest_ns
    need(age_ns <= MAX_CALENDAR_AGE_NS,
         "native calendar sample unexpectedly stale at terminal stop")
    return {
        "host_start": dict(start),
        "host_stopped": dict(stopped),
        "clock_boottime": seconds,
        "clock_boottime_usec": microseconds,
        "guest_utc_ns": guest_ns,
        "host_utc_elapsed_ns": utc_delta,
        "host_monotonic_elapsed_bounds_ns": [
            stop_low - start_high, stop_high - start_low],
        "calendar_age_at_stop_ns": age_ns,
        "rtc_rounding_tolerance_ns": RTC_TOLERANCE_NS,
        "maximum_age_ns": MAX_CALENDAR_AGE_NS,
        "maximum_host_step_ns": MAX_HOST_STEP_NS,
        "scope": "calendar scalar consistency only; not a registered RTC",
    }
