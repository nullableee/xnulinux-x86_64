# Hosted calendar initialization: measured delay and provider follow-up

The clean 0044 native Mach-O **data-only** regression built against SDK
26.5, kernel SHA-256
`5780bb664150be3ec2930072a87dbcd7ab0b039ec02e99303be3388e1f5b4cbc`,
completed its pre-PID1 witness in 67.615 s. The retained serial SHA-256
is `c4c63be2b1e184f3bb6df173e3e9f3a9588ed7d3726c4ddffecd9ce9a3e7e17e`.
The original receipt is described in
[Native Mach-O data diagnostic](native-machodiag-evidence.md).

## Measured observation

These are Linux guest elapsed timestamps; XNU's asynchronously relayed
text is bracketed by adjacent timestamped records, not an exact
instrumented timestamp of the XNU callsite.

| Event | Serial line | Linux elapsed time |
| --- | ---: | ---: |
| Generic hosted IOPlatformExpert selected | 1039 | 5.528–5.557 s |
| Actual bounded UTC request (call 812, 16 bytes) | 3121 | 65.456783 s |
| Initial DLIL thread wait | 3256 | 65.494–65.505 s |
| Native md0 device-size request | 4166 | 65.676770 s |
| Last recorded ifnet attach and native BSD root | 4307, 4341 | 65.696–65.709 s |

The approximately 60-second pre-calendar interval is consistent with the
**unmodified** `IOKitInitializeTime()` in XNU 12377.121.6:
30 seconds of IORTC resource discovery, another 30 seconds for IONVRAM
on x86, then `clock_initialize_calendar()`. Its function-body SHA-256,
verified byte-for-byte against the pinned OSS archive, is
`0604a730b375cba6fc5b4a6ee76a63dcc9c0005b53f893e4af49996325a6573d`.

The serial has no `!BSD` timeout marker, and network-to-md0 took only a
small fraction of a second. A separate 30-second IOBSD wait is **not**
demonstrated by this run. The accepted read-only fixture and matching
completion were not altered.

## Real UTC bridge, not a registered RTC

The generic hosted platform is not an RTC driver. The existing patch
0027 instead implements the hosted PE UTC read through a bounded host
reply: `fki_fill_wallclock()` obtains Linux real time
(`ktime_get_real_ts64`), validates the 16-byte result, and publishes it
only through the validated shared reply page and completion token.
`linux64_read_wallclock()` checks the token and time range before
`PEGetUTCTimeOfDay()` converts nanoseconds to microseconds. The
non-hosted path still uses the platform's ordinary RTC method.
Malformed or missing replies cause a failure, not a fabricated time.

Tests already exercise the bounded host dispatch, guest reply handling
and invalid UTC nanoseconds/seconds cases. Native call 812 is evidence
that the real bridge was invoked during calendar setup. It is not, on
its own, verification of all calendar state or an IORTC service.

A future **read-only** staged observation can bracket actual calendar
initialization against independently sampled UTC and read the kernel's
existing `clock_boottime` (64-bit) and `clock_boottime_usec` (32-bit)
values after initialization. The stock `clock_initialize_calendar()`
function, SHA-256
`b296e579f2a3438b077a48541ca8c7055b4f704c7c0257cac1ab4a0f22bdefc4`,
assigns those values from the PE clock. A test must compare the observed
value to the independently measured sample interval, account for the
asynchronous relay, verify microsecond range and stop before user
execution; printing a nonzero timestamp is insufficient. No new VM was
run for this analysis.

## Ordinary platform integration, without fabricated readiness

Stock IORTC and IORTCController are abstract interfaces, not an existing
hosted RTC implementation. An actual hosted RTC service would need a
complete validated interface: real bounded UTC access, guest-owned
virtual set/alarm behavior and a normal service lifetime. It must not
change Linux's clock or physical RTC. The stock optional monotonic
methods can report unsupported; required methods cannot be declared
implemented merely to publish a resource. Until then, the stock wait
remains unchanged.

The current tree has no NVRAM controller or /options node.
`IOPlatformExpertDevice::createNVRAM()` expressly handles the absent
/options case by returning. Actual IONVRAM controller registration is
a real platform/backend operation, not a boolean readiness notification.
Do not invent an options node, publish a fake IONVRAM resource, redirect
guest writes to host firmware variables or shorten waits. A genuine,
isolated, correctly implemented platform backend would be a separate
project. The present diagnostic preserves absent NVRAM honestly.

## Related Monterey research

The December 14 R112 report in
[TheBetaFish's XNU Linux fork](https://github.com/TheBetaFish/xnu-linux-amd64/blob/main/research/2026-12/dp361-interim/reports/2026-12-14-fusion-optimized-terminal-r112.md)
describes an actual RTC service on its custom Monterey platform and a
separate verified IOResources completion correction. The current Tahoe
generic platform is materially different. Its exact upstream
`IOService::doServiceMatch()` function also snapshots resource keys
only on the nonempty candidate path, but empty by itself does not prove
a complete successful catalogue and notification scan. Allocation
failure, pending re-registration, catalogue changes, inactive service,
module stall and stale earlier snapshots must be distinguished. Since
the latest Tahoe diagnostic shows no extra IOBSD timeout, no matching
or wait behavior was changed. No external code was imported.

AMFI and authentic matching startup collections remain the primary
boot prerequisites; this is a later platform correctness/latency
qualification, not a security or user-entry shortcut.
