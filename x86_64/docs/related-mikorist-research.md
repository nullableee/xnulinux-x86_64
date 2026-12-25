# Related XNULINUX x86_64 research: Mikorist snapshots

Source-only comparison, 2026-12-25. This review independently verified public
repository identities, documentation and selected small test metadata. It did
not reproduce any of the other project's builds or boots. Its runtime results
below are maintainer reports, not validation of our Tahoe kernel.

## Which snapshot exists publicly?

- The saved [simlexx-k fork](https://github.com/simlexx-k/xnulinux-x86_64)
  exposes `main` at [5ea3e99b93fe1126dfd38f6eb707b6e4422034b4](https://github.com/simlexx-k/xnulinux-x86_64/commit/5ea3e99b93fe1126dfd38f6eb707b6e4422034b4),
  committed 2026-12-10 13:25:39 UTC (GitHub API). It is a Monterey XNU
  `8020.140.41` baseline. The [December 10 integration report](https://github.com/simlexx-k/xnulinux-x86_64/blob/5ea3e99b93fe1126dfd38f6eb707b6e4422034b4/research/2026-12/dp361-interim/reports/2026-12-10-first-complete-shared-monterey-build.md)
  reports a linked 1,118-object kernel and strict MODPOST of both modules
  against Liquorix 7.3.5-2. The new kernel reached their diagnostic PID 1
  in standalone Broadwell-v2 TCG, not that hosted module pair. No module
  insertion occurred for that report. The [public FKI source note](https://github.com/simlexx-k/xnulinux-x86_64/blob/5ea3e99b93fe1126dfd38f6eb707b6e4422034b4/fki-ko/README.md)
  identifies an upstream ARM64 v5 reference and distinguishes the separate
  then-unpublished x86 integration candidate.
- A later immutable commit [fdc477ba67cb55a17a7563361390257c762f7746](https://github.com/simlexx-k/xnulinux-x86_64/commit/fdc477ba67cb55a17a7563361390257c762f7746)
  is still available through the fork's GitHub network; it is not that
  `main` tip. Its [December 15 Astra report](https://github.com/simlexx-k/xnulinux-x86_64/blob/fdc477ba67cb55a17a7563361390257c762f7746/research/2026-12/dp361-interim/reports/2026-12-15-astra-source-and-recovery.md)
  describes an Intel KVM-hosted R112 Monterey diagnostic shell and subsequently
  original Apple launchd on the owner's Monterey Recovery media (21G83).
  The best reported Recovery run progressed into data-protection setup, then
  stopped with a host mapping rejection (ESTALE); the newer run stopped earlier
  at a user-return rejection (EINVAL). Neither graphical Recovery, installation,
  physical XNU execution nor safe complete teardown was thereby established.
  The report also says the earliest reconstruction had 43 of 993 input
  identities lacking later proven matches, and unresolved IIG provenance;
  it does not demonstrate a clean build from a fresh clone. These are reported
  achievements and limitations; no external binary or media was opened or run.

Our active baseline is Tahoe `12377.121.6`, not Monterey. The related fork's
[own Tahoe descriptor](https://github.com/simlexx-k/xnulinux-x86_64/blob/5ea3e99b93fe1126dfd38f6eb707b6e4422034b4/targets/tahoe/target.json)
explicitly leaves its Tahoe build, hosted execution, AMD and runtime unqualified.
Neither the old XNU ABI, Linux module ABI, generated headers, SDK inputs nor
older filesystem objects should be treated as interchangeable with our pinned
sources. The December 15 launchd report is encouraging context, not a port or
proof of macOS 26 userland.

## User-supplied TheBetaFish fork

The public [TheBetaFish/xnu-linux-amd64](https://github.com/TheBetaFish/xnu-linux-amd64)
main tip was independently resolved to
[`15d73e3c17a3b5eee80eb7564cfd8edb9a7bf2be`](https://github.com/TheBetaFish/xnu-linux-amd64/commit/15d73e3c17a3b5eee80eb7564cfd8edb9a7bf2be).
The GitHub API comparison against the surviving December 15 Mikorist
commit `fdc477ba67cb55a17a7563361390257c762f7746` reports 12 commits ahead,
zero behind. Main's changed files are README/AGENTS documentation and
assets, not new kernel or module implementation. The three separately
examined assistant branches contain comparison documentation, reverted
proposals or an unapplied diagnostic candidate; no new native runtime
result was established there. This is a derivative snapshot, not evidence
of independently advancing the technical baseline.

The pinned [README](https://github.com/TheBetaFish/xnu-linux-amd64/blob/15d73e3c17a3b5eee80eb7564cfd8edb9a7bf2be/README.md)
leaves the shell environment, launchd identity and exact version as
unfilled placeholders. The pinned
[PROJECT-STATE.json](https://github.com/TheBetaFish/xnu-linux-amd64/blob/15d73e3c17a3b5eee80eb7564cfd8edb9a7bf2be/PROJECT-STATE.json)
and [December 14 changelog](https://github.com/TheBetaFish/xnu-linux-amd64/blob/15d73e3c17a3b5eee80eb7564cfd8edb9a7bf2be/CHANGELOG.md)
distinguish the functional R112 **project-owned PID 1** shell, PTY, Mach
IPC and HFS reads in a private Intel KVM run from Apple launchd. The later
[December 15 Astra report](https://github.com/TheBetaFish/xnu-linux-amd64/blob/15d73e3c17a3b5eee80eb7564cfd8edb9a7bf2be/research/2026-12/dp361-interim/reports/2026-12-15-astra-source-and-recovery.md)
and the state file's later `current_status` explicitly report original
Apple **Monterey** launchd executing from an owner-provided 21G83 Recovery
BaseSystem, before the subsequent host transition errors summarized above.
Do not dismiss that claim as the earlier stand-in, or call it a working
macOS installation: it is an owner-reported scoped run on the older XNU
`8020.140.41`, with no independently reproduced boot here. Tahoe
`12377.121.6` is listed as preparation, not a qualified run. Its
[engineering history](https://github.com/TheBetaFish/xnu-linux-amd64/blob/15d73e3c17a3b5eee80eb7564cfd8edb9a7bf2be/ENGINEERING-HISTORY.md)
also distinguishes isolated standalone/hosted observations from a full
clean-source build, physical-PC runtime and release, which remain open.

## Independent engineering ideas worth adopting

1. **Real filesystem acceptance, not transport alone.** The related project's
   [root-mount report](https://github.com/simlexx-k/xnulinux-x86_64/blob/5ea3e99b93fe1126dfd38f6eb707b6e4422034b4/research/2026-11/filesystem/first-root-mount.md)
   and [named-file report](https://github.com/simlexx-k/xnulinux-x86_64/blob/5ea3e99b93fe1126dfd38f6eb707b6e4422034b4/research/2026-11/filesystem/first-file-read.md)
   describe standalone read-only HFS+ on a small owned fixture, actual root
   vnode identity, native lookup/read of an inert file, ENOENT on a missing
   pathname and unchanged entire media. Use that acceptance structure in our
   separate original [FAT diagnostic design](native-fat-diagnostic-design.md),
   including observing the actual VFS result rather than treating a log or a
   block read as a mount. Stop at failed native authorization, not around it.
   The historical HFS driver has unresolved provenance review and cannot
   substitute for our version-matched [HFS feasibility audit](native-hfs-feasibility.md).
2. **Reproducible component evidence.** The December 10 integration report
   rebuilt the dependency closure after shared-header edits (179 affected
   existing objects instead of just the edited units), rechecked exact input
   identities, target exports and module vermagic, and kept failed attempts.
   Extend our incremental build receipts and independently check the final
   paired modules against exact target `Module.symvers`; don't equate a
   successful build or an unresolved-import check with runtime acceptance.
   The MIT-identified [replay-verifier README](https://github.com/simlexx-k/xnulinux-x86_64/blob/5ea3e99b93fe1126dfd38f6eb707b6e4422034b4/tests/hosted/monterey/replay-verifier/README.md),
   [verifier](https://github.com/simlexx-k/xnulinux-x86_64/blob/5ea3e99b93fe1126dfd38f6eb707b6e4422034b4/tests/hosted/monterey/replay-verifier/replay_verify.py)
   and [tests](https://github.com/simlexx-k/xnulinux-x86_64/blob/5ea3e99b93fe1126dfd38f6eb707b6e4422034b4/tests/hosted/monterey/replay-verifier/test_replay_verify.py)
   suggest negative manifest/serial-record checks: missing/changed/duplicate
   inputs, symlinks, marker boundaries/counts and errors. Only the small public
   metadata and license headings were checked, not execution of their code.
   The later [Astra source index](https://github.com/simlexx-k/xnulinux-x86_64/blob/fdc477ba67cb55a17a7563361390257c762f7746/targets/monterey/astra/FILES.md)
   and [reconstruction description](https://github.com/simlexx-k/xnulinux-x86_64/blob/fdc477ba67cb55a17a7563361390257c762f7746/docs/astra-reproduction.md)
   identify additional test/receipt references, including `tests/hfs.py`
   (guarded metadata-copy regression), `host/tests/reader-identity/`,
   `host/tests/md0-ready/` and `fusion/tools/receipt.py` under
   `targets/monterey/astra`. These are methodological leads from the source
   index, not executed tests or a successful clean-source reconstruction.
3. **Scheduler and lifecycle evidence.** Their [scheduler research summary](https://github.com/simlexx-k/xnulinux-x86_64/blob/5ea3e99b93fe1126dfd38f6eb707b6e4422034b4/docs/subsystems/scheduler.md)
   separates a native two-thread scheduling round trip from a real timer
   interrupt return in standalone uniprocessor tests. Adopt the distinction
   when testing our cooperative hosted timer (see [boot debug](boot-debug.md)):
   record thread identity, resumed context and host state before/after, then
   separately qualify actual timer delivery, FPU/SIMD preservation, cancellation
   and quiescent cleanup. Neither round trip nor interrupt alone proves native
   preemption or SMP. Their [host interface note](https://github.com/simlexx-k/xnulinux-x86_64/blob/5ea3e99b93fe1126dfd38f6eb707b6e4422034b4/docs/subsystems/host-interface.md)
   is a useful checklist for independent ownership and fault-routing evidence,
   not a compatible Tahoe implementation.
4. **Investigate ordinary IOKit matching readiness, not artificial success.**
   Their [December 14 R112 report](https://github.com/TheBetaFish/xnu-linux-amd64/blob/15d73e3c17a3b5eee80eb7564cfd8edb9a7bf2be/research/2026-12/dp361-interim/reports/2026-12-14-fusion-optimized-terminal-r112.md)
   records an empty IOResources pass and a positive IOBSD match alongside
   removal of two readiness waits. This suggests checking the corresponding
   stock Tahoe matching semantics, empty-set behavior and actual device
   publication independently, with positive/negative controls and measured
   readiness boundaries. It does not show that the same issue exists in
   our kernel or validate a patch. Do not fabricate devices, force a
   readiness result, skip existing checks or assume an older IOKit ABI.
   The current native run of our SDK 26.5 kernel
   (`5780bb664150be3ec2930072a87dbcd7ab0b039ec02e99303be3388e1f5b4cbc`)
   was independently checked: no additional IOBSD false-wait has been
   demonstrated. Approximately 60 seconds elapse before the first
   wallclock call during RTC/NVRAM discovery. This is a measured
   boundary, not a diagnosis of the exact cause or evidence for skipping
   readiness. The matching logic was reviewed; no production patch is
   justified by this observation. [Native evidence](native-machodiag-evidence.md#official-sdk-265-and-source-built-firehose-native-regression).

No third-party source, binaries, proprietary payload, generated data or
unverified patch has been copied into this repository. Public availability and
license headings do not establish all provenance or redistribution rights.
The later [license map](https://github.com/simlexx-k/xnulinux-x86_64/blob/fdc477ba67cb55a17a7563361390257c762f7746/LICENSE)
identifies marked public validator/replay sources but does not confer blanket
clearance on `targets/monterey/astra`; the file-specific status remains to be
reviewed. Any later source reuse requires explicit per-file license/upstream review and
version compatibility checks. Keep signature, authentication, entitlement,
MAC, vnode authorization, Linux ownership and ordinary kernel policy intact.
No external code admission or authorization change is proposed here.
