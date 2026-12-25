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
