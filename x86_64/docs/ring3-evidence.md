# Ring 3 and syscall evidence boundary (x86_64)

Review on `4bc828a`, 25 December 2026. **Native Ring 3, user-mode
execution, native syscall entry/return, and launchd are not yet proven.**
Storage, host callback, and saved-state observations are not substitutes.

## Real native XNU in isolated QEMU

The archived 24 December runs reached these exact boundaries, with the
VM stopped before the indicated native body and clean QMP exit:

| Stage | What was actually proven |
| --- | --- |
| PID 1 pre-wake | Native `proc`, task, thread, IPC, VM map and full/restricted pmap roots created; blocked thread, live hardware CR3 still the kernel root. |
| Registered pre-wake (0040) | Native pmap lifecycle and synchronous host acceptance; seven registration/unregistration events, generation 6 for PID 1. |
| First Ring 0 continuation (0040) | `_task_wait_to_return` entry, real full task CR3 and native active PID 1 stack, hardware CPL 0; before its body. |
| AST entry (0040) | Native `_ast_taken_user` entry with physical IF=0 but logical VIF=1; diagnostic only, assertion would not pass. |
| AST entry (0041) | Same native boundary with IF=VIF=0 after correction, before the AST body. |
| BSD init entry (0041) | Native BSD AST consumed; `_bsdinit_task` entry, hardware CPL 0, CS=8, IF=0, VIF=1, full CR3 `0x17f23000` and registered generation 6; before its body. Saved user RIP/RSP remain zero. |

0041 kernel SHA-256:
`12e2f5746a782f87b0db54d5844914d171d8072588a91d69dcc088b8f4214b3c`.
The subsequent `_load_init_program` diagnostic on that image was
INCOMPLETE: native entitlement query encountered an absent AMFI
provider before the target, with a kernel #PF at CR2 `0x1c0`. A later
read-only caller observation located the real entitlement-query boundary,
not a successful verdict, loaded executable, or completed BSD init.
Genuine compatible trust/security dependencies remain required. Do not
weaken checks, fake a provider, or infer authorization from a matching
binary hash.

The 25 December 0042 storage fixture proved native read-only md0
geometry, exact GPT/ext2 transport and EOF, stopped before mount with
`rootvnode`, `rootvp`, and `initproc` zero; the original 64 KiB fixture
also passed its pre-mount regression. Neither is Ring 3 evidence. The
stock native kernel-only POST #10 (bitmap), #18 (VM), and #19 (counter)
previously passed independently before BSD, not a user syscall. See
[boot-debug.md](boot-debug.md) and
[storage-transport-build.md](storage-transport-build.md).

### Native kernel-only stock thread-call POST #11 (25 December)

0042 kernel SHA-256
`3d26ff7e5fe37f4b8fe19c7d7619676c55be712a45ef3b0332f11a666b07c8a4`,
paired FKI `3cc884bdf37cbef1a9f03124db9f40d43d026c640225cb0875cc3a27de597220`
and XNU module `068f2ee276e2bdcfbb7543c90040099414889db8c1c11deb32fc9f8ab5256d94`.
A separate exact source-pinned diagnostic selected only the stock
`xnu.test_thread_call` POST with range `11_11`. At `_kernel_do_post` entry
(`0xffffff80003feb10`), GDB verified all 20 exact native selection rows:
action 0, retval -1, selected row #11 configuration `0x000b0000`, initial
begin/end 0. Both actual callback counters were 0. At
`_PE_lockdown_iokit` entry (`0xffffff8000c2fb60`), row #11 had native
`action=2`, `retval=expected=1`, begin `343911588`, end `1447379305`;
the other 19 were skipped (action 1, retval -1, begin=end). Native once
and delayed signal callback counters were independently observed at 1/1.
Native kernel CR3 `0x1b08a000` matched authoritative host table readiness
and QMP hardware; `rootvnode`, `initproc`, AMFI and task-root-fixture were
zero before and after. Hardware CPU#0, CPL0, CS8, SS16, raw IF=0, exact
terminal RIP, QMP zero block devices/all-stop/exit0. No BSD or user-return
guard was reached. PASS in 6.973 s, CPU 6.160 s, peak 566.3 MiB, swap 0.
This proves kernel callback scheduling, cancellation and timer behavior,
not execution of a user task or syscall.

The audited private profile was derived without altering the native POST
or old controller: exact 0042 symbol/table/caller instruction pins, fixed
selection preflight, exact diskless initramfs contents, two hardware stops
with BSD/user-return guards, bounded observations (2706 bytes), and strict
cleanup/host-root proof. Six synthetic regressions and `--check` passed.
Source manifest SHA-256
`eb7f2e196954a75b2da3a7d36d4c2a2fceb76355fe03ffe28be26bcbc686a37a`;
controller `cde54956a1f381cb4b8c7577a9a4b80ac01083d8e23f6adad0e7dfaf5d1f2187`,
proof `e78d39e1241091e2c0eee9ca8bee52c712438ebf2727f4a648875c420ac3c5f9`,
private diskless guest-init source
`2b4d0922431a5fb619cd7ba219d99bc094d14bafd9130da7dfa4f46a1c67a6c5`.
Recorded result, serial, GDB SHA-256 respectively:
`f444d1e3700d8ea90a77a46d59a31828382456ae824e4ed61d08fcafe69b40f8`,
`0c9aa13947aba2560de460f85d0421733b05f83239aeea19ccbdcc537c800a2d`,
`63c248dda1f9f78c340842f2c71ebf7f8c2e08943cc69cfb54e29aa6057927ca`.
No raw evidence or private machine paths are included in this repository.

### Native kernel-only stock turnstile primitive POST #12 (25 December)

A separate exact source-pinned diagnostic selected only the stock
`xnu.ts_kernel_primitive_test` POST (`12_12`) on the same 0042 kernel and
paired module SHA-256 identities listed above; guest Linux bzimage
SHA-256 `39a4c5b07638dd350a45afdf6745d7fda740d0f9b5ef0e264f116152de82698c`.
The native test starts the owner at priority 80, two waiters at 85/90,
uses the ordinary inline kernel turnstile mutex, and asserts owner
scheduler priority 90 after its native timer wait. It then unlocks; all
three worker completions must be observed by its native barrier before
returning `KERN_SUCCESS`. No test or kernel code was modified.

At `_kernel_do_post` (`0xffffff80003feb10`), all 20 exact native initial
rows were inspected (action 0, retval -1, times 0); row #12 configuration
`0x000c0000` was selected (`_ts_kernel_primitive_test` at
`0xffffff80003fc850`), and the native test primitive owner, turnstile and
waiter count were zero. A second hardware stop at the actual native
priority-read instruction `0xffffff80003ff128` preceded the stock
assertion. GDB read the physical native BSP's current thread, primitive
owner and register R14, all `0xffffff94e7cd0988`, distinct from the
bootstrap thread `0xffffff94e7cf1988`. This owner's native thread-RO
task/map matched the actual kernel task/map; R12 identified its lock.
The live thread priority and requested priority were 90; it held the
non-null native turnstile `0xffffff901b040ad8` with **two waiters**.
The live argument and distinct barrier pointers were within the observed
bootstrap stack; `owner_locked=1`, `waiters_ready=2`, `end_barrier=0`,
`before_num=0`, `after_num=2`. CS=8, RFLAGS=`0x46`, physical IF=0.
The native serial assertion independently reported current/wanted 90/90.

At `_PE_lockdown_iokit` entry (`0xffffff8000c2fb60`), the actual native
row #12 was `action=2`, `retval=expected=1`, begin `0x163bfab3`, end
`0x2a1eaaa6`. The other 19 were skipped (action 1, retval -1, equal
begin/end timestamps). The native primitive owner, turnstile and waiter
count were again zero. `rootvnode`, `initproc`, AMFI and task-root-fixture
were zero before and after. The kernel CR3 `0x12e8a000` matched native
and synchronous host 210/844 kernel-table evidence. QMP verified CPU#0,
CPL0, CS=8, SS=`0x10`, physical IF=0, exact terminal RIP, zero block devices
before/after, debug all-stop and clean exit 0. No BSD or native user-return
guard was reached. PASS in 6.651 s, CPU 6.706 s, peak 574.2 MiB, swap 0.
Exact replay of the captured native and host evidence matched the saved
normalized result. This proves native kernel-only contention, priority
inheritance, wakeups and primitive cleanup, **not CPL3 or a user syscall**.

The immutable private source profile retained the pre-BSD and both native
user-return hardware guards throughout, swapped only the single target
breakpoint through preflight/priority/terminal stops, and required strict
native owner-state and terminal proof. It pinned the precise linked
priority-read and compare instructions, primitive layout, priorities,
all native table rows, exact diskless initramfs contents and four artifact
identities. Direct observed data were bounded to 2892 bytes across the
three stops. Seven pure synthetic parser tests and exact `--check` passed.
The source manifest SHA-256 is
`6e1fe8cb3df7c711dda1f8dc632d4584f99c797c7163b891e2b8554e44454c45`.
The recorded result, serial and GDB SHA-256 respectively are
`738d7edcd14a5c66c1866b38a1b0c36c7fe6721def584ee0ac9458b79bed0c1a`,
`a062149b928676b900b1dbf5e7112e98f4fafaeb83605f7828b0058cfaadf6e2`,
`3105dfe2911823aee14620aa33abba8f705591be9cd24a119f6df425a01e273d`.
No raw evidence or private machine paths are included in this repository.

## Independent offline and synthetic evidence

Rechecked on `4bc828a`: 46 existing PID1/host-verdict/replay parser
unit tests passed; the six stored native stage records above replayed
against their exact artifact profiles. These are consistency checks of the
saved evidence, not fresh hardware runs. Additional tests passed:

| Existing test | Verified scope (not Ring 3 execution) |
| --- | --- |
| `tests/test-task-root-dispatch.py` | 220 root registry checks and actual host dispatch bodies for kernel-table pin, descriptor readiness, register/unregister and mailbox acknowledgement; reject foreign/restricted/stale roots and deny user-entry notification in registered-root/storage fixtures. Guarded mock arena; not a native descendant user-page walk. |
| `tests/test-fki-world-fpstate.py` | Assembled capture and reload of STAR, LSTAR, CSTAR, SFMASK and the three SYSENTER MSRs through the expected ABI fields. The host model checks different Linux and guest MSR values over repeated entries and after rejected transitions. See the QEMU round trip below for instruction-level evidence. |
| `tests/test-world-run-cleanup.py` | Actual loader normal/abort result, XSAVE/CPU affinity and resource cleanup against mocks. |
| `tests/world-stack.sh` | Actual world-stack assembly with mocked FKI/CR3 switch, stack exclusion, live guest CR3 preservation, rejection and normal/abort paths. Earlier separate synthetic QEMU private-stack runs also proved real kernel-world IDLE/PREEMPTED round trips, not CPL 3. |
| `scripts/linux/test-hosted-ast-mask.py` | Actual 0041 AST assembly/hosted mask source with privileged CLI mocked; APIC slot, ABI alignment, immutable saved state, repeated dispatch. |
| `scripts/linux/test-hosted-vm-protection-fault.py` | Actual hosted eligibility/routing logic against a modeled native VM fault; VIF independent of physical IF, denied/fatal paths. Hosted user fault handling remains terminal. |
| `scripts/linux/test-commpage-alias.py` | Native VM/source fragments with mock mappings; same PFN, kernel RW-NX alias and user RO-NX/RX aliases, no native hardware user access. |
| `tests/test-smoke-exec-image.py` | Original synthetic Mach-O exact structure/entry bytes, genuine ad-hoc SHA-256 CodeDirectory page slots and malformed-image rejection; metadata and integrity only, no execution or trust verdict. |

The `USER_ENTER` scalar notification is not a hardware privilege
transition certificate. The legacy direct user-run helper is unfinished;
its notification cannot prove entry or return. A registered full/restricted
root pair proves the current top-level shape and owned-arena constraints,
not all descendant PTEs, user stack/code permissions, or a valid syscall
frame. Keep the existing execution rejection intact.

These six source-only host-mock regressions can be reproduced sequentially
from the repository root with the audited XNU source checkout
(`XNU_SOURCE` points to the exact source used by the patch tests):

```sh
export PYTHONDONTWRITEBYTECODE=1
python3 -B x86_64/tests/test-task-root-dispatch.py
python3 -B x86_64/tests/test-world-run-cleanup.py
sh x86_64/tests/world-stack.sh
python3 -B x86_64/scripts/linux/test-hosted-vm-protection-fault.py
python3 -B x86_64/scripts/linux/test-hosted-ast-mask.py "$XNU_SOURCE"
python3 -B x86_64/scripts/linux/test-commpage-alias.py "$XNU_SOURCE"
```

They compile only small temporary, unprivileged host-mock executables;
no guest image, live kernel module, proprietary executable, or VM is run.

## Syscall register round trip in QEMU

The opt-in `qemu-smoke.sh --world-syscall-msr` passed under QEMU TCG.
The original synthetic CPL 0 payload wrote and read back STAR, LSTAR,
CSTAR, SFMASK, SYSENTER_CS, SYSENTER_ESP and SYSENTER_EIP. It verified all
seven values again after the real FKI `IDLE` and `PREEMPTED` round
trips. The Linux init process, pinned to CPU 0, read the same seven
registers through Linux's MSR device before the switch and after the
normal return. They matched byte for byte. The kernel fixture unloaded and
QEMU exited normally. This exercises the hardware register instructions as
emulated by TCG. Native XNU syscall entry, dispatch and CPL 3 remain open.

The test used 512 MiB of guest RAM and took 3.740 s. Peak service memory
was 412.8 MiB, with zero swap. The Linux kernel was 7.3.9-arch1-1 with
`CONFIG_X86_MSR=y`; the FKI and XNU modules were the same artifacts used
in the [0044 Mach-O test](native-machodiag-evidence.md). The successful
synthetic kernel and serial log SHA-256 values were respectively
`24799cccedde36511a0d7f7a5337f390663492bfd862c8c716bf64dcaca953f8` and
`85077e96accc8c67fe35d06daf7ccfcd7771aa0df40c21e0dd478e58fcb0e121`.

## Next legitimate milestones

- Before any native user transition: establish a genuinely compatible
  security provider and successful native trust/entitlement validation;
  exercise native VM/copyio on disposable authorized data. Independently
  verify actual full/restricted descendant mappings, page ownership,
  generation, permissions, stack/code isolation and absence of host bridge
  aliases. No guest user execution is needed for these negative/structural
  checks. Validate syscall-MSR/descriptor context save/restore before
  relying on it; the now-verified stock kernel-only scheduler POSTs #11
  and #12 are complementary evidence, not execution or syscall tests.
- Obtain an authorized native exec verdict for an explicitly reviewed
  test image. At a pre-user hardware stop, verify native loaded image
  identity, successful native trust result, real saved PC/SP and selectors,
  mapped code/stack protections, IRQ state and current CR3. Do not infer
  success from a synthetic frame or modify its state to make it pass.
- Only after that gate is established, separately verify genuine hardware
  CPL 3 at the expected native entry using an isolated, authorized test;
  prove actual syscall ingress/dispatch under the expected registered task
  and hardware frame, then native return and expected result in the
  authorized test. Each step needs its own stopped-state proof, including
  clean teardown. A notification/log alone is never sufficient.
- Genuine macOS userland and launchd are separate later milestones, not
  implied by a synthetic or kernel-only test.

## Additional source-only regression evidence

The new host tests below passed without loading any real module or booting
another VM. They complement the recorded QEMU runs, not replace them.

- `bash x86_64/tests/test-task-root-descendants.sh`: the offline oracle
  checked both registered roots of one synthetic low-half topology with
  inert text/stack PFNs, and rejected 31 malformed, aliased, unowned,
  permission-invalid or stale cases. It uses the real task-root registry
  and bounded arena helpers with a fixture-specific descendant scan; the
  leaf pages stay inaccessible to the process. This does not certify
  arbitrary descendant mappings or a native XNU pmap.
- `python3 -B x86_64/tests/test-task-root-dispatch.py`,
  `python3 -B x86_64/tests/test-disk-bounce.py` and
  `python3 -B x86_64/tests/test-loader-ram-cleanup.py` now independently
  exercise the separate Mach-O data diagnostic opt-in alongside the
  earlier modes. They check rejection of conflicting selections, alternate
  and task roots, user entry, incorrect diagnostic declarations, malformed
  reads and injected loader faults; the positive disk test checks exact
  bytes from the pinned original read-only fixture and guarded bounds.
- `python3 -B x86_64/tests/test-fki-world-fpstate.py`: 27 ordered normal,
  re-entry or rejected transitions against mock hardware, plus disassembly
  checks of the assembled capture/restore code for all seven syscall and
  SYSENTER MSRs in their ABI slots. This is complementary source-only
  evidence for the earlier synthetic hardware register round trip.
- `bash x86_64/scripts/test-macho-fileset-metadata.sh`: 15 parse-only
  checks of synthetic public-format fileset metadata, including exact
  kernel-member selection and rejection of duplicate kernel declarations.
  No copying, allocation, or stock kernel collection loading occurs.

None of these checks establishes native CPL 3, native syscall ingress or
return, AMFI registration, or authorization to execute macOS userland.

### Native kernel-only stock turnstile-chain POST #15 (partial, 25 December)

Reused the exact 0042 kernel and matching two modules plus the Linux bzimage
listed for #12. A private profile selected only stock
`xnu.ts_kernel_turnstile_chain_test` (`15_15`), with eight hardware targets
and permanently armed BSD/user-return guards. Six direct intermediate
observations were prepared for sleep, gate, and mixed chain priority and
barrier completion. All eight synthetic parser/profile tests and exact
four-artifact identity/table/instruction `--check` passed. The source
manifest SHA-256 is
`4936d7fb9f7852ad1055fd1f84bea2fc88f24fd8edadfc63c93dc66e7e98d070`.
No native test/kernel or modules were changed.

One actual isolated diskless TCG run reached `_kernel_do_post` and the
first sleep-chain owner's native priority-read instruction
`0xffffff800040439e` before its stock assertion. Direct observations
identified six distinct kernel threads other than the bootstrap thread,
base priorities 75/80/85/90/95/95, active owner promotion and schedule
priority both 95, five other thread states `0x9` (waiting/not runnable),
all five lower/earlier threads promoted to 95 and final thread promotion
zero. The owner matched the actual CPU thread and native kernel task/map;
barriers showed `synch_value=6`, `synch=5`, `test_done=0`. CS8 and raw
IF0 were observed. At preflight initproc, rootvnode, AMFI and the task-root
fixture flag were zero. Independent replay validated the captured native
preflight and first-priority observations and host 210/844 kernel-root
witness (`0xac8a000`); initial QMP block list was empty.

The host resource watchdog interrupted the service immediately on physical
memory PSI full avg10=0.18 (available memory 4,714,512 KiB). QEMU was paused
and terminated cleanly with exit 0. Service runtime 6.460 s, peak memory
615.7 MiB, swap 0. None of the sleep cleanup, gate, mixed, or terminal POST
witnesses were reached; no retry was attempted. **INCOMPLETE, not a passed
POST.** The result below records real sleep-chain priority propagation at
that specific stop, not successful barrier cleanup, CPL3 or a syscall.
Recorded result, serial, GDB SHA-256 respectively:
`6ad132dd66e3c642c40fef1c4483418402afbcc9655a49d31c337c7ec8518ce2`,
`69d4fc0fac772d8375048b9845d9fbc2e84b746ac1189bf61875fa843231b64f`,
`c6c9ace7104437251c9e54f9ceaca0478fdb17135f285f4667ff206d11c9933b`.

### Stock turnstile-chain POST #15 retry: sleep barrier observed, diagnostic incomplete

A subsequent isolated retry used the same exact 0042 kernel, modules,
unchanged 12-file private controller profile and stock test selection.
All eight synthetic parser tests and the pinned image/table/instruction
preflight passed again. The original controller remained fail-closed.
The separate host watchdog ran with a 1536 MiB memory cap, no swap,
150% CPU quota and the same physical memory/PSI stop conditions.
The minimum sampled available memory was 7,630,420 KiB, PSI full
avg10 remained 0.00; peak scope memory was 589.5 MiB, swap 0.

The preflight and first native sleep-chain priority observation passed
the **unchanged** independent replay, including the actual owned arena,
kernel task and host 210/844 kernel-root witness (`0x12e8a000`).
The six live workers had initial base priorities 75/80/85/90/95/95;
the first owner and earlier waiters were promoted to 95. The stock
test itself reported six native 95/95 priority assertions, as well as
wake-up assertions.

This time the native execution proceeded to the actual sleep-chain
barrier exit at `0xffffff80003fdbf8`, with CS8, RFLAGS 0x46, CPL0 and
the bootstrap thread current. The same six worker pointers, shared
test info and array were observed; `test_done=6`, `synch_value=6`,
`synch=5`, `synch2=0`, and all six inherited promotion priorities were
zero. However, the directly read base priorities were now
75/81/81/81/81/81, not the original six values. The previous diagnostic
assertion required every base priority to remain unchanged; it emitted
`XNUSTAGE:EXPECTATION_FAILED`, paused the VM, and destroyed it with QEMU
exit 0. The independent replay reproduced the original assertion failure.
No resource watchdog interruption occurred. Total controller elapsed
time was 6.010 s. **This is incomplete, not a passed full POST #15.**
The gate, mixed-chain and terminal witnesses were not reached.

There is a specific stock-source explanation for the changed values.
Each worker signals completion before calling `thread_terminate_self()`.
The unchanged XNU termination function calls `thread_policy_reset()`,
which sets its policy-reset flag and restores the thread's task-default
base priority. The kernel task default is `BASEPRI_KERNEL` (81).
The exact pinned stock function fragment SHA-256 values are
`30733e8d7a122e14b4cb9aeeb7ed05c3917fd37b77b73b8a446ea69aacce1f52`
(termination) and
`e966a9b6356b343df9178a3cd6838cd6600489c2168bfea321de49eca317f1b0`
(policy reset). Independently checked linked 0042 instructions and
recorded object DWARF corroborate the policy-reset bit and task-priority
field. But the existing stop did **not** read those fields directly, so
the observed priority normalization is consistent with stock termination
timing, not runtime proof that each worker completed that code path.
Nor does the barrier establish that all six thread objects were destroyed.

The original assertion and all original evidence are preserved; no
guest code, admission checks or observer condition were altered. A later
independent diagnostic could separately record each actual worker's
policy-reset flag and task-default priority at the earlier live stop
and at barrier exit, discriminating the stock pre-reset and reset states
while retaining the exact initial priority, same-object, kernel-task,
zero-promotion and barrier observations. That would be a distinct
source-justified lifecycle observation, not retroactive acceptance of
the original stopped run. No further retry was performed.

Result, serial, GDB log and watchdog receipt SHA-256, respectively:

- `86fa3ff639be6f2e2452ab22acd4a08aa2975f9e486e07684b5ff0f141a3378e`
- `30718ded3cd56c3b23f3852a3b0f5166132339609520e634b137cb45ae448c93`
- `51514e0d916f2ccb17795a48ffc2d933d49defa417ab1232b8fb1cc50259ef42`
- `7a6e1273a86f99849f49531b808b4eb019d543cf06f05d9fe5c72284858b3cba`

This extends direct partial kernel-only evidence to the stock sleep-chain
completion barrier and cleared promotions. It does not establish full
turnstile-chain POST success, native CPL3, user system calls or AMFI.
