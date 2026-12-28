# The JIT (`--jit`)

The JIT as boot mode, the full system, runs it; chroot mode's side is
[chroot/jit.md](chroot/jit.md).

Opt-in, off by default. Translates guest basic blocks to host native code
(x86-64 first-class; the AArch64 backend passes the full suite and
byte-identical consistency checkpoints under qemu-user emulation —
`make test-arm64emu-boot-jit-a64` — but has not run on real ARM hardware).
What has not run a few times yet is not translated: the predecoded tier, the
default without `--jit`, has it until then ("Warm-up", below).
The interpreter remains the reference semantics: anything the translator does
not handle inline executes by
calling `exec_a64`, and `make test-arm64emu-boot-jit` requires interpreter-vs-JIT
byte-identical CPU state on a deterministic-clock boot (`ARM64EMU_RTCLOCK=0`, which
the gate pins; the runtime default is now the host wall clock).

Measured on the firmware+Linux boot that
`tests/arm64emu/boot/run_bootlog_gate.sh` uses, all 1.6B instructions to the
shell, on an x86-64 host (i7-8665U): ~43 MIPS interpreted, ~550 MIPS with
`--jit` (≈13×); the first 400M alone, a good part of them the firmware
unpacking itself from flash, run at ~480. Steady state runs
>99.9% of instructions natively; the remaining helper residue
(~0.04% over the full 1.6B-instruction boot) is IC IVAU, TLBI and cold
sysreg moves — `ARM64EMU_JIT_STATS=1` classifies it as `system`, which is the
profile to expect.

Two things dominated that residue historically, and neither was where a
reader would have guessed:

- SP-based load/store, because `pd_fill` demoted it for the predecoded
  tier's sake and the JIT inherited the demotion despite having its own
  inline SP-alignment check. Every function prologue and epilogue went to
  the helper: 2.40% of a boot, ~14% of wall clock.
- The FP families deferred when FP16 was promoted (fused multiply-add,
  every FRINT mode, the pairwise adds, the by-element forms, the
  FRECPS/FRSQRTS steps). Invisible in a boot, which barely uses FP, but
  80% of an FP-heavy loop — closing them took that loop from ~21 to
  ~140 MIPS.

The lesson for anyone reading `ARM64EMU_JIT_STATS` output: rank by what the target
*workload* runs, not by what looks unfinished.

The JIT is one for both modes (`lib/arm64/jit/`), first written for chroot
mode (user space). [chroot/jit.md](chroot/jit.md) describes the pipeline in
depth — predecode classifier (`lib/arm64/predecode.c`) → linear IR
(`lib/arm64/jit/ir.h`, built by `lib/arm64/jit/frontend.c`) → single-pass backend with
per-block greedy register allocation and lazy NZCV in host flags
(`lib/arm64/jit/backend_*.c`) — plus block chaining, the bump-allocated code
cache, and the W^X fallback (RWX mmap → dual-mapped memfd → interpreter), all
in the runtime (`lib/arm64/jit/jit.c`). This document covers what is
*different* in a full system, where the JIT's coherence with guest memory is
this program's (`src/arm64emu/boot/jit/coherence.c`, the `JitCoherence` its
CPU's ops give the runtime).

One invariant worth restating because it is easy to break silently: a guest
instruction expands to at most `IR_MAX_OPS_PER_INSN` IR ops (`ir.h`), and
`jit_fe_block` must leave that much room *plus* one slot for the terminal
`IRO_JMP` before translating another instruction. The bound is derived from
`DCZVA_STORES`, the same constant the DC ZVA expansion counts with, because
DC ZVA is the outlier that broke the original guessed reserve of 8.

## Warm-up

Translating a block costs what some twenty runs of it in the predecoded tier
do, and much of a program does not run that often: a quarter of the blocks of an
`npm --version` run once and half of them sixteen times or fewer, in the children
of a shell script three quarters. So
`jit_run` hands code it has no translation of to `pd_run_warm` (`run_cold`),
which is `pd_run`'s source compiled a second time with a counter in it
(`lib/arm64/pdwarm.c`): each arrival at the start of a block, which is any
target of a branch, counts in `c->eng.heat`, and an arrival at one come to
`ARM64EMU_JIT_WARM` times (16) returns, for `jit_run` to translate it. Both engines
keep the whole of the guest's state in the CPU between two blocks, so there is
nothing to convert; the FP state is synchronized with the host's on each side
(`fpcr_host_sync`).

- A CPU gets its code cache and tables with its first translation. A process or
  a thread that is soon gone never has them.
- The counters are 16384 bytes, a CPU's own, one for all code 64 KB apart: a
  wrong count makes a translation come early, which costs what one costs.
- What is rewritten is cold again: `jit_drop_range` clears the counters of the
  blocks it drops, a flush and a fork all of them.
- 0 translates everything at first sight, and so does `--no-predecode`, which
  leaves no tier to warm up in. The suites and the fuzzers that look for a wrong
  translation run that way (`test-arm64emu-*-jit`), as most of what a test does
  it does a few times; the `-warm` ones have the hand-over to test.

## Full-system deltas

Single CPU, single thread: the CPU's one `JitEnv` (`c->eng.jit`), no locks
anywhere, and nothing raising its cross-thread `interrupt` flag.

The translator itself (`lib/arm64/jit`) is one for both programs. What a
full system's blocks need beyond a user-mode one's — the block ctx in the
jump-cache key, the banked SP, the icount deadline, atomics lowered to
ordinary probed accesses on the one CPU — is chosen per block from the mode
of the CPU it is translated for (`IRBlock.sys`/`smp`, from `c->eng`), so
generated code carries no test for it. The SP-alignment check is in both
modes' blocks (`IRBlock.spchk`): a full system's as the guest kernel may set
`SCTLR_EL1.SA`/`SA0` at any time, a user-mode one's as Linux sets `SA0`.
Every backend tests the base of an SP-based access inline (`emit_spchk`);
an SP base indexed by a register is left to the interpreter, since the
frontend sums it into a temporary that would hide it.

**Block identity.** A translation is keyed by
`(pc << 3) | ctx` where ctx = EL0 flag, `SCTLR_EL1.M`, the active SP
bank (`sp_el[]` is banked by SPSel/EL; backends bake the bank's offset
into generated code — bugs here look like a firmware abort loop at the
vectors) and the FPEN trap. In addition, the dispatcher re-resolves pc's
*host code page* through the fetch cache every dispatch and requires it to
match the block's; a TTBR switch or remap therefore misses naturally, and
correctness never depends on observing TLBI (the same "translate live"
philosophy the interpreter's fetch path uses). Both hold in user mode too;
what is a full system's alone is that exit chaining is restricted to
same-page, same-ctx successors so a chained jump can never cross a
translation boundary unverified, and that blocks are invalidated by
physical page.

Indirect branches (`RET`/`BR`/`BLR`) probe a small inline cache keyed by
the full block tag (the dispatcher refills it only after a verified
lookup). A hit skips the per-dispatch host-page re-verification, so an
entry goes with its block, and the whole cache with every flush and every
move of the CPU's code epoch (`c->eng.code_epoch`, which TLB maintenance
moves) — an entry can never outlive the mapping it was verified under, and
a VA remap *without* TLBI is outside the contract exactly as it is for the
interpreter's VA-tagged fetch cache. The empty pattern is the all-ones tag,
which no key can equal (bits 2:0 of a ctx are never all set), with the code
pointer of a miss entry that goes back to the dispatcher: a `br` that did
equal it would still never reach a stale or NULL code pointer.

**Memory accesses.** Generated loads/stores probe the interpreter's own
host-pointer D-TLB (`lib/arm64/mem.h`: `DTlbEnt`, a 32-byte-entry ABI the
shared core and both programs use): a tag for each right — read, write, and
execute, which nothing generated asks for — and the distance from the guest's
page to the host's. The tag asked for is the page address of the access's first
byte OR `env->dtlb_ctxgen` (flush generation + MMU + EL0), the entry looked in
that of its last byte (on AArch64 the other way round, which says the same):
page-crossers, stale generations and stores without the right all fail the one
compare, so a guest TLBI invalidates inline probes with no
flush protocol at all. The index mask is the CPU's D-TLB's, read as the code is
emitted. A run of accesses off one base probes once for all of them.

A miss goes to the runtime (`jit_refill`), which has the interpreter's slow path
fill the entry, and comes back to the access with the translation: no guest state
is written for it. Where there is more to it — MMIO and flash, which never
enter the D-TLB, a page's other side, a fault — the accesses are the
interpreter's own (`jit_site`, `mem_read_slow`/`mem_write_slow`). Faults are
taken synchronously by `cpu_raise_sync` in there; the block is left with precise
state (base writeback is emitted after the access, donor discipline), and the
runtime counts the faulting instruction, so `icount` matches `cpu_step`'s
"execute then count" order exactly. How generated code gets there, for these and
for everything else that is not an instruction's common case, is
[chroot/jit.md](chroot/jit.md), "Sites".

**Self-modifying code.** The interpreter gets SMC for free (it re-reads
words live); the JIT uses store-tracking: pages holding translations are
marked in a physical-page bitmap (`g_jit_code_bitmap`), the D-TLB refuses
the W bit for them, so every store to such a page takes the slow path,
which drops the page's blocks after committing (`jit_invalidate_phys_range`).
Device DMA (`phys_write_blk`: virtio, fw_cfg, warm-reboot reloads) and
flash CFI programming invalidate the same way. `IC IVAU` resolves its
target line's page (non-faulting — the instruction is a no-op in
sysreg.c and never faults) and drops that one page's surviving blocks;
since store-tracking already invalidated at the store, this is
belt-and-braces and near-always a bitmap-gated no-op. One the interpreter
executes reaches the same hook (`sysreg_exec`). It must never
escalate to a full flush: a boot issues one `IC IVAU` per cache line of
every executable page it faults in (~278k in the reference boot), and
full-flushing on each cost ~43% of total runtime before this was made
precise. A page whose translations are dropped over and over
(`JIT_THRASH_LIMIT` times, none more than `JIT_THRASH_WINDOW` instructions
after the last) trips the thrash guard and runs interpreted until control leaves
it, for as long as it goes on.

**Interrupts and time.** The run loop does for `jit_run` what it does for
every engine (stop → FIQ/IRQ vs DAIF → WFI, `cpu_take_interrupt`), then
hands it an icount deadline one tick-slice ahead; `jit_run` dispatches
blocks until the deadline or until the CPU asks for attention (cpu.h,
"Run control"). The block-entry safepoint in generated code checks
`env->interrupt` and the deadline, so chained hot loops return to the run
loop at `machine_tick` cadence; an IRQ line raised mid-slice by
synchronous MMIO raises the CPU's attention, which the dispatcher checks
between blocks. `--max-insn` is exact: the run loop caps the deadline a
block short of the limit and single-steps the last stretch through
`cpu_step` (`jit_deadline`, jit.h, which chroot mode's loop uses too; there
generated code checks no deadline, so under one `jit_run` neither chains
blocks nor fills the jump cache, and every block ends in the dispatcher).

**System instructions.** Hints, DMB/DSB (no-ops in an in-order
interpreter), `DC ZVA` (eight probed zero stores, mirroring sysreg.c),
and the hot moves that cannot change translation state are inline:
`TPIDR_EL0`/`TPIDRRO_EL0`/`TPIDR_EL1`, `SP_EL0` (only in blocks whose
context says the live SP is a different bank — otherwise sp_el[0] may be
cached in the backend's SP register), `DAIF` reads, `DAIFSet` (masking;
under ARM64EMU_DBG it stays on the helper so sysreg.c's break-on-mask hook
fires), and `DCZID_EL0` (constant). `MSR DAIF`/`DAIFClr` are inline but
still end the block: they may unmask, and the dispatcher, which asks the
IRQ lines itself, sees a pending one at the same boundary the helper path
gave. Once that exit is chained the dispatcher is not passed, and the line
is seen at the slice's end. Every other `0xD5` system
instruction — sysreg moves, TLBI, cache ops — runs through `exec_a64`
and *ends the block*, because it may change translation state; ISB ends
the block by definition (context synchronization = re-dispatch). SVC/
HVC/BRK/ERET run through `exec_a64` and end the block; the exception has
already vectored when the helper returns.

In an **EL0 block** an inline form is emitted only for an instruction EL0
may execute under the EL1 configuration of the moment — what `SCTLR_EL1`
(`UCT`, `DZE`, `UCI`, `UMA`) and `CNTKCTL_EL1` (`EL0PCTEN`, `EL0VCTEN`, ...)
open to it (`sysreg_el0_ok`, the same rule `sysreg_exec` applies). Anything
else — `TPIDR_EL1`, `DAIF` without `UMA`, a counter `CNTKCTL_EL1` keeps, `DC
ZVA` without `DZE` — goes to the helper, which raises the UNDEFINED; inlined,
it was carried out. The answer is baked into the block, so the dispatcher
flushes the cache when those bits change (`jit_el0cfg`): a guest kernel sets
them once per CPU, and the `MSR` that does ends its block.

**Exclusives.** The donor's value-CAS emitters were discarded (its CPU
has `excl_val`; this emulator's monitor is address-match) and replaced
with a direct lowering of `decode.c ldst_exclusive`, quirks included:
the monitor compares address only (no size check), a faulting `ST*XR`
leaves the monitor set with Rs unwritten, and LDXP commits its
registers all-or-nothing. Loads are ordinary probed IR ops plus monitor
writes; stores bracket ordinary probed stores between a monitor-compare
(branch to fail) and a status-write/monitor-clear, so the D-TLB probe,
SMC write-refusal and fault-exit machinery are reused unchanged.
LDAR/STLR translate as plain accesses (exactly what the in-order
interpreter does), a CAS as a load, a compare and a conditional probed
store, the LSE memory operations as a load, the operation and a store;
CASP stays on `exec_a64`. Each of these, the LSE atomics
and LDAPR among them, opens with an `IRO_ALIGN`: the alignment the
access must have (`decode.c access_aligned` — no FEAT_LSE2 here), a
test and a predicted-taken branch, ahead of the first probed op and, for
a store-exclusive, ahead of the monitor compare. Misaligned, the
instruction re-runs through `jit_exec1`, which raises the alignment
fault, and the block ends.

## Known, documented deviations from the interpreter

- **Tick cadence.** The interpreter polls devices every 1024 run-loop
  iterations; the JIT at block/slice boundaries. Both modes are
  individually deterministic, but deep in a boot the guest can observe
  timer values at slightly different icounts — visible as shifted printk
  timestamps. `tests/arm64emu/boot/run_jit_consist.sh`'s checkpoints (through 300M
  instructions, past many timer IRQs) are byte-identical; a divergence
  there is a real bug, not this deviation.
- **Where in a slice an interrupt is taken** depends on the translations: a
  slice ends at a block's entry, code that is cold is in the predecoded tier,
  whose slices end elsewhere, a block whose host code exceeds its budget
  (`JIT_BLOCK_MAX_BYTES`) is cut in half, and a line that is up as the guest
  unmasks it is seen at once or at the slice's end, as that exit is chained or
  not. So two builds whose encodings differ in length, or one build at two
  sizes of the code cache, may print other timestamps from some point of a boot
  on. To compare two encoders, take that away: with `ARM64EMU_JIT_WARM=0`,
  `JIT_INSN_MAX_BYTES` 256, no thrash guard and no look at the raw lines in
  `jit_run`, a boot is the same to the byte with either, at any cache size.
- **Same-page self-modification.** A store into the *currently running*
  block's page invalidates the page's translations but lets the stale
  tail run to the block end (≤128 instructions) — architecturally
  permitted without IC IVAU+ISB, and unobservable for cross-page SMC
  (module loads, kernel alternatives, DMA), which is exact.
- **Debug facilities force the interpreter**: `--debug`, `--reg-trace`,
  ARM64EMU_PROF, ARM64EMU_RING, ARM64EMU_TPC, ARM64EMU_COV, ARM64EMU_SYS,
  ARM64EMU_HEAP, ARM64EMU_WATCH, ARM64EMU_VAW (per-instruction hooks; the
  watchpoints also need every access on the slow path). `--jit` prints a
  notice and clears itself.

## Knobs (debug/bisection, all off by default)

- `ARM64EMU_JIT_MB=N` — code cache size (default 32, max 128).
- `ARM64EMU_JIT_WARM=N` — how often code is come to before it is translated
  (default 16, 0 = at first sight).
- `ARM64EMU_JIT_STATS=1|/path` — rank instruction words still executed via the
  exec_a64 helper (what to inline next), plus a summary line of lifetime
  flushes / translations / dispatcher round trips.
- `ARM64EMU_JIT_DUMP=prefix` — sparse code-cache image + block map for objdump.
- `ARM64EMU_JIT_PDMAX=N` — translate only PD ops ≤ N natively (bisect a codegen
  bug to a handler class; branches stay native).
- `ARM64EMU_JIT_SLOWMEM=1` — force every memory access through the helpers.
- `ARM64EMU_JIT_NOFUSE=1` / `ARM64EMU_JIT_NOVRA=1` / `ARM64EMU_JIT_NOFP16=1` — disable memory-
  run fusing / the V-register cache / FP16 inlining.
- `ARM64EMU_JIT_SSE=2` (x86-64) — answer every capability probe at the SSE2
  baseline, so the FMA3 and SSE4.1 paths take their declines instead, and the
  flags are read with `pushfq` rather than `lahf`. The fuzzer runs a
  configuration under it (`jit_sse2`), and the suites are worth running under
  it: those fallbacks are otherwise only exercised on old hardware nobody
  tests on.

## Verification

`make test-arm64emu-boot-jit` runs the asm suite under `--jit` with all of its
code translated (`ARM64EMU_JIT_WARM=0`; the SIMD/crypto
batteries were built as QEMU differentials, so they double as the FP
oracle) and `tests/arm64emu/boot/run_jit_consist.sh`: the deterministic firmware+Linux
boot (the harness pins `ARM64EMU_RTCLOCK=0`) stopped at 1M/4M/16M/64M/300M
instructions, requiring byte-identical
serial output *and* final CPU state between modes. Divergence playbook:
binary-search `--max-insn` for the first divergent state (both modes are
deterministic; beware hangs — use `timeout`), `ARM64EMU_JIT_WARM=0` to have
the warm-up out of it, then `ARM64EMU_JIT_PDMAX` to
isolate the instruction class, `ARM64EMU_JIT_SLOWMEM/NOFUSE/NOVRA` to isolate
machinery, `ARM64EMU_JIT_DUMP` + objdump to read the block. The full gates also
include `net_smoke.sh` under `ARM64EMU_EMU_FLAGS=--jit` and an Alpine ISO boot to
the login prompt. `make test-arm64emu-boot-jit-warm` is the same suite and
checkpoints with the warm-up a user has.

One gate is mandatory for any frontend change: the **full 1.6B-insn boot
log compared against the interpreter's** — scripted as
`tests/arm64emu/boot/run_bootlog_gate.sh` (`make test-arm64emu-boot-jit-full`: a boot
all translated and one with the warm-up, each against the interpreter's; also
takes `--pd`). It
strips the `[ ts ]` printk prefixes and the clock-derived audit stamps;
anything still differing fails the gate. The consistency
checkpoints all sit inside the UEFI phase, and a translation bug in an
instruction UEFI doesn't lean on sails straight past them — a mistyped
sysreg encoding (CNTVCT misread as DCZID, freezing the guest's clock)
once passed 5/5 checkpoints and was caught only by this comparison.

`make test-arm64emu-boot-jit-a64` cross-builds the AArch64-backend binary (clang +
lld + the Debian cross libc) and runs the suite plus a consistency
checkpoint under qemu-user — the standing guard that keeps the second
backend executable, not merely compilable.

`make fuzz-arm64emu` runs the cross-engine differential fuzzer over the
inlined surface (random blocks, interpreter vs the predecoded tier vs `--jit`
and its SLOWMEM/NOFUSE/NOVRA variants). See `docs/arm64emu/parity.md` for the full parity
audit, verification matrix, and the bugs this fuzzer has caught.
