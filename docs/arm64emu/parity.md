# Engine parity: interpreter vs the predecoded tier vs `--jit`

Audit of how the three execution engines stay semantically identical, what is
allowed to differ, and how parity is verified. Snapshot date: 2026-08-04.
Companion documents: `docs/arm64emu/jit.md` (JIT internals), `docs/arm64emu/pd.md` (the default
predecoded tier).

## The structural guarantee

The interpreter (`cpu_step` → `exec_a64`, `lib/arm64/cpu.c` / `lib/arm64/decode.c` /
`lib/arm64/exec_fpsimd.c`) is the reference semantics. Both accelerated tiers are
transcriptions of it that fall back into it:

- Predecoded tier (default): anything `pd_fill` leaves `PD_GENERIC` dispatches to
  `L_GENERIC` (`lib/arm64/pdrun.c`), which hands it to `exec_a64` with the CPU as
  `cpu_step` has it: `pc`, `cur_insn_pc`, `icount`. Its own handlers keep those in
  host registers ([pd.md](pd.md), "A run"); `icount` is exact wherever the tier
  stops, and it looks at the CPU's attention at taken branches and page ends
  rather than after each instruction.
- `--jit`: anything the frontend does not translate becomes
  `IRO_CALL1 → jit_exec1 → exec_a64` (`lib/arm64/jit/jit.c`), which replicates
  `cpu_step`'s set-PC / execute / `icount++` contract, including counting
  aborted instructions.

Divergence can therefore only hide in two places:

1. **The JIT's inlined surface** — integer ALU/bitfield/csel/ccmp/mul/div,
   lazy NZCV in host flags, inline D-TLB load/store probes and memory-run
   fusing, inline exclusives and CLREX, the hot-sysreg whitelist, inline
   CNTPCT/CNTVCT, and the `be_vop_ok` FP/SIMD whitelist.
2. **Coherence machinery** — block identity/chaining, the indirect-branch
   jcache, SMC store-tracking (`g_jit_code_bitmap` + D-TLB W-bit refusal),
   ctx tags `(pc<<3) | {EL0, MMU, SP bank, FPEN}`, flush/TLB generations.

The predecoded tier has almost no inlined-semantics surface: its native handlers are the
integer/branch/load-store classes plus FP *load/stores* (with their own
`FP_GUARD`); all FP data-processing, system and exception ops stay GENERIC.
A memory handler makes an access only where the D-TLB answers for the whole of
it, and tests an SP it uses as the base for misalignment (`BASE`); everything
else goes to `exec_a64` with nothing done yet, so aborts, page crossings, devices
and SP-alignment faults are the interpreter's own.

## Deliberate punts (interpreter stays authoritative)

The frontend refuses these so host semantics can never leak
(`lib/arm64/jit/frontend.c`):

- **FMADD/FMLA/FMLS families** — inlined only where the backend can genuinely
  fuse (a64 replays the guest `fmadd`; x86-64 uses the FMA3 231-forms and
  declines without them), because the interpreter's `a64_fma` is a single
  rounding and an unfused mul+add is a *different result*, not a slower one.
  The x86 backend deliberately carries no mul+add recipe for them, so
  widening the frontend whitelist cannot silently reintroduce the divergence.
- **The whole FMAX/FMIN/FMAXNM/FMINNM family**, element-wise and pairwise:
  ARM's NaN and ±0 ordering is in the interpreter's `fop_d`/`fop_s`, and no
  host min/max matches it.
- **The AdvSIMD scalar half-precision arithmetic**: three-same, pairwise and by
  element on `h` registers (`fabd h0, h1, h2`).
- **FCMPE/FCCMPE** (signaling compares), and half-precision FMADD on x86
  (double rounding through single).
- **x86 only** (`be_vop_ok` divergences are per-backend and intentional):
  FCVTZS/FCVTZU to GPR (inline `cvttsd2si` branches would skip host
  invalid/inexact accumulation), FRINTA (SSE4.1 `roundsd` has no ties-away
  mode), FMULX and the fused steps FRECPS/FRSQRTS (0*inf special cases), and
  the half-precision estimate/step/by-element pages. The a64 backend keeps
  all of these native — it replays the guest instruction, which is
  architecturally exact there — behind `cpu_has_fp16()` where FEAT_FP16
  applies.
- **FRINTX/FRINTI under a non-default rounding mode**: the interpreter honors
  FPCR.RMode in software while generated code runs in the host's never-changed
  round-to-nearest, so a nonzero RMode takes the helper (a pre-op gate sharing
  the NaN gate's slow path).
- **NaN-gated FP arithmetic** (VC_F2/F3/VF3S…): computed inline, but a NaN
  result discards and re-runs via the helper (`vop_slowpath`) so the
  interpreter's operand-order-dependent NaN propagation is authoritative.
  These classes are "self-counting" (fast path bumps icount inline; the
  helper counts on the slow arm) — being NaN-gated and being in
  `IRBlock.ninsns` are mutually exclusive, or a gated instruction is counted
  twice. `vop_self_counted()` in `ir.h` is the single predicate the frontend
  and both backends ask; it takes the instruction word because VC_F1 is
  partly gated (FSQRT is, FMOV/FABS/FNEG are not).
- **CASP**, byte/half signed LDSMAX/LDSMIN/LDUMAX/LDUMIN, **LD2/3/4** and
  single-lane vector loads, **MOPS** (EC 0x27 state machine), invalid
  bitfield/logical-imm encodings (helper raises the UNDEF), every `0xD5`
  system instruction outside the hot whitelist (may change translation
  state; ends the block), SVC/HVC/BRK/ERET.

A classifier mask that is *wider* than the interpreter's dispatch gate breaks
the structural guarantee outright: the punted-surface argument only holds if
everything the interpreter UNDEFs is also refused here. `fe_atomic` matched
the LSE memory-operation page without bit 26 (V), so V=1 words — unallocated,
and UNDEF in both other engines — were translated as atomics and *wrote guest
memory*. When adding or widening a frontend key, copy the interpreter's
predicate field for field rather than an approximation of it.

Bug-for-bug quirks preserved by construction: address-only exclusive monitor
(no size check), faulting ST*XR leaves the monitor set, CAS space stays on
`exec_a64`, acquire/release ordering ignored (single CPU, in-order).

FPSR sticky flags work across engines because inline SSE/NEON emits and the
interpreter's helpers run on the same thread's host FP status word, folded
lazily by `fpsr_sync` (`lib/arm64/exec_fpsimd.c`) only when the guest reads FPSR.

## Accepted deviations (documented, not bugs)

- **Tick cadence**: the interpreter polls devices every 1024 loop iterations,
  the fast tiers at block/slice boundaries. Deep in a boot the guest can read
  timer values at slightly different icounts — shifted printk timestamps and
  clock-derived values (e.g. the kernel audit stamp). Console content stays
  identical; `tests/arm64emu/boot/run_bootlog_gate.sh` normalizes exactly these.
- **Same-page self-modification** (`--jit`): a store into the running block's
  page lets the stale tail run to the block end (≤128 insns) —
  architecturally permitted without IC IVAU+ISB.
- **Host FP semantics** (all engines equally, `docs/arm64emu/todo/TODO_OPCODES.md` §6):
  FPCR.DN/AH ignored, NaN payloads not bit-guaranteed, FPCR.RMode honored
  by FRINT/converts but not arithmetic. FPCR.FZ/FZ16 are implemented since
  2026-09-10, boundary included — the architecture judges tininess before
  rounding, and `FE_UNDERFLOW` reports exactly that on every host this builds
  for, so a result that rounding carried up onto the smallest normal is
  flushed and one that rounded down onto it is kept. On an **AArch64 host**
  the two bits are mirrored into the host's own FPCR and `--jit` keeps
  inlining floating point; on any other host `--jit` leaves floating point to
  the interpreter while FZ or FZ16 is set.
- **Debug facilities force the interpreter** (`--debug`, `--reg-trace`, watchpoints,
  ARM64EMU_* per-instruction hooks).

## Verification matrix

| Gate | Command | What it proves |
|------|---------|----------------|
| asm suite ×4 | `make test-arm64emu-boot` / `make test-arm64emu-boot-pd` / `make test-arm64emu-boot-jit` (all code translated, `ARM64EMU_JIT_WARM=0`) / `make test-arm64emu-boot-jit-warm` | m1–m37 pass (`x0=0`) under every engine; values oracle-validated once via qemu-aarch64 (`-DUSERMODE` dual-mode files: m13, m19–m22, m34) — whose `-cpu max` has FEAT_LSE2, which this CPU does not: a misaligned ordered or atomic access runs there and faults here (m37) |
| consistency checkpoints | inside `test-arm64emu-boot-pd` / `test-arm64emu-boot-jit` / `test-arm64emu-boot-jit-warm` | deterministic firmware+Linux boot (harness pins `ARM64EMU_RTCLOCK=0`; runtime default is the host clock), byte-identical serial + final CPU state at 1M/4M/16M/64M/300M |
| full-boot log gate | `make test-arm64emu-boot-jit-full` / `make test-arm64emu-boot-pd-full` (`tests/arm64emu/boot/run_bootlog_gate.sh`) | 1.6B-insn boot log identical after timestamp normalization, for the JIT with and without its warm-up — covers the whole boot, not just the UEFI phase the checkpoints sit in; **mandatory for frontend changes** |
| cross-engine fuzzing | `make fuzz-arm64emu` (`tests/arm64emu/boot/run_fuzz_engines.sh` + `tests/arm64emu/boot/scripts/fuzz_gen.c`) | random blocks over the inlined surface, interpreter (`--no-predecode`) vs the predecoded tier vs `--jit` vs `--jit`+SLOWMEM/NOFUSE/NOVRA, and on an x86-64 host +SSE=2, everything translated at first sight; chroot mode's suite runs the same generator's programs in user space (`progfuzz`), which is where the 32-bit backends get them; phase 1 compares the HLT line natively-executed, phase 2 stops at the exact pre-HLT icount and compares the full register dump |
| a64 backend | `make test-arm64emu-boot-jit-a64` (and `ARM64EMU_RUNNER=qemu-aarch64 ARM64EMU_EMU=./arm64emu-a64 tests/arm64emu/boot/run_fuzz_engines.sh`) | the second backend stays executable and byte-identical under qemu-user |
| regression pins | `tests/arm64emu/boot/asm/m23_jitpar.S` | the fuzzer-found bugs below stay fixed, engine-agnostic |

Bisection knobs: `ARM64EMU_JIT_WARM` / `ARM64EMU_JIT_PDMAX` / `ARM64EMU_JIT_SLOWMEM` /
`ARM64EMU_JIT_NOFUSE` / `ARM64EMU_JIT_NOVRA` / `ARM64EMU_JIT_DUMP` (docs/arm64emu/jit.md) and `ARM64EMU_PD_MAX=N` for the predecoded tier
(dispatch only PD ops ≤ N natively; 0 = pure interpreter).

Every harness bounds each emulator run with `timeout` (`ARM64EMU_TIMEOUT`, seconds:
60 for the asm suite and the fuzzer, 900 for the checkpoints, 1800 for the
boot-log gate) and pins `</dev/null`. Both matter because a gate that stops
retiring instructions cannot be caught by `--max-insn` — that limit is only
ever reached by *executing* — so before this it hung the suite silently and,
in the three harnesses that background their two runs, outlived the harness as
an orphan asleep at 0% CPU. Two ways in existed: a guest that halts in WFI/WFE
with nothing left to wake it (the emulator now stops and dumps, see
`Machine.deadlock`), and an idle stdin inherited from the caller, which the
UART RX poll used to block on because `O_NONBLOCK` is only set for a tty.

## Case studies: what the fuzzer caught (2026-07-19, 2026-08-04, 2026-12-27)

All of these bugs passed every pre-existing gate (the checkpoints sit in the UEFI
phase; the boot-log gate strips the timestamps that would have shown drift).
15/2000 seeds diverged in the first run and 81/200 in the second; every root
cause was x86-JIT-only.

1. **Lazy-NZCV hole after FCSEL** (`backend_x86_64.c`, VC_FCSEL). An S-op
   whose next flag-relevant op is a consumer keeps NZCV lazily in host
   EFLAGS. The integer CSEL emit re-evaluates `flags_next_use` after
   consuming and materializes if the flag future is unknown; the FCSEL emit
   did not — so `SUBS ; FCSEL ; ORR ; … ; B.cond` let the plain ALU clobber
   EFLAGS while `be->fl` still claimed them live, and a later materialize or
   consumer read garbage flags. Symptom in the fuzz run: a `b.mi` went the
   wrong way, visible only as an icount/register drift. Fix: FCSEL now ends
   with the same `flags_next_use` re-check as integer CSEL.
2. **Uncounted NOPs** (`frontend.c`, `PD_NOP`). The frontend consumed
   NOP/hint/PRFM without `ir->ninsns++`, so NOPs retired in translated code
   were missing from icount: guest time (CNTVCT derives from icount) ran
   slow, and `--max-insn` overshot (a 600-NOP image blew ~200 insns past the
   limit). Fix: count them.
3. **FSQRT counted twice when its NaN gate fired** (`backend_x86_64.c`,
   VC_F1). The gated classes are self-counting precisely so the slow arm's
   `jit_exec1` is the only counter; VC_F1 was NaN-gated (FSQRT of a negative
   is invalid, and the host DefaultNaN has the wrong sign) yet also sat in
   `ir->ninsns`, so every NaN-producing FSQRT retired once and counted twice.
   Same guest-visible surface as bug 2, opposite sign. Fix: `vop_self_counted`
   (`ir.h`) is now the one predicate all three sites consult, and it takes the
   instruction word because only VC_F1's FSQRT arm is gated.
4. **A dead compare overwrote XZR** (`backend_x86_64.c`, `def_alias` and
   `alu_rrr`). A block that reads XZR keeps the zero in a host register. An
   S-op into XZR whose flags the next S-op redefines unread is emitted as the
   plain operation, and where XZR was a source of it too (`cmp xzr, x1`,
   `cmn x1, xzr`) the result went into that very register: every later XZR of
   the block read the difference. The fuzzer had never found it because
   `fuzz_gen.c` drew no register 31 at all; now it does wherever 31 is XZR,
   and one seed in a hundred shows the bug. Fix: such an operation is not
   emitted, and `def_alias` never hands out the zero's register.

Lesson encoded in the matrix above: the structural guarantee makes the
*punted* surface safe by construction, so adversarial coverage only needs to
target the *inlined* surface — which is exactly what `fuzz_gen.c` weights.
A divergence report from `run_fuzz_engines.sh` names the diverging configs:
all-JIT-configs ⇒ frontend/emit semantics; SLOWMEM-only ⇒ D-TLB/mem-run
machinery; NOVRA-only ⇒ V-register cache; the predecoded tier too ⇒ shared predecode
classification (`pd_fill`).

## Known observability caveat (by design)

Inside a `--jit` block, natively-retired instructions are credited to
`c->icount` at block exits (cumulative `o->icnt`), not per instruction. A
mid-block `CALL1` helper therefore observes an icount that is stale by up to
the current block's native prefix (≤128). Architectural state at every block
boundary — and any `--max-insn` stop, via the interpret-tail — is exact; the
staleness is observable only through in-helper reads of icount-derived
values, and lands within the accepted tick-cadence deviation. The `[HLT]`
debug print is the visible instance (its icount can trail the interpreter's).
