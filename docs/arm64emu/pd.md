# The predecoded interpreter tier (default engine)

The **predecoded tier** is a direct-threaded acceleration of the **interpreter**
path (the portable, non-JIT engine). It is the **default** engine; `--no-predecode`
opts out to the plain `cpu_step` interpreter, which remains the correctness
reference. `--jit`, where a native backend is available, supersedes it, but for
code that runs a few times: that is this tier's there too (below, "For the JIT").

## What it does

Each instruction is classified once into a `PDEnt` (dense opcode id +
pre-extracted operands) by `pd_fill` and cached in the CPU's decode cache
(`c->eng.pd`), a direct-mapped table indexed by `(pc>>2)`. Execution is a
**computed-goto direct-threaded loop** (`pd_run` in `lib/arm64/pdrun.c`,
both modes' tier): each handler ends in `NEXT`, or `BRANCH` where it jumps,
which moves on to the next instruction, validates its cache entry against the
word in memory, and `goto`s its handler. The per-handler dispatch gives each
site its own branch-predictor slot.

A CPU that the host has no memory left to give a cache — a 32-bit one with some
hundred guest threads — is interpreted, 16384 instructions at a call
(`pd_run_uncached`), and the memory asked for again at the next.

Anything `pd_fill` leaves `PD_GENERIC` runs through `exec_a64` (the `L_GENERIC`
handler), and so does an instruction whose handler cannot do all of it: a
memory access the D-TLB does not answer for (one probe for the whole access, a
pair's two halves included — a miss, a page crossed, a device, a fault), a
misaligned SP, trapped FP. The handler has done nothing by then, so behaviour is
byte-identical to the plain interpreter by construction — the same coverage
contract the JIT frontend relies on.

## A run

The loop goes through the guest's code in runs, each inside one page. A page is
contiguous in the host's memory and its 1024 entries are in the decode cache, so
two pointers in host registers are all that has to move: `hp`, the host address
of the instruction in flight, and `e`, its entry — on by one instruction, or by
a taken branch's displacement. The rest follows from `hp`:

- the pc is `hp` plus a constant of the run (`vadj`);
- `icount` is the distance from `hp` to `bound`, the address a straight run
  would have reached at the deadline. Executing an instruction changes neither;
  a taken branch moves `bound` along with `hp`, less the one instruction;
- the run is over at the page's end or at `bound`, whichever comes first: the
  one comparison (`hp` with `hend`) that `NEXT` makes, for both.

The page is translated once, at the run's start (`refetch`: the fetch cache, or
`mem_ifetch_slow`), and again when a branch leaves the page, when straight code
runs over its end, and when `exec_a64` returns having done more than one plain
instruction: a pc that is elsewhere, attention, or a fetch cache dropped by a
TLBI or a write to a translation register. The word itself is read live and
compared at every dispatch, which makes the decode cache self-modifying-code-
and address-space-safe (`pd_fill` is a pure function of the word): it needs no
invalidation.

Attention (a stop or halt, an interrupt line raised and unmasked, in chroot mode
a caught signal) is looked at where the code is not straight — a taken branch, a
page's end, after `exec_a64` — so within a page's worth of instructions of its
being raised from outside, and before the next instruction where an instruction
raised it. Where it is pending as the tier is called, one instruction runs, as in
the plain interpreter: signals unblocked together get their frames one upon the
other, and none comes in the middle of another's handler (`c/sigtogether.c`). The
deadline is exact. The run loop delivers interrupts between slices
(`cpu_take_interrupt`), for every engine alike.

`c->pc`, `c->cur_insn_pc` and `c->icount` are thus not up to date while a handler
runs. They are written before `exec_a64`, as `cpu_step` has them, and on the way
out. What interrupts a handler has them written first (`pd_sync`): each dispatch
stores `hp` in the CPU (`c->eng.run`), which measured within the noise, so the
instruction in flight can always be named. There are two such interruptions: a host
`SIGBUS` on a page of a file somebody truncated, which chroot mode turns into the
guest's (`fixtures/faultpc.c` asks for the exact pc, address, registers and
counts), and the SIGINT/SIGTERM that has boot mode print the CPU. The C compiler
knows of neither, and would drop a load into XZR, and make the two halves of a
pair in either order: `mem.h` ("the bytes of an access") has what keeps it from
that, for `decode.c`'s accesses too.

## For the JIT

`pd_run_warm` (`lib/arm64/pdwarm.c`) is the same source compiled once more, with
`PD_WARM`: the tier `--jit` runs code in before it translates it. Where a block
of the JIT's would start (a taken branch's target, what follows a branch, a page's
start) it counts the arrival, in a byte of a table indexed by the pc
(`c->eng.heat`), and returns with the pc there once it has been come to
`ARM64EMU_JIT_WARM` times; `jit_run` translates it and goes on in generated code
([jit.md](jit.md), "Warm-up"). It is a second function, and not a test in the first,
so that the default engine pays nothing for it.

## Why this works where a per-PC cache didn't

An earlier per-PC cache of the resolved group-handler *function pointer*
(dispatched by indirect call) was 5–6% slower here: the decode tree is shallow,
so a hit skipped only a few well-predicted branches while adding an indirect-call
mispredict and cache pressure, and it still ran the full per-instruction step
loop. `pd_run` differs on every count — computed-goto (not indirect call),
replicated per-handler dispatch, and it never returns to a per-instruction loop.
It lives in its own translation unit so it never perturbs `decode.c`'s codegen.

## Measured

Firmware + Linux boot, 400M instructions, min-of-3, one x86-64 host (i7-8665U,
gcc 13):

| mode | time | MIPS | vs interp |
|------|------|------|-----------|
| plain interpreter (`--no-predecode`) | 9.8 s | ~41 | 1.0× |
| predecoded tier (default) | 1.65 s | ~242 | **5.9×** |

Before the loop kept its state in registers — each instruction then went through
`c->pc`, `c->icount` and the fetch cache — the same boot took it 2.79 s. Integer
code gained most (a loop of calls ran at 145 to 156 MIPS and then at 290 to 340),
code bound by D-TLB misses or by FP/SIMD data processing, which is `exec_a64`'s,
least.

An x86-64 build also keeps its jumps off 32-byte boundaries (`ARM64EMU_X86_JUMPS`
in the Makefile), which CPUs like this one, Skylake to Comet Lake, are slow at:
without that the boot takes 1.93 s, and the loop of calls runs at 315 MIPS, not
400. It also leaves such a CPU's timings less to chance: a change that merely
moved the jumps of some handler used to show as a few percent, either way.

`--jit` remains faster (~480 MIPS on this stretch, ~550 over the whole boot)
where a native backend is available; the predecoded tier is the win for the
portable path (and hosts without a JIT backend).

## Correctness / determinism

`icount` is exact (every instruction, including fetch-aborted ones). Verified
byte-identical against the plain interpreter (`--no-predecode`) at 1M/4M/16M/64M/300M via
`tests/arm64emu/boot/run_pd_consist.sh` (`make test-arm64emu-boot-pd`), across the full asm suite run as the
default engine, by the full-boot log gate (`make test-arm64emu-boot-pd-full`), and by the
cross-engine fuzzer (`make fuzz-arm64emu`) — see `docs/arm64emu/parity.md`. These gates pin
the deterministic clock (`ARM64EMU_RTCLOCK=0`); the runtime default is the host wall
clock (`ARM64EMU_RTCLOCK=1`).
Like `--jit`, the only accepted deviation is tick-cadence: timer-IRQ delivery
points can shift printk timestamps deep in a long boot (console *content* stays
identical). Forced off (falls back to the plain interpreter) when a per-instruction debug
facility is active (`--debug`/`--reg-trace`/watchpoints), which expects one
`exec_a64` per step. `ARM64EMU_PD_MAX=N` dispatches only PD ops ≤ N natively
(0 = pure interpreter) — the predecoded-tier bisection knob, analogous to
`ARM64EMU_JIT_PDMAX`.
