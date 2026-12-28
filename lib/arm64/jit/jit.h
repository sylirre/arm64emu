/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* Optional JIT (off by default): translates guest basic blocks to host
 * native code. Interpreter semantics stay the source of truth: anything the
 * translator does not handle natively is executed by calling exec_a64, and
 * every phase of the JIT must keep the differential and consistency suites
 * green.
 *
 * Per CPU throughout (c->eng.jit: code cache, block tables, jump cache),
 * like the decode cache and the D-TLB: there are no locks in the JIT runtime
 * and never any cross-thread writes to generated code. What each mode must
 * add to stay coherent with the memory it models -- learning that code
 * changed under a translation -- is the program's, behind the hooks of
 * its JitCoherence below; another thread asks for it through the CPU's interrupt flag,
 * checked at every block entry (safepoint). */
#ifndef A64_JIT_H
#define A64_JIT_H

#include "cpu.h"

/* The JIT is on (set by the program from its command line, defined in
 * jit.c). Cleared at startup when no backend exists for this host or a
 * per-instruction debug facility is on, and at runtime if a CPU's code cache
 * cannot be set up (W^X denial) or a block cannot be emitted at all.
 *
 * The program sets it before there is a second thread and may touch it
 * directly. Everything after that goes through the accessors below: the
 * runtime clears it from whichever guest thread hit the problem, while every
 * other thread reads it once per run-loop iteration, and a plain int shared
 * that way is a C11 data race. Relaxed ordering is all it needs -- the flag
 * only ever goes one way, and a thread that reads a stale 1 merely
 * translates one more block before it notices. A relaxed load is the same
 * instruction a plain one compiled to, so the run loop pays nothing for it. */
extern int g_jit;
static inline int jit_on(void) {
    return __atomic_load_n(&g_jit, __ATOMIC_RELAXED) > 0;
}
/* True for the thread that turned it off, of several that come to that. */
static inline int jit_disable(void) {
    return __atomic_exchange_n(&g_jit, -1, __ATOMIC_RELAXED) > 0;
}
/* It is on, or was until a thread cleared it: another may be running what it
 * has translated all the same, for as long as it does not come back to its run
 * loop. What changes under translations is told by this one. */
static inline int jit_was_on(void) {
    return __atomic_load_n(&g_jit, __ATOMIC_RELAXED) != 0;
}

/* True if this build carries a code generator for the host architecture
 * (x86-64, AArch64, i686, ARM32; other hosts run the interpreter). */
int jit_backend_available(void);

/* The longest block: translated code checks the deadline at block entries,
 * so it can retire up to this many instructions past it. */
#define JIT_MAX_BLOCK_INSNS 128

/* Run guest code until the CPU asks for attention, icount reaches
 * `deadline` (cpu.h, "Run control") -- up to a block late -- or an
 * instruction fetch faults: the same return contract as pd_run. Code that has
 * run a few times is translated; until then the predecoded tier runs it, if
 * the program has left it on (pdrun.h, "heat"). The first code to be
 * translated has the CPU's JIT set up; where that fails the JIT turns itself
 * off (jit_on) and the call returns. */
void jit_run(CPU *c, u64 deadline);

/* The deadline to give jit_run, at most `want`, where the run loop must stop
 * at icount == `limit` exactly (--max-insn; 0: no limit): a block short of
 * the limit, since a block may overrun its deadline; or 0 within two blocks
 * of it, where the loop single-steps (cpu_step) instead. The predecoded tier
 * stops at its deadline exactly and needs none of this. */
static inline u64 jit_deadline(const CPU *c, u64 want, u64 limit) {
    if (!limit) return want;
    if (limit - c->icount < 2 * JIT_MAX_BLOCK_INSNS) return 0;
    return want < limit - JIT_MAX_BLOCK_INSNS ? want : limit - JIT_MAX_BLOCK_INSNS;
}

/* ---- the program's use of a CPU's JIT ----
 * All of these are no-ops for a CPU whose JIT was never set up. */

/* Make generated code leave at its next block entry, the dispatcher then
 * asking the program to resync (JitCoherence.resync). Async-signal-safe, and
 * callable from any thread. */
void jit_interrupt(CPU *c);
/* Drop the CPU's translations of code in [addr, addr + len), and no other: a
 * block is as long as the instructions it was made of. By the addresses
 * JBlock.page goes by, physical in a full system and virtual in user mode.
 * What it drops is a rewrite to the thrash guard; it is quick where there is
 * nothing to drop, and bounded however wide the range. Safe from a helper
 * inside generated code: a dropped block's code stays allocated until the next
 * flush, so a block dropping itself still runs its tail. */
void jit_drop_range(CPU *c, u64 addr, u64 len);
/* Drop every translation and what the thrash guard has learned. Never from
 * inside generated code: the code memory is reused at once. */
void jit_flush(CPU *c);
/* The host thread running the CPU is done with it (a thread exits):
 * release its JIT, its share of the statistics merged first. */
void jit_cpu_release(CPU *c);
/* fork(2) child: the CPU's JIT belongs to the parent -- a dual-mapped code
 * cache aliases the parent's pages -- so drop it unmerged, with the
 * process-wide statistics, which describe the parent too. */
void jit_cpu_forked(CPU *c);
/* Is `pc` a host address inside the CPU's translated-code cache? A host
 * fault there cannot be unwound: guest registers may live only in host
 * registers, with no way to write them back. */
int jit_pc_in_generated(CPU *c, const void *pc);
/* Where to resume a host bus fault taken at `pc` inside generated code, or
 * NULL if `pc` is in no inline access to guest memory: the runtime's stub that
 * makes the access over again in C, with every guest register that is in a
 * register of the host's. It is told which access this is by the call, so the
 * thread has to resume there. Async-signal-safe. */
const void *jit_fault_fixup(CPU *c, const void *pc);

/* <prefix>JIT_STATS: write the report now -- the process is about to
 * leave through _exit, which skips the atexit handler that otherwise does.
 * No-op when the knob is off. */
void jit_stats_flush(void);
/* The statistics' lock, for the program's pthread_atfork handlers (a lock a
 * sibling held at fork is inherited locked and ownerless). */
void jit_locks_take(void);
void jit_locks_drop(void);
void jit_locks_reinit(void);

/* ---- the program's part of the runtime ----
 * What the runtime asks of the program, for the memory it models: the
 * table a CPU's ops point to (CpuOps.jit, cpu.h). Entries marked optional
 * may be NULL. */
struct JitEnv;
struct JBlock;
typedef struct JitCoherence {
    /* A CPU's JIT has just been set up (its env, not yet in use): set up
     * the program's share. Nonzero refuses it -- the JIT then turns itself
     * off. */
    int  (*attach)(CPU *c, struct JitEnv *env);
    /* (optional) ...and is about to be released (jit_cpu_release). */
    void (*detach)(CPU *c, struct JitEnv *env);
    /* A block was translated, and is about to be used: from now on a write
     * to its code must reach jit_drop_range. Where guest threads run
     * concurrently (c->eng.smp) the runtime then reads the code again: one
     * written before this said so may have looked here in vain. */
    void (*translated)(CPU *c, const struct JBlock *b);
    /* The guest ran IC IVAU for the line at `va` (Xt, as the guest gave
     * it). */
    void (*ic_ivau)(CPU *c, u64 va);
    /* (optional) env->interrupt was raised: resync what generated code
     * reads behind the interpreter's back, and drop what other threads have
     * invalidated, before another block runs. Nonzero: drop every
     * translation. */
    int  (*resync)(CPU *c, struct JitEnv *env);
    /* (optional) Brackets the life of a descriptor the runtime opens for
     * itself (the W^X fallback's memfd, closed again once mapped): enter 1,
     * then 0. */
    void (*private_fd)(int enter);
} JitCoherence;

#endif /* A64_JIT_H */
