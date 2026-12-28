/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* Operand pre-decode: a per-PC, per-CPU cache of the decoded form of an
 * instruction — a dense opcode id plus pre-extracted operand fields — that
 * lets the run loop skip exec_a64's classification tree and field extraction
 * for hot instruction forms. Entries are a pure function of the instruction
 * word (PC-relative forms add the pc at execute time), so comparing the cached
 * word against the one in memory now fully validates a hit: no flush is needed
 * for mmap/munmap/execve/self-modifying code.
 *
 * Anything the classifier (lib/arm64 predecode.c) does not recognize with
 * certainty dispatches as PD_GENERIC straight into exec_a64, which stays the
 * source of truth. The specialized handlers (pdrun.c) are transcriptions of
 * the corresponding decode.c cases; the differential test suites check their
 * fidelity against qemu and against the plain interpreter.
 *
 * Deliberately NOT a function-pointer table: a handler-pointer cache measured
 * ~5-6% slower (indirect-call mispredicts + a large table thrashing the data
 * cache). Dense u8 opcode ids instead, dispatched by
 * direct-threaded computed goto (each handler fetches and dispatches its
 * successor, so every handler owns a branch-predictor slot). */
#ifndef A64_PDRUN_H
#define A64_PDRUN_H

#include "predecode.h"

/* Direct-mapped by (pc>>2), 16 B entries. Sized by measured miss rate on a
 * busybox-sh workload: 8 K entries missed 12.9%, 16 K 4.6%, 32 K 2.2%, 64 K
 * no better than 32 K. 16 K (256 KB per CPU) is the size/benefit knee. */
#define PD_BITS 14
#define PD_SIZE (1u << PD_BITS)
#define PD_MASK (PD_SIZE - 1)

extern int g_pd;                   /* the tier is on (default); the program
                                    * turns it off on request, and for the
                                    * per-instruction diagnostics. The JIT has
                                    * it run what is cold, if it is on ("heat",
                                    * below) */

/* Run instructions back-to-back through the CPU's decode cache
 * (direct-threaded dispatch), the cache allocated on the first call (c->eng.pd).
 * Returns when the CPU asks for attention, when icount reaches `deadline`, or
 * on an instruction-fetch fault; at least one instruction runs, and no other
 * where attention is pending as it is called. After that it is looked at where
 * the code is not straight -- a taken branch, a page's end, an instruction
 * exec_a64 ran -- so within a page's worth of instructions. */
void pd_run(CPU *c, u64 deadline);
/* ---- heat ----
 * Under the JIT the tier runs what is not worth a translation yet. In a large
 * program a quarter of the blocks run once and half of them sixteen times or
 * fewer, in a shell's children three quarters, and translating one costs what
 * some twenty runs of it do here, its decoding included. pd_run_warm is pd_run
 * (pdwarm.c) that counts, in c->eng.heat, how often it comes to each place code
 * jumps to or goes on at past a conditional branch, and that returns, before it
 * runs it, at one come to `limit` times already: that is the JIT's, translated
 * or to be. Code 64 KB apart shares a count. So a program that has run a lot of
 * it soon has everything translated at first sight, which is as it should be: a
 * table that told them apart, and lost the count of what was translated to
 * what was not, was slower the larger the program. */
#define HEAT_SIZE 16384u
void pd_run_warm(CPU *c, u64 deadline, unsigned limit);

static inline u8 *heat_of(const CPU *c, u64 pc) {
    return &c->eng.heat[(pc >> 2) & (HEAT_SIZE - 1)];
}
/* Count an arrival at pc; true, and not counted, at one that has had `limit`. */
static inline bool heat_hot(const CPU *c, u64 pc, unsigned limit) {
    u8 *h = heat_of(c, pc);
    if (*h >= limit) return true;
    ++*h;
    return false;
}
/* What both do for a CPU that the host has no memory left to give a decode
 * cache: interpret, some thousand instructions at a call, to the same ends
 * (limit 0: pd_run, which knows no hot places). */
void pd_run_uncached(CPU *c, u64 deadline, unsigned limit);
/* Bring c->pc, c->cur_insn_pc and c->icount to the instruction pd_run has in
 * flight, from a signal handler that interrupted it on its own thread and will
 * not return to it; nothing to do, and harmless, where it is not running. */
void pd_sync(CPU *c);
/* Release the CPU's decode cache: the program calls this when the host thread
 * that ran the CPU is done with it. */
void pd_cache_free(CPU *c);

#endif /* A64_PDRUN_H */
