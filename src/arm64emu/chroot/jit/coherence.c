/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* The JIT's coherence with the guest address space: the runtime is
 * lib/arm64/jit's; this is what it asks of the program (jit.h's
 * JitCoherence: jit_va_coherence), and the program's own entry points into
 * it (coherence.h).
 *
 * Each guest thread runs its own CPU, so each has its own translations; the
 * per-CPU caches make all of this lock-free:
 *  - Mapping changes: pte_set_range/pte_prot_range (mem.c) call
 *    jit_invalidate_range -> if the range ever held code that a thread
 *    translated (the global sticky code map), the calling thread drops its
 *    blocks there, the range is published for the others, the newest of a
 *    short list, and their `interrupt` flags are set -- each drops its own
 *    at its next safepoint.
 *  - Self-modifying code: the guest's mandatory IC IVAU (CTR_EL0 advertises
 *    DIC=0/IDC=0) reaches va_ic_ivau, which does the same for the line it
 *    names. The rest of the page stays as it is, and code written where there
 *    was none, which is most of what a JavaScript engine or a JVM flushes,
 *    disturbs nobody. Plain stores are not instrumented: skipping IC on this
 *    CPU is architecturally undefined, exactly as on hardware.
 *  - D-TLB: generated code probes this thread's D-TLB (mem.h's layout, the
 *    CPU's c->eng) without the per-access generation check translate()
 *    does, so every PTE mutation also sets `interrupt` (via as_gen_bump) and
 *    the safepoint resync empties this thread's D-TLB. Stale hits between
 *    safepoints are benign by the same retired-backing quarantine the
 *    interpreter relies on.
 *  - Signals: the host catcher sets `interrupt`; blocks re-check it at every
 *    entry, so delivery latency is bounded by one block.
 *
 * Translations are keyed by guest virtual page (FetchCache.pa_page is the VA
 * page here: there is no physical memory to name). */
#include <stdlib.h>
#include <string.h>

#include "machine.h"
#include "coherence.h"
#include "jit_priv.h"

/* ---- thread registry (cross-thread interrupt only) ----
 * Without holes, for every change of a mapping walks it. Written under
 * as_lock; the fork child empties it outright (a fork must never inherit a
 * lock or a pointer owned by a thread that does not exist in the child).
 * Notifiers run under as_lock too, so an entry they loaded cannot be
 * unregistered-and-freed mid-dereference. */
#define JIT_ENVS_MAX 256
static JitEnv *g_jit_envs[JIT_ENVS_MAX];
static int g_jit_envs_n;

/* ---- what was invalidated ----
 * The last INV_KEPT ranges, that of generation g at [g % INV_KEPT]: a thread
 * at its safepoint drops those published since it was last there (its
 * mode_gen), or, where it missed more than are kept, everything. A length of
 * INV_ALL is the whole address space (execve). Written under as_lock. */
#define INV_KEPT 64u
#define INV_ALL (~0ULL)
static struct Inval { u64 addr, len; } g_inval[INV_KEPT];
static unsigned long g_jit_inval_gen = 1;
/* The thread that published the newest, as long as no other has come for it:
 * it may still add to it. A code generator flushes line by line, and its lines
 * are one range to the others. */
static const CPU *g_inval_open;

static void inval_publish(CPU *c, u64 addr, u64 len) {
    JitEnv *own = c ? c->eng.jit : NULL;
    as_lock();
    unsigned long g = g_jit_inval_gen;
    struct Inval *r = &g_inval[g % INV_KEPT];
    if (c && g_inval_open == c &&
        addr <= r->addr + r->len && r->addr <= addr + len) {
        const u64 end = addr + len > r->addr + r->len ? addr + len : r->addr + r->len;
        if (addr < r->addr) r->addr = addr;
        r->len = end - r->addr;
    } else {
        r = &g_inval[++g % INV_KEPT];
        r->addr = addr;
        r->len = len;
        g_inval_open = len == INV_ALL ? NULL : c;
        __atomic_store_n(&g_jit_inval_gen, g, __ATOMIC_RELEASE);
        /* The caller's own are gone already: up to date, unless another
         * thread's range is still to come. */
        if (own && own->mode_gen == g - 1) own->mode_gen = g;
    }
    for (int i = 0; i < g_jit_envs_n; i++) {
        JitEnv *e = g_jit_envs[i];
        if (e != own) __atomic_store_n(&e->interrupt, 1, __ATOMIC_RELEASE);
    }
    as_unlock();
}

/* Refuses the JIT (nonzero) when the registry is full. An unregistered thread
 * never has its interrupt flag raised by jit_notify_mapping_change, so it
 * would keep running translations of code another thread has since unmapped,
 * reprotected or rewritten -- silently executing stale native code. Falling
 * back to the interpreter is slow; running the wrong instructions is not a
 * trade we get to make. */
static int va_attach(CPU *c, JitEnv *env) {
    int ok = -1;
    as_lock();
    env->mode_gen = g_jit_inval_gen;
    g_inval_open = NULL;                /* this one has it behind it */
    if (g_jit_envs_n < JIT_ENVS_MAX) {
        g_jit_envs[g_jit_envs_n++] = env;
        ok = 0;
        /* The thread has been running guest code without one, warming up
         * (jit_run), and nobody could tell it of a mapping changed since it
         * last looked: its D-TLB and its page of code are the old one's. */
        if (__atomic_load_n(c->eng.gen_src, __ATOMIC_RELAXED) != c->eng.gen)
            env->interrupt = 1;
    }
    as_unlock();
    return ok;
}

static void va_detach(CPU *c, JitEnv *env) {
    (void)c;
    as_lock();
    for (int i = 0; i < g_jit_envs_n; i++) {
        if (g_jit_envs[i] != env) continue;
        g_jit_envs[i] = g_jit_envs[--g_jit_envs_n];
        break;
    }
    as_unlock();
}

void jit_notify_mapping_change(void) {
    if (!jit_was_on()) return;
    as_lock();
    for (int i = 0; i < g_jit_envs_n; i++)
        __atomic_store_n(&g_jit_envs[i]->interrupt, 1, __ATOMIC_RELEASE);
    as_unlock();
}

void jit_signal_interrupt(void) {
    CPU *c = as_cpu_current();      /* own-thread TLS: prewarmed */
    if (c) jit_interrupt(c);
}

/* The safepoint: resync this thread's D-TLB/fetch cache (generated fast
 * paths skip the per-access generation check translate() performs, so empty
 * the D-TLB eagerly rather than lazily), and drop what other threads have
 * invalidated since. */
static int va_resync(CPU *c, JitEnv *env) {
    jit_dtlb_reset();
    if (__atomic_load_n(&g_jit_inval_gen, __ATOMIC_ACQUIRE) == env->mode_gen)
        return 0;
    struct Inval todo[INV_KEPT];
    unsigned n = 0;
    as_lock();
    const unsigned long g = g_jit_inval_gen;
    bool all = g - env->mode_gen > INV_KEPT;
    while (!all && env->mode_gen != g) {
        todo[n] = g_inval[++env->mode_gen % INV_KEPT];
        all = todo[n++].len == INV_ALL;
    }
    env->mode_gen = g;
    g_inval_open = NULL;
    as_unlock();
    if (all) return 1;
    for (unsigned i = 0; i < n; i++) jit_drop_range(c, todo[i].addr, todo[i].len);
    return 0;
}

/* The guest shares the descriptor table: the runtime's own memfd lives in
 * one fd window (machine.h, "the emulator's own descriptors"), so the guest
 * never sees its number and a sibling's fork cannot hand its child a copy. */
static void va_private_fd(int enter) {
    if (enter) fdwin_enter(); else fdwin_leave();
}

/* ---- global sticky code map ----
 * One bit per line of guest memory (what one IC IVAU covers) that ever held
 * code some thread translated. Monotonic (never cleared), so it is race-free
 * with plain atomic OR and a fork child can keep the inherited copy. Used only
 * to decide whether an invalidation is anyone's business; false positives cost
 * a look at the safepoint. 64 MiB of guest VA per lazily-allocated chunk,
 * whose 128 KB are touched where there is code. */
#define CM_LINE_BITS  6                          /* CTR_EL0.IminLine: 64 bytes */
#define CM_CHUNK_BITS 26
/* L1 spans the whole guest VA. Derived from GUEST_VA_BITS (as mem.c's page
 * table is) so widening the guest VA can never leave this table too small: a
 * stale constant here indexes g_codemap[] out of bounds for high guest
 * addresses (Go's arena hints live near the top of the VA), which reads a
 * garbage pointer and faults the host in codemap_any. */
#define CM_L1_BITS    (GUEST_VA_BITS - CM_CHUNK_BITS)
#define CM_LINES      (1u << (CM_CHUNK_BITS - CM_LINE_BITS))
static u32 *g_codemap[1u << CM_L1_BITS];         /* [CM_LINES / 32] each */
static int g_codemap_lost;                       /* no memory for a chunk: any
                                                  * line may have held code */

/* The instructions [pc, pc + 4 * n), within a page. */
static void codemap_mark(u64 pc, u32 n) {
    u32 **slot = &g_codemap[pc >> CM_CHUNK_BITS];
    u32 *map = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (!map) {
        u32 *fresh = calloc(CM_LINES / 32, sizeof *fresh), *expect = NULL;
        if (!fresh) {
            __atomic_store_n(&g_codemap_lost, 1, __ATOMIC_SEQ_CST);
            return;
        }
        if (__atomic_compare_exchange_n(slot, &expect, fresh, false,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            map = fresh;
        else { free(fresh); map = expect; }
    }
    u32 line = (u32)(pc >> CM_LINE_BITS) & (CM_LINES - 1);
    const u32 last = (u32)((pc + 4 * n - 1) >> CM_LINE_BITS) & (CM_LINES - 1);
    for (; line <= last; line++) {
        const u32 bit = 1u << (line & 31);
        if (!(__atomic_load_n(&map[line / 32], __ATOMIC_RELAXED) & bit))
            __atomic_fetch_or(&map[line / 32], bit, __ATOMIC_SEQ_CST);
    }
}

/* Has [addr, addr + len) ever held any? */
static int codemap_any(u64 addr, u64 len) {
    if (__atomic_load_n(&g_codemap_lost, __ATOMIC_ACQUIRE)) return 1;
    const u64 end = addr + len;
    for (u64 at = addr, stop; at < end; at = stop) {
        stop = ((at >> CM_CHUNK_BITS) + 1) << CM_CHUNK_BITS;
        if (stop > end) stop = end;
        const u32 *map = __atomic_load_n(&g_codemap[at >> CM_CHUNK_BITS], __ATOMIC_ACQUIRE);
        if (!map) continue;
        const u32 a = (u32)(at >> CM_LINE_BITS) & (CM_LINES - 1);
        const u32 z = (u32)((stop - 1) >> CM_LINE_BITS) & (CM_LINES - 1);
        for (u32 w = a / 32; w <= z / 32; w++) {
            u32 m = __atomic_load_n(&map[w], __ATOMIC_RELAXED);
            if (w == a / 32) m &= ~0u << (a & 31);
            if (w == z / 32) m &= ~0u >> (31 - (z & 31));
            if (m) return 1;
        }
    }
    return 0;
}

static void va_translated(CPU *c, const JBlock *b) {
    (void)c;
    codemap_mark(b->pc, b->ninsns);
}

/* IC IVAU, Xt. TBI0: cache maintenance by VA ignores the address's top byte,
 * exactly as a data access does (mem.c's translate()), so a tagged code
 * pointer still names the page it really lives on. */
static void va_ic_ivau(CPU *c, u64 va) {
    (void)c;
    va &= A64_TBI_MASK;
    jit_invalidate_range(va & ~63ULL, 64);
}

const JitCoherence jit_va_coherence = {
    .attach      = va_attach,
    .detach      = va_detach,
    .translated  = va_translated,
    .ic_ivau     = va_ic_ivau,
    .resync      = va_resync,
    .private_fd  = va_private_fd,
};

/* ---- coherence entry points ---- */

void jit_invalidate_range(u64 addr, u64 len) {
    if (!jit_was_on() || !len) return;
    /* IC IVAU hands this an arbitrary guest register value, so the range is
     * not known to be a valid guest VA. Anything at or above GUEST_TASK_SIZE
     * is unmappable by construction and can hold no translation, while the
     * codemap is sized for that space alone -- indexing it with such an
     * address reads past g_codemap[] and faults the host. Clamp. */
    if (addr >= GUEST_TASK_SIZE) return;
    if (len > GUEST_TASK_SIZE - addr) len = GUEST_TASK_SIZE - addr;
    /* What was written is seen by a thread that translates it now, or what
     * that thread has noted is seen here (jit_translate). */
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (!codemap_any(addr, len)) return;
    CPU *c = as_cpu_current();
    if (c) jit_drop_range(c, addr, len);
    inval_publish(c, addr, len);
}

void jit_execve_flush(void) {
    if (!jit_was_on()) return;
    CPU *c = as_cpu_current();
    if (c) jit_flush(c);
    inval_publish(c, 0, INV_ALL);
}

void jit_fork_child(void) {
    /* Single-threaded now; parent threads' registrations are meaningless and
     * a dual-mapped cache aliases the parent's future writes. Reset all. */
    g_jit_envs_n = 0;
    CPU *c = as_cpu_current();
    if (c) jit_cpu_forked(c);
}
