/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* JIT runtime: a CPU's code cache and block tables, the dispatch loop, what
 * generated code leaves to C (jit_priv.h, "sites"), and the coherence both
 * modes share. What each mode adds -- how a page's translations learn that its
 * code changed -- is the program's (its JitCoherence, jit.h).
 *
 * Translation unit is a basic block (ends at any branch/system instruction,
 * capped, never crossing a 4 KB guest page). Anything not translated inline
 * is a call to jit_exec1 -> exec_a64, so semantics are the interpreter's by
 * construction. Code is translated once it has run a few times (run_cold);
 * until then the predecoded tier has it. Both keep all of the guest's state in
 * the CPU between two blocks, which is where one hands over to the other.
 *
 * Coherence:
 *  - Block identity: the lookup key is (pc << 3 | ctx) -- EL0, the MMU, the
 *    SP bank, the FPEN trap (jit_ctx) -- AND the code page's host pointer as
 *    resolved at dispatch time through the fetch cache. A full system's TTBR
 *    switch or remap changes the resolution and misses naturally:
 *    correctness never depends on observing TLBI.
 *  - Invalidation goes by page key (JBlock.page): the physical page in a
 *    full system, where stores and DMA name memory physically, the virtual
 *    page in user mode, where munmap, mprotect and IC IVAU name it. The
 *    program drops the blocks made of a range's code when it learns that it
 *    changed (jit_drop_range): the page is what they are found by, the range
 *    what decides, so a line rewritten in a page of functions costs the ones
 *    in it. A block dropping itself from a call to the runtime runs its stale
 *    tail to the block's end (code memory is bump-allocated, never reused
 *    before a full flush) -- architecturally permitted without IC IVAU+ISB,
 *    and bounded at JIT_MAX_BLOCK_INSNS.
 *  - Chaining: in user mode across pages, since every change of what a VA
 *    holds reaches the JIT as an invalidation; in a full system only to a
 *    same-page, same-ctx successor, because the guest remaps without telling
 *    anyone and a chained jump bypasses the dispatcher's verification --
 *    within one page and one context, the entry check that validated the
 *    successor covers its predecessor's page too.
 *  - The jump cache (indirect branches) is VA-keyed: an entry goes with its
 *    block, and every entry with the CPU's code epoch (CpuEngine.code_epoch:
 *    a full system's TLB maintenance) and with a flush.
 *  - D-TLB: what an inline access finds missing in it, it has filled by the
 *    mem.h slow paths (jit_refill), so TLB maintenance is inherited from the
 *    interpreter. The inline probe skips what an interpreter access checks
 *    lazily (CpuEngine.gen_src);
 *    where another thread can change the mappings, the program raises
 *    `interrupt` and resyncs the D-TLB at the safepoint (JitCoherence.resync).
 *  - IRQ/timer (a full system): the block-entry safepoint exits when
 *    c->icount reaches env->icount_deadline, so chained hot loops return to
 *    the run loop at its cadence; the dispatcher checks the CPU's attention
 *    and the interrupt lines between blocks. User mode's one deadline,
 *    --max-insn's, is the dispatcher's alone: under it blocks run unchained
 *    (jit_run).
 *
 * jit_flush_all reuses cache memory; it must only run from jit_run's C loop
 * or code outside generated code (never while a block that could be reached
 * again is still on the native call stack). */
#include <fcntl.h>
#include <fenv.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "esr.h"
#include "predecode.h"
#include "jit_priv.h"
#include "pdrun.h"
#include "ir.h"

int g_jit;                          /* set by the program's command line */

/* The guest's flush-to-zero modes, as the IR spells them. What they cost the
 * inline FP surface is ir.h's vop_fpcr_blocked: nothing at all on a host that
 * can carry them in its own FPCR, the whole sensitive surface elsewhere.
 * FPCR.RMode is NOT here -- the classes that care about it carry their own
 * runtime gate. */
static inline u8 jit_fpmode(const CPU *c) {
    return (u8)(((c->fpcr >> 24) & 1u) * FPMODE_FZ |
                ((c->fpcr >> 19) & 1u) * FPMODE_FZ16);
}

/* ---- backend stubs for hosts without a code generator ---- */
#if !defined(__x86_64__) && !defined(__aarch64__) && !defined(__i386__) && \
    !defined(__arm__)
int  be_available(void) { return 0; }
void be_emit_thunks(Emit *e, JitEnv *env) { (void)e; (void)env; }
int  be_emit_block(Emit *e, JitEnv *env, JBlock *b, const struct IRBlock *ir) {
    (void)e; (void)env; (void)b; (void)ir;
    return -1;
}
void be_patch_chain(JitEnv *env, JBlock *b, int slot, const u8 *target_rx) {
    (void)env; (void)b; (void)slot; (void)target_rx;
}
void be_unpatch_chain(JitEnv *env, JBlock *b, int slot) {
    (void)env; (void)b; (void)slot;
}
void be_flush_icache(const u8 *rx, const u8 *rw, size_t len) {
    (void)rx; (void)rw; (void)len;
}
int be_vop_ok(unsigned vclass, u32 insn) {
    (void)vclass; (void)insn;
    return 0;
}
#endif

int jit_backend_available(void) { return be_available(); }

/* The CPU's JIT, as a signal handler or another thread may see it: published
 * once complete (jit_run), withdrawn before it is torn down. */
static inline JitEnv *cpu_jit(CPU *c) {
    return __atomic_load_n(&c->eng.jit, __ATOMIC_ACQUIRE);
}

void jit_interrupt(CPU *c) {
    JitEnv *env = cpu_jit(c);
    if (env) __atomic_store_n(&env->interrupt, 1, __ATOMIC_RELEASE);
}

/* ---- host bus faults in generated code ---- */

int jit_pc_in_generated(CPU *c, const void *pc) {
    JitEnv *env = cpu_jit(c);
    if (!env || !env->active || !env->cache_rx) return 0;
    const u8 *p = (const u8 *)pc;
    return p >= env->cache_rx && p < env->cache_rx + env->cache_size;
}

/* The thread was in generated code, and so not in the translator: the table
 * is whole. */
const void *jit_fault_fixup(CPU *c, const void *pc) {
    JitEnv *env = cpu_jit(c);
    if (!env || !jit_pc_in_generated(c, pc)) return NULL;
    u32 off = (u32)((const u8 *)pc - env->cache_rx);
    u32 lo = 0, hi = env->nsites;
    while (lo < hi) {                       /* last site with fast <= off */
        u32 mid = lo + (hi - lo) / 2;
        if (env->sites[mid].fast <= off) lo = mid + 1; else hi = mid;
    }
    if (lo == 0 || off >= env->sites[lo - 1].done) return NULL;   /* no access */
    env->bus_site = lo - 1;
    return env->bus_rx;
}

/* ---- optional helper-call profiler (<prefix>JIT_STATS=1 or =/path) ----
 * Ranks the exact instruction words still executed through the exec_a64
 * helper, so inlining work can be aimed at what a workload actually runs
 * (feed the words to a disassembler). Each CPU counts into an open-addressed
 * table of its own, merged into the process-wide one when the CPU is
 * released; the process dumps the top entries at exit, after merging the
 * CPU of the thread that exits. The icount ratio covers merged CPUs only --
 * fine for a profiler. */
#define JSTAT_SLOTS 4096
typedef struct JStat { u32 word; u32 pad_; u64 count; } JStat;
/* -1 until the first CPU's JIT setup decides; then 0 or 1. Shared by every
 * guest thread and settled (or cleared, on an allocation failure) by
 * whichever gets there first, so it moves through relaxed atomics for the
 * same reason g_jit does -- the answer is the same whoever computes it, but a
 * plain int written by one thread and read by another is still a data
 * race. */
static int g_jit_stats = -1;
static int g_jstat_fd = -1;                  /* parked dup of stderr */
static const char *g_jstat_path;             /* =/file: append */
static JStat g_jstat[JSTAT_SLOTS];
static u64 g_jstat_lost, g_jstat_icount, g_jstat_ntrans, g_jstat_ndisp;
static u32 g_jstat_flushes;
static pthread_mutex_t g_jstat_mu = PTHREAD_MUTEX_INITIALIZER;
/* The CPU this thread set a JIT up for: the one the exit-time dump merges.
 * Only the statistics read it, never a hot path. */
static __thread JitEnv *t_jstat_env;

/* A lock held by a sibling at fork is inherited locked and ownerless whether
 * or not it is on a hot path, and a wedged child under the one knob that
 * exists to diagnose the JIT would be a poor place to find that out. It is
 * the outermost of the program's locks; nothing is taken under it. */
void jit_locks_take(void)   { pthread_mutex_lock(&g_jstat_mu); }
void jit_locks_drop(void)   { pthread_mutex_unlock(&g_jstat_mu); }
void jit_locks_reinit(void) { pthread_mutex_init(&g_jstat_mu, NULL); }

static inline int jstat_on(void) {
    return __atomic_load_n(&g_jit_stats, __ATOMIC_RELAXED) > 0;
}

static void jstat_add(JStat *tab, u32 insn, u64 n, u64 *lost) {
    u32 h = (insn ^ (insn >> 13) ^ (insn >> 25)) & (JSTAT_SLOTS - 1);
    for (u32 i = 0; i < 8; i++) {
        JStat *s = &tab[(h + i) & (JSTAT_SLOTS - 1)];
        if (s->count == 0) s->word = insn;
        if (s->word == insn) { s->count += n; return; }
    }
    *lost += n;
}

/* Out of line: inlined into jit_exec1, its allocation would cost every
 * helper call a saved register. */
static __attribute__((noinline, cold)) void jstat_bump(JitEnv *env, u32 insn) {
    if (!env->jstat) {
        env->jstat = calloc(JSTAT_SLOTS, sizeof *env->jstat);
        if (!env->jstat) { __atomic_store_n(&g_jit_stats, 0, __ATOMIC_RELAXED); return; }
    }
    jstat_add(env->jstat, insn, 1, &env->jstat_lost);
}

/* Fold a CPU's counts into the process-wide ones, and start it over. */
static void jstat_merge(JitEnv *env) {
    pthread_mutex_lock(&g_jstat_mu);
    if (env->jstat)
        for (u32 i = 0; i < JSTAT_SLOTS; i++)
            if (env->jstat[i].count)
                jstat_add(g_jstat, env->jstat[i].word, env->jstat[i].count,
                          &g_jstat_lost);
    g_jstat_lost += env->jstat_lost;
    g_jstat_icount += env->c->icount;
    g_jstat_ntrans += env->ntrans;
    g_jstat_ndisp += env->ndisp;
    g_jstat_flushes += env->flush_count;
    pthread_mutex_unlock(&g_jstat_mu);
    free(env->jstat);
    env->jstat = NULL;
    env->jstat_lost = env->ntrans = env->ndisp = 0;
}

static const char *jstat_class(u32 w) {
    if ((w >> 24) == 0xD5) return "system";
    if ((w & 0x3F000000u) == 0x08000000u) return "excl";
    if ((w & 0x3F200C00u) == 0x38200000u) return "lse";   /* V=0 only */
    unsigned grp = (w >> 25) & 0xf;
    if (grp == 0xa || grp == 0xb) return "branch";
    if ((grp & 5) == 4) return "ldst";
    if ((grp & 7) == 7) return "fpsimd";
    return "other";
}

static int jstat_cmp(const void *a, const void *b) {
    u64 ca = ((const JStat *)a)->count, cb = ((const JStat *)b)->count;
    return (ca < cb) - (ca > cb);
}

static void jstat_dump(void) {
    static int done;
    if (done) return;
    done = 1;
    if (t_jstat_env && t_jstat_env->active) jstat_merge(t_jstat_env);
    pthread_mutex_lock(&g_jstat_mu);
    u64 total = g_jstat_lost;
    for (u32 i = 0; i < JSTAT_SLOTS; i++) total += g_jstat[i].count;
    /* The guest may have closed stderr (in user mode fd 2 is shared with
     * it): write to the fd parked at enable time, or append to =<path>. */
    int fd = g_jstat_path
                 ? open(g_jstat_path, O_WRONLY | O_CREAT | O_APPEND, 0644)
                 : g_jstat_fd;
    if (total && fd >= 0) {
        qsort(g_jstat, JSTAT_SLOTS, sizeof *g_jstat, jstat_cmp);
        dprintf(fd, "[jit-stats pid %d] %llu helper insns",
                (int)getpid(), (unsigned long long)total);
        if (g_jstat_icount) {
            /* The percentage math is the one host-FP use outside guest FP:
             * fence it so the sticky FPSR flag accumulation never sees it. */
            fexcept_t saved;
            fegetexceptflag(&saved, FE_ALL_EXCEPT);
            dprintf(fd, " / %llu executed (%.2f%%)",
                    (unsigned long long)g_jstat_icount,
                    100.0 * (double)total / (double)g_jstat_icount);
            fesetexceptflag(&saved, FE_ALL_EXCEPT);
        }
        dprintf(fd, "\n");
        dprintf(fd, "[jit-stats] %u flushes, %llu translations, %llu dispatches\n",
                (unsigned)g_jstat_flushes, (unsigned long long)g_jstat_ntrans,
                (unsigned long long)g_jstat_ndisp);
        for (u32 i = 0; i < 32 && g_jstat[i].count; i++)
            dprintf(fd, "[jit-stats]  %12llu  %08x  %s\n",
                    (unsigned long long)g_jstat[i].count,
                    (unsigned)g_jstat[i].word, jstat_class(g_jstat[i].word));
        if (g_jstat_lost)
            dprintf(fd, "[jit-stats]  %12llu  (table overflow)\n",
                    (unsigned long long)g_jstat_lost);
    }
    if (g_jstat_path && fd >= 0) close(fd);
    pthread_mutex_unlock(&g_jstat_mu);
}

void jit_stats_flush(void) {
    if (jstat_on()) jstat_dump();
}

/* Decide, once per process, whether the statistics and the block dump are
 * on. */
static void jstat_settle(void) {
    pthread_mutex_lock(&g_jstat_mu);
    if (__atomic_load_n(&g_jit_stats, __ATOMIC_RELAXED) < 0) {
        const char *s = arm64_getenv("JIT_STATS");
        __atomic_store_n(&g_jit_stats, s != NULL, __ATOMIC_RELAXED);
        if (s) {
            if (s[0] == '/') g_jstat_path = s;
            else {
                g_jstat_fd = fcntl(2, F_DUPFD_CLOEXEC, 900);
                if (g_jstat_fd < 0) g_jstat_fd = 2;
            }
            atexit(jstat_dump);
        }
    }
    pthread_mutex_unlock(&g_jstat_mu);
}

/* ---- optional per-block code dump (<prefix>JIT_DUMP=<path> or =1) ----
 * Every translated block's host bytes are pwritten into
 * <path>.<pid>.<tid>.code at the block's code-cache offset -- the file is
 * a sparse image of the cache, so chain/thunk jump targets in a disassembly
 * line up with file offsets -- plus one text line per block in
 * <path>.<pid>.<tid>.map (pc, offset, length, the guest words). <path> is
 * "jit-dump" for =1.
 * Disassemble a block with:
 *   objdump -D -b binary -m i386:x86-64 (or aarch64) \
 *     --start-address=0x<off> --stop-address=0x<off+len> <...>.code
 * After a cache flush offsets are reused; correlate .map lines in order. */
static const char *jdump_prefix(void) {
    static const char *prefix;
    static int read;
    if (!__atomic_load_n(&read, __ATOMIC_ACQUIRE)) {
        const char *d = arm64_getenv("JIT_DUMP");
        prefix = d ? ((d[0] && strcmp(d, "1") != 0) ? d : "jit-dump") : NULL;
        __atomic_store_n(&read, 1, __ATOMIC_RELEASE);
    }
    return prefix;
}

static void jdump_open(JitEnv *env, const char *prefix) {
    char name[256];
    unsigned long tid = (unsigned long)syscall(SYS_gettid);
    snprintf(name, sizeof name, "%s.%d.%lu.code", prefix, (int)getpid(), tid);
    env->jdump_code_fd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    snprintf(name, sizeof name, "%s.%d.%lu.map", prefix, (int)getpid(), tid);
    env->jdump_map_fd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (env->jdump_code_fd >= 0)             /* thunks live at offset 0 */
        (void)!pwrite(env->jdump_code_fd, env->cache_rw,
                      (size_t)(env->blocks_start_rw - env->cache_rw), 0);
}

static void jdump_block(JitEnv *env, CPU *c, JBlock *b, const u8 *rw_end,
                        const char *prefix) {
    if (env->jdump_code_fd < 0 && env->jdump_map_fd < 0) jdump_open(env, prefix);
    size_t off = (size_t)(b->code - env->cache_rx);
    size_t len = (size_t)(rw_end - (env->cache_rw + off));
    if (env->jdump_code_fd >= 0)
        (void)!pwrite(env->jdump_code_fd, env->cache_rw + off, len, (off_t)off);
    if (env->jdump_map_fd < 0) return;
    char line[JIT_MAX_BLOCK_INSNS * 9 + 96];
    int k = snprintf(line, sizeof line,
                     "pc=0x%llx off=0x%zx len=%zu ninsns=%u guest:",
                     (unsigned long long)b->pc, off, len, b->ninsns);
    for (u32 i = 0; i < b->ninsns && k < (int)sizeof line - 10; i++) {
        u32 w;
        if (!mem_ifetch(c, b->pc + 4 * i, &w)) break;
        k += snprintf(line + k, sizeof line - (size_t)k, " %08x", w);
    }
    line[k++] = '\n';
    (void)!write(env->jdump_map_fd, line, (size_t)k);
}

/* ---- code cache ---- */

static size_t jit_cache_size(void) {
    const char *s = arm64_getenv("JIT_MB");
    long mb = s ? atol(s) : 32;
    if (mb < 1) mb = 1;
    /* A backend's direct branch must span the whole cache (block -> epilogue,
     * and one block -> another when chained). */
    if (mb > JIT_CACHE_MAX_MB) mb = JIT_CACHE_MAX_MB;
    return (size_t)mb << 20;
}

/* RWX if the host allows it; else a dual-mapped memfd (RW + RX views of the
 * same pages) for W^X hosts. memfd_create may itself be unavailable or
 * blocked -- then the JIT degrades to the interpreter. */
static int cache_alloc(CPU *c, JitEnv *env) {
    size_t size = jit_cache_size();
    void *p = mmap(NULL, size, PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p != MAP_FAILED) {
        env->cache_rw = env->cache_rx = p;
        env->cache_size = size;
        return 0;
    }
#ifdef SYS_memfd_create
    /* The descriptor lives only until both views are mapped: the mappings
     * keep the pages. Its whole life is one JitCoherence.private_fd bracket (in
     * user mode the guest shares the descriptor table, and must neither see
     * it nor have a sibling's fork hand its child a copy). */
    const JitCoherence *jc = c->eng.ops->jit;
    if (jc->private_fd) jc->private_fd(1);
    int fd = (int)syscall(SYS_memfd_create, "a64-jit", 1 /*MFD_CLOEXEC*/);
    void *rw = MAP_FAILED, *rx = MAP_FAILED;
    if (fd >= 0 && ftruncate(fd, (off_t)size) == 0) {
        rw = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        rx = mmap(NULL, size, PROT_READ | PROT_EXEC, MAP_SHARED, fd, 0);
    }
    if (fd >= 0) close(fd);
    if (jc->private_fd) jc->private_fd(0);
    if (rw != MAP_FAILED && rx != MAP_FAILED) {
        env->cache_rw = rw;
        env->cache_rx = rx;
        env->cache_size = size;
        return 0;
    }
    if (rw != MAP_FAILED) munmap(rw, size);
    if (rx != MAP_FAILED) munmap(rx, size);
#endif
    return -1;
}

static const u8 *rx_of(JitEnv *env, const u8 *rw) {
    return env->cache_rx + (rw - env->cache_rw);
}

/* ---- jump cache ---- */

/* The empty pattern (see JitEnv.jcache). */
#define JC_EMPTY_TAG (~0ULL)

static inline void jcache_empty(JitEnv *env, u32 i) {
    env->jcache[i].tag = JC_EMPTY_TAG;
    env->jcache[i].code = env->jc_miss_rx;
}

static void jcache_reset(JitEnv *env) {
    for (u32 i = 0; i < JIT_JC_SIZE; i++) jcache_empty(env, i);
    env->jc_ndirty = 0;
}

/* Empty what was filled since the last purge. */
static void jcache_purge(JitEnv *env) {
    if (env->jc_ndirty <= JIT_JC_DIRTY_MAX) {
        for (u32 i = 0; i < env->jc_ndirty; i++)
            jcache_empty(env, env->jc_dirty[i]);
        env->jc_ndirty = 0;
    } else {
        jcache_reset(env);
    }
}

static inline u32 jcache_index(u64 pc) {
    return (u32)(pc >> 2) & (JIT_JC_SIZE - 1);
}

static inline JBlock **hash_head(JitEnv *env, u64 tag) {
    return &env->hash[(u32)(tag >> 5) & env->hash_mask];
}

/* Must only run from the dispatcher's C loop, or outside generated code,
 * never from a helper while a block is still on the native call stack (its
 * memory would be reused). */
static void jit_flush_all(JitEnv *env) {
    if (env->nblocks < env->hash_mask / 16) {   /* few: not all of the table */
        for (u32 i = 0; i < env->nblocks; i++)
            *hash_head(env, env->arena[i].tag) = NULL;
    } else {
        memset(env->hash, 0, (env->hash_mask + (size_t)1) * sizeof *env->hash);
    }
    memset(env->pages, 0, JIT_PAGE_TBL * sizeof *env->pages);
    jcache_reset(env);
    env->nblocks = 0;
    env->nedges = 0;
    env->nsites = 0;
    env->naccs = 0;
    env->ptr = env->blocks_start_rw;
    env->flush_count++;
}

static void jit_env_destroy(JitEnv *env) {
    if (env->cache_rw) munmap(env->cache_rw, env->cache_size);
    if (env->cache_rx && env->cache_rx != env->cache_rw)
        munmap((void *)env->cache_rx, env->cache_size);
    if (env->jdump_code_fd >= 0) close(env->jdump_code_fd);
    if (env->jdump_map_fd >= 0) close(env->jdump_map_fd);
    free(env->hash);
    free(env->pages);
    free(env->arena);
    free(env->edges);
    free(env->sites);
    free(env->accs);
    free(env->ir);
    free(env->out);
    free(env->jstat);
    if (t_jstat_env == env) t_jstat_env = NULL;
    free(env);
}

/* What SCTLR_EL1 and CNTKCTL_EL1 open to EL0 (sysreg.c el0_allowed): UMA,
 * DZE, UCT, UCI; EL0PCTEN, EL0VCTEN, EL0VTEN, EL0PTEN. */
static inline u64 jit_el0cfg(const CPU *c) {
    return (c->sctlr[1] & ((1ULL << 9) | (1ULL << 14) | (1ULL << 15) | (1ULL << 26))) |
           ((c->cntkctl_el1 & 0x303) << 32);
}

static JitEnv *jit_env_new(CPU *c) {
    if (!be_available()) return NULL;
    JitEnv *env = calloc(1, sizeof *env);
    if (!env) return NULL;
    env->c = c;
    env->jdump_code_fd = env->jdump_map_fd = -1;
    env->helper_refill = (void *)jit_refill;
    env->helper_site = (void *)jit_site;
    env->helper_call1 = (void *)jit_call1;
    env->dtlb = c->eng.dtlb;
    env->slowmem = arm64_getenv("JIT_SLOWMEM") != NULL;
    env->jc_epoch = c->eng.code_epoch;
    env->el0cfg = jit_el0cfg(c);
    jstat_settle();
    if (cache_alloc(c, env) < 0) { free(env); return NULL; }
    const size_t n = env->cache_size / JIT_BLOCK_AVG_BYTES;
    env->max_blocks = (u32)n;
    env->max_sites = (u32)n * JIT_BLOCK_AVG_SITES;
    size_t buckets = 1024;
    while (buckets < n / 2) buckets *= 2;
    env->hash_mask = (u32)buckets - 1;
    env->hash = calloc(buckets, sizeof *env->hash);
    env->pages = calloc(JIT_PAGE_TBL, sizeof *env->pages);
    env->arena = malloc(n * sizeof *env->arena);
    env->edges = malloc(2 * n * sizeof *env->edges);
    env->cap_sites = env->max_sites < JIT_SITES_START ? env->max_sites : JIT_SITES_START;
    env->sites = malloc(env->cap_sites * sizeof *env->sites);
    env->accs = malloc(env->cap_sites * sizeof *env->accs);
    if (!env->hash || !env->pages || !env->arena || !env->edges ||
        !env->sites || !env->accs) {
        jit_env_destroy(env);
        return NULL;
    }
    Emit e = { env->cache_rw, env->cache_rx,
               env->cache_rw + 4096, 0 };
    be_emit_thunks(&e, env);
    if (e.overflow) { jit_env_destroy(env); return NULL; }
    be_flush_icache(env->cache_rx, env->cache_rw,
                    (size_t)(e.rw - env->cache_rw));
    env->blocks_start_rw =
        env->cache_rw + (((e.rw - env->cache_rw) + 15) & ~15L);
    env->ptr = env->blocks_start_rw;
    env->end = env->cache_rw + env->cache_size;
    jcache_reset(env);                  /* needs jc_miss_rx, from the thunks */
    if (c->eng.ops->jit->attach(c, env) != 0) { jit_env_destroy(env); return NULL; }
    env->active = 1;
    t_jstat_env = env;
    return env;
}

/* ---- block table ---- */


static JBlock *jit_lookup(JitEnv *env, u64 tag, const u8 *host_page) {
    JBlock *b = *hash_head(env, tag);
    while (b && (b->tag != tag || b->host_page != host_page))
        b = b->hash_next;
    return b;
}

/* ---- SMC thrash guard (by page key) ---- */
static inline struct JThrash *thrash_of(JitEnv *env, u64 page) {
    return &env->thrash[(page >> 12) & (JIT_THRASH_SLOTS - 1)];
}
static void thrash_bump(JitEnv *env, u64 page) {
    struct JThrash *t = thrash_of(env, page);
    const u64 now = env->c->icount;
    if (t->page != page || now - t->at > JIT_THRASH_WINDOW) t->count = 0;
    t->page = page;
    t->at = now;
    t->count++;
}
static inline int thrash_hot(JitEnv *env, u64 page) {
    const struct JThrash *t = thrash_of(env, page);
    return t->page == page && t->count >= JIT_THRASH_LIMIT &&
           env->c->icount - t->at <= JIT_THRASH_WINDOW;
}

/* Remove b from the hash table, unpatch every chained direct jump INTO it
 * back to its dispatcher stub, and empty its jump-cache entry: the only slot
 * a block is ever filled into, and only it holds b's code. The caller
 * removes b from its page list. b's code memory stays allocated, so a block
 * invalidating itself from a store helper can still run its own tail. */
static void jit_unlink_block(JitEnv *env, JBlock *b) {
    JBlock **hp = hash_head(env, b->tag);
    while (*hp && *hp != b) hp = &(*hp)->hash_next;
    if (*hp) *hp = b->hash_next;
    for (u32 ei = b->in_head; ei != ~0u; ) {
        JEdge *ed = &env->edges[ei];
        JBlock *from = &env->arena[ed->from];
        if (from->patched[ed->slot]) {
            be_unpatch_chain(env, from, ed->slot);
            be_flush_icache(from->code + from->exit_off[ed->slot],
                            env->cache_rw + (from->code - env->cache_rx) +
                                from->exit_off[ed->slot], 16);
        }
        ei = ed->next;
    }
    b->in_head = ~0u;
    u32 jci = jcache_index(b->pc);
    if (env->jcache[jci].code == b->code) jcache_empty(env, jci);
}

void jit_drop_range(CPU *c, u64 addr, u64 len) {
    JitEnv *env = c->eng.jit;
    if (!env || !env->active || !len) return;
    const u64 last = addr + (len - 1), first = addr >> 12;
    /* Page by page, or once through all there are. */
    u64 n = (last >> 12) - first + 1, rewritten = ~0ULL;
    if (n > JIT_PAGE_TBL) n = JIT_PAGE_TBL;
    for (u64 i = 0; i < n; i++) {
        JBlock **pp = &env->pages[(first + i) & (JIT_PAGE_TBL - 1)];
        while (*pp) {
            JBlock *b = *pp;
            const u64 at = b->page | (b->pc & 0xfff);
            if (at > last || at + 4 * (u64)b->ninsns <= addr) {
                pp = &b->page_next;
                continue;
            }
            *pp = b->page_next;
            jit_unlink_block(env, b);
            if (c->eng.heat) *heat_of(c, b->pc) = 0;     /* other code now */
            if (b->page != rewritten) {
                rewritten = b->page;
                thrash_bump(env, b->page);
            }
        }
    }
}

void jit_flush(CPU *c) {
    if (c->eng.heat) memset(c->eng.heat, 0, HEAT_SIZE);
    JitEnv *env = c->eng.jit;
    if (!env || !env->active) return;
    jit_flush_all(env);
    memset(env->thrash, 0, sizeof env->thrash);
}

void jit_cpu_release(CPU *c) {
    free(c->eng.heat);
    c->eng.heat = NULL;
    JitEnv *env = c->eng.jit;
    if (!env) return;
    if (jstat_on()) jstat_merge(env);
    if (c->eng.ops->jit->detach) c->eng.ops->jit->detach(c, env);
    /* Withdrawn before it goes: a signal handler on this thread that loads
     * the pointer after this sees none, one that loaded it before has done
     * its store by the time this thread runs on. */
    __atomic_store_n(&c->eng.jit, NULL, __ATOMIC_RELEASE);
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    jit_env_destroy(env);
}

void jit_cpu_forked(CPU *c) {
    /* Nor what the parent had found worth translating: most children have
     * little to do before they run another program. */
    if (c->eng.heat) memset(c->eng.heat, 0, HEAT_SIZE);
    JitEnv *env = c->eng.jit;
    if (env) {
        __atomic_store_n(&c->eng.jit, NULL, __ATOMIC_RELEASE);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        jit_env_destroy(env);
    }
    /* Read the way every other site reads it: a fork child is single-
     * threaded, but the thread the flag was cleared on, in the parent,
     * might have been clearing it at that very moment. */
    if (jstat_on()) {
        /* Report per process; the mutex may be held by a thread that did
         * not come across. */
        pthread_mutex_init(&g_jstat_mu, NULL);
        memset(g_jstat, 0, sizeof g_jstat);
        g_jstat_lost = g_jstat_icount = g_jstat_ntrans = g_jstat_ndisp = 0;
        g_jstat_flushes = 0;
    }
}

/* ---- helpers called from generated code ---- */

/* Execute one instruction with interpreter semantics; mirrors cpu_step's
 * ordering exactly (icount++ runs even when exec_a64 raised an abort).
 * Returns nonzero when the block must stop: control transfer (including a
 * synchronous exception vectoring), or the CPU asking for attention (stop,
 * WFI/WFE halt, an interrupt it unmasked, a recorded exception, a pending
 * signal: bounds delivery latency mid-block). Inline: an instruction that has
 * no translation is as many calls slower as there are on the way to it, and
 * some loops are made of them. */
static inline __attribute__((always_inline)) u32 jit_exec1(CPU *c, u64 pc, u32 insn) {
    c->cur_insn_pc = pc;
    c->pc = pc + 4;
    exec_a64(c, insn);
    c->icount++;
    /* c->eng.jit is read on the rare paths only: held across the calls, it
     * would cost every helper call a saved register too. */
    if (UNLIKELY(jstat_on())) jstat_bump(c->eng.jit, insn);
    if (UNLIKELY(cpu_attn_pending(c))) return 1;
    /* MSR FPCR lands here (the system group is never inlined). Where the host
     * carries the mode, follow it immediately -- generated code chained after
     * this one must flush as the guest now asks. Where it does not, a mode
     * that newly matters invalidates the inline FP in every block already
     * translated, including the rest of this one, so end the block and let
     * jit_run's loop drop the cache before anything else runs. */
    fpcr_host_sync(c);
    if (UNLIKELY((jit_fpmode(c) & JIT_FPMODE_XLATE_MASK) &&
                 !(c->eng.jit->fpmode_seen & JIT_FPMODE_XLATE_MASK)))
        return 1;
    return c->pc != pc + 4;
}

/* ---- sites (jit_priv.h) ---- */

JSite *jit_site_new(JitEnv *env, int kind, const IROp *o) {
    const int call = o->op == IRO_CALL1;
    JSite *s = &env->sites[env->nsites++];
    s->pc = call ? o->imm : o->imm2pc;
    s->fast = s->done = 0;              /* the backend's to say */
    s->arg = call ? o->aux : (u32)o->imm;
    s->kind = (u8)kind;
    s->n = 0;
    s->icnt = o->icnt;
    s->ends = (call && o->w) || o->op == IRO_ALIGN;
    memset(s->g, JS_NONE, sizeof s->g);
#ifdef JIT_VPOOL
    memset(s->v, JS_NONE, sizeof s->v);
#endif
#if A64_HOST_ILP32
    memset(s->zero, 0, sizeof s->zero);
#endif
    return s;
}

JSite *jit_site_mem(JitEnv *env, const IROp *o, int k) {
    JSite *s = jit_site_new(env, JS_MEM, o);
    s->arg = env->naccs;
    s->n = (u8)k;
    for (int i = 0; i < k; i++)
        env->accs[env->naccs++] = (JAcc){
            .imm = o[i].imm, .desc = (u16)o[i].aux,
            .dpc = (u16)((o[i].imm2pc - o->imm2pc) >> 2),
            .op = o[i].op, .a = o[i].a, .b = o[i].b, .icnt = o[i].icnt };
    return s;
}

/* A D-TLB miss: fill the entry, and hand its DTLB_ADD back. Not a miss but
 * something for the site (0): an access whose bytes are in two pages -- the
 * entry probed is the last byte's, the tag asked for the first's --, a device,
 * and a page that has no translation or refuses the access. The tag is of the
 * address as the guest gave it, so where the D-TLB has the address without its
 * tag byte (TBI, user mode) each access comes here, and the addend is the one
 * for the address it has. */
u64 jit_refill(CPU *c, u64 tag, u32 ent, u32 store) {
    const u64 page = tag & ~0xfffULL;
    if (UNLIKELY((u8 *)dtlb_ent(c, page) != (u8 *)c->eng.dtlb + ent)) return 0;
    const u8 *host = c->eng.ops->dtlb_refill(c, page, store ? ACC_WRITE : ACC_READ);
    if (UNLIKELY(!host)) return 0;
    return ((u64)(uintptr_t)host - page) | 1;
}

/* Where a guest register, or a temporary of the translation, has its home. */
static inline u64 *vreg_home(JitEnv *env, CPU *c, unsigned v) {
    return v < VREG_SP ? &c->x[v] : v == VREG_SP ? cpu_cur_sp(c)
                                                 : &env->tmp_spill[v - VREG_TMP0];
}

/* What a site's g names, and a register of the host holds: a guest register,
 * or on a 32-bit host half of one (JS_HALF). */
#if A64_HOST_ILP32
static inline void site_put(JitEnv *env, CPU *c, unsigned g, uintptr_t v) {
    memcpy((u32 *)(void *)vreg_home(env, c, g >> 1) + (g & 1), &v, 4);
}
static inline uintptr_t site_get(JitEnv *env, CPU *c, unsigned g) {
    uintptr_t v;
    memcpy(&v, (u32 *)(void *)vreg_home(env, c, g >> 1) + (g & 1), 4);
    return v;
}
#else
static inline void site_put(JitEnv *env, CPU *c, unsigned g, uintptr_t v) {
    *vreg_home(env, c, g) = v;
}
static inline uintptr_t site_get(JitEnv *env, CPU *c, unsigned g) {
    return *vreg_home(env, c, g);
}
#endif

/* SP-alignment check (SCTLR_EL1.SA/SA0) of an SP known to be misaligned: 1 if
 * the current EL's is on, the fault then taken. */
static int jit_sp_check(CPU *c, u64 pc) {
    c->cur_insn_pc = pc;
    unsigned bit = (c->el == 0) ? 4 : 3;      /* SCTLR_EL1.SA0 : .SA */
    if (!((c->sctlr[1] >> bit) & 1)) return 0;
    cpu_raise_sync(c, esr_make(EC_SP_ALIGN, 0), 0);
    return 1;
}

/* One access, between memory and its registers' homes. By mem.h's slow paths,
 * which are whole accesses, hits included. False if it faulted: the exception
 * has been taken (vectored, or recorded for the run loop). */
static bool jit_access(JitEnv *env, CPU *c, u64 pc, const JAcc *a) {
    const CpuOps *ops = c->eng.ops;
    const u64 va = *vreg_home(env, c, a->a) + a->imm;
    const unsigned desc = a->desc, rt = MDESC_RT(desc);
    c->cur_insn_pc = pc;
    switch (a->op) {
        case IRO_LD: {
            const unsigned sz = 1u << MDESC_SZLOG(desc), up = 64 - 8 * sz;
            u64 v;
            if (!ops->read_slow(c, va, sz, &v)) return false;
            if (MDESC_SIGN(desc)) v = (u64)((s64)(v << up) >> up);
            if (!MDESC_IS64(desc)) v = (u32)v;
            if (MDESC_TMP(desc)) env->tmp_spill[rt & 3] = v;
            else if (rt != 31) c->x[rt] = v;
            return true;
        }
        case IRO_ST:
            return ops->write_slow(c, va, 1u << MDESC_SZLOG(desc),
                                   *vreg_home(env, c, a->b));
        case IRO_LDV: {
            V128 v = { .d = { 0, 0 } };
            if (MDESC_VSZL(desc) == 4 ? !ops->read128_slow(c, va, &v)
                                      : !ops->read_slow(c, va, 1u << MDESC_VSZL(desc), &v.d[0]))
                return false;
            c->v[rt] = v;
            return true;
        }
        default:                             /* IRO_STV */
            return MDESC_VSZL(desc) == 4
                       ? ops->write128_slow(c, va, &c->v[rt])
                       : ops->write_slow(c, va, 1u << MDESC_VSZL(desc), c->v[rt].d[0]);
    }
}

/* Leaving, icount takes what the block has retired so far, which its exits
 * would have added. An instruction that faulted counts as well: the
 * interpreter's cpu_step counts it, and jit_exec1 has. */
const u8 *jit_site(JitEnv *env, u32 site, JRegs *r) {
    const JSite *s = &env->sites[site];
    CPU *c = env->c;
    for (unsigned i = 0; i < JIT_GPOOL; i++)
        if (s->g[i] & JS_DIRTY)
            site_put(env, c, s->g[i] & ~JS_DIRTY, r->g[i]);
#ifdef JIT_VPOOL
    for (unsigned i = 0; i < JIT_VPOOL; i++)
        if (s->v[i] & JS_DIRTY) c->v[s->v[i] & 31] = r->v[i];
#endif
#if A64_HOST_ILP32
    for (unsigned g = 0; g < 32 * (sizeof s->zero / 4); g++)
        if (s->zero[g / 32] >> (g % 32) & 1) site_put(env, c, g, 0);
#endif
    switch (s->kind) {
        case JS_MEM:
            for (const JAcc *a = &env->accs[s->arg], *end = a + s->n; a < end; a++)
                if (!jit_access(env, c, s->pc + 4 * (u64)a->dpc, a)) {
                    c->icount += a->icnt + 1;
                    return NULL;
                }
            break;
        case JS_SPCHK:
            if (jit_sp_check(c, s->pc)) {
                c->icount += s->icnt + 1u;
                return NULL;
            }
            break;
        default:                             /* JS_INSN */
            if (jit_exec1(c, s->pc, s->arg) || s->ends) {
                c->icount += s->icnt;
                return NULL;
            }
            break;
    }
    for (unsigned i = 0; i < JIT_GPOOL; i++)
        if (s->g[i] != JS_NONE)
            r->g[i] = site_get(env, c, s->g[i] & ~JS_DIRTY);
#ifdef JIT_VPOOL
    for (unsigned i = 0; i < JIT_VPOOL; i++)
        if (s->v[i] != JS_NONE) r->v[i] = c->v[s->v[i] & 31];
#endif
    return env->cache_rx + s->done;
}

/* An instruction left to the interpreter. `ends`: the block does not go on
 * behind it. A system call seldom would; IC IVAU must not: the line it names
 * may be the running block's own, and everything after this point in it was
 * fetched before the rewrite. */
u32 jit_call1(JitEnv *env, u32 site) {
    const JSite *s = &env->sites[site];
    CPU *c = env->c;
    if (LIKELY(!jit_exec1(c, s->pc, s->arg)) && LIKELY(!s->ends)) return 0;
    c->icount += s->icnt;
    return 1;
}

/* ---- translation ---- */

/* Is there room for the sites of one more block, and their accesses? */
static bool sites_room(JitEnv *env) {
    while (env->nsites + JIT_BLOCK_MAX_SITES > env->cap_sites ||
           env->naccs + IR_MAX_OPS > env->cap_sites) {
        const u32 left = env->max_sites - env->cap_sites;
        const u32 cap = env->cap_sites + (left < env->cap_sites ? left : env->cap_sites);
        if (!left) return false;
        JSite *s = realloc(env->sites, cap * sizeof *s);
        if (!s) return false;
        env->sites = s;
        JAcc *a = realloc(env->accs, cap * sizeof *a);
        if (!a) return false;
        env->accs = a;
        env->cap_sites = cap;
    }
    return true;
}

static JBlock *jit_translate(JitEnv *env, CPU *c, u64 pc, u64 tag,
                             const u8 *host_page, u64 page) {
    if (!env->ir) {
        env->ir = malloc(sizeof *env->ir);
        env->out = malloc(JIT_BLOCK_MAX_OUTS * sizeof *env->out);
        if (!env->ir || !env->out) { jit_disable(); return NULL; }
    }
    u32 max_insns = JIT_MAX_BLOCK_INSNS;
    int reads = 0;
retry:
    if (env->nblocks >= env->max_blocks ||
        env->nedges + 2 > 2 * env->max_blocks ||
        (size_t)(env->end - env->ptr) < JIT_BLOCK_MAX_BYTES ||
        !sites_room(env))
        jit_flush_all(env);

    /* The entry fetch can legitimately fault (a jump to an unmapped or
     * non-executable page): the exception is taken like the interpreter's. */
    env->ir->fpmode = env->fpmode_seen;
    u32 n = jit_fe_block(c, pc, env->ir, max_insns);
    if (n == 0) return NULL;

    Emit e = { env->ptr, rx_of(env, env->ptr),
               env->ptr + JIT_BLOCK_MAX_BYTES, 0 };
    JBlock *b = &env->arena[env->nblocks];
    b->pc = pc;
    b->tag = tag;
    b->host_page = host_page;
    b->page = page;
    b->ninsns = n;
    b->code = e.rx;

    /* Its sites count once it is installed: an attempt given up below, or that
     * a host bus error in the comparison takes this thread out of, leaves none
     * behind. The table is sorted by offset (jit_fault_fixup). */
    const u32 nsites = env->nsites, naccs = env->naccs;
    const int emitted = be_emit_block(&e, env, b, env->ir);
    const u32 nsites_with = env->nsites, naccs_with = env->naccs;
    env->nsites = nsites;
    env->naccs = naccs;
    if (emitted < 0) {
        if (max_insns > 1 && n > 1) {   /* pathological block: shrink, retry */
            max_insns = n / 2;
            goto retry;
        }
        fprintf(stderr, "jit: emitter overflow, disabling the JIT\n");
        jit_disable();
        return NULL;
    }

    c->eng.ops->jit->translated(c, b);
    if (c->eng.smp) {
        /* Another thread may have rewritten the code since it was read, and
         * told everyone who had a translation of it, which this one was not
         * yet. Then either it finds what `translated` has just noted, or its
         * write is seen here. */
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        if (UNLIKELY(memcmp(host_page + (pc & 0xfff), env->ir->words, 4 * n))) {
            if (++reads < 4) goto retry;
            cpu_step(c);                /* rewritten all the time: not now */
            return NULL;
        }
    }

    env->nsites = nsites_with;
    env->naccs = naccs_with;
    env->nblocks++;
    JBlock **hh = hash_head(env, tag);
    b->hash_next = *hh;
    *hh = b;
    JBlock **ph = &env->pages[(u32)(page >> 12) & (JIT_PAGE_TBL - 1)];
    b->page_next = *ph;
    *ph = b;

    be_flush_icache(b->code, env->ptr, (size_t)(e.rw - env->ptr));
    const char *dump = jdump_prefix();
    if (UNLIKELY(dump != NULL)) jdump_block(env, c, b, e.rw, dump);
    env->ptr = env->cache_rw + (((e.rw - env->cache_rw) + 15) & ~15L);
    env->ntrans++;
    return b;
}

/* ---- dispatch ---- */

/* Block context: EL0 flag, MMU enable, the active SP bank (sp_el[] is
 * banked by SPSel/EL -- the backends bake the bank's offset into generated
 * code), and the CPACR.FPEN trap state (bit 4: the frontend compiles FP/SIMD
 * as a trapping CALL1 under it, see fe_fptrap). All of these can only change
 * via CALL1-ended blocks (exceptions, ERET, MSR SPSel/CPACR), so they are
 * per-block constants; in user mode they never change at all. */
static inline u64 jit_ctx(const CPU *c) {
    unsigned spx = c->sp_sel ? c->el : 0;
    return (u64)((c->el == 0 ? 1u : 0u) | ((c->sctlr[1] & 1) ? 2u : 0u) |
                 ((u64)spx << 2) | (c->fp_trapped ? 16u : 0u));
}

static inline u64 jit_tag(u64 pc, u64 ctx) {
    /* pc bits 1:0 are zero -> 5 ctx bits fit under pc << 3; the 3 dropped
     * pc top bits are redundant sign-extension for canonical VAs. */
    return (pc << 3) | ctx;
}

/* Fetch-cache-based resolution of pc's code page. Returns 1 with host/page
 * set, 0 if the fetch faulted (exception taken) or the page is MMIO
 * (host = NULL). Mirrors mem_ifetch's tag discipline. The page key is the
 * physical page where the program models physical memory (a full system,
 * FetchCache.pa_page) and the virtual page where it does not. */
static int resolve_code_page(CPU *c, u64 pc, const u8 **host, u64 *page) {
    u64 vpage = pc & ~0xfffULL;
    FetchCache *f = &c->eng.fetch[0];   /* the current EL's */
    if (!(f->host && f->page == vpage)) {
        u32 w0;
        c->cur_insn_pc = pc;             /* precise IABORT ELR */
        if (!c->eng.ops->ifetch_slow(c, pc, &w0)) return 0;   /* abort taken */
        if (!(f->host && f->page == vpage)) {
            *host = NULL;                /* executing from MMIO */
            return 1;
        }
    }
    *host = f->host;
    *page = c->eng.sys ? f->pa_page : vpage;
    return 1;
}

/* <prefix>JIT_WARM=N: how often code is come to before it is translated; until
 * then the predecoded tier runs it (pdrun.h, "heat"). 0 translates everything
 * at first sight, as does a program that has that tier turned off. */
#define JIT_WARM_DEFAULT 16
static unsigned jit_warm(void) {
    static int v = -1;
    int n = __atomic_load_n(&v, __ATOMIC_RELAXED);
    if (UNLIKELY(n < 0)) {
        const char *s = arm64_getenv("JIT_WARM");
        n = !g_pd ? 0 : s ? atoi(s) : JIT_WARM_DEFAULT;
        n = n < 0 ? 0 : n > 255 ? 255 : n;
        __atomic_store_n(&v, n, __ATOMIC_RELAXED);
    }
    return (unsigned)n;
}

/* Run what is cold from c->pc on, if that is. False, and nothing done, where it
 * is to be translated. */
static bool run_cold(CPU *c, u64 deadline, unsigned warm) {
    if (UNLIKELY(!c->eng.heat) && !(c->eng.heat = calloc(HEAT_SIZE, 1)))
        return false;
    if (heat_hot(c, c->pc, warm)) return false;
    pd_run_warm(c, deadline, warm);
    return true;
}

void jit_run(CPU *c, u64 deadline) {
    JitEnv *env = c->eng.jit;
    const unsigned warm = jit_warm();
    if (UNLIKELY(!env)) {
        /* No code cache and no tables before there is something to put in
         * them: a process or a thread that is soon gone never has them. */
        if (warm)
            do {
                if (cpu_attn_pending(c) || cpu_irq_pending(c) ||
                    c->icount >= deadline || !jit_on())
                    return;
            } while (run_cold(c, deadline, warm));
        env = jit_env_new(c);
        if (!env) {
            /* No code cache (W^X denial), or the program refused it. Either
             * way this CPU cannot run translated code safely, and the run
             * loop has no per-CPU fallback -- disable the JIT for the
             * process, as the emitter-overflow path does. */
            if (jit_disable())
                fprintf(stderr, "jit: cannot set the JIT up, using the "
                                "interpreter\n");
            return;
        }
        __atomic_store_n(&c->eng.jit, env, __ATOMIC_RELEASE);
    }

    env->icount_deadline = deadline;
    /* Generated code checks the deadline at its block-entry safepoint only in
     * a full system, whose run loop paces its devices by it; user mode gives
     * none but --max-insn's. Under that one, blocks are neither chained nor
     * entered through the jump cache, so each ends back in this loop, which
     * checks the deadline that chained code would run past unseen. A CPU
     * that chained or cached blocks before it had one drops them. */
    bool unchained = !c->eng.sys && deadline != ~0ULL;
    if (UNLIKELY(unchained) && (env->nedges || env->jc_ndirty))
        jit_flush_all(env);
    u32 flush_seen = env->flush_count;
    JBlock *prev = NULL;                /* chainable exit awaiting a target */
    int prev_slot = 0;

    /* Before every block, in this order: the JIT's own `interrupt` -- the
     * flag generated code checks at every block entry -- is cleared and what
     * it asked for done; then the run loop's attention and the deadline are
     * looked at (cpu.h, "Run control"). Whatever raised the flag with
     * something for the loop to answer raised the attention too, which only
     * the loop drops, so a request is seen here or, raised after this look,
     * raises the flag again and ends the block it lands in. The other order
     * left a window: a signal caught between the look and the clear lost its
     * flag and kept its attention unseen, and a block chained to itself then
     * spun on, deaf to the same signals arriving again, which are queued
     * once (tests/arm64emu/chroot/fixtures/sigtramp.c). The interrupt lines are
     * asked directly as well: generated code unmasks inline (MSR DAIF,
     * DAIFClr: frontend.c), without the poll the interpreter's unmask
     * makes. */
    for (;;) {
        if (UNLIKELY(env->interrupt)) {
            __atomic_store_n(&env->interrupt, 0, __ATOMIC_RELAXED);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);   /* clear, then look */
            const JitCoherence *jc = c->eng.ops->jit;
            if (jc->resync && jc->resync(c, env)) jit_flush_all(env);
        }
        if (UNLIKELY(cpu_attn_pending(c) || cpu_irq_pending(c) ||
                     c->icount >= deadline))
            return;
        if (UNLIKELY(env->flush_count != flush_seen)) {
            flush_seen = env->flush_count;
            prev = NULL;                /* arena reset: pointer is stale */
        }
        /* Keep the host's own FZ/FZ16 on the guest's (a no-op where the host
         * has none): this covers what jit_exec1 cannot -- a CPU that came up
         * with a non-default FPCR, and an exception or signal return that
         * restored one. */
        fpcr_host_sync(c);
        /* First sight of a mode that changes what may be emitted: blocks
         * translated before it inlined FP that cannot honor it. Drop them
         * all; from here the frontend withdraws whatever this host cannot
         * do (ir.h's vop_fpcr_blocked). */
        if (UNLIKELY((jit_fpmode(c) & JIT_FPMODE_XLATE_MASK) &&
                     !(env->fpmode_seen & JIT_FPMODE_XLATE_MASK))) {
            env->fpmode_seen |= jit_fpmode(c);
            jit_flush_all(env);
            flush_seen = env->flush_count;
            prev = NULL;
        } else {
            env->fpmode_seen |= jit_fpmode(c);
        }
        /* The EL1 configuration that decides what EL0 may execute changed:
         * EL0 blocks were judged under the old one (frontend.c,
         * fe_sys_el0_refused). A guest kernel sets it once per CPU, so this
         * flushes at boot and hardly ever after; user mode never changes it.
         * The MSR that changes it ends its block, so the check always runs
         * before the next EL0 block. */
        if (UNLIKELY(jit_el0cfg(c) != env->el0cfg)) {
            env->el0cfg = jit_el0cfg(c);
            jit_flush_all(env);
            flush_seen = env->flush_count;
            prev = NULL;
        }
        if (UNLIKELY(env->jc_epoch != c->eng.code_epoch)) {
            /* TLB maintenance: VA->code bindings may be stale, and the
             * jcache is VA-keyed. Every epoch-changing path ends its block,
             * so the purge always runs before the next generated-code jcache
             * probe can hit. */
            env->jc_epoch = c->eng.code_epoch;
            jcache_purge(env);
        }

        u64 pc = c->pc;
        env->ndisp++;
        const u8 *hp;
        u64 page = 0;
        if (UNLIKELY(!resolve_code_page(c, pc, &hp, &page))) {
            prev = NULL;                /* fetch abort taken */
            continue;
        }
        if (UNLIKELY(!hp)) {            /* MMIO execution: interpret */
            prev = NULL;
            cpu_step(c);
            continue;
        }
        if (UNLIKELY(thrash_hot(env, page))) {
            /* Self-modifying hot page: interpret in place until control
             * leaves the page, so a rewrite loop can't thrash the
             * translator. cpu_step re-fetches live, exactly like the
             * interpreter. */
            prev = NULL;
            do {
                cpu_step(c);
            } while (!cpu_attn_pending(c) && !cpu_irq_pending(c) &&
                     c->icount < deadline &&
                     (c->pc & ~0xfffULL) == (pc & ~0xfffULL));
            continue;
        }

        u64 ctx = jit_ctx(c);
        env->ctx = ctx;                 /* jcache probes OR this into pc<<3 */
        /* Inline D-TLB probes OR these low tag bits into the VA page. Gen,
         * EL and MMU state can only change through block-exiting paths, so
         * refreshing here keeps every probe's compare current. */
        env->dtlb_ctxgen = c->eng.genbits | (ctx & 3);
        u64 tag = jit_tag(pc, ctx);
        JBlock *b = jit_lookup(env, tag, hp);
        if (!b && warm && run_cold(c, deadline, warm)) {
            prev = NULL;
            continue;
        }
        if (!b) {
            b = jit_translate(env, c, pc, tag, hp, page);
            if (UNLIKELY(env->flush_count != flush_seen)) {
                flush_seen = env->flush_count;
                prev = NULL;
            }
            if (!b) {
                if (!jit_on()) return;  /* the JIT disabled itself */
                prev = NULL;            /* mid-block fetch fault taken */
                continue;
            }
        }

        /* Chain the exit that brought us here directly to b (see the header
         * for where that may cross a page). prev ran THIS iteration round,
         * so no guest state changed in between; skip if prev was invalidated
         * meanwhile. */
        if (prev && !unchained && prev->exit_pc[prev_slot] == b->pc &&
            !prev->patched[prev_slot] &&
            ((prev->tag ^ b->tag) & 0x1f) == 0 &&    /* all 5 ctx bits */
            (!c->eng.sys || ((prev->pc ^ b->pc) & ~0xfffULL) == 0) &&
            jit_lookup(env, prev->tag, prev->host_page) == prev &&
            env->nedges < 2 * env->max_blocks) {
            be_patch_chain(env, prev, prev_slot, b->code);
            be_flush_icache(prev->code + prev->exit_off[prev_slot],
                            env->cache_rw + (prev->code - env->cache_rx) +
                                prev->exit_off[prev_slot], 16);
            JEdge *ed = &env->edges[env->nedges];
            ed->from = (u32)(prev - env->arena);
            ed->slot = (u8)prev_slot;
            ed->next = b->in_head;
            b->in_head = env->nedges++;
        }

        /* Refill the indirect-branch cache: b was just verified (tag + host
         * page) for this dispatch, so a generated JMPIND probe may take the
         * same key straight to b->code until the entry is emptied. The key
         * is the one the backends compute (IRBlock.sys): a full system's
         * block tag, never zero-extended pc alone, and the pc in user
         * mode. */
        if (LIKELY(!unchained)) {
            u32 jci = jcache_index(pc);
            env->jcache[jci].tag = c->eng.sys ? tag : pc;
            env->jcache[jci].code = b->code;
            if (env->jc_ndirty < JIT_JC_DIRTY_MAX)
                env->jc_dirty[env->jc_ndirty] = (u16)jci;
            if (env->jc_ndirty <= JIT_JC_DIRTY_MAX)   /* saturate, don't wrap */
                env->jc_ndirty++;
        }

        u32 eid = env->enter(env, b->code);
        prev = NULL;
        if (eid == JIT_EXIT_NONE) continue;
        if (eid & JIT_EXIT_ENTRY) {
            c->pc = env->arena[eid & ~JIT_EXIT_ENTRY].pc;
        } else {
            prev = &env->arena[eid >> 1];
            prev_slot = (int)(eid & 1);
            c->pc = prev->exit_pc[prev_slot];
        }
    }
}
