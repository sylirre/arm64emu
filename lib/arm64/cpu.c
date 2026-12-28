/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* CPU core: reset, the single-step driver and its diagnostics, interrupt
 * delivery, PSTATE packing for exception entry and return, condition codes,
 * dump. Exception entry itself is the program's (exception_take). */
#include "cpu.h"
#include "mem.h"
#include "pdrun.h"
#include "sysreg.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int g_trace = 0;
int g_singlestep = 0;
int g_dbg = 0;
int g_rtrace = 0;
int g_prof = 0;
u64 g_tpc = 0;       /* dump state whenever pc == this (debug) */
int g_ring = 0;      /* record a ring buffer of recent steps */
u64 g_watch = 0;     /* log writes to [g_watch, g_watch+8) */
int g_iabort_log = 0;/* log instruction aborts (debug) */
int g_rtclock = 1;   /* host-clock timer (default); 0 = deterministic (debug) */
u64 g_vawatch = 0;   /* log writes whose range covers this VA (debug) */

void (*cpu_step_hook)(CPU *c, u32 insn);
void (*cpu_svc_hook)(CPU *c);

/* ---- the CPU's ops, as the library calls them (cpu.h, mem.h) ---- */
void exception_take(CPU *c, ExcKind kind, u64 esr, u64 far, u64 ret_addr) {
    c->eng.ops->exception_take(c, kind, esr, far, ret_addr);
}
bool mem_read_slow(CPU *c, u64 va, unsigned size, u64 *out) {
    return c->eng.ops->read_slow(c, va, size, out);
}
bool mem_write_slow(CPU *c, u64 va, unsigned size, u64 val) {
    return c->eng.ops->write_slow(c, va, size, val);
}
bool mem_read128_slow(CPU *c, u64 va, V128 *out) {
    return c->eng.ops->read128_slow(c, va, out);
}
bool mem_write128_slow(CPU *c, u64 va, const V128 *val) {
    return c->eng.ops->write128_slow(c, va, val);
}
bool mem_ifetch_slow(CPU *c, u64 va, u32 *insn_out) {
    return c->eng.ops->ifetch_slow(c, va, insn_out);
}
void *mem_host_ptr_slow(CPU *c, u64 va, unsigned size, AccType acc) {
    return c->eng.ops->host_ptr_slow(c, va, size, acc);
}
void tlb_flush_all(CPU *c) { c->eng.ops->tlb_flush_all(c); }
void tlb_flush_page(CPU *c, u64 va) { c->eng.ops->tlb_flush_page(c, va); }

const char *g_env_prefix;

const char *arm64_getenv(const char *name) {
    char full[64];
    if (!g_env_prefix) return NULL;
    int n = snprintf(full, sizeof full, "%s%s", g_env_prefix, name);
    if (n < 0 || (size_t)n >= sizeof full) return NULL;
    return getenv(full);
}

/* Coverage-divergence finder (cov_load): a sorted set of PCs QEMU is known
 * to execute. The first PC our run executes that is NOT in this set marks where
 * we left QEMU's path — i.e. at/just after the first control-flow divergence. */
static u64 *g_cov;
static size_t g_cov_n;
static int cmp_u64(const void *a, const void *b) {
    u64 x = *(const u64 *)a, y = *(const u64 *)b;
    return (x > y) - (x < y);
}
void cov_load(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) { fprintf(stderr, "cov: cannot open %s\n", path); return; }
    size_t cap = 4096; g_cov = malloc(cap * sizeof(u64)); g_cov_n = 0;
    if (!g_cov) { fprintf(stderr, "cov: out of memory\n"); fclose(f); return; }
    char line[64];
    while (fgets(line, sizeof line, f)) {
        u64 v = strtoull(line, NULL, 16);
        if (g_cov_n == cap) {
            /* A short read must leave the set empty rather than half-loaded:
             * the step hook treats every PC outside it as a divergence, so a
             * truncated set would report the first PC past the cut. Its guard
             * is g_cov_n, which zero here disarms. */
            u64 *grown = realloc(g_cov, cap * 2 * sizeof(u64));
            if (!grown) {
                fprintf(stderr, "cov: out of memory\n");
                free(g_cov); g_cov = NULL; g_cov_n = 0; fclose(f); return;
            }
            cap *= 2; g_cov = grown;
        }
        g_cov[g_cov_n++] = v;
    }
    fclose(f);
    qsort(g_cov, g_cov_n, sizeof(u64), cmp_u64);
    fprintf(stderr, "cov: loaded %zu PCs from %s\n", g_cov_n, path);
}
static bool cov_has(u64 pc) {
    return bsearch(&pc, g_cov, g_cov_n, sizeof(u64), cmp_u64) != NULL;
}

/* Recent-instruction ring buffer (g_ring): each CPU records (pc, insn,
 * x-snapshot) of its last RING_N steps, so a fault can be explained by the
 * basic block that led to it -- the faulting thread's own, where guest
 * threads run concurrently. Allocated by the CPU's first record. */
#define RING_N 96
struct CpuRing {
    u64 pos;                                     /* records ever made */
    struct { u64 pc; u32 insn; u64 x0, x1, x2; } e[RING_N];
};
static void ring_record(CPU *c, u32 insn) {
    struct CpuRing *r = c->eng.ring;
    if (UNLIKELY(!r) && !(r = c->eng.ring = calloc(1, sizeof *r)))
        return;                          /* no memory: no record, no dump */
    unsigned i = (unsigned)(r->pos++ % RING_N);
    r->e[i].pc = c->pc; r->e[i].insn = insn;
    r->e[i].x0 = c->x[0]; r->e[i].x1 = c->x[1]; r->e[i].x2 = c->x[2];
}
void ring_dump(CPU *c) {
    const struct CpuRing *r = c ? c->eng.ring : NULL;
    if (!g_ring || !r) return;
    u64 n = r->pos < RING_N ? r->pos : RING_N;
    flockfile(stderr);                   /* one dump, whoever else prints */
    fprintf(stderr, "[ring] last %d instructions (oldest first):\n", (int)n);
    for (u64 k = r->pos - n; k < r->pos; k++) {
        unsigned i = (unsigned)(k % RING_N);
        fprintf(stderr, "  pc=0x%llx insn=0x%08x x0=0x%llx x1=0x%llx x2=0x%llx\n",
                (unsigned long long)r->e[i].pc, r->e[i].insn,
                (unsigned long long)r->e[i].x0, (unsigned long long)r->e[i].x1,
                (unsigned long long)r->e[i].x2);
    }
    funlockfile(stderr);
}
void cpu_diag_release(CPU *c) {
    free(c->eng.ring);
    c->eng.ring = NULL;
}

/* Lightweight hot-PC profiler (g_prof). A direct-mapped histogram that
 * tells whether the CPU is spinning in a tight loop vs. making broad progress.
 * Off by default; one predictable branch in the step loop when enabled. One
 * table per process, which concurrent guest threads update atomically: a slot
 * is claimed by a compare-and-swap of its key (pc | 1, so 0 marks a free slot
 * and pc 0 has a key too), its hits are an atomic add. */
#define PROF_SLOTS 65536
static struct { _Alignas(16) u64 key; u64 hits; } g_prof_tab[PROF_SLOTS];
static void prof_record(u64 pc) {
    u64 key = pc | 1;
    unsigned i = (unsigned)((pc >> 2) & (PROF_SLOTS - 1));
    /* linear probe a few slots to limit collisions */
    for (int k = 0; k < 8; k++) {
        unsigned j = (i + k) & (PROF_SLOTS - 1);
        u64 cur = __atomic_load_n(&g_prof_tab[j].key, __ATOMIC_RELAXED);
        if (cur == 0 &&
            __atomic_compare_exchange_n(&g_prof_tab[j].key, &cur, key, false,
                                        __ATOMIC_RELAXED, __ATOMIC_RELAXED))
            cur = key;                   /* claimed; else cur is the winner's */
        if (cur == key) {
            __atomic_fetch_add(&g_prof_tab[j].hits, 1, __ATOMIC_RELAXED);
            return;
        }
    }
    /* collision overflow: still counts */
    __atomic_fetch_add(&g_prof_tab[i].hits, 1, __ATOMIC_RELAXED);
}
void prof_dump(const char *title) {
    if (!g_prof) return;
    flockfile(stderr);
    /* selection of the top 25 by hits */
    for (int n = 0; n < 25; n++) {
        unsigned best = 0; u64 bh = 0;
        for (unsigned j = 0; j < PROF_SLOTS; j++) {
            u64 h = __atomic_load_n(&g_prof_tab[j].hits, __ATOMIC_RELAXED);
            if (h > bh) { bh = h; best = j; }
        }
        if (bh == 0) break;
        if (title && n == 0) fprintf(stderr, "[prof] %s\n", title);
        fprintf(stderr, "[prof] pc=0x%llx hits=%llu\n",
                (unsigned long long)(g_prof_tab[best].key & ~1ULL),
                (unsigned long long)bh);
        __atomic_store_n(&g_prof_tab[best].hits, 0, __ATOMIC_RELAXED); /* consume */
    }
    funlockfile(stderr);
}
void prof_reset(void) {
    if (!g_prof) return;    /* never counted in: a fork child that cleared it
                             * all the same would write 1 MB, 256 pages */
    memset(g_prof_tab, 0, sizeof g_prof_tab);
}

void cpu_reset(CPU *c, u64 entry, unsigned reset_el) {
    struct Machine *m = c->m;
    CpuEngine eng = c->eng;            /* its caches, as the program set them up */
    memset(c, 0, sizeof(*c));
    c->m = m;
    c->eng = eng;
    /* A reset changes what a translation means (SCTLR_EL1.M, the EL): no
     * fetch-cache entry outlives it. The tag context is refreshed below
     * (sysreg_init). */
    c->eng.fetch[0].host = c->eng.fetch[1].host = NULL;
    c->host_fzmode = HOST_FZMODE_UNKNOWN; /* the host FPCR is as it was */
    c->pc = entry;
    c->el = reset_el;
    c->sp_sel = 1;                       /* SPSel=1 at reset (use SP_ELx) */
    c->daif = PS_D | PS_A | PS_I | PS_F; /* all masked at reset */
    c->nzcv = 0;
    c->cntfrq = 24000000ULL;             /* 24 MHz, matches virt DTB */
    /* MPIDR_EL1: bit31 RES1, single core affinity 0. */
    c->mpidr = (1ULL << 31);
    sysreg_init(c);
}

/* Set whenever any per-instruction debug facility is active (trace/rtrace/prof/
 * ring/cov/tpc). Keeps the step hot path to a single predictable branch when no
 * debugging is enabled, preserving interpreter throughput. */
int g_debug_hooks = 0;

bool cpu_step_diag_on(void) {
    return g_trace || g_rtrace || g_prof || g_ring || g_tpc != 0;
}

/* Run the active per-instruction debug facilities. Returns true if execution
 * should stop (the coverage divergence finder hit a foreign PC). Only ever
 * called when g_debug_hooks is set. Each line is printed by one call, which
 * stdio makes one write: a guest thread's line is never torn by another's. */
static bool step_debug(CPU *c, u32 insn) {
    if (g_rtrace) {
        char b[640];
        int n = snprintf(b, sizeof b, "P%llx", (unsigned long long)c->pc);
        for (int i = 0; i < 31; i++)
            n += snprintf(b + n, sizeof b - n, " %llx", (unsigned long long)c->x[i]);
        snprintf(b + n, sizeof b - n, " S%llx\n", (unsigned long long)*cpu_cur_sp(c));
        fputs(b, stderr);
    }
    if (g_trace) {
        fprintf(stderr, "%016llx: %08x  [el%u nzcv=%c%c%c%c]\n",
                (unsigned long long)c->pc, insn, c->el,
                (c->nzcv & PS_N) ? 'N' : '.', (c->nzcv & PS_Z) ? 'Z' : '.',
                (c->nzcv & PS_C) ? 'C' : '.', (c->nzcv & PS_V) ? 'V' : '.');
    }
    if (g_prof) prof_record(c->pc);
    if (cpu_step_hook) cpu_step_hook(c, insn);
    if (g_ring) ring_record(c, insn);
    if (g_cov_n && c->icount > 1000 && !cov_has(c->pc)) {
        fprintf(stderr, "[cov] FIRST FOREIGN PC=0x%llx insn=0x%08x icount=%llu el=%u\n",
                (unsigned long long)c->pc, insn, (unsigned long long)c->icount, c->el);
        ring_dump(c);
        c->diag_stop = true;
        cpu_stop(c);
        return true;
    }
    if (g_tpc && c->pc == g_tpc) {
        char b[1024];
        int n = snprintf(b, sizeof b, "[tpc] pc=0x%llx insn=0x%08x el=%u sp=0x%llx\n",
                         (unsigned long long)c->pc, insn, c->el,
                         (unsigned long long)*cpu_cur_sp(c));
        for (int i = 0; i < 31; i++)
            n += snprintf(b + n, sizeof b - n, " x%d=0x%llx", i,
                          (unsigned long long)c->x[i]);
        snprintf(b + n, sizeof b - n, "\n");
        fputs(b, stderr);
    }
    return false;
}

StepResult cpu_step(CPU *c) {
    if (c->stop) return STEP_HALT;
    if (c->halted) return STEP_OK;   /* WFI/WFE: caller waits for an event */

    /* Record the current instruction address BEFORE the fetch: if the fetch
     * faults (instruction abort), the synchronous exception's ELR/FAR must point
     * at the faulting address, not the previously executed instruction. */
    c->cur_insn_pc = c->pc;

    u32 insn;
    if (!mem_ifetch(c, c->pc, &insn)) return STEP_OK;  /* fetch raised an abort */

    if (g_debug_hooks && step_debug(c, insn)) return STEP_HALT;

    c->pc += 4;
    exec_a64(c, insn);
    c->icount++;

    return c->stop ? STEP_HALT : STEP_OK;
}

/* The predecoded tier for a CPU without a decode cache (pdrun.h). A good while
 * at a time: the host is asked for the memory again each time this is called,
 * and with its address space full it takes longer to say no than hundreds of
 * instructions do to run. Here and not beside pd_run, whose code the compiler
 * would arrange around it. */
void pd_run_uncached(CPU *c, u64 deadline, unsigned limit) {
    for (int n = 0; n < 16384; n++) {
        const u64 next = c->pc + 4;
        cpu_step(c);
        if (cpu_attn_pending(c) || c->icount >= deadline) return;
        if (limit && c->pc != next && heat_hot(c, c->pc, limit)) return;
    }
}

bool cpu_take_interrupt(CPU *c) {
    if (c->fiq_line && !(c->daif & PS_F)) {
        exception_take(c, EXC_FIQ, 0, 0, c->pc);
        return true;
    }
    if (c->irq_line && !(c->daif & PS_I)) {
        exception_take(c, EXC_IRQ, 0, 0, c->pc);
        return true;
    }
    return false;
}

void cpu_dump(CPU *c) {
    for (int i = 0; i < 31; i++) {
        fprintf(stderr, "x%-2d=%016llx%s", i, (unsigned long long)c->x[i],
                (i % 4 == 3) ? "\n" : "  ");
    }
    fprintf(stderr, "\nsp =%016llx  pc =%016llx  el=%u  spsel=%u\n",
            (unsigned long long)*cpu_cur_sp(c), (unsigned long long)c->pc,
            c->el, c->sp_sel);
    fprintf(stderr, "nzcv=%c%c%c%c daif=%c%c%c%c  icount=%llu\n",
            (c->nzcv & PS_N) ? 'N' : '.', (c->nzcv & PS_Z) ? 'Z' : '.',
            (c->nzcv & PS_C) ? 'C' : '.', (c->nzcv & PS_V) ? 'V' : '.',
            (c->daif & PS_D) ? 'D' : '.', (c->daif & PS_A) ? 'A' : '.',
            (c->daif & PS_I) ? 'I' : '.', (c->daif & PS_F) ? 'F' : '.',
            (unsigned long long)c->icount);
}

u32 cpu_pack_spsr(CPU *c) {
    u32 s = c->nzcv & (PS_N | PS_Z | PS_C | PS_V);
    s |= c->daif & (PS_D | PS_A | PS_I | PS_F);
    /* M[4]=0 (AArch64); M[3:2]=EL; M[1]=0; M[0]=SPSel */
    s |= ((u32)c->el << 2) | (c->sp_sel ? 1u : 0u);
    return s;
}

void cpu_unpack_spsr(CPU *c, u32 spsr) {
    c->nzcv = spsr & (PS_N | PS_Z | PS_C | PS_V);
    c->daif = spsr & (PS_D | PS_A | PS_I | PS_F);
    unsigned m = spsr & 0xf;
    c->el = (m >> 2) & 3;
    c->sp_sel = m & 1u;
    cpu_refresh_el_state(c);       /* ERET may drop to an FPEN-trapped EL,
                                    * and changes the D-TLB tag's EL0 bit */
    cpu_irq_poll(c);               /* and may unmask a raised line */
}

void cpu_raise_sync(CPU *c, u64 esr, u64 far) {
    unsigned ec = (unsigned)(esr >> 26);
    if (g_iabort_log && (ec == 0x20 || ec == 0x21)) {   /* instruction aborts */
        static int n = 0;
        if (n++ < 60)
            fprintf(stderr, "[iabort] el=%u far=0x%llx esr=0x%llx\n",
                    c->el, (unsigned long long)far, (unsigned long long)esr);
    }
    if (g_tpc && c->cur_insn_pc == g_tpc) {
        fprintf(stderr, "[sync] faulting pc=0x%llx esr=0x%llx (ec=0x%llx) far=0x%llx\n",
                (unsigned long long)c->cur_insn_pc, (unsigned long long)esr,
                (unsigned long long)(esr >> 26), (unsigned long long)far);
        ring_dump(c);
    }
    exception_take(c, EXC_SYNC, esr, far, c->cur_insn_pc);
}
