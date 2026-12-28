/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* pd_run: the predecoded interpreter tier, the default engine in both modes --
 * a per-CPU decode cache of PDEnts (classified by pd_fill, on a miss)
 * executed by direct-threaded dispatch. Kept in its own TU so it never
 * perturbs decode.c's codegen; the Makefile pins it to -O2 and says why. */
#include <stdio.h>
#include <stdlib.h>

#include "mem.h"
#include "pdrun.h"

#ifndef PD_WARM
int g_pd = 1;          /* the tier is on unless the program turns it off */
#endif

/* <prefix>PD_MAX=N, a bisection knob: only PD ops <= N keep their
 * native handlers, everything above runs through exec_a64 (L_GENERIC); 0 is
 * the pure-interpreter floor. -1 is no limit; read once, by whichever CPU
 * fills an entry first (every thread computes the same answer). */
static int pd_max_op(void) {
    static int max = -2;               /* -2: not read yet */
    int m = __atomic_load_n(&max, __ATOMIC_RELAXED);
    if (UNLIKELY(m == -2)) {
        const char *s = arm64_getenv("PD_MAX");
        m = s ? atoi(s) : -1;
        if (m < -1) m = -1;
        __atomic_store_n(&max, m, __ATOMIC_RELAXED);
    }
    return m;
}

/* The tier's fill: pd_fill plus what belongs to executing straight out of a
 * PDEnt. */
static void pd_fill_tier(PDEnt *e, u32 insn) {
    pd_fill(e, insn);
    int max = pd_max_op();
    if (UNLIKELY(max >= 0) && e->op > max) e->op = PD_GENERIC;
}

/* The CPU's decode cache, allocated on its first run; NULL if that failed. */
static PDEnt *pd_cache(CPU *c) {
    if (UNLIKELY(!c->eng.pd)) {
        c->eng.pd = calloc(PD_SIZE, sizeof(PDEnt));
        if (!c->eng.pd) {
            static int warned;
            if (!__atomic_exchange_n(&warned, 1, __ATOMIC_RELAXED))
                fprintf(stderr, "cannot allocate the predecoded tier's cache, "
                                "interpreting\n");
        }
    }
    return c->eng.pd;
}

#ifndef PD_WARM
void pd_cache_free(CPU *c) {
    free(c->eng.pd);
    c->eng.pd = NULL;
}
#endif

/* ---- helpers transcribed from decode.c, which is the reference ---- */

static inline u64 pd_awc(u64 x, u64 y, int cin, bool is64, u32 *flags) {
    u64 res;
    u32 N, Z, C, V;
    if (is64) {
        u64 t = x + y;
        res = t + (unsigned)cin;
        C = (t < x) | (res < t);
        V = (u32)((~(x ^ y) & (x ^ res)) >> 63);
        N = (u32)(res >> 63);
        Z = (res == 0);
    } else {
        u32 xx = (u32)x, yy = (u32)y;
        u64 u = (u64)xx + (u64)yy + (unsigned)cin;
        res = (u32)u;
        C = (u32)((u >> 32) & 1);
        s64 s = (s64)(s32)xx + (s64)(s32)yy + cin;
        V = ((s64)(s32)(u32)res != s);
        N = (u32)((u32)res >> 31);
        Z = ((u32)res == 0);
    }
    *flags = (N ? PS_N : 0) | (Z ? PS_Z : 0) | (C ? PS_C : 0) | (V ? PS_V : 0);
    return res;
}

static inline void pd_logical_flags(CPU *c, u64 res, bool is64) {
    u32 f = 0;
    if (is64) { if (res >> 63) f |= PS_N; if (res == 0) f |= PS_Z; }
    else { u32 r = (u32)res; if (r >> 31) f |= PS_N; if (r == 0) f |= PS_Z; }
    c->nzcv = f;   /* C=V=0 */
}

static inline u64 pd_shift_reg(u64 v, unsigned type, unsigned amount, bool is64) {
    unsigned w = is64 ? 64 : 32;
    amount &= (w - 1);
    if (!is64) v = (u32)v;
    switch (type) {
        case 0: return v << amount;
        case 1: return is64 ? (v >> amount) : ((u32)v >> amount);
        case 2: return is64 ? (u64)((s64)v >> amount)
                            : (u64)(u32)((s32)(u32)v >> amount);
        default: return is64 ? ror64(v, amount) : ror32((u32)v, amount);
    }
}

static inline u64 pd_extend_reg(u64 v, unsigned option, unsigned shift) {
    u64 out;
    switch (option & 0x3) {
        case 0: out = (u8)v;  break;
        case 1: out = (u16)v; break;
        case 2: out = (u32)v; break;
        default: out = v;     break;
    }
    if (option & 0x4) {
        unsigned bits = (option & 3) == 0 ? 8 : (option & 3) == 1 ? 16 : (option & 3) == 2 ? 32 : 64;
        out = sign_extend(out, bits);
    }
    return out << shift;
}

/* ---- direct-threaded dispatch ----
 *
 * Where pd_run is, it keeps in registers and not in the CPU: hp, the host
 * address of the instruction in flight, and e, its entry in the decode cache.
 * A guest page is contiguous in host memory and its 1024 entries are in the
 * cache, so within the page the two just move along together, an instruction
 * on or by a taken branch's displacement, and everything else follows from hp:
 *
 *   the guest's pc    hp + vadj
 *   icount            top - (bound - hp) / 4: `bound` is where a straight run
 *                     would be when icount reaches `top`, so that executing an
 *                     instruction changes neither, and a taken branch moves
 *                     bound along with hp, one instruction short
 *   hend              the page's end or bound, whichever comes first: the one
 *                     thing the end of every handler has to compare hp with
 *
 * So c->pc, c->cur_insn_pc and c->icount are not up to date while a handler
 * runs. They are written where something reads them: for exec_a64 (L_GENERIC,
 * which leaves them as cpu_step does), and on the way out. Whoever interrupts
 * a handler -- a host bus error on a page of a file somebody truncated, a
 * SIGINT that prints the CPU -- finds hp, bound, vadj and top in c->eng.run
 * and has them turned back (pd_sync): each dispatch stores hp there, which
 * measured within the noise, and which makes the instruction in flight, its
 * own fetch included, always the one named.
 *
 * Each handler ends in NEXT or BRANCH, which fetch, validate and dispatch the
 * next instruction themselves (computed goto). Replicating the dispatch jump
 * into every handler gives each one its own branch-predictor slot that learns
 * the guest's instruction sequencing; a single shared switch site mispredicts
 * nearly every dispatch.
 *
 * Handlers write Rt only after the access succeeds, and the base of a
 * writeback form only after all of them have. A handler that cannot do all of
 * its instruction -- the D-TLB does not answer for a memory access, SP is
 * misaligned, FP is trapped -- goes to L_GENERIC having done none of it.
 *
 * pd_run executes instructions back-to-back and returns to the run loop when
 * the CPU asks for attention, when icount reaches `deadline`, or on an
 * instruction-fetch fault (cpu.h, "Run control"); it executes at least one
 * instruction. It looks for attention where the run is not straight: at a
 * taken branch, at a page's end and after exec_a64; and as it begins, to run
 * that one instruction only. What an instruction itself raises -- an
 * exception, a stop, an interrupt it unmasked -- comes out of exec_a64 and is
 * thus seen before the next one runs; what comes from outside waits for a
 * page's worth of instructions at most. */
#ifndef PD_WARM
void pd_sync(CPU *c) {
    struct PDRun *r = &c->eng.run;
    const u8 *hp = r->hp;
    if (!hp) return;                     /* the CPU's own fields are right */
    c->pc = c->cur_insn_pc = (u64)(uintptr_t)hp + r->vadj;
    c->icount = r->top - ((r->bound - (uintptr_t)hp) >> 2);
    r->hp = NULL;
}

void pd_run(CPU *c, u64 deadline) {
    if (UNLIKELY(!pd_cache(c))) { pd_run_uncached(c, deadline, 0); return; }
#define ARRIVE(pc_, hot_) ((void)0)
#else
void pd_run_warm(CPU *c, u64 deadline, unsigned limit) {
    if (UNLIKELY(!pd_cache(c))) { pd_run_uncached(c, deadline, limit); return; }
    /* Where a block begins, about to run it: not one that is hot. */
#define ARRIVE(pc_, hot_) do { if (UNLIKELY(heat_hot(c, (pc_), limit))) hot_; } while (0)
#endif
    /* Range default + per-id overrides: the override is the point. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Woverride-init"
    static const void *const pd_tab[256] = {
        [0 ... 255] = &&L_GENERIC,
        [PD_NOP] = &&L_NOP,
        [PD_B] = &&L_B,
        [PD_BL] = &&L_BL,
        [PD_BCOND] = &&L_BCOND,
        [PD_CBZ64] = &&L_CBZ64,
        [PD_CBZ32] = &&L_CBZ32,
        [PD_CBNZ64] = &&L_CBNZ64,
        [PD_CBNZ32] = &&L_CBNZ32,
        [PD_TBZ] = &&L_TBZ,
        [PD_TBNZ] = &&L_TBNZ,
        [PD_BR] = &&L_BR,
        [PD_BLR] = &&L_BLR,
        [PD_ADD64I] = &&L_ADD64I,
        [PD_ADD32I] = &&L_ADD32I,
        [PD_SUB64I] = &&L_SUB64I,
        [PD_SUB32I] = &&L_SUB32I,
        [PD_ADDS64I] = &&L_ADDS64I,
        [PD_ADDS32I] = &&L_ADDS32I,
        [PD_SUBS64I] = &&L_SUBS64I,
        [PD_SUBS32I] = &&L_SUBS32I,
        [PD_AND64I] = &&L_AND64I,
        [PD_AND32I] = &&L_AND32I,
        [PD_ORR64I] = &&L_ORR64I,
        [PD_ORR32I] = &&L_ORR32I,
        [PD_EOR64I] = &&L_EOR64I,
        [PD_EOR32I] = &&L_EOR32I,
        [PD_ANDS64I] = &&L_ANDS64I,
        [PD_ANDS32I] = &&L_ANDS32I,
        [PD_MOVI] = &&L_MOVI,
        [PD_MOVK64] = &&L_MOVK64,
        [PD_MOVK32] = &&L_MOVK32,
        [PD_ADR] = &&L_ADR,
        [PD_ADRP] = &&L_ADRP,
        [PD_LSL64I] = &&L_LSL64I,
        [PD_LSL32I] = &&L_LSL32I,
        [PD_LSR64I] = &&L_LSR64I,
        [PD_LSR32I] = &&L_LSR32I,
        [PD_ASR64I] = &&L_ASR64I,
        [PD_ASR32I] = &&L_ASR32I,
        [PD_UBFX64] = &&L_UBFX64,
        [PD_UBFX32] = &&L_UBFX32,
        [PD_UBFIZ64] = &&L_UBFIZ64,
        [PD_UBFIZ32] = &&L_UBFIZ32,
        [PD_SBFX64] = &&L_SBFX64,
        [PD_SBFX32] = &&L_SBFX32,
        [PD_EXTR64] = &&L_EXTR64,
        [PD_EXTR32] = &&L_EXTR32,
        [PD_AND64] = &&L_AND64,
        [PD_AND32] = &&L_AND32,
        [PD_BIC64] = &&L_BIC64,
        [PD_BIC32] = &&L_BIC32,
        [PD_ORR64] = &&L_ORR64,
        [PD_ORR32] = &&L_ORR32,
        [PD_ORN64] = &&L_ORN64,
        [PD_ORN32] = &&L_ORN32,
        [PD_EOR64] = &&L_EOR64,
        [PD_EOR32] = &&L_EOR32,
        [PD_EON64] = &&L_EON64,
        [PD_EON32] = &&L_EON32,
        [PD_ANDS64] = &&L_ANDS64,
        [PD_ANDS32] = &&L_ANDS32,
        [PD_BICS64] = &&L_BICS64,
        [PD_BICS32] = &&L_BICS32,
        [PD_AND64S] = &&L_AND64S,
        [PD_AND32S] = &&L_AND32S,
        [PD_ORR64S] = &&L_ORR64S,
        [PD_ORR32S] = &&L_ORR32S,
        [PD_EOR64S] = &&L_EOR64S,
        [PD_EOR32S] = &&L_EOR32S,
        [PD_ANDS64S] = &&L_ANDS64S,
        [PD_ANDS32S] = &&L_ANDS32S,
        [PD_ADD64R] = &&L_ADD64R,
        [PD_ADD32R] = &&L_ADD32R,
        [PD_SUB64R] = &&L_SUB64R,
        [PD_SUB32R] = &&L_SUB32R,
        [PD_ADDS64R] = &&L_ADDS64R,
        [PD_ADDS32R] = &&L_ADDS32R,
        [PD_SUBS64R] = &&L_SUBS64R,
        [PD_SUBS32R] = &&L_SUBS32R,
        [PD_ADD64RS] = &&L_ADD64RS,
        [PD_ADD32RS] = &&L_ADD32RS,
        [PD_SUB64RS] = &&L_SUB64RS,
        [PD_SUB32RS] = &&L_SUB32RS,
        [PD_ADDS64RS] = &&L_ADDS64RS,
        [PD_ADDS32RS] = &&L_ADDS32RS,
        [PD_SUBS64RS] = &&L_SUBS64RS,
        [PD_SUBS32RS] = &&L_SUBS32RS,
        [PD_ADDX64] = &&L_ADDX64,
        [PD_ADDX32] = &&L_ADDX32,
        [PD_SUBX64] = &&L_SUBX64,
        [PD_SUBX32] = &&L_SUBX32,
        [PD_ADDSX64] = &&L_ADDSX64,
        [PD_ADDSX32] = &&L_ADDSX32,
        [PD_SUBSX64] = &&L_SUBSX64,
        [PD_SUBSX32] = &&L_SUBSX32,
        [PD_MADD64] = &&L_MADD64,
        [PD_MADD32] = &&L_MADD32,
        [PD_MSUB64] = &&L_MSUB64,
        [PD_MSUB32] = &&L_MSUB32,
        [PD_SMADDL] = &&L_SMADDL,
        [PD_SMSUBL] = &&L_SMSUBL,
        [PD_UMADDL] = &&L_UMADDL,
        [PD_UMSUBL] = &&L_UMSUBL,
        [PD_SMULH] = &&L_SMULH,
        [PD_UMULH] = &&L_UMULH,
        [PD_CSEL64] = &&L_CSEL64,
        [PD_CSEL32] = &&L_CSEL32,
        [PD_CSINC64] = &&L_CSINC64,
        [PD_CSINC32] = &&L_CSINC32,
        [PD_CSINV64] = &&L_CSINV64,
        [PD_CSINV32] = &&L_CSINV32,
        [PD_CSNEG64] = &&L_CSNEG64,
        [PD_CSNEG32] = &&L_CSNEG32,
        [PD_CCMP64I] = &&L_CCMP64I,
        [PD_CCMP32I] = &&L_CCMP32I,
        [PD_CCMP64R] = &&L_CCMP64R,
        [PD_CCMP32R] = &&L_CCMP32R,
        [PD_CCMN64I] = &&L_CCMN64I,
        [PD_CCMN32I] = &&L_CCMN32I,
        [PD_CCMN64R] = &&L_CCMN64R,
        [PD_CCMN32R] = &&L_CCMN32R,
        [PD_REV64] = &&L_REV64,
        [PD_REVW] = &&L_REVW,
        [PD_CLZ64] = &&L_CLZ64,
        [PD_CLZ32] = &&L_CLZ32,
        [PD_UDIV64] = &&L_UDIV64,
        [PD_UDIV32] = &&L_UDIV32,
        [PD_SDIV64] = &&L_SDIV64,
        [PD_SDIV32] = &&L_SDIV32,
        [PD_LSLV64] = &&L_LSLV64,
        [PD_LSLV32] = &&L_LSLV32,
        [PD_LSRV64] = &&L_LSRV64,
        [PD_LSRV32] = &&L_LSRV32,
        [PD_ASRV64] = &&L_ASRV64,
        [PD_ASRV32] = &&L_ASRV32,
        [PD_RORV64] = &&L_RORV64,
        [PD_RORV32] = &&L_RORV32,
        [PD_LDR64U] = &&L_LDR64U,
        [PD_LDR32U] = &&L_LDR32U,
        [PD_LDRB] = &&L_LDRB,
        [PD_LDRH] = &&L_LDRH,
        [PD_LDRSB64] = &&L_LDRSB64,
        [PD_LDRSB32] = &&L_LDRSB32,
        [PD_LDRSH64] = &&L_LDRSH64,
        [PD_LDRSH32] = &&L_LDRSH32,
        [PD_LDRSW] = &&L_LDRSW,
        [PD_STR64U] = &&L_STR64U,
        [PD_STR32U] = &&L_STR32U,
        [PD_STRB] = &&L_STRB,
        [PD_STRH] = &&L_STRH,
        [PD_LDR64PRE] = &&L_LDR64PRE,
        [PD_LDR64POST] = &&L_LDR64POST,
        [PD_LDR32PRE] = &&L_LDR32PRE,
        [PD_LDR32POST] = &&L_LDR32POST,
        [PD_STR64PRE] = &&L_STR64PRE,
        [PD_STR64POST] = &&L_STR64POST,
        [PD_STR32PRE] = &&L_STR32PRE,
        [PD_STR32POST] = &&L_STR32POST,
        [PD_LDRBPOST] = &&L_LDRBPOST,
        [PD_STRBPOST] = &&L_STRBPOST,
        [PD_LDR64RO] = &&L_LDR64RO,
        [PD_LDR32RO] = &&L_LDR32RO,
        [PD_LDRBRO] = &&L_LDRBRO,
        [PD_LDRHRO] = &&L_LDRHRO,
        [PD_STR64RO] = &&L_STR64RO,
        [PD_STR32RO] = &&L_STR32RO,
        [PD_STRBRO] = &&L_STRBRO,
        [PD_STRHRO] = &&L_STRHRO,
        [PD_LDRLIT64] = &&L_LDRLIT64,
        [PD_LDRLIT32] = &&L_LDRLIT32,
        [PD_LDRLITV] = &&L_LDRLITV,
        [PD_LDP64] = &&L_LDP64,
        [PD_LDP64PRE] = &&L_LDP64PRE,
        [PD_LDP64POST] = &&L_LDP64POST,
        [PD_LDP32] = &&L_LDP32,
        [PD_LDP32PRE] = &&L_LDP32PRE,
        [PD_LDP32POST] = &&L_LDP32POST,
        [PD_STP64] = &&L_STP64,
        [PD_STP64PRE] = &&L_STP64PRE,
        [PD_STP64POST] = &&L_STP64POST,
        [PD_STP32] = &&L_STP32,
        [PD_STP32PRE] = &&L_STP32PRE,
        [PD_STP32POST] = &&L_STP32POST,
        [PD_LDRQ] = &&L_LDRQ,
        [PD_STRQ] = &&L_STRQ,
        [PD_LDRV] = &&L_LDRV,
        [PD_STRV] = &&L_STRV,
        [PD_LDRQPRE] = &&L_LDRQPRE,
        [PD_LDRQPOST] = &&L_LDRQPOST,
        [PD_STRQPRE] = &&L_STRQPRE,
        [PD_STRQPOST] = &&L_STRQPOST,
        [PD_LDPQ] = &&L_LDPQ,
        [PD_LDPQPRE] = &&L_LDPQPRE,
        [PD_LDPQPOST] = &&L_LDPQPOST,
        [PD_STPQ] = &&L_STPQ,
        [PD_STPQPRE] = &&L_STPQPRE,
        [PD_STPQPOST] = &&L_STPQPOST,
        [PD_LDPD] = &&L_LDPD,
        [PD_LDPDPRE] = &&L_LDPDPRE,
        [PD_LDPDPOST] = &&L_LDPDPOST,
        [PD_STPD] = &&L_STPD,
        [PD_STPDPRE] = &&L_STPDPRE,
        [PD_STPDPOST] = &&L_STPDPOST,
    };
#pragma GCC diagnostic pop
    struct PDRun *const run = &c->eng.run;
    const u8 *hp;            /* the instruction in flight */
    PDEnt *e;                /* its entry */
    const u8 *hend;          /* the run's end */
    u64 far_pc;              /* where a branch out of the page goes */
    const void *const *tab = pd_tab;
#ifndef __i386__
    /* Kept in a register, which the compiler would rather save by loading the
     * table's address again at each of its uses; i386 has none to spare. */
    __asm__("" : "+r" (tab));
#endif

#define PC()     ((u64)(uintptr_t)hp + run->vadj)
#define ICOUNT() (run->top - ((run->bound - (uintptr_t)hp) >> 2))
    /* The guest's code, read live: self-modifying code in the page is seen at
     * once, by the entry's own copy of the word it was made from. A bus error
     * on the fetch is the new instruction's, with the last one's results in
     * place: hence volatile, which keeps it behind DISPATCH's store of hp,
     * volatile too, and may_alias, which keeps it behind the registers'. */
    typedef u32 __attribute__((may_alias)) CodeWord;
#define WORD()   __atomic_load_n((const volatile CodeWord *)(const void *)hp, __ATOMIC_RELAXED)
#define DISPATCH() do { \
        run->hp = hp; \
        if (UNLIKELY(e->insn != WORD())) goto refill; \
        goto *tab[e->op]; \
    } while (0)
    /* On to the next instruction. */
#define NEXT do { \
        hp += 4; e++; \
        if (UNLIKELY(hp == hend)) goto run_end; \
        DISPATCH(); \
    } while (0)
    /* On past a conditional branch. */
#define FALL do { \
        hp += 4; e++; \
        if (UNLIKELY(hp == hend)) goto run_end; \
        ARRIVE(PC(), goto run_hot); \
        DISPATCH(); \
    } while (0)
    /* A taken branch, by `disp` bytes. An entry is four times an
     * instruction's size, so e moves by four times what hp does. */
#define BRANCH(disp) do { \
        const intptr_t d_ = (intptr_t)(disp); \
        if (UNLIKELY((uintptr_t)hp + (uintptr_t)d_ - (uintptr_t)run->page > 0xfff)) { \
            far_pc = PC() + (u64)(s64)d_; \
            goto far; \
        } \
        hp += d_; \
        e = (PDEnt *)(void *)((char *)e + d_ * 4); \
        const uintptr_t b_ = run->bound += (uintptr_t)d_ - 4; \
        hend = run->page + 0x1000; \
        if ((uintptr_t)hend > b_) hend = (const u8 *)b_; \
        if (UNLIKELY((hp == hend) | cpu_attn_pending(c))) goto run_end; \
        ARRIVE(PC(), goto run_hot); \
        DISPATCH(); \
    } while (0)
    /* A taken branch to the guest address `tgt`: a misaligned one is not in
     * the page either, and refetch has the fault raised. */
#define JUMP(tgt) do { \
        far_pc = (tgt); \
        if (UNLIKELY(((far_pc ^ PC()) & ~0xffcULL) != 0)) goto far; \
        BRANCH(far_pc - PC()); \
    } while (0)

    /* One instruction at least, and no more than that where attention is asked
     * for already, since the run loop looked: a second signal caught together
     * with the one it has just built a frame for, say, which is due before the
     * handler is in the middle of something. */
    run->deadline = LIKELY(deadline > c->icount && !cpu_attn_pending(c)) ? deadline
                                                                         : c->icount + 1;
    goto refetch;

#ifdef PD_WARM
run_hot:
    c->pc = PC();
    c->icount = ICOUNT();
    run->hp = NULL;
    return;
#endif
far:
    c->pc = far_pc;
    c->icount = ICOUNT() + 1;
    goto look;
run_end:
    c->pc = PC();
    c->icount = ICOUNT();
    goto look;

L_GENERIC:
    c->cur_insn_pc = PC();
    c->pc = c->cur_insn_pc + 4;
    c->icount = ICOUNT();
    exec_a64(c, e->insn);
    /* Nearly always the next instruction follows in place. Not so after an
     * exception, a branch or a change of the translation regime, and the
     * fetch cache's word for the page is as good here as at any fetch. */
    if (LIKELY(c->pc == PC() + 4 && !cpu_attn_pending(c) &&
               c->eng.fetch[0].host == run->page &&
               c->eng.fetch[0].page - (u64)(uintptr_t)run->page == run->vadj))
        NEXT;
decoded:
    c->icount++;
look:
    run->hp = NULL;    /* no run: c->pc and c->icount are what they say */
    if (UNLIKELY(cpu_attn_pending(c) | (c->icount >= run->deadline))) return;
    ARRIVE(c->pc, return);
refetch:
    /* Start a run at c->pc. */
    {
        const u64 pc = c->pc;
        const FetchCache *f = &c->eng.fetch[0];
        if (UNLIKELY(!(f->host && f->page == (pc & ~0xffcULL)))) {   /* mem.h's mem_ifetch */
            u32 insn;
            c->cur_insn_pc = pc;
            if (UNLIKELY(!mem_ifetch_slow(c, pc, &insn))) return;
            if (UNLIKELY(!(f->host && f->page == (pc & ~0xffcULL)))) {
                c->pc = pc + 4;          /* a device's: no page to run in */
                exec_a64(c, insn);
                goto decoded;
            }
        }
        const u8 *const page = f->host;
        hp = page + (pc & 0xfff);
        e = &c->eng.pd[(pc >> 2) & PD_MASK];
        /* bound must not wrap around the end of the host's address space,
         * which is near where it is 32 bits wide: a run that long stops
         * early, looks, and goes on. */
        u64 left = run->deadline - c->icount;
        const u64 most = (UINTPTR_MAX - (uintptr_t)page - 0xfff) >> 2;
        if (UNLIKELY(left > most)) left = most;
        const uintptr_t b = (uintptr_t)hp + (uintptr_t)(left << 2);
        hend = page + 0x1000;
        if ((uintptr_t)hend > b) hend = (const u8 *)b;
        run->page = page;
        run->bound = b;
        run->top = c->icount + left;
        run->vadj = pc - (u64)(uintptr_t)hp;
        DISPATCH();
    }
refill:
    pd_fill_tier(e, WORD());
    goto *tab[e->op];

L_NOP:
    NEXT;

    /* ---- branches ---- */
L_B:
    BRANCH(e->imm);
L_BL:
    c->x[30] = PC() + 4;
    BRANCH(e->imm);
L_BCOND:
    if (cond_holds(c, e->rd)) BRANCH(e->imm);
    FALL;
L_CBZ64:
    if (reg_x(c, e->rd) == 0) BRANCH(e->imm);
    FALL;
L_CBZ32:
    if ((u32)reg_x(c, e->rd) == 0) BRANCH(e->imm);
    FALL;
L_CBNZ64:
    if (reg_x(c, e->rd) != 0) BRANCH(e->imm);
    FALL;
L_CBNZ32:
    if ((u32)reg_x(c, e->rd) != 0) BRANCH(e->imm);
    FALL;
L_TBZ:
    if (!((reg_x(c, e->rd) >> e->rm) & 1)) BRANCH(e->imm);
    FALL;
L_TBNZ:
    if ((reg_x(c, e->rd) >> e->rm) & 1) BRANCH(e->imm);
    FALL;
L_BR:
    JUMP(reg_x(c, e->rn));
L_BLR:
    {
        const u64 tgt = reg_x(c, e->rn);     /* read before writing x30 */
        c->x[30] = PC() + 4;
        JUMP(tgt);
    }

    /* ---- add/sub immediate ---- */
L_ADD64I:
    set_xsp(c, e->rd, reg_xsp(c, e->rn) + e->imm); NEXT;
L_ADD32I:
    set_xsp(c, e->rd, (u32)(reg_xsp(c, e->rn) + e->imm)); NEXT;
L_SUB64I:
    set_xsp(c, e->rd, reg_xsp(c, e->rn) - e->imm); NEXT;
L_SUB32I:
    set_xsp(c, e->rd, (u32)(reg_xsp(c, e->rn) - e->imm)); NEXT;
L_ADDS64I:
    {
        u32 fl; u64 r = pd_awc(reg_xsp(c, e->rn), e->imm, 0, true, &fl);
        c->nzcv = fl; set_x(c, e->rd, r); NEXT;
    }
L_ADDS32I:
    {
        u32 fl; u64 r = pd_awc(reg_xsp(c, e->rn), e->imm, 0, false, &fl);
        c->nzcv = fl; set_x(c, e->rd, (u32)r); NEXT;
    }
L_SUBS64I:
    {   /* imm stored pre-inverted (~imm) */
        u32 fl; u64 r = pd_awc(reg_xsp(c, e->rn), e->imm, 1, true, &fl);
        c->nzcv = fl; set_x(c, e->rd, r); NEXT;
    }
L_SUBS32I:
    {
        u32 fl; u64 r = pd_awc(reg_xsp(c, e->rn), e->imm, 1, false, &fl);
        c->nzcv = fl; set_x(c, e->rd, (u32)r); NEXT;
    }

    /* ---- logical immediate (imm = wmask, already width-truncated) ---- */
L_AND64I:
    set_xsp(c, e->rd, reg_x(c, e->rn) & e->imm); NEXT;
L_AND32I:
    set_xsp(c, e->rd, (u32)(reg_x(c, e->rn) & e->imm)); NEXT;
L_ORR64I:
    set_xsp(c, e->rd, reg_x(c, e->rn) | e->imm); NEXT;
L_ORR32I:
    set_xsp(c, e->rd, (u32)(reg_x(c, e->rn) | e->imm)); NEXT;
L_EOR64I:
    set_xsp(c, e->rd, reg_x(c, e->rn) ^ e->imm); NEXT;
L_EOR32I:
    set_xsp(c, e->rd, (u32)(reg_x(c, e->rn) ^ e->imm)); NEXT;
L_ANDS64I:
    {
        u64 r = reg_x(c, e->rn) & e->imm;
        pd_logical_flags(c, r, true); set_x(c, e->rd, r); NEXT;
    }
L_ANDS32I:
    {
        u64 r = (u32)(reg_x(c, e->rn) & e->imm);
        pd_logical_flags(c, r, false); set_x(c, e->rd, r); NEXT;
    }

    /* ---- move wide / PC-relative ---- */
L_MOVI:
    set_x(c, e->rd, e->imm); NEXT;   /* MOVZ/MOVN, precomputed */
L_MOVK64:
        set_x(c, e->rd, (reg_x(c, e->rd) & ~(0xffffULL << e->rm)) | e->imm);
        NEXT;
L_MOVK32:
        set_x(c, e->rd, (u32)((reg_x(c, e->rd) & ~(0xffffULL << e->rm)) | e->imm));
        NEXT;
L_ADR:
    set_x(c, e->rd, PC() + e->imm); NEXT;
L_ADRP:
    set_x(c, e->rd, (PC() & ~0xfffULL) + e->imm); NEXT;

    /* ---- bitfield aliases ---- */
L_LSL64I:
    set_x(c, e->rd, reg_x(c, e->rn) << e->rm); NEXT;
L_LSL32I:
    set_x(c, e->rd, (u32)(reg_x(c, e->rn) << e->rm)); NEXT;
L_LSR64I:
    set_x(c, e->rd, reg_x(c, e->rn) >> e->rm); NEXT;
L_LSR32I:
    set_x(c, e->rd, (u32)reg_x(c, e->rn) >> e->rm); NEXT;
L_ASR64I:
    set_x(c, e->rd, (u64)((s64)reg_x(c, e->rn) >> e->rm)); NEXT;
L_ASR32I:
    set_x(c, e->rd, (u32)((s32)(u32)reg_x(c, e->rn) >> e->rm)); NEXT;
L_UBFX64:
    set_x(c, e->rd, (reg_x(c, e->rn) >> e->rm) & e->imm); NEXT;
L_UBFX32:
    set_x(c, e->rd, (reg_x(c, e->rn) >> e->rm) & e->imm); NEXT;
L_UBFIZ64:
    set_x(c, e->rd, (reg_x(c, e->rn) & e->imm) << e->rm); NEXT;
L_UBFIZ32:
    set_x(c, e->rd, (u32)((reg_x(c, e->rn) & e->imm) << e->rm)); NEXT;
L_SBFX64:
    /* rm = left shift, imm = arithmetic right shift */
        set_x(c, e->rd, (u64)((s64)(reg_x(c, e->rn) << e->rm) >> e->imm));
        NEXT;
L_SBFX32:
        set_x(c, e->rd, (u32)((s32)((u32)reg_x(c, e->rn) << e->rm) >> e->imm));
        NEXT;
L_EXTR64:
    {
        u64 hi = reg_x(c, e->rn), lo = reg_x(c, e->rm);
        set_x(c, e->rd, e->imm ? ((hi << (64 - e->imm)) | (lo >> e->imm)) : lo);
        NEXT;
    }
L_EXTR32:
    {
        u32 h = (u32)reg_x(c, e->rn), l = (u32)reg_x(c, e->rm);
        set_x(c, e->rd, e->imm ? (u32)((h << (32 - e->imm)) | (l >> e->imm)) : l);
        NEXT;
    }

    /* ---- logical shifted register, LSL #0 ---- */
L_AND64:
    set_x(c, e->rd, reg_x(c, e->rn) & reg_x(c, e->rm)); NEXT;
L_AND32:
    set_x(c, e->rd, (u32)(reg_x(c, e->rn) & reg_x(c, e->rm))); NEXT;
L_BIC64:
    set_x(c, e->rd, reg_x(c, e->rn) & ~reg_x(c, e->rm)); NEXT;
L_BIC32:
    set_x(c, e->rd, (u32)(reg_x(c, e->rn) & ~reg_x(c, e->rm))); NEXT;
L_ORR64:
    set_x(c, e->rd, reg_x(c, e->rn) | reg_x(c, e->rm)); NEXT;
L_ORR32:
    set_x(c, e->rd, (u32)(reg_x(c, e->rn) | reg_x(c, e->rm))); NEXT;
L_ORN64:
    set_x(c, e->rd, reg_x(c, e->rn) | ~reg_x(c, e->rm)); NEXT;
L_ORN32:
    set_x(c, e->rd, (u32)(reg_x(c, e->rn) | ~reg_x(c, e->rm))); NEXT;
L_EOR64:
    set_x(c, e->rd, reg_x(c, e->rn) ^ reg_x(c, e->rm)); NEXT;
L_EOR32:
    set_x(c, e->rd, (u32)(reg_x(c, e->rn) ^ reg_x(c, e->rm))); NEXT;
L_EON64:
    set_x(c, e->rd, reg_x(c, e->rn) ^ ~reg_x(c, e->rm)); NEXT;
L_EON32:
    set_x(c, e->rd, (u32)(reg_x(c, e->rn) ^ ~reg_x(c, e->rm))); NEXT;
L_ANDS64:
    {
        u64 r = reg_x(c, e->rn) & reg_x(c, e->rm);
        pd_logical_flags(c, r, true); set_x(c, e->rd, r); NEXT;
    }
L_ANDS32:
    {
        u64 r = (u32)(reg_x(c, e->rn) & reg_x(c, e->rm));
        pd_logical_flags(c, r, false); set_x(c, e->rd, r); NEXT;
    }
L_BICS64:
    {
        u64 r = reg_x(c, e->rn) & ~reg_x(c, e->rm);
        pd_logical_flags(c, r, true); set_x(c, e->rd, r); NEXT;
    }
L_BICS32:
    {
        u64 r = (u32)(reg_x(c, e->rn) & ~reg_x(c, e->rm));
        pd_logical_flags(c, r, false); set_x(c, e->rd, r); NEXT;
    }

    /* ---- logical shifted register with shift (imm = N<<8|type<<6|amt) ---- */
#define LOGICAL_S(name, is64, op, setflags) \
L_##name: \
    { \
        u64 m = pd_shift_reg(reg_x(c, e->rm), (unsigned)(e->imm >> 6) & 3, \
                             (unsigned)e->imm & 63, is64); \
        if (e->imm & 256) m = ~m; \
        const u64 r = reg_x(c, e->rn) op m; \
        if (setflags) pd_logical_flags(c, r, is64); \
        set_x_sz(c, e->rd, is64, r); \
        NEXT; \
    }
    LOGICAL_S(AND64S,  true,  &, false)
    LOGICAL_S(AND32S,  false, &, false)
    LOGICAL_S(ORR64S,  true,  |, false)
    LOGICAL_S(ORR32S,  false, |, false)
    LOGICAL_S(EOR64S,  true,  ^, false)
    LOGICAL_S(EOR32S,  false, ^, false)
    LOGICAL_S(ANDS64S, true,  &, true)
    LOGICAL_S(ANDS32S, false, &, true)
#undef LOGICAL_S

    /* ---- add/sub shifted register, LSL #0 ---- */
L_ADD64R:
    set_x(c, e->rd, reg_x(c, e->rn) + reg_x(c, e->rm)); NEXT;
L_ADD32R:
    set_x(c, e->rd, (u32)(reg_x(c, e->rn) + reg_x(c, e->rm))); NEXT;
L_SUB64R:
    set_x(c, e->rd, reg_x(c, e->rn) - reg_x(c, e->rm)); NEXT;
L_SUB32R:
    set_x(c, e->rd, (u32)(reg_x(c, e->rn) - reg_x(c, e->rm))); NEXT;
L_ADDS64R:
    {
        u32 fl; u64 r = pd_awc(reg_x(c, e->rn), reg_x(c, e->rm), 0, true, &fl);
        c->nzcv = fl; set_x(c, e->rd, r); NEXT;
    }
L_ADDS32R:
    {
        u32 fl; u64 r = pd_awc(reg_x(c, e->rn), reg_x(c, e->rm), 0, false, &fl);
        c->nzcv = fl; set_x(c, e->rd, (u32)r); NEXT;
    }
L_SUBS64R:
    {
        u32 fl; u64 r = pd_awc(reg_x(c, e->rn), ~reg_x(c, e->rm), 1, true, &fl);
        c->nzcv = fl; set_x(c, e->rd, r); NEXT;
    }
L_SUBS32R:
    {
        u32 fl; u64 r = pd_awc(reg_x(c, e->rn), ~reg_x(c, e->rm), 1, false, &fl);
        c->nzcv = fl; set_x(c, e->rd, (u32)r); NEXT;
    }

    /* ---- add/sub shifted register with shift (imm = type<<6|amt) ---- */
#define ADDSUB_S(name, is64, sub, setflags) \
L_##name: \
    { \
        const u64 m = pd_shift_reg(reg_x(c, e->rm), (unsigned)(e->imm >> 6) & 3, \
                                   (unsigned)e->imm & 63, is64); \
        u32 fl; \
        const u64 r = pd_awc(reg_x(c, e->rn), (sub) ? ~m : m, sub, is64, &fl); \
        if (setflags) c->nzcv = fl; \
        set_x_sz(c, e->rd, is64, r); \
        NEXT; \
    }
    ADDSUB_S(ADD64RS,  true,  0, false)
    ADDSUB_S(ADD32RS,  false, 0, false)
    ADDSUB_S(SUB64RS,  true,  1, false)
    ADDSUB_S(SUB32RS,  false, 1, false)
    ADDSUB_S(ADDS64RS, true,  0, true)
    ADDSUB_S(ADDS32RS, false, 0, true)
    ADDSUB_S(SUBS64RS, true,  1, true)
    ADDSUB_S(SUBS32RS, false, 1, true)
#undef ADDSUB_S

    /* ---- add/sub extended register (imm = option<<3|imm3): Rn is Xn|SP, and
     * Rd too where the flags are not set ---- */
#define ADDSUB_X(name, is64, sub, setflags) \
L_##name: \
    { \
        const u64 m = pd_extend_reg(reg_x(c, e->rm), (unsigned)(e->imm >> 3) & 7, \
                                    (unsigned)e->imm & 7); \
        u32 fl; \
        const u64 r = pd_awc(reg_xsp(c, e->rn), (sub) ? ~m : m, sub, is64, &fl); \
        if (setflags) { c->nzcv = fl; set_x_sz(c, e->rd, is64, r); } \
        else set_xsp(c, e->rd, (is64) ? r : (u32)r); \
        NEXT; \
    }
    ADDSUB_X(ADDX64,  true,  0, false)
    ADDSUB_X(ADDX32,  false, 0, false)
    ADDSUB_X(SUBX64,  true,  1, false)
    ADDSUB_X(SUBX32,  false, 1, false)
    ADDSUB_X(ADDSX64, true,  0, true)
    ADDSUB_X(ADDSX32, false, 0, true)
    ADDSUB_X(SUBSX64, true,  1, true)
    ADDSUB_X(SUBSX32, false, 1, true)
#undef ADDSUB_X

    /* ---- 3-source ---- */
L_MADD64:
        set_x(c, e->rd, reg_x(c, (unsigned)e->imm) + reg_x(c, e->rn) * reg_x(c, e->rm));
        NEXT;
L_MADD32:
        set_x(c, e->rd, (u32)(reg_x(c, (unsigned)e->imm) + reg_x(c, e->rn) * reg_x(c, e->rm)));
        NEXT;
L_MSUB64:
        set_x(c, e->rd, reg_x(c, (unsigned)e->imm) - reg_x(c, e->rn) * reg_x(c, e->rm));
        NEXT;
L_MSUB32:
        set_x(c, e->rd, (u32)(reg_x(c, (unsigned)e->imm) - reg_x(c, e->rn) * reg_x(c, e->rm)));
        NEXT;
L_SMADDL:
        set_x(c, e->rd, reg_x(c, (unsigned)e->imm) +
              (u64)((s64)(s32)(u32)reg_x(c, e->rn) * (s64)(s32)(u32)reg_x(c, e->rm)));
        NEXT;
L_SMSUBL:
        set_x(c, e->rd, reg_x(c, (unsigned)e->imm) -
              (u64)((s64)(s32)(u32)reg_x(c, e->rn) * (s64)(s32)(u32)reg_x(c, e->rm)));
        NEXT;
L_UMADDL:
        set_x(c, e->rd, reg_x(c, (unsigned)e->imm) +
              (u64)((u64)(u32)reg_x(c, e->rn) * (u64)(u32)reg_x(c, e->rm)));
        NEXT;
L_UMSUBL:
        set_x(c, e->rd, reg_x(c, (unsigned)e->imm) -
              (u64)((u64)(u32)reg_x(c, e->rn) * (u64)(u32)reg_x(c, e->rm)));
        NEXT;
L_SMULH:
        set_x(c, e->rd, (u64)smulh64((s64)reg_x(c, e->rn), (s64)reg_x(c, e->rm)));
        NEXT;
L_UMULH:
        set_x(c, e->rd, umulh64(reg_x(c, e->rn), reg_x(c, e->rm)));
        NEXT;

    /* ---- conditional select (imm = cond): Rn, or `other` made of Rm. CSNEG's
     * is an unsigned negation, so that INT64_MIN is arithmetic and not a
     * signed overflow ---- */
#define CSEL(name, is64, other) \
L_##name: \
    { \
        u64 r; \
        if (cond_holds(c, (unsigned)e->imm)) r = reg_x(c, e->rn); \
        else { const u64 m = reg_x(c, e->rm); r = (other); } \
        set_x_sz(c, e->rd, is64, r); \
        NEXT; \
    }
    CSEL(CSEL64,  true,  m)
    CSEL(CSEL32,  false, m)
    CSEL(CSINC64, true,  m + 1)
    CSEL(CSINC32, false, m + 1)
    CSEL(CSINV64, true,  ~m)
    CSEL(CSINV32, false, ~m)
    CSEL(CSNEG64, true,  0 - m)
    CSEL(CSNEG32, false, 0 - m)
#undef CSEL

    /* ---- conditional compare (imm = cond | imm5<<8 | flags<<32, the last
     * already the NZCV word) ---- */
#define CCMP(name, is64, sub, operand) \
L_##name: \
    { \
        u32 fl = (u32)(e->imm >> 32); \
        if (cond_holds(c, (unsigned)e->imm)) { \
            const u64 m = (operand); \
            pd_awc(reg_x(c, e->rn), (sub) ? ~m : m, sub, is64, &fl); \
        } \
        c->nzcv = fl; \
        NEXT; \
    }
    CCMP(CCMP64I, true,  1, (e->imm >> 8) & 31)
    CCMP(CCMP32I, false, 1, (e->imm >> 8) & 31)
    CCMP(CCMP64R, true,  1, reg_x(c, e->rm))
    CCMP(CCMP32R, false, 1, reg_x(c, e->rm))
    CCMP(CCMN64I, true,  0, (e->imm >> 8) & 31)
    CCMP(CCMN32I, false, 0, (e->imm >> 8) & 31)
    CCMP(CCMN64R, true,  0, reg_x(c, e->rm))
    CCMP(CCMN32R, false, 0, reg_x(c, e->rm))
#undef CCMP

    /* ---- 1-source (hot subset) ---- */
L_REV64:
    set_x(c, e->rd, __builtin_bswap64(reg_x(c, e->rn))); NEXT;
L_REVW:
    set_x(c, e->rd, __builtin_bswap32((u32)reg_x(c, e->rn))); NEXT;
L_CLZ64:
    {
        u64 n = reg_x(c, e->rn);
        set_x(c, e->rd, n ? (u64)__builtin_clzll(n) : 64);
        NEXT;
    }
L_CLZ32:
    {
        u32 n = (u32)reg_x(c, e->rn);
        set_x(c, e->rd, n ? (u32)__builtin_clz(n) : 32);
        NEXT;
    }

    /* ---- 2-source ---- */
L_UDIV64:
    {
        u64 n = reg_x(c, e->rn), m = reg_x(c, e->rm);
        set_x(c, e->rd, m == 0 ? 0 : n / m);
        NEXT;
    }
L_UDIV32:
    {
        u32 a = (u32)reg_x(c, e->rn), b = (u32)reg_x(c, e->rm);
        set_x(c, e->rd, b ? a / b : 0);
        NEXT;
    }
L_SDIV64:
    {
        s64 a = (s64)reg_x(c, e->rn), b = (s64)reg_x(c, e->rm);
        set_x(c, e->rd, (b == 0) ? 0 : (u64)((b == -1 && a == INT64_MIN) ? a : a / b));
        NEXT;
    }
L_SDIV32:
    {
        s32 a = (s32)(u32)reg_x(c, e->rn), b = (s32)(u32)reg_x(c, e->rm);
        set_x(c, e->rd, b ? (u32)((b == -1 && a == INT32_MIN) ? a : a / b) : 0);
        NEXT;
    }
L_LSLV64:
    set_x(c, e->rd, pd_shift_reg(reg_x(c, e->rn), 0, (unsigned)reg_x(c, e->rm), true)); NEXT;
L_LSLV32:
    set_x(c, e->rd, (u32)pd_shift_reg(reg_x(c, e->rn), 0, (unsigned)reg_x(c, e->rm), false)); NEXT;
L_LSRV64:
    set_x(c, e->rd, pd_shift_reg(reg_x(c, e->rn), 1, (unsigned)reg_x(c, e->rm), true)); NEXT;
L_LSRV32:
    set_x(c, e->rd, (u32)pd_shift_reg(reg_x(c, e->rn), 1, (unsigned)reg_x(c, e->rm), false)); NEXT;
L_ASRV64:
    set_x(c, e->rd, pd_shift_reg(reg_x(c, e->rn), 2, (unsigned)reg_x(c, e->rm), true)); NEXT;
L_ASRV32:
    set_x(c, e->rd, (u32)pd_shift_reg(reg_x(c, e->rn), 2, (unsigned)reg_x(c, e->rm), false)); NEXT;
L_RORV64:
    set_x(c, e->rd, pd_shift_reg(reg_x(c, e->rn), 3, (unsigned)reg_x(c, e->rm), true)); NEXT;
L_RORV32:
    set_x(c, e->rd, (u32)pd_shift_reg(reg_x(c, e->rn), 3, (unsigned)reg_x(c, e->rm), false)); NEXT;

    /* ---- memory ----
     * An access is made here only where the D-TLB answers for the whole of
     * it, whatever the instruction transfers, in one probe. Anything else --
     * a miss, a fault, a page crossed, a device -- is exec_a64's from the
     * start, and nothing of the instruction has been done.
     *
     * HOST: `p` becomes the host address of [va, va+size).
     * HOST_LD, SAME: the same for a load, and its second look (mem.h's
     * dtlb_moved), before anything of the instruction is done. It compares
     * with what the first one saw, two registers for the length of a load:
     * dtlb_moved itself would have the counter's address loaded once more.
     * BASE: `base`, the value of Xn|SP. A misaligned SP where the CPU checks
     * it (SCTLR_EL1.SA/SA0, decode.c's sp_align_ok) is a fault before
     * anything else happens. Sending every SP-based access to exec_a64 for
     * that cost call-heavy guest code 16% in user mode, where the check is
     * always on: they are every function's prologue and epilogue.
     * FP_GUARD: CPACR_EL1.FPEN, for the forms that touch V registers. FP data
     * processing needs none here, being exec_a64's. */
#define HOST(p, va, size, need) do { \
        (p) = dtlb_hit(c, (va), (size), (need)); \
        if (UNLIKELY(!(p))) goto L_GENERIC; \
    } while (0)
#define HOST_LD(p, va, size) \
        const unsigned long *const gen_ = c->eng.gen_src; \
        const unsigned long at_ = __atomic_load_n(gen_, __ATOMIC_ACQUIRE); \
        if (UNLIKELY(at_ != c->eng.gen)) goto L_GENERIC; \
        (p) = dtlb_look(c, (va), (size), DTLB_R); \
        if (UNLIKELY(!(p))) goto L_GENERIC
#define SAME() do { \
        MEM_THEN(); \
        if (UNLIKELY(__atomic_load_n(gen_, __ATOMIC_RELAXED) != at_)) goto L_GENERIC; \
    } while (0)
#define BASE() \
        u64 base; \
        if (e->rn != 31) base = c->x[e->rn]; \
        else if (UNLIKELY(((base = *cpu_cur_sp(c)) & 15) && c->sp_chk)) goto L_GENERIC
#define FP_GUARD() do { \
        if (UNLIKELY(c->fp_trapped)) goto L_GENERIC; \
    } while (0)

    /* The addressing modes: the address, and what becomes of the base --
     * [Xn, #imm]; [Xn, #imm]! and [Xn], #imm, whose writeback comes after the
     * access; [Xn, Xm, extend #shift] (imm = option<<3|shift); a literal. */
#define VA_OFF   (base + e->imm)
#define VA_PRE   (base + e->imm)
#define VA_POST  (base)
#define VA_REG   (base + pd_extend_reg(reg_x(c, e->rm), (unsigned)(e->imm >> 3) & 7, \
                                       (unsigned)e->imm & 7))
#define WB_OFF   ((void)0)
#define WB_PRE   set_xsp(c, e->rn, base + e->imm)
#define WB_POST  set_xsp(c, e->rn, base + e->imm)
#define WB_REG   ((void)0)

    /* A load is what it does with the bytes at p, SAME() between having them
     * all and the first register, a store what it puts there (the last
     * argument); `guard`: FP_GUARD() for a V register's. A bus error
     * may be what an access meets: hence MEM_MADE where the register may be
     * XZR, and MEM_THEN between the halves of a pair (mem.h, "the bytes of an
     * access"). */
#define LOAD(name, mode, guard, size, ...) \
L_##name: \
    { \
        const u8 *p; \
        guard; \
        BASE(); \
        HOST_LD(p, VA_##mode, size); \
        __VA_ARGS__; \
        WB_##mode; \
        NEXT; \
    }
#define STORE(name, mode, guard, size, ...) \
L_##name: \
    { \
        u8 *p; \
        guard; \
        BASE(); \
        HOST(p, VA_##mode, size, DTLB_W); \
        __VA_ARGS__; \
        WB_##mode; \
        NEXT; \
    }
#define INT ((void)0)
#define VEC FP_GUARD()

    /* ---- integer load/store ---- */
#define SET_LD(val)                 const u64 v = (val); MEM_MADE(v); SAME(); \
                                    set_x(c, e->rd, v)
#define LDX(name, mode, size)       LOAD(name, mode, INT, size, SET_LD(mem_ld(p, size)))
#define LDSX64(name, mode, size)    LOAD(name, mode, INT, size, \
        SET_LD(sign_extend(mem_ld(p, size), 8 * (size))))
#define LDSX32(name, mode, size)    LOAD(name, mode, INT, size, \
        SET_LD((u32)sign_extend(mem_ld(p, size), 8 * (size))))
#define STX(name, mode, size)       STORE(name, mode, INT, size, mem_st(p, size, reg_x(c, e->rd)))
    LDX(LDR64U, OFF, 8)
    LDX(LDR32U, OFF, 4)
    LDX(LDRB, OFF, 1)
    LDX(LDRH, OFF, 2)
    LDSX64(LDRSB64, OFF, 1)
    LDSX32(LDRSB32, OFF, 1)
    LDSX64(LDRSH64, OFF, 2)
    LDSX32(LDRSH32, OFF, 2)
    LDSX64(LDRSW, OFF, 4)
    STX(STR64U, OFF, 8)
    STX(STR32U, OFF, 4)
    STX(STRB, OFF, 1)
    STX(STRH, OFF, 2)
    LDX(LDR64PRE, PRE, 8)
    LDX(LDR64POST, POST, 8)
    LDX(LDR32PRE, PRE, 4)
    LDX(LDR32POST, POST, 4)
    STX(STR64PRE, PRE, 8)
    STX(STR64POST, POST, 8)
    STX(STR32PRE, PRE, 4)
    STX(STR32POST, POST, 4)
    LDX(LDRBPOST, POST, 1)
    STX(STRBPOST, POST, 1)
    LDX(LDR64RO, REG, 8)
    LDX(LDR32RO, REG, 4)
    LDX(LDRBRO, REG, 1)
    LDX(LDRHRO, REG, 2)
    STX(STR64RO, REG, 8)
    STX(STR32RO, REG, 4)
    STX(STRBRO, REG, 1)
    STX(STRHRO, REG, 2)
#undef LDX
#undef LDSX64
#undef LDSX32
#undef STX

    /* ---- integer pairs (rm = Rt2; both loads land before either write) ---- */
#define LDP(name, mode, size)       LOAD(name, mode, INT, 2 * (size), \
        const u64 a = mem_ld(p, size); MEM_MADE(a); MEM_THEN(); \
        const u64 b = mem_ld(p + (size), size); MEM_MADE(b); SAME(); \
        set_x(c, e->rd, a); set_x(c, e->rm, b))
#define STP(name, mode, size)       STORE(name, mode, INT, 2 * (size), \
        mem_st(p, size, reg_x(c, e->rd)); MEM_THEN(); mem_st(p + (size), size, reg_x(c, e->rm)))
    LDP(LDP64, OFF, 8)
    LDP(LDP64PRE, PRE, 8)
    LDP(LDP64POST, POST, 8)
    LDP(LDP32, OFF, 4)
    LDP(LDP32PRE, PRE, 4)
    LDP(LDP32POST, POST, 4)
    STP(STP64, OFF, 8)
    STP(STP64PRE, PRE, 8)
    STP(STP64POST, POST, 8)
    STP(STP32, OFF, 4)
    STP(STP32PRE, PRE, 4)
    STP(STP32POST, POST, 4)
#undef LDP
#undef STP

    /* ---- FP/SIMD register load/store (rd = Vt): Q, and the scalar forms, whose
     * rm is the byte count 1/2/4/8 and whose load clears the high bits ---- */
#define LDQ(name, mode)             LOAD(name, mode, VEC, 16, \
        V128 v; mem_ld128(p, &v); SAME(); c->v[e->rd] = v)
#define STQ(name, mode)             STORE(name, mode, VEC, 16, mem_st128(p, &c->v[e->rd]))
    LDQ(LDRQ, OFF)
    LDQ(LDRQPRE, PRE)
    LDQ(LDRQPOST, POST)
    STQ(STRQ, OFF)
    STQ(STRQPRE, PRE)
    STQ(STRQPOST, POST)
#undef LDQ
#undef STQ
    LOAD(LDRV, OFF, VEC, e->rm, const u64 a = mem_ld(p, e->rm); SAME();
         c->v[e->rd].d[0] = a; c->v[e->rd].d[1] = 0)
    STORE(STRV, OFF, VEC, e->rm, mem_st(p, e->rm, c->v[e->rd].d[0]))

    /* ---- FP/SIMD pairs (rm = Vt2) ---- */
#define LDPQ(name, mode)            LOAD(name, mode, VEC, 32, \
        V128 v, w; mem_ld128(p, &v); MEM_THEN(); mem_ld128(p + 16, &w); SAME(); \
        c->v[e->rd] = v; c->v[e->rm] = w)
#define STPQ(name, mode)            STORE(name, mode, VEC, 32, \
        mem_st128(p, &c->v[e->rd]); MEM_THEN(); mem_st128(p + 16, &c->v[e->rm]))
#define LDPD(name, mode)            LOAD(name, mode, VEC, 16, \
        const u64 a = mem_ld(p, 8); MEM_THEN(); \
        const u64 b = mem_ld(p + 8, 8); SAME(); \
        c->v[e->rd].d[0] = a; c->v[e->rd].d[1] = 0; \
        c->v[e->rm].d[0] = b; c->v[e->rm].d[1] = 0)
#define STPD(name, mode)            STORE(name, mode, VEC, 16, \
        mem_st(p, 8, c->v[e->rd].d[0]); MEM_THEN(); mem_st(p + 8, 8, c->v[e->rm].d[0]))
    LDPQ(LDPQ, OFF)
    LDPQ(LDPQPRE, PRE)
    LDPQ(LDPQPOST, POST)
    STPQ(STPQ, OFF)
    STPQ(STPQPRE, PRE)
    STPQ(STPQPOST, POST)
    LDPD(LDPD, OFF)
    LDPD(LDPDPRE, PRE)
    LDPD(LDPDPOST, POST)
    STPD(STPD, OFF)
    STPD(STPDPRE, PRE)
    STPD(STPDPOST, POST)
#undef LDPQ
#undef STPQ
#undef LDPD
#undef STPD

    /* ---- literal ---- */
L_LDRLIT64:
    {
        const u8 *p;
        HOST_LD(p, PC() + e->imm, 8);
        SET_LD(mem_ld(p, 8)); NEXT;
    }
L_LDRLIT32:
    {
        const u8 *p;
        HOST_LD(p, PC() + e->imm, 4);
        SET_LD(mem_ld(p, 4)); NEXT;
    }
L_LDRLITV:
    {   /* SIMD&FP literal: rm = byte count 4/8/16; zero-extends into V[rd] */
        const u8 *p;
        FP_GUARD();
        HOST_LD(p, PC() + e->imm, e->rm);
        V128 v;
        v.d[0] = v.d[1] = 0;
        if (e->rm == 16) mem_ld128(p, &v);
        else v.d[0] = mem_ld(p, e->rm);
        SAME();
        c->v[e->rd] = v; NEXT;
    }

#undef SET_LD
#undef LOAD
#undef STORE
#undef INT
#undef VEC
#undef VA_OFF
#undef VA_PRE
#undef VA_POST
#undef VA_REG
#undef WB_OFF
#undef WB_PRE
#undef WB_POST
#undef WB_REG
#undef FP_GUARD
#undef BASE
#undef HOST
#undef NEXT
#undef FALL
#undef ARRIVE
#undef BRANCH
#undef JUMP
#undef DISPATCH
#undef WORD
#undef ICOUNT
#undef PC
}
