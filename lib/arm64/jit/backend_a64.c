/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* AArch64 code generator (same-ISA host). Conventions in generated code:
 *   x27 = JitEnv*, x28 = CPU*, x29 = the CPU's D-TLB
 *   x0-x4, x16, x17                  emitter scratch, never allocated
 *   x19-x26, x9-x15                  allocatable pool (guest values)
 *   x18                              the platform's, never touched
 * Nothing but the common case of an op is where the op is: the rest is behind
 * the block's last op (emit_outs), in stubs the blocks share (be_emit_thunks),
 * and leaves the register caches as they are (jit_priv.h, "sites").
 *
 * Guest NZCV maps 1:1 onto host NZCV: S-ops emit native ADDS/SUBS/ANDS and
 * consumers use native B.cond/CSEL/CCMP. Because MRS reads NZCV without
 * destroying it, materializing the architectural c->nzcv costs two
 * instructions and never forces the memory-condition path the way it does
 * on x86 — flags are stored to the CPU struct whenever the next op is not a
 * consumer, and again (cheaply) before chainable exits. */
#include "ir.h"

#ifdef __aarch64__

#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>

/* AT_HWCAP bits for FEAT_FP16 (half-precision arithmetic). Not all libc
 * headers predefine these, so provide the architectural values. */
#ifndef HWCAP_FPHP
#define HWCAP_FPHP    (1u << 9)   /* scalar half-precision FP */
#endif
#ifndef HWCAP_ASIMDHP
#define HWCAP_ASIMDHP (1u << 10)  /* SIMD half-precision FP */
#endif

enum { FL_MEM, FL_HOST };

static const u8 pool[] = { 19, 20, 21, 22, 23, 24, 25, 26,
                           9, 10, 11, 12, 13, 14, 15 };
#define POOL_N ((int)sizeof pool)
_Static_assert(sizeof pool == JIT_GPOOL, "JSite.g has an entry for each");
#define XZR 31u                 /* as a data-processing or stored register */
#define HREG_N 32

#define OFF_X(n)   ((s32)(offsetof(CPU, x) + 8 * (n)))
#define OFF_SP     ((s32)offsetof(CPU, sp_el))
#define OFF_PC     ((s32)offsetof(CPU, pc))
#define OFF_NZCV   ((s32)offsetof(CPU, nzcv))
#define OFF_ICOUNT ((s32)offsetof(CPU, icount))

typedef struct BE {
    Emit *e;
    JitEnv *env;
    JBlock *b;
    s8  v2h[VREG_N];
    u8  h2v[HREG_N];
    u8  dirty[VREG_N];
    u32 lru[HREG_N];
    u32 stamp;
    int fl;
    /* The block's mode and context (ir.h, IRBlock): sys, smp, whether to
     * emit the SP-alignment check, and the CPU-struct home of the live SP
     * (sp_el[] is banked by SPSel/EL in a full system). */
    u8  sys, smp, spchk;
    s32 sp_off;
    u8 *at_f0, *at_f1;          /* one CPU: IRO_ATOMIC's fail branches,
                                 * patched by the matching IRO_ATOMIC_END */
    /* guest V-register cache: host v18-v29 (v0-v3/v16-v17 stay recipe
     * scratch; v8-v15 are AAPCS callee-saved and the thunks don't save
     * them) */
    s8  vv2h[32];
    u8  vh2v[32];               /* 32 = free */
    u8  vdirty[32];
    u32 vlru[32];
    u32 nout;                   /* env->out: the branches to emit_outs */
} BE;

/* The D-TLB's index width (mem.h): the table belongs to the CPU this cache
 * translates for, and is sized by the program (a power of two), so it is
 * read as the code is emitted and becomes part of a bitmask immediate. */
static unsigned dtlb_idxbits(const BE *be) {
    return (unsigned)__builtin_ctzll(be->env->c->eng.dtlb_mask + 1);
}

/* ---- raw emission ---- */

static void ei(Emit *e, u32 insn) {
    if (UNLIKELY(e->rw + 4 > e->rw_end)) { e->overflow = 1; return; }
    memcpy(e->rw, &insn, 4);
    e->rw += 4; e->rx += 4;
}

/* forward label: returns rw position of a branch to patch via *_here */
static u8 *b_fwd(Emit *e) { u8 *p = e->rw; ei(e, 0x14000000u); return p; }
static u8 *cbz_fwd(Emit *e, int w, unsigned rt) {
    u8 *p = e->rw;
    ei(e, ((u32)w << 31) | 0x34000000u | rt);
    return p;
}
static u8 *cbnz_fwd(Emit *e, int w, unsigned rt) {
    u8 *p = e->rw;
    ei(e, ((u32)w << 31) | 0x35000000u | rt);
    return p;
}
static u8 *bcond_fwd(Emit *e, unsigned cond) {
    u8 *p = e->rw;
    ei(e, 0x54000000u | cond);
    return p;
}
static void fwd_here(Emit *e, u8 *p) {
    if (!p || e->overflow) return;
    u32 insn;
    memcpy(&insn, p, 4);
    s64 off = (e->rw - p) >> 2;
    if ((insn & 0x7C000000u) == 0x14000000u)        /* B */
        insn |= ((u32)off & 0x03FFFFFFu);
    else if ((insn & 0x7E000000u) == 0x36000000u)   /* TBZ/TBNZ: imm14 */
        insn |= (((u32)off & 0x3FFFu) << 5);
    else if ((insn & 0x7E000000u) == 0x34000000u)   /* CBZ/CBNZ */
        insn |= (((u32)off & 0x7FFFFu) << 5);
    else                                            /* B.cond */
        insn |= (((u32)off & 0x7FFFFu) << 5);
    memcpy(p, &insn, 4);
}

/* ---- encoders ---- */

static u32 enc_ldstp64(int load, int mode, unsigned rt, unsigned rt2,
                       unsigned rn, int imm_bytes) {
    u32 base = mode == 1 ? 0xA9800000u : mode == 2 ? 0xA8800000u : 0xA9000000u;
    return base | (load ? 0x00400000u : 0) | ((((u32)(imm_bytes / 8)) & 0x7f) << 15) |
           (rt2 << 10) | (rn << 5) | rt;
}
static u32 enc_ldstpq(int load, unsigned qt, unsigned qt2, unsigned rn, unsigned off) {
    return 0xAD000000u | ((u32)load << 22) | ((off / 16) << 15) | (qt2 << 10) |
           (rn << 5) | qt;
}
static u32 enc_ldr(unsigned size, unsigned rt, unsigned rn, unsigned off) {
    return (size == 3 ? 0xF9400000u : 0xB9400000u) | ((off >> size) << 10) |
           (rn << 5) | rt;
}
static u32 enc_str(unsigned size, unsigned rt, unsigned rn, unsigned off) {
    return (size == 3 ? 0xF9000000u : 0xB9000000u) | ((off >> size) << 10) |
           (rn << 5) | rt;
}
static u32 enc_movz(int w, unsigned rd, unsigned imm16, unsigned hw) {
    return ((u32)w << 31) | 0x52800000u | (hw << 21) | (imm16 << 5) | rd;
}
static u32 enc_movk(int w, unsigned rd, unsigned imm16, unsigned hw) {
    return ((u32)w << 31) | 0x72800000u | (hw << 21) | (imm16 << 5) | rd;
}
static u32 enc_movn(int w, unsigned rd, unsigned imm16, unsigned hw) {
    return ((u32)w << 31) | 0x12800000u | (hw << 21) | (imm16 << 5) | rd;
}
/* ORR shifted register (also MOV): rd = rn | (rm shift amt) */
static u32 enc_orr(int w, unsigned rd, unsigned rn, unsigned rm) {
    return ((u32)w << 31) | 0x2A000000u | (rm << 16) | (rn << 5) | rd;
}
static u32 enc_mov(int w, unsigned rd, unsigned rm) {
    return enc_orr(w, rd, 31, rm);
}
static u32 enc_br(unsigned rn)  { return 0xD61F0000u | (rn << 5); }
static u32 enc_blr(unsigned rn) { return 0xD63F0000u | (rn << 5); }
static u32 enc_b(s64 off) { return 0x14000000u | (((u32)(off >> 2)) & 0x03FFFFFFu); }

static void b_to(Emit *e, const u8 *target) { ei(e, enc_b(target - e->rx)); }
static void bl_to(Emit *e, const u8 *target) { ei(e, 0x80000000u | enc_b(target - e->rx)); }
static void cbz_to(Emit *e, int w, unsigned rt, const u8 *target) {
    ei(e, ((u32)w << 31) | 0x34000000u |
          ((((u32)((target - e->rx) >> 2)) & 0x7FFFFu) << 5) | rt);
}
static void cbnz_to(Emit *e, int w, unsigned rt, const u8 *target) {
    ei(e, ((u32)w << 31) | 0x35000000u |
          ((((u32)((target - e->rx) >> 2)) & 0x7FFFFu) << 5) | rt);
}

/* v as a bitmask immediate, N:immr:imms where the instructions have them: a
 * rotated run of ones, repeated over the register. What an immediate of the
 * guest's own logical instructions always is. False for any other. */
static int enc_bitmask(int w, u64 v, u32 *field) {
    if (!w) v = (u32)v | v << 32;
    if (!v || !~v) return 0;
    unsigned size = 64;                           /* of what repeats */
    while (size > 2) {
        const unsigned half = size / 2;
        if (((v >> half) ^ v) & ((1ULL << half) - 1)) break;
        size = half;
    }
    const u64 mask = ~0ULL >> (64 - size);
    v &= mask;
    const unsigned ones = (unsigned)__builtin_popcountll(v);
    /* how far a run at the bottom is rotated right to give v */
    const unsigned immr = v & 1 ? ones - (unsigned)__builtin_ctzll(~v)
                                : size - (unsigned)__builtin_ctzll(v);
    const u64 run = (1ULL << ones) - 1;
    if ((immr ? (run >> immr | run << (size - immr)) & mask : run) != v) return 0;
    *field = ((u32)(size == 64) << 22) | (immr << 16) |
             ((((0u - size * 2) & 0x3f) | (ones - 1)) << 10);
    return 1;
}

/* Load an arbitrary 64-bit immediate into rd, not 31 (1-4 insns). */
static void emit_imm64(Emit *e, unsigned rd, u64 v) {
    int neg = 0;
    u64 probe = v;
    int nz = 0, nf = 0;
    for (int hw = 0; hw < 4; hw++) {
        u64 c = (probe >> (16 * hw)) & 0xffff;
        if (c) nz++;
        if (c != 0xffff) nf++;
    }
    u32 field;
    if (nz > 1 && nf > 1 && enc_bitmask(1, v, &field)) {
        ei(e, 0xB2000000u | field | (31u << 5) | rd);   /* orr rd, xzr, #v */
        return;
    }
    if (nf < nz) neg = 1;
    int first = 1;
    for (int hw = 0; hw < 4; hw++) {
        unsigned c = (unsigned)((v >> (16 * hw)) & 0xffff);
        if (first) {
            if (neg) {
                if (c == 0xffff && hw != 3 &&
                    ((v >> (16 * (hw + 1))) & 0xffff) != 0xffff)
                    continue;   /* pick a non-ffff chunk to seed movn */
                ei(e, enc_movn(1, rd, (~c) & 0xffff, (unsigned)hw));
            } else {
                if (c == 0 && hw != 3) continue;
                ei(e, enc_movz(1, rd, c, (unsigned)hw));
            }
            first = 0;
            /* backfill skipped chunks that don't match the seed fill */
            for (int j = 0; j < hw; j++) {
                unsigned cj = (unsigned)((v >> (16 * j)) & 0xffff);
                if ((neg && cj != 0xffff) || (!neg && cj != 0))
                    ei(e, enc_movk(1, rd, cj, (unsigned)j));
            }
        } else {
            if ((neg && c != 0xffff) || (!neg && c != 0))
                ei(e, enc_movk(1, rd, c, (unsigned)hw));
        }
    }
    if (first) ei(e, enc_movz(1, rd, 0, 0));       /* v == 0 or all-ones */
}
/* The same for a small number: a site's, an exit's. */
static void emit_imm32(Emit *e, unsigned rd, u32 v) {
    ei(e, enc_movz(0, rd, v & 0xffff, 0));
    if (v >> 16) ei(e, enc_movk(0, rd, v >> 16, 1));
}

/* Offset of the emission cursor from the code-cache base (JSite). */
static u32 cache_off(const BE *be) {
    return (u32)(be->e->rx - be->env->cache_rx);
}

/* ---- register allocator (mirrors backend_x86_64.c) ---- */

static s32 v_home(const BE *be, int v) {
    if (v < 31) return OFF_X(v);
    if (v == VREG_SP) return be->sp_off;
    return -1;
}
static s32 v_spill(int v) { return (s32)(offsetof(JitEnv, tmp_spill) + 8 * (v - VREG_TMP0)); }

static void v_store(BE *be, int v) {
    int h = be->v2h[v];
    s32 off = v_home(be, v);
    if (off >= 0) ei(be->e, enc_str(3, (unsigned)h, 28, (unsigned)off));
    else ei(be->e, enc_str(3, (unsigned)h, 27, (unsigned)v_spill(v)));
}
static void v_load_into(BE *be, int v, int h) {
    if (v == VREG_ZERO) { ei(be->e, enc_movz(1, (unsigned)h, 0, 0)); return; }
    s32 off = v_home(be, v);
    if (off >= 0) ei(be->e, enc_ldr(3, (unsigned)h, 28, (unsigned)off));
    else ei(be->e, enc_ldr(3, (unsigned)h, 27, (unsigned)v_spill(v)));
}

static void ra_unmap(BE *be, int v) {
    int h = be->v2h[v];
    if (h >= 0) { be->h2v[h] = VREG_N; be->v2h[v] = -1; be->dirty[v] = 0; }
}
static int ra_alloc(BE *be) {
    int best = -1;
    u32 best_lru = ~0u;
    for (int i = 0; i < POOL_N; i++) {
        int h = pool[i];
        if (be->h2v[h] == VREG_N) return h;
        if (be->lru[h] < best_lru) { best_lru = be->lru[h]; best = h; }
    }
    int v = be->h2v[best];
    if (be->dirty[v]) v_store(be, v);
    ra_unmap(be, v);
    return best;
}
static int ra_use(BE *be, int v) {
    int h = be->v2h[v];
    if (h < 0) {
        h = ra_alloc(be);
        v_load_into(be, v, h);
        be->v2h[v] = (s8)h;
        be->h2v[h] = (u8)v;
        be->dirty[v] = 0;
    }
    be->lru[h] = ++be->stamp;
    return h;
}
static int ra_def(BE *be, int v) {
    if (v == VREG_ZERO) return 16;                 /* scratch: discard */
    int h = be->v2h[v];
    if (h < 0) {
        h = ra_alloc(be);
        be->v2h[v] = (s8)h;
        be->h2v[h] = (u8)v;
    }
    be->dirty[v] = 1;
    be->lru[h] = ++be->stamp;
    return h;
}
/* A register for v, its value not loaded: whoever maps it writes it. Until it
 * says so (dirty), the register is one whose home is up to date, or, dirty
 * already, holds the value from before. */
static int ra_map_clean(BE *be, int v) {
    int h = be->v2h[v];
    if (h < 0) {
        h = ra_alloc(be);
        be->v2h[v] = (s8)h;
        be->h2v[h] = (u8)v;
        be->dirty[v] = 0;
    }
    be->lru[h] = ++be->stamp;
    return h;
}
/* Where register 31 is the zero register, not SP: that for VREG_ZERO. */
static unsigned ra_src(BE *be, int v) {
    return v == VREG_ZERO ? XZR : (unsigned)ra_use(be, v);
}
static unsigned ra_dst(BE *be, int v) {
    return v == VREG_ZERO ? XZR : (unsigned)ra_def(be, v);
}

static void vra_sync_all(BE *be);
static void vra_inval_all(BE *be);
static void sync_all(BE *be) {
    _Static_assert(offsetof(CPU, x) + 8 * 29 <= 504, "within STP's reach");
    for (int v = 0; v < VREG_N; v++) {
        if (be->v2h[v] < 0 || !be->dirty[v]) continue;
        be->dirty[v] = 0;
        if (v < 30 && be->v2h[v + 1] >= 0 && be->dirty[v + 1]) {   /* two at a time */
            ei(be->e, enc_ldstp64(0, 0, (unsigned)be->v2h[v], (unsigned)be->v2h[v + 1],
                                  28, OFF_X(v)));
            be->dirty[++v] = 0;
        } else {
            v_store(be, v);
        }
    }
    vra_sync_all(be);
}
static void invalidate_all(BE *be) {
    for (int v = 0; v < VREG_N; v++)
        if (be->v2h[v] >= 0) ra_unmap(be, v);
    vra_inval_all(be);
}

/* ---- sites (jit_priv.h) ---- */

/* The guest's registers are where they are now when site s is reached. */
#define VXPOOL_LO 18
#define VXPOOL_HI 29
_Static_assert(VXPOOL_HI + 1 - VXPOOL_LO == JIT_VPOOL, "JSite.v has an entry for each");
static void site_regs(const BE *be, JSite *s) {
    for (int i = 0; i < POOL_N; i++) {
        const unsigned v = be->h2v[pool[i]];
        if (v != VREG_N) s->g[i] = (u8)(v | (be->dirty[v] ? JS_DIRTY : 0));
    }
    for (int i = 0; i < JIT_VPOOL; i++) {
        const unsigned v = be->vh2v[VXPOOL_LO + i];
        if (v != 32) s->v[i] = (u8)(v | (be->vdirty[v] ? JS_DIRTY : 0));
    }
}
/* A site of op o that has no access of its own, and goes on from here. */
static JSite *site_here(BE *be, int kind, const IROp *o) {
    JSite *s = jit_site_new(be->env, kind, o);
    site_regs(be, s);
    s->fast = s->done = cache_off(be);
    return s;
}

/* The branch br, taken, is for site s and `stub`. */
static void out_add(BE *be, u8 *br, const JSite *s, const u8 *stub) {
    be->env->out[be->nout++] =
        (JOut){ .br = br, .stub = stub, .site = (u32)(s - be->env->sites) };
}
static void out_site(BE *be, u8 *br, const JSite *s) {
    out_add(be, br, s, be->env->site_rx);
}
/* The miss stub for an access here: whether the V cache is in use says how
 * much it has to save. */
static const u8 *miss_stub(const BE *be, int store) {
    int vec = 0;
    for (int h = VXPOOL_LO; h <= VXPOOL_HI; h++) vec |= be->vh2v[h] != 32;
    return be->env->miss_rx[store][vec];
}

/* Behind the last op: what the branches out of the way go to. A miss stub
 * comes back, and the access goes on; the site stub goes where the runtime
 * says. */
static void emit_outs(BE *be) {
    Emit *e = be->e;
    const JitEnv *env = be->env;
    for (u32 i = 0; i < be->nout && !e->overflow; i++) {
        const JOut *o = &env->out[i];
        fwd_here(e, o->br);
        emit_imm32(e, 2, o->site);
        if (o->stub == env->site_rx) {
            b_to(e, o->stub);
        } else {
            bl_to(e, o->stub);
            b_to(e, env->cache_rx + env->sites[o->site].fast);
        }
    }
}

/* ---- flags ---- */

static void materialize_flags(BE *be) {          /* MRS preserves NZCV */
    if (be->fl == FL_MEM) return;
    ei(be->e, 0xD53B4200u | 16);                  /* mrs x16, nzcv */
    ei(be->e, enc_str(2, 16, 28, (unsigned)OFF_NZCV));
    be->fl = FL_MEM;
}
static void flags_to_host(BE *be) {               /* consumer needs NZCV */
    if (be->fl == FL_HOST) return;
    ei(be->e, enc_ldr(2, 16, 28, (unsigned)OFF_NZCV));
    ei(be->e, 0xD51B4200u | 16);                  /* msr nzcv, x16 */
    /* architectural copy still matches: stays FL_MEM upgraded to both */
}

/* What happens to the guest flags next? FLAGS_CONSUMED: a cc-consumer or
 * an exit reads them — keep them live in host NZCV. FLAGS_DEAD: an S-op
 * redefines them first through NZCV-transparent ops — skip the mrs/str.
 * FLAGS_UNKNOWN: materialize now. Every non-S ALU emission here is
 * NZCV-transparent (host adds/logicals/shifts/muls don't touch flags), so
 * the window only ends at ops that write NZCV or materialize on their own
 * (mem probes, atomics, helpers, the cmn/fcmp-using VOPs). */
enum { FLAGS_UNKNOWN, FLAGS_CONSUMED, FLAGS_DEAD };
static int flags_next_use(const IRBlock *ir, int i) {
    for (int k = i + 1; k < ir->n; k++) {
        const IROp *o = &ir->ops[k];
        switch (o->op) {
            case IRO_BCOND: case IRO_JMP: case IRO_JMPIND:
            case IRO_CSEL: case IRO_CSINC: case IRO_CSINV: case IRO_CSNEG:
            case IRO_CCMPR: case IRO_CCMNR: case IRO_CCMPI: case IRO_CCMNI:
            case IRO_ADC: case IRO_ADCS: case IRO_SBC: case IRO_SBCS:
                return FLAGS_CONSUMED;
            case IRO_ADDS: case IRO_SUBS: case IRO_ADDIS: case IRO_SUBIS:
            case IRO_ANDS: case IRO_BICS: case IRO_ANDIS:
                return FLAGS_DEAD;               /* redefined unread */
            case IRO_NOP: case IRO_MOVI: case IRO_MOV: case IRO_MOVK:
            case IRO_CPULD: case IRO_CPUST:
            case IRO_ADD: case IRO_SUB: case IRO_ADDI: case IRO_SUBI:
            case IRO_AND: case IRO_BIC: case IRO_ORR: case IRO_ORN:
            case IRO_EOR: case IRO_EON:
            case IRO_ANDI: case IRO_ORRI: case IRO_EORI:
            case IRO_LSLI: case IRO_LSRI: case IRO_ASRI: case IRO_RORI:
            case IRO_LSLV: case IRO_LSRV: case IRO_ASRV: case IRO_RORV:
            case IRO_EXTR: case IRO_MADD: case IRO_MSUB:
            case IRO_SMADDL: case IRO_SMSUBL: case IRO_UMADDL:
            case IRO_UMSUBL: case IRO_SMULH: case IRO_UMULH:
            case IRO_UDIV: case IRO_SDIV:
            case IRO_CLZ: case IRO_REV64: case IRO_REV32: case IRO_RBIT:
            case IRO_SXT:
                continue;                        /* NZCV-transparent */
            case IRO_VOP:
                if (o->aux & VF_READF) return FLAGS_CONSUMED;
                if (o->aux & VF_SETF) return FLAGS_DEAD;    /* FCMP */
                return FLAGS_UNKNOWN;
            default:
                return FLAGS_UNKNOWN;
        }
    }
    return FLAGS_CONSUMED;
}
static void set_flags_state(BE *be, const IRBlock *ir, int i) {
    be->fl = FL_HOST;
    if (flags_next_use(ir, i) == FLAGS_UNKNOWN) materialize_flags(be);
}

/* ---- exits ---- */

static void icount_add(BE *be, u32 n) {
    if (!n) return;
    Emit *e = be->e;
    ei(e, enc_ldr(3, 16, 28, (unsigned)OFF_ICOUNT));
    ei(e, 0x91000000u | ((n & 0xfff) << 10) | (16 << 5) | 16);   /* add imm */
    if (n > 0xfff)
        ei(e, 0x91400000u | (((n >> 12) & 0xfff) << 10) | (16 << 5) | 16);
    ei(e, enc_str(3, 16, 28, (unsigned)OFF_ICOUNT));
}

/* [icount][patch site: w0 = exit id][b epilogue]. Chained, the first of these
 * is a branch to the successor; until then the dispatcher takes the
 * successor's pc from b->exit_pc, by the id. */
static void exit_stub(BE *be, int slot, u64 target_pc, u32 icnt) {
    Emit *e = be->e;
    JBlock *b = be->b;
    icount_add(be, icnt);
    b->exit_pc[slot] = target_pc;
    b->exit_off[slot] = (u32)(e->rx - b->code);
    u8 *first = e->rw;
    emit_imm32(e, 0, ((u32)(b - be->env->arena) << 1) | (u32)slot);
    if (!e->overflow) memcpy(&b->stub_word0[slot], first, 4);
    b_to(e, be->env->epilogue_rx);
}

void be_patch_chain(JitEnv *env, JBlock *b, int slot, const u8 *target_rx) {
    u8 *site_rw = env->cache_rw + (b->code - env->cache_rx) + b->exit_off[slot];
    const u8 *site_rx = b->code + b->exit_off[slot];
    u32 insn = enc_b(target_rx - site_rx);
    memcpy(site_rw, &insn, 4);
    b->patched[slot] = 1;
}
void be_unpatch_chain(JitEnv *env, JBlock *b, int slot) {
    u8 *site_rw = env->cache_rw + (b->code - env->cache_rx) + b->exit_off[slot];
    memcpy(site_rw, &b->stub_word0[slot], 4);     /* saved original word */
    b->patched[slot] = 0;
}

/* ---- thunks and stubs ---- */

int be_available(void) { return 1; }

static u32 enc_sub_sp(unsigned n) { return 0xD10003FFu | (n << 10); }
static u32 enc_add_sp(unsigned n) { return 0x910003FFu | (n << 10); }
static void call_env(Emit *e, size_t off) {
    ei(e, enc_ldr(3, 16, 27, (unsigned)off));
    ei(e, enc_blr(16));
}
/* The pools at [sp + off]; load: from there. */
static void pool_regs(Emit *e, int load) {
    int i = 0;
    for (; i + 1 < JIT_GPOOL; i += 2)
        ei(e, enc_ldstp64(load, 0, pool[i], pool[i + 1], 31,
                          (int)offsetof(JRegs, g) + 8 * i));
    ei(e, (load ? enc_ldr : enc_str)(3, pool[i], 31, (unsigned)offsetof(JRegs, g) + 8 * (unsigned)i));
}
static void vpool_regs(Emit *e, int load, unsigned off) {
    for (unsigned i = 0; i < JIT_VPOOL; i += 2)
        ei(e, enc_ldstpq(load, VXPOOL_LO + i, VXPOOL_LO + i + 1, 31, off + 16 * i));
}

void be_emit_thunks(Emit *e, JitEnv *env) {
    /* The allocator pool includes callee-saved x19-x26; the thunk must save
     * every register generated code can touch (x86 pushes its whole pool
     * the same way). */
    env->enter = (u32 (*)(JitEnv *, const u8 *))(uintptr_t)e->rx;
    ei(e, enc_ldstp64(0, 1, 29, 30, 31, -96));    /* stp x29,x30,[sp,#-96]! */
    ei(e, enc_ldstp64(0, 0, 19, 20, 31, 16));
    ei(e, enc_ldstp64(0, 0, 21, 22, 31, 32));
    ei(e, enc_ldstp64(0, 0, 23, 24, 31, 48));
    ei(e, enc_ldstp64(0, 0, 25, 26, 31, 64));
    ei(e, enc_ldstp64(0, 0, 27, 28, 31, 80));
    ei(e, enc_mov(1, 27, 0));                     /* mov x27, x0            */
    ei(e, enc_ldr(3, 28, 0, (unsigned)offsetof(JitEnv, c)));
    ei(e, enc_ldr(3, 29, 0, (unsigned)offsetof(JitEnv, dtlb)));
    ei(e, enc_br(1));                             /* br x1                  */

    env->jc_miss_rx = e->rx;                      /* x1 = the target        */
    ei(e, enc_str(3, 1, 28, (unsigned)OFF_PC));
    const u8 *none = e->rx;                       /* falls into the epilogue */
    ei(e, enc_movn(0, 0, 0, 0));                  /* w0 = JIT_EXIT_NONE     */
    env->epilogue_rx = e->rx;
    ei(e, enc_ldstp64(1, 0, 19, 20, 31, 16));
    ei(e, enc_ldstp64(1, 0, 21, 22, 31, 32));
    ei(e, enc_ldstp64(1, 0, 23, 24, 31, 48));
    ei(e, enc_ldstp64(1, 0, 25, 26, 31, 64));
    ei(e, enc_ldstp64(1, 0, 27, 28, 31, 80));
    ei(e, enc_ldstp64(1, 2, 29, 30, 31, 96));     /* ldp x29,x30,[sp],#96   */
    ei(e, 0xD65F03C0u);                           /* ret (w0 = exit id)     */

    /* w1 = the site of an IRO_CALL1: nothing is in the caches there */
    env->call1_rx = e->rx;
    ei(e, enc_ldstp64(0, 1, 30, 31, 31, -16));    /* stp x30,xzr,[sp,#-16]! */
    ei(e, enc_mov(1, 0, 27));
    call_env(e, offsetof(JitEnv, helper_call1));
    ei(e, enc_ldstp64(1, 2, 30, 1, 31, 16));      /* ldp x30,x1,[sp],#16    */
    cbnz_to(e, 0, 0, none);
    ei(e, 0xD65F03C0u);
    env->last1_rx = e->rx;
    ei(e, enc_mov(1, 0, 27));
    call_env(e, offsetof(JitEnv, helper_call1));
    b_to(e, none);

    /* w2 = the site; the bus-fault handler resumes ahead of that */
    _Static_assert(sizeof(JRegs) % 16 == 0, "sp stays aligned below it");
    env->bus_rx = e->rx;
    ei(e, enc_ldr(2, 2, 27, (unsigned)offsetof(JitEnv, bus_site)));
    env->site_rx = e->rx;
    ei(e, enc_sub_sp(sizeof(JRegs)));
    pool_regs(e, 0);
    vpool_regs(e, 0, (unsigned)offsetof(JRegs, v));
    ei(e, enc_mov(1, 0, 27));
    ei(e, enc_mov(0, 1, 2));
    ei(e, 0x910003E2u);                           /* mov x2, sp             */
    call_env(e, offsetof(JitEnv, helper_site));
    pool_regs(e, 1);
    vpool_regs(e, 1, (unsigned)offsetof(JRegs, v));
    ei(e, enc_add_sp(sizeof(JRegs)));
    cbz_to(e, 1, 0, none);
    ei(e, enc_br(0));

    /* x16 = the tag, x17 = the entry (emit_probe), w2 = the site; x3 is to be
     * its DTLB_ADD. Saved: what a C call may change and the block still
     * needs. */
    static const u8 lost[] = { 30, 1, 2, 9, 10, 11, 12, 13, 14, 15 };
    for (int vec = 0; vec < 2; vec++)
        for (int store = 0; store < 2; store++) {
            const unsigned vsize = vec ? 16 * JIT_VPOOL : 0;
            env->miss_rx[store][vec] = e->rx;
            ei(e, enc_sub_sp(sizeof lost * 8 + vsize));
            if (vec) vpool_regs(e, 0, 0);
            for (unsigned i = 0; i < sizeof lost; i += 2)
                ei(e, enc_ldstp64(0, 0, lost[i], lost[i + 1], 31, (int)(vsize + 8 * i)));
            ei(e, enc_mov(1, 0, 28));
            ei(e, enc_mov(1, 1, 16));
            ei(e, 0xCB1D0222u);                   /* sub x2, x17, x29       */
            ei(e, enc_movz(0, 3, (unsigned)store, 0));
            call_env(e, offsetof(JitEnv, helper_refill));
            if (vec) vpool_regs(e, 1, 0);
            for (unsigned i = 0; i < sizeof lost; i += 2)
                ei(e, enc_ldstp64(1, 0, lost[i], lost[i + 1], 31, (int)(vsize + 8 * i)));
            ei(e, enc_add_sp(sizeof lost * 8 + vsize));
            cbz_to(e, 1, 0, env->site_rx);
            ei(e, 0xD1000403u);                   /* sub x3, x0, #1         */
            ei(e, 0xD65F03C0u);
        }
}

/* ---- block body ---- */

/* add/sub/logical shifted-register family, sf per w:
 *   op base | Rm<<16 | Rn<<5 | Rd */
static void alu3(BE *be, int w, u32 base, int d, int a, int b_) {
    unsigned ha = ra_src(be, a);
    unsigned hb = ra_src(be, b_);
    unsigned hd = ra_dst(be, d);
    ei(be->e, ((u32)w << 31) | base | (hb << 16) | (ha << 5) | hd);
}

#define OFF_V(n) ((s32)(offsetof(CPU, v) + 16 * (n)))

/* size-log load/store, base reg, offset 0 (host access). szl 0..3 = 1..8B. */
static u32 enc_ldst0(unsigned szl, int load, unsigned rt, unsigned rn) {
    return ((u32)szl << 30) | (load ? 0x39400000u : 0x39000000u) |
           (rn << 5) | rt;
}
static u32 enc_bic(unsigned rd, unsigned rn, unsigned rm) {   /* Xn & ~Xm */
    return 0x8A200000u | (rm << 16) | (rn << 5) | rd;
}
/* AND Xd, Xn, #imm (64-bit logical immediate, caller supplies immr/imms:
 * mask = ROR(ones(imms+1), immr) with N=1). */
static u32 enc_andi64(unsigned rd, unsigned rn, unsigned immr, unsigned imms) {
    return 0x92400000u | (immr << 16) | (imms << 10) | (rn << 5) | rd;
}
static u32 enc_addr(unsigned rd, unsigned rn, unsigned rm) {  /* add Xd,Xn,Xm */
    return 0x8B000000u | (rm << 16) | (rn << 5) | rd;
}
static u32 enc_cmp(unsigned rn, unsigned rm) { return 0xEB000000u | (rm << 16) | (rn << 5) | 31; }
/* add/sub Xd,Xn,#imm12 (optionally <<12). Returns 0 if not encodable. */
static int enc_addsub_imm(Emit *e, int sub, unsigned rd, unsigned rn, u64 imm) {
    u32 base = sub ? 0xD1000000u : 0x91000000u;
    if ((imm & ~0xfffULL) == 0) { ei(e, base | ((u32)imm << 10) | (rn << 5) | rd); return 1; }
    if ((imm & ~0xfff000ULL) == 0) { ei(e, base | (1u << 22) | ((u32)(imm >> 12) << 10) | (rn << 5) | rd); return 1; }
    return 0;
}

/* ---- memory accesses ---- */

static int fuse_enabled(void) {
    static int v = -1;
    return PROBE_ONCE(v, arm64_getenv("JIT_NOFUSE") == NULL);
}

/* SP-alignment check (SCTLR_EL1.SA/SA0) for an access whose base register is
 * SP, ahead of the access; ha holds it. A test and a branch not taken: with
 * any of the low four bits set, whether the check is on is the runtime's to
 * see (jit_sp_check), which faults or has the access go on. None where the
 * front end found this SP checked already (spok). */
static void emit_spchk(BE *be, const IROp *o, int ha) {
    if (!be->spchk || o->a != VREG_SP || o->spok) return;
    materialize_flags(be);                        /* the tst sets NZCV */
    ei(be->e, 0xF2400C1Fu | ((unsigned)ha << 5)); /* tst x[ha], #15 */
    u8 *br = bcond_fwd(be->e, 1);
    out_site(be, br, site_here(be, JS_SPCHK, o));
}

/* The inline D-TLB probe (mem.h) for `span` bytes at base. The entry it asks
 * is the first byte's, the tag it asks for the last byte's: across a page
 * boundary that is the next page's, which is in another entry. Returns the
 * branch for another tag, the miss stub's, taken with the tag in x16 and the
 * entry in x17. Otherwise, as when the stub returns, x3 is the entry's
 * DTLB_ADD: [x3 + base] is the first byte. */
static u8 *emit_probe(BE *be, unsigned base, u32 span, int store) {
    Emit *e = be->e;
    const unsigned idxbits = dtlb_idxbits(be);
    unsigned last = base;
    if (span > 1) { enc_addsub_imm(e, 0, 16, base, span - 1); last = 16; }
    if (be->sys) {
        ei(e, enc_ldr(3, 2, 27, (unsigned)offsetof(JitEnv, dtlb_ctxgen)));
        if (last != 16) ei(e, enc_mov(1, 16, last));
        ei(e, 0xB3402C00u | (2u << 5) | 16);      /* bfxil x16, x2, #0, #12 */
    } else {
        ei(e, 0xB2402C00u | (last << 5) | 16);    /* orr x16, last, #0xfff */
    }
    ei(e, 0xD3400000u | (12u << 16) | ((12 + idxbits - 1) << 10) |
          (base << 5) | 17);                      /* ubfx x17, base, #12 */
    ei(e, 0x8B000000u | (17u << 16) | (5u << 10) | (29u << 5) | 17);
    _Static_assert(sizeof(DTlbEnt) == 32 && DTLB_ADD == DTLB_R + 1 &&
                   DTLB_W == DTLB_ADD + 1, "a pair of words is what is probed");
    if (store) ei(e, enc_ldstp64(1, 0, 3, 2, 17, 8 * DTLB_ADD));
    else       ei(e, enc_ldstp64(1, 0, 2, 3, 17, 8 * DTLB_R));
    ei(e, enc_cmp(2, 16));
    return bcond_fwd(e, 1);
}

/* An access's instruction: 1 << szl bytes of a general register, or of a
 * vector register (v), its load clearing the rest. size:V:opc in place, for
 * any of the addressing forms below. */
static u32 mem_insn(const IROp *o) {
    const unsigned szl = o->cc;
    const u32 v = o->op == IRO_LDV || o->op == IRO_STV;
    u32 opc = o->op == IRO_LD || o->op == IRO_LDV;
    if (v && szl == 4) return (1u << 26) | ((opc | 2) << 22);
    if (o->op == IRO_LD && MDESC_SIGN(o->aux)) opc = MDESC_IS64(o->aux) ? 2 : 3;
    return ((u32)szl << 30) | (v << 26) | (opc << 22);
}
/* o's access at [base, idx] */
static void mem_idx(Emit *e, const IROp *o, unsigned rt, unsigned base, unsigned idx) {
    ei(e, mem_insn(o) | 0x38206800u | (idx << 16) | (base << 5) | rt);
}
/* o's access at [x17, #d], 0 <= d <= 4096 */
static void mem_imm(Emit *e, const IROp *o, unsigned rt, u32 d) {
    const unsigned szl = o->cc;
    if (!(d & ((1u << szl) - 1)) && d >> szl < 4096) {
        ei(e, mem_insn(o) | 0x39000000u | ((d >> szl) << 10) | (17u << 5) | rt);
    } else if (d < 256) {
        ei(e, mem_insn(o) | 0x38000000u | (d << 12) | (17u << 5) | rt);
    } else {
        enc_addsub_imm(e, 0, 16, 17, d);
        ei(e, mem_insn(o) | 0x39000000u | (16u << 5) | rt);
    }
}
/* The two accesses o[0], o[1] at [x17, #d] as one LDP or STP; 0 if they are
 * none. Two loads of one register are none: LDP's are unpredictable. */
static int mem_pair(Emit *e, const IROp *o, unsigned rt, unsigned rt2, u32 d) {
    const unsigned szl = o->cc, sz = 1u << szl;
    const int load = o->op == IRO_LD || o->op == IRO_LDV;
    const int v = o->op == IRO_LDV || o->op == IRO_STV;
    if (szl < 2 || o[1].cc != szl || o[1].imm != o->imm + sz || (d & (sz - 1)) ||
        d >> szl > 63 || (load && rt == rt2) ||
        (o->op == IRO_LD && (MDESC_SIGN(o->aux) || MDESC_SIGN(o[1].aux))))
        return 0;
    const u32 opc = v ? szl - 2 : szl == 3 ? 2 : 0;
    ei(e, (opc << 30) | 0x29000000u | ((u32)v << 26) | ((u32)load << 22) |
          ((d >> szl) << 15) | (rt2 << 10) | (17u << 5) | rt);
    return 1;
}

static int vra_enabled(void);
static int vra_use(BE *be, unsigned vn);
static int vra_map_clean(BE *be, unsigned vn);
static u32 enc_ldq(unsigned qt, unsigned rn, unsigned off);
static u32 enc_stq(unsigned qt, unsigned rn, unsigned off);

/* The k accesses ops[i..i+k): one, or a run off one base (jit_mem_run_len:
 * LDP and STP, DC ZVA's stores, a prologue's), behind one probe for all the
 * bytes they span. Each goes straight between its register and guest memory;
 * what a load writes has its register from before the probe, so that the site,
 * which reads registers back from where the runtime put them, and the common
 * case end alike.
 *
 * A site re-runs its accesses from the first, each with its own pc. After a
 * host fault at a later load of a run that repeats loads already made, whose
 * registers' values from before are gone; it only shows if the first then
 * faults as well, its page gone too since. */
static void emit_mem(BE *be, const IRBlock *ir, int i, int k) {
    Emit *e = be->e;
    const IROp *o = &ir->ops[i];
    const int store = o->op == IRO_ST || o->op == IRO_STV;
    const int vec = o->op == IRO_LDV || o->op == IRO_STV;
    const int vmem = vec && !vra_enabled();      /* by way of v0 and c->v[] */
    unsigned h[8];

    s64 lo = (s64)o->imm, hi = lo;
    for (int t = 0; t < k; t++) {
        const s64 first = (s64)o[t].imm, end = first + (s64)(1u << o[t].cc);
        if (first < lo) lo = first;
        if (end > hi) hi = end;
    }

    materialize_flags(be);                        /* the probe needs NZCV */
    unsigned base = (unsigned)ra_use(be, o->a);
    emit_spchk(be, o, (int)base);
    for (int t = 0; t < k; t++) {
        const unsigned vt = MDESC_RT(o[t].aux);
        if (vec) h[t] = vmem ? 0 : (unsigned)(store ? vra_use(be, vt)
                                                    : vra_map_clean(be, vt));
        else if (store) h[t] = ra_src(be, o[t].b);
        else h[t] = o[t].dst == VREG_ZERO ? XZR : (unsigned)ra_map_clean(be, o[t].dst);
    }
    JSite *s = jit_site_mem(be->env, o, k);
    site_regs(be, s);

    if (lo) {                                     /* x1 = the first byte's VA */
        if (!enc_addsub_imm(e, lo < 0, 1, base, lo < 0 ? 0 - (u64)lo : (u64)lo)) {
            emit_imm64(e, 16, (u64)lo);
            ei(e, enc_addr(1, base, 16));
        }
        base = 1;
    }
    if (UNLIKELY(be->env->slowmem)) {
        out_site(be, b_fwd(e), s);
        s->fast = s->done = cache_off(be);
    } else {
        u8 *br = emit_probe(be, base, (u32)(hi - lo), store);
        out_add(be, br, s, miss_stub(be, store));
        s->fast = cache_off(be);
        if (k == 1 && !vmem) {
            mem_idx(e, o, h[0], 3, base);
        } else {
            ei(e, enc_addr(17, 3, base));
            for (int t = 0; t < k; t++) {
                const u32 d = (u32)((s64)o[t].imm - lo);
                const unsigned vt = MDESC_RT(o[t].aux);
                if (vmem && store) ei(e, enc_ldq(0, 28, (unsigned)OFF_V(vt)));
                if (!vmem && t + 1 < k && mem_pair(e, &o[t], h[t], h[t + 1], d)) t++;
                else mem_imm(e, &o[t], h[t], d);
                if (vmem && !store) ei(e, enc_stq(0, 28, (unsigned)OFF_V(vt)));
            }
        }
        s->done = cache_off(be);
    }
    for (int t = 0; t < k && !store; t++) {
        if (!vec) be->dirty[o[t].dst] = o[t].dst != VREG_ZERO;
        else if (!vmem) be->vdirty[MDESC_RT(o[t].aux)] = 1;
    }
}

/* ---- inline vector / scalar FP (IRO_VOP; exec_fpsimd.c is the reference).
 * Same-ISA host: whitelisted classes re-emit the guest word itself with its
 * register fields renumbered onto the host registers that hold the guest's,
 * so semantics are the guest's by construction. A result that has to be looked
 * at before it is the guest's (the NaN gates) is computed in v2. ---- */

/* FEAT_FP16 (native half-precision arith/convert) probe. Gates the FP16
 * classes: without it, half encodings stay interpreter helpers. Both HWCAP
 * bits (scalar FPHP + SIMD ASIMDHP) come together on real FEAT_FP16 cores.
 * <prefix>JIT_NOFP16 forces it off, exercising the helper fallback. */
static int cpu_has_fp16(void) {
    static int v = -1;
    return PROBE_ONCE(v,
        ((getauxval(AT_HWCAP) & (HWCAP_FPHP | HWCAP_ASIMDHP)) ==
             (HWCAP_FPHP | HWCAP_ASIMDHP)) &&
        arm64_getenv("JIT_NOFP16") == NULL);
}

int be_vop_ok(unsigned vclass, u32 insn) {
    switch (vclass) {
        case VC_BITW: case VC_ADDSUB: case VC_CM3: case VC_SHIFTI:
        case VC_MINMAX: case VC_MUL3: case VC_PAIRI: case VC_2MISC:
        case VC_ACROSS: case VC_VF3S: case VC_VFCM:
        case VC_MOVI: case VC_COPY: case VC_F1: case VC_F3:
        case VC_FMOVG:
        case VC_CVTIF: case VC_CVTFI: case VC_FCVT:
        case VC_S3S: case VC_SSHIFTI:
            return 1;
        case VC_FCVTH:                           /* half<->s/d converts: base ISA */
            return 1;
        case VC_FCMP: case VC_FCCMP: case VC_FCSEL: case VC_FMOVI:
            /* half forms use FEAT_FP16 instructions (native replay); s/d base. */
            return (((insn >> 22) & 3) == 3) ? cpu_has_fp16() : 1;
        case VC_H1: case VC_H3:                  /* scalar half 1/3-source arith */
            return cpu_has_fp16();
        case VC_H2: {                            /* half 2-src; MAX/MIN decline */
            unsigned opc = (insn >> 12) & 0xf;
            if (opc >= 4 && opc <= 7) return 0;
            return cpu_has_fp16();
        }
        case VC_VH3: case VC_VHCM: case VC_VH2M: /* vector half: FEAT_FP16 */
        case VC_VHMULX: case VC_VHEST:           /* FMULX / FRECPE / FRSQRTE */
        case VC_VH3X:                            /* FMLA/FMLS, steps, FADDP */
            return cpu_has_fp16();
        case VC_VMISCF: case VC_FX3: case VC_FS3:
        case VC_FPAIRS: case VC_FSELEM:
            return 1;                            /* S/D native replay */
        case VC_FRINTS:                          /* half form needs FEAT_FP16 */
            return (((insn >> 22) & 3) == 3) ? cpu_has_fp16() : 1;
        case VC_FELEM:                           /* .4h/.8h needs FEAT_FP16 */
            return (((insn >> 22) & 3) == 0) ? cpu_has_fp16() : 1;
        case VC_FSMISC:                          /* half page needs FEAT_FP16 */
            return (((insn >> 17) & 0x1f) == 0x1c) ? cpu_has_fp16() : 1;
        case VC_F2: {
            /* FMAX/FMIN/FMAXNM/FMINNM (opc 4-7): keep the interpreter helper,
             * whose fop_d/fop_s carry ARM's NaN propagation and +0/-0 ordering
             * that a bare fmax/fmin instruction does not. */
            unsigned opc = (insn >> 12) & 0xf;
            return opc <= 3 || opc == 8;
        }
        default:
            return 0;
    }
}

static u32 enc_ldq(unsigned qt, unsigned rn, unsigned off) {   /* LDR Qt */
    return 0x3DC00000u | ((off / 16) << 10) | (rn << 5) | qt;
}
static u32 enc_stq(unsigned qt, unsigned rn, unsigned off) {   /* STR Qt */
    return 0x3D800000u | ((off / 16) << 10) | (rn << 5) | qt;
}

/* ---- guest V-register cache ----
 * Block-local LRU cache of guest V registers in host v18-v29. Recipes read
 * their operands where they are cached (vop_in), and write a result in its
 * register's place (vop_out) or, once it has been looked at, move it there
 * (vop_dst); under <prefix>JIT_NOVRA all of it goes through c->v[] and
 * v0-v3. The GPR-composed recipes (MOVI/FMOVI/FMOVG) spill the named
 * registers and work in memory. */
static int vra_enabled(void) {
    static int v = -1;
    return PROBE_ONCE(v, arm64_getenv("JIT_NOVRA") == NULL);
}
static u32 enc_vmov16(unsigned vd, unsigned vn) {   /* mov vd.16b, vn.16b */
    return 0x4EA01C00u | (vn << 16) | (vn << 5) | vd;
}
static int vra_alloc(BE *be) {
    int best = -1;
    u32 oldest = ~0u;
    for (int h = VXPOOL_LO; h <= VXPOOL_HI; h++) {
        if (be->vh2v[h] == 32) return h;
        if (be->vlru[h] < oldest) { oldest = be->vlru[h]; best = h; }
    }
    unsigned v = be->vh2v[best];
    if (be->vdirty[v]) ei(be->e, enc_stq((unsigned)best, 28,
                                         (unsigned)OFF_V(v)));
    be->vv2h[v] = -1;
    be->vdirty[v] = 0;
    be->vh2v[best] = 32;
    return best;
}
static int vra_use(BE *be, unsigned vn) {
    int h = be->vv2h[vn];
    if (h < 0) {
        h = vra_alloc(be);
        ei(be->e, enc_ldq((unsigned)h, 28, (unsigned)OFF_V(vn)));
        be->vv2h[vn] = (s8)h;
        be->vh2v[h] = (u8)vn;
        be->vdirty[vn] = 0;
    }
    be->vlru[h] = ++be->stamp;
    return h;
}
static int vra_map_clean(BE *be, unsigned vn) {  /* ra_map_clean's counterpart */
    int h = be->vv2h[vn];
    if (h < 0) {
        h = vra_alloc(be);
        be->vv2h[vn] = (s8)h;
        be->vh2v[h] = (u8)vn;
        be->vdirty[vn] = 0;
    }
    be->vlru[h] = ++be->stamp;
    return h;
}
static void vra_flush(BE *be, unsigned vn) {     /* memory current, keep */
    if (be->vv2h[vn] >= 0 && be->vdirty[vn]) {
        ei(be->e, enc_stq((unsigned)be->vv2h[vn], 28, (unsigned)OFF_V(vn)));
        be->vdirty[vn] = 0;
    }
}
static void vra_spill(BE *be, unsigned vn) {     /* memory current, unmap */
    int h = be->vv2h[vn];
    if (h < 0) return;
    if (be->vdirty[vn]) ei(be->e, enc_stq((unsigned)h, 28,
                                          (unsigned)OFF_V(vn)));
    be->vv2h[vn] = -1;
    be->vdirty[vn] = 0;
    be->vh2v[h] = 32;
}
static void vra_sync_all(BE *be) {
    for (unsigned v = 0; v < 32; v++) vra_flush(be, v);
}
static void vra_inval_all(BE *be) {
    for (unsigned v = 0; v < 32; v++)
        if (be->vv2h[v] >= 0) {
            be->vh2v[(int)be->vv2h[v]] = 32;
            be->vv2h[v] = -1;
            be->vdirty[v] = 0;
        }
}
/* An operand, to be read: the host register guest Vn is in; without the cache
 * `scratch`, loaded. */
static unsigned vop_in(BE *be, unsigned scratch, unsigned vn) {
    if (vra_enabled()) return (unsigned)vra_use(be, vn);
    ei(be->e, enc_ldq(scratch, 28, (unsigned)OFF_V(vn)));
    return scratch;
}
/* The same as a copy in `scratch`, for the recipe to write. */
static void vop_src(BE *be, unsigned scratch, unsigned vn) {
    const unsigned h = vop_in(be, scratch, vn);
    if (h != scratch) ei(be->e, enc_vmov16(scratch, h));
}
/* Where a recipe with its operands in hand writes guest Vd, all of it, for
 * vop_out_done to end; keep: it changes a part of what is there. */
static unsigned vop_out(BE *be, unsigned vd, int keep) {
    if (!vra_enabled()) return keep ? vop_in(be, 2, vd) : 2;
    const int h = keep ? vra_use(be, vd) : vra_map_clean(be, vd);
    be->vdirty[vd] = 1;
    return (unsigned)h;
}
static void vop_out_done(BE *be, unsigned vd) {
    if (!vra_enabled()) ei(be->e, enc_stq(2, 28, (unsigned)OFF_V(vd)));
}
/* The same for a result computed in v2. */
static void vop_dst(BE *be, unsigned vd) {
    const unsigned h = vop_out(be, vd, 0);
    if (h != 2) ei(be->e, enc_vmov16(h, 2));
    vop_out_done(be, vd);
}

/* The end of a recipe that is not right for every operand: where `slow` was
 * taken, before anything of the result in v2 was committed -- a NaN, whose
 * bits depend on what the interpreter's own compiler made of the operation --
 * the instruction is run there (jit_exec1, which counts it; the recipe counts
 * itself, ir.h, vop_self_counted), and the block goes on behind the commit.
 * slow2 is an optional second branch, taken before the operation (rmode_gate).
 * vd has its register from before either (vop_map), so that the caches are the
 * same whichever way was taken. */
static void vop_map(BE *be, unsigned vd) {
    if (vra_enabled()) vra_map_clean(be, vd);
}
static void vop_gate(BE *be, const IROp *o, unsigned vd, u8 *slow, u8 *slow2) {
    icount_add(be, 1);
    JSite *s = site_here(be, JS_INSN, o);
    out_site(be, slow, s);
    if (slow2) out_site(be, slow2, s);
    vop_dst(be, vd);
    s->fast = s->done = cache_off(be);
}

#define OFF_FPCR ((s32)offsetof(CPU, fpcr))

/* FRINTX/FRINTI gate: the interpreter honors guest FPCR.RMode in software
 * while native replay runs in the host's (never-changed) round-to-nearest.
 * A nonzero RMode is the interpreter's: the branch taken there, for vop_gate.
 * Clobbers w16/w17, leaves NZCV alone. */
static u8 *rmode_gate(BE *be) {
    Emit *e = be->e;
    ei(e, enc_ldr(2, 16, 28, (unsigned)OFF_FPCR));
    /* ubfx w17, w16, #22, #2 */
    ei(e, 0x53000000u | (22u << 16) | (23u << 10) | (16u << 5) | 17);
    return cbnz_fwd(e, 0, 17);
}

/* Shared tail of the NaN-result-gated vector replays: after the result
 * lands in v2, v16 = per-lane (v2 == v2) — a zero lane is a NaN and
 * re-runs the insn in the interpreter. `cmeq` is the arrangement-correct
 * FCMEQ v16, v2, v2 word; Q=0 forms only check the low half. */
static void vop_nan_tail(BE *be, const IROp *o, unsigned rd, int Q,
                         u32 cmeq, u8 *slow2) {
    Emit *e = be->e;
    vop_map(be, rd);
    ei(e, cmeq);
    ei(e, 0x9E660000u | (16u << 5) | 16);            /* fmov x16, d16 */
    if (Q) { ei(e, 0x9EAE0000u | (16u << 5) | 17);   /* fmov x17, v16.d[1] */
             ei(e, 0x8A110210u); }                   /* and x16, x16, x17 */
    ei(e, 0xB100041Fu | (16u << 5));                 /* cmn x16, #1 */
    vop_gate(be, o, rd, bcond_fwd(e, 1), slow2);     /* b.ne: NaN lane */
}
/* FCMEQ v16, v2, v2 words for the tail: S/D by sz, and the half form. */
#define CMEQ_SD(Q, sz) (0x0E20E400u | ((u32)(Q) << 30) | ((u32)(sz) << 22) | \
                        (2u << 16) | (2u << 5) | 16)
#define CMEQ_H(Q)      (0x0E402400u | ((u32)(Q) << 30) | (2u << 16) | \
                        (2u << 5) | 16)

/* Scalar flavor of the same tail: fcmp v2, v2 -> V set means NaN. */
static void vop_nan_tail_sc(BE *be, const IROp *o, unsigned rd, u32 ftype,
                            u8 *slow2) {
    Emit *e = be->e;
    vop_map(be, rd);
    ei(e, 0x1E202008u | (ftype << 22) | (2u << 16) | (2u << 5));
    vop_gate(be, o, rd, bcond_fwd(e, 6), slow2);     /* b.vs: NaN result */
}

/* The guest word, its registers those given: Rd, Rn, and Rm where it has one. */
static u32 vop_regs2(u32 insn, unsigned d, unsigned n) {
    return (insn & ~((0x1Fu << 5) | 0x1Fu)) | (n << 5) | d;
}
static u32 vop_regs3(u32 insn, unsigned d, unsigned n, unsigned m) {
    return (vop_regs2(insn, d, n) & ~(0x1Fu << 16)) | (m << 16);
}

/* A one-source instruction whose result needs no check. */
static void vop_replay2(BE *be, u32 insn) {
    const unsigned rd = insn & 31, n = vop_in(be, 0, (insn >> 5) & 31);
    ei(be->e, vop_regs2(insn, vop_out(be, rd, 0), n));
    vop_out_done(be, rd);
}

static void emit_vop(BE *be, const IROp *o) {
    Emit *e = be->e;
    u32 insn = (u32)o->imm;
    unsigned rd = insn & 31, rn = (insn >> 5) & 31, rm = (insn >> 16) & 31;
    unsigned vclass = VC(o->aux);

    /* the GPR-composed recipes below read/write c->v[] directly */
    if (vclass == VC_MOVI) vra_spill(be, VMOVI_RD(o->aux));
    else if (vclass == VC_FMOVI) vra_spill(be, (o->aux >> 8) & 31);
    else if (vclass == VC_FMOVG) { vra_spill(be, rn); vra_spill(be, rd); }

    switch (vclass) {
        case VC_MOVI: {                          /* pre-expanded pattern */
            unsigned vd = VMOVI_RD(o->aux), q = VMOVI_Q(o->aux);
            unsigned kind = VMOVI_KIND(o->aux);
            emit_imm64(e, 16, o->imm);
            if (kind == 0) {                     /* plain write */
                ei(e, enc_str(3, 16, 28, (unsigned)OFF_V(vd)));
                if (q) ei(e, enc_str(3, 16, 28, (unsigned)OFF_V(vd) + 8));
                else { ei(e, enc_movz(1, 17, 0, 0));
                       ei(e, enc_str(3, 17, 28, (unsigned)OFF_V(vd) + 8)); }
            } else {                             /* ORR (1) / BIC (2) */
                ei(e, enc_ldr(3, 17, 28, (unsigned)OFF_V(vd)));
                ei(e, kind == 2 ? enc_bic(17, 17, 16) : enc_orr(1, 17, 17, 16));
                ei(e, enc_str(3, 17, 28, (unsigned)OFF_V(vd)));
                if (q) {
                    ei(e, enc_ldr(3, 17, 28, (unsigned)OFF_V(vd) + 8));
                    ei(e, kind == 2 ? enc_bic(17, 17, 16)
                                    : enc_orr(1, 17, 17, 16));
                    ei(e, enc_str(3, 17, 28, (unsigned)OFF_V(vd) + 8));
                } else {
                    ei(e, enc_movz(1, 17, 0, 0));
                    ei(e, enc_str(3, 17, 28, (unsigned)OFF_V(vd) + 8));
                }
            }
            break;
        }
        case VC_FMOVI: {                         /* scalar FMOV #imm */
            unsigned vd = (o->aux >> 8) & 31;
            emit_imm64(e, 16, o->imm);
            ei(e, enc_str(3, 16, 28, (unsigned)OFF_V(vd)));
            ei(e, enc_movz(1, 17, 0, 0));
            ei(e, enc_str(3, 17, 28, (unsigned)OFF_V(vd) + 8));
            break;
        }
        case VC_FMOVG: {                         /* gpr <-> fpr bit moves */
            unsigned sf = insn >> 31;
            unsigned opcode = (insn >> 16) & 7;
            int top = (sf == 1 && ((insn >> 22) & 3) == 2 &&
                       ((insn >> 19) & 3) == 1);
            if (opcode == 6) {                   /* to gpr */
                if (o->dst == VREG_ZERO) break;
                if (top)      ei(e, enc_ldr(3, 16, 28, (unsigned)OFF_V(rn) + 8));
                else if (sf)  ei(e, enc_ldr(3, 16, 28, (unsigned)OFF_V(rn)));
                else          ei(e, enc_ldr(2, 16, 28, (unsigned)OFF_V(rn)));
                int hd = ra_def(be, o->dst);
                ei(e, enc_mov(1, (unsigned)hd, 16));
            } else {                             /* from gpr */
                int hsrc = ra_use(be, o->a);
                if (top) {
                    ei(e, enc_str(3, (unsigned)hsrc, 28, (unsigned)OFF_V(rd) + 8));
                } else {
                    if (sf) ei(e, enc_str(3, (unsigned)hsrc, 28, (unsigned)OFF_V(rd)));
                    else {
                        ei(e, enc_mov(0, 16, (unsigned)hsrc));   /* zext32 */
                        ei(e, enc_str(3, 16, 28, (unsigned)OFF_V(rd)));
                    }
                    ei(e, enc_movz(1, 16, 0, 0));
                    ei(e, enc_str(3, 16, 28, (unsigned)OFF_V(rd) + 8));
                }
            }
            break;
        }
        case VC_VF3S: {
            /* Vector FP three-same arithmetic, self-counting: replay into v2
             * (FMLA/FMLS accumulate into a copy of Vd there), then check
             * the result lanes for NaN — same rationale as VC_F2/F3: a NaN
             * result exposes the interpreter's compiler-chosen NaN operand
             * priority, so re-run those in the interpreter. */
            unsigned Q = (insn >> 30) & 1, sz = (insn >> 22) & 1;
            /* FMLA/FMLS (opc3 0x19) replay natively — fused, exactly the
             * interpreter's a64_fma. FADDP (U1 opc3 0x1a) is a plain replay
             * like the rest. */
            int mla = (((insn >> 11) & 0x1f) == 0x19);
            materialize_flags(be);               /* cmn below */
            unsigned n = vop_in(be, 0, rn), m = vop_in(be, 1, rm);
            if (mla) vop_src(be, 2, rd);
            ei(e, vop_regs3(insn, 2, n, m));
            vop_nan_tail(be, o, rd, (int)Q, CMEQ_SD(Q, sz), NULL);
            break;
        }
        case VC_F2: {
            /* Scalar FP 2-source arithmetic, self-counting: replay into v2
             * and NaN-gate the result — the interpreter's both-NaN operand
             * priority is a codegen artifact, so a NaN re-runs the insn
             * there (vop_gate). */
            unsigned ft = (insn >> 22) & 1;      /* 0 = S, 1 = D */
            materialize_flags(be);               /* fcmp below */
            unsigned n = vop_in(be, 0, rn), m = vop_in(be, 1, rm);
            ei(e, vop_regs3(insn, 2, n, m));
            vop_nan_tail_sc(be, o, rd, ft, NULL);
            break;
        }
        case VC_F3: {
            /* Scalar FMADD family: replay the guest word itself — fused,
             * exactly the interpreter's a64_fma (a hardware fmadd on
             * this host) — and NaN-gate the result for the operand-priority
             * NaN selection. */
            unsigned ft = (insn >> 22) & 1;
            materialize_flags(be);
            unsigned n = vop_in(be, 0, rn), m = vop_in(be, 1, rm);
            unsigned a = vop_in(be, 3, (insn >> 10) & 31);
            ei(e, (vop_regs3(insn, 2, n, m) & ~(0x1Fu << 10)) | (a << 10));
            vop_nan_tail_sc(be, o, rd, ft, NULL);
            break;
        }
        case VC_FCVTH: {
            /* FP16 precision converts (scalar FCVT h<->s/d, vector FCVTL/
             * FCVTN); self-counting, NaN-gated. The interpreter's portable
             * narrow routine canonicalizes NaN payloads where native fcvt
             * preserves them, so a NaN operand re-runs in the interpreter:
             * check the single/double side (result for widen, source for
             * narrow), which is what a bare fcmp/fcmeq can see. */
            int scalar = (insn >> 28) & 1;
            u8 *slow;
            materialize_flags(be);                       /* fcmp/cmn clobber NZCV */
            unsigned n = vop_in(be, 0, rn);
            if (scalar) {
                unsigned ftype = (insn >> 22) & 3, opc = (insn >> 15) & 0x3f;
                int widen = (opc == 0x4 || opc == 0x5);
                ei(e, vop_regs2(insn, 2, n));            /* v2 = fcvt result */
                vop_map(be, rd);
                unsigned creg = widen ? 2u : n;
                unsigned cft  = widen ? (opc == 0x5 ? 1u : 0u) : (ftype & 1u);
                ei(e, 0x1E202008u | (cft << 22) | (creg << 5));  /* fcmp reg,#0 */
                slow = bcond_fwd(e, 6);                  /* b.vs: NaN */
            } else {
                unsigned Q = (insn >> 30) & 1, opc = (insn >> 12) & 0x1f;
                int widen = (opc == 0x17);               /* FCVTL(2) */
                if (!widen && Q) vop_src(be, 2, rd);     /* FCVTN2 keeps low 64 */
                ei(e, vop_regs2(insn, 2, n));            /* v2 = fcvtl/fcvtn */
                vop_map(be, rd);
                unsigned creg = widen ? 2u : n;          /* both are .4s (128b) */
                /* fcmeq v16.4s, creg, creg : NaN lanes -> 0, then AND both
                 * 64-bit halves and test against all-ones. */
                ei(e, 0x0E20E400u | (1u << 30) | (creg << 16) | (creg << 5) | 16);
                ei(e, 0x9E660000u | (16u << 5) | 16);    /* fmov x16, d16 */
                ei(e, 0x9EAE0000u | (16u << 5) | 17);    /* fmov x17, v16.d[1] */
                ei(e, 0x8A110210u);                      /* and x16, x16, x17 */
                ei(e, 0xB100041Fu | (16u << 5));         /* cmn x16, #1 */
                slow = bcond_fwd(e, 1);                  /* b.ne: NaN lane */
            }
            vop_gate(be, o, rd, slow, NULL);
            break;
        }
        case VC_H1: {   /* scalar half 1-source (self-counting). FMOV is a bit
                         * copy, and FABS/FNEG are the sign bit -- exact, and
                         * they raise nothing, so gating them would hand a
                         * signaling NaN operand an IOC from the gate's own
                         * compare. FSQRT replays native + NaN gate (interp
                         * canonicalizes). */
            unsigned opc = (insn >> 15) & 0x3f;
            if (opc <= 0x2) {                            /* FMOV/FABS/FNEG */
                icount_add(be, 1);
                vop_replay2(be, insn);
                break;
            }
            materialize_flags(be);
            ei(e, vop_regs2(insn, 2, vop_in(be, 0, rn)));   /* fsqrt h2, Hn */
            vop_nan_tail_sc(be, o, rd, 3, NULL);
            break;
        }
        case VC_H2: {   /* scalar half 2-source arith: replay native + NaN gate
                         * (single ops, so native half == the interpreter's
                         * double). FMAX/FMIN(NM) declined by be_vop_ok. */
            materialize_flags(be);
            unsigned n = vop_in(be, 0, rn), m = vop_in(be, 1, rm);
            ei(e, vop_regs3(insn, 2, n, m));             /* fadd/.../fnmul h2 */
            vop_nan_tail_sc(be, o, rd, 3, NULL);
            break;
        }
        case VC_H3: {   /* half FMADD family. The interpreter computes in double
                         * and narrows once via f64_to_f16 -- a native half FMA
                         * would differ (a tiny addend below double's ULP), so
                         * mirror it: widen exact to double, double FMA, fcvt
                         * h,d (single narrow). NaN-gated. */
            int o1 = (insn >> 21) & 1, o0 = (insn >> 15) & 1;
            materialize_flags(be);
            unsigned n = vop_in(be, 0, rn), m = vop_in(be, 1, rm);
            unsigned a = vop_in(be, 3, (insn >> 10) & 31);
            ei(e, 0x1EE2C000u | (n << 5) | 0);           /* fcvt d0, Hn */
            ei(e, 0x1EE2C000u | (m << 5) | 1);           /* fcvt d1, Hm */
            ei(e, 0x1EE2C000u | (a << 5) | 3);           /* fcvt d3, Ha */
            ei(e, 0x1F400000u | ((u32)o1 << 21) | (1u << 16) |
                  ((u32)o0 << 15) | (3u << 10) | (0u << 5) | 2);  /* fmadd d2 */
            vop_map(be, rd);
            ei(e, 0x1E602008u | (2u << 5));              /* fcmp d2, #0 : NaN? */
            u8 *slow = bcond_fwd(e, 6);
            ei(e, 0x1E63C000u | (2u << 5) | 2);          /* fcvt h2, d2 */
            vop_gate(be, o, rd, slow, NULL);
            break;
        }
        case VC_VH3: case VC_VHMULX: {  /* vector half three-same arith / FMULX:
                          * replay native + NaN gate. Single ops (and FMULX's
                          * 0*inf->2 special case) match the interpreter. */
            unsigned Q = (insn >> 30) & 1;
            materialize_flags(be);
            unsigned n = vop_in(be, 0, rn), m = vop_in(be, 1, rm);
            ei(e, vop_regs3(insn, 2, n, m));             /* v2 = fadd/.../fmulx */
            vop_nan_tail(be, o, rd, (int)Q, CMEQ_H(Q), NULL);
            break;
        }
        case VC_VH2M: case VC_VMISCF: {
            /* Vector two-misc FP, half, and S/D: FABS/FNEG/FSQRT/FRINT*, the
             * converts and estimates (replay + NaN gate; FRINTX/I also gate
             * on FPCR.RMode == RN, see rmode_gate) or FCMxx #0 (replay, a
             * mask: NaN -> false on both engines, IOC via host flags). The
             * gate: the interpreter computes the single forms through double,
             * quieting SNaNs the native op preserves, and the estimates
             * canonicalize. */
            unsigned Q = (insn >> 30) & 1, sz = (insn >> 22) & 1;
            unsigned key = (((insn >> 29) & 1) << 6) | (((insn >> 23) & 1) << 5) |
                           ((insn >> 12) & 0x1f);
            int is_cmp = (key == 0x2c || key == 0x6c || key == 0x2d ||
                          key == 0x6d || key == 0x2e);
            /* FABS/FNEG are the sign bit: exact, and they raise nothing, so
             * the gate's own compare must not run on them either. */
            int ungated = is_cmp || key == 0x2f || key == 0x6f;
            u8 *slow2 = NULL;
            if (ungated) {
                icount_add(be, 1);
                vop_replay2(be, insn);
                break;
            }
            materialize_flags(be);
            unsigned n = vop_in(be, 0, rn);
            vop_map(be, rd);                             /* before the first branch */
            if (key == 0x59 || key == 0x79) slow2 = rmode_gate(be);
            ei(e, vop_regs2(insn, 2, n));                /* v2 = replayed op */
            vop_nan_tail(be, o, rd, (int)Q,
                         vclass == VC_VH2M ? CMEQ_H(Q) : CMEQ_SD(Q, sz), slow2);
            break;
        }
        case VC_VHEST: {  /* vector half FRECPE/FRSQRTE: replay native estimate
                           * + result NaN gate (the interpreter returns a
                           * canonical NaN for NaN/negative inputs; finite
                           * estimates are the architected table). */
            unsigned Q = (insn >> 30) & 1;
            materialize_flags(be);
            ei(e, vop_regs2(insn, 2, vop_in(be, 0, rn)));
            vop_nan_tail(be, o, rd, (int)Q, CMEQ_H(Q), NULL);
            break;
        }
        case VC_FRINTS: {
            /* Scalar FRINT: native replay (every mode exists as an
             * instruction); NaN-gated, and the FPCR.RMode-driven modes (X/I)
             * are the interpreter's when the guest mode is not RN. */
            unsigned ftype = (insn >> 22) & 3;
            unsigned opc = (insn >> 15) & 0x3f;
            u8 *slow2 = NULL;
            materialize_flags(be);
            unsigned n = vop_in(be, 0, rn);
            vop_map(be, rd);                             /* before the first branch */
            if (opc == 0xe || opc == 0xf) slow2 = rmode_gate(be);
            ei(e, vop_regs2(insn, 2, n));
            vop_nan_tail_sc(be, o, rd, ftype, slow2);
            break;
        }
        case VC_FX3: {
            /* FMULX/FRECPS/FRSQRTS (S/D vector): native replay + result NaN
             * gate. The interpreter's fused step and the 0*inf special cases
             * match hardware; only NaN propagation (the sign of a negated
             * NaN operand) can differ, and NaN in means NaN out, so the
             * result gate covers it. */
            unsigned Q = (insn >> 30) & 1, sz = (insn >> 22) & 1;
            materialize_flags(be);
            unsigned n = vop_in(be, 0, rn), m = vop_in(be, 1, rm);
            ei(e, vop_regs3(insn, 2, n, m));
            vop_nan_tail(be, o, rd, (int)Q, CMEQ_SD(Q, sz), NULL);
            break;
        }
        case VC_FS3: {
            /* AdvSIMD scalar three-same FP: FMULX/FRECPS/FRSQRTS/FABD
             * (NaN-gated) and the mask compares (exact, flags via host). */
            unsigned sz = (insn >> 22) & 1;
            unsigned opc3s = (insn >> 11) & 0x1f;
            int is_cmp = (opc3s == 0x1c || opc3s == 0x1d);
            unsigned n = vop_in(be, 0, rn), m = vop_in(be, 1, rm);
            if (is_cmp) {
                ei(e, vop_regs3(insn, vop_out(be, rd, 0), n, m));
                vop_out_done(be, rd);
                icount_add(be, 1);
                break;
            }
            materialize_flags(be);
            ei(e, vop_regs3(insn, 2, n, m));
            vop_nan_tail_sc(be, o, rd, sz, NULL);
            break;
        }
        case VC_FPAIRS: {
            /* Scalar pairwise: ADDP.d (integer, exact) / FADDP (NaN-gated). */
            unsigned U = (insn >> 29) & 1, sz = (insn >> 22) & 1;
            if (!U) {                                    /* ADDP.d */
                icount_add(be, 1);
                vop_replay2(be, insn);
                break;
            }
            materialize_flags(be);
            ei(e, vop_regs2(insn, 2, vop_in(be, 0, rn)));
            vop_nan_tail_sc(be, o, rd, sz, NULL);
            break;
        }
        case VC_FELEM: {
            /* Vector FP by-element: replay. The half form's Vm field is
             * only 4 bits (bit 20 carries part of the index), so its Vm goes
             * into v1. Vd is the accumulator for FMLA/FMLS. */
            unsigned Q = (insn >> 30) & 1, size = (insn >> 22) & 3;
            unsigned opce = (insn >> 12) & 0xf;
            materialize_flags(be);
            unsigned n = vop_in(be, 0, rn);
            u32 w;
            if (size == 0) {
                vop_src(be, 1, (insn >> 16) & 0xf);
                w = (vop_regs2(insn, 2, n) & ~(0xFu << 16)) | (1u << 16);
            } else {
                w = vop_regs3(insn, 2, n, vop_in(be, 1, rm));
            }
            if (opce == 0x1 || opce == 0x5) vop_src(be, 2, rd);
            ei(e, w);
            vop_nan_tail(be, o, rd, (int)Q,
                         (size == 0) ? CMEQ_H(Q) : CMEQ_SD(Q, size & 1),
                         NULL);
            break;
        }
        case VC_FSELEM: {
            /* Scalar FP by-element (S/D): replay; Vd is the accumulator for
             * FMLA/FMLS. */
            unsigned size = (insn >> 22) & 3;
            unsigned opce = (insn >> 12) & 0xf;
            materialize_flags(be);
            unsigned n = vop_in(be, 0, rn), m = vop_in(be, 1, rm);
            if (opce == 0x1 || opce == 0x5) vop_src(be, 2, rd);
            ei(e, vop_regs3(insn, 2, n, m));
            vop_nan_tail_sc(be, o, rd, size & 1, NULL);
            break;
        }
        case VC_FSMISC: {
            /* Scalar estimates + FRECPX (S/D and half pages). The estimates
             * are result-NaN-gated as usual. FRECPX gates on the SOURCE, in
             * the integer domain: the interpreter raises no flag for it, so
             * a signaling NaN must never reach the native op (which would
             * raise IOC) — and an FP-compare gate would raise it too. */
            int half = ((insn >> 17) & 0x1f) == 0x1c;
            unsigned ft = half ? 3u : (((insn >> 22) & 1) ? 1u : 0u);
            unsigned opcm = (insn >> 12) & 0x1f;
            materialize_flags(be);
            unsigned n = vop_in(be, 0, rn);
            if (opcm == 0x1f) {                          /* FRECPX */
                /* NaN iff (operand << (1|17)) unsigned-> above the shifted
                 * exponent mask: S 0xff000000, D 0xffe0000000000000, H
                 * 0xf8000000 (half read via the S view, garbage shifted out). */
                vop_map(be, rd);
                if (ft == 1) {
                    ei(e, 0x9E660000u | (n << 5) | 16);          /* fmov x16, Dn */
                    ei(e, 0xD3400000u | (63u << 16) | (62u << 10) |
                          (16u << 5) | 16);                      /* lsl x16, #1 */
                    ei(e, enc_movz(1, 17, 0xffe0, 3));           /* x17 = mask */
                    ei(e, 0xEB11021Fu);                          /* cmp x16, x17 */
                } else {
                    unsigned sh = (ft == 3) ? 17u : 1u;
                    ei(e, 0x1E260000u | (n << 5) | 16);          /* fmov w16, Sn */
                    ei(e, 0x53000000u | ((32u - sh) << 16) |
                          ((31u - sh) << 10) | (16u << 5) | 16); /* lsl w16, #sh */
                    ei(e, enc_movz(0, 17, (ft == 3) ? 0xf800 : 0xff00, 1));
                    ei(e, 0x6B11021Fu);                          /* cmp w16, w17 */
                }
                u8 *slow = bcond_fwd(e, 8);                      /* b.hi: NaN */
                ei(e, vop_regs2(insn, 2, n));
                vop_gate(be, o, rd, slow, NULL);
                break;
            }
            ei(e, vop_regs2(insn, 2, n));
            vop_nan_tail_sc(be, o, rd, ft, NULL);
            break;
        }
        case VC_VH3X: {
            /* FP16 three-same extras: FMLA/FMLS (Vd accumulates; native
             * half fmla matches the interpreter's compute-in-double, see
             * ir.h), FRECPS/FRSQRTS (fused step, hardware-exact special
             * cases), FADDP. Replay + result NaN gate. */
            unsigned Q = (insn >> 30) & 1;
            unsigned keyh = (((insn >> 29) & 1) << 4) | (((insn >> 23) & 1) << 3) |
                            ((insn >> 11) & 7);
            materialize_flags(be);
            unsigned n = vop_in(be, 0, rn), m = vop_in(be, 1, rm);
            if (keyh == 0x01 || keyh == 0x09) vop_src(be, 2, rd);
            ei(e, vop_regs3(insn, 2, n, m));
            vop_nan_tail(be, o, rd, (int)Q, CMEQ_H(Q), NULL);
            break;
        }
        default: {
            /* VC_F1's FSQRT is self-counted (ir.h): the x86 backend has to
             * NaN-gate it, so the frontend keeps it out of ninsns for every
             * host. This backend replays the guest fsqrt natively and needs
             * no gate, but it still owes the inline count. VC_F1 is the sole
             * self-counted class reaching `default`; the rest have their own
             * cases above, which count there. */
            if (vop_self_counted(vclass, insn)) icount_add(be, 1);
            /* Renumber-and-replay, on the registers themselves. */
            unsigned opc3 = (insn >> 11) & 0x1f;
            int has_rm = (vclass == VC_BITW || vclass == VC_ADDSUB ||
                          vclass == VC_CM3 || vclass == VC_MINMAX ||
                          vclass == VC_MUL3 || vclass == VC_PAIRI ||
                          vclass == VC_VFCM || vclass == VC_VHCM ||
                          vclass == VC_S3S ||
                          vclass == VC_FCSEL || vclass == VC_FCCMP ||
                          (vclass == VC_FCMP && !((insn >> 3) & 1)));
            int reads_rd = (vclass == VC_BITW && ((insn >> 29) & 1) &&
                            ((insn >> 22) & 3) != 0)     /* BSL/BIT/BIF */
                        || (vclass == VC_COPY && ((insn >> 29) & 1))   /* INS(elem) */
                        || (vclass == VC_COPY && ((insn >> 11) & 0xf) == 3
                            && !((insn >> 29) & 1))      /* INS(general) */
                        || (vclass == VC_2MISC && ((insn >> 12) & 0x1f) == 0x12
                            && ((insn >> 30) & 1))       /* XTN2 keeps low */
                        || (vclass == VC_SHIFTI && opc3 == 0x10
                            && ((insn >> 30) & 1))       /* SHRN2 keeps low */
                        || ((vclass == VC_SHIFTI || vclass == VC_SSHIFTI)
                            && opc3 == 0x02);            /* S/USRA accumulate */
            int gpr_src = (vclass == VC_CVTIF) ||
                          (vclass == VC_COPY &&
                           !((insn >> 29) & 1) &&
                           (((insn >> 11) & 0xf) == 1 ||   /* DUP (general) */
                            ((insn >> 11) & 0xf) == 3));   /* INS (general) */
            int gpr_dst = (vclass == VC_CVTFI) ||
                          (vclass == VC_COPY &&
                           !((insn >> 29) & 1) &&
                           (((insn >> 11) & 0xf) == 5 ||   /* SMOV */
                            ((insn >> 11) & 0xf) == 7));   /* UMOV */

            if (vclass == VC_FCSEL) flags_to_host(be);
            if (vclass == VC_FCCMP) flags_to_host(be);   /* reads + writes */
            if (vclass == VC_FCMP) materialize_flags(be);   /* fcmp clobbers */
            if (gpr_dst) {                       /* into XZR as well: a convert
                                                  * has its flags to raise */
                unsigned n = vop_in(be, 0, rn);
                ei(e, vop_regs2(insn, ra_dst(be, o->dst), n));
                break;
            }
            /* Rn; and where there is no Rm, its field is an immediate's */
            unsigned n = gpr_src ? ra_src(be, o->a) : vop_in(be, 0, rn);
            u32 w = has_rm ? vop_regs3(insn, 0, n, vop_in(be, 1, rm))
                           : vop_regs2(insn, 0, n);
            if (vclass == VC_FCMP || vclass == VC_FCCMP) {
                ei(e, w | rd);                   /* host NZCV = result; the low
                                                  * bits are none of a register */
                ei(e, 0xD53B4200u | 16);         /* mrs x16, nzcv */
                ei(e, enc_str(2, 16, 28, (unsigned)OFF_NZCV));
                be->fl = FL_MEM;
                break;
            }
            ei(e, w | vop_out(be, rd, reads_rd));
            vop_out_done(be, rd);
            break;
        }
    }
}


/* ---- inline atomics (IRO_ATOMIC; decode.c ldst_exclusive/ldst_atomic are
 * the reference), lowered for the block's mode (ir.h) ---- */

/* -- one CPU: the bracket around ordinary probed stores -- */
/* ---- inline exclusives (IRO_ATOMIC / IRO_ATOMIC_END; decode.c
 * ldst_exclusive is the reference semantics; see backend_x86_64.c for the
 * bracket design) ---- */

static void emit_atomic_up(BE *be, const IRBlock *ir, int i) {
    Emit *e = be->e;
    const IROp *o = &ir->ops[i];
    materialize_flags(be);
    sync_all(be);
    if (o->imm) {                                /* CAS: value compare */
        int ho = ra_use(be, o->a);               /* old (loaded from memory) */
        int he = ra_use(be, o->b);               /* expected */
        /* SUBS WZR/XZR, old, expected  (w selects 32/64-bit compare) */
        ei(e, (o->w ? 0xEB00001Fu : 0x6B00001Fu) |
              ((u32)he << 16) | ((u32)ho << 5));
        be->at_f0 = bcond_fwd(e, 1);             /* b.ne fail */
        be->at_f1 = NULL;
        be->fl = FL_MEM;
        return;
    }
    int ha = ra_use(be, o->a);                   /* base = monitor address */
    /* Before the monitor is consulted: a monitor miss skips the stores, so
     * putting the SP check on them would let a misaligned SP through. */
    emit_spchk(be, o, ha);
    ei(e, enc_ldr(2, 16, 28, (unsigned)offsetof(CPU, excl_valid)));
    ei(e, 0x7100001Fu | (16u << 5));             /* cmp w16, #0 */
    be->at_f0 = bcond_fwd(e, 0);                 /* b.eq fail */
    ei(e, enc_ldr(3, 16, 28, (unsigned)offsetof(CPU, excl_addr)));
    ei(e, 0xEB000000u | ((u32)ha << 16) | (16u << 5) | 31);  /* cmp x16, ha */
    be->at_f1 = bcond_fwd(e, 1);                 /* b.ne fail */
    be->fl = FL_MEM;
}

/* IRO_ALIGN (one CPU): the alignment an exclusive, ordered or atomic access
 * must have, ahead of the probed ops it lowers to; an SP base takes the
 * SP-alignment check first. Misaligned, the interpreter runs the whole
 * instruction, raising the alignment fault, and the block ends whatever it
 * did (JSite.ends): the inline ops after this one must not run. The mask is
 * 1, 3, 7 or 15. */
static void emit_align(BE *be, const IROp *o) {
    materialize_flags(be);                        /* the tst sets NZCV */
    int ha = ra_use(be, o->a);
    emit_spchk(be, o, ha);
    ei(be->e, 0xF240001Fu | ((unsigned)(__builtin_popcount(o->aux) - 1) << 10) |
              ((unsigned)ha << 5));               /* tst x[ha], #mask */
    u8 *br = bcond_fwd(be->e, 1);
    out_site(be, br, site_here(be, JS_INSN, o));
}

static void emit_atomic_end(BE *be, const IROp *o) {
    Emit *e = be->e;
    sync_all(be);
    invalidate_all(be);
    if (o->imm) {                                /* CAS: Rs = old on both paths */
        if (o->dst != VREG_ZERO) {               /* old is a temp (R27 spill) */
            ei(e, enc_ldr(3, 16, 27, (unsigned)v_spill(o->a)));
            ei(e, enc_str(3, 16, 28, (unsigned)v_home(be, o->dst)));
        }
        u8 *done = b_fwd(e);
        fwd_here(e, be->at_f0);
        if (o->dst != VREG_ZERO) {
            ei(e, enc_ldr(3, 16, 27, (unsigned)v_spill(o->a)));
            ei(e, enc_str(3, 16, 28, (unsigned)v_home(be, o->dst)));
        }
        fwd_here(e, done);
        be->fl = FL_MEM;
        return;
    }
    if (o->dst != VREG_ZERO)
        ei(e, enc_str(3, 31, 28, (unsigned)v_home(be, o->dst)));   /* xzr: 0 */
    u8 *done = b_fwd(e);
    fwd_here(e, be->at_f0);
    fwd_here(e, be->at_f1);
    if (o->dst != VREG_ZERO) {
        ei(e, enc_movz(1, 16, 1, 0));            /* x16 = 1 */
        ei(e, enc_str(3, 16, 28, (unsigned)v_home(be, o->dst)));
    }
    fwd_here(e, done);
    ei(e, enc_str(2, 31, 28, (unsigned)offsetof(CPU, excl_valid)));  /* wzr */
    be->fl = FL_MEM;
}

/* -- guest threads running concurrently: a host-atomic op -- */
/* exclusives/ordered encodings, size-suffixed, [Xn] addressing */
static u32 enc_ldaxr(unsigned szl, unsigned rt, unsigned rn) {
    return ((u32)szl << 30) | 0x085FFC00u | (rn << 5) | rt;
}
static u32 enc_stlxr(unsigned szl, unsigned rs, unsigned rt, unsigned rn) {
    return ((u32)szl << 30) | 0x0800FC00u | (rs << 16) | (rn << 5) | rt;
}
static u32 enc_ldar(unsigned szl, unsigned rt, unsigned rn) {
    return ((u32)szl << 30) | 0x08DFFC00u | (rn << 5) | rt;
}
static u32 enc_stlr(unsigned szl, unsigned rt, unsigned rn) {
    return ((u32)szl << 30) | 0x089FFC00u | (rn << 5) | rt;
}
static u32 enc_eor(unsigned rd, unsigned rn, unsigned rm) {   /* 64-bit */
    return 0xCA000000u | (rm << 16) | (rn << 5) | rd;
}

#define OFF_EXCL_VALID ((unsigned)offsetof(CPU, excl_valid))
#define OFF_EXCL_ADDR  ((unsigned)offsetof(CPU, excl_addr))
#define OFF_EXCL_SIZE  ((unsigned)offsetof(CPU, excl_size))
#define OFF_EXCL_VAL   ((unsigned)offsetof(CPU, excl_val))

/* One IRO_ATOMIC: the alignment test, the probe (for a write, where the
 * instruction may store), and one host atomic operation, the loaded or old
 * value or the status in x16 until it is in dst's register. Misaligned, or
 * anything but a D-TLB miss, the interpreter runs the instruction, and counts
 * it: it is not in ninsns, the inline operation counts itself, last, so that
 * one a host fault broke off has not. */
static void emit_atomic_smp(BE *be, const IRBlock *ir, int i) {
    Emit *e = be->e;
    const IROp *o = &ir->ops[i];
    unsigned kind = AT_KIND(o->aux), szl = AT_SZL(o->aux);
    unsigned sz = 1u << szl;
    const int load = kind == AT_LDX || kind == AT_LDAR;

    materialize_flags(be);
    unsigned hb = load ? XZR : ra_src(be, o->b);
    unsigned hs = kind == AT_CAS ? ra_src(be, o->cc) : XZR;
    int ha = ra_use(be, o->a);
    emit_spchk(be, o, ha);
    int hd = o->dst == VREG_ZERO ? -1 : ra_map_clean(be, o->dst);
    JSite *s = site_here(be, JS_INSN, o);
    if (hd >= 0) be->dirty[o->dst] = 1;           /* behind the site, whichever way */
    if (UNLIKELY(be->env->slowmem)) {
        out_site(be, b_fwd(e), s);
        s->fast = s->done = cache_off(be);
        return;
    }
    if (sz > 1) {
        ei(e, 0xF240001Fu | ((szl - 1) << 10) | ((unsigned)ha << 5));   /* tst */
        out_site(be, bcond_fwd(e, 1), s);
    }
    u8 *br = emit_probe(be, (unsigned)ha, 1, !load);   /* aligned: in one page */
    out_add(be, br, s, miss_stub(be, !load));
    s->fast = cache_off(be);
    ei(e, enc_addr(17, 3, (unsigned)ha));         /* x17 = the host address */

    switch (kind) {
        case AT_LDX:
            ei(e, enc_ldst0(szl, 1, 16, 17));     /* zero-extended load */
            ei(e, enc_str(3, (unsigned)ha, 28, OFF_EXCL_ADDR));
            ei(e, enc_movz(1, 2, sz, 0));
            ei(e, enc_str(3, 2, 28, OFF_EXCL_SIZE));
            ei(e, enc_str(3, 16, 28, OFF_EXCL_VAL));
            ei(e, enc_movz(0, 2, 1, 0));
            ei(e, enc_str(2, 2, 28, OFF_EXCL_VALID));
            if (AT_ACQ(o->aux)) ei(e, 0xD50339BFu);   /* dmb ishld */
            break;
        case AT_STX: {
            ei(e, enc_ldr(2, 16, 28, OFF_EXCL_VALID));
            u8 *f1 = cbz_fwd(e, 0, 16);
            ei(e, enc_ldr(3, 16, 28, OFF_EXCL_ADDR));
            ei(e, enc_eor(16, 16, (unsigned)ha));
            u8 *f2 = cbnz_fwd(e, 1, 16);
            ei(e, enc_ldr(3, 16, 28, OFF_EXCL_SIZE));
            ei(e, 0xF100001Fu | ((u32)sz << 10) | (16u << 5));  /* cmp x16,#sz */
            u8 *f3 = bcond_fwd(e, 1);             /* b.ne fail */
            ei(e, enc_ldr(3, 2, 28, OFF_EXCL_VAL));   /* expected */
            const u8 *loop = e->rx;
            ei(e, enc_ldaxr(szl, 16, 17));
            ei(e, enc_cmp(16, 2));
            u8 *f4 = bcond_fwd(e, 1);             /* memory changed: fail */
            ei(e, enc_stlxr(szl, 16, hb, 17));
            cbnz_to(e, 0, 16, loop);
            ei(e, enc_movz(1, 16, 0, 0));         /* success: status 0 */
            u8 *join = b_fwd(e);
            fwd_here(e, f1); fwd_here(e, f2); fwd_here(e, f3); fwd_here(e, f4);
            ei(e, enc_movz(1, 16, 1, 0));         /* status 1 */
            fwd_here(e, join);
            ei(e, enc_str(2, 31, 28, OFF_EXCL_VALID));    /* str wzr */
            break;
        }
        case AT_LDAR:
            ei(e, enc_ldar(szl, 16, 17));
            break;
        case AT_STLR:
            ei(e, enc_stlr(szl, hb, 17));
            break;
        case AT_SWP: {
            const u8 *loop = e->rx;
            ei(e, enc_ldaxr(szl, 16, 17));
            ei(e, enc_stlxr(szl, 2, hb, 17));
            cbnz_to(e, 0, 2, loop);
            break;
        }
        case AT_LDADD: case AT_LDCLR: case AT_LDEOR: case AT_LDSET: {
            const u8 *loop = e->rx;
            ei(e, enc_ldaxr(szl, 16, 17));
            switch (kind) {
                case AT_LDADD: ei(e, enc_addr(2, 16, hb)); break;
                case AT_LDCLR: ei(e, enc_bic(2, 16, hb)); break;
                case AT_LDEOR: ei(e, enc_eor(2, 16, hb)); break;
                default:       ei(e, enc_orr(1, 2, 16, hb)); break;
            }
            ei(e, enc_stlxr(szl, 1, 2, 17));      /* status in w1 */
            cbnz_to(e, 0, 1, loop);
            break;
        }
        case AT_LDSMAX: case AT_LDSMIN: case AT_LDUMAX: case AT_LDUMIN: {
            /* ldaxr/stlxr loop; new value = compare-select of old vs operand
             * at the access width/signedness (decode.c LSE_RMW cases 4-7).
             * Sub-word compares run on sign/zero-extended copies in x1/x2;
             * csel then picks between the raw registers (same low bytes). */
            int sgn = (kind == AT_LDSMAX || kind == AT_LDSMIN);
            int mx = (kind == AT_LDSMAX || kind == AT_LDUMAX);
            unsigned cond = sgn ? (mx ? 0xCu : 0xBu)       /* GT / LT */
                                : (mx ? 0x8u : 0x3u);      /* HI / LO */
            const u8 *loop = e->rx;
            ei(e, enc_ldaxr(szl, 16, 17));        /* x16 = old (zext) */
            unsigned co = 16, cb = hb;
            if (szl < 3) {
                if (sgn) {                        /* sxt{b,h,w} x2/x1 */
                    u32 imms = (8u << szl) - 1;
                    ei(e, 0x93400000u | (imms << 10) | (16u << 5) | 2);
                    ei(e, 0x93400000u | (imms << 10) | (hb << 5) | 1);
                    co = 2; cb = 1;
                } else {                          /* truncate the operand */
                    ei(e, enc_andi64(1, hb, 0, sz * 8 - 1));
                    cb = 1;
                }
            }
            ei(e, enc_cmp(co, cb));
            ei(e, 0x9A800000u | (hb << 16) | (cond << 12) |        /* csel */
                  (16u << 5) | 2);                /* x2 = old wins ? x16 : hb */
            ei(e, enc_stlxr(szl, 1, 2, 17));
            cbnz_to(e, 0, 1, loop);
            break;
        }
        case AT_CAS: {
            unsigned hexp = hs;
            if (szl < 3) {                        /* compare truncated */
                ei(e, enc_andi64(2, hs, 0, sz * 8 - 1));
                hexp = 2;
            }
            const u8 *loop = e->rx;
            ei(e, enc_ldaxr(szl, 16, 17));
            ei(e, enc_cmp(16, hexp));
            u8 *out = bcond_fwd(e, 1);            /* b.ne: no store */
            ei(e, enc_stlxr(szl, 1, hb, 17));
            cbnz_to(e, 0, 1, loop);
            fwd_here(e, out);
            break;
        }
    }
    if (hd >= 0) ei(e, enc_mov(1, (unsigned)hd, 16));
    icount_add(be, 1);
    s->done = cache_off(be);
}

static void emit_atomic(BE *be, const IRBlock *ir, int i) {
    if (be->smp) emit_atomic_smp(be, ir, i);
    else emit_atomic_up(be, ir, i);
}

static int emit_op(BE *be, const IRBlock *ir, int i);

int be_emit_block(Emit *e, JitEnv *env, JBlock *b, const struct IRBlock *ir) {
    BE be;
    memset(&be, 0, sizeof be);
    be.sys = ir->sys;
    be.smp = ir->smp;
    be.spchk = ir->spchk;
    be.sp_off = OFF_SP + 8 * ir->ctx_spx;
    be.e = e;
    be.env = env;
    be.b = b;
    for (int v = 0; v < VREG_N; v++) be.v2h[v] = -1;
    for (int h = 0; h < HREG_N; h++) be.h2v[h] = VREG_N;
    for (int v = 0; v < 32; v++) be.vv2h[v] = -1;
    for (int h = 0; h < 32; h++) be.vh2v[h] = 32;
    be.fl = FL_MEM;
    b->exit_pc[0] = b->exit_pc[1] = ~0ULL;
    b->exit_off[0] = b->exit_off[1] = 0;
    b->patched[0] = b->patched[1] = 0;
    b->in_head = ~0u;

    /* safepoint: hot entry is ldr+cbnz, the exit body sits after the
     * block's last op (cold). It says which block it left at the entry of,
     * for the dispatcher to set c->pc, which no jump from block to block
     * does. */
    ei(e, enc_ldr(2, 16, 27, (unsigned)offsetof(JitEnv, interrupt)));
    u8 *cold = cbnz_fwd(e, 0, 16), *cold2 = NULL;
    if (be.sys) {
        /* icount deadline: chained hot loops never return to the dispatcher,
         * so a full system's machine_tick/IRQ latency bound lives here
         * (icount is committed by every exit stub before its patchable
         * jump). User mode has no devices to tick. */
        ei(e, enc_ldr(3, 16, 28, (unsigned)OFF_ICOUNT));
        ei(e, enc_ldr(3, 17, 27, (unsigned)offsetof(JitEnv, icount_deadline)));
        ei(e, enc_cmp(16, 17));
        cold2 = bcond_fwd(e, 2);                  /* b.hs (unsigned >=) */
    }

    for (int i = 0; i < ir->n && !e->overflow; )
        i += emit_op(&be, ir, i);

    if (e->overflow) return -1;
    emit_outs(&be);
    fwd_here(e, cold);
    if (cold2) fwd_here(e, cold2);
    emit_imm32(e, 0, JIT_EXIT_ENTRY | (u32)(b - env->arena));
    b_to(e, env->epilogue_rx);
    return e->overflow ? -1 : 0;
}

static void emit_call1(BE *be, const IROp *o) {
    sync_all(be);
    materialize_flags(be);
    invalidate_all(be);
    const JSite *s = site_here(be, JS_CALL, o);
    emit_imm32(be->e, 1, (u32)(s - be->env->sites));
    if (o->w) b_to(be->e, be->env->last1_rx);
    else      bl_to(be->e, be->env->call1_rx);
}

/* Emits ir->ops[i]; returns how many IR ops were consumed (terminal
 * conditional branches consume their paired fallthrough IRO_JMP). */
static int emit_op(BE *be, const IRBlock *ir, int i) {
    Emit *e = be->e;
    const IROp *o = &ir->ops[i];
    int w = o->w;

    switch (o->op) {
        case IRO_NOP:
            break;
        case IRO_MOVI: {
            int hd = ra_def(be, o->dst);
            emit_imm64(e, (unsigned)hd, w ? o->imm : (u32)o->imm);
            break;
        }
        case IRO_MOV: {
            unsigned ha = ra_src(be, o->a);
            ei(e, enc_mov(w, ra_dst(be, o->dst), ha));
            break;
        }
        case IRO_MOVK: {
            int ha = ra_use(be, o->a);
            int hd = ra_def(be, o->dst);
            if (hd != ha) ei(e, enc_mov(1, (unsigned)hd, (unsigned)ha));
            ei(e, enc_movk(w, (unsigned)hd,
                           (unsigned)((o->imm >> o->cc) & 0xffff),
                           (unsigned)(o->cc / 16)));
            break;
        }

        case IRO_ADD:  alu3(be, w, 0x0B000000u, o->dst, o->a, o->b); break;
        case IRO_SUB:  alu3(be, w, 0x4B000000u, o->dst, o->a, o->b); break;
        case IRO_AND:  alu3(be, w, 0x0A000000u, o->dst, o->a, o->b); break;
        case IRO_BIC:  alu3(be, w, 0x0A200000u, o->dst, o->a, o->b); break;
        case IRO_ORR:  alu3(be, w, 0x2A000000u, o->dst, o->a, o->b); break;
        case IRO_ORN:  alu3(be, w, 0x2A200000u, o->dst, o->a, o->b); break;
        case IRO_EOR:  alu3(be, w, 0x4A000000u, o->dst, o->a, o->b); break;
        case IRO_EON:  alu3(be, w, 0x4A200000u, o->dst, o->a, o->b); break;
        case IRO_ADC: case IRO_ADCS: case IRO_SBC: case IRO_SBCS: {
            /* Native adc/sbc; guest C must be in host NZCV first. The non-S
             * (and flags-dead) forms leave host NZCV untouched, so the lazy
             * flag state is unaffected. */
            static const u32 base[4] = { 0x1A000000u, 0x3A000000u,
                                         0x5A000000u, 0x7A000000u };
            int S = (o->op == IRO_ADCS || o->op == IRO_SBCS) &&
                    !o->flags_dead;
            int sbc = (o->op == IRO_SBC || o->op == IRO_SBCS);
            flags_to_host(be);
            alu3(be, w, base[(sbc << 1) | S], o->dst, o->a, o->b);
            if (S) set_flags_state(be, ir, i);
            break;
        }
        case IRO_ADDS:
            alu3(be, w, o->flags_dead ? 0x0B000000u : 0x2B000000u,
                 o->dst, o->a, o->b);
            if (!o->flags_dead) set_flags_state(be, ir, i);
            break;
        case IRO_SUBS:
            alu3(be, w, o->flags_dead ? 0x4B000000u : 0x6B000000u,
                 o->dst, o->a, o->b);
            if (!o->flags_dead) set_flags_state(be, ir, i);
            break;
        case IRO_ANDS:
            alu3(be, w, o->flags_dead ? 0x0A000000u : 0x6A000000u,
                 o->dst, o->a, o->b);
            if (!o->flags_dead) set_flags_state(be, ir, i);
            break;
        case IRO_BICS:
            alu3(be, w, o->flags_dead ? 0x0A200000u : 0x6A200000u,
                 o->dst, o->a, o->b);
            if (!o->flags_dead) set_flags_state(be, ir, i);
            break;

        case IRO_ADDI: case IRO_ADDIS: case IRO_SUBI: case IRO_SUBIS: {
            int S = (o->op == IRO_ADDIS || o->op == IRO_SUBIS) &&
                    !o->flags_dead;
            int sub = (o->op == IRO_SUBI || o->op == IRO_SUBIS);
            u64 imm = w ? o->imm : (u32)o->imm;
            if (!S && o->dst == VREG_ZERO) break;   /* Rd 31 is SP there */
            int ha = ra_use(be, o->a);
            unsigned hd = ra_dst(be, o->dst);
            u32 base = sub ? (S ? 0x71000000u : 0x51000000u)
                           : (S ? 0x31000000u : 0x11000000u);
            if ((imm & ~0xfffULL) == 0) {
                ei(e, ((u32)w << 31) | base | ((u32)imm << 10) |
                      ((u32)ha << 5) | hd);
            } else if ((imm & ~0xfff000ULL) == 0) {
                ei(e, ((u32)w << 31) | base | (1u << 22) |
                      ((u32)(imm >> 12) << 10) | ((u32)ha << 5) | hd);
            } else {
                emit_imm64(e, 17, imm);
                u32 rbase = sub ? (S ? 0x6B000000u : 0x4B000000u)
                                : (S ? 0x2B000000u : 0x0B000000u);
                ei(e, ((u32)w << 31) | rbase | (17u << 16) |
                      ((u32)ha << 5) | hd);
            }
            if (S) set_flags_state(be, ir, i);
            break;
        }
        case IRO_ANDI: case IRO_ANDIS: case IRO_ORRI: case IRO_EORI: {
            int S = (o->op == IRO_ANDIS) && !o->flags_dead;
            u64 imm = w ? o->imm : (u32)o->imm;
            if (!S && o->dst == VREG_ZERO) break;   /* Rd 31 is SP there */
            u32 base = o->op == IRO_ORRI ? 0x20000000u
                     : o->op == IRO_EORI ? 0x40000000u
                     : S ? 0x60000000u : 0, field;
            unsigned ha = ra_src(be, o->a);
            unsigned hd = ra_dst(be, o->dst);
            base |= ((u32)w << 31) | (ha << 5) | hd;
            if (enc_bitmask(w, imm, &field)) {
                ei(e, base | 0x12000000u | field);
            } else {                              /* nothing or all of them */
                emit_imm64(e, 17, imm);
                ei(e, base | 0x0A000000u | (17u << 16));
            }
            if (S) set_flags_state(be, ir, i);
            break;
        }

        case IRO_LSLI: case IRO_LSRI: case IRO_ASRI: {
            unsigned amt = (unsigned)o->imm & (w ? 63 : 31);
            unsigned width = w ? 64 : 32;
            unsigned ha = ra_src(be, o->a);
            unsigned hd = ra_dst(be, o->dst);
            u32 bfm = (o->op == IRO_ASRI ? 0x13000000u : 0x53000000u) |
                      ((u32)w << 31) | ((u32)w << 22);
            unsigned immr, imms;
            if (o->op == IRO_LSLI) {
                immr = (width - amt) & (width - 1);
                imms = width - 1 - amt;
            } else {
                immr = amt;
                imms = width - 1;
            }
            ei(e, bfm | (immr << 16) | (imms << 10) | (ha << 5) |
                  hd);
            break;
        }
        case IRO_SXT: {                           /* SBFM Rd, Ra, #0, #bits-1 */
            unsigned ha = ra_src(be, o->a);
            unsigned hd = ra_dst(be, o->dst);
            ei(e, 0x13000000u | ((u32)w << 31) | ((u32)w << 22) |
                  (((u32)o->imm - 1) << 10) | (ha << 5) | hd);
            break;
        }
        case IRO_RORI: {
            unsigned ha = ra_src(be, o->a);
            unsigned hd = ra_dst(be, o->dst);
            unsigned amt = (unsigned)o->imm & (w ? 63 : 31);
            ei(e, ((u32)w << 31) | 0x13800000u | ((u32)w << 22) |
                  (ha << 16) | (amt << 10) | (ha << 5) | hd);
            break;
        }
        case IRO_LSLV: case IRO_LSRV: case IRO_ASRV: case IRO_RORV: {
            static const u32 op2[] = { 0x2000, 0x2400, 0x2800, 0x2C00 };
            unsigned ha = ra_src(be, o->a);
            unsigned hb = ra_src(be, o->b);
            unsigned hd = ra_dst(be, o->dst);
            ei(e, ((u32)w << 31) | 0x1AC00000u | op2[o->op - IRO_LSLV] |
                  (hb << 16) | (ha << 5) | hd);
            break;
        }
        case IRO_EXTR: {
            unsigned ha = ra_src(be, o->a);            /* hi */
            unsigned hb = ra_src(be, o->b);            /* lo */
            unsigned hd = ra_dst(be, o->dst);
            /* EXTR Rd, Rn, Rm, #lsb: Rn ([9:5]) is the HIGH half, Rm
             * ([20:16]) the LOW half: Rd = (Rn:Rm) >> lsb */
            ei(e, ((u32)w << 31) | 0x13800000u | ((u32)w << 22) |
                  (hb << 16) | (((u32)o->imm & 63) << 10) |
                  (ha << 5) | hd);
            break;
        }

        case IRO_MADD: case IRO_MSUB: {
            unsigned ha = ra_src(be, o->a);
            unsigned hb = ra_src(be, o->b);
            unsigned hr = ra_src(be, o->cc);
            unsigned hd = ra_dst(be, o->dst);
            ei(e, ((u32)w << 31) | 0x1B000000u |
                  (o->op == IRO_MSUB ? 0x8000u : 0) | (hb << 16) |
                  (hr << 10) | (ha << 5) | hd);
            break;
        }
        case IRO_SMADDL: case IRO_SMSUBL: case IRO_UMADDL: case IRO_UMSUBL: {
            unsigned ha = ra_src(be, o->a);
            unsigned hb = ra_src(be, o->b);
            unsigned hr = ra_src(be, o->cc);
            unsigned hd = ra_dst(be, o->dst);
            u32 base = (o->op == IRO_SMADDL || o->op == IRO_SMSUBL)
                           ? 0x9B200000u : 0x9BA00000u;
            if (o->op == IRO_SMSUBL || o->op == IRO_UMSUBL) base |= 0x8000u;
            ei(e, base | (hb << 16) | (hr << 10) | (ha << 5) |
                  hd);
            break;
        }
        case IRO_SMULH: case IRO_UMULH: {
            unsigned ha = ra_src(be, o->a);
            unsigned hb = ra_src(be, o->b);
            unsigned hd = ra_dst(be, o->dst);
            ei(e, (o->op == IRO_SMULH ? 0x9B407C00u : 0x9BC07C00u) |
                  (hb << 16) | (ha << 5) | hd);
            break;
        }
        case IRO_UDIV: case IRO_SDIV: {
            unsigned ha = ra_src(be, o->a);
            unsigned hb = ra_src(be, o->b);
            unsigned hd = ra_dst(be, o->dst);
            ei(e, ((u32)w << 31) | 0x1AC00800u |
                  (o->op == IRO_SDIV ? 0x400u : 0) | (hb << 16) |
                  (ha << 5) | hd);
            break;
        }
        case IRO_CLZ: {
            unsigned ha = ra_src(be, o->a);
            unsigned hd = ra_dst(be, o->dst);
            ei(e, ((u32)w << 31) | 0x5AC01000u | (ha << 5) | hd);
            break;
        }
        case IRO_REV64: {
            unsigned ha = ra_src(be, o->a);
            unsigned hd = ra_dst(be, o->dst);
            ei(e, 0xDAC00C00u | (ha << 5) | hd);
            break;
        }
        case IRO_RBIT: {
            unsigned ha = ra_src(be, o->a);
            unsigned hd = ra_dst(be, o->dst);
            ei(e, ((u32)w << 31) | 0x5AC00000u | (ha << 5) | hd);
            break;
        }
        case IRO_REV32: {
            unsigned ha = ra_src(be, o->a);
            unsigned hd = ra_dst(be, o->dst);
            ei(e, 0x5AC00800u | (ha << 5) | hd);
            break;
        }

        case IRO_CSEL: case IRO_CSINC: case IRO_CSINV: case IRO_CSNEG: {
            flags_to_host(be);
            unsigned ha = ra_src(be, o->a);
            unsigned hb = ra_src(be, o->b);
            unsigned hd = ra_dst(be, o->dst);
            u32 base = o->op == IRO_CSEL ? 0x1A800000u
                     : o->op == IRO_CSINC ? 0x1A800400u
                     : o->op == IRO_CSINV ? 0x5A800000u : 0x5A800400u;
            ei(e, ((u32)w << 31) | base | (hb << 16) |
                  ((u32)(o->cc & 15) << 12) | (ha << 5) | hd);
            break;
        }
        case IRO_CCMPR: case IRO_CCMNR: case IRO_CCMPI: case IRO_CCMNI: {
            flags_to_host(be);
            unsigned ha = ra_src(be, o->a);
            int is_imm = (o->op == IRO_CCMPI || o->op == IRO_CCMNI);
            int is_cmn = (o->op == IRO_CCMNR || o->op == IRO_CCMNI);
            /* guest nzcv-else value: convert PS_* word to the imm4 */
            u32 f = o->aux;
            u32 nzcv4 = ((f >> 31) & 1) << 3 | ((f >> 30) & 1) << 2 |
                        ((f >> 29) & 1) << 1 | ((f >> 28) & 1);
            u32 base = is_cmn ? 0x3A400000u : 0x7A400000u;
            if (is_imm) {
                ei(e, ((u32)w << 31) | base | 0x800u |
                      ((u32)(o->imm & 31) << 16) |
                      ((u32)(o->cc & 15) << 12) | (ha << 5) | nzcv4);
            } else {
                unsigned hb = ra_src(be, o->b);
                ei(e, ((u32)w << 31) | base | (hb << 16) |
                      ((u32)(o->cc & 15) << 12) | (ha << 5) | nzcv4);
            }
            be->fl = FL_HOST;
            set_flags_state(be, ir, i);
            break;
        }

        /* ---- terminals ---- */
        case IRO_JMP:
            sync_all(be);
            materialize_flags(be);
            exit_stub(be, 0, o->imm, o->icnt);
            break;
        case IRO_BCOND: {
            sync_all(be);
            flags_to_host(be);
            materialize_flags(be);                /* mrs+str keeps NZCV */
            const IROp *nxt = &ir->ops[i + 1];
            u8 *taken = bcond_fwd(e, o->cc & 15);
            exit_stub(be, 1, nxt->imm, nxt->icnt);
            fwd_here(e, taken);
            exit_stub(be, 0, o->imm, o->icnt);
            return 2;
        }
        case IRO_CBZ: case IRO_CBNZ: {
            sync_all(be);
            materialize_flags(be);
            int ha = ra_use(be, o->a);
            const IROp *nxt = &ir->ops[i + 1];
            u8 *taken = (o->op == IRO_CBZ) ? cbz_fwd(e, w, (unsigned)ha)
                                           : cbnz_fwd(e, w, (unsigned)ha);
            exit_stub(be, 1, nxt->imm, nxt->icnt);
            fwd_here(e, taken);
            exit_stub(be, 0, o->imm, o->icnt);
            return 2;
        }
        case IRO_TBZ: case IRO_TBNZ: {
            sync_all(be);
            materialize_flags(be);
            int ha = ra_use(be, o->a);
            unsigned bit = o->cc;
            const IROp *nxt = &ir->ops[i + 1];
            u8 *taken = e->rw;
            ei(e, ((u32)(bit >> 5) << 31) |
                  (o->op == IRO_TBZ ? 0x36000000u : 0x37000000u) |
                  ((u32)(bit & 31) << 19) | (u32)ha);
            exit_stub(be, 1, nxt->imm, nxt->icnt);
            {   /* patch tbz imm14 */
                u32 insn;
                memcpy(&insn, taken, 4);
                s64 off = (e->rw - taken) >> 2;
                insn |= ((u32)off & 0x3FFFu) << 5;
                memcpy(taken, &insn, 4);
            }
            exit_stub(be, 0, o->imm, o->icnt);
            return 2;
        }
        case IRO_JMPIND: {
            sync_all(be);
            materialize_flags(be);
            unsigned ha = (unsigned)ra_use(be, o->a), key = ha;
            icount_add(be, o->icnt);
            /* x16 = &jcache[(pc >> 2) & mask], less jcache's own offset:
             * ubfx x16, ha, #2, #JC_BITS; add x16, x27, x16, lsl #4 */
            ei(e, 0xD3400000u | (2u << 16) | ((2u + JIT_JC_BITS - 1) << 10) |
                  (ha << 5) | 16);
            ei(e, 0x8B000000u | (16u << 16) | (4u << 10) | (27u << 5) | 16);
            if (be->sys) {
                /* the key is (pc << 3) | env->ctx, as jit_tag has it; in user
                 * mode it is the pc: ldr x2; orr x2, x2, ha, lsl #3 */
                ei(e, enc_ldr(3, 2, 27, (unsigned)offsetof(JitEnv, ctx)));
                ei(e, 0xAA000000u | (ha << 16) | (3u << 10) | (2u << 5) | 2);
                key = 2;
            }
            _Static_assert(offsetof(JitEnv, jcache) <= 504, "within LDP's reach");
            ei(e, enc_ldstp64(1, 0, 17, 16, 16,   /* x17 = tag, x16 = code */
                              (int)offsetof(JitEnv, jcache)));
            ei(e, enc_cmp(17, key));
            u8 *miss = bcond_fwd(e, 1);
            ei(e, enc_br(16));
            fwd_here(e, miss);
            ei(e, enc_mov(1, 1, ha));             /* what jc_miss_rx stores */
            b_to(e, be->env->jc_miss_rx);
            break;
        }
        case IRO_LD: case IRO_ST: case IRO_LDV: case IRO_STV: {
            int k = fuse_enabled() ? jit_mem_run_len(ir, i) : 1;
            emit_mem(be, ir, i, k);
            return k;
        }
        case IRO_ATOMIC:
            emit_atomic(be, ir, i);
            break;
        case IRO_ATOMIC_END:
            emit_atomic_end(be, o);
            break;
        case IRO_ALIGN:
            emit_align(be, o);
            break;
        case IRO_VOP:
            emit_vop(be, o);
            break;
        case IRO_CALL1:
            emit_call1(be, o);
            break;

        case IRO_CPULD: {                        /* dst = *(CPU+imm); the
                                                  * w=0 form: u32 zero-extended */
            int hd = ra_def(be, o->dst);
            ei(e, enc_ldr(o->w ? 3 : 2, (unsigned)hd, 28, (unsigned)o->imm));
            break;
        }
        case IRO_CPUST: {
            ei(e, enc_str(o->w ? 3 : 2, ra_src(be, o->a), 28, (unsigned)o->imm));
            break;
        }
        case IRO_FENCE:
            ei(e, 0xD5033BBFu);                  /* dmb ish */
            break;

        default:
            e->overflow = 1;
            break;
    }
    return 1;
}

void be_flush_icache(const u8 *rx, const u8 *rw, size_t len) {
    __builtin___clear_cache((char *)(uintptr_t)rw, (char *)(uintptr_t)(rw + len));
    if (rx != rw)
        __builtin___clear_cache((char *)(uintptr_t)rx,
                                (char *)(uintptr_t)(rx + len));
}

#endif /* __aarch64__ */
