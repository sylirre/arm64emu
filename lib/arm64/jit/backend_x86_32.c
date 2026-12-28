/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* i686 (x86-32) code generator — the first of the ILP32 backends.
 *
 * Everything structural is the 64-bit backends' design; what is new here is
 * that a guest 64-bit value does not fit a host register. Conventions in
 * generated code:
 *
 *   ebp            = CPU*, loaded once by the enter thunk
 *   eax, edx       = emitter scratch, never allocated (also the mul/div pair
 *                    and the edx:eax return pair of a helper)
 *   ebx, esi, edi, ecx = allocatable pool; ecx last, because it is the only
 *                    one a C helper call does not preserve
 *   esp            = a FIXED frame (see FR_*), never moved by generated code
 *
 * The JitEnv is not pinned to a register at all: it is the CPU's own and so is
 * generated code, so its address is a translate-time constant and
 * x86 addresses it as an absolute displacement for free, as it does the CPU's
 * D-TLB. Helpers are called by direct `call rel32` for the same reason a 32-bit
 * host makes easy — every target is in reach.
 *
 * Nothing but the common case of an op is where the op is: the rest is behind
 * the block's last op (emit_outs), in stubs the blocks share (be_emit_thunks),
 * and leaves the allocator's state as it is (jit_priv.h, "sites").
 *
 * **Register pairs.** Guest register halves are the unit of allocation: vreg v
 * contributes halves HV(v,0) (low word) and HV(v,1) (high word), 72 in all,
 * each independently resident in a host register, live only in its CPU-struct
 * home, or *known zero* with a stale home (what a 32-bit-wide guest write
 * leaves behind, which is most of them — so the common case costs no register
 * and no store until something reads it). A 64-bit guest op becomes the
 * host's add/adc, sub/sbb, per-half logicals, and shld/shrd funnels; the few
 * that have no short pair form (64-bit divide, the high half of a 64x64
 * multiply, RBIT, variable 64-bit shifts) call a small C helper in this file.
 *
 * Only *destinations* are allocated. A source is read wherever its value
 * already is — an allocated register, its memory home, or an immediate zero —
 * because x86 takes a memory operand on the same instruction, so `add lo,
 * [ebp+x1]` needs no register at all. That is what makes a four-register pool
 * workable: pressure is bounded by the number of live definitions, not by the
 * operand count.
 *
 * **Guest NZCV** is materialized into `c->nzcv` at every S-op (this backend has
 * no lazy-flag window yet). The recipe captures the host flags with `setcc`
 * into four frame bytes and folds them into the architectural word with one
 * multiply; a 64-bit Z, which the host's high-half flag does not describe, is
 * derived from both result halves.
 *
 * Not inlined here: everything FP/SIMD (be_vop_ok declines the lot, so the
 * frontend keeps its exec_fpsimd helper calls; loads and stores of the V
 * registers are, between c->v[] and guest memory by way of xmm0) and the
 * atomics. */
#include "ir.h"

#ifdef __i386__

#include <stdlib.h>
#include <string.h>

_Static_assert(A64_HOST_ILP32, "this backend is the ILP32 one");
/* Half indices assume a little-endian host: HV(v,0) is at the low address of
 * the guest register's home. i386 is always little-endian; the assert is here
 * so a future big-endian ILP32 port has to look at this. */
_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "LE host assumed");

enum { EAX = 0, ECX, EDX, EBX, ESP_, EBP, ESI, EDI, HREG_N };

/* Allocatable pool, preference order: the callee-saved registers first so ecx
 * — the one a helper call clobbers — is handed out last and reloaded least. */
static const u8 pool[] = { EBX, ESI, EDI, ECX };
#define POOL_N ((int)sizeof pool)
_Static_assert(sizeof pool == JIT_GPOOL, "JSite.g has an entry for each");

/* host condition codes (the low nibble of the jcc/setcc/cmovcc opcode) */
enum { CC_O = 0, CC_NO, CC_B, CC_AE, CC_E, CC_NE, CC_BE, CC_A,
       CC_S, CC_NS, CC_P, CC_NP, CC_L, CC_GE, CC_LE, CC_G,
       CC_ALWAYS = 16, CC_NEVER = 17 };

/* ALU group indices: the imm form is 81 /n, "reg <- reg op rm" is 0x03 + 8n,
 * "rm <- rm op reg" is 0x01 + 8n. */
enum { AL_ADD = 0, AL_OR, AL_ADC, AL_SBB, AL_AND, AL_SUB, AL_XOR, AL_CMP };
/* shift/rotate group indices for C1 /n and D3 /n */
enum { SH_ROL = 0, SH_ROR, SH_SHL = 4, SH_SHR, SH_SAR = 7 };

#define OFF_X(n)   ((s32)(offsetof(CPU, x) + 8 * (n)))
#define OFF_SP     ((s32)offsetof(CPU, sp_el))
#define OFF_PC     ((s32)offsetof(CPU, pc))
#define OFF_NZCV   ((s32)offsetof(CPU, nzcv))
#define OFF_ICOUNT ((s32)offsetof(CPU, icount))
#define OFF_V(n)   ((s32)(offsetof(CPU, v) + 16 * (n)))

/* ---- the fixed frame ----
 * The enter thunk carves it out once and generated code never moves esp, which
 * buys three things: a call site is 16-byte aligned by construction (the i386
 * psABI wants it and the helpers are SSE-compiled C), scratch memory costs a
 * 4-byte `[esp+disp8]` operand rather than a register, and what a stub is told,
 * and lays out for the runtime, has a place that is always there.
 *   [esp +  0 .. 15]  outgoing call arguments (4 dwords)
 *   [esp + 16 .. 19]  the NZCV capture bytes, V C Z N in that order
 *   [esp + 20 .. 27]  two scratch dwords
 *   [esp + 28 .. 31]  the site a stub is called for
 *   [esp + 32 .. 47]  the pool's registers there (JRegs)
 * The size is the smallest that is 12 mod 16, which is exactly what turns the
 * thunk's post-push esp back into 0 mod 16. */
#define FR_ARG(n)  (4 * (n))
#define FR_FLAGS   16
#define FR_S(n)    (20 + 4 * (n))
#define FR_SITE    28
#define FR_REGS    32
#define FR_SIZE    60
_Static_assert(FR_SIZE % 16 == 12, "frame size must realign esp at a call");
_Static_assert(FR_REGS + sizeof(JRegs) <= FR_SIZE, "frame too small");

typedef struct BE {
    Emit *e;
    JitEnv *env;
    JBlock *b;
#define NHV (2 * VREG_N)
#define HV(v, hi) (2 * (v) + (hi))
    s8  h[NHV];                 /* host register holding this half, or -1 */
    u8  zero[NHV];              /* 1 = value is 0 and the home is stale */
    u8  dirty[NHV];             /* h >= 0 and the home is stale */
    u8  r2v[HREG_N];            /* half in this host register, or NHV */
    u8  locked[HREG_N];         /* in use by the op being emitted */
    u32 lru[HREG_N];
    u32 stamp;
    u8  spchk;                  /* IRBlock.spchk: check SP-based accesses */
    u32 nout;                   /* env->out: the branches to emit_outs */
} BE;

/* ---- raw emission ---- */

static void e8(Emit *e, u8 b) {
    if (UNLIKELY(e->rw >= e->rw_end)) { e->overflow = 1; return; }
    *e->rw++ = b;
    e->rx++;
}
static void e32(Emit *e, u32 v) {
    if (UNLIKELY(e->rw + 4 > e->rw_end)) { e->overflow = 1; return; }
    memcpy(e->rw, &v, 4);
    e->rw += 4; e->rx += 4;
}

/* A memory operand. base/index are host registers or -1; scale is a log2. */
typedef struct { s8 base, index; u8 scale; s32 disp; } Mem;
static Mem M_ebp(s32 d)  { Mem m = { EBP,  -1, 0, d }; return m; }
static Mem M_esp(s32 d)  { Mem m = { ESP_, -1, 0, d }; return m; }
static Mem M_abs(u32 a)  { Mem m = { -1,   -1, 0, (s32)a }; return m; }
/* [abs + idx << scale]: the SIB form with no base, which is how this backend
 * reaches the D-TLB and the jump cache without pinning a register for them. */
static Mem M_absx(u32 a, int idx, u8 scale) {
    Mem m = { -1, (s8)idx, scale, (s32)a };
    return m;
}
static Mem M_reg(int r, s32 d) { Mem m = { (s8)r, -1, 0, d }; return m; }
static Mem M_eax(u32 d)  { return M_reg(EAX, (s32)d); }

/* An r/m operand: either a host register or a memory reference. */
typedef struct { u8 is_reg; u8 reg; Mem m; } RM;
static RM RM_R(int r) { RM x; x.is_reg = 1; x.reg = (u8)r; x.m = M_abs(0); return x; }
static RM RM_M(Mem m) { RM x; x.is_reg = 0; x.reg = 0; x.m = m; return x; }

static void modrm_rm(Emit *e, int reg, RM rm) {
    if (rm.is_reg) {
        e8(e, (u8)(0xC0 | ((reg & 7) << 3) | (rm.reg & 7)));
        return;
    }
    Mem m = rm.m;
    if (m.base < 0) {                            /* absolute, maybe indexed */
        if (m.index < 0) {
            e8(e, (u8)(((reg & 7) << 3) | 5));   /* mod=00 rm=101: disp32 */
        } else {
            e8(e, (u8)(((reg & 7) << 3) | 4));   /* mod=00 rm=100: SIB */
            e8(e, (u8)((m.scale << 6) | ((m.index & 7) << 3) | 5));
        }
        e32(e, (u32)m.disp);
        return;
    }
    int sib = (m.index >= 0) || (m.base == ESP_);
    int mod = (m.disp == 0 && m.base != EBP) ? 0
            : (m.disp >= -128 && m.disp <= 127) ? 1 : 2;
    e8(e, (u8)((mod << 6) | ((reg & 7) << 3) | (sib ? 4 : (m.base & 7))));
    if (sib)
        e8(e, (u8)((m.scale << 6) |
                   (((m.index < 0 ? ESP_ : m.index) & 7) << 3) | (m.base & 7)));
    if (mod == 1) e8(e, (u8)m.disp);
    else if (mod == 2) e32(e, (u32)m.disp);
}

static void op_rm(Emit *e, u8 opc, int reg, RM rm) {
    e8(e, opc);
    modrm_rm(e, reg, rm);
}
static void op0f_rm(Emit *e, u8 opc, int reg, RM rm) {
    e8(e, 0x0F); e8(e, opc);
    modrm_rm(e, reg, rm);
}
static void op_rr(Emit *e, u8 opc, int reg, int rm) { op_rm(e, opc, reg, RM_R(rm)); }

/* mov */
static void mov_ri(Emit *e, int reg, u32 imm) {
    e8(e, (u8)(0xB8 | (reg & 7)));
    e32(e, imm);
}
static void mov_rr(Emit *e, int dst, int src) {
    if (dst != src) op_rr(e, 0x8B, dst, src);
}
static void ld_r(Emit *e, int dst, Mem m)  { op_rm(e, 0x8B, dst, RM_M(m)); }
static void st_r(Emit *e, int src, Mem m)  { op_rm(e, 0x89, src, RM_M(m)); }
static void mov_mi(Emit *e, Mem m, u32 imm) {         /* mov dword [m], imm32 */
    op_rm(e, 0xC7, 0, RM_M(m));
    e32(e, imm);
}
static void mov_mi16(Emit *e, Mem m, u16 imm) {       /* mov word [m], imm16 */
    e8(e, 0x66);
    op_rm(e, 0xC7, 0, RM_M(m));
    e8(e, (u8)imm); e8(e, (u8)(imm >> 8));
}

/* ALU with an immediate; the sign-extended imm8 form where it fits. */
static void alu_rmi(Emit *e, int n, RM rm, u32 imm) {
    if ((u32)(s32)(s8)imm == imm) {
        op_rm(e, 0x83, n, rm);
        e8(e, (u8)imm);
    } else {
        op_rm(e, 0x81, n, rm);
        e32(e, imm);
    }
}
static void alu_ri(Emit *e, int n, int reg, u32 imm) {
    if (reg == EAX && (u32)(s32)(s8)imm != imm) {    /* eax's own short form */
        e8(e, (u8)(0x05 + 8 * n));
        e32(e, imm);
        return;
    }
    alu_rmi(e, n, RM_R(reg), imm);
}
/* reg = reg OP rm */
static void alu_r_rm(Emit *e, int n, int reg, RM rm) {
    op_rm(e, (u8)(0x03 + 8 * n), reg, rm);
}
static void shift_ri(Emit *e, int n, int reg, unsigned amt) {
    if (!amt) return;
    if (amt == 1) { op_rr(e, 0xD1, n, reg); return; }
    op_rr(e, 0xC1, n, reg);
    e8(e, (u8)amt);
}
static void shift_cl(Emit *e, int n, int reg) { op_rr(e, 0xD3, n, reg); }
/* shld/shrd dst_reg, src_reg, imm8 */
static void shld_ri(Emit *e, int dst, int src, unsigned amt) {
    op0f_rm(e, 0xA4, src, RM_R(dst));
    e8(e, (u8)amt);
}
static void shrd_ri(Emit *e, int dst, int src, unsigned amt) {
    op0f_rm(e, 0xAC, src, RM_R(dst));
    e8(e, (u8)amt);
}
static void unop_rm(Emit *e, int n, RM rm) { op_rm(e, 0xF7, n, rm); }  /* not/neg/mul/div */
static void setcc_m(Emit *e, int cc, Mem m) { op0f_rm(e, (u8)(0x90 | cc), 0, RM_M(m)); }
static void test_rmi(Emit *e, RM rm, u32 imm) {
    op_rm(e, 0xF7, 0, rm);
    e32(e, imm);
}

static void jmp_to(Emit *e, const u8 *target) {
    e8(e, 0xE9);
    e32(e, (u32)(target - (e->rx + 4)));
}
static void call_to(Emit *e, const u8 *target) {
    e8(e, 0xE8);
    e32(e, (u32)(target - (e->rx + 4)));
}
static void jcc_to(Emit *e, int cc, const u8 *target) {
    e8(e, 0x0F); e8(e, (u8)(0x80 | cc));
    e32(e, (u32)(target - (e->rx + 4)));
}
static u8 *jcc_fwd(Emit *e, int cc) {
    e8(e, 0x0F); e8(e, (u8)(0x80 | cc));
    u8 *pos = e->rw;
    e32(e, 0);
    return pos;
}
static u8 *jmp_fwd(Emit *e) {
    e8(e, 0xE9);
    u8 *pos = e->rw;
    e32(e, 0);
    return pos;
}
static void fwd_here(Emit *e, u8 *pos) {
    if (!pos || e->overflow) return;
    s32 rel = (s32)(e->rw - (pos + 4));
    memcpy(pos, &rel, 4);
}
/* call a C function by its real address: on a 32-bit host every target is
 * within rel32 reach of the code cache, so no thunk or pointer load. */
static void call_c(Emit *e, const void *fn) { call_to(e, fn); }

static u32 env_abs(BE *be, size_t off) {
    return (u32)(uintptr_t)be->env + (u32)off;
}

/* ---- register allocator (over guest halves) ---- */

/* Memory home of a half. VREG_ZERO has none — it reads as zero and its writes
 * are discarded, so it is never mapped, never dirty and never synced. */
static Mem hv_home(BE *be, int hv) {
    int v = hv >> 1, hi = hv & 1;
    if (v < 31)       return M_ebp(OFF_X(v) + 4 * hi);
    if (v == VREG_SP) return M_ebp(OFF_SP + 4 * hi);
    return M_abs(env_abs(be, offsetof(JitEnv, tmp_spill) +
                             8 * (size_t)(v - VREG_TMP0) + 4 * (size_t)hi));
}

static void ra_unmap(BE *be, int hv) {
    int h = be->h[hv];
    if (h >= 0) { be->r2v[h] = NHV; be->h[hv] = -1; be->dirty[hv] = 0; }
}

/* Make a host register free: write its half's home if the copy there is stale,
 * then drop the mapping. */
static void ra_evict(BE *be, int h) {
    int hv = be->r2v[h];
    if (hv >= NHV) return;
    if (be->dirty[hv]) st_r(be->e, h, hv_home(be, hv));
    ra_unmap(be, hv);
}

static int ra_alloc(BE *be) {
    int best = -1;
    u32 best_lru = ~0u;
    for (int i = 0; i < POOL_N; i++) {
        int h = pool[i];
        if (be->locked[h]) continue;
        if (be->r2v[h] >= NHV) return h;
        if (be->lru[h] < best_lru) { best_lru = be->lru[h]; best = h; }
    }
    if (best < 0) {
        /* Every pool register locked by the op being emitted. No emission
         * sequence here needs more than three at once, so this is a bug in
         * one of them; fail loudly (translate() retries, then gives up on the
         * JIT) rather than silently returning a register in use. */
        be->e->overflow = 1;
        return EAX;
    }
    ra_evict(be, best);
    return best;
}

static void ra_lock(BE *be, int h) { be->locked[h] = 1; }
static void ra_unlock_all(BE *be) { memset(be->locked, 0, sizeof be->locked); }

/* Register holding a half's current value. Never called for VREG_ZERO: its
 * only caller, mod_hv, answers that case from scratch. */
static int use_hv(BE *be, int hv) {
    int h = be->h[hv];
    if (h < 0) {
        h = ra_alloc(be);
        if (be->zero[hv]) {
            mov_ri(be->e, h, 0);                 /* home is stale: keep dirty */
            be->zero[hv] = 0;
            be->dirty[hv] = 1;
        } else {
            ld_r(be->e, h, hv_home(be, hv));
            be->dirty[hv] = 0;
        }
        be->h[hv] = (s8)h;
        be->r2v[h] = (u8)hv;
    }
    be->lru[h] = ++be->stamp;
    return h;
}

/* A register for a half, its value not loaded: whoever maps it writes it. Until
 * it says so (dirty), the half is what it was: at home, or known zero, or in
 * the register, dirty already. Not for VREG_ZERO. */
static int ra_map_clean(BE *be, int hv) {
    int h = be->h[hv];
    if (h < 0) {
        h = ra_alloc(be);
        be->h[hv] = (s8)h;
        be->r2v[h] = (u8)hv;
        be->dirty[hv] = 0;
    }
    be->lru[h] = ++be->stamp;
    return h;
}

/* Register for a half about to be overwritten (no load). VREG_ZERO's writes go
 * to scratch and are discarded — a distinct register per half so a pair recipe
 * that computes into both stays structurally identical. */
static int def_hv(BE *be, int hv) {
    if ((hv >> 1) == VREG_ZERO) return (hv & 1) ? EDX : EAX;
    int h = ra_map_clean(be, hv);
    be->zero[hv] = 0;
    be->dirty[hv] = 1;
    return h;
}

/* Register holding a half's value, about to be modified in place. */
static int mod_hv(BE *be, int hv) {
    if ((hv >> 1) == VREG_ZERO) return (hv & 1) ? EDX : EAX;
    int h = use_hv(be, hv);
    be->dirty[hv] = 1;
    return h;
}

/* Record that a half is zero without emitting anything: what every 32-bit-wide
 * guest write leaves in the upper half. The home is left stale; sync_all
 * stores the constant, and use_hv materializes it. */
static void set_zero_hv(BE *be, int hv) {
    if ((hv >> 1) == VREG_ZERO) return;
    ra_unmap(be, hv);                            /* value is overwritten */
    be->zero[hv] = 1;
}

/* A source operand: wherever the value already is. Emits nothing. */
enum { S_RM, S_IMM };
typedef struct { u8 kind; RM rm; u32 imm; } Src;
/* A half that is in no register: at home, or zero. */
static Src src_home(BE *be, int hv) {
    Src s;
    s.kind = ((hv >> 1) == VREG_ZERO || be->zero[hv]) ? S_IMM : S_RM;
    s.imm = 0;
    s.rm = s.kind == S_IMM ? RM_R(EAX) : RM_M(hv_home(be, hv));
    return s;
}
static Src src_hv(BE *be, int hv) {
    Src s = src_home(be, hv);
    const int h = be->h[hv];
    if (s.kind == S_RM && h >= 0) {
        s.rm = RM_R(h);
        be->lru[h] = ++be->stamp;
    }
    return s;
}
/* The same, but usable where the instruction has no immediate form: an
 * immediate source is materialized into `scratch` (eax or edx). */
static RM src_rm(BE *be, int hv, int scratch) {
    Src s = src_hv(be, hv);
    if (s.kind == S_IMM) {
        mov_ri(be->e, scratch, s.imm);
        return RM_R(scratch);
    }
    return s.rm;
}

static void mov_rs(Emit *e, int dst, Src s) {
    if (s.kind == S_IMM) mov_ri(e, dst, s.imm);
    else if (s.rm.is_reg) mov_rr(e, dst, s.rm.reg);
    else op_rm(e, 0x8B, dst, s.rm);
}
static void alu_rs(Emit *e, int n, int dst, Src s) {
    if (s.kind == S_IMM) alu_ri(e, n, dst, s.imm);
    else alu_r_rm(e, n, dst, s.rm);
}

/* Make every home current. Flag-safe (moves and immediate stores only), which
 * matters at exits: the guest flags may be the only thing still live. */
static void sync_all(BE *be) {
    for (int hv = 0; hv < NHV; hv++) {
        if (be->zero[hv]) {
            mov_mi(be->e, hv_home(be, hv), 0);
            be->zero[hv] = 0;
        } else if (be->h[hv] >= 0 && be->dirty[hv]) {
            st_r(be->e, be->h[hv], hv_home(be, hv));
            be->dirty[hv] = 0;
        }
    }
}
static void inval_all(BE *be) {
    for (int hv = 0; hv < NHV; hv++) ra_unmap(be, hv);
}
static void inval_v(BE *be, int v) {             /* one guest register's pair */
    if (v == VREG_ZERO) return;
    ra_unmap(be, HV(v, 0));
    ra_unmap(be, HV(v, 1));
    be->zero[HV(v, 0)] = be->zero[HV(v, 1)] = 0;
}
/* Free ecx: for a scratch or a count, and ahead of a C call, which keeps every
 * other register of the pool. */
static void free_ecx(BE *be) { ra_evict(be, ECX); }

/* ---- sites (jit_priv.h) ---- */

/* Where the next byte goes, as an offset into the code cache. */
static u32 cache_off(const BE *be) {
    return (u32)(be->e->rx - be->env->cache_rx);
}

/* The guest's registers are where they are now when site s is reached. */
_Static_assert(HV(1, 0) == JS_HALF(1, 0) && HV(1, 1) == JS_HALF(1, 1), "one numbering");
_Static_assert(NHV <= 32 * sizeof ((JSite *)0)->zero / 4, "a bit for every half");
static void site_regs(const BE *be, JSite *s) {
    for (int i = 0; i < POOL_N; i++) {
        const unsigned hv = be->r2v[pool[i]];
        if (hv < NHV) s->g[i] = (u8)(hv | (be->dirty[hv] ? JS_DIRTY : 0));
    }
    for (unsigned hv = 0; hv < NHV; hv++)
        if (be->zero[hv]) s->zero[hv / 32] |= 1u << (hv % 32);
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

/* Behind the last op: what the branches out of the way go to. A miss stub
 * comes back, and the access goes on; the site stub goes where the runtime
 * says. */
static void emit_outs(BE *be) {
    Emit *e = be->e;
    const JitEnv *env = be->env;
    for (u32 i = 0; i < be->nout && !e->overflow; i++) {
        const JOut *o = &env->out[i];
        fwd_here(e, o->br);
        mov_mi(e, M_esp(FR_SITE), o->site);
        if (o->stub == env->site_rx) {
            jmp_to(e, o->stub);
        } else {
            call_to(e, o->stub);
            jmp_to(e, env->cache_rx + env->sites[o->site].fast);
        }
    }
}

/* ---- guest flags ----
 * No lazy window yet: an S-op writes the architectural word. The four bits are
 * captured with setcc into consecutive frame bytes (V C Z N) and folded with a
 * single multiply — 0x10204080 = 2^28|2^21|2^14|2^7 shifts byte 0 to bit 28,
 * byte 1 to 29, byte 2 to 30 and byte 3 to 31, and every cross term lands
 * outside the 0xF0000000 mask. */
enum { FK_ADD, FK_SUB, FK_LOGIC };

static void emit_flags(BE *be, int kind, int w, int lo, int hi) {
    Emit *e = be->e;
    if (kind == FK_LOGIC) {
        mov_mi16(e, M_esp(FR_FLAGS), 0);         /* ARM: C and V read zero */
    } else {
        setcc_m(e, CC_O, M_esp(FR_FLAGS + 0));   /* V */
        /* ARM C is the carry-out of an addition and the NOT-borrow of a
         * subtraction; x86 CF is the carry/borrow itself. */
        setcc_m(e, kind == FK_SUB ? CC_AE : CC_B, M_esp(FR_FLAGS + 1));
    }
    setcc_m(e, CC_S, M_esp(FR_FLAGS + 3));       /* N */
    if (w) {
        /* The high half's ZF describes only that half. setcc does not touch
         * the flags, so the pair can be folded now that N/C/V are captured. */
        mov_rr(e, EAX, lo);
        op_rr(e, 0x0B, EAX, hi);                 /* or eax, hi */
    }
    setcc_m(e, CC_E, M_esp(FR_FLAGS + 2));       /* Z */
    e8(e, 0x69);                                 /* imul eax, [flags], imm32 */
    modrm_rm(e, EAX, RM_M(M_esp(FR_FLAGS)));
    e32(e, 0x10204080u);
    alu_ri(e, AL_AND, EAX, 0xF0000000u);
    st_r(e, EAX, M_ebp(OFF_NZCV));
}

/* Set the host flags so `cc` tests guest condition `cond`, reading c->nzcv.
 * Clobbers eax and edx. */
static int cond_setup(BE *be, unsigned cond) {
    Emit *e = be->e;
    cond &= 15;
    if (cond >= 14) return CC_ALWAYS;            /* AL / NV */
    ld_r(e, EAX, M_ebp(OFF_NZCV));
    switch (cond) {
        case 0: case 1:                          /* EQ / NE: Z */
            test_rmi(e, RM_R(EAX), PS_Z);
            return cond == 0 ? CC_NE : CC_E;
        case 2: case 3:                          /* HS / LO: C */
            test_rmi(e, RM_R(EAX), PS_C);
            return cond == 2 ? CC_NE : CC_E;
        case 4: case 5:                          /* MI / PL: N */
            test_rmi(e, RM_R(EAX), PS_N);
            return cond == 4 ? CC_NE : CC_E;
        case 6: case 7:                          /* VS / VC: V */
            test_rmi(e, RM_R(EAX), PS_V);
            return cond == 6 ? CC_NE : CC_E;
        case 8: case 9:                          /* HI / LS: C && !Z */
            mov_rr(e, EDX, EAX);
            alu_ri(e, AL_AND, EDX, PS_C | PS_Z);
            alu_ri(e, AL_CMP, EDX, PS_C);
            return cond == 8 ? CC_E : CC_NE;
        case 10: case 11:                        /* GE / LT: N == V */
            mov_rr(e, EDX, EAX);
            shift_ri(e, SH_SHR, EDX, 3);         /* N (31) down to 28 */
            op_rr(e, 0x33, EDX, EAX);            /* xor edx, eax */
            test_rmi(e, RM_R(EDX), PS_V);
            return cond == 10 ? CC_E : CC_NE;
        default: {                               /* GT / LE: !Z && N == V */
            mov_rr(e, EDX, EAX);
            shift_ri(e, SH_SHR, EDX, 3);
            op_rr(e, 0x33, EDX, EAX);
            alu_ri(e, AL_AND, EDX, PS_V);        /* (N^V) << 28 */
            alu_ri(e, AL_AND, EAX, PS_Z);
            op_rr(e, 0x0B, EDX, EAX);            /* or edx, eax */
            return cond == 12 ? CC_E : CC_NE;    /* zero => GT */
        }
    }
}

/* ---- outgoing arguments and helper calls ---- */

static void arg_imm(BE *be, int slot, u32 v) { mov_mi(be->e, M_esp(FR_ARG(slot)), v); }
/* A guest register pair as a u64 argument. */
static void arg_hv64(BE *be, int slot, int v) {
    for (int half = 0; half < 2; half++) {
        Src s = src_hv(be, HV(v, half));
        if (s.kind == S_IMM) { arg_imm(be, slot + half, s.imm); continue; }
        mov_rs(be->e, EAX, s);
        st_r(be->e, EAX, M_esp(FR_ARG(slot + half)));
    }
}
/* ---- pure C helpers for the ops with no short pair form ----
 * Called with the guest's own semantics baked in, so the emitter stays free of
 * special cases. All are leaf functions of their arguments: they touch no
 * emulator state, so a call needs no guest-state sync, only ecx freed. */

static u32 h_udiv32(u64 a, u64 b) {
    u32 x = (u32)a, y = (u32)b;
    return y ? x / y : 0;
}
static u32 h_sdiv32(u64 a, u64 b) {
    s32 x = (s32)(u32)a, y = (s32)(u32)b;
    if (!y) return 0;
    if (y == -1 && x == INT32_MIN) return (u32)x;
    return (u32)(x / y);
}
static u64 h_udiv64(u64 a, u64 b) { return b ? a / b : 0; }
static u64 h_sdiv64(u64 a, u64 b) {
    s64 x = (s64)a, y = (s64)b;
    if (!y) return 0;
    if (y == -1 && x == INT64_MIN) return (u64)x;
    return (u64)(x / y);
}
/* High 64 bits of a 64x64 product. No __int128 on a 32-bit target, so it is
 * the four-partial-product schoolbook sum; the signed form corrects the
 * unsigned one by the standard two's-complement adjustment. */
static u64 h_umulh(u64 a, u64 b) {
    u32 al = (u32)a, ah = (u32)(a >> 32), bl = (u32)b, bh = (u32)(b >> 32);
    u64 ll = (u64)al * bl, lh = (u64)al * bh, hl = (u64)ah * bl;
    u64 mid = (ll >> 32) + (u32)lh + (u32)hl;
    return (u64)ah * bh + (lh >> 32) + (hl >> 32) + (mid >> 32);
}
static u64 h_smulh(u64 a, u64 b) {
    u64 r = h_umulh(a, b);
    if ((s64)a < 0) r -= b;
    if ((s64)b < 0) r -= a;
    return r;
}
static u64 h_lsl64(u64 v, u32 n) { return v << (n & 63); }
static u64 h_lsr64(u64 v, u32 n) { return v >> (n & 63); }
static u64 h_asr64(u64 v, u32 n) { return (u64)((s64)v >> (n & 63)); }
static u64 h_ror64(u64 v, u32 n) {
    n &= 63;
    return n ? (v >> n) | (v << (64 - n)) : v;
}
static u64 h_rbit(u64 v, u32 w) {
    u64 r = 0;
    unsigned bits = w ? 64 : 32;
    for (unsigned i = 0; i < bits; i++)
        if ((v >> i) & 1) r |= 1ULL << (bits - 1 - i);
    return r;
}

/* ---- exits ---- */

static void icount_add(BE *be, u32 n) {
    if (!n) return;                              /* clobbers flags: callers
                                                  * are past their branches */
    alu_rmi(be->e, AL_ADD, RM_M(M_ebp(OFF_ICOUNT)), n);
    alu_rmi(be->e, AL_ADC, RM_M(M_ebp(OFF_ICOUNT + 4)), 0);
}

/* Exit stub: [icount][patch site: mov eax, eid][jmp]. Chained, the mov is a jump
 * to the successor, as long as itself; until then the dispatcher takes the
 * successor's pc from b->exit_pc, by the id. */
static u32 exit_id(const JitEnv *env, const JBlock *b, int slot) {
    return ((u32)(b - env->arena) << 1) | (u32)slot;
}
static void exit_stub(BE *be, int slot, u64 target_pc, u32 icnt) {
    Emit *e = be->e;
    JBlock *b = be->b;
    icount_add(be, icnt);
    b->exit_pc[slot] = target_pc;
    b->exit_off[slot] = (u32)(e->rx - b->code);
    mov_ri(e, EAX, exit_id(be->env, b, slot));
    jmp_to(e, be->env->epilogue_rx);
}

/* ---- thunks and stubs ---- */

int be_available(void) { return 1; }

/* The pool at [esp + FR_REGS] (JRegs); load: from there. */
static void pool_regs(Emit *e, int load) {
    for (int i = 0; i < POOL_N; i++) {
        const Mem m = M_esp(FR_REGS + (s32)offsetof(JRegs, g) + 4 * i);
        if (load) ld_r(e, pool[i], m); else st_r(e, pool[i], m);
    }
}

void be_emit_thunks(Emit *e, JitEnv *env) {
    const u32 self = (u32)(uintptr_t)env;
    env->enter = (u32 (*)(JitEnv *, const u8 *))(uintptr_t)e->rx;
    e8(e, 0x55);                                 /* push ebp */
    e8(e, 0x53);                                 /* push ebx */
    e8(e, 0x56);                                 /* push esi */
    e8(e, 0x57);                                 /* push edi */
    ld_r(e, EAX, M_esp(20));                     /* env */
    ld_r(e, ECX, M_esp(24));                     /* code_rx */
    ld_r(e, EBP, M_reg(EAX, (s32)offsetof(JitEnv, c)));
    alu_ri(e, AL_SUB, ESP_, FR_SIZE);            /* esp now 0 mod 16 */
    op_rm(e, 0xFF, 4, RM_R(ECX));                /* jmp ecx */

    env->jc_miss_rx = e->rx;                     /* edx:eax = the target */
    st_r(e, EAX, M_ebp(OFF_PC));
    st_r(e, EDX, M_ebp(OFF_PC + 4));
    const u8 *none = e->rx;                      /* falls into the epilogue */
    mov_ri(e, EAX, JIT_EXIT_NONE);
    env->epilogue_rx = e->rx;
    alu_ri(e, AL_ADD, ESP_, FR_SIZE);
    e8(e, 0x5F);                                 /* pop edi */
    e8(e, 0x5E);                                 /* pop esi */
    e8(e, 0x5B);                                 /* pop ebx */
    e8(e, 0x5D);                                 /* pop ebp */
    e8(e, 0xC3);                                 /* ret */

    /* eax = the site of an IRO_CALL1: nothing is in the pool there */
    env->call1_rx = e->rx;
    alu_ri(e, AL_SUB, ESP_, 12);
    mov_mi(e, M_esp(0), self);
    st_r(e, EAX, M_esp(4));
    call_c(e, (const void *)jit_call1);
    alu_ri(e, AL_ADD, ESP_, 12);
    op_rr(e, 0x85, EAX, EAX);
    u8 *leave = jcc_fwd(e, CC_NE);
    e8(e, 0xC3);
    fwd_here(e, leave);
    alu_ri(e, AL_ADD, ESP_, 4);                  /* the call here is undone */
    jmp_to(e, none);
    env->last1_rx = e->rx;
    mov_mi(e, M_esp(FR_ARG(0)), self);
    st_r(e, EAX, M_esp(FR_ARG(1)));
    call_c(e, (const void *)jit_call1);
    jmp_to(e, none);

    /* [esp + FR_SITE] = the site; the bus-fault handler resumes ahead of that */
    env->bus_rx = e->rx;
    ld_r(e, EAX, M_abs(self + (u32)offsetof(JitEnv, bus_site)));
    st_r(e, EAX, M_esp(FR_SITE));
    env->site_rx = e->rx;
    pool_regs(e, 0);
    mov_mi(e, M_esp(FR_ARG(0)), self);
    ld_r(e, EAX, M_esp(FR_SITE));
    st_r(e, EAX, M_esp(FR_ARG(1)));
    op_rm(e, 0x8D, EAX, RM_M(M_esp(FR_REGS)));   /* lea */
    st_r(e, EAX, M_esp(FR_ARG(2)));
    call_c(e, (const void *)jit_site);
    pool_regs(e, 1);
    op_rr(e, 0x85, EAX, EAX);
    jcc_to(e, CC_E, none);
    op_rm(e, 0xFF, 4, RM_R(EAX));                /* jmp eax */

    /* edx:eax = the tag, ecx = the entry's offset (emit_probe). A C call keeps
     * the rest of the pool, and ecx has nothing in it there. */
    const u8 *no_page = e->rx;
    alu_ri(e, AL_ADD, ESP_, 4);
    jmp_to(e, env->site_rx);
    for (int store = 0; store < 2; store++) {
        env->miss_rx[store][0] = env->miss_rx[store][1] = e->rx;
        alu_ri(e, AL_SUB, ESP_, 28);             /* jit_refill's 20 bytes */
        st_r(e, EBP, M_esp(0));
        st_r(e, EAX, M_esp(4));
        st_r(e, EDX, M_esp(8));
        st_r(e, ECX, M_esp(12));
        mov_mi(e, M_esp(16), (u32)store);
        call_c(e, (const void *)jit_refill);
        alu_ri(e, AL_ADD, ESP_, 28);
        op_rr(e, 0x85, EAX, EAX);
        jcc_to(e, CC_E, no_page);
        e8(e, 0x48);                             /* dec eax */
        e8(e, 0xC3);
    }
}

/* ---- pair recipes ---- */

typedef struct { int lo, hi; } Pair;

/* Destination registers primed with `a`'s value, so an in-place `op dst, b`
 * computes dst = a OP b. Both are locked for the rest of the op.
 *
 * The caller must have handled dst == b already (by commuting the operands or
 * by routing through scratch): priming would overwrite b's register. */
static Pair prime_pair(BE *be, int d, int a, int w) {
    Pair p;
    p.lo = (d == a) ? mod_hv(be, HV(d, 0)) : def_hv(be, HV(d, 0));
    ra_lock(be, p.lo);
    if (d != a) mov_rs(be->e, p.lo, src_hv(be, HV(a, 0)));
    p.hi = -1;
    if (w) {
        p.hi = (d == a) ? mod_hv(be, HV(d, 1)) : def_hv(be, HV(d, 1));
        ra_lock(be, p.hi);
        if (d != a) mov_rs(be->e, p.hi, src_hv(be, HV(a, 1)));
    }
    return p;
}

/* Finish a 32-bit-wide op: the upper half of the guest register reads zero. */
static void finish32(BE *be, int d, int w) {
    if (!w) set_zero_hv(be, HV(d, 1));
}

/* Commit a pair computed in scratch registers to the destination. */
static void commit_pair(BE *be, int d, int w, int lo, int hi) {
    int dlo = def_hv(be, HV(d, 0));
    ra_lock(be, dlo);
    mov_rr(be->e, dlo, lo);
    if (w) {
        int dhi = def_hv(be, HV(d, 1));
        mov_rr(be->e, dhi, hi);
    } else {
        finish32(be, d, 0);
    }
}

/* dst = a OP b over halves, with the immediate/logical group `n`. Handles
 * dst == b by commuting (commut) or by computing in eax/edx. Returns the
 * result registers so a flag-setting caller can fold Z from them. */
static Pair alu_pair(BE *be, int n, int nhi, int d, int a, int b, int w,
                     int commut) {
    Emit *e = be->e;
    Pair p;
    if (d == b && d != a) {
        if (commut) { int t = a; a = b; b = t; }
        else {
            /* Non-commutative with the destination as the second operand:
             * compute in scratch, then commit. */
            mov_rs(e, EAX, src_hv(be, HV(a, 0)));
            alu_rs(e, n, EAX, src_hv(be, HV(b, 0)));
            if (w) {
                mov_rs(e, EDX, src_hv(be, HV(a, 1)));
                alu_rs(e, nhi, EDX, src_hv(be, HV(b, 1)));
            }
            commit_pair(be, d, w, EAX, EDX);
            p.lo = EAX; p.hi = EDX;
            return p;
        }
    }
    p = prime_pair(be, d, a, w);
    alu_rs(e, n, p.lo, src_hv(be, HV(b, 0)));
    if (w) alu_rs(e, nhi, p.hi, src_hv(be, HV(b, 1)));
    finish32(be, d, w);
    return p;
}

/* The same for an S-form whose destination is XZR: nothing to write, so the
 * result goes to scratch purely for its flags (and for the 64-bit Z). */
static Pair alu_discard(BE *be, int n, int nhi, int a, int b, int w) {
    Emit *e = be->e;
    Pair p = { EAX, EDX };
    mov_rs(e, EAX, src_hv(be, HV(a, 0)));
    alu_rs(e, n, EAX, src_hv(be, HV(b, 0)));
    if (w) {
        mov_rs(e, EDX, src_hv(be, HV(a, 1)));
        alu_rs(e, nhi, EDX, src_hv(be, HV(b, 1)));
    }
    return p;
}

/* dst = a OP imm. */
static Pair alui_pair(BE *be, int n, int nhi, int d, int a, u64 imm, int w) {
    Pair p = prime_pair(be, d, a, w);
    alu_ri(be->e, n, p.lo, (u32)imm);
    if (w) alu_ri(be->e, nhi, p.hi, (u32)(imm >> 32));
    finish32(be, d, w);
    return p;
}
static Pair alui_discard(BE *be, int n, int nhi, int a, u64 imm, int w) {
    Pair p = { EAX, EDX };
    mov_rs(be->e, EAX, src_hv(be, HV(a, 0)));
    alu_ri(be->e, n, EAX, (u32)imm);
    if (w) {
        mov_rs(be->e, EDX, src_hv(be, HV(a, 1)));
        alu_ri(be->e, nhi, EDX, (u32)(imm >> 32));
    }
    return p;
}

/* ---- shifts by a constant amount ---- */

static void shift_imm_pair(BE *be, int op, Pair p, unsigned amt) {
    Emit *e = be->e;
    if (!amt) return;
    switch (op) {
        case IRO_LSLI:
            if (amt < 32) {
                shld_ri(e, p.hi, p.lo, amt);
                shift_ri(e, SH_SHL, p.lo, amt);
            } else {
                mov_rr(e, p.hi, p.lo);
                shift_ri(e, SH_SHL, p.hi, amt - 32);
                mov_ri(e, p.lo, 0);
            }
            break;
        case IRO_LSRI:
            if (amt < 32) {
                shrd_ri(e, p.lo, p.hi, amt);
                shift_ri(e, SH_SHR, p.hi, amt);
            } else {
                mov_rr(e, p.lo, p.hi);
                shift_ri(e, SH_SHR, p.lo, amt - 32);
                mov_ri(e, p.hi, 0);
            }
            break;
        case IRO_ASRI:
            if (amt < 32) {
                shrd_ri(e, p.lo, p.hi, amt);
                shift_ri(e, SH_SAR, p.hi, amt);
            } else {
                mov_rr(e, p.lo, p.hi);
                shift_ri(e, SH_SAR, p.lo, amt - 32);
                shift_ri(e, SH_SAR, p.hi, 31);   /* sign fill */
            }
            break;
        default:                                 /* IRO_RORI */
            if (amt == 32) {
                mov_rr(e, EAX, p.lo);
                mov_rr(e, p.lo, p.hi);
                mov_rr(e, p.hi, EAX);
            } else if (amt < 32) {
                mov_rr(e, EAX, p.lo);
                shrd_ri(e, p.lo, p.hi, amt);
                shrd_ri(e, p.hi, EAX, amt);
            } else {
                unsigned m = amt - 32;           /* rotate 32, then m */
                mov_rr(e, EAX, p.lo);
                mov_rr(e, EDX, p.hi);
                mov_rr(e, p.lo, EDX);
                shrd_ri(e, p.lo, EAX, m);
                mov_rr(e, p.hi, EAX);
                shrd_ri(e, p.hi, EDX, m);
            }
            break;
    }
}

/* ---- memory accesses ---- */

static int fuse_enabled(void) {
    static int v = -1;
    return PROBE_ONCE(v, arm64_getenv("JIT_NOFUSE") == NULL);
}

/* SP-alignment check (SCTLR_EL1.SA/SA0) for an access whose base register is
 * SP, ahead of the access. A test and a branch not taken: with any of the low
 * four bits set, whether the check is on is the runtime's to see
 * (jit_sp_check), which faults or has the access go on. None where the front
 * end found this SP checked already (spok). */
static void emit_spchk(BE *be, const IROp *o) {
    if (!be->spchk || o->a != VREG_SP || o->spok) return;
    Emit *e = be->e;
    const Src sp = src_hv(be, HV(VREG_SP, 0));
    if (sp.kind == S_IMM) return;                /* known, and aligned */
    if (sp.rm.is_reg) {
        mov_rr(e, EAX, sp.rm.reg);
        e8(e, 0xA8);                             /* test al, 15 */
    } else {
        op_rm(e, 0xF6, 0, sp.rm);                /* test byte [home], 15 */
    }
    e8(e, 15);
    u8 *br = jcc_fwd(e, CC_NE);
    out_site(be, br, site_here(be, JS_SPCHK, o));
}

/* The inline D-TLB probe (mem.h) for `span` bytes at a base register's value
 * + off, ecx free. The tag it asks for is the first byte's, 64 bits of it, which take
 * two compares; the entry it asks the last byte's: across a page boundary that
 * is the next page's, which has another. Returns the branch for another tag,
 * the miss stub's, taken with the tag in edx:eax and the entry's offset in ecx.
 * Otherwise, as when the stub returns, eax is the entry's DTLB_ADD, of which
 * the low word is all a host address takes: eax + base + off is the first
 * byte. */
static u8 *emit_probe(BE *be, Src lo, Src hi, u64 off, u32 span, int store) {
    Emit *e = be->e;
    const u32 tlb = (u32)(uintptr_t)be->env->dtlb;
    const u32 tag = tlb + 8 * (store ? DTLB_W : DTLB_R);
    mov_rs(e, EAX, lo);
    mov_rs(e, EDX, hi);
    if (off) {
        alu_ri(e, AL_ADD, EAX, (u32)off);
        alu_ri(e, AL_ADC, EDX, (u32)(off >> 32));
    }
    if (span > 1) op_rm(e, 0x8D, ECX, RM_M(M_eax(span - 1)));   /* lea */
    else          mov_rr(e, ECX, EAX);
    alu_ri(e, AL_OR, EAX, 0xFFF);                /* the tag's low bits, in user mode */
    shift_ri(e, SH_SHR, ECX, 12 - 5);            /* page number times 32 */
    alu_ri(e, AL_AND, ECX, (u32)be->env->c->eng.dtlb_mask << 5);
    op_rm(e, 0x3B, EAX, RM_M(M_reg(ECX, (s32)tag)));
    e8(e, 0x75);                                 /* jne short: to the one below */
    u8 *other = e->rw;
    e8(e, 0);
    op_rm(e, 0x3B, EDX, RM_M(M_reg(ECX, (s32)(tag + 4))));
    if (!e->overflow) *other = (u8)(e->rw - (other + 1));
    u8 *br = jcc_fwd(e, CC_NE);
    ld_r(e, EAX, M_reg(ECX, (s32)(tlb + 8 * DTLB_ADD)));
    return br;
}

/* movups/movq/movss/movd, xmm0 and memory (or edx) */
static void sse_rm(Emit *e, u8 pfx, u8 opc, RM rm) {
    if (pfx) e8(e, pfx);
    op0f_rm(e, opc, 0, rm);
}

/* reg = IRO_LD o's low word at [eax + d], extended as its descriptor says */
static void ld_low(Emit *e, const IROp *o, int reg, u32 d) {
    if (o->cc >= 2) ld_r(e, reg, M_eax(d));
    else op0f_rm(e, (u8)((MDESC_SIGN(o->aux) ? 0xBE : 0xB6) | o->cc), reg,
                 RM_M(M_eax(d)));                /* movsx, movzx */
}
/* One word, or byte, or half of one, of a store: guest half hv to [eax + d].
 * By way of edx where it is in memory, and where it is a byte in a register
 * that has none of its own. */
static void st_half(BE *be, unsigned szlog, int hv, u32 d) {
    Emit *e = be->e;
    const Src s = src_hv(be, hv);
    int r = EDX;
    if (s.kind == S_IMM) {
        if (szlog == 1) { mov_mi16(e, M_eax(d), 0); return; }
        if (szlog >= 2) { mov_mi(e, M_eax(d), 0); return; }
        op_rm(e, 0xC6, 0, RM_M(M_eax(d)));       /* mov byte [m], imm8 */
        e8(e, 0);
        return;
    }
    if (s.rm.is_reg && (szlog || s.rm.reg < ESP_)) r = s.rm.reg;
    else mov_rs(e, EDX, s);
    if (szlog == 1) e8(e, 0x66);
    op_rm(e, szlog ? 0x89 : 0x88, r, RM_M(M_eax(d)));
}

/* The access o at [eax + d], ecx and edx free; a load's result goes to lo and
 * hi (-1: it has none, the half is zero), or, lo < 0, to the register's home. A
 * load of 64 bits is two, and the second can fault: into its own base register
 * it writes nothing before it has both, the site needing the base again. */
static void emit_access(BE *be, const IROp *o, u32 d, int lo, int hi) {
    Emit *e = be->e;
    const unsigned szlog = o->cc;
    const Mem v = M_ebp(OFF_V(MDESC_RT(o->aux)));
    switch (o->op) {
        case IRO_ST:
            st_half(be, szlog, HV(o->b, 0), d);
            if (szlog == 3) st_half(be, 2, HV(o->b, 1), d + 4);
            break;
        case IRO_LD:
            if (lo >= 0) {
                const int first = szlog == 3 && o->dst == o->a ? EDX : lo;
                ld_low(e, o, first, d);
                if (szlog == 3) {
                    ld_r(e, hi, M_eax(d + 4));
                    mov_rr(e, lo, first);
                } else if (hi >= 0) {            /* the sign */
                    mov_rr(e, hi, lo);
                    shift_ri(e, SH_SAR, hi, 31);
                }
                break;
            }
            ld_low(e, o, EDX, d);
            if (szlog == 3) ld_r(e, ECX, M_eax(d + 4));
            if (o->dst == VREG_ZERO) break;      /* it was only to be made */
            st_r(e, EDX, hv_home(be, HV(o->dst, 0)));
            if (szlog == 3) {
                st_r(e, ECX, hv_home(be, HV(o->dst, 1)));
            } else if (o->w && MDESC_SIGN(o->aux)) {
                shift_ri(e, SH_SAR, EDX, 31);
                st_r(e, EDX, hv_home(be, HV(o->dst, 1)));
            } else {
                mov_mi(e, hv_home(be, HV(o->dst, 1)), 0);
            }
            break;
        case IRO_LDV:                            /* what is above it is cleared */
            if (szlog == 4)      sse_rm(e, 0, 0x10, RM_M(M_eax(d)));
            else if (szlog == 3) sse_rm(e, 0xF3, 0x7E, RM_M(M_eax(d)));
            else if (szlog == 2) sse_rm(e, 0xF3, 0x10, RM_M(M_eax(d)));
            else {
                op0f_rm(e, (u8)(0xB6 | szlog), EDX, RM_M(M_eax(d)));
                sse_rm(e, 0x66, 0x6E, RM_R(EDX));
            }
            sse_rm(e, 0, 0x11, RM_M(v));
            break;
        default:                                 /* IRO_STV */
            if (szlog == 4) {
                sse_rm(e, 0, 0x10, RM_M(v));
                sse_rm(e, 0, 0x11, RM_M(M_eax(d)));
            } else if (szlog == 3) {
                sse_rm(e, 0xF3, 0x7E, RM_M(v));
                sse_rm(e, 0x66, 0xD6, RM_M(M_eax(d)));
            } else {
                ld_r(e, EDX, v);
                if (szlog == 1) e8(e, 0x66);
                op_rm(e, szlog ? 0x89 : 0x88, EDX, RM_M(M_eax(d)));
            }
            break;
    }
}

/* The k accesses ops[i..i+k): one, or a run off one base (jit_mem_run_len:
 * LDP and STP, DC ZVA's stores, a prologue's), behind one probe for all the
 * bytes they span, which matters more here than on a 64-bit host, whose probe
 * is shorter.
 *
 * One load goes straight to its register, or two, which it has from before the
 * probe, so that the site, which reads registers back from where the runtime
 * put them, and the common case end alike. A run can load eight, more than
 * there are: those go to their homes, which is where the runtime's go, and
 * what the allocator had of them is dropped.
 *
 * A site re-runs its accesses from the first, each with its own pc. After a
 * host fault at a later load of a run that repeats loads already made, whose
 * registers' values from before are gone; it only shows if the first then
 * faults as well, its page gone too since. */
static void emit_mem(BE *be, const IRBlock *ir, int i, int k) {
    Emit *e = be->e;
    const IROp *o = &ir->ops[i];
    const int store = o->op == IRO_ST || o->op == IRO_STV;
    const int one = k == 1 && o->op == IRO_LD && o->dst != VREG_ZERO;
    int lo = -1, hi = -1;

    s64 first = (s64)o->imm, end = first;
    for (int t = 0; t < k; t++) {
        const s64 at = (s64)o[t].imm, past = at + (s64)(1u << o[t].cc);
        if (at < first) first = at;
        if (past > end) end = past;
    }

    emit_spchk(be, o);
    free_ecx(be);                                /* the probe's */
    ra_lock(be, ECX);
    /* The base register can be the load's own (ldr x0, [x0]): a half of it that
     * is given a register here has its value at home, not in there. Each is
     * looked at when its turn comes: the low one's can cost the high one its. */
    int lo_home = 0, hi_home = 0;
    if (one) {
        lo_home = o->dst == o->a && be->h[HV(o->dst, 0)] < 0;
        lo = ra_map_clean(be, HV(o->dst, 0));
        ra_lock(be, lo);
        if (o->cc == 3 || (o->w && MDESC_SIGN(o->aux))) {
            hi_home = o->dst == o->a && be->h[HV(o->dst, 1)] < 0;
            hi = ra_map_clean(be, HV(o->dst, 1));
        }
    }
    const Src blo = (lo_home ? src_home : src_hv)(be, HV(o->a, 0));
    const Src bhi = (hi_home ? src_home : src_hv)(be, HV(o->a, 1));
    JSite *s = jit_site_mem(be->env, o, k);
    site_regs(be, s);

    if (UNLIKELY(be->env->slowmem)) {
        out_site(be, jmp_fwd(e), s);
        s->fast = s->done = cache_off(be);
    } else {
        u8 *br = emit_probe(be, blo, bhi, (u64)first, (u32)(end - first), store);
        out_add(be, br, s, be->env->miss_rx[store][0]);
        s->fast = cache_off(be);
        if (blo.kind != S_IMM) alu_rs(e, AL_ADD, EAX, blo);
        for (int t = 0; t < k; t++)              /* mod 2^32, as host addresses are */
            emit_access(be, &o[t], (u32)o[t].imm, lo, hi);
        s->done = cache_off(be);
    }
    if (one) {
        be->zero[HV(o->dst, 0)] = 0;
        be->dirty[HV(o->dst, 0)] = 1;
        if (hi >= 0) {
            be->zero[HV(o->dst, 1)] = 0;
            be->dirty[HV(o->dst, 1)] = 1;
        } else {
            set_zero_hv(be, HV(o->dst, 1));
        }
    } else if (o->op == IRO_LD) {
        for (int t = 0; t < k; t++) inval_v(be, o[t].dst);
    }
}

/* ---- one guest instruction through the interpreter ----
 * IRO_CALL1, and IRO_ATOMIC, which this backend does not inline: excluded from
 * IRBlock.ninsns, it is counted by the jit_exec1 that runs it. */
static void emit_call1(BE *be, const IROp *o) {
    Emit *e = be->e;
    sync_all(be);
    inval_all(be);
    const JSite *s = site_here(be, JS_CALL, o);
    mov_ri(e, EAX, (u32)(s - be->env->sites));
    if (o->op == IRO_CALL1 && o->w)     /* (an atomic's w is its width) */
        jmp_to(e, be->env->last1_rx);
    else
        call_to(e, be->env->call1_rx);
}

/* ---- block body ---- */

static int emit_op(BE *be, const IRBlock *ir, int i);

int be_emit_block(Emit *e, JitEnv *env, JBlock *b, const struct IRBlock *ir) {
    BE be;
    memset(&be, 0, sizeof be);
    be.e = e;
    be.env = env;
    be.b = b;
    be.spchk = ir->spchk;
    for (int hv = 0; hv < NHV; hv++) be.h[hv] = -1;
    for (int h = 0; h < HREG_N; h++) be.r2v[h] = NHV;
    b->exit_pc[0] = b->exit_pc[1] = ~0ULL;
    b->exit_off[0] = b->exit_off[1] = 0;
    b->patched[0] = b->patched[1] = 0;
    b->in_head = ~0u;

    /* Safepoint: the hot entry is cmp+jcc and the exit body sits after the
     * block's last op. It says which block it left at the entry of, for the
     * dispatcher to set c->pc, which no jump from block to block does. */
    alu_rmi(e, AL_CMP, RM_M(M_abs(env_abs(&be, offsetof(JitEnv, interrupt)))), 0);
    u8 *cold = jcc_fwd(e, CC_NE);

    for (int k = 0; k < ir->n && !e->overflow; ) {
        ra_unlock_all(&be);
        k += emit_op(&be, ir, k);
    }

    if (e->overflow) return -1;
    emit_outs(&be);
    fwd_here(e, cold);
    mov_ri(e, EAX, JIT_EXIT_ENTRY | (u32)(b - env->arena));
    jmp_to(e, env->epilogue_rx);
    return e->overflow ? -1 : 0;
}

/* Emits ir->ops[i]; returns how many IR ops were consumed (a terminal
 * conditional branch consumes its paired fallthrough IRO_JMP). */
static int emit_op(BE *be, const IRBlock *ir, int i) {
    Emit *e = be->e;
    const IROp *o = &ir->ops[i];
    int w = o->w;

    switch (o->op) {
        case IRO_NOP:
            break;

        case IRO_MOVI: {
            u64 imm = w ? o->imm : (u32)o->imm;
            if ((u32)imm) mov_ri(e, def_hv(be, HV(o->dst, 0)), (u32)imm);
            else set_zero_hv(be, HV(o->dst, 0));
            if (w && (u32)(imm >> 32))
                mov_ri(e, def_hv(be, HV(o->dst, 1)), (u32)(imm >> 32));
            else
                set_zero_hv(be, HV(o->dst, 1));
            break;
        }
        case IRO_MOV: {
            if (o->dst != o->a) {
                int dlo = def_hv(be, HV(o->dst, 0));
                ra_lock(be, dlo);
                mov_rs(e, dlo, src_hv(be, HV(o->a, 0)));
                if (w) mov_rs(e, def_hv(be, HV(o->dst, 1)),
                              src_hv(be, HV(o->a, 1)));
            }
            finish32(be, o->dst, w);
            break;
        }
        case IRO_MOVK: {                          /* dst == a; insert imm16 */
            unsigned sh = o->cc;
            int half = (sh >= 32);
            Pair p = prime_pair(be, o->dst, o->a, w || half);
            int r = half ? p.hi : p.lo;
            alu_ri(e, AL_AND, r, (u32)~(0xffffu << (sh & 31)));
            u32 part = (u32)(o->imm >> (32 * half));
            if (part) alu_ri(e, AL_OR, r, part);
            finish32(be, o->dst, w);
            break;
        }

        /* ---- register ALU ---- */
        case IRO_ADD: alu_pair(be, AL_ADD, AL_ADC, o->dst, o->a, o->b, w, 1); break;
        case IRO_SUB: alu_pair(be, AL_SUB, AL_SBB, o->dst, o->a, o->b, w, 0); break;
        case IRO_AND: alu_pair(be, AL_AND, AL_AND, o->dst, o->a, o->b, w, 1); break;
        case IRO_ORR: alu_pair(be, AL_OR,  AL_OR,  o->dst, o->a, o->b, w, 1); break;
        case IRO_EOR: alu_pair(be, AL_XOR, AL_XOR, o->dst, o->a, o->b, w, 1); break;

        case IRO_BIC: case IRO_ORN: case IRO_EON: {
            /* dst = a OP ~b. b is complemented into scratch FIRST, which also
             * settles the dst == b case: nothing reads b afterwards. */
            int n = o->op == IRO_BIC ? AL_AND : o->op == IRO_ORN ? AL_OR : AL_XOR;
            mov_rs(e, EAX, src_hv(be, HV(o->b, 0)));
            unop_rm(e, 2, RM_R(EAX));            /* not eax */
            if (w) {
                mov_rs(e, EDX, src_hv(be, HV(o->b, 1)));
                unop_rm(e, 2, RM_R(EDX));
            }
            Pair p = prime_pair(be, o->dst, o->a, w);
            op_rr(e, (u8)(0x03 + 8 * n), p.lo, EAX);
            if (w) op_rr(e, (u8)(0x03 + 8 * n), p.hi, EDX);
            finish32(be, o->dst, w);
            break;
        }

        case IRO_ADDS: case IRO_SUBS: case IRO_ANDS: {
            int n = o->op == IRO_ADDS ? AL_ADD : o->op == IRO_SUBS ? AL_SUB : AL_AND;
            int nhi = o->op == IRO_ADDS ? AL_ADC : o->op == IRO_SUBS ? AL_SBB : AL_AND;
            int kind = o->op == IRO_ADDS ? FK_ADD
                     : o->op == IRO_SUBS ? FK_SUB : FK_LOGIC;
            int commut = (o->op != IRO_SUBS);
            Pair p;
            if (o->dst == VREG_ZERO)
                p = alu_discard(be, n, nhi, o->a, o->b, w);
            else
                p = alu_pair(be, n, nhi, o->dst, o->a, o->b, w, commut);
            if (!o->flags_dead) emit_flags(be, kind, w, p.lo, p.hi);
            break;
        }
        case IRO_BICS: {
            mov_rs(e, EAX, src_hv(be, HV(o->b, 0)));
            unop_rm(e, 2, RM_R(EAX));
            if (w) {
                mov_rs(e, EDX, src_hv(be, HV(o->b, 1)));
                unop_rm(e, 2, RM_R(EDX));
            }
            Pair p;
            if (o->dst == VREG_ZERO) {
                p.lo = EAX; p.hi = EDX;
                alu_rs(e, AL_AND, EAX, src_hv(be, HV(o->a, 0)));
                if (w) alu_rs(e, AL_AND, EDX, src_hv(be, HV(o->a, 1)));
            } else {
                p = prime_pair(be, o->dst, o->a, w);
                op_rr(e, 0x23, p.lo, EAX);
                if (w) op_rr(e, 0x23, p.hi, EDX);
                finish32(be, o->dst, w);
            }
            if (!o->flags_dead) emit_flags(be, FK_LOGIC, w, p.lo, p.hi);
            break;
        }

        case IRO_ADC: case IRO_SBC: case IRO_ADCS: case IRO_SBCS: {
            int sbc  = (o->op == IRO_SBC || o->op == IRO_SBCS);
            int setf = (o->op == IRO_ADCS || o->op == IRO_SBCS);
            int n = sbc ? AL_SBB : AL_ADC;
            if (setf && o->flags_dead && o->dst == VREG_ZERO) break;
            /* The pair form of a three-input add is just adc/adc (sbb/sbb)
             * with CF seeded from the guest C: the low half's carry-out feeds
             * the high half exactly as the guest's single 64-bit op would. */
            Pair p;
            int scratch = (o->dst == VREG_ZERO) ||
                          (o->dst == o->b && o->dst != o->a);
            if (scratch) {
                p.lo = EAX; p.hi = EDX;
                mov_rs(e, EAX, src_hv(be, HV(o->a, 0)));
                if (w) mov_rs(e, EDX, src_hv(be, HV(o->a, 1)));
            } else {
                p = prime_pair(be, o->dst, o->a, w);
            }
            Src blo = src_hv(be, HV(o->b, 0));
            Src bhi = w ? src_hv(be, HV(o->b, 1)) : blo;
            /* CF = guest C, read straight out of the architectural word — bt
             * takes a memory operand, so the seed costs no register. ARM SBC
             * is a + ~b + C, which is x86 sbb with CF = !C. Only flag-safe
             * moves may follow before the adc that consumes it, and every
             * allocator action above emits exactly those. */
            e8(e, 0x0F); e8(e, 0xBA);
            modrm_rm(e, 4, RM_M(M_ebp(OFF_NZCV)));
            e8(e, 29);
            if (sbc) e8(e, 0xF5);                /* cmc */
            alu_rs(e, n, p.lo, blo);
            if (w) alu_rs(e, n, p.hi, bhi);
            if (!scratch) finish32(be, o->dst, w);
            else if (o->dst != VREG_ZERO) commit_pair(be, o->dst, w, EAX, EDX);
            if (setf && !o->flags_dead)
                emit_flags(be, sbc ? FK_SUB : FK_ADD, w, p.lo, p.hi);
            break;
        }

        case IRO_ADDI: case IRO_SUBI: case IRO_ANDI: case IRO_ORRI:
        case IRO_EORI: {
            int n = o->op == IRO_ADDI ? AL_ADD : o->op == IRO_SUBI ? AL_SUB
                  : o->op == IRO_ANDI ? AL_AND : o->op == IRO_ORRI ? AL_OR
                                                                   : AL_XOR;
            int nhi = o->op == IRO_ADDI ? AL_ADC : o->op == IRO_SUBI ? AL_SBB : n;
            u64 imm = w ? o->imm : (u32)o->imm;
            if (o->op == IRO_ANDI && w && (u32)(imm >> 32) == 0) {
                /* AND that clears the whole upper half: prime the low half
                 * only and record the zero. */
                Pair p = prime_pair(be, o->dst, o->a, 0);
                alu_ri(e, AL_AND, p.lo, (u32)imm);
                set_zero_hv(be, HV(o->dst, 1));
                break;
            }
            alui_pair(be, n, nhi, o->dst, o->a, imm, w);
            break;
        }
        case IRO_ADDIS: case IRO_SUBIS: case IRO_ANDIS: {
            int n = o->op == IRO_ADDIS ? AL_ADD : o->op == IRO_SUBIS ? AL_SUB : AL_AND;
            int nhi = o->op == IRO_ADDIS ? AL_ADC : o->op == IRO_SUBIS ? AL_SBB : AL_AND;
            int kind = o->op == IRO_ADDIS ? FK_ADD
                     : o->op == IRO_SUBIS ? FK_SUB : FK_LOGIC;
            u64 imm = w ? o->imm : (u32)o->imm;
            Pair p;
            if (o->dst == VREG_ZERO) p = alui_discard(be, n, nhi, o->a, imm, w);
            else                     p = alui_pair(be, n, nhi, o->dst, o->a, imm, w);
            if (!o->flags_dead) emit_flags(be, kind, w, p.lo, p.hi);
            break;
        }

        /* ---- shifts ---- */
        case IRO_LSLI: case IRO_LSRI: case IRO_ASRI: case IRO_RORI: {
            if (!w) {
                static const u8 n32[] = { SH_SHL, SH_SHR, SH_SAR, SH_ROR };
                Pair p = prime_pair(be, o->dst, o->a, 0);
                shift_ri(e, n32[o->op - IRO_LSLI], p.lo, (unsigned)o->imm);
                finish32(be, o->dst, 0);
                break;
            }
            Pair p = prime_pair(be, o->dst, o->a, 1);
            shift_imm_pair(be, o->op, p, (unsigned)o->imm);
            break;
        }
        case IRO_SXT: {
            Pair p = prime_pair(be, o->dst, o->a, 0);
            if (o->imm < 32) {                    /* by way of al: esi has none */
                mov_rr(e, EAX, p.lo);
                op0f_rm(e, o->imm == 8 ? 0xBE : 0xBF, p.lo, RM_R(EAX));
            }
            if (w) {
                int hi = def_hv(be, HV(o->dst, 1));
                mov_rr(e, hi, p.lo);
                shift_ri(e, SH_SAR, hi, 31);
            }
            finish32(be, o->dst, w);
            break;
        }
        case IRO_LSLV: case IRO_LSRV: case IRO_ASRV: case IRO_RORV: {
            if (!w) {
                static const u8 n32[] = { SH_SHL, SH_SHR, SH_SAR, SH_ROR };
                free_ecx(be);
                mov_rs(e, ECX, src_hv(be, HV(o->b, 0)));
                ra_lock(be, ECX);
                Pair p = prime_pair(be, o->dst, o->a, 0);
                shift_cl(e, n32[o->op - IRO_LSLV], p.lo);
                finish32(be, o->dst, 0);
                break;
            }
            static const void *const fn[] = { (const void *)h_lsl64,
                                              (const void *)h_lsr64,
                                              (const void *)h_asr64,
                                              (const void *)h_ror64 };
            free_ecx(be);
            arg_hv64(be, 0, o->a);
            Src s = src_hv(be, HV(o->b, 0));
            if (s.kind == S_IMM) arg_imm(be, 2, s.imm);
            else { mov_rs(e, EAX, s); st_r(e, EAX, M_esp(FR_ARG(2))); }
            call_c(e, fn[o->op - IRO_LSLV]);
            commit_pair(be, o->dst, 1, EAX, EDX);
            break;
        }
        case IRO_EXTR: {
            unsigned amt = (unsigned)o->imm;
            if (!w) {
                RM ah = src_rm(be, HV(o->a, 0), EDX);
                mov_rs(e, EAX, src_hv(be, HV(o->b, 0)));
                if (amt) {
                    if (!ah.is_reg) { op_rm(e, 0x8B, EDX, ah); ah = RM_R(EDX); }
                    shrd_ri(e, EAX, ah.reg, amt);
                }
                commit_pair(be, o->dst, 0, EAX, EDX);
                break;
            }
            /* 128-bit funnel of (a:b) >> amt, low 64 bits. Every case is two
             * shrd's whose sources are one word apart; the finished low word
             * parks in the frame while the high one is built. */
            if (!amt) {
                mov_rs(e, EAX, src_hv(be, HV(o->b, 0)));
                mov_rs(e, EDX, src_hv(be, HV(o->b, 1)));
            } else if (amt < 32) {
                mov_rs(e, EAX, src_hv(be, HV(o->b, 0)));
                mov_rs(e, EDX, src_hv(be, HV(o->b, 1)));
                shrd_ri(e, EAX, EDX, amt);       /* low = shrd(b_lo, b_hi) */
                st_r(e, EAX, M_esp(FR_S(0)));
                mov_rs(e, EAX, src_hv(be, HV(o->a, 0)));
                shrd_ri(e, EDX, EAX, amt);       /* high = shrd(b_hi, a_lo) */
                ld_r(e, EAX, M_esp(FR_S(0)));
            } else if (amt == 32) {
                mov_rs(e, EAX, src_hv(be, HV(o->b, 1)));
                mov_rs(e, EDX, src_hv(be, HV(o->a, 0)));
            } else {
                unsigned m = amt - 32;
                mov_rs(e, EAX, src_hv(be, HV(o->b, 1)));
                mov_rs(e, EDX, src_hv(be, HV(o->a, 0)));
                shrd_ri(e, EAX, EDX, m);         /* low = shrd(b_hi, a_lo) */
                st_r(e, EAX, M_esp(FR_S(0)));
                mov_rs(e, EAX, src_hv(be, HV(o->a, 1)));
                shrd_ri(e, EDX, EAX, m);         /* high = shrd(a_lo, a_hi) */
                ld_r(e, EAX, M_esp(FR_S(0)));
            }
            commit_pair(be, o->dst, 1, EAX, EDX);
            break;
        }

        /* ---- multiply / divide ---- */
        case IRO_MADD: case IRO_MSUB: {
            int sub = (o->op == IRO_MSUB);
            if (!w) {
                mov_rs(e, EAX, src_hv(be, HV(o->a, 0)));
                op0f_rm(e, 0xAF, EAX, src_rm(be, HV(o->b, 0), EDX));
                if (o->cc != VREG_ZERO) {
                    if (sub) {
                        mov_rs(e, EDX, src_hv(be, HV(o->cc, 0)));
                        op_rr(e, 0x2B, EDX, EAX);        /* edx -= eax */
                        mov_rr(e, EAX, EDX);
                    } else {
                        alu_rs(e, AL_ADD, EAX, src_hv(be, HV(o->cc, 0)));
                    }
                } else if (sub) {
                    unop_rm(e, 3, RM_R(EAX));            /* neg */
                }
                commit_pair(be, o->dst, 0, EAX, EDX);
                break;
            }
            /* 64x64 low product: al*bl, plus the two cross terms in the high
             * word. mul writes edx:eax, so the partials live in the frame. */
            free_ecx(be);
            mov_rs(e, EAX, src_hv(be, HV(o->a, 0)));
            unop_rm(e, 4, src_rm(be, HV(o->b, 0), ECX)); /* mul: edx:eax */
            st_r(e, EAX, M_esp(FR_S(0)));
            st_r(e, EDX, M_esp(FR_S(1)));
            mov_rs(e, EAX, src_hv(be, HV(o->a, 0)));
            op0f_rm(e, 0xAF, EAX, src_rm(be, HV(o->b, 1), ECX));
            op_rm(e, 0x01, EAX, RM_M(M_esp(FR_S(1))));   /* [S1] += eax */
            mov_rs(e, EAX, src_hv(be, HV(o->a, 1)));
            op0f_rm(e, 0xAF, EAX, src_rm(be, HV(o->b, 0), ECX));
            op_rm(e, 0x01, EAX, RM_M(M_esp(FR_S(1))));
            ld_r(e, EAX, M_esp(FR_S(0)));
            ld_r(e, EDX, M_esp(FR_S(1)));
            if (o->cc != VREG_ZERO) {
                if (sub) {                               /* Ra - a*b */
                    st_r(e, EAX, M_esp(FR_S(0)));
                    st_r(e, EDX, M_esp(FR_S(1)));
                    mov_rs(e, EAX, src_hv(be, HV(o->cc, 0)));
                    mov_rs(e, EDX, src_hv(be, HV(o->cc, 1)));
                    op_rm(e, 0x2B, EAX, RM_M(M_esp(FR_S(0))));
                    op_rm(e, 0x1B, EDX, RM_M(M_esp(FR_S(1))));
                } else {
                    alu_rs(e, AL_ADD, EAX, src_hv(be, HV(o->cc, 0)));
                    alu_rs(e, AL_ADC, EDX, src_hv(be, HV(o->cc, 1)));
                }
            } else if (sub) {                            /* 0 - a*b */
                unop_rm(e, 2, RM_R(EAX));                /* not eax */
                unop_rm(e, 2, RM_R(EDX));
                alu_ri(e, AL_ADD, EAX, 1);
                alu_ri(e, AL_ADC, EDX, 0);
            }
            commit_pair(be, o->dst, 1, EAX, EDX);
            break;
        }
        case IRO_SMADDL: case IRO_SMSUBL: case IRO_UMADDL: case IRO_UMSUBL: {
            int sign = (o->op == IRO_SMADDL || o->op == IRO_SMSUBL);
            int sub  = (o->op == IRO_SMSUBL || o->op == IRO_UMSUBL);
            free_ecx(be);
            mov_rs(e, EAX, src_hv(be, HV(o->a, 0)));
            unop_rm(e, sign ? 5 : 4, src_rm(be, HV(o->b, 0), ECX));  /* imul/mul */
            if (o->cc != VREG_ZERO) {
                if (sub) {
                    st_r(e, EAX, M_esp(FR_S(0)));
                    st_r(e, EDX, M_esp(FR_S(1)));
                    mov_rs(e, EAX, src_hv(be, HV(o->cc, 0)));
                    mov_rs(e, EDX, src_hv(be, HV(o->cc, 1)));
                    op_rm(e, 0x2B, EAX, RM_M(M_esp(FR_S(0))));
                    op_rm(e, 0x1B, EDX, RM_M(M_esp(FR_S(1))));
                } else {
                    alu_rs(e, AL_ADD, EAX, src_hv(be, HV(o->cc, 0)));
                    alu_rs(e, AL_ADC, EDX, src_hv(be, HV(o->cc, 1)));
                }
            } else if (sub) {
                unop_rm(e, 2, RM_R(EAX));
                unop_rm(e, 2, RM_R(EDX));
                alu_ri(e, AL_ADD, EAX, 1);
                alu_ri(e, AL_ADC, EDX, 0);
            }
            commit_pair(be, o->dst, 1, EAX, EDX);
            break;
        }
        case IRO_SMULH: case IRO_UMULH: {
            free_ecx(be);
            arg_hv64(be, 0, o->a);
            arg_hv64(be, 2, o->b);
            call_c(e, o->op == IRO_SMULH ? (const void *)h_smulh
                                         : (const void *)h_umulh);
            commit_pair(be, o->dst, 1, EAX, EDX);
            break;
        }
        case IRO_UDIV: case IRO_SDIV: {
            free_ecx(be);
            arg_hv64(be, 0, o->a);
            arg_hv64(be, 2, o->b);
            call_c(e, o->op == IRO_UDIV
                          ? (w ? (const void *)h_udiv64 : (const void *)h_udiv32)
                          : (w ? (const void *)h_sdiv64 : (const void *)h_sdiv32));
            commit_pair(be, o->dst, w, EAX, EDX);
            break;
        }

        case IRO_CLZ: {
            /* bsr gives the index of the highest set bit and ZF for "none".
             * The result is built in eax so a dst == a overlap cannot lose a
             * source word between the two halves. */
            u8 *have_hi = NULL;
            if (w) {
                op0f_rm(e, 0xBD, EAX, src_rm(be, HV(o->a, 1), EDX));
                have_hi = jcc_fwd(e, CC_NE);     /* the count is in the high
                                                  * word: 31 - index */
            }
            op0f_rm(e, 0xBD, EAX, src_rm(be, HV(o->a, 0), EDX));
            u8 *none = jcc_fwd(e, CC_E);
            alu_ri(e, AL_XOR, EAX, 31);
            if (w) alu_ri(e, AL_ADD, EAX, 32);   /* plus the empty high word */
            u8 *done = jmp_fwd(e);
            fwd_here(e, none);
            mov_ri(e, EAX, w ? 64 : 32);
            u8 *done2 = w ? jmp_fwd(e) : NULL;
            if (w) {
                fwd_here(e, have_hi);
                alu_ri(e, AL_XOR, EAX, 31);
            }
            fwd_here(e, done);
            fwd_here(e, done2);
            commit_pair(be, o->dst, 0, EAX, EDX);   /* 0..64 fits the low word */
            break;
        }
        case IRO_REV64: case IRO_REV32: {
            if (o->op == IRO_REV32) {             /* bswap32, zero-extended */
                Pair p = prime_pair(be, o->dst, o->a, 0);
                e8(e, 0x0F); e8(e, (u8)(0xC8 | (p.lo & 7)));
                finish32(be, o->dst, 0);
                break;
            }
            mov_rs(e, EAX, src_hv(be, HV(o->a, 0)));
            mov_rs(e, EDX, src_hv(be, HV(o->a, 1)));
            e8(e, 0x0F); e8(e, (u8)(0xC8 | EAX));
            e8(e, 0x0F); e8(e, (u8)(0xC8 | EDX));
            commit_pair(be, o->dst, 1, EDX, EAX); /* and swap the words */
            break;
        }
        case IRO_RBIT: {
            free_ecx(be);
            arg_hv64(be, 0, o->a);
            arg_imm(be, 2, (u32)w);
            call_c(e, (const void *)h_rbit);
            commit_pair(be, o->dst, w, EAX, EDX);
            break;
        }

        case IRO_CSEL: case IRO_CSINC: case IRO_CSINV: case IRO_CSNEG: {
            /* Both arms compute into scratch and the result is committed after
             * they merge. That settles two things at once: no allocator action
             * happens inside a conditional region (the two runtime paths have
             * to agree on where every value lives), and a destination that is
             * also a source — `csel x3, x3, x2` — cannot have its own register
             * claimed before the value has been read. */
            int cc = cond_setup(be, o->cc);
            Src alo = src_hv(be, HV(o->a, 0)), ahi = src_hv(be, HV(o->a, 1));
            Src blo = src_hv(be, HV(o->b, 0)), bhi = src_hv(be, HV(o->b, 1));
            u8 *taken = NULL, *end = NULL;
            if (cc != CC_ALWAYS && cc != CC_NEVER) taken = jcc_fwd(e, cc);
            if (cc != CC_ALWAYS) {                /* result = f(b) */
                mov_rs(e, EAX, blo);
                if (w) mov_rs(e, EDX, bhi);
                if (o->op == IRO_CSINV || o->op == IRO_CSNEG) {
                    unop_rm(e, 2, RM_R(EAX));
                    if (w) unop_rm(e, 2, RM_R(EDX));
                }
                if (o->op == IRO_CSINC || o->op == IRO_CSNEG) {
                    alu_ri(e, AL_ADD, EAX, 1);
                    if (w) alu_ri(e, AL_ADC, EDX, 0);
                }
            }
            if (cc != CC_ALWAYS && cc != CC_NEVER) {
                end = jmp_fwd(e);
                fwd_here(e, taken);
            }
            if (cc != CC_NEVER) {                 /* result = a */
                mov_rs(e, EAX, alo);
                if (w) mov_rs(e, EDX, ahi);
            }
            fwd_here(e, end);
            commit_pair(be, o->dst, w, EAX, EDX);
            break;
        }

        case IRO_CCMPR: case IRO_CCMNR: case IRO_CCMPI: case IRO_CCMNI: {
            int is_imm = (o->op == IRO_CCMPI || o->op == IRO_CCMNI);
            int is_cmn = (o->op == IRO_CCMNR || o->op == IRO_CCMNI);
            int cc = cond_setup(be, o->cc);
            u8 *els = NULL, *end = NULL;
            if (cc == CC_NEVER) {
                mov_mi(e, M_ebp(OFF_NZCV), o->aux);
                break;
            }
            /* The compare arm computes into scratch only; both arms leave the
             * allocator exactly as they found it. */
            Src alo = src_hv(be, HV(o->a, 0)), ahi = src_hv(be, HV(o->a, 1));
            Src blo = is_imm ? alo : src_hv(be, HV(o->b, 0));
            Src bhi = is_imm ? alo : src_hv(be, HV(o->b, 1));
            if (cc != CC_ALWAYS) els = jcc_fwd(e, cc ^ 1);
            mov_rs(e, EAX, alo);
            if (is_imm) alu_ri(e, is_cmn ? AL_ADD : AL_SUB, EAX, (u32)o->imm);
            else        alu_rs(e, is_cmn ? AL_ADD : AL_SUB, EAX, blo);
            if (w) {
                mov_rs(e, EDX, ahi);
                if (is_imm) alu_ri(e, is_cmn ? AL_ADC : AL_SBB, EDX,
                                   (u32)(o->imm >> 32));
                else        alu_rs(e, is_cmn ? AL_ADC : AL_SBB, EDX, bhi);
            }
            emit_flags(be, is_cmn ? FK_ADD : FK_SUB, w, EAX, EDX);
            if (cc != CC_ALWAYS) {
                end = jmp_fwd(e);
                fwd_here(e, els);
                mov_mi(e, M_ebp(OFF_NZCV), o->aux);
                fwd_here(e, end);
            }
            break;
        }

        /* ---- terminals ---- */
        case IRO_JMP:
            sync_all(be);
            exit_stub(be, 0, o->imm, o->icnt);
            break;
        case IRO_BCOND: {
            sync_all(be);
            int cc = cond_setup(be, o->cc);
            const IROp *nxt = &ir->ops[i + 1];
            if (cc == CC_ALWAYS) { exit_stub(be, 0, o->imm, o->icnt); return 2; }
            if (cc == CC_NEVER)  { exit_stub(be, 0, nxt->imm, nxt->icnt); return 2; }
            u8 *taken = jcc_fwd(e, cc);
            exit_stub(be, 1, nxt->imm, nxt->icnt);
            fwd_here(e, taken);
            exit_stub(be, 0, o->imm, o->icnt);
            return 2;
        }
        case IRO_CBZ: case IRO_CBNZ: {
            sync_all(be);
            Src lo = src_hv(be, HV(o->a, 0));
            if (lo.kind == S_IMM) {               /* register reads zero */
                mov_ri(e, EAX, 0);
                lo.kind = S_RM; lo.rm = RM_R(EAX);
            }
            if (w) {
                mov_rs(e, EAX, lo);
                alu_rs(e, AL_OR, EAX, src_hv(be, HV(o->a, 1)));
            } else if (lo.rm.is_reg) {
                op_rr(e, 0x85, lo.rm.reg, lo.rm.reg);      /* test r, r */
            } else {
                alu_rmi(e, AL_CMP, lo.rm, 0);
            }
            const IROp *nxt = &ir->ops[i + 1];
            u8 *taken = jcc_fwd(e, o->op == IRO_CBZ ? CC_E : CC_NE);
            exit_stub(be, 1, nxt->imm, nxt->icnt);
            fwd_here(e, taken);
            exit_stub(be, 0, o->imm, o->icnt);
            return 2;
        }
        case IRO_TBZ: case IRO_TBNZ: {
            sync_all(be);
            unsigned bit = o->cc;
            Src s = src_hv(be, HV(o->a, bit >= 32));
            if (s.kind == S_IMM) {
                mov_ri(e, EAX, 0);
                s.kind = S_RM; s.rm = RM_R(EAX);
            }
            test_rmi(e, s.rm, 1u << (bit & 31));
            const IROp *nxt = &ir->ops[i + 1];
            u8 *taken = jcc_fwd(e, o->op == IRO_TBZ ? CC_E : CC_NE);
            exit_stub(be, 1, nxt->imm, nxt->icnt);
            fwd_here(e, taken);
            exit_stub(be, 0, o->imm, o->icnt);
            return 2;
        }
        case IRO_JMPIND: {
            sync_all(be);
            icount_add(be, o->icnt);
            mov_rs(e, EAX, src_hv(be, HV(o->a, 0)));  /* what jc_miss_rx stores */
            mov_rs(e, EDX, src_hv(be, HV(o->a, 1)));
            /* The entry's byte offset is ((pc >> 2) & (N-1)) * 16, which is
             * (pc & ((N-1) << 2)) * 4 — one mask and the SIB *4 scale, no
             * shift. The table itself is an absolute base. */
            mov_rr(e, ECX, EAX);                  /* free: every home is current */
            alu_ri(e, AL_AND, ECX, (JIT_JC_SIZE - 1) << 2);
            u32 jc = env_abs(be, offsetof(JitEnv, jcache));
            op_rm(e, 0x3B, EAX, RM_M(M_absx(jc, ECX, 2)));
            jcc_to(e, CC_NE, be->env->jc_miss_rx);
            op_rm(e, 0x3B, EDX, RM_M(M_absx(jc + 4, ECX, 2)));
            jcc_to(e, CC_NE, be->env->jc_miss_rx);
            op_rm(e, 0xFF, 4, RM_M(M_absx(jc + (u32)offsetof(struct JCEnt, code), ECX, 2)));
            break;
        }

        case IRO_LD: case IRO_ST: case IRO_LDV: case IRO_STV: {
            int k = fuse_enabled() ? jit_mem_run_len(ir, i) : 1;
            emit_mem(be, ir, i, k);
            return k;
        }
        case IRO_ATOMIC: case IRO_CALL1:
            emit_call1(be, o);
            break;

        case IRO_CPULD: {                        /* w=0: a u32 field, zero-extended */
            int dlo = def_hv(be, HV(o->dst, 0));
            ra_lock(be, dlo);
            ld_r(e, dlo, M_ebp((s32)o->imm));
            if (o->w) ld_r(e, def_hv(be, HV(o->dst, 1)), M_ebp((s32)o->imm + 4));
            else      set_zero_hv(be, HV(o->dst, 1));
            break;
        }
        case IRO_CPUST:                          /* w=0: a u32 field */
            mov_rs(e, EAX, src_hv(be, HV(o->a, 0)));
            st_r(e, EAX, M_ebp((s32)o->imm));
            if (o->w) {
                mov_rs(e, EAX, src_hv(be, HV(o->a, 1)));
                st_r(e, EAX, M_ebp((s32)o->imm + 4));
            }
            break;
        case IRO_FENCE:
            e8(e, 0x0F); e8(e, 0xAE); e8(e, 0xF0);   /* mfence */
            break;

        default:
            /* Unreached: the frontend only emits the ops above, and be_vop_ok
             * declines every IRO_VOP class on this host. */
            e->overflow = 1;
            break;
    }
    return 1;
}

/* ---- chaining: the exit stub's `mov eax, eid` ---- */

void be_patch_chain(JitEnv *env, JBlock *b, int slot, const u8 *target_rx) {
    u8 *site_rw = env->cache_rw + (b->code - env->cache_rx) + b->exit_off[slot];
    const u8 *site_rx = b->code + b->exit_off[slot];
    s32 rel = (s32)(target_rx - (site_rx + 5));
    site_rw[0] = 0xE9;
    memcpy(site_rw + 1, &rel, 4);
    b->patched[slot] = 1;
}

void be_unpatch_chain(JitEnv *env, JBlock *b, int slot) {
    u8 *site_rw = env->cache_rw + (b->code - env->cache_rx) + b->exit_off[slot];
    const u32 eid = exit_id(env, b, slot);
    site_rw[0] = 0xB8;
    memcpy(site_rw + 1, &eid, 4);
    b->patched[slot] = 0;
}

int be_vop_ok(unsigned vclass, u32 insn) {
    (void)vclass; (void)insn;
    return 0;                             /* no FP/SIMD tier on this host yet */
}

void be_flush_icache(const u8 *rx, const u8 *rw, size_t len) {
    (void)rx; (void)rw; (void)len;        /* x86 fetch is coherent */
}

#endif /* __i386__ */
