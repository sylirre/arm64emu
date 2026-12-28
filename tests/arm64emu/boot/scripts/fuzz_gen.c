/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* Cross-engine differential fuzz generator: emits a flat .bin (load at
 * 0x40000000) of pseudo-random A64 straight-line blocks weighted toward the
 * JIT's *inlined* surface (ALU, bitfield, csel/ccmp, mul/div, loads/stores in
 * every addressing mode, alone and in runs off one base, exclusives, every
 * encoding of the scalar/vector FP and AdvSIMD classes it has recipes in) plus
 * short forward branches, direct and through a register, to exercise block
 * chaining and lazy-NZCV materialization at exits.
 * The same image must produce a byte-identical cpu_dump under the
 * interpreter, -pd and -jit: under boot mode as it is
 * (tests/arm64emu/boot/run_fuzz_engines.sh), under chroot mode as a program
 * (tests/arm64emu/chroot/run_tests.sh).
 *
 * Constraints that keep runs fault-free and device-free (so byte-identical
 * state is *required*, with no tick-cadence escape hatch): no system
 * instructions except the final MRS FPSR, and every memory access lands inside
 * an in-image scratch region. Reserved registers: x26 = data pool base, x27 =
 * pre-masked register offset, x28 = scratch base (never destinations); SP is in
 * the middle of the scratch region, moves by multiples of 16 only and is put
 * back at once; x25 is a writeback/exclusive base re-established before each
 * use, as is a register that is to load through itself. cpu_dump prints only
 * GPRs, so the epilogue folds all V registers and FPSR (forcing the lazy
 * fpsr_sync fold) into x0/x1/x2 before HLT #0.
 *
 * A bad encoding cannot fail silently: an UNDEF vectors to VBAR=0 whose
 * memory is not a valid handler, the run never reaches HLT, and the runner
 * flags the seed as a generator bug (maxinsn reached).
 *
 * An address the JIT gets wrong is only seen if there is something there: one
 * that its inline lookup misses is left to the runtime, which works it out
 * again. So a base register is followed by others that point into the scratch
 * region, and, in a program, at memory of its own size FAR_BIT away, of zeros,
 * whose addresses differ in their upper halves only.
 *
 * Usage: fuzz_gen SEED [NINSNS [elf]] > f.bin
 *   NINSNS 0/absent: seed-derived; elf: a static program, not a flat image
 */
#include <elf.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define POOL_OFF    0x4000u          /* 4 KB of random data for V-reg seeding */
#define POOL_SIZE   0x1000u
#define SCRATCH_OFF (POOL_OFF + POOL_SIZE)
#define SCRATCH_SIZE 0x8000u         /* 32 KB, random-initialized             */
#define BIN_SIZE    (SCRATCH_OFF + SCRATCH_SIZE)
#define MAX_WORDS   (POOL_OFF / 4)

#define FAR_BIT     33
static uint64_t load_base = 0x40000000u;
static uint32_t code[MAX_WORDS];
static unsigned nw;
static uint64_t rngs;

static uint64_t rnd(void) {          /* xorshift64* */
    rngs ^= rngs >> 12; rngs ^= rngs << 25; rngs ^= rngs >> 27;
    return rngs * 0x2545F4914F6CDD1DULL;
}
static unsigned rr(unsigned n) { return (unsigned)(rnd() % n); }

static void put(uint32_t w) {
    if (nw >= MAX_WORDS) { fprintf(stderr, "code overflow\n"); exit(1); }
    code[nw++] = w;
}

/* Destinations: never the reserved bases x26-x28, never 31, which is SP in
 * some forms (an ADD's immediate one). Sources may be anything but 31. */
static unsigned rd(void) { unsigned r; do r = rr(31); while (r >= 26 && r <= 28); return r; }
static unsigned rs(void) { return rr(31); }
/* The same where 31 is the zero register: now and then it is that. A result
 * written there is discarded, and of an instruction that sets flags (S) it is
 * the usual destination, being a compare. */
static unsigned rdz(unsigned S) { return rr(S ? 4 : 16) ? rd() : 31; }
static unsigned rsz(void) { return rr(8) ? rs() : 31; }

static void movzk64(unsigned reg, uint64_t val) {  /* MOVZ + up to 3 MOVK */
    put(0xD2800000u | ((uint32_t)(val & 0xFFFF) << 5) | reg);
    for (int hw = 1; hw < 4; hw++) {
        uint32_t imm = (val >> (16 * hw)) & 0xFFFF;
        if (imm) put(0xF2800000u | ((uint32_t)hw << 21) | (imm << 5) | reg);
    }
}

/* ---- one random instruction (or a small fixed multi-insn unit) ---- */

static void unit(int allow_branch);

static void u_addsub_imm(void) {
    unsigned sf = rr(2), op = rr(2), S = rr(2), sh = rr(2);
    put(0x11000000u | sf << 31 | op << 30 | S << 29 | sh << 22 |
        rr(0x1000) << 10 | rs() << 5 | (S ? rdz(1) : rd()));
}
static void u_logic_imm(void) {
    unsigned sf = rr(2), opc = rr(4), N, immr, imms, k;
    if (sf) { N = rr(2); } else { N = 0; }
    if (N) { k = 1 + rr(63); immr = rr(64); imms = k - 1; }          /* e=64 */
    else   { k = 1 + rr(31); immr = rr(32); imms = k - 1; }          /* e=32 */
    put(0x12000000u | sf << 31 | opc << 29 | N << 22 | immr << 16 |
        imms << 10 | rsz() << 5 | (opc == 3 ? rdz(1) : rd()));
}
static void u_movewide(void) {
    static const uint32_t op[3] = { 0x12800000u, 0x52800000u, 0x72800000u };
    unsigned sf = rr(2), hw = rr(sf ? 4 : 2);
    put(op[rr(3)] | sf << 31 | hw << 21 | rr(0x10000) << 5 | rdz(0));
}
static void u_bitfield(void) {
    unsigned sf = rr(2), opc = rr(3), w = sf ? 64 : 32, r = rr(w), s = rr(w);
    switch (rr(4)) {                       /* often one with a name of its own */
        case 0: r = 0; s = (8u << rr(sf ? 3 : 2)) - 1; break;   /* SXTB, UXTH */
        case 1: s = w - 1; break;                               /* ASR, LSR */
        default: break;
    }
    put(0x13000000u | sf << 31 | opc << 29 | sf << 22 | r << 16 |
        s << 10 | rsz() << 5 | rdz(0));
}
static void u_extr(void) {
    unsigned sf = rr(2);
    put(0x13800000u | sf << 31 | sf << 22 | rsz() << 16 |
        rr(sf ? 64 : 32) << 10 | rsz() << 5 | rdz(0));
}
static void u_logic_reg(void) {
    unsigned sf = rr(2), opc = rr(4);
    put(0x0A000000u | sf << 31 | opc << 29 | rr(4) << 22 | rr(2) << 21 |
        rsz() << 16 | rr(sf ? 64 : 32) << 10 | rsz() << 5 | rdz(opc == 3));
}
static void u_addsub_shifted(void) {
    unsigned sf = rr(2), S = rr(2);
    put(0x0B000000u | sf << 31 | rr(2) << 30 | S << 29 | rr(3) << 22 |
        rsz() << 16 | rr(sf ? 64 : 32) << 10 | rsz() << 5 | rdz(S));
}
static void u_addsub_ext(void) {
    unsigned S = rr(2);                                    /* Rn=31 is SP */
    unsigned r; do r = rr(31); while (r >= 26 && r <= 28);
    put(0x0B200000u | rr(2) << 31 | rr(2) << 30 | S << 29 | rsz() << 16 |
        rr(8) << 13 | rr(5) << 10 | r << 5 | (S ? rdz(1) : rd()));
}
static void u_adcsbc(void) {
    unsigned S = rr(2);
    put(0x1A000000u | rr(2) << 31 | rr(2) << 30 | S << 29 | rsz() << 16 |
        rsz() << 5 | rdz(S));
}
static void u_csel(void) {
    put(0x1A800000u | rr(2) << 31 | rr(2) << 30 | rsz() << 16 | rr(14) << 12 |
        rr(2) << 10 | rsz() << 5 | rdz(0));
}
static void u_ccmp(void) {
    unsigned base = rr(2) ? 0x7A400000u : 0x3A400000u;   /* CCMP / CCMN */
    put(base | rr(2) << 31 | (rr(2) ? 0x800u : 0u) | rr(32) << 16 |
        rr(14) << 12 | rsz() << 5 | rr(16));
}
static void u_dp3(void) {
    static const struct { unsigned op31, o0, sf_only; } f[8] = {
        {0,0,0},{0,1,0},{1,0,1},{1,1,1},{2,0,1},{5,0,1},{5,1,1},{6,0,1} };
    unsigned i = rr(8), sf = f[i].sf_only ? 1 : rr(2);
    unsigned ra = (f[i].op31 == 2 || f[i].op31 == 6) ? 31 : rsz();
    put(0x1B000000u | sf << 31 | f[i].op31 << 21 | rsz() << 16 |
        f[i].o0 << 15 | ra << 10 | rsz() << 5 | rdz(0));
}
static void u_dp2(void) {
    static const unsigned opc[6] = { 2, 3, 8, 9, 10, 11 };
    put(0x1AC00000u | rr(2) << 31 | rsz() << 16 | opc[rr(6)] << 10 |
        rsz() << 5 | rdz(0));
}
static void u_dp1(void) {
    unsigned sf = rr(2), opc;
    if (sf) { static const unsigned o[6] = {0,1,2,3,4,5}; opc = o[rr(6)]; }
    else    { static const unsigned o[5] = {0,1,2,4,5};   opc = o[rr(5)]; }
    put(0x5AC00000u | sf << 31 | opc << 10 | rsz() << 5 | rdz(0));
}
static void u_adr(void) {
    unsigned imm = rr(0x1000);       /* +-4KB region, value-only use */
    put((rr(2) ? 0x90000000u : 0x10000000u) | (imm & 3) << 29 |
        (imm >> 2) << 5 | rd());
}
static void u_ldst_imm(void) {
    unsigned size = rr(4), opc;
    if (size == 3) opc = rr(2);                    /* opc=10 is PRFM: avoid */
    else if (size == 2) opc = rr(3);
    else opc = rr(4);
    put(0x39000000u | size << 30 | opc << 22 | rr(256) << 10 | 28u << 5 |
        (opc ? rdz(0) : rsz()));
}
static void u_ldst_wb(void) {        /* re-base x25 to mid-scratch, then wb */
    put(0x91401399u);                /* ADD x25, x28, #16K: mid-scratch base */
    unsigned size = rr(4), opc = rr(2), mode = rr(2) ? 3 : 1;
    unsigned imm9 = rr(512);         /* signed 9-bit, full range is in-range */
    unsigned t; do t = rd(); while (t == 25);
    put(0x38000000u | size << 30 | opc << 22 | imm9 << 12 | mode << 10 |
        25u << 5 | t);
}
static void u_ldst_ro(void) {
    static const unsigned opt[4] = { 2, 3, 6, 7 };  /* UXTW LSL SXTW SXTX */
    unsigned size = rr(4), opc = rr(2);
    put(0x38200800u | size << 30 | opc << 22 | 27u << 16 | opt[rr(4)] << 13 |
        rr(2) << 12 | 28u << 5 | (opc ? rdz(0) : rsz()));
}
static void u_ldstp(void) {
    static const uint32_t mode[3] = { 0xA9000000u, 0xA8800000u, 0xA9800000u };
    unsigned m = rr(3), L = rr(2), t1, t2, base = 28;
    do t1 = rdz(0); while (t1 == 25);
    do t2 = rdz(0); while (t2 == t1 || t2 == 25);
    if (m) { put(0x91401399u); base = 25; }        /* wb forms re-base x25 */
    put(mode[m] | L << 22 | rr(32) << 15 | t2 << 10 | base << 5 | t1);
}
/* ADD x25, x28, #16K: the middle of the scratch region, a page boundary, so
 * that what is next to it lies on either side, or across. */
static void mid(void) { put(0x91401399u); }
/* A load or store of any size and kind, integer or V register, at x25 + d. */
static uint32_t ldst_ur(int store, unsigned t, int d) {
    unsigned size = rr(4), opc = store ? 0 : 1;
    if (rr(4) == 0) {                /* LDUR/STUR of a V register, B to Q */
        if (rr(3) == 0) { size = 0; opc |= 2; }
        return 0x3C000000u | size << 30 | opc << 22 | ((uint32_t)d & 511) << 12 |
               25u << 5 | rr(32);
    }
    if (!store && size < 3 && rr(3) == 0) opc = size == 2 ? 2 : 2 + rr(2);
    return 0x38000000u | size << 30 | opc << 22 | ((uint32_t)d & 511) << 12 |
           25u << 5 | t;
}
static void u_ldst_run(void) {       /* 2-9 neighbours: what the JIT may fuse */
    int d = (int)rr(480) - 240, store = (int)rr(2);
    mid();
    for (unsigned n = 2 + rr(8); n; n--) {
        unsigned t; do t = rdz(0); while (t == 25);
        put(ldst_ur(store, t, d));
        d += rr(3) ? 8 : (int)rr(33) - 16;
        if (d < -256 || d > 255) d = 0;
        if (rr(12) == 0) store ^= 1;
    }
}
/* Through a register just set, with something done in between, for what the JIT
 * keeps in registers to move about; often it is the register loaded, too. */
static void u_ldst_ptr(void) {
    unsigned t = rd(), size = rr(4), kind = rr(5), d, v;
    if (kind == 3) put(0xD3432000u | rs() << 5 | t);                       /* UBFX t, x, #3, #6 */
    else           put(0x91000000u | rr(0x800) << 10 | 28u << 5 | t);      /* ADD t, x28, #n */
    for (unsigned n = rr(7); n; n--) {
        do d = rd(); while (d == t);
        switch (rr(9)) {
        case 0: put(0x91000000u | rr(0x1000) << 10 | 28u << 5 | d); break; /* another */
        case 1: case 2: case 3:                                            /* far away */
                put(0xB2400000u | (64 - FAR_BIT) << 16 | 28u << 5 | d); break;
        case 4: case 5: case 6:              /* the upper half of either, in a lower one */
                put(0x52800000u | (uint32_t)(load_base >> 32 | rr(2) << (FAR_BIT - 32)) << 5 | d);
                break;
        default: put((rr(2) ? 0x0B000000u : 0xCA000000u) | rs() << 16 | rr(32) << 10 | rs() << 5 | d);
        }
    }
    unsigned opc = size == 3 ? 1 : 1 + rr(size == 2 ? 2 : 3);
    do d = rd(); while (d == t);
    v = rr(3) ? t : d;
    switch (kind) {
    case 0: put(0x39000000u | size << 30 | opc << 22 | rr(128) << 10 | t << 5 | v); break;
    case 1: put(0x38000000u | size << 30 | opc << 22 | rr(256) << 12 | t << 5 | v); break;
    case 2: size = rr(2);                               /* LDP, either of the two */
            put(0x29400000u | size << 31 | rr(32) << 15 |
                (rr(2) ? d << 10 | t : t << 10 | d) | t << 5); break;
    case 3: put(0x38206800u | size << 30 | opc << 22 | t << 16 |
                rr(2) << 12 | 28u << 5 | v); break;     /* [x28, t{, LSL}] */
    default: put(0x39000000u | size << 30 | rr(128) << 10 | t << 5 | v);   /* STR */
    }
}
static void u_ldstp_v(void) {        /* S, D and Q pairs, and LDPSW */
    static const uint32_t mode[3] = { 0x01000000u, 0x00800000u, 0x01800000u };
    unsigned m = rr(3), t1 = rr(32), t2;
    mid();
    if (rr(4) == 0) {
        do t1 = rdz(0); while (t1 == 25);
        do t2 = rdz(0); while (t2 == t1 || t2 == 25);
        put(0x68400000u | mode[m] | rr(128) << 15 | t2 << 10 | 25u << 5 | t1);
        return;
    }
    do t2 = rr(32); while (t2 == t1);
    put(0x2C000000u | rr(3) << 30 | mode[m] | rr(2) << 22 | rr(128) << 15 |
        t2 << 10 | 25u << 5 | t1);
}
static void sp_mid(void) { put(0x9140139Fu); }           /* ADD sp, x28, #16K */
static void u_sp(void) {             /* a function's prologue and epilogue */
    unsigned n = 2 + 2 * rr(14), t1, t2;                 /* of n * 8 bytes */
    put(rr(2) ? 0xA9800000u | (128 - n) << 15 | rs() << 10 | 31u << 5 | rs()  /* STP pre */
              : 0xD10003FFu | n * 8 << 10);              /* SUB sp, sp, #8n */
    for (unsigned k = 1 + rr(4); k; k--) {
        unsigned size = rr(4), opc = rr(2);
        if (rr(4) == 0) put(0x910003E0u | rr(0x400) << 10 | rd());     /* ADD x, sp, #n */
        else put(0x39000000u | size << 30 | opc << 22 | rr(16) << 10 | 31u << 5 |
                 (opc ? rdz(0) : rsz()));
    }
    do t1 = rdz(0), t2 = rdz(0); while (t1 == t2);
    put(rr(2) ? 0xA8C00000u | n << 15 | t2 << 10 | 31u << 5 | t1       /* LDP post */
              : 0x910003FFu | n * 8 << 10);              /* ADD sp, sp, #8n */
    sp_mid();
}
static void u_excl(void) {
    put(0x91000399u | (uint32_t)(rr(256) * 8) << 10);   /* ADD x25,x28,#8n */
    unsigned t1, t2, st;
    do t1 = rdz(0); while (t1 == 25);
    do t2 = rdz(0); while (t2 == 25);
    do st = rdz(0); while (st == 25 || st == t2);
    put(0xC85F7C00u | 25u << 5 | t1);                   /* LDXR t1,[x25] */
    put(0xC8007C00u | st << 16 | 25u << 5 | t2);        /* STXR st,t2,[x25] */
}
static void u_ldst_fp(void) {
    static const uint32_t f[6] = { 0xFD400000u, 0xFD000000u, 0xBD400000u,
                                   0xBD000000u, 0x3DC00000u, 0x3D800000u };
    put(f[rr(6)] | rr(256) << 10 | 28u << 5 | rr(32));
}
static void u_fp_2src(void) {
    put(0x1E200800u | rr(2) << 22 | rr(32) << 16 | rr(9) << 12 |
        rr(32) << 5 | rr(32));
}
static void u_fp_1src(void) {
    unsigned type = rr(2), opc = rr(5);              /* FMOV..FSQRT, FCVT */
    if (opc == 4) opc = type ? 4 : 5;                /* FCVT: D->S / S->D */
    put(0x1E204000u | type << 22 | opc << 15 | rr(32) << 5 | rr(32));
}
static void u_fcmp(void) {                           /* FCMP only, not E */
    put(0x1E202000u | rr(2) << 22 | rr(32) << 16 | rr(32) << 5);
}
static void u_fcsel(void) {
    put(0x1E200C00u | rr(2) << 22 | rr(32) << 16 | rr(14) << 12 |
        rr(32) << 5 | rr(32));
}
static void u_fmov_gpr(void) {
    static const uint32_t f[4] = { 0x9E660000u, 0x9E670000u,
                                   0x1E260000u, 0x1E270000u };
    unsigned i = rr(4);
    put(f[i] | ((i & 1) ? rsz() << 5 | rr(32) : rr(32) << 5 | rdz(0)));
}
static void u_cvt(void) {
    static const uint32_t f[6] = { 0x9E620000u, 0x9E630000u, 0x1E220000u,
                                   0x1E230000u, 0x9E780000u, 0x9E790000u };
    unsigned i = rr(6);
    put(f[i] | (i >= 4 ? rr(32) << 5 | rdz(0) : rsz() << 5 | rr(32)));
}
static void u_simd(void) {
    static const uint32_t f[] = {
        0x4E208400u, 0x4E608400u, 0x4EA08400u, 0x4EE08400u,   /* ADD b/h/s/d */
        0x6EA08400u, 0x6EE08400u,                             /* SUB s/d */
        0x4E201C00u, 0x4EA01C00u, 0x6E201C00u, 0x4E601C00u,   /* AND ORR EOR BIC */
        0x4EE01C00u, 0x6E601C00u,                             /* ORN BSL */
        0x6EA08C00u,                                          /* CMEQ.4s */
        0x4E20D400u, 0x4E60D400u, 0x4EA0D400u, 0x4EE0D400u,   /* FADD/FSUB s,d */
        0x6E20DC00u, 0x6E60DC00u,                             /* FMUL s,d */
        0x6E20FC00u, 0x4E20F400u, 0x4EA0F400u                 /* FDIV FMAX FMIN */
    };
    put(f[rr(sizeof f / sizeof f[0])] | rr(32) << 16 | rr(32) << 5 | rr(32));
}
static void u_simd_shift(void) {
    unsigned n = rr(32);
    switch (rr(3)) {
    case 0: put(0x4F005400u | (32 + n) << 16 | rr(32) << 5 | rr(32)); break;
    case 1: put(0x6F000400u | (64 - 1 - n) << 16 | rr(32) << 5 | rr(32)); break;
    default: put(0x4F000400u | (64 - 1 - n) << 16 | rr(32) << 5 | rr(32));
    }
}
/* ---- the vector and FP encodings ----
 * Every allocated one of these groups, all but its registers: what the JIT has
 * recipes for, and what lies beside it, which it is to leave alone. Not in here
 * are those exec_fpsimd.c has not got (UNIMPL): scalar AdvSIMD of half
 * precision, three-same, pairwise and by element, and the scalar saturating
 * shifts by an immediate of anything but a D register. */
enum { V_RM = 1, V_RA = 2, V_GD = 4, V_GN = 8, V_COND = 16, V_NZCV = 32, V_FD0 = 64,
       V_IMM = 128, V_RM4 = 256 };      /* which fields it has, and which are GPRs */
static struct { uint32_t w; unsigned f; } vop[10000];
static unsigned nvop, vgrp[64], ngrp;   /* a group is chosen, then one of it */
static void v_group(void) { vgrp[ngrp++] = nvop; }
static void v_add(uint32_t w, unsigned f) {
    if (nvop >= sizeof vop / sizeof vop[0]) { fprintf(stderr, "vop overflow\n"); exit(1); }
    vop[nvop].w = w; vop[nvop++].f = f;
}
/* An opcode, and the sizes it has with U = 0 and with U = 1, a bit each. */
typedef struct { uint8_t opc, u0, u1; } Row;
enum { Q_INT, Q_FP, Q_ANY, Q_NONE };    /* sizes with no 64-bit form: 3; odd; none; scalar */
static void v_rows(uint32_t base, unsigned shift, const Row *r, unsigned n, int q, unsigned f) {
    for (; n; n--, r++)
        for (unsigned u = 0; u < 2; u++)
            for (unsigned size = 0; size < 4; size++) {
                if (!((u ? r->u1 : r->u0) >> size & 1)) continue;
                uint32_t w = base | u << 29 | size << 22 | (uint32_t)r->opc << shift;
                if (q == Q_NONE) { v_add(w, f); continue; }
                if (!(q == Q_INT ? size == 3 : q == Q_FP && (size & 1))) v_add(w, f);
                v_add(w | 1u << 30, f);
            }
}
#define ROWS(base, shift, q, f, ...) do { static const Row r_[] = { __VA_ARGS__ }; \
    v_group(); v_rows(base, shift, r_, sizeof r_ / sizeof r_[0], q, f); } while (0)

static void v_ops(void) {
    /* three-same, integer then FP; the same of half precision, "size" 1 and 3
     * being its a = 0 and 1 (bits 23:22 are a:1) */
    ROWS(0x0E200400u, 11, Q_INT, V_RM, {0,7,7}, {1,15,15}, {2,7,7}, {3,15,15}, {4,7,7},
         {5,15,15}, {6,15,15}, {7,15,15}, {8,15,15}, {9,15,15}, {10,15,15}, {11,15,15},
         {12,7,7}, {13,7,7}, {14,7,7}, {15,7,7}, {16,15,15}, {17,15,15}, {18,7,7},
         {19,7,1}, {20,7,7}, {21,7,7}, {22,6,6}, {23,15,0});
    ROWS(0x0E200400u, 11, Q_FP, V_RM, {24,15,15}, {25,15,0}, {26,15,15}, {27,3,3},
         {28,3,15}, {29,0,15}, {30,15,15}, {31,15,3});
    ROWS(0x0E000400u, 11, Q_ANY, V_RM, {0,10,10}, {1,10,0}, {2,10,10}, {3,2,2}, {4,2,10},
         {5,0,10}, {6,10,10}, {7,10,2});
    /* the scalar ones */
    ROWS(0x5E200400u, 11, Q_NONE, V_RM, {1,15,15}, {5,15,15}, {6,8,8}, {7,8,8}, {8,8,8},
         {9,15,15}, {10,8,8}, {11,15,15}, {16,8,8}, {17,8,8}, {22,6,6}, {26,0,12},
         {27,3,0}, {28,3,15}, {29,0,15}, {31,15,0});
    /* two-misc, integer, FP, and FP that changes the element's size; half */
    ROWS(0x0E200800u, 12, Q_INT, 0, {0,7,3}, {1,1,0}, {2,7,7}, {3,15,15}, {4,7,7}, {5,1,3},
         {6,7,7}, {7,15,15}, {8,15,15}, {9,15,15}, {10,15,0}, {11,15,15});
    ROWS(0x0E200800u, 12, Q_ANY, 0, {18,7,7}, {19,0,7}, {20,7,7}, {22,3,2}, {23,3,0});
    ROWS(0x0E200800u, 12, Q_FP, 0, {12,12,12}, {13,12,12}, {14,12,0}, {15,12,12}, {24,15,3},
         {25,15,15}, {26,15,15}, {27,15,15}, {28,7,7}, {29,15,15}, {31,0,12});
    ROWS(0x0E380800u, 12, Q_ANY, 0, {12,8,8}, {13,8,8}, {14,8,0}, {15,8,8}, {24,10,2},
         {25,10,10}, {26,10,10}, {27,10,10}, {28,2,2}, {29,10,10}, {31,0,8});
    ROWS(0x5E200800u, 12, Q_NONE, 0, {3,15,15}, {7,15,15}, {8,8,8}, {9,8,8}, {10,8,0},
         {11,8,8}, {12,12,12}, {13,12,12}, {14,12,0}, {18,0,7}, {20,7,7}, {22,0,2},
         {26,15,15}, {27,15,15}, {28,3,3}, {29,15,15}, {31,12,0});
    ROWS(0x5E380800u, 12, Q_NONE, 0, {12,8,8}, {13,8,8}, {14,8,0}, {26,10,10}, {27,10,10},
         {28,2,2}, {29,10,10}, {31,8,0});
    /* scalar pairwise, across lanes, permutes, three-different */
    ROWS(0x5E300800u, 12, Q_NONE, 0, {27,8,0}, {12,0,15}, {13,0,3}, {15,0,15});
    ROWS(0x0E300800u, 12, Q_ANY, 0, {3,3,3}, {10,3,3}, {26,3,3}, {27,3,0}, {12,5,0}, {15,5,0});
    ROWS(0x4E300800u, 12, Q_NONE, 0, {3,4,4}, {10,4,4}, {26,4,4}, {27,4,0}, {12,0,5}, {15,0,5});
    ROWS(0x0E000800u, 12, Q_INT, V_RM, {1,15,0}, {2,15,0}, {3,15,0}, {5,15,0}, {6,15,0}, {7,15,0});
    ROWS(0x0E200000u, 12, Q_ANY, V_RM, {0,7,7}, {1,7,7}, {2,7,7}, {3,7,7}, {4,7,7}, {5,7,7},
         {6,7,7}, {7,7,7}, {8,7,7}, {9,6,0}, {10,7,7}, {11,6,0}, {12,7,7}, {13,6,0}, {14,9,0});
    v_group();
    for (unsigned i = 0; i < 128; i++) {          /* shifts by immh:immb */
        static const uint8_t half[] = { 0, 2, 4, 6, 8, 10, 12, 14 };
        const uint32_t sh = i << 16;
        for (unsigned u = 0; u < 2; u++)
            for (unsigned k = 0; k < sizeof half && i >= 8; k++) {
                if (!u && (half[k] == 8 || half[k] == 12)) continue;
                const uint32_t w = 0x0F000400u | u << 29 | sh | (uint32_t)half[k] << 11;
                if (i < 64) v_add(w, 0);
                v_add(w | 1u << 30, 0);
                if (i >= 64) v_add(w | 0x50000000u, 0);
            }
        for (unsigned u = 0; u < 2; u++) {
            for (unsigned opc = 16; opc < 21 && i >= 8 && i < 64; opc++)
                for (unsigned q = 0; q < 2; q++) v_add(0x0F000400u | q << 30 | u << 29 | sh | opc << 11, 0);
            for (unsigned opc = 28; opc < 32 && i >= 16; opc += 3) {
                if (i < 64) v_add(0x0F000400u | u << 29 | sh | opc << 11, 0);
                v_add(0x4F000400u | u << 29 | sh | opc << 11, 0);
                v_add(0x5F000400u | u << 29 | sh | opc << 11, 0);
            }
        }
    }
    v_group();
    for (unsigned i = 1; i < 32; i++) {           /* copies, by imm5 */
        const uint32_t w = 0x0E000400u | i << 16;
        const unsigned size = i & 1 ? 0 : i & 2 ? 1 : i & 4 ? 2 : i & 8 ? 3 : 4;
        if (size > 3) continue;
        for (unsigned q = size == 3; q < 2; q++) {
            v_add(w | q << 30, 0);                             /* DUP, element */
            v_add(w | q << 30 | 1u << 11, V_GN);               /* and general */
        }
        v_add(w | 1u << 30 | 3u << 11, V_GN);                  /* INS, general */
        for (unsigned j = 0; j < 16; j += 1u << size)
            v_add(w | 3u << 29 | j << 11, 0);                  /* and element */
        v_add(w | (size == 3) << 30 | 7u << 11, V_GD);         /* UMOV */
        if (size < 2) v_add(w | 5u << 11, V_GD);               /* SMOV */
        if (size < 3) v_add(w | 1u << 30 | 5u << 11, V_GD);
        v_add(w | 0x50000000u, 0);                             /* DUP, scalar */
    }
    v_group();
    for (unsigned i = 0; i < 24; i++)             /* EXT */
        v_add(0x2E000000u | (i >= 8) << 30 | (i >= 8 ? i - 8 : i) << 11, V_RM);
    for (unsigned i = 0; i < 16; i++)             /* TBL, TBX */
        v_add(0x0E000000u | (i & 1) << 30 | (i >> 1) << 12, V_RM);
    v_group();
    for (unsigned hlm = 0; hlm < 8; hlm++)        /* by element */
        for (unsigned size = 0; size < 4; size++) {
            const uint32_t w = 0x0F000000u | size << 22 | (hlm >> 2) << 11 | (hlm & 3) << 20;
            static const uint8_t fp[] = { 1, 5, 9, 9 + 16 }, in[] = { 0 + 16, 4 + 16, 8, 2, 6, 10,
                2 + 16, 6 + 16, 10 + 16, 3, 7, 11, 12, 13, 13 + 16, 15 + 16 };
            for (unsigned k = 0; k < sizeof fp && size != 1 && !(size == 3 && hlm & 2); k++) {
                const uint32_t v = w | (fp[k] & 15u) << 12 | (fp[k] >> 4) << 29;
                for (unsigned q = size == 3; q < 2; q++) v_add(v | q << 30, V_RM4);
                if (size) v_add(v | 0x50000000u, V_RM4);
            }
            for (unsigned k = 0; k < sizeof in && (size == 1 || size == 2); k++)
                for (unsigned q = 0; q < 2; q++)
                    v_add(w | (in[k] & 15u) << 12 | (in[k] >> 4) << 29 | q << 30, V_RM4);
        }
    v_group();
    for (unsigned i = 0; i < 32; i++)             /* modified immediates */
        for (unsigned q = 0; q < 2; q++)
            if (i != 31 || q) for (unsigned k = 0; k < 8; k++)
                v_add(0x0F000400u | q << 30 | (i & 1) << 29 | (i >> 1) << 12 | k << 16, 0);
    for (unsigned i = 0; i < 16; i++)             /* FMOV .4H/.8H, an immediate */
        v_add(0x0F00FC00u | (i & 1) << 30 | (i >> 1) << 16, 0);
    static const unsigned types[] = { 0, 1, 3 };
    for (unsigned t = 0; t < 3; t++) {            /* scalar FP: S, D and H */
        const uint32_t w = 0x1E200000u | types[t] << 22;
        v_group();
        for (unsigned opc = 0; opc < 9; opc++) v_add(w | 0x800u | opc << 12, V_RM);
        for (unsigned opc = 0; opc < 16; opc++)
            if (opc < 4 || (opc < 8 ? opc != 6 && opc - 4 != types[t] : opc != 13))
                v_add(w | 0x4000u | opc << 15, 0);
        for (unsigned o = 0; o < 4; o++) {
            v_add(0x1F000000u | types[t] << 22 | (o >> 1) << 21 | (o & 1) << 15, V_RM | V_RA);
            v_add(w | 0x2000u | o << 3, o & 1 ? V_FD0 : V_RM | V_FD0);         /* FCMP, FCMPE */
        }
        v_add(w | 0x400u, V_RM | V_COND | V_NZCV);
        v_add(w | 0x410u, V_RM | V_COND | V_NZCV);
        v_add(w | 0xC00u, V_RM | V_COND);
        for (unsigned i = 0; i < 256; i += 5) v_add(w | 0x1000u | i << 13, V_IMM);
        v_group();
        for (unsigned sf = 0; sf < 2; sf++) {     /* and the general registers */
            for (unsigned o = 0; o < 8; o++) v_add(w | sf << 31 | o >> 1 << 19 | (o & 1) << 16, V_GD);
            for (unsigned o = 2; o < 6; o++) v_add(w | sf << 31 | o << 16, o < 4 ? V_GN : V_GD);
            for (unsigned i = sf ? 0 : 32; i < 64; i += 3)
                for (unsigned o = 0; o < 4; o++)
                    v_add((w ^ 0x200000u) | sf << 31 | (o < 2) * 3u << 19 | o << 16 | i << 10,
                          o < 2 ? V_GD : V_GN);
            if (types[t] == sf || types[t] == 3) {
                v_add(w | sf << 31 | 6u << 16, V_GD);
                v_add(w | sf << 31 | 7u << 16, V_GN);
            }
        }
    }
    v_add(0x9EAE0000u, V_GD);                     /* FMOV of the upper half */
    v_add(0x9EAF0000u, V_GN);
    v_add(0x1E7E0000u, V_GD);                     /* FJCVTZS */
}
/* A few, most of whose registers are a few neighbours, for the JIT to have
 * them in its own while it needs some for an operation. */
static void u_vop(void) {
    const unsigned near = rr(32);
#define VR() (rr(5) ? (near + rr(5)) % 32 : rr(32))
    for (unsigned n = 1 + rr(9); n; n--) {
        const unsigned g = rr(ngrp), end = g + 1 < ngrp ? vgrp[g + 1] : nvop;
        const unsigned i = vgrp[g] + rr(end - vgrp[g]), f = vop[i].f;
        uint32_t w = vop[i].w;
        if (f & V_RM) w |= VR() << 16;
        if (f & V_RA) w |= VR() << 10;
        if (f & V_RM4) w |= VR() % 16 << 16;
        if (f & V_COND) w |= rr(16) << 12;
        if (!(f & V_IMM)) w |= (f & V_GN ? rsz() : VR()) << 5;
        if (f & V_NZCV) w |= rr(16);
        else if (!(f & V_FD0)) w |= f & V_GD ? rdz(0) : VR();
        put(w);
    }
#undef VR
}

static void u_jump(void) {           /* ADR x25, over; BR x25; what it skips */
    unsigned k = 1 + rr(3);
    put(0x10000019u | (2 + k) << 5);
    put(0xD61F0320u);
    while (k--) put(0xD4200000u);                        /* BRK #0 */
}
static void u_branch(void) {         /* short forward skip over 1-3 units */
    unsigned pos = nw, k = 1 + rr(3);
    put(0);                          /* placeholder, patched below */
    for (unsigned i = 0; i < k; i++) unit(0);
    uint32_t off = nw - pos;         /* words from branch to fall-in point */
    switch (rr(4)) {
    case 0: code[pos] = 0x54000000u | off << 5 | rr(14); break;          /* B.cond */
    case 1: code[pos] = (rr(2) ? 0xB4000000u : 0x34000000u) | off << 5 | rsz(); break; /* CBZ */
    case 2: code[pos] = (rr(2) ? 0xB5000000u : 0x35000000u) | off << 5 | rsz(); break; /* CBNZ */
    default: {
        unsigned bit = rr(64), r = rsz();
        code[pos] = (rr(2) ? 0x36000000u : 0x37000000u) | (bit >> 5) << 31 |
                    (bit & 31) << 19 | off << 5 | r;
    } }
}

/* The units, and how often each comes. */
static const struct { unsigned weight; void (*emit)(void); } units[] = {
    { 8, u_addsub_imm }, { 6, u_logic_imm }, { 5, u_movewide }, { 5, u_bitfield },
    { 2, u_extr }, { 7, u_logic_reg }, { 7, u_addsub_shifted }, { 3, u_addsub_ext },
    { 3, u_adcsbc }, { 4, u_csel }, { 3, u_ccmp }, { 4, u_dp3 }, { 3, u_dp2 },
    { 2, u_dp1 }, { 1, u_adr }, { 6, u_ldst_imm }, { 2, u_ldst_wb }, { 2, u_ldst_ro },
    { 3, u_ldstp }, { 3, u_ldst_run }, { 7, u_ldst_ptr }, { 2, u_ldstp_v }, { 2, u_sp },
    { 1, u_excl }, { 2, u_ldst_fp }, { 3, u_fp_2src }, { 2, u_fp_1src }, { 1, u_fcmp },
    { 1, u_fcsel }, { 1, u_fmov_gpr }, { 1, u_cvt }, { 3, u_simd }, { 1, u_simd_shift },
    { 7, u_vop }, { 1, u_jump }, { 9, u_branch },       /* last: it nests no other */
};
static void unit(int allow_branch) {
    unsigned n = sizeof units / sizeof units[0] - (allow_branch ? 0 : 1), sum = 0, w;
    for (unsigned i = 0; i < n; i++) sum += units[i].weight;
    w = rr(sum);
    for (unsigned i = 0; i < n; w -= units[i++].weight)
        if (w < units[i].weight) { units[i].emit(); return; }
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s SEED [NINSNS [elf]]\n", argv[0]); return 2; }
    uint64_t seed = strtoull(argv[1], NULL, 0);
    rngs = seed * 0x9E3779B97F4A7C15ULL + 1;
    unsigned n = (argc > 2) ? (unsigned)atoi(argv[2]) : 0;
    if (!n) n = 64 + (unsigned)(rnd() % 448);      /* 64..511 units */
    const int elf = argc > 3;
    if (elf) load_base = 0x5540000000u;
    v_ops();

    if (elf) {                       /* mmap(far, its size, RW, PRIVATE|ANON|FIXED, -1, 0) */
        static const uint16_t rest[] = { 3, 0x32, 0xFFFF, 0 };
        movzk64(0, load_base | 1ULL << FAR_BIT);
        movzk64(1, BIN_SIZE);
        for (unsigned i = 0; i < 4; i++) put(0xD2800000u | (uint32_t)rest[i] << 5 | (2 + i));
        put(0xD2800000u | 222u << 5 | 8);
        put(0xD4000001u);
    }
    /* Prologue: seed GPRs, reserved bases, V registers. */
    for (unsigned r = 0; r < 26; r++) movzk64(r, rnd());
    movzk64(29, rnd()); movzk64(30, rnd());
    movzk64(26, load_base + POOL_OFF);
    movzk64(28, load_base + SCRATCH_OFF);
    sp_mid();
    put(0xD2800000u | (uint32_t)(rnd() & 0x3F8) << 5 | 27);   /* MOVZ x27 */
    for (unsigned v = 0; v < 32; v++)                          /* LDR Qv */
        put(0x3DC00000u | rr(0x100) << 10 | 26u << 5 | v);

    for (unsigned i = 0; i < n; i++) unit(1);

    /* Epilogue: fold V regs + FPSR into x0..x2 (cpu_dump shows only GPRs),
     * then HLT #0. EOR x0, x1, x0, ror #13 mixes to prevent cancellation. */
    for (unsigned v = 0; v < 32; v++) {
        put(0x4E083C00u | v << 5 | 1);             /* UMOV x1, Vv.d[0] */
        put(0xCAC03420u);
        put(0x4E183C00u | v << 5 | 1);             /* UMOV x1, Vv.d[1] */
        put(0xCAC03420u);
    }
    put(0xD53B4420u | 2);                          /* MRS x2, FPSR */
    put(0xD4400000u);                              /* HLT #0 */

    /* Image: code | pad | pool | scratch (both random-initialized). */
    static uint8_t img[BIN_SIZE];
    memcpy(img, code, nw * 4);
    for (unsigned i = POOL_OFF; i < BIN_SIZE; i++) img[i] = (uint8_t)rnd();
    /* One in four of the pool's vectors holds what FP treats apart: zeros,
     * infinities, NaNs of both kinds, subnormals, small integers. */
    for (unsigned i = POOL_OFF; i < POOL_OFF + POOL_SIZE; i += 16) {
        static const uint64_t special[][8] = {
            { 0, 0x8000, 0x7C00, 0xFC00, 0x7E01, 0x7D01, 0x0001, 0x3C00 },
            { 0, 0x80000000u, 0x7F800000u, 0xFF800000u, 0x7FC00001u, 0x7FA00001u, 1, 0x3F800000u },
            { 0, 0x8000000000000000u, 0x7FF0000000000000u, 0xFFF0000000000000u,
              0x7FF8000000000001u, 0x7FF4000000000001u, 1, 0x3FF0000000000000u } };
        if (rr(4)) continue;
        unsigned z = rr(3), bytes = 2u << z;
        for (unsigned b = 0; b < 16; b += bytes) memcpy(img + i + b, &special[z][rr(8)], bytes);
    }
    if (elf) {
        static union { struct { Elf64_Ehdr e; Elf64_Phdr p; } h; uint8_t page[4096]; } f;
        f.h.e = (Elf64_Ehdr){ .e_ident = { 0x7F, 'E', 'L', 'F', ELFCLASS64, ELFDATA2LSB, EV_CURRENT },
            .e_type = ET_EXEC, .e_machine = EM_AARCH64, .e_version = EV_CURRENT, .e_entry = load_base,
            .e_phoff = offsetof(__typeof__(f.h), p), .e_ehsize = sizeof f.h.e,
            .e_phentsize = sizeof f.h.p, .e_phnum = 1 };
        f.h.p = (Elf64_Phdr){ .p_type = PT_LOAD, .p_flags = PF_R | PF_W | PF_X, .p_align = 4096,
            .p_offset = sizeof f, .p_vaddr = load_base, .p_filesz = BIN_SIZE, .p_memsz = BIN_SIZE };
        fwrite(&f, 1, sizeof f, stdout);
    }
    fwrite(img, 1, BIN_SIZE, stdout);
    return 0;
}
