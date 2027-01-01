/* Architecturally-unallocated encodings must raise SIGILL, and their valid
 * boundary neighbors must not. Probes the lax decodes tightened in the
 * DP-register and load/store spaces (logical/add-sub shifted imm6>=32 in
 * 32-bit, ROR on add/sub, extended-register imm3>4, sf=0 widening
 * multiplies, SIMD&FP Q-form with size!=0, SIMD&FP forms in the LDTR/STTR
 * space) plus reserved AdvSIMD-copy imm5/imm4/Q combinations (gated in both
 * the interpreter and the JIT frontend), the sizes the AdvSIMD
 * three-different group does not allocate, modified immediates with bit 11
 * set, the gaps of the scalar AdvSIMD groups, CASP's odd registers, and CAS
 * and CASP with bits 14:10 not all ones.
 * Each probe prints "sigill" or "ran"; qemu is the oracle, so a divergence in
 * either direction — an encoding we still accept, or one we over-tightened —
 * shows as a diff. */
#include <stdio.h>
#include <signal.h>
#include <setjmp.h>
#include <stdint.h>

static sigjmp_buf jb;

static void on_sigill(int sig) {
    (void)sig;
    siglongjmp(jb, 1);
}

static char buf[32] __attribute__((aligned(16)));

/* Each probe points x1 at a readable buffer (harmless if a lax
 * implementation executes a memory form) and executes one fixed instruction
 * word. x1 is loaded inside the asm: sigsetjmp is a call and would clobber a
 * register-asm variable placed there earlier. */
#define PROBE(name, word)                                                     \
    do {                                                                      \
        if (sigsetjmp(jb, 1) == 0) {                                          \
            __asm__ volatile("mov x1, %0\n\t.inst " #word                     \
                             : : "r"(buf)                                     \
                             : "x0", "x1", "x2", "v0", "v1", "cc", "memory"); \
            printf("%-28s ran\n", name);                                      \
        } else {                                                              \
            printf("%-28s sigill\n", name);                                   \
        }                                                                     \
    } while (0)

int main(void) {
    struct sigaction sa = { 0 };
    sa.sa_handler = on_sigill;
    sigaction(SIGILL, &sa, 0);
    setvbuf(stdout, 0, _IONBF, 0);   /* keep verdicts if a probe crashes */

    /* ---- unallocated: DP-register ---- */
    PROBE("and w, lsl #32",      0x0A028020);  /* logical shifted, sf=0 imm6=32 */
    PROBE("add w, lsl #32",      0x0B028020);  /* add/sub shifted, sf=0 imm6=32 */
    PROBE("add x, ror #1",       0x8BC20420);  /* add/sub shifted, ROR */
    PROBE("add x, uxtx #5",      0x8B227420);  /* add/sub extended, imm3=5 */
    PROBE("smaddl sf=0",         0x1B227C20);  /* widening multiply needs sf=1 */

    /* ---- unallocated: DP-immediate ----
     * These live in the predecode classifier as well as the decoder, and the
     * suite runs the default (predecode) engine, so a classifier that skips
     * the guard shows up right here. */
    PROBE("movz w, lsl #32",     0x52C00020);  /* 32-bit move-wide: hw<2 only */
    PROBE("movn w, lsl #48",     0x12E00020);
    PROBE("movk w, lsl #32",     0x72C00020);
    PROBE("extr w, N=1",         0x13C20020);  /* N must equal sf */
    PROBE("extr w, bit21=1",     0x13A20020);  /* bit21 must be 0 */
    PROBE("extr w, op54!=0",     0x33820020);  /* bits 30:29 are RES0 */
    PROBE("bitfield opc=3",      0x73000020);  /* no such bitfield instruction */
    PROBE("bitfield x, N=0",     0xD3000020);  /* N must equal sf */

    /* ---- unallocated: DP-register RES0 fields ---- */
    PROBE("madd, op54!=0",       0x3B020C20);  /* bits 30:29 are RES0 */
    PROBE("add x, uxtx opt=1",   0x8B627020);  /* opt (bits 23:22) must be 0 */
    PROBE("ccmp, S=0",           0xDA400820);  /* S must be 1 */
    PROBE("ccmp, o3=1",          0xFA400830);  /* bit 4 must be 0 */
    PROBE("csel, S=1",           0xBA820020);  /* S must be 0 */
    PROBE("csel, op2<1>=1",      0x9A820820);  /* bit 11 must be 0 */

    /* ---- unallocated: loads/stores ---- */
    PROBE("ldr q-form size=1",   0x7DC00020);  /* opc&2 with size!=0 */
    PROBE("ldtr-space simd",     0xBC400820);  /* no SIMD&FP unprivileged form */

    /* opc==3 (signed load, 32-bit result) exists only for B/H sizes; the word
     * and doubleword columns are unallocated in every addressing mode. */
    PROBE("ldr size=2 opc=3 uoff", 0xB9C00020);
    PROBE("ldur size=2 opc=3",     0xB8C00020);
    PROBE("ldr size=2 opc=3 ro",   0xB8E06820);
    PROBE("ldr size=3 opc=3 uoff", 0xF9C00020);

    /* SIMD&FP pair with opc==3, every addressing mode. The V branch derives
     * scale = opc+2, so accepting these yields a 32-byte "element" that
     * reaches mem_read/mem_write against a u64 stack slot: the load direction
     * overran the emulator's stack with guest bytes, the store direction
     * copied emulator stack into guest memory. */
    PROBE("stnp v, opc=3",       0xEC000420);
    PROBE("ldnp v, opc=3",       0xEC400420);
    PROBE("stp v, opc=3, post",  0xEC800420);
    PROBE("ldp v, opc=3, post",  0xECC00420);
    PROBE("stp v, opc=3, off",   0xED000420);
    PROBE("ldp v, opc=3, off",   0xED400420);
    PROBE("stp v, opc=3, pre",   0xED800420);
    PROBE("ldp v, opc=3, pre",   0xEDC00420);

    /* ---- unallocated: AdvSIMD three-different ----
     * Every form in the group widens, so size==0b11 has no allocation
     * anywhere in it, and the three doubling saturating forms have no
     * 8-bit source either. Accepting size==0b11 was not just a wrong
     * answer: the narrowing opcodes shifted a 64-bit value by 64. */
    PROBE("saddl size=3",        0x0EE00020);
    PROBE("uaddw size=3",        0x2EE01020);
    PROBE("addhn size=3",        0x0EE04020);
    PROBE("raddhn size=3",       0x2EE04020);
    PROBE("umull size=3",        0x2EE0C020);
    PROBE("sqdmull size=3",      0x0EE0D020);
    PROBE("sqdmlal size=0",      0x0E209020);
    PROBE("sqdmlsl size=0",      0x0E20B020);
    PROBE("sqdmull size=0",      0x0E20D020);

    /* ---- unallocated: AdvSIMD copy ---- */
    PROBE("dup v.2d q=0",        0x0E080400);  /* .d element form needs Q=1 */
    PROBE("copy imm5=0",         0x0E000420);  /* no allocated element size */
    PROBE("smov w, v.s",         0x0E042C20);  /* SMOV Wd takes only B/H */
    PROBE("umov w, v.d",         0x0E083C20);  /* UMOV .d form needs Q=1 */
    PROBE("ins v.s, w, q=0",     0x0E0C1C20);  /* both INS forms need Q=1 */
    PROBE("ins v.b, v.b, q=0",   0x2E030420);

    /* ---- unallocated: AdvSIMD modified immediate ----
     * Bit 11 is set in FMOV's half-precision form only (and in what qemu 8.2
     * takes for that, bit 29 set: not asked here). */
    PROBE("movi v.4s, o2=1",     0x4F000C20);
    PROBE("mvni v.8h, o2=1",     0x6F008C20);
    PROBE("movi v.16b, o2=1",    0x4F00EC20);
    PROBE("fmov v.1d",           0x2F00F420);  /* .2d has no 64-bit form */

    /* ---- unallocated: two-register miscellaneous, the converts ----
     * The scalar half-precision one is a word the JIT's AArch64 backend gives
     * the host as it is, for the instructions beside it. */
    PROBE("fcvtn, size=3",       0x0EE16820);
    PROBE("fcvtl, size=2",       0x0EA17820);
    PROBE("frecpx h, bit23=0",   0x5E79F820);

    /* ---- unallocated: scalar AdvSIMD, beside what is allocated ----
     * The half-precision three-same page has no FADD in its scalar form, and
     * only the saturating left shifts have elements narrower than 64 bits.
     * Bit 31 is clear in the whole of the scalar space. */
    PROBE("fadd h, three-same",  0x5E401420);
    PROBE("fmul h, three-same",  0x7E401C20);
    PROBE("faddp h, bit23=1",    0x5EB0D820);
    PROBE("fmla h, size=1",      0x5F401020);
    PROBE("shl b",               0x5F095420);
    PROBE("srshr h",             0x5F1F2420);
    PROBE("sqshlu s, U=0",       0x5F216420);
    PROBE("sqadd b, bit31=1",    0xDE200C20);
    PROBE("fabd h, bit31=1",     0xFEC01420);
    PROBE("fmul h, [0], bit31=1", 0xDF009020);
    PROBE("sqshl b, bit31=1",    0xDF097420);

    /* ---- unallocated: LSE atomic-memory-operation page with V=1 ----
     * The page is defined for V (bit 26) == 0 only. These are gated in the
     * JIT frontend as well as the decoder, and a lax gate does not merely
     * mis-execute — it performs the atomic, writing guest memory. */
    PROBE("ldadd v=1",           0xFC220020);
    PROBE("ldadd v=1, 32-bit",   0xBC220020);
    PROBE("swp v=1",             0xFC228020);
    PROBE("ldclr v=1",           0xFC221020);
    PROBE("ldapr v=1",           0xFC3FC020);

    /* ---- unallocated: CASP with an odd register ----
     * Each pair is named by its even register. Rs==31 was the bad one: its
     * second register was the 33rd of 31, PSTATE's place in the emulator's
     * CPU, which the compare read and the old value was written to. */
    PROBE("casp x, Rs=31",       0x483F7C22);
    PROBE("casp x, Rt=31",       0x48207C3F);
    PROBE("casp x, Rs=1",        0x48217C22);
    PROBE("casp x, Rt=1",        0x48207C21);
    PROBE("casp w, Rs=31",       0x083F7C22);
    PROBE("casp w, Rt=31",       0x08207C3F);
    PROBE("caspal x, Rs=31",     0x487FFC22);

    /* ---- unallocated: CAS and CASP with bits 14:10 not all ones ----
     * An LDXP/STXP's Rt2 is there. The JIT frontend inlines CAS, so it gates
     * this as well as the decoder. */
    PROBE("cas x, Rt2=0",        0xC8A20020);
    PROBE("cas x, Rt2=30",       0xC8A27820);
    PROBE("cas x, Rt2=15",       0xC8A23C20);
    PROBE("casal x, Rt2=0",      0xC8E28020);
    PROBE("cas w, Rt2=0",        0x88A20020);
    PROBE("cash, Rt2=0",         0x48A20020);
    PROBE("casb, Rt2=0",         0x08A20020);
    PROBE("casp x, Rt2=0",       0x48200022);
    PROBE("casp x, Rt2=30",      0x48207822);
    PROBE("casp w, Rt2=0",       0x08200022);

    /* ---- valid boundary neighbors: must execute ---- */
    PROBE("casp x0, x1, x2, x3, [x1]",   0x48207C22);
    PROBE("casp w0, w1, w2, w3, [x1]",   0x08207C22);
    PROBE("casp x0, x1, x30, xzr, [x1]", 0x48207C3E);  /* the last even one */
    PROBE("cas x2, x0, [x1]",    0xC8A27C20);
    PROBE("casal x2, x0, [x1]",  0xC8E2FC20);
    PROBE("cas w2, w0, [x1]",    0x88A27C20);
    PROBE("cash w2, w0, [x1]",   0x48A27C20);
    PROBE("casb w2, w0, [x1]",   0x08A27C20);
    PROBE("ldadd x2, x0, [x1]",  0xF8220020);  /* the V=0 originals */
    PROBE("swp x2, x0, [x1]",    0xF8228020);
    PROBE("ldapr x0, [x1]",      0xF8BFC020);
    PROBE("add w, lsl #31",      0x0B027C20);  /* imm6=31 */
    PROBE("add x, uxtx #4",      0x8B227020);  /* imm3=4 */
    PROBE("ldr q0, [x1]",        0x3DC00020);  /* Q form with size=0 */
    PROBE("ldtr x0, [x1]",       0xF8400820);  /* integer LDTR: LDR at EL0 */
    PROBE("ldp q0, q1, [x1]",    0xAD400420);  /* opc=2: the valid Q pair */
    PROBE("stp q0, q1, [x1]",    0xAD000420);
    PROBE("saddl v.4s",          0x0EA00020);  /* three-different, size=2 */
    PROBE("addhn v.2s",          0x0EA04020);
    PROBE("sqdmull v.4s",        0x0E60D020);  /* doubling forms: size 1 and 2 */
    PROBE("sqdmull v.2d",        0x0EA0D020);
    PROBE("dup v.2d q=1",        0x4E080420);
    PROBE("smov w, v.b",         0x0E012C20);
    PROBE("movi v.4s",           0x4F000420);  /* bit 11 clear */
    PROBE("fmov v.2d",           0x6F00F420);
    PROBE("fcvtn v.4h",          0x0E216820);
    PROBE("fcvtl v.4s",          0x0E217820);
    PROBE("sqadd b",             0x5E200C20);
    PROBE("sqshl b, #1",         0x5F097420);
    PROBE("uqshl h, #15",        0x7F1F7420);
    PROBE("sqshlu s, #1",        0x7F216420);
    PROBE("shl d, #1",           0x5F415420);
    PROBE("movz w, lsl #16",     0x52A00020);  /* hw=1: the allowed neighbour */
    PROBE("extr w, #31",         0x1382FC20);
    PROBE("ldrsw x0, [x1]",      0xB9800020);  /* size=2 opc=2: the valid one */
    PROBE("ldrsh w0, [x1]",      0x79C00020);  /* size=1 opc=3 is allocated */
    PROBE("ubfm x0, x1, N=1",    0xD3400020);  /* the sf==N pairing that is legal */
    PROBE("madd w0, w1, w2, w3", 0x1B020C20);
    PROBE("ccmp x1, #0, #0, eq", 0xFA400820);
    PROBE("csel x0, x1, x2, eq", 0x9A820020);
    PROBE("extr w0, w1, w2, #0", 0x13820020);

    return 0;
}
