/* Exception flags from numbers an instruction does not have for operands,
 * against qemu-aarch64: fp16_upperlane.c for single and double precision.
 *
 * `fadd v0.2s, v1.2s, v2.2s` reads half of each register, and a host's vector
 * instruction reads all of it: the sum is right and the flags are of four sums,
 * two of them of whatever the upper halves had. The JIT on x86-64 did that, for
 * every instruction with a .2s form. A scalar instruction has one lane that is
 * its own. So the lanes an instruction reads have numbers here that raise
 * nothing (small integers, and their quotients and roots exact), and the others
 * signaling NaNs, denormals, the largest numbers, zeros and infinities, against
 * each other in four ways. A line is an instruction: what it gave, and the
 * flags it left with each of the four, all of them to be 0. "differ", if what it
 * gave was not the same for all.
 *
 * The second half is about numbers in between: a double on its way to half
 * precision by way of single is rounded twice, and a root taken in both
 * precisions, to have one of them, has the flags of both. And about numbers
 * converted to go nowhere: into XZR, a conversion is its flags and nothing
 * else, and the JIT on AArch64 took it for nothing at all. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef union { uint32_t s[4]; uint64_t d[2]; } V;

/* v0 for an accumulator, v1 and v2 two operands, v3 a square to be the only
 * one; w9 and x9 what goes to or from a general register. */
#define DEFINE(name, kind, insn) \
    __attribute__((noinline)) \
    static void op_##name(const V in[4], V *out, uint64_t *x, uint64_t *fpsr) { \
        uint64_t f; \
        register uint64_t r __asm__("x9") = 6; \
        __asm__ volatile("ldp q0,q1,[%2]\n ldp q2,q3,[%2,#32]\n msr fpsr,xzr\n " \
                         insn "\n mrs %1,fpsr\n str q0,[%3]\n" \
                         : "+r"(r), "=&r"(f) : "r"(in), "r"(out) \
                         : "v0", "v1", "v2", "v3", "cc", "memory"); \
        *x = r; *fpsr = f; \
    }
#define TWO(X, op)  X(op##_2s, V2S, #op " v0.2s,v1.2s,v2.2s")
#define ONE(X, op)  X(op##_2s, V2S, #op " v0.2s,v3.2s")
#define ZERO(X, op) X(op##0_2s, V2S, #op " v0.2s,v3.2s,#0.0")
#define SCL2(X, op) X(op##_s, S1, #op " s0,s1,s2") X(op##_d, D1, #op " d0,d1,d2")
#define SCL1(X, op) X(op##_s, S1, #op " s0,s3")    X(op##_d, D1, #op " d0,d3")
#define SCL4(X, op) X(op##_s, S1, #op " s0,s1,s2,s0") X(op##_d, D1, #op " d0,d1,d2,d0")
#define TOINT(X, op) X(op##_ws, S1, #op " w9,s3")  X(op##_xd, D1, #op " x9,d3")
#define OPS(X) \
    TWO(X, fadd) TWO(X, fsub) TWO(X, fmul) TWO(X, fdiv) TWO(X, fabd) TWO(X, faddp) \
    TWO(X, fmla) TWO(X, fmls) TWO(X, fmulx) TWO(X, frecps) TWO(X, frsqrts) \
    TWO(X, fmax) TWO(X, fmin) TWO(X, fmaxnm) TWO(X, fminnm) \
    TWO(X, fmaxp) TWO(X, fminp) TWO(X, fmaxnmp) TWO(X, fminnmp) \
    TWO(X, fcmeq) TWO(X, fcmge) TWO(X, fcmgt) TWO(X, facge) TWO(X, facgt) \
    ONE(X, fabs) ONE(X, fneg) ONE(X, fsqrt) ONE(X, frecpe) ONE(X, frsqrte) \
    ONE(X, frintn) ONE(X, frintm) ONE(X, frintp) ONE(X, frintz) ONE(X, frinta) \
    ONE(X, frintx) ONE(X, frinti) ONE(X, fcvtns) ONE(X, fcvtmu) ONE(X, fcvtps) \
    ONE(X, fcvtzs) ONE(X, fcvtzu) ONE(X, fcvtas) ONE(X, scvtf) ONE(X, ucvtf) \
    ZERO(X, fcmeq) ZERO(X, fcmge) ZERO(X, fcmgt) ZERO(X, fcmle) ZERO(X, fcmlt) \
    X(fmul_2s_e, S1V, "fmul v0.2s,v1.2s,v2.s[0]") \
    X(fmla_2s_e, S1V, "fmla v0.2s,v1.2s,v2.s[0]") \
    X(fmls_2s_e, S1V, "fmls v0.2s,v1.2s,v2.s[0]") \
    X(fmulx_2s_e, S1V, "fmulx v0.2s,v1.2s,v2.s[0]") \
    X(fcvtl_2d, V2S, "fcvtl v0.2d,v3.2s") \
    X(fcvtl_4s, V4H, "fcvtl v0.4s,v3.4h") \
    SCL2(X, fadd) SCL2(X, fsub) SCL2(X, fmul) SCL2(X, fdiv) SCL2(X, fnmul) \
    SCL2(X, fmax) SCL2(X, fmin) SCL2(X, fmaxnm) SCL2(X, fminnm) \
    SCL2(X, fabd) SCL2(X, fmulx) SCL2(X, frecps) SCL2(X, frsqrts) \
    SCL2(X, fcmeq) SCL2(X, fcmge) SCL2(X, fcmgt) SCL2(X, facge) SCL2(X, facgt) \
    SCL4(X, fmadd) SCL4(X, fmsub) SCL4(X, fnmadd) SCL4(X, fnmsub) \
    SCL1(X, fmov) SCL1(X, fabs) SCL1(X, fneg) SCL1(X, fsqrt) \
    SCL1(X, frintn) SCL1(X, frintm) SCL1(X, frintp) SCL1(X, frintz) \
    SCL1(X, frinta) SCL1(X, frintx) SCL1(X, frinti) \
    SCL1(X, frecpe) SCL1(X, frsqrte) SCL1(X, frecpx) SCL1(X, scvtf) SCL1(X, fcvtzs) \
    TOINT(X, fcvtzs) TOINT(X, fcvtnu) TOINT(X, fcvtms) TOINT(X, fcvtau) \
    X(fcmp_s, S1, "fcmp s1,s2\n cset x9,gt") X(fcmp_d, D1, "fcmp d1,d2\n cset x9,gt") \
    X(fcmpe_s, S1, "fcmpe s1,s2\n cset x9,gt") X(fcmp0_d, D1, "fcmp d1,#0.0\n cset x9,gt") \
    X(fccmp_s, S1, "fccmp s1,s2,#0,al\n cset x9,gt") \
    X(fcvt_ds, S1, "fcvt d0,s3") X(fcvt_hs, S1, "fcvt h0,s3") \
    X(fcvt_sd, D1, "fcvt s0,d3") X(fcvt_hd, D1, "fcvt h0,d3") \
    X(fcvt_sh, H1, "fcvt s0,h3") X(fcvt_dh, H1, "fcvt d0,h3") \
    X(faddp_s2, V2S, "faddp s0,v1.2s") X(fmaxp_s2, V2S, "fmaxp s0,v1.2s") \
    X(fmul_s_e, S1, "fmul s0,s1,v2.s[0]") X(fmla_s_e, S1, "fmla s0,s1,v2.s[0]") \
    X(fmul_d_e, D1, "fmul d0,d1,v2.d[0]") X(fmls_d_e, D1, "fmls d0,d1,v2.d[0]")
OPS(DEFINE)

/* How many lanes, and of what, an instruction reads: the first two singles or
 * the first; two but for the second operand's; the first double; the first four
 * halves or the first. */
enum { V2S, S1, S1V, D1, V4H, H1 };
#define ENTRY(name, kind, insn) { #name, kind, op_##name },
static const struct {
    const char *name; int kind; void (*run)(const V *, V *, uint64_t *, uint64_t *);
} ops[] = { OPS(ENTRY) };

/* What is in the way: by what it is up against, and the register. */
static const uint32_t junk_s[4][4] = {
    { 0x7f800001u, 0x7fa00000u, 0xffbfffffu, 0x7f800001u },     /* signaling NaNs */
    { 0x7f7fffffu, 0x7f7fffffu, 0x7f7fffffu, 0x7f7fffffu },     /* the largest */
    { 0x00000000u, 0x7f800000u, 0x00000000u, 0xbf800000u },     /* 0 with inf, 0 with -1 */
    { 0x00000001u, 0x7f800000u, 0xff800000u, 0x007fffffu },     /* denormals, inf with -inf */
};
static const uint64_t junk_d[4][4] = {
    { 0x7ff0000000000001ULL, 0x7ff4000000000000ULL, 0xfff7ffffffffffffULL, 0x7ff0000000000001ULL },
    { 0x7fefffffffffffffULL, 0x7fefffffffffffffULL, 0x7fefffffffffffffULL, 0x7fefffffffffffffULL },
    { 0x0000000000000000ULL, 0x7ff0000000000000ULL, 0x0000000000000000ULL, 0xbff0000000000000ULL },
    { 0x0000000000000001ULL, 0x7ff0000000000000ULL, 0xfff0000000000000ULL, 0x000fffffffffffffULL },
};

static void operands(V in[4], int kind, int way) {
    static const uint32_t s[4][2] = {                            /* 1 8; 6 -4; 2 4; 16 4 */
        { 0x3f800000u, 0x41000000u }, { 0x40c00000u, 0xc0800000u },
        { 0x40000000u, 0x40800000u }, { 0x41800000u, 0x40800000u } };
    static const uint64_t d[4] = { 0x3ff0000000000000ULL, 0x4018000000000000ULL,
                                   0x4000000000000000ULL, 0x4030000000000000ULL };
    for (int r = 0; r < 4; r++) {
        for (int i = 0; i < 4; i++) in[r].s[i] = junk_s[way][(r + i) & 3];
        if (kind == D1) {
            in[r].d[0] = d[r];
            in[r].d[1] = junk_d[way][r];
        } else if (kind == V4H) {
            in[r].d[0] = 0x3c00400044004800ULL;
        } else if (kind == H1) {
            in[r].d[0] = 0x7d007bff00014800ULL;
        } else {
            in[r].s[0] = s[r][0];
            if (kind == V2S || (kind == S1V && r != 2)) in[r].s[1] = s[r][1];
        }
    }
}

/* One conversion or root, of numbers in between. */
__attribute__((noinline)) static uint64_t half_of(double x, uint64_t *fpsr) {
    uint64_t r, f;
    __asm__ volatile("msr fpsr,xzr\n fcvt h0,%d2\n mrs %1,fpsr\n fmov %w0,s0"
                     : "=r"(r), "=&r"(f) : "w"(x) : "v0");
    *fpsr = f;
    return (uint32_t)r;
}
__attribute__((noinline)) static uint64_t single_of(double x, uint64_t *fpsr) {
    uint64_t r, f;
    __asm__ volatile("msr fpsr,xzr\n fcvt s0,%d2\n mrs %1,fpsr\n fmov %w0,s0"
                     : "=r"(r), "=&r"(f) : "w"(x) : "v0");
    *fpsr = f;
    return (uint32_t)r;
}
__attribute__((noinline)) static void roots(const double in[2], uint64_t out[2], uint64_t *fpsr) {
    uint64_t f;
    __asm__ volatile("ldr q1,[%1]\n msr fpsr,xzr\n fsqrt v0.2d,v1.2d\n mrs %0,fpsr\n str q0,[%2]"
                     : "=&r"(f) : "r"(in), "r"(out) : "v0", "v1", "memory");
    *fpsr = f;
}

#define TO_ZR(name, insn) \
    __attribute__((noinline)) static uint64_t name(double x) { \
        uint64_t f; \
        __asm__ volatile("msr fpsr,xzr\n " insn "\n mrs %0,fpsr" : "=&r"(f) : "w"(x)); \
        return f; \
    }
TO_ZR(zs_x, "fcvtzs xzr,%d1") TO_ZR(zu_x, "fcvtzu xzr,%d1")
TO_ZR(zs_w, "fcvtzs wzr,%d1") TO_ZR(zu_w, "fcvtzu wzr,%d1") TO_ZR(ns_x, "fcvtns xzr,%d1")

int main(void) {
    enum { RUNS = 24 };                          /* for a translator that waits for a few */
    uint64_t f;
    for (unsigned k = 0; k < sizeof ops / sizeof *ops; k++) {
        V in[4], out, first = { .d = { 0, 0 } };
        uint64_t x, x_first = 0, flags[4] = { 0, 0, 0, 0 };
        int differ = 0;
        for (int run = 0; run < RUNS; run++)
            for (int way = 0; way < 4; way++) {
                operands(in, ops[k].kind, way);
                ops[k].run(in, &out, &x, &f);
                if (!run && !way) first = out, x_first = x;
                differ |= memcmp(&first, &out, sizeof out) != 0 || x != x_first;
                flags[way] |= f;
            }
        printf("%-10s %016llx:%016llx %llx  %llx %llx %llx %llx%s\n", ops[k].name,
               (unsigned long long)first.d[1], (unsigned long long)first.d[0],
               (unsigned long long)x_first, (unsigned long long)flags[0],
               (unsigned long long)flags[1], (unsigned long long)flags[2],
               (unsigned long long)flags[3], differ ? "  differ" : "");
    }

    static const double between[] = {
        0x1.002p0,                               /* halfway: to even */
        0x1.0020000001p0,                        /* a little more: up */
        0x1.0060000001p0, 0x1.005ffffffp0,       /* the next halfway's sides */
        -0x1.0020000001p0, 0x1.ffe0000001p3, 0x1.ffdffffffp15, 0x1.ffep15,
        0x1.8000000001p-24, 0x1.0000000001p-25, 0x1p-25, 0x1p-24,
        0x1.004p0, 0x1.0000001p0, 1e300, 1e-300,
    };
    for (unsigned i = 0; i < sizeof between / sizeof *between; i++) {
        uint64_t h = 0, s = 0, g = 0;
        for (int run = 0; run < RUNS; run++) h = half_of(between[i], &f);
        for (int run = 0; run < RUNS; run++) s = single_of(between[i], &g);
        printf("%-22a h %04llx %llx  s %08llx %llx\n", between[i], (unsigned long long)h,
               (unsigned long long)f, (unsigned long long)s, (unsigned long long)g);
    }
    static const double sq[][2] = {
        { 1e300, 0x1p-900 }, { 4.0, 1e-300 }, { 0x1p1000, 0x1p-1000 }, { 2.0, 16.0 },
    };
    for (unsigned i = 0; i < sizeof sq / sizeof *sq; i++) {
        uint64_t out[2] = { 0, 0 };
        for (int run = 0; run < RUNS; run++) roots(sq[i], out, &f);
        printf("fsqrt .2d %a %a: %016llx %016llx %llx\n", sq[i][0], sq[i][1],
               (unsigned long long)out[0], (unsigned long long)out[1], (unsigned long long)f);
    }
    static const double nowhere[] = {
        1.0, 1.5, -0.5, -2.0, 0x1p31, -0x1.0000000002p31, 0x1p32, 0x1p63, 0x1p64, 1e300,
        __builtin_nan(""), __builtin_inf(), 1e-310, -0.0,
    };
    for (unsigned i = 0; i < sizeof nowhere / sizeof *nowhere; i++) {
        static uint64_t (*const to[])(double) = { zs_x, zu_x, zs_w, zu_w, ns_x };
        printf("to nowhere %-20a", nowhere[i]);
        for (unsigned k = 0; k < sizeof to / sizeof *to; k++) {
            for (int run = 0; run < RUNS; run++) f = to[k](nowhere[i]);
            printf(" %llx", (unsigned long long)f);
        }
        printf("\n");
    }
    return 0;
}
