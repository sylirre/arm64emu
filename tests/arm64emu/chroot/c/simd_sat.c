/* Saturating AdvSIMD integer ops, at the values that actually saturate.
 *
 * SQABS/SQNEG negate their source, which saturates for the most-negative
 * value of the element width. At 64-bit elements that negation is signed
 * overflow in C: -INT64_MIN wraps back to INT64_MIN, and a clamp whose lower
 * bound *is* INT64_MIN cannot tell the difference, so the value came out
 * unsaturated. The narrower widths were always right, which is why this hid.
 *
 * qemu is the oracle. */
#include <stdio.h>
#include <stdint.h>

static uint64_t src[2], a[2], b[2];

#define S8MAX 0x7f7f7f7f7f7f7f7fULL
#define S8MIN 0x8080808080808080ULL
#define ONES  0xffffffffffffffffULL
#define SMALL 0x0101010101010101ULL

/* Two-input form: report the result register rather than just the flag. */
#define SHV(name, setup, insn)                                               \
    do {                                                                     \
        a[0] = a[1] = b[0] = b[1] = 0;                                       \
        setup;                                                               \
        uint64_t lo, hi;                                                     \
        __asm__ __volatile__("ldr q0, [%2]\n\t" "ldr q1, [%3]\n\t"           \
                             "movi v3.2d, #0\n\t" insn "\n\t"                \
                             "mov %0, v3.d[0]\n\t" "mov %1, v3.d[1]"         \
                             : "=r"(lo), "=r"(hi) : "r"(a), "r"(b)           \
                             : "v0", "v1", "v3", "memory");                  \
        printf("%-14s %016llx%016llx\n", name,                               \
               (unsigned long long)hi, (unsigned long long)lo);              \
    } while (0)

/* Clear FPSR, run one saturating op, report the sticky QC bit. */
#define QC(name, setup, insn)                                                \
    do {                                                                     \
        a[0] = a[1] = b[0] = b[1] = 0;                                       \
        setup;                                                               \
        uint64_t fpsr;                                                       \
        __asm__ __volatile__("msr fpsr, xzr\n\t"                             \
                             "ldr q0, [%1]\n\t" "ldr q1, [%2]\n\t"           \
                             insn "\n\t" "mrs %0, fpsr"                      \
                             : "=r"(fpsr) : "r"(a), "r"(b)                   \
                             : "v0", "v1", "v3", "memory");                  \
        printf("%-14s QC=%d\n", name, (int)((fpsr >> 27) & 1));              \
    } while (0)

#define VAL(name, insn)                                                      \
    do {                                                                     \
        uint64_t lo, hi;                                                     \
        __asm__ __volatile__("ldr q0, [%2]\n\t" insn "\n\t"                  \
                             "mov %0, v3.d[0]\n\t" "mov %1, v3.d[1]"         \
                             : "=r"(lo), "=r"(hi)                            \
                             : "r"(src) : "v0", "v3", "memory");             \
        printf("%-14s %016llx%016llx\n", name,                               \
               (unsigned long long)hi, (unsigned long long)lo);              \
    } while (0)

/* Scalar saturating left shift by immediate, over operands at either end of
 * the element and around where the shift begins to saturate: the whole result
 * register (but for the element it is zero) and QC. */
static void shift_row(const char *name, const uint64_t *r, const int *qc, int n) {
    printf("%-16s", name);
    for (int i = 0; i < n; i++)
        printf(" %llx%s%s", (unsigned long long)r[2 * i], r[2 * i + 1] ? "!" : "",
               qc[i] ? "*" : "");
    printf("\n");
}
#define SHI(insn, t, bits, sh)                                               \
    do {                                                                     \
        const uint64_t top = 1ULL << ((bits) - 1), lim = top >> (sh);        \
        const uint64_t in[] = { 0, 1, 2, lim - 1, lim, lim + 1, 2 * lim - 1, \
                                2 * lim, top - 1, top, top + 1, 2 * top - 1, \
                                0 - lim, 0 - lim - 1, 0x9669a55a78877fe1ULL }; \
        enum { N = sizeof in / sizeof in[0] };                               \
        uint64_t r[2 * N]; int qc[N];                                        \
        for (int i = 0; i < N; i++) {                                        \
            uint64_t v[2] = { in[i], ONES }, fpsr;                           \
            /* what is above the element is not its business */              \
            if ((bits) < 64) v[0] = (in[i] & (2 * top - 1)) | 0xa5ULL << ((bits) & 63); \
            __asm__ __volatile__("msr fpsr, xzr\n\t" "ldr q0, [%1]\n\t"     \
                                 "movi v3.16b, #0xff\n\t"                   \
                                 insn " " t "3, " t "0, #" #sh "\n\t"       \
                                 "mrs %0, fpsr\n\t" "str q3, [%2]"          \
                                 : "=&r"(fpsr) : "r"(v), "r"(&r[2 * i])      \
                                 : "v0", "v3", "memory");                    \
            qc[i] = (int)((fpsr >> 27) & 1);                                 \
        }                                                                    \
        shift_row(insn "." t " #" #sh, r, qc, N);                            \
    } while (0)
#define SHI3(t, bits, sh)                                                    \
    do { SHI("sqshl", t, bits, sh); SHI("uqshl", t, bits, sh);               \
         SHI("sqshlu", t, bits, sh); } while (0)

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);

    /* most-negative element, every width */
    src[0] = src[1] = 0x8000000000000000ULL;
    VAL("sqabs.2d",  "sqabs v3.2d, v0.2d");
    VAL("sqneg.2d",  "sqneg v3.2d, v0.2d");
    VAL("sqabs.d",   "sqabs d3, d0");
    VAL("sqneg.d",   "sqneg d3, d0");

    src[0] = src[1] = 0x8000000080000000ULL;
    VAL("sqabs.4s",  "sqabs v3.4s, v0.4s");
    VAL("sqneg.4s",  "sqneg v3.4s, v0.4s");

    src[0] = src[1] = 0x8000800080008000ULL;
    VAL("sqabs.8h",  "sqabs v3.8h, v0.8h");
    VAL("sqneg.8h",  "sqneg v3.8h, v0.8h");

    src[0] = src[1] = 0x8080808080808080ULL;
    VAL("sqabs.16b", "sqabs v3.16b, v0.16b");
    VAL("sqneg.16b", "sqneg v3.16b, v0.16b");

    /* neighbours that must NOT saturate */
    src[0] = src[1] = 0x8000000000000001ULL;
    VAL("sqabs.2d+1", "sqabs v3.2d, v0.2d");
    VAL("sqneg.2d+1", "sqneg v3.2d, v0.2d");
    src[0] = src[1] = 0x7fffffffffffffffULL;
    VAL("sqabs.2dmax", "sqabs v3.2d, v0.2d");
    VAL("sqneg.2dmax", "sqneg v3.2d, v0.2d");
    src[0] = src[1] = 0;
    VAL("sqabs.2dzero", "sqabs v3.2d, v0.2d");
    VAL("sqneg.2dzero", "sqneg v3.2d, v0.2d");

    /* ---- FPSR.QC, the sticky saturation flag ----
     * Every family below is fed an input that must clamp, so QC must come
     * back 1; the last group must NOT clamp, so QC must stay 0. Clamps
     * written by hand rather than through the shared sat_* helpers used to
     * produce the right value with the flag silently dropped. */
    QC("sqadd.16b",   (a[0]=a[1]=S8MAX, b[0]=b[1]=S8MAX), "sqadd v3.16b, v0.16b, v1.16b");
    QC("uqadd.16b",   (a[0]=a[1]=ONES,  b[0]=b[1]=ONES),  "uqadd v3.16b, v0.16b, v1.16b");
    QC("sqsub.16b",   (a[0]=a[1]=S8MIN, b[0]=b[1]=S8MAX), "sqsub v3.16b, v0.16b, v1.16b");
    QC("uqsub.16b",   (a[0]=a[1]=0,     b[0]=b[1]=ONES),  "uqsub v3.16b, v0.16b, v1.16b");

    QC("sqshl.16b",   (a[0]=a[1]=S8MAX, b[0]=b[1]=SMALL), "sqshl v3.16b, v0.16b, v1.16b");
    QC("uqshl.16b",   (a[0]=a[1]=ONES,  b[0]=b[1]=SMALL), "uqshl v3.16b, v0.16b, v1.16b");
    QC("sqrshl.16b",  (a[0]=a[1]=S8MAX, b[0]=b[1]=SMALL), "sqrshl v3.16b, v0.16b, v1.16b");
    QC("uqrshl.16b",  (a[0]=a[1]=ONES,  b[0]=b[1]=SMALL), "uqrshl v3.16b, v0.16b, v1.16b");
    QC("sqshl.d",     (a[0]=0x4000000000000000ULL, b[0]=4), "sqshl d3, d0, d1");
    QC("uqshl.d",     (a[0]=ONES, b[0]=4),                  "uqshl d3, d0, d1");
    QC("sqshl.d-neg", (a[0]=0x8000000000000000ULL, b[0]=4), "sqshl d3, d0, d1");
    QC("sqshl#.16b",  (a[0]=a[1]=S8MAX), "sqshl v3.16b, v0.16b, #3");
    QC("uqshl#.16b",  (a[0]=a[1]=ONES),  "uqshl v3.16b, v0.16b, #3");
    QC("sqshlu#neg",  (a[0]=a[1]=S8MIN), "sqshlu v3.16b, v0.16b, #3");
    QC("sqshlu#pos",  (a[0]=a[1]=S8MAX), "sqshlu v3.16b, v0.16b, #3");

    QC("sqshrn",      (a[0]=a[1]=0x7fff7fff7fff7fffULL), "sqshrn v3.8b, v0.8h, #3");
    QC("sqrshrn",     (a[0]=a[1]=0x7fff7fff7fff7fffULL), "sqrshrn v3.8b, v0.8h, #3");
    QC("uqshrn",      (a[0]=a[1]=ONES),                  "uqshrn v3.8b, v0.8h, #3");
    QC("uqrshrn",     (a[0]=a[1]=ONES),                  "uqrshrn v3.8b, v0.8h, #3");
    QC("uqshrn2",     (a[0]=a[1]=ONES),                  "uqshrn2 v3.16b, v0.8h, #3");
    QC("sqshrun",     (a[0]=a[1]=0x8000800080008000ULL), "sqshrun v3.8b, v0.8h, #3");
    QC("sqrshrun",    (a[0]=a[1]=0x8000800080008000ULL), "sqrshrun v3.8b, v0.8h, #3");
    QC("sqrshrun2",   (a[0]=a[1]=0x8000800080008000ULL), "sqrshrun2 v3.16b, v0.8h, #3");
    QC("uqshrn.s",    (a[0]=ONES),                       "uqshrn s3, d0, #3");
    QC("sqshrun.s",   (a[0]=0x8000000000000000ULL),      "sqshrun s3, d0, #3");

    QC("sqxtn",       (a[0]=a[1]=0x7fff7fff7fff7fffULL), "sqxtn v3.8b, v0.8h");
    QC("uqxtn",       (a[0]=a[1]=ONES),                  "uqxtn v3.8b, v0.8h");
    QC("uqxtn2",      (a[0]=a[1]=ONES),                  "uqxtn2 v3.16b, v0.8h");
    QC("sqxtun",      (a[0]=a[1]=0x8000800080008000ULL), "sqxtun v3.8b, v0.8h");
    QC("uqxtn.b",     (a[0]=0xffff),                     "uqxtn b3, h0");

    QC("sqabs.d",     (a[0]=0x8000000000000000ULL),      "sqabs d3, d0");
    QC("sqneg.d",     (a[0]=0x8000000000000000ULL),      "sqneg d3, d0");
    QC("sqabs.16b",   (a[0]=a[1]=S8MIN),                 "sqabs v3.16b, v0.16b");

    QC("sqdmulh.8h",  (a[0]=a[1]=0x8000800080008000ULL,
                       b[0]=b[1]=0x8000800080008000ULL), "sqdmulh v3.8h, v0.8h, v1.8h");
    QC("sqdmull.4s",  (a[0]=a[1]=0x8000800080008000ULL,
                       b[0]=b[1]=0x8000800080008000ULL), "sqdmull v3.4s, v0.4h, v1.4h");

    QC("suqadd.16b",  (a[0]=a[1]=S8MAX, b[0]=b[1]=ONES),  "suqadd v0.16b, v1.16b");
    QC("suqadd.d",    (a[0]=0x4000000000000000ULL,
                       b[0]=0x7fffffffffffffffULL),       "suqadd d0, d1");
    QC("usqadd.16b",  (a[0]=a[1]=SMALL, b[0]=b[1]=S8MIN), "usqadd v0.16b, v1.16b");
    QC("usqadd.d",    (a[0]=1, b[0]=0x8000000000000000ULL), "usqadd d0, d1");

    /* Register-form saturating shifts with an amount at or past the element
     * width. The amount comes from a vector lane, so it is not bounded by the
     * element size the way the immediate forms are. The signed path decided
     * saturation with `sv < (min >> sh)`, and min is held as a 64-bit value:
     * for a 32-bit element it only decays to -1 however large sh gets, so
     * sv == -1 tested as in-range and the shifted bits were then masked away,
     * yielding 0 where the architecture saturates to INT32_MIN. */
    SHV("sqshl -1 by 42",  (a[0]=a[1]=ONES, b[0]=b[1]=0x2a0000002aULL),
        "sqshl v3.4s, v0.4s, v1.4s");
    SHV("sqrshl -1 by 42", (a[0]=a[1]=ONES, b[0]=b[1]=0x2a0000002aULL),
        "sqrshl v3.4s, v0.4s, v1.4s");
    SHV("sqshl -1 by 32",  (a[0]=a[1]=ONES, b[0]=b[1]=0x2000000020ULL),
        "sqshl v3.4s, v0.4s, v1.4s");
    SHV("sqshl -1 by 31",  (a[0]=a[1]=ONES, b[0]=b[1]=0x1f0000001fULL),
        "sqshl v3.4s, v0.4s, v1.4s");   /* exactly representable: INT32_MIN */
    SHV("sqshl 1 by 42",   (a[0]=a[1]=0x0000000100000001ULL,
                            b[0]=b[1]=0x2a0000002aULL),
        "sqshl v3.4s, v0.4s, v1.4s");
    SHV("sqshl -1b by 9",  (a[0]=a[1]=ONES, b[0]=b[1]=0x0909090909090909ULL),
        "sqshl v3.16b, v0.16b, v1.16b");
    SHV("sqshl -1d by 70", (a[0]=ONES, b[0]=70), "sqshl d3, d0, d1");
    SHV("uqshl ~0 by 42",  (a[0]=a[1]=ONES, b[0]=b[1]=0x2a0000002aULL),
        "uqshl v3.4s, v0.4s, v1.4s");
    SHV("sqshl 0 by 42",   (a[0]=a[1]=0, b[0]=b[1]=0x2a0000002aULL),
        "sqshl v3.4s, v0.4s, v1.4s");   /* zero never saturates */
    QC("sqshl-wide QC",    (a[0]=a[1]=ONES, b[0]=b[1]=0x2a0000002aULL),
        "sqshl v3.4s, v0.4s, v1.4s");
    QC("no:sqshl 0 wide",  (a[0]=a[1]=0, b[0]=b[1]=0x2a0000002aULL),
        "sqshl v3.4s, v0.4s, v1.4s");

    /* The scalar immediate forms. Of the scalar shifts by immediate that keep
     * the width these alone have B, H and S elements; those were SIGILL. */
    SHI3("b", 8, 0);   SHI3("b", 8, 1);   SHI3("b", 8, 4);   SHI3("b", 8, 7);
    SHI3("h", 16, 0);  SHI3("h", 16, 1);  SHI3("h", 16, 9);  SHI3("h", 16, 15);
    SHI3("s", 32, 0);  SHI3("s", 32, 1);  SHI3("s", 32, 21); SHI3("s", 32, 31);
    SHI3("d", 64, 0);  SHI3("d", 64, 1);  SHI3("d", 64, 42); SHI3("d", 64, 63);

    /* must NOT set QC */
    QC("no:sqadd",    (a[0]=a[1]=SMALL, b[0]=b[1]=SMALL), "sqadd v3.16b, v0.16b, v1.16b");
    QC("no:sqshl",    (a[0]=a[1]=0, b[0]=b[1]=SMALL),     "sqshl v3.16b, v0.16b, v1.16b");
    QC("no:sqshlu",   (a[0]=a[1]=0),                      "sqshlu v3.16b, v0.16b, #3");
    QC("no:uqshrn",   (a[0]=a[1]=0x0007000700070007ULL),  "uqshrn v3.8b, v0.8h, #3");
    QC("no:sqabs.d",  (a[0]=0x8000000000000001ULL),       "sqabs d3, d0");
    QC("no:uqxtn",    (a[0]=a[1]=0x0001000100010001ULL),  "uqxtn v3.8b, v0.8h");

    return 0;
}
