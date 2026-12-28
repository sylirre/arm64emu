/* PMULL and PMULL2 of 64-bit lanes: the carryless product of two 64-bit
 * numbers, 128 bits of it, which AES-GCM and CRCs are made of. Each product is
 * compared with one put together here bit by bit: every pair of single bits,
 * runs of ones from either end, the constants of GCM and of CRC-32, and 20000
 * pairs of random numbers. PMULL takes the lower lanes of its operands and
 * PMULL2 the upper ones; the other two hold something else, and the
 * destination is one of the operands in every third product.
 *
 * REQUIRES: pmull */
#include <stdint.h>
#include <stdio.h>

typedef struct { uint64_t lo, hi; } U128;

static U128 by_bits(uint64_t a, uint64_t b) {
    U128 r = { 0, 0 };
    for (int i = 0; i < 64; i++)
        if (a >> i & 1) {
            r.lo ^= b << i;
            if (i) r.hi ^= b >> (64 - i);
        }
    return r;
}

/* Operands in lane `up` of two registers, junk in the other lane. */
#define PMUL(insn, up, d, a, b, r) do {                                       \
        const uint64_t j = 0x9e3779b97f4a7c15u;                               \
        uint64_t n[2] = { (up) ? j : (a), (up) ? (a) : j };                   \
        uint64_t m[2] = { (up) ? ~j : (b), (up) ? (b) : ~j };                 \
        __asm__ volatile(".arch armv8-a+crypto\n\t"                           \
                         "ldr q1, %2\n\t" "ldr q2, %3\n\t"                    \
                         "movi v3.16b, #0xa5\n\t"                             \
                         insn "\n\t"                                          \
                         "mov %0, v" #d ".d[0]\n\t" "mov %1, v" #d ".d[1]"    \
                         : "=r"((r).lo), "=r"((r).hi) : "Q"(n), "Q"(m)        \
                         : "v1", "v2", "v3");                                 \
    } while (0)

static unsigned long made, wrong;

static void check(const char *name, uint64_t a, uint64_t b, U128 got) {
    U128 want = by_bits(a, b);
    made++;
    if (got.lo == want.lo && got.hi == want.hi) return;
    if (wrong++ < 5)
        printf("%s %016llx * %016llx = %016llx%016llx, not %016llx%016llx\n",
               name, (unsigned long long)a, (unsigned long long)b,
               (unsigned long long)got.hi, (unsigned long long)got.lo,
               (unsigned long long)want.hi, (unsigned long long)want.lo);
}

static void one(uint64_t a, uint64_t b) {
    U128 r;
    switch (made / 2 % 3) {
        case 0:
            PMUL("pmull v3.1q, v1.1d, v2.1d", 0, 3, a, b, r); check("pmull", a, b, r);
            PMUL("pmull2 v3.1q, v1.2d, v2.2d", 1, 3, a, b, r); check("pmull2", a, b, r);
            break;
        case 1:
            PMUL("pmull v1.1q, v1.1d, v2.1d", 0, 1, a, b, r); check("pmull d=n", a, b, r);
            PMUL("pmull2 v1.1q, v1.2d, v2.2d", 1, 1, a, b, r); check("pmull2 d=n", a, b, r);
            break;
        default:
            PMUL("pmull v2.1q, v1.1d, v2.1d", 0, 2, a, b, r); check("pmull d=m", a, b, r);
            PMUL("pmull2 v2.1q, v1.2d, v2.2d", 1, 2, a, b, r); check("pmull2 d=m", a, b, r);
            break;
    }
}

int main(void) {
    static const uint64_t c[] = { 0, 1, ~0ull, 1ull << 63, 0xc200000000000000u, 0x87,
                                  0x1db710641u, 0xaaaaaaaaaaaaaaaau, 0x0f0f0f0f0f0f0f0fu };
    const int nc = sizeof c / sizeof *c;
    uint64_t x = 88172645463325252u;
    for (int i = 0; i < 64; i++)
        for (int j = 0; j < 64; j++) one(1ull << i, 1ull << j);
    for (int i = 0; i < 64; i++) {
        one(~0ull >> i, ~0ull << i);
        one(~0ull << i, ~0ull >> i);
        one(~(1ull << i), ~0ull);
    }
    for (int i = 0; i < nc; i++)
        for (int j = 0; j < nc; j++) one(c[i], c[j]);
    for (int i = 0; i < 20000; i++) {
        uint64_t v[2];
        for (int k = 0; k < 2; k++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; v[k] = x; }
        one(v[0], v[1]);
    }
    printf("%lu products, %lu wrong\n", made, wrong);
    return wrong != 0;
}
