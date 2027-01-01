/* AdvSIMD scalar half-precision arithmetic: the three-same forms Hd,Hn,Hm
 * (FABD, FMULX, FRECPS, FRSQRTS, FCMEQ/GE/GT, FACGE/GT), the pairwise
 * reductions of a .2h (FADDP, FMAXP, FMINP, FMAXNMP, FMINNMP) and the
 * by-element forms Hd,Hn,Vm.h[i] (FMUL, FMULX, FMLA, FMLS). These all used to
 * be SIGILL, although HWCAP says FPHP and ASIMDHP: gcc makes `fabd h,h,h` of
 * __builtin_fabsf16(a - b) at -O2.
 *
 * Every pair of sixteen operands is tried -- zeroes, subnormals, the least
 * normal, the largest, infinities, NaNs of both kinds -- and each result is
 * printed with the FPSR flags it raised; what is above the half in Vd must
 * come back zero. qemu, or the host's CPU, is the oracle. Inline asm forces
 * the encodings. */
/* REQUIRES: fphp asimdhp (a native oracle must implement FEAT_FP16 as well) */
/* BUILDFLAGS: -march=armv8.2-a+fp16 */
#include <stdio.h>
#include <stdint.h>

static const uint16_t V[16] = {
    0x0000, 0x8000, 0x0001, 0x83ff, 0x0400, 0x3555, 0x3c00, 0xbe00,
    0x4200, 0x7bff, 0x7c00, 0xfc00, 0x7e01, 0xfe55, 0x7c01, 0xfd02
};
static uint64_t upper;

/* Vd starts as d in its low half and ones above, Vn and Vm are whole vectors:
 * a wrong lane or index gives another value of the table. */
#define OP(name, insn, pair, idx)                                             \
    static void name(void) {                                                  \
        for (unsigned i = 0; i < 16; i++) {                                   \
            printf("%-8s %04x:", #name, V[i]);                                \
            for (unsigned j = 0; j < 16; j++) {                               \
                uint16_t d[8], n[8], m[8]; uint64_t r[2], f;                  \
                for (unsigned k = 0; k < 8; k++) {                            \
                    d[k] = 0xffff; n[k] = V[(i + k) & 15];                    \
                    m[k] = V[(j + k - (idx)) & 15];                           \
                }                                                             \
                d[0] = V[(3 * i + j) & 15];                                   \
                if (pair) n[1] = V[j];                                        \
                __asm__ volatile("ldr q0, [%2]\n\t" "ldr q1, [%3]\n\t"        \
                                 "ldr q2, [%4]\n\t" "mov v15.16b, v2.16b\n\t" \
                                 "msr fpsr, xzr\n\t" insn "\n\t"              \
                                 "mrs %0, fpsr\n\t" "str q0, [%1]"            \
                                 : "=&r"(f)                                   \
                                 : "r"(r), "r"(d), "r"(n), "r"(m)             \
                                 : "v0", "v1", "v2", "v15", "memory");        \
                upper |= r[0] >> 16 | r[1];                                   \
                printf(" %04x.%02x", (unsigned)(r[0] & 0xffff),               \
                       (unsigned)(f & 0xff));                                 \
            }                                                                 \
            printf("\n");                                                     \
        }                                                                     \
    }

OP(fabd,     "fabd h0, h1, h2",         0, 0)
OP(fmulx,    "fmulx h0, h1, h2",        0, 0)
OP(frecps,   "frecps h0, h1, h2",       0, 0)
OP(frsqrts,  "frsqrts h0, h1, h2",      0, 0)
OP(fcmeq,    "fcmeq h0, h1, h2",        0, 0)
OP(fcmge,    "fcmge h0, h1, h2",        0, 0)
OP(fcmgt,    "fcmgt h0, h1, h2",        0, 0)
OP(facge,    "facge h0, h1, h2",        0, 0)
OP(facgt,    "facgt h0, h1, h2",        0, 0)
OP(faddp,    "faddp h0, v1.2h",         1, 0)
OP(fmaxp,    "fmaxp h0, v1.2h",         1, 0)
OP(fminp,    "fminp h0, v1.2h",         1, 0)
OP(fmaxnmp,  "fmaxnmp h0, v1.2h",       1, 0)
OP(fminnmp,  "fminnmp h0, v1.2h",       1, 0)
OP(fmul_e,   "fmul h0, h1, v15.h[5]",   0, 5)
OP(fmulx_e,  "fmulx h0, h1, v2.h[2]",   0, 2)
OP(fmla_e,   "fmla h0, h1, v2.h[7]",    0, 7)
OP(fmls_e,   "fmls h0, h1, v15.h[3]",   0, 3)

int main(void) {
    fabd(); fmulx(); frecps(); frsqrts();
    fcmeq(); fcmge(); fcmgt(); facge(); facgt();
    faddp(); fmaxp(); fminp(); fmaxnmp(); fminnmp();
    fmul_e(); fmulx_e(); fmla_e(); fmls_e();
    printf("above the half: %llx\n", (unsigned long long)upper);
    return 0;
}
