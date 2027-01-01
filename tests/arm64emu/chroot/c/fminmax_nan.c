/* Scalar FMAX/FMIN/FMAXNM/FMINNM NaN and signed-zero semantics. The emulator
 * used to compute these as `(a>b)?a:b`, which mishandles a NaN first operand
 * and max(+0,-0). ARM semantics: FMAX/FMIN propagate NaN and order +0 > -0;
 * FMAXNM/FMINNM return the numeric operand when exactly one input is NaN.
 * A signaling NaN is no such input: FMAXNM/FMINNM return it, quieted, like
 * FMAX/FMIN -- they used to return the number beside it. The pairwise and
 * vector forms are the same operation; the reductions of a .4s reduce each
 * half first, which shows when a lane is a NaN.
 * qemu is the oracle; result bits must be byte-identical. */
#include <stdio.h>
#include <stdint.h>
#include <arm_neon.h>
typedef unsigned long long ull;

#define OP1(name, insn, ty, reg)                                              \
    static inline ty name(ty a, ty b) {                                       \
        ty r; __asm__(insn " %" reg "0,%" reg "1,%" reg "2"                   \
                      : "=w"(r) : "w"(a), "w"(b)); return r; }
OP1(fmax_s,   "fmax",   float,  "s") OP1(fmin_s,   "fmin",   float,  "s")
OP1(fmaxnm_s, "fmaxnm", float,  "s") OP1(fminnm_s, "fminnm", float,  "s")
OP1(fmax_d,   "fmax",   double, "d") OP1(fmin_d,   "fmin",   double, "d")
OP1(fmaxnm_d, "fmaxnm", double, "d") OP1(fminnm_d, "fminnm", double, "d")

static uint32_t bs(float f)  { uint32_t u; __builtin_memcpy(&u, &f, 4); return u; }
static uint64_t bd(double d) { uint64_t u; __builtin_memcpy(&u, &d, 8); return u; }

static volatile float  pz = 0.0f, nz = -0.0f, five = 5.0f, three = 3.0f, qnan_s;
static volatile double pzd = 0.0, nzd = -0.0, fived = 5.0, threed = 3.0, qnan_d;

/* Every pair of these, and every rotation of each window of four. */
static const uint32_t ws[8] = { 0x3f800000, 0x7f800001, 0xc0000000, 0x7fc01234,
                                0xffa00002, 0x00000000, 0xff800000, 0xffc00003 };
static const uint64_t wd[6] = { 0x3ff0000000000000, 0x7ff0000000000001, 0x7ff8000000001234,
                                0xfff4000000000002, 0xc000000000000000, 0xfff8000000000003 };
static uint64_t fpsr(void) { uint64_t f; __asm__ volatile("mrs %0, fpsr" : "=r"(f)); return f & 0xff; }
static void clear(void)    { __asm__ volatile("msr fpsr, xzr"); }

static void snan(void) {
    for (int i = 0; i < 8; i++) for (int j = 0; j < 8; j++) {
        float a, b; __builtin_memcpy(&a, &ws[i], 4); __builtin_memcpy(&b, &ws[j], 4);
        float32x2_t v = { a, b }; clear();
        uint32_t r[6] = { bs(fmax_s(a, b)), bs(fmin_s(a, b)), bs(fmaxnm_s(a, b)), bs(fminnm_s(a, b)),
                          bs(vpmaxnms_f32(v)), bs(vpminnms_f32(v)) };
        printf("s %08x,%08x max=%08x min=%08x maxnm=%08x minnm=%08x pair %08x %08x fpsr=%02llx\n",
               ws[i], ws[j], r[0], r[1], r[2], r[3], r[4], r[5], (ull)fpsr());
    }
    for (int i = 0; i < 6; i++) for (int j = 0; j < 6; j++) {
        double a, b; __builtin_memcpy(&a, &wd[i], 8); __builtin_memcpy(&b, &wd[j], 8); clear();
        uint64_t r[4] = { bd(fmax_d(a, b)), bd(fmin_d(a, b)), bd(fmaxnm_d(a, b)), bd(fminnm_d(a, b)) };
        printf("d %016llx,%016llx max=%016llx min=%016llx maxnm=%016llx minnm=%016llx fpsr=%02llx\n",
               (ull)wd[i], (ull)wd[j], (ull)r[0], (ull)r[1], (ull)r[2], (ull)r[3], (ull)fpsr());
    }
    for (int i = 0; i < 8; i++) for (int k = 0; k < 4; k++) {
        uint32_t u[4]; for (int l = 0; l < 4; l++) u[l] = ws[(i + ((l + k) & 3)) & 7];
        float32x4_t v = vreinterpretq_f32_u32(vld1q_u32(u)); clear();
        uint32_t r[4] = { bs(vmaxvq_f32(v)), bs(vminvq_f32(v)), bs(vmaxnmvq_f32(v)), bs(vminnmvq_f32(v)) };
        printf("v %08x %08x %08x %08x maxv=%08x minv=%08x maxnmv=%08x minnmv=%08x fpsr=%02llx\n",
               u[0], u[1], u[2], u[3], r[0], r[1], r[2], r[3], (ull)fpsr());
    }
}

int main(void) {
    uint32_t su = 0x7fc00000; __builtin_memcpy((void *)&qnan_s, &su, 4);   /* qNaN f32 */
    uint64_t du = 0x7ff8000000000000ull; __builtin_memcpy((void *)&qnan_d, &du, 8);

    printf("s +0/-0  max=%08x min=%08x maxnm=%08x minnm=%08x\n",
           bs(fmax_s(pz, nz)), bs(fmin_s(pz, nz)), bs(fmaxnm_s(pz, nz)), bs(fminnm_s(pz, nz)));
    printf("s -0/+0  max=%08x min=%08x maxnm=%08x minnm=%08x\n",
           bs(fmax_s(nz, pz)), bs(fmin_s(nz, pz)), bs(fmaxnm_s(nz, pz)), bs(fminnm_s(nz, pz)));
    printf("s nan,5  max=%08x min=%08x maxnm=%08x minnm=%08x\n",
           bs(fmax_s(qnan_s, five)), bs(fmin_s(qnan_s, five)), bs(fmaxnm_s(qnan_s, five)), bs(fminnm_s(qnan_s, five)));
    printf("s 5,nan  max=%08x min=%08x maxnm=%08x minnm=%08x\n",
           bs(fmax_s(five, qnan_s)), bs(fmin_s(five, qnan_s)), bs(fmaxnm_s(five, qnan_s)), bs(fminnm_s(five, qnan_s)));
    printf("s 3,5    max=%08x min=%08x\n", bs(fmax_s(three, five)), bs(fmin_s(three, five)));

    printf("d +0/-0  max=%016llx min=%016llx maxnm=%016llx minnm=%016llx\n",
           (ull)bd(fmax_d(pzd, nzd)), (ull)bd(fmin_d(pzd, nzd)), (ull)bd(fmaxnm_d(pzd, nzd)), (ull)bd(fminnm_d(pzd, nzd)));
    printf("d nan,5  max=%016llx min=%016llx maxnm=%016llx minnm=%016llx\n",
           (ull)bd(fmax_d(qnan_d, fived)), (ull)bd(fmin_d(qnan_d, fived)), (ull)bd(fmaxnm_d(qnan_d, fived)), (ull)bd(fminnm_d(qnan_d, fived)));
    printf("d 5,nan  max=%016llx min=%016llx maxnm=%016llx minnm=%016llx\n",
           (ull)bd(fmax_d(fived, qnan_d)), (ull)bd(fmin_d(fived, qnan_d)), (ull)bd(fmaxnm_d(fived, qnan_d)), (ull)bd(fminnm_d(fived, qnan_d)));
    printf("d 3,5    max=%016llx min=%016llx\n", (ull)bd(fmax_d(threed, fived)), (ull)bd(fmin_d(threed, fived)));
    snan();
    return 0;
}
