/* Vector half-precision (FEAT_FP16) across-lanes reductions: FMAXV/FMINV and
 * FMAXNMV/FMINNMV on .4h/.8h (result a scalar in h0). These have U=0 (single-
 * precision .4s has U=1), so they fell through to the integer across switch and
 * UNDEF'd. The reduction computes each half lane in double via the shared fop_d
 * kernels, each half of the vector first and then the two results, and narrows
 * once. qemu is the oracle; result bits must be byte-identical. Covers
 * signed-zero ordering, a single propagating qNaN (FMAXV/FMINV keep it;
 * FMAXNMV/FMINNMV ignore it) and, where the order of the reduction shows, a
 * signaling NaN and several NaNs in every rotation. */
/* REQUIRES: fphp asimdhp (a native oracle must implement FEAT_FP16 as well) */
/* FEAT_FP16 intrinsics. Not a #pragma GCC target: clang does not accept
 * that as a way to enable a NEON feature ("needs target feature
 * fullfp16"), so the whole file has to be built with it -- which is what
 * this asks the harness to do.
 * BUILDFLAGS: -march=armv8.2-a+fp16 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <arm_neon.h>

static uint16_t V1[8] = { 0x3c00, 0x4200, 0xc000, 0x4000, 0x3800, 0xbe00, 0x4400, 0xb800 };
static uint16_t V2[8] = { 0x0000, 0x8000, 0x0000, 0x8000, 0x8000, 0x0000, 0x8000, 0x0000 };
static uint16_t V3[8] = { 0x3c00, 0x7e00, 0x4200, 0x4000, 0xc000, 0x3800, 0x4400, 0xbe00 };

static uint16_t V4[8] = { 0x3c00, 0x7c01, 0x4200, 0xc000, 0x3800, 0x4400, 0xbe00, 0xb800 };
static uint16_t V5[8] = { 0x7e11, 0x3c00, 0xfd02, 0x4200, 0xfe33, 0xc000, 0x7c04, 0x3800 };

static unsigned bh16(float16_t x) { uint16_t b; memcpy(&b, &x, 2); return b; }

static void row8(const char *tag, uint16_t *bits) {
    float16x8_t v = vreinterpretq_f16_u16(vld1q_u16(bits));
    printf("%s q  maxv=%04x minv=%04x maxnmv=%04x minnmv=%04x\n", tag,
           bh16(vmaxvq_f16(v)), bh16(vminvq_f16(v)), bh16(vmaxnmvq_f16(v)), bh16(vminnmvq_f16(v)));
    float16x4_t w = vget_low_f16(v);
    printf("%s d  maxv=%04x minv=%04x maxnmv=%04x minnmv=%04x\n", tag,
           bh16(vmaxv_f16(w)), bh16(vminv_f16(w)), bh16(vmaxnmv_f16(w)), bh16(vminnmv_f16(w)));
}

int main(void) {
    row8("v1", V1);
    row8("v2", V2);
    row8("v3", V3);
    for (int k = 0; k < 8; k++) {
        uint16_t r4[8], r5[8];
        for (int i = 0; i < 8; i++) { r4[i] = V4[(i + k) & 7]; r5[i] = V5[(i + k) & 7]; }
        row8("v4", r4);
        row8("v5", r5);
    }
    return 0;
}
