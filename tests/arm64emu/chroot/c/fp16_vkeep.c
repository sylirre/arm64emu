/* What a half-precision instruction leaves alone: vkeep.c, which says what is
 * asked and how, with the instructions of FEAT_FP16. Theirs are the longest
 * recipes a host without the feature has, and the ones that need the most
 * scratch registers. Not here: AdvSIMD's scalar ones but FRECPE and its like,
 * which the emulator does not have (FMULX, FABD, FCMEQ, FADDP, ... of h). */
/* REQUIRES: fphp asimdhp (a native oracle must implement FEAT_FP16 as well) */
/* BUILDFLAGS: -march=armv8.2-a+fp16 */
#define VKEEP_OPS(X) \
    FPV(X, 8h, h) FPV(X, 4h, h) FPS(X, h, 8h) X(fmaxv_h, NUM("8h") "fmaxv h0,v1.8h") \
    X(frecpe_h, NUM("8h") "frecpe h0,h1") X(frsqrte_h, NUM("8h") "frsqrte h0,h1") \
    X(frecpx_h, NUM("8h") "frecpx h0,h1")
#include "vkeep.c"
