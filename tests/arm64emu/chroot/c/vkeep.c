/* What a vector or FP instruction leaves alone, against qemu-aarch64.
 *
 * A translator keeps the guest's registers in the host's, and the code it makes
 * of one instruction borrows a few of those as scratch. One that borrows a
 * register in use does no harm where it stands: another instruction, further
 * on, finds nonsense in a register that neither it nor the guilty one wrote.
 * That is what FP16 arithmetic did to the V registers under --jit on x86-64.
 *
 * So, for an instruction of every kind, in one straight line of code: all 32 V
 * registers and eight others loaded, more of them worked on than a translator
 * has room for, the instruction, the same ones worked on again, and all of them
 * written out. The operands are ordinary numbers: what is compared is which
 * register holds what, and no corner of the arithmetic. Each runs often enough
 * for every engine to have had it, and its line has what it left the first time
 * and the last. With a name for an argument, the registers after that one.
 *
 * fp16_vkeep.c is this file with the half-precision instructions. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct { uint64_t d[2]; } V;

#define LOAD_ALL \
    "ldp x9,x10,[x2]\n"       "ldp x11,x12,[x2,#16]\n" \
    "ldp x13,x14,[x2,#32]\n"  "ldp x15,x16,[x2,#48]\n" \
    "ldp q0,q1,[x0]\n"        "ldp q2,q3,[x0,#32]\n"    "ldp q4,q5,[x0,#64]\n" \
    "ldp q6,q7,[x0,#96]\n"    "ldp q8,q9,[x0,#128]\n"   "ldp q10,q11,[x0,#160]\n" \
    "ldp q12,q13,[x0,#192]\n" "ldp q14,q15,[x0,#224]\n" "ldp q16,q17,[x0,#256]\n" \
    "ldp q18,q19,[x0,#288]\n" "ldp q20,q21,[x0,#320]\n" "ldp q22,q23,[x0,#352]\n" \
    "ldp q24,q25,[x0,#384]\n" "ldp q26,q27,[x0,#416]\n" "ldp q28,q29,[x0,#448]\n" \
    "ldp q30,q31,[x0,#480]\n"
#define STORE_ALL \
    "stp q0,q1,[x1]\n"        "stp q2,q3,[x1,#32]\n"    "stp q4,q5,[x1,#64]\n" \
    "stp q6,q7,[x1,#96]\n"    "stp q8,q9,[x1,#128]\n"   "stp q10,q11,[x1,#160]\n" \
    "stp q12,q13,[x1,#192]\n" "stp q14,q15,[x1,#224]\n" "stp q16,q17,[x1,#256]\n" \
    "stp q18,q19,[x1,#288]\n" "stp q20,q21,[x1,#320]\n" "stp q22,q23,[x1,#352]\n" \
    "stp q24,q25,[x1,#384]\n" "stp q26,q27,[x1,#416]\n" "stp q28,q29,[x1,#448]\n" \
    "stp q30,q31,[x1,#480]\n" \
    "stp x9,x10,[x2]\n"       "stp x11,x12,[x2,#16]\n" \
    "stp x13,x14,[x2,#32]\n"  "stp x15,x16,[x2,#48]\n" \
    "mrs x9,nzcv\n"           "str x9,[x2,#64]\n"
/* Before the instruction, registers written (v20 to v28, v31, the x) and ones
 * only read (v29, v30); after it the latest first, which are those still where
 * they were. */
#define BEFORE \
    "add v20.16b,v20.16b,v29.16b\n" "add v21.16b,v21.16b,v20.16b\n" \
    "add v22.16b,v22.16b,v21.16b\n" "add v23.16b,v23.16b,v22.16b\n" \
    "add x10,x10,x16\n" "add x11,x11,x10\n" "add x12,x12,x11\n" \
    "add v24.16b,v24.16b,v23.16b\n" "add v25.16b,v25.16b,v24.16b\n" \
    "add v26.16b,v26.16b,v25.16b\n" "add v27.16b,v27.16b,v26.16b\n" \
    "add x13,x13,x12\n" "add x14,x14,x13\n" "add x15,x15,x14\n" \
    "add v28.16b,v29.16b,v30.16b\n" "add v31.16b,v30.16b,v29.16b\n" \
    "cmp x15,x16\n"
#define AFTER \
    "add v31.16b,v31.16b,v30.16b\n" "add v28.16b,v28.16b,v29.16b\n" \
    "add x15,x15,x16\n" "add x14,x14,x15\n" "add x13,x13,x14\n" \
    "add v27.16b,v27.16b,v28.16b\n" "add v26.16b,v26.16b,v27.16b\n" \
    "add v25.16b,v25.16b,v26.16b\n" "add v24.16b,v24.16b,v25.16b\n" \
    "add x12,x12,x13\n" "add x11,x11,x12\n" "add x10,x10,x11\n" \
    "add v23.16b,v23.16b,v24.16b\n" "add v22.16b,v22.16b,v23.16b\n" \
    "add v21.16b,v21.16b,v22.16b\n" "add v20.16b,v20.16b,v21.16b\n"

/* The operands as numbers, of the arrangement T. */
#define NUM(T) "fmov v0." T ",#0.75\n" "fmov v1." T ",#1.5\n" \
               "fmov v2." T ",#3.0\n"  "fmov v3." T ",#-2.5\n"
/* The instructions there are for floating-point elements, by the arrangement
 * and for a vector's one element E. */
#define FPV(X, T, E) \
    X(fadd_##T, NUM(#T) "fadd v0." #T ",v1." #T ",v2." #T) \
    X(fsub_##T, NUM(#T) "fsub v0." #T ",v1." #T ",v2." #T) \
    X(fmul_##T, NUM(#T) "fmul v0." #T ",v1." #T ",v2." #T) \
    X(fdiv_##T, NUM(#T) "fdiv v0." #T ",v1." #T ",v2." #T) \
    X(fabd_##T, NUM(#T) "fabd v0." #T ",v1." #T ",v3." #T) \
    X(faddp_##T, NUM(#T) "faddp v0." #T ",v1." #T ",v2." #T) \
    X(fmla_##T, NUM(#T) "fmla v0." #T ",v1." #T ",v2." #T) \
    X(fmls_##T, NUM(#T) "fmls v0." #T ",v1." #T ",v3." #T) \
    X(fmulx_##T, NUM(#T) "fmulx v0." #T ",v1." #T ",v2." #T) \
    X(frecps_##T, NUM(#T) "frecps v0." #T ",v1." #T ",v2." #T) \
    X(frsqrts_##T, NUM(#T) "frsqrts v0." #T ",v1." #T ",v2." #T) \
    X(fmax_##T, NUM(#T) "fmax v0." #T ",v1." #T ",v2." #T) \
    X(fminnm_##T, NUM(#T) "fminnm v0." #T ",v1." #T ",v2." #T) \
    X(fcmeq_##T, NUM(#T) "fcmeq v0." #T ",v1." #T ",v2." #T) \
    X(fcmge_##T, NUM(#T) "fcmge v0." #T ",v1." #T ",v2." #T) \
    X(fcmgt_##T, NUM(#T) "fcmgt v0." #T ",v2." #T ",v1." #T) \
    X(facge_##T, NUM(#T) "facge v0." #T ",v3." #T ",v1." #T) \
    X(facgt_##T, NUM(#T) "facgt v0." #T ",v3." #T ",v1." #T) \
    X(fabs_##T, NUM(#T) "fabs v0." #T ",v3." #T) \
    X(fneg_##T, NUM(#T) "fneg v0." #T ",v1." #T) \
    X(fsqrt_##T, NUM(#T) "fsqrt v0." #T ",v1." #T) \
    X(frintn_##T, NUM(#T) "frintn v0." #T ",v1." #T) \
    X(frintp_##T, NUM(#T) "frintp v0." #T ",v1." #T) \
    X(frintm_##T, NUM(#T) "frintm v0." #T ",v3." #T) \
    X(frintz_##T, NUM(#T) "frintz v0." #T ",v3." #T) \
    X(frinta_##T, NUM(#T) "frinta v0." #T ",v3." #T) \
    X(frintx_##T, NUM(#T) "frintx v0." #T ",v1." #T) \
    X(frinti_##T, NUM(#T) "frinti v0." #T ",v1." #T) \
    X(fcmgt0_##T, NUM(#T) "fcmgt v0." #T ",v1." #T ",#0.0") \
    X(fcmge0_##T, NUM(#T) "fcmge v0." #T ",v3." #T ",#0.0") \
    X(fcmeq0_##T, NUM(#T) "fcmeq v0." #T ",v1." #T ",#0.0") \
    X(fcmle0_##T, NUM(#T) "fcmle v0." #T ",v3." #T ",#0.0") \
    X(fcmlt0_##T, NUM(#T) "fcmlt v0." #T ",v3." #T ",#0.0") \
    X(frecpe_##T, NUM(#T) "frecpe v0." #T ",v1." #T) \
    X(frsqrte_##T, NUM(#T) "frsqrte v0." #T ",v1." #T) \
    X(fcvtzs_##T, NUM(#T) "fcvtzs v0." #T ",v3." #T) \
    X(scvtf_##T, NUM(#T) "scvtf v0." #T ",v3." #T) \
    X(fmul_e_##T, NUM(#T) "fmul v0." #T ",v1." #T ",v2." #E "[1]") \
    X(fmla_e_##T, NUM(#T) "fmla v0." #T ",v1." #T ",v2." #E "[1]") \
    X(fmls_e_##T, NUM(#T) "fmls v0." #T ",v1." #T ",v2." #E "[1]") \
    X(fmulx_e_##T, NUM(#T) "fmulx v0." #T ",v1." #T ",v2." #E "[1]")
/* Those for a scalar of size R, the operands set as T: of the floating-point
 * unit, and of AdvSIMD, E being the element. */
#define FPS(X, R, T) \
    X(fadd_##R, NUM(#T) "fadd " #R "0," #R "1," #R "2") \
    X(fsub_##R, NUM(#T) "fsub " #R "0," #R "1," #R "2") \
    X(fmul_##R, NUM(#T) "fmul " #R "0," #R "1," #R "2") \
    X(fdiv_##R, NUM(#T) "fdiv " #R "0," #R "1," #R "2") \
    X(fnmul_##R, NUM(#T) "fnmul " #R "0," #R "1," #R "2") \
    X(fmax_##R, NUM(#T) "fmax " #R "0," #R "1," #R "2") \
    X(fmin_##R, NUM(#T) "fmin " #R "0," #R "1," #R "2") \
    X(fmaxnm_##R, NUM(#T) "fmaxnm " #R "0," #R "1," #R "2") \
    X(fminnm_##R, NUM(#T) "fminnm " #R "0," #R "1," #R "2") \
    X(fmov_##R, NUM(#T) "fmov " #R "0," #R "1") \
    X(fabs_##R, NUM(#T) "fabs " #R "0," #R "3") \
    X(fneg_##R, NUM(#T) "fneg " #R "0," #R "3") \
    X(fsqrt_##R, NUM(#T) "fsqrt " #R "0," #R "1") \
    X(fmadd_##R, NUM(#T) "fmadd " #R "0," #R "1," #R "2," #R "3") \
    X(fmsub_##R, NUM(#T) "fmsub " #R "0," #R "1," #R "2," #R "3") \
    X(fnmadd_##R, NUM(#T) "fnmadd " #R "0," #R "1," #R "2," #R "3") \
    X(fnmsub_##R, NUM(#T) "fnmsub " #R "0," #R "1," #R "2," #R "3") \
    X(fcmp_##R, NUM(#T) "fcmp " #R "1," #R "2") \
    X(fcmp0_##R, NUM(#T) "fcmp " #R "1,#0.0") \
    X(fcmpe_##R, NUM(#T) "fcmpe " #R "2," #R "1") \
    X(fccmp_##R, NUM(#T) "fccmp " #R "1," #R "2,#6,ne") \
    X(fcsel_##R, NUM(#T) "fcsel " #R "0," #R "1," #R "2,ne") \
    X(fmovi_##R, NUM(#T) "fmov " #R "0,#-1.25") \
    X(frintn_##R, NUM(#T) "frintn " #R "0," #R "1") \
    X(frintp_##R, NUM(#T) "frintp " #R "0," #R "1") \
    X(frintm_##R, NUM(#T) "frintm " #R "0," #R "3") \
    X(frintz_##R, NUM(#T) "frintz " #R "0," #R "3") \
    X(frinta_##R, NUM(#T) "frinta " #R "0," #R "3") \
    X(frintx_##R, NUM(#T) "frintx " #R "0," #R "1") \
    X(frinti_##R, NUM(#T) "frinti " #R "0," #R "1") \
    X(scvtf_w_##R, "scvtf " #R "0,w9") \
    X(ucvtf_x_##R, "mov x9,#1234\nucvtf " #R "0,x9") \
    X(fcvtzs_w_##R, NUM(#T) "fcvtzs w9," #R "3") \
    X(fcvtzu_x_##R, NUM(#T) "fcvtzu x9," #R "2")
#define FPSA(X, R, E, T) \
    X(fmulx_##R, NUM(#T) "fmulx " #R "0," #R "1," #R "2") \
    X(frecps_##R, NUM(#T) "frecps " #R "0," #R "1," #R "2") \
    X(frsqrts_##R, NUM(#T) "frsqrts " #R "0," #R "1," #R "2") \
    X(fabd_##R, NUM(#T) "fabd " #R "0," #R "1," #R "3") \
    X(fcmeq_##R, NUM(#T) "fcmeq " #R "0," #R "1," #R "2") \
    X(fcmge_##R, NUM(#T) "fcmge " #R "0," #R "2," #R "1") \
    X(fcmgt_##R, NUM(#T) "fcmgt " #R "0," #R "2," #R "1") \
    X(facge_##R, NUM(#T) "facge " #R "0," #R "3," #R "1") \
    X(facgt_##R, NUM(#T) "facgt " #R "0," #R "3," #R "1") \
    X(frecpe_##R, NUM(#T) "frecpe " #R "0," #R "1") \
    X(frsqrte_##R, NUM(#T) "frsqrte " #R "0," #R "1") \
    X(frecpx_##R, NUM(#T) "frecpx " #R "0," #R "1") \
    X(fmul_e_##R, NUM(#T) "fmul " #R "0," #R "1,v2." #E "[1]") \
    X(fmla_e_##R, NUM(#T) "fmla " #R "0," #R "1,v2." #E "[1]") \
    X(fmls_e_##R, NUM(#T) "fmls " #R "0," #R "1,v2." #E "[1]") \
    X(fmulx_e_##R, NUM(#T) "fmulx " #R "0," #R "1,v2." #E "[1]")

#ifndef VKEEP_OPS
#define VKEEP_OPS(X) \
    X(and, "and v0.16b,v1.16b,v2.16b")   X(bic, "bic v0.16b,v1.16b,v2.16b") \
    X(orr, "orr v0.16b,v1.16b,v2.16b")   X(orn, "orn v0.16b,v1.16b,v2.16b") \
    X(eor, "eor v0.8b,v1.8b,v2.8b")      X(bsl, "bsl v0.16b,v1.16b,v2.16b") \
    X(bit, "bit v0.16b,v1.16b,v2.16b")   X(bif, "bif v0.16b,v1.16b,v2.16b") \
    X(add_h, "add v0.8h,v1.8h,v2.8h")    X(sub_d, "sub v0.2d,v1.2d,v2.2d") \
    X(sub_s, "sub v0.2s,v1.2s,v2.2s")    X(cmeq_b, "cmeq v0.16b,v1.16b,v2.16b") \
    X(cmeq_d, "cmeq v0.2d,v1.2d,v2.2d")  X(cmtst_h, "cmtst v0.8h,v1.8h,v2.8h") \
    X(cmtst_d, "cmtst v0.2d,v1.2d,v2.2d") X(cmgt_s, "cmgt v0.4s,v1.4s,v2.4s") \
    X(cmgt_d, "cmgt v0.2d,v1.2d,v2.2d")  X(cmhi_b, "cmhi v0.16b,v1.16b,v2.16b") \
    X(cmhi_d, "cmhi v0.2d,v1.2d,v2.2d")  X(cmge_h, "cmge v0.8h,v1.8h,v2.8h") \
    X(cmge_d, "cmge v0.2d,v1.2d,v2.2d")  X(cmhs_s, "cmhs v0.4s,v1.4s,v2.4s") \
    X(cmhs_d, "cmhs v0.2d,v1.2d,v2.2d") \
    X(shl_b, "shl v0.16b,v1.16b,#3")     X(shl_d, "shl v0.2d,v1.2d,#17") \
    X(sshr_b, "sshr v0.16b,v1.16b,#5")   X(sshr_h, "sshr v0.8h,v1.8h,#3") \
    X(sshr_d, "sshr v0.2d,v1.2d,#33")    X(ushr_b, "ushr v0.16b,v1.16b,#1") \
    X(ushr_s, "ushr v0.4s,v1.4s,#9")     X(ssra_b, "ssra v0.16b,v1.16b,#2") \
    X(ssra_d, "ssra v0.2d,v1.2d,#5")     X(usra_h, "usra v0.8h,v1.8h,#4") \
    X(shrn, "shrn v0.8b,v1.8h,#3")       X(shrn2, "shrn2 v0.8h,v1.4s,#7") \
    X(shrn_d, "shrn v0.2s,v1.2d,#20")    X(sshll, "sshll v0.8h,v1.8b,#2") \
    X(ushll2, "ushll2 v0.4s,v1.8h,#5")   X(sshll2_d, "sshll2 v0.2d,v1.4s,#1") \
    X(smax_b, "smax v0.16b,v1.16b,v2.16b") X(umax_h, "umax v0.8h,v1.8h,v2.8h") \
    X(smin_s, "smin v0.4s,v1.4s,v2.4s")  X(umin_b, "umin v0.16b,v1.16b,v2.16b") \
    X(smin_h, "smin v0.4h,v1.4h,v2.4h")  X(umax_s, "umax v0.4s,v1.4s,v2.4s") \
    X(mul_b, "mul v0.16b,v1.16b,v2.16b") X(mul_h, "mul v0.8h,v1.8h,v2.8h") \
    X(mul_s, "mul v0.4s,v1.4s,v2.4s")    X(mla_h, "mla v0.8h,v1.8h,v2.8h") \
    X(addp_b, "addp v0.16b,v1.16b,v2.16b") X(addp_h, "addp v0.8h,v1.8h,v2.8h") \
    X(addp_s, "addp v0.2s,v1.2s,v2.2s")  X(addp_d, "addp v0.2d,v1.2d,v2.2d") \
    X(smaxp, "smaxp v0.8h,v1.8h,v2.8h")  X(umaxp, "umaxp v0.16b,v1.16b,v2.16b") \
    X(sminp, "sminp v0.4s,v1.4s,v2.4s")  X(uminp, "uminp v0.4h,v1.4h,v2.4h") \
    X(cmgt0, "cmgt v0.16b,v1.16b,#0")    X(cmge0, "cmge v0.2d,v1.2d,#0") \
    X(cmeq0, "cmeq v0.8h,v1.8h,#0")      X(cmle0, "cmle v0.4s,v1.4s,#0") \
    X(cmlt0, "cmlt v0.2d,v1.2d,#0")      X(abs_b, "abs v0.16b,v1.16b") \
    X(abs_d, "abs v0.2d,v1.2d")          X(neg_h, "neg v0.8h,v1.8h") \
    X(not, "not v0.16b,v1.16b")          X(rbit, "rbit v0.16b,v1.16b") \
    X(cnt, "cnt v0.16b,v1.16b")          X(clz_b, "clz v0.16b,v1.16b") \
    X(clz_h, "clz v0.8h,v1.8h")          X(clz_s, "clz v0.4s,v1.4s") \
    X(cls_b, "cls v0.16b,v1.16b")        X(cls_s, "cls v0.4s,v1.4s") \
    X(xtn_b, "xtn v0.8b,v1.8h")          X(xtn2_h, "xtn2 v0.8h,v1.4s") \
    X(xtn_s, "xtn v0.2s,v1.2d")          X(rev64_b, "rev64 v0.16b,v1.16b") \
    X(rev64_s, "rev64 v0.4s,v1.4s")      X(rev32_h, "rev32 v0.8h,v1.8h") \
    X(rev16, "rev16 v0.16b,v1.16b")      X(shll, "shll v0.4s,v1.4h,#16") \
    X(saddlp_b, "saddlp v0.8h,v1.16b")   X(uaddlp_h, "uaddlp v0.4s,v1.8h") \
    X(saddlp_s, "saddlp v0.2d,v1.4s")    X(uaddlp_b, "uaddlp v0.8h,v1.16b") \
    X(addv_b, "addv b0,v1.16b")          X(addv_h, "addv h0,v1.8h") \
    X(addv_s, "addv s0,v1.4s")           X(smaxv, "smaxv b0,v1.16b") \
    X(umaxv, "umaxv h0,v1.8h")           X(sminv, "sminv s0,v1.4s") \
    X(uminv, "uminv b0,v1.8b")           X(uaddlv, "uaddlv h0,v1.16b") \
    X(movi_b, "movi v0.16b,#0x5a")       X(movi_d, "movi v0.2d,#0xff00ff0000ffff00") \
    X(mvni, "mvni v0.4s,#0x12,lsl #8")   X(orri, "orr v0.8h,#0x34,lsl #8") \
    X(bici, "bic v0.4s,#0xff,lsl #16")   X(fmovv, "fmov v0.4s,#2.5") \
    X(dup_x, "dup v0.2d,x9")             X(dup_w, "dup v0.16b,w9") \
    X(dup_e, "dup v0.8h,v1.h[5]")        X(ins_x, "ins v0.d[1],x9") \
    X(ins_w, "ins v0.b[7],w9")           X(ins_e, "ins v0.s[2],v1.s[1]") \
    X(umov_x, "umov x9,v1.d[1]")         X(umov_w, "umov w9,v1.h[3]") \
    X(smov_x, "smov x9,v1.b[9]")         X(smov_w, "smov w9,v1.h[6]") \
    X(fmov_xd, "fmov x9,d1")             X(fmov_dx, "fmov d0,x9") \
    X(fmov_ws, "fmov w9,s1")             X(fmov_sw, "fmov s0,w9") \
    X(fmov_xv1, "fmov x9,v1.d[1]")       X(fmov_v1x, "fmov v0.d[1],x9") \
    X(sadd_d, "add d0,d1,d2")            X(ssub_d, "sub d0,d1,d2") \
    X(scmgt_d, "cmgt d0,d1,d2")          X(scmhi_d, "cmhi d0,d1,d2") \
    X(scmge_d, "cmge d0,d1,d2")          X(scmhs_d, "cmhs d0,d1,d2") \
    X(scmtst_d, "cmtst d0,d1,d2")        X(scmeq_d, "cmeq d0,d1,d2") \
    X(sshl_d, "shl d0,d1,#9")            X(ssshr_d, "sshr d0,d1,#40") \
    X(sushr_d, "ushr d0,d1,#7")          X(sssra_d, "ssra d0,d1,#8") \
    X(susra_d, "usra d0,d1,#60")         X(saddp_d, "addp d0,v1.2d") \
    X(ext, "ext v0.16b,v1.16b,v2.16b,#5") X(tbl, "tbl v0.16b,{v1.16b},v2.16b") \
    X(zip1, "zip1 v0.8h,v1.8h,v2.8h")    X(uzp2, "uzp2 v0.16b,v1.16b,v2.16b") \
    X(trn1, "trn1 v0.4s,v1.4s,v2.4s")    X(sqadd, "sqadd v0.8h,v1.8h,v2.8h") \
    FPV(X, 4s, s) FPV(X, 2s, s) FPV(X, 2d, d) \
    FPS(X, s, 4s) FPS(X, d, 2d) FPSA(X, s, s, 4s) FPSA(X, d, d, 2d) \
    X(faddp_s, NUM("4s") "faddp s0,v1.2s") X(faddp_d, NUM("2d") "faddp d0,v1.2d") \
    X(fcvt_ds, NUM("4s") "fcvt d0,s1")   X(fcvt_sd, NUM("2d") "fcvt s0,d1") \
    X(fcvt_hs, NUM("4s") "fcvt h0,s1")   X(fcvt_hd, NUM("2d") "fcvt h0,d1") \
    X(fcvt_sh, NUM("4s") "fcvt h1,s1\nfcvt s0,h1") \
    X(fcvt_dh, NUM("4s") "fcvt h1,s1\nfcvt d0,h1") \
    X(fcvtl_h, NUM("4s") "fcvtn v1.4h,v1.4s\nfcvtl v0.4s,v1.4h") \
    X(fcvtl2_h, NUM("4s") "fcvtn2 v1.8h,v1.4s\nfcvtl2 v0.4s,v1.8h") \
    X(fcvtl_s, NUM("4s") "fcvtl v0.2d,v1.2s") X(fcvtn_d, NUM("2d") "fcvtn v0.2s,v1.2d") \
    X(fmaxv, NUM("4s") "fmaxv s0,v1.4s")
#endif

/* In a page of its own size's part, so that no page boundary parts the
 * instruction from what is before and behind it: a translation ends there. */
#define DEFINE(name, insns) \
    __attribute__((noinline, aligned(512))) \
    static void op_##name(const V *in, V *out, uint64_t *x) { \
        register const V *x0 __asm__("x0") = in; \
        register V *x1 __asm__("x1") = out; \
        register uint64_t *x2 __asm__("x2") = x; \
        __asm__ volatile(LOAD_ALL BEFORE insns "\n" AFTER STORE_ALL \
                         : : "r"(x0), "r"(x1), "r"(x2) \
                         : "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", \
                           "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", \
                           "v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15", \
                           "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23", \
                           "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31", \
                           "cc", "memory"); \
    }
VKEEP_OPS(DEFINE)

#define ENTRY(name, insns) { #name, op_##name },
static const struct { const char *name; void (*run)(const V *, V *, uint64_t *); } ops[] = {
    VKEEP_OPS(ENTRY)
};

static uint64_t hash(uint64_t h, const void *p, size_t n) {
    const unsigned char *b = p;
    while (n--) h = (h ^ *b++) * 0x100000001b3ULL;
    return h;
}

int main(int argc, char **argv) {
    static V in[32], out[32];
    uint64_t x[9];
    for (unsigned i = 0; i < 64; i++)
        in[i / 2].d[i % 2] = 0x9e3779b97f4a7c15ULL * (i + 1) ^ 0x0102030405060708ULL * i;
    for (unsigned k = 0; k < sizeof ops / sizeof *ops; k++) {
        if (argc > 1 && strcmp(argv[1], ops[k].name)) continue;
        uint64_t first = 0, h = 0;
        for (int run = 0; run < 40; run++) {
            memset(out, 0, sizeof out);
            for (unsigned i = 0; i < 9; i++) x[i] = 0x0123456789abcdefULL * (2 * i + 3);
            ops[k].run(in, out, x);
            h = hash(hash(0xcbf29ce484222325ULL, out, sizeof out), x, sizeof x);
            if (!run) first = h;
        }
        printf("%s %016llx %016llx\n", ops[k].name, (unsigned long long)first,
               (unsigned long long)h);
        if (argc > 1) {
            for (int i = 0; i < 32; i++)
                printf("  v%-2d %016llx %016llx\n", i, (unsigned long long)out[i].d[1],
                       (unsigned long long)out[i].d[0]);
            for (int i = 0; i < 9; i++)
                printf("  %s%-2d %016llx\n", i < 8 ? "x" : "nzcv", i < 8 ? i + 9 : 0,
                       (unsigned long long)x[i]);
        }
    }
    return 0;
}
