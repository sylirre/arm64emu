/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* A compare with the zero register whose flags the next instruction redefines
 * unread leaves nothing behind -- in particular XZR stays zero. The x86-64 JIT
 * keeps a block's zero in a host register, and computed such a compare into
 * it: every later XZR of the block then read the difference. What is asked
 * after each: XZR as a source, as an addend, stored, compared with, selected. */
#include <stdio.h>

#define T(name, insn) \
static void name(unsigned long v) { \
    unsigned long a, b, c, d, m = 1; \
    __asm__ volatile( \
        "mov x9, %4\n mov x10, #1\n subs x11, x9, x10\n" \
        insn "\n" \
        "adds x11, x9, x10\n"           /* the flags of insn are dead */ \
        "add %0, xzr, xzr\n" \
        "add %1, x10, xzr, lsl #2\n" \
        "str xzr, %3\n" \
        "cmp x10, xzr\n" \
        "csel %2, xzr, x10, ne\n" \
        : "=&r"(a), "=&r"(b), "=&r"(c), "=m"(m) : "r"(v) \
        : "x9", "x10", "x11", "cc"); \
    d = m; \
    printf("%-24s %lx %lx %lx %lx\n", insn, a, b, c, d); \
}
T(t1, "cmp xzr, x9")          T(t2, "cmn xzr, x9")          T(t3, "tst xzr, x9")
T(t4, "cmp wzr, w9")          T(t5, "cmn wzr, w9")          T(t6, "cmp x9, xzr")
T(t7, "cmn x9, xzr")          T(t8, "tst x9, xzr")          T(t9, "adcs xzr, xzr, x9")
T(t10, "sbcs xzr, xzr, x9")   T(t11, "bics xzr, xzr, x9")   T(t12, "cmp xzr, x9, lsl #3")
T(t13, "cmn xzr, x9, asr #1") T(t14, "tst xzr, #0xff")      T(t15, "tst wzr, #0xff")
T(t16, "negs xzr, x9")        T(t17, "ngcs xzr, x9")        T(t18, "adcs xzr, x9, xzr")

int main(void) {
    static void (*const t[])(unsigned long) = {
        t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11, t12, t13, t14, t15, t16,
        t17, t18 };
    for (unsigned i = 0; i < sizeof t / sizeof t[0]; i++) t[i](7);
    return 0;
}
