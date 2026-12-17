/* How much of the guest's stack a call costs it (M29). A trapped call has a
 * signal frame put below the caller's stack pointer, where the guest has no
 * alternate stack, and that is the kernel's doing; what the native tier runs
 * on must not be. musl's posix_spawn gives its child a stack of 5120 bytes with
 * the child's arguments under it, and a frame is some 4700: a few hundred
 * bytes of the handler's own went over the path to exec, and `cc` could not
 * run cc1 ("posix_spawn: Bad address").
 *
 * Paints the stack below itself, makes a call, and prints whether what was
 * written there is more than the kernel's own frame: AT_MINSIGSTKSZ, which is
 * that frame's size, or 4720, the plain one's, where the kernel (before 4.18)
 * does not say. */
#include <stdio.h>
#include <stdlib.h>
#include <sys/auxv.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef AT_MINSIGSTKSZ
#define AT_MINSIGSTKSZ 51
#endif
#define DEPTH 32768
#define PAINT 0xa5a5c3c37e7e1818UL

/* The bytes written below sp by call `nr`: painted, called and looked at with
 * no stack use in between. */
__attribute__((noinline)) static long used(long nr, long a0, long a1, long a2, long a3) {
    register long x8 __asm__("x8") = nr, x0 __asm__("x0") = a0, x1 __asm__("x1") = a1,
                  x2 __asm__("x2") = a2, x3 __asm__("x3") = a3;
    long low;
    __asm__ volatile(
        "   mov x9, sp\n"
        "   sub x10, x9, %[depth]\n"
        "1: str %[paint], [x10], #8\n"
        "   cmp x10, x9\n"
        "   b.lo 1b\n"
        "   svc #0\n"
        "   mov x9, sp\n"
        "   sub x10, x9, %[depth]\n"
        "2: ldr x11, [x10], #8\n"
        "   cmp x11, %[paint]\n"
        "   ccmp x10, x9, #2, eq\n"
        "   b.lo 2b\n"
        "   sub x10, x10, #8\n"
        "   sub %[low], x9, x10\n"
        : [low] "=r"(low), "+r"(x0)
        : [depth] "r"((long)DEPTH), [paint] "r"(PAINT), "r"(x8), "r"(x1), "r"(x2), "r"(x3)
        : "x9", "x10", "x11", "cc", "memory");
    return low;
}

int main(int argc, char **argv) {
    (void)argv;
    long frame = (long)getauxval(AT_MINSIGSTKSZ);
    if (frame <= 0) frame = 4720;
    unsigned long set = 0;
    volatile char room[DEPTH + 4096];   /* the pages there already */
    for (unsigned i = 0; i < sizeof room; i += 512) room[i] = 0;
    struct { const char *what; long n; } t[] = {
        {"getppid", used(SYS_getppid, 0, 0, 0, 0)},
        {"rt_sigaction", used(SYS_rt_sigaction, 15, 0, 0, 8)},
        {"rt_sigprocmask", used(SYS_rt_sigprocmask, 2, (long)&set, 0, 8)},
        {"openat", used(SYS_openat, -100, (long)"/nothere/x", 0, 0)},
        {"execve", used(SYS_execve, (long)"/nothere/x", 0, 0, 0)},
    };
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
        if (argc > 1) printf("%s %ld of %ld\n", t[i].what, t[i].n, frame);
        else printf("%s: %s\n", t[i].what, t[i].n <= frame ? "the frame at most" : "more");
    }
    return 0;
}
