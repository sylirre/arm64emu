/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* A page of code that another thread puts a new page over (mremap onto it,
 * which leaves no moment without one) while a thread is in it: the thread goes
 * on in the new page, wherever it was -- blocked in a system call the old page
 * made, one that writes its result to memory (read) and one that touches none
 * (futex), or going round a loop that reads memory.
 *
 * An emulator that remembers where in its own memory the page it runs is has
 * to look again. Ours did not: the interpreter compared the page's address,
 * which had not changed, and went on in the old page -- or crashed itself,
 * the old page's memory being unmapped by then. */
#define _GNU_SOURCE
#include <linux/futex.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static uint32_t *page;
static size_t pgsz;
static int pfd[2];
static uint32_t word;

/* A function of the arguments it is given: a system call, or a loop until the
 * word at x0 is not 0, and then the answer. The pages differ in the answer
 * alone, so it does not matter which of the two a thread enters. */
static void put(uint32_t *p, int answer, int loop) {
    p[0] = loop ? 0xb9400001 : 0xd4000001;          /* ldr w1, [x0]  |  svc #0 */
    p[1] = loop ? 0x34ffffe1 : 0xd503201f;          /* cbz w1, .-4   |  nop */
    p[2] = 0xd2800000 | (uint32_t)(answer << 5);    /* movz x0, #answer */
    p[3] = 0xd65f03c0;                              /* ret */
    __builtin___clear_cache((char *)p, (char *)(p + 4));
}
static void *fresh(int answer, int loop) {
    void *q = mmap(NULL, pgsz, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    put(q, answer, loop);
    mprotect(q, pgsz, PROT_READ | PROT_EXEC);
    return q;
}
static void replace(int answer, int loop) {
    if (mremap(fresh(answer, loop), pgsz, pgsz, MREMAP_MAYMOVE | MREMAP_FIXED,
               page) != (void *)page)
        perror("mremap");
    __builtin___clear_cache((char *)page, (char *)(page + 4));
    for (int i = 0; i < 50; i++) {     /* more changes, for the old page to go */
        void *z = mmap(NULL, pgsz, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        memset(z, 0, pgsz);
        munmap(z, pgsz);
    }
}

static void *run(void *arg) {
    const long *a = arg;
    register long x8 __asm__("x8") = a[0];
    register long x0 __asm__("x0") = a[1];
    register long x1 __asm__("x1") = a[2];
    register long x2 __asm__("x2") = a[3];
    register long x3 __asm__("x3") = 0;
    register void *f __asm__("x9") = page;
    __asm__ volatile("blr %2" : "+r"(x0), "+r"(x1)
                     : "r"(f), "r"(x2), "r"(x3), "r"(x8)
                     : "x30", "memory", "cc");
    return (void *)x0;
}
static void leg(const char *what, const long *args, int loop) {
    pthread_t t;
    void *r;
    page = fresh(1, loop);
    word = 0;
    pthread_create(&t, NULL, run, (void *)args);
    nanosleep(&(struct timespec){ 0, 50000000 }, NULL);
    replace(2, loop);
    __atomic_store_n(&word, 1, __ATOMIC_SEQ_CST);
    syscall(SYS_futex, &word, FUTEX_WAKE, 1, NULL, NULL, 0);
    if (write(pfd[1], "x", 1) != 1) perror("write");
    pthread_join(t, &r);
    printf("%s: page %ld\n", what, (long)r);
}

int main(void) {
    static char buf[8];
    pgsz = (size_t)sysconf(_SC_PAGESIZE);
    if (pipe(pfd)) return 1;
    setvbuf(stdout, NULL, _IOLBF, 0);
    leg("blocked in read", (long[]){ SYS_read, pfd[0], (long)buf, 1 }, 0);
    leg("blocked in futex",
        (long[]){ SYS_futex, (long)&word, FUTEX_WAIT, 0 }, 0);
    leg("in a loop", (long[]){ 0, (long)&word, 0, 0 }, 1);
    return 0;
}
