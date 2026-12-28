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
 * the old page's memory being unmapped by then.
 *
 * The loop once more with one processor for both threads, by each kind of load
 * it can wait with: the thread in it is stopped anywhere, for as long as the
 * other takes to put the new page there and to write the word. It must not
 * have the word that is written last and go on in the page that went first.
 * Ours did, in one of four rounds: it asked whether anything had changed, was
 * stopped, and loaded the word then. Every other round gives the thread next to
 * no time in the loop: a page replaced before the JIT has anything of the
 * thread's went unnoticed, and the loop was translated from the old one. The
 * same where the word is in the page that is replaced: the loop read the old
 * one for good. */
#define _GNU_SOURCE
#include <asm/hwcap.h>
#include <linux/futex.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static uint32_t *page;
static size_t pgsz;
static int pfd[2];
static uint32_t word __attribute__((aligned(16)));

/* A function of the arguments it is given: a system call, or a loop until the
 * word at x0 is not 0, and then the answer. The pages differ in the answer
 * alone, so it does not matter which of the two a thread enters. */
typedef const uint32_t Way[3];
static Way call = { 0xd4000001, 0xd503201f, 0xd503201f };       /* svc #0; nop; nop */
static Way ldr  = { 0xb9400001, 0xd503201f, 0x34ffffc1 };       /* ldr w1, [x0]; nop; cbz w1, .-8 */
static const struct { const char *name; Way way; } loads[] = {
    { "ldr",     { 0xb9400001, 0xd503201f, 0x34ffffc1 } },
    { "ldp",     { 0x29407c01, 0xd503201f, 0x34ffffc1 } },      /* ldp w1, wzr, [x0] */
    { "ldr q",   { 0x3dc00000, 0x0e043c01, 0x34ffffc1 } },      /* ldr q0, [x0]; umov w1, v0.s[0] */
    { "ld1",     { 0x4c407800, 0x0e043c01, 0x34ffffc1 } },      /* ld1 {v0.4s}, [x0] */
    { "ldar",    { 0x88dffc01, 0xd503201f, 0x34ffffc1 } },
    { "ldaxr",   { 0x885ffc01, 0xd503201f, 0x34ffffc1 } },
    { "ldaddal", { 0xb8ff0001, 0xd503201f, 0x34ffffc1 } },      /* of wzr */
};
static void put(uint32_t *p, int answer, Way w) {
    memcpy(p, w, 12);
    p[3] = 0xd2800000 | (uint32_t)(answer << 5);    /* movz x0, #answer */
    p[4] = 0xd65f03c0;                              /* ret */
    __builtin___clear_cache((char *)p, (char *)(p + 5));
}
static void *fresh(int answer, Way w) {
    void *q = mmap(NULL, pgsz, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    put(q, answer, w);
    mprotect(q, pgsz, PROT_READ | PROT_EXEC);
    return q;
}
static void replace(int answer, Way w) {
    if (mremap(fresh(answer, w), pgsz, pgsz, MREMAP_MAYMOVE | MREMAP_FIXED,
               page) != (void *)page)
        perror("mremap");
    __builtin___clear_cache((char *)page, (char *)(page + 5));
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
                     : "x30", "v0", "memory", "cc");
    return (void *)x0;
}
/* The page the thread was in when it came back. */
static long leg(const long *args, Way w, long ns) {
    pthread_t t;
    void *r;
    page = fresh(1, w);
    word = 0;
    pthread_create(&t, NULL, run, (void *)args);
    nanosleep(&(struct timespec){ 0, ns }, NULL);
    replace(2, w);
    __atomic_store_n(&word, 1, __ATOMIC_SEQ_CST);
    syscall(SYS_futex, &word, FUTEX_WAKE, 1, NULL, NULL, 0);
    if (write(pfd[1], "x", 1) != 1) perror("write");
    pthread_join(t, &r);
    munmap(page, pgsz);
    return (long)r;
}
static int one_processor(void) {
    cpu_set_t s, one;
    CPU_ZERO(&one);
    if (sched_getaffinity(0, sizeof s, &s)) return -1;
    for (int i = 0; i < CPU_SETSIZE; i++)
        if (CPU_ISSET(i, &s)) { CPU_SET(i, &one); break; }
    return sched_setaffinity(0, sizeof one, &one);
}

static void *spin(void *p) {
    uint32_t v;
    __asm__ volatile("1: ldr %w0, [%1]\n"
                     "   cbz %w0, 1b" : "=&r"(v) : "r"(p) : "memory");
    return (void *)(uintptr_t)v;
}
static uint32_t *words(uint32_t w) {
    uint32_t *q = mmap(NULL, pgsz, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    *q = w;
    return q;
}

int main(void) {
    static char buf[8];
    pgsz = (size_t)sysconf(_SC_PAGESIZE);
    if (pipe(pfd)) return 1;
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("blocked in read: page %ld\n",
           leg((long[]){ SYS_read, pfd[0], (long)buf, 1 }, call, 50000000));
    printf("blocked in futex: page %ld\n",
           leg((long[]){ SYS_futex, (long)&word, FUTEX_WAIT, 0 }, call, 50000000));
    printf("in a loop: page %ld\n",
           leg((long[]){ 0, (long)&word, 0, 0 }, ldr, 50000000));
    if (one_processor()) perror("affinity");
    for (size_t i = 0; i < sizeof loads / sizeof loads[0]; i++) {
        int old = 0, lse = !!(getauxval(AT_HWCAP) & HWCAP_ATOMICS);
        for (int n = 0; n < 40; n++)
            old += leg((long[]){ 0, (long)&word, 0, 0 },
                       lse || loads[i].way[0] >> 16 != 0xb8ff ? loads[i].way : ldr,
                       n & 1 ? 1000000 : 1) != 2;
        printf("in a loop by %s, stopped in it: %d of 40 went on in the old page\n",
               loads[i].name, old);
    }
    int seen = 0;
    for (int n = 0; n < 40; n++) {
        uint32_t *p = words(0), *q = words(1);
        pthread_t t;
        void *r;
        pthread_create(&t, NULL, spin, p);
        nanosleep(&(struct timespec){ 0, n & 1 ? 1000000 : 1 }, NULL);
        if (mremap(q, pgsz, pgsz, MREMAP_MAYMOVE | MREMAP_FIXED, p) != (void *)p)
            perror("mremap");
        pthread_join(t, &r);
        seen += (uintptr_t)r == 1;
        munmap(p, pgsz);
    }
    printf("the page of the word it waits for: %d of 40 seen\n", seen);
    return 0;
}
