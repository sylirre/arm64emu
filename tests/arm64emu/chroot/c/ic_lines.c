/* Code replaced a line at a time, against qemu-aarch64.
 *
 * IC IVAU names one line, and a translator that knows no more than the page
 * throws away a page of its work each time: a JavaScript engine flushes its
 * code pages line by line for as long as it runs. One that goes by the line has
 * to find every translation with an instruction of that line in it, wherever it
 * begins, on every thread, and none is found by the line it was asked for alone:
 *
 *   neighbours  functions of a line each, one replaced at a time, all called
 *   middle      a function of many lines, an instruction of any one replaced
 *   threads     three pages of functions replaced on one thread, all at once or
 *               some, in runs or with gaps, and called on the others: more
 *               lines than a translator would care to list, and fewer
 *   first use   replaced by a routine that has not run before, which may be run
 *               by another engine than the function is
 *   busy page   replaced by a routine in a page that has itself been rewritten
 *               over and over, which a translator may have given up on
 *
 * Everything here follows the architecture's sequence for replacing code
 * (DC CVAU, DSB, IC IVAU, DSB, and an ISB on each thread that runs it), so what
 * a call returns is what was written last, on any CPU. */
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#define MOVZ(k) (0x52800000u | (uint32_t)((k) & 0xffff) << 5)      /* mov w0, #k */
#define ADDI(k) (0x91000000u | (uint32_t)((k) & 0xfff) << 10)      /* add x0, x0, #k */
#define RET 0xd65f03c0u

typedef uint64_t (*fn)(uint64_t);

static uint32_t *code_pages(unsigned n) {
    void *p = mmap(NULL, n * 4096ul, PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { perror("mmap"); _Exit(1); }
    return p;
}
static uint64_t call(const uint32_t *at, uint64_t x) { return ((fn)(uintptr_t)at)(x); }

/* The line(s) AT is in, of whatever size the CPU has them. */
static void flush(const void *at) {
    __asm__ volatile("dc cvau, %0\n dsb ish\n ic ivau, %0\n dsb ish\n isb" : : "r"(at) : "memory");
}
static uint64_t mix(uint64_t h, uint64_t v) { return (h ^ v) * 0x100000001b3ULL; }

enum { LINE = 16, PER_PAGE = 4096 / 64 };        /* instructions; functions */

static void neighbours(void) {
    uint32_t *p = code_pages(1);
    uint64_t h = 0;
    for (int i = 0; i < PER_PAGE; i++) {
        p[i * LINE] = MOVZ(i);
        p[i * LINE + 1] = RET;
        flush(&p[i * LINE]);
    }
    for (int round = 0; round < 20; round++)
        for (int i = 0; i < PER_PAGE; i++) h = mix(h, call(&p[i * LINE], 0));
    for (int round = 0; round < 200; round++) {
        const int j = round * 37 % PER_PAGE;
        p[j * LINE] = MOVZ(1000 + round);
        flush(&p[j * LINE]);
        for (int i = 0; i < PER_PAGE; i++) h = mix(h, call(&p[i * LINE], 0));
    }
    printf("neighbours %016llx\n", (unsigned long long)h);
}

static void middle(void) {
    enum { N = 700 };                            /* longer than a translation gets */
    uint32_t *p = code_pages(1);
    uint64_t sum = N, bad = 0;
    uint32_t now[N];
    for (int i = 0; i < N; i++) p[i] = ADDI(now[i] = 1);
    p[N] = RET;
    for (int i = 0; i <= N; i += LINE) flush(&p[i]);
    flush(&p[N]);
    for (int round = 0; round < 40; round++) bad += call(p, 5) != sum + 5;
    for (int round = 0; round < 300; round++) {
        const int j = round < 32 ? round : round < 64 ? N - 1 - (round - 32) : round * 271 % N;
        const uint32_t k = (uint32_t)(2 + round);
        sum += k - now[j];
        p[j] = ADDI(now[j] = k);
        flush(&p[j]);
        for (int again = 0; again < 3; again++) bad += call(p, 5) != sum + 5;
    }
    printf("middle %llu, wrong %llu\n", (unsigned long long)sum, (unsigned long long)bad);
}

enum { WORKERS = 2, FUNCS = 3 * PER_PAGE, ROUNDS = 42 };
static uint32_t *shared;
static pthread_barrier_t gate;
static uint64_t seen[WORKERS][ROUNDS + 1];

static uint64_t call_all(void) {
    uint64_t h = 0;
    for (int again = 0; again < 3; again++)
        for (int i = 0; i < FUNCS; i++) h = mix(h, call(&shared[i * LINE], 0));
    return h;
}
static void *worker(void *arg) {
    uint64_t *mine = arg;
    for (int round = 0; round <= ROUNDS; round++) {
        pthread_barrier_wait(&gate);             /* the main thread has written */
        __asm__ volatile("isb");
        mine[round] = call_all();
        pthread_barrier_wait(&gate);
    }
    return NULL;
}
static void threads(void) {
    /* From which on, in what steps, how many. */
    static const struct { int first, step, n; } some[] = {
        { 0, 1, FUNCS }, { 0, 5, FUNCS }, { FUNCS - 1, FUNCS - 1, FUNCS }, { 0, 3, 64 },
        { 1, 3, 63 }, { 0, 7, 65 }, { 60, 1, 9 },
    };
    pthread_t t[WORKERS];
    uint64_t h = 0;
    int stale = 0;
    shared = code_pages(3);
    for (int i = 0; i < FUNCS; i++) {
        shared[i * LINE] = MOVZ(i);
        shared[i * LINE + 1] = RET;
        flush(&shared[i * LINE]);
    }
    pthread_barrier_init(&gate, NULL, WORKERS + 1);
    for (int i = 0; i < WORKERS; i++)
        if (pthread_create(&t[i], NULL, worker, seen[i])) { perror("pthread_create"); _Exit(1); }
    for (int round = 0; round <= ROUNDS; round++) {
        if (round) {
            const int s = round % (int)(sizeof some / sizeof *some);
            for (int i = 0; i < some[s].n; i++) {
                const int j = (some[s].first + i * some[s].step) % FUNCS;
                shared[j * LINE] = MOVZ(round * 256 + j);
                flush(&shared[j * LINE]);
            }
        }
        pthread_barrier_wait(&gate);
        const uint64_t mine = call_all();
        pthread_barrier_wait(&gate);
        for (int i = 0; i < WORKERS; i++) stale += seen[i][round] != mine;
        h = mix(h, mine);
    }
    for (int i = 0; i < WORKERS; i++) pthread_join(t[i], NULL);
    printf("threads %016llx, stale %d\n", (unsigned long long)h, stale);
}

/* Written to AT, a routine that replaces the instruction at x0 by w1. */
static void write_patcher(uint32_t *at) {
    static const uint32_t w[] = {
        0xb9000001u,                             /* str w1, [x0] */
        0xd50b7b20u, 0xd5033b9fu,                /* dc cvau, x0; dsb ish */
        0xd50b7520u, 0xd5033b9fu,                /* ic ivau, x0; dsb ish */
        0xd5033fdfu, RET,                        /* isb */
    };
    memcpy(at, w, sizeof w);
    flush(at);
}
typedef void (*patcher)(uint32_t *, uint32_t);

static void first_use(void) {
    uint32_t *f = code_pages(1), *p = code_pages(8);
    int wrong = 0;
    f[0] = MOVZ(0);
    f[1] = RET;
    flush(f);
    for (int i = 0; i < 64; i++) wrong += call(f, 0) != 0;
    for (int k = 1; k <= 8 * PER_PAGE; k++) {    /* each runs once */
        uint32_t *at = p + (k - 1) * LINE;
        write_patcher(at);
        ((patcher)(uintptr_t)at)(f, MOVZ(k));
        for (int again = 0; again < 20; again++) wrong += call(f, 0) != (uint64_t)k;
    }
    printf("first use, wrong %d\n", wrong);
}

static void busy_page(void) {
    uint32_t *f = code_pages(1), *p = code_pages(1), *g = p + 32 * LINE;
    int wrong = 0;
    write_patcher(p);
    f[0] = MOVZ(0);
    f[1] = RET;
    flush(f);
    g[1] = RET;
    for (int k = 1; k <= 600; k++) {
        g[0] = MOVZ(k);                          /* the page's other function */
        flush(g);
        wrong += call(g, 0) != (uint64_t)k;
        if (k % 8) continue;
        for (int i = 0; i < 40; i++) wrong += call(f, 0) != (uint64_t)(k / 8 - 1);
        ((patcher)(uintptr_t)p)(f, MOVZ(k / 8));
        wrong += call(f, 0) != (uint64_t)(k / 8);
    }
    printf("busy page, wrong %d\n", wrong);
}

int main(void) {
    neighbours();
    middle();
    threads();
    first_use();
    busy_page();
    return 0;
}
