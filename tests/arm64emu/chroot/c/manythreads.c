/* More threads at once than an emulator may have room for in what it keeps per
 * thread, while one that came early runs on without a system call. The early
 * one calls a function and reads a page in a loop. When the rest are there,
 * the function is rewritten (IC IVAU) and the page replaced by another mapping
 * at the same address, and it has to see both as soon as it is told.
 *
 * Under --jit the thread too many turns the translator off for the process, and
 * so does one the host has no memory left for, which a 32-bit host comes to
 * first: then there are as many threads as there are.
 * The early one goes on in its translations, and what changes under them was
 * not told to anybody any more: it ran the old function and read the old page,
 * or a host address with nothing mapped at it. */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>

#define THREADS 280
#define PAGE 65536
#define ROOM (32 << 20)

static uint32_t *code;
static volatile int *page;
static volatile int phase, arrived, early_runs;
static volatile int saw_code, saw_page;

static void put(int v) {
    code[0] = 0x52800000u | (uint32_t)v << 5;            /* mov w0, #v */
    code[1] = 0xd65f03c0u;                               /* ret */
    __builtin___clear_cache((char *)code, (char *)(code + 2));
}

static void *early(void *p) {
    (void)p;
    int (*f)(void) = (int (*)(void))(void *)code;
    for (;;) {
        int last = __atomic_load_n(&phase, __ATOMIC_ACQUIRE);
        __asm__ volatile("isb");
        int a = f(), b = *page;
        early_runs++;
        if (last) { saw_code = a; saw_page = b; return 0; }
    }
}

/* Enough turns for any engine to take it for code worth its while. */
static int work(int n) {
    volatile int x = 0;
    while (n--) x += n;
    return x;
}

static void *late(void *p) {
    (void)p;
    work(2000);
    __atomic_add_fetch(&arrived, 1, __ATOMIC_ACQ_REL);
    while (!__atomic_load_n(&phase, __ATOMIC_ACQUIRE)) sched_yield();
    return 0;
}

int main(void) {
    static pthread_t t[THREADS];
    pthread_t e;
    pthread_attr_t a;
    int n = 0;
    void *room = mmap(0, ROOM, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    code = mmap(0, PAGE, PROT_READ | PROT_WRITE | PROT_EXEC,
                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    page = mmap(0, PAGE, PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (room == MAP_FAILED || code == MAP_FAILED || page == MAP_FAILED) return 1;
    put(1);
    *page = 1;
    pthread_attr_init(&a);
    pthread_attr_setstacksize(&a, 131072);
    if (pthread_create(&e, &a, early, 0)) return 1;
    while (early_runs < 1000) sched_yield();
    while (n < THREADS && !pthread_create(&t[n], &a, late, 0)) n++;
    while (__atomic_load_n(&arrived, __ATOMIC_ACQUIRE) < n) sched_yield();
    munmap(room, ROOM);
    put(2);
    if (mmap((void *)page, PAGE, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED) return 1;
    *page = 2;
    __atomic_store_n(&phase, 1, __ATOMIC_RELEASE);
    pthread_join(e, 0);
    while (n) pthread_join(t[--n], 0);
    printf("the function as it is now: %d, the page: %d\n", saw_code, saw_page);
    return 0;
}
