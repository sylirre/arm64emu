/* A file cut short under a mapping, while other threads change the mappings.
 *
 * The emulator finds out from the bus error it takes itself (see
 * mmap_truncate_bus.c), and looks up whose mapping that was. Two answers it
 * did not expect, and died of:
 *
 *   - another thread had the page table locked, being in an mmap or munmap,
 *     so that it could not look;
 *   - the mapping was not there any more: another thread had put a new one in
 *     its place and cut the old one's file short, all after this one had looked
 *     the address up and before it made its access. Both are given one
 *     processor here, so that the one is stopped there for that long. A page is
 *     replaced at once, so the reader has the old file's word or the new one's,
 *     and never an error. */
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static long pgsz;
static int file(uint32_t w) {
    int fd = (int)syscall(SYS_memfd_create, "busrace", 0);
    if (fd < 0 || ftruncate(fd, pgsz) || pwrite(fd, &w, 4, 0) != 4) perror("file");
    return fd;
}
static uint32_t *map(int fd) {
    return mmap(NULL, pgsz, PROT_READ, MAP_SHARED, fd, 0);
}

static volatile int stop;
static void *mapper(void *a) {
    while (!stop) {
        void *p = mmap(NULL, 64 * pgsz, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        munmap(p, 64 * pgsz);
    }
    return a;
}
static sigjmp_buf jb;
static void bus(int sig) { siglongjmp(jb, sig); }

/* The process that cuts the file short, and makes it whole again: another one,
 * since the emulator knows of what it does to a file itself. */
static int up[2], down[2];
static void other(int fd) {
    char whole;
    close(up[1]);
    while (read(up[0], &whole, 1) == 1)
        if (ftruncate(fd, whole ? pgsz : 0) || write(down[1], &whole, 1) != 1) break;
    _exit(0);
}
static void have(char whole) {
    if (write(up[1], &whole, 1) != 1 || read(down[0], &whole, 1) != 1) perror("pipe");
}
static void cut_short(void) {
    static volatile int got, i;
    pthread_t t[2];
    int fd = file(7);
    if (pipe(up) || pipe(down)) perror("pipe");
    pid_t pid = fork();
    if (!pid) other(fd);
    signal(SIGBUS, bus);
    for (int k = 0; k < 2; k++) pthread_create(&t[k], NULL, mapper, NULL);
    for (i = 0; i < 400; i++) {
        volatile uint32_t *p = map(fd);
        for (int k = 0; k < 40; k++) (void)*p;
        have(0);
        if (sigsetjmp(jb, 1) == 0) (void)*p; else got++;
        munmap((void *)p, pgsz);
        have(1);
    }
    stop = 1;
    for (int k = 0; k < 2; k++) pthread_join(t[k], NULL);
    signal(SIGBUS, SIG_DFL);
    close(up[1]);
    waitpid(pid, NULL, 0);
    printf("a file cut short, 400 times: %d signals\n", got);
    fflush(stdout);
}

static void *reader(void *p) {
    uint32_t v;
    __asm__ volatile("1: ldr %w0, [%1]\n"
                     "   cbz %w0, 1b" : "=&r"(v) : "r"(p) : "memory");
    return (void *)(uintptr_t)v;
}
static int one_processor(void) {
    cpu_set_t s, one;
    CPU_ZERO(&one);
    if (sched_getaffinity(0, sizeof s, &s)) return -1;
    for (int i = 0; i < CPU_SETSIZE; i++)
        if (CPU_ISSET(i, &s)) { CPU_SET(i, &one); break; }
    return sched_setaffinity(0, sizeof one, &one);
}
static void replaced(void) {
    int right = 0;
    if (one_processor()) perror("affinity");
    for (int i = 0; i < 200; i++) {
        int a = file(0), b = file(1);
        uint32_t *p = map(a), *q = map(b);
        pthread_t t;
        void *r;
        pthread_create(&t, NULL, reader, p);
        nanosleep(&(struct timespec){ 0, 1000000 }, NULL);
        if (mremap(q, pgsz, pgsz, MREMAP_MAYMOVE | MREMAP_FIXED, p) != (void *)p)
            perror("mremap");
        if (ftruncate(a, 0)) perror("ftruncate");
        pthread_join(t, &r);
        right += (uintptr_t)r == 1;
        munmap(p, pgsz);
        close(a); close(b);
    }
    printf("replaced under a reader, 200 times: %d read the new one\n", right);
}

int main(void) {
    pgsz = sysconf(_SC_PAGESIZE);
    cut_short();
    replaced();
    return 0;
}
