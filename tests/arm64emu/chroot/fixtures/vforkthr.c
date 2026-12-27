/* vfork(2) in a program of several threads. The caller sleeps until its child
 * has execed or exited; the others go on running, in the memory the child has
 * too, and what they store there stays as they stored it. Under --native the
 * child has a copy, and what it wrote is stored in the parent afterwards: what
 * another thread had stored in the caller's neighbourhood as the fork was made
 * was taken for the child's doing, and the older value put back over what that
 * thread had stored since. A Go program has its goroutines' stacks side by side,
 * and died of it as it ran a command.
 *
 * Three threads count here in cells of their own just above the caller's stack,
 * in its mapping or in shared memory that begins where it ends, and look for a
 * while after each store whether it is still there. What the child writes in
 * the caller's frame has to arrive all the same, and so has its number where
 * CLONE_CHILD_SETTID asks for it. And the rseq area of the caller, where the
 * kernel has one, says after each vfork which CPU the caller is on, not where
 * its child was or that nobody is registered. Last, posix_spawn of a program
 * that is not there, whose child writes the error in its caller's frame: from
 * the main thread, with another one about, and from that one.
 *
 * Self-checking: the expected block is a real kernel's. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define ROUNDS 25
#define STACK  (256 << 10)

extern char **environ;
extern const ptrdiff_t __rseq_offset __attribute__((weak));
extern const unsigned int __rseq_size __attribute__((weak));

static char *area; /* the caller's stack, and what lies above it */
static volatile int stop;
static long undone;

static void *counter(void *a) {
    volatile unsigned long *cell = a;
    unsigned long last = 0;
    while (!stop) {
        *cell = ++last;
        for (int i = 0; i < 300; i++)
            if (*cell != last) {
                __atomic_add_fetch(&undone, 1, __ATOMIC_RELAXED);
                break;
            }
    }
    return NULL;
}

/* The calling thread's rseq area (cpu_id is its second word): the libc's, or
 * one registered here, or none where there is no such call -- or where a filter
 * kills for it, which a child finds out (Android's, for an app). */
static __thread uint32_t own[8] __attribute__((aligned(32)));
static int rseq_register(void) {
#ifdef SYS_rseq
    return syscall(SYS_rseq, own, sizeof own, 0, 0xd428bc00) == 0;
#else
    return 0;
#endif
}
static int rseq_there(void) {
    int st = -1;
    pid_t p = fork();
    if (p == 0)
        _exit(!rseq_register());
    return p > 0 && waitpid(p, &st, 0) == p && WIFEXITED(st) && WEXITSTATUS(st) == 0;
}
static int have_rseq;
static volatile uint32_t *rseq_area(void) {
    if (&__rseq_size && &__rseq_offset && __rseq_size)
        return (volatile uint32_t *)((char *)__builtin_thread_pointer() +
                                     __rseq_offset);
    return have_rseq && rseq_register() ? own : NULL;
}
static int rseq_wrong(volatile uint32_t *r) {
    for (int i = 0; r && i < 3; i++) { /* it may be moved between the two */
        unsigned was = r[1], cpu = 0;
        if (syscall(SYS_getcpu, &cpu, NULL, NULL) != 0 || cpu == was)
            return 0;
    }
    return r != NULL;
}

struct how { int exec, wrote, wrong; };
static void *forker(void *a) {
    struct how *h = a;
    volatile uint32_t *r = rseq_area();
    char *av[] = {"vforkthr", "--exit", NULL};
    for (volatile int i = 0; i < ROUNDS; i++) {
        volatile int mine = -1;
        pid_t p = vfork();
        if (p == 0) {
            mine = i;
            if (h->exec)
                execve("/proc/self/exe", av, environ);
            _exit(0);
        }
        h->wrong += rseq_wrong(r);
        h->wrote += p > 0 && mine == i;
        if (p > 0)
            waitpid(p, NULL, 0);
    }
    return NULL;
}

/* The word is written by whoever makes the child, before its program runs. */
static int nothing(void *a) { (void)a; return 0; }
static void *numbers(void *a) {
    int *right = a;
    char stack[16384] __attribute__((aligned(16)));
    static const int sig[2] = {SIGCHLD, SIGURG};
    for (int i = 0; i < 2 * ROUNDS; i++) {
        volatile pid_t tid = -1;
        pid_t p = clone(nothing, stack + sizeof stack,
                        CLONE_VM | CLONE_VFORK | CLONE_CHILD_SETTID | sig[i & 1],
                        NULL, NULL, NULL, &tid);
        right[i & 1] += p > 0 && tid == p;
        if (p > 0)
            waitpid(p, NULL, __WALL);
    }
    return NULL;
}

/* Android's posix_spawn, which came with version 9, does not say that there is no
 * such program. So the child is made here as the other libcs make it: on a stack
 * of its own in its caller's memory, where it leaves the error. */
#ifdef __BIONIC__
struct spawn { const char *path; char **av; int err; };
static int spawned(void *a) {
    struct spawn *s = a;
    execve(s->path, s->av, environ);
    s->err = errno;
    _exit(127);
}
static int spawn(pid_t *p, const char *path, char **av) {
    char stack[16384] __attribute__((aligned(16)));
    struct spawn s = {path, av, 0};
    *p = clone(spawned, stack + sizeof stack, CLONE_VM | CLONE_VFORK | SIGCHLD, &s);
    if (*p < 0)
        return errno;
    if (s.err)
        waitpid(*p, NULL, 0);
    return s.err;
}
#else
static int spawn(pid_t *p, const char *path, char **av) {
    return posix_spawn(p, path, NULL, NULL, av, environ);
}
#endif

static void *missing(void *a) {
    char *av[] = {"nonexistent", NULL};
    pid_t p;
    int e = spawn(&p, "/nonexistent/program", av);
    if (e == 0)
        waitpid(p, NULL, 0);
    *(int *)a = e;
    return NULL;
}
static int hold[2];
static void *held(void *a) {
    char c;
    missing(a);
    if (read(hold[0], &c, 1) != 1)
        *(int *)a = -1;
    return NULL;
}

static int beside(void *(*fn)(void *), void *arg, int shared) {
    pthread_t t[4];
    pthread_attr_t at;
    area = mmap(NULL, 2 * STACK, PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (area == MAP_FAILED ||
        (shared && mmap(area + STACK, STACK, PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED))
        return -1;
    pthread_attr_init(&at);
    if (pthread_attr_setstack(&at, area, STACK) != 0)
        return -1;
    stop = 0;
    undone = 0;
    for (int i = 0; i < 3; i++)
        if (pthread_create(&t[i], NULL, counter, area + STACK + 4096 * i + 64))
            return -1;
    if (pthread_create(&t[3], &at, fn, arg))
        return -1;
    pthread_join(t[3], NULL);
    stop = 1;
    for (int i = 0; i < 3; i++)
        pthread_join(t[i], NULL);
    munmap(area, 2 * STACK);
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "--exit"))
        return 0;
    setvbuf(stdout, NULL, _IOLBF, 0);
    signal(SIGURG, SIG_IGN);
    have_rseq = rseq_there();
    for (int i = 0; i < 4; i++) {
        struct how h = {i & 1, 0, 0};
        int rc = beside(forker, &h, i >> 1);
        printf("%s, %s: rc=%d stores undone: %ld, child's writes: %s, rseq: %s\n",
               i >> 1 ? "shared memory above" : "one mapping", i & 1 ? "exec" : "exit",
               rc, undone, h.wrote == ROUNDS ? "all" : "lost", h.wrong ? "wrong" : "right");
    }
    int right[2] = {0, 0};
    int rc = beside(numbers, right, 0);
    printf("child's number: rc=%d stores undone: %ld, SIGCHLD: %s, SIGURG: %s\n", rc, undone,
           right[0] == ROUNDS ? "right" : "wrong", right[1] == ROUNDS ? "right" : "wrong");
    pthread_t t;
    int e[2] = {-1, -1};
    rc = pipe(hold) || pthread_create(&t, NULL, held, &e[1]);
    if (rc == 0) {
        missing(&e[0]);
        rc = write(hold[1], "", 1) != 1 || pthread_join(t, NULL);
    }
    printf("a program that is not there: rc=%d main thread: %s, thread: %s\n", rc,
           e[0] == ENOENT ? "ENOENT" : "not told", e[1] == ENOENT ? "ENOENT" : "not told");
    return 0;
}
