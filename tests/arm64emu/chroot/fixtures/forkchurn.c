/* Children made while other threads of the process begin and end. Such a thread
 * is not in the child, and what it was in the middle of is not to stay halfway
 * there: every child makes a thread of its own, and ends. Under --native the
 * guest's threads are threads of the host's libc, and Android's keeps a list of
 * them that its fork() leaves as it is: a child in twenty died of a SIGSEGV at
 * its first thread, whose neighbour on the list had been leaving as the fork
 * was made, and now and then one waited for good for the lock of that list,
 * which nobody had there any more. A `go build` hung so.
 *
 * Three threads here make one after the other and wait for its end, while the
 * main thread forks, while it vforks, and while two threads fork at once.
 * Neither may keep the other out: there are threads made meanwhile, too. (A
 * forked child makes its thread with a bare clone(2). The libc of this program
 * may be Android's as well, and the child is as good a fork child to that one.
 * A vforked child runs this program again, and has a whole libc for it.)
 *
 * And a thread may be ended in the middle of a fork, by another's execve. Last,
 * a program with two threads that fork and two that make threads executes
 * itself from one more, or from its main thread, and so on for some rounds:
 * under --native on Android the next program's first thread waited for good,
 * for a lock that the libc's fork() takes and that the ended thread still had.
 * And on Android 8 a later one died, or waited for good, at a mutex it found
 * held: the libc then reads a system property, in a file it had mapped at the
 * first such mutex, and an execve had unmapped that as the program's.
 *
 * Nothing here that a phone's own compiler does not know (posix_spawn): that is
 * where this has to run. Self-checking. */
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define FORKS    100
#define VFORKS   20
#define PROGRAMS 30 /* one executed by the other */
#define MAKERS   3
#define PATIENCE 30 /* seconds a child has before it counts as hung */

static volatile int stop;
static int made[MAKERS], hung, died, notmade;

static void *nothing(void *a) { return a; }

static void *maker(void *a) {
    int *n = a;
    while (!stop) {
        pthread_t t;
        if (pthread_create(&t, NULL, nothing, NULL) != 0) {
            usleep(1000);
            continue;
        }
        pthread_join(t, NULL);
        __atomic_add_fetch(n, 1, __ATOMIC_RELAXED);
    }
    return NULL;
}

static int threads_made(void) {
    int n = 0;
    for (int i = 0; i < MAKERS; i++)
        n += __atomic_load_n(&made[i], __ATOMIC_RELAXED);
    return n;
}

static void again(const char *as, const char *arg) {
    execl("/proc/self/exe", "forkchurn", as, arg, (char *)NULL);
    _exit(9);
}

static int bare_thread(void *a) {
    (void)a;
    return 0;
}

static pid_t by_fork(void) {
    static char stack[32768] __attribute__((aligned(16)));
    static int there = 1; /* the kernel's to clear, once the thread is gone */
    pid_t p = fork();
    if (p != 0) return p;
    if (clone(bare_thread, stack + sizeof stack,
              CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD |
                  CLONE_SYSVSEM | CLONE_CHILD_CLEARTID,
              NULL, NULL, NULL, &there) < 0)
        _exit(3);
    while (__atomic_load_n(&there, __ATOMIC_ACQUIRE)) usleep(200);
    _exit(0);
}

static pid_t by_vfork(void) {
    pid_t p = vfork();
    if (p == 0) again("child", NULL);
    return p;
}

static void await_child(pid_t p, int seconds) {
    int st = 0;
    for (int ms = 0; ms < seconds * 1000; ms++) {
        pid_t r = waitpid(p, &st, WNOHANG);
        if (r == p) {
            if (st != 0) __atomic_add_fetch(&died, 1, __ATOMIC_RELAXED);
            return;
        }
        usleep(1000);
    }
    __atomic_add_fetch(&hung, 1, __ATOMIC_RELAXED);
    kill(p, SIGKILL);
    waitpid(p, &st, 0);
}

struct job {
    pid_t (*make)(void);
    int n;
};

static void *children(void *a) {
    const struct job *j = a;
    for (int i = 0; i < j->n; i++) {
        pid_t p = j->make();
        if (p < 0) __atomic_add_fetch(&notmade, 1, __ATOMIC_RELAXED);
        else await_child(p, PATIENCE);
    }
    return NULL;
}

static void leg(const char *what, pid_t (*make)(void), int n, int at_once) {
    struct job j = { make, n / at_once };
    pthread_t m[MAKERS], other;
    stop = hung = died = notmade = 0;
    memset(made, 0, sizeof made);
    for (int i = 0; i < MAKERS; i++)
        pthread_create(&m[i], NULL, maker, &made[i]);
    while (!threads_made()) usleep(200);
    int before = threads_made();
    if (at_once == 2) pthread_create(&other, NULL, children, &j);
    children(&j);
    if (at_once == 2) pthread_join(other, NULL);
    int beside = threads_made() - before;
    stop = 1;
    for (int i = 0; i < MAKERS; i++) pthread_join(m[i], NULL);
    printf("%s: %d not made, %d hung, %d died, threads made meanwhile: %s\n",
           what, notmade, hung, died, beside > 0 ? "yes" : "NONE");
}

/* ---- a program that executes itself -------------------------------------- */

static void *fork_on(void *a) {
    for (;;) {
        pid_t p = fork();
        if (p == 0) _exit(0);
        if (p > 0) waitpid(p, NULL, 0);
    }
    return a;
}

static void *exec_on(void *a) {
    int left = *(int *)a;
    char next[16];
    usleep((1 + left % 7) * 700);
    snprintf(next, sizeof next, "%d", left - 1);
    again("program", next);
    return a;
}

static int program(int left) {
    pthread_t t;
    if (!left) return 0;
    for (int i = 0; i < 2; i++)
        if (pthread_create(&t, NULL, maker, &made[i]) != 0 ||
            pthread_create(&t, NULL, fork_on, NULL) != 0)
            return 3;
    if (left & 1) exec_on(&left);
    if (pthread_create(&t, NULL, exec_on, &left) != 0) return 3;
    for (;;) pause();
}

/* -------------------------------------------------------------------------- */

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "child")) {
        pthread_t t;
        if (pthread_create(&t, NULL, nothing, NULL) != 0) return 3;
        return pthread_join(t, NULL) != 0;
    }
    if (argc > 2 && !strcmp(argv[1], "program")) return program(atoi(argv[2]));
    setvbuf(stdout, NULL, _IOLBF, 0);
    leg("fork", by_fork, FORKS, 1);
    leg("vfork", by_vfork, VFORKS, 1);
    leg("fork, two threads at once", by_fork, FORKS, 2);

    hung = died = 0;
    char n[16];
    snprintf(n, sizeof n, "%d", PROGRAMS);
    pid_t p = fork();
    if (p == 0) again("program", n);
    await_child(p, 4 * PATIENCE);
    printf("execve, forks and threads beside it: %s\n",
           hung ? "HUNG" : died ? "DIED" : "every program came to its end");
    return 0;
}
