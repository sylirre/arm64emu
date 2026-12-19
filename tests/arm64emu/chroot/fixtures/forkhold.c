/* A guest's fork holds every other thread of its process where none of them
 * is inside the libc (src/arm64emu/chroot/sys_proc.c, "a fork with its
 * siblings held"), so the child cannot inherit a lock a sibling held at the
 * copy -- which Android 8's Bionic hands it whenever a sibling contends a
 * mutex as the fork is made: its systrace check takes a lock of its own,
 * and a Go build under --jit hung in a child waiting on it. No other host
 * shows that from a guest. What a guest can see anywhere is the rest:
 *
 *   `forkhold held`, under ARM64EMU_FORK_DELAY=300: a sibling running is
 *   held for the fork -- it makes no progress for the 300 ms the emulator
 *   keeps the hold up before the host fork is made.
 *
 *   `forkhold`: while one thread forks 60 times, a fork every 25 ms,
 *   siblings blocked in nanosleep, read, a futex, sigsuspend, wait4,
 *   sigtimedwait, poll and semop (the IPC broker's wait) are each
 *   interrupted and resumed by every one of those forks -- and see none of
 *   it: no EINTR, no early return, no timeout started over (each of the
 *   timed ones would end only after the forks if it were). Threads that
 *   come and go meanwhile hang no fork, and an execve in one thread while
 *   another forks in a loop is made, as the kernel makes it.
 *
 * Self-checking: every line is a kernel's answer. A broken hold is a hang,
 * so an alarm turns one into a named failure. */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/sem.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define FORKS     60
#define PACE_MS   25        /* between forks: 1.5 s of them */
#define TMO_MS    500       /* the timed waits' timeout */
#define LATE_MS   1000      /* ...and past it, a timeout started over */
#define DEADLINE  60

/* One write per line: the exec'd image and the forks' children share the
 * descriptor, and nothing may sit in a stdio buffer across a fork. */
static void say(const char *fmt, ...) {
    char b[160];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b, sizeof b, fmt, ap);
    va_end(ap);
    if (n > 0) (void)!write(1, b, (size_t)n);
}

static void on_alarm(int s) {
    static const char m[] = "FAIL: timed out -- a fork that held its siblings "
                            "and never let them go, or a sibling never held\n";
    (void)s;
    (void)!write(1, m, sizeof m - 1);
    _exit(1);
}

static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}

static void nap_ms(long ms) {
    struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };
    while (nanosleep(&t, &t) != 0 && errno == EINTR) ;
}

static int fork_reap(void) {
    pid_t p = fork();
    if (p == 0) _exit(0);
    if (p < 0) return 0;
    int st;
    return waitpid(p, &st, 0) == p && WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

/* ---- held ---- */
static volatile int spin_stop;
static long spin_gap;

static void *spinner(void *a) {
    long last = now_ms();
    while (!spin_stop) {
        long t = now_ms();
        if (t - last > spin_gap) spin_gap = t - last;
        last = t;
    }
    return a;
}

static int held(void) {
    pthread_t t;
    pthread_create(&t, NULL, spinner, NULL);
    nap_ms(100);
    int ok = fork_reap();
    nap_ms(100);
    spin_stop = 1;
    pthread_join(t, NULL);
    say("fork: %s\n", ok ? "made" : "FAILED");
    say("a running sibling held for it: %s\n", spin_gap >= 250 ? "yes" : "NO");
    return 0;
}

/* ---- quiet ---- */
static volatile int forks_done;
static int forks_ok;
static int pfd[2], efd[2];
static int fword;
static int semid = -1;
static volatile int usr1_seen;
static pid_t sleeper;
static volatile int churn_stop;
static int churned;

struct res { long r; int e; long ms; };
static struct res r_sleep, r_read, r_futex, r_susp, r_wait, r_twait, r_poll, r_sem;
static int wait_status;

static void on_usr1(int s) { (void)s; usr1_seen++; }

static void *forker(void *a) {
    for (int i = 0; i < FORKS; i++) {
        forks_ok += fork_reap();
        nap_ms(PACE_MS);
    }
    forks_done = 1;
    return a;
}

static void *w_sleep(void *a) {
    struct timespec t = { TMO_MS / 1000, (TMO_MS % 1000) * 1000000L };
    long t0 = now_ms();
    r_sleep.r = nanosleep(&t, NULL);
    r_sleep.e = errno;
    r_sleep.ms = now_ms() - t0;
    return a;
}

static void *w_read(void *a) {
    char b[16];
    r_read.r = read(pfd[0], b, sizeof b);
    r_read.e = errno;
    return a;
}

static void *w_futex(void *a) {
    r_futex.r = syscall(SYS_futex, &fword, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0);
    r_futex.e = errno;
    return a;
}

static void *w_susp(void *a) {
    sigset_t none;
    sigemptyset(&none);
    r_susp.r = sigsuspend(&none);
    r_susp.e = errno;
    return a;
}

static void *w_wait(void *a) {
    r_wait.r = waitpid(sleeper, &wait_status, 0);
    r_wait.e = errno;
    return a;
}

static void *w_twait(void *a) {
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGUSR2);
    struct timespec t = { TMO_MS / 1000, (TMO_MS % 1000) * 1000000L };
    long t0 = now_ms();
    r_twait.r = sigtimedwait(&s, NULL, &t);
    r_twait.e = errno;
    r_twait.ms = now_ms() - t0;
    return a;
}

static void *w_poll(void *a) {
    struct pollfd p = { efd[0], POLLIN, 0 };
    long t0 = now_ms();
    r_poll.r = poll(&p, 1, TMO_MS);
    r_poll.e = errno;
    r_poll.ms = now_ms() - t0;
    return a;
}

static void *w_sem(void *a) {
    struct sembuf op = { 0, -1, 0 };
    r_sem.r = semop(semid, &op, 1);
    r_sem.e = errno;
    return a;
}

static void *brief(void *a) { return a; }

static void *churn(void *a) {
    while (!churn_stop) {
        pthread_t t;
        if (pthread_create(&t, NULL, brief, NULL) == 0) {
            pthread_join(t, NULL);
            churned++;
        }
        nap_ms(3);
    }
    return a;
}

static const char *timed(const struct res *r, long want) {
    if (r->ms < want - 1) return "EARLY";
    if (r->ms >= LATE_MS) return "LATE (its timeout started over)";
    return "kept its deadline";
}

static int quiet(char *self) {
    if (pipe(pfd) != 0 || pipe(efd) != 0) { say("FAIL: pipe\n"); return 1; }
    semid = semget(IPC_PRIVATE, 1, IPC_CREAT | 0600);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr1;
    sigaction(SIGUSR1, &sa, NULL);
    sigset_t b;
    sigemptyset(&b);
    sigaddset(&b, SIGUSR1);
    sigaddset(&b, SIGUSR2);
    pthread_sigmask(SIG_BLOCK, &b, NULL);   /* every thread, from here */

    sleeper = fork();
    if (sleeper == 0) { nap_ms(800); _exit(7); }

    pthread_t th[10];
    int n = 0;
    pthread_create(&th[n++], NULL, w_sleep, NULL);
    pthread_create(&th[n++], NULL, w_read, NULL);
    pthread_create(&th[n++], NULL, w_futex, NULL);
    pthread_t susp;
    pthread_create(&susp, NULL, w_susp, NULL);
    pthread_create(&th[n++], NULL, w_wait, NULL);
    pthread_create(&th[n++], NULL, w_twait, NULL);
    pthread_create(&th[n++], NULL, w_poll, NULL);
    if (semid >= 0) pthread_create(&th[n++], NULL, w_sem, NULL);
    pthread_t ch;
    pthread_create(&ch, NULL, churn, NULL);
    nap_ms(20);   /* each in its wait before the first fork */
    pthread_t fk;
    pthread_create(&fk, NULL, forker, NULL);
    pthread_join(fk, NULL);
    churn_stop = 1;
    pthread_join(ch, NULL);

    /* The forks are over: wake the untimed waits, each back in its wait. */
    nap_ms(100);
    (void)!write(pfd[1], "hello", 5);
    __atomic_store_n(&fword, 1, __ATOMIC_RELEASE);
    syscall(SYS_futex, &fword, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
    pthread_kill(susp, SIGUSR1);
    if (semid >= 0) {
        struct sembuf op = { 0, 1, 0 };
        semop(semid, &op, 1);
    }
    for (int i = 0; i < n; i++) pthread_join(th[i], NULL);
    pthread_join(susp, NULL);
    if (semid >= 0) semctl(semid, 0, IPC_RMID);

    say("forks: %d of %d\n", forks_ok, FORKS);
    say("nanosleep: %s, %s\n", r_sleep.r == 0 ? "0" : strerror(r_sleep.e),
        timed(&r_sleep, TMO_MS));
    say("read: %ld bytes%s\n", r_read.r, r_read.r < 0 ? strerror(r_read.e) : "");
    say("futex: %s\n", r_futex.r == 0 ? "woken" : strerror(r_futex.e));
    say("sigsuspend: %s, the handler run %d time%s\n",
        r_susp.r == -1 && r_susp.e == EINTR ? "EINTR" : "WRONG",
        usr1_seen, usr1_seen == 1 ? "" : "s");
    say("wait4: %s, status %d\n", r_wait.r == sleeper ? "the child" : strerror(r_wait.e),
        WIFEXITED(wait_status) ? WEXITSTATUS(wait_status) : -1);
    say("sigtimedwait: %s, %s\n",
        r_twait.r == -1 && r_twait.e == EAGAIN ? "EAGAIN" : "WRONG",
        timed(&r_twait, TMO_MS));
    say("poll: %s, %s\n", r_poll.r == 0 ? "0" : r_poll.r < 0 ? strerror(r_poll.e) : "ready",
        timed(&r_poll, TMO_MS));
    if (semid >= 0) say("semop: %s\n", r_sem.r == 0 ? "done" : strerror(r_sem.e));
    else say("semop: done\n");   /* no System V IPC: nothing to wait in */
    say("threads came and went: %s\n", churned > 0 ? "yes" : "NO");

    /* An execve in one thread while another forks in a loop: in a child, so
     * the image it replaces is that child's. */
    pid_t x = fork();
    if (x == 0) {
        pthread_t f;
        forks_done = 0;
        pthread_create(&f, NULL, forker, NULL);
        nap_ms(10 * PACE_MS);
        char *av[] = { self, "exec", NULL };
        execv(self, av);
        say("FAIL: execv: %s\n", strerror(errno));
        _exit(1);
    }
    int st;
    if (waitpid(x, &st, 0) != x || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
        say("exec under forks: FAILED (status %#x)\n", st);
    return 0;
}

int main(int argc, char **argv) {
    signal(SIGALRM, on_alarm);
    alarm(DEADLINE);
    if (argc > 1 && strcmp(argv[1], "exec") == 0) {
        say("exec under forks: made\n");
        return 0;
    }
    if (argc > 1 && strcmp(argv[1], "held") == 0) return held();
    return quiet(argv[0]);
}
