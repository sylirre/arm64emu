/* A signalfd in a poll, a select and an epoll set is readable when a signal of
 * its mask is pending for the process, and at no other time.
 *
 * With a child about whose death the kernel does not report with SIGCHLD -- a
 * clone child, forked with another exit signal, or one that another process
 * traces -- the emulator's SIGCHLD watcher takes the host's SIGCHLDs that the
 * guest blocks, and gives back the guest's. The host's signalfd, which is what
 * the guest's is, was then not readable for a SIGCHLD the watcher had in hand,
 * though the child was dead and had been waited for (WNOWAIT); it was not
 * readable for a clone child's own signal, which is sent only once the host's
 * SIGCHLD for it has been judged; and it was readable for that SIGCHLD, which
 * the guest is never to see, until the watcher took it -- just as whoever slept
 * on it woke. A read then waited for ever.
 *
 * Asked of each wait: right after an ordinary child's death, beside another
 * descriptor that is ready and alone; right after a clone child's; while it
 * sleeps through a clone child's death, or several at once, when it must last
 * its whole time and the ordinary death that comes next must be told of once,
 * by an edge and by a one-shot too; with a pipe that shares the signalfd's data
 * in the epoll set, ready or not; on a signalfd that blocks; and with a child
 * another process traces, whose death is its tracer's first. And beside the
 * waits, sigpending, sigtimedwait and the unblocking of the clone child's own
 * signal, which must find it at once.
 *
 * Every line counts the rounds that went wrong. Self-checking: a native kernel
 * running this program built for the host answers 0 to each. qemu-user gives a
 * clone child SIGCHLD, so it is no oracle here.
 *
 * NEEDS-HOST-SYSCALL: epoll-tfd */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/select.h>
#include <sys/signalfd.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PR_SET_PTRACER
#define PR_SET_PTRACER 0x59616d61
#endif
#ifndef PR_SET_PTRACER_ANY
#define PR_SET_PTRACER_ANY (-1UL)
#endif
#ifndef __WALL
#define __WALL 0x40000000
#endif

#define ROUNDS 12
#define SLEEP_MS 15

static int sfd, sfd_usr2, sfd_all;   /* SIGCHLD's, SIGUSR2's, both's */

static void nap(int us) {
    struct timespec t = { us / 1000000, (us % 1000000) * 1000L };
    while (nanosleep(&t, &t) && errno == EINTR) ;
}
static long ms_now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000;
}

/* A child with exit signal `sig`, gone after `us`; -1: one that stays. */
static pid_t kid(int sig, int us) {
    long p = syscall(SYS_clone, (long)sig, 0L, 0L, 0L, 0L);
    if (p == 0) {
        if (us < 0) for (;;) pause();
        nap(us);
        _exit(0);
    }
    return (pid_t)p;
}
static void dead(pid_t p) {   /* dead, and its notice sent */
    siginfo_t si;
    while (waitid(P_PID, (id_t)p, &si, WEXITED | WNOWAIT | __WALL) && errno == EINTR) ;
}
static void drain(void) {
    struct signalfd_siginfo r;
    while (read(sfd_all, &r, sizeof r) > 0) ;
}
static void reap(pid_t p) {
    while (waitpid(p, NULL, __WALL) < 0 && errno == EINTR) ;
    drain();
}
static int epoll_of(int fd, unsigned events, unsigned long data) {
    int e = epoll_create1(0);
    struct epoll_event ev = { .events = events, .data.u64 = data };
    epoll_ctl(e, EPOLL_CTL_ADD, fd, &ev);
    return e;
}

/* The waits, each on SIGCHLD's signalfd for `ms`: does it say readable? */
enum { POLL, SELECT, EPOLL, NESTED, NWAYS };
static const char *const way[] = { "poll", "select", "epoll", "poll of the epoll set" };
static int ask(int w, int e, int ms) {
    struct pollfd p = { w == NESTED ? e : sfd, POLLIN, 0 };
    struct timeval t = { ms / 1000, (ms % 1000) * 1000 };
    struct epoll_event ev;
    fd_set r;
    switch (w) {
    case SELECT:
        FD_ZERO(&r);
        FD_SET(sfd, &r);
        return select(sfd + 1, &r, NULL, NULL, &t) > 0;
    case EPOLL:
        return epoll_wait(e, &ev, 1, ms) > 0;
    }
    return poll(&p, 1, ms) > 0;
}

static void at_once(void) {
    int e = epoll_of(sfd, EPOLLIN, 0), pp[2];
    if (pipe(pp) || write(pp[1], "x", 1) != 1) return;
    int e2 = epoll_of(sfd, EPOLLIN, 0);
    struct epoll_event two[2] = { { .events = EPOLLIN } };
    epoll_ctl(e2, EPOLL_CTL_ADD, pp[0], two);
    for (int w = 0; w < NWAYS; w++) {
        int no = 0, yes = 0;
        for (int i = 0; i < ROUNDS; i++) {
            pid_t p = kid(SIGCHLD, 0);
            dead(p);
            no += !ask(w, e, 0);
            reap(p);
            p = kid(SIGUSR2, 0);
            dead(p);
            yes += ask(w, e, 0);
            reap(p);
        }
        printf("%s: a dead child missed %d, a clone child's death told %d\n", way[w], no, yes);
    }
    int beside = 0, own = 0, pend = 0, wait = 0;
    for (int i = 0; i < ROUNDS; i++) {
        struct pollfd p[2] = { { sfd, POLLIN, 0 }, { pp[0], POLLIN, 0 } };
        pid_t c = kid(SIGCHLD, 0);
        dead(c);
        beside += poll(p, 2, -1) != 2;
        beside += epoll_wait(e2, two, 2, -1) != 2;
        reap(c);

        struct pollfd u = { sfd_usr2, POLLIN, 0 };
        c = kid(SIGUSR2, 0);
        dead(c);
        own += poll(&u, 1, 0) != 1;
        reap(c);

        sigset_t s;
        c = kid(SIGUSR2, 0);
        dead(c);
        sigpending(&s);
        pend += sigismember(&s, SIGCHLD) || !sigismember(&s, SIGUSR2);
        reap(c);

        struct timespec z = { 0, 0 };
        sigemptyset(&s);
        sigaddset(&s, SIGUSR2);
        c = kid(SIGUSR2, 0);
        dead(c);
        wait += sigtimedwait(&s, NULL, &z) != SIGUSR2;
        reap(c);
    }
    printf("beside a ready pipe: missed %d\n", beside);
    printf("a clone child's own signal: poll missed %d, sigpending wrong %d, sigtimedwait missed %d\n",
           own, pend, wait);
    close(e);
    close(e2);
    close(pp[0]);
    close(pp[1]);
}

static volatile int ran;
static void on_usr2(int s) { (void)s; ran++; }

static void unblocked(void) {
    int late = 0;
    sigset_t u;
    sigemptyset(&u);
    sigaddset(&u, SIGUSR2);
    signal(SIGUSR2, on_usr2);
    for (int i = 0; i < ROUNDS; i++) {
        pid_t c = kid(SIGUSR2, 0);
        dead(c);
        ran = 0;
        sigprocmask(SIG_UNBLOCK, &u, NULL);
        late += ran != 1;
        sigprocmask(SIG_BLOCK, &u, NULL);
        reap(c);
    }
    printf("...unblocked: late %d\n", late);
}

/* Asleep while clone children die, one or four at once. */
static void asleep(void) {
    int e = epoll_of(sfd, EPOLLIN, 0);
    for (int w = 0; w < NWAYS; w++) {
        int told = 0, brief = 0;
        for (int i = 0; i < ROUNDS; i++) {
            pid_t k[4];
            int n = i & 1 ? 4 : 1;
            for (int j = 0; j < n; j++) k[j] = kid(SIGUSR2, 2000 + 200 * (n - j));
            long t = ms_now();
            told += ask(w, e, SLEEP_MS);
            brief += ms_now() - t < SLEEP_MS - 1;
            for (int j = 0; j < n; j++) reap(k[j]);
        }
        printf("%s, asleep: told of a clone child's death %d, short %d\n", way[w], told, brief);
    }
    int left = 0;
    for (int i = 0; i < ROUNDS; i++) {
        struct pollfd p = { sfd, POLLIN, 0 };
        struct timespec t = { 0, SLEEP_MS * 1000000L };
        pid_t c = kid(SIGUSR2, 2000);
        left += syscall(SYS_ppoll, &p, 1, &t, NULL, 8L) != 0 || t.tv_sec || t.tv_nsec;
        reap(c);
    }
    printf("ppoll, asleep: time left or an answer %d\n", left);
    close(e);
}

/* ...and the death after it is an event, once. */
static void events(const char *name, unsigned how) {
    int told = 0, lost = 0, twice = 0;
    for (int i = 0; i < ROUNDS; i++) {
        int e = epoll_of(sfd, how, 7);
        struct epoll_event ev[2];
        struct signalfd_siginfo r;
        pid_t c = kid(SIGUSR2, 2000);
        told += epoll_wait(e, ev, 2, SLEEP_MS) != 0;
        reap(c);
        c = kid(SIGCHLD, 1000);
        lost += epoll_wait(e, ev, 2, 2000) != 1 || ev[0].data.u64 != 7 || ev[0].events != EPOLLIN;
        lost += read(sfd, &r, sizeof r) != sizeof r || r.ssi_pid != (unsigned)c;
        twice += epoll_wait(e, ev, 2, 0) != 0;
        reap(c);
        close(e);
    }
    printf("%s: told of a clone child's death %d, a child's lost %d, told twice %d\n",
           name, told, lost, twice);
}

/* A pipe under the same data as the signalfd: an event does not say whose. */
static void same_data(void) {
    int none = 0, one = 0;
    for (int i = 0; i < ROUNDS; i++) {
        int pp[2], e = epoll_of(sfd, EPOLLIN, 7);
        if (pipe(pp)) return;
        struct epoll_event ev[4] = { { .events = EPOLLIN, .data.u64 = 7 } };
        epoll_ctl(e, EPOLL_CTL_ADD, pp[0], ev);
        pid_t c = kid(SIGUSR2, 2000);
        none += epoll_wait(e, ev, 4, SLEEP_MS) != 0;
        reap(c);
        c = kid(SIGUSR2, 0);
        if (write(pp[1], "x", 1) != 1) one++;
        for (int j = 0; j < 20; j++) one += epoll_wait(e, ev, 4, 1) != 1;
        reap(c);
        close(e);
        close(pp[0]);
        close(pp[1]);
    }
    printf("a pipe with the same data: empty, told %d; ready, not told of alone %d\n", none, one);
}

/* A signalfd that blocks, read when it is said to be readable. */
static void blocking(void) {
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGCHLD);
    int fd = signalfd(-1, &s, 0), bad = 0;
    for (int i = 0; i < ROUNDS; i++) {
        struct pollfd p = { fd, POLLIN, 0 };
        struct signalfd_siginfo r;
        pid_t c = kid(SIGUSR2, 2000), d = kid(SIGCHLD, 6000);
        while (poll(&p, 1, -1) != 1) ;
        bad += read(fd, &r, sizeof r) != sizeof r || r.ssi_pid != (unsigned)d;
        bad += poll(&p, 1, 0) != 0;
        reap(c);
        reap(d);
    }
    printf("a blocking read of what poll said is readable: wrong %d\n", bad);
    close(fd);
}

/* A child with exit signal `sig` that another process traces, dead for a while
 * before its tracer collects it: nothing of it is told before that. */
static void traced(int sig) {
    int early = 0, wrong = 0;
    int fd = sig == SIGCHLD ? sfd : sfd_usr2;
    for (int i = 0; i < ROUNDS / 2; i++) {
        int up[2], go[2];
        char b;
        if (pipe(up) || pipe(go)) return;
        pid_t c = (pid_t)syscall(SYS_clone, (long)sig, 0L, 0L, 0L, 0L);
        if (c == 0) {
            prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
            if (write(up[1], "p", 1) == 1) for (;;) pause();
            _exit(1);
        }
        wrong += read(up[0], &b, 1) != 1;
        pid_t t = fork();
        if (t == 0) {
            b = ptrace(PTRACE_SEIZE, c, NULL, NULL) ? 'n' : 'y';
            if (write(up[1], &b, 1) != 1 || read(go[0], &b, 1) != 1) _exit(1);
            kill(c, SIGKILL);
            dead(c);
            if (write(up[1], "d", 1) != 1 || read(go[0], &b, 1) != 1) _exit(1);
            nap(3000);
            waitpid(c, NULL, __WALL);
            _exit(0);
        }
        wrong += read(up[0], &b, 1) != 1 || b != 'y';
        drain();
        /* A SIGCHLD that stands, for half of the clone child's rounds: its
         * notice then has no SIGCHLD of its own to come from. */
        if (sig != SIGCHLD && (i & 1)) kill(getpid(), SIGCHLD);
        struct pollfd p = { fd, POLLIN, 0 };
        struct signalfd_siginfo r;
        wrong += write(go[1], "k", 1) != 1 || read(up[0], &b, 1) != 1 || b != 'd';
        early += poll(&p, 1, 20) != 0;
        wrong += write(go[1], "w", 1) != 1;
        wrong += poll(&p, 1, 2000) != 1;
        wrong += read(fd, &r, sizeof r) != sizeof r || r.ssi_signo != (unsigned)sig ||
                 (sig == SIGCHLD && r.ssi_pid != (unsigned)c);
        reap(c);
        reap(t);
        close(up[0]); close(up[1]); close(go[0]); close(go[1]);
    }
    printf("a traced %s: told of before its tracer was %d, wrong after %d\n",
           sig == SIGCHLD ? "child" : "clone child", early, wrong);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    alarm(100);   /* a read or a wait that never ends */
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGCHLD);
    sfd = signalfd(-1, &s, SFD_NONBLOCK);
    sigaddset(&s, SIGUSR2);
    sigprocmask(SIG_BLOCK, &s, NULL);
    sfd_all = signalfd(-1, &s, SFD_NONBLOCK);
    sigdelset(&s, SIGCHLD);
    sfd_usr2 = signalfd(-1, &s, SFD_NONBLOCK);
    pid_t stay = kid(SIGUSR2, -1);   /* a clone child about throughout */

    at_once();
    unblocked();
    asleep();
    events("level", EPOLLIN);
    events("edge", EPOLLIN | EPOLLET);
    events("one-shot", EPOLLIN | EPOLLONESHOT);
    same_data();
    blocking();
    traced(SIGCHLD);
    traced(SIGUSR2);
    kill(stay, SIGKILL);
    reap(stay);
    puts("done");
    return 0;
}
