/* A wait and a child's SIGCHLD that is not to end it, a clone child about.
 *
 *   - The kernel discards a SIGCHLD at its default as it is sent, where the
 *     process has it unblocked: no wait ends for it. And where a handler is to
 *     have it, the handler has run by the time the wait answers EINTR.
 *   - Under the mask ppoll, pselect and epoll_pwait take for the wait alone,
 *     too: one that mask lets through goes nowhere at its default, and is not
 *     found pending after.
 *
 * With a clone child about the emulator has a thread that takes the host's
 * SIGCHLDs. The host wakes the guest's thread for one, and that thread of ours
 * could still be the first to ask: an epoll_wait, which no kernel restarts by
 * itself, then came back EINTR with nothing to say for it. The rounds have a
 * child die as its parent forks another, which is when the thread goes back to
 * its wait. And a SIGCHLD let through by the wait's own mask was looked at
 * after the caller's was back: blocked, so it stayed, and the wait was EINTR.
 *
 * (A SIGCHLD pending already as an epoll_pwait begins does end it, on a
 * kernel, though it is then dropped; that one is not asked about here.)
 * Self-checking: qemu-user forks for a clone child, and so gives it SIGCHLD.
 * The expected block is the kernel's. */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef __WALL
#define __WALL 0x40000000
#endif
#define ROUNDS 250

static volatile int nchld;
static void on_chld(int s) { (void)s; nchld++; }
static void nap(int ms) {
    struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };
    while (nanosleep(&t, &t) && errno == EINTR) ;
}
static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6;
}
static void reap(pid_t p) {
    while (waitpid(p, NULL, __WALL) < 0 && errno == EINTR) ;
}

static int ep;
static sigset_t none, chld;

/* One child dies as another is made, and an epoll wait begins. `own`: the
 * wait has the mask that lets SIGCHLD through, not the caller. */
static void rounds(const char *what, void (*h)(int), int own) {
    int bad = 0;
    struct epoll_event ev;
    signal(SIGCHLD, h);
    sigprocmask(SIG_SETMASK, own ? &chld : &none, NULL);
    for (int i = 0; i < ROUNDS; i++) {
        int p[2];
        char b;
        if (pipe(p)) return;
        pid_t w = fork();
        if (w == 0) { nap(1); (void)!write(p[1], "x", 1); _exit(0); }
        while (read(p[0], &b, 1) < 0 && errno == EINTR) ;
        nchld = 0;
        pid_t k = fork();
        if (k == 0) { for (;;) pause(); }
        int r = own ? epoll_pwait(ep, &ev, 1, 4, &none) : epoll_wait(ep, &ev, 1, 4);
        /* Nothing is ready, ever: EINTR it is, or the whole time. A handler
         * that ran before the wait began leaves it to end in either. */
        if (r < 0 && nchld == 0) bad++;
        close(p[0]);
        close(p[1]);
        reap(w);
        kill(k, SIGKILL);
        reap(k);
    }
    printf("%s: EINTR for nothing %d\n", what, bad);
}

static void masked(const char *what, int call, int early) {
    struct timespec z = { 0, 0 }, t = { 0, 150000000 };
    struct epoll_event ev;
    sigset_t p;
    while (sigtimedwait(&chld, NULL, &z) > 0) ;
    pid_t k = fork();
    if (k == 0) { nap(early ? 1 : 60); _exit(0); }
    if (early) nap(60);
    double t0 = now();
    int r = call == 0 ? ppoll(NULL, 0, &t, &none)
          : call == 1 ? pselect(0, NULL, NULL, NULL, &t, &none)
                      : epoll_pwait(ep, &ev, 1, 150, &none);
    int e = errno, soon = now() - t0 < 145;
    sigpending(&p);
    printf("%s, child dead %s: %s%s, SIGCHLD pending %d\n", what,
           early ? "before" : "meanwhile",
           r == 0 ? "timeout" : e == EINTR ? "EINTR" : "?",
           r == 0 && soon ? " too soon" : "", sigismember(&p, SIGCHLD));
    reap(k);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    signal(SIGUSR1, SIG_IGN);
    sigemptyset(&none);
    sigemptyset(&chld);
    sigaddset(&chld, SIGCHLD);
    ep = epoll_create1(0);
    pid_t stay = (pid_t)syscall(SYS_clone, (long)SIGUSR1, 0L, 0L, 0L, 0L);
    if (stay == 0) { for (;;) pause(); }

    rounds("default", SIG_DFL, 0);
    rounds("ignored", SIG_IGN, 0);
    rounds("handled", on_chld, 0);
    rounds("handled, by the wait's mask", on_chld, 1);

    signal(SIGCHLD, SIG_DFL);
    sigprocmask(SIG_SETMASK, &chld, NULL);
    masked("ppoll", 0, 0);
    masked("pselect", 1, 0);
    masked("epoll_pwait", 2, 0);
    masked("ppoll", 0, 1);
    masked("pselect", 1, 1);

    kill(stay, SIGKILL);
    reap(stay);
    printf("done\n");
    return 0;
}
