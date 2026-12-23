/* What is pending stays pending until it is taken or unblocked, or the process
 * itself asks for the signal to be ignored.
 *
 * A kernel discards a pending signal where rt_sigaction has it ignored
 * (do_sigaction) -- SIG_IGN, or the default of SIGCHLD, SIGCONT, SIGURG and
 * SIGWINCH -- and nowhere else: not as an execve drops a handler, nor as a
 * tracer lets go of the process, nor for any child of its being reaped. The
 * emulator keeps the host's dispositions in step with the guest's, and more
 * signals caught while a clone child or a tracer is about; setting the host's
 * back to the default then discarded what the guest had blocked and pending.
 * And while they were caught, the guest's own rt_sigaction discarded nothing.
 *
 * Self-checking: qemu-user forks for a clone child, and so gives it SIGCHLD.
 * The expected block is the kernel's. */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef __WALL
#define __WALL 0x40000000
#endif
#define N 5
static const int S[N] = { SIGCHLD, SIGURG, SIGWINCH, SIGCONT, SIGUSR2 };
static const char *const NAME[N] = { "CHLD", "URG", "WINCH", "CONT", "USR2" };
static sigset_t all, chld;

static void nap(int ms) {
    struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };
    while (nanosleep(&t, &t) && errno == EINTR) ;
}
static int pending(int s) {
    sigset_t p;
    sigpending(&p);
    return sigismember(&p, s);
}
static void on(int s) { (void)s; }
static void drain(void) {
    struct timespec z = { 0, 0 };
    while (sigtimedwait(&all, NULL, &z) > 0) ;
}
static void set(int s, void (*h)(int), int flags) {
    struct sigaction a;
    memset(&a, 0, sizeof a);
    a.sa_handler = h;
    a.sa_flags = flags;
    sigaction(s, &a, NULL);
}
static pid_t clone_child(void) {   /* its death signal is SIGUSR1; it stays */
    pid_t p = (pid_t)syscall(SYS_clone, (long)SIGUSR1, 0L, 0L, 0L, 0L);
    if (p == 0) for (;;) pause();
    return p;
}
static void end(pid_t p) {
    kill(p, SIGKILL);
    while (waitpid(p, NULL, __WALL) < 0 && errno == EINTR) ;
}
static pid_t dead_child(void) {
    siginfo_t si;
    pid_t p = fork();
    if (p == 0) _exit(0);
    while (waitid(P_PID, (id_t)p, &si, WEXITED | WNOWAIT) < 0 && errno == EINTR) ;
    return p;
}

/* An ordinary child's SIGCHLD as the parent's last clone child goes. */
static void clone_child_gone(void) {
    static const char *const when[] = { "a moment", "20 ms" };
    for (int m = 0; m < 2; m++) {
        int lost = 0, taken = 0;
        for (int i = 0; i < 10; i++) {
            siginfo_t si;
            struct timespec t = { 0, 200000000 };
            pid_t c = clone_child(), o = dead_child();
            nap(m ? 20 : 0);
            end(c);
            nap(4);
            lost += !pending(SIGCHLD);
            taken += sigtimedwait(&chld, &si, &t) == SIGCHLD && si.si_pid == o;
            end(o);
            drain();
        }
        printf("dead %s before the last clone child goes: lost %d, taken %d of 10\n",
               when[m], lost, taken);
    }
    /* Ignored, there is none for a child's death, only one somebody sent. */
    int lost = 0, again = 0;
    set(SIGCHLD, SIG_IGN, 0);
    for (int i = 0; i < 40; i++) {
        pid_t c = clone_child();
        kill(getpid(), SIGCHLD);
        end(c);
        nap(i % 3);
        lost += !pending(SIGCHLD);
        drain();
        c = fork();
        if (c == 0) _exit(0);
        while (waitpid(c, NULL, 0) >= 0 || errno == EINTR) ;
        nap(3);
        again += pending(SIGCHLD);
        drain();
    }
    printf("ignored: one sent lost %d, one pending past it %d of 40\n", lost, again);
    set(SIGCHLD, SIG_DFL, 0);
}

/* The process's own change discards it, a clone child about or not, and it
 * does not come back. */
static void own_change(void) {
    for (int stay = 0; stay < 2; stay++) {
        int before = 0, after = 0, later = 0;
        for (int m = 0; m < 4; m++) {
            pid_t c = stay ? clone_child() : 0;
            set(SIGCHLD, m & 1 ? on : SIG_DFL, 0);
            pid_t o = dead_child();
            nap(2);
            before += pending(SIGCHLD);
            set(SIGCHLD, m & 2 ? SIG_IGN : SIG_DFL, 0);
            after += pending(SIGCHLD);
            nap(15);
            later += pending(SIGCHLD);
            end(o);
            if (c) end(c);
            drain();
        }
        printf("set to be ignored, %s: pending before %d, after %d, later %d\n",
               stay ? "a clone child about" : "no clone child", before, after, later);
    }
    set(SIGCHLD, SIG_DFL, 0);
}

static void show(const char *what) {
    char b[160];
    int n = snprintf(b, sizeof b, "%s:", what);
    for (int i = 0; i < N; i++) n += snprintf(b + n, sizeof b - (size_t)n, " %s %d", NAME[i], pending(S[i]));
    puts(b);
}
static void send_all(void) {
    for (int i = 0; i < N; i++) kill(getpid(), S[i]);
}

static void execs(const char *self) {
    static const char *const how[] = { "at their default", "with flags", "handled", "ignored" };
    for (int m = 0; m < 4; m++) {
        pid_t p = fork();
        if (p == 0) {
            for (int i = 0; i < N; i++)
                set(S[i], m == 2 ? on : m == 3 ? SIG_IGN : SIG_DFL, m == 1 ? SA_NOCLDSTOP | SA_RESTART : 0);
            send_all();
            execl("/proc/self/exe", self, how[m], (char *)0);
            _exit(1);
        }
        while (waitpid(p, NULL, 0) != p) ;
    }
}

/* Under a tracer, and once it has let go. (Not SIGCONT again: a seized process
 * stops for one.) */
static void traced(void) {
    int up[2], down[2], st;
    char ch;
    if (pipe(up) || pipe(down)) return;
    pid_t p = fork();
    if (p == 0) {
        alarm(30);
        send_all();
        write(up[1], "x", 1);
        read(down[0], &ch, 1);
        show("traced");
        for (int i = 1; i < N; i += 2) set(S[i], SIG_IGN, 0);
        show("...and URG and CONT ignored");
        kill(getpid(), SIGURG);
        write(up[1], "x", 1);
        read(down[0], &ch, 1);
        show("URG sent again, and the tracer gone");
        _exit(0);
    }
    read(up[0], &ch, 1);
    int bad = ptrace(PTRACE_SEIZE, p, 0L, 0L) != 0;
    write(down[1], "x", 1);
    read(up[0], &ch, 1);
    bad |= ptrace(PTRACE_INTERRUPT, p, 0L, 0L) != 0;
    while (waitpid(p, &st, __WALL) < 0 && errno == EINTR) ;
    bad |= !WIFSTOPPED(st) || ptrace(PTRACE_DETACH, p, 0L, 0L) != 0;
    nap(10);
    write(down[1], "x", 1);
    while (waitpid(p, NULL, 0) != p) ;
    if (bad) puts("a ptrace request failed");
}

/* Nor does a wait end for a SIGCHLD at its default, discarded as it is sent,
 * once the clone child is gone: one that went while SIGCHLD was blocked. */
static void waits(void) {
    int bad = 0, naps = 0, ep = epoll_create1(0);
    struct epoll_event ev;
    end(clone_child());
    nap(4);
    drain();
    sigprocmask(SIG_UNBLOCK, &chld, NULL);
    for (int i = 0; i < 30; i++) {
        struct timespec t = { 0, 8000000 };
        pid_t p = fork();
        if (p == 0) {
            nap(2);
            _exit(0);
        }
        if (i & 1) naps += nanosleep(&t, NULL) != 0;
        else bad += epoll_wait(ep, &ev, 1, 8) < 0;
        end(p);
    }
    sigprocmask(SIG_BLOCK, &chld, NULL);
    printf("a wait ended for nothing: epoll_wait %d, nanosleep %d; pending %d\n", bad, naps,
           pending(SIGCHLD));
    close(ep);
}

int main(int ac, char **av) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (ac > 1) {
        char b[80];
        snprintf(b, sizeof b, "after an execve, %s", av[1]);
        show(b);
        return 0;
    }
    alarm(50);
    sigemptyset(&all);
    for (int i = 0; i < N; i++) sigaddset(&all, S[i]);
    sigaddset(&all, SIGUSR1);
    sigemptyset(&chld);
    sigaddset(&chld, SIGCHLD);
    sigprocmask(SIG_BLOCK, &all, NULL);
    clone_child_gone();
    own_change();
    execs(av[0]);
    traced();
    waits();
    puts("done");
    return 0;
}
