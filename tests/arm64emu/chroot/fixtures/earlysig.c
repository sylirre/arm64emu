/* A signal sent to a process that is still being made, or is in the middle of
 * an execve, is that process's all the same: the child is killable from the
 * moment fork returns its pid, and the pending set survives an execve. The
 * emulator empties a fork child's queue of what it copied from its parent
 * (signal.c, sig_fork_child), and dropped the child's own with it; an execve
 * emptied the queue as well (sigq_exec). A kill right after the fork was lost
 * every time, and one into a run of execs nine times in ten.
 *
 * Each row kills a child that otherwise sleeps for good, and counts those that
 * did not die of it within two seconds. "handled" is a handler's count rather
 * than a death: the signal is queued before the child's first instruction, and
 * runs the handler the parent installed. "kept" is the other half of the rule:
 * what was pending for the parent is not the child's.
 *
 * Self-checking: the lines are a kernel's, and depend on no timing there. */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define N 40

static void nap(long us) {
    struct timespec t = {us / 1000000, us % 1000000 * 1000};
    while (nanosleep(&t, &t) && errno == EINTR) ;
}

static int died_of(pid_t k, int sig) {
    int st = 0;
    for (int i = 0; i < 1000; i++) {
        pid_t r = waitpid(k, &st, WNOHANG);
        if (r == k) return WIFSIGNALED(st) && WTERMSIG(st) == sig;
        nap(2000);
    }
    kill(k, SIGKILL);
    waitpid(k, &st, 0);
    return 0;
}

static volatile sig_atomic_t got;
static void on_usr1(int s) { (void)s; got++; }

int main(int argc, char **argv) {
    if (argc > 2 && !strcmp(argv[1], "chain")) {   /* exec ourselves n times */
        int n = atoi(argv[2]);
        char b[16];
        if (n <= 0) for (;;) pause();
        snprintf(b, sizeof b, "%d", n - 1);
        execl("/proc/self/exe", argv[0], "chain", b, (char *)0);
        _exit(9);
    }
    setvbuf(stdout, NULL, _IONBF, 0);

    int lost = 0;
    for (int i = 0; i < N; i++) {
        pid_t k = fork();
        if (k == 0) for (;;) pause();
        nap(i % 4 * 300);              /* at once, and a little into it */
        kill(k, SIGTERM);
        lost += !died_of(k, SIGTERM);
    }
    printf("forked: %d of %d lost\n", lost, N);

    lost = 0;
    for (int i = 0; i < N; i++) {
        pid_t k = fork();
        if (k == 0) {
            execl("/proc/self/exe", argv[0], "chain", "5", (char *)0);
            _exit(9);
        }
        nap(1000 + i % 8 * 700);
        kill(k, SIGTERM);
        lost += !died_of(k, SIGTERM);
    }
    printf("in an execve: %d of %d lost\n", lost, N);

    signal(SIGUSR1, on_usr1);
    lost = 0;
    for (int i = 0; i < N; i++) {
        pid_t k = fork();
        if (k == 0) {
            for (int j = 0; j < 1000 && !got; j++) nap(2000);
            _exit(got == 1 ? 0 : 1);
        }
        kill(k, SIGUSR1);
        int st;
        waitpid(k, &st, 0);
        lost += st != 0;
    }
    printf("handled: %d of %d lost\n", lost, N);

    sigset_t s, o;
    sigemptyset(&s);
    sigaddset(&s, SIGUSR1);
    sigprocmask(SIG_BLOCK, &s, &o);
    raise(SIGUSR1);
    pid_t k = fork();
    sigprocmask(SIG_SETMASK, &o, NULL);
    if (k == 0) _exit(got);
    int st;
    waitpid(k, &st, 0);
    printf("kept from the child: %d, the parent's own: %d\n", WEXITSTATUS(st) == 0, got == 1);
    return 0;
}
