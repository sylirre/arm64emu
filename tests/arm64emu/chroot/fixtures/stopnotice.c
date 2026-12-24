/* One SIGCHLD for a stop, however long the tracer takes to collect it. The
 * native tier wakes a tracer again for a stop still uncollected after half a
 * second, in case the first wake came ahead of the wait it was to end, and
 * sent the signal again with it: a tracer busy with something else counted two
 * and more notices of one stop.
 *
 * Self-checking: every row is the kernel's. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile int notices;
static void on_chld(int s) { (void)s; notices++; }

static void nap(int ms) {
    struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };
    while (nanosleep(&t, &t) && errno == EINTR) ;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_chld;
    sa.sa_flags = SA_RESTART;
    sigaction(SIGCHLD, &sa, NULL);
    int go[2], st;
    if (pipe(go)) return 1;
    pid_t t = fork();
    if (t == 0) {
        char c;
        close(go[1]);
        while (read(go[0], &c, 1) == 1) ;
        _exit(0);
    }
    close(go[0]);
    if (ptrace(PTRACE_ATTACH, t, 0, 0)) { printf("attach: %s\n", strerror(errno)); return 1; }
    nap(1300);
    printf("attach stop, collected late: %d\n", notices);
    printf("collected: %d\n", waitpid(t, &st, __WALL) == t && WIFSTOPPED(st));
    notices = 0;
    ptrace(PTRACE_CONT, t, 0, 0);
    kill(t, SIGUSR1);
    nap(1300);
    printf("signal stop, collected late: %d\n", notices);
    printf("collected: %d\n", waitpid(t, &st, __WALL) == t && WIFSTOPPED(st) &&
                              WSTOPSIG(st) == SIGUSR1);
    ptrace(PTRACE_DETACH, t, 0, 0);
    close(go[1]);
    waitpid(t, &st, 0);
    printf("done\n");
    return 0;
}
