/* How the native tier's startup probe ends (M29). The preflight forks a child
 * that a seccomp filter's trap is to kill, and a death by SIGSYS dumps core:
 * to a file, or, where /proc/sys/kernel/core_pattern is a pipe, to the host's
 * crash handler, whatever RLIMIT_CORE says -- and the parent's wait lasts as
 * long as the handler does.
 *
 *   probecore PROG ARGS...
 *
 * Runs PROG traced, with the processes it forks, up to the first one's death
 * by SIGSYS, says whether the kernel dumped its core, and ends them all. Run
 * outside arm64emu, as denyfilter.c is. SKIP where nothing can be traced. */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 2)
        return 2;
    pid_t c = fork();
    if (c < 0)
        return 2;
    if (c == 0) {
        if (ptrace(PTRACE_TRACEME, 0, 0, 0) != 0)
            _exit(126);
        raise(SIGSTOP);
        execv(argv[1], argv + 1);
        _exit(127);
    }
    int st;
    if (waitpid(c, &st, 0) != c || !WIFSTOPPED(st)) {
        puts("SKIP: no ptrace here");
        return 0;
    }
    long opt = PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE |
               PTRACE_O_EXITKILL;
    if (ptrace(PTRACE_SETOPTIONS, c, 0, opt) != 0) {
        printf("SKIP: PTRACE_SETOPTIONS: %s\n", strerror(errno));
        kill(c, SIGKILL);
        return 0;
    }
    ptrace(PTRACE_CONT, c, 0, 0);
    for (;;) {
        pid_t p = waitpid(-1, &st, __WALL);
        if (p < 0) {
            puts("no process died of SIGSYS");
            return 1;
        }
        if (WIFSIGNALED(st) && WTERMSIG(st) == SIGSYS) {
            printf("the probe's child: %s\n",
                   WCOREDUMP(st) ? "core dumped" : "no core");
            return 0; /* PTRACE_O_EXITKILL ends the rest */
        }
        if (!WIFSTOPPED(st))
            continue;
        /* A new process's first stop and the events are the tracer's own. */
        int sig = WSTOPSIG(st);
        if (sig == SIGSTOP || sig == SIGTRAP)
            sig = 0;
        ptrace(PTRACE_CONT, p, 0, sig);
    }
}
