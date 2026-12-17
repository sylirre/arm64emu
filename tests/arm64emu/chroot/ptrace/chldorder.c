/* Self-checking ptrace(2) regression test (emulator-only: qemu-user's ptrace
 * emulation is too incomplete to serve as the differential oracle).
 *
 * A child its parent's tracer also traces dies to the tracer first, and the
 * parent's SIGCHLD goes as the tracer collects the death (wait_task_zombie's
 * do_notify_parent, before the wait returns). A parent the tracer holds in a
 * stop meanwhile has the signal pending when it is resumed, so it stops for
 * it -- ignored by default or not, a tracee stops for every signal -- before
 * it runs on: here, before the execve it makes next. Every round, once.
 *
 * The emulator's notice came after the parent had been resumed, was dropped
 * by the execve it met, and where it came in time went without its stop. */
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <unistd.h>

#define ROUNDS 20

static pid_t wait_st(pid_t pid, int *st) {
    *st = 0;
    return waitpid(pid, st, __WALL);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && !strcmp(argv[1], "image")) _exit(7);
    int before = 0, after = 0, bad = 0;
    for (int k = 0; k < ROUNDS; k++) {
        pid_t p = fork();
        if (p == 0) {
            ptrace(PTRACE_TRACEME, 0, 0, 0);
            raise(SIGSTOP);
            if (fork() == 0) _exit(0);
            execl(argv[0], argv[0], "image", (char *)0);
            _exit(2);
        }
        int st, execd = 0;
        unsigned long g = 0;
        wait_st(p, &st);
        ptrace(PTRACE_SETOPTIONS, p, 0, (void *)(long)(PTRACE_O_TRACEFORK | PTRACE_O_TRACEEXEC));
        ptrace(PTRACE_CONT, p, 0, 0);
        wait_st(p, &st);
        if (st >> 8 != (SIGTRAP | PTRACE_EVENT_FORK << 8)) bad++;
        ptrace(PTRACE_GETEVENTMSG, p, 0, &g);
        wait_st((pid_t)g, &st);                    /* its first stop */
        ptrace(PTRACE_CONT, (pid_t)g, 0, 0);
        if (wait_st((pid_t)g, &st) != (pid_t)g || !WIFEXITED(st)) bad++;
        ptrace(PTRACE_CONT, p, 0, 0);
        while (wait_st(p, &st) == p && WIFSTOPPED(st)) {
            if (st >> 8 == (SIGTRAP | PTRACE_EVENT_EXEC << 8)) execd = 1;
            else if (WSTOPSIG(st) != SIGCHLD) bad++;
            else if (execd) after++;
            else before++;
            ptrace(PTRACE_CONT, p, 0, 0);
        }
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 7) bad++;
    }
    if (before != ROUNDS || after || bad) {
        printf("FAIL: of %d SIGCHLDs %d came before the execve, %d after it; %d other\n",
               ROUNDS, before, after, bad);
        return 1;
    }
    printf("OK\n");
    return 0;
}
