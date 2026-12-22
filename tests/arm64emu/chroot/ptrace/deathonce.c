/* Self-checking ptrace(2) regression test (emulator-only: qemu-user's ptrace
 * emulation is too incomplete to serve as the differential oracle).
 *
 * Two threads of a tracer wait for the same tracee, a child of a process the
 * tracer traces: its death is one wait's to report, and the other's goes on to
 * ECHILD (wait_task_zombie takes the zombie out of EXIT_ZOMBIE by a cmpxchg,
 * whose loser looks elsewhere). By an exit, and by a SIGKILL, which no code of
 * the tracee's reports.
 *
 * The emulator's collection keeps the death on its books while the real parent
 * is told of it, and the second thread, which looked meanwhile, was given the
 * same death again -- nearly every time. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define ROUNDS 10

static pid_t kid;
static pthread_barrier_t bar;

static void *waiter(void *arg) {
    int *got = arg, st;
    pthread_barrier_wait(&bar);
    for (;;) {
        pid_t r = waitpid(kid, &st, __WALL);
        if (r == kid && (WIFEXITED(st) || WIFSIGNALED(st))) ++*got;
        else if (r < 0 && errno != EINTR) break;
    }
    if (errno != ECHILD) *got += 100;
    return NULL;
}

static int rounds(int killed) {
    int bad = 0;
    for (int k = 0; k < ROUNDS; k++) {
        pid_t p = fork();
        if (p == 0) {
            ptrace(PTRACE_TRACEME, 0, 0, 0);
            raise(SIGSTOP);
            if (syscall(SYS_clone, (long)SIGCHLD, 0L, 0L, 0L, 0L) == 0) {
                usleep(3000);
                _exit(0);
            }
            for (;;) pause();
        }
        int st, got[2] = { 0, 0 };
        unsigned long g = 0;
        waitpid(p, &st, __WALL);
        ptrace(PTRACE_SETOPTIONS, p, 0, (void *)(long)PTRACE_O_TRACEFORK);
        ptrace(PTRACE_CONT, p, 0, 0);
        waitpid(p, &st, __WALL);
        ptrace(PTRACE_GETEVENTMSG, p, 0, &g);
        kid = (pid_t)g;
        waitpid(kid, &st, __WALL);                 /* its first stop */
        pthread_t t[2];
        pthread_barrier_init(&bar, NULL, 3);
        for (int i = 0; i < 2; i++) pthread_create(&t[i], NULL, waiter, &got[i]);
        if (!killed) ptrace(PTRACE_CONT, kid, 0, 0);
        pthread_barrier_wait(&bar);
        if (killed) kill(kid, SIGKILL);
        for (int i = 0; i < 2; i++) pthread_join(t[i], NULL);
        pthread_barrier_destroy(&bar);
        if (got[0] + got[1] != 1) bad++;
        kill(p, SIGKILL);
        while (waitpid(p, &st, __WALL) == p && WIFSTOPPED(st)) ;
    }
    if (bad)
        printf("FAIL: %s: the death was not one wait's in %d of %d rounds\n",
               killed ? "a SIGKILL" : "an exit", bad, ROUNDS);
    return bad;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int bad = rounds(0);
    bad += rounds(1);
    if (bad) return 1;
    printf("OK\n");
    return 0;
}
