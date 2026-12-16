/* Self-checking test (emulator-only): the order of the two stops a followed
 * thread creation makes -- the creator's PTRACE_EVENT_CLONE and the new
 * thread's first SIGSTOP.
 *
 * The kernel promises none, but has one: the creator does not sleep in its
 * clone, and goes straight from waking the new thread to its event stop. A
 * wait that finds the new thread's stop first is a creator preempted on that
 * stretch, about one creation in some thousands on a loaded host. It matters
 * because an event stop not yet collected dies with its thread: a tracer that
 * resumes a new thread ahead of the creator's event never hears of the
 * creation if that thread execs at once (mtexec.c, which asks exactly that).
 * The emulator's creator does sleep, until the new thread has told it its tid,
 * and the new thread used to come to its stop first every other time.
 *
 * So the order is counted over many creations, and may be off in a few: one
 * in ten is far above a kernel's and far below a coin's. Every creation must
 * be reported either way. The expectations are a kernel's: built natively for
 * the host, this program passes there too. */
#include <stdio.h>
#include <signal.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/ptrace.h>
#include <sys/wait.h>

#ifndef PTRACE_EVENT_CLONE
#define PTRACE_EVENT_CLONE 3
#endif
#ifndef __WALL
#define __WALL 0x40000000
#endif

#define NTHR 200

static int fail(const char *why) { printf("FAIL: %s\n", why); return 1; }

static void *idle(void *a) { return a; }

int main(void) {
    pid_t a = fork();
    if (a == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        kill(getpid(), SIGSTOP);            /* let the tracer set its options */
        for (int i = 0; i < NTHR; i++) {
            pthread_t t;
            if (pthread_create(&t, NULL, idle, NULL)) _exit(1);
            pthread_join(t, NULL);          /* one creation at a time */
        }
        _exit(7);
    }

    int status;
    if (waitpid(a, &status, 0) != a) return fail("wait A initial");
    if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGSTOP)
        return fail("A initial stop not SIGSTOP");
    ptrace(PTRACE_SETOPTIONS, a, 0, (void *)PTRACE_O_TRACECLONE);
    ptrace(PTRACE_CONT, a, 0, 0);

    int nevents = 0, nstops = 0, early = 0;
    for (;;) {
        pid_t w = waitpid(-1, &status, __WALL);
        if (w < 0) return fail("waitpid: ECHILD before A exited");
        if (WIFSIGNALED(status)) return fail("a task died by signal");
        if (WIFEXITED(status)) {
            if (w != a) continue;
            if (WEXITSTATUS(status) != 7) return fail("wrong exit status from A");
            break;
        }
        if (w == a) {
            if ((status >> 8) == (SIGTRAP | (PTRACE_EVENT_CLONE << 8))) nevents++;
        } else if (WSTOPSIG(status) == SIGSTOP) {
            /* The creations are one after another, so a new thread whose stop
             * makes more stops than events is ahead of its own event. */
            if (++nstops > nevents) early++;
        }
        ptrace(PTRACE_CONT, w, 0, 0);
    }
    if (nevents != NTHR) return fail("not every thread creation was reported");
    if (nstops != NTHR) return fail("not every new thread stopped");
    if (early > NTHR / 10) {
        printf("FAIL: %d of %d new threads stopped ahead of their creator's event\n",
               early, NTHR);
        return 1;
    }

    printf("OK\n");
    return 0;
}
