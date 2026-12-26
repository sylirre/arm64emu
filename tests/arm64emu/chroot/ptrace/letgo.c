/* Self-checking: what a tracing thread leaves its tracees when it ends, in a
 * process that lives on, and an execve those of its process.
 *
 * A tracee is a thread's: no other thread's request is taken for it (ESRCH),
 * and as that thread ends it is let go (exit_ptrace): it runs on from whatever
 * stop it was in, killed first under PTRACE_O_EXITKILL, and is anybody's to
 * trace again. A signal whose stop no wait had collected is still its own, and
 * its handler runs; one whose stop was collected is gone with it. An execve
 * ends every thread but its caller, which goes on as the process's first: the
 * caller's tracees and children stay its own, the others' tracees are let go,
 * the others' children handed on to it, behind its own.
 *
 * The native tier kept a tracee by the process: any thread's requests worked,
 * and a thread's end or an execve left its tracees parked, or traced by nobody,
 * until the process itself was gone.
 *
 * The answers are those the host's own kernel gives this program built for it.
 * Nothing here is timed but what is to be seen not to happen; a wait for what
 * is to happen is bounded. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef PTRACE_SEIZE
#define PTRACE_SEIZE 0x4206
#endif
#ifndef PTRACE_INTERRUPT
#define PTRACE_INTERRUPT 0x4207
#endif
#ifndef __WNOTHREAD
#define __WNOTHREAD 0x20000000
#endif
#ifndef __WALL
#define __WALL 0x40000000
#endif
#define O_EXITKILL 0x100000L   /* 1 << 20 */
#define PATIENCE 20000         /* ms */

static int bad;
static const char *leg;
static void check(int ok, const char *what, long is) {
    if (ok) return;
    printf("FAIL: %s: %s (%ld, errno %d)\n", leg, what, is, errno);
    bad = 1;
}
static void nap(void) { usleep(1000); }

/* The tracee counts as it runs, and the signals it takes. Its count is shared
 * with whoever made it, and it is gone with that. */
struct shared { volatile int beats, signals; };
static struct shared *sh;
static void on_usr1(int s) { (void)s; sh->signals++; }
static pid_t beater(struct shared *with) {
    pid_t p = fork();
    if (p) {
        while (!with->beats) nap();
        return p;
    }
    sh = with;
    signal(SIGUSR1, on_usr1);
    for (pid_t up = getppid(); getppid() == up; nap()) sh->beats++;
    _exit(4);
}
static int runs(void) {
    int was = sh->beats;
    for (int i = 0; i < PATIENCE; i++, nap())
        if (sh->beats > was + 1) return 1;
    return 0;
}
static int still(void) {
    int was = sh->beats;
    usleep(50000);
    return sh->beats == was;
}
static int is_trap(int st) { return WIFSTOPPED(st) && st >> 16; }

enum { STOPPED, RUNNING, EXITKILL, UNSEEN, SEEN };
static pid_t kid;
static int how;
static volatile int step;
static void await(int s) { while (step < s) nap(); }
static void *tracer(void *a) {
    int st = 0;
    (void)a;
    long r = ptrace(PTRACE_SEIZE, kid, 0, how == EXITKILL ? O_EXITKILL : 0);
    check(r == 0, "a thread's seize", r);
    if (how == STOPPED) {
        r = ptrace(PTRACE_INTERRUPT, kid, 0, 0);
        check(r == 0, "its interrupt", r);
        check(waitpid(kid, &st, __WALL) == kid && is_trap(st), "its tracee's stop", st);
    }
    if (how == UNSEEN || how == SEEN) {
        kill(kid, SIGUSR1);
        siginfo_t si;
        si.si_pid = 0;
        for (int i = 0; i < PATIENCE && si.si_pid != kid; i++, nap())
            if (waitid(P_PID, (id_t)kid, &si, WSTOPPED | WNOHANG | WNOWAIT | __WALL)) si.si_pid = 0;
        check(si.si_pid == kid && si.si_status == SIGUSR1, "the signal's stop", si.si_status);
    }
    if (how == SEEN)
        check(waitpid(kid, &st, __WALL) == kid && WIFSTOPPED(st) && WSTOPSIG(st) == SIGUSR1,
              "...collected", st);
    step = 1;
    await(2);
    return NULL;
}
static void ends(int as, const char *name) {
    pthread_t t;
    int st = 0;
    leg = name; how = as; step = 0;
    sh->beats = sh->signals = 0;
    kid = beater(sh);
    if (pthread_create(&t, NULL, tracer, NULL)) exit(2);
    await(1);
    errno = 0;
    long r = ptrace(PTRACE_INTERRUPT, kid, 0, 0);
    check(r == -1 && errno == ESRCH, "another thread's request", r);
    if (as == RUNNING || as == EXITKILL) check(runs(), "its tracee runs meanwhile", 0);
    else check(still(), "its tracee stands meanwhile", 0);
    step = 2;
    pthread_join(t, NULL);
    if (as == EXITKILL) {
        pid_t w = waitpid(kid, &st, 0);
        check(w == kid && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL, "killed", st);
        return;
    }
    /* It may be joined some way before it is gone: when its tracee runs, it is. */
    check(runs(), "its tracee runs on", 0);
    if (as == UNSEEN)
        for (int i = 0; i < PATIENCE && !sh->signals; i++) nap();
    check(sh->signals == (as == UNSEEN), "the handler's runs", sh->signals);
    pid_t w = waitpid(kid, &st, WNOHANG | WUNTRACED | WCONTINUED);
    check(w == 0, "nothing to wait for", w);
    r = -1;
    for (int i = 0; i < PATIENCE && (r = ptrace(PTRACE_SEIZE, kid, 0, 0)) && errno == EPERM; i++)
        nap();   /* RUNNING: let go when the thread is gone, and not a moment before */
    check(r == 0, "seized anew", r);
    r = ptrace(PTRACE_INTERRUPT, kid, 0, 0);
    check(r == 0 && waitpid(kid, &st, __WALL) == kid && is_trap(st), "...and stopped", st);
    check(still(), "...it stands", 0);
    kill(kid, SIGKILL);
    check(waitpid(kid, &st, 0) == kid && WIFSIGNALED(st), "...and killed", st);
}

/* k1 is traced by a second thread, which execs; k2 by the first, which that
 * ends. Both are the first one's children. */
static pid_t k1, k2;
static const char *self;
static void *execs(void *a) {
    char b1[16], b2[16];
    (void)a;
    long r = ptrace(PTRACE_SEIZE, k1, 0, 0);
    check(r == 0, "a thread's seize", r);
    snprintf(b1, sizeof b1, "%d", (int)k1);
    snprintf(b2, sizeof b2, "%d", (int)k2);
    execl(self, self, bad ? "failed" : "after", b1, b2, (char *)NULL);
    printf("FAIL: exec: %s\n", strerror(errno));
    exit(1);
}
static void after(char **v) {
    int st = 0;
    leg = "an exec by another thread";
    bad = !strcmp(v[1], "failed");
    k1 = atoi(v[2]); k2 = atoi(v[3]);
    long r = ptrace(PTRACE_INTERRUPT, k1, 0, 0);
    check(r == 0, "its own tracee is its own", r);
    pid_t w = r ? -1 : waitpid(-1, &st, __WALL | __WNOTHREAD);
    check(w == k1 && is_trap(st), "...and stops", st);
    errno = 0;
    r = ptrace(PTRACE_INTERRUPT, k2, 0, 0);
    check(r == -1 && errno == ESRCH, "the first's is nobody's", r);
    r = ptrace(PTRACE_SEIZE, k2, 0, 0);
    check(r == 0, "...and seized anew", r);
    kill(k1, SIGKILL); kill(k2, SIGKILL);
    for (int i = 0; i < 2; i++) {
        w = waitpid(-1, &st, __WNOTHREAD);
        check((w == k1 || w == k2) && WIFSIGNALED(st), "both are its children", w);
    }
    errno = 0;
    w = waitpid(-1, &st, 0);
    check(w == -1 && errno == ECHILD, "and all it has", w);
}

static void stuck(int s) {
    (void)s;
    printf("FAIL: %s: a wait that never ends\n", leg);
    _exit(1);
}
int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    signal(SIGALRM, stuck);
    alarm(27);
    if (argc == 4) {
        after(argv);
        if (!bad) printf("OK\n");
        return bad;
    }
    self = argv[0];
    struct shared *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) return 2;
    sh = page;
    ends(STOPPED, "in a stop");
    ends(RUNNING, "running");
    ends(EXITKILL, "PTRACE_O_EXITKILL");
    ends(UNSEEN, "a signal's stop nobody has had");
    ends(SEEN, "a signal's stop collected");
    leg = "an exec by another thread";
    k1 = beater(page + 1); k2 = beater(page + 2);
    long r = ptrace(PTRACE_SEIZE, k2, 0, 0);
    check(r == 0, "the first thread's seize", r);
    pthread_t t;
    if (pthread_create(&t, NULL, execs, NULL)) return 2;
    for (;;) pause();
}
