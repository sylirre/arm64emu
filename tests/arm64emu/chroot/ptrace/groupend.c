/* Self-checking ptrace(2) regression test (emulator-only: qemu-user's ptrace
 * emulation is too incomplete to serve as the differential oracle).
 *
 * The end of a thread group -- an exit_group, a fatal signal -- is the end of
 * every thread of it, with the group's status (do_group_exit), and is told to
 * the tracer once for each: whatever the thread was at, going into a syscall
 * stop, coming out of one, or being made. After its end nothing more is heard
 * of a thread, and with the last of them the tracer has no child left.
 *
 * In the emulator the thread that ends the group publishes the end for the
 * others, which run on until the process is gone. One that came to a stop, or
 * was resumed from one, in between wrote its own state over that end, and the
 * tracer, finding a dead thread that had published none, took it for killed by
 * SIGKILL: about one exit_group in eight with a single thread in its calls. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define ROUNDS 8
#define SPIN   3        /* threads in their calls as the group ends */
#define MAXT   4096     /* threads one round may have (the third leg's) */

static int ready[2];

static void *spin(void *a) {
    (void)a;
    if (write(ready[1], "r", 1) != 1) return NULL;
    for (;;) syscall(SYS_getppid);
}

static void *brief(void *a) { return a; }

/* Makes threads for as long as it lives, each gone at once. */
static void *maker(void *a) {
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&at, 1 << 16);
    if (write(ready[1], "r", 1) != 1) return NULL;
    for (;;) {
        pthread_t t;
        pthread_create(&t, &at, brief, a);
    }
}

/* The tracee: its threads, and once they run, the end of them all. */
static void tracee(int go, int sig, int make, int delay) {
    char c;
    pthread_t t;
    if (read(go, &c, 1) != 1) _exit(3);
    int n = make ? 1 : SPIN;
    for (int i = 0; i < n; i++)
        if (pthread_create(&t, NULL, make ? maker : spin, NULL)) _exit(4);
    for (int i = 0; i < n; i++)
        if (read(ready[0], &c, 1) != 1) _exit(5);
    usleep(1000 + 300 * delay);         /* not at the same point every round */
    if (sig) raise(sig);
    _exit(7);
}

static pid_t dead[MAXT];
static int ndead;

static int was_dead(pid_t t) {
    for (int i = 0; i < ndead; i++)
        if (dead[i] == t) return 1;
    return 0;
}

static const char *say(int st) {
    static char b[64];
    if (WIFEXITED(st)) snprintf(b, sizeof b, "exited %d", WEXITSTATUS(st));
    else if (WIFSIGNALED(st)) snprintf(b, sizeof b, "killed by %d", WTERMSIG(st));
    else snprintf(b, sizeof b, "status %#x", (unsigned)st);
    return b;
}

static int round_(const char *leg, int sig, int make, int k) {
    int go[2], st, bad = 0;
    if (pipe(go) || pipe(ready)) { printf("FAIL: pipe\n"); return 1; }
    pid_t p = fork();
    if (p == 0) { close(go[1]); tracee(go[0], sig, make, k); }
    ndead = 0;
    if (ptrace(PTRACE_SEIZE, p, 0,
               (void *)(long)(PTRACE_O_TRACECLONE | PTRACE_O_TRACESYSGOOD))) {
        printf("FAIL: %s: seize: %s\n", leg, strerror(errno));
        kill(p, SIGKILL);
        waitpid(p, &st, 0);
        return 1;
    }
    if (write(go[1], "g", 1) != 1) printf("FAIL: go\n");
    /* Everything there is to hear is heard before any thread goes on, as strace
     * does it: resumed one by one, those that are quick to their next stop
     * keep the others from ever being heard, on a kernel as well. */
    static struct { pid_t t; int st; } got[MAXT];
    for (int none = 0; !none;) {
        int n = 0;
        pid_t t;
        while (n < MAXT && (t = waitpid(-1, &st, __WALL | (n ? WNOHANG : 0))) != 0) {
            if (t < 0) {
                if (errno == EINTR) continue;
                if (errno != ECHILD) { printf("FAIL: wait: %s\n", strerror(errno)); bad++; }
                none = 1;
                break;
            }
            got[n].t = t;
            got[n++].st = st;
        }
        for (int i = 0; i < n; i++) {
            t = got[i].t;
            st = got[i].st;
            if (was_dead(t)) {
                printf("FAIL: %s: a thread heard of after its end: %s\n", leg, say(st));
                bad++;
            }
            if (WIFSTOPPED(st)) {
                int s = WSTOPSIG(st);
                /* The fatal signal is delivered; a trap is only resumed. */
                ptrace(PTRACE_SYSCALL, t, 0, (void *)(long)(sig && s == sig ? s : 0));
                continue;
            }
            if (ndead < MAXT) dead[ndead++] = t;
            int own = make && t != p && WIFEXITED(st) && WEXITSTATUS(st) == 0;
            int grp = sig ? WIFSIGNALED(st) && WTERMSIG(st) == sig
                          : WIFEXITED(st) && WEXITSTATUS(st) == 7;
            if (!grp && !own) {
                printf("FAIL: %s: %s %s\n", leg, t == p ? "the process" : "a thread", say(st));
                bad++;
            }
        }
    }
    if (!make && ndead != SPIN + 1) {
        printf("FAIL: %s: %d ends of %d\n", leg, ndead, SPIN + 1);
        bad++;
    }
    close(go[0]); close(go[1]); close(ready[0]); close(ready[1]);
    return bad;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int bad = 0;
    for (int k = 0; k < ROUNDS; k++) {
        bad += round_("exit_group", 0, 0, k);
        bad += round_("SIGTERM", SIGTERM, 0, k);
        bad += round_("exit_group, a thread being made", 0, 1, k);
    }
    if (bad) return 1;
    printf("OK\n");
    return 0;
}
