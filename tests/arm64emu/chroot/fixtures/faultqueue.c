/* A signal that looks like a fault and was queued: a thread may send itself
 * SIGSEGV with a fault's own si_code and address (rt_tgsigqueueinfo lets only
 * the calling thread claim one), and a crash handler does, to end the program
 * by the signal it came for with the siginfo it came with -- Bionic's is one.
 * The emulator tells a sent SIGSEGV from a fault of its own by the code, took
 * this one for the latter and dropped it: the program lived on, and died of
 * the next fault number it was sent, whatever it had set up for it.
 *
 * Self-checking: qemu-user drops the signal the same way. The expected block
 * is what this program prints built for the host and run on a real kernel. */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define ADDR ((void *)0x12345678000)

static const int sigs[] = { SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP };
#define NSIGS (int)(sizeof sigs / sizeof sigs[0])

static volatile int got, code;
static void *volatile addr;
static int *volatile nowhere;

static void note(int s, siginfo_t *si, void *u) {
    (void)u;
    got = s;
    code = si->si_code;
    addr = si->si_addr;
}

static void on(int sig, void (*fn)(int, siginfo_t *, void *)) {
    struct sigaction a;
    memset(&a, 0, sizeof a);
    a.sa_flags = SA_SIGINFO;
    if (fn) a.sa_sigaction = fn;
    else a.sa_handler = SIG_DFL;
    sigaction(sig, &a, NULL);
}

static void queue(int sig, int c, int whole_process) {
    siginfo_t si;
    memset(&si, 0, sizeof si);
    si.si_signo = sig;
    si.si_code = c;
    si.si_addr = ADDR;
    long r = whole_process
                 ? syscall(SYS_rt_sigqueueinfo, getpid(), sig, &si)
                 : syscall(SYS_rt_tgsigqueueinfo, getpid(), syscall(SYS_gettid), sig, &si);
    if (r < 0) printf("  queue: errno %d\n", errno);
}

/* What a crash handler does last: the default back, and the signal once more
 * with the siginfo it was given, for when it returns. */
static void resend(int s, siginfo_t *si, void *u) {
    (void)u;
    on(s, NULL);
    syscall(SYS_rt_tgsigqueueinfo, getpid(), syscall(SYS_gettid), s, si);
}

static void ended(const char *what, int sig, int how) {
    fflush(stdout);
    pid_t k = fork();
    if (k == 0) {
        if (how == 0) {                     /* a real fault, sent on */
            on(sig, resend);
            *nowhere = 1;
        } else if (how == 1) {              /* a queued one, sent on */
            on(sig, resend);
            queue(sig, 1, 0);
        } else {                            /* nobody to take it */
            on(sig, NULL);
            queue(sig, 1, 0);
        }
        _exit(3);
    }
    int st;
    waitpid(k, &st, 0);
    if (WIFSIGNALED(st)) printf("%s %d: signal %d\n", what, sig, WTERMSIG(st));
    else printf("%s %d: exit %d\n", what, sig, WEXITSTATUS(st));
}

int main(void) {
    static const int codes[] = { 1, 2, SI_KERNEL };
    for (int i = 0; i < NSIGS; i++) {
        int s = sigs[i];
        on(s, note);
        for (int whole = 0; whole < 2; whole++)
            for (int j = 0; j < 3; j++) {
                got = code = 0;
                addr = NULL;
                queue(s, codes[j], whole);
                printf("%d code %d%s: got %d, code %d%s\n", s, codes[j],
                       whole ? " to the process" : "", got, code,
                       addr == ADDR ? ", its address" : "");
            }

        /* Blocked it waits, and a sigtimedwait has it whole. Sent to the
         * process: one on the thread's own list a kernel delivers blocked or
         * not, once a SIGSYS is due there (dequeue_synchronous_signal looks at
         * the code alone) -- and under --native every trapped call is one. */
        sigset_t m;
        sigemptyset(&m);
        sigaddset(&m, s);
        sigprocmask(SIG_BLOCK, &m, NULL);
        got = 0;
        queue(s, 1, 1);
        siginfo_t si;
        memset(&si, 0, sizeof si);
        struct timespec ts = { 5, 0 };
        int r = sigtimedwait(&m, &si, &ts);
        printf("%d waited for: %d, code %d%s\n", s, r, si.si_code,
               si.si_addr == ADDR ? ", its address" : "");
        queue(s, 2, 1);
        printf("%d blocked: got %d", s, got);
        sigprocmask(SIG_UNBLOCK, &m, NULL);
        printf(", then %d, code %d\n", got, code);
        on(s, NULL);
    }
    ended("a fault, sent on", SIGSEGV, 0);
    for (int i = 0; i < NSIGS; i++) ended("queued, sent on", sigs[i], 1);
    for (int i = 0; i < NSIGS; i++) ended("queued, by default", sigs[i], 2);
    return 0;
}
