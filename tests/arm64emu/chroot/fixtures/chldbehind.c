/* An ordinary child's SIGCHLD, blocked, with another host SIGCHLD sent after
 * it that is no SIGCHLD of the guest's, or is one: whatever takes the second
 * must find the first.
 *
 * The parent has a clone child about -- one forked with another exit signal,
 * whose death the host reports with a SIGCHLD all the same -- so the
 * emulator's SIGCHLD watcher takes the host's SIGCHLDs the guest blocks, and
 * hands the guest's back to the process. One handed back while another was
 * pending was dropped by the host, and whoever took that other one was told
 * nothing of it: the notice came 10 ms later, when the watcher looked. A
 * kernel has it pending all along: the handler has run by the time the
 * unblocking sigprocmask returns, and a sigtimedwait or a signalfd read that
 * does not wait finds it.
 *
 * Behind it here: the clone child's death, which is a SIGUSR2 beside it; and a
 * SIGCHLD somebody sent, a second instance the kernel drops, so that the
 * child's siginfo is what is read, once. Each taken three ways. The watcher
 * is quick enough to hide it but for a loaded host, which
 * ARM64EMU_SIGCHLD_WATCH_DELAY makes of any (run_tests.sh's slow-watcher
 * tier). And the unblock with nothing behind the notice at all, at once after
 * the death, while the watcher is still at it.
 *
 * Self-checking: every line was taken from a native kernel running this
 * program built for the host. qemu-user gives a clone child SIGCHLD, so it is
 * no oracle here. */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/signalfd.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void nap(int ms) {
    struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };
    while (nanosleep(&t, &t) && errno == EINTR) ;
}

static volatile int n_chld, chld_code, chld_pid, n_usr2;
static void on_chld(int s, siginfo_t *si, void *u) {
    (void)s; (void)u;
    n_chld++;
    chld_code = si->si_code;
    chld_pid = si->si_pid;
}
static void on_usr2(int s) { (void)s; n_usr2++; }

/* A child that waits to be killed, with `exitsig` for its death. */
static pid_t kid(int exitsig) {
    long p = syscall(SYS_clone, (long)exitsig, 0L, 0L, 0L, 0L);
    if (p == 0) for (;;) pause();
    return (pid_t)p;
}

/* Dead, and still there: its notice has been sent. */
static void die(pid_t p) {
    siginfo_t si;
    kill(p, SIGKILL);
    while (waitid(P_PID, (id_t)p, &si, WEXITED | WNOWAIT | __WALL) != 0 && errno == EINTR) ;
}

enum { HANDLER, SIGWAIT, SIGNALFD, NWAYS };
static const char *const way_name[] = { "handler", "sigtimedwait", "signalfd" };
enum { CLONEKID, SENT, NOTHING };
static const char *const behind_name[] = { "a clone child's death", "a sent SIGCHLD", "nothing" };

static void one(int way, int behind) {
    sigset_t chld, both;
    sigemptyset(&chld);
    sigaddset(&chld, SIGCHLD);
    both = chld;
    sigaddset(&both, SIGUSR2);
    sigprocmask(SIG_BLOCK, &both, NULL);
    n_chld = n_usr2 = chld_code = chld_pid = 0;

    pid_t c = kid(SIGUSR2), p = kid(SIGCHLD);
    nap(20);
    die(p);
    if (behind != NOTHING) {
        nap(10);                   /* the watcher has taken it, and is at it */
        if (behind == CLONEKID) die(c);
        else kill(getpid(), SIGCHLD);
        nap(80);                   /* ...and has handed it back */
    }

    int again = 0;
    if (way == HANDLER) {
        sigprocmask(SIG_UNBLOCK, &chld, NULL);
        int now = n_chld;
        nap(40);
        again = n_chld - now;
        n_chld = now;
    } else {
        struct timespec zero = { 0, 0 };
        int fd = way == SIGNALFD ? signalfd(-1, &chld, SFD_NONBLOCK) : -1;
        for (int k = 0; k < 2; k++) {
            int code = 0, pid = 0, got = 0;
            if (way == SIGWAIT) {
                siginfo_t si;
                got = sigtimedwait(&chld, &si, &zero) == SIGCHLD;
                if (got) { code = si.si_code; pid = si.si_pid; }
            } else {
                struct signalfd_siginfo r;
                got = read(fd, &r, sizeof r) == (ssize_t)sizeof r;
                if (got) { code = r.ssi_code; pid = (int)r.ssi_pid; }
            }
            if (k) { again = got; break; }
            n_chld = got;
            chld_code = code;
            chld_pid = pid;
            nap(40);
        }
        if (fd >= 0) close(fd);
    }
    sigset_t pend;
    sigpending(&pend);
    printf("%s, behind it %s: SIGCHLD=%d code=%d from the child=%d, again=%d, SIGUSR2=%d\n",
           way_name[way], behind_name[behind], n_chld, chld_code, chld_pid == p, again,
           sigismember(&pend, SIGUSR2));
    kill(c, SIGKILL);
    while (waitpid(c, NULL, __WALL) < 0 && errno == EINTR) ;
    while (waitpid(p, NULL, __WALL) < 0 && errno == EINTR) ;
    nap(20);
    sigprocmask(SIG_UNBLOCK, &both, NULL);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_chld;
    sa.sa_flags = SA_SIGINFO | SA_RESTART;
    sigaction(SIGCHLD, &sa, NULL);
    sa.sa_handler = on_usr2;
    sa.sa_flags = SA_RESTART;
    sigaction(SIGUSR2, &sa, NULL);
    for (int way = 0; way < NWAYS; way++) {
        one(way, CLONEKID);
        one(way, SENT);
    }
    one(HANDLER, NOTHING);
    return 0;
}
