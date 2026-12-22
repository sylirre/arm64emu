/* Clone children -- forked with an exit signal other than SIGCHLD -- that die
 * as they are born, together, beside an ordinary child, or are born together:
 * each death is told of with the child's own signal, once, before anyone waits
 * for it, and none is counted as a child once it has been waited for.
 *
 * The emulator knows its clone children by a table, which each child used to
 * enter itself in as it started. One killed the moment clone returned was in no
 * table: the parent was sent SIGCHLD in place of the signal it had asked for,
 * and went on having a child being born -- a wait answered "none ready" with
 * nothing left to wait for. Two born at once, in a process that had reaped a
 * table's worth of them, went for the same entry, and the loser had none.
 *
 * And the host has one SIGCHLD pending however many are sent: of children that
 * died together only the first was told of, and the others' signals came when
 * they were waited for -- never, to a parent that waited for the signal first.
 *
 * Nor of an ordinary child that died a moment after a clone child: its SIGCHLD
 * went behind the clone child's, which was then found to be none of the
 * parent's, and a parent that waited for it waited for ever. What the parent
 * was told of once is not told again, though: of ordinary children that died
 * together the kernel tells once, and a clone child's death later on is no
 * reason to tell of the others, nor of one whose SIGCHLD was discarded.
 *
 * The exit signals are real-time ones, which are queued, so that each death
 * counts. Self-checking: a native kernel running this program built for the
 * host prints these lines. qemu-user gives a clone child SIGCHLD, so it is no
 * oracle here. */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef __WALL
#define __WALL 0x40000000
#endif
#ifndef __WCLONE
#define __WCLONE 0x80000000
#endif

#define EXSIG (SIGRTMIN + 3)
#define NEXSIG 4

static void nap(int ms) {
    struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };
    while (nanosleep(&t, &t) && errno == EINTR) ;
}
static pid_t kid(int sig, int stay) {
    long p = syscall(SYS_clone, (long)sig, 0L, 0L, 0L, 0L);
    if (p == 0) {
        if (!stay) _exit(0);
        for (;;) pause();
    }
    return (pid_t)p;
}
static void reap(pid_t p) {
    while (waitpid(p, NULL, __WALL) < 0 && errno == EINTR) ;
}
static sigset_t own, all, chld;   /* the exit signals; and SIGCHLD; it alone */
static int take(const sigset_t *s, siginfo_t *si, int ms) {
    struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };
    int r;
    while ((r = sigtimedwait(s, si, &t)) < 0 && errno == EINTR) ;
    return r;
}
static volatile int chlds;
static void on_chld(int s) { (void)s; }
static void count_chld(int s) { (void)s; chlds++; }

/* Killed the moment it is there, a clone child or an ordinary one. */
static void at_birth(void) {
    int wrong = 0, ordinary = 0;
    siginfo_t si;
    sigprocmask(SIG_BLOCK, &all, NULL);
    for (int i = 0; i < 40; i++) {
        pid_t p = kid(EXSIG, 1);
        kill(p, SIGKILL);
        wrong += take(&all, &si, 2000) != EXSIG || si.si_pid != p || si.si_code != CLD_KILLED;
        reap(p);
        wrong += take(&all, &si, 0) > 0;
        p = kid(SIGCHLD, 1);
        kill(p, SIGKILL);
        ordinary += take(&all, &si, 2000) != SIGCHLD || si.si_pid != p;
        reap(p);
        ordinary += take(&all, &si, 0) > 0;
    }
    printf("killed at birth: clone child wrong %d, ordinary child wrong %d\n", wrong, ordinary);
}

/* What a wait says of a process with no child, and with a clone child alone. */
static const char *wait_says(int opts) {
    int r = waitpid(-1, NULL, opts | WNOHANG);
    return r > 0 ? "a child" : r == 0 ? "none ready" : errno == ECHILD ? "ECHILD" : "?";
}
static void waits(void) {
    printf("no child left: %s", wait_says(0));
    printf(", __WALL %s", wait_says(__WALL));
    printf(", __WCLONE %s\n", wait_says(__WCLONE));
    pid_t p = kid(EXSIG, 1);
    printf("a clone child alone: %s", wait_says(0));
    printf(", __WALL %s", wait_says(__WALL));
    printf(", __WCLONE %s\n", wait_says(__WCLONE));
    kill(p, SIGKILL);
    reap(p);
    siginfo_t si;
    while (take(&all, &si, 0) > 0) ;
}

/* Killed together, by one kill, and nobody waited for until each has been told
 * of: with SIGCHLD blocked, at its default, and handled. `grown`: once they
 * have run a while. */
static void together(int grown) {
    static const char *const how[] = { "blocked", "default", "handled" };
    for (int mode = 0; mode < 3; mode++) {
        int lost = 0, extra = 0;
        siginfo_t si;
        signal(SIGCHLD, mode == 2 ? on_chld : SIG_DFL);
        sigprocmask(SIG_SETMASK, mode ? &own : &all, NULL);
        for (int i = 0; i < 12; i++) {
            pid_t k[NEXSIG];
            for (int j = 0; j < NEXSIG; j++) {
                k[j] = kid(EXSIG + j, 1);
                setpgid(k[j], k[0]);
            }
            if (grown) nap(3);
            kill(-k[0], SIGKILL);
            int n = 0;
            while (n < NEXSIG && take(&own, &si, 500) > 0) n++;
            lost += NEXSIG - n;
            for (int j = 0; j < NEXSIG; j++) reap(k[j]);
            while (take(mode ? &own : &all, &si, 0) > 0) extra++;
        }
        printf("killed together%s, SIGCHLD %s: lost %d, extra %d\n",
               grown ? "" : " at birth", how[mode], lost, extra);
    }
}

/* An ordinary child killed together with a clone child, by one kill: its
 * SIGCHLD is told, whether it is waited for before that or after. */
static void beside(void) {
    for (int mode = 0; mode < 4; mode++) {
        int handled = mode & 1, reaped = mode & 2, lost = 0, extra = 0, wrong = 0;
        siginfo_t si;
        signal(SIGCHLD, handled ? count_chld : SIG_DFL);
        sigprocmask(SIG_SETMASK, handled ? &own : &all, NULL);
        for (int i = 0; i < 16; i++) {
            pid_t c = kid(i & 1 ? EXSIG : SIGCHLD, 1), d = kid(i & 1 ? SIGCHLD : EXSIG, 1);
            pid_t o = i & 1 ? d : c;
            setpgid(c, c);
            setpgid(d, c);
            nap(1);
            chlds = 0;
            kill(-c, SIGKILL);
            if (reaped) reap(o);
            if (handled) {
                for (int n = 0; n < 500 && !chlds; n++) nap(1);
                lost += !chlds;
            } else if (take(&chld, &si, 500) < 0) {
                lost++;
            } else {
                wrong += si.si_pid != o || si.si_code != CLD_KILLED || si.si_status != SIGKILL;
            }
            wrong += take(&own, &si, 500) != EXSIG;
            reap(c == o ? d : c);
            if (!reaped) reap(o);
            extra += handled ? chlds > 1 : take(&all, &si, 0) > 0;
        }
        printf("an ordinary child beside it, SIGCHLD %s, %s: lost %d, wrong %d, extra %d\n",
               handled ? "handled" : "blocked", reaped ? "waited for first" : "told first",
               lost, wrong, extra);
    }
}

/* Ordinary children whose deaths have been told of, or were not to be, stay
 * dead and unwaited for while a clone child dies: nothing is told again. */
static void once(void) {
    static const char *const how[] = { "taken", "discarded", "taken before any clone child" };
    for (int mode = 0; mode < 3; mode++) {
        int first = 0, again = 0;
        siginfo_t si;
        for (int i = 0; i < 12; i++) {
            pid_t stay = mode == 2 ? 0 : kid(EXSIG, 1), d[3];
            signal(SIGCHLD, SIG_DFL);
            sigprocmask(SIG_SETMASK, mode == 1 ? &own : &all, NULL);
            for (int j = 0; j < 3; j++) {
                d[j] = kid(SIGCHLD, 1);
                setpgid(d[j], d[0]);
            }
            kill(-d[0], SIGKILL);
            for (int j = 0; j < 3; j++) waitid(P_PID, (id_t)d[j], &si, WEXITED | WNOWAIT);
            nap(1);
            sigprocmask(SIG_SETMASK, &all, NULL);
            first += take(&chld, &si, 0) > 0;
            while (take(&chld, &si, 0) > 0) ;
            signal(SIGCHLD, on_chld);
            pid_t c = kid(EXSIG, 0);
            again += take(&own, &si, 500) != EXSIG;
            again += take(&chld, &si, 2) > 0;
            reap(c);
            for (int j = 0; j < 3; j++) reap(d[j]);
            if (stay) {
                kill(stay, SIGKILL);
                reap(stay);
            }
            while (take(&all, &si, 0) > 0) ;
        }
        /* Of the discarded only what comes later is asked: one the watcher has
         * in hand as the parent blocks SIGCHLD is pending after that, a moment
         * late, where the kernel had discarded it. */
        if (mode != 1) printf("dead ordinary children, SIGCHLD %s: told in %d of 12, again %d\n",
                              how[mode], first, again);
        else printf("dead ordinary children, SIGCHLD %s: told later %d\n", how[mode], again);
    }
}

/* Many born at once, long past the entries a table can have. */
static void born_together(void) {
    int wrong = 0;
    siginfo_t si;
    sigprocmask(SIG_SETMASK, &all, NULL);
    for (int i = 0; i < 60; i++) {
        pid_t k[24];
        for (int j = 0; j < 24; j++) k[j] = kid(EXSIG, 0);
        for (int j = 0; j < 24; j++) reap(k[j]);
        int n = 0, r;
        while ((r = take(&all, &si, 0)) > 0) {
            if (r == EXSIG) n++;
            else wrong++;
        }
        wrong += n != 24;
    }
    printf("born together: wrong %d\n", wrong);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    alarm(100);
    sigemptyset(&own);
    for (int j = 0; j < NEXSIG; j++) sigaddset(&own, EXSIG + j);
    all = own;
    sigaddset(&all, SIGCHLD);
    sigemptyset(&chld);
    sigaddset(&chld, SIGCHLD);
    at_birth();
    waits();
    together(0);
    together(1);
    beside();
    once();
    born_together();
    puts("done");
    return 0;
}
