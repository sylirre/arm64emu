/* Self-checking: whose turn it is in a wait for any child that several have
 * something to tell. The kernel answers for the first of them on its way
 * (do_wait): for the calling thread, and then, without __WNOTHREAD, for each
 * other thread of its process, the children it made, the oldest first, traced
 * or not, and behind them its tracees, the one attached last first. What each
 * has to tell, and when it came to have it, says nothing of its turn. A clone
 * child (one that ends with no SIGCHLD) is among the children for __WCLONE and
 * __WALL alone, but among the tracees for every wait. The children of a thread
 * that ended are the first other thread's, behind its own. A process is dead to
 * a wait once every other thread of it is gone, those we trace once their ends
 * are collected: it comes last of them wherever it stands. And a stop is gone
 * with the SIGKILL that ends it.
 *
 * A kernel before 4.7 has no waitid that finds a clone child, only wait4, which
 * takes what it finds. The emulator has its own ways there; a guest of the
 * native tier gets that kernel's refusal where only wait4 could tell, and no
 * other answer: "blind" on the command line says that this is one, "kinds" asks
 * what this kernel is.
 *
 * Both tiers of the emulator asked the host first and their own list of
 * tracees after it, as it lay in memory: the stop of the oldest child was told
 * behind the death of the youngest, one that always had something to tell kept
 * those after it from being heard, and the death of a killed grandchild, no
 * child of the tracer's, was looked for only once none of its children was left
 * alive (a `strace -f` of a shell that kills its job hung).
 *
 * The answers are those the host's own kernel gives this program built for it.
 * No row is timed: each waits for what it asks about to have happened, and
 * every such wait is bounded. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
#ifndef __WCLONE
#define __WCLONE 0x80000000
#endif
#define PATIENCE 20000   /* ms */

static int bad, said[2], life[2];
static struct { pid_t id; const char *as; } who[8];
static int nwho;
static char got[512];

static void nap(void) { usleep(1000); }
static void name(pid_t t, const char *as) { who[nwho].id = t; who[nwho++].as = as; }
static const char *nameof(pid_t t) {
    for (int i = 0; i < nwho; i++)
        if (who[i].id == t) return who[i].as;
    return "?";
}
static void add(const char *f, ...) {
    size_t n = strlen(got);
    va_list ap;
    va_start(ap, f);
    vsnprintf(got + n, sizeof got - n, f, ap);
    va_end(ap);
}
static void row(const char *what, const char *want) {
    if (strcmp(got, want)) {
        printf("FAIL: %s:\n  got:  %s\n  want: %s\n", what, got, want);
        bad = 1;
    }
    got[0] = 0;
}
static const char *failed(void) {
    return errno == ECHILD ? "ECHILD" : errno == ESRCH ? "ESRCH"
         : errno == EINVAL ? "EINVAL" : strerror(errno);
}
static const char *told(int st) {
    if (WIFSIGNALED(st)) return WTERMSIG(st) == SIGKILL ? "killed" : "another signal";
    if (WIFEXITED(st)) return "exited";
    if (st == 0xffff) return "continued";
    if (st >> 16) return "trap";
    return WSTOPSIG(st) == SIGSTOP ? "stopped" : "another stop";
}
/* One wait's answer; and all there are, up to the one that nothing is left, or
 * nobody. What comes last of a row may be a process whose last thread is still
 * on its way out as the wait before it is made: as many answers as are wanted
 * are waited for. */
static pid_t one(pid_t p, int opts) {
    int st = 0;
    pid_t t = waitpid(p, &st, opts | WNOHANG);
    if (t > 0) add("%s %s", nameof(t), told(st));
    else add("%s", t ? failed() : "nothing");
    return t;
}
static void all(const char *what, int opts, const char *want) {
    int left = 0, late = 0;
    for (const char *c = want; *c; c++) left += *c == ',';
    for (int i = 0; i < 12; i++, left--) {
        size_t n = strlen(got);
        pid_t t = one(-1, opts);
        for (; !t && left > 0 && late < PATIENCE; late++, nap()) {
            got[n] = 0;
            t = one(-1, opts);
        }
        if (t <= 0) break;
        add(", ");
    }
    row(what, want);
}

/* The tasks that are waited for: each says it is there, and stays until it is
 * killed, or this program is gone. */
static pid_t heard(void) {
    pid_t t;
    if (read(said[0], &t, sizeof t) != sizeof t) exit(3);
    return t;
}
static volatile int spoken;
static void stay(void) {
    pid_t t = (pid_t)syscall(SYS_gettid);
    char c;
    if (write(said[1], &t, sizeof t) != sizeof t) _exit(3);
    spoken++;
    while (read(life[0], &c, 1) < 0) ;
    _exit(4);
}
static void *thread(void *a) { (void)a; stay(); return NULL; }
/* A child, with `n` threads beside its first: their ids are heard in the order
 * they were made in, and its own behind them. */
static pid_t child(int n) {
    pid_t p = fork();
    if (p) return p;
    close(life[1]);
    for (int i = 0; i < n; i++) {
        pthread_t t;
        if (pthread_create(&t, NULL, thread, NULL)) _exit(3);
        while (spoken <= i) nap();
    }
    stay();
    return 0;
}
/* One that makes `n` children of `m` threads, no children of ours, and is not
 * heard itself. */
static pid_t parent(int n, int m) {
    pid_t p = fork();
    char c;
    if (p) return p;
    for (int i = 0; i < n; i++) child(m);
    close(life[1]);
    while (read(life[0], &c, 1) < 0) ;
    _exit(4);
}
static pid_t child_as(const char *as) {
    pid_t p = child(0);
    heard();
    name(p, as);
    return p;
}

static void must(long r, const char *what, pid_t t) {
    if (r) { printf("FAIL: %s of %s: %s\n", what, nameof(t), strerror(errno)); exit(1); }
}
static void seize(pid_t t) { must(ptrace(PTRACE_SEIZE, t, 0, 0), "seize", t); }
static void intr(pid_t t) { must(ptrace(PTRACE_INTERRUPT, t, 0, 0), "interrupt", t); }
static void cont(pid_t t) { must(ptrace(PTRACE_CONT, t, 0, 0), "cont", t); }

/* Until `t` has something to tell, which is left for the wait asked about. */
static void due(pid_t t, int opts) {
    for (int i = 0; i < PATIENCE; i++, nap()) {
        siginfo_t si;
        memset(&si, 0, sizeof si);
        if (!waitid(P_PID, (id_t)t, &si, opts | WNOHANG | WNOWAIT | __WALL) && si.si_pid == t)
            return;
    }
    printf("FAIL: %s never had anything to tell\n", nameof(t));
    exit(1);
}
static void trap(pid_t t) { intr(t); due(t, WSTOPPED); }
/* Until `t` is dead ('Z'), or stopped ('T'), whether or not that is a wait's to
 * tell yet. */
static void is(pid_t t, char state) {
    for (int i = 0; i < PATIENCE; i++, nap()) {
        char p[40], b[512];
        snprintf(p, sizeof p, "/proc/%d/stat", (int)t);
        FILE *f = fopen(p, "r");
        size_t n = f ? fread(b, 1, sizeof b - 1, f) : 0;
        if (f) fclose(f);
        b[n] = 0;
        char *s = strrchr(b, ')'), is = s && s[2] != 'X' ? s[2] : 'Z';
        if (is == state) return;
    }
    printf("FAIL: %s never came to be %c\n", nameof(t), state);
    exit(1);
}
static void dead(pid_t t) { is(t, 'Z'); }
/* Killed and collected, whatever else it has to tell. */
static void end(pid_t t) {
    int st;
    kill(t, SIGKILL);
    while (waitpid(t, &st, __WALL) == t && !WIFSIGNALED(st) && !WIFEXITED(st)) ;
}

/* What waitid takes since 4.7, and wait4 always did, with nothing traced: whose
 * children a wait is for, and of which kind. And a P_PGID of 0 for the caller's
 * own group, since 5.4. The host may be older than the kernel it is told of. One
 * that finds nobody, whatever the reason, leaves a siginfo of zeros. */
static siginfo_t asked(int type, id_t id, int opts) {
    siginfo_t si;
    memset(&si, 0xff, sizeof si);
    int r = waitid((idtype_t)type, id, &si, opts);
    if (r) add("%s", failed());
    else add("%s", si.si_pid ? nameof(si.si_pid) : "nothing");
    if ((r || !si.si_pid) && (si.si_signo || si.si_errno || si.si_code || si.si_pid ||
                              si.si_uid || si.si_status))
        add(" and leaves something");
    add(", ");
    return si;
}
static void untraced(void) {
    static const int opts[] = { __WNOTHREAD, __WALL, (int)__WCLONE, (int)(__WCLONE | __WALL) };
    for (int i = 0; i < 4; i++) asked(P_ALL, 0, WEXITED | WNOHANG | opts[i]);
    row("waitid's children, with none", "ECHILD, ECHILD, ECHILD, ECHILD, ");
    pid_t a = child_as("a");
    for (int i = 0; i < 4; i++) asked(P_ALL, 0, WEXITED | WNOHANG | opts[i]);
    asked(P_PID, (id_t)a, (int)(WEXITED | WNOHANG | __WCLONE));
    asked(P_PGID, 0, WEXITED | WNOHANG | __WNOTHREAD);
    asked(P_PGID, 0, WEXITED | WNOHANG);
    row("...with one", "nothing, nothing, ECHILD, nothing, ECHILD, nothing, nothing, ");
    asked(P_ALL, 0, WNOHANG | __WALL);
    asked(P_ALL, 0, WEXITED | WNOHANG | __WALL | 0x100);
    asked(P_PID, 0, WEXITED | WNOHANG | __WNOTHREAD);
    asked(7, 0, WEXITED | WNOHANG | __WNOTHREAD);
    row("...asked for wrongly", "EINVAL, EINVAL, EINVAL, EINVAL, ");
    kill(a, SIGKILL);
    siginfo_t si = asked(P_PID, (id_t)a, WEXITED | WNOWAIT | __WNOTHREAD);
    add("%s, ", si.si_code == CLD_KILLED && si.si_status == SIGKILL ? "killed" : "?");
    asked(P_ALL, 0, WEXITED | __WALL);
    asked(P_ALL, 0, WEXITED | __WALL);
    row("...with one dead", "a, killed, a, ECHILD, ");
}

/* Children, the oldest first, traced or not, in whatever order they were
 * attached, stopped and killed. */
static void children(void) {
    pid_t a = child_as("a"), b = child_as("b"), c = child_as("c"), d = child_as("d");
    seize(d); seize(b); trap(d); trap(b);
    kill(c, SIGKILL); due(c, WEXITED);
    kill(a, SIGKILL); due(a, WEXITED);
    asked(P_PGID, 0, WEXITED | WNOHANG | WNOWAIT);
    row("the first child of our group", "a, ");
    all("children", __WALL, "a killed, b trap, c killed, d trap, nothing");
    end(b); end(d);
}
/* Tracees that are no children of ours: behind every child, the last attached
 * first. */
static void strangers(void) {
    pid_t a = parent(3, 0), g[3];
    for (int i = 0; i < 3; i++) g[i] = heard();
    name(g[0], "g0"); name(g[1], "g1"); name(g[2], "g2");
    pid_t b = child_as("b");
    seize(g[1]); seize(g[0]); seize(b); seize(g[2]);
    trap(g[0]); trap(g[1]); trap(g[2]); trap(b);
    all("tracees that are no children", __WALL,
        "b trap, g2 trap, g0 trap, g1 trap, nothing");
    for (int i = 0; i < 3; i++) cont(g[i]);
    cont(b);
    trap(g[2]); trap(g[0]); kill(b, SIGKILL); due(b, WEXITED);
    all("...and a child dead later", __WALL, "b killed, g2 trap, g0 trap, nothing");
    kill(g[0], SIGKILL); due(g[0], WEXITED);
    kill(g[2], SIGKILL); due(g[2], WEXITED);
    /* Killed with nobody looking: a wait that sleeps, for any, finds it too. */
    kill(g[1], SIGKILL);
    for (int i = 0; i < 3; i++) {
        int st = 0;
        pid_t t = waitpid(-1, &st, __WALL);
        if (i < 2 || t != g[1]) add("%s %s, ", nameof(t), t < 0 ? failed() : told(st));
    }
    one(-1, __WALL);
    row("...killed, no child of ours dead", "g2 killed, g0 killed, nothing");
    end(a);
}
/* Threads are never children: behind their process, the last attached first;
 * and at its death before it, whose own end it is only then. */
static void threads(void) {
    pid_t a = child(3), t1 = heard(), t2 = heard(), t3 = heard();
    heard();
    name(a, "a"); name(t1, "t1"); name(t2, "t2"); name(t3, "t3");
    pid_t b = child_as("b");
    seize(t2); seize(a); seize(t1); seize(t3); seize(b);
    trap(t1); trap(t2); trap(t3); trap(a); trap(b);
    all("threads", __WALL, "a trap, b trap, t3 trap, t1 trap, t2 trap, nothing");
    cont(a); cont(t1); cont(t2); cont(t3); cont(b);
    kill(a, SIGKILL);
    due(t1, WEXITED); due(t2, WEXITED); due(t3, WEXITED); dead(a);
    one(a, __WALL);
    row("a process dead, its threads' ends not collected", "nothing");
    kill(b, SIGKILL); due(b, WEXITED);
    all("...them, and one behind it", __WALL,
        "b killed, t3 killed, t1 killed, t2 killed, a killed, ECHILD");

    /* ...and one that is no child of ours, attached behind its threads. */
    pid_t p = parent(1, 2);
    nwho = 0;
    t1 = heard(); t2 = heard();
    pid_t g = heard();
    name(g, "g"); name(t1, "t1"); name(t2, "t2");
    seize(t1); seize(t2); seize(g);
    kill(g, SIGKILL);
    due(t1, WEXITED); due(t2, WEXITED); dead(g);
    all("a process that is no child", __WALL, "t2 killed, t1 killed, g killed, nothing");
    end(p);
}

/* The other thread: its children and tracees are behind the caller's own. */
static pid_t mine[2], theirs;
static volatile int step;
static void await(int s) { while (step < s) nap(); }
static void *other(void *a) {
    (void)a;
    mine[1] = child_as("another's child");
    seize(mine[1]); seize(theirs);
    trap(mine[1]); trap(theirs);
    step = 1;
    await(2);
    return NULL;
}
static void callers(void) {
    pid_t a = parent(2, 0), g2;
    pthread_t t;
    theirs = heard(); g2 = heard();
    name(theirs, "another's tracee"); name(g2, "own tracee");
    step = 0;
    pthread_create(&t, NULL, other, NULL);
    await(1);
    mine[0] = child_as("own child");
    seize(mine[0]); seize(g2); trap(mine[0]); trap(g2);
    all("__WNOTHREAD", __WALL | __WNOTHREAD, "own child trap, own tracee trap, nothing");
    cont(mine[0]); cont(g2); trap(mine[0]); trap(g2);
    all("the calling thread's first", __WALL,
        "own child trap, own tracee trap, another's child trap, another's tracee trap, nothing");
    step = 2;
    pthread_join(t, NULL);
    end(mine[0]); end(mine[1]); end(g2); end(a);
}

/* What a thread made, as it lives and after its end. */
static pid_t made[2], maker;
static void *makes(void *a) {
    maker = (pid_t)syscall(SYS_gettid);
    made[0] = child_as("t1"); made[1] = child_as("t2");
    step = 1;
    if (a) await(2);
    return NULL;
}
static void heirs(void) {
    pthread_t t;
    siginfo_t si;
    pid_t z = child(0); /* a tracer's waits, in either tier */
    heard(); seize(z);
    step = 0;
    pthread_create(&t, NULL, makes, (void *)1);   /* one that lives on */
    await(1);
    pid_t b = child_as("b");
    kill(made[1], SIGKILL); kill(made[0], SIGKILL); kill(b, SIGKILL);
    due(made[0], WEXITED); due(made[1], WEXITED); due(b, WEXITED);
    all("__WNOTHREAD, another thread's children dead", __WNOTHREAD, "b killed, nothing");
    one(made[0], __WNOTHREAD);
    row("...one by its pid", "ECHILD");
    memset(&si, 0, sizeof si);
    int r = waitid(P_ALL, 0, &si, WEXITED | WNOHANG | __WNOTHREAD);
    add("%s, %s", r ? failed() : "0", si.si_pid ? nameof(si.si_pid) : "none");
    row("...waitid", "0, none");
    all("...without it", 0, "t1 killed, t2 killed, nothing");
    step = 2;
    pthread_join(t, NULL);

    nwho = 0;
    step = 0;
    pid_t a = child_as("a");
    pthread_create(&t, NULL, makes, NULL);
    pthread_join(t, NULL);
    /* Joined, it may still be on its way out, its children with it. */
    for (int i = 0; i < PATIENCE && !syscall(SYS_tgkill, getpid(), maker, 0); i++) nap();
    b = child_as("b");
    kill(b, SIGKILL); kill(made[1], SIGKILL); kill(made[0], SIGKILL); kill(a, SIGKILL);
    due(a, WEXITED); due(made[0], WEXITED); due(made[1], WEXITED); due(b, WEXITED);
    all("the children of a thread that ended", __WNOTHREAD,
        "a killed, t1 killed, t2 killed, b killed, nothing");
    end(z);
}

/* One that ends with no SIGCHLD. */
static int cloned(void *a) { (void)a; close(life[1]); stay(); return 0; }
static pid_t clone_child(int sig) {
    static char stack[65536] __attribute__((aligned(16)));
    pid_t k = clone(cloned, stack + sizeof stack, sig, NULL);
    heard();
    name(k, "clone");
    return k;
}
/* ...traced by nobody, and looked at: by a wait that is to take nothing
 * (WNOWAIT), or no end. */
static int blind;
static void looks(void) {
    const int look = WEXITED | WNOWAIT | __WALL;
    pid_t k = clone_child(0);
    asked(P_PID, (id_t)k, look | WNOHANG);
    asked(P_ALL, 0, look | WNOHANG);
    asked(P_ALL, 0, WSTOPPED | WNOHANG | __WCLONE);
    row("a look at a clone child", "nothing, nothing, nothing, ");
    kill(k, SIGSTOP); is(k, 'T');
    asked(P_PID, (id_t)k, WSTOPPED | WNOWAIT | __WALL);
    asked(P_ALL, 0, WSTOPPED | __WCLONE);
    row("...stopped", blind ? "EINVAL, EINVAL, " : "clone, clone, ");
    kill(k, SIGKILL); dead(k);
    asked(P_PID, (id_t)k, look);
    asked(P_ALL, 0, look | WNOHANG);
    asked(P_PID, (id_t)k, WSTOPPED | __WALL);
    row("...dead", blind ? "EINVAL, EINVAL, ECHILD, " : "clone, clone, ECHILD, ");
    pid_t a = child_as("a");
    kill(a, SIGKILL); due(a, WEXITED);
    asked(P_ALL, 0, look);
    row("...and another behind it", blind ? "a, " : "clone, ");
    siginfo_t si = asked(P_ALL, 0, WEXITED | __WCLONE);
    add("%s, ", si.si_code == CLD_KILLED && si.si_status == SIGKILL ? "killed" : "?");
    asked(P_ALL, 0, WEXITED | WNOHANG | __WCLONE);
    row("...taken", "clone, killed, ECHILD, ");
    end(a);
}
static void clones(void) {
    signal(SIGUSR1, SIG_IGN);
    pid_t k = clone_child(SIGUSR1);
    pid_t b = child_as("b");
    seize(k); seize(b); trap(k); trap(b);
    all("a clone child", 0, "b trap, clone trap, nothing");
    cont(k); cont(b); trap(k); trap(b);
    all("...__WCLONE", __WCLONE, "clone trap, b trap, nothing");
    cont(k); cont(b); trap(k); trap(b);
    all("...__WALL", __WALL, "clone trap, b trap, nothing");
    cont(k); trap(k);
    one(k, 0);
    row("...by its pid", "clone trap");
    kill(k, SIGKILL); dead(k);
    kill(b, SIGKILL); due(b, WEXITED);
    all("...dead", 0, "b killed, clone killed, ECHILD");

    /* What waitid takes since 4.7, and wait4 always did. */
    siginfo_t si;
    pid_t z = child(0);
    heard(); seize(z);
    memset(&si, 0, sizeof si);
    int r = waitid(P_ALL, 0, &si, WEXITED | WNOHANG | __WNOTHREAD);
    add("%s", r ? failed() : "0");
    r = waitid(P_ALL, 0, &si, WSTOPPED | WNOHANG | __WCLONE);
    add(", %s", r ? failed() : "0");
    end(z);
    row("waitid: __WNOTHREAD, __WCLONE, one traced child", "0, 0");
}

/* Another thread's tracee, a child of this one's. */
static pid_t shared;
static void *traces(void *a) {
    (void)a;
    seize(shared); trap(shared);
    one(-1, __WNOTHREAD); add(", ");
    cont(shared);
    kill(shared, SIGKILL); due(shared, WEXITED);
    one(-1, __WNOTHREAD);
    return NULL;
}
static void shares(void) {
    pthread_t t;
    shared = child_as("s");
    pthread_create(&t, NULL, traces, NULL);
    pthread_join(t, NULL);
    add(", ");
    one(shared, 0);
    row("a thread's tracee, another's child", "s trap, s killed, ECHILD");
}

/* A stop nobody has waited for, and a SIGKILL: it is gone, and its end told. */
static void killed(void) {
    int stops = 0, taken = 0, others = 0;
    for (int i = 0; i < 10; i++) {
        pid_t a = child(0);
        heard(); seize(a); trap(a);
        kill(a, SIGKILL);
        if (!ptrace(PTRACE_CONT, a, 0, 0) || errno != ESRCH) taken++;
        int st = 0;
        pid_t t = waitpid(a, &st, __WALL);
        if (t == a && WIFSTOPPED(st)) { stops++; end(a); }
        else if (t != a || !WIFSIGNALED(st)) others++;
    }
    add("%d stops told, %d requests taken, %d other answers", stops, taken, others);
    row("a stop, and a SIGKILL", "0 stops told, 0 requests taken, 0 other answers");
}

/* Group stops and continues, with a death between them. */
static void stops(void) {
    pid_t z = child(0);
    heard(); seize(z);
    pid_t a = child_as("a"), b = child_as("b"), c = child_as("c");
    kill(c, SIGSTOP); due(c, WSTOPPED);
    kill(b, SIGKILL); due(b, WEXITED);
    kill(a, SIGSTOP); due(a, WSTOPPED);
    all("stops of children", WUNTRACED | WCONTINUED, "a stopped, b killed, c stopped, nothing");
    kill(c, SIGCONT); due(c, WCONTINUED);
    kill(a, SIGCONT); due(a, WCONTINUED);
    all("...and continues", WUNTRACED | WCONTINUED, "a continued, c continued, nothing");
    end(a); end(c); end(z);
}

static const char *now;
static void stuck(int s) {
    (void)s;
    printf("FAIL: %s: a wait that never ends\n", now);
    _exit(1);
}
int main(int argc, char **argv) {
    static const struct { const char *as; void (*run)(void); } rows[] = {
        {"untraced", untraced}, {"looks", looks}, /* the rest make this a tracer */
        {"children", children}, {"strangers", strangers}, {"threads", threads},
        {"callers", callers}, {"heirs", heirs}, {"clones", clones},
        {"shares", shares}, {"killed", killed}, {"stops", stops} };
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && !strcmp(argv[1], "kinds")) {
        siginfo_t si;
        waitid(P_PID, (id_t)getpid(), &si, WEXITED | WNOHANG | __WALL);
        puts(errno == EINVAL ? "refused" : "taken");
        return 0;
    }
    blind = argc > 1 && !strcmp(argv[1], "blind");
    if (pipe(said) || pipe(life)) return 2;
    signal(SIGALRM, stuck);
    alarm(27);
    for (size_t i = 0; i < sizeof rows / sizeof *rows; i++) {
        nwho = 0;
        now = rows[i].as;
        rows[i].run();
        one(-1, __WALL);
        row("nothing left behind", "ECHILD");
    }
    if (!bad) printf("OK\n");
    return bad;
}
