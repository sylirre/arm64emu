/* What /proc/<pid>/stat says of a process's memory: where its code is, the
 * start of its stack and its strings (fields 26 to 28 and 48 to 51 of proc(5)).
 *
 * Bionic finds the main thread's stack by it: pthread_getattr_np takes the
 * mapping of /proc/self/maps that field 28 lies in. The native tier never
 * executes a program itself, and where the kernel would not let its record be
 * pointed at the guest's (Android's do not) the line named arm64emu's own
 * stack, 16 MiB above the guest's. node aborted before its first line, every
 * Go program with cgo did ("bad stack bounds"), and what collects garbage or
 * guards its recursion by those bounds ran off them.
 *
 * Covered: every name the file has, from the main thread and from a second one;
 * what the libc makes of it; a child's line read by its parent, before and after
 * the child executes another program, through one descriptor held all along; the
 * times in a held one, which go on, in more of them than a tier may have room
 * to refresh, and a system file's beside them; a zombie's, which has no memory,
 * and the held descriptor of a child that is gone: ESRCH.
 *
 * Self-checking: every line was taken from a native kernel running this program
 * built for the host. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

/* Where the strings and the stack are, as the exec left them. */
struct where { unsigned long stack, arg0, arg1, env0, env1, code; };
static struct where me;
static char **g_argv;

static void look_at_self(struct where *w) {
    int n = 0, e = 0;
    while (g_argv[n]) n++;
    while (environ[e]) e++;
    w->stack = (unsigned long)g_argv - sizeof(long);   /* argc */
    w->arg0 = (unsigned long)g_argv[0];
    w->arg1 = (unsigned long)(g_argv[n - 1] + strlen(g_argv[n - 1]) + 1);
    w->env0 = (unsigned long)environ[0];
    w->env1 = (unsigned long)(environ[e - 1] + strlen(environ[e - 1]) + 1);
    w->code = (unsigned long)look_at_self;
}

/* The line behind `fd` from its start, into f[1..52] (the state's letter as its
 * number, comm 0); how many fields, or -errno. */
static int line_of(int fd, unsigned long *f) {
    char b[4096];
    ssize_t n = pread(fd, b, sizeof b - 1, 0);
    if (n < 0) return -errno;
    b[n] = 0;
    char *p = strrchr(b, ')');
    if (!p) return 0;
    memset(f, 0, 53 * sizeof *f);
    f[1] = strtoul(b, NULL, 10);
    int i = 2;
    for (p++; *p == ' ' && i < 52;) {
        p++;
        i++;
        f[i] = i == 3 ? (unsigned long)*p : strtoul(p, NULL, 10);
        while (*p && *p != ' ' && *p != '\n') p++;
    }
    return i;
}

static int names(const unsigned long *f, const struct where *w) {
    return f[28] == w->stack && f[48] == w->arg0 && f[49] == w->arg1 &&
           f[50] == w->env0 && f[51] == w->env1 && f[26] <= w->code &&
           w->code < f[27];
}

static void say(const char *what, int ok, const unsigned long *f, const struct where *w) {
    if (ok) { printf("%s: ok\n", what); return; }
    printf("%s: stack %lx for %lx, strings %lx-%lx %lx-%lx for %lx-%lx %lx-%lx, code %lx-%lx for %lx\n",
           what, f[28], w->stack, f[48], f[49], f[50], f[51], w->arg0, w->arg1, w->env0, w->env1,
           f[26], f[27], w->code);
}

/* Every name of the file of this process, and of this thread. */
static void every_name(const char *who) {
    long pid = getpid(), tid = syscall(SYS_gettid);
    char nm[6][64], what[160];
    unsigned long f[53];
    snprintf(nm[0], 64, "/proc/self/stat");
    snprintf(nm[1], 64, "/proc/%ld/stat", pid);
    snprintf(nm[2], 64, "/proc/thread-self/stat");
    snprintf(nm[3], 64, "/proc/self/task/%ld/stat", tid);
    snprintf(nm[4], 64, "/proc/%ld/task/%ld/stat", pid, tid);
    snprintf(nm[5], 64, "/proc/%ld/stat", tid);
    int bad = 0;
    for (int i = 0; i < 6; i++) {
        int fd = open(nm[i], O_RDONLY | O_CLOEXEC);
        int n = fd < 0 ? 0 : line_of(fd, f);
        long id = i < 2 ? pid : tid;
        if (n != 52 || (long)f[1] != id || !names(f, &me)) {
            snprintf(what, sizeof what, "%.40s, %.63s (%d fields, of %ld)", who, nm[i], n, (long)f[1]);
            say(what, 0, f, &me);
            bad++;
        }
        if (fd >= 0) close(fd);
    }
    if (!bad) printf("%s: ok\n", who);
}

static void *second(void *arg) {
    (void)arg;
    every_name("a second thread's");
    return NULL;
}

/* What a libc says of the main thread's stack, and where the mapping is that
 * the line's stack starts in. */
static void the_stack(void) {
    pthread_attr_t a;
    void *base = NULL;
    size_t size = 0;
    char here, b[4096];
    unsigned long sp = (unsigned long)&here, lo, hi, f[53];
    int in = 0;
    if (pthread_getattr_np(pthread_self(), &a) == 0) {
        pthread_attr_getstack(&a, &base, &size);
        pthread_attr_destroy(&a);
    }
    printf("the libc's idea of the stack: %s\n",
           sp >= (unsigned long)base && sp - (unsigned long)base < size ? "ok" : "not where we are");
    int fd = open("/proc/self/stat", O_RDONLY | O_CLOEXEC);
    if (fd < 0 || line_of(fd, f) < 28) f[28] = 0;
    if (fd >= 0) close(fd);
    FILE *m = fopen("/proc/self/maps", "re");
    while (m && fgets(b, sizeof b, m))
        if (sscanf(b, "%lx-%lx", &lo, &hi) == 2 && lo <= f[28] && f[28] < hi)
            in = lo <= sp && sp < hi;
    if (m) fclose(m);
    printf("the mapping it starts in: %s\n", in ? "ok" : "not the one we are on");
}

static volatile sig_atomic_t g_go;
static void on_usr1(int s) { (void)s; g_go = 1; }

/* A child that burns CPU until it is told to go on, then executes this program
 * again, which says where it is and waits. */
static void child(int up, int down) {
    char c, a1[16], a2[16];
    g_go = 0;
    signal(SIGUSR1, on_usr1);
    if (write(up, "r", 1) != 1) _exit(1);
    for (volatile unsigned long i = 0; !g_go; i++) { }
    if (read(down, &c, 1) != 1) _exit(1);
    snprintf(a1, sizeof a1, "%d", up);
    snprintf(a2, sizeof a2, "%d", down);
    char *av[] = { g_argv[0], "child", a1, a2, "a longer list of arguments", NULL };
    char *ev[] = { "ONE=1", NULL };
    execve("/proc/self/exe", av, ev);
    _exit(1);
}

static int child_again(int up, int down) {
    char c;
    struct where w;
    look_at_self(&w);
    if (write(up, &w, sizeof w) != (ssize_t)sizeof w) return 1;
    return read(down, &c, 1) == 1 ? 7 : 1;
}

static void nap(int ms) {
    struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&t, NULL);
}

#define HELD 20

int main(int argc, char **argv) {
    g_argv = argv;
    if (argc == 5 && !strcmp(argv[1], "child")) return child_again(atoi(argv[2]), atoi(argv[3]));
    setvbuf(stdout, NULL, _IONBF, 0);
    look_at_self(&me);
    every_name("the main thread's");
    pthread_t t;
    if (pthread_create(&t, NULL, second, NULL) == 0) pthread_join(t, NULL);
    the_stack();

    /* Our own times, through a descriptor opened before. */
    unsigned long f[53], g[53];
    char b[64], b2[64], nm[64];
    int fd = open("/proc/self/stat", O_RDONLY | O_CLOEXEC);
    line_of(fd, f);
    for (int i = 0; i < 20000; i++) {
        for (volatile int j = 0; j < 20000; j++) { }
        if (line_of(fd, g) == 52 && g[14] + g[15] >= f[14] + f[15] + 5) break;
    }
    off_t at = lseek(fd, 0, SEEK_CUR);
    printf("our times, read again: %s, offset %ld\n",
           g[14] + g[15] >= f[14] + f[15] + 5 && names(g, &me) ? "ok" : "as they were", (long)at);
    close(fd);

    int up[2], down[2], fds[HELD];
    char c;
    if (pipe(up) || pipe(down)) return 1;
    pid_t kid = fork();
    if (kid == 0) child(up[1], down[0]);
    if (read(up[0], &c, 1) != 1) return 1;
    snprintf(nm, sizeof nm, "/proc/%d/stat", (int)kid);
    unsigned long t0[HELD];
    int open_ok = 0, moved = 0;
    for (int i = 0; i < HELD; i++) {
        fds[i] = open(nm, O_RDONLY | O_CLOEXEC);
        open_ok += fds[i] >= 0 && line_of(fds[i], f) == 52;
        t0[i] = f[14] + f[15];
        if (i == 0) say("a child's", names(f, &me), f, &me);
    }
    int up_fd = open("/proc/uptime", O_RDONLY | O_CLOEXEC);
    memset(b, 0, sizeof b);
    memset(b2, 0, sizeof b2);
    if (up_fd >= 0 && pread(up_fd, b, sizeof b - 1, 0) <= 0) b[0] = 0;
    for (int i = 0; i < 400; i++) {
        nap(50);
        if (line_of(fds[0], f) == 52 && f[14] + f[15] >= t0[HELD - 1] + 5) break;
    }
    for (int i = 0; i < HELD; i++) moved += line_of(fds[i], f) == 52 && f[14] + f[15] >= t0[i] + 5;
    printf("its times in %d held open: %d go on\n", open_ok, moved);
    if (up_fd >= 0 && pread(up_fd, b2, sizeof b2 - 1, 0) <= 0) b2[0] = 0;
    printf("the uptime beside them: %s\n", b[0] && b2[0] && strcmp(b, b2) ? "goes on" : "stands still");

    struct where w;
    memset(&w, 0, sizeof w);
    kill(kid, SIGUSR1);
    if (write(down[1], "x", 1) != 1 || read(up[0], &w, sizeof w) != (ssize_t)sizeof w) return 1;
    line_of(fds[0], f);
    say("the next program's, in the same", names(f, &w), f, &w);

    if (write(down[1], "x", 1) != 1) return 1;
    siginfo_t si;
    waitid(P_PID, (id_t)kid, &si, WEXITED | WNOWAIT);
    int n = line_of(fds[0], f);
    printf("a zombie's: %d fields, state %c, stack %lx, exit code %lx\n", n, (char)f[3], f[28], f[52]);
    int st;
    waitpid(kid, &st, 0);
    int gone = 0;
    for (int i = 0; i < HELD; i++) gone += line_of(fds[i], f) == -ESRCH;
    printf("once it is gone: %d say ESRCH, the name %s\n", gone,
           open(nm, O_RDONLY) < 0 && errno == ENOENT ? "ENOENT" : "is there");
    return 0;
}
