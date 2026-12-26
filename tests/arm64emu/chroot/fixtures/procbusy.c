/* What /proc says of a process that is changing it at that very moment.
 *
 * A kernel answers out of the process itself. Both of the emulator's tiers
 * answer for another process out of a registry instead, where each process
 * writes its own entry: the directory it changes to, the program it runs, what
 * a child of its fork begins with. A reader that comes in the middle of a write
 * has to wait for its end, and a busy machine may take the writer's CPU away
 * right there. The readers looked again a few times without a pause and gave
 * up: the emulator's then served a stat file with nothing in it, or its own
 * sizes for the guest's, and the native tier's the host's name for the
 * directory. Two threads that changed the directory at once could leave the
 * one's in the entry and the process in the other's, and a parent killed in
 * the middle of its child's entry left that locked for the child's life.
 *
 * The suites run this with every write held as well
 * (ARM64EMU_PROCTAB_WRITE_DELAY), which is what a busy machine does to one now
 * and then. Self-checking: a kernel gives each of these answers. WANTS-SCRATCH:
 * a directory for its own. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define LOOKS  48
#define ROUNDS 40
#define KILLS  13

static char top[PATH_MAX], self[PATH_MAX];
static char cmd[1024], mine[2048];      /* our own command line, and stat line */
static ssize_t cmdlen;

static ssize_t slurp(int pid, const char *what, char *b, size_t n) {
    char p[64];
    snprintf(p, sizeof p, "/proc/%d/%s", pid, what);
    int fd = open(p, O_RDONLY);
    if (fd < 0) return -errno;
    ssize_t r = read(fd, b, n - 1);
    if (r < 0) r = -errno;
    close(fd);
    b[r > 0 ? r : 0] = 0;
    return r;
}

/* What link `what` names, below the directory of ours where it is there. */
static const char *link_of(int pid, const char *what) {
    static char b[PATH_MAX];
    char p[64];
    snprintf(p, sizeof p, "/proc/%d/%s", pid, what);
    ssize_t n = readlink(p, b, sizeof b - 1);
    if (n < 0) return strerror(errno);
    b[n] = 0;
    size_t l = strlen(top);
    return !strncmp(b, top, l) && b[l] == '/' ? b + l + 1 : b;
}

/* Field `f` of a stat line, counted from 1; 0 where there is none. */
static unsigned long long field(const char *line, int f) {
    const char *p = strrchr(line, ')');
    for (int i = 2; p && i < f; i++) p = strchr(p + 1, ' ');
    return p ? strtoull(p + 1, NULL, 10) : 0;
}

/* Is what file number `k` says of `pid`, a copy of us, right? A line of what it
 * said in `why` where it is not. Its program, its stack and its arguments are
 * where ours are, and it has no more memory than we have, but for a thread's
 * stack or two. */
static int right(int k, int pid, char *why, size_t n) {
    static const char *const file[] = { "cwd", "exe", "cmdline", "stat", "statm", "status" };
    char b[8192];
    const char *f = file[k];
    if (k < 2) {
        const char *l = link_of(pid, f);
        snprintf(why, n, "%s: %s", f, l);
        return k ? !strcmp(l, self) : !strcmp(l, "one") || !strcmp(l, "two");
    }
    ssize_t r = slurp(pid, f, b, sizeof b);
    snprintf(why, n, "%s: %zd bytes: %.300s", f, r, b);
    if (r <= 0) return 0;
    unsigned long long most = field(mine, 23) + (64 << 20), size;
    if (k == 2) return r == cmdlen && !memcmp(b, cmd, (size_t)r);
    if (k == 3) {
        static const int same[] = { 26, 27, 28, 48, 49, 50, 51 };
        for (size_t i = 0; i < sizeof same / sizeof *same; i++)
            if (field(b, same[i]) != field(mine, same[i])) return 0;
        size = field(b, 23);
        return atoi(b) == pid && size && size < most;
    }
    if (k == 4) return sscanf(b, "%llu", &size) == 1 && size && size * 4096 < most;
    const char *vm = strstr(b, "\nVmSize:"), *id = strstr(b, "\nPid:");
    snprintf(why, n, "status: %.40s", vm ? vm + 1 : "no VmSize");
    return vm && id && atoi(id + 5) == pid && sscanf(vm + 8, "%llu", &size) == 1 &&
           size && size * 1024 < most;
}

static void look(int k, int pid, int *bad) {
    char why[512];
    if (!right(k, pid, why, sizeof why) && !(*bad)++) printf("%s\n", why);
}

static int up[2], down[2];              /* the child's word to us, ours to it */
static int said(void) { int v; return read(up[0], &v, sizeof v) == sizeof v ? v : 0; }
static void say(int v) { if (write(up[1], &v, sizeof v) != sizeof v) _exit(3); }
static void wait_go(void) { char c; if (read(down[0], &c, 1) != 1) _exit(3); }
static void go(void) { if (write(down[1], "", 1) != 1) exit(3); }
static void pipes(void) { if (pipe(up) || pipe(down)) exit(2); }
static int child(void) {                /* the child's half of a fork: 0 */
    int pid = fork();
    if (pid < 0) exit(4);
    if (!pid) { close(up[0]); close(down[1]); }
    return pid;
}
static void unpipe(void) { close(up[0]); close(up[1]); close(down[0]); close(down[1]); }

/* A child that says when it is about to change its directory, and is looked at
 * just then. */
static void at_work(void) {
    volatile int *step = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                              MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (step == MAP_FAILED) exit(2);
    pipes();
    int pid = child(), bad = 0;
    if (!pid) {
        for (int i = 0;; i ^= 1) {
            usleep(3000);
            ++*step;
            if (chdir(i ? "../one" : "../two")) _exit(5);
        }
    }
    for (int i = 0; i < LOOKS; i++) {
        for (int was = *step; *step == was; ) usleep(100);
        usleep(i % 4 * 500);
        look(i % 6, pid, &bad);
    }
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    unpipe();
    printf("looked at as it changes its directory: %d wrong of %d\n", bad, LOOKS);
}

static pthread_barrier_t gate;
static void *mover(void *a) {
    char to[16];
    for (int i = 0;; i++) {
        pthread_barrier_wait(&gate);
        snprintf(to, sizeof to, "../t%d%d", (int)(long)a, i & 1);
        if (chdir(to)) _exit(6);
        pthread_barrier_wait(&gate);
    }
    return NULL;
}

/* Three threads that change it at once: the last one's is where the process is,
 * and what its /proc says. */
static void at_once(void) {
    pipes();
    int pid = child(), bad = 0;
    if (!pid) {
        pthread_t t[2];
        char b[PATH_MAX];
        pthread_barrier_init(&gate, NULL, 3);
        for (long i = 0; i < 2; i++)
            if (pthread_create(&t[i], NULL, mover, (void *)i)) _exit(4);
        for (int i = 0; i < ROUNDS; i++) {
            pthread_barrier_wait(&gate);
            if (chdir(i & 1 ? "../t20" : "../t21")) _exit(6);
            pthread_barrier_wait(&gate);
            if (!getcwd(b, sizeof b)) _exit(6);
            say(atoi(strrchr(b, '/') + 2) + 1);
            wait_go();
        }
        _exit(0);
    }
    for (int i = 0; i < ROUNDS; i++) {
        char in[16];
        int v = said();
        if (!v) exit(3);
        snprintf(in, sizeof in, "t%02d", v - 1);
        const char *l = link_of(pid, "cwd");
        if (strcmp(l, in) && !bad++) printf("in %s: %s\n", in, l);
        go();
    }
    waitpid(pid, NULL, 0);
    unpipe();
    printf("three threads changing it at once: %d wrong of %d\n", bad, ROUNDS);
}

/* A parent killed as it forks: the child it leaves, where it got as far as
 * that, is one like any other. */
static void orphaned(void) {
    int bad = 0;
    for (int i = 0; i < KILLS; i++) {
        pipes();
        int pid = child();
        if (!pid) {
            say(1);
            if (fork()) for (;;) pause();
            say(getpid());
            wait_go();
            if (chdir("../two")) _exit(5);
            say(getpid());
            wait_go();
            _exit(0);
        }
        close(up[1]);
        close(down[0]);
        if (!said()) exit(3);
        usleep((useconds_t)i * 5000);
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        int kid = said();               /* none: it was killed before its fork */
        if (kid) {
            char why[512];
            int was = bad;
            look(0, kid, &bad);
            look(1, kid, &bad);
            look(2, kid, &bad);
            if (kill(kid, 0) && !bad++) printf("kill: %s\n", strerror(errno));
            go();
            if (said() != kid) exit(3);
            snprintf(why, sizeof why, "%s", link_of(kid, "cwd"));
            if (strcmp(why, "two") && !bad++) printf("after its chdir: %s\n", why);
            if (bad > was + 1) bad = was + 1;
            go();
        }
        close(up[0]);
        close(down[1]);
    }
    printf("a parent killed as it forks: %d wrong of %d\n", bad, KILLS);
}

int main(void) {
    static const char *const dir[] = { "one", "two", "t00", "t01", "t10", "t11", "t20", "t21" };
    setvbuf(stdout, NULL, _IONBF, 0);
    alarm(120);                         /* a word that never comes */
    signal(SIGPIPE, SIG_IGN);
    ssize_t n = readlink("/proc/self/exe", self, sizeof self - 1);
    if (n <= 0) return 1;
    self[n] = 0;
    cmdlen = slurp(getpid(), "cmdline", cmd, sizeof cmd);
    if (cmdlen <= 0 || slurp(getpid(), "stat", mine, sizeof mine) <= 0) return 1;
    const char *tmp = getenv("TMPDIR");
    snprintf(top, sizeof top, "%s/procbusy.%d", tmp && *tmp ? tmp : "/tmp", (int)getpid());
    if (mkdir(top, 0755) || chdir(top) || !getcwd(top, sizeof top)) return 2;
    for (size_t i = 0; i < sizeof dir / sizeof *dir; i++)
        if (mkdir(dir[i], 0755)) return 2;
    if (chdir("one")) return 2;

    at_work();
    at_once();
    orphaned();

    if (chdir(top)) return 2;
    for (size_t i = 0; i < sizeof dir / sizeof *dir; i++)
        if (rmdir(dir[i])) return 2;
    if (chdir("/") || rmdir(top)) return 2;
    return 0;
}
