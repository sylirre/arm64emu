/* A main thread that has ended, with exit(2), while another of its process runs
 * on is a zombie -- its group's leader, which the kernel keeps until the last
 * thread is gone -- and /proc shows it as one to everybody, its own process
 * included, for which /proc/self leads to it whichever thread asks. State Z,
 * no sizes, an empty cmdline and maps, no descriptors, no exe, cwd or root,
 * no mounts, and the files only their owner may open are root's (EACCES). It
 * can be signalled and has its process group, it cannot be attached to, and
 * its memory cannot be read by its pid. What /proc has of the thread that runs
 * on -- /proc/thread-self, /proc/<tid>, task/<tid> -- is a live thread's.
 *
 * The emulator parks the host's thread instead of ending it (sys_proc.c,
 * leader_park: an execve of another thread's lands on it), and showed the
 * parked thread: asleep, with all its process has. A program that waits for
 * such a thread to be a zombie waited for ever -- the native tier's execve,
 * when that ran inside the emulator.
 *
 * WANTS-SCRATCH: the file whose descriptor and directory are looked at is made
 * in $TMPDIR.
 *
 * NEEDS-HOST-SYSCALL: self-stat
 *
 * Self-checking: every line was taken from a native kernel running this
 * program built for the host. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CODE 3                  /* what the main thread ends with */

static int word;                /* read with process_vm_readv */

static void nap(int ms) {
    struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };
    while (nanosleep(&t, &t) && errno == EINTR) ;
}

static const char *why(long r) { return r < 0 ? strerror(errno) : "ok"; }

/* A whole file; its length, or -1 with *at saying what failed. */
static ssize_t slurp(const char *dir, const char *f, char *b, size_t cap, const char **at) {
    char p[160];
    snprintf(p, sizeof p, "%s/%s", dir, f);
    *at = "open";
    int fd = open(p, O_RDONLY);
    if (fd < 0) return -1;
    *at = "read";
    ssize_t n = read(fd, b, cap - 1);
    int e = errno;
    close(fd);
    errno = e;
    if (n >= 0) b[n] = 0;
    return n;
}

/* The value of a line of status, "-" for a line that is not there. */
static const char *line(const char *b, const char *key, char *out, size_t cap) {
    char k[32];
    snprintf(k, sizeof k, "\n%s:", key);
    const char *s = strstr(b, k);
    if (!s) return "-";
    s += strlen(k);
    while (*s == ' ' || *s == '\t') s++;
    size_t n = strcspn(s, "\n");
    snprintf(out, cap, "%.*s", (int)n, s);
    return out;
}

static char state(const char *dir) {
    char b[8192], v[32];
    const char *at;
    if (slurp(dir, "status", b, sizeof b, &at) < 0) return '?';
    return line(b, "State", v, sizeof v)[0];
}

/* How many entries a directory has. */
static void entries(const char *dir, const char *f) {
    char p[160];
    snprintf(p, sizeof p, "%s/%s", dir, f);
    DIR *d = opendir(p);
    if (!d) { printf("  %s/: %s\n", f, strerror(errno)); return; }
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d))) n += e->d_name[0] != '.';
    closedir(d);
    printf("  %s/: %d entries\n", f, n);
}

static void look(const char *who, const char *dir, int calls) {
    static const char *const files[] = {
        "cmdline", "environ", "auxv", "maps", "smaps", "smaps_rollup", "mem",
        "pagemap", "personality", "mounts", "mountinfo", NULL
    };
    static const char *const links[] = { "exe", "cwd", "root", "fd/0", "ns/mnt", NULL };
    char b[8192], p[160], s1[64], s2[64], s3[64], s4[64], s5[64];
    const char *at;
    struct stat st;
    printf("%s:\n", who);

    ssize_t n = slurp(dir, "status", b, sizeof b, &at);
    if (n < 0) printf("  status: %s %s\n", at, strerror(errno));
    else printf("  status: %s, Threads %s, FDSize %s, Umask %s, VmSize %s, VmRSS %s\n",
                line(b, "State", s1, sizeof s1), line(b, "Threads", s2, sizeof s2),
                line(b, "FDSize", s3, sizeof s3), line(b, "Umask", s4, sizeof s4),
                line(b, "VmSize", s5, sizeof s5), line(b, "VmRSS", s5, sizeof s5));
    n = slurp(dir, "stat", b, sizeof b, &at);
    if (n < 0) printf("  stat: %s %s\n", at, strerror(errno));
    else {
        /* the fields past the name, which is in parentheses */
        char *f[60], *save = NULL, *r = strrchr(b, ')');
        int nf = 0;
        for (char *t = strtok_r(r ? r + 1 : b, " \n", &save); t && nf < 60;
             t = strtok_r(NULL, " \n", &save))
            f[nf++] = t;
#define F(i) (nf > (i) - 3 ? f[(i) - 3] : "?")
        printf("  stat: %s, threads %s, vsize %s, rss %s, code %s, stack %s, brk %s, exit code %s\n",
               F(3), F(20), F(23), F(24), F(26), F(28), F(47), F(52));
    }
    n = slurp(dir, "statm", b, sizeof b, &at);
    printf("  statm: %s", n < 0 ? "?\n" : b);
    for (int i = 0; files[i]; i++) {
        n = slurp(dir, files[i], b, sizeof b, &at);
        if (n < 0) printf("  %s: %s %s\n", files[i], at, strerror(errno));
        else printf("  %s: %zd bytes\n", files[i], n);
    }
    for (int i = 0; links[i]; i++) {
        snprintf(p, sizeof p, "%s/%s", dir, links[i]);
        long l = readlink(p, b, sizeof b);
        printf("  %s: readlink %s", links[i], why(l));
        printf(", stat %s", why(stat(p, &st)));
        int fd = open(p, O_RDONLY);
        printf(", open %s\n", why(fd));
        if (fd >= 0) close(fd);
    }
    entries(dir, "task");
    entries(dir, "fd");
    entries(dir, "fdinfo");
    /* Whose they are: what only its owner may open is root's. */
    snprintf(p, sizeof p, "%s/environ", dir);
    printf("  environ: %s", stat(p, &st) ? strerror(errno) : st.st_uid ? "not root's" : "root's");
    printf(", access %s\n", why(access(p, R_OK)));
    printf("  the directory: %s, access %s\n",
           stat(dir, &st) ? strerror(errno) : st.st_uid == geteuid() ? "ours" : "not ours",
           why(access(dir, R_OK)));
    if (!calls) return;

    pid_t pid = atoi(dir + 6);
    int ws;
    printf("  kill %s", why(kill(pid, 0)));
    printf(", tgkill %s", why(syscall(SYS_tgkill, pid, pid, 0)));
    printf(", getpgid %s", getpgid(pid) == getpgid(0) ? "ours" : why(-1));
    printf(", waitpid %d\n", (int)waitpid(pid, &ws, WNOHANG));
    printf("  attach %s", why(ptrace(PTRACE_ATTACH, pid, 0, 0)));
    printf(", seize %s\n", why(ptrace(PTRACE_SEIZE, pid, 0, 0)));
}

/* The thread that runs on: what is said of it stays a live thread's. */
static void living(const char *who, const char *dir, int own) {
    char b[8192], p[160], s1[64], s2[64];
    const char *at;
    struct stat st;
    ssize_t n = slurp(dir, "status", b, sizeof b, &at);
    printf("%s: %s, VmSize %s", who,
           n < 0 ? strerror(errno) : line(b, "State", s1, sizeof s1)[0] == 'Z' ? "a zombie" : "alive",
           n < 0 || line(b, "VmSize", s2, sizeof s2)[0] == '-' ? "missing" : "there");
    n = slurp(dir, "cmdline", b, sizeof b, &at);
    printf(", cmdline %s", n > 0 ? "there" : n ? strerror(errno) : "empty");
    snprintf(p, sizeof p, "%s/exe", dir);
    printf(", exe %s", why(readlink(p, b, sizeof b)));
    snprintf(p, sizeof p, "%s/cwd", dir);
    printf(", cwd %s", why(stat(p, &st)));
    snprintf(p, sizeof p, "%s/fd/0", dir);
    printf(", fd/0 %s", why(readlink(p, b, sizeof b)));
    if (own) {
        n = slurp(dir, "maps", b, sizeof b, &at);
        printf(", maps %s", n > 0 ? "there" : n ? strerror(errno) : "empty");
    }
    printf("\n");
}

static int go[2], done[2];

static void *runs_on(void *a) {
    char c, d[64];
    (void)a;
    pid_t pid = getpid(), tid = (pid_t)syscall(SYS_gettid);
    snprintf(d, sizeof d, "/proc/%d/task/%d", (int)pid, (int)pid);
    /* A zombie once it says so: it is told of as gone (a join would return)
     * a moment earlier. */
    for (int i = 0; i < 400 && state(d) != 'Z'; i++) nap(5);

    look("/proc/self, to another thread", "/proc/self", 0);
    look("its task directory, to another thread", d, 0);
    struct iovec l = { &(int){ 0 }, sizeof(int) }, r = { &word, sizeof word };
    printf("  memory by the pid: %s\n", why(process_vm_readv(pid, &l, 1, &r, 1, 0)));
    int fd = open("/proc/mounts", O_RDONLY);
    printf("  /proc/mounts: %s\n", why(fd));
    if (fd >= 0) close(fd);
    living("/proc/thread-self", "/proc/thread-self", 1);
    snprintf(d, sizeof d, "/proc/%d", (int)tid);
    living("/proc/<tid>", d, 1);

    /* ...and to the parent, which says when it is done. */
    if (write(done[1], &tid, sizeof tid) != sizeof tid || read(go[0], &c, 1) != 1) _exit(9);
    _exit(0);
    return NULL;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *t = getenv("TMPDIR");
    char f[256];
    snprintf(f, sizeof f, "%s/mainzombie.%d", t ? t : "/tmp", (int)getpid());
    int fd = open(f, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (fd < 0 || dup2(fd, 0) != 0) { printf("no scratch file: %s\n", strerror(errno)); return 1; }
    if (fd) close(fd);
    unlink(f);
    if (pipe(go) || pipe(done)) return 1;
    pid_t k = fork();
    if (k == 0) {
        pthread_t th;
        if (pthread_create(&th, NULL, runs_on, NULL)) _exit(8);
        syscall(SYS_exit, CODE);
    }
    close(done[1]);
    pid_t tid = 0;
    int st = -1;
    if (read(done[0], &tid, sizeof tid) == sizeof tid) {
        char d[64];
        snprintf(d, sizeof d, "/proc/%d", (int)k);
        look("/proc/<pid>, to its parent", d, 1);
        snprintf(d, sizeof d, "/proc/%d/task/%d", (int)k, (int)tid);
        living("its other thread's task directory, to its parent", d, 0);
        if (write(go[1], "", 1) != 1) return 1;
    }
    pid_t w = waitpid(k, &st, 0);
    printf("waited: %d, status %x\n", w == k, (unsigned)st);
    printf("done\n");
    return 0;
}
