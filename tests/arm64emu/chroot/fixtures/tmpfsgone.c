/* tmpfsgone DIR BASE [STEP MS] -- what is left on the host of an emulated tmpfs that was
 * unmounted, for a guest that can see the host's BASE, where the directories
 * behind such mounts are (path.c, "when a tmpfs goes").
 *
 * A directory goes when its tmpfs is mounted nowhere and nobody is in it: it
 * used to stay until the session's end. So each part unmounts one that somebody
 * still has -- by a working directory, a descriptor, a mount of something in
 * it, a mount namespace -- and asks twice: is it there while they have it, the
 * file in it with it, and is it gone when they have let go, by whatever way.
 *
 * With STEP it plays what can happen in the middle of that step, which the
 * emulator is held up in for MS milliseconds (ARM64EMU_TMPFS_DELAY=STEP:MS): a
 * name looked up, a mount made, a namespace copied, the users looked for, each
 * while the tmpfs is unmounted. The directory mounted over has the same files,
 * so a name is there at every moment, in the one or the other; a tmpfs removed
 * too soon is a name that is not.
 *
 * Self-checking: qemu-user makes real mounts, which it needs root for. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char *dir, *base;
static pid_t first;            /* the session's, whose pid names its directory */
static char mnt[4096], file[4200], two[4096], twofile[4200];

static void die(const char *what) { perror(what); exit(2); }

/* How many directories this session has there. */
static int left(void) {
    int n = 0;
    DIR *d = opendir(base);
    struct dirent *e, *f;
    if (!d) die(base);
    while ((e = readdir(d))) {
        unsigned uid, pid;
        char p[4400];
        if (sscanf(e->d_name, "arm64emu-tmpfs.%u.%u", &uid, &pid) != 2 ||
            pid != (unsigned)first) continue;
        snprintf(p, sizeof p, "%s/%s", base, e->d_name);
        DIR *s = opendir(p);
        if (!s) continue;
        while ((f = readdir(s))) n += strcmp(f->d_name, ".") && strcmp(f->d_name, "..");
        closedir(s);
    }
    closedir(d);
    return n;
}

static void put(const char *name, const char *what) {
    int fd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || write(fd, what, strlen(what)) < 0) die(name);
    close(fd);
}

/* The first byte of a file, or '-' and why there is none. */
static char get(int at, const char *name) {
    char c = '-';
    int fd = openat(at, name, O_RDONLY);
    if (fd < 0) return '-';
    if (read(fd, &c, 1) != 1) c = '-';
    close(fd);
    return c;
}

static void tmpfs(void) {
    char d[4200];
    if (mount("none", mnt, "tmpfs", 0, NULL) != 0) die("mount");
    snprintf(d, sizeof d, "%s/d", mnt);
    if (mkdir(d, 0755) != 0) die(d);
    put(file, "T");
    strcat(d, "/f");
    put(d, "T");
}
static void gone(const char *dir) {
    if (umount2(dir, MNT_DETACH) != 0) die("umount2");
}

/* One part's answer: the file by what its user still has, the directories then
 * and the directories now. */
static char was_c;
static int was_n;
static void held(char c) { was_c = c; was_n = left(); }
static void said(const char *what) {
    printf("%s: %c %d, then %d\n", what, was_c, was_n, left());
    fflush(stdout);
}

static int reap(pid_t p) {
    int st;
    if (waitpid(p, &st, 0) != p) die("waitpid");
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

/* A child in a state of its own: it has said so when this returns, and ends
 * (or not: `go` unread) when the other end is closed. */
static int say[2], go[2];
static pid_t child(unsigned long flags) {
    if (pipe(say) != 0 || pipe(go) != 0) die("pipe");
    pid_t p = (pid_t)syscall(SYS_clone, flags | SIGCHLD, 0, 0, 0, 0);
    if (p < 0) die("clone");
    if (p == 0) { close(say[0]); close(go[1]); alarm(60); }
    else { close(say[1]); close(go[0]); }
    return p;
}
static void ready(void) { if (write(say[1], "r", 1) != 1) _exit(3); }
static void hold(void) { char c; while (read(go[0], &c, 1) < 0 && errno == EINTR) ; }
static char child_says(void) { char c = '-'; if (read(say[0], &c, 1) != 1) c = '-'; return c; }
static void child_go(void) { close(go[1]); close(say[0]); }

static void uses(void) {
    tmpfs();
    held(get(AT_FDCWD, file));
    gone(mnt);
    said("mounted");

    tmpfs();
    if (chdir(mnt) != 0) die("chdir");
    gone(mnt);
    put("late", "L");
    held(get(AT_FDCWD, "late"));
    if (chdir("/") != 0) die("chdir");
    said("a working directory, changed");

    tmpfs();
    int out = open(dir, O_RDONLY | O_DIRECTORY);   /* not "/", which an Android
                                                    * app may not open */
    if (out < 0) die(dir);
    if (chdir(mnt) != 0) die("chdir");
    gone(mnt);
    held(get(AT_FDCWD, "f"));
    if (fchdir(out) != 0) die("fchdir");
    said("a working directory, changed by descriptor");

    tmpfs();
    int fd = open(mnt, O_RDONLY | O_DIRECTORY);
    gone(mnt);
    held(get(fd, "f"));
    close(fd);
    said("a descriptor, closed");

    tmpfs();
    fd = open(file, O_RDONLY);
    gone(mnt);
    char c = '-';
    if (read(fd, &c, 1) != 1) c = '-';
    held(c);
    if (dup2(out, fd) != fd) die("dup2");
    close(fd);
    said("a file's descriptor, replaced");
    close(out);

    /* Its last use is a descriptor that an execve closes. */
    tmpfs();
    pid_t p = child(0);
    if (p == 0) {
        fd = open(mnt, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        ready();
        hold();
        execl("/proc/self/exe", "tmpfsgone", "left", base, (char *)NULL);
        _exit(9);
    }
    child_says();
    gone(mnt);
    held('T');
    char pid[16];
    snprintf(pid, sizeof pid, "%d", (int)first);
    child_go();
    int r = reap(p);
    printf("a descriptor, closed by an execve: %d, then %d\n", was_n, r);

    tmpfs();
    p = child(0);
    if (p == 0) {
        if (chdir(mnt) != 0) _exit(3);
        ready();
        hold();
        _exit(get(AT_FDCWD, "d/f") == 'T' ? 0 : 1);
    }
    child_says();
    gone(mnt);
    held('T');
    child_go();
    if (reap(p) != 0) was_c = '-';
    said("another's working directory, ended");

    tmpfs();
    p = child(0);
    if (p == 0) { if (chdir(mnt) != 0) _exit(3); ready(); hold(); _exit(0); }
    child_says();
    gone(mnt);
    held('T');
    kill(p, SIGKILL);
    reap(p);
    child_go();
    said("another's working directory, killed");

    /* One that was killed and not waited for has nothing, and is no reason to
     * keep what others unmount. */
    p = child(0);
    if (p == 0) { ready(); hold(); _exit(0); }
    child_says();
    kill(p, SIGKILL);
    siginfo_t si;
    if (waitid(P_PID, (id_t)p, &si, WEXITED | WNOWAIT) != 0) die("waitid");
    tmpfs();
    held(get(AT_FDCWD, file));
    gone(mnt);
    said("beside a zombie");
    reap(p);
    child_go();

    /* Two that have it, and end at the same time. */
    tmpfs();
    p = child(0);
    if (p == 0) {
        if (chdir(mnt) != 0) _exit(3);
        pid_t q = fork();
        ready();
        hold();
        if (q == 0) _exit(0);
        int st;
        waitpid(q, &st, 0);
        _exit(0);
    }
    child_says(); child_says();
    gone(mnt);
    held('T');
    child_go();
    reap(p);
    said("two working directories, ended");

    tmpfs();
    char sub[4200];
    snprintf(sub, sizeof sub, "%s/d", mnt);
    if (mount(sub, two, NULL, MS_BIND, NULL) != 0) die("bind");
    gone(mnt);
    held(get(AT_FDCWD, twofile));
    gone(two);
    said("a mount of a directory in it");
}

static void namespaces(void) {
    tmpfs();
    pid_t p = child(CLONE_NEWNS);
    if (p == 0) { ready(); hold(); _exit(get(AT_FDCWD, file) == 'T' ? 0 : 1); }
    child_says();
    gone(mnt);
    held('T');
    child_go();
    if (reap(p) != 0) was_c = '-';
    said("a namespace with a copy, over");

    tmpfs();
    p = child(CLONE_NEWNS);
    if (p == 0) { ready(); hold(); gone(mnt); ready(); pause(); _exit(0); }
    child_says();
    gone(mnt);
    held('T');
    close(go[1]);
    child_says();
    said("a namespace with a copy, unmounted there");
    kill(p, SIGKILL);
    reap(p);
    close(say[0]);

    pid_t *inner = mmap(NULL, sizeof *inner, PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (inner == MAP_FAILED) die("mmap");
    for (int killed = 0; killed < 2; killed++) {
        p = child(0);
        if (p == 0) {
            if (unshare(CLONE_NEWNS) != 0) _exit(3);
            tmpfs();
            pid_t q = fork();      /* ...which is in it as well */
            if (q == 0) { hold(); _exit(0); }
            *inner = q;
            ready();
            hold();
            if (killed) { kill(q, SIGKILL); kill(getpid(), SIGKILL); }
            int st;
            waitpid(q, &st, 0);
            _exit(0);
        }
        child_says();
        held('T');
        child_go();
        reap(p);
        if (killed) {
            /* The namespace's last is the other one, no child of ours, and may
             * have been dying yet when the first was reaped. Once it has gone
             * the next child reaped, whoever it is, is what notices. */
            for (int i = 0; i < 5000 && kill(*inner, 0) == 0; i++) usleep(1000);
            if ((p = fork()) == 0) _exit(0);
            reap(p);
        }
        said(killed ? "a namespace's own, killed" : "a namespace's own, over");
    }

    /* One after another, more than there are tables for at once. */
    int most = 0, bad = 0;
    for (int i = 0; i < 70; i++) {
        p = child(CLONE_NEWNS);
        if (p == 0) { tmpfs(); ready(); hold(); _exit(get(AT_FDCWD, file) == 'T' ? 0 : 1); }
        child_says();
        int n = left();
        if (n > most) most = n;
        child_go();
        bad += reap(p) != 0;
    }
    was_c = bad ? '-' : 'T';
    was_n = most;
    said("70 namespaces in turn");
}

/* One scene each, with the emulator held up in the middle of a step
 * (ARM64EMU_TMPFS_DELAY=STEP:MS, MS = `ms` here) and the tmpfs unmounted there.
 * Whatever wins, the name is there: in the tmpfs (T) or under it (U). */
static int ms;
static void nap(int parts) {     /* so many quarters of the delay */
    struct timespec t = { ms * parts / 4000, (long)(ms * parts / 4 % 1000) * 1000000 };
    while (nanosleep(&t, &t) != 0 && errno == EINTR) ;
}
static void raced(const char *what, int ok) {
    printf("%s: %s, %d left\n", what, ok ? "there" : "missing", left());
}

/* A name looked up, the tmpfs gone before its directory is opened. */
static void lookup(void) {
    for (int k = 0; k < 2; k++) {
        tmpfs();
        pid_t p = child(0);
        if (p == 0) { nap(4); gone(mnt); _exit(0); }   /* held up itself: gone at 8 */
        nap(6);
        struct stat st;
        int ok = k ? stat(file, &st) == 0 : get(AT_FDCWD, file) != '-';
        reap(p);
        child_go();
        raced(k ? "a stat" : "an open", ok);
    }
}

/* A mount of a directory in it, gone before that is in the table. */
static void mounted(void) {
    char sub[4200];
    tmpfs();
    snprintf(sub, sizeof sub, "%s/d", mnt);
    pid_t p = child(0);
    if (p == 0) { nap(2); gone(mnt); _exit(0); }
    int ok = mount(sub, two, NULL, MS_BIND, NULL) == 0;
    reap(p);
    child_go();
    ok = ok && get(AT_FDCWD, twofile) != '-';
    gone(two);
    raced("a mount made of it", ok);
}

/* A mount namespace, gone between the entry read and its copy. */
static void copied(void) {
    tmpfs();
    pid_t p = child(CLONE_NEWNS);
    if (p == 0) { ready(); hold(); _exit(get(AT_FDCWD, file) == '-'); }
    nap(2);
    gone(mnt);
    child_says();
    child_go();
    raced("a namespace copied", reap(p) == 0);
}

/* The look for who uses it takes one process after another. */
static void looked(void) {
    /* A descriptor that passes to a child whose place has been looked at, and
     * is given up by its owner, who closes it or is killed, before its own is.
     * The places are the registry's: the child takes the one `gap` leaves. */
    for (int killed = 0; killed < 2; killed++) {
        int there[2];
        pid_t gap = fork();
        if (gap == 0) _exit(0);
        tmpfs();
        if (pipe(there) != 0) die("pipe");
        pid_t p = child(0);
        if (p == 0) {
            int fd = open(mnt, O_RDONLY | O_DIRECTORY);
            ready();
            hold();
            nap(6);            /* this one's place comes at 8, the free one at 4 */
            if (fork() == 0) {
                nap(24);
                char c = get(fd, "f");
                _exit(write(there[1], &c, 1) != 1);
            }
            if (killed) kill(getpid(), SIGKILL);
            close(fd);
            _exit(0);
        }
        close(there[1]);
        child_says();
        reap(gap);
        child_go();
        gone(mnt);
        char c = '-', end;
        if (read(there[0], &c, 1) != 1) c = '-';
        reap(p);
        /* The child has gone when nobody can write any more; it is not ours to
         * wait for, and its place is the next round's. */
        while (read(there[0], &end, 1) > 0) ;
        close(there[0]);
        nap(4);
        printf("a descriptor passed on by one that %s: %s\n",
               killed ? "is killed" : "closes it", c == 'T' ? "there" : "missing");
    }

    /* A mount that becomes a descriptor: opened when its owner has been looked
     * at, unmounted before the tables are. What is looked for is another. */
    tmpfs();
    pid_t p = child(0);
    if (p == 0) {
        if (mount("none", two, "tmpfs", 0, NULL) != 0) _exit(3);
        ready();
        gone(two);
        _exit(0);
    }
    child_says();
    nap(9);                    /* two processes, then the tables, at 12 */
    int fd = open(mnt, O_RDONLY | O_DIRECTORY);
    gone(mnt);
    reap(p);
    child_go();
    int ok = get(fd, "f") == 'T';
    close(fd);
    raced("a mount that became a descriptor", ok);
}

/* More at once than there are tables for: nothing is removed from then on, and
 * nothing is missing. */
static void many(void) {
    enum { N = 40 };
    pid_t p[N];
    int g[N], s[N], bad = 0;
    for (int i = 0; i < N; i++) {
        p[i] = child(CLONE_NEWNS);
        if (p[i] == 0) {
            for (int k = 0; k < i; k++) { close(g[k]); close(s[k]); }
            tmpfs();
            ready();
            hold();
            _exit(get(AT_FDCWD, file) != 'T');
        }
        child_says();
        g[i] = go[1];
        s[i] = say[0];
    }
    tmpfs();
    gone(mnt);
    for (int i = N; i--; ) { close(g[i]); close(s[i]); bad += reap(p[i]) != 0; }
    printf("%d namespaces at once: %d missing\n", N, bad);
}

int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "left")) {   /* uses(), past its execve */
        base = argv[2];
        first = getppid();
        return left();
    }
    if (argc < 3) return 2;
    setvbuf(stdout, NULL, _IOLBF, 0);
    dir = argv[1];
    base = argv[2];
    first = getpid();
    snprintf(mnt, sizeof mnt, "%s/mnt", argv[1]);
    snprintf(file, sizeof file, "%s/f", mnt);
    snprintf(two, sizeof two, "%s/two", argv[1]);
    snprintf(twofile, sizeof twofile, "%s/f", two);
    mkdir(mnt, 0755);
    mkdir(two, 0755);
    put(file, "U");
    put(twofile, "U");
    char d[4200];
    snprintf(d, sizeof d, "%s/d", mnt);
    mkdir(d, 0755);
    strcat(d, "/f");
    put(d, "U");
    printf("session %d\n", (int)first);
    if (argc > 4) {
        ms = atoi(argv[4]);
        if (!strcmp(argv[3], "lookup")) lookup();
        else if (!strcmp(argv[3], "mount")) mounted();
        else if (!strcmp(argv[3], "copy")) copied();
        else looked();
        return 0;
    }
    uses();
    namespaces();
    many();
    return 0;
}
