/* The emulator keeps one descriptor of its own for the whole session -- the
 * rootfs, held so that no guest path makes the host walk the rootfs's own
 * host path again (src/arm64emu/chroot/path.c, "the rootfs, held") -- and
 * guest fd == host fd, so it sits in this process's table. None of that may
 * show: whatever number it sits at, this process has to see only the
 * descriptors it opened, and be able to use every number its limit allows.
 *
 * So, with a thread resolving paths the whole time (each answer checked):
 * the limit is raised twice -- once to a number the held descriptor is moved
 * above, once past where it is moved at all -- a descriptor is put at every
 * number from FIRST to TOP with dup3, whichever of them the emulator's was
 * at, and each must land; /proc/self/fd and fdinfo must list exactly what
 * this process holds, a fork child's /proc/<pid>/fd likewise from here, and
 * every other number up to TOP + SPARE must be no descriptor at all (fcntl,
 * fstat, fchdir, an openat from it and close EBADF, its fd link ENOENT);
 * then every one is closed (each close succeeding), and the next open must
 * be the lowest number free. Last, the table is filled again one number at
 * a time -- dup, pipe and open in turn -- past wherever the held descriptor
 * is by then: each call must get exactly the lowest number free, a pipe the
 * two lowest, and the limit must be reached at the limit, EMFILE, with every
 * number below it this process's own. A host whose hard limit has no room
 * for TOP is asked as far as it allows, less ROOM: the emulator's own
 * descriptors live above the guest's limit, and the hard one is not the
 * emulator's to raise, so a guest that takes its limit to the ceiling leaves
 * them nowhere -- the one case docs/arm64emu/chroot/syscalls.md leaves
 * one descriptor tighter than a kernel. A 4096 hard limit (an Android 8
 * phone's) is such a host.
 *
 * Self-checking. Needs a real rootfs, which the harness gives it (a run at
 * "/" holds nothing). */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define FIRST 64     /* below it: the resolving thread's own opens */
#define TOP   4200   /* past every place the held descriptor starts at */
#define SPARE 200
#define ROOM  16     /* kept below the hard limit: the emulator's headroom */

static volatile int stop;
static long bad_reads;
static volatile long reads;
static char want[64];

static void *resolver(void *arg) {
    (void)arg;
    while (!stop) {
        char b[64] = { 0 };
        int fd = open("/etc/alpine-release", O_RDONLY | O_CLOEXEC);
        if (fd < 0 || read(fd, b, sizeof b - 1) < 0 || strcmp(b, want)) bad_reads++;
        if (fd >= 0) close(fd);
        struct stat st;
        if (stat("/bin/busybox", &st) != 0 || !S_ISREG(st.st_mode)) bad_reads++;
        reads++;
    }
    return NULL;
}

/* The numbers listed in `dir` (one of this process's fd directories), into
 * `seen` (TOP + SPARE + 1 flags); how many there were, -1 if it would not
 * open. The listing's own descriptor is `*self`. */
static int list(const char *dir, char *seen, int *self) {
    memset(seen, 0, TOP + SPARE + 1);
    DIR *d = opendir(dir);
    if (!d) return -1;
    if (self) *self = dirfd(d);
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (e->d_name[0] == '.') continue;
        int fd = atoi(e->d_name);
        if (fd >= 0 && fd <= TOP + SPARE) seen[fd] = 1;
        else seen[0] = 2;   /* past anything this process ever held */
        n++;
    }
    closedir(d);
    return n;
}

int main(void) {
    int fdv = open("/etc/alpine-release", O_RDONLY);
    if (fdv < 0 || read(fdv, want, sizeof want - 1) <= 0) { puts("heldfd=no-rootfs"); return 1; }
    close(fdv);

    struct rlimit rl;
    getrlimit(RLIMIT_NOFILE, &rl);
    int top = TOP;
    if (rl.rlim_max != RLIM_INFINITY && (long)rl.rlim_max - ROOM - SPARE - 1 < top)
        top = (int)rl.rlim_max - ROOM - SPARE - 1;
    if (top < FIRST + 16) { puts("heldfd dup=ok list=ok hidden=ok child=ok close=ok lowest=ok paths=ok owed=ok"); return 0; }
    /* Once to a limit the held descriptor is moved above, once past where it
     * is moved at all (both as far as the hard limit allows). */
    rlim_t mid = 2048 < rl.rlim_max ? 2048 : rl.rlim_max;
    rlim_t hi = (rlim_t)top + SPARE + 1;
    struct rlimit r1 = { mid, rl.rlim_max }, r2 = { hi, rl.rlim_max };
    setrlimit(RLIMIT_NOFILE, &r1);
    if (setrlimit(RLIMIT_NOFILE, &r2) != 0) { printf("setrlimit errno=%d\n", errno); return 1; }

    int p[2];
    if (pipe(p) != 0) return 1;
    pthread_t th;
    pthread_create(&th, NULL, resolver, NULL);
    /* The dup3s are for a thread that is at it: they take some 30 ms on a slow
     * phone, and one that had to wait for a CPU came to its first path when
     * they were over. */
    while (!reads) sched_yield();

    int dup_bad = 0;
    for (int n = FIRST; n <= top; n++)
        if (dup3(p[0], n, 0) != n) { if (!dup_bad++) printf("dup3 %d errno=%d\n", n, errno); }

    stop = 1;
    pthread_join(th, NULL);

    /* What this process holds: 0-2, the pipe, FIRST..top. */
    static char held[TOP + SPARE + 1], seen[TOP + SPARE + 1];
    memset(held, 0, sizeof held);
    held[0] = held[1] = held[2] = 1;
    held[p[0]] = held[p[1]] = 1;
    for (int n = FIRST; n <= top; n++) held[n] = 1;

    int list_bad = 0, self = -1;
    const char *dirs[] = { "/proc/self/fd", "/proc/self/fdinfo" };
    for (int k = 0; k < 2; k++) {
        if (list(dirs[k], seen, &self) < 0) { list_bad++; continue; }
        for (int n = 0; n <= top + SPARE; n++)
            if (seen[n] != held[n] && n != self) {
                if (!list_bad++) printf("%s: %d listed=%d held=%d\n", dirs[k], n, seen[n], held[n]);
            }
    }

    /* Every number this process does not hold is not open, to it. */
    int hidden_bad = 0;
    for (int n = 3; n <= top + SPARE; n++) {
        if (held[n]) continue;
        errno = 0;
        int a = fcntl(n, F_GETFD), e = errno;
        char lk[64], t[256];
        snprintf(lk, sizeof lk, "/proc/self/fd/%d", n);
        long rn = readlink(lk, t, sizeof t);
        int le = errno;
        struct stat st;
        errno = 0;
        int sr = fstat(n, &st), se = errno;
        errno = 0;
        int dr = fchdir(n), de = errno;
        errno = 0;
        int orr = openat(n, "etc", O_RDONLY | O_DIRECTORY), oe = errno;
        if (orr >= 0) close(orr);
        errno = 0;
        int cr = close(n), ce = errno;
        if (a != -1 || e != EBADF || rn != -1 || le != ENOENT || sr != -1 || se != EBADF ||
            dr != -1 || de != EBADF || orr != -1 || oe != EBADF || cr != -1 || ce != EBADF) {
            if (!hidden_bad++)
                printf("hidden %d fcntl=%d/%d readlink=%ld/%d fstat=%d/%d fchdir=%d/%d "
                       "openat=%d/%d close=%d/%d\n",
                       n, a, e, rn, le, sr, se, dr, de, orr, oe, cr, ce);
        }
    }

    /* A fork child's table, seen from here: what it inherited, and nothing
     * of the emulator's. */
    int child_bad = 0, go[2];
    if (pipe(go) != 0) return 1;
    held[go[0]] = held[go[1]] = 1;
    pid_t c = fork();
    if (c == 0) { char b; close(go[1]); (void)!read(go[0], &b, 1); _exit(0); }
    char cdir[64];
    snprintf(cdir, sizeof cdir, "/proc/%d/fd", (int)c);
    usleep(100000);   /* past the child's own startup */
    if (list(cdir, seen, NULL) < 0) child_bad++;
    else
        for (int n = 0; n <= top + SPARE; n++)
            if (seen[n] && !held[n]) { if (!child_bad++) printf("child lists %d\n", n); }
    close(go[1]);
    waitpid(c, NULL, 0);
    close(go[0]);
    held[go[0]] = held[go[1]] = 0;

    int close_bad = 0;
    for (int n = FIRST; n <= top; n++)
        if (close(n) != 0) { if (!close_bad++) printf("close %d errno=%d\n", n, errno); }

    /* The lowest number free is the next open's. */
    int lowest = 3;
    while (lowest == p[0] || lowest == p[1]) lowest++;
    int fd = open("/etc/alpine-release", O_RDONLY);
    int lowest_bad = fd != lowest;
    if (lowest_bad) printf("open=%d want=%d\n", fd, lowest);
    char b[64] = { 0 };
    int paths_bad = fd < 0 || read(fd, b, sizeof b - 1) <= 0 || strcmp(b, want) || bad_reads || !reads;
    if (paths_bad) printf("paths reads=%ld bad=%ld\n", reads, bad_reads);
    if (fd >= 0) close(fd);

    /* Every number below the limit, each the lowest free when it is asked
     * for, whichever of them the emulator's descriptor was at. */
    int owed_bad = 0, cap = (int)hi, next = lowest, k = 0;
    while (next < cap && !owed_bad) {
        int kind = k++ % 3, got[2] = { -1, -1 };
        if (kind == 1 && next + 1 < cap) {
            if (pipe(got) != 0 || got[0] != next || got[1] != next + 1) owed_bad = 1;
            next += 2;
        } else {
            got[0] = kind == 2 ? open("/etc/alpine-release", O_RDONLY) : dup(p[0]);
            if (got[0] != next) owed_bad = 1;
            next++;
        }
        if (owed_bad) printf("owed want=%d got=%d,%d errno=%d\n", next - 1, got[0], got[1], errno);
    }
    errno = 0;
    int over = dup(p[0]);
    if (!owed_bad && (over != -1 || errno != EMFILE)) {
        owed_bad = 1;
        printf("owed over=%d errno=%d\n", over, errno);
    }
    if (!owed_bad) {
        /* The listing needs a descriptor of its own: the last number, which
         * it must then be given. */
        close(cap - 1);
        int n = list("/proc/self/fd", seen, &self);
        if (self != cap - 1) { owed_bad = 1; printf("owed listing fd=%d\n", self); }
        for (int i = 0; i < cap && !owed_bad; i++)
            if (!seen[i]) { owed_bad = 1; printf("owed unlisted %d\n", i); }
        if (!owed_bad && n != cap) { owed_bad = 1; printf("owed listed=%d\n", n); }
    }
    for (int i = lowest; i < cap; i++) close(i);
    fd = open("/etc/alpine-release", O_RDONLY);
    memset(b, 0, sizeof b);
    if (fd != lowest || read(fd, b, sizeof b - 1) <= 0 || strcmp(b, want)) {
        if (!owed_bad++) printf("owed after open=%d\n", fd);
    }

    printf("heldfd dup=%s list=%s hidden=%s child=%s close=%s lowest=%s paths=%s owed=%s\n",
           dup_bad ? "BAD" : "ok", list_bad ? "BAD" : "ok", hidden_bad ? "BAD" : "ok",
           child_bad ? "BAD" : "ok", close_bad ? "BAD" : "ok", lowest_bad ? "BAD" : "ok",
           paths_bad ? "BAD" : "ok", owed_bad ? "BAD" : "ok");
    return 0;
}
