/* heldsock: a bound pathname socket's directory is held in the band below the
 * held rootfs's number for the binding's life
 * (src/arm64emu/chroot/native/include/cng/held.h): the address the kernel
 * keeps names it, "/proc/<pid>/fd/<n>/<name>", and a process without the
 * bind's record reads the address back to the guest's name through it.
 *
 *   heldsock <lo> <top> <dir>
 *   heldsock cr      "ok", or "nosys" where the host has no close_range
 *
 * <lo>-<top> is the held range ARM64EMU_NATIVE_DEBUG reports, <dir> a
 * writable directory with a short name. The band is the range but for its
 * top, the rootfs's number, which heldfd asks about; it is left out of the
 * band's questions because a translator below this one may hold a binding's
 * directory of its own there, whose link resolves too -- the emulator tier,
 * which the suite runs this one under off an AArch64 host, places its band
 * from 1024, the top here when the rootfs is not held. One row per
 * question:
 *
 *   own        getsockname answers the name bound, for every socket;
 *   band       the bindings' directories sit in the band: as many numbers of
 *              it as there are bindings resolve their /proc/self/fd link, to
 *              the directory, and no other number of it does;
 *   hidden     every number of the range answers fcntl, dup and close EBADF,
 *              its fdinfo entry is not there, and neither listing has it;
 *   dirfd      a binding's number as the directory of a relative name, and to
 *              fchdir, is EBADF;
 *   child_list a reader forked before the binds (no record of them) lists the
 *              binder's /proc/<pid>/fd without the range;
 *   cross      that reader reads each name back;
 *   long       a name bound relative to a directory too deep for sun_path to
 *              spell reads back to the reader as the address itself, and its
 *              link, read by the reader, names that directory;
 *   exec       a binder that execs keeps its directories held and hidden, and
 *              the reader reads its name back;
 *   sweep      a socket closed, the next bind lets its directory go;
 *   close_range  over the range: the held numbers are not closed ("nosys"
 *              where the host has no close_range: closed one by one);
 *   after_range  the bindings still held, and read back;
 *   gaveup     the guest dup3s a directory of its own onto every number of the
 *              band: the binder still answers its own readback, and the
 *              reader is not told a name in the guest's directory (it gets
 *              the address as it stands -- or the right name, where a
 *              translator below this one still holds its own);
 *   after_gaveup the numbers are the guest's: open, and listed. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_close_range
#define SYS_close_range 436
#endif

#define NSOCK 3
static int lo, top, btop; /* the range, and the band's top: top - 1 */
static char dir[64], other[80], deep[200];
static char names[NSOCK + 1][108];
static int socks[NSOCK + 1];
static int to_rd[2], from_rd[2];

static void put(int fd, const char *s) { (void)!write(fd, s, strlen(s) + 1); }

static int get(int fd, char *buf, size_t n) {
    size_t i = 0;
    while (i + 1 < n) {
        if (read(fd, buf + i, 1) != 1)
            return -1;
        if (!buf[i])
            return 0;
        i++;
    }
    return -1;
}

static void set_sun(struct sockaddr_un *a, const char *path) {
    memset(a, 0, sizeof *a);
    a->sun_family = AF_UNIX;
    size_t l = strlen(path);
    if (l >= sizeof a->sun_path)
        l = sizeof a->sun_path - 1;
    memcpy(a->sun_path, path, l);
}

static int in_range(int n) { return n >= lo && n <= top; }

/* The numbers of the range in a listing of `path`: "none", or the first. */
static void list_range(const char *path, char *out, size_t on) {
    DIR *d = opendir(path);
    if (!d) {
        snprintf(out, on, "E%d", errno);
        return;
    }
    struct dirent *e;
    snprintf(out, on, "none");
    while ((e = readdir(d)))
        if (e->d_name[0] >= '0' && e->d_name[0] <= '9' && in_range(atoi(e->d_name))) {
            snprintf(out, on, "listed %s", e->d_name);
            break;
        }
    closedir(d);
}

/* The reader: connects to each name it is sent and answers what getpeername
 * says, or "E<errno>"; "ls <pid>" lists that process's fd directory; "L <dir>"
 * connects to "l.sock" in <dir>, through it as the cwd, and answers "ok" when
 * the address read back is the spelling and its link names <dir>. */
static void reader(void) {
    char p[400], out[400];
    while (get(to_rd[0], p, sizeof p) == 0) {
        if (!strcmp(p, "q"))
            _exit(0);
        if (!strncmp(p, "ls ", 3)) {
            char path[64];
            snprintf(path, sizeof path, "/proc/%d/fd", atoi(p + 3));
            list_range(path, out, sizeof out);
            put(from_rd[1], out);
            continue;
        }
        int s = socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un a, pa;
        socklen_t pl = sizeof pa;
        memset(&pa, 0, sizeof pa);
        int lng = !strncmp(p, "L ", 2), back = -1, ok;
        if (lng) {
            back = open(".", O_RDONLY | O_DIRECTORY);
            set_sun(&a, "l.sock");
            ok = back >= 0 && s >= 0 && chdir(p + 2) == 0;
        } else {
            set_sun(&a, p);
            ok = s >= 0;
        }
        ok = ok && connect(s, (struct sockaddr *)&a, sizeof a) == 0 &&
             getpeername(s, (struct sockaddr *)&pa, &pl) == 0;
        int err = errno;
        if (back >= 0) {
            (void)!fchdir(back);
            close(back);
        }
        if (s >= 0)
            close(s);
        if (!ok) {
            snprintf(out, sizeof out, "E%d", err);
        } else if (!lng) {
            snprintf(out, sizeof out, "%s", pa.sun_path);
        } else {
            char *slash = strrchr(pa.sun_path, '/'), tgt[400];
            if (strncmp(pa.sun_path, "/proc/", 6) || !slash) {
                snprintf(out, sizeof out, "not the address: %s", pa.sun_path);
            } else {
                *slash = 0;
                ssize_t n = readlink(pa.sun_path, tgt, sizeof tgt - 1);
                if (n < 0) {
                    snprintf(out, sizeof out, "readlink %s E%d", pa.sun_path, errno);
                } else {
                    tgt[n] = 0;
                    snprintf(out, sizeof out, "%s", strcmp(tgt, p + 2) ? tgt : "ok");
                }
            }
        }
        put(from_rd[1], out);
    }
    _exit(0);
}

static const char *ask(const char *what) {
    static char ans[400];
    put(to_rd[1], what);
    if (get(from_rd[0], ans, sizeof ans) < 0)
        strcpy(ans, "Ereader");
    return ans;
}

static int own_ok(int s, const char *want) {
    struct sockaddr_un a;
    socklen_t l = sizeof a;
    memset(&a, 0, sizeof a);
    return getsockname(s, (struct sockaddr *)&a, &l) == 0 && !strcmp(a.sun_path, want);
}

static int bind_at(int *s, const char *name) {
    struct sockaddr_un a;
    set_sun(&a, name);
    *s = socket(AF_UNIX, SOCK_STREAM, 0);
    return *s >= 0 && bind(*s, (struct sockaddr *)&a, sizeof a) == 0 && listen(*s, 8) == 0;
}

/* The long binding's directory: `dir`'s, 100 bytes deep. */
static void set_deep(void) {
    char d100[101];
    memset(d100, 'd', 100);
    d100[100] = 0;
    snprintf(deep, sizeof deep, "%s/%s", dir, d100);
}

/* How many numbers of the band link to `want`; -1 for one that links to
 * something else than it or the long binding's directory, once there is
 * one. `first` gets the lowest that links to `want`. */
static int deep_made;
static int links_to(const char *want, int *first) {
    int k = 0;
    if (first)
        *first = -1;
    for (int n = lo; n <= btop; n++) {
        char lk[64], tgt[256];
        snprintf(lk, sizeof lk, "/proc/self/fd/%d", n);
        ssize_t tl = readlink(lk, tgt, sizeof tgt - 1);
        if (tl < 0)
            continue;
        tgt[tl] = 0;
        if (deep_made && !strcmp(tgt, deep))
            continue;
        if (strcmp(tgt, want))
            return -1;
        if (first && *first < 0)
            *first = n;
        k++;
    }
    return k;
}

/* Every number of the range: EBADF to fcntl, dup and close; no fdinfo entry;
 * in neither listing. NULL, or what failed. */
static const char *hidden_check(void) {
    static char why[80];
    for (int n = lo; n <= top; n++) {
        char p[64];
        errno = 0;
        if (fcntl(n, F_GETFD) >= 0 || errno != EBADF)
            return snprintf(why, sizeof why, "fcntl %d", n), why;
        errno = 0;
        if (dup(n) >= 0 || errno != EBADF)
            return snprintf(why, sizeof why, "dup %d", n), why;
        errno = 0;
        if (close(n) == 0 || errno != EBADF)
            return snprintf(why, sizeof why, "close %d", n), why;
        snprintf(p, sizeof p, "/proc/self/fdinfo/%d", n);
        struct stat st;
        if (stat(p, &st) == 0 || errno != ENOENT)
            return snprintf(why, sizeof why, "fdinfo %d", n), why;
    }
    char l[64];
    list_range("/proc/self/fd", l, sizeof l);
    if (strcmp(l, "none"))
        return snprintf(why, sizeof why, "fd %s", l), why;
    list_range("/proc/self/fdinfo", l, sizeof l);
    if (strcmp(l, "none"))
        return snprintf(why, sizeof why, "fdinfo %s", l), why;
    return NULL;
}

static void row(const char *what, const char *ok_or_why) {
    printf("%s=%s\n", what, ok_or_why ? ok_or_why : "ok");
    fflush(stdout);
}

static void cleanup(void) {
    char p[220];
    for (int i = 0; i <= NSOCK; i++)
        unlink(names[i]);
    snprintf(p, sizeof p, "%s/x.sock", dir);
    unlink(p);
    if (deep_made) {
        snprintf(p, sizeof p, "%s/l.sock", deep);
        unlink(p);
        rmdir(deep);
    }
    rmdir(other);
    rmdir(dir);
}

/* After the exec: the same socket, the same reader. */
static int after_exec(char **argv) {
    lo = atoi(argv[2]);
    top = atoi(argv[3]);
    btop = top - 1;
    snprintf(dir, sizeof dir, "%s", argv[4]);
    to_rd[1] = atoi(argv[5]);
    from_rd[0] = atoi(argv[6]);
    int s = atoi(argv[7]);
    const char *name = argv[8];
    if (!own_ok(s, name))
        return printf("exec=getsockname\n"), 0;
    /* The parent's NSOCK and its own, in `dir` (and the long one's). */
    set_deep();
    deep_made = 1;
    int k = links_to(dir, NULL);
    if (k != NSOCK + 1)
        return printf("exec=%d links\n", k), 0;
    const char *why = hidden_check();
    if (why)
        return printf("exec=%s\n", why), 0;
    const char *r = ask(name);
    if (strcmp(r, name))
        return printf("exec=%s\n", r), 0;
    printf("exec=ok\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 8 && !strcmp(argv[1], "exec"))
        return after_exec(argv);
    if (argc == 2 && !strcmp(argv[1], "cr")) {
        long r = syscall(SYS_close_range, 4000u, 4000u, 0);
        printf("%s\n", r != 0 && errno == ENOSYS ? "nosys" : "ok");
        return 0;
    }
    if (argc < 4) {
        fprintf(stderr, "usage: heldsock <lo> <top> <dir>\n");
        return 2;
    }
    lo = atoi(argv[1]);
    top = atoi(argv[2]);
    btop = top - 1;
    snprintf(dir, sizeof dir, "%s/heldsock.XXXXXX", argv[3]);
    if (!mkdtemp(dir))
        return printf("mkdtemp errno=%d\n", errno), 0;
    snprintf(other, sizeof other, "%s/other", dir);
    if (mkdir(other, 0700))
        return printf("mkdir errno=%d\n", errno), 0;
    for (int i = 0; i <= NSOCK; i++)
        snprintf(names[i], sizeof names[i], "%s/s%d.sock", dir, i);
    if (pipe(to_rd) || pipe(from_rd))
        return 1;
    fflush(stdout);
    pid_t rd = fork();
    if (rd == 0) {
        close(to_rd[1]);
        close(from_rd[0]);
        reader();
    }
    close(to_rd[0]);
    close(from_rd[1]);
    const char *why;
    char buf[400];

    for (int i = 0; i < NSOCK; i++)
        if (!bind_at(&socks[i], names[i]))
            return printf("bind errno=%d\n", errno), ask("q"), cleanup(), 0;
    for (int i = 0; i < NSOCK; i++)
        if (!own_ok(socks[i], names[i]))
            return row("own", names[i]), ask("q"), cleanup(), 0;
    row("own", NULL);

    int k0, k = links_to(dir, &k0);
    snprintf(buf, sizeof buf, "%d links", k);
    row("band", k == NSOCK ? NULL : buf);
    row("hidden", hidden_check());

    if (k0 >= 0) {
        errno = 0;
        int a = openat(k0, ".", O_RDONLY | O_DIRECTORY) < 0 && errno == EBADF;
        errno = 0;
        int b = fchdir(k0) != 0 && errno == EBADF;
        row("dirfd", a && b ? "EBADF" : a ? "fchdir" : "openat");
    } else {
        row("dirfd", "none");
    }

    snprintf(buf, sizeof buf, "ls %d", (int)getpid());
    const char *got = ask(buf);
    row("child_list", strcmp(got, "none") ? got : NULL);

    why = NULL;
    for (int i = 0; i < NSOCK && !why; i++) {
        got = ask(names[i]);
        if (strcmp(got, names[i]))
            why = got;
    }
    row("cross", why);

    /* long: bound relative to a directory whose name is past sun_path. */
    {
        set_deep();
        int back = open(".", O_RDONLY | O_DIRECTORY), ls;
        deep_made = back >= 0 && mkdir(deep, 0700) == 0;
        if (!deep_made || chdir(deep) || !bind_at(&ls, "l.sock")) {
            snprintf(buf, sizeof buf, "errno %d", errno);
            row("long", buf);
        } else {
            (void)!fchdir(back);
            snprintf(buf, sizeof buf, "L %s", deep);
            got = ask(buf);
            row("long", strcmp(got, "ok") ? got : NULL);
        }
        if (back >= 0)
            close(back);
    }

    /* exec: in a child of ours that keeps the reader's pipes. */
    fflush(stdout);
    pid_t ex = fork();
    if (ex == 0) {
        int s;
        char xname[108], a[6][16];
        snprintf(xname, sizeof xname, "%s/x.sock", dir);
        if (!bind_at(&s, xname))
            _exit(2);
        snprintf(a[0], sizeof a[0], "%d", lo);
        snprintf(a[1], sizeof a[1], "%d", top);
        snprintf(a[2], sizeof a[2], "%d", to_rd[1]);
        snprintf(a[3], sizeof a[3], "%d", from_rd[0]);
        snprintf(a[4], sizeof a[4], "%d", s);
        execl("/proc/self/exe", argv[0], "exec", a[0], a[1], dir, a[2], a[3], a[4],
              xname, (char *)NULL);
        _exit(3);
    }
    int ws;
    if (waitpid(ex, &ws, 0) != ex || !WIFEXITED(ws) || WEXITSTATUS(ws))
        row("exec", "child");

    /* sweep: one closed, the next bind lets its directory go. */
    close(socks[0]);
    socks[0] = -1;
    if (!bind_at(&socks[NSOCK], names[NSOCK]) || !own_ok(socks[NSOCK], names[NSOCK])) {
        row("sweep", "bind");
    } else {
        k = links_to(dir, NULL);
        got = ask(names[NSOCK]);
        snprintf(buf, sizeof buf, "%d links", k);
        row("sweep", k != NSOCK ? buf : strcmp(got, names[NSOCK]) ? got : NULL);
    }

    /* close_range over the range. */
    long cr = syscall(SYS_close_range, (unsigned)lo, (unsigned)top, 0);
    if (cr != 0 && errno == ENOSYS) {
        for (int n = lo; n <= top; n++)
            close(n);
        row("close_range", "nosys");
    } else {
        snprintf(buf, sizeof buf, "%ld errno %d", cr, errno);
        row("close_range", cr == 0 ? NULL : buf);
    }
    k = links_to(dir, NULL);
    why = NULL;
    for (int i = 1; i <= NSOCK && !why; i++) {
        got = ask(names[i]);
        if (strcmp(got, names[i]) || !own_ok(socks[i], names[i]))
            why = got;
    }
    snprintf(buf, sizeof buf, "%d links", k);
    row("after_range", k != NSOCK ? buf : why);

    /* gaveup: a directory of the guest's onto every number of the band. */
    int gd = open(other, O_RDONLY | O_DIRECTORY);
    why = gd < 0 ? "open" : NULL;
    for (int n = lo; n <= btop && !why; n++)
        if (fcntl(n, F_GETFD) < 0 && dup3(gd, n, 0) != n) {
            snprintf(buf, sizeof buf, "dup3 %d errno=%d", n, errno);
            why = buf;
        }
    for (int i = 1; i <= NSOCK && !why; i++)
        if (!own_ok(socks[i], names[i]))
            why = "own";
    char wrong[200];
    for (int i = 1; i <= NSOCK && !why; i++) {
        got = ask(names[i]);
        snprintf(wrong, sizeof wrong, "%s/s%d.sock", other, i);
        if (!strcmp(got, wrong) || (strcmp(got, names[i]) && strncmp(got, "/proc/", 6))) {
            snprintf(buf, sizeof buf, "read back %s", got);
            why = buf;
        }
    }
    row("gaveup", why);

    why = NULL;
    for (int n = lo; n <= btop && !why; n++) {
        char lk[64], tgt[256];
        snprintf(lk, sizeof lk, "/proc/self/fd/%d", n);
        ssize_t tl = readlink(lk, tgt, sizeof tgt - 1);
        if (tl >= 0)
            tgt[tl] = 0;
        if (fcntl(n, F_GETFD) < 0 || tl < 0 || strcmp(tgt, other)) {
            snprintf(buf, sizeof buf, "fd %d", n);
            why = buf;
        }
    }
    char l[64];
    list_range("/proc/self/fd", l, sizeof l);
    if (!why && !strncmp(l, "none", 4))
        why = "not listed";
    row("after_gaveup", why);
    for (int n = lo; n <= btop; n++)
        if (n != gd)
            close(n);

    ask("q");
    waitpid(rd, &ws, 0);
    cleanup();
    return 0;
}
