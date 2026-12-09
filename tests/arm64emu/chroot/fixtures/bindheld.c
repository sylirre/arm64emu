/* A bound pathname socket's directory is held for the binding's life: the
 * kernel keeps the address as the emulator spelled it, "/proc/<pid>/fd/<n>/
 * <name>", through that descriptor, and what the guest bound is read back by
 * the address (src/arm64emu/chroot/sys_net.c, "a bound pathname's name, read
 * back"): from the binder's record; from the registry's names in any other
 * process of the binder's registry (proctab.c); through the descriptor, from
 * the host's /proc, in a process of another registry. The descriptor is one
 * of the emulator's held ones (path.c, "the bindings' directories"), and this
 * asks what that promises:
 *
 *   own     getsockname answers the name bound, for every socket;
 *   hidden  no number the guest did not open answers anything -- fcntl,
 *           fstat, dup, close are EBADF, and its /proc/self/fd entry is not
 *           there, a binding's included -- and /proc/self/fd lists the
 *           guest's own alone;
 *   child   a reader forked before the binds (no record of them) lists the
 *           binder's /proc/<pid>/fd the same way;
 *   cross   that reader connects and reads the binder's name back;
 *   long    a name bound relative to a directory too deep for sun_path to
 *           spell reads back to the reader as the guest bound it, relative,
 *           as a kernel keeps it -- where the directory's own name would not
 *           fit;
 *   exec    the binder execs itself: the record and the descriptor are still
 *           there (getsockname; the reader reads the name back again);
 *   gaveup  the guest dup3s a directory of its own onto every number it did
 *           not open: the held ones are given up, the binder still answers
 *           its own readback, and the reader still reads the name bound --
 *           not one in the guest's directory;
 *   placed  with a limit past 4096 raised before the bind, the descriptor
 *           sits low (from 1024), where a table filled up to it is owed its
 *           number: given up, and the reader's answer the name bound all the
 *           same. (At the top of a limit of 2^20 every fork would copy an
 *           8 MB table.)
 *
 * And for the harness, which runs the two in sessions of their own:
 *
 *   bindheld serve <dir>  binds <dir>/v.sock, and l.sock relative to a
 *                         directory in <dir> too deep for sun_path, makes
 *                         <dir>/ready, and holds them until <dir>/done is
 *                         there (60 s at most);
 *   bindheld peer <dir>   reads both back: "abs=" and "long=" what
 *                         getpeername says, "long=spelling" for the
 *                         emulator's own spelling. With --shared-proc the
 *                         registry's names answer, both as bound; without,
 *                         the descriptor does, through the host's /proc, and
 *                         the long one's directory name does not fit.
 *
 * Self-checking. Needs a writable directory: WANTS-SCRATCH (TMPDIR). */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define NSOCK 3
static int probe_top = 1400;   /* past the band the held numbers sit in (main) */

static int to_rd[2], from_rd[2];   /* the reader's command and answer pipes */
static char dir[64], names[NSOCK][108];   /* each fits a sun_path */
static char deep[200];   /* ...and one that does not (long) */
static int socks[NSOCK];

static void put(int fd, const char *s) { (void)!write(fd, s, strlen(s) + 1); }

static int get(int fd, char *buf, size_t n) {
    size_t i = 0;
    while (i + 1 < n) {
        if (read(fd, buf + i, 1) != 1) return -1;
        if (!buf[i]) return 0;
        i++;
    }
    return -1;
}

/* A name in `dir`, which must fit a sun_path (main keeps `dir` short). */
static void in_dir(char *out, const char *leaf) {
    size_t dl = strlen(dir), ll = strlen(leaf);
    if (dl + 1 + ll + 1 > 108) { out[0] = 0; return; }
    memcpy(out, dir, dl);
    out[dl] = '/';
    memcpy(out + dl + 1, leaf, ll + 1);
}

static void set_sun(struct sockaddr_un *a, const char *path) {
    memset(a, 0, sizeof *a);
    a->sun_family = AF_UNIX;
    size_t l = strlen(path);
    if (l >= sizeof a->sun_path) l = sizeof a->sun_path - 1;
    memcpy(a->sun_path, path, l);
}

/* The reader: connects to each name it is sent and answers what getpeername
 * says, or "E<errno>"; "ls <pid>" lists that process's fd directory. */
static void reader(void) {
    char p[400], out[400];
    while (get(to_rd[0], p, sizeof p) == 0) {
        if (!strcmp(p, "q")) _exit(0);
        if (!strncmp(p, "ls ", 3)) {   /* list another process's fd directory */
            char path[64];
            snprintf(path, sizeof path, "/proc/%d/fd", atoi(p + 3));
            DIR *d = opendir(path);
            if (!d) { snprintf(out, sizeof out, "E%d", errno); put(from_rd[1], out); continue; }
            out[0] = 0;
            struct dirent *e;
            int nums[64], k = 0;
            while ((e = readdir(d)) && k < 64)
                if (e->d_name[0] >= '0' && e->d_name[0] <= '9') nums[k++] = atoi(e->d_name);
            closedir(d);
            for (int i = 0; i < k; i++)        /* sorted, for the comparison */
                for (int j = i + 1; j < k; j++)
                    if (nums[j] < nums[i]) { int t = nums[i]; nums[i] = nums[j]; nums[j] = t; }
            for (int i = 0; i < k; i++)
                snprintf(out + strlen(out), sizeof out - strlen(out), "%d,", nums[i]);
            put(from_rd[1], out);
            continue;
        }
        if (!strncmp(p, "L ", 2)) {   /* "l.sock" in that directory, as the cwd */
            const char *deep = p + 2;
            int back = open(".", O_RDONLY | O_DIRECTORY);
            int s = socket(AF_UNIX, SOCK_STREAM, 0);
            struct sockaddr_un a, pa;
            socklen_t pl = sizeof pa;
            memset(&pa, 0, sizeof pa);
            set_sun(&a, "l.sock");
            int ok = back >= 0 && s >= 0 && chdir(deep) == 0 &&
                     connect(s, (struct sockaddr *)&a, sizeof a) == 0 &&
                     getpeername(s, (struct sockaddr *)&pa, &pl) == 0;
            int err = errno;
            if (back >= 0) { (void)!fchdir(back); close(back); }
            if (s >= 0) close(s);
            if (ok) snprintf(out, sizeof out, "%s", pa.sun_path);
            else snprintf(out, sizeof out, "E%d", err);
            put(from_rd[1], out);
            continue;
        }
        int s = socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un a;
        set_sun(&a, p);
        struct sockaddr_un pa;
        socklen_t pl = sizeof pa;
        memset(&pa, 0, sizeof pa);
        if (s < 0 || connect(s, (struct sockaddr *)&a, sizeof a) != 0 ||
            getpeername(s, (struct sockaddr *)&pa, &pl) != 0)
            snprintf(out, sizeof out, "E%d", errno);
        else
            snprintf(out, sizeof out, "%s", pa.sun_path);
        if (s >= 0) close(s);
        put(from_rd[1], out);
    }
    _exit(0);
}

static const char *ask(const char *what) {
    static char ans[400];
    put(to_rd[1], what);
    if (get(from_rd[0], ans, sizeof ans) < 0) strcpy(ans, "Ereader");
    return ans;
}

/* Leave nothing behind: the sockets, the directory. */
static void cleanup(void) {
    if (!dir[0]) return;   /* the exec'd image: the binder's to clean */
    char p[108];
    for (int i = 0; i < NSOCK; i++) unlink(names[i]);
    in_dir(p, "x.sock"); unlink(p);
    in_dir(p, "p.sock"); unlink(p);
    if (deep[0]) {
        char l[220];
        snprintf(l, sizeof l, "%s/l.sock", deep);
        unlink(l);
        rmdir(deep);
    }
    rmdir(dir);
}

static int fail(const char *what, const char *detail) {
    printf("bindheld %s: %s\n", what, detail ? detail : "");
    ask("q");
    cleanup();
    return 0;
}

static int own_ok(int s, const char *want) {
    struct sockaddr_un a;
    socklen_t l = sizeof a;
    memset(&a, 0, sizeof a);
    return getsockname(s, (struct sockaddr *)&a, &l) == 0 && !strcmp(a.sun_path, want);
}

static int is_guest_fd(int n, const int *mine, int nmine) {
    for (int i = 0; i < nmine; i++)
        if (mine[i] == n) return 1;
    return 0;
}

/* Every number below probe_top that is not the guest's answers EBADF, and
 * its /proc/self/fd entry is not there (ENOENT); /proc/self/fd lists the
 * guest's alone (and the listing's own). */
static const char *hidden_check(const int *mine, int nmine) {
    static char why[64];
    for (int n = 0; n < probe_top; n++) {
        int g = is_guest_fd(n, mine, nmine);
        struct stat st;
        char lk[64], tgt[256];
        snprintf(lk, sizeof lk, "/proc/self/fd/%d", n);
        errno = 0;
        ssize_t tl = readlink(lk, tgt, sizeof tgt - 1);
        if (tl < 0 && !g && errno != ENOENT) {
            snprintf(why, sizeof why, "fd %d link errno=%d", n, errno);
            return why;
        }
        int a = fcntl(n, F_GETFD) >= 0, b = fstat(n, &st) == 0, c = tl >= 0;
        if (a != g || b != g || c != g) {
            snprintf(why, sizeof why, "fd %d fcntl=%d fstat=%d link=%d", n, a, b, c);
            return why;
        }
        if (!g) {
            errno = 0;
            if (dup(n) >= 0 || errno != EBADF) { snprintf(why, sizeof why, "dup %d", n); return why; }
            if (close(n) == 0 || errno != EBADF) { snprintf(why, sizeof why, "close %d", n); return why; }
        }
    }
    DIR *d = opendir("/proc/self/fd");
    if (!d) return "opendir";
    int listed = 0, self = dirfd(d);
    struct dirent *e;
    while ((e = readdir(d))) {
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        int n = atoi(e->d_name);
        if (n == self) continue;
        if (!is_guest_fd(n, mine, nmine)) {
            closedir(d);
            snprintf(why, sizeof why, "listed %d", n);
            return why;
        }
        listed++;
    }
    closedir(d);
    if (listed != nmine) { snprintf(why, sizeof why, "listed %d of %d", listed, nmine); return why; }
    return NULL;
}

static int collect_mine(int *mine) {
    int k = 0;
    for (int n = 0; n < probe_top && k < 64; n++)
        if (fcntl(n, F_GETFD) >= 0) mine[k++] = n;
    return k;
}

static int bind_one(int i) {
    socks[i] = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un a;
    set_sun(&a, names[i]);
    return socks[i] >= 0 && bind(socks[i], (struct sockaddr *)&a, sizeof a) == 0 &&
           listen(socks[i], 8) == 0;
}

/* After the exec: the same socket, the same reader. */
static int after_exec(char **argv) {
    to_rd[1] = atoi(argv[2]);
    from_rd[0] = atoi(argv[3]);
    int s = atoi(argv[4]);
    const char *name = argv[5];
    if (!own_ok(s, name)) return fail("exec", "getsockname");
    const char *r = ask(name);
    if (strcmp(r, name)) return fail("exec", r);
    printf("exec=ok\n");   /* the reader is the parent's to stop */
    return 0;
}

/* serve/peer's directories: <d>/v.sock, and <d>/<100 d's> for l.sock. */
static int xs_dirs(const char *d, char *v, char *deepd) {
    if (strlen(d) > 60) return 0;
    char d100[101];
    memset(d100, 'd', 100);
    d100[100] = 0;
    snprintf(v, 108, "%s/v.sock", d);
    snprintf(deepd, 200, "%s/%s", d, d100);
    return 1;
}

static int serve(const char *d) {
    char v[108], deepd[200], p[240];
    if (!xs_dirs(d, v, deepd)) return printf("serve: %s too long\n", d), 1;
    struct sockaddr_un a;
    int vs = socket(AF_UNIX, SOCK_STREAM, 0), ls = socket(AF_UNIX, SOCK_STREAM, 0);
    int back = open(".", O_RDONLY | O_DIRECTORY);
    set_sun(&a, v);
    if (vs < 0 || ls < 0 || back < 0 || (mkdir(d, 0700) && errno != EEXIST) ||
        mkdir(deepd, 0700) || bind(vs, (struct sockaddr *)&a, sizeof a) || listen(vs, 4))
        return printf("serve: %s\n", strerror(errno)), 1;
    set_sun(&a, "l.sock");
    if (chdir(deepd) || bind(ls, (struct sockaddr *)&a, sizeof a) || listen(ls, 4) ||
        fchdir(back))
        return printf("serve: long %s\n", strerror(errno)), 1;
    snprintf(p, sizeof p, "%s/ready", d);
    close(open(p, O_CREAT | O_WRONLY | O_CLOEXEC, 0600));
    snprintf(p, sizeof p, "%s/done", d);
    for (int t = 0; t < 1200 && access(p, F_OK); t++) usleep(50000);
    unlink(v);
    snprintf(p, sizeof p, "%s/l.sock", deepd);
    unlink(p);
    rmdir(deepd);
    return 0;
}

static int peer(const char *d) {
    char v[108], deepd[200];
    if (!xs_dirs(d, v, deepd)) return printf("peer: %s too long\n", d), 1;
    for (int k = 0; k < 2; k++) {
        struct sockaddr_un a, pa;
        socklen_t pl = sizeof pa;
        memset(&pa, 0, sizeof pa);
        int s = socket(AF_UNIX, SOCK_STREAM, 0);
        set_sun(&a, k ? "l.sock" : v);
        if (s < 0 || (k && chdir(deepd)) || connect(s, (struct sockaddr *)&a, sizeof a) ||
            getpeername(s, (struct sockaddr *)&pa, &pl)) {
            printf("%s=E%d\n", k ? "long" : "abs", errno);
            continue;
        }
        size_t l = strlen(pa.sun_path);
        int ours = !strncmp(pa.sun_path, "/proc/", 6) && l > 7 &&
                   !strcmp(pa.sun_path + l - 7, "/l.sock");
        printf("%s=%s\n", k ? "long" : "abs", k && ours ? "spelling" : pa.sun_path);
        close(s);
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 5 && !strcmp(argv[1], "exec")) return after_exec(argv);
    if (argc == 3 && !strcmp(argv[1], "serve")) return serve(argv[2]);
    if (argc == 3 && !strcmp(argv[1], "peer")) return peer(argv[2]);
    struct rlimit rl0;
    if (getrlimit(RLIMIT_NOFILE, &rl0) == 0 && rl0.rlim_cur != RLIM_INFINITY)
        probe_top = (rl0.rlim_cur <= 4096 ? (int)rl0.rlim_cur : 1024) + 300;
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !*tmp || strlen(tmp) > 40) tmp = "/tmp";   /* room for the names */
    snprintf(dir, sizeof dir, "%s/bindheld.XXXXXX", tmp);
    if (!mkdtemp(dir)) { printf("bindheld mkdtemp errno=%d\n", errno); return 0; }
    for (int i = 0; i < NSOCK; i++) {
        char leaf[16];
        snprintf(leaf, sizeof leaf, "s%d.sock", i);
        in_dir(names[i], leaf);
    }
    if (pipe(to_rd) || pipe(from_rd)) return 1;
    fflush(stdout);
    pid_t rd = fork();
    if (rd == 0) { close(to_rd[1]); close(from_rd[0]); reader(); }
    close(to_rd[0]);
    close(from_rd[1]);

    for (int i = 0; i < NSOCK; i++)
        if (!bind_one(i)) return fail("bind", strerror(errno));
    for (int i = 0; i < NSOCK; i++)
        if (!own_ok(socks[i], names[i])) return fail("own", names[i]);
    printf("own=ok\n");

    int mine[64], nmine = collect_mine(mine);
    const char *why = hidden_check(mine, nmine);
    if (why) return fail("hidden", why);
    printf("hidden=ok\n");

    char want[400] = "", cmd[64];
    for (int i = 0; i < nmine; i++) snprintf(want + strlen(want), sizeof want - strlen(want), "%d,", mine[i]);
    snprintf(cmd, sizeof cmd, "ls %d", (int)getpid());
    const char *got = ask(cmd);
    if (strcmp(got, want)) { char d[900]; snprintf(d, sizeof d, "%s vs %s", got, want); return fail("child", d); }
    printf("child=ok\n");

    for (int i = 0; i < NSOCK; i++) {
        got = ask(names[i]);
        if (strcmp(got, names[i])) return fail("cross", got);
    }
    printf("cross=ok\n");

    /* long: bound relative to a directory whose absolute name is past what
     * sun_path holds -- what the reader gets back is the name as bound. */
    {
        char d100[101];
        memset(d100, 'd', 100);
        d100[100] = 0;
        snprintf(deep, sizeof deep, "%s/%s", dir, d100);
        int back = open(".", O_RDONLY | O_DIRECTORY);
        int ls = socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un a;
        set_sun(&a, "l.sock");
        if (back < 0 || ls < 0 || mkdir(deep, 0700) || chdir(deep) ||
            bind(ls, (struct sockaddr *)&a, sizeof a) || listen(ls, 4))
            return fail("long", strerror(errno));
        (void)!fchdir(back);
        close(back);
        char cmd2[220];
        snprintf(cmd2, sizeof cmd2, "L %s", deep);
        got = ask(cmd2);
        if (strcmp(got, "l.sock")) return fail("long", got);
        printf("long=ok\n");
    }

    /* The exec, in a child of ours that keeps the reader's pipes: the binder
     * is the one that execs, so the socket goes with it. */
    fflush(stdout);
    pid_t ex = fork();
    if (ex == 0) {
        int s = socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un a;
        char xname[108];
        in_dir(xname, "x.sock");
        set_sun(&a, xname);
        if (s < 0 || bind(s, (struct sockaddr *)&a, sizeof a) || listen(s, 4)) _exit(2);
        char a2[16], a3[16], a4[16];
        snprintf(a2, sizeof a2, "%d", to_rd[1]);
        snprintf(a3, sizeof a3, "%d", from_rd[0]);
        snprintf(a4, sizeof a4, "%d", s);
        execl("/proc/self/exe", argv[0], "exec", a2, a3, a4, a.sun_path, (char *)NULL);
        _exit(3);
    }
    int ws;
    if (waitpid(ex, &ws, 0) != ex || !WIFEXITED(ws) || WEXITSTATUS(ws))
        return fail("exec", "child");
    fflush(stdout);

    /* gaveup: a directory of the guest's onto every number it did not open,
     * up past the band, with a limit that lets it name them all. */
    struct rlimit rl;
    getrlimit(RLIMIT_NOFILE, &rl);
    int top = probe_top;
    if (rl.rlim_cur != RLIM_INFINITY && (rlim_t)top > rl.rlim_cur) {
        struct rlimit up = { (rlim_t)top, rl.rlim_max };
        if (rl.rlim_max != RLIM_INFINITY && up.rlim_cur > rl.rlim_max) up.rlim_cur = rl.rlim_max;
        if (setrlimit(RLIMIT_NOFILE, &up)) return fail("gaveup", "setrlimit");
        top = (int)up.rlim_cur;
    }
    int gd = open(dir, O_RDONLY | O_DIRECTORY);
    if (gd < 0) return fail("gaveup", "open");
    for (int n = 3; n < top; n++)
        if (fcntl(n, F_GETFD) < 0 && dup3(gd, n, 0) != n) {
            char d[64];
            snprintf(d, sizeof d, "dup3 %d errno=%d", n, errno);
            return fail("gaveup", d);
        }
    for (int i = 0; i < NSOCK; i++)
        if (!own_ok(socks[i], names[i])) return fail("gaveup", "own");
    for (int i = 0; i < NSOCK; i++) {
        got = ask(names[i]);
        if (strcmp(got, names[i])) return fail("gaveup", got);
    }
    for (int n = 3; n < top; n++)
        if (n != gd && n != to_rd[1] && n != from_rd[0] && !is_guest_fd(n, socks, NSOCK)) close(n);
    printf("gaveup=ok\n");

    /* placed: a limit past 4096 first, then a bind; then the table filled. */
    if (rl.rlim_max != RLIM_INFINITY && rl.rlim_max < 8192) {
        printf("placed=skip\n");   /* no room for a limit past 4096 here */
    } else {
        struct rlimit big = { 8192, rl.rlim_max };
        if (setrlimit(RLIMIT_NOFILE, &big)) return fail("placed", "setrlimit");
        char pname[108];
        in_dir(pname, "p.sock");
        int ps = socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un a;
        set_sun(&a, pname);
        if (ps < 0 || bind(ps, (struct sockaddr *)&a, sizeof a) || listen(ps, 4))
            return fail("placed", "bind");
        got = ask(pname);
        if (strcmp(got, pname)) return fail("placed", got);
        int last = -1;
        for (int k = 0; k < 1100; k++) {   /* every number the kernel hands, in order */
            int f = dup(0);
            if (f < 0) return fail("placed", "dup");
            if (f >= 1100) { close(f); break; }
            if (last >= 0 && f != last + 1 && fcntl(last + 1, F_GETFD) < 0) {
                char d[64];
                snprintf(d, sizeof d, "skipped %d for %d", last + 1, f);
                return fail("placed", d);
            }
            last = f;
        }
        got = ask(pname);
        if (strcmp(got, pname)) return fail("placed", got);
        if (!own_ok(ps, pname)) return fail("placed", "own");
        printf("placed=ok\n");
    }

    ask("q");
    waitpid(rd, &ws, 0);
    cleanup();
    return 0;
}
