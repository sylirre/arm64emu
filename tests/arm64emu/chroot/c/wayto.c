/* The way to a name: every directory on it has to be there, be a directory and
 * be one the caller may search, the one that is left again by a ".." and the
 * one a final "." names included, and that holds for a link's target as it
 * does for the name the program wrote. So a link to "none/../f" is ENOENT and
 * one to "f/../f" ENOTDIR with f right there, and "ns/../f", where ns may not
 * be searched, is EACCES.
 *
 * Both of chroot mode's tiers resolve a path before the host sees it, and let
 * the ".." take the component back unlooked-at: the native one opened f
 * through the first two, having looked only at what the program wrote itself,
 * and neither asked whether ns may be searched. O_CREAT through a link to
 * "none/." was EISDIR for the kernel's ENOENT.
 *
 * Each call is asked about each name, the tree made anew after one that
 * changed it (it is most of the work, and each of its calls goes through the
 * tier under test), and then execve about what is no program: a FIFO (the
 * native tier waited for a writer), a socket, a directory. Root may search
 * anything; the oracle says so too. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

/* f a file; d a directory, e one in it; ns one with no search, in and sub in
 * it; so one that may be searched and not read, in in it. "@" is the tree's
 * own absolute path. */
static const char *const links[][2] = {
    {"none/../f", "l_none"},    {"f/../f", "l_file"},      {"d/../f", "l_dir"},
    {"ns/../f", "l_ns"},        {"so/../f", "l_so"},       {"none/.", "l_nonedot"},
    {"f/.", "l_filedot"},       {"none/..", "l_noneup"},   {"f/..", "l_fileup"},
    {"ns/.", "l_nsdot"},        {"ns/..", "l_nsup"},       {"none/../d", "l_noned"},
    {"d/../d", "l_dird"},       {"l_none", "l_l_none"},    {"d/e/../../f", "l_deep"},
    {"none/../new", "l_new"},   {"ns/sub/../../f", "l_nssub"}, {"@none/../f", "l_absnone"},
    {"@f/../f", "l_absfile"},   {"@ns/../f", "l_absns"},   {"@d/../f", "l_absdir"},
};
#define NL ((int)(sizeof links / sizeof links[0]))

static const char *const names[] = {
    "l_none",   "l_file",   "l_dir",    "l_ns",      "l_so",     "l_nonedot", "l_filedot",
    "l_noneup", "l_fileup", "l_nsdot",  "l_nsup",    "l_l_none", "l_deep",    "l_new",
    "l_nssub",  "l_none/",  "l_dir/",   "l_noned",   "l_noned/", "l_noned/e", "l_noned/../f",
    "l_dird/e", "l_dird/../f", "l_noned/new", "ns/../f", "ns/.", "ns/..",     "ns/./../f",
    "ns",       "ns/",      "ns/in",    "ns/none",   "ns/sub/../../f", "so/../f", "so/in",
    "so/.",     "d/../ns/../f", "d/e/../../l_none", "none/../f", "f/../f", "d/e/../../f",
    "ns/../new", "so/../new", "d/../new", "l_absnone", "l_absfile", "l_absns", "l_absdir",
};

enum op {
    STAT, LSTAT, READ, CREAT_, CREATX, OPATH, AT, ACCESS, READLINK, CHMOD, TRUNC, UTIMES,
    XATTR, STATFS, WATCH, CHDIR, CONNECT, EXEC, MKDIR, MKNOD, UNLINK, RMDIR, RENFROM, RENTO, NOPS
};
static const char *const ops[] = {
    "stat",   "lstat", "read",  "creat",   "creatx", "opath", "openat", "access",
    "readlink", "chmod", "truncate", "utimes", "getxattr", "statfs", "watch", "chdir",
    "connect", "exec",  "mkdir", "mknod",   "unlink", "rmdir", "rename from", "rename to"};

static int work;
/* The scratch directory's template, under $TMPDIR if it is set and the name
 * fits, /tmp otherwise: Android has no /tmp an app may write in, so the
 * harness names one (WANTS-SCRATCH). */
static void scratch_template(char *out, size_t n, const char *tag) {
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !*tmp || (size_t)snprintf(out, n, "%s/%sXXXXXX", tmp, tag) >= n)
        snprintf(out, n, "/tmp/%sXXXXXX", tag);
}

static char dir[200];

static void file(const char *n) { close(open(n, O_WRONLY | O_CREAT, 0644)); }

static void grow(void) {
    file("f"), file("a");
    mkdir("d", 0755), mkdir("d/e", 0755);
    mkdir("ns", 0755), mkdir("ns/sub", 0755), file("ns/in"), chmod("ns", 0600);
    mkdir("so", 0755), file("so/in"), chmod("so", 0311);
    for (int i = 0; i < NL; i++) {
        const char *t = links[i][0];
        char b[sizeof dir + 64];
        if (*t == '@') snprintf(b, sizeof b, "%s/%s", dir, t + 1), t = b;
        if (symlink(t, links[i][1])) printf("link %s: %d\n", links[i][1], errno);
    }
}

static void wipe(void) {
    static const char *const all[] = {"ns/new", "so/new", "d/new", "new", "ns/none", "ns/in", "so/in",
                                      "ns/sub", "d/e", "ns", "so", "d", "f", "a"};
    chmod("ns", 0755), chmod("so", 0755);
    for (int i = 0; i < NL; i++) unlink(links[i][1]);
    for (unsigned i = 0; i < sizeof all / sizeof all[0]; i++)
        if (unlink(all[i])) rmdir(all[i]);
}

/* Whether OP, having worked, left the tree other than it was. */
static int changes(enum op op) {
    return op == CREAT_ || op == CREATX || op == CHMOD || op >= MKDIR;
}

static long opened(long fd) {
    if (fd < 0) return -1;
    close((int)fd);
    return 0;
}

static long ask(enum op op, const char *n) {
    struct stat st;
    struct statfs sf;
    char b[256];
    char *av[] = {"x", NULL};
    switch (op) {
    case STAT: return stat(n, &st);
    case LSTAT: return lstat(n, &st);
    case READ: return opened(open(n, O_RDONLY));
    case CREAT_: return opened(open(n, O_RDONLY | O_CREAT, 0644));
    case CREATX: return opened(open(n, O_WRONLY | O_CREAT | O_EXCL, 0644));
    case OPATH: return opened(open(n, O_PATH));
    case AT:
        /* From a working directory that has nothing to do with it. */
        if (chdir("/")) return -1;
        return opened(openat(work, n, O_RDONLY));
    case ACCESS: return faccessat(AT_FDCWD, n, F_OK, 0);
    case READLINK: return readlink(n, b, sizeof b) < 0 ? -1 : 0;
    case CHMOD: return chmod(n, 0755);
    case TRUNC: return truncate(n, 0);
    case UTIMES: return utimensat(AT_FDCWD, n, NULL, 0);
    case XATTR: return syscall(SYS_getxattr, n, "user.none", b, sizeof b) < 0 ? -1 : 0;
    case STATFS: return statfs(n, &sf);
    case WATCH: {
        int i = inotify_init1(0);
        long r = inotify_add_watch(i, n, IN_OPEN) < 0 ? -1 : 0;
        int e = errno;
        close(i);
        errno = e;
        return r;
    }
    case CHDIR: return chdir(n);
    case CONNECT: {
        struct sockaddr_un un = {.sun_family = AF_UNIX};
        snprintf(un.sun_path, sizeof un.sun_path, "%s", n);
        int s = socket(AF_UNIX, SOCK_STREAM, 0);
        long r = connect(s, (struct sockaddr *)&un, sizeof un);
        int e = errno;
        close(s);
        errno = e;
        return r;
    }
    case EXEC: return execve(n, av, av + 1);
    case MKDIR: return mkdir(n, 0755);
    case MKNOD: return mknod(n, S_IFREG | 0644, 0);
    case UNLINK: return unlink(n);
    case RMDIR: return rmdir(n);
    case RENFROM: return rename(n, "x") ? -1 : rename("x", n);
    default: return rename("a", n);
    }
}

int main(void) {
    umask(022);
    scratch_template(dir, sizeof dir, "wayto");
    if (!mkdtemp(dir) || chdir(dir) || (work = open(".", O_PATH | O_DIRECTORY)) < 0) {
        printf("setup=%d\n", errno);
        return 1;
    }
    grow();
    for (int op = 0; op < NOPS; op++) {
        printf("%s:", ops[op]);
        for (unsigned i = 0; i < sizeof names / sizeof names[0]; i++) {
            errno = 0;
            int e = ask((enum op)op, names[i]) < 0 ? errno : 0;
            if (fchdir(work)) return 1;
            printf(" %s=%d", names[i], e);
            int new = !access("new", F_OK);
            if (new) printf("[new]");
            if (new || (!e && changes((enum op)op))) wipe(), grow();
        }
        printf("\n");
    }
    wipe();
    struct sockaddr_un un = {.sun_family = AF_UNIX, .sun_path = "s"};
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (mknod("p", S_IFIFO | 0755, 0) || bind(s, (struct sockaddr *)&un, sizeof un)) printf("nofile\n");
    chmod("s", 0755);
    mkdir("d", 0755);
    printf("exec: fifo=%d", ask(EXEC, "p") ? errno : 0);
    printf(" socket=%d", ask(EXEC, "s") ? errno : 0);
    printf(" dir=%d", ask(EXEC, "d") ? errno : 0);
    chmod("p", 0644);
    printf(" fifo0644=%d\n", ask(EXEC, "p") ? errno : 0);
    unlink("p"), unlink("s"), rmdir("d");
    if (chdir("/")) return 1;
    printf("clean=%d\n", rmdir(dir) ? errno : 0);
    return 0;
}
