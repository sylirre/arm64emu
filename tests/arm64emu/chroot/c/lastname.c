/* A name to be made, removed or renamed is not looked up by the call it is
 * given to: the kernel finds the directory it is in and judges the rest as it
 * is written (filename_parentat). So a slash after it does not follow a link,
 * as it does everywhere else -- rmdir("link/") is ENOTDIR, mkdir("dangling/")
 * EEXIST -- it only says that a directory is meant: ENOENT from a mknod, a
 * symlink, a link or a bind of a name that is not there, EISDIR from an
 * O_CREAT open whatever is there. "." and ".." are no name and are refused as
 * such (c/dotlast has them alone), once the directory they are in is found.
 * And O_CREAT|O_EXCL makes nothing through a dangling link.
 *
 * Both of chroot mode's tiers resolve a path before the host sees it, and did
 * so here to the thing the name leads to: rmdir("link/") REMOVED the directory
 * behind the link and rename("link/", x) moved it, a bind of "new/" made new,
 * and the native tier had rename("d/.", x) move d, mkdir("dangling/") make the
 * link's target and O_EXCL create through the link.
 *
 * Each call is asked about each name, in a tree made anew. What the tree is
 * afterwards is printed where it has changed: a letter for each of `watch`,
 * in that order. A rename with RENAME_NOREPLACE or RENAME_EXCHANGE that all
 * this has let through is the filesystem's to make or to refuse (EINVAL, from
 * one that knows no flags, like ecryptfs), and the oracle's may be another: it
 * is printed as "fs", whichever. NEEDS-HOST-LINK */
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
#include <unistd.h>

/* d a directory with e in it, m an empty one, f and g files; links to d, f,
 * m, to nothing, to itself, and to "m/" and "nope/"; a and b for the other end
 * of a rename, a directory and a file, and hl a hard link of b: under
 * --link2symlink a name of b's group, which each of these calls is looked at
 * for first. */
static const char *watch[] = {"d",    "d/e",  "m", "f",  "g",  "ld",   "lf", "lm",
                              "dang", "loop", "ms", "ns", "a", "b",    "nope", "x",
                              "m/x",  "d/x",  "hl"};
#define NW ((int)(sizeof watch / sizeof watch[0]))

static const char *names[] = {
    "m/",     "m//",    "m/.",   "m/./",    "m/..",  "d/",     "d/e/..", "f/",
    "f/.",    "f/..",   "f/x/",  "nope/",   "nope/.", "nope/..", "nope/x/", "m/x/",
    "ld",     "ld/",    "ld/.",  "ld/x/",   "lf/",   "lf/.",   "lm/",    "lm/.",
    "lm/..",  "dang",   "dang/", "dang/.",  "loop/", "loop/.", "loop/x", "loop/../f",
    "ms",     "ms/",    "ns",    "ns/",     "hl",    "hl/",    "hl/.",   ".",
    "./",     "..",     "",
};

enum op {
    RMDIR, UNLINK, MKDIR, MKNOD, SYMLINK, LINKTO, LINKFROM, CREAT, CREATX, CREATW,
    RENFROM, RENTO, RENFTO, NRFROM, NRTO, XFROM, XTO, RENBAD, RENSELF, BIND, NOPS
};
static const char *ops[] = {
    "rmdir",       "unlink",      "mkdir",     "mknod",        "symlink",
    "link_to",     "link_from",   "creat",     "creat_excl",   "creat_trunc",
    "rename_from", "rename_to",   "rename_file_to", "noreplace_from", "noreplace_to",
    "exchange_from", "exchange_to", "rename_badflags", "rename_self", "bind",
};

static void tree(char *out) {
    struct stat st;
    for (int i = 0; i < NW; i++)
        *out++ = lstat(watch[i], &st)   ? '-'
                 : S_ISDIR(st.st_mode)  ? 'd'
                 : S_ISLNK(st.st_mode)  ? 'l'
                 : S_ISFIFO(st.st_mode) ? 'p'
                 : S_ISSOCK(st.st_mode) ? 's'
                 : st.st_size           ? 'f'
                                        : 'e';
    *out = 0;
}

/* Everything in the directory, wherever a call has put it. */
static void wipe(const char *d) {
    DIR *D = opendir(d);
    if (!D) return;
    for (struct dirent *e; (e = readdir(D));) {
        char p[600];
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        snprintf(p, sizeof p, "%s/%s", d, e->d_name);
        if (unlink(p) == 0) continue;
        wipe(p);
        rmdir(p);
    }
    closedir(D);
}

static void file(const char *n) {
    int fd = open(n, O_WRONLY | O_CREAT, 0644);
    if (write(fd, n, 1) != 1) printf("write=%d\n", errno);
    close(fd);
}

static void grow(void) {
    mkdir("d", 0755);
    mkdir("d/e", 0755);
    mkdir("m", 0755);
    mkdir("a", 0755);
    file("f");
    file("g");
    file("b");
    if (symlink("d", "ld") || symlink("f", "lf") || symlink("m", "lm") ||
        symlink("nope", "dang") || symlink("loop", "loop") || symlink("m/", "ms") ||
        symlink("nope/", "ns"))
        printf("symlink=%d\n", errno);
    if (link("b", "hl")) printf("link=%d\n", errno);
}

static long ren(const char *a, const char *b, unsigned fl) {
    return syscall(SYS_renameat2, AT_FDCWD, a, AT_FDCWD, b, fl);
}

static long ask(enum op op, const char *n) {
    switch (op) {
    case RMDIR: return rmdir(n);
    case UNLINK: return unlink(n);
    case MKDIR: return mkdir(n, 0755);
    case MKNOD: return mknod(n, S_IFIFO | 0644, 0);
    case SYMLINK: return symlink("f", n);
    case LINKTO: return link("f", n);
    case LINKFROM: return link(n, "x");
    case RENFROM: return ren(n, "x", 0);
    case RENTO: return ren("a", n, 0);
    case RENFTO: return ren("b", n, 0);
    case NRFROM: return ren(n, "x", 1);
    case NRTO: return ren("a", n, 1);
    case XFROM: return ren(n, "a", 2);
    case XTO: return ren("b", n, 2);
    case RENBAD: return ren(n, "x", 0x100);
    case RENSELF: return ren(n, n, 0);
    case BIND: {
        struct sockaddr_un un = {.sun_family = AF_UNIX};
        strcpy(un.sun_path, n);
        int s = socket(AF_UNIX, SOCK_STREAM, 0);
        int r = bind(s, (struct sockaddr *)&un,
                     (socklen_t)(sizeof un.sun_family + strlen(n) + 1));
        int e = errno;
        close(s);
        errno = e;
        return r;
    }
    default: {
        int fd = open(n, op == CREAT    ? O_RDONLY | O_CREAT
                         : op == CREATX ? O_RDONLY | O_CREAT | O_EXCL
                                        : O_RDWR | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) return -1;
        close(fd);
        return 0;
    }
    }
}

/* The scratch directory's template, under $TMPDIR if it is set and the name
 * fits, /tmp otherwise: Android has no /tmp an app may write in, so the
 * harness names one (WANTS-SCRATCH). */
static void scratch_template(char *out, size_t n, const char *tag) {
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !*tmp || (size_t)snprintf(out, n, "%s/%sXXXXXX", tmp, tag) >= n)
        snprintf(out, n, "/tmp/%sXXXXXX", tag);
}

int main(void) {
    char dir[256], was[NW + 1], now[NW + 1];
    scratch_template(dir, sizeof dir, "lastname");
    if (!mkdtemp(dir) || chdir(dir) != 0) {
        printf("setup=%d\n", errno);
        return 1;
    }
    for (int op = 0; op < NOPS; op++) {
        printf("%s:", ops[op]);
        for (unsigned i = 0; i < sizeof names / sizeof names[0]; i++) {
            /* A bind of the empty name is an autobind, or of "\0" alone. */
            if (op == BIND && !names[i][0]) continue;
            grow();
            tree(was);
            errno = 0;
            long r = ask((enum op)op, names[i]);
            int e = r < 0 ? errno : 0;
            tree(now);
            if (op >= NRFROM && op <= XTO && (!e || e == EINVAL)) {
                printf(" '%s'=fs", names[i]);
            } else {
                printf(" '%s'=%d", names[i], e);
                if (strcmp(was, now)) printf("[%s]", now);
            }
            wipe(".");
        }
        printf("\n");
    }
    if (chdir("/")) return 1;
    printf("clean=%d\n", rmdir(dir) ? errno : 0);
    return 0;
}
