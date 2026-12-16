/* mountpoint DIR -- what a call that would remove, rename or replace a mount
 * point answers.
 *
 * A name something is mounted on cannot be taken away: EBUSY, whether it is
 * rmdir or rename that asks and whichever end of the rename it is. The rest of
 * the order holds around that: the flags and the way to the name first, then
 * the mount the mount point's DIRECTORY is on (EROFS and EXDEV go by that one,
 * not by what is mounted there), then what is wrong with the two names, and
 * EBUSY last.
 *
 * Both of chroot mode's tiers resolve such a name to the root of the bind,
 * which the host, knowing of no mount, takes for an ordinary directory: an
 * rmdir of the mount point REMOVED the directory that was bound there, outside
 * the rootfs, when it was empty, and a rename moved it into the rootfs.
 *
 * Self-checking, a kernel's answers (7.0): the suites' oracles have no bind of
 * the program's. DIR is a writable directory where rw and ro are binds of
 * directories, ro a read-only one holding the directory d, ro/sub a bind of a
 * third, writable, and fb a bind of a file. Prints the rows that differ, and a
 * total. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

enum { RMDIR, UNLINK, RENAME, MKDIR, SYMLINK, MKNOD, LINK };
static const char *const ops[] = {"rmdir", "unlink", "rename", "mkdir", "symlink", "mknod", "link"};
enum { NOREPLACE = 1, EXCHANGE = 2, WHITEOUT = 4 };

/* Every name is under DIR; one that begins with ":" is a name relative to a
 * descriptor of DIR, and with "@" to one of DIR/ro. */
static const struct {
    int op;
    const char *a, *b;
    int flags, want;
} rows[] = {
    {RMDIR, "rw", 0, 0, EBUSY},
    {RMDIR, "rw/", 0, 0, EBUSY},
    {RMDIR, ":rw", 0, 0, EBUSY},
    {RMDIR, "self/rw", 0, 0, EBUSY},
    {RMDIR, "old/../rw", 0, 0, EBUSY},
    {RMDIR, "old/../rw//", 0, 0, EBUSY},
    {RMDIR, "lm", 0, 0, ENOTDIR},
    {RMDIR, "lm/", 0, 0, ENOTDIR},
    {RMDIR, "rw/.", 0, 0, EINVAL},
    {RMDIR, "ro", 0, 0, EBUSY},
    {RMDIR, "ro/sub", 0, 0, EROFS},
    {RMDIR, "@sub", 0, 0, EROFS},
    {RMDIR, "ro/d", 0, 0, EROFS},
    {RMDIR, "fb", 0, 0, ENOTDIR},
    {UNLINK, "rw", 0, 0, EISDIR},
    {UNLINK, "rw/", 0, 0, EISDIR},
    {UNLINK, ":rw", 0, 0, EISDIR},
    {UNLINK, "ro/sub", 0, 0, EROFS},
    {UNLINK, "fb", 0, 0, EBUSY},
    {UNLINK, ":fb", 0, 0, EBUSY},
    {UNLINK, "fb/", 0, 0, ENOTDIR},
    {RENAME, "rw", "new", 0, EBUSY},
    {RENAME, "rw/", "new", 0, EBUSY},
    {RENAME, ":rw", ":new", 0, EBUSY},
    {RENAME, "rw", "rw", 0, 0},
    {RENAME, "rw", "none/x", 0, ENOENT},
    {RENAME, "rw", "new", 0x40, EINVAL},
    {RENAME, "rw", "new", NOREPLACE, EBUSY},
    {RENAME, "rw", "none", EXCHANGE, ENOENT},
    {RENAME, "rw", "old", EXCHANGE, EBUSY},
    {RENAME, "rw", "of", EXCHANGE, EBUSY},
    {RENAME, "rw", "of", 0, ENOTDIR},
    {RENAME, "ro", "new", 0, EBUSY},
    {RENAME, "fb", "new", 0, EBUSY},
    {RENAME, "fb", "of", 0, EBUSY},
    {RENAME, "fb", "old", 0, EISDIR},
    {RENAME, "none", "rw", 0, ENOENT},
    {RENAME, "new", "ro", 0, ENOENT},
    {RENAME, "old", "rw", 0, EBUSY},
    {RENAME, "old", "rw", NOREPLACE, EEXIST},
    {RENAME, "old", "fb", 0, ENOTDIR},
    {RENAME, "of", "rw", 0, EISDIR},
    {RENAME, "of", "fb", 0, EBUSY},
    {RENAME, "of", ":fb", EXCHANGE, EBUSY},
    {RENAME, "ro/sub", "ro/x", 0, EROFS},
    {RENAME, "@sub", "@x", 0, EROFS},
    {RENAME, "ro/sub", "new", 0, EXDEV},
    {RENAME, "old", "ro/sub", 0, EXDEV},
    {RENAME, "rw", "ro/x", 0, EXDEV},
    {MKDIR, "rw", 0, 0, EEXIST},
    {MKDIR, "rw/", 0, 0, EEXIST},
    {MKDIR, "ro/sub", 0, 0, EEXIST},
    {SYMLINK, "rw", 0, 0, EEXIST},
    {SYMLINK, "rw/", 0, 0, EEXIST},
    {MKNOD, "fb", 0, 0, EEXIST},
    {LINK, "of", "rw", 0, EEXIST},
    {LINK, "of", "fb", 0, EEXIST},
    /* What is in a mount is no mount point, and neither is a name like one. */
    {RMDIR, "rw/in", 0, 0, ENOENT},
    {MKDIR, "rw/in", 0, 0, 0},
    {RENAME, "rw/in", "rw/rw", 0, 0},
    {RMDIR, "rw/rw", 0, 0, 0},
    {RMDIR, "ro/sub/in", 0, 0, ENOENT},
    {MKDIR, "ro/sub/in", 0, 0, 0},
    {RMDIR, "ro/sub/in", 0, 0, 0},
    {MKDIR, "old/rw", 0, 0, 0},
    {RENAME, "old/rw", "old/fb", 0, 0},
    {RMDIR, "old/fb", 0, 0, 0},
};
#define NROWS ((int)(sizeof rows / sizeof rows[0]))

static char dir[200];
static int dfd, rofd;

static const char *path(const char *n, char *out, size_t sz, int *d) {
    *d = AT_FDCWD;
    if (!n) return "";
    if (n[0] == ':' || n[0] == '@') {
        *d = n[0] == ':' ? dfd : rofd;
        return n + 1;
    }
    snprintf(out, sz, "%s/%s", dir, n);
    return out;
}

static long call(int op, int d1, const char *a, int d2, const char *b, int fl) {
    switch (op) {
    case RMDIR: return unlinkat(d1, a, AT_REMOVEDIR);
    case UNLINK: return unlinkat(d1, a, 0);
    case RENAME: return syscall(SYS_renameat2, d1, a, d2, b, fl);
    case MKDIR: return mkdirat(d1, a, 0755);
    case SYMLINK: return symlinkat("x", d1, a);
    case MKNOD: return mknodat(d1, a, S_IFREG | 0644, 0);
    default: return linkat(d1, a, d2, b, 0);
    }
}

int main(int argc, char **argv) {
    static const char *const there[] = {"rw", "ro", "ro/sub", "ro/d", "fb"};
    char ab[512], bb[512];
    int d1, d2, bad = 0;
    struct stat st;
    if (argc < 2) return 2;
    snprintf(dir, sizeof dir, "%s", argv[1]);
    dfd = open(dir, O_PATH | O_DIRECTORY);
    rofd = open(path("ro", ab, sizeof ab, &d1), O_PATH | O_DIRECTORY);
    mkdir(path("old", ab, sizeof ab, &d1), 0755);
    close(open(path("of", ab, sizeof ab, &d1), O_CREAT | O_WRONLY, 0644));
    if (symlink(dir, path("self", ab, sizeof ab, &d1))) perror("self");
    if (symlink(path("rw", bb, sizeof bb, &d2), path("lm", ab, sizeof ab, &d1))) perror("lm");
    for (int i = 0; i < NROWS; i++) {
        const char *a = path(rows[i].a, ab, sizeof ab, &d1), *b = path(rows[i].b, bb, sizeof bb, &d2);
        errno = 0;
        int got = call(rows[i].op, d1, a, d2, b, rows[i].flags) < 0 ? errno : 0;
        if (got == rows[i].want) continue;
        bad++;
        printf("%s %s %s %x: %d, not %d\n", ops[rows[i].op], rows[i].a, rows[i].b ? rows[i].b : "",
               rows[i].flags, got, rows[i].want);
    }
    for (int i = 0; i < 5; i++)
        if (stat(path(there[i], ab, sizeof ab, &d1), &st)) {
            bad++;
            printf("%s is gone\n", there[i]);
        }
    static const char *const made[] = {"of", "self", "lm"};
    for (int i = 0; i < 3; i++) unlink(path(made[i], ab, sizeof ab, &d1));
    rmdir(path("old", ab, sizeof ab, &d1));
    printf("rows=%d bad=%d\n", NROWS, bad);
    return bad != 0;
}
