/* roorder RO RW -- what a call with two names answers where one of them, or
 * both, are under a read-only mount.
 *
 * The mount is the last thing either call asks about: the flags, the old
 * name's directory and the new one's come first in a rename, and then EXDEV
 * for two names on two mounts, before the read-only one's EROFS; a link looks
 * its old name up whole, finds the new one's directory and the new name free
 * (EEXIST), then EROFS, and then EXDEV. Both of chroot mode's tiers hold a :ro
 * bind themselves, the host knowing of none, and asked about it first: a
 * rename out of one was EROFS, at which mv(1) gives up where it copies after
 * an EXDEV, and link("missing", "/ro/new") was EROFS for the kernel's ENOENT.
 *
 * Self-checking, a kernel's answers for a read-only bind mount (7.0): the
 * suites' oracles have no bind of the program's. RO holds the file f and
 * nothing else; RW is a directory of the program's own to write in. Prints the
 * rows that differ, and a total. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static const char *const from[] = {"ro/f", "ro/none", "ro/f/x", "ro/new/x",
                                   "rw/f", "rw/none", "rw/f/x"};
static const char *const to[] = {"ro/f", "ro/new", "ro/f/x", "ro/new/x", "ro/new/",
                                 "rw/g", "rw/new", "rw/f/x", "rw/new/x"};
#define NF ((int)(sizeof from / sizeof from[0]))
#define NT ((int)(sizeof to / sizeof to[0]))

enum { N = ENOENT, D = ENOTDIR, E = EEXIST, X = EXDEV, R = EROFS, I = EINVAL };
/* -1, not asked: what is left to the host once the names are judged. A link
 * within RW, which Android's does not allow, and a rename there with flags,
 * which not every filesystem knows. */
static const struct {
    const char *name;
    int link, flags;
    short want[NF][NT];
} ops[] = {
    {"rename", 0, 0, {
        {R, R, D, N, R, X, X, D, N},
        {R, R, D, N, R, X, X, D, N},
        {D, D, D, D, D, D, D, D, D},
        {N, N, N, N, N, N, N, N, N},
        {X, X, D, N, X, 0, 0, D, N},
        {X, X, D, N, X, N, N, D, N},
        {D, D, D, D, D, D, D, D, D}}},
    {"noreplace", 0, 1, {
        {R, R, D, N, R, X, X, D, N},
        {R, R, D, N, R, X, X, D, N},
        {D, D, D, D, D, D, D, D, D},
        {N, N, N, N, N, N, N, N, N},
        {X, X, D, N, X, E, -1, D, N},
        {X, X, D, N, X, N, N, D, N},
        {D, D, D, D, D, D, D, D, D}}},
    {"badflags", 0, 0x100, {
        {I, I, I, I, I, I, I, I, I},
        {I, I, I, I, I, I, I, I, I},
        {I, I, I, I, I, I, I, I, I},
        {I, I, I, I, I, I, I, I, I},
        {I, I, I, I, I, I, I, I, I},
        {I, I, I, I, I, I, I, I, I},
        {I, I, I, I, I, I, I, I, I}}},
    {"link", 1, 0, {
        {E, R, D, N, N, E, X, D, N},
        {N, N, N, N, N, N, N, N, N},
        {D, D, D, D, D, D, D, D, D},
        {N, N, N, N, N, N, N, N, N},
        {E, R, D, N, N, E, -1, D, N},
        {N, N, N, N, N, N, N, N, N},
        {D, D, D, D, D, D, D, D, D}}},
};

static char at[2][256];

static const char *path(const char *n, char *out, size_t sz) {
    snprintf(out, sz, "%s%s", at[n[1] == 'w'], n + 2);
    return out;
}

int main(int argc, char **argv) {
    int bad = 0, rows = 0;
    char a[512], b[512];
    if (argc < 3) return 2;
    snprintf(at[0], sizeof at[0], "%s", argv[1]);
    snprintf(at[1], sizeof at[1], "%s", argv[2]);
    for (int o = 0; o < (int)(sizeof ops / sizeof ops[0]); o++)
        for (int i = 0; i < NF; i++)
            for (int j = 0; j < NT; j++) {
                int want = ops[o].want[i][j];
                if (want < 0) continue;
                close(open(path("rw/f", a, sizeof a), O_WRONLY | O_CREAT, 0644));
                close(open(path("rw/g", a, sizeof a), O_WRONLY | O_CREAT, 0644));
                unlink(path("rw/new", a, sizeof a));
                path(from[i], a, sizeof a);
                path(to[j], b, sizeof b);
                errno = 0;
                long r = ops[o].link
                             ? syscall(SYS_linkat, AT_FDCWD, a, AT_FDCWD, b, ops[o].flags)
                             : syscall(SYS_renameat2, AT_FDCWD, a, AT_FDCWD, b, ops[o].flags);
                int got = r < 0 ? errno : 0;
                rows++;
                if (got != want) {
                    bad++;
                    printf("%s %s %s: %d, not %d\n", ops[o].name, from[i], to[j], got, want);
                }
            }
    unlink(path("rw/f", a, sizeof a));
    unlink(path("rw/g", a, sizeof a));
    unlink(path("rw/new", a, sizeof a));
    printf("rows=%d bad=%d\n", rows, bad);
    return bad != 0;
}
