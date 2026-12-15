/* Which name's refusal a call with two of them answers with, when both fail.
 *
 * The kernel reads both names in, judges the flags, and then takes the names
 * one after the other: renameat walks to the old name's directory and then to
 * the new one's, and linkat looks the old name up whole before it goes to the
 * new one's directory. So the old name's EBADF, ENOTDIR, ENOENT or ELOOP is
 * the answer, whatever is wrong with the new one.
 *
 * Both of chroot mode's tiers hold each name's directory open for the call,
 * and a new name whose directory could not be opened ended the call there,
 * before the kernel had been asked about the old one: the native tier
 * answered renameat(closed, "a", AT_FDCWD, "nodir/b") with ENOENT for the
 * kernel's EBADF, and so linkat's AT_EMPTY_PATH source on a kernel that looks
 * at the descriptor (6.10 on: native/guests/emptypath.c, link_closedfd_nodir).
 * The emulator's linkat had held the old name's directory and not looked for
 * the name in it.
 *
 * Every way for the old name to fail is crossed with every way for the new
 * one: a row an old name, a column a new one. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>

enum how { ABS, CLOSED, FILEFD, NEGATIVE, DIRFD };
static const struct name {
    const char *tag;
    enum how how;
    const char *rel;
} names[] = {
    {"there", ABS, "a"},        {"missing", ABS, "none"},
    {"closed", CLOSED, "a"},    {"filefd", FILEFD, "a"},
    {"negative", NEGATIVE, "a"}, {"fd_missing", DIRFD, "none"},
    {"fd_nodir", DIRFD, "nodir/a"}, {"nodir", ABS, "nodir/a"},
    {"notdir", ABS, "a/x"},     {"loop", ABS, "loop/a"},
};
#define N ((int)(sizeof names / sizeof names[0]))

static char dir[] = "/tmp/nameorderXXXXXX";
static int filefd, dirfd_, closedfd;

static int aim(const struct name *n, char *out, size_t sz) {
    snprintf(out, sz, "%s%s%s", n->how == ABS ? dir : "", n->how == ABS ? "/" : "",
             n->rel);
    return n->how == ABS        ? AT_FDCWD
           : n->how == CLOSED   ? closedfd
           : n->how == FILEFD   ? filefd
           : n->how == NEGATIVE ? -5
                                : dirfd_;
}

static int call(int link, int d1, const char *p1, int d2, const char *p2) {
    errno = 0;
    long r = link ? syscall(SYS_linkat, d1, p1, d2, p2, 0)
                  : syscall(SYS_renameat2, d1, p1, d2, p2, 0);
    return r < 0 ? errno : 0;
}

int main(void) {
    if (!mkdtemp(dir) || chdir(dir) != 0) {
        printf("setup=%d\n", errno);
        return 1;
    }
    if (symlink("loop", "loop") != 0)
        printf("symlink=%d\n", errno);
    for (int link = 0; link < 2; link++)
        for (int i = 0; i < N; i++) {
            printf("%s %s:", link ? "link" : "rename", names[i].tag);
            for (int j = 0; j < N; j++) {
                /* "a" there and no "b" or "none"; a number just closed. */
                close(open("a", O_WRONLY | O_CREAT, 0644));
                unlink("b");
                unlink("none");
                filefd = open("a", O_RDONLY);
                dirfd_ = open(dir, O_RDONLY | O_DIRECTORY);
                closedfd = open(dir, O_RDONLY | O_DIRECTORY);
                close(closedfd);
                struct name to = names[j];
                if (j == 0)
                    to.rel = "b";
                char p1[128], p2[128];
                int d1 = aim(&names[i], p1, sizeof p1), d2 = aim(&to, p2, sizeof p2);
                printf(" %s=%d", names[j].tag, call(link, d1, p1, d2, p2));
                close(filefd);
                close(dirfd_);
            }
            printf("\n");
        }

    /* No name at all: EFAULT. The native tier's --link2symlink compared the two
     * names of a rename before the kernel had them, and died of it. */
    for (int link = 0; link < 2; link++)
        printf("%s null: to=%d from=%d\n", link ? "link" : "rename",
               call(link, AT_FDCWD, "a", AT_FDCWD, NULL),
               call(link, AT_FDCWD, NULL, AT_FDCWD, "b"));

    unlink("a");
    unlink("b");
    unlink("none");
    unlink("loop");
    rmdir(dir);
    return 0;
}
