/* A NULL name in a call with two of them is EFAULT when its turn comes: after
 * the flags, and the new name's after the old one has been looked up (rename:
 * its directory; link: the whole of it). c/nameorder has every other way for a
 * name to fail.
 *
 * Self-checking, the answers a kernel's own: qemu-user reads both strings
 * before it makes the call, and answers EFAULT whatever the flags and the old
 * name are. WANTS-SCRATCH */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>

static int call(int link, int d1, const char *p1, int d2, const char *p2, int fl) {
    errno = 0;
    long r = link ? syscall(SYS_linkat, d1, p1, d2, p2, fl)
                  : syscall(SYS_renameat2, d1, p1, d2, p2, fl);
    return r < 0 ? errno : 0;
}

int main(void) {
    char dir[4096];
    const char *t = getenv("TMPDIR");
    snprintf(dir, sizeof dir, "%s/nullnameXXXXXX", t ? t : "/tmp");
    if (!mkdtemp(dir) || chdir(dir) != 0) {
        printf("setup=%d\n", errno);
        return 1;
    }
    close(open("a", O_WRONLY | O_CREAT, 0644));
    int fd = open("a", O_RDONLY);
    for (int link = 0; link < 2; link++) {
        printf("%s", link ? "link" : "rename");
        printf(" to: there=%d", call(link, AT_FDCWD, "a", AT_FDCWD, NULL, 0));
        printf(" missing=%d", call(link, AT_FDCWD, "none", AT_FDCWD, NULL, 0));
        printf(" nodir=%d", call(link, AT_FDCWD, "nodir/a", AT_FDCWD, NULL, 0));
        printf(" notdir=%d", call(link, AT_FDCWD, "a/x", AT_FDCWD, NULL, 0));
        printf(" badfd=%d", call(link, -5, "a", AT_FDCWD, NULL, 0));
        printf(" filefd=%d", call(link, fd, "a", AT_FDCWD, NULL, 0));
        printf(" empty=%d", call(link, AT_FDCWD, "", AT_FDCWD, NULL, 0));
        printf(" flags=%d", call(link, AT_FDCWD, "a", AT_FDCWD, NULL, 0x4000));
        printf(" from: there=%d", call(link, AT_FDCWD, NULL, AT_FDCWD, "b", 0));
        printf(" nodir=%d", call(link, AT_FDCWD, NULL, AT_FDCWD, "nodir/b", 0));
        printf(" null=%d", call(link, AT_FDCWD, NULL, AT_FDCWD, NULL, 0));
        printf(" flags=%d\n", call(link, AT_FDCWD, NULL, AT_FDCWD, "b", 0x4000));
    }
    close(fd);
    unlink("a");
    if (chdir("/")) return 1;
    rmdir(dir);
    return 0;
}
