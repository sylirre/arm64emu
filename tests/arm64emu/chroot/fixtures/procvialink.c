/* A /proc file read through a link, or by a name that comes to /proc over a
 * "..", is the file its own name reads.
 *
 * Chroot mode answers for the /proc files that would show the host itself, and
 * the native tier went by the name the program wrote: a link to /proc/version,
 * or to /proc with the rest after it, opened the HOST's. readlink of
 * /proc/self/exe through one named the host's path in the same way.
 *
 * Self-checking: qemu-user does go by the name as it is written. Everything is
 * compared with what the plain name gives. WANTS-SCRATCH */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char a[65536], b[65536];

static ssize_t slurp(const char *n, char *out) {
    int fd = open(n, O_RDONLY);
    if (fd < 0) return -errno;
    ssize_t got = 0, r;
    while (got < 65536 && (r = read(fd, out + got, (size_t)(65536 - got))) > 0) got += r;
    close(fd);
    return got;
}

int main(void) {
    static const char *const files[] = {"version", "self/cmdline", "self/mounts", "self/environ"};
    const char *t = getenv("TMPDIR");
    char dir[256], l[300], n[600], plain[64], target[300];
    snprintf(dir, sizeof dir, "%s/procvialinkXXXXXX", t && *t ? t : "/tmp");
    if (!mkdtemp(dir)) {
        printf("setup=%d\n", errno);
        return 1;
    }
    snprintf(l, sizeof l, "%s/proc", dir);
    if (symlink("/proc", l)) printf("proc=%d\n", errno);
    snprintf(l, sizeof l, "%s/l", dir);
    for (int i = 0; i < 4; i++) {
        snprintf(plain, sizeof plain, "/proc/%s", files[i]);
        snprintf(target, sizeof target, "%s", plain);
        if (symlink(target, l)) printf("l=%d\n", errno);
        printf("%s:", files[i]);
        for (int how = 0; how < 4; how++) {
            static const char *const says[] = {"link", "through", "dotdot", "both"};
            snprintf(n, sizeof n, how == 0   ? "%s/l"
                                  : how == 1 ? "%s/proc/%s"
                                  : how == 2 ? "%s/../../../../../../../../proc/%s"
                                             : "%s/proc/../proc/%s", dir, files[i]);
            ssize_t x = slurp(plain, a), y = slurp(n, b);
            printf(" %s=%s", says[how], x > 0 && x == y && !memcmp(a, b, (size_t)x) ? "same" : "other");
        }
        printf("\n");
        unlink(l);
    }
    ssize_t x = readlink("/proc/self/exe", a, sizeof a);
    snprintf(n, sizeof n, "%s/proc/self/exe", dir);
    ssize_t y = readlink(n, b, sizeof b);
    printf("exe: %s\n", x > 0 && x == y && !memcmp(a, b, (size_t)x) ? "same" : "other");
    snprintf(l, sizeof l, "%s/proc", dir);
    unlink(l);
    printf("clean=%d\n", rmdir(dir) ? errno : 0);
    return 0;
}
