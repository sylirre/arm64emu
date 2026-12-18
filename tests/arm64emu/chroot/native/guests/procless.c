/* exe, cwd and root of /proc/<pid> where the guest's /proc is not the host's
 * (M11): the rootfs's under --no-proc, which has none, or a bind's. A dynamic
 * linker reads exe before the program runs, so readlink answers the three
 * there; as names they are the rootfs's own, and what renames or removes one
 * has nothing to take -- least of all the program itself, which is what the
 * name led to. Run as /procless; prints an answer a line. */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void rl(const char *what, const char *p) {
    char b[300];
    ssize_t r = readlink(p, b, sizeof b - 1);
    if (r < 0) {
        printf("%s: errno=%d\n", what, errno);
        return;
    }
    b[r] = '\0';
    printf("%s: %s\n", what, b);
}

static void rc(const char *what, long r) {
    printf("%s: %d\n", what, r < 0 ? errno : 0);
}

int main(void) {
    char b[8], me[64];
    char *volatile bad = (char *)8;
    struct stat st;
    rl("exe", "/proc/self/exe");
    rl("cwd", "/proc/self/cwd");
    rl("root", "/proc/self/root");
    snprintf(me, sizeof me, "/proc/%d/exe", (int)getpid());
    rl("by pid", me);
    rl("through a link", "/self/exe"); /* /self -> /proc/self, the suite's */
    rl("no such link", "/proc/self/nosuch");
    long n = readlink("/proc/self/exe", b, 3);
    printf("cut: %.*s\n", n > 0 ? (int)n : 0, b);
    rc("bad buffer", readlink("/proc/self/exe", bad, 100));
    rc("lstat", lstat("/proc/self/exe", &st));
    rc("rename", rename("/proc/self/exe", "/moved"));
    rc("unlink", unlink("/proc/self/exe"));
    rc("the program is there", access("/procless", F_OK));
    return 0;
}
