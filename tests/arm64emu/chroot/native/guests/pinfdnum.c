/* The descriptor an open gives is the lowest number free, every route the
 * pin takes to it included.
 *
 * The native tier makes a guest's open against a directory it pinned for the
 * call, and the pin's descriptors -- the directory, and the leaf a trailing
 * slash takes -- were open while the guest's file was: it landed above them,
 * one or two numbers higher than a kernel gives, and a program that closes
 * its standard input and opens a file in its place read from a descriptor
 * nothing had opened. Each case asks the kernel's question first (dup gives
 * the lowest free number, and is given back) and then opens, and prints
 * "<case>=ok" when the two agree, or both numbers.
 *
 * usage: pinfdnum <dir>   (<dir> holds a file f and a directory d)
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef SYS_openat2
#define SYS_openat2 437
#endif

struct how {
    unsigned long long flags, mode, resolve;
};

static char base[512];

static const char *at(const char *rel) {
    static char buf[4][1024];
    static int i;
    char *b = buf[i++ & 3];
    snprintf(b, sizeof buf[0], "%s/%s", base, rel);
    return b;
}

static int lowest(void) {
    int t = dup(2);
    if (t >= 0)
        close(t);
    return t;
}

/* The case's line, the descriptor kept open so the next case starts from a
 * table with this one in it. */
static void report(const char *tag, int want, int fd, int cloexec) {
    char m[160];
    int n;
    if (fd < 0)
        n = snprintf(m, sizeof m, "%s=err%d\n", tag, errno);
    else if (fd != want)
        n = snprintf(m, sizeof m, "%s=got%d,want%d\n", tag, fd, want);
    else if (((fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0) != cloexec)
        n = snprintf(m, sizeof m, "%s=cloexec%d\n", tag, !cloexec);
    else
        n = snprintf(m, sizeof m, "%s=ok\n", tag);
    if (write(1, m, (size_t)n) < 0)
        _exit(3);
}

int main(int argc, char **argv) {
    if (argc < 2)
        return 2;
    snprintf(base, sizeof base, "%s", argv[1]);
    int w, fd;

    /* The redirection idiom: 0 closed, and the next open is 0. */
    close(0);
    w = lowest();
    fd = open(at("f"), O_RDONLY);
    report("stdin_reopen", w, fd, 0);

    /* A hole below the table's top, made after the first case. */
    int a = open(at("f"), O_RDONLY), b = open(at("f"), O_RDONLY);
    if (a >= 0 && b >= 0)
        close(a);
    w = lowest();
    fd = open(at("f"), O_RDONLY | O_CLOEXEC);
    report("hole_cloexec", w, fd, 1);

    /* A name with a "..", which the walk resolves before the pin. */
    w = lowest();
    fd = open(at("d/../f"), O_RDONLY);
    report("walked", w, fd, 0);

    /* O_NOFOLLOW: the guest's own refusal, the pin adds none. */
    w = lowest();
    fd = open(at("f"), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    report("nofollow", w, fd, 1);

    /* A trailing slash: the leaf is pinned too, and the directory opened by
     * its link -- two descriptors of ours under the guest's. */
    w = lowest();
    fd = open(at("d/"), O_RDONLY | O_DIRECTORY);
    report("trailing_slash", w, fd, 0);

    /* A file made. */
    w = lowest();
    fd = open(at("new"), O_CREAT | O_EXCL | O_WRONLY, 0600);
    report("created", w, fd, 0);

    /* O_PATH. */
    w = lowest();
    fd = open(at("d"), O_PATH | O_DIRECTORY | O_CLOEXEC);
    report("opath", w, fd, 1);
    int dfd = fd;

    /* Relative to a descriptor of the guest's, which is no pin of ours, and
     * through a trailing slash below it, whose leaf is. */
    if (open(at("d/g"), O_CREAT | O_WRONLY, 0600) < 0)
        return 4;
    w = lowest();
    fd = openat(dfd, "g", O_RDONLY);
    report("at_dirfd", w, fd, 0);
    w = lowest();
    fd = openat(dfd, "../d/", O_RDONLY | O_DIRECTORY);
    report("at_dirfd_slash", w, fd, 0);

    /* openat2, where the kernel has it. */
    struct how h = {O_RDONLY | O_CLOEXEC, 0, 0};
    w = lowest();
    fd = (int)syscall(SYS_openat2, AT_FDCWD, at("f"), &h, sizeof h);
    if (fd < 0 && errno == ENOSYS) {
        if (write(1, "openat2=ok\n", 11) < 0)
            return 3;
    } else
        report("openat2", w, fd, 1);
    return 0;
}
