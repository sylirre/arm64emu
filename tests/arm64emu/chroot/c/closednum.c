/* A number the program has just closed, named in a call beside a name the
 * emulator resolves for it.
 *
 * Both of chroot mode's tiers hold a descriptor of their own across such a
 * call: the directory a name is pinned in (path.c; the native tier's pin.c,
 * and its resolver's look at the directory, kept for the pin), and for a
 * datagram's pathname address the socket file it names (the native tier's
 * unixsock.c). Each is opened at the lowest number free -- which is the one
 * the program has just closed, until something else takes it -- and the
 * kernel then found OUR descriptor where the program has none:
 *
 *  - renameat, renameat2 and linkat, whose other name was resolved first:
 *    the name against the closed dirfd was taken in our directory, and the
 *    file was renamed or linked between its entries where the kernel answers
 *    EBADF (the native tier: the source's side too, and linkat's
 *    AT_EMPTY_PATH, whose source was then our directory: EPERM, no link to a
 *    directory, on a kernel that looks at the descriptor -- 6.10 on);
 *  - an SCM_RIGHTS record sent to a pathname address: the descriptor went to
 *    the receiver, ours (the emulator's directory, the native tier's socket
 *    file), where the kernel answers EBADF and sends nothing. The native tier
 *    holds only the socket file over the call, which took the next number
 *    free after its directory's: the second of two numbers just closed.
 *
 * A dirfd that is no descriptor or names no directory is the kernel's EBADF
 * or ENOTDIR before anything the name says -- the native tier's linkat, which
 * resolves both of its names itself, answered ENOENT for both.
 *
 * Each row prints its errno and whether the two names are there afterwards:
 * nothing may have moved. */
#define _GNU_SOURCE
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

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE 1
#endif

/* The scratch directory's template, under $TMPDIR if it is set and the name
 * fits, /tmp otherwise: Android has no /tmp an app may write in, so the
 * harness names one (WANTS-SCRATCH). */
static void scratch_template(char *out, size_t n, const char *tag) {
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !*tmp || (size_t)snprintf(out, n, "%s/%sXXXXXX", tmp, tag) >= n)
        snprintf(out, n, "/tmp/%sXXXXXX", tag);
}

static char dir[200];

static const char *at(const char *rel) {
    static char buf[4][256];
    static int i;
    char *b = buf[i++ & 3];
    snprintf(b, sizeof buf[0], "%s/%s", dir, rel);
    return b;
}

static int there(const char *rel) {
    struct stat st;
    return lstat(at(rel), &st) == 0;
}

/* "a" there, "b" not: the state every row starts from. */
static void reset(void) {
    close(open(at("a"), O_WRONLY | O_CREAT, 0644));
    unlink(at("b"));
}

/* The lowest number free, opened and closed again: nothing holds it now, so
 * the next descriptor anything in the process opens takes it. */
static int freed(void) {
    int fd = open(dir, O_RDONLY | O_DIRECTORY);
    close(fd);
    return fd;
}

static void say(const char *row, long r) {
    int e = r < 0 ? errno : 0;
    printf("%s=%d a=%d b=%d\n", row, e, there("a"), there("b"));
    reset();
}

static long ren2(int d1, const char *a, int d2, const char *b, unsigned fl) {
    return syscall(SYS_renameat2, d1, a, d2, b, fl);
}

/* One datagram with an SCM_RIGHTS record naming `fd`, to the socket bound at
 * `to`; and whether anything reached `rx`. */
static void scm_send(const char *row, int tx, int rx, const char *to, int fd) {
    struct sockaddr_un sa = {.sun_family = AF_UNIX};
    snprintf(sa.sun_path, sizeof sa.sun_path, "%s", to);
    char body = 'x';
    struct iovec iov = {&body, 1};
    union {
        struct cmsghdr al;
        char buf[CMSG_SPACE(sizeof(int))];
    } cu;
    memset(&cu, 0, sizeof cu);
    struct msghdr mh;
    memset(&mh, 0, sizeof mh);
    mh.msg_name = &sa;
    mh.msg_namelen = sizeof sa;
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = cu.buf;
    mh.msg_controllen = sizeof cu.buf;
    struct cmsghdr *c = CMSG_FIRSTHDR(&mh);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &fd, sizeof fd);
    errno = 0;
    long r = sendmsg(tx, &mh, MSG_DONTWAIT);
    int e = r < 0 ? errno : 0;

    char rb;
    struct iovec riov = {&rb, 1};
    union {
        struct cmsghdr al;
        char buf[CMSG_SPACE(sizeof(int))];
    } ru;
    struct msghdr rh;
    memset(&rh, 0, sizeof rh);
    rh.msg_iov = &riov;
    rh.msg_iovlen = 1;
    rh.msg_control = ru.buf;
    rh.msg_controllen = sizeof ru.buf;
    int arrived = recvmsg(rx, &rh, MSG_DONTWAIT) >= 0;
    int fds = 0;
    for (struct cmsghdr *k = arrived ? CMSG_FIRSTHDR(&rh) : NULL; k;
         k = CMSG_NXTHDR(&rh, k))
        if (k->cmsg_level == SOL_SOCKET && k->cmsg_type == SCM_RIGHTS) {
            int got;
            memcpy(&got, CMSG_DATA(k), sizeof got);
            close(got);
            fds++;
        }
    printf("%s=%d arrived=%d fds=%d\n", row, e, arrived, fds);
}

int main(void) {
    scratch_template(dir, sizeof dir, "closednum");
    if (!mkdtemp(dir)) {
        printf("mkdtemp=%d\n", errno);
        return 1;
    }
    reset();

    say("rename_from", renameat(freed(), "a", AT_FDCWD, at("b")));
    say("rename_to", renameat(AT_FDCWD, at("a"), freed(), "b"));
    say("rename2_from", ren2(freed(), "a", AT_FDCWD, at("b"), RENAME_NOREPLACE));
    say("rename2_to", ren2(AT_FDCWD, at("a"), freed(), "b", RENAME_NOREPLACE));
    say("link_from", linkat(freed(), "a", AT_FDCWD, at("b"), 0));
    say("link_to", linkat(AT_FDCWD, at("a"), freed(), "b", 0));
    say("link_from_negative", linkat(-5, "a", AT_FDCWD, at("b"), 0));
    say("link_to_negative", linkat(AT_FDCWD, at("a"), -5, "b", 0));
    int f = open(at("a"), O_RDONLY);
    say("link_from_file", linkat(f, "a", AT_FDCWD, at("b"), 0));
    say("link_to_file", linkat(AT_FDCWD, at("a"), f, "b", 0));
    say("rename_from_file", renameat(f, "a", AT_FDCWD, at("b")));
    close(f);

    int rx = socket(AF_UNIX, SOCK_DGRAM, 0);
    int tx = socket(AF_UNIX, SOCK_DGRAM, 0);
    struct sockaddr_un sa = {.sun_family = AF_UNIX};
    snprintf(sa.sun_path, sizeof sa.sun_path, "%s", at("s"));
    if (rx < 0 || tx < 0 || bind(rx, (struct sockaddr *)&sa, sizeof sa) != 0) {
        printf("socket=%d\n", errno);
    } else {
        scm_send("scm_lowest", tx, rx, at("s"), freed());
        int g1 = open(dir, O_RDONLY | O_DIRECTORY);
        int g2 = open(dir, O_RDONLY | O_DIRECTORY);
        close(g1);
        close(g2);
        scm_send("scm_second", tx, rx, at("s"), g2);
        /* ...and a number that is open still goes over. */
        int p = open(dir, O_RDONLY | O_DIRECTORY);
        scm_send("scm_open", tx, rx, at("s"), p);
        close(p);
        unlink(at("s"));
    }
    if (rx >= 0)
        close(rx);
    if (tx >= 0)
        close(tx);

    unlink(at("a"));
    unlink(at("b"));
    rmdir(dir);
    return 0;
}
