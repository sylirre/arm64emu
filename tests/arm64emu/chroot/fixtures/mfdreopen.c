/* A memfd re-opened through its /proc/self/fd link is a new open file
 * description: its own access mode, its own status flags, its own position,
 * shared by dup and fork and nothing else.
 *
 * Android's SELinux policy refuses an app that open on every device the
 * emulator has met (EACCES, whatever the mode; dup, SCM_RIGHTS and O_PATH
 * get through), and the emulator used to answer it with a read-only sealed
 * copy -- which fails reflinkobj's rows, and any program that writes through
 * a re-opened memfd or reads what its original writes after. It now serves
 * the open with a host dup and keeps the description's state itself
 * (sys_ofd.c), so every row below is a check that the dup's shared host
 * description never shows through: the mode the kernel's checks are made for
 * (EBADF, EACCES, EINVAL, EPERM, each in its call's order), O_APPEND,
 * F_GETFL/F_SETFL, the position every call that has none of its own moves --
 * read and write and their vector forms, lseek, sendfile, splice, FIONREAD
 * (copy_file_range and preadv2/pwritev2 are mfdreopenv2's, a 3.18 host having
 * none of them, and a lock the mode allows is mfdlock's, Android refusing
 * every lock on a memfd) -- and a hand-off over SCM_RIGHTS, whose receiver
 * reads the mode back (Chrome's and Firefox's check every region handle so)
 * and finds no descriptor of the emulator's in its message, even in a buffer
 * too short for all the sender's.
 *
 * Not checked, being what the emulator does not serve (sys_ofd.c): the
 * position a descriptor sent over SCM_RIGHTS shares with its sender after
 * the hand-off, and fdinfo.
 *
 * Self-checking: the block is what a real kernel prints for this program
 * (compile it natively to see), and qemu-user is no oracle for it -- it
 * installs every descriptor of a message into a short control buffer and
 * reports no truncation. Run plain, and with the path refused as a device
 * refuses it (ARM64EMU_OWNFD_FORCE_DENY), over a host memfd and over the
 * tier's file.
 *
 * NEEDS-HOST-SYSCALL: scm-trunc sendfile-self */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#define F_GET_SEALS 1034
#define F_SEAL_GROW 0x0004
#endif
#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 2
#endif

static const char *en(int e) {
    switch (e) {
    case 0: return "ok";
    case EBADF: return "EBADF";
    case EACCES: return "EACCES";
    case EINVAL: return "EINVAL";
    case EPERM: return "EPERM";
    case ENXIO: return "ENXIO";
    case EEXIST: return "EEXIST";
    case ENOTDIR: return "ENOTDIR";
    case EOPNOTSUPP: return "EOPNOTSUPP";
    default: { static char b[16]; snprintf(b, sizeof b, "e%d", e); return b; }
    }
}

/* One call a statement, each printed as it returns: the order the calls are
 * made in is the program's, whatever order a compiler evaluates a printf's
 * arguments in. E: the errno or ok; N: the number; T: a label alone. */
#define E(label, x) do { errno = 0; long r_ = (long)(x); \
    printf(" " label "=%s", r_ < 0 ? en(errno) : "ok"); } while (0)
#define N(label, x) do { long n_ = (long)(x); printf(" " label "=%ld", n_); } while (0)
#define T(label) printf("%s", label)
#define NL() printf("\n")

static char lk[48];
static const char *link_of(int fd) {
    snprintf(lk, sizeof lk, "/proc/self/fd/%d", fd);
    return lk;
}
static long pos(int fd) { return (long)lseek(fd, 0, SEEK_CUR); }
static int acc(int fd) {
    int f = fcntl(fd, F_GETFL);
    return f < 0 ? -1 : f & (O_ACCMODE | O_APPEND);
}
static void content(int m) {
    char b[64] = { 0 };
    ssize_t n = pread(m, b, sizeof b - 1, 0);
    printf("content=%zd:%s\n", n, b);
}
/* A read of up to n bytes, printed as count:bytes. */
static void rd(const char *label, int fd, size_t n) {
    char b[16] = { 0 };
    errno = 0;
    ssize_t k = read(fd, b, n < sizeof b ? n : sizeof b - 1);
    if (k < 0) printf(" %s=%s", label, en(errno));
    else printf(" %s=%zd:%s", label, k, b);
}
/* the lowest free number, as the next open would get it */
static int next_fd(void) {
    int f = dup(0);
    if (f >= 0) close(f);
    return f;
}
static int opened(const char *label, int fd) {
    printf(" %s=%s", label, fd < 0 ? en(errno) : "ok");
    return fd;
}

static int send_fds(int s, const int *fds, int n) {
    char c = 'x';
    struct iovec iov = { &c, 1 };
    char buf[CMSG_SPACE(4 * sizeof(int))];
    memset(buf, 0, sizeof buf);
    struct msghdr m = { 0 };
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = buf;
    m.msg_controllen = CMSG_SPACE((size_t)n * sizeof(int));
    struct cmsghdr *ch = CMSG_FIRSTHDR(&m);
    ch->cmsg_level = SOL_SOCKET;
    ch->cmsg_type = SCM_RIGHTS;
    ch->cmsg_len = CMSG_LEN((size_t)n * sizeof(int));
    memcpy(CMSG_DATA(ch), fds, (size_t)n * sizeof(int));
    return (int)sendmsg(s, &m, 0);
}
/* Up to `room` descriptors' worth of buffer; how many came, MSG_CTRUNC. */
static int recv_fds(int s, int *fds, int room, int *trunc) {
    char c;
    struct iovec iov = { &c, 1 };
    char buf[CMSG_SPACE(4 * sizeof(int))];
    struct msghdr m = { 0 };
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = buf;
    m.msg_controllen = CMSG_LEN((size_t)room * sizeof(int));
    if (recvmsg(s, &m, 0) < 0) return -1;
    *trunc = (m.msg_flags & MSG_CTRUNC) != 0;
    struct cmsghdr *ch = CMSG_FIRSTHDR(&m);
    if (!ch || ch->cmsg_type != SCM_RIGHTS) return 0;
    int n = (int)((ch->cmsg_len - CMSG_LEN(0)) / sizeof(int));
    memcpy(fds, CMSG_DATA(ch), (size_t)n * sizeof(int));
    return n;
}
static void show_fds(const int *fds, int n) {
    for (int i = 0; i < n; i++) {
        int a = acc(fds[i]);
        long p = pos(fds[i]);
        printf(" [acc=%#x pos=%ld]", a, p);
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int m = memfd_create("t", MFD_ALLOW_SEALING);
    if (m < 0 || write(m, "hello world", 11) != 11) { printf("no memfd\n"); return 1; }
    char b[16];

    /* ---- read-only: the mode every check is made for ---- */
    T("ro");
    int r = opened("open", open(link_of(m), O_RDONLY));
    N("acc", acc(r));
    rd("read", r, 5);
    N("pos", pos(r));
    N("orig", pos(m));
    NL();
    T("ro");
    E("write", write(r, "x", 1));
    E("pwrite", pwrite(r, "x", 1, 0));
    E("writev", writev(r, &(struct iovec){ "x", 1 }, 1));
    E("ftruncate", ftruncate(r, 0));
    E("fallocate", fallocate(r, 0, 0, 100));
    E("punch", fallocate(r, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0, 1));
    E("badmode", fallocate(r, 0x100, 0, 1));
    NL();
    T("ro");
    E("mmap_shared_rw", (long)mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, r, 0));
    E("mmap_private_rw", (long)mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, r, 0));
    void *sr = mmap(NULL, 4096, PROT_READ, MAP_SHARED, r, 0);
    printf(" mmap_shared_r=%s", sr == MAP_FAILED ? en(errno) : "ok");
    E("mprotect_rw", mprotect(sr, 4096, PROT_READ | PROT_WRITE));
    NL();
    T("ro");
    N("get_seals", fcntl(r, F_GET_SEALS));
    E("add_seals", fcntl(r, F_ADD_SEALS, F_SEAL_GROW));
    E("add_bad_seals", fcntl(r, F_ADD_SEALS, 0x4000));
    struct flock wl = { .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_len = 1 };
    E("setlk_wr", fcntl(r, F_SETLK, &wl));
    int nr = -1;
    ioctl(r, FIONREAD, &nr);
    N("fionread", nr);
    NL();
    T("ro");
    N("seek_end", lseek(r, 0, SEEK_END));
    N("data", lseek(r, 2, SEEK_DATA));
    N("hole", lseek(r, 2, SEEK_HOLE));
    E("data_past", lseek(r, 20, SEEK_DATA));
    E("neg", lseek(r, -100, SEEK_SET));
    N("pos", pos(r));
    NL();
    lseek(r, 5, SEEK_SET);

    /* ---- write-only, O_APPEND ---- */
    T("wa");
    int w = opened("open", open(link_of(m), O_WRONLY | O_APPEND));
    N("acc", acc(w));
    N("write", write(w, "!", 1));
    N("pos", pos(w));
    N("pwrite", pwrite(w, "?", 1, 0));
    N("pos", pos(w));
    NL();
    T("wa");
    E("read", read(w, b, 1));
    E("pread", pread(w, b, 1, 0));
    E("readahead", readahead(w, 0, 1));
    E("mmap", (long)mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, w, 0));
    E("setlk_rd", fcntl(w, F_SETLK, &(struct flock){ .l_type = F_RDLCK, .l_len = 1 }));
    NL();
    content(m);
    T("orig");
    N("pos", pos(m));
    N("acc", acc(m));
    NL();
    T("wa");
    E("setfl", fcntl(w, F_SETFL, O_NONBLOCK));
    N("acc", acc(w));
    N("nonblock", (fcntl(w, F_GETFL) & O_NONBLOCK) != 0);
    N("orig_nonblock", (fcntl(m, F_GETFL) & O_NONBLOCK) != 0);
    lseek(w, 1, SEEK_SET);
    N("write_at", write(w, "E", 1));
    N("pos", pos(w));
    NL();
    content(m);

    /* ---- the read-only one's position: dup, fork, vectors ---- */
    int d = dup(r);
    T("dup");
    rd("read", d, 1);
    N("pos", pos(r));
    NL();
    pid_t k = fork();
    if (k == 0) {
        T("child");
        rd("read", r, 2);
        NL();
        _exit(0);
    }
    waitpid(k, NULL, 0);
    T("after_child");
    N("pos", pos(r));
    NL();
    char v1[3] = { 0 }, v2[3] = { 0 };
    struct iovec iv[2] = { { v1, 2 }, { v2, 2 } };
    T("vec");
    N("readv", readv(d, iv, 2));
    printf(":%s%s", v1, v2);
    N("pos", pos(r));
    N("preadv_at", preadv(r, &(struct iovec){ v1, 1 }, 1, 0));
    N("pos", pos(r));
    NL();

    /* ---- the splice family: a position where the call names none ---- */
    int pp[2];
    if (pipe(pp) < 0) return 1;
    lseek(r, 6, SEEK_SET);
    T("sendfile");
    N("out", sendfile(pp[1], r, NULL, 3));
    N("pos", pos(r));
    N("orig", pos(m));
    rd("piped", pp[0], 15);
    off_t so = 0;
    N("off_out", sendfile(pp[1], r, &so, 2));
    N("off", so);
    N("pos", pos(r));
    NL();
    (void)!read(pp[0], b, sizeof b);
    int rw = open(link_of(m), O_RDWR);
    lseek(rw, 2, SEEK_SET);
    T("sendfile");
    N("in", sendfile(rw, d, NULL, 2));
    N("rw_pos", pos(rw));
    N("r_pos", pos(r));
    fcntl(w, F_SETFL, O_APPEND);
    E("to_ro", sendfile(r, rw, NULL, 1));
    E("to_append", sendfile(w, rw, NULL, 1));
    E("from_wo", sendfile(rw, w, NULL, 1));
    NL();
    content(m);
    T("splice");
    (void)!write(pp[1], "SP", 2);
    E("to_append", splice(pp[0], NULL, w, NULL, 2, 0));
    fcntl(w, F_SETFL, 0);
    lseek(w, 3, SEEK_SET);
    N("in", splice(pp[0], NULL, w, NULL, 2, 0));
    N("w_pos", pos(w));
    lseek(r, 0, SEEK_SET);
    N("out", splice(r, NULL, pp[1], NULL, 4, 0));
    N("r_pos", pos(r));
    rd("piped", pp[0], 15);
    E("from_wo", splice(w, NULL, pp[1], NULL, 1, 0));
    (void)!write(pp[1], "z", 1);
    E("to_ro", splice(pp[0], NULL, r, NULL, 1, 0));
    NL();
    (void)!read(pp[0], b, sizeof b);
    content(m);
    /* ---- opens of the link the kernel refuses, and one of a reopen ---- */
    T("open");
    E("excl", open(link_of(m), O_RDWR | O_CREAT | O_EXCL, 0600));
    E("directory", open(link_of(m), O_RDONLY | O_DIRECTORY));
    int rr = opened("reopen_of_ro", open(link_of(r), O_RDWR));
    N("acc", acc(rr));
    N("pos", pos(rr));
    NL();
    close(rr);

    /* ---- SCM_RIGHTS: to a child, and to ourselves with a short buffer ---- */
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) return 1;
    lseek(r, 3, SEEK_SET);
    k = fork();
    if (k == 0) {
        int got[4], tr;
        int n = recv_fds(sv[1], got, 4, &tr);
        char go;                /* our line comes after the sender's (below) */
        (void)!read(sv[1], &go, 1);
        T("child");
        N("got", n);
        N("trunc", tr);
        show_fds(got, n);
        E("write_ro", write(got[0], "z", 1));
        NL();
        _exit(0);
    }
    int pair[2] = { r, w };
    T("send");
    N("sent", send_fds(sv[0], pair, 2));
    NL();
    /* Every piece of a line is a write of its own, and the child has its
     * message before this line is out: it waits to be told that it is. */
    (void)!write(sv[0], "g", 1);
    waitpid(k, NULL, 0);
    int before = next_fd();
    send_fds(sv[0], pair, 2);
    int got[4], tr;
    int n = recv_fds(sv[1], got, 1, &tr);
    T("self");
    N("got", n);
    N("trunc", tr);
    show_fds(got, n);
    N("at_next", n > 0 && got[0] == before);
    for (int i = 0; i < n; i++) close(got[i]);
    N("leaked", next_fd() != before);
    NL();
    pair[0] = w;
    pair[1] = r;
    send_fds(sv[0], pair, 2);
    n = recv_fds(sv[1], got, 2, &tr);
    T("self");
    N("got", n);
    N("trunc", tr);
    show_fds(got, n);
    N("in_order", n == 2 && got[0] == before && got[1] == before + 1);
    NL();
    for (int i = 0; i < n; i++) close(got[i]);

    /* ---- many of them: nothing is kept for one that is closed ---- */
    before = next_fd();
    int bad = -1;
    for (int i = 0; i < 2000 && bad < 0; i++) {
        int x = open(link_of(m), i & 1 ? O_WRONLY : O_RDONLY);
        if (x < 0) bad = i;
        else close(x);
    }
    T("churn");
    N("failed_at", bad);
    N("leaked", next_fd() != before);
    NL();

    /* ---- O_TRUNC ---- */
    T("trunc");
    opened("open", open(link_of(m), O_WRONLY | O_TRUNC));
    struct stat st;
    fstat(m, &st);
    N("size", st.st_size);
    N("r_pos", pos(r));
    NL();
    printf("done\n");
    return 0;
}
