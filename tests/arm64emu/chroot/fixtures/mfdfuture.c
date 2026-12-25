/* F_SEAL_FUTURE_WRITE as every process a memfd reaches sees it.
 *
 * A seal is the inode's: one process seals, and a write through any
 * descriptor of the memfd -- a forked child's, one that came over
 * SCM_RIGHTS, one that survived execve -- is refused from then on, while a
 * writable shared mapping made before the seal goes on writing. A host
 * kernel before 5.1 has no such seal (a Galaxy S7's 3.18, a Pixel 5's 4.19),
 * and the emulator keeps it for its kernel memfds in the registry's shared
 * table (sys_misc.c, proctab.c); before that it made every sealable memfd
 * the memfd tier's on such a host, whose seal registry ran out at the 256th
 * memfd made, closed or not (the churn row: ENOMEM at 257).
 *
 * Self-checking: the block is what a real kernel prints for this program
 * (compile it natively to see). Run plain, with the seal served as on a host
 * that has none (ARM64EMU_MEMFD_FUTURE_WRITE_FORCE_OLD), and with the reopen
 * refused besides (ARM64EMU_OWNFD_FORCE_DENY: the phones refuse both). Not
 * over the tier's files (ARM64EMU_MEMFD_FORCE_FILE, a host with no memfd at
 * all): its seal registry still keeps every memfd it registers for the
 * broker's life, so the churn row runs out there -- c/memfd_seals(memfd-tier)
 * is its seal surface.
 *
 * NEEDS-HOST-SYSCALL: memfd */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#define F_GET_SEALS 1034
#define F_SEAL_SEAL 0x0001
#define F_SEAL_SHRINK 0x0002
#define F_SEAL_GROW 0x0004
#define F_SEAL_WRITE 0x0008
#endif
#ifndef F_SEAL_FUTURE_WRITE
#define F_SEAL_FUTURE_WRITE 0x0010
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
    case ENOMEM: return "ENOMEM";
    default: { static char b[16]; snprintf(b, sizeof b, "e%d", e); return b; }
    }
}
/* One call a statement (see mfdreopen.c): E the errno or ok, N the number. */
#define E(label, x) do { errno = 0; long r_ = (long)(x); \
    printf(" " label "=%s", r_ < 0 ? en(errno) : "ok"); } while (0)
#define N(label, x) do { long n_ = (long)(x); printf(" " label "=%ld", n_); } while (0)
#define T(label) printf("%s", label)
#define NL() printf("\n")

static void send_fd(int s, int fd) {
    char c = 'x';
    struct iovec iov = { &c, 1 };
    char buf[CMSG_SPACE(sizeof(int))];
    memset(buf, 0, sizeof buf);
    struct msghdr m = { 0 };
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = buf;
    m.msg_controllen = sizeof buf;
    struct cmsghdr *ch = CMSG_FIRSTHDR(&m);
    ch->cmsg_level = SOL_SOCKET;
    ch->cmsg_type = SCM_RIGHTS;
    ch->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(ch), &fd, sizeof fd);
    if (sendmsg(s, &m, 0) < 0) perror("sendmsg");
}
static int recv_fd(int s) {
    char c;
    struct iovec iov = { &c, 1 };
    char buf[CMSG_SPACE(sizeof(int))];
    struct msghdr m = { 0 };
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = buf;
    m.msg_controllen = sizeof buf;
    if (recvmsg(s, &m, 0) < 0) return -1;
    struct cmsghdr *ch = CMSG_FIRSTHDR(&m);
    if (!ch || ch->cmsg_type != SCM_RIGHTS) return -1;
    int fd;
    memcpy(&fd, CMSG_DATA(ch), sizeof fd);
    return fd;
}

/* Everything a write through `fd` can be made by, and what is still allowed. */
static void writes(const char *who, int fd) {
    int pp[2];
    if (pipe(pp) < 0) return;
    T(who);
    E("write", write(fd, "x", 1));
    E("pwrite", pwrite(fd, "x", 1, 0));
    E("writev", writev(fd, &(struct iovec){ "x", 1 }, 1));
    E("pwritev2", pwritev2(fd, &(struct iovec){ "x", 1 }, 1, 0, 0));
    E("punch", fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0, 1));
    if (write(pp[1], "p", 1) != 1) return;
    E("splice", splice(pp[0], NULL, fd, NULL, 1, 0));
    NL();
    T(who);
    E("sendfile", sendfile(fd, fd, &(off_t){ 0 }, 1));
    E("copy_range", copy_file_range(fd, &(off_t){ 0 }, fd, &(off_t){ 8 }, 1, 0));
    E("mmap_shared_rw", (long)mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0));
    void *ro = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0);
    printf(" mmap_shared_r=%s", ro == MAP_FAILED ? en(errno) : "ok");
    E("mprotect_rw", mprotect(ro, 4096, PROT_READ | PROT_WRITE));
    void *pv = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    printf(" mmap_private_rw=%s", pv == MAP_FAILED ? en(errno) : "ok");
    if (pv != MAP_FAILED) ((volatile char *)pv)[0] = 'q';
    E("ftruncate", ftruncate(fd, 4096));
    E("grow", fallocate(fd, 0, 0, 8192));
    N("seals", fcntl(fd, F_GET_SEALS));
    NL();
    close(pp[0]);
    close(pp[1]);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 2 && !strcmp(argv[1], "exec")) {   /* the descriptor across execve */
        writes("exec", atoi(argv[2]));
        return 0;
    }
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) return 1;
    /* A process forked before the memfd exists: it has it only by SCM_RIGHTS. */
    pid_t far = fork();
    if (far == 0) {
        close(sv[0]);
        int fd = recv_fd(sv[1]);
        writes("received", fd);
        char c = 0;
        if (write(sv[1], &c, 1) != 1) _exit(1);
        _exit(0);
    }
    int m = memfd_create("fw", MFD_ALLOW_SEALING);
    if (m < 0 || ftruncate(m, 4096) < 0) { printf("no memfd\n"); return 1; }
    volatile char *live = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, m, 0);
    int go[2];
    if (pipe(go) < 0) return 1;
    /* ...and one forked after it, before the seal. */
    pid_t near = fork();
    if (near == 0) {
        char c;
        if (read(go[0], &c, 1) != 1) _exit(1);
        writes("forked", m);
        _exit(0);
    }
    T("seal");
    E("bad_bits", fcntl(m, F_ADD_SEALS, F_SEAL_FUTURE_WRITE | 0x4000));
    E("future_write", fcntl(m, F_ADD_SEALS, F_SEAL_FUTURE_WRITE));
    E("again", fcntl(m, F_ADD_SEALS, F_SEAL_FUTURE_WRITE | F_SEAL_SHRINK));
    N("seals", fcntl(m, F_GET_SEALS));
    live[0] = 'Z';   /* the mapping made before the seal */
    printf(" live=%c", live[0]);
    NL();
    if (write(go[1], "g", 1) != 1) return 1;
    waitpid(near, NULL, 0);
    send_fd(sv[0], m);
    char c;
    if (read(sv[0], &c, 1) != 1) return 1;
    waitpid(far, NULL, 0);
    writes("sealer", m);

    /* a memfd of no seal beside it is not held by one */
    int other = memfd_create("other", MFD_ALLOW_SEALING);
    T("other");
    E("write", write(other, "x", 1));
    E("mmap_shared_rw", (long)mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, other, 0));
    N("seals", fcntl(other, F_GET_SEALS));
    NL();
    /* refusals of the seal itself: no MFD_ALLOW_SEALING, F_SEAL_SEAL */
    int plain = memfd_create("plain", 0);
    T("refused");
    E("unsealable", fcntl(plain, F_ADD_SEALS, F_SEAL_FUTURE_WRITE));
    fcntl(other, F_ADD_SEALS, F_SEAL_SEAL);
    E("after_seal_seal", fcntl(other, F_ADD_SEALS, F_SEAL_FUTURE_WRITE));
    E("other_write", write(other, "y", 1));
    NL();

    /* many sealed and closed, some kept: the record of a closed one goes,
     * a kept one's stays */
    int keep[8], kn = 0, bad = -1, bad_errno = 0;
    for (int i = 0; i < 3000 && bad < 0; i++) {
        int f = memfd_create("churn", MFD_ALLOW_SEALING);
        if (f < 0 || fcntl(f, F_ADD_SEALS, F_SEAL_FUTURE_WRITE) < 0) {
            bad = i;
            bad_errno = errno;
            break;
        }
        if (i % 400 == 7 && kn < 8) keep[kn++] = f;
        else close(f);
    }
    T("churn");
    N("failed_at", bad);
    printf(" err=%s", bad < 0 ? "ok" : en(bad_errno));
    int held = 0;
    for (int i = 0; i < kn; i++) {
        errno = 0;
        if (write(keep[i], "x", 1) < 0 && errno == EPERM) held++;
    }
    N("kept", kn);
    N("still_sealed", held);
    NL();

    /* across execve */
    int fl = fcntl(m, F_GETFD);
    fcntl(m, F_SETFD, fl & ~FD_CLOEXEC);
    pid_t ex = fork();
    if (ex == 0) {
        char num[16];
        snprintf(num, sizeof num, "%d", m);
        execl("/proc/self/exe", argv[0], "exec", num, (char *)NULL);
        _exit(127);
    }
    waitpid(ex, NULL, 0);
    printf("done\n");
    return 0;
}
