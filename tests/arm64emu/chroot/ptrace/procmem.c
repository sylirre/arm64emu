/* Self-checking test: /proc/<pid>/mem, a process's own and a tracee's.
 *
 * The file is an address space, moved through as a tracer's ptrace moves it
 * (FOLL_FORCE): a PROT_NONE page reads, a read-only private one -- code
 * included -- takes a write, the hole under a stack grows to meet a read.
 * gdb writes a byte of its own through /proc/self/mem to decide whether to
 * use the file at all, then moves every byte of its inferior's memory
 * through /proc/<pid>/task/<lwp>/mem with pread64/pwrite64; gdbserver has no
 * other way, and lseeks for an address past 2^63.
 *
 *   self      the process's own: gdb's probe, the forced reads and writes,
 *             a rewrite of its own code then run, a read across the end of a
 *             mapping (short) and at a hole (EIO), a buffer that is not
 *             there (EFAULT), the stack grown;
 *   position  read/write at the file position, any u64 (FMODE_UNSIGNED_OFFSET:
 *             a tagged address past 2^63 reads untagged; 2^64 - 8 reads as an
 *             error from lseek and is EOVERFLOW for a transfer that would
 *             pass 2^64), moved only by a call that did not fail, shared with
 *             a dup; pread64 refuses a negative one;
 *   vector    readv/preadv/preadv2: segment by segment, the progress kept
 *             where a later one faults, RWF_HIPRI the only flag;
 *   file      what else the file is: fstat, mmap, the splice family,
 *             ftruncate, fallocate, the access modes, O_DIRECTORY;
 *   exec      a descriptor kept across the process's own exec moves nothing;
 *   traced    a tracee's, by gdb's spelling, at its stops: the same forced
 *             access, PEEKDATA's too, the tracee seeing what was written; at
 *             its exec stop the old descriptor moves nothing and a new one
 *             reads the new image; its zombie's is refused, the descriptor
 *             open on it moves nothing.
 *
 * Every answer was taken from a native kernel running this program built for
 * the host. What the emulator cannot do -- read a tracee that is running, or
 * a process it does not trace -- is not asked.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#define PG 4096

#ifndef RWF_HIPRI
#define RWF_HIPRI 0x1
#endif
#ifndef RWF_NOWAIT
#define RWF_NOWAIT 0x8
#endif

/* Code the self leg rewrites through the file, as a debugger plants a
 * breakpoint: `mov w0, #1` after a landing pad, made `mov w0, #2`. */
__asm__(".text\n"
        ".p2align 2\n"
        ".globl pm_one\n"
        ".type pm_one, %function\n"
        "pm_one:\n"
        "    hint #34\n"
        "    mov w0, #1\n"
        "    ret\n"
        ".size pm_one, .-pm_one\n");
int pm_one(void);

static char buf[64] = "the quick brown fox jumps over the lazy dog";
static char big[3 * PG];
static int fails;

#define CHECK(cond, ...)                                       \
    do {                                                       \
        if (!(cond)) {                                         \
            printf("FAIL " __VA_ARGS__);                       \
            printf("\n");                                      \
            fails++;                                           \
        }                                                      \
    } while (0)

static off_t at(const void *p) { return (off_t)(uintptr_t)p; }

/* Three pages: PROT_NONE 'n's, read-only 'r's, and a hole. */
static char *three(char a, char b) {
    char *p = mmap(NULL, 3 * PG, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return NULL;
    memset(p, a, PG);
    memset(p + PG, b, PG);
    munmap(p + 2 * PG, PG);
    mprotect(p, PG, PROT_NONE);
    mprotect(p + PG, PG, PROT_READ);
    return p;
}

static void self_leg(int fd, char *p) {
    char got[64];
    /* gdb's probe (proc_mem_file_is_writable): a byte of a variable. */
    volatile unsigned char probe = 0;
    unsigned char b = 0x55;
    ssize_t n = pwrite(fd, &b, 1, at((const void *)&probe));
    CHECK(n == 1 && probe == 0x55, "self: gdb's probe: %zd, %#x", n, probe);
    n = pread(fd, got, sizeof got, at(buf));
    CHECK(n == 64 && !memcmp(got, buf, 64), "self: pread: %zd", n);
    n = pread(fd, got, 16, at(p));
    CHECK(n == 16 && got[0] == 'n' && got[15] == 'n', "self: PROT_NONE read: %zd", n);
    n = pwrite(fd, "W", 1, at(p + PG));
    CHECK(n == 1 && p[PG] == 'W', "self: read-only write: %zd, %c", n, p[PG]);
    /* The code, then run. */
    int (*volatile fn)(void) = pm_one;
    unsigned w = 0;
    n = pread(fd, &w, 4, at((const char *)fn + 4));
    CHECK(n == 4 && w == 0x52800020, "self: code read: %zd, %#x", n, w);
    w = 0x52800040;
    n = pwrite(fd, &w, 4, at((const char *)fn + 4));
    int r = fn();
    CHECK(n == 4 && r == 2, "self: code rewritten: %zd, runs to %d", n, r);
    /* Across the end of the mapping: what is there; at the hole: EIO. */
    n = pread(fd, big, 2 * PG, at(p + PG));
    CHECK(n == PG, "self: read past the mapping's end: %zd", n);
    errno = 0;
    n = pread(fd, got, 16, at(p + 2 * PG));
    CHECK(n == -1 && errno == EIO, "self: read at a hole: %zd %s", n, strerror(errno));
    /* A buffer that is not there, either way. */
    errno = 0;
    n = pread(fd, p + 2 * PG, 16, at(buf));
    CHECK(n == -1 && errno == EFAULT, "self: read into no buffer: %zd %s", n, strerror(errno));
    errno = 0;
    n = pwrite(fd, p + 2 * PG, 16, at(big));
    CHECK(n == -1 && errno == EFAULT, "self: write from no buffer: %zd %s", n, strerror(errno));
    /* A megabyte below the stack: grown to meet the read. */
    char here;
    uintptr_t low = ((uintptr_t)&here & ~(uintptr_t)(PG - 1)) - (1u << 20);
    memset(got, 1, 8);
    n = pread(fd, got, 8, (off_t)low);
    CHECK(n == 8 && !got[0] && !got[7], "self: read below the stack: %zd", n);
}

static void position_leg(int fd, char *p) {
    char got[64];
    off_t a = at(buf);
    CHECK(lseek(fd, a, SEEK_SET) == a, "position: lseek SEEK_SET");
    ssize_t n = read(fd, got, 10);
    CHECK(n == 10 && !memcmp(got, "the quick ", 10), "position: read: %zd", n);
    CHECK(lseek(fd, 0, SEEK_CUR) == a + 10, "position: moved by the read");
    CHECK(lseek(fd, -6, SEEK_CUR) == a + 4, "position: SEEK_CUR back");
    n = write(fd, "QUICK", 5);
    CHECK(n == 5 && !memcmp(buf, "the QUICK", 9), "position: write: %zd %.9s", n, buf);
    CHECK(lseek(fd, 0, SEEK_CUR) == a + 9, "position: moved by the write");
    /* A call that fails leaves it. */
    lseek(fd, at(p + 2 * PG), SEEK_SET);
    errno = 0;
    n = read(fd, got, 8);
    CHECK(n == -1 && errno == EIO && lseek(fd, 0, SEEK_CUR) == at(p + 2 * PG),
          "position: a failed read: %zd %s", n, strerror(errno));
    /* Shared with a dup: one open description. */
    int d = dup(fd);
    lseek(d, a + 4, SEEK_SET);
    CHECK(lseek(fd, 0, SEEK_CUR) == a + 4, "position: shared with a dup");
    close(d);
    errno = 0;
    CHECK(lseek(fd, 0, SEEK_END) == -1 && errno == EINVAL, "position: SEEK_END: %s",
          strerror(errno));
    /* Past 2^63: a tagged address, which the access untags. */
    uint64_t t = (1ull << 63) | (uint64_t)(uintptr_t)buf;
    CHECK((uint64_t)lseek(fd, (off_t)t, SEEK_SET) == t, "position: lseek past 2^63");
    n = read(fd, got, 9);
    CHECK(n == 9 && !memcmp(got, "the QUICK", 9), "position: read past 2^63: %zd", n);
    CHECK((uint64_t)lseek(fd, 0, SEEK_CUR) == t + 9, "position: past 2^63, moved");
    errno = 0;
    n = pread(fd, got, 9, (off_t)t);
    CHECK(n == -1 && errno == EINVAL, "position: pread64 past 2^63: %zd %s", n,
          strerror(errno));
    /* 2^64 - 8: an lseek that reads as an error, done all the same. */
    errno = 0;
    off_t r = lseek(fd, -8, SEEK_SET);
    CHECK(r == -1 && errno == 8, "position: lseek to 2^64 - 8: %lld %d", (long long)r, errno);
    errno = 0;
    n = read(fd, got, 16);
    CHECK(n == -1 && errno == EOVERFLOW, "position: read past 2^64: %zd %s", n,
          strerror(errno));
    errno = 0;
    n = read(fd, got, 4);
    CHECK(n == -1 && errno == EIO, "position: read below 2^64: %zd %s", n, strerror(errno));
    errno = 0;
    CHECK(lseek(fd, -8, SEEK_CUR) == -1 && errno == 16,
          "position: lseek SEEK_CUR to 2^64 - 16: %d", errno);
}

static void vector_leg(int fd, char *p) {
    char got[16];
    off_t a = at(buf);
    struct iovec iv[2] = { { got, 4 }, { got + 4, 5 } };
    memset(got, 0, sizeof got);
    ssize_t n = preadv(fd, iv, 2, a);
    CHECK(n == 9 && !memcmp(got, "the QUICK", 9), "vector: preadv: %zd", n);
    /* A segment that faults: the ones before it stand. */
    iv[1].iov_base = p + 2 * PG;
    lseek(fd, a, SEEK_SET);
    n = readv(fd, iv, 2);
    CHECK(n == 4 && lseek(fd, 0, SEEK_CUR) == a + 4, "vector: readv, a segment faults: %zd",
          n);
    iv[1].iov_base = got + 4;
    errno = 0;
    n = preadv2(fd, iv, 1, a, RWF_NOWAIT);
    CHECK(n == -1 && errno == EOPNOTSUPP, "vector: RWF_NOWAIT: %zd %s", n, strerror(errno));
    n = preadv2(fd, iv, 1, a, RWF_HIPRI);
    CHECK(n == 4, "vector: RWF_HIPRI: %zd %s", n, strerror(errno));
    struct iovec none = { got, 0 };
    n = preadv2(fd, &none, 1, a, RWF_NOWAIT);
    CHECK(n == 0, "vector: RWF_NOWAIT, nothing to move: %zd %s", n, strerror(errno));
    lseek(fd, a + 4, SEEK_SET);
    n = preadv2(fd, iv, 1, -1, 0);
    CHECK(n == 4 && !memcmp(got, "QUIC", 4) && lseek(fd, 0, SEEK_CUR) == a + 8,
          "vector: preadv2 at the position: %zd", n);
    struct iovec neg = { got, (size_t)-1 };
    errno = 0;
    n = readv(fd, &neg, 1);
    CHECK(n == -1 && errno == EINVAL, "vector: a negative length: %zd %s", n, strerror(errno));
    n = pwritev(fd, iv, 1, at(big));
    CHECK(n == 4 && !memcmp(big, "QUIC", 4), "vector: pwritev: %zd", n);
}

static void file_leg(int fd) {
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 07777) == 0600 &&
          st.st_size == 0, "file: fstat: %o %lld", st.st_mode, (long long)st.st_size);
    errno = 0;
    CHECK(mmap(NULL, PG, PROT_READ, MAP_PRIVATE, fd, 0) == MAP_FAILED && errno == ENODEV,
          "file: mmap: %s", strerror(errno));
    /* No splice_read: the splice family's refusals, sendfile's EOVERFLOW
     * past procfs's s_maxbytes (2^31 - 1) -- where a static program's data
     * is not, and a heap or a stack is. */
    int pp[2], mf = memfd_create("out", 0);
    if (pipe(pp) == 0) {
        off_t o = at(buf);
        errno = 0;
        ssize_t n = sendfile(pp[1], fd, &o, 8);
        int low = (uintptr_t)buf < 0x7fffffff ? EINVAL : EOVERFLOW;
        CHECK(n == -1 && errno == low, "file: sendfile from it: %zd %s", n, strerror(errno));
        o = 0x7fff00000000;
        errno = 0;
        n = sendfile(pp[1], fd, &o, 8);
        CHECK(n == -1 && errno == EOVERFLOW, "file: sendfile from it, high: %zd %s", n,
              strerror(errno));
        /* Nothing to move is nothing moved, before the splice_read is asked
         * for -- except from past procfs's s_maxbytes, and into a file that
         * appends, which no splice takes. */
        o = 4096;
        n = sendfile(pp[1], fd, &o, 0);
        CHECK(n == 0, "file: sendfile of nothing: %zd %s", n, strerror(errno));
        o = 0x7fff00000000;
        errno = 0;
        n = sendfile(pp[1], fd, &o, 0);
        CHECK(n == -1 && errno == EOVERFLOW, "file: sendfile of nothing, high: %zd %s", n,
              strerror(errno));
        int af = memfd_create("app", 0);
        o = 4096;
        errno = 0;
        n = af >= 0 && fcntl(af, F_SETFL, O_APPEND) == 0 ? sendfile(af, fd, &o, 0) : -2;
        CHECK(n == -1 && errno == EINVAL, "file: sendfile of nothing to an appending file: %zd %s",
              n, strerror(errno));
        if (af >= 0) close(af);
        errno = 0;
        n = splice(fd, NULL, pp[1], NULL, 8, 0);
        CHECK(n == -1 && errno == EINVAL, "file: splice from it: %zd %s", n, strerror(errno));
        n = splice(fd, NULL, pp[1], NULL, 0, 0);
        CHECK(n == 0, "file: splice of nothing: %zd %s", n, strerror(errno));
        /* __do_splice's own refusals come ahead of do_splice's: an offset
         * for a pipe end (even one that does not write), a bad offset. */
        errno = 0;
        n = splice(fd, NULL, pp[0], &o, 8, 0);
        CHECK(n == -1 && errno == ESPIPE, "file: splice to a pipe at an offset: %zd %s", n,
              strerror(errno));
        errno = 0;
        n = splice(fd, (loff_t *)8, pp[1], NULL, 8, 0);
        CHECK(n == -1 && errno == EFAULT, "file: splice from a bad offset: %zd %s", n,
              strerror(errno));
        errno = 0;
        n = splice(fd, NULL, pp[1], NULL, 8, 0x10);
        CHECK(n == -1 && errno == EINVAL, "file: splice with an unknown flag: %zd %s", n,
              strerror(errno));
        errno = 0;
        n = copy_file_range(fd, NULL, mf, NULL, 8, 0);
        CHECK(n == -1 && errno == EXDEV, "file: copy_file_range from it: %zd %s", n,
              strerror(errno));
        close(pp[0]);
        close(pp[1]);
    }
    close(mf);
    errno = 0;
    CHECK(ftruncate(fd, 100) == 0, "file: ftruncate: %s", strerror(errno));
    errno = 0;
    CHECK(ftruncate(fd, 1l << 31) == -1 && errno == EFBIG, "file: ftruncate past 2^31: %s",
          strerror(errno));
    errno = 0;
    CHECK(fallocate(fd, 0, 0, 100) == -1 && errno == EOPNOTSUPP, "file: fallocate: %s",
          strerror(errno));
    char got[8];
    CHECK(pread(fd, got, 8, at(buf)) == 8 && !memcmp(got, "the QUIC", 8),
          "file: reads on after all that");
    int ro = open("/proc/self/mem", O_RDONLY);
    errno = 0;
    CHECK(ro >= 0 && pwrite(ro, "x", 1, at(big)) == -1 && errno == EBADF,
          "file: write to a read-only one: %s", strerror(errno));
    errno = 0;
    CHECK(ftruncate(ro, 0) == -1 && errno == EINVAL, "file: ftruncate a read-only one: %s",
          strerror(errno));
    errno = 0;
    CHECK(fallocate(ro, 0, 0, 100) == -1 && errno == EBADF,
          "file: fallocate a read-only one: %s", strerror(errno));
    close(ro);
    int wo = open("/proc/thread-self/mem", O_WRONLY);
    errno = 0;
    CHECK(wo >= 0 && pread(wo, got, 1, at(buf)) == -1 && errno == EBADF,
          "file: read from a write-only one: %s", strerror(errno));
    close(wo);
    errno = 0;
    CHECK(open("/proc/self/mem", O_RDONLY | O_DIRECTORY) == -1 && errno == ENOTDIR,
          "file: O_DIRECTORY: %s", strerror(errno));
}

/* The exec'd image: the descriptor its predecessor opened moves nothing. */
static int after_exec(int fd) {
    char got[8];
    ssize_t n = pread(fd, got, 8, at(buf));
    ssize_t m = pwrite(fd, "x", 1, at(big));
    if (n != 0 || m != 0) {
        printf("FAIL exec: the old image's descriptor: read %zd, write %zd\n", n, m);
        return 1;
    }
    printf("OK\n");
    return 0;
}

/* The child opens its own: a descriptor holds the address space of the
 * process that opened it, and an inherited one is still the parent's. */
static void exec_leg(char *self) {
    int out[2];
    if (pipe(out)) { CHECK(0, "exec: setup"); return; }
    pid_t k = fork();
    if (k == 0) {
        int fd = open("/proc/self/mem", O_RDWR);
        char arg[16];
        snprintf(arg, sizeof arg, "%d", fd);
        dup2(out[1], 1);
        execl("/proc/self/exe", self, "exec", arg, (char *)NULL);
        _exit(127);
    }
    close(out[1]);
    char line[128] = "";
    size_t got = 0;
    ssize_t n;
    while (got < sizeof line - 1 && (n = read(out[0], line + got, sizeof line - 1 - got)) > 0)
        got += (size_t)n;
    line[got] = 0;
    int st;
    waitpid(k, &st, 0);
    CHECK(!strcmp(line, "OK\n") && WIFEXITED(st) && !WEXITSTATUS(st), "exec: %s", line);
    close(out[0]);
}

static void traced_leg(char *self) {
    int sync[2];
    if (pipe(sync)) { CHECK(0, "traced: setup"); return; }
    pid_t k = fork();
    if (k == 0) {
        char *q = three('N', 'R');
        strcpy(buf, "the child's buffer");
        uintptr_t a[2] = { (uintptr_t)q, (uintptr_t)&q };
        if (write(sync[1], a, sizeof a) != sizeof a) _exit(2);
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        raise(SIGSTOP);
        if (q[PG] != 'T' || q[PG + 1] != 'R') _exit(3);
        if (strcmp(buf, "the tracer's words")) _exit(4);
        execl("/proc/self/exe", self, "exit", (char *)NULL);
        _exit(5);
    }
    uintptr_t a[2];
    if (read(sync[0], a, sizeof a) != sizeof a) { CHECK(0, "traced: no addresses"); return; }
    char *q = (char *)a[0];
    int st;
    waitpid(k, &st, 0);
    CHECK(WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP, "traced: first stop %#x", st);
    char path[64], got[32];
    snprintf(path, sizeof path, "/proc/%d/task/%d/mem", k, k);
    int fd = open(path, O_RDWR);
    CHECK(fd >= 0, "traced: open %s: %s", path, strerror(errno));
    ssize_t n = pread(fd, got, 19, at(buf));
    CHECK(n == 19 && !strcmp(got, "the child's buffer"), "traced: pread: %zd", n);
    n = pread(fd, got, 16, at(q));
    CHECK(n == 16 && got[0] == 'N' && got[15] == 'N', "traced: PROT_NONE read: %zd", n);
    errno = 0;
    long w = ptrace(PTRACE_PEEKDATA, k, q, 0);
    CHECK(!errno && !memcmp(&w, "NNNNNNNN", 8), "traced: PEEKDATA of PROT_NONE: %s",
          strerror(errno));
    n = pwrite(fd, "T", 1, at(q + PG));
    CHECK(n == 1, "traced: read-only write: %zd %s", n, strerror(errno));
    n = pwrite(fd, "the tracer's words", 19, at(buf));
    CHECK(n == 19, "traced: pwrite: %zd", n);
    n = pread(fd, big, 2 * PG, at(q + PG));
    CHECK(n == PG && big[0] == 'T' && big[1] == 'R', "traced: read past the mapping's end: %zd",
          n);
    errno = 0;
    n = pread(fd, got, 8, at(q + 2 * PG));
    CHECK(n == -1 && errno == EIO, "traced: read at a hole: %zd %s", n, strerror(errno));
    uintptr_t low = (a[1] & ~(uintptr_t)(PG - 1)) - (1u << 20);
    n = pread(fd, got, 8, (off_t)low);
    CHECK(n == 8, "traced: read below its stack: %zd %s", n, strerror(errno));
    snprintf(path, sizeof path, "/proc/%d/mem", k);
    int ro = open(path, O_RDONLY);
    CHECK(ro >= 0, "traced: open %s: %s", path, strerror(errno));
    /* On to the exec: the old descriptors move nothing there, a new one
     * reads the new image. */
    ptrace(PTRACE_CONT, k, 0, 0);
    waitpid(k, &st, 0);
    CHECK(WIFSTOPPED(st) && WSTOPSIG(st) == SIGTRAP, "traced: exec stop %#x", st);
    n = pread(fd, got, 8, at(buf));
    ssize_t m = pread(ro, got, 8, at(buf));
    CHECK(n == 0 && m == 0, "traced: the old image's descriptors: %zd %zd", n, m);
    n = pwrite(fd, "x", 1, at(buf));
    CHECK(n == 0, "traced: the old image's descriptor, written: %zd", n);
    int nfd = open(path, O_RDWR);
    errno = 0;
    w = ptrace(PTRACE_PEEKDATA, k, buf, 0);
    n = nfd >= 0 ? pread(nfd, got, 8, at(buf)) : -1;
    CHECK(n == 8 && !memcmp(got, &w, 8) && !memcmp(got, "the quic", 8),
          "traced: the new image: %zd %s", n, strerror(errno));
    /* Its end: a zombie's. */
    ptrace(PTRACE_CONT, k, 0, 0);
    siginfo_t si;
    memset(&si, 0, sizeof si);
    waitid(P_PID, k, &si, WEXITED | WNOWAIT);
    CHECK(si.si_code == CLD_EXITED && si.si_status == 0, "traced: exit %d %d", si.si_code,
          si.si_status);
    n = nfd >= 0 ? pread(nfd, got, 8, at(buf)) : -1;
    CHECK(n == 0, "traced: a zombie's, read: %zd %s", n, strerror(errno));
    errno = 0;
    int z = open(path, O_RDONLY);
    CHECK(z == -1 && errno == EACCES, "traced: a zombie's, opened: %d %s", z, strerror(errno));
    waitpid(k, &st, 0);
    close(fd);
    close(ro);
    if (nfd >= 0) close(nfd);
    close(sync[0]);
    close(sync[1]);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 2 && !strcmp(argv[1], "exec")) return after_exec(atoi(argv[2]));
    if (argc > 1 && !strcmp(argv[1], "exit")) return 0;
    char *p = three('n', 'r');
    int fd = open("/proc/self/mem", O_RDWR);
    if (!p || fd < 0) {
        printf("FAIL open /proc/self/mem: %s\n", strerror(errno));
        return 1;
    }
    self_leg(fd, p);
    position_leg(fd, p);
    vector_leg(fd, p);
    file_leg(fd);
    exec_leg(argv[0]);
    traced_leg(argv[0]);
    if (fails) return 1;
    printf("OK\n");
    return 0;
}
