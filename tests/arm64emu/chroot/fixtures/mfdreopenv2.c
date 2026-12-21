/* mfdreopen's rows for the calls a 3.18 host has none of: copy_file_range
 * (4.5) and preadv2/pwritev2 (4.6), through descriptions of a memfd
 * re-opened through its /proc/self/fd link -- their positions where the call
 * names none (offset -1, a NULL offset), their modes in the kernel's order
 * (vfs_copy_file_range: the flags, then generic_file_rw_checks' EBADF for
 * the source's mode, the destination's and an O_APPEND destination), and
 * one description at both ends, whose one position makes the two ranges
 * overlap (EINVAL).
 *
 * Self-checking like mfdreopen (the block is what a real kernel prints for
 * this program), and run over the same tiers.
 *
 * NEEDS-HOST-SYSCALL: copy-file-range preadv2 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <unistd.h>

#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 2
#endif

static const char *en(int e) {
    switch (e) {
    case 0: return "ok";
    case EBADF: return "EBADF";
    case EINVAL: return "EINVAL";
    default: { static char b[16]; snprintf(b, sizeof b, "e%d", e); return b; }
    }
}
/* One call a statement (see mfdreopen.c). */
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
static void content(int m) {
    char b[64] = { 0 };
    ssize_t n = pread(m, b, sizeof b - 1, 0);
    printf("content=%zd:%s\n", n, b);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int m = memfd_create("t", MFD_ALLOW_SEALING);
    if (m < 0 || write(m, "hello world", 11) != 11) { printf("no memfd\n"); return 1; }
    int r = open(link_of(m), O_RDONLY);
    int rw = open(link_of(m), O_RDWR);
    int w = open(link_of(m), O_WRONLY | O_APPEND);
    if (r < 0 || rw < 0 || w < 0) { printf("no reopen\n"); return 1; }

    char v[4] = { 0 };
    lseek(r, 6, SEEK_SET);
    T("v2");
    N("preadv2_cur", preadv2(r, &(struct iovec){ v, 2 }, 1, -1, 0));
    printf(":%s", v);
    N("pos", pos(r));
    N("preadv2_at", preadv2(r, &(struct iovec){ v, 2 }, 1, 0, 0));
    printf(":%s", v);
    N("pos", pos(r));
    E("pwritev2_ro", pwritev2(r, &(struct iovec){ "x", 1 }, 1, -1, 0));
    lseek(rw, 1, SEEK_SET);
    N("pwritev2_cur", pwritev2(rw, &(struct iovec){ "EL", 2 }, 1, -1, 0));
    N("rw_pos", pos(rw));
    N("pwritev2_at", pwritev2(rw, &(struct iovec){ "H", 1 }, 1, 0, 0));
    N("rw_pos", pos(rw));
    N("pwritev2_append", pwritev2(w, &(struct iovec){ "!", 1 }, 1, -1, 0));
    N("w_pos", pos(w));
    N("orig", pos(m));
    NL();
    content(m);

    lseek(r, 0, SEEK_SET);
    lseek(rw, 8, SEEK_SET);
    T("cfr");
    N("copy", copy_file_range(r, NULL, rw, NULL, 3, 0));
    N("r_pos", pos(r));
    N("rw_pos", pos(rw));
    loff_t oi = 0, oo = 2;
    N("copy_at", copy_file_range(r, &oi, rw, &oo, 2, 0));
    N("off_in", oi);
    N("off_out", oo);
    N("r_pos", pos(r));
    N("rw_pos", pos(rw));
    NL();
    T("cfr");
    E("flags", copy_file_range(r, NULL, rw, NULL, 1, 1));
    E("to_ro", copy_file_range(rw, NULL, r, NULL, 1, 0));
    E("from_wo", copy_file_range(w, NULL, rw, NULL, 1, 0));
    E("to_append", copy_file_range(r, NULL, w, NULL, 1, 0));
    lseek(rw, 0, SEEK_SET);
    E("same", copy_file_range(rw, NULL, rw, NULL, 2, 0));
    N("rw_pos", pos(rw));
    NL();
    content(m);
    printf("done\n");
    return 0;
}
