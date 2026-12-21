/* mfdreopen's row for a lock that is taken: a read lock, which the mode of a
 * memfd re-opened read-only through its /proc/self/fd link allows, and its
 * release. (The write lock that mode refuses, EBADF, is mfdreopen's: the
 * emulator decides it for a description it keeps.)
 *
 * Android's SELinux policy refuses every lock on a memfd -- F_SETLK,
 * F_OFD_SETLK and flock, a read lock or a write one -- with EACCES, on every
 * device the emulator has met (a Zenfone 10's 5.15, a Pixel 5's 4.19, a
 * Galaxy S7's 3.18), where a regular file of the app's locks fine. The
 * emulator hands a guest's lock to its host, whose answer that is, so this
 * row is skipped where the host refuses one (the memfd-lock probe,
 * hostenv.sh).
 *
 * Self-checking like mfdreopen (the block is what a real kernel prints for
 * this program), and run over the same tiers.
 *
 * NEEDS-HOST-SYSCALL: memfd-lock */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 2
#endif

static const char *en(int e) {
    switch (e) {
    case EBADF: return "EBADF";
    case EACCES: return "EACCES";
    case EAGAIN: return "EAGAIN";
    case EINVAL: return "EINVAL";
    default: { static char b[16]; snprintf(b, sizeof b, "e%d", e); return b; }
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int m = memfd_create("t", MFD_ALLOW_SEALING);
    if (m < 0 || write(m, "hello world", 11) != 11) { printf("no memfd\n"); return 1; }
    char lk[48];
    snprintf(lk, sizeof lk, "/proc/self/fd/%d", m);
    int r = open(lk, O_RDONLY);
    printf("ro open=%s", r < 0 ? en(errno) : "ok");
    struct flock rl = { .l_type = F_RDLCK, .l_whence = SEEK_SET, .l_len = 1 };
    errno = 0;
    int k = fcntl(r, F_SETLK, &rl);
    printf(" setlk_rd=%s", k < 0 ? en(errno) : "ok");
    rl.l_type = F_UNLCK;
    errno = 0;
    k = fcntl(r, F_SETLK, &rl);
    printf(" unlock=%s\n", k < 0 ? en(errno) : "ok");
    printf("done\n");
    return 0;
}
