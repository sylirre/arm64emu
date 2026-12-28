/* madvise(MADV_DONTNEED) of anonymous memory gives it back: the pages leave
 * the resident set, not only read as zeroes from then on. A thread's exit is
 * where most programs do it, glibc giving back all but a little of the
 * thread's stack each time. The emulator wrote the zeroes itself once, over
 * the whole range, so memory the guest had never touched was the host's to
 * find just as the guest let go of it.
 *
 * And what must not change by it: the bytes on either side of a range that
 * begins or ends inside a host page (a host's are bigger than the guest's on
 * some devices), and a locked range, whose pages the host keeps and which
 * MADV_DONTNEED_LOCKED discards all the same.
 *
 * Self-checking: under qemu-user the resident set is qemu's own. Compiled and
 * run natively on x86-64 it prints exactly this block too. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#ifndef MADV_DONTNEED_LOCKED
#define MADV_DONTNEED_LOCKED 24
#endif
#define MB (1024L * 1024)

/* VmRSS in kB, without stdio, whose buffers are memory too. */
static long rss_kb(void) {
    static char b[8192];
    int fd = open("/proc/self/status", O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, b, sizeof b - 1);
    close(fd);
    b[n > 0 ? n : 0] = 0;
    char *p = strstr(b, "\nVmRSS:");
    return p ? strtol(p + 7, NULL, 10) : -1;
}
/* Has it come to be below (dir < 0) or above `kb`? Asked for a while: the
 * figure may be a sample some moments old. */
static int settles(int dir, long kb) {
    for (int i = 0; i < 300; i++) {
        long r = rss_kb();
        if (r >= 0 && (dir < 0 ? r <= kb : r >= kb)) return 1;
        nanosleep(&(struct timespec){ 0, 10 * 1000000 }, NULL);
    }
    return 0;
}
static int all(const char *p, size_t n, char v) {
    for (size_t i = 0; i < n; i++) if (p[i] != v) return 0;
    return 1;
}
static void *idle(void *a) { return a; }

int main(void) {
    const size_t len = 64 * MB, pg = 4096;
    char *m = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) { printf("mmap failed\n"); return 1; }
    long before = rss_kb();
    memset(m, 'x', len);
    printf("touched=%d\n", settles(1, before + 60 * 1024));
    int r = madvise(m, len, MADV_DONTNEED);
    printf("dontneed=%d given_back=%d\n", r, settles(-1, before + 4 * 1024));
    printf("zero=%d\n", all(m, 64 * 1024, 0));

    /* 32 threads one after another: their stacks, 8 MB each and hardly
     * touched, are nobody's memory afterwards. */
    for (int i = 0; i < 32; i++) {
        pthread_t t;
        pthread_attr_t at;
        pthread_attr_init(&at);
        pthread_attr_setstacksize(&at, 8 * MB);
        if (pthread_create(&t, &at, idle, NULL) || pthread_join(t, NULL)) {
            printf("thread failed\n");
            return 1;
        }
    }
    printf("threads=%d\n", settles(-1, before + 4 * 1024));

    /* A range inside a mapping, page by page of the guest's. */
    memset(m, 'y', 16 * pg);
    r = madvise(m + 3 * pg, 5 * pg, MADV_DONTNEED);
    printf("inside=%d %d %d %d\n", r, all(m, 3 * pg, 'y'), all(m + 3 * pg, 5 * pg, 0),
           all(m + 8 * pg, 8 * pg, 'y'));

    /* Locked: refused, and nothing discarded; then the advice made for it. */
    int lk = mlock(m, 16 * pg);
    memset(m, 'z', 16 * pg);
    r = madvise(m, 8 * pg, MADV_DONTNEED);
    printf("locked=%d %d %d\n", lk, r, all(m, 16 * pg, 'z'));
    r = madvise(m, 8 * pg, MADV_DONTNEED_LOCKED);
    printf("locked_too=%d %d %d\n", r, all(m, 8 * pg, 0), all(m + 8 * pg, 8 * pg, 'z'));
    printf("done\n");
    return 0;
}
