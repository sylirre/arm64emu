/* untouched [-c rounds] [ms]: a host process (no emulator) that maps memory it
 * then never touches, and watches how much of it becomes resident anyway --
 * vachurn_diag.sh's control for the vachurn row's growth on GitHub's runners.
 *
 * There, the emulator's process table (proctab_init's MAP_SHARED anonymous
 * table, 4096 entries of 19216 bytes) gained every page of its first 8 MB,
 * in address order over about 10 ms, some 30-50 ms into the run, while libc's
 * and libm's text became resident whole: no code of the emulator's reads them
 * so. Reading a process's memory from outside it (/proc/<pid>/mem,
 * process_vm_readv) would: a shared or a file page read in is resident and
 * counted, where a private anonymous one read in is only the zero page. And
 * so it was: the trace this goes with (vachurn_diag.sh) found a root daemon
 * of the runners', provjobd, faulting the table's pages in through pread64
 * on /proc/<pid>/mem -- the emulator's, though never this control's, so it
 * picks the processes it reads by something this one lacks.
 *
 * So this maps the table's shape (and reads one byte of each entry, as
 * entry_of() does, for the same 16 MB to start from), a 2 MB shared and a
 * 16 MB private anonymous mapping beside it, and then for `ms` milliseconds
 * (300 by default) only reads its own /proc/self/pagemap, which faults
 * nothing in: a line at the start and one at every change, of the present
 * pages of each and of libc's text, with VmRSS. -c also churns `rounds`
 * host mmap/munmap pairs of 16 MB through the first part of the wait, each
 * touching one page, as vachurn's guest does; a process that does nothing
 * may be one that nothing looks at.
 *
 * Present in pagemap counts the zero page too, so a private mapping read in
 * from outside shows there though its RSS stays flat. */
#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define ENT_SIZE 19216UL   /* sizeof(struct ProcEnt) on an LP64 host */
#define ENT_MAX  4096UL    /* PROCTAB_MAX */

static int pm_fd = -1;
static unsigned long pgsz;

/* Present pages of [base, base+len), from this process's own pagemap. */
static unsigned long present(uintptr_t base, size_t len) {
    static uint64_t buf[4096];
    unsigned long n = 0;
    uintptr_t p = base, end = base + len;
    while (p < end) {
        size_t cnt = (end - p) / pgsz;
        if (cnt > 4096) cnt = 4096;
        ssize_t r = pread(pm_fd, buf, cnt * sizeof buf[0], (off_t)(p / pgsz) * 8);
        if (r <= 0) break;
        size_t got = (size_t)r / sizeof buf[0];
        for (size_t i = 0; i < got; i++)
            if (buf[i] >> 63 & 1) n++;
        p += got * pgsz;
    }
    return n;
}

static long vmrss(void) {
    char line[256];
    long v = -1;
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return -1;
    while (fgets(line, sizeof line, f))
        if (sscanf(line, "VmRSS: %ld", &v) == 1) break;
    fclose(f);
    return v;
}

/* libc's text mapping, from /proc/self/maps. */
static void libc_text(uintptr_t *start, size_t *len) {
    char line[512];
    unsigned long a, b;
    char perms[8];
    FILE *f = fopen("/proc/self/maps", "r");
    *start = 0, *len = 0;
    if (!f) return;
    while (fgets(line, sizeof line, f))
        if (sscanf(line, "%lx-%lx %7s", &a, &b, perms) == 3 &&
            strcmp(perms, "r-xp") == 0 &&
            (strstr(line, "/libc.so") || strstr(line, "/libc-"))) {
            *start = a, *len = b - a;
            break;
        }
    fclose(f);
}

static long ms_since(const struct timespec *t0) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (t.tv_sec - t0->tv_sec) * 1000 + (t.tv_nsec - t0->tv_nsec) / 1000000;
}

int main(int argc, char **argv) {
    long rounds = 0, ms = 300;
    int a = 1;
    if (a + 1 < argc && strcmp(argv[a], "-c") == 0) rounds = atol(argv[a + 1]), a += 2;
    if (a < argc) ms = atol(argv[a]);

    pgsz = (unsigned long)sysconf(_SC_PAGESIZE);
    pm_fd = open("/proc/self/pagemap", O_RDONLY);
    if (pm_fd < 0) { perror("untouched: /proc/self/pagemap"); return 1; }

    size_t tlen = (ENT_MAX * ENT_SIZE + pgsz - 1) / pgsz * pgsz;
    size_t slen = 2UL << 20, plen = 16UL << 20;
    char *tab = mmap(NULL, tlen, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    char *shm = mmap(NULL, slen, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    char *prv = mmap(NULL, plen, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tab == MAP_FAILED || shm == MAP_FAILED || prv == MAP_FAILED) {
        perror("untouched: mmap");
        return 1;
    }
    volatile char sink = 0;
    for (unsigned long i = 0; i < ENT_MAX; i++) sink += tab[i * ENT_SIZE];
    (void)sink;

    uintptr_t lt;
    size_t ll;
    libc_text(&lt, &ll);

    printf("    table %lu pages, 2 MB shared %lu, 16 MB private %lu, libc text %lu"
           " (pid %ld)\n", (unsigned long)(tlen / pgsz), (unsigned long)(slen / pgsz),
           (unsigned long)(plen / pgsz), (unsigned long)(ll / pgsz), (long)getpid());
    fflush(stdout);

    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    unsigned long last[4] = { ~0UL, ~0UL, ~0UL, ~0UL };
    long done = 0, now;
    do {
        now = ms_since(&t0);
        unsigned long c[4] = {
            present((uintptr_t)tab, tlen), present((uintptr_t)shm, slen),
            present((uintptr_t)prv, plen), ll ? present(lt, ll) : 0,
        };
        if (memcmp(c, last, sizeof c) != 0) {
            printf("    %4ld ms  table %5lu  shared %4lu  private %4lu  libc text %4lu"
                   "  VmRSS %ld kB%s\n", now, c[0], c[1], c[2], c[3], vmrss(),
                   done < rounds ? "  (churning)" : "");
            fflush(stdout);
            memcpy(last, c, sizeof c);
        }
        if (done < rounds) {
            for (int k = 0; k < 20 && done < rounds; k++, done++) {
                char *p = mmap(NULL, 16UL << 20, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (p == MAP_FAILED) { perror("untouched: churn mmap"); return 1; }
                p[0] = 1;
                munmap(p, 16UL << 20);
            }
        } else {
            struct timespec d = { 0, 1000000 };
            nanosleep(&d, NULL);
        }
    } while (now < ms);
    printf("    %4ld ms  end\n", ms_since(&t0));
    return 0;
}
