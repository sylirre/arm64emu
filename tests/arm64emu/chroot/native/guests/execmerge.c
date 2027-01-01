/* Memory of a program's right beside what it finds mapped already
 * (tests/arm64emu/chroot/native/m6_execve.sh).
 *
 * The kernel merges two mappings of anonymous memory that abut and are of one
 * kind, whoever made each. Under the native tier some of what a program finds
 * in its address space is the monitor's, and what the emulation went by was the
 * mapping as /proc/self/maps shows it: a mapping with anything of the
 * monitor's in it was the monitor's. So memory next to that outlived the
 * program, into the next one and further; and what a vfork child wrote there
 * never came to its parent, which shares its memory on a kernel.
 *
 * So: map a piece above and below every anonymous mapping there is, where there
 * is room, and then some of every size up to 16 pages where the kernel puts
 * them, which is next to where it puts what the exec itself maps; have a vfork
 * child write to each; and execute this program again, which looks for what the
 * first left at each address, and does the same once more. On a kernel the
 * child's are all there, and none are after the exec.
 *
 *   execmerge            prints the counts, as "N missing" and "N left"
 *   execmerge LIST       (internal) the addresses to look at
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
#define MAX   1024
#define PIECE (64UL * 1024) /* at most, and a page at least */
#define MARK  0x6d65726765644d61UL

static unsigned long at[MAX];
static int nat;
static unsigned long page;

/* A piece at the low end of the gap [lo, hi), or at the high one. Memory is
 * accounted for or not, and only the same of it merges: `flags`. */
static void put(unsigned long lo, unsigned long hi, int high, int flags) {
    unsigned long n = hi - lo < PIECE ? hi - lo : PIECE;
    unsigned long a = high ? hi - n : lo;
    if (hi <= lo || nat == MAX)
        return;
    void *p = mmap((void *)a, n, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE | flags, -1,
                   0);
    if (p == MAP_FAILED)
        return;
    if (p != (void *)a) { /* a kernel before 4.17 takes it for a hint */
        munmap(p, n);
        return;
    }
    *(volatile unsigned long *)a = MARK ^ a;
    at[nat++] = a;
}

/* One of `n` pages, where the kernel has it. */
static void put_any(int n) {
    void *p = mmap(NULL, (size_t)n * page, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED || nat == MAX)
        return;
    *(volatile unsigned long *)p = MARK ^ (unsigned long)p;
    at[nat++] = (unsigned long)p;
}

/* What is at `a`, where a piece of the first program's was. */
static int left_at(unsigned long a) {
    unsigned long v = 0;
    int p[2], r;
    if (pipe(p) != 0)
        return 0;
    /* The kernel reads it, or says that there is nothing. */
    r = write(p[1], (void *)a, sizeof v) == (ssize_t)sizeof v &&
        read(p[0], &v, sizeof v) == (ssize_t)sizeof v && v == (MARK ^ a);
    close(p[0]);
    close(p[1]);
    return r;
}

static void beside(void) {
    static struct gap {
        unsigned long lo, hi;
        int high;
    } gap[MAX];
    FILE *f = fopen("/proc/self/maps", "r");
    char line[512];
    unsigned long end = 0;
    int n = 0, missing = 0, was = 0;
    while (f && n + 2 <= MAX && fgets(line, sizeof line, f)) {
        char perms[8], path[8] = "";
        unsigned long lo, hi;
        if (sscanf(line, "%lx-%lx %7s %*s %*s %*s %7s", &lo, &hi, perms, path) < 3)
            continue;
        int is = !strcmp(perms, "rw-p") && !path[0];
        if (was && lo > end)
            gap[n++] = (struct gap){end, lo, 0};
        if (is && lo > end && end)
            gap[n++] = (struct gap){end, lo, 1};
        was = is;
        end = hi;
    }
    if (f)
        fclose(f);
    if (!end) {
        printf("no mappings to read\n");
        exit(2);
    }
    for (int i = 0; i < n; i++) {
        struct gap *g = &gap[i];
        if (g->hi - g->lo > 4 * PIECE) { /* of either kind, the next one over */
            put(g->lo, g->hi, g->high, 0);
            if (g->high)
                put(g->lo, g->hi - PIECE, 1, MAP_NORESERVE);
            else
                put(g->lo + PIECE, g->hi, 0, MAP_NORESERVE);
        } else {
            put(g->lo, g->hi, g->high, i & 1 ? MAP_NORESERVE : 0);
        }
    }
    for (int i = 0; i < 64; i++)
        put_any(16 - i / 4);
    pid_t c = vfork();
    if (c == 0) {
        for (int i = 0; i < nat; i++)
            *(volatile unsigned long *)(at[i] + page / 2) = MARK + (unsigned)i;
        _exit(0);
    }
    waitpid(c, NULL, 0);
    for (int i = 0; i < nat; i++)
        missing += *(volatile unsigned long *)(at[i] + page / 2) !=
                   MARK + (unsigned)i;
    printf("of a vfork child's: %d missing\n", missing);
    fprintf(stderr, "%d pieces, %d gaps\n", nat, n);
}

int main(int argc, char **argv) {
    static char list[MAX * 20];
    setvbuf(stdout, NULL, _IONBF, 0);
    page = (unsigned long)sysconf(_SC_PAGESIZE);
    if (argc > 1) {
        int left = 0;
        for (char *s = argv[1]; *s;) {
            left += left_at(strtoul(s, &s, 16));
            s += *s == ',';
        }
        printf("after the exec: %d left\n", left);
        beside(); /* what this exec has mapped is there now */
        return 0;
    }
    beside();
    char *o = list;
    for (int i = 0; i < nat; i++)
        o += sprintf(o, "%lx,", at[i]);
    execl("/proc/self/exe", argv[0], list, (char *)NULL);
    perror("exec");
    return 2;
}
