/* Host-side helper: run a command and print its peak RSS in kB -- or, with
 * -w, the memory it has written and still holds when it stops itself.
 *
 * Some things the emulator must not do are invisible from inside the guest,
 * because they are the *emulator's* memory rather than the guest's: a page
 * table that never gives its second level back grows the host process while
 * the guest's own /proc/self/status stays flat. Measuring that needs a view
 * from outside, and `/usr/bin/time -f %M` is not portable enough to rely on
 * (Termux ships no such binary), so this does the one wait4 that answers it.
 *
 *   -w  print, instead of the peak, the command's written memory at its last
 *       stop (a SIGSTOP it raises itself; vachurn.c takes a stop interval):
 *       the Private_Dirty and Shared_Dirty of /proc/<pid>/smaps_rollup, or
 *       summed over smaps where the kernel has no rollup (before 4.14), read
 *       at each stop before it is let go on. Nothing, and exit status 2, if
 *       it never stopped. A resident set also counts what was only read in,
 *       and on GitHub's runners a root daemon (provjobd) reads processes'
 *       memory through /proc/<pid>/mem, tens of milliseconds into their
 *       lives: up to 8 MB a mapping, the file and shared pages of which stay
 *       resident in the process read -- clean, as a page only read is. What
 *       the emulator keeps and should not, its page tables' levels or a
 *       quarantine's backing, it has written.
 *
 * When the number is not the whole story -- a growth that shows on one host
 * and not on another -- two options say where it is
 * (tests/arm64emu/chroot/vachurn_diag.sh runs them):
 *
 *   -s  at each stop of the command (a SIGSTOP it raises itself; vachurn.c
 *       takes a stop interval) read its /proc/<pid>/status and smaps, and
 *       let it go on; at the end print, after the number, a line per stop
 *       and what changed from the first stop to the last, mapping by
 *       mapping and grouped by kind. The same process at two points, so
 *       every mapping that did not move compares with itself. Each stop's
 *       line has its time and the kernel's counters (status: VmRSS, VmHWM,
 *       ...) beside the sums of smaps, which the kernel counts by walking
 *       the page tables: the counters are per-CPU and folded in batches, so
 *       they can be off by a batch per CPU where smaps is exact. For the
 *       mapping that grew most, the pages that became resident are listed
 *       too, as page offsets into it, stop by stop (/proc/<pid>/pagemap's
 *       present bit, which needs no privilege): which part of a structure
 *       was touched says what touched it.
 *   -T  run the command with transparent huge pages disabled
 *       (PR_SET_THP_DISABLE, which its exec and its children inherit): what
 *       a growth made of huge pages would not survive.
 *
 * Built with the HOST compiler, like tests/arm64emu/chroot/seccomp_wrap.c and
 * tests/arm64emu/chroot/memfd_seal_probe.c -- nothing here is guest code. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PR_SET_THP_DISABLE
#define PR_SET_THP_DISABLE 41
#endif

/* One mapping as smaps describes it, sizes in kB. */
struct map {
    unsigned long start, end;
    char perms[8];
    char name[112];
    long rss, anon, huge;
    int thp;               /* THPeligible; -1 where the kernel has no such line */
    unsigned char *pres;   /* a bit per page, resident or swapped; NULL if not read */
};

/* Mappings past this are not read page by page: a reservation of address
 * space can be terabytes, and its pagemap eight bytes a page. */
#define PRES_MAX_PAGES (1UL << 16)   /* pages: 256 MB of 4 KB ones */

/* One stop: the status lines that matter and every mapping. */
struct snap {
    long ms;   /* since the command started */
    long vmrss, vmhwm, rssanon, rssfile, rssshmem, vmpte;
    int n;
    struct map *m;
};

static long status_kb(const char *line, const char *key) {
    size_t k = strlen(key);
    return strncmp(line, key, k) == 0 ? atol(line + k) : -1;
}

static long page_size;
static struct timespec t0;

static long ms_since(const struct timespec *a) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (t.tv_sec - a->tv_sec) * 1000 + (t.tv_nsec - a->tv_nsec) / 1000000;
}

/* Which pages of [m->start, m->end) are there: bit 63 of a pagemap entry
 * (present) or bit 62 (swapped). */
static void read_presence(int pm, struct map *m) {
    unsigned long n = (m->end - m->start) / (unsigned long)page_size;
    if (pm < 0 || !n || n > PRES_MAX_PAGES) return;
    if (!(m->pres = calloc((n + 7) / 8, 1))) return;
    uint64_t buf[512];
    for (unsigned long i = 0; i < n;) {
        unsigned long k = n - i < 512 ? n - i : 512;
        off_t at = (off_t)((m->start / (unsigned long)page_size + i) * sizeof buf[0]);
        ssize_t got = pread(pm, buf, k * sizeof buf[0], at);
        if (got <= 0) { free(m->pres); m->pres = NULL; return; }
        k = (unsigned long)got / sizeof buf[0];
        for (unsigned long j = 0; j < k; j++)
            if (buf[j] >> 62) m->pres[(i + j) / 8] |= (unsigned char)(1u << ((i + j) % 8));
        i += k;
    }
}

static int has_page(const struct map *m, unsigned long i) {
    return m && m->pres && i < (m->end - m->start) / (unsigned long)page_size &&
           (m->pres[i / 8] >> (i % 8)) & 1;
}

static int take_snap(pid_t pid, struct snap *s) {
    char path[64], line[512];
    FILE *f;
    long v;

    memset(s, 0, sizeof *s);
    s->ms = ms_since(&t0);
    s->vmrss = s->vmhwm = s->rssanon = s->rssfile = s->rssshmem = s->vmpte = -1;
    snprintf(path, sizeof path, "/proc/%d/status", (int)pid);
    if (!(f = fopen(path, "r"))) return -1;
    while (fgets(line, sizeof line, f)) {
        if ((v = status_kb(line, "VmRSS:")) >= 0) s->vmrss = v;
        else if ((v = status_kb(line, "VmHWM:")) >= 0) s->vmhwm = v;
        else if ((v = status_kb(line, "RssAnon:")) >= 0) s->rssanon = v;
        else if ((v = status_kb(line, "RssFile:")) >= 0) s->rssfile = v;
        else if ((v = status_kb(line, "RssShmem:")) >= 0) s->rssshmem = v;
        else if ((v = status_kb(line, "VmPTE:")) >= 0) s->vmpte = v;
    }
    fclose(f);

    snprintf(path, sizeof path, "/proc/%d/smaps", (int)pid);
    if (!(f = fopen(path, "r"))) return -1;
    int cap = 0;
    struct map *cur = NULL;
    while (fgets(line, sizeof line, f)) {
        unsigned long a, b;
        char perms[8];
        int off = 0;
        /* A header: "start-end perms offset dev inode [name]". Field lines
         * start with a capitalised key and never parse as a hex range
         * followed by a permission string. */
        if (sscanf(line, "%lx-%lx %7s %*s %*s %*s %n", &a, &b, perms, &off) == 3 && off > 0) {
            if (s->n == cap) {
                cap = cap ? cap * 2 : 256;
                struct map *m = realloc(s->m, (size_t)cap * sizeof *m);
                if (!m) { fclose(f); return -1; }
                s->m = m;
            }
            cur = &s->m[s->n++];
            memset(cur, 0, sizeof *cur);
            cur->start = a;
            cur->end = b;
            cur->thp = -1;
            snprintf(cur->perms, sizeof cur->perms, "%s", perms);
            char *nm = line + off;
            nm[strcspn(nm, "\n")] = 0;
            snprintf(cur->name, sizeof cur->name, "%s", nm);
            continue;
        }
        if (!cur) continue;
        if ((v = status_kb(line, "Rss:")) >= 0) cur->rss = v;
        else if ((v = status_kb(line, "Anonymous:")) >= 0) cur->anon = v;
        else if ((v = status_kb(line, "AnonHugePages:")) >= 0) cur->huge = v;
        else if ((v = status_kb(line, "THPeligible:")) >= 0) cur->thp = (int)v;
    }
    fclose(f);

    snprintf(path, sizeof path, "/proc/%d/pagemap", (int)pid);
    int pm = open(path, O_RDONLY);
    for (int i = 0; i < s->n; i++) read_presence(pm, &s->m[i]);
    if (pm >= 0) close(pm);
    return 0;
}

/* The written memory of `pid` in kB: Private_Dirty + Shared_Dirty, from
 * smaps_rollup or, where there is none, summed over smaps. -1 if neither
 * can be read. */
static long written_kb(pid_t pid) {
    char path[64], line[512];
    long t = 0, v;
    snprintf(path, sizeof path, "/proc/%d/smaps_rollup", (int)pid);
    FILE *f = fopen(path, "r");
    if (!f) {
        snprintf(path, sizeof path, "/proc/%d/smaps", (int)pid);
        if (!(f = fopen(path, "r"))) return -1;
    }
    while (fgets(line, sizeof line, f))
        if ((v = status_kb(line, "Private_Dirty:")) >= 0 ||
            (v = status_kb(line, "Shared_Dirty:")) >= 0)
            t += v;
    fclose(f);
    return t;
}

static const struct map *find_map(const struct snap *s, unsigned long start) {
    for (int i = 0; i < s->n; i++)
        if (s->m[i].start == start) return &s->m[i];
    return NULL;
}

static long snap_sum(const struct snap *s, int field) {
    long t = 0;
    for (int i = 0; i < s->n; i++)
        t += field == 0 ? s->m[i].rss : field == 1 ? s->m[i].anon : s->m[i].huge;
    return t;
}

/* What a mapping is, for grouping: its name, or an anonymous one's size. */
static void map_kind(const struct map *m, char *buf, size_t len) {
    if (m->name[0]) snprintf(buf, len, "%s %s", m->perms, m->name);
    else snprintf(buf, len, "%s anon %lu kB", m->perms, (m->end - m->start) >> 10);
}

static void print_map(const char *pfx, long d, const struct map *m) {
    char kind[160];
    map_kind(m, kind, sizeof kind);
    printf("%s%+8ld  rss %7ld anon %7ld huge %6ld thp %2d  %012lx  %s\n", pfx, d,
           m->rss, m->anon, m->huge, m->thp, m->start, kind);
}

struct delta { long d; const struct map *m; };
struct group { char kind[160]; long d; int n; };

static int by_delta(const void *a, const void *b) {
    long x = ((const struct delta *)a)->d, y = ((const struct delta *)b)->d;
    long ax = x < 0 ? -x : x, ay = y < 0 ? -y : y;
    return ax < ay ? 1 : ax > ay ? -1 : 0;
}
static int by_gdelta(const void *a, const void *b) {
    long x = ((const struct group *)a)->d, y = ((const struct group *)b)->d;
    long ax = x < 0 ? -x : x, ay = y < 0 ? -y : y;
    return ax < ay ? 1 : ax > ay ? -1 : 0;
}


/* The pages of the mapping at `start` that each stop found resident and the
 * one before it had not: offsets into the mapping, in pages, as ranges. The
 * first stop's own are counted only -- what was there before the growth. */
static void report_pages(const struct snap *s, int ns, unsigned long start) {
    const struct map *last = find_map(&s[ns - 1], start);
    if (!last || !last->pres) {
        printf("  (no page list: the mapping is too large or pagemap unreadable)\n");
        return;
    }
    const struct map *prev = find_map(&s[0], start);   /* NULL: new since */
    unsigned long c = 0;
    if (prev)
        for (unsigned long i = 0; i < (prev->end - prev->start) / (unsigned long)page_size; i++)
            c += (unsigned long)has_page(prev, i);
    printf("  pages of the mapping at %012lx (page %ld bytes): %lu resident at stop 1\n",
           start, page_size, c);
    for (int k = 1; k < ns; k++) {
        const struct map *m = find_map(&s[k], start);
        if (!m || !m->pres) { prev = m; continue; }
        unsigned long n = (m->end - m->start) / (unsigned long)page_size, cnt = 0;
        for (unsigned long i = 0; i < n; i++) cnt += has_page(m, i) && !has_page(prev, i);
        if (!cnt) { prev = m; continue; }
        printf("    stop %d (%ld ms): %lu new:", k + 1, s[k].ms, cnt);
        int col = 0;
        for (unsigned long i = 0; i < n;) {
            if (!(has_page(m, i) && !has_page(prev, i))) { i++; continue; }
            unsigned long j = i;
            while (j + 1 < n && has_page(m, j + 1) && !has_page(prev, j + 1)) j++;
            if (col % 12 == 0) printf("\n     ");
            if (j > i) printf(" %lu-%lu", i, j); else printf(" %lu", i);
            col++;
            i = j + 1;
        }
        printf("\n");
        prev = m;
    }
}

/* The first stop in full, then what the last changed: every mapping whose
 * resident set moved (one that is gone counts as all of it, lost), the 16
 * largest moves, and the same moves summed by kind -- a growth spread across
 * hundreds of small mappings is one line there. */
static void report(const struct snap *s, int ns) {
    for (int k = 0; k < ns; k++)
        printf("  stop %2d: %6ld ms  VmRSS %ld VmHWM %ld RssAnon %ld RssFile %ld RssShmem %ld"
               " VmPTE %ld | smaps: Rss %ld Anon %ld AnonHuge %ld maps %d\n", k + 1,
               s[k].ms, s[k].vmrss, s[k].vmhwm, s[k].rssanon, s[k].rssfile, s[k].rssshmem,
               s[k].vmpte, snap_sum(&s[k], 0), snap_sum(&s[k], 1), snap_sum(&s[k], 2),
               s[k].n);
    if (ns < 1) return;

    const struct snap *a = &s[0], *b = &s[ns - 1];
    struct delta *dl = calloc((size_t)(a->n + b->n) + 1, sizeof *dl);
    struct group *gr = calloc((size_t)(a->n + b->n) + 1, sizeof *gr);
    if (!dl || !gr) return;

    printf("  stop 1, mappings over 64 kB resident (kB):\n");
    int nd = 0;
    for (int i = 0; i < a->n; i++)
        if (a->m[i].rss >= 64) dl[nd++] = (struct delta){ a->m[i].rss, &a->m[i] };
    qsort(dl, (size_t)nd, sizeof *dl, by_delta);
    for (int i = 0; i < nd && i < 24; i++) print_map("    ", dl[i].d, dl[i].m);
    if (ns < 2) { free(dl); free(gr); return; }

    nd = 0;
    for (int i = 0; i < b->n; i++) {
        const struct map *o = find_map(a, b->m[i].start);
        long d = b->m[i].rss - (o ? o->rss : 0);
        if (d) dl[nd++] = (struct delta){ d, &b->m[i] };
    }
    for (int i = 0; i < a->n; i++)
        if (a->m[i].rss && !find_map(b, a->m[i].start))
            dl[nd++] = (struct delta){ -a->m[i].rss, &a->m[i] };
    long total = 0;
    for (int i = 0; i < nd; i++) total += dl[i].d;
    printf("  stop 1 -> stop %d: %+ld kB resident over %d mappings that moved"
           " (maps %d -> %d)\n", ns, total, nd, a->n, b->n);
    qsort(dl, (size_t)nd, sizeof *dl, by_delta);
    for (int i = 0; i < nd && i < 16; i++) print_map("    ", dl[i].d, dl[i].m);
    if (nd && dl[0].d > 0) report_pages(s, ns, dl[0].m->start);

    int ng = 0;
    for (int i = 0; i < nd; i++) {
        char kind[160];
        map_kind(dl[i].m, kind, sizeof kind);
        int g = 0;
        while (g < ng && strcmp(gr[g].kind, kind) != 0) g++;
        if (g == ng) { snprintf(gr[g].kind, sizeof gr[g].kind, "%s", kind); ng++; }
        gr[g].d += dl[i].d;
        gr[g].n++;
    }
    qsort(gr, (size_t)ng, sizeof *gr, by_gdelta);
    printf("  the same, by kind:\n");
    for (int i = 0; i < ng && i < 16; i++)
        printf("    %+8ld kB over %4d  %s\n", gr[i].d, gr[i].n, gr[i].kind);
    free(dl);
    free(gr);
}

int main(int argc, char **argv) {
    int snaps = 0, nothp = 0, written = 0, a = 1;
    for (; a < argc && argv[a][0] == '-'; a++) {
        if (strcmp(argv[a], "-s") == 0) snaps = 1;
        else if (strcmp(argv[a], "-T") == 0) nothp = 1;
        else if (strcmp(argv[a], "-w") == 0) written = 1;
        else break;
    }
    if (a >= argc) { fprintf(stderr, "usage: maxrss [-w] [-s] [-T] <cmd> [args...]\n"); return 2; }
    page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) page_size = 4096;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    pid_t pid = fork();
    if (pid < 0) { perror("fork"); return 2; }
    if (pid == 0) {
        if (nothp && prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0) != 0) {
            perror("maxrss: PR_SET_THP_DISABLE");
            _exit(127);
        }
        /* The measurement is of the child alone, so its own output must not
         * land in ours: the caller reads this program's stdout for a number. */
        if (!freopen("/dev/null", "w", stdout)) _exit(127);
        execv(argv[a], &argv[a]);
        _exit(127);
    }
    int status = 0, ns = 0, cap = 0;
    long wkb = -1;
    struct snap *s = NULL;
    struct rusage ru;
    for (;;) {
        if (wait4(pid, &status, snaps || written ? WUNTRACED : 0, &ru) < 0) {
            perror("wait4");
            return 2;
        }
        if (!WIFSTOPPED(status)) break;
        if (written) {
            long w = written_kb(pid);
            if (w >= 0) wkb = w;
            else perror("maxrss: /proc/<pid>/smaps");
        }
        if (!snaps) { kill(pid, SIGCONT); continue; }
        if (ns == cap) {
            cap = cap ? cap * 2 : 16;
            struct snap *n = realloc(s, (size_t)cap * sizeof *n);
            if (!n) { perror("realloc"); return 2; }
            s = n;
        }
        if (take_snap(pid, &s[ns]) == 0) ns++;
        else perror("maxrss: /proc/<pid>/smaps");
        kill(pid, SIGCONT);
    }
    /* ru_maxrss is in kilobytes on Linux (bytes on some other systems; this
     * helper is Linux-only, like everything else here). */
    if (!written) printf("%ld\n", (long)ru.ru_maxrss);
    else if (wkb >= 0) printf("%ld\n", wkb);
    else {
        fprintf(stderr, "maxrss: the command never stopped, so its written memory was not read\n");
        return 2;
    }
    if (snaps) report(s, ns);
    if (WIFEXITED(status) && WEXITSTATUS(status) != 0) return 1;
    if (WIFSIGNALED(status)) return 1;
    return 0;
}
