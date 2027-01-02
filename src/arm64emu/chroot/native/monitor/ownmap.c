/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* The monitor's own mappings, and the walk that finds everything else.
 *
 * See include/cng/ownmap.h for what this is for. The short of it: an emulated
 * execve can only give the outgoing program's memory back if it can tell that
 * memory from ours, and this is where that question is answered.
 */
#include "cng/loader.h"
#include "cng/monitor.h"
#include "cng/ownmap.h"
#include "cng/rt.h"
#include "cng/syscall.h"
#include "cng/tab.h"
#include "cng/uapi.h"

/* The registry grows as it is written to (cng_tab): the floor takes about
 * twenty-five records on a device, the monitor's long-lived regions a dozen
 * more, and the tables that grow — a shm attach list, the ptrace registry,
 * every chunk of every cng_tab including this one — add a record apiece with
 * no ceiling. There was one, at 96, and the 97th record disarmed the reclaim
 * for the rest of the process's life. The scratch stacks are NOT in here —
 * sigsys.c already records all 256 of them with their bounds, and asking that
 * table is both cheaper and immune to the two drifting apart.
 *
 * lo is the claim (a mapping can never be at 0, so 0 means the slot is free)
 * and hi is the publication: a reader that sees a non-zero hi is guaranteed to
 * see the lo that goes with it. Slots are reused, because the argv snapshot
 * takes one per exec and gives it back again. */
struct own_range {
    unsigned long lo, hi;
};

static struct cng_tab g_own = CNG_TAB_INIT(struct own_range);

static int g_own_floored;
static int g_own_lost; /* a record did not fit, or the floor did not read */

static void own_lose(void) { __atomic_store_n(&g_own_lost, 1, __ATOMIC_RELEASE); }

static int own_add(unsigned long lo, unsigned long hi) {
    if (hi <= lo)
        return 0;
    for (unsigned long i = 0;; i++) {
        struct own_range *r = cng_tab_at(&g_own, i);
        if (!r) {
            /* The host would not give the page. Every later answer would be
             * "not ours" for a region that is, so the reclaim stops rather
             * than acting on a table it has outgrown. */
            own_lose();
            return -1;
        }
        unsigned long expect = 0;
        if (__atomic_load_n(&r->lo, __ATOMIC_RELAXED))
            continue;
        if (!__atomic_compare_exchange_n(&r->lo, &expect, lo, 0,
                                         __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            continue;
        __atomic_store_n(&r->hi, hi, __ATOMIC_RELEASE);
        return 0;
    }
}

void *cng_own_map(void *p, unsigned long len) {
    if (!p || cng_is_err((long)p) || p == CNG_MAP_FAILED)
        return p;
    own_add((unsigned long)p, (unsigned long)p + len);
    return p;
}

void cng_own_drop(void *p, unsigned long len) {
    unsigned long lo = (unsigned long)p, hi = lo + len;
    struct cng_tab_iter it;
    for (struct own_range *r = cng_tab_first(&g_own, &it); r;
         r = cng_tab_next(&g_own, &it)) {
        if (__atomic_load_n(&r->hi, __ATOMIC_ACQUIRE) != hi ||
            __atomic_load_n(&r->lo, __ATOMIC_RELAXED) != lo)
            continue;
        __atomic_store_n(&r->hi, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&r->lo, 0, __ATOMIC_RELEASE);
        return;
    }
}

int cng_own_hit(unsigned long lo, unsigned long hi) {
    struct cng_tab_iter it;
    for (struct own_range *r = cng_tab_first(&g_own, &it); r;
         r = cng_tab_next(&g_own, &it)) {
        unsigned long h = __atomic_load_n(&r->hi, __ATOMIC_ACQUIRE);
        if (!h)
            continue;
        unsigned long l = __atomic_load_n(&r->lo, __ATOMIC_RELAXED);
        if (lo < h && l < hi)
            return 1;
    }
    return 0;
}

int cng_own_ready(void) {
    return g_own_floored && !__atomic_load_n(&g_own_lost, __ATOMIC_ACQUIRE);
}

int cng_hits_monitor(unsigned long addr, unsigned long len) {
    if (!len)
        return 0; /* an empty range covers nothing */
    unsigned long end = addr + len;
    if (end < addr)
        end = ~0UL;
    return cng_hits_image(addr, len) || cng_own_hit(addr, end) ||
           cng_scr_hit(addr, end);
}

/* The lower of the two, where [lo, end) is one at all. */
static void next_of(unsigned long at, unsigned long hi, unsigned long lo,
                    unsigned long end, unsigned long *out) {
    if (lo < end && end > at && lo < hi && lo < out[0]) {
        out[0] = lo;
        out[1] = end;
    }
}

int cng_monitor_next(unsigned long lo, unsigned long hi, unsigned long at,
                     int frames, unsigned long *from, unsigned long *to) {
    unsigned long best[2] = {~0UL, 0}, a, b;
    int has;
    next_of(at, hi, cng_image_lo(), cng_image_hi(), best);
    struct cng_tab_iter it;
    for (struct own_range *r = cng_tab_first(&g_own, &it); r;
         r = cng_tab_next(&g_own, &it)) {
        b = __atomic_load_n(&r->hi, __ATOMIC_ACQUIRE);
        if (b)
            next_of(at, hi, __atomic_load_n(&r->lo, __ATOMIC_RELAXED), b, best);
    }
    for (int i = 0; (has = cng_scr_range(i, frames, lo, hi, &a, &b)) >= 0; i++)
        if (has)
            next_of(at, hi, a, b, best);
    if (!best[1])
        return 0;
    *from = cng_page_down(best[0]);
    *to = cng_page_up(best[1]);
    return 1;
}

/* ---- /proc/self/maps ----------------------------------------------------- */

static int hexval(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* As much of a maps line as any caller here needs: the two addresses, and the
 * head of the pathname column. The kernel pads that column to 73, so 96 bytes
 * carry the bounds, the permissions and enough of the name to tell "[heap]"
 * from "[anon:scudo:primary]" — which is the whole distinction that matters,
 * since Android names ordinary anonymous mappings with PR_SET_VMA and those
 * belong to the guest like any other. A longer line is not an error: the tail
 * is a path we would only have looked at the first bytes of anyway. */
#define MAPS_LINE 96

static int maps_line(const char *line, unsigned long *lo, unsigned long *hi,
                     const char **perms, const char **path) {
    const char *p = line;
    unsigned long a = 0, b = 0;
    int n = 0, v;
    while ((v = hexval(*p)) >= 0) {
        a = (a << 4) | (unsigned)v;
        p++;
        n++;
    }
    if (!n || *p != '-')
        return -1;
    p++;
    for (n = 0; (v = hexval(*p)) >= 0; p++, n++)
        b = (b << 4) | (unsigned)v;
    if (!n || b <= a)
        return -1;
    while (*p == ' ')
        p++;
    for (n = 0; n < 4; n++)
        if (!p[n])
            return -1;
    *perms = p;
    /* Past the four remaining fixed fields (perms, offset, dev, inode) to the
     * pathname column, which is what is left once the run of spaces ends. */
    int field = 0;
    while (*p && field < 4) {
        while (*p == ' ')
            p++;
        while (*p && *p != ' ')
            p++;
        field++;
    }
    while (*p == ' ')
        p++;
    *lo = a;
    *hi = b;
    *path = p;
    return 0;
}

int cng_maps_walk_perms(int (*fn)(unsigned long lo, unsigned long hi,
                                  const char *perms, const char *path,
                                  void *ctx),
                        void *ctx) {
    char name[40];
    cng_own_name("maps", name, sizeof name);
    long fd = sys_openat(CNG_AT_FDCWD, name, CNG_O_RDONLY | CNG_O_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    char buf[1024], line[MAPS_LINE];
    unsigned long fill = 0;
    int stopped = 0;
    for (;;) {
        long n = sys_read((int)fd, buf, sizeof buf);
        if (n <= 0)
            break;
        for (long i = 0; i < n && !stopped; i++) {
            if (buf[i] != '\n') {
                if (fill < sizeof line - 1) /* past that it is path tail */
                    line[fill++] = buf[i];
                continue;
            }
            line[fill] = '\0';
            fill = 0;
            unsigned long lo, hi;
            const char *perms, *path;
            if (maps_line(line, &lo, &hi, &perms, &path) == 0 &&
                fn(lo, hi, perms, path, ctx))
                stopped = 1;
        }
        if (stopped)
            break;
    }
    sys_close((int)fd);
    return stopped ? 1 : 0;
}

struct walk_plain {
    int (*fn)(unsigned long lo, unsigned long hi, const char *path, void *ctx);
    void *ctx;
};
static int plain_seen(unsigned long lo, unsigned long hi, const char *perms,
                      const char *path, void *ctx) {
    struct walk_plain *w = ctx;
    (void)perms;
    return w->fn(lo, hi, path, w->ctx);
}

int cng_maps_walk(int (*fn)(unsigned long lo, unsigned long hi,
                            const char *path, void *ctx),
                  void *ctx) {
    struct walk_plain w = {fn, ctx};
    return cng_maps_walk_perms(plain_seen, &w);
}

/* ---- the floor ----------------------------------------------------------- */

/* Where a libc that is bionic keeps the addresses of the property files it has
 * mapped, and will keep those of the ones it is to map (cng_own_libc). It made
 * the room as it started: since Android 9 in a mapping of its own, whose name
 * begins like this, and in its heap before. */
#define PROPS_NODES "[anon:System property"
static struct cng_tab g_libc = CNG_TAB_INIT(struct own_range);
static unsigned long g_libc_n;
static int g_libc_nodes; /* there is that mapping, and it is all that counts */
static int g_libc_props; /* it has mapped one */

static int libc_add(unsigned long lo, unsigned long hi) {
    struct own_range *r = cng_tab_at(&g_libc, g_libc_n);
    if (!r)
        return 1;
    r->lo = lo;
    r->hi = hi;
    g_libc_n++;
    return 0;
}

/* One mapping of the libc's, less what nothing has touched so far, which is
 * most of a heap: an allocator reserves by the megabyte. */
static int libc_seen(unsigned long lo, unsigned long hi) {
    unsigned char in[256];
    unsigned long page = cng_page_size, most = sizeof in * page, run = 0;
    for (unsigned long at = lo, i = 0; at < hi; at += page, i++) {
        if (i == sizeof in)
            i = 0;
        if (i == 0 && CNG_SYS(__NR_mincore, at, hi - at < most ? hi - at : most,
                              in, 0, 0, 0) != 0)
            memset(in, 1, sizeof in); /* no answer: all of it, then */
        if (in[i] & 1) {
            if (!run)
                run = at;
        } else if (run) {
            if (libc_add(run, at))
                return 1;
            run = 0;
        }
    }
    return run ? libc_add(run, hi) : 0;
}

int cng_own_libc(unsigned long i, unsigned long *lo, unsigned long *hi) {
    const struct own_range *r = i < g_libc_n ? cng_tab_peek(&g_libc, i) : 0;
    if (!r)
        return 0;
    *lo = r->lo;
    *hi = r->hi;
    return 1;
}

/* Contiguous mappings are merged as they arrive — an ELF image is three or four
 * VMAs that abut, and the table is small on purpose. */
static int floor_seen(unsigned long lo, unsigned long hi, const char *perms,
                      const char *path, void *ctx) {
    unsigned long *last = ctx;
    int nodes = !strncmp(path, PROPS_NODES, sizeof PROPS_NODES - 1);
    g_libc_props |= !strncmp(path, CNG_PROPS_DIR, sizeof CNG_PROPS_DIR - 1);
    if (nodes && !g_libc_nodes) {
        g_libc_nodes = 1;
        g_libc_n = 0;
    }
    if (nodes == g_libc_nodes && !strncmp(perms, "rw-p", 4) &&
        !cng_hits_image(lo, hi - lo) && libc_seen(lo, hi))
        return 1; /* no page for the table */
    if (last[1] == lo) { /* abuts the run we are accumulating: extend it */
        last[1] = hi;
        return 0;
    }
    if (last[1] && own_add(last[0], last[1]) != 0)
        return 1; /* no page for it: own_add has already disarmed the reclaim */
    last[0] = lo;
    last[1] = hi;
    return 0;
}

/* [at, at+len) kept from everybody, where it is free: 1 if it was. A kernel
 * before 4.17 takes the address for a wish, and gives another. */
static int image_hold(unsigned long at, unsigned long len) {
    void *p = sys_mmap((void *)at, len, CNG_PROT_NONE,
                       CNG_MAP_PRIVATE | CNG_MAP_ANONYMOUS |
                           CNG_MAP_FIXED_NOREPLACE,
                       -1, 0);
    if (p == CNG_MAP_FAILED || cng_is_err((long)p))
        return 0;
    if ((unsigned long)p == at)
        return 1;
    sys_munmap(p, len);
    return 0;
}

/* What is between the segments of our image, closed. They are as far apart as
 * the largest page a host can have, 64 KB, and the kernel, which maps the
 * program where no loader does, leaves that free and gives it to whoever asks
 * next for so little. That was the guest: by every account here it had memory
 * of ours then, of which a vfork child's writes were not carried to its parent
 * and nothing was given back at an exec. Where the libc has a mapping in there
 * already, the rest goes page by page. */
static void image_close(void) {
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)(const void *)__ehdr_start;
    const Elf64_Phdr *ph =
        (const Elf64_Phdr *)(const void *)(__ehdr_start + eh->e_phoff);
    unsigned long bias = 0, end = 0;
    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type != PT_LOAD)
            continue;
        if (!end)
            bias = cng_image_lo() - cng_page_down(ph[i].p_vaddr);
        unsigned long lo = cng_page_down(bias + ph[i].p_vaddr);
        if (end && end < lo && !image_hold(end, lo - end))
            for (unsigned long at = end; at < lo; at += cng_page_size)
                image_hold(at, cng_page_size);
        end = cng_page_up(bias + ph[i].p_vaddr + ph[i].p_memsz);
    }
}

void cng_own_floor(void) {
    unsigned long last[2] = {0, 0};
    image_close();
    if (cng_maps_walk_perms(floor_seen, last) != 0) {
        own_lose(); /* an incomplete floor is not a floor */
        return;
    }
    if (last[1] && own_add(last[0], last[1]) != 0)
        return;
    if (!g_libc_props)
        g_libc_n = 0;
    g_own_floored = 1;
}
