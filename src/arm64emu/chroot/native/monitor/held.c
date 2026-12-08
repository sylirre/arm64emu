/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* The held rootfs and the bindings' band: see include/cng/held.h.
 * Freestanding, raw syscalls only -- all but the init run inside the SIGSYS
 * handler. */
#include "cng/held.h"
#include "cng/monitor.h"
#include "cng/procfs.h"
#include "cng/procreg.h"
#include "cng/rt.h"
#include "cng/syscall.h"
#include "cng/uapi.h"

#include <asm-generic/errno.h>

#define HELD_TOP   4096 /* the highest soft limit the number is taken under */
#define HELD_FLOOR 1024 /* where it sits past that */

int cng_g_held_num = -1;
int cng_g_held_lo = -1;
int cng_g_rootfd_off = 0;

static char g_root[CNG_PATH_MAX]; /* the rootfs's canonical host path */
static size_t g_rlen;

/* The rootfs was opened at the number. */
static int g_rooted;

/* Given up: no use of the number is taken from here on (cng_held_at), and it
 * is not hidden. Never cleared -- the number is the guest's now. Read with
 * every use, written once. */
static int g_dead;

/* The uses in flight: a host call about to be made, or being made, against
 * the number. What a give-up waits out, since a call that met the guest's
 * descriptor at our number would resolve beneath whatever the guest put
 * there. */
static int g_users;

/* The band: bit i for the number cng_g_held_num - HELD_BAND + i, held for
 * the record slot g_own[i] (cng_held_keep). Changed only under g_lock, which
 * the guest's own calls on a band number are made under too
 * (cng_held_call), and the registry's copy is published under it, so the
 * copies are published in the order the changes were made. Read without
 * it, as one word. The lock is held for a few syscalls at a time, by a
 * thread inside the SIGSYS handler with every signal masked: nothing that
 * runs on it while held asks for it again. */
static unsigned g_band;
static int *g_own[HELD_BAND];
static int g_lock;

static void band_lock(void) {
    while (__atomic_exchange_n(&g_lock, 1, __ATOMIC_ACQUIRE))
        CNG_SYS(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
}

static void band_unlock(void) {
    __atomic_store_n(&g_lock, 0, __ATOMIC_RELEASE);
}

/* `fd`'s index in the band, or -1 for a number outside it. */
static int band_idx(long fd) {
    int n = cng_g_held_num;
    if (n < 0 || fd < cng_g_held_lo || fd >= n)
        return -1;
    return (int)fd - (n - HELD_BAND);
}

void cng_held_init(const char *root) {
    struct cng_rlimit lim;
    if (sys_prlimit64(0, CNG_RLIMIT_NOFILE, 0, &lim) != 0)
        return;
    long n = lim.cur <= HELD_TOP ? (long)lim.cur - 1 : HELD_FLOOR;
    /* Below the refreshable /proc files' range, which the filter keys on
     * "fd >= base" (procfs.h). */
    if (cng_g_synth_fd_base > 0 && n >= cng_g_synth_fd_base)
        n = cng_g_synth_fd_base - 1;
    if (n < 3)
        return;
    cng_g_held_num = (int)n;
    cng_g_held_lo = n - HELD_BAND >= 3 ? (int)n - HELD_BAND : 3;
    if (cng_g_debug)
        cng_dprintf(2, "[cng] held range fd %d-%ld\n", cng_g_held_lo, n);
    if (cng_g_rootfd_off || !root || !root[0] || strcmp(root, "/") == 0)
        return; /* the identity root: no prefix to save */
    size_t rl = strlen(root);
    if (rl >= sizeof g_root)
        return;
    long fd = sys_openat(CNG_AT_FDCWD, root,
                         CNG_O_PATH | CNG_O_DIRECTORY | CNG_O_CLOEXEC, 0);
    if (fd < 0)
        return;
    /* The lowest free number from n up: n itself, unless the launcher left
     * a descriptor there (--keep-fds), which is the guest's. */
    long at = fd == n ? fd : sys_fcntl((int)fd, CNG_F_DUPFD_CLOEXEC, (int)n);
    if (at != fd)
        sys_close((int)fd);
    if (at != n) {
        if (at >= 0)
            sys_close((int)at);
        if (cng_g_debug)
            cng_dprintf(2, "[cng] rootfs not held: fd %ld is taken\n", n);
        return;
    }
    memcpy(g_root, root, rl + 1);
    g_rlen = rl;
    g_rooted = 1;
    if (cng_g_debug)
        cng_dprintf(2, "[cng] rootfs held at fd %ld\n", n);
}

void cng_held_fork_prep(void) {
    if (cng_g_held_num >= 0)
        band_lock();
}

void cng_held_fork_parent(void) {
    if (cng_g_held_num >= 0)
        band_unlock();
}

void cng_held_fork_child(void) {
    /* Our own thread holds none here: a fork is not made from inside a use.
     * The lock is the one the parent took for the fork. */
    __atomic_store_n(&g_users, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_lock, 0, __ATOMIC_RELAXED);
}

static int holding(void) {
    return g_rooted && !__atomic_load_n(&g_dead, __ATOMIC_ACQUIRE);
}

/* Is `fd` held by this process now: the rootfs's number, or a band one. */
static int held_now(long fd) {
    if (cng_g_held_num < 0)
        return 0;
    if (fd == cng_g_held_num)
        return holding();
    int i = band_idx(fd);
    return i >= 0 && (__atomic_load_n(&g_band, __ATOMIC_ACQUIRE) >> i & 1);
}

int cng_held_is(long fd) {
    return held_now((int)fd);
}

unsigned cng_held_published(void) {
    if (cng_g_held_num < 0)
        return 0;
    return ((unsigned)cng_g_held_num + 1) | (holding() ? 1u << 13 : 0) |
           __atomic_load_n(&g_band, __ATOMIC_ACQUIRE) << 16;
}

/* Into our registry entry: under the lock (or at a give-up of the rootfs,
 * which takes it). */
static void publish(void) {
    cng_procreg_set_held(cng_held_published());
}

/* The word for process `pid`: ours, or the registry's; 0 for none known. */
static unsigned word_of(int pid) {
    /* Our own table, by the process's pid or the calling thread's id. */
    if (pid == (int)sys_getpid() || pid == (int)sys_gettid())
        return cng_held_published();
    unsigned w;
    return cng_procreg_held(pid, &w) ? w : 0;
}

int cng_held_list(int pid, int *out) {
    unsigned w = word_of(pid);
    int n = (int)(w & 0x1fff) - 1, k = 0;
    if (n < 0)
        return 0;
    for (int i = 0; i < HELD_BAND; i++)
        if (w >> 16 >> i & 1)
            out[k++] = n - HELD_BAND + i;
    if (w >> 13 & 1)
        out[k++] = n;
    return k;
}

int cng_held_hidden(int pid, long fd, int link) {
    unsigned w = word_of(pid);
    int n = (int)(w & 0x1fff) - 1;
    if (n < 0 || fd < n - HELD_BAND || fd > n)
        return 0;
    if (fd == n)
        return (int)(w >> 13 & 1);
    return !link && (w >> 16 >> (fd - (n - HELD_BAND)) & 1);
}

int cng_held_bound(int pid, long fd) {
    unsigned w = word_of(pid);
    int n = (int)(w & 0x1fff) - 1;
    if (n < 0 || fd < n - HELD_BAND || fd >= n)
        return -1;
    return (int)(w >> 16 >> (fd - (n - HELD_BAND)) & 1);
}

long cng_held_keep(long fd, int *slot) {
    __atomic_store_n(slot, (int)fd, __ATOMIC_RELEASE);
    int n = cng_g_held_num;
    if (n < 0 || cng_g_held_lo >= n || fd < 0)
        return fd;
    band_lock();
    /* The lowest number free in the band, or the descriptor itself where it
     * sits there already (a table full up to it). */
    long k = band_idx(fd) >= 0
                 ? fd
                 : sys_fcntl((int)fd, CNG_F_DUPFD_CLOEXEC, cng_g_held_lo);
    int i = band_idx(k);
    if (i < 0) {
        band_unlock();
        if (k >= 0)
            sys_close((int)k); /* past the band: the binding goes unheld */
        return fd;
    }
    g_own[i] = slot;
    __atomic_store_n(slot, (int)k, __ATOMIC_RELEASE);
    __atomic_or_fetch(&g_band, 1u << i, __ATOMIC_RELEASE);
    publish();
    band_unlock();
    if (k != fd)
        sys_close((int)fd);
    return k;
}

/* The band number at index `i` no longer held: its slot told. The lock is
 * held. */
static void band_drop(int i) {
    if (g_own[i])
        __atomic_store_n(g_own[i], -1, __ATOMIC_RELEASE);
    g_own[i] = 0;
    __atomic_and_fetch(&g_band, ~(1u << i), __ATOMIC_RELEASE);
}

void cng_held_let_go(int *slot) {
    int fd = __atomic_load_n(slot, __ATOMIC_ACQUIRE), i = band_idx(fd);
    if (i < 0)
        return;
    band_lock();
    fd = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    i = band_idx(fd);
    if (i >= 0 && g_own[i] == slot && (g_band >> i & 1)) {
        band_drop(i);
        sys_close(fd);
        publish();
    }
    band_unlock();
}

int cng_held_at(const char *host, const char **rel) {
    *rel = host;
    int n = cng_g_held_num;
    if (n < 0 || !g_rooted || !host || strncmp(host, g_root, g_rlen) != 0 ||
        (host[g_rlen] != '/' && host[g_rlen] != '\0') ||
        __atomic_load_n(&g_dead, __ATOMIC_RELAXED))
        return -1;
    /* Taken, then the give-up asked after: a give-up that set it before our
     * count was seen waits for the count, and one that sets it after finds
     * the count it has to wait for (both sequentially consistent). */
    __atomic_add_fetch(&g_users, 1, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&g_dead, __ATOMIC_SEQ_CST)) {
        __atomic_sub_fetch(&g_users, 1, __ATOMIC_RELEASE);
        return -1;
    }
    const char *r = host + g_rlen;
    while (*r == '/')
        r++;
    *rel = *r ? r : ".";
    return n;
}

void cng_held_put(int h) {
    if (h >= 0)
        __atomic_sub_fetch(&g_users, 1, __ATOMIC_RELEASE);
}

/* Give the number up: no new use is taken, and the ones in flight are waited
 * out -- by yielding, then in 1 ms naps, up to about a tenth of a second. A
 * use still counted after that is a call blocked in the kernel (an open of a
 * FIFO waits for a writer), which looked its descriptor up when it started;
 * or one that never gave its use back (a guest signal handler that left a
 * bounced dispatch by longjmp). Neither is met by what replaces the number. */
#define GIVEUP_YIELDS 64
#define GIVEUP_NAPS   100

/* The lock is held. */
static void give_up(void) {
    if (__atomic_exchange_n(&g_dead, 1, __ATOMIC_SEQ_CST))
        return;
    for (int t = 0; t < GIVEUP_YIELDS + GIVEUP_NAPS &&
                    __atomic_load_n(&g_users, __ATOMIC_SEQ_CST) > 0;
         t++) {
        if (t < GIVEUP_YIELDS) {
            CNG_SYS(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
            continue;
        }
        struct cng_timespec nap = {0, 1000000};
        CNG_SYS(__NR_nanosleep, &nap, 0, 0, 0, 0, 0);
    }
    publish();
    if (cng_g_debug)
        cng_dprintf(2, "[cng] rootfs at fd %d given up to the guest\n",
                    cng_g_held_num);
}

#define CLOSE_RANGE_FLAGS (2u /*UNSHARE*/ | 4u /*CLOEXEC*/)

int cng_held_call(long nr, long a0, long a1, long a2, long *ret) {
    int n = cng_g_held_num;
    if (n < 0)
        return -1;
    /* The kernel takes each descriptor as an unsigned int: the register's top
     * half is not part of it, which is also all the filter compared. */
    unsigned f0 = (unsigned)a0, f1 = (unsigned)a1, un = (unsigned)n,
             lo = (unsigned)cng_g_held_lo;
#define IN_RANGE(f) ((f) >= lo && (f) <= un)
    switch (nr) {
    case __NR_fcntl:
        if (!IN_RANGE(f0))
            return -1;
        if (a1 == 7 /*F_SETLKW*/ || a1 == 38 /*F_OFD_SETLKW*/) {
            /* A lock that waits, made as it stands without ours: on a
             * number that is taken for a binding meanwhile it meets an
             * O_PATH descriptor, which answers EBADF as one not open does. */
            if (held_now(f0)) {
                *ret = -EBADF;
                return 1;
            }
            return 0;
        }
        __attribute__((fallthrough));
    case __NR_close:
    case __NR_dup:
        if (!IN_RANGE(f0))
            return -1;
        band_lock();
        if (held_now(f0)) {
            band_unlock();
            *ret = -EBADF;
            return 1;
        }
        return 2;
    case __NR_dup3: {
        if (!IN_RANGE(f0) && !IN_RANGE(f1))
            return -1;
        band_lock();
        int h1 = IN_RANGE(f1) && held_now(f1);
        if (!h1 && !(IN_RANGE(f0) && held_now(f0)))
            return 2;
        /* In ksys_dup3's order: the flags, the same number twice, then an
         * old descriptor that is not open. */
        long r;
        if ((unsigned)a2 & ~(unsigned)CNG_O_CLOEXEC) {
            r = -EINVAL;
        } else if (f0 == f1) {
            r = -EINVAL;
        } else if (held_now(f0) || sys_fcntl((int)f0, CNG_F_GETFD, 0) < 0) {
            r = -EBADF;
        } else {
            /* The guest's descriptor at our number: the rootfs, or the
             * binding's directory, is given up, and the dup3 replaces it in
             * one step, as it would replace any. One that fails anyway (the
             * old descriptor closed meanwhile) leaves the number as the guest
             * knows it: not open. */
            if (f1 == un) {
                give_up();
            } else {
                band_drop(band_idx(f1));
                publish();
                if (cng_g_debug)
                    cng_dprintf(2, "[cng] binding at fd %u given up to the "
                                   "guest\n", f1);
            }
            r = CNG_SYS(__NR_dup3, (long)f0, (long)f1, a2, 0, 0, 0);
            if (r < 0)
                sys_close((int)f1);
        }
        band_unlock();
        *ret = r;
        return 1;
    }
    case __NR_close_range: {
        if (f0 > un || f1 < lo)
            return -1;
        band_lock();
        int held[HELD_BAND + 1], k = 0;
        for (unsigned f = f0 > lo ? f0 : lo; f <= un && f <= f1; f++)
            if (held_now(f))
                held[k++] = (int)f;
        if (!k)
            return 2;
        unsigned fl = (unsigned)a2;
        long r = 0;
        if (fl & ~CLOSE_RANGE_FLAGS) {
            r = -EINVAL;
        } else if (cng_blocked[__NR_close_range]) {
            r = -ENOSYS; /* what the re-issue would have answered */
        } else {
            /* The range around each held number. An unshare is made by the
             * first part; the rest find the table their own already. A range
             * of held numbers alone has no part: the unshare is made over
             * the last number there can be, which is never open. */
            unsigned from = f0;
            int made = 0;
            for (int j = 0; j <= k && r == 0; j++) {
                unsigned to = j < k ? (unsigned)held[j] - 1 : f1;
                if (from <= to) {
                    r = CNG_SYS(__NR_close_range, (long)from, (long)to,
                                (long)fl, 0, 0, 0);
                    made = 1;
                }
                if (j < k)
                    from = (unsigned)held[j] + 1;
            }
            if (!made && (fl & 2u /*UNSHARE*/))
                r = CNG_SYS(__NR_close_range, (long)~0u, (long)~0u, (long)fl,
                            0, 0, 0);
        }
        band_unlock();
        *ret = r;
        return 1;
    }
    }
#undef IN_RANGE
    return -1;
}

void cng_held_made(void) {
    band_unlock();
}
