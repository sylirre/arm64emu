/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* The held rootfs: see include/cng/held.h. Freestanding, raw syscalls only --
 * all but the init run inside the SIGSYS handler. */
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
int cng_g_rootfd_off = 0;

static char g_root[CNG_PATH_MAX]; /* the rootfs's canonical host path */
static size_t g_rlen;

/* Given up: no use of the number is taken from here on (cng_held_at), and it
 * is not hidden. Never cleared -- the number is the guest's now. Read with
 * every use, written once. */
static int g_dead;

/* The uses in flight: a host call about to be made, or being made, against
 * the number. What a give-up waits out, since a call that met the guest's
 * descriptor at our number would resolve beneath whatever the guest put
 * there. */
static int g_users;

void cng_held_init(const char *root) {
    if (cng_g_rootfd_off || !root || !root[0] || strcmp(root, "/") == 0)
        return; /* the identity root: no prefix to save */
    size_t rl = strlen(root);
    if (rl >= sizeof g_root)
        return;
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
    cng_g_held_num = (int)n;
    if (cng_g_debug)
        cng_dprintf(2, "[cng] rootfs held at fd %ld\n", n);
}

void cng_held_fork_child(void) {
    /* Our own thread holds none here: a fork is not made from inside a use. */
    __atomic_store_n(&g_users, 0, __ATOMIC_RELAXED);
}

static int holding(void) {
    return cng_g_held_num >= 0 && !__atomic_load_n(&g_dead, __ATOMIC_ACQUIRE);
}

int cng_held_is(long fd) {
    return holding() && (int)fd == cng_g_held_num;
}

int cng_held_of(int pid) {
    /* Our own table, by the process's pid or the calling thread's id. */
    if (pid == (int)sys_getpid() || pid == (int)sys_gettid())
        return holding() ? cng_g_held_num : -1;
    return cng_procreg_held(pid);
}

unsigned cng_held_published(void) {
    return holding() ? (unsigned)cng_g_held_num + 1 : 0;
}

int cng_held_at(const char *host, const char **rel) {
    *rel = host;
    int n = cng_g_held_num;
    if (n < 0 || !host || strncmp(host, g_root, g_rlen) != 0 ||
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
    cng_procreg_set_held(0);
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
    unsigned f0 = (unsigned)a0, f1 = (unsigned)a1, un = (unsigned)n;
    switch (nr) {
    case __NR_close:
    case __NR_dup:
    case __NR_fcntl:
        if (f0 != un)
            return -1;
        if (!holding())
            return 0;
        *ret = -EBADF;
        return 1;
    case __NR_dup3: {
        if (f0 != un && f1 != un)
            return -1;
        if (!holding())
            return 0;
        /* In ksys_dup3's order: the flags, the same number twice, then an
         * old descriptor that is not open. */
        if ((unsigned)a2 & ~(unsigned)CNG_O_CLOEXEC) {
            *ret = -EINVAL;
            return 1;
        }
        if (f0 == f1) {
            *ret = -EINVAL;
            return 1;
        }
        if (f0 == un || sys_fcntl((int)f0, CNG_F_GETFD, 0) < 0) {
            *ret = -EBADF;
            return 1;
        }
        /* The guest's descriptor at our number: the rootfs is given up, and
         * the dup3 replaces it in one step, as it would replace any. One that
         * fails anyway (the old descriptor closed meanwhile) leaves the
         * number as the guest knows it: not open. */
        give_up();
        long r = CNG_SYS(__NR_dup3, (long)f0, (long)un, a2, 0, 0, 0);
        if (r < 0)
            sys_close(n);
        *ret = r;
        return 1;
    }
    case __NR_close_range: {
        if (f0 > un || f1 < un)
            return -1;
        if (!holding())
            return 0;
        unsigned fl = (unsigned)a2;
        if (fl & ~CLOSE_RANGE_FLAGS) {
            *ret = -EINVAL;
            return 1;
        }
        if (cng_blocked[__NR_close_range]) {
            *ret = -ENOSYS; /* what the re-issue would have answered */
            return 1;
        }
        /* The range on either side of the number. An unshare is made by the
         * first half; the second finds the table its own already. */
        long r = 0;
        if (f0 < un)
            r = CNG_SYS(__NR_close_range, (long)f0, (long)(un - 1), (long)fl,
                        0, 0, 0);
        if (r == 0 && f1 > un)
            r = CNG_SYS(__NR_close_range, (long)(un + 1), (long)f1, (long)fl,
                        0, 0, 0);
        *ret = r;
        return 1;
    }
    }
    return -1;
}
