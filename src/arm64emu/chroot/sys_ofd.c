/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* Open file descriptions the host will not make: a memfd opened again
 * through its /proc fd link, where the host's policy refuses the open.
 *
 * ---- why ------------------------------------------------------------------
 *
 * open("/proc/self/fd/N") of a memfd makes a NEW open file description of
 * the same file: its own access mode, its own status flags, its own file
 * position. Programs lean on exactly that -- a read-only description of a
 * writable shared-memory object is how Chrome and Firefox hand a region out
 * read-only, and an interpreter reads a script out of the memfd apk-tools
 * wrote it to. Android's SELinux policy refuses the open (EACCES) whatever
 * the mode, on every device measured (Android 8 / 3.18, 11 / 4.19, 13 /
 * 5.15): it checks `open` on every new description of an app's memfd. It does
 * not check a dup, an SCM_RIGHTS receipt or a pidfd_getfd, which share the
 * description they name.
 *
 * So the emulator makes the new description itself. The descriptor the
 * guest gets is a host dup of the one it named -- the same file, every byte
 * of it the kernel's -- and what a dup does not give it, the emulator keeps
 * beside it and applies at every call that consults it:
 *
 *   - the access mode: a read on a description not open for reading, a
 *     write on one not open for writing, is EBADF; mmap, ftruncate,
 *     fallocate, readahead, the record locks, F_ADD_SEALS and the splice
 *     family refuse what the kernel refuses for it; F_GETFL shows it;
 *   - the status flags: O_APPEND (every write lands at the end), and the
 *     rest of what F_SETFL changes, which F_GETFL shows;
 *   - the file position: read, write, readv, writev, the v2 calls at -1,
 *     lseek, sendfile/splice/copy_file_range without an offset -- all at the
 *     description's own position, moved as the kernel moves it, and never
 *     the original's: the host is always handed an explicit offset.
 *
 * ---- where the state lives -----------------------------------------------
 *
 * A description outlives the descriptor that made it: dup gives it another
 * name, fork gives the child names for the very same description (one
 * position for both processes), SCM_RIGHTS gives another process one. So the
 * state is not a table entry of this process's: it is a page of shared
 * anonymous memory of its own (OfdState), which fork shares with the child
 * the way the kernel shares the description -- and which the kernel frees
 * when the last process that maps it lets it go, so nothing ever has to
 * count references across processes or clean up after a process that died.
 *
 * Each process keeps a table from descriptor number to its mapping of a
 * state (OfdRef): every route by which a number comes to name a description,
 * or stops naming one, already goes through fd_track_dup/fd_track_close
 * (sys.h), and those tell this table too. A process unmaps a state when its
 * last descriptor for it closes and no call of its is still at work on it
 * (busy). The table's lock is in the atfork triple; nothing is taken inside
 * it. A process with no such descriptor -- nearly every process -- pays one
 * load of g_ofd_n per call that would consult it.
 *
 * The state's own lock (OfdState.lock) is what the kernel's f_pos_lock is: a
 * call that moves the position holds it from reading the position to
 * storing the new one, so two reads on one description never return the
 * same bytes. It is a word in the shared page, holding the holder's tid, so
 * a holder that was killed in the middle of a call is recognised as gone
 * and the lock taken over.
 *
 * ---- SCM_RIGHTS -----------------------------------------------------------
 *
 * A descriptor sent to another process names the same description, and
 * Chrome's and Firefox's receivers check the access mode of every region
 * handle they are sent (F_GETFL; a read-only region that reads back O_RDWR
 * is a CHECK failure that kills the process). The host passes the host
 * description, which a dup leaves O_RDWR. So a message that carries such a
 * descriptor to another process of the registry carries the descriptions
 * along: a small memfd of its own, put in as one more descriptor, holding
 * each one's mode, flags and position by its index in the message (see
 * ofd_scm_attach). The receiver takes that token out of the message before
 * the guest sees it and gives each descriptor it describes a state of its
 * own (ofd_scm_strip, ofd_scm_apply). Its position starts where the sender's
 * stood but is not shared with it afterwards -- the one thing a page of this
 * process's memory cannot be made to do across a socket.
 *
 * ---- what is not served ---------------------------------------------------
 *
 *   - pidfd_getfd hands over the host description, mode and all;
 *   - what the host keeps on the description itself stays shared with the
 *     original: OFD locks and flock, F_SETOWN/F_SETSIG, O_ASYNC -- and an
 *     O_APPEND set on the original applies to its reopenings too;
 *   - /proc/<pid>/fdinfo shows the host description's position and flags;
 *   - SEEK_DATA/SEEK_HOLE answer as for a file with no holes (the host
 *     cannot be asked without moving the original's position);
 *   - on a host kernel before 4.16 (no RWF_APPEND) an O_APPEND write finds
 *     the end and writes there in two steps, so two appenders racing on one
 *     file can overwrite each other's bytes;
 *   - another process's /proc/<pid>/fd/N is still refused: only the
 *     descriptor's own process can be served from it. */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/futex.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#include "sys.h"
#include "thread.h"

#define OFD_MAGIC   0x44464f61u      /* "aOFD" */
#define OFD_WAITERS 0x80000000u
#define OFD_FD_MAX  (1 << 20)        /* the kernel's default nr_open */

#define G_RWF_APPEND   0x10u         /* arch-generic */
#define G_RWF_NOAPPEND 0x20u         /* 6.9: this write not at the end */

/* What F_SETFL may change: the kernel's SETFL_MASK. */
#ifdef O_DIRECT
#define OFD_SETFL_MASK (O_APPEND | O_NONBLOCK | O_NDELAY | O_DIRECT | O_NOATIME)
#else
#define OFD_SETFL_MASK (O_APPEND | O_NONBLOCK | O_NDELAY | O_NOATIME)
#endif

typedef struct OfdState {
    u32 magic;
    u32 lock;            /* 0 free, else the holder's tid (| OFD_WAITERS) */
    s32 acc;             /* O_RDONLY, O_WRONLY or O_RDWR */
    s32 fl;              /* its status flags, the host's spelling */
    s64 pos;             /* its file position */
    u64 dev, ino;        /* the file it is a description of */
} OfdState;

typedef struct OfdRef {
    OfdState *st;        /* this process's mapping of it */
    int nfd;             /* this process's descriptors naming it */
    int busy;            /* this process's calls at work on it */
} OfdRef;

int g_ofd_n;                         /* descriptors that name one, in this process */
static pthread_mutex_t ofd_mu = PTHREAD_MUTEX_INITIALIZER;
static OfdRef **ofd_tab;             /* by descriptor number */
static int ofd_cap;

static size_t ofd_page(void) {
    static long p;
    if (!p) p = sysconf(_SC_PAGESIZE);
    return p > 0 ? (size_t)p : 4096;
}

static OfdRef *ofd_ref_new(int acc, int fl, s64 pos, u64 dev, u64 ino) {
    OfdRef *r = malloc(sizeof *r);
    if (!r) return NULL;
    void *p = mmap(NULL, ofd_page(), PROT_READ | PROT_WRITE,
                   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { free(r); return NULL; }
    OfdState *s = p;
    s->magic = OFD_MAGIC;
    s->lock = 0;
    s->acc = acc;
    s->fl = fl;
    s->pos = pos;
    s->dev = dev;
    s->ino = ino;
    r->st = s;
    r->nfd = 0;
    r->busy = 0;
    return r;
}

static void ofd_ref_free(OfdRef *r) {
    if (!r) return;
    munmap(r->st, ofd_page());
    free(r);
}

/* Room in the table for `fd`. Caller holds ofd_mu. */
static int ofd_room(int fd) {
    if (fd < ofd_cap) return 0;
    if (fd >= OFD_FD_MAX) return -ENOMEM;
    int ncap = ofd_cap ? ofd_cap : 64;
    while (ncap <= fd) ncap *= 2;
    OfdRef **n = realloc(ofd_tab, (size_t)ncap * sizeof *n);
    if (!n) return -ENOMEM;
    memset(n + ofd_cap, 0, (size_t)(ncap - ofd_cap) * sizeof *n);
    ofd_tab = n;
    ofd_cap = ncap;
    return 0;
}

/* `fd` names nothing of ours any more. Returns the state to unmap, when that
 * was this process's last use of it. Caller holds ofd_mu. */
static OfdRef *ofd_drop_locked(int fd) {
    if (fd < 0 || fd >= ofd_cap || !ofd_tab[fd]) return NULL;
    OfdRef *r = ofd_tab[fd];
    ofd_tab[fd] = NULL;
    __atomic_sub_fetch(&g_ofd_n, 1, __ATOMIC_RELEASE);
    return (--r->nfd == 0 && r->busy == 0) ? r : NULL;
}

/* fd's state, held against an unmap until ofd_put -- after the identity
 * check: a number that names some other file now is one whose closer went
 * around fd_track_close, and its entry is dropped rather than applied to a
 * file it was never about. */
static OfdRef *ofd_get(int fd) {
    if (fd < 0 || !__atomic_load_n(&g_ofd_n, __ATOMIC_ACQUIRE)) return NULL;
    pthread_mutex_lock(&ofd_mu);
    OfdRef *r = fd < ofd_cap ? ofd_tab[fd] : NULL;
    if (r) r->busy++;
    pthread_mutex_unlock(&ofd_mu);
    if (!r) return NULL;
    struct stat st;
    int e = errno;
    int same = fstat(fd, &st) == 0 && (u64)st.st_dev == r->st->dev &&
               (u64)st.st_ino == r->st->ino;
    errno = e;
    if (same) return r;
    pthread_mutex_lock(&ofd_mu);
    OfdRef *gone = fd < ofd_cap && ofd_tab[fd] == r ? ofd_drop_locked(fd) : NULL;
    int last = --r->busy == 0 && r->nfd == 0;
    pthread_mutex_unlock(&ofd_mu);
    if (gone != r && last) ofd_ref_free(r);
    ofd_ref_free(gone);
    return NULL;
}

static void ofd_put(OfdRef *r) {
    pthread_mutex_lock(&ofd_mu);
    int last = --r->busy == 0 && r->nfd == 0;
    pthread_mutex_unlock(&ofd_mu);
    if (last) ofd_ref_free(r);
}

/* ---- the state's lock ---------------------------------------------------- */

static void ofd_futex(u32 *w, int op, u32 val, int ms) {
    if (op == FUTEX_WAKE) {
        syscall(SYS_futex, w, FUTEX_WAKE, (int)val, NULL, NULL, 0);
        return;
    }
#if defined(SYS_futex_time64) && __SIZEOF_LONG__ == 4
    struct { s64 tv_sec, tv_nsec; } ts = { ms / 1000, (s64)(ms % 1000) * 1000000 };
    if (syscall(SYS_futex_time64, w, FUTEX_WAIT, val, &ts, NULL, 0) < 0 &&
        errno == ENOSYS) {
        struct { s32 tv_sec, tv_nsec; } t32 = { ms / 1000, (ms % 1000) * 1000000 };
        syscall(SYS_futex, w, FUTEX_WAIT, val, &t32, NULL, 0);
    }
#else
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    syscall(SYS_futex, w, FUTEX_WAIT, val, &ts, NULL, 0);
#endif
}

/* Shared, not private: the word is in a page other processes map. A waiter
 * looks at the holder between waits, and takes the lock over from one that
 * is gone from the host -- a process killed in the middle of a read. */
static void ofd_lock(OfdState *s) {
    int e = errno;
    u32 me = (u32)(g_tls.tid > 0 ? g_tls.tid : (int)syscall(SYS_gettid));
    for (;;) {
        u32 cur = 0;
        if (__atomic_compare_exchange_n(&s->lock, &cur, me, 0, __ATOMIC_ACQUIRE,
                                        __ATOMIC_RELAXED))
            break;
        u32 owner = cur & ~OFD_WAITERS;
        if (owner && kill((pid_t)owner, 0) < 0 && errno == ESRCH) {
            if (__atomic_compare_exchange_n(&s->lock, &cur, me, 0, __ATOMIC_ACQUIRE,
                                            __ATOMIC_RELAXED))
                break;
            continue;
        }
        if (!(cur & OFD_WAITERS) &&
            !__atomic_compare_exchange_n(&s->lock, &cur, cur | OFD_WAITERS, 0,
                                         __ATOMIC_RELAXED, __ATOMIC_RELAXED))
            continue;
        ofd_futex(&s->lock, FUTEX_WAIT, cur | OFD_WAITERS, 20);
    }
    errno = e;
}

static void ofd_unlock(OfdState *s) {
    int e = errno;
    u32 old = __atomic_exchange_n(&s->lock, 0, __ATOMIC_RELEASE);
    if (old & OFD_WAITERS) ofd_futex(&s->lock, FUTEX_WAKE, INT_MAX, 0);
    errno = e;
}

/* ---- the table's routes -------------------------------------------------- */

static int ofd_tag_ref(int fd, OfdRef *r) {
    pthread_mutex_lock(&ofd_mu);
    OfdRef *old = NULL;
    int e = ofd_room(fd);
    if (!e) {
        old = ofd_drop_locked(fd);
        ofd_tab[fd] = r;
        r->nfd = 1;
        __atomic_add_fetch(&g_ofd_n, 1, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&ofd_mu);
    ofd_ref_free(old);
    return e;
}

int ofd_tag(int fd, int acc, int fl, s64 pos) {
    struct stat st;
    if (fd < 0 || fstat(fd, &st) < 0) return -EBADF;
    OfdRef *r = ofd_ref_new(acc, fl, pos, (u64)st.st_dev, (u64)st.st_ino);
    if (!r) return -ENOMEM;
    int e = ofd_tag_ref(fd, r);
    if (e) ofd_ref_free(r);
    return e;
}

int ofd_track_dup(int oldfd, int newfd) {
    if (!__atomic_load_n(&g_ofd_n, __ATOMIC_ACQUIRE) || oldfd == newfd) return 0;
    pthread_mutex_lock(&ofd_mu);
    OfdRef *r = oldfd >= 0 && oldfd < ofd_cap ? ofd_tab[oldfd] : NULL;
    OfdRef *old = NULL;
    int e = 0;
    if (r) {
        e = ofd_room(newfd);
        if (!e) {
            old = ofd_drop_locked(newfd);
            ofd_tab[newfd] = r;
            r->nfd++;
            __atomic_add_fetch(&g_ofd_n, 1, __ATOMIC_RELEASE);
        }
    } else {
        old = ofd_drop_locked(newfd);
    }
    pthread_mutex_unlock(&ofd_mu);
    ofd_ref_free(old);
    return e;
}

void ofd_track_close(int fd) {
    if (!__atomic_load_n(&g_ofd_n, __ATOMIC_ACQUIRE)) return;
    pthread_mutex_lock(&ofd_mu);
    OfdRef *old = ofd_drop_locked(fd);
    pthread_mutex_unlock(&ofd_mu);
    ofd_ref_free(old);
}

/* The atfork triple (main.c). Only the forking thread comes across, and it
 * is in no call that uses a state: none is busy in the child. */
void ofd_locks_take(void)   { pthread_mutex_lock(&ofd_mu); }
void ofd_locks_drop(void)   { pthread_mutex_unlock(&ofd_mu); }
void ofd_locks_reinit(void) {
    pthread_mutex_init(&ofd_mu, NULL);
    for (int i = 0; i < ofd_cap; i++)
        if (ofd_tab[i]) ofd_tab[i]->busy = 0;
}

/* ---- what the description says ------------------------------------------- */

int ofd_acc(int fd) {
    OfdRef *r = ofd_get(fd);
    if (!r) return -1;
    int acc = r->st->acc;
    ofd_put(r);
    return acc;
}

int fd_getfl(int fd) {
    int fl = fcntl(fd, F_GETFL);
    if (fl < 0 || !ofd_any()) return fl;
    OfdRef *r = ofd_get(fd);
    if (!r) return fl;
    int v = r->st->acc | r->st->fl;
    ofd_put(r);
    return v;
}

/* Does a memfd take O_DIRECT on this host? Before 6.6 shmem has no direct
 * I/O, and both the open and F_SETFL answer EINVAL. Asked once, of a memfd
 * of its own -- the guest's cannot be asked without changing the original's
 * flags. */
static int ofd_memfd(const char *name, unsigned flags) {
#if defined(__BIONIC__) && defined(SYS_memfd_create)
    return (int)syscall(SYS_memfd_create, name, flags);
#else
    return memfd_create(name, flags);
#endif
}

static int ofd_odirect_ok(void) {
#ifdef O_DIRECT
    static int ok = -1;
    return PROBE_ONCE(ok, ({
        int v = 0;
        fdwin_enter();   /* the probe memfd: ours, briefly (machine.h) */
        int p = ofd_memfd("a64-odirect-probe", MFD_CLOEXEC);
        if (p >= 0) {
            v = fcntl(p, F_SETFL, O_DIRECT) == 0;
            close(p);
        }
        fdwin_leave();
        v; }));
#else
    return 0;
#endif
}

/* ---- the reopen ------------------------------------------------------------ */

int ofd_reopen(CPU *c, int own, int hflags, int *acc, int *fl) {
    char link[64], tgt[PATH_MAX];
    snprintf(link, sizeof link, "/proc/self/fd/%d", own);
    ssize_t tn = readlink(link, tgt, sizeof tgt - 1);
    if (tn < 8) { errno = EACCES; return -1; }
    tgt[tn] = 0;
    /* A memfd -- the host's, or the tier's backing file where the host has
     * none (sys_misc.c). Anything else keeps the host's refusal. */
    if (memcmp(tgt, "/memfd:", 7) && !strstr(tgt, "/a64-memfd.")) {
        errno = EACCES;
        return -1;
    }
    struct stat st;
    if (fstat(own, &st) < 0 || !S_ISREG(st.st_mode)) { errno = EACCES; return -1; }
    /* An O_PATH open is no description to read or write through, and the
     * devices let it through themselves: only ARM64EMU_OWNFD_FORCE_DENY, which
     * refuses more than they do, brings one here -- its refusal stands. */
    if (hflags & O_PATH) { errno = EACCES; return -1; }
    /* The open's own refusals of a regular file that is there, in
     * do_last's order: O_CREAT|O_EXCL names one that exists, O_DIRECTORY
     * (and O_TMPFILE, which carries it) one that is no directory. */
    if ((hflags & O_CREAT) && (hflags & O_EXCL)) { errno = EEXIST; return -1; }
    if (hflags & O_DIRECTORY) { errno = ENOTDIR; return -1; }
    int a = hflags & O_ACCMODE;
    if (a == O_ACCMODE) { errno = EINVAL; return -1; }   /* build_open_flags: 3 is no mode */
    /* may_open: the guest's identity against the mode the guest sees. O_TRUNC
     * wants write access whatever the mode asked for. */
    int want = (a != O_WRONLY ? R_OK : 0) | (a != O_RDONLY || (hflags & O_TRUNC) ? W_OK : 0);
    mfd_stat_fixup(c->m, own, &st);
    struct Machine *m = c->m;
    int dac;
    if (m->fake_id) {
        Cred cr;
        cred_get(m, &cr);
        dac = mode_access_ok(cr.fsuid, cr.fsgid, cr.groups, cr.ngroups,
                             vis_uid(m, (u32)st.st_uid, (u32)st.st_mode),
                             vis_gid(m, (u32)st.st_gid, (u32)st.st_mode),
                             (u32)st.st_mode, want);
    } else {
        dac = mode_access_ok((u32)geteuid(), (u32)getegid(), NULL, 0,
                             (u32)st.st_uid, (u32)st.st_gid, (u32)st.st_mode, want);
    }
    if (dac < 0) { errno = -dac; return -1; }
#ifdef O_DIRECT
    if ((hflags & O_DIRECT) && !ofd_odirect_ok()) { errno = EINVAL; return -1; }
#endif
    /* The descriptor: the lowest free number, as the open would have taken.
     * Held while it is made ready -- it is the guest's only once the open
     * returns it (machine.h, "the emulator's own descriptors"). */
    fdwin_enter();
    int nfd = fcntl(own, (hflags & O_CLOEXEC) ? F_DUPFD_CLOEXEC : F_DUPFD, 0);
    if (nfd >= 0) fdheld_add(nfd);
    fdwin_leave();
    if (nfd < 0) return -1;
    /* handle_truncate: the open fails if the file cannot be truncated -- a
     * memfd sealed against shrinking, by the host or by the tier. */
    if ((hflags & O_TRUNC) && st.st_size) {
        int tr;
        if (mfd_ftruncate_denied(c, nfd, 0)) { tr = -1; errno = EPERM; }
        else tr = ftruncate(nfd, 0);
        if (tr < 0) {
            int e = errno;
            fdheld_close(nfd);
            errno = e;
            return -1;
        }
        as_file_resized(&m->as, (u64)st.st_dev, (u64)st.st_ino, 0);
    }
    *acc = a;
    /* do_dentry_open keeps none of the open-only flags in f_flags. */
    *fl = hflags & ~(O_ACCMODE | O_CREAT | O_EXCL | O_NOCTTY | O_TRUNC | O_CLOEXEC);
    return fdheld_forget(nfd);
}

/* ---- the read and write families ---------------------------------------- */

s64 ofd_rw_check(int fd, int write, int cur, s64 pos) {
    int acc = ofd_acc(fd);
    if (acc < 0) return 0;
    /* ksys_pread64 and do_preadv refuse a negative offset before they look
     * the descriptor up; vfs_read and the rest then ask the mode. */
    if (!cur && pos < 0) return -EINVAL;
    if (write ? acc == O_RDONLY : acc == O_WRONLY) return -EBADF;
    return 0;
}

static ssize_t host_prw(int fd, int write, const struct iovec *iov, int cnt,
                        s64 off, u32 flags) {
    if (flags) {
#if defined(__BIONIC__) && defined(SYS_preadv2)
        return syscall(write ? SYS_pwritev2 : SYS_preadv2, fd, iov, cnt,
                       (long)(off_t)off, 0L, (int)flags);
#else
        return write ? pwritev2(fd, iov, cnt, (off_t)off, (int)flags)
                     : preadv2(fd, iov, cnt, (off_t)off, (int)flags);
#endif
    }
    if (cnt == 1)
        return write ? pwrite(fd, iov[0].iov_base, iov[0].iov_len, (off_t)off)
                     : pread(fd, iov[0].iov_base, iov[0].iov_len, (off_t)off);
    return write ? pwritev(fd, iov, cnt, (off_t)off) : preadv(fd, iov, cnt, (off_t)off);
}

/* An O_APPEND write: at the end of the file, whatever offset. RWF_APPEND
 * (4.16) makes it one call, at the end the kernel finds under the inode's
 * lock, and leaves the host description's position alone as long as the
 * offset is not -1. Before it, the end is found and written at in two calls.
 * *end is where the written bytes stop, which an O_APPEND write leaves the
 * position at. */
static int ofd_no_rwf_append;

static ssize_t ofd_append(int fd, const struct iovec *iov, int cnt, u32 flags, s64 *end) {
    struct stat st;
    if (!__atomic_load_n(&ofd_no_rwf_append, __ATOMIC_RELAXED)) {
        ssize_t w = host_prw(fd, 1, iov, cnt, 0, flags | G_RWF_APPEND);
        if (w >= 0) {
            *end = fstat(fd, &st) == 0 ? (s64)st.st_size : 0;
            return w;
        }
        if (errno != ENOSYS && errno != EOPNOTSUPP) return -1;
        if (errno == EOPNOTSUPP && flags) return -1;   /* a flag of the guest's */
        __atomic_store_n(&ofd_no_rwf_append, 1, __ATOMIC_RELAXED);
    }
    if (fstat(fd, &st) < 0) return -1;
    ssize_t w = host_prw(fd, 1, iov, cnt, (s64)st.st_size, flags);
    *end = (s64)st.st_size + (w > 0 ? w : 0);
    return w;
}

int ofd_xfer(int fd, int write, const struct iovec *iov, int cnt, int cur, s64 pos,
             u32 flags, ssize_t *n) {
    OfdRef *r = ofd_get(fd);
    if (!r) return 0;
    OfdState *s = r->st;
    int append = write && !(flags & G_RWF_NOAPPEND) &&
                 ((s->fl & O_APPEND) || (flags & G_RWF_APPEND));
    if (!cur && !append) {   /* at an offset of its own: the host's call */
        ofd_put(r);
        return 0;
    }
    flags &= ~G_RWF_APPEND;
    ofd_lock(s);
    ssize_t got;
    if (append) {
        s64 end = 0;
        got = ofd_append(fd, iov, cnt, flags, &end);
        if (got > 0 && cur) s->pos = end;
    } else {
        s64 p = s->pos;
        got = host_prw(fd, write, iov, cnt, p, flags);
        if (got > 0) s->pos = p + got;
    }
    ofd_unlock(s);
    int e = errno;
    ofd_put(r);
    errno = e;
    *n = got;
    return 1;
}

int ofd_lseek(int fd, s64 off, u32 whence, s64 *ret) {
    OfdRef *r = ofd_get(fd);
    if (!r) return 0;
    OfdState *s = r->st;
    struct stat st;
    s64 to;
    ofd_lock(s);
    switch (whence) {
    case SEEK_SET: to = off; break;
    case SEEK_CUR:
        if (!off) { *ret = s->pos; goto out; }
        to = (s64)((u64)s->pos + (u64)off);
        break;
    case SEEK_END:
        if (fstat(fd, &st) < 0) { *ret = -errno; goto out; }
        to = (s64)((u64)st.st_size + (u64)off);
        break;
    case 3: case 4:   /* SEEK_DATA, SEEK_HOLE: as a file without holes */
        if (fstat(fd, &st) < 0) { *ret = -errno; goto out; }
        if (off < 0 || off >= (s64)st.st_size) { *ret = -ENXIO; goto out; }
        to = whence == 3 ? off : (s64)st.st_size;
        break;
    default:
        *ret = -EINVAL;
        goto out;
    }
    if (to < 0) { *ret = -EINVAL; goto out; }   /* vfs_setpos */
    s->pos = to;
    *ret = to;
out:
    ofd_unlock(s);
    ofd_put(r);
    return 1;
}

int ofd_fcntl(int fd, int cmd, u64 arg, u64 *ret) {
    if (cmd != F_GETFL && cmd != F_SETFL && cmd != 1033 /* F_ADD_SEALS */) return 0;
    OfdRef *r = ofd_get(fd);
    if (!r) return 0;
    OfdState *s = r->st;
    int done = 1;
    if (cmd == F_GETFL) {
        *ret = (u64)oflags_h2g(s->acc | s->fl);
    } else if (cmd == F_SETFL) {
        int h = oflags_g2h((int)arg);
        if (O_NONBLOCK != O_NDELAY && (h & O_NDELAY)) h |= O_NONBLOCK;
#ifdef O_DIRECT
        if ((h & O_DIRECT) && !ofd_odirect_ok()) {
            *ret = (u64)(s64)-EINVAL;
            ofd_put(r);
            return 1;
        }
#endif
        ofd_lock(s);
        s->fl = (h & OFD_SETFL_MASK) | (s->fl & ~OFD_SETFL_MASK);
        ofd_unlock(s);
        *ret = 0;
    } else if (s->acc == O_RDONLY) {
        *ret = (u64)(s64)-EPERM;   /* memfd_add_seals: no FMODE_WRITE */
    } else {
        done = 0;
    }
    ofd_put(r);
    return done;
}

/* ---- the splice family ---------------------------------------------------- */

int ofd_pos_take(int fd, s64 *pos, void **h) {
    OfdRef *r = ofd_get(fd);
    if (!r) { *h = NULL; return 0; }
    ofd_lock(r->st);
    *pos = r->st->pos;
    *h = r;
    return 1;
}

void ofd_pos_give(void *h, s64 pos, int moved) {
    OfdRef *r = h;
    if (!r) return;
    if (moved) r->st->pos = pos;
    ofd_unlock(r->st);
    ofd_put(r);
}

/* Do `a` and `b` name one description of ours? Two of the splice family's
 * calls would then hold its position twice. */
int ofd_same(int a, int b) {
    if (!ofd_any() || a < 0 || b < 0) return 0;
    pthread_mutex_lock(&ofd_mu);
    int same = a < ofd_cap && b < ofd_cap && ofd_tab[a] && ofd_tab[a] == ofd_tab[b];
    pthread_mutex_unlock(&ofd_mu);
    return same;
}

int ofd_append_flag(int fd) {
    OfdRef *r = ofd_get(fd);
    if (!r) return -1;
    int a = (r->st->fl & O_APPEND) != 0;
    ofd_put(r);
    return a;
}

/* ---- SCM_RIGHTS ------------------------------------------------------------
 *
 * The token is a memfd of the emulator's, named OFD_SCM_NAME, holding an
 * OfdScmHdr and one OfdScmRec per described descriptor, by its index among
 * the guest's descriptors in the message. The kernel joins every SCM_RIGHTS
 * element of a message into one list, in order, so the token -- an element
 * of its own, put before the guest's -- arrives as the list's first
 * descriptor: a receiver whose buffer is short loses the guest's last
 * descriptors, as it would have without the token, and keeps the token as
 * long as it keeps any of them. It goes only to a peer of the registry,
 * which is the only kind that takes it out again: a host process would find
 * an extra descriptor in its message. A message already at SCM_MAX_FD has no
 * room for it and goes without. */
#define OFD_SCM_NAME  "a64-ofd"
#define OFD_SCM_MAGIC 0x31646f2d34366161ull   /* "aa64-od1" */
#define OFD_SCM_MAXFD 253                      /* SCM_MAX_FD */

typedef struct { u64 magic; u32 n; u32 nfds; } OfdScmHdr;
typedef struct { u32 idx; s32 acc; s32 fl; u32 pad; s64 pos; } OfdScmRec;

ssize_t ofd_scm_attach(int sock, u8 *hb, size_t hlen, size_t hcap, int *tok) {
    *tok = -1;
    if (!ofd_any()) return (ssize_t)hlen;
    OfdScmRec rec[OFD_SCM_MAXFD];
    u32 n = 0, total = 0;
    for (size_t off = 0; off + CMSG_ALIGN(sizeof(struct cmsghdr)) <= hlen;) {
        struct cmsghdr ch;
        memcpy(&ch, hb + off, sizeof ch);
        if (ch.cmsg_len < CMSG_LEN(0) || ch.cmsg_len > hlen - off) break;
        if (ch.cmsg_level == SOL_SOCKET && ch.cmsg_type == SCM_RIGHTS) {
            size_t k = (ch.cmsg_len - CMSG_LEN(0)) / sizeof(int);
            for (size_t i = 0; i < k; i++, total++) {
                int f;
                memcpy(&f, hb + off + CMSG_LEN(0) + i * sizeof(int), sizeof f);
                if (total >= OFD_SCM_MAXFD) return (ssize_t)hlen;
                OfdRef *r = ofd_get(f);
                if (!r) continue;
                ofd_lock(r->st);
                rec[n] = (OfdScmRec){ total, r->st->acc, r->st->fl, 0, r->st->pos };
                ofd_unlock(r->st);
                ofd_put(r);
                n++;
            }
        }
        off += CMSG_ALIGN(ch.cmsg_len);
    }
    if (!n || total + 1 > OFD_SCM_MAXFD) return (ssize_t)hlen;
    if (hcap - hlen < CMSG_SPACE(sizeof(int))) return (ssize_t)hlen;
    struct ucred uc;
    socklen_t ul = sizeof uc;
    if (getsockopt(sock, SOL_SOCKET, SO_PEERCRED, &uc, &ul) < 0 || uc.pid <= 0 ||
        !proctab_has((s32)uc.pid))
        return (ssize_t)hlen;
    fdwin_enter();   /* ours until the send is made (machine.h) */
    int t = ofd_memfd(OFD_SCM_NAME, MFD_CLOEXEC);
    if (t >= 0) fdheld_add(t);
    fdwin_leave();
    if (t < 0) return (ssize_t)hlen;
    OfdScmHdr hd = { OFD_SCM_MAGIC, n, total };
    if (pwrite(t, &hd, sizeof hd, 0) != (ssize_t)sizeof hd ||
        pwrite(t, rec, n * sizeof *rec, sizeof hd) != (ssize_t)(n * sizeof *rec)) {
        fdheld_close(t);
        return (ssize_t)hlen;
    }
    struct cmsghdr ch;
    memset(&ch, 0, sizeof ch);
    ch.cmsg_len = CMSG_LEN(sizeof(int));
    ch.cmsg_level = SOL_SOCKET;
    ch.cmsg_type = SCM_RIGHTS;
    memmove(hb + CMSG_SPACE(sizeof(int)), hb, hlen);   /* the token goes first */
    memset(hb, 0, CMSG_SPACE(sizeof(int)));
    memcpy(hb, &ch, sizeof ch);
    memcpy(hb + CMSG_LEN(0), &t, sizeof t);
    *tok = t;
    return (ssize_t)(hlen + CMSG_SPACE(sizeof(int)));
}

size_t ofd_scm_strip(u8 *fdp, size_t nfd, OfdScm *out) {
    out->n = 0;
    out->rec = NULL;
    if (nfd < 2) return nfd;   /* the token and one descriptor at least */
    int t;
    memcpy(&t, fdp, sizeof t);
    struct stat st;
    if (fstat(t, &st) < 0 || !S_ISREG(st.st_mode) || st.st_nlink) return nfd;
    OfdScmHdr hd;
    if ((size_t)st.st_size < sizeof hd ||
        pread(t, &hd, sizeof hd, 0) != (ssize_t)sizeof hd ||
        hd.magic != OFD_SCM_MAGIC || hd.nfds < nfd - 1 || !hd.n || hd.n > hd.nfds ||
        (size_t)st.st_size != sizeof hd + hd.n * sizeof(OfdScmRec))
        return nfd;
    char link[64], tgt[64];
    snprintf(link, sizeof link, "/proc/self/fd/%d", t);
    ssize_t ln = readlink(link, tgt, sizeof tgt - 1);
    if (ln <= 0) return nfd;
    tgt[ln] = 0;
    if (strcmp(tgt, "/memfd:" OFD_SCM_NAME " (deleted)")) return nfd;
    OfdScmRec *rec = malloc(hd.n * sizeof *rec);
    if (rec && pread(t, rec, hd.n * sizeof *rec, sizeof hd) == (ssize_t)(hd.n * sizeof *rec)) {
        out->rec = rec;
        out->n = hd.n;
    } else {
        free(rec);
    }
    close(t);   /* the token is no descriptor of the guest's */
    memmove(fdp, fdp + sizeof(int), (nfd - 1) * sizeof(int));
    /* It was installed first, at the lowest free number: each of the guest's
     * went in one place above where the kernel would have put it without the
     * token. Down again, in order, as held_owed_list moves them (path.c). */
    for (size_t i = 0; i < nfd - 1; i++) {
        int f;
        memcpy(&f, fdp + i * sizeof(int), sizeof f);
        int fl = fcntl(f, F_GETFD);
        int nf = fcntl(f, fl > 0 && (fl & FD_CLOEXEC) ? F_DUPFD_CLOEXEC : F_DUPFD, 0);
        if (nf >= 0 && nf < f) {
            close(f);
            memcpy(fdp + i * sizeof(int), &nf, sizeof nf);
        } else if (nf >= 0) {
            close(nf);
        }
    }
    return nfd - 1;
}

void ofd_scm_apply(OfdScm *in, const u8 *fdp, size_t keep) {
    OfdScmRec *rec = in->rec;
    for (u32 i = 0; rec && i < in->n; i++) {
        if (rec[i].idx >= keep) continue;
        int f;
        memcpy(&f, fdp + rec[i].idx * sizeof(int), sizeof f);
        int a = rec[i].acc;
        if (a != O_RDONLY && a != O_WRONLY && a != O_RDWR) continue;
        ofd_tag(f, a, rec[i].fl, rec[i].pos >= 0 ? rec[i].pos : 0);
    }
    free(rec);
    in->rec = NULL;
    in->n = 0;
}
