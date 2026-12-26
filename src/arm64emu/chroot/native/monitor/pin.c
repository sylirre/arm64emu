/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* A host path, pinned for one syscall: see include/cng/pin.h. Freestanding,
 * raw syscalls only — this runs inside the SIGSYS handler. */
#include "cng/pin.h"
#include "cng/held.h"
#include "cng/monitor.h"
#include "cng/path.h"
#include "cng/procreg.h"
#include "cng/rt.h"
#include "cng/syscall.h"
#include "cng/uapi.h"

#include <asm-generic/errno.h>

#define ST_MODE_OFF 16
#define ST_UID_OFF  24

#define PIN_DIR_FLAGS (CNG_O_PATH | CNG_O_DIRECTORY | CNG_O_CLOEXEC)

/* ---- descriptors of ours, and a fork (pin.h) ----------------------------- */

static int g_win;  /* path calls in a window */
static int g_gate; /* forks waiting for them, or under way */
static int g_own[64]; /* the list: descriptor plus one, 0 for a free entry */
#define OWN_N ((int)(sizeof g_own / sizeof g_own[0]))

static void fdwin_sleep(int *w, int v, long ms) {
    long ts[2] = {0, ms * 1000000};
    CNG_SYS(__NR_futex, w, 128 /* FUTEX_WAIT_PRIVATE */, v, ts, 0, 0);
}
static void fdwin_wake(int *w) {
    CNG_SYS(__NR_futex, w, 129 /* FUTEX_WAKE_PRIVATE */, 0x7fffffff, 0, 0, 0);
}

/* The window counts itself in before it looks at the gate, and a fork shuts the
 * gate before it looks at the count: one of the two sees the other. */
void cng_fdwin_enter(void) {
    for (int i = 0;; i++) {
        __atomic_add_fetch(&g_win, 1, __ATOMIC_SEQ_CST);
        int g = __atomic_load_n(&g_gate, __ATOMIC_SEQ_CST);
        if (!g || i == 10)
            return;
        cng_fdwin_leave();
        fdwin_sleep(&g_gate, g, 10);
    }
}

void cng_fdwin_leave(void) {
    if (__atomic_sub_fetch(&g_win, 1, __ATOMIC_SEQ_CST) == 0 &&
        __atomic_load_n(&g_gate, __ATOMIC_SEQ_CST))
        fdwin_wake(&g_win);
}

void cng_fdwin_fork_begin(void) {
    __atomic_add_fetch(&g_gate, 1, __ATOMIC_SEQ_CST);
    int w;
    for (int i = 0; i < 100 && (w = __atomic_load_n(&g_win, __ATOMIC_SEQ_CST));
         i++)
        fdwin_sleep(&g_win, w, 1);
}

void cng_fdwin_fork_end(int child) {
    if (!child) {
        if (__atomic_sub_fetch(&g_gate, 1, __ATOMIC_SEQ_CST) == 0)
            fdwin_wake(&g_gate);
        return;
    }
    g_gate = g_win = 0;
    for (int i = 0; i < OWN_N; i++) {
        int fd = g_own[i] - 1;
        g_own[i] = 0;
        /* Close-on-exec, as each of ours is: a call that a guest handler's
         * longjmp abandoned leaves its number here, and by now that can be a
         * descriptor of the guest's. */
        if (fd >= 0 && (sys_fcntl(fd, CNG_F_GETFD, 0) & 1) == 1)
            sys_close(fd);
    }
}

void cng_ownfd_add(int fd) {
    for (int k = 0; k < OWN_N; k++) {
        int free = 0;
        if (__atomic_compare_exchange_n(&g_own[(fd + k) % OWN_N], &free, fd + 1,
                                        0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            return;
    }
}

void cng_ownfd_del(int fd) {
    for (int k = 0; k < OWN_N; k++) {
        int is = fd + 1;
        if (__atomic_compare_exchange_n(&g_own[(fd + k) % OWN_N], &is, 0, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            return;
    }
}

static unsigned fd_mode(int fd) {
    char st[128]; /* AArch64 struct stat */
    if (sys_fstat(fd, st) != 0)
        return 0;
    return *(unsigned *)(st + ST_MODE_OFF);
}

/* ---- this thread's own names in /proc (monitor.h) ------------------------ */

enum { OWN_SELF, OWN_TID, OWN_THREAD };
static int g_own_how;   /* changes only while the process has one thread */
static int g_own_split; /* a thread has a descriptor table of its own */
static int g_own_ended; /* the main thread: 1 on its way out (exit(2)), 2 seen
                         * to be a zombie */

void cng_own_threads(void) {
    if (__atomic_load_n(&g_own_how, __ATOMIC_RELAXED) != OWN_SELF)
        return;
    /* What /proc numbers this process, against what the process goes by. */
    char me[16], self[16];
    cng_snprintf(me, sizeof me, "%d", (int)sys_getpid());
    long n = sys_readlinkat(CNG_AT_FDCWD, "/proc/self", self, sizeof self - 1);
    self[n > 0 ? n : 0] = '\0';
    int how = OWN_SELF;
    if (strcmp(me, self) == 0)
        how = OWN_TID;
    else if (CNG_SYS(__NR_faccessat, CNG_AT_FDCWD, "/proc/thread-self/fd", 0, 0,
                     0, 0) == 0)
        how = OWN_THREAD;
    __atomic_store_n(&g_own_how, how, __ATOMIC_RELEASE);
}

void cng_own_name(const char *leaf, char *out, size_t sz) {
    int how = __atomic_load_n(&g_own_how, __ATOMIC_RELAXED);
    if (how == OWN_TID)
        cng_snprintf(out, sz, "/proc/%ld/%s", sys_gettid(), leaf);
    else
        cng_snprintf(out, sz, "/proc/%s/%s",
                     how == OWN_THREAD ? "thread-self" : "self", leaf);
}

/* The number is an int: glibc passes it in a w-register and may leave the
 * x-register's top half dirty, so it is truncated. A negative one is no
 * descriptor and names no such file, but it has to spell as one: the digits of
 * -100 without the sign made "/proc/self/fd/0", so AT_FDCWD arrived at the
 * caller as *stdin*. The sign makes it a path that does not exist, the only
 * honest answer there is for one. */
void cng_own_fd(long fd, char *out, size_t sz) {
    char leaf[16];
    cng_snprintf(leaf, sizeof leaf, "fd/%d", (int)fd);
    cng_own_name(leaf, out, sz);
}

void cng_own_table(void) {
    __atomic_store_n(&g_own_split, 1, __ATOMIC_RELEASE);
}

int cng_own_split(void) {
    return __atomic_load_n(&g_own_split, __ATOMIC_ACQUIRE);
}

void cng_own_leader_exits(void) {
    __atomic_store_n(&g_own_ended, 1, __ATOMIC_SEQ_CST);
    cng_procreg_set_ended();
}

int cng_own_ended(void) {
    int e = __atomic_load_n(&g_own_ended, __ATOMIC_ACQUIRE);
    if (e == 1 && cng_proc_zombie((int)sys_getpid())) {
        e = 2;
        __atomic_store_n(&g_own_ended, e, __ATOMIC_RELEASE);
    }
    return e == 2;
}

int cng_own_apart(void) {
    return (__atomic_load_n(&g_own_ended, __ATOMIC_ACQUIRE) ||
            cng_own_split()) &&
           sys_gettid() != sys_getpid();
}

void cng_own_alone(void) {
    __atomic_store_n(&g_own_split, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_own_ended, 0, __ATOMIC_RELEASE);
    /* An exec that had no main thread to run on goes on by its own number. */
    if (sys_gettid() == sys_getpid())
        __atomic_store_n(&g_own_how, OWN_SELF, __ATOMIC_RELEASE);
}

/* The host's /proc: a zone the guest cannot put a symlink in, and whose magic
 * links are the point of naming it. */
static int under_proc(const char *h) {
    return strncmp(h, "/proc", 5) == 0 && (h[5] == '\0' || h[5] == '/');
}

/* A /dev whitelist node named as itself: a host object the guest cannot
 * replace, and one the host is free to have made a symlink (/dev/ptmx). */
static int dev_node_itself(const char *h) {
    if (cng_g_no_dev)
        return 0;
    for (int i = 0; i < cng_dev_nnodes; i++)
        if (strcmp(h, cng_dev_nodes[i].host) == 0)
            return 1;
    return 0;
}

static int host_under(const char *host, const char *pfx, size_t len) {
    return strncmp(host, pfx, len) == 0 &&
           (host[len] == '/' || host[len] == '\0');
}

/* The longest host prefix `h` lies under — the rootfs, a bind's source, a
 * /dev directory node — copied to `out`; its length, 0 for none (or for an
 * identity rootfs, whose prefix is the host root itself). Those are the
 * directories the host controls and the guest cannot rename or replace, so
 * a walk that has to verify a directory by descriptor starts from one. */
static size_t prefix_of(const char *h, char *out, size_t sz);

/* `path` (a directory) opened O_PATH -- named from the held rootfs where it
 * is under it (held.h), so that the kernel walks only what lies below. */
static long open_dir(const char *path, int flags) {
    const char *rel;
    int h = cng_held_at(path, &rel);
    long fd = sys_openat(h >= 0 ? h : CNG_AT_FDCWD, rel, flags, 0);
    cng_held_put(h);
    return fd;
}

static size_t prefix_of(const char *h, char *out, size_t sz) {
    size_t best = 0;
    out[0] = '\0';
    if (cng_g_fs) {
        const struct cng_fs *v;
        do {
            unsigned seq = cng_fs_read_begin(&v);
            best = 0;
            size_t rl = v->rlen;
            if (rl && host_under(h, v->rootfs, rl)) {
                best = cng_strlcpy(out, v->rootfs, sz);
            }
            for (int i = 0; i < v->nbinds; i++) {
                const char *bh = v->binds[i].host;
                size_t hl = v->binds[i].hlen;
                if (hl > best && host_under(h, bh, hl))
                    best = cng_strlcpy(out, bh, sz);
            }
            if (!cng_fs_read_retry(seq))
                break;
        } while (1);
    }
    if (!cng_g_no_dev)
        for (int i = 0; i < cng_dev_nnodes; i++) {
            const char *dh = cng_dev_nodes[i].host;
            size_t hl = strlen(dh);
            if (hl > best && host_under(h, dh, hl) && !under_proc(dh))
                best = cng_strlcpy(out, dh, sz);
        }
    if (best >= sz) {
        out[0] = '\0';
        return 0;
    }
    return best;
}

/* The directory `dir` reached descriptor by descriptor from its prefix, each
 * component opened O_NOFOLLOW: the authority on whether the directory is the
 * one the walk named, needing no name to agree with. The prefix itself is
 * the host's, opened the ordinary way. Returns the O_PATH descriptor, or the
 * error the resolution meets — and ELOOP for a symlink where the walk saw a
 * directory, which is the race this exists to refuse. */
static long walk_dir(const char *dir) {
    char pfx[CNG_PATH_MAX];
    size_t pl = prefix_of(dir, pfx, sizeof pfx);
    long cur = open_dir(pl ? pfx : "/", PIN_DIR_FLAGS);
    if (cur < 0)
        return cur;
    const char *rest = dir + pl;
    while (*rest) {
        while (*rest == '/')
            rest++;
        if (!*rest)
            break;
        const char *end = rest;
        while (*end && *end != '/')
            end++;
        char comp[256]; /* NAME_MAX + 1: a longer component is the kernel's
                         * ENAMETOOLONG before anything is looked up */
        size_t cl = (size_t)(end - rest);
        if (cl >= sizeof comp) {
            sys_close((int)cur);
            return -ENAMETOOLONG;
        }
        memcpy(comp, rest, cl);
        comp[cl] = '\0';
        long nx = sys_openat((int)cur, comp, PIN_DIR_FLAGS | CNG_O_NOFOLLOW, 0);
        if (nx == -ENOTDIR) {
            /* A file, which the kernel refuses the same way — or a symlink,
             * which O_DIRECTORY|O_NOFOLLOW refuses with the same word. */
            char st[128];
            if (CNG_SYS(__NR_newfstatat, (int)cur, (long)comp, (long)st,
                        CNG_AT_SYMLINK_NOFOLLOW, 0, 0) == 0 &&
                (*(unsigned *)(st + ST_MODE_OFF) & CNG_S_IFMT) == CNG_S_IFLNK)
                nx = -ELOOP;
        }
        sys_close((int)cur);
        if (nx < 0)
            return nx;
        cur = nx;
        rest = end;
    }
    return cur;
}

/* `dir`, opened and verified: see the header. */
static long pin_dir(const char *dir) {
    /* The directory, and the kernel's own name for what was opened. A
     * spelling that agrees is the directory at that path, reached without a
     * link (the prefixes are stored as the kernel spells them, and below them
     * the walk's form is symlink-free); one that does not is asked of the
     * descriptor walk, which decides by inodes and not by names. */
    long fd = open_dir(dir, PIN_DIR_FLAGS);
    if (fd < 0)
        return fd; /* ENOENT, ENOTDIR, EACCES, ELOOP: the directory's own */
    char lk[32], real[CNG_PATH_MAX];
    cng_own_fd(fd, lk, sizeof lk);
    long rn = sys_readlinkat(CNG_AT_FDCWD, lk, real, sizeof real - 1);
    if (rn > 0 && (size_t)rn < sizeof real) {
        real[rn] = '\0';
        if (strcmp(real, dir) == 0)
            return fd;
    }
    sys_close((int)fd);
    return walk_dir(dir);
}

/* The name `nm` against `dfd`, opened O_PATH: no symlink, and a directory
 * where one is asked for. */
static long pin_name(int dfd, const char *nm, int need_dir) {
    long fd = sys_openat(dfd, nm, CNG_O_PATH | CNG_O_NOFOLLOW | CNG_O_CLOEXEC,
                         0);
    if (fd < 0)
        return fd;
    unsigned m = fd_mode((int)fd) & CNG_S_IFMT;
    if (m == CNG_S_IFLNK || (need_dir && m != CNG_S_IFDIR)) {
        sys_close((int)fd);
        return m == CNG_S_IFLNK ? -ELOOP : -ENOTDIR;
    }
    return fd;
}

/* ---- a full table ---------------------------------------------------------
 *
 * The holder: a fork of ours, whose copy of the descriptor table is its own.
 * It closes a few numbers there to make room, opens what it is told, and
 * waits, holding it, until the call is made. It runs nothing but raw system
 * calls through the gate, with the handler's mask, and sends no signal when it
 * goes (exit signal 0), so the guest's waits do not see it. The two speak
 * through a shared page; whoever dies first is noticed by the other. */
struct cng_pin_hold {
    int cmd, seq, done; /* done == seq: `ans` answers the last command */
    int need_dir;
    long ans;
    int pid, dfd;
    char path[CNG_PATH_MAX];
};
#define HOLD_DIR  1
#define HOLD_NAME 2
#define HOLD_QUIT 3
#define HOLD_ROOM 4 /* the most a pin opens at a time: two of the walk's, the
                     * directory, the leaf */

/* Asleep on *w while it is `v`, a tenth of a second at most. */
static void hold_sleep(int *w, int v) {
    long ts[2] = {0, 100000000};
    CNG_SYS(__NR_futex, w, 0 /* FUTEX_WAIT */, v, ts, 0, 0);
}

__attribute__((noreturn)) static void hold_main(struct cng_pin_hold *h,
                                                long parent, int keep) {
    struct cng_rlimit rl;
    long top = 0;
    if (sys_prlimit64(0, CNG_RLIMIT_NOFILE, 0, &rl) == 0)
        top = rl.cur > 0x7fffffff ? 0x7fffffff : (long)rl.cur;
    for (int room = HOLD_ROOM; room && --top >= 0;)
        if (top != keep && !cng_held_is(top) && sys_close((int)top) == 0)
            room--;
    for (int seen = 0;;) {
        int seq;
        while ((seq = __atomic_load_n(&h->seq, __ATOMIC_ACQUIRE)) == seen) {
            if (CNG_SYS(__NR_getppid, 0, 0, 0, 0, 0, 0) != parent)
                sys_exit(0);
            hold_sleep(&h->seq, seen);
        }
        seen = seq;
        if (h->cmd == HOLD_QUIT)
            sys_exit(0);
        h->ans = h->cmd == HOLD_DIR ? pin_dir(h->path)
                                    : pin_name(h->dfd, h->path, h->need_dir);
        __atomic_store_n(&h->done, seq, __ATOMIC_RELEASE);
        CNG_SYS(__NR_futex, &h->done, 1 /* FUTEX_WAKE */, 1, 0, 0, 0);
    }
}

static void hold_tell(struct cng_pin_hold *h, int cmd) {
    h->cmd = cmd;
    __atomic_add_fetch(&h->seq, 1, __ATOMIC_RELEASE);
    CNG_SYS(__NR_futex, &h->seq, 1 /* FUTEX_WAKE */, 1, 0, 0, 0);
}

static void hold_end(struct cng_pin *p) {
    struct cng_pin_hold *h = p->hold;
    if (!h)
        return;
    p->hold = 0;
    if (h->pid > 0) {
        hold_tell(h, HOLD_QUIT);
        while (CNG_SYS(__NR_wait4, h->pid, 0, 0x40000000 /* __WALL */, 0, 0,
                       0) == -EINTR)
            ;
    }
    sys_munmap(h, sizeof *h);
}

/* `path` pinned by the holder, which is made if there is none: its descriptor
 * number, or the error. -EMFILE where there can be none. */
static long hold_open(struct cng_pin *p, int cmd, int dfd, const char *path,
                      int need_dir) {
    struct cng_pin_hold *h = p->hold;
    if (!h) {
        h = sys_mmap(0, sizeof *h, CNG_PROT_READ | CNG_PROT_WRITE,
                     CNG_MAP_SHARED | CNG_MAP_ANONYMOUS, -1, 0);
        if (h == CNG_MAP_FAILED || cng_is_err((long)h))
            return -EMFILE;
        long me = sys_getpid();
        long pid = CNG_SYS(__NR_clone, 0, 0, 0, 0, 0, 0);
        if (pid == 0)
            hold_main(h, me, dfd);
        if (pid < 0) {
            sys_munmap(h, sizeof *h);
            return -EMFILE;
        }
        h->pid = (int)pid;
        p->hold = h;
    }
    if (cng_strlcpy(h->path, path, sizeof h->path) >= sizeof h->path)
        return -ENAMETOOLONG;
    h->dfd = dfd;
    h->need_dir = need_dir;
    hold_tell(h, cmd);
    int seq = h->seq, was;
    while ((was = __atomic_load_n(&h->done, __ATOMIC_ACQUIRE)) != seq) {
        hold_sleep(&h->done, was);
        if (CNG_SYS(__NR_wait4, h->pid, 0, 1 | 0x40000000 /* WNOHANG|__WALL */,
                    0, 0, 0) == h->pid) {
            h->pid = 0; /* killed: there is nobody to hold it */
            hold_end(p);
            return -EMFILE;
        }
    }
    return h->ans;
}

/* The directory of a pin whose table has no number for it. */
static long pin_dir_held(struct cng_pin *p, const char *dir) {
    long n = hold_open(p, HOLD_DIR, -1, dir, 0);
    if (n < 0) {
        hold_end(p);
        return n;
    }
    char nm[CNG_PATH_MAX];
    cng_strlcpy(nm, p->buf, sizeof nm);
    if (cng_snprintf(p->buf, sizeof p->buf, "/proc/%d/fd/%d/%s", p->hold->pid,
                     (int)n, nm) >= sizeof p->buf) {
        hold_end(p);
        return -ENAMETOOLONG;
    }
    p->dfd = CNG_AT_FDCWD;
    p->pinned = 1;
    p->name = p->buf;
    return 0;
}

enum pin_how { PIN_ANY, PIN_HERE, PIN_OPEN, PIN_HELD };

static long pin_at(int dirfd, const char *path, struct cng_pin *p,
                   enum pin_how how) {
    p->here = how == PIN_HERE;
    p->hold = 0;
    p->dfd = dirfd;
    p->own = 0;
    p->pinned = 0;
    p->want_dir = 0;
    p->leaf = -1;
    p->name = path;
    p->link[0] = '\0';
    if (!path || !path[0])
        return 0;
    size_t n = strlen(path);
    if (path[0] != '/') {
        /* Against the caller's own descriptor (or the cwd, which is one to
         * the kernel): already a place, and only the last component's own
         * link could redirect. The NOFOLLOW is what settles that. */
        p->pinned = 1;
        p->want_dir = path[n - 1] == '/';
        return 0;
    }
    if (n == 1 || under_proc(path) || dev_node_itself(path))
        return 0;

    /* Split: the last component (one trailing slash kept, as the request for
     * a directory it is) and the directory before it. */
    size_t e = n;
    while (e > 1 && path[e - 1] == '/')
        e--;
    if (e < n)
        p->want_dir = 1;
    if (e == 1)
        return 0; /* "//": the root, spelled at length */
    size_t cut = e;
    while (path[cut - 1] != '/')
        cut--;
    size_t cl = e - cut;
    if (cl + 2 > sizeof p->buf)
        return -ENAMETOOLONG;
    memcpy(p->buf, path + cut, cl);
    if (p->want_dir)
        p->buf[cl++] = '/';
    p->buf[cl] = '\0';
    char dir[CNG_PATH_MAX];
    size_t dl = cut > 1 ? cut - 1 : 1;
    memcpy(dir, path, dl);
    dir[dl] = '\0';

    if (how == PIN_HELD)
        return pin_dir_held(p, dir);
    /* The directory the resolver's optimistic route opened for this call,
     * reached without a link and held since (dispatch.c): the one this would
     * open and verify, already verified. */
    long fd = cng_stash_take(dir, dl);
    if (fd < 0)
        fd = pin_dir(dir);
    if (fd == -EMFILE && how == PIN_ANY)
        return pin_dir_held(p, dir);
    if (fd < 0)
        return fd;
    p->dfd = (int)fd;
    p->own = 1;
    cng_ownfd_add(p->dfd);
    p->pinned = 1;
    p->name = p->buf;
    return 0;
}

long cng_pin_at(int dirfd, const char *path, struct cng_pin *p) {
    return pin_at(dirfd, path, p, PIN_ANY);
}
long cng_pin_at_here(int dirfd, const char *path, struct cng_pin *p) {
    return pin_at(dirfd, path, p, PIN_HERE);
}
long cng_pin_at_open(int dirfd, const char *path, struct cng_pin *p) {
    return pin_at(dirfd, path, p, PIN_OPEN);
}
long cng_pin_at_held(int dirfd, const char *path, struct cng_pin *p) {
    return pin_at(dirfd, path, p, PIN_HELD);
}

long cng_pin_leaf(struct cng_pin *p, int need_dir) {
    if (!p->pinned || p->leaf >= 0 || p->link[0])
        return -EINVAL;
    char nm[CNG_PATH_MAX];
    size_t n = cng_strlcpy(nm, p->name, sizeof nm);
    if (n >= sizeof nm)
        return -ENAMETOOLONG;
    while (n > 1 && nm[n - 1] == '/')
        nm[--n] = '\0';
    need_dir |= p->want_dir;
    long fd = p->hold ? -EMFILE : pin_name(p->dfd, nm, need_dir);
    if (fd == -EMFILE && !p->here) {
        long n = hold_open(p, HOLD_NAME, p->dfd, nm, need_dir);
        if (n < 0)
            return n;
        cng_snprintf(p->link, sizeof p->link, "/proc/%d/fd/%d", p->hold->pid,
                     (int)n);
        return 0;
    }
    if (fd < 0)
        return fd;
    p->leaf = (int)fd;
    cng_ownfd_add(p->leaf);
    cng_own_fd(fd, p->link, sizeof p->link);
    return 0;
}

int cng_pin_spell(const struct cng_pin *p, char *out, size_t sz) {
    if (!p->pinned)
        return cng_strlcpy(out, p->name, sz) < sz ? 0 : -1;
    if (p->dfd < 0) /* the cwd: the name is already relative to it */
        return cng_strlcpy(out, p->name, sz) < sz ? 0 : -1;
    char dir[40];
    cng_own_fd(p->dfd, dir, sizeof dir);
    return cng_snprintf(out, sz, "%s/%s", dir, p->name) < sz ? 0 : -1;
}

void cng_unpin(struct cng_pin *p) {
    hold_end(p);
    if (p->leaf >= 0) {
        cng_ownfd_del(p->leaf);
        sys_close(p->leaf);
        p->leaf = -1;
    }
    if (p->own && p->dfd >= 0) {
        cng_ownfd_del(p->dfd);
        sys_close(p->dfd);
        p->own = 0;
    }
    p->dfd = -1;
}

long cng_fd_lower(long fd, int *const *ours, int n, int cloexec, int keep) {
    int k = -1;
    for (int i = 0; i < n; i++)
        if (ours[i] && *ours[i] >= 0 && *ours[i] < fd &&
            (k < 0 || *ours[i] < *ours[k]))
            k = i;
    if (fd < 0 || k < 0)
        return fd;
    int to = *ours[k];
    long moved = -1;
    if (keep) {
        moved = sys_fcntl(to, CNG_F_DUPFD_CLOEXEC, fd + 1);
        if (moved < 0)
            return fd;
    }
    cng_ownfd_del(to); /* the guest's from here, or closed unlisted below */
    if (CNG_SYS(__NR_dup3, fd, to, cloexec ? CNG_O_CLOEXEC : 0, 0, 0, 0) < 0) {
        if (moved >= 0)
            sys_close((int)moved);
        return fd;
    }
    sys_close((int)fd);
    *ours[k] = (int)moved;
    return to;
}

/* ---- the whole-path conveniences ---------------------------------------- */

static long pin_open(const char *host, long flags, long mode, int held) {
    struct cng_pin p;
    long r = (held ? cng_pin_at_held : cng_pin_at_open)(CNG_AT_FDCWD, host, &p);
    if (r == 0) {
        if (!p.pinned)
            r = sys_openat(CNG_AT_FDCWD, p.name, flags, mode);
        else if (p.want_dir && !(flags & CNG_O_CREAT)) {
            /* A trailing slash makes the kernel follow whatever O_NOFOLLOW
             * says, so the directory is pinned and opened by its link. (With
             * O_CREAT the kernel answers EISDIR before it looks, which the
             * pinned pair gets from it unchanged.) */
            r = cng_pin_leaf(&p, 1);
            if (r == 0)
                r = sys_openat(CNG_AT_FDCWD, p.link, flags & ~CNG_O_NOFOLLOW,
                               mode);
        } else
            r = sys_openat(p.dfd, p.name, flags | CNG_O_NOFOLLOW, mode);
        int *ours[2] = {p.own ? &p.dfd : 0, &p.leaf};
        r = cng_fd_lower(r, ours, 2, (flags & CNG_O_CLOEXEC) != 0, 0);
    }
    held |= !p.own; /* a pin of ours in the way of it, or none */
    cng_unpin(&p);
    return r == -EMFILE && !held ? pin_open(host, flags, mode, 1) : r;
}

long cng_pin_open(const char *host, long flags, long mode) {
    return pin_open(host, flags, mode, 0);
}

/* The stat family: NOFOLLOW on the pinned pair, or the leaf's own link
 * (followed, to an inode that is not a link) where a trailing slash asked for
 * the directory. */
static long stat_form(const char *host, struct cng_pin *p, int *atflags,
                      long *dfd, const char **name) {
    long r = cng_pin_at(CNG_AT_FDCWD, host, p);
    if (r)
        return r;
    *dfd = p->dfd;
    *name = p->name;
    if (!p->pinned)
        return 0;
    if (p->want_dir) {
        r = cng_pin_leaf(p, 1);
        if (r)
            return r;
        *dfd = CNG_AT_FDCWD;
        *name = p->link;
        *atflags &= ~CNG_AT_SYMLINK_NOFOLLOW;
        return 0;
    }
    *atflags |= CNG_AT_SYMLINK_NOFOLLOW;
    return 0;
}

long cng_pin_fstatat(const char *host, void *st, int atflags) {
    struct cng_pin p;
    long dfd;
    const char *name;
    long r = stat_form(host, &p, &atflags, &dfd, &name);
    if (r == 0)
        r = CNG_SYS(__NR_newfstatat, dfd, (long)name, (long)st, atflags, 0, 0);
    cng_unpin(&p);
    return r;
}

/* statx is the one call here a filter is known to refuse: a kernel before 4.11
 * has none, and Android's filter of that era traps the number rather than
 * leave it to the kernel's ENOSYS. Answered as reissue() answers it, since
 * this is issued from inside the handler too (an l2s name's statx), where a
 * trap would need the gate-net. */
long cng_pin_statx(const char *host, int atflags, unsigned mask, void *sx) {
    if (cng_blocked[__NR_statx])
        return -ENOSYS;
    struct cng_pin p;
    long dfd;
    const char *name;
    long r = stat_form(host, &p, &atflags, &dfd, &name);
    if (r == 0)
        r = CNG_SYS(__NR_statx, dfd, (long)name, atflags, mask, (long)sx, 0);
    cng_unpin(&p);
    return r;
}

long cng_pin_readlink(const char *host, char *buf, size_t n) {
    struct cng_pin p;
    long r = cng_pin_at(CNG_AT_FDCWD, host, &p);
    if (r == 0)
        r = sys_readlinkat(p.dfd, p.name, buf, n);
    cng_unpin(&p);
    return r;
}

long cng_pin_symlink(const char *target, const char *host) {
    struct cng_pin p;
    long r = cng_pin_at(CNG_AT_FDCWD, host, &p);
    if (r == 0)
        r = CNG_SYS(__NR_symlinkat, (long)target, p.dfd, (long)p.name, 0, 0, 0);
    cng_unpin(&p);
    return r;
}

long cng_pin_rename(const char *from, const char *to, unsigned flags) {
    struct cng_pin a, b;
    long r = cng_pin_at(CNG_AT_FDCWD, from, &a);
    if (r == 0) {
        r = cng_pin_at(CNG_AT_FDCWD, to, &b);
        /* renameat2 only for flags: a host can lack it and have renameat. */
        if (r == 0)
            r = flags ? CNG_SYS(__NR_renameat2, a.dfd, (long)a.name, b.dfd,
                                (long)b.name, flags, 0)
                      : CNG_SYS(__NR_renameat, a.dfd, (long)a.name, b.dfd,
                                (long)b.name, 0, 0);
        cng_unpin(&b);
    }
    cng_unpin(&a);
    return r;
}

long cng_pin_unlink(const char *host, int flags) {
    struct cng_pin p;
    long r = cng_pin_at(CNG_AT_FDCWD, host, &p);
    if (r == 0)
        r = CNG_SYS(__NR_unlinkat, p.dfd, (long)p.name, flags, 0, 0, 0);
    cng_unpin(&p);
    return r;
}

long cng_pin_mkdir(const char *host, int mode) {
    struct cng_pin p;
    long r = cng_pin_at(CNG_AT_FDCWD, host, &p);
    if (r == 0)
        r = CNG_SYS(__NR_mkdirat, p.dfd, (long)p.name, mode, 0, 0, 0);
    cng_unpin(&p);
    return r;
}

/* ---- fake root's DAC bypass --------------------------------------------- */

/* Is what `fd` holds ours, and short of `want` in its owner bits? Only then is
 * there anything to lend: once the uid matches, the owner bits are the only
 * ones the kernel asks about, and an inode of anyone else's cannot have its
 * mode changed by us at all. An inode whose owner bits already grant `want`
 * and was refused anyway was refused by something no mode answers (SELinux).
 * `dir_only` asks it of a directory alone; otherwise a regular file is asked
 * too, and nothing else — a device, a FIFO or a socket is not this. */
static int dac_short(int fd, unsigned want, int dir_only, unsigned *mode,
                     unsigned *lack) {
    char st[128];
    if (!want || sys_fstat(fd, st) != 0)
        return 0;
    unsigned m = *(unsigned *)(st + ST_MODE_OFF);
    unsigned t = m & CNG_S_IFMT;
    if (t != CNG_S_IFDIR && (dir_only || t != CNG_S_IFREG))
        return 0;
    if (*(unsigned *)(st + ST_UID_OFF) != (unsigned)sys_getuid())
        return 0;
    unsigned l = want & ~m & 0700u;
    if (!l)
        return 0;
    *mode = m & 07777u;
    *lack = l;
    return 1;
}

int cng_pin_dac_find(int dirfd, const char *host,
                     const struct cng_dac_need *need, unsigned *mode,
                     unsigned *lack) {
    long cur;
    const char *rest = host;
    if (host[0] == '/') {
        if (under_proc(host))
            return -1;
        char pfx[CNG_PATH_MAX];
        size_t pl = prefix_of(host, pfx, sizeof pfx);
        cur = open_dir(pl ? pfx : "/", PIN_DIR_FLAGS);
        rest = host + pl;
    } else {
        /* The caller's own descriptor, which is where the kernel starts:
         * nothing above it is looked at. A duplicate, so the walk can let go
         * of what it holds without touching the guest's. */
        if (dirfd < 0)
            return -1;
        cur = sys_fcntl(dirfd, CNG_F_DUPFD_CLOEXEC, 0);
    }
    if (cur < 0)
        return -1;
    for (;;) {
        while (*rest == '/')
            rest++;
        if (!*rest) {
            /* The name is the place the walk started (the guest's "/", or
             * its dirfd with nothing after it): the leaf, whose parent is not
             * the guest's to have lent anything. */
            if (dac_short((int)cur, need->leaf, need->leaf_dir, mode, lack))
                return (int)cur;
            break;
        }
        const char *end = rest;
        while (*end && *end != '/')
            end++;
        int last = 1;
        for (const char *q = end; *q; q++)
            if (*q != '/') {
                last = 0;
                break;
            }
        char comp[256]; /* NAME_MAX + 1, as walk_dir */
        size_t cl = (size_t)(end - rest);
        if (cl >= sizeof comp)
            break;
        memcpy(comp, rest, cl);
        comp[cl] = '\0';
        /* An O_PATH lookup asks nothing of the name itself, only search on
         * the directory it is in — so EACCES here is that directory's. */
        long nx = sys_openat((int)cur, comp,
                             last ? CNG_O_PATH | CNG_O_NOFOLLOW | CNG_O_CLOEXEC
                                  : PIN_DIR_FLAGS | CNG_O_NOFOLLOW,
                             0);
        if (nx == -EACCES) {
            if (dac_short((int)cur, 0100u, 1, mode, lack))
                return (int)cur;
            break;
        }
        if (!last) {
            if (nx < 0)
                break; /* the name does not lead where the walk said */
            sys_close((int)cur);
            cur = nx;
            rest = end;
            continue;
        }
        if (nx < 0 && nx != -ENOENT)
            break;
        if (dac_short((int)cur, nx < 0 ? need->parent_new : need->parent, 1,
                      mode, lack)) {
            if (nx >= 0)
                sys_close((int)nx);
            return (int)cur;
        }
        if (nx >= 0 && dac_short((int)nx, need->leaf, need->leaf_dir, mode,
                                 lack)) {
            sys_close((int)cur);
            return (int)nx;
        }
        if (nx >= 0)
            sys_close((int)nx);
        break;
    }
    sys_close((int)cur);
    return -1;
}

long cng_pin_dac_lend(int fd, unsigned lent) {
    char lk[32];
    cng_own_fd(fd, lk, sizeof lk);
    long r = CNG_SYS(__NR_fchmodat, CNG_AT_FDCWD, (long)lk, lent, 0, 0, 0);
    if (r != 0)
        sys_close(fd);
    return r;
}

void cng_pin_dac_restore(int fd, unsigned orig, unsigned lent) {
    char lk[32];
    cng_own_fd(fd, lk, sizeof lk);
    if ((fd_mode(fd) & 07777u) == lent)
        CNG_SYS(__NR_fchmodat, CNG_AT_FDCWD, (long)lk, orig, 0, 0, 0);
    sys_close(fd);
}
