/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* AF_UNIX address containment.
 *
 * A pathname socket carries a filesystem path in sun_path, so it needs exactly
 * the same containment as any other path argument — and it was getting none,
 * because no socket syscall was trapped. A guest bind("/run/foo.sock") created
 * the inode on the HOST, and connect("/run/dbus/system_bus_socket") reached the
 * HOST daemon with the guest's real credentials. Readback (getsockname, accept,
 * recvfrom, ...) handed the guest raw host paths, which both leaks where the
 * rootfs lives and breaks any program that compares the readback against what it
 * bound.
 *
 * Two directions, therefore:
 *   in  — bind/connect/sendto/sendmsg: guest path -> host path;
 *   out — getsockname/getpeername/accept/accept4/recvfrom/recvmsg: host -> guest.
 *
 * The array forms (sendmmsg/recvmmsg) carry one address per message and get the
 * same two directions applied per element; the loop is in dispatch.c, which is
 * also where the decision to take a batch apart at all is made.
 *
 * Abstract names (a leading NUL) have no filesystem node, so the rootfs prefix
 * cannot scope them, and an unprivileged process cannot be handed its own
 * network namespace. They are isolated by splicing a short per-rootfs tag after
 * the leading NUL instead, and stripping it back off on readback — the same
 * trick broker.c already uses to keep its own rendezvous per-rootfs. Without it
 * two invocations over different rootfs collide on the same abstract name (two
 * guest X or D-Bus daemons fighting over @/tmp/.X11-unix/X0) and a guest can
 * reach host abstract services.
 */
#include "cng/l2s.h"
#include "cng/broker.h"
#include "cng/held.h"
#include "cng/monitor.h"
#include "cng/path.h"
#include "cng/pin.h"
#include "cng/procreg.h"
#include "cng/rt.h"
#include "cng/syscall.h"
#include "cng/tab.h"
#include "cng/uapi.h"
#include "cng/unixsock.h"

int cng_g_share_abstract = 0;

#define SUN_PATH_MAX 108
#define SUN_HDR      2 /* sizeof(sun_family) */

/* The per-rootfs abstract tag: NUL is already there, then 0x01 (so a collision
 * with a real host name is effectively impossible — host software does not put
 * a control byte first) then "cn", a byte saying which of the two forms below
 * this is, and 16 hex digits of the rootfs hash (the broker's 64-bit key;
 * it was 32 bits and 8 digits, which two rootfs of one user could share
 * within a birthday's reach, and there is no daemon here to compare the
 * paths themselves).
 *
 *   'g'  the name follows the tag, unchanged. What almost every abstract name
 *        gets, and what makes the readback a plain matter of taking 20 bytes
 *        back off the front.
 *   'H'  the tag is followed by 16 hex digits of a hash of the name, and the
 *        name itself is not on the wire at all. For a name with no room left
 *        under 108 bytes to carry the tag as well.
 *
 * Two spellings so the readback can tell them apart: a tagged name is otherwise
 * free to begin with 16 hex digits of its own. */
#define ABS_TAG_LEN 20
#define ABS_DIG_LEN (ABS_TAG_LEN + 16)

static int abs_tag_kind(char *out, char kind) {
    static const char hex[] = "0123456789abcdef";
    char root[CNG_PATH_MAX];
    if (!cng_g_fs || !cng_fs_rootfs(root, sizeof root))
        cng_strlcpy(root, "/", sizeof root);
    u64 h = cng_broker_key_hash(root);
    out[0] = 0x01;
    out[1] = 'c';
    out[2] = 'n';
    out[3] = kind;
    for (int i = 0; i < 16; i++)
        out[4 + i] = hex[(h >> ((15 - i) * 4)) & 0xf];
    return ABS_TAG_LEN;
}

static int abs_tag(char *out) {
    return abs_tag_kind(out, 'g');
}

/* The 'H' form: the rootfs tag, then the name reduced to 16 hex digits. Both
 * halves are deterministic, so a bind and a connect on the same name from the
 * same rootfs still meet — which is what makes this a containment and not a
 * refusal. Writes ABS_DIG_LEN bytes. */
static void abs_digest(char *out, const char *name, unsigned long n) {
    static const char hex[] = "0123456789abcdef";
    abs_tag_kind(out, 'H');
    /* FNV-1a over the name's bytes: a name may carry NULs, so it is taken by
     * length rather than as a C string. */
    u64 h = cng_broker_hash(name, n);
    for (int i = 0; i < 16; i++)
        out[ABS_TAG_LEN + i] = hex[(h >> ((15 - i) * 4)) & 0xf];
}


/* Is this an address cng_sun_in() would rewrite? Asked per message by the mmsg
 * array forms, where the answer decides between re-issuing the batch whole and
 * taking it apart — so it reads the two family bytes and nothing more. */
int cng_sun_needed(const void *addr, long alen) {
    struct cng_sun_xlate probe;
    if (!addr || alen < SUN_HDR + 1 || alen > (long)sizeof probe.buf)
        return 0;
    unsigned short fam;
    if (cng_user_copyin(&fam, addr, sizeof fam) < 0)
        return 0;
    return fam == CNG_AF_UNIX;
}

/* What a bound pathname socket reads back as.
 *
 * The kernel stores sun_path exactly as it was handed in — measured: bind
 * through "/proc/self/fd/3/s.sock" and getsockname returns that same string,
 * before and after fd 3 is closed. A pathname is bound through the pinned
 * directory (cng/pin.h), so what every reader gets back is the monitor's own
 * spelling, "/proc/<pid>/fd/<n>/<name>": not the name the guest asked for,
 * and the one thing in this module cng_fs_untranslate cannot map. That
 * breaks what this module is for and what README.md promises of it — "a
 * program comparing the readback against what it bound still agrees" — and
 * not only for the binder: a datagram service replies to the source address
 * its recvfrom reports, and wpa_cli, a syslog client, anything that binds a
 * pathname of its own and waits for the answer, is a process the binder never
 * forked.
 *
 * So the binder records what the guest bound, and the spelling's pid is the
 * binder's own (or the binding thread's: sun_own_number) and its directory
 * descriptor kept open in it for as long as the socket is: no other binding of
 * the process is spelled the same while this one lasts, and
 * "/proc/<pid>/fd/<n>" is a link any process of the same user can read back to
 * the host directory -- in the host's /proc, not in the guest's. The
 * descriptor is held in the band beside the held rootfs (held.h): the guest
 * does not have it, nor its /proc entry, past an exec too, and its number is
 * the one the address spells for good -- a guest that takes the number (dup3)
 * has it given up, and the record is told.
 * Four answers, in the order they are tried on the way out:
 *
 *  - the record this process made as it bound, keyed by the socket's own
 *    identity (its inode in sockfs) for the getsockname of the socket
 *    itself, the one call whose answer is by definition its own address:
 *    dup'd, inherited, it is the same socket and the same inode. That answer
 *    cannot collide;
 *  - the same record by the stored spelling, for a reader without the socket
 *    in a process that has the record — the binder and everything forked
 *    from it. Two live bindings with the same basename could only collide
 *    here on the same descriptor number, which two open descriptors never
 *    share;
 *  - the registry's names (procreg.h, cng_procreg_sun_get), where the binder
 *    put a binding held in the band, by the stored spelling: for every other
 *    process of the registry, what the guest bound, as a kernel answers it
 *    to anyone -- a relative name, one through a symlink, one whose
 *    directory's name is too long for sun_path included. A number given up
 *    leaves the name there: it is still what the socket was bound as;
 *  - the spelling resolved, for a reader of another registry, which has
 *    neither: the link is read back to the host directory (by the monitor,
 *    from the host's /proc) and the directory to its guest name, while the
 *    binder lives and holds the descriptor. A stale spelling — a binder
 *    gone, its descriptor closed, or the number one its registry entry
 *    shows it no longer holds (let go, or given up to the guest, whose
 *    descriptor it names now) — is left as it stands, which is not the
 *    guest's name but is at least nobody's host path.
 *
 * The over-long abstract name reduced to its digest is recorded the same
 * way, with no descriptor to keep. The table grows (cng_tab). Entries are
 * taken by a CAS on `state`, and `slen` is written last: a reader either
 * sees an entry whose guest name is already there, or does not match it at
 * all. The name is kept by length rather than as a C string: an abstract name
 * begins with a NUL and may carry more. A record is given back, with the
 * descriptor it keeps and its name in the registry, when the socket it was
 * made for is no longer open in this process, which is looked for on every
 * bind (sun_fb_sweep): close(2) is not trapped (but on the held range), so
 * that is the earliest anything here can learn of it.
 * A bind's record is taken before the bind is made (sun_fb_take), so that
 * the band can hold the directory for its `pfd`. */
struct sun_fb {
    int state; /* 0 free, 1 being written, 2 published */
    int pfd;   /* the pinned directory, held for the binding; -1 for none.
                * The band's (cng_held_keep) when held there: a give-up
                * writes -1 into it, from any thread */
    struct cng_fdid pid; /* ...and what it was: the number is in the guest's
                          * table, and is closed only while it is still ours */
    unsigned glen;
    unsigned slen;
    unsigned long long ino; /* the bound socket's sockfs inode, 0 if unknown */
    char stored[SUN_PATH_MAX];
    char guest[SUN_PATH_MAX];
};

static struct cng_tab g_sun_fb = CNG_TAB_INIT(struct sun_fb);

static void sun_fb_free(struct sun_fb *e);

static unsigned long long sock_ino(int fd) {
    char st[144];
    if (fd < 0 || CNG_SYS(__NR_fstat, fd, (long)st, 0, 0, 0, 0) != 0)
        return 0;
    return *(unsigned long long *)(st + 8); /* st_ino */
}

/* Give back the records of bindings whose socket this process no longer
 * holds, and the descriptors they keep: every one, a record that keeps none
 * (a digest's, one whose number was given up) included, so that its name
 * leaves the registry (cng_procreg_sun_drop) and the table does not grow
 * with sockets long closed. The open sockets are read off our fd directory once
 * -- every thread's, where they do not all share the one table -- (a socket is
 * S_IFSOCK by fstat) into a bounded set; a process with more sockets open than
 * the set holds keeps everything this time, and asks again on its next bind.
 * Only run when there is a record to give back. */
#define SUN_SWEEP_MAX 256
struct sun_live {
    unsigned long long ino[SUN_SWEEP_MAX];
    int n;
};

/* The next name of digits alone in a directory read with getdents64 (its
 * number, with *o past it), or -1 at the end of the batch. */
static long dir_number(const char *buf, long r, long *o) {
    while (*o + 19 <= r) {
        unsigned short reclen;
        memcpy(&reclen, buf + *o + 16, 2);
        if (reclen == 0 || *o + reclen > r)
            break;
        const char *c = buf + *o + 19;
        *o += reclen;
        long v = *c ? 0 : -1;
        for (; *c && v >= 0; c++)
            v = *c >= '0' && *c <= '9' && v <= 0x7fffffff ? v * 10 + (*c - '0')
                                                          : -1;
        if (v >= 0)
            return v;
    }
    return -1;
}

/* The sockets in the table of descriptors that `dir` lists. 0 where they are
 * more than there is room for, or cannot be told. */
static int sun_live_in(const char *dir, struct sun_live *l) {
    long dfd = sys_openat(CNG_AT_FDCWD, dir,
                          CNG_O_RDONLY | CNG_O_DIRECTORY | CNG_O_CLOEXEC, 0);
    if (dfd < 0)
        return dfd == -ENOENT; /* a thread that is gone has none */
    char buf[2048];
    int all = 1;
    for (long r; all && (r = CNG_SYS(__NR_getdents64, (int)dfd, buf, sizeof buf,
                                     0, 0, 0)) > 0;) {
        long o = 0;
        for (long fd; all && (fd = dir_number(buf, r, &o)) >= 0;) {
            char st[144], nm[16];
            cng_snprintf(nm, sizeof nm, "%d", (int)fd);
            if (CNG_SYS(__NR_newfstatat, (int)dfd, (long)nm, (long)st, 0, 0,
                        0) != 0 ||
                (*(unsigned *)(st + 16) & 0170000) != 0140000)
                continue;
            unsigned long long ino = *(unsigned long long *)(st + 8);
            int k = 0; /* two threads may well share the one table */
            while (k < l->n && l->ino[k] != ino)
                k++;
            if (k < l->n)
                continue;
            if (k == SUN_SWEEP_MAX)
                all = 0;
            else
                l->ino[l->n++] = ino;
        }
    }
    sys_close((int)dfd);
    return all;
}

/* ...in every table the process has: its one, or each thread's. */
static int sun_live_all(struct sun_live *l) {
    char dir[48];
    l->n = 0;
    if (!cng_own_split()) {
        cng_own_name("fd", dir, sizeof dir);
        return sun_live_in(dir, l);
    }
    long tfd = sys_openat(CNG_AT_FDCWD, "/proc/self/task",
                          CNG_O_RDONLY | CNG_O_DIRECTORY | CNG_O_CLOEXEC, 0);
    if (tfd < 0)
        return 0;
    char buf[2048];
    int all = 1;
    for (long r; all && (r = CNG_SYS(__NR_getdents64, (int)tfd, buf, sizeof buf,
                                     0, 0, 0)) > 0;) {
        long o = 0;
        for (long t; all && (t = dir_number(buf, r, &o)) >= 0;) {
            cng_snprintf(dir, sizeof dir, "/proc/self/task/%d/fd", (int)t);
            all = sun_live_in(dir, l);
        }
    }
    sys_close((int)tfd);
    return all;
}

static void sun_fb_sweep(void) {
    int kept = 0;
    struct cng_tab_iter it;
    for (struct sun_fb *e = cng_tab_first(&g_sun_fb, &it); e && !kept;
         e = cng_tab_next(&g_sun_fb, &it))
        kept = __atomic_load_n(&e->state, __ATOMIC_ACQUIRE) == 2;
    if (!kept)
        return;
    struct sun_live live;
    if (!sun_live_all(&live))
        return;
    for (struct sun_fb *e = cng_tab_first(&g_sun_fb, &it); e;
         e = cng_tab_next(&g_sun_fb, &it)) {
        if (__atomic_load_n(&e->state, __ATOMIC_ACQUIRE) != 2)
            continue;
        int open = 0;
        for (int i = 0; i < live.n && !open; i++)
            open = live.ino[i] == e->ino;
        if (open)
            continue;
        int st = 2;
        if (!__atomic_compare_exchange_n(&e->state, &st, 1, 0,
                                         __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            continue;
        sun_fb_free(e);
    }
}

/* A record taken (state 1, no directory), the sweep made first: or 0, where
 * the table has no page for it. */
static struct sun_fb *sun_fb_take(void) {
    sun_fb_sweep();
    for (unsigned long i = 0;; i++) {
        struct sun_fb *e = cng_tab_at(&g_sun_fb, i);
        if (!e)
            return 0;
        int st = __atomic_load_n(&e->state, __ATOMIC_ACQUIRE);
        if (st != 0 ||
            !__atomic_compare_exchange_n(&e->state, &st, 1, 0,
                                         __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            continue;
        __atomic_store_n(&e->slen, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&e->pfd, -1, __ATOMIC_RELEASE);
        return e;
    }
}

/* A record of ours (state 1) given back: its name out of the registry (one
 * a fork child's copy did not put stays), its directory let go of the band,
 * or closed where it was kept outside it -- while it is still the one we
 * opened -- and the slot free. */
static void sun_fb_free(struct sun_fb *e) {
    unsigned sl = __atomic_load_n(&e->slen, __ATOMIC_ACQUIRE);
    if (sl)
        cng_procreg_sun_drop(e->stored, sl);
    cng_held_let_go(&e->pfd);
    int p = __atomic_load_n(&e->pfd, __ATOMIC_ACQUIRE);
    if (p >= 0 && cng_fd_is(p, &e->pid))
        sys_close(p);
    __atomic_store_n(&e->pfd, -1, __ATOMIC_RELEASE);
    __atomic_store_n(&e->slen, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&e->state, 0, __ATOMIC_RELEASE);
}

/* A bind's record and directory `dfd` given back unused (the bind failed, or
 * was never made): the directory the record holds, or `dfd` where there is
 * no record. */
static void sun_fb_drop(struct sun_fb *e, int dfd) {
    if (!e) {
        if (dfd >= 0)
            sys_close(dfd);
        return;
    }
    /* Not published: what the sweep's identity check guards against is not
     * there yet, and the directory is the one we opened. */
    cng_held_let_go(&e->pfd);
    int p = __atomic_load_n(&e->pfd, __ATOMIC_ACQUIRE);
    if (p >= 0)
        sys_close(p);
    __atomic_store_n(&e->pfd, -1, __ATOMIC_RELEASE);
    __atomic_store_n(&e->state, 0, __ATOMIC_RELEASE);
}

/* Record in `e` what `fd` was bound as -- `stored` is what the kernel keeps,
 * `guest` what it stands for -- and publish it, with the directory its pfd
 * holds (or none). A binding held in the band goes into the registry's names
 * as well: a spelling through a number that is not held is one the next bind
 * can spell again. A name too long to keep gives the record back. */
static void sun_fb_fill(struct sun_fb *e, int fd, const void *stored,
                        unsigned slen, const void *guest, unsigned glen) {
    if (!slen || slen > SUN_PATH_MAX || glen > SUN_PATH_MAX) {
        sun_fb_drop(e, -1);
        return;
    }
    memcpy(e->guest, guest, glen);
    e->glen = glen;
    memcpy(e->stored, stored, slen);
    e->ino = sock_ino(fd);
    /* What the directory is, for the sweep to close only that (a descriptor
     * kept outside the band is a number in the guest's table). */
    int p = __atomic_load_n(&e->pfd, __ATOMIC_ACQUIRE);
    if (p >= 0 && cng_fdid_of(p, &e->pid) != 0) {
        cng_held_let_go(&e->pfd);
        p = __atomic_load_n(&e->pfd, __ATOMIC_ACQUIRE);
        if (p >= 0)
            sys_close(p);
        __atomic_store_n(&e->pfd, -1, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&e->slen, slen, __ATOMIC_RELEASE);
    __atomic_store_n(&e->state, 2, __ATOMIC_RELEASE);
    p = __atomic_load_n(&e->pfd, __ATOMIC_ACQUIRE);
    if (p >= 0 && cng_held_is(p))
        cng_procreg_sun_put(stored, slen, guest, glen);
}


/* The guest name for a stored spelling, into `out` (SUN_PATH_MAX bytes), or -1
 * when this is not one of ours. `ino` (0: unknown) is the socket the answer is
 * the own address of, and an entry recorded for it wins over one that merely
 * carries the same spelling; of those, the latest. */
static int sun_fb_lookup(unsigned long long ino, const void *stored,
                         unsigned slen, void *out) {
    struct sun_fb *by_str = 0;
    struct cng_tab_iter it;
    for (struct sun_fb *e = cng_tab_first(&g_sun_fb, &it); e;
         e = cng_tab_next(&g_sun_fb, &it)) {
        if (__atomic_load_n(&e->state, __ATOMIC_ACQUIRE) != 2 ||
            __atomic_load_n(&e->slen, __ATOMIC_ACQUIRE) != slen ||
            memcmp(e->stored, stored, slen) != 0)
            continue;
        if (ino && e->ino == ino) {
            by_str = e;
            break;
        }
        by_str = e;
    }
    if (!by_str)
        return -1;
    unsigned n = by_str->glen;
    memcpy(out, by_str->guest, n);
    return (int)n;
}

/* Is `p` the pinned spelling, "/proc/<pid>/fd/<n>/<name>"? Then `*link` is
 * the length of its "/proc/<pid>/fd/<n>" head and the name follows the slash
 * after it. A name with a slash of its own is not one (nothing here makes
 * those), and neither is the digit run that is not a number. */
static int sun_pin_form(const char *p, size_t *link) {
    if (strncmp(p, "/proc/", 6) != 0)
        return 0;
    size_t i = 6;
    if (p[i] < '0' || p[i] > '9')
        return 0;
    while (p[i] >= '0' && p[i] <= '9')
        i++;
    if (strncmp(p + i, "/fd/", 4) != 0)
        return 0;
    i += 4;
    if (p[i] < '0' || p[i] > '9')
        return 0;
    while (p[i] >= '0' && p[i] <= '9')
        i++;
    if (p[i] != '/' || !p[i + 1] || strchr(p + i + 1, '/'))
        return 0;
    *link = i;
    return 1;
}

/* The number a bind's address names this thread's descriptor table by: the
 * process's, or the thread's own where that one shows another table or none
 * (cng_own_apart). /proc is asked for it, which may belong to another pid
 * namespace than the process and count otherwise -- a guest's that has
 * unshared its own, say, and is pid 1 there -- and is what the kernel and every
 * reader go by. */
static int sun_own_number(void) {
    int apart = cng_own_apart();
    char l[48];
    long n = sys_readlinkat(CNG_AT_FDCWD,
                            apart ? "/proc/thread-self" : "/proc/self", l,
                            sizeof l - 1);
    long num = 0;
    if (n > 0) {
        l[n] = '\0'; /* "<pid>", or "<pid>/task/<tid>" */
        const char *d = strrchr(l, '/');
        for (d = d ? d + 1 : l; *d >= '0' && *d <= '9' && num <= 0x7fffffff; d++)
            num = num * 10 + (*d - '0');
    }
    if (num > 0 && num <= 0x7fffffff)
        return (int)num;
    return (int)(apart ? sys_gettid() : sys_getpid());
}

int cng_sun_in(struct cng_sun_xlate *x, int fd, const void *addr, long alen,
               int follow) {
    x->applied = 0;
    x->dirfd = -1;
    x->bind_fd = -1;
    x->rec = 0;
    x->glen = 0;
    x->len = alen;
    /* unix_validate_addr()'s own bounds: past sun_family and no longer than a
     * whole sockaddr_un. Anything else is -EINVAL and is passed through for the
     * kernel to say so — which matters here and not only for tidiness, since
     * the abstract branch below would otherwise take an over-long address and
     * hand the kernel a short one it accepts. */
    if (!addr || alen < SUN_HDR + 1 || alen > SUN_HDR + SUN_PATH_MAX)
        return 0;
    /* The address is read here, ahead of the kernel call that would have
     * validated it, and a fault inside the handler is unblockable. An
     * unreadable one is passed through untouched so the kernel answers the
     * guest's own pointer with -EFAULT, which is what it would have done.
     *
     * Taken as a copy, once: the name decides which of two very different
     * things happens to it (a rootfs translation, or the abstract tag), and
     * reading it again afterwards would let a guest thread pick one path and
     * hand over the name for the other. */
    char in[sizeof x->buf];
    if (cng_user_copyin(in, addr, (unsigned long)alen) < 0)
        return 0;
    unsigned short fam;
    memcpy(&fam, in, sizeof fam);
    if (fam != CNG_AF_UNIX)
        return 0;

    const char *gp = in + SUN_HDR;
    long plen = alen - SUN_HDR;

    /* Abstract namespace: no filesystem node, so tag rather than translate. */
    if (gp[0] == '\0') {
        /* plen is at least 1 here (the leading NUL), and 1 exactly is the
         * zero-length abstract name — a real name two processes can meet on, so
         * it is tagged like any other rather than passed through. An address
         * with no name at all (autobind) never reaches this far: its addrlen
         * stops at sun_family and the caller returned above. */
        if (cng_g_share_abstract)
            return 0;
        char *out = x->buf;
        memcpy(out, &fam, sizeof fam);
        out[SUN_HDR] = '\0';
        if (plen + ABS_TAG_LEN <= SUN_PATH_MAX) {
            abs_tag(out + SUN_HDR + 1);
            memcpy(out + SUN_HDR + 1 + ABS_TAG_LEN, gp + 1, (size_t)plen - 1);
            x->len = alen + ABS_TAG_LEN;
            x->applied = 1;
            return 1;
        }
        /* No room left under 108 bytes to carry the tag as well. This used to
         * pass through untagged, which put the guest's own name straight into
         * the HOST's global abstract namespace — the one escape the tag exists
         * to close, available to any guest willing to spell its name with 88
         * bytes or more: two rootfs collide on it, and a host service listening
         * on such a name is reachable. It was not even a visible limitation,
         * since a name that long simply worked.
         *
         * Contained by standing in for the name rather than refusing it. The
         * digest is a function of the name and the rootfs alone, so a bind and
         * a connect on the same name from the same rootfs still meet and two
         * rootfs still cannot; what is lost is the readback, which is what the
         * fallback table below is for. Refusing instead would have been the
         * simpler containment and a worse one: a long abstract name is a legal
         * address that every kernel accepts. */
        abs_digest(out + SUN_HDR + 1, gp + 1, (unsigned long)plen - 1);
        x->len = SUN_HDR + 1 + ABS_DIG_LEN;
        x->applied = 1;
        /* Only where the name is being created (bind), as for the pathname
         * fallback: a connect names something someone else bound. */
        if (!follow) {
            struct sun_fb *e = sun_fb_take();
            if (e)
                sun_fb_fill(e, fd, out + SUN_HDR, (unsigned)(x->len - SUN_HDR),
                            gp, (unsigned)plen);
        }
        return 1;
    }

    /* Pathname socket. sun_path need not be NUL-terminated when the caller
     * passes an exact addrlen, so copy out at most the bytes it gave us. */
    char guest[SUN_PATH_MAX + 1];
    long n = plen;
    if (n > SUN_PATH_MAX)
        n = SUN_PATH_MAX;
    memcpy(guest, gp, (size_t)n);
    guest[n] = '\0';
    for (long i = 0; i < n; i++)
        if (guest[i] == '\0') { /* honor an embedded terminator */
            guest[i] = '\0';
            break;
        }

    /* (A directory that cannot be searched is no refusal to root, and nothing
     * lends the fake one the way into it here: `lax`.) */
    char host[CNG_PATH_MAX];
    size_t ln;
    long rr;
    if (!follow && cng_path_last(guest, &ln) != CNG_LAST_NAME) {
        /* A bind of no name, or of one with a slash after it: refused by the
         * kernel, which is shown it as it stands. */
        rr = cng_resolve_parent(guest, host, sizeof host);
    } else {
        struct cng_res_limit lim = {0};
        lim.lax = 1;
        rr = cng_resolve_lim(guest, follow, host, sizeof host, &lim);
    }
    if (rr)
        return (int)rr;
    /* A bind makes a name, which no :ro bind lets it. */
    if (!follow && (rr = cng_ro_bind(host)) != 0)
        return (int)rr;

    /* Every way out of here below is an error, never a 0. A 0 means "nothing
     * to translate" and sends the caller's own address to the kernel — which
     * for a pathname socket is the guest's untranslated name, resolved against
     * the host filesystem. That is the containment gone: a bind creates the
     * inode outside the rootfs and a connect reaches a host daemon. */
    char *out = x->buf;
    memcpy(out, &fam, sizeof fam);

    /* Pinned (cng/pin.h), like every other host path: the kernel is not
     * handed the string to resolve again. The name being created (bind) goes
     * in as a name against the pinned directory's link; a name being reached
     * (connect, sendto, sendmsg) goes in as the socket file's own link, which
     * resolves to that inode and nothing further. */
    struct cng_pin pin;
    long e = cng_pin_at_here(CNG_AT_FDCWD, host, &pin);
    if (e) {
        cng_unpin(&pin);
        return (int)e; /* the directory's own answer: ENOENT, ENOTDIR, ... */
    }
    if (!pin.pinned) {
        /* The host path as it stands: a /proc name, or a /dev node. */
        cng_unpin(&pin);
        size_t hl = strlen(host);
        if (hl + 1 > SUN_PATH_MAX)
            return -ENAMETOOLONG;
        memcpy(out + SUN_HDR, host, hl + 1);
        x->len = (long)(SUN_HDR + hl + 1);
        x->applied = 1;
        return 1;
    }
    if (!follow) {
        /* bind: "/proc/<pid>/fd/<n>/<name>", the pid being ours (or this
         * thread's: sun_own_number) so that any process can read the directory
         * back (see the readback note). The
         * record is taken first and the directory held in the band for it,
         * <n> being the number it is held at; the record keeps it if the
         * bind succeeds (cng_sun_done), for the binding. Without a record,
         * the directory is only the bind's. */
        struct sun_fb *e = pin.own ? sun_fb_take() : 0;
        int dfd = pin.dfd;
        pin.own = 0; /* ours now */
        if (e)
            dfd = (int)cng_held_keep(dfd, &e->pfd);
        size_t n = cng_snprintf(out + SUN_HDR, SUN_PATH_MAX, "/proc/%d/fd/%d/%s",
                                sun_own_number(), dfd, pin.name);
        cng_unpin(&pin);
        if (n >= SUN_PATH_MAX) {
            sun_fb_drop(e, dfd);
            return -ENAMETOOLONG;
        }
        x->len = (long)(SUN_HDR + n + 1);
        x->dirfd = dfd;
        x->rec = e;
        x->bind_fd = fd;
        x->glen = (unsigned)strlen(guest);
        memcpy(x->guest, guest, x->glen);
        x->applied = 1;
        return 1;
    }
    e = cng_pin_leaf(&pin, 0);
    if (e) {
        cng_unpin(&pin);
        return (int)e; /* ENOENT for a name that is not there, as connect says */
    }
    size_t ll = strlen(pin.link);
    memcpy(out + SUN_HDR, pin.link, ll + 1);
    x->len = (long)(SUN_HDR + ll + 1);
    x->dirfd = pin.leaf;
    pin.leaf = -1; /* ours now, until the kernel has resolved it */
    cng_unpin(&pin);
    x->applied = 1;
    return 1;
}

void cng_sun_done(struct cng_sun_xlate *x, long r) {
    if (x->dirfd < 0)
        return;
    if (x->bind_fd >= 0) {
        /* Bound: the record keeps the directory, and closes it in time. Not
         * bound: the record and the directory go. */
        if (r == 0 && x->rec)
            sun_fb_fill(x->rec, x->bind_fd, x->buf + SUN_HDR,
                        (unsigned)(x->len - SUN_HDR - 1), x->guest, x->glen);
        else
            sun_fb_drop(x->rec, x->dirfd);
        x->rec = 0;
        x->dirfd = -1;
        return;
    }
    sys_close(x->dirfd);
    x->dirfd = -1;
}

void cng_sun_out(int fd, void *addr, long *alen) {
    if (!addr || !alen || *alen < SUN_HDR + 1)
        return;
    unsigned short fam;
    memcpy(&fam, addr, sizeof fam);
    if (fam != CNG_AF_UNIX)
        return;
    char *p = (char *)addr + SUN_HDR;
    long plen = *alen - SUN_HDR;

    /* Abstract: strip our tag if this name carries it. A foreign name (untagged,
     * or another rootfs's tag) is left exactly as the kernel wrote it. */
    if (p[0] == '\0') {
        if (cng_g_share_abstract || plen < 1 + ABS_TAG_LEN)
            return;
        char tag[ABS_TAG_LEN];
        abs_tag(tag);
        if (memcmp(p + 1, tag, ABS_TAG_LEN) == 0) {
            long rest = plen - 1 - ABS_TAG_LEN;
            memmove(p + 1, p + 1 + ABS_TAG_LEN, (size_t)rest);
            *alen -= ABS_TAG_LEN;
            return;
        }
        /* The digest form carries no name to strip, so the only way back is the
         * one this process recorded when it bound it. A digest someone else
         * bound is left as it stands: our own spelling, which is not the guest's
         * name — but it is at least not another rootfs's, and there is nothing
         * here that could reconstruct it. */
        abs_tag_kind(tag, 'H');
        if (plen == 1 + ABS_DIG_LEN && memcmp(p + 1, tag, ABS_TAG_LEN) == 0) {
            char g[SUN_PATH_MAX];
            int n = sun_fb_lookup(sock_ino(fd), p, (unsigned)plen, g);
            if (n > 0) {
                memcpy(p, g, (size_t)n);
                *alen = SUN_HDR + n;
            }
        }
        return;
    }

    /* Pathname: map the host path back to the guest one. */
    char hostp[SUN_PATH_MAX + 1], guest[CNG_PATH_MAX];
    long n = plen;
    if (n > SUN_PATH_MAX)
        n = SUN_PATH_MAX;
    memcpy(hostp, p, (size_t)n);
    hostp[n] = '\0';
    size_t link;
    if (sun_pin_form(hostp, &link)) {
        /* Our own spelling (see the readback note): the record first, the
         * registry's names next, then the spelling resolved through the
         * binder's descriptor. */
        char fb[SUN_PATH_MAX], hdir[CNG_PATH_MAX], gdir[CNG_PATH_MAX];
        unsigned hl = (unsigned)strlen(hostp);
        int gl = sun_fb_lookup(sock_ino(fd), hostp, hl, fb);
        if (gl < 0)
            gl = cng_procreg_sun_get(hostp, hl, fb);
        if (gl >= 0) {
            memcpy(guest, fb, (size_t)gl);
            guest[gl] = '\0';
        } else {
            char lk[SUN_PATH_MAX + 1];
            memcpy(lk, hostp, link);
            lk[link] = '\0';
            /* A number the binder's registry entry shows it no longer holds
             * names something else now. */
            const char *q = lk + 6;
            long bpid = 0, bfd = 0;
            for (; *q >= '0' && *q <= '9'; q++)
                if (bpid <= 0x7fffffff)
                    bpid = bpid * 10 + (*q - '0');
            for (q += 4; *q >= '0' && *q <= '9'; q++)
                if (bfd <= 0x7fffffff)
                    bfd = bfd * 10 + (*q - '0');
            if (bpid > 0 && bpid <= 0x7fffffff && bfd <= 0x7fffffff) {
                int binder = cng_procreg_owner((int)bpid); /* a thread's, too */
                if (cng_held_bound(binder ? binder : (int)bpid, bfd) == 0)
                    return;
            }
            long hn = sys_readlinkat(CNG_AT_FDCWD, lk, hdir, sizeof hdir - 1);
            if (hn <= 0)
                return; /* the binder is gone: nobody's host path, left alone */
            hdir[hn] = '\0';
            if (hdir[0] != '/' || cng_host_dir_guest(hdir, gdir, sizeof gdir) != 0)
                return;
            size_t dl = strlen(gdir);
            if (dl == 1 && gdir[0] == '/')
                dl = 0;
            if (dl + 1 + strlen(hostp + link + 1) + 1 > sizeof guest)
                return;
            memcpy(guest, gdir, dl);
            guest[dl] = '/';
            cng_strlcpy(guest + dl + 1, hostp + link + 1, sizeof guest - dl - 1);
        }
    } else if (cng_fs_untranslate(cng_g_fs, hostp, guest, sizeof guest) != 0) {
        return; /* outside the guest view: leave it alone */
    }
    size_t gl = strlen(guest);
    if (gl + 1 > SUN_PATH_MAX)
        return;
    memcpy(p, guest, gl + 1);
    *alen = (long)(SUN_HDR + gl + 1);
}
