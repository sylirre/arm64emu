/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* vfork: the parent's wait, and the child's writes.
 *
 * A vfork child (CLONE_VM|CLONE_VFORK) runs in its parent's address space until
 * it execs or exits, and the parent sleeps until then. Ours is a fork
 * (dispatch.c, cng_clone_convert): the emulated execve would load the new
 * program over the parent. So the two halves of vfork are put back on top of
 * it here. Both are what vfork is used for: posix_spawn's child writes the errno
 * of a failed exec into the parent's frame, and without them a spawn of a
 * program that does not exist returned 0, and make, cargo or a shell written
 * over it went on to wait for a child that was never one.
 *
 * The two share a box, a MAP_SHARED mapping made before the fork. The parent
 * sleeps on it; the child, at its exec or its exit, fills it with what it has
 * written, as often as that takes, and the parent stores the bytes that differ.
 * A child that dies without a word (a fatal signal) is noticed by the parent's
 * look at it every few milliseconds.
 *
 * What the child has written is asked of the kernel: a private page that a fork
 * child has stored to is mapped by the child alone, and /proc/self/pagemap says
 * so (bit 56, Linux 4.2); a page it only read is still its parent's as well.
 * Where that file is refused, the child sends what it has mapped, up to
 * VF_BLIND bytes of it, and the parent's comparison finds the difference. A
 * stack the child has grown is grown here too, as far as the parent's own
 * RLIMIT_STACK lets it: by the parent's look at the page to be stored to, or,
 * where the child only read there, at the lowest page of the mapping (vf_note).
 *
 * That holds for a parent of one thread. The other threads of one that has
 * more go on running, as they do on a kernel, and what they store meanwhile must
 * not be undone by the child's older copy. For such a parent it is the frames
 * of the thread that called, VF_SNAP bytes from its stack pointer up, that are
 * carried, against a copy of them: that is where posix_spawn's child writes, and
 * a byte is stored only where the child changed it. The copy is the child's,
 * taken before its program goes on. One that the parent took before the fork had
 * what another thread stored between the two for the child's doing, and undid
 * what that thread had stored since -- in the stacks of Go's goroutines, which
 * lie side by side. Shared memory in that range is the parent's as it is.
 *
 * Not carried: what lies below the parent's stack pointer, as far as its signal
 * stack where it is on that, which is nobody's once it returns; a mapping the
 * child makes, unmaps or protects; the monitor's own memory, which each of the
 * two has for itself; the calling thread's rseq area, where the kernel writes
 * the CPU a thread is on: a kernel's vfork child has none, ours keeps the
 * thread's until it execs; the signal frame the parent is to return through, with what its handler
 * used below it, where that is on an alternate stack of the guest's; and the
 * stack the parent's handler is on.
 *
 * The child's calls were trapped onto the same alternate stack, so its copy of
 * that memory has frames of its own: with one of those in the place of its own,
 * the parent went on at the child's last call, with the child's registers. gdb
 * and clang, whose signal stack is from malloc, both died of it, as did whoever
 * had theirs on the stack. And a stack of ours no slot tells of (sigsys.c,
 * scr_temp) is the guest's for all the child can see, and the one it got for a
 * call of its own was at the same address: stored, it was the ground the parent
 * was storing from. The rseq area, the frame and that stack are left out by the
 * byte, and by the parent, whose they are: the page a frame is in has the
 * program's own in it as well, and what the child wrote there is the parent's to
 * see. */
#include "cng/loader.h"
#include "cng/monitor.h"
#include "cng/ownmap.h"
#include "cng/procreg.h"
#include "cng/rt.h"
#include "cng/syscall.h"
#include "cng/uapi.h"

#define VF_DATA (128UL << 10)
#define VF_SNAP (64UL << 10)
#define VF_BLIND (8UL << 20)
#define VF_BLIND_ONE (1UL << 20)

/* Whose turn it is with the box. */
enum { VF_CHILD, VF_PARENT, VF_DONE };

struct vf_rec {
    unsigned long at, len;
};
struct cng_vfbox {
    int turn;
    int parent;         /* its pid, by which the child knows it is there */
    int vm;             /* CLONE_VM: there is something to carry */
    int many;           /* the parent has other threads: the snapshot counts */
    unsigned long sp;   /* the parent's */
    unsigned long dead; /* where what is below it begins, or 0: at any place */
    unsigned long snap; /* bytes of the snapshot */
    struct vf_rec skip[3]; /* not stored to: the calling thread's rseq area, its
                              signal frame on an alternate stack, and the stack
                              it is on here where no slot tells of it */
    unsigned long tidp; /* CLONE_CHILD_SETTID's word, or 0, and what it held */
    u32 tidwas;
    unsigned long fill;
    unsigned char own[1UL << 16]; /* the parent's page, for its comparison */
    unsigned char data[VF_DATA];  /* { address, length, bytes } ... */
    unsigned char was[VF_SNAP];
};

/* The box this process, a vfork child, owes its writes to. */
static struct cng_vfbox *g_box;

static void vf_sleep(int *w, int v) {
    long ts[2] = {0, 10 * 1000000};
    CNG_SYS(__NR_futex, w, 0 /* FUTEX_WAIT */, v, ts, 0, 0);
}
static void vf_turn(struct cng_vfbox *b, int to) {
    __atomic_store_n(&b->turn, to, __ATOMIC_RELEASE);
    CNG_SYS(__NR_futex, &b->turn, 1 /* FUTEX_WAKE */, 1, 0, 0, 0);
}

/* The mapping `at` is in. */
struct vf_map {
    unsigned long at, lo, hi;
};
static int vf_holds(unsigned long lo, unsigned long hi, const char *perms,
                    const char *path, void *ctx) {
    struct vf_map *m = ctx;
    (void)perms;
    (void)path;
    if (m->at < lo || m->at >= hi)
        return 0;
    m->lo = lo;
    m->hi = hi;
    return 1;
}

/* The stack this call is on, where it is one mapped for the call, which its
 * guards make a mapping of its own. One in the guest's memory, with its sp or
 * the signal frame, is the guest's: there was none to be had, and what is ours
 * of it is below the one or the other. */
static void vf_standing(struct cng_vfbox *b, const struct cng_ucontext *uc) {
    unsigned long f = cng_untag((unsigned long)uc);
    struct vf_map m = {cng_untag((unsigned long)&m), 0, 0};
    if (cng_scr_hit(m.at, m.at + 1) || cng_maps_walk_perms(vf_holds, &m) < 0 ||
        (b->sp >= m.lo && b->sp < m.hi) || (f >= m.lo && f < m.hi))
        return;
    b->skip[2].at = m.lo;
    b->skip[2].len = m.hi - m.lo;
}

struct cng_vfbox *cng_vfork_begin(unsigned long flags, unsigned long sp,
                                  unsigned long tidp,
                                  const struct cng_ucontext *uc) {
    struct cng_vfbox *b =
        sys_mmap(0, sizeof *b, CNG_PROT_READ | CNG_PROT_WRITE,
                 CNG_MAP_SHARED | CNG_MAP_ANONYMOUS, -1, 0);
    if (b == CNG_MAP_FAILED || cng_is_err((long)b))
        return 0;
    b->parent = (int)sys_getpid();
    b->vm = (flags & CNG_CLONE_VM) != 0;
    /* Without a tag, as what is carried goes by the mappings' addresses. */
    b->sp = cng_untag(sp);
    b->many = cng_thread_count() > 1;
    b->skip[0].at = cng_untag(cng_rseq_area(&b->skip[0].len));
    unsigned long lo, hi;
    if (uc && cng_frame_alt(uc, &lo, &hi)) {
        b->skip[1].at = lo;
        b->skip[1].len = hi - lo;
        if (hi == b->sp)
            b->dead = lo; /* in a handler, on that stack itself */
    }
    if (b->vm)
        vf_standing(b, uc);
    if ((flags & CNG_CLONE_CHILD_SETTID) &&
        cng_user_lookin(&b->tidwas, (void *)tidp, sizeof b->tidwas) == 0)
        b->tidp = cng_untag(tidp);
    return b;
}

void cng_vfork_drop(struct cng_vfbox *b) {
    if (b)
        sys_munmap(b, sizeof *b);
}

/* ---- the child: what it has written -------------------------------------- */

/* As far up as there is memory of the guest's to copy. */
static void vf_snapshot(struct cng_vfbox *b) {
    unsigned long pg = cng_page_size, from, to;
    b->snap = VF_SNAP - (b->sp & (pg - 1));
    if (cng_monitor_next(b->sp, b->sp + b->snap, b->sp, 0, &from, &to))
        b->snap = from > b->sp ? from - b->sp : 0;
    while (b->snap && cng_user_lookin(b->was, (void *)b->sp, b->snap) < 0)
        b->snap = b->snap > pg ? b->snap - pg : 0;
    /* The kernel has put the child's number in place already, for a parent
     * that shares the memory to read. */
    if (b->tidp >= b->sp && b->tidp + sizeof b->tidwas <= b->sp + b->snap)
        memcpy(b->was + (b->tidp - b->sp), &b->tidwas, sizeof b->tidwas);
}

void cng_vfork_child(struct cng_vfbox *b) {
    struct cng_vfbox *old = g_box;
    g_box = b;
    cng_vfork_drop(old); /* our parent's, a vfork child itself */
    if (b && b->vm && b->many)
        vf_snapshot(b);
}

struct vf_scan {
    struct cng_vfbox *b;
    int pm;             /* /proc/self/pagemap, or -1 */
    int gone;           /* the parent is */
    unsigned long left; /* of VF_BLIND */
};

/* Hand the box over and have it back empty. */
static void vf_hand(struct vf_scan *s) {
    struct cng_vfbox *b = s->b;
    if (!b->fill || s->gone)
        return;
    vf_turn(b, VF_PARENT);
    while (__atomic_load_n(&b->turn, __ATOMIC_ACQUIRE) == VF_PARENT) {
        if (CNG_SYS(__NR_kill, b->parent, 0, 0, 0, 0, 0) == -ESRCH) {
            s->gone = 1;
            return;
        }
        vf_sleep(&b->turn, VF_PARENT);
    }
    b->fill = 0;
}

#define PM_PRESENT (1ULL << 63)
#define PM_SHARED  (1ULL << 61) /* a file's, or shared memory */
#define PM_ALONE   (1ULL << 56)
static int pm_get(int fd, unsigned long at, u64 *e, unsigned long n) {
    return sys_pread64(fd, e, n * 8, (long)(at / cng_page_size * 8)) ==
           (long)(n * 8);
}

static void vf_send(struct vf_scan *s, unsigned long at, unsigned long len) {
    struct cng_vfbox *b = s->b;
    struct vf_rec r = {at, len};
    u64 e;
    if (b->fill + sizeof r + len > VF_DATA)
        vf_hand(s);
    if (s->gone ||
        cng_user_copyin(b->data + b->fill + sizeof r, (void *)at, len) < 0)
        return;
    if (b->many &&
        (!memcmp(b->data + b->fill + sizeof r, b->was + (at - b->sp), len) ||
         (s->pm >= 0 && pm_get(s->pm, at, &e, 1) && (e & PM_SHARED))))
        return; /* as it was, or the parent's too */
    memcpy(b->data + b->fill, &r, sizeof r);
    b->fill += sizeof r + ((len + 15) & ~15UL);
}

/* Have the parent look at the page at `at`: a record of no bytes. */
static void vf_note(struct vf_scan *s, unsigned long at) {
    struct cng_vfbox *b = s->b;
    struct vf_rec r = {at, 0};
    if (b->fill + sizeof r > VF_DATA)
        vf_hand(s);
    if (s->gone)
        return;
    memcpy(b->data + b->fill, &r, sizeof r);
    b->fill += sizeof r;
}

/* Of a parent with other threads, what [lo, hi) has of the snapshot's range. */
static void vf_frames(struct vf_scan *s, unsigned long lo, unsigned long hi) {
    struct cng_vfbox *b = s->b;
    if (lo < b->sp)
        lo = b->sp;
    if (hi > b->sp + b->snap)
        hi = b->sp + b->snap;
    for (unsigned long at = lo, n; at < hi && !s->gone; at += n) {
        n = 4096 - (at & 4095);
        vf_send(s, at, n < hi - at ? n : hi - at);
    }
}
/* The same where the pagemap does not say which memory is shared. */
static int vf_private(unsigned long lo, unsigned long hi, const char *perms,
                      const char *path, void *ctx) {
    struct vf_scan *s = ctx;
    (void)path;
    if (perms[3] == 'p')
        vf_frames(s, lo, hi);
    return s->gone || hi >= s->b->sp + s->b->snap;
}

/* The child's own pages of [lo, hi). */
static int vf_pages(struct vf_scan *s, unsigned long lo, unsigned long hi) {
    unsigned long pg = cng_page_size;
    u64 e[256];
    if (s->pm < 0) {
        for (unsigned long at = lo;
             at < hi && at - lo < VF_BLIND_ONE && s->left >= pg; at += pg) {
            vf_send(s, at, pg);
            s->left -= pg;
        }
        return s->gone;
    }
    for (unsigned long at = lo; at < hi && !s->gone;) {
        unsigned long n = (hi - at) / pg;
        if (n > sizeof e / sizeof *e)
            n = sizeof e / sizeof *e;
        if (!pm_get(s->pm, at, e, n))
            break;
        for (unsigned long i = 0; i < n; i++)
            if ((e[i] & (PM_PRESENT | PM_ALONE | PM_SHARED)) ==
                (PM_PRESENT | PM_ALONE))
                vf_send(s, at + i * pg, pg);
        at += n * pg;
    }
    return s->gone;
}

static int vf_range(struct vf_scan *s, unsigned long lo, unsigned long hi) {
    unsigned long sp = s->b->sp, dead = s->b->dead;
    u64 e;
    /* The page a stack grew to by a read is there, and nobody's own. */
    if (s->pm >= 0 && pm_get(s->pm, lo, &e, 1) &&
        (e & (PM_PRESENT | PM_ALONE | PM_SHARED)) == PM_PRESENT)
        vf_note(s, lo);
    if (sp >= lo && sp < hi) {
        /* The parent's stack, from its stack pointer: the first page in part.
         * A signal stack has memory of other use below it as well. */
        unsigned long next = cng_page_down(sp) + cng_page_size;
        if (dead > lo && vf_pages(s, lo, cng_page_up(dead)))
            return 1;
        vf_send(s, sp, next - sp);
        lo = next;
    }
    return vf_pages(s, lo, hi);
}

/* One mapping: all of it but what in it is the monitor's, which the kernel may
 * have merged with the guest's (ownmap.h, cng_monitor_next). The signal frames
 * in it go along: what of them the parent is not to have it leaves out. */
static int vf_seen(unsigned long lo, unsigned long hi, const char *perms,
                   const char *path, void *ctx) {
    struct vf_scan *s = ctx;
    if (perms[0] != 'r' || perms[1] != 'w' || perms[3] != 'p')
        return 0;
    if (!(s->b->sp >= lo && s->b->sp < hi) && !cng_guest_mapping(lo, hi, path))
        return 0;
    for (unsigned long at = lo; at < hi && !s->gone;) {
        unsigned long a, b;
        int ours = cng_monitor_next(lo, hi, at, 0, &a, &b);
        unsigned long to = ours ? a : hi;
        if (to > at && vf_range(s, at, to))
            break;
        at = ours ? b : hi;
    }
    return s->gone;
}

/* The pagemap, where it tells a page of the child's own from a shared one. */
static int vf_pagemap(struct cng_vfbox *b) {
    long fd = sys_openat(CNG_AT_FDCWD, "/proc/self/pagemap",
                         CNG_O_RDONLY | CNG_O_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    u64 mine, shared;
    __atomic_store_n(&g_box, b, __ATOMIC_RELAXED); /* written, hence alone */
    if (pm_get((int)fd, (unsigned long)&g_box, &mine, 1) &&
        pm_get((int)fd, (unsigned long)b, &shared, 1) &&
        (mine & (PM_PRESENT | PM_ALONE | PM_SHARED)) == (PM_PRESENT | PM_ALONE) &&
        (shared & PM_SHARED))
        return (int)fd;
    sys_close((int)fd);
    return -1;
}

void cng_vfork_flush(int done) {
    struct cng_vfbox *b = g_box;
    if (!b)
        return;
    struct vf_scan s = {b, -1, 0, VF_BLIND};
    b->fill = 0;
    if (b->vm) {
        s.pm = vf_pagemap(b);
        if (b->many && s.pm >= 0)
            vf_frames(&s, b->sp, b->sp + b->snap);
        else
            cng_maps_walk_perms(b->many ? vf_private : vf_seen, &s);
        if (s.pm >= 0)
            sys_close(s.pm);
    }
    if (!done) {
        vf_hand(&s);
        return;
    }
    g_box = 0;
    vf_turn(b, VF_DONE); /* what is left in it is the parent's to read */
    cng_vfork_drop(b);
}

/* ---- the parent ----------------------------------------------------------- */

/* `len` bytes at `at` in the child: stored where they differ from what is here
 * (and, with other threads about, from what was here at the fork). Runs with
 * less than a cache line between them go in one, but not over a byte that may be
 * another thread's, nor over what the box says to leave (skip). */
static void vf_store(struct cng_vfbox *b, unsigned long at,
                     const unsigned char *src, unsigned long len) {
    const unsigned char *was = 0;
    if (!len) {
        unsigned char c;
        cng_user_copyin(&c, (void *)at, 1); /* vf_note */
        return;
    }
    for (int i = 0; i < 3; i++) {
        unsigned long from = b->skip[i].at, past = from + b->skip[i].len;
        if (at >= past || from >= at + len)
            continue;
        if (at < from)
            vf_store(b, at, src, from - at);
        if (past < at + len)
            vf_store(b, past, src + (past - at), at + len - past);
        return;
    }
    if (b->many) {
        if (at < b->sp || at + len > b->sp + b->snap)
            return;
        was = b->was + (at - b->sp);
    }
    if (len > sizeof b->own || cng_user_copyin(b->own, (void *)at, len) < 0)
        return; /* not mapped here, or not any more */
    const unsigned char *ref = was ? was : b->own;
    for (unsigned long i = 0; i < len;) {
        if (src[i] == ref[i]) {
            i++;
            continue;
        }
        unsigned long end = i + 1, same = 0;
        for (unsigned long j = end; j < len && same < (was ? 1 : 64); j++) {
            if (src[j] == ref[j]) {
                same++;
            } else {
                same = 0;
                end = j + 1;
            }
        }
        cng_user_copyout((void *)(at + i), src + i, end - i);
        i = end;
    }
}

static void vf_apply(struct cng_vfbox *b) {
    for (unsigned long o = 0; o < b->fill;) {
        struct vf_rec r;
        memcpy(&r, b->data + o, sizeof r);
        vf_store(b, r.at, b->data + o + sizeof r, r.len);
        o += sizeof r + ((r.len + 15) & ~15UL);
    }
}

/* Has `pid` exited? Looked at, not reaped: the guest's wait gets it. */
static int vf_child_gone(int pid) {
    int si[32] = {0};
    long r = CNG_SYS(__NR_waitid, 1 /* P_PID */, pid, si,
                     0x01000000 | 0x40000000 | 4 | 1
                     /* WNOWAIT | __WALL | WEXITED | WNOHANG */, 0, 0);
    if (r == 0)
        return si[0] != 0; /* si_signo: SIGCHLD */
    /* Not ours to wait for (CLONE_PARENT), or reaped by the kernel already. */
    int zombie = 0;
    return !cng_proc_starttime(pid, &zombie) || zombie;
}

void cng_vfork_wait(struct cng_vfbox *b, int pid) {
    if (!b)
        return;
    for (;;) {
        int t = __atomic_load_n(&b->turn, __ATOMIC_ACQUIRE);
        if (t != VF_CHILD && b->vm)
            vf_apply(b);
        if (t == VF_DONE)
            break;
        if (t == VF_PARENT) {
            vf_turn(b, VF_CHILD);
            continue;
        }
        if (cng_dethread_doomed()) /* a sibling's exec: the wait is killable */
            cng_dethread_die();
        vf_sleep(&b->turn, VF_CHILD);
        if (__atomic_load_n(&b->turn, __ATOMIC_ACQUIRE) == VF_CHILD &&
            vf_child_gone(pid) &&
            __atomic_load_n(&b->turn, __ATOMIC_ACQUIRE) == VF_CHILD)
            break;
    }
    cng_vfork_drop(b);
}
