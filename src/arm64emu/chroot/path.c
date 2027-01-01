/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* Rootfs path containment: resolve guest paths to host paths under the rootfs
 * prefix, component by component, so absolute symlinks inside the rootfs
 * resolve against the *guest* root and `..` never escapes it (proot's
 * algorithm, without ptrace — every syscall already passes through us). */
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>

#include "machine.h"
#include "guest_abi.h"
#include "link2symlink.h"

/* Append `comp` (no slashes) to canonical path `canon` in place. */
static int canon_push(char *canon, const char *comp) {
    size_t cl = strlen(canon), nl = strlen(comp);
    if (cl + 1 + nl + 1 > PATH_MAX) return -ENAMETOOLONG;
    if (cl > 1) canon[cl++] = '/';
    else cl = 1;                       /* canon == "/" */
    memcpy(canon + cl, comp, nl + 1);
    return 0;
}

/* Drop the last component of canonical path `canon` (clamped at "/"). */
static void canon_pop(char *canon) {
    char *s = strrchr(canon, '/');
    if (!s || s == canon) { canon[0] = '/'; canon[1] = 0; return; }
    *s = 0;
}

/* How many components `canon` has below `root` (a prefix of it, or "/"). */
static int canon_depth(const char *canon, const char *root) {
    size_t rl = strlen(root);
    if (rl > 1 && !strncmp(canon, root, rl)) canon += rl;
    int n = 0;
    for (; *canon; canon++)
        if (*canon == '/' && canon[1] && canon[1] != '/') n++;
    return n;
}

/* rootfs + canon -> host path. canon always starts with '/'. */
static int to_host(const struct Machine *m, const char *canon, char *host_out) {
    size_t rl = strlen(m->rootfs), cl = strlen(canon);
    if (rl + cl + 1 > PATH_MAX) return -ENAMETOOLONG;
    memcpy(host_out, m->rootfs, rl);
    /* canon == "/" maps to the rootfs directory itself */
    if (cl == 1) { host_out[rl] = 0; }
    else memcpy(host_out + rl, canon, cl + 1);
    if (!host_out[0]) strcpy(host_out, "/");   /* rootfs "/": empty prefix */
    return 0;
}

/* Map a host path (an open fd's /proc/self/fd target) to its guest path: prefer
 * the -bind reverse map, else strip the rootfs prefix, else keep it verbatim (a
 * passthrough fd such as host /dev or /proc). When `via_bind` is non-NULL it is
 * set to 1 iff a -bind matched. Falls back to the host path for anything outside
 * the rootfs (shouldn't happen for dirfds we opened). */
int host_fd_guest_path(struct Machine *m, const char *hostpath, char *out,
                       int *via_bind) {
    if (via_bind) *via_bind = 0;
    if (bind_of_host(m, hostpath, out) >= 0) {   /* fd inside a -bind */
        if (via_bind) *via_bind = 1;
        return 0;
    }
    size_t rl = strlen(m->rootfs);
    if (strncmp(hostpath, m->rootfs, rl) == 0 &&
        (hostpath[rl] == '/' || hostpath[rl] == 0)) {
        if (hostpath[rl] == 0) strcpy(out, "/");
        else {
            if (strlen(hostpath + rl) + 1 > PATH_MAX) return -ENAMETOOLONG;
            strcpy(out, hostpath + rl);
        }
        return 0;
    }
    if (strlen(hostpath) + 1 > PATH_MAX) return -ENAMETOOLONG;
    strcpy(out, hostpath);   /* passthrough fd (e.g. /dev, /proc): keep host path */
    return 0;
}

/* ---- the name an open descriptor was opened under -----------------------
 *
 * A descriptor is a host object, and the host knows it by ONE path. The guest
 * reached it by a guest path, and the two stop mapping back one-to-one as soon
 * as there are mounts: a directory that is both /oldroot and /newroot
 * (bubblewrap's `--bind / /` binds the old root onto the new one), or a node
 * in the /dev or /proc zone, whose host path /dev/null is also
 * /oldroot/dev/null and /newroot/dev/null. host_fd_guest_path has to pick, and
 * picks the topmost mount -- the wrong one for a descriptor opened through
 * /oldroot, and for a zone node none that names the mount at all. A kernel's
 * descriptor carries its mount; ours cannot, so the name it was opened under
 * is remembered here, by number, like the other classes tracked by number
 * (sys.h, fd_track_dup / fd_track_close). bubblewrap >= 0.10 needs it: it opens
 * every source and destination through an O_PATH fd, reads
 * /proc/self/fd/N back and refuses anything that does not start with
 * /oldroot/ or /newroot/ (its fallback for a kernel without openat2, which is
 * what a guest is told), and builds each mount from those spellings.
 *
 * It is a HINT, never an authority. It is used only when the mount table, as
 * it is NOW, still maps the remembered name to the very host path the
 * descriptor has -- which also drops it, with no bookkeeping of its own, for a
 * number that was closed and reused, a directory renamed, a mount since
 * removed. Nothing is remembered while no mount exists (the usual case: the
 * reverse map is exact then), and a number past the table has none.
 *
 * Lock-free, one writer per number at a time (a number is written by whoever
 * just opened, duplicated or closed it, and close drops the name BEFORE the
 * host closes the number, so a racing open that gets it back writes after);
 * each slot is a seqlock, odd while a writer is inside. A fork child that
 * inherits a slot mid-write finds it odd forever and simply has no name for
 * that number; the next writer sets the odd bit itself and recovers it. */
#define FDNAME_N 256
static struct FdName {
    unsigned seq;
    char canon[PATH_MAX];       /* "" = none */
} g_fdname[FDNAME_N];
static int g_fdname_any;         /* some slot was ever written */

static void fdname_set(int fd, const char *canon) {   /* NULL clears */
    struct FdName *e = &g_fdname[fd];
    unsigned s = __atomic_load_n(&e->seq, __ATOMIC_RELAXED) | 1;
    __atomic_store_n(&e->seq, s, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    if (canon) strcpy(e->canon, canon); else e->canon[0] = 0;
    __atomic_store_n(&e->seq, s + 1, __ATOMIC_RELEASE);
}

/* One consistent read of a slot into `out` (>= PATH_MAX); 1 if it holds a name. */
static int fdname_read(int fd, char *out) {
    const struct FdName *e = &g_fdname[fd];
    for (int tries = 0; tries < 64; tries++) {
        unsigned s1 = __atomic_load_n(&e->seq, __ATOMIC_ACQUIRE);
        if (s1 & 1) continue;                          /* a writer is inside */
        size_t n = strnlen(e->canon, PATH_MAX - 1);
        memcpy(out, e->canon, n);
        out[n] = 0;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&e->seq, __ATOMIC_RELAXED) != s1) continue;
        return n > 0;
    }
    return 0;
}

/* `fd` was just opened as guest path `canon` (namespace-absolute); NULL, or no
 * mount to be ambiguous about, forgets whatever the number had. */
void fdname_note(int fd, const char *canon) {
    if (fd < 0 || fd >= FDNAME_N) return;
    if (!canon || !canon[0] || strlen(canon) >= PATH_MAX || bind_count() == 0) {
        fdname_drop(fd);
        return;
    }
    g_fdname_any = 1;
    fdname_set(fd, canon);
}

void fdname_drop(int fd) {
    if (!g_fdname_any || fd < 0 || fd >= FDNAME_N) return;
    const struct FdName *e = &g_fdname[fd];
    if (!e->canon[0] && !(__atomic_load_n(&e->seq, __ATOMIC_RELAXED) & 1))
        return;                                        /* nothing to forget */
    fdname_set(fd, NULL);
}

/* newfd is a second name for oldfd's description (dup, F_DUPFD, dup3): it was
 * opened under the same path. */
void fdname_dup(int oldfd, int newfd) {
    if (!g_fdname_any || newfd < 0 || newfd >= FDNAME_N) return;
    char name[PATH_MAX];
    if (oldfd >= 0 && oldfd < FDNAME_N && fdname_read(oldfd, name))
        fdname_set(newfd, name);
    else
        fdname_drop(newfd);
}

static int canon_to_host(struct Machine *m, const char *canon, char *host_out,
                         size_t *rootlen, int *plain);

/* The remembered name for `fd`, when it still holds: `host_target` is the
 * descriptor's own host path (its /proc/self/fd link), and the name stands only
 * if the mount table maps it to exactly that. 1 and `canon_out` (>= PATH_MAX),
 * or 0 and the caller falls back to the reverse map. */
int fdname_get(struct Machine *m, int fd, const char *host_target, char *canon_out) {
    if (!g_fdname_any || fd < 0 || fd >= FDNAME_N) return 0;
    char name[PATH_MAX], host[PATH_MAX];
    if (!fdname_read(fd, name)) return 0;
    if (canon_to_host(m, name, host, NULL, NULL) != 0 || strcmp(host, host_target))
        return 0;
    strcpy(canon_out, name);
    return 1;
}

/* Canonical guest path of an open guest dirfd (guest fd == host fd): the name
 * it was opened under when that is remembered and still true (fdname_get), else
 * the host /proc/self/fd link mapped via host_fd_guest_path. What an *at call
 * resolves a relative path against, and what /proc/self/fd/N reads back as.
 * getdents64 (sys_file.c) maps the link itself, to know which guest directory a
 * listing fd names so it can splice in virtual bind mount points. */
int dirfd_guest_path(struct Machine *m, int dirfd, char *out) {
    char link[64], buf[PATH_MAX];
    /* A directory the emulator serves in a host's place: its backing has no
     * name, and the view's is the one (sys_procfs.c, procfs_fd_dirname). */
    if (procfs_fd_dirname(m, dirfd, out)) return 0;
    snprintf(link, sizeof link, "%s/%d", self_fd_dir(), dirfd);
    ssize_t n = readlink(link, buf, sizeof buf - 1);
    if (n < 0) return -EBADF;
    buf[n] = 0;
    if (fdname_get(m, dirfd, buf, out)) return 0;
    return host_fd_guest_path(m, buf, out, NULL);
}

/* The same, for a descriptor that has to name the mount NOW covering its
 * directory rather than the one it was opened through: fchdir's. A root fd
 * kept across pivot_root(".", ".") is the old root, stacked on the new one and
 * about to be detached with umount2("."), and the reverse map's topmost-wins
 * is what makes the cwd it sets name the stacked mount; the name the fd was
 * opened under ("/") would name the sandbox's own tmpfs instead. */
int dirfd_mount_path(struct Machine *m, int dirfd, char *out) {
    char link[64], buf[PATH_MAX];
    snprintf(link, sizeof link, "%s/%d", self_fd_dir(), dirfd);
    ssize_t n = readlink(link, buf, sizeof buf - 1);
    if (n < 0) return -EBADF;
    buf[n] = 0;
    return host_fd_guest_path(m, buf, out, NULL);
}

/* ---- the working directory is the host's -------------------------------
 *
 * A kernel's cwd is an inode, not a name: rename the directory a process
 * sits in and its relative paths keep resolving and getcwd() reports the new
 * name; unlink it and getcwd() is ENOENT, the names in it are gone, and ".."
 * still climbs out. The emulator kept the cwd as a canonical guest STRING
 * (m->cwd), so a directory renamed or removed by another process left the
 * guest resolving against a name that meant nothing any more -- or, worse,
 * something else -- and getcwd() lied.
 *
 * So the host process's own cwd IS the guest's now: chdir and fchdir move it
 * (the guest's descriptor is the host's, and the pinned target of a chdir is
 * opened O_PATH and fchdir'd), fork and execve carry it as they carry the
 * kernel's, and every relative resolution starts from what the kernel says
 * it is -- the /proc/self/cwd link, mapped to the guest view through the same
 * bind and rootfs tables a dirfd's path is (dirfd_guest_path) -- rather than
 * from the string -- the getcwd syscall, half a microsecond, mapped to the
 * guest view through the same bind and rootfs tables a dirfd's path is
 * (dirfd_guest_path). m->cwd remains as the published copy (proctab, the
 * /proc/<pid>/cwd links), refreshed whenever the answer changes. A cwd that
 * has been unlinked keeps its last basename under its parent's current path
 * for the walk (".." climbs out of it, and a kernel's /proc link names it
 * "(deleted)" too), and is flagged: the names in it answer ENOENT whatever
 * the old path holds by now, "." names the inode itself (the pin is the
 * host's AT_FDCWD then), and getcwd is ENOENT. */
/* ---- the published copy and the root, under the task lock ---------------
 *
 * m->cwd and m->chroot_base are strings every thread reads and any thread's
 * chdir, chroot or pivot_root rewrites, and a strcpy is readable half-done:
 * a resolver on a sibling thread could start its walk from a root that was
 * the first bytes of the new one and the tail of the old. A kernel keeps
 * both behind fs->lock and reads them together (get_fs_root_and_pwd); here
 * every reader copies what it needs out under the task lock (sys_proc.c) and
 * every writer stores under it, and the kernel's own cwd is asked under it
 * too (cwd_current_locked), so the published copy never lags the host's
 * move by a sibling's refresh. */

void croot_get(struct Machine *m, char *out) {
    task_lock();
    strcpy(out, m->chroot_base[0] ? m->chroot_base : "/");
    task_unlock();
}

int croot_active(struct Machine *m) {
    task_lock();
    int a = m->chroot_base[0] && strcmp(m->chroot_base, "/");
    task_unlock();
    return a;
}

void croot_set(struct Machine *m, const char *canon) {
    task_lock();
    strcpy(m->chroot_base, canon);
    task_unlock();
}

void cwd_get(struct Machine *m, char *out) {
    task_lock();
    strcpy(out, m->cwd);
    task_unlock();
}

/* Store the published copy and keep the /proc/<pid>/cwd links live. Caller
 * holds the task lock, so that what is published last is what the cwd is. */
void cwd_publish_locked(struct Machine *m, const char *canon) {
    if (!strcmp(m->cwd, canon)) return;
    strcpy(m->cwd, canon);
    proctab_set_cwd(m->cwd);
}

/* Caller holds the task lock (path_walk takes it once for the root and the
 * cwd together, as a kernel reads both under fs->lock). */
int cwd_current_locked(struct Machine *m, char *canon_out, int *deleted) {
    char buf[PATH_MAX];
    int gone = 0;
    /* The raw syscall: half a microsecond, against the two of a readlink of
     * /proc/self/cwd, and this runs once per relative path a guest names. It
     * answers ENOENT for an unlinked cwd, where the link would have said
     * "(deleted)". */
    long n = syscall(SYS_getcwd, buf, sizeof buf);
    if (n < 0 && errno == ENOENT) {
        gone = 1;
        /* Unlinked: the directory has no name, but its parent has, and ".."
         * from inside it has to reach that parent -- wherever the directory
         * had been moved to before it went. The parent's own path is read
         * off an O_PATH descriptor of "..", the last known basename stays.
         * The fd window sits inside the lock, never the other way round
         * (machine.h, the fork barrier). */
        char link[64], parent[PATH_MAX], pguest[PATH_MAX];
        ssize_t pl = -1;
        fdwin_enter();   /* a descriptor of our own, briefly (machine.h) */
        int pfd = open("..", O_PATH | O_DIRECTORY | O_CLOEXEC);
        if (pfd >= 0) {
            snprintf(link, sizeof link, "%s/%d", self_fd_dir(), pfd);
            pl = readlink(link, parent, sizeof parent - 1);
            close(pfd);
        }
        fdwin_leave();
        const char *base = strrchr(m->cwd, '/');
        base = base ? base + 1 : m->cwd;
        if (pl > 0) {
            parent[pl] = 0;
            if (host_fd_guest_path(m, parent, pguest, NULL) == 0 &&
                strlen(pguest) + 1 + strlen(base) + 1 <= sizeof buf) {
                strcpy(buf, pguest);
                if (strcmp(pguest, "/")) strcat(buf, "/");
                strcat(buf, base);
                cwd_publish_locked(m, buf);
            }
        }
        strcpy(canon_out, m->cwd[0] ? m->cwd : "/");
        if (deleted) *deleted = 1;
        return 0;
    }
    if (n < 0) {
        /* Not askable (the host refused the call): the published copy is the
         * best answer there is. */
        strcpy(canon_out, m->cwd[0] ? m->cwd : "/");
        if (deleted) *deleted = 0;
        return 0;
    }
    char guest[PATH_MAX];
    if (host_fd_guest_path(m, buf, guest, NULL) < 0) {
        strcpy(canon_out, m->cwd[0] ? m->cwd : "/");
        if (deleted) *deleted = 0;
        return 0;
    }
    cwd_publish_locked(m, guest);   /* renamed under us, or moved by a mount */
    strcpy(canon_out, guest);
    if (deleted) *deleted = gone;
    return 0;
}

int cwd_current(struct Machine *m, char *canon_out, int *deleted) {
    task_lock();
    int r = cwd_current_locked(m, canon_out, deleted);
    task_unlock();
    return r;
}

/* Is this a path in the host /proc zone? Such a path doubles as the canonical
 * guest spelling of the same file -- the zone passes through verbatim -- which
 * is what lets /proc keep working when a mount gives it another name. */
int proc_zone_path(const char *host) {
    return !strncmp(host, "/proc", 5) && (host[5] == 0 || host[5] == '/');
}

/* procfs reads a numbered entry's name with name_to_int(), which refuses a
 * leading zero: /proc/0123 and /proc/self/fd/05 do not exist, whatever process
 * 123 and descriptor 5 are. `p` is at the first digit. */
int proc_num_bad(const char *p) {
    return p[0] == '0' && p[1] >= '0' && p[1] <= '9';
}

/* Tail after the "this process" spellings of a /proc path: /proc/self/,
 * /proc/<own-pid>/, /proc/thread-self/, /proc/<tid>/ of one of our own
 * threads, and the task/<tid>/ sub-path of any of them for one of our own
 * threads. NULL if canon names something else.
 *
 * /proc/<tid>/ is there because the kernel resolves any task id under /proc,
 * not only a process's (proc_pid_lookup), and serves it the process
 * directory's entries for that task: the per-process files through it are
 * the process's own. Its per-task files -- status, stat, comm, personality --
 * are read from the host file the path names, which is that thread's.
 *
 * The kernel offers every one of these names for the same files, and everything
 * served through here -- exe, cwd, root, cmdline, environ, auxv, maps, the mount
 * tables, the id maps -- is per-process, so a thread's own task directory is
 * answered from the same Machine. Missing the alternative spellings meant they
 * fell through to the host files, which describe the *emulator*: readlink
 * /proc/thread-self/exe handed the guest our binary's host path and
 * thread-self/cmdline the whole arm64emu command line. */
const char *proc_self_tail(const char *canon) {
    if (strncmp(canon, "/proc/", 6)) return NULL;
    const char *rest = canon + 6, *tail;
    if (!strncmp(rest, "self/", 5)) tail = rest + 5;
    else if (!strncmp(rest, "thread-self/", 12)) tail = rest + 12;
    else {
        char own[32];
        int n = snprintf(own, sizeof own, "%d/", getpid());
        if (n > 0 && !strncmp(rest, own, (size_t)n)) tail = rest + n;
        else {
            /* One of our own guest threads, by the kernel's pairing test
             * (never an interposer's: proc_task_is_foreign). */
            const char *p = rest;
            u64 id = 0;
            for (; *p >= '0' && *p <= '9'; p++)
                if ((id = id * 10 + (u64)(*p - '0')) > 0x7fffffff) return NULL;
            if (p == rest || *p != '/' || !id || proc_num_bad(rest) ||
                syscall(SYS_tgkill, (pid_t)getpid(), (pid_t)id, 0) != 0 ||
                proc_task_is_foreign((s32)id))
                return NULL;
            tail = p + 1;
        }
    }
    if (!strncmp(tail, "task/", 5)) {
        const char *t = tail + 5;
        if (*t < '0' || *t > '9') return tail;
        while (*t >= '0' && *t <= '9') t++;
        if (*t != '/') return tail;
        /* Guest tid == host tid, so our own thread list is the host's: anything
         * else keeps resolving as a plain path (the kernel's own ENOENT). */
        char probe[64];
        snprintf(probe, sizeof probe, "/proc/self/task/%.*s",
                 (int)(t - (tail + 5)), tail + 5);
        if (!access(probe, F_OK)) return t + 1;
    }
    return tail;
}

/* The same, for ANOTHER process: tail after "/proc/<pid>/", with that process's
 * own task/<tid>/ sub-path folded away, and *pid set. NULL if canon does not
 * name "/proc/<digits>/...". A guest thread's /proc/<tid>/ sets *pid to its
 * process, whose files the per-process leaves are (see proc_self_tail); every
 * other number is left as it is, for the callers' own visibility test.
 *
 * The task spelling matters for exactly the reason it does above: the files
 * reached through it are per-process, so /proc/<pid>/task/<tid>/environ is
 * /proc/<pid>/environ. Left unrecognized it resolved as a plain path and the
 * guest got the *host* file -- the emulator's own command line, its binary
 * path, and its entire environment, for any guest pid it could name. */
const char *proc_other_tail(const char *canon, s32 *pid) {
    if (strncmp(canon, "/proc/", 6)) return NULL;
    const char *p = canon + 6;
    if (*p < '0' || *p > '9' || proc_num_bad(p)) return NULL;
    u64 n = 0;
    for (; *p >= '0' && *p <= '9'; p++) {
        n = n * 10 + (u64)(*p - '0');
        if (n > 0x7fffffff) return NULL;
    }
    if (*p != '/') return NULL;
    *pid = (s32)n;
    if (!proctab_has(*pid)) {
        s32 g = proctab_task_group(*pid);
        if (g > 0) *pid = g;
    }
    const char *tail = p + 1;
    if (strncmp(tail, "task/", 5)) return tail;
    const char *t = tail + 5;
    if (*t < '0' || *t > '9') return tail;
    while (*t >= '0' && *t <= '9') t++;
    if (*t != '/') return tail;
    /* Guest tid == host tid, so the process's thread list is the host's:
     * anything that is not one of its tasks keeps resolving as a plain path,
     * for the kernel's own ENOENT. */
    char probe[80];
    snprintf(probe, sizeof probe, "/proc/%d/task/%.*s",
             (int)*pid, (int)(t - (tail + 5)), tail + 5);
    if (!access(probe, F_OK)) return t + 1;
    /* A zombie the host hides has the one task, which is itself
     * (sys_procfs.c, "a zombie the host hides"). */
    if (strtol(tail + 5, NULL, 10) == *pid && proctab_zombie_hidden(*pid)) return t + 1;
    return tail;
}

/* ---- a main thread that has ended ----
 *
 * exit(2) ends the thread that calls it. A main thread that does so while
 * others of its process run on is kept by the kernel as a zombie, the group's
 * leader, until the last of them goes or an execve gives the process a main
 * thread again -- and that one task has no memory any more, no descriptors,
 * no working or root directory, no namespaces but its user and pid one. What
 * /proc has under its name says so, to everyone who asks, its own process
 * included: /proc/self, which is a link to it whichever thread follows it,
 * /proc/<pid>, and task/<pid>. What is under /proc/thread-self, another
 * thread's task/<tid> or its /proc/<tid> goes on as it was.
 *
 * Here the host's thread is parked, with all it had (sys_proc.c,
 * leader_park), and it is the registry that knows (proctab_leader_ended).
 * The names that lead nowhere then are refused by the walk (path_proc_magic,
 * proc_name_refused); what the files say is in sys_procfs.c ("a task that has
 * ended"). */

/* The task whose directory a name is in: `tail` is what proc_self_tail or
 * proc_other_tail made of `canon`, for process `pid`, and the component
 * before it is self, thread-self or the task's own number. */
s32 proc_tail_task(const char *canon, const char *tail, s32 pid) {
    const char *b = tail - 1;                       /* the slash before it */
    while (b > canon && b[-1] != '/') b--;
    if (*b >= '0' && *b <= '9') return (s32)strtol(b, NULL, 10);
    return *b == 't' ? (s32)g_tls.tid : pid;
}

/* Is that the main thread of `pid`, ended while the process goes on? */
int proc_tail_ended(const char *canon, const char *tail, s32 pid) {
    return proctab_leader_ended(pid) && proc_tail_task(canon, tail, pid) == pid;
}

/* The links of a task's directory that lead nowhere once it has ended. */
static int ended_link(const char *t) {
    if (!strncmp(t, "ns/", 3)) return strcmp(t + 3, "user") && strcmp(t + 3, "pid");
    return !strcmp(t, "exe") || !strcmp(t, "cwd") || !strcmp(t, "root");
}

/* See machine.h. */
static int fd_split;   /* 0 one table for all, 1 not, 2 not and no thread-self */
static void tmpfs_split(void);
void self_fd_split(void) {
    __atomic_store_n(&fd_split, procfs_no_thread_self() ? 2 : 1, __ATOMIC_RELEASE);
    tmpfs_split();
}
const char *self_fd_dir(void) {
    int how = __atomic_load_n(&fd_split, __ATOMIC_ACQUIRE);
    if (how != 2) return how ? "/proc/thread-self/fd" : "/proc/self/fd";
    snprintf(g_tls.fd_dir, sizeof g_tls.fd_dir, "/proc/%d/fd", (int)syscall(SYS_gettid));
    return g_tls.fd_dir;
}
s32 self_fd_task(void) {
    return __atomic_load_n(&fd_split, __ATOMIC_ACQUIRE) ? (s32)syscall(SYS_gettid)
                                                        : (s32)getpid();
}
int self_fd_tables(int (*each)(const char *dir, void *arg), void *arg) {
    if (!__atomic_load_n(&fd_split, __ATOMIC_ACQUIRE)) return each("/proc/self/fd", arg);
    DIR *d = opendir("/proc/self/task");
    if (!d) return each(self_fd_dir(), arg);
    int r = 0;
    struct dirent *de;
    while (!r && (de = readdir(d))) {
        char dir[48];
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        snprintf(dir, sizeof dir, "/proc/self/task/%.16s/fd", de->d_name);
        r = each(dir, arg);
    }
    closedir(d);
    return r;
}
int host_fchdir(int fd) {
    if (fchdir(fd) == 0) return 0;
    if (errno != EBADF || fcntl(fd, F_GETFD) < 0) return -1;
    char link[40];
    snprintf(link, sizeof link, "%s/%d", self_fd_dir(), fd);
    return chdir(link);
}
int host_fstat(int fd, struct stat *st) {
    if (fstat(fd, st) == 0) return 0;
    return errno == EBADF ? fstatat(fd, "", st, AT_EMPTY_PATH) : -1;
}
int host_fstatfs(int fd, struct statfs *st) {
    if (fstatfs(fd, st) == 0) return 0;
    if (errno != EBADF || fcntl(fd, F_GETFD) < 0) return -1;
    char link[40];
    snprintf(link, sizeof link, "%s/%d", self_fd_dir(), fd);
    return statfs(link, st);
}
int host_renameat2(int d1, const char *n1, int d2, const char *n2, unsigned flags) {
    if (!flags) return renameat(d1, n1, d2, n2);
#ifdef SYS_renameat2
    long r = syscall(SYS_renameat2, d1, n1, d2, n2, flags);
    if (r == 0 || errno != ENOSYS) return r < 0 ? -1 : 0;
#endif
    struct stat st;
    if (fstatat(d1, n1, &st, AT_SYMLINK_NOFOLLOW) < 0) return -1;
    int there = fstatat(d2, n2, &st, AT_SYMLINK_NOFOLLOW) == 0;
    if (flags != 1 /* RENAME_NOREPLACE */) {
        if (there || errno == ENOENT) errno = there || !(flags & 2) ? EINVAL : ENOENT;
        return -1;
    }
    if (there) { errno = EEXIST; return -1; }
    return errno == ENOENT ? renameat(d1, n1, d2, n2) : -1;
}

/* The fd number when `host` names one of THIS process's own open fds --
 * /proc/self/fd/N and the own-pid / thread-self / task/<tid> spellings (guest
 * fd == host fd, so the number is the guest's too); -1 for anything else, a
 * link in another thread's table where they do not share one (self_fd_split).
 *
 * Callers use it to serve a request from the fd itself when the host refuses
 * the path form: Android's SELinux policy denies re-opening a memfd through
 * /proc/self/fd (sealed or not, EACCES), and apk-tools >= 3.0 executes every
 * install trigger exactly that way -- script into a sealed memfd, then
 * execve("/proc/self/fd/N"). */
int proc_own_fd_path(const char *host) {
    const char *tail = proc_self_tail(host);
    if (!tail || strncmp(tail, "fd/", 3)) return -1;
    const char *p = tail + 3;
    if (*p < '0' || *p > '9' || proc_num_bad(p)) return -1;
    long fd = 0;
    for (; *p >= '0' && *p <= '9'; p++) {
        fd = fd * 10 + (*p - '0');
        if (fd > 0x7fffffff) return -1;
    }
    if (*p || (__atomic_load_n(&fd_split, __ATOMIC_ACQUIRE) &&
               proc_tail_task(host, tail, (s32)getpid()) != self_fd_task()))
        return -1;
    return (int)fd;
}

/* Whether `host` names a descriptor through a /proc fd link at all: fd/N
 * under self, thread-self, a pid or a pid's task -- any process's, since a
 * same-uid neighbour's links open too. What such an open hands back is
 * decided by the link's target, not by the spelling, and the caller reads
 * that off the new descriptor. */
int proc_fd_link_path(const char *host) {
    if (strncmp(host, "/proc/", 6)) return 0;
    const char *p = strstr(host + 6, "/fd/");
    return p && p[4] >= '0' && p[4] <= '9';
}

/* Follow a /proc fd link the way the kernel's path walk does when the link is
 * the last thing a mount-family call names. nd_jump_link puts the walk on the
 * very object the descriptor holds, so mount("/proc/self/fd/5",
 * "/proc/self/fd/4", MS_BIND) is "bind what fd 5 is at what fd 4 is" -- the
 * spelling bubblewrap >= 0.10 builds every one of its mounts from, to keep a
 * rename from steering them.
 *
 * The resolver cannot do this for its callers: it leaves a final component in
 * the passthrough /proc zone alone so that the HOST reopens the fd (O_TMPFILE
 * publishing, anonymous targets), which is right for open() and wrong for
 * anything that needs the NAME of the thing -- its canon is the literal
 * "/tmp/proc/self/fd/4", a mount point nobody will ever look up, and the bind
 * it made was never the one the guest asked for.
 *
 * `host` is the resolver's host path for the operand. Returns 0 when it is not
 * a link to a path (anything else, or an anonymous target such as pipe:[N],
 * which the caller refuses as it always did), 1 when it was: `canon_out`
 * (PATH_MAX) then holds the target's namespace-absolute guest path -- the same
 * name the descriptor was opened under (fdname_get) when it is remembered, else
 * the bind-reverse / rootfs-strip an fd's cwd goes through -- and `host_out`
 * (PATH_MAX, optional) its host path. -ENOENT when the object has
 * been unlinked, the kernel's answer for a mount on a removed directory. */
int path_fd_link_target(struct Machine *m, const char *host, char *canon_out,
                        char *host_out) {
    if (!proc_fd_link_path(host)) return 0;
    char tgt[PATH_MAX];
    ssize_t n = readlink(host, tgt, sizeof tgt - 1);
    if (n <= 0 || tgt[0] != '/') return 0;
    tgt[n] = 0;
    static const char gone[] = " (deleted)";
    if ((size_t)n > sizeof gone - 1 && !strcmp(tgt + n - (sizeof gone - 1), gone))
        return -ENOENT;
    int own = proc_own_fd_path(host);
    if (own >= 0 && fdname_get(m, own, tgt, canon_out)) {   /* opened as this path */
        if (host_out) strcpy(host_out, tgt);
        return 1;
    }
    int r = host_fd_guest_path(m, tgt, canon_out, NULL);
    if (r < 0) return r;
    if (host_out) strcpy(host_out, tgt);
    return 1;
}

/* Test knob for the tier above. Every caller that can serve a request from the
 * descriptor tries the path first, and on an ordinary Linux host the path form
 * always works -- so those fallbacks have coverage on a device and nowhere
 * else. ARM64EMU_OWNFD_FORCE_DENY makes this host refuse the path spelling of one
 * of our own fds, which is what Android's policy does to a memfd's, and is
 * deliberately harsher than the device: it refuses stat and access as well as
 * open, so a caller that is correct under it is correct under the real thing.
 * Returns 1 when the caller must behave as though the host said EACCES. */
int proc_own_fd_denied(const char *host) {
    static int on = -1;
    if (!PROBE_ONCE(on, getenv("ARM64EMU_OWNFD_FORCE_DENY") != NULL)) return 0;
    return proc_own_fd_path(host) >= 0;
}

/* Magic /proc symlinks — exe, cwd, root — whose host targets name emulator
 * state (our binary, the host cwd, the host root). Following or reading them raw
 * would leak host paths, and root/… would escape the rootfs entirely, so the
 * resolver walk splices in the *guest* target instead (and readlinkat reports
 * it). The CURRENT process (self / own-pid spelling) is served from this Machine;
 * ANOTHER guest process is served the guest exe/cwd it published in the shared
 * PID registry (root is the shared rootfs). A non-guest or unregistered PID is
 * not magic, so the host-path resolution / hidden-PID ENOENT stands. Writes the
 * guest target to tgt (>= PATH_MAX) and returns 1; 0 if not magic; negative
 * (an errno) for a guest process we admit exists but have no guest target for —
 * denying is the only safe answer there, since falling through would report the
 * host link, and that names the emulator's own binary and the host cwd. The
 * map_files links are refused outright for the same reason, self included --
 * see proc_map_files_link.
 *
 * `deleted`, when non-NULL, reports the one target that names no path: the
 * cwd link of a working directory since unlinked. The kernel's d_path spells
 * that "<path> (deleted)", and tgt carries the PLAIN path -- the caller that
 * reports the link (readlinkat) appends the suffix, bounded, and answers
 * ENAMETOOLONG where it does not fit, as d_path does; the walk takes the flag
 * instead, since the suffix is not a name to walk (it used to be spliced in
 * as one, which was an unchecked strcat of ten bytes onto a canonical path
 * that fills the whole buffer under a rootfs of "/"). Another process's cwd
 * is served from the registry, which records no unlinking; it is reported
 * as the path it last published. */
/* Per-task /proc files that describe an address space. Not one of them has a
 * guest answer that could be read off the host file: the host's describe the
 * EMULATOR -- its own mappings, at its own foreign-ISA addresses, naming its
 * binary and its libraries -- and /proc/<pid>/mem is the emulator's memory
 * itself, readable AND writable through a descriptor the guest asked for by
 * name. map_files/ is the same view served as a directory of symlinks, and
 * following one of those hands the guest a host descriptor for whatever the
 * emulator has mapped, rootfs or not. "maps" is on the list because it is
 * refused for another process too; for this process it never reaches here,
 * procfs_open synthesizes it from the guest address space first. "mem" is
 * the guest's own address space where procfs_open serves it -- this
 * process's, and a tracee's to its tracer (sys_procfs.c, "/proc/<pid>/mem")
 * -- and refused where it does not. */
int proc_addrspace_leaf(const char *t) {
    static const char *n[] = {
        "maps", "smaps", "smaps_rollup", "numa_maps", "pagemap",
        "stack", "mem", "clear_refs", "syscall",
    };
    for (size_t i = 0; i < sizeof n / sizeof n[0]; i++)
        if (!strcmp(t, n[i])) return 1;
    return !strncmp(t, "map_files", 9) && (t[9] == 0 || t[9] == '/');
}

/* The symlink half of that class: /proc/<pid>/map_files/<start>-<end>. The
 * regular files are refused where they are opened (procfs_open); these have to
 * be refused during the walk as well, or readlinkat reports the host target and
 * a following open reaches the host file through it. */
static int proc_map_files_link(const char *t) {
    return !strncmp(t, "map_files/", 10) && t[10];
}

int path_proc_magic(struct Machine *m, const char *canon, char *tgt, int *deleted) {
    if (deleted) *deleted = 0;
    if (m->no_proc) return 0;   /* --no-proc: no /proc emulation at all */
    if (strncmp(canon, "/proc/", 6)) return 0;

    /* self / own-pid / thread-self / our own task/<tid>: this Machine's state. */
    const char *tail = proc_self_tail(canon);
    if (tail) {
        if (ended_link(tail) && proc_tail_ended(canon, tail, (s32)getpid()))
            return -ENOENT;
        if (!strcmp(tail, "exe"))  { strcpy(tgt, m->exec_path); return 1; }
        if (!strcmp(tail, "cwd"))  {
            int gone = 0;
            cwd_current(m, tgt, &gone);   /* the kernel's own link, guest view */
            if (deleted) *deleted = gone;
            return 1;
        }
        if (!strcmp(tail, "root")) { strcpy(tgt, "/"); return 1; }
        if (proc_map_files_link(tail)) return -EACCES;
        return 0;
    }

    /* /proc/<N>/<tail> of another process (its own task/<tid>/ spelling names
     * the same links): only a registered guest PID is magic. */
    s32 pid = 0;
    const char *ot = proc_other_tail(canon, &pid);
    if (!ot) return 0;
    if (pid == (s32)getpid() || !proctab_has(pid)) return 0;
    if (proc_map_files_link(ot)) return -EACCES;
    if (ended_link(ot) && proc_tail_ended(canon, ot, pid)) return -ENOENT;
    int want_exe = !strcmp(ot, "exe"), want_cwd = !strcmp(ot, "cwd");
    int want_root = !strcmp(ot, "root");
    if (!want_exe && !want_cwd && !want_root) return 0;
    /* A zombie has no mm, no fs_struct: its three links are ENOENT. */
    if (proctab_zombie(pid)) return -ENOENT;
    if (want_root) { strcpy(tgt, "/"); return 1; }
    struct ProcSnap snap;
    /* No guest answer (the entry is mid-rewrite, or its process raced away):
     * ENOENT, which is what the kernel reports for these links once a process
     * is gone -- never the host link. */
    if (!proctab_get(pid, &snap)) return -ENOENT;
    if (want_exe) {
        if (!snap.exe_len) return -ENOENT;
        memcpy(tgt, snap.exe, snap.exe_len);
        tgt[snap.exe_len] = 0;
    } else if (snap.cwd_len) {
        memcpy(tgt, snap.cwd, snap.cwd_len);
        tgt[snap.cwd_len] = 0;
    } else {
        strcpy(tgt, "/");
    }
    return 1;
}

/* A host path's guest spelling, when the guest has one: under a bind or the
 * rootfs. 1 with `guest_out` (>= PATH_MAX), 0 for a path outside the view. */
int path_host_guest(const struct Machine *m, const char *host, char *guest_out) {
    if (bind_of_host(m, host, guest_out) >= 0) return 1;
    size_t rl = strlen(m->rootfs);
    if (rl <= 1) {                          /* the host's own root */
        if (strlen(host) >= PATH_MAX) return 0;
        strcpy(guest_out, host);
        return 1;
    }
    if (strncmp(host, m->rootfs, rl) || (host[rl] && host[rl] != '/')) return 0;
    if (strlen(host + rl) >= PATH_MAX) return 0;
    strcpy(guest_out, host[rl] ? host + rl : "/");
    return 1;
}

/* Strip the rootfs prefix from a host path in place, yielding the guest path.
 * Anonymous targets (pipe:[..]) and passthrough paths (/dev, /proc) don't
 * carry the prefix and pass through unchanged. */
void path_strip_rootfs(const struct Machine *m, char *path) {
    char g[PATH_MAX];
    if (bind_of_host(m, path, g) >= 0) { strcpy(path, g); return; }   /* -bind */
    size_t rl = strlen(m->rootfs);
    if (rl == 0 || strncmp(path, m->rootfs, rl)) return;
    if (path[rl] == 0) { strcpy(path, "/"); return; }
    if (path[rl] != '/') return;
    memmove(path, path + rl, strlen(path + rl) + 1);
}

/* A namespace-absolute guest path as the guest itself sees it: inside a chroot,
 * or after a pivot_root, the root base has to come off before the path is
 * handed back (getcwd, readlink targets, the mount table). A path outside the
 * base has no name in that view at all; "/" is the closest honest answer, and
 * the same one the kernel gives for an unreachable cwd. */
void path_chroot_view_in(const char *croot, const char *canon, char *out) {
    const char *p = canon && canon[0] ? canon : "/";
    if (!strcmp(croot, "/")) { strcpy(out, p); return; }
    size_t cl = strlen(croot);
    if (!strncmp(p, croot, cl) && (p[cl] == '/' || p[cl] == 0))
        strcpy(out, p[cl] ? p + cl : "/");
    else
        strcpy(out, "/");
}

void path_chroot_view(struct Machine *m, const char *canon, char *out) {
    char croot[PATH_MAX];
    croot_get(m, croot);
    path_chroot_view_in(croot, canon, out);
}

/* Special path zones, applied to the *canonical* guest path:
 *  - a /dev whitelist passes through to the host devices (the rootfs /dev is
 *    empty in a plain directory tree);
 *  - /proc passes through to the host (the magic self-links above never get
 *    here on a following resolution — the walk splices them out).
 * Returns 1 if host_out was filled, 0 to fall through to rootfs prefixing. */
static int special_host_path(struct Machine *m, const char *canon, char *host_out) {
    if (!m->no_dev && (!strncmp(canon, "/dev/", 5) || !strcmp(canon, "/dev"))) {
        /* Whitelist of passthrough device nodes. Keep in sync with dev_nodes[]
         * below, which drives the getdents64 /dev listing synthesis. */
        static const char *devok[] = {
            "/dev/null", "/dev/zero", "/dev/full", "/dev/random",
            "/dev/urandom", "/dev/tty", "/dev/ptmx",
        };
        for (size_t i = 0; i < sizeof devok / sizeof devok[0]; i++)
            if (!strcmp(canon, devok[i])) { strcpy(host_out, canon); return 1; }
        if (!strcmp(canon, "/dev/console")) { strcpy(host_out, "/dev/tty"); return 1; }
        if (!strncmp(canon, "/dev/pts", 8) &&
            (canon[8] == 0 || canon[8] == '/')) { strcpy(host_out, canon); return 1; }
        if (!strncmp(canon, "/dev/shm", 8) &&
            (canon[8] == 0 || canon[8] == '/')) { strcpy(host_out, canon); return 1; }
        if (!strncmp(canon, "/dev/fd", 7) && (canon[7] == 0 || canon[7] == '/')) {
            /* /dev/fd[/...] -> /proc/self/fd[/...]; the 13-byte prefix is longer
             * than /dev/fd, so guard the length and fall through if it won't fit. */
            size_t tl = strlen(canon + 7);
            if (13 + tl + 1 > PATH_MAX) return 0;
            memcpy(host_out, "/proc/self/fd", 13);
            memcpy(host_out + 13, canon + 7, tl + 1);
            return 1;
        }
        if (!strcmp(canon, "/dev/stdin"))  { strcpy(host_out, "/proc/self/fd/0"); return 1; }
        if (!strcmp(canon, "/dev/stdout")) { strcpy(host_out, "/proc/self/fd/1"); return 1; }
        if (!strcmp(canon, "/dev/stderr")) { strcpy(host_out, "/proc/self/fd/2"); return 1; }
        return 0;   /* everything else: rootfs/dev (usually ENOENT) */
    }
    if (!m->no_proc && !strncmp(canon, "/proc", 5) &&
        (canon[5] == 0 || canon[5] == '/')) {
        /* Hidden-process view: a numeric /proc/<pid> that is not a guest task
         * appears not to exist — fall through to rootfs prefixing (ENOENT).
         * Guest PIDs, the tids of guest threads (which the kernel resolves
         * too, while listing only processes -- the host's listing already
         * does neither more nor less) and every non-numeric name (self, sys,
         * net, version, …) pass through to the host as before, where what
         * describes the guest is served instead of the host file
         * (proc_self_tail, proc_other_tail). This one choke point covers
         * open/stat/readlink/execve and the *at forms. */
        if (canon[5] == '/' && canon[6] >= '0' && canon[6] <= '9') {
            long pid = 0;
            int numeric = 1;
            for (const char *p = canon + 6; *p && *p != '/'; p++) {
                if (*p < '0' || *p > '9') { numeric = 0; break; }
                pid = pid * 10 + (*p - '0');
                if (pid > 0x7fffffff) { numeric = 0; break; }
            }
            if (numeric && (proc_num_bad(canon + 6) ||
                            (pid != (long)getpid() && !proctab_has_task((s32)pid))))
                return 0;
            /* ARM64EMU_PROCFS_FORCE_HIDDEN_ZOMBIE: the host hides a guest
             * zombie, as a hidepid /proc before 4.10 does (proctab.c,
             * task_hidden): everything under its /proc/<pid> is asked of a
             * name the host does not have, /proc/0, and what the emulator
             * serves for it in its place (sys_procfs.c) runs on any host. */
            if (numeric && pid != (long)getpid() && proctab_hide_forced() &&
                proctab_zombie((s32)pid)) {
                const char *rest = canon + 6;
                while (*rest >= '0' && *rest <= '9') rest++;
                if (7 + strlen(rest) + 1 > PATH_MAX) return 0;
                snprintf(host_out, PATH_MAX, "/proc/0%s", rest);
                return 1;
            }
        }
        strcpy(host_out, canon);   /* host /proc passthrough */
        return 1;
    }
    return 0;
}

/* The passthrough /dev nodes the whitelist in special_host_path grants access
 * to, as (guest basename, host path to stat) pairs. This is the listing source
 * of truth: getdents64 (dev_inject_dents in sys_file.c) splices these into a
 * listing of guest /dev, since none of them has a physical dirent in the rootfs
 * /dev. Keep in sync with the special_host_path whitelist above. The host path
 * is what we lstat for the node's d_type / existence: `console` presents the
 * controlling terminal, and `fd`/`std*` present the process's own descriptors,
 * exactly as special_host_path resolves them. */
static const struct { const char *name, *host; } dev_nodes[] = {
    { "null",    "/dev/null"       }, { "zero",    "/dev/zero"    },
    { "full",    "/dev/full"       }, { "random",  "/dev/random"  },
    { "urandom", "/dev/urandom"    }, { "tty",     "/dev/tty"     },
    { "ptmx",    "/dev/ptmx"       }, { "console", "/dev/tty"     },
    { "pts",     "/dev/pts"        }, { "shm",     "/dev/shm"     },
    { "fd",      "/proc/self/fd"   },
    { "stdin",   "/proc/self/fd/0" }, { "stdout",  "/proc/self/fd/1" },
    { "stderr",  "/proc/self/fd/2" },
};

int dev_node_count(void) { return (int)(sizeof dev_nodes / sizeof dev_nodes[0]); }

int dev_node_get(int i, const char **name, const char **host) {
    if (i < 0 || i >= dev_node_count()) return 0;
    if (name) *name = dev_nodes[i].name;
    if (host) *host = dev_nodes[i].host;
    return 1;
}

/* host = bind.host + rem, where rem is "" or "/...". bind.host is realpath'd and
 * never "/" (add_bind rejects a host-root bind), so this is a plain concat. */
/* Bound host directory + the remainder of the guest path. `out` may be `host`
 * itself (the caller stages the winning slot's snapshot there and appends in
 * place); `rem` never aliases it. */
static int join_host(const char *host, const char *rem, char *out) {
    size_t hl = strlen(host), rl = strlen(rem);
    if (hl + rl + 1 > PATH_MAX) return -ENAMETOOLONG;
    memmove(out, host, hl);
    memcpy(out + hl, rem, rl + 1);
    return 0;
}

/* --- process-shared bind table (machine.h) --------------------------------
 * Backs both the --bind CLI mounts and the runtime mount(2)/umount2(2) handlers.
 * It lives in a MAP_SHARED region created before the first fork (bindtab_init),
 * so a mount done by any guest process is visible session-wide, as a single
 * shared mount namespace would be — the `mount` command runs in a child, and its
 * bind must reach the parent shell. Slots are lock-free:
 * `active` is CAS'd 0 -> -1 to claim, filled, then published with a store to 1;
 * a reader gates on observing active == 1, which also orders the guest/host
 * writes preceding the publish (release/acquire, cross-process via the shared
 * mapping + atomics). g_nbinds is a monotonic high-water bound.
 *
 * The region holds more than the session's table. A guest with a mount
 * namespace of its own has a table of its own (bindtab_unshare), and who wants
 * to know whether a directory is still mounted anywhere has to look at all of
 * them (tmpfs_collect, below), so they are all here, where every process of the
 * session has them mapped: g_tabs[0] is the session's, the others are handed
 * out. Demand-zero pages, each: what no namespace uses costs address space. If
 * the mmap fails, the pointers keep addressing a private static table
 * (per-process). */
static struct BindTab {
    int n;
    unsigned nextseq;       /* stack position handed to the next mount */
    struct Bind e[BIND_MAX];
} g_bindtab_fallback;
#define BINDTAB_N (sizeof(void *) == 8 ? 32 : 8)
static struct BindTab *g_tabs = &g_bindtab_fallback;
static int g_ntabs = 1;
static struct Bind *g_binds = g_bindtab_fallback.e;
static int *g_nbinds = &g_bindtab_fallback.n;
static unsigned *g_bindseq = &g_bindtab_fallback.nextseq;

/* What the session's processes tell each other about its emulated tmpfs
 * mounts, in front of the tables ("when a tmpfs goes", below). All of it
 * atomic, none of it a lock. */
static struct TmpfsShare {
    u32 made;               /* a tmpfs was mounted: there is a directory to
                             * remove at the session's end */
    u32 untracked;          /* somebody may be using one unseen: none is
                             * removed before that end */
    u32 split;              /* a thread has a descriptor table of its own */
    u32 tabs;               /* g_tabs below this were ever used */
    u32 seq;                /* numbers the directories */
    u32 gen;                /* uses given up so far, ... */
    u32 moving;             /* ...and being given up now */
    u32 owed;               /* an unmounted one is there yet: whoever gives up
                             * the use of one looks whether it can go */
    u32 mute;               /* looks yet to come after a process died without
                             * a word */
} g_tmpfs_fallback = { .untracked = 1, .tabs = 1 }, *g_tsh = &g_tmpfs_fallback;
#define TMPFS_SHARE_SIZE 4096

/* ARM64EMU_TMPFS_DELAY=STEP:MS: one step of what follows is held for so long,
 * where it has an emulated tmpfs to do with, so that the suite can have a tmpfs
 * unmounted in the middle of it: `lookup`, a path between its walk and its pin;
 * `mount`, one of something in a tmpfs, before it is in the table; `copy`, a
 * namespace's, between an entry read and its copy made; `look`, the search for
 * users (tmpfs_collect), before each process and before the tables. */
static struct { char step[8]; int ms; } g_tmpfs_delay;
static void tmpfs_hold_up(const char *step, const char *host);

static int bind_snap_in(const struct Bind *e, const char *pfx, char *guest_out,
                        char *host_out, size_t *glen_out, unsigned *seq_out,
                        unsigned *hroot_out);
static int bind_snap(int i, const char *pfx, char *guest_out, char *host_out,
                     size_t *glen_out, unsigned *seq_out, unsigned *hroot_out);
static struct BindTab *bindtab_claim(int *k, void **lock);
static void bindtab_moved(int k, void *lock, int alone, int undone);

void bindtab_init(void) {
    _Static_assert(sizeof(struct TmpfsShare) <= TMPFS_SHARE_SIZE, "its room");
    void *p = mmap(NULL, TMPFS_SHARE_SIZE + BINDTAB_N * sizeof(struct BindTab),
                   PROT_READ | PROT_WRITE,
                   MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (p == MAP_FAILED) return;   /* keep the private fallback */
    g_tsh = p;
    g_tsh->tabs = 1;
    g_tabs = (struct BindTab *)(void *)((char *)p + TMPFS_SHARE_SIZE);
    g_ntabs = (int)BINDTAB_N;
    g_binds = g_tabs->e;
    g_nbinds = &g_tabs->n;
    g_bindseq = &g_tabs->nextseq;
}

/* A guest that asked for a mount namespace of its own (clone/unshare with
 * CLONE_NEWNS) gets a private copy of the table, one of the region's: its
 * own fork children keep sharing it -- a fork does not leave the namespace --
 * while its mounts, and the re-rooting bubblewrap does with them, stay
 * invisible to the rest of the session. Session-wide sharing is otherwise the
 * right default (the `mount` command runs as a child of the shell that must
 * see the result), so this is the one place it is broken.
 *
 * The table it had is deliberately left as it is: sibling threads may be
 * reading it through g_binds right now. `alone` says there are none.
 *
 * A mount taken off the table being copied must not live on in the copy only
 * because it was read just before: whoever took it off has looked at the
 * tables since and may have removed its directory. So each entry is looked at
 * again once its copy can be seen, and the copy taken back if it has gone. */
void bindtab_unshare(int alone) {
    int k = -1, undone = 0;
    void *lock = NULL;
    struct BindTab *t = bindtab_claim(&k, &lock);
    if (!t) return;                /* keep sharing rather than fail the guest */
    int n = __atomic_load_n(g_nbinds, __ATOMIC_SEQ_CST);
    if (n > BIND_MAX) n = BIND_MAX;
    /* A dead namespace's entries, if it had the table before. Who still reads
     * them here -- nobody lives by them -- is told by the slot's seqlock, which
     * goes on from where it was (bind_add). */
    for (int i = 0; i < BIND_MAX; i++)
        __atomic_store_n(&t->e[i].active, 0, __ATOMIC_SEQ_CST);
    for (int i = 0; i < n; i++) {
        struct Bind *e = &t->e[i];
        unsigned sq;
        __atomic_fetch_add(&e->lock, 1, __ATOMIC_RELAXED);   /* odd */
        __atomic_thread_fence(__ATOMIC_RELEASE);
        int got = bind_snap(i, NULL, e->guest, e->host, NULL, &sq, &e->hroot);
        if (got) {
            e->ro = __atomic_load_n(&g_binds[i].ro, __ATOMIC_SEQ_CST);
            e->locked = __atomic_load_n(&g_binds[i].locked, __ATOMIC_SEQ_CST);
            e->seq = sq;
        }
        __atomic_thread_fence(__ATOMIC_RELEASE);
        __atomic_fetch_add(&e->lock, 1, __ATOMIC_RELAXED);   /* even */
        if (!got) continue;
        tmpfs_hold_up("copy", e->host);
        __atomic_store_n(&e->active, 1, __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&g_binds[i].active, __ATOMIC_SEQ_CST) != 1 ||
            __atomic_load_n(&g_binds[i].seq, __ATOMIC_SEQ_CST) != sq) {
            __atomic_store_n(&e->active, 0, __ATOMIC_SEQ_CST);
            undone = 1;
        }
    }
    __atomic_store_n(&t->n, n, __ATOMIC_SEQ_CST);
    t->nextseq = __atomic_load_n(g_bindseq, __ATOMIC_SEQ_CST);
    g_binds = t->e;
    g_nbinds = &t->n;
    g_bindseq = &t->nextseq;
    bindtab_moved(k, lock, alone, undone);
}

/* --- tmpfs backing directories --------------------------------------------
 * An unprivileged process cannot mount a real tmpfs, but what a guest wants
 * from one is an empty, writable tree that hides whatever the mountpoint held
 * -- and a bind of a fresh host directory provides exactly that, with the
 * original reappearing on umount. bubblewrap builds its whole sandbox scaffold
 * in such a tmpfs, so this is what makes it (and flatpak-style helpers) run.
 *
 * The directories live under one per-invocation session directory. One that is
 * unmounted goes as soon as nobody uses it any more ("when a tmpfs goes",
 * below); the rest the session's last process removes, all of them at once;
 * and what a session killed before it could do that left behind is swept by
 * the next invocation, which can tell that it is over ("how long a tmpfs
 * lasts", next).
 * Backing store choice mirrors the IPC broker's fallback (proctab.c): real
 * tmpfs where the host has an ownerless one, app-writable dirs on Android. */
static const char *tmpfs_base(void) {
    const char *e;
    if (access("/dev/shm", W_OK) == 0) return "/dev/shm";
    if ((e = getenv("XDG_RUNTIME_DIR")) && *e && access(e, W_OK) == 0) return e;
    if ((e = getenv("TMPDIR")) && *e && access(e, W_OK) == 0) return e;
    if (access("/data/local/tmp", W_OK) == 0) return "/data/local/tmp";
    if (access("/tmp", W_OK) == 0) return "/tmp";
    return NULL;
}

/* Anonymous backing fd: a memfd where the host has one, else an unlinked temp
 * file from the writable-dir chain above. A host kernel below 3.17 (Android 7
 * devices run 3.x) has no memfd_create at all, and the internal users of one
 * -- the synthesized /proc views, the MAP_SHARED|MAP_ANONYMOUS backing --
 * silently degraded there: every synthesized /proc open fell through to the
 * HOST file, so a guest under --fake-id read the emulator's own Uid, mount
 * table and environment. The Bionic raw-syscall split mirrors proctab.c (the
 * wrapper is only declared on newer API levels; the number is on the Android
 * allow-list), and a seccomp-trapped call comes back ENOSYS through the
 * SIGSYS net, landing in the same fallback. The name is a debugging label,
 * exactly as it is for a memfd. */
int a64_anonfd(const char *name) {
    int fd;
#if defined(__BIONIC__) && defined(SYS_memfd_create)
    fd = (int)syscall(SYS_memfd_create, name, 1 /* MFD_CLOEXEC */);
#else
    fd = memfd_create(name, MFD_CLOEXEC);
#endif
    if (fd >= 0 || errno != ENOSYS) return fd;
    const char *base = tmpfs_base();
    if (!base) return -1;
    char p[PATH_MAX];
    snprintf(p, sizeof p, "%s/a64-%s.XXXXXX", base, name);
    fd = mkstemp(p);
    if (fd < 0) return -1;
    unlink(p);
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    return fd;
}

/* ...and an anonymous DIRECTORY, for a view that is one (sys_procfs.c, "a
 * zombie the host hides"): empty and unlinked, from the same writable-dir
 * chain, so no name reaches it, nothing can be made in it, and while it is
 * open its inode is no one else's -- which is how the view's table knows the
 * descriptor for its own (pf_find_locked). There is no memfd of a directory. */
int a64_anondir(void) {
    const char *base = tmpfs_base();
    if (!base) { errno = ENOENT; return -1; }
    char p[PATH_MAX];
    snprintf(p, sizeof p, "%s/a64-dir.XXXXXX", base);
    if (!mkdtemp(p)) return -1;
    int fd = open(p, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    int e = errno;
    rmdir(p);
    errno = e;
    return fd;
}

/* The memfd_create fallback tier's backing file (sys_misc.c): the plain
 * unlinked-file half of a64_anonfd, without the memfd attempt (the caller
 * only comes here once the host has answered ENOSYS or the tier is forced)
 * and with the guest's MFD_CLOEXEC choice instead of an unconditional one --
 * this fd IS the guest's fd, so its close-on-exec disposition is guest
 * policy, not ours. */
int a64_mfdfile(int cloexec) {
    const char *base = tmpfs_base();
    if (!base) return -1;
    char p[PATH_MAX];
    snprintf(p, sizeof p, "%s/a64-memfd.XXXXXX", base);
    int fd = mkstemp(p);
    if (fd < 0) return -1;
    unlink(p);
    /* A kernel memfd is mode 0777, and this stands in for one: mkstemp's 0600
     * would make it the one memfd a guest cannot execute (execve of
     * /proc/self/fd/N is how apk-tools runs its triggers, and execve checks
     * the mode). Nothing else can reach the file -- it is unlinked and lives
     * only on this fd. */
    fchmod(fd, 0777);
    if (cloexec) fcntl(fd, F_SETFD, FD_CLOEXEC);
    return fd;
}

/* How long a tmpfs lasts: unless it is unmounted, as long as the mount table
 * that shows it, which is until the last process of the session is gone (or of
 * the mount namespace whose table it is). The first one's death says
 * nothing -- a daemon outlives it and goes on using the mount -- and no process
 * can keep count of the others, since a SIGKILL takes one away without a word.
 * The kernel can: all the processes of a session hold one lock between them,
 * which the first takes before it forks (tmpfs_session_lock).
 *
 * It is a lock on one byte of /dev/zero, at an offset of the session's own, and
 * belongs to the open file rather than to a process (F_OFD_SETLK). What keeps
 * the file open is a mapping of it, not a descriptor, which would sit in the
 * guest's own table. A fork copies the mapping, a guest's execve leaves it
 * alone, and the lock is gone when the last process is, however it went.
 * Anybody can ask whether a session's byte is locked: a process on its way out,
 * to learn whether it was the last (tmpfs_session_leave), and the start of
 * another session, about every directory it finds (tmpfs_sweep_stale). The
 * bytes after it are the mount namespaces': the processes of the one that has
 * table k (bindtab_claim) hold the lock on the k-th in the same way.
 *
 * The directory's name says what to ask:
 *
 *   arm64emu-tmpfs.<uid>.<root pid>.<offset>.<device /dev/zero is on>
 *
 * the last two in hex. The device is there for containers that share a /dev/shm
 * and have device files of their own: neither can see the other's locks, so
 * neither may take them for free. A session that gets no such lock -- a kernel
 * before 3.15 has none -- is "arm64emu-tmpfs.<uid>.<root pid>" and is judged by
 * its first process alone. None of its processes can tell that it is the last,
 * so its directory is left for the next start, with what was not unmounted; and
 * none that a namespace is over, whose mounts stay until then as well. */
#ifndef F_OFD_GETLK
#define F_OFD_GETLK 36
#define F_OFD_SETLK 37
#endif

static struct {
    char name[80];        /* the session directory's */
    void *lock;           /* the mapping that keeps the lock */
    u64 at, dev;          /* the byte it is on, 0 if there is none; the device */
    int tab;              /* the mount table we live by: g_tabs[tab], -1 for one
                           * that is not there */
    void *tablock;        /* the mapping that keeps its lock, NULL for the
                           * session's */
} g_tmpfs;

/* Is byte `at` of /dev/zero locked? 1 or 0, or -1 when that cannot be told:
 * the /dev/zero here is not the one on `dev`, or its locks cannot be asked. */
static int tmpfs_lock_held(u64 at, u64 dev) {
    int fd = open("/dev/zero", O_RDONLY | O_CLOEXEC), r = -1;
    if (fd < 0) return -1;
    struct stat st;
    struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_SET,
                        .l_start = (off_t)at, .l_len = 1 };
    if (fstat(fd, &st) == 0 && (u64)st.st_dev == dev &&
        fcntl(fd, F_OFD_GETLK, &fl) == 0)
        r = fl.l_type != F_UNLCK;
    close(fd);
    return r;
}

/* Take the session's lock, in its first process and before there is a second
 * (main): the others come by it by being forked. Only a session with fake ids
 * can mount anything, so only one that has them takes it. */
void tmpfs_session_lock(struct Machine *m) {
    unsigned uid = (unsigned)getuid(), pid = (unsigned)getpid();
    snprintf(g_tmpfs.name, sizeof g_tmpfs.name, "arm64emu-tmpfs.%u.%u", uid, pid);
    const char *hold = getenv("ARM64EMU_TMPFS_DELAY");
    if (!hold || sscanf(hold, "%7[a-z]:%d", g_tmpfs_delay.step, &g_tmpfs_delay.ms) != 2 ||
        g_tmpfs_delay.ms < 0 || g_tmpfs_delay.ms > 10000)
        g_tmpfs_delay.ms = 0;
    if (!m->fake_id || getenv("ARM64EMU_TMPFS_FORCE_OLD")) return;
    int fd = open("/dev/zero", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    u64 at = m->shm_session & (~0ull >> 2);   /* the session's nonce, as an off_t */
    struct stat st;
    struct flock fl = { .l_type = F_RDLCK, .l_whence = SEEK_SET,
                        .l_start = (off_t)at, .l_len = 1 };
    void *p = MAP_FAILED;
    if (at && fstat(fd, &st) == 0 && fcntl(fd, F_OFD_SETLK, &fl) == 0)
        p = mmap(NULL, 1, PROT_NONE, MAP_PRIVATE, fd, 0);   /* a shared one is
                                          * of a file made for it, not of this */
    close(fd);
    if (p == MAP_FAILED) return;
    /* Asked, not assumed: a host that is an emulator itself may map a file and
     * not keep it open for that. */
    if (tmpfs_lock_held(at, (u64)st.st_dev) != 1) { munmap(p, 1); return; }
    g_tmpfs.lock = p;
    g_tmpfs.at = at;
    g_tmpfs.dev = (u64)st.st_dev;
    snprintf(g_tmpfs.name, sizeof g_tmpfs.name, "arm64emu-tmpfs.%u.%u.%llx.%llx",
             uid, pid, (unsigned long long)at, (unsigned long long)st.st_dev);
}

/* A process of ours that is no guest and may outlive them all (proctab.c's
 * broker) does not count. */
void tmpfs_session_forget(void) {
    if (g_tmpfs.lock) munmap(g_tmpfs.lock, 1);
    if (g_tmpfs.tablock) munmap(g_tmpfs.tablock, 1);
    g_tmpfs.lock = g_tmpfs.tablock = NULL;
}

/* A table for a mount namespace of its own (bindtab_unshare): *k its number,
 * *lock what keeps the lock on that number's byte. Nobody has to give one
 * back: a table is free when its byte is, and taking that lock, which no one
 * else can have then, is the claim. Without such locks there is no telling when
 * a namespace is over, and a table is handed out once. None left: one of the
 * namespace's own, which nobody else can look at, and so no tmpfs is removed
 * before the session's end any more. NULL if that cannot be had either. */
static struct BindTab *bindtab_claim(int *k, void **lock) {
    struct TmpfsShare *sh = g_tsh;
    if (g_ntabs > 1 && g_tmpfs.at) {
        int got = 0;
        fdwin_enter();   /* the lock's descriptor: ours, briefly (machine.h) */
        int fd = open("/dev/zero", O_RDWR | O_CLOEXEC);
        for (int i = 1; fd >= 0 && !got && i < g_ntabs; i++) {
            struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_SET,
                                .l_start = (off_t)(g_tmpfs.at + (u64)i), .l_len = 1 };
            if (fcntl(fd, F_OFD_SETLK, &fl) != 0) continue;
            void *p = mmap(NULL, 1, PROT_NONE, MAP_PRIVATE, fd, 0);
            if (p == MAP_FAILED) break;
            *lock = p;
            *k = got = i;
        }
        if (fd >= 0) close(fd);
        fdwin_leave();
        if (got) {
            u32 cur = __atomic_load_n(&sh->tabs, __ATOMIC_SEQ_CST);
            while ((u32)got >= cur &&
                   !__atomic_compare_exchange_n(&sh->tabs, &cur, (u32)got + 1, 1,
                                                __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
                ;
            return &g_tabs[got];
        }
    } else if (g_ntabs > 1 && __atomic_load_n(&sh->tabs, __ATOMIC_SEQ_CST) < (u32)g_ntabs) {
        u32 i = __atomic_fetch_add(&sh->tabs, 1, __ATOMIC_SEQ_CST);
        if (i < (u32)g_ntabs) { *k = (int)i; return &g_tabs[i]; }
    }
    void *p = mmap(NULL, sizeof(struct BindTab), PROT_READ | PROT_WRITE,
                   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return NULL;
    tmpfs_untracked();
    return p;
}

/* Recursively delete the entry `name` inside the already-open directory
 * `dirfd`. Everything is fd-relative and every open is O_NOFOLLOW, so no
 * component is ever followed as a symlink and none can be swapped for one
 * between the test and the use.
 *
 * That matters because these trees live in a directory anybody can create a
 * name in (/dev/shm, /tmp), and the stale sweep below deletes by a name it
 * read out of that directory: an opendir(path) that followed a planted
 * "arm64emu-tmpfs.<uid>.<dead pid>" symlink would have turned the sweep
 * into a recursive delete of whatever it pointed at. A non-directory -- that
 * symlink included -- is unlinked as a link and never entered, and a directory
 * this uid does not own is not one this emulator created, so it is left
 * alone.
 *
 * The rest goes whatever a guest made of it, as a kernel's tmpfs does. A
 * directory its owner may not read, or not change, is given those permissions
 * first: it used to be left, the session's directory with it, and found and
 * left again by every later start. And one RM_DEPTH down, each level being a
 * descriptor held here, is moved to the top, which is gone through again. */
#define RM_DEPTH 32
static int rm_dir_open(int dirfd, const char *name) {
    const int fl = O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    int fd = openat(dirfd, name, O_RDONLY | fl);
    if (fd >= 0 || errno != EACCES) return fd;
    int p = openat(dirfd, name, O_PATH | fl);
    if (p < 0) return -1;
    struct stat st;
    char link[40];
    snprintf(link, sizeof link, "%s/%d", self_fd_dir(), p);
    if (host_fstat(p, &st) == 0 && st.st_uid == getuid() && chmod(link, 0700) == 0)
        fd = openat(dirfd, name, O_RDONLY | fl);
    close(p);
    return fd;
}

static void rm_rf_at(int dirfd, const char *name, int depth, int top) {
    /* Moved to the top, by every thread that is at this: the others' only make
     * for a pass too many. And what those are called there. */
    static unsigned moved, named;
    int fd = rm_dir_open(dirfd, name);
    if (fd < 0) {
        /* Not a directory (or a symlink to one): drop the name itself. A real
         * directory cannot be lost this way -- unlinkat without AT_REMOVEDIR
         * answers EISDIR -- so nothing here can delete a tree it did not
         * manage to open and vet. */
        unlinkat(dirfd, name, 0);
        return;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_uid != getuid()) { close(fd); return; }
    if ((st.st_mode & S_IRWXU) != S_IRWXU) fchmod(fd, 0700);
    if (depth == RM_DEPTH) {
        char up[40];
        close(fd);
        snprintf(up, sizeof up, "deep.%d.%u", (int)getpid(),
                 __atomic_fetch_add(&named, 1, __ATOMIC_RELAXED));
        if (renameat(dirfd, name, top, up) == 0)
            __atomic_fetch_add(&moved, 1, __ATOMIC_RELAXED);
        return;
    }
    DIR *d = fdopendir(fd);
    if (!d) { close(fd); return; }
    if (!depth) top = fd;
    unsigned before;
    do {
        before = __atomic_load_n(&moved, __ATOMIC_RELAXED);
        rewinddir(d);
        struct dirent *de;
        while ((de = readdir(d))) {
            if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
            struct stat sst;
            if (fstatat(fd, de->d_name, &sst, AT_SYMLINK_NOFOLLOW) == 0 &&
                S_ISDIR(sst.st_mode))
                rm_rf_at(fd, de->d_name, depth + 1, top);
            else
                unlinkat(fd, de->d_name, 0);
        }
    } while (!depth && __atomic_load_n(&moved, __ATOMIC_RELAXED) != before);
    closedir(d);                       /* closes fd */
    unlinkat(dirfd, name, AT_REMOVEDIR);
}

/* The session's directory, opened without following a link and only if it is a
 * private one of ours: its base is world-writable, so "it exists" is not "we
 * made it". A descriptor, or -errno. Everything in it is reached relative to
 * that, so the name cannot be swapped for a symlink between the check and the
 * use. In a window (machine.h). */
static int tmpfs_sess_open(const char *base) {
    char sess[PATH_MAX];
    int r = snprintf(sess, sizeof sess, "%s/%s", base, g_tmpfs.name);
    if (r <= 0 || r >= PATH_MAX) return -ENAMETOOLONG;
    int sfd = open(sess, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) return -errno;
    struct stat st;
    r = fstat(sfd, &st) != 0 ? -errno :
        st.st_uid != getuid() || (st.st_mode & (S_IRWXG | S_IRWXO)) ? -EACCES : 0;
    if (r < 0) { close(sfd); return r; }
    return sfd;
}

/* Fresh empty directory to back one tmpfs mount. *hold receives a descriptor
 * on it, for the caller to give back (tmpfs_unhold) when the mount is in the
 * table. Until then it is what says that somebody wants the directory, which
 * comes by the name a collector looks at (tmpfs_collect) only once it is open:
 * it is made under another and renamed. */
int tmpfs_dir_new(char *host_out, int *hold) {
    char sess[PATH_MAX];
    const char *base = tmpfs_base();
    if (!base) return -EACCES;
    int r = snprintf(sess, sizeof sess, "%s/%s", base, g_tmpfs.name);
    if (r <= 0 || r >= PATH_MAX) return -ENAMETOOLONG;
    __atomic_store_n(&g_tsh->made, 1, __ATOMIC_SEQ_CST);
    /* EEXIST is the ordinary case -- a sibling process of this session got
     * here first. */
    if (mkdir(sess, 0700) != 0 && errno != EEXIST) return -errno;
    fdwin_enter();   /* the descriptors here: ours, briefly (machine.h) */
    int sfd = tmpfs_sess_open(base);
    if (sfd < 0) { fdwin_leave(); return sfd; }
    /* The counter is the session's, so a name is taken only where that is not
     * shared (bindtab_init) or the directory is an earlier session's, judged by
     * a pid that is ours now. */
    r = -ENOSPC;
    for (int tries = 0; tries < 4096; tries++) {
        char leaf[32], tmp[40];
        snprintf(leaf, sizeof leaf, "%d.%u", (int)getpid(),
                 __atomic_fetch_add(&g_tsh->seq, 1, __ATOMIC_RELAXED));
        snprintf(tmp, sizeof tmp, "new.%s", leaf);
        int n = snprintf(host_out, PATH_MAX, "%s/%s", sess, leaf);
        if (n <= 0 || n >= PATH_MAX) { r = -ENAMETOOLONG; break; }
        if (faccessat(sfd, leaf, F_OK, 0) == 0) continue;
        if (mkdirat(sfd, tmp, 0755) != 0) {
            if (errno == EEXIST) continue;
            r = -errno;
            break;
        }
        int fd = openat(sfd, tmp, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0 || renameat(sfd, tmp, sfd, leaf) != 0) {
            r = -errno;
            if (fd >= 0) close(fd);
            unlinkat(sfd, tmp, AT_REMOVEDIR);
            break;
        }
        *hold = fdheld_add(fd);
        r = 0;
        break;
    }
    close(sfd);
    fdwin_leave();
    return r;
}

/* When a tmpfs goes: as soon as it is mounted nowhere and nobody is in it. A
 * kernel refuses to unmount one that is in use, or, asked for MNT_DETACH, takes
 * it out of the tree and lets it go when the last use ends. Here the unmount
 * always succeeds, and the directory goes the second way: a program whose
 * working directory it was goes on working there. (It used to stay until the
 * session's end, whoever had unmounted it, and a long session that mounts and
 * unmounts, or runs one sandbox after another, kept every file of every one.)
 *
 * What counts as a use:
 *
 *   - a mount, in the table of any namespace that is not over: of the directory,
 *     or of something in it, which a `mount --bind` and a pivot_root make;
 *   - a descriptor or a working directory in it, of any process of the
 *     registry's: what /proc/<pid>/fd and cwd lead to. That includes the
 *     emulator's own descriptors, so a path being looked up is a use as well.
 *     Of those, one that lasts says when it is given up (fdheld_close); one that
 *     is there for an instant does not, and is waited out by looking again.
 *
 * Nobody counts them, since a SIGKILL takes a user away without a word. They
 * are looked for (tmpfs_collect) each time one may have been the last: an
 * unmount, and, while an unmounted directory is there (`owed`), a close, a
 * chdir, an execve or an exit that gives one up, and the reaping of a process
 * that died without a word. The end of a namespace is the unmount of all it had
 * mounted (bubblewrap's every mount goes that way). Of a sandbox that is killed
 * the process reaped is often not the last: that is a child of it, killed with
 * it, still dying by then and nobody's here to wait for. So the next few
 * children reaped, whatever they died of, are a reason to look as well.
 *
 * There is no lock to do it under -- a process that is stopped or killed would
 * keep it -- so a look can miss a use that changes its place meanwhile: a
 * directory opened by the name that is then unmounted, a descriptor that became
 * a working directory, or a child's. What is found unused counts only if
 * nothing of the kind happened from the look's beginning to its end: no use was
 * given up (`gen`, and `moving` while one is) and no process was born
 * (proctab_census). Or else it looks again. And whoever looks a name up sees by
 * `gen` whether an unmount came in between, and looks it up again
 * (path_resolve_pin), so that it has the tmpfs or what was under it, and no
 * name in a directory about to go.
 *
 * In doubt the directory stays, until the next look or the session's end: a
 * process that cannot be looked at, or was given no place in the registry, a
 * namespace whose table nobody can see. One use is not seen and not in doubt: a
 * directory's descriptor on its way through a socket, which its sender has
 * closed and nobody has received. */
struct TmpfsLeaf { char name[32]; u8 used, mounted; };
struct TmpfsScan { struct TmpfsLeaf *v; int n, any, unsure; };
enum { TMPFS_AGAIN, TMPFS_IN_USE, TMPFS_DONE };

static void tmpfs_split(void) { __atomic_store_n(&g_tsh->split, 1, __ATOMIC_SEQ_CST); }
void tmpfs_untracked(void) { __atomic_store_n(&g_tsh->untracked, 1, __ATOMIC_SEQ_CST); }

/* A process is gone without having said so itself: a look at this reap and at
 * the next two. Memory alone: the capture handler reaps too. */
void tmpfs_mute_death(void) { __atomic_store_n(&g_tsh->mute, 3, __ATOMIC_SEQ_CST); }

/* The tmpfs of this session that the host's `path` is in, or is: where its
 * name begins in it, and how long that is. NULL: in none. By the session's
 * name and not by the base's, which /proc spells without the links in it. */
static const char *tmpfs_leaf_of(const char *path, size_t *len) {
    size_t sl = strlen(g_tmpfs.name);
    for (const char *p = path; sl && (p = strstr(p, g_tmpfs.name)); p += sl)
        if (p > path && p[-1] == '/' && p[sl] == '/' &&
            p[sl + 1] >= '0' && p[sl + 1] <= '9') {
            *len = strspn(p + sl + 1, "0123456789.");
            return p + sl + 1;
        }
    return NULL;
}

/* See g_tmpfs_delay. `host`: the file the step is about, NULL for a step that
 * is about them all. */
static void tmpfs_hold_up(const char *step, const char *host) {
    size_t l;
    int ms = g_tmpfs_delay.ms;
    if (!ms || strcmp(step, g_tmpfs_delay.step) || (host && !tmpfs_leaf_of(host, &l)))
        return;
    struct timespec t = { ms / 1000, ms % 1000 * 1000000L };
    while (nanosleep(&t, &t) != 0 && errno == EINTR) ;
}

static void tmpfs_mark(struct TmpfsScan *s, const char *path, int mounted) {
    size_t l;
    const char *nm = tmpfs_leaf_of(path, &l);
    if (!nm) return;
    s->any = 1;
    for (int i = 0; i < s->n; i++)
        if (strlen(s->v[i].name) == l && !memcmp(s->v[i].name, nm, l)) {
            if (mounted) s->v[i].mounted = 1;
            else s->v[i].used = 1;
            return;
        }
}

static void tmpfs_scan_link(struct TmpfsScan *s, int dfd, const char *name) {
    char buf[PATH_MAX];
    ssize_t n = readlinkat(dfd, name, buf, sizeof buf - 1);
    if (n < 0) {
        if (errno == EACCES || errno == EPERM) s->unsure = 1;   /* not: closed */
        return;
    }
    buf[n] = 0;
    tmpfs_mark(s, buf, 0);
}

static void tmpfs_scan_fds(struct TmpfsScan *s, const char *dir) {
    fdwin_enter();   /* the listing's descriptor: ours, briefly (machine.h) */
    DIR *d = opendir(dir);
    if (!d) s->unsure |= errno != ENOENT && errno != ESRCH;   /* but: gone */
    else {
        struct dirent *de;
        while ((de = readdir(d)))
            if (de->d_name[0] != '.') tmpfs_scan_link(s, dirfd(d), de->d_name);
        closedir(d);
    }
    fdwin_leave();
}

/* What the process `proc` ("/proc/<pid>", "/proc/self") has in them. */
static void tmpfs_scan_proc(struct TmpfsScan *s, const char *proc) {
    char p[80];
    snprintf(p, sizeof p, "%s/fd", proc);
    tmpfs_scan_fds(s, p);
    snprintf(p, sizeof p, "%s/cwd", proc);
    tmpfs_scan_link(s, AT_FDCWD, p);
    if (!__atomic_load_n(&g_tsh->split, __ATOMIC_SEQ_CST)) return;
    snprintf(p, sizeof p, "%s/task", proc);
    fdwin_enter();
    DIR *d = opendir(p);
    if (!d) s->unsure |= errno != ENOENT && errno != ESRCH;
    else {
        struct dirent *de;
        while ((de = readdir(d))) {
            if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
            snprintf(p, sizeof p, "%.24s/task/%.16s/fd", proc, de->d_name);
            tmpfs_scan_fds(s, p);
        }
        closedir(d);
    }
    fdwin_leave();
}

/* Is the namespace over that has table `k`? */
static int bindtab_over(int k) {
    if (k <= 0 || !g_tmpfs.at) return 0;
    fdwin_enter();
    int r = tmpfs_lock_held(g_tmpfs.at + (u64)k, g_tmpfs.dev) == 0;
    fdwin_leave();
    return r;
}

/* The directories there are, by name. */
static void tmpfs_scan_list(struct TmpfsScan *s, const char *base) {
    fdwin_enter();
    int sfd = tmpfs_sess_open(base);
    DIR *d = sfd >= 0 ? fdopendir(sfd) : NULL;
    if (!d) {
        if (sfd != -ENOENT) s->unsure = 1;
        if (sfd >= 0) close(sfd);
        fdwin_leave();
        return;
    }
    struct dirent *de;
    int cap = 0;
    while ((de = readdir(d))) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9' ||
            strlen(de->d_name) >= sizeof s->v->name) continue;
        if (s->n == cap) {
            int nc = cap ? cap * 2 : 16;
            struct TmpfsLeaf *nv = realloc(s->v, (size_t)nc * sizeof *nv);
            if (!nv) { s->unsure = 1; break; }
            s->v = nv;
            cap = nc;
        }
        memset(&s->v[s->n], 0, sizeof *s->v);
        strcpy(s->v[s->n++].name, de->d_name);
    }
    closedir(d);   /* closes sfd */
    fdwin_leave();
}

/* One look at all of it, in the one order that will do -- the directories,
 * then who is in them, then where they are mounted: a mount is made with its
 * source open, and that closed when it is in the table. */
static int tmpfs_collect(const char *base) {
    struct TmpfsShare *sh = g_tsh;
    struct TmpfsScan s = { 0 };
    int born = 0, r = TMPFS_DONE;
    u32 gen = __atomic_load_n(&sh->gen, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&sh->moving, __ATOMIC_SEQ_CST)) return TMPFS_AGAIN;
    u64 census = proctab_census(&born);
    if (born) return TMPFS_AGAIN;
    tmpfs_scan_list(&s, base);
    if (!s.n) goto out;
    for (int i = 0, n = proctab_slots(); i < n; i++) {
        char proc[32];
        s32 pid = proctab_running_at(i);
        if (!pid) continue;
        snprintf(proc, sizeof proc, "/proc/%d", (int)pid);
        tmpfs_hold_up("look", NULL);
        int unsure = s.unsure;
        s.unsure = 0;
        tmpfs_scan_proc(&s, proc);
        /* One killed that nobody has waited for has nothing, which the host
         * says by refusing to show it. */
        s.unsure = unsure || (s.unsure && !proctab_zombie(pid));
    }
    tmpfs_hold_up("look", NULL);
    u32 tabs = __atomic_load_n(&sh->tabs, __ATOMIC_SEQ_CST);
    for (int k = 0; k < g_ntabs && (u32)k < tabs; k++) {
        if (bindtab_over(k)) continue;
        for (int i = 0; i < BIND_MAX; i++) {
            char host[PATH_MAX];
            if (bind_snap_in(&g_tabs[k].e[i], NULL, NULL, host, NULL, NULL, NULL))
                tmpfs_mark(&s, host, 1);
        }
    }
    if (proctab_census(&born) != census || born ||
        __atomic_load_n(&sh->moving, __ATOMIC_SEQ_CST) ||
        __atomic_load_n(&sh->gen, __ATOMIC_SEQ_CST) != gen) {
        r = TMPFS_AGAIN;
        goto out;
    }
    for (int i = 0; i < s.n; i++) {
        if (s.v[i].mounted) continue;
        if (s.v[i].used || s.unsure) { r = TMPFS_IN_USE; continue; }
        fdwin_enter();
        int sfd = tmpfs_sess_open(base);
        if (sfd >= 0) { rm_rf_at(sfd, s.v[i].name, 0, -1); close(sfd); }
        fdwin_leave();
    }
out:
    if (s.unsure) r = TMPFS_IN_USE;
    free(s.v);
    return r;
}

/* Remove what is unmounted and unused. Whatever cannot go yet is owed: said
 * before the look, so that who gives one up during it says so, and taken back
 * if nothing is left and nobody began another look since. */
static void tmpfs_reclaim(void) {
    struct TmpfsShare *sh = g_tsh;
    const char *base = tmpfs_base();
    if (!base || !__atomic_load_n(&sh->made, __ATOMIC_SEQ_CST) ||
        __atomic_load_n(&sh->untracked, __ATOMIC_SEQ_CST) || !proctab_slots())
        return;
    u32 v;
    do v = __atomic_add_fetch(&sh->owed, 1, __ATOMIC_SEQ_CST); while (!v);
    for (int t = 0, used = 0; t < 50; t++) {
        int r = tmpfs_collect(base);
        if (r == TMPFS_DONE) {
            __atomic_compare_exchange_n(&sh->owed, &v, 0, 0, __ATOMIC_SEQ_CST,
                                        __ATOMIC_SEQ_CST);
            return;
        }
        if (r == TMPFS_IN_USE && ++used == 3) return;
        nanosleep(&(struct timespec){ 0, 200000 }, NULL);
    }
}

void tmpfs_settle(void) {
    u32 v = __atomic_load_n(&g_tsh->mute, __ATOMIC_SEQ_CST);
    /* Lost to another one: that looks, or a death since has it looked for. */
    if (v && __atomic_compare_exchange_n(&g_tsh->mute, &v, v - 1, 0, __ATOMIC_SEQ_CST,
                                         __ATOMIC_SEQ_CST))
        tmpfs_reclaim();
}

/* A use given up, between these two. */
static void tmpfs_move_begin(void) {
    __atomic_add_fetch(&g_tsh->moving, 1, __ATOMIC_SEQ_CST);
}
static void tmpfs_move_end(void) {
    __atomic_add_fetch(&g_tsh->gen, 1, __ATOMIC_SEQ_CST);
    __atomic_sub_fetch(&g_tsh->moving, 1, __ATOMIC_SEQ_CST);
}

enum { LETGO_NOT_OWED, LETGO_ELSEWHERE, LETGO_OURS };
int tmpfs_letgo(int fd) {
    if (!__atomic_load_n(&g_tsh->owed, __ATOMIC_SEQ_CST)) return LETGO_NOT_OWED;
    struct TmpfsScan s = { 0 };
    if (fd == TMPFS_LETGO_ALL) tmpfs_scan_proc(&s, "/proc/self");
    else if (fd == TMPFS_LETGO_CWD) tmpfs_scan_link(&s, AT_FDCWD, "/proc/self/cwd");
    else {
        char link[64];
        snprintf(link, sizeof link, "%s/%d", self_fd_dir(), fd);
        tmpfs_scan_link(&s, AT_FDCWD, link);
    }
    if (!s.any) return LETGO_ELSEWHERE;
    tmpfs_move_begin();
    return LETGO_OURS;
}
void tmpfs_letgone(int was) {
    if (was == LETGO_OURS) tmpfs_move_end();
    else if (was == LETGO_ELSEWHERE) return;
    /* Not owed a moment ago: a look that began since may have seen it. */
    else if (!__atomic_load_n(&g_tsh->owed, __ATOMIC_SEQ_CST)) return;
    tmpfs_reclaim();
}

unsigned tmpfs_gen(void) { return __atomic_load_n(&g_tsh->gen, __ATOMIC_SEQ_CST); }

int tmpfs_hold(const char *host, unsigned gen, int *hold) {
    size_t l;
    *hold = -1;
    if (!tmpfs_leaf_of(host, &l)) return 0;
    fdwin_enter();
    int fd = open(host, O_PATH | O_NOFOLLOW | O_CLOEXEC), e = errno;
    if (fd >= 0) fdheld_add(fd);
    fdwin_leave();
    if (tmpfs_gen() != gen) { fdheld_close(fd); return -EAGAIN; }
    if (fd < 0) return -e;
    *hold = fd;
    return 0;
}
void tmpfs_unhold(int hold, int unused) {
    if (hold < 0) return;
    fdheld_close(hold);
    if (unused || __atomic_load_n(&g_tsh->owed, __ATOMIC_SEQ_CST)) tmpfs_reclaim();
}

/* We live by another table now (bindtab_unshare), `undone` if a mount was
 * taken back from it. The one before is let go of, unless a sibling thread may
 * be reading it yet: then it is ours as long as we are. */
static void bindtab_moved(int k, void *lock, int alone, int undone) {
    int was = g_tmpfs.tab;
    void *waslock = g_tmpfs.tablock;
    g_tmpfs.tab = k;
    g_tmpfs.tablock = lock;
    if (waslock && alone) {
        munmap(waslock, 1);
        undone |= bindtab_over(was);
    }
    if (undone) tmpfs_reclaim();
}

/* The last thing a process does before it ends: let go of the session's lock
 * and, if nobody else has it, remove the session's directory; if somebody has,
 * only what this process was the last to use ("when a tmpfs goes") -- the
 * mounts of a namespace it was the last of, and what it has open or is in. It
 * has them yet, but the registry has it down for one that has ended, which no
 * look goes by.
 *
 * No child may come of this process any more. A sibling thread's fork would
 * make one that does not hold the lock, and it may do so after this has found
 * that nobody does. So the window opened here (machine.h), which a fork waits
 * for, is never closed; and since the thread that waits has every lock of the
 * emulator's by then, nothing that takes one may come after this. */
void tmpfs_session_leave(void) {
    if (!__atomic_load_n(&g_tsh->made, __ATOMIC_SEQ_CST)) return;
    int last = 0;
    if (__atomic_load_n(&g_tsh->owed, __ATOMIC_SEQ_CST)) {
        struct TmpfsScan s = { 0 };
        tmpfs_scan_proc(&s, "/proc/self");
        last = s.any;
    }
    if (g_tmpfs.at) {
        fdwin_enter();
        void *lock = __atomic_exchange_n(&g_tmpfs.lock, NULL, __ATOMIC_ACQ_REL);
        while (!lock) pause();   /* a sibling is ending the process, and is at it */
        munmap(lock, 1);
        if (tmpfs_lock_held(g_tmpfs.at, g_tmpfs.dev) == 0) {
            const char *base = tmpfs_base();
            int bfd = base ? open(base, O_RDONLY | O_DIRECTORY | O_CLOEXEC) : -1;
            if (bfd < 0) return;
            rm_rf_at(bfd, g_tmpfs.name, 0, -1);
            close(bfd);
            return;
        }
        if (g_tmpfs.tablock) {
            munmap(g_tmpfs.tablock, 1);
            last |= bindtab_over(g_tmpfs.tab);
        }
    }
    if (last) tmpfs_reclaim();
}

/* Is the session over whose directory is named "arm64emu-tmpfs.<uid>." and
 * then `s`? Only a yes that is certain is one: the cost of a wrong no is a
 * stale tree, that of a wrong yes a running session's files. */
static int tmpfs_session_over(const char *s) {
    unsigned long long at, dev;
    int end = 0;
    if (sscanf(s, "%*u.%llx.%llx%n", &at, &dev, &end) == 2 && !s[end])
        return tmpfs_lock_held(at, dev) == 0;
    /* A pid and nothing more: a session without a lock. (Or one of an older
     * version, whose number was meant for a pid and was none: no process has
     * it.) A pid that a live process has by now is left alone. */
    char *e;
    unsigned long pid = strtoul(s, &e, 10);
    if (e == s || *e || !pid || pid > INT_MAX || pid == (unsigned long)getpid())
        return 0;
    return kill((pid_t)pid, 0) != 0 && errno == ESRCH;
}

/* Sweep the directories of sessions that ended without removing them: killed
 * to the last process, crashed, or without a lock to tell which was the last. */
void tmpfs_sweep_stale(void) {
    const char *base = tmpfs_base();
    if (!base) return;
    DIR *d = opendir(base);
    if (!d) return;
    char pre[64];
    int pl = snprintf(pre, sizeof pre, "arm64emu-tmpfs.%u.", (unsigned)getuid());
    struct dirent *de;
    while ((de = readdir(d)))
        if (pl > 0 && !strncmp(de->d_name, pre, (size_t)pl) &&
            tmpfs_session_over(de->d_name + pl))
            rm_rf_at(dirfd(d), de->d_name, 0, -1);
    closedir(d);
}

/* -bind forward map: longest guest-prefix match on the canonical guest path.
 * Fills host_out with the bound host path and returns 1; 0 if no bind applies;
 * a negative errno if one does but its host path cannot be formed. That third
 * answer has to stay distinct from "no bind": folding it into 0 sent the
 * caller on to resolve the very same guest path under the rootfs instead, so a
 * path only just too long for its bind was answered out of a different tree
 * altogether -- the wrong file where one happened to be there, and the wrong
 * errno where none was, never the ENAMETOOLONG a kernel gives.
 * Takes precedence over special zones and the rootfs prefix (see path_resolve),
 * so a bound subtree is served from its real host location. */
/* Consistent read of one slot. Gating on `active` alone is not enough: umount
 * frees a slot and the next mount is handed the same one, rewriting both paths
 * in place, so a reader could walk a string a strcpy is halfway through, or --
 * worse, because it looks like an answer -- match a stale guest prefix and then
 * join it onto the fresh host directory that replaced it, resolving a guest
 * path into a host subtree it was never mounted at. The per-slot seqlock (odd
 * while a writer holds the slot, bumped twice per claim and never reset) makes
 * a free-and-refill visible to any reader that straddles it.
 *
 * `pfx`, when non-NULL, is a canonical guest path the slot's mount point has to
 * be a path prefix of; a slot that fails that test is reported as a miss with
 * nothing copied. That test needs no seqlock validation of its own -- reading
 * torn bytes at all means a writer is re-claiming the slot, so skipping a mount
 * that is being taken away is as legitimate an outcome as skipping one taken
 * away a moment sooner -- and it is what keeps the resolver's cost at a length
 * and a compare per slot, the same two operations it did before. A MATCH is
 * what must be proved consistent, because it decides where the path lands.
 *
 * Either output may be NULL; both must be PATH_MAX. Only as far as each path
 * actually goes is copied. glen_out receives the mount point's length, which
 * is what the caller strips off the guest path. Returns 1 on a consistent live
 * snapshot, 0 otherwise -- and a mount a concurrent umount removes under the
 * reader is exactly as legitimate an outcome as one removed just before it. */
static int bind_snap_in(const struct Bind *e, const char *pfx, char *guest_out,
                        char *host_out, size_t *glen_out, unsigned *seq_out,
                        unsigned *hroot_out) {
    for (int tries = 0; tries < 64; tries++) {
        if (__atomic_load_n(&e->active, __ATOMIC_SEQ_CST) != 1) return 0;
        unsigned l1 = __atomic_load_n(&e->lock, __ATOMIC_RELAXED);
        if (l1 & 1) continue;                       /* a writer holds the slot */
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        /* Bounded: a half-written string need not carry a terminator at all. */
        size_t gl = strnlen(e->guest, PATH_MAX);
        if (gl >= PATH_MAX) continue;
        if (pfx && (strncmp(pfx, e->guest, gl) ||
                    (pfx[gl] != 0 && pfx[gl] != '/')))   /* '/' boundary */
            return 0;
        size_t hl = 0;
        if (host_out) {
            hl = strnlen(e->host, PATH_MAX);
            if (hl >= PATH_MAX) continue;
            memcpy(host_out, e->host, hl + 1);
        }
        if (guest_out) memcpy(guest_out, e->guest, gl + 1);
        unsigned sq = __atomic_load_n(&e->seq, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&e->lock, __ATOMIC_RELAXED) != l1) continue;
        if (__atomic_load_n(&e->active, __ATOMIC_SEQ_CST) != 1) return 0;
        if (glen_out) *glen_out = gl;
        if (seq_out)  *seq_out = sq;
        if (hroot_out) {
            unsigned hr = __atomic_load_n(&e->hroot, __ATOMIC_RELAXED);
            *hroot_out = hr <= hl ? hr : (unsigned)hl;
        }
        return 1;
    }
    return 0;
}

/* ...slot i of our own table. */
static int bind_snap(int i, const char *pfx, char *guest_out, char *host_out,
                     size_t *glen_out, unsigned *seq_out, unsigned *hroot_out) {
    return bind_snap_in(&g_binds[i], pfx, guest_out, host_out, glen_out, seq_out,
                        hroot_out);
}

/* The selection: the slot whose mount point covers `canon`, -1 for none. The
 * winner's host path (staged into host_out, >= PATH_MAX), mount-point length
 * and host-owned root come out through the optional pointers. */
static int bind_best(const char *canon, char *host_out, size_t *glen_out,
                     unsigned *hroot_out) {
    char host[PATH_MAX];
    int best = -1;
    size_t bestlen = 0;
    unsigned bestseq = 0;
    int n = __atomic_load_n(g_nbinds, __ATOMIC_SEQ_CST);
    unsigned besthr = 0;
    for (int i = 0; i < n; i++) {
        size_t gl;
        unsigned sq, hr;
        if (!bind_snap(i, canon, NULL, host_out ? host : NULL, &gl, &sq, &hr)) continue;
        /* Longest prefix wins; on a tie the *topmost* (latest) mount does, as
         * on a real mount stack -- pivot_root's second step deliberately mounts
         * the old root over the new one and then detaches it again. */
        if (best < 0 || gl > bestlen || (gl == bestlen && sq > bestseq)) {
            best = i; bestlen = gl; bestseq = sq; besthr = hr;
            if (host_out) memcpy(host_out, host, strlen(host) + 1);   /* stage the winner */
        }
    }
    if (glen_out) *glen_out = bestlen;
    if (hroot_out) *hroot_out = besthr;
    return best;
}

static int bind_match(struct Machine *m, const char *canon, char *host_out,
                     size_t *hroot) {
    (void)m;
    size_t bestlen;
    unsigned besthr;
    int best = bind_best(canon, host_out, &bestlen, &besthr);
    if (best < 0) return 0;
    if (hroot) *hroot = besthr;   /* how much of the mount's root is host-owned */
    int r = join_host(host_out, canon + bestlen, host_out);   /* appends in place */
    return r < 0 ? r : 1;
}

int bind_slot_of_canon(const char *canon) {
    return bind_best(canon, NULL, NULL, NULL);
}

int path_mount_point(struct Machine *m, const char *canon, char *dir) {
    size_t gl;
    if (!canon[0] || !canon[1] || bind_best(canon, NULL, &gl, NULL) < 0 || canon[gl])
        return 0;
    char up[PATH_MAX];
    strcpy(up, canon);
    canon_pop(up);
    return canon_to_host(m, up, dir, NULL, NULL) == 0;
}

/* Reverse of bind_match: a host path back to its guest view. See machine.h. */
int bind_of_host(const struct Machine *m, const char *hostpath, char *guest_out) {
    char guest[PATH_MAX], host[PATH_MAX];
    char bguest[PATH_MAX];             /* the winning slot's guest mount point */
    int best = -1;
    size_t bestlen = 0;
    unsigned bestseq = 0;
    int n = __atomic_load_n(g_nbinds, __ATOMIC_SEQ_CST);
    for (int i = 0; i < n; i++) {
        unsigned sq;
        if (!bind_snap(i, NULL, guest, host, NULL, &sq, NULL)) continue;
        size_t hl = strlen(host);
        if (strncmp(hostpath, host, hl)) continue;
        if (hostpath[hl] != 0 && hostpath[hl] != '/') continue;
        /* Topmost on a tie, as in bind_match: an fd held across a pivot_root
         * names the mount now covering that host directory. */
        if (best < 0 || hl > bestlen || (hl == bestlen && sq > bestseq)) {
            best = i; bestlen = hl; bestseq = sq;
            memcpy(bguest, guest, strlen(guest) + 1);
        }
    }
    if (best < 0) return -1;
    /* A rootfs inside a bound directory -- one under $PREFIX/tmp in Termux,
     * whose programs need $PREFIX bound -- is reached by its own mount, "/",
     * and by the bind's: the nearer of the two is the one that names the path. */
    size_t rl = strlen(m->rootfs);
    if (rl > 1 && rl > bestlen && !strncmp(hostpath, m->rootfs, rl) &&
        (hostpath[rl] == 0 || hostpath[rl] == '/')) return -1;
    if (guest_out) {
        const char *rem = hostpath + bestlen;
        size_t gl = strlen(bguest), rl = strlen(rem);
        if (gl + rl + 1 > PATH_MAX) return -1;
        memcpy(guest_out, bguest, gl);
        memcpy(guest_out + gl, rem, rl + 1);
    }
    return best;
}

/* Runtime bind-table mutation (machine.h). Lock-free: a slot is claimed by
 * CAS'ing active 0 -> -1, filled, then published with a store to 1; readers
 * (bind_match/bind_of_host above) skip anything not observed as 1. */
int bind_add(struct Machine *m, const char *guest_canon, const char *host,
             unsigned hroot, int ro, int locked) {
    (void)m;
    if (strlen(guest_canon) + 1 > PATH_MAX || strlen(host) + 1 > PATH_MAX)
        return -ENAMETOOLONG;
    tmpfs_hold_up("mount", host);
    for (int i = 0; i < BIND_MAX; i++) {
        int expect = 0;
        if (!__atomic_compare_exchange_n(&g_binds[i].active, &expect, -1,
                                         0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
            continue;                       /* slot live or mid-claim */
        /* The slot is ours (active == -1 keeps every other writer out), so the
         * seqlock needs no atomicity between writers -- only the odd/even
         * bracket readers straddle. fetch_add rather than a reset: it has to
         * keep increasing, or a reader whose two samples land either side of a
         * whole free-and-refill would see the same value twice and accept the
         * torn read it was there to catch. A writer killed inside the bracket
         * leaves the slot odd *and* mid-claim, so no reader can reach it and
         * no later mount can take it -- one leaked slot, not a stuck reader. */
        __atomic_fetch_add(&g_binds[i].lock, 1, __ATOMIC_RELAXED);   /* odd */
        __atomic_thread_fence(__ATOMIC_RELEASE);
        strcpy(g_binds[i].guest, guest_canon);
        strcpy(g_binds[i].host, host);
        g_binds[i].hroot = hroot;
        g_binds[i].ro = ro;
        g_binds[i].locked = locked;
        g_binds[i].seq = __atomic_fetch_add(g_bindseq, 1, __ATOMIC_SEQ_CST) + 1;
        __atomic_thread_fence(__ATOMIC_RELEASE);
        __atomic_fetch_add(&g_binds[i].lock, 1, __ATOMIC_RELAXED);   /* even */
        __atomic_store_n(&g_binds[i].active, 1, __ATOMIC_SEQ_CST);   /* publish */
        /* Raise the high-water bound so readers scan this slot (retry against a
         * concurrent raise; a bound already past i+1 leaves the loop at once). */
        int cur = __atomic_load_n(g_nbinds, __ATOMIC_SEQ_CST);
        while (i >= cur &&
               !__atomic_compare_exchange_n(g_nbinds, &cur, i + 1,
                                            1, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
            ;
        return i;
    }
    return -ENOMEM;
}

/* Find the topmost live bind mounted at exactly guest_canon (highest stack
 * position -- not slot index, which a freed-and-reused slot would scramble). */
static int bind_top_at(const char *guest_canon) {
    int n = __atomic_load_n(g_nbinds, __ATOMIC_SEQ_CST), best = -1;
    size_t want = strlen(guest_canon);
    unsigned bestseq = 0;
    for (int i = 0; i < n; i++) {
        size_t gl;
        unsigned sq;
        /* Prefix test plus equal length is the exact match. */
        if (!bind_snap(i, guest_canon, NULL, NULL, &gl, &sq, NULL) || gl != want) continue;
        if (best < 0 || sq > bestseq) { best = i; bestseq = sq; }
    }
    return best;
}

int bind_remount(struct Machine *m, const char *guest_canon, int ro) {
    (void)m;
    int i = bind_top_at(guest_canon);
    if (i < 0) return -EINVAL;
    /* can_change_locked_flags: a read-only flag locked by a more privileged
     * namespace stays set. Setting it on a locked read-write mount is fine,
     * and so is clearing it again then -- the lock is on the flag as it was
     * when inherited, not on the mount. */
    if (!ro && (__atomic_load_n(&g_binds[i].locked, __ATOMIC_SEQ_CST) & BIND_LOCK_RO))
        return -EPERM;
    __atomic_store_n(&g_binds[i].ro, ro, __ATOMIC_SEQ_CST);
    return 0;
}

int bind_remove(struct Machine *m, const char *guest_canon) {
    (void)m;
    int i = bind_top_at(guest_canon);
    if (i < 0) return -EINVAL;
    /* do_umount: MNT_LOCKED is EINVAL, detach or not. */
    if (__atomic_load_n(&g_binds[i].locked, __ATOMIC_SEQ_CST) & BIND_LOCKED)
        return -EINVAL;
    /* A tmpfs, or something in one: what may have been its last use. */
    char host[PATH_MAX];
    size_t l;
    int tmpfs = bind_snap(i, NULL, NULL, host, NULL, NULL, NULL) &&
                tmpfs_leaf_of(host, &l) != NULL;
    if (tmpfs) tmpfs_move_begin();
    int expect = 1;                         /* lose a race with a concurrent umount */
    int ok = __atomic_compare_exchange_n(&g_binds[i].active, &expect, 0,
                                         0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    if (tmpfs) { tmpfs_move_end(); tmpfs_reclaim(); }
    return ok ? 0 : -EINVAL;
}

/* Canonical guest path -> host path: a bind wins, then the special zones, then
 * the rootfs prefix. A bind whose target lands back inside the rootfs is
 * re-checked against the zones with its *rootfs-relative* path: after a
 * pivot_root the guest reaches its old root through such a bind (bubblewrap
 * looks at /oldroot/proc/self/fd/N), and /proc has to stay /proc wherever the
 * tree it belongs to is mounted -- the rootfs's own /proc is an empty
 * mountpoint directory, so nothing is shadowed by this. */
/* How much of a mapped host path is host-owned and therefore trusted: the
 * rootfs directory itself, a --bind's source, or a special zone's root. The
 * guest can rewrite nothing at or above it (those directories live outside the
 * containment area), so that prefix may be opened by NAME; everything below it
 * is guest-writable and must be walked one component at a time (path_pin).
 * 0 means "do not pin at all" -- the host /proc zone, where the magic links
 * are the point and no guest-writable symlink exists. */
static size_t host_trusted_root(struct Machine *m, const char *host, size_t bindroot) {
    if (proc_zone_path(host)) return 0;              /* magic links: never pin */
    size_t rl = strlen(m->rootfs);
    /* Anything under the rootfs is guest-writable from the rootfs down, mount
     * or no mount: a guest `mount --bind` names its source with a guest path,
     * every component of which it can rename. */
    if (rl && !strncmp(host, m->rootfs, rl) && (host[rl] == '/' || host[rl] == 0))
        return rl;
    if (bindroot) return bindroot;                   /* the mount's host-owned root */
    if (!strncmp(host, "/dev/", 5)) return 4;        /* the host's own /dev */
    return rl ? rl : 1;                              /* rootfs "/": the host root */
}

/* `rootlen` (optional) receives that trusted prefix length for the path this
 * produced -- see host_trusted_root. `plain` (optional) is set to 1 only when
 * the mapping is the bare rootfs prefix: no --bind matched and no special zone
 * applied, which is what the optimistic walk (path_walk's fast mode) requires
 * before it may trust a resolution it did not verify component by component. */
static int canon_to_host(struct Machine *m, const char *canon, char *host_out,
                         size_t *rootlen, int *plain) {
    size_t bindroot = 0;
    if (plain) *plain = 0;
    int b = bind_match(m, canon, host_out, &bindroot);
    if (b < 0) return b;               /* bound, but the host path will not fit */
    if (b) {
        size_t rl = strlen(m->rootfs);
        if (rl && !strncmp(host_out, m->rootfs, rl) &&
            (host_out[rl] == '/' || host_out[rl] == 0)) {
            char rel[PATH_MAX], zone[PATH_MAX];
            const char *tail = host_out[rl] ? host_out + rl : "/";
            if (strlen(tail) < PATH_MAX) {
                strcpy(rel, tail);
                if (special_host_path(m, rel, zone)) {
                    strcpy(host_out, zone);
                    bindroot = 0;      /* the zone's root now governs, not the bind */
                }
            }
        }
        if (rootlen) *rootlen = host_trusted_root(m, host_out, bindroot);
        return 0;
    }
    if (special_host_path(m, canon, host_out)) {
        if (rootlen) *rootlen = host_trusted_root(m, host_out, 0);
        return 0;
    }
    int r = to_host(m, canon, host_out);
    if (rootlen) *rootlen = host_trusted_root(m, host_out, 0);
    if (plain && r == 0) *plain = 1;         /* the bare rootfs prefix */
    return r;
}



/* Read side for consumers outside path.c (host_ro in sys_file.c, put_mounts in
 * sys_procfs.c). See machine.h. */
int bind_ro(int i) {
    if (i < 0 || i >= BIND_MAX) return 0;
    if (__atomic_load_n(&g_binds[i].active, __ATOMIC_SEQ_CST) != 1) return 0;
    return __atomic_load_n(&g_binds[i].ro, __ATOMIC_SEQ_CST);
}

int bind_locked(int i) {
    if (i < 0 || i >= BIND_MAX) return 0;
    if (__atomic_load_n(&g_binds[i].active, __ATOMIC_SEQ_CST) != 1) return 0;
    return __atomic_load_n(&g_binds[i].locked, __ATOMIC_SEQ_CST);
}

int bind_count(void) { return __atomic_load_n(g_nbinds, __ATOMIC_SEQ_CST); }

int bind_get(int i, char *guest_out, char *host_out, int *ro_out) {
    if (i < 0 || i >= BIND_MAX) return 0;
    if (!bind_snap(i, NULL, guest_out, host_out, NULL, NULL, NULL)) return 0;
    if (ro_out) *ro_out = __atomic_load_n(&g_binds[i].ro, __ATOMIC_SEQ_CST);
    return 1;
}

/* Does this path demand that its final component be a directory? A trailing
 * slash says so, and so does a final "." or ".." -- the kernel refuses
 * open("/etc/hostname/") and open("/etc/hostname/.") alike with ENOTDIR. */
static int path_wants_dir(const char *s) {
    size_t n = strlen(s);
    if (!n) return 0;
    if (s[n - 1] == '/') return 1;
    const char *base = strrchr(s, '/');
    base = base ? base + 1 : s;
    return !strcmp(base, ".") || !strcmp(base, "..");
}

/* Is the final component of this path -- trailing slashes aside -- "." or
 * ".."? Then it is no name: the kernel looks up the directory before it as
 * the parent, which must be there (ENOENT) and be a directory (ENOTDIR)
 * whatever the call -- mkdir("nope/.") makes nothing -- and the rules for a
 * name written with a trailing slash do not apply. The root itself ("/",
 * "//") is no name either, and is no "." (path_root_last). 1 for ".", which
 * is looked up in the directory it names, 2 for "..", which has left one. */
static int path_last_dot(const char *s) {
    size_t n = strlen(s);
    while (n && s[n - 1] == '/') n--;
    if (!n) return 0;
    size_t b = n;
    while (b && s[b - 1] != '/') b--;
    if (s[b] != '.') return 0;
    return n - b == 1 ? 1 : n - b == 2 && s[b + 1] == '.' ? 2 : 0;
}

static int path_root_last(const char *s) {
    if (!*s) return 0;
    while (*s == '/') s++;
    return !*s;
}

/* The host-owned prefix of the host path a canonical guest path maps to, for
 * bind_add's hroot (machine.h): how much of a new mount's source may be opened
 * by name when something under it is pinned. */
unsigned path_host_root(struct Machine *m, const char *canon) {
    char host[PATH_MAX];
    size_t rl = 0;
    if (canon_to_host(m, canon, host, &rl, NULL) < 0) return 0;
    return (unsigned)rl;
}

/* ---- the rootfs, held ----------------------------------------------------
 *
 * Every host path under the rootfs used to be named to the host whole --
 * the pin's openat2(AT_FDCWD, "<rootfs>/<rest>"), the walk's readlink of
 * each component -- so every guest path made the host walk the rootfs's own
 * prefix again first: nine components on a dev box's build tree, ten under
 * Termux, before anything of the guest's. On a local disk that is 0.8 us a
 * call. Elsewhere it is most of the cost: a non-root user in a container
 * whose root is FUSE (Docker's fuse-overlayfs) pays a GETATTR round trip for
 * the search check of every component, 16 us a call where the rest alone
 * costs 1.3, and Android an SELinux check per component.
 *
 * A kernel's chroot holds its root as a dentry and never walks the path to
 * it again; this holds it as an O_PATH descriptor (path_rootfd_init), and a
 * host path under the rootfs is named to the host as that descriptor and
 * the rest (held_rest, and pin_walk's openat2 with RESOLVE_BENEATH), the
 * guest root itself as "." from it (pin_root). The rest of a canonical path
 * has no "..", and the prefix is the one realpath gave at startup, so the
 * answers are the ones the whole path gave -- and a rootfs whose host path
 * stops being searchable keeps working, as a chroot(2)'d process does
 * (fixtures/rootgate.c).
 *
 * It is the one descriptor the emulator keeps from startup to the end, and
 * guest fd == host fd, so it sits in the guest's table and is kept out of
 * the guest's way. So are the others it keeps for long -- a bound socket's
 * directory, for the binding's life (sys_net.c, sun_reserve; "the bindings'
 * directories" below), the one way they differ said there -- and together
 * they are the HELD set:
 *
 *   - Where it sits: at the guest's descriptor limit, where a guest can
 *     never hold a number (fd_nofile_cap, sys.h), and a guest that raises
 *     its limit moves it above the new one (path_rootfd_limit) -- up to
 *     ROOTFD_TOP. Past that it stays at ROOTFD_FLOOR, a number the guest
 *     can reach: the kernel's descriptor table grows to the highest number
 *     open, and fork copies the table, so a descriptor at a limit of 2^20
 *     would cost every fork 8 MB. A guest whose table fills up to it is
 *     owed its number next, which the host cannot give: every descriptor
 *     handed to the guest passes through held_owed (sys.h,
 *     fd_within_limit), and one that landed above it takes its number while
 *     it moves above.
 *
 *   - Not the guest's: to a guest that names one, it is a descriptor that
 *     is not open. Every call that takes it as a descriptor answers EBADF
 *     (syscall.c, names_held; SCM_RIGHTS, sys_net.c; another process's,
 *     pidfd_getfd), close, dup3 and fcntl where they act (sys_file.c);
 *     /proc/<pid>/fd and fdinfo neither list it nor resolve it
 *     (proc_name_refused, proc_held_dirent: another process's set is
 *     published in the registry, proctab_held_set); execve's
 *     close-on-exec sweep passes it by. (fixtures/heldfd.c asks them, at
 *     every number the rootfs passes through; fixtures/bindheld.c of the
 *     bindings'.)
 *
 *   - Moved off a number the guest installs a descriptor at (dup3), off a
 *     raised limit and out of the way of a number the guest is owed, by
 *     rootfd_move and held_owed: to the lowest free number above.
 *     That is where containment is at stake, since a lookup that met the
 *     guest's descriptor at our number would resolve beneath whatever
 *     directory the guest put there, and a guest close that met ours would
 *     take it away. So the number is read only inside a window (fdwin,
 *     which every lookup through it holds), the guest's close and dup3 hold
 *     the guard (held_guard) from their check of the number until the
 *     host is done, and a move holds both exclusively: neither a lookup
 *     nor a guest's close or dup3 ever meets the number mid-move.
 *
 * None is held for the rootfs "/" (no prefix to save), when there is no
 * room for it, or under ARM64EMU_ROOTFD_OFF; then every host path is named
 * whole, as it was, which is also what a --bind source outside the rootfs
 * and the /dev and /proc zones always are. */
static int g_rootfd = -1;   /* the rootfs, O_PATH; -1 for none. Read in a window */
static size_t g_rootlen;    /* strlen(m->rootfs), once one is held */

/* The held rootfs, when `host` is under it and the trusted root it is pinned
 * from (host_trusted_root) is the rootfs itself; -1 otherwise. In a window. */
static int held_root(const struct Machine *m, const char *host, size_t rootlen) {
    int fd = __atomic_load_n(&g_rootfd, __ATOMIC_ACQUIRE);
    size_t rl = g_rootlen;
    if (fd < 0 || !rl || rootlen != rl || strncmp(host, m->rootfs, rl) ||
        (host[rl] != '/' && host[rl] != 0))
        return -1;
    return fd;
}

/* `host` below the rootfs, as the rest to name from the held descriptor --
 * "." for the rootfs itself -- or NULL when it is not under the rootfs or
 * none was ever held. */
static const char *held_rest(const struct Machine *m, const char *host) {
    size_t rl = g_rootlen;
    if (!rl || strncmp(host, m->rootfs, rl) || (host[rl] != '/' && host[rl] != 0))
        return NULL;
    const char *rest = host + rl;
    while (*rest == '/') rest++;
    return *rest ? rest : ".";
}

/* readlink(2) and stat(2) of a host path, from the held rootfs where it is
 * under it. The window is what keeps the number ours while the host uses it
 * (rootfd_move). */
static ssize_t host_readlink(const struct Machine *m, const char *host,
                             char *buf, size_t n) {
    const char *rest = held_rest(m, host);
    if (!rest) return readlink(host, buf, n);
    fdwin_enter();
    int rfd = __atomic_load_n(&g_rootfd, __ATOMIC_ACQUIRE);
    ssize_t r = rfd >= 0 ? readlinkat(rfd, rest, buf, n) : readlink(host, buf, n);
    int e = errno;
    fdwin_leave();
    errno = e;
    return r;
}

static int host_stat(const struct Machine *m, const char *host, struct stat *st) {
    const char *rest = held_rest(m, host);
    if (!rest) return stat(host, st);
    fdwin_enter();
    int rfd = __atomic_load_n(&g_rootfd, __ATOMIC_ACQUIRE);
    int r = rfd >= 0 ? fstatat(rfd, rest, st, 0) : stat(host, st);
    int e = errno;
    fdwin_leave();
    errno = e;
    return r;
}

/* May the walk go on from the directory at host path `host`, which is what a
 * kernel settles (link_path_walk's may_lookup) before it looks at any name in
 * it, "." and ".." included? 0, or -errno: it is not there, it is no
 * directory, or it may not be searched. The name asked for is "<host>/.",
 * which takes all three and nothing more of it -- a stat would be told of a
 * directory that cannot be entered, and refused by an SELinux policy that
 * lets one be walked through.
 *
 * Root searches any directory. The host does not know the guest's fake root
 * for one, so its EACCES stands only where the directory itself could not be
 * reached: what lies in it the host refuses the guest anyhow, and what ".."
 * leads to need not be. */
static int dir_passable(const struct Machine *m, const char *host) {
    char p[PATH_MAX + 2];
    size_t n = strlen(host);
    memcpy(p, host, n);
    strcpy(p + n, n && host[n - 1] == '/' ? "." : "/.");
    const char *rest = held_rest(m, p);
    int r;
    if (rest) {
        fdwin_enter();
        int rfd = __atomic_load_n(&g_rootfd, __ATOMIC_ACQUIRE);
        r = (rfd >= 0 ? faccessat(rfd, rest, F_OK, 0) : access(p, F_OK)) < 0 ? -errno : 0;
        fdwin_leave();
    } else {
        r = access(p, F_OK) < 0 ? -errno : 0;
    }
    if (r != -EACCES || !fake_root(m)) return r;
    struct stat st;
    if (host_stat(m, host, &st) != 0) return -errno;
    return S_ISDIR(st.st_mode) ? 0 : -ENOTDIR;
}

/* ---- symlink-safe pinning ------------------------------------------------
 *
 * path_resolve hands back a host path *string*, and the syscall that follows
 * asks the host to resolve that string all over again. Between the two, another
 * guest thread can replace any directory in it with a symlink -- and a symlink
 * inside the rootfs is resolved by the HOST against the host's root, not the
 * guest's, so `ln -s / dir` after the check and before the syscall reaches the
 * whole filesystem with the emulator's own uid. It does not even take a symlink
 * of the guest's making: an ordinary rootfs is full of absolute ones (Alpine's
 * /var/run -> /run), and renaming one into place does just as well.
 *
 * The fix is to stop naming the target by a string the host re-resolves. A pin
 * walks the path's parent directory ONE COMPONENT AT A TIME with
 * O_PATH|O_NOFOLLOW, starting from a directory the guest cannot rewrite, and
 * hands the caller that directory's descriptor plus the final component. The
 * syscall then runs as an *at form against the descriptor -- an inode, not a
 * name, so no rename or symlink can redirect it afterwards -- and forbids the
 * host to follow the final component, which is always right here because
 * path_resolve has already resolved it (or the caller asked for it not to be).
 * A component that IS a symlink at pin time means the path changed under us:
 * O_NOFOLLOW answers ELOOP and the syscall fails, which is a safe answer to a
 * race the guest created.
 *
 * Where the path maps into the host /proc zone there is nothing to pin: its
 * magic links are the point (/proc/self/fd/N reopens an fd), and no
 * guest-writable symlink lives there. Such a pin is left "unpinned" -- dfd
 * AT_FDCWD and the absolute host path as the name -- so a caller's single
 * *at spelling still works, and `pinned` tells it whether to add the
 * no-follow flag.
 *
 * The pin is a second pass over the finished canonical path rather than a
 * rewrite of the walk above, so the resolution rules are untouched: this only
 * decides how the RESULT is named to the kernel. */

/* The whole walk below in ONE syscall. RESOLVE_NO_SYMLINKS refuses to traverse
 * any symlink at all -- which is precisely what the component-by-component
 * O_NOFOLLOW loop guarantees -- so the kernel does the walk, at one call
 * instead of one per component. RESOLVE_BENEATH is belt and braces: `rest` is
 * relative and canonical (path_resolve resolved every symlink and folded every
 * ".."), so nothing in it can climb out of `rootfd` even lexically.
 *
 * openat2 is Linux 5.6; a host without it (Android 7 runs 3.x) answers ENOSYS,
 * which is probed once and then never asked again. ARM64EMU_PINWALK_FORCE_LOOP
 * forces that tier so the suite exercises both. Returns the fd, or -1 with
 * errno set -- ENOSYS meaning "ask the loop", anything else being the answer. */
static int pin_walk_at2(int rootfd, const char *rest) {
#ifdef SYS_openat2
    static int off = -1;
    if (!PROBE_ONCE(off, getenv("ARM64EMU_PINWALK_FORCE_LOOP") != NULL)) {
        struct { u64 flags, mode, resolve; } how = {
            (u64)(O_PATH | O_DIRECTORY | O_CLOEXEC), 0,
            /* BENEATH is meaningless (and refused) for the absolute spelling
             * below, which starts at AT_FDCWD; NO_SYMLINKS is the guarantee in
             * both cases. */
            0x04 /* RESOLVE_NO_SYMLINKS */ |
            (rootfd == AT_FDCWD ? 0 : 0x08 /* RESOLVE_BENEATH */),
        };
        long r = syscall(SYS_openat2, rootfd, rest, &how, sizeof how);
        if (r >= 0) return (int)r;
        /* Only "this kernel does not have it" falls through to the loop: every
         * other error is this path's real answer, and ELOOP in particular is
         * the race being caught. E2BIG/EINVAL mean the struct is not the one
         * this kernel knows, which is the same "not available" for us. */
        if (errno != ENOSYS && errno != E2BIG && errno != EINVAL) return -1;
        __atomic_store_n(&off, 1, __ATOMIC_RELAXED);   /* do not ask again */
    }
#else
    (void)rootfd; (void)rest;
#endif
    errno = ENOSYS;
    return -1;
}

/* The per-component tier: `rest` (relative, not empty) from `dfd`, one
 * O_NOFOLLOW component at a time. `dfd` is closed as the walk leaves it only
 * when `owned` -- the held rootfs is not. *lowfd takes the walk's first
 * allocation unless the caller made one before it. */
static int pin_walk_loop(int dfd, int owned, const char *p, int *lowfd) {
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *e = p;
        while (*e && *e != '/') e++;
        char comp[PATH_MAX];
        size_t cl = (size_t)(e - p);
        if (cl >= sizeof comp) { if (owned) close(dfd); return -ENAMETOOLONG; }
        memcpy(comp, p, cl);
        comp[cl] = 0;
        int nfd = openat(dfd, comp, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int err = errno;
        if (nfd >= 0 && *lowfd < 0) *lowfd = nfd;
        if (owned) close(dfd);
        if (nfd < 0) return -err;
        dfd = nfd;
        owned = 1;
        p = e;
    }
    return owned ? dfd : -EINVAL;   /* nothing walked: never hand the held one out */
}

/* Open the directory `host` names, whose first `rootlen` bytes are trusted (see
 * host_trusted_root): the trusted part by name -- or, the rootfs, by the held
 * descriptor -- everything below it without following a single symlink, so
 * nothing the guest could have rewritten is traversed. Returns the fd or
 * -errno -- the errno the syscall would have reported for that path anyway
 * (ENOENT, ENOTDIR, EACCES), plus ELOOP for a component that turned into a
 * symlink after the walk. Called in a window, which keeps the held number
 * ours meanwhile. */
static int pin_walk(const struct Machine *m, const char *host, size_t rootlen,
                    int *lowfd) {
    char root[PATH_MAX];
    size_t hl = strlen(host);
    *lowfd = -1;
    if (!rootlen || rootlen > hl || rootlen >= sizeof root) return -EINVAL;

    /* Under the held rootfs: nothing of the prefix is named at all. The rest
     * is relative and canonical, and RESOLVE_BENEATH keeps it so; an ELOOP is
     * a symlink below the rootfs, which is to say the race, with nothing in
     * the prefix to be ambiguous about. */
    int rfd = held_root(m, host, rootlen);
    if (rfd >= 0) {
        const char *rest = host + rootlen;
        while (*rest == '/') rest++;
        int nfd = *rest ? pin_walk_at2(rfd, rest)
                        : openat(rfd, ".", O_PATH | O_DIRECTORY | O_CLOEXEC);
        if (nfd >= 0) { *lowfd = nfd; return nfd; }
        if (!*rest || errno != ENOSYS) return -errno;
        return pin_walk_loop(rfd, 0, rest, lowfd);
    }

    if (rootlen == hl) {                           /* the trusted root itself */
        memcpy(root, host, rootlen);
        root[rootlen] = 0;
        int tfd = open(root, O_PATH | O_DIRECTORY | O_CLOEXEC);
        if (tfd >= 0) *lowfd = tfd;
        return tfd < 0 ? -errno : tfd;
    }

    /* Whole path in one call, opening nothing by name at all. Legitimate for
     * the same reason the two-call form below is: a success means no component
     * anywhere was a symlink, so following the trusted prefix by name would
     * have reached the same directory. It is what the trusted prefix normally
     * looks like -- the rootfs and every --bind source are realpath'd at
     * startup, so they hold no symlinks to trip over. Only ELOOP is ambiguous
     * (a symlink in the trusted prefix, or the race this exists to catch), and
     * the two-call form below answers it authoritatively. */
    if (host[0] == '/') {
        int nfd = pin_walk_at2(AT_FDCWD, host);
        if (nfd >= 0) { *lowfd = nfd; return nfd; }
        if (errno != ENOSYS && errno != ELOOP) return -errno;
    }

    memcpy(root, host, rootlen);
    root[rootlen] = 0;
    int dfd = open(root, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) return -errno;
    *lowfd = dfd;                 /* the lowest free number, before the walk */
    {   /* The one-call form, where the host has it. */
        const char *rest = host + rootlen;
        while (*rest == '/') rest++;
        if (!*rest) return dfd;                    /* the root itself */
        int nfd = pin_walk_at2(dfd, rest);
        if (nfd >= 0 || errno != ENOSYS) {
            int e = errno;
            close(dfd);
            return nfd >= 0 ? nfd : -e;
        }
        return pin_walk_loop(dfd, 1, rest, lowfd);
    }
}

/* The guest root itself has no parent to pin, and needs none: the rootfs is
 * host-owned. Named whole, though, it is the one lookup that would still walk
 * the rootfs's host path, so where the rootfs is held it is "." from a
 * descriptor of its own -- the form the unlinked cwd's pin takes too, which
 * the host answers as it answers the guest's "/" for everything that reads
 * it. A mutation names "." to the host, and the host's answers are the
 * kernel's for the root: rename EBUSY, mkdir, mknod and symlink EEXIST,
 * unlink EISDIR (rmdir's, EBUSY, sys_file.c gives before the host is asked;
 * named whole, the rootfs was a directory like any other, and a rename of it
 * was asked of the host). A root mapped anywhere else -- a mount over it --
 * stays unpinned. */
static int pin_root(struct Machine *m, PathPin *p) {
    const char *rest = held_rest(m, p->host);
    if (!rest || strcmp(rest, ".")) return 0;
    fdwin_enter();
    int rfd = __atomic_load_n(&g_rootfd, __ATOMIC_ACQUIRE);
    int fd = rfd >= 0 ? openat(rfd, ".", O_PATH | O_DIRECTORY | O_CLOEXEC) : -1;
    int e = errno;
    if (fd >= 0) fdheld_add(fd);
    fdwin_leave();
    if (fd < 0) return rfd >= 0 ? -e : 0;   /* none held: named whole, as before */
    p->dfd = fd;
    p->lowfd = fd;
    p->name = ".";
    p->pinned = 1;
    return 0;
}

/* Pin the target `canon` (whose mapped host path is `host`) for the syscall
 * that is about to run. Always fills `p` with something usable: a pinned parent
 * plus a bare final component where that is possible, the plain host path
 * otherwise. Returns 0, or -errno when the parent walk failed -- the same error
 * the syscall itself would have produced. */
int path_pin(struct Machine *m, const char *canon, const char *host, PathPin *p) {
    p->dfd = AT_FDCWD;
    p->pinned = 0;
    p->lowfd = -1;
    p->l2s_ro = 0;
    if (host != p->host) {
        if (strlen(host) + 1 > sizeof p->host) return -ENAMETOOLONG;
        strcpy(p->host, host);
    }
    p->name = p->host;

    /* Only three things may be left unpinned, and each is a name the guest
     * cannot rewrite: the guest root itself, the host /proc zone (rootlen 0),
     * and a name whose own mapping is not its parent's plus a component -- a
     * mount point, or a zone-mapped node like /dev/null, whose guest parent
     * maps into the rootfs while it does not. Anything else that cannot be
     * pinned is refused rather than named by a path the host would re-resolve. */
    const char *slash = strrchr(canon, '/');
    if (!slash || !slash[1]) return pin_root(m, p);   /* the root itself */
    /* The unlinked cwd itself ("." from inside it, path_walk): the one
     * directory whose name reaches nothing, and whose inode the host's own
     * cwd still is -- so the host's AT_FDCWD is the pin. */
    if (!strcmp(host, ".")) {
        p->dfd = AT_FDCWD;
        p->pinned = 1;                      /* `name` is `host`, the "." */
        return 0;
    }

    char parent[PATH_MAX], parhost[PATH_MAX], joined[PATH_MAX];
    size_t pl = (size_t)(slash - canon);
    if (pl + 1 > sizeof parent) return -ENAMETOOLONG;
    memcpy(parent, canon, pl);
    parent[pl] = 0;
    if (!pl) strcpy(parent, "/");
    size_t rootlen = 0;
    int cr = canon_to_host(m, parent, parhost, &rootlen, NULL);
    if (cr < 0) return cr;                      /* the parent's mapping will not fit */
    if (!rootlen) return 0;                     /* the /proc zone */

    /* The pin names the same target only when the mapping of the parent, plus
     * the final component, IS the mapping of the whole path (see above). */
    size_t phl = strlen(parhost);
    if (phl + 1 + strlen(slash + 1) + 1 > sizeof joined) return -ENAMETOOLONG;
    strcpy(joined, parhost);
    if (phl && joined[phl - 1] == '/') joined[phl - 1] = 0;   /* host root "/" */
    strcat(joined, "/");
    strcat(joined, slash + 1);
    if (strcmp(joined, p->host)) return 0;

    fdwin_enter();   /* the walk's descriptors, and the registration of the
                      * one it keeps, in one window (machine.h) */
    int dfd = pin_walk(m, parhost, rootlen, &p->lowfd);
    if (dfd >= 0) fdheld_add(dfd);
    fdwin_leave();
    if (dfd < 0) return dfd;
    p->dfd = dfd;
    p->name = strrchr(p->host, '/') + 1;        /* `joined`'s last, as compared */
    p->pinned = 1;
    return 0;
}

void path_unpin(PathPin *p) {
    if (p->dfd >= 0) fdheld_close(p->dfd);
    p->dfd = AT_FDCWD;
    p->pinned = 0;
    p->lowfd = -1;
    p->name = p->host;
}

/* ---- the emulator's own descriptors, and fork (machine.h has the story) ---- */

static pthread_rwlock_t fdwin_lock = PTHREAD_RWLOCK_INITIALIZER;
static pthread_mutex_t  fdheld_lock = PTHREAD_MUTEX_INITIALIZER;
static struct { int fd; s32 tid; } *fdheld;
static int fdheld_n, fdheld_cap;
static s32 fdheld_forker;           /* the thread inside fork(), for the child */
static void rootfd_fork_child(void);   /* the held rootfs's guard, below */
__thread int g_fdwin_depth;

void fdwin_enter(void) {
    pthread_rwlock_rdlock(&fdwin_lock);
    g_fdwin_depth++;
}

void fdwin_leave(void) {
    g_fdwin_depth--;
    pthread_rwlock_unlock(&fdwin_lock);
}

int fdheld_add(int fd) {
    if (fd < 0) return fd;
    pthread_mutex_lock(&fdheld_lock);
    /* A number can be held once. One already here is an entry whose closer
     * did not go through fdheld_close, and a fork child would close whatever
     * the guest has since put at that number: drop it, and say so once. */
    for (int i = 0; i < fdheld_n; i++)
        if (fdheld[i].fd == fd) {
            static int warned;
            if (!warned) {
                warned = 1;
                static const char msg[] = "arm64emu: internal error: a held "
                    "descriptor was closed behind the registry's back (machine.h, "
                    "\"the emulator's own descriptors\")\n";
                (void)!write(2, msg, sizeof msg - 1);
            }
            fdheld[i] = fdheld[--fdheld_n];
            break;
        }
    if (fdheld_n == fdheld_cap) {
        int nc = fdheld_cap ? fdheld_cap * 2 : 64;
        void *nb = realloc(fdheld, (size_t)nc * sizeof *fdheld);
        if (!nb) { perror("arm64emu: realloc"); exit(127); }   /* as the region table */
        fdheld = nb;
        fdheld_cap = nc;
    }
    fdheld[fdheld_n].fd = fd;
    fdheld[fdheld_n].tid = g_tls.tid;
    fdheld_n++;
    pthread_mutex_unlock(&fdheld_lock);
    return fd;
}

void fdheld_close(int fd) {
    if (fd < 0) return;
    int lg = tmpfs_letgo(fd);   /* a use as any other ("when a tmpfs goes") */
    fdwin_enter();
    /* Forget first, close second: the moment the number is free another
     * thread's open may take it and register it, and it must not find this
     * entry still there. The window keeps fork out of both steps. */
    pthread_mutex_lock(&fdheld_lock);
    for (int i = 0; i < fdheld_n; i++)
        if (fdheld[i].fd == fd) { fdheld[i] = fdheld[--fdheld_n]; break; }
    pthread_mutex_unlock(&fdheld_lock);
    close(fd);
    fdwin_leave();
    tmpfs_letgone(lg);
}

/* Forget a held descriptor WITHOUT closing it: it is about to become the
 * guest's (a synthesized /proc file, a re-opened memfd). Returns fd. */
int fdheld_forget(int fd) {
    if (fd < 0) return fd;
    fdwin_enter();
    pthread_mutex_lock(&fdheld_lock);
    for (int i = 0; i < fdheld_n; i++)
        if (fdheld[i].fd == fd) { fdheld[i] = fdheld[--fdheld_n]; break; }
    pthread_mutex_unlock(&fdheld_lock);
    fdwin_leave();
    return fd;
}

void fdheld_exec_clear(void) {
    fdwin_enter();
    pthread_mutex_lock(&fdheld_lock);
    int keep = 0;
    for (int i = 0; i < fdheld_n; i++)
        if (fdheld[i].tid == g_tls.tid) fdheld[keep++] = fdheld[i];
    fdheld_n = keep;
    pthread_mutex_unlock(&fdheld_lock);
    fdwin_leave();
}

/* Raw pthread calls, like every other atfork handler: they run inside fork(). */
void fdheld_fork_prepare(void) {
    pthread_rwlock_wrlock(&fdwin_lock);   /* waits for every open window */
    pthread_mutex_lock(&fdheld_lock);
    fdheld_forker = g_tls.tid;
}
void fdheld_fork_parent(void) {
    pthread_mutex_unlock(&fdheld_lock);
    pthread_rwlock_unlock(&fdwin_lock);
}
void fdheld_fork_child(void) {
    /* Only the forking thread came across: what every other thread held is a
     * descriptor nobody here will ever close or use. The forker's own stay --
     * a broker spawn from inside a syscall that holds a pin, say. */
    int keep = 0;
    for (int i = 0; i < fdheld_n; i++) {
        if (fdheld[i].tid == fdheld_forker) fdheld[keep++] = fdheld[i];
        else close(fdheld[i].fd);
    }
    fdheld_n = keep;
    pthread_mutex_init(&fdheld_lock, NULL);
    pthread_rwlock_init(&fdwin_lock, NULL);
    rootfd_fork_child();
}

/* ---- the held descriptors: their numbers (the story is above held_root) -- */

#define ROOTFD_TOP   4096   /* the highest guest limit the rootfs is moved above */
#define ROOTFD_FLOOR 1024   /* where it sits while the guest's limit is past that */

/* The guard a guest close or dup3 holds shared, a change to the held set
 * exclusively. Not the fork barrier: a close can block (a lingering socket),
 * and that must not hold up a fork. */
static pthread_rwlock_t rootfd_lock = PTHREAD_RWLOCK_INITIALIZER;

static void rootfd_fork_child(void) {
    /* A sibling's guard, or a move another thread was waiting to make, came
     * across held by nobody. The numbers themselves are consistent: a change
     * holds the fork barrier while it makes it. */
    pthread_rwlock_init(&rootfd_lock, NULL);
}

/* The guest's descriptor limit as a number: the first one it may not have. */
static int rootfd_cap(const struct Machine *m) {
    u64 n = __atomic_load_n(&m->rlim[G_RLIMIT_NOFILE].rlim_cur, __ATOMIC_RELAXED);
    return n > (u64)INT_MAX ? INT_MAX : (int)n;
}

/* The lowest number a held descriptor may take for a guest limit of `cap`:
 * the limit itself up to ROOTFD_TOP, ROOTFD_FLOOR past it; below the host's
 * own limit either way (the host runs at its hard one, rlim_nofile_unbind),
 * and past stdio. */
static int rootfd_floor(int cap) {
    int f = cap <= ROOTFD_TOP ? cap : ROOTFD_FLOOR;
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY &&
        rl.rlim_cur <= (rlim_t)INT_MAX && f > (int)rl.rlim_cur - 1)
        f = (int)rl.rlim_cur - 1;
    return f < 3 ? 3 : f;
}

/* ---- the bindings' directories ----
 *
 * A pathname socket is bound through its directory's descriptor, and the
 * kernel keeps that spelling, "/proc/<pid>/fd/<n>/<name>", as the socket's
 * address for good; sys_net.c (sun_reserve) holds the descriptor for the
 * binding's life so that another process can still read the spelling back to
 * the guest's name. Held as the rootfs is -- in the band from rootfd_floor
 * up, hidden, EBADF to the guest, past execve -- with one difference: the
 * number is in the spelling, so it never moves. A number the guest takes
 * (dup3 onto it) or is owed (held_owed) is given up instead: closed, and the
 * record that held it told so through its slot (*g_bindown[], set to -1).
 * The binder still answers its own readback from the record, and any process
 * of its registry from the registry's names (proctab.c), which the give-up
 * leaves as they are; a process of another registry, which resolves the
 * spelling through the descriptor itself, leaves it as it stands where the
 * registry says the number is no longer held.
 *
 * Hidden from the guest's /proc as the rootfs is -- not listed, no link, no
 * fdinfo entry -- though the spelling names the number. The guest is handed
 * the name its binder bound instead (sys_net.c, "a bound pathname's name,
 * read back"): from the record or the registry's names, and a translator of
 * the guest's own run under this one (the native tier, proot) its own
 * spelling so, which names a descriptor of its own. Only a binding those do
 * not have -- a reader of another registry, whose view hides the binder's
 * whole /proc/<pid> anyway, or a full table -- is read back through the
 * descriptor, by this emulator, from the host's /proc. */
#define BIND_HELD_MAX 256
static int g_bindbase = -1;                 /* the band's first number; -1 none */
static u32 g_bindbits[BIND_HELD_MAX / 32];  /* the numbers held, from it */
static int *g_bindown[BIND_HELD_MAX];       /* each one's record slot, or NULL */

/* Where the band starts for a guest limit of `cap`: where the rootfs would
 * sit, or lower, so that the band fits below the host's own limit -- which,
 * where it is the guest's (a hard limit the guest is already at), puts it
 * where the guest can reach it, the case the give-up is for. */
static int bind_floor(int cap) {
    int f = rootfd_floor(cap);
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY &&
        rl.rlim_cur <= (rlim_t)INT_MAX && f > (int)rl.rlim_cur - BIND_HELD_MAX)
        f = (int)rl.rlim_cur - BIND_HELD_MAX;
    return f < 3 ? 3 : f;
}

static int bind_held(int fd) {
    int base = __atomic_load_n(&g_bindbase, __ATOMIC_ACQUIRE);
    if (base < 0 || fd < base || fd >= base + BIND_HELD_MAX) return 0;
    unsigned i = (unsigned)(fd - base);
    return (__atomic_load_n(&g_bindbits[i / 32], __ATOMIC_ACQUIRE) >> (i % 32)) & 1;
}

/* What this process holds, for its registry entry and for path_held_of. */
static void held_snap_own(HeldSnap *s) {
    s->rootfd = __atomic_load_n(&g_rootfd, __ATOMIC_ACQUIRE);
    s->bindbase = __atomic_load_n(&g_bindbase, __ATOMIC_ACQUIRE);
    for (int i = 0; i < BIND_HELD_MAX / 32; i++)
        s->bindbits[i] = __atomic_load_n(&g_bindbits[i], __ATOMIC_ACQUIRE);
}

/* Publish the held set after a change, inside the change: two published out
 * of order would leave the older one in the registry. */
static void held_publish(void) {
    HeldSnap s;
    held_snap_own(&s);
    proctab_held_set(&s);
}

/* Give up the binding's directory at `fd`, with both locks held exclusively:
 * closed, its record told, and out of the set. */
static void bind_give_up_locked(int fd) {
    unsigned i = (unsigned)(fd - g_bindbase);
    int *own = g_bindown[i];
    g_bindown[i] = NULL;
    if (own) __atomic_store_n(own, -1, __ATOMIC_RELEASE);
    __atomic_and_fetch(&g_bindbits[i / 32], ~(1u << (i % 32)), __ATOMIC_RELEASE);
    close(fd);
}

static void bind_give_up(int fd) {
    pthread_rwlock_wrlock(&rootfd_lock);
    pthread_rwlock_wrlock(&fdwin_lock);
    if (bind_held(fd)) {
        bind_give_up_locked(fd);
        held_publish();
    }
    pthread_rwlock_unlock(&fdwin_lock);
    pthread_rwlock_unlock(&rootfd_lock);
}

int path_bind_hold(const struct Machine *m, int dfd, int *slot) {
    *slot = -1;
    if (g_fdwin_depth) return -1;   /* the change waits out every window */
    pthread_rwlock_wrlock(&rootfd_lock);
    pthread_rwlock_wrlock(&fdwin_lock);
    int floor = bind_floor(rootfd_cap(m)), any = 0, got = -1;
    for (int i = 0; i < BIND_HELD_MAX / 32 && !any; i++) any = g_bindbits[i] != 0;
    if (!any) __atomic_store_n(&g_bindbase, floor, __ATOMIC_RELEASE);
    int base = g_bindbase;
    /* Above the guest's limit where the band still reaches past it (a limit
     * raised since the band was placed), else anywhere in it. */
    int nfd = floor > base ? fcntl(dfd, F_DUPFD_CLOEXEC, floor) : -1;
    if (nfd < 0 || nfd >= base + BIND_HELD_MAX) {
        if (nfd >= 0) close(nfd);
        nfd = fcntl(dfd, F_DUPFD_CLOEXEC, base);
    }
    if (nfd >= base + BIND_HELD_MAX) {
        close(nfd);   /* past the band: the binding goes unheld */
    } else if (nfd >= 0) {
        unsigned i = (unsigned)(nfd - base);
        g_bindown[i] = slot;
        __atomic_store_n(slot, nfd, __ATOMIC_RELEASE);
        __atomic_or_fetch(&g_bindbits[i / 32], 1u << (i % 32), __ATOMIC_RELEASE);
        held_publish();
        got = nfd;
    }
    pthread_rwlock_unlock(&fdwin_lock);
    pthread_rwlock_unlock(&rootfd_lock);
    return got;
}

void path_bind_release(int *slot) {
    if (__atomic_load_n(slot, __ATOMIC_ACQUIRE) < 0) return;
    pthread_rwlock_wrlock(&rootfd_lock);
    pthread_rwlock_wrlock(&fdwin_lock);
    int fd = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (fd >= 0 && bind_held(fd) && g_bindown[fd - g_bindbase] == slot) {
        bind_give_up_locked(fd);   /* the same steps: closed, told, out */
        held_publish();
    }
    __atomic_store_n(slot, -1, __ATOMIC_RELEASE);
    pthread_rwlock_unlock(&fdwin_lock);
    pthread_rwlock_unlock(&rootfd_lock);
}

/* ---- the rootfs ---- */

/* Hold the rootfs (the story is above held_root). Once, at startup, before
 * any guest code: after the inherited descriptors are closed, and after the
 * native tier has had its turn, whose guest is handed nothing of ours. */
void path_rootfd_init(struct Machine *m) {
    size_t rl = strlen(m->rootfs);
    if (!rl || getenv("ARM64EMU_ROOTFD_OFF")) return;
    int fd = open(m->rootfs, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return;
    int at = fcntl(fd, F_DUPFD_CLOEXEC, rootfd_floor(rootfd_cap(m)));
    close(fd);
    if (at < 0) return;   /* no room: every host path is named whole */
    g_rootlen = rl;
    __atomic_store_n(&g_rootfd, at, __ATOMIC_RELEASE);
}

/* Move the held rootfs off `from` to the lowest free number at or above
 * `at`, or give it up when there is none -- every host path is then named
 * whole again. Exclusive against every lookup through it (the fork barrier,
 * which they hold as their window) and every guest close and dup3 (the
 * guard). The caller holds neither. */
static void rootfd_move(int from, int at) {
    pthread_rwlock_wrlock(&rootfd_lock);
    pthread_rwlock_wrlock(&fdwin_lock);
    if (__atomic_load_n(&g_rootfd, __ATOMIC_RELAXED) == from) {   /* still there */
        int nfd = fcntl(from, F_DUPFD_CLOEXEC, at);
        __atomic_store_n(&g_rootfd, nfd >= 0 ? nfd : -1, __ATOMIC_RELEASE);
        close(from);
        held_publish();
    }
    pthread_rwlock_unlock(&fdwin_lock);
    pthread_rwlock_unlock(&rootfd_lock);
}

int path_rootfd(void) { return __atomic_load_n(&g_rootfd, __ATOMIC_ACQUIRE); }

/* ---- the held set, to the guest ---- */

int path_held(int fd) {
    return fd >= 0 && (fd == __atomic_load_n(&g_rootfd, __ATOMIC_ACQUIRE) || bind_held(fd));
}

int held_snap_has(const HeldSnap *s, int fd) {
    if (fd < 0) return 0;
    if (fd == s->rootfd) return 1;
    if (s->bindbase < 0 || fd < s->bindbase || fd >= s->bindbase + BIND_HELD_MAX) return 0;
    unsigned i = (unsigned)(fd - s->bindbase);
    return (s->bindbits[i / 32] >> (i % 32)) & 1;
}

int path_held_snap(s32 pid, HeldSnap *s) {
    if (pid == (s32)getpid()) { held_snap_own(s); return 0; }
    return proctab_held_get(pid, s);
}

int path_held_of(s32 pid, int fd) {
    HeldSnap s;
    if (path_held_snap(pid, &s) < 0) return -1;
    return held_snap_has(&s, fd);
}

/* The guest is about to close `fd` (install 0) or install a descriptor at it
 * (install 1, dup3). A close of a held number is refused (-EBADF: not a
 * descriptor the guest has); an install moves the held rootfs out of the way
 * first, or gives a binding's directory up. Otherwise returns a token for
 * held_unguard, the guard held until then, so that no change can bring a
 * held number to `fd` while the host call is on its way. */
int held_guard(int fd, int install) {
    for (;;) {
        pthread_rwlock_rdlock(&rootfd_lock);
        int held = __atomic_load_n(&g_rootfd, __ATOMIC_ACQUIRE);
        if (fd != held && !bind_held(fd)) return 1;
        pthread_rwlock_unlock(&rootfd_lock);
        if (!install) return -EBADF;
        if (fd == held) rootfd_move(held, held + 1);
        else bind_give_up(fd);
    }
}

void held_unguard(int token) {
    if (token > 0) pthread_rwlock_unlock(&rootfd_lock);
}

/* The guest's descriptor limit changed: a held rootfs the new limit reaches
 * moves above it, while the limit is one the kernel's table can be stretched
 * to cheaply (ROOTFD_TOP). The bindings' directories stay where they are
 * (their numbers are spelled); one the guest comes to need is given up. */
void path_rootfd_limit(struct Machine *m) {
    int held = path_rootfd();
    int cap = rootfd_cap(m);
    if (held < 0 || held >= cap || cap > ROOTFD_TOP) return;
    rootfd_move(held, rootfd_floor(cap));
}

/* The lowest held number in [min, below), or -1. */
static int held_lowest(int min, int below) {
    int best = -1, r = __atomic_load_n(&g_rootfd, __ATOMIC_ACQUIRE);
    if (r >= min && r < below) best = r;
    int base = __atomic_load_n(&g_bindbase, __ATOMIC_ACQUIRE);
    if (base < 0 || base >= below) return best;
    for (int w = 0; w < BIND_HELD_MAX / 32; w++) {
        u32 bits = __atomic_load_n(&g_bindbits[w], __ATOMIC_ACQUIRE);
        while (bits) {
            int n = base + w * 32 + __builtin_ctz(bits);
            bits &= bits - 1;
            if (n >= below) return best;
            if (n >= min) return best < 0 || n < best ? n : best;
        }
    }
    return best;
}

/* `fd`, a descriptor the host has just allocated for the guest -- the lowest
 * number free at or above `min` -- as the number the guest is owed. To the
 * guest the held numbers are free, and where the guest's limit reaches them
 * (past ROOTFD_TOP, or raised since a binding was held) one whose table is
 * full below it is owed the lowest of them next, and the host has handed out
 * a number above. So the guest's descriptor takes that number: the held
 * rootfs moves above `fd`, a binding's directory is given up. Returned, with
 * `fd` left open for the caller to close (or, `ours`, the new one entered as
 * the emulator's own: fdheld). `fd` itself otherwise -- and when there is no
 * room above, or the caller is inside a window, which a change waits out. */
int held_owed(int fd, int min, int cap, int ours) {
    int below = fd < cap ? fd : cap;
    if (g_fdwin_depth || held_lowest(min, below) < 0) return fd;
    pthread_rwlock_wrlock(&rootfd_lock);
    pthread_rwlock_wrlock(&fdwin_lock);
    int got = fd, h = held_lowest(min, below);   /* still below it? */
    if (h >= 0) {
        int fl = fcntl(fd, F_GETFD);
        int cl = fl > 0 && (fl & FD_CLOEXEC) ? O_CLOEXEC : 0;
        if (h == __atomic_load_n(&g_rootfd, __ATOMIC_RELAXED)) {
            int nfd = fcntl(h, F_DUPFD_CLOEXEC, fd + 1);
            if (nfd >= 0) {
                if (dup3(fd, h, cl) == h) {
                    __atomic_store_n(&g_rootfd, nfd, __ATOMIC_RELEASE);
                    got = h;
                } else {
                    close(nfd);
                }
            }
        } else {
            bind_give_up_locked(h);
            if (dup3(fd, h, cl) == h) got = h;
        }
        if (got == h && ours) fdheld_add(h);
        held_publish();
    }
    pthread_rwlock_unlock(&fdwin_lock);
    pthread_rwlock_unlock(&rootfd_lock);
    return got;
}

/* The same for descriptors the host allocated together, in increasing order
 * (a pipe's, SCM_RIGHTS's), each replaced in `fds` and the replaced ones
 * closed: once one has taken a held number, the number it left is the
 * lowest free one, owed to the next -- as the kernel would have handed them
 * out with nothing of ours in the way. */
void held_owed_list(int *fds, size_t n, int cap) {
    int moved = 0;
    for (size_t i = 0; i < n; i++) {
        int f = fds[i];
        if (f < 0) continue;
        int g = held_owed(f, 0, cap, 0);
        if (g != f) {
            close(f);
            fds[i] = g;
            moved = 1;
            continue;
        }
        if (!moved) continue;
        int fl = fcntl(f, F_GETFD);
        int nf = fcntl(f, fl > 0 && (fl & FD_CLOEXEC) ? F_DUPFD_CLOEXEC : F_DUPFD, 0);
        if (nf >= 0 && nf < f) {
            close(f);
            fds[i] = nf;
        } else if (nf >= 0) {
            close(nf);
        }
    }
}

/* A process that closed them with everything else it inherited (the IPC
 * broker): there are none to use. */
void path_held_forget(void) {
    __atomic_store_n(&g_rootfd, -1, __ATOMIC_RELEASE);
    for (int i = 0; i < BIND_HELD_MAX; i++) g_bindown[i] = NULL;
    for (int i = 0; i < BIND_HELD_MAX / 32; i++)
        __atomic_store_n(&g_bindbits[i], 0, __ATOMIC_RELEASE);
}

/* What a lookup of `host`, a path in the passthrough /proc zone, is refused
 * with, or 0 for a name the host may answer. A held number's entry in a
 * process's fd or fdinfo directory, and anything below it, is not the
 * guest's: ENOENT. Neither is anything in those directories of a main thread
 * that has ended ("a main thread that has ended"), or in its net: it has no
 * descriptors and no network namespace. Another process's then stops at the
 * fd directory itself, which with the thread's memory gone is root's alone
 * (0500, task_dump_owner): EACCES, but for a process's own
 * (proc_fd_permission). */
int proc_name_refused(const char *host) {
    if (strncmp(host, "/proc/", 6)) return 0;
    if (!strstr(host + 5, "/fd/") && !strstr(host + 5, "/fdinfo/") &&
        !strstr(host + 5, "/net/"))
        return 0;
    s32 pid = (s32)getpid();
    if (!strncmp(host + 6, "net/", 4))              /* the link to self/net */
        return proctab_leader_ended(pid) ? ENOENT : 0;
    const char *tail = proc_self_tail(host), *num;
    if (!tail && !(tail = proc_other_tail(host, &pid))) return 0;
    int net = !strncmp(tail, "net/", 4), fd = !strncmp(tail, "fd/", 3);
    if (fd) num = tail + 3;
    else if (!strncmp(tail, "fdinfo/", 7)) num = tail + 7;
    else if (net) num = NULL;
    else return 0;
    if (proc_tail_ended(host, tail, pid))
        return fd && pid != (s32)getpid() && !fake_root(&g_machine) ? EACCES : ENOENT;
    if (!num || *num < '0' || *num > '9' || proc_num_bad(num)) return 0;
    long n = 0;
    for (; *num >= '0' && *num <= '9'; num++)
        if ((n = n * 10 + (*num - '0')) > 0x7fffffff) return 0;
    if (*num && *num != '/') return 0;
    HeldSnap s;
    return path_held_snap(pid, &s) == 0 && held_snap_has(&s, (int)n) ? ENOENT : 0;
}

/* For a listing of host directory `hdir`, when it is a process's fd or fdinfo
 * directory: 0 with that process's held set, the entries to leave out, in
 * *s; 1 when every one is, a main thread's that has ended. -1 otherwise. */
int proc_held_dirent(const char *hdir, HeldSnap *s) {
    char p[PATH_MAX];
    if (strncmp(hdir, "/proc/", 6) || strlen(hdir) + 3 > sizeof p) return -1;
    snprintf(p, sizeof p, "%s/0", hdir);   /* a name in it, for the parse */
    s32 pid = (s32)getpid();
    const char *tail = proc_self_tail(p);
    if (!tail && !(tail = proc_other_tail(p, &pid))) return -1;
    if (strcmp(tail, "fd/0") && strcmp(tail, "fdinfo/0")) return -1;
    if (proc_tail_ended(p, tail, pid)) return 1;
    return path_held_snap(pid, s);
}

/* A path spelling of a pinned target, for the syscalls with no *at form at all
 * (the xattr family, inotify_add_watch). The pinned parent is named by its own
 * descriptor, so only the final component is resolved by name -- and the caller
 * must still tell the host not to follow it (lgetxattr, IN_DONT_FOLLOW). */
int path_pin_spell(const PathPin *p, char *out) {
    if (!p->pinned) {
        if (strlen(p->host) + 1 > PATH_MAX) return -ENAMETOOLONG;
        strcpy(out, p->host);
        return 0;
    }
    int n = snprintf(out, PATH_MAX, "%s/%d/%s", self_fd_dir(), p->dfd, p->name);
    return (n > 0 && n < PATH_MAX) ? 0 : -ENAMETOOLONG;
}

/* Pin the final component itself, for the few syscalls that both follow it and
 * have no way to be told not to (chmod, truncate, statfs). The returned O_PATH
 * fd names the inode the walk resolved, so /proc/self/fd/<fd> reaches exactly
 * that file however the tree changes afterwards; path_fd_spell writes it.
 * Returns the fd or -errno. */
int path_pin_final(const PathPin *p) {
    fdwin_enter();
    int fd = p->pinned
        ? openat(p->dfd, p->name, O_PATH | O_NOFOLLOW | O_CLOEXEC)
        : open(p->host, O_PATH | O_CLOEXEC);
    int e = errno;
    fdheld_add(fd);
    fdwin_leave();
    return fd < 0 ? -e : fd;
}

void path_unpin_final(int fd) { fdheld_close(fd); }

void path_fd_spell(int fd, char *out) {
    snprintf(out, PATH_MAX, "%s/%d", self_fd_dir(), fd);
}

/* Is this canonical guest path inside one of the special zones? The optimistic
 * walk refuses them: /proc is full of magic links whose targets it has to
 * splice, and a /dev name can map to one (/dev/stdin -> /proc/self/fd/0). */
static int zone_prefix(const struct Machine *m, const char *canon) {
    if (!m->no_dev && !strncmp(canon, "/dev", 4) &&
        (canon[4] == 0 || canon[4] == '/')) return 1;
    if (!m->no_proc && !strncmp(canon, "/proc", 5) &&
        (canon[5] == 0 || canon[5] == '/')) return 1;
    return 0;
}

/* The walk. `fast`, when non-NULL, is the optimistic mode (see
 * path_resolve_pin): the same fold, with the per-component readlink left out on
 * the assumption that no component is a symlink -- an assumption the caller
 * then has the KERNEL certify, and which nothing may act on until it has. It
 * also refuses, by clearing *fast, every path where skipping those readlinks
 * could change the answer even when the assumption holds: the special zones
 * (magic links), a mapping through a --bind (whose guest-side components lie
 * above the trusted root the certification starts from, so they would go
 * unchecked), a trailing slash (whose stat would be asking about a path
 * nothing has verified yet), and a ".." that cancels a component (which the
 * certification then never looks at, and which "link/.." makes the wrong
 * answer rather than merely an unchecked one). */
static int path_walk(struct Machine *m, int dirfd, const char *gpath,
                     unsigned flags, char *host_out, char *canon_out, int *fast) {
    char canon[PATH_MAX];      /* canonical guest path built so far */
    char rest[PATH_MAX];       /* components still to process */
    char hostbuf[PATH_MAX];

    /* chroot(2) root: an absolute path and an absolute symlink re-root here (not
     * at "/"), and ".." cannot climb above it. "/" (the un-chrooted default)
     * makes every rule below a no-op, so the non-chrooted path is unchanged.
     * Read together with the cwd under the task lock, as a kernel's path_init
     * reads root and pwd under one fs->lock: a chroot or a chdir on a sibling
     * thread lands before this walk or after it, never inside it. */
    char croot[PATH_MAX];

    if (!gpath[0]) return -ENOENT;   /* AT_EMPTY_PATH handled by callers */

    int cwd_gone = 0;
    task_lock();
    strcpy(croot, m->chroot_base[0] ? m->chroot_base : "/");
    if (gpath[0] == '/') {
        strcpy(canon, croot);        /* absolute path is relative to the chroot */
    } else if (dirfd == G_AT_FDCWD) {
        cwd_current_locked(m, canon, &cwd_gone);   /* the host's cwd, as the kernel has it */
    }
    task_unlock();
    if (gpath[0] != '/' && dirfd != G_AT_FDCWD) {
        int r = dirfd_guest_path(m, dirfd, canon);
        if (r < 0) return r;
    }
    if (strlen(gpath) + 1 > sizeof rest) return -ENAMETOOLONG;
    strcpy(rest, gpath);

    /* The walk throws away trailing slashes and "." components, so record up
     * front that the caller asked for a directory; without it "file/" resolved
     * to "file" and every operation went through -- open("file/") succeeded and
     * unlink("file/") deleted the file. */
    int want_dir = path_wants_dir(rest);
    /* ...and whether it said so with a slash: an O_CREAT open refuses that
     * with EISDIR before it looks the name up at all (open_last_lookups),
     * whatever is or is not there; a final "." or ".." is looked up first. */
    int slash_last = rest[0] && rest[strlen(rest) - 1] == '/';
    /* Neither applies to a final component that is no name: "x/." and "x/./"
     * are looked up as x, which must be there, and "/" is the root, which
     * O_CREAT|O_EXCL finds as EEXIST like any directory (do_open). */
    int dot_last = path_last_dot(rest);
    if (dot_last || path_root_last(rest)) slash_last = 0;
    int nlinks = 0;
    /* Components below `trusted` came from the starting directory (the cwd,
     * or the dirfd) and are a directory that exists by construction -- the
     * kernel climbs out of one through its dentry's parent, even out of one
     * since unlinked. Anything above it was named by the path or spliced in
     * from a link, and a ".." that cancels one of those is a walk INTO it
     * first (see below). */
    int depth = canon_depth(canon, croot), trusted = depth;
    char *p = rest;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        char *end = p;
        while (*end && *end != '/') end++;
        int last = (*end == 0) || (strspn(end, "/") == strlen(end));
        char comp[PATH_MAX];
        size_t cl = (size_t)(end - p);
        if (cl >= sizeof comp) return -ENAMETOOLONG;
        memcpy(comp, p, cl);
        comp[cl] = 0;
        p = end;
        int r;

        if (!strcmp(comp, ".")) continue;
        /* A name inside an unlinked cwd: there are none, whatever a directory
         * created at the old path since may hold. ".." leaves it and "." is
         * it, and both are answered. */
        if (cwd_gone && strcmp(comp, "..")) return -ENOENT;
        cwd_gone = 0;   /* ".." has left it */
        if (!strcmp(comp, "..")) {
            /* The optimistic route cannot fold a ".." that actually removes a
             * component. Its whole warrant is that the PIN certifies the fold,
             * and the pin walks the components the fold LEFT -- a component
             * this cancels is gone from the canonical path before the pin ever
             * sees it, so nothing would ever ask whether it was a symlink. And
             * that is the one thing that changes the answer: "link/.." is not
             * the link's parent, because the kernel resolves the link first and
             * climbs from its TARGET. With `a/b -> ../c`, /a/b/../x is /x on a
             * kernel and /a/x if the fold is trusted -- a different existing
             * file, or a spurious ENOENT for a `bin -> real/bin` layout naming
             * ../lib. The authoritative walk splices the link and gets it
             * right, so hand these to it. A ".." at the chroot root removes
             * nothing (the clamp below) and stays on the fast route. */
            if (strcmp(canon, croot)) {
                if (fast) { *fast = 0; return 0; }
                /* ".." is not a lexical erasure: link_path_walk steps INTO the
                 * component before it climbs back out, so the component has
                 * to be there, has to be a directory and has to be one that
                 * may be searched -- stat("/nope/..") is ENOENT,
                 * stat("/etc/passwd/..") is ENOTDIR, where the fold used to
                 * answer 0 for both and open("/nope/../etc/passwd")
                 * succeeded, and "private/.." is EACCES, where a stat of the
                 * component said it was there. Asked of the component's own
                 * host path (a symlink there has been spliced away by now, so
                 * this is the thing itself). The trusted prefix, being the
                 * directory the walk started in, is asked only whether it may
                 * be searched. */
                r = canon_to_host(m, canon, hostbuf, NULL, NULL);
                if (r == 0) r = dir_passable(m, hostbuf);
                if (r < 0 && (depth > trusted || r == -EACCES)) return r;
                canon_pop(canon);                        /* clamp at chroot root */
                if (--depth < trusted) trusted = depth;
            }
            continue;
        }

        r = canon_push(canon, comp);
        if (r < 0) return r;
        depth++;

        if (fast) {
            if (zone_prefix(m, canon)) { *fast = 0; return 0; }
            continue;                     /* assumed: not a symlink */
        }

        /* Follow symlinks (last component only if the caller wants it). A
         * trailing slash overrides that: the kernel follows a final symlink
         * regardless, because the slash demands a directory to enter -- but
         * for a name to be made, which is not entered. */
        if (last && (flags & PATH_NOFOLLOW_LAST) &&
            (!want_dir || (flags & PATH_CREATE_NAME))) continue;
        if (last && (flags & PATH_CREATING) && slash_last) continue;
        char tgt[PATH_MAX];
        ssize_t tn;
        r = canon_to_host(m, canon, hostbuf, NULL, NULL);
        if (r < 0) return r;
        if ((r = proc_name_refused(hostbuf)) != 0) return -r;
        /* /proc self-link: splice in the guest target. The zone can be reached
         * under another name -- a sandbox that bound or pivot_root'd the rootfs
         * elsewhere asks for /newroot/proc/self/exe -- and the host path a
         * passthrough resolves to *is* the canonical spelling, so check both;
         * otherwise the walk follows the host link and leaks emulator state. */
        int gone = 0;
        int magic = path_proc_magic(m, canon, tgt, &gone);
        if (magic == 0 && proc_zone_path(hostbuf))
            magic = path_proc_magic(m, hostbuf, tgt, &gone);
        if (magic < 0) return magic;      /* guest process, no guest target */
        if (magic > 0 && gone) {
            /* Our cwd link, and the directory has been unlinked: the link
             * resolves to the inode, which no path names any more. Take the
             * walk to it the way a walk that STARTS in it gets there -- the
             * last known path as the canonical prefix, trusted the way a
             * starting directory is (nothing below it is asked to exist), and
             * the unlinked flag, which answers what follows: "." and nothing
             * are the inode itself, ".." climbs out, any name is ENOENT. */
            if (++nlinks > 40) return -ELOOP;
            strcpy(canon, tgt);
            depth = trusted = canon_depth(canon, croot);
            cwd_gone = 1;
            continue;
        }
        if (magic > 0) {
            tn = (ssize_t)strlen(tgt);
        } else if (!strcmp(hostbuf, "/proc/thread-self") && procfs_no_thread_self()) {
            /* A host kernel before 3.17: the link a later one has there. */
            tn = snprintf(tgt, sizeof tgt, "%d/task/%d", (int)getpid(), (int)g_tls.tid);
        } else {
            tn = host_readlink(m, hostbuf, tgt, sizeof tgt - 1);
            if (tn < 0) continue;         /* not a symlink (or missing) */
            tgt[tn] = 0;
            /* A link in the passthrough /proc zone (/proc/<pid>/fd/N, and the
             * /dev/fd/N and /dev/std* that resolve there) names a HOST path, so
             * its target cannot enter the guest walk as-is: re-rooting it would
             * apply the rootfs prefix a second time and the open would miss.
             * As the final component leave it untouched -- the /proc path passes
             * through and the host performs the kernel's own reopen of that fd,
             * which is what keeps O_TMPFILE publishing working and is the only
             * thing that can open an anonymous target (pipe:[N], socket:[N]).
             * With a remainder still to walk, splice the guest view instead, so
             * the rest of the path stays under containment. */
            if (proc_zone_path(hostbuf)) {
                if (last || tgt[0] != '/') continue;
                char gview[PATH_MAX];
                if (host_fd_guest_path(m, tgt, gview, NULL) < 0) return -ENAMETOOLONG;
                if (strlen(gview) + 1 > sizeof tgt) return -ENAMETOOLONG;
                strcpy(tgt, gview);
                tn = (ssize_t)strlen(tgt);
            }
#ifdef L2S_ENABLED
            else if (m->link2symlink && last && (flags & PATH_STOP_AT_L2S) &&
                     l2s_link_text(tgt)) {
                continue;     /* the hardlink's own name is where the walk ends */
            } else if (m->link2symlink && tgt[0] == '/') {
                /* A name of a group -- ours, into the store, or proot's, into
                 * its l2s directory -- carries an absolute HOST path, which
                 * re-rooting would prefix a second time. Only those forms are
                 * touched (l2s_untranslate_target): the guest's own name for
                 * the file, walked like any guest path -- under the same
                 * containment, whatever the text said. */
                char gv[PATH_MAX];
                if (l2s_untranslate_target(tgt, gv, sizeof gv)) {
                    if (strlen(gv) + 1 > sizeof tgt) return -ENAMETOOLONG;
                    strcpy(tgt, gv);
                    tn = (ssize_t)strlen(tgt);
                }
            }
#endif
        }
        if (++nlinks > 40) return -ELOOP;
        /* Splice: target replaces the component; unprocessed remainder is
         * appended after it, and the walk restarts from the splice point. */
        char newrest[PATH_MAX];
        if ((size_t)tn + strlen(p) + 1 > sizeof newrest) return -ENAMETOOLONG;
        strcpy(newrest, tgt);
        strcat(newrest, p);
        strcpy(rest, newrest);
        want_dir = path_wants_dir(rest);   /* the link may end in a slash too */
        dot_last = path_last_dot(rest);    /* ...or in a "." */
        slash_last = rest[0] && rest[strlen(rest) - 1] == '/' && !dot_last &&
                     !path_root_last(rest);
        p = rest;
        canon_pop(canon);                 /* the link itself is replaced */
        if (--depth < trusted) trusted = depth;
        if (tgt[0] == '/') { strcpy(canon, croot); depth = trusted = 0; }   /* absolute link: re-root at chroot */
    }

    if (cwd_gone) {
        /* "." (or nothing) from inside an unlinked cwd: the inode itself,
         * which only the host's own cwd still reaches. path_pin reads the
         * spelling; an unpinned user of it asks the host relative to its cwd,
         * which is the same inode. */
        strcpy(host_out, ".");
        if (canon_out) strcpy(canon_out, canon);
        if (fast) { *fast = 0; return 0; }   /* nothing to certify: the walk owns it */
        return 0;
    }
    int plain = 0;
    int r = canon_to_host(m, canon, host_out, NULL, &plain);   /* -bind > /dev,/proc > rootfs */
    if (r < 0) return r;
    /* The emulator's held descriptors in a /proc fd directory are none of
     * the guest's, and an ended main thread has none (proc_name_refused); a
     * final component the walk did not look at above (one not to be
     * followed) is asked here. */
    if ((r = proc_name_refused(host_out)) != 0) return -r;
    if (fast && (!plain || want_dir)) { *fast = 0; return 0; }
    if (want_dir && !((flags & PATH_CREATE_NAME) && slash_last)) {
        struct stat st;
        if ((flags & PATH_CREATING) && slash_last) {
            /* Refused once the directory the name is in is found. */
            char dir[PATH_MAX];
            const char *cut = strrchr(host_out, '/');
            if (!cut) return -EISDIR;
            size_t dl = cut == host_out ? 1 : (size_t)(cut - host_out);
            memcpy(dir, host_out, dl);
            dir[dl] = 0;
            r = dir_passable(m, dir);
            return r < 0 ? r : -EISDIR;
        }
        if (dot_last == 1) {             /* looked up in the directory it is */
            r = dir_passable(m, host_out);
            if (r < 0) return r;
        } else if (host_stat(m, host_out, &st) == 0) {
            if (!S_ISDIR(st.st_mode)) return -ENOTDIR;
        } else if (dot_last) {
            return -errno;               /* where a final ".." came out */
        } else if (flags & PATH_CREATING) {
            /* Nothing there and the caller would create it: a trailing slash
             * names a directory, and creating one is not open(2)'s job. */
            return -EISDIR;
        }
        /* Otherwise leave it missing: the syscall reports its own ENOENT, and
         * mkdir("/new/") must still be allowed to succeed. */
    }
    if (canon_out) strcpy(canon_out, canon);
    return 0;
}

int path_resolve(struct Machine *m, int dirfd, const char *gpath,
                 unsigned flags, char *host_out, char *canon_out) {
    return path_walk(m, dirfd, gpath, flags, host_out, canon_out, NULL);
}

/* Resolve a guest path and pin it in one step, taking the optimistic route
 * where it applies.
 *
 * The walk above asks the host one readlink per component just to learn that
 * the component is NOT a symlink -- on the test rootfs that is seven per
 * resolved path, 96% of them answering "no". Nearly every path a guest names
 * holds no symlink at all, so the optimistic route assumes exactly that: it
 * folds the path lexically (path_walk's fast mode -- the same fold, the same
 * code, minus the readlinks) and then has the pin CERTIFY the assumption, since
 * pinning the parent is precisely a walk that refuses to traverse a symlink. If
 * the pin succeeds, no component was one, so the fold it was built on is the
 * answer the slow walk would have produced -- and the pin the caller needs is
 * already in hand. One syscall, or two where the final component still has to
 * be tested, instead of one per component plus the pin.
 *
 * The kernel makes that judgement, not us: a component that IS a symlink comes
 * back ELOOP (from openat2's RESOLVE_NO_SYMLINKS, or from the loop's
 * O_NOFOLLOW where that is unavailable -- so this helps an old host too, which
 * pays the most per component), and every other doubt falls through to the
 * authoritative walk: a zone, a --bind, a trailing slash, a final symlink, a
 * ".." that cancels a component (the pin only certifies the components the
 * fold LEFT, and "link/.." climbs from the link's target, not from its parent),
 * any error at all. The optimistic route can therefore only ever be a shortcut
 * to the same answer, never a different one. ARM64EMU_PATHFAST_OFF takes the route
 * out entirely, which is how the suite checks that both routes contain a guest
 * equally.
 *
 * ARM64EMU_PATHFAST_VERIFY runs both and aborts on any disagreement. It is a
 * development knob for a QUIESCENT tree: the two walks run at different
 * instants, so a guest that is concurrently mounting or renaming under its own
 * feet (tests/fixtures/bindrace.c, pathrace.c) makes them disagree for a reason
 * that is not a bug -- each answer was true when it was taken. */
static int pathfast_off(void) {
    static int off = -1;
    return PROBE_ONCE(off, getenv("ARM64EMU_PATHFAST_OFF") != NULL);
}
static int pathfast_verify(void) {
    static int v = -1;
    return PROBE_ONCE(v, getenv("ARM64EMU_PATHFAST_VERIFY") != NULL);
}

/* Would the slow walk have looked at the final component, and so possibly
 * followed it? Then the optimistic route has to look too -- one readlinkat on
 * the pinned parent -- and give up if it really is a symlink. */
static int fast_final_ok(const PathPin *p, unsigned flags, const char *gpath) {
    if ((flags & PATH_NOFOLLOW_LAST) && !path_wants_dir(gpath)) return 1;
    if (!p->pinned || !strcmp(p->name, ".")) return 1;   /* the guest root: no component */
    char tgt[PATH_MAX];
    return readlinkat(p->dfd, p->name, tgt, sizeof tgt - 1) < 0;
}

static int path_resolve_pin1(struct Machine *m, int dirfd, const char *gpath,
                             unsigned flags, PathPin *pin, char *canon_out) {
    char canon[PATH_MAX];
    /* Unpinned to begin with. The caller hands over a bare `PathPin pin;` off
     * its stack, and path_pin -- which is what normally establishes the state
     * below -- is not reached on every route out of the optimistic attempt: the
     * fold can fail, and it can also decline (a zone, a --bind, a trailing
     * slash), and both then reach the path_unpin() that gives the route up.
     * Without this, that unpin closes whatever the caller's stack happened to
     * hold in `dfd`, which is a live host descriptor whenever the leftover is a
     * small non-negative number. */
    pin->dfd = AT_FDCWD;
    pin->pinned = 0;
    pin->lowfd = -1;
    pin->l2s_ro = 0;
    pin->name = pin->host;
    pin->host[0] = 0;
    int fast = !pathfast_off();
    if (fast) {
        int r = path_walk(m, dirfd, gpath, flags, pin->host, canon, &fast);
        /* A pin is what certifies the assumption, so an unpinned answer is an
         * unchecked one and must not be taken -- the guest root is the one
         * exception, being the trusted root itself with no component to doubt.
         * This is also what catches a --bind that appeared between the walk's
         * mapping and the pin's: the pin then names a different parent, the
         * identity check inside path_pin fails, and the path falls through to
         * the walk that will see the mount. */
        if (r == 0 && fast && path_pin(m, canon, pin->host, pin) == 0 &&
            (pin->pinned || !strcmp(canon, "/")) &&
            fast_final_ok(pin, flags, gpath)) {
            if (pathfast_verify()) {
                char vhost[PATH_MAX], vcanon[PATH_MAX];
                int vr = path_walk(m, dirfd, gpath, flags, vhost, vcanon, NULL);
                if (vr != 0 || strcmp(vhost, pin->host) || strcmp(vcanon, canon)) {
                    fprintf(stderr,
                            "arm64emu: PATHFAST divergence for '%s'\n"
                            "  fast: canon='%s' host='%s'\n"
                            "  walk: rc=%d canon='%s' host='%s'\n",
                            gpath, canon, pin->host,
                            vr, vr ? "" : vcanon, vr ? "" : vhost);
                    abort();
                }
            }
            if (canon_out) strcpy(canon_out, canon);
            return 0;
        }
        path_unpin(pin);          /* nothing pinned, or the guess did not hold */
    }
    int r = path_walk(m, dirfd, gpath, flags, pin->host, canon, NULL);
    if (r < 0) {
        pin->dfd = AT_FDCWD;
        pin->pinned = 0;
        pin->lowfd = -1;
        pin->name = pin->host;
        pin->host[0] = 0;
        return r;
    }
    if (canon_out) strcpy(canon_out, canon);
    tmpfs_hold_up("lookup", pin->host);
    return path_pin(m, canon, pin->host, pin);
}

/* A mount taken away on the way from the name to the pin: where that was a
 * tmpfs its directory may be going ("when a tmpfs goes"), and what was found
 * in it, or not found any more, is no answer. So once more, by what is mounted
 * now. An unmount later than this finds the pin. */
int path_resolve_pin(struct Machine *m, int dirfd, const char *gpath,
                     unsigned flags, PathPin *pin, char *canon_out) {
    for (int t = 0;; t++) {
        unsigned gen = tmpfs_gen();
        int r = path_resolve_pin1(m, dirfd, gpath, flags, pin, canon_out);
        if (tmpfs_gen() == gen || t == 32) return r;
        path_unpin(pin);
    }
}
