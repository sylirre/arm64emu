/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* Synthesized /proc files. Host /proc passes through, but a few files there
 * describe the EMULATOR process, not the guest: maps (host mappings, the
 * wrong ISA's addresses), cmdline (the emulator invocation), and mounts /
 * mountinfo (the host — on Android, the app-sandbox — mount namespace, which
 * confuses df/apt-style tools). Three global files are synthesized too:
 * loadavg and uptime because Android SELinux denies apps the real ones
 * (Termux patches packages to call sysinfo() instead; here unpatched guest
 * tools just work), and version because it must agree with the fixed kernel
 * identity sys_uname presents, not the host's. /proc/stat is different:
 * the readable host file is strictly richer than anything we can rebuild
 * (real per-CPU jiffies, intr, ctxt), so it passes through and synthesis
 * kicks in only where the host denies it (Android again) -- and
 * /proc/sys/kernel/overflow{u,g}id work the same try-host-first way, since
 * Android denies an app all of /proc/sys and a guest that cannot read them
 * (bubblewrap reads them before anything else) simply dies. openat() diverts
 * a read-only open of those names to an anonymous in-memory file holding
 * the guest view. The time-varying files (loadavg/uptime/stat) are also
 * regenerated when a read starts at offset 0 (procfs_pre_read): procps
 * opens them once and lseek(0)+rereads every refresh cycle, so an open-time
 * snapshot would freeze top/vmstat. environ, auxv and mountstats are
 * synthesized like cmdline and mounts: environ is the guest's own environment
 * (the host file shows the emulator's), auxv is the guest's exec-time auxv
 * block (the host file shows the emulator's — the wrong ISA's AT_HWCAP would
 * send gdb chasing pauth/SVE regsets the ptrace shim doesn't have), and
 * mountstats is the guest mount device list (the host file exposes the real
 * mount namespace). For any guest PID (not just self), the
 * exe/cwd/root symlinks resolve to the guest view too, spliced in path.c from
 * this Machine (self) or the shared PID registry (another guest process).
 * /proc/<pid>/status is synthesized line by line: most of it is a true
 * property of the process being asked about, but the Vm and Rss block,
 * TracerPid, Seccomp, the signal masks, NoNewPrivs and (under --fake-id)
 * Uid/Gid/Groups and the capability sets all describe the emulator instead,
 * and the host kernel's x86_* arch-hook lines describe the host CPU (see
 * put_status); statm and stat carry that same address-space block and are
 * synthesized with it. Another guest process's address-space files (maps,
 * smaps, pagemap, ...) have no guest answer to synthesize and the host's
 * describes the emulator, so those are refused with EACCES rather than passed
 * through -- but for mem, the address space itself, which is a guest answer:
 * this process's own, and a tracee's, moved through the ptrace mailbox while
 * one of its threads is parked at a stop (procfs_mem_rw, "/proc/<pid>/mem").
 * Everything else under /proc stays host-passthrough -- but for a main thread
 * that has ended while its process goes on, whose host thread is only parked
 * ("a task that has ended"). So does stat() of a synthesized name, until the
 * host refuses it: Android's SELinux denies an app getattr and access on the
 * very files it denies the open of (version, stat, loadavg, ...), and a file the
 * guest can cat but not stat is a file `ls -l`, `test -r` and every stat-first
 * tool trips over. procfs_stat_fallback answers from the view then. */
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <dirent.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/sysmacros.h>
#include <sys/vfs.h>
#include <sys/wait.h>

#include "sys.h"
#include "ptrace.h"

enum {
    PF_CMDLINE, PF_MAPS, PF_MOUNTS, PF_MOUNTINFO,
    PF_LOADAVG, PF_UPTIME, PF_VERSION, PF_STAT,
    PF_ENVIRON, PF_MOUNTSTATS, PF_AUXV,
    PF_UIDMAP, PF_GIDMAP, PF_SETGROUPS,
    PF_OVERFLOWID, PF_STATUS, PF_LIMITS, PF_STATM, PF_PIDSTAT, PF_CPUINFO,
    PF_LOCKS, PF_PERS,
    PF_SNAPSHOT,   /* an open-time snapshot with no refresh of its own */
    PF_MEM,        /* /proc/<pid>/mem: not a view at all (procfs_mem_rw) */
    /* The directories of a zombie the host hides ("a zombie the host
     * hides"): /proc/<pid>, its task, and task/<pid>. */
    PF_ZDIR, PF_ZTASK, PF_ZTID,
};
static int pf_is_dir(int kind) { return kind >= PF_ZDIR && kind <= PF_ZTID; }

/* A status file's buffer: the first size, and the ceiling it may grow to. */
#define STATUS_MAX 16384    /* a status file is ~2 KB; Groups: is the long line */
#define STATUS_CAP (1u << 20)   /* refuse to rewrite anything past this */

/* put_mounts format selector. */
enum { MNT_MOUNTS = 0, MNT_MOUNTINFO = 1, MNT_MOUNTSTATS = 2 };

/* Guards the pf_fds refresh registry (one struct Machine per process;
 * these files are opened rarely, so a single lock is fine). */
static pthread_mutex_t pf_lock = PTHREAD_MUTEX_INITIALIZER;

/* Defined below with the rest of the /proc/<pid>/status handling; the refresh
 * path (procfs_pre_read) comes first in this file. */
static int put_status(int fd, struct Machine *m, const char *canon, int self,
                      s32 *tid_out);
static int put_pidstat(int fd, struct Machine *m, const ProcMem *pm,
                       const AsMem *mi, int self, s32 opid, const char *canon,
                       s32 *tid_out);
static int put_statm(int fd, struct Machine *m, const ProcMem *pm,
                     const AsMem *mi, const char *canon);
/* A synthesized file's own attributes, with the stat half at the end. */
static void synth_attrs(int kind, const char *canon, int link, struct stat *st);
static int ended_owner(const char *canon, mode_t mode);
static int stat_forced_deny(void);
/* Leaf lock for the /proc/stat busy estimate — the writers run both with
 * and without pf_lock held (open vs refresh path). */
static pthread_mutex_t est_lock = PTHREAD_MUTEX_INITIALIZER;

/* Fork safety, as in mem.c. Both of this file's locks go in one triple and in
 * this order because they nest -- an estimate writer on the refresh path
 * already holds pf_lock -- so `prepare` has to take the outer one first or it
 * can deadlock against a thread coming the other way. */
/* Raw pthread calls on purpose: chroot_main()'s atfork handlers call these from
 * inside fork(), where the held-lock mask must not move (machine.h,
 * "fork safety"). */
void procfs_locks_take(void) {
    pthread_mutex_lock(&pf_lock);
    pthread_mutex_lock(&est_lock);
}
void procfs_locks_drop(void) {
    pthread_mutex_unlock(&est_lock);
    pthread_mutex_unlock(&pf_lock);
}
void procfs_locks_reinit(void) {
    pthread_mutex_init(&est_lock, NULL);
    pthread_mutex_init(&pf_lock, NULL);
}

/* Tail after any "this process" spelling -- self, own pid, thread-self, or one
 * of our threads' task/<tid> -- else NULL. See proc_self_tail (path.c). */
static const char *self_tail(const char *canon) {
    return proc_self_tail(canon);
}

/* Guest fstype of the rootfs: host statfs magic -> name, "ext4" fallback. */
static const char *rootfs_fstype(const struct Machine *m) {
    static const struct { long magic; const char *name; } tab[] = {
        { 0xEF53,       "ext4"    },
        { 0x9123683E,   "btrfs"   },
        { 0x58465342,   "xfs"     },
        { 0xF2F52010,   "f2fs"    },
        { 0x01021994,   "tmpfs"   },
        { 0x794C7630,   "overlay" },
        { 0x65735546,   "fuse"    },
        { 0x4D44,       "vfat"    },
    };
    struct statfs sf;
    if (statfs(m->rootfs[0] ? m->rootfs : "/", &sf) == 0)
        for (size_t i = 0; i < sizeof tab / sizeof tab[0]; i++)
            if ((long)sf.f_type == tab[i].magic) return tab[i].name;
    return "ext4";
}

/* A mount point in the guest's current view, or 0 when it is not reachable
 * from the current root (chroot / pivot_root) and so has no name there. */
static int mnt_view(struct Machine *m, const char *guest, char *out) {
    char croot[PATH_MAX];
    croot_get(m, croot);
    if (!strcmp(croot, "/")) { strcpy(out, guest); return 1; }
    size_t cl = strlen(croot);
    if (strncmp(guest, croot, cl) || (guest[cl] != 0 && guest[cl] != '/')) return 0;
    strcpy(out, guest[cl] ? guest + cl : "/");
    return 1;
}

/* A path as the kernel prints it in a table (mangle_path, seq_escape): every
 * byte of `set` as a backslash and three octal digits. Returns `s` itself when
 * it holds none, else a copy in *heap for the caller to free (and `s` again,
 * a line read wrong, if there is no memory for one). */
static const char *mangled(const char *s, const char *set, char **heap) {
    *heap = NULL;
    size_t n = strlen(s), k = 0;
    for (const char *p = s; *p; p++) k += strchr(set, *p) != NULL;
    if (!k) return s;
    char *o = malloc(n + 3 * k + 1), *d = o;
    if (!o) return s;
    for (const char *p = s; *p; p++) {
        u8 b = (u8)*p;
        if (!strchr(set, *p)) { *d++ = *p; continue; }
        *d++ = '\\';
        *d++ = (char)('0' + (b >> 6));
        *d++ = (char)('0' + ((b >> 3) & 7));
        *d++ = (char)('0' + (b & 7));
    }
    *d = 0;
    *heap = o;
    return o;
}
/* What a mount table escapes of a mount point and of a device name. */
#define MNT_ESC_PATH " \t\n\\"
#define MNT_ESC_DEV  " \t\n\\#"

/* The guest mount table: the rootfs plus the passthrough zones path.c binds
 * (/proc, /dev/pts, /dev/shm). The devpts and shm rows are omitted under
 * --no-dev, when that passthrough is disabled. Fixed mount IDs; the root's
 * major:minor is real so tools cross-referencing stat().st_dev find it. `fmt`
 * selects the /proc/<pid>/{mounts,mountinfo,mountstats} rendering (MNT_* above). */
static void put_mounts(int fd, struct Machine *m, int fmt) {
    const char *fstype = rootfs_fstype(m);
    unsigned maj = 0, min = 0;
    struct stat st;
    if (stat(m->rootfs[0] ? m->rootfs : "/", &st) == 0) {
        maj = major(st.st_dev);
        min = minor(st.st_dev);
    }
    static const struct {
        const char *src, *dir, *type, *opts, *sopts;
    } pseudo[] = {
        { "proc",   "/proc",    "proc",
          "rw,nosuid,nodev,noexec,relatime", "rw" },
        { "devpts", "/dev/pts", "devpts",
          "rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=666",
          "rw,gid=5,mode=620,ptmxmode=666" },
        { "tmpfs",  "/dev/shm", "tmpfs",  "rw,nosuid,nodev", "rw" },
    };
    /* -bind mounts follow the pseudo rows. Source is the host directory (as the
     * user supplied it); the kernel doesn't tag /proc/mounts entries as "bind",
     * so they read as ordinary mounts, ro or rw per the mount.
     *
     * Every mount point is reported in the guest's own view: after a chroot or
     * a pivot_root the table is otherwise unreadable to its own reader --
     * bubblewrap looks its sandbox mounts up here by the path it just got from
     * readlink(/proc/self/fd/N) -- and mounts outside the current root are
     * dropped, as the kernel drops what is unreachable in the namespace. */
    size_t np = sizeof pseudo / sizeof pseudo[0];
    int chrooted = croot_active(m);
    if (fmt == MNT_MOUNTINFO) {
        dprintf(fd, "1 1 %u:%u / / rw,relatime - %s /dev/root rw\n",
                maj, min, fstype);
        for (size_t i = 0; i < np; i++) {
            if (m->no_dev && !strncmp(pseudo[i].dir, "/dev", 4)) continue;
            if (chrooted) continue;   /* not reachable from the current root */
            dprintf(fd, "%zu 1 0:%zu / %s %s - %s %s %s\n",
                    i + 2, i + 5, pseudo[i].dir, pseudo[i].opts,
                    pseudo[i].type, pseudo[i].src, pseudo[i].sopts);
        }
        for (int i = 0, nb = bind_count(); i < nb; i++) {
            char bg[PATH_MAX], bh[PATH_MAX], bv[PATH_MAX]; int bro;
            if (!bind_get(i, bg, bh, &bro)) continue;   /* skip freed/mid-claim */
            if (!mnt_view(m, bg, bv)) continue;
            struct stat bst;
            unsigned bmaj = maj, bmin = min;
            if (stat(bh, &bst) == 0) {
                bmaj = major(bst.st_dev);
                bmin = minor(bst.st_dev);
            }
            const char *o = bro ? "ro,relatime" : "rw,relatime";
            char *h1, *h2;
            const char *dir = mangled(bv, MNT_ESC_PATH, &h1);
            const char *dev = mangled(bh, MNT_ESC_DEV, &h2);
            dprintf(fd, "%zu 1 %u:%u / %s %s - %s %s %s\n",
                    np + 2 + (size_t)i, bmaj, bmin, dir, o,
                    fstype, dev, bro ? "ro" : "rw");
            free(h1);
            free(h2);
        }
    } else if (fmt == MNT_MOUNTSTATS) {
        /* mountstats: a device line per mount (no NFS per-op stats, since these
         * are all local filesystems). */
        dprintf(fd, "device /dev/root mounted on / with fstype %s\n", fstype);
        for (size_t i = 0; i < np; i++) {
            if (m->no_dev && !strncmp(pseudo[i].dir, "/dev", 4)) continue;
            if (chrooted) continue;
            dprintf(fd, "device %s mounted on %s with fstype %s\n",
                    pseudo[i].src, pseudo[i].dir, pseudo[i].type);
        }
        for (int i = 0, nb = bind_count(); i < nb; i++) {
            char bg[PATH_MAX], bh[PATH_MAX], bv[PATH_MAX];
            if (!bind_get(i, bg, bh, NULL)) continue;
            if (!mnt_view(m, bg, bv)) continue;
            char *h1, *h2;
            const char *dir = mangled(bv, MNT_ESC_PATH, &h1);
            const char *dev = mangled(bh, MNT_ESC_DEV, &h2);
            dprintf(fd, "device %s mounted on %s with fstype %s\n", dev, dir, fstype);
            free(h1);
            free(h2);
        }
    } else {
        dprintf(fd, "/dev/root / %s rw,relatime 0 0\n", fstype);
        for (size_t i = 0; i < np; i++) {
            if (m->no_dev && !strncmp(pseudo[i].dir, "/dev", 4)) continue;
            if (chrooted) continue;
            dprintf(fd, "%s %s %s %s 0 0\n", pseudo[i].src, pseudo[i].dir,
                    pseudo[i].type, pseudo[i].opts);
        }
        for (int i = 0, nb = bind_count(); i < nb; i++) {
            char bg[PATH_MAX], bh[PATH_MAX], bv[PATH_MAX]; int bro;
            if (!bind_get(i, bg, bh, &bro)) continue;
            if (!mnt_view(m, bg, bv)) continue;
            char *h1, *h2;
            const char *dir = mangled(bv, MNT_ESC_PATH, &h1);
            const char *dev = mangled(bh, MNT_ESC_DEV, &h2);
            dprintf(fd, "%s %s %s %s 0 0\n", dev, dir,
                    fstype, bro ? "ro,relatime" : "rw,relatime");
            free(h1);
            free(h2);
        }
    }
}

/* Guest /proc/self/maps from the region list (which stores the guest path of
 * every file mapping for exactly this purpose). Region records keep their
 * creation prot; after mprotect the PTEs are the truth — the loader sets ELF
 * segment protections that way — so emit runs of equal page protection,
 * kernel-style. The pieces of a stack that grew past the host room under its
 * backing are regions of their own and one mapping to the guest
 * (as_same_vma): one line, as the kernel's single vma is. glibc's
 * pthread_getattr_np takes the main thread's stack size from that line and
 * the end of the one before it. */
static void put_maps(int fd, struct Machine *m) {
    char croot[PATH_MAX];
    croot_get(m, croot);   /* before as_lock: the task lock ranks outside it */
    as_lock();
    AddrSpace *as = &m->as;
    for (int i = 0; i < as->nregions; i++) {
        const Region *r = &as->regions[i];
        int last = i;   /* the mapping's top piece */
        while (last + 1 < as->nregions &&
               as_same_vma(&as->regions[last], &as->regions[last + 1]))
            last++;
        u64 end = as->regions[last].end;
        /* Region paths are namespace-absolute guest paths; report them as the
         * guest sees them now (a sandbox that pivot_root'd would not recognize
         * its own mapped files otherwise). */
        char nameview[PATH_MAX];
        const char *name = r->path;
        if (name && name[0] == '/') {
            path_chroot_view_in(croot, name, nameview);
            name = nameview;
        }
        if (!name) {
            if (r->start >= as->brk_start && r->start < as->brk)
                name = "[heap]";
            else if (r->start < as->stack_top && as->stack_top <= end)
                name = "[stack]";
        }
        /* A newline in it is the one byte seq_path escapes here. */
        char *nheap = NULL;
        if (name) name = mangled(name, "\n", &nheap);
        u64 run = r->start;
        u32 prot = as_page_prot(as, run);
        for (u64 pg = r->start + GUEST_PAGE_SIZE; ; pg += GUEST_PAGE_SIZE) {
            u32 p = pg < end ? as_page_prot(as, pg) : ~0u;
            if (p != prot) {
                /* A file mapping names its file by device and inode, as
                 * show_map_vma does; anonymous memory, and an image the
                 * loader copied into it, by 00:00 0. */
                int fid = r->file && r->ino;
                dprintf(fd, "%08llx-%08llx %c%c%c%c %08llx %02x:%02x %llu%s%s\n",
                        (unsigned long long)run, (unsigned long long)pg,
                        (prot & PTE_R) ? 'r' : '-',
                        (prot & PTE_W) ? 'w' : '-',
                        (prot & PTE_X) ? 'x' : '-',
                        r->shared ? 's' : 'p',
                        (unsigned long long)
                            (r->path ? r->file_off + (run - r->start) : 0),
                        fid ? (unsigned)major((dev_t)r->dev) : 0,
                        fid ? (unsigned)minor((dev_t)r->dev) : 0,
                        fid ? (unsigned long long)r->ino : 0ULL,
                        name ? "                   " : "", name ? name : "");
                run = pg;
                prot = p;
            }
            if (pg >= end) break;
        }
        free(nheap);
        i = last;
    }
    as_unlock();
}

/* Load averages and thread count from sysinfo() — the same source the guest's
 * own sysinfo() is marshalled from, so the two views always agree. nr_running
 * and the last-allocated pid are unknowable without /proc/stat (which Android
 * also denies): claim 1 running (the reader is) and our own pid — put_stat's
 * procs_running/processes fabrications must agree with these. */
static void put_loadavg(int fd) {
    struct sysinfo si;
    unsigned long l[3] = { 0, 0, 0 };
    unsigned nproc = 1;
    if (sysinfo(&si) == 0) {
        for (int i = 0; i < 3; i++) l[i] = si.loads[i];
        nproc = si.procs ? si.procs : 1;
    }
    /* loads are fixed-point, scaled by 1 << SI_LOAD_SHIFT (65536) */
    dprintf(fd, "%lu.%02lu %lu.%02lu %lu.%02lu 1/%u %d\n",
            l[0] >> 16, (l[0] & 0xFFFF) * 100 / 65536,
            l[1] >> 16, (l[1] & 0xFFFF) * 100 / 65536,
            l[2] >> 16, (l[2] & 0xFFFF) * 100 / 65536,
            nproc, getpid());
}

/* Try-host-first gate for /proc/stat: 1 when the host denies the file
 * (Android SELinux) or ARM64EMU_PROCSTAT_FORCE_SYNTH forces the fallback in
 * tests; probed once per process, netlink-style. */
static int stat_probe_blocked(void) {
    if (getenv("ARM64EMU_PROCSTAT_FORCE_SYNTH")) return 1;
    fdwin_enter();   /* a descriptor of our own, briefly (machine.h) */
    int fd = open("/proc/stat", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) close(fd);
    fdwin_leave();
    return fd < 0;
}
static int stat_blocked(void) {
    static int blocked = -1;
    return PROBE_ONCE(blocked, stat_probe_blocked());
}

/* A host kernel whose /proc is older than the one sys_uname advertises, so
 * whole fields and lines the guest ABI promises are simply not there to
 * rewrite: /proc/<pid>/stat stops at field 44 (start_data..exit_code are 3.3)
 * and status has no RssAnon/RssFile/RssShmem (4.5). Real on an Android 7
 * device (3.1) and nowhere else, so ARM64EMU_PROCFS_FORCE_OLD stands in for one --
 * it hides exactly those from the host's own files, which is what makes the
 * emulator's two append paths reachable on an ordinary machine. Hidden
 * with them is /proc/thread-self (3.17), which the path walk then follows by
 * itself (path.c). */
static int procfs_old_host(void) {
    static int on = -1;
    return PROBE_ONCE(on, getenv("ARM64EMU_PROCFS_FORCE_OLD") != NULL);
}
int procfs_no_thread_self(void) {
    static int none = -1;
    return PROBE_ONCE(none, procfs_old_host() || access("/proc/thread-self", F_OK) != 0);
}

/* Same try-host-first gate for /proc/sys/kernel/overflow{u,g}id, which Android
 * SELinux denies an app along with the rest of /proc/sys. A guest that cannot
 * read them is not a hypothetical: it is the first thing bubblewrap does, and
 * it dies outright ("Can't read /proc/sys/kernel/overflowuid"). Probed once per
 * file per process; ARM64EMU_OVERFLOWID_FORCE_SYNTH forces the fallback in tests. */
static int overflowid_probe_blocked(int is_gid) {
    if (getenv("ARM64EMU_OVERFLOWID_FORCE_SYNTH")) return 1;
    fdwin_enter();   /* a descriptor of our own, briefly (machine.h) */
    int fd = open(is_gid ? "/proc/sys/kernel/overflowgid"
                         : "/proc/sys/kernel/overflowuid",
                  O_RDONLY | O_CLOEXEC);
    if (fd >= 0) close(fd);
    fdwin_leave();
    return fd < 0;
}
static int overflowid_blocked(int is_gid) {
    static int blocked[2] = { -1, -1 };
    return PROBE_ONCE(blocked[is_gid], overflowid_probe_blocked(is_gid));
}

/* The id a file's owner is reported as when it does not fit the caller's view
 * of it (a 16-bit stat, an unmapped id in a user namespace). 65534 is the
 * kernel's compiled-in default for both sysctls, which is also what every
 * distro ships -- so it is the right answer when the real file is out of
 * reach, and the readable one passes through when it is not. */
static void put_overflowid(int fd) {
    dprintf(fd, "65534\n");
}

/* One line of the host's /proc/locks, as the kernel would show it to a caller
 * in a pid namespace of its own (fs/locks.c). A lock is
 *
 *   N: POSIX  ADVISORY  WRITE 4242 08:01:1234 0 EOF
 *
 * and a request queued behind it follows, with the same N, as
 *
 *   N: -> POSIX  ADVISORY  WRITE 4243 08:01:1234 0 EOF
 *
 * (deeper waiters carry more leading blanks before the arrow). The pid is
 * the fourth field after the number and the optional arrow, whatever the
 * type -- POSIX/FLOCK/OFDLCK/LEASE all print three words before it -- and the
 * file follows it, device and inode: a lock on `own`, spelled as it is there,
 * is the emulator's. Returns 0 to leave the line out, 1 when it was written;
 * *hidden carries "the lock this waiter is queued on was left out" from one
 * line to the next. */
static int put_locks_line(int fd, const char *ln, size_t len, const char *own,
                          int *hidden) {
    size_t i = 0;
    while (i < len && ln[i] != ' ') i++;                /* "N:" */
    while (i < len && ln[i] == ' ') i++;
    int waiter = 0;
    if (i + 2 <= len && ln[i] == '-' && ln[i + 1] == '>') {
        waiter = 1;
        i += 2;
        while (i < len && ln[i] == ' ') i++;
    }
    for (int t = 0; t < 3; t++) {                       /* type, flags, mode */
        while (i < len && ln[i] != ' ') i++;
        while (i < len && ln[i] == ' ') i++;
    }
    size_t ps = i;
    while (i < len && ln[i] != ' ') i++;
    size_t pe = i;
    if (pe == ps || pe == len) {
        /* Not a line this reader understands: never shown as it is, since the
         * one thing known about it is that it may name a host process. */
        if (!waiter) *hidden = 1;
        return 0;
    }
    long pid = strtol(ln + ps, NULL, 10);
    s32 view = proctab_pid_view(pid > 0x7fffffff ? 0x7fffffff : (s32)pid, 0);
    if (!waiter) {
        /* locks_show: a lock whose owner translates to nobody is skipped, and
         * with it everything queued behind it. An OFD lock's -1 is shown. */
        *hidden = (pid > 0 && view == 0) ||
                  (*own && len - pe > strlen(own) && !memcmp(ln + pe, own, strlen(own)));
        if (*hidden) return 0;
    } else if (*hidden) {
        return 0;
    }
    /* lock_get_status: a waiter the caller cannot see is shown with pid 0. */
    if (view == (s32)pid) {
        dprintf(fd, "%.*s\n", (int)len, ln);
    } else {
        dprintf(fd, "%.*s%d%.*s\n", (int)ps, ln, (int)view,
                (int)(len - pe), ln + pe);
    }
    return 1;
}

/* /proc/locks. The host's file lists every record lock on the machine with
 * its holder's host pid, and passed through it named host processes the guest
 * is shown nowhere else -- kill(2), /proc and F_GETLK all hide them. What a
 * kernel shows a caller in a pid namespace is the rule (locks_show,
 * lock_get_status): a lock whose owner the caller cannot see is left out
 * together with the requests queued behind it, a queued request whose owner
 * the caller cannot see is shown with pid 0, and the numbering keeps its
 * gaps, since the iterator counts the hidden entries too. The locks on
 * /dev/zero are left out as well: they are what sessions of the emulator are
 * known to be alive by, this one and any other (path.c, "how long a tmpfs
 * lasts"). Each line keeps its own bytes apart from the pid field, so the
 * fixed-width layout that lslocks(8) and its kind parse survives. Returns 0,
 * or -1 when the host's file cannot be opened (the caller lets the host answer
 * that itself: nothing is disclosed by an open the host refuses). */
static int put_locks(int fd) {
    fdwin_enter();   /* the host file's fd is ours, briefly (machine.h) */
    int hfd = open("/proc/locks", O_RDONLY | O_CLOEXEC);
    if (hfd < 0) { fdwin_leave(); return -1; }
    size_t cap = 16384, n = 0;
    char *buf = malloc(cap);
    while (buf) {
        if (n == cap) {
            char *nb = cap < (1u << 24) ? realloc(buf, cap * 2) : NULL;
            if (!nb) { free(buf); buf = NULL; break; }
            buf = nb; cap *= 2;
        }
        ssize_t r = read(hfd, buf + n, cap - n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        n += (size_t)r;
    }
    close(hfd);
    fdwin_leave();
    if (!buf) return 0;                    /* out of memory: an empty view */
    char own[64] = "";
    struct stat st;
    if (stat("/dev/zero", &st) == 0)
        snprintf(own, sizeof own, " %02x:%02x:%llu ", (unsigned)major(st.st_dev),
                 (unsigned)minor(st.st_dev), (unsigned long long)st.st_ino);
    int hidden = 0;
    for (size_t i = 0; i < n; ) {
        size_t e = i;
        while (e < n && buf[e] != '\n') e++;
        put_locks_line(fd, buf + i, e - i, own, &hidden);
        i = e + 1;
    }
    free(buf);
    return 0;
}

/* /proc/<pid>/limits from the guest's own table rather than the host's.
 *
 * The host file describes the emulator, and for the three limits that bound an
 * address space the emulator's are deliberately not the guest's (see struct
 * Machine rlim[]) -- so passing it through would have shown a guest a "Max
 * address space" nothing was enforcing and hidden the one that was. Column
 * layout and wording are the kernel's (fs/proc/base.c), because this is a file
 * people grep. */
static void put_limits(int fd, struct Machine *m) {
    static const struct { const char *name, *unit; } ln[G_RLIM_NLIMITS] = {
        [G_RLIMIT_CPU]        = { "Max cpu time",           "seconds"   },
        [G_RLIMIT_FSIZE]      = { "Max file size",          "bytes"     },
        [G_RLIMIT_DATA]       = { "Max data size",          "bytes"     },
        [G_RLIMIT_STACK]      = { "Max stack size",         "bytes"     },
        [G_RLIMIT_CORE]       = { "Max core file size",     "bytes"     },
        [G_RLIMIT_RSS]        = { "Max resident set",       "bytes"     },
        [G_RLIMIT_NPROC]      = { "Max processes",          "processes" },
        [G_RLIMIT_NOFILE]     = { "Max open files",         "files"     },
        [G_RLIMIT_MEMLOCK]    = { "Max locked memory",      "bytes"     },
        [G_RLIMIT_AS]         = { "Max address space",      "bytes"     },
        [G_RLIMIT_LOCKS]      = { "Max file locks",         "locks"     },
        [G_RLIMIT_SIGPENDING] = { "Max pending signals",    "signals"   },
        [G_RLIMIT_MSGQUEUE]   = { "Max msgqueue size",      "bytes"     },
        [G_RLIMIT_NICE]       = { "Max nice priority",      NULL        },
        [G_RLIMIT_RTPRIO]     = { "Max realtime priority",  NULL        },
        [G_RLIMIT_RTTIME]     = { "Max realtime timeout",   "us"        },
    };
    dprintf(fd, "%-25s %-20s %-20s %-10s\n",
            "Limit", "Soft Limit", "Hard Limit", "Units");
    for (int i = 0; i < G_RLIM_NLIMITS; i++) {
        char cur[24], max[24];
        GRlimit rl;
        rlim_get(m, i, &rl);   /* the pair, as proc_pid_limits copies it */
        if (rl.rlim_cur == G_RLIM_INFINITY) strcpy(cur, "unlimited");
        else snprintf(cur, sizeof cur, "%llu",
                      (unsigned long long)rl.rlim_cur);
        if (rl.rlim_max == G_RLIM_INFINITY) strcpy(max, "unlimited");
        else snprintf(max, sizeof max, "%llu",
                      (unsigned long long)rl.rlim_max);
        dprintf(fd, "%-25s %-20s %-20s ", ln[i].name, cur, max);
        if (ln[i].unit) dprintf(fd, "%-10s\n", ln[i].unit);
        else            dprintf(fd, "\n");
    }
}

/* Online CPUs, as the synthesized /proc/stat reports them: one cpuN line each,
 * kernel-style (Linux prints the online mask, not the possible one).
 *
 * ARM64EMU_PROCSTAT_HOTPLUG_SIM walks the count down on every sample (N, N-1, ...,
 * 1, N, ...). A host that takes cores offline is what breaks the counters'
 * monotonicity, and no ordinary development or CI machine ever does -- only
 * phones do -- so without this the regression is reachable on an Android
 * device alone. Descending rather than alternating so that consecutive
 * samples nearly always shrink: whether a *random* pattern catches the bug
 * depends on which way the count happened to move between two reads. */
static u64 stat_ncpu(void) {
    static int sim = -1;
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    u64 v = n > 0 ? (u64)n : 1;
    if (PROBE_ONCE(sim, getenv("ARM64EMU_PROCSTAT_HOTPLUG_SIM") != NULL)) {
        static unsigned tick;
        u64 top = v > 4 ? v : 4;
        unsigned t = __atomic_fetch_add(&tick, 1u, __ATOMIC_RELAXED);
        v = top - (u64)(t % (unsigned)top);
    }
    return v;
}

/* CPU-time estimate for the synthesized /proc/stat, in USER_HZ = 100
 * jiffies (matching the G_AT_CLKTCK auxv): the real split is unknowable
 * without the host file, so busy time is the integral of the sysinfo()
 * load average over wall time (seeded from the 15-minute average, advanced
 * by the 1-minute average, capped at ncpu) and idle takes the rest of the
 * elapsed CPU-seconds.
 *
 * Both figures are *accumulated*, never recomputed from the current uptime
 * and CPU count, because ncpu is not a constant: Android hotplugs cores for
 * power (a Nougat armv7 device was measured walking 3 -> 2 -> 3 -> 2 -> 1
 * within fifteen seconds). Deriving the total as up_j * ncpu each time made
 * every core that went offline walk the counters backwards, and a
 * delta-computing reader -- top, vmstat, procps in general -- subtracts
 * consecutive samples, so a backwards step there is not a small error but a
 * huge bogus one. Accumulating instead keeps every increment >= 0 whatever
 * the host does with its cores, which is the one property those readers
 * actually require of the file. */
static void stat_estimate(struct Machine *m, u64 ncpu, u64 *busy_j, u64 *idle_j) {
    struct timespec ts = { 0, 0 };
    clock_gettime(CLOCK_BOOTTIME, &ts);
    u64 now = (u64)ts.tv_sec * 1000000000u + (u64)ts.tv_nsec;
    u64 up_j = (u64)ts.tv_sec * 100 + (u64)ts.tv_nsec / 10000000;
    u64 l1 = 0, l15 = 0;    /* <<16 fixed-point (SI_LOAD_SHIFT) */
    struct sysinfo si;
    if (sysinfo(&si) == 0) { l1 = si.loads[0]; l15 = si.loads[2]; }
    u64 cap = ncpu << 16;
    if (l1 > cap) l1 = cap;
    if (l15 > cap) l15 = cap;
    EMU_LOCK(&est_lock, EMU_LK_EST);
    if (!m->stat_last_ns) {
        /* Seed: split the whole of boot-so-far by the 15-minute average. */
        m->stat_busy = up_j * l15 >> 16;
        u64 total = up_j * ncpu;
        m->stat_idle = total > m->stat_busy ? total - m->stat_busy : 0;
        m->stat_last_ns = now;
    } else if (now > m->stat_last_ns) {
        u64 dt_j = (now - m->stat_last_ns) / 10000000;   /* whole jiffies */
        u64 busy_inc = dt_j * l1 >> 16;                  /* <= dt_j * ncpu */
        m->stat_busy += busy_inc;
        m->stat_idle += dt_j * ncpu - busy_inc;
        /* Advance by what was consumed, not to `now`: a reader polling faster
         * than a jiffy would otherwise throw away the remainder every time and
         * see counters frozen forever. */
        m->stat_last_ns += dt_j * 10000000;
    }
    *busy_j = m->stat_busy;
    *idle_j = m->stat_idle;
    EMU_UNLOCK(&est_lock, EMU_LK_EST);
}

/* Idle jiffies summed across CPUs (field 4 of the host /proc/stat aggregate
 * line); 0 when the file is unreadable or synthesis is forced — then the
 * caller falls back to stat_estimate, so uptime and the synthesized stat
 * report the same idle time. */
static int host_stat_idle(u64 *idle_j) {
    if (stat_blocked()) return 0;
    fdwin_enter();   /* a descriptor of our own, briefly (machine.h) */
    int fd = open("/proc/stat", O_RDONLY | O_CLOEXEC);
    if (fd < 0) { fdwin_leave(); return 0; }
    char buf[256];
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    fdwin_leave();
    if (n <= 0) return 0;
    buf[n] = '\0';
    unsigned long long u, ni, sy, id;
    if (sscanf(buf, "cpu %llu %llu %llu %llu", &u, &ni, &sy, &id) != 4)
        return 0;
    *idle_j = id;
    return 1;
}

/* Uptime with sub-second precision from CLOCK_BOOTTIME (counts suspend, like
 * the real file). The idle field is the sum across CPUs from /proc/stat:
 * the host's when readable, else the same estimate the synthesized
 * /proc/stat reports (so the two files agree). */
static void put_uptime(int fd, struct Machine *m) {
    struct timespec ts = { 0, 0 };
    if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0) {
        struct sysinfo si;
        if (sysinfo(&si) == 0) ts.tv_sec = si.uptime;
    }
    u64 busy_j, idle_j;
    if (!host_stat_idle(&idle_j))
        stat_estimate(m, stat_ncpu(), &busy_j, &idle_j);
    dprintf(fd, "%lld.%02ld %llu.%02llu\n",
            (long long)ts.tv_sec, ts.tv_nsec / 10000000,
            (unsigned long long)(idle_j / 100),
            (unsigned long long)(idle_j % 100));
}

static void put_version(int fd) {
    dprintf(fd, "Linux version %s (arm64emu) (arm64emu) %s\n",
            GUEST_KREL, GUEST_KVER);
}

/* /proc/cpuinfo: an arm64 kernel's, for the CPU this emulator is. The host's
 * file used to pass through -- an x86 host showed an aarch64 guest
 * "GenuineIntel" and x86 flags, and an AArch64 host would advertise Features
 * (sve, sme, ...) the emulator does not implement, so a detector reading the
 * line executes instructions that SIGILL. One block per online host CPU, as
 * c_show walks for_each_online_cpu (a cpuset or an affinity mask hides
 * nothing here, on a kernel either), the Features line spelled from the same
 * HWCAP words the auxv carries (elf_hwcaps), in the kernel's own order and
 * names (arch/arm64/kernel/cpuinfo.c hwcap_str), and the MIDR fields of the
 * part MIDR_EL1 reads as (lib/arm64/sysreg.c: 0x411fd070, a Cortex-A57). A real
 * arm64 kernel prints no "model name" line, and neither does this. */
static const char *const cpuinfo_hwcap_str[] = {
    "fp", "asimd", "evtstrm", "aes", "pmull", "sha1", "sha2", "crc32",
    "atomics", "fphp", "asimdhp", "cpuid", "asimdrdm", "jscvt", "fcma", "lrcpc",
    "dcpop", "sha3", "sm3", "sm4", "asimddp", "sha512", "sve", "asimdfhm",
    "dit", "uscat", "ilrcpc", "flagm", "ssbs", "sb", "paca", "pacg",
};
static const char *const cpuinfo_hwcap2_str[] = {
    "dcpodp", "sve2", "sveaes", "svepmull", "svebitperm", "svesha3", "svesm4",
    "flagm2", "frint", "svei8mm", "svef32mm", "svef64mm", "svebf16", "i8mm",
    "bf16", "dgh", "rng", "bti", "mte", "ecv", "afp", "rpres", "mte3", "sme",
    "smei16i64", "smef64f64", "smei8i32", "smef16f32", "smeb16f32",
    "smef32f32", "smefa64", "wfxt", "ebf16", "sveebf16", "cssc", "rprfm",
    "sve2p1", "sme2", "sme2p1", "smei16i32", "smebi32i32", "smeb16b16",
    "smef16f16", "mops", "hbc",
};

/* The host's online CPU ids, as /sys/devices/system/cpu/online lists them
 * ("0-3,6"); every id below the online count when the file is not there. */
static int cpuinfo_online(int *ids, int max) {
    int n = 0;
    char buf[4096];
    ssize_t len = -1;
    fdwin_enter();   /* a descriptor of our own, briefly (machine.h) */
    int fd = open("/sys/devices/system/cpu/online", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) { len = read(fd, buf, sizeof buf - 1); close(fd); }
    fdwin_leave();
    if (len > 0) {
        buf[len] = 0;
        for (char *p = buf; *p && n < max; ) {
            char *e;
            long a = strtol(p, &e, 10), b = a;
            if (e == p) break;
            if (*e == '-') { b = strtol(e + 1, &e, 10); }
            for (long i = a; i <= b && n < max; i++) ids[n++] = (int)i;
            if (*e != ',') break;
            p = e + 1;
        }
    }
    if (!n) {
        long onln = sysconf(_SC_NPROCESSORS_ONLN);
        if (onln < 1) onln = 1;
        for (long i = 0; i < onln && n < max; i++) ids[n++] = (int)i;
    }
    return n;
}

static void put_cpuinfo(int fd) {
    u64 hwcap, hwcap2;
    elf_hwcaps(&hwcap, &hwcap2);
    int ids[4096];
    int n = cpuinfo_online(ids, (int)(sizeof ids / sizeof ids[0]));
    const u32 midr = 0x411fd070u;   /* as MRS MIDR_EL1 answers (lib/arm64/sysreg.c) */
    for (int i = 0; i < n; i++) {
        dprintf(fd, "processor\t: %d\nBogoMIPS\t: 100.00\nFeatures\t:", ids[i]);
        for (unsigned b = 0; b < sizeof cpuinfo_hwcap_str / sizeof *cpuinfo_hwcap_str; b++)
            if (hwcap & (1ULL << b)) dprintf(fd, " %s", cpuinfo_hwcap_str[b]);
        for (unsigned b = 0; b < sizeof cpuinfo_hwcap2_str / sizeof *cpuinfo_hwcap2_str; b++)
            if (hwcap2 & (1ULL << b)) dprintf(fd, " %s", cpuinfo_hwcap2_str[b]);
        dprintf(fd, "\nCPU implementer\t: 0x%02x\nCPU architecture: 8\n"
                    "CPU variant\t: 0x%x\nCPU part\t: 0x%03x\nCPU revision\t: %d\n\n",
                (midr >> 24) & 0xff, (midr >> 20) & 0xf, (midr >> 4) & 0xfff, midr & 0xf);
    }
}

/* The guest /proc/stat where the host's is unreadable (see stat_blocked).
 * CPU time comes from stat_estimate, all attributed to user; intr and ctxt
 * are honest zeros; btime is exact (wall clock now minus CLOCK_BOOTTIME);
 * processes/procs_running match put_loadavg's own-pid/1 fabrications. */
static void put_stat(int fd, struct Machine *m) {
    u64 ncpu = stat_ncpu(), busy_j, idle_j;
    stat_estimate(m, ncpu, &busy_j, &idle_j);
    dprintf(fd, "cpu  %llu 0 0 %llu 0 0 0 0 0 0\n",
            (unsigned long long)busy_j, (unsigned long long)idle_j);
    for (u64 i = 0; i < ncpu; i++)
        dprintf(fd, "cpu%llu %llu 0 0 %llu 0 0 0 0 0 0\n",
                (unsigned long long)i,
                (unsigned long long)(busy_j / ncpu),
                (unsigned long long)(idle_j / ncpu));
    struct timespec ts = { 0, 0 };
    clock_gettime(CLOCK_BOOTTIME, &ts);
    dprintf(fd, "intr 0\nctxt 0\nbtime %lld\nprocesses %d\n"
                "procs_running 1\nprocs_blocked 0\n"
                "softirq 0 0 0 0 0 0 0 0 0 0 0\n",
            (long long)(time(NULL) - ts.tv_sec), getpid());
}

/* ---- id maps of a faked user namespace ----
 *
 * A guest that thinks it unshared CLONE_NEWUSER writes uid_map, gid_map and
 * setgroups exactly once and expects the values back; the host files describe
 * the *initial* namespace, whose map is fixed, so a real write is refused
 * (bubblewrap dies with "setting up uid map"). These three are therefore
 * synthesized whenever the namespace was faked, and pass through untouched
 * otherwise -- outside the fiction the host file is the truthful answer. The
 * recorded maps are reported, not applied: they change no id the guest sees
 * (that is what --fake-id does).
 *
 * Both spellings are served, because both are used: /proc/self/... by a guest
 * that maps its own ids, and /proc/<child>/... by a parent doing it on the
 * child's behalf -- the usual arrangement, since a process that just unshared
 * generally has no privilege to map anything itself. Cross-process means the
 * maps cannot live in the writer's Machine, so they live in the shared PID
 * registry (proctab.c) and Machine only backs the case where the registry has
 * no answer: no slot for the pid, or a table that degraded off entirely. */

/* Registry-side name for a PF_UIDMAP / PF_GIDMAP kind. */
static int pt_idmap_kind(int kind) {
    return kind == PF_UIDMAP ? PT_IDMAP_UID : PT_IDMAP_GID;
}

/* The kernel's read-back form, one line an extent (uid_m_show). */
static void put_extents(int fd, const IdExtent *e, u32 n) {
    char line[40];
    for (u32 i = 0; i < n; i++) {
        int k = snprintf(line, sizeof line, "%10u %10u %10u\n",
                         e[i].first, e[i].lower_first, e[i].count);
        ssize_t w = write(fd, line, (size_t)k);
        (void)w;
    }
}

/* `pid` is the process whose namespace this is: 0 means our own.
 *
 * Whichever side holds a value wins, rather than the registry unconditionally.
 * The two only ever disagree by one being empty -- a namespace the registry
 * never got a slot for lives in Machine alone, and maps written for us by
 * somebody else reach the registry alone -- so preferring the side that has an
 * answer is what makes a degraded registry cost nothing. */
static void put_idmap(int fd, struct Machine *m, int kind, s32 pid) {
    if (!pid) pid = (s32)getpid();
    int self = pid == (s32)getpid();
    if (kind == PF_SETGROUPS) {
        /* "deny" is a one-way latch, so either side holding it decides. */
        int rdeny = 0;
        int reg = proctab_setgroups_read(pid, &rdeny);
        if (!reg && !self) return;      /* only we can answer from Machine */
        int deny = (reg && rdeny) || (self && m->setgroups_deny);
        const char *s = deny ? "deny\n" : "allow\n";
        ssize_t w = write(fd, s, strlen(s));
        (void)w;
        return;
    }
    IdExtent ext[IDMAP_EXTENTS];
    u32 n = 0;
    int reg = proctab_idmap_read(pid, pt_idmap_kind(kind), ext, &n);
    if (!reg && !self) return;          /* only we can answer from Machine */
    if (reg && n) { put_extents(fd, ext, n); return; }
    if (kind == PF_UIDMAP) put_extents(fd, m->uid_map, m->uid_map_n);
    else                   put_extents(fd, m->gid_map, m->gid_map_n);
}

/* A fork child taking over its parent's user namespace. Maps written *for* the
 * parent reached its registry record and nothing else -- a Machine is private,
 * so whoever wrote them had nowhere else to put them -- which leaves the copy
 * this child inherits empty. Pull them across at fork, so the Machine side is
 * complete: it is the whole answer for a child the registry could find no slot
 * for, and the registry's own copy of them is seeded separately (into the slot
 * reserved for this child before the fork, see proctab.c). */
void procfs_idmap_inherit(struct Machine *m, s32 from) {
    u32 n = 0;
    if (!m->uid_map_set && proctab_idmap_read(from, PT_IDMAP_UID, m->uid_map, &n) && n) {
        m->uid_map_n = (u16)n;
        m->uid_map_set = 1;
    }
    if (!m->gid_map_set && proctab_idmap_read(from, PT_IDMAP_GID, m->gid_map, &n) && n) {
        m->gid_map_n = (u16)n;
        m->gid_map_set = 1;
    }
    int deny = 0;
    if (proctab_setgroups_read(from, &deny) && deny) {
        m->setgroups_deny = 1;   /* a one-way latch: only ever pulled forward */
    }
}

/* The kernel's isspace(): what skip_spaces() steps over and what may follow
 * a field. */
static int ksp(char ch) {
    return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\v' || ch == '\f' || ch == '\r';
}

/* Parse one written map exactly as map_write does (kernel/user_namespace.c):
 * the buffer is a string (a NUL ends it; a line is up to a newline, and a
 * line there is nothing on is an error, not a blank to skip); each of the
 * three fields is a decimal simple_strtoul() -- no sign, no radix prefix,
 * and no overflow error either: the value lands in a u32, so it is the
 * number modulo 2^32, which is why the fields are accumulated in one -- with
 * whitespace after the first two and nothing but whitespace after the third;
 * a first or lower_first of -1 is refused, so is a count of zero or one that
 * carries either range past 2^32, and so is an extent whose upper or lower
 * range meets an earlier extent's; the kernel holds at most IDMAP_EXTENTS,
 * and an empty map is no map. Returns the extent count, or -EINVAL.
 *
 * It used to accumulate in an unsigned long and refuse anything past
 * 0xffffffff -- a value the kernel wraps -- which on an ILP32 host could not
 * even be reached, so the two hosts disagreed with each other and both with
 * the kernel; and it skipped blank lines, took no notice of a wrapping or
 * overlapping extent, and held seven extents' worth of text. */
static int idmap_parse(const u8 *in, size_t len, IdExtent *out) {
    size_t i = 0, end = len;
    for (size_t k = 0; k < len; k++) if (!in[k]) { end = k; break; }   /* memdup_user_nul */
    int n = 0;
    for (;;) {
        /* Find the end of this line. A newline that ends the buffer ends the
         * loop after this line; one followed by more text starts another. */
        size_t eol = i;
        while (eol < end && in[eol] != '\n') eol++;
        int more = eol < end && eol + 1 < end;
        u32 v[3];
        for (int f = 0; f < 3; f++) {
            while (i < eol && ksp((char)in[i])) i++;
            if (i >= eol || in[i] < '0' || in[i] > '9') return -EINVAL;
            u32 acc = 0;
            while (i < eol && in[i] >= '0' && in[i] <= '9')
                acc = acc * 10u + (u32)(in[i++] - '0');
            v[f] = acc;
            /* whitespace must follow the first two fields; the third may end
             * the line */
            if (f < 2 && !(i < eol && ksp((char)in[i]))) return -EINVAL;
        }
        while (i < eol && ksp((char)in[i])) i++;
        if (i < eol) return -EINVAL;             /* trailing junk */
        if (v[0] == 0xffffffffu || v[1] == 0xffffffffu) return -EINVAL;
        if (v[0] + v[2] <= v[0]) return -EINVAL;   /* count 0, or the range wraps */
        if (v[1] + v[2] <= v[1]) return -EINVAL;
        u32 ulast = v[0] + v[2] - 1, llast = v[1] + v[2] - 1;
        for (int k = 0; k < n; k++) {             /* mappings_overlap */
            u32 pu = out[k].first, pl = out[k].lower_first;
            u32 pulast = pu + out[k].count - 1, pllast = pl + out[k].count - 1;
            if (pu <= ulast && pulast >= v[0]) return -EINVAL;
            if (pl <= llast && pllast >= v[1]) return -EINVAL;
        }
        if (n + 1 == IDMAP_EXTENTS && more) return -EINVAL;
        out[n].first = v[0]; out[n].lower_first = v[1]; out[n].count = v[2];
        n++;
        if (!more) break;
        i = eol + 1;
    }
    return n;
}

/* write(2) landing on one of the three files. Enforces the kernel's one-shot
 * rules; returns 1 with *ret set (byte count or -errno) when it consumed the
 * write, 0 to let an ordinary fd take it. `off` is the explicit pwrite-family
 * offset or -1 for the fd's own position: the kernel only accepts a map write
 * at offset 0, and a write that landed in the backing memfd instead would be a
 * silent lie (unformatted on read-back, and the one-shot rule unapplied). */
static int pf_find_locked(struct Machine *m, int fd);

int procfs_pre_write(CPU *c, int fd, const u8 *head, size_t have, size_t len,
                     s64 off, s64 *ret) {
    struct Machine *m = c->m;
    if (!m->pf_fds_count) return 0;   /* unlocked fast path; benign race */
    EMU_LOCK(&pf_lock, EMU_LK_PF);
    int i = pf_find_locked(m, fd);
    if (i < 0) { EMU_UNLOCK(&pf_lock, EMU_LK_PF); return 0; }
    int kind = m->pf_fds[i].kind, acc = m->pf_fds[i].acc;
    s32 tpid = m->pf_fds[i].pid ? m->pf_fds[i].pid : (s32)getpid();
    EMU_UNLOCK(&pf_lock, EMU_LK_PF);
    /* The descriptor's mode, which the kernel checks before anything about
     * the file (FMODE_WRITE in vfs_write): a view opened read-only takes no
     * write. The memfd behind it would have -- a guest could rewrite its own
     * /proc/self/maps, or set an id map through a descriptor it opened
     * O_RDONLY, where a kernel answers EBADF. */
    if (acc == O_RDONLY) { *ret = -EBADF; return 1; }
    if (kind != PF_UIDMAP && kind != PF_GIDMAP && kind != PF_SETGROUPS) return 0;
    if (off < 0) off = lseek(fd, 0, SEEK_CUR);
    if (off != 0) { *ret = -EINVAL; return 1; }
    /* Whose namespace this is decides where the state lives: the registry holds
     * a faked one (that is what lets a parent write its child's maps), Machine
     * only ever answers for us. The two are consulted together, for the reason
     * put_idmap explains. A target the registry has forgotten, and that is not
     * us, is a process that is gone. */
    int self = tpid == (s32)getpid(), err = 0;
    int reg = proctab_userns(tpid);
    if (!reg && !self) { *ret = -ESRCH; return 1; }

    if (kind == PF_SETGROUPS) {
        /* proc_setgroups_write: fewer than 8 bytes, "allow" or "deny" and
         * then nothing but whitespace (a NUL ends the buffer as it does the
         * kernel's copy). "deny" holds only until gid_map is written -- the
         * decision has been used by then -- and is never taken back: "allow"
         * over it is EPERM, and is otherwise a no-op that succeeds, after
         * gid_map too. A prefix ("denyx") used to pass, and "allow" after
         * gid_map used to be refused. */
        if (len >= 8) { *ret = -EINVAL; return 1; }
        if (have < len) { *ret = -EFAULT; return 1; }   /* copy_from_user */
        char kbuf[8];
        memcpy(kbuf, head, len);
        kbuf[len] = 0;
        int deny;
        size_t p;
        if (!strncmp(kbuf, "deny", 4))       { deny = 1; p = 4; }
        else if (!strncmp(kbuf, "allow", 5)) { deny = 0; p = 5; }
        else { *ret = -EINVAL; return 1; }
        while (kbuf[p] && ksp(kbuf[p])) p++;
        if (kbuf[p]) { *ret = -EINVAL; return 1; }
        if (self && (deny ? m->gid_map_set : m->setgroups_deny)) {
            *ret = -EPERM;
            return 1;
        }
        if (reg && proctab_setgroups_write(tpid, deny, &err)) {
            /* Mirror our own writes into Machine so the fallback never
             * contradicts the registry if the slot later goes away. */
            if (!err && self && deny) m->setgroups_deny = 1;
            *ret = err ? err : (s64)len;
            return 1;
        }
        if (!self) { *ret = -ESRCH; return 1; }
        if (deny) m->setgroups_deny = 1;
        *ret = (s64)len;
        return 1;
    }
    /* map_write's order: a write of a page or more is EINVAL before anything
     * else is looked at; then one shot per map, tested before anything is
     * parsed, so a second write is EPERM whatever it holds rather than
     * EINVAL. The registry's own claim is what actually enforces the one
     * shot; this only gets the errno right for the ordinary sequential case. */
    if (len >= 4096) { *ret = -EINVAL; return 1; }
    if (have < len) { *ret = -EFAULT; return 1; }       /* memdup_user_nul */
    int written = self && (kind == PF_UIDMAP ? m->uid_map_set : m->gid_map_set);
    if (reg && !written) {
        IdExtent cur[IDMAP_EXTENTS];
        u32 curn = 0;
        proctab_idmap_read(tpid, pt_idmap_kind(kind), cur, &curn);
        written = curn != 0;
    }
    if (written) { *ret = -EPERM; return 1; }
    IdExtent ext[IDMAP_EXTENTS];
    int n = idmap_parse(head, len, ext);
    if (n < 0) { *ret = n; return 1; }
    IdExtent *mine = kind == PF_UIDMAP ? m->uid_map : m->gid_map;
    u16 *mine_n    = kind == PF_UIDMAP ? &m->uid_map_n : &m->gid_map_n;
    u8  *mine_set  = kind == PF_UIDMAP ? &m->uid_map_set : &m->gid_map_set;
    if (reg && proctab_idmap_write(tpid, pt_idmap_kind(kind), ext, (u32)n, &err)) {
        if (!err && self) {
            memcpy(mine, ext, (size_t)n * sizeof *ext); *mine_n = (u16)n; *mine_set = 1;
        }
        *ret = err ? err : (s64)len;
        return 1;
    }
    if (!self) { *ret = -ESRCH; return 1; }
    memcpy(mine, ext, (size_t)n * sizeof *ext); *mine_n = (u16)n; *mine_set = 1;
    *ret = (s64)len;
    return 1;
}

/* Track an open fd of a time-varying file for refresh-on-rewind. The memfd
 * inode is recorded so a stale entry (fd number reused after a close this
 * table missed: execve's CLOEXEC sweep) is detected and dropped instead of
 * clobbering an innocent file. Returns 0, or -ENOMEM when the table could not
 * grow -- the caller then withholds the descriptor, since an untracked
 * written-through file is a silent lie (its writes land in the memfd). */
/* The canonical path procfs_open is serving, on this thread, for pf_track to
 * record as the name the descriptor's link reads back as. */
static __thread const char *pf_canon;

/* The address space a PF_MEM descriptor is opened on (mem_open), on this
 * thread, for pf_track to record with it. */
struct PfMemId { u64 start; u32 image; u8 none; };
static __thread const struct PfMemId *pf_memid;

static int pf_track(struct Machine *m, int fd, int kind, s32 pid, int self, int acc) {
    struct stat st;
    if (fstat(fd, &st) != 0) return -errno;
    int r = 0;
    EMU_LOCK(&pf_lock, EMU_LK_PF);
    struct PfFd *t = fd_table_room(m->pf_fds, m->pf_fds_count, &m->pf_fds_cap,
                                   sizeof *t);
    if (!t) r = -ENOMEM;
    else {
        m->pf_fds = t;
        t[m->pf_fds_count].fd = fd;
        t[m->pf_fds_count].kind = (u8)kind;
        t[m->pf_fds_count].self = (u8)self;
        t[m->pf_fds_count].acc = (u8)(acc & O_ACCMODE);
        t[m->pf_fds_count].pid = pid;
        t[m->pf_fds_count].dev = (u64)st.st_dev;
        t[m->pf_fds_count].ino = (u64)st.st_ino;
        const struct PfMemId *id = kind == PF_MEM ? pf_memid : NULL;
        t[m->pf_fds_count].mm_start = id ? id->start : 0;
        t[m->pf_fds_count].mm_image = id ? id->image : 0;
        t[m->pf_fds_count].mm_none = id ? id->none : 0;
        /* The name d_path gives it: the self links resolved, as the walk
         * the kernel's open made resolved them. */
        char *nm = t[m->pf_fds_count].name;
        size_t nsz = sizeof t->name;
        int n = -1;
        if (!pf_canon)
            n = -1;
        else if (!strncmp(pf_canon, "/proc/self/", 11))
            n = snprintf(nm, nsz, "/proc/%d/%s", (int)getpid(), pf_canon + 11);
        else if (!strncmp(pf_canon, "/proc/thread-self/", 18))
            n = snprintf(nm, nsz, "/proc/%d/task/%d/%s", (int)getpid(),
                         (int)g_tls.tid, pf_canon + 18);
        else
            n = snprintf(nm, nsz, "%s", pf_canon);
        if (n < 0 || (size_t)n >= nsz) nm[0] = 0;
        m->pf_fds_count++;
    }
    EMU_UNLOCK(&pf_lock, EMU_LK_PF);
    return r;
}

/* Set (to a kind slot) by synth_stat_fill around its procfs_open call, on this
 * thread alone: the view is then built and classified, and pf_hand reports its
 * kind instead of handing a descriptor over. */
static __thread int *pf_probe;

/* Hand a built view to the guest: rewound, CLOEXEC as asked, and tracked --
 * every one of them, since the tracking is what enforces the access mode the
 * guest opened it in (the memfd is O_RDWR). A view the table cannot take is
 * withheld with ENOMEM rather than handed out unenforced: a read-only file
 * that takes writes, or a written-through one whose writes land in the memfd,
 * would be a silent lie either way. Sets *ret and returns 1, as procfs_open's
 * callers expect. (Under pf_probe, *ret is 0 and the view is dropped.) */
static int pf_hand(struct Machine *m, int fd, int kind, s32 pid, int self,
                   int gflags, s64 *ret) {
    if (pf_probe) {   /* procfs_stat_fallback: classified, nothing handed over */
        *pf_probe = kind;
        fdheld_close(fd);
        *ret = 0;
        return 1;
    }
    lseek(fd, 0, SEEK_SET);
    if (!(gflags & O_CLOEXEC)) fcntl(fd, F_SETFD, 0);   /* guest didn't ask */
    if (pf_track(m, fd, kind, pid, self, gflags) < 0) {
        fdheld_close(fd);
        *ret = -ENOMEM;
        return 1;
    }
    *ret = fdheld_forget(fd);
    return 1;
}

/* The kinds regenerated on a rewind (procfs_pre_read). The rest are
 * open-time snapshots, tracked for their access mode alone. */
static int pf_refreshes(int kind) {
    switch (kind) {
    case PF_LOADAVG: case PF_UPTIME: case PF_STAT: case PF_LIMITS: case PF_LOCKS:
    case PF_UIDMAP: case PF_GIDMAP: case PF_SETGROUPS:
    case PF_STATUS: case PF_STATM: case PF_PIDSTAT: case PF_PERS:
        return 1;
    default:
        return 0;
    }
}

/* Look fd up, verifying it is still the memfd the entry was made for (both
 * halves of the identity, as procfs_pre_read explains); a stale entry is
 * dropped. Caller holds pf_lock. Returns the index or -1. */
static int pf_find_locked(struct Machine *m, int fd) {
    int i;
    for (i = 0; i < m->pf_fds_count; i++)
        if (m->pf_fds[i].fd == fd) break;
    if (i == m->pf_fds_count) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || (u64)st.st_ino != m->pf_fds[i].ino ||
        (u64)st.st_dev != m->pf_fds[i].dev) {
        m->pf_fds[i] = m->pf_fds[--m->pf_fds_count];   /* stale: fd reused */
        return -1;
    }
    return i;
}

/* What fstat says of a synthesized file: what a stat of the same name says,
 * the host's answer or the view's where the host gives none (synth_attrs) --
 * the backing would answer for itself, a memfd, 0777, unlinked and the
 * emulator's user's. A name the host no longer has (its process is gone) is
 * the view's too. */
int procfs_fd_stat(struct Machine *m, int fd, struct stat *st) {
    if (!m->pf_fds_count) return 0;   /* unlocked fast path; benign race */
    EMU_LOCK(&pf_lock, EMU_LK_PF);
    int i = pf_find_locked(m, fd);
    int kind = i >= 0 ? m->pf_fds[i].kind : -1;
    char name[sizeof m->pf_fds->name];
    if (i >= 0) strcpy(name, m->pf_fds[i].name);
    EMU_UNLOCK(&pf_lock, EMU_LK_PF);
    if (i < 0) return 0;
    int e = errno;
    struct stat h;
    if (!name[0] || stat_forced_deny() || stat(name, &h) != 0 || !S_ISREG(h.st_mode))
        synth_attrs(kind, name[0] ? name : "/proc", 0, &h);
    if (ended_owner(name, h.st_mode)) h.st_uid = h.st_gid = 0;
    *st = h;
    errno = e;
    return 1;
}

int procfs_fd_name(struct Machine *m, int fd, char *out) {
    if (!m->pf_fds_count) return 0;   /* unlocked fast path; benign race */
    EMU_LOCK(&pf_lock, EMU_LK_PF);
    int i = pf_find_locked(m, fd);
    int ok = i >= 0 && m->pf_fds[i].name[0];
    if (ok) strcpy(out, m->pf_fds[i].name);
    EMU_UNLOCK(&pf_lock, EMU_LK_PF);
    return ok;
}

int procfs_fd_dirname(struct Machine *m, int fd, char *out) {
    if (!m->pf_fds_count) return 0;   /* unlocked fast path; benign race */
    EMU_LOCK(&pf_lock, EMU_LK_PF);
    int i = pf_find_locked(m, fd);
    int ok = i >= 0 && pf_is_dir(m->pf_fds[i].kind) && m->pf_fds[i].name[0];
    if (ok) strcpy(out, m->pf_fds[i].name);
    EMU_UNLOCK(&pf_lock, EMU_LK_PF);
    return ok;
}

int procfs_fd_synth(struct Machine *m, int fd, int *acc) {
    if (!m->pf_fds_count) return 0;   /* unlocked fast path; benign race */
    EMU_LOCK(&pf_lock, EMU_LK_PF);
    int i = pf_find_locked(m, fd);
    if (i >= 0 && acc) *acc = m->pf_fds[i].acc;
    EMU_UNLOCK(&pf_lock, EMU_LK_PF);
    return i >= 0;
}

int procfs_mmap_denied(struct Machine *m, int fd, int shared, int prot_write) {
    if (!m->pf_fds_count) return 0;   /* unlocked fast path; benign race */
    int e = 0;
    EMU_LOCK(&pf_lock, EMU_LK_PF);
    int i = pf_find_locked(m, fd);
    if (i >= 0) {
        int acc = m->pf_fds[i].acc;
        if ((shared && prot_write && acc == O_RDONLY) || acc == O_WRONLY)
            e = EACCES;   /* the mode, before the file is asked anything */
        else switch (m->pf_fds[i].kind) {
        case PF_LOADAVG: case PF_UPTIME: case PF_VERSION: case PF_CPUINFO:
        case PF_STAT: case PF_OVERFLOWID: case PF_LOCKS:
            e = EIO;      /* proc_create'd: proc_reg_mmap with no proc_mmap */
            break;
        default:
            e = ENODEV;   /* a per-process file: file_operations with no mmap */
            break;
        }
    }
    EMU_UNLOCK(&pf_lock, EMU_LK_PF);
    return e;
}

void procfs_unmark_fd(struct Machine *m, int fd) {
    if (!m->pf_fds_count) return;
    EMU_LOCK(&pf_lock, EMU_LK_PF);
    for (int i = 0; i < m->pf_fds_count; i++)
        if (m->pf_fds[i].fd == fd) {
            m->pf_fds[i] = m->pf_fds[--m->pf_fds_count];
            break;
        }
    EMU_UNLOCK(&pf_lock, EMU_LK_PF);
}

/* A second name for a tracked file (dup, F_DUPFD, dup3). The entry is copied
 * whole: the two names share one open file description, so its identity, its
 * kind and whose file it is are the same -- and so is its offset, which is
 * what makes a rewind through either name refresh for both. A write of an id
 * map through the copy then reaches the namespace state exactly as one
 * through the original does, rather than the backing memfd. */
int procfs_track_dup(struct Machine *m, int oldfd, int newfd) {
    if (!m->pf_fds_count || oldfd == newfd) return 0;   /* unlocked fast path */
    int r = 0;
    EMU_LOCK(&pf_lock, EMU_LK_PF);
    int i;
    for (i = 0; i < m->pf_fds_count; i++)
        if (m->pf_fds[i].fd == oldfd) break;
    if (i < m->pf_fds_count) {
        struct stat st;   /* stale (the number was reused): drop, track nothing */
        if (fstat(oldfd, &st) != 0 || (u64)st.st_ino != m->pf_fds[i].ino ||
            (u64)st.st_dev != m->pf_fds[i].dev) {
            m->pf_fds[i] = m->pf_fds[--m->pf_fds_count];
        } else {
            struct PfFd *t = fd_table_room(m->pf_fds, m->pf_fds_count,
                                           &m->pf_fds_cap, sizeof *t);
            if (!t) r = -ENOMEM;
            else {
                m->pf_fds = t;
                t[m->pf_fds_count] = t[i];
                t[m->pf_fds_count].fd = newfd;
                m->pf_fds_count++;
            }
        }
    }
    EMU_UNLOCK(&pf_lock, EMU_LK_PF);
    return r;
}

/* ---- /proc/<pid>/personality ------------------------------------------------
 *
 * The kernel's file is "%08x\n" of the personality of the TASK the directory
 * is for: /proc/<pid>/ and /proc/self/ the thread-group leader's, a
 * task/<tid>/ directory that thread's, /proc/thread-self/ the caller's -- and
 * /proc/<tid>/ of a thread that is not a leader, that thread's. The host's
 * file holds the emulator's own, which is not the guest's (the guest's is
 * virtual: sys_personality), so it is answered from the guest's: this
 * process's threads from the thread registry, another process's from what it
 * published (proctab.c). Reading it takes PTRACE_MODE_ATTACH rights over the
 * task (lock_trace), which yama's ptrace_scope restricts to a descendant: the
 * host's own file is read first, and a refusal there is left for the guest to
 * meet on the host file itself. */

/* The thread group of task `t`: ours when it is one of our threads (the
 * kernel's own pairing test), else the registry's answer. */
static s32 task_group_of(s32 t) {
    s32 self = (s32)getpid();
    if (t == self || syscall(SYS_tgkill, (pid_t)self, (pid_t)t, 0) == 0) return self;
    return proctab_has(t) ? t : proctab_task_tgid(t);
}

/* Has task `tid` of process `tgid` ended, the process going on without it? Of
 * its threads only the main one leaves something behind that says so (path.c,
 * "a main thread that has ended"). */
static int task_ended(s32 tid, s32 tgid) {
    return tid == tgid && proctab_leader_ended(tgid);
}

/* "<digits>/" at *pp: the number, with *pp moved past the slash; 0 if not. */
static s32 pers_num(const char **pp) {
    const char *p = *pp;
    u64 n = 0;
    if (*p < '0' || *p > '9' || proc_num_bad(p)) return 0;
    for (; *p >= '0' && *p <= '9'; p++)
        if ((n = n * 10 + (u64)(*p - '0')) > 0x7fffffff) return 0;
    if (*p != '/') return 0;
    *pp = p + 1;
    return (s32)n;
}

/* Does canon name a personality file? Its task and that task's group. */
static int pers_target(const char *canon, s32 *tgid, s32 *tid) {
    if (strncmp(canon, "/proc/", 6)) return 0;
    const char *p = canon + 6;
    s32 t, g = 0;
    if (!strncmp(p, "self/", 5)) {
        t = g = (s32)getpid();
        p += 5;
    } else if (!strncmp(p, "thread-self/", 12)) {
        t = g_tls.tid;
        g = (s32)getpid();
        p += 12;
        if (strcmp(p, "personality")) return 0;
        *tgid = g; *tid = t;
        return 1;
    } else if (!(t = pers_num(&p))) {
        return 0;
    }
    if (!strncmp(p, "task/", 5)) {
        p += 5;
        s32 n = pers_num(&p);
        if (!n) return 0;
        if (!g) g = task_group_of(t);
        t = n;
    }
    if (strcmp(p, "personality")) return 0;
    if (!g) g = task_group_of(t);
    if (g <= 0) return 0;
    *tgid = g; *tid = t;
    return 1;
}

/* The file's text, for task `tid` of this process (`self`) or of another.
 * -ESRCH once the task is gone, which is what a read of the kernel's file
 * answers then. */
static int put_pers(int fd, struct Machine *m, s32 tid, int self) {
    u32 v;
    if (self) {
        if (!thr_reg_pers(tid, &v)) return -ESRCH;
    } else {
        s32 tgid = task_group_of(tid);
        char tp[64];
        snprintf(tp, sizeof tp, "/proc/%d/task/%d", (int)tgid, (int)tid);
        if (tgid <= 0 || access(tp, F_OK) != 0 ||
            !proctab_pers_get(m, tgid, tid, &v))
            return -ESRCH;
    }
    dprintf(fd, "%08x\n", v);
    return 0;
}

/* May the guest read the task's file at all? The host decides, over its own
 * copy of it: the same task, the same credentials, the same ancestry. */
static int pers_host_readable(const char *canon) {
    fdwin_enter();   /* a descriptor of our own, briefly (machine.h) */
    int hfd = open(canon, O_RDONLY | O_CLOEXEC);
    char b;
    ssize_t n = hfd >= 0 ? read(hfd, &b, 1) : -1;
    if (hfd >= 0) close(hfd);
    fdwin_leave();
    return n == 1;
}

int procfs_pre_read(CPU *c, int fd, s64 off, s64 *ret) {
    struct Machine *m = c->m;
    int refused = 0;
    s64 gone = 0;
    if (!m->pf_fds_count) return 0;   /* unlocked fast path; benign race */
    EMU_LOCK(&pf_lock, EMU_LK_PF);
    /* Device and inode, not the inode alone: the number repeats across
     * filesystems, and everything below rewrites this descriptor from byte
     * zero -- an entry that matched a recycled fd by luck would truncate
     * whatever the guest opened next. */
    int i = pf_find_locked(m, fd);
    if (i < 0) goto out;
    /* A view opened write-only (an id map about to be written) is not for
     * reading: EBADF, as vfs_read answers for the kernel's own file. */
    if (m->pf_fds[i].acc == O_WRONLY) { refused = 1; goto out; }
    if (!pf_refreshes(m->pf_fds[i].kind)) goto out;   /* an open-time snapshot */
    if (off < 0) off = lseek(fd, 0, SEEK_CUR);
    if (off != 0) goto out;   /* mid-file: keep the current snapshot */
    if (ftruncate(fd, 0) != 0) goto out;   /* memfd: cannot fail in practice */
    lseek(fd, 0, SEEK_SET);
    switch (m->pf_fds[i].kind) {
    case PF_LOADAVG: put_loadavg(fd);   break;
    case PF_UPTIME:  put_uptime(fd, m); break;
    case PF_STAT:    put_stat(fd, m);   break;
    case PF_LIMITS:  put_limits(fd, m); break;   /* setrlimit since the open */
    case PF_LOCKS:   put_locks(fd);     break;   /* locks come and go */
    /* Re-read after a write must show what was written -- by us or, for a
     * child's namespace, by whoever set it up. */
    case PF_UIDMAP: case PF_GIDMAP: case PF_SETGROUPS:
        put_idmap(fd, m, m->pf_fds[i].kind, m->pf_fds[i].pid);
        break;
    /* The rewritten lines (TracerPid, Seccomp, the signal masks) change over a
     * process's life, so a re-read must go back to the host file. The tid the
     * open resolved names it directly -- /proc/<tid> works for a non-leader
     * thread too -- so no spelling of the original path has to be kept. Once
     * the process is gone every read from the start is ESRCH, as of the
     * kernel's file, so its row stays. */
    case PF_STATUS: {
        char path[64];
        snprintf(path, sizeof path, "/proc/%d/status", (int)m->pf_fds[i].pid);
        if (put_status(fd, m, path, m->pf_fds[i].self, NULL) == -1) gone = -ESRCH;
        break;
    }
    /* As PF_STATUS: what these say changes as the process runs, the figures
     * for another guest come from its registry entry -- its process's, when
     * the file is a thread's -- and the rest from its host file, and the tid
     * the open resolved names that file directly. */
    case PF_STATM: case PF_PIDSTAT: {
        int self = m->pf_fds[i].self;
        s32 tid = m->pf_fds[i].pid;
        s32 tgid = self ? (s32)getpid() : task_group_of(tid);
        char path[64];
        AsMem lm, *mi = NULL;
        ProcMem pm;
        snprintf(path, sizeof path, "/proc/%d/%s", (int)tid,
                 m->pf_fds[i].kind == PF_STATM ? "statm" : "stat");
        if (task_ended(tid, tgid) || (!self && proctab_zombie(tgid))) {
            memset(&pm, 0, sizeof pm);   /* ended since the open: no mm */
        } else if (self) {
            as_procmem(&m->as, &pm);
            as_meminfo(&m->as, &lm);
            if (lm.rss_ok) mi = &lm;
        } else if (!proctab_mem_get(tgid, &pm)) {
            /* No process, or one that has published nothing so far. */
            if (!proctab_has(tgid)) gone = -ESRCH;
            break;
        }
        int st = m->pf_fds[i].kind == PF_STATM
                     ? put_statm(fd, m, &pm, mi, path)
                     : put_pidstat(fd, m, &pm, mi, self, self ? 0 : tgid,
                                   path, NULL);
        if (st == -1) gone = -ESRCH;
        break;
    }
    /* The task's personality now: a personality() since the open shows. */
    case PF_PERS:
        gone = put_pers(fd, m, m->pf_fds[i].pid, m->pf_fds[i].self);
        break;
    }
    lseek(fd, 0, SEEK_SET);
out:
    EMU_UNLOCK(&pf_lock, EMU_LK_PF);
    if (refused) { *ret = -EBADF; return 1; }
    if (gone) { *ret = gone; return 1; }
    return 0;
}

/* Anonymous backing for a synthesized /proc view. a64_anonfd falls back to an
 * unlinked temp file on hosts whose kernel predates memfd_create (< 3.17 —
 * Android 7): without that, every synthesized open here silently fell through
 * to the HOST file, and a guest read the emulator's own Uid lines, mount
 * table and environment. */
static int synth_memfd(void) {
    /* ARM64EMU_PROCSYNTH_FORCE_FAIL: pretend there is no anonymous backing at all
     * -- the tier a host with neither memfd_create nor a writable directory is
     * served by. What matters about that tier is that it must not degrade into
     * handing the guest the emulator's own /proc files, so the suite runs the
     * leak check over it. Probed once per process (a fork inherits it). */
    static int forced = -1;
    if (PROBE_ONCE(forced, getenv("ARM64EMU_PROCSYNTH_FORCE_FAIL") != NULL)) {
        errno = ENOSYS;
        return -1;
    }
    /* Held from birth: the view is built over several writes, some under
     * the emulator's locks, before the guest gets the number -- a sibling's
     * fork meanwhile must not hand its child the half-built file (machine.h,
     * "the emulator's own descriptors"). procfs_open lets go of it with
     * fdheld_forget as it hands it over, and closes it with fdheld_close. */
    fdwin_enter();
    int fd = fdheld_add(a64_anonfd("proc-synth"));
    fdwin_leave();
    return fd;
}

/* What to answer when there is no anonymous backing for a synthesized view.
 * Never 0 ("fall through to the host file"): these files describe the EMULATOR
 * -- its environment, command line, address space, mount table, limits -- and
 * handing them to the guest is the leak the synthesis exists to prevent. A
 * guest that ran the process out of descriptors gets the error its own open(2)
 * would have hit; anything else reads as a file that is not there. */
static s64 synth_denied(void) {
    return (errno == EMFILE || errno == ENFILE) ? -errno : -ENOENT;
}

/* ---- /proc/<pid>/mem ----
 *
 * The kernel's mem file (fs/proc/base.c: mem_open, mem_rw, mem_lseek) is the
 * address space of the process it was opened on, at the address its position
 * names, moved a page at a time the way a tracer's ptrace moves it
 * (FOLL_FORCE: the guest's protection does not stop it, the hole under a
 * stack grows; mem.c, copy_*_guest_force). It is a debugger's way into its
 * inferior -- gdb moves every byte through it once a write to /proc/self/mem
 * has shown that works, gdbserver knows no other way -- and a process's way
 * into its own memory, which the host file is the emulator's.
 *
 * This process's own is moved here and now. Another's is out of this
 * emulator's reach but through the ptrace mailbox (ptracetab.c,
 * ptrace_mem_block): served by a thread of it the caller traces that is
 * parked at a stop, which is where a debugger reads it. That is the open's
 * condition too -- the caller traces the process -- where the kernel's is
 * that it could attach to it (PTRACE_MODE_ATTACH); and a transfer no thread
 * is parked to serve fails as a page the kernel cannot reach does, EIO, where
 * the kernel would have read a running tracee's memory.
 *
 * The descriptor holds the address space it was opened on, as the kernel's
 * holds the mm: once that process has exited, or exec'd another image, it
 * moves nothing (0, end of file: gdb's sign that the address space is gone).
 * Which one it was is the registry's starttime and image generation at the
 * open (proctab_image_of) -- for a task's that has ended, none at all.
 *
 * The position is any u64 (FMODE_UNSIGNED_OFFSET: past 2^63 is a position
 * too, a tagged address) and the open description's, shared by its dups and
 * a fork's copies as f_pos is: the first 8 bytes of the memfd behind it,
 * which holds nothing else. Its own offset would not do -- a memfd's ends at
 * 2^44 bytes on an ILP32 host, below where the guest's stack is. Hence the
 * guards where a call would reach the memfd's content (procfs_mem_spliced,
 * procfs_mem_truncate, procfs_mem_fallocate). Two threads moving through one
 * description at its position at once race on it, where the kernel's
 * f_pos_lock orders them. */

static int mem_reads(int acc)  { return acc == O_RDONLY || acc == O_RDWR; }
static int mem_writes(int acc) { return acc == O_WRONLY || acc == O_RDWR; }

static u64 mem_pos(int fd) {
    u64 p = 0;
    if (pread(fd, &p, sizeof p, 0) != (ssize_t)sizeof p) p = 0;
    return p;
}

static void mem_pos_set(int fd, u64 p) {
    ssize_t w = pwrite(fd, &p, sizeof p, 0);
    (void)w;   /* in place, within the memfd's 8 bytes: nothing to fail */
}

/* fd's PF_MEM entry, copied out: 1, or 0 when fd is no such descriptor. */
static int mem_fd(struct Machine *m, int fd, struct PfFd *out) {
    if (!__atomic_load_n(&m->pf_mem_seen, __ATOMIC_RELAXED)) return 0;
    EMU_LOCK(&pf_lock, EMU_LK_PF);
    int i = pf_find_locked(m, fd);
    int ok = i >= 0 && m->pf_fds[i].kind == PF_MEM;
    if (ok) *out = m->pf_fds[i];
    EMU_UNLOCK(&pf_lock, EMU_LK_PF);
    return ok;
}

/* The open of /proc/<tgid>/mem, this process's own (`self`) or another's,
 * or that of a task that has ended (`gone`), in the kernel's order: the
 * walk's ENOTDIR, the inode's permission (0600, the owner's -- an ended
 * task's root's, task_dump_owner finding no mm), then mem_open's mm_access.
 * Sets *ret, returns 1, as procfs_open's callers expect. */
static int mem_open(CPU *c, s32 tgid, int self, int gone, int gflags, s64 *ret) {
    struct Machine *m = c->m;
    struct PfMemId id = { 0, 0, 0 };
    if (gflags & G_O_DIRECTORY) { *ret = -ENOTDIR; return 1; }
    if (gone) {
        /* Root opens one onto no address space at all: mm_access finds no
         * mm, and the file reads and writes nothing. */
        if (!fake_root(m)) { *ret = -EACCES; return 1; }
        id.none = 1;
    } else if (self) {
        u32 im;
        if (!proctab_image_of(tgid, &id.start, &im)) id.start = 0;
        id.image = proctab_image_gen();
    } else if (!ptrace_tgid_mine(tgid) ||
               !proctab_image_of(tgid, &id.start, &id.image)) {
        *ret = -EACCES;   /* mm_access's refusal: no tracee of ours */
        return 1;
    }
    int fd = synth_memfd();
    if (fd < 0) { *ret = synth_denied(); return 1; }   /* never the host file */
    mem_pos_set(fd, 0);
    if (mem_pos(fd) != 0 || lseek(fd, 0, SEEK_END) != (off_t)sizeof(u64)) {
        fdheld_close(fd);   /* no room for the position: withheld, as pf_hand's */
        *ret = -ENOMEM;
        return 1;
    }
    /* Before the descriptor exists for the guest: from here on the read and
     * write families look for one (procfs_mem_hook, sys.h). */
    __atomic_store_n(&m->pf_mem_seen, 1, __ATOMIC_RELAXED);
    const struct PfMemId *outer = pf_memid;
    pf_memid = &id;
    int r = pf_hand(m, fd, PF_MEM, tgid, self, gflags, ret);
    pf_memid = outer;
    return r;
}

/* Is the address space the descriptor was opened on still there
 * (mmget_not_zero)? This process's own while no exec has replaced its
 * image; another's -- or, in a fork child, the parent's own that the child's
 * copy of the descriptor still names -- while the registry knows that process
 * by the same starttime and image. */
static int mem_alive(const struct PfFd *e) {
    if (e->mm_none) return 0;
    if (e->pid == (s32)getpid()) return e->mm_image == proctab_image_gen();
    u64 st;
    u32 im;
    return e->mm_start && proctab_image_of(e->pid, &st, &im) &&
           st == e->mm_start && im == e->mm_image;
}

/* mem_rw: `len` bytes between the address space and the guest's buffer at
 * `buf`, from *pos on, a page at a time -- the count moved, EIO when the
 * address space gave nothing, EFAULT (the count lost with it) when the
 * buffer failed, and *pos advanced past what was moved, error or not; but 0
 * for an address space gone, *pos untouched. */
static s64 mem_xfer(CPU *c, const struct PfFd *e, int write, u64 buf, u64 len,
                    u64 *pos) {
    if (!mem_alive(e)) return 0;
    int self = e->pid == (s32)getpid();
    u8 page[GUEST_PAGE_SIZE];
    u64 addr = *pos;
    s64 copied = 0;
    while (len) {
        size_t n = len < sizeof page ? (size_t)len : sizeof page;
        if (write && copy_from_guest(c, page, buf, n) < 0) { copied = -EFAULT; break; }
        long got;
        if (self)
            got = (long)(write ? copy_to_guest_force(c, addr, page, n)
                               : copy_from_guest_force(c, page, addr, n));
        else if ((got = ptrace_mem_block(e->pid, addr, page, n, write)) < 0)
            got = 0;   /* no thread parked to serve it: out of reach */
        if (!got) {
            if (!copied) copied = -EIO;
            break;
        }
        if (!write && copy_to_guest(c, buf, page, (size_t)got) < 0) {
            copied = -EFAULT;
            break;
        }
        buf += (u64)got;
        addr += (u64)got;
        copied += got;
        len -= (u64)got;
    }
    *pos = addr;
    return copied;
}

/* rw_verify_area for a file with unsigned offsets: a position past 2^63 is
 * one, as long as the transfer does not run past 2^64. */
static int mem_overflows(u64 pos, u64 count) {
    return (s64)pos < 0 && count >= (u64)0 - pos;
}

/* The guest's iovec array, as import_iovec takes it: at most UIO_MAXIOV
 * segments (the count narrowed to an unsigned, as there), no length negative
 * as an ssize_t, every segment user memory (access_ok), the total clamped to
 * MAX_RW_COUNT. The segment count, *v (to free) and *tot, or -errno. */
static int mem_import(CPU *c, u64 va, u64 cnt, GIovec **v, u64 *tot) {
    unsigned n = (unsigned)cnt;
    *v = NULL;
    *tot = 0;
    if (n > 1024) return -EINVAL;
    if (!n) return 0;
    GIovec *g = malloc((size_t)n * sizeof *g);
    if (!g) return -ENOMEM;
    int e = copy_from_guest(c, g, va, (size_t)n * sizeof *g) < 0 ? -EFAULT : 0;
    for (unsigned i = 0; !e && i < n; i++)
        if ((s64)g[i].iov_len < 0) e = -EINVAL;
    u64 t = 0;
    for (unsigned i = 0; !e && i < n; i++) {
        if (!guest_access_ok(g[i].iov_base, g[i].iov_len)) { e = -EFAULT; break; }
        if (g[i].iov_len > A64_MAX_RW_COUNT - t) g[i].iov_len = A64_MAX_RW_COUNT - t;
        t += g[i].iov_len;
    }
    if (e) { free(g); return e; }
    *v = g;
    *tot = t;
    return (int)n;
}

int procfs_mem_rw(CPU *c, int fd, int write, int vec, u64 buf, u64 len,
                  int cur, s64 pos, u32 flags, s64 *ret) {
    struct PfFd e;
    if (!mem_fd(c->m, fd, &e)) return 0;
    if (!cur && pos < 0) { *ret = -EINVAL; return 1; }   /* ksys_pread64, do_preadv */
    if (!(write ? mem_writes(e.acc) : mem_reads(e.acc))) { *ret = -EBADF; return 1; }
    u64 p;
    if (!vec) {   /* vfs_read, vfs_write */
        if (!guest_access_ok(buf, len)) { *ret = -EFAULT; return 1; }
        p = cur ? mem_pos(fd) : (u64)pos;
        if (mem_overflows(p, len)) { *ret = -EOVERFLOW; return 1; }
        *ret = mem_xfer(c, &e, write, buf, rw_count(len), &p);
    } else {      /* vfs_readv, vfs_writev: do_loop_readv_writev */
        GIovec *v;
        u64 tot;
        int n = mem_import(c, buf, len, &v, &tot);
        if (n < 0) { *ret = n; return 1; }
        p = cur ? mem_pos(fd) : (u64)pos;
        s64 done = 0;
        if (!tot)
            done = 0;   /* nothing to move: no question asked of the file */
        else if (mem_overflows(p, tot))
            done = -EOVERFLOW;
        else if (flags & ~1u /* RWF_HIPRI */)
            done = -EOPNOTSUPP;   /* a file with no read_iter takes no other */
        else for (int i = 0; i < n; i++) {
            if (!v[i].iov_len) continue;   /* the kernel's call moves nothing */
            s64 r = mem_xfer(c, &e, write, v[i].iov_base, v[i].iov_len, &p);
            if (r < 0) {
                if (!done) done = r;
                break;
            }
            done += r;
            if ((u64)r != v[i].iov_len) break;
        }
        free(v);
        *ret = done;
    }
    /* ksys_read and the rest: the position moves only with a call that did
     * not fail, and then as far as mem_rw left it. */
    if (cur && *ret >= 0) mem_pos_set(fd, p);
    return 1;
}

int procfs_mem_lseek(CPU *c, int fd, s64 off, u32 whence, s64 *ret) {
    struct PfFd e;
    if (!mem_fd(c->m, fd, &e)) return 0;
    u64 p;
    if (whence == SEEK_SET)      p = (u64)off;
    else if (whence == SEEK_CUR) p = mem_pos(fd) + (u64)off;
    else { *ret = -EINVAL; return 1; }
    mem_pos_set(fd, p);
    *ret = (s64)p;   /* force_successful_syscall_return: whatever it reads as */
    return 1;
}

/* procfs's superblock keeps alloc_super's s_maxbytes, MAX_NON_LFS. */
#define PROC_MAXBYTES 0x7fffffffLL

/* The other end of a splice-family call, as the kernel asks about it:
 * F_GETFL's access mode writes (FMODE_WRITE), and what kind of file it is. */
static int mem_out_writes(int out) {
    int fl = fd_getfl(out);   /* a description of ours: its own mode */
    return fl >= 0 && mem_writes(fl & O_ACCMODE);
}

/* Is `out` a pipe (get_pipe_info: an anonymous one or a FIFO)? */
static int mem_out_pipe(int out) {
    struct stat st;
    return fstat(out, &st) == 0 && S_ISFIFO(st.st_mode);
}

/* The source of the three, which have no splice_read to call, each in its own
 * order (do_sendfile; __do_splice and do_splice; the copy_file_range
 * syscall, then generic_copy_file_checks). Short of the splice_read, what the
 * kernel asks of a pipe at the other end -- wait_for_space: no reader left,
 * EPIPE; full, EAGAIN, or a wait for room -- is not asked: the answer below
 * comes at once. */
int procfs_mem_sendfile(CPU *c, int in, int out, const s64 *pos, u64 count, s64 *ret) {
    struct PfFd e;
    if (!mem_fd(c->m, in, &e)) return 0;
    u64 p = pos ? (u64)*pos : mem_pos(in);
    int fl = fd_getfl(out);   /* a description of ours: its own mode */
    if (!mem_reads(e.acc))            *ret = -EBADF;
    else if ((s64)count < 0)          *ret = -EINVAL;      /* rw_verify_area */
    else if (mem_overflows(p, count)) *ret = -EOVERFLOW;
    else if (fl < 0 || !mem_writes(fl & O_ACCMODE)) *ret = -EBADF;
    /* pos + count past the smaller of the two superblocks' s_maxbytes --
     * procfs's -- is cut there, and is EOVERFLOW from a position at or past
     * it; a position past 2^63 (negative as the loff_t this asks it of) is
     * cut, to a count that is never 0. */
    else if ((s64)p > PROC_MAXBYTES || ((s64)p == PROC_MAXBYTES && count))
                                      *ret = -EOVERFLOW;
    /* do_splice_direct: no appending file takes a splice. */
    else if (!mem_out_pipe(out) && (fl & O_APPEND)) *ret = -EINVAL;
    /* do_splice_read: nothing to move is nothing moved, before the
     * splice_read the file has none of is asked for. */
    else if (!count && (s64)p >= 0)   *ret = 0;
    else                              *ret = -EINVAL;
    return 1;
}

int procfs_mem_splice(CPU *c, int in, int out, u64 off_in, u64 off_out, u64 len,
                      s64 *ret) {
    struct PfFd e;
    if (!mem_fd(c->m, in, &e)) return 0;
    int opipe = mem_out_pipe(out);
    s64 oi = 0, oo;
    /* __do_splice: an offset for a pipe end, then the offsets' copy-in;
     * do_splice: both ends' modes, then -- read into a pipe -- the range
     * (rw_verify_area), and no splice_read; between two files that are no
     * pipes there is no splice at all. */
    if (opipe && off_out)                                     *ret = -ESPIPE;
    else if ((off_out && copy_from_guest(c, &oo, off_out, 8) < 0) ||
             (off_in && copy_from_guest(c, &oi, off_in, 8) < 0)) *ret = -EFAULT;
    else if (!mem_reads(e.acc) || !mem_out_writes(out))      *ret = -EBADF;
    else if (opipe && (s64)len >= 0 &&
             mem_overflows(off_in ? (u64)oi : mem_pos(in), len)) *ret = -EOVERFLOW;
    else                                                      *ret = -EINVAL;
    return 1;
}

int procfs_mem_copy_range(CPU *c, int in, int out, u32 flags, s64 *ret) {
    struct PfFd e;
    if (!mem_fd(c->m, in, &e)) return 0;
    struct stat st;
    int fl = fd_getfl(out);   /* a description of ours: its own mode */
    if (flags)                                          *ret = -EINVAL;
    else if (fstat(out, &st) != 0)                      *ret = -EBADF;
    else if (S_ISDIR(st.st_mode))                       *ret = -EISDIR;
    else if (!S_ISREG(st.st_mode))                      *ret = -EINVAL;
    else if (!mem_reads(e.acc) || fl < 0 || !mem_writes(fl & O_ACCMODE) ||
             (fl & O_APPEND))                           *ret = -EBADF;
    else                                                *ret = -EXDEV;   /* procfs is another superblock */
    return 1;
}

int procfs_mem_truncate(CPU *c, int fd, s64 len, s64 *ret) {
    struct PfFd e;
    if (!mem_fd(c->m, fd, &e)) return 0;
    /* do_sys_ftruncate, then proc_setattr's setattr_prepare: a size past the
     * file's (0) is held to RLIMIT_FSIZE and the superblock's maximum, and
     * nothing is truncated at all. */
    struct rlimit rl;
    if (len < 0 || !mem_writes(e.acc))
        *ret = -EINVAL;
    else if (len > 0 && getrlimit(RLIMIT_FSIZE, &rl) == 0 &&
             rl.rlim_cur != RLIM_INFINITY && (u64)len > (u64)rl.rlim_cur) {
        syscall(SYS_tgkill, getpid(), g_tls.tid, SIGXFSZ);   /* inode_newsize_ok */
        *ret = -EFBIG;
    } else if (len > PROC_MAXBYTES)
        *ret = -EFBIG;
    else
        *ret = 0;
    return 1;
}

int procfs_mem_fallocate(CPU *c, int fd, int mode, s64 off, s64 len, s64 *ret) {
    struct PfFd e;
    if (!mem_fd(c->m, fd, &e)) return 0;
    /* vfs_fallocate, 6.1's: the arguments, the mode -- KEEP_SIZE 1, PUNCH_HOLE
     * 2, COLLAPSE_RANGE 8, ZERO_RANGE 0x10, INSERT_RANGE 0x20, UNSHARE_RANGE
     * 0x40 --, the descriptor, the size; then a file with no fallocate of its
     * own. */
    if (off < 0 || len <= 0)                    *ret = -EINVAL;
    else if (mode & ~0x7b)                      *ret = -EOPNOTSUPP;
    else if ((mode & 0x12) == 0x12)             *ret = -EOPNOTSUPP;
    else if ((mode & 0x02) && !(mode & 0x01))   *ret = -EOPNOTSUPP;
    else if (((mode & 0x08) && (mode & ~0x08)) ||
             ((mode & 0x20) && (mode & ~0x20)) ||
             ((mode & 0x40) && (mode & ~0x41))) *ret = -EINVAL;
    else if (!mem_writes(e.acc))                *ret = -EBADF;
    else if ((u64)off + (u64)len > (u64)PROC_MAXBYTES) *ret = -EFBIG;
    else                                        *ret = -EOPNOTSUPP;
    return 1;
}

/* Does this status line carry exactly this key? ("Seccomp" must not match
 * "Seccomp_filters:", so the colon is part of the test.) */
static int is_key(const char *line, const char *key) {
    if (*line != *key) return 0;      /* most are told apart by this alone */
    size_t n = strlen(key);
    return !strncmp(line, key, n) && line[n] == ':';
}

/* ---- the guest's own memory footprint ----
 *
 * Every size a guest can read about itself -- the Vm and Rss block of
 * /proc/<pid>/status, all of /proc/<pid>/statm, and the address fields of
 * /proc/<pid>/stat -- describes the GUEST's address space, which the emulator
 * knows exactly (mem.c keeps the region list) and the host file does not: the
 * host process is the emulator, holding the guest's memory plus its own code,
 * software page tables, JIT cache and malloc, at its own foreign-ISA
 * addresses. Left alone, a guest that had mapped 74 MB read VmSize 145 MB, a
 * VmStk of 148 kB for an 8 MB stack, and a VmExe naming the emulator's text.
 * It is the same reason /proc/<pid>/limits is synthesized, and the same reason
 * RLIMIT_AS and RLIMIT_DATA are enforced here rather than handed to the host:
 * the two must describe one address space, or a guest reading its own usage
 * against its own limit gets nonsense.
 *
 * Another guest process's sizes are not in reach of its own region list --
 * that lives in its own emulator and is not shared -- so they come from what
 * it published in the shared PID registry (proctab.c) on every change to its
 * address space. All three files take that route, because all three describe
 * one address space and a reader may compare them: status reporting 81804 kB
 * where that process's own stat and statm reported 9948 is worse than either
 * figure alone.
 *
 * The resident half is the exception, and the one thing here that is not the
 * guest's own: sampling it means walking the address space being described
 * (mincore, in as_meminfo), which a reader can do only for itself and only on
 * a host that answers. Everywhere else the host's figure stands -- bounded, so
 * that a resident set larger than the whole address space that holds it can
 * never be reported (rss_bound). */
#define PG_UP_G(x) (((x) + GUEST_PAGE_MASK) & ~(u64)GUEST_PAGE_MASK)

/* The executable's code span out of a ProcMem, split as task_mem splits it:
 * the executable's own code span is "text", everything else executable and
 * unwritable -- the interpreter, the shared libraries -- is "lib". */
static void pm_text_lib(const ProcMem *pm, u64 *text, u64 *lib) {
    u64 t = 0;
    if (pm->end_code > pm->start_code)
        t = PG_UP_G(pm->end_code) - (pm->start_code & ~(u64)GUEST_PAGE_MASK);
    if (t > pm->exec) t = pm->exec;   /* task_mem: text = min(text, exec_vm) */
    *text = t;
    *lib = pm->exec - t;
}

/* The status lines this answers, in the kernel's own order. VM_RSSFIRST..
 * VM_RSSLAST are the ones that need a resident-set sample; the rest are sizes,
 * which come out of the ProcMem every guest process publishes. */
enum {
    VM_PEAK, VM_SIZE, VM_LCK, VM_PIN,
    VM_HWM, VM_RSS, VM_RSSANON, VM_RSSFILE, VM_RSSSHMEM,
    VM_DATA, VM_STK, VM_EXE, VM_LIB, VM_PTE, VM_SWAP, VM_NKEYS
};
#define VM_RSSFIRST VM_HWM
#define VM_RSSLAST  VM_RSSSHMEM
static const char *const vm_keys[VM_NKEYS] = {
    "VmPeak", "VmSize", "VmLck", "VmPin",
    "VmHWM", "VmRSS", "RssAnon", "RssFile", "RssShmem",
    "VmData", "VmStk", "VmExe", "VmLib", "VmPTE", "VmSwap"
};

/* The value for one of the size lines, in kB. VmLck is the locked_vm the
 * mlock family keeps (mem.c); nothing pins guest pages and there is no guest
 * swap, so VmPin/VmSwap are structurally zero rather than unknown. VmPTE is
 * the emulator's own second-level tables: eight bytes per
 * mapped guest page, which is exactly what a kernel's leaf page tables cost,
 * so the figure means what the guest expects it to mean even though the shape
 * of the table is not a kernel's. The resident lines are not here: they need a
 * sample, and rss_line_kb answers them. */
static u64 vm_value_kb(const ProcMem *pm, const AsMem *mi, int k) {
    u64 text, lib;
    switch (k) {
    case VM_PEAK:     return pm->peak >> 10;
    case VM_SIZE:     return pm->size >> 10;
    case VM_LCK:      return pm->locked >> 10;
    case VM_HWM:      return mi->rss_peak >> 10;
    case VM_RSS:      return (mi->rss_anon + mi->rss_file + mi->rss_shmem) >> 10;
    case VM_RSSANON:  return mi->rss_anon >> 10;
    case VM_RSSFILE:  return mi->rss_file >> 10;
    case VM_RSSSHMEM: return mi->rss_shmem >> 10;
    case VM_DATA:     return pm->data >> 10;
    case VM_STK:      return pm->stack >> 10;
    case VM_EXE:      pm_text_lib(pm, &text, &lib); return text >> 10;
    case VM_LIB:      pm_text_lib(pm, &text, &lib); return lib >> 10;
    case VM_PTE:      return pm->pgtables >> 10;
    default:          return 0;   /* VmPin, VmSwap */
    }
}

/* A resident figure the emulator could not sample inside the guest's own
 * address space: another process's -- a reader cannot walk an address space
 * that is not its own -- or our own on a host that will not answer mincore(2).
 * The host's figure stands there, and it is not nothing: the emulator's
 * backing IS the guest's memory, so the host's resident set contains the
 * guest's and over-estimates it.
 *
 * What it must not do is exceed what the guest mapped, which a kernel's never
 * can. Unbounded it did: `ps` inside the guest printed RSS 21m against VSZ
 * 9964 kB, and a reader computing VmSize - VmRSS in unsigned arithmetic gets
 * an enormous number rather than a small one. So every such figure is bounded
 * by the guest's own size, and the RssAnon/RssFile/RssShmem components are
 * bounded in turn by what is left of the bounded total, in the order the file
 * prints them -- which keeps their sum exactly VmRSS, as a kernel keeps it. */
static u64 rss_bound(u64 host, u64 *budget) {
    if (host > *budget) host = *budget;
    *budget -= host;
    return host;
}

/* One resident line of status, in kB: sampled where we could sample, and the
 * host's own figure bounded where we could not. `p` is the host's line, whose
 * number is what gets bounded; *budget carries the bounded VmRSS down to the
 * three components. */
static u64 rss_line_kb(const ProcMem *pm, const AsMem *mi, int k,
                       const char *p, u64 *budget) {
    if (mi) return vm_value_kb(pm, mi, k);
    u64 host = strtoull(p + strlen(vm_keys[k]) + 1, NULL, 10);
    switch (k) {
    case VM_HWM: { u64 b = pm->peak >> 10; return rss_bound(host, &b); }
    case VM_RSS: {
        /* The bounded total, which the three components then partition -- so
         * it sets the budget rather than drawing on it. */
        u64 b = pm->size >> 10;
        return *budget = rss_bound(host, &b);
    }
    case VM_RSSANON: case VM_RSSFILE: case VM_RSSSHMEM:
        return rss_bound(host, budget);
    default: return host;    /* unreachable: only the resident lines get here,
                                and only those have a size to be bounded by */
    }
}

/* /proc/<pid>/statm: size resident shared text lib data dt, in guest pages.
 * `lib` and `dt` have read 0 since 2.6 -- the kernel prints both as literals,
 * so this does too.
 *
 * The sizes are always the guest's: ours from our own region list, another
 * process's from what it published. The two resident columns need a sample
 * inside the address space being described, so they are ours only when we
 * could take one -- for another process, or on a host that will not answer
 * mincore(2), the host file's figures stand, bounded (see rss_bound). Returns
 * 0, or -1 when the host file could not be read. */
/* ---- a zombie the host hides ----
 *
 * A /proc mounted hidepid=1 or 2 -- Android's, since 7 -- shows a task only to
 * whoever may ptrace it, and a kernel before 4.10 lets nobody but
 * CAP_SYS_PTRACE at a task with no mm. So a guest's zombie, whose /proc/<pid>
 * a later kernel still shows (fixtures/zombieproc.c), is not there on such a
 * host -- a Galaxy S7's 3.18 -- while kill(2), getpgid(2) and getsid(2) still
 * find it (proctab_zombie_hidden). The guest is told a modern kernel, and is
 * shown one there as such a kernel shows it: the directories (/proc/<pid>, its
 * task and task/<pid>; an unlinked empty directory stands for each, whose
 * listing is served here and whose name an *at call or fchdir goes by,
 * procfs_fd_dirname), its place in the /proc listing (procfs_zombie_dents),
 * and its status, stat and statm -- the files ps and a wait loop read --
 * each built the way the host's own file would read and then rewritten as
 * any other guest's is (put_status, put_pidstat, put_statm). The rest under
 * it answers as it did: cmdline, environ and the links as a zombie's do
 * anywhere, the files the emulator does not serve as the host does, ENOENT.
 *
 * What a zombie is told by comes from where it can still be had: the host
 * answers for its process group, session, scheduling class and nice value;
 * its slot keeps its comm, its parent, its starttime and the CPU time it used
 * (proctab_zombie_get); its parent's wait, which does not reap it (WNOWAIT),
 * gives its exit code. What else a kernel prints for one -- its fault and
 * switch counts, the CPU it last ran on, its signal dispositions -- nobody
 * but the host has, and reads 0. The lines that are the user's or the
 * system's rather than the task's (the ids, capabilities, affinity, SigQ,
 * the limit on its resident set) are the reader's own: every guest process
 * runs as the one host user, with what it inherited.
 *
 * ARM64EMU_PROCFS_FORCE_HIDDEN_ZOMBIE hides every guest zombie, on any host
 * (proctab_hide_forced; path.c sends the host's own name for one elsewhere). */

/* The pid of the hidden zombie whose /proc/<pid> `canon` is or is under, or 0. */
static s32 zombie_of(const char *canon) {
    if (strncmp(canon, "/proc/", 6)) return 0;
    const char *p = canon + 6;
    if (*p < '0' || *p > '9' || proc_num_bad(p)) return 0;
    s64 n = 0;
    for (; *p >= '0' && *p <= '9'; p++)
        if ((n = n * 10 + (*p - '0')) > 0x7fffffff) return 0;
    if (*p && *p != '/') return 0;
    return proctab_zombie_hidden((s32)n) ? (s32)n : 0;
}

/* The host file a rewrite of `canon` starts from, as an open would find it --
 * where the forcing knob hides what this host shows, not there. Asked outside
 * the window the open goes in (fdwin_enter): zombie_of reads a file of its own. */
static int zombie_forced(const char *canon) {
    return proctab_hide_forced() && zombie_of(canon);
}

/* All of a file of the host's own into a buffer (NUL-terminated, `*n` the
 * length), grown up to `capmax`; NULL past that, or for an empty or unreadable
 * one -- with *oerr the open's errno when there was no file to read, else 0
 * (oerr may be NULL). In a window of its own. */
static char *read_whole(const char *path, size_t cap, size_t capmax, size_t *n,
                        int *oerr) {
    if (oerr) *oerr = 0;
    fdwin_enter();   /* a descriptor of our own, briefly (machine.h) */
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (oerr) *oerr = errno;
        fdwin_leave();
        return NULL;
    }
    char *buf = malloc(cap);
    *n = 0;
    while (buf) {
        ssize_t r = read(fd, buf + *n, cap - 1 - *n);
        if (r <= 0) break;
        *n += (size_t)r;
        if (*n < cap - 1) continue;
        char *nb = cap >= capmax ? NULL : realloc(buf, cap * 2);
        if (!nb) { free(buf); buf = NULL; break; }
        buf = nb;
        cap *= 2;
    }
    close(fd);
    fdwin_leave();
    if (buf && !*n) { free(buf); buf = NULL; }
    if (buf) buf[*n] = 0;
    return buf;
}

/* A line of status that only a task with an address space has, or (Umask) one
 * with a filesystem context: a task that has ended has neither, and a kernel
 * leaves them out for it. */
static int status_live_line(const char *p) {
    return !strncmp(p, "Vm", 2) || !strncmp(p, "Rss", 3) || is_key(p, "Umask") ||
           is_key(p, "HugetlbPages") || is_key(p, "CoreDumping") ||
           is_key(p, "THP_enabled") || is_key(p, "untag_mask");
}

/* A hidden zombie's status as the host's own file for it would read: the
 * reader's own, in this kernel's spelling, with what is the task's replaced
 * by what a kernel prints for a zombie, and what one does not have left out
 * (status_live_line). NULL when the zombie is gone (reaped) or the reader's
 * file cannot be read. */
static char *zombie_status(s32 pid, size_t *len) {
    ProcZombie z;
    if (!proctab_zombie_get(pid, &z)) return NULL;
    size_t n;
    char *own = read_whole("/proc/self/status", STATUS_MAX, STATUS_CAP, &n, NULL);
    if (!own) return NULL;
    char *out = malloc(n + 512);
    if (!out) { free(own); return NULL; }
    s32 pgid = (s32)getpgid(pid), sid = (s32)getsid(pid);
    size_t w = 0;
    for (char *p = own; *p; ) {
        char *nl = strchr(p, '\n');
        size_t ll = nl ? (size_t)(nl - p) : strlen(p);
        char *next = nl ? nl + 1 : p + ll;
        int put = -1;
        char *o = out + w;
        size_t room = n + 512 - w;
#define ZL(...) (put = snprintf(o, room, __VA_ARGS__))
        if (is_key(p, "Name"))                         ZL("Name:\t%s\n", z.comm);
        else if (status_live_line(p))                  put = 0;
        else if (is_key(p, "State"))                   ZL("State:\tZ (zombie)\n");
        else if (is_key(p, "Tgid") || is_key(p, "Pid") ||
                 is_key(p, "NStgid") || is_key(p, "NSpid"))
            ZL("%.*s\t%d\n", (int)(strchr(p, ':') - p + 1), p, (int)pid);
        else if (is_key(p, "Ngid"))                    ZL("Ngid:\t0\n");
        else if (is_key(p, "PPid"))                    ZL("PPid:\t%d\n", (int)z.ppid);
        else if (is_key(p, "TracerPid"))               ZL("TracerPid:\t0\n");
        else if (is_key(p, "FDSize"))                  ZL("FDSize:\t0\n");
        else if (is_key(p, "NSpgid"))                  ZL("NSpgid:\t%d\n", pgid > 0 ? (int)pgid : 0);
        else if (is_key(p, "NSsid"))                   ZL("NSsid:\t%d\n", sid > 0 ? (int)sid : 0);
        else if (is_key(p, "Threads"))                 ZL("Threads:\t1\n");
        else if (is_key(p, "SigPnd") || is_key(p, "ShdPnd") || is_key(p, "SigBlk") ||
                 is_key(p, "SigIgn") || is_key(p, "SigCgt"))
            ZL("%.6s:\t0000000000000000\n", p);
        else if (is_key(p, "voluntary_ctxt_switches"))    ZL("voluntary_ctxt_switches:\t0\n");
        else if (is_key(p, "nonvoluntary_ctxt_switches")) ZL("nonvoluntary_ctxt_switches:\t0\n");
#undef ZL
        if (put < 0) {                           /* the user's, or the system's */
            memcpy(o, p, ll);
            o[ll] = '\n';
            put = (int)ll + 1;
        }
        if ((size_t)put >= room) { free(own); free(out); return NULL; }
        w += (size_t)put;
        p = next;
    }
    free(own);
    out[w] = 0;
    *len = w;
    return out;
}

/* A hidden zombie's stat line, as the host's would read (see above): into
 * `out`, NUL-terminated; 0, or -1 when the zombie is gone or the reader's
 * own line cannot be read. */
static int zombie_stat_line(s32 pid, char *out, size_t cap) {
    ProcZombie z;
    if (!proctab_zombie_get(pid, &z)) return -1;
    size_t n;
    char *own = read_whole("/proc/self/stat", 1024, 8192, &n, NULL);
    if (!own) return -1;
    /* Ours, from field 3 on: the tty and its foreground group are a
     * session's, the flags and the limit on the resident set inherited. */
    char *rp = strrchr(own, ')');
    const char *fld[64] = { 0 };
    int nf = 3;
    char *save = NULL;
    if (rp)
        for (char *tok = strtok_r(rp + 1, " \n", &save); tok && nf < 64;
             tok = strtok_r(NULL, " \n", &save))
            fld[nf++] = tok;
    s32 pgid = (s32)getpgid(pid), sid = (s32)getsid(pid);
    int same = sid > 0 && sid == (s32)getsid(0);
    const char *tty = same && fld[7] ? fld[7] : "0";
    const char *tpgid = same && fld[8] ? fld[8] : "-1";
    unsigned flags = (fld[9] ? (unsigned)strtoul(fld[9], NULL, 10) : 0) | 0x4u; /* PF_EXITING */
    char rsslim[32];
    snprintf(rsslim, sizeof rsslim, "%s", fld[25] ? fld[25] : "18446744073709551615");
    free(own);
    errno = 0;
    int nice = getpriority(PRIO_PROCESS, (id_t)pid);
    if (errno) nice = 0;
    int policy = sched_getscheduler(pid);
    struct sched_param sp;
    memset(&sp, 0, sizeof sp);
    if (policy < 0 || sched_getparam(pid, &sp) != 0) { policy = policy < 0 ? 0 : policy; sp.sched_priority = 0; }
    int rt = policy == SCHED_FIFO || policy == SCHED_RR;
    int prio = rt ? -1 - sp.sched_priority : policy == 6 /* SCHED_DEADLINE */ ? -101 : 20 + nice;
    /* Its exit code, which the kernel prints to whoever may read it: had from
     * the wait of its parent, if that is us, without reaping it. */
    int code = 0;
    siginfo_t si;
    memset(&si, 0, sizeof si);
    if (waitid(P_PID, (id_t)pid, &si, WEXITED | WNOHANG | WNOWAIT) == 0 && si.si_pid == pid)
        code = si.si_code == CLD_EXITED ? (si.si_status & 0xff) << 8 :
               si.si_code == CLD_DUMPED ? (si.si_status & 0x7f) | 0x80 : si.si_status & 0x7f;
    int k = snprintf(out, cap,
        "%d (%s) Z %d %d %d %s %s %u 0 0 0 0 %lld %lld 0 0 %d %d 1 0 %llu 0 0 %s "
        "0 0 0 0 0 0 0 0 0 0 0 0 17 0 %u %u 0 0 0 0 0 0 0 0 0 0 %d\n",
        (int)pid, z.comm, (int)z.ppid, pgid > 0 ? (int)pgid : 0, sid > 0 ? (int)sid : 0,
        tty, tpgid, flags,
        (long long)cpu_us_to_ticks((s64)z.utime_us), (long long)cpu_us_to_ticks((s64)z.stime_us),
        prio, nice, (unsigned long long)z.start, rsslim,
        rt ? (unsigned)sp.sched_priority : 0u, (unsigned)policy, code);
    return k > 0 && (size_t)k < cap ? 0 : -1;
}

/* /proc/<pid>, /proc/<pid>/task or /proc/<pid>/task/<pid> of a hidden
 * zombie: its pid, and the kind of view (*kind); 0 for any other name. */
static s32 zombie_dir(const char *canon, int *kind) {
    if (strncmp(canon, "/proc/", 6)) return 0;
    const char *p = canon + 6;
    if (*p < '0' || *p > '9') return 0;
    long pid = strtol(p, NULL, 10);
    while (*p >= '0' && *p <= '9') p++;
    int k;
    if (!*p) k = PF_ZDIR;
    else if (!strcmp(p, "/task")) k = PF_ZTASK;
    else if (!strncmp(p, "/task/", 6) && p[6] >= '0' && p[6] <= '9') {
        char *end;
        if (strtol(p + 6, &end, 10) != pid || *end || proc_num_bad(p + 6)) return 0;
        k = PF_ZTID;
    } else return 0;
    s32 zp = zombie_of(canon);
    if (zp) *kind = k;
    return zp;
}

/* A directory's link count as this kernel's procfs gives one of its kind:
 * a process's and a thread's, as ours are; a task directory, two and its
 * one thread. */
static nlink_t zombie_nlink(int kind) {
    struct stat s;
    char path[64];
    if (kind == PF_ZTASK) return 3;
    if (kind == PF_ZTID)
        snprintf(path, sizeof path, "/proc/self/task/%d/", (int)g_tls.tid);
    else
        snprintf(path, sizeof path, "/proc/self/");
    return stat(path, &s) == 0 ? s.st_nlink : 2;
}

/* One linux_dirent64 into buf at *used, if it fits within cap: 1, or 0. */
static int dent_put(u8 *buf, size_t *used, size_t cap, u64 ino, s64 off,
                    u8 type, const char *name) {
    size_t nl = strlen(name);
    size_t reclen = (19 + nl + 1 + 7) & ~(size_t)7;
    if (*used + reclen > cap) return 0;
    u8 *rec = buf + *used;
    memset(rec, 0, reclen);
    memcpy(rec, &ino, 8);
    memcpy(rec + 8, &off, 8);
    u16 rl = (u16)reclen;
    memcpy(rec + 16, &rl, 2);
    rec[18] = type;
    memcpy(rec + 19, name, nl + 1);
    *used += reclen;
    return 1;
}

/* A procfs-style inode number for `name` in directory `dir` (synth_attrs). */
static u64 zombie_ino(const char *dir, const char *name) {
    char full[PATH_MAX];
    snprintf(full, sizeof full, "%s/%s", dir, name);
    return 0xF0000000u + fnv1a32(full) % 0x0FFFFFFFu;
}

/* The names in a directory of the host's own: what every process's directory
 * of that kind holds on this kernel. Records as getdents64 gives them, into
 * a malloc'd buffer (*n bytes); NULL when it cannot be read. */
static u8 *host_dents(const char *path, size_t *n) {
    size_t cap = 16384;
    u8 *b = malloc(cap);
    if (!b) return NULL;
    *n = 0;
    fdwin_enter();   /* a descriptor of our own, briefly (machine.h) */
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    while (fd >= 0) {
        if (cap - *n < 4096) {
            u8 *nb = cap >= (1u << 20) ? NULL : realloc(b, cap * 2);
            if (!nb) break;
            b = nb;
            cap *= 2;
        }
        long r = syscall(SYS_getdents64, fd, b + *n, cap - *n);
        if (r <= 0) break;
        *n += (size_t)r;
    }
    if (fd >= 0) close(fd);
    fdwin_leave();
    if (fd < 0 || !*n) { free(b); return NULL; }
    return b;
}

int procfs_zdir_dents(struct Machine *m, int fd, u8 *buf, size_t cap, long *res) {
    if (!m->pf_fds_count) return 0;   /* unlocked fast path; benign race */
    EMU_LOCK(&pf_lock, EMU_LK_PF);
    int i = pf_find_locked(m, fd);
    int kind = i >= 0 ? m->pf_fds[i].kind : -1;
    s32 pid = i >= 0 ? m->pf_fds[i].pid : 0;
    char name[sizeof m->pf_fds->name];
    if (i >= 0) strcpy(name, m->pf_fds[i].name);
    EMU_UNLOCK(&pf_lock, EMU_LK_PF);
    if (!pf_is_dir(kind)) return 0;
    /* The position is the backing's own, an index into the entries: a
     * rewind (lseek to 0) starts the listing over, as it does a kernel's. */
    off_t pos = lseek(fd, 0, SEEK_CUR);
    if (pos < 0) pos = 0;
    size_t used = 0;
    long idx = 0;
    int full = 0;    /* the next record did not fit */
    char parent[sizeof name];
    snprintf(parent, sizeof parent, "%s", name);
    char *sl = strrchr(parent, '/');
    if (sl && sl != parent) *sl = 0;
    if (kind == PF_ZTASK) {
        char tid[16];
        snprintf(tid, sizeof tid, "%d", (int)pid);
        const char *names[3] = { ".", "..", tid };
        const u64 inos[3] = { zombie_ino(name, ""), zombie_ino(parent, ""),
                              zombie_ino(name, tid) };
        for (; idx < 3; idx++) {
            if (idx < pos) continue;
            if (!dent_put(buf, &used, cap, inos[idx], idx + 1, DT_DIR, names[idx])) {
                full = 1;
                break;
            }
        }
    } else {
        char path[64];
        if (kind == PF_ZTID) snprintf(path, sizeof path, "/proc/self/task/%d", (int)g_tls.tid);
        else snprintf(path, sizeof path, "/proc/self");
        size_t hn;
        u8 *h = host_dents(path, &hn);
        if (!h) { *res = -ENOENT; return 1; }
        for (size_t o = 0; o + 19 <= hn; idx++) {
            u16 rl;
            memcpy(&rl, h + o + 16, 2);
            if (!rl || o + rl > hn) break;
            const char *nm = (const char *)(h + o + 19);
            u8 type = h[o + 18];
            o += rl;
            if (idx < pos) continue;
            u64 ino = !strcmp(nm, ".") ? zombie_ino(name, "") :
                      !strcmp(nm, "..") ? zombie_ino(parent, "") : zombie_ino(name, nm);
            if (!dent_put(buf, &used, cap, ino, idx + 1, type, nm)) {
                full = 1;
                break;
            }
        }
        free(h);
    }
    /* Not one record fits: the kernel's answer for too small a buffer. */
    if (!used && full) { *res = -EINVAL; return 1; }
    if (used) lseek(fd, idx, SEEK_SET);   /* the next one's index */
    *res = (long)used;
    return 1;
}

/* Where the /proc listing's own end is past, the hidden zombies' entries are
 * counted from: a position the host's procfs takes (its root seeks anywhere a
 * loff_t of a non-LFS file reaches) and reads nothing at -- the pids end at
 * PID_MAX_LIMIT plus two, at most 2^22 + 2 -- so a reader whose next call
 * comes back here finds the host's listing over and goes on with ours. */
#define ZDENT_POS 0x40000000L

long procfs_zombie_dents(int fd, u8 *buf, size_t cap) {
    off_t pos = lseek(fd, 0, SEEK_CUR);
    long skip = pos >= ZDENT_POS ? (long)(pos - ZDENT_POS) : 0;
    size_t used = 0;
    long idx = 0;
    int full = 0;
    for (int i = 0, n = proctab_slots(); i < n && !full; i++) {
        s32 pid = proctab_pid_at(i);
        if (pid <= 0 || !proctab_zombie_hidden(pid)) continue;
        /* A pid in two slots -- one a dead process left, the number since
         * handed out again -- is listed once: by the first, as every lookup
         * finds it. */
        int dup = 0;
        for (int j = 0; j < i && !dup; j++) dup = proctab_pid_at(j) == pid;
        if (dup) continue;
        if (idx++ < skip) continue;
        char nm[16];
        snprintf(nm, sizeof nm, "%d", (int)pid);
        if (!dent_put(buf, &used, cap, zombie_ino("/proc", nm), ZDENT_POS + idx,
                      DT_DIR, nm)) {
            full = 1;
            idx--;
        }
    }
    if (!used && full) return -EINVAL;
    lseek(fd, ZDENT_POS + (used ? idx : skip), SEEK_SET);
    return (long)used;
}

static int put_statm(int fd, struct Machine *m, const ProcMem *pm,
                     const AsMem *mi, const char *canon) {
    u64 text, lib;
    pm_text_lib(pm, &text, &lib);
    unsigned long long resident = 0, shared = 0;
    if (mi) {
        shared = (mi->rss_file + mi->rss_shmem) >> 12;
        resident = shared + (mi->rss_anon >> 12);
    } else if (zombie_forced(canon)) {
        /* A zombie the host hides ("a zombie the host hides"): it has no
         * address space, and every figure is 0. */
    } else {
        char buf[256];
        fdwin_enter();   /* a descriptor of our own, briefly (machine.h) */
        int hfd = open(canon, O_RDONLY | O_CLOEXEC);
        if (hfd < 0) {
            int e = errno;
            fdwin_leave();
            if (e == ENOENT && zombie_of(canon)) goto counted;   /* as above */
            return -1;
        }
        ssize_t n = read(hfd, buf, sizeof buf - 1);
        close(hfd);
        fdwin_leave();
        if (n <= 0) return -1;
        buf[n] = 0;
        unsigned long long ign;
        if (sscanf(buf, "%llu %llu %llu", &ign, &resident, &shared) != 3)
            return -1;
        u64 budget = pm->size >> 12;
        resident = rss_bound(resident, &budget);
        budget = resident;                  /* shared is part of resident */
        shared = rss_bound(shared, &budget);
    }
counted:
    (void)m;
    dprintf(fd, "%llu %llu %llu %llu 0 %llu 0\n",
            (unsigned long long)(pm->size >> 12), resident, shared,
            (unsigned long long)(text >> 12),
            (unsigned long long)((pm->data + pm->stack) >> 12));
    return 0;
}

/* The scheduling state of guest task `tid` of process `tgid` as a kernel
 * would show it, where the host shows the thread asleep in a wait of the
 * emulator's: in a ptrace stop, the kernel's TASK_TRACED ('t'); parked in a
 * group stop the emulator runs (signal.c, "group stop"), TASK_STOPPED ('T');
 * parked after its own exit(2), the process going on without it, a zombie
 * ('Z'), which is in no stop whatever its process is in. Anything else --
 * running, asleep, a host stop, a process's zombie -- the host's letter says
 * as it is. */
static char task_state_view(s32 tid, s32 tgid, char host) {
    if (task_ended(tid, tgid)) return 'Z';
    if (host == 'Z' || host == 'X' || host == 'x' || host == 'T' || host == 't')
        return host;
    if (ptrace_task_trapped(tid)) return 't';
    if (tgid > 0 && proctab_jc_live(tgid)) return 'T';
    return host;
}

/* The text of a view on its way into its file, gathered so that it takes one
 * write rather than one or two a line: a status file has some sixty, and a
 * guest that polls one -- a sanitizer, a language runtime counting its
 * threads, ps over every process -- paid for the lot at each read. */
typedef struct {
    int    fd;
    size_t n;
    char   b[4096];      /* a status file is under 2 KB, its groups aside */
} PfOut;

static void pfo_flush(PfOut *o) {
    for (size_t done = 0; done < o->n; ) {
        ssize_t w = write(o->fd, o->b + done, o->n - done);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) break;       /* no room behind the file: it stays short */
        done += (size_t)w;
    }
    o->n = 0;
}

static void pfo_put(PfOut *o, const char *p, size_t n) {
    while (n) {
        if (o->n == sizeof o->b) pfo_flush(o);
        size_t k = sizeof o->b - o->n;
        if (k > n) k = n;
        memcpy(o->b + o->n, p, k);
        o->n += k;
        p += k;
        n -= k;
    }
}

/* One line, or a piece of one: at most 127 bytes, which every format here
 * keeps far below. */
static void __attribute__((format(printf, 2, 3))) pfo_printf(PfOut *o, const char *fmt, ...) {
    char ln[128];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(ln, sizeof ln, fmt, ap);
    va_end(ap);
    if (n > 0) pfo_put(o, ln, (size_t)n < sizeof ln ? (size_t)n : sizeof ln - 1);
}

/* Guest view of /proc/<pid>/status: pass the host file through, rewriting the
 * lines that describe the EMULATOR rather than the guest and dropping the ones
 * that describe the host's architecture. Everything else -- State, FDSize,
 * Threads, the context-switch counters -- is a real property of the process
 * being asked about and stands as it is.
 *
 * What has to be rewritten, and why the host file cannot answer it:
 *   TracerPid  the emulated ptrace never host-attaches (ptracetab.c), so the
 *              host task has no tracer to report even while a guest gdb has it
 *              stopped -- and a real one would name a host pid regardless.
 *   PPid       the parent as the guest may see it: 0 when it is not a guest
 *              process, which the top-level guest's -- whatever started the
 *              emulator -- is not (sys_proc.c proc_ppid_view, as getppid).
 *   Seccomp    a guest filter is evaluated here and never installed on the
 *              host (sys_seccomp.c), so a filtered guest reads 0; and where the
 *              emulator itself runs under a filter the guest never asked for
 *              (Android, `make test-arm64emu-chroot-seccomp`), an unfiltered guest reads 2.
 *   Sig*       the capture layer's dispositions and mask, not the guest's: it
 *              installs host handlers by its own rules and blocks/unblocks
 *              around delivery.
 *   NoNewPrivs the recorded guest intent, for the same reason PR_GET_NO_NEW_
 *              PRIVS is answered from it: an inherited host flag (the Android
 *              zygote sets one) is not something the guest asked for.
 *   Uid/Gid    the real invoking ids, which --fake-id exists to hide; ps and
 *   Groups     top read these lines to name the owner. This process's are the
 *              credentials every id syscall answers from, so a guest that
 *              dropped root reads the ids it dropped to; another's are the
 *              host's, remapped: the identity it started with.
 *   Cap*       under fake-root, capget(2) already answers with a full set
 *              (sys_misc.c), so leaving zeros here contradicts the emulator's
 *              own syscall. CapBnd is the host kernel's full set and is what
 *              the rewritten CapPrm/CapEff report; CapInh/CapAmb stay empty,
 *              matching capget's inheritable set.
 *   x86_*      an arch hook of the host kernel. An aarch64 kernel prints no
 *              such line, so its presence is a bare host-arch fingerprint in
 *              a file the guest reads about itself.
 *
 * `self` says the file describes this Machine, the only place the guest's exact
 * signal dispositions and credentials exist. For another guest process we
 * rewrite what the shared tables can answer -- TracerPid from the ptrace link
 * registry, Seccomp, the Vm sizes and SigBlk from the PID registry -- and leave
 * the host's approximation of the rest standing, the same split every other
 * cross-process /proc file here makes.
 *
 * The blocked set is a thread's own and published per thread (proctab.c,
 * "blocked sets"), so SigBlk is exact for whichever task the file describes.
 * The pending set is not published: a thread reading a sibling's task dir gets
 * its own SigPnd instead of the sibling's.
 *
 * `canon` is the passthrough host path. *tid_out gets the thread this file
 * describes, so a refresh can name it directly whichever spelling was opened.
 * Returns 0, or -1 if the host file can't be read (the caller then falls back
 * to plain passthrough). */
static int put_status(int fd, struct Machine *m, const char *canon, int self,
                      s32 *tid_out) {
    /* The host file, whole: only Groups: can grow without bound (towards
     * NGROUPS_MAX), and a rewrite of half a file would be worse than none --
     * so the buffer grows rather than gives up, and stops only at an
     * absurdity. Handing back the raw host file is not an option: its Uid,
     * Seccomp and Sig* lines describe the emulator, which is exactly what the
     * rewrite exists to hide. -1 is no host file -- the caller's open fails
     * the same way, nothing leaks -- unless it is a zombie the host hides,
     * whose file is built as the host's would read ("a zombie the host
     * hides"); -2 one that is empty or too big to rewrite. */
    size_t n = 0;
    char *buf = NULL;
    int hide = !self && zombie_forced(canon);
    if (!hide) {
        int oe;
        buf = read_whole(canon, STATUS_MAX, STATUS_CAP, &n, &oe);
        if (!buf && !oe) return -2;
        if (!buf && (oe != ENOENT || self)) return -1;
    }
    if (!buf) {
        s32 zp = zombie_of(canon);
        if (!zp) return -1;
        buf = zombie_status(zp, &n);
        if (!buf) return -1;   /* reaped since: gone, as the host says */
    }

    /* Pass 1 for the two values a rewrite needs but does not carry: the tid
     * (Pid: names the thread the file describes, so it is right for every
     * spelling of the path) and the host kernel's own full capability set. */
    s32 tid = 0, tgid = 0;
    char capfull[48] = "";
    for (char *p = buf; *p; ) {
        char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        if (is_key(p, "Pid")) tid = (s32)strtol(p + 4, NULL, 10);
        else if (is_key(p, "Tgid")) tgid = (s32)strtol(p + 5, NULL, 10);
        else if (is_key(p, "CapBnd")) {
            const char *v = p + 7;
            while (*v == ' ' || *v == '\t') v++;
            size_t vl = len - (size_t)(v - p);
            if (vl && vl < sizeof capfull) { memcpy(capfull, v, vl); capfull[vl] = 0; }
        }
        if (!nl) break;
        p = nl + 1;
    }
    if (tid_out) *tid_out = tid;

    /* A main thread that has ended, the process going on: the host's file is
     * its parked thread's ("a task that has ended"). */
    int ended = task_ended(tid, tgid);

    /* Guest signal state. The kernel's mask spelling puts signal N in bit N-1,
     * which is the guest sigset layout too, so these transfer as they are. */
    u64 blk = 0, ign = 0, cgt = 0, pnd = 0;
    int blkknown = self && tid == g_tls.tid;
    if (blkknown) blk = g_tls.sigmask;
    else if (proctab_sigblk_get(tgid, tid, &blk)) blkknown = 1;
    if (self) {
        /* Our capture ring is per-thread, so everything queued is private to
         * this thread and the process-wide (shared) pending set is empty. */
        pnd = ended ? 0 : sig_pending_set();
        for (int s = 1; s <= 64; s++) {
            u64 h = sig_action_handler(m, s);            /* under the siglock
                                                            stand-in (signal.c) */
            if (h == 1) ign |= 1ull << (s - 1);          /* SIG_IGN */
            else if (h) cgt |= 1ull << (s - 1);          /* a guest handler */
        }
    }
    /* The guest's own address-space sizes in place of the emulator's; see the
     * block comment above. Ours come from our own region list, another guest
     * process's from what it published in the shared registry (proctab.c) --
     * the same split its stat and statm make, and this file has to agree with
     * those two. Tgid, not Pid: a thread's task/<tid>/status describes the
     * address space of the process it belongs to. The resident half needs a
     * sample taken inside that address space, which is ours to take only for
     * ourselves; `budget` carries the bounded VmRSS to its components. */
    ProcMem pm;
    AsMem lm, *mi = NULL;
    int pm_ok;
    if (ended) {
        pm_ok = 0;     /* no address space, as the zombie below */
    } else if (self) {
        as_procmem(&m->as, &pm);
        as_meminfo(&m->as, &lm);
        if (lm.rss_ok) mi = &lm;
        pm_ok = 1;
    } else {
        /* A zombie has no address space: the host's file prints no Vm or Rss
         * line for it, and none is added (proctab_zombie). */
        pm_ok = tgid > 0 && !proctab_zombie(tgid) && proctab_mem_get(tgid, &pm);
    }
    u64 budget = pm_ok ? pm.size >> 10 : 0;
    u32 vseen = 0;

    u8 scmode = 0;
    u32 scfilters = 0;
    int scknown;
    if (self) { scmode = (u8)seccomp_status(m, &scfilters); scknown = 1; }
    else scknown = proctab_seccomp_get(tid, &scmode, &scfilters);
    int fakeroot = self && fake_root(m) && capfull[0];
    Cred cr = { .ngroups = 0 };
    if (self && m->fake_id) cred_get(m, &cr);
    /* Threads: counts host tasks, and a host task in this process's thread
     * group need not be a guest thread -- an interposer between us and the
     * kernel can hold one (proc_foreign_sample). The guest is told what it has,
     * which is the same number its /proc/<pid>/task listing is filtered down to
     * (sys_file.c). Zero on every host we ship on, where the line stands. */
    s32 ftmp[PROCTAB_FOREIGN];
    int nforeign = tgid > 0 ? proc_foreign_tasks(tgid, ftmp, PROCTAB_FOREIGN) : 0;

    /* A host kernel older than a key is a host file without its line:
     * NoNewPrivs is 4.10, Seccomp 3.8, Seccomp_filters 5.9. The guest ABI
     * (uname says a modern kernel) promises all three, and a fixture that
     * greps for one reads its absence as 0 -- so lines the loop below never
     * saw are appended after it. Appended rather than spliced into the
     * kernel's exact position: every reader keys on the line name. */
    int saw_nnp = 0, saw_sec = 0, saw_scflt = 0;
    PfOut o;
    o.fd = fd;
    o.n = 0;

    for (char *p = buf; *p; ) {
        char *nl = strchr(p, '\n');
        char *next = nl ? nl + 1 : NULL;
        if (nl) *nl = 0;               /* one NUL-terminated line at a time */

        if (is_key(p, "NoNewPrivs")) saw_nnp = 1;
        else if (is_key(p, "Seccomp_filters")) saw_scflt = 1;
        else if (is_key(p, "Seccomp")) saw_sec = 1;

        if (!strncmp(p, "x86_", 4)) goto next_line;

        if (is_key(p, "TracerPid")) {
            pfo_printf(&o, "TracerPid:\t%d\n", (int)ptrace_tracer_of(tid));
            goto next_line;
        }
        if (is_key(p, "State")) {
            const char *v = p + 6;
            while (*v == ' ' || *v == '\t') v++;
            char st = task_state_view(tid, tgid, *v);
            if (st != *v) {
                pfo_printf(&o, "State:\t%s\n", st == 't' ? "t (tracing stop)" :
                                               st == 'Z' ? "Z (zombie)" : "T (stopped)");
                goto next_line;
            }
        }
        if (ended && status_live_line(p)) goto next_line;
        if (ended && is_key(p, "FDSize")) {
            pfo_printf(&o, "FDSize:\t0\n");
            goto next_line;
        }
        /* The parent as the guest may see it (sys_proc.c proc_ppid_view): a
         * kernel prints 0 for a parent outside the reader's pid namespace,
         * and the top-level guest's parent is whatever started the emulator.
         * Every guest process's file, since the one whose parent is not a
         * guest is precisely the one another guest reads to find out. */
        if (is_key(p, "PPid")) {
            pfo_printf(&o, "PPid:\t%d\n", (int)proc_ppid_view((s32)strtol(p + 5, NULL, 10)));
            goto next_line;
        }
        if (nforeign && is_key(p, "Threads")) {
            int t = (int)strtol(p + 8, NULL, 10) - nforeign;
            pfo_printf(&o, "Threads:\t%d\n", t > 0 ? t : 1);
            goto next_line;
        }
        if (blkknown && is_key(p, "SigBlk")) {
            pfo_printf(&o, "SigBlk:\t%016llx\n", (unsigned long long)blk);
            goto next_line;
        }
        if (scknown && is_key(p, "Seccomp")) {
            pfo_printf(&o, "Seccomp:\t%u\n", scmode);
            goto next_line;
        }
        if (scknown && is_key(p, "Seccomp_filters")) {
            pfo_printf(&o, "Seccomp_filters:\t%u\n", scfilters);
            goto next_line;
        }
        if (pm_ok) {
            /* The Vm and Rss block, describing the guest's address space
             * rather than the emulator's. Rewritten where the host file has
             * the line and appended below where it does not -- RssAnon,
             * RssFile and RssShmem are 4.5 and later. */
            for (int k = 0; k < VM_NKEYS; k++) {
                if (!is_key(p, vm_keys[k])) continue;
                /* Stand in for a host too old to have this line at all. */
                if (procfs_old_host() && k >= VM_RSSANON && k <= VM_RSSSHMEM)
                    goto next_line;
                u64 v = (k >= VM_RSSFIRST && k <= VM_RSSLAST)
                            ? rss_line_kb(&pm, mi, k, p, &budget)
                            : vm_value_kb(&pm, mi, k);
                pfo_printf(&o, "%s:\t%8llu kB\n", vm_keys[k],
                           (unsigned long long)v);
                vseen |= 1u << k;
                goto next_line;
            }
        }
        if (self) {
            if (is_key(p, "SigPnd")) { pfo_printf(&o, "SigPnd:\t%016llx\n", (unsigned long long)pnd); goto next_line; }
            if (is_key(p, "ShdPnd")) { pfo_printf(&o, "ShdPnd:\t%016llx\n", 0ULL); goto next_line; }
            if (is_key(p, "SigIgn")) { pfo_printf(&o, "SigIgn:\t%016llx\n", (unsigned long long)ign); goto next_line; }
            if (is_key(p, "SigCgt")) { pfo_printf(&o, "SigCgt:\t%016llx\n", (unsigned long long)cgt); goto next_line; }
            if (is_key(p, "NoNewPrivs")) { pfo_printf(&o, "NoNewPrivs:\t%d\n", m->no_new_privs ? 1 : 0); goto next_line; }
        }
        if (fakeroot) {
            if (is_key(p, "CapPrm")) { pfo_printf(&o, "CapPrm:\t%s\n", capfull); goto next_line; }
            if (is_key(p, "CapEff")) { pfo_printf(&o, "CapEff:\t%s\n", capfull); goto next_line; }
        }
        if (m->fake_id && self && (is_key(p, "Uid") || is_key(p, "Gid"))) {
            if (p[0] == 'U')
                pfo_printf(&o, "Uid:\t%u\t%u\t%u\t%u\n",
                           cr.ruid, cr.euid, cr.suid, cr.fsuid);
            else
                pfo_printf(&o, "Gid:\t%u\t%u\t%u\t%u\n",
                           cr.rgid, cr.egid, cr.sgid, cr.fsgid);
            goto next_line;
        }
        if (m->fake_id && (is_key(p, "Uid") || is_key(p, "Gid"))) {
            int is_uid = p[0] == 'U';
            u32 id[4];   /* real, effective, saved-set, filesystem */
            if (sscanf(p + 4, "%u %u %u %u",
                       &id[0], &id[1], &id[2], &id[3]) == 4) {
                for (int i = 0; i < 4; i++)
                    id[i] = is_uid ? remap_uid(m, id[i]) : remap_gid(m, id[i]);
                pfo_printf(&o, "%s\t%u\t%u\t%u\t%u\n", is_uid ? "Uid:" : "Gid:",
                           id[0], id[1], id[2], id[3]);
                goto next_line;
            }
        }
        if (m->fake_id && is_key(p, "Groups")) {
            /* The kernel's spelling is "Groups:\t" and then "%u " per group,
             * trailing space and all; readers that split on it notice. */
            pfo_printf(&o, "Groups:\t");
            for (int i = 0; self && i < cr.ngroups; i++)
                pfo_printf(&o, "%u ", cr.groups[i]);
            const char *g = p + 7;
            u32 gid; int adv;
            while (!self && sscanf(g, " %u%n", &gid, &adv) == 1) {
                pfo_printf(&o, "%u ", remap_gid(m, gid));
                g += adv;
            }
            pfo_printf(&o, "\n");
            goto next_line;
        }
        pfo_put(&o, p, strlen(p));
        if (nl) pfo_put(&o, "\n", 1);
    next_line:
        if (!next) break;
        p = next;
    }
    /* A host file missing one of the Vm/Rss keys is a host kernel older than
     * it (RssAnon/RssFile/RssShmem are 4.5). The guest ABI promises the whole
     * block, and a reader that greps for a line reads its absence as zero, so
     * what the loop never saw is appended -- as NoNewPrivs and Seccomp are,
     * and for the same reason. */
    if (pm_ok)
        for (int k = 0; k < VM_NKEYS; k++) {
            if (vseen & (1u << k)) continue;
            u64 v;
            if (mi || k < VM_RSSFIRST || k > VM_RSSLAST) {
                v = vm_value_kb(&pm, mi, k);
            } else if (k == VM_RSSANON) {
                /* No sample of our own, and a host file with no split to
                 * bound: what is left of the bounded VmRSS is resident and
                 * unattributed, and anonymous is what it is. That is also what
                 * the sampled tier reports -- the guest's images are read into
                 * anonymous guest pages, so RssFile and RssShmem are zero
                 * there too -- and it keeps the three summing to VmRSS, which
                 * is the one thing every reader of this file relies on. On a
                 * host too old for these lines (they are 4.5) the components
                 * used to be dropped entirely, so a guest read its own VmRSS
                 * against three zeroes. */
                v = budget;
                budget = 0;
            } else if (k == VM_RSSFILE || k == VM_RSSSHMEM) {
                v = 0;
            } else {
                continue;   /* VmHWM / VmRSS: no host figure, nothing to bound */
            }
            pfo_printf(&o, "%s:\t%8llu kB\n", vm_keys[k], (unsigned long long)v);
        }
    if (self && !saw_nnp)
        pfo_printf(&o, "NoNewPrivs:\t%d\n", m->no_new_privs ? 1 : 0);
    if (scknown && !saw_sec) pfo_printf(&o, "Seccomp:\t%u\n", scmode);
    if (scknown && !saw_scflt) pfo_printf(&o, "Seccomp_filters:\t%u\n", scfilters);
    pfo_flush(&o);
    free(buf);
    return 0;
}

/* One field of /proc/<pid>/stat that describes the guest's address space
 * rather than the emulator's, by its 1-based position in the line. Everything
 * else there -- the pid, the state, the times, the scheduling numbers -- is a
 * real property of the task and stands. `rss` is in pages, the rest in bytes,
 * as the kernel prints them. Returns 0 for a field this does not answer. */
static int pidstat_field(struct Machine *m, const ProcMem *pm, const AsMem *mi,
                         int self, s32 opid, const char *tok, int f, u64 *out) {
    switch (f) {
    case 4:                                                   /* ppid */
        /* As getppid answers it: 0 for a parent that is not a guest process
         * (proc_ppid_view), which is what the top-level guest's is. */
        *out = (u64)proc_ppid_view((s32)strtol(tok, NULL, 10));
        return 1;
    case 16: case 17: {                                       /* cutime, cstime */
        /* The children's CPU time is the host's figure less what the
         * emulator's own reaped helpers charged to it (sys_proc.c
         * children_cpu_net) -- this process's from its own accounting,
         * another guest's from what that one published (proctab_ctime_get).
         * Neither has anything to say until a helper was charged, and until
         * then the host's field is exact. */
        s64 ut, st;
        if (self ? !children_cpu_net(&ut, &st) : !proctab_ctime_get(opid, &ut, &st))
            return 0;
        *out = (u64)cpu_us_to_ticks(f == 16 ? ut : st);
        return 1;
    }
    case 23: *out = pm->size; return 1;                       /* vsize */
    case 24: {                                                /* rss, pages */
        /* A sample taken inside the address space this file describes, where
         * one could be taken; otherwise the host's own figure -- its
         * emulator's -- bounded by what the guest mapped (see rss_bound). */
        if (mi) {
            *out = (mi->rss_anon + mi->rss_file + mi->rss_shmem) >> 12;
            return 1;
        }
        u64 budget = pm->size >> 12;
        *out = rss_bound(strtoull(tok, NULL, 10), &budget);
        return 1;
    }
    case 25:                                                  /* rsslim */
        /* This process's own RLIMIT_RSS, which is a property of the process
         * and not of any sample: it stands whether or not the resident set
         * could be measured. Another guest's limit table lives in its own
         * Machine and is not shared, so its host file's figure stands. */
        if (!self) return 0;
        *out = rlim_cur(m, G_RLIMIT_RSS);
        if (*out == G_RLIM_INFINITY) *out = ~0ULL;
        return 1;
    case 26: *out = pm->start_code;  return 1;
    case 27: *out = pm->end_code;    return 1;
    case 28: *out = pm->start_stack; return 1;
    case 45: *out = pm->start_data;  return 1;
    case 46: *out = pm->end_data;    return 1;
    case 47: *out = pm->start_brk;   return 1;
    case 48: *out = pm->arg_start;   return 1;
    case 49: *out = pm->arg_end;     return 1;
    case 50: *out = pm->env_start;   return 1;
    case 51: *out = pm->env_end;     return 1;
    default: return 0;
    }
}

/* Guest view of /proc/<pid>/stat: the host line with those fields replaced.
 * Returns 0, or -1 when there is no host file (the caller's open reports that
 * itself) / -2 when there is one that cannot be parsed.
 *
 * The comm field is parenthesized and may itself contain spaces and
 * parentheses, so the split starts at the LAST ')' -- the same rule every
 * reader of this file has to follow. */
static int put_pidstat(int fd, struct Machine *m, const ProcMem *pm,
                       const AsMem *mi, int self, s32 opid, const char *canon,
                       s32 *tid_out) {
    char buf[4096];
    ssize_t n;
    int hide = !self && zombie_forced(canon);
    fdwin_enter();   /* the host file's fd is ours, briefly (machine.h) */
    int hfd = hide ? -1 : open(canon, O_RDONLY | O_CLOEXEC);
    if (hfd < 0) {
        int e = hide ? ENOENT : errno;
        fdwin_leave();
        /* A zombie the host hides: the line the host's would be ("a zombie
         * the host hides"), rewritten like any other below. */
        s32 zp = !self && e == ENOENT ? zombie_of(canon) : 0;
        if (!zp || zombie_stat_line(zp, buf, sizeof buf) < 0) return -1;
        n = (ssize_t)strlen(buf);
    } else {
        n = read(hfd, buf, sizeof buf - 1);
        close(hfd);
        fdwin_leave();
    }
    if (n <= 0) return -2;
    buf[n] = 0;
    char *rp = strrchr(buf, ')');
    if (!rp || !rp[1]) return -2;
    /* Field 1 names the task this file describes -- which spelling of the path
     * got here does not matter, and a refresh can reach it as /proc/<tid>. */
    if (tid_out) *tid_out = (s32)strtol(buf, NULL, 10);

    *rp = 0;
    dprintf(fd, "%s)", buf);       /* pid and comm stand as the host has them */
    int f = 2;
    int shorth = procfs_old_host();
    s32 stid = (s32)strtol(buf, NULL, 10);
    s32 tgid = self ? (s32)getpid() : opid;
    /* exit_code, the last field, and the blocked set: the host's are right
     * but for a main thread that has ended, whose host thread has not, and
     * blocks everything. */
    int ended = task_ended(stid, tgid);
    int code = ended ? (proctab_leader_ended(tgid) & 0xff) << 8 : 0;
    u64 blk = 0;
    int blkknown = ended && proctab_sigblk_get(tgid, stid, &blk);
    /* strtok_r: every guest thread is a host thread, and strtok's one hidden
     * position (glibc keeps a single one per process) let two threads reading
     * a stat file at once tokenize each other's lines. */
    char *save = NULL;
    for (char *tok = strtok_r(rp + 1, " \t\n", &save); tok;
         tok = strtok_r(NULL, " \t\n", &save)) {
        u64 v;
        if (shorth && f >= 44) break;      /* stand in for a pre-3.3 kernel */
        if (f == 2) {                      /* field 3: the state */
            f++;
            dprintf(fd, " %c", task_state_view(stid, tgid, tok[0]));
            continue;
        }
        if (pidstat_field(m, pm, mi, self, opid, tok, ++f, &v))
            dprintf(fd, " %llu", (unsigned long long)v);
        else if (f == 32 && blkknown)      /* signals 1 to 31, as printed */
            dprintf(fd, " %llu", (unsigned long long)(blk & 0x7fffffff));
        else if (f == 52 && ended)
            dprintf(fd, " %d", code);
        else
            dprintf(fd, " %s", tok);
    }
    /* Rewriting a field cannot conjure one the host never printed. A kernel
     * older than 3.3 stops at field 44 -- start_data, end_data, start_brk,
     * arg_start, arg_end, env_start, env_end and exit_code were all added
     * there -- and a guest that sys_uname has told it is on a modern kernel
     * then reads zero for every one of them: on an Android 7 device (3.1) the
     * guest could not find its own argv or environment in its own stat line,
     * and neither could anything reading another guest's. The seven that
     * describe the address space are exactly the ones synthesized above;
     * exit_code is 0 for a task that is still running, and known for a main
     * thread that is not. */
    while (f < 52) {
        u64 v;
        if (pidstat_field(m, pm, mi, self, opid, "0", ++f, &v))
            dprintf(fd, " %llu", (unsigned long long)v);
        else
            dprintf(fd, " %d", f == 52 ? code : 0);
    }
    dprintf(fd, "\n");
    return 0;
}

/* ---- a task that has ended ----
 *
 * A guest process's zombie, or the main thread of one that goes on without it
 * (path.c, "a main thread that has ended"). Its memory is gone, and with it
 * what most of its files are made of: cmdline, maps, smaps, numa_maps and
 * coredump_filter are there and empty, smaps_rollup is ESRCH, stat and statm
 * give no sizes and status has no line of them (status_live_line). It has
 * left its mount namespace, so mounts, mountinfo and mountstats are EINVAL
 * (mounts_open_common), and it sleeps in nothing, so its wchan is 0. And with
 * no memory to tell whose it is, the files only their owner may open are
 * root's (task_dump_owner, a mode 0444 or 0555 aside): EACCES to anyone else,
 * and to root environ and auxv are empty.
 *
 * Of a process's zombie the host's own files say all that themselves, and
 * only the ones the emulator serves in their place are answered here. Of a
 * main thread that has ended they say what its host thread still has, being
 * parked; so its other files are here as well, and the owner a stat of any of
 * them tells is ended_owner's. */
enum {
    GONE_EMPTY, GONE_ZERO,        /* served: nothing in it, or "0" */
    GONE_EINVAL, GONE_ESRCH,      /* refused, once its mode has let it by */
    GONE_AS_IS,                   /* opened as any other task's */
};
enum {                            /* struct GoneFile's flags */
    GF_ROOT  = 1,                 /* root's alone */
    GF_OWN   = 2,                 /* ...but its own process may open it too */
    GF_ENDED = 4,                 /* a zombie's is the host's own answer */
    GF_DIR   = 8,
    GF_PROC  = 16,                /* not in a task/<tid> directory */
};
static const struct GoneFile {
    char name[16];
    u8 kind;                      /* PF_*, what it is served as */
    u8 how;                       /* GONE_* */
    u8 flags;                     /* GF_* */
} gone_files[] = {
    { "cmdline",         PF_CMDLINE,    GONE_EMPTY,  0 },
    { "environ",         PF_ENVIRON,    GONE_EMPTY,  GF_ROOT },
    { "auxv",            PF_AUXV,       GONE_EMPTY,  GF_ROOT },
    { "maps",            PF_SNAPSHOT,   GONE_EMPTY,  0 },
    { "smaps",           PF_SNAPSHOT,   GONE_EMPTY,  0 },
    { "numa_maps",       PF_SNAPSHOT,   GONE_EMPTY,  0 },
    { "smaps_rollup",    PF_SNAPSHOT,   GONE_ESRCH,  0 },
    { "mounts",          PF_MOUNTS,     GONE_EINVAL, 0 },
    { "mountinfo",       PF_MOUNTINFO,  GONE_EINVAL, 0 },
    { "mountstats",      PF_MOUNTSTATS, GONE_EINVAL, GF_ROOT | GF_PROC },
    { "coredump_filter", PF_SNAPSHOT,   GONE_EMPTY,  GF_ENDED | GF_PROC },
    { "wchan",           PF_SNAPSHOT,   GONE_ZERO,   GF_ENDED },
    { "personality",     PF_PERS,       GONE_AS_IS,  GF_ENDED | GF_ROOT },
    { "io",              PF_SNAPSHOT,   GONE_AS_IS,  GF_ENDED | GF_ROOT },
    { "fd",              PF_SNAPSHOT,   GONE_AS_IS,  GF_ENDED | GF_ROOT | GF_OWN | GF_DIR },
    { "ns",              PF_SNAPSHOT,   GONE_AS_IS,  GF_ENDED | GF_ROOT | GF_DIR },
};

/* The open of such a task's file: 1 with *ret set, as procfs_open's callers
 * expect, or 0 for one that is opened like any other's. `tail` is the name in
 * the directory of a task of process `pid` that `canon` spells. In the
 * kernel's order: a file is no directory, the mode, what the open makes of
 * it. */
static int gone_open(struct Machine *m, const char *canon, const char *tail,
                     s32 pid, int gflags, s64 *ret) {
    const struct GoneFile *g = NULL;
    for (size_t i = 0; !g && i < sizeof gone_files / sizeof gone_files[0]; i++)
        if (!strcmp(tail, gone_files[i].name)) g = &gone_files[i];
    if (!g) return 0;
    int self = pid == (s32)getpid(), dir = (g->flags & GF_DIR) != 0;
    if (!proc_tail_ended(canon, tail, pid) &&
        ((g->flags & GF_ENDED) || self || !proctab_zombie(pid)))
        return 0;
    if ((g->flags & GF_PROC) && strstr(canon, "/task/")) {
        *ret = -ENOENT;
        return 1;
    }
    int acc = gflags & O_ACCMODE, path = (gflags & O_PATH) != 0;
    if (g->how == GONE_AS_IS && (path || (dir && acc != O_RDONLY)))
        return 0;                       /* the host's: EISDIR for a write */
    if (!dir && (gflags & G_O_DIRECTORY)) { *ret = -ENOTDIR; return 1; }
    if (!path) {                        /* O_PATH asks for neither of these */
        if (acc != O_RDONLY ||
            ((g->flags & GF_ROOT) && !((g->flags & GF_OWN) && self) && !fake_root(m))) {
            *ret = -EACCES;
            return 1;
        }
        switch (g->how) {
        case GONE_AS_IS:  return 0;
        case GONE_EINVAL: *ret = -EINVAL; return 1;
        case GONE_ESRCH:  *ret = -ESRCH;  return 1;
        }
    }
    int fd = synth_memfd();
    if (fd < 0) { *ret = synth_denied(); return 1; }   /* never the host file */
    if (g->how == GONE_ZERO) dprintf(fd, "0");
    return pf_hand(m, fd, g->kind, pid, self, gflags, ret);
}

/* If canon names a synthesized /proc file, open the guest view: returns 1 and
 * sets *ret to a host fd or -errno; returns 0 to fall through to the host. */
static int procfs_open_1(CPU *c, const char *canon, int gflags, s64 *ret);

int procfs_open(CPU *c, const char *canon, int gflags, s64 *ret) {
    const char *outer = pf_canon;   /* procfs_open does not nest, but be safe */
    pf_canon = canon;
    int r = procfs_open_1(c, canon, gflags, ret);
    pf_canon = outer;
    return r;
}

static int procfs_open_1(CPU *c, const char *canon, int gflags, s64 *ret) {
    struct Machine *m = c->m;
    int kind;

    if (m->no_proc) return 0;   /* --no-proc: no synthesized /proc files */

    /* The directories of a zombie the host hides ("a zombie the host
     * hides"): an empty, unlinked one stands for each, read and walked by
     * the name it is tracked under. Opened for writing, a directory is
     * EISDIR, as the kernel's open answers before anything else. */
    int zk;
    s32 zp = zombie_dir(canon, &zk);
    if (zp) {
        if ((gflags & O_ACCMODE) != O_RDONLY || (gflags & O_CREAT)) {
            *ret = -EISDIR;
            return 1;
        }
        if (pf_probe) { *pf_probe = zk; *ret = 0; return 1; }   /* a stat's */
        fdwin_enter();
        int fd = fdheld_add(a64_anondir());
        fdwin_leave();
        if (fd < 0) { *ret = synth_denied(); return 1; }
        return pf_hand(m, fd, zk, zp, 0, gflags, ret);
    }

    /* Whose file it is, by any of the spellings the kernel has: this
     * process's (`own`), or another guest process's (`ot`, of `opid`), its
     * task/<tid>/ folded away. A PID that is no guest's is not answered here
     * at all -- path.c has already routed it to the hidden view's ENOENT. */
    const char *own = self_tail(canon), *ot = NULL;
    s32 opid = 0;
    if (!own && (ot = proc_other_tail(canon, &opid)) &&
        (opid == (s32)getpid() || !proctab_has(opid)))
        ot = NULL;
    const char *tail = own ? own : ot;

    /* One of a task that has ended, a process's zombie or a main thread. */
    if (tail && gone_open(m, canon, tail, ot ? opid : (s32)getpid(), gflags, ret))
        return 1;

    /* /proc/<pid>/cmdline of ANOTHER guest process: served from the shared PID
     * registry (self / own-pid keep using m->cmdline below). The answer comes
     * from here whatever the registry says: a lookup that comes up dry (the
     * entry is mid-rewrite, or its process raced away) writes an empty file,
     * as the kernel does for a process whose cmdline is gone. Falling through
     * instead handed the guest the host file -- the emulator's own command
     * line. */
    if (ot && !strcmp(ot, "cmdline")) {
        char cbuf[PROCTAB_CMDLINE];
        u32 clen = 0;
        if (!proctab_cmdline(opid, cbuf, &clen)) clen = 0;
        if ((gflags & O_ACCMODE) != O_RDONLY) { *ret = -EACCES; return 1; }
        if (gflags & G_O_DIRECTORY)           { *ret = -ENOTDIR; return 1; }
        int fd = synth_memfd();
        if (fd < 0) { *ret = synth_denied(); return 1; }   /* never the host file */
        if (clen) { ssize_t w = write(fd, cbuf, clen); (void)w; }
        return pf_hand(m, fd, PF_CMDLINE, opid, 0, gflags, ret);
    }

    /* /proc/<pid>/{mounts,mountinfo,mountstats} of ANOTHER guest process: the
     * guest mount table is process-independent (this session's rootfs + binds),
     * so serve it from this Machine instead of leaking the host's real mount
     * namespace (self / own-pid below). */
    if (ot && (!strcmp(ot, "mounts") || !strcmp(ot, "mountinfo") ||
               !strcmp(ot, "mountstats"))) {
        if ((gflags & O_ACCMODE) != O_RDONLY) { *ret = -EACCES; return 1; }
        if (gflags & G_O_DIRECTORY)           { *ret = -ENOTDIR; return 1; }
        int fd = synth_memfd();
        if (fd < 0) { *ret = synth_denied(); return 1; }   /* never the host file */
        int fmt = !strcmp(ot, "mountinfo")  ? MNT_MOUNTINFO :
                  !strcmp(ot, "mountstats") ? MNT_MOUNTSTATS : MNT_MOUNTS;
        put_mounts(fd, m, fmt);
        return pf_hand(m, fd, fmt == MNT_MOUNTINFO ? PF_MOUNTINFO :
                              fmt == MNT_MOUNTSTATS ? PF_MOUNTSTATS : PF_MOUNTS,
                       opid, 0, gflags, ret);
    }

    /* /proc/<pid>/{environ,auxv} of ANOTHER guest process: served from the guest
     * environ/auxv that process published in the registry (self / own-pid use
     * m->environ / m->auxv below). As with cmdline above, answered from here
     * either way -- a dry lookup is an empty file, never the emulator's
     * own copy. That copy is the whole host environment, and for auxv it is the
     * wrong ISA besides (gdb reads the inferior's AT_HWCAP and goes chasing
     * pauth/SVE regsets the ptrace shim does not have). */
    if (ot && (!strcmp(ot, "environ") || !strcmp(ot, "auxv"))) {
        if ((gflags & O_ACCMODE) != O_RDONLY) { *ret = -EACCES; return 1; }
        if (gflags & G_O_DIRECTORY)           { *ret = -ENOTDIR; return 1; }
        struct ProcSnap snap;
        const char *buf = NULL;
        u32 blen = 0;
        if (proctab_get(opid, &snap)) {
            buf = ot[0] == 'a' ? snap.auxv : snap.env;
            blen = ot[0] == 'a' ? snap.auxv_len : snap.env_len;
        }
        int fd = synth_memfd();
        if (fd < 0) { *ret = synth_denied(); return 1; }   /* never the host file */
        if (blen) { ssize_t w = write(fd, buf, blen); (void)w; }
        return pf_hand(m, fd, ot[0] == 'a' ? PF_AUXV : PF_ENVIRON, opid, 0,
                       gflags, ret);
    }

    /* Address-space files of ANOTHER guest process: refused, never passed
     * through (see proc_addrspace_leaf in path.c). Only for a pid we admit
     * exists -- a non-guest one keeps path.c's ENOENT, so this cannot be used
     * to probe which host pids are real. EACCES is the shape of refusal a host
     * already gives here: reading them needs PTRACE_MODE_READ, which yama's
     * ptrace_scope=1 denies between siblings. All but mem, a tracee's address
     * space itself, which a tracer is served (mem_open). */
    if (ot && proc_addrspace_leaf(ot)) {
        if (!strcmp(ot, "mem"))
            return mem_open(c, opid, 0, proc_tail_ended(canon, ot, opid) ||
                                        proctab_zombie(opid), gflags, ret);
        *ret = -EACCES;
        return 1;
    }

    /* /proc/<pid>/{uid_map,gid_map,setgroups} of ANOTHER guest process. This is
     * how a user namespace is normally set up: the child unshares and waits,
     * the PARENT writes its maps -- a process that just unshared has no
     * privilege to map ids into the namespace it came from. Left to the host
     * these writes are refused (they name the initial namespace, whose map is
     * fixed), which is exactly the failure the self spelling was synthesized to
     * avoid. Answered for a process whose faked namespace the registry knows
     * about; for anything else the host file, describing the real initial
     * namespace, remains the truthful answer. */
    int uk = !ot ? -1 :
             !strcmp(ot, "uid_map")   ? PF_UIDMAP :
             !strcmp(ot, "gid_map")   ? PF_GIDMAP :
             !strcmp(ot, "setgroups") ? PF_SETGROUPS : -1;
    if (uk >= 0 && proctab_userns(opid)) {
        if (gflags & G_O_DIRECTORY) { *ret = -ENOTDIR; return 1; }
        int fd = synth_memfd();
        if (fd < 0) { *ret = -ENOENT; return 1; }   /* deny, never the host file */
        put_idmap(fd, m, uk, opid);
        /* Written through, and re-read after (pf_hand tracks it). */
        return pf_hand(m, fd, uk, opid, 0, gflags, ret);
    }

    /* /proc/<pid>/personality, every spelling (see put_pers). Not for writing:
     * the file is 0400 and has no write method, and the host's answer to a
     * write open is the one to give. */
    s32 ptgid, ptid;
    if (pers_target(canon, &ptgid, &ptid)) {
        if ((gflags & O_ACCMODE) != O_RDONLY) return 0;
        if (gflags & G_O_DIRECTORY) { *ret = -ENOTDIR; return 1; }
        if (!pers_host_readable(canon)) return 0;   /* the host's refusal stands */
        int self = ptgid == (s32)getpid();
        int fd = synth_memfd();
        if (fd < 0) { *ret = synth_denied(); return 1; }
        if (put_pers(fd, m, ptid, self) < 0) {
            fdheld_close(fd);
            /* A thread of ours the registry has let go of has exited, as the
             * guest knows it -- its joiner may be the caller -- while its
             * host thread is still on its way out, and the host file still
             * there: gone, as the kernel's is once the task is released. A
             * main thread is the group's leader, whose directory outlives it. */
            if (self && ptid != (s32)getpid()) { *ret = -ENOENT; return 1; }
            return 0;   /* gone in between: the host file says so exactly */
        }
        return pf_hand(m, fd, PF_PERS, ptid, self, gflags, ret);
    }

    /* /proc/<pid>/status: several of its lines describe the emulator and not
     * the guest process the file is supposed to be about (see put_status).
     * Tracked for refresh, since what those lines say changes as the process
     * runs. If a memfd or the host file is unavailable the host's own answer
     * still passes through -- it is wrong in places, not useless. */
    if (tail && !strcmp(tail, "status")) {
        if ((gflags & O_ACCMODE) != O_RDONLY) { *ret = -EACCES; return 1; }
        if (gflags & G_O_DIRECTORY)           { *ret = -ENOTDIR; return 1; }
        int fd = synth_memfd();
        if (fd < 0) { *ret = synth_denied(); return 1; }
        int self = own != NULL;
        s32 tid = 0;
        int st = put_status(fd, m, canon, self, &tid);
        if (st < 0) {
            fdheld_close(fd);
            /* -1 is "there is no host file to rewrite": the caller's own open
             * reports that, and reports it exactly. -2 is "there is one but it
             * cannot be rewritten", and the raw file describes the emulator. */
            if (st == -1) return 0;
            *ret = -ENOMEM;
            return 1;
        }
        /* A task the rewrite could not name (tid 0) has no refresh to go
         * back to: the view is a snapshot then, tracked like any other. */
        return pf_hand(m, fd, tid > 0 ? PF_STATUS : PF_SNAPSHOT, tid, self, gflags, ret);
    }

    /* /proc/<pid>/statm and /proc/<pid>/stat: their sizes are the emulator's
     * address space, which is not the guest's (see the memory block above).
     * These are the two files ps and top actually read -- status is not -- so
     * leaving them alone would have left `ps` inside the guest reporting the
     * emulator's VSZ and RSS, for every process including itself. Another guest
     * process's sizes come from what it published in the shared registry
     * (proctab.c), the way its cmdline and seccomp state do. Tracked for
     * refresh: every number in them moves as the process runs. */
    if (tail && (!strcmp(tail, "statm") || !strcmp(tail, "stat"))) {
        int is_statm = tail[4] == 'm';
        s32 tgid = own ? (s32)getpid() : opid;
        /* The task a refresh must go back to: the one the name is of, a
         * thread's task/<tid>/ being not the leader's. */
        s32 sttid = proc_tail_task(canon, tail, tgid);
        AsMem lm, *mi = NULL;
        ProcMem pm;
        if ((gflags & O_ACCMODE) != O_RDONLY) { *ret = -EACCES; return 1; }
        if (gflags & G_O_DIRECTORY)           { *ret = -ENOTDIR; return 1; }
        /* A task that has ended has no address space: every size is 0, as
         * the kernel's stat and statm print one's. */
        if (task_ended(sttid, tgid) || (ot && proctab_zombie(opid))) {
            memset(&pm, 0, sizeof pm);
        } else if (ot) {
            /* Nothing published yet (the process is mid-registration): the
             * host file is wrong in places, not useless. */
            if (!proctab_mem_get(opid, &pm)) return 0;
        } else {
            as_procmem(&m->as, &pm);
            as_meminfo(&m->as, &lm);
            if (lm.rss_ok) mi = &lm;
        }
        int fd = synth_memfd();
        if (fd < 0) { *ret = synth_denied(); return 1; }
        int st = is_statm ? put_statm(fd, m, &pm, mi, canon)
                          : put_pidstat(fd, m, &pm, mi, own != NULL, own ? 0 : opid,
                                        canon, &sttid);
        if (st < 0) {
            fdheld_close(fd);
            if (st == -1) return 0;   /* no host file: report that exactly */
            *ret = -ENOMEM;
            return 1;
        }
        return pf_hand(m, fd, is_statm ? PF_STATM : PF_PIDSTAT, sttid, own != NULL,
                       gflags, ret);
    }

    if (own) {
        if      (!strcmp(own, "cmdline"))    kind = PF_CMDLINE;
        else if (!strcmp(own, "environ"))    kind = PF_ENVIRON;
        else if (!strcmp(own, "auxv"))       kind = PF_AUXV;
        else if (!strcmp(own, "maps"))       kind = PF_MAPS;
        else if (!strcmp(own, "mounts"))     kind = PF_MOUNTS;
        else if (!strcmp(own, "mountinfo"))  kind = PF_MOUNTINFO;
        else if (!strcmp(own, "mountstats")) kind = PF_MOUNTSTATS;
        /* Only this process's: another guest's limits live in its own Machine,
         * which is not shared, and its host file describes its emulator. */
        else if (!strcmp(own, "limits"))     kind = PF_LIMITS;
        /* Writable, and only while the guest believes it has a user namespace
         * of its own -- otherwise the host files are the truthful answer. */
        else if (m->fake_userns && !strcmp(own, "uid_map"))   kind = PF_UIDMAP;
        else if (m->fake_userns && !strcmp(own, "gid_map"))   kind = PF_GIDMAP;
        else if (m->fake_userns && !strcmp(own, "setgroups")) kind = PF_SETGROUPS;
        /* This process's own address space, the guest's (mem_open) -- the
         * host file is the emulator's. */
        else if (!strcmp(own, "mem"))
            return mem_open(c, (s32)getpid(), 1,
                            proc_tail_ended(canon, own, (s32)getpid()), gflags, ret);
        /* The address-space files of THIS process. The deny above covered only
         * another guest's, and everything under /proc that is not synthesized
         * passes through -- so /proc/self/map_files/ handed out host
         * descriptors for everything the emulator has mapped, and the rest
         * described the emulator's own host address space. None of them is
         * a leak of information the emulator could have answered differently:
         * there is no guest answer at all for them, which is exactly why the
         * same refusal is right here. "maps" and "mem" are on that list too
         * and never reach this line -- they are served above, from the guest
         * address space, which is the whole point. */
        else if (proc_addrspace_leaf(own)) { *ret = -EACCES; return 1; }
        else return 0;
    } else if (!strcmp(canon, "/proc/mounts")) {
        /* The /etc/mtab symlink usually lands here. A link to self/mounts
         * itself, so with the main thread ended there is none. */
        if (proctab_leader_ended((s32)getpid())) { *ret = -EINVAL; return 1; }
        kind = PF_MOUNTS;
    } else if (!strcmp(canon, "/proc/loadavg")) {
        kind = PF_LOADAVG;
    } else if (!strcmp(canon, "/proc/uptime")) {
        kind = PF_UPTIME;
    } else if (!strcmp(canon, "/proc/version")) {
        kind = PF_VERSION;
    } else if (!strcmp(canon, "/proc/cpuinfo")) {
        kind = PF_CPUINFO;
    } else if (!strcmp(canon, "/proc/stat")) {
        if (!stat_blocked()) return 0;   /* readable host file is richer */
        kind = PF_STAT;
    } else if (!strcmp(canon, "/proc/sys/kernel/overflowuid") ||
               !strcmp(canon, "/proc/sys/kernel/overflowgid")) {
        int is_gid = !strcmp(canon, "/proc/sys/kernel/overflowgid");
        if (!overflowid_blocked(is_gid)) return 0;   /* readable host file wins */
        kind = PF_OVERFLOWID;
    } else if (!strcmp(canon, "/proc/locks")) {
        kind = PF_LOCKS;   /* the host's, minus the holders the guest cannot see */
    } else {
        return 0;
    }
    int writable = kind == PF_UIDMAP || kind == PF_GIDMAP || kind == PF_SETGROUPS;
    if (!writable && (gflags & O_ACCMODE) != O_RDONLY) { *ret = -EACCES; return 1; }
    if (gflags & G_O_DIRECTORY)                        { *ret = -ENOTDIR; return 1; }

    int fd = synth_memfd();
    if (fd < 0) {
        /* Only the host-global views may fall through to the host file: they
         * carry no guest state and the host's own answer is the truthful one
         * (PF_STAT and PF_OVERFLOWID are only synthesized when it cannot be
         * read at all, so falling through re-reports that same failure). The
         * rest describe THIS process, and the host file describes the emulator
         * running it -- its environment, command line, address space, mount
         * table and limits. Deny those instead. */
        if (kind == PF_LOADAVG || kind == PF_UPTIME || kind == PF_VERSION ||
            kind == PF_STAT || kind == PF_OVERFLOWID)
            return 0;
        *ret = synth_denied();
        return 1;
    }

    /* A view the loader could not record (an allocation that failed while the
     * image was being built, elf.c) is served EMPTY, exactly as a dry registry
     * lookup for another process's is above. It used to fall through to the
     * host's own file instead, which is the emulator's command line, the
     * emulator's environment and an auxv for the wrong ISA -- the very thing
     * these three views exist to keep out of the guest's sight. */
    ssize_t wr = 0;
    switch (kind) {
    case PF_CMDLINE:    if (m->cmdline) wr = write(fd, m->cmdline, m->cmdline_len); break;
    case PF_ENVIRON:    if (m->environ) wr = write(fd, m->environ, m->environ_len); break;
    case PF_AUXV:       if (m->auxv)    wr = write(fd, m->auxv, m->auxv_len); break;
    case PF_MAPS:       put_maps(fd, m); break;
    case PF_MOUNTS:     put_mounts(fd, m, MNT_MOUNTS); break;
    case PF_MOUNTINFO:  put_mounts(fd, m, MNT_MOUNTINFO); break;
    case PF_MOUNTSTATS: put_mounts(fd, m, MNT_MOUNTSTATS); break;
    case PF_LOADAVG:    put_loadavg(fd); break;
    case PF_UPTIME:     put_uptime(fd, m); break;
    case PF_VERSION:    put_version(fd); break;
    case PF_CPUINFO:    put_cpuinfo(fd); break;
    case PF_STAT:       put_stat(fd, m); break;
    case PF_OVERFLOWID: put_overflowid(fd); break;
    case PF_LOCKS:
        /* Not one of the host-global views that may fall through: the host's
         * file is the one with the host's pids in it. An open the host itself
         * refuses is left to the host, which discloses nothing that way. */
        if (put_locks(fd) < 0) { fdheld_close(fd); return 0; }
        break;
    case PF_LIMITS:     put_limits(fd, m); break;
    case PF_UIDMAP: case PF_GIDMAP: case PF_SETGROUPS:
                        put_idmap(fd, m, kind, 0); break;
    }
    (void)wr;   /* memfd write: no short/failed writes short of ENOMEM */
    /* Time-varying (refreshed on a rewind), written through, or a snapshot:
     * tracked alike, for the access mode. */
    return pf_hand(m, fd, kind, 0, 1, gflags, ret);
}

/* ---- stat / statx / access of a synthesized name ----
 *
 * The host answers these for the names above only as long as its policy lets
 * an app look at the real file, and where it does not (Android's SELinux:
 * version, stat, loadavg, sys/kernel/overflow{u,g}id, ...) the guest could cat
 * a file and not stat it -- `ls -l /proc` printed an error per entry, `test -r
 * /proc/version` failed, and so did every tool that stats before it opens.
 * A host refusal of one of these names is therefore answered from the view
 * itself, with the attributes a kernel's procfs gives such a file. Nothing
 * here widens what the open serves: a name is stat'able exactly when
 * procfs_open would serve it for reading, since that is how it is recognized
 * -- plus the names it leaves to a readable host file (stat, overflow{u,g}id),
 * which a host that will not stat them has made no less readable.
 *
 * ARM64EMU_PROCSYNTH_FORCE_STAT_DENY makes the host refuse them all (EACCES), the
 * tier an Android host is on, so the fallback is reachable anywhere. */

/* What a kernel's procfs reports as the mode of each kind of file. */
static mode_t synth_mode(int kind) {
    switch (kind) {
    case PF_MEM:
        return 0600;
    case PF_ENVIRON: case PF_AUXV: case PF_PERS: case PF_MOUNTSTATS:
        return 0400;
    case PF_UIDMAP: case PF_GIDMAP: case PF_SETGROUPS: case PF_OVERFLOWID:
        return 0644;
    default:
        return 0444;
    }
}

/* The files that belong to the system and not to a process: root's, where a
 * process's own files are its owner's (task_dump_owner). */
static int synth_global(int kind, const char *canon) {
    switch (kind) {
    case PF_LOADAVG: case PF_UPTIME: case PF_VERSION: case PF_STAT:
    case PF_CPUINFO: case PF_OVERFLOWID: case PF_LOCKS:
        return 1;
    case PF_MOUNTS:
        return !strcmp(canon, "/proc/mounts");   /* the link, not self/mounts */
    default:
        return 0;
    }
}

/* Is the open of `canon` served from a synthesized view? Fills *st with what
 * the kernel's own file would report -- a regular file of size 0 (proc files
 * have no size), 1 KiB blocks, one link, on the proc filesystem's own device,
 * owned by root or, for a process's files, by the user the emulator runs as
 * (every guest process is one; the stat reply remaps it under --fake-id) -- and
 * returns 1; 0 for a name that is not synthesized, or one whose open a guest
 * would be refused. */
static int synth_stat_fill(CPU *c, const char *canon, int nofollow, struct stat *st) {
    int kind = -1;
    s64 r = 0;
    pf_probe = &kind;
    int hit = procfs_open(c, canon, O_RDONLY, &r);
    pf_probe = NULL;
    if (hit) {
        if (r < 0 || kind < 0) return 0;
    } else if (c->m->no_proc) {
        return 0;
    } else if (!strcmp(canon, "/proc/stat")) {
        /* The try-host-first names are not served while the host's own file
         * is readable, and the open then reads the real thing. A host that
         * lets an app read it but not stat it (the permissions are separate)
         * has still made it a file the guest can read, and these are the
         * attributes of every kernel's. */
        kind = PF_STAT;
    } else if (!strcmp(canon, "/proc/sys/kernel/overflowuid") ||
               !strcmp(canon, "/proc/sys/kernel/overflowgid")) {
        kind = PF_OVERFLOWID;
    } else {
        return 0;
    }

    /* The kernel's /proc/mounts is a link to self/mounts, and lstat says so. */
    synth_attrs(kind, canon, nofollow && !strcmp(canon, "/proc/mounts"), st);
    return 1;
}

/* The attributes of a synthesized file of `kind` named `canon` (`link`: the
 * symlink of that name) as the kernel's procfs reports them, for a host that
 * will not say. */
static void synth_attrs(int kind, const char *canon, int link, struct stat *st) {
    struct stat pd;
    memset(st, 0, sizeof *st);
    st->st_dev = stat("/proc", &pd) == 0 ? pd.st_dev : 0;
    /* procfs numbers its entries from 0xF0000000 up, in the order they were
     * registered; the spelling is a stable stand-in for that order. */
    st->st_ino = 0xF0000000u + fnv1a32(canon) % 0x0FFFFFFFu;
    st->st_mode = link ? (mode_t)(S_IFLNK | 0777) : (mode_t)(S_IFREG | synth_mode(kind));
    st->st_nlink = 1;
    if (pf_is_dir(kind)) {   /* a hidden zombie's directory */
        st->st_mode = S_IFDIR | 0555;
        st->st_nlink = zombie_nlink(kind);
    }
    /* A process's own files are its owner's -- but a zombie's, whose mm is
     * gone, are root's, all but its world-readable directories
     * (task_dump_owner), which is what a hidden one's are here; and so are
     * those of a main thread that has ended. */
    if (!synth_global(kind, canon) &&
        (pf_is_dir(kind) || !(zombie_of(canon) || ended_owner(canon, st->st_mode)))) {
        st->st_uid = geteuid();
        st->st_gid = getegid();
    }
    st->st_size = link ? (off_t)strlen("self/mounts") : 0;
    st->st_blksize = 1024;
    /* An inode's times are those of its instantiation and stay put after. */
    static struct timespec born;
    if (!born.tv_sec) clock_gettime(CLOCK_REALTIME, &born);
    st->st_atim = st->st_mtim = st->st_ctim = born;
}

static int stat_forced_deny(void) {
    static int on = -1;
    return PROBE_ONCE(on, getenv("ARM64EMU_PROCSYNTH_FORCE_STAT_DENY") != NULL);
}

/* What a stat of a name in a hidden zombie's directory that is not served
 * finds ("a zombie the host hides"): its directory lists every name this
 * kernel's procfs gives a process, and each of them is there to a stat as it
 * is in ours -- the same kind of entry, the same mode -- with the zombie's
 * owner (task_dump_owner: root, but for the world-readable directories) and
 * an inode of its own. What its open answers is the host's. A link a stat
 * follows has nothing to lead to (no mm, no fs_struct): ENOENT, as the
 * kernel's. Names one level down -- the zombie has no descriptors, no
 * namespaces -- are not there. */
static int zombie_entry_attrs(const char *canon, int nofollow, struct stat *st) {
    s32 pid = 0;
    const char *tail = proc_other_tail(canon, &pid);
    if (!tail || !*tail || strchr(tail, '/')) return 0;
    char own[PATH_MAX];
    if (strstr(canon, "/task/"))
        snprintf(own, sizeof own, "/proc/self/task/%d/%s", (int)g_tls.tid, tail);
    else
        snprintf(own, sizeof own, "/proc/self/%s", tail);
    struct stat s;
    if (lstat(own, &s) != 0) return 0;
    if (S_ISLNK(s.st_mode) && !nofollow) { errno = ENOENT; return 0; }
    synth_attrs(PF_SNAPSHOT, canon, 0, st);
    st->st_mode = s.st_mode;
    st->st_nlink = s.st_nlink;
    st->st_size = s.st_size;
    if (S_ISDIR(s.st_mode) && (s.st_mode & 0777) == 0555) {
        st->st_uid = geteuid();
        st->st_gid = getegid();
    }
    return 1;
}

/* Is `canon`, of mode `mode`, a file of a main thread that has ended ("a task
 * that has ended"), and so root's, where the host's is its parked thread's
 * and has the owner it always had? Not the 0555 directories, which stay their
 * task's (task_dump_owner); and not a process's own fd, which it may open
 * whoever's it is (proc_fd_permission). */
static int ended_owner(const char *canon, mode_t mode) {
    if (!proctab_leader_any() || (S_ISDIR(mode) && (mode & 0777) == 0555)) return 0;
    s32 pid = (s32)getpid();
    const char *own = proc_self_tail(canon), *tail = own;
    if (!tail && !(tail = proc_other_tail(canon, &pid))) return 0;
    return *tail && proc_tail_ended(canon, tail, pid) && !(own && !strcmp(own, "fd"));
}

int procfs_stat_fallback(CPU *c, const char *canon, int nofollow, int host_rc,
                         struct stat *st) {
    int e = errno;
    if (!canon) return 0;
    /* Of a main thread that has ended the host has the file, and the owner
     * it had before (ended_owner). */
    struct stat h;
    if (host_rc == 0 && proctab_leader_any() &&
        (nofollow ? lstat : stat)(canon, &h) == 0 && ended_owner(canon, h.st_mode)) {
        h.st_uid = h.st_gid = 0;
        *st = h;
        errno = e;
        return 1;
    }
    int refused = host_rc < 0 ? (e == EACCES || e == EPERM) : stat_forced_deny();
    /* ...and a name under a zombie the host hides, which it says is not
     * there ("a zombie the host hides"). */
    int zombie = !refused && host_rc < 0 && e == ENOENT && zombie_of(canon);
    if ((refused || zombie) && synth_stat_fill(c, canon, nofollow, st)) return 1;
    if (zombie && zombie_entry_attrs(canon, nofollow, st)) return 1;
    errno = e;
    return 0;
}
