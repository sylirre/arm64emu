/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* Guest-PID registry (see include/cng/procreg.h). Freestanding: raw syscalls,
 * no allocator, no locks — a CAS-claimed slot per process and a seqlock around
 * the payload. */
#include "cng/broker.h"
#include "cng/held.h"
#include "cng/monitor.h"
#include "cng/ownmap.h"
#include "cng/procreg.h"
#include "cng/rt.h"
#include "cng/syscall.h"
#include "cng/uapi.h"

struct proc_ent {
    u32 seq;   /* seqlock: odd = write in progress */
    u32 held1; /* its held numbers, as cng_held_published packs them, 0 for
                * none (held.h); in what was padding, so the layout is the
                * size it was */
    u64 start; /* /proc/<pid>/stat starttime: the pid-reuse guard */
    u32 cmd_len, env_len, auxv_len;
    u16 exe_len, cwd_len;
    char cmd[CNG_PROCREG_CMDLINE];  /* NUL-joined guest argv */
    char env[CNG_PROCREG_ENVIRON];  /* NUL-joined guest environ */
    char auxv[CNG_PROCREG_AUXV];    /* raw guest auxv block */
    char exe[CNG_PROCREG_PATH];     /* canonical guest exe path */
    char cwd[CNG_PROCREG_PATH];     /* canonical guest cwd */
    struct cng_procargs args;       /* where cmd/env live in its memory */
    struct cng_procids ids;         /* who it is to a socket peer */
    u32 ngroups;                    /* ...and its supplementary groups */
    u32 groups[CNG_PROCREG_GROUPS];
    u32 ended; /* its main thread has called exit(2), others going on
                * (cng_procreg_ended): one word, stored and read without the
                * lock, as held1 is */
};
_Static_assert(CNG_PROCREG_GROUPS == CNG_NGROUPS_MAX,
               "the registry holds every group the fake set can");

/* The names bound pathname sockets were bound as (unixsock.c, "what a bound
 * pathname socket reads back as"). The kernel keeps a binding's address as
 * the monitor spelled it, "/proc/<pid>/fd/<n>/<name>" through a descriptor of
 * the binder's, and hands that to every reader; what the guest bound is in
 * the binder's record, which no other process has. This is that record for
 * the whole registry: the binder puts each binding held in the band here, by
 * its address, and any process of the registry reads the guest's own name
 * back by it -- what a kernel answers, a relative name or one through a
 * symlink included, where the address resolved through the binder's
 * descriptor gives only the directory's name, which need not fit sun_path.
 * Found by a hash of the address: the entry it gives or one of the
 * CNG_SUN_NAMES_PROBE - 1 after it. Each entry has a seqlock of its own,
 * which a change takes (even to odd) -- a put, a drop, a takeover -- and a
 * reader checks, so no reader pairs one address with another's name. Nobody
 * waits for one to be even: no one but the process whose address an entry
 * holds changes it while that lives, so a writer that finds an entry changing
 * wants another anyway, and a reader answers as though it came before the
 * change or after it. A writer stopped in the middle holds nobody up, and one
 * killed there leaves its entry passed over for good. The binder drops a name
 * once the socket is not open in it any more (the record's sweep). One that
 * ends with the socket still open leaves its names -- a child it forked may
 * serve the socket on -- until the room is wanted: an entry whose binder is
 * gone is taken over where the address's window has no free one, and the
 * same address put again (only a process of the same pid can spell it)
 * replaces it. The emulator tier's registry has the same table (proctab.c,
 * struct SunName). */
#define CNG_SUN_NAMES 1024
#define CNG_SUN_NAMES_PROBE 32
struct sun_name {
    u32 seq;        /* seqlock: odd while it changes */
    s32 pid;        /* the binder; 0 = free */
    u32 hash;       /* of the address (sun_hash) */
    u8 alen, nlen;  /* the address's bytes, the name's */
    u8 pad[2];
    char addr[CNG_SUN_NAME_LEN]; /* what the kernel keeps */
    char name[CNG_SUN_NAME_LEN]; /* what the guest bound */
};
_Static_assert(sizeof(struct proc_ent) % 8 == 0,
               "the names' words are aligned past the entries");

/* The claim array is kept apart from the payload, because it is what every
 * lookup walks. "Is this pid a guest?" is asked for each numeric name in a
 * /proc listing — `ps` asks it several hundred times — and a miss has to look
 * at every slot. Interleaved with the payload each of those loads would land on
 * its own cache line ~6.5 KiB from the last; dense, the whole 4096-slot scan is
 * 16 KiB, which is less work than the old 256-slot table cost. */
struct proc_tab {
    s32 pid[CNG_PROCREG_MAX]; /* 0 = free, claimed by CAS */
    struct proc_ent ent[CNG_PROCREG_MAX];
    struct sun_name names[CNG_SUN_NAMES]; /* the names bound sockets were bound
                                           * as (cng_procreg_sun_put) */
};

static struct proc_tab *g_tab; /* MAP_SHARED region, or NULL if unavailable */
static int g_tab_n;

/* The slot holding `pid`, or -1.
 *
 * This is the scan every lookup is — and for a pid that is not a guest's,
 * which is most of what a /proc listing asks about, it is the whole 4096-slot
 * array. So it is made cheap: two slots per 64-bit load, relaxed, with the
 * acquire — what orders the slot's payload after its claim — as one fence at
 * the hit instead of an ordering load per slot, which cannot be pipelined and
 * reloads the table pointer under it every time. The table is 8-byte aligned
 * (the pid array is its first member) and its size is even.
 *
 * One entry is remembered: the last slot found, with the pid it held. A hit
 * is taken only after the slot is seen to hold that pid still, so a stale or
 * torn entry (two threads may write it) costs a rescan and nothing else. It
 * is our own slot most of the time — every chdir refreshes it and every
 * /proc/self read consults it — and a child inherits its parent's, which
 * holds the parent's pid and so is rescanned once. */
typedef u64 __attribute__((__may_alias__)) pid_pair;
static int g_hint_slot = -1;
static int g_hint_pid;

/* The scan itself: the first slot holding `pid`, past the remembered one. */
static int scan_for(int pid) {
    const s32 *tab = g_tab->pid;
    int n = g_tab_n;
    int i = 0, found = -1;
    for (; i + 1 < n; i += 2) {
        u64 w = __atomic_load_n((const pid_pair *)&tab[i], __ATOMIC_RELAXED);
        if ((s32)(u32)w == pid) {
            found = i;
            break;
        }
        if ((s32)(u32)(w >> 32) == pid) {
            found = i + 1;
            break;
        }
    }
    if (found < 0 && i < n && __atomic_load_n(&tab[i], __ATOMIC_RELAXED) == pid)
        found = i; /* an odd slot count: the last one on its own */
    return found;
}

static int slot_of(int pid) {
    if (!g_tab || pid <= 0)
        return -1;
    int h = __atomic_load_n(&g_hint_slot, __ATOMIC_RELAXED);
    if (h >= 0 && h < g_tab_n &&
        __atomic_load_n(&g_hint_pid, __ATOMIC_RELAXED) == pid &&
        __atomic_load_n(&g_tab->pid[h], __ATOMIC_RELAXED) == pid) {
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        return h;
    }
    int found = scan_for(pid);
    if (found < 0)
        return -1;
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    __atomic_store_n(&g_hint_slot, found, __ATOMIC_RELAXED);
    __atomic_store_n(&g_hint_pid, pid, __ATOMIC_RELAXED);
    return found;
}

/* starttime, field 22 of /proc/<pid>/stat: skip past the last ')' (comm may
 * contain spaces and parens), then take the 20th field after it. 0 when the
 * process is gone or /proc is unreadable — which is also how a dead slot is
 * recognized, so a missing /proc only costs fidelity, never correctness.
 * `zombie_out`, when non-NULL, gets the state field's 'Z' verdict: a process
 * that has exited but not been reaped still owns its pid (so this is not a
 * reuse) yet holds nothing — which is what the shm attach reclaim keys on.
 *
 * Opened as dir-then-openat("stat") rather than by full path. On a real
 * kernel that is the same file; under qemu-user (the dev workflow) it is the
 * only route to the truth for our own pid: qemu realpath()s an open's path
 * and serves every absolute spelling of the caller's own stat from a
 * synthesized copy whose starttime is frozen at emulator startup — which a
 * fork inherits, so a child's self-sample would disagree with every other
 * process's read of the same pid and the registry's starttime checks would
 * misjudge the child as stale. The relative form is never intercepted. */
static int g_hide_zombies; /* ARM64EMU_PROCFS_FORCE_HIDDEN_ZOMBIE */
static int g_write_delay;  /* ARM64EMU_PROCTAB_WRITE_DELAY, in milliseconds */

/* What the callers below read of /proc/<pid>/stat: the state letter, the number
 * of threads, and the starttime, which is the answer -- 0 where there is no
 * such task, or no reading it. */
static u64 stat_read(int pid, char *state, u64 *nthr) {
    *state = 0;
    *nthr = 1;
    char path[64];
    size_t n = cng_strlcpy(path, "/proc/", sizeof path);
    char num[16];
    int ni = 0;
    int v = pid;
    do {
        num[ni++] = (char)('0' + v % 10);
        v /= 10;
    } while (v > 0 && ni < 15);
    while (ni > 0 && n < sizeof path - 1)
        path[n++] = num[--ni];
    path[n] = '\0';

    long dfd = sys_openat(CNG_AT_FDCWD, path,
                          CNG_O_RDONLY | CNG_O_DIRECTORY | CNG_O_CLOEXEC, 0);
    if (dfd < 0)
        return 0;
    long fd = sys_openat((int)dfd, "stat", CNG_O_RDONLY | CNG_O_CLOEXEC, 0);
    sys_close((int)dfd);
    if (fd < 0)
        return 0;
    char buf[512];
    long r = sys_read((int)fd, buf, sizeof buf - 1);
    sys_close((int)fd);
    if (r <= 0)
        return 0;
    buf[r] = '\0';
    char *p = strrchr(buf, ')');
    if (!p)
        return 0;
    p++;
    /* Fields, counting the state as 1 (i.e. proc(5)'s field 3): 1 state,
     * 18 num_threads, 20 starttime. */
    for (int field = 0; *p;) {
        while (*p == ' ')
            p++;
        if (!*p)
            break;
        if (++field == 1)
            *state = *p;
        if (field == 18) {
            *nthr = 0;
            for (const char *q = p; *q >= '0' && *q <= '9'; q++)
                *nthr = *nthr * 10 + (u64)(*q - '0');
        }
        if (field == 20) {
            u64 t = 0;
            for (; *p >= '0' && *p <= '9'; p++)
                t = t * 10 + (u64)(*p - '0');
            return t ? t : 1; /* 0 means "gone"; never report it for a live pid */
        }
        while (*p && *p != ' ')
            p++;
    }
    return 0;
}

/* State 'Z' alone does not mean the process is gone. A thread group whose
 * *leader* exits — which is what main() calling pthread_exit() does, and
 * every Go program and most Java ones end that way — reports 'Z' on
 * /proc/<tgid>/stat while the rest of its threads run on. Reading that as
 * death made the broker apply a live process's SEM_UNDO rows behind its
 * back (releasing a lock it still holds) and answer its parked waiters
 * -EIDRM. num_threads tells the two apart and is in this same line, so it
 * costs nothing: a genuinely dead, unreaped process is 'Z' with 1, a live
 * group with a dead leader is 'Z' with 2 or more. */
u64 cng_proc_starttime(int pid, int *zombie_out) {
    char st;
    u64 nthr, start = stat_read(pid, &st, &nthr);
    int zombie = start && st == 'Z' && nthr <= 1;
    if (g_hide_zombies && zombie)
        start = zombie = 0;
    if (zombie_out)
        *zombie_out = zombie;
    return start;
}

int cng_proc_zombie(int tid) {
    char st;
    u64 nthr;
    return stat_read(tid, &st, &nthr) && st == 'Z';
}

/* Thread group of host task `tid`, from the Tgid: line of its status file.
 * -1 if it is gone or unreadable. Opened dir-then-openat for the same reason as
 * the starttime above. */
int cng_proc_tgid(int tid) {
    if (tid <= 0)
        return -1;
    char path[32];
    cng_snprintf(path, sizeof path, "/proc/%d", tid);
    long dfd = sys_openat(CNG_AT_FDCWD, path,
                          CNG_O_RDONLY | CNG_O_DIRECTORY | CNG_O_CLOEXEC, 0);
    if (dfd < 0)
        return -1;
    long fd = sys_openat((int)dfd, "status", CNG_O_RDONLY | CNG_O_CLOEXEC, 0);
    sys_close((int)dfd);
    if (fd < 0)
        return -1;
    char buf[512]; /* Tgid: is within the first few lines */
    long n = sys_read((int)fd, buf, sizeof buf - 1);
    sys_close((int)fd);
    if (n <= 0)
        return -1;
    buf[n] = '\0';
    for (const char *p = buf; *p;) {
        if (!strncmp(p, "Tgid:", 5)) {
            p += 5;
            while (*p == ' ' || *p == '\t')
                p++;
            int v = 0;
            while (*p >= '0' && *p <= '9')
                v = v * 10 + (*p++ - '0');
            return v > 0 ? v : -1;
        }
        const char *nl = strchr(p, '\n');
        if (!nl)
            break;
        p = nl + 1;
    }
    return -1;
}

int cng_procreg_hidden_zombie(int pid) {
    int i = pid > 0 ? slot_of(pid) : -1;
    return i >= 0 && __atomic_load_n(&g_tab->ent[i].start, __ATOMIC_ACQUIRE) &&
           !cng_proc_starttime(pid, 0) &&
           CNG_SYS(__NR_kill, pid, 0, 0, 0, 0, 0) == 0;
}

int cng_procreg_has_task(int tid) {
    if (cng_procreg_has(tid) || cng_procreg_hidden_zombie(tid))
        return 1;
    /* A thread of our own costs one probe rather than a status read: raise(3)
     * and pthread_kill(3) under musl name one with every tkill. */
    if (tid > 0 && CNG_SYS(__NR_tgkill, sys_getpid(), tid, 0, 0, 0, 0) == 0)
        return 1;
    int tgid = cng_proc_tgid(tid);
    return tgid > 0 && tgid != tid && cng_procreg_has(tgid);
}

int cng_procreg_owner(int id) {
    if (cng_procreg_has(id))
        return id;
    if (id <= 0)
        return 0;
    if (CNG_SYS(__NR_tgkill, sys_getpid(), id, 0, 0, 0, 0) == 0)
        return (int)sys_getpid();
    int tgid = cng_proc_tgid(id);
    return tgid > 0 && tgid != id && cng_procreg_has(tgid) ? tgid : 0;
}

/* Byte size of the shared region, for whoever creates the backing (the broker
 * daemon, or the file / anonymous tiers below). */
unsigned long cng_procreg_table_size(void) {
    return sizeof(struct proc_tab);
}

/* Any guest of this namespace still alive? The registry is the broker daemon's
 * liveness signal: a dead process's slot reads a dead starttime, so an all-dead
 * scan means the session is truly over. */
int cng_procreg_table_live(const void *tabp) {
    const struct proc_tab *tab = (const struct proc_tab *)tabp;
    for (int i = 0; i < CNG_PROCREG_MAX; i++) {
        s32 pid = __atomic_load_n(&tab->pid[i], __ATOMIC_ACQUIRE);
        if (pid > 0 && cng_proc_starttime(pid, 0) != 0)
            return 1;
    }
    return 0;
}

/* ---- --shared-proc backing: broker daemon + named-file fallback ----------
 * The daemon itself is broker.c (shared with the System V shm registry): a
 * per-rootfs process owns the table memfd and an abstract-namespace rendezvous
 * socket, and hands the memfd to each joining invocation over SCM_RIGHTS.
 * Clients hold no persistent broker fd (host fd == guest fd, so a held fd would
 * be visible to and closable by the guest); the daemon uses this registry
 * itself as its liveness signal and exits — freeing the memfd and the socket
 * name — once no guest of the rootfs has been alive for a grace window. All of
 * this runs in cng_procreg_init, before the seccomp filter installs and before
 * any guest fork, so the daemon fork is single-threaded and unfiltered. */

int cng_g_shared_proc = 0;
int cng_g_procreg_backing = CNG_PROCREG_B_NONE;

/* Join (or start) the per-rootfs broker and map its table memfd. Returns 1 with
 * g_tab set, 0 to degrade to the file / anonymous tiers. Holds no fd past
 * return. */
static int open_broker(const char *key, unsigned long size) {
    int memfd = cng_broker_table_fd(key);
    if (memfd < 0)
        return 0;
    void *p = cng_own_map(sys_mmap(0, size, CNG_PROT_READ | CNG_PROT_WRITE,
                                   CNG_MAP_SHARED, memfd, 0),
                          size);
    sys_close(memfd);
    if (p == CNG_MAP_FAILED || cng_is_err((long)p))
        return 0;
    g_tab = (struct proc_tab *)p;
    g_tab_n = CNG_PROCREG_MAX;
    return 1;
}

/* Named-file fallback: a 0600 file keyed by uid + rootfs hash that every
 * invocation maps MAP_SHARED. Registry writes are rare (exec/fork/chdir), so
 * a non-tmpfs dir costs nothing noticeable.
 *
 * Unlike the shm backing file, this name cannot be random: it IS the
 * rendezvous — separate invocations of --shared-proc find each other by
 * computing it. So the file is proved to be ours after it is opened instead.
 * The directory is /tmp or /dev/shm, writable by everyone on the machine, and
 * without this any of them could leave a symlink or a file of their own on the
 * name: it would then have been mapped and shared with its owner — a table
 * this process publishes its pids, cwd and exe path into, and trusts when
 * answering /proc. O_NOFOLLOW stops the symlink; the fstat stops the rest.
 *
 * And the name is a hash of the rootfs where the file is for one rootfs, so
 * the file names its rootfs itself: a record past the table's end (the table
 * is mapped from offset 0 as before) carrying the path in full, sealed by
 * the hash of its own bytes, and every joiner compares that path with its
 * own. The file is made whole before it has the name — sized and written
 * under a name of the creator's own, then moved onto the rendezvous name
 * without replacing anything, so exactly one creator wins and what a joiner
 * finds under the name is never half-made. A name that fails any of this is
 * not adopted and not touched: the caller degrades to the per-process
 * anonymous tier, which is a lost namespace but never a shared one. */
struct file_key {
    u64 seal; /* cng_broker_hash of key[0..len) */
    u32 len;
    u32 pad;
    char key[CNG_PATH_MAX];
};

/* The record at `off`: 1 for this rootfs, -1 for another's or none. */
static int file_key_check(int fd, unsigned long off, const char *key,
                          unsigned klen) {
    struct file_key k;
    if (sys_pread64(fd, &k, sizeof k, (long)off) != (long)sizeof k ||
        k.len > sizeof k.key || cng_broker_hash(k.key, k.len) != k.seal)
        return -1;
    return k.len == klen && memcmp(k.key, key, klen) == 0 ? 1 : -1;
}

static int file_key_write(int fd, unsigned long off, const char *key,
                          unsigned klen) {
    struct file_key k;
    memset(&k, 0, sizeof k);
    k.len = klen;
    memcpy(k.key, key, klen);
    k.seal = cng_broker_hash(k.key, klen);
    return CNG_SYS(__NR_pwrite64, fd, &k, sizeof k, off, 0, 0) ==
                   (long)sizeof k
               ? 0
               : -1;
}

/* A private regular file of ours, of the size the layout says? */
static int file_ours(int fd, unsigned long full) {
    char st[144];
    if (sys_fstat(fd, st) != 0)
        return 0;
    unsigned mode = *(unsigned *)(st + 16); /* st_mode */
    unsigned uid = *(unsigned *)(st + 24);  /* st_uid  */
    unsigned long size = *(unsigned long *)(st + 48);
    return (mode & 0170000) == 0100000 && (mode & 077) == 0 &&
           uid == (unsigned)sys_getuid() && size == full;
}

/* Make the file whole under a name of our own and move it onto `path`. The
 * fd of the file now under `path` (ours or the winner's), or -1. */
static long file_create(const char *dir, const char *path, unsigned long size,
                        unsigned long full, const char *key, unsigned klen) {
    char tmp[CNG_PATH_MAX + 64];
    if (cng_snprintf(tmp, sizeof tmp, "%s/.arm64emu-native-procreg.%u.%ld", dir,
                     (unsigned)sys_getuid(), (long)sys_getpid()) >= sizeof tmp)
        return -1;
    long fd = sys_openat(CNG_AT_FDCWD, tmp,
                         CNG_O_RDWR | CNG_O_CREAT | CNG_O_EXCL | CNG_O_NOFOLLOW |
                             CNG_O_CLOEXEC,
                         0600);
    if (fd == -EEXIST) {
        /* Left by a process that had this pid and died mid-way: nobody
         * else's, since a live one with the pid is this one. */
        CNG_SYS(__NR_unlinkat, CNG_AT_FDCWD, tmp, 0, 0, 0, 0);
        fd = sys_openat(CNG_AT_FDCWD, tmp,
                        CNG_O_RDWR | CNG_O_CREAT | CNG_O_EXCL | CNG_O_NOFOLLOW |
                            CNG_O_CLOEXEC,
                        0600);
    }
    if (fd < 0)
        return -1;
    long r = -1;
    if (sys_ftruncate((int)fd, (long)full) == 0 &&
        file_key_write((int)fd, size, key, klen) == 0) {
        r = CNG_SYS(__NR_renameat2, CNG_AT_FDCWD, tmp, CNG_AT_FDCWD, path,
                    CNG_RENAME_NOREPLACE, 0);
        /* A filesystem without RENAME_NOREPLACE: a link is the same
         * "exactly one wins" and fails the same way on a name in use. */
        if (r == -EINVAL || r == -ENOSYS)
            r = CNG_SYS(__NR_linkat, CNG_AT_FDCWD, tmp, CNG_AT_FDCWD, path, 0,
                        0);
    }
    CNG_SYS(__NR_unlinkat, CNG_AT_FDCWD, tmp, 0, 0, 0, 0);
    if (r == 0)
        return fd; /* ours is the one under the name */
    sys_close((int)fd);
    if (r != -EEXIST)
        return -1;
    /* Somebody's is: theirs to join, on the same terms as any other. */
    return sys_openat(CNG_AT_FDCWD, path,
                      CNG_O_RDWR | CNG_O_NOFOLLOW | CNG_O_CLOEXEC, 0);
}

static int open_shared_file(const char *key, unsigned long size) {
    const char *dir = cng_broker_shared_dir();
    if (!dir)
        return 0;
    /* The name's version moves with the table's layout, as the broker's tag
     * does (broker.c): a file an older build made is of its size, which
     * file_ours refuses, and the namespace would be lost to it. (v5 the
     * names bound sockets were bound as; v6 the ended main thread, in what was
     * padding: an older build would leave the last owner's in a slot; v7 where
     * a process's code and the start of its stack are.) */
    char path[CNG_PATH_MAX + 64];
    size_t n = cng_snprintf(path, sizeof path,
                            "%s/arm64emu-native-procreg.v7.%u.%016llx", dir,
                            (unsigned)sys_getuid(),
                            (unsigned long long)cng_broker_key_hash(key));
    if (n >= sizeof path)
        return 0;
    unsigned klen = (unsigned)strlen(key);
    unsigned long full = size + sizeof(struct file_key);
    long fd = sys_openat(CNG_AT_FDCWD, path,
                         CNG_O_RDWR | CNG_O_NOFOLLOW | CNG_O_CLOEXEC, 0);
    if (fd == -ENOENT)
        fd = file_create(dir, path, size, full, key, klen);
    if (fd < 0)
        return 0;
    if (!file_ours((int)fd, full) ||
        file_key_check((int)fd, size, key, klen) != 1) {
        sys_close((int)fd);
        return 0; /* not a private file of ours for this rootfs: leave it */
    }
    void *p = cng_own_map(sys_mmap(0, size, CNG_PROT_READ | CNG_PROT_WRITE,
                                   CNG_MAP_SHARED, (int)fd, 0),
                          size);
    sys_close((int)fd);
    if (p == CNG_MAP_FAILED || cng_is_err((long)p))
        return 0;
    g_tab = (struct proc_tab *)p;
    g_tab_n = CNG_PROCREG_MAX;
    return 1;
}

void cng_procreg_init(const char *shared_key) {
    if (g_tab)
        return;
    /* ARM64EMU_PROCFS_FORCE_HIDDEN_ZOMBIE=1: a zombie's /proc entry is not to
     * be read, as under a hidepid /proc before 4.10
     * (cng_procreg_hidden_zombie). */
    if (cng_broker_env("ARM64EMU_PROCFS_FORCE_HIDDEN_ZOMBIE"))
        g_hide_zombies = 1;
    /* ARM64EMU_PROCTAB_WRITE_DELAY=MS: every write of an entry is held for MS
     * milliseconds before its count is even again (seq_release). */
    const char *hold = cng_broker_env("ARM64EMU_PROCTAB_WRITE_DELAY");
    while (hold && *hold >= '0' && *hold <= '9' && g_write_delay < 10000)
        g_write_delay = g_write_delay * 10 + (*hold++ - '0');
    /* ARM64EMU_PROCTAB_FORCE_NONE=1: behave as if the table could not be mapped at all.
     * That degraded tier is what every /proc answer has to survive — a host
     * without memfd, a full table — and a working host never reaches it on its
     * own, so there is no other way to exercise it. Same testing convention as
     * ARM64EMU_SHM_FORCE_FILE and ARM64EMU_NETLINK_FORCE_BLOCK. */
    if (cng_broker_env("ARM64EMU_PROCTAB_FORCE_NONE"))
        return;
    unsigned long sz = cng_procreg_table_size();
    if (shared_key && *shared_key) {
        /* ARM64EMU_PROCTAB_FORCE_FILE=1: skip the broker so the named-file tier is
         * the one exercised. It is otherwise only reached on a host without
         * memfd_create — nothing a dev host or a device offers — and it is the
         * tier that has to prove it will not adopt somebody else's file. */
        if (!cng_broker_env("ARM64EMU_PROCTAB_FORCE_FILE") &&
            open_broker(shared_key, sz)) {
            cng_g_procreg_backing = CNG_PROCREG_B_BROKER;
            return;
        }
        if (open_shared_file(shared_key, sz)) {
            cng_g_procreg_backing = CNG_PROCREG_B_FILE;
            return;
        }
    }
    void *p = cng_own_map(sys_mmap(0, sz, CNG_PROT_READ | CNG_PROT_WRITE,
                                   CNG_MAP_SHARED | CNG_MAP_ANONYMOUS, -1, 0),
                          sz);
    if (p == CNG_MAP_FAILED || cng_is_err((long)p))
        return; /* no registry: procfs.c degrades to host passthrough */
    g_tab = (struct proc_tab *)p;
    g_tab_n = CNG_PROCREG_MAX;
    cng_g_procreg_backing = CNG_PROCREG_B_ANON;
}

/* ---- an entry's lock, and the wait for it ---------------------------------
 *
 * A write holds the entry's count odd for a few copies, with no system call
 * among them, so whoever finds it odd finds it even again a few looks later --
 * unless the writer lost its CPU in the middle, which a busy machine does to
 * one now and then, and for as long as its next turn is off. Looks alone are no
 * use then, and on the writer's own CPU they are what keeps it from going on:
 * the rest of the wait is slept. (A hundred looks was all a reader gave it, a
 * fraction of a microsecond, and what it did not get was answered by the host:
 * /proc/<pid>/cwd of a process that had just forked or changed directory could
 * be the directory's path on the host.)
 *
 * It ends all the same: where the writer is gone, for one killed there never
 * comes back, and about half a second on where it is not, for one stopped there
 * may be long about it. A reader has no answer then, and says of the process
 * what a kernel says of one that is gone; never what the host has of it, which
 * is another program's name and paths the guest does not know. Whoever the
 * entry is of takes the lock from who has it (seq_own). */
#define SEQ_LOOKS 512 /* bare ones, */
#define SEQ_NAPS  400 /* naps of 200 us, */
#define SEQ_LONG  400 /* and naps of 1 ms */

/* Is there to be a look number `t`, after whatever pause that takes? `pid` is
 * the process whose write it is, or 0 where that is not known. */
static int seq_look(int t, int pid) {
    if (t < SEQ_LOOKS) {
        __asm__ volatile("yield");
        return 1;
    }
    int zombie;
    t -= SEQ_LOOKS;
    if (t >= SEQ_NAPS + SEQ_LONG ||
        (pid && t % 16 == 15 &&
         (!cng_proc_starttime(pid, &zombie) || zombie)))
        return 0;
    struct cng_timespec nap = {0, t < SEQ_NAPS ? 200000 : 1000000};
    CNG_SYS(__NR_nanosleep, &nap, 0, 0, 0, 0, 0);
    return 1;
}

/* Begin a write, if nobody else is at one: CAS the count even -> odd. A child's
 * slot can see two writers — the parent publishing the fork while the child
 * already publishes its own exec — and interleaved plain stores could leave a
 * torn payload behind an even count. Returns the odd count, or 0. */
static u32 seq_try(struct proc_ent *e) {
    u32 s = __atomic_load_n(&e->seq, __ATOMIC_RELAXED);
    if ((s & 1) ||
        !__atomic_compare_exchange_n(&e->seq, &s, s + 1, 0, __ATOMIC_ACQUIRE,
                                     __ATOMIC_RELAXED))
        return 0;
    __atomic_thread_fence(__ATOMIC_RELEASE); /* odd before what is written */
    return s + 1; /* even + 1: never 0 */
}

/* The same once whoever is at one is done -- process `pid`, or 0 (seq_look) --
 * or 0 when the wait is over. */
static u32 seq_acquire(struct proc_ent *e, int pid) {
    for (int t = 0; seq_look(t, pid); t++) {
        u32 s = seq_try(e);
        if (s)
            return s;
    }
    return 0;
}

/* ...and for an entry that is the caller's to write -- its own, or one in a
 * slot it has just taken: where the wait is over, the lock is taken from who
 * has it, and the count goes on from there, odd. That is somebody who was
 * killed in the middle, as a rule. One who comes back after all finds the
 * count another's, and leaves it (seq_release). */
static u32 seq_own(struct proc_ent *e, int pid) {
    for (;;) {
        u32 s = seq_acquire(e, pid);
        if (s)
            return s;
        s = __atomic_load_n(&e->seq, __ATOMIC_RELAXED);
        if ((s & 1) &&
            __atomic_compare_exchange_n(&e->seq, &s, s + 2, 0,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            __atomic_thread_fence(__ATOMIC_RELEASE);
            return s + 2;
        }
    }
}

static void seq_release(struct proc_ent *e, u32 odd) {
    if (g_write_delay) { /* held, as a busy machine holds who it preempts */
        struct cng_timespec hold = {g_write_delay / 1000,
                                    g_write_delay % 1000 * 1000000L};
        CNG_SYS(__NR_nanosleep, &hold, 0, 0, 0, 0, 0);
    }
    __atomic_thread_fence(__ATOMIC_RELEASE);
    /* Even: the write is done. */
    __atomic_compare_exchange_n(&e->seq, &odd, odd + 1, 0, __ATOMIC_RELAXED,
                                __ATOMIC_RELAXED);
}

/* Take slot `i` from `want` for `pid`, clearing the previous occupant's
 * starttime, under the entry's own seqlock.
 *
 * Neither half of that can be dropped. Zeroing before the CAS — which is what
 * this used to do — writes a slot we may not get: the winner of the race has by
 * then published its own starttime, and the loser's zero lands on top of it,
 * leaving a live process stamped "never registered" and so invisible in /proc
 * until its next exec. Zeroing after winning instead leaves a window where the
 * new pid is already visible against the OLD occupant's starttime, and
 * starttimes are jiffies since boot, so two processes really can share one — a
 * reader hitting that coincidence accepts the slot and reports the previous
 * occupant's cmdline as this pid's.
 *
 * The seqlock closes that window: cng_procreg_get reads the starttime and the
 * payload inside it, so a reader that races the claim retries and finds the
 * zero. The pid itself is still published by one CAS, which is what keeps a
 * forking parent and an exec'ing child converging on the same slot.
 *
 * A slot whose owner was killed mid-write has an odd count nobody else will
 * clear: it is taken over with the slot (seq_own), or whoever has the slot now
 * could not be written down in it before its next exec. Returns 0 if the CAS
 * was lost. */
static int slot_take(int i, s32 want, int pid) {
    struct proc_ent *e = &g_tab->ent[i];
    u32 s = seq_try(e);
    s32 exp = want;
    if (!__atomic_compare_exchange_n(&g_tab->pid[i], &exp, (s32)pid, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
        if (s)
            seq_release(e, s);
        return 0;
    }
    if (!s)
        s = seq_own(e, want);
    __atomic_store_n(&e->start, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&e->ended, 0u, __ATOMIC_RELAXED);
    seq_release(e, s);
    return 1;
}

/* The entry to go on with, slot `i` having been taken for `pid`: a fork's two
 * halves may each have taken one, neither seeing the other's yet, and a process
 * has one entry, the first, which is the one every lookup finds. What the child
 * said of itself in a second one nobody would read. */
static struct proc_ent *slot_settle(int i, int pid) {
    int first = scan_for(pid);
    if (first < 0 || first == i)
        return &g_tab->ent[i];
    s32 ours = (s32)pid;
    __atomic_compare_exchange_n(&g_tab->pid[i], &ours, 0, 0, __ATOMIC_ACQ_REL,
                                __ATOMIC_RELAXED);
    return &g_tab->ent[first];
}

/* Our slot: the one already holding `pid`, else a free one, else one whose
 * process is gone (a slot is released when cng_procreg_has catches a reused
 * pid, or reclaimed here — there is no exit hook, since exit_group is not a
 * syscall we trap and a SIGKILL never could be). A reader that races a claim
 * sees "not stamped yet" rather than judging the new pid against the previous
 * occupant's starttime — see slot_take. */
static struct proc_ent *slot_for(int pid) {
    if (!g_tab || pid <= 0)
        return 0;
    int have = slot_of(pid);
    if (have >= 0)
        return &g_tab->ent[have];
    for (int i = 0; i < g_tab_n; i++) {
        if (__atomic_load_n(&g_tab->pid[i], __ATOMIC_ACQUIRE) != 0)
            continue;
        if (slot_take(i, 0, pid))
            return slot_settle(i, pid);
    }
    for (int i = 0; i < g_tab_n; i++) {
        s32 dead = __atomic_load_n(&g_tab->pid[i], __ATOMIC_ACQUIRE);
        if (dead <= 0 || cng_proc_starttime(dead, 0) != 0)
            continue;
        if (slot_take(i, dead, pid))
            return slot_settle(i, pid);
    }
    return 0; /* full: this process stays invisible (host passthrough) */
}

/* Flatten a NULL-terminated string vector into NUL-joined bytes, as the kernel
 * stores cmdline/environ. Returns the byte count written. */
static u32 join_vec(char *dst, u32 cap, char **vec) {
    u32 n = 0;
    for (int i = 0; vec && vec[i]; i++) {
        size_t l = strlen(vec[i]) + 1;
        if (n + l > cap)
            break; /* truncate at an element boundary */
        memcpy(dst + n, vec[i], l);
        n += (u32)l;
    }
    return n;
}

/* Our ids as the live fake set has them, with no claim made under them, and
 * with them, when `groups` is not NULL, its groups: their count is returned. */
static u32 ids_live(struct cng_procids *p, u32 *groups) {
    struct cng_cred_ids id;
    int n = 0;
    if (groups)
        n = cng_cred_groups(groups, &id);
    else
        cng_cred_ids(&id);
    memset(p, 0, sizeof *p);
    p->fake = cng_g_fake_id ? 1 : 0;
    p->ruid = id.ruid;
    p->euid = id.euid;
    p->suid = id.suid;
    p->fsuid = id.fsuid;
    p->rgid = id.rgid;
    p->egid = id.egid;
    p->sgid = id.sgid;
    p->fsgid = id.fsgid;
    return (u32)n;
}

static u16 copy_path(char *dst, u32 cap, const char *s) {
    if (!s)
        return 0;
    size_t l = strlen(s);
    if (l > cap)
        l = cap;
    memcpy(dst, s, l);
    return (u16)l;
}

void cng_procreg_publish(char **argv, char **envp, const void *auxv,
                         unsigned auxv_len, const struct cng_procargs *args,
                         const char *exe_guest, const char *cwd_guest) {
    /* Sampled before the write window so the critical section is syscall-free
     * (a smaller kill-safe window, and nothing slow under the odd count). */
    u64 start = cng_proc_starttime((int)sys_getpid(), 0);
    struct proc_ent *e = slot_for((int)sys_getpid());
    if (!e)
        return;
    if (auxv_len > CNG_PROCREG_AUXV)
        auxv_len = CNG_PROCREG_AUXV;

    u32 s = seq_own(e, 0);
    e->start = start;
    __atomic_store_n(&e->held1, cng_held_published(), __ATOMIC_RELAXED);
    __atomic_store_n(&e->ended, 0u, __ATOMIC_RELAXED); /* a new program's */
    e->cmd_len = join_vec(e->cmd, CNG_PROCREG_CMDLINE, argv);
    e->env_len = join_vec(e->env, CNG_PROCREG_ENVIRON, envp);
    e->auxv_len = auxv_len;
    if (auxv && auxv_len)
        memcpy(e->auxv, auxv, auxv_len);
    e->exe_len = copy_path(e->exe, CNG_PROCREG_PATH, exe_guest);
    e->cwd_len = copy_path(e->cwd, CNG_PROCREG_PATH, cwd_guest);
    if (args)
        e->args = *args;
    else
        memset(&e->args, 0, sizeof e->args);
    /* The ids and groups go straight into the slot: the set is read without
     * a syscall. */
    e->ngroups = ids_live(&e->ids, e->groups);
    seq_release(e, s);
}

/* Slot `slot`'s entry, which is `pid`'s, into *out, and in *start the starttime
 * it is stamped with. 0 where the slot is another process's by now, or a write
 * to the entry does not end. `gone`: the process is no more, so what it was
 * writing nobody will finish, and the entry is read as it was left. */
static int ent_read(int slot, int pid, struct cng_procsnap *out, u64 *start,
                    int gone) {
    struct proc_ent *e = &g_tab->ent[slot];
    int other = pid == (int)sys_getpid() ? 0 : pid;
    for (int t = 0; seq_look(t, other); t++) {
        u32 s1 = __atomic_load_n(&e->seq, __ATOMIC_RELAXED);
        if ((s1 & 1) && !gone)
            continue; /* writer active */
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&g_tab->pid[slot], __ATOMIC_RELAXED) != pid)
            return 0; /* slot recycled under us */
        *start = e->start;
        u32 cl = e->cmd_len, el = e->env_len, al = e->auxv_len;
        u32 xl = e->exe_len, wl = e->cwd_len;
        if (cl > CNG_PROCREG_CMDLINE)
            cl = CNG_PROCREG_CMDLINE;
        if (el > CNG_PROCREG_ENVIRON)
            el = CNG_PROCREG_ENVIRON;
        if (al > CNG_PROCREG_AUXV)
            al = CNG_PROCREG_AUXV;
        if (xl > CNG_PROCREG_PATH)
            xl = CNG_PROCREG_PATH;
        if (wl > CNG_PROCREG_PATH)
            wl = CNG_PROCREG_PATH;
        memcpy(out->cmd, e->cmd, cl);
        memcpy(out->env, e->env, el);
        memcpy(out->auxv, e->auxv, al);
        memcpy(out->exe, e->exe, xl);
        memcpy(out->cwd, e->cwd, wl);
        out->args = e->args;
        out->ids = e->ids;
        u32 ng = e->ngroups;
        if (ng > CNG_PROCREG_GROUPS)
            ng = CNG_PROCREG_GROUPS;
        memcpy(out->groups, e->groups, ng * sizeof *out->groups);
        out->ngroups = ng;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&e->seq, __ATOMIC_RELAXED) != s1)
            continue; /* torn read: retry */
        out->cmd_len = cl;
        out->env_len = el;
        out->auxv_len = al;
        out->exe_len = (u16)xl;
        out->cwd_len = (u16)wl;
        return 1;
    }
    return 0;
}

/* Is `pid`'s slot stamped with `start`, and not in the middle of a write? */
static int fork_published(int pid, u64 start) {
    int i = slot_of(pid);
    if (i < 0)
        return 0;
    struct proc_ent *e = &g_tab->ent[i];
    u32 s1 = __atomic_load_n(&e->seq, __ATOMIC_ACQUIRE);
    if (s1 & 1)
        return 0;
    u64 st = __atomic_load_n(&e->start, __ATOMIC_ACQUIRE);
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    return st == start && __atomic_load_n(&e->seq, __ATOMIC_RELAXED) == s1;
}

/* Copy the forking process's entry into its child's slot: the parent's job,
 * done once its clone returns, and the child's own (`mine`) when the parent
 * does not get there (cng_procreg_fork_child), or got no further than half of
 * it: one killed in the middle leaves the entry stamped, and locked. */
static void fork_copy(int forker, int child, int mine) {
    if (!g_tab || forker <= 0 || child <= 0)
        return;
    /* The child may not be scheduled yet, but its stat file exists the moment
     * clone() returns, so its starttime is already readable from either side.
     *
     * The child itself may have beaten us here: it publishes its own identity
     * when it loads a program, and that is newer than this forked copy (as is
     * the same copy, written by a child that gave up waiting for its parent).
     * A slot already stamped with the child's live starttime is its work —
     * leave it. That is asked again once the lock is ours, since it may have
     * been written in between. Failing to take the lock means the same thing
     * (the child is the only other writer of its slot), so back off there
     * too.
     *
     * A child whose parent is gone has no starttime to know the parent's entry
     * by. It is the parent's all the same, by its pid: nobody else has been
     * given that number since the fork. */
    struct cng_procsnap snap;
    u64 was;
    int zombie, fi = slot_of(forker);
    int gone = mine && (!cng_proc_starttime(forker, &zombie) || zombie);
    if (fi < 0 || !(gone ? ent_read(fi, forker, &snap, &was, 1) && was
                         : cng_procreg_get(forker, &snap)))
        return; /* the forker is not registered: nothing to inherit */
    u64 start = cng_proc_starttime(child, 0);
    struct proc_ent *e = slot_for(child);
    if (!e)
        return;
    if (mine ? fork_published(child, start)
             : start && __atomic_load_n(&e->start, __ATOMIC_ACQUIRE) == start)
        return;
    u32 s = mine ? seq_own(e, forker) : seq_acquire(e, child);
    if (!s)
        return;
    if (!mine && start && e->start == start) {
        seq_release(e, s);
        return;
    }
    e->start = start;
    /* The held numbers as the forker has them: the child's memory, and its
     * descriptor table, are copies of the forker's (and the child publishes
     * its own copy once it runs, cng_held_fork_child's caller). */
    __atomic_store_n(&e->held1,
                     __atomic_load_n(&g_tab->ent[fi].held1, __ATOMIC_RELAXED),
                     __ATOMIC_RELAXED);
    __atomic_store_n(&e->ended, 0u, __ATOMIC_RELAXED); /* the forker's own */
    e->cmd_len = snap.cmd_len;
    e->env_len = snap.env_len;
    e->auxv_len = snap.auxv_len;
    e->exe_len = snap.exe_len;
    e->cwd_len = snap.cwd_len;
    memcpy(e->cmd, snap.cmd, snap.cmd_len);
    memcpy(e->env, snap.env, snap.env_len);
    memcpy(e->auxv, snap.auxv, snap.auxv_len);
    memcpy(e->exe, snap.exe, snap.exe_len);
    memcpy(e->cwd, snap.cwd, snap.cwd_len);
    /* The child's memory is a copy of ours, the strings at the same addresses,
     * and the kernel's record of them is inherited with it. */
    e->args = snap.args;
    /* So are its credentials. A claim is the sender's own. */
    e->ids = snap.ids;
    e->ids.claim = 0;
    e->ngroups = snap.ngroups;
    memcpy(e->groups, snap.groups, snap.ngroups * sizeof *e->groups);
    seq_release(e, s);
}

void cng_procreg_fork(int child) {
    fork_copy((int)sys_getpid(), child, 0);
}

/* Wait for the parent's copy rather than write one of our own alongside it:
 * the two halves would each claim a free slot as often as not, since neither
 * would yet see the other's, and one be given up again (slot_settle). A parent
 * the scheduler gets back to is what is waited for — first by yielding to it,
 * then in 1 ms naps up to about a tenth of a second. One that will not be
 * coming (it died, a stop holds it longer than that, or the registry had no
 * slot for us) leaves the copy to us. The bound is only the price of that
 * last case, never what correctness rests on: a copy of our own is still
 * the right one. */
#define FORK_WAIT_YIELDS 64
#define FORK_WAIT_NAPS   100

static void fork_wait(int forker) {
    if (!g_tab || forker <= 0)
        return;
    int me = (int)sys_getpid();
    u64 start = cng_proc_starttime(me, 0);
    if (!start)
        return; /* no stamp to recognize the parent's copy by, nor to write */
    /* A parent with no entry of its own publishes nothing, and has nothing
     * for us to copy either: waiting for it would only delay every fork. Its
     * starttime is not asked (it has just forked us, so the pid is its own),
     * which keeps this to the one /proc read our own stamp needs. */
    int fi = slot_of(forker);
    if (fi < 0 || !__atomic_load_n(&g_tab->ent[fi].start, __ATOMIC_ACQUIRE))
        return;
    for (int t = 0; t < FORK_WAIT_YIELDS + FORK_WAIT_NAPS; t++) {
        if (fork_published(me, start))
            return;
        if (t < FORK_WAIT_YIELDS) {
            CNG_SYS(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
            continue;
        }
        int zombie = 0;
        if (!((t - FORK_WAIT_YIELDS) % 16) &&
            (!cng_proc_starttime(forker, &zombie) || zombie))
            break; /* the parent is gone: nobody else will write it */
        struct cng_timespec nap = {0, 1000000};
        CNG_SYS(__NR_nanosleep, &nap, 0, 0, 0, 0, 0);
    }
    fork_copy(forker, me, 1);
}

void cng_procreg_fork_child(int forker) {
    fork_wait(forker);
    /* The copy names the ids and groups the forker had when it made it, and
     * they are the child's only if no other thread of the forker changed them
     * after the clone: the child's are the set it inherited, which it has
     * here. */
    cng_procreg_set_ids();
}

/* Our own slot locked for a write, for the small updates below; 0 when there
 * is none. The lock is always had (seq_own): an update given up would leave
 * what it was to say stale until the next change. */
static struct proc_ent *own_write(u32 *s) {
    int slot = slot_of((int)sys_getpid());
    if (slot < 0)
        return 0;
    struct proc_ent *e = &g_tab->ent[slot];
    *s = seq_own(e, 0);
    return e;
}

void cng_procreg_set_cwd(const char *cwd_guest) {
    u32 s;
    struct proc_ent *e = own_write(&s);
    if (!e)
        return;
    e->cwd_len = copy_path(e->cwd, CNG_PROCREG_PATH, cwd_guest);
    seq_release(e, s);
}

void cng_procreg_set_ids(void) {
    u32 s;
    struct proc_ent *e = own_write(&s);
    if (!e)
        return;
    /* Read into the slot under its lock, as publish() does: syscall-free. */
    e->ngroups = ids_live(&e->ids, e->groups);
    seq_release(e, s);
}

void cng_procreg_set_held(unsigned held1) {
    if (!g_tab)
        return;
    int slot = slot_of((int)sys_getpid());
    if (slot < 0)
        return;
    /* One word, read without the lock (cng_procreg_held): stored as one. */
    __atomic_store_n(&g_tab->ent[slot].held1, held1, __ATOMIC_RELEASE);
}

void cng_procreg_set_ended(void) {
    int slot = g_tab ? slot_of((int)sys_getpid()) : -1;
    if (slot >= 0)
        __atomic_store_n(&g_tab->ent[slot].ended, 1u, __ATOMIC_RELEASE);
}

int cng_procreg_ended(int pid) {
    char st;
    u64 nthr, start = stat_read(pid, &st, &nthr);
    if (!start || st != 'Z')
        return 0;
    if (nthr <= 1)
        return 1;
    /* The word is what tells an exec the thread that made it carried on with
     * (execve.c): the kernel's main thread is a zombie still, the program's is
     * not. */
    int i = slot_of(pid);
    if (i < 0)
        return 0;
    struct proc_ent *e = &g_tab->ent[i];
    return __atomic_load_n(&e->ended, __ATOMIC_ACQUIRE) &&
           __atomic_load_n(&e->start, __ATOMIC_ACQUIRE) == start &&
           __atomic_load_n(&g_tab->pid[i], __ATOMIC_RELAXED) == pid;
}

int cng_procreg_held(int pid, unsigned *word) {
    int i = pid > 0 ? slot_of(pid) : -1;
    if (i < 0)
        return 0;
    struct proc_ent *e = &g_tab->ent[i];
    u32 h = __atomic_load_n(&e->held1, __ATOMIC_ACQUIRE);
    if (!h)
        return 0;
    /* The pid-reuse guard, as cng_procreg_has applies it: asked only when
     * there is a number to hide, so a listing of a process holding none
     * costs no /proc read. */
    u64 start = __atomic_load_n(&e->start, __ATOMIC_ACQUIRE);
    if (!start || start != cng_proc_starttime(pid, 0) ||
        __atomic_load_n(&g_tab->pid[i], __ATOMIC_RELAXED) != pid)
        return 0;
    *word = h;
    return 1;
}

/* ---- the names bound sockets were bound as (struct sun_name) ---- */

static u32 sun_hash(const char *a, unsigned n) {
    u32 h = 2166136261u;
    for (unsigned i = 0; i < n; i++) {
        h ^= (u8)a[i];
        h *= 16777619u;
    }
    return h;
}

/* Take entry `e` for a change: its seqlock from even to odd, the odd value
 * returned -- ordered before the change's stores -- or 0 where it is odd
 * (another change under way, or one whose writer was stopped or killed in
 * the middle), and the entry is passed over. A CAS lost to a whole change
 * is tried again. */
static u32 sun_lock(struct sun_name *e) {
    u32 s = __atomic_load_n(&e->seq, __ATOMIC_RELAXED);
    for (int t = 0; t < 16 && !(s & 1); t++)
        if (__atomic_compare_exchange_n(&e->seq, &s, s + 1, 0,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            __atomic_thread_fence(__ATOMIC_RELEASE);
            return s + 1;
        }
    return 0;
}

static void sun_unlock(struct sun_name *e, u32 odd) {
    __atomic_store_n(&e->seq, odd + 1, __ATOMIC_RELEASE);
}

static int sun_is(const struct sun_name *e, u32 h, const char *addr,
                  unsigned alen) {
    return __atomic_load_n(&e->pid, __ATOMIC_RELAXED) != 0 &&
           __atomic_load_n(&e->hash, __ATOMIC_RELAXED) == h &&
           __atomic_load_n(&e->alen, __ATOMIC_RELAXED) == alen &&
           memcmp(e->addr, addr, alen) == 0;
}

void cng_procreg_sun_put(const char *addr, unsigned alen, const char *name,
                         unsigned nlen) {
    if (!g_tab || !alen || alen > CNG_SUN_NAME_LEN || nlen > CNG_SUN_NAME_LEN)
        return;
    u32 h = sun_hash(addr, alen);
    s32 me = (s32)sys_getpid();
    /* The address's own entry first, whoever put it: the pid in the address
     * is ours, so it was this process or one of the same pid gone since. Then
     * a free one; then one whose binder is gone. */
    for (int pass = 0; pass < 3; pass++) {
        for (u32 k = 0; k < CNG_SUN_NAMES_PROBE; k++) {
            struct sun_name *e = &g_tab->names[(h + k) % CNG_SUN_NAMES];
            s32 p = __atomic_load_n(&e->pid, __ATOMIC_RELAXED);
            int skip;
            if (pass == 0)
                skip = !p || __atomic_load_n(&e->hash, __ATOMIC_RELAXED) != h;
            else if (pass == 1)
                skip = p != 0;
            else
                skip = !p || p == me ||
                       CNG_SYS(__NR_kill, p, 0, 0, 0, 0, 0) != -ESRCH;
            if (skip)
                continue;
            u32 odd = sun_lock(e);
            if (!odd)
                continue;
            int take = pass == 0
                           ? sun_is(e, h, addr, alen)
                           : __atomic_load_n(&e->pid, __ATOMIC_RELAXED) == p;
            if (take) {
                __atomic_store_n(&e->pid, me, __ATOMIC_RELAXED);
                __atomic_store_n(&e->hash, h, __ATOMIC_RELAXED);
                __atomic_store_n(&e->alen, (u8)alen, __ATOMIC_RELAXED);
                __atomic_store_n(&e->nlen, (u8)nlen, __ATOMIC_RELAXED);
                memcpy(e->addr, addr, alen);
                memcpy(e->name, name, nlen);
            }
            sun_unlock(e, odd);
            if (take)
                return;
        }
    }
}

void cng_procreg_sun_drop(const char *addr, unsigned alen) {
    if (!g_tab || !alen || alen > CNG_SUN_NAME_LEN)
        return;
    u32 h = sun_hash(addr, alen);
    s32 me = (s32)sys_getpid();
    for (u32 k = 0; k < CNG_SUN_NAMES_PROBE; k++) {
        struct sun_name *e = &g_tab->names[(h + k) % CNG_SUN_NAMES];
        if (__atomic_load_n(&e->pid, __ATOMIC_RELAXED) != me ||
            __atomic_load_n(&e->hash, __ATOMIC_RELAXED) != h)
            continue;
        u32 odd = sun_lock(e);
        if (!odd)
            continue;
        if (__atomic_load_n(&e->pid, __ATOMIC_RELAXED) == me &&
            sun_is(e, h, addr, alen)) {
            __atomic_store_n(&e->pid, 0, __ATOMIC_RELAXED);
            __atomic_store_n(&e->hash, 0u, __ATOMIC_RELAXED);
            __atomic_store_n(&e->alen, (u8)0, __ATOMIC_RELAXED);
        }
        sun_unlock(e, odd);
    }
}

int cng_procreg_sun_get(const char *addr, unsigned alen, char *name) {
    if (!g_tab || !alen || alen > CNG_SUN_NAME_LEN)
        return -1;
    u32 h = sun_hash(addr, alen);
    for (u32 k = 0; k < CNG_SUN_NAMES_PROBE; k++) {
        const struct sun_name *e = &g_tab->names[(h + k) % CNG_SUN_NAMES];
        for (int t = 0; t < 16; t++) {
            u32 s = __atomic_load_n(&e->seq, __ATOMIC_ACQUIRE);
            if (s & 1)
                break; /* changing: as though before it, or after */
            unsigned nl = __atomic_load_n(&e->nlen, __ATOMIC_RELAXED);
            char a[CNG_SUN_NAME_LEN], n[CNG_SUN_NAME_LEN];
            int hit = __atomic_load_n(&e->pid, __ATOMIC_RELAXED) != 0 &&
                      __atomic_load_n(&e->hash, __ATOMIC_RELAXED) == h &&
                      __atomic_load_n(&e->alen, __ATOMIC_RELAXED) == alen &&
                      nl <= CNG_SUN_NAME_LEN;
            if (hit) {
                memcpy(a, e->addr, alen);
                memcpy(n, e->name, nl);
            }
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__atomic_load_n(&e->seq, __ATOMIC_RELAXED) != s)
                continue; /* changed under us */
            if (!hit || memcmp(a, addr, alen) != 0)
                break;
            memcpy(name, n, nl);
            return (int)nl;
        }
    }
    return -1;
}

void cng_procreg_claim(unsigned uid, unsigned gid) {
    if (!g_tab)
        return;
    int slot = slot_of((int)sys_getpid());
    if (slot < 0)
        return;
    struct proc_ent *e = &g_tab->ent[slot];
    /* GLib claims the same ids before every authentication: one that is
     * recorded already costs no write to the shared page. */
    if (__atomic_load_n(&e->ids.claim, __ATOMIC_RELAXED) &&
        __atomic_load_n(&e->ids.claim_uid, __ATOMIC_RELAXED) == uid &&
        __atomic_load_n(&e->ids.claim_gid, __ATOMIC_RELAXED) == gid)
        return;
    u32 s;
    if (!(e = own_write(&s)))
        return;
    e->ids.claim = 1;
    e->ids.claim_uid = uid;
    e->ids.claim_gid = gid;
    seq_release(e, s);
}

int cng_procreg_has(int pid) {
    if (pid <= 0)
        return 0;
    if (pid == (int)sys_getpid())
        return 1; /* always ourselves, registry or not */
    int i = slot_of(pid);
    if (i < 0)
        return 0;
    /* The pid-reuse guard. Exit is not a trapped syscall (and a SIGKILL
     * never could be), so a slot outlives its process and the host may
     * hand the number to a foreign process — which must not inherit guest
     * visibility through the hidden view. An unstamped slot (a claim whose
     * payload write hasn't landed, or never did) stays invisible: every
     * completed publish stamps a starttime. */
    u64 start = __atomic_load_n(&g_tab->ent[i].start, __ATOMIC_ACQUIRE);
    if (!start)
        return 0;
    u64 live = cng_proc_starttime(pid, 0);
    if (live != start) {
        if (live) { /* a true reuse: scrub the slot for the free list */
            s32 expect = (s32)pid;
            __atomic_compare_exchange_n(&g_tab->pid[i], &expect, 0, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
        } /* gone (or unreadable): slot_for reclaims it lazily */
        return 0;
    }
    return 1;
}

int cng_procreg_slots(void) {
    return g_tab ? g_tab_n : 0;
}

int cng_procreg_pid_at(int i) {
    if (!g_tab || i < 0 || i >= g_tab_n)
        return 0;
    s32 pid = __atomic_load_n(&g_tab->pid[i], __ATOMIC_ACQUIRE);
    /* Two slots can hold one pid — a forking parent and its exec'ing child
     * each claim one when neither sees the other's yet — and a walk is to
     * visit a process once: at the first of them. */
    if (pid <= 0 || scan_for(pid) != i)
        return 0;
    return cng_procreg_has(pid) || cng_procreg_hidden_zombie(pid) ? pid : 0;
}

int cng_procreg_get(int pid, struct cng_procsnap *out) {
    int slot = slot_of(pid);
    u64 start;
    if (slot < 0 || !ent_read(slot, pid, out, &start, 0))
        return 0;
    /* A recycled pid would otherwise inherit the dead process's guest
     * identity, and an unstamped slot has no incarnation to check against
     * (cng_procreg_has treats it as invisible; agree with that). Our own
     * entry is exempt: we know we are alive, and publish() may have
     * recorded 0 where /proc was unreadable. */
    return pid == (int)sys_getpid() ||
           (start && start == cng_proc_starttime(pid, 0));
}

int cng_procreg_args(int pid, struct cng_procargs *out) {
    int slot = slot_of(pid);
    if (slot < 0)
        return 0;
    struct proc_ent *e = &g_tab->ent[slot];
    int other = pid == (int)sys_getpid() ? 0 : pid;
    for (int t = 0; seq_look(t, other); t++) {
        u32 s1 = __atomic_load_n(&e->seq, __ATOMIC_RELAXED);
        if (s1 & 1)
            continue; /* writer active */
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&g_tab->pid[slot], __ATOMIC_RELAXED) != pid)
            return 0; /* slot recycled under us */
        *out = e->args;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&e->seq, __ATOMIC_RELAXED) == s1)
            return 1;
    }
    return 0;
}

int cng_procreg_ids(int pid, struct cng_procids *out) {
    return cng_procreg_cred(pid, out, 0, 0);
}

int cng_procreg_cred(int pid, struct cng_procids *out, u32 *groups,
                     u32 *ngroups) {
    int self = pid == (int)sys_getpid();
    int slot = slot_of(pid);
    if (slot >= 0) {
        struct proc_ent *e = &g_tab->ent[slot];
        for (int t = 0; seq_look(t, self ? 0 : pid); t++) {
            u32 s1 = __atomic_load_n(&e->seq, __ATOMIC_RELAXED);
            if (s1 & 1)
                continue; /* writer active */
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__atomic_load_n(&g_tab->pid[slot], __ATOMIC_RELAXED) != pid)
                break; /* slot recycled under us */
            u64 start = e->start;
            *out = e->ids;
            if (groups) {
                u32 ng = e->ngroups;
                if (ng > CNG_PROCREG_GROUPS)
                    ng = CNG_PROCREG_GROUPS;
                memcpy(groups, e->groups, ng * sizeof *groups);
                *ngroups = ng;
            }
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__atomic_load_n(&e->seq, __ATOMIC_RELAXED) != s1)
                continue; /* torn read: retry */
            /* The pid-reuse guard, as cng_procreg_get applies it. */
            if (self || (start && start == cng_proc_starttime(pid, 0)))
                return 1;
            break;
        }
    }
    if (!self)
        return 0;
    /* No registry, or no entry of ours in it. */
    u32 ng = ids_live(out, groups);
    if (groups)
        *ngroups = ng;
    return 1;
}
