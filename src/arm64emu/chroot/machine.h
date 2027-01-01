/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* Linux-user task state. cpu.h forward-declares `struct Machine`; here it is
 * the per-process emulation state (the system emulator's machine/devices are
 * replaced by an address space, a syscall layer and rootfs path translation). */
#ifndef A64_MACHINE_H
#define A64_MACHINE_H

#include <limits.h>
#include <signal.h>
#include "cpu.h"
#include "guest_abi.h"
#include "mmu.h"
#include "thread.h"

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/* Guest signal disposition (rt_sigaction state), arm64 layout. */
typedef struct {
    u64 handler;              /* SIG_DFL=0, SIG_IGN=1, or guest handler VA */
    u64 flags;                /* guest SA_* flags */
    u64 restorer;             /* what a handler returns to under SA_RESTORER;
                               * the trampoline page (sigtramp_va) otherwise */
    u64 mask;                 /* guest sigset (64 bits) */
} GSigAction;

/* Fake process credential set (-fake-id mode). Process-wide per POSIX, shared
 * by every thread, read and written under the task lock (sys_proc.c: cred_get
 * copies it out whole, the setters write it back whole). */
typedef struct {
    u32 ruid, euid, suid, fsuid;
    u32 rgid, egid, sgid, fsgid;
    u32 groups[64];
    int ngroups;
} Cred;

/* One bind-mount table entry. The table lives in a process-shared mmap
 * (path.c bindtab_init) rather than in struct Machine, so a runtime mount in one
 * guest process is visible session-wide. Seeded from --bind before the first
 * fork and mutated at runtime by sys_file.c. Slots are lock-free: `active`
 * (0 free, -1 mid-claim, 1 live) is claimed with a CAS through the mid-claim
 * sentinel, so the path.c hot-path readers never take a lock — a lock a fork
 * could otherwise inherit held by a thread absent in the child. The shared
 * high-water count is a monotonic bound for the reader loops. Slot ~2*PATH_MAX;
 * 64 slots is ~0.5 MB of demand-zero shared memory.
 * A process that fakes a mount namespace of its own (CLONE_NEWNS) moves to a
 * copy of the table (bindtab_unshare), which its fork children keep sharing --
 * that is the one exception to session-wide visibility. The copies are in the
 * same region: no guest outside the namespace goes by one, but what is mounted
 * in it has to be known to who would remove it (path.c, "when a tmpfs goes"). */
#define BIND_MAX 64
/* The kernel's MNT_LOCKED and MNT_LOCK_READONLY: a mount inherited from a more
 * privileged namespace cannot be unmounted, and if it was read-only there its
 * read-only flag cannot be cleared. A --bind is exactly that -- the invoker
 * made it, the guest (fake-root at most) did not -- so a guest that could
 * `mount -o remount,rw` or `umount` a :ro one had the invoker's protection
 * for the asking. A guest's own mounts are never locked: it can undo what it
 * did. A `mount --bind` of a subtree of a locked mount inherits the read-only
 * lock and not the unmount one, as do_loopback clears MNT_LOCKED and copies
 * the rest of the flags. */
#define BIND_LOCKED  1      /* umount2 -> EINVAL */
#define BIND_LOCK_RO 2      /* remount clearing ro -> EPERM */
struct Bind {
    char guest[PATH_MAX];   /* canonical guest mount point, no trailing slash */
    char host[PATH_MAX];    /* realpath'd host source directory */
    unsigned hroot;         /* how much of `host` is host-owned and therefore
                             * safe to open by name when a path under this mount
                             * is pinned (path.c, host_trusted_root). The whole
                             * of it for a --bind source, a tmpfs backing dir or
                             * a zone; only the rootfs prefix for a source the
                             * GUEST named (mount --bind inside the guest, whose
                             * every component it can rename). */
    int ro;                 /* read-only mount (atomic) */
    int locked;             /* BIND_LOCK* bits: what the guest may not undo.
                             * Fixed for the slot's life, like guest/host. */
    int active;             /* 0 free, -1 mid-claim, 1 live (atomic) */
    unsigned seq;           /* mount order: the stack position. Slot indices
                             * cannot serve -- a freed slot is reused by the
                             * next mount -- and two mounts at one point must
                             * resolve to the topmost, which is what makes
                             * pivot_root's stack-then-detach idiom work. */
    unsigned lock;          /* per-slot seqlock, odd while the slot is being
                             * (re)written. `active` alone cannot carry that:
                             * an umount frees a slot and the next mount fills
                             * the same one, so a reader gated only on "live"
                             * could walk a string mid-strcpy, or pair a stale
                             * guest prefix with the fresh host directory that
                             * replaced it. Bumped twice per claim and never
                             * reset, so a whole free-and-refill cycle is
                             * always visible to a reader that straddles it. */
};

/* One extent of a faked user namespace's id map, as the kernel keeps it
 * (struct uid_gid_extent), and the kernel's ceiling on how many one map holds
 * (UID_GID_MAP_MAX_EXTENTS). Held in this form rather than as the read-back
 * text so the whole ceiling fits: the text is 34 bytes an extent. */
typedef struct { u32 first, lower_first, count; } IdExtent;
#define IDMAP_EXTENTS 340

struct Machine {
    CPU cpu;

    AddrSpace as;

    /* ---- thread call-out rendezvous (execve's de_thread, sys_proc.c) ----
     *
     * `stop_gen` is the hot one: the run loop compares it against the calling
     * thread's own copy once per iteration, and any mismatch sends that thread
     * out of line into guest_stop_point(). It is bumped to call every guest
     * thread out of guest code and bumped again to release them, so a thread
     * never has to know *why* it was called out — it just goes and looks.
     *
     * `image_gen` names the loaded program. A thread whose copy is stale
     * belongs to an image execve has already replaced and must leave rather
     * than resume the old program's registers against the new address space.
     *
     * The rest is the de_thread handshake itself. Sibling threads park at the
     * rendezvous and are destroyed only once *every* one of them has arrived
     * -- waited for as long as that takes, as a kernel's de_thread waits, so
     * the address space is never replaced under a thread still in it (see
     * dethread_begin). */
    u32 stop_gen;
    u32 image_gen;
    s32 dethread_req;         /* tid running de_thread, 0 = none */
    s32 dethread_carrier;     /* tid that will run the new image (the main one) */
    s32 dethread_carrier_here;/* ...and it has reached the rendezvous. Tracked
                               * separately because a *parked* main thread (see
                               * leader_parked) is not in as.nthreads, so the
                               * arrival count alone cannot say it arrived */
    s32 dethread_parked;      /* siblings currently waiting at the rendezvous */
    /* ---- a fork with its siblings held (sys_proc.c, fork_quiesce) ----
     *
     * `fork_gate` is odd while a guest thread forks with every other one
     * held at a safepoint, and moves on by one at each claim and each
     * release, so each hold has a value of its own: a thread parks for the
     * value it found (ThrEnt.fheld) and sleeps on this word until it moves.
     * `fork_arrive` is bumped by each thread that parks or leaves the thread
     * registry, and is what the forking thread sleeps on. Both futex words;
     * a fork child starts with neither. */
    u32 fork_gate;
    u32 fork_arrive;
    /* ---- job control while traced (signal.c, "group stop") ----
     *
     * The kernel's signal_struct group-stop state, which the host cannot keep
     * for a process a tracer holds threads of: a traced thread's stop is a
     * ptrace trap in its own service loop, never a host stop, so a group stop
     * among such threads is the emulator's to run -- the traced ones trap, the
     * others park. Plain words: the capture handler reads and bumps them
     * (SIGCONT's effects are the kernel's send-time ones). */
    u32 jc_gseq;              /* generation of the latest group stop */
    u32 jc_active;            /* one is in progress or complete (the kernel's
                               * group_stop_count || SIGNAL_STOP_STOPPED) */
    u32 jc_handover;          /* ...being handed over to the host, the last
                               * traced thread gone (sig_jc_untraced): set
                               * before the emulator's stop ends, cleared
                               * once the host's is over; a futex word */
    u32 jc_sig;               /* its stop signal (JOBCTL_STOP_SIGMASK) */
    u32 jc_contgen;           /* bumped by each SIGCONT caught: a stop signal
                               * queued before it is flushed, and a thread
                               * parked in the group stop wakes */
    u32 jc_stopgen;           /* bumped by each stop signal caught: a SIGCONT
                               * queued before it is flushed */
    u32 jc_done;              /* the latest group stop completed (its jc_gseq):
                               * the real parent is told once (signal.c, "the
                               * real parent's view") */
    u32 jc_rp_notify;         /* CLD_CONTINUED or CLD_STOPPED: a SIGCONT's notice,
                               * which the next thread to take a signal sends
                               * (get_signal's SIGNAL_CLD_MASK) */
    s32 dethread_state;       /* DT_PENDING / DT_COMMIT */
    s32 dethread_done;        /* 1 = the new image is loaded and the carrier may
                               * adopt it */
    u64 dethread_sigmask;     /* the exec'ing thread's blocked set, which the
                               * new image inherits (execve preserves it) */
    u32 dethread_personality; /* ...and its personality, as the exec left it */
    u8  dethread_nnp;         /* ...and its no_new_privs */
    u64 dethread_fault_address, dethread_fault_code;
                              /* ...and its last fault's record (thread.h),
                               * which execve keeps */
    void *dethread_ptlink;    /* ...and its ptrace link (ptracetab.c), or NULL:
                               * the kernel's exec'ing thread keeps its tracer
                               * under the leader's pid */

    /* The guest's main thread called exit(2) while siblings were still
     * running. exit(2) ends only the calling thread, and the kernel keeps such
     * a group leader as a zombie -- still listed in /proc/<pid>/task, still
     * counted in Threads:, still signalable, running nothing -- until the last
     * thread of the group goes. The host thread parks instead of exiting (see
     * leader_park, sys_proc.c) and drops out of as.nthreads, so this flag is
     * what the rest of the emulator has to consult instead of "is there more
     * than one thread". Cleared if de_thread later hands it a new image. */
    u8  leader_parked;
    /* Exit status the process will carry out, rewritten by every exit(2) and
     * set outright by exit_group. Measured against the kernel: with no
     * exit_group involved the parent sees the code of whichever thread exits
     * *last*, not the leader's. */
    int group_exit_code;
    /* This process's children forked with an exit signal other than SIGCHLD
     * (sys_proc.c, "clone children"): a shared page each such child enters
     * itself into, made before the first is forked. NULL until then. */
    struct CloneKids *clonekids;

    /* Rootfs containment */
    char rootfs[PATH_MAX];    /* realpath'd host prefix, no trailing slash */
    char cwd[PATH_MAX];       /* canonical guest cwd ("/" based, namespace-absolute):
                               * the PUBLISHED copy of the host's (path.c), read
                               * and written under the task lock (cwd_get,
                               * cwd_publish_locked) */
    char exec_path[PATH_MAX]; /* canonical guest path of the running exe */

    /* Guest chroot(2) root: a canonical namespace-absolute guest path that
     * path_resolve re-roots the walk at (absolute-path seed, ".." clamp, and
     * absolute-symlink reset all use it). "" or "/" means "not chrooted", the
     * universal initial state — then resolution is unchanged. cwd stays
     * namespace-absolute (chroot(2) does not change it); getcwd subtracts this
     * base for the guest view. Copied by fork, preserved across execve. Read
     * and written under the task lock (croot_get / croot_set, path.c): the
     * kernel's fs->lock, for the same pair of strings. */
    char chroot_base[PATH_MAX];

    /* The bind-mount table (--bind + runtime mount(2)/umount2(2)/pivot_root(2))
     * does NOT live in this per-process struct: it is a process-shared mmap
     * owned by path.c (struct Bind, bindtab_init), so a mount performed by one
     * guest process — e.g. the child that `mount --bind` execs — is visible to
     * the whole session, as a single shared mount namespace would be; a faked
     * CLONE_NEWNS gives that process a private copy instead. See struct Bind
     * and the bind_* API below. */

    /* Exec-time guest argv, NUL-joined — the /proc/self/cmdline content
     * (host /proc shows the emulator's argv). Rebuilt by every load_elf;
     * fork's copy-on-write duplicates it like the rest of the heap. */
    char *cmdline;
    u32 cmdline_len;

    /* Exec-time guest envp, NUL-joined — the /proc/self/environ content (host
     * /proc/self/environ shows the emulator's own environment). Rebuilt by every
     * load_elf; fork's copy-on-write duplicates it like the rest of the heap. */
    char *environ;
    u32 environ_len;

    /* Exec-time guest auxv block (raw u64 tag/value pairs, host byte copy) —
     * the /proc/self/auxv content (host /proc/self/auxv shows the emulator's
     * own auxv: the wrong ISA's AT_HWCAP sends gdb chasing pauth/SVE regsets
     * the ptrace shim doesn't have). Rebuilt by every load_elf; fork's
     * copy-on-write duplicates it like the rest of the heap. */
    char *auxv;
    u32 auxv_len;
    u64 entry, interp_base, phdr_va;
    int phnum;

    /* The guest's resource limits, seeded from the host's at startup, copied by
     * fork and preserved across execve, exactly as a kernel's are.
     *
     * They are kept here rather than only on the host because the ones that
     * bound an address space cannot be passed through at all: the guest's
     * address space is a software page table, the host process holding it is
     * the *emulator*, and RLIMIT_AS applies to that. A guest asking for a
     * modest cap therefore caps the emulator's own mappings -- its JIT code
     * cache, its page tables, its malloc -- and the whole process dies where
     * the guest expected one mmap to fail. Bionic makes that unmissable: an
     * Android process starts ~10 GB into its address space before main runs
     * (a 2 GB CFI shadow plus scudo's PROT_NONE reserves, which cost no memory
     * but do count), so a guest `ulimit -v` of a few hundred MB is already an
     * order of magnitude under the C library's own floor.
     *
     * So RLIMIT_AS, RLIMIT_DATA and RLIMIT_STACK are answered and enforced from
     * this table and never reach the host (rlim_virtual, sys_misc.c).
     *
     * RLIMIT_NOFILE is the fourth, for a different reason. Guest fd IS host fd,
     * so passing it through does work -- but the emulator needs descriptors of
     * its own out of the same table: containment names a path target by a
     * DESCRIPTOR rather than by a name (path.c), one per path syscall and two
     * where the final component is pinned as well. Charged to the guest's own
     * limit, those cost it a descriptor -- it opened one fewer file than a
     * kernel allows, and chmod/statfs/truncate answered EMFILE with a slot
     * still free. So the host runs at its hard limit and the guest's soft limit
     * is enforced on the way out instead (fd_nofile_cap / fd_within_limit,
     * sys.h), which puts the emulator's own descriptors above every number the
     * guest can hold. tests/c/fdlimit.c is the differential record.
     *
     * The rest are stored here too -- so the guest reads back one coherent set
     * -- and also applied to the host, where the host is the thing that
     * enforces them.
     *
     * Written under the task lock (rlim_set, sys_misc.c), where do_prlimit
     * writes under task_lock, and read as a pair under it; a single field is
     * read atomically without it (rlim_cur / rlim_max), as task_rlimit reads
     * one -- on an ILP32 host a u64 is two words, and a plain read could take
     * one of each. */
    GRlimit rlim[G_RLIM_NLIMITS];

    /* Guest signal state (process-wide per POSIX; signal.c). The blocked
     * set is per-thread and lives in g_tls (thread.h).
     *
     * sigact[] is shared by every thread of the process and is read and written
     * under the lock signal.c keeps for it -- the emulator's stand-in for the
     * kernel's sighand->siglock. The four words are one disposition and have to
     * move as one: a delivery that saw a new handler with the old mask would run
     * under a mask the installer never asked for, and on a 32-bit host a torn
     * 64-bit handler is not an address at all. */
    GSigAction sigact[65];    /* index 1..64 */
    u8  dumpable;             /* PR_SET_DUMPABLE as the guest set it (recorded,
                               * never applied to the host: sys_proc.c) */
    u64 sigtramp_va;          /* guest VA of the rt_sigreturn trampoline page */

    /* Thread bookkeeping (CLONE_VM) needs no tid table: the guest tid of a
     * spawned thread IS the host tid of the pthread carrying it (sys_proc.c
     * clone), the thread analogue of the guest pid == host pid invariant, so
     * tid-addressed syscalls pass through. */

    /* Emulated AF_NETLINK/NETLINK_ROUTE sockets. On Android the host denies a
     * real netlink socket, so socket() hands out an AF_UNIX/SOCK_DGRAM stand-in
     * and the netlink-shaped syscalls on it are synthesised (sys_netlink.c).
     * Shared across guest threads, copied on fork — like the host fds.
     *
     * A reply belongs to the socket, not to the process: a guest walking a
     * route dump on one netlink socket answers the interface lookups it makes
     * along the way on a second. It is handed back one datagram at a time
     * (the socket's `reply_off` is how far the guest has read), because that
     * is how the kernel delivers a dump — and a caller that stops walking a
     * datagram early then reads on for the NLMSG_DONE would never reach it
     * otherwise.
     *
     * The stand-in also carries *readiness*: a synthesised reply lives in the
     * emulator, where poll/select/epoll cannot see it, so the datagrams still
     * pending are posted into the socket's own queue and drained again as the
     * guest consumes them. That needs the socket connected to itself, which an
     * AF_UNIX datagram socket permits; the socket's `ready` records whether
     * that succeeded (it is the whole mechanism, and a host that refuses it
     * just loses readiness reporting).
     *
     * One entry per *fd*, naming the socket's state: dup(2) gives a socket a
     * second name, and the reply pending on it -- like its readiness -- is the
     * socket's, so both names must reach the same NlSock (refcounted, freed
     * with its last name). The table is malloc'd and grows as needed, so a
     * name is never left untracked for want of a slot -- an untracked name
     * would send a request to the AF_UNIX stand-in itself. */
    struct NlFd { int fd; struct NlSock *sock; } *nl_fds;
    int nl_fds_count, nl_fds_cap;

    /* Faked network namespace. A guest that asked for one (clone/unshare with
     * CLONE_NEWNET) keeps talking to the host's namespace, where it has no
     * CAP_NET_ADMIN: when the host does hand out a *real* NETLINK_ROUTE
     * socket, rtnetlink answers every reconfiguring request with
     * NLMSG_ERROR(-EPERM) and bubblewrap dies on the RTM_NEWADDR it sends for
     * the loopback of the namespace it believes it got. Substituting the
     * socket wholesale would cost the guest the real answers to its queries,
     * so only those refusals are rewritten into plain acks: the real
     * NETLINK_ROUTE fds are tracked, a reconfiguring request is noted, and the
     * error field of the matching reply is zeroed as it is received
     * (sys_netlink.c). Inherited by fork children like the fds themselves. */
    u8 fake_netns;            /* this process asked for a net namespace */
    int *nlr_fds;             /* real NETLINK_ROUTE fds held by this process
                               * (dup names included), malloc'd and grown */
    int nlr_fds_count, nlr_fds_cap;
    u8 nl_ack_pending;        /* a noted request awaits its reply */
    int nl_ack_fd;            /* the socket it was sent on */
    u32 nl_ack_seq;           /* its nlmsg_seq, matched in the reply */

    /* prctl(PR_SET_NO_NEW_PRIVS) as the guest asked for it, which is not
     * necessarily the host task flag: an Android app process already carries
     * it from zygote, and answering PR_GET from the host would tell a guest it
     * is locked down when it never asked (sudo-rs and friends refuse to run).
     * The flag is a task's (g_tls.no_new_privs, thread.h); this is the main
     * thread's, what /proc/<pid>/status reports for the process -- set with
     * it, taken from the forking thread by a fork child and from the exec'ing
     * one by the image an execve installs. */
    u8 no_new_privs;

    /* personality(2) is per thread (g_tls.personality). This is the value a
     * thread of this process holds unless it or its creator changed it --
     * the main thread's at the fork or exec that made the process -- which
     * is what lets every other thread's be published only when it differs
     * (proctab.c, REQ_PERS). */
    u32 pers_base;

    /* Faked user namespace: a guest that asked for one (clone/unshare with
     * CLONE_NEWUSER) got a plain process, but it now expects to write its id
     * maps once and read back what it wrote -- bubblewrap dies on the spot if
     * the write is refused, which is what the host says about the initial
     * namespace's fixed map. The maps are recorded and reported (sys_procfs.c)
     * but change no id the guest sees; --fake-id is how a guest becomes root
     * here. Inherited by fork, like the namespace fiction itself. */
    u8 fake_userns;
    u8 uid_map_set, gid_map_set;   /* written once already (kernel's rule) */
    u8 setgroups_deny;             /* "deny" written: a one-way latch */
    u16 uid_map_n, gid_map_n;      /* extents held below, 0 until written */
    IdExtent uid_map[IDMAP_EXTENTS], gid_map[IDMAP_EXTENTS];

    /* seccomp-BPF (sys_seccomp.c). A guest filter is evaluated by the syscall
     * dispatcher, not installed on the host: a host filter would see the
     * emulator's own syscalls -- an entirely different stream, on a different
     * architecture -- and killing the emulator is not what the guest asked
     * for. The chain is newest-first, malloc'd, and so copied by fork and kept
     * across execve, exactly as the kernel keeps filters. Threads share it,
     * which is the kernel's TSYNC behavior rather than its default. Installed
     * under the task lock (sys_proc.c) and read without one: the head is
     * published with a release store and every reader takes it with an
     * acquire load, nodes are immutable once linked and never freed. The mode
     * byte is stored after the chain, so a dispatcher that finds it set finds
     * the filter that set it. */
    u8 seccomp_mode;          /* G_SECCOMP_MODE_* (0 = none: the hot path) */
    void *seccomp_filters;    /* struct SeccompProg *, newest first */

    /* signalfd(2) descriptors held by this process: real host signalfds
     * (the guest's blocked signals wait in the kernel's pending set, which is
     * what a signalfd reads -- signal.c, "the guest's blocked set IS the host
     * thread's"), tracked by NUMBER only so that a read through one can have
     * its records translated (a carrier back to guest 32/33, a timer's slot
     * index back to its sigval; sys_sig.c). One entry per fd, so dup(2) adds
     * an entry; `ino` is a weak "this fd number was reused behind our back"
     * check (every anon_inode file shares one inode, so it catches reuse by a
     * regular file, socket or pipe and not by another signalfd or an
     * eventfd), which is why each path that closes or replaces an fd unmarks
     * it explicitly. Malloc'd and grown as needed (fork copies it with the
     * heap): a name that found no slot would be a signalfd read untranslated. */
    struct SfdFd { int fd; u64 ino; } *sfd_fds;
    int sfd_fds_count, sfd_fds_cap;
    u32 sfd_epolled;   /* one has been added to an epoll set, ever: a wait on
                        * any of them may be answered by it (sigfd_wait_*) */

    /* Open fds of time-varying synthesized /proc files (loadavg, uptime,
     * stat — sys_procfs.c): a read starting at offset 0 regenerates the
     * backing memfd, because procps opens these once and lseek(0)+rereads
     * every refresh cycle. The written-through id-map files are tracked here
     * too, so a re-read shows what was written, and so is per-process status,
     * whose rewritten lines (TracerPid, Seccomp, the signal masks) change over
     * a process's life. Shared across guest threads, copied on fork — like the
     * host fds. One entry per *fd*: dup(2) adds a second name for the same
     * memfd, and a write through it must reach the namespace state exactly as
     * one through the original does. Malloc'd and grown as needed, so no name
     * is left untracked for want of a slot. */
    struct PfFd {
        int fd;
        u8 kind;              /* PF_* kind (sys_procfs.c) */
        u8 self;              /* PF_STATUS: the file describes this Machine */
        u8 acc;               /* the guest's O_ACCMODE at open: the backing
                               * memfd is O_RDWR whatever the guest asked,
                               * so read/write enforce the mode from here */
        s32 pid;              /* whose file: another guest PID or TID, or 0
                               * for ours (PF_STATUS always names a TID) */
        u64 dev, ino;         /* memfd identity: the stale-entry check on fd
                               * reuse. Both halves -- an inode number alone
                               * repeats across filesystems, and a match on a
                               * recycled number would aim the refresh's
                               * ftruncate at whatever file opened next. */
        char name[64];        /* the /proc path it was opened as, which its fd
                               * link reads back as ("" if it did not fit) */
        /* PF_MEM (/proc/<pid>/mem): the address space it was opened on --
         * `pid`'s registered starttime and image generation then (0: not
         * known), or none at all, a zombie's (sys_procfs.c). */
        u64 mm_start;
        u32 mm_image;
        u8 mm_none;
    } *pf_fds;
    int pf_fds_count, pf_fds_cap;
    /* A PF_MEM descriptor was ever opened here: until then the read and
     * write families do not look for one (sys_procfs.c, procfs_mem_rw). */
    u8 pf_mem_seen;

    /* System V shared-memory attachments held by this process (shmat). The
     * segments themselves live in the IPC broker daemon (proctab.c); this is
     * only the per-process attach list, so shmdt(addr) can find the shmid,
     * fork can re-register inherited attaches (nattch++), and execve/exit can
     * detach them all (nattch--). Thread-shared (one address space), and the
     * host fork() copies it — the child then bumps each segment's count. */
#define SHM_ATT_MAX 128
    struct ShmAtt { s32 shmid; u64 va; u64 size; } shm_att[SHM_ATT_MAX];
    int shm_att_count;

    /* /proc/stat CPU-time estimate: integral of the sysinfo() load average
     * over time (sys_procfs.c stat_estimate). Both halves are accumulated
     * rather than derived from uptime * ncpu, since the online CPU count
     * moves under a hotplugging host; that keeps them monotonic within a
     * process, which is what delta-computing readers (top, vmstat) require. */
    u64 stat_busy;            /* accumulated busy jiffies (USER_HZ = 100) */
    u64 stat_idle;            /* accumulated idle jiffies, same units */
    u64 stat_last_ns;         /* CLOCK_BOOTTIME at last sample; 0 = unseeded */

    /* Fake identity (-fake-id): proot-style fake uid/gid + credential set. */
    int fake_id;              /* mode enabled */
    u8 setuid_root;           /* --setuid-root: set-uid files are root's (vis_uid) */
    u8 setgid_root;           /* --setgid-root: set-gid files are root's group */
    u32 fake_uid, fake_gid;   /* configured identity = stat remap target (fixed) */
    u32 host_uid, host_gid;   /* real invoking IDs, captured at startup */
    Cred cred;                /* mutable process credential set */

    /* Flags */
    int strace;               /* -strace */
    int strace_full;          /* --strace-full: decode pathname args in the trace */
    int link2symlink;         /* -link2symlink: emulate hardlinks with tracked
                               * symlinks where the host forbids link() (Android) */
    u8 shared_proc;           /* -shared-proc: back the guest-PID registry with a
                               * named, per-rootfs shared file so ps/top see the
                               * guest processes of other emulator invocations */
    u8 no_dev;                /* --no-dev: disable the built-in /dev device-node
                               * passthrough; /dev is served from the rootfs (or
                               * a --bind) only, with no node synthesis */
    u8 no_proc;               /* --no-proc: disable the synthesized /proc; /proc
                               * is served from the rootfs (or a --bind) only */
    u8 share_abstract;        /* --share-abstract-sockets: opt out of per-rootfs
                               * abstract-socket isolation, sharing the host's
                               * global abstract namespace (default: isolate) */
    u8 host_keyring;          /* --host-keyring: forward the key-management
                               * syscalls to the host keyring. Off by default:
                               * keyrings are not rootfs-scoped, so the guest
                               * would read, add to and revoke the invoking
                               * user's own keys (see sys_misc.c) */
    u8 keep_fds;              /* --keep-fds: opt out of the startup descriptor
                               * sweep, letting the guest inherit whatever the
                               * caller left open above 0/1/2 (default: close
                               * them -- guest fd IS host fd, so an inherited
                               * one is a live handle onto a host file the
                               * rootfs does not contain) */
    u8 file_backed;           /* -F/--file-backed: the loader maps the program's
                               * and the interpreter's segments from their file
                               * (MAP_PRIVATE, page cache shared) instead of
                               * copying them, where the host page lets it
                               * (elf.c) */
    char abs_tag[16];       /* per-rootfs prefix spliced into guest abstract
                               * AF_UNIX names for isolation (see sys_net.c) */
    u8 abs_tag_len;           /* bytes of abs_tag in use */

    /* Per-invocation nonce keying the IPC broker's abstract-socket rendezvous
     * when --shared-proc is off: seeded once in chroot_main() and fork-inherited, so
     * every process of one launch shares an shm namespace scoped to that launch's
     * process tree, while separate invocations stay isolated. Under --shared-proc
     * the broker is keyed per-rootfs instead (like proctab), spanning invocations.
     * See shmbroker_* in proctab.c. */
    u64 shm_session;

    u8 sem_undo_used;         /* this process may hold SEM_UNDO adjustments:
                               * apply them (REQ_SEMEXIT) at process exit.
                               * Survives execve (undo lists do too); cleared
                               * in fork children (fresh pid, empty list). */
};

/* The singleton task of this process (fork copies it naturally). */
extern struct Machine g_machine;

/* sys_proc.c: the task lock (EMU_LK_TASK below) over the process-wide Machine
 * fields that are written rarely and read from any thread -- credentials,
 * resource limits, the published cwd and the chroot root, the seccomp chain.
 * Writers take it; readers take it to copy out what they need and use the
 * copy. Nothing that blocks or forks may run under it. */
void task_lock(void);
void task_unlock(void);

/* The fake credentials (sys_proc.c), as one consistent set: a setter changes
 * several fields as one step under the task lock, and a reader that took
 * them one at a time could see a set no setter ever wrote -- an euid from
 * after a setresuid with the groups from before a setgroups. cred_get copies
 * the whole set out under the lock; cred_euid is the one field most callers
 * want, read the same way. Meaningful only under --fake-id (m->fake_id);
 * without it the host's own ids are the guest's. */
void cred_get(const struct Machine *m, Cred *out);
u32  cred_euid(const struct Machine *m);
/* "Privileged" under --fake-id: the fake effective id is root. */
static inline int fake_root(const struct Machine *m) {
    return m->fake_id && cred_euid(m) == 0;
}

/* sys_misc.c: the guest's resource limits (rlim[] above). A single field is
 * read the way a kernel's task_rlimit reads it -- the word alone, atomically,
 * no lock, since the address-space checks ask under as_lock and a limit is
 * one word either way (on an ILP32 host a plain u64 read is two words, and a
 * setrlimit between them is a limit nobody set). The pair, for getrlimit and
 * /proc/<pid>/limits, is copied out under the task lock, as do_prlimit reads
 * it under task_lock. */
u64  rlim_cur(struct Machine *m, int res);
u64  rlim_max(struct Machine *m, int res);
void rlim_get(struct Machine *m, int res, GRlimit *out);

/* Ownership remap for -fake-id: a file the host reports as owned by the real
 * invoking user is presented to the guest as owned by the fake identity;
 * everything else passes through unchanged. */
static inline u32 remap_uid(const struct Machine *m, u32 host) {
    return (m->fake_id && host == m->host_uid) ? m->fake_uid : host;
}
static inline u32 remap_gid(const struct Machine *m, u32 host) {
    return (m->fake_id && host == m->host_gid) ? m->fake_gid : host;
}

/* The owner the guest is shown for a file of mode `mode`: remap_uid/gid's,
 * except that under --setuid-root a set-uid regular file is root's, and under
 * --setgid-root a set-gid one (S_ISGID with group execute: without it the bit
 * is the old mandatory-locking mark, not set-gid -- bprm_fill_uid's rule) is
 * root's group. That is what lets a set-uid-root binary such as su gain root
 * under a non-root fake identity: every rootfs file belongs to the invoking
 * user on the host, so its set-uid bit would otherwise confer that user. The
 * exec raise (sys_proc.c) and every stat and permission judgement use this,
 * so what the guest reads and what it is granted agree. */
static inline int vis_setuid(const struct Machine *m, u32 mode) {
    return m->setuid_root && (mode & 0170000u) == 0100000u && (mode & 04000u);
}
static inline int vis_setgid(const struct Machine *m, u32 mode) {
    return m->setgid_root && (mode & 0170000u) == 0100000u &&
           (mode & 02010u) == 02010u;
}
static inline u32 vis_uid(const struct Machine *m, u32 host, u32 mode) {
    return vis_setuid(m, mode) ? 0 : remap_uid(m, host);
}
static inline u32 vis_gid(const struct Machine *m, u32 host, u32 mode) {
    return vis_setgid(m, mode) ? 0 : remap_gid(m, host);
}

/* FNV-1a 32-bit hash. Keys per-rootfs state from the rootfs path: the
 * -shared-proc registry file (proctab.c) and the abstract-socket tag (main.c),
 * so every invocation of the same rootfs derives the same key. */
static inline u32 fnv1a32(const char *s) {
    u32 h = 2166136261u;
    for (; *s; s++) h = (h ^ (u8)*s) * 16777619u;
    return h;
}

/* exception.c: the core's exception entry (the CPU's ops, cpu.h), which
 * here records the exception for the run loop and asks for its attention. */
void exception_record(CPU *c, ExcKind kind, u64 esr, u64 far, u64 ret_addr);

/* loop.c */
int  emu_loop(CPU *c);
/* The generic timer's count, the host's clock (the CPU's ops). */
u64  host_gt_count(CPU *c, bool virt);
/* Must the run loop act for this thread before more guest code runs (a
 * deliverable signal, a tracer's kick, an execve call-out)? `at` is the pc a
 * signal frame would record. */
int  emu_callout_due(CPU *c, u64 at);
/* The step diagnostics' reports (cpu.h; ARM64EMU_PROF, RING) at the ends of
 * what they describe: diag_prof_flush prints the profile of the program this
 * process runs and starts the next one empty (at its execve, at the process's
 * end); diag_death adds the dying thread's ring and the JIT statistics for a
 * fatal signal (guest_terminate_by_signal). */
void diag_prof_flush(struct Machine *m);
void diag_death(CPU *c);
/* Deliver a fatal-by-default signal for a guest fault (M1: restore host
 * default disposition and re-raise so the exit status is correct). */
void force_sig_fault(CPU *c, int sig, int code, u64 addr);
/* Terminate the guest process by a default-fatal signal: print what the
 * diagnostics have (diag_death), report the WIFSIGNALED death to a tracer,
 * drop the /proc slot, then restore the host default and re-raise so the real
 * parent sees the same status. Does not return. Shared by the synchronous
 * fault path (force_sig_fault), the async delivery path, and a run a
 * diagnostic cuts short (--max-insn, ARM64EMU_COV: SIGKILL). */
__attribute__((noreturn)) void guest_terminate_by_signal(CPU *c, int sig);

/* syscall.c */
void syscall_dispatch(CPU *c);
/* Undo a syscall the emulator's own control signal interrupted: rewind to the
 * SVC so it runs again, as the kernel resumes a syscall it stopped a task in
 * (syscall.c has the story). A no-op unless the last dispatch really did end in
 * EINTR with the PC still just past that SVC, so it is safe to call at any
 * boundary that has just serviced one of those interruptions. */
void syscall_restart_internal(CPU *c);
void syscall_unrewind(CPU *c);
/* The exit stop held back from a call only the emulator's own signal
 * interrupted (thread.h, sc_exit_owed), reported ahead of the stop about to
 * take the thread out of that call after all: pt_stop's first act. */
void syscall_owed_exit(CPU *c);
/* One of the four restart codes, which do_signal restarts a call from when
 * no handler runs (thread.h, sc_rcode)? */
static inline int sc_rcode_restarts(s64 r) {
    return r == -G_ERESTARTSYS || r == -G_ERESTARTNOINTR ||
           r == -G_ERESTARTNOHAND || r == -G_ERESTART_RESTARTBLOCK;
}
/* A stop on the way back to user space from an interrupted call, shown the
 * restart do_signal has set up -- pc at the SVC, orig_x0 -- and the
 * emulator's own registers put back after it (1 when there was one to show;
 * syscall.c has the story). */
int syscall_restart_view(CPU *c);
void syscall_restart_unview(CPU *c);
/* The x0 a restart the kernel shows is made with: orig_x0, or what a tracer
 * left at a stop that showed it (syscall_restart_view). */
static inline u64 syscall_restart_x0(void) {
    return g_tls.sc_shown ? g_tls.sc_restart_x0 : g_tls.sc_orig_x0;
}
/* The guest's 64-bit seconds as the host's time_t, which has 32 bits in a
 * 32-bit Bionic: held at its ends, never cut. 2^32 seconds cut are none, and a
 * sleep of them was over at once. */
static inline time_t host_sec(s64 s) {
    if (sizeof(time_t) >= 8 || (s >= INT32_MIN && s <= INT32_MAX)) return (time_t)s;
    return (time_t)(s < 0 ? INT32_MIN : INT32_MAX);
}

/* For a blocking handler, called with the host-form *relative* timeout in hand
 * just before it sleeps: shrinks it by what earlier attempts at this same call
 * already waited, so restarting the call does not restart its timeout. NULL /
 * non-positive starts the stopwatch alone -- an untimed wait, or a caller whose
 * timeout a host timespec cannot hold. Absolute deadlines are already exact
 * under a restart and need neither. */
void syscall_wait_begin(struct timespec *ts);
void syscall_wait_begin_g(GTimespec *ts);   /* ...of the guest's own seconds */
void syscall_wait_begin_ms(int *ms);
s64 syscall_wait_begin_ns(s64 ns);

/* sys_proc.c: resolve+load a program (shebang-aware); returns 0 or -errno.
 * Does not take ownership of argv/envp. */
/* Where an exec's argv/envp still are. `vec` is a host vector the caller owns
 * and keeps (the initial exec, whose argv is the emulator's own command line);
 * with `vec` NULL they are still in the guest's memory at `va`, and do_execve
 * reads them only once the image is open -- a kernel's count() runs after
 * do_open_execat, so a file that is missing or may not be run is refused
 * before the argument list is looked at at all. */
typedef struct { char **vec; u64 va; } ExecVec;
u64 do_execve(CPU *c, const char *gpath, ExecVec argv, ExecVec envp);
/* Lowest fd number the guest cannot own — the hard RLIMIT_NOFILE this process
 * started with. An fd from there up belongs to whatever is running the emulator
 * (valgrind parks its own above the limit it lowers for its client), so neither
 * fd sweep may close it: execve's CLOEXEC walk (sys_proc.c) or the IPC broker
 * shedding what it inherited (proctab.c). Sampled once, in chroot_main() before the
 * initial exec, since the guest may lower its own limit afterwards. */
void guest_fd_ceiling_init(void);
int  guest_fd_ceiling(void);
/* Close every descriptor from 3 up to that ceiling, before any guest code
 * runs. What the caller left open is a host handle the guest would otherwise
 * hold by number, and /dev/fd names it. --keep-fds skips this. */
void guest_fd_close_inherited(void);
/* Host tasks in a guest process's thread group that are NOT guest threads.
 * "Guest tid == host tid and the emulator spawns no host threads of its own"
 * is assumed wherever the host task list stands in for the guest thread list --
 * de_thread's sibling walk, the guest's own /proc/<pid>/task and Threads: --
 * and an interposer between us and the kernel can hold a thread there that
 * breaks it. Sampled by exclusion where this process provably has one thread
 * of its own: chroot_main(), and the fork child. Empty on every host we ship on.
 * (PROCTAB_FOREIGN, with the other registry caps, bounds the published set.) */
void proc_foreign_sample(void);              /* chroot_main() and the fork child */
int  proc_foreign_self(const s32 **tids);    /* ours, for the registry publish */
int  proc_foreign_tasks(s32 pid, s32 *out, int max);   /* count written */
/* Is `tid` one of THIS process's non-guest host tasks? For the callers that
 * already know the tid is in our thread group and need to know no more. */
int  proc_task_is_foreign(s32 tid);
/* A host thread of the emulator's own joining or leaving the set (the tracer
 * watchdog, ptracetab.c): never a guest thread, and never shown as one. */
void proc_foreign_add(s32 tid);
void proc_foreign_del(s32 tid);
/* proctab.c: host process `pid`'s start time (/proc/<pid>/stat field 22), 0
 * where it cannot be read -- what tells a pid from a later one reusing it. */
u64  proctab_starttime(s32 pid);

/* Run-loop safepoint: called out of line when m->stop_gen no longer matches
 * this thread's copy. Adopts a newly exec'd image, joins a de_thread
 * rendezvous, or ends the thread — setting c->stop when it must not run guest
 * code again. */
void guest_stop_point(CPU *c);
/* Has this thread been called out to a safepoint? The emulator's own blocking
 * loops poll this so a parked guest thread stops waiting and goes there; the
 * kick signal only gets it out of the *host* syscall underneath. */
int  guest_stop_pending(struct Machine *m);
/* Value carried by the de_thread call-out kick, which rides the same reserved
 * host signal as the ptrace attach kick (PTRACE_KICKSIG, ptrace.h): all it has
 * to do is interrupt a blocked host syscall so the thread reaches the run-loop
 * safepoint, which is precisely what that signal already exists for. */
#define DETHREAD_MAGIC 0x44544852   /* "DTHR" */
/* A guest fork holds the rest of its thread group first (sys_proc.c, "a fork
 * with its siblings held"): fork_quiesce before the host fork (0, or -EINTR
 * when the fork is not to be made: an execve is dismantling the group, or a
 * fatal signal is pending), fork_unquiesce in the parent once it is made,
 * fork_gate_child in the child. Every other guest thread parks for it in
 * fork_gate_pass: at the run loop's boundary, and in each of the emulator's
 * own waits, which call it as they wake. fork_gate_due: is a sibling's fork
 * waiting for this thread? */
int  fork_quiesce(struct Machine *m);
void fork_unquiesce(struct Machine *m);
void fork_gate_child(struct Machine *m);
void fork_gate_pass(struct Machine *m);
int  fork_gate_due(struct Machine *m);
/* ...and the value its kick carries, on the same reserved signal: like the
 * de_thread call-out it only gets the thread out of guest code and out of a
 * blocked host syscall, which the dispatcher restarts unseen. */
#define FORKGATE_MAGIC 0x464b4754   /* "FKGT" */

/* signal.c */
/* Host-caught signals queued on this thread (per-thread ring; see signal.c). */
extern __thread volatile sig_atomic_t g_sig_npend;
/* Raise it, and with it the attention of the CPU this thread runs (cpu.h,
 * "Run control"): the flag says the run loop has something to act on for
 * this thread, the attention gets an engine out of guest code to it. Every
 * reason the loop serves this way raises both -- a caught signal, a tracer's
 * kick, an execve's call-out. Async-signal-safe. */
void sig_npend_raise(void);
/* Set when the reserved signal arrived on the emulator's own business (see
 * sig_kick_net): the EINTR it inflicted is ours, not the guest's, and the
 * syscall it hit is restarted rather than reported. */
extern __thread volatile sig_atomic_t g_sig_selfintr;
/* The capture kick (signal.c): raised by the run loop from the SVC check to
 * the dispatcher's return, so a guest signal captured meanwhile arms the
 * timer that will bring this thread out of whatever host syscall the handler
 * enters after the capture. */
extern __thread volatile sig_atomic_t g_sig_in_syscall;
void sig_kick_timer_init(void);     /* before a thread runs guest code */
void sig_kick_timer_fini(void);     /* as it ends */
void sig_kick_timer_disarm(void);   /* the run loop's delivery point */
/* ...which it calls only with this raised: the timer is armed. Tested inline
 * there, as the single-step engine passes that point once per instruction. */
extern __thread volatile sig_atomic_t g_kick_armed;
/* (Re)mirror a guest disposition onto the host (install/remove catcher). */
void sig_host_update(struct Machine *m, int sig);
/* do_sigaction: swap the disposition of `sig` under the siglock stand-in, so a
 * concurrent thread never sees half of one. `act` (may be NULL) is installed
 * and mirrored onto the host; `old` (may be NULL) receives what was there. */
void sig_action_swap(struct Machine *m, int sig, const GSigAction *act,
                     GSigAction *old);
/* The handler word of `sig`'s disposition, read under the same lock. */
u64 sig_action_handler(struct Machine *m, int sig);
/* Re-mirror every disposition (call when a process becomes / stops being a ptrace
 * tracee): a tracee gets host catchers for default-terminate signals so its tracer
 * sees the signal-delivery-stop and the WIFSIGNALED death. */
void sig_trace_update_all(struct Machine *m);
/* Deliver one deliverable queued signal, if any (called from the run loop).
 * Never on an rt_sigreturn trampoline: that waits for the sigreturn. */
void sig_deliver_pending(CPU *c);
/* Is `pc` on an rt_sigreturn trampoline -- `mov x8, #139; svc #0`, ours or
 * a restorer of the guest's -- about to make the call? No signal is
 * delivered there (signal.c); the run loop asks. */
int sig_on_trampoline(CPU *c, u64 pc);
/* Would sig_deliver_pending act on this thread's queue right now?
 * (rt_sigsuspend's sleep gate; see signal.c.) */
int sig_pending_deliverable(struct Machine *m);
int sig_pending_unblocked(void);   /* ...or dropped, there and then */
/* rt_sigtimedwait: consume one pending signal from `set` off this thread's
 * capture ring without invoking its handler; fills the guest siginfo at
 * info_va when non-zero. timeout_ns < 0 = forever. Returns the signal number
 * or -EAGAIN (timeout) / -EINTR (another deliverable signal pends). */
s64 sig_timedwait(CPU *c, u64 set, u64 info_va, s64 timeout_ns);
/* Arm the host carrier signal for guest signal 32 or 33 (the guest libc's
 * internal SIGTIMER/SIGCANCEL, unraisable as host numbers -- the host libc
 * owns those) and return the host signal to raise instead; the capture
 * handler translates it back to the guest number (sys_time.c timer_create). */
/* The guest's pending set: the kernel's for this thread plus the ring's. */
u64  sig_pending_set(void);
int  sig_arm_rt_remap(int guest_sig);
/* Host signal number to raise for a guest signal (32/33 -> armed carrier). */
int  sig_send_host_nr(int guest_sig);
/* Its inverse: the guest number an armed carrier stands for (fcntl F_GETSIG). */
int  sig_guest_nr(int host_sig);
/* The si_code a host siginfo aimed at one thread (rt_tgsigqueueinfo)
 * carries, so the receiving capture keeps it that thread's; and back, 1 when
 * it was one (signal.c, SIG_THR_BIAS). */
int  sig_thread_code(int code);
int  sig_thread_uncode(int *code);
/* The same for the rest of a guest's queued siginfos (rt_sigqueueinfo and
 * pidfd_send_signal's, to the process): the mark that says a guest wrote it;
 * and back -- 1 when the code bore either mark, *thr which. */
int  sig_origin_code(int code);
int  sig_queue_uncode(int *code, int *thr);
/* A host siginfo's si_pid and si_uid as the guest's kernel would have filled
 * them in: a guest sender's pid with its real uid as the guest knows it, 0
 * and the mapped host uid for anyone else (`own`: the code bore a guest's
 * mark, and both are as its sender wrote them). Async-signal-safe. */
void sig_ident(int sig, int code, int own, s32 *pid, u32 *uid);
/* The real uid, as the guest knows it, of guest process `pid` -- this one's
 * own where the registry has nothing to say. */
u32  sig_ruid_of(s32 pid);
/* The exit signal a child of this process was cloned with, if it is one of
 * its clone children (exit signal other than SIGCHLD; 0 = none) and this
 * process has run no execve since, else -1 -- what its death is reported to
 * us with instead of the host's SIGCHLD. Async-signal-safe (sys_proc.c). */
int  clonekid_exit_signal(s32 pid);
/* ...and the notice of that child's death is ours to send: 1 to the first
 * to ask, which sends it, 0 to everyone after (the notice went). The capture
 * and the SIGCHLD watcher ask as they take the host's SIGCHLD for it, a wait
 * as it reaps it. Async-signal-safe (sys_proc.c). */
int  clonekid_tell(s32 pid);
/* Is a child being forked just now, and `pid` none we know: that one, maybe,
 * killed as it was born? The SIGCHLD watcher asks (sys_proc.c). */
int  clonekid_unknown(s32 pid);
/* A look at the clone children whose host SIGCHLD went behind another one
 * pending: each dead one's notice that has not gone is sent now. `quick` in a
 * signal handler: async-signal-safe, one that cannot be sent from there left
 * for the next look. clonekids_dead_untold: is there one? (Async-signal-safe;
 * sys_proc.c.) */
void clonekids_tell_dead(int quick);
int  clonekids_dead_untold(void);
/* A clone child's notice, sent to this process as the kernel's
 * do_notify_parent sends it: signal `es`, `code` CLD_EXITED/KILLED/DUMPED
 * with `status`, from `pid`, with its CPU time packed as sig_cld_times
 * packs it. Handed to the host process-directed, so it is routed to a thread
 * that has it unblocked, or waits in the process's pending set (signal.c).
 * `quick` from a signal handler. 0, or -errno where it could not be sent. */
int  sig_send_clone_notice(int es, int code, int status, s32 pid, u64 times, int quick);
/* ...and an ordinary child's SIGCHLD that the host's went without, from
 * whoever finds it is owed once every other has been judged: a second behind
 * one that stands, or none, as the guest's disposition has it. */
void sig_send_chld_late(int code, int status, s32 pid, u64 times);
int  sig_chld_watched(void);   /* the SIGCHLD watcher runs */
/* The packing sig_cld_times makes, of a user and a system time. */
struct timeval;
u64  sig_cld_times_tv(const struct timeval *ut, const struct timeval *st);
/* The SIGCHLD watcher (signal.c): started, if it is not running, by whoever
 * makes a child whose death the host's SIGCHLD does not report as the
 * guest's -- before the child is forked. */
void sig_chld_watch(void);
void sig_chld_settle(void);   /* let a SIGCHLD the watcher took reach this thread */
/* Have every SIGCHLD the host sent before now judged: back where the kernel
 * keeps a pending signal if it is the guest's, sent on as a clone child's own
 * signal, or gone. 1 when the watcher runs, and a look the caller made before
 * may have missed one (signal.c). */
int  sig_chld_sync(void);
/* A call that began when the watcher had taken `takes` of the host's SIGCHLDs
 * (sig_chld_takes) came back EINTR, no handler of ours having run: resumed
 * unseen if the watcher took the one that woke it (signal.c). */
u32  sig_chld_takes(void);
void sig_chld_stolen(u32 takes);
/* How many host SIGCHLDs have been judged to be no SIGCHLD of the guest's. */
u32  sig_chld_none(void);
/* The host mask of a thread the emulator runs of its own (the tracer
 * watchdog, the SIGCHLD watcher): every signal but the host libc's own, 32 up
 * to its SIGRTMIN -- glibc's set*id broadcast (SIGSETXID) and musl's
 * __synccall send one to every thread and wait for each to answer, and a
 * thread that blocks it never does: the guest's setgid in a traced process
 * hung on its watchdog. A pthread inherits its creator's mask but for
 * SIGCANCEL, so the creator blocks this around pthread_create (signal.c). */
u64  sig_helper_mask(void);
/* ...which never end and park across a fork (signal.c, "the emulator's own
 * threads, and fork"): a helper is counted in as it is made (out again only
 * if it could not be), sleeps in helper_nap (or parks at helper_park_point
 * between pieces of work), and when it is not needed sleeps in
 * helper_dormant until `*word` is set and woken; the atfork triple parks them
 * before its locks, lets them go after, and the child has none. */
void helper_enter(void);
void helper_leave(void);
void helper_park_point(void);
void helper_nap(int ms);
void helper_dormant(u32 *word);
void sig_helpers_park(void);
void sig_helpers_release(void);
void sig_helpers_fork_child(void);
/* The tid of the parent's thread that forked this process (its real_parent,
 * the tracer a PTRACE_TRACEME names), 0 when not known (sys_proc.c). */
s32  proc_fork_parent_tid(void);
/* Is a live clone child of this process to report its death with a signal
 * other than none and SIGCHLD -- so SIGCHLD must be caught (signal.c)? */
int  clonekids_signalling(void);
/* Has this process a clone child of any kind, born or being born, that no
 * wait has reaped -- one the host must not reap at its death, as it does
 * every child of a parent that ignores SIGCHLD (signal.c, sig_chld_host)?
 * Async-signal-safe. */
int  clonekids_any(void);
/* Does the guest have its children reaped at their death -- SIGCHLD ignored,
 * or SA_NOCLDWAIT (signal.c)? */
int  sig_chld_reaps(struct Machine *m);
/* ...and is it the emulator that reaps them, not the host? When a clone child
 * is about (the host would reap it as an ordinary child), and on a host that
 * ignores SA_NOCLDWAIT (signal.c, sig_probe_host). Async-signal-safe. */
int  sig_chld_reap_emulated(void);
/* A host syscall the emulator issues knowing a sandbox may refuse it, where
 * the ENOSYS the SIGSYS net answers IS the guest's answer (the pidfd calls,
 * which the Android app filter blocks) or selects a fallback (openat2,
 * statx, the calls glibc tries first: sig_install_sigsys_net): no notice
 * when it is trapped. */
void sig_sigsys_expected(int host_nr);
int  sig_pgrp_session(int pg);   /* session of a process group, -1 if none is found */

/* sys_time.c: capture-time SI_TIMER fixup. A host POSIX-timer signal carries
 * only the emulator's timer-slot index in its sigval (a 64-bit guest sigval
 * cannot ride a 32-bit host kernel's 4-byte one); this returns the slot's
 * stored guest value, and whether the timer signals one thread
 * (SIGEV_THREAD_ID). Async-signal-safe (plain loads); 1 = live slot. */
int  ptimer_siginfo(s32 slot, u64 *val, int *thread);
/* signal.c: a signalfd record's code made whole where the host's signalfd
 * keeps only its low sixteen bits (a kernel before 4.16), which a mark of
 * ours on a queued siginfo lies past. First of all, before what follows. */
void sig_sfd_code(GSignalfdSiginfo *r);
/* signal.c: a signalfd record of a signal a thread handed back to the process
 * (sig_retarget), or one whose siginfo came through this process's inbox
 * (sig_carry_send), rewritten as the signal it stands for. Called before the
 * record's signal number is translated; 1 = rewritten, guest number and all. */
int  sig_sfd_requeued(GSignalfdSiginfo *r);
/* ...and of a SIGCHLD the host queued, what it is to the guest
 * (sig_chld_notice): 1 a record for it, translated on as any -- rewritten,
 * for a traced child's death released to us, as that death's record; 0
 * none -- no guest's at all, or a clone child's notice by its own signal,
 * which goes on to the process as that. Called with the record's host
 * number in ssi_signo, after sig_sfd_requeued (signal.c). */
int  sig_sfd_chld(GSignalfdSiginfo *r);
/* Synchronous fault: deliver to the guest handler or die with host default. */
void sig_deliver_fault(CPU *c, int sig, int code, u64 addr);
/* SECCOMP_RET_TRAP: SIGSYS carrying the blocked syscall (sys_seccomp.c). */
void sig_deliver_seccomp_trap(CPU *c, int data, s32 nr);
/* Queue the signal a ptrace signal-delivery stop hands on (ptracetab.c), as
 * one past its stop: delivered without being reported again, with the stop's
 * siginfo as the tracer left it (the guest's 128-byte layout). `gen` is
 * Machine.jc_contgen as it was before the stop: a stop signal is not acted
 * on if a SIGCONT came since. */
void sig_inject_local(int sig, const u8 *si, u32 gen);
/* PTRACE_ATTACH's SIGSTOP, queued on the calling thread as the kernel queues
 * it (private, SI_KERNEL), and the rule for the call a tracer's INTERRUPT
 * trap cut short (signal.c). */
void sig_raise_attach_stop(void);
void sig_after_trap(CPU *c);
/* What the kernel's call `nr`, made with x0 = `a0` and x1..x5 as the CPU
 * holds them, comes back with when a signal interrupts it: one of the
 * restart codes, or -EINTR (thread.h, sc_rcode). */
s64 sc_restart_code(CPU *c, u64 nr, u64 a0);
/* A guest's job-control signal (SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU, SIGCONT)
 * for a process a tracer holds threads of (ptrace.h, ptrace_group_traced):
 * sent to thread group `tgid` (through `pidfd` if it is one, >= 0), or its
 * thread `tid` when nonzero, as the siginfo `code` (SI_USER, SI_TKILL, or a
 * queued one's), `pid`, `uid`, `err` and `value` say -- carried on the kick
 * signal, in the order sent, never on its own number. 0 or -errno. */
s64  sig_send_jc(s32 tgid, s32 tid, int pidfd, int sig, int code, s32 pid, u32 uid,
                 s32 err, u64 value);
/* A child's notice no host sends (signal.c, "a child's notice that no host
 * sends"): SIGCHLD with code `why` (CLD_*), si_status `status`, from `pid`
 * with real uid `uid`, and the CPU time `times` (user ticks << 32 | system
 * ticks, sig_cld_times: this thread's, or the process's) -- to thread group
 * `tgid`. 0 or -errno. sig_cld_carried says whether a siginfo the inbox
 * brought is one; sig_sfd_cld turns a signalfd record of one into the
 * kernel's (1 = it was one); sig_chldact_bits is what this process's own
 * SIGCHLD disposition spares it (1 ignored, 2 SA_NOCLDSTOP), as published. */
s64  sig_send_cld(s32 tgid, int why, int status, s32 pid, u32 uid, u64 times);
u64  sig_cld_times(int group);
int  sig_cld_carried(int sig, int code);
int  sig_sfd_cld(GSignalfdSiginfo *r);
u8   sig_chldact_bits(void);
/* Is a siginfo of `sig` with `code` the _sigpoll layout (si_band, si_fd)? */
int  sig_poll_layout(int sig, int code);
/* Is a siginfo of `sig` with `code` one a CPU fault would have? Queued by a
 * guest it must not go through the host as it is (signal.c). */
int  sig_faultlike(int sig, int code);
/* On a host that cannot carry a siginfo between processes as it was given
 * (signal.c, "the siginfo carrier"): send guest signal `gsig` on host number
 * `hs` with that siginfo through the receiver's registry inbox, when the host
 * would lose some of it. 1 = sent that way (*ret 0 or -errno), 0 = the caller
 * sends it itself. `jc` says what it is: */
#define SIG_CARRY_PLAIN  0   /* the emulator's own */
#define SIG_CARRY_JC     1   /* a job-control carrier (sig_send_jc) */
#define SIG_CARRY_QUEUED 2   /* a guest's queued siginfo, as the guest wrote it */
int  sig_carry_send(s32 tgid, s32 tid, int pidfd, int hs, int gsig, int jc,
                    int code, s32 err, s32 pid, u32 uid, u64 value, s64 *ret);
/* Does /proc's SigPnd/ShdPnd name host signal `hs` at its own bit? Measured
 * at startup on the known-layout tier (sig_probe_host): qemu-user shows the
 * host kernel's numbers, which for its real-time signals are not the ones
 * the process under it uses. The inbox reclaims nothing on an answer that
 * cannot be read. */
int  sig_procpnd_trusted(int hs);
/* The group stop (signal.c, "group stop"): an untraced thread's part in one
 * (parked until SIGCONT), and its hand-over to the host when the last traced
 * thread is gone -- which a thread detached just before waits out
 * (sig_jc_handover_wait: 1 = it did). */
void sig_jc_park(CPU *c);
void sig_jc_untraced(struct Machine *m);
int  sig_jc_handover_wait(void);
/* The real parent's view of a group stop (signal.c): this thread took its
 * part in the current one (sig_jc_took_part), or left the group with one in
 * force (sig_jc_left); an attach adopted a stop the host had made
 * (sig_jc_adopted, its group_exit_code `code`). sys_proc.c: the threads'
 * part, thr_jc_part. */
void sig_jc_took_part(void);
void sig_jc_notify_due(void);   /* a SIGCONT's notice, ahead of a jobctl trap */
void sig_jc_left(void);
void sig_jc_adopted(u32 gseq, int code);
int  thr_jc_part(s32 self, u32 gseq);
/* sys_proc.c: bring every other guest thread of this process to its run-loop
 * boundary (the ptrace kick), for what is due there -- a group stop. */
void thr_kick_all(s32 self);
/* Does the kernel know the layout of this si_code for this signal
 * (known_siginfo_layout)? If not, a siginfo read from userspace must be zero
 * past kernel_siginfo's 48 bytes (sys_sig.c). */
int  sig_layout_known(int sig, s32 code);
/* rt_sigreturn: the context of the frame at the stack pointer back, and
 * what the call returns -- x0 as restored, or 0 for a frame it refuses, whose
 * SIGSEGV sig_badframe_deliver raises once the call has returned. */
u64  sig_return(CPU *c);
void sig_badframe_deliver(CPU *c);
/* The kernel's regs->pstate of this thread, which a tracer's GETREGSET and a
 * signal frame show: EL0t, AArch64, DAIF clear, the CPU's NZCV and whatever
 * else was last written there (thread.h, pstate_extra). el0_pstate_valid is
 * valid_user_regs: `*v` with its RES0 bits dropped, and 0 for one that is not
 * EL0t AArch64 with DAIF clear, `*v` then cut to NZCV; el0_pstate_put makes
 * `v` the thread's. */
u64  el0_pstate(CPU *c);
int  el0_pstate_valid(u64 *v);
void el0_pstate_put(CPU *c, u64 v);
/* Reset host handlers we installed (guest execve keeps only IGN). */
void sig_reset_for_exec(struct Machine *m);
/* The calling thread's guest blocked set becomes its host mask (signal.c,
 * "the guest's blocked set IS the host thread's"); and the host's mask at
 * startup becomes the guest's initial one. */
void sig_sync_host_mask(struct Machine *m);
void sig_inherit_host_mask(struct Machine *m);
/* ...and the dispositions it was started with, with the host's mirrored to
 * every one of the guest's from the start (signal.c). */
void sig_inherit_host_dispositions(struct Machine *m);
void sig_host_suspend(void);            /* rt_sigsuspend's sleep, on the host */
u64  sig_guest_set_to_host(u64 gset);   /* the host numbers a guest set names */
u64  sig_host_wait_mask(u64 gset);      /* ... plus the gate's: a wait's mask */
/* exec_fpsimd.c: fold this thread's lazily-accumulated FP exception flags --
 * the host's sticky status word and the set raised in software -- into
 * c->fpsr, and clear them. sysreg.c calls it for the guest's own MRS/MSR;
 * anything else that reads or writes c->fpsr behind the guest's back (a
 * signal frame, a ptrace regset) has to call it too, or it marshals a stale
 * value out and leaves pending flags behind to resurrect after the guest has
 * cleared them. Runs on the CPU's own thread; the pending set is per-thread. */
void fpsr_sync(CPU *c);
/* Touch every handler-reachable __thread variable from ordinary context: on
 * Bionic (emulated TLS) the first access mallocs, and a signal handler must
 * never be the one doing it. Run by chroot_main() before handlers install and by
 * every new host thread before guest code. bus_tls_prewarm is mem.c's share
 * (bus_catcher's state), called from sig_tls_prewarm. */
void sig_tls_prewarm(void);
/* The other end of it: hand back whatever this thread's capture queue grew
 * into, and empty it. Called where a guest thread ends. */
void sig_tls_release(void);
/* And the same for a fork child, which inherits its parent's queue by copy
 * and must start with an empty pending set. */
void sig_fork_child(void);
/* Hold every host signal on this thread, for a fork or a new thread: what is
 * sent to the child must wait in the kernel until its queue is its own, when
 * it opens its mask itself (sig_fork_child; thread_entry). Returns the mask
 * before, for the creator's sig_release. */
u64 sig_hold_all(void);
void sig_release(u64 mask);
/* Give up the emulator's claim on the host signals its pending-signal gate is
 * holding, without unblocking them (signal.c). For a caller that has taken the
 * host mask over itself. */
void sig_gate_forget(void);
void bus_tls_prewarm(void);
int  sig_on_altstack(u64 sp);   /* the kernel's on_sig_stack(): SP-range test */
/* do_sigaltstack's install: 0 or -EPERM/-EINVAL/-ENOMEM (signal.c). */
int  sig_altstack_set(u64 sp, u32 flags, u64 size, int on, u64 min_size);
/* Arm the process-lifetime SIGSYS net: seccomp traps become -ENOSYS. */
void sig_install_sigsys_net(void);
void sig_install_kick_net(void);
void sig_install_sync_nets(void);   /* SIGSEGV/ILL/FPE/TRAP: sent ones are the guest's */
void sig_host_catch(int sig, siginfo_t *si, void *uctx);   /* the capture handler */
/* Pick the three host signal numbers the emulator reserves for itself (the
 * control-channel kick and the two guest-32/33 carriers) by asking the host
 * which of them it can actually deliver. Run by chroot_main() before the nets install
 * and before the first fork; every process of a session reaches the same
 * answer, so the numbers agree across the session without being shared. */
void sig_probe_reserved(void);

/* Fork safety, part one: a mutex a sibling thread holds when the guest forks
 * must not cross into the child locked and ownerless. chroot_main() installs ONE
 * pthread_atfork triple whose handlers walk these per-module entry points in an
 * explicit order -- take them outermost-first, drop them innermost-first,
 * re-initialize in the child (see emu_atfork_prepare in main.c, and mem.c for
 * the reasoning and the hang it cost).
 *
 * The order is the lock hierarchy and belongs to the whole emulator, not to any
 * one module, which is why it is written once in main.c rather than left to
 * emerge from the sequence of five registrations: `pthread_atfork` runs prepare
 * handlers in *reverse* order of registration, so five separate triples encoded
 * the hierarchy in the order of five adjacent calls, where sorting them was
 * enough to deadlock a fork. as_lock is the innermost lock of all -- any
 * critical section that touches guest memory takes it underneath its own lock,
 * because copy_to/from_guest -> translate() takes it on a D-TLB miss, which
 * sys_netlink.c's nl_take_request does on every guest request. */
void mem_locks_init(void);       /* create g_as_lock before the registration */
void mem_locks_take(void);       /* casp16 then as_lock: the innermost pair */
void mem_locks_drop(void);
void mem_locks_reinit(void);
void sig_locks_take(void);       /* sfd_lock */
void sig_locks_drop(void);
void sig_locks_reinit(void);
void sigact_locks_take(void);    /* sigact_lock — signal.c */
void sigact_locks_drop(void);
void sigact_locks_reinit(void);
void thr_locks_take(void);       /* thr_lock — sys_proc.c */
void thr_locks_drop(void);
void thr_locks_reinit(void);
void task_locks_take(void);      /* task_lock — sys_proc.c */
void task_locks_drop(void);
void task_locks_reinit(void);
void netlink_locks_take(void);   /* nl_lock */
void netlink_locks_drop(void);
void netlink_locks_reinit(void);
void procfs_locks_take(void);    /* pf_lock then est_lock */
void procfs_locks_drop(void);
void procfs_locks_reinit(void);

/* ---- fork safety: the rule those triples impose --------------------------
 *
 * prepare takes every one of these locks, so a thread that forks while already
 * holding one deadlocks against itself on the seven non-recursive ones -- and on
 * the recursive as_lock it does something quieter and worse: prepare succeeds,
 * then the child's handler re-initializes the mutex under the surviving thread,
 * which goes on believing it holds it. Neither failure appears anywhere near
 * the code that caused it, and the fork surface is wider than the guest's
 * fork(2): a System V IPC call whose broker has idled out respawns it with a
 * double fork (proctab.c), so holding a lock across a broker exchange breaks
 * the rule too. Each acquisition therefore records itself in a per-thread mask
 * and every fork site asserts that the mask is empty.
 *
 * The atfork handlers deliberately keep the raw pthread calls: they run *inside*
 * fork(), where the mask describes the pre-fork state and must not move (the
 * child re-initializes its locks regardless). as_lock is counted rather than
 * flagged because it legitimately nests -- translate() takes it on a D-TLB miss
 * under whatever mm syscall is already holding it. */
/* Bit position IS rank in the hierarchy: outermost first, as_lock innermost.
 * That is the order emu_atfork_prepare takes them in (main.c), and the order
 * real code must take them in -- the two are the same statement, since a
 * prepare handler that grabs them outermost-first can only be right if nobody
 * ever goes the other way. Keep these in step with that triple. Outermost of
 * all, ahead of these, is the JIT statistics' lock (lib/arm64/jit), which
 * nothing is taken under and which no fork site can hold; the library takes
 * it with plain pthread calls, so it is not in the mask. */
enum {
    EMU_LK_PF     = 1u << 0,   /* sys_procfs.c   */
    EMU_LK_EST    = 1u << 1,   /* sys_procfs.c   — under pf_lock (put_stat) */
    EMU_LK_NL     = 1u << 2,   /* sys_netlink.c  */
    EMU_LK_SFD    = 1u << 3,   /* sys_sig.c      */
    EMU_LK_SIGACT = 1u << 4,   /* signal.c       — under sfd_lock (by rank) */
    EMU_LK_THR    = 1u << 5,   /* sys_proc.c     — the guest thread registry
                                * (robust heads, personalities); the robust
                                * walk copies guest memory (as_lock) */
    EMU_LK_TASK   = 1u << 6,   /* sys_proc.c     — task_lock: the process-wide
                                * Machine fields written rarely and read from
                                * any thread (credentials, rlimits, cwd and
                                * root, the seccomp chain); nothing but the
                                * registry's lock-free publish runs under it */
    EMU_LK_CASP16 = 1u << 7,   /* mem.c          */
    EMU_LK_AS     = 1u << 8,   /* mem.c as_lock  — innermost; counted, not
                                * flagged, because it legitimately re-enters */
};
extern __thread unsigned g_emu_lk_held;   /* the seven non-recursive locks */
extern __thread int g_emu_as_depth;       /* as_lock, which nests: a count */

/* ---- lock order, checked rather than merely written down -----------------
 *
 * The hierarchy above used to live in a comment and in the order of five
 * adjacent calls, which is a poor place for a rule: code taking two of these
 * the other way round deadlocks against a thread taking them this way, and
 * breaks the atfork prepare handler for good measure -- and neither failure
 * says which pair did it. Inverting the prepare order by hand hung 5 forks
 * out of 6 (861e759), so the failure is not even reliably reproducible.
 *
 * Every acquisition now checks it: holding anything at or inside the rank of
 * the lock being taken is an inversion. `at` catches re-taking a non-recursive
 * lock, which self-deadlocks. as_lock needs no check of its own -- nothing is
 * inside it, so an inversion involving it can only appear as some other lock
 * being taken while it is held, which is exactly what this sees.
 *
 * A warning, not an abort. An inversion is a latent risk rather than a wedged
 * process (the deadlock needs a second thread in the other order, at the same
 * moment), and killing a guest over a risk trades a rare hang for a certain
 * failure. The cost when nothing is held -- the overwhelmingly common case --
 * is one test of two thread-locals. */
#define EMU_LK_INNER(bit) (~((unsigned)(bit) - 1u))
void emu_lock_order_warn(unsigned taking, unsigned held);
/* A lock taken inside an fd window (below): the fork barrier is taken last
 * by the prepare handler, with every lock already held, so a window that
 * waits for one holds fork up for good. Warned once per lock, like the
 * inversions above. */
void emu_fdwin_lock_warn(unsigned taking);

/* The whole scheme is the bit positions being in hierarchy order; renumbering
 * them into anything else silently turns the check into noise. */
_Static_assert(EMU_LK_PF < EMU_LK_EST &&
               EMU_LK_EST < EMU_LK_NL && EMU_LK_NL < EMU_LK_SFD &&
               EMU_LK_SFD < EMU_LK_SIGACT && EMU_LK_SIGACT < EMU_LK_THR &&
               EMU_LK_THR < EMU_LK_TASK && EMU_LK_TASK < EMU_LK_CASP16 &&
               EMU_LK_CASP16 < EMU_LK_AS,
               "EMU_LK_* bits are ranks: keep them in the order "
               "emu_atfork_prepare (main.c) takes the locks");

#define EMU_LOCK(mtx, bit) \
    do { \
        unsigned emu_held_ = g_emu_lk_held | \
                             (g_emu_as_depth ? (unsigned)EMU_LK_AS : 0u); \
        if (emu_held_ & EMU_LK_INNER(bit)) \
            emu_lock_order_warn((unsigned)(bit), emu_held_); \
        if (g_fdwin_depth) emu_fdwin_lock_warn((unsigned)(bit)); \
        pthread_mutex_lock(mtx); \
        g_emu_lk_held |= (unsigned)(bit); \
    } while (0)
#define EMU_UNLOCK(mtx, bit) \
    do { g_emu_lk_held &= ~(unsigned)(bit); pthread_mutex_unlock(mtx); } while (0)
/* Called before every fork(2) in the emulator. Names the held lock and aborts:
 * the alternative is a wedged process that absorbs the SIGTERM sent to kill it
 * (see 861e759). `site` describes what was about to fork. */
void emu_fork_check(const char *site);

/* ---- the emulator's own notices -------------------------------------------
 *
 * Guest fd == host fd, so the emulator's stderr is the guest's fd 2 -- and a
 * notice written there lands in whatever the guest has made of it: the file
 * a `2>log` opened, the pipe a `$(...)` reads, the log a configure check
 * judges a compiler by. A kernel's own messages never reach a process's
 * descriptors, and an interposer's stream is its own (proot's is a separate
 * process's). So what the emulator volunteers while the guest runs -- a host
 * call a sandbox refused (the SIGSYS net), an unimplemented syscall or
 * ioctl, a clone flag it cannot honour, a guest's fatal fault -- goes to
 * fd 2 only while fd 2 still names the file the session was started with
 * (the terminal, or wherever its caller sent the session's stderr), and is
 * dropped once the guest has closed or replaced it. Holding a copy of the
 * original instead would keep a pipe's writer open past the guest's own
 * close of it: its reader would wait for an EOF that never came. What the
 * user asks for (--strace, the step diagnostics) and the internal-error
 * reports an abort follows are written as they always were.
 *
 * emu_notice_init takes fd 2's identity (chroot_main, before any guest code
 * and before the SIGSYS net); fd_track_close / fd_track_dup (sys_file.c)
 * keep track of number 2 from there. emu_notice_on and emu_notice are
 * async-signal-safe; emu_noticef formats one line (one write) and is not.
 * None of them changes errno. A once-only notice asks emu_notice_on before
 * it spends its once, so a dropped one can still be said later. */
void emu_notice_init(void);
int  emu_notice_on(void);
void emu_notice(const char *msg, size_t n);
void emu_noticef(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* elf.c: load the image on `fd` (and, when it names one, the interpreter on
 * `interp_fd`, or -1 to open it by path) into the address space and prepare
 * the initial stack. `canon` is the image's canonical guest path, for the
 * region names and /proc/self/exe. `execfn` is the path execve was GIVEN --
 * a kernel's bprm->filename, which it does not resolve: AT_EXECFN, the name
 * the process takes as its comm (the last component of it) and what the
 * argument budget measures. Through a symlink, a relative path or a script
 * it is not `canon`: a multicall binary (uutils' coreutils) dispatches on
 * the difference. The descriptors stay the caller's. Returns 0 or -errno. */
int load_elf(struct Machine *m, int fd, int interp_fd, const char *canon,
             const char *execfn, char **argv, char **envp);
/* The AT_HWCAP / AT_HWCAP2 words this emulator advertises (elf.c). */
void elf_hwcaps(u64 *hwcap, u64 *hwcap2);
/* Does this argument list fit the budget a new image gets for argv+envp
 * (bprm_stack_limits: a share of RLIMIT_STACK, minus the pointer table)?
 * 0 or -E2BIG. Asked by execve while it can still refuse; load_elf asks it
 * again for the initial exec, which has no such caller (elf.c). */
int exec_arg_limit(struct Machine *m, const char *execfn,
                   char **argv, char **envp);
/* What of that budget the strings of an argc + envc entry list may spend,
 * once the pointer table is set aside: 0 with *room set, or -E2BIG when the
 * table alone does not fit. The bound execve's import holds the strings to as
 * it copies them (elf.c). */
int exec_arg_room(struct Machine *m, u64 argc, u64 envc, u64 *room);
/* Can execve load this program? Validates the ELF on `fd` and the interpreter
 * it names without touching the address space, so a refusal still has a caller
 * to reach (elf.c). The interpreter it opened comes back in *interp_fd (-1 for
 * a static image) for load_elf, so nothing is re-opened by name in between.
 * Returns 0 or -errno. */
int elf_probe(struct Machine *m, int fd, int *interp_fd);
/* Close a descriptor exec_open_pinned or elf_probe handed out (they are held
 * against fork -- fdheld_close). */
void exec_close_image(int fd);

/* path.c: resolve a guest path against the rootfs.
 * dirfd: guest fd for *at syscalls, or AT_FDCWD.
 * flags: PATH_NOFOLLOW_LAST to not follow a final symlink (lstat, unlink...).
 * PATH_CREATING says the caller will create the final component if it is
 * missing, which only changes the error a trailing slash produces (EISDIR
 * rather than ENOENT, as the kernel answers open("/nope/", O_CREAT)).
 * host_out: rootfs-prefixed host path. canon_out (optional): canonical guest
 * path. Returns 0 or -errno. */
#define PATH_NOFOLLOW_LAST 1
#define PATH_CREATING      2
/* PATH_STOP_AT_L2S: end the walk AT a name of the emulated-hardlink scheme
 * (--link2symlink; a symlink to the host that is a regular file to the guest)
 * instead of following it, as a kernel's walk ends at a hardlink's own
 * dentry. What the walk reports is then the name the file was reached by --
 * what /proc/self/exe shows for it -- where a followed member would report
 * the hidden backing file. Only the exec's display path asks (do_execve): a
 * multicall binary made of hardlinks (uutils' coreutils) checks that the last
 * component of /proc/self/exe is the utility it was run as. */
#define PATH_STOP_AT_L2S   4
/* PATH_CREATE_NAME: the caller makes the final component the way the kernel's
 * filename_create does (mkdir, mknod, symlink, link's new name, a bind), or
 * removes or renames it (unlink, rmdir, both ends of a rename), and the kernel
 * looks up the directory it is in and not the component: it is never followed,
 * a trailing slash included, and what a trailing slash says about it -- EEXIST
 * for a name that is there, ENOENT for one that is not unless the call is
 * mkdir, ENOTDIR for a link to be removed -- is left to the host, to which the
 * caller hands the slash on (sys_file.c, pin_host_name). */
#define PATH_CREATE_NAME   8
int path_resolve(struct Machine *m, int dirfd, const char *gpath,
                 unsigned flags, char *host_out, char *canon_out);

/* path.c: the resolved target, named to the kernel in a way no concurrent
 * rename or symlink can redirect. A host path string is re-resolved by the
 * kernel when the syscall runs, and between the walk and the syscall another
 * guest thread can turn any directory in it into a symlink -- one that, being
 * resolved by the HOST against the host's root, reaches the whole filesystem.
 * So the parent directory is walked component by component with
 * O_PATH|O_NOFOLLOW and handed over as a descriptor, with the final component
 * as a bare name (see the long comment in path.c).
 *
 * A caller runs the syscall in its *at form against `dfd`/`name` and, when
 * `pinned`, must forbid the host to follow the final component (O_NOFOLLOW,
 * AT_SYMLINK_NOFOLLOW, the l* variant): path_resolve has already resolved it,
 * so a symlink there means the path changed underneath and following it is
 * exactly the escape. Where nothing can be pinned -- the host /proc zone, whose
 * magic links are the point -- `dfd` is AT_FDCWD and `name` the absolute host
 * path, so the one spelling still works.
 *
 * The descriptor must be closed with path_unpin once the syscall has run.
 * Nothing may return between the pin and the unpin without it. */
typedef struct {
    int  dfd;              /* parent directory, or AT_FDCWD when not pinned */
    const char *name;      /* bare final component, or the absolute host path */
    int  pinned;           /* 1: `name` is a component under `dfd` */
    /* The FIRST descriptor the pin walk allocated, which is what the kernel
     * would have handed a guest asking for one at that moment -- the lowest
     * free number. A caller about to allocate one for the guest reads the
     * guest's descriptor ceiling off it (sys_file.c, openat): at or above the
     * limit means the guest already holds everything it may. `dfd` cannot
     * answer that, because the per-component tier walks with two descriptors
     * open at once and ends one above where it started. -1 when nothing was
     * opened. */
    int  lowfd;
    /* --link2symlink: the final component is a name of a group, and that name
     * or the group's data is under a :ro bind -- which `host` alone cannot
     * say once the walk, or l2s_deref_pin, has gone on to the data file
     * (sys_file.c, l2s_pin_ro; asked by pin_ro). */
    int  l2s_ro;
    char host[PATH_MAX];   /* the host path, as path_resolve produced it. A
                            * pinned `name` is its last component, in place:
                            * of any length, as too long a one is the
                            * kernel's to refuse when it gets to it (an old
                            * name before a new one), and one filesystem's
                            * limit is not another's */
} PathPin;

/* Resolve and pin in one step -- what a syscall handler wants. Takes the
 * optimistic route where it applies (path.c): nearly every path holds no
 * symlink, so the walk's per-component readlink can be skipped and the
 * assumption left for the pin to certify, which is what pinning already does.
 * Falls through to the plain walk for anything it cannot shortcut. Returns 0 or
 * -errno; the caller must path_unpin(). */
int  path_resolve_pin(struct Machine *m, int dirfd, const char *gpath,
                      unsigned flags, PathPin *pin, char *canon_out);
int  path_pin(struct Machine *m, const char *canon, const char *host, PathPin *p);
void path_unpin(PathPin *p);
/* Path spelling of a pinned target for the syscalls with no *at form (the
 * xattr family, inotify_add_watch): only the final component is named, so the
 * caller still has to say "do not follow it". Writes `out` (>= PATH_MAX). */
int  path_pin_spell(const PathPin *p, char *out);
/* An O_PATH descriptor for the final component itself, for the few syscalls
 * that follow it with no way to be told not to (chmod, truncate, statfs):
 * /proc/self/fd/<fd> then names that exact inode. Returns the fd or -errno;
 * path_fd_spell writes the spelling (out >= PATH_MAX). */
int  path_pin_final(const PathPin *p);
/* Close a path_pin_final descriptor (it is one of the emulator's own: see
 * fdheld_close below). */
void path_unpin_final(int fd);

/* ---- the emulator's own descriptors, and fork -----------------------------
 *
 * Guest fd == host fd, so every descriptor the emulator opens for itself on a
 * guest thread -- a pin's O_PATH parent (path.c), the image an execve is
 * loading, a /proc file it is reading for a synthesized view, a probe pipe --
 * sits in the guest's own table while it is open. That is contained (every
 * path operation goes through the resolver) and invisible, EXCEPT to fork: a
 * child duplicates the whole table, so one that a sibling thread held at that
 * instant crossed into the child and stayed there for good -- 222 of 300
 * children of a four-thread opener loop carried an extra directory fd, where
 * a kernel's carry none (the kernel's path walk holds dentries, not
 * descriptors). Guest-visible: the next open() returned a higher number and
 * /proc/self/fd listed it.
 *
 * Two mechanisms close that, and every internal descriptor uses one or both:
 *
 *   - A WINDOW (fdwin_enter/fdwin_leave) brackets the whole life of a
 *     short-lived one -- open, use, close -- and fork waits for open windows
 *     to close before it duplicates the table (a read-write lock: windows take
 *     it shared, the atfork prepare handler takes it exclusive, last in the
 *     hierarchy). Nothing inside a window may take an emulator lock or touch
 *     guest memory (as_lock): prepare holds every lock by then, and a window
 *     that waited for one would hold the fork up forever. Windows are for a
 *     few host syscalls into a local buffer.
 *
 *   - A HELD entry (fdheld_add, inside a window) records a descriptor that
 *     outlives its window -- a pin held across the syscall it serves, the
 *     execve image held across the shebang loop -- with the thread holding it.
 *     A fork child closes every entry that belongs to a thread other than the
 *     one that forked (only that thread exists in the child) and forgets them;
 *     fdheld_close closes and forgets one atomically against fork, so a number
 *     cannot be closed, reused by the guest, and then found in the table by a
 *     child that closes it a second time.
 *
 * The blocking IPC socket a parked broker wait holds used to have a registry
 * of its own of this shape (ipc_wait_fd); it is held here now like the rest,
 * and every entry goes at execve (fdheld_exec_clear), once de_thread has
 * ended the threads that held them. */
void fdwin_enter(void);
void fdwin_leave(void);
int  fdheld_add(int fd);            /* inside a window; returns fd */
void fdheld_close(int fd);          /* -1 is a no-op */
int  fdheld_forget(int fd);         /* handed to the guest: not ours any more */
void fdheld_fork_prepare(void);     /* the atfork triple (main.c) */
void fdheld_fork_parent(void);
void fdheld_fork_child(void);
void fdheld_exec_clear(void);       /* past de_thread: nobody else's entries */
extern __thread int g_fdwin_depth;  /* windows this thread is inside */

/* ---- the descriptors kept for long: the rootfs, the bindings' directories --
 *
 * Every host path under the rootfs is named to the host from an O_PATH
 * descriptor of the rootfs, held from startup (path_rootfd_init, after the
 * inherited descriptors are closed), instead of whole -- so no guest path
 * makes the host walk the rootfs's own prefix again. A bound pathname
 * socket's directory is held for the binding's life (path_bind_hold, for
 * sys_net.c's sun_reserve): the kernel keeps the socket's address as spelled
 * through it. Both sit in the guest's table at a number the guest's limit
 * keeps it from (or from 1024, past a limit of 4096) and are not the
 * guest's -- the HELD set: the routes below keep them out of the guest's
 * way, the dispatcher answers EBADF for any call that names one (syscall.c,
 * names_held), and path.c ("the rootfs, held") has the story. The rootfs
 * moves out of the way of a number the guest is owed; a binding's directory,
 * whose number is spelled, is given up instead. Every lookup through the
 * rootfs is made inside a window, which is what a change waits out. */
void path_rootfd_init(struct Machine *m);
int  path_rootfd(void);              /* its number, -1 for none */
void path_rootfd_limit(struct Machine *m);   /* the guest's NOFILE limit changed */
void path_held_forget(void);         /* closed with all the rest (the broker) */
/* Hold the directory `dfd` (a pin's, which stays the caller's) for a binding:
 * a copy at the next free number of the held band, which is also stored in
 * *slot (the record's, which it is given up through: set to -1) and
 * returned; -1, *slot too, for none (no room, or inside a window). Released
 * by the record: closed if it is still the one held for that slot. */
int  path_bind_hold(const struct Machine *m, int dfd, int *slot);
void path_bind_release(int *slot);
/* A held set, as one process has it: its own (path_held_snap of getpid()),
 * or another's from the registry. */
typedef struct {
    int rootfd;           /* -1 none */
    int bindbase;         /* the bindings' band, -1 none */
    u32 bindbits[8];      /* which of its 256 numbers are held */
} HeldSnap;
int  path_held(int fd);                  /* one of ours, in this process */
int  path_held_snap(s32 pid, HeldSnap *s);   /* 0, or -1 for a pid unknown */
int  held_snap_has(const HeldSnap *s, int fd);
int  path_held_of(s32 pid, int fd);      /* 1, 0, or -1 for a pid unknown */
/* A pidfd_getfd another guest process asks of this one, on a host without
 * the call (sys_proc.c, "pidfd_getfd by the target's emulator"): noted by
 * the kick's handler (async-signal-safe), served where kicks are -- the run
 * loop's boundary and the emulator's own waits (pidfd_relay_serve, which
 * looks at one word when nothing is asked). */
void pidfd_relay_note(s32 tid, int fd);
void pidfd_relay_serve(void);
/* Around a guest close of `fd` (install 0) or a dup3 onto it (install 1):
 * -EBADF for a close of a held number, else a token for held_unguard, which
 * the caller passes once the host call is done. A dup3 onto a held number
 * moves the rootfs or gives a binding's directory up first. */
int  held_guard(int fd, int install);
void held_unguard(int token);
/* A descriptor the host just allocated for the guest, at the lowest number
 * free at or above `min`, as the number the guest is owed: where that would
 * have been a held one's, the guest's takes it (the old `fd` is then left
 * open for the caller to close; `ours` enters the new one as the emulator's
 * own). `cap` is the guest's limit. The list form renumbers descriptors
 * allocated together, closing the ones it replaces. */
int  held_owed(int fd, int min, int cap, int ours);
void held_owed_list(int *fds, size_t n, int cap);
/* The errno a lookup of a host /proc path is refused with, 0 for none: a held
 * number's entry in /proc/<pid>/fd or fdinfo, or below it, and anything
 * there (or in net) of a main thread that has ended; and for a listing of a
 * host directory that is one of those two, the held set to leave out (0), 1
 * to leave every number out, or -1. */
int  proc_name_refused(const char *host);
int  proc_held_dirent(const char *hdir, HeldSnap *s);
/* Each process's held set, in its registry entry, for the others' views of
 * its /proc fd directories and its bindings' spellings (proctab.c). */
void proctab_held_set(const HeldSnap *s);
int  proctab_held_get(s32 pid, HeldSnap *s);   /* 0, or -1 for unknown */

/* The names bound pathname sockets were bound as, for every process of the
 * registry (proctab.c, struct SunName; sys_net.c reads them back): `addr`
 * the address the kernel keeps, `name` what the guest bound, neither
 * terminated. Put by the binder, dropped by it once the socket is not open in
 * it; got by any reader, into `name` (108 bytes): its length, or -1. */
void proctab_sun_put(const char *addr, size_t alen, const char *name, size_t nlen);
void proctab_sun_drop(const char *addr, size_t alen);
int  proctab_sun_get(const char *addr, size_t alen, char *name);

/* The emulated-hardlink scheme (--link2symlink) is compiled where the host
 * needs it -- Android, which refuses link(2) -- or with -DA64_LINK2SYMLINK for
 * testing. Both sys_file.c (the scheme) and path.c (the walker's half of
 * reading a proot-made group) ask. */
#if defined(__ANDROID__) || defined(A64_LINK2SYMLINK)
#define L2S_ENABLED 1
#endif

/* l2s.c: the host the link2symlink engine (lib/link2symlink) runs on, and
 * two of its calls for the program's own use. l2s_host_pin pins a host path
 * the engine named as a guest syscall's own path is pinned (path_unpin it,
 * whatever the answer): its guest name -- the bind it lies under, or the
 * rootfs -- walked to its directory; the host /proc zone is handed over as it
 * is, and any other path is EACCES. l2s_host_stat stats one so: 0 or -errno,
 * the last component followed only in the /proc zone and with `follow`. */
struct stat;
int l2s_host_pin(const char *host, PathPin *p);
int l2s_host_stat(const char *host, struct stat *st, int follow);
/* The emulator's host for the engine, which chroot_main points
 * lib/link2symlink's l2s_host at. */
extern const struct l2s_ops l2s_chroot_ops;

#ifdef L2S_ENABLED
/* sys_file.c: does the guest name (dirfd, gp) name the emulation's own files
 * -- a data or marker basename anywhere, or the store "/.l2s" -- which do not
 * exist for the guest (resolve_pin answers ENOENT for them)? */
int l2s_guest_denied(struct Machine *m, int dirfd, const char *gp);
/* sys_file.c: set pin->l2s_ro for the guest name (dirfd, gpath) just resolved
 * with `rflags` into `pin` (resolve_pin calls it). */
void l2s_pin_ro(struct Machine *m, int dirfd, const char *gpath, unsigned rflags,
                PathPin *pin);
#endif

/* -link2symlink (sys_file.c): if `p` names one of the emulated-hardlink
 * scheme's members, rewrite the pin to name the group's backing file instead,
 * so a caller that told the host not to follow the final component still
 * reaches the file the guest believes that name is. 1 when it rewrote the pin.
 * Always 0 where the scheme is not compiled in or not switched on, so call
 * sites need no #ifdef. */
int  l2s_deref_pin(struct Machine *m, PathPin *p);
void path_fd_spell(int fd, char *out);

/* elf.c: open an image for exec through an already-resolved pin -- the
 * descriptor do_execve makes every remaining decision about the image on
 * (permission, header, setuid bits, the load itself), so that a rename cannot
 * come between two of them. Returns the fd or -errno. */
int exec_open_pinned(const PathPin *p);

/* Magic /proc self-link (exe/cwd/root, self or own-pid spelling): writes the
 * guest-view target to tgt (>= PATH_MAX) and returns 1; 0 if not magic;
 * -errno for a link that must be refused (map_files, see below). */
int path_proc_magic(struct Machine *m, const char *canon, char *tgt, int *deleted);
/* Does this per-task /proc tail name an address-space file (maps, smaps, mem,
 * pagemap, map_files/..., ...)? Their host answers describe the emulator, so
 * none of them may pass through -- for another guest process or for this one. */
int proc_num_bad(const char *p);    /* a number procfs does not take: a leading 0 */
int proc_addrspace_leaf(const char *tail);
/* Tail after a "this process" /proc spelling (self, own pid, thread-self, our
 * own task/<tid>), or NULL. */
const char *proc_self_tail(const char *canon);
/* Tail after "/proc/<pid>/" for another process, folding away that process's
 * own task/<tid>/ sub-path (same per-process files); *pid gets the pid. NULL
 * if canon does not name "/proc/<digits>/...". */
const char *proc_other_tail(const char *canon, s32 *pid);
/* The task whose directory that `tail` of `canon` is in, for process `pid`;
 * and is it a main thread that has ended while its process goes on (path.c)? */
s32 proc_tail_task(const char *canon, const char *tail, s32 pid);
int proc_tail_ended(const char *canon, const char *tail, s32 pid);
/* The guest path of a directory the emulator serves in the host's place
 * (sys_procfs.c, "a zombie the host hides"): its backing has no name, so an
 * *at call relative to it goes by this one. 1 when fd is one. */
int procfs_fd_dirname(struct Machine *m, int fd, char *out);
/* Has the host's /proc no thread-self (a kernel before 3.17)? */
int procfs_no_thread_self(void);
/* The fd number when `host` names one of this process's own open fds
 * (/proc/self/fd/N and its own-pid / thread-self spellings), -1 otherwise.
 * Lets exec and open serve the request from the fd itself where the host
 * denies the path re-open (Android refuses it for memfds). */
int proc_own_fd_path(const char *host);

/* Where a descriptor of the calling thread's is named by path: "/proc/self/fd".
 * That is the table of the process's main thread, which every guest thread
 * shares unless it was made without CLONE_FILES or has unshared it: once there
 * is such a thread (self_fd_split, called before it leaves the table),
 * "/proc/thread-self/fd", its own, for them all -- or, of a kernel before 3.17,
 * which has no thread-self, "/proc/<tid>/fd". A link read in the wrong table
 * would name another file. */
const char *self_fd_dir(void);
void self_fd_split(void);
/* The task whose "/proc/<n>/fd" that table is, for a name somebody else is to
 * follow as well: the process, or the calling thread once there is such a
 * one. */
s32 self_fd_task(void);
/* Every table of descriptors the process has, by its directory's name, until
 * `each` returns something but 0, which is the answer: the one, or each
 * thread's. */
int self_fd_tables(int (*each)(const char *dir, void *arg), void *arg);
/* fchdir and fstat of any descriptor, an O_PATH one too: a kernel before 3.5
 * (fstat: 3.6) answers EBADF to that, and the directory is entered through its
 * link in self_fd_dir, the file asked about by an empty name. */
int host_fchdir(int fd);
int host_fstat(int fd, struct stat *st);
/* fstatfs of one, likewise by its link (O_PATH: EBADF before 3.12). */
struct statfs;
int host_fstatfs(int fd, struct statfs *st);
/* renameat2. A kernel before 3.15 has no such call: RENAME_NOREPLACE is a look
 * at the new name and a renameat there, not atomic; an exchange, which cannot
 * be made of renameat, is the EINVAL of a file system that has none. */
int host_renameat2(int d1, const char *n1, int d2, const char *n2, unsigned flags);
int proc_fd_link_path(const char *host);   /* any process's /proc/.../fd/N */
/* A mount-family operand that is a /proc fd link: the object the descriptor
 * holds, as a namespace-absolute guest path (canon_out) and a host path
 * (host_out, optional); both >= PATH_MAX. 0: not such a link, 1: followed,
 * -errno: the object is gone. See path.c. */
int path_fd_link_target(struct Machine *m, const char *host, char *canon_out,
                        char *host_out);
/* Test knob (ARM64EMU_OWNFD_FORCE_DENY): behave as a host that refuses the path
 * spelling of one of our own fds, the way Android's policy does for a memfd. */
int proc_own_fd_denied(const char *host);

/* A namespace-absolute guest path as the guest sees it: subtract the chroot /
 * pivot_root base. out >= PATH_MAX. */
void path_chroot_view(struct Machine *m, const char *canon, char *out);
/* The same against a root already copied out (croot_get, below) -- for a
 * caller that holds as_lock, which the task lock may not be taken under. */
void path_chroot_view_in(const char *croot, const char *canon, char *out);

/* Does this host path lie in the /proc zone? A path that resolves there is
 * also the canonical guest spelling of the same file, which is how the
 * synthesized /proc files and magic links keep working for a guest that
 * reaches /proc under another name (a bound or pivot_root'd rootfs). */
int proc_zone_path(const char *host);

/* Strip the rootfs prefix from a host path in place (guest view of e.g. a
 * host /proc/.../fd/N readlink); non-rootfs paths pass through unchanged. */
void path_strip_rootfs(const struct Machine *m, char *path);
int  path_host_guest(const struct Machine *m, const char *host, char *guest_out);

/* Canonical guest path of an open guest dirfd (readlink /proc/self/fd/N, then
 * bind-reverse / rootfs-strip). Writes to `out` (>= PATH_MAX) and returns 0, or
 * a negative errno. Used by getdents64 to identify the directory being listed. */
int dirfd_guest_path(struct Machine *m, int dirfd, char *out);
/* The same for a descriptor that must name the mount now covering its
 * directory, not the one it was opened through (fchdir -- path.c). */
int dirfd_mount_path(struct Machine *m, int dirfd, char *out);
/* The guest path a descriptor was opened under, remembered by number for the
 * cases the host path cannot tell (path.c, "the name an open descriptor was
 * opened under"). note: just opened as `canon` (NULL forgets); dup: newfd is
 * a second name for oldfd; drop: the number is closed or replaced; get: the
 * remembered name when the mount table still maps it to `host_target`, the
 * descriptor's own host path -- 1 and canon_out (>= PATH_MAX), else 0. The
 * first three are fd_track_dup / fd_track_close's business (sys_file.c). */
void fdname_note(int fd, const char *canon);
void fdname_dup(int oldfd, int newfd);
void fdname_drop(int fd);
int  fdname_get(struct Machine *m, int fd, const char *host_target, char *canon_out);
/* The guest's cwd as the kernel has it -- the host cwd, mapped to the guest
 * view -- refreshing m->cwd; *deleted says the directory has been unlinked
 * (path.c, "the working directory is the host's"). The _locked form is for a
 * caller already holding the task lock. */
int cwd_current(struct Machine *m, char *canon_out, int *deleted);
int cwd_current_locked(struct Machine *m, char *canon_out, int *deleted);
/* The published copy of the cwd and the chroot root, under the task lock
 * (path.c). croot_get writes "/" when there is no chroot; croot_active says
 * whether there is one; cwd_publish_locked stores the copy and keeps the
 * registry's /proc/<pid>/cwd live, for a caller holding the lock. */
void cwd_get(struct Machine *m, char *out);
void cwd_publish_locked(struct Machine *m, const char *canon);
void croot_get(struct Machine *m, char *out);
int  croot_active(struct Machine *m);
void croot_set(struct Machine *m, const char *canon);

/* Map an fd's host path (as read from /proc/self/fd) to its guest path via the
 * same bind-reverse / rootfs-strip dirfd_guest_path uses, but without the
 * readlink — for callers that already hold the host path. When `via_bind` is
 * non-NULL it reports whether the path resolved through a -bind. Writes `out`
 * (>= PATH_MAX) and returns 0, or a negative errno. */
int host_fd_guest_path(struct Machine *m, const char *hostpath, char *out,
                       int *via_bind);

/* The passthrough /dev nodes special_host_path grants (getdents64 lists them,
 * since they have no physical dirent in rootfs/dev). dev_node_count is the entry
 * count; dev_node_get yields entry i's guest basename and the host path to stat
 * for its type/existence, or 0 if i is out of range. */
int dev_node_count(void);
int dev_node_get(int i, const char **name, const char **host);

/* If `hostpath` lies under a -bind host prefix (at a '/' boundary), return the
 * bind index and, when `guest_out` is non-NULL, write the guest-side path
 * (binds[i].guest + remainder); return -1 if no bind matches. Longest host
 * prefix wins, a rootfs inside the bound directory included: -1 for a path under
 * it. Used for reverse mapping (path.c) and the :ro check (sys_file). */
int bind_of_host(const struct Machine *m, const char *hostpath, char *guest_out);

/* Create the process-shared bind table. Called once in chroot_main() before any --bind
 * registration and before the first fork, so every guest process maps the same
 * table. On mmap failure it degrades to a private per-process table (runtime
 * mounts then stay process-local, but nothing crashes). */
void bindtab_init(void);

/* Move this process onto a private copy of the table (a faked CLONE_NEWNS):
 * its own fork children keep sharing the copy, the rest of the session keeps
 * the original. `alone`: no other guest thread runs in it. Degrades to staying
 * shared if there is no room for a copy. */
void bindtab_unshare(int alone);

/* tmpfs emulation (path.c): a mount(2) of type tmpfs is backed by a fresh
 * empty host directory bound at the mountpoint. tmpfs_dir_new creates one
 * (host_out >= PATH_MAX) and returns 0 or -errno; *hold is the caller's to
 * give back when the mount is in the table (tmpfs_unhold). One that is
 * unmounted goes when nobody uses it any more (path.c, "when a tmpfs goes"),
 * the others when the last process of the session is gone, which is known by a
 * lock that all of them hold ("how long a tmpfs lasts"): tmpfs_session_lock
 * (main, before the first fork) takes it; tmpfs_session_leave, the very last
 * thing a process does, gives it up and removes the directories if it was the
 * last to have it; tmpfs_session_forget is for a child that is no guest;
 * tmpfs_sweep_stale (main, at startup) removes what sessions killed before they
 * could do that left behind. */
int  tmpfs_dir_new(char *host_out, int *hold);
void tmpfs_session_lock(struct Machine *m);
void tmpfs_session_leave(void);
void tmpfs_session_forget(void);
void tmpfs_sweep_stale(void);

/* The host file `host` is about to be mounted: if it is in an emulated tmpfs,
 * *hold keeps that there until it is (-1: there is nothing to keep). `gen` is
 * tmpfs_gen() from before `host` was looked up; -EAGAIN if something was
 * unmounted since, for the caller to look it up again. tmpfs_unhold gives it
 * back, `unused` if no mount came of it. */
unsigned tmpfs_gen(void);
int  tmpfs_hold(const char *host, unsigned gen, int *hold);
void tmpfs_unhold(int hold, int unused);

/* Around whatever gives up a descriptor, the working directory or all that an
 * execve closes: if that was in a tmpfs unmounted before, it may go now.
 * tmpfs_letgone(tmpfs_letgo(...)) is to come in any case. It takes no lock of
 * the emulator's, and may take a while. One atomic load each where nothing is
 * waiting to go. */
#define TMPFS_LETGO_CWD (-1)
#define TMPFS_LETGO_ALL (-2)
int  tmpfs_letgo(int fd);
void tmpfs_letgone(int was);
/* A process was reaped that died without a word (proctab_reaped: memory
 * alone), and the looks that asks for: by the wait that reaped it, and by the
 * next ones that reap anything. */
void tmpfs_mute_death(void);
void tmpfs_settle(void);
/* A guest process that is in no registry: no tmpfs is removed from under it. */
void tmpfs_untracked(void);

/* Entropy for the emulator's own use (sys_misc.c), as opposed to the guest's
 * getrandom(2): getrandom(2) first, the host's random devices where there is
 * no such syscall. 0 on success, -1 when the host offers neither -- which is
 * a refusal to proceed, not a licence to make bytes up (elf.c's AT_RANDOM is
 * the guest libc's stack canary). */
int  host_random_bytes(void *buf, size_t len);

/* Runtime bind-table mutation, backing the guest mount(2)/umount2(2) handlers.
 * Arguments are already canonical (guest_canon) / resolved (host). Lock-free,
 * mirroring m->gtid's slot idiom. bind_add returns the slot index, or -ENOMEM
 * if the table is full. bind_remount flips a live bind's :ro flag; bind_remove
 * deactivates the highest-index live bind mounted at exactly guest_canon. Both
 * return 0 on success or -EINVAL when no bind is mounted at that point. (The `m`
 * parameter is vestigial — the table is shared, not per-Machine — but kept so
 * call sites read naturally.) */
int bind_add(struct Machine *m, const char *guest_canon, const char *host,
             unsigned hroot, int ro, int locked);
/* What to pass as bind_add's `hroot` for a source named by a guest path. */
unsigned path_host_root(struct Machine *m, const char *canon);
/* bind_remount answers -EPERM for clearing a locked read-only flag, bind_remove
 * -EINVAL for a locked mount (BIND_LOCK*), as the kernel does for a mount it
 * inherited from a more privileged namespace. */
int bind_remount(struct Machine *m, const char *guest_canon, int ro);
int bind_remove(struct Machine *m, const char *guest_canon);

/* Read side for consumers outside path.c. bind_ro reports whether live slot i is
 * a read-only mount (host_ro in sys_file.c); bind_locked its BIND_LOCK* bits.
 * bind_count is the high-water slot bound; bind_get snapshots live slot i's
 * guest/host/ro (put_mounts in sys_procfs.c) and returns 1, or 0 if the slot
 * is not live. bind_slot_of_canon is the resolver's own forward match asked
 * for the slot rather than the host path: the mount a canonical guest path
 * resolves through, -1 for the rootfs proper -- the identity linkat(2) needs
 * (a hard link may not cross mounts) and the mount a `mount --bind` source
 * inherits its flags from. */
int bind_ro(int i);
int bind_locked(int i);
int bind_count(void);
int bind_get(int i, char *guest_out, char *host_out, int *ro_out);
int bind_slot_of_canon(const char *canon);
/* Is this canonical guest path a mount point itself -- a --bind's, or one the
 * guest mounted -- and not just something in a mount? 1 with the host path of
 * the directory the name is in (`dir`, >= PATH_MAX): the mount a removal or a
 * rename of the name would write to is that one's. */
int path_mount_point(struct Machine *m, const char *canon, char *dir);

/* proctab.c: cross-process guest-PID registry in shared memory. Each guest
 * process publishes its NUL-joined argv, guest exe path, cwd, NUL-joined
 * environ and raw auxv block keyed by PID; readers synthesize
 * /proc/<pid>/{cmdline,environ,auxv}, resolve /proc/<pid>/{exe,cwd} to the
 * guest view, and recognize which numeric /proc entries are guest PIDs
 * (hiding host processes from the guest's view).
 * Backed by anonymous shared memory (per-invocation, fork-inherited) by default;
 * with rootfs_key != NULL (-shared-proc) the registry spans independent emulator
 * invocations of the same rootfs, backed diskless by a per-rootfs broker daemon
 * that serves a shared memfd over an abstract socket (proctab_open_broker),
 * falling back to a named file keyed by rootfs+uid where memfd/abstract sockets
 * are unavailable, then to the anonymous region. See proctab.c. */
#define PROCTAB_MAX      4096    /* max concurrent guest processes in the view */
#define PROCTAB_CMDLINE  2048    /* per-entry cmdline cap (truncated beyond) */
#define PROCTAB_ENVIRON  2048    /* per-entry environ cap (truncated beyond) */
#define PROCTAB_PATH     1024    /* per-entry exe/cwd path cap (truncated beyond) */
#define PROCTAB_AUXV      512    /* per-entry auxv cap (elf.c emits 320 bytes) */
#define PROCTAB_FOREIGN     5    /* per-entry non-guest host tasks: an interposer's
                                  * (proc_foreign_sample), and the emulator's own
                                  * tracer watchdog (ptracetab.c) and SIGCHLD
                                  * watcher (signal.c) */

/* One seqlock-consistent read of a registry entry's mutable payload. Byte
 * counts, not NUL-terminated (callers append a terminator where needed). */
struct ProcSnap {
    char cmd[PROCTAB_CMDLINE];   u32 cmd_len;
    char env[PROCTAB_ENVIRON];   u32 env_len;
    char auxv[PROCTAB_AUXV];     u32 auxv_len;
    char exe[PROCTAB_PATH];      u16 exe_len;
    char cwd[PROCTAB_PATH];      u16 cwd_len;
};

void proctab_init(const char *rootfs_key);                 /* once, in chroot_main() */
int  delay_env(const char *name);    /* a delay knob's value, ms (signal.c) */
void proctab_register(const char *cmd, u32 len,             /* ourselves: exec */
                      const char *exe, const char *cwd,
                      const char *env, u32 env_len,
                      const char *auxv, u32 auxv_len);
/* A fork child's entry (proctab.c, "a slot from the fork to the child"): its
 * slot is reserved, and all of the entry written, by the forking thread
 * before the fork -- by proctab_seed and the other proctab_*_seed --
 * and published under the child's pid by whichever of the two is first, the
 * parent before its fork returns to the guest or the child, `by` naming the
 * forking thread to it, before its first guest instruction. */
int  proctab_reserve(void);         /* before fork; -1 when the table is full */
void proctab_seed(int slot, const char *cmd, u32 len,
                  const char *exe, const char *cwd,
                  const char *env, u32 env_len,
                  const char *auxv, u32 auxv_len);
void proctab_release(int slot);     /* the fork failed */
void proctab_publish(int slot, s32 pid);    /* in the parent, after it */
void proctab_slot_adopt(int slot, s32 by);  /* in the child: that slot is now ours */
void proctab_unregister(void);      /* exit: the slot stays, a zombie's (proctab.c) */
void proctab_reaped(s32 pid);       /* its reaper's wait: the slot goes */
/* Is `pid` a guest process as a siginfo names one -- running, a zombie, or
 * one reaped lately -- and its real uid as the guest knows it?
 * Async-signal-safe (proctab.c). */
int  proctab_ident(s32 pid, u32 *ruid);
void proctab_ruid_set(u32 ruid);     /* our real uid moved (setuid & co.) */
/* What `pid`'s SIGCHLD disposition spares it of a child's notice, as it
 * published it (signal.c, sig_chldact_bits): 1 ignored, 2 SA_NOCLDSTOP; 0 for
 * one the registry does not know. Async-signal-safe. */
u8   proctab_chldact(s32 pid);
void proctab_chldact_set(u8 bits);
/* The real parent's view of a group stop the emulator runs (signal.c, "the
 * real parent's view"; proctab.c, ProcEnt.jc), the kernel's signal flags and
 * group_exit_code: */
#define JCW_CODE      0xffu    /* the stop signal, until a WUNTRACED wait takes it */
#define JCW_STOPPED   0x100u   /* SIGNAL_STOP_STOPPED: the group stop is complete */
#define JCW_CONTINUED 0x200u   /* SIGNAL_STOP_CONTINUED: not yet waited for */
#define JCW_MODEL     0x400u   /* the stop is the emulator's, not a host stop */
/* ...and the host reports that are the emulator's own (ProcEnt.jc_art): */
#define JCA_STOP_CHLD 1u       /* the host's CLD_STOPPED of our hand-over stop */
#define JCA_STOP_WAIT 2u       /* ...and its wait report, already given */
#define JCA_CONT_CHLD 4u       /* the host's CLD_CONTINUED of a wake of ours, */
#define JCA_CONT_WAIT 8u       /* ...and its wait report: never a kernel's */
#define JCA_DEATH_HELD 16u     /* the host's death notice of it is not its
                                * real parent's: its tracer had the death to
                                * collect first, and the notice the parent is
                                * owed comes as that is done (ptracetab.c, "a
                                * traced child's death") */
#define JCA_DEATH_FREE 32u     /* ...and is done: the death is the parent's */
#define JCA_DEATH_TOLD 64u     /* ...whose notice of it has gone, once */
void proctab_jc_set(u32 word, s32 parent);       /* ours, posted for `parent` */
int  proctab_jc_continued(s32 parent);           /* SIGCONT: 1 if it was stopped */
u32  proctab_jc_word(s32 pid);
int  proctab_jc_any(void);                       /* a child ever posted to us */
void proctab_jc_live_set(int live);              /* our emulated stop is in force */
int  proctab_jc_live(s32 pid);
/* The first child a wait comes to (ptrace.h, WaitPlace) that has such a report
 * for it, of those `seltype` and `selid` select: taken, or only looked at. */
int  proctab_jc_take(int seltype, s32 selid, int stops, int conts, int keep,
                     s32 *pid, int *kind, int *code);
void proctab_jc_art_set(u32 bits);
u32  proctab_jc_art(s32 pid);
void proctab_jc_art_clear(s32 pid, u32 bits);
void proctab_jc_art_mark(s32 pid, u32 bits);     /* a waker's, before its wake */
u32  proctab_jc_art_or(s32 pid, u32 bits);       /* ...the bits it had before */
void proctab_jc_hseen(s32 pid, int sig, int taken);  /* the parent's report */
int  proctab_jc_hstop(s32 pid, int *sig, int *taken); /* ...of this stop */
u32 *proctab_jc_peek_word(s32 pid);              /* the parent's answer, a futex */
u64  proctab_ctxsw(s32 pid);                     /* moves only while it runs */
/* Is `pid` a guest process that has exited and not been reaped -- one that
 * unregistered, or one killed outright, whose host task is a zombie? A
 * member of the registry all the same (proctab_has) -- kill(2), getpgid(2),
 * /proc/<pid> find it, as a kernel's do -- but no longer the cmdline,
 * environ, exe and the rest it published (proctab_get answers nothing). */
int  proctab_zombie(s32 pid);
/* ...or one whose main thread alone has, by exit(2) (sys_proc.c, leader_park):
 * a zombie leader, to whoever asks about that task -- /proc/<pid> and
 * /proc/<pid>/task/<pid> (path.c, "a main thread that has ended"), an attach
 * to it -- while the process lives on in its other threads? 0, or LEADER_END
 * and the exit code it ended with. _set is the owner's, about itself; _any
 * says whether there was ever one in the session, for a reader to skip the
 * rest by. */
#define LEADER_END 0x100
int  proctab_leader_ended(s32 pid);
void proctab_leader_ended_set(int code);
int  proctab_leader_any(void);
/* ...and one the host's /proc does not show: a hidepid /proc before 4.10
 * shows a task only to whoever may ptrace it, which nobody but
 * CAP_SYS_PTRACE may of a task with no mm. What it is told by in its place
 * (sys_procfs.c, "a zombie the host hides"): its comm, its parent, the
 * starttime it registered with and the CPU time it used, as its slot keeps
 * them (proctab_zombie_get). ARM64EMU_PROCFS_FORCE_HIDDEN_ZOMBIE makes every
 * guest zombie one (proctab_hide_forced). */
typedef struct ProcZombie {
    char comm[16];
    s32  ppid;
    u64  start;                  /* /proc/<pid>/stat starttime, ticks */
    u64  utime_us, stime_us;
} ProcZombie;
int  proctab_zombie_hidden(s32 pid);
int  proctab_zombie_get(s32 pid, ProcZombie *z);
int  proctab_hide_forced(void);
void proctab_comm_publish(void);                           /* exec, PR_SET_NAME */
void proctab_set_cwd(const char *cwd);                     /* chdir / fchdir */
/* Is this a guest PID -- a slot whose stored starttime still matches the live
 * process, so that a number a killed process left in the table and the host
 * handed to someone else is not admitted as one of the guest's. */
int  proctab_has(s32 pid);
int  proctab_cmdline(s32 pid, char *out, u32 *len);        /* guest cmdline */
int  proctab_get(s32 pid, struct ProcSnap *out);           /* full payload snap */
/* The kernel memfds sealed F_SEAL_FUTURE_WRITE on a host that has no such
 * seal (proctab.c, MfwTab; sys_misc.c): any at all, this one, and one more
 * (0, or -ENOMEM when no room can be swept free). */
int  proctab_fw_any(void);
int  proctab_fw_has(u64 dev, u64 ino);
int  proctab_fw_add(u64 dev, u64 ino);

/* Containment for the syscalls that name another task by id -- kill, tkill,
 * tgkill, rt_sigqueueinfo, the nice/scheduler family. Guest PIDs and TIDs ARE
 * host ones, so a raw id handed to the host addresses any process of the same
 * uid, inside the rootfs or not; these answer "is this host task one the guest
 * is allowed to see at all", the same question the /proc view answers when it
 * hides non-guest PIDs.
 *
 *   proctab_task_tgid  thread group of a host task (/proc/<tid>/status Tgid),
 *                      -1 if it is gone. Also how ptracetab.c attaches by tid.
 *   proctab_has_task   is `tid` a guest task: our own thread group always, a
 *                      registered guest PID, or a thread of one -- minus the
 *                      non-guest tasks that process published (an interposer's
 *                      own threads, which the guest is never shown).
 *   proctab_task_group ...and if it is, the guest process it belongs to (the
 *                      pid for a process, its tgid for a thread), else 0:
 *                      what /proc/<tid>/ is resolved by (path.c).
 *   proctab_slots      registry size, 0 when the table is unavailable, and
 *   proctab_pid_at     the live guest PID in one slot (0 = none, and 0 too for
 *                      a slot whose process is gone), so a caller
 *                      can walk the whole registry -- the process-group and
 *                      "every process" signal fan-outs do -- without a
 *                      4096-entry buffer of its own. */
s32  proctab_task_tgid(s32 tid);
int  proctab_has_task(s32 tid);
s32  proctab_task_group(s32 tid);
int  proctab_slots(void);
s32  proctab_pid_at(int slot);
s32  proctab_running_at(int slot);  /* ...and not one that is ending */
u64  proctab_census(int *born);     /* all of them, as one number to compare */
/* And for the ids the kernel REPORTS to the guest (a lock owner, a socket
 * peer, an fd's async owner): the number when it names a guest task, 0 for
 * one the guest cannot see -- pid_vnr's answer across a pid namespace.
 * `held` for a pid the kernel keeps a reference on (a peer, an owner), whose
 * number outlives the task. A process group is visible when a guest process
 * leads or belongs to it, or it is this process's own. */
s32  proctab_pid_view(s32 pid, int held);
int  proctab_pgrp_visible(s32 pgid);

/* Id maps of a faked user namespace, kept in the registry rather than in the
 * owner's Machine because the standard setup has the PARENT write the child's
 * maps -- and one emulator process cannot reach another's Machine. sys_procfs.c
 * serves /proc/<pid>/{uid_map,gid_map,setgroups} from here when the namespace
 * was recorded (proctab_userns), and from its own Machine otherwise. */
#define PT_IDMAP_UID 0
#define PT_IDMAP_GID 1
void proctab_userns_fresh(s32 pid);            /* unshare(CLONE_NEWUSER) */
void proctab_userns_seed(int slot, int fresh); /* pre-fork, into a reservation */
int  proctab_userns(s32 pid);                  /* has one recorded here? */
/* All four return 1 when the registry answered, 0 to fall back to Machine
 * state. A map is its extents (IDMAP_EXTENTS of room at `out`), already
 * validated by the caller; setgroups is the "deny" latch. */
int  proctab_idmap_read(s32 pid, int kind, IdExtent *out, u32 *n);
int  proctab_idmap_write(s32 pid, int kind, const IdExtent *ext, u32 n, int *err);
int  proctab_setgroups_read(s32 pid, int *deny);
int  proctab_setgroups_write(s32 pid, int deny, int *err);

/* Guest seccomp state, in the registry for the same reason: /proc/<pid>/status
 * Seccomp:/Seccomp_filters: is readable for any process, and a guest filter
 * lives in its own Machine (sys_seccomp.c evaluates it, the host never sees
 * it). Only the owner writes. _get returns 1 if the registry knows the pid --
 * mode 0 is the real answer "no seccomp", not "unknown". */
/* ProcMem (mmu.h) is what a guest process publishes about its address space
 * for the others to read. */
void proctab_mem_publish(const ProcMem *pm);          /* the owner, on change */
void proctab_mem_seed(int slot, const ProcMem *pm);   /* pre-fork, as seccomp */
int  proctab_mem_get(s32 pid, ProcMem *out);          /* a reader; 0 = unknown */
/* The image generation (proctab.c): each exec counts one more before it
 * registers (elf.c), and the registration publishes it with the starttime,
 * the pair a /proc/<pid>/mem descriptor knows its address space by. */
void proctab_image_new(void);
u32  proctab_image_gen(void);
int  proctab_image_of(s32 pid, u64 *start, u32 *image);   /* 0: not a live one */

/* The rusage layout the *kernel* fills, which is not always the libc's: a
 * 32-bit host built with 64-bit time_t (-D_TIME_BITS=64 here, and 32-bit musl
 * unconditionally) has 64-bit timevals in its struct rusage, and its
 * wait4/getrusage wrappers convert on the way out. A raw syscall gets no such
 * conversion -- the kernel's rusage always carries __kernel_old_timeval, a pair
 * of longs -- so a raw wait decodes this instead: waitid, whose fifth argument
 * no libc exposes (sys_proc.c), and the capture handler's reap of a child the
 * guest has reaped at its death (signal.c). On LP64 it is the same 144 bytes
 * the libc struct has, which is why reading the wrong one is an ILP32-only
 * bug: it surfaced as a *sometimes* absurd guest rusage, since a small
 * tv_usec landing in the high half of a 64-bit tv_sec still looks plausible. */
typedef struct {
    long utime_sec, utime_usec, stime_sec, stime_usec;
    long maxrss, ixrss, idrss, isrss, minflt, majflt, nswap, inblock, oublock,
         msgsnd, msgrcv, nsignals, nvcsw, nivcsw;
} KRusage;

/* What the emulator's own reaped children (the broker spawn's middle child,
 * the SA_NOCLDWAIT probe's child on a host that leaves it to be reaped, and
 * each child of the guest's that a kernel would have reaped at its death but
 * the emulator had to: sig_chld_reap_emulated) cost this process, taken back
 * out of RUSAGE_CHILDREN (proctab.c):
 *   proctab_helper_charge     record one such child's usage, from its reap;
 *                             async-signal-safe (the capture handler reaps)
 *   proctab_helper_charge_k   the same, from a raw wait's kernel rusage
 *   proctab_children_adjust   subtract it from a host RUSAGE_CHILDREN figure
 *                             and bound the CPU time by the guest's own reaps
 *                             (children_cpu_window); 0 when nothing was ever
 *                             charged (figure exact)
 *   proctab_ctime_republish   publish the net children's CPU time to our
 *                             registry slot, for another process's reader of
 *                             our /proc/<pid>/stat; a no-op until something
 *                             was charged, so a reap costs nothing extra
 *   proctab_ctime_get         that publication, 1 when there is one */
struct rusage;
void proctab_helper_charge(const struct rusage *ru);
void proctab_helper_charge_k(const KRusage *k);
/* What clonekids_dead_untold is to clone children, of the children whose
 * notice is SIGCHLD, from entry `i` on: the next one dead that no SIGCHLD of
 * the guest's accounts for, marked as accounted for -- `owed`, by one about to
 * be sent for it, else by one the guest is getting -- its death in `x` and
 * `ru`; where to go on from, 0 for none left. And a host SIGCHLD for the
 * death of `pid`: 1 and marked likewise, or 0 for a second, one having been
 * sent for it so. Async-signal-safe (sys_proc.c). */
int  clonekid_chld_next(int i, int owed, siginfo_t *x, KRusage *ru);
int  clonekid_chld_claim(s32 pid);
int  proctab_children_adjust(struct rusage *ru);
/* The guest's own reaped children as the waits that reaped them reported
 * each (sys_proc.c): their CPU time summed in microseconds, and how many. */
void children_cpu_window(s64 *ut_us, s64 *st_us, s64 *n);
void proctab_ctime_republish(void);
int  proctab_ctime_get(s32 pid, s64 *ut_us, s64 *st_us);
/* Forget the registry slot a fork child inherits: it is its parent's. */
void proctab_fork_child(void);

void proctab_seccomp_set(u8 mode, u32 nfilters);
void proctab_seccomp_seed(int slot, u8 mode, u32 nfilters); /* pre-fork */
int  proctab_seccomp_get(s32 pid, u8 *mode, u32 *nfilters);

/* A task's blocked set for other tasks' /proc views (proctab.c, "blocked
 * sets"): a thread's place, taken as it starts and given back as it ends;
 * what one publishes goes through guest_sigmask_set (thread.h). */
void proctab_sigblk_thread(s32 tid);
void proctab_sigblk_thread_exit(s32 tid);
int  proctab_sigblk_get(s32 tgid, s32 tid, u64 *mask);   /* 1 = known */

/* personality(2) for other processes' /proc (proctab.c, REQ_PERS): the main
 * thread's value and the base every other thread holds, in the registry; a
 * thread holding anything else, in the broker. */
void proctab_pers_main(u32 pers);
void proctab_pers_seed(int slot, u32 pers);                 /* pre-fork */
u32  proctab_pers_npub(void);
void proctab_pers_npub_adj(int delta);
int  persbroker_put(struct Machine *m, s32 tid, u32 pers);
void persbroker_del(struct Machine *m, s32 tid);
void persbroker_clear(struct Machine *m);
int  proctab_pers_get(struct Machine *m, s32 pid, s32 tid, u32 *out);

/* The owner's non-guest host tasks (proc_foreign_sample), in the registry for
 * the same reason: another process has to strike them out of what the guest
 * sees of this one, and it cannot reach its Machine. Only the owner writes. */
void proctab_foreign_publish(const s32 *tids, int n);
int  proctab_foreign_tasks(s32 pid, s32 *out, int max);     /* count written */

/* The siginfo inbox of every registered process, for a host that cannot
 * carry a siginfo from one process to another as it was given (signal.c,
 * "the siginfo carrier"): the sender posts the siginfo into the receiver's
 * entry and sends only an SI_QUEUE naming the slot, which every host passes
 * on; the receiver takes the slot back when the signal comes off its queue.
 *   proctab_carry_post    claim a slot of `tgid`'s inbox and fill it; 0 and
 *                         the slot and nonce to name, or -1 (no entry, a full
 *                         inbox: the caller sends what the host can carry)
 *   proctab_carry_cancel  the send failed: give the slot back
 *   proctab_carry_take    the slot one of our signals names, if it is still
 *                         posted with that nonce, for that host number and of
 *                         that kind (`jc`: 1 a job-control carrier only, 0 any
 *                         other, -1 either); 1 = taken. Async-signal-safe. */
#define PROCTAB_CARRY 64          /* per-entry inbox slots: the token's low 6 bits */
typedef struct {
    s64 value;                    /* the sender's sigval, the guest's full width */
    s64 posted_ms;                /* CLOCK_MONOTONIC at the post (stale guard) */
    s64 idle_ms;                  /* when a sender first saw that post undelivered */
    u32 word;                     /* nonce << 2 | state: 0 free, 1 being filled,
                                   * 2 posted, 3 taking -- one word, so every CAS
                                   * names the post it means */
    u32 idle_word;                /* the post idle_ms was seen for (0: none) */
    s32 tid;                      /* aimed at this thread; 0 = the process */
    s32 hsig;                     /* the host number it was sent on */
    s32 signo;                    /* the guest number it stands for */
    s32 code, err, pid;           /* the sender's siginfo */
    u32 uid;
    s32 jc;                       /* a job-control carrier (sig_send_jc) */
} SigCarry;
int  proctab_carry_post(s32 tgid, const SigCarry *in, u32 *slot, u32 *nonce);
void proctab_carry_cancel(s32 tgid, u32 slot, u32 nonce);
int  proctab_carry_take(u32 slot, u32 nonce, int hsig, int jc, SigCarry *out);

/* proctab.c: System V shared-memory broker (client side). The unified IPC
 * daemon (an extension of the proctab broker) is the authoritative registry:
 * it owns every segment's backing fd (an anonymous memfd, or a file in a
 * writable dir when memfd_create is unavailable) and hands it out over
 * SCM_RIGHTS. A client holds no persistent segment fd — it maps the fd it is
 * handed and closes it — so nothing leaks into the guest fd space (host fd ==
 * guest fd here). This needs no host shmget/shmat and no /dev/shm, so it works
 * under Android SELinux/seccomp. sys_ipc.c drives these; see proctab.c. */
struct ShmStat {              /* shmctl STAT/INFO payload, host-native fields */
    s32 key;                  /* shm_perm.key (IPC_STAT / SHM_STAT) */
    u64 size, nattch;
    u32 mode, uid, gid, cuid, cgid;
    s32 cpid, lpid;
    s64 atime, dtime, ctime;
    s32 info_used;            /* SHM_INFO: used_ids */
    u64 info_tot;             /* SHM_INFO: total pages */
};
/* shmget: find-or-create the segment for key/size/shmflg; shmid (>0) or -errno. */
s32  shmbroker_get(struct Machine *m, s32 key, u64 size, s32 shmflg);
/* shmat: hand back a mappable host fd for shmid (caller mmaps then closes it
 * with broker_fd_close: it is held against fork until then) and increment
 * nattch; fills *size_out. Returns the fd (>=0) or -errno. */
int  shmbroker_at(struct Machine *m, s32 shmid, int readonly, u64 *size_out,
                  int *locked_out);
void broker_fd_close(int fd);
/* Decrement nattch for one attachment of shmid (shmdt / detach on exec+exit). */
void shmbroker_dt(struct Machine *m, s32 shmid);
/* Increment nattch for one inherited attachment of shmid (fork child). */
void shmbroker_fork(struct Machine *m, s32 shmid);
/* shmctl: cmd IPC_STAT (fills *st), IPC_SET (reads mode/uid/gid from *st),
 * IPC_RMID. Returns 0 or -errno. */
s32  shmbroker_ctl(struct Machine *m, s32 shmid, int cmd, struct ShmStat *st);

/* memfd_create fallback tier (sys_misc.c): the broker daemon holds each
 * backing file's seal state keyed by (dev,ino), plus a dup of the backing fd
 * that pins the inode against number reuse. reg sends the fd (SCM_RIGHTS)
 * with the initial seal mask and guest-visible name; lookup answers the
 * current seals (or -ENOENT) and, when name_out is non-NULL, copies the name
 * (MFD_NAME_MAX bytes); addseals enforces F_SEAL_SEAL (EPERM) and the
 * no-writable-shared-mappings precondition of F_SEAL_WRITE (EBUSY); mapadj
 * tracks this process's writable MAP_SHARED mapping count for that check. */
#define MFD_NAME_MAX 80
int  mfdbroker_reg(struct Machine *m, int fd, u32 seals0, const char *name);
s32  mfdbroker_lookup(struct Machine *m, u64 dev, u64 ino, char *name_out);
s32  mfdbroker_addseals(struct Machine *m, u64 dev, u64 ino, u32 mask);
/* The mode of a memfd whose host refuses to hold one (Android denies an app
 * every mode change on a memfd). Read: the mode, or negative when none was
 * ever set. Set: registers the fd on first use so a native memfd, which the
 * file-backed tier never registered, gets an entry. */
s32  mfdbroker_mode_get(struct Machine *m, u64 dev, u64 ino);
s32  mfdbroker_mode_set(struct Machine *m, int fd, u32 mode);
void mfdbroker_mapadj(struct Machine *m, u64 dev, u64 ino, int delta);

/* System V semaphores and message queues live entirely in the broker daemon:
 * every operation below is one request/response exchange; the blocking ones
 * (semop, msgsnd, msgrcv) park their connection in the daemon until granted,
 * timed out or interrupted by a deliverable guest signal. sys_ipc.c drives
 * these; see the client section at the end of proctab.c. */
struct SemStat {              /* semctl STAT/INFO payload, host-native fields */
    s32 key;
    u64 nsems;
    u32 mode, uid, gid, cuid, cgid;
    s64 otime, ctime;
    s32 info_used;            /* SEM_INFO: existing sets */
    u64 info_tot;             /* SEM_INFO: existing semaphores over all sets */
};
struct MsgStat {              /* msgctl STAT/INFO payload, host-native fields */
    s32 key;
    u64 qbytes, qnum, cbytes;
    u32 mode, uid, gid, cuid, cgid;
    s32 lspid, lrpid;
    s64 stime, rtime, ctime;
    s32 info_used;            /* MSG_INFO: existing queues */
    u64 info_tot;             /* MSG_INFO: messages over all queues */
    u64 info_bytes;           /* MSG_INFO: bytes over all queues */
};
/* semget: find-or-create the set for key/nsems/semflg; semid (>0) or -errno. */
s32  sembroker_get(struct Machine *m, s32 key, u64 nsems, s32 semflg);
/* semop/semtimedop: `sops` is the guest sembuf vector (nsops * 6 bytes,
 * GSembuf layout — void here because machine.h stays guest_abi-free);
 * timeout_ns relative, -1 = untimed. Blocks; -EINTR on a deliverable guest
 * signal (sem ops are never restarted). Sets m->sem_undo_used on SEM_UNDO. */
s32  sembroker_op(struct Machine *m, s32 semid, const void *sops, u32 nsops,
                  s64 timeout_ns);
/* semctl for everything except GETALL/SETALL: `semnum`/`val` as the cmd needs;
 * STAT cmds fill *st, IPC_SET reads mode/uid/gid from *st, SEM_INFO/IPC_INFO
 * fill the info fields and return the max index (-1 = none). */
s32  sembroker_ctl(struct Machine *m, s32 semid, s32 semnum, s32 cmd, s32 val,
                   struct SemStat *st);
/* semctl GETALL: fills up to `cap` u16 values; returns nsems or -errno. */
s32  sembroker_getall(struct Machine *m, s32 semid, u16 *vals, u32 cap);
/* semctl SETALL: writes all nsems values. Returns 0 or -errno. */
s32  sembroker_setall(struct Machine *m, s32 semid, const u16 *vals, u32 nsems);
/* The set's nsems with no permission check (sizes a SETALL copy). */
s32  sembroker_nsems(struct Machine *m, s32 semid);
/* Process exit: apply this pid's SEM_UNDO adjustments (no-op unless
 * m->sem_undo_used). Not called on execve — undo lists survive exec. */
void sembroker_exit(struct Machine *m);
/* msgget: find-or-create the queue for key/msgflg; msqid (>0) or -errno. */
s32  msgbroker_get(struct Machine *m, s32 key, s32 msgflg);
/* msgsnd: enqueue (blocking when full unless IPC_NOWAIT). 0 or -errno. */
s32  msgbroker_snd(struct Machine *m, s32 msqid, s64 mtype, const void *data,
                   u64 sz, s32 msgflg);
/* msgrcv: dequeue per msgtyp/msgflg into buf (<= sz bytes); *mtype_out gets
 * the message type. Returns the byte count or -errno. */
s64  msgbroker_rcv(struct Machine *m, s32 msqid, s64 msgtyp, void *buf, u64 sz,
                   s32 msgflg, s64 *mtype_out);
/* msgctl: STAT cmds fill *st; IPC_SET reads mode/uid/gid/qbytes from *st;
 * MSG_INFO/IPC_INFO fill the info fields and return the max index. */
s32  msgbroker_ctl(struct Machine *m, s32 msqid, s32 cmd, struct MsgStat *st);
/* Fork child: reset sem_undo_used (a fresh pid holds no adjustments). */
void ipc_fork_child(struct Machine *m);

/* Robust futexes (sys_proc.c): the dying thread's list, or every thread's
 * when the group dies at once (exit_group, a fatal signal). */
void robust_list_exit_self(CPU *c);
void robust_list_exit_group(CPU *c);
/* The guest thread registry (sys_proc.c): every live guest thread of this
 * process by tid, with its personality. thr_reg_pers answers 0 for a tid it
 * does not hold. A fork child starts over with its one thread. A thread on
 * its way out leaves it with thr_reg_leave, which keeps it in sight of a
 * sibling's fork until the host has no such task any more. */
void thr_reg_add(s32 tid, u32 pers);
void thr_reg_leave(s32 tid);
void thr_reg_set_pers(s32 tid, u32 pers);
int  thr_reg_pers(s32 tid, u32 *pers);
void thr_fork_child(void);
/* personality(2) (sys_proc.c): the value a process started from the host
 * begins with; the calling thread taking a new one (registry, host, and
 * other processes' /proc all told); and a thread taking back what it
 * published of its own before it goes. */
u32  pers_initial(void);
void pers_adopt(struct Machine *m, u32 pers);
void pers_unpublish_self(struct Machine *m);
/* vfork (sys_proc.c): a vfork child hands its parent the bytes it wrote and
 * releases it -- at its exec, its exit, its death by a signal. A no-op in any
 * other process. */
void vfork_child_flush(CPU *c);
void vfork_fork_child(void);
/* signal.c: an unblocked default-terminate signal at SIG_DFL is queued -- the
 * one kind of signal a killable wait (the vfork parent's) ends for. */
int  sig_pending_fatal(struct Machine *m);   /* the signal, or 0 */
/* execve's de_thread (signal.c): a parked thread's host mask, and the pending
 * signals of the threads it dismantles handed to the main thread. */
void sig_park_mask(struct Machine *m);
void sig_quiet_mask(void);
void sig_handover_give(int all);
/* A thread's signals as it goes (thread exit, a main thread parking as the
 * zombie leader): everything blocked, and what its capture ring holds that
 * was sent to the process handed back for another thread to take -- the
 * kernel's exit_signals (signal.c, sig_retarget). */
void sig_thread_exit(void);
void sig_handover_take(void);
void sig_leader_takeover(void);
/* sys_proc.c: another thread's execve is dismantling this thread group. */
int  dethread_callout(struct Machine *m);

#endif /* A64_MACHINE_H */
