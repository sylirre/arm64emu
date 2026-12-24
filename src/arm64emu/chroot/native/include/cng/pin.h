/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* A host path, pinned for one syscall.
 *
 * The walk (cng_resolve) turns a guest name into a host path by reading the
 * tree component by component, and the syscall was then re-issued on that
 * string — which the kernel resolves again, from scratch, following whatever
 * it finds. Between the two, the tree is the guest's to change: a directory
 * on the way replaced by an absolute symlink is followed from the HOST root by
 * the second resolution, and the call lands outside the rootfs. Every
 * path-bearing syscall had that window, and it is the classic time-of-check
 * to time-of-use of a string-based translator (proot has it too).
 *
 * So no host path is handed to the kernel as a string any more. It is split
 * into the directory it is in and the last component; the directory is opened
 * O_PATH and held for the call, verified to be the directory the walk named;
 * and the syscall is made against that descriptor with the last component as
 * a plain name and the NOFOLLOW flag of its family set. A descriptor is an
 * inode, not a name: nothing the guest renames or replaces afterwards moves
 * it. The last component is safe because the walk followed everything that
 * was to be followed — an absolute host path from it never names a symlink
 * the kernel should still follow — so NOFOLLOW changes nothing for a tree at
 * rest and refuses exactly a link that appeared in the race. Where a family
 * has no NOFOLLOW (access, chmod on older kernels, truncate, statfs, chdir,
 * the non-at xattr calls, inotify, an AF_UNIX connect) or where the kernel
 * follows regardless (a trailing slash), the last component is pinned too
 * (cng_pin_leaf), checked not to be a symlink, and the call is made through
 * its own fd link — which resolves to that inode and nothing further.
 *
 * Verifying the directory: the kernel's own name for what was opened
 * (readlink of the fd link) is compared with the path asked for — the rootfs
 * and bind prefixes are stored the way the kernel spells them (canon_host_root
 * in path.c), and everything below them is the walk's canonical, symlink-free
 * form, so the two agree unless a link was followed on the way. When they do
 * not agree the directory is walked from its prefix descriptor by descriptor,
 * each component opened O_NOFOLLOW, which is the authority: a name can differ
 * in spelling and still be the right directory (a case-insensitive
 * filesystem answers the stored case, and a bind of /sdcard is one), and a
 * link met on that walk is the race, refused with ELOOP as RESOLVE_NO_SYMLINKS
 * refuses it.
 *
 * Not pinned, and handed over whole: a relative name against the caller's
 * own dirfd (already a descriptor: the last-component NOFOLLOW is all it
 * needs), an empty name (AT_EMPTY_PATH), anything under the host's /proc (a
 * zone the guest cannot put a symlink in, and whose magic links are meant to
 * be followed), a /dev whitelist node itself (a host object, possibly a
 * symlink of the host's own), and "/".
 *
 * A pin is a descriptor or two in the guest's own table, where the kernel
 * needs none, and the table can be full: every call on a name was then EMFILE,
 * chmod and rename among them, and the last free number could not be opened
 * into, the directory having it. So a pin that finds no room is held by a
 * process made for it (pin.c, "a full table"), whose copy of the table has
 * some, and is reached through that one's /proc/<pid>/fd link: the same
 * inodes, held as firmly, at the price of a fork -- paid only there. */
#ifndef CNG_PIN_H
#define CNG_PIN_H

#include <stddef.h>

#include "cng/path.h"

struct cng_pin_hold;

struct cng_pin {
    int dfd;      /* the directory the name is against; CNG_AT_FDCWD where the
                   * pin is held elsewhere, and `name` is then the whole way:
                   * "/proc/<pid>/fd/<n>/<leaf>", O_NOFOLLOW's to use and not
                   * RESOLVE_NO_SYMLINKS' */
    int own;      /* dfd was opened here; cng_unpin closes it */
    int pinned;   /* `name` is one component against dfd: NOFOLLOW applies */
    int want_dir; /* the name asked for a directory (a trailing slash) */
    int leaf;     /* an O_PATH descriptor on the leaf (cng_pin_leaf), or -1:
                   * none yet, or one held elsewhere */
    int here;     /* the caller wants the descriptors themselves */
    struct cng_pin_hold *hold; /* the process that holds them, or 0 */
    const char *name;
    char link[32]; /* "/proc/self/fd/<leaf>" once the leaf is pinned, or the
                    * other process's */
    char buf[CNG_PATH_MAX];
};

/* Prepare (dirfd, path) for a syscall. 0, or the error the kernel would have
 * given for the directory (ENOENT, ENOTDIR, EACCES, ELOOP; EACCES too where
 * nothing can be verified, on a host with no /proc). Always pair with
 * cng_unpin, whatever the answer. */
long cng_pin_at(int dirfd, const char *path, struct cng_pin *p);
/* The same for a caller that needs the pin's descriptors in its own table: a
 * full one is EMFILE. */
long cng_pin_at_here(int dirfd, const char *path, struct cng_pin *p);
/* ...and for a call that returns a descriptor. The kernel takes its number
 * before it looks at the name, so a full table is EMFILE here too -- and where
 * the call itself then answers EMFILE, the pin may have had the last number:
 * it is made again with the pin held elsewhere from the start. */
long cng_pin_at_open(int dirfd, const char *path, struct cng_pin *p);
long cng_pin_at_held(int dirfd, const char *path, struct cng_pin *p);

/* Pin the last component too: p->leaf and p->link. `need_dir` asks for a
 * directory (ENOTDIR otherwise). A symlink there is ELOOP — the walk saw none,
 * so one is the race. 0 or -errno. */
long cng_pin_leaf(struct cng_pin *p, int need_dir);

/* "/proc/self/fd/<dfd>/<name>" — the pinned pair as one string, for the
 * path-only syscalls that never follow their last component. 0/-1. */
int cng_pin_spell(const struct cng_pin *p, char *out, size_t sz);

void cng_unpin(struct cng_pin *p);

/* A fork child's descriptors are its parent's, and what the tier has open for
 * a call another thread is making is none of the parent's. Two things keep
 * such a descriptor from the child. A path call served in the SIGSYS handler,
 * which is over soon, runs inside a window (cng_fdwin_enter/leave) that a fork
 * waits for the end of, a tenth of a second at most; a window that opens
 * meanwhile waits for the fork. A descriptor held for as long as a call blocks,
 * the pin of a FIFO's open or a semop's connection to the broker, is on a list
 * (cng_ownfd_add/del) that the child closes from. */
void cng_fdwin_enter(void);
void cng_fdwin_leave(void);
void cng_ownfd_add(int fd);
void cng_ownfd_del(int fd);
/* Around the fork: on the forking thread, then on either side of it. */
void cng_fdwin_fork_begin(void);
void cng_fdwin_fork_end(int child);

/* The directory the resolver's optimistic route opened (dispatch.c), kept
 * for the pin of the same call: one per thread, in its scratch slot
 * (sigsys.c, which has the whole story). cng_stash_put takes `fd` over, and
 * closes it where it cannot be kept; cng_stash_take hands it back when `dir`
 * (`len` bytes) is the directory it is on, and answers -1 otherwise;
 * cng_stash_drop closes this thread's at the end of every dispatch, and
 * cng_stash_drop_all every thread's, for an exec. A directory name longer
 * than CNG_STASH_DIR - 1 is not kept. */
#define CNG_STASH_DIR 1024
void cng_stash_put(int fd, const char *dir, size_t len);
int cng_stash_take(const char *dir, size_t len);
void cng_stash_drop(void);
void cng_stash_drop_all(void);

/* A descriptor a call made for the guest while descriptors of ours were open
 * (a pin's directory and leaf, a lock, a lent inode), moved to the number its
 * kernel would have given it. Each of ours took the lowest number free when
 * it was opened, so the guest's landed above them: one or two higher than the
 * lowest free number the kernel hands out, and a program that closes its
 * standard input and opens a file to stand in for it read from a descriptor
 * nothing had opened. The lowest of ours below `fd` is the number it would
 * have had, nothing else being able to take it meanwhile, and dup3 puts the
 * guest's file there in one step no thread of the guest can see half done.
 * `ours` are the candidates (null or -1 for none); the one replaced is set to
 * -1, or with `keep` to where it was moved first (F_DUPFD_CLOEXEC above
 * `fd`) for a caller that still needs it. `cloexec` is the guest's own
 * O_CLOEXEC. Returns the number the guest's descriptor ends up at: `fd`
 * itself where none of ours is below it, or where the move could not be
 * made -- a number off, never a file lost. */
long cng_fd_lower(long fd, int *const *ours, int n, int cloexec, int keep);

/* The dirfd-free conveniences: one syscall on a host path, race-free. Each
 * answers what the syscall answers. The atflags of the stat forms and the
 * flags of the open and the rename are the caller's; the NOFOLLOW is added
 * here. */
long cng_pin_open(const char *host, long flags, long mode);
long cng_pin_fstatat(const char *host, void *st, int atflags);
long cng_pin_statx(const char *host, int atflags, unsigned mask, void *sx);
long cng_pin_readlink(const char *host, char *buf, size_t n);
long cng_pin_symlink(const char *target, const char *host);
long cng_pin_rename(const char *from, const char *to, unsigned flags);
long cng_pin_unlink(const char *host, int flags);
long cng_pin_mkdir(const char *host, int mode);

/* Fake root's DAC bypass, lent rather than had (see dac_bypass in dispatch.c).
 * What a call needs of the owner bits on the way to its name, spelled as the
 * mode spells them: search (0100) on every directory it passes through, which
 * is always asked; `parent` on the directory the name is in, or `parent_new`
 * there when the name does not exist yet; and `leaf` on the name itself, when
 * that is a regular file or a directory — a directory only, with `leaf_dir`. */
struct cng_dac_need {
    unsigned parent, parent_new, leaf;
    int leaf_dir;
};

/* The first inode on the way to `host` that the real uid owns and whose owner
 * bits lack what `need` asks of it: an O_PATH descriptor on it (the caller's
 * to close), with its mode in *mode and the missing bits in *lack. -1 where
 * nothing on the way is short of them, and the refusal was someone else's to
 * make. An absolute `host` is walked from the mount prefix it lies under (the
 * rootfs, a bind's source), a relative one from `dirfd`, each component opened
 * O_NOFOLLOW — the walk only ever reaches what the kernel would, and never
 * leaves the view. The host's /proc is never lent anything. */
int cng_pin_dac_find(int dirfd, const char *host,
                     const struct cng_dac_need *need, unsigned *mode,
                     unsigned *lack);

/* One inode's owner bits, lent and given back. `lend` sets the mode of what
 * `fd` (from cng_pin_dac_find) holds to `lent`, through its own fd link: 0, or
 * -errno with the fd closed. `restore` puts `orig` back — unless the mode is no
 * longer the one lent, which means someone changed it meanwhile and theirs is
 * the newer word — and closes the fd. Both modes are the 07777 bits. */
long cng_pin_dac_lend(int fd, unsigned lent);
void cng_pin_dac_restore(int fd, unsigned orig, unsigned lent);

#endif /* CNG_PIN_H */
