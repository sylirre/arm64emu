/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* The rootfs, held: a descriptor of the rootfs's directory kept open for the
 * session, at one fixed number, that host paths under the rootfs are named
 * against -- and beside it, the directories of the process's bound pathname
 * sockets.
 *
 * The native tier hands the host whole paths: a guest's "/usr/lib/libc.so"
 * is "<rootfs>/usr/lib/libc.so" to the kernel, and each lookup the resolver
 * makes walks the rootfs's own host path again before it reaches anything
 * the guest named -- on Android "/data/data/com.termux/files/usr/var/lib/
 * proot-distro/installed-rootfs/debian", nine components, an SELinux check
 * each, ahead of the first of the guest's own. Named against the held
 * directory (the resolver's walk, its look at a path's directory, the pin's
 * and the descriptor walk's opens), the guest's components are all the
 * kernel walks.
 *
 * The number is fixed for the session, because the seccomp filter traps the
 * descriptor calls on it (close, dup, dup3, fcntl, close_range): the top of
 * the guest's descriptor range, just below the refreshable /proc files'
 * (procfs.h), where the soft RLIMIT_NOFILE is 4096 or less, and 1024 above
 * that -- a descriptor table grows to the highest number open, and a fork
 * copies it. To the guest it is a descriptor that is not open: those calls
 * answer EBADF, as does a path call that names it as the directory of a
 * relative name, and fchdir; /proc/<pid>/fd and fdinfo neither list it nor
 * resolve it, for this process or another (the registry carries each
 * process's numbers, procreg.h); the emulated exec keeps it. What else a
 * descriptor is asked, an O_PATH one answers EBADF to by itself (read, write,
 * mmap, getdents) -- all but fstat, an SCM_RIGHTS record and another
 * process's pidfd_getfd, which the filter lets through and which would find
 * the rootfs's directory; a guest has no way to learn the number to ask them
 * with. A guest that asks for the number itself -- a dup3 onto it -- gets
 * it: the rootfs is given up for the process (and the children it forks
 * after), which names whole paths from then on. A guest with that many
 * descriptors open meets the one cost the number has: the next one it gets
 * is one higher than the kernel would have given.
 *
 * The bindings' directories (unixsock.c: a binding's address names its
 * directory by descriptor, "/proc/<pid>/fd/<n>/<name>", which is kept open
 * for the binding's life, so that no other binding of the process is
 * spelled the same while it lasts) are held in the band of HELD_BAND numbers
 * just below the rootfs's, which the filter traps with it: the same
 * descriptor the guest does not have, its /proc/<pid>/fd and fdinfo entries
 * included, past an exec too (an fstat, which the filter lets through, finds
 * the directory the guest bound in, one it has a name for; the number,
 * unlike the rootfs's, can be learnt from an address). What reads the
 * address back is the monitor (unixsock.c, "what a bound pathname socket
 * reads back as"): the binder's record, or in any other process of the
 * registry the registry's names (procreg.h), give what the guest bound, and
 * only a reader of another registry -- whose view hides the binder's
 * /proc/<pid> anyway -- resolves the address through the link, which the
 * monitor reads in the host's /proc. The number is in the address the kernel
 * stores, so it never moves: one the guest takes (a dup3 onto it) is given
 * up instead, its record told -- the name stays, being still what the socket
 * was bound as -- and a reader without the name whose registry has the
 * binder then leaves the address as the kernel spelled it rather than read
 * whatever the guest put there. A full band leaves a binding's directory
 * where it was opened, an ordinary descriptor of the guest's, as before, and
 * its name out of the registry, since its number may spell another binding
 * in time.
 *
 * The range is there whatever the rootfs: for the identity root, for one
 * whose number was taken already, and under ARM64EMU_ROOTFD_OFF, which names
 * every path whole as before (the emulator tier's knob of the same name),
 * the rootfs is not held and the bindings are. Only a soft limit too low to
 * leave three numbers below it has no range. */
#ifndef CNG_HELD_H
#define CNG_HELD_H

#include "cng/rt.h"

/* The top of the range the filter traps, the rootfs's number -- held there
 * or not -- or -1 for no range. Fixed once cng_held_init has run, before the
 * filter is built. */
extern int cng_g_held_num;

/* The bottom of the range: the band's lowest number, cng_g_held_num where
 * there is no room for a band below it. */
extern int cng_g_held_lo;

#define HELD_BAND 16

/* ARM64EMU_ROOTFD_OFF. */
extern int cng_g_rootfd_off;

/* Settle the range and open the rootfs `root` (its canonical host path, ""
 * for the identity root) at its top. Called once, before the filter is built
 * and before the first program's identity is published in the registry. */
void cng_held_init(const char *root);

/* A fork: the band's lock is taken across it, so that the child's copy of
 * the band is whole (prep, then parent or child after it); and in the child
 * the rootfs's uses the parent's other threads were in the middle of did not
 * come over with it. */
void cng_held_fork_prep(void);
void cng_held_fork_parent(void);
void cng_held_fork_child(void);

/* Does this process hold `fd`, now -- the rootfs, or a binding's directory? */
int cng_held_is(long fd);

/* The numbers process `pid` holds (this one's own, another's as the registry
 * has it): up to HELD_BAND + 1 of them into `out`, ascending; their count. */
int cng_held_list(int pid, int *out);

/* Is `fd` an entry process `pid`'s fd and fdinfo directories have not got,
 * for the guest: a number it holds? */
int cng_held_hidden(int pid, long fd);

/* Does process `pid` hold `fd` as a binding's directory: 1; 0 for a band
 * number it does not hold (one let go or given up, which an address spelled
 * through it no longer names); -1 where that cannot be told (a process the
 * registry does not have, or a number outside its band). */
int cng_held_bound(int pid, long fd);

/* What the registry is to carry for this process (procreg.h): the top of
 * the range + 1 in bits 0-12, 0 for none; bit 13 while the rootfs is held;
 * the band's numbers held in bits 16-31, the lowest first. */
unsigned cng_held_published(void);

/* A binding's directory (unixsock.c), moved into the band and held there
 * for `*slot`, its record's: the number it is held at, the descriptor `fd`
 * having been closed. Or `fd` itself, where the band is full or there is
 * none. Either way *slot is set to it, and a give-up (a dup3 onto the
 * number) writes -1 into it. */
long cng_held_keep(long fd, int *slot);

/* ...and let go: the number held for `slot` closed, and *slot set to -1. A
 * number the slot does not hold -- one kept outside the band, which the
 * caller closes as before, or -1 -- is left alone. */
void cng_held_let_go(int *slot);

/* `host`, named against the held rootfs: the descriptor, with *rel the rest
 * of the name ("." for the rootfs itself), and a use of it taken that
 * cng_held_put gives back once the call that names it is made; or -1, with
 * *rel = host, for a name not under the rootfs or a process holding none. */
int cng_held_at(const char *host, const char **rel);
void cng_held_put(int h);

/* close, dup, dup3, fcntl and close_range, which the filter traps on the
 * range (and a tracee's filter on every number): 1 with *ret the answer, a
 * held descriptor being one the guest does not have (and a dup3 onto one
 * giving it up); 0 for a call on numbers of the range that this process does
 * not hold, which is the guest's to make as it stands; 2 for the same, to be
 * made with the band's lock held, which cng_held_made then gives back -- a
 * number in the band is not taken for a binding while the guest's call on
 * it is in flight, nor the other way round; -1 for a call that does not touch
 * the range at all. */
int cng_held_call(long nr, long a0, long a1, long a2, long *ret);
void cng_held_made(void);

#endif
