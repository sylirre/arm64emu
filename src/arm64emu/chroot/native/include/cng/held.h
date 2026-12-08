/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* The rootfs, held: a descriptor of the rootfs's directory kept open for the
 * session, at one fixed number, that host paths under the rootfs are named
 * against.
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
 * process's number, procreg.h); the emulated exec keeps it. What else a
 * descriptor is asked, an O_PATH one answers EBADF to by itself (read, write,
 * mmap, getdents) -- all but fstat, an SCM_RIGHTS record and another
 * process's pidfd_getfd, which the filter lets through and which would find
 * the rootfs's directory; a guest has no way to learn the number to ask them
 * with. A guest that asks
 * for the number itself -- a dup3 onto it -- gets it: the rootfs is given up
 * for the process (and the children it forks after), which names whole paths
 * from then on. A guest with that many descriptors open meets the one cost
 * the number has: the next one it gets is one higher than the kernel would
 * have given.
 *
 * ARM64EMU_ROOTFD_OFF names every path whole, as before; the emulator tier's
 * knob of the same name. */
#ifndef CNG_HELD_H
#define CNG_HELD_H

#include "cng/rt.h"

/* The number the rootfs is held at for the session -- the one the filter
 * traps -- or -1 for none (the knob, an identity rootfs, no room, the number
 * open already). Fixed once cng_held_init has run, before the filter is
 * built; a process that gives the rootfs up keeps the number (its filter
 * does) and stops holding it. */
extern int cng_g_held_num;

/* ARM64EMU_ROOTFD_OFF. */
extern int cng_g_rootfd_off;

/* Open the rootfs `root` (its canonical host path, "" for the identity root)
 * at its number. Called once, before the filter is built and before the
 * first program's identity is published in the registry. */
void cng_held_init(const char *root);

/* A fork's child: the uses the parent's other threads were in the middle of
 * did not come over with it. */
void cng_held_fork_child(void);

/* Is `fd` the held rootfs of this process, now? */
int cng_held_is(long fd);

/* The number process `pid` holds the rootfs at (this one's own, another's as
 * the registry has it), or -1. */
int cng_held_of(int pid);

/* What the registry is to carry for this process: the number + 1, or 0. */
unsigned cng_held_published(void);

/* `host`, named against the held rootfs: the descriptor, with *rel the rest
 * of the name ("." for the rootfs itself), and a use of it taken that
 * cng_held_put gives back once the call that names it is made; or -1, with
 * *rel = host, for a name not under the rootfs or a process holding none. */
int cng_held_at(const char *host, const char **rel);
void cng_held_put(int h);

/* close, dup, dup3, fcntl and close_range, which the filter traps on the
 * held number (and a tracee's filter on every number): 1 with *ret the
 * answer, the held descriptor being one the guest does not have (and a dup3
 * onto it giving it up); 0 for a call on the number that this process no
 * longer holds, which is the guest's to make; -1 for one that does not touch
 * the number at all. */
int cng_held_call(long nr, long a0, long a1, long a2, long *ret);

#endif
