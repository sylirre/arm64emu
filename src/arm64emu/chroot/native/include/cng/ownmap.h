/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* Which mappings in this address space are the monitor's own.
 *
 * A real execve throws the whole mm away. Ours keeps it — the monitor's code
 * and state are pages of the same address space — so the only way to give the
 * outgoing program's memory back is to be able to say which pages were never
 * its. Two answers together do that:
 *
 *  - the floor: everything mapped at the moment cng_run is about to load the
 *    first program. That is our image, our stack, the heap, the kernel's own
 *    pseudo mappings, and whatever we mapped on the way up. Nothing of any
 *    guest has been mapped yet, so nothing in it is a guest's;
 *  - the registry: every long-lived region the monitor maps after that —
 *    the broker's tables, the pid and IPC registries, the ptrace link table,
 *    the argv snapshot an exec is standing on. Each is recorded as it is made.
 *
 * Anything else is the guest's, and an exec is where it goes. Getting that
 * wrong unmaps the monitor out from under itself, so the registry is
 * fail-closed: if a record could not be kept (the registry grows a page at a
 * time, and the host refused one), or the floor could not be read,
 * cng_own_ready() answers no and the reclaim does not run at all.
 */
#ifndef CNG_OWNMAP_H
#define CNG_OWNMAP_H

/* Record [p, p+len) as the monitor's own. Returns p, so it can wrap an mmap:
 *     void *t = cng_own_map(sys_mmap(...), len);
 * A failed mmap (NULL or an errno) is passed through unrecorded. */
void *cng_own_map(void *p, unsigned long len);

/* Forget a region recorded above, before unmapping it. The range must be the
 * one that was recorded; a partial match is not dropped. */
void cng_own_drop(void *p, unsigned long len);

/* Does [lo, hi) touch anything recorded above? */
int cng_own_hit(unsigned long lo, unsigned long hi);

/* Does [addr, addr+len) touch anything of the monitor's at all: its image
 * (cng_hits_image), a region recorded above, a scratch stack, or the signal
 * frame a dispatch is returning through (cng_scr_hit)? This is the question
 * every guest-chosen address has to answer before a MAP_FIXED of ours goes
 * down on it — an ET_EXEC's link-time vaddr, shmat(SHM_REMAP), the mmap hook's
 * anonymous stand-in — because a monitor mapped over by its own hand has
 * nothing left to report the failure with (docs/arm64emu/chroot/native.md, the threat-model
 * note); and it is the exec sweep's "never the outgoing program's" test. A
 * `len` that wraps the address space reaches its top, as in cng_hits_image. */
int cng_hits_monitor(unsigned long addr, unsigned long len);

/* The first piece from `at` up that is the monitor's, by the same account, of
 * the mapping [lo, hi) `at` is in, and in whole pages: 1 with its bounds, which
 * may reach past `at` and `hi`, or 0 when there is none. The signal frames are
 * in it with `frames`: they are in the guest's memory, and who wants to know
 * what the guest has there goes by the byte (vfork.c).
 *
 * What /proc/self/maps shows as one mapping need not be one owner's: the
 * kernel merges a mapping with its neighbour where both are anonymous memory
 * of the same kind, whoever asked for each. So whoever goes by that file to
 * tell the guest's memory from ours goes through a mapping piece by piece. */
int cng_monitor_next(unsigned long lo, unsigned long hi, unsigned long at,
                     int frames, unsigned long *from, unsigned long *to);

/* Take the floor. Called once, from cng_run, immediately before the first guest
 * program is loaded — not merely before it runs, or the floor claims that
 * program's image and stack and goes on claiming those addresses after they are
 * given back. Until it is called the reclaim stays disarmed, which is the safe
 * direction. The gaps between our image's segments are closed first, so that
 * all of [cng_image_lo, cng_image_hi) is ours indeed. */
void cng_own_floor(void);

/* The files Android keeps its system properties in, which bionic maps
 * (execve.c, sweep_props). */
#define CNG_PROPS_DIR "/dev/__properties__/"

/* The memory the host's libc keeps the addresses of its property files in, the
 * later ones' too: the i-th piece of what it had written to when the floor was
 * taken, or 0 past the last. A piece may have been given back since. None at
 * all where the libc has no use for those files. */
int cng_own_libc(unsigned long i, unsigned long *lo, unsigned long *hi);

/* Is the answer trustworthy enough to unmap on? Zero until the floor is taken,
 * and zero forever after a record is lost. */
int cng_own_ready(void);

/* One pass over /proc/self/maps. `fn` is called for each mapping with its
 * bounds and the head of the pathname column ("" when the mapping is
 * anonymous) — the head, because the line is read into a fixed buffer and a
 * long path loses its tail; enough to tell one bracketed pseudo-name from
 * another, which is all any caller here asks. A non-zero return stops the walk
 * early. Returns 0 for a complete walk, 1 when `fn` stopped it, and -1 if the
 * file could not be read — which callers must treat as "nothing is known",
 * never as "nothing is there". */
int cng_maps_walk(int (*fn)(unsigned long lo, unsigned long hi,
                            const char *path, void *ctx),
                  void *ctx);

/* The same with the permissions column too, its four letters first. */
int cng_maps_walk_perms(int (*fn)(unsigned long lo, unsigned long hi,
                                  const char *perms, const char *path,
                                  void *ctx),
                        void *ctx);

/* Can a mapping, as a walk reports it, hold memory the running program made for
 * itself: not if it is the kernel's, or the host's libc's for a thread of ours
 * (execve.c). What in it is the monitor's cng_monitor_next says. */
int cng_guest_mapping(unsigned long lo, unsigned long hi, const char *path);

#endif /* CNG_OWNMAP_H */
