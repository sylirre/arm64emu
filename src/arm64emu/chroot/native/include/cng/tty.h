/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* Terminal ioctls that Android's SELinux policy refuses an app, served from
 * the ones it allows (monitor/tty.c).
 *
 * The policy whitelists, per object class, the ioctls an app domain may issue,
 * and the list is short for a pty: TCGETS, TCSETS*, TIOCGWINSZ and a few more
 * are on it (Android 8's has no TCSETSF yet), the rest answer EACCES. It is
 * shorter still for a descriptor that is no terminal, where a kernel says
 * ENOTTY: Android 15's has TCGETS alone on a pipe and nothing on a directory.
 * A guest runs its ioctls natively, so it met the refusal itself. The requests
 * below are the ones a libc turns into a verdict about the terminal, which
 * every host's filter traps (seccomp.c) so that the dispatcher can answer them
 * when the host will not -- and, on a host that has been seen to have such a
 * policy, every other terminal request it may refuse.
 */
#ifndef CNG_TTY_H
#define CNG_TTY_H

/* The requests the dispatcher answers, and how many of them, from the first,
 * the filter traps: the few a libc judges its terminal by, or all of them once
 * cng_tty_probe has found the host's policy (or ARM64EMU_TTYIOCTL_FORCE_DENY
 * stands in for it). Not only with a :ro bind in the view, as the mount
 * writers are. */
extern const unsigned cng_ioctl_tty[];
extern int cng_ioctl_tty_n;

/* Ask the host whether it has the policy: once, before the filter is built. */
void cng_tty_probe(void);

/* Is `req` one of them, trapped here or not (a tracee's every call is)? */
int cng_tty_request(unsigned req);

/* Answer one of them on host descriptor `fd` with the guest argument `argp`:
 * 0 or the result the host gave, or -errno; `trapped` as cng_dispatch has it,
 * and -CNG_EBOUNCE_DISP for one that has to be made on the guest's own signal
 * mask. */
long cng_tty_ioctl(long fd, unsigned req, long argp, int trapped);

/* ARM64EMU_TERMIOS2_FORCE_DENY=1: refuse the termios2 ioctls (TCGETS2, TCSETS2, ...) with
 * EACCES before the host is asked, as Android's policy does, so they are
 * served from TCGETS/TCSETS. Settled before the first guest instruction,
 * read-only after. */
extern int cng_g_termios2_deny;

/* ARM64EMU_TIOCGSID_FORCE_DENY=1: the same for TIOCGSID (tcgetsid), which the policy
 * refuses on a pty slave and on a pipe; it is then served from TCGETS,
 * TIOCGPGRP and getsid. */
extern int cng_g_tiocgsid_deny;

/* ARM64EMU_TCSETSF_FORCE_DENY=1: the same for TCSETSF (tcsetattr(TCSAFLUSH)), which
 * Android 8's policy refuses on a pty; it is then served from TCFLSH and
 * TCSETSW, and so is the TCSETSF2 that falls back to it. */
extern int cng_g_tcsetsf_deny;

/* ARM64EMU_TTYIOCTL_FORCE_DENY=1: refuse terminal requests with EACCES the way
 * the policy does: every one of them on a pipe, a socket, a regular file or a
 * directory, and all but its short list on a pty slave. */
extern int cng_g_ttyio_deny;

#endif /* CNG_TTY_H */
