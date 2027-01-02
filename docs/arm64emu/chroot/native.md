# The native tier (`arm64emu chroot --native`) — design

Chroot mode's second tier: the guest's code runs on the host CPU itself, in
arm64emu's own process, and the chroot environment and bind mounts are
emulated around it the way `proot` emulates them — for **rootless,
SELinux-restricted Android without user namespaces** — but without paying
`proot`'s per-syscall `ptrace` overhead, nor the emulator's per-instruction
one. Where the tier cannot run, the emulator runs the guest instead (see
[Entry](#entry-from-chroot-mode)).

It was a program of its own, chroot-ng, until it became this tier; its names
keep that program's prefix, `cng_`, and its milestone log is
[native-history.md](native-history.md) (the milestones `Mnn` cited here and
in the code are its entries). Its sources are `src/arm64emu/chroot/native/`,
which this document's paths are relative to unless they say otherwise, and
its suite is `tests/arm64emu/chroot/native/` ([native-testing.md](native-testing.md)).

## Entry from chroot mode

`chroot_main` (`src/arm64emu/chroot/main.c`) parses the command line for both
tiers -- one parser, one set of checks, one guest environment -- and with
`--native` hands it to `native_run` (`native.h`, `run.c`) parsed. What the
tier cannot be asked to do is settled first, in chroot mode: a build without
the tier (it is compiled where the target is AArch64 only, and `native_run`
is a weak symbol elsewhere), and an option that needs the emulator: `--strace`
and `--strace-full`, the step diagnostics (`--debug`, `--reg-trace`,
`ARM64EMU_PROF`/`RING`/`TPC`/`COV`) and `--max-insn`. `native_run` asks the
rest itself, before anything that cannot be undone (`preflight.c`): the
process has one thread; a forked child of it can set `no_new_privs`, install a
seccomp filter, and is then trapped by it (an emulator underneath may accept a
filter and ignore it; the trap is the child's death, and it is undumpable, or
a host that pipes its cores to a crash handler would run that at every start);
guest code can be made executable there -- anonymous
memory turned executable, the loader's anonymous strategy, or the program's
file mapped executable, the file-backed one; and a program linked at a fixed
address (`ET_EXEC`) finds that address free. The view (the rootfs, the binds,
`-w`) and the program are resolved before the child is asked, which moves the
process into the rootfs; a "no" moves it back. The program may be a `#!`
script, whose chain is followed as the emulated execve follows one
(`first_chain`, with `cng_shebang`, the line's parse they share), to the ELF
at its end and the argv the kernel would give it. Any of these is a fallback: a
warning naming the reason -- `arm64emu: --native: the kernel refused the
seccomp filter (EACCES); continuing with --jit` -- and the emulator runs the
guest, with `--jit`, or with the interpreter where a step diagnostic was the
reason. `ARM64EMU_NATIVE_NO_FALLBACK=1` makes it an error instead, which is
how the tier's suite runs.

Past that point the process is the guest's, and a failure is the guest's
failure to start, as an exec's is. The entry does what an exec would have
done to a process the libc started: stdio is flushed, every caught
disposition goes back to its default, the alternate signal stack and glibc's
rseq registration are given back, glibc's malloc is held to its main arena
(`M_ARENA_MAX` 1: the exec sweep keeps the heap), the descriptors above 2 are
closed unless `--keep-fds`, the floor of the monitor's own mappings is taken,
the program is loaded and the filter installed last. The thread pointer and
x18 (Android's shadow call stack) the libc gave the main thread are recorded
at the entry, for every handler of ours to switch to; the host's auxiliary
vector is read through `getauxval` (`cng_preflight_auxv`), which an embedder's
call into `arm64emu_main` has as well, the kernel's stack beyond the
environment being out of its reach.

## Target environment (locked)

- **Arch:** AArch64 only.
- **Kernel floor:** Linux 3.5+ is the real floor (seccomp-BPF needs 3.5). 3.4
  is best-effort at most (would require a pure-ptrace tier we are not building
  first).
- **Rootless**, SELinux-confined app domain, **no `CONFIG_USER_NS`**.
- **Android 9 and later**, stock SELinux policy and its W^X rule.
- **Binaries live on a true `MNT_NOEXEC` mount** (SD/USB/FUSE), so neither
  `execve` nor file-backed `PROT_EXEC` mmap works on them. The only in-process
  way to run such code is anonymous executable memory, which depends on the
  SELinux `execmem` permission (the W^X-compliant `mmap(RW)` → `mprotect(RX)`
  flow used by ART's JIT). **This is the pivotal prerequisite** — the preflight
  checks it, and the file-backed mapping that serves an exec-permitted mount
  where it is denied.
- **Fidelity beyond chroot+bind:** fake user identity (`-u`/`--fake-id`), `/proc`
  emulation (`--no-proc` to disable), and `link2symlink` (`-l`/`--link2symlink`).
  Without it, or under a bind at `/proc`, the `exe`, `cwd` and `root` links of
  a guest process are still answered where that `/proc` has no such file:
  `readlink` gives the view's target, and opening or running one follows it.
  A dynamic linker may need `exe` before the program starts (Android 8's
  aborts without it). As names they are the rootfs's or the bind's.

## Threat model — containment, not a sandbox

The native tier runs the guest **in arm64emu's own address space**: the monitor's code, its
`svc` gate and the path-translation state are ordinary pages of the same
process. A guest that sets out to defeat translation needs no syscall to do it
— a store into the monitor's `.data`, or executable memory placed over the gate
range the seccomp filter allowlists, is enough, and neither is something a
syscall filter can see. Interception here is therefore **containment for guests
that are not attacking it**, which is the standing `proot` has and for the same
reason.

What that does and does not buy:

- A guest's *mistakes* are contained exactly: a path escaping the rootfs, a
  `..` run, an absolute symlink, a dirfd opened outside the view, an untranslated
  name reaching the host. Those are the bugs the path layer exists for.
- A guest's *malice* is not. Hostile code sharing an address space with its own
  monitor is not confined by it; put a kernel boundary — a container, a VM, a
  separate uid — around the whole invocation instead.
- The same holds one level down, for a guest racing itself. What the kernel
  installs into the shared descriptor table it installs before anything of the
  monitor's runs: a descriptor received over a socket, imported with
  `pidfd_getfd` or opened by a scoped `openat2` that landed on a hidden
  process exists in the table from the kernel's install until `cng_fd_admit`
  closes it, and a thread that uses its number in that interval — a `dup()`,
  a name resolved against it — keeps what the close was for. There is no
  receiving into a table the guest does not share, so the interval is not the
  monitor's to remove; what is the monitor's is the judgement, and that is
  made from its own copy of the kernel's record (the control data of a
  `recvmsg` is received into a buffer of the monitor's), so nothing a thread
  writes into the guest's own buffers changes which descriptor is closed.

One rule follows for the implementation: the monitor must never be the instrument.
Wherever a **guest-chosen address** reaches a `MAP_FIXED` of ours — an `ET_EXEC`
guest's link-time vaddr (`loader/elf.c`), `shmat(SHM_REMAP)`
(`monitor/shm.c`) and the mmap hook's anonymous stand-in
(`monitor/execmap.c`) — the range is checked against everything that is the
monitor's and refused (`ENOEXEC` / `EINVAL` / the kernel's own answer):
`cng_hits_monitor()` covers the image (`__ehdr_start` to `_end`, wherever the
loader put it),
every region the own-map registry records (the floor, the registries, the argv
snapshot an exec stands on) and the scratch stacks with the signal frame a
dispatch returns through — the same three answers the exec sweep uses to tell
the monitor's memory from the outgoing program's. A monitor mapped over by its
own hand has nothing left to report the failure with. That is what the image's
placement (a PIE now, once a 64 GiB link base: see the 0x400000 entry in
[native-history.md](native-history.md)) keeps out of the way of, and `p_vaddr` is a field in a
file, so the placement alone is not a guarantee — and the image is not the only
mapping a file can name.

## Why not the obvious approaches

- **LD_PRELOAD / linker interception** (termux-exec): fails for static musl/glibc,
  Go, Rust, and any program issuing raw `svc` — exactly our constraint.
- **User namespaces** (bubblewrap-style): unavailable on Android.
- **Plain ptrace** (classic proot): works but is the overhead we are removing —
  two stops + a context switch to a separate tracer per syscall.

## Architecture: a layered, ptrace-free engine

Two hard shared components sit under a tiered interception mechanism.

### Shared component 1 — userland ELF loader (`ul_exec`)

Read the target ELF as *data* (works on `noexec`), map its `PT_LOAD` segments,
load its `PT_INTERP` (`ld.so`) the same way for dynamic binaries, build the
initial stack (`argv`/`envp`/`auxv`, `AT_PHDR`/`AT_ENTRY`/`AT_BASE`/`AT_RANDOM`),
set up TLS, and jump to the entry point — **no kernel `execve`**. Two mapping
strategies:

- **anonymous** — `mmap(RW)` → copy → `mprotect(RX)`. Defeats a true `noexec`
  mount, but needs `execmem`. **Gotcha found on device:** `PR_SET_NO_NEW_PRIVS`
  (mandatory for the unprivileged seccomp filter) *revokes* anon executable
  memory on Android — so this works at startup (before the monitor) but the
  `mprotect(RX)` is denied for programs started via emulated `execve` afterward.
- **file-backed** — `mmap` each segment `PROT_EXEC` straight from the file (+
  anon BSS). Needs no `execmem`; works on an exec-permitted mount (e.g. Termux
  app-data, which forbids `execve` but allows file-backed execute — the actual
  reason the tier is needed there). Doesn't defeat a true `noexec` mount.

The monitor is installed over every rootfs, `/` with nothing bound included.
That view has no path to translate, and used to go without one: its guest was
told that its program was arm64emu (`/proc/self/exe`), had the host's `uname` and
processes, and on Android died at the first call the app's own seccomp filter
refuses, which is the monitor's to answer (M133).

We probe anon exec memory right after installing the monitor and, if it's been
revoked, switch to file-backed for subsequent loads (with a per-load fallback as
a backstop). This single component also:

1. defeats `noexec` (the whole reason we can't just `execve`),
2. is libc-agnostic by construction (we are the loader — glibc/musl/static/
   dynamic all work with no version pinning),
3. lets the in-process interception survive `execve` (we emulate `execve` by
   re-running the loader while keeping our monitor resident).

**The stack grows** as the one a kernel makes does (`loader/stack.c`): a
`MAP_GROWSDOWN` mapping of what the strings and the vectors need plus 128 KiB,
whose growth stops at the `RLIMIT_STACK` of the moment. What such a mapping
wants is free space below it that nothing else is given, and a process has
some: its mmap area ends well below its stack. `cng_stack_room` finds that room
around arm64emu's own stack once, at the start, and the programs' stacks go to
four slots of it in turn, since an exec builds the new one while the old is
still mapped. Without such a room, or with every slot taken, the stack is a
fixed mapping of 64 MiB with a guard below it. It is executable where the
program's `PT_GNU_STACK` asks for that, and `mprotect(PROT_GROWSDOWN)` on it is
the kernel's own, or, on the fixed one, answered for (`stack_growsdown`).

**What `/proc/self/maps` says of it all** is what the kernel would have said:
the segments the anonymous strategy copied in are named for their files, with
the offset, device and inode, a line of the kernel's cut up where the copies
begin and end (`cng_execmap_file`, `maps_image`); `[stack]` is the mapping the
arguments are in and `[heap]` the emulated break's, and the host's own are left
out.

**An emulated exec leaves what an exec leaves.** The personality loses
`READ_IMPLIES_EXEC`, and what a set-id exec takes away; the tagged-address ABI
goes off; the comm is the name exec'd (a script's, a symlink's own); the robust
futexes the thread holds are handed on (`cng_robust_release`); ignored
dispositions stay, without their flags and mask, and pending signals are kept
where `rt_sigaction` would have dropped them (`cng_sig_set_keep`); a set-id bit
counts only without `no_new_privs`, set-gid only with group execute, and
`AT_SECURE` says so. A thread that execs takes its own pending signals, its
personality and its `no_new_privs` to the leader that carries the exec. The
argument list is measured by the kernel's rule and refused in its order
(`exec_arg_room`), and a `#!` line is read as `load_script` reads it.

### Shared component 2 — path translation core

The well-trodden `proot`-equivalent logic, independent of interception
mechanism: enumerate the ~40 path-bearing syscalls, canonicalize, apply the
bind list + guest rootfs, guard against symlink escape, and track the virtual
cwd/root. `/proc` is its own zone: it passes through to the host (a rootfs
directory tree has none), non-guest pids are hidden, the magic links
(`exe`/`cwd`/`root`, and the `fd` links' targets) are answered in guest terms,
and the files that would otherwise describe arm64emu — `cmdline`, `environ`,
`auxv`, `maps`, the mount tables — are served from the guest's own view (and
the global files Android's SELinux hides, `version`, `loadavg`, `uptime`, `stat`
and `sys/kernel/overflow{u,g}id`,
answer `stat` and `access` as well as `open`: a refused call on a name we serve
gets the attributes of a `/proc` regular file). Because
we run the guest in this process and never `execve`, those files are the kernel's
record of *our* invocation, so this is a correctness requirement, not polish.
`cmdline` and `environ` are the exception that can be fixed at the source, as
comm is with `PR_SET_NAME`: where the kernel accepts `PR_SET_MM_MAP` its record
is pointed at the guest's strings, its code and the start of its stack, and
where it does not (Android) the ranges
the loader recorded are read out of guest memory under the kernel's rules, so a
title written over argv shows either way (M100).

The same record is behind the addresses in `/proc/<pid>/stat`, and there is a
libc that goes by them: bionic's `pthread_getattr_np` takes for the main
thread's stack the mapping that field 28, the stack's start, lies in. Where the
kernel keeps its record the line is the host's of that moment with the guest's
code span, stack and strings put in, a thread's too (M136, `procfs.c`,
`pidstat_line`). Its times move, so it is made again when it is read again from
its start, as `uptime` is: for that it is opened on one of the sixteen highest
descriptors, whose reads are trapped, and no more than eight of them go to
these. (A copy of one at a low number reads what was there last.) Another
process's for which none is left is the host's own file, addresses and all,
rather than one that stands still; our own, which is asked for its addresses,
is then the line it was opened with. A stat file costs about 0.1 ms more so on a
Zenfone 10, as `cmdline` does.

See `monitor/procfs.c` (synthesis) and `monitor/procreg.c` (the
fork-inherited registry that tells a guest pid from a host one). The calls that
name a process by pid rather than by path follow the same rule: a hidden pid
is ESRCH to `process_vm_readv`/`writev`, `pidfd_open` (M46) and the signal
family, and `kill`'s group and broadcast forms reach only the guest processes
in them (M85).

The registry has an entry a process, with its directory, program, strings and
ids for the others to read, and an entry is locked for the few copies of a
write. Whoever finds it locked waits, asleep after a few looks, until the lock
is off, the process that has it is found gone, or half a second is over
(`procreg.c`, "an entry's lock, and the wait for it"): a writer that a busy
machine takes the CPU from there is back only at its next turn. A reader that
has nothing even then answers `ENOENT`, as for a process that is gone, and never
passes on what the host has of it, which is this program's name and paths the
guest does not know. The process whose entry it is takes the lock over: a fork's
child does, from a parent that was killed in the middle of writing the child's
entry. What a `chdir` writes down is the directory as the kernel names it, and
the kernel is asked once more after the write (`dispatch.c`, `cwd_publish`),
since two threads that change it at once may come to write in another order than
the kernel took them in. `procbusy` checks all this, in M11 with every write
held (`ARM64EMU_PROCTAB_WRITE_DELAY`).

The walk asks the host about every component: a guest path of n components
is n readlinks, each walking every component before its own again (a GETATTR
per component in a FUSE container, an SELinux check per component on
Android). Most paths hold
no link and nothing of ours, and for those one question settles it -- the
resolver's optimistic route (`monitor/dispatch.c`): the directory the last
component is in, opened `O_PATH` in a way that fails at any link on the way
(`openat2` with `RESOLVE_NO_SYMLINKS`, or, where the host has none or refuses
it, a plain open whose fd link reads back as it was spelled -- the rootfs and
bind prefixes being stored in the kernel's spelling). The folded path is then
the answer, the last component's own link aside, which one `readlinkat` from
that directory asks. Taken only where nothing else could change the answer:
no `..` (the walk resolves it physically), nothing in the `/proc` or `/dev`
zones, nothing under a bind, no scoped `openat2`. And the directory is the
one the call's pin (below) needs: kept for it, per thread in its scratch slot
(`cng_stash_put`, `monitor/sigsys.c`), it spares the pin a walk of its own,
and what no pin took is closed when the dispatch ends. `ARM64EMU_PATHFAST_OFF`
takes the walk always and `ARM64EMU_PATHFAST_VERIFY` both, dying where they
differ, as in the emulator tier.

What is still asked of the host is named from the rootfs itself, not from the
host's root: a descriptor of the rootfs's directory is held for the session
(`monitor/held.c`), and the walk's readlinks, the optimistic route's open and
the pin's opens (below) are made against it with the rest of the host path,
so that the kernel walks the guest's components alone. It sits at one number
for the session -- the top of the guest's descriptor range, below the
refreshable `/proc` files' (the soft `RLIMIT_NOFILE` less one where that is
4096 or less, 1024 past it) -- because the filter traps `close`, `dup`,
`dup3`, `fcntl` and `close_range` on it. To the guest it is a descriptor that
is not open: those answer EBADF (a `close_range` over it is made on either
side), so does a path call that names it as the directory of a relative name,
and `fchdir`; `/proc/<pid>/fd` and `fdinfo` neither list it nor resolve it,
for the process or another (the registry carries each process's number); the
emulated exec's close-on-exec sweep passes it by. A guest that `dup3`s onto
the number takes it: the rootfs is given up for the process, after the uses
other threads have in flight (`cng_held_at`) are waited out, and its paths
are named whole from then on. A guest with that many descriptors open gets
the next one a number higher than the kernel would have given -- the one cost
of the fixed number. `ARM64EMU_ROOTFD_OFF` names every path whole, as the
emulator tier's knob of that name does there.

The 16 numbers below it are a band the filter traps with it, where the
directories of the process's bound pathname sockets are held (below): hidden
the same way -- a binding's `/proc/<pid>/fd/<n>` link too, though the
socket's address names the number: what reads the address back is the
monitor, which hands the guest the name its binder bound -- kept across the
emulated exec, and the band's state published in the registry beside the
rootfs's. The address names the number for good, so it never moves: a guest
`dup3` onto one gives it up (its record is told -- the name bound stays in
the registry, being still what the socket was bound as -- and a reader
without the name whose registry has the binder leaves the address as the
kernel spelled it rather than read whatever the guest put there). A guest
call on a number of the band that is not held is made under a lock the
band's changes take too, so that a number is never taken for a binding while
the guest's call on it is in flight. A full band leaves a binding's directory
where it was opened, an ordinary descriptor of the guest's, as before, and
its name out of the registry, since the number may spell another binding in
time. The band is there whatever the rootfs -- the identity root, a rootfs
not held, `ARM64EMU_ROOTFD_OFF` -- and only a limit too low to leave three
numbers below it has none.

The walk produces a host path; the syscall is not made on it. A string handed
to the kernel is resolved again from scratch, following whatever is there by
then, and between the walk and the call the tree is the guest's to change: a
directory on the way swapped for an absolute symlink is followed from the host
root, and the call lands outside the rootfs — the time-of-check-to-time-of-use
of every string-based translator, `proot` included. So every host path is
*pinned* for its syscall (`monitor/pin.c`): the directory the walk reached
is opened `O_PATH` and verified to be that directory (the kernel's own name for
it, read back through its fd link, against the walk's symlink-free spelling;
where the two differ in spelling alone, as on a case-insensitive filesystem,
a descriptor-by-descriptor walk of the components from the rootfs or bind
prefix decides), and the call is made against that descriptor with the last
component as a plain name and the family's NOFOLLOW — an open as an `openat2`
with `RESOLVE_NO_SYMLINKS`, which leaves no flag on the description, where the
host has it. The walk followed everything that was to be followed, so NOFOLLOW
changes nothing for a tree at rest and refuses exactly the link that appeared
in the race. Families with no NOFOLLOW to give, and names with a trailing
slash (which the kernel follows regardless), go through the last component's
own `O_PATH` descriptor, checked not to be a symlink, by its fd link. A
pathname `bind` carries the pinned directory's link in `sun_path`, and the
binder keeps that descriptor open, in the band above, for as long as the
socket is, and puts the name bound in the registry by that spelling: the
stored spelling reads back to the guest's name from any process of the
registry, and through the descriptor, in the host's `/proc`, from a process
of another (`unixsock.c`). The
loader's opens and `-l`'s own bookkeeping take the same route. What is not
pinned: a relative name against the guest's own dirfd (already a descriptor;
the NOFOLLOW is all it needs), the host's `/proc`, and a `/dev` whitelist
node named as itself.

The pin's descriptors are open while the guest's call is made, and each took
the lowest number free: a file a pinned open makes for the guest lands above
them, one or two higher than the kernel's lowest free number, which a program
that closes its standard input and opens a file in its place depends on. So
it is moved down onto the lowest of ours below it with `dup3`, which replaces
ours in one step no thread of the guest can see half done (`cng_fd_lower`,
`monitor/pin.c`); fake root's lent opens are moved past the lock and the
lent inodes the same way (`dac_bypass`).

The other way round, a number of ours can be one the call names: the guest
closes a descriptor and names the number beside a name the monitor opens a
directory for. A call with two names (`renameat`, `renameat2`, `linkat`)
resolves and pins both, so the second name's dirfd — or, pinned first, the
first's — was our directory when the kernel looked: it renamed or linked
between that directory's entries where it answers `EBADF`, and
`linkat(AT_EMPTY_PATH)` linked the directory itself, `EPERM` from a kernel
that looks at the descriptor (6.10 on). So a dirfd of such a call that is not
open goes on as -1, the same substitution the held number gets, which every
check and the kernel answer as they answer the closed number. A one-name call
opens nothing before the kernel has its dirfd. And a datagram's pathname
address holds the socket file's descriptor over the send, the next number free
after its directory's: an `SCM_RIGHTS` record that names it (a number the
guest just closed) goes to the kernel as -1, in a copy of the control data
(`sendmsg_ours`). The emulator tier holds its pins the same way, and does the
same (`sys_file.c`, `dirfd_of_two`; `sys_net.c`, `cmsg_g2h`):
`tests/arm64emu/chroot/c/closednum.c` is both suites' test of it.

A call with two names is also answered in the kernel's order: the flags, the
first name, the second. A directory that cannot be pinned ends the call before
the kernel has it, so where that is the second name's the kernel is first asked
about the first one, by the same call with `/` for the second: a name nothing
can be renamed or linked to, refused only once the first has passed
(`pin_errno_second`, `first_passed`). A second name the dispatcher refuses
itself — one it cannot read, an overlong or an empty one, a `..` through what
is no directory, one of the l2s machinery's — waits for its turn the same way
(`e2` in `dispatch_1`), and a first one for the flags' (`name_errno`). Both
suites run `tests/arm64emu/chroot/c/nameorder.c`, which crosses the ways for
each to fail, and `fixtures/nullname.c`, a NULL name's. A `:ro` bind, a mount
the host knows nothing of, is asked about after all of that, as the kernel asks
about its mounts: `EROFS` for two names under it, and `EXDEV` for one alone
(`mv` copies after that, and gives up at an `EROFS`), a link's only once its
new name is found free (`fixtures/roorder.c`).

A name to be made, removed or renamed — by `mkdir`, `mknod`, `symlink`, a
link's new name, `unlink` and `rmdir`, either end of a rename, an `O_CREAT`
open, a bind — is not one the walk is for: the kernel looks up the directory
it is in, and judges the rest as it is written. The walk follows a link with a
slash after it and folds a final `.` or `..` into the directory it stands for,
and the host was then asked about that: `rename("d/.", "x")` moved `d` for the
kernel's `EBUSY`, `rmdir("link/")` removed the directory behind the link, and
`mkdir("nope/.")` made `nope`. So such a name is told apart first
(`cng_path_last`), only its directory is walked to, and the host is handed the
rest as it stands, `name/` or `.`, to refuse in its own order
(`xlate_parent`, `monitor/dispatch.c`). `..` and the root are handed over as
`.` too, no `..` of the guest's ever reaching the host: the three are refused
alike but by `rmdir`, whose errno the dispatcher puts right. `O_CREAT|O_EXCL`
follows no final link. Both suites run `tests/arm64emu/chroot/c/dotlast.c` and
`lastname.c`, which look at the tree afterwards as well.

The walk answers with the reason where a name leads nowhere. Every directory on
the way has to be there, be one and be one the caller may search, the one a `..`
leaves again and the one a final `.` names included (`dir_passable`), and that
in a symlink's target as in what the guest wrote: `l -> nope/../f` is `ENOENT`,
where the `..` took back a component nobody had looked at and the call opened
`f`. The dispatcher refuses the call with that errno in its turn, the flags'
first (`REFUSE`, `name_errno`); fake root has the directory that could not be
searched lent to it like any other (`lim.refused`, `dac_next`). Both suites run
`c/wayto.c`. And what a name is, is asked of the name the walk came out at: a
`/proc` file the monitor answers for was told by the name as it was written, so
that through a link to it, or to `/proc`, the guest read the host's
(`proc_name`, `fixtures/procvialink.c`).

The `:ro` question waits for all of that in a call with one name as well, and
for what is found there: an open is asked in `ro_open`, where `O_CREAT` of a
file that exists is no write (a lock file's open was `EROFS`) and a FIFO, a
socket or a device is not on the mount, a name to be made in `ro_create`, an
`AF_UNIX` bind's among them. `fixtures/roname.c` has a kernel's answers for 66
calls about 41 names, for a user and for root.

A name that is a mount point itself is nobody's to remove, rename or replace.
The walk makes the root of the bind of it, which the host takes for a directory
like any other: `rmdir("/media")` removed the directory bound there, outside the
rootfs, and a rename moved it in. `unlinkat` and the renames tell such a name
(`mount_point`: the canonical guest name the walk came out at, `lim.canon`,
which costs nothing for a name that ends like no bind) and answer `EBUSY` in the
kernel's order, where the mount asked about is the one the name is in
(`fixtures/mountpoint.c`).

Directory descriptors are part of the same containment: a name relative to a
dirfd is resolved by the kernel with no rootfs in the way, so every directory
the guest can hold a descriptor on must have a guest name — inside the view,
or one of the two zones — and the walk from it is ours. A descriptor on a
directory the guest cannot name is never let into its table: the launcher's
are closed before the first program loads, and one arriving later over a
socket or from `pidfd_getfd` is closed on arrival (`cng_fd_admit`,
`monitor/dispatch.c`). On arrival is as early as it can be — the kernel
has installed the descriptor by then, and for the interval up to the close it
is in the shared table for any thread of the guest to use; the threat model
above says what that is worth. The numbers judged are the kernel's own: the
control data of a `recvmsg` or `recvmmsg` is received into a buffer of the
monitor's and handed to the guest afterwards, so a thread of the guest cannot
rewrite the record between the kernel's write and the judgement. Files are let
in for the I/O they carry; a file is not a place to resolve a name from.

A file descriptor is the whole capability it is under `chroot(2)`, and
deliberately so. What the launcher hands over by descriptor — a redirected
stdin, a script or a data file on fd 3, one received over a socket — the
guest can read, write as the description's mode allows, execute
(`execveat(fd, "", AT_EMPTY_PATH)`, `fexecve`, `/proc/self/fd/N`) and give
a name of its own with `linkat(fd, "", …, AT_EMPTY_PATH)` where the kernel
lets an unprivileged process link by descriptor, exactly as a chrooted
process can with a descriptor it inherited. None of that resolves a name
against the host, so none of it is the walk's to refuse — and refusing it
would break every launcher that passes a program or its input by
descriptor. A launcher that must not let the guest execute, or keep, a
host file does not hand it the descriptor.

### Shared component 3 — the IPC broker

A detached per-namespace daemon (`monitor/broker.c`) that owns shared state
no guest process can hold itself, because **host fd == guest fd** here: anything
we keep open is visible to — and closable by — the guest. Over one abstract-socket
rendezvous it serves the `--shared-proc` PID table (as a memfd) and the whole of
**System V IPC**, which Android leaves us no choice but to emulate: every syscall
in the family is denied, and there is no writable tmpfs for `/dev/shm`.

Shared memory needs only an owner for the pages: each segment is an ashmem
region (where `/dev/ashmem` opens) or an anonymous memfd the daemon holds and
hands to attachers over `SCM_RIGHTS`, and `shmat` maps it `MAP_SHARED` — into our
own address space, which is also the guest's — then closes the fd at once, so a
process holds a segment only as a mapping (`monitor/shm.c`). Host processes
reach it too, through libandroid-shmem's protocol: a shmid's high half names a
`"/dev/shm/%08x"` socket the daemon answers on, which is how a Termux X server
attaches the segment a guest X client hands it in `XShmAttach`. Semaphore sets and message queues instead live *entirely*
in the daemon (`monitor/ipcreg.c`), because they need an arbiter rather than
a landlord: with every operation an RPC, all mutation is single-threaded, a
multi-operation `semop` is atomic for free, and a guest that dies mid-call cannot
leave the registry torn. An operation that must sleep parks its connection there
and is answered when it can proceed, when its deadline passes, when the object is
removed, or when the caller cancels it — which is how a blocking `semop` stays
interruptible even though our SIGSYS handler runs with every other signal masked.

It is also the far end of every **emulated rtnetlink socket**
(`monitor/netlink.c`). The guest's socket is one end of an AF_UNIX
sequenced-packet pair and the daemon holds the other, polls it, and answers each
request the moment it arrives — the kernel answers inside the `sendmsg` that
carries one, and a client may `write(2)` a request and `read(2)` the reply with no
call in between that the seccomp tier traps, which is what Mozilla's `mtu` crate
does for Firefox's HTTP/3. A send the monitor does trap waits for the daemon to
have served it, so its replies are queued when the call returns. The pair's
hang-up tells the daemon when the guest has closed its socket, since `close(2)` is
not trapped.

The daemon uses those registries as its own liveness signal and exits once
nothing is left, leaving no file and no socket name.

### Interception mechanism — tiered, auto-selected

| Tier | Mechanism | Min kernel | Notes |
|------|-----------|-----------|-------|
| primary | seccomp `RET_TRAP` → in-process `SIGSYS` | 3.5 | one signal per path syscall, no second process; handler translates into its own buffer and re-issues via the gate |
| upgrade | seccomp `RET_USER_NOTIF` → supervisor | 5.0 | out-of-process, sheds SIGSYS/execve/clobber fragility where available |
| fallback| ptrace + seccomp `RET_TRACE` | 3.5 (3.4 plain) | correctness backstop; cannot defeat true `noexec` |

**Correctness floor = seccomp `RET_TRAP`/`SIGSYS`.** One BPF filter traps the
path-bearing syscalls unless the syscall's `instruction_pointer` is inside our
gate `[__cng_gate_start, __cng_gate_end)`. Every raw `svc` from anywhere —
glibc, musl, Go's runtime, Rust, JIT — traps synchronously, in-process, to the
`SIGSYS` handler, which reads args from the `ucontext`, translates the path into
its own buffer, re-issues the real syscall through the gate, and writes the
result back into the return register. Non-path syscalls run natively. A trapped
call that can block — a socket call on a blocking descriptor, a FIFO's open,
a tracee's read — is not made in the handler, which runs with every signal
masked and would leave it reachable by nothing but `SIGKILL`: the handler
returns into a stub in the gate that makes the call from the guest's own
context, the guest's call itself or the whole dispatch, and a second trap puts
the registers back (`sigsys.c`, the bounce).

**The mmap hook is the choke point** for `noexec`-defeat of dynamically-loaded
code: when `ld.so` tries to `mmap(PROT_EXEC)` a `.so` from the `noexec` rootfs
(which fails natively), we intercept it and read+map the file into anon RW→RX
(`monitor/execmap.c`). The filter tests the arguments rather than the
syscall — `PROT_EXEC` set, `MAP_ANONYMOUS` clear — so every anonymous
allocation a guest makes stays untrapped and only a library's text mapping
reaches the handler. The conversion runs *after* the kernel has refused, so an
exec-permitted mount keeps its real file mapping, its page-cache sharing and
its identity in `/proc/self/maps`; only `MAP_PRIVATE` can be served this way,
since a copy cannot carry `MAP_SHARED`'s visibility.

**The host's own code is let through as the gate is.** The libc arm64emu runs
on makes syscalls of its own once the monitor calls into it -- a thread's
creation, its signal masks, fork, the heap -- so every filter of ours admits a
syscall whose instruction pointer is in an executable segment of an object the
dynamic linker loaded: our image, and the libc and its loader where they are
apart from it. The vDSO is left out, and so is a section of ours, `cngtrap`,
which holds the two svcs that are to trap (the filter probe, the bounce's
completion). The guest's images are none of these: our loader maps them.

**Guest threads are the host's.** A clone that makes a thread is trapped and
made as a pthread of the host libc's on a stack of ours (`monitor/thread.c`),
which enters the guest by `rt_sigreturn` on a frame built from the trap: the
parent's registers with x0 = 0 and the new stack, its FP/SIMD registers, its
mask, and `CLONE_SETTLS`'s thread pointer or the parent's. The new thread first
gives back what its libc gave it that a kernel's new thread has none of (rseq,
a robust list, a clear_child_tid) and takes what the clone asked for
(`CLONE_CHILD_CLEARTID`, the tid words, a private descriptor table or fs). The
guest's robust list and clear_child_tid stay the kernel's, untrapped, so the
kernel processes them when the thread dies however it dies. A thread's exit is
trapped and unwinds to its start routine, for the libc to end the thread as it
ends its own -- the leader's is the kernel's, its code being the group's, and
the last thread's is made an `exit_group`, whose code the parent is told -- and
an exec's de_thread ends its siblings the same way. A thread holds SIGSYS off
from the unwind to its end, and a new one from before its pthread_create until
the `rt_sigreturn` into the guest -- its parent until it has said how the start
went -- so that no request kills either inside its libc, whose locks (the
malloc arena's among them) would stay held, nor the parent while the child is
still reading what it was started from, on the parent's stack; the de_thread
waits for a thread on its way in or out instead (`cng_thread_unsettled`). A fork
is made while no other thread is inside the libc (`cng_thread_fork_begin`): it
waits for one that makes a thread, until that is on its way into the guest, and
for one that leaves, until it is gone, and one that would go in waits for the
fork. bionic's `fork()` leaves its list of threads, and the lock on it, to the
child as it finds them, and a child whose parent had a thread coming or going
just then died at its own first thread, or waited there for good. The forking
thread holds SIGSYS off as well: ended by an exec's de_thread, it left the locks
the libc's `fork()` takes held for the next program. Each thread of ours has a
kernel alternate signal stack of ours while the guest has none, so the SIGSYS
frame of an exit made after unmapping the thread's own stack (musl's
`__unmapself`, bionic's teardown) has somewhere to go; `sigaltstack` is trapped
and answers with the guest's own. A handler of ours does its work on a stack of
ours with the alternate stack it was delivered on disarmed -- by the kernel where
that stack is armed with `SS_AUTODISARM` (ours, from 4.7), otherwise by the
handler, which blocks SIGSYS from before it leaves that stack until the disarm
(the kernel refuses to change the stack SP is on): a SIGSYS sent from elsewhere
in between, a tracer's kick or a kill(2), would be written at that stack's top,
over the frames there. A plain fork is the libc's `fork()`, the
tid words then the guest's call's. The handler's entry switches to the host
context of the thread it lands on -- the pthread's TCB and shadow call stack --
found by tid. A trap's handler is also on the thread's scratch stack from its
first instructions (`cng_hentry_stack`): below the guest's stack pointer goes
the kernel's signal frame, some 4.7 KiB, and nothing of ours, since a guest can
leave little more than that -- the child of musl's `posix_spawn` has 5120
bytes, its arguments right under them. A frame on an alternate stack of the
guest's stays the handler's until SIGSYS is blocked and that stack disarmed, or
a SIGSYS sent from elsewhere would be put over it. What the libc made for such
a thread is the host's, and an exec's sweep leaves it while the thread lives (a
fork child's one thread goes on as the process): glibc and musl carve their
thread record and TLS from the stack we give them, while bionic carves only the
record there and maps the rest (its TLS, a shadow call stack, an alternate
stack), so each thread marks an address inside each of those -- its thread
pointer, x18, the alternate stack bionic set -- and the sweep keeps the mapping
a mark lies in with the guards that abut it. Everything else the sweep judges by
the piece and not by the mapping: the kernel merges anonymous memory of one
kind, whoever asked for it, and a mapping it shows can be the program's on one
side and the monitor's, or the incoming program's stack, on the other. Such a
one is given back but for what is not the program's (`cng_monitor_next`), and a
vfork child's writes are looked for in it the same way; it used to be kept
whole, and what the program had there was left to the next one, resident. The
frame an exec returns through is in the old program's memory, on its signal
stack if it has one, and the sweep leaves that (`g_exec_frame` where the thread
has no scratch slot to tell). Such an address can have a tag in its top byte, as
all of bionic's heap has, which a mapping's has not, so it is compared without
(`cng_untag`). The kernel reads a frame at a tagged address for a thread with the
tagged-address ABI on, and an exec turns that off, so its frame is returned
through by the address less the tag (`leave_by_frame`). And all of our image is
ours, from its first byte to its last, since the gaps the kernel leaves between
its segments are closed before the first program is loaded (`image_close`): the
next to ask for as little memory was given it there. bionic also maps the files
of Android's system properties, each when it first looks up a property that is
in it, and goes on reading them there: what it does for a thread looks some up now
and then, when a mutex of its own is held or a line for the system's log is
written. A program of bionic's maps the same files, and `/proc/self/maps` says
of none whose it is. So the sweep looks for their addresses in the memory the
host's libc had written to when the floor was taken, where that libc keeps
those of its own (`cng_own_libc`), and gives back the rest. bionic's fork child
keeps every thread's record on its list of threads, so it keeps the other
threads' stacks too. Of the scratch stacks the handler's work runs on, keyed by
tid, a fork child keeps the forking thread's, which the handler making the fork
stands on and holds by its index: the child takes it over under its own tid at
that index, and gives the other threads' back.

**The filter is the whole of the interception.** When it cannot be installed
there is nothing left that intercepts, and the invocation — a rootfs, binds,
`-u`, `-l`, `--shared-proc` — cannot be delivered at all. The preflight's
child installs one first, so a kernel or a policy that refuses it hands the
guest to the emulator; one that refuses the real filter all the same is an
error, and `native_run` does not enter the guest against the host's own
paths. (An `svc`
rewriting tier, `-R`, once extended translation to hosts with no filter and
patched sites to trampolines; it was dropped as slower than the trap for an
untranslated call and as the one tier that wrote the guest's text.)

### Coexisting with Android's own seccomp filter

On Android our process already carries the zygote's app seccomp filter, whose
action for non-allowlisted syscalls is `SECCOMP_RET_TRAP` (SIGSYS). Filters
stack and the most restrictive action wins, so we cannot un-block what Android
blocks (e.g. `setgid`/`setuid`/`setgroups` — apps may not change credentials).
Two consequences:

1. A guest syscall Android blocks traps to *our* SIGSYS handler (we own the
   disposition). We must not forward it — the real syscall is blocked.
2. When our handler re-issues a *translated* syscall through the gate, Android
   may block that too. Since the re-issue happens inside the handler, a naive
   design gets a masked seccomp SIGSYS → force-kill.

Two layers handle this:

- **Direct emulation (primary).** The SIGSYS handler passes `trapped=1` to the
  dispatcher. Since our filter only traps syscalls we have explicit handlers
  for, anything reaching the dispatcher's `default` was trapped by *Android* —
  so we emulate `-ENOSYS` directly instead of re-issuing. Credential setters are
  likewise emulated in place: against the fake-identity credential set under
  `--fake-id`; else, for a setter the probe below found refused, from the real
  ids and capabilities by the kernel's own rules — 0 for a call that changes
  nothing, EPERM or EINVAL as the kernel would say (M84). Nothing is re-issued,
  so this does not depend on nested signal delivery.
- **Block-list probe (for re-issued path syscalls).** Some syscalls we *do*
  re-issue (translated path syscalls) are also Android-blocked — notably
  `fchownat` and `mknodat`. At startup, before the rootfs or the program is
  looked up (those lookups use such calls themselves, and nothing catches a
  trap yet), we measure the ambient filter: fork a child that (with only
  Android's filter active) invokes each candidate with harmless NULL args and
  records which trap. The dispatcher then emulates
  the blocked ones as `-ENOSYS` instead of re-issuing. This runs in the child's
  normal flow (not nested), so it does not depend on nested SIGSYS delivery, and
  off Android nothing is blocked so everything re-issues normally.
- **Gate-net (last-resort backstop).** The `SA_NODEFER` gate-net still catches a
  re-issue that the probe missed, but it needs nested seccomp SIGSYS delivery,
  which some kernels don't honor — so it is only a backstop; correctness comes
  from the two mechanisms above.

**Keeping SIGSYS ours and deliverable.** A masked seccomp SIGSYS force-kills, so
the guest must never block SIGSYS or replace our handler. musl does exactly this
at startup (`rt_sigprocmask(SIG_BLOCK, ~[a few RT sigs])`), which neutered us
until we virtualized it. We trap `rt_sigprocmask` and `rt_sigaction`: mask
changes are applied with SIGSYS forced clear (in the SIGSYS handler we edit
`uc_sigmask`, which `sigreturn` restores — re-issuing there would be undone),
`sa_mask` on installed handlers has SIGSYS stripped, and `rt_sigaction(SIGSYS)`
never reaches the kernel: it is answered from a per-process mirror of what the
guest asked for (with the kernel's own EINVAL/EFAULT checks, reset by the
emulated execve as `flush_signal_handlers` would), so the guest can't take over
our slot but sees its own disposition back. A SIGSYS that is not a seccomp trap
— `kill -SYS`, a `raise` — is delivered by our handler to that mirrored
disposition: the default action kills, SIG_IGN drops, a handler runs under its
`sa_mask` (SIGSYS itself being the one bit that stays unblocked), in the guest's
context: its thread pointer and `x18`, out of the host's that our handler runs
in, for as long as it takes (`cng_sig_call_guest`, `monitor/hentry.S`). So do a
tracee's handlers, which the trace hook calls the same way. In a thread other
than the first that has no alternate stack of its own, such a handler for SIGSYS
or the kick's number runs on ours, where the kernel would have it on the
thread's stack: seen by a `longjmp` out of it with glibc's checks, which aborts.

For a real container you want `-u`/`--fake-id` (fake user identity, default
`0:0` root), which emulates the credential syscalls against a synthetic
credential set instead of returning ENOSYS — mirroring proot's `-0`/`-i` and the
way the reference emulator recommends `--fake-id` for apt/dpkg. Each process's
set is its own, inherited across fork, and every guest process still has the
host's ids in the kernel, which is what it tells a socket peer about. So a
process also publishes its set in the guest-PID registry, and `SO_PEERCRED` and
a received `SCM_CREDENTIALS` record name a guest peer by it. After `su - user`,
a session bus is then told its clients are that user (M102). The groups are
published with the ids, and `SO_PEERGROUPS`, another process's status file and
the owner of its `/proc/<pid>` (by which `ps` names its user) come from there
too (M104). Capabilities are all of them for a fake root and none otherwise,
and a `capset` is judged against that set by the kernel's rules, so dropping
them is allowed to anyone (M103).

### Guest ptrace

The native tier uses no ptrace, but guests do — `strace`, `gdb`, `proot` — and letting
those reach the host kernel is worse than refusing them: the tracer sees our own
re-issued syscalls, reads host paths with the rootfs prefix attached, and never
gets the post-`execve` `SIGTRAP`, since our execve is emulated and never enters
the kernel's exec path. So ptrace is emulated like every other kernel service
here, from inside the processes involved: a shared registry created before the
first fork holds one link per traced task, a tracee publishes its stop there and
then parks in a service loop answering `PEEK`/`POKE`/`GETREGSET`/`SETREGSET`/
resume *about itself* over a futex mailbox, and the tracer discovers stops from
its `wait4`. Nothing in that needs host ptrace permission, `/proc/pid/mem` or
`process_vm_readv`, all of which Android's policy can deny.

The stop points are exactly where the guest already reaches our code — the
SIGSYS trap, our signal handlers, the emulated execve, clone and exit — and at
each of them the full register file is addressable, because the AArch64
sigcontext's `regs/sp/pc/pstate` tail *is* a `struct user_pt_regs`. Two things
have to be added on top: a traced task stacks a second filter that traps every
syscall (the base filter only traps the path-bearing set, and strace must see
all of them), and while traced its signals are mediated by handlers of ours that
mirror the guest's own flags — which is what makes a gdb breakpoint, a `brk`
poked into read-only text, arrive as a stop rather than kill the guest. Such a
handler blocks every other signal while it works, as `get_signal` takes one
signal at a time, and runs the guest's handler under the mask the kernel would
give it. The signal a tracer resumes a stop with is delivered by its own
disposition with no stop of its own, and a stop signal's default action is a
group stop. See `monitor/ptrace.c`, `ptsig.c` and `ptstep.c`.

A signal stop publishes the signal's whole siginfo, which `PTRACE_GETSIGINFO`
hands over: the sender, a `SIGCHLD`'s status. An emulated execve gives the
stops a kernel's gives, in its order: the entry stop, `PTRACE_EVENT_EXEC`, and
the exit stop with 0 — or, without the option, the exit stop and then the
legacy `SIGTRAP` (none for a `SEIZE`'d tracee). strace pairs entry and exit
stops by counting them, so one left out puts a whole trace out by a stop.

A stop signal sent to a tracee cannot be a real one, which would freeze the
tracee in its service loop and its tracer with it. It is taken cooperatively,
as the kernel takes one: by one thread, with its signal-delivery stop and the
sender's siginfo first, and then what the tracer resumed it with — nothing, the
group stop for a stop signal at its default (each traced thread of the group
takes one), or delivery by the signal's own disposition. The real parent of a
traced child, when it is not the tracer, is told of the group stop and of the
`SIGCONT` that ends it, as `do_notify_parent_cldstop` tells one: `SIGCHLD`,
and a report in the child's link that the parent's wait collects for
`WUNTRACED` or `WCONTINUED`, since the kernel's own wait never sees a stop the
child did not make in the kernel. `SIGCONT` itself is
sent as well, to be stopped for and delivered like any other signal, and it
flushes the stop signals queued for the group, as the kernel's does. A
`SIGCONT` also asks every `SEIZE`d tracee for a `PTRACE_EVENT_STOP` of
`SIGTRAP` (`JOBCTL_TRAP_NOTIFY`): a listening one takes it at once, a running
one at the kick that brings the request, a stopped one as its stop ends —
after the exit stop of a call it is resumed into — and every one before the
`SIGCONT`'s own stop; a `PTRACE_LISTEN` that finds one asked for takes it at
once. Such a trap, and an `INTERRUPT`'s, reports the group's stop signal while
a group stop is in force, as `do_jobctl_trap` does. It used to be the
listening tracee's alone.

An attach to a process the host has stopped — strace's own start, whose child
stops itself before the `SEIZE`, `strace -p` and `gdb -p` of a stopped job —
finds it in a stop that runs nothing of ours. The kernel makes it a traced task
still in its group stop, which its tracer's wait reports at once, before
`ptrace()` returns: by the stop signal, as `PTRACE_EVENT_STOP` for a `SEIZE`.
So the tracer wakes it with a `SIGCONT` of the host's, and it adopts the attach
into that group stop before it runs a guest instruction (`pt_attach_stopped`);
an `ATTACH`'s own `SIGSTOP` waits behind it, for a resume or a `SIGCONT` to
flush, and the wake itself is taken back unreported where the stop left
`SIGCONT` blocked and queued it (`raise()` blocks everything around its
`tgkill`). A thread attached while a traced sibling holds its group in a stop of
ours adopts into that one. The stop signal is the one the real parent's wait
would report, asked without taking it where the tracer is that parent; one
whose report was taken, or another parent's, says `SIGSTOP`. The wake is the
host's to report: a tracer that is the real parent takes its `WCONTINUED`
report back at once (the `SIGCHLD` is sent all the same), another parent sees
the process continued, and the process's threads not traced run on, as in
every group stop of ours. A process that catches `SIGCONT` would run its
handler for a continue the kernel never makes, and is attached only when it is
next continued. A group stop outlasts the trace: a detach before any
`SIGCONT` stops the process again (`pt_detach_restop`, for the last of its
traced threads), with `SIGSTOP`, as the tracee leaves its stop — a stop the
host reports to the real parent, which a tracer that is that parent takes back
when the parent had taken the report of the stop it attached in.

An attach to a running task is the tracee's to adopt, when it takes the kick
that carries it, and the tracer's `ptrace()` returns once it has: the kernel's
makes the task a tracee before it returns, and a signal sent to it from then
on reaches the tracer, an ignored one too. One sent before the adoption met
the untraced task's disposition — a default `SIGCONT` right after a `SEIZE`
was dropped, and its stop never came. Adopted means the tier's signal
handlers are in, which are process-wide: until they are, a fatal signal a
sibling takes is the host's default action, and the group's status never
reaches the tracer (the tracee was reported killed by `SIGKILL`). The tracee
claims the attach before it adopts it and lets the tracer go only after.
The wait is short, and not made for a task that cannot take the kick (one
the host keeps stopped, one on its way out), which adopts the attach when it
can.

A tracer's wait takes its children and its tracees in the kernel's order, not
the link table's: the calling thread's children, the oldest first, then the
tracees it attached, the latest first, then every other thread's the same way
(`pt_wait_turn`). The links carry the thread that attached and the number of the
attach; which thread made each child, in what order and with which exit signal
is a table of the process's own (`g_kids`), kept from the start, since a process
may have children before it traces. The host's own children are asked for with
a look that takes nothing, and what is first is taken after. A tracee belongs to
the thread that attached it: another's request is `ESRCH`, and `__WNOTHREAD`
finds only the caller's. The thread's end lets its tracees go, running or
stopped, with the signal of a stop still to be delivered
(`cng_pt_thread_ends`, `PT_LET_GO`), or kills them under
`PTRACE_O_EXITKILL`; so does an `execve` by another thread of its process. They
used to stay as they were, a stopped one for good. A `SIGKILL` sent to a tracee
by any of the calls that send one, `pidfd_send_signal` included, ends its stop
at once (`cng_pt_killed`): no wait is told of it any more, and a request is
`ESRCH`. The programs that check this are chroot mode's (`waitorder`, `letgo`,
`waitid_tracer`, `waitsel`), run here by `m18_ptrace.sh`.

`waitid` takes `__WALL`, `__WCLONE` and `__WNOTHREAD` since Linux 4.7 only. On a
kernel that refuses them the base filter traps a `waitid` that has one, of a
process that traces nothing too, and the table of children answers for the kind
(`cng_pt_waitid_kinds`). A clone child is asked about with `wait4` there, which
finds it, but also takes what it finds, an end included. So one that may have
something for a wait that is to leave it there (`WNOWAIT`), or that asks for no
end, cannot be told of: where nothing else has its turn, that wait gets the
`EINVAL` the kernel has for the option (`pt_kid_unseen`). `P_PGID` with 0, the
caller's own process group, is taken since 5.4 only: on an older kernel the
filter traps that one as well, and the wait is made for the group's number
(`cng_pt_waitid_own_group`).

Any process may find itself a tracer, or the parent of a traced child, by what
its child does: `PTRACE_TRACEME` is the child's call. So `wait4` and `waitid`
are trapped for every guest, from the start. One of a process that traces
nothing, and has no traced child with a stop to report, is the kernel's: made
in the handler where it only looks (`WNOHANG`), and from guest context where it
can block (`cng_pt_wait_route`). Before it blocks, its thread is entered in a
table of waiters next to the links; whoever makes such a process a tracer, or
has something to report to it, kicks the threads that are there, and they ask
again. The child used to kick the whole process, at its `PTRACE_TRACEME` and at
each of its stops, and the kick is a handler: a parent's `nanosleep`, `poll`,
`epoll_wait` or `sigtimedwait`, in whatever thread, came back `EINTR` for a stop
of its child that a kernel's parent sleeps through.

A wait of the registry's is polled in the `SIGSYS` handler, and cut short by a
signal the guest takes delivery of the way `do_wait` is, with `ERESTARTSYS`:
made again under an `SA_RESTART` handler, `EINTR` without one. Every signal is
blocked there, and one that the process ignores but its first thread blocks is
queued all the same, for another thread to be woken by: its `epoll_wait` or
`sigtimedwait` is over with `EINTR`. So the four signals that are ignored by
default, `SIGCHLD` first among them, are let in for the length of such a wait,
and of a request that lets a tracee run, while they have no handler to run
(`pt_poll_open`). What is left is the handler's way in and out: a `SIGCHLD` the
program ignores, sent in those microseconds, still wakes another thread.

A stop does not keep a tracee alive: a `SIGKILL` ends it, and so does the
`exit_group` of another thread of its process. A request waits for the parked
tracee's answer, so the wait looks whether there is still one to give it, and
is `ESRCH` when there is not (`pt_cmd`), as `ptrace_check_attach` is. A
tracee that is no child of the tracer's and died so is reported to its wait
(`pt_reap_dead`) with the status the kernel's `do_group_exit` ends every thread
of a dying group with: the `exit_group`'s code, the fatal signal, or 0 for the
threads an exec ends. The thread that makes the death leaves it in the link of
every other traced thread of its group (`cng_pt_group_exit`) — an
`exit_group` is trapped in every thread for it, traced or not, once a process.
`SIGKILL` is reported only where nobody left one; it used to be every such
death's.

The threads a tracee makes are followed as its processes are: under
`PTRACE_O_TRACECLONE` (a thread's clone is a "clone" event, its exit signal not
being `SIGCHLD`), unless `CLONE_UNTRACED`, the creator reports
`PTRACE_EVENT_CLONE` with the new tid, and the thread — a pthread of the
host's (`thread.c`) — claims its link before the tid is out, then takes an
auto-attached task's first stop before its first guest instruction:
`PTRACE_EVENT_STOP` for a `SEIZE`d tracer, `SIGSTOP` for an `ATTACH`ed one,
with the frame it enters the guest with as its registers (x0 0, clone's
return in a child). It has no clone of its own to end: its first syscall stop
is an entry. It used to go unfollowed, so `strace -f` showed a threaded
program's main thread and not the threads it starts.

`NT_ARM_SYSTEM_CALL` is the kernel's `regs->syscallno`: the number of the call
in progress — x8's low 32 bits, as the tracer left it at the entry stop — at
the call's own stops (entry, exit, the events it reports), and -1 at every
other, where what a tracer writes lasts until the kernel is entered again: the
next trap, or a frame other than the one the last such stop left, which the
guest ran on to. `orig_x0`, x0 as the trap found it -- or as the tracer leaves
it at the entry stop, for a call that is made (e057b9477232, in every stable
kernel) -- is kept with the call: `PTRACE_GET_SYSCALL_INFO` reports it, and a
restart is made from it.

A signal of the guest's also lands wherever the thread is. In guest code it is
stopped for there, the kernel's place. In a call the dispatcher makes from
guest context (a bounced one) it is not: the kernel stops
for a signal on the way back to user space, after the call's exit stop. So the
handler holds it back — pending again with its own siginfo, blocked by the
frame's mask — and the end of the dispatch lets it go at a point of ours
(`cng_pt_deliver` in the gate), where the handler puts the frame back to the
guest's registers before the stop is reported and the guest's handler runs. One
that interrupts the guest's own call (`reissue_svc`) cuts the call short as the
kernel's would: the exit stop shows the call's restart code (`-ERESTARTSYS` for
a read), and the signal's stop finds the call at its `svc` with `orig_x0`, to
be made again after it, or turned into `EINTR` by a handler without
`SA_RESTART`. One pending as that call is about to be made is let go just
before it (`cng_pt_unhold`), and the call is made after it. A call a signal
finds at its `svc` was not made yet, unless the kernel put it back there to
restart it; the usual case is a signal that came at the call's entry stop. The
kernel goes on into such a call with the signal pending, so that one with no
need to wait has its result and one that would wait is cut short. The tier
cannot, and asks the same question first (`pt_unmade_code`): a call that would
not wait — a descriptor that is ready, or one nothing interrupts, like
`FUTEX_WAKE` — is made after the signal, and only the rest are cut short. All
of them used to be: `FUTEX_WAKE` came back `EINTR`, which a Go program under
`strace -f` died of. The bounce stubs are put back in place, as for a kick. A
stop signal a call sends its own thread is taken once the call is over, the
same way.

A running task is reached by a kick signal of ours, and the kick lands wherever
the thread is — which, for a thread blocked in a call made on its behalf, is
inside the monitor: a bounce stub, or the dispatcher itself.
The stop has to show what the kernel shows there, the thread's own registers
with the call's arguments in place and `pc` at its syscall instruction, and the
call has to be made again when it ends, with whatever the tracer left in the
registers. The stubs hold the guest's registers in a
record, so the kick's frame is put back to the guest's state, as if the call
were not yet made or already over. The dispatcher's frames cannot be stepped
out of: its stop reports the guest's registers from the dispatch's own record,
and a tracer that changes them abandons the call in flight, which is then made
again as the tracer left it. The kick is `SA_RESTART`, so a call it interrupts
is restarted rather than failed with `EINTR`. That covers what the kernel
restarts after any `SA_RESTART` handler. A `ppoll`, `pselect6` or
`epoll_pwait` without a mask, or a `nanosleep`, that the guest makes natively
-- the filter lets them through -- is one the kernel restarts only when no
handler runs at all, or never cuts short for an attach, and the kick is a
handler: such a call came back `EINTR`, with `orig_x0` gone from the frame
(strace's own start SEIZEs a child in `pause()` and kills it, and the child
exited 0 first). So the tracer reads the call the task is blocked in from
`/proc/<pid>/task/<tid>/syscall` before it kicks, and the kick's handler
puts it back at its svc to be made again where the frame shows that call
come back `EINTR` (`cng_pt_attach_rewind`). Of a task that is traced already
the tier knows what it is in, its calls being trapped.

A relative sleep or a timed `FUTEX_WAIT` is not to be made again, which would
sleep the whole of its time once more. The kernel goes on with what is left of
it by a call of its own, `restart_syscall`, and keeps what that needs until the
thread returns from a handler by `rt_sigreturn`. So the kick's handler does not
return: it puts the guest's registers in place itself and makes
`restart_syscall` from guest context, in the gate (`cng_bounce_again`;
`ptrace.c`, "a sleep a handler of ours cut short"; `sigsys.c`, "the rest of a
sleep"), and the sleep is over when it was to be. A tracer sees it as it does a
kernel's, as `restart_syscall` at the next entry stop. Nothing else may run on
top of the kick and return in between, so a request that comes as a `SIGSYS`
(below) is held until the thread is out (`cng_pt_hold_requests`). Where the
frame has state that cannot be put back from user space (ZA, POE, a guarded
control stack), or the host has no `restart_syscall` -- `arm64emu chroot` is
one, asked at the start --, the call is made again with its whole time.

A call that is put back at its svc is not being made until the thread gets
there, and something may come first: an `INTERRUPT` or a signal right behind a
`SEIZE`, whose tracer is told of the attach while the kick's handler still runs;
a signal sent in a stop, or behind one that the tracer suppressed. The kernel's
task is in its call all that while, and the call is cut short. So the thread
keeps what was put back (`pt_back_set`), until it enters the kernel again, and a
stop or a signal that finds the frame there settles that call by the kernel's
rules (`pt_back_cut`): `EINTR` for an `epoll_pwait`, and for a `ppoll` under a
handler, where the call would have been made, whole, after the stop or the
handler.

Not as on a kernel: an `epoll_pwait` the guest makes natively under a `SEIZE`
that asks for no stop starts over with its whole timeout, which no kernel call
says the rest of; and where that file cannot be read -- under `arm64emu chroot`
among them, which does not serve it -- the call an attach finds the task in is
`EINTR`.

The kick is an ordinary signal, and a thread can block it, where the kernel's
attach is a `SIGSTOP` no mask holds back. To a thread whose mask holds the
kick, the request also goes as a `SIGSYS` of ours, the one signal a guest can
never block, and is sent again while it is not taken. It is taken where it
lands only in guest code; in the host's -- ours, or the libc's that ours calls
into -- it is left for the handler underneath, or for the next time it is
sent. A standard signal
absorbs a trap the thread takes while it is pending, so the handler makes a
call that was skipped that way again. It judges whether the call trapped by
running the installed filters over it, and whether a handler of ours already
answered it by the frame that handler returned to, noted in the thread's
scratch slot.

Whether a task carries the filter a trace stacks is kept per task, but a thread
or a fork child that a traced task makes later inherits the filter from the
kernel without that record. So the filter tags its traps with data the
handler receives as `si_errno`, and the first tagged trap tells the new task
that it carries it. A trap displaced as above has no tag. For that one the
handler asks the kernel with a call only that filter traps. (A tracer used to
stack one of its own, for its waits and the signals it sends, and a task could
carry either or both. Those calls are trapped for every guest now.)

### Known hazards (why the tiers exist)

- `execve` erases the in-process handler → emulate `execve` via the loader.
- `execve` from a multithreaded program: the kernel's `de_thread` kills every
  other thread and gives a non-leader caller the leader's identity, and neither
  can be had from userspace directly → every sibling is sent a thread-directed
  `SIGSYS` carrying a die request (the one signal the guest can never block),
  and a non-leader caller hands its planned exec to the group leader over the
  same signal and exits, so the leader carries it and the new program is one
  thread whose tid is its pid. A thread whose `execve` comes while another's is
  under way waits for its turn, as at the kernel's `cred_guard_mutex`: the one
  before it may yet be refused. For the request to reach every thread, the
  waits that install a mask of their own (`rt_sigsuspend`, `rt_sigtimedwait`,
  `ppoll`, `pselect6`, `epoll_pwait[2]`) and `signalfd4` are trapped when they
  carry a mask and `SIGSYS` is taken out of it; on the `SIGSYS` tier such a wait
  is run from the guest's own context through a stub in the gate, since the
  handler, which runs with every other signal blocked, cannot run it itself.
- A call that blocks inside that handler cannot be interrupted at all: a
  server in `accept` outlived `SIGTERM`, `^C` did not reach a FIFO's `open`, a
  guest handler ran only after the call returned, and a ptrace attach, whose
  kick is masked with the rest, hung its tracer → every trapped call that can
  block is bounced into guest context the same way, where the kernel's own
  rules interrupt and restart it.
- The guest (notably Go) can clobber the `SIGSYS` handler or block the signal →
  virtualize `rt_sigaction`/`rt_sigprocmask`/`seccomp`/`prctl`. A guest filter is
  layered on top of ours by the kernel and governs the syscalls the handler
  re-issues through the gate as well, so `seccomp(2)` is refused `ENOSYS` and
  `prctl(PR_SET_SECCOMP)` `EACCES`; `PR_GET_SECCOMP` and the `NO_NEW_PRIVS` pair
  report the guest's own state rather than the bits we set to install the filter
  — and the `no_new_privs` half is kept per *task*, the way `task_struct` keeps
  it, so one thread setting it does not answer for its siblings.
  The remaining prctl ops are real process state and stay untrapped (the filter
  tests `args[0]`).
- `SIGSYS` signal-stack correctness on guest-created threads → per-thread
  `sigaltstack`, validate against Go.
- `execmem` denied → no in-process path exists on a true `noexec` mount; the
  preflight finds that out before the point of no return, and the emulator,
  which reads guest code as data, runs the guest there.

- A guest's `CLONE_VFORK|CLONE_VM` cannot share the address space, whose child
  would run the monitor on its parent's memory → it is a fork whose parent
  waits, as the kernel's does, until the child has exec'd or exited, and stores
  what the child wrote meanwhile (`monitor/vfork.c`): the child finds the
  private pages it has stored to in `/proc/self/pagemap` and hands them over
  through a shared box. Of a parent with other threads, which run on and store
  things of their own, it is the calling thread's frames alone, and what the
  child changed in them is told by a copy it takes before its program goes on:
  one made in the parent, before the fork, has a neighbour's store between the
  two for the child's. The calling thread's rseq area is left out, since the
  kernel writes there which CPU a thread is on, in the child as in the parent.
  So is the signal frame the parent is to return through, where that is on an
  alternate stack of the guest's: the child's calls leave frames of its own in
  the same place, and one of those was what the parent went on by. Both are left
  out by the byte, since the program has memory of its own beside them. The
  parent leaves out the stack its handler is on as well, where that was mapped
  for the one call (a thread with no scratch slot): nothing the child can look
  at says whose it is.
  What only a shared address space would show (an mmap or an munmap in the
  child, a page marked `MADV_WIPEONFORK` or `MADV_DONTFORK`) stays the child's.
- A fork copies the descriptor table, and in it whatever the monitor has open
  for another thread's call → a path call served in the handler, which is over
  soon, runs in a window the fork waits for the end of, and a descriptor held
  for as long as a call blocks is on a list the child closes from
  (`monitor/pin.c`, `cng_fdwin_enter`, `cng_ownfd_add`).
- A pin takes a number or two in the guest's own table, which can be full → the
  pin is then held by a process forked for it, whose copy of the table has
  room, and reached through that one's `/proc/<pid>/fd` (`monitor/pin.c`, "a
  full table"). An `openat` with one free number gets it.
- `/proc/self` is the process's *main* thread, whichever thread asks. A thread
  can have a descriptor table of its own (a clone without `CLONE_FILES`,
  `unshare(CLONE_FILES)`), and a link read in the wrong table names another
  file, where the resolver believes it; and the main thread can be gone while
  others run on (`main()` ending in `pthread_exit`), a zombie from then on, for
  which nothing under `/proc/self` leads anywhere → each thread names what it
  reads of its own process under its own number, `/proc/<tid>`, which the kernel
  finds for a thread as it does for a process, and sooner than through `self`'s
  link (`monitor/pin.c`, `cng_own_name`). That is from the first thread the
  process makes, before it is made (`cng_own_threads`): no name is in use at the
  change, whatever the main thread does later. Where `/proc` numbers tasks for
  another pid namespace than the process's, it is `/proc/thread-self`.
- The main thread that ends so is the host's own zombie, in the tier: what
  `/proc` says of it, a kernel says → the views written for the process
  (`cmdline`, `maps`, `mounts`, the `exe`, `cwd` and `root` links, ...) are not
  for its names any more, which are left to the host once it has the thread as
  a zombie, and not a moment sooner: its `root` link leads out of the rootfs
  until then (`cng_proc_ended`). The registry carries it for the other
  processes (`struct proc_ent`, `ended`). An `execve` made by a thread after
  that has no main thread to run on (above), and the new program runs on the
  thread that made it: it works, but its tid is not its pid, and `/proc/self` is
  still the zombie's for what the host answers there (`fd`, `maps`, `status`).
- The guest's buffers are copied by `process_vm_readv`/`writev` on ourselves --
  by the calling thread's number, since the process's finds no memory once its
  main thread has ended, and every path was `EFAULT` then --
  which is GUP, and since 6.5 (6.1.37 of the 6.1 series) that grows no stack →
  a buffer in the part of its stack a guest has not reached yet would be
  `EFAULT`, where a system call's own copy grows the stack over it. The byte
  the pair stopped at is read by a futex call, which faults as any call's
  argument does, and the rest is asked for again (`monitor/uaccess.c`,
  `user_touch`).
- A trap's `SIGSYS` makes the kernel look for a *synchronous* signal queued on
  the thread first, and it goes by the number and a positive `si_code` alone,
  not by the mask (`dequeue_synchronous_signal`) → a `SIGSEGV` a thread has
  queued to itself with a fault's code while it blocks it is delivered at its
  next trapped call, blocked or not. Nothing of ours can take that back; a
  crash handler, which queues one so and returns, never sees it. Queued to the
  process it stays where it is
  (`tests/arm64emu/chroot/fixtures/faultqueue.c`).

## Where the tier and the emulator differ

A guest is not to notice which tier runs it, and the suite's M30 asks both the
same: every C test of chroot mode's suite and every self-checking fixture runs
under each, and the two must print the same. What still differs is listed in
`tests/arm64emu/chroot/native/parity/`, a file per test: its reason, then the
exact difference. (Or it is the host kernel's own answer, which a guest of the
tier gets: M30 asks the kernel itself.) In short:

* the tier has no mounts of its own (`umount2` is `ENOSYS`), and refuses a
  guest's seccomp filter, which would judge the monitor's calls as well;
* a tracer is told of its tracee's stops by a `SIGCHLD` with no `CLD_*` siginfo,
  since the kernel lets no process queue another one; a tracee that dies is its
  real parent's to reap at once; and a tracee's death by `SIGKILL` is found by
  its tracer's wait, not announced;
* `VmSize`, `VmData`, `VmStk` and the data segment and break in
  `/proc/<pid>/stat` are the host process's;
* a synthesized `/proc` file is a memfd to `mmap`, `copy_file_range` and
  `FICLONE`;
* a `vfork` child's writes below its parent's stack pointer (on a signal stack,
  those on that stack) stay its own, and
  it grows a stack no further than the parent's `RLIMIT_STACK`; and a clone
  child keeps its exit signal over an exec;
* on Android, what the app filter and SELinux refuse the process is refused the
  guest where nothing traps it or a libc is meant to fall back: `faccessat2`,
  the robust list calls, a second open of a memfd, a user namespace, two
  ioctls (`FIONREAD`, `SIOCOUTQ`) on the netlink stand-in.

## Build & test

The tier is arm64emu's own code, compiled into it where the target is AArch64
(the Makefile's `ARM64EMU_NATIVE`), in every build of it there: the program,
the embedded one (`-DANDROID_JNI`), the Android-behavior one and the AArch64
cross build, `arm64emu-a64`, a static PIE. On an x86_64 host the suite runs
that cross build under arm64emu's own chroot mode, which applies a guest's
seccomp filter (`RET_TRAP`, `SIGSYS`) as the kernel does — qemu-user does not,
and cannot run the tier at all — and natively on AArch64; every test is a
guest's, through the filter ([native-testing.md](native-testing.md)).

The monitor makes its syscalls through its own gate and calls nothing of the
libc but its mem/str, so the SIGSYS handler has no re-entrancy hazards and no
dependence on the libc it happens to be linked with; the code before the
point of no return (the preflight) is ordinary libc code. Every handler of
ours is entered through one entry (`monitor/hentry.S`) that runs it on the
host's thread pointer and gives the interrupted one back on the way out; the
guest's FP/SIMD registers are the signal frame's to keep in a handler, and a
save area's of the gate's in a dispatch bounced to guest context (`rt/gate.S`,
`cng_bounce_dispatch`), which hands them back for the guest's own call and to
a ptrace stop. The stack protector's canary is the global `__stack_chk_guard`,
not Bionic's TLS slot (`-mstack-protector-guard=global`, for the tier and for
`lib/link2symlink`, which it runs): a bounced dispatch runs on the guest's
thread pointer. On Bionic the global is the tier's own, seeded from
`AT_RANDOM` by a constructor (`rt/rt.c`). Its syscall numbers are its own
table too (`include/cng/unistd.h`, the stable AArch64 ABI spelled out) rather
than the build host's `<asm/unistd.h>`: what the filter traps and refuses must
not depend on how old the headers were where the binary happened to be built,
and `rt/unistd_check.c` holds the table against those headers at build time
where the host has them.

The tier shares the process with the emulator's code but none of its state:
the two meet in `native.h` and in `lib/link2symlink`, whose host table
(`l2s_host`) each tier points at its own. Their sessions do not meet either: a
`--shared-proc` registry and the System V IPC namespace are each tier's own,
while the hardlink groups `-l` makes on disk are one format, read by both.
