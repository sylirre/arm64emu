# M18 ptrace(2) emulation tests (sourced by tests/arm64emu/chroot/native/run.sh).
#
# Differential against the real kernel: tests/arm64emu/chroot/native/guests/pt_probe.c is built twice —
# once as the AArch64 guest, run under the native tier, and once for the host, run
# directly — and the two must print the same lines. What it prints is protocol
# only (stop kinds, wait statuses, event codes, exit codes), so the comparison
# holds across architectures; the host build is the oracle wherever the native tier
# needs an emulator, and on an AArch64 host the same binary run without
# the native tier is a same-architecture oracle for free.
#
# The guest has to be one whose syscalls the native tier actually intercepts: every
# guest, which the seccomp tier traps, in a view with something in it.
echo "== M18: ptrace =="

PT_DIR=$(mktemp -d)
PT_GUEST="$PT_DIR/pt_guest"
PT_ORACLE="$PT_DIR/pt_oracle"

# The oracle: on a host that runs AArch64 binaries directly, the guest build
# itself (no arm64emu in the way); otherwise a host-native build.
pt_oracle_build() {
    if [ -z "$ARM64EMU_NATIVE_EMU" ]; then
        PT_ORACLE=$PT_GUEST
        return 0
    fi
    for c in ${HOSTCC:-} cc gcc clang; do
        have "$c" || continue
        # Same optimization level guest_cc uses: the breakpoint scenario pokes
        # over a function's first instruction, so both sides must have been
        # compiled the same way for the comparison to mean anything.
        "$c" -O2 -o "$PT_ORACLE" tests/arm64emu/chroot/native/guests/pt_probe.c 2>/dev/null && return 0
    done
    return 1
}

# One scenario, both ways. Each side is given its own binary's path after the
# scenario name (the exec scenarios re-exec themselves).
#
# The guest side runs with an identity bind of the scratch directory, which the
# legs that come back to this view want by its name; the monitor is there over
# any view.
PT_TIER="-b $PT_DIR:$PT_DIR"
PT_TIER_NAME=

# pt_case SCENARIO [LACKING WHY] — LACKING is the line the kernel side prints
# when this host's kernel predates what the scenario asks for. There is no
# reference to compare with then: the emulation answers as the kernel uname
# advertises, not as the one underneath, so the leg is skipped, saying WHY.
#
# A line of the kernel's is left out: a stop that a killed tracee is found in
# now and then on its way to its end (sc_stopdeath). One of the tier's counts.
pt_case() {
    _sc=$1
    _oracle_out=$(cd "$PT_DIR" && timeout -s KILL 60 "./$(basename "$PT_ORACLE")" \
        "$_sc" "./$(basename "$PT_ORACLE")" 2>/dev/null |
        sed -e '/^stopped by 31 on its way to its end$/d' \
            -e '/^stopped by 133 on its way to its end$/d')
    if [ -n "${2:-}" ]; then
        case "$_oracle_out" in
        *"$2"*)
            skip "ptrace $_sc: $3"
            return ;;
        esac
    fi
    # shellcheck disable=SC2086  # $PT_TIER is a deliberately split arg list
    _guest_out=$(run_t 90 $PT_TIER / "$PT_GUEST" "$_sc" "$PT_GUEST" 2>/dev/null)
    if [ "$_oracle_out" = "$_guest_out" ]; then
        pass=$((pass + 1))
        printf '  ok   ptrace %s matches the kernel%s\n' "$_sc" "$PT_TIER_NAME"
    else
        fail=$((fail + 1))
        printf '  FAIL ptrace %s diverges from the kernel%s\n' "$_sc" \
            "$PT_TIER_NAME"
        printf '       kernel: %s\n' "$(echo "$_oracle_out" | tr '\n' '|')"
        printf '       guest : %s\n' "$(echo "$_guest_out" | tr '\n' '|')"
    fi
}

if ! guest_cc_report "$PT_GUEST" tests/arm64emu/chroot/native/guests/pt_probe.c; then
    :
elif ! pt_oracle_build; then
    skip "ptrace: no host compiler for the differential oracle"
else
    # The tracee side: stops, resumption, and the exit status reaching the
    # tracer.
    pt_case basic
    # Syscall-entry/exit stops for every syscall, which is what strace needs and
    # what the stacked trap-everything filter exists for.
    pt_case sysstop
    # PTRACE_GET_SYSCALL_INFO, which modern strace prefers over pairing the
    # stops itself. A kernel before 5.3 answers it EIO (Android 4.19 devices).
    pt_case sysinfo "syscall_info unsupported" \
        "the host kernel predates PTRACE_GET_SYSCALL_INFO (5.3), so it is no reference"
    # A tracer cancelling a syscall at its entry stop and substituting the
    # return value — proot's whole method.
    pt_case cancel
    # Reading and writing the tracee's memory.
    pt_case poke
    # Signal-delivery stops: suppressed, and delivered.
    pt_case signal
    pt_case deliver
    # PTRACE_O_TRACEFORK: the event stop, the new pid, the auto-attached child.
    pt_case fork
    # ptrace survives an emulated execve, with and without TRACEEXEC.
    pt_case exec
    pt_case execstart
    # The arguments a tracer reads are the guest's own: a path syscall stops
    # before the native tier translates it, so no host path (and no rootfs prefix)
    # reaches the trace. This is the specific way native host ptrace was wrong.
    pt_case patharg
    # PTRACE_O_TRACEEXIT: the stop before the death, and the status that is
    # about to be reported.
    pt_case exitstop
    # gdb's two mechanisms: a breakpoint poked into read-only text, and
    # single-stepping (which no hardware here can do for us).
    pt_case break
    pt_case step
    # Two threads of one tracee stepped at the same time, through the same
    # code. The step record used to be one per process, so the second plant
    # lost the first's original word; and a thread running through a sibling's
    # planted instruction must wait for it rather than take the trap.
    pt_case step2
    # PTRACE_ATTACH to a process that is already running, and DETACH.
    pt_case attach
    # The FP/SIMD register file at an attach stop and at a syscall stop, read
    # and written, and the length rules GETREGSET applies to every regset.
    # crashpad reads it from every thread of a crashed process, and every
    # attach stop answered EINVAL: the stop had not kept the signal frame the
    # registers were in, and a stop without one had none to keep. The frame's
    # FPSIMD record was also read as if it were the ptrace layout, so even a
    # stop that had one returned the registers shifted and lost a write.
    pt_case fpregs
    # NT_ARM_TLS: TPIDR_EL0 and SME's TPIDR2_EL0 since 5.19, the second 0 and
    # a write of it ignored on a CPU without SME. The emulation gave one word,
    # so a two-word read was cut short and a write of 16 bytes refused. The
    # regset is AArch64's: an x86-64 kernel has none to compare with.
    if [ -z "$ARM64EMU_NATIVE_EMU" ]; then
        pt_case tls "tls get 16: iov_len 8" \
            "the host kernel predates the two-word NT_ARM_TLS (5.19), so it is no reference"
    else
        skip "ptrace tls: NT_ARM_TLS is AArch64's, and the oracle here is an x86-64 kernel"
    fi
    # The order of a tracee's stops around its signals, the kernel's: a
    # signal a call sends its own thread (a tgkill of itself, a write's
    # SIGPIPE) after that call's exit stop, two pending signals lowest first,
    # one at a time; a death by signal with its PTRACE_EVENT_EXIT; a signal
    # the tracer substitutes delivered by its own disposition with no second
    # stop, a substituted SIGSTOP making a group stop. A call made from guest
    # context (a bounced one) was stopped in the middle of, ahead of
    # its exit stop; the second of two signals nested over the first; the
    # exit event was skipped; a substitute was raised anew -- stopped for
    # again, and a SIGSTOP stopped the process for real.
    for _sc in sigafter sigdeath sigpair subst; do
        pt_case "$_sc"
    done
    # What strace -f and a shell's job control lean on: an execve's exit stop
    # after its exec event (or before the legacy SIGTRAP), a fork child's
    # first call's exit stop, a traced program's wait4 made again under an
    # SA_RESTART handler, and a traced child's stop and continue reaching its
    # parent's waitpid(WUNTRACED/WCONTINUED) -- with the SIGSTOP's own delivery
    # stop before the group stop, and SIGCONT delivered to its handler. strace
    # was one stop out from every exec and every fork on, the wait answered
    # EINTR, and the parent waited forever. The exec's exit stop is told
    # from the next call's entry by its number, which a kernel before
    # de6921856f99 (6.0, and the stable trees from 5.10) forgets at the exec:
    # -1 there (Android 8's 3.18), where the emulation answers as 6.1 does.
    for _sc in execsys execsys0; do
        pt_case "$_sc" "execve exit 0 at another call's stop" \
            "the host kernel predates de6921856f99 (the syscall number kept across an exec), so it is no reference"
    done
    for _sc in forksys waitrestart jobctl; do
        pt_case "$_sc"
    done
    # An attach to a process stopped already -- strace's own start (its child
    # stops itself, the tracer SEIZEs it and sends SIGCONT), strace -p and
    # gdb -p of a stopped job: the kernel reports the group stop it was in at
    # once, a SIGCONT asks a SEIZE'd tracee for an EVENT_STOP ahead of its own
    # stop (running or not), and a detach before any SIGCONT leaves it
    # stopped. The emulation attached it only once something continued it.
    pt_case seizestop
    # A SEIZE of a child blocked in a call the filter lets through -- a ppoll
    # or an epoll_pwait without a mask, a nanosleep -- leaves it in its call;
    # the kick ended each with EINTR (strace's start SEIZEs a child in pause()
    # and kills it, and the child exited 0 first). The tracer reads the call
    # from /proc/<pid>/task/<tid>/syscall, which arm64emu chroot does not
    # serve.
    if [ -z "$ARM64EMU_NATIVE_EMU" ]; then
        pt_case seizewait
    else
        skip "ptrace seizewait: the tracer reads the blocked call from /proc/<pid>/task/<tid>/syscall, which arm64emu chroot does not serve"
    fi
    # A sleep with a stop in the middle of it goes on and is over on time: the
    # parent's or the tracer's own, by the call, and a tracee's. The emulation's
    # signals, in both of them, ended it with EINTR. What an attach finds a
    # tracee in is read from the same file, and the rest of a sleep slept by
    # restart_syscall, neither of which arm64emu chroot has.
    pt_case early
    if [ -z "$ARM64EMU_NATIVE_EMU" ]; then
        pt_case sleepcut
    else
        skip "ptrace sleepcut: needs /proc/<pid>/task/<tid>/syscall and restart_syscall, which arm64emu chroot does not serve"
    fi
    # An INTERRUPT or a signal right behind a SEIZE cuts short the call the
    # tracee was asleep in, and so does a signal sent in a stop, or behind one
    # that the tracer suppressed. Each found the call put back at its svc and
    # not made again yet, and it was made after: an epoll_pwait slept its whole
    # time anew (sleepcut, now and then), and a ppoll went on behind the signal
    # sent to end it.
    if [ -z "$ARM64EMU_NATIVE_EMU" ]; then
        pt_case seizenext
    else
        skip "ptrace seizenext: the tracer reads the blocked call from /proc/<pid>/task/<tid>/syscall, which arm64emu chroot does not serve"
    fi
    # What a handler finds of its thread's own, errno and its like: it is the
    # tier that calls a tracee's handlers, and anyone's for SIGSYS, and it did
    # on the host's thread pointer. A traced bash died of it under Bionic.
    pt_case handlers
    # The threads a tracee makes, followed under PTRACE_O_TRACECLONE: the
    # creator's EVENT_CLONE naming the tid, the thread's first stop before
    # its first instruction, an entry for its first syscall stop; and the
    # status a thread its group's death ends is shown with -- the
    # exit_group's code, the signal, 0 for an exec -- here and for a thread
    # SEIZE'd by its tid, whose group a thread nobody traces ends. The
    # emulation followed no thread, and reported such a death as SIGKILL.
    pt_case clonethr
    pt_case groupexit
    # NT_ARM_SYSTEM_CALL, regs->syscallno: the call's number at its stops, -1
    # at every other, a write there lasting the way back to user space; and a
    # read cut short by a signal -- ERESTARTSYS at its exit stop, the signal's
    # stop at the svc with x0 as the read was made, the restart that read.
    # Both are AArch64's: an x86-64 kernel shows neither.
    if [ -z "$ARM64EMU_NATIVE_EMU" ]; then
        pt_case scnum
        # The restart is made with x0 as the tracer left it at the entry stop,
        # since e057b9477232 (orig_x0 kept in step with it, in every stable
        # kernel) -- the answer the emulation gives; a kernel before it
        # restarts the read as it was made.
        pt_case restart "signal stop: pc at the svc, x0 own" \
            "the host kernel predates e057b9477232 (orig_x0 follows a tracer's x0), so it is no reference"
    else
        skip "ptrace scnum, restart: NT_ARM_SYSTEM_CALL and arm64's restart are AArch64's, and the oracle here is an x86-64 kernel"
    fi
    # PTRACE_ATTACH to a thread blocked in a syscall, which is where a crash
    # reporter finds most threads: the stop shows the call the kernel's way —
    # the thread's own registers, its arguments in place, pc at the syscall
    # instruction — and the call is made again when the stop ends, with what
    # the tracer left in the registers. A call the emulation was making for the
    # thread showed the monitor's own pc and sp, one made in the SIGSYS handler
    # could not be stopped until it returned (the attach hung), and the kick
    # that stops a thread ended its call with EINTR.
    pt_case blocked
    # ...and the same with every signal blocked in the thread, as GLib's are.
    # The kernel's attach is a SIGSTOP, which no mask holds back; ours is a
    # kick, an ordinary signal, and the attach hung on such a thread for good —
    # a crashed Chrome never exited, its crashpad waiting on gmain. The request
    # is now sent as a SIGSYS too, which the guest can never block.
    pt_case blockedmask
    # ...and to such a thread that never sleeps, making trapped calls (a mkdir
    # and an rmdir) as fast as it can, a hundred attaches: every one must stop
    # it, and none may lose it a call or make one twice. A SIGSYS of ours
    # pending when the thread traps absorbs the trap's, and the kernel skips
    # the call; the handler makes it again, unless the frame is the one a
    # handler of ours has just answered it with.
    pt_case blockspin
    # A thread and a fork child that a tracee makes after the attach, which
    # the tracer does not follow, run as any untraced task. Both inherit the
    # tracee's trap-everything filter, and neither had a record of it: every
    # call the dispatcher does not handle itself came back ENOSYS there. The
    # trap's tag now says which filter caught it.
    pt_case threadafter
    pt_case forkafter
    # ...and blockspin's attach to such a thread, spinning on a call that only
    # the inherited filter traps: whether a trap the SIGSYS displaced is made
    # again depends on knowing the filter is there.
    pt_case spinafter
    # ...and to two hundred tasks of one process, one after another: the
    # tracee's per-task state used to sit in 128 slots that were never given
    # back, so the 129th attach was reported a success and never stopped.
    pt_case attachmany
    # A tracee that dies in its stop, by another thread's exit_group or by a
    # SIGKILL: its tracer's requests are ESRCH, and its wait has the death.
    # The request used to be left with the dead tracee and waited on for good
    # -- strace -f of a Go program that ended while its main thread was
    # stopped, on an Android device.
    pt_case stopdeath
    # A signal sent at a call's entry stop: the kernel makes the calls that need
    # not wait and cuts the others short. The emulation cut them all short, so a
    # FUTEX_WAKE or the read of a file came back EINTR.
    pt_case entrysig
    # process_vm_readv against a stopped tracee — strace's fast path, served
    # from the mailbox because the host may refuse it. The iovec counts are a
    # tracer's to choose and the emulation walks the arrays by them, so this
    # asks the kernel what each count means: import_iovec narrows nr_segs to an
    # `unsigned` before refusing it above UIO_MAXIOV, which makes 1<<60 read as
    # zero segments rather than an error. Taking that count at face value both
    # wrapped the length validation to nothing (1<<60 entries of 16 bytes is
    # exactly 2^64) and then walked the array off the end of guest memory. The
    # multi-entry leg walks both lists past their first entry, with the two
    # sides' boundaries deliberately not lining up — the emulation reads each
    # entry out of a copy of its own, so this is what moves it from one to the
    # next. A kernel from before import_iovec refuses the count whole, EINVAL
    # (Android 8's 3.18), and is no reference for an emulation answering as 6.1.
    pt_case vmrw "vmrw wrapcnt EINVAL" \
        "the host kernel refuses an iovec count it does not narrow first (pre-import_iovec), so it is no reference"
    # Signals the emulation does not take over must still reach the kernel while
    # the task is traced. It hooks every catchable signal to route delivery
    # through the stop machinery, but SIGKILL and SIGSTOP are not among them —
    # nothing can be — and treating "traced" as "we own every signal" answered
    # rt_sigaction(SIGKILL, act) from a private mirror, reporting success where
    # the kernel says EINVAL. Query-only stays allowed on both, which is the
    # half a blanket refusal would get wrong.
    pt_case sigact
    # SIGCHLD's SIG_IGN and SA_NOCLDWAIT are instructions to the kernel's child
    # reaper, not delivery behaviour, so a handler of ours cannot stand in for
    # them. The emulation knew that for the disposition a task already had when
    # it was attached to, and only for that one: arriving at SIG_IGN later, from
    # a disposition it had hooked, installed a catching handler over it and
    # turned the reaping off, and SA_NOCLDWAIT was dropped from the flags it
    # mirrors. Both leave a guest waiting on children the kernel was supposed to
    # have discarded.
    pt_case sigchld
    # The SA_NOCLDWAIT half, split off when qemu-user ran the suite: it
    # installs its own handler for every caught signal with SA_SIGINFO alone,
    # so the flag never reached the host kernel. arm64emu, the runner on a
    # foreign host now, carries it.
    pt_case sigchldw
    # waitid names the states it will accept and the kernel honours each one
    # separately. The emulation gated its whole registry on WSTOPPED, so a wait
    # asking only for stops could be handed an exit, and one asking only for
    # exits — what a tracer reaping a dead tracee issues — never consulted the
    # registry at all.
    pt_case waitid
    # ...and WNOWAIT reports without consuming: the next wait finds the same
    # stop or exit again. The emulation passed the bit to the host wait but its
    # registry consumed the stop (or freed the synthetic exit) regardless, so
    # the wait meant to follow found nothing — for an exit that is a tracer
    # hanging on a death it was already told about. The same scenario pins the
    # siginfo: si_status is the whole exit code above the wait status' 0x7f
    # (the 0x80 of a TRACESYSGOOD stop, the event byte of a ptrace event), not
    # its low byte, and si_uid is the tracee's. Run for a child, whose death
    # the host reports, and for an attached grandchild, whose death reaches a
    # tracer only through the registry.
    pt_case waitnowait
    # The option word, judged as the kernel judges it. PTRACE_SEIZE refuses a
    # nonzero addr and any bit outside PTRACE_O_MASK with EIO, where the
    # emulation masked unknown bits off and told the tracer they were set;
    # PTRACE_O_SUSPEND_SECCOMP is EPERM without CAP_SYS_ADMIN (fake-root has
    # it) for SEIZE and SETOPTIONS both; a pid nothing owns is ESRCH before any
    # of that, non-positive ones included (they were EPERM); TRACESECCOMP is
    # accepted, since a guest can install no filter for it to ever fire. A
    # freshly SEIZE'd tracee is running, and answers nothing but INTERRUPT and
    # KILL until it is parked — SETOPTIONS was answered anyway. And the "vfork
    # done" stop is an event like the others, reported only under
    # TRACEVFORKDONE; it was reported for every vfork.
    pt_case options

    # ...and the same, with a rootfs actually in the way: the guest binary is
    # bound in so it can be loaded, and the trace must still read the guest's
    # own string rather than the translated host path.
    mkdir -p "$PT_DIR/rootfs"
    # shellcheck disable=SC2086  # $ARM64EMU_NATIVE_GUEST_BINDS is a deliberately split arg list
    out=$(run_t 90 $ARM64EMU_NATIVE_GUEST_BINDS -b "$PT_DIR:$PT_DIR" "$PT_DIR/rootfs" \
        "$PT_GUEST" patharg 2>/dev/null)
    check_contains "no host path reaches the trace under a rootfs" \
        "openat path /cng-probe-path" "$out"
fi

# What a wait answers, by chroot mode's own programs (tests/arm64emu/chroot/ptrace):
# whose turn it is among several children and tracees, what a tracing thread's
# end and an execve leave of them, and what a wait's arguments choose among
# them. Each checks itself against what a kernel says, says OK, and is the
# same to a guest of either tier. They need no oracle, but for waitsel's pidfds,
# which are the host kernel's own. Once more as on a kernel before 4.7, whose
# waitid takes none of the options that say whose children it is for, and which
# kind (seccomp_wrap -w). There a clone child's end cannot be looked at without
# being taken, and waitorder is told so ("blind").
guest_cc "$PT_DIR/oldwait" tests/arm64emu/chroot/seccomp_wrap.c || rm -f "$PT_DIR/oldwait"
for t in waitorder letgo waitid_tracer waitsel; do
    guest_cc_report "$PT_DIR/$t" "tests/arm64emu/chroot/ptrace/$t.c" -lpthread || continue
    if [ "$t" = waitsel ] && [ "$(emu_t 60 "$PT_DIR/$t" 2>/dev/null)" != OK ]; then
        skip "ptrace $t: this kernel has no pidfd to wait for, or no nonblocking one (5.10+)"
        continue
    fi
    for old in "" "$PT_DIR/oldwait"; do
        [ -z "$old" ] || [ -x "$old" ] || continue
        blind=
        [ "$t" = waitorder ] &&
            [ "$(emu_t 30 ${old:+"$old" -w} "$PT_DIR/$t" kinds 2>/dev/null)" = refused ] &&
            blind=blind
        # shellcheck disable=SC2086  # $PT_TIER is a deliberately split arg list
        out=$(emu_t 90 ${old:+"$old" -w} "$ARM64EMU_NATIVE_BIN" chroot --native \
            $PT_TIER / "$PT_DIR/$t" $blind 2>/dev/null)
        what="ptrace: chroot mode's $t${old:+ (old-waitid tier)}"
        if [ "$out" = OK ]; then
            pass=$((pass + 1))
            printf '  ok   %s\n' "$what"
        else
            fail=$((fail + 1))
            printf '  FAIL %s\n' "$what"
            printf '%s\n' "$out" | sed 's/^/       /' | head -30
        fi
    done
done

# The monitor is there whatever the view and the options: over `/` with nothing
# bound too, and with an option that only turns an emulation off. That view used
# to go without one, having no path to translate, and its guest ran on the bare
# host (M133; m7_fidelity.sh has what it is told). The monitor shows through
# PR_SET_NO_NEW_PRIVS, which installing it sets and /proc/self/status reports.
# A kernel before 4.10 has no NoNewPrivs line
# in /proc/self/status to show the bit through (Android 8's 3.18), and the
# guest's own prctl is answered by the monitor, so there is no reading the bit
# there at all.
if ! guest_cc_report "$PT_DIR/nnprivs" tests/arm64emu/chroot/native/guests/nnprivs.c; then
    :
elif [ "$(emu_t 30 "$PT_DIR/nnprivs" 2>/dev/null)" = absent ]; then
    skip "the monitor over an identity view: /proc/self/status has no NoNewPrivs line on this kernel (4.10+)"
else
    out=$(run_t 60 / "$PT_DIR/nnprivs" 2>/dev/null)
    check_contains "an identity view with nothing bound has the monitor too" \
        "nnp=1" "$out"
    out=$(run_t 60 --no-proc / "$PT_DIR/nnprivs" 2>/dev/null)
    check_contains "...and so with an option that only turns an emulation off" \
        "nnp=1" "$out"
    out=$(run_t 60 --shared-proc / "$PT_DIR/nnprivs" 2>/dev/null)
    check_contains "...and with --shared-proc: forks must reach the registry" \
        "nnp=1" "$out"
fi

rm -rf "$PT_DIR"
