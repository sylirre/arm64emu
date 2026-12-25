# M30 parity with the emulator (sourced by tests/arm64emu/chroot/native/run.sh).
#
# A guest is not to notice which tier it runs in: --native is a choice of how
# its instructions are executed, not of what its system calls answer. The two
# tiers have a system call layer each, though, so a rule written into one is
# not in the other until somebody puts it there. This leg asks both the same
# questions: every C test of chroot mode's own suite (tests/arm64emu/chroot/c)
# and every fixture that suite judges by its output alone (its check_fixture
# lines), each run under the emulator and under --native, in a rootfs of its
# own each time, and the two must print the same and end the same. What is
# right is the chroot suite's business: it holds the emulator to its oracle.
#
# Where they do not, the tier is wrong and is what gets fixed. What it cannot
# answer the same, or by design does not, is in parity/: a file per test,
# parity/NAME (parity/NAME.termux: on Android, in its place), whose first line
# is the reason and the rest the exact output of `diff EMULATOR TIER`. So a row
# that is listed and changes fails like any other, and so does one that begins
# to agree, but on an AArch64 host, whose kernel may do more for the tier than
# the emulator it is recorded under does.
#
# The other thing that differs is the kernel. The emulator answers as the
# kernel it advertises does; a guest of the tier runs on the host's, whose own
# answers it gets, and an old one's, a newer one's or a vendor's are not those.
# So on an AArch64 host a test the two disagree on is run once more, by itself
# on that kernel, and the tier may have each row from it instead of from the
# emulator (or from the test's list). What this does not see is an old kernel's
# answer that the tier could have put right; the row names it all the same, as
# "the host kernel's own answer". A test that differs all the same and names
# something this host has not (NEEDS-HOST-SYSCALL) is skipped, by that name.
# The tests in M30_STATIC work on their own ELF
# file and want it to be a static one's, so they are left out where the guests
# are dynamic (Termux).
echo "== M30: the same answers as the emulator =="

M30_DIR=build/tests/arm64emu/chroot/native/parity
M30_KNOWN=tests/arm64emu/chroot/native/parity
mkdir -p "$M30_DIR"
M30_ORACLE="${M30_ORACLE:-$ARM64EMU_NATIVE_ORACLE}"
M30_STATIC=" elfinterp "
# A kernel of before 4.19 writes to a handler's siginfo what goes with si_code
# and no more, and the rest is what the stack held (measured: 3.18 does, 4.19
# does not). So [si_code si_status] with a code of 0 is taken for [0 0] there,
# whatever the status (parity_run).
case $(uname -r) in
[0-3].* | 4.[0-9].* | 4.1[0-8].*) M30_STALE=1 ;;
*) M30_STALE=0 ;;
esac

# parity_list NAME — the file of the test's known difference into M30_LIST, or
# nothing.
parity_list() {
    M30_LIST=$M30_KNOWN/$1
    [ "$ARM64EMU_NATIVE_TERMUX" = 1 ] && [ -f "$M30_LIST.termux" ] &&
        M30_LIST=$M30_LIST.termux
    [ -f "$M30_LIST" ] || M30_LIST=
}

# parity_known DIFF — is the difference in the file DIFF the one that is
# known? Its reason into M30_WHY then.
parity_known() {
    [ -n "$M30_LIST" ] || return 1
    M30_WHY=$(sed -n '1s/^# *//p' "$M30_LIST")
    sed 1d "$M30_LIST" | cmp -s - "$1"
}

# parity_kernel SRC FLAGS — is every row the tier has of its own the
# kernel's, or a known one? Fewer than are known is no failure where a kernel
# runs the tier: the files are recorded under the emulator, which refuses what
# some kernels do for it (PR_SET_MM_MAP, for one). The test is built for this
# once more, with a kill() that spares the rest of the system and an answer
# where Android's filter ends a process (guests/aloneguard.c), and with the
# scratch directory for the /tmp it names where this host has none.
parity_kernel() {
    [ "$ARM64EMU_NATIVE_A64HOST" = 1 ] || return 1
    _pn_bin=$M30_BIN
    M30_BIN=$_pn_bin.alone
    _pn_src=$1
    if [ ! -d /tmp ]; then
        _pn_src=$M30_BIN.c
        sed "s|\"/tmp/|\"$M30_R/tmp/|g" "$1" >"$_pn_src"
    fi
    # shellcheck disable=SC2086  # flags, split on purpose
    guest_cc "$M30_BIN" "$_pn_src" $2 -I"${1%/*}" -Wl,--wrap=kill \
        tests/arm64emu/chroot/native/guests/aloneguard.c -lm &&
        parity_run "$M30_R.kernel" parity_host
    rm -f "$M30_BIN" "$M30_BIN.c"
    M30_BIN=$_pn_bin
    [ -f "$M30_R.kernel" ] || return 1
    # The list is a diff: the range after a hunk's letter is of the tier's own
    # lines, which follow it behind "> ".
    awk 'FILENAME == ARGV[1] { emu[FNR] = $0; ne = FNR; next }
         FILENAME == ARGV[2] { host[FNR] = $0; nh = FNR; next }
         FILENAME == ARGV[3] {
             if ($0 ~ /^[0-9,]+[acd][0-9,]+$/) { sub(/.*[acd]/, ""); at = $0 + 0 }
             else if (sub(/^> /, "")) known[at++] = $0
             next
         }
         $0 == emu[FNR] { next }
         $0 == host[FNR] { own = 1; next }
         !(FNR in known) || $0 != known[FNR] { bad = 1 }
         END { exit bad || (FNR != ne && FNR != nh) ? 1 : own ? 0 : 2 }' \
        "$M30_R.emu" "$M30_R.kernel" "${M30_LIST:-/dev/null}" \
        "$M30_R.native"
    _pn_own=$?
    [ "$_pn_own" -ne 1 ] || return 1
    M30_WHY=
    [ -z "$M30_LIST" ] || M30_WHY=$(sed -n '1s/^# *//p' "$M30_LIST")
    [ "$_pn_own" -ne 0 ] ||
        M30_WHY="the host kernel's own answer${M30_WHY:+; $M30_WHY}"
}

# parity_lacks SRC — what the test says a host has to have (its
# NEEDS-HOST-SYSCALL line, hostenv.sh) and this one has not, into M30_LACKS.
# The emulator may do without; a guest of the tier has the kernel's answer, and
# a test that goes on from one it was not written for may give another in every
# run: clone, where it knows no CLONE_PIDFD, makes the child it was to refuse.
parity_lacks() {
    M30_LACKS=
    [ "$ARM64EMU_NATIVE_A64HOST" = 1 ] || return 1
    for _pl_n in $(sed -n 's/.*NEEDS-HOST-SYSCALL: *\([^*]*\).*/\1/p' "$1" |
        head -1); do
        # shellcheck disable=SC2016  # the inner shell's
        bash -c '. tests/arm64emu/chroot/hostenv.sh; a64_emu_syscall_ok "$1"' \
            sh "$_pl_n" || M30_LACKS="$M30_LACKS $_pl_n"
    done
    [ -n "$M30_LACKS" ]
}

# parity_run OUT CMD... — a run in a fresh rootfs ($M30_R), stdout and the
# status into OUT.
parity_run() {
    _pr_out=$1
    shift
    chmod -R u+rwx "$M30_R" 2>/dev/null
    rm -rf "$M30_R"
    mkdir -p "$M30_R/etc" "$M30_R/root" "$M30_R/bin" "$M30_R/proc" "$M30_R/dev" \
        "$M30_R/tmp" "$M30_R/w"
    chmod 1777 "$M30_R/tmp"
    echo 'root:x:0:0:root:/root:/bin/sh' >"$M30_R/etc/passwd"
    echo 'root:x:0:' >"$M30_R/etc/group"
    echo '127.0.0.1 localhost' >"$M30_R/etc/hosts"
    cp "$M30_BIN" "$M30_R/w/t.bin"
    "$@" >"$_pr_out" 2>/dev/null </dev/null
    echo "rc=$?" >>"$_pr_out"
    if [ "$M30_STALE" = 1 ]; then
        sed 's/\[0 -\{0,1\}[0-9][0-9]*/[0 0/g' "$_pr_out" >"$_pr_out.plain" &&
            mv "$_pr_out.plain" "$_pr_out"
    fi
}
parity_oracle() {
    # shellcheck disable=SC2086  # arg lists, deliberately split
    ${TIMEOUT:+$TIMEOUT -s KILL 60} "$M30_ORACLE" chroot \
        $ARM64EMU_NATIVE_GUEST_BINDS $M30_ENV "$M30_R" /w/t.bin
}
parity_native() {
    # shellcheck disable=SC2086
    run_t 60 $ARM64EMU_NATIVE_GUEST_BINDS $M30_ENV "$M30_R" /w/t.bin
}
parity_host() { (
    cd "$M30_R" || exit
    TMPDIR=$M30_R/tmp
    export TMPDIR
    # shellcheck disable=SC2086
    kref ${TIMEOUT:+$TIMEOUT -s KILL 60} "$M30_R/w/t.bin"
); }

parity_check() { # DIR NAME
    _pc_src=tests/arm64emu/chroot/$1/$2.c
    M30_BIN=$M30_DIR/$1.$2
    for _pc_f in $(sed -n 's/.*REQUIRES: *\([a-z0-9 ]*\).*/\1/p' "$_pc_src" | head -1); do
        [ "$ARM64EMU_NATIVE_A64HOST" = 1 ] || break
        case " $M30_FEATURES " in
        *" $_pc_f "*) ;;
        *)
            skip "parity: $2: this CPU has no $_pc_f"
            return
            ;;
        esac
    done
    case "$GUEST_STATIC$M30_STATIC" in
    0*" $2 "*)
        skip "parity: $2: wants a static guest"
        return
        ;;
    esac
    _pc_flags=$(sed -n 's/.*BUILDFLAGS: *\([^*]*\).*/\1/p' "$_pc_src" | head -1)
    # shellcheck disable=SC2086  # flags, split on purpose
    if ! guest_cc "$M30_BIN" "$_pc_src" $_pc_flags -lm; then
        skip "parity: $2: does not build with this host's compiler"
        return
    fi
    # A test that makes files of its own is told where (run_tests.sh).
    M30_ENV=
    grep -q WANTS-SCRATCH "$_pc_src" && M30_ENV="-E TMPDIR=/tmp"
    M30_R=$ARM64EMU_NATIVE_TMP/parity.$1.$2
    parity_run "$M30_R.emu" parity_oracle
    parity_run "$M30_R.native" parity_native
    _pc_note=
    parity_list "$2"
    if diff "$M30_R.emu" "$M30_R.native" >"$M30_R.diff"; then
        _pc_ok=1
        if [ -f "$M30_KNOWN/$2" ] && [ "$ARM64EMU_NATIVE_A64HOST" = 0 ]; then
            _pc_ok=0
            echo "$M30_KNOWN/$2 lists a difference, and there is none" \
                >"$M30_R.diff"
        fi
    elif parity_known "$M30_R.diff" || parity_kernel "$_pc_src" "$_pc_flags"; then
        _pc_ok=1
        _pc_note=" ($M30_WHY)"
    elif parity_lacks "$_pc_src"; then
        _pc_ok=2
    else
        _pc_ok=0
    fi
    if [ "$_pc_ok" = 2 ]; then
        skip "parity: $2: the host has no$M30_LACKS"
    elif [ "$_pc_ok" = 1 ]; then
        pass=$((pass + 1))
        echo "  ok   parity: $2$_pc_note"
    else
        fail=$((fail + 1))
        echo "  FAIL parity: $2 (< the emulator, > the tier)"
        sed -n '1,16s/^/    /p' "$M30_R.diff"
    fi
    chmod -R u+rwx "$M30_R" 2>/dev/null
    rm -rf "$M30_R" "$M30_R.emu" "$M30_R.native" "$M30_R.kernel" "$M30_R.diff" \
        "$M30_BIN"
}

M30_FEATURES=$(awk -F: '/^Features/ { print $2; exit }' /proc/cpuinfo 2>/dev/null)
if [ -z "$M30_ORACLE" ]; then
    skip "parity: no emulator here to compare with"
elif guest_xlate_ready "parity"; then
    for _m30 in tests/arm64emu/chroot/c/*.c; do
        _m30=${_m30##*/}
        want "parity-c/${_m30%.c}" || continue
        parity_check c "${_m30%.c}"
    done
    for _m30 in $(sed -n 's/^ *check_fixture \([a-z0-9_]*\) .*/\1/p' \
        tests/arm64emu/chroot/run_tests.sh | sort -u); do
        want "parity-fixture/$_m30" || continue
        parity_check fixtures "$_m30"
    done
fi
