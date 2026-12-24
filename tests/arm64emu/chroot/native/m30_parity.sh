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
# to agree.
#
# The other thing that differs is the kernel. The emulator answers as the
# kernel it advertises does; a guest of the tier runs on the host's, whose own
# answers it gets, and an old one's or a vendor's are not those. The tests in
# M30_KERNEL ask such things, and on an AArch64 host each is run once more, by
# itself on that kernel: a row may then be the kernel's instead of the
# emulator's. Those in M30_STATIC work on their own ELF file and want it to be
# a static one's, so they are left out where the guests are dynamic (Termux).
echo "== M30: the same answers as the emulator =="

M30_DIR=build/tests/arm64emu/chroot/native/parity
M30_KNOWN=tests/arm64emu/chroot/native/parity
mkdir -p "$M30_DIR"
M30_ORACLE="${M30_ORACLE:-$ARM64EMU_NATIVE_ORACLE}"
M30_KERNEL=" cpuinfo dontunmap idregs madvadvice mmwrap mremapdup prctlset xferfault zombieproc "
M30_STATIC=" elfinterp "

# parity_known NAME DIFF — is the difference in the file DIFF the one that is
# known? Its reason into M30_WHY then.
parity_known() {
    _pk=$M30_KNOWN/$1
    [ "$ARM64EMU_NATIVE_TERMUX" = 1 ] && [ -f "$_pk.termux" ] && _pk=$_pk.termux
    [ -f "$_pk" ] || return 1
    M30_WHY=$(sed -n '1s/^# *//p' "$_pk")
    sed 1d "$_pk" | cmp -s - "$2"
}

# parity_kernel NAME — is every row the tier has of its own the kernel's?
parity_kernel() {
    [ "$ARM64EMU_NATIVE_A64HOST" = 1 ] || return 1
    case "$M30_KERNEL" in *" $1 "*) ;; *) return 1 ;; esac
    parity_run "$M30_R.kernel" parity_host
    awk 'FILENAME == ARGV[1] { emu[FNR] = $0; next }
         FILENAME == ARGV[2] { host[FNR] = $0; n = FNR; next }
         $0 != emu[FNR] && $0 != host[FNR] { bad = 1 }
         END { exit bad || FNR != n }' \
        "$M30_R.emu" "$M30_R.kernel" "$M30_R.native" || return 1
    M30_WHY="the host kernel's own answer"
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
parity_host() {
    TMPDIR=$M30_R/tmp ${TIMEOUT:+$TIMEOUT -s KILL 60} "$M30_R/w/t.bin"
}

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
    if diff "$M30_R.emu" "$M30_R.native" >"$M30_R.diff"; then
        _pc_ok=1
        if [ -f "$M30_KNOWN/$2" ] && [ "$ARM64EMU_NATIVE_TERMUX" = 0 ]; then
            _pc_ok=0
            echo "$M30_KNOWN/$2 lists a difference, and there is none" \
                >"$M30_R.diff"
        fi
    elif parity_known "$2" "$M30_R.diff" || parity_kernel "$2"; then
        _pc_ok=1
        _pc_note=" ($M30_WHY)"
    else
        _pc_ok=0
    fi
    if [ "$_pc_ok" = 1 ]; then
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
