#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sylirre
#
# A round: every suite of arm64emu's, side by side (`make test-all`). It makes
# what the suites make one after another, every test of theirs in every
# configuration, and judges it as strictly; the machine's other cores are what
# makes it shorter.
#
# Two suites never run at once on one host: they share fixed scratch names,
# and some of their rows look at the host's processes, sockets and IPC
# objects. So a run here has a host of its own, a bubblewrap sandbox: the root
# file system as it is, but private process, IPC and network namespaces, and
# private directories for /tmp, /var/tmp, /dev/shm, the runtime directory,
# $HOME and the checkout -- each made where the host's own is, since what a
# file system answers is a part of what the suites compare.
#
# A run is a suite's own recipe. Several runs of one suite share its tests out
# between them as they go (select.sh, ARM64EMU_TEST_CLAIMS). Those a sandbox
# would change the answers of, which the suite's script names in WANT_HOST,
# are made on the host itself, by one run at a time beside the sandboxes.
# Then, with nothing else running, the host gets those that cannot share a
# machine (WANT_ALONE), and whatever a sandbox skipped, unless the host is
# known to skip it too.
#
# The programs are built first, and everything runs on copies taken then: the
# tree may be edited while a round is under way.
#
# A round fails for a failed row, and never tries a test again: one that fails
# once in a while has been a race worth finding every time. It fails as well
# for a test that was not made, did not come to its end or printed no row, for
# a run that broke off, and for a row that is gone since the last green round
# though neither the tests nor the host have changed.
#
# A suite is left out where nothing it depends on has changed since it was
# last green (build/cache/arm64emu/green): its own files, the programs it runs
# but for their debugging information, the rootfs images, and the host -- its
# kernel, CPU, installed packages, tools, mounted disks, limits and environment.
#
# Usage: tests/arm64emu/run_parallel.sh [MAKE-VARIABLE=VALUE...]
#   ARM64EMU_TEST_SUITES='chroot chroot-jit'  these suites, not all
#   ARM64EMU_TEST_ONLY='c/pidfd* ...'         these tests, not all (select.sh)
#   ARM64EMU_TEST_FORCE=1                     the unchanged suites as well
#   ARM64EMU_TEST_JOBS=N                      runs at once (3/4 of the CPUs)
# Logs: build/round/logs. Needs bubblewrap, bash 5.1 and, while it runs, about
# a gigabyte of disk.
set -u
{   # read to its end before any of it is run, so that it may be edited as well
cd "$(dirname "$0")/../.." || exit 1

only=${ARM64EMU_TEST_ONLY:-} force=${ARM64EMU_TEST_FORCE:-} jobs=${ARM64EMU_TEST_JOBS:-}
chosen=${ARM64EMU_TEST_SUITES:-}
unset ARM64EMU_TEST_ONLY ARM64EMU_TEST_FORCE ARM64EMU_TEST_JOBS ARM64EMU_TEST_SUITES
# A make's job server is not for the suites, nor is any descriptor the caller
# left open: they reach the tests, and some look at what is open.
unset MAKEFLAGS MFLAGS MAKELEVEL MAKEOVERRIDES
exec 3>&- 4>&- 5>&- 6>&- 7>&- 8>&-
mk=()
for a; do
    # Which tests is this script's to say; make has exported them to it.
    case "$a" in ARM64EMU_TEST_*) ;; *) mk+=("$a") ;; esac
done
# For sorting here; the suites keep the caller's locale.
locale=${LC_ALL:-}
export LC_ALL=C

root=$PWD R=$PWD/build/round green=$PWD/build/cache/arm64emu/green
say() { printf '%s\n' "$*"; }
die() { printf 'test-all: %s\n' "$*" >&2; exit 2; }

# ---- the suites --------------------------------------------------------------
# The name, the kind of tree it runs in (snapshot) and the programs it takes,
# in the order they are started: those with the longest tests first, and what
# is short last, where it fills the gaps.
declare -A kind progs
order=()
while read -r s k p; do
    kind[$s]=$k progs[$s]=$p; order+=("$s")
done <<'EOF'
chroot-native       native  arm64emu arm64emu-a64
chroot-seccomp      chroot  arm64emu
chroot32-jit        chroot  arm64emu32
chroot-android-sim  chroot  arm64emu_asim
chroot32            chroot  arm64emu32
chroot              chroot  arm64emu
chroot-jit          chroot  arm64emu
chroot-jit-warm     chroot  arm64emu
fuzz                boot    arm64emu
boot-jit-a64        boot    arm64emu-a64
boot                boot    arm64emu
boot-pd             boot    arm64emu
boot-jit            boot    arm64emu
boot-jit-warm       boot    arm64emu
embed               boot    arm64emu-embed
EOF
target() { if [ "$1" = fuzz ]; then echo fuzz-arm64emu; else echo "test-arm64emu-$1"; fi; }

if [ -n "$chosen" ]; then
    all=("${order[@]}") order=()
    for s in $chosen; do
        s=${s#test-arm64emu-}; [ "$s" != fuzz-arm64emu ] || s=fuzz
        [ -n "${kind[$s]:-}" ] || die "no suite is named $s; there are ${all[*]}"
        case " ${order[*]} " in *" $s "*) ;; *) order+=("$s") ;; esac
    done
fi

((BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1] >= 501)) || die "needs bash 5.1"
[ "${ARM64EMU_ORACLE:-auto}" != recorded ] || die "a test pack is replayed by the suites themselves"
[ -n "$jobs" ] || jobs=$((($(nproc) * 3 + 3) / 4))
[ "$jobs" -gt 0 ] 2>/dev/null || die "ARM64EMU_TEST_JOBS=$jobs is no number of runs"
bwrap --dev-bind / / --unshare-ipc --unshare-pid --unshare-net --proc /proc true ||
    die "needs bubblewrap, and leave to make namespaces; without, the suites run one after another"

mkdir -p build
exec 9> build/round.lock                # closed for whatever is started below
flock -n 9 || die "a round is under way in this tree"

# ---- what is made for a round, and unmade ------------------------------------
declare -A pid=() suite lane log        # what runs, by slot
scratch=()                              # the sandboxes' shared directories
tidy() {
    local d
    for d in "${pid[@]}"; do kill -KILL -- "-$d"; done 2>/dev/null
    { wait; } 2>/dev/null               # and no word of each that was killed
    for d in "${scratch[@]}" "$R"/{snap,host,share} "$R"/box*; do
        [ -e "$d" ] || continue
        rm -rf "$d" 2>/dev/null || { chmod -R u+rwX "$d"; rm -rf "$d"; }
    done
}
trap tidy EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
tidy
rm -rf "$R"
mkdir -p "$R"/{logs,rows,host,share/claims,share/cc,snap/bin} || exit 1
for d in /tmp /var/tmp /dev/shm "${XDG_RUNTIME_DIR:-}" "${TMPDIR:-}"; do
    [ -n "$d" ] && [ -d "$d" ] && [ -w "$d" ] || continue
    case " ${scratch[*]%/*} " in *" ${d%/} "*) continue ;; esac
    scratch+=("$(mktemp -d "${d%/}/arm64emu-round.XXXXXX")") || exit 1
done

# ---- the programs ------------------------------------------------------------
build=()
for s in "${order[@]}"; do
    for p in ${progs[$s]}; do
        case " ${build[*]} " in *" $p "*) continue ;; esac
        # Two builds not every host makes and runs. Where this one does not,
        # the suites say so themselves.
        case "$p" in
        arm64emu32) make -s "${mk[@]}" arm64emu32-runnable 2>/dev/null || continue ;;
        arm64emu-a64) make -s "${mk[@]}" arm64emu-a64-buildable 2>/dev/null || continue ;;
        esac
        build+=("$p")
    done
done
make -j"$(nproc)" --no-print-directory "${mk[@]}" "${build[@]/#/build/}" 9>&- || {
    say "test-all: the build failed; nothing was run" >&2; exit 1; }
take() { cp -a "$@" || { say "test-all: could not copy $1" >&2; exit 1; }; }
for p in "${build[@]}"; do take "build/$p" "$R/snap/bin/"; done

# ---- the trees ---------------------------------------------------------------
# snapshot KIND: the tree its suites run in, all but the programs. What is in
# it is what a suite is known by when it is left out for being unchanged, so
# whatever a suite takes has to be here; a sandbox has nothing else to take.
# Chroot mode's suite and its native tier's run some of each other's programs,
# by names their scripts put together: each has all of the other's. The native
# suite reads in run_tests.sh which fixtures there are to compare
# (m30_parity.sh), and runs some of the ptrace programs (m18_ptrace.sh).
snapshot() {
    local d=$R/snap/$1 t=tests/arm64emu c=build/cache/arm64emu/chroot f from
    mkdir -p "$d/$t/chroot" "$d/$c/rootfs" "$d/$c/native/rootfs" || exit 1
    take Makefile VERSION "$d/"
    take "$t/select.sh" "$d/$t/"
    case "$1" in
    boot) take "$t/boot" "$d/$t/" ;;
    chroot)
        bash "$t/chroot/setup_env.sh" > /dev/null 2>&1 9>&-
        for f in "$t"/chroot/*; do [ "$f" = "$t/chroot/native" ] || take "$f" "$d/$t/chroot/"; done
        mkdir "$d/$t/chroot/native"; take "$t/chroot/native/guests" "$d/$t/chroot/native/"
        from=${ARM64EMU_TEST_ROOT:-$c/rootfs}
        for f in "$from/alpine" "$from/glibc"; do [ ! -d "$f" ] || take "$f" "$d/$c/rootfs/"; done ;;
    native)
        sh -c ". $t/chroot/native/lib.sh
               cng_detect_host; cng_detect_images; cng_rootfs debian fetch" > /dev/null 2>&1 9>&-
        take "$t/chroot/native" "$t/chroot/c" "$t/chroot/fixtures" \
            "$t/chroot/ptrace" "$t/chroot/seccomp_wrap.c" \
            "$t/chroot/run_tests.sh" "$d/$t/chroot/"
        from=${ARM64EMU_NATIVE_ROOTFS_DIR:-$c/native/rootfs}
        for f in "$from/alpine" "$from/debian" "$from"/.*.sha256; do
            [ ! -e "$f" ] || take "$f" "$d/$c/native/rootfs/"
        done ;;
    esac
    # What earlier runs left in an image is no part of it.
    for f in "$d/$c"/rootfs/*/tmp "$d/$c"/native/rootfs/*/tmp; do
        [ ! -d "$f" ] || find "$f" -mindepth 1 -delete
    done
    take "$d/." "$R/host/"
}
for k in boot chroot native; do
    for s in "${order[@]}"; do
        [ "${kind[$s]}" != $k ] || { snapshot $k; break; }
    done
done
unset ARM64EMU_TEST_ROOT ARM64EMU_NATIVE_ROOTFS_DIR
# The host's runs have every test file: a test that takes one its snapshot
# lacks is skipped in the sandboxes, and so is made there.
take tests "$R/host/"
take "$R/snap/bin/." "$R/host/build/"

# The chroot suites build the same guest programs, six times over. The first
# build of one in a round serves the others: the same compiler, command line
# and files. One that reads anything outside the tests is always made anew.
guestcc=$(sh -c '. tests/arm64emu/chroot/hostenv.sh > /dev/null 2>&1; command -v "$AGCC"' 9>&-)
if [ -n "$guestcc" ]; then
    { printf '#!%s\ncc=%q store=%q\n' "$(command -v bash)" "$guestcc" "$R/share/cc"; cat <<'EOF'
out= last= key=()
for a; do
    case "$last $a" in
    "-o "*) out=$a; last=; continue ;;
    *" -o") last=-o; continue ;;
    *" -") exec "$cc" "$@" ;;
    *" tests/"*) ;;
    *) [ ! -e "$a" ] || exec "$cc" "$@" ;;
    esac
    key+=("$a") last=
done
[ -n "$out" ] && [ ${#key[@]} -gt 0 ] || exec "$cc" "$@"
k=$(printf '%s\0' "${key[@]}" | sha256sum); k=$store/${k%% *}
if [ -f "$k" ]; then rm -f "$out"; exec cp "$k" "$out"; fi
"$cc" "$@" || exit
t=$(mktemp "$store/.XXXXXX") && { cp -p "$out" "$t" && mv "$t" "$k" || rm -f "$t"; }
exit 0
EOF
    } > "$R/share/guest-cc" && chmod +x "$R/share/guest-cc" || exit 1
fi

# ---- what is the same as when it was green -----------------------------------
sum() { sha256sum | cut -d' ' -f1; }
tree_id() {   # every file of DIR: its name, its mode and what is in it
    (cd "$1" && find . -printf '%p %y %m %l\n' | sort && find . -type f -print0 | sort -z | xargs -0 sha256sum) | sum
}
program_id() {   # what is loaded of it: the rest changes with a comment
    local t
    for t in strip llvm-strip aarch64-linux-gnu-strip; do
        "$t" -s -R .note.gnu.build-id -o "$R/share/program" "$1" 2>/dev/null &&
            { sum < "$R/share/program"; return; }
    done
    sum < "$1"
}
host_id() {   # the installed packages stand for the libraries, headers and oracles
    local t known=
    uname -srvm; ulimit -a; grep -E -m2 '^(model name|flags|CPU part|Features)' /proc/cpuinfo
    for t in /var/lib/dpkg/status /var/lib/rpm/rpmdb.sqlite /usr/lib/sysimage/rpm/rpmdb.sqlite /lib/apk/db/installed; do
        [ ! -r "$t" ] || { known=1; sha256sum "$t"; }
    done
    [ ! -d /var/lib/pacman/local ] || { known=1; ls -l /var/lib/pacman/local; }
    [ -n "$known" ] || date +%s%N       # no list of them: never the same host
    for t in "${CC:-cc}" gcc clang ld.lld "$guestcc" qemu-aarch64 proot python3 expect make bash sh; do
        t=$(command -v "$t") && stat -Lc '%n %s %Y' "$t"
    done
    stat -Lc '%n %s %Y' "${ARM64EMU_BIOS:-}" "${ARM64EMU_KERNEL:-${HOME:-}/Image.gz}" \
        "${ARM64EMU_INITRD:-${HOME:-}/initrd}" 2>/dev/null
    # Some rows are about whichever file system there is (fixture/odirect).
    awk '$1 ~ "^/dev/" && $3 != "squashfs" { print $2, $3, $4 }' /proc/mounts | sort
    printf '%s\n' "${mk[@]}" "$PATH" "${HOME:-}" "${TMPDIR:-}" "$locale"
    env | grep -E '^(ARM64EMU_|CC=|CFLAGS=|LDFLAGS=|LANG|LC_)' | sort
}
stamp() { sed -n "s/^$2 //p" "$green/$1" 2>/dev/null; }   # stamp SUITE key|tests|host|date

declare -A id key tests verdict
host="$(host_id 2>/dev/null | sum) $(sum < tests/arm64emu/run_parallel.sh)"
if [ -z "$only" ]; then
    for k in boot chroot native; do [ ! -d "$R/snap/$k" ] || id[$k]=$(tree_id "$R/snap/$k"); done
    for p in "${build[@]}"; do id[$p]=$(program_id "$R/snap/bin/$p"); done
    for s in "${order[@]}"; do
        tests[$s]=$(echo "${id[${kind[$s]}]} $host" | sum)
        key[$s]=$({ echo "${tests[$s]}"; for p in ${progs[$s]}; do echo "$p ${id[$p]:-}"; done; } | sum)
        [ "$force" = 1 ] || [ "$(stamp "$s" key)" != "${key[$s]}" ] ||
            verdict[$s]="unchanged since it was green, $(stamp "$s" date)"
    done
fi

# ---- the runs ----------------------------------------------------------------
recipe() {   # recipe SUITE LANE CLAIMS ONLY: sets cmd to what makes a run of it
    cmd=(env -u LC_ALL ${locale:+"LC_ALL=$locale"}
         "ARM64EMU_TEST_CLAIMS=$3" "ARM64EMU_TEST_LANE=$2" "ARM64EMU_TEST_ONLY=$4")
    [ "${kind[$1]}" != chroot ] || [ -z "$guestcc" ] || cmd+=("ARM64EMU_CC=$R/share/guest-cc")
    cmd+=(make -s "${mk[@]}" ARM64EMU_PREBUILT=1 "$(target "$1")")
}
in_sandbox() {   # in_sandbox SLOT SUITE CMD...
    local b=$R/box$1 n=$1 d p a=(--dev-bind / /)
    rm -rf "$b"
    mkdir -p "$b/home" "$b/tree" || exit
    take "$R/snap/${kind[$2]}/." "$b/tree/"
    for p in ${progs[$2]}; do [ ! -e "$R/snap/bin/$p" ] || take "$R/snap/bin/$p" "$b/tree/build/"; done
    for d in "${scratch[@]}"; do
        rm -rf "${d:?}/$n"
        mkdir "$d/$n" && chmod --reference="${d%/*}" "$d/$n" || exit
        a+=(--bind "$d/$n" "${d%/*}")
    done
    case "${HOME:-/}" in / | "$root" | "$root"/*) ;; *) a+=(--bind "$b/home" "$HOME") ;; esac
    shift 2
    exec bwrap "${a[@]}" --bind "$b/tree" "$root" --bind "$R/share" "$R/share" --proc /proc \
        --unshare-ipc --unshare-pid --unshare-net --new-session --die-with-parent --chdir "$root" "$@"
}
# Job control gives each run a process group, to be ended by, and the signal
# dispositions of a command started by hand: a background command has SIGINT
# and SIGQUIT ignored without, and so would every guest.
set -m
runs=0 onhost=
start() {   # start SLOT SUITE LANE CLAIMS ONLY
    local n=$1 s=$2 cmd
    runs=$((runs + 1))
    suite[$n]=$s lane[$n]=$3 log[$n]=$R/logs/$s.$3.$runs
    recipe "$s" "$3" "$4" "$5"
    if [ "$3" = box ]; then in_sandbox "$n" "$s" "${cmd[@]}"
    else cd "$R/host" && exec "${cmd[@]}"
    fi > "${log[$n]}" 2>&1 < /dev/null 9>&- &
    pid[$n]=$!
    [ "$3" = box ] || onhost=$n
}
declare -A over broken
reap() {   # wait for a run to end, and tell what failed in it
    local n rc ended s
    wait -f -n -p ended "${pid[@]}"; rc=$?
    for n in "${!pid[@]}"; do [ "${pid[$n]}" != "$ended" ] || break; done
    s=${suite[$n]}
    unset "pid[$n]"
    [ "$onhost" != "$n" ] || onhost=
    # It has asked for every test of the suite, so none is left to take.
    [ "${lane[$n]}" != box ] || over[$s]=1
    # Each script of the recipe has to have come to its end.
    if [ "$rc" != 0 ] || [ "$(grep -c '^@begin$' "${log[$n]}")" != "$(grep -c '^@done$' "${log[$n]}")" ]; then
        broken[$s]+="a run broke off, status $rc: ${log[$n]#"$root/"}"$'\n'
        say "$(clock) $s: a run broke off, status $rc: ${log[$n]#"$root/"}"
    fi
    rows "${log[$n]}" | sed -n "s/^fail	[^	]*	/$(clock) $s: FAIL /p"
}
clock() { printf '%d:%02d' $((SECONDS / 60)) $((SECONDS % 60)); }

# rows LOG...: what is in them, a line each: `made` and a test; `ended` and a
# test; `pass`, `fail` or `skip`, the test and the row, less its first word.
# The fuzzer has no row but its summary.
rows() {
    [ $# -eq 0 ] || cat "$@" | awk -v OFS='\t' '
        function row(how, text) { n++; print how, item, text }
        /^@item / { item = $2; n = 0; sum = ""; print "made", item; next }
        /^@end /  { if (!n && sum) row(sum ~ /^passed=[1-9][0-9]* failed=0 genbugs=0 / ? "pass" : "fail", sum)
                    print "ended", item; item = ""; next }
        sub(/^(PASS|  ok  ) +/, "")               { row("pass", $0); next }
        sub(/^(  )?(FAIL|GENBUG)[: ] */, "")      { row("fail", $0); next }
        sub(/^(SKIP|  skip)[: ] */, "")           { row("skip", $0); next }
        /^passed=/                                { sum = $0 }'
}

todo=()
for s in "${order[@]}"; do
    mkdir -p "$R/share/claims/$s" "$R/share/claims/$s.last"
    [ -n "${verdict[$s]:-}" ] || todo+=("$s")
done
say "test-all: ${#todo[@]} of ${#order[@]} suites, $jobs runs at a time"
SECONDS=0

hostq=("${todo[@]}")
next() {   # next SLOT: start what comes next; false where there is nothing
    local s
    if [ -z "$onhost" ] && [ ${#hostq[@]} -gt 0 ]; then
        s=${hostq[0]} hostq=("${hostq[@]:1}")
        start "$1" "$s" host "$R/share/claims/$s" "$only"
        return
    fi
    for s in "${todo[@]}"; do
        [ -n "${over[$s]:-}" ] || { start "$1" "$s" box "$R/share/claims/$s" "$only"; return; }
    done
    return 1
}
while :; do
    for ((n = 1; n <= jobs; n++)); do
        [ -n "${pid[$n]:-}" ] || next "$n" || break
    done
    [ ${#pid[@]} -gt 0 ] || break
    reap
done

# ---- what is left for the host, alone ----------------------------------------
# of ROWS WORD...: the tests its lines of that kind are about
of() { local f=$1 w; shift; for w; do sed -n "s/^$w	\([^	]*\).*/\1/p" "$f"; done | sort -u; }
minus() { comm -23 <(sort -u "$1") <(sort -u "$2"); }      # what is in the first alone
digits() { awk -F'\t' -v OFS='\t' '{ gsub(/[0-9]+/, "#", $NF); print }' | sort -u; }   # rows but for their numbers
skips() { grep '^skip	' "$1" 2>/dev/null | digits; }
known() { [ "$(stamp "$1" host)" != "$host" ] || skips "$green/$1"; }     # what this host skips
say "$(clock) the sandboxes are done; the rest runs alone"
for s in "${todo[@]}"; do
    f=$R/rows/$s offered=$R/share/claims/$s/offered
    touch "$offered"
    rows "$R/logs/$s".* > "$f"
    [ -z "${broken[$s]:-}" ] || continue            # that is to be mended first
    if [ ! -s "$offered" ]; then
        # The suite skips as a whole -- in a sandbox. (Or has no such test.)
        [ -n "$only" ] || echo '*'
    else
        minus "$offered" <(of "$f" made)                                     # nobody's yet
        minus <(of "$f" ended) <(of "$f" pass fail skip)                     # not a row
        # skipped in a sandbox, and not known to be here
        minus <(rows "$R/logs/$s".box.* | skips /dev/stdin) <(known "$s") |
            cut -f2 | minus - <(of "$f" fail)
    fi | sort -u > "$f.last"
    [ -s "$f.last" ] || continue
    start 1 "$s" last "$R/share/claims/$s.last" "$(tr '\n' ' ' < "$f.last")"
    reap
    # What the host says of a test is what counts.
    awk -F'\t' 'NR == FNR { host[$1] = 1; next } !($2 in host) && !("*" in host)' "$f.last" "$f" > "$f.box"
    rows "$R/logs/$s.last".* > "$f.host"
    cat "$f.box" "$f.host" > "$f"
    grep -vxF '*' "$f.last" | minus - <(of "$f.host" ended) | sed 's/^/not made: /' > "$f.missed"
    cat "$R/share/claims/$s.last/offered" >> "$offered" 2>/dev/null
done

# ---- the verdict -------------------------------------------------------------
# names FILE WORD...: the rows of that kind in it, by test and name
names() { local f=$1 IFS='|'; shift; grep -E "^($*)	" "$f" 2>/dev/null | cut -f2,3 | sed 's/ (.*//' | digits; }
bad=0 rounds=0
mkdir -p "$green"
printf '\n%-20s %7s %7s %7s\n' suite passed failed skipped
for s in "${order[@]}"; do
    if [ -n "${verdict[$s]:-}" ]; then printf '%-20s %s\n' "$s" "${verdict[$s]}"; continue; fi
    f=$R/rows/$s offered=$R/share/claims/$s/offered
    [ -n "$only" ] || minus <(names "$green/$s" pass skip) <(names "$f" pass fail skip) | cut -f2 > "$f.gone"
    {
        printf '%s' "${broken[$s]:-}"
        { cat "$f.missed" 2>/dev/null; minus "$offered" <(of "$f" made) | sed 's/^/not made: /'; } | sort -u
        minus <(of "$f" made) <(of "$f" ended) | sed 's/^/did not come to its end: /'
        minus <(of "$f" ended) <(of "$f" pass fail skip) | sed 's/^/printed no row: /'
        [ ! -s "$offered" ] || sed -n 's/^\(pass\|fail\|skip\)		/a row of no test: /p' "$f" | sort -u
        [ -s "$f.gone" ] && [ "$(stamp "$s" tests)" = "${tests[$s]}" ] &&
            sed 's/^/gone since the last green round: /' "$f.gone"
    } > "$f.wrong"
    p=$(grep -c '^pass	' "$f") q=$(grep -c '^fail	' "$f") k=$(grep -c '^skip	' "$f")
    if [ "$q" -gt 0 ] || [ -s "$f.wrong" ]; then
        bad=$((bad + 1))
        printf '%-20s %7d %7d %7d  FAILED\n' "$s" "$p" "$q" "$k"
        # Green it is not, whatever it was: the next round makes it again.
        [ ! -e "$green/$s" ] || sed -i '/^key /d' "$green/$s"
        continue
    fi
    rounds=$((rounds + 1))
    printf '%-20s %7d %7d %7d\n' "$s" "$p" "$q" "$k"
    # Other tests, or another host: for whoever changed them to look at.
    [ ! -s "$f.gone" ] || sed 's/^/    no longer there: /' "$f.gone"
    comm -12 <(names "$green/$s" pass) <(minus <(names "$f" skip) <(names "$f" pass)) | cut -f2 | sed 's/^/    skipped now: /'
    if [ -z "$only" ] && [ "$p" -gt 0 ]; then
        { echo "key ${key[$s]}"; echo "tests ${tests[$s]}"; echo "host $host"; date '+date %Y-%m-%d %H:%M'
          grep -E '^(pass|skip)	' "$f"; } > "$green/.$s" && mv "$green/.$s" "$green/$s"
    fi
done

# What went wrong, with all that a failed test printed but its passing rows.
for s in "${todo[@]}"; do
    f=$R/rows/$s
    [ -s "$f.wrong" ] || grep -q '^fail	' "$f" || continue
    printf '\n---- %s ----\n' "$s"
    head -40 "$f.wrong"
    n=$(wc -l < "$f.wrong"); [ "$n" -le 40 ] || say "... and $((n - 40)) more: ${f#"$root/"}.wrong"
    of "$f" fail | while read -r i; do
        l=$(grep -lF "@item $i " "$R/logs/$s".* | tail -1)
        printf '%s:\n' "${l#"$root/"}"
        awk -v i="$i" '/^@item / { on = $2 == i; next } /^@end / { on = 0 } on && NF && !/^(PASS|  ok  ) /' "$l" | head -60
    done
done
read -r -d '' -a named <<< "$only"
for p in "${named[@]}"; do
    # shellcheck disable=SC2254  # a pattern, and matched as one
    while read -r i; do case "$i" in $p) continue 2 ;; esac; done < <(cat "$R"/share/claims/*/offered)
    say "no test of these suites is named $p"; bad=$((bad + 1))
done

printf '\n'
if [ "$bad" -gt 0 ]; then say "== FAILED, in $(clock) =="; exit 1; fi
say "== green, in $(clock): $rounds run, $((${#order[@]} - rounds)) unchanged =="
exit 0
}
