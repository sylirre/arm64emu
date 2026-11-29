#!/bin/bash
# vachurn_diag.sh [emulator]: where the vachurn row's growth comes from, on a
# host that shows one.
#
# The row (run_tests.sh, "address-space residue") compares what the emulator
# has written and still holds after 100 and after 1000 guest mappings of 16 MB
# each (maxrss -w, at the stop the fixture makes after its last round). It
# compared peak RSS until GitHub's runners showed why that was not enough:
# there the 64-bit build's peaks grew by 6-8 MB, x86_64 and AArch64 alike,
# where a developer machine's agree to within a few dozen kB, and this script
# found the pages read in from outside -- a root daemon of the runners'
# (provjobd) reads processes' memory through /proc/<pid>/mem (2026-11). It
# prints what is needed to find the cause of such a growth, and judges
# nothing (it always exits 0):
#
#   host     the kernel, the CPU, transparent huge pages (every size the
#            kernel offers), the VM knobs and C library a resident set
#            depends on;
#   growth   the row's own measure (the smallest of three at 100 and at 1000
#            rounds) as the suite takes it, beside the peak RSS taken the same
#            way (a gap between them is memory only read in), and under
#            variations that each rule one explanation in or out -- huge
#            pages off, one CPU,
#            the C library's malloc on a fixed mmap threshold (a page-table
#            second level is 128 KiB and 8 bytes, just over the default),
#            the other engines, and 3000 rounds for whether it is linear;
#   where    one run of 1000 rounds stopped after every 100 (vachurn.c's
#            third argument), its mappings read at each stop (maxrss -s):
#            the growth from round 100 to round 1000 mapping by mapping, and
#            the kernel's resident-set counters beside the exact smaps sums
#            (the counters are per-CPU, folded in batches), each stop's time,
#            and the pages of the mapping that grew most that became resident
#            at each stop, as page offsets into it. A peak (the wait4 figure)
#            above every stop's VmHWM was reached between the stops, after
#            the last, or in a process the emulator forked;
#   calls    where strace is installed, the host system calls of one run
#            other than the churn's own mmap/munmap pairs, from its first
#            16 MB mapping on: on a machine where the run stays flat there
#            are none until the exit;
#   reader   untouched.c, a host process with no emulator in it that maps the
#            process table's shape and then touches nothing, watched for the
#            pages that become resident anyway: alone, and after a churn of
#            host mappings. On GitHub's runners the emulator's growth was the
#            table's first 8 MB, page by page in address order, with libc's
#            and libm's text whole -- a reading from outside the process, by
#            its look, and so it was (provjobd, which left this control
#            alone). Where sudo needs no password, every shmem_fault on the
#            host is traced through one run of it and one of the emulator's,
#            each with its task and its kernel stack: which process faults
#            those pages in, and through which call.
#
# The emulator defaults to build/arm64emu; the guest compiler is
# $ARM64EMU_CC, else aarch64-linux-gnu-gcc (-13), else on an AArch64 host cc.
set -u
cd "$(dirname "$0")/../../.." || exit 0
EMU=${1:-build/arm64emu}
OUT=build/tests/arm64emu/chroot/diag
mkdir -p "$OUT"

section() { printf '\n== %s\n' "$*"; }
show() {   # show <file>...: each readable one's contents, on one line
    local f
    for f; do
        [ -r "$f" ] && printf '  %-66s %s\n' "$f" "$(tr '\n' ' ' < "$f" 2>/dev/null)"
    done
    return 0
}

HCC=$(command -v "${CC:-cc}" 2>/dev/null || command -v gcc 2>/dev/null)
if [ -n "${ARM64EMU_CC:-}" ]; then
    AGCC=$ARM64EMU_CC
elif [ "$(uname -m)" = aarch64 ]; then
    AGCC=$(command -v cc 2>/dev/null || command -v gcc 2>/dev/null)
else
    AGCC=$(command -v aarch64-linux-gnu-gcc 2>/dev/null ||
           command -v aarch64-linux-gnu-gcc-13 2>/dev/null)
fi
MX=$OUT/maxrss.bin VB=$OUT/vachurn.bin
if [ ! -x "$EMU" ] || [ -z "$HCC" ] || [ -z "$AGCC" ] ||
   ! "$HCC" -O2 -o "$MX" tests/arm64emu/chroot/maxrss.c ||
   ! "$AGCC" -static -O2 -o "$VB" tests/arm64emu/chroot/fixtures/vachurn.c; then
    echo "vachurn_diag: needs $EMU, a host compiler and a guest one (ARM64EMU_CC)"
    exit 0
fi

section host
uname -a
echo "  nproc $(nproc), page size $(getconf PAGESIZE), CPUs possible" \
     "$(cat /sys/devices/system/cpu/possible 2>/dev/null) online" \
     "$(cat /sys/devices/system/cpu/online 2>/dev/null)"
awk -F'\t*: ' '/^(model name|CPU implementer|CPU part|Hardware)/ && !seen[$1]++ {
    print "  " $1 ": " $2 }' /proc/cpuinfo
grep -E '^(MemTotal|MemAvailable|AnonHugePages|ShmemHugePages|HugePages_Total|Hugepagesize):' \
    /proc/meminfo | sed 's/^/  /'
echo "  $(ldd --version 2>&1 | head -1)"
T=/sys/kernel/mm/transparent_hugepage
show $T/enabled $T/defrag $T/use_zero_page $T/shmem_enabled $T/shrink_underused \
     $T/khugepaged/defrag $T/khugepaged/max_ptes_none $T/khugepaged/max_ptes_shared \
     $T/khugepaged/pages_to_scan $T/khugepaged/scan_sleep_millisecs
for d in "$T"/hugepages-*kB; do show "$d/enabled" "$d/shmem_enabled"; done
show /proc/sys/vm/overcommit_memory /proc/sys/vm/max_map_count \
     /proc/sys/vm/zone_reclaim_mode /proc/sys/kernel/randomize_va_space \
     /sys/kernel/mm/ksm/run /sys/kernel/mm/lru_gen/enabled
tun=$(env | grep -E '^(GLIBC_TUNABLES|MALLOC_[A-Z_]*|LD_PRELOAD)=')
echo "${tun:-(no malloc tunables in the environment)}" | sed 's/^/  /'
echo "  cgroup: $(tr '\n' ' ' < /proc/self/cgroup)"
echo "  emulator: $("$EMU" --version 2>&1 | head -1)"
echo "  processes: $(ps -eo comm= 2>/dev/null | sort -u | tr '\n' ' ')"

# measure <how> <rounds> <command...>: the smallest of three, the row's way;
# how is written (maxrss -w, at the fixture's stop after its last round, as
# the row takes it) or peak (maxrss's wait4 figure). The fixture's arguments
# go last, after the fixture the command names.
measure() {
    local how=$1 n=$2 best="" v i a
    shift 2
    local cmd=()
    for a; do
        cmd+=("$a")
        if [ "$how" = written ] && [ "$a" = "$MX" ]; then cmd+=(-w); fi
    done
    if [ "$how" = written ]; then set -- "$n" 0 "$n"; else set -- "$n"; fi
    for i in 1 2 3; do
        v=$("${cmd[@]}" "$@" 2>/dev/null | head -1)
        case $v in ''|*[!0-9]*) continue ;; esac
        if [ -z "$best" ] || [ "$v" -lt "$best" ]; then best=$v; fi
    done
    echo "$best"
}
pair() {   # pair <label> <command...>
    local label=$1 how lo hi out=""
    shift
    for how in written peak; do
        lo=$(measure "$how" 100 "$@")
        hi=$(measure "$how" 1000 "$@")
        if [ -n "$lo" ] && [ -n "$hi" ]; then
            out+=$(printf '  %-7s %6s -> %6s %+6d' "$how" "$lo" "$hi" $((hi - lo)))
        else
            out+=$(printf '  %-7s %22s' "$how" "(no measurement)")
        fi
    done
    printf '  %-40s%s\n' "$label" "$out"
}

section "growth (kB) at 100 -> 1000 rounds, smallest of three: written memory (the row's) and peak RSS"
pair "as the suite runs it" "$MX" "$EMU" chroot / "$VB"
pair "transparent huge pages off" "$MX" -T "$EMU" chroot / "$VB"
if command -v taskset > /dev/null 2>&1; then
    pair "one CPU (taskset -c 0)" taskset -c 0 "$MX" "$EMU" chroot / "$VB"
fi
pair "malloc's mmap threshold fixed at 128 KiB" \
    env GLIBC_TUNABLES=glibc.malloc.mmap_threshold=131072 "$MX" "$EMU" chroot / "$VB"
pair "--jit" "$MX" "$EMU" chroot --jit / "$VB"
pair "--no-predecode" "$MX" "$EMU" chroot --no-predecode / "$VB"
printf '  %-40s  written %6s kB, peak %6s kB\n' "as the suite runs it, 3000 rounds" \
    "$(measure written 3000 "$MX" "$EMU" chroot / "$VB")" "$(measure peak 3000 "$MX" "$EMU" chroot / "$VB")"

section "where: one run of 1000 rounds, stopped after every 100 (kB)"
"$MX" -s "$EMU" chroot / "$VB" 1000 0 100 | sed '1s/^/  peak /'
section "where, transparent huge pages off"
"$MX" -s -T "$EMU" chroot / "$VB" 1000 0 100 | sed '1s/^/  peak /'

section "calls: the host system calls of one run besides the churn"
if command -v strace > /dev/null 2>&1; then
    strace -f -tt -o "$OUT/vachurn.strace" "$EMU" chroot / "$VB" 1000 > /dev/null 2>&1
    # From the first of the guest's 16 MB mappings on: every line that is not
    # one of the churn's mmap or munmap calls, and how many of those there
    # were in between.
    awk '!on && /mmap\(NULL, 16777216/ { on = 1; print "  churn begins " $2 }
         !on { next }
         { c = $3; sub(/\(.*/, "", c) }
         c == "mmap" || c == "munmap" { n++; next }
         { if (n) print "    (" n " mmap/munmap)"; n = 0; print "  " substr($0, 1, 200)
           if (++shown >= 300) { print "  ..."; exit } }
         END { if (n) print "    (" n " mmap/munmap)" }' "$OUT/vachurn.strace"
else
    echo "  (strace is not installed)"
fi

section "reader: memory a process never touches, read in from outside it?"
UT=$OUT/untouched.bin
TR=/sys/kernel/tracing
# trace_faults: every shmem_fault on the host, with its kernel stack, through
# one run of untouched and one of the emulator's 1000 rounds (whose host
# command is the guest's, vachurn.bin); then the faults per task, each
# distinct stack with its count, and what each task that is still running is.
# The tracer is left as it was found.
trace_faults() {
    local t=$OUT/shmem_fault.trace upid epid buf on
    buf=$(sudo -n cat "$TR/buffer_size_kb") on=$(sudo -n cat "$TR/tracing_on")
    sudo -n sh -c "cd $TR && echo 0 > tracing_on && echo nop > current_tracer &&
        echo 16384 > buffer_size_kb && echo shmem_fault > set_ftrace_filter &&
        echo function > current_tracer && echo 1 > options/func_stack_trace &&
        echo > trace && echo 1 > tracing_on" || return
    "$UT" 300 > "$OUT/untouched.out" 2>&1 &
    upid=$!
    wait "$upid"
    "$EMU" chroot / "$VB" 1000 > /dev/null 2>&1 &
    epid=$!
    wait "$epid"
    sudo -n sh -c "cd $TR && echo 0 > tracing_on && cat trace" > "$t"
    sudo -n sh -c "cd $TR && echo 0 > options/func_stack_trace && echo nop > current_tracer &&
        echo > set_ftrace_filter && echo > trace && echo ${buf%% *} > buffer_size_kb &&
        echo ${on:-1} > tracing_on"
    echo "  traced: untouched (pid $upid), then the emulator (pid $epid):"
    sed 's/^/  /' "$OUT/untouched.out"
    # A stack belongs to the task its "<stack trace>" line names, which the
    # function line before it on that CPU does too.
    awk 'function flush() { if (cur != "") ns[cur "\t" fr]++; cur = "" }
         /^ *#/ { next }
         / => / { if (cur != "" && nf++ < 24) { f = $0; sub(/^ *=> */, "", f); fr = fr (nf > 1 ? " < " : "") f } next }
         { flush() }
         /: shmem_fault <-/ { n[$1]++; next }
         /<stack trace>/ { cur = $1; sub(/-[0-9]+$/, "", cur); fr = ""; nf = 0 }
         END { flush()
               print "  shmem_fault by task (command-thread):"
               for (k in n) printf "    %6d  %s\n", n[k], k | "sort -rn | head -20"
               close("sort -rn | head -20")
               print "  their kernel stacks, each distinct one with its count (innermost first):"
               for (k in ns) { split(k, p, "\t"); printf "    %6d  %s: %s\n", ns[k], p[1], p[2] | "sort -rn | head -16" } }' "$t"
    awk '/: shmem_fault <-/ { tid = $1; sub(/.*-/, "", tid); print tid }' "$t" |
        sort -un | while read -r g; do
            [ -r "/proc/$g/status" ] || continue
            echo "  thread $g, still running:" \
                 "$(awk '/^(Name|Tgid|PPid|Uid):/ { printf "%s %s  ", $1, $2 }' "/proc/$g/status")"
            echo "    exe $(sudo -n readlink "/proc/$g/exe" 2>/dev/null)," \
                 "args $(tr '\0' ' ' < "/proc/$g/cmdline" 2>/dev/null | cut -c1-200)"
        done
}
if "$HCC" -O2 -o "$UT" tests/arm64emu/chroot/untouched.c; then
    echo "  a host process mapping the table's shape, then 300 ms of only watching:"
    "$UT" 300
    echo "  the same, churning 1000 host mappings of 16 MB first:"
    "$UT" -c 1000 300
    if sudo -n true 2>/dev/null; then
        sudo -n test -e "$TR/trace" || sudo -n mount -t tracefs nodev "$TR" 2>/dev/null
    fi
    if sudo -n test -w "$TR/set_ftrace_filter" 2>/dev/null &&
       sudo -n grep -qE '^shmem_fault( |$)' "$TR/available_filter_functions"; then
        trace_faults
    else
        echo "  (no password-less root or no function tracer here: the faults are not traced)"
    fi
fi
exit 0
