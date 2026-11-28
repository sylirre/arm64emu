#!/bin/bash
# vachurn_diag.sh [emulator]: where the vachurn row's growth comes from, on a
# host that shows one.
#
# The row (run_tests.sh, "address-space residue") compares the emulator's peak
# RSS after 100 and after 1000 guest mappings of 16 MB each. On a developer
# machine the two peaks agree to within a few dozen kB; on GitHub's runners,
# x86_64 and AArch64 alike, the 64-bit build's grow by 6-8 MB (the 32-bit
# build's do not) -- under the row's 8 MB threshold, but not by much, and the
# cause is not known. This prints what is needed to find it, and judges
# nothing (it always exits 0):
#
#   host     the kernel, the CPU, transparent huge pages (every size the
#            kernel offers), the VM knobs and C library a resident set
#            depends on;
#   growth   the row's own measure (the smallest of three peaks at 100 and at
#            1000 rounds) as the suite takes it, and under variations that
#            each rule one explanation in or out -- huge pages off, one CPU,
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
#            are none until the exit.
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

# measure <rounds> <command...>: the smallest of three peaks, the row's way;
# the rounds go last, after the fixture the command names.
measure() {
    local n=$1 best="" v i
    shift
    for i in 1 2 3; do
        v=$("$@" "$n" 2>/dev/null | head -1)
        case $v in ''|*[!0-9]*) continue ;; esac
        if [ -z "$best" ] || [ "$v" -lt "$best" ]; then best=$v; fi
    done
    echo "$best"
}
pair() {   # pair <label> <command...>
    local label=$1 lo hi
    shift
    lo=$(measure 100 "$@")
    hi=$(measure 1000 "$@")
    if [ -n "$lo" ] && [ -n "$hi" ]; then
        printf '  %-46s %6s -> %6s  grew %6s kB\n' "$label" "$lo" "$hi" $((hi - lo))
    else
        printf '  %-46s (no measurement)\n' "$label"
    fi
}

section "growth: peak RSS (kB) at 100 -> 1000 rounds, smallest of three"
pair "as the suite runs it" "$MX" "$EMU" chroot / "$VB"
pair "transparent huge pages off" "$MX" -T "$EMU" chroot / "$VB"
if command -v taskset > /dev/null 2>&1; then
    pair "one CPU (taskset -c 0)" taskset -c 0 "$MX" "$EMU" chroot / "$VB"
fi
pair "malloc's mmap threshold fixed at 128 KiB" \
    env GLIBC_TUNABLES=glibc.malloc.mmap_threshold=131072 "$MX" "$EMU" chroot / "$VB"
pair "--jit" "$MX" "$EMU" chroot --jit / "$VB"
pair "--no-predecode" "$MX" "$EMU" chroot --no-predecode / "$VB"
printf '  %-46s %6s kB\n' "as the suite runs it, 3000 rounds" "$(measure 3000 "$MX" "$EMU" chroot / "$VB")"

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
exit 0
