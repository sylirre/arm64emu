#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sylirre
# Full-boot log gate (the "mandatory gate" of docs/arm64emu/jit.md): boot the same
# deterministic firmware+Linux image deep past the consistency checkpoints —
# which all sit inside the UEFI phase — under the interpreter and under an
# accelerated engine, strip the printk `[ ts ]` prefixes, and require the
# logs to be otherwise identical. A translation bug in an instruction UEFI
# doesn't lean on sails straight past the checkpoints; a mistyped CNTVCT
# encoding once passed 5/5 of them and was caught only by this comparison.
#
# The final CPU state at the stopping point is diffed as information only:
# tick cadence (timer-IRQ delivery points) may legitimately shift register
# state this deep in a boot (docs/arm64emu/jit.md "Known, documented deviations").
#
# Usage: run_bootlog_gate.sh [--jit|--pd]        (default --jit)
# With --jit the engine boots twice: once with all code translated at first
# sight, once with the warm-up a user's --jit has.
# Env: ARM64EMU_BIOS, ARM64EMU_KERNEL, ARM64EMU_INITRD override the images;
#      ARM64EMU_MAXINSN overrides the stopping point (default 1600000000);
#      ARM64EMU_TIMEOUT is the per-run wall-clock ceiling (seconds);
#      ARM64EMU_EMU / ARM64EMU_RUNNER: alternate binary and launcher prefix.
set -u
# The runtime default is the host wall clock (ARM64EMU_RTCLOCK=1); pin the deterministic
# instruction-count clock so the engines' logs match past the checkpoints.
# Overridable for debugging.
export ARM64EMU_RTCLOCK="${ARM64EMU_RTCLOCK:-0}"
FLAG="${1:---jit}"
case "$FLAG" in
    --jit) CMPS="jit jit-warm" ;;
    --pd)  CMPS=pd ;;
    *) echo "usage: $0 [--jit|--pd]"; exit 2 ;;
esac
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
EMU="${ARM64EMU_EMU:-$ROOT/build/arm64emu}"
BIOS=${ARM64EMU_BIOS:-/usr/share/qemu-efi-aarch64/QEMU_EFI.fd}
KERNEL=${ARM64EMU_KERNEL:-$HOME/Image.gz}
INITRD=${ARM64EMU_INITRD:-$HOME/initrd}
MAXI=${ARM64EMU_MAXINSN:-1600000000}
# Ceiling per boot: they are backgrounded, so one that stops making progress
# would hang `wait` forever and outlive the harness as an orphan.
ARM64EMU_TIMEOUT="${ARM64EMU_TIMEOUT:-1800}"

[ -x "$EMU" ] || { echo "build arm64emu first"; exit 1; }
[ -r "$BIOS" ] || { echo "SKIP: no firmware at $BIOS"; exit 0; }
[ -r "$KERNEL" ] && [ -r "$INITRD" ] || { echo "SKIP: no kernel/initrd"; exit 0; }

OUT="$(mktemp -d)"; trap 'rm -rf "$OUT"' EXIT
run() {   # run NAME OPTION...: a boot, to $OUT/NAME.{out,err}, its status to .rc
    local name=$1; shift
    timeout -k 5 "$ARM64EMU_TIMEOUT" ${ARM64EMU_RUNNER:-} "$EMU" boot "$@" \
        --bios "$BIOS" --kernel "$KERNEL" --initrd "$INITRD" \
        --append console=ttyAMA0 --max-insn "$MAXI" \
        </dev/null >"$OUT/$name.out" 2>"$OUT/$name.err"
    echo $? >"$OUT/$name.rc"
}
# The reference is always the plain interpreter (--no-predecode); the
# predecoded tier is the default engine and has no option.
run interp --no-predecode &
for cmp in $CMPS; do
    case "$cmp" in
        jit)      ARM64EMU_JIT_WARM=0 run jit --jit & ;;
        jit-warm) run jit-warm --jit & ;;
        pd)       run pd & ;;
    esac
done
wait

# Strip printk timestamp prefixes and embedded clock-derived stamps (the
# kernel audit line carries audit(<secs.ms>:<serial>) read from the timer, so
# its value shifts with tick cadence exactly like the prefixes); anything
# still differing is a real bug.
strip_ts() {
    sed -E -e 's/\[ *[0-9]+\.[0-9]+\]//g' \
           -e 's/audit\([0-9]+\.[0-9]+:([0-9]+)\)/audit(TS:\1)/g' "$1"
}
strip_ts "$OUT/interp.out" >"$OUT/interp.log"

bad=0
for cmp in $CMPS; do
    case "$(cat "$OUT/interp.rc" "$OUT/$cmp.rc" | tr '\n' ' ')" in
        *124*|*137*)
            echo "FAIL bootlog gate ($cmp): no exit within ${ARM64EMU_TIMEOUT}s"
            bad=1; continue ;;
    esac
    if cmp -s "$OUT/interp.err" "$OUT/$cmp.err"; then
        echo "info: $cmp: final CPU state byte-identical at maxinsn=$MAXI"
    else
        echo "info: $cmp: final CPU state differs at maxinsn=$MAXI (tick cadence permits this):"
        diff "$OUT/interp.err" "$OUT/$cmp.err" | head -8
    fi
    strip_ts "$OUT/$cmp.out" >"$OUT/$cmp.log"
    if cmp -s "$OUT/interp.log" "$OUT/$cmp.log"; then
        echo "PASS bootlog gate ($cmp, maxinsn=$MAXI, timestamp-stripped logs identical)"
    else
        echo "FAIL bootlog gate ($cmp): logs differ beyond printk timestamps"
        diff "$OUT/interp.log" "$OUT/$cmp.log" | head -30
        bad=1
    fi
done
exit $bad
