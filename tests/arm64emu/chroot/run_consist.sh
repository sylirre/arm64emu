#!/bin/sh
# JIT-vs-interpreter consistency on random FP inputs. The emulator's FP is
# host-C by design (NaN handling, contraction, conversion corners), so the
# oracle here is the interpreter on the SAME host, not qemu: both engines
# must produce identical bits. Usage: tests/arm64emu/chroot/run_consist.sh [build/arm64emu]
set -u
EMU=${1:-build/arm64emu}

cd "$(dirname "$0")/../../.."
mkdir -p build/tests/arm64emu/chroot
. tests/arm64emu/select.sh
want_elsewhere '*'                    # run_tests.sh's
want fpconsist || want_done 0
. tests/arm64emu/chroot/hostenv.sh
[ -n "$AGCC" ] || { echo "SKIP fpconsist: no aarch64 C compiler"; want_done 0; }

cflags=$(grep -m1 -o 'BUILDFLAGS:[^*]*' tests/arm64emu/chroot/fpconsist.c | sed 's/^BUILDFLAGS: *//')
"$AGCC" -O2 -static $cflags -o build/tests/arm64emu/chroot/fpconsist.bin tests/arm64emu/chroot/fpconsist.c || {
    # Replaying a pack, $AGCC is the stand-in that succeeds only for binaries
    # the pack shipped, so a failure here means the pack predates fpconsist
    # being packed -- an inventory gap, not a broken build, and not a reason
    # to abort the run before the suite proper. Any real compiler failing is
    # still a failure.
    if [ "${ARM64EMU_ORACLE:-auto}" = recorded ]; then
        echo "SKIP fpconsist: not in this test pack (re-record with make test-arm64emu-chroot-pack)"
        want_done 0
    fi
    echo "FAIL build fpconsist"; want_done 1; }
a=$("$EMU" chroot / build/tests/arm64emu/chroot/fpconsist.bin) || { echo "FAIL fpconsist (interp rc=$?)"; want_done 1; }
b=$(ARM64EMU_JIT_WARM=0 "$EMU" chroot --jit / build/tests/arm64emu/chroot/fpconsist.bin) || { echo "FAIL fpconsist (jit rc=$?)"; want_done 1; }
if [ "$a" = "$b" ]; then
    echo "PASS fpconsist (jit == interpreter: $a)"
else
    echo "FAIL fpconsist"
    echo "  interp: $a"
    echo "  jit:    $b"
    want_done 1
fi
want_done 0
