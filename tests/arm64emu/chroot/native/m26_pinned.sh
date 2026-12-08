# M26: the resolved path is pinned for its syscall (sourced by tests/arm64emu/chroot/native/run.sh).
#
# The walk turned a guest name into a host path and the syscall was then made
# on that string, which the kernel resolved again from scratch: a directory on
# the way swapped for an absolute symlink between the two was followed from
# the HOST root, and the call landed outside the rootfs. Every path-bearing
# syscall had the window. Now the directory the walk reached is held open for
# the call and the last component is given to the kernel against it, with the
# family's NOFOLLOW; a link that appears in the race is refused, never
# followed (src/arm64emu/chroot/native/monitor/pin.c).
echo "== M26: pinned resolution =="

# shellcheck disable=SC2086  # $ARM64EMU_NATIVE_GUEST_BINDS is a deliberately split arg list
m26run() { run_t 120 $ARM64EMU_NATIVE_GUEST_BINDS "$@"; }
M26D=$(mktemp -d)

if ! guest_xlate_ready "pinned-resolution legs"; then
    :
else
    # Two threads: one flips /w/d between a directory and a symlink to a host
    # directory the guest cannot name, the other loops over the families and
    # counts what each answered. A single answer from the host's files is
    # the escape. The mutating families aim at names only the host side
    # has, and leave their mark there if they ever get through. Over both
    # of the resolver's routes: the optimistic one (one open of the path's
    # directory, which the pin then takes; dispatch.c) and the component
    # walk (ARM64EMU_PATHFAST_OFF).
    if guest_cc "$M26D/pathrace" tests/arm64emu/chroot/native/guests/pathrace.c -pthread; then
        for _pf in fast walk; do
            if [ "$_pf" = walk ]; then
                export ARM64EMU_PATHFAST_OFF=1
            else
                unset ARM64EMU_PATHFAST_OFF
            fi
            R=$(mktemp -d); H=$(mktemp -d)
            # The host side must be a place the guest has no name for: where a bind
            # contains the scratch space (Termux's $TMPDIR is inside the bound
            # $PREFIX) it would be reachable by right, and every leg below would
            # be measuring the bind.
            H=$(cng_outside_binds "$H")
            mkdir -p "$R/bin" "$R/w/d" "$H/hostdir" "$H/sub"
            cp "$M26D/pathrace" "$R/bin/pathrace"
            printf 'guest\n' > "$R/w/d/x"; chmod 755 "$R/w/d/x"
            ln -s GUEST "$R/w/d/lnk"
            printf 'host\n' > "$H/x"; chmod 644 "$H/x"
            ln -s HOST "$H/lnk"
            : > "$H/victim"
            head -c 100 /dev/zero > "$H/big"
            out=$(m26run "$R" /bin/pathrace "$H" 4 2>/dev/null)
            check_contains "m26 ($_pf) the race never reaches the host: no family answers for it" \
                " host=0 " "$out"
            check_absent "m26 ($_pf) ...and the run exercised the families at all" \
                "iters=0 " "$out"
            check "m26 ($_pf) the host's file survived the unlinks" 0 \
                "$([ -e "$H/victim" ]; echo $?)"
            check "m26 ($_pf) the host's directory survived the rmdirs" 0 \
                "$([ -d "$H/hostdir" ]; echo $?)"
            check "m26 ($_pf) nothing was made in the host's directory" 1 \
                "$([ -e "$H/hostdir/made" ]; echo $?)"
            check "m26 ($_pf) the host's file kept its size" 100 \
                "$(wc -c < "$H/big" | tr -d ' ')"
            rm -rf "$R" "$H"
        done
        unset ARM64EMU_PATHFAST_OFF
    else
        skip "pinned-resolution race leg: could not build tests/arm64emu/chroot/native/guests/pathrace.c with -pthread"
    fi

    # A pathname socket is bound through the pinned directory, so what the
    # kernel stores is the monitor's spelling of the name — and a datagram
    # service answers at the source address its recvfrom reports. Server and
    # client are two invocations, neither forked from the other, each with a
    # pathname of its own: the server must read the client's name back as
    # the guest bound it, and its reply must arrive. The server stays bound
    # until the client is done, as a service does: a spelling resolves only
    # while its binder holds the directory, and a server gone right after its
    # reply left the client's readback to whichever process the scheduler ran
    # first (always the server on a 4.19 Pixel 5).
    if guest_cc "$M26D/uxreply" tests/arm64emu/chroot/native/guests/uxreply.c; then
        R=$(mktemp -d); mkdir -p "$R/bin" "$R/run"
        cp "$M26D/uxreply" "$R/bin/uxreply"
        m26run "$R" /bin/uxreply server /run/srv.sock >"$M26D/srv.out" \
            2>/dev/null &
        m26bg=$!
        sleep 2
        cl=$(m26run "$R" /bin/uxreply client /run/srv.sock /run/cli.sock \
            2>/dev/null)
        wait $m26bg 2>/dev/null
        sv=$(cat "$M26D/srv.out")
        check_contains "m26 a server reads an unrelated client's bound name back" \
            "server: got=ping from=/run/cli.sock reply=1" "$sv"
        check_contains "m26 ...and its reply to that name arrives, from the server's" \
            "client: reply=pong from=/run/srv.sock" "$cl"
        check_absent "m26 ...with none of the monitor's spelling shown" \
            "/proc/" "$sv$cl"
        rm -rf "$R"
    else
        skip "pinned bind readback leg: could not build tests/arm64emu/chroot/native/guests/uxreply.c"
    fi

    # The pin's descriptors are open while the guest's open is made, and
    # each took the lowest number free: the guest's file landed one or two
    # above the number a kernel gives, and `close(0); open(f)` -- the
    # redirection idiom -- read from a descriptor nothing had opened. Every
    # route the pin takes: the plain pair, the walk, the guest's own
    # O_NOFOLLOW, the leaf a trailing slash takes, a create, O_PATH, a
    # guest's dirfd, openat2.
    if guest_cc "$M26D/pinfdnum" tests/arm64emu/chroot/native/guests/pinfdnum.c; then
        for _pf in fast walk; do
            R=$(mktemp -d); mkdir -p "$R/bin" "$R/w/d"
            cp "$M26D/pinfdnum" "$R/bin/pinfdnum"
            printf 'f\n' > "$R/w/f"
            if [ "$_pf" = walk ]; then
                out=$(ARM64EMU_PATHFAST_OFF=1 m26run "$R" /bin/pinfdnum /w 2>&1)
            else
                out=$(m26run "$R" /bin/pinfdnum /w 2>&1)
            fi
            check "m26 ($_pf) an open gets the lowest free number, on every route the pin takes" \
                "stdin_reopen=ok
hole_cloexec=ok
walked=ok
nofollow=ok
trailing_slash=ok
created=ok
opath=ok
at_dirfd=ok
at_dirfd_slash=ok
openat2=ok" "$out"
            rm -rf "$R"
        done
    else
        skip "pinned open numbering leg: could not build tests/arm64emu/chroot/native/guests/pinfdnum.c"
    fi

    # The resolver's optimistic route answers a path with no link and nothing
    # of ours in it by one open of its directory, and leaves every other to
    # the walk (dispatch.c). Names of both kinds, each stat-ed, lstat-ed,
    # opened, opened O_NOFOLLOW and readlink-ed, absolute, against a dirfd and
    # against the cwd: the same answers by the route, by the walk alone, and
    # with ARM64EMU_PATHFAST_VERIFY resolving each both ways and dying where
    # they differ.
    if guest_cc "$M26D/pathfast" tests/arm64emu/chroot/native/guests/pathfast.c; then
        for _pf in fast walk verify; do
            R=$(mktemp -d); mkdir -p "$R/bin" "$R/w"
            cp "$M26D/pathfast" "$R/bin/pathfast"
            case $_pf in
            fast) m26run "$R" /bin/pathfast /w >"$M26D/pf.$_pf" 2>&1 ;;
            walk) ARM64EMU_PATHFAST_OFF=1 m26run "$R" /bin/pathfast /w >"$M26D/pf.$_pf" 2>&1 ;;
            verify) ARM64EMU_PATHFAST_VERIFY=1 m26run "$R" /bin/pathfast /w >"$M26D/pf.$_pf" 2>&1 ;;
            esac
            echo "rc=$?" >>"$M26D/pf.$_pf"
            rm -rf "$R"
        done
        check_contains "m26 the optimistic route's names resolve at all" \
            "/w/pf/chain/sub/file: stat=file lstat=file read=data" "$(cat "$M26D/pf.fast")"
        check "m26 ...as the walk alone resolves them" \
            "$(cat "$M26D/pf.walk")" "$(cat "$M26D/pf.fast")"
        check "m26 ...and as the two do side by side (ARM64EMU_PATHFAST_VERIFY)" \
            "$(cat "$M26D/pf.walk")" "$(cat "$M26D/pf.verify")"
    else
        skip "optimistic-route leg: could not build tests/arm64emu/chroot/native/guests/pathfast.c"
    fi
fi
rm -rf "$M26D"
