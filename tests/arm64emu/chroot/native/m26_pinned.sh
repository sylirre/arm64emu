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
    # walk (ARM64EMU_PATHFAST_OFF), both named from the held rootfs
    # (held.h); and over the first with every path named whole
    # (ARM64EMU_ROOTFD_OFF).
    if guest_cc "$M26D/pathrace" tests/arm64emu/chroot/native/guests/pathrace.c -pthread; then
        for _pf in fast walk whole; do
            unset ARM64EMU_PATHFAST_OFF ARM64EMU_ROOTFD_OFF
            case $_pf in
            walk) export ARM64EMU_PATHFAST_OFF=1 ;;
            whole) export ARM64EMU_ROOTFD_OFF=1 ;;
            esac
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
        unset ARM64EMU_PATHFAST_OFF ARM64EMU_ROOTFD_OFF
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
        for _pf in fast walk whole; do
            R=$(mktemp -d); mkdir -p "$R/bin" "$R/w/d"
            cp "$M26D/pinfdnum" "$R/bin/pinfdnum"
            printf 'f\n' > "$R/w/f"
            case $_pf in
            walk) out=$(ARM64EMU_PATHFAST_OFF=1 m26run "$R" /bin/pinfdnum /w 2>&1) ;;
            whole) out=$(ARM64EMU_ROOTFD_OFF=1 m26run "$R" /bin/pinfdnum /w 2>&1) ;;
            *) out=$(m26run "$R" /bin/pinfdnum /w 2>&1) ;;
            esac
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

    # ...and so did the directory the pin holds for a call with two names,
    # and the socket file a datagram's address holds for its send: a number
    # the guest had just closed, named beside such a name -- the other
    # name's dirfd, a descriptor in an SCM_RIGHTS record -- was ours by the
    # time the kernel looked, and the call renamed or linked in our
    # directory, or sent our descriptor, where the kernel answers EBADF
    # (CI's linkat(AT_EMPTY_PATH) row in m5b, on a 6.10+ kernel). The test is
    # chroot mode's own (tests/arm64emu/chroot/c/closednum.c), byte for byte
    # against the kernel, over every route the pin takes.
    #
    # And a second name whose directory the pin could not open ended the call
    # before the kernel had judged the first: renameat(closed, "a", AT_FDCWD,
    # "nodir/b") was ENOENT for its EBADF, and so was AT_EMPTY_PATH's source
    # on a 6.10+ kernel (m5b's link_closedfd_nodir). c/nameorder.c crosses
    # every way for the one to fail with every way for the other; with -l too,
    # whose rename looks at both names first. The names the dispatcher refuses
    # itself had no turn at all: an overlong, empty or NULL second name was
    # answered for before the flags and the first one (fixtures/nullname.c has
    # the NULL ones, of which qemu-user cannot be asked).
    #
    # And a name to be made, removed or renamed is not one to be followed or
    # folded: rename("d/.", "x") moved d for the kernel's EBUSY, rmdir("link/")
    # removed the directory behind the link, mkdir("nope/.") made nope
    # (c/dotlast.c, c/lastname.c: the tree is looked at too).
    #
    # And every directory on the way has to be there and be one that may be
    # searched, the one a ".." leaves again and those of a link's target
    # included: a link to "nope/../f" opened f for the kernel's ENOENT
    # (c/wayto.c). What the way leads to is what is asked about, however it is
    # named: a /proc file through a link was the host's (fixtures/procvialink.c).
    : >"$M26D/ln.a"
    if ln "$M26D/ln.a" "$M26D/ln.b" 2>/dev/null; then m26ln=1; else m26ln=0; fi
    for _ct in closednum nameorder nullname dotlast lastname wayto procvialink; do
        _cs=tests/arm64emu/chroot/c/$_ct.c
        case $_ct in
        closednum) _cd="a number just closed stays closed beside a name the pin holds" ;;
        nameorder) _cd="the first of two names has its refusal before the second" ;;
        nullname)
            _cd="a NULL one of two names has its EFAULT in its turn"
            _cs=tests/arm64emu/chroot/fixtures/$_ct.c ;;
        dotlast) _cd="a name ending in . or .. is no name to make, remove or rename" ;;
        lastname) _cd="a name to make, remove or rename is judged as it is written" ;;
        wayto) _cd="the way to a name is judged at every directory on it" ;;
        procvialink)
            _cd="a /proc file is the same one through a link to it"
            _cs=tests/arm64emu/chroot/fixtures/$_ct.c ;;
        esac
        if ! guest_cc "$M26D/$_ct" "$_cs"; then
            skip "m26 $_ct: could not build $_cs"
            continue
        fi
        cn_k=""
        if [ "$_ct" = procvialink ]; then
            # Self-checking, and a host that keeps /proc/version from an app
            # (Android's policy) is no reference for a guest, which reads it.
            for _pn in version self/cmdline self/mounts self/environ; do
                cn_k="$cn_k$_pn: link=same through=same dotdot=same both=same
"
            done
            cn_k="${cn_k}exe: same
clean=0"
        elif [ -n "$ARM64EMU_NATIVE_EMU" ]; then
            cn_k=$(emu "$M26D/$_ct" 2>/dev/null)
        elif have cc && cc -O1 -o "$M26D/cn_host" "$_cs" 2>/dev/null; then
            cn_k=$(kref "$M26D/cn_host" 2>/dev/null)
        fi
        if [ -z "$cn_k" ]; then
            skip "m26 $_ct: no host compiler for the oracle"
            continue
        fi
        for _pf in fast walk whole l2s; do
            # -l makes the hard links these two make, which Android's policy
            # refuses the reference (EACCES): no kernel to compare with there.
            case $_pf:$_ct in
            l2s:nameorder | l2s:lastname)
                if [ "$m26ln" = 0 ]; then
                    skip "m26 ($_pf) $_cd: this host refuses every hardlink (EACCES)"
                    continue
                fi ;;
            esac
            R=$(mktemp -d); mkdir -p "$R/bin" "$R/tmp"
            cp "$M26D/$_ct" "$R/bin/$_ct"
            case $_pf in
            walk) out=$(ARM64EMU_PATHFAST_OFF=1 m26run "$R" "/bin/$_ct" 2>&1) ;;
            whole) out=$(ARM64EMU_ROOTFD_OFF=1 m26run "$R" "/bin/$_ct" 2>&1) ;;
            l2s) out=$(m26run -l "$R" "/bin/$_ct" 2>&1) ;;
            *) out=$(m26run "$R" "/bin/$_ct" 2>&1) ;;
            esac
            if [ "$out" = "$cn_k" ]; then
                pass=$((pass + 1))
                echo "  ok   m26 ($_pf) $_cd"
            else
                fail=$((fail + 1))
                echo "  FAIL m26 ($_pf) $_cd"
                printf '%s\n' "$cn_k" >"$M26D/cn.k"
                printf '%s\n' "$out" >"$M26D/cn.o"
                echo "    < kernel, > cng:"
                diff "$M26D/cn.k" "$M26D/cn.o" | head -12 | sed 's/^/    /'
            fi
            rm -rf "$R"
        done
    done

    # The resolver's optimistic route answers a path with no link and nothing
    # of ours in it by one open of its directory, and leaves every other to
    # the walk (dispatch.c). Names of both kinds, each stat-ed, lstat-ed,
    # opened, opened O_NOFOLLOW and readlink-ed, absolute, against a dirfd and
    # against the cwd: the same answers by the route, by the walk alone, and
    # with ARM64EMU_PATHFAST_VERIFY resolving each both ways and dying where
    # they differ; and the same again named whole (ARM64EMU_ROOTFD_OFF).
    if guest_cc "$M26D/pathfast" tests/arm64emu/chroot/native/guests/pathfast.c; then
        for _pf in fast walk verify whole; do
            R=$(mktemp -d); mkdir -p "$R/bin" "$R/w"
            cp "$M26D/pathfast" "$R/bin/pathfast"
            case $_pf in
            fast) m26run "$R" /bin/pathfast /w >"$M26D/pf.$_pf" 2>&1 ;;
            walk) ARM64EMU_PATHFAST_OFF=1 m26run "$R" /bin/pathfast /w >"$M26D/pf.$_pf" 2>&1 ;;
            verify) ARM64EMU_PATHFAST_VERIFY=1 m26run "$R" /bin/pathfast /w >"$M26D/pf.$_pf" 2>&1 ;;
            whole) ARM64EMU_ROOTFD_OFF=1 m26run "$R" /bin/pathfast /w >"$M26D/pf.$_pf" 2>&1 ;;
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
        check "m26 ...and as they do named whole (ARM64EMU_ROOTFD_OFF)" \
            "$(cat "$M26D/pf.walk")" "$(cat "$M26D/pf.whole")"
    else
        skip "optimistic-route leg: could not build tests/arm64emu/chroot/native/guests/pathfast.c"
    fi

    # The rootfs is held at a fixed number for the session (held.h), which
    # the guest does not have: the descriptor calls on it, a relative name
    # against it, fchdir, and /proc's account of its own table, a task's, a
    # child's and an exec'd program's all say so -- until it dup3s one of its
    # own onto the number, which it then has, with two threads resolving
    # paths across the moment. The number is the one ARM64EMU_NATIVE_DEBUG
    # reports. Over both routes, and named whole (ARM64EMU_ROOTFD_OFF), where
    # nothing is at the number and F_DUPFD from it returns it. A host without
    # close_range (a kernel before 5.9, a filter that refuses it, chroot
    # mode's emulator) has the guest close the range one by one instead.
    if guest_cc "$M26D/heldfd" tests/arm64emu/chroot/native/guests/heldfd.c -pthread; then
        R=$(mktemp -d); mkdir -p "$R/bin" "$R/w/x"
        cp "$M26D/heldfd" "$R/bin/heldfd"
        printf 'held\n' > "$R/w/f"
        hn=$(ARM64EMU_NATIVE_DEBUG=1 m26run "$R" /bin/heldfd 2>&1 |
            sed -n 's/.*rootfs held at fd \([0-9]*\).*/\1/p' | head -n 1)
        if [ -z "$hn" ]; then
            check "m26 the rootfs is held at a number" held none
        else
            cr=$(m26run "$R" /bin/heldfd "$hn" /w cr 2>&1)
            if [ "$cr" = nosys ]; then cro=nosys; else cro=ok; fi
            for _pf in fast walk whole; do
                case $_pf in
                walk) out=$(ARM64EMU_PATHFAST_OFF=1 m26run "$R" /bin/heldfd "$hn" /w 2>&1) ;;
                whole) out=$(ARM64EMU_ROOTFD_OFF=1 m26run "$R" /bin/heldfd "$hn" /w 2>&1) ;;
                *) out=$(m26run "$R" /bin/heldfd "$hn" /w 2>&1) ;;
                esac
                if [ "$_pf" = whole ]; then hv=kernel; else hv=held; fi
                check "m26 ($_pf) the held rootfs is a descriptor the guest does not have, until it takes the number" \
                    "close=EBADF
dup=EBADF
fcntl=EBADF
dup3_from=EBADF
dup3_from_made=no
dup3_same=EINVAL
dup3_badflags=EINVAL
openat_rel=EBADF
openat_abs=ok
fstatat_empty=EBADF
fchdir=EBADF
proc_fd_link=ENOENT
proc_fdinfo=ENOENT
dev_fd=ENOENT
list_fd=absent
list_fdinfo=absent
list_task_fd=absent
close_range=$cro
after_range_open=ok
dupfd_n=$hv
child=$hv
child_list=absent
child_link=ENOENT
exec_close=EBADF
exec_dupfd_n=$hv
exec_path=ok
giveup=ok
race=ok
after_fcntl=ok
after_link=ok
after_list=present
after_path=ok
child_after=ok
after_close=ok
after_dupfd_n=kernel" "$out"
            done
        fi
        rm -rf "$R"
    else
        skip "held rootfs leg: could not build tests/arm64emu/chroot/native/guests/heldfd.c with -pthread"
    fi

    # ...and beside it, the bindings' directories: a bound pathname socket's
    # address names its directory by descriptor, held in the band below the
    # rootfs's number for the binding's life (held.h). heldsock asks that
    # they sit there, hidden as the rootfs is, their link included; that a
    # reader without the bind's record reads the names back as bound (the
    # registry's names), one whose directory's name does not fit sun_path
    # included; that an exec keeps them, a closed socket's next bind lets
    # its go, close_range passes them by, and a dup3 onto one gives it up,
    # the reader still reading the name bound. With the rootfs held, and
    # named whole (ARM64EMU_ROOTFD_OFF): the band is there either way. The
    # range is the one ARM64EMU_NATIVE_DEBUG reports.
    if guest_cc "$M26D/heldsock" tests/arm64emu/chroot/native/guests/heldsock.c; then
        R=$(mktemp -d); mkdir -p "$R/bin" "$R/w"
        cp "$M26D/heldsock" "$R/bin/heldsock"
        hr=$(ARM64EMU_NATIVE_DEBUG=1 m26run "$R" /bin/heldsock 2>&1 |
            sed -n 's/.*held range fd \([0-9]*-[0-9]*\).*/\1/p' | head -n 1)
        if [ -z "$hr" ]; then
            check "m26 the held range is reported" range none
        else
            cr=$(m26run "$R" /bin/heldsock cr 2>&1)
            if [ "$cr" = nosys ]; then cro=nosys; else cro=ok; fi
            for _pf in held whole; do
                if [ "$_pf" = whole ]; then
                    out=$(ARM64EMU_ROOTFD_OFF=1 m26run "$R" /bin/heldsock "${hr%-*}" "${hr#*-}" /w 2>&1)
                else
                    out=$(m26run "$R" /bin/heldsock "${hr%-*}" "${hr#*-}" /w 2>&1)
                fi
                check "m26 ($_pf) a binding's directory is held in the band, hidden, its name read back as bound" \
                    "own=ok
band=ok
hidden=ok
dirfd=EBADF
child_list=ok
cross=ok
long=ok
exec=ok
sweep=ok
close_range=$cro
after_range=ok
gaveup=ok
after_gaveup=ok" "$out"
            done
        fi
        rm -rf "$R"
    else
        skip "bindings' band leg: could not build tests/arm64emu/chroot/native/guests/heldsock.c"
    fi
fi
rm -rf "$M26D"
