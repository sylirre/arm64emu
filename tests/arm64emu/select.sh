# shellcheck shell=sh
# Which of a suite's tests a run makes. Every suite's script sources this,
# asks `want ITEM` before each of its tests and ends with `want_done STATUS`.
# An item is one test with every row it prints, named as its rows are:
# c/pidfd, ptrace/mtexec, fixture/odirect, native/m18_ptrace; a test run once
# more in another tier is an item of its own, c/pidfd:old-pidfd.
#
# A plain run makes them all, and nothing here has a say in it. Otherwise:
#
#   ARM64EMU_TEST_ONLY='c/pidfd* ptrace/mtexec'
#       the items named and no other: names or shell patterns, separated by
#       blanks. One that names no test of the suite fails the run, which would
#       else pass for having run nothing.
#   ARM64EMU_TEST_LIST=1
#       none: the names are printed.
#   ARM64EMU_TEST_CLAIMS=DIR, ARM64EMU_TEST_LANE=box|host|last
#       run_parallel.sh's own: runs of one suite side by side, which share its
#       items between them. Each walks the whole script and makes the items it
#       is the first to claim, by a directory in DIR; an item that is not for
#       where it runs (want_claim) is left to a run that is elsewhere. What
#       the runner has to know is printed among the rows, on lines that begin
#       with @: where a script and each item starts and ends. The verdict is
#       the runner's, by the rows, so a failed one does not end the recipe.
#
# A script says before its first want which of its tests cannot run just
# anywhere, or not beside others:
#   WANT_HOST    items whose answers a sandbox changes, or that would ask less
#                in one: they run on the host itself
#   WANT_ALONE   items that fail where the machine has other work, and through
#                the test's own doing: where it is the program's, that is a bug

want_only=${ARM64EMU_TEST_ONLY:-}
want_list=${ARM64EMU_TEST_LIST:-}
want_claims=${ARM64EMU_TEST_CLAIMS:-}
want_lane=${ARM64EMU_TEST_LANE:-}
# Not for the tests to see: some print their environment, or pass it on.
unset ARM64EMU_TEST_ONLY ARM64EMU_TEST_LIST ARM64EMU_TEST_CLAIMS ARM64EMU_TEST_LANE

if [ -z "$want_only$want_list$want_claims" ]; then
    want_all=1
    want() { return 0; }
    want_elsewhere() { :; }
    want_done() { exit "$1"; }
else
    want_all=
    want_item= want_mine= want_met= want_rest=
    [ -z "$want_claims" ] || echo "@begin"

    want() {   # want ITEM: is it this run's to make?
        want_end
        want_named "$1" || return 1
        if [ -n "$want_list" ]; then
            case " $want_mine " in *" $1 "*) ;; *) want_mine="$want_mine $1"; echo "$1" ;; esac
            return 1
        fi
        [ -n "$want_claims" ] || return 0
        want_claim "$1" || return 1
        want_item=$1
        printf '\n@item %s %s\n' "$1" "$(date +%s)"
    }

    # The item before is over where the next is asked for, whoever gets that.
    want_end() {
        [ -n "$want_item" ] || return 0
        printf '\n@end %s %s\n' "$want_item" "$(date +%s)"
        want_item=
    }

    want_named() {   # want_named ITEM: does ARM64EMU_TEST_ONLY name it?
        [ -n "$want_only" ] || return 0
        _want_rc=1
        set -f                      # the patterns are not for file names
        for _want_p in $want_only; do
            # shellcheck disable=SC2254  # a pattern, and matched as one
            case "$1" in
            $_want_p) want_met="$want_met $_want_p "; _want_rc=0 ;;
            esac
        done
        set +f
        return $_want_rc
    }

    # Items another script of the same suite makes: named here only so that
    # want_done does not take them for a mistake. A script beside the suite's
    # main one says '*', whatever is not its own, and leaves it to that one to
    # tell of a name that is no test's.
    want_elsewhere() {   # want_elsewhere ITEM..., or '*'
        [ "$*" != "*" ] || { want_rest=1; return; }
        for _want_i in "$@"; do want_named "$_want_i" || :; done
    }

    want_claim() {   # want_claim ITEM
        case " $want_mine " in *" $1 "*) return 0 ;; esac
        # Every item is on record, whoever makes it: one that no run made is
        # a test that went missing.
        echo "$1" >> "$want_claims/offered"
        case "$want_lane" in
        box)  case " ${WANT_HOST:-} ${WANT_ALONE:-} " in *" $1 "*) return 1 ;; esac ;;
        host) case " ${WANT_HOST:-} " in *" $1 "*) ;; *) return 1 ;; esac ;;
        esac
        case "$1" in */*) _want_c=${1%%/*}+${1#*/} ;; *) _want_c=$1 ;; esac
        [ ! -e "$want_claims/$_want_c" ] &&
            mkdir "$want_claims/$_want_c" 2>/dev/null || return 1
        want_mine="$want_mine $1"
    }

    want_done() {   # want_done STATUS: the script's last line
        want_end
        if [ -n "$want_claims" ]; then echo "@done"; exit 0; fi
        [ -z "$want_rest" ] || exit "$1"
        _want_rc=$1
        set -f
        for _want_p in $want_only; do
            case "$want_met" in *" $_want_p "*) continue ;; esac
            echo "no test of this suite is named $_want_p (ARM64EMU_TEST_LIST=1 lists them)" >&2
            _want_rc=2
        done
        exit "$_want_rc"
    }
fi
