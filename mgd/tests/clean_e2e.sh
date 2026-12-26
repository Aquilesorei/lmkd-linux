#!/usr/bin/env bash
# End-to-end check of `mgctl clean` against a daemon in policy.mode=apply.
#
#   mgd/tests/clean_e2e.sh          a few minutes, with shortened delays
#   mgd/tests/clean_e2e.sh --full   over an hour, with the exact sources
#
# Everything runs in private user, PID, mount, network and IPC namespaces with an
# empty /tmp. The daemon is started only once the isolation has been verified;
# otherwise the script stops with status 2. Nothing is installed.
#
# The short mode builds a throwaway copy of HEAD in which two durations change:
# the 3600 s minimum of clean_paths.idle_after and the 5 min scan period.
set -uo pipefail

abort() { echo "ABORTED: $*" >&2; exit 2; }

# ── inside, as an ordinary user: verify, then test ────────────────────────────
if [[ ${1:-} == --inner ]]; then
    IDLE=$2 HOST_PIDNS=$3 HOST_MNTNS=$4 HOST_TMP_DEV=$5 SENTINEL=$6
    W=/opt/e2e

    echo "== isolation"
    [[ $$ == 1 ]] || abort "not the first process of a PID namespace"
    [[ $(readlink /proc/self/ns/pid) != "$HOST_PIDNS" ]] || abort "host PID namespace"
    [[ $(readlink /proc/self/ns/mnt) != "$HOST_MNTNS" ]] || abort "host mount namespace"
    if grep -aql -- "$SENTINEL" /proc/[0-9]*/cmdline 2>/dev/null |
        grep -qv "^/proc/\(1\|self\)/"; then abort "a host process is visible"; fi
    for p in /proc/[0-9]*; do
        c=$(tr '\0' ' ' <"$p/cmdline" 2>/dev/null) || continue
        [[ $c == *clean_e2e* || $c == *"/opt/e2e/run.sh"* || -z $c ]] || abort "unexpected process: $c"
    done
    [[ $(stat -c %d /tmp) != "$HOST_TMP_DEV" ]] || abort "host /tmp"
    for d in /tmp /home /run /dev/shm /var/tmp /usr/local/bin /sys/fs/cgroup; do
        [[ -z $(ls -A "$d") ]] || abort "$d is not empty"
    done
    grep -q ' /tmp .* - tmpfs ' /proc/self/mountinfo || abort "/tmp is not a tmpfs"
    if grep ' /tmp ' /proc/self/mountinfo | tail -1 | grep -q 'relatime\|noatime'; then
        abort "/tmp is not strictatime"
    fi
    if (: >/sys/fs/cgroup/x) 2>/dev/null && [[ $(stat -fc %T /sys/fs/cgroup) != tmpfs ]]; then
        abort "real cgroups are writable"
    fi
    rm -f /sys/fs/cgroup/x
    echo "ok: pid 1, own mounts, empty /tmp, /home, /run and cgroups; $(id -un) uid $(id -u)"

    mkdir -p $W/home/.config/mgd $W/run $W/bin $W/probe
    export HOME=$W/home XDG_RUNTIME_DIR=$W/run PATH=$W/bin:/usr/bin:/bin
    unset DBUS_SESSION_BUS_ADDRESS WAYLAND_DISPLAY DISPLAY XDG_CURRENT_DESKTOP
    # No sound server here: answer "no stream".
    printf '#!/bin/sh\necho "[]"\n' >$W/bin/pactl
    chmod +x $W/bin/pactl
    cat >$HOME/.config/mgd/priorities.toml <<T
[policy]
mode = "apply"
[cleanup]
files = "manual"
apps = "manual"
min_gain_mb = 1
[[apps]]
name = "rust-analyzer"
pattern = "^rust-analyzer$"
auto_kill_idle_after = 60
[[clean_paths]]
root = "/tmp"
kind = "cargo-build"
idle_after = $IDLE
action = "delete"
T
    build() { # name size_mb
        mkdir -p "/tmp/$1/debug"
        printf 'Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by cargo.\n' >"/tmp/$1/CACHEDIR.TAG"
        echo '{}' >"/tmp/$1/.rustc_info.json"
        dd if=/dev/zero of="/tmp/$1/debug/app" bs=1M count="$2" status=none
    }
    build work/refused 40
    build reopened 30
    build deleted 20
    echo "not a build" >/tmp/work/source.rs

    cp /usr/bin/bash $W/probe/rust-analyzer
    mkfifo $W/never $W/answers
    $W/probe/rust-analyzer -c "while :; do read -r x; done <>$W/never" &
    fake=$!

    $W/bin/mgd >$W/daemon.log 2>&1 &
    daemon=$!
    for _ in $(seq 50); do [[ -S $W/run/mgd.sock ]] && break; sleep 0.2; done
    mgctl status | head -1 | grep -o 'mode=[a-z]*' || abort "daemon not answering"

    limit=$((SECONDS + IDLE + 900))
    until [[ $(mgctl clean --list | grep -c 'recoverable:') == 4 ]]; do
        kill -0 $daemon 2>/dev/null || abort "daemon died: $(tail -5 $W/daemon.log)"
        ((SECONDS < limit)) || { mgctl clean --list; abort "candidates did not appear"; }
        sleep 10
    done
    echo "== candidates after ${SECONDS}s"
    mgctl clean --list

    # One single session, answered as a person would.
    mgctl clean <$W/answers >$W/session 2>&1 &
    client=$!
    exec 7>$W/answers
    prompt() { # wait for the question about $1
        for _ in $(seq 150); do
            grep -qF "$1? Type yes" $W/session && return
            sleep 0.2
        done
        abort "no question about $1: $(cat $W/session)"
    }
    prompt /tmp/work/refused && echo no >&7
    prompt /tmp/reopened
    # Listed, then opened again without being read, before the confirmation.
    sleep 300 </tmp/reopened/debug/app &
    reader=$!
    sleep 0.3
    echo yes >&7
    prompt /tmp/deleted && echo yes >&7
    prompt "rust-analyzer (pid $fake)" && echo yes >&7
    wait $client
    exec 7>&-
    wait $fake
    fake_status=$?
    kill $reader

    echo "== session"
    cat $W/session
    echo "== results"
    failures=0
    check() { # description command...
        local what=$1; shift
        if "$@"; then echo "PASS $what"; else echo "FAIL $what"; failures=$((failures + 1)); fi
    }
    log=("$HOME"/memlogs/*.log)
    check "confirmed build is deleted" test ! -e /tmp/deleted
    check "refused build is intact" test -s /tmp/work/refused/debug/app
    check "refusal is acknowledged" grep -q skipped $W/session
    check "reopened build is intact" test -s /tmp/reopened/debug/app
    check "reopened build is refused as in use" grep -q 'not cleaned: error: in use' $W/session
    check "neighbouring file is intact" test -s /tmp/work/source.rs
    check "no private directory left" test -z "$(find /tmp -name '.mgd-clean*')"
    check "fake rust-analyzer died of SIGTERM (143, got $fake_status)" test "$fake_status" = 143
    check "exactly two cleanings logged" test "$(grep -c CLEAN_DONE "${log[@]}")" = 2
    check "nothing else was signalled" test "$(grep -cE ' (KILL|TERMINATE|FREEZE) ' "${log[@]}")" = 0
    kill -TERM $daemon
    wait $daemon
    check "daemon stops cleanly" test $? = 0
    echo "== log"
    grep -h CLEAN_ "${log[@]}"
    echo "== $failures failure(s)"
    exit $((failures > 0))
fi

# ── inside, as namespace root: private mounts, then drop to the user ──────────
if [[ ${1:-} == --mounts ]]; then
    BIN=$2 USER_ID=$3 GROUP_ID=$4
    shift 4
    set -e
    mount -n --make-rprivate /
    mount -n -t tmpfs -o mode=755 e2e /opt
    mkdir -p /opt/e2e/bin
    cp "$BIN/mgd" "$BIN/mgctl" /opt/e2e/bin/
    cp "$0" /opt/e2e/run.sh
    mount -n -t tmpfs -o strictatime,nosuid,nodev,mode=1777 e2e /tmp
    for d in /home /run /dev/shm /var/tmp /usr/local/bin /sys/fs/cgroup; do
        mount -n -t tmpfs -o mode=755 e2e "$d"
    done
    cd /
    exec unshare --user --map-user="$USER_ID" --map-group="$GROUP_ID" \
        /usr/bin/bash /opt/e2e/run.sh --inner "$@"
fi

# ── outside ───────────────────────────────────────────────────────────────────
repo=$(cd "$(dirname "$0")/../.." && pwd)
export CARGO_TARGET_DIR=$repo/target/clean-e2e
scratch=$(mktemp -d)
sentinel="clean-e2e-host-sentinel-$$"
bash -c "exec -a $sentinel sleep 7200" &
host=$!
trap 'kill $host 2>/dev/null; rm -rf "$scratch"' EXIT

git -C "$repo" archive HEAD | tar -x -C "$scratch" || abort "cannot copy HEAD"
if [[ ${1:-} == --full ]]; then
    idle=3600
else
    idle=60
    sed -i 's/(3600\.\.=MAX_CONFIG_SECS)/(60..=MAX_CONFIG_SECS)/' "$scratch/mgd-common/src/settings.rs"
    sed -i 's/^const SCAN_EVERY: Duration = Duration::from_secs(300);/const SCAN_EVERY: Duration = Duration::from_secs(30);/' "$scratch/mgd/src/tmp_clean.rs"
    grep -q '(60\.\.=MAX_CONFIG_SECS)\.contains(&p.idle_after)' "$scratch/mgd-common/src/settings.rs" &&
        grep -q 'from_secs(30);' "$scratch/mgd/src/tmp_clean.rs" || abort "durations not found in the sources"
fi
(cd "$scratch" && cargo build --locked --offline -q -p mgd -p mgctl) || abort "build failed"

unshare --user --map-root-user --mount --pid --net --ipc --fork --kill-child --mount-proc \
    /usr/bin/bash "$(realpath "$0")" --mounts "$CARGO_TARGET_DIR/debug" "$(id -u)" "$(id -g)" \
    "$idle" "$(readlink /proc/self/ns/pid)" "$(readlink /proc/self/ns/mnt)" \
    "$(stat -c %d /tmp)" "$sentinel"
status=$?
kill -0 $host 2>/dev/null || { echo "FAIL host sentinel process is gone"; status=1; }
[[ -d $scratch/mgd ]] || { echo "FAIL host /tmp was modified"; status=1; }
exit $status
