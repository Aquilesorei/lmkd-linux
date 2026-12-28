#!/usr/bin/env bash
# End-to-end check of cleanup, automatic and through `mgctl clean`, against a daemon
# in policy.mode=apply.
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
    unset DBUS_SESSION_BUS_ADDRESS WAYLAND_DISPLAY DISPLAY
    # No sound server here: answer "no stream". Notifications go to a file.
    printf '#!/bin/sh\necho "[]"\n' >$W/bin/pactl
    printf '#!/bin/sh\necho "$*" >>%s/notified\n' $W >$W/bin/notify-send
    # Stands for the desktop plugin, which the daemon starts itself.
    export XDG_CURRENT_DESKTOP=KDE
    cat >$W/bin/mgd-kde <<'P'
#!/usr/bin/python3 -I
import json, os, socket, threading, time
s = socket.socket(socket.AF_UNIX)
s.connect(os.environ["XDG_RUNTIME_DIR"] + "/mgd.sock")
def send(m):
    s.sendall((json.dumps(m) + "\n").encode())
def drain():
    while s.recv(4096):
        pass
    os._exit(0)
threading.Thread(target=drain).start()
send({"type": "identify", "name": "mgd-kde", "version": "e2e", "capabilities": []})
last = ""
while True:
    # A PID, or "none".
    now = open("/opt/e2e/focus").read().strip()
    if now and now != last:
        send({"type": "active_window", "pid": None if now == "none" else int(now)})
        last = now
    time.sleep(0.5)
P
    chmod +x $W/bin/pactl $W/bin/notify-send $W/bin/mgd-kde
    cat >$HOME/.config/mgd/priorities.toml <<T
[policy]
mode = "apply"
[cleanup]
min_gain_mb = 0
[[apps]]
name = "automatic by default"
pattern = "^foo-auto$"
auto_kill_idle_after = 60
ignore_foreground = true         # refused while foo-auto owns the active window
[[apps]]
name = "helper of the focused application"
pattern = "^foo-helper$"
auto_kill_idle_after = 60
ignore_foreground = true
[[apps]]
name = "on request"
pattern = "^foo-manual$"
auto_kill_idle_after = 60
cleanup_mode = "manual-only"
[[clean_paths]]
root = "/tmp"
kind = "cargo-build"
idle_after = $IDLE
action = "delete"
[[clean_paths]]
root = "/var/tmp"
kind = "cargo-build"
idle_after = $IDLE
action = "delete"
cleanup_mode = "manual-only"
T
    build() { # directory size_mb
        mkdir -p "$1/debug"
        printf 'Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by cargo.\n' >"$1/CACHEDIR.TAG"
        echo '{}' >"$1/.rustc_info.json"
        dd if=/dev/zero of="$1/debug/app" bs=1M count="$2" status=none
    }
    build /tmp/work/auto 20
    build /tmp/held 20
    build /var/tmp/refused 40
    build /var/tmp/reopened 30
    build /var/tmp/confirmed 20
    echo "not a build" >/tmp/work/source.rs
    sleep 100000 </tmp/held/debug/app &

    mkfifo $W/never $W/answers
    fake() { # name: an idle process; its PID is in $!
        cp /usr/bin/bash "$W/probe/$1"
        "$W/probe/$1" -c "while :; do read -r x; done <>$W/never" &
    }
    fake foo-auto; auto=$!
    fake foo-manual; manual=$!
    fake foo-helper; helper=$!
    # All fakes share this terminal's cgroup, so while one has the focus the daemon
    # rightly counts them all as part of the foreground application.
    echo $auto >$W/focus

    $W/bin/mgd >$W/daemon.log 2>&1 &
    daemon=$!
    for _ in $(seq 50); do [[ -S $W/run/mgd.sock ]] && break; sleep 0.2; done
    mgctl status | head -1 | grep -o 'mode=[a-z]*' || abort "daemon not answering"
    mgctl validate

    # Two full maintenance cycles beyond the 60 s delay.
    sleep 190
    focused_alive=$(kill -0 $auto 2>/dev/null && echo yes)
    focused_listed=$(mgctl clean --list | grep -c foo-)
    helper_status=alive
    kill -0 $helper 2>/dev/null || { wait $helper; helper_status=$?; }
    echo none >$W/focus

    limit=$((SECONDS + IDLE + 240))
    until [[ $(mgctl clean --list | grep -c 'recoverable:') == 4 && ! -e /tmp/work/auto ]] &&
        ! kill -0 $auto 2>/dev/null; do
        kill -0 $daemon 2>/dev/null || abort "daemon died: $(tail -5 $W/daemon.log)"
        ((SECONDS < limit)) || {
            mgctl clean --list
            tail -30 $W/daemon.log
            abort "expected state not reached"
        }
        sleep 10
    done
    wait $auto
    auto_status=$?
    echo "== left to confirm after ${SECONDS}s"
    mgctl clean --list | grep '^[^ ]'
    manual_alive=$(kill -0 $manual 2>/dev/null && echo yes)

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
    prompt /var/tmp/refused && echo no >&7
    prompt /var/tmp/reopened
    # Listed, then opened again without being read, just before the action.
    sleep 100000 </var/tmp/reopened/debug/app &
    sleep 0.3
    echo yes >&7
    prompt /var/tmp/confirmed && echo yes >&7
    prompt "foo-manual (pid $manual)" && echo yes >&7
    wait $client
    exec 7>&-
    wait $manual
    manual_status=$?
    # Notifications are gathered for 5 s before being sent.
    for _ in $(seq 20); do grep -q foo-auto $W/notified && break; sleep 1; done

    echo "== session"
    cat $W/session
    echo "== notifications"
    cat $W/notified
    echo "== results"
    failures=0
    check() { # description command...
        local what=$1; shift
        if "$@"; then echo "PASS $what"; else echo "FAIL $what"; failures=$((failures + 1)); fi
    }
    log=("$HOME"/memlogs/*.log)
    count() { cat "${log[@]}" | grep -cE "$1"; }
    check "auto: build deleted without a request" test ! -e /tmp/work/auto
    check "auto: build kept open is intact" test -s /tmp/held/debug/app
    check "auto: neighbouring file is intact" test -s /tmp/work/source.rs
    check "auto: idle process ended by SIGTERM (143, got $auto_status)" test "$auto_status" = 143
    check "focus: idle process kept while its window is active" test "$focused_alive" = yes
    check "focus: ignore_foreground refused for the window's process" grep -q "foo-auto.*ignore_foreground refused" $W/daemon.log
    check "focus: helper with ignore_foreground ended by SIGTERM (143, got $helper_status)" test "$helper_status" = 143
    check "focus: others not even listed" test "$focused_listed" = 0
    # Close actions share a notification: every target is named, whatever their number.
    for name in foo-auto foo-helper /tmp/work/auto; do
        check "auto: notification names $name" grep -q "^--app-name=mgd.* -- mgd .*$name\|^[^-].*$name" $W/notified
    done
    check "manual-only: no notification" test "$(grep -c 'foo-manual\|confirmed' $W/notified)" = 0
    check "auto: exactly three actions logged" test "$(count 'CLEAN_DONE.*automatically')" = 3
    check "manual-only: process untouched before confirmation" test "$manual_alive" = yes
    check "manual-only: confirmed process ended by SIGTERM (143, got $manual_status)" test "$manual_status" = 143
    check "manual-only: confirmed build is deleted" test ! -e /var/tmp/confirmed
    check "manual-only: refused build is intact" test -s /var/tmp/refused/debug/app
    check "manual-only: refusal is acknowledged" grep -q skipped $W/session
    check "manual-only: reopened build is intact" test -s /var/tmp/reopened/debug/app
    check "manual-only: reopened build is refused as in use" grep -q 'not cleaned: error: in use' $W/session
    check "manual-only: exactly two actions logged" test "$(count 'CLEAN_DONE.*on request')" = 2
    check "no private directory left" test -z "$(find /tmp /var/tmp -name '.mgd-clean*')"
    check "nothing else was signalled" test "$(count ' (KILL|TERMINATE|FREEZE) ')" = 0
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
    # The daemon prefers /usr/bin: put the fakes, written later, over the real ones.
    for p in pactl notify-send; do
        : >/opt/e2e/bin/$p
        [[ ! -e /usr/bin/$p ]] || mount -n --bind /opt/e2e/bin/$p /usr/bin/$p
    done
    for d in /tmp /var/tmp; do
        mount -n -t tmpfs -o strictatime,nosuid,nodev,mode=1777 e2e "$d"
    done
    for d in /home /run /dev/shm /usr/local/bin /sys/fs/cgroup; do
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
sandbox=
trap 'kill $host $sandbox 2>/dev/null; rm -rf "$scratch"' EXIT
trap 'exit 130' INT TERM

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

# In the background so that the trap runs at once when this script is terminated.
unshare --user --map-root-user --mount --pid --net --ipc --fork --kill-child --mount-proc \
    /usr/bin/bash "$(realpath "$0")" --mounts "$CARGO_TARGET_DIR/debug" "$(id -u)" "$(id -g)" \
    "$idle" "$(readlink /proc/self/ns/pid)" "$(readlink /proc/self/ns/mnt)" \
    "$(stat -c %d /tmp)" "$sentinel" &
sandbox=$!
wait $sandbox
status=$?
kill -0 $host 2>/dev/null || { echo "FAIL host sentinel process is gone"; status=1; }
[[ -d $scratch/mgd ]] || { echo "FAIL host /tmp was modified"; status=1; }
exit $status
