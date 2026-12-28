#!/usr/bin/env bash
# Installer rollback tests, run entirely inside a bubblewrap sandbox:
#   * own user/pid/net/ipc namespaces (uid 0 inside, nothing real is reachable)
#   * read-only host root; tmpfs HOME, /tmp, /usr/local and /etc/tmpfiles.d
#   * mocked systemctl / sudo / setcap / getcap / groupadd / usermod / systemd-tmpfiles
#     (file capabilities are modelled as xattrs so `mv` and `cp -a` carry them the
#      way real security.capability does)
# Nothing on the host is installed, stopped or modified.
#
# usage: packaging/test-installer.sh [path-to-mgctl]   release-tarball path (default: target/debug/mgctl)
#        packaging/test-installer.sh --source          source-checkout path: runs the repository's
#                                                      own install.sh against the real release
#                                                      binaries in target/release (build them first)
set -euo pipefail

if [[ "${1:-}" == "--source" ]]; then
    ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
    command -v bwrap >/dev/null || { echo "bubblewrap required" >&2; exit 2; }
    for f in mgd mgctl mgd-zram-reclaim mgd-checkpoint mgd-psi-trigger mgd-kde mgd-gpu-intel mgd-gpu-amd; do
        [[ -x "$ROOT/target/release/$f" ]] || { echo "missing release binary: $f (cargo build --release --locked -j2 first)" >&2; exit 2; }
    done
    [[ -x "$ROOT/mgctl-ai/target/release/mgctl" ]] || { echo "missing mgctl-ai release binary" >&2; exit 2; }
    exec bwrap --unshare-pid --unshare-net --unshare-ipc --unshare-uts --unshare-user \
        --uid 0 --gid 0 --die-with-parent \
        --ro-bind / / --dev /dev --proc /proc \
        --tmpfs /tmp --tmpfs /run --tmpfs /usr/local --tmpfs /etc/tmpfiles.d --tmpfs /home \
        --ro-bind "$HOME/.cargo" "$HOME/.cargo" --ro-bind "$HOME/.rustup" "$HOME/.rustup" \
        --ro-bind "$ROOT" "$ROOT" --bind "$ROOT/target" "$ROOT/target" \
        --bind "$ROOT/mgctl-ai/target" "$ROOT/mgctl-ai/target" \
        --setenv HOME /home/tester --setenv USER tester --setenv CARGO_HOME "$HOME/.cargo" \
        --setenv RUSTUP_HOME "$HOME/.rustup" --setenv RUSTUP_TOOLCHAIN stable \
        --setenv CARGO_NET_OFFLINE true --setenv MGD_SOURCE_ROOT "$ROOT" \
        --setenv PATH "$HOME/.cargo/bin:$PATH" \
        bash "$ROOT/packaging/test-installer.sh" --inside
fi
if [[ "${1:-}" != "--inside" ]]; then
    ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
    MGCTL="${1:-$ROOT/target/debug/mgctl}"
    [[ -x "$MGCTL" ]] || { echo "build mgctl first (cargo build -p mgctl): $MGCTL" >&2; exit 2; }
    command -v bwrap >/dev/null || { echo "bubblewrap required" >&2; exit 2; }
    PKG="$(mktemp -d)"
    trap 'rm -rf "$PKG"' EXIT
    # A release-tarball-shaped package: prebuilt ELF binaries, no Cargo.toml.
    mkdir -p "$PKG/bin" "$PKG/config" "$PKG/packaging"
    for b in mgd mgd-zram-reclaim mgd-checkpoint mgd-psi-trigger mgd-kde mgd-gpu-intel mgd-gpu-amd; do
        cp /usr/bin/true "$PKG/bin/$b"
    done
    cp "$MGCTL" "$PKG/bin/mgctl"
    cp "$ROOT/install.sh" "$PKG/"
    cp "$ROOT"/config/mgd.service "$ROOT"/config/priorities.toml "$PKG/config/"
    cp "$ROOT"/packaging/mgd-zram.conf "$ROOT"/packaging/install-lib.sh "$PKG/packaging/"
    cp "$ROOT/packaging/test-installer.sh" "$PKG/"
    chmod +x "$PKG/install.sh"
    exec bwrap --unshare-pid --unshare-net --unshare-ipc --unshare-uts --unshare-user \
        --uid 0 --gid 0 --die-with-parent \
        --ro-bind / / --dev /dev --proc /proc \
        --tmpfs /tmp --tmpfs /run --tmpfs /usr/local --tmpfs /etc/tmpfiles.d --tmpfs /home \
        --ro-bind "$PKG" /tmp/pkg \
        --setenv HOME /home/tester --setenv USER tester \
        bash /tmp/pkg/test-installer.sh --inside
fi

# ───────────────────────── inside the sandbox ─────────────────────────
PKG=${MGD_SOURCE_ROOT:-/tmp/pkg}
MOCK=/tmp/mock
mkdir -p "$MOCK/bin" "$MOCK/state" /usr/local/bin "$HOME"
CALLS="$MOCK/calls.log"
UNIT="$HOME/.config/systemd/user/mgd.service"

mk() { printf '%s\n' "$2" > "$MOCK/bin/$1"; chmod +x "$MOCK/bin/$1"; }
mk sudo '#!/usr/bin/env bash
exec "$@"'
mk groupadd '#!/usr/bin/env bash
exit 0'
mk usermod '#!/usr/bin/env bash
exit 0'
mk systemd-tmpfiles '#!/usr/bin/env bash
exit 0'
# install(1) without ownership (only uid 0 is mapped in the namespace); failure injection.
mk install '#!/usr/bin/env bash
args=(); skip=0
for a in "$@"; do
  if [[ $skip == 1 ]]; then skip=0; continue; fi
  case "$a" in -o|-g) skip=1 ;; *) args+=("$a") ;; esac
done
if [[ -n "${MOCK_INSTALL_FAIL:-}" && "${args[*]}" == *"$MOCK_INSTALL_FAIL"* ]]; then
  echo "mock install failure for $MOCK_INSTALL_FAIL" >&2; exit 1
fi
exec /usr/bin/install "${args[@]}"'
mk setcap '#!/usr/bin/env bash
caps=$1; f=$2
if [[ -n "${MOCK_SETCAP_FAIL:-}" && "$f" == *"$MOCK_SETCAP_FAIL"* ]]; then exit 1; fi
python3 -c "import os,sys;os.setxattr(sys.argv[1],\"user.mockcap\",sys.argv[2].encode())" "$f" "$caps"'
mk getcap '#!/usr/bin/env bash
for f in "$@"; do
  c=$(python3 -c "import os,sys
try: print(os.getxattr(sys.argv[1],\"user.mockcap\").decode())
except OSError: pass" "$f")
  [[ -n "$c" ]] && echo "$f $c"
done
exit 0'
# Process model: `start` spawns a REAL background process (so /proc/PID exists),
# records the exec path and the inode that path had at start. A file replaced after
# the start therefore reads back as "<path> (deleted)", exactly like the kernel does.
mk systemctl '#!/usr/bin/env bash
shift  # --user
echo "$*" >> /tmp/mock/calls.log
S=/tmp/mock/state; U=$HOME/.config/systemd/user/mgd.service
D=$U.d/10-mgd-installer.conf
q=0; args=()
for a in "$@"; do [[ $a == --quiet ]] && q=1 || args+=("$a"); done
exec_path() {
  local p=""
  [[ -f $D ]] && p=$(sed -n "s/^ExecStart=\(.\+\)$/\1/p" "$D" | tail -n1)
  [[ -z $p && -f $U ]] && p=$(sed -n "s/^ExecStart=\(.\+\)$/\1/p" "$U" | tail -n1)
  p=${p/\%h/$HOME}; echo "$p"
}
alive() { [[ -e $S/pid ]] && kill -0 "$(cat $S/pid)" 2>/dev/null; }
case "${args[0]}" in
  cat) [[ -e $U ]] ;;
  is-active) [[ -e $S/active ]] && alive ;;
  is-enabled) [[ -e $S/enabled ]] ;;
  stop)
    [[ -e $S/pid ]] && { kill "$(cat $S/pid)" 2>/dev/null; rm -f $S/exe.$(cat $S/pid); }
    rm -f $S/active $S/pid
    # The real client waits for the stop job; killing the client does not cancel the job.
    sleep "${MOCK_STOP_DELAY:-0}" ;;
  start|restart)
    if [[ -n "${MOCK_START_FAIL_ONCE:-}" && ! -e $S/failed-once ]]; then touch $S/failed-once; exit 1; fi
    [[ -n "${MOCK_START_FAIL_ALWAYS:-}" ]] && exit 1
    p=$(exec_path)
    # DAEMON_LIFETIME models the old "exits after ~5 s" regression for the NEW daemon only.
    life=600
    if [[ -n "${MOCK_NEW_DAEMON_LIFETIME:-}" && -e $p && $(head -c4 "$p" | tr -d "\0") == $(printf "\177ELF") ]]; then life=$MOCK_NEW_DAEMON_LIFETIME; fi
    setsid sleep $life >/dev/null 2>&1 & pid=$!
    echo $pid > $S/pid; touch $S/active; echo $pid >> /tmp/mock/pids.log
    echo "$p $(stat -c %i "$p" 2>/dev/null)" > $S/exe.$pid ;;
  enable) touch $S/enabled ;;
  disable) rm -f $S/enabled ;;
  show)
    case "$*" in
      *MainPID*) if alive; then cat $S/pid; else echo 0; fi ;;
      *ExecStart*) echo "{ path=$(exec_path) ; argv[]=$(exec_path) ; ignore_errors=no }" ;;
      *) echo 0 ;;
    esac ;;
  *) : ;;
esac'
# stat: a rollback verification step that fails outright.
mk stat '#!/usr/bin/env bash
[[ -n "${MOCK_VERIFY_STAT_FAIL:-}" && "$*" == *"%a %u:%g"* ]] && exit 1
exec /usr/bin/stat "$@"'
# readlink: models the kernel (deleted suffix, EACCES for non-dumpable file-cap daemons)
mk readlink '#!/usr/bin/env bash
args=("$@"); target=${args[-1]}
if [[ $target =~ ^/proc/([0-9]+)/exe$ ]]; then
  pid=${BASH_REMATCH[1]}; S=/tmp/mock/state
  if [[ -e $S/exe.$pid ]]; then
    read -r path ino < $S/exe.$pid
    if [[ -n "${MOCK_READLINK_EACCES:-}" && -z "${MOCK_AS_ROOT:-}" ]]; then
      [[ " $* " == *" -v "* ]] && echo "readlink: $target: Permission denied" >&2; exit 1
    fi
    [[ -n "${MOCK_READLINK_MISMATCH:-}" ]] && { echo /somewhere/else/mgd; exit 0; }
    now=$(stat -c %i "$path" 2>/dev/null)
    if [[ "$now" != "$ino" || -n "${MOCK_READLINK_DELETED:-}" ]]; then echo "$path (deleted)"; else echo "$path"; fi
    exit 0
  fi
fi
exec /usr/bin/readlink "$@"'
# `sudo` marks privileged execution for the readlink model.
mk sudo '#!/usr/bin/env bash
MOCK_AS_ROOT=1 exec "$@"'
# IPC readiness: answers while the mock daemon is alive, unless told otherwise.
mk mock-ipc '#!/usr/bin/env bash
S=/tmp/mock/state; [[ -e $S/pid ]] || exit 1
pid=$(cat $S/pid); kill -0 "$pid" 2>/dev/null || exit 1
# MOCK_IPC_FAIL breaks IPC for the NEW (ELF) daemon only; the restored one answers.
if [[ -n "${MOCK_IPC_FAIL:-}" ]]; then
  read -r path _ < $S/exe.$pid
  [[ $(head -c4 "$path" 2>/dev/null | tr -d "\0") == $(printf "\177ELF") ]] && exit 1
fi
exit 0'
export MGD_INSTALL_IPC_CMD=/tmp/mock/bin/mock-ipc MGD_SURVIVE_SECS=2 MGD_READY_TIMEOUT=3
export PATH="$MOCK/bin:$PATH"

pass=0; failn=0
ok()   { pass=$((pass + 1)); echo "  ok   $*"; }
bad()  { failn=$((failn + 1)); echo "  FAIL $*"; }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
sha()  { sha256sum "$1" | cut -d' ' -f1; }

reset_world() {
    [[ -e $MOCK/state/pid ]] && kill "$(cat $MOCK/state/pid)" 2>/dev/null
    rm -rf "$HOME" /usr/local/bin/* /etc/tmpfiles.d/* "$MOCK/state" /tmp/mgd-install.* "$CALLS" "$MOCK/pids.log"
    mkdir -p "$HOME/.local/bin" "$HOME/.config/systemd/user" "$MOCK/state"
    unset MOCK_INSTALL_FAIL MOCK_SETCAP_FAIL MOCK_START_FAIL_ONCE MOCK_READLINK_EACCES MOCK_READLINK_DELETED MOCK_READLINK_MISMATCH MOCK_NEW_DAEMON_LIFETIME MOCK_IPC_FAIL
}
# An existing, working, active unprivileged installation (old binaries are scripts
# so they are distinguishable byte-for-byte from the new ELF ones).
old_install() { # [privileged]
    for b in mgctl mgd-checkpoint mgd-kde mgd-gpu-intel mgd-gpu-amd; do
        printf '#!/bin/sh\n# OLD %s\n[ "$1 $2" = "ai providers" ] && echo "manual exchange only"\nexit 0\n' "$b" > "$HOME/.local/bin/$b"
        chmod +x "$HOME/.local/bin/$b"
    done
    if [[ "${1:-}" == privileged ]]; then
        for b in mgd mgd-zram-reclaim mgd-checkpoint mgd-psi-trigger; do
            printf '#!/bin/sh\n# OLD %s\n' "$b" > "/usr/local/bin/$b"; chmod 0755 "/usr/local/bin/$b"
        done
        setcap cap_sys_nice,cap_ipc_lock+ep /usr/local/bin/mgd
        setcap cap_sys_admin+ep /usr/local/bin/mgd-zram-reclaim
    else
        printf '#!/bin/sh\n# OLD mgd\n' > "$HOME/.local/bin/mgd"; chmod +x "$HOME/.local/bin/mgd"
    fi
    cp "$PKG/config/mgd.service" "$UNIT"
    mkdir -p "$HOME/.config/mgd"; cp "$PKG/config/priorities.toml" "$HOME/.config/mgd/priorities.toml"
    touch "$MOCK/state/enabled"
    systemctl --user start mgd.service
    OLD_PID=$(cat "$MOCK/state/pid")
}
tree_lines() {
    find "$HOME/.local/bin" "$HOME/.config" "$HOME/.local/share" /usr/local/bin /etc/tmpfiles.d -type f 2>/dev/null | sort |
        while read -r f; do echo "$f $(sha "$f") $(stat -c %a "$f") $(getcap "$f" | cut -d' ' -f2-)"; done
}
snapshot_tree() { tree_lines | sha256sum | cut -d' ' -f1; }
save_tree() { tree_lines > /tmp/tree.before; }
tree_same() { tree_lines | diff /tmp/tree.before - >&2; }
run() { # args...
    OUT="$(bash "$PKG/install.sh" "$@" 2>&1)"; RC=$?; return 0
}
set +e
if [[ -n "${MGD_SOURCE_ROOT:-}" ]]; then
    # Shape of the real installation: privileged + AI, unit edited by the OLD installer.
    legacy_unit() { sed -i 's|ExecStart=.*|ExecStart=/usr/local/bin/mgd\nCPUWeight=10000|' "$UNIT"; }
    echo "== S1 source path, --full over a privileged AI install (legacy sed-edited unit)"
    reset_world; old_install privileged; legacy_unit; touch "$HOME/.local/bin/.mgctl-ai-enabled"
    legacy=$(sha "$UNIT")
    run --full
    check "exit 0" '[[ $RC == 0 ]] || { echo "$OUT" | tail -15; false; }'
    check "daemon is the real release ELF with both caps" 'head -c4 /usr/local/bin/mgd | grep -q ELF && c=$(getcap /usr/local/bin/mgd) && [[ $c == *cap_sys_nice* && $c == *cap_ipc_lock* ]]'
    check "installed binaries are byte-identical to the release build" 'cmp -s /usr/local/bin/mgd "$PKG/target/release/mgd" && cmp -s "$HOME/.local/bin/mgd-kde" "$PKG/target/release/mgd-kde"'
    check "mgctl is the AI build" 'cmp -s "$HOME/.local/bin/mgctl" "$PKG/mgctl-ai/target/release/mgctl"'
    check "AI marker kept" '[[ -e $HOME/.local/bin/.mgctl-ai-enabled ]]'
    check "legacy unit kept (ExecStart still correct), template offered as .new" '[[ "$(sha "$UNIT")" == "$legacy" && -f $UNIT.new ]] && grep -q "ExecStart=/usr/local/bin/mgd" "$UNIT"'
    check "service restarted, enabled" '[[ -e $MOCK/state/active && -e $MOCK/state/enabled ]]'
    check "user config untouched" 'cmp -s "$HOME/.config/mgd/priorities.toml" "$PKG/config/priorities.toml"'
    echo "== S2 source path: failure after the daemon is placed restores everything"
    reset_world; old_install privileged; legacy_unit; touch "$HOME/.local/bin/.mgctl-ai-enabled"
    save_tree
    MOCK_INSTALL_FAIL="mgd-zram.conf" run --full
    check "non-zero exit" '[[ $RC != 0 ]]'
    check "tree identical incl. caps, AI marker, unit" 'tree_same'
    check "service restored" '[[ -e $MOCK/state/active && -e $MOCK/state/enabled ]]'
    echo "== S3 source path: plain run over an AI install is refused before any change"
    reset_world; old_install privileged; touch "$HOME/.local/bin/.mgctl-ai-enabled"
    before=$(snapshot_tree)
    run --privileged
    check "refused" '[[ $RC != 0 && $OUT == *"pass --ai"* ]]'
    check "untouched, service never stopped" '[[ "$(snapshot_tree)" == "$before" ]] && ! grep -qx "stop mgd.service" "$CALLS" 2>/dev/null'
    echo; echo "passed=$pass failed=$failn"
    [[ $failn == 0 ]]
    exit
fi

echo "== A fresh unprivileged install"
reset_world
run
check "exit 0" '[[ $RC == 0 ]]'
check "service enabled and active" '[[ -e $MOCK/state/enabled && -e $MOCK/state/active ]]'
check "binaries are the new ELF" 'head -c4 "$HOME/.local/bin/mgctl" | grep -q ELF && head -c4 "$HOME/.local/bin/mgd" | grep -q ELF'
check "default config created" '[[ -f $HOME/.config/mgd/priorities.toml ]]'
check "work dir removed on success" '! ls /tmp/mgd-install.* >/dev/null 2>&1'

echo "== B upgrade: install failure after stop rolls everything back"
reset_world; old_install
before=$(snapshot_tree)
MOCK_INSTALL_FAIL=".local/bin/mgd-kde" run
check "non-zero exit" '[[ $RC != 0 ]]'
check "rollback announced" 'grep -q "restoring the previous installation" <<<"$OUT"'
check "every file byte-identical to before" '[[ "$(snapshot_tree)" == "$before" ]]'
check "service restored to enabled+active" '[[ -e $MOCK/state/enabled && -e $MOCK/state/active ]]'
check "backups kept for inspection" 'ls -d /tmp/mgd-install.*/backup >/dev/null 2>&1'

echo "== C upgrade: new daemon fails to start -> old one restored and started"
reset_world; old_install
before=$(snapshot_tree)
MOCK_START_FAIL_ONCE=1 run
check "non-zero exit" '[[ $RC != 0 ]]'
check "previous binaries and unit restored" '[[ "$(snapshot_tree)" == "$before" ]]'
check "previous daemon running again" '[[ -e $MOCK/state/active ]]'

echo "== D disabled+stopped service stays that way; customised unit is preserved"
reset_world; old_install
rm -f "$MOCK/state/active" "$MOCK/state/enabled"
echo "# local customisation" >> "$UNIT"
custom=$(sha "$UNIT")
run
check "exit 0" '[[ $RC == 0 ]]'
check "still disabled" '[[ ! -e $MOCK/state/enabled ]]'
check "not started" '[[ ! -e $MOCK/state/active ]]'
check "customised unit untouched" '[[ "$(sha "$UNIT")" == "$custom" ]]'
check "new template offered as .new" '[[ -f $UNIT.new ]]'

echo "== E privileged: capability failure on an already-capped daemon aborts BEFORE stop"
reset_world; old_install privileged
before=$(snapshot_tree)
MOCK_SETCAP_FAIL="mgd.mgd-stage" run --privileged
check "non-zero exit" '[[ $RC != 0 ]]'
check "installation untouched" '[[ "$(snapshot_tree)" == "$before" ]]'
check "service never stopped" '! grep -qx "stop mgd.service" "$CALLS"'
check "service still active" '[[ -e $MOCK/state/active ]]'
check "no staged leftovers" '! ls /usr/local/bin/*mgd-stage* >/dev/null 2>&1'

echo "== F privileged upgrade succeeds with verified capabilities"
reset_world; old_install privileged
run --privileged
check "exit 0" '[[ $RC == 0 ]]'
check "daemon has both caps" 'c=$(getcap /usr/local/bin/mgd); [[ $c == *cap_sys_nice* && $c == *cap_ipc_lock* ]]'
check "helper capped" 'getcap /usr/local/bin/mgd-zram-reclaim | grep -q cap_sys_admin'
check "drop-in written, unit not rewritten" 'grep -q "ExecStart=/usr/local/bin/mgd" "$HOME/.config/systemd/user/mgd.service.d/10-mgd-installer.conf" && ! grep -q "CPUWeight" "$UNIT"'
check "new daemon is ELF" 'head -c4 /usr/local/bin/mgd | grep -q ELF'

echo "== G privileged: failure after placement restores daemon bytes AND capabilities"
reset_world; old_install privileged
before=$(snapshot_tree)
MOCK_INSTALL_FAIL="mgd-zram.conf" run --privileged
check "non-zero exit" '[[ $RC != 0 ]]'
check "old daemon content restored" 'grep -q "OLD mgd" /usr/local/bin/mgd'
check "old capabilities restored" 'c=$(getcap /usr/local/bin/mgd); [[ $c == *cap_sys_nice* && $c == *cap_ipc_lock* ]]'
check "whole tree identical incl. caps and modes" '[[ "$(snapshot_tree)" == "$before" ]]'
check "service restored" '[[ -e $MOCK/state/active && -e $MOCK/state/enabled ]]'

alive_pids() { local n=0 p; for p in $(cat "$MOCK/pids.log" 2>/dev/null); do kill -0 "$p" 2>/dev/null && n=$((n + 1)); done; echo $n; }
cur_exe_ok() { # the running daemon's /proc exe must not be a stale (deleted) file
    local pid; pid=$(cat "$MOCK/state/pid" 2>/dev/null) || return 1
    local e; e=$(MOCK_AS_ROOT=1 readlink -v "/proc/$pid/exe") || return 1
    [[ -n $e && $e != *"(deleted)" ]]
}

echo "== I privileged upgrade with a NON-DUMPABLE daemon (unprivileged readlink = EACCES)"
reset_world; old_install privileged
MOCK_READLINK_EACCES=1 run --privileged
check "exit 0 (verified through sudo, not skipped)" '[[ $RC == 0 ]] || { echo "$OUT" | tail -8; false; }'
check "identity confirmed message" '[[ $OUT == *"mgd is running (/usr/local/bin/mgd"* ]]'
check "new daemon healthy" 'cur_exe_ok'

echo "== J unprivileged install cannot read /proc/PID/exe: distinct permission error, full rollback"
reset_world; old_install
before=$(snapshot_tree)
MOCK_READLINK_EACCES=1 run
check "non-zero exit" '[[ $RC != 0 ]]'
check "reports permission denied, not an empty executable" '[[ $OUT == *"permission denied"* && $OUT != *"service runs \x27\x27"* ]]'
check "files restored, but rollback does NOT claim verified success (identity unverifiable)" '[[ $OUT == *"ROLLBACK INCOMPLETE"* && $OUT != *"restored and verified"* && "$(snapshot_tree)" == "$before" ]]'
check "exactly one daemon alive, not stale" '[[ $(alive_pids) == 1 ]] && cur_exe_ok'

echo "== K executable replaced after start is reported as such"
reset_world; old_install
MOCK_READLINK_DELETED=1 run
check "non-zero exit" '[[ $RC != 0 ]]'
check "replaced/stale diagnosis" '[[ $OUT == *"was replaced after the daemon started"* ]]'

echo "== L genuine executable mismatch"
reset_world; old_install
MOCK_READLINK_MISMATCH=1 run
check "mismatch diagnosis" '[[ $RC != 0 && $OUT == *"expected"* && $OUT == *"/somewhere/else/mgd"* ]]'

echo "== M new daemon dies shortly after start (the 5 s lifetime regression)"
reset_world; old_install
before=$(snapshot_tree)
MOCK_NEW_DAEMON_LIFETIME=1 run
check "non-zero exit" '[[ $RC != 0 ]]'
check "death detected during the survival window" '[[ $OUT == *"exited"* || $OUT == *"not active"* || $OUT == *"restarted"* ]]'
check "previous installation restored, one live daemon" '[[ "$(snapshot_tree)" == "$before" && $(alive_pids) == 1 ]]'

echo "== N rollback AFTER the new daemon started successfully (IPC never ready)"
reset_world; old_install
before=$(snapshot_tree)
MOCK_IPC_FAIL=1 run
check "non-zero exit" '[[ $RC != 0 ]]'
check "exactly one daemon alive after rollback (the restored one)" '[[ $(alive_pids) == 1 ]]'
check "restored daemon is not running a deleted executable" 'cur_exe_ok'
check "all files identical to before" '[[ "$(snapshot_tree)" == "$before" ]]'
check "success claimed only after verification" '[[ $OUT == *"restored and verified"* ]]'
check "backups kept" 'ls -d /tmp/mgd-install.*/backup >/dev/null 2>&1'

echo "== O rollback that cannot restart the old daemon is NOT reported as success"
reset_world; old_install
MOCK_START_FAIL_ALWAYS=1 run
check "non-zero exit" '[[ $RC != 0 ]]'
check "incomplete rollback announced" '[[ $OUT == *"ROLLBACK INCOMPLETE"* && $OUT != *"restored and verified"* ]]'
check "backups preserved" 'ls -d /tmp/mgd-install.*/backup >/dev/null 2>&1'

last_line() { tail -n1 <<<"$OUT"; }
says_running() { [[ $(last_line) == *"mgd is running"*"systemctl --user restart mgd.service"* ]]; }
says_stopped() { [[ $(last_line) == *"mgd is STOPPED"*"systemctl --user start mgd.service"* ]]; }
# Like a terminal: each signal goes to the installer's whole process group. Job control
# (set -m) gives it that group and, unlike a plain `&`, leaves SIGINT deliverable.
run_interrupted() { # signals...
    local pid sig i
    set -m
    bash "$PKG/install.sh" >/tmp/interrupted.log 2>&1 &
    pid=$!
    set +m
    for ((i = 0; i < 300; i++)); do
        grep -q "Waiting for the daemon" /tmp/interrupted.log && break
        sleep 0.1
    done
    for sig in "$@"; do sleep 0.3; kill -"$sig" -- "-$pid" 2>/dev/null; done
    wait "$pid"; RC=$?
    OUT="$(cat /tmp/interrupted.log)"
}

echo "== P repeated Ctrl+C before IPC answers: the rollback still completes"
reset_world; old_install
before=$(snapshot_tree)
MOCK_IPC_FAIL=1 MOCK_STOP_DELAY=1 run_interrupted INT INT INT INT INT INT
check "exit 130" '[[ $RC == 130 ]] || { echo "RC=$RC"; tail -5 <<<"$OUT"; false; }'
check "previous daemon active, exactly one alive" '[[ -e $MOCK/state/active && $(alive_pids) == 1 ]] && cur_exe_ok'
check "all files identical to before" '[[ "$(snapshot_tree)" == "$before" ]]'
check "restoration verified" '[[ $OUT == *"restored and verified"* ]]'
check "last line: running + command" 'says_running'

# Here the last command before the signal succeeded, so $? alone would read as success.
echo "== Q TERM once IPC answers (survival window), then HUP/INT/TERM during the rollback"
reset_world; old_install
before=$(snapshot_tree)
MOCK_STOP_DELAY=1 run_interrupted TERM HUP INT TERM HUP
check "exit 143" '[[ $RC == 143 ]]'
check "previous installation restored and active" '[[ "$(snapshot_tree)" == "$before" && $(alive_pids) == 1 ]]'
check "last line: running + command" 'says_running'

echo "== R a failing rollback step does not prevent the restart"
reset_world; old_install
MOCK_IPC_FAIL=1 MOCK_VERIFY_STAT_FAIL=1 run
check "non-zero exit" '[[ $RC != 0 ]]'
check "incomplete rollback announced" '[[ $OUT == *"ROLLBACK INCOMPLETE"* && $OUT != *"restored and verified"* ]]'
check "previous daemon active anyway" '[[ -e $MOCK/state/active && $(alive_pids) == 1 ]] && cur_exe_ok'
check "last line: running + command" 'says_running'

echo "== S final line for the other outcomes"
reset_world; old_install
run
check "successful upgrade: running" '[[ $RC == 0 ]] && says_running'
reset_world; old_install
MOCK_START_FAIL_ALWAYS=1 run
check "restart impossible: stopped" '[[ $RC != 0 ]] && says_stopped'
reset_world
MOCK_START_FAIL_ALWAYS=1 run
check "failed first install: not installed, no useless start command" '[[ $RC != 0 && $(last_line) == *"mgd is STOPPED"*"not installed"*"install.sh"* ]]'

echo "== H argument handling preserved"
reset_world
OUT="$(bash "$PKG/install.sh" --bogus 2>&1)"; RC=$?
check "unknown option rejected" '[[ $RC != 0 ]]'
OUT="$(bash "$PKG/install.sh" --help 2>&1)"; RC=$?
check "--help lists --ai --privileged --full" '[[ $RC == 0 && $OUT == *--ai* && $OUT == *--privileged* && $OUT == *--full* ]]'
reset_world
run --ai
check "--ai refused from a release package" '[[ $RC != 0 && $OUT == *"requires a source checkout"* ]]'

echo
echo "passed=$pass failed=$failn"
[[ $failn == 0 ]]
