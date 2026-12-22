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
    H="$(dirname "$ROOT")"
    exec bwrap --unshare-pid --unshare-net --unshare-ipc --unshare-uts --unshare-user \
        --uid 0 --gid 0 --die-with-parent \
        --ro-bind / / --dev /dev --proc /proc \
        --tmpfs /tmp --tmpfs /run --tmpfs /usr/local --tmpfs /etc/tmpfiles.d --tmpfs /home \
        --ro-bind "$HOME/.cargo" "$HOME/.cargo" --ro-bind "$HOME/.rustup" "$HOME/.rustup" \
        --ro-bind "$ROOT" "$ROOT" --bind "$ROOT/target" "$ROOT/target" \
        --bind "$ROOT/mgctl-ai/target" "$ROOT/mgctl-ai/target" \
        --ro-bind "$H/ai-bridge" "$H/ai-bridge" \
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
    cp "$ROOT"/packaging/mgd-zram.conf "$PKG/packaging/"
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
mk systemctl '#!/usr/bin/env bash
shift  # --user
echo "$*" >> /tmp/mock/calls.log
S=/tmp/mock/state; U=$HOME/.config/systemd/user/mgd.service
q=0; args=()
for a in "$@"; do [[ $a == --quiet ]] && q=1 || args+=("$a"); done
case "${args[0]}" in
  cat) [[ -e $U ]] ;;
  is-active) [[ -e $S/active ]] ;;
  is-enabled) [[ -e $S/enabled ]] ;;
  stop) rm -f $S/active ;;
  start|restart)
    if [[ -n "${MOCK_START_FAIL_ONCE:-}" && ! -e $S/failed-once ]]; then touch $S/failed-once; exit 1; fi
    touch $S/active ;;
  enable) touch $S/enabled ;;
  disable) rm -f $S/enabled ;;
  show) echo 0 ;;
  *) : ;;
esac'
export PATH="$MOCK/bin:$PATH"

pass=0; failn=0
ok()   { pass=$((pass + 1)); echo "  ok   $*"; }
bad()  { failn=$((failn + 1)); echo "  FAIL $*"; }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
sha()  { sha256sum "$1" | cut -d' ' -f1; }

reset_world() {
    rm -rf "$HOME" /usr/local/bin/* /etc/tmpfiles.d/* "$MOCK/state" /tmp/mgd-install.* "$CALLS"
    mkdir -p "$HOME/.local/bin" "$HOME/.config/systemd/user" "$MOCK/state"
    unset MOCK_INSTALL_FAIL MOCK_SETCAP_FAIL MOCK_START_FAIL_ONCE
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
    touch "$MOCK/state/enabled" "$MOCK/state/active"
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
