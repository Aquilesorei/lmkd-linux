#!/usr/bin/env bash
# MGD installer / upgrader.
#
# Upgrade model (transactional):
#   1. BUILD + STAGE everything and verify it — nothing on the system is touched,
#      the running daemon keeps running.
#   2. Only then stop the service. From this point every replaced file is first
#      backed up AND verified (cmp), and every created file is journalled.
#   3. Any failure after the stop (including a failed capability assignment or a
#      daemon that does not come up) restores the previous binaries, helpers,
#      capabilities, unit/drop-in and enabled/active state automatically.
#   4. Configuration (priorities.toml) is never replaced by this script; mgctl owns
#      configuration changes and backs up + verifies before each one.
set -euo pipefail

# ── paths: everything is resolved against the script, never the caller's cwd ─────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="$HOME/.local/bin"
SERVICE_DIR="$HOME/.config/systemd/user"
CONFIG_DIR="$HOME/.config/mgd"
STATE_DIR="$HOME/.local/share/mgd/installer"
SERVICE_NAME="mgd.service"
DROPIN_DIR="$SERVICE_DIR/$SERVICE_NAME.d"
DROPIN_FILE="$DROPIN_DIR/10-mgd-installer.conf"

# Opt-in privileged features (group + zram-compact sysfs grant + capped swap
# reclaim helper). Off by default — the daemon runs fully unprivileged without
# them. Enable with: ./install.sh --privileged
WITH_PRIVILEGED=0
WITH_AI=0
DAEMON_DEST="/usr/local/bin/mgd"
HELPER_DEST="/usr/local/bin/mgd-zram-reclaim"
CHECKPOINT_HELPER_DEST="/usr/local/bin/mgd-checkpoint"
PSI_TRIGGER_DEST="/usr/local/bin/mgd-psi-trigger"
TMPFILES_DEST="/etc/tmpfiles.d/mgd-zram.conf"
# Explicit, closed list of user-installed artifacts (never a glob over $BIN_DIR).
USER_BINARIES=(mgctl mgd-checkpoint mgd-kde mgd-gpu-intel mgd-gpu-amd)

for arg in "$@"; do
    case "$arg" in
        --ai) WITH_AI=1 ;;
        --privileged) WITH_PRIVILEGED=1 ;;
        --full)
            WITH_AI=1
            WITH_PRIVILEGED=1
            ;;
        -h|--help)
            echo "Usage: $0 [--privileged] [--ai] [--full]"
            echo "  --ai           build optional mgctl providers (source checkout; fetches ai-bridge v0.1.0 from GitHub)"
            echo "  --privileged   also install opt-in privileged features (needs sudo):"
            echo "                 mgd group, zram-compact sysfs grant, capped swap-reclaim helper."
            echo "                 See docs/PRIVILEGE_DESIGN.md."
            echo "  --full         enable both --ai and --privileged."
            echo
            echo "A failed upgrade restores the previous binaries, capabilities, service and"
            echo "its enabled/active state. Release tarballs cannot provide --ai (source only)."
            exit 0 ;;
        *) echo "unknown argument: $arg (try --help)" >&2; exit 1 ;;
    esac
done

# ── colours ──────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
ok()   { echo -e "${GREEN}✓${NC} $*"; }
warn() { echo -e "${YELLOW}!${NC} $*"; }
die()  { echo -e "${RED}✗${NC} $*" >&2; exit 1; }

# ── transaction bookkeeping ──────────────────────────────────────────────────
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/mgd-install.XXXXXX")"
STAGE_DIR="$WORK_DIR/stage"
BACKUP_DIR="$WORK_DIR/backup"
mkdir -p "$STAGE_DIR" "$BACKUP_DIR"
chmod 0700 "$WORK_DIR"
JOURNAL=()          # "dest|backup|priv|existed"
STAGED_SYSTEM=()    # temporary system files to remove on exit
STOPPED=0
COMMITTED=0
WAS_ACTIVE=0
WAS_ENABLED=0
SERVICE_KNOWN=0

sudo_if() { local priv=$1; shift; if [[ "$priv" == 1 ]]; then sudo "$@"; else "$@"; fi; }

# Back up `dest` (verified byte-for-byte, with ownership/mode/xattrs such as file
# capabilities) and journal it. Idempotent per destination.
backup_path() {
    local dest=$1 priv=$2 key bak
    for e in "${JOURNAL[@]}"; do [[ "${e%%|*}" == "$dest" ]] && return 0; done
    key="$(printf '%s' "$dest" | sha256sum | cut -c1-16)"
    bak="$BACKUP_DIR/$key"
    if sudo_if "$priv" test -e "$dest"; then
        sudo_if "$priv" cp -a "$dest" "$bak"
        sudo_if "$priv" cmp -s "$dest" "$bak" || die "backup of $dest could not be verified"
        JOURNAL+=("$dest|$bak|$priv|1")
    else
        JOURNAL+=("$dest|$bak|$priv|0")
    fi
}

# Replace `dest` with `src` atomically (copy beside, then rename).
install_atomic() {
    local src=$1 dest=$2 mode=$3 priv=$4 tmp="$2.mgd-new.$$"
    backup_path "$dest" "$priv"
    [[ "$priv" == 1 ]] && STAGED_SYSTEM+=("$tmp")
    sudo_if "$priv" install -m "$mode" "$src" "$tmp"
    sudo_if "$priv" mv -f "$tmp" "$dest"
}

rollback() {
    warn "Upgrade failed — restoring the previous installation..."
    local i e dest bak priv existed
    for ((i = ${#JOURNAL[@]} - 1; i >= 0; i--)); do
        IFS='|' read -r dest bak priv existed <<<"${JOURNAL[$i]}"
        if [[ "$existed" == 1 ]]; then
            sudo_if "$priv" cp -a "$bak" "$dest.mgd-rb.$$" &&
                sudo_if "$priv" mv -f "$dest.mgd-rb.$$" "$dest" ||
                echo "  could not restore $dest (backup kept in $BACKUP_DIR)" >&2
        else
            sudo_if "$priv" rm -f "$dest" || true
        fi
    done
    systemctl --user daemon-reload || true
    if [[ "$SERVICE_KNOWN" == 1 ]]; then
        if [[ "$WAS_ENABLED" == 1 ]]; then
            systemctl --user enable "$SERVICE_NAME" >/dev/null 2>&1 || true
        else
            systemctl --user disable "$SERVICE_NAME" >/dev/null 2>&1 || true
        fi
        if [[ "$WAS_ACTIVE" == 1 ]]; then
            systemctl --user start "$SERVICE_NAME" || echo "  previous daemon could not be restarted" >&2
        fi
    fi
    warn "Previous installation restored. Backups: $BACKUP_DIR"
}

on_exit() {
    local rc=$?
    for f in "${STAGED_SYSTEM[@]}"; do sudo rm -f "$f" 2>/dev/null || true; done
    if [[ $rc -ne 0 && "$STOPPED" == 1 && "$COMMITTED" == 0 ]]; then
        rollback
        # keep $WORK_DIR: it holds the backups of a failed upgrade
        exit $rc
    fi
    rm -rf "$WORK_DIR"
    exit $rc
}
trap on_exit EXIT

# ── dependency checks ─────────────────────────────────────────────────────────
echo "Checking dependencies..."

# Two ways to run this script:
#   1. Source checkout (git clone) — Cargo.toml present, builds from source, cargo required.
#   2. Release tarball — no Cargo.toml, prebuilt binaries shipped in ./bin/, no cargo needed.
PREBUILT_DIR="$SCRIPT_DIR/bin"
NEED_BUILD=1
BIN_SRC="$SCRIPT_DIR/target/release"

if [[ -f "$SCRIPT_DIR/Cargo.toml" ]]; then
    command -v cargo >/dev/null 2>&1 || die "cargo not found — install Rust: https://rustup.rs"
elif [[ -d "$PREBUILT_DIR" && -x "$PREBUILT_DIR/mgd" ]]; then
    NEED_BUILD=0
    BIN_SRC="$PREBUILT_DIR"
else
    die "no Cargo.toml and no ./bin/ directory with prebuilt binaries — this doesn't look like a source checkout or a valid release package"
fi

command -v systemctl >/dev/null 2>&1 || die "systemctl not found — systemd required"

# Keep provider-enabled mgctl from being silently downgraded by a normal
# offline upgrade. An explicit --ai build is required for subsequent upgrades,
# and AI builds exist only from a source checkout (release tarballs ship the
# ordinary CLI), so a prebuilt release is NOT an upgrade route for them.
if [[ "$WITH_AI" != 1 && -f "$BIN_DIR/.mgctl-ai-enabled" ]]; then
    die "mgctl has AI provider support installed; pass --ai (source checkout; ai-bridge is fetched from GitHub) to preserve it"
fi
if [[ "$WITH_AI" != 1 && -x "$BIN_DIR/mgctl" ]]; then
    if CURRENT_MGCTL_FEATURES=$("$BIN_DIR/mgctl" ai providers 2>/dev/null); then
        [[ "$CURRENT_MGCTL_FEATURES" == *"manual exchange only"* ]] || die "existing mgctl may include AI providers; pass --ai to preserve it"
    else
        die "cannot determine existing mgctl features; pass --ai to preserve them"
    fi
fi

if ! command -v criu >/dev/null 2>&1; then
    warn "criu not found — automatic checkpointing is unavailable; processes are"
    warn "  never killed as a substitute (they are preserved instead)"
    warn "  Fedora:  sudo dnf install criu"
    warn "  Debian:  sudo apt install criu"
fi

if [[ "$WITH_PRIVILEGED" == 1 ]]; then
    command -v setcap >/dev/null 2>&1 || die "setcap not found (needed for --privileged) — install libcap (Fedora: libcap; Debian: libcap2-bin)"
    command -v getcap >/dev/null 2>&1 || die "getcap not found (needed to verify capabilities)"
    command -v sudo   >/dev/null 2>&1 || die "sudo not found (needed for --privileged)"
fi

ok "Dependencies OK"

# ── build (no system change yet) ─────────────────────────────────────────────
if [[ "$NEED_BUILD" == 1 ]]; then
    echo "Building release binaries..."
    cargo build --locked --manifest-path "$SCRIPT_DIR/Cargo.toml" --target-dir "$SCRIPT_DIR/target" \
        --bin mgd --bin mgctl --bin mgd-zram-reclaim --bin mgd-checkpoint --bin mgd-psi-trigger \
        --bin mgd-kde --bin mgd-gpu-intel --bin mgd-gpu-amd --release
    ok "Build complete"
else
    ok "Using prebuilt binaries from $BIN_SRC"
fi

MGCTL_SRC="$BIN_SRC/mgctl"
if [[ "$WITH_AI" == 1 ]]; then
    [[ "$NEED_BUILD" == 1 ]] || die "--ai requires a source checkout (release tarballs ship the ordinary mgctl)"
    cargo build --release --locked --manifest-path "$SCRIPT_DIR/mgctl-ai/Cargo.toml" --target-dir "$SCRIPT_DIR/mgctl-ai/target"
    MGCTL_SRC="$SCRIPT_DIR/mgctl-ai/target/release/mgctl"
fi

# ── stage + verify every artifact BEFORE touching the running system ─────────
for b in mgd mgd-zram-reclaim mgd-checkpoint mgd-psi-trigger mgd-kde mgd-gpu-intel mgd-gpu-amd; do
    [[ -f "$BIN_SRC/$b" ]] || die "missing build artifact: $BIN_SRC/$b"
    install -m 0755 "$BIN_SRC/$b" "$STAGE_DIR/$b"
done
[[ -f "$MGCTL_SRC" ]] || die "missing build artifact: $MGCTL_SRC"
install -m 0755 "$MGCTL_SRC" "$STAGE_DIR/mgctl"
for b in "$STAGE_DIR"/*; do
    [[ -x "$b" ]] || die "staged artifact is not executable: $b"
    head -c 4 "$b" | grep -q $'\x7fELF' || die "staged artifact is not an ELF binary: $b"
done
"$STAGE_DIR/mgctl" help >/dev/null 2>&1 || die "staged mgctl does not run"
for f in config/mgd.service config/priorities.toml packaging/mgd-zram.conf; do
    [[ -f "$SCRIPT_DIR/$f" ]] || die "missing packaged file: $SCRIPT_DIR/$f"
done

# Inspect the preserved source before stopping any running daemon.
EXISTING_CONFIG="$CONFIG_DIR/priorities.toml"
if [[ ! -e "$EXISTING_CONFIG" && -f /etc/mgd/priorities.toml ]]; then
    EXISTING_CONFIG=/etc/mgd/priorities.toml
fi
if [[ -e "$EXISTING_CONFIG" ]]; then
    "$STAGE_DIR/mgctl" validate --strict "$EXISTING_CONFIG" || die "Configuration errors. Review mgctl validate --strict before upgrading."
    warn "Missing policy defaults to observe. Changes to policy.mode or defaults.log_keep require restart."
    warn "Explicit PSI values now win by default. Use calibration.mode=auto for legacy automatic overrides."
    warn "KDE now honors both watcher switches. Review mgctl config migrate --dry-run after upgrading."
else
    warn "Default policy is observe. Interventions require policy.mode=apply and a restart."
fi
if [[ "$WITH_PRIVILEGED" != 1 && -f "$DAEMON_DEST" ]]; then
    die "Existing system daemon detected. Preserve helpers with --privileged or --full."
fi

# Privileged artifacts are staged next to their destinations with their
# capabilities ALREADY applied and verified; the final step is a rename, which
# carries the file capability. A failed setcap therefore never reaches the
# installed daemon.
PREV_DAEMON_CAPS=""
if [[ "$WITH_PRIVILEGED" == 1 ]]; then
    echo "Staging privileged artifacts (sudo required)..."
    [[ -e "$DAEMON_DEST" ]] && PREV_DAEMON_CAPS="$(getcap "$DAEMON_DEST" 2>/dev/null || true)"
    stage_capped() { # src dest mode caps required
        local src=$1 dest=$2 mode=$3 caps=$4 required=$5 tmp
        tmp="$dest.mgd-stage.$$"
        STAGED_SYSTEM+=("$tmp")
        sudo install -m "$mode" ${6:+-o root -g "$6"} "$src" "$tmp"
        if sudo setcap "$caps" "$tmp"; then
            local have want missing=0
            have="$(getcap "$tmp" 2>/dev/null || true)"
            for want in $(printf '%s' "${caps%+*}" | tr ',' ' '); do
                [[ "$have" == *"$want"* ]] || missing=1
            done
            [[ "$missing" == 0 ]] && return 0
        fi
        sudo rm -f "$tmp"
        if [[ "$required" == 1 ]]; then
            die "could not apply and verify capabilities ($caps) on $dest — the existing installation was not touched"
        fi
        warn "could not setcap $dest ($caps) — continuing without it"
        return 1
    }
    # CAP_SYS_NICE: SCHED_RR for the evictor thread. CAP_IPC_LOCK: mlockall so the
    # eviction hot path never page-faults under memory pressure. If an existing
    # privileged daemon already had them, losing them is an upgrade FAILURE.
    DAEMON_CAPS_REQUIRED=0
    [[ "$PREV_DAEMON_CAPS" == *cap_sys_nice* || "$PREV_DAEMON_CAPS" == *cap_ipc_lock* ]] && DAEMON_CAPS_REQUIRED=1
    stage_capped "$STAGE_DIR/mgd" "$DAEMON_DEST" 0755 cap_sys_nice,cap_ipc_lock+ep "$DAEMON_CAPS_REQUIRED" && DAEMON_STAGED_CAPPED=1 || DAEMON_STAGED_CAPPED=0
    [[ "$DAEMON_STAGED_CAPPED" == 1 ]] || { sudo install -m 0755 "$STAGE_DIR/mgd" "$DAEMON_DEST.mgd-stage.$$"; }
    stage_capped "$STAGE_DIR/mgd-zram-reclaim" "$HELPER_DEST" 0750 cap_sys_admin+ep 1 mgd
    CHECKPOINT_STAGED_CAPPED=0
    stage_capped "$STAGE_DIR/mgd-checkpoint" "$CHECKPOINT_HELPER_DEST" 0750 cap_checkpoint_restore,cap_sys_ptrace,cap_net_admin+ep 0 mgd && CHECKPOINT_STAGED_CAPPED=1
    [[ "$CHECKPOINT_STAGED_CAPPED" == 1 ]] || sudo install -m 0750 -o root -g mgd "$STAGE_DIR/mgd-checkpoint" "$CHECKPOINT_HELPER_DEST.mgd-stage.$$"
    PSI_STAGED_CAPPED=0
    stage_capped "$STAGE_DIR/mgd-psi-trigger" "$PSI_TRIGGER_DEST" 0755 cap_perfmon+ep 0 && PSI_STAGED_CAPPED=1
    [[ "$PSI_STAGED_CAPPED" == 1 ]] || sudo install -m 0755 "$STAGE_DIR/mgd-psi-trigger" "$PSI_TRIGGER_DEST.mgd-stage.$$"
fi

# ── record prior service state (installation vs upgrade) ─────────────────────
if systemctl --user cat "$SERVICE_NAME" >/dev/null 2>&1; then
    SERVICE_KNOWN=1
    systemctl --user is-active --quiet "$SERVICE_NAME" 2>/dev/null && WAS_ACTIVE=1
    systemctl --user is-enabled --quiet "$SERVICE_NAME" 2>/dev/null && WAS_ENABLED=1
fi

ok "Everything staged and verified — the running installation has not been touched"

# ── from here on any failure rolls back ──────────────────────────────────────
if [[ "$WAS_ACTIVE" == 1 ]]; then
    echo "Stopping existing service..."
fi
STOPPED=1
if [[ "$WAS_ACTIVE" == 1 ]]; then
    systemctl --user stop "$SERVICE_NAME"
fi

mkdir -p "$BIN_DIR" "$SERVICE_DIR" "$CONFIG_DIR" "$STATE_DIR"

# ── install binaries (explicit names only; no chmod over a glob) ──────────────
if [[ "$WITH_PRIVILEGED" == 1 ]]; then
    place_staged() { # dest capped-flag staged-suffix-source
        local dest=$1 tmp="$1.mgd-stage.$$"
        backup_path "$dest" 1
        sudo mv -f "$tmp" "$dest"
    }
    place_staged "$DAEMON_DEST"
    ok "Daemon installed at $DAEMON_DEST"
    # The previous unprivileged copy would shadow nothing but confuse path checks.
    if [[ -e "$BIN_DIR/mgd" ]]; then
        backup_path "$BIN_DIR/mgd" 0
        rm -f "$BIN_DIR/mgd"
    fi
    # Mode/ownership of the helpers were set when staged; place them by rename.
    place_staged "$HELPER_DEST"
    place_staged "$CHECKPOINT_HELPER_DEST"
    place_staged "$PSI_TRIGGER_DEST"
else
    install_atomic "$STAGE_DIR/mgd" "$BIN_DIR/mgd" 0755 0
fi
for b in "${USER_BINARIES[@]}"; do
    install_atomic "$STAGE_DIR/$b" "$BIN_DIR/$b" 0755 0
done
if [[ "$WITH_AI" == 1 ]]; then
    backup_path "$BIN_DIR/.mgctl-ai-enabled" 0
    install -m 0600 /dev/null "$BIN_DIR/.mgctl-ai-enabled"
fi
ok "Binaries installed"

# ── service unit: preserve local customisations ──────────────────────────────
NEW_UNIT="$SCRIPT_DIR/config/mgd.service"
UNIT="$SERVICE_DIR/$SERVICE_NAME"
HASH_FILE="$STATE_DIR/unit.sha256"
new_hash="$(sha256sum "$NEW_UNIT" | cut -d' ' -f1)"
if [[ ! -e "$UNIT" ]]; then
    install_atomic "$NEW_UNIT" "$UNIT" 0644 0
    ok "Service file installed to $UNIT"
elif cmp -s "$NEW_UNIT" "$UNIT"; then
    :
elif [[ -f "$HASH_FILE" && "$(sha256sum "$UNIT" | cut -d' ' -f1)" == "$(cat "$HASH_FILE")" ]]; then
    # Unmodified previous template: safe to update (backed up + verified first).
    install_atomic "$NEW_UNIT" "$UNIT" 0644 0
    ok "Service file updated (previous template, no local changes)"
else
    install_atomic "$NEW_UNIT" "$UNIT.new" 0644 0
    warn "Existing $UNIT has local changes — kept as is."
    warn "  The current template was written to $UNIT.new; review: diff $UNIT $UNIT.new"
fi
backup_path "$HASH_FILE" 0
printf '%s\n' "$new_hash" > "$HASH_FILE"

# Privileged installs override ExecStart/CPU weight through a managed drop-in, so
# the user's unit file is never rewritten with sed.
if [[ "$WITH_PRIVILEGED" == 1 ]]; then
    mkdir -p "$DROPIN_DIR"
    drop_tmp="$WORK_DIR/dropin.conf"
    printf '[Service]\nExecStart=\nExecStart=%s\nCPUWeight=10000\n' "$DAEMON_DEST" > "$drop_tmp"
    install_atomic "$drop_tmp" "$DROPIN_FILE" 0644 0
    ok "Service drop-in installed ($DROPIN_FILE)"
elif [[ -e "$DROPIN_FILE" ]]; then
    backup_path "$DROPIN_FILE" 0
    rm -f "$DROPIN_FILE"
fi
systemctl --user daemon-reload

# ── default config: never overwrites; mgctl owns later changes ───────────────
if [[ -f "$CONFIG_DIR/priorities.toml" ]]; then
    warn "Config already exists at $CONFIG_DIR/priorities.toml — not overwriting"
    warn "  To reset to defaults: cp $SCRIPT_DIR/config/priorities.toml $CONFIG_DIR/priorities.toml"
elif [[ -f /etc/mgd/priorities.toml ]]; then
    ok "Preserving system priorities without creating a user override"
else
    install_atomic "$SCRIPT_DIR/config/priorities.toml" "$CONFIG_DIR/priorities.toml" 0600 0
    ok "Default config installed to $CONFIG_DIR/priorities.toml"
fi

# ── optional privileged features (opt-in) ────────────────────────────────────
if [[ "$WITH_PRIVILEGED" == 1 ]]; then
    echo
    echo "Installing opt-in privileged features (sudo required)..."
    sudo groupadd -f mgd
    if ! id -nG "$USER" | tr ' ' '\n' | grep -qx mgd; then
        sudo usermod -aG mgd "$USER"
        warn "Added $USER to the 'mgd' group — log out and back in for it to take effect"
    fi
    ok "mgd group ready"

    install_atomic "$SCRIPT_DIR/packaging/mgd-zram.conf" "$TMPFILES_DEST" 0644 1
    if sudo systemd-tmpfiles --create "$TMPFILES_DEST" 2>/dev/null; then
        ok "zram compact grant installed (/sys/block/zram0/compact group-writable)"
    else
        warn "tmpfiles grant installed but --create failed (no zram0 yet?) — applies on next boot"
    fi
    ok "swap reclaim helper installed at $HELPER_DEST"
    warn "  reclaim stays OFF until you set [reclaim] proactive_swap_reclaim = true in priorities.toml"
    [[ "$CHECKPOINT_STAGED_CAPPED" == 1 ]] && ok "checkpoint helper capped at $CHECKPOINT_HELPER_DEST" || warn "checkpoint helper installed WITHOUT capabilities (kernel may lack CAP_CHECKPOINT_RESTORE)"
    [[ "$PSI_STAGED_CAPPED" == 1 ]] && ok "PSI trigger helper capped at $PSI_TRIGGER_DEST" || warn "PSI trigger helper installed WITHOUT capabilities — daemon falls back to 5s polling"
else
    warn "Privileged features skipped (default). To enable zram compact + swap reclaim:"
    warn "  ./install.sh --privileged    (or follow docs/PRIVILEGE_DESIGN.md manually)"
fi

# ── verify the INSTALLED result before committing ────────────────────────────
if [[ "$WITH_PRIVILEGED" == 1 ]]; then
    got="$(getcap "$DAEMON_DEST" 2>/dev/null || true)"
    if [[ "$DAEMON_CAPS_REQUIRED" == 1 || "$DAEMON_STAGED_CAPPED" == 1 ]]; then
        [[ "$got" == *cap_sys_nice* && "$got" == *cap_ipc_lock* ]] || die "installed daemon lost its capabilities (getcap: '${got:-none}')"
    else
        warn "Daemon installed WITHOUT CAP_SYS_NICE/CAP_IPC_LOCK (real-time scheduling and full memory lock unavailable)"
    fi
fi
if [[ "$WITH_AI" == 1 ]]; then
    providers="$("$BIN_DIR/mgctl" ai providers 2>/dev/null || true)"
    [[ -n "$providers" && "$providers" != *"manual exchange only"* ]] || die "installed mgctl does not report AI provider support"
fi

# ── enable + (re)start, preserving the previous enabled/active state ─────────
if [[ "$SERVICE_KNOWN" == 0 ]]; then
    # Fresh installation: enable and start.
    systemctl --user enable "$SERVICE_NAME"
    systemctl --user start "$SERVICE_NAME"
    ok "Service enabled and started"
else
    if [[ "$WAS_ENABLED" == 1 ]]; then
        systemctl --user enable "$SERVICE_NAME" >/dev/null 2>&1 || true
    else
        warn "Service was disabled before the upgrade — leaving it disabled"
    fi
    if [[ "$WAS_ACTIVE" == 1 ]]; then
        systemctl --user start "$SERVICE_NAME"
        ok "Service restarted"
    else
        warn "Service was not running before the upgrade — leaving it stopped"
    fi
fi

if [[ "$SERVICE_KNOWN" == 0 || "$WAS_ACTIVE" == 1 ]]; then
    sleep 1
    systemctl --user is-active --quiet "$SERVICE_NAME" || die "Service failed to start — check: journalctl --user -u mgd.service -n 30"
    pid="$(systemctl --user show -p MainPID --value "$SERVICE_NAME" 2>/dev/null || echo 0)"
    if [[ "$pid" =~ ^[0-9]+$ && "$pid" -gt 0 ]]; then
        exe="$(readlink "/proc/$pid/exe" 2>/dev/null || true)"
        want="$BIN_DIR/mgd"; [[ "$WITH_PRIVILEGED" == 1 ]] && want="$DAEMON_DEST"
        [[ "$exe" == "$want" ]] || die "service runs '$exe', expected '$want'"
    fi
    ok "mgd is running"
    "$BIN_DIR/mgctl" status || warn "mgctl status failed (the daemon may still be initialising)"
fi

COMMITTED=1
ok "Installation committed"

echo
echo "To customize priorities:  $CONFIG_DIR/priorities.toml"
echo "To reload config live:    mgctl reload"
echo "To view status:           mgctl status        (daemon: pressure + frozen)"
echo "To view service state:    mgctl service       (systemd: active, PID, uptime)"
echo "To list frozen processes: mgctl list"
echo "To view logs:             mgctl logs -f"
echo "To restart / stop:        mgctl restart  |  mgctl stop"
