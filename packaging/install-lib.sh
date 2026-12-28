# shellcheck shell=bash
# Transaction, verification and rollback helpers for install.sh (sourced; never run).
#
# Expects the caller to define: ok warn die, SCRIPT_DIR WORK_DIR BACKUP_DIR BIN_DIR SERVICE_NAME
# and the bookkeeping variables initialised in install.sh (JOURNAL STAGED_SYSTEM
# SERVICE_KNOWN WAS_ACTIVE WAS_ENABLED). Test hooks (all optional):
#   MGD_INSTALL_IPC_CMD      command that succeeds when the daemon answers IPC
#                            (default: "$BIN_DIR/mgctl" status)
#   MGD_READY_TIMEOUT        seconds to wait for IPC after a start (default 20)
#   MGD_SURVIVE_SECS         seconds the daemon must then stay up (default 8; the
#                            old lifetime bug exited after ~5 s)

sudo_if() { local priv=$1; shift; if [[ "$priv" == 1 ]]; then sudo "$@"; else "$@"; fi; }

# Back up `dest` (verified byte-for-byte, with ownership/mode/xattrs such as file
# capabilities) and journal it. Idempotent per destination.
backup_path() {
    local dest=$1 priv=$2 key bak e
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

# ── running-executable identity ──────────────────────────────────────────────
# A daemon with file capabilities (cap_sys_nice, cap_ipc_lock) is non-dumpable:
# /proc/PID/exe is then readable only with CAP_SYS_PTRACE, so an unprivileged
# readlink fails with EACCES even though the process is ours. That is not "no
# executable": it must be told apart from every other outcome.
#
# EACCES, from the message or (silent readlink) from "process readable, exe not".
_is_eacces() { # pid errfile
    grep -qi 'permission denied' "$2" && return 0
    [[ ! -s "$2" && -r "/proc/$1/stat" ]]
}

# verify_service_exe PID WANT PRIVILEGED   -> sets VERIFY_MSG, returns:
#   0 identity confirmed       3 process missing        4 permission denied
#   5 executable replaced      6 genuine mismatch       7 unreadable (other error)
verify_service_exe() {
    local pid=$1 want=$2 priv=$3 exe err rc
    VERIFY_MSG=""
    if [[ ! "$pid" =~ ^[0-9]+$ || "$pid" -le 0 || ! -e "/proc/$pid" ]]; then
        VERIFY_MSG="process $pid does not exist (the service exited or has no main process)"
        return 3
    fi
    err="$(mktemp "${TMPDIR:-/tmp}/mgd-readlink.XXXXXX")"
    # -v: plain readlink fails SILENTLY, which hides the reason (EACCES vs ENOENT).
    if exe="$(readlink -v "/proc/$pid/exe" 2>"$err")"; then
        rc=0
    else
        rc=$?
        if [[ "$priv" == 1 ]] && _is_eacces "$pid" "$err"; then
            # Explicitly privileged installation: retry with privilege.
            : >"$err"
            if exe="$(sudo readlink -v "/proc/$pid/exe" 2>"$err")"; then rc=0; else rc=$?; fi
        fi
    fi
    if [[ $rc -ne 0 ]]; then
        local why; why="$(tr '\n' ' ' <"$err")"
        if [[ ! -e "/proc/$pid" ]]; then
            rm -f "$err"
            VERIFY_MSG="process $pid exited while its executable was being checked"
            return 3
        fi
        if _is_eacces "$pid" "$err"; then
            rm -f "$err"
            VERIFY_MSG="cannot read /proc/$pid/exe (permission denied): a daemon with file capabilities is non-dumpable; verify with sudo or use --privileged"
            return 4
        fi
        rm -f "$err"
        VERIFY_MSG="cannot read /proc/$pid/exe: ${why:-unknown error}"
        return 7
    fi
    rm -f "$err"
    if [[ -z "$exe" ]]; then
        VERIFY_MSG="/proc/$pid/exe resolved to an empty path"
        return 7
    fi
    if [[ "$exe" == "$want" ]]; then
        return 0
    fi
    if [[ "$exe" == "$want (deleted)" ]]; then
        VERIFY_MSG="service runs '$want' but that file was replaced after the daemon started (stale process: '$exe')"
        return 5
    fi
    VERIFY_MSG="service runs '$exe', expected '$want'"
    return 6
}

service_main_pid() {
    local pid
    pid="$(systemctl --user show -p MainPID --value "$SERVICE_NAME" 2>/dev/null || echo 0)"
    [[ "$pid" =~ ^[0-9]+$ ]] && echo "$pid" || echo 0
}

ipc_ready() {
    if [[ -n "${MGD_INSTALL_IPC_CMD:-}" ]]; then
        bash -c "$MGD_INSTALL_IPC_CMD" >/dev/null 2>&1
    else
        "$BIN_DIR/mgctl" status >/dev/null 2>&1
    fi
}

# Bounded readiness: IPC must answer within the timeout, and the SAME main process
# must then stay up and keep answering for MGD_SURVIVE_SECS. Sets READY_PID.
# Returns 0 ok, 1 service not active/exited, 2 IPC never ready, 3 died or restarted.
wait_daemon_ready() {
    local timeout=${MGD_READY_TIMEOUT:-20} survive=${MGD_SURVIVE_SECS:-8} t=0 pid pid0
    READY_MSG=""
    while true; do
        if ! systemctl --user is-active --quiet "$SERVICE_NAME"; then
            READY_MSG="service is not active after start"
            return 1
        fi
        ipc_ready && break
        ((t >= timeout)) && { READY_MSG="IPC did not answer within ${timeout}s"; return 2; }
        sleep 1; t=$((t + 1))
    done
    pid0="$(service_main_pid)"
    READY_PID="$pid0"
    ((pid0 > 0)) || { READY_MSG="service is active but has no main process"; return 1; }
    t=0
    while ((t < survive)); do
        sleep 1; t=$((t + 1))
        if ! systemctl --user is-active --quiet "$SERVICE_NAME"; then
            READY_MSG="daemon exited ${t}s after becoming ready"
            return 3
        fi
        pid="$(service_main_pid)"
        if [[ "$pid" != "$pid0" ]]; then
            READY_MSG="daemon restarted (pid $pid0 -> $pid) ${t}s after becoming ready"
            return 3
        fi
        if ! ipc_ready; then
            READY_MSG="IPC stopped answering ${t}s after becoming ready"
            return 3
        fi
    done
    return 0
}

# ── rollback ─────────────────────────────────────────────────────────────────
# The NEW daemon may be alive (it can pass `start` and fail a later check). Files
# must not be swapped under it: stop it first, restore, then start the old one and
# prove the restoration. Never claims success unless every check passed.
ROLLBACK_PROBLEMS=()

_caps_of() { sudo_if "$2" getcap "$1" 2>/dev/null | sed 's/^[^ ]* //' || true; }

_verify_restored() { # dest bak priv
    local dest=$1 bak=$2 priv=$3
    sudo_if "$priv" cmp -s "$bak" "$dest" || { ROLLBACK_PROBLEMS+=("$dest differs from its backup"); return; }
    local a b
    a="$(sudo_if "$priv" stat -c '%a %u:%g' "$bak" 2>/dev/null)"
    b="$(sudo_if "$priv" stat -c '%a %u:%g' "$dest" 2>/dev/null)"
    [[ -n "$a" && "$a" == "$b" ]] || ROLLBACK_PROBLEMS+=("$dest mode/owner is '${b:-unreadable}', expected '${a:-unreadable}'")
    if command -v getcap >/dev/null 2>&1; then
        a="$(_caps_of "$bak" "$priv")"; b="$(_caps_of "$dest" "$priv")"
        [[ "$a" == "$b" ]] || ROLLBACK_PROBLEMS+=("$dest capabilities are '${b:-none}', expected '${a:-none}'")
    fi
}

# Executable the (restored) unit will run, from systemd's own view.
_unit_exec_path() {
    systemctl --user show -p ExecStart --value "$SERVICE_NAME" 2>/dev/null |
        sed -n 's/.*path=\([^ ;]*\).*/\1/p' | head -n1
}

# Last line of every run, whatever the outcome.
report_service_state() {
    if systemctl --user is-active --quiet "$SERVICE_NAME"; then
        echo -e "${GREEN:-}✓${NC:-} mgd is running. To restart it: systemctl --user restart $SERVICE_NAME" >&2
    elif systemctl --user cat "$SERVICE_NAME" >/dev/null 2>&1; then
        echo -e "${RED:-}✗${NC:-} mgd is STOPPED. To start it: systemctl --user start $SERVICE_NAME" >&2
    else
        echo -e "${RED:-}✗${NC:-} mgd is STOPPED (service not installed). To install it, run again: $SCRIPT_DIR/install.sh" >&2
    fi
}

rollback() {
    warn "Upgrade failed — restoring the previous installation (Ctrl+C is ignored until it ends)..."
    ROLLBACK_PROBLEMS=()
    local i dest bak priv existed
    # 1. The new daemon (if any) must not outlive the files it was started from.
    if [[ "$SERVICE_KNOWN" == 1 || "${NEW_SERVICE_STARTED:-0}" == 1 ]]; then
        if ! systemctl --user stop "$SERVICE_NAME" 2>/dev/null; then
            ROLLBACK_PROBLEMS+=("could not stop the new daemon")
        fi
        systemctl --user reset-failed "$SERVICE_NAME" >/dev/null 2>&1 || true
        if systemctl --user is-active --quiet "$SERVICE_NAME"; then
            ROLLBACK_PROBLEMS+=("the new daemon is still active after stop")
        fi
    fi
    if [[ "$SERVICE_KNOWN" == 0 && "${NEW_SERVICE_STARTED:-0}" == 1 ]]; then
        systemctl --user disable "$SERVICE_NAME" >/dev/null 2>&1 || true
    fi
    # 2. Restore every journalled file (reverse order) and verify each one.
    for ((i = ${#JOURNAL[@]} - 1; i >= 0; i--)); do
        IFS='|' read -r dest bak priv existed <<<"${JOURNAL[$i]}"
        if [[ "$existed" == 1 ]]; then
            if sudo_if "$priv" cp -a "$bak" "$dest.mgd-rb.$$" &&
                sudo_if "$priv" mv -f "$dest.mgd-rb.$$" "$dest"; then
                _verify_restored "$dest" "$bak" "$priv"
            else
                ROLLBACK_PROBLEMS+=("could not restore $dest")
            fi
        else
            sudo_if "$priv" rm -f "$dest" || ROLLBACK_PROBLEMS+=("could not remove $dest")
        fi
    done
    # 3. Service configuration and activation state.
    systemctl --user daemon-reload || ROLLBACK_PROBLEMS+=("systemctl daemon-reload failed")
    if [[ "$SERVICE_KNOWN" == 1 ]]; then
        if [[ "$WAS_ENABLED" == 1 ]]; then
            systemctl --user enable "$SERVICE_NAME" >/dev/null 2>&1 || ROLLBACK_PROBLEMS+=("could not re-enable the service")
        else
            systemctl --user disable "$SERVICE_NAME" >/dev/null 2>&1 || true
        fi
        if [[ "$WAS_ACTIVE" == 1 ]]; then
            if systemctl --user start "$SERVICE_NAME"; then
                # 4. Prove the restored daemon: executable identity + IPC.
                local want pid
                want="$(_unit_exec_path)"
                if wait_daemon_ready; then
                    pid="$READY_PID"
                    local privflag=${WITH_PRIVILEGED:-0}
                    [[ "$want" == /usr/* || "$want" == /opt/* ]] && privflag=1
                    if [[ -n "$want" ]]; then
                        verify_service_exe "$pid" "$want" "$privflag" || ROLLBACK_PROBLEMS+=("restored daemon: $VERIFY_MSG")
                    else
                        ROLLBACK_PROBLEMS+=("restored daemon: cannot determine the unit's ExecStart path")
                    fi
                else
                    ROLLBACK_PROBLEMS+=("restored daemon not ready: $READY_MSG")
                fi
            else
                ROLLBACK_PROBLEMS+=("previous daemon could not be restarted")
            fi
        fi
    fi
    if ((${#ROLLBACK_PROBLEMS[@]} > 0)); then
        echo -e "${RED:-}✗${NC:-} ROLLBACK INCOMPLETE — the system may be in a mixed state:" >&2
        local p; for p in "${ROLLBACK_PROBLEMS[@]}"; do echo "    - $p" >&2; done
        echo "  Backups preserved in: $BACKUP_DIR" >&2
        return 1
    fi
    warn "Previous installation restored and verified. Backups: $BACKUP_DIR"
    return 0
}
