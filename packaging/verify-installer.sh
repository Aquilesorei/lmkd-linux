#!/usr/bin/env bash
# Static regression checks for install.sh. Reads the script only: it never runs it,
# installs anything or touches services. Exit 1 on the first violated property.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
F="$ROOT/install.sh"
fail() { echo "FAIL: $*" >&2; exit 1; }
bash -n "$F" || fail "syntax"

# I3: no input path may depend on the caller's working directory.
if grep -nE '(cp|install|cargo|cmp)[^#|]*[[:space:]"](config|packaging|target)/' "$F" | grep -v 'SCRIPT_DIR' ; then
    fail "relative config/packaging/target path (I3)"
fi
grep -q -- '--manifest-path "$SCRIPT_DIR/Cargo.toml"' "$F" || fail "cargo not anchored to the script directory (I3)"

# I4: explicit artifact list, no glob chmod, no sed on the user's unit.
grep -nE 'chmod[^#]*mgd\*' "$F" && fail "glob chmod over mgd* (I4)"
grep -nE 'sed -i[^#]*SERVICE' "$F" && fail "sed rewrites the user's unit (I4)"
grep -q 'USER_BINARIES=(' "$F" || fail "explicit user binary list missing (I4)"
grep -q 'WAS_ENABLED' "$F" && grep -q 'WAS_ACTIVE' "$F" || fail "prior enabled/active state not tracked (I4)"
grep -q 'unit.sha256' "$F" || fail "local unit customisation not detected (I4)"

# I2: stage before stop; rollback armed after stop.
stage_line=$(grep -n 'Everything staged and verified' "$F" | head -1 | cut -d: -f1)
stop_line=$(grep -n 'systemctl --user stop' "$F" | head -1 | cut -d: -f1)
[[ -n "$stage_line" && -n "$stop_line" && "$stage_line" -lt "$stop_line" ]] || fail "service stopped before staging completed (I2)"
grep -q 'trap on_exit EXIT' "$F" || fail "no rollback trap (I2)"
grep -q 'cmp -s "$dest" "$bak"' "$F" || fail "backups are not verified (I2)"

# I1: capabilities applied to the STAGED file and verified; installed result re-checked.
grep -q 'stage_capped' "$F" || fail "capabilities not applied before replacement (I1)"
grep -q 'installed daemon lost its capabilities' "$F" || fail "installed capabilities not re-verified (I1)"

# I5: preserved flags.
for flag in -- '--ai' '--privileged' '--full'; do grep -q -- "$flag" "$F" || fail "option $flag missing"; done
echo "install.sh static checks passed (the script itself was not executed)."
