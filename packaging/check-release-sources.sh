#!/usr/bin/env bash
# Release source inventory (read-only). Verifies that every file the tracked tree
# needs in order to build is itself tracked: every `mod x;` declaration, every
# include_str!/include_bytes! target, and the packaged install inputs.
# Run from anywhere:  packaging/check-release-sources.sh   (exit 1 if incomplete)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "not a git checkout" >&2; exit 2; }

missing=0
tracked() { git ls-files --error-unmatch -- "$1" >/dev/null 2>&1; }
need() { # file why
    if [[ ! -e "$1" ]]; then echo "MISSING   $1  ($2)"; missing=1
    elif ! tracked "$1"; then echo "UNTRACKED $1  ($2)"; missing=1; fi
}

# 1. every `mod name;` in tracked Rust sources must resolve to a tracked file
while IFS= read -r src; do
    dir="$(dirname "$src")"; base="$(basename "$src" .rs)"
    case "$base" in mod|lib|main) mdir="$dir" ;; *) mdir="$dir/$base" ;; esac
    while IFS= read -r name; do
        [[ -z "$name" ]] && continue
        if   [[ -e "$mdir/$name.rs" ]];     then need "$mdir/$name.rs" "mod $name in $src"
        elif [[ -e "$mdir/$name/mod.rs" ]]; then need "$mdir/$name/mod.rs" "mod $name in $src"
        elif [[ -e "$dir/$name.rs" ]];      then need "$dir/$name.rs" "mod $name in $src"
        else echo "MISSING   module $name declared in $src"; missing=1; fi
    done < <(grep -hoE '^[[:space:]]*(pub(\([a-z]+\))?[[:space:]]+)?mod[[:space:]]+[a-z_0-9]+;' "$src" | sed -E 's/.*mod[[:space:]]+([a-z_0-9]+);/\1/')
done < <(git ls-files '*.rs')

# 2. every include_str!/include_bytes! target
while IFS= read -r src; do
    while IFS= read -r rel; do
        [[ -z "$rel" ]] && continue
        target="$(cd "$(dirname "$src")" && realpath -m --relative-to="$ROOT" "$rel")"
        need "$target" "include in $src"
    done < <(grep -hoE 'include_(str|bytes)!\("[^"]+"\)' "$src" | sed -E 's/.*\("([^"]+)"\)/\1/')
done < <(git ls-files '*.rs')

# 3. installer inputs and the documents the installer / README point at
for f in install.sh config/mgd.service config/priorities.toml packaging/mgd-zram.conf packaging/install-lib.sh \
         config/recommendations.schema.json config/example-profile.json \
         docs/BEHAVIOR.md docs/CONFIGURATION.md docs/BACKUP_AND_RECOVERY.md \
         docs/AI_CONFIGURATION.md docs/APPLICATION_DISCOVERY.md; do
    need "$f" "release input"
done

# 4. untracked Rust sources are always suspicious
while IFS= read -r f; do echo "UNTRACKED $f  (Rust source outside the index)"; missing=1; done \
    < <(git ls-files --others --exclude-standard -- '*.rs')

if [[ $missing -ne 0 ]]; then
    echo; echo "Release source set is INCOMPLETE. Add the files above (benchmark archives,"
    echo "scratch reports and *.tar.gz belong outside the release)."; exit 1
fi
echo "Release source set complete."
