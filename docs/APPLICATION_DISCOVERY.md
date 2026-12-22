# Application discovery

```sh
mgctl discover
mgctl discover --json
mgctl discover --unknown --json
mgctl discover --obsolete
```

Discovery runs on demand. It combines MGD's behavior registry and historical
aggregates, same-user running executable basenames, XDG application directories,
Flatpak exports and installation IDs, AppImages directly under ~/Applications,
~/.local/bin and /opt, and common user systemd service directories. It never
runs desktop commands. The scanner extracts a simple executable token from
Exec or ExecStart. Complex quoting, wrappers, nested directories, transient
services and apps with no visible executable can be missed. Flatpak package
names alone are insufficient for generating executable rules.

The inventory uses restricted ASCII identifiers of at most 128 characters.
Executable basenames can collide. Helper associations use recognized app
scopes when the daemon has data. Check the inventory before consenting.
Metadata labels, arguments and filesystem paths stay out of prompts.

The first matching manual process regex wins. Explicit protections take
precedence over generated rules. A generated rule can lower the numeric
priority of a category or default fallback. Desktop categories use the
largest matching numeric value. Critical fallback values remain protected.
Discovery approximates process names using current comm values and basename
truncation where needed. The daemon uses the actual process name.

Default-only applications appear under `--unknown`. Multiple matching rule
indices flag overlap. Duplicate and unmatched manual pattern indices are
zero-based. Obsolete means a literal or generated rule lacks current inventory
evidence. It is a review hint only. History alone cannot prove uninstallation.
No manual rule is deleted by discovery or profile import.

Local protection is advisory after at least six samples. It flags repeated
adverse interventions or frequent foreground transitions across multiple days.
Correlated protection votes and legacy launch counts are excluded from AI prompts. Missing focus observations
do not count as evidence. See [behavior](BEHAVIOR.md).
