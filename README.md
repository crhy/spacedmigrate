# spacedmigrate

Part of [Spaced Linux](https://github.com/crhy/spaced). The plan is in [issue #1](https://github.com/crhy/spacedmigrate/issues/1).

Migration rehearsal. `scan` and `diff` only read: `scan` builds a reviewable inventory of source disks with stable item IDs, groups apps into exact matches, suggested replacements, missing apps, and files needing decisions, and keeps credentials and browser secrets out of the inventory; `diff` compares two scans by stable ID. `copy` is the only writing command: it rehearses a migration onto a destination disk, writing to `--dst`, verifying the source stays unchanged, preserving conflicting edits, and reporting ownership failures and unresolved items before any destructive step.

    python3 spacedmigrate.py scan DISK... [--manifest TARGET.json] [--out inv.json]
    python3 spacedmigrate.py diff old.json new.json
    python3 spacedmigrate.py copy --src DISK --dst DISK [--capacity BYTES] [--fail-after N] [--report r.json]

Tests: `python3 tests/test_scan.py`, `python3 tests/test_diff.py`, `python3 tests/test_copy.py`.

Licence: rhY License 1.0 (see [LICENSE](LICENSE)), SPDX `LicenseRef-rhY-1.0 OR GPL-3.0-or-later`; parts that come from other projects keep their own licenses.
