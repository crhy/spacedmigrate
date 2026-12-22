# spacedmigrate

Part of [Spaced Linux](https://github.com/crhy/spaced). The plan is in [issue #1](https://github.com/crhy/spacedmigrate/issues/1).

Read-only migration rehearsal. `spacedmigrate.py` scans source disks into a reviewable inventory with stable item IDs, groups apps into exact matches, suggested replacements, missing apps, and files needing decisions, and keeps credentials and browser secrets out of the inventory. `diff` compares two scans by stable ID. `copy` rehearses a migration onto a destination disk, verifying the source stays unchanged, preserving conflicting edits, reporting ownership failures and unresolved items before any destructive step.

    python3 spacedmigrate.py scan DISK... [--manifest TARGET.json] [--out inv.json]
    python3 spacedmigrate.py diff old.json new.json
    python3 spacedmigrate.py copy --src DISK --dst DISK [--capacity BYTES] [--fail-after N] [--report r.json]

Tests: `python3 tests/test_scan.py`, `python3 tests/test_diff.py`, `python3 tests/test_copy.py`.
