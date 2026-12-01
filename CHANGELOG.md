# Changelog

User-visible changes, schema migrations, upgrade impact, and verification
evidence for each release. Keep entries concise and write them in the same
change set as the code they describe.

## [0.15.13] - 2026-12-01

### Fixed

- Targeted scans on exFAT/FAT locations no longer start by running a
  location-wide legacy inode normalization. That unindexed `UPDATE` could
  still inspect every row of a large location before a five-file scan.
- Legacy nonzero inode values on inode-unstable filesystems are ignored for
  `(size, mtime)` comparisons and normalized only for rows actually scanned
  or read. Collision counterparts outside the scan root keep their duplicate
  evidence and can still be sampled.
- Duplicate reports and plans apply the same rule everywhere: unchanged
  legacy rows no longer lose stored hashes merely because their stored inode
  is nonzero, and stale inode numbers on offline inode-unstable volumes are
  never treated as physical identity.

### Schema and upgrade impact

- No schema migration: the index remains schema v9 and opens in place.
- Rows of inode-unstable filesystems may retain legacy nonzero inode values
  until those rows are scanned or sampled; all current comparisons treat them
  as inode `0` on such filesystems.

### Verification

- New regression coverage forces `Volume::ino_stable = false`, inserts a
  50k-row legacy-inode backlog outside a five-file scan root, and counts
  SQLite VM work during the unchanged rescan.
- New collision coverage proves legacy nonzero inodes do not prevent sampling
  either the scanned file or its outside collision counterpart.
- New report and plan coverage proves stored hashes survive legacy-inode
  normalization and equal stale inode numbers on offline inode-unstable
  volumes do not merge distinct files into one physical copy.
- Workspace tests: 341 passed, 0 failed, 2 ignored; GUI JS tests: 51 passed;
  clippy `-D warnings` and `cargo fmt --check` passed with no warnings.

## [0.15.12] - 2026-12-01

### Fixed

- Targeted scans inside large indexed locations now plan pending digest work
  from the scan root's `(location_id, path)` primary-key range instead of
  materializing duplicate sizes across the whole index. Collision checks use
  bounded `files_size` probes, while same-size collision counterparts in other
  folders or locations are still sampled when content evidence is required.
- Vanished-row cleanup is scoped to the same primary-key range, so scanning a
  five-file directory no longer walks every indexed row of its filesystem.

### Schema and upgrade impact

- No schema migration: the index remains schema v9 and opens in place.
- The implementation deliberately does not add a partial pending-digest
  index: indexed files can legitimately have no digest yet, so such an index can
  duplicate a substantial fraction of an already large database.
- Unchanged file content is not re-read or re-hashed; collision counterpart
  rows are read only when their digest is still missing.

### Verification

- Synthetic 300k-row benchmark: identical
  20 collision rows; pending planning 0.327881 s → 0.000274 s (1195.7×),
  vanished-row planning 0.090277 s → 0.000021 s (4222.4×).
- Regression tests count SQLite VM work for five-file local and remote scans
  with a 50k-row indexed backlog outside the scan root.
