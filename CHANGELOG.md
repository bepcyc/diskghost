# Changelog

User-visible changes, schema migrations, upgrade impact, and verification
evidence for each release. Keep entries concise and write them in the same
change set as the code they describe.

## [Unreleased]

### Process

- Changelog contemporaneity enforcement is hardened: exemption must be a real
  Git trailer parsed by `git interpret-trailers`, added entries must land under
  `Unreleased` or form a coherent semantic release section, and merge
  conflict-resolution/manual content is inspected with `git --remerge-diff`.
  Octopus merges fail closed unless explicitly exempt because Git cannot prove
  their remerge diff. Bare subsection headings or unstructured prose do not
  count as entries: same-commit `Unreleased` evidence must be a real bullet or
  a continuation inside a bullet block in the single canonical top-level
  `Unreleased` section. A release heading inserted inside an old release cannot
  reuse that release's bullets as evidence. Forgejo workflows install Python
  explicitly because the prebuilt Rust runner image does not contain it. Empty
  bullets, whole-file rewrite churn, diff lines beginning with `+++`, reused
  existing bullets, and a misplaced bottom `Unreleased` section no longer count
  as fresh evidence; release publication also requires substantive bullet text.
  A newly added release heading must name a version absent from the parent and
  may reuse only bullets already documented under `Unreleased` or written in
  that same release-preparation commit, never bullets copied, moved, or retitled
  from an old release. Markdown-invisible bullets inside fenced code, HTML
  comments, or indented code do not count; release gates share the same parser,
  and every subsection of a new release is checked for copied old content.
  Clean two-parent
  merges carry no extra content and remain exempt because the merged commits
  are checked individually.

## [0.15.17] - 2026-12-06

### Fixed

- Scan all now queues every indexed location root, local and remote, instead
  of only drive rows or the first root of a multi-root remote location. Exact
  duplicate targets are started once through the shared-index scan path.
- The main duplicate button no longer inherits the active scan's folder when
  the path field is empty: it starts the indexed all-locations report instead
  of silently indexing `/` or another broad active scan root first.

### Process

- Changelog contemporaneity is enforced commit by commit: every non-merge
  commit after the newest release tag must either add a release heading,
  section heading, or bullet to this file in the same commit, or carry the
  exact trailer `Changelog: not-user-visible`. Release-time presence checks
  remain, but they are no longer the only guard against reconstructing notes
  after the fact.

## [0.15.16] - 2026-12-06

### Fixed

- Duplicate search in the GUI and MCP now uses the persistent index across
  every indexed location (`*`): local, SSH and ADB copies are grouped as
  first-class evidence. Remote copies are shown with their host and proof
  algorithm and are never mutation targets.
- CLI positional duplicate search accepts SSH/ADB targets, resolves remote
  coverage before comparison, honors remote filesystem boundaries, and keeps
  bind mounts, exposed subtrees and mount namespaces byte-exact and separate.
- Remote scan and mount identity evidence is exact and conservative across
  shell and agent tiers. Coarse whole-second shell metadata, unpadded toybox
  timestamps and unproven btrfs/device namespaces no longer count as exact
  scan evidence; availability is probed through the real scan transport.
- Legacy pre-mountinfo remote rows carry coordinate provenance and are
  repaired or rebased only when live filesystem evidence proves the boundary.
  Rows that cannot be proven stay inert historical evidence, and interrupted
  scans no longer poison remote mount namespaces.
- Remote hardlink digest evidence is reconciled across btrfs subvolumes,
  device generations and conflicting aliases. Ambiguous or contradicted
  aliases withdraw stale digest evidence instead of silently keeping it, while
  the withdrawn state remains explicit as `evidence_invalidated`.
- Cross-hash duplicate reports describe remote evidence honestly: local
  compatibility MD5/SHA-1 digests are persisted when needed, and the GUI no
  longer presents every group as proven by BLAKE3 when a remote copy was
  proven by MD5 or SHA-1.
- The release CLI/agent uses the stable Linux `statx` syscall ABI directly
  for mount-id evidence instead of depending on libc's version-gated wrapper.
  The static musl release build compiles again, and regression tests pin the
  kernel layout plus mountinfo agreement.

### Schema and upgrade impact

- The index migrates in place from schema v9 to v14. v10 adds local MD5/SHA-1
  compatibility digest columns; v11 adds remote coordinate provenance; v12
  adds explicit invalidated-evidence state; v13 adds inode-namespace
  (`subvol`, `subvol_uuid`) evidence; v14 adds partial indexes for reverse
  inode lookup and legacy unknown-coordinate rows.
- Existing digest bytes and file rows are preserved. Invalidation clears or
  marks only digest evidence that must be proven again; it does not rewrite a
  row's path or coordinates. Remote rows whose inode namespace cannot be
  proven fail closed instead of merging unrelated files.
- The v14 indexes are bounded schema metadata rather than per-scan growth.
  In a compacted 200k-row synthetic fixture they added 4,726,784 bytes
  (23.63392 bytes/row), almost entirely `files_location_ino`; repeated
  unchanged scans did not grow the index.

### Verification

- Regression coverage includes live-shaped CLI/MCP fixtures with local, SSH
  and ADB copies, remote bind/subvolume/device-reuse matrices, legacy
  coordinate repair probes, and large-location scans that count SQLite VM
  operations instead of relying on wall-clock impressions.
- Payload validation at `32268dfb64165ab0e3dfc14af7398b8b86bf8223` passed
  workspace Rust tests (6 CLI unit, 43 CLI integration, 19 MCP, 1 MCP
  end-to-end, 426 core passed and 2 ignored), 21 GUI Rust tests, 59 GUI JS
  tests, clippy `-D warnings`, formatting checks, bench compilation and
  release build with no compiler warnings. Final release validation at
  `7f0d1633f619d2d43a829bbb3a445e09a8638579` passed the same suites with
  429 core passed and 2 ignored. Release validation for v0.15.16 is
  recorded in diskghost-src#1810.

## [0.15.15] - 2026-12-06 (withdrawn)

### Release status

- The public `v0.15.15` tag was pushed, but its release workflow failed in
  tests before assets were built or published. The tag was not rewritten;
  it is unpublished, withdrawn, and superseded by v0.15.16. Do not install
  or retag it.

## [0.15.14] - 2026-12-01

### Fixed

- Linux X11 GUI windows use a native GTK `HeaderBar` for client-side
  decoration, so the window maps and stays viewable even when
  `mutter-x11-frames` is absent (#1724).
- Linux activation is owned through the GTK application ID on the session
  D-Bus. Launching a duplicate raises and focuses the existing window; the
  activation name is released automatically when the process exits or is
  killed, with no lock files (#1725).
- Disconnecting the private or session D-Bus connection during clipboard
  paste no longer exits the GUI process, so local scanning and X11 clipboard
  use can continue while the display stays up (#1726).
- Repeat clicks on "Scan all" launch fresh rescans, and the X11 regression
  test calibrates clicks in content coordinates (#1692).

### Schema and upgrade impact

- No index schema or migration changes: existing v9 databases remain
  compatible in place, and upgrading does not rewrite file or digest rows.

## [0.15.13] - 2026-12-01

### Fixed

- Live duplicate searches group by logical length and content hash and
  estimate reclaimable space from per-file allocation. The CLI and GUI label
  logical size separately, and reclaim reports recheck the selected files.
  Live JSON adds `reclaimable_by_file`, in the same order as `files`.
- Surviving hard links and known shared extents reduce estimated savings.
  Private space can be omitted when a filesystem reports sharing without
  its physical length. Filesystems that hide sharing can overstate savings.
  Space retained by trash is available after it is emptied.
- `dupes --index` still reports redundant logical data. Its existing JSON byte
  fields use logical sizes. No index schema or migration changes.
- Remote shell scans publish cumulative progress after every completed hash
  batch: `job_status` now shows files and bytes advancing during the hash
  phase instead of sitting at zero until the phase ends.
- GUI NETWORK rows are titled by their full scan root, so several indexed
  locations on one remote host are visibly distinct and each row still
  rescans its own location.
- Local indexing rejects session-bound GVfs roots (`/run/user/<uid>/gvfs`)
  instead of indexing a mount view that disappears with the login session;
  legacy rows of that kind stay offline and can be forgotten.
- GUI rows for indexed locations rescan through the persistent index, and
  saved ad-hoc remote shortcuts are retired once the same URL is indexed,
  so a forgotten remote no longer resurrects after restart.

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
- Workspace tests: 406 passed, 0 failed, 2 ignored; GUI JS tests: 53 passed,
  0 failed; clippy `-D warnings` and `cargo fmt --check` clean.
- Sparse-reclaim regression coverage uses neutral fixture names, renames a
  sparse duplicate to an extension-less name, and covers hard-link survivors
  and Linux reflinks; a fake shell transport samples hash progress per batch.
- Independent static reviews of the sparse accounting, hash progress,
  network-row labels, and GUI index integration passed on this change set.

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
