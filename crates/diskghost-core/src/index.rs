//! The persistent duplicate-search index: one SQLite database that knows
//! every file on every registered volume, so a re-scan only re-reads what
//! changed (the git-annex model).
//!
//! # Model
//!
//! A **location** is a volume — a filesystem — not a folder. It is named by
//! the filesystem UUID (see [`volume_uuid`]), so a disk keeps its identity
//! whatever it is mounted as, and an unplugged disk keeps its rows: its
//! copies still count while it is away. Paths are stored relative to the
//! volume's mountpoint (`locations.root`), so scanning two folders of one
//! disk fills one location, and each scan only answers for the subtree it
//! walked.
//!
//! # Schema (version 14, `PRAGMA user_version`)
//!
//! ```sql
//! meta      (key TEXT PRIMARY KEY, value INTEGER NOT NULL)
//!           -- 'schema_version', 'scan_generation'
//! locations (id INTEGER PRIMARY KEY,
//!            uuid TEXT NOT NULL UNIQUE,   -- fs UUID[:subtree] | dev:<major>:<minor>
//!            host TEXT NOT NULL DEFAULT 'local',  -- local | ssh://<host>
//!            root TEXT NOT NULL,          -- last known mountpoint
//!            role TEXT NOT NULL DEFAULT 'normal'  -- normal | master | scratch
//!            online INTEGER NOT NULL,     -- reachable at its last scan
//!            last_seen INTEGER NOT NULL,  -- unix seconds of that scan
//!            cow INTEGER,                 -- v2: copy-on-write fs at that scan
//!            transport TEXT,              -- v5: shell | agent (remote: how its
//!                                         -- last scan listed and hashed; local: 'shell')
//!            ino_stable INTEGER,          -- v6: 0 = inode numbers change per mount
//!                                         -- (exFAT/FAT): rows store ino 0
//!            zfs_ref, zfs_ref_guid TEXT,  -- v7: ZFS delta start: newest snapshot
//!            zfs_ref_creation INTEGER,    -- older than the last complete scan of
//!            zfs_ds_guid, zfs_ref_root TEXT) -- zfs_ref_root (see crate::zfs)
//! files     (location_id → locations(id) ON DELETE CASCADE,
//!            path TEXT,                   -- relative to locations.root
//!            size, mtime_ns, dev, ino INTEGER,
//!            sample BLOB,  -- BLAKE3 of first+last 16 KiB; NULL = not computed
//!            algo TEXT,    -- v4: algorithm of `full`: blake3 | md5 | sha1
//!            full BLOB,    -- whole-file digest (32/16/20 bytes); NULL = not computed
//!            md5 BLOB,     -- v10: local compatibility digest, NULL = not computed
//!            sha1 BLOB,    -- v10: local compatibility digest, NULL = not computed
//!            seen INTEGER, -- scan generation that last saw the row
//!            racy INTEGER, -- v6: mtime within RACY_WINDOW_NS of the scan
//!                          -- that recorded it: re-read at the next scan
//!            ctime_ns INTEGER, -- v7: inode change time; NULL = unknown
//!            coordinate_version INTEGER, -- v11: 0 = unknown pre-mountinfo
//!                          -- remote coordinate generation; 1 = mountpoint-relative
//!            evidence_invalidated INTEGER, -- v12: digest evidence was reset;
//!                          -- no replacement whole-file evidence is known yet
//!            subvol INTEGER,     -- v13: -1 = filesystem-wide inode namespace,
//!                          -- 0 = unknown, positive = btrfs subvolume/tree id
//!            subvol_uuid TEXT,   -- v13: exact btrfs subvolume UUID for positive ids
//!            PRIMARY KEY (location_id, path)) WITHOUT ROWID
//! INDEX files_size ON files(size); INDEX files_full ON files(full);
//! INDEX files_location_ino ON files(location_id, ino)
//!   WHERE ino <> 0 AND coordinate_version <> 0;  -- v14
//! INDEX files_unknown_coordinates ON files(location_id)
//!   WHERE coordinate_version = 0                 -- v14
//! scan_roots (location_id → locations(id) ON DELETE CASCADE,  -- v3
//!            path TEXT,                   -- relative to locations.root;
//!                                         -- '' = the mountpoint itself
//!            coordinate_version INTEGER,  -- v11: as files.coordinate_version
//!            UNIQUE (location_id, path))
//! ```
//!
//! A **remote location** (`index add ssh://host/path`, see [`crate::remote`])
//! is, like a local one, a filesystem: `host = 'ssh://host'`, uuid
//! `ssh://host/<fs id>`, `root` = the remote mountpoint of that filesystem,
//! paths relative to it, the folder given recorded in `scan_roots` relative
//! to the mountpoint, `dev` the remote `st_dev` when the listing transport
//! reports it (0 only when unknown). So two folders of one remote filesystem
//! share one row, and a rescan of one folder drops vanished rows only below it.
//! When the host tells no fs id, or no mountpoint that is a path prefix of
//! the folder, the uuid is `ssh://host:<folder>`, `root` = the folder, scan
//! root `''`. Its files are listed and
//! hashed by the remote host; this machine never reads them, and no local
//! check ever looks at its `root` (that path may exist here too, holding
//! other files). Its `full` digest is BLAKE3 when the host has `b3sum` or
//! runs the uploaded agent (`transport = 'agent'`), else MD5 / SHA-1
//! (`algo`). A remote row's `sample` stays NULL. When the remote algorithm
//! is MD5 or SHA-1, the report may compute and store that same algorithm in
//! a local row's `md5`/`sha1` compatibility column so the two sides can be
//! compared without reading remote content over the network.
//!
//! A **scan root** is a folder `index add` was given. One volume may have
//! several. `apply` quarantines a file into the longest scan root holding
//! it (the user's own scope), and only falls back to the mountpoint when
//! none does — e.g. an index from before v3, which recorded no scan roots
//! (re-run `index add` to record them). Like `files.path`, a scan root is
//! stored relative to the mountpoint, so it survives a remount elsewhere.
//! A scan root whose folder was removed later keeps its row: harmless, as
//! it then covers no file; `forget` drops it with its location.
//!
//! # Safety
//!
//! The index only ever *reads* user files. The only deletions in this module
//! are of index rows (vanished files, `forget`); no user file is unlinked,
//! renamed or written here. Later milestones that act on duplicates
//! quarantine — they never unlink.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use rayon::prelude::*;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::dupes::{sample_file, Sampled};
use crate::walk::{walk, MountEntry};
use crate::{phase, Options, Progress};

/// Schema version this build reads and writes.
pub(crate) const SCHEMA_VERSION: i64 = 14;

/// Coordinate generation written and validated by mountinfo-aware scanners.
const COORDINATE_VERSION_CURRENT: i64 = 1;

/// Version 0 → 1. Each later migration is one more entry; never edit one
/// that has shipped.
pub(crate) const MIGRATIONS: &[&str] = &[
    r"
CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
INSERT INTO meta (key, value) VALUES ('schema_version', 1), ('scan_generation', 0);
CREATE TABLE locations (
    id        INTEGER PRIMARY KEY,
    uuid      TEXT NOT NULL UNIQUE,
    host      TEXT NOT NULL DEFAULT 'local',
    root      TEXT NOT NULL,
    role      TEXT NOT NULL DEFAULT 'normal'
              CHECK (role IN ('normal', 'master', 'scratch')),
    online    INTEGER NOT NULL DEFAULT 0 CHECK (online IN (0, 1)),
    last_seen INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE files (
    location_id INTEGER NOT NULL REFERENCES locations(id) ON DELETE CASCADE,
    path        TEXT NOT NULL,
    size        INTEGER NOT NULL,
    mtime_ns    INTEGER NOT NULL,
    dev         INTEGER NOT NULL,
    ino         INTEGER NOT NULL,
    sample      BLOB CHECK (sample IS NULL OR length(sample) = 32),
    full        BLOB CHECK (full IS NULL OR length(full) = 32),
    seen        INTEGER NOT NULL,
    PRIMARY KEY (location_id, path)
) WITHOUT ROWID;
CREATE INDEX files_size ON files(size);
CREATE INDEX files_full ON files(full) WHERE full IS NOT NULL;
",
    r"
ALTER TABLE locations ADD COLUMN cow INTEGER CHECK (cow IS NULL OR cow IN (0, 1));
",
    r"
CREATE TABLE scan_roots (
    location_id INTEGER NOT NULL REFERENCES locations(id) ON DELETE CASCADE,
    path        TEXT NOT NULL,
    UNIQUE (location_id, path)
);
",
    // v4: `full` may be an MD5 or SHA-1 digest made on a remote host, so it
    // carries its algorithm. A CHECK cannot be altered in SQLite: rebuild.
    r"
CREATE TABLE files_v4 (
    location_id INTEGER NOT NULL REFERENCES locations(id) ON DELETE CASCADE,
    path        TEXT NOT NULL,
    size        INTEGER NOT NULL,
    mtime_ns    INTEGER NOT NULL,
    dev         INTEGER NOT NULL,
    ino         INTEGER NOT NULL,
    sample      BLOB CHECK (sample IS NULL OR length(sample) = 32),
    algo        TEXT NOT NULL DEFAULT 'blake3' CHECK (algo IN ('blake3', 'md5', 'sha1')),
    full        BLOB CHECK (full IS NULL OR length(full) =
                    CASE algo WHEN 'md5' THEN 16 WHEN 'sha1' THEN 20 ELSE 32 END),
    seen        INTEGER NOT NULL,
    PRIMARY KEY (location_id, path)
) WITHOUT ROWID;
INSERT INTO files_v4 (location_id, path, size, mtime_ns, dev, ino, sample, algo, full, seen)
    SELECT location_id, path, size, mtime_ns, dev, ino, sample, 'blake3', full, seen FROM files;
DROP TABLE files;
ALTER TABLE files_v4 RENAME TO files;
CREATE INDEX files_size ON files(size);
CREATE INDEX files_full ON files(full) WHERE full IS NOT NULL;
",
    // v5: how a remote location was last listed and hashed — the uploaded
    // agent or the host's shell tools. Local rows keep the default.
    r"
ALTER TABLE locations ADD COLUMN transport TEXT NOT NULL DEFAULT 'shell'
    CHECK (transport IN ('shell', 'agent'));
",
    // v6: whether a location's filesystem keeps inode numbers (exFAT/FAT
    // hand out new ones per mount, and per the source also when an inode is
    // re-read after leaving the cache), and rows
    // whose time is too close to their scan to trust (see `RACY_WINDOW_NS`).
    r"
ALTER TABLE locations ADD COLUMN ino_stable INTEGER NOT NULL DEFAULT 1
    CHECK (ino_stable IN (0, 1));
ALTER TABLE files ADD COLUMN racy INTEGER NOT NULL DEFAULT 0 CHECK (racy IN (0, 1));
",
    // v7: the ZFS rescan delta — each file's inode change time (NULL =
    // unknown), and per location the snapshot a `zfs diff` starts from: the
    // newest one taken before its last complete scan of `zfs_ref_root`.
    r"
ALTER TABLE files ADD COLUMN ctime_ns INTEGER;
ALTER TABLE locations ADD COLUMN zfs_ref TEXT;
ALTER TABLE locations ADD COLUMN zfs_ref_guid TEXT;
ALTER TABLE locations ADD COLUMN zfs_ref_creation INTEGER;
ALTER TABLE locations ADD COLUMN zfs_ds_guid TEXT;
ALTER TABLE locations ADD COLUMN zfs_ref_root TEXT;
",
    // v8: the XFS inode delta — every folder under the scan folder of the
    // last complete scan (`inode_ref_root`) with its inode and its inode
    // change time from the BULKSTAT pass taken before that scan listed it.
    r"
CREATE TABLE dirs (
    location_id INTEGER NOT NULL REFERENCES locations(id) ON DELETE CASCADE,
    path        TEXT NOT NULL,
    ino         INTEGER NOT NULL,
    ctime_ns    INTEGER,
    PRIMARY KEY (location_id, path)
) WITHOUT ROWID;
ALTER TABLE locations ADD COLUMN inode_ref_root TEXT;
",
    // v9: which inode source made the folder table (xfs | btrfs), and for
    // btrfs the subvolume (treeid:uuid) and the generation read before the
    // scan listed anything: the next scan asks what changed after it.
    r"
ALTER TABLE locations ADD COLUMN inode_ref_kind TEXT;
ALTER TABLE locations ADD COLUMN inode_ref_gen INTEGER;
ALTER TABLE locations ADD COLUMN inode_ref_subvol TEXT;
",
    // v10: compatibility digests of a local file under the hash tools a
    // shell-tier remote may have (the row's own `full` stays BLAKE3). They
    // let a report compare local bytes with remote MD5/SHA-1 evidence
    // without reading remote content over the network, and persist so the
    // next report does not read the local file again.
    r"
ALTER TABLE files ADD COLUMN md5 BLOB CHECK (md5 IS NULL OR length(md5) = 16);
ALTER TABLE files ADD COLUMN sha1 BLOB CHECK (sha1 IS NULL OR length(sha1) = 20);
",
    // v11: coordinate provenance. Rows written before mountinfo-aware remote
    // resolution may be relative either to the real mountpoint or to a btrfs
    // st_dev boundary that GNU stat once mistook for it; their text alone
    // cannot say which. Zero means that unknown generation. One means the
    // row is mountpoint-relative because a coordinate-aware scan wrote it or
    // live filesystem evidence proved it. The columns are additive metadata;
    // they never change what bytes a digest proves.
    r"
ALTER TABLE scan_roots ADD COLUMN coordinate_version INTEGER NOT NULL DEFAULT 0
    CHECK (coordinate_version IN (0, 1));
ALTER TABLE files ADD COLUMN coordinate_version INTEGER NOT NULL DEFAULT 0
    CHECK (coordinate_version IN (0, 1));
",
    // v12: a remote scan may invalidate prior digest evidence without being
    // able to complete replacement whole-file evidence (for example a shell
    // hash command fails, or the size no longer collides in that scan). That
    // row must not re-enter a duplicate group as a merely probable copy:
    // the state is evidence of ignorance, not evidence of similarity. The
    // next successful host-side hash clears it.
    r"
ALTER TABLE files ADD COLUMN evidence_invalidated INTEGER NOT NULL DEFAULT 0
    CHECK (evidence_invalidated IN (0, 1));
",
    // v13: inode-number namespace evidence. btrfs subvolumes number their
    // inodes independently and the kernel's anonymous st_dev values can be
    // reused, so a bare (fsid, dev, ino) triple is not a hardlink identity
    // there. -1 means the filesystem has one inode namespace; 0 means the
    // scanner could not prove the namespace; a positive value is the btrfs
    // subvolume/tree id.
    r"
ALTER TABLE files ADD COLUMN subvol INTEGER NOT NULL DEFAULT 0 CHECK (subvol >= -1);
ALTER TABLE files ADD COLUMN subvol_uuid TEXT;
",
    // v14: remote inode evidence is a reverse lookup: a tiny scan must be
    // able to find possible aliases in a large location without reading its
    // whole backlog. Rows with no durable inode coordinate are excluded.
    // The companion unknown-coordinate index is partial and normally tiny;
    // without it even an existence check for legacy rows scanned the whole
    // location once every scan.
    r"
CREATE INDEX files_location_ino ON files(location_id, ino)
    WHERE ino <> 0 AND coordinate_version <> 0;
CREATE INDEX files_unknown_coordinates ON files(location_id)
    WHERE coordinate_version = 0;
",
];

/// How close to the start of the scan that recorded it a file's mtime may
/// be before the row is not trusted at the next scan ("racy", as in git).
/// A write in the same timestamp tick as the scan's `stat`, keeping the
/// size, leaves `(size, mtime)` unchanged. 2 s covers FAT (2 s), exFAT
/// (10 ms), SMB and the kernel's coarse clock tick.
pub(crate) const RACY_WINDOW_NS: u64 = 2_000_000_000;

/// Whether a file with `mtime_ns`, observed by a scan that started at
/// `start_ns`, is racy (also: an mtime in the future).
pub(crate) fn is_racy(mtime_ns: u64, start_ns: u64) -> bool {
    mtime_ns >= start_ns.saturating_sub(RACY_WINDOW_NS)
}

/// One indexed row that may still need content work.
#[derive(Debug)]
struct Candidate {
    path: String,
    size: i64,
    mtime_ns: i64,
    ino: i64,
    racy: bool,
}

/// Rows of the scan target itself that still lack a digest. A non-empty
/// `prefix` is a directory relative to the location root, so its files are
/// one contiguous range of the `(location_id, path)` primary key:
/// `prefix/…` sorts before `prefix0` because `/` is the byte before `0`.
/// This is what keeps a tiny scan inside a huge location tiny.
fn scan_scope_candidates(
    conn: &Connection,
    loc: i64,
    prefix: &str,
    remote: bool,
    mut visit: impl FnMut(Candidate) -> rusqlite::Result<()>,
) -> rusqlite::Result<()> {
    let digest = if remote {
        "full IS NULL AND sample IS NULL AND coordinate_version <> 0"
    } else {
        "sample IS NULL"
    };
    if prefix.is_empty() {
        let sql = format!(
            "SELECT path, size, mtime_ns, ino, racy FROM files \
             WHERE location_id = ?1 AND {digest} AND size > 0 ORDER BY path"
        );
        let mut st = conn.prepare(&sql)?;
        let rows = st.query_map([loc], candidate)?;
        for row in rows {
            visit(row?)?;
        }
    } else {
        let sql = format!(
            "SELECT path, size, mtime_ns, ino, racy FROM files \
             WHERE location_id = ?1 AND {digest} AND size > 0 \
             AND path >= ?2 AND path < ?3 ORDER BY path"
        );
        let lower = format!("{prefix}/");
        let upper = format!("{prefix}0");
        let mut st = conn.prepare(&sql)?;
        let rows = st.query_map(params![loc, lower, upper], candidate)?;
        for row in rows {
            visit(row?)?;
        }
    }
    Ok(())
}

fn candidate(r: &rusqlite::Row<'_>) -> rusqlite::Result<Candidate> {
    Ok(Candidate {
        path: r.get(0)?,
        size: r.get(1)?,
        mtime_ns: r.get(2)?,
        ino: r.get(3)?,
        racy: r.get(4)?,
    })
}

/// Whether another indexed row anywhere has `size`. The secondary
/// `files_size` index of a WITHOUT ROWID table carries the primary key, so
/// this is a covering probe of one size, never a global duplicate-size scan.
const SIZE_COLLISION_SQL: &str = "SELECT EXISTS(\
    SELECT 1 FROM files x INDEXED BY files_size \
    JOIN locations l ON l.id = x.location_id \
    WHERE x.size = ?1 AND (x.location_id <> ?2 OR x.path <> ?3) \
    AND (x.coordinate_version <> 0 \
         OR (l.host NOT LIKE 'ssh://%' AND l.host NOT LIKE 'adb://%')) LIMIT 1\
)";

/// Local rows of one exact size that still need a sample. The size lookup is
/// the bounded global duplicate probe: rows of other sizes are never visited,
/// while same-size rows outside the scan root are exactly the collision
/// counterparts that may need content evidence.
const LOCAL_SIZE_ROWS_SQL: &str = concat!(
    "SELECT l.id, l.uuid, l.root, l.ino_stable, f.path, f.size, f.mtime_ns, f.ino ",
    "FROM files f INDEXED BY files_size ",
    "JOIN locations l ON l.id = f.location_id ",
    "WHERE f.size = ?1 AND f.sample IS NULL ",
    "AND l.host NOT LIKE 'ssh://%' AND l.host NOT LIKE 'adb://%' "
);

/// Same-location remote rows of one exact size that still need a host-side
/// digest. `files_size` covers `(size, location_id, path)` in this WITHOUT
/// ROWID table, so rows of other sizes and other locations are never visited.
const REMOTE_SIZE_ROWS_SQL: &str = concat!(
    "SELECT path, size, mtime_ns, dev, ino FROM files INDEXED BY files_size ",
    "WHERE size = ?1 AND location_id = ?2 ",
    "AND full IS NULL AND sample IS NULL AND coordinate_version <> 0"
);

fn size_collides(conn: &Connection, loc: i64, path: &str, size: i64) -> rusqlite::Result<bool> {
    conn.query_row(SIZE_COLLISION_SQL, params![size, loc, path], |r| r.get(0))
}

/// Now, in nanoseconds since the Unix epoch.
pub(crate) fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// Whether filesystem type `fstype` keeps a file's inode number. The Linux
/// exFAT and FAT drivers assign `iunique()` numbers to every in-core inode
/// (`fs/exfat/inode.c` `exfat_build_inode`, `fs/fat/inode.c`
/// `fat_build_inode`): a file gets a new number after a remount or after
/// its inode was evicted from the cache. On such a location the index
/// stores inode 0 and compares `(size, mtime)` only.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn inode_numbers_stable(fstype: &str) -> bool {
    !matches!(fstype, "exfat" | "vfat" | "msdos")
}

/// Role of a location in later copy policies: which copy to keep
/// (`master`), which copies are expendable (`scratch`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Normal,
    Master,
    Scratch,
}

impl Role {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Role::Normal => "normal",
            Role::Master => "master",
            Role::Scratch => "scratch",
        }
    }

    pub(crate) fn parse(s: &str) -> Role {
        match s {
            "master" => Role::Master,
            "scratch" => Role::Scratch,
            _ => Role::Normal,
        }
    }
}

/// The persistent index: an open SQLite database.
pub struct Index {
    pub(crate) conn: Connection,
}

/// What one [`index_scan`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ScanSummary {
    /// The location (volume) the scanned folder belongs to.
    pub uuid: String,
    /// That volume's mountpoint.
    pub root: PathBuf,
    /// Files the walk met (and indexed).
    pub seen: u64,
    /// Of those, not in the index before.
    pub new: u64,
    /// Of those, indexed with another size, time or inode (inode not
    /// compared on exFAT/FAT locations), or with metadata too coarse to
    /// prove that the old digest still applies: hashes reset.
    pub changed: u64,
    /// Of those, proven unchanged: not read, only marked seen.
    pub unchanged: u64,
    /// Of those, unchanged by `stat` but racy at the last scan (time too
    /// close to it to trust): hashes reset and re-read like a changed file,
    /// counted here — not as `changed`, since `stat` observed no change.
    #[serde(default)]
    pub racy_rechecked: u64,
    /// Of `racy_rechecked`: re-read after the walk and found with other
    /// bytes (a sample before and after that differ) — a change `stat`
    /// could not see. Racy rows are sampled whatever their size; a row
    /// gone or changed again before its ends could be read is not judged.
    #[serde(default)]
    pub racy_changed: u64,
    /// The scan read what changed from a filesystem's own record instead
    /// of walking the tree (`zfs diff since <snapshot>: N changes`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delta: Option<String>,
    /// Why a requested delta (`--zfs-diff`) was not used, or why the next
    /// scan cannot use one: the tree was walked instead.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delta_note: Option<String>,
    /// Rows dropped because their file is gone (index rows only).
    pub vanished: u64,
    /// Files whose two ends were read because their size collides, or
    /// because they are racy (written within 2 s of the scan).
    pub sampled: u64,
    /// Entries not indexed: unreadable, a path that is not UTF-8, or on
    /// another device than the scanned folder.
    pub skipped: u64,
    /// A bounded sample of the skipped paths — enough to point a report at
    /// what coverage was missed, never a whole tree of names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_paths: Vec<String>,
    /// The walk covered the whole subtree. Vanished rows are only dropped
    /// after a complete walk: unreadable or cut-off is not gone.
    pub complete: bool,
    /// Remote locations: files hashed whole on the remote host.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hashed: Option<u64>,
    /// Remote locations: the digest algorithm the host offers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algo: Option<String>,
    /// Remote locations: `agent` or `shell` (see [`crate::remote::Transport`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    /// Remote locations: why the agent was asked for (`--agent auto`) but
    /// not used — the shell tier ran instead. Never silent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_note: Option<String>,
}

/// What [`index_remote_unless_covered`] did: the target's volume and scan
/// scope were already in the persistent index, or the remote scan ran now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RemoteIndexOutcome {
    /// The exact folder, or a folder inside a recorded scan root of the same
    /// remote filesystem, is already indexed. No file is re-read.
    AlreadyCovered {
        /// The location (volume) covering the target.
        uuid: String,
    },
    /// The target was not covered; this scan indexed it.
    Indexed(Box<ScanSummary>),
}

/// [`Index::find_files`] page size when the caller names none.
pub const FIND_DEFAULT_LIMIT: usize = 200;
/// The largest page [`Index::find_files`] callers may ask for.
pub const FIND_MAX_LIMIT: usize = 1000;

/// One indexed file found by [`Index::find_files`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FoundFile {
    /// Full path: the location's `root` joined with the indexed relative path.
    pub path: PathBuf,
    pub location_uuid: String,
    pub host: String,
    pub root: PathBuf,
    pub size: u64,
    /// Whether a full-content hash is stored for the file.
    pub hashed: bool,
}

/// One location as `diskghost index status` reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocationStatus {
    pub uuid: String,
    pub host: String,
    pub role: Role,
    /// Last known mountpoint.
    pub root: PathBuf,
    /// Reachable now: the mountpoint holds this very volume.
    pub online: bool,
    /// Indexed files and their bytes — kept while the volume is away.
    pub files: u64,
    pub bytes: u64,
    /// Unix seconds of the last scan.
    pub last_seen: i64,
    /// Folders `index add` was given on this volume (absolute, under the
    /// current `root`): apply quarantines into the longest one covering
    /// a file. A root whose folder was later removed may stay listed.
    pub roots: Vec<PathBuf>,
}

pub(crate) fn db_err(e: rusqlite::Error) -> io::Error {
    io::Error::other(e)
}

/// How long a statement waits for a lock another process holds.
const BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Whether `e` is the index being locked by another writer (SQLite BUSY or
/// LOCKED) — as opposed to any other failure.
pub fn is_busy(e: &io::Error) -> bool {
    e.get_ref()
        .and_then(|inner| inner.downcast_ref::<rusqlite::Error>())
        .is_some_and(|re| {
            matches!(
                re,
                rusqlite::Error::SqliteFailure(f, _)
                    if matches!(
                        f.code,
                        rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                    )
            )
        })
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// SQLite integers are signed 64-bit: device and inode numbers are stored by
/// bit pattern, so every `u64` round-trips.
pub(crate) fn to_sql(v: u64) -> i64 {
    v as i64
}

impl Index {
    /// Open the index at `path`, creating it (and migrating an older one).
    pub fn open(path: &Path) -> io::Result<Index> {
        Index::open_with_busy_timeout(path, BUSY_TIMEOUT)
    }

    /// [`Index::open`] waiting `busy` (instead of 10 s) for a lock another
    /// process holds before giving up with an error [`is_busy`] recognises.
    pub fn open_with_busy_timeout(path: &Path, busy: std::time::Duration) -> io::Result<Index> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        let conn = Connection::open(path).map_err(db_err)?;
        Index::init(conn, busy)
    }

    fn init(mut conn: Connection, busy: std::time::Duration) -> io::Result<Index> {
        conn.busy_timeout(busy).map_err(db_err)?;
        // `journal_mode` answers with the mode it set: read, don't execute.
        let _: String = conn
            .query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))
            .map_err(db_err)?;
        // Per connection, not stored: without it `forget` would not cascade.
        conn.pragma_update(None, "foreign_keys", true)
            .map_err(db_err)?;
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(db_err)?;
        if version > SCHEMA_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "index schema version {version} is newer than this diskghost \
                     understands ({SCHEMA_VERSION}); upgrade diskghost"
                ),
            ));
        }
        let from = usize::try_from(version).unwrap_or(0);
        if from < MIGRATIONS.len() {
            let tx = conn.transaction().map_err(db_err)?;
            for sql in &MIGRATIONS[from..] {
                tx.execute_batch(sql).map_err(db_err)?;
            }
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)
                .map_err(db_err)?;
            tx.execute(
                "UPDATE meta SET value = ?1 WHERE key = 'schema_version'",
                [SCHEMA_VERSION],
            )
            .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
        }
        Ok(Index { conn })
    }

    /// Every location with its file count and bytes, and whether it is
    /// reachable *now*. Read-only: an offline location keeps all its rows.
    pub fn status(&self) -> io::Result<Vec<LocationStatus>> {
        self.status_with(&Probe::REAL)
    }

    /// [`Index::status`] without asking any remote host: `online` is `false`
    /// for every `ssh://` location because it was *not checked* (an ssh
    /// round trip, up to the connect timeout per unreachable host). Local
    /// locations are probed as usual.
    pub fn status_without_remote_probe(&self) -> io::Result<Vec<LocationStatus>> {
        self.status_with(&Probe {
            remote_online: &|_, _, _, _, _| false,
            ..Probe::REAL
        })
    }

    /// Whether this process could take the index's write lock right now:
    /// takes it and releases it again at once, changing nothing. Fails with
    /// an [`is_busy`] error when another process holds it for longer than
    /// the busy timeout.
    pub fn probe_write_lock(&self) -> io::Result<()> {
        self.conn
            .execute_batch("BEGIN IMMEDIATE; ROLLBACK;")
            .map_err(db_err)
    }

    /// [`Index::status`] asking `probe` whether a location is reachable.
    pub(crate) fn status_with(&self, probe: &Probe) -> io::Result<Vec<LocationStatus>> {
        let mut st = self
            .conn
            .prepare(
                "SELECT l.uuid, l.host, l.role, l.root, l.last_seen, \
                        COUNT(f.path), COALESCE(SUM(f.size), 0), l.id, l.transport \
                 FROM locations l LEFT JOIN files f ON f.location_id = l.id \
                 GROUP BY l.id ORDER BY l.root, l.uuid",
            )
            .map_err(db_err)?;
        let rows = st
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, String>(8)?,
                ))
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (uuid, host, role, root, last_seen, files, bytes, id, transport) =
                row.map_err(db_err)?;
            let root = PathBuf::from(root);
            let scan_roots = scan_roots(&self.conn, id)?;
            let roots = scan_roots.iter().map(|rel| under(&root, rel)).collect();
            let online = if crate::remote::is_remote_host(&host) {
                root.to_str().is_some_and(|r| {
                    (probe.remote_online)(&host, r, &scan_roots, &uuid, &transport)
                })
            } else {
                (probe.online)(&root, &uuid)
            };
            out.push(LocationStatus {
                online,
                uuid,
                host,
                role: Role::parse(&role),
                root,
                files: files.max(0) as u64,
                bytes: bytes.max(0) as u64,
                last_seen,
                roots,
            });
        }
        Ok(out)
    }

    /// Drop a location and all its rows from the index. Files on disk are
    /// not touched. `false` when no such location exists.
    pub fn forget(&self, uuid: &str) -> io::Result<bool> {
        let n = self
            .conn
            .execute("DELETE FROM locations WHERE uuid = ?1", [uuid])
            .map_err(db_err)?;
        Ok(n > 0)
    }

    /// Search the indexed paths. `pattern` is a plain substring (no glob, no
    /// regex), matched ASCII-case-insensitively against the full path
    /// (`root/relative`) with SQL `LIKE` — `%`, `_` and `\` in it are
    /// literal. `location`, when given, restricts to the location with that
    /// uuid or to full paths at or under that folder (`/data` covers
    /// `/data/x`, never `/database`). Ordered by location, then path, so
    /// `limit`/`offset` paging is stable. Read-only; offline locations are
    /// searched too. Callers cap `limit` at [`FIND_MAX_LIMIT`].
    pub fn find_files(
        &self,
        pattern: &str,
        location: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> io::Result<Vec<FoundFile>> {
        fn like_escape(s: &str) -> String {
            let mut o = String::with_capacity(s.len());
            for c in s.chars() {
                if matches!(c, '%' | '_' | '\\') {
                    o.push('\\');
                }
                o.push(c);
            }
            o
        }
        const FULL: &str = "(rtrim(l.root, '/') || '/' || f.path)";
        let contains = format!("%{}%", like_escape(pattern));
        // A folder restriction: the folder itself or anything below it.
        let (uuid, folder, below) = match location {
            Some(l) => {
                let f = l.trim_end_matches('/');
                (
                    l.to_string(),
                    f.to_string(),
                    format!("{}/%", like_escape(f)),
                )
            }
            None => (String::new(), String::new(), String::new()),
        };
        let sql = format!(
            "SELECT l.uuid, l.host, l.root, f.path, f.size, f.full IS NOT NULL \
             FROM files f JOIN locations l ON l.id = f.location_id \
             WHERE {FULL} LIKE ?1 ESCAPE '\\' \
               AND (?2 = 0 OR l.uuid = ?3 OR {FULL} = ?7 OR {FULL} LIKE ?4 ESCAPE '\\') \
             ORDER BY l.uuid, f.path LIMIT ?5 OFFSET ?6"
        );
        let mut st = self.conn.prepare_cached(&sql).map_err(db_err)?;
        let rows = st
            .query_map(
                params![
                    contains,
                    i64::from(location.is_some()),
                    uuid,
                    below,
                    i64::try_from(limit).unwrap_or(i64::MAX),
                    i64::try_from(offset).unwrap_or(i64::MAX),
                    folder,
                ],
                |r| {
                    let root = PathBuf::from(r.get::<_, String>(2)?);
                    let rel: String = r.get(3)?;
                    Ok(FoundFile {
                        location_uuid: r.get(0)?,
                        host: r.get(1)?,
                        path: under(&root, &rel),
                        root,
                        size: r.get::<_, i64>(4)?.max(0) as u64,
                        hashed: r.get(5)?,
                    })
                },
            )
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// Set only a location's role (host and rows untouched).
    pub fn set_role(&self, uuid: &str, role: Role) -> io::Result<()> {
        let n = self
            .conn
            .execute(
                "UPDATE locations SET role = ?2 WHERE uuid = ?1",
                params![uuid, role.as_str()],
            )
            .map_err(db_err)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no location {uuid} in the index"),
            ));
        }
        Ok(())
    }

    /// Set a location's host (stored verbatim) and, when given, its role.
    pub fn configure(&self, uuid: &str, role: Option<Role>, host: &str) -> io::Result<()> {
        validate_host(host).map_err(|e| io::Error::new(io::ErrorKind::Unsupported, e))?;
        let n = self
            .conn
            .execute(
                "UPDATE locations SET host = ?2, role = COALESCE(?3, role) WHERE uuid = ?1",
                params![uuid, host, role.map(Role::as_str)],
            )
            .map_err(db_err)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no location {uuid} in the index"),
            ));
        }
        Ok(())
    }
}

/// The scan roots of location `id`, relative to its mountpoint ('' = the
/// mountpoint itself), sorted.
pub(crate) fn scan_roots(conn: &Connection, id: i64) -> io::Result<Vec<String>> {
    let mut st = conn
        .prepare_cached("SELECT path FROM scan_roots WHERE location_id = ?1 ORDER BY path")
        .map_err(db_err)?;
    let rows = st.query_map([id], |r| r.get(0)).map_err(db_err)?;
    rows.collect::<Result<_, _>>().map_err(db_err)
}

/// `root` joined with a mountpoint-relative path; '' is `root` itself
/// (`join("")` would add a trailing slash).
pub(crate) fn under(root: &Path, rel: &str) -> PathBuf {
    if rel.is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel)
    }
}

const GVFS_FUSE: &str = "fuse.gvfsd-fuse";

/// Recognize GNOME's default session mount even after it has disappeared.
fn is_session_gvfs(path: &Path) -> bool {
    let Ok(relative) = path.strip_prefix("/run/user") else {
        return false;
    };
    let mut parts = relative.components();
    matches!(parts.next(), Some(std::path::Component::Normal(_)))
        && parts.next().is_some_and(|part| part.as_os_str() == "gvfs")
}

/// A location is online when its mountpoint exists *and* holds the same
/// volume: an unplugged disk usually leaves its empty mountpoint directory
/// behind on the parent filesystem, so existence alone proves nothing.
fn is_online(root: &Path, uuid: &str) -> bool {
    !is_session_gvfs(root)
        && root.is_dir()
        && volume(root)
            .is_ok_and(|v| v.fstype != GVFS_FUSE && v.key == uuid && v.mount_point == root)
}

/// Hosts a location may live on: this machine (`local`, `localhost`) or a
/// remote one reached over ssh or adb (`ssh://host`, `adb://serial`).
pub fn validate_host(host: &str) -> Result<(), String> {
    match host {
        "local" | "localhost" => Ok(()),
        other => match other.split_once("://") {
            Some(("ssh", h)) => crate::remote::validate_remote_host(h),
            Some(("adb", h)) => crate::remote::validate_adb_serial(h),
            _ => Err(format!(
                "host {other:?}: a remote location is given as an ssh://host/path \
                 or adb://serial/path folder, not with --host"
            )),
        },
    }
}

/// The index's name for the volume holding `path`: the filesystem UUID when
/// the volume is a block device listed in `/dev/disk/by-uuid`, followed by
/// `:<subtree>` when the mount shows only part of the filesystem (a bind
/// mount, a btrfs subvolume); otherwise `dev:<major>:<minor>`.
///
/// Resolution: `stat(path).st_dev` → the `/proc/self/mountinfo` line of that
/// device whose mountpoint is the longest prefix of `path` → its mount
/// source → the `/dev/disk/by-uuid` link pointing at the same device node.
/// A nested btrfs subvolume (an anonymous `st_dev` mountinfo never lists)
/// belongs to the btrfs mount enclosing it.
///
/// The `dev:` fallback (tmpfs, overlay, ZFS datasets, NFS…) is only as
/// stable as the device number, which may change across reboots.
pub fn volume_uuid(path: &Path) -> io::Result<String> {
    volume(path).map(|v| v.key)
}

/// A volume as named by the index, with the mountpoint paths are relative to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Volume {
    pub(crate) key: String,
    pub(crate) mount_point: PathBuf,
    /// See [`inode_numbers_stable`]; `true` when the type is unknown.
    pub(crate) ino_stable: bool,
    /// The dataset name when the volume is a ZFS filesystem.
    pub(crate) zfs_dataset: Option<String>,
    /// Filesystem type as the mount table names it (`xfs`, `ext4`, …);
    /// empty when unknown.
    pub(crate) fstype: String,
}

/// This process's mount table (empty where there is none).
#[cfg(not(unix))]
fn mount_table() -> Vec<MountEntry> {
    Vec::new()
}

#[cfg(unix)]
fn mount_table() -> Vec<MountEntry> {
    std::fs::read("/proc/self/mountinfo")
        .map(|b| {
            String::from_utf8_lossy(&b)
                .lines()
                .filter_map(crate::walk::parse_mountinfo_entry)
                .collect()
        })
        .unwrap_or_default()
}

/// The mount holding `path`, as [`volume_uuid`] picks it.
#[cfg(unix)]
pub(crate) fn mount_of(path: &Path) -> Option<MountEntry> {
    use std::os::unix::fs::MetadataExt;
    let path = std::fs::canonicalize(path).ok()?;
    let dev = std::fs::metadata(&path).ok()?.dev();
    pick_mount(&mount_table(), dev, &path).cloned()
}

#[cfg(not(unix))]
pub(crate) fn mount_of(_path: &Path) -> Option<MountEntry> {
    None
}

#[cfg(unix)]
fn volume(path: &Path) -> io::Result<Volume> {
    use std::os::unix::fs::MetadataExt;
    let path = std::fs::canonicalize(path)?;
    let dev = std::fs::metadata(&path)?.dev();
    let mounts = mount_table();
    if let Some(v) = resolve_volume(&mounts, dev, &path, &uuid_of_source) {
        return Ok(v);
    }
    // No mount table (not Linux, or a sandbox without /proc): the device
    // number names the volume, and its top is where the device changes.
    let mut top = path.as_path();
    while let Some(parent) = top.parent() {
        match std::fs::metadata(parent) {
            Ok(m) if m.dev() == dev => top = parent,
            _ => break,
        }
    }
    Ok(Volume {
        key: dev_key(dev_major(dev), dev_minor(dev)),
        mount_point: top.to_path_buf(),
        ino_stable: true,
        zfs_dataset: None,
        fstype: String::new(),
    })
}

#[cfg(not(unix))]
fn volume(path: &Path) -> io::Result<Volume> {
    let _ = path;
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "the persistent index needs a Unix volume table",
    ))
}

#[cfg(any(unix, test))]
fn dev_key(major: u64, minor: u64) -> String {
    format!("dev:{major}:{minor}")
}

/// glibc's `major()` (inverse of [`crate::walk::makedev`]).
#[cfg(unix)]
fn dev_major(dev: u64) -> u64 {
    ((dev >> 8) & 0x0000_0fff) | ((dev >> 32) & 0xffff_f000)
}

/// glibc's `minor()`.
#[cfg(unix)]
fn dev_minor(dev: u64) -> u64 {
    (dev & 0x0000_00ff) | ((dev >> 12) & 0xffff_ff00)
}

/// The pure half of [`volume_uuid`]: pick the mount of `path` (canonical)
/// on device `dev` among `mounts`, and name it, asking `uuid_of` for the
/// filesystem UUID of a mount source. `None` when no mount fits.
#[cfg(any(unix, test))]
fn resolve_volume(
    mounts: &[MountEntry],
    dev: u64,
    path: &Path,
    uuid_of: &dyn Fn(&str) -> Option<String>,
) -> Option<Volume> {
    let m = pick_mount(mounts, dev, path)?;
    let key = match uuid_of(&m.source) {
        Some(uuid) if m.root == "/" => uuid,
        Some(uuid) => format!("{uuid}:{}", m.root),
        None => dev_key(m.major, m.minor),
    };
    Some(Volume {
        key,
        mount_point: m.mount_point.clone(),
        ino_stable: inode_numbers_stable(&m.fstype),
        zfs_dataset: (m.fstype == "zfs").then(|| m.source.clone()),
        fstype: m.fstype.clone(),
    })
}

/// The mount of `path` (canonical) on device `dev` among `mounts`.
#[cfg(any(unix, test))]
fn pick_mount<'m>(mounts: &'m [MountEntry], dev: u64, path: &Path) -> Option<&'m MountEntry> {
    // Longest mountpoint that is a prefix of `path`; later lines win ties
    // (a later mount covers an earlier one on the same directory).
    let longest = |pred: &dyn Fn(&MountEntry) -> bool| {
        let mut best: Option<&MountEntry> = None;
        for m in mounts
            .iter()
            .filter(|m| pred(m) && path.starts_with(&m.mount_point))
        {
            if best
                .is_none_or(|b| m.mount_point.as_os_str().len() >= b.mount_point.as_os_str().len())
            {
                best = Some(m);
            }
        }
        best
    };
    longest(&|m| m.dev == dev).or_else(|| {
        // A nested btrfs subvolume has its own anonymous st_dev that no
        // mountinfo line carries; it is part of the enclosing btrfs mount.
        longest(&|_| true).filter(|m| m.fstype == "btrfs")
    })
}

/// Filesystem UUID of a mount source such as `/dev/sda1` or
/// `/dev/mapper/root`: the `/dev/disk/by-uuid` entry resolving to the same
/// device node. Pseudo sources (`tmpfs`, `overlay`, `pool/dataset`) have none.
#[cfg(unix)]
fn uuid_of_source(source: &str) -> Option<String> {
    if !source.starts_with("/dev/") {
        return None;
    }
    let node = std::fs::canonicalize(source).ok()?;
    std::fs::read_dir("/dev/disk/by-uuid")
        .ok()?
        .filter_map(Result::ok)
        .find(|e| std::fs::canonicalize(e.path()).is_ok_and(|t| t == node))
        .and_then(|e| e.file_name().into_string().ok())
}

/// Whether `path` sits on a copy-on-write filesystem (btrfs, ZFS, XFS with
/// reflinks, bcachefs) or on overlayfs, where two "copies" may already share
/// their blocks — so deleting one may free nothing. `false` when unknown.
pub fn is_cow_fs(path: &Path) -> bool {
    statfs_magic(path).is_some_and(is_cow_magic)
}

#[cfg(target_os = "linux")]
pub(crate) fn statfs_magic(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut buf = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `c` is a valid NUL-terminated path; `buf` is written by the
    // kernel on success and only read then.
    let rc = unsafe { libc::statfs(c.as_ptr(), buf.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    // SAFETY: statfs returned 0, so the struct is initialised.
    let st = unsafe { buf.assume_init() };
    // `f_type` is signed on some targets: keep the low 32 bits the magic uses.
    #[allow(clippy::unnecessary_cast)]
    Some((st.f_type as u64) & 0xffff_ffff)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn statfs_magic(_path: &Path) -> Option<u64> {
    None
}

/// `statfs.f_type` magics of copy-on-write (and overlay) filesystems.
fn is_cow_magic(f_type: u64) -> bool {
    matches!(
        f_type,
        0x9123_683e // btrfs
            | 0x2fc1_2fc1 // zfs
            | 0x5846_5342 // xfs (reflink-capable)
            | 0xca45_1a4e // bcachefs
            | 0x794c_7630 // overlayfs
    )
}

/// Index the files under `root` (a folder on one volume): record new and
/// changed files, mark unchanged ones seen without reading them, drop rows of
/// files that vanished from the walked subtree, then read the two ends of
/// every indexed file whose size collides with another indexed file.
///
/// A file whose (size, mtime_ns, inode) matches its row is never re-read.
/// The walk stays on `root`'s filesystem (a location is one volume) and
/// reuses the shared walker with its remote/FUSE guards.
pub fn index_scan(
    idx: &Index,
    root: &Path,
    opts: &Options,
    progress: &Progress,
) -> io::Result<ScanSummary> {
    // An sshfs folder is refused before anything is written: the same
    // folder as ssh://host/path is listed by the host itself.
    if !opts.allow_sshfs {
        if let Some(r) = crate::sshfs::sshfs_root(root) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, r));
        }
    }
    scan_with(idx, root, opts, progress, &Probe::REAL)
}

/// Everything the index asks the machine, in one place — the seam tests use
/// to give two folders of one disk two volume identities, take a volume
/// offline, or pretend a disk spins.
pub(crate) struct Probe<'a> {
    /// The volume holding a folder (see [`volume_uuid`]).
    pub(crate) volume: &'a dyn Fn(&Path) -> io::Result<Volume>,
    /// Whether a location (last known root, uuid) is reachable now.
    pub(crate) online: &'a dyn Fn(&Path, &str) -> bool,
    /// Whether a volume's root sits on a copy-on-write filesystem.
    pub(crate) cow: &'a dyn Fn(&Path) -> bool,
    /// Whether a volume's root sits on a spinning disk.
    pub(crate) rotational: &'a dyn Fn(&Path) -> bool,
    /// Told every file whose content is read.
    pub(crate) on_read: &'a (dyn Fn(&Path) + Sync),
    /// Whether a remote location (`host` column, location root, scan roots
    /// relative to that root, uuid, scan transport) is reachable now.
    pub(crate) remote_online: &'a RemoteOnlineFn<'a>,
    /// Runs `zfs` with these arguments (the ZFS delta only).
    pub(crate) zfs: &'a dyn Fn(&[String]) -> io::Result<String>,
    /// Link count of a file inside a snapshot (`<mnt>/.zfs/snapshot/…`).
    pub(crate) snap_nlink: &'a dyn Fn(&Path) -> io::Result<u64>,
    /// Whether this process has CAP_SYS_ADMIN (XFS BULKSTAT needs it).
    pub(crate) cap_sys_admin: &'a dyn Fn() -> bool,
    /// The inodes of the XFS filesystem mounted at a path that `keep`
    /// accepts, from BULKSTAT (see [`crate::xfs`]).
    pub(crate) bulkstat: &'a BulkstatFn<'a>,
    /// This process's mount table (empty where there is none).
    pub(crate) mounts: &'a dyn Fn() -> Vec<MountEntry>,
    /// The btrfs subvolume holding a path (no privilege needed).
    pub(crate) btrfs_subvol: &'a dyn Fn(&Path) -> io::Result<crate::btrfs::Subvol>,
    /// Inodes of the subvolume holding a path changed after a generation
    /// (tree search; CAP_SYS_ADMIN).
    pub(crate) btrfs_changed: &'a ChangedFn<'a>,
}

/// [`Probe::remote_online`].
pub(crate) type RemoteOnlineFn<'a> = dyn Fn(&str, &str, &[String], &str, &str) -> bool + 'a;

/// [`Probe::btrfs_changed`].
pub(crate) type ChangedFn<'a> =
    dyn Fn(&Path, u64) -> io::Result<HashMap<u64, crate::xfs::InodeInfo>> + 'a;

/// [`Probe::bulkstat`].
pub(crate) type BulkstatFn<'a> = dyn Fn(
        &Path,
        &dyn Fn(&crate::xfs::InodeInfo) -> bool,
    ) -> io::Result<HashMap<u64, crate::xfs::InodeInfo>>
    + 'a;

fn no_read(_: &Path) {}

impl Probe<'static> {
    /// The machine itself.
    pub(crate) const REAL: Probe<'static> = Probe {
        volume: &volume,
        online: &is_online,
        cow: &is_cow_fs,
        rotational: &crate::rotational::is_rotational,
        on_read: &no_read,
        remote_online: &crate::remote::ssh_online_transport_scan_roots,
        zfs: &crate::zfs::run_zfs,
        snap_nlink: &snap_nlink,
        cap_sys_admin: &crate::xfs::has_cap_sys_admin,
        bulkstat: &crate::xfs::bulkstat,
        mounts: &mount_table,
        btrfs_subvol: &crate::btrfs::subvol,
        btrfs_changed: &crate::btrfs::changed_since,
    };
}

/// A file as `stat` sees it, in the index's terms.
#[derive(Clone, Debug)]
pub(crate) struct Stat {
    pub(crate) size: u64,
    pub(crate) mtime_ns: u64,
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    /// Inode change time (ns since the epoch); `None` where unknown.
    pub(crate) ctime_ns: Option<u64>,
}

#[cfg(unix)]
pub(crate) fn stat_of(meta: &std::fs::Metadata) -> Stat {
    use std::os::unix::fs::MetadataExt;
    Stat {
        size: meta.len(),
        mtime_ns: crate::walk::modified_ns(meta),
        dev: meta.dev(),
        ino: meta.ino(),
        ctime_ns: u64::try_from(meta.ctime())
            .ok()
            .and_then(|s| s.checked_mul(1_000_000_000))
            .and_then(|s| s.checked_add(u64::try_from(meta.ctime_nsec()).ok()?)),
    }
}

#[cfg(not(unix))]
pub(crate) fn stat_of(meta: &std::fs::Metadata) -> Stat {
    Stat {
        size: meta.len(),
        mtime_ns: crate::walk::modified_ns(meta),
        dev: 0,
        ino: 0,
        ctime_ns: None,
    }
}

/// [`index_scan`] with `on_read` called for every file whose content is
/// read — the seam that lets tests prove what is (not) re-read.
#[cfg(all(test, unix))]
fn scan_observed(
    idx: &Index,
    root: &Path,
    opts: &Options,
    progress: &Progress,
    on_read: &(dyn Fn(&Path) + Sync),
) -> io::Result<ScanSummary> {
    let probe = Probe {
        on_read,
        ..Probe::REAL
    };
    scan_with(idx, root, opts, progress, &probe)
}

/// Index a remote folder `ssh://host/path` or `adb://serial/path` (see [`crate::remote`]):
/// the host enumerates and hashes its own files; no content is copied.
pub fn index_remote(
    idx: &Index,
    url: &str,
    mode: crate::remote::AgentMode,
    progress: &Progress,
) -> io::Result<ScanSummary> {
    // The binary is read only when it may be uploaded.
    let bin = match mode {
        crate::remote::AgentMode::Auto => crate::remote::AgentBinary::current(),
        crate::remote::AgentMode::Never => None,
    };
    index_remote_using(idx, url, mode, bin.as_ref(), progress)
}

/// [`index_remote`] offering `bin` as the agent (`None`: the shell tier,
/// with a note saying why). Front-ends whose own binary cannot serve the
/// agent protocol (the GUI) pass their CLI sidecar here instead of accepting
/// the shell fallback `AgentBinary::current()` would produce.
pub fn index_remote_using(
    idx: &Index,
    url: &str,
    mode: crate::remote::AgentMode,
    bin: Option<&crate::remote::AgentBinary>,
    progress: &Progress,
) -> io::Result<ScanSummary> {
    let x = crate::remote::RealExec::for_url(url)?;
    remote_scan_with(idx, url, &x, mode, bin, progress)
}

/// Index a remote folder only when the persistent index does not already
/// cover it. Coverage is decided on the remote filesystem identity and the
/// canonical mountpoint-relative scan roots — never by lexical path prefix
/// alone, which would wrongly cross a nested mount (`find -xdev` does not).
/// An exact recorded scan root remains usable when the transport cannot be
/// reached, so its stale/offline copies still participate in the estate-wide
/// report. A reachable host is still resolved first; anything needing
/// canonicalization or a descendant check requires that resolution.
pub fn index_remote_unless_covered(
    idx: &Index,
    url: &str,
    mode: crate::remote::AgentMode,
    progress: &Progress,
) -> io::Result<RemoteIndexOutcome> {
    // The binary is read only when it may be uploaded.
    let bin = match mode {
        crate::remote::AgentMode::Auto => crate::remote::AgentBinary::current(),
        crate::remote::AgentMode::Never => None,
    };
    index_remote_using_unless_covered(idx, url, mode, bin.as_ref(), progress)
}

/// [`index_remote_unless_covered`] offering `bin` as the agent, mirroring
/// [`index_remote_using`] for front-ends that ship the CLI as a sidecar.
pub fn index_remote_using_unless_covered(
    idx: &Index,
    url: &str,
    mode: crate::remote::AgentMode,
    bin: Option<&crate::remote::AgentBinary>,
    progress: &Progress,
) -> io::Result<RemoteIndexOutcome> {
    // `adb connect` happens already while constructing the executor. When
    // that transport cannot be reached, an exact recorded scan root is still
    // enough to use its indexed evidence; any other error remains fatal.
    let x = match crate::remote::RealExec::for_url(url) {
        Ok(x) => x,
        Err(e) if remote_transport_unreachable(&e) => {
            if let Some(uuid) = exact_remote_scan_root(idx, url)? {
                return Ok(RemoteIndexOutcome::AlreadyCovered { uuid });
            }
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    remote_scan_unless_covered_with(idx, url, &x, mode, bin, progress)
}

/// The location uuid, volume root and scan-root prefix that indexing a
/// resolved remote root records. Keeping this in one place is what makes the
/// coverage question answer the same filesystem boundary as the scan itself.
fn remote_volume_parts(
    scheme: &str,
    host: &str,
    rr: &crate::remote::RemoteRoot,
) -> (String, String, String) {
    match (
        crate::remote::filesystem_namespace(rr),
        (&rr.fsid, &rr.mount),
    ) {
        (Some((id, namespace)), (Some(_), Some(mount))) => {
            // resolve_root checked that `mount` is a path prefix of root.
            let prefix = rr
                .root
                .strip_prefix(mount.as_str())
                .unwrap_or("")
                .trim_start_matches('/')
                .to_string();
            // Scanning an extra namespace is safe, whereas sharing scan
            // roots across one can silently omit duplicates and drop rows
            // as wrongly vanished.
            let uuid = match namespace {
                None => format!("{scheme}://{host}/{id}"),
                Some(ns) => format!("{scheme}://{host}/{id}@{ns}"),
            };
            (uuid, mount.clone(), prefix)
        }
        _ => (
            format!("{scheme}://{host}:{}", rr.root),
            rr.root.clone(),
            String::new(),
        ),
    }
}

/// The mountpoint-relative prefix of a filesystem-identity boundary inside
/// `new_root`. The boundary is discovered from statfs identity, not inferred
/// from a previous mountpoint: rows are rewritten only when the current mount
/// proves that they were written relative to an inner st_dev/statfs boundary
/// (the released GNU-stat btrfs subvolume case).
fn remote_coordinate_rebase_prefix(
    boundary_root: &str,
    new_root: &str,
) -> io::Result<Option<String>> {
    if boundary_root == new_root {
        return Ok(None);
    }
    let ancestor = if new_root == "/" {
        "/".to_string()
    } else {
        format!("{new_root}/")
    };
    let Some(prefix) = boundary_root.strip_prefix(&ancestor) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "remote filesystem boundary {boundary_root:?} is outside its mount root {new_root:?}"
            ),
        ));
    };
    if prefix.is_empty() {
        return Ok(None);
    }
    Ok(Some(prefix.to_string()))
}

/// Scan roots with their coordinate provenance generation.
fn scan_root_rows(conn: &Connection, id: i64) -> io::Result<Vec<(String, i64)>> {
    let mut st = conn
        .prepare_cached(
            "SELECT path, coordinate_version FROM scan_roots WHERE location_id = ?1 ORDER BY path",
        )
        .map_err(db_err)?;
    let rows = st
        .query_map([id], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(db_err)?;
    rows.collect::<Result<_, _>>().map_err(db_err)
}

/// Whether this location still has scan roots or file rows whose coordinate
/// generation mountinfo-aware code has not proved.
fn location_has_unknown_coordinates(conn: &Connection, loc: i64) -> io::Result<bool> {
    let unknown_root: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM scan_roots \
             WHERE location_id = ?1 AND coordinate_version = 0)",
            [loc],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    let unknown_file: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM files \
             WHERE location_id = ?1 AND coordinate_version = 0)",
            [loc],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    Ok(unknown_root || unknown_file)
}

/// The evidence live metadata gives about a row written before mountinfo-aware
/// remote resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CoordinateEvidence {
    /// Live metadata matches the mountpoint-relative interpretation.
    Correct,
    /// Live metadata matches the false btrfs-boundary interpretation.
    Legacy,
    /// Neither interpretation is proven. The row must stay unknown and inert:
    /// scan generations and scan-root text can explain a row, but they cannot
    /// prove that the file is still present at either coordinate today.
    Unproven,
}

#[derive(Debug)]
struct FileCoordinateRepair {
    sample: CoordinateSample,
    evidence: CoordinateEvidence,
}

#[derive(Debug)]
struct CoordinateRepairPlan {
    prefix: String,
    files: Vec<FileCoordinateRepair>,
}

#[derive(Debug, Clone)]
struct CoordinateSample {
    path: String,
    size: i64,
    mtime_ns: i64,
    ino: i64,
}

/// Every unknown-generation file row of a location. Rows are the exact
/// provenance evidence left by a pre-mountinfo database: their recorded size,
/// mtime and inode can be compared with live coordinate interpretations.
/// Device numbers are deliberately absent: they are not stable across mounts
/// and prove nothing here.
fn unknown_coordinate_files(conn: &Connection, loc: i64) -> io::Result<Vec<CoordinateSample>> {
    let mut st = conn
        .prepare_cached(
            "SELECT path, size, mtime_ns, ino FROM files \
             WHERE location_id = ?1 AND coordinate_version = 0 ORDER BY path",
        )
        .map_err(db_err)?;
    let rows = st
        .query_map([loc], |r| {
            Ok(CoordinateSample {
                path: r.get(0)?,
                size: r.get(1)?,
                mtime_ns: r.get(2)?,
                ino: r.get(3)?,
            })
        })
        .map_err(db_err)?;
    rows.collect::<Result<_, _>>().map_err(db_err)
}

fn recorded_mtime_ns(sample: &CoordinateSample) -> u64 {
    sample.mtime_ns.max(0) as u64
}

/// Whether live remote metadata is exactly the same file state an old index
/// row recorded. Inode zero is no identity at all and never counts as proof.
/// The mtime must be exact nanoseconds too: whole-second shell stat evidence
/// cannot distinguish a same-second rewrite and is therefore not positive
/// coordinate proof, even when size and inode match.
fn coordinate_stat_evidence(sample: &CoordinateSample, st: crate::remote::RemotePathStat) -> bool {
    sample.ino != 0
        && sample.size >= 0
        && st.metadata_valid
        && st.is_file
        && st.mtime_exact
        && st.size == sample.size as u64
        && st.ino == sample.ino as u64
        && st.mtime_ns == recorded_mtime_ns(sample)
}

/// The same evidence from a file of the just-finished listing. The listing
/// has nanosecond mtimes and costs no extra remote round trip.
fn coordinate_listing_evidence(sample: &CoordinateSample, f: &crate::remote::RemoteFile) -> bool {
    sample.ino != 0
        && sample.size >= 0
        && f.size == sample.size as u64
        && f.ino == sample.ino as u64
        && f.mtime_ns == recorded_mtime_ns(sample)
}

fn coordinate_evidence(correct: bool, legacy: bool) -> CoordinateEvidence {
    match (correct, legacy) {
        (true, false) => CoordinateEvidence::Correct,
        (false, true) => CoordinateEvidence::Legacy,
        _ => CoordinateEvidence::Unproven,
    }
}

fn transformed_coordinate(prefix: &str, path: &str) -> String {
    if path.is_empty() {
        prefix.to_string()
    } else {
        format!("{prefix}/{path}")
    }
}

/// Build an evidence-based repair plan for the one false-boundary coordinate
/// generation. This function performs every network probe before the scan's
/// SQLite write transaction begins. Rows are never rewritten merely because
/// their text is outside or inside a prefix: correct mount-relative rows may
/// legitimately lie outside the boundary, and legacy rows may lexically
/// collide with it. Only exact live metadata classifies a file. Scan
/// generations, scan-root text, absence and stat failure never do: they cannot
/// prove the file's current state, and promoting them would create confirmed
/// phantom duplicate evidence. Unproven rows are therefore left at
/// `coordinate_version = 0` as inert historical evidence for a later exact
/// measurement; unknown scan roots are dropped because coverage without
/// coordinate proof can suppress the scan that would provide that measurement.
fn prepare_remote_coordinate_repair(
    conn: &Connection,
    opened: &crate::remote::Opened<'_>,
    loc: i64,
    boundary_root: &str,
    new_root: &str,
    listing: &[crate::remote::RemoteFile],
    listing_mtimes_exact: bool,
) -> io::Result<Option<CoordinateRepairPlan>> {
    let Some(prefix) = remote_coordinate_rebase_prefix(boundary_root, new_root)? else {
        return Ok(None);
    };
    if !location_has_unknown_coordinates(conn, loc)? {
        return Ok(None);
    }
    let samples = unknown_coordinate_files(conn, loc)?;
    let listed: std::collections::HashMap<&str, &crate::remote::RemoteFile> =
        listing.iter().map(|f| (f.path.as_str(), f)).collect();

    // Exact positive listing evidence needs no network probe. Every other row
    // is probed under both interpretations; alignment of the answer is
    // positional, and shell-unsafe or unreadable candidates yield no proof.
    // There is deliberately no second-chance inheritance after these probes:
    // unknown means unknown, not legacy.
    let mut files = Vec::with_capacity(samples.len());
    let mut probe_paths = Vec::new();
    let mut probe_refs = Vec::new();
    for sample in &samples {
        let correct_coordinate = sample.path.as_str();
        let legacy_coordinate = transformed_coordinate(&prefix, &sample.path);
        let correct_listed = listing_mtimes_exact
            && listed
                .get(correct_coordinate)
                .is_some_and(|f| coordinate_listing_evidence(sample, f));
        let legacy_listed = listing_mtimes_exact
            && listed
                .get(legacy_coordinate.as_str())
                .is_some_and(|f| coordinate_listing_evidence(sample, f));
        let evidence = coordinate_evidence(correct_listed, legacy_listed);
        let file_index = files.len();
        files.push(FileCoordinateRepair {
            sample: sample.clone(),
            evidence,
        });
        if evidence == CoordinateEvidence::Unproven {
            let correct_index = probe_paths.len();
            probe_paths.push(crate::remote::join_remote(new_root, &sample.path));
            let legacy_index = probe_paths.len();
            probe_paths.push(crate::remote::join_remote(boundary_root, &sample.path));
            probe_refs.push((file_index, sample.clone(), correct_index, legacy_index));
        }
    }
    let stats = if probe_paths.is_empty() {
        Vec::new()
    } else {
        opened.stat_paths(&probe_paths)?
    };
    for (file_index, sample, correct_index, legacy_index) in probe_refs {
        let correct = matches!(
            stats.get(correct_index),
            Some(crate::remote::RemotePathEvidence::Occupied(st))
                if coordinate_stat_evidence(&sample, *st)
        );
        let legacy = matches!(
            stats.get(legacy_index),
            Some(crate::remote::RemotePathEvidence::Occupied(st))
                if coordinate_stat_evidence(&sample, *st)
        );
        files[file_index].evidence = coordinate_evidence(correct, legacy);
    }

    Ok(Some(CoordinateRepairPlan { prefix, files }))
}

/// Apply a prepared coordinate repair atomically with the scan that proved
/// the boundary. Correct rows are marked in place. Proven legacy rows are
/// moved explicitly: the occupant of their corrected path is inspected and
/// either proven to be the same file state (then digest evidence is merged)
/// or removed as stale collision debris before the move. Unproven rows are
/// not mass-deleted; unless they block a proven move they stay unknown and
/// inert, so an incomplete scan does not discard digest evidence it could not
/// re-read and a missing/unreadable file is never promoted to confirmed
/// evidence. Unknown scan roots are dropped rather than inferred; the scan
/// that is already running writes its own current-generation coverage.
fn apply_remote_coordinate_repair(
    tx: &rusqlite::Transaction<'_>,
    loc: i64,
    plan: &CoordinateRepairPlan,
) -> io::Result<()> {
    let evidence_by_path: std::collections::HashMap<&str, CoordinateEvidence> = plan
        .files
        .iter()
        .map(|r| (r.sample.path.as_str(), r.evidence))
        .collect();
    {
        let mut correct = tx
            .prepare_cached(
                "UPDATE files SET coordinate_version = ?3 \
                 WHERE location_id = ?1 AND path = ?2 AND coordinate_version = 0",
            )
            .map_err(db_err)?;
        for repair in plan
            .files
            .iter()
            .filter(|r| r.evidence == CoordinateEvidence::Correct)
        {
            correct
                .execute(params![loc, repair.sample.path, COORDINATE_VERSION_CURRENT])
                .map_err(db_err)?;
        }
    }

    let mut legacy_repairs: Vec<&FileCoordinateRepair> = plan
        .files
        .iter()
        .filter(|r| r.evidence == CoordinateEvidence::Legacy)
        .collect();
    // A legacy transform always makes the path longer. Moving longer source
    // paths first therefore clears chains such as `a` -> `prefix/a` before
    // `prefix/a` -> `prefix/prefix/a`; because the transform is strictly
    // lengthening there can be no cycle.
    legacy_repairs.sort_by_key(|r| std::cmp::Reverse(r.sample.path.len()));

    let mut occupant_stmt = tx
        .prepare_cached(
            "SELECT size, mtime_ns, ino, coordinate_version FROM files \
             WHERE location_id = ?1 AND path = ?2",
        )
        .map_err(db_err)?;
    let mut merge = tx
        .prepare_cached(
            "UPDATE files AS keep SET \
               coordinate_version = ?4, \
               sample = COALESCE(keep.sample, donor.sample), \
               full = CASE WHEN keep.full IS NULL THEN donor.full ELSE keep.full END, \
               algo = CASE WHEN keep.full IS NULL AND donor.full IS NOT NULL \
                           THEN donor.algo ELSE keep.algo END, \
               md5 = COALESCE(keep.md5, donor.md5), \
               sha1 = COALESCE(keep.sha1, donor.sha1), \
               ctime_ns = COALESCE(keep.ctime_ns, donor.ctime_ns) \
             FROM files AS donor \
             WHERE keep.location_id = ?1 \
               AND keep.path = ?2 \
               AND donor.location_id = ?1 \
               AND donor.path = ?3",
        )
        .map_err(db_err)?;
    let mut delete_path = tx
        .prepare_cached("DELETE FROM files WHERE location_id = ?1 AND path = ?2")
        .map_err(db_err)?;
    let mut delete_unknown = tx
        .prepare_cached(
            "DELETE FROM files \
             WHERE location_id = ?1 AND path = ?2 AND coordinate_version = 0",
        )
        .map_err(db_err)?;
    let mut move_legacy = tx
        .prepare_cached(
            "UPDATE files SET path = ?3, coordinate_version = ?4 \
             WHERE location_id = ?1 AND path = ?2 AND coordinate_version = 0",
        )
        .map_err(db_err)?;

    for repair in legacy_repairs {
        let source = repair.sample.path.as_str();
        let target = transformed_coordinate(&plan.prefix, source);
        let occupant: Option<(i64, i64, i64, i64)> = occupant_stmt
            .query_row(params![loc, target], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .optional()
            .map_err(db_err)?;
        if let Some((size, mtime_ns, ino, _version)) = occupant {
            let same_state = repair.sample.ino != 0
                && repair.sample.size >= 0
                && size == repair.sample.size
                && mtime_ns == repair.sample.mtime_ns
                && ino == repair.sample.ino;
            if same_state {
                // The proven donor's live metadata is metadata of this same
                // target path. Consequently an occupant with exactly that
                // metadata is proven too, even if the occupant itself could
                // not be probed directly. Merge rather than duplicate it.
                merge
                    .execute(params![loc, target, source, COORDINATE_VERSION_CURRENT])
                    .map_err(db_err)?;
                delete_unknown
                    .execute(params![loc, source])
                    .map_err(db_err)?;
                continue;
            }

            // A row already proven correct or legacy in this same repair is
            // positive evidence too. If it disagrees with the donor, the file
            // changed between probes or the evidence is inconsistent; fail
            // closed and leave the donor unknown rather than destroying one
            // proven row to promote another. Unproven or pre-existing current
            // occupants have no such fresh proof: the live-proven donor wins.
            if matches!(
                evidence_by_path.get(target.as_str()),
                Some(CoordinateEvidence::Correct | CoordinateEvidence::Legacy)
            ) {
                continue;
            }
            delete_path.execute(params![loc, target]).map_err(db_err)?;
        }
        let moved = move_legacy
            .execute(params![loc, source, target, COORDINATE_VERSION_CURRENT])
            .map_err(db_err)?;
        if moved != 1 {
            return Err(io::Error::other(format!(
                "remote coordinate repair lost proven row {source:?}"
            )));
        }
    }

    // Coverage cannot be inherited from unknown-generation scan roots. Keep
    // only roots already proven current; the scan calling this repair inserts
    // its own root immediately after this function. Dropping the rest costs a
    // rescan, while keeping them could suppress exactly that rescan.
    let final_roots: std::collections::BTreeSet<String> = scan_root_rows(tx, loc)?
        .into_iter()
        .filter_map(|(path, version)| (version == COORDINATE_VERSION_CURRENT).then_some(path))
        .collect();
    tx.execute(
        "DELETE FROM scan_roots WHERE location_id = ?1",
        params![loc],
    )
    .map_err(db_err)?;
    let mut insert = tx
        .prepare_cached(
            "INSERT INTO scan_roots (location_id, path, coordinate_version) VALUES (?1, ?2, ?3)",
        )
        .map_err(db_err)?;
    for path in final_roots {
        insert
            .execute(params![loc, path, COORDINATE_VERSION_CURRENT])
            .map_err(db_err)?;
    }
    Ok(())
}

/// Whether mountpoint-relative `scan_root` covers mountpoint-relative
/// `target` in whole path components. Both are canonical; `''` is the volume
/// root.
fn scan_root_covers(scan_root: &str, target: &str) -> bool {
    scan_root.is_empty()
        || target == scan_root
        || target
            .strip_prefix(scan_root)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Whether live resolution proved which filesystem subtree the mount
/// exposes. Without mountinfo even a `/` mountpoint can be a subvolume or
/// bind root, so no earlier rows may satisfy another online scan request.
fn remote_exposed_subtree_unknown(rr: &crate::remote::RemoteRoot) -> bool {
    rr.mount_root.is_none()
}

/// Whether location `uuid` exists and one of its scan roots covers the
/// mountpoint-relative target prefix. Because the uuid names the remote
/// filesystem, a nested mount cannot satisfy this test merely by sharing a
/// path prefix.
fn remote_scan_scope_covered(conn: &Connection, uuid: &str, prefix: &str) -> io::Result<bool> {
    let loc: Option<i64> = conn
        .query_row("SELECT id FROM locations WHERE uuid = ?1", [uuid], |r| {
            r.get(0)
        })
        .optional()
        .map_err(db_err)?;
    let Some(loc) = loc else {
        return Ok(false);
    };
    Ok(scan_root_rows(conn, loc)?.iter().any(|(root, version)| {
        *version == COORDINATE_VERSION_CURRENT && scan_root_covers(root, prefix)
    }))
}

/// Whether live resolution proves the whole-filesystem namespace in which
/// pre-mountinfo rows may share one plain fsid.
fn plain_remote_filesystem_namespace(rr: &crate::remote::RemoteRoot) -> bool {
    crate::remote::filesystem_namespace(rr).is_some_and(|(_, namespace)| namespace.is_none())
}

/// Whether opening the transport failed before any remote command could
/// answer. Only this kind of failure may fall back to exact indexed evidence:
/// a missing folder, a refused shell or malformed answer must stay an error.
fn remote_transport_unreachable(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::NotConnected | io::ErrorKind::ConnectionRefused | io::ErrorKind::TimedOut
    )
}

/// The exact absolute form of a scan root already recorded for this host.
/// This deliberately does not treat descendants as covered: a descendant can
/// be a nested mount, which only a live filesystem resolution can rule out.
fn exact_remote_scan_root(idx: &Index, url: &str) -> io::Result<Option<String>> {
    let (scheme, host, target) = crate::remote::parse_remote_url(url)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    if !target.starts_with('/') {
        return Ok(None);
    }
    let target = target.trim_end_matches('/');
    let target = if target.is_empty() { "/" } else { target };
    let wanted_host = format!("{scheme}://{host}");
    let mut st = idx
        .conn
        .prepare("SELECT id, uuid, root FROM locations WHERE host = ?1")
        .map_err(db_err)?;
    let rows = st
        .query_map([wanted_host], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })
        .map_err(db_err)?;
    for row in rows {
        let (id, uuid, root) = row.map_err(db_err)?;
        for (rel, version) in scan_root_rows(&idx.conn, id)? {
            if version != COORDINATE_VERSION_CURRENT {
                continue;
            }
            let abs = crate::remote::join_remote(&root, &rel);
            let abs = abs.trim_end_matches('/');
            let abs = if abs.is_empty() { "/" } else { abs };
            if abs == target {
                return Ok(Some(uuid));
            }
        }
    }
    Ok(None)
}

/// [`index_remote_unless_covered`] running its commands through `x`.
pub(crate) fn remote_scan_unless_covered_with(
    idx: &Index,
    url: &str,
    x: &dyn crate::remote::RemoteExec,
    mode: crate::remote::AgentMode,
    bin: Option<&crate::remote::AgentBinary>,
    progress: &Progress,
) -> io::Result<RemoteIndexOutcome> {
    // Everything the host is asked before the index changes: an unreachable
    // host records nothing, but exact indexed evidence can still be reported.
    // Online targets are always resolved first, so a remount or changed
    // filesystem identity is not hidden by the offline fallback.
    //
    // In auto mode first resolve through the read-only shell tier. When that
    // already proves coverage, the answer needs neither a scan nor the agent
    // upload. Shell errors other than transport loss do not decide the scan:
    // the agent tier may still serve the host and is tried below.
    if mode == crate::remote::AgentMode::Auto {
        match crate::remote::open_remote(url, x, crate::remote::AgentMode::Never, None) {
            Ok(shell_opened) => {
                let (uuid, _, prefix) =
                    remote_volume_parts(&shell_opened.scheme, &shell_opened.host, &shell_opened.rr);
                if !remote_exposed_subtree_unknown(&shell_opened.rr)
                    && remote_scan_scope_covered(&idx.conn, &uuid, &prefix)?
                {
                    return Ok(RemoteIndexOutcome::AlreadyCovered { uuid });
                }
            }
            Err(e) if remote_transport_unreachable(&e) => {
                if let Some(uuid) = exact_remote_scan_root(idx, url)? {
                    return Ok(RemoteIndexOutcome::AlreadyCovered { uuid });
                }
                return Err(e);
            }
            Err(_) => {}
        }
    }
    let opened = match crate::remote::open_remote(url, x, mode, bin) {
        Ok(opened) => opened,
        Err(e) if remote_transport_unreachable(&e) => {
            if let Some(uuid) = exact_remote_scan_root(idx, url)? {
                return Ok(RemoteIndexOutcome::AlreadyCovered { uuid });
            }
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    let (uuid, _, prefix) = remote_volume_parts(&opened.scheme, &opened.host, &opened.rr);
    // Without mountinfo the mountpoint cannot prove which subtree it
    // exposes — not even at `/`. Never let rows from an earlier mount
    // generation satisfy a live scan request; scan again into the same
    // conservative location.
    if !remote_exposed_subtree_unknown(&opened.rr)
        && remote_scan_scope_covered(&idx.conn, &uuid, &prefix)?
    {
        return Ok(RemoteIndexOutcome::AlreadyCovered { uuid });
    }
    scan_opened_remote(idx, &opened, progress).map(|s| RemoteIndexOutcome::Indexed(Box::new(s)))
}

/// [`index_remote`] running its commands through `x`.
pub(crate) fn remote_scan_with(
    idx: &Index,
    url: &str,
    x: &dyn crate::remote::RemoteExec,
    mode: crate::remote::AgentMode,
    bin: Option<&crate::remote::AgentBinary>,
    progress: &Progress,
) -> io::Result<ScanSummary> {
    // Everything the host is asked before the index changes: an
    // unreachable or unusable host records nothing.
    let opened = crate::remote::open_remote(url, x, mode, bin)?;
    scan_opened_remote(idx, &opened, progress)
}

/// Scan an already opened remote target. The caller decides whether the
/// target needs scanning; this function always records a fresh scan.
fn scan_opened_remote(
    idx: &Index,
    opened: &crate::remote::Opened<'_>,
    progress: &Progress,
) -> io::Result<ScanSummary> {
    let (scheme, host, rr, cow) = (
        opened.scheme.clone(),
        opened.host.clone(),
        opened.rr.clone(),
        opened.cow,
    );
    let (algo, transport) = (opened.algo(), opened.transport());
    let agent_note = opened.agent_note.clone();
    // A filesystem with its mountpoint, like a local volume; else the
    // folder alone. `base` is the `root` column, `prefix` the scan root.
    let (uuid, base, prefix) = remote_volume_parts(&scheme, &host, &rr);
    let mut listing = opened.enumerate(progress)?;
    if !prefix.is_empty() {
        for f in &mut listing.files {
            f.path = format!("{prefix}/{}", f.path);
        }
    }
    let mut sum = ScanSummary {
        uuid: uuid.clone(),
        root: PathBuf::from(&base),
        skipped: listing.skipped,
        skipped_paths: listing.skip_paths.clone(),
        algo: Some(algo.as_str().to_string()),
        transport: Some(transport.to_string()),
        agent_note,
        ..ScanSummary::default()
    };

    // Coordinate evidence is gathered before the write transaction: remote
    // stat probes may take network time and must never hold the SQLite lock.
    // New locations have no unknown rows and skip even those probes.
    let existing_location: Option<(i64, String)> = idx
        .conn
        .query_row(
            "SELECT id, root FROM locations WHERE uuid = ?1",
            [&uuid],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(db_err)?;
    let mut repair_plan = None;
    if plain_remote_filesystem_namespace(&rr) {
        if let Some((existing_loc, _)) = existing_location {
            if location_has_unknown_coordinates(&idx.conn, existing_loc)? {
                match opened.identity_boundary()? {
                    crate::remote::IdentityBoundary::Inner(boundary) => {
                        repair_plan = prepare_remote_coordinate_repair(
                            &idx.conn,
                            opened,
                            existing_loc,
                            &boundary,
                            &base,
                            &listing.files,
                            listing.mtimes_exact,
                        )?;
                    }
                    // Equal target/mount identities prove that this plain
                    // filesystem namespace has no false-boundary generation.
                    // Rows outside the scan target need no mass rewrite: the
                    // live boundary proof is checked again before coverage is
                    // consumed, and rows the scan touches are marked in place.
                    crate::remote::IdentityBoundary::NoInner => {}
                    crate::remote::IdentityBoundary::Unknown => {}
                }
            }
        }
    }

    let tx = idx.conn.unchecked_transaction().map_err(db_err)?;
    let loc: i64 = tx
        .query_row(
            "INSERT INTO locations (uuid, host, root, online, last_seen, cow, transport) \
             VALUES (?1, ?2, ?3, 1, ?4, ?5, ?6) \
             ON CONFLICT(uuid) DO UPDATE SET host = excluded.host, root = excluded.root, \
             online = 1, last_seen = excluded.last_seen, cow = excluded.cow, \
             transport = excluded.transport RETURNING id",
            params![
                uuid,
                format!("{scheme}://{host}"),
                base,
                now_secs(),
                cow,
                transport
            ],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    if let Some(plan) = &repair_plan {
        apply_remote_coordinate_repair(&tx, loc, plan)?;
    }
    let filesystem_uuid = crate::index_report::filesystem_of(&uuid).to_owned();
    let scan_host = format!("{scheme}://{host}");
    let scan_filesystem = crate::index_report::remote_filesystem_evidence(&uuid);
    let (link_locations, invalidation_locations): (Vec<i64>, Vec<i64>) = {
        let mut st = tx
            .prepare(
                "SELECT id, uuid, host FROM locations                  WHERE host LIKE 'ssh://%' OR host LIKE 'adb://%'",
            )
            .map_err(db_err)?;
        let rows = st
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(db_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(db_err)?;
        let linked = rows
            .iter()
            .filter(|(_, u, _)| crate::index_report::filesystem_of(u) == filesystem_uuid)
            .map(|(id, _, _)| *id)
            .collect();
        // A fallback `host:<folder>` UUID is not evidence that its filesystem
        // differs from another root on the same host. Rewriting still requires
        // the stricter filesystem equality above, but conservative withdrawal
        // must reach every same-host location whose filesystem is not proven
        // different by two usable, different filesystem ids.
        let invalidation = rows
            .iter()
            .filter(|(_, u, location_host)| {
                location_host == &scan_host
                    && match (
                        scan_filesystem,
                        crate::index_report::remote_filesystem_evidence(u),
                    ) {
                        (Some(scan_fs), Some(other_fs)) => scan_fs == other_fs,
                        _ => true,
                    }
            })
            .map(|(id, _, _)| *id)
            .collect();
        (linked, invalidation)
    };
    // The folder given, relative to the mountpoint (as for a local volume).
    tx.execute(
        "INSERT INTO scan_roots (location_id, path, coordinate_version) VALUES (?1, ?2, ?3)          ON CONFLICT(location_id, path) DO UPDATE SET coordinate_version = excluded.coordinate_version",
        params![loc, prefix, COORDINATE_VERSION_CURRENT],
    )
    .map_err(db_err)?;
    let gen: i64 = tx
        .query_row(
            "UPDATE meta SET value = value + 1 WHERE key = 'scan_generation' RETURNING value",
            [],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    {
        // Newly scanned rows are collected in a temporary indexed table so a
        // first scan of a large overlapping root costs one pass over each
        // invalidation location, not one location scan per inserted file.
        tx.execute(
            "CREATE TEMP TABLE IF NOT EXISTS remote_inserted_links (\
             size INTEGER NOT NULL, mtime_ns INTEGER NOT NULL, ino INTEGER NOT NULL, subvol INTEGER NOT NULL)",
            [],
        )
        .map_err(db_err)?;
        tx.execute("DELETE FROM temp.remote_inserted_links", [])
            .map_err(db_err)?;
        tx.execute(
            "CREATE INDEX IF NOT EXISTS temp.remote_inserted_links_ino \
             ON remote_inserted_links(ino)",
            [],
        )
        .map_err(db_err)?;
        let mut get = tx
            .prepare_cached(
                "SELECT size, mtime_ns, dev, ino, subvol, subvol_uuid FROM files WHERE location_id = ?1 AND path = ?2",
            )
            .map_err(db_err)?;
        let mut insert = tx
            .prepare_cached(
                "INSERT INTO files (location_id, path, size, mtime_ns, dev, ino, seen, coordinate_version, subvol, subvol_uuid) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )
            .map_err(db_err)?;
        let mut touch = tx
            .prepare_cached(
                "UPDATE files SET seen = ?3, coordinate_version = ?4, subvol = ?5, subvol_uuid = ?6 WHERE location_id = ?1 AND path = ?2",
            )
            .map_err(db_err)?;
        let mut touch_dev = tx
            .prepare_cached(
                "UPDATE files SET dev = ?3, seen = ?4, coordinate_version = ?5, subvol = ?6, subvol_uuid = ?7 WHERE location_id = ?1 AND path = ?2",
            )
            .map_err(db_err)?;
        let mut reset = tx
            .prepare_cached(
                "UPDATE files SET size = ?3, mtime_ns = ?4, dev = ?5, ino = ?6, sample = NULL, \
                 full = NULL, md5 = NULL, sha1 = NULL, algo = 'blake3', evidence_invalidated = 1, \
                 seen = ?7, coordinate_version = ?8, subvol = ?9, subvol_uuid = ?10 WHERE location_id = ?1 AND path = ?2",
            )
            .map_err(db_err)?;
        let mut reset_links = tx
            .prepare_cached(
                "UPDATE files INDEXED BY files_location_ino SET size = ?2, mtime_ns = ?3, dev = ?4, ino = ?5, sample = NULL, \
                 full = NULL, md5 = NULL, sha1 = NULL, algo = 'blake3', evidence_invalidated = 1, \
                 subvol = ?8, subvol_uuid = ?9 WHERE location_id = ?1 AND (?8 > 0 OR dev = ?6) AND ino = ?7 \
                 AND ino <> 0 AND coordinate_version <> 0 AND (?8 = -1 OR (subvol = ?8 AND subvol_uuid = ?9))",
            )
            .map_err(db_err)?;
        let mut invalidate_links = tx
            .prepare_cached(
                "UPDATE files INDEXED BY files_location_ino SET sample = NULL, full = NULL, md5 = NULL, sha1 = NULL, \
                 algo = 'blake3', evidence_invalidated = 1 \
                 WHERE location_id = ?1 AND ino = ?2 AND ino <> 0 AND coordinate_version <> 0 \
                 AND (?3 <= 0 OR subvol <= 0 OR subvol_uuid IS NULL OR subvol = ?3 \
                 OR length(subvol_uuid) <> 32 OR subvol_uuid GLOB '*[^0-9a-fA-F]*')",
            )
            .map_err(db_err)?;
        // The redundant `IN` plus `INDEXED BY` keeps this reverse lookup on
        // `files_location_ino`; SQLite otherwise prefers the location's primary-key
        // scan and a tiny scan would cost the whole backlog.
        let mut invalidate_conflicting_links = tx
            .prepare_cached(
                "UPDATE files INDEXED BY files_location_ino SET sample = NULL, full = NULL, md5 = NULL, sha1 = NULL, \
                 algo = 'blake3', evidence_invalidated = 1 \
                 WHERE location_id = ?1 AND ino <> 0 AND coordinate_version <> 0 \
                 AND ino IN (SELECT ino FROM temp.remote_inserted_links) \
                 AND EXISTS (\
                     SELECT 1 FROM temp.remote_inserted_links AS inserted \
                     WHERE inserted.ino = files.ino \
                     AND (inserted.subvol <= 0 OR files.subvol <= 0 OR files.subvol_uuid IS NULL \
                     OR files.subvol = inserted.subvol OR length(files.subvol_uuid) <> 32 \
                     OR files.subvol_uuid GLOB '*[^0-9a-fA-F]*') \
                     AND (files.size <> inserted.size OR files.mtime_ns <> inserted.mtime_ns OR ?2 = 0))",
            )
            .map_err(db_err)?;
        let mut record_inserted_link = tx
            .prepare_cached(
                "INSERT INTO temp.remote_inserted_links (size, mtime_ns, ino, subvol) \
                 VALUES (?1, ?2, ?3, ?4)",
            )
            .map_err(db_err)?;
        let mut touch_links = tx
            .prepare_cached(
                "UPDATE files INDEXED BY files_location_ino SET dev = ?2, subvol = ?5 WHERE location_id = ?1 AND (?5 > 0 OR dev = ?3) AND ino = ?4 \
                 AND ino <> 0 AND coordinate_version <> 0 AND (?5 <= 0 OR (subvol = ?5 AND subvol_uuid IS ?6))",
            )
            .map_err(db_err)?;
        let mut invalidated_links = Vec::new();
        let mut inserted_link_count = 0usize;
        let mut dev_updates = Vec::new();
        for f in &listing.files {
            if progress.cancelled() {
                break;
            }
            let (size, mtime, dev, ino) = (
                to_sql(f.size),
                to_sql(f.mtime_ns),
                to_sql(f.dev),
                to_sql(f.ino),
            );
            sum.seen += 1;
            let old: Option<(i64, i64, i64, i64, i64, Option<String>)> = get
                .query_row(params![loc, f.path], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, Option<String>>(5)?,
                    ))
                })
                .optional()
                .map_err(db_err)?;
            match old {
                None => {
                    insert
                        .execute(params![
                            loc,
                            f.path,
                            size,
                            mtime,
                            dev,
                            ino,
                            gen,
                            COORDINATE_VERSION_CURRENT,
                            f.subvol,
                            f.subvol_uuid.as_deref()
                        ])
                        .map_err(db_err)?;
                    sum.new += 1;
                    if ino != 0 {
                        record_inserted_link
                            .execute(params![size, mtime, ino, f.subvol])
                            .map_err(db_err)?;
                        inserted_link_count += 1;
                    }
                }
                Some((osize, omtime, odev, oino, osubvol, ouuid))
                    if (osize, omtime, oino) == (size, mtime, ino)
                        && listing.mtimes_exact
                        && (f.subvol == -1 || (f.subvol > 0 && f.subvol_uuid.is_some()))
                        && ((osubvol == f.subvol && ouuid == f.subvol_uuid)
                            || (osubvol == 0 && f.subvol == -1)) =>
                {
                    if odev == dev {
                        touch
                            .execute(params![
                                loc,
                                f.path,
                                gen,
                                COORDINATE_VERSION_CURRENT,
                                f.subvol,
                                f.subvol_uuid.as_deref()
                            ])
                            .map_err(db_err)?;
                    } else {
                        // Correcting or learning st_dev is metadata maintenance,
                        // not evidence that the bytes changed: keep the digest.
                        // The unchanged row itself proves continuity of this inode
                        // across the device-number change, so every already indexed
                        // hardlink alias of the old (dev, ino) follows the same
                        // renumbering instead of splitting into phantom copies.
                        touch_dev
                            .execute(params![
                                loc,
                                f.path,
                                dev,
                                gen,
                                COORDINATE_VERSION_CURRENT,
                                f.subvol,
                                f.subvol_uuid.as_deref()
                            ])
                            .map_err(db_err)?;
                        dev_updates.push((dev, odev, oino, f.subvol, f.subvol_uuid.clone()));
                    }
                    sum.unchanged += 1;
                }
                Some((_, _, odev, oino, _, _)) => {
                    reset
                        .execute(params![
                            loc,
                            f.path,
                            size,
                            mtime,
                            dev,
                            ino,
                            gen,
                            COORDINATE_VERSION_CURRENT,
                            f.subvol,
                            f.subvol_uuid.as_deref()
                        ])
                        .map_err(db_err)?;
                    invalidated_links.push((
                        size,
                        mtime,
                        dev,
                        ino,
                        dev,
                        ino,
                        f.subvol,
                        f.subvol_uuid.clone(),
                    ));
                    if oino == ino && odev != dev {
                        invalidated_links.push((
                            size,
                            mtime,
                            dev,
                            ino,
                            odev,
                            oino,
                            f.subvol,
                            f.subvol_uuid.clone(),
                        ));
                    }
                    sum.changed += 1;
                }
            }
        }
        // Zero means this scan could not prove its inode namespace. Device
        // renumbering is never propagated on that uncertainty: a bare
        // (dev, ino) collision is not positive hardlink evidence on a
        // subvolume filesystem. A positive btrfs tree id reconciles only rows
        // recorded in that same tree; -1 is a filesystem-wide inode namespace
        // and needs no subvolume guard.
        for (new_dev, old_dev, ino, inode_space, inode_uuid) in dev_updates {
            if inode_space == 0 {
                continue;
            }
            for link_loc in &link_locations {
                touch_links
                    .execute(params![
                        link_loc,
                        new_dev,
                        old_dev,
                        ino,
                        inode_space,
                        inode_uuid
                    ])
                    .map_err(db_err)?;
            }
        }
        // Invalidation is the failure-closed direction: a coordinate that may
        // be a hardlink alias of the changed inode cannot keep its old digest.
        // Anonymous st_dev is volatile across scans and therefore never bounds
        // this conservative withdrawal. A positive btrfs tree narrows it only
        // by excluding rows whose valid tree+UUID evidence proves a different
        // namespace; missing or malformed UUID evidence is never proof for
        // rewriting, but it is still enough reason to withdraw and rehash.
        for (size, mtime, dev, ino, key_dev, key_ino, inode_space, inode_uuid) in invalidated_links
        {
            for link_loc in &link_locations {
                if inode_space == -1 {
                    reset_links
                        .execute(params![
                            link_loc,
                            size,
                            mtime,
                            dev,
                            ino,
                            key_dev,
                            key_ino,
                            inode_space,
                            inode_uuid
                        ])
                        .map_err(db_err)?;
                } else if inode_space > 0 && inode_uuid.is_some() {
                    // Positive tree equality plus its UUID is hardlink
                    // evidence; those aliases follow the scanned inode's
                    // coordinates.
                    reset_links
                        .execute(params![
                            link_loc,
                            size,
                            mtime,
                            dev,
                            ino,
                            key_dev,
                            key_ino,
                            inode_space,
                            inode_uuid
                        ])
                        .map_err(db_err)?;
                }
            }
            // Ambiguity is not hardlink proof. Withdraw the digest,
            // but leave the row's own coordinates and namespace
            // evidence untouched rather than rewriting an independent
            // file into the scanned inode. The same-inode/same-tree
            // match is only a reason to rehash, never proof for
            // coordinate rewriting. Unlike rewriting, this withdrawal
            // also reaches same-host fallback locations whose lack of a
            // filesystem id cannot prove that they are independent.
            for invalidation_loc in &invalidation_locations {
                invalidate_links
                    .execute(params![invalidation_loc, key_ino, inode_space])
                    .map_err(db_err)?;
            }
        }
        // A newly inserted row has no previous state in this location, so it
        // is not mutation evidence by itself. Its exact coordinates can still
        // conflict with a possible alias recorded through another uncertain
        // fallback root; those two states cannot both describe the same
        // current hardlink inode. Withdraw the older digest in that conflict,
        // but never rewrite the other row's coordinates. Coarse scan mtimes
        // cannot rule the conflict out.
        let mtimes_exact = if listing.mtimes_exact { 1 } else { 0 };
        if inserted_link_count != 0 {
            for invalidation_loc in &invalidation_locations {
                invalidate_conflicting_links
                    .execute(params![invalidation_loc, mtimes_exact])
                    .map_err(db_err)?;
            }
        }
        tx.execute("DELETE FROM temp.remote_inserted_links", [])
            .map_err(db_err)?;
    }
    sum.complete = listing.complete && !progress.cancelled();
    if sum.complete {
        sum.vanished = drop_vanished(&tx, loc, gen, &prefix, &[], true).map_err(db_err)? as u64;
    }
    tx.commit().map_err(db_err)?;

    // Before mountinfo-aware resolution, GNU `stat -c %m` could mistake an
    // unmounted btrfs subvolume boundary for a mountpoint and write a second
    // location `<fsid>@mount:<scan root>` for the same filesystem. Once the
    // same root resolves to its real namespace, that exact superseded row is
    // index debris and is removed; file bytes are never touched.
    if sum.complete {
        if let Some(fsid) = rr.fsid.as_deref() {
            let legacy = format!(
                "{scheme}://{host}/{fsid}@mount:{}",
                crate::mountinfo::encode_path_bytes(rr.root.as_bytes())
            );
            if legacy != uuid {
                let old: Option<(i64, String, String)> = idx
                    .conn
                    .query_row(
                        "SELECT id, root, host FROM locations WHERE uuid = ?1",
                        [&legacy],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()
                    .map_err(db_err)?;
                if old.is_some_and(|(_, root, old_host)| {
                    root == rr.root && old_host == format!("{scheme}://{host}")
                }) {
                    idx.conn
                        .execute("DELETE FROM locations WHERE uuid = ?1", [&legacy])
                        .map_err(db_err)?;
                }
            }
        }
    }
    if progress.cancelled() {
        return Ok(sum);
    }

    // Hash, on the host, the scan target's undigested collision rows. Rows
    // elsewhere in this remote location join only when they share one of
    // those sizes: a scan of one folder never plans the location's whole
    // pending backlog.
    let pending = remote_pending(&idx.conn, loc, &prefix).map_err(db_err)?;
    let abs: Vec<String> = pending
        .iter()
        .map(|(p, ..)| crate::remote::join_remote(&base, p))
        .collect();
    progress.enter(
        phase::HASH,
        abs.len() as u64,
        pending.iter().map(|(_, s, ..)| *s as u64).sum(),
    );
    let mut processed = 0;
    let mut processed_bytes = 0;
    let digests = opened.hash(&abs, |end| {
        processed_bytes += pending[processed..end]
            .iter()
            .map(|(_, size, ..)| *size as u64)
            .sum::<u64>();
        processed = end;
        progress.set_counts(processed as u64, processed_bytes);
    })?;
    let tx = idx.conn.unchecked_transaction().map_err(db_err)?;
    let mut hashed = 0;
    {
        // Only while the row is still the listed file.
        let mut set = tx
            .prepare_cached(
                "UPDATE files SET full = ?3, algo = ?4, evidence_invalidated = 0 \
                 WHERE location_id = ?1 AND path = ?2 \
                 AND size = ?5 AND mtime_ns = ?6 AND dev = ?7 AND ino = ?8",
            )
            .map_err(db_err)?;
        let mut mark_failed = tx
            .prepare_cached(
                "UPDATE files SET evidence_invalidated = 1 WHERE location_id = ?1 AND path = ?2",
            )
            .map_err(db_err)?;
        for (i, ((path, size, mtime, dev, ino), d)) in pending.iter().zip(digests).enumerate() {
            // The agent and trailing shell-unsafe paths had no batch callback.
            if i >= processed {
                progress.files.fetch_add(1, Ordering::Relaxed);
                progress.bytes.fetch_add(*size as u64, Ordering::Relaxed);
            }
            if let Some(d) = d {
                let updated = set
                    .execute(params![loc, path, d, algo.as_str(), size, mtime, dev, ino])
                    .map_err(db_err)? as u64;
                hashed += updated;
            } else {
                mark_failed.execute(params![loc, path]).map_err(db_err)?;
            }
        }
    }
    tx.commit().map_err(db_err)?;
    sum.hashed = Some(hashed);
    Ok(sum)
}

/// Remote rows that genuinely belong to this scan: undigested rows of the
/// scanned folder whose size collides somewhere, plus same-location rows of
/// those sizes (the other half of the collision). The first lookup of each
/// size is a bounded `files_size` probe, so a tiny scan never plans the whole
/// remote filesystem or the whole global index.
type RemotePendingRow = (String, i64, i64, i64, i64);

fn remote_pending(
    conn: &Connection,
    loc: i64,
    prefix: &str,
) -> rusqlite::Result<Vec<RemotePendingRow>> {
    let mut out = BTreeMap::new();
    let mut sized = HashSet::new();
    let mut collision_by_size = HashMap::new();
    scan_scope_candidates(conn, loc, prefix, true, |c| {
        let collides = match collision_by_size.get(&c.size) {
            Some(v) => *v,
            None => {
                let v = size_collides(conn, loc, &c.path, c.size)?;
                collision_by_size.insert(c.size, v);
                v
            }
        };
        if !collides || !sized.insert(c.size) {
            return Ok(());
        }
        let mut st = conn.prepare(REMOTE_SIZE_ROWS_SQL)?;
        let rows = st.query_map(params![c.size, loc], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?;
        for row in rows {
            let (path, size, mtime_ns, dev, ino) = row?;
            out.entry(path).or_insert((size, mtime_ns, dev, ino));
        }
        Ok(())
    })?;
    Ok(out
        .into_iter()
        .map(|(path, (size, mtime_ns, dev, ino))| (path, size, mtime_ns, dev, ino))
        .collect())
}

/// [`index_scan`] asking `probe` instead of the machine.
pub(crate) fn scan_with(
    idx: &Index,
    root: &Path,
    opts: &Options,
    progress: &Progress,
    probe: &Probe,
) -> io::Result<ScanSummary> {
    let root = std::fs::canonicalize(root)?;
    let root_meta = std::fs::metadata(&root)?;
    if !root_meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("not a directory: {}", root.display()),
        ));
    }
    let root_dev = stat_of(&root_meta).dev;
    let vol = (probe.volume)(&root)?;
    if vol.fstype == GVFS_FUSE || is_session_gvfs(&root) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Use a remote URL for GVfs.",
        ));
    }
    let mount = vol
        .mount_point
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "mountpoint is not UTF-8"))?;
    let prefix = root
        .strip_prefix(&vol.mount_point)
        .ok()
        .and_then(Path::to_str)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "path is not UTF-8"))?
        .to_string();
    let mut sum = ScanSummary {
        uuid: vol.key.clone(),
        root: vol.mount_point.clone(),
        ..ScanSummary::default()
    };

    // One transaction for the whole walk: per-row autocommit would fsync per
    // file. The walk sink runs on this thread, so the writes overlap the I/O.
    let tx = idx.conn.unchecked_transaction().map_err(db_err)?;
    let loc: i64 = tx
        .query_row(
            "INSERT INTO locations (uuid, root, online, last_seen, cow, ino_stable) \
             VALUES (?1, ?2, 1, ?3, ?4, ?5) \
             ON CONFLICT(uuid) DO UPDATE SET root = excluded.root, online = 1, \
             last_seen = excluded.last_seen, cow = excluded.cow, \
             ino_stable = excluded.ino_stable RETURNING id",
            params![
                vol.key,
                mount,
                now_secs(),
                (probe.cow)(&vol.mount_point),
                vol.ino_stable
            ],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    // Inode numbers that do not survive a remount are ignored, not eagerly
    // normalized across the whole location: that UPDATE would inspect every
    // row of a large exFAT/FAT location before even a tiny targeted scan.
    // Rows encountered or read below are normalized opportunistically instead.
    // Racy rows of this scan are judged against its start.
    let start_ns = now_ns();
    // The folder given, so `apply` can quarantine inside it.
    tx.execute(
        "INSERT INTO scan_roots (location_id, path, coordinate_version) VALUES (?1, ?2, ?3)          ON CONFLICT(location_id, path) DO UPDATE SET coordinate_version = excluded.coordinate_version",
        params![loc, prefix, COORDINATE_VERSION_CURRENT],
    )
    .map_err(db_err)?;
    let gen: i64 = tx
        .query_row(
            "UPDATE meta SET value = value + 1 WHERE key = 'scan_generation' RETURNING value",
            [],
            |r| r.get(0),
        )
        .map_err(db_err)?;

    // ZFS delta (opt-in): decided before anything is read, from the
    // reference the last complete scan of this folder recorded.
    let plan = zfs_plan(&tx, loc, &vol, &prefix, opts, probe)?;
    if let ZfsPlan::Walk(why) = &plan {
        sum.delta_note = Some(why.clone());
    }
    // XFS inode delta (only with CAP_SYS_ADMIN already held): the BULKSTAT
    // pass runs here, before anything is listed.
    let iplan = inode_plan(&tx, loc, &vol, &root, root_dev, &prefix, opts, probe)?;
    if let InodePlan::Walk(why) | InodePlan::Establish { why, .. } = &iplan {
        add_note(&mut sum, why.clone());
    }
    // A location is one volume: never cross into another mount. The MFT
    // engine is Windows-only and yields no inode identity.
    let walk_opts = Options {
        same_file_system: true,
        mft: false,
        ..opts.clone()
    };
    // Folders listed but not entered: other filesystems below the root.
    let mut bound: Vec<String> = Vec::new();
    // Every folder a walk listed (the XFS folder table is made from them).
    let mut dirs_seen: Vec<PathBuf> = Vec::new();
    // Racy rows re-read by this scan, with the sample they had: compared
    // after sampling, so a change `stat` missed is counted, not guessed.
    let mut racy_before: Vec<(String, Vec<u8>)> = Vec::new();
    {
        let mut get = tx
            .prepare_cached(
                "SELECT size, mtime_ns, ino, racy, sample FROM files \
                 WHERE location_id = ?1 AND path = ?2",
            )
            .map_err(db_err)?;
        let mut insert = tx
            .prepare_cached(
                "INSERT INTO files \
                 (location_id, path, size, mtime_ns, dev, ino, seen, racy, ctime_ns, coordinate_version) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )
            .map_err(db_err)?;
        let mut touch = tx
            .prepare_cached(
                "UPDATE files SET seen = ?3, dev = ?4, racy = ?5, ctime_ns = ?6, ino = ?7, \
                 coordinate_version = ?8 WHERE location_id = ?1 AND path = ?2",
            )
            .map_err(db_err)?;
        let mut reset = tx
            .prepare_cached(
                "UPDATE files SET size = ?3, mtime_ns = ?4, dev = ?5, ino = ?6, \
                 sample = NULL, full = NULL, md5 = NULL, sha1 = NULL, seen = ?7, racy = ?8, ctime_ns = ?9, \
                 coordinate_version = ?10 WHERE location_id = ?1 AND path = ?2",
            )
            .map_err(db_err)?;
        let ino_stable = vol.ino_stable;
        let follow = walk_opts.follow_symlinks;
        let note_skip = |sum: &mut ScanSummary, path: &Path| {
            sum.skipped += 1;
            if sum.skipped_paths.len() < 32 {
                sum.skipped_paths.push(path.to_string_lossy().into_owned());
            }
        };
        // `listed`: the `stat` the walk already took of `path` (same
        // follow/no-follow rule as below), so the file is not asked twice —
        // on a FUSE or network volume every `stat` is a round trip. The
        // decision is the same either way: compare the observed
        // (size, mtime, inode) with the row.
        let mut record =
            |path: &Path, listed: Option<&Stat>, sum: &mut ScanSummary| -> rusqlite::Result<()> {
                let fresh;
                let st = match listed {
                    Some(st) => st,
                    None => {
                        let meta = if follow {
                            std::fs::metadata(path)
                        } else {
                            std::fs::symlink_metadata(path)
                        };
                        let Ok(meta) = meta else {
                            note_skip(sum, path);
                            return Ok(());
                        };
                        fresh = stat_of(&meta);
                        &fresh
                    }
                };
                let rel = path
                    .strip_prefix(&vol.mount_point)
                    .ok()
                    .and_then(Path::to_str);
                // A followed link may lead off the volume; a non-UTF-8 name cannot
                // be stored losslessly in a TEXT column. Neither is indexed.
                let (Some(rel), true) = (rel, st.dev == root_dev) else {
                    note_skip(sum, path);
                    return Ok(());
                };
                sum.seen += 1;
                type Old = (i64, i64, i64, bool, Option<Vec<u8>>);
                let old: Option<Old> = get
                    .query_row(params![loc, rel], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                    })
                    .optional()?;
                let (size, mtime, dev, ino) = (
                    to_sql(st.size),
                    to_sql(st.mtime_ns),
                    to_sql(st.dev),
                    if ino_stable { to_sql(st.ino) } else { 0 },
                );
                let racy = is_racy(st.mtime_ns, start_ns);
                let ctime = st.ctime_ns.map(to_sql);
                match old {
                    None => {
                        insert.execute(params![
                            loc,
                            rel,
                            size,
                            mtime,
                            dev,
                            ino,
                            gen,
                            racy,
                            ctime,
                            COORDINATE_VERSION_CURRENT
                        ])?;
                        sum.new += 1;
                    }
                    Some((s, m, i, false, _))
                        if (s, m, if ino_stable { i } else { 0 }) == (size, mtime, ino) =>
                    {
                        touch.execute(params![
                            loc,
                            rel,
                            gen,
                            dev,
                            racy,
                            ctime,
                            ino,
                            COORDINATE_VERSION_CURRENT
                        ])?;
                        sum.unchanged += 1;
                    }
                    // Same stat, but recorded too close to its scan: content may
                    // have changed within that timestamp tick. Read it again.
                    Some((s, m, i, true, before))
                        if (s, m, if ino_stable { i } else { 0 }) == (size, mtime, ino) =>
                    {
                        reset.execute(params![
                            loc,
                            rel,
                            size,
                            mtime,
                            dev,
                            ino,
                            gen,
                            racy,
                            ctime,
                            COORDINATE_VERSION_CURRENT
                        ])?;
                        sum.racy_rechecked += 1;
                        if let Some(b) = before {
                            racy_before.push((rel.to_string(), b));
                        }
                    }
                    Some(_) => {
                        reset.execute(params![
                            loc,
                            rel,
                            size,
                            mtime,
                            dev,
                            ino,
                            gen,
                            racy,
                            ctime,
                            COORDINATE_VERSION_CURRENT
                        ])?;
                        sum.changed += 1;
                    }
                }
                Ok(())
            };
        let mut unreadable = 0u64;
        match &plan {
            ZfsPlan::Delta {
                snapshot, changes, ..
            } => {
                sum.delta = Some(format!(
                    "zfs diff since {snapshot}: {} changes",
                    changes.len()
                ));
                unreadable += apply_zfs_delta(
                    &tx,
                    &plan,
                    &DeltaCtx {
                        loc,
                        gen,
                        prefix: &prefix,
                        vol: &vol,
                        walk_opts: &walk_opts,
                        progress,
                        start_ns,
                    },
                    &mut record,
                    &mut sum,
                )?;
            }
            _ if matches!(iplan, InodePlan::Delta { .. }) => {
                sum.delta = Some(match &iplan {
                    InodePlan::Delta {
                        source: InodeSource::Btrfs { .. },
                        ..
                    } => "btrfs tree search: listed only folders whose inode changed".into(),
                    _ => "xfs bulkstat: listed only folders whose inode changed".into(),
                });
                unreadable += apply_inode_delta(
                    &tx,
                    &iplan,
                    &DeltaCtx {
                        loc,
                        gen,
                        prefix: &prefix,
                        vol: &vol,
                        walk_opts: &walk_opts,
                        progress,
                        start_ns,
                    },
                    root_dev,
                    &mut record,
                    &mut sum,
                    &mut dirs_seen,
                )?;
            }
            _ => {
                unreadable += walk_into(
                    &root,
                    &walk_opts,
                    progress,
                    &vol.mount_point,
                    &mut record,
                    &mut sum,
                    &mut bound,
                    &mut dirs_seen,
                )?;
            }
        }
        sum.skipped += unreadable;
        sum.complete = !progress.cancelled() && unreadable == 0 && opts.max_depth.is_none();
    }

    // Vanished: rows under the walked subtree this walk did not see. Only
    // after a complete walk — a folder that could not be read is not gone —
    // and never under a mount the walk listed without entering (a nested
    // btrfs subvolume shares this location but is not walked from here).
    // (A delta drops what it saw removed itself; this is the walk's rule.)
    let delta = matches!(plan, ZfsPlan::Delta { .. }) || matches!(iplan, InodePlan::Delta { .. });
    if sum.complete && !delta {
        sum.vanished = drop_vanished(&tx, loc, gen, &prefix, &bound, false).map_err(db_err)? as u64;
    }
    // Every scan decides the next delta's start: only a complete
    // `--zfs-diff` scan that saw every file of its folder records one; any
    // other scan of the location (no option, --exclude, --follow-symlinks,
    // --max-depth, another folder) forgets it, since its rows no longer
    // match what the reference vouches for.
    let eligible = opts.zfs_diff
        && opts.exclude.is_empty()
        && !opts.follow_symlinks
        && opts.max_depth.is_none();
    record_zfs_ref(
        &tx,
        loc,
        &vol,
        &prefix,
        sum.complete && eligible,
        eligible,
        start_ns,
        probe,
        &mut sum,
    )?;
    record_inode_ref(
        &tx,
        loc,
        &prefix,
        &iplan,
        sum.complete,
        &dirs_seen,
        &bound,
        root_dev,
        start_ns,
    )?;
    tx.commit().map_err(db_err)?;

    if !progress.cancelled() {
        sum.sampled = sample_collisions(idx, progress, probe, loc, &prefix)?;
        let mut now = idx
            .conn
            .prepare_cached(
                "SELECT sample, size, mtime_ns FROM files WHERE location_id = ?1 AND path = ?2",
            )
            .map_err(db_err)?;
        let mut store = idx
            .conn
            .prepare_cached(
                "UPDATE files SET sample = ?3 WHERE location_id = ?1 AND path = ?2 \
                 AND size = ?4 AND mtime_ns = ?5 AND sample IS NULL",
            )
            .map_err(db_err)?;
        for (rel, before) in &racy_before {
            type Now = (Option<Vec<u8>>, i64, i64);
            let Some((after, size, mtime)) = now
                .query_row(params![loc, rel], |r| -> rusqlite::Result<Now> {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .optional()
                .map_err(db_err)?
            else {
                continue;
            };
            // Not sampled above (no other file of its size, and no longer
            // racy): read its ends here — only while it is still the file
            // the row describes — so the change is judged by its bytes.
            let after = match after {
                Some(a) => Some(a),
                None => {
                    let abs = vol.mount_point.join(rel);
                    let fresh = std::fs::metadata(&abs).ok().map(|m| stat_of(&m));
                    match fresh {
                        Some(st) if (to_sql(st.size), to_sql(st.mtime_ns)) == (size, mtime) => {
                            (probe.on_read)(&abs);
                            sample_file(&abs, st.size).map(|x| {
                                let _ =
                                    store.execute(params![loc, rel, &x.sample[..], size, mtime]);
                                x.sample.to_vec()
                            })
                        }
                        _ => None,
                    }
                }
            };
            if after.is_some_and(|a| a != *before) {
                sum.racy_changed += 1;
            }
        }
    }
    Ok(sum)
}

/// How a scan learns what changed under its folder.
enum ZfsPlan {
    /// No delta asked for: walk.
    Off,
    /// A delta was asked for but cannot be proven complete: walk, and say
    /// why.
    Walk(String),
    /// `zfs diff` from `snapshot` (created `creation`, seconds) to now.
    Delta {
        snapshot: String,
        creation: i64,
        changes: Vec<crate::zfs::Change>,
    },
}

/// Whether relative `path` lies in the scan folder `prefix` ('' = all).
fn in_prefix(path: &str, prefix: &str) -> bool {
    prefix.is_empty()
        || path == prefix
        || (path.len() > prefix.len()
            && path.starts_with(prefix)
            && path.as_bytes()[prefix.len()] == b'/')
}

/// Decide whether this scan may use the ZFS delta. Every condition that
/// makes `zfs diff` incomplete is a reason to walk.
fn zfs_plan(
    tx: &Connection,
    loc: i64,
    vol: &Volume,
    prefix: &str,
    opts: &Options,
    probe: &Probe,
) -> io::Result<ZfsPlan> {
    if !opts.zfs_diff {
        return Ok(ZfsPlan::Off);
    }
    let walk = |why: String| Ok(ZfsPlan::Walk(why));
    let Some(ds) = vol.zfs_dataset.as_deref() else {
        return walk("--zfs-diff: not a ZFS dataset; walked".into());
    };
    if !opts.exclude.is_empty() || opts.max_depth.is_some() || opts.follow_symlinks {
        return walk(
            "--zfs-diff works without --exclude, --max-depth and --follow-symlinks; walked".into(),
        );
    }
    type Ref = (
        Option<String>,
        Option<String>,
        Option<i64>,
        Option<String>,
        Option<String>,
    );
    let (snap, snap_guid, creation, ds_guid, ref_root): Ref = tx
        .query_row(
            "SELECT zfs_ref, zfs_ref_guid, zfs_ref_creation, zfs_ds_guid, zfs_ref_root \
             FROM locations WHERE id = ?1",
            [loc],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .map_err(db_err)?;
    let (Some(snap), Some(snap_guid), Some(creation), Some(ds_guid), Some(ref_root)) =
        (snap, snap_guid, creation, ds_guid, ref_root)
    else {
        return walk(format!(
            "--zfs-diff: no snapshot of {ds} older than a complete scan of this folder yet; walked"
        ));
    };
    if ref_root != prefix {
        return walk(format!(
            "--zfs-diff: the reference snapshot belongs to a scan of {:?}, not of this folder; walked",
            ref_root
        ));
    }
    let now_guid = match (probe.zfs)(&crate::zfs::guid_args(ds)) {
        Ok(g) => g.trim().to_string(),
        Err(e) => return walk(format!("--zfs-diff: {e}; walked")),
    };
    if now_guid != ds_guid {
        return walk(format!(
            "--zfs-diff: dataset {ds} has another guid than at the last scan (recreated or \
             received); walked"
        ));
    }
    let snaps = match (probe.zfs)(&crate::zfs::list_args(ds))
        .map_err(|e| e.to_string())
        .and_then(|o| crate::zfs::parse_snapshots(&o))
    {
        Ok(s) => s,
        Err(e) => return walk(format!("--zfs-diff: {e}; walked")),
    };
    match snaps.iter().find(|s| s.name == snap) {
        None => {
            return walk(format!(
                "--zfs-diff: snapshot {snap} no longer exists; walked"
            ))
        }
        Some(s) if s.guid != snap_guid => {
            return walk(format!(
                "--zfs-diff: snapshot {snap} was destroyed and made again; walked"
            ))
        }
        Some(_) => {}
    }
    let changes = match (probe.zfs)(&crate::zfs::diff_args(&snap, ds))
        .map_err(|e| e.to_string())
        .and_then(|o| crate::zfs::parse_diff(&o))
    {
        Ok(c) => c,
        Err(e) => return walk(format!("--zfs-diff: {e}; walked")),
    };
    // One path per object: a file with several names (now or at S) is not
    // fully described — another name may have changed with it, unlisted.
    if changes.iter().any(|c| c.links.is_some()) {
        return walk(
            "--zfs-diff: a hard link was added or removed, and zfs diff names one path per \
             file; walked"
                .into(),
        );
    }
    let shared = changes
        .iter()
        .flat_map(|c| std::iter::once(&c.path).chain(c.new_path.as_ref()))
        .find(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file() && link_count(&m) > 1));
    if let Some(p) = shared {
        return walk(format!(
            "--zfs-diff: {} has several names (hard links), and zfs diff names one path per \
             file; walked",
            p.display()
        ));
    }
    // A file that had several names and lost all of them is listed once
    // ("-" with one name, no link-count line: it has no links left to
    // count). Its other names are only known from the index: rows of a
    // removed or renamed-away path that share their inode with another row.
    {
        let mut ino_of = tx
            .prepare("SELECT ino FROM files WHERE location_id = ?1 AND path = ?2 AND ino <> 0")
            .map_err(db_err)?;
        let mut gone_inos: Vec<i64> = Vec::new();
        for c in changes.iter().filter(|c| {
            matches!(
                c.kind,
                crate::zfs::Kind::Removed | crate::zfs::Kind::Renamed
            )
        }) {
            let Some(rel) = c
                .path
                .strip_prefix(&vol.mount_point)
                .ok()
                .and_then(Path::to_str)
            else {
                continue;
            };
            match ino_of
                .query_row(params![loc, rel], |r| r.get::<_, i64>(0))
                .optional()
                .map_err(db_err)?
            {
                Some(ino) => gone_inos.push(ino),
                // Removed and never indexed: zfs may have printed this name
                // of a file whose other name is a row (in this folder or
                // not) — nothing else would ever find that row. The
                // snapshot still has the file: its link count there says
                // whether there was another name (libzfs itself reads
                // snapshots under /.zfs/snapshot/, ZDIFF_SNAPDIR).
                None if c.kind == crate::zfs::Kind::Removed && c.ftype == 'F' => {
                    let short = snap.split_once('@').map_or(snap.as_str(), |(_, s)| s);
                    let in_snap = vol.mount_point.join(".zfs/snapshot").join(short).join(rel);
                    match (probe.snap_nlink)(&in_snap) {
                        Ok(1) => {}
                        Ok(n) => {
                            return walk(format!(
                                "--zfs-diff: {} was removed, is not indexed and had {n} names \
                                 in the snapshot; another may be a row; walked",
                                c.path.display()
                            ))
                        }
                        Err(e) => {
                            return walk(format!(
                                "--zfs-diff: {} was removed and is not indexed, and its link \
                                 count in the snapshot cannot be read ({e}); walked",
                                c.path.display()
                            ))
                        }
                    }
                }
                None => {}
            }
        }
        if !gone_inos.is_empty() {
            tx.execute_batch(
                "CREATE TEMP TABLE IF NOT EXISTS gone_ino (i INTEGER PRIMARY KEY); \
                 DELETE FROM temp.gone_ino;",
            )
            .map_err(db_err)?;
            {
                let mut add = tx
                    .prepare("INSERT OR IGNORE INTO temp.gone_ino (i) VALUES (?1)")
                    .map_err(db_err)?;
                for i in &gone_inos {
                    add.execute([i]).map_err(db_err)?;
                }
            }
            let linked: Option<String> = tx
                .query_row(
                    "SELECT path FROM files WHERE location_id = ?1 AND ino IN \
                     (SELECT f.ino FROM files f JOIN temp.gone_ino g ON g.i = f.ino \
                      WHERE f.location_id = ?1 GROUP BY f.ino HAVING COUNT(*) > 1) LIMIT 1",
                    [loc],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db_err)?;
            if let Some(p) = linked {
                return walk(format!(
                    "--zfs-diff: {p} is one of several names of a file the diff removed or \
                     renamed, and zfs diff names one path per file; walked"
                ));
            }
        }
    }
    let outside = changes.iter().find(|c| {
        !c.path.starts_with(&vol.mount_point)
            || c.new_path
                .as_ref()
                .is_some_and(|n| !n.starts_with(&vol.mount_point))
    });
    if let Some(c) = outside {
        return walk(format!(
            "--zfs-diff: {} is not under the mountpoint {}; walked",
            c.path.display(),
            vol.mount_point.display()
        ));
    }
    Ok(ZfsPlan::Delta {
        snapshot: snap,
        creation,
        changes,
    })
}

/// A file's link count, as `lstat` sees it.
fn snap_nlink(p: &Path) -> io::Result<u64> {
    std::fs::symlink_metadata(p).map(|m| link_count(&m))
}

/// How many names a file has (1 where unknown).
#[cfg(unix)]
fn link_count(m: &std::fs::Metadata) -> u64 {
    std::os::unix::fs::MetadataExt::nlink(m)
}

#[cfg(not(unix))]
fn link_count(_m: &std::fs::Metadata) -> u64 {
    1
}

/// What [`apply_zfs_delta`] needs of the scan.
struct DeltaCtx<'a> {
    loc: i64,
    gen: i64,
    prefix: &'a str,
    vol: &'a Volume,
    walk_opts: &'a Options,
    progress: &'a Progress,
    /// When the scan began (racy folder times).
    start_ns: u64,
}

type Recorder<'r> = dyn FnMut(&Path, Option<&Stat>, &mut ScanSummary) -> rusqlite::Result<()> + 'r;

/// Bring the rows under the scan folder up to date from `zfs diff`:
/// every path it names (both names of a rename) is looked at again — a
/// file goes through the scan's own `record`, a folder that was created or
/// renamed is walked, anything gone (or no longer a file) loses its rows.
/// A folder that is only "modified" is not walked: each entry added to or
/// removed from it has a line of its own. Rows the diff cannot vouch for —
/// a file created after the snapshot (its inode change time is newer than
/// the snapshot, or unknown) could have been indexed and removed again
/// without any line, and a racy row may hide a same-tick write — are looked
/// at too. Returns how many entries could not be read.
fn apply_zfs_delta(
    tx: &Connection,
    plan: &ZfsPlan,
    cx: &DeltaCtx,
    record: &mut Recorder,
    sum: &mut ScanSummary,
) -> io::Result<u64> {
    let ZfsPlan::Delta {
        changes, creation, ..
    } = plan
    else {
        return Ok(0);
    };
    let rel_of = |p: &Path| -> Option<String> {
        p.strip_prefix(&cx.vol.mount_point)
            .ok()
            .and_then(Path::to_str)
            .map(str::to_string)
    };
    let mut unreadable = 0u64;
    let mut targets: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();
    for c in changes {
        if c.kind == crate::zfs::Kind::Modified && c.ftype == '/' {
            continue; // its entries have lines of their own
        }
        targets.insert(c.path.clone());
        if let Some(n) = &c.new_path {
            targets.insert(n.clone());
        }
        // A rename moves the rows first, so the files keep their hashes;
        // the new name is then looked at like any other.
        if let (crate::zfs::Kind::Renamed, Some(n)) = (c.kind, &c.new_path) {
            if let (Some(from), Some(to)) = (rel_of(&c.path), rel_of(n)) {
                if in_prefix(&from, cx.prefix) && in_prefix(&to, cx.prefix) {
                    move_rows(tx, cx.loc, &from, &to).map_err(db_err)?;
                }
            }
        }
    }
    // Rows the diff cannot vouch for (see above).
    {
        let mut st = tx
            .prepare(
                "SELECT path FROM files WHERE location_id = ?1 \
                 AND (ctime_ns IS NULL OR ctime_ns >= ?2 OR racy = 1)",
            )
            .map_err(db_err)?;
        let since = (*creation - 2).saturating_mul(1_000_000_000);
        let rows = st
            .query_map(params![cx.loc, since], |r| r.get::<_, String>(0))
            .map_err(db_err)?;
        for r in rows {
            let rel = r.map_err(db_err)?;
            if in_prefix(&rel, cx.prefix) {
                targets.insert(cx.vol.mount_point.join(rel));
            }
        }
    }
    // Sorted: a folder comes before what is under it, which its walk covers.
    let mut walked: Vec<PathBuf> = Vec::new();
    for abs in &targets {
        if cx.progress.cancelled() {
            break;
        }
        if walked.iter().any(|w| abs.starts_with(w)) {
            continue;
        }
        let Some(rel) = rel_of(abs) else {
            // Not UTF-8: never indexed; and its rows cannot be named.
            unreadable += 1;
            if sum.skipped_paths.len() < 32 {
                sum.skipped_paths.push(abs.to_string_lossy().into_owned());
            }
            continue;
        };
        if !in_prefix(&rel, cx.prefix) {
            continue;
        }
        match std::fs::symlink_metadata(abs) {
            Ok(m) if m.is_dir() => {
                let mut bound = Vec::new();
                let before = unreadable;
                unreadable += walk_into(
                    abs,
                    cx.walk_opts,
                    cx.progress,
                    &cx.vol.mount_point,
                    record,
                    sum,
                    &mut bound,
                    &mut Vec::new(),
                )?;
                if unreadable == before && !cx.progress.cancelled() {
                    sum.vanished += drop_vanished(tx, cx.loc, cx.gen, &rel, &bound, false)
                        .map_err(db_err)? as u64;
                }
                walked.push(abs.clone());
            }
            Ok(m) if m.is_file() => record(abs, Some(&stat_of(&m)), sum).map_err(db_err)?,
            // Unreadable is not gone: keep its rows, and the scan is not
            // complete (the next one walks).
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                unreadable += 1;
                if sum.skipped_paths.len() < 32 {
                    sum.skipped_paths.push(abs.to_string_lossy().into_owned());
                }
            }
            // Gone, or no longer a file the index keeps (a link, a socket…).
            Ok(_) | Err(_) => {
                sum.vanished += tx
                    .execute(
                        "DELETE FROM files WHERE location_id = ?1 AND (path = ?2 \
                         OR substr(path, 1, length(?2) + 1) = ?2 || '/')",
                        params![cx.loc, rel],
                    )
                    .map_err(db_err)? as u64;
            }
        }
    }
    Ok(unreadable)
}

/// Rename rows `from` (and everything under it) to `to`, replacing rows
/// already there. Index rows only.
fn move_rows(tx: &Connection, loc: i64, from: &str, to: &str) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM files WHERE location_id = ?1 AND (path = ?2 \
         OR substr(path, 1, length(?2) + 1) = ?2 || '/')",
        params![loc, to],
    )?;
    tx.execute(
        "UPDATE files SET path = ?3 || substr(path, length(?2) + 1) WHERE location_id = ?1 \
         AND (path = ?2 OR substr(path, 1, length(?2) + 1) = ?2 || '/')",
        params![loc, from, to],
    )?;
    Ok(())
}

/// After a scan with `--zfs-diff`: remember the newest snapshot taken
/// before this scan began as the next delta's start — only after a complete
/// scan, else forget it (the next scan walks).
#[allow(clippy::too_many_arguments)]
fn record_zfs_ref(
    tx: &Connection,
    loc: i64,
    vol: &Volume,
    prefix: &str,
    complete: bool,
    eligible: bool,
    start_ns: u64,
    probe: &Probe,
    sum: &mut ScanSummary,
) -> io::Result<()> {
    let clear = || {
        tx.execute(
            "UPDATE locations SET zfs_ref = NULL, zfs_ref_guid = NULL, zfs_ref_creation = NULL, \
             zfs_ds_guid = NULL, zfs_ref_root = NULL WHERE id = ?1",
            [loc],
        )
        .map(|_| ())
        .map_err(db_err)
    };
    let Some(ds) = vol.zfs_dataset.as_deref() else {
        return clear();
    };
    if !eligible {
        return clear();
    }
    if !complete {
        add_note(
            sum,
            "--zfs-diff: this scan was not complete, so the next one walks".into(),
        );
        return clear();
    }
    let found = (probe.zfs)(&crate::zfs::guid_args(ds))
        .map_err(|e| e.to_string())
        .and_then(|g| {
            let snaps = (probe.zfs)(&crate::zfs::list_args(ds))
                .map_err(|e| e.to_string())
                .and_then(|o| crate::zfs::parse_snapshots(&o))?;
            Ok((g.trim().to_string(), snaps))
        });
    match found {
        Ok((guid, snaps)) => match crate::zfs::newest_before(&snaps, start_ns) {
            Some(s) => {
                tx.execute(
                    "UPDATE locations SET zfs_ref = ?2, zfs_ref_guid = ?3, \
                     zfs_ref_creation = ?4, zfs_ds_guid = ?5, zfs_ref_root = ?6 WHERE id = ?1",
                    params![loc, s.name, s.guid, s.creation, guid, prefix],
                )
                .map_err(db_err)?;
                Ok(())
            }
            None => {
                add_note(
                    sum,
                    format!(
                        "--zfs-diff: {ds} has no snapshot taken before this scan; the next scan \
                         walks too (diskghost does not create snapshots)"
                    ),
                );
                clear()
            }
        },
        Err(e) => {
            add_note(sum, format!("--zfs-diff: {e}; the next scan walks too"));
            clear()
        }
    }
}

/// Add `note` to the summary's delta note (one sentence per reason).
fn add_note(sum: &mut ScanSummary, note: String) {
    match &mut sum.delta_note {
        Some(n) => {
            n.push_str("; ");
            n.push_str(&note);
        }
        None => sum.delta_note = Some(note),
    }
}

/// Walk `dir` (on the scan's volume) into `record`: every name of every
/// file; folders listed but not entered go to `bound`. Returns how many
/// entries could not be read.
#[allow(clippy::too_many_arguments)]
fn walk_into(
    dir: &Path,
    walk_opts: &Options,
    progress: &Progress,
    mount_point: &Path,
    record: &mut Recorder,
    sum: &mut ScanSummary,
    bound: &mut Vec<String>,
    dirs: &mut Vec<PathBuf>,
) -> io::Result<u64> {
    let mut unreadable = 0u64;
    let mut failed: Option<rusqlite::Error> = None;
    let _ = walk(dir, walk_opts, progress, |b| {
        unreadable += b.skipped;
        dirs.push(b.dir.clone());
        for (p, _) in &b.skips {
            if sum.skipped_paths.len() < 32 {
                sum.skipped_paths.push(p.to_string_lossy().into_owned());
            }
        }
        for d in &b.bound {
            match d.strip_prefix(mount_point).ok().and_then(Path::to_str) {
                Some(rel) => bound.push(rel.to_string()),
                // Cannot be protected by name: keep every row instead.
                None => {
                    unreadable += 1;
                    if sum.skipped_paths.len() < 32 {
                        sum.skipped_paths.push(d.to_string_lossy().into_owned());
                    }
                }
            }
        }
        if failed.is_some() {
            return;
        }
        // Every name of a hard-linked file is a row: the report needs
        // them all to tell one physical copy from several.
        for (p, st) in b.names_with_stats() {
            if let Err(e) = record(p, st, sum) {
                failed = Some(e);
                progress.cancel(); // stop the walk; the error is reported
                return;
            }
        }
    });
    match failed {
        Some(e) => Err(db_err(e)), // the transaction rolls back on drop
        None => Ok(unreadable),
    }
}

/// How an XFS scan learns what changed under its folder.
enum InodePlan {
    /// Not XFS: nothing to say.
    Off,
    /// Walk, and say why (no capability, BULKSTAT failed, options).
    Walk(String),
    /// Walk, then record the folder table: `inodes` holds every folder of
    /// the filesystem as BULKSTAT saw it before the walk.
    Establish {
        why: String,
        inodes: HashMap<u64, crate::xfs::InodeInfo>,
        source: InodeSource,
    },
    /// List only folders whose inode changed. XFS: `inodes` holds every
    /// folder and every inode a row names (absent = gone). btrfs: `inodes`
    /// holds exactly the inodes changed since the reference (absent =
    /// unchanged).
    Delta {
        inodes: HashMap<u64, crate::xfs::InodeInfo>,
        source: InodeSource,
    },
}

/// Where the inodes of an [`InodePlan`] come from.
#[derive(Debug, Clone, PartialEq, Eq)]
enum InodeSource {
    /// Every inode, from XFS BULKSTAT.
    Xfs,
    /// Inodes changed since a generation of a btrfs subvolume; `now` is
    /// the subvolume's generation read before anything was listed.
    Btrfs { subvol: String, now: u64 },
}

/// Decide whether this scan may use the XFS inode delta.
#[allow(clippy::too_many_arguments)]
fn inode_plan(
    tx: &Connection,
    loc: i64,
    vol: &Volume,
    root: &Path,
    root_dev: u64,
    prefix: &str,
    opts: &Options,
    probe: &Probe,
) -> io::Result<InodePlan> {
    let fs = vol.fstype.as_str();
    if fs != "xfs" && fs != "btrfs" {
        return Ok(InodePlan::Off);
    }
    // A bind mount of this same filesystem below the scan folder: the walk
    // enters it (same device), but mounting changes no folder's inode or
    // time, so the delta could not see it. Walk.
    if let Some(m) = (probe.mounts)().iter().find(|m| {
        m.dev == root_dev && m.mount_point != vol.mount_point && m.mount_point.starts_with(root)
    }) {
        return Ok(InodePlan::Walk(format!(
            "{fs}: {} is a second mount of this filesystem below the scan folder; walked",
            m.mount_point.display()
        )));
    }
    if !opts.exclude.is_empty() || opts.max_depth.is_some() || opts.follow_symlinks {
        return Ok(InodePlan::Walk(format!(
            "{fs}: the inode delta works without --exclude, --max-depth and --follow-symlinks; \
             walked"
        )));
    }
    if !(probe.cap_sys_admin)() {
        let what = if fs == "xfs" {
            "BULKSTAT"
        } else {
            "the btrfs tree search"
        };
        return Ok(InodePlan::Walk(format!(
            "{fs}: the inode delta reads {what}, which needs CAP_SYS_ADMIN; this process has \
             none (diskghost is never given it), so it walked"
        )));
    }
    type Ref = (Option<String>, Option<String>, Option<i64>, Option<String>);
    let (ref_root, ref_kind, ref_gen, ref_subvol): Ref = tx
        .query_row(
            "SELECT inode_ref_root, inode_ref_kind, inode_ref_gen, inode_ref_subvol \
             FROM locations WHERE id = ?1",
            [loc],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .map_err(db_err)?;
    let mut have_table = ref_root.as_deref() == Some(prefix) && ref_kind.as_deref() == Some(fs);
    if fs == "btrfs" {
        // The generation is read before anything is listed: whatever
        // changes from here on has a later transid.
        let sv = match (probe.btrfs_subvol)(root) {
            Ok(s) => s,
            Err(e) => {
                return Ok(InodePlan::Walk(format!(
                    "btrfs: subvolume info failed ({e}); walked"
                )))
            }
        };
        let subvol = format!("{}:{}", sv.treeid, sv.uuid);
        let source = InodeSource::Btrfs {
            subvol: subvol.clone(),
            now: sv.generation,
        };
        have_table = have_table && ref_subvol.as_deref() == Some(subvol.as_str());
        let since = match (have_table, ref_gen) {
            (true, Some(g)) => g as u64,
            _ => {
                return Ok(InodePlan::Establish {
                    why: "btrfs: no folder table from a complete scan of this folder and \
                          subvolume yet; walked, and recorded one"
                        .into(),
                    inodes: HashMap::new(),
                    source,
                })
            }
        };
        return Ok(match (probe.btrfs_changed)(root, since) {
            Ok(inodes) => InodePlan::Delta { inodes, source },
            Err(e) => InodePlan::Walk(format!("btrfs: tree search failed ({e}); walked")),
        });
    }
    let mut want: std::collections::HashSet<u64> = std::collections::HashSet::new();
    if have_table {
        for sql in [
            "SELECT path, ino FROM files WHERE location_id = ?1 AND ino <> 0",
            "SELECT path, ino FROM dirs WHERE location_id = ?1",
        ] {
            let mut st = tx.prepare(sql).map_err(db_err)?;
            let rows = st
                .query_map([loc], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
                .map_err(db_err)?;
            for r in rows {
                let (path, ino) = r.map_err(db_err)?;
                if in_prefix(&path, prefix) {
                    want.insert(ino as u64);
                }
            }
        }
    }
    let keep = |i: &crate::xfs::InodeInfo| i.is_dir() || want.contains(&i.ino);
    let inodes = match (probe.bulkstat)(&vol.mount_point, &keep) {
        Ok(m) => m,
        // EPERM in a user namespace, ENOTTY/EINVAL on an old kernel: walk.
        Err(e) => {
            return Ok(InodePlan::Walk(format!(
                "xfs: BULKSTAT failed ({e}); walked"
            )))
        }
    };
    Ok(if have_table {
        InodePlan::Delta {
            inodes,
            source: InodeSource::Xfs,
        }
    } else {
        InodePlan::Establish {
            why: "xfs: no folder table from a complete scan of this folder yet; walked, and \
                  recorded one"
                .into(),
            inodes,
            source: InodeSource::Xfs,
        }
    })
}

/// Rows of `rel` and everything under it, files and folders. Index rows only.
fn delete_under(tx: &Connection, loc: i64, rel: &str) -> rusqlite::Result<usize> {
    let mut n = 0;
    for t in ["files", "dirs"] {
        let sql = format!(
            "DELETE FROM {t} WHERE location_id = ?1 AND (?2 = '' OR path = ?2 \
             OR substr(path, 1, length(?2) + 1) = ?2 || '/')"
        );
        let k = tx.execute(&sql, params![loc, rel])?;
        if t == "files" {
            n += k;
        }
    }
    Ok(n)
}

/// The folder part of a relative path ('' for the mountpoint's own entries).
fn parent_rel(rel: &str) -> &str {
    rel.rfind('/').map_or("", |i| &rel[..i])
}

/// The `Stat` a BULKSTAT record stands for, as `stat_of` would make it.
fn stat_of_inode(i: &crate::xfs::InodeInfo, dev: u64) -> Stat {
    Stat {
        size: i.size,
        mtime_ns: i.mtime_ns,
        dev,
        ino: i.ino,
        ctime_ns: i.ctime_ns,
    }
}

/// Bring rows under the scan folder up to date from BULKSTAT: a folder
/// whose inode is gone or whose inode change time differs from the folder
/// table was changed (an entry was added, removed or renamed in it) and is
/// listed again — its files through the scan's own `record`, a subfolder
/// that is new or another inode walked whole, entries gone dropped. Every
/// other row is compared with its inode's BULKSTAT record through the same
/// `record` (the walk's predicate). Returns entries that could not be read.
#[allow(clippy::too_many_arguments)]
fn apply_inode_delta(
    tx: &Connection,
    plan: &InodePlan,
    cx: &DeltaCtx,
    root_dev: u64,
    record: &mut Recorder,
    sum: &mut ScanSummary,
    dirs_seen: &mut Vec<PathBuf>,
) -> io::Result<u64> {
    let InodePlan::Delta { inodes, source } = plan else {
        return Ok(0);
    };
    // XFS: every inode is in `inodes`, so an absent one is gone. btrfs:
    // only changed ones are, so an absent one did not change.
    let all = *source == InodeSource::Xfs;
    let mount = &cx.vol.mount_point;
    let mut unreadable = 0u64;
    let skip = |sum: &mut ScanSummary, p: &Path| {
        if sum.skipped_paths.len() < 32 {
            sum.skipped_paths.push(p.to_string_lossy().into_owned());
        }
    };
    // The folder table under the scan folder.
    let mut table: HashMap<String, (i64, Option<i64>)> = HashMap::new();
    {
        let mut st = tx
            .prepare("SELECT path, ino, ctime_ns FROM dirs WHERE location_id = ?1")
            .map_err(db_err)?;
        let rows = st
            .query_map([cx.loc], |r| {
                Ok((r.get::<_, String>(0)?, (r.get::<_, i64>(1)?, r.get(2)?)))
            })
            .map_err(db_err)?;
        for r in rows {
            let (path, v) = r.map_err(db_err)?;
            if in_prefix(&path, cx.prefix) {
                table.insert(path, v);
            }
        }
    }
    let changed = |ino: i64, ctime: Option<i64>| {
        if ino < 0 {
            return true; // a mountpoint: always looked at
        }
        match inodes.get(&(ino as u64)) {
            Some(i) if i.is_dir() && all => i.ctime_ns.map(to_sql) != ctime || ctime.is_none(),
            Some(_) => true,
            None => all,
        }
    };
    let mut dirty: Vec<String> = table
        .iter()
        .filter(|(_, (ino, ct))| changed(*ino, *ct))
        .map(|(p, _)| p.clone())
        .collect();
    dirty.sort();
    let dirty_set: std::collections::HashSet<String> = dirty.iter().cloned().collect();
    // Subtrees walked whole (new or replaced folders): nothing below needs
    // another look.
    let mut walked: Vec<String> = Vec::new();
    // Folders that are another filesystem's mountpoint (kept in the table
    // as always-changed, so an unmount is noticed).
    let mut mounts: Vec<String> = Vec::new();
    let under_walked = |walked: &[String], rel: &str| walked.iter().any(|w| in_prefix(rel, w));
    let mut set_ctime = tx
        .prepare("UPDATE dirs SET ctime_ns = ?3 WHERE location_id = ?1 AND path = ?2")
        .map_err(db_err)?;
    for d in &dirty {
        if cx.progress.cancelled() {
            break;
        }
        if under_walked(&walked, d) {
            continue;
        }
        let abs = mount.join(d);
        let (stored_ino, _) = table[d];
        let meta = match std::fs::symlink_metadata(&abs) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                sum.vanished += delete_under(tx, cx.loc, d).map_err(db_err)? as u64;
                continue;
            }
            Err(_) => {
                unreadable += 1;
                skip(sum, &abs);
                continue;
            }
        };
        let st = stat_of(&meta);
        if !meta.is_dir() {
            sum.vanished += delete_under(tx, cx.loc, d).map_err(db_err)? as u64;
            if meta.is_file() {
                record(&abs, Some(&st), sum).map_err(db_err)?;
            }
            continue;
        }
        if st.dev != root_dev {
            // Another filesystem is mounted here: its rows stay, as a walk
            // keeps rows under a mount it does not enter.
            mounts.push(d.clone());
            continue;
        }
        if to_sql(st.ino) != stored_ino {
            // Another folder under the same name: walk it whole.
            sum.vanished += delete_under(tx, cx.loc, d).map_err(db_err)? as u64;
            unreadable += walk_into(
                &abs,
                cx.walk_opts,
                cx.progress,
                mount,
                record,
                sum,
                &mut mounts,
                dirs_seen,
            )?;
            walked.push(d.clone());
            continue;
        }
        // List it again (one folder, not its subfolders).
        let entries = match std::fs::read_dir(&abs) {
            Ok(rd) => rd,
            Err(_) => {
                unreadable += 1;
                skip(sum, &abs);
                continue;
            }
        };
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut listed_ok = true;
        for e in entries {
            let Ok(e) = e else {
                unreadable += 1;
                listed_ok = false;
                continue;
            };
            let p = e.path();
            let Some(rel) = p
                .strip_prefix(mount)
                .ok()
                .and_then(Path::to_str)
                .map(str::to_string)
            else {
                unreadable += 1;
                skip(sum, &p);
                continue;
            };
            let m = match std::fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => {
                    unreadable += 1;
                    skip(sum, &p);
                    listed_ok = false;
                    seen.insert(rel);
                    continue;
                }
            };
            let es = stat_of(&m);
            if m.is_file() {
                record(&p, Some(&es), sum).map_err(db_err)?;
                seen.insert(rel);
            } else if m.is_dir() {
                seen.insert(rel.clone());
                if es.dev != root_dev {
                    mounts.push(rel.clone()); // another mount: not entered
                    continue;
                }
                if table.get(&rel).map(|(i, _)| *i) == Some(to_sql(es.ino)) {
                    continue; // known: its own inode says whether it changed
                }
                sum.vanished += delete_under(tx, cx.loc, &rel).map_err(db_err)? as u64;
                let mut bound = Vec::new();
                let before = unreadable;
                unreadable += walk_into(
                    &p,
                    cx.walk_opts,
                    cx.progress,
                    mount,
                    record,
                    sum,
                    &mut bound,
                    dirs_seen,
                )?;
                if unreadable == before {
                    sum.vanished += drop_vanished(tx, cx.loc, cx.gen, &rel, &bound, false)
                        .map_err(db_err)? as u64;
                }
                mounts.extend(bound);
                walked.push(rel);
            }
        }
        if listed_ok {
            // Entries of this folder that are gone: file rows directly in
            // it, and folders (with all below) the table has under it.
            let mut gone: Vec<String> = Vec::new();
            {
                let mut st = tx
                    .prepare(
                        "SELECT path FROM files WHERE location_id = ?1 AND (?2 = '' OR \
                         substr(path, 1, length(?2) + 1) = ?2 || '/')",
                    )
                    .map_err(db_err)?;
                let rows = st
                    .query_map(params![cx.loc, d], |r| r.get::<_, String>(0))
                    .map_err(db_err)?;
                for r in rows {
                    let path = r.map_err(db_err)?;
                    if parent_rel(&path) == d && !seen.contains(&path) {
                        gone.push(path);
                    }
                }
            }
            for path in table.keys() {
                if path != d && parent_rel(path) == d && !seen.contains(path) {
                    gone.push(path.clone());
                }
            }
            for g in gone {
                sum.vanished += delete_under(tx, cx.loc, &g).map_err(db_err)? as u64;
            }
            // A time within the racy window cannot vouch for "no change
            // since": store none, so the next scan lists it again.
            let ct = inodes
                .get(&st.ino)
                .and_then(|i| i.ctime_ns)
                .filter(|c| !is_racy(*c, cx.start_ns))
                .map(to_sql);
            set_ctime.execute(params![cx.loc, d, ct]).map_err(db_err)?;
        } else {
            // Not fully listed: the next scan must list it again.
            set_ctime
                .execute(params![cx.loc, d, Option::<i64>::None])
                .map_err(db_err)?;
        }
    }
    // Rows in folders that did not change: compared with their inode.
    let mut rows: Vec<(String, i64, i64, i64, Option<i64>, bool)> = Vec::new();
    {
        let mut st = tx
            .prepare(
                "SELECT path, ino, size, mtime_ns, ctime_ns, racy FROM files WHERE location_id = ?1",
            )
            .map_err(db_err)?;
        let it = st
            .query_map([cx.loc], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })
            .map_err(db_err)?;
        for r in it {
            let r: (String, i64, i64, i64, Option<i64>, bool) = r.map_err(db_err)?;
            if in_prefix(&r.0, cx.prefix)
                && !dirty_set.contains(parent_rel(&r.0))
                && !under_walked(&walked, &r.0)
            {
                rows.push(r);
            }
        }
    }
    for (path, ino, size, mtime, ctime, racy) in rows {
        if cx.progress.cancelled() {
            break;
        }
        let abs = mount.join(&path);
        if !all && !inodes.contains_key(&(ino as u64)) {
            continue; // btrfs: its inode did not change
        }
        match inodes.get(&(ino as u64)) {
            Some(i) if i.is_file() => {
                let same = (to_sql(i.size), to_sql(i.mtime_ns), i.ctime_ns.map(to_sql))
                    == (size, mtime, ctime);
                if !same || racy {
                    record(&abs, Some(&stat_of_inode(i, root_dev)), sum).map_err(db_err)?;
                }
            }
            // Gone or not a file any more although its folder did not
            // change (an inode number reused?): ask the path itself.
            _ => match std::fs::symlink_metadata(&abs) {
                Ok(m) if m.is_file() => record(&abs, Some(&stat_of(&m)), sum).map_err(db_err)?,
                Ok(_) => {
                    sum.vanished += delete_under(tx, cx.loc, &path).map_err(db_err)? as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    sum.vanished += delete_under(tx, cx.loc, &path).map_err(db_err)? as u64;
                }
                Err(_) => {
                    unreadable += 1;
                    skip(sum, &abs);
                }
            },
        }
    }
    // Folders walked whole join the table (their times from BULKSTAT).
    add_dirs(
        tx,
        cx.loc,
        mount,
        dirs_seen,
        &mounts,
        inodes,
        root_dev,
        cx.start_ns,
    )
    .map_err(db_err)?;
    Ok(unreadable)
}

/// Add (or replace) folder-table rows for `dirs`, with their inode change
/// time from the pre-scan BULKSTAT pass (`NULL` when it did not see the
/// folder: the next scan lists it again).
#[allow(clippy::too_many_arguments)]
fn add_dirs(
    tx: &Connection,
    loc: i64,
    mount: &Path,
    dirs: &[PathBuf],
    mounts: &[String],
    inodes: &HashMap<u64, crate::xfs::InodeInfo>,
    root_dev: u64,
    start_ns: u64,
) -> rusqlite::Result<()> {
    let mut put = tx.prepare(
        "INSERT OR REPLACE INTO dirs (location_id, path, ino, ctime_ns) VALUES (?1, ?2, ?3, ?4)",
    )?;
    for d in dirs {
        let Some(rel) = d.strip_prefix(mount).ok().and_then(Path::to_str) else {
            continue;
        };
        let Ok(m) = std::fs::symlink_metadata(d) else {
            continue;
        };
        let st = stat_of(&m);
        if !m.is_dir() || st.dev != root_dev {
            continue;
        }
        let ct = inodes
            .get(&st.ino)
            .filter(|i| i.is_dir())
            .and_then(|i| i.ctime_ns)
            .filter(|c| !is_racy(*c, start_ns))
            .map(to_sql);
        put.execute(params![loc, rel, to_sql(st.ino), ct])?;
    }
    // Mountpoints of other filesystems: inode -1 never matches, so each
    // scan looks at them again — and walks one that is no longer mounted
    // (an unmount does not change the parent folder's time).
    for m in mounts {
        put.execute(params![loc, m, -1i64, Option::<i64>::None])?;
    }
    Ok(())
}

/// After every scan: keep the folder table only after a complete scan that
/// read BULKSTAT first; any other scan of the location forgets it.
#[allow(clippy::too_many_arguments)]
fn record_inode_ref(
    tx: &Connection,
    loc: i64,
    prefix: &str,
    plan: &InodePlan,
    complete: bool,
    dirs_seen: &[PathBuf],
    mounts: &[String],
    root_dev: u64,
    start_ns: u64,
) -> io::Result<()> {
    let forget = || -> io::Result<()> {
        tx.execute("DELETE FROM dirs WHERE location_id = ?1", [loc])
            .map_err(db_err)?;
        tx.execute(
            "UPDATE locations SET inode_ref_root = NULL, inode_ref_kind = NULL, \
             inode_ref_gen = NULL, inode_ref_subvol = NULL WHERE id = ?1",
            [loc],
        )
        .map_err(db_err)?;
        Ok(())
    };
    let set_ref = |source: &InodeSource| -> io::Result<()> {
        let (kind, gen, subvol) = match source {
            InodeSource::Xfs => ("xfs", None, None),
            InodeSource::Btrfs { subvol, now } => ("btrfs", Some(to_sql(*now)), Some(subvol)),
        };
        tx.execute(
            "UPDATE locations SET inode_ref_root = ?2, inode_ref_kind = ?3, inode_ref_gen = ?4, \
             inode_ref_subvol = ?5 WHERE id = ?1",
            params![loc, prefix, kind, gen, subvol],
        )
        .map_err(db_err)?;
        Ok(())
    };
    match plan {
        InodePlan::Establish { inodes, source, .. } if complete => {
            forget()?;
            let mount = tx
                .query_row("SELECT root FROM locations WHERE id = ?1", [loc], |r| {
                    r.get::<_, String>(0)
                })
                .map_err(db_err)?;
            add_dirs(
                tx,
                loc,
                Path::new(&mount),
                dirs_seen,
                mounts,
                inodes,
                root_dev,
                start_ns,
            )
            .map_err(db_err)?;
            set_ref(source)
        }
        // The next delta starts from this scan's own pre-listing reference.
        InodePlan::Delta { source, .. } if complete => set_ref(source),
        _ => forget(),
    }
}

/// Drop rows of location `loc` under `prefix` that scan generation `gen`
/// did not see, except under `bound` (relative paths the walk listed but did
/// not enter). Index rows only. Remote scans pass
/// `preserve_unknown_coordinates`: an unknown-generation row cannot be read
/// as a current-coordinate path at all, so its absence from this walk is not
/// proof that the file it may describe vanished.
fn drop_vanished(
    conn: &Connection,
    loc: i64,
    gen: i64,
    prefix: &str,
    bound: &[String],
    preserve_unknown_coordinates: bool,
) -> rusqlite::Result<usize> {
    conn.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS bound (p TEXT PRIMARY KEY); DELETE FROM temp.bound;",
    )?;
    {
        let mut add = conn.prepare_cached("INSERT OR IGNORE INTO temp.bound (p) VALUES (?1)")?;
        for b in bound {
            add.execute([b])?;
        }
    }
    // A non-empty scan root is one contiguous range of the `(location_id,
    // path)` primary key: its descendants start with `prefix/` and sort
    // before `prefix0` because `/` is the byte before `0`. Using that range
    // is what keeps vanish-cleanup of five files inside a huge filesystem
    // proportional to those five files. The equality form is unnecessary:
    // the scan root itself is a directory, never a file row.
    let keep_unknown = u8::from(preserve_unknown_coordinates);
    if prefix.is_empty() {
        // Prefix match by `substr`, not LIKE: `_` and `%` occur in file names.
        conn.execute(
            "DELETE FROM files WHERE location_id = ?1 AND seen <> ?2 \
             AND (?3 = 0 OR coordinate_version <> 0) \
             AND NOT EXISTS (SELECT 1 FROM temp.bound b WHERE files.path = b.p \
                             OR substr(files.path, 1, length(b.p) + 1) = b.p || '/')",
            params![loc, gen, keep_unknown],
        )
    } else {
        // If this directory replaced what used to be a file, that stale row
        // is exactly `prefix`; descendants are the primary-key range below.
        let exact = conn.execute(
            "DELETE FROM files WHERE location_id = ?1 AND seen <> ?2 AND path = ?3 \
             AND (?4 = 0 OR coordinate_version <> 0)",
            params![loc, gen, prefix, keep_unknown],
        )?;
        let lower = format!("{prefix}/");
        let upper = format!("{prefix}0");
        let range = conn.execute(
            "DELETE FROM files WHERE location_id = ?1 AND seen <> ?2 \
             AND path >= ?3 AND path < ?4 \
             AND (?5 = 0 OR coordinate_version <> 0) \
             AND NOT EXISTS (SELECT 1 FROM temp.bound b WHERE files.path = b.p \
                             OR substr(files.path, 1, length(b.p) + 1) = b.p || '/')",
            params![loc, gen, lower, upper, keep_unknown],
        )?;
        Ok(exact + range)
    }
}

/// A row whose content has to be sampled.
struct Pending {
    location_id: i64,
    uuid: String,
    root: PathBuf,
    path: String,
    abs: PathBuf,
    size: i64,
    mtime_ns: i64,
    ino: i64,
    /// The location stores inode 0 (see [`inode_numbers_stable`]).
    ino_stable: bool,
}

/// Local rows this scan must sample. The trigger set is only the scanned
/// folder's undigested rows. A collision size found there is then looked up
/// exactly once through `files_size`, so same-size rows outside the folder
/// (including other locations) are still sampled without touching unrelated
/// rows. Racy rows of the scan target are added even when their size is
/// unique: their sample is the evidence the next scan trusts.
fn local_pending(
    conn: &Connection,
    scan_loc: i64,
    scan_prefix: &str,
) -> rusqlite::Result<Vec<Pending>> {
    let (scan_uuid, scan_root, scan_ino_stable): (String, String, bool) = conn.query_row(
        "SELECT uuid, root, ino_stable FROM locations WHERE id = ?1",
        [scan_loc],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let scan_root = PathBuf::from(scan_root);
    let mut out = BTreeMap::new();
    let mut collision_sizes = HashSet::new();
    let mut collision_by_size = HashMap::new();
    scan_scope_candidates(conn, scan_loc, scan_prefix, false, |c| {
        if c.racy {
            out.insert(
                (scan_loc, c.path.clone()),
                Pending {
                    location_id: scan_loc,
                    uuid: scan_uuid.clone(),
                    root: scan_root.clone(),
                    abs: scan_root.join(&c.path),
                    path: c.path.clone(),
                    size: c.size,
                    mtime_ns: c.mtime_ns,
                    ino: c.ino,
                    ino_stable: scan_ino_stable,
                },
            );
        }
        let collides = match collision_by_size.get(&c.size) {
            Some(v) => *v,
            None => {
                let v = size_collides(conn, scan_loc, &c.path, c.size)?;
                collision_by_size.insert(c.size, v);
                v
            }
        };
        if collides {
            collision_sizes.insert(c.size);
        }
        Ok(())
    })?;
    for size in collision_sizes {
        let mut st = conn.prepare(LOCAL_SIZE_ROWS_SQL)?;
        let rows = st.query_map([size], |r| {
            let location_id = r.get::<_, i64>(0)?;
            let uuid = r.get::<_, String>(1)?;
            let root = PathBuf::from(r.get::<_, String>(2)?);
            let ino_stable = r.get::<_, bool>(3)?;
            let path = r.get::<_, String>(4)?;
            Ok(Pending {
                location_id,
                uuid,
                abs: root.join(&path),
                root,
                path,
                size: r.get(5)?,
                mtime_ns: r.get(6)?,
                ino: r.get(7)?,
                ino_stable,
            })
        })?;
        for row in rows {
            let p = row?;
            out.insert((p.location_id, p.path.clone()), p);
        }
    }
    Ok(out.into_values().collect())
}

/// Read the two ends of every indexed file that has no sample yet and whose
/// size collides with another indexed file (same size = potential copy) or
/// that is racy (its sample is what the next scan judges it by), on every
/// location that is online now. Each file is re-`stat`ed first and
/// only read while it still matches its row; anything else waits for the
/// next scan of its volume. Returns how many files were sampled.
fn sample_collisions(
    idx: &Index,
    progress: &Progress,
    probe: &Probe,
    scan_loc: i64,
    scan_prefix: &str,
) -> io::Result<u64> {
    let pending = local_pending(&idx.conn, scan_loc, scan_prefix).map_err(db_err)?;
    let mut online: HashMap<i64, bool> = HashMap::new();
    let pending: Vec<Pending> = pending
        .into_iter()
        .filter(|p| {
            *online
                .entry(p.location_id)
                .or_insert_with(|| (probe.online)(&p.root, &p.uuid))
        })
        .collect();
    if pending.is_empty() {
        return Ok(0);
    }
    let bytes = pending
        .iter()
        .map(|p| (p.size as u64).min(2 * 16 * 1024))
        .sum();
    progress.enter(phase::SAMPLE, pending.len() as u64, bytes);
    let read: Vec<(&Pending, Sampled)> = pending
        .par_iter()
        .filter_map(|p| {
            if progress.cancelled() {
                return None;
            }
            // Still the file the row describes? Otherwise leave it NULL.
            let st = stat_of(&std::fs::metadata(&p.abs).ok()?);
            let ino = if p.ino_stable { to_sql(st.ino) } else { 0 };
            let stored_ino = if p.ino_stable { p.ino } else { 0 };
            if (to_sql(st.size), to_sql(st.mtime_ns), ino) != (p.size, p.mtime_ns, stored_ino) {
                return None;
            }
            (probe.on_read)(&p.abs);
            let sampled = sample_file(&p.abs, st.size)?;
            progress.files.fetch_add(1, Ordering::Relaxed);
            progress
                .bytes
                .fetch_add(st.size.min(2 * 16 * 1024), Ordering::Relaxed);
            Some((p, sampled))
        })
        .collect();
    let tx = idx.conn.unchecked_transaction().map_err(db_err)?;
    let mut n = 0;
    {
        // The row must still be the one that was read (a concurrent scan may
        // have reset it meanwhile).
        let mut set = tx
            .prepare_cached(
                "UPDATE files SET sample = ?3, full = COALESCE(?4, full), \
                 ino = CASE WHEN ?8 = 0 THEN 0 ELSE ino END \
                 WHERE location_id = ?1 AND path = ?2 AND size = ?5 AND mtime_ns = ?6 \
                 AND ((?8 = 1 AND ino = ?7) OR ?8 = 0)",
            )
            .map_err(db_err)?;
        for (p, s) in &read {
            n += set
                .execute(params![
                    p.location_id,
                    p.path,
                    &s.sample[..],
                    s.full.as_ref().map(|f| &f[..]),
                    p.size,
                    p.mtime_ns,
                    p.ino,
                    p.ino_stable
                ])
                .map_err(db_err)? as u64;
        }
    }
    tx.commit().map_err(db_err)?;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::walk::parse_mountinfo_entry;

    // ---- fixtures -------------------------------------------------------

    /// A fresh directory owned by this test alone. Tests create and delete
    /// files only inside it — never anywhere else (owner's hard safety rule).
    fn tmpdir(label: &str) -> PathBuf {
        let mut d = std::env::temp_dir();
        d.push(format!("diskghost-index-{}-{label}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::canonicalize(&d).unwrap()
    }

    fn open_db(dir: &Path) -> Index {
        Index::open(&dir.join("db").join("index.db")).unwrap()
    }

    fn row_count(idx: &Index) -> i64 {
        idx.conn
            .query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0))
            .unwrap()
    }

    // ---- volume identity (pure, fixture mountinfo) ----------------------

    const MOUNTINFO: &str = "\
35 2 0:30 / / rw,relatime shared:1 - btrfs /dev/nvme1n1p2 rw,ssd,subvolid=5,subvol=/
36 35 0:44 /@home /home rw,relatime shared:2 - btrfs /dev/nvme1n1p2 rw,subvolid=257,subvol=/@home
31 35 0:27 / /run rw,nosuid,nodev - tmpfs tmpfs rw,size=13179404k
2309 35 8:2 / /media/u/Big\\040Disk\\0401 rw,nosuid,nodev,relatime shared:1706 - exfat /dev/sda2 rw
2702 35 8:3 / /media/u/usb_stick rw,relatime shared:1858 - ext4 /dev/sda3 rw
2703 35 8:3 /data /srv/data rw,relatime - ext4 /dev/sda3 rw
2840 35 0:85 / /var/lib/docker/merged rw,relatime - overlay overlay rw,lowerdir=/x
";

    fn mounts() -> Vec<MountEntry> {
        MOUNTINFO
            .lines()
            .filter_map(parse_mountinfo_entry)
            .collect()
    }

    fn by_uuid(source: &str) -> Option<String> {
        match source {
            "/dev/nvme1n1p2" => Some("1111-root".into()),
            "/dev/sda2" => Some("2222-BIG".into()),
            "/dev/sda3" => Some("3333-portable".into()),
            _ => None,
        }
    }

    #[test]
    fn mountinfo_entry_decodes_octal_escapes() {
        let m = mounts();
        let x9 = m.iter().find(|e| e.source == "/dev/sda2").unwrap();
        assert_eq!(x9.mount_point, PathBuf::from("/media/u/Big Disk 1"));
        assert_eq!((x9.major, x9.minor), (8, 2));
        assert_eq!(x9.fstype, "exfat");
        assert_eq!(x9.root, "/");
    }

    #[test]
    fn exfat_and_fat_mounts_do_not_keep_inode_numbers() {
        // fs/exfat/inode.c and fs/fat/inode.c assign iunique() numbers.
        for t in ["exfat", "vfat", "msdos"] {
            assert!(!inode_numbers_stable(t), "{t}");
        }
        // Kernel drivers with persistent inode numbers. `fuseblk` is not
        // asserted: exfat-fuse also mounts as `fuseblk` (unverified here).
        for t in ["ext4", "xfs", "btrfs", "f2fs", "ntfs3", "tmpfs"] {
            assert!(inode_numbers_stable(t), "{t}");
        }
        // Decided from the live mount table's fstype (fixture line: exfat).
        let x9 = resolve_volume(
            &mounts(),
            crate::walk::makedev(8, 2),
            Path::new("/media/u/Big Disk 1/a.jpg"),
            &by_uuid,
        )
        .unwrap();
        assert!(!x9.ino_stable);
        let ext4 = resolve_volume(
            &mounts(),
            crate::walk::makedev(8, 3),
            Path::new("/media/u/usb_stick/a"),
            &by_uuid,
        )
        .unwrap();
        assert!(ext4.ino_stable);
    }

    #[test]
    fn a_version_5_index_migrates_to_6_keeping_its_rows() {
        let d = tmpdir("v5");
        let path = d.join("index.db");
        {
            let c = Connection::open(&path).unwrap();
            for m in &MIGRATIONS[..5] {
                c.execute_batch(m).unwrap();
            }
            c.pragma_update(None, "user_version", 5).unwrap();
            c.execute(
                "INSERT INTO locations (uuid, root, online, last_seen) VALUES ('v', '/x', 1, 1)",
                [],
            )
            .unwrap();
            c.execute(
                "INSERT INTO files (location_id, path, size, mtime_ns, dev, ino, sample, seen) \
                 VALUES (1, 'a', 5, 7, 1, 42, ?1, 1)",
                [vec![3u8; 32]],
            )
            .unwrap();
        }
        let idx = Index::open(&path).unwrap();
        let row: (i64, bool, bool, Vec<u8>) = idx
            .conn
            .query_row(
                "SELECT f.ino, f.racy, l.ino_stable, f.sample FROM files f \
                 JOIN locations l ON l.id = f.location_id",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            row,
            (42, false, true, vec![3u8; 32]),
            "rows and hashes kept"
        );
    }

    #[test]
    fn plain_mount_resolves_to_filesystem_uuid() {
        let dev = crate::walk::makedev(8, 2);
        let v = resolve_volume(
            &mounts(),
            dev,
            Path::new("/media/u/Big Disk 1/photos/a.jpg"),
            &by_uuid,
        )
        .unwrap();
        assert_eq!(v.key, "2222-BIG");
        assert_eq!(v.mount_point, PathBuf::from("/media/u/Big Disk 1"));
    }

    #[test]
    fn bind_mount_or_subvolume_keeps_its_filesystem_root_in_the_key() {
        // Same filesystem, different visible subtree: the files under /srv/data
        // are not the files under /media/u/usb_stick, so the key differs.
        let dev = crate::walk::makedev(8, 3);
        let v = resolve_volume(&mounts(), dev, Path::new("/srv/data/x"), &by_uuid).unwrap();
        assert_eq!(v.key, "3333-portable:/data");
        assert_eq!(v.mount_point, PathBuf::from("/srv/data"));
        let home = resolve_volume(
            &mounts(),
            crate::walk::makedev(0, 44),
            Path::new("/home/u/f"),
            &by_uuid,
        )
        .unwrap();
        assert_eq!(home.key, "1111-root:/@home");
    }

    #[test]
    fn pseudo_filesystems_fall_back_to_the_device_number() {
        let v = resolve_volume(
            &mounts(),
            crate::walk::makedev(0, 27),
            Path::new("/run/x"),
            &by_uuid,
        )
        .unwrap();
        assert_eq!(v.key, "dev:0:27");
        assert_eq!(v.mount_point, PathBuf::from("/run"));
        let o = resolve_volume(
            &mounts(),
            crate::walk::makedev(0, 85),
            Path::new("/var/lib/docker/merged/etc"),
            &by_uuid,
        )
        .unwrap();
        assert_eq!(o.key, "dev:0:85");
    }

    #[test]
    fn btrfs_nested_subvolume_belongs_to_the_enclosing_mount() {
        // `stat` on a nested btrfs subvolume reports an anonymous device that
        // mountinfo never lists; the volume is still the enclosing filesystem.
        let v = resolve_volume(
            &mounts(),
            crate::walk::makedev(0, 31),
            Path::new("/tmp/x"),
            &by_uuid,
        )
        .unwrap();
        assert_eq!(v.key, "1111-root");
        assert_eq!(v.mount_point, PathBuf::from("/"));
    }

    #[test]
    fn unknown_device_on_a_non_btrfs_mount_is_not_guessed() {
        assert_eq!(
            resolve_volume(
                &mounts(),
                crate::walk::makedev(9, 9),
                Path::new("/media/u/usb_stick/x"),
                &by_uuid
            ),
            None
        );
    }

    #[test]
    fn cow_filesystem_magics() {
        for m in [
            0x9123_683e,
            0x2fc1_2fc1,
            0x5846_5342,
            0xca45_1a4e,
            0x794c_7630,
        ] {
            assert!(is_cow_magic(m), "{m:#x}");
        }
        for m in [0xef53, 0x0102_1994, 0x6969, 0x5346_544e] {
            assert!(!is_cow_magic(m), "{m:#x}");
        }
    }

    // ---- schema ---------------------------------------------------------

    #[test]
    fn a_version_2_index_migrates_to_3_keeping_its_rows() {
        let d = tmpdir("migrate-v2");
        let path = d.join("db/index.db");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch(MIGRATIONS[0]).unwrap();
            c.execute_batch(MIGRATIONS[1]).unwrap();
            c.pragma_update(None, "user_version", 2).unwrap();
            c.execute("UPDATE meta SET value = 2 WHERE key = 'schema_version'", [])
                .unwrap();
        }
        {
            let idx = Index::open(&path).unwrap();
            insert_location(&idx, "old-vol", "/nowhere-old");
        }
        // Downgrade the version mark again to replay v2 → v3 on real rows.
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch("DROP TABLE IF EXISTS scan_roots").unwrap();
            // v5 and v6 added columns: take them away again, as v2 had none.
            c.execute_batch(
                "DROP INDEX IF EXISTS files_location_ino; \
                 DROP INDEX IF EXISTS files_unknown_coordinates; \
                 ALTER TABLE locations DROP COLUMN transport; \
                 ALTER TABLE locations DROP COLUMN ino_stable; \
                 ALTER TABLE files DROP COLUMN racy; \
                 ALTER TABLE files DROP COLUMN ctime_ns; \
                 ALTER TABLE files DROP COLUMN coordinate_version; \
                 ALTER TABLE locations DROP COLUMN zfs_ref; \
                 ALTER TABLE locations DROP COLUMN zfs_ref_guid; \
                 ALTER TABLE locations DROP COLUMN zfs_ref_creation; \
                 ALTER TABLE locations DROP COLUMN zfs_ds_guid; \
                 ALTER TABLE locations DROP COLUMN zfs_ref_root; \
                 ALTER TABLE locations DROP COLUMN inode_ref_root; \
                 ALTER TABLE locations DROP COLUMN inode_ref_kind; \
                 ALTER TABLE locations DROP COLUMN inode_ref_gen; \
                 ALTER TABLE locations DROP COLUMN inode_ref_subvol; \
                 DROP TABLE dirs;",
            )
            .unwrap();
            c.pragma_update(None, "user_version", 2).unwrap();
        }
        let idx = Index::open(&path).unwrap();
        let v: i64 = idx
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, SCHEMA_VERSION);
        let mv: i64 = idx
            .conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'schema_version'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(mv, SCHEMA_VERSION);
        assert_eq!(row_count(&idx), 3, "files survive the migration");
        let st = idx.status().unwrap();
        assert_eq!(st.len(), 1);
        assert!(st[0].roots.is_empty(), "an old index knows no scan roots");
        let n: i64 = idx
            .conn
            .query_row("SELECT COUNT(*) FROM scan_roots", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn a_newer_schema_is_refused() {
        let d = tmpdir("newer");
        drop(open_db(&d));
        let c = Connection::open(d.join("db/index.db")).unwrap();
        c.pragma_update(None, "user_version", 99).unwrap();
        drop(c);
        assert!(Index::open(&d.join("db/index.db")).is_err());
    }

    #[test]
    fn pending_queries_use_scoped_primary_keys_and_exact_size_indexes() {
        let d = tmpdir("pending-plan");
        let idx = open_db(&d);
        let scoped = "SELECT path, size, mtime_ns, ino, racy FROM files \
             WHERE location_id = ?1 AND sample IS NULL AND size > 0 \
             AND path >= ?2 AND path < ?3 ORDER BY path";
        for (sql, args, want, forbidden) in [
            (
                scoped,
                vec!["1", "a/", "a0"],
                "SEARCH files USING PRIMARY KEY (location_id=? AND path>? AND path<?)",
                "SCAN files",
            ),
            (
                SIZE_COLLISION_SQL,
                vec!["1", "1", "x"],
                "SEARCH x USING INDEX files_size (size=?)",
                "SCAN x",
            ),
            (
                LOCAL_SIZE_ROWS_SQL,
                vec!["1"],
                "SEARCH f USING INDEX files_size (size=?)",
                "SCAN f",
            ),
            (
                REMOTE_SIZE_ROWS_SQL,
                vec!["1", "1"],
                "SEARCH files USING INDEX files_size (size=?",
                "SCAN files",
            ),
        ] {
            let explain = format!("EXPLAIN QUERY PLAN {sql}");
            let mut st = idx.conn.prepare(&explain).unwrap();
            let rows = st
                .query_map(rusqlite::params_from_iter(args), |r| r.get::<_, String>(3))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert!(
                rows.iter().any(|r| r.contains(want)),
                "{want} missing from plan: {rows:?}"
            );
            assert!(
                !rows.iter().any(|r| r.contains(forbidden)),
                "{forbidden} must not appear in plan: {rows:?}"
            );
            assert!(
                !rows.iter().any(|r| r.contains("LIST SUBQUERY")),
                "duplicate sizes must not be materialized wholesale: {rows:?}"
            );
        }
    }

    #[test]
    fn collision_lookup_remains_global_across_locations() {
        let d = tmpdir("global-collision");
        let root_a = d.join("a");
        let root_b = d.join("b");
        std::fs::create_dir_all(&root_a).unwrap();
        std::fs::create_dir_all(&root_b).unwrap();
        std::fs::write(root_a.join("same.bin"), [7u8; 128]).unwrap();
        std::fs::create_dir_all(root_b.join("scan")).unwrap();
        std::fs::write(root_b.join("scan/same.bin"), [7u8; 128]).unwrap();
        let idx = open_db(&d);
        for (id, root, rel) in [(1, &root_a, "same.bin"), (2, &root_b, "scan/same.bin")] {
            idx.conn
                .execute(
                    "INSERT INTO locations (id, uuid, root, online, last_seen) \
                     VALUES (?1, ?2, ?3, 1, 1)",
                    params![id, format!("vol-{id}"), root.to_string_lossy()],
                )
                .unwrap();
            let meta = std::fs::metadata(root.join(rel)).unwrap();
            let st = stat_of(&meta);
            idx.conn
                .execute(
                    "INSERT INTO files (location_id, path, size, mtime_ns, dev, ino, seen) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1)",
                    params![
                        id,
                        rel,
                        to_sql(st.size),
                        to_sql(st.mtime_ns),
                        to_sql(st.dev),
                        to_sql(st.ino)
                    ],
                )
                .unwrap();
        }
        let online = |_: &Path, _: &str| true;
        let probe = Probe {
            online: &online,
            ..Probe::REAL
        };
        let n = sample_collisions(&idx, &Progress::default(), &probe, 2, "scan").unwrap();
        assert_eq!(
            n, 2,
            "same-size rows in different locations both sample, even outside the scan folder"
        );
        let sampled: i64 = idx
            .conn
            .query_row(
                "SELECT COUNT(*) FROM files WHERE sample IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(sampled, 2);
    }

    // ---- scanning -------------------------------------------------------

    #[test]
    fn refuses_gvfs_as_an_explicit_index_root() {
        let d = tmpdir("gvfs-root");
        let idx = open_db(&d);
        let probe = Probe {
            volume: &|root| {
                Ok(Volume {
                    key: "dev:0:78".into(),
                    mount_point: root.to_path_buf(),
                    ino_stable: false,
                    zfs_dataset: None,
                    fstype: GVFS_FUSE.into(),
                })
            },
            ..Probe::REAL
        };
        let error =
            scan_with(&idx, &d, &Options::default(), &Progress::default(), &probe).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(idx.status_without_remote_probe().unwrap().is_empty());
        drop(idx);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn legacy_session_locations_stay_offline_and_can_be_forgotten() {
        let d = tmpdir("legacy-gvfs");
        let idx = open_db(&d);
        idx.conn
            .execute(
                "INSERT INTO locations (uuid, root, online) VALUES (?1, ?2, 1)",
                ["dev:0:78", "/run/user/1234/gvfs"],
            )
            .unwrap();
        assert!(is_session_gvfs(Path::new("/run/user/1234/gvfs/share")));
        assert!(!is_session_gvfs(Path::new("/run/user/1234/gvfs-backup")));
        let status = idx.status_without_remote_probe().unwrap();
        assert_eq!(status.len(), 1);
        assert!(!status[0].online);
        assert!(idx.forget(&status[0].uuid).unwrap());
        drop(idx);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn rows_under_unentered_mounts_are_not_vanished() {
        // A nested btrfs subvolume (or any mount the walk lists but does not
        // enter) shares the location of its parent on this design: its rows
        // were not seen because they were not walked, not because they are
        // gone. Also: `a/mm` is no child of `a/m`.
        let d = tmpdir("bound");
        let idx = open_db(&d);
        insert_location(&idx, "vol", "/nowhere");
        let loc: i64 = idx
            .conn
            .query_row("SELECT id FROM locations WHERE uuid = 'vol'", [], |r| {
                r.get(0)
            })
            .unwrap();
        idx.conn.execute("DELETE FROM files", []).unwrap();
        for (i, p) in [
            "a/x",
            "a/m",
            "a/m/y",
            "a/m/deep/z",
            "a/mm/z",
            "b/q",
            "a/seen",
        ]
        .iter()
        .enumerate()
        {
            let seen = if *p == "a/seen" { 2 } else { 1 };
            idx.conn
                .execute(
                    "INSERT INTO files (location_id, path, size, mtime_ns, dev, ino, seen) \
                     VALUES (?1, ?2, 1, 0, 0, ?3, ?4)",
                    rusqlite::params![loc, p, i as i64, seen],
                )
                .unwrap();
        }
        let n = drop_vanished(&idx.conn, loc, 2, "a", &["a/m".to_string()], false).unwrap();
        let mut left: Vec<String> = idx
            .conn
            .prepare("SELECT path FROM files ORDER BY path")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        left.sort();
        assert_eq!(left, ["a/m", "a/m/deep/z", "a/m/y", "a/seen", "b/q"]);
        assert_eq!(n, 2, "a/x and a/mm/z are gone");
    }

    // ---- locations ------------------------------------------------------

    fn insert_location(idx: &Index, uuid: &str, root: &str) {
        idx.conn
            .execute(
                "INSERT INTO locations (uuid, root, online, last_seen) VALUES (?1, ?2, 1, 1)",
                rusqlite::params![uuid, root],
            )
            .unwrap();
        let id = idx.conn.last_insert_rowid();
        for (i, size) in [10i64, 20, 30].into_iter().enumerate() {
            idx.conn
                .execute(
                    "INSERT INTO files (location_id, path, size, mtime_ns, dev, ino, seen) \
                     VALUES (?1, ?2, ?3, 0, 0, ?4, 1)",
                    rusqlite::params![id, format!("f{i}"), size, i as i64],
                )
                .unwrap();
        }
    }

    #[test]
    fn unplugged_volume_is_offline_and_keeps_its_rows() {
        let d = tmpdir("offline");
        let idx = open_db(&d);
        insert_location(&idx, "dead-beef", &d.join("not-mounted").to_string_lossy());
        let st = idx.status().unwrap();
        let l = st.iter().find(|l| l.uuid == "dead-beef").unwrap();
        assert!(!l.online);
        assert_eq!((l.files, l.bytes), (3, 60));
        assert_eq!(row_count(&idx), 3, "status never deletes");
    }

    #[test]
    fn an_existing_mountpoint_of_another_volume_is_offline() {
        // An unplugged disk leaves its (empty) mountpoint directory behind.
        let d = tmpdir("emptymp");
        let idx = open_db(&d);
        insert_location(&idx, "not-this-volume", &d.to_string_lossy());
        let st = idx.status().unwrap();
        assert!(!st[0].online);
    }

    #[test]
    fn forget_drops_the_location_and_cascades_to_its_files() {
        let d = tmpdir("forget");
        let idx = open_db(&d);
        insert_location(&idx, "a-uuid", "/nowhere-a");
        insert_location(&idx, "b-uuid", "/nowhere-b");
        assert!(idx.forget("a-uuid").unwrap());
        assert!(!idx.forget("a-uuid").unwrap());
        assert_eq!(row_count(&idx), 3);
        assert_eq!(idx.status().unwrap().len(), 1);
    }

    #[test]
    fn find_files_matches_substrings_literally_and_pages() {
        let d = tmpdir("find");
        let idx = open_db(&d);
        insert_location(&idx, "a-uuid", "/data");
        insert_location(&idx, "b-uuid", "/database");
        let id_a: i64 = idx
            .conn
            .query_row("SELECT id FROM locations WHERE uuid = 'a-uuid'", [], |r| {
                r.get(0)
            })
            .unwrap();
        for p in ["Photos/IMG_1.JPG", "photos/img%1.jpg", "docs/x.txt"] {
            idx.conn
                .execute(
                    "INSERT INTO files (location_id, path, size, mtime_ns, dev, ino, seen) \
                     VALUES (?1, ?2, 5, 0, 0, 99, 1)",
                    rusqlite::params![id_a, p],
                )
                .unwrap();
        }
        let paths = |pat: &str, loc: Option<&str>, limit: usize, offset: usize| -> Vec<String> {
            idx.find_files(pat, loc, limit, offset)
                .unwrap()
                .into_iter()
                .map(|f| f.path.to_string_lossy().replace('\\', "/"))
                .collect()
        };
        // Case-insensitive substring over root/relative.
        assert_eq!(
            paths("photos/", None, 10, 0),
            ["/data/Photos/IMG_1.JPG", "/data/photos/img%1.jpg"]
        );
        // `%` and `_` are literal, not wildcards.
        assert_eq!(paths("img%1", None, 10, 0), ["/data/photos/img%1.jpg"]);
        assert_eq!(paths("img_1", None, 10, 0), ["/data/Photos/IMG_1.JPG"]);
        assert!(paths("i_g", None, 10, 0).is_empty());
        // Every location has f0..f2: six hits, paged two at a time.
        assert_eq!(paths("/f", None, 10, 0).len(), 6);
        assert_eq!(paths("/f", None, 2, 0), ["/data/f0", "/data/f1"]);
        assert_eq!(paths("/f", None, 2, 4), ["/database/f1", "/database/f2"]);
        // A uuid or a folder restricts; `/data` is not a prefix of `/database`.
        assert_eq!(paths("/f", Some("b-uuid"), 10, 0).len(), 3);
        assert_eq!(paths("/f", Some("/data"), 10, 0).len(), 3);
        assert_eq!(paths("/f", Some("/data/"), 10, 0).len(), 3);
        assert_eq!(paths("", Some("/data/docs"), 10, 0), ["/data/docs/x.txt"]);
        assert!(paths("/f", Some("nope"), 10, 0).is_empty());
        let f = &idx.find_files("x.txt", None, 1, 0).unwrap()[0];
        assert_eq!(
            (f.location_uuid.as_str(), f.root.as_path(), f.size, f.hashed),
            ("a-uuid", Path::new("/data"), 5, false)
        );
    }

    #[test]
    fn configure_sets_role_and_host() {
        let d = tmpdir("configure");
        let idx = open_db(&d);
        insert_location(&idx, "c-uuid", "/nowhere-c");
        idx.configure("c-uuid", Some(Role::Master), "localhost")
            .unwrap();
        let l = &idx.status().unwrap()[0];
        assert_eq!((l.role, l.host.as_str()), (Role::Master, "localhost"));
        idx.configure("c-uuid", None, "local").unwrap();
        assert_eq!(idx.status().unwrap()[0].role, Role::Master);
        assert!(idx.configure("missing", None, "local").is_err());
    }

    #[test]
    fn only_local_and_remote_hosts_are_accepted() {
        assert!(validate_host("local").is_ok());
        assert!(validate_host("localhost").is_ok());
        let e = validate_host("nas.lan").unwrap_err();
        assert!(e.contains("ssh://host/path"), "{e}");
        assert!(validate_host("ssh://nas.lan").is_ok());
        assert!(validate_host("adb://192.168.1.3:5555").is_ok());
    }

    /// Unix-only cases: `scan()`/`scan_observed()` run the real `volume()`
    /// probe, which answers `Unsupported` on non-unix (the persistent
    /// index needs a Unix volume table) — the whole group sits behind
    /// one `cfg` instead of a gate per test or helper.
    #[cfg(unix)]
    mod unix {
        use super::*;
        use std::collections::BTreeSet;
        use std::sync::Mutex;
        use std::time::{Duration, SystemTime};

        fn write(path: &Path, content: &[u8]) {
            if let Some(p) = path.parent() {
                std::fs::create_dir_all(p).unwrap();
            }
            std::fs::write(path, content).unwrap();
        }

        /// Written long before any scan: outside the racy window
        /// ([`RACY_WINDOW_NS`]), so an unchanged rescan reads nothing.
        fn age(dir: &Path, names: &[&str]) {
            for n in names {
                touch(&dir.join(n), 7200);
            }
        }

        /// Move a file's mtime to a time it cannot already have.
        fn touch(path: &Path, secs_ago: u64) {
            let f = std::fs::File::options().write(true).open(path).unwrap();
            f.set_modified(SystemTime::now() - Duration::from_secs(secs_ago))
                .unwrap();
        }
        /// Scan `root`, recording every file whose content was read.
        fn scan(idx: &Index, root: &Path) -> (ScanSummary, BTreeSet<PathBuf>) {
            let reads = Mutex::new(BTreeSet::new());
            let s = scan_observed(
                idx,
                root,
                &Options::default(),
                &Progress::default(),
                &|p: &Path| {
                    reads.lock().unwrap().insert(p.to_path_buf());
                },
            )
            .unwrap();
            (s, reads.into_inner().unwrap())
        }
        /// (sample, full) of one indexed file, by absolute path.
        /// (sample, full) as stored.
        type Hashes = (Option<Vec<u8>>, Option<Vec<u8>>);

        fn hashes(idx: &Index, abs: &Path) -> Option<Hashes> {
            let mut st = idx
                .conn
                .prepare(
                    "SELECT f.sample, f.full, l.root, f.path FROM files f \
                     JOIN locations l ON l.id = f.location_id",
                )
                .unwrap();
            let rows = st
                .query_map([], |r| {
                    Ok((
                        r.get::<_, Option<Vec<u8>>>(0)?,
                        r.get::<_, Option<Vec<u8>>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })
                .unwrap();
            for row in rows {
                let (s, f, root, path) = row.unwrap();
                if Path::new(&root).join(path) == abs {
                    return Some((s, f));
                }
            }
            None
        }

        /// The stat-based change predicate, as a row sees it.
        fn row(idx: &Index, abs: &Path) -> (i64, i64, i64) {
            let mut st = idx
                .conn
                .prepare(
                    "SELECT f.size, f.mtime_ns, f.ino, l.root, f.path FROM files f \
                     JOIN locations l ON l.id = f.location_id",
                )
                .unwrap();
            let rows = st
                .query_map([], |r| {
                    Ok((
                        (r.get(0)?, r.get(1)?, r.get(2)?),
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                })
                .unwrap();
            for r in rows {
                let (v, root, path) = r.unwrap();
                if Path::new(&root).join(path) == abs {
                    return v;
                }
            }
            panic!("no row for {}", abs.display());
        }

        /// A deep tree whose only change is one file rewritten in place
        /// (same size, same inode), with every ancestor folder's mtime put
        /// back: nothing above the file shows the change. Guard against any
        /// future "prune unchanged subtrees by folder mtime" shortcut —
        /// a folder's mtime covers only its own entries, never a write to a
        /// file below it, so such a prune would miss exactly this.
        fn deep_tree(label: &str) -> (PathBuf, PathBuf, Vec<PathBuf>) {
            let d = tmpdir(label);
            let t = d.join("t");
            let deep = t.join("a/b/c/d/deep.bin");
            write(&deep, &[1u8; 4096]);
            // A same-size twin, so both get sampled (size collision).
            write(&t.join("twin.bin"), &[1u8; 4096]);
            age(&t, &["twin.bin"]);
            let dirs = ["", "a", "a/b", "a/b/c", "a/b/c/d"]
                .iter()
                .map(|r| if r.is_empty() { t.clone() } else { t.join(r) })
                .collect();
            (d, deep, dirs)
        }

        fn dir_mtimes(dirs: &[PathBuf]) -> Vec<SystemTime> {
            dirs.iter()
                .map(|p| std::fs::metadata(p).unwrap().modified().unwrap())
                .collect()
        }

        fn restore_dir_mtimes(dirs: &[PathBuf], times: &[SystemTime]) {
            for (p, t) in dirs.iter().zip(times) {
                std::fs::File::open(p).unwrap().set_modified(*t).unwrap();
            }
            assert_eq!(&dir_mtimes(dirs), times, "ancestor mtimes restored");
        }

        /// Rewrite in place: no create, no rename — same inode, same size.
        fn rewrite_in_place(path: &Path, byte: u8) {
            use std::io::Write as _;
            let ino = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(path).unwrap());
            let len = std::fs::metadata(path).unwrap().len() as usize;
            let mut f = std::fs::File::options().write(true).open(path).unwrap();
            f.write_all(&vec![byte; len]).unwrap();
            f.sync_all().unwrap();
            let now = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(path).unwrap());
            assert_eq!(ino, now, "same inode");
        }

        #[test]
        fn rescan_detects_deep_in_place_write_with_ancestor_mtimes_unchanged() {
            let (d, deep, dirs) = deep_tree("deepwrite");
            let idx = open_db(&d);
            let t = &dirs[0];
            touch(&deep, 600); // a time the rewrite below cannot reproduce
            let (s, _) = scan(&idx, t);
            assert_eq!((s.new, s.changed), (2, 0));
            let before = hashes(&idx, &deep).unwrap();
            assert!(before.0.is_some(), "collision sampled");
            let dir_times = dir_mtimes(&dirs);

            rewrite_in_place(&deep, 2);
            restore_dir_mtimes(&dirs, &dir_times);

            let (s, reads) = scan(&idx, t);
            assert_eq!(s.changed, 1, "deep in-place write must be detected");
            assert_eq!((s.new, s.vanished, s.unchanged), (0, 0, 1));
            assert!(reads.contains(&deep), "changed file re-read");
            assert!(
                !reads.contains(&t.join("twin.bin")),
                "unchanged twin not re-read"
            );
            let after = hashes(&idx, &deep).unwrap();
            assert_ne!(after.0, before.0, "stale sample replaced");
        }

        #[test]
        fn rescan_detects_deep_mtime_moved_back_same_size() {
            // `touch -d`, `cp -p`, `rsync -t`, tar: mtime set into the past.
            // A "newer than the last scan" watermark misses it; the row
            // equality predicate does not.
            let (d, deep, dirs) = deep_tree("deepback");
            let idx = open_db(&d);
            let t = &dirs[0];
            scan(&idx, t);
            let old = row(&idx, &deep);
            let dir_times = dir_mtimes(&dirs);

            touch(&deep, 86_400 * 365); // a year back, nothing else changes
            restore_dir_mtimes(&dirs, &dir_times);

            let (s, _) = scan(&idx, t);
            assert_eq!(s.changed, 1, "mtime moved back must be detected");
            let new = row(&idx, &deep);
            assert_eq!((new.0, new.2), (old.0, old.2), "same size and inode");
            assert!(new.1 < old.1, "row now holds the older mtime");
        }

        #[test]
        fn rescan_stats_each_file_once_and_keeps_hard_link_names() {
            // The walk's own stat feeds the index (one stat per name): a
            // hard-linked name still gets its own row with the shared inode.
            let d = tmpdir("onestat");
            let t = d.join("t");
            write(&t.join("x/f.bin"), b"hello");
            std::fs::hard_link(t.join("x/f.bin"), t.join("y.bin")).unwrap();
            age(&t, &["x/f.bin"]);
            let idx = open_db(&d);
            let (s, _) = scan(&idx, &t);
            assert_eq!(s.new, 2);
            let a = row(&idx, &t.join("x/f.bin"));
            let b = row(&idx, &t.join("y.bin"));
            assert_eq!(a, b, "both names carry the same (size, mtime, inode)");
            let ino =
                std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(t.join("y.bin")).unwrap());
            assert_eq!(a.2 as u64, ino);
            let (s, _) = scan(&idx, &t);
            assert_eq!((s.unchanged, s.changed), (2, 0));
        }
        #[test]
        fn live_volume_uuid_and_cow_probe_do_not_fail() {
            let d = tmpdir("live");
            assert!(!volume_uuid(&d).unwrap().is_empty());
            let _ = is_cow_fs(&d);
        }
        #[test]
        fn schema_is_created_versioned_and_reopened() {
            let d = tmpdir("schema");
            let idx = open_db(&d);
            let v: i64 = idx
                .conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(v, SCHEMA_VERSION);
            // Version 2 records whether a location's filesystem is copy-on-write.
            let cow: Option<i64> = idx
                .conn
                .query_row("SELECT cow FROM locations LIMIT 1", [], |r| r.get(0))
                .optional()
                .unwrap()
                .flatten();
            assert_eq!(cow, None, "no location yet");
            let mode: String = idx
                .conn
                .query_row("PRAGMA journal_mode", [], |r| r.get(0))
                .unwrap();
            assert_eq!(mode, "wal");
            let fk: i64 = idx
                .conn
                .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
                .unwrap();
            assert_eq!(fk, 1);
            for index in ["files_location_ino", "files_unknown_coordinates"] {
                let present: bool = idx
                    .conn
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM sqlite_master \
                         WHERE type = 'index' AND name = ?1)",
                        [index],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert!(present, "{index} is created");
            }
            write(&d.join("t/a"), b"x");
            scan(&idx, &d.join("t"));
            drop(idx);
            let idx = open_db(&d);
            assert_eq!(row_count(&idx), 1);
        }
        #[test]
        fn a_version_13_index_gains_the_coordinate_lookup_indexes() {
            let d = tmpdir("migrate-v13-indexes");
            let idx = open_db(&d);
            write(&d.join("t/a"), b"x");
            scan(&idx, &d.join("t"));
            assert_eq!(row_count(&idx), 1);
            drop(idx);

            {
                let c = Connection::open(d.join("db/index.db")).unwrap();
                c.execute_batch(
                    "DROP INDEX files_location_ino; \
                     DROP INDEX files_unknown_coordinates; \
                     UPDATE meta SET value = 13 WHERE key = 'schema_version';",
                )
                .unwrap();
                c.pragma_update(None, "user_version", 13).unwrap();
            }

            let idx = open_db(&d);
            let v: i64 = idx
                .conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(v, SCHEMA_VERSION);
            assert_eq!(row_count(&idx), 1, "files survive the index migration");
            for index in ["files_location_ino", "files_unknown_coordinates"] {
                let present: bool = idx
                    .conn
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM sqlite_master \
                         WHERE type = 'index' AND name = ?1)",
                        [index],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert!(present, "{index} is restored");
            }
        }

        #[test]
        fn scans_record_their_roots_listed_by_status_and_dropped_by_forget() {
            let d = tmpdir("scanroots");
            write(&d.join("t/a/x"), b"x");
            write(&d.join("t/b/y"), b"y");
            let idx = open_db(&d);
            let s = scan(&idx, &d.join("t/a")).0;
            scan(&idx, &d.join("t/b"));
            // Re-adding a root records it once; a non-canonical spelling too.
            scan(&idx, &d.join("t/b/../a"));
            let st = idx.status().unwrap();
            let l = st.iter().find(|l| l.uuid == s.uuid).unwrap();
            let mut roots = l.roots.clone();
            roots.sort();
            assert_eq!(roots, vec![d.join("t/a"), d.join("t/b")]);
            // Stored relative to the mountpoint, like file paths.
            let stored: Vec<String> = {
                let mut q = idx
                    .conn
                    .prepare("SELECT path FROM scan_roots ORDER BY path")
                    .unwrap();
                q.query_map([], |r| r.get(0))
                    .unwrap()
                    .map(Result::unwrap)
                    .collect()
            };
            for p in &stored {
                assert!(!p.starts_with('/'), "{p}");
                assert_eq!(s.root.join(p).parent(), Some(d.join("t").as_path()));
            }
            assert_eq!(stored.len(), 2);
            assert!(idx.forget(&s.uuid).unwrap());
            let n: i64 = idx
                .conn
                .query_row("SELECT COUNT(*) FROM scan_roots", [], |r| r.get(0))
                .unwrap();
            assert_eq!(n, 0, "forget cascades to scan roots");
        }
        #[test]
        fn first_scan_of_unique_sizes_reads_nothing() {
            let d = tmpdir("unique");
            let t = d.join("t");
            write(&t.join("a"), b"1");
            write(&t.join("sub/b"), b"22");
            write(&t.join("c"), b"333");
            age(&t, &["a", "sub/b", "c"]);
            let idx = open_db(&d);
            let (s, reads) = scan(&idx, &t);
            assert!(
                reads.is_empty(),
                "nothing collides, nothing is read: {reads:?}"
            );
            assert_eq!((s.seen, s.new, s.sampled), (3, 3, 0));
            assert!(s.complete);
            for f in ["a", "sub/b", "c"] {
                assert_eq!(hashes(&idx, &t.join(f)), Some((None, None)), "{f}");
            }
        }
        #[test]
        fn a_scan_root_range_drops_its_stale_file_row_but_not_prefix_siblings() {
            let d = tmpdir("root-range");
            let root = d.join("root");
            let target = root.join("target");
            write(&target, b"file");
            write(&root.join("target0/keep"), b"sibling");
            let idx = open_db(&d);
            scan(&idx, &root);
            assert!(hashes(&idx, &target).is_some());
            assert!(hashes(&idx, &root.join("target0/keep")).is_some());

            std::fs::remove_file(&target).unwrap();
            std::fs::create_dir(&target).unwrap();
            write(&target.join("child"), b"child");
            let (s, _) = scan(&idx, &target);
            assert_eq!((s.new, s.vanished), (1, 1));
            assert!(
                hashes(&idx, &target).is_none(),
                "the file row exactly at the now-directory scan root is stale"
            );
            assert!(hashes(&idx, &target.join("child")).is_some());
            assert!(
                hashes(&idx, &root.join("target0/keep")).is_some(),
                "a sibling sharing the scan-root string prefix is outside the range"
            );
        }

        #[test]
        fn a_tiny_scan_in_a_large_location_does_not_scan_the_backlog() {
            use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
            use std::sync::Arc;

            let d = tmpdir("large-location");
            let t = d.join("target");
            for i in 0..5 {
                write(
                    &t.join(format!("f{i}")),
                    format!("unique-target-{i}-{}", "x".repeat(i)).as_bytes(),
                );
            }
            age(&t, &["f0", "f1", "f2", "f3", "f4"]);
            let mut idx = open_db(&d);
            let (first, first_reads) = scan(&idx, &t);
            assert_eq!((first.new, first.sampled), (5, 0));
            assert!(first_reads.is_empty(), "unique sizes are not read");
            let loc: i64 = idx
                .conn
                .query_row(
                    "SELECT id FROM locations WHERE uuid = ?1",
                    [&first.uuid],
                    |r| r.get(0),
                )
                .unwrap();
            // A large backlog in the same location, outside the scan root:
            // undigested rows whose sizes collide with each other. The old
            // pending query enumerated all of them on every scan of `target`.
            let tx = idx.conn.unchecked_transaction().unwrap();
            {
                let mut ins = tx
                    .prepare(
                        "INSERT INTO files (location_id, path, size, mtime_ns, dev, ino, seen) \
                         VALUES (?1, ?2, ?3, 1, 0, ?4, 1)",
                    )
                    .unwrap();
                for i in 0..50_000i64 {
                    ins.execute(params![
                        loc,
                        format!("zz-backlog/{i}"),
                        10_000 + (i % 100),
                        i + 1
                    ])
                    .unwrap();
                }
            }
            tx.commit().unwrap();

            let sqlite_ops = Arc::new(AtomicUsize::new(0));
            let counted = sqlite_ops.clone();
            idx.conn
                .progress_handler(
                    100,
                    Some(move || {
                        counted.fetch_add(1, AtomicOrdering::Relaxed);
                        false
                    }),
                )
                .unwrap();
            let (again, reads) = scan(&idx, &t);
            idx.conn.progress_handler(0, None::<fn() -> bool>).unwrap();
            assert_eq!(
                (again.seen, again.unchanged, again.new, again.changed),
                (5, 5, 0, 0)
            );
            assert!(reads.is_empty(), "unique unchanged files: {reads:?}");
            let ops = sqlite_ops.load(AtomicOrdering::Relaxed) * 100;
            assert!(
                ops < 20_000,
                "targeted scan SQLite work must not scale with the 50k-row backlog: ~{ops} VM ops"
            );
            let backlog: i64 = idx
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM files WHERE path >= 'zz-backlog/' AND path < 'zz-backlog0'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(backlog, 50_000, "outside rows are not vanish-cleaned");
        }

        #[test]
        fn an_unchanged_file_is_never_read_again() {
            let d = tmpdir("unchanged");
            let t = d.join("t");
            write(&t.join("a"), &[7u8; 40_000]);
            write(&t.join("b"), &[7u8; 40_000]);
            write(&t.join("c"), b"unique");
            age(&t, &["a", "b", "c"]);
            let idx = open_db(&d);
            let (s1, r1) = scan(&idx, &t);
            assert_eq!(r1, BTreeSet::from([t.join("a"), t.join("b")]));
            assert_eq!(s1.sampled, 2);
            let (s2, r2) = scan(&idx, &t);
            assert!(r2.is_empty(), "nothing changed, nothing re-read: {r2:?}");
            assert_eq!((s2.unchanged, s2.new, s2.changed), (3, 0, 0));
        }
        #[test]
        fn touching_one_file_rereads_only_that_file() {
            let d = tmpdir("touch");
            let t = d.join("t");
            write(&t.join("a"), &[7u8; 40_000]);
            write(&t.join("b"), &[7u8; 40_000]);
            write(&t.join("c"), b"unique");
            age(&t, &["a", "b", "c"]);
            let idx = open_db(&d);
            scan(&idx, &t);
            let b_before = hashes(&idx, &t.join("b")).unwrap();
            assert!(b_before.0.is_some());
            touch(&t.join("a"), 3600);
            let (s, reads) = scan(&idx, &t);
            assert_eq!(reads, BTreeSet::from([t.join("a")]));
            assert_eq!((s.changed, s.unchanged, s.sampled), (1, 2, 1));
            assert_eq!(hashes(&idx, &t.join("b")).unwrap(), b_before);
            let a = hashes(&idx, &t.join("a")).unwrap();
            assert_eq!(a.0, b_before.0, "same content, same sample");
        }
        #[test]
        fn a_copy_found_later_samples_both_sides() {
            let d = tmpdir("twotrees");
            let (ta, tb) = (d.join("a"), d.join("b"));
            write(&ta.join("movie"), &[9u8; 50_000]);
            write(&tb.join("movie copy"), &[9u8; 50_000]);
            write(&tb.join("unique"), &[1u8; 123]);
            age(&ta, &["movie"]);
            age(&tb, &["movie copy", "unique"]);
            let idx = open_db(&d);
            // Alone, A's file collides with nothing: not read.
            let (_, r1) = scan(&idx, &ta);
            assert!(r1.is_empty());
            assert_eq!(hashes(&idx, &ta.join("movie")), Some((None, None)));
            // B brings a same-size file: both sides get their sample.
            let (s, r2) = scan(&idx, &tb);
            assert_eq!(
                r2,
                BTreeSet::from([ta.join("movie"), tb.join("movie copy")])
            );
            assert_eq!(s.sampled, 2);
            let a = hashes(&idx, &ta.join("movie")).unwrap();
            let b = hashes(&idx, &tb.join("movie copy")).unwrap();
            assert!(a.0.is_some());
            assert_eq!(a.0, b.0);
            assert_eq!(hashes(&idx, &tb.join("unique")), Some((None, None)));
            // A's rows survive B's scan: vanished is scoped to the walked subtree.
            assert_eq!(row_count(&idx), 3);
        }
        #[test]
        fn small_samples_are_also_full_hashes() {
            let d = tmpdir("smallfull");
            let t = d.join("t");
            write(&t.join("a"), b"same bytes");
            write(&t.join("b"), b"same bytes");
            let idx = open_db(&d);
            scan(&idx, &t);
            let (s, f) = hashes(&idx, &t.join("a")).unwrap();
            assert_eq!(s, f);
            assert_eq!(f.unwrap(), blake3::hash(b"same bytes").as_bytes().to_vec());
        }
        #[test]
        fn rescan_marks_seen_and_drops_vanished_rows() {
            let d = tmpdir("vanish");
            let t = d.join("t");
            write(&t.join("keep"), b"k");
            write(&t.join("gone"), b"gg");
            age(&t, &["keep", "gone"]);
            let idx = open_db(&d);
            scan(&idx, &t);
            std::fs::remove_file(t.join("gone")).unwrap(); // inside own tempdir
            let (s, _) = scan(&idx, &t);
            assert_eq!((s.vanished, s.unchanged), (1, 1));
            assert_eq!(hashes(&idx, &t.join("gone")), None);
            let (gen, seen): (i64, i64) = idx
                .conn
                .query_row(
                    "SELECT (SELECT value FROM meta WHERE key = 'scan_generation'), \
                     (SELECT MAX(seen) FROM files)",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(gen, seen, "the surviving row is marked seen by this scan");
        }
        #[test]
        fn an_unreadable_dir_is_named_in_the_summary() {
            use std::os::unix::fs::PermissionsExt;
            let d = tmpdir("unreadable");
            let t = d.join("t");
            write(&t.join("a"), b"a");
            write(&t.join("locked").join("inside"), b"x");
            std::fs::set_permissions(t.join("locked"), std::fs::Permissions::from_mode(0o0))
                .unwrap();
            let readable = std::fs::read_dir(t.join("locked")).is_ok(); // running as root
            let idx = open_db(&d);
            let (s, _) = scan(&idx, &t);
            std::fs::set_permissions(t.join("locked"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            if readable {
                return;
            }
            assert!(!s.complete);
            assert!(s.skipped > 0);
            assert!(
                s.skipped_paths.iter().any(|p| p.ends_with("locked")),
                "the skipped dir is named: {:?}",
                s.skipped_paths
            );
        }
        #[test]
        fn an_incomplete_scan_deletes_nothing() {
            let d = tmpdir("cancelled");
            let t = d.join("t");
            write(&t.join("a"), b"a");
            write(&t.join("b"), b"bb");
            let idx = open_db(&d);
            scan(&idx, &t);
            let p = Progress::default();
            p.cancel();
            let s = scan_observed(&idx, &t, &Options::default(), &p, &|_| {}).unwrap();
            assert!(!s.complete);
            assert_eq!(s.vanished, 0);
            assert_eq!(row_count(&idx), 2);
        }
        #[test]
        fn a_scanned_volume_is_online() {
            let d = tmpdir("online");
            write(&d.join("t/a"), b"a");
            let idx = open_db(&d);
            let s = scan(&idx, &d.join("t")).0;
            let st = idx.status().unwrap();
            let l = st.iter().find(|l| l.uuid == s.uuid).unwrap();
            assert!(l.online);
            assert_eq!((l.files, l.bytes, l.role), (1, 1, Role::Normal));
            assert_eq!(l.host, "local");
        }
    }
}
