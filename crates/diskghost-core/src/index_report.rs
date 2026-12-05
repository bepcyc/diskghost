//! Duplicate and single-copy reports built from the persistent index — over
//! every registered volume, the unplugged ones included — instead of from a
//! fresh walk.
//!
//! The report completes hashes lazily and writes them back: a file whose
//! size collides is sampled (both ends) and, while its sample still matches
//! another file's, hashed whole — once; every later report reads nothing.
//! Files on offline volumes are never read; their stored hashes count.
//!
//! Copies are *physical*: names sharing one inode (hard links, a second
//! mount of the same filesystem) are one copy, listed with its other names.
//! Offline and remote copies count as evidence but are never suggested for
//! any action. `actionable_bytes` counts only reachable local copies; when
//! the evidence keeper is remote every redundant local copy counts, because
//! the bytes are still preserved by the remote evidence.
//!
//! Remote (ssh/adb) locations are never read from here: their digests were
//! made on the remote host by `index add`. When that host had only MD5 or
//! SHA-1, the report hashes the reachable local candidates of the same size
//! under that algorithm too — in the same read that gives their canonical
//! BLAKE3 — and persists those compatibility digests. The algorithms are
//! therefore transport encodings, not separate estates: identical bytes form
//! one group without remote file content ever crossing the network. A mixed
//! set is `unverifiable` only when no reachable local file can supply the
//! missing comparison digest (for example every local candidate is offline).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rayon::prelude::*;
use rusqlite::params;
use serde::Serialize;

use crate::dupes::{full_hash_with, sample_file};
use crate::index::{db_err, stat_of, to_sql, Index, Probe, Role};
use crate::remote::{hex, is_remote_host, HashAlgo};
use crate::rotational::ROTATIONAL_HASH_THREADS;
use crate::{phase, Progress};

/// Bytes [`sample_file`] reads from a file of `size` at most.
const SAMPLE_READ: u64 = 2 * 16 * 1024;

/// What the report should cover.
#[derive(Debug, Clone, Default)]
pub struct IndexReportOptions {
    /// Ignore files smaller than this (bytes). Empty files never count.
    pub min_size: u64,
    /// Add the per-location single-copy section.
    pub singles: bool,
    /// List single-copy paths too (otherwise counts and bytes only).
    pub singles_paths: bool,
}

/// `dupes --index`: duplicate groups across all locations, optionally the
/// single-copy files, plus what the run had to read.
#[derive(Debug, Clone, Default, Serialize)]
pub struct IndexDupesReport {
    pub groups: Vec<IndexGroup>,
    /// Per location, files with exactly one physical copy in the estate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub singles: Option<Vec<LocationSingles>>,
    pub locations: Vec<ReportLocation>,
    pub stats: HashStats,
    /// Problems that did not stop the report (missing or unreadable files).
    pub warnings: Vec<String>,
    /// Same-size files whose digests were made with different algorithms and
    /// which no reachable local file can bridge (BLAKE3 here, MD5 or SHA-1
    /// on a remote host without `b3sum`): whether they are copies of each
    /// other cannot be told — never a group.
    pub unverifiable: Vec<Unverifiable>,
}

/// Same-size files hashed with different algorithms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Unverifiable {
    pub size: u64,
    /// Algorithms present, sorted (`blake3`, `md5`, `sha1`).
    pub algos: Vec<String>,
    pub copies: Vec<UnverifiableCopy>,
}

/// One file of an [`Unverifiable`] set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnverifiableCopy {
    pub location_uuid: String,
    pub path: PathBuf,
    pub algo: String,
    /// Its whole-file digest, hex, when known.
    pub hash: Option<String>,
    pub available: bool,
}

/// Files of one content (size + whole-file hash).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IndexGroup {
    /// Whole-file digest, hex (`algo`). `None` when no copy has one yet
    /// (all members are offline and only their ends were ever read).
    pub hash: Option<String>,
    /// The algorithm of `hash`: `blake3`, or `md5` / `sha1` for a group of
    /// remote files hashed by a host without `b3sum`. This is the digest of
    /// the representative content, not a claim that every copy was proven
    /// under it; see `proof_algos` and each copy's `proof_algo`.
    pub algo: String,
    /// Every whole-file digest algorithm a confirmed copy was proven under,
    /// strongest first. A cross-verified local/SSH/ADB group commonly says
    /// `["blake3", "md5"]`: the remote content was not re-read and is not
    /// claimed to be BLAKE3-proven.
    pub proof_algos: Vec<String>,
    /// BLAKE3 of both ends, hex, when known.
    pub sample: Option<String>,
    pub size: u64,
    /// One entry per physical copy.
    pub copies: Vec<GroupCopy>,
    /// Confirmed physical copies (same whole-file hash), offline included.
    pub unique_copies: u64,
    /// Of those, reachable now.
    pub available_copies: u64,
    /// Copies only probably alike: offline, whole file never hashed.
    pub probable_copies: u64,
    /// `size × (unique_copies − 1)`: what one copy per content would free.
    pub reclaimable_bytes: u64,
    /// Logical bytes in reachable local copies that may be acted on now.
    /// Remote copies never count as actions; a remote copy may still be the
    /// evidence keeper, in which case every redundant reachable local copy
    /// counts.
    pub actionable_bytes: u64,
    /// A copy lives on a copy-on-write filesystem (or one whose kind is not
    /// known): copies may already share their blocks, so deleting one may
    /// free nothing.
    pub savings_may_be_shared: bool,
}

/// One physical copy in a group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GroupCopy {
    pub location_uuid: String,
    /// The copy's name (absolute, under the location's last known root).
    pub path: PathBuf,
    /// Its volume is reachable now and the file is there.
    pub available: bool,
    /// Same size (and ends, when read) but whole file never hashed.
    pub probable: bool,
    /// Further names of this very inode: removing `path` alone frees nothing.
    pub shared_inodes: Vec<PathBuf>,
    /// The whole-file evidence this copy carries, when it is confirmed. In a
    /// cross-verified group a local copy may say `blake3` while an SSH/ADB
    /// copy says `md5` or `sha1`; the weaker evidence is never upgraded or
    /// hidden.
    pub proof_algo: Option<String>,
    /// Hex digest under `proof_algo`.
    pub proof_digest: Option<String>,
    /// The copy the report treats as the evidence keeper. A remote keeper is
    /// evidence only: it is never a mutation target.
    pub keeper: bool,
    /// What to do with it; `None` for remote, offline and probable copies —
    /// they are never suggested for any action.
    pub suggest: Option<Suggest>,
}

/// An action suggestion for one available, confirmed copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Suggest {
    /// The copy to keep (a `master` location first, a `scratch` one last).
    Keep,
    /// A redundant copy: all its names would go.
    Reclaimable,
}

/// Single-copy files of one location: the under-protected ones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocationSingles {
    pub location_uuid: String,
    pub root: PathBuf,
    pub available: bool,
    pub files: u64,
    pub bytes: u64,
    /// Only with [`IndexReportOptions::singles_paths`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paths: Option<Vec<PathBuf>>,
}

/// A location as the report saw it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReportLocation {
    pub uuid: String,
    pub root: PathBuf,
    pub available: bool,
    pub rotational: bool,
    pub cow: bool,
}

/// What this run read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct HashStats {
    /// Files whose two ends were read.
    pub sampled: u64,
    /// Files hashed whole.
    pub full_hashed: u64,
    /// Of those read, files that had changed since their row.
    pub changed: u64,
    /// Indexed files on an online volume that are gone (left out).
    pub missing: u64,
    /// Bytes read for hashing.
    pub bytes_read: u64,
}

/// Build the duplicate report from the index at `idx`.
pub fn index_dupes(
    idx: &Index,
    opts: &IndexReportOptions,
    progress: &Progress,
) -> io::Result<IndexDupesReport> {
    report_with(idx, opts, progress, &Probe::REAL)
}

/// [`index_dupes`] using `bin` when a remote availability check needs the
/// agent tier. Front-ends whose own executable cannot serve `diskghost agent`
/// (the GUI) pass their CLI sidecar here, exactly as they do for scanning.
/// `None` deliberately means no agent fallback, never "upload this frontend".
pub fn index_dupes_using_agent(
    idx: &Index,
    opts: &IndexReportOptions,
    progress: &Progress,
    bin: Option<&crate::remote::AgentBinary>,
) -> io::Result<IndexDupesReport> {
    let remote_online =
        |host: &str, root: &str, scan_roots: &[String], uuid: &str, transport: &str| {
            crate::remote::ssh_online_agent_transport_scan_roots(
                host, root, scan_roots, uuid, transport, bin,
            )
        };
    report_with(
        idx,
        opts,
        progress,
        &Probe {
            remote_online: &remote_online,
            ..Probe::REAL
        },
    )
}

/// [`index_dupes`] asking `probe` instead of the machine.
pub(crate) fn report_with(
    idx: &Index,
    opts: &IndexReportOptions,
    progress: &Progress,
    probe: &Probe,
) -> io::Result<IndexDupesReport> {
    let min = opts.min_size.max(1);
    let c = compute_groups(idx, min, progress, probe)?;
    let mut groups: Vec<IndexGroup> = c
        .drafts
        .iter()
        .map(|g| render(&c.locs, &c.rows, &c.phys, g))
        .collect();
    groups.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then(b.size.cmp(&a.size))
            .then_with(|| a.hash.cmp(&b.hash))
            .then_with(|| a.copies[0].path.cmp(&b.copies[0].path))
    });

    let singles = if opts.singles {
        Some(singles(
            idx,
            min,
            opts.singles_paths,
            &c.locs,
            &c.rows,
            &c.phys,
            &c.grouped,
            &c.at,
        )?)
    } else {
        None
    };

    Ok(IndexDupesReport {
        groups,
        singles,
        locations: c
            .locs
            .iter()
            .map(|l| ReportLocation {
                uuid: l.uuid.clone(),
                root: l.root.clone(),
                available: l.available,
                rotational: l.rotational,
                cow: l.cow,
            })
            .collect(),
        unverifiable: c
            .unverifiable
            .iter()
            .map(|(size, members)| render_unverifiable(&c.locs, &c.rows, &c.phys, *size, members))
            .collect(),
        stats: c.stats,
        warnings: c.warnings,
    })
}

/// The duplicate groups of the whole index, before any rendering: what the
/// `dupes --index` report and `plan` are both built from.
pub(crate) struct Groups {
    pub(crate) locs: Vec<Loc>,
    pub(crate) rows: Vec<Row>,
    pub(crate) phys: Vec<Phys>,
    /// One per group, in size order.
    pub(crate) drafts: Vec<Draft>,
    /// Physical files that are in some group or an unverifiable set: not
    /// single copies.
    pub(crate) grouped: HashSet<usize>,
    /// Same-size physical files hashed with different algorithms, by size.
    pub(crate) unverifiable: Vec<(u64, Vec<usize>)>,
    /// Location row id → index into `locs`.
    pub(crate) at: HashMap<i64, usize>,
    pub(crate) stats: HashStats,
    pub(crate) warnings: Vec<String>,
}

/// Complete the hashes the groups need (writing them back to the index) and
/// form the groups of every file of at least `min` bytes.
pub(crate) fn compute_groups(
    idx: &Index,
    min: u64,
    progress: &Progress,
    probe: &Probe,
) -> io::Result<Groups> {
    let locs = load_locations(idx, probe)?;
    let at: HashMap<i64, usize> = locs.iter().enumerate().map(|(i, l)| (l.id, i)).collect();
    let mut rows = load_colliding(idx, min, &at)?;
    let mut warnings = Vec::new();
    let stats = Counters::default();

    // 1. Every candidate on a reachable volume: still the file of its row?
    // Re-read what changed, read the ends of what was never sampled.
    refresh(&locs, &mut rows, &stats, progress, probe);
    persist(idx, &locs, &rows)?;
    if progress.cancelled() {
        return Err(cancelled());
    }

    // 2. Physical files: names of one inode are one copy.
    let mut phys = physical(&locs, &rows);
    let buckets = by_size(&phys);

    // 3. Whole-file hashes, only where a copy is still possible.
    // Planned files only — all reachable, so no two share a path (an
    // offline volume's last root may well be a reachable one's mountpoint:
    // its rows must never take a hash read from another disk).
    let mut items = Vec::new();
    let mut by_path: HashMap<PathBuf, usize> = HashMap::new();
    for members in buckets.values() {
        for &p in members {
            if needs_full(&phys, members, p) {
                let r = &rows[phys[p].rows[0]];
                let path = abs(&locs[r.loc].root, &r.path);
                if by_path.insert(path.clone(), p).is_none() {
                    items.push(HashItem {
                        path,
                        size: phys[p].size,
                        rotational: locs[r.loc].rotational,
                        location: r.loc,
                    });
                }
            }
        }
    }
    let hashed = hash_all(items, &stats, progress, probe);
    let mut unreadable = 0u64;
    for (path, h) in hashed {
        if let Some(&p) = by_path.get(&path) {
            match h {
                Some(full) => {
                    phys[p].full = Some(full);
                    // Every reachable name of that inode; an offline name
                    // keeps what it had (it was not read).
                    for &r in &phys[p].rows {
                        if locs[rows[r].loc].available {
                            rows[r].full = Some(full);
                            rows[r].dirty = true;
                        }
                    }
                }
                None => {
                    phys[p].excluded = true;
                    unreadable += 1;
                }
            }
        }
    }
    // 3b. A remote shell often knows only MD5 or SHA-1 while local files
    // are BLAKE3. That is a transport limitation, not evidence that the
    // files differ: hash reachable local candidates under the remote
    // algorithm too, then compare those digests as first-class copies.
    cross_hash_locals(
        &locs, &mut rows, &mut phys, &buckets, &stats, progress, probe,
    );
    if progress.cancelled() {
        return Err(cancelled());
    }

    persist(idx, &locs, &rows)?;
    if progress.cancelled() {
        return Err(cancelled());
    }

    // 4. Groups, and sets that cannot be compared (mixed algorithms).
    let mut grouped: HashSet<usize> = HashSet::new();
    let mut drafts = Vec::new();
    let mut unverifiable = Vec::new();
    for (&size, members) in &buckets {
        let members: Vec<usize> = members
            .iter()
            .copied()
            .filter(|&p| !phys[p].excluded)
            .collect();
        for g in group_bucket(&phys, &members) {
            grouped.extend(g.confirmed.iter().chain(&g.probable));
            drafts.push(g);
        }
        let classed: Vec<usize> = members
            .iter()
            .copied()
            .filter(|&p| algo_class(&phys[p]).is_some())
            .collect();
        let algos: BTreeSet<HashAlgo> = classed
            .iter()
            .filter_map(|&p| algo_class(&phys[p]))
            .collect();
        let undecidable_here = classed
            .iter()
            .all(|&p| phys[p].remote || !phys[p].available);
        let mut cannot_compare: BTreeSet<usize> = members
            .iter()
            .copied()
            .filter(|&p| evidence_conflict(&phys[p]) || phys[p].evidence_invalidated)
            .collect();
        if algos.len() > 1 && undecidable_here {
            cannot_compare.extend(classed);
        }
        if !cannot_compare.is_empty() {
            grouped.extend(&cannot_compare);
            unverifiable.push((size, cannot_compare.into_iter().collect()));
        }
    }

    let missing = stats.missing.load(Ordering::Relaxed);
    if missing > 0 {
        warnings.push(format!(
            "{missing} indexed file(s) on reachable volumes are gone — left out; \
             `diskghost index add` on their folder prunes the index"
        ));
    }
    unreadable += stats.unreadable.load(Ordering::Relaxed);
    if unreadable > 0 {
        warnings.push(format!("{unreadable} file(s) could not be read — left out"));
    }
    Ok(Groups {
        locs,
        rows,
        phys,
        drafts,
        grouped,
        unverifiable,
        at,
        stats: HashStats {
            sampled: stats.sampled.load(Ordering::Relaxed),
            full_hashed: stats.full_hashed.load(Ordering::Relaxed),
            changed: stats.changed.load(Ordering::Relaxed),
            missing,
            bytes_read: stats.bytes_read.load(Ordering::Relaxed),
        },
        warnings,
    })
}

fn cancelled() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "cancelled")
}

#[derive(Default)]
struct Counters {
    sampled: AtomicU64,
    full_hashed: AtomicU64,
    changed: AtomicU64,
    missing: AtomicU64,
    unreadable: AtomicU64,
    bytes_read: AtomicU64,
}

/// A location as this report sees it.
pub(crate) struct Loc {
    pub(crate) id: i64,
    pub(crate) uuid: String,
    /// `local`, or a remote host (`ssh://h`).
    pub(crate) host: String,
    /// On a remote host: its files are never read from here.
    pub(crate) remote: bool,
    pub(crate) root: PathBuf,
    pub(crate) role: Role,
    pub(crate) available: bool,
    pub(crate) rotational: bool,
    pub(crate) cow: bool,
    /// Inode numbers survive a remount here; else rows store 0 and files
    /// are compared by (size, mtime) — see [`crate::index::inode_numbers_stable`].
    pub(crate) ino_stable: bool,
}

fn load_locations(idx: &Index, probe: &Probe) -> io::Result<Vec<Loc>> {
    let mut st = idx
        .conn
        .prepare(
            "SELECT id, uuid, root, role, cow, host, ino_stable, transport FROM locations \
             ORDER BY root, uuid",
        )
        .map_err(db_err)?;
    let rows = st
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<i64>>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, bool>(6)?,
                r.get::<_, String>(7)?,
            ))
        })
        .map_err(db_err)?;
    let mut out = Vec::new();
    for row in rows {
        let (id, uuid, root, role, cow, host, ino_stable, transport) = row.map_err(db_err)?;
        let root = PathBuf::from(root);
        // A remote root is a path on another machine: never stat'ed here.
        let remote = is_remote_host(&host);
        let scan_roots = if remote {
            crate::index::scan_roots(&idx.conn, id)?
        } else {
            Vec::new()
        };
        let available = if remote {
            root.to_str()
                .is_some_and(|r| (probe.remote_online)(&host, r, &scan_roots, &uuid, &transport))
        } else {
            (probe.online)(&root, &uuid)
        };
        let local = available && !remote;
        out.push(Loc {
            id,
            available,
            remote,
            rotational: local && (probe.rotational)(&root),
            // Recorded at its last scan; never recorded and out of reach:
            // it may be CoW, so savings may be shared.
            cow: match cow {
                Some(c) => c != 0,
                None if local => (probe.cow)(&root),
                None => true,
            },
            role: Role::parse(&role),
            ino_stable,
            uuid,
            host,
            root,
        });
    }
    Ok(out)
}

/// One index row of a size that occurs more than once.
pub(crate) struct Row {
    pub(crate) loc: usize,
    pub(crate) path: String,
    pub(crate) size: u64,
    pub(crate) mtime_ns: u64,
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    /// Inode namespace evidence (`-1`: filesystem-wide, `0`: unknown,
    /// positive: btrfs tree id).
    pub(crate) subvol: i64,
    pub(crate) subvol_uuid: Option<String>,
    pub(crate) sample: Option<[u8; 32]>,
    /// BLAKE3 of the whole file.
    pub(crate) full: Option<[u8; 32]>,
    /// A whole-file digest of another algorithm (remote MD5 / SHA-1).
    pub(crate) alt: Option<(HashAlgo, Vec<u8>)>,
    /// Persisted compatibility digests of a local file.
    pub(crate) extra: BTreeMap<HashAlgo, Vec<u8>>,
    /// On a reachable volume but gone or unreadable: left out.
    pub(crate) excluded: bool,
    /// Differs from its stored row.
    pub(crate) dirty: bool,
    /// Its time was too close to the scan or read that recorded it to trust
    /// an unchanged `stat` (see [`crate::index::RACY_WINDOW_NS`]).
    pub(crate) racy: bool,
    /// A scan reset prior digest evidence and no replacement whole-file
    /// evidence is known. This must not become a probable duplicate: the
    /// state is ignorance after evidence withdrawal, not similarity.
    pub(crate) evidence_invalidated: bool,
}

fn hash32(b: Option<Vec<u8>>) -> Option<[u8; 32]> {
    b.and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
}

/// SQL condition: the row is not in a quarantine directory. Files `apply`
/// moved there are no copies — counting them would let a later plan keep
/// the quarantined copy and move the last real one.
const NOT_QUARANTINED: &str = "path NOT LIKE '.diskghost-quarantine/%' \
     AND path NOT LIKE '%/.diskghost-quarantine/%'";

fn load_colliding(idx: &Index, min: u64, at: &HashMap<i64, usize>) -> io::Result<Vec<Row>> {
    let mut st = idx
        .conn
        .prepare(&format!(
            "SELECT f.location_id, f.path, f.size, f.mtime_ns, f.dev, f.ino, f.subvol, f.subvol_uuid, f.sample, f.full, f.algo, f.racy, f.md5, f.sha1, f.evidence_invalidated \
                 FROM files f JOIN locations l ON l.id = f.location_id \
                 WHERE f.size >= ?1 AND {NOT_QUARANTINED} \
                   AND (f.coordinate_version <> 0 OR (l.host NOT LIKE 'ssh://%' AND l.host NOT LIKE 'adb://%')) \
                   AND f.size IN \
                   (SELECT f2.size FROM files f2 JOIN locations l2 ON l2.id = f2.location_id \
                    WHERE f2.size >= ?1 AND {NOT_QUARANTINED} \
                      AND (f2.coordinate_version <> 0 OR (l2.host NOT LIKE 'ssh://%' AND l2.host NOT LIKE 'adb://%')) \
                    GROUP BY f2.size HAVING COUNT(*) > 1) \
                 ORDER BY f.location_id, f.path"
        ))
        .map_err(db_err)?;
    let rows = st
        .query_map([to_sql(min)], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, Option<String>>(7)?,
                r.get::<_, Option<Vec<u8>>>(8)?,
                r.get::<_, Option<Vec<u8>>>(9)?,
                r.get::<_, String>(10)?,
                r.get::<_, bool>(11)?,
                r.get::<_, Option<Vec<u8>>>(12)?,
                r.get::<_, Option<Vec<u8>>>(13)?,
                r.get::<_, bool>(14)?,
            ))
        })
        .map_err(db_err)?;
    let mut out = Vec::new();
    for row in rows {
        let (
            loc,
            path,
            size,
            mtime,
            dev,
            ino,
            subvol,
            subvol_uuid,
            sample,
            full,
            algo,
            racy,
            md5,
            sha1,
            invalidated,
        ) = row.map_err(db_err)?;
        let Some(&loc) = at.get(&loc) else { continue };
        let algo = HashAlgo::parse(&algo).unwrap_or(HashAlgo::Blake3);
        let (full, alt) = match (algo, full) {
            (HashAlgo::Blake3, f) => (hash32(f), None),
            (a, Some(d)) if d.len() == a.digest_len() => (None, Some((a, d))),
            _ => (None, None),
        };
        let mut extra = BTreeMap::new();
        for (algo, digest) in [(HashAlgo::Md5, md5), (HashAlgo::Sha1, sha1)] {
            if let Some(digest) = digest.filter(|d| d.len() == algo.digest_len()) {
                extra.insert(algo, digest);
            }
        }
        out.push(Row {
            loc,
            path,
            size: size as u64,
            mtime_ns: mtime as u64,
            dev: dev as u64,
            ino: ino as u64,
            subvol,
            subvol_uuid,
            sample: hash32(sample),
            full,
            alt,
            extra,
            excluded: false,
            dirty: false,
            racy,
            evidence_invalidated: invalidated,
        });
    }
    Ok(out)
}

/// Stat every row on a reachable volume; a row whose file changed gets the
/// new size/time/inode and loses its hashes; every row without a sample is
/// sampled. Offline and remote rows are left as they are — never touched.
fn refresh(locs: &[Loc], rows: &mut [Row], stats: &Counters, progress: &Progress, probe: &Probe) {
    let here = |l: &Loc| l.available && !l.remote;
    let online: Vec<usize> = (0..rows.len())
        .filter(|&i| here(&locs[rows[i].loc]))
        .collect();
    let bytes = online.iter().map(|&i| rows[i].size.min(SAMPLE_READ)).sum();
    progress.enter(phase::SAMPLE, online.len() as u64, bytes);
    let on_read = probe.on_read;
    // Rows read now are judged racy against this moment.
    let start_ns = crate::index::now_ns();
    rows.par_iter_mut()
        .filter(|r| here(&locs[r.loc]))
        .for_each(|r| {
            if progress.cancelled() {
                r.excluded = true;
                return;
            }
            let p = abs(&locs[r.loc].root, &r.path);
            let meta = match std::fs::metadata(&p) {
                Ok(m) if m.is_file() => m,
                _ => {
                    r.excluded = true;
                    stats.missing.fetch_add(1, Ordering::Relaxed);
                    return;
                }
            };
            let st = stat_of(&meta);
            // Inode numbers that do not survive a remount mean nothing,
            // including legacy nonzero values left in rows a targeted scan
            // never entered: compare and keep only the effective value 0.
            let stable = locs[r.loc].ino_stable;
            let ino = if stable { st.ino } else { 0 };
            let stored_ino = if stable { r.ino } else { 0 };
            if (st.size, st.mtime_ns, ino) != (r.size, r.mtime_ns, stored_ino) {
                r.size = st.size;
                r.mtime_ns = st.mtime_ns;
                r.ino = ino;
                r.sample = None;
                r.full = None;
                r.extra.clear();
                r.dirty = true;
                stats.changed.fetch_add(1, Ordering::Relaxed);
            } else {
                if !stable && r.ino != 0 {
                    r.ino = 0;
                    r.dirty = true;
                }
                if r.racy {
                    // Unchanged stat, untrusted: its hashes may predate a write
                    // in the same timestamp tick. Read it again.
                    r.sample = None;
                    r.full = None;
                    r.extra.clear();
                    r.dirty = true;
                }
            }
            let racy = crate::index::is_racy(r.mtime_ns, start_ns);
            if racy != r.racy {
                r.racy = racy;
                r.dirty = true;
            }
            if st.dev != r.dev {
                r.dev = st.dev; // device numbers move across reboots
                r.dirty = true;
            }
            if r.sample.is_none() {
                on_read(&p);
                match sample_file(&p, r.size) {
                    Some(s) => {
                        r.sample = Some(s.sample);
                        r.full = s.full;
                        r.dirty = true;
                        stats.sampled.fetch_add(1, Ordering::Relaxed);
                        stats
                            .bytes_read
                            .fetch_add(r.size.min(SAMPLE_READ), Ordering::Relaxed);
                    }
                    None => {
                        r.excluded = true;
                        stats.unreadable.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            progress.files.fetch_add(1, Ordering::Relaxed);
            progress
                .bytes
                .fetch_add(r.size.min(SAMPLE_READ), Ordering::Relaxed);
        });
}

/// Write back every row this run learned something about.
fn persist(idx: &Index, locs: &[Loc], rows: &[Row]) -> io::Result<()> {
    // Only rows read here (local, BLAKE3): a remote digest is never
    // rewritten from this side.
    let writable = |r: &&Row| r.dirty && !r.excluded && r.alt.is_none() && !locs[r.loc].remote;
    if !rows.iter().any(|r| writable(&r)) {
        return Ok(());
    }
    let tx = idx.conn.unchecked_transaction().map_err(db_err)?;
    {
        let mut set = tx
            .prepare_cached(
                "UPDATE files SET size = ?3, mtime_ns = ?4, dev = ?5, ino = ?6, \
                 sample = ?7, full = ?8, algo = 'blake3', racy = ?9, md5 = ?10, sha1 = ?11 \
                 WHERE location_id = ?1 AND path = ?2",
            )
            .map_err(db_err)?;
        for r in rows.iter().filter(writable) {
            set.execute(params![
                locs[r.loc].id,
                r.path,
                to_sql(r.size),
                to_sql(r.mtime_ns),
                to_sql(r.dev),
                to_sql(r.ino),
                r.sample.as_ref().map(|h| &h[..]),
                r.full.as_ref().map(|h| &h[..]),
                r.racy,
                r.extra.get(&HashAlgo::Md5).map(|h| &h[..]),
                r.extra.get(&HashAlgo::Sha1).map(|h| &h[..]),
            ])
            .map_err(db_err)?;
        }
    }
    tx.commit().map_err(db_err)
}

/// One physical file: every name of one inode on one filesystem.
pub(crate) struct Phys {
    /// Row indices, the representative name first.
    pub(crate) rows: Vec<usize>,
    pub(crate) size: u64,
    pub(crate) sample: Option<[u8; 32]>,
    pub(crate) full: Option<[u8; 32]>,
    /// A digest of another algorithm (remote MD5 / SHA-1).
    pub(crate) alt: Option<(HashAlgo, Vec<u8>)>,
    /// Further whole-file digests computed for cross-algorithm comparison.
    pub(crate) extra: BTreeMap<HashAlgo, Vec<u8>>,
    /// Two indexed names of this inode carried contradictory evidence. One
    /// side is necessarily stale, and row order must never choose a winner.
    pub(crate) sample_conflict: bool,
    pub(crate) full_conflict: bool,
    pub(crate) alt_conflict: bool,
    pub(crate) extra_conflicts: BTreeSet<HashAlgo>,
    pub(crate) available: bool,
    /// On a remote host.
    pub(crate) remote: bool,
    /// Any indexed name of this inode had digest evidence withdrawn and no
    /// replacement whole-file evidence is known.
    pub(crate) evidence_invalidated: bool,
    pub(crate) excluded: bool,
}

fn merge_digest32(slot: &mut Option<[u8; 32]>, conflict: &mut bool, evidence: Option<[u8; 32]>) {
    let Some(new) = evidence else { return };
    if *conflict {
        *slot = None;
    } else if slot.is_some_and(|old| old != new) {
        *slot = None;
        *conflict = true;
    } else if slot.is_none() {
        *slot = Some(new);
    }
}

fn merge_alt_digest(
    slot: &mut Option<(HashAlgo, Vec<u8>)>,
    conflict: &mut bool,
    evidence: &Option<(HashAlgo, Vec<u8>)>,
) {
    let Some((algo, digest)) = evidence else {
        return;
    };
    if *conflict {
        *slot = None;
    } else if slot
        .as_ref()
        .is_some_and(|(old_algo, old_digest)| old_algo != algo || old_digest != digest)
    {
        *slot = None;
        *conflict = true;
    } else if slot.is_none() {
        *slot = Some((*algo, digest.clone()));
    }
}

/// The algorithm a physical file can be compared under: its digest's, or
/// BLAKE3 for any local file (it can be read and hashed); `None` for a
/// remote file never hashed.
fn algo_class(p: &Phys) -> Option<HashAlgo> {
    match (&p.alt, p.full, p.remote) {
        (Some((a, _)), _, _) => Some(*a),
        (None, Some(_), _) | (None, None, false) => Some(HashAlgo::Blake3),
        (None, None, true) => None,
    }
}

/// The filesystem part of a location key: a bind mount or subvolume
/// (`UUID:/sub`) shares inodes with the whole filesystem (`UUID`).
pub(crate) fn filesystem_of(uuid: &str) -> &str {
    // A remote uuid is already one filesystem namespace: `ssh://host/<fs id>`,
    // its mountpoint-suffixed conservative form, or `ssh://host:<folder>`
    // when the host told no usable fs id.
    if uuid.starts_with("ssh://") || uuid.starts_with("adb://") {
        // A mount namespace suffix does not by itself prove another inode
        // namespace. Strip only the explicit suffix markers here; physical()
        // additionally requires the row's subvolume evidence before using
        // this filesystem-wide key across namespaces. An `@` may also be
        // part of `user@host` or of a fallback folder name.
        // In the fsid form the first slash ends the authority. A fallback
        // `host:<folder>` uuid has a colon immediately before that slash;
        // leave those whole even when the folder name contains a marker.
        let Some(scheme_end) = uuid.find("://").map(|i| i + 3) else {
            return uuid;
        };
        let Some(slash) = uuid[scheme_end..].find('/').map(|i| scheme_end + i) else {
            return uuid;
        };
        if slash == scheme_end || uuid.as_bytes()[slash - 1] == b':' {
            return uuid;
        }
        let component_end = uuid[slash + 1..]
            .find('/')
            .map_or(uuid.len(), |i| slash + 1 + i);
        for marker in ["@root:", "@mount:"] {
            if let Some(pos) = uuid[..component_end].rfind(marker) {
                if pos > slash {
                    return &uuid[..pos];
                }
            }
        }
        uuid
    } else if uuid.starts_with("dev:") {
        uuid
    } else {
        uuid.split_once(':').map_or(uuid, |(fs, _)| fs)
    }
}

/// The usable remote filesystem identity in a location UUID, or `None` for
/// the fallback `host:<folder>` form. That fallback is only the absence of
/// filesystem evidence: it cannot prove that two scan roots are different
/// filesystems.
pub(crate) fn remote_filesystem_evidence(uuid: &str) -> Option<&str> {
    if !(uuid.starts_with("ssh://") || uuid.starts_with("adb://")) {
        return None;
    }
    let scheme_end = uuid.find("://").map(|i| i + 3)?;
    let slash = uuid[scheme_end..].find('/').map(|i| scheme_end + i)?;
    if slash == scheme_end || uuid.as_bytes()[slash - 1] == b':' || slash + 1 == uuid.len() {
        return None;
    }
    Some(filesystem_of(uuid))
}

fn evidence_conflict(ph: &Phys) -> bool {
    ph.sample_conflict || ph.full_conflict || ph.alt_conflict || !ph.extra_conflicts.is_empty()
}

type PhysKey<'a> = (&'a str, u64, u64, i64, &'a str, &'a str, bool);

fn physical(locs: &[Loc], rows: &[Row]) -> Vec<Phys> {
    let mut at: HashMap<PhysKey<'_>, usize> = HashMap::new();
    let mut out: Vec<Phys> = Vec::new();
    for (i, r) in rows.iter().enumerate() {
        if r.excluded {
            continue;
        }
        // No durable inode number (not unix, or a filesystem whose numbers
        // change per mount): every name is its own file. Legacy nonzero
        // values on such filesystems are noise, not physical identity.
        // Unknown remote inode-namespace evidence is not hardlink evidence
        // at all: on btrfs the same inode number can name different files in
        // different subvolumes, and anonymous st_dev values can be reused.
        // Such rows therefore fall back to one physical file per path rather
        // than hiding an independent copy behind a coordinate collision.
        // `-1` is explicit filesystem-wide identity; a positive value is the
        // btrfs tree id and forms part of the physical identity.
        let unknown_remote_namespace =
            locs[r.loc].remote && (r.subvol == 0 || (r.subvol > 0 && r.subvol_uuid.is_none()));
        let ino = if locs[r.loc].ino_stable && !unknown_remote_namespace {
            r.ino
        } else {
            0
        };
        let key = if ino == 0 {
            (
                locs[r.loc].uuid.as_str(),
                r.dev,
                0,
                0,
                "",
                r.path.as_str(),
                false,
            )
        } else {
            // Withdrawn evidence stays in its own evidence class. It may
            // describe the same inode, but it must neither contaminate nor
            // be resealed by a freshly hashed alias merely because stale
            // coordinates once matched it.
            let namespace = if locs[r.loc].remote { r.subvol } else { -1 };
            let namespace_uuid = if namespace > 0 {
                r.subvol_uuid.as_deref().unwrap_or("")
            } else {
                ""
            };
            // In a proven btrfs tree, (filesystem, tree id, inode) is the
            // durable identity; the anonymous st_dev is only a volatile
            // userspace boundary and may be renumbered. Without that tree
            // proof st_dev remains part of the conservative coordinate key.
            let dev = if namespace > 0 { 0 } else { r.dev };
            (
                filesystem_of(&locs[r.loc].uuid),
                dev,
                ino,
                namespace,
                namespace_uuid,
                "",
                r.evidence_invalidated,
            )
        };
        let available = locs[r.loc].available;
        match at.get(&key) {
            Some(&p) => {
                let ph = &mut out[p];
                ph.rows.push(i);
                ph.available |= available;
                ph.evidence_invalidated |= r.evidence_invalidated;
                let (sample, full, alt) = (r.sample, r.full, r.alt.clone());
                merge_digest32(&mut ph.sample, &mut ph.sample_conflict, sample);
                merge_digest32(&mut ph.full, &mut ph.full_conflict, full);
                merge_alt_digest(&mut ph.alt, &mut ph.alt_conflict, &alt);
                for (a, d) in &r.extra {
                    if ph.extra_conflicts.contains(a) {
                        ph.extra.remove(a);
                    } else if ph.extra.get(a).is_some_and(|old| old != d) {
                        ph.extra.remove(a);
                        ph.extra_conflicts.insert(*a);
                    } else {
                        ph.extra.entry(*a).or_insert_with(|| d.clone());
                    }
                }
            }
            None => {
                at.insert(key, out.len());
                out.push(Phys {
                    rows: vec![i],
                    size: r.size,
                    sample: r.sample,
                    full: r.full,
                    alt: r.alt.clone(),
                    extra: r.extra.clone(),
                    sample_conflict: false,
                    full_conflict: false,
                    alt_conflict: false,
                    extra_conflicts: BTreeSet::new(),
                    available,
                    remote: locs[r.loc].remote,
                    evidence_invalidated: r.evidence_invalidated,
                    excluded: false,
                });
            }
        }
    }
    // A contradiction in any digest means at least one alias row is stale.
    // Consistency of another field is not freshness evidence: both rows may
    // have been written before the same mutation. Withdraw the whole physical
    // file from comparison rather than letting row order or a second field
    // resurrect evidence the conflict already disproved.
    for ph in &mut out {
        if evidence_conflict(ph) {
            ph.sample = None;
            ph.full = None;
            ph.alt = None;
            ph.extra.clear();
        }
    }
    // Representative: a reachable name first, then by path.
    for ph in &mut out {
        ph.rows.sort_by(|&a, &b| {
            let (ra, rb) = (&rows[a], &rows[b]);
            locs[rb.loc]
                .available
                .cmp(&locs[ra.loc].available)
                .then_with(|| {
                    abs(&locs[ra.loc].root, &ra.path).cmp(&abs(&locs[rb.loc].root, &rb.path))
                })
        });
    }
    out
}

/// Physical files by size, only sizes with more than one.
fn by_size(phys: &[Phys]) -> BTreeMap<u64, Vec<usize>> {
    let mut m: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (i, p) in phys.iter().enumerate() {
        m.entry(p.size).or_default().push(i);
    }
    m
}

/// A reachable local file without a whole-file hash needs one when another
/// physical file of its size may hold the same bytes: same ends, ends never
/// read (offline, never sampled), or a remote BLAKE3 digest (remote files
/// have no sample). A remote MD5 / SHA-1 digest cannot be compared: no.
fn needs_full(phys: &[Phys], members: &[usize], p: usize) -> bool {
    let me = &phys[p];
    if !me.available || me.remote || me.full.is_some() || me.excluded {
        return false;
    }
    members.iter().any(|&o| {
        let other = &phys[o];
        o != p
            && !other.excluded
            && if other.remote {
                other.full.is_some()
            } else {
                match (other.sample, me.sample) {
                    (Some(a), Some(b)) => a == b,
                    (None, _) => !other.available,
                    _ => false,
                }
            }
    })
}

/// Read every planned file whole; `(path, hash)` per item, `None` when it
/// could not be read.
fn hash_all(
    items: Vec<HashItem>,
    stats: &Counters,
    progress: &Progress,
    probe: &Probe,
) -> Vec<(PathBuf, Option<[u8; 32]>)> {
    let bytes = items.iter().map(|i| i.size).sum();
    progress.enter(phase::HASH, items.len() as u64, bytes);
    let on_read = probe.on_read;
    let one = |it: &HashItem| {
        if progress.cancelled() {
            return (it.path.clone(), None);
        }
        on_read(&it.path);
        let h = full_hash_with(&it.path, it.size, !it.rotational);
        if h.is_some() {
            stats.full_hashed.fetch_add(1, Ordering::Relaxed);
            stats.bytes_read.fetch_add(it.size, Ordering::Relaxed);
        }
        progress.files.fetch_add(1, Ordering::Relaxed);
        progress.bytes.fetch_add(it.size, Ordering::Relaxed);
        (it.path.clone(), h)
    };
    let mut out = Vec::new();
    for batch in hash_plan(items) {
        match batch.threads {
            None => out.extend(batch.items.par_iter().map(one).collect::<Vec<_>>()),
            Some(n) => out.extend(in_order(n, &batch.items, &one)),
        }
    }
    out
}

/// Run `f` over `items` with `n` threads that each take the next item in
/// order — so a spinning disk sees (nearly) one front-to-back pass.
pub(crate) fn in_order<T: Send>(
    n: usize,
    items: &[HashItem],
    f: &(dyn Fn(&HashItem) -> T + Sync),
) -> Vec<T> {
    let next = AtomicUsize::new(0);
    let mut out = Vec::new();
    std::thread::scope(|s| {
        let workers: Vec<_> = (0..n.max(1))
            .map(|_| {
                s.spawn(|| {
                    let mut got = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(it) = items.get(i) else { break };
                        got.push(f(it));
                    }
                    got
                })
            })
            .collect();
        for w in workers {
            if let Ok(got) = w.join() {
                out.extend(got);
            }
        }
    });
    out
}

/// One local physical file to hash under a remote compatibility algorithm.
struct CrossHashItem {
    phys: usize,
    path: PathBuf,
    size: u64,
    rotational: bool,
    location: usize,
    algo: HashAlgo,
}

/// The digests made in one read of a local file for remote compatibility.
struct CrossDigests {
    compat: Vec<u8>,
    blake3: [u8; 32],
}

/// Hash `path` with a non-BLAKE3 compatibility algorithm, computing the
/// canonical BLAKE3 in the same pass: the report gets strong evidence for
/// the same bytes it already had to read.
fn hash_file_algo(path: &Path, algo: HashAlgo) -> Option<CrossDigests> {
    use std::io::Read;

    let mut f = std::fs::File::open(path).ok()?;
    let mut buf = [0u8; 256 * 1024];
    let mut b3 = blake3::Hasher::new();
    match algo {
        HashAlgo::Md5 => {
            let mut h = md5::Context::new();
            loop {
                let n = f.read(&mut buf).ok()?;
                if n == 0 {
                    break;
                }
                h.consume(&buf[..n]);
                b3.update(&buf[..n]);
            }
            Some(CrossDigests {
                compat: h.compute().0.to_vec(),
                blake3: *b3.finalize().as_bytes(),
            })
        }
        HashAlgo::Sha1 => {
            use sha1::Digest;

            let mut h = sha1::Sha1::new();
            loop {
                let n = f.read(&mut buf).ok()?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
                b3.update(&buf[..n]);
            }
            Some(CrossDigests {
                compat: h.finalize().to_vec(),
                blake3: *b3.finalize().as_bytes(),
            })
        }
        HashAlgo::Blake3 => None,
    }
}

/// Read every cross-algorithm candidate whole, keeping the same spinning
/// disk batching as the BLAKE3 pass.
fn hash_all_cross(
    items: Vec<CrossHashItem>,
    stats: &Counters,
    progress: &Progress,
    probe: &Probe,
) -> Vec<(usize, HashAlgo, Option<CrossDigests>)> {
    let bytes = items.iter().map(|i| i.size).sum();
    progress.enter(phase::HASH, items.len() as u64, bytes);
    let on_read = probe.on_read;
    let mut by_algo: BTreeMap<HashAlgo, Vec<CrossHashItem>> = BTreeMap::new();
    for item in items {
        by_algo.entry(item.algo).or_default().push(item);
    }
    let mut out = Vec::new();
    for (algo, items) in by_algo {
        let mut owner: HashMap<PathBuf, (usize, u64)> = HashMap::new();
        let hash_items: Vec<HashItem> = items
            .iter()
            .map(|w| {
                owner.insert(w.path.clone(), (w.phys, w.size));
                HashItem {
                    path: w.path.clone(),
                    size: w.size,
                    rotational: w.rotational,
                    location: w.location,
                }
            })
            .collect();
        let one = |it: &HashItem| {
            let (p, size) = owner[&it.path];
            if progress.cancelled() {
                return (p, algo, None);
            }
            on_read(&it.path);
            let digest = hash_file_algo(&it.path, algo);
            if digest.is_some() {
                stats.full_hashed.fetch_add(1, Ordering::Relaxed);
                stats.bytes_read.fetch_add(size, Ordering::Relaxed);
            }
            progress.files.fetch_add(1, Ordering::Relaxed);
            progress.bytes.fetch_add(size, Ordering::Relaxed);
            (p, algo, digest)
        };
        for batch in hash_plan(hash_items) {
            match batch.threads {
                None => out.extend(batch.items.par_iter().map(one).collect::<Vec<_>>()),
                Some(n) => out.extend(in_order(n, &batch.items, &one)),
            }
        }
    }
    out
}

/// Compute the remote shell's digest algorithm for reachable local files in
/// a size bucket where a remote row already carries that digest. Without
/// this every SSH/ADB shell-only location is second-class: identical bytes
/// are called "unverifiable" solely because the two sides used different
/// digest tools.
fn cross_hash_locals(
    locs: &[Loc],
    rows: &mut [Row],
    phys: &mut [Phys],
    buckets: &BTreeMap<u64, Vec<usize>>,
    stats: &Counters,
    progress: &Progress,
    probe: &Probe,
) {
    let mut work = Vec::new();
    for members in buckets.values() {
        let needed: BTreeSet<HashAlgo> = members
            .iter()
            .filter_map(|&p| phys[p].alt.as_ref().map(|(a, _)| *a))
            .filter(|a| *a != HashAlgo::Blake3)
            .collect();
        if needed.is_empty() {
            continue;
        }
        for &p in members {
            let ph = &phys[p];
            if !ph.available || ph.remote || ph.excluded {
                continue;
            }
            let row = &rows[ph.rows[0]];
            for algo in &needed {
                let has =
                    ph.alt.as_ref().is_some_and(|(a, _)| a == algo) || ph.extra.contains_key(algo);
                if !has {
                    work.push(CrossHashItem {
                        phys: p,
                        path: abs(&locs[row.loc].root, &row.path),
                        size: ph.size,
                        rotational: locs[row.loc].rotational,
                        location: row.loc,
                        algo: *algo,
                    });
                }
            }
        }
    }
    if work.is_empty() {
        return;
    }
    let results = hash_all_cross(work, stats, progress, probe);
    for (p, algo, digest) in results {
        match digest {
            Some(d) if d.compat.len() == algo.digest_len() => {
                phys[p].extra.insert(algo, d.compat.clone());
                if phys[p].full.is_none() {
                    phys[p].full = Some(d.blake3);
                }
                for &r in &phys[p].rows {
                    if locs[rows[r].loc].available && !locs[rows[r].loc].remote {
                        rows[r].extra.insert(algo, d.compat.clone());
                        if rows[r].full.is_none() {
                            rows[r].full = Some(d.blake3);
                        }
                        rows[r].dirty = true;
                    }
                }
            }
            _ => {
                phys[p].excluded = true;
                stats.unreadable.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// One group before rendering.
pub(crate) struct Draft {
    pub(crate) size: u64,
    pub(crate) full: Option<[u8; 32]>,
    /// The digest of a group of another algorithm (then `full` is `None`).
    pub(crate) alt: Option<(HashAlgo, Vec<u8>)>,
    pub(crate) sample: Option<[u8; 32]>,
    pub(crate) confirmed: Vec<usize>,
    pub(crate) probable: Vec<usize>,
}

/// The groups among the physical files of one size: connected components
/// over every available whole-file digest. A local file hashed under a
/// remote compatibility algorithm belongs to the same component as the
/// remote row when those bytes match; different algorithms are transport
/// encodings of evidence, not separate universes.
fn group_bucket(phys: &[Phys], members: &[usize]) -> Vec<Draft> {
    fn find(parent: &mut [usize], x: usize) -> usize {
        let mut root = x;
        while parent[root] != root {
            root = parent[root];
        }
        let mut at = x;
        while parent[at] != at {
            let next = parent[at];
            parent[at] = root;
            at = next;
        }
        root
    }
    fn union(parent: &mut [usize], a: usize, b: usize) {
        let (a, b) = (find(parent, a), find(parent, b));
        if a != b {
            parent[b] = a;
        }
    }
    fn digests(ph: &Phys) -> Vec<(HashAlgo, Vec<u8>)> {
        let mut out = Vec::new();
        if let Some(f) = ph.full {
            out.push((HashAlgo::Blake3, f.to_vec()));
        }
        if let Some((a, d)) = &ph.alt {
            out.push((*a, d.clone()));
        }
        out.extend(ph.extra.iter().map(|(a, d)| (*a, d.clone())));
        out
    }

    let mut parent: Vec<usize> = (0..phys.len()).collect();
    let mut first: HashMap<(HashAlgo, Vec<u8>), usize> = HashMap::new();
    for &p in members {
        for key in digests(&phys[p]) {
            if let Some(&other) = first.get(&key) {
                union(&mut parent, other, p);
            } else {
                first.insert(key, p);
            }
        }
    }
    let mut components: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &p in members {
        if digests(&phys[p]).is_empty() {
            continue;
        }
        let root = find(&mut parent, p);
        components.entry(root).or_default().push(p);
    }

    // Offline (or remote), never hashed whole: probably a copy of a
    // same-size file whose ends match (or whose ends were never read).
    let unhashed: Vec<usize> = members
        .iter()
        .copied()
        .filter(|&p| {
            let ph = &phys[p];
            ph.full.is_none()
                && ph.alt.is_none()
                && ph.extra.is_empty()
                && !evidence_conflict(ph)
                && !ph.evidence_invalidated
                && (!ph.available || ph.remote)
        })
        .collect();

    let mut out = Vec::new();
    let mut sample_of_groups: HashSet<[u8; 32]> = HashSet::new();
    for (_, confirmed) in components {
        let sample = confirmed.iter().find_map(|&p| phys[p].sample);
        let probable: Vec<usize> = unhashed
            .iter()
            .copied()
            .filter(|&p| phys[p].sample.is_none() || phys[p].sample == sample)
            .collect();
        if confirmed.len() >= 2 || !probable.is_empty() {
            sample_of_groups.extend(sample);
            let full = confirmed.iter().find_map(|&p| phys[p].full);
            let alt = if full.is_none() {
                confirmed.iter().find_map(|&p| {
                    let ph = &phys[p];
                    ph.alt
                        .clone()
                        .or_else(|| ph.extra.iter().next().map(|(a, d)| (*a, d.clone())))
                })
            } else {
                None
            };
            out.push(Draft {
                size: phys[confirmed[0]].size,
                full,
                alt,
                sample,
                confirmed,
                probable,
            });
        }
    }

    let mut by_sample: BTreeMap<[u8; 32], Vec<usize>> = BTreeMap::new();
    for &p in &unhashed {
        if let Some(s) = phys[p].sample {
            if !sample_of_groups.contains(&s) {
                by_sample.entry(s).or_default().push(p);
            }
        }
    }
    for (sample, probable) in by_sample {
        if probable.len() >= 2 {
            out.push(Draft {
                size: phys[probable[0]].size,
                full: None,
                alt: None,
                sample: Some(sample),
                confirmed: Vec::new(),
                probable,
            });
        }
    }
    out
}

pub(crate) fn proof_of(ph: &Phys) -> Option<(HashAlgo, Vec<u8>)> {
    if let Some(f) = ph.full {
        return Some((HashAlgo::Blake3, f.to_vec()));
    }
    if let Some((a, d)) = &ph.alt {
        return Some((*a, d.clone()));
    }
    ph.extra.iter().next().map(|(a, d)| (*a, d.clone()))
}

pub(crate) fn proof_algos_of(phys: &[Phys], confirmed: &[usize]) -> Vec<HashAlgo> {
    let mut out: Vec<HashAlgo> = confirmed
        .iter()
        .filter_map(|&p| proof_of(&phys[p]).map(|(a, _)| a))
        .collect();
    out.sort_by_key(|a| {
        HashAlgo::CHAIN
            .iter()
            .position(|x| x == a)
            .unwrap_or(HashAlgo::CHAIN.len())
    });
    out.dedup();
    out
}

pub(crate) fn role_rank(r: Role) -> u8 {
    match r {
        Role::Master => 0,
        Role::Normal => 1,
        Role::Scratch => 2,
    }
}

fn render(locs: &[Loc], rows: &[Row], phys: &[Phys], g: &Draft) -> IndexGroup {
    let names = |p: usize| -> Vec<PathBuf> {
        phys[p]
            .rows
            .iter()
            .map(|&r| abs(&locs[rows[r].loc].root, &rows[r].path))
            .collect()
    };
    let loc_of = |p: usize| &locs[rows[phys[p].rows[0]].loc];
    // Reachable confirmed copies, best keeper first.
    let mut reachable: Vec<usize> = g
        .confirmed
        .iter()
        .copied()
        .filter(|&p| phys[p].available)
        .collect();
    reachable.sort_by_key(|&p| (role_rank(loc_of(p).role), names(p)[0].clone()));
    let mut away: Vec<usize> = g
        .confirmed
        .iter()
        .copied()
        .filter(|&p| !phys[p].available)
        .collect();
    away.sort_by_key(|&p| names(p)[0].clone());
    let mut probable = g.probable.clone();
    probable.sort_by_key(|&p| names(p)[0].clone());

    let keeper = reachable.first().copied();
    let proof = |p: usize| proof_of(&phys[p]).map(|(a, d)| (a, hex(&d)));
    let copy = |p: usize, probable: bool, suggest: Option<Suggest>| {
        let mut n = names(p);
        let path = n.remove(0);
        let (proof_algo, proof_digest) = proof(p)
            .map(|(a, d)| (Some(a.as_str().into()), Some(d)))
            .unwrap_or((None, None));
        GroupCopy {
            location_uuid: loc_of(p).uuid.clone(),
            path,
            available: phys[p].available,
            probable,
            shared_inodes: n,
            proof_algo,
            proof_digest,
            keeper: !probable && keeper == Some(p),
            suggest,
        }
    };
    let mut copies = Vec::new();
    for &p in &reachable {
        let s = if phys[p].remote {
            None
        } else if keeper == Some(p) {
            Some(Suggest::Keep)
        } else {
            Some(Suggest::Reclaimable)
        };
        copies.push(copy(p, false, s));
    }
    copies.extend(away.iter().map(|&p| copy(p, false, None)));
    copies.extend(probable.iter().map(|&p| copy(p, true, None)));

    let unique = g.confirmed.len() as u64;
    let available = reachable.len() as u64;
    let actionable_copies = reachable
        .iter()
        .filter(|&&p| !phys[p].remote && keeper != Some(p))
        .count() as u64;
    let proof_algos = proof_algos_of(phys, &g.confirmed);
    let b3hex = |h: [u8; 32]| blake3::Hash::from(h).to_hex().to_string();
    let (algo, hash) = match (&g.full, &g.alt) {
        (Some(f), _) => (HashAlgo::Blake3, Some(b3hex(*f))),
        (None, Some((a, d))) => (*a, Some(hex(d))),
        (None, None) => (HashAlgo::Blake3, None),
    };
    IndexGroup {
        algo: algo.as_str().into(),
        proof_algos: proof_algos.iter().map(|a| a.as_str().into()).collect(),
        hash,
        sample: g.sample.map(b3hex),
        size: g.size,
        copies,
        unique_copies: unique,
        available_copies: available,
        probable_copies: g.probable.len() as u64,
        reclaimable_bytes: g.size.saturating_mul(unique.saturating_sub(1)),
        actionable_bytes: g.size.saturating_mul(actionable_copies),
        savings_may_be_shared: g.confirmed.iter().any(|&p| loc_of(p).cow),
    }
}

/// One unverifiable set: every member with its algorithm and digest.
fn render_unverifiable(
    locs: &[Loc],
    rows: &[Row],
    phys: &[Phys],
    size: u64,
    members: &[usize],
) -> Unverifiable {
    let mut copies: Vec<UnverifiableCopy> = members
        .iter()
        .map(|&p| {
            let ph = &phys[p];
            let r = &rows[ph.rows[0]];
            let (algo, hash) = match (&ph.alt, ph.full) {
                (Some((a, d)), _) => (*a, Some(hex(d))),
                (None, f) => (HashAlgo::Blake3, f.map(|f| hex(&f))),
            };
            UnverifiableCopy {
                location_uuid: locs[r.loc].uuid.clone(),
                path: abs(&locs[r.loc].root, &r.path),
                algo: algo.as_str().into(),
                hash,
                available: ph.available,
            }
        })
        .collect();
    copies.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.location_uuid.cmp(&b.location_uuid))
    });
    let algos: BTreeSet<&str> = copies.iter().map(|c| c.algo.as_str()).collect();
    Unverifiable {
        size,
        algos: algos.into_iter().map(String::from).collect(),
        copies,
    }
}

/// Per location, the physical files no other file can be a copy of: a
/// size no other indexed file has, or colliding but in no group.
#[allow(clippy::too_many_arguments)]
fn singles(
    idx: &Index,
    min: u64,
    with_paths: bool,
    locs: &[Loc],
    rows: &[Row],
    phys: &[Phys],
    grouped: &HashSet<usize>,
    at: &HashMap<i64, usize>,
) -> io::Result<Vec<LocationSingles>> {
    let mut out: Vec<LocationSingles> = locs
        .iter()
        .map(|l| LocationSingles {
            location_uuid: l.uuid.clone(),
            root: l.root.clone(),
            available: l.available,
            files: 0,
            bytes: 0,
            paths: with_paths.then(Vec::new),
        })
        .collect();
    let mut add = |loc: usize, size: u64, path: PathBuf| {
        let s = &mut out[loc];
        s.files += 1;
        s.bytes += size;
        if let Some(p) = s.paths.as_mut() {
            p.push(path);
        }
    };
    for (i, p) in phys.iter().enumerate() {
        if p.excluded || grouped.contains(&i) {
            continue;
        }
        let r = &rows[p.rows[0]];
        add(r.loc, p.size, abs(&locs[r.loc].root, &r.path));
    }
    let mut st = idx
        .conn
        .prepare(&format!(
            "SELECT f.location_id, f.path, f.size FROM files f JOIN locations l ON l.id = f.location_id \
                 WHERE f.size >= ?1 AND {NOT_QUARANTINED} \
                   AND (f.coordinate_version <> 0 OR (l.host NOT LIKE 'ssh://%' AND l.host NOT LIKE 'adb://%')) \
                   AND f.size IN \
                   (SELECT f2.size FROM files f2 JOIN locations l2 ON l2.id = f2.location_id \
                    WHERE f2.size >= ?1 AND {NOT_QUARANTINED} \
                      AND (f2.coordinate_version <> 0 OR (l2.host NOT LIKE 'ssh://%' AND l2.host NOT LIKE 'adb://%')) \
                    GROUP BY f2.size HAVING COUNT(*) = 1) \
                 ORDER BY f.location_id, f.path"
        ))
        .map_err(db_err)?;
    let unique = st
        .query_map([to_sql(min)], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })
        .map_err(db_err)?;
    for row in unique {
        let (loc, path, size) = row.map_err(db_err)?;
        if let Some(&l) = at.get(&loc) {
            add(l, size as u64, abs(&locs[l].root, &path));
        }
    }
    for s in &mut out {
        if let Some(p) = s.paths.as_mut() {
            p.sort();
        }
    }
    Ok(out)
}

/// One file to hash whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HashItem {
    pub(crate) path: PathBuf,
    pub(crate) size: u64,
    /// Its volume spins.
    pub(crate) rotational: bool,
    /// Which location (one batch per rotational location).
    pub(crate) location: usize,
}

/// Files hashed together: `threads == None` means the shared pool (full
/// parallelism, SSD); `Some(n)` a pool of `n` readers in `items` order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HashBatch {
    pub(crate) threads: Option<usize>,
    pub(crate) items: Vec<HashItem>,
}

/// Split the whole-file hashing work: everything not rotational in one
/// fully parallel batch; each rotational location its own batch of
/// [`crate::rotational::ROTATIONAL_HASH_THREADS`] readers, sorted by path —
/// files written together sit together, so path order is the cheap stand-in
/// for physical order (no FIEMAP).
pub(crate) fn hash_plan(items: Vec<HashItem>) -> Vec<HashBatch> {
    let mut fast = Vec::new();
    let mut spinning: BTreeMap<usize, Vec<HashItem>> = BTreeMap::new();
    for it in items {
        if it.rotational {
            spinning.entry(it.location).or_default().push(it);
        } else {
            fast.push(it);
        }
    }
    let mut out = Vec::new();
    if !fast.is_empty() {
        out.push(HashBatch {
            threads: None,
            items: fast,
        });
    }
    for (_, mut items) in spinning {
        items.sort_by(|a, b| a.path.cmp(&b.path));
        out.push(HashBatch {
            threads: Some(ROTATIONAL_HASH_THREADS),
            items,
        });
    }
    out
}

/// The path of a row: location root joined with the stored relative path.
pub(crate) fn abs(root: &Path, rel: &str) -> PathBuf {
    if rel.is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::testkit::*;
    use std::collections::BTreeSet;
    use std::time::{Duration, SystemTime};

    fn group_of(r: &IndexDupesReport, size: u64) -> Vec<&IndexGroup> {
        r.groups.iter().filter(|g| g.size == size).collect()
    }

    fn copy_at<'a>(g: &'a IndexGroup, path: &Path) -> &'a GroupCopy {
        g.copies
            .iter()
            .find(|c| c.path == path || c.shared_inodes.iter().any(|s| s == path))
            .unwrap_or_else(|| panic!("{path:?} not in {g:#?}"))
    }

    // ---- hard links reach the index -------------------------------------

    #[test]
    fn every_name_of_a_hard_link_is_indexed() {
        let e = Estate::new("names");
        let a = e.loc("A");
        write(&a.join("one.bin"), &content(1));
        std::fs::create_dir_all(a.join("sub")).unwrap();
        std::fs::hard_link(a.join("one.bin"), a.join("sub/two.bin")).unwrap();
        e.add("A");
        let (s1, ..) = e.row("A", "one.bin");
        let (s2, ..) = e.row("A", "sub/two.bin");
        assert_eq!((s1, s2), (BIG as i64, BIG as i64));
    }

    // ---- groups, physical copies, lazy persistent hashing ---------------

    /// A: dup.bin + a hard link to it + a same-ends decoy + a unique file;
    /// B: a second copy of dup.bin.
    fn two_volumes(label: &str) -> Estate {
        let e = Estate::new(label);
        let (a, b) = (e.loc("A"), e.loc("B"));
        write(&a.join("dup.bin"), &content(1));
        std::fs::create_dir_all(a.join("links")).unwrap();
        std::fs::hard_link(a.join("dup.bin"), a.join("links/dup-link.bin")).unwrap();
        write(&a.join("decoy.bin"), &same_ends(1));
        write(&a.join("unique.bin"), &content(2)[..1000]);
        write(&b.join("copy/dup.bin"), &content(1));
        // Written long before the scan: not racy (see RACY_WINDOW_NS).
        for f in [
            a.join("dup.bin"),
            a.join("decoy.bin"),
            a.join("unique.bin"),
            b.join("copy/dup.bin"),
        ] {
            std::fs::File::options()
                .write(true)
                .open(f)
                .unwrap()
                .set_modified(SystemTime::now() - Duration::from_secs(7200))
                .unwrap();
        }
        e.add("A");
        e.add("B");
        e
    }

    #[test]
    fn local_blake3_and_remote_md5_copies_are_cross_verified() {
        let e = Estate::new("cross-md5");
        write(&e.loc("A").join("shared.bin"), &content(1));
        e.add("A");
        e.idx
            .conn
            .execute(
                "INSERT INTO locations (uuid, host, root, online, last_seen) \
                 VALUES ('adb://serial:/storage', 'adb://serial', '/storage', 1, 1)",
                [],
            )
            .unwrap();
        let loc = e.idx.conn.last_insert_rowid();
        e.idx
            .conn
            .execute(
                "INSERT INTO files (location_id, path, size, mtime_ns, dev, ino, algo, full, seen, coordinate_version) \
                 VALUES (?1, 'shared.bin', ?2, 1, 0, 1, 'md5', ?3, 1, 1)",
                rusqlite::params![
                    loc,
                    BIG as i64,
                    md5::compute(content(1)).0.to_vec(),
                ],
            )
            .unwrap();

        let r = e.report(&Estate::opts());
        let gs = group_of(&r, BIG as u64);
        assert_eq!(gs.len(), 1, "{:#?}", r.groups);
        assert_eq!(gs[0].unique_copies, 2, "{:#?}", gs[0]);
        assert_eq!(gs[0].algo, "blake3");
        assert_eq!(
            gs[0].hash.as_deref(),
            Some(blake3::hash(&content(1)).to_hex().as_str())
        );
        assert!(gs[0].copies.iter().any(|c| c.location_uuid == "vol-A"));
        assert!(gs[0]
            .copies
            .iter()
            .any(|c| c.location_uuid == "adb://serial:/storage"));
        assert!(r.unverifiable.is_empty(), "{:#?}", r.unverifiable);
    }

    #[test]
    fn conflicting_hardlink_alias_digests_are_unverifiable_in_either_order() {
        for (label, first_path, first_bytes, second_path, second_bytes) in [
            (
                "stale-first",
                "aoutside/shared.bin",
                b"aaaa" as &[u8],
                "zscan/shared.bin",
                b"bbbb" as &[u8],
            ),
            (
                "fresh-first",
                "ascan/shared.bin",
                b"bbbb" as &[u8],
                "zzoutside/shared.bin",
                b"aaaa" as &[u8],
            ),
        ] {
            let e = Estate::new(label);
            write(&e.loc("A").join("aaaa.bin"), b"aaaa");
            write(&e.loc("A").join("bbbb.bin"), b"bbbb");
            e.add("A");
            e.idx
                .conn
                .execute(
                    "INSERT INTO locations (uuid, host, root, online, last_seen) \
                     VALUES ('ssh://dg-test/a1b2c3d4', 'ssh://dg-test', '/storage', 1, 1)",
                    [],
                )
                .unwrap();
            let loc = e.idx.conn.last_insert_rowid();
            for (path, bytes, seen) in
                [(first_path, first_bytes, 1), (second_path, second_bytes, 2)]
            {
                e.idx
                    .conn
                    .execute(
                        "INSERT INTO files (location_id, path, size, mtime_ns, dev, ino, algo, full, seen, coordinate_version, subvol) \
                         VALUES (?1, ?2, 4, 100, 31, 777, 'md5', ?3, ?4, 1, -1)",
                        rusqlite::params![loc, path, md5::compute(bytes).0.to_vec(), seen],
                    )
                    .unwrap();
            }
            let r = e.report(&Estate::opts());
            assert!(
                r.groups.is_empty(),
                "{label}: contradictory evidence for one inode chose a winner by row order: {:#?}",
                r.groups
            );
            assert_eq!(r.unverifiable.len(), 1, "{label}: {r:#?}");
            assert_eq!(r.unverifiable[0].copies.len(), 1, "{label}: {r:#?}");
            assert_eq!(
                r.unverifiable[0].copies[0].hash, None,
                "{label}: conflicted evidence must not survive as a digest: {r:#?}"
            );
        }
    }

    #[test]
    fn remote_uuids_are_whole_filesystems() {
        assert_eq!(filesystem_of("ssh://nas/root"), "ssh://nas/root");
        assert_eq!(
            filesystem_of("adb://192.168.1.3:5555:/storage/x"),
            "adb://192.168.1.3:5555:/storage/x"
        );
        assert_eq!(filesystem_of("vol-a:/sub"), "vol-a");
    }

    #[test]
    fn groups_count_physical_copies_and_persist_hashes() {
        let e = two_volumes("groups");
        let (a, b) = (e.loc("A"), e.loc("B"));
        let r = e.report(&Estate::opts());

        let gs = group_of(&r, BIG as u64);
        assert_eq!(gs.len(), 1, "the decoy only shares ends: {:#?}", r.groups);
        let g = gs[0];
        let want = blake3::hash(&content(1)).to_hex().to_string();
        assert_eq!(g.hash.as_deref(), Some(want.as_str()));
        // Three names, two physical copies: the hard link is one copy.
        assert_eq!(g.copies.len(), 2, "{g:#?}");
        assert_eq!(g.unique_copies, 2);
        assert_eq!(g.available_copies, 2);
        assert_eq!(g.probable_copies, 0);
        assert_eq!(g.reclaimable_bytes, BIG as u64);
        assert_eq!(g.actionable_bytes, BIG as u64);
        let ca = copy_at(g, &a.join("dup.bin"));
        let mut names: Vec<PathBuf> = ca.shared_inodes.clone();
        names.push(ca.path.clone());
        names.sort();
        assert_eq!(names, vec![a.join("dup.bin"), a.join("links/dup-link.bin")]);
        assert_eq!(ca.location_uuid, "vol-A");
        let cb = copy_at(g, &b.join("copy/dup.bin"));
        assert!(cb.shared_inodes.is_empty());
        assert!(ca.available && cb.available && !ca.probable && !cb.probable);
        // One keeper, one reclaimable.
        let mut s: Vec<Option<Suggest>> = g.copies.iter().map(|c| c.suggest).collect();
        s.sort_by_key(|x| format!("{x:?}"));
        assert_eq!(s, vec![Some(Suggest::Keep), Some(Suggest::Reclaimable)]);
        assert!(!g.savings_may_be_shared);

        // The whole-file hashes went into the index.
        let full = blake3::hash(&content(1)).as_bytes().to_vec();
        assert_eq!(e.row("A", "dup.bin").3.as_deref(), Some(&full[..]));
        assert_eq!(e.row("B", "copy/dup.bin").3.as_deref(), Some(&full[..]));
        assert!(r.stats.full_hashed >= 2);

        // Every later report reads nothing at all.
        let again = e.report(&Estate::opts());
        assert_eq!(e.reads(), BTreeSet::new());
        assert_eq!(again.groups, r.groups);
        assert_eq!(again.stats.full_hashed, 0);
        assert_eq!(again.stats.sampled, 0);
    }

    #[test]
    fn legacy_inodes_on_an_unstable_volume_do_not_clear_report_hashes() {
        let e = Estate::new("unstable-report-refresh");
        write(&e.loc("A").join("dup.bin"), &content(1));
        write(&e.loc("B").join("copy/dup.bin"), &content(1));
        for f in [e.loc("A").join("dup.bin"), e.loc("B").join("copy/dup.bin")] {
            std::fs::File::options()
                .write(true)
                .open(f)
                .unwrap()
                .set_modified(SystemTime::now() - Duration::from_secs(7200))
                .unwrap();
        }
        e.add("A");
        e.add("B");
        let first = e.report(&Estate::opts());
        let before = e.row("A", "dup.bin");
        assert!(before.2.is_some() && before.3.is_some());
        let legacy: i64 = e
            .idx
            .conn
            .query_row(
                "SELECT f.ino FROM files f JOIN locations l ON l.id = f.location_id \
                 WHERE l.uuid = 'vol-A' AND f.path = 'dup.bin'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_ne!(legacy, 0, "fixture starts as a legacy nonzero-inode row");
        let live = stat_of(&std::fs::metadata(e.loc("A").join("dup.bin")).unwrap());
        assert_eq!(legacy, to_sql(live.ino));
        // Simulate inode churn without changing the file's contents or timestamps.
        let stale: i64 = if legacy == 1 { 2 } else { 1 };
        let updated = e
            .idx
            .conn
            .execute(
                "UPDATE files SET ino = ?1 \
                 WHERE location_id = (SELECT id FROM locations WHERE uuid = 'vol-A') \
                 AND path = 'dup.bin'",
                [stale],
            )
            .unwrap();
        assert_eq!(updated, 1);
        e.idx
            .conn
            .execute(
                "UPDATE locations SET ino_stable = 0 WHERE uuid = 'vol-A'",
                [],
            )
            .unwrap();

        let again = e.report(&Estate::opts());
        assert_eq!(
            (
                again.stats.changed,
                again.stats.sampled,
                again.stats.full_hashed
            ),
            (0, 0, 0),
            "same size+mtime on an inode-unstable volume is unchanged: {again:?}"
        );
        assert!(
            e.reads().is_empty(),
            "no evidence is re-read: {:?}",
            e.reads()
        );
        assert_eq!(e.row("A", "dup.bin"), before);
        let normalized: i64 = e
            .idx
            .conn
            .query_row(
                "SELECT f.ino FROM files f JOIN locations l ON l.id = f.location_id \
                 WHERE l.uuid = 'vol-A' AND f.path = 'dup.bin'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(normalized, 0, "the encountered row is normalized only");
        assert_eq!(again.groups, first.groups);
    }

    #[test]
    fn stale_inodes_on_an_offline_unstable_volume_do_not_merge_distinct_files() {
        let e = Estate::new("unstable-offline-physical");
        let bytes = content(7)[..1000].to_vec();
        write(&e.loc("A").join("one.bin"), &bytes);
        write(&e.loc("A").join("two.bin"), &bytes);
        write(&e.loc("B").join("copy.bin"), &bytes);
        e.add("A");
        e.add("B");
        // Emulate rows indexed before the filesystem was known to hand out
        // unstable inode numbers: the same stale number may now be attached
        // to two distinct offline files and proves nothing.
        e.idx
            .conn
            .execute(
                "UPDATE files SET ino = 424242 \
                 WHERE location_id = (SELECT id FROM locations WHERE uuid = 'vol-A') \
                 AND path IN ('one.bin', 'two.bin')",
                [],
            )
            .unwrap();
        e.idx
            .conn
            .execute(
                "UPDATE locations SET ino_stable = 0 WHERE uuid = 'vol-A'",
                [],
            )
            .unwrap();
        e.unplug("A");

        let r = e.report(&Estate::opts());
        let gs = group_of(&r, 1000);
        assert_eq!(gs.len(), 1, "{:#?}", r.groups);
        let g = gs[0];
        assert_eq!(g.copies.len(), 3, "{g:#?}");
        assert_eq!(g.unique_copies, 3);
        assert_eq!(g.available_copies, 1);
        assert_eq!(g.reclaimable_bytes, 2000);
    }

    #[test]
    fn a_hard_link_pair_alone_is_no_duplicate() {
        let e = Estate::new("linkonly");
        let a = e.loc("A");
        write(&a.join("x.bin"), &content(3));
        std::fs::hard_link(a.join("x.bin"), a.join("y.bin")).unwrap();
        e.add("A");
        let r = e.report(&IndexReportOptions {
            singles: true,
            ..Estate::opts()
        });
        assert!(r.groups.is_empty(), "{:#?}", r.groups);
        let s = &r.singles.unwrap()[0];
        assert_eq!((s.files, s.bytes), (1, BIG as u64), "one physical file");
    }

    #[test]
    fn copy_on_write_flags_savings_as_maybe_shared() {
        let mut e = Estate::new("cow");
        e.cow = true;
        write(&e.loc("A").join("a.bin"), &content(4));
        write(&e.loc("B").join("b.bin"), &content(4));
        e.add("A");
        e.add("B");
        let r = e.report(&Estate::opts());
        assert_eq!(r.groups.len(), 1);
        assert!(r.groups[0].savings_may_be_shared);
        assert!(r.locations.iter().all(|l| l.cow));
    }

    #[test]
    fn rotational_volumes_give_the_same_groups() {
        let mut e = Estate::new("rot");
        e.rotational = true;
        for i in 0..5 {
            write(&e.loc("A").join(format!("{i}.bin")), &content(5));
        }
        write(&e.loc("B").join("x.bin"), &content(5));
        e.add("A");
        e.add("B");
        let r = e.report(&Estate::opts());
        assert_eq!(r.groups.len(), 1);
        assert_eq!(r.groups[0].unique_copies, 6);
        assert!(r.locations.iter().all(|l| l.rotational));
    }

    // ---- offline locations ----------------------------------------------

    #[test]
    fn offline_copies_count_but_are_never_suggested() {
        let e = two_volumes("offline");
        e.report(&Estate::opts()); // both online: hashes stored
        e.unplug("B");
        let r = e.report(&Estate::opts());
        assert!(
            e.reads().iter().all(|p| !p.starts_with(e.loc("B"))),
            "an offline volume is never read"
        );
        let g = group_of(&r, BIG as u64)[0];
        assert_eq!(g.unique_copies, 2, "the offline copy counts");
        assert_eq!(g.available_copies, 1);
        assert_eq!(g.reclaimable_bytes, BIG as u64);
        assert_eq!(g.actionable_bytes, 0, "nothing reachable is redundant");
        let off: Vec<&GroupCopy> = g.copies.iter().filter(|c| !c.available).collect();
        assert_eq!(off.len(), 1);
        assert_eq!(off[0].location_uuid, "vol-B");
        assert_eq!(off[0].suggest, None, "offline copies are never suggested");
        for c in &g.copies {
            if c.suggest == Some(Suggest::Reclaimable) {
                panic!("a lone reachable copy was offered for removal: {g:#?}");
            }
        }
        let loc = r.locations.iter().find(|l| l.uuid == "vol-B").unwrap();
        assert!(!loc.available);
        // A volume whose kind cannot be checked now may be CoW.
        assert!(g.savings_may_be_shared == r.locations.iter().any(|l| l.cow));
    }

    #[test]
    fn offline_rows_without_a_whole_hash_are_probable() {
        // B's copy was sampled (both volumes online at its scan) but never
        // hashed whole; then B was unplugged.
        let e = Estate::new("probable-sample");
        write(&e.loc("A").join("a.bin"), &content(6));
        write(&e.loc("B").join("b.bin"), &content(6));
        e.add("A");
        e.add("B");
        assert!(e.row("B", "b.bin").2.is_some() && e.row("B", "b.bin").3.is_none());
        e.unplug("B");
        let r = e.report(&Estate::opts());
        let g = &r.groups[0];
        assert_eq!(g.unique_copies, 1);
        assert_eq!(g.probable_copies, 1);
        assert_eq!(g.reclaimable_bytes, 0, "a probable copy frees nothing");
        let b = g
            .copies
            .iter()
            .find(|c| c.location_uuid == "vol-B")
            .unwrap();
        assert!(b.probable && !b.available && b.suggest.is_none());
        assert!(e.reads().iter().all(|p| !p.starts_with(e.loc("B"))));
    }

    #[test]
    fn offline_rows_never_sampled_but_same_size_are_probable() {
        // B was indexed alone (unique size → never sampled), then unplugged;
        // A's same-size file arrived later.
        let e = Estate::new("probable-size");
        write(&e.loc("B").join("b.bin"), &content(7));
        // Written long before the scan: not racy, so not sampled alone.
        std::fs::File::options()
            .write(true)
            .open(e.loc("B").join("b.bin"))
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(7200))
            .unwrap();
        e.add("B");
        assert_eq!(e.row("B", "b.bin").2, None);
        e.unplug("B");
        write(&e.loc("A").join("a.bin"), &content(8));
        e.add("A");
        let r = e.report(&IndexReportOptions {
            singles: true,
            ..Estate::opts()
        });
        assert_eq!(r.groups.len(), 1, "{:#?}", r.groups);
        let g = &r.groups[0];
        let b = g
            .copies
            .iter()
            .find(|c| c.location_uuid == "vol-B")
            .unwrap();
        assert!(b.probable && !b.available && b.suggest.is_none());
        let a = g
            .copies
            .iter()
            .find(|c| c.location_uuid == "vol-A")
            .unwrap();
        assert!(!a.probable && a.available);
        assert_eq!(g.hash, Some(blake3::hash(&content(8)).to_hex().to_string()));
        // Possibly backed up: not a single.
        assert!(r.singles.unwrap().iter().all(|s| s.files == 0));
    }

    #[test]
    fn an_offline_volume_at_the_same_mountpoint_never_takes_the_online_hash() {
        // Two backup disks take turns at one mountpoint: B's rows keep
        // their paths while A sits at B's old place. A's file must be
        // hashed for itself only — never written onto B's row.
        let e = Estate::new("same-root");
        write(&e.loc("A").join("same.bin"), &content(11));
        write(&e.loc("B").join("same.bin"), &content(12));
        e.add("A");
        e.add("B");
        e.remount_over("B", "A");
        // B was indexed by an older run that never sampled it.
        e.idx
            .conn
            .execute(
                "UPDATE files SET sample = NULL, full = NULL WHERE location_id = \
                 (SELECT id FROM locations WHERE uuid = 'vol-B')",
                [],
            )
            .unwrap();

        let r = e.report(&Estate::opts());
        assert_eq!(e.reads(), BTreeSet::from([e.loc("A").join("same.bin")]));
        let (_, _, sample, full) = e.row("B", "same.bin");
        assert_eq!(
            (sample, full),
            (None, None),
            "the offline row is never written"
        );
        let want = blake3::hash(&content(11)).as_bytes().to_vec();
        assert_eq!(e.row("A", "same.bin").3.as_deref(), Some(&want[..]));
        let g = &r.groups[0];
        assert_eq!((g.unique_copies, g.probable_copies), (1, 1), "{g:#?}");
        let b = g
            .copies
            .iter()
            .find(|c| c.location_uuid == "vol-B")
            .unwrap();
        assert!(b.probable && !b.available && b.suggest.is_none());
    }

    // ---- changed files --------------------------------------------------

    #[test]
    fn a_file_changed_since_its_row_is_rehashed_and_its_row_updated() {
        let e = two_volumes("changed");
        let first = e.report(&Estate::opts());
        assert_eq!(first.groups.len(), 1);
        let b = e.loc("B").join("copy/dup.bin");
        let old = e.row("B", "copy/dup.bin");
        // Same size, new content and time.
        write(&b, &content(9));
        let f = std::fs::File::options().write(true).open(&b).unwrap();
        f.set_modified(SystemTime::now() - Duration::from_secs(3600))
            .unwrap();
        drop(f);

        let r = e.report(&Estate::opts());
        assert!(e.reads().contains(&b), "the changed file is read again");
        assert!(r.stats.changed >= 1);
        let new = e.row("B", "copy/dup.bin");
        assert_ne!(new.1, old.1, "mtime updated");
        assert_ne!(new.2, old.2, "sample updated");
        assert!(r.groups.is_empty(), "no longer a copy: {:#?}", r.groups);
        assert!(r.stats.full_hashed == 0 || new.3.is_some());
    }

    #[test]
    fn a_file_gone_from_an_online_volume_is_left_out_with_a_warning() {
        let e = two_volumes("gone");
        std::fs::remove_file(e.loc("B").join("copy/dup.bin")).unwrap();
        let r = e.report(&Estate::opts());
        assert_eq!(r.stats.missing, 1);
        assert!(!r.warnings.is_empty());
        // Only A's (hard-linked) copy is left: no group.
        assert!(r.groups.is_empty(), "{:#?}", r.groups);
        // The row stays: pruning is `index add`'s job.
        let _ = e.row("B", "copy/dup.bin");
    }

    // ---- singles --------------------------------------------------------

    #[test]
    fn singles_are_counted_per_location_with_paths_on_request() {
        let e = two_volumes("singles");
        write(&e.loc("B").join("only-b.bin"), &content(10)[..777]);
        e.add("B");
        let r = e.report(&IndexReportOptions {
            singles: true,
            ..Estate::opts()
        });
        let s = r.singles.as_ref().unwrap();
        let a = s.iter().find(|s| s.location_uuid == "vol-A").unwrap();
        // decoy.bin (same ends, other middle) + unique.bin (1000 bytes).
        assert_eq!((a.files, a.bytes), (2, BIG as u64 + 1000));
        assert!(a.paths.is_none(), "paths only on request");
        let b = s.iter().find(|s| s.location_uuid == "vol-B").unwrap();
        assert_eq!((b.files, b.bytes), (1, 777));

        let r = e.report(&IndexReportOptions {
            singles: true,
            singles_paths: true,
            ..Estate::opts()
        });
        let s = r.singles.unwrap();
        let a = s.iter().find(|s| s.location_uuid == "vol-A").unwrap();
        let mut p = a.paths.clone().unwrap();
        p.sort();
        assert_eq!(
            p,
            vec![e.loc("A").join("decoy.bin"), e.loc("A").join("unique.bin")]
        );
        // Without --singles, no section at all.
        assert!(e.report(&Estate::opts()).singles.is_none());
    }

    #[test]
    fn offline_singles_still_count() {
        let e = two_volumes("offline-singles");
        write(&e.loc("B").join("only-b.bin"), &content(10)[..777]);
        e.add("B");
        e.unplug("B");
        let r = e.report(&IndexReportOptions {
            singles: true,
            ..Estate::opts()
        });
        let b = r
            .singles
            .unwrap()
            .into_iter()
            .find(|s| s.location_uuid == "vol-B")
            .unwrap();
        assert!(!b.available);
        assert_eq!((b.files, b.bytes), (1, 777));
    }

    // ---- hash plan ------------------------------------------------------

    fn item(path: &str, rotational: bool, location: usize) -> HashItem {
        HashItem {
            path: PathBuf::from(path),
            size: 1,
            rotational,
            location,
        }
    }

    #[test]
    fn spinning_disks_get_few_readers_in_path_order() {
        let plan = hash_plan(vec![
            item("/hdd/b/2", true, 1),
            item("/ssd/x", false, 0),
            item("/hdd/a/9", true, 1),
            item("/usb/z", true, 2),
            item("/ssd/y", false, 3),
            item("/hdd/a/1", true, 1),
        ]);
        let ssd: Vec<&HashBatch> = plan.iter().filter(|b| b.threads.is_none()).collect();
        assert_eq!(ssd.len(), 1);
        assert_eq!(ssd[0].items.len(), 2);
        let hdd: Vec<&HashBatch> = plan.iter().filter(|b| b.threads.is_some()).collect();
        assert_eq!(hdd.len(), 2, "one batch per spinning location");
        for b in &hdd {
            assert_eq!(b.threads, Some(ROTATIONAL_HASH_THREADS));
            let paths: Vec<&Path> = b.items.iter().map(|i| i.path.as_path()).collect();
            let mut sorted = paths.clone();
            sorted.sort();
            assert_eq!(paths, sorted, "path order");
        }
        let h1 = hdd.iter().find(|b| b.items[0].location == 1).unwrap();
        assert_eq!(h1.items.len(), 3);
        assert!(hash_plan(Vec::new()).is_empty());
    }
}
