//! Test fixtures shared by the index report, plan and apply tests: a
//! database plus folders that each pretend to be a volume of their own.
//! Tests create and delete files only inside their own temp directory —
//! never anywhere else (owner's hard safety rule).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::Mutex;

use crate::index::{remote_scan_with, scan_with, Index, Probe, ScanSummary, Volume};
use crate::index_report::{report_with, IndexDupesReport, IndexReportOptions};
use crate::remote::{
    ExecOut, RemoteExec, HASH_SCRIPT, LOCATE_SCRIPT, PRINTF_FORMAT, PROBE_SCRIPT, RESOLVE_SCRIPT,
    STAT_SCRIPT, SUBVOL_SCRIPT, UPLOAD_SCRIPT,
};
use crate::{Options, Progress};

// ---- fixtures -------------------------------------------------------

/// A fresh directory owned by this test alone. Tests create and delete
/// files only inside it — never anywhere else (owner's hard safety rule).
pub(crate) fn tmpdir(label: &str) -> PathBuf {
    let mut d = std::env::temp_dir();
    d.push(format!("diskghost-report-{}-{label}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::canonicalize(&d).unwrap()
}

pub(crate) fn write(path: &Path, content: &[u8]) {
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p).unwrap();
    }
    std::fs::write(path, content).unwrap();
}

/// Larger than two samples (2 × 16 KiB), so `index add` stores only the
/// sample and the whole-file hash is the report's job.
pub(crate) const BIG: usize = 40 * 1024;

pub(crate) fn content(tag: u8) -> Vec<u8> {
    (0..BIG).map(|i| (i % 251) as u8 ^ tag).collect()
}

/// Same size and same two ends as `content(tag)`, different middle.
pub(crate) fn same_ends(tag: u8) -> Vec<u8> {
    let mut c = content(tag);
    c[BIG / 2] ^= 0xff;
    c
}

/// A test estate: a database plus folders that each pretend to be a
/// volume of their own (`vol-<name>`), online while the folder exists.
pub(crate) struct Estate {
    pub(crate) dir: PathBuf,
    pub(crate) idx: Index,
    pub(crate) cow: bool,
    pub(crate) rotational: bool,
    pub(crate) reads: Mutex<Vec<PathBuf>>,
    /// Remote hosts (`ssh://h`) that do not answer.
    pub(crate) hosts_down: Mutex<HashSet<String>>,
    /// Locations whose filesystem pretends to hand out new inode numbers
    /// per mount, like exFAT/FAT (`Volume::ino_stable == false`).
    pub(crate) ino_unstable: Mutex<HashSet<String>>,
    /// Locations that pretend to be ZFS datasets (name → dataset), and
    /// what the fake `zfs` answers for them.
    pub(crate) zfs: Mutex<FakeZfs>,
    /// Locations that pretend to be XFS, and what the fake BULKSTAT does.
    pub(crate) xfs: Mutex<FakeXfs>,
}

/// BULKSTAT in memory: every inode under the fake volume as `lstat` sees
/// it now (real inode change times), unless a stale snapshot or an error
/// is set; and whether the process "has" CAP_SYS_ADMIN.
#[derive(Default)]
pub(crate) struct FakeXfs {
    pub(crate) volumes: HashSet<String>,
    pub(crate) cap: bool,
    pub(crate) errno: Option<i32>,
    /// Answer with this (taken earlier by [`Estate::bulkstat_now`]).
    pub(crate) stale: Option<HashMap<u64, crate::xfs::InodeInfo>>,
    pub(crate) calls: usize,
    /// The mount table the scan sees (empty: none below the tree).
    pub(crate) mounts: Vec<crate::walk::MountEntry>,
    /// Locations that pretend to be btrfs: the fake subvolume info (its
    /// generation is the clock in ns) and tree search (inodes whose change
    /// time is after the asked generation) — what transids give for real.
    pub(crate) btrfs: HashSet<String>,
    pub(crate) btrfs_uuid: String,
    pub(crate) btrfs_errno: Option<i32>,
    pub(crate) btrfs_calls: usize,
}

/// Every inode under `root` (and `root` itself), as BULKSTAT would give.
pub(crate) fn inodes_under(root: &Path) -> HashMap<u64, crate::xfs::InodeInfo> {
    let mut out = HashMap::new();
    let mut todo = vec![root.to_path_buf()];
    while let Some(p) = todo.pop() {
        let Ok(m) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        let st = crate::index::stat_of(&m);
        #[cfg(unix)]
        let (ino, mode, nlink) = {
            use std::os::unix::fs::MetadataExt;
            (m.ino(), m.mode(), m.nlink() as u32)
        };
        #[cfg(not(unix))]
        let (ino, mode, nlink) = (0, 0, 1);
        out.insert(
            ino,
            crate::xfs::InodeInfo {
                ino,
                size: m.len(),
                mtime_ns: st.mtime_ns,
                ctime_ns: st.ctime_ns,
                mode,
                nlink,
            },
        );
        if m.is_dir() {
            if let Ok(rd) = std::fs::read_dir(&p) {
                todo.extend(rd.flatten().map(|e| e.path()));
            }
        }
    }
    out
}

/// A `zfs` command in memory: snapshots and guid of each dataset, the
/// output of the next `zfs diff` (or its error), and every call made.
#[derive(Default)]
pub(crate) struct FakeZfs {
    pub(crate) datasets: BTreeMap<String, String>,
    /// dataset → (guid, snapshots as `zfs list -Hp` lines).
    pub(crate) state: BTreeMap<String, (String, String)>,
    pub(crate) diff: Option<Result<String, String>>,
    pub(crate) calls: Vec<Vec<String>>,
    /// Link counts of files inside snapshots (`<mnt>/.zfs/snapshot/…`);
    /// a path not here cannot be read.
    pub(crate) snap_nlink: BTreeMap<PathBuf, u64>,
}

impl Estate {
    pub(crate) fn new(label: &str) -> Estate {
        let dir = tmpdir(label);
        let idx = Index::open(&dir.join("db/index.db")).unwrap();
        Estate {
            dir,
            idx,
            cow: false,
            rotational: false,
            reads: Mutex::new(Vec::new()),
            hosts_down: Mutex::new(HashSet::new()),
            ino_unstable: Mutex::new(HashSet::new()),
            zfs: Mutex::new(FakeZfs::default()),
            xfs: Mutex::new(FakeXfs::default()),
        }
    }

    pub(crate) fn loc(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    pub(crate) fn uuid(name: &str) -> String {
        format!("vol-{name}")
    }

    pub(crate) fn with_probe<T>(&self, f: impl FnOnce(&Probe) -> T) -> T {
        let base = self.dir.clone();
        let unstable = &self.ino_unstable;
        let zfs_state = &self.zfs;
        let xfs_state = &self.xfs;
        let volume = move |p: &Path| -> io::Result<Volume> {
            let rel = p.strip_prefix(&base).map_err(io::Error::other)?;
            let top = rel
                .components()
                .next()
                .ok_or_else(|| io::Error::other("not in a location"))?;
            let name = top.as_os_str().to_str().unwrap().to_string();
            Ok(Volume {
                key: Estate::uuid(&name),
                mount_point: base.join(&name),
                ino_stable: !unstable.lock().unwrap().contains(&name),
                zfs_dataset: zfs_state.lock().unwrap().datasets.get(&name).cloned(),
                fstype: {
                    let x = xfs_state.lock().unwrap();
                    if x.volumes.contains(&name) {
                        "xfs".into()
                    } else if x.btrfs.contains(&name) {
                        "btrfs".into()
                    } else {
                        String::new()
                    }
                },
            })
        };
        // Like the real check: the folder is there *and* holds this
        // very volume (another disk may be mounted at the same place).
        let online = |root: &Path, uuid: &str| {
            root.is_dir()
                && root
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| uuid == Estate::uuid(n))
        };
        let cow = self.cow;
        let cow = move |_: &Path| cow;
        let rot = self.rotational;
        let rotational = move |_: &Path| rot;
        let reads = &self.reads;
        let on_read = move |p: &Path| reads.lock().unwrap().push(p.to_path_buf());
        let down = &self.hosts_down;
        let remote_online =
            move |host: &str,
                  _root: &str,
                  _scan_roots: &[String],
                  _uuid: &str,
                  _transport: &str| { !down.lock().unwrap().contains(host) };
        let zfs = |args: &[String]| -> io::Result<String> {
            let mut z = self.zfs.lock().unwrap();
            z.calls.push(args.to_vec());
            let ds = args.last().cloned().unwrap_or_default();
            match args.first().map(String::as_str) {
                Some("get") => z
                    .state
                    .get(&ds)
                    .map(|(g, _)| format!("{g}\n"))
                    .ok_or_else(|| io::Error::other(format!("no dataset {ds}"))),
                Some("list") => z
                    .state
                    .get(&ds)
                    .map(|(_, l)| l.clone())
                    .ok_or_else(|| io::Error::other(format!("no dataset {ds}"))),
                Some("diff") => match z.diff.clone() {
                    Some(Ok(out)) => Ok(out),
                    Some(Err(e)) => Err(io::Error::other(e)),
                    None => Err(io::Error::other("no diff prepared")),
                },
                _ => Err(io::Error::other("unexpected zfs call")),
            }
        };
        let snap_nlink = |p: &Path| -> io::Result<u64> {
            self.zfs
                .lock()
                .unwrap()
                .snap_nlink
                .get(p)
                .copied()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "not in the snapshot"))
        };
        let cap = || self.xfs.lock().unwrap().cap;
        let bulkstat = |mount: &Path,
                        keep: &dyn Fn(&crate::xfs::InodeInfo) -> bool|
         -> io::Result<HashMap<u64, crate::xfs::InodeInfo>> {
            let mut x = self.xfs.lock().unwrap();
            x.calls += 1;
            if let Some(e) = x.errno {
                return Err(io::Error::from_raw_os_error(e));
            }
            let all = x.stale.clone().unwrap_or_else(|| inodes_under(mount));
            Ok(all.into_iter().filter(|(_, i)| keep(i)).collect())
        };
        let mounts = || self.xfs.lock().unwrap().mounts.clone();
        let btrfs_subvol = |_p: &Path| -> io::Result<crate::btrfs::Subvol> {
            let x = self.xfs.lock().unwrap();
            Ok(crate::btrfs::Subvol {
                treeid: 5,
                uuid: x.btrfs_uuid.clone(),
                generation: crate::index::now_ns(),
            })
        };
        let btrfs_changed =
            |p: &Path, since: u64| -> io::Result<HashMap<u64, crate::xfs::InodeInfo>> {
                let mut x = self.xfs.lock().unwrap();
                x.btrfs_calls += 1;
                if let Some(e) = x.btrfs_errno {
                    return Err(io::Error::from_raw_os_error(e));
                }
                // The kernel stamps ctime from its coarse clock, which can
                // lag the fine clock the fake generation is read from by a
                // tick: a change right after G was read could get a ctime
                // below G. Real transids are a counter and never lag; widen
                // by 20 ms here (over-inclusion only).
                let since = since.saturating_sub(20_000_000);
                Ok(inodes_under(p)
                    .into_iter()
                    .filter(|(_, i)| i.ctime_ns.is_some_and(|c| c > since))
                    .collect())
            };
        let probe = Probe {
            btrfs_subvol: &btrfs_subvol,
            btrfs_changed: &btrfs_changed,
            mounts: &mounts,
            zfs: &zfs,
            snap_nlink: &snap_nlink,
            cap_sys_admin: &cap,
            bulkstat: &bulkstat,
            remote_online: &remote_online,
            volume: &volume,
            online: &online,
            cow: &cow,
            rotational: &rotational,
            on_read: &on_read,
        };
        f(&probe)
    }

    pub(crate) fn add(&self, name: &str) {
        self.add_at(&self.loc(name));
    }

    /// `index add` of any folder inside the estate — a whole fake volume
    /// (`loc(name)`) or a subfolder of one (a scan root below its mount).
    pub(crate) fn add_at(&self, root: &Path) {
        let root = root.to_path_buf();
        std::fs::create_dir_all(&root).unwrap();
        let s = self
            .with_probe(|p| {
                scan_with(
                    &self.idx,
                    &root,
                    &Options::default(),
                    &Progress::default(),
                    p,
                )
            })
            .unwrap();
        assert!(s.complete, "{s:?}");
    }

    /// `index add` of a whole fake volume, returning what the scan did.
    pub(crate) fn scan(&self, name: &str) -> ScanSummary {
        let root = self.loc(name);
        std::fs::create_dir_all(&root).unwrap();
        self.reads.lock().unwrap().clear();
        self.with_probe(|p| {
            scan_with(
                &self.idx,
                &root,
                &Options::default(),
                &Progress::default(),
                p,
            )
        })
        .unwrap()
    }

    /// `index add ssh://…` through a fake host.
    pub(crate) fn add_remote(&self, url: &str, host: &FakeHost) -> io::Result<ScanSummary> {
        remote_scan_with(
            &self.idx,
            url,
            host,
            crate::remote::AgentMode::Never,
            None,
            &Progress::default(),
        )
    }

    /// `index add ssh://…` through `x`, with the agent tier offered `bin`.
    pub(crate) fn add_remote_via(
        &self,
        url: &str,
        x: &dyn crate::remote::RemoteExec,
        mode: crate::remote::AgentMode,
        bin: Option<&crate::remote::AgentBinary>,
    ) -> io::Result<ScanSummary> {
        remote_scan_with(&self.idx, url, x, mode, bin, &Progress::default())
    }

    pub(crate) fn report(&self, opts: &IndexReportOptions) -> IndexDupesReport {
        self.reads.lock().unwrap().clear();
        self.with_probe(|p| report_with(&self.idx, opts, &Progress::default(), p))
            .unwrap()
    }

    pub(crate) fn reads(&self) -> BTreeSet<PathBuf> {
        self.reads.lock().unwrap().iter().cloned().collect()
    }

    /// Pretend a location's disk was unplugged: its last known root no
    /// longer exists. Only the index row changes — no file is touched.
    pub(crate) fn unplug(&self, name: &str) {
        let gone = self.dir.join(format!("unplugged-{name}"));
        assert!(!gone.exists());
        let n = self
            .idx
            .conn
            .execute(
                "UPDATE locations SET root = ?2 WHERE uuid = ?1",
                rusqlite::params![Estate::uuid(name), gone.to_str().unwrap()],
            )
            .unwrap();
        assert_eq!(n, 1);
    }

    /// Another disk now sits where `name` was mounted: its last known
    /// root is `other`'s folder (index rows only; no file is touched).
    pub(crate) fn remount_over(&self, name: &str, other: &str) {
        let n = self
            .idx
            .conn
            .execute(
                "UPDATE locations SET root = ?2 WHERE uuid = ?1",
                rusqlite::params![Estate::uuid(name), self.loc(other).to_str().unwrap()],
            )
            .unwrap();
        assert_eq!(n, 1);
    }

    /// (size, mtime_ns, sample, full) of the row of `name`/`rel`.
    pub(crate) fn row(
        &self,
        name: &str,
        rel: &str,
    ) -> (i64, i64, Option<Vec<u8>>, Option<Vec<u8>>) {
        self.idx
            .conn
            .query_row(
                "SELECT f.size, f.mtime_ns, f.sample, f.full FROM files f \
                 JOIN locations l ON l.id = f.location_id \
                 WHERE l.uuid = ?1 AND f.path = ?2",
                rusqlite::params![Estate::uuid(name), rel],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap()
    }

    pub(crate) fn opts() -> IndexReportOptions {
        IndexReportOptions {
            min_size: 1,
            ..IndexReportOptions::default()
        }
    }
}

impl Drop for Estate {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

// ---- a fake remote host ---------------------------------------------

/// One file on a [`FakeHost`].
#[derive(Debug, Clone)]
pub(crate) struct FakeFile {
    pub(crate) content: Vec<u8>,
    pub(crate) mtime_ns: u64,
    pub(crate) ino: u64,
    /// The hash tool cannot read it.
    pub(crate) unreadable: bool,
}

/// A remote host in memory: answers exactly the commands `remote` sends
/// (it recognises their scripts) and records every argv. Nothing here
/// touches a real file or network.
pub(crate) struct FakeHost {
    pub(crate) os: String,
    pub(crate) tools: Vec<&'static str>,
    pub(crate) printf: bool,
    /// Whether fake `find -printf` prints GNU's fixed-width `%T@` fraction.
    /// Android toybox accepts `-printf` but prints nanoseconds unpadded.
    pub(crate) printf_time_exact: bool,
    /// Whether fake `find -printf` supports `%D`.
    pub(crate) printf_dev: bool,
    /// `gnu`, `bsd` or `none`.
    pub(crate) stat: &'static str,
    pub(crate) home: String,
    pub(crate) fsid: Option<String>,
    pub(crate) fstype: Option<String>,
    /// Mountpoint of the filesystem holding every folder; `None`: neither
    /// `stat -c %m` nor `df -P` tells it.
    pub(crate) mount: Option<String>,
    /// Test-only override of what GNU `stat -c %m` prints. On an unmounted
    /// btrfs subvolume GNU stat reports the st_dev boundary, not the real
    /// mount; mountinfo still carries the real mount in `mount`.
    pub(crate) gnu_stat_mount: Option<String>,
    /// Longest-prefix st_dev overrides, for a btrfs subvolume boundary that
    /// changes device numbers without a mountinfo entry.
    pub(crate) dev_overrides: BTreeMap<String, u64>,
    /// Longest-prefix statfs filesystem-id overrides of the same kind:
    /// btrfs can give an unmounted subvolume its own f_fsid while mountinfo
    /// still names only the enclosing mount.
    pub(crate) fsid_overrides: BTreeMap<String, String>,
    /// Longest-prefix btrfs subvolume/tree ids. `5` is the fixture default
    /// for a btrfs path without an override.
    pub(crate) subvol_overrides: BTreeMap<String, u64>,
    /// Nested mountpoints: mountpoint → (fsid, fstype, exposed root). They let a test
    /// model the boundary `find -xdev` obeys without touching a real mount.
    pub(crate) nested_mounts: Mutex<BTreeMap<String, (String, String, String)>>,
    pub(crate) mountinfo: AtomicBool,
    /// Exact raw bytes to emit as the mountinfo root field instead of the
    /// model's UTF-8 exposed root. This can represent non-UTF8 Linux paths.
    pub(crate) mountinfo_root_bytes: Mutex<Option<Vec<u8>>>,
    pub(crate) files: Mutex<BTreeMap<String, FakeFile>>,
    pub(crate) dirs: Mutex<BTreeSet<String>>,
    pub(crate) down: AtomicBool,
    /// Exit code of `find` (non-zero: some folder could not be read).
    pub(crate) find_code: AtomicI32,
    /// Absolute paths whose type cannot even be probed (for example behind
    /// a parent directory without search permission). Shell evidence for
    /// them is unknown, never absence.
    pub(crate) unprobeable: Mutex<BTreeSet<String>>,
    pub(crate) calls: Mutex<Vec<Vec<String>>>,
    next_ino: Mutex<u64>,
    /// `uname -m`; `None`: the probe prints no `arch` line (so the agent
    /// tier is never tried — the pre-M5 behaviour).
    pub(crate) arch: Option<String>,
    /// sshd refuses to run commands (an SFTP-only account): every exec
    /// ends with ssh's exit 255.
    pub(crate) no_shell: AtomicBool,
    /// The upload script fails (disk full, `noexec` home, …).
    pub(crate) upload_fail: AtomicBool,
    /// Files the upload wrote, by absolute path (only ever under
    /// `$HOME/.cache/diskghost/`).
    pub(crate) cache: Mutex<BTreeMap<String, Vec<u8>>>,
    /// What an uploaded agent answers `hello`; `None` = a matching agent
    /// of this build's version.
    pub(crate) hello: Mutex<Option<String>>,
    /// stdin of every `exec_stdin`, in call order.
    pub(crate) inputs: Mutex<Vec<Vec<u8>>>,
}

impl FakeHost {
    /// GNU/Linux with every tool.
    pub(crate) fn linux() -> FakeHost {
        FakeHost {
            os: "Linux".into(),
            tools: vec!["b3sum", "md5sum", "sha1sum", "find", "stat"],
            printf: true,
            printf_time_exact: true,
            printf_dev: true,
            stat: "gnu",
            home: "/home/u".into(),
            fsid: Some("a1b2c3d4".into()),
            fstype: Some("ext2/ext3".into()),
            mount: Some("/".into()),
            gnu_stat_mount: None,
            dev_overrides: BTreeMap::new(),
            fsid_overrides: BTreeMap::new(),
            subvol_overrides: BTreeMap::new(),
            nested_mounts: Mutex::new(BTreeMap::new()),
            mountinfo: AtomicBool::new(true),
            mountinfo_root_bytes: Mutex::new(None),
            files: Mutex::new(BTreeMap::new()),
            dirs: Mutex::new(["/".to_string(), "/home".into(), "/home/u".into()].into()),
            down: AtomicBool::new(false),
            find_code: AtomicI32::new(0),
            unprobeable: Mutex::new(BTreeSet::new()),
            calls: Mutex::new(Vec::new()),
            next_ino: Mutex::new(1000),
            arch: None,
            no_shell: AtomicBool::new(false),
            upload_fail: AtomicBool::new(false),
            cache: Mutex::new(BTreeMap::new()),
            hello: Mutex::new(None),
            inputs: Mutex::new(Vec::new()),
        }
    }

    /// FreeBSD-like: no `find -printf`, BSD `stat`, no b3sum.
    pub(crate) fn bsd() -> FakeHost {
        FakeHost {
            os: "FreeBSD".into(),
            tools: vec!["md5sum", "sha1sum", "find", "stat"],
            printf: false,
            stat: "bsd",
            fsid: None,
            fstype: None,
            ..FakeHost::linux()
        }
    }

    /// The mountpoint the host reports (`None`: it tells none).
    pub(crate) fn with_mount(mut self, mount: Option<&str>) -> FakeHost {
        self.mount = mount.map(str::to_string);
        self
    }

    /// Model GNU `stat -c %m` reporting a btrfs st_dev boundary instead of
    /// the real mountpoint.
    pub(crate) fn with_gnu_stat_mount_for_test(mut self, mount: &str) -> FakeHost {
        self.gnu_stat_mount = Some(mount.to_string());
        self
    }

    /// Model a device-number boundary under `path` without a mountpoint
    /// (a btrfs subvolume). The longest matching prefix wins.
    pub(crate) fn with_dev_under_for_test(mut self, path: &str, dev: u64) -> FakeHost {
        self.dev_overrides.insert(path.to_string(), dev);
        self
    }

    /// Model a btrfs subvolume whose statfs filesystem id changes below
    /// `path` without becoming a mountinfo mountpoint.
    pub(crate) fn with_fsid_under_for_test(mut self, path: &str, fsid: &str) -> FakeHost {
        self.fsid_overrides
            .insert(path.to_string(), fsid.to_string());
        self
    }

    /// Add a nested filesystem boundary at `mount` with its own fsid.
    pub(crate) fn with_nested_mount(self, mount: &str, fsid: &str) -> FakeHost {
        self.nested_mounts.lock().unwrap().insert(
            mount.to_string(),
            (fsid.to_string(), "tmpfs".to_string(), "/".to_string()),
        );
        self
    }

    /// Add a mountpoint exposing `exposed_root` of the same filesystem id,
    /// as a bind mount does. This is test-only because production never
    /// assumes mountpoints are interchangeable.
    pub(crate) fn with_nested_mount_same_fsid_for_test(
        self,
        mount: &str,
        exposed_root: &str,
    ) -> FakeHost {
        let fsid = self.fsid.clone().unwrap_or_else(|| "a1b2c3d4".into());
        self.nested_mounts.lock().unwrap().insert(
            mount.to_string(),
            (fsid, "tmpfs".into(), exposed_root.to_string()),
        );
        self
    }

    /// Give paths below `prefix` a btrfs subvolume/tree id.
    pub(crate) fn with_subvol_for_test(mut self, prefix: &str, treeid: u64) -> FakeHost {
        self.subvol_overrides.insert(prefix.to_string(), treeid);
        self
    }

    /// Rebind `mount` so the same mountpoint now exposes another subtree.
    /// This is the exact host change coverage must not miss.
    pub(crate) fn rebind_same_fsid_mount_for_test(&self, mount: &str, exposed_root: &str) {
        let mut mounts = self.nested_mounts.lock().unwrap();
        let Some((_, _, root)) = mounts.get_mut(mount) else {
            panic!("no nested mount at {mount}")
        };
        *root = exposed_root.to_string();
    }

    pub(crate) fn without_mountinfo_for_test(self) -> FakeHost {
        self.mountinfo.store(false, Ordering::SeqCst);
        self
    }

    /// Change the raw root bytes mountinfo reports for the current mount.
    /// The byte string is already in mountinfo wire form (octal escaping is
    /// the caller's responsibility), so tests can use raw non-UTF8 bytes.
    pub(crate) fn set_mountinfo_root_bytes_for_test(&self, root: &[u8]) {
        *self.mountinfo_root_bytes.lock().unwrap() = Some(root.to_vec());
    }

    /// The `stat` dialect: `gnu`, `bsd` or `none`.
    pub(crate) fn with_stat(mut self, stat: &'static str) -> FakeHost {
        self.stat = stat;
        self
    }

    /// `uname -m` answers `arch`.
    pub(crate) fn with_arch(mut self, arch: &str) -> FakeHost {
        self.arch = Some(arch.to_string());
        self
    }

    /// The agent's directory on this host.
    pub(crate) fn agent_dir(&self) -> String {
        format!("{}/.cache/diskghost", self.home)
    }

    pub(crate) fn with_tools(mut self, tools: &[&'static str]) -> FakeHost {
        self.tools = tools.to_vec();
        self
    }

    /// Put a file at `abs` (its folders appear too); returns its inode.
    pub(crate) fn put(&self, abs: &str, content: &[u8], mtime_ns: u64) -> u64 {
        let ino = {
            let mut n = self.next_ino.lock().unwrap();
            *n += 1;
            *n
        };
        self.put_ino(abs, content, mtime_ns, ino);
        ino
    }

    pub(crate) fn put_ino(&self, abs: &str, content: &[u8], mtime_ns: u64, ino: u64) {
        let mut dirs = self.dirs.lock().unwrap();
        let mut d = Path::new(abs).parent();
        while let Some(p) = d {
            dirs.insert(p.to_str().unwrap().to_string());
            d = p.parent();
        }
        self.files.lock().unwrap().insert(
            abs.to_string(),
            FakeFile {
                content: content.to_vec(),
                mtime_ns,
                ino,
                unreadable: false,
            },
        );
    }

    /// Make shell stat/type probing fail for `abs` without removing the
    /// fixture occupant, modelling a parent that cannot be searched.
    pub(crate) fn set_unprobeable(&self, abs: &str) {
        self.unprobeable.lock().unwrap().insert(abs.to_string());
    }

    pub(crate) fn remove(&self, abs: &str) {
        self.files.lock().unwrap().remove(abs);
    }

    pub(crate) fn set_unreadable(&self, abs: &str) {
        self.files.lock().unwrap().get_mut(abs).unwrap().unreadable = true;
    }

    pub(crate) fn calls(&self) -> Vec<Vec<String>> {
        self.calls.lock().unwrap().clone()
    }

    /// Calls whose argv starts with `head` (`["sh", "-c", SCRIPT]` …).
    pub(crate) fn count(&self, pred: impl Fn(&[String]) -> bool) -> usize {
        self.calls().iter().filter(|c| pred(c)).count()
    }

    /// The digest `tool` prints for `content` (real BLAKE3 for b3sum; for
    /// md5sum / sha1sum a stand-in of the right length — only equality
    /// matters to the index).
    pub(crate) fn digest(tool: &str, content: &[u8]) -> Vec<u8> {
        match tool {
            "b3sum" => blake3::hash(content).as_bytes().to_vec(),
            "md5sum" => md5::compute(content).0.to_vec(),
            "sha1sum" => {
                use sha1::Digest;
                sha1::Sha1::digest(content).to_vec()
            }
            _ => panic!("no such tool {tool}"),
        }
    }

    fn resolve(&self, p: &str) -> String {
        let joined = if p == "." {
            self.home.clone()
        } else if p.starts_with('/') {
            p.to_string()
        } else {
            format!("{}/{p}", self.home)
        };
        let mut out = String::new();
        for c in joined.split('/').filter(|c| !c.is_empty() && *c != ".") {
            out.push('/');
            out.push_str(c);
        }
        if out.is_empty() {
            "/".into()
        } else {
            out
        }
    }

    /// The filesystem (fsid, mountpoint, fstype, exposed subtree root)
    /// holding a canonical path: the longest recorded mountpoint that contains it.
    fn filesystem_at(
        &self,
        path: &str,
    ) -> (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    ) {
        fn within(path: &str, root: &str) -> bool {
            root == "/" || path == root || path.starts_with(&format!("{root}/"))
        }
        // The host's default filesystem id applies even when its mountpoint
        // is unknown or not a prefix of the resolved folder (both are real
        // resolution outcomes); nested entries override it below their
        // mountpoint. The mountpoint itself is reported only when it
        // contains the path, exactly as `resolve_root` filters it.
        let base_mount = self.mount.as_ref().filter(|m| within(path, m)).cloned();
        let base_len = base_mount.as_ref().map_or(0, String::len);
        let mut best = (
            self.fsid.clone(),
            base_mount,
            self.fstype.clone(),
            Some("/".to_string()),
            base_len,
        );
        for (mount, (fsid, fstype, exposed_root)) in self.nested_mounts.lock().unwrap().iter() {
            if within(path, mount) && mount.len() > best.4 {
                best = (
                    Some(fsid.clone()),
                    Some(mount.clone()),
                    Some(fstype.clone()),
                    Some(exposed_root.clone()),
                    mount.len(),
                );
            }
        }
        if let Some((_, fsid)) = self
            .fsid_overrides
            .iter()
            .rev()
            .find(|(root, _)| crate::remote::is_under(path, root))
        {
            best.0 = Some(fsid.clone());
        }
        (best.0, best.1, best.2, best.3)
    }

    /// The btrfs tree id holding `path`, `-1` outside a subvolume
    /// filesystem. Real btrfs exposes this through an unprivileged ioctl;
    /// the fixture makes it explicit so tests cannot accidentally treat two
    /// subtree namespaces as one inode namespace.
    fn subvol_at(&self, path: &str) -> i64 {
        if self.filesystem_at(path).2.as_deref() != Some("btrfs") {
            return -1;
        }
        self.subvol_overrides
            .iter()
            .rev()
            .find(|(root, _)| crate::remote::is_under(path, root))
            .map_or(5, |(_, id)| *id)
            .min(i64::MAX as u64) as i64
    }

    /// A stable st_dev-like number for the filesystem id. A bind of one
    /// filesystem keeps the same device, as Linux does; different ids get
    /// different numbers in this fixture.
    fn dev_of(fsid: &Option<String>) -> u64 {
        let id = fsid.as_deref().unwrap_or("unknown");
        let mut h = 0xcbf29ce484222325u64;
        for b in id.bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x100000001b3);
        }
        (h & 0xffff) + 1
    }

    fn dev_at(&self, path: &str) -> u64 {
        if let Some((_, dev)) = self
            .dev_overrides
            .iter()
            .rev()
            .find(|(root, _)| crate::remote::is_under(path, root))
        {
            return *dev;
        }
        Self::dev_of(&self.filesystem_at(path).0)
    }

    fn under<'f>(
        files: &'f BTreeMap<String, FakeFile>,
        root: &'f str,
    ) -> impl Iterator<Item = (&'f String, &'f FakeFile)> {
        files
            .iter()
            .filter(move |(p, _)| root == "/" || p.starts_with(&format!("{root}/")))
    }
}

fn ok(stdout: Vec<u8>) -> io::Result<ExecOut> {
    Ok(ExecOut {
        stdout,
        stderr: Vec::new(),
        code: 0,
    })
}

fn fail(code: i32, msg: &str) -> io::Result<ExecOut> {
    Ok(ExecOut {
        stdout: Vec::new(),
        stderr: msg.as_bytes().to_vec(),
        code,
    })
}

impl RemoteExec for FakeHost {
    fn exec(&self, argv: &[&str]) -> io::Result<ExecOut> {
        self.calls
            .lock()
            .unwrap()
            .push(argv.iter().map(|s| s.to_string()).collect());
        if self.down.load(Ordering::SeqCst) {
            return fail(255, "ssh: connect to host fake port 22: Connection refused");
        }
        if self.no_shell.load(Ordering::SeqCst) {
            return fail(255, "exec request failed on channel 0");
        }
        let has = |t: &str| self.tools.contains(&t);
        match argv {
            ["sh", "-c", s, "sh", name] if *s == LOCATE_SCRIPT => {
                let path = format!("{}/{name}", self.agent_dir());
                let have = self.cache.lock().unwrap().contains_key(&path);
                ok(format!("{} {path}\n", if have { "have" } else { "need" }).into_bytes())
            }
            ["sh", "-c", s] if *s == PROBE_SCRIPT => {
                let mut o = format!("os {}\n", self.os);
                if let Some(a) = &self.arch {
                    o += &format!("arch {a}\n");
                }
                for t in ["b3sum", "md5sum", "sha1sum", "find", "stat"] {
                    o += &format!("tool {t} {}\n", if has(t) { "yes" } else { "no" });
                }
                let printf_exact = self.printf && self.printf_time_exact;
                o += &format!("printf {}\n", if printf_exact { "yes" } else { "no" });
                o += &format!(
                    "printf_dev {}\n",
                    if printf_exact && self.printf_dev {
                        "yes"
                    } else {
                        "no"
                    }
                );
                o += &format!("stat {}\n", self.stat);
                ok(o.into_bytes())
            }
            ["sh", "-c", s, "sh", paths @ ..] if *s == SUBVOL_SCRIPT => {
                let mut out = Vec::new();
                for path in paths {
                    let root = self.resolve(path);
                    let v = self.subvol_at(&root);
                    if v > 0 {
                        out.extend(format!("{v}:{v:032x}").as_bytes());
                    } else {
                        out.extend(v.to_string().as_bytes());
                    }
                    out.push(0);
                }
                ok(out)
            }
            ["sh", "-c", s, "sh", path, flavor] if *s == RESOLVE_SCRIPT => {
                let root = self.resolve(path);
                if !self.dirs.lock().unwrap().contains(&root) {
                    return fail(3, "sh: cd: can't cd to it");
                }
                let (fsid, mountpoint, fstype, mount_root) = self.filesystem_at(&root);
                let fs = match (*flavor, &fsid) {
                    ("gnu", Some(id)) => match &fstype {
                        Some(t) => format!("{id} {t}"),
                        None => id.to_string(),
                    },
                    ("bsd", _) => "66".to_string(),
                    _ => String::new(),
                };
                // GNU `stat -c %m`; otherwise the last line of `df -P`.
                let reported_mountpoint = self.gnu_stat_mount.as_ref().or(mountpoint.as_ref());
                let mount = match (*flavor, &reported_mountpoint) {
                    ("gnu", Some(m)) => format!("mount {m}"),
                    (_, Some(m)) => format!("df /dev/fake0 1000 500 500 50% {m}"),
                    (_, None) => "df ".to_string(),
                };
                let mut answer = Vec::new();
                answer.extend(root.as_bytes());
                answer.push(0);
                answer.extend(fs.as_bytes());
                answer.push(0);
                answer.extend(mount.as_bytes());
                answer.push(0);
                answer.extend(b"mountinfo");
                answer.push(0);
                if self.mountinfo.load(Ordering::SeqCst) {
                    if let (Some(point), Some(exposed)) = (&mountpoint, &mount_root) {
                        fn esc(s: &str) -> String {
                            s.replace('\\', "\\134").replace(' ', "\\040")
                        }
                        answer.extend(b"1 0 0:1 ");
                        if let Some(raw) = self.mountinfo_root_bytes.lock().unwrap().as_ref() {
                            answer.extend(raw);
                        } else {
                            answer.extend(esc(exposed).as_bytes());
                        }
                        answer.extend(format!(" {} rw - tmpfs tmpfs rw\n", esc(point)).as_bytes());
                    }
                }
                ok(answer)
            }
            ["find", root, "-xdev", "-type", "f", "-printf", fmt] => {
                if !self.printf {
                    return fail(1, "find: -printf: unknown primary or operator");
                }
                assert!(*fmt == PRINTF_FORMAT || *fmt == crate::remote::PRINTF_DEV_FORMAT);
                let files = self.files.lock().unwrap();
                let mut o = Vec::new();
                let root_fs = self.filesystem_at(root).1;
                for (p, f) in FakeHost::under(&files, root)
                    .filter(|(p, _)| self.filesystem_at(p).1 == root_fs)
                {
                    let (s, ns) = (f.mtime_ns / 1_000_000_000, f.mtime_ns % 1_000_000_000);
                    let dev = self.dev_at(p);
                    if self.printf_dev {
                        o.extend(
                            format!("{}\t{s}.{ns:09}0\t{}\t{dev}\t{p}", f.content.len(), f.ino)
                                .as_bytes(),
                        );
                    } else {
                        o.extend(
                            format!("{}\t{s}.{ns:09}0\t{}\t{p}", f.content.len(), f.ino).as_bytes(),
                        );
                    }
                    o.push(0);
                }
                Ok(ExecOut {
                    stdout: o,
                    stderr: Vec::new(),
                    code: self.find_code.load(Ordering::SeqCst),
                })
            }
            ["find", root, "-xdev", "-type", "f", "-print0"] => {
                let files = self.files.lock().unwrap();
                let mut o = Vec::new();
                let root_fs = self.filesystem_at(root).1;
                for (p, _) in FakeHost::under(&files, root)
                    .filter(|(p, _)| self.filesystem_at(p).1 == root_fs)
                {
                    o.extend(p.as_bytes());
                    o.push(0);
                }
                Ok(ExecOut {
                    stdout: o,
                    stderr: Vec::new(),
                    code: self.find_code.load(Ordering::SeqCst),
                })
            }
            ["sh", "-c", s, "sh", flavor, paths @ ..] if *s == STAT_SCRIPT => {
                let files = self.files.lock().unwrap();
                let mut o = Vec::new();
                for p in paths {
                    if self.unprobeable.lock().unwrap().contains(*p) {
                        o.push(0);
                        continue;
                    }
                    if let Some(f) = files.get(*p) {
                        if *flavor == "find" && self.printf {
                            let (secs, ns) =
                                (f.mtime_ns / 1_000_000_000, f.mtime_ns % 1_000_000_000);
                            o.extend(
                                format!("{} {secs}.{ns:09}0 0 {} 1", f.content.len(), f.ino)
                                    .as_bytes(),
                            );
                        } else if *flavor == self.stat && self.stat != "none" {
                            o.extend(
                                format!(
                                    "{} {} {} {} 1",
                                    f.content.len(),
                                    f.mtime_ns / 1_000_000_000,
                                    self.dev_at(p),
                                    f.ino
                                )
                                .as_bytes(),
                            );
                        } else {
                            o.extend(b"0 0 0 0 1");
                        }
                    } else if self.dirs.lock().unwrap().contains(*p) {
                        o.extend(format!("0 0 {} 0 2", self.dev_at(p)).as_bytes());
                    }
                    o.push(0);
                }
                ok(o)
            }
            ["sh", "-c", s, "sh", tool, paths @ ..] if *s == HASH_SCRIPT => {
                let files = self.files.lock().unwrap();
                let mut o = Vec::new();
                for p in paths {
                    match files.get(*p) {
                        Some(f) if has(tool) && !f.unreadable => o.extend(
                            format!(
                                "{}  -",
                                crate::remote::hex(&FakeHost::digest(tool, &f.content))
                            )
                            .as_bytes(),
                        ),
                        _ => {}
                    }
                    o.push(0);
                }
                ok(o)
            }
            ["test", "-d", root] => {
                if self.dirs.lock().unwrap().contains(*root) {
                    ok(Vec::new())
                } else {
                    fail(1, "")
                }
            }
            _ => fail(127, "fake host: unknown command"),
        }
    }

    fn exec_stdin(&self, argv: &[&str], input: &[u8]) -> io::Result<ExecOut> {
        self.calls
            .lock()
            .unwrap()
            .push(argv.iter().map(|s| s.to_string()).collect());
        self.inputs.lock().unwrap().push(input.to_vec());
        if self.down.load(Ordering::SeqCst) {
            return fail(255, "ssh: connect to host fake port 22: Connection refused");
        }
        if self.no_shell.load(Ordering::SeqCst) {
            return fail(255, "exec request failed on channel 0");
        }
        match argv {
            ["sh", "-c", s, "sh", name, len] if *s == UPLOAD_SCRIPT => {
                if self.upload_fail.load(Ordering::SeqCst) {
                    return fail(1, "cat: write error: No space left on device");
                }
                if len.parse::<usize>().ok() != Some(input.len()) {
                    return fail(4, "short upload");
                }
                let path = format!("{}/{name}", self.agent_dir());
                self.cache
                    .lock()
                    .unwrap()
                    .entry(path.clone())
                    .or_insert_with(|| input.to_vec());
                ok(format!("{path}\n").into_bytes())
            }
            [path, "agent"] if self.cache.lock().unwrap().contains_key(*path) => {
                let hello = self.hello.lock().unwrap().clone().unwrap_or_else(|| {
                    serde_json::json!({
                        "v": crate::agent::PROTOCOL, "agent": "diskghost", "ver": env!("CARGO_PKG_VERSION"),
                        "os": "linux", "arch": "x86_64", "blake3": true
                    })
                    .to_string()
                });
                let mut o = String::new();
                for line in String::from_utf8_lossy(input).lines() {
                    let v: serde_json::Value = serde_json::from_str(line).unwrap_or_default();
                    if v["op"] == "hello" {
                        o += &hello;
                    } else if v["op"] == "stat_fs" {
                        let root = self.resolve(v["root"].as_str().unwrap_or("/"));
                        if !self.dirs.lock().unwrap().contains(&root) {
                            o += r#"{"error":{"code":"not_found","msg":"no such root"}}"#;
                        } else {
                            let (fsid, mountpoint, fstype, exposed) = self.filesystem_at(&root);
                            let cow = fstype.as_deref().is_some_and(|t| {
                                matches!(
                                    t,
                                    "btrfs" | "zfs" | "xfs" | "bcachefs" | "overlayfs" | "overlay"
                                )
                            });
                            let mount_root = exposed
                                .as_deref()
                                .map(|r| crate::mountinfo::encode_path_bytes(r.as_bytes()));
                            o += &serde_json::json!({"fs": {
                                "root": root,
                                "id": fsid,
                                "mount": mountpoint,
                                "mount_root": mount_root,
                                "cow": cow,
                                "rotational": false,
                                "inode_space": self.subvol_at(&root),
                            }})
                            .to_string();
                        }
                    } else if v["op"] == "stat" {
                        let mut n = 0u64;
                        for value in v["paths"].as_array().cloned().unwrap_or_default() {
                            let Some(raw) = value.as_str() else {
                                continue;
                            };
                            let path = self.resolve(raw);
                            let files = self.files.lock().unwrap();
                            if let Some(f) = files.get(&path) {
                                n += 1;
                                o += &serde_json::json!({"s": {
                                    "p": raw,
                                    "s": f.content.len(),
                                    "m": f.mtime_ns,
                                    "d": self.dev_at(&path),
                                    "i": f.ino,
                                    "dir": false,
                                    "file": true,
                                    "err": null,
                                    "kind": "present",
                                }})
                                .to_string();
                            } else if self.dirs.lock().unwrap().contains(&path) {
                                n += 1;
                                o += &serde_json::json!({"s": {
                                    "p": raw,
                                    "s": 0,
                                    "m": 0,
                                    "d": self.dev_at(&path),
                                    "i": 0,
                                    "dir": true,
                                    "file": false,
                                    "err": null,
                                    "kind": "present",
                                }})
                                .to_string();
                            } else {
                                o += &serde_json::json!({"s": {
                                    "p": raw,
                                    "s": null,
                                    "m": null,
                                    "d": null,
                                    "i": null,
                                    "dir": null,
                                    "err": "no such file",
                                    "kind": "missing",
                                }})
                                .to_string();
                            }
                            o.push('\n');
                        }
                        o += &serde_json::json!({"end": {"n": n}}).to_string();
                    } else {
                        o += r#"{"error":{"code":"unknown_op","msg":"fake agent"}}"#;
                    }
                    o.push('\n');
                }
                ok(o.into_bytes())
            }
            _ => fail(127, "fake host: no such program"),
        }
    }
}
