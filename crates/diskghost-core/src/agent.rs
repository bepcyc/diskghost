//! `diskghost agent`: the remote side of an `ssh://` location's top tier.
//!
//! `index add ssh://host/path` uploads this very program to the host
//! (see [`crate::remote::ensure_agent`]) and runs `<agent> agent` there over
//! ssh. The agent reads newline-delimited JSON requests on stdin and answers
//! each with one or more JSON frames on stdout, one per line, until EOF.
//! Requests are independent (no state between them), so one ssh session can
//! carry many. stdout carries frames only; diagnostics go to stderr.
//!
//! # Read-only by construction
//!
//! There is no request that writes, renames or removes anything: the four
//! operations below only list, stat and read files. This module names no
//! call that changes a file (a test checks its source), and the program
//! opens no index, cache or config before serving.
//!
//! # Protocol (`"v": 2`)
//!
//! | request | frames |
//! |---|---|
//! | `{"v":2,"op":"hello"}` | `{"v":2,"agent":"diskghost","ver":..,"os":..,"arch":..,"blake3":true}` |
//! | `{"op":"enumerate","root":"/abs","xdev":true}` | `{"f":{"p":<rel>,"s":<size>,"m":<mtime_ns>,"d":<dev>,"i":<ino>,"sv":<inode-namespace>}}`… `{"skip":{"p":<lossy>,"why":..}}`… then `{"end":{"n":<files>,"complete":<bool>,"skipped":<n>}}` |
//! | `{"op":"stat_fs","root":<path>}` | `{"fs":{"root":<canonical>,"id":<hex or null>,"mount":<path or null>,"mount_root":<encoded namespace path or null>,"cow":<bool>,"rotational":<bool>,"inode_space":<inode-namespace>}}` |
//! | `{"op":"hash","paths":[..],"sample":<bool>}` | `{"h":{"p":..,"full":<blake3 hex or null>,"sample":<blake3 hex or null>,"err":<null or msg>}}` per path, then `{"end":{"n":..}}` |
//! | `{"op":"stat","paths":[..]}` | `{"s":{"p":..,"s":<size>,"m":<mtime_ns>,"d":<dev>,"i":<ino>,"dir":<bool>,"file":<bool>,"err":<null or msg>,"kind":"present"|"missing"|"permission"|"error"}}` per path, then `{"end":{"n":..}}` |
//!
//! Any failure of a request is one `{"error":{"code":..,"msg":..}}` frame
//! (`version`, `bad_request`, `unknown_op`, `not_found`); the agent keeps
//! serving. A file that cannot be hashed is an `err` in its own `h` frame —
//! it never aborts the batch.
//!
//! `enumerate` lists regular files like `find ROOT -xdev -type f`: every
//! hard-link name, no symlinks, sizes are logical lengths, and `xdev`
//! (default `true`, as `find -xdev`) keeps it on the root's filesystem; it
//! descends like the local walk. `complete` is `false` when a folder or file
//! could not be read — rows below it must not count as vanished. A name that
//! is not UTF-8 is a `skip` frame (lossy path) instead of an `f` frame.
//!
//! `stat_fs` answers what GNU `stat -f -c %i` (filesystem id, hex) and
//! `stat -c %m` (mountpoint) print, so a remote filesystem is one location
//! whichever tier lists it; `cow` and `rotational` use the same detection
//! as a local volume. `hash` reads spinning disks with few readers in path
//! order, like the local duplicate search.

use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use rayon::prelude::*;
use serde_json::{json, Value};

use crate::index_report::{hash_plan, in_order, HashItem};
use crate::{Options, Progress};

/// Protocol version (`"v"`).
pub const PROTOCOL: u64 = 2;

/// Answer every request line of `input` on `out` until EOF. Only an I/O
/// error on `out` ends it early.
pub fn serve<R: BufRead, W: Write>(input: R, mut out: W) -> io::Result<()> {
    for line in input.split(b'\n') {
        let line = line?;
        let text = String::from_utf8_lossy(&line);
        let text = text.trim();
        if text.is_empty() {
            continue;
        }
        handle(text, &mut out)?;
        out.flush()?;
    }
    Ok(())
}

fn emit(out: &mut dyn Write, v: &Value) -> io::Result<()> {
    serde_json::to_writer(&mut *out, v)?;
    out.write_all(b"\n")
}

fn error(code: &str, msg: impl Into<String>) -> Value {
    json!({"error": {"code": code, "msg": msg.into()}})
}

fn handle(line: &str, out: &mut dyn Write) -> io::Result<()> {
    let req: Value = match serde_json::from_str(line) {
        Ok(v @ Value::Object(_)) => v,
        Ok(_) => return emit(out, &error("bad_request", "a request is a JSON object")),
        Err(e) => return emit(out, &error("bad_request", e.to_string())),
    };
    if let Some(v) = req.get("v") {
        if v.as_u64() != Some(PROTOCOL) {
            return emit(
                out,
                &error(
                    "version",
                    format!("this agent speaks protocol v{PROTOCOL}, not v{v}"),
                ),
            );
        }
    }
    match req.get("op").and_then(Value::as_str) {
        Some("hello") => emit(out, &hello()),
        Some("enumerate") => enumerate(&req, out),
        Some("stat_fs") => stat_fs(&req, out),
        Some("stat") => stat_paths(&req, out),
        Some("hash") => hash(&req, out),
        Some(op) => emit(out, &error("unknown_op", format!("unknown op {op:?}"))),
        None => emit(out, &error("bad_request", "no \"op\"")),
    }
}

fn hello() -> Value {
    json!({
        "v": PROTOCOL,
        "agent": "diskghost",
        "ver": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "blake3": true,
    })
}

fn root_of(req: &Value) -> Result<&str, Value> {
    req.get("root")
        .and_then(Value::as_str)
        .filter(|r| !r.is_empty())
        .ok_or_else(|| error("bad_request", "no \"root\""))
}

fn enumerate(req: &Value, out: &mut dyn Write) -> io::Result<()> {
    let root = match root_of(req) {
        Ok(r) => Path::new(r),
        Err(e) => return emit(out, &e),
    };
    if !root.is_absolute() {
        return emit(out, &error("bad_request", "\"root\" must be absolute"));
    }
    match std::fs::metadata(root) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => return emit(out, &error("not_found", "root is not a folder")),
        Err(e) => return emit(out, &error("not_found", e.to_string())),
    }
    let xdev = req.get("xdev").and_then(Value::as_bool).unwrap_or(true);
    // A non-subvolume filesystem needs no per-file ioctl. Where the root is
    // btrfs (or cannot be classified), each file carries its own tree id:
    // `find -xdev` semantics cannot prove one namespace when btrfs uses a
    // shared anonymous st_dev (`numdevs=1`).
    let root_inode_space = inode_space(root);
    let opts = Options {
        same_file_system: xdev,
        skip_remote: true,
        ..Options::default()
    };
    let progress = Progress::default();
    let (mut n, mut skipped, mut complete) = (0u64, 0u64, true);
    let mut failed: Option<io::Error> = None;
    let _ = crate::walk::walk(root, &opts, &progress, |b| {
        if b.skipped > 0 {
            complete = false;
        }
        if failed.is_some() {
            return;
        }
        for (p, why) in &b.skips {
            skipped += 1;
            if let Err(e) = emit(
                out,
                &json!({"skip": {"p": p.to_string_lossy(), "why": why}}),
            ) {
                failed = Some(e);
                progress.cancel();
                return;
            }
        }
        for (p, listed) in b.names_with_stats() {
            // The walk's own `stat` when it took one (links are not
            // followed here, as `symlink_metadata`): one `stat` per file.
            let st = match listed {
                Some(st) => Ok(st.clone()),
                None => std::fs::symlink_metadata(p).map(|m| crate::index::stat_of(&m)),
            };
            let frame = match (st, p.strip_prefix(root)) {
                (Ok(st), Ok(rel)) => match rel.to_str() {
                    Some(rel) if !rel.is_empty() => {
                        n += 1;
                        let (subvol, subvol_uuid) = if root_inode_space == -1 {
                            (-1, None)
                        } else {
                            inode_identity(p)
                        };
                        json!({"f": {"p": rel, "s": st.size, "m": st.mtime_ns,
                                     "d": st.dev, "i": st.ino, "sv": subvol, "su": subvol_uuid}})
                    }
                    _ => {
                        skipped += 1;
                        json!({"skip": {"p": p.to_string_lossy(), "why": "name is not UTF-8"}})
                    }
                },
                (Err(e), _) => {
                    // Gone or unreadable between listing and stat: not
                    // listed, so nothing below may count as vanished.
                    skipped += 1;
                    complete = false;
                    json!({"skip": {"p": p.to_string_lossy(), "why": e.to_string()}})
                }
                (_, Err(_)) => continue,
            };
            if let Err(e) = emit(out, &frame) {
                failed = Some(e);
                progress.cancel();
                return;
            }
        }
    });
    if let Some(e) = failed {
        return Err(e);
    }
    emit(
        out,
        &json!({"end": {"n": n, "complete": complete, "skipped": skipped}}),
    )
}

/// Stat every absolute path of a `stat` request. Unlike `enumerate`, this
/// does not descend: it is the small evidence probe coordinate repair uses
/// when it must distinguish two possible meanings of one old index row.
fn stat_paths(req: &Value, out: &mut dyn Write) -> io::Result<()> {
    let paths = match req.get("paths").and_then(Value::as_array) {
        Some(paths) => paths,
        None => return emit(out, &error("bad_request", "no \"paths\"")),
    };
    let mut n = 0u64;
    for value in paths {
        let Some(path) = value.as_str() else {
            return emit(
                out,
                &error("bad_request", "every \"paths\" item is a string"),
            );
        };
        if !path.starts_with('/') {
            return emit(
                out,
                &error("bad_request", "every \"paths\" item must be absolute"),
            );
        }
        let frame = match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                let st = crate::index::stat_of(&meta);
                n += 1;
                json!({"s": {"p": path, "s": st.size, "m": st.mtime_ns,
                             "d": st.dev, "i": st.ino, "dir": meta.is_dir(),
                             "file": meta.is_file(), "err": null, "kind": "present"}})
            }
            Err(e) => {
                let kind = match e.kind() {
                    io::ErrorKind::NotFound => "missing",
                    io::ErrorKind::PermissionDenied => "permission",
                    _ => "error",
                };
                json!({"s": {"p": path, "s": null, "m": null,
                             "d": null, "i": null, "dir": null,
                             "err": e.to_string(), "kind": kind}})
            }
        };
        emit(out, &frame)?;
    }
    emit(out, &json!({"end": {"n": n}}))
}

fn stat_fs(req: &Value, out: &mut dyn Write) -> io::Result<()> {
    let root = match root_of(req) {
        Ok(r) => r,
        Err(e) => return emit(out, &e),
    };
    let canon = match std::fs::canonicalize(root) {
        Ok(c) => c,
        Err(e) => return emit(out, &error("not_found", format!("{root}: {e}"))),
    };
    let Some(canon_s) = canon.to_str() else {
        return emit(out, &error("bad_request", "root is not UTF-8"));
    };
    let mount = mount_info(&canon);
    emit(
        out,
        &json!({"fs": {
            "root": canon_s,
            "id": fs_id(&canon),
            "mount": mount.as_ref().and_then(|(m, _)| m.to_str()),
            "mount_root": mount.as_ref().and_then(|(_, r)| r.as_deref()),
            "cow": crate::index::is_cow_fs(&canon),
            "rotational": crate::rotational::is_rotational(&canon),
            "inode_space": inode_space(&canon),
        }}),
    )
}

/// The mountpoint and exposed subtree root covering `path`. Read mountinfo
/// rather than climbing same-device ancestors: a bind mount inside the same
/// filesystem shares the device but is still another mountpoint.
#[cfg(target_os = "linux")]
fn mount_info(path: &Path) -> Option<(PathBuf, Option<String>)> {
    let info = std::fs::read("/proc/self/mountinfo").ok()?;
    // statx reports the mount that path resolution really reaches. Matching
    // its id is exact even when an ancestor overmount leaves a now-hidden
    // child mount with a lexically longer mountpoint in mountinfo.
    // If the kernel cannot tell the mount id (or the table raced it), stay
    // unknown rather than guessing a lexically matching hidden mount.
    let entry = mount_id(path).and_then(|id| crate::mountinfo::by_id(&info, id))?;
    use std::os::unix::ffi::OsStringExt;
    let point = PathBuf::from(std::ffi::OsString::from_vec(entry.point));
    Some((
        point,
        Some(crate::mountinfo::encode_path_bytes(&entry.root)),
    ))
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct KernelStatxTimestamp {
    _tv_sec: i64,
    _tv_nsec: u32,
    _pad: [i32; 1],
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct KernelStatx {
    stx_mask: u32,
    _stx_blksize: u32,
    _stx_attributes: u64,
    _stx_nlink: u32,
    _stx_uid: u32,
    _stx_gid: u32,
    _stx_mode: u16,
    _pad1: [u16; 1],
    _stx_ino: u64,
    _stx_size: u64,
    _stx_blocks: u64,
    _stx_attributes_mask: u64,
    _stx_atime: KernelStatxTimestamp,
    _stx_btime: KernelStatxTimestamp,
    _stx_ctime: KernelStatxTimestamp,
    _stx_mtime: KernelStatxTimestamp,
    _stx_rdev_major: u32,
    _stx_rdev_minor: u32,
    _stx_dev_major: u32,
    _stx_dev_minor: u32,
    stx_mnt_id: u64,
    _stx_dio_mem_align: u32,
    _stx_dio_offset_align: u32,
    _pad3: [u64; 12],
}

#[cfg(target_os = "linux")]
const KERNEL_STATX_BASIC_STATS: u32 = 0x07ff;
#[cfg(target_os = "linux")]
const KERNEL_STATX_MNT_ID: u32 = 0x1000;

#[cfg(target_os = "linux")]
fn mount_id(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut buf = std::mem::MaybeUninit::<KernelStatx>::zeroed();
    let mask = KERNEL_STATX_BASIC_STATS | KERNEL_STATX_MNT_ID;
    // SAFETY: `c` is a valid NUL-terminated path and `buf` is a valid
    // statx-sized output buffer for the kernel syscall.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_statx,
            libc::AT_FDCWD,
            c.as_ptr(),
            0,
            mask,
            buf.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return None;
    }
    // SAFETY: the buffer was zero-initialised before the syscall, and every
    // field of KernelStatx is plain old data.
    let stx = unsafe { buf.assume_init() };
    (stx.stx_mask & KERNEL_STATX_MNT_ID != 0 && stx.stx_mnt_id != 0).then_some(stx.stx_mnt_id)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn mount_info(path: &Path) -> Option<(PathBuf, Option<String>)> {
    use std::os::unix::fs::MetadataExt;
    let dev = std::fs::metadata(path).ok()?.dev();
    let mut top = path.to_path_buf();
    for anc in path.ancestors().skip(1) {
        match std::fs::metadata(anc) {
            Ok(m) if m.dev() == dev => top = anc.to_path_buf(),
            _ => break,
        }
    }
    Some((top, None))
}

#[cfg(not(unix))]
fn mount_info(_path: &Path) -> Option<(PathBuf, Option<String>)> {
    None
}

/// Inode-number namespace evidence of `path`: a positive btrfs tree id,
/// `-1` when the ioctl proves inode numbers are filesystem-wide, or `0`
/// when the host cannot prove either.
fn inode_identity(path: &Path) -> (i64, Option<String>) {
    match crate::btrfs::subvol(path) {
        Ok(sv) => (sv.treeid.min(i64::MAX as u64) as i64, Some(sv.uuid)),
        Err(e) if e.raw_os_error() == Some(libc::ENOTTY) => {
            match crate::index::statfs_magic(path) {
                Some(0x9123_683e) | Some(0xca45_1a4e) => (0, None),
                _ => (-1, None),
            }
        }
        Err(_) => (0, None),
    }
}

fn inode_space(path: &Path) -> i64 {
    match crate::btrfs::subvol(path) {
        Ok(sv) => sv.treeid.min(i64::MAX as u64) as i64,
        Err(e) if e.raw_os_error() == Some(libc::ENOTTY) => {
            // ENOTTY only proves "this exact ioctl was not accepted". On
            // btrfs it can also be an unsupported compat-ioctl path (notably
            // older 32-bit userspace), and bcachefs has subvolume inode
            // namespaces too. Those are unknown, never filesystem-wide.
            match crate::index::statfs_magic(path) {
                Some(0x9123_683e) | Some(0xca45_1a4e) => 0,
                _ => -1,
            }
        }
        Err(_) => 0,
    }
}

/// `statfs.f_fsid` as GNU `stat -f -c %i` prints it: the two 32-bit words,
/// first one high, in lowercase hex. `None` when unknown.
#[cfg(target_os = "linux")]
fn fs_id(path: &Path) -> Option<String> {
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
    // `fsid_t` is two C ints whose fields libc keeps private: read its
    // bytes as two native-endian 32-bit words.
    const _: () = assert!(std::mem::size_of::<libc::fsid_t>() == 8);
    // SAFETY: fsid_t is a plain 8-byte C struct (checked above).
    let words: [u32; 2] = unsafe { std::mem::transmute(st.f_fsid) };
    let id = (u64::from(words[0]) << 32) | u64::from(words[1]);
    (id != 0).then(|| format!("{id:x}"))
}

#[cfg(not(target_os = "linux"))]
fn fs_id(_path: &Path) -> Option<String> {
    None
}

/// One `hash` result.
struct Hashed {
    full: Option<String>,
    sample: Option<String>,
    err: Option<String>,
}

fn hash(req: &Value, out: &mut dyn Write) -> io::Result<()> {
    let Some(paths) = req.get("paths").and_then(Value::as_array) else {
        return emit(out, &error("bad_request", "no \"paths\" array"));
    };
    let Some(paths) = paths
        .iter()
        .map(Value::as_str)
        .collect::<Option<Vec<&str>>>()
    else {
        return emit(out, &error("bad_request", "\"paths\" must be strings"));
    };
    let want_sample = req.get("sample").and_then(Value::as_bool).unwrap_or(false);
    let mut results: HashMap<PathBuf, Hashed> = HashMap::new();
    let mut items = Vec::new();
    // Spinning or not, asked once per device.
    let mut spins: HashMap<u64, (bool, usize)> = HashMap::new();
    for p in &paths {
        let path = PathBuf::from(p);
        if results.contains_key(&path) || items.iter().any(|i: &HashItem| i.path == path) {
            continue;
        }
        match std::fs::symlink_metadata(&path) {
            Ok(m) if m.is_file() => {
                let dev = crate::index::stat_of(&m).dev;
                let next = spins.len();
                let (rotational, location) = *spins
                    .entry(dev)
                    .or_insert_with(|| (crate::rotational::is_rotational(&path), next));
                items.push(HashItem {
                    path,
                    size: m.len(),
                    rotational,
                    location,
                });
            }
            Ok(_) => {
                results.insert(path, failure("not a regular file"));
            }
            Err(e) => {
                results.insert(path, failure(&e.to_string()));
            }
        }
    }
    let one = |it: &HashItem| -> (PathBuf, Hashed) {
        let full = crate::dupes::full_hash_with(&it.path, it.size, !it.rotational);
        let sample = if want_sample && full.is_some() {
            crate::dupes::sample_file(&it.path, it.size).map(|s| s.sample)
        } else {
            None
        };
        let h = match full {
            Some(f) => Hashed {
                full: Some(crate::remote::hex(&f)),
                sample: sample.map(|s| crate::remote::hex(&s)),
                err: None,
            },
            None => failure("cannot be read"),
        };
        (it.path.clone(), h)
    };
    for batch in hash_plan(items) {
        let done: Vec<(PathBuf, Hashed)> = match batch.threads {
            None => batch.items.par_iter().map(one).collect(),
            Some(n) => in_order(n, &batch.items, &one),
        };
        results.extend(done);
    }
    for p in &paths {
        let h = results.get(Path::new(p));
        let frame = match h {
            Some(h) => json!({"h": {"p": p, "full": h.full, "sample": h.sample, "err": h.err}}),
            None => json!({"h": {"p": p, "full": null, "sample": null, "err": "not hashed"}}),
        };
        emit(out, &frame)?;
    }
    emit(out, &json!({"end": {"n": paths.len()}}))
}

fn failure(msg: &str) -> Hashed {
    Hashed {
        full: None,
        sample: None,
        err: Some(msg.to_string()),
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn kernel_statx_layout_matches_the_linux_uapi() {
        assert_eq!(size_of::<KernelStatxTimestamp>(), 16);
        assert_eq!(size_of::<KernelStatx>(), 256);
        assert_eq!(offset_of!(KernelStatx, stx_mask), 0x00);
        assert_eq!(offset_of!(KernelStatx, stx_mnt_id), 0x90);
    }

    #[test]
    fn statx_mount_id_matches_mountinfo_when_the_kernel_reports_one() {
        let Some(id) = mount_id(Path::new("/proc")) else {
            return;
        };
        let info = std::fs::read("/proc/self/mountinfo").unwrap();
        assert!(crate::mountinfo::by_id(&info, id).is_some());
    }
}
