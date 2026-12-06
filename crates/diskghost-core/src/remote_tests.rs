//! Tests of remote (ssh) locations. No real ssh anywhere: [`FakeHost`]
//! answers the commands in memory, and [`LocalExec`] runs the very same
//! read-only commands on this machine, inside the test's own temp directory
//! only — never anywhere else (owner's hard safety rule).

use std::io;
use std::path::PathBuf;

#[cfg(unix)]
use crate::apply::read_journal;
use crate::apply::{apply_with, ApplyOptions, Status};
use crate::index::Role;
use crate::plan::plan_with;
use crate::policy::{Distinct, Policy};
use crate::remote::*;
use crate::testkit::*;
use crate::Progress;
use rusqlite::OptionalExtension;

const URL: &str = "ssh://dg-test//storage";
const UUID: &str = "ssh://dg-test/a1b2c3d4";
const T0: u64 = 1_700_000_000_123_456_789;

fn caps(x: &FakeHost) -> Capabilities {
    probe(x).unwrap()
}

// ---- ssh command line, URLs, hosts -----------------------------------

#[test]
fn argv_is_shell_quoted_into_one_remote_command() {
    assert_eq!(shell_quote("plain"), "'plain'");
    assert_eq!(shell_quote("it's"), r"'it'\''s'");
    assert_eq!(shell_quote("$(rm -rf /) `x` *"), "'$(rm -rf /) `x` *'");
    assert_eq!(shell_quote(""), "''");
    let x = SshExec {
        host: "dg-test".into(),
        ssh: "ssh".into(),
        extra: SshExec::new("dg-test").extra,
    };
    assert_eq!(
        x.extra,
        ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"].map(String::from)
    );
    assert_eq!(
        x.args(&["find", "/a b", "-printf", "%p\\0"]),
        [
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "--",
            "dg-test",
            r"'find' '/a b' '-printf' '%p\0'",
        ]
        .map(String::from)
    );
}

#[test]
fn ssh_urls_split_into_host_and_path() {
    let ok = |u: &str| parse_ssh_url(u).unwrap();
    assert_eq!(
        ok("ssh://dg-test//storage"),
        ("dg-test".into(), "/storage".into())
    );
    assert_eq!(
        ok("ssh://u@nas.lan/data/x"),
        ("u@nas.lan".into(), "data/x".into())
    );
    assert_eq!(ok("ssh://dg-test"), ("dg-test".into(), ".".into()));
    assert_eq!(ok("ssh://dg-test/"), ("dg-test".into(), ".".into()));
    for bad in [
        "dg-test:/x",
        "ssh:///x",
        "ssh://-oProxyCommand=evil/x",
        "ssh://a b/x",
        "ssh://host:22/x",
    ] {
        assert!(parse_ssh_url(bad).is_err(), "{bad}");
    }
}

#[test]
fn adb_urls_split_into_serial_and_path() {
    let (scheme, serial, path) = parse_remote_url("adb://192.168.1.3:5555//storage/x").unwrap();
    assert_eq!(
        (scheme.as_str(), serial.as_str(), path.as_str()),
        ("adb", "192.168.1.3:5555", "/storage/x")
    );
    assert!(parse_ssh_url("adb://192.168.1.3:5555//storage/x").is_err());
    assert!(validate_adb_serial("192.168.1.3:5555").is_ok());
    assert!(validate_adb_serial("emulator-5554").is_ok());
    for bad in ["", "-x", "a b", "1:2:3"] {
        assert!(validate_adb_serial(bad).is_err(), "{bad}");
    }
    assert!(crate::index::validate_host("adb://192.168.1.3:5555").is_ok());
    assert!(crate::index::validate_host("adb://a b").is_err());
}

#[test]
fn remote_hosts_are_validated_and_plain_names_still_refused() {
    assert!(validate_remote_host("dg-test").is_ok());
    assert!(validate_remote_host("u@nas.lan").is_ok());
    assert!(validate_remote_host("-oProxyCommand=x").is_err());
    assert!(validate_remote_host("").is_err());
    assert!(crate::index::validate_host("ssh://dg-test").is_ok());
    assert!(crate::index::validate_host("ssh://-x").is_err());
    assert!(crate::index::validate_host("nas.lan").is_err());
}

// ---- probe -----------------------------------------------------------

#[test]
fn probe_runs_one_call_in_a_fixed_order() {
    let h = FakeHost::linux();
    let c = caps(&h);
    assert_eq!(h.calls().len(), 1, "one ssh session");
    let call = &h.calls()[0];
    assert_eq!(&call[..2], ["sh", "-c"]);
    let s = &call[2];
    let at = |needle: &str| s.find(needle).unwrap_or_else(|| panic!("{needle}"));
    assert!(at("uname -s") < at("command -v"));
    assert!(at("b3sum") < at("md5sum") && at("md5sum") < at("sha1sum"));
    assert!(at("sha1sum") < at("find stat") && at("-printf") > at("command -v"));
    assert_eq!(c.os, "Linux");
    assert_eq!(c.tools, ["b3sum", "md5sum", "sha1sum", "find", "stat"]);
    assert!(c.find_printf);
    assert_eq!(c.stat, StatFlavor::Gnu);
    assert_eq!(c.hash, HashAlgo::Blake3);
}

#[test]
#[cfg(unix)]
fn the_probe_requires_fixed_width_nanosecond_printf_time() {
    use std::os::unix::fs::PermissionsExt;

    let run_probe = |e: &Estate, name: &str, time: &str| {
        let bin = e.loc(name);
        let find = bin.join("find");
        write(
            &find,
            format!(
                "#!/bin/sh\ncase \"$*\" in\n  *%T@*) printf '%s\\n' '{time}' ;;\n  *%D*) printf '123\\n' ;;\nesac\nexit 0\n"
            )
            .as_bytes(),
        );
        std::fs::set_permissions(&find, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into())
        );
        std::process::Command::new("sh")
            .arg("-c")
            .arg(PROBE_SCRIPT)
            .env("PATH", path)
            .output()
            .unwrap()
    };

    let e = Estate::new("remote-probe-printf-time");
    let gnu = run_probe(&e, "gnu-bin", "1230768000.0000000000");
    let gnu_out = String::from_utf8_lossy(&gnu.stdout);
    assert!(gnu.status.success(), "{gnu:?}");
    assert!(gnu_out.lines().any(|l| l == "printf yes"), "{gnu_out}");
    assert!(gnu_out.lines().any(|l| l == "printf_dev yes"), "{gnu_out}");

    let toybox = run_probe(&e, "toybox-bin", "1230768000.0");
    let toybox_out = String::from_utf8_lossy(&toybox.stdout);
    assert!(toybox.status.success(), "{toybox:?}");
    assert!(toybox_out.lines().any(|l| l == "printf no"), "{toybox_out}");
    assert!(
        !toybox_out.lines().any(|l| l == "printf_dev yes"),
        "{toybox_out}"
    );
}

#[test]
fn imprecise_printf_time_falls_back_to_coarse_stat_evidence() {
    let mut h = FakeHost::linux();
    h.printf_time_exact = false;
    h.put("/storage/a", b"a", T0);
    let c = caps(&h);
    assert!(!c.find_printf);
    assert!(!c.find_dev);
    let l = enum_remote(&h, &c, "/storage").unwrap();
    assert!(l.complete);
    assert!(!l.mtimes_exact);
    assert_eq!(l.files.len(), 1);
    assert_eq!(l.files[0].mtime_ns, T0 / 1_000_000_000 * 1_000_000_000);
    assert_eq!(
        h.count(|c| c[0] == "find" && c.contains(&"-printf".to_string())),
        0,
        "imprecise printf time must use the whole-second fallback"
    );
    assert_eq!(
        h.count(|c| c[0] == "find" && c.contains(&"-print0".to_string())),
        1
    );
}

#[test]
fn hash_tool_chain_degrades_b3sum_md5sum_sha1sum() {
    let c = caps(&FakeHost::linux().with_tools(&["md5sum", "sha1sum", "find", "stat"]));
    assert_eq!(c.hash, HashAlgo::Md5);
    let c = caps(&FakeHost::linux().with_tools(&["sha1sum", "find"]));
    assert_eq!(c.hash, HashAlgo::Sha1);
    assert_eq!(c.tools, ["sha1sum", "find"]);
}

#[test]
fn a_host_without_any_hash_tool_is_unusable_and_says_what_was_probed() {
    let e = probe(&FakeHost::linux().with_tools(&["find", "stat"])).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::Unsupported);
    let m = e.to_string();
    for t in PROBED_TOOLS {
        assert!(m.contains(t), "{m}");
    }
    assert!(m.contains("unusable"), "{m}");
}

#[test]
fn an_unreachable_host_is_an_error_not_a_panic() {
    let h = FakeHost::linux();
    h.down.store(true, std::sync::atomic::Ordering::SeqCst);
    let e = probe(&h).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::NotConnected);
    assert!(!remote_online(&h, "/storage"));
}

// ---- enumeration -----------------------------------------------------

#[test]
fn agent_subvol_uuids_are_normalized_or_unknown() {
    assert_eq!(
        agent_subvol_uuid(&serde_json::json!("ABCDEF0123456789ABCDEF0123456789")),
        Some("abcdef0123456789abcdef0123456789".to_string())
    );
    for bad in [
        serde_json::json!("abcdef0123456789abcdef012345678"), // too short
        serde_json::json!("abcdef0123456789abcdef01234567890"), // too long
        serde_json::json!("gbcdef0123456789abcdef0123456789"), // not hex
        serde_json::json!(4),
        serde_json::Value::Null,
    ] {
        assert_eq!(agent_subvol_uuid(&bad), None, "{bad}");
    }
}

#[test]
fn gnu_find_printf_output_is_parsed_exactly() {
    let mut out = Vec::new();
    for rec in [
        "12\t1700000000.1234567890\t77\t/storage/a.bin",
        "0\t1700000001\t78\t/storage/sub/tab\there",
        "5\t1700000002.5\t79\t/storage/new\nline",
        "garbage",
        "3\t1700000003.0\t80\t/elsewhere/x",
    ] {
        out.extend(rec.as_bytes());
        out.push(0);
    }
    out.extend(b"4\t1.0\t81\t/storage/bad-\xff-utf8\0");
    let (files, skipped) = parse_printf(&out, "/storage");
    assert_eq!(
        files,
        vec![
            RemoteFile {
                path: "a.bin".into(),
                size: 12,
                mtime_ns: 1_700_000_000_123_456_789,
                dev: 0,
                ino: 77,
                subvol: 0,
                subvol_uuid: None
            },
            RemoteFile {
                path: "sub/tab\there".into(),
                size: 0,
                mtime_ns: 1_700_000_001_000_000_000,
                dev: 0,
                ino: 78,
                subvol: 0,
                subvol_uuid: None
            },
            RemoteFile {
                path: "new\nline".into(),
                size: 5,
                mtime_ns: 1_700_000_002_500_000_000,
                dev: 0,
                ino: 79,
                subvol: 0,
                subvol_uuid: None
            },
        ]
    );
    assert_eq!(skipped, 3, "garbage, outside the root, not UTF-8");
    assert_eq!(parse_mtime("12.000000001"), Some(12_000_000_001));
    assert_eq!(parse_mtime("x"), None);
    // Root "/" itself.
    let (f, _) = parse_printf(b"1\t1\t2\t/etc/x\0", "/");
    assert_eq!(f[0].path, "etc/x");
}

#[test]
fn gnu_enumeration_is_one_find_call_on_one_filesystem() {
    let h = FakeHost::linux();
    h.put("/storage/a", b"aaa", T0);
    h.put("/storage/d/b", b"bb", T0);
    h.put("/other/c", b"c", T0);
    let c = caps(&h);
    let l = enum_remote(&h, &c, "/storage").unwrap();
    assert!(l.complete);
    assert!(l.mtimes_exact);
    let names: Vec<&str> = l.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(names, ["a", "d/b"]);
    assert_eq!(l.files[0].mtime_ns, T0);
    let finds: Vec<_> = h.calls().into_iter().filter(|c| c[0] == "find").collect();
    assert_eq!(finds.len(), 1);
    assert!(finds[0].contains(&"-xdev".to_string()));
    assert!(finds[0].contains(&"-printf".to_string()));
    assert_eq!(
        h.count(|c| c.get(2).map(String::as_str) == Some(STAT_SCRIPT)),
        0
    );
}

#[test]
fn bsd_find_falls_back_to_print0_and_batched_stat() {
    let h = FakeHost::bsd();
    for i in 0..450 {
        h.put(&format!("/storage/f{i:04}"), &[1; 7], T0);
    }
    let c = caps(&h);
    assert!(!c.find_printf);
    assert_eq!(c.stat, StatFlavor::Bsd);
    let l = enum_remote(&h, &c, "/storage").unwrap();
    assert!(l.complete);
    assert_eq!(l.files.len(), 450);
    assert!(l.files.iter().all(|f| f.size == 7));
    // Whole seconds only on this path.
    assert_eq!(l.files[0].mtime_ns, T0 / 1_000_000_000 * 1_000_000_000);
    assert_eq!(
        h.count(|c| c[0] == "find" && c.contains(&"-printf".to_string())),
        0,
        "the probe already said -printf is missing"
    );
    assert_eq!(
        h.count(|c| c[0] == "find" && c.contains(&"-print0".to_string())),
        1
    );
    let stats = h.count(|c| c.get(2).map(String::as_str) == Some(STAT_SCRIPT));
    assert_eq!(stats, 3, "450 files in batches of 200");
}

#[test]
fn a_find_error_makes_the_listing_incomplete() {
    let h = FakeHost::linux();
    h.put("/storage/a", b"a", T0);
    h.find_code.store(1, std::sync::atomic::Ordering::SeqCst);
    let l = enum_remote(&h, &caps(&h), "/storage").unwrap();
    assert!(!l.complete);
    assert_eq!(l.files.len(), 1);
}

#[test]
fn the_root_is_resolved_with_its_filesystem_id() {
    let h = FakeHost::linux();
    h.put("/storage/a", b"a", T0);
    h.put("/home/u/data/x", b"x", T0);
    let c = caps(&h);
    let r = resolve_root(&h, &c, "/storage").unwrap();
    assert_eq!(r.root, "/storage");
    assert_eq!(r.fsid.as_deref(), Some("a1b2c3d4"));
    assert_eq!(r.fstype.as_deref(), Some("ext2/ext3"));
    assert_eq!(resolve_root(&h, &c, "data").unwrap().root, "/home/u/data");
    assert!(resolve_root(&h, &c, "/nope").is_err());
    let b = FakeHost::bsd();
    b.put("/storage/a", b"a", T0);
    let r = resolve_root(&b, &caps(&b), "/storage").unwrap();
    assert_eq!(r.fsid.as_deref(), Some("dev66"));
    assert_eq!(r.fstype, None);
}

#[test]
fn the_root_is_resolved_with_its_mountpoint_in_the_same_call() {
    let h = FakeHost::linux().with_mount(Some("/storage"));
    h.put("/storage/a/x", b"x", T0);
    let c = caps(&h);
    let r = resolve_root(&h, &c, "/storage/a").unwrap();
    assert_eq!(r.mount.as_deref(), Some("/storage"), "GNU stat -c %m");
    assert_eq!(h.calls().len(), 2, "probe + one resolve call");
    let b = FakeHost::bsd().with_mount(Some("/storage"));
    b.put("/storage/a/x", b"x", T0);
    let r = resolve_root(&b, &caps(&b), "/storage/a").unwrap();
    assert_eq!(r.mount.as_deref(), Some("/storage"), "last field of df -P");
    // Not obtainable, or not a path prefix of the root: unknown.
    let n = FakeHost::linux().with_mount(None);
    n.put("/storage/a/x", b"x", T0);
    assert_eq!(resolve_root(&n, &caps(&n), "/storage").unwrap().mount, None);
    let o = FakeHost::linux().with_mount(Some("/stor"));
    o.put("/storage/a/x", b"x", T0);
    assert_eq!(resolve_root(&o, &caps(&o), "/storage").unwrap().mount, None);
}

#[test]
fn roots_with_newline_or_carriage_return_resolve_byte_exactly() {
    // Line framing would cut a newline and Rust `str::lines` would strip a
    // trailing CR; both turn one POSIX folder into another. NUL framing must
    // preserve them exactly.
    let h = FakeHost::linux().with_mount(Some("/storage"));
    h.put("/storage/a/x", b"x", T0);
    h.put("/storage/a\nb/y", b"y", T0);
    h.put("/storage/r\rz/z", b"z", T0);
    let c = caps(&h);
    assert_eq!(
        resolve_root(&h, &c, "/storage/a\nb").unwrap().root,
        "/storage/a\nb"
    );
    assert_eq!(
        resolve_root(&h, &c, "/storage/r\rz").unwrap().root,
        "/storage/r\rz"
    );
    assert_eq!(
        resolve_root(&h, &c, "/storage/a").unwrap().root,
        "/storage/a"
    );
}

#[test]
fn a_fixed_btrfs_shell_scan_removes_the_superseded_fake_mount_location() {
    let scan = "/storage/remote";
    let h = FakeHost::linux()
        .with_mount(Some("/"))
        .with_gnu_stat_mount_for_test(scan);
    h.put(&format!("{scan}/f.bin"), b"f", T0);
    let e = Estate::new("remote-btrfs-stale-location");
    let legacy_uuid = "ssh://dg-test/a1b2c3d4@mount:%2Fstorage%2Fremote";
    e.idx
        .conn
        .execute(
            "INSERT INTO locations (uuid, host, root, online, transport)              VALUES (?1, 'ssh://dg-test', ?2, 1, 'shell')",
            rusqlite::params![legacy_uuid, scan],
        )
        .unwrap();
    let legacy_loc: i64 = e
        .idx
        .conn
        .query_row(
            "SELECT id FROM locations WHERE uuid = ?1",
            [legacy_uuid],
            |r| r.get(0),
        )
        .unwrap();
    e.idx
        .conn
        .execute(
            "INSERT INTO files (location_id, path, size, mtime_ns, dev, ino, seen)              VALUES (?1, 'remote/f.bin', 1, 1, 0, 1, 1)",
            [legacy_loc],
        )
        .unwrap();

    e.add_remote("ssh://dg-test//storage/remote", &h).unwrap();
    let rows: Vec<(String, i64)> = e
        .idx
        .conn
        .prepare("SELECT uuid, (SELECT COUNT(*) FROM files f WHERE f.location_id = locations.id) FROM locations")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(rows, [(UUID.to_string(), 1)]);
}

#[test]
fn an_incomplete_fixed_btrfs_scan_keeps_the_superseded_fake_mount_location() {
    let scan = "/storage/remote";
    let h = FakeHost::linux()
        .with_mount(Some("/"))
        .with_gnu_stat_mount_for_test(scan);
    h.put(&format!("{scan}/f.bin"), b"f", T0);
    let e = Estate::new("remote-btrfs-stale-location-incomplete");
    let legacy_uuid = "ssh://dg-test/a1b2c3d4@mount:%2Fstorage%2Fremote";
    e.idx
        .conn
        .execute(
            "INSERT INTO locations (uuid, host, root, online, transport)              VALUES (?1, 'ssh://dg-test', ?2, 1, 'shell')",
            rusqlite::params![legacy_uuid, scan],
        )
        .unwrap();
    let legacy_loc: i64 = e
        .idx
        .conn
        .query_row(
            "SELECT id FROM locations WHERE uuid = ?1",
            [legacy_uuid],
            |r| r.get(0),
        )
        .unwrap();
    e.idx
        .conn
        .execute(
            "INSERT INTO files (location_id, path, size, mtime_ns, dev, ino, seen)              VALUES (?1, 'blocked/lost.bin', 1, 1, 0, 1, 1)",
            [legacy_loc],
        )
        .unwrap();

    h.find_code.store(1, std::sync::atomic::Ordering::SeqCst);
    let s = e.add_remote("ssh://dg-test//storage/remote", &h).unwrap();
    assert!(!s.complete);
    assert_eq!(s.vanished, 0);
    let rows: Vec<(String, i64)> = e
        .idx
        .conn
        .prepare("SELECT uuid, (SELECT COUNT(*) FROM files f WHERE f.location_id = locations.id) FROM locations ORDER BY uuid")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(
        rows,
        [(UUID.to_string(), 1), (legacy_uuid.to_string(), 1)],
        "an incomplete walk must not delete the only old-coordinate evidence"
    );
}

#[test]
fn a_plain_fsid_scan_without_an_inner_boundary_proves_legacy_coordinates_in_place() {
    let target = "/storage/indexed";
    let file = format!("{target}/shared.bin");
    let h = FakeHost::linux().with_mount(Some("/"));
    let ino = h.put(&file, b"f", T0);
    let e = Estate::new("remote-plain-fsid-no-inner-boundary");
    let uuid = "ssh://dg-test/a1b2c3d4";
    let loc = seed_remote_location(&e, uuid, "/");
    seed_scan_root(&e, loc, "storage/indexed");
    let digest = FakeHost::digest("md5sum", b"f");
    seed_file(
        &e,
        loc,
        "storage/indexed/shared.bin",
        1,
        0,
        ino,
        Some(digest.clone()),
    );
    seed_file(&e, loc, "outside.bin", 1, 0, ino + 1, None);

    let first = scan_unless_covered(&e, target, &h);
    let sum = match first {
        crate::index::RemoteIndexOutcome::Indexed(scan) => *scan,
        crate::index::RemoteIndexOutcome::AlreadyCovered { .. } => {
            panic!("unknown-generation coordinates were consumed before proof")
        }
    };
    assert_eq!(sum.unchanged, 1);
    assert_eq!(
        seed_file_paths(&e, loc),
        ["outside.bin", "storage/indexed/shared.bin"]
    );
    let provenance: (i64, i64, Vec<u8>) = e
        .idx
        .conn
        .query_row(
            "SELECT f.coordinate_version,                     (SELECT coordinate_version FROM scan_roots WHERE location_id = f.location_id),                     f.full              FROM files f WHERE f.location_id = ?1 AND f.path = 'storage/indexed/shared.bin'",
            [loc],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        provenance,
        (1, 1, digest),
        "equal target/mount identities prove the coordinate generation without moving rows or losing digests"
    );
    let outside_version: i64 = e
        .idx
        .conn
        .query_row(
            "SELECT coordinate_version FROM files              WHERE location_id = ?1 AND path = 'outside.bin'",
            [loc],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        outside_version, 0,
        "rows outside a tiny scan must not cause a location-wide migration rewrite"
    );

    let finds_before = h.count(|c| c.first().map(String::as_str) == Some("find"));
    let second = scan_unless_covered(&e, target, &h);
    assert!(matches!(
        second,
        crate::index::RemoteIndexOutcome::AlreadyCovered { uuid: ref u } if u == uuid
    ));
    assert_eq!(
        h.count(|c| c.first().map(String::as_str) == Some("find")),
        finds_before,
        "proved no-boundary coordinates must not cause a rescan loop"
    );
}

#[test]
fn a_plain_fsid_btrfs_scan_rebases_pre_mountinfo_rows_into_the_mount_coordinate() {
    let scan = "/storage/remote";
    let target = format!("{scan}/indexed");
    let file = format!("{target}/shared.bin");
    let h = FakeHost::linux()
        .with_mount(Some("/"))
        .with_gnu_stat_mount_for_test(scan)
        .with_fsid_under_for_test(scan, "b7f5ca11")
        .with_dev_under_for_test(scan, 200);
    let ino = h.put(&file, b"f", T0);
    let e = Estate::new("remote-btrfs-plain-fsid-rebase");
    let uuid = "ssh://dg-test/b7f5ca11";
    e.idx
        .conn
        .execute(
            "INSERT INTO locations (uuid, host, root, online, transport)              VALUES (?1, 'ssh://dg-test', ?2, 1, 'shell')",
            rusqlite::params![uuid, scan],
        )
        .unwrap();
    let loc: i64 = e
        .idx
        .conn
        .query_row("SELECT id FROM locations WHERE uuid = ?1", [uuid], |r| {
            r.get(0)
        })
        .unwrap();
    e.idx
        .conn
        .execute(
            "INSERT INTO scan_roots (location_id, path) VALUES (?1, 'indexed')",
            [loc],
        )
        .unwrap();
    e.idx
        .conn
        .execute(
            "INSERT INTO files (location_id, path, size, mtime_ns, dev, ino, algo, full, seen)              VALUES (?1, 'indexed/shared.bin', 1, ?2, 0, ?3, 'md5', ?4, 1)",
            rusqlite::params![loc, T0 as i64, ino as i64, vec![7u8; 16]],
        )
        .unwrap();

    let sum = e
        .add_remote(&format!("ssh://dg-test/{target}"), &h)
        .unwrap();
    assert_eq!(sum.uuid, uuid);
    assert_eq!(sum.unchanged, 1, "the rebased row must keep its evidence");
    assert_eq!(scan_roots_of(&e, uuid), ["storage/remote/indexed"]);
    let row: (String, i64, i64, Vec<u8>, String) = e
        .idx
        .conn
        .query_row(
            "SELECT path, dev, ino, full, algo FROM files WHERE location_id = ?1",
            [loc],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    assert_eq!(
        row,
        (
            "storage/remote/indexed/shared.bin".to_string(),
            200,
            ino as i64,
            vec![7u8; 16],
            "md5".to_string()
        ),
        "the old coordinate must be rebased rather than coexist as a phantom copy"
    );
    let count: i64 = e
        .idx
        .conn
        .query_row(
            "SELECT COUNT(*) FROM files WHERE location_id = ?1",
            [loc],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
    let provenance: (i64, i64) = e
        .idx
        .conn
        .query_row(
            "SELECT f.coordinate_version,                     (SELECT coordinate_version FROM scan_roots WHERE location_id = f.location_id)              FROM files f WHERE f.location_id = ?1",
            [loc],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(provenance, (1, 1));
}

#[test]
fn an_incomplete_scan_preserves_unseen_rows_as_inert_unknown_evidence() {
    let scan = "/storage/remote";
    let visible = format!("{scan}/visible.bin");
    let lost = format!("{scan}/blocked/lost.bin");
    let h = FakeHost::linux()
        .with_mount(Some("/"))
        .with_gnu_stat_mount_for_test(scan)
        .with_fsid_under_for_test(scan, "b7f5ca11")
        .with_dev_under_for_test(scan, 200);
    let visible_ino = h.put(&visible, b"visible", T0);
    let lost_ino = h.put(&lost, b"lost-evidence", T0 + 1);
    h.remove(&lost);
    h.find_code.store(1, std::sync::atomic::Ordering::SeqCst);

    let e = Estate::new("remote-btrfs-incomplete-coordinate-rebase");
    let uuid = "ssh://dg-test/b7f5ca11";
    e.idx
        .conn
        .execute(
            "INSERT INTO locations (uuid, host, root, online, transport)              VALUES (?1, 'ssh://dg-test', ?2, 1, 'shell')",
            rusqlite::params![uuid, scan],
        )
        .unwrap();
    let loc: i64 = e
        .idx
        .conn
        .query_row("SELECT id FROM locations WHERE uuid = ?1", [uuid], |r| {
            r.get(0)
        })
        .unwrap();
    e.idx
        .conn
        .execute(
            "INSERT INTO scan_roots (location_id, path) VALUES (?1, '')",
            [loc],
        )
        .unwrap();
    for (path, ino, mtime, digest) in [
        ("visible.bin", visible_ino, T0, vec![7u8; 16]),
        ("blocked/lost.bin", lost_ino, T0 + 1, vec![8u8; 16]),
    ] {
        e.idx
            .conn
            .execute(
                "INSERT INTO files (location_id, path, size, mtime_ns, dev, ino, algo, full, seen)                  VALUES (?1, ?2, CASE ?2 WHEN 'visible.bin' THEN 7 ELSE 13 END, ?3, 0, ?4, 'md5', ?5, 1)",
                rusqlite::params![loc, path, mtime as i64, ino as i64, digest],
            )
            .unwrap();
    }

    let sum = e.add_remote(&format!("ssh://dg-test/{scan}"), &h).unwrap();
    assert!(!sum.complete);
    assert_eq!(sum.vanished, 0);
    let rows: Vec<(String, i64, i64, Vec<u8>, i64)> = e
        .idx
        .conn
        .prepare("SELECT path, dev, ino, full, coordinate_version FROM files WHERE location_id = ?1 ORDER BY path")
        .unwrap()
        .query_map([loc], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(
        rows,
        [
            (
                "blocked/lost.bin".to_string(),
                0,
                lost_ino as i64,
                vec![8u8; 16],
                0
            ),
            (
                "storage/remote/visible.bin".to_string(),
                200,
                visible_ino as i64,
                vec![7u8; 16],
                1
            )
        ],
        "the incomplete scan must preserve digest/inode evidence it could not re-read, \
         but only as inert unknown-generation evidence rather than confirmed current coverage"
    );
    assert_eq!(scan_roots_of(&e, uuid), ["storage/remote"]);
}
#[test]
fn a_same_identity_remount_to_an_ancestor_does_not_rebase_mount_relative_rows() {
    let target = "/mnt/scan";
    let file = format!("{target}/shared.bin");
    let h = FakeHost::linux().with_nested_mount("/mnt", "ed6651e5");
    let ino = h.put(&file, b"f", T0);
    let e = Estate::new("remote-remount-ancestor");
    let uuid = "ssh://dg-test/ed6651e5";
    e.idx
        .conn
        .execute(
            "INSERT INTO locations (uuid, host, root, online, transport)              VALUES (?1, 'ssh://dg-test', '/mnt/data', 1, 'shell')",
            [uuid],
        )
        .unwrap();
    let loc: i64 = e
        .idx
        .conn
        .query_row("SELECT id FROM locations WHERE uuid = ?1", [uuid], |r| {
            r.get(0)
        })
        .unwrap();
    e.idx
        .conn
        .execute(
            "INSERT INTO scan_roots (location_id, path) VALUES (?1, 'scan')",
            [loc],
        )
        .unwrap();
    e.idx
        .conn
        .execute(
            "INSERT INTO files (location_id, path, size, mtime_ns, dev, ino, seen)              VALUES (?1, 'scan/shared.bin', 1, ?2, 0, ?3, 1)",
            rusqlite::params![loc, T0 as i64, ino as i64],
        )
        .unwrap();

    let sum = e.add_remote("ssh://dg-test//mnt/scan", &h).unwrap();
    assert_eq!(sum.new, 0);
    assert_eq!(sum.unchanged, 1);
    assert_eq!(scan_roots_of(&e, uuid), ["scan"]);
    let rows: Vec<String> = e
        .idx
        .conn
        .prepare("SELECT path FROM files WHERE location_id = ?1 ORDER BY path")
        .unwrap()
        .query_map([loc], |r| r.get(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(rows, ["scan/shared.bin"]);
}

#[test]
fn a_same_identity_remount_to_a_sibling_does_not_fail_or_rebase_rows() {
    let target = "/new/scan";
    let file = format!("{target}/shared.bin");
    let h = FakeHost::linux().with_nested_mount("/new", "3a8771ad");
    let ino = h.put(&file, b"f", T0);
    let e = Estate::new("remote-remount-sibling");
    let uuid = "ssh://dg-test/3a8771ad";
    e.idx
        .conn
        .execute(
            "INSERT INTO locations (uuid, host, root, online, transport)              VALUES (?1, 'ssh://dg-test', '/old', 1, 'shell')",
            [uuid],
        )
        .unwrap();
    let loc: i64 = e
        .idx
        .conn
        .query_row("SELECT id FROM locations WHERE uuid = ?1", [uuid], |r| {
            r.get(0)
        })
        .unwrap();
    e.idx
        .conn
        .execute(
            "INSERT INTO scan_roots (location_id, path) VALUES (?1, 'scan')",
            [loc],
        )
        .unwrap();
    e.idx
        .conn
        .execute(
            "INSERT INTO files (location_id, path, size, mtime_ns, dev, ino, seen)              VALUES (?1, 'scan/shared.bin', 1, ?2, 0, ?3, 1)",
            rusqlite::params![loc, T0 as i64, ino as i64],
        )
        .unwrap();

    let sum = e.add_remote("ssh://dg-test//new/scan", &h).unwrap();
    assert_eq!(sum.new, 0);
    assert_eq!(sum.unchanged, 1);
    assert_eq!(scan_roots_of(&e, uuid), ["scan"]);
    let count: i64 = e
        .idx
        .conn
        .query_row(
            "SELECT COUNT(*) FROM files WHERE location_id = ?1 AND path = 'scan/shared.bin'",
            [loc],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
}

#[test]
fn a_btrfs_identity_boundary_rebase_does_not_depend_on_the_old_mount_path() {
    let scan = "/new/vol";
    let target = format!("{scan}/indexed");
    let file = format!("{target}/shared.bin");
    let h = FakeHost::linux()
        .with_mount(Some("/"))
        .with_gnu_stat_mount_for_test(scan)
        .with_fsid_under_for_test(scan, "b7f5ca11")
        .with_dev_under_for_test(scan, 200);
    let ino = h.put(&file, b"f", T0);
    let e = Estate::new("remote-btrfs-rebase-remounted-boundary");
    let uuid = "ssh://dg-test/b7f5ca11";
    e.idx
        .conn
        .execute(
            "INSERT INTO locations (uuid, host, root, online, transport)              VALUES (?1, 'ssh://dg-test', '/old/vol', 1, 'shell')",
            [uuid],
        )
        .unwrap();
    let loc: i64 = e
        .idx
        .conn
        .query_row("SELECT id FROM locations WHERE uuid = ?1", [uuid], |r| {
            r.get(0)
        })
        .unwrap();
    e.idx
        .conn
        .execute(
            "INSERT INTO scan_roots (location_id, path) VALUES (?1, 'indexed')",
            [loc],
        )
        .unwrap();
    e.idx
        .conn
        .execute(
            "INSERT INTO files (location_id, path, size, mtime_ns, dev, ino, seen)              VALUES (?1, 'indexed/shared.bin', 1, ?2, 0, ?3, 1)",
            rusqlite::params![loc, T0 as i64, ino as i64],
        )
        .unwrap();

    let sum = e
        .add_remote(&format!("ssh://dg-test/{target}"), &h)
        .unwrap();
    assert_eq!(sum.new, 0);
    assert_eq!(sum.unchanged, 1);
    assert_eq!(scan_roots_of(&e, uuid), ["new/vol/indexed"]);
    let rows: Vec<String> = e
        .idx
        .conn
        .prepare("SELECT path FROM files WHERE location_id = ?1 ORDER BY path")
        .unwrap()
        .query_map([loc], |r| r.get(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(rows, ["new/vol/indexed/shared.bin"]);
}

#[test]
fn a_mixed_coordinate_btrfs_scan_merges_the_legacy_duplicate_row() {
    let scan = "/storage/remote";
    let target = format!("{scan}/indexed");
    let file = format!("{target}/shared.bin");
    let h = FakeHost::linux()
        .with_mount(Some("/"))
        .with_gnu_stat_mount_for_test(scan)
        .with_fsid_under_for_test(scan, "b7f5ca11")
        .with_dev_under_for_test(scan, 200);
    let ino = h.put(&file, b"f", T0);
    let e = Estate::new("remote-btrfs-mixed-coordinate");
    let uuid = "ssh://dg-test/b7f5ca11";
    e.idx
        .conn
        .execute(
            "INSERT INTO locations (uuid, host, root, online, transport)              VALUES (?1, 'ssh://dg-test', '/', 1, 'shell')",
            [uuid],
        )
        .unwrap();
    let loc: i64 = e
        .idx
        .conn
        .query_row("SELECT id FROM locations WHERE uuid = ?1", [uuid], |r| {
            r.get(0)
        })
        .unwrap();
    for root in ["indexed", "storage/remote/indexed"] {
        e.idx
            .conn
            .execute(
                "INSERT INTO scan_roots (location_id, path) VALUES (?1, ?2)",
                rusqlite::params![loc, root],
            )
            .unwrap();
    }
    e.idx
        .conn
        .execute(
            "INSERT INTO files (location_id, path, size, mtime_ns, dev, ino, algo, full, seen)              VALUES (?1, 'indexed/shared.bin', 1, ?2, 0, ?3, 'md5', ?4, 1)",
            rusqlite::params![loc, T0 as i64, ino as i64, vec![7u8; 16]],
        )
        .unwrap();
    e.idx
        .conn
        .execute(
            "INSERT INTO files (location_id, path, size, mtime_ns, dev, ino, algo, full, seen)              VALUES (?1, 'storage/remote/indexed/shared.bin', 1, ?2, 0, ?3, 'blake3', NULL, 2)",
            rusqlite::params![loc, T0 as i64, ino as i64],
        )
        .unwrap();

    let outcome = crate::index::remote_scan_unless_covered_with(
        &e.idx,
        &format!("ssh://dg-test/{target}"),
        &h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap();
    let sum = match outcome {
        crate::index::RemoteIndexOutcome::Indexed(scan) => *scan,
        crate::index::RemoteIndexOutcome::AlreadyCovered { uuid } => {
            panic!("mixed-coordinate coverage was accepted for {uuid}")
        }
    };
    assert_eq!(sum.new, 0);
    assert_eq!(sum.unchanged, 1);
    assert_eq!(scan_roots_of(&e, uuid), ["storage/remote/indexed"]);
    let row: (String, Vec<u8>, String) = e
        .idx
        .conn
        .query_row(
            "SELECT path, full, algo FROM files WHERE location_id = ?1",
            [loc],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        row,
        (
            "storage/remote/indexed/shared.bin".to_string(),
            vec![7u8; 16],
            "md5".to_string()
        ),
        "the surviving corrected row must keep compatible legacy digest evidence"
    );
    let count: i64 = e
        .idx
        .conn
        .query_row(
            "SELECT COUNT(*) FROM files WHERE location_id = ?1",
            [loc],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
}

#[test]
fn unknown_legacy_scan_roots_are_dropped_even_when_file_rows_are_repaired() {
    let scan = "/storage/remote";
    let target = format!("{scan}/indexed");
    let other = format!("{scan}/other");
    let h = FakeHost::linux()
        .with_mount(Some("/"))
        .with_gnu_stat_mount_for_test(scan)
        .with_fsid_under_for_test(scan, "b7f5ca11")
        .with_dev_under_for_test(scan, 200);
    h.put(&format!("{target}/shared.bin"), b"f", T0);
    let other_ino = h.put(&format!("{other}/other.bin"), b"o", T0);
    let e = Estate::new("remote-btrfs-mixed-nonconflict");
    let uuid = "ssh://dg-test/b7f5ca11";
    e.idx
        .conn
        .execute(
            "INSERT INTO locations (uuid, host, root, online, transport)              VALUES (?1, 'ssh://dg-test', '/', 1, 'shell')",
            [uuid],
        )
        .unwrap();
    let loc: i64 = e
        .idx
        .conn
        .query_row("SELECT id FROM locations WHERE uuid = ?1", [uuid], |r| {
            r.get(0)
        })
        .unwrap();
    for root in ["other", "storage/remote/indexed"] {
        e.idx
            .conn
            .execute(
                "INSERT INTO scan_roots (location_id, path) VALUES (?1, ?2)",
                rusqlite::params![loc, root],
            )
            .unwrap();
    }
    e.idx
        .conn
        .execute(
            "INSERT INTO files (location_id, path, size, mtime_ns, dev, ino, seen)              VALUES (?1, 'other/other.bin', 1, ?2, 0, ?3, 1)",
            rusqlite::params![loc, T0 as i64, other_ino as i64],
        )
        .unwrap();

    let outcome = crate::index::remote_scan_unless_covered_with(
        &e.idx,
        &format!("ssh://dg-test/{target}"),
        &h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap();
    assert!(matches!(
        outcome,
        crate::index::RemoteIndexOutcome::Indexed(_)
    ));
    assert_eq!(
        scan_roots_of(&e, uuid),
        ["storage/remote/indexed"],
        "exact file evidence can repair rows, but unknown scan roots have no          per-row coverage provenance and must not suppress later scans"
    );
    let rows: Vec<String> = e
        .idx
        .conn
        .prepare("SELECT path FROM files WHERE location_id = ?1 ORDER BY path")
        .unwrap()
        .query_map([loc], |r| r.get(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(
        rows,
        [
            "storage/remote/indexed/shared.bin",
            "storage/remote/other/other.bin"
        ]
    );
}

#[test]
fn a_v10_index_migrates_to_v11_with_unknown_coordinate_generation() {
    let e = Estate::new("remote-migrate-v11");
    let path = e.dir.join("v10.db");
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        for m in &crate::index::MIGRATIONS[..10] {
            c.execute_batch(m).unwrap();
        }
        c.pragma_update(None, "user_version", 10).unwrap();
        c.execute(
            "INSERT INTO locations (uuid, host, root, online, last_seen, transport)              VALUES ('ssh://h/1', 'ssh://h', '/', 1, 1, 'shell')",
            [],
        )
        .unwrap();
        c.execute(
            "INSERT INTO scan_roots (location_id, path) VALUES (1, 'data')",
            [],
        )
        .unwrap();
        c.execute(
            "INSERT INTO files (location_id, path, size, mtime_ns, dev, ino, algo, full, seen)              VALUES (1, 'data/a', 5, 1, 0, 1, 'md5', ?1, 1)",
            [vec![7u8; 16]],
        )
        .unwrap();
    }
    let idx = crate::index::Index::open(&path).unwrap();
    let v: i64 = idx
        .conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, crate::index::SCHEMA_VERSION);
    let row: (i64, i64, Vec<u8>) = idx
        .conn
        .query_row(
            "SELECT f.coordinate_version,                     (SELECT coordinate_version FROM scan_roots WHERE location_id = f.location_id),                     f.full              FROM files f",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        row,
        (0, 0, vec![7u8; 16]),
        "old coordinates are unknown, not guessed; bytes of evidence survive"
    );
    assert!(idx
        .conn
        .execute("UPDATE files SET coordinate_version = 2", [])
        .is_err());
}

fn seed_remote_location(e: &Estate, uuid: &str, root: &str) -> i64 {
    e.idx
        .conn
        .execute(
            "INSERT INTO locations (uuid, host, root, online, transport) \
             VALUES (?1, 'ssh://dg-test', ?2, 1, 'shell')",
            rusqlite::params![uuid, root],
        )
        .unwrap();
    e.idx
        .conn
        .query_row("SELECT id FROM locations WHERE uuid = ?1", [uuid], |r| {
            r.get(0)
        })
        .unwrap()
}

fn seed_scan_root(e: &Estate, loc: i64, root: &str) {
    e.idx
        .conn
        .execute(
            "INSERT INTO scan_roots (location_id, path) VALUES (?1, ?2)",
            rusqlite::params![loc, root],
        )
        .unwrap();
}

fn seed_file(
    e: &Estate,
    loc: i64,
    path: &str,
    size: i64,
    dev: i64,
    ino: u64,
    digest: Option<Vec<u8>>,
) {
    let algo = if digest.as_ref().is_some_and(|d| d.len() == 16) {
        "md5"
    } else {
        "blake3"
    };
    e.idx
        .conn
        .execute(
            "INSERT INTO files (location_id, path, size, mtime_ns, dev, ino, algo, full, seen) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1)",
            rusqlite::params![loc, path, size, T0 as i64, dev, ino as i64, algo, digest],
        )
        .unwrap();
}

fn seed_file_paths(e: &Estate, loc: i64) -> Vec<String> {
    let mut st = e
        .idx
        .conn
        .prepare("SELECT path FROM files WHERE location_id = ?1 ORDER BY path")
        .unwrap();
    st.query_map([loc], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn btrfs_boundary_fixture(scan: &str) -> FakeHost {
    FakeHost::linux()
        .with_mount(Some("/"))
        .with_gnu_stat_mount_for_test(scan)
        .with_fsid_under_for_test(scan, "b7f5ca11")
        .with_dev_under_for_test(scan, 200)
}

fn scan_unless_covered(e: &Estate, target: &str, h: &FakeHost) -> crate::index::RemoteIndexOutcome {
    crate::index::remote_scan_unless_covered_with(
        &e.idx,
        &format!("ssh://dg-test/{target}"),
        h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap()
}

#[test]
fn file_only_mixed_coordinates_under_a_correct_scan_root_do_not_report_a_phantom() {
    let scan = "/storage/remote";
    let target = format!("{scan}/indexed");
    let file = format!("{target}/shared.bin");
    let h = btrfs_boundary_fixture(scan);
    let ino = h.put(&file, b"f", T0);
    let e = Estate::new("remote-btrfs-fileonly-covered");
    let uuid = "ssh://dg-test/b7f5ca11";
    let loc = seed_remote_location(&e, uuid, "/");
    seed_scan_root(&e, loc, "storage/remote/indexed");
    seed_file(
        &e,
        loc,
        "indexed/shared.bin",
        1,
        0,
        ino,
        Some(FakeHost::digest("md5sum", b"f")),
    );
    seed_file(
        &e,
        loc,
        "storage/remote/indexed/shared.bin",
        1,
        200,
        ino,
        None,
    );
    write(&e.loc("lv").join("shared.bin"), b"f");
    e.add("lv");

    let outcome = scan_unless_covered(&e, &target, &h);
    assert!(
        matches!(outcome, crate::index::RemoteIndexOutcome::Indexed(_)),
        "unknown file coordinates must force repair instead of consuming coverage"
    );
    assert_eq!(
        seed_file_paths(&e, loc),
        ["storage/remote/indexed/shared.bin"],
        "the boundary-relative row must not survive as a phantom"
    );
    let report = e.report(&crate::index_report::IndexReportOptions {
        min_size: 1,
        ..Default::default()
    });
    assert_eq!(report.groups.len(), 1, "{:#?}", report.groups);
    assert_eq!(report.groups[0].unique_copies, 2, "{:#?}", report.groups[0]);
    assert!(
        report.groups[0]
            .copies
            .iter()
            .all(|c| c.path.as_path() != std::path::Path::new("/indexed/shared.bin")),
        "phantom path in report: {:#?}",
        report.groups[0].copies
    );
}

#[test]
fn file_only_mixed_coordinates_without_scan_roots_do_not_report_a_phantom() {
    let scan = "/storage/remote";
    let target = format!("{scan}/indexed");
    let file = format!("{target}/shared.bin");
    let h = btrfs_boundary_fixture(scan);
    let ino = h.put(&file, b"f", T0);
    let e = Estate::new("remote-btrfs-fileonly-noroots");
    let uuid = "ssh://dg-test/b7f5ca11";
    let loc = seed_remote_location(&e, uuid, "/");
    seed_file(
        &e,
        loc,
        "indexed/shared.bin",
        1,
        0,
        ino,
        Some(FakeHost::digest("md5sum", b"f")),
    );
    seed_file(
        &e,
        loc,
        "storage/remote/indexed/shared.bin",
        1,
        200,
        ino,
        None,
    );
    write(&e.loc("lv").join("shared.bin"), b"f");
    e.add("lv");

    let outcome = scan_unless_covered(&e, &target, &h);
    assert!(matches!(
        outcome,
        crate::index::RemoteIndexOutcome::Indexed(_)
    ));
    assert_eq!(
        seed_file_paths(&e, loc),
        ["storage/remote/indexed/shared.bin"]
    );
    let report = e.report(&crate::index_report::IndexReportOptions {
        min_size: 1,
        ..Default::default()
    });
    assert_eq!(report.groups.len(), 1, "{:#?}", report.groups);
    assert_eq!(report.groups[0].unique_copies, 2, "{:#?}", report.groups[0]);
}

#[test]
fn file_only_rows_without_scan_roots_keep_live_proven_coordinates_and_digests() {
    let scan = "/storage/remote";
    let target = format!("{scan}/indexed");
    let other = format!("{scan}/other/kept.bin");
    let h = btrfs_boundary_fixture(scan);
    h.put(&format!("{target}/shared.bin"), b"f", T0);
    let other_ino = h.put(&other, b"o", T0);
    let e = Estate::new("remote-btrfs-fileonly-proven");
    let uuid = "ssh://dg-test/b7f5ca11";
    let loc = seed_remote_location(&e, uuid, "/");
    // No scan root proves provenance here. The row is already in correct
    // mountpoint-relative coordinates and live stat evidence must save it.
    seed_file(
        &e,
        loc,
        "storage/remote/other/kept.bin",
        1,
        200,
        other_ino,
        Some(vec![8u8; 16]),
    );

    let outcome = scan_unless_covered(&e, &target, &h);
    assert!(matches!(
        outcome,
        crate::index::RemoteIndexOutcome::Indexed(_)
    ));
    assert_eq!(
        seed_file_paths(&e, loc),
        [
            "storage/remote/indexed/shared.bin",
            "storage/remote/other/kept.bin"
        ],
        "a proved correct file-only row outside the scan target must survive repair"
    );
    let digest: Option<Vec<u8>> = e
        .idx
        .conn
        .query_row(
            "SELECT full FROM files WHERE location_id = ?1 AND path = 'storage/remote/other/kept.bin'",
            [loc],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(digest, Some(vec![8u8; 16]));
}

#[test]
fn a_legacy_scan_target_whose_text_collides_with_the_boundary_prefix_is_rebased() {
    let scan = "/storage/remote";
    let target = format!("{scan}/storage/remote/indexed");
    let file = format!("{target}/shared.bin");
    let h = btrfs_boundary_fixture(scan);
    let ino = h.put(&file, b"f", T0);
    let e = Estate::new("remote-btrfs-prefix-collision");
    let uuid = "ssh://dg-test/b7f5ca11";
    let loc = seed_remote_location(&e, uuid, scan);
    seed_scan_root(&e, loc, "storage/remote/indexed");
    seed_file(
        &e,
        loc,
        "storage/remote/indexed/shared.bin",
        1,
        0,
        ino,
        Some(vec![7u8; 16]),
    );

    let sum = match scan_unless_covered(&e, &target, &h) {
        crate::index::RemoteIndexOutcome::Indexed(sum) => *sum,
        crate::index::RemoteIndexOutcome::AlreadyCovered { uuid } => {
            panic!("unknown colliding coordinates were consumed as coverage for {uuid}")
        }
    };
    assert_eq!(sum.unchanged, 1);
    assert_eq!(
        scan_roots_of(&e, uuid),
        ["storage/remote/storage/remote/indexed"]
    );
    assert_eq!(
        seed_file_paths(&e, loc),
        ["storage/remote/storage/remote/indexed/shared.bin"],
        "lexically colliding legacy coordinates must gain the boundary prefix exactly once"
    );
}

#[test]
fn correct_mount_relative_rows_outside_the_boundary_are_not_rebased() {
    let scan = "/storage/remote";
    let target = format!("{scan}/indexed");
    let h = btrfs_boundary_fixture(scan);
    let target_ino = h.put(&format!("{target}/shared.bin"), b"f", T0);
    let outside_ino = h.put("/outside/kept.bin", b"o", T0);
    let e = Estate::new("remote-btrfs-correct-outside");
    let uuid = "ssh://dg-test/b7f5ca11";
    let loc = seed_remote_location(&e, uuid, "/");
    seed_scan_root(&e, loc, "indexed");
    seed_scan_root(&e, loc, "outside");
    seed_file(&e, loc, "indexed/shared.bin", 1, 0, target_ino, None);
    seed_file(
        &e,
        loc,
        "outside/kept.bin",
        1,
        0,
        outside_ino,
        Some(vec![9u8; 16]),
    );

    let outcome = scan_unless_covered(&e, &target, &h);
    assert!(matches!(
        outcome,
        crate::index::RemoteIndexOutcome::Indexed(_)
    ));
    assert_eq!(
        seed_file_paths(&e, loc),
        ["outside/kept.bin", "storage/remote/indexed/shared.bin"],
        "live-proven correct rows outside the boundary must keep their coordinates"
    );
    let digest: Option<Vec<u8>> = e
        .idx
        .conn
        .query_row(
            "SELECT full FROM files WHERE location_id = ?1 AND path = 'outside/kept.bin'",
            [loc],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(digest, Some(vec![9u8; 16]));
}

#[test]
fn btrfs_subvolume_availability_is_probed_at_a_scan_root_not_the_parent_mount() {
    let scan = "/storage/remote";
    let mut h = FakeHost::linux()
        .with_mount(Some("/"))
        .with_gnu_stat_mount_for_test(scan)
        .with_fsid_under_for_test(scan, "b7f5ca11")
        .with_dev_under_for_test(scan, 200);
    h.put(&format!("{scan}/f.bin"), b"f", T0);
    let e = Estate::new("remote-btrfs-availability-scan-root");
    let s = e.add_remote("ssh://dg-test//storage/remote", &h).unwrap();
    let uuid = "ssh://dg-test/b7f5ca11";
    assert_eq!(s.uuid, uuid);
    assert_eq!(scan_roots_of(&e, uuid), ["storage/remote"]);

    // The old probe asked `/` and found the parent btrfs filesystem id.
    assert!(!remote_location_online_scan_roots_agent(
        &h,
        "ssh://dg-test",
        "/",
        &[],
        uuid,
        None
    ));
    let roots = scan_roots_of(&e, uuid);
    assert!(remote_location_online_scan_roots_agent(
        &h,
        "ssh://dg-test",
        "/",
        &roots,
        uuid,
        None
    ));

    // An agent-scanned row gets the same answer when the shell toolset has
    // gone away: the agent is asked at the scan root, not at `/`.
    h.tools = vec!["cat"];
    h.printf = false;
    h.stat = "none";
    h.arch = Some("x86_64".into());
    let bin = test_bin();
    assert!(remote_location_online_scan_roots_agent(
        &h,
        "ssh://dg-test",
        "/",
        &roots,
        uuid,
        Some(&bin)
    ));

    // The indexed report itself uses those recorded scan roots. Seed a local
    // copy, mark the row agent-scanned as a converged shell→agent scan does,
    // and remove the shell toolset so only the agent can prove it.
    write(&e.loc("lv").join("shared.bin"), b"f");
    e.add("lv");
    e.idx
        .conn
        .execute(
            "UPDATE locations SET transport = 'agent' WHERE uuid = ?1",
            [uuid],
        )
        .unwrap();
    let remote_online =
        |host: &str, root: &str, scan_roots: &[String], row_uuid: &str, transport: &str| {
            remote_location_online_scan_roots_agent(
                &h,
                host,
                root,
                scan_roots,
                row_uuid,
                (transport == "agent").then_some(&bin),
            )
        };
    let status = e
        .with_probe(|base| {
            e.idx.status_with(&crate::index::Probe {
                remote_online: &remote_online,
                ..*base
            })
        })
        .unwrap();
    let row = status
        .iter()
        .find(|row| row.uuid == uuid)
        .expect("remote location in status");
    assert!(row.online, "agent-only btrfs scan root must be online");
    let report = e
        .with_probe(|base| {
            crate::index_report::report_with(
                &e.idx,
                &crate::index_report::IndexReportOptions {
                    min_size: 1,
                    ..Default::default()
                },
                &Progress::default(),
                &crate::index::Probe {
                    remote_online: &remote_online,
                    ..*base
                },
            )
        })
        .unwrap();
    let loc = report
        .locations
        .iter()
        .find(|l| l.uuid == uuid)
        .expect("remote location in report");
    assert!(
        loc.available,
        "agent-only btrfs scan root must be available"
    );
    let copy = report
        .groups
        .iter()
        .flat_map(|g| g.copies.iter())
        .find(|c| c.location_uuid == uuid)
        .expect("remote copy in duplicate group");
    assert!(copy.available, "remote btrfs copy must be available");
}

#[test]
fn an_agent_scan_root_with_a_backslash_is_not_offline_for_shell_quoting() {
    let h = x86();
    h.put(r"/storage/back\slash/f.bin", b"f", T0);
    let roots = [r"storage/back\slash".to_string()];
    assert!(!remote_location_online_scan_roots_agent(
        &h,
        "ssh://dg-test",
        "/",
        &roots,
        UUID,
        None
    ));
    assert!(remote_location_online_scan_roots_agent(
        &h,
        "ssh://dg-test",
        "/",
        &roots,
        UUID,
        Some(&test_bin())
    ));
}

#[test]
#[cfg(unix)]
fn the_real_resolve_script_preserves_newline_and_carriage_return_roots() {
    let e = Estate::new("remote-resolve-control-chars");
    let newline = e.dir.join(
        "line
break",
    );
    let carriage = e.dir.join(
        "carriage
return",
    );
    std::fs::create_dir_all(&newline).unwrap();
    std::fs::create_dir_all(&carriage).unwrap();
    let c = probe(&LocalExec).unwrap();
    assert_eq!(
        resolve_root(&LocalExec, &c, newline.to_str().unwrap())
            .unwrap()
            .root,
        newline.to_str().unwrap()
    );
    assert_eq!(
        resolve_root(&LocalExec, &c, carriage.to_str().unwrap())
            .unwrap()
            .root,
        carriage.to_str().unwrap()
    );
}

#[test]
fn a_btrfs_subvolume_stat_boundary_is_not_a_fake_mount_namespace() {
    // GNU `stat -c %m` stops at the st_dev boundary of an unmounted btrfs
    // subvolume, but mountinfo truthfully says the file is still on `/`.
    // Shell resolution must use mountinfo's visible mount topology, exactly
    // as the agent's statx lookup does, or the two tiers write two locations.
    let scan = "/storage/remote";
    let h = FakeHost::linux()
        .with_mount(Some("/"))
        .with_gnu_stat_mount_for_test(scan)
        .with_dev_under_for_test(scan, 9021);
    h.put(&format!("{scan}/f.bin"), b"f", T0);
    h.put("/storage/outside.bin", b"f", T0);
    let c = caps(&h);
    let rr = resolve_root(&h, &c, scan).unwrap();
    assert_eq!(rr.mount.as_deref(), Some("/"));
    assert_eq!(rr.mount_root.as_deref(), Some("%2F"));

    let listing = enum_remote(&h, &c, scan).unwrap();
    assert_eq!(listing.files.len(), 1);
    assert_eq!(
        listing.files[0].dev, 9021,
        "the subvolume st_dev is indexed"
    );
    let outside = enum_remote(&h, &c, "/storage").unwrap();
    let root_dev = FakeHost::linux();
    let _ = root_dev; // only the fixture itself knows its hashed base device
    let devs: std::collections::BTreeSet<_> = outside.files.iter().map(|f| f.dev).collect();
    assert!(
        devs.len() > 1,
        "subvolume and parent devices differ: {devs:?}"
    );
}

// ---- hashing ---------------------------------------------------------

#[test]
fn batches_respect_the_path_count_and_the_byte_cap() {
    let p = |n: usize, len: usize| -> Vec<String> {
        (0..n).map(|i| format!("/{i:0>w$}", w = len - 1)).collect()
    };
    assert!(batches::<String>(&[]).is_empty());
    assert_eq!(batches(&p(200, 10)), vec![0..200]);
    assert_eq!(batches(&p(201, 10)), vec![0..200, 200..201]);
    assert_eq!(batches(&p(400, 10)), vec![0..200, 200..400]);
    // 1000-byte paths: the byte cap bites before the count does.
    let long = p(200, 1000);
    let b = batches(&long);
    assert!(b.len() > 1, "{b:?}");
    for r in &b {
        let bytes: usize = long[r.clone()]
            .iter()
            .map(|s| shell_quote(s).len() + 1)
            .sum();
        assert!(bytes <= BATCH_BYTES && r.len() <= BATCH);
    }
    assert_eq!(b.last().unwrap().end, 200);
    // One path longer than the cap is a batch of its own.
    let huge = vec!["/".to_string() + &"x".repeat(BATCH_BYTES), "/y".into()];
    assert_eq!(batches(&huge), vec![0..1, 1..2]);
}

#[test]
fn hashing_is_batched_by_200_and_aligned_by_position() {
    let h = FakeHost::linux();
    let mut paths = Vec::new();
    for i in 0..201u32 {
        let p = format!("/storage/f{i}");
        h.put(&p, &i.to_le_bytes(), T0);
        paths.push(p);
    }
    h.set_unreadable("/storage/f7");
    let c = caps(&h);
    let got = hash_remote(&h, &c, &paths).unwrap();
    assert_eq!(got.len(), 201);
    assert_eq!(got[7], None, "unreadable: no digest, the rest stay aligned");
    for i in [0usize, 8, 199, 200] {
        assert_eq!(
            got[i].as_deref(),
            Some(&blake3::hash(&(i as u32).to_le_bytes()).as_bytes()[..])
        );
    }
    let calls: Vec<_> = h
        .calls()
        .into_iter()
        .filter(|c| c.get(2).map(String::as_str) == Some(HASH_SCRIPT))
        .collect();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].len() - 5, 200);
    assert_eq!(calls[1].len() - 5, 1);
    assert_eq!(calls[0][4], "b3sum");
}

#[test]
fn hashing_uses_the_first_tool_of_the_chain() {
    let h = FakeHost::linux().with_tools(&["md5sum", "sha1sum", "find", "stat"]);
    h.put("/storage/a", b"hello", T0);
    let c = caps(&h);
    let got = hash_remote(&h, &c, &["/storage/a".to_string()]).unwrap();
    assert_eq!(got[0].as_ref().unwrap().len(), 16);
    assert_eq!(
        got[0].as_deref(),
        Some(&FakeHost::digest("md5sum", b"hello")[..])
    );
    let calls = h.calls();
    assert_eq!(calls.last().unwrap()[4], "md5sum");
}

// ---- real commands, run locally (no ssh) -----------------------------

/// Runs the remote commands on this machine — the real `find`, `stat`,
/// `sh` and hash tools — so their syntax and output are tested too.
#[cfg(unix)]
struct LocalExec;

#[cfg(unix)]
impl RemoteExec for LocalExec {
    fn exec(&self, argv: &[&str]) -> io::Result<ExecOut> {
        let out = std::process::Command::new(argv[0])
            .args(&argv[1..])
            .stdin(std::process::Stdio::null())
            .output()?;
        Ok(ExecOut {
            stdout: out.stdout,
            stderr: out.stderr,
            code: out.status.code().unwrap_or(-1),
        })
    }
}

#[test]
#[cfg(target_os = "linux")]
fn a_leading_double_slash_root_is_canonical_before_mountinfo_matching() {
    let e = Estate::new("remote-leading-double-slash");
    let root = e.loc("r");
    write(&root.join("f.bin"), b"f");
    let input = format!("/{}", root.display());
    assert!(input.starts_with("//"));
    let c = probe(&LocalExec).unwrap();
    let r = resolve_root(&LocalExec, &c, &input).unwrap();
    assert_eq!(r.root, root.to_string_lossy());
    assert!(
        r.mount.as_deref().is_some_and(|m| is_under(&r.root, m)),
        "normalized root must match the real mountinfo mountpoint: {r:?}"
    );
}

#[test]
#[cfg(target_os = "linux")] // real find/stat output is GNU-flavoured; BSD differs
fn the_real_commands_list_and_hash_a_local_folder_identically() {
    use std::os::unix::fs::MetadataExt;
    let e = Estate::new("remote-local-exec");
    let root = e.loc("r");
    write(&root.join("a.bin"), &content(1));
    write(&root.join("sub dir/it's b.bin"), &content(1));
    write(&root.join("c.bin"), &content(2));
    let c = probe(&LocalExec).unwrap();
    let r = resolve_root(&LocalExec, &c, root.to_str().unwrap()).unwrap();
    assert_eq!(PathBuf::from(&r.root), root);
    if c.stat != StatFlavor::None {
        // The real `stat -c %m` / `df -P` names the mountpoint above it.
        let m = r.mount.clone().expect("mountpoint of the temp dir");
        assert!(
            m == "/" || r.root == m || r.root.starts_with(&format!("{m}/")),
            "{m} is not a prefix of {}",
            r.root
        );
    }
    let mut l = enum_remote(&LocalExec, &c, &r.root).unwrap();
    assert!(l.complete);
    l.files.sort_by(|a, b| a.path.cmp(&b.path));
    let names: Vec<&str> = l.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(names, ["a.bin", "c.bin", "sub dir/it's b.bin"]);
    for f in &l.files {
        let m = std::fs::metadata(root.join(&f.path)).unwrap();
        assert_eq!((f.size, f.ino), (m.len(), m.ino()));
        if c.find_printf {
            assert_eq!(f.mtime_ns, crate::walk::modified_ns(&m), "{}", f.path);
        }
    }
    let paths: Vec<String> = l
        .files
        .iter()
        .map(|f| format!("{}/{}", r.root, f.path))
        .collect();
    let mut all = paths.clone();
    all.push(format!("{}/missing", r.root));
    let d = hash_remote(&LocalExec, &c, &all).unwrap();
    assert_eq!(d.len(), 4);
    assert_eq!(d[3], None);
    let (a, cc, b) = (
        d[0].clone().unwrap(),
        d[1].clone().unwrap(),
        d[2].clone().unwrap(),
    );
    assert_eq!(a.len(), c.hash.digest_len());
    assert_eq!(a, b, "same content, same digest");
    assert_ne!(a, cc);
    if c.hash == HashAlgo::Blake3 {
        assert_eq!(a, blake3::hash(&content(1)).as_bytes().to_vec());
    }
    assert!(remote_online(&LocalExec, &r.root));
    assert!(!remote_online(&LocalExec, &format!("{}/nope", r.root)));
}

// ---- the index -------------------------------------------------------

fn loc_row(e: &Estate, uuid: &str) -> (String, String, Option<i64>) {
    e.idx
        .conn
        .query_row(
            "SELECT host, root, cow FROM locations WHERE uuid = ?1",
            [uuid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
}

fn remote_rows(e: &Estate, uuid: &str) -> Vec<(String, i64, Option<Vec<u8>>, String)> {
    let mut st = e
        .idx
        .conn
        .prepare(
            "SELECT f.path, f.size, f.full, f.algo FROM files f \
             JOIN locations l ON l.id = f.location_id WHERE l.uuid = ?1 ORDER BY f.path",
        )
        .unwrap();
    st.query_map([uuid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

#[test]
fn schema_4_adds_the_digest_algorithm_and_migrates_v3_rows() {
    let e = Estate::new("remote-schema");
    write(&e.loc("A").join("x.bin"), b"x");
    e.add("A");
    let v: i64 = e
        .idx
        .conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, crate::index::SCHEMA_VERSION);
    let rows = remote_rows(&e, &Estate::uuid("A"));
    assert_eq!(rows[0].3, "blake3", "default for local rows");
    // An md5 digest is 16 bytes; blake3 must stay 32.
    let c = &e.idx.conn;
    let set = |len: usize, algo: &str| {
        c.execute(
            "UPDATE files SET full = ?1, algo = ?2",
            rusqlite::params![vec![1u8; len], algo],
        )
    };
    assert!(set(16, "md5").is_ok());
    assert!(set(20, "sha1").is_ok());
    assert!(set(16, "blake3").is_err());
    assert!(set(32, "crc32").is_err());
}

#[test]
fn a_v3_index_migrates_to_v4_keeping_its_hashes() {
    let e = Estate::new("remote-migrate");
    let path = e.dir.join("v3.db");
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        for m in &crate::index::MIGRATIONS[..3] {
            c.execute_batch(m).unwrap();
        }
        c.pragma_update(None, "user_version", 3).unwrap();
        c.execute(
            "INSERT INTO locations (uuid, root, online, last_seen) VALUES ('u', '/r', 1, 1)",
            [],
        )
        .unwrap();
        c.execute(
            "INSERT INTO files (location_id, path, size, mtime_ns, dev, ino, sample, full, seen) \
             VALUES (1, 'a', 5, 1, 1, 1, ?1, ?1, 1)",
            [vec![7u8; 32]],
        )
        .unwrap();
        c.execute(
            "INSERT INTO scan_roots (location_id, path) VALUES (1, '')",
            [],
        )
        .unwrap();
    }
    let idx = crate::index::Index::open(&path).unwrap();
    let (full, algo, n): (Vec<u8>, String, i64) = idx
        .conn
        .query_row(
            "SELECT full, algo, (SELECT COUNT(*) FROM scan_roots) FROM files",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!((full, algo.as_str(), n), (vec![7u8; 32], "blake3", 1));
    // The cascade from locations still works on the rebuilt table.
    assert!(idx.forget("u").unwrap());
    let left: i64 = idx
        .conn
        .query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0))
        .unwrap();
    assert_eq!(left, 0);
}

#[test]
fn index_add_ssh_records_a_remote_location_and_hashes_collisions_there() {
    let e = Estate::new("remote-add");
    let h = FakeHost::linux();
    h.put("/storage/a.bin", &content(1), T0);
    h.put("/storage/sub/b.bin", &content(1), T0);
    h.put("/storage/u.bin", b"unique", T0);
    let s = e.add_remote(URL, &h).unwrap();
    assert_eq!(s.uuid, UUID);
    // The fake filesystem is mounted at `/`: root = the mountpoint, paths
    // relative to it, the folder a scan root.
    assert_eq!(s.root, PathBuf::from("/"));
    assert_eq!((s.seen, s.new, s.hashed), (3, 3, Some(2)));
    assert_eq!(s.algo.as_deref(), Some("blake3"));
    assert!(s.complete);
    let (host, root, cow) = loc_row(&e, UUID);
    assert_eq!(
        (host.as_str(), root.as_str(), cow),
        ("ssh://dg-test", "/", Some(0))
    );
    assert_eq!(scan_roots_of(&e, UUID), ["storage"]);
    let rows = remote_rows(&e, UUID);
    let b3 = blake3::hash(&content(1)).as_bytes().to_vec();
    assert_eq!(
        rows[0],
        (
            "storage/a.bin".into(),
            BIG as i64,
            Some(b3.clone()),
            "blake3".into()
        )
    );
    assert_eq!(rows[1].2, Some(b3));
    assert_eq!(rows[2].2, None, "unique size: never hashed");
    // Nothing local was read for it.
    assert!(e.reads().is_empty());
}

#[test]
fn adb_scan_reports_progress_between_shell_hash_batches() {
    struct ObservedHost<'a> {
        host: &'a FakeHost,
        progress: &'a Progress,
        before_batch: std::sync::Mutex<Vec<(u64, u64)>>,
    }

    impl RemoteExec for ObservedHost<'_> {
        fn exec(&self, argv: &[&str]) -> io::Result<ExecOut> {
            if argv.get(2) == Some(&HASH_SCRIPT) {
                assert_eq!(self.progress.phase(), crate::phase::HASH);
                self.before_batch
                    .lock()
                    .unwrap()
                    .push((self.progress.files(), self.progress.bytes()));
            }
            self.host.exec(argv)
        }
    }

    let e = Estate::new("remote-adb-hash-progress");
    let mut host = FakeHost::linux().with_tools(&["md5sum", "find", "stat"]);
    host.printf = false;
    let count = 2 * BATCH + 2;
    let mut expected = Vec::new();
    for i in 0..count {
        let suffix = match i {
            BATCH => "\nnext line",
            _ if i == BATCH - 1 => " with space",
            _ => "",
        };
        let path = format!("storage/f{i:04}{suffix}");
        let data = (i as u16).to_le_bytes();
        let data = &data[..1 + i % 2];
        host.put(&format!("/{path}"), data, T0);
        expected.push((
            path,
            data.len() as i64,
            Some(FakeHost::digest("md5sum", data)),
            "md5".to_string(),
        ));
    }
    let progress = Progress::default();
    let observed = ObservedHost {
        host: &host,
        progress: &progress,
        before_batch: std::sync::Mutex::default(),
    };
    let url = "adb://emulator-5554//storage";
    let scan =
        crate::index::remote_scan_with(&e.idx, url, &observed, AgentMode::Never, None, &progress)
            .unwrap();
    let batch = BATCH as u64;
    assert_eq!(
        *observed.before_batch.lock().unwrap(),
        [(0, 0), (batch, 3 * batch / 2), (2 * batch, 3 * batch)]
    );
    let totals = (count as u64, 3 * count as u64 / 2);
    assert_eq!((progress.total_files(), progress.total_bytes()), totals);
    assert_eq!((progress.files(), progress.bytes()), totals);
    assert!(scan.complete);
    assert_eq!(scan.hashed, Some(count as u64));
    assert_eq!(remote_rows(&e, &scan.uuid), expected);

    let rescan = e.add_remote(url, &host).unwrap();
    assert_eq!((rescan.changed, rescan.unchanged), (count as u64, 0));
    assert_eq!(rescan.hashed, Some(count as u64));
    assert_eq!(
        host.count(|argv| argv.get(2).is_some_and(|s| s == HASH_SCRIPT)),
        6,
        "coarse shell stat cannot prove the rows unchanged, so every collision batch is hashed again"
    );
}

#[test]
fn a_remote_row_with_a_sample_is_not_full_hashed_again() {
    let e = Estate::new("remote-keeps-sample");
    let h = FakeHost::linux();
    h.put("/storage/a.bin", &content(1), T0);
    h.put("/storage/b.bin", &content(1), T0);
    e.add_remote(URL, &h).unwrap();
    // A migrated row can already carry a valid BLAKE3 end-sample from the
    // same content. It must not be full-hashed just because `full` is empty.
    e.idx
        .conn
        .execute(
            "UPDATE files SET full = NULL, sample = ?1 WHERE path = 'storage/a.bin'",
            [vec![7u8; 32]],
        )
        .unwrap();
    let before = h.count(|c| c.get(2).map(String::as_str) == Some(HASH_SCRIPT));
    let s = e.add_remote(URL, &h).unwrap();
    assert_eq!(s.unchanged, 2);
    let after = h.count(|c| c.get(2).map(String::as_str) == Some(HASH_SCRIPT));
    assert_eq!(after, before, "no remote full-hash call ran");
}

#[test]
fn a_rescan_rehashes_only_what_changed_and_drops_what_vanished() {
    let e = Estate::new("remote-rescan");
    let h = FakeHost::linux();
    h.put("/storage/a.bin", &content(1), T0);
    h.put("/storage/b.bin", &content(1), T0);
    h.put("/storage/c.bin", &content(1), T0);
    e.add_remote(URL, &h).unwrap();
    let hashes_before = h.count(|c| c.get(2).map(String::as_str) == Some(HASH_SCRIPT));
    h.put("/storage/b.bin", &content(2), T0 + 5);
    h.remove("/storage/c.bin");
    let s = e.add_remote(URL, &h).unwrap();
    assert_eq!((s.unchanged, s.changed, s.vanished), (1, 1, 1));
    let rows = remote_rows(&e, UUID);
    assert_eq!(rows.len(), 2);
    // b changed: its old digest is gone. a and b no longer share a size
    // with anything but each other → both hashed again only if needed.
    assert_ne!(rows[1].2, rows[0].2);
    let hashed: Vec<_> = h
        .calls()
        .into_iter()
        .filter(|c| c.get(2).map(String::as_str) == Some(HASH_SCRIPT))
        .skip(hashes_before)
        .flat_map(|c| c[5..].to_vec())
        .collect();
    assert_eq!(hashed, ["/storage/b.bin"], "a kept its digest");
    // An incomplete listing drops nothing.
    h.remove("/storage/a.bin");
    h.find_code.store(1, std::sync::atomic::Ordering::SeqCst);
    let s = e.add_remote(URL, &h).unwrap();
    assert!(!s.complete);
    assert_eq!(s.vanished, 0);
    assert_eq!(remote_rows(&e, UUID).len(), 2);
}

#[test]
fn an_unreachable_host_fails_the_add_and_records_nothing() {
    let e = Estate::new("remote-down");
    let h = FakeHost::linux();
    h.down.store(true, std::sync::atomic::Ordering::SeqCst);
    let err = e.add_remote(URL, &h).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotConnected);
    let n: i64 = e
        .idx
        .conn
        .query_row("SELECT COUNT(*) FROM locations", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 0);
}

#[test]
fn status_probes_remote_hosts_online_and_offline() {
    let e = Estate::new("remote-status");
    let h = FakeHost::linux();
    h.put("/storage/a.bin", b"a", T0);
    e.add_remote(URL, &h).unwrap();
    let st = e.with_probe(|p| e.idx.status_with(p)).unwrap();
    assert_eq!(st.len(), 1);
    assert_eq!((st[0].host.as_str(), st[0].online), ("ssh://dg-test", true));
    assert_eq!(st[0].files, 1);
    e.hosts_down.lock().unwrap().insert("ssh://dg-test".into());
    let st = e.with_probe(|p| e.idx.status_with(p)).unwrap();
    assert!(!st[0].online, "unreachable host → offline, no panic");
    assert_eq!(st[0].files, 1, "rows kept");
}

#[test]
fn local_and_remote_blake3_copies_form_one_group() {
    let e = Estate::new("remote-group-b3");
    write(&e.loc("A").join("f.bin"), &content(1));
    e.add("A");
    let h = FakeHost::linux();
    h.put("/storage/f.bin", &content(1), T0);
    e.add_remote(URL, &h).unwrap();
    let r = e.report(&Estate::opts());
    assert_eq!(r.groups.len(), 1, "{:#?}", r.groups);
    let g = &r.groups[0];
    assert_eq!(g.algo, "blake3");
    assert_eq!(g.unique_copies, 2);
    assert_eq!(
        g.hash.as_deref(),
        Some(blake3::hash(&content(1)).to_hex().as_str())
    );
    assert!(r.unverifiable.is_empty());
}

#[test]
fn shell_md5_copies_are_cross_verified_with_local_blake3_copies() {
    let e = Estate::new("remote-mixed");
    write(&e.loc("A").join("f.bin"), &content(1));
    write(&e.loc("A").join("g.bin"), &content(1));
    e.add("A");
    let h = FakeHost::linux().with_tools(&["md5sum", "find", "stat"]);
    h.put("/storage/r1.bin", &content(1), T0);
    h.put("/storage/r2.bin", &content(1), T0);
    let s = e.add_remote(URL, &h).unwrap();
    assert_eq!(s.algo.as_deref(), Some("md5"));
    assert_eq!(remote_rows(&e, UUID)[0].3, "md5");
    let r = e.report(&Estate::opts());
    assert_eq!(r.groups.len(), 1, "{:#?}", r.groups);
    let g = &r.groups[0];
    assert_eq!(g.algo, "blake3");
    assert_eq!(g.proof_algos, ["blake3", "md5"]);
    assert_eq!(g.unique_copies, 4);
    assert_eq!(
        g.hash.as_deref(),
        Some(blake3::hash(&content(1)).to_hex().as_str())
    );
    assert_eq!(
        g.copies
            .iter()
            .filter(|c| c.location_uuid == "vol-A")
            .count(),
        2
    );
    assert_eq!(
        g.copies.iter().filter(|c| c.location_uuid == UUID).count(),
        2
    );
    let b3 = blake3::hash(&content(1)).to_hex().to_string();
    let md5 = hex(&FakeHost::digest("md5sum", &content(1)));
    for c in &g.copies {
        if c.location_uuid == UUID {
            assert_eq!(c.proof_algo.as_deref(), Some("md5"), "{c:#?}");
            assert_eq!(c.proof_digest.as_deref(), Some(md5.as_str()));
            assert_eq!(c.suggest, None, "remote copies are evidence, never actions");
        } else {
            assert_eq!(c.proof_algo.as_deref(), Some("blake3"), "{c:#?}");
            assert_eq!(c.proof_digest.as_deref(), Some(b3.as_str()));
        }
    }
    assert_eq!(g.copies.iter().filter(|c| c.keeper).count(), 1);
    assert_eq!(
        g.actionable_bytes,
        2 * BIG as u64,
        "the remote keeper is evidence; only the two local copies can ever be acted on"
    );
    assert!(r.unverifiable.is_empty(), "{:#?}", r.unverifiable);
}

#[test]
fn shell_md5_cross_verification_is_persisted_and_not_read_again() {
    let e = Estate::new("remote-md5-persist");
    let f = e.loc("A").join("f.bin");
    write(&f, &content(1));
    std::fs::File::options()
        .write(true)
        .open(&f)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(7200))
        .unwrap();
    e.add("A");
    let h = FakeHost::linux().with_tools(&["md5sum", "find", "stat"]);
    h.put("/storage/f.bin", &content(1), T0);
    e.add_remote(URL, &h).unwrap();

    let first = e.report(&Estate::opts());
    assert_eq!(first.groups.len(), 1, "{:#?}", first.groups);
    assert_eq!(first.groups[0].unique_copies, 2);
    let (md5_len, sha1_len, full_len): (Option<i64>, Option<i64>, Option<i64>) = e
        .idx
        .conn
        .query_row(
            "SELECT length(md5), length(sha1), length(full) FROM files f \
             JOIN locations l ON l.id = f.location_id \
             WHERE l.uuid = 'vol-A' AND f.path = 'f.bin'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(md5_len, Some(16));
    assert_eq!(sha1_len, None);
    assert_eq!(full_len, Some(32));

    let second = e.report(&Estate::opts());
    assert_eq!(second.groups.len(), 1, "{:#?}", second.groups);
    assert_eq!(second.groups[0].unique_copies, 2);
    assert!(
        e.reads().is_empty(),
        "persisted digests must make the second report read nothing: {:?}",
        e.reads()
    );
}

#[test]
fn shell_md5_cross_verification_rejects_different_bytes() {
    let e = Estate::new("remote-md5-different");
    write(&e.loc("A").join("f.bin"), &same_ends(1));
    e.add("A");
    let h = FakeHost::linux().with_tools(&["md5sum", "find", "stat"]);
    h.put("/storage/f.bin", &content(1), T0);
    e.add_remote(URL, &h).unwrap();

    let r = e.report(&Estate::opts());
    assert!(r.groups.is_empty(), "{:#?}", r.groups);
    assert!(
        r.unverifiable.is_empty(),
        "a reachable local file is decidable under the remote algorithm: {:#?}",
        r.unverifiable
    );
}

#[cfg(unix)]
#[test]
fn a_remote_row_never_takes_a_hash_from_a_local_file_at_the_same_path() {
    // The remote root is a path that also exists here, holding other bytes.
    let e = Estate::new("remote-shadow");
    let shadow = e.loc("shadow");
    write(&shadow.join("f.bin"), &same_ends(1));
    write(&e.loc("A").join("f.bin"), &content(1));
    e.add("A");
    let h = FakeHost::linux().with_tools(&["md5sum", "find", "stat"]);
    h.put(&format!("{}/f.bin", shadow.display()), &content(1), T0);
    let url = format!("ssh://dg-test/{}", shadow.display());
    let s = e.add_remote(&url, &h).unwrap();
    let rows = remote_rows(&e, &s.uuid);
    let md5 = FakeHost::digest("md5sum", &content(1));
    assert_eq!(rows[0].2.as_deref(), Some(&md5[..]));
    // A local scan, a report and a plan never read the local look-alike.
    e.add("A");
    let r = e.report(&Estate::opts());
    assert!(
        !e.reads().iter().any(|p| p.starts_with(&shadow)),
        "{:?}",
        e.reads()
    );
    assert_eq!(remote_rows(&e, &s.uuid)[0].2.as_deref(), Some(&md5[..]));
    assert_eq!(remote_rows(&e, &s.uuid)[0].3, "md5");
    assert_eq!(r.groups.len(), 1, "{:#?}", r.groups);
    assert_eq!(r.groups[0].unique_copies, 2, "{:#?}", r.groups[0]);
    assert!(r.unverifiable.is_empty(), "{:#?}", r.unverifiable);
}

#[test]
fn a_remote_location_is_its_own_device_per_filesystem() {
    use crate::index_report::{filesystem_of, remote_filesystem_evidence};
    assert_eq!(filesystem_of("ssh://dg-test/a1b2"), "ssh://dg-test/a1b2");
    assert_eq!(filesystem_of("ssh://dg-test/dev66"), "ssh://dg-test/dev66");
    assert_eq!(
        filesystem_of("ssh://dg-test/a1b2@root:%2Falpha"),
        "ssh://dg-test/a1b2"
    );
    assert_eq!(
        filesystem_of("adb://serial/a1b2@mount:%2Falpha"),
        "adb://serial/a1b2"
    );
    assert_eq!(
        filesystem_of("ssh://dg-test:/storage"),
        "ssh://dg-test:/storage"
    );
    assert_eq!(filesystem_of("ssh://dg-test:/a:b"), "ssh://dg-test:/a:b");
    assert_ne!(filesystem_of("ssh://a/1"), filesystem_of("ssh://b/1"));
    assert_eq!(
        filesystem_of("ssh://user@dg-test/a1b2@root:%2Falpha"),
        "ssh://user@dg-test/a1b2"
    );
    assert_eq!(
        filesystem_of("adb://192.0.2.1:5555/a1b2@mount:%2Falpha"),
        "adb://192.0.2.1:5555/a1b2"
    );
    assert_eq!(
        filesystem_of("ssh://dg-test:/storage/a@root:b"),
        "ssh://dg-test:/storage/a@root:b"
    );
    assert_eq!(
        remote_filesystem_evidence("ssh://dg-test/a1b2"),
        Some("ssh://dg-test/a1b2")
    );
    assert_eq!(
        remote_filesystem_evidence("ssh://dg-test/a1b2@root:%2Falpha"),
        Some("ssh://dg-test/a1b2")
    );
    assert_eq!(
        remote_filesystem_evidence("adb://192.0.2.1:5555/a1b2@mount:%2Falpha"),
        Some("adb://192.0.2.1:5555/a1b2")
    );
    assert_eq!(remote_filesystem_evidence("ssh://dg-test:/storage"), None);
    assert_eq!(
        remote_filesystem_evidence("adb://192.0.2.1:5555:/storage/x"),
        None
    );
}

fn scan_roots_of(e: &Estate, uuid: &str) -> Vec<String> {
    let mut st = e
        .idx
        .conn
        .prepare(
            "SELECT s.path FROM scan_roots s JOIN locations l ON l.id = s.location_id \
             WHERE l.uuid = ?1 ORDER BY s.path",
        )
        .unwrap();
    st.query_map([uuid], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn location_count(e: &Estate) -> i64 {
    e.idx
        .conn
        .query_row("SELECT COUNT(*) FROM locations", [], |r| r.get(0))
        .unwrap()
}

#[test]
fn two_folders_of_one_remote_filesystem_share_one_location_like_a_volume() {
    let e = Estate::new("remote-two-folders");
    let h = FakeHost::linux().with_mount(Some("/storage"));
    h.put("/storage/a/x", &content(1), T0);
    h.put("/storage/b/y", &content(1), T0);
    let sa = e.add_remote("ssh://dg-test//storage/a", &h).unwrap();
    let sb = e.add_remote("ssh://dg-test//storage/b", &h).unwrap();
    let uuid = "ssh://dg-test/a1b2c3d4";
    assert_eq!((sa.uuid.as_str(), sb.uuid.as_str()), (uuid, uuid));
    assert_eq!(sb.root, PathBuf::from("/storage"));
    assert_eq!(location_count(&e), 1);
    let (host, root, _) = loc_row(&e, uuid);
    assert_eq!(
        (host.as_str(), root.as_str()),
        ("ssh://dg-test", "/storage")
    );
    assert_eq!(scan_roots_of(&e, uuid), ["a", "b"]);
    let rows = remote_rows(&e, uuid);
    let paths: Vec<&str> = rows.iter().map(|r| r.0.as_str()).collect();
    assert_eq!(paths, ["a/x", "b/y"]);
    // Hashed on the host at mount + '/' + path.
    let hashed: Vec<String> = h
        .calls()
        .into_iter()
        .filter(|c| c.get(2).map(String::as_str) == Some(HASH_SCRIPT))
        .flat_map(|c| c[5..].to_vec())
        .collect();
    assert_eq!(hashed, ["/storage/a/x", "/storage/b/y"]);
    assert!(rows.iter().all(|r| r.2.is_some()));
    // A rescan of folder a after its file was removed drops only that row.
    h.remove("/storage/a/x");
    let s = e.add_remote("ssh://dg-test//storage/a", &h).unwrap();
    assert!(s.complete);
    assert_eq!((s.seen, s.vanished), (0, 1));
    let rows = remote_rows(&e, uuid);
    let paths: Vec<&str> = rows.iter().map(|r| r.0.as_str()).collect();
    assert_eq!(paths, ["b/y"], "b's rows stay");
    assert_eq!(scan_roots_of(&e, uuid), ["a", "b"]);
}

#[test]
fn unless_covered_respects_a_nested_remote_mount_and_exact_offline_roots() {
    let e = Estate::new("remote-covered-nested-mount");
    let h = FakeHost::linux()
        .with_mount(Some("/dev"))
        .with_nested_mount("/dev/shm", "beefc0de");
    h.put("/dev/parent/outer.bin", &content(1), T0);
    h.put("/dev/parent/sub/inner.bin", &content(1), T0);
    h.put("/dev/shm/target/shared.bin", &content(2), T0);

    // `/dev` is one filesystem. Its `find -xdev` scan cannot enter the
    // tmpfs mounted at `/dev/shm`, however closely the paths nest.
    let outer = e.add_remote("ssh://dg-test//dev/parent", &h).unwrap();
    let dev_uuid = "ssh://dg-test/a1b2c3d4";
    assert_eq!(outer.uuid, dev_uuid);
    assert_eq!(scan_roots_of(&e, dev_uuid), ["parent"]);
    assert_eq!(
        remote_rows(&e, dev_uuid)
            .iter()
            .map(|row| row.0.as_str())
            .collect::<Vec<_>>(),
        ["parent/outer.bin", "parent/sub/inner.bin"]
    );

    // A descendant on that same filesystem is covered by the recorded
    // mountpoint-relative scan root: no second scan is started.
    let finds_before = h.count(|c| c.first().map(String::as_str) == Some("find"));
    let child = crate::index::remote_scan_unless_covered_with(
        &e.idx,
        "ssh://dg-test//dev/parent/sub",
        &h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap();
    assert!(matches!(
        child,
        crate::index::RemoteIndexOutcome::AlreadyCovered { ref uuid } if uuid == dev_uuid
    ));
    assert_eq!(
        h.count(|c| c.first().map(String::as_str) == Some("find")),
        finds_before,
        "covered same-filesystem descendant was scanned again"
    );

    // Auto mode proves the same coverage through the read-only shell tier
    // first. It must not upload an agent when no scan is needed.
    let covered_auto = crate::index::remote_scan_unless_covered_with(
        &e.idx,
        "ssh://dg-test//dev/parent/sub",
        &h,
        AgentMode::Auto,
        Some(&test_bin()),
        &Progress::default(),
    )
    .unwrap();
    assert!(matches!(
        covered_auto,
        crate::index::RemoteIndexOutcome::AlreadyCovered { ref uuid } if uuid == dev_uuid
    ));
    assert_eq!(h.count(|c| kind(c) == "upload"), 0);

    // The nested tmpfs target is not covered by the `/dev/parent` scan
    // root: the first conditional scan must really scan it as another
    // remote filesystem.
    let target = "ssh://dg-test//dev/shm/target";
    let first = crate::index::remote_scan_unless_covered_with(
        &e.idx,
        target,
        &h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap();
    let nested_uuid = "ssh://dg-test/beefc0de";
    match first {
        crate::index::RemoteIndexOutcome::Indexed(scan) => {
            assert_eq!(scan.uuid, nested_uuid);
            assert_eq!(scan.root, PathBuf::from("/dev/shm"));
        }
        crate::index::RemoteIndexOutcome::AlreadyCovered { uuid } => {
            panic!("nested mount was wrongly covered by {uuid}")
        }
    }
    assert_eq!(scan_roots_of(&e, nested_uuid), ["target"]);
    assert_eq!(
        remote_rows(&e, nested_uuid)
            .iter()
            .map(|row| row.0.as_str())
            .collect::<Vec<_>>(),
        ["target/shared.bin"]
    );

    // Once that exact canonical scan root is recorded, a host that cannot
    // be reached still yields the estate-wide indexed evidence. The probe is
    // attempted first (an online remount must not be hidden), but no scan is
    // started after the transport failure.
    h.down.store(true, std::sync::atomic::Ordering::SeqCst);
    let finds_before = h.count(|c| c.first().map(String::as_str) == Some("find"));
    let offline = crate::index::remote_scan_unless_covered_with(
        &e.idx,
        target,
        &h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap();
    assert_eq!(
        h.count(|c| c.first().map(String::as_str) == Some("find")),
        finds_before,
        "offline exact root was scanned again"
    );
    match offline {
        crate::index::RemoteIndexOutcome::AlreadyCovered { uuid } => {
            assert_eq!(uuid, nested_uuid)
        }
        crate::index::RemoteIndexOutcome::Indexed(_) => {
            panic!("an offline exact scan root was scanned again")
        }
    }
}

#[test]
fn a_tiny_remote_scan_in_a_large_location_does_not_scan_the_backlog() {
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
    use std::sync::Arc;

    let mut e = Estate::new("remote-large-location");
    let h = FakeHost::linux().with_mount(Some("/storage"));
    for i in 0..5 {
        h.put(&format!("/storage/target/f{i}"), &vec![b'x'; 100 + i], T0);
    }
    let url = "ssh://dg-test//storage/target";
    let first = e.add_remote(url, &h).unwrap();
    assert_eq!((first.new, first.hashed), (5, Some(0)));
    let loc: i64 = e
        .idx
        .conn
        .query_row(
            "SELECT id FROM locations WHERE uuid = ?1",
            [first.uuid.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    let tx = e.idx.conn.unchecked_transaction().unwrap();
    {
        let mut ins = tx
            .prepare(
                "INSERT INTO files (location_id, path, size, mtime_ns, dev, ino, seen, coordinate_version, subvol) \
                 VALUES (?1, ?2, ?3, 1, 0, ?4, 1, 1, -1)",
            )
            .unwrap();
        for i in 0..50_000i64 {
            ins.execute(rusqlite::params![
                loc,
                format!("backlog/{i}"),
                10_000 + (i % 100),
                i + 1
            ])
            .unwrap();
        }
    }
    tx.commit().unwrap();
    let sqlite_ops = Arc::new(AtomicUsize::new(0));
    let counted = sqlite_ops.clone();
    e.idx
        .conn
        .progress_handler(
            100,
            Some(move || {
                counted.fetch_add(1, AtomicOrdering::Relaxed);
                false
            }),
        )
        .unwrap();
    let again = e.add_remote(url, &h).unwrap();
    e.idx
        .conn
        .progress_handler(0, None::<fn() -> bool>)
        .unwrap();
    assert_eq!(
        (
            again.seen,
            again.unchanged,
            again.new,
            again.changed,
            again.hashed
        ),
        (5, 5, 0, 0, Some(0))
    );
    let ops = sqlite_ops.load(AtomicOrdering::Relaxed) * 100;
    assert!(
        ops < 20_000,
        "targeted remote scan SQLite work must not scale with the 50k-row backlog: ~{ops} VM ops"
    );

    h.put("/storage/target/new-file", b"new", T0 + 1);
    sqlite_ops.store(0, AtomicOrdering::Relaxed);
    let counted_insert = sqlite_ops.clone();
    e.idx
        .conn
        .progress_handler(
            100,
            Some(move || {
                counted_insert.fetch_add(1, AtomicOrdering::Relaxed);
                false
            }),
        )
        .unwrap();
    let inserted = e.add_remote(url, &h).unwrap();
    e.idx
        .conn
        .progress_handler(0, None::<fn() -> bool>)
        .unwrap();
    assert_eq!(
        (
            inserted.seen,
            inserted.unchanged,
            inserted.new,
            inserted.changed,
            inserted.hashed
        ),
        (6, 5, 1, 0, Some(0))
    );
    let inserted_ino: i64 = e
        .idx
        .conn
        .query_row(
            "SELECT ino FROM files WHERE location_id = ?1 AND path = 'target/new-file'",
            [loc],
            |r| r.get(0),
        )
        .unwrap();
    assert_ne!(inserted_ino, 0, "the inserted row exercises inode lookup");
    let insert_ops = sqlite_ops.load(AtomicOrdering::Relaxed) * 100;
    assert!(
        insert_ops < 20_000,
        "a scan inserting one row must use the inode index rather than scan the 50k-row backlog: ~{insert_ops} VM ops"
    );

    h.put_ino(
        "/storage/target/new-file",
        b"changed",
        T0 + 2,
        inserted_ino as u64,
    );
    sqlite_ops.store(0, AtomicOrdering::Relaxed);
    let counted_change = sqlite_ops.clone();
    e.idx
        .conn
        .progress_handler(
            100,
            Some(move || {
                counted_change.fetch_add(1, AtomicOrdering::Relaxed);
                false
            }),
        )
        .unwrap();
    let changed = e.add_remote(url, &h).unwrap();
    e.idx
        .conn
        .progress_handler(0, None::<fn() -> bool>)
        .unwrap();
    assert_eq!(
        (
            changed.seen,
            changed.unchanged,
            changed.new,
            changed.changed,
            changed.hashed
        ),
        (6, 5, 0, 1, Some(0))
    );
    let change_ops = sqlite_ops.load(AtomicOrdering::Relaxed) * 100;
    assert!(
        change_ops < 20_000,
        "a scan changing one row must use the inode index rather than scan the 50k-row backlog: ~{change_ops} VM ops"
    );
    let backlog: i64 = e
        .idx
        .conn
        .query_row(
            "SELECT COUNT(*) FROM files WHERE path >= 'backlog/' AND path < 'backlog0'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(backlog, 50_000, "outside rows are not vanish-cleaned");
}

#[test]
fn a_gnu_host_uuid_is_exactly_host_and_filesystem_id() {
    let e = Estate::new("remote-uuid-gnu");
    let h = FakeHost::linux().with_mount(Some("/storage"));
    h.put("/storage/f.bin", b"f", T0);
    let s = e.add_remote(URL, &h).unwrap();
    let uuid = "ssh://dg-test/a1b2c3d4";
    assert_eq!(s.uuid, uuid);
    assert_eq!(scan_roots_of(&e, uuid), [""]);
    assert_eq!(remote_rows(&e, uuid)[0].0, "f.bin");
}

#[test]
fn the_same_filesystem_id_at_another_mountpoint_is_not_coverage() {
    let e = Estate::new("remote-bind-namespace");
    // The same fsid at two mountpoints is how a bind/subtree mount appears.
    // Scan roots are relative to their mountpoint, so sharing one location
    // would compare paths in two different coordinate namespaces.
    let h = FakeHost::linux()
        .with_mount(Some("/full"))
        .with_nested_mount_same_fsid_for_test("/home", "/subhome");
    h.put("/home/u/shared.bin", &content(1), T0);
    h.put("/full/other/shared.bin", &content(1), T0);
    let first = e.add_remote("ssh://dg-test//home/u", &h).unwrap();
    assert_eq!(first.uuid, "ssh://dg-test/a1b2c3d4@root:%2Fsubhome");
    let outcome = crate::index::remote_scan_unless_covered_with(
        &e.idx,
        "ssh://dg-test//full/other",
        &h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap();
    match outcome {
        crate::index::RemoteIndexOutcome::Indexed(scan) => {
            assert_eq!(scan.uuid, "ssh://dg-test/a1b2c3d4")
        }
        crate::index::RemoteIndexOutcome::AlreadyCovered { uuid } => {
            panic!("another mount namespace was wrongly covered by {uuid}")
        }
    }
    assert_eq!(location_count(&e), 2);
}

#[test]
fn a_rebind_of_the_same_mountpoint_to_another_subtree_is_not_coverage() {
    let e = Estate::new("remote-rebind-namespace");
    let h = FakeHost::linux()
        .with_mount(Some("/"))
        .with_nested_mount_same_fsid_for_test("/mnt", "/alpha");
    h.put("/mnt/alpha.bin", &content(1), T0);
    let first = e.add_remote("ssh://dg-test//mnt", &h).unwrap();
    assert_eq!(first.uuid, "ssh://dg-test/a1b2c3d4@root:%2Falpha");

    // The mountpoint and fsid stay exactly the same, but the exposed
    // subtree changes. Treating the old scan as coverage would omit the new
    // namespace entirely.
    h.remove("/mnt/alpha.bin");
    h.put("/mnt/beta.bin", &content(2), T0);
    h.rebind_same_fsid_mount_for_test("/mnt", "/beta");
    let finds_before = h.count(|c| c.first().map(String::as_str) == Some("find"));
    let outcome = crate::index::remote_scan_unless_covered_with(
        &e.idx,
        "ssh://dg-test//mnt",
        &h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap();
    match outcome {
        crate::index::RemoteIndexOutcome::Indexed(scan) => {
            assert_eq!(scan.uuid, "ssh://dg-test/a1b2c3d4@root:%2Fbeta")
        }
        crate::index::RemoteIndexOutcome::AlreadyCovered { uuid } => {
            panic!("a rebound subtree was wrongly covered by {uuid}")
        }
    }
    assert_eq!(
        h.count(|c| c.first().map(String::as_str) == Some("find")),
        finds_before + 1
    );
    assert_eq!(location_count(&e), 2);
}

#[test]
fn remote_availability_knows_which_subtree_a_mountpoint_exposes_now() {
    let h = FakeHost::linux()
        .with_mount(Some("/"))
        .with_nested_mount_same_fsid_for_test("/mnt", "/alpha");
    h.put("/mnt/f.bin", b"f", T0);
    let host = "ssh://dg-test";
    let alpha = "ssh://dg-test/a1b2c3d4@root:%2Falpha";
    let beta = "ssh://dg-test/a1b2c3d4@root:%2Fbeta";
    assert!(remote_location_online(&h, host, "/mnt", alpha));
    assert!(!remote_location_online(&h, host, "/mnt", beta));

    h.rebind_same_fsid_mount_for_test("/mnt", "/beta");
    assert!(!remote_location_online(&h, host, "/mnt", alpha));
    assert!(remote_location_online(&h, host, "/mnt", beta));
    // A fallback uuid carries no filesystem identity; it keeps its old
    // reachability-only meaning rather than inventing one.
    assert!(remote_location_online(
        &h,
        host,
        "/mnt",
        "ssh://dg-test:/mnt"
    ));
}

#[test]
fn the_same_remote_inode_is_one_physical_copy_across_subtree_namespaces() {
    let e = Estate::new("remote-bind-inode");
    let h = FakeHost::linux()
        .with_mount(Some("/"))
        .with_nested_mount_same_fsid_for_test("/a", "/alpha")
        .with_nested_mount_same_fsid_for_test("/b", "/beta");
    // A hardlink inside one filesystem can be visible through two different
    // bind subtrees. The path namespaces differ, but the inode is still one
    // physical copy.
    h.put_ino("/a/x.bin", &content(1), T0, 4242);
    h.put_ino("/b/y.bin", &content(1), T0, 4242);
    h.put_ino("/c/z.bin", &content(1), T0, 5252);
    let a = e.add_remote("ssh://dg-test//a", &h).unwrap();
    let b = e.add_remote("ssh://dg-test//b", &h).unwrap();
    let c = e.add_remote("ssh://dg-test//c", &h).unwrap();
    assert_eq!(a.uuid, "ssh://dg-test/a1b2c3d4@root:%2Falpha");
    assert_eq!(b.uuid, "ssh://dg-test/a1b2c3d4@root:%2Fbeta");
    assert_eq!(c.uuid, "ssh://dg-test/a1b2c3d4");

    let r = e.report(&Estate::opts());
    assert_eq!(r.groups.len(), 1, "{:#?}", r.groups);
    assert_eq!(r.groups[0].unique_copies, 2, "{:#?}", r.groups[0]);
    assert!(
        r.groups[0]
            .copies
            .iter()
            .any(|copy| copy.shared_inodes.len() == 1),
        "{:#?}",
        r.groups[0].copies
    );
}

fn assert_unknown_mountinfo_scans_again(
    name: &str,
    url: &str,
    mount: Option<&str>,
    mode: AgentMode,
) {
    let e = Estate::new(name);
    let h = FakeHost::linux()
        .with_mount(mount)
        .without_mountinfo_for_test();
    h.put("/storage/f.bin", b"f", T0);
    e.add_remote(url, &h).unwrap();
    let finds_before = h.count(|c| c.first().map(String::as_str) == Some("find"));
    let again = crate::index::remote_scan_unless_covered_with(
        &e.idx,
        url,
        &h,
        mode,
        None,
        &Progress::default(),
    )
    .unwrap();
    assert!(matches!(
        again,
        crate::index::RemoteIndexOutcome::Indexed(_)
    ));
    assert_eq!(
        h.count(|c| c.first().map(String::as_str) == Some("find")),
        finds_before + 1
    );
}

#[test]
fn unknown_mountinfo_never_satisfies_live_coverage_in_either_tier() {
    for (name, mode) in [
        ("remote-unknown-subtree-never", AgentMode::Never),
        ("remote-unknown-subtree-auto", AgentMode::Auto),
    ] {
        assert_unknown_mountinfo_scans_again(name, URL, Some("/storage"), mode);
    }
}

#[test]
fn unknown_mountinfo_at_the_root_mount_never_satisfies_live_coverage() {
    // `/` can itself expose a btrfs subvolume or bind root. Without
    // mountinfo that is unknown too, so even the bare-fsid namespace cannot
    // skip an online scan.
    for (name, mode) in [
        ("remote-unknown-root-never", AgentMode::Never),
        ("remote-unknown-root-auto", AgentMode::Auto),
    ] {
        assert_unknown_mountinfo_scans_again(name, URL, Some("/"), mode);
    }
}

#[test]
fn raw_non_utf8_mountinfo_roots_do_not_collide_with_valid_text() {
    let e = Estate::new("remote-mountinfo-byte-injective");
    let h = FakeHost::linux().with_nested_mount_same_fsid_for_test("/storage", "/alpha");
    h.put("/storage/f.bin", b"f", T0);
    // First generation: the exposed subtree contains valid UTF-8 U+FFFD.
    h.set_mountinfo_root_bytes_for_test("/alpha-\u{fffd}".as_bytes());
    let first = e.add_remote(URL, &h).unwrap();
    assert_eq!(first.uuid, "ssh://dg-test/a1b2c3d4@root:%2Falpha-%EF%BF%BD");
    // Same mountpoint and fsid, but now the raw exposed byte is 0xff. These
    // are different filesystem subtrees; coverage must scan rather than
    // collapse both through replacement-character decoding.
    h.set_mountinfo_root_bytes_for_test(b"/alpha-\xff");
    let finds_before = h.count(|c| c.first().map(String::as_str) == Some("find"));
    let again = crate::index::remote_scan_unless_covered_with(
        &e.idx,
        URL,
        &h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap();
    match again {
        crate::index::RemoteIndexOutcome::Indexed(scan) => {
            assert_eq!(scan.uuid, "ssh://dg-test/a1b2c3d4@root:%2Falpha-%FF")
        }
        crate::index::RemoteIndexOutcome::AlreadyCovered { .. } => {
            panic!("distinct raw and replacement-text roots were collapsed")
        }
    }
    assert_eq!(
        h.count(|c| c.first().map(String::as_str) == Some("find")),
        finds_before + 1
    );
}

#[test]
fn a_legacy_fsid_location_is_not_guessed_into_a_subtree_namespace() {
    let e = Estate::new("remote-uuid-legacy-subtree");
    let h = FakeHost::linux()
        .with_mount(Some("/"))
        .with_nested_mount_same_fsid_for_test("/storage", "/substorage");
    h.put("/storage/f.bin", b"f", T0);
    e.idx
        .conn
        .execute(
            "INSERT INTO locations (uuid, host, root, online)              VALUES ('ssh://dg-test/a1b2c3d4', 'ssh://dg-test', '/storage', 1)",
            [],
        )
        .unwrap();
    let s = e.add_remote(URL, &h).unwrap();
    let uuid = "ssh://dg-test/a1b2c3d4@root:%2Fsubstorage";
    assert_eq!(s.uuid, uuid);
    assert_eq!(scan_roots_of(&e, uuid), [""]);
    // Rows written before mountinfo roots were part of the identity cannot
    // prove which subtree they describe. They are left where they are rather
    // than relabelled into a namespace they may not belong to.
    let legacy_exists: i64 = e
        .idx
        .conn
        .query_row(
            "SELECT COUNT(*) FROM locations WHERE uuid = 'ssh://dg-test/a1b2c3d4'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(legacy_exists, 1);
}

#[test]
fn without_a_usable_filesystem_id_the_uuid_is_host_and_folder() {
    let hosts = [
        // stat answers no dialect: no fs id at all.
        FakeHost::linux().with_stat("none"),
        // fs id known, mountpoint not obtainable.
        FakeHost::linux().with_mount(None),
        // fs id known, "mountpoint" not a prefix of the folder.
        FakeHost::linux().with_mount(Some("/elsewhere")),
    ];
    for (i, h) in hosts.iter().enumerate() {
        let e = Estate::new(&format!("remote-uuid-root-{i}"));
        h.put("/storage/sub/f.bin", b"f", T0);
        let s = e.add_remote(URL, h).unwrap();
        assert_eq!(s.uuid, "ssh://dg-test:/storage", "host {i}");
        let (_, root, _) = loc_row(&e, "ssh://dg-test:/storage");
        assert_eq!(root, "/storage", "host {i}");
        assert_eq!(
            scan_roots_of(&e, "ssh://dg-test:/storage"),
            [""],
            "host {i}"
        );
        assert_eq!(remote_rows(&e, "ssh://dg-test:/storage")[0].0, "sub/f.bin");
    }
}

// ---- plan and apply --------------------------------------------------

fn policy(min: u64) -> Policy {
    Policy {
        min_copies: min,
        distinct: Distinct::None,
        locations: Vec::new(),
    }
}

#[cfg(unix)]
#[test]
fn plan_marks_remote_copies_and_apply_skips_them_explicitly() {
    let e = Estate::new("remote-apply");
    write(&e.loc("A").join("f.bin"), &content(1));
    write(&e.loc("A").join("g.bin"), &content(1));
    e.add("A");
    let h = FakeHost::linux();
    h.put("/storage/f.bin", &content(1), T0);
    e.add_remote(URL, &h).unwrap();
    let plan = e
        .with_probe(|p| plan_with(&e.idx, &policy(1), &Progress::default(), p))
        .unwrap();
    assert_eq!(plan.groups.len(), 1);
    let g = &plan.groups[0];
    // The local copy is kept (a copy we can verify and reach), the other
    // local one is quarantined, the remote one is listed but marked.
    assert_eq!(g.kept.len(), 1);
    assert!(!g.kept[0].remote);
    assert_eq!(g.kept[0].path, e.loc("A").join("f.bin"));
    let remote: Vec<_> = g.actions.iter().filter(|a| a.remote).collect();
    assert_eq!(remote.len(), 1);
    assert_eq!(remote[0].path, PathBuf::from("/storage/f.bin"));
    assert_eq!(remote[0].location_uuid, UUID);
    assert_eq!(plan.summary.actions, 1, "local actions only");
    assert_eq!(plan.summary.remote_actions, 1);
    assert_eq!(plan.summary.quarantine_bytes, BIG as u64);
    let json = serde_json::to_value(&plan).unwrap();
    assert_eq!(
        json["groups"][0]["actions"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|a| a["remote"] == true)
            .count(),
        1
    );

    let path = e.dir.join("plan.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&plan).unwrap()).unwrap();
    // Dry run: reported, nothing written.
    let dry = e
        .with_probe(|p| {
            apply_with(
                &path,
                &e.idx,
                &ApplyOptions {
                    dry_run: true,
                    paranoid: false,
                },
                p,
            )
        })
        .unwrap();
    assert_eq!(dry.count(Status::RemoteSkipped), 1);
    assert!(!crate::apply::journal_path(&path).exists());
    let run = e
        .with_probe(|p| apply_with(&path, &e.idx, &ApplyOptions::default(), p))
        .unwrap();
    assert_eq!(run.count(Status::Done), 1);
    assert_eq!(run.count(Status::RemoteSkipped), 1);
    assert!(!run.has_errors());
    let j = read_journal(&crate::apply::journal_path(&path)).unwrap();
    let skipped: Vec<_> = j
        .iter()
        .filter(|l| l.status == Status::RemoteSkipped)
        .collect();
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0].from, PathBuf::from("/storage/f.bin"));
    assert_eq!(skipped[0].to, None);
    // The fake host was only read.
    assert!(h.files.lock().unwrap().contains_key("/storage/f.bin"));
    // undo ignores it.
    let u = crate::apply::undo(&crate::apply::journal_path(&path), false).unwrap();
    assert_eq!(u.count(Status::Undone), 1);
}

#[test]
fn a_remote_md5_group_is_planned_but_every_action_is_skipped() {
    let e = Estate::new("remote-md5-plan");
    let h = FakeHost::linux().with_tools(&["md5sum", "find", "stat"]);
    h.put("/storage/a.bin", &content(1), T0);
    h.put("/storage/b.bin", &content(1), T0);
    e.add_remote(URL, &h).unwrap();
    e.idx
        .configure(UUID, Some(Role::Normal), "ssh://dg-test")
        .unwrap();
    let plan = e
        .with_probe(|p| plan_with(&e.idx, &policy(1), &Progress::default(), p))
        .unwrap();
    assert_eq!(plan.groups.len(), 1);
    let g = &plan.groups[0];
    assert_eq!(g.algo, "md5");
    assert_eq!(g.hash.len(), 32);
    assert_eq!(g.proof_algos, ["md5"]);
    assert!(g.kept[0].remote);
    assert_eq!(g.kept[0].proof_algo.as_deref(), Some("md5"));
    assert_eq!(g.kept[0].proof_digest.as_deref(), Some(g.hash.as_str()));
    assert!(g.actions.iter().all(|a| a.remote));
    assert!(g
        .actions
        .iter()
        .all(|a| a.proof_algo.as_deref() == Some("md5")));
    assert!(g
        .actions
        .iter()
        .all(|a| a.proof_digest.as_deref() == Some(g.hash.as_str())));
    assert_eq!(plan.summary.actions, 0);
    let path = e.dir.join("plan.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&plan).unwrap()).unwrap();
    let run = e
        .with_probe(|p| apply_with(&path, &e.idx, &ApplyOptions::default(), p))
        .unwrap();
    assert_eq!(run.count(Status::RemoteSkipped), 1);
    assert_eq!(run.outcomes.len(), 1);
}

#[test]
fn a_cross_verified_mixed_group_keeps_per_copy_proof_in_the_plan() {
    let e = Estate::new("remote-md5-mixed-plan");
    write(&e.loc("A").join("f.bin"), &content(1));
    write(&e.loc("A").join("g.bin"), &content(1));
    e.add("A");
    let h = FakeHost::linux().with_tools(&["md5sum", "find", "stat"]);
    h.put("/storage/f.bin", &content(1), T0);
    e.add_remote(URL, &h).unwrap();
    let plan = e
        .with_probe(|p| plan_with(&e.idx, &policy(1), &Progress::default(), p))
        .unwrap();
    let g = &plan.groups[0];
    assert_eq!(g.algo, "blake3");
    assert_eq!(g.proof_algos, ["blake3", "md5"]);
    let b3 = blake3::hash(&content(1)).to_hex().to_string();
    let md5 = hex(&FakeHost::digest("md5sum", &content(1)));
    let copies = g
        .kept
        .iter()
        .map(|k| (k.remote, k.proof_algo.as_deref(), k.proof_digest.as_deref()))
        .chain(
            g.actions
                .iter()
                .map(|a| (a.remote, a.proof_algo.as_deref(), a.proof_digest.as_deref())),
        );
    let mut saw_local = false;
    let mut saw_remote = false;
    for (remote, algo, digest) in copies {
        if remote {
            saw_remote = true;
            assert_eq!(algo, Some("md5"));
            assert_eq!(digest, Some(md5.as_str()));
        } else {
            saw_local = true;
            assert_eq!(algo, Some("blake3"));
            assert_eq!(digest, Some(b3.as_str()));
        }
    }
    assert!(saw_local && saw_remote, "{g:#?}");
}

#[test]
fn every_remote_command_of_a_whole_run_is_read_only() {
    let e = Estate::new("remote-readonly");
    write(&e.loc("A").join("f.bin"), &content(1));
    e.add("A");
    for h in [FakeHost::linux(), FakeHost::bsd()] {
        h.put("/storage/f.bin", &content(1), T0);
        h.put("/storage/g.bin", &content(1), T0);
        e.add_remote(URL, &h).unwrap();
        e.add_remote(URL, &h).unwrap();
        let _ = remote_online(&h, "/storage");
        assert!(h.calls().len() >= 4);
        for argv in h.calls() {
            for w in &argv {
                for bad in [
                    "rm", "mv", "-delete", "-exec", "-execdir", "-ok", "tee", "dd",
                ] {
                    assert_ne!(w, bad, "{argv:?}");
                }
                // Only output to /dev/null or another descriptor — never a file.
                let stripped = w
                    .replace("2>/dev/null", "")
                    .replace(">/dev/null", "")
                    .replace("2>&1", "");
                assert!(!stripped.contains('>'), "redirect to a file: {argv:?}");
                for bad in ["rm ", "mv ", "chmod", "truncate", "touch "] {
                    assert!(!w.contains(bad), "{argv:?}");
                }
            }
        }
    }
}

#[test]
#[cfg(unix)]
fn the_real_fallback_commands_list_a_local_folder_without_printf() {
    use std::os::unix::fs::MetadataExt;
    let e = Estate::new("remote-local-fallback");
    let root = e.loc("r");
    write(&root.join("a.bin"), &content(1));
    write(&root.join("sub dir/it's\nb.bin"), &content(2));
    let mut c = probe(&LocalExec).unwrap();
    if c.stat != StatFlavor::Gnu {
        return; // this machine's stat is not GNU-style: nothing to run
    }
    c.find_printf = false; // force `-print0` + the real STAT_SCRIPT
    let mut l = enum_remote(&LocalExec, &c, root.to_str().unwrap()).unwrap();
    assert!(l.complete);
    assert_eq!(l.skipped, 0);
    l.files.sort_by(|a, b| a.path.cmp(&b.path));
    let names: Vec<&str> = l.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(names, ["a.bin", "sub dir/it's\nb.bin"]);
    for f in &l.files {
        let m = std::fs::metadata(root.join(&f.path)).unwrap();
        assert_eq!((f.size, f.ino), (m.len(), m.ino()));
        assert_eq!(
            f.mtime_ns,
            m.mtime() as u64 * 1_000_000_000,
            "whole seconds"
        );
    }
}

// ---- the agent tier (M5) ---------------------------------------------

use crate::remote::{AgentBinary, AgentMode};
use std::sync::atomic::Ordering as AtomicOrdering;

fn test_bin() -> AgentBinary {
    AgentBinary {
        bytes: b"\x7fELF not really an agent, only bytes to upload".to_vec(),
        ver: env!("CARGO_PKG_VERSION").into(),
        os: "Linux".into(),
        arch: "x86_64".into(),
    }
}

fn x86() -> FakeHost {
    FakeHost::linux().with_arch("x86_64")
}

/// The kind of call: `probe`, `locate`, `upload`, `agent`, or the program.
fn kind(argv: &[String]) -> String {
    match argv {
        [sh, c, s, ..] if sh == "sh" && c == "-c" => match s.as_str() {
            s if s == PROBE_SCRIPT => "probe".into(),
            s if s == LOCATE_SCRIPT => "locate".into(),
            s if s == UPLOAD_SCRIPT => "upload".into(),
            s if s == RESOLVE_SCRIPT => "resolve".into(),
            s if s == HASH_SCRIPT => "hash".into(),
            s if s == STAT_SCRIPT => "stat".into(),
            _ => "sh?".into(),
        },
        [_, a] if a == "agent" => "agent".into(),
        [p, ..] => p.clone(),
        [] => String::new(),
    }
}

fn kinds(h: &FakeHost) -> Vec<String> {
    h.calls().iter().map(|c| kind(c)).collect()
}

#[test]
fn the_probe_tells_os_and_arch_even_without_hash_tools() {
    let h = x86().with_tools(&["find", "stat"]);
    let (info, caps) = probe_host(&h).unwrap();
    assert_eq!((info.os.as_str(), info.arch.as_str()), ("Linux", "x86_64"));
    // The shell tier is unusable, but that is not the probe's verdict on
    // the host: the agent tier may still serve it.
    assert_eq!(caps.unwrap_err().kind(), io::ErrorKind::Unsupported);
    assert!(PROBE_SCRIPT.contains("uname -m"));
    assert_eq!(h.calls().len(), 1, "still one call");
}

#[test]
fn the_agent_file_name_is_content_addressed() {
    let b = test_bin();
    let hex8 = &blake3::hash(&b.bytes).to_hex()[..8];
    assert_eq!(
        b.name(),
        format!("diskghost-agent-{}-{hex8}", env!("CARGO_PKG_VERSION"))
    );
    let mut other = test_bin();
    other.bytes.push(0);
    assert_ne!(other.name(), b.name());
    assert!(!b.name().contains(' ') && !b.name().contains('/'));
}

#[test]
fn ensure_agent_locates_uploads_then_says_hello_in_that_order() {
    let h = x86();
    let b = test_bin();
    let (info, _) = probe_host(&h).unwrap();
    let p = ensure_agent(&h, &info, &b).unwrap().expect("agent");
    let want = format!("/home/u/.cache/diskghost/{}", b.name());
    assert_eq!(p, PathBuf::from(&want));
    assert_eq!(kinds(&h), ["probe", "locate", "upload", "agent"]);
    let calls = h.calls();
    // The upload: one script, streamed via stdin, into the cache dir only.
    let up = &calls[2];
    assert_eq!(&up[4..], [b.name(), b.bytes.len().to_string()]);
    let s = &up[2];
    let at = |n: &str| s.find(n).unwrap_or_else(|| panic!("{n} in {s}"));
    assert!(s.contains(r#""$HOME/.cache/diskghost""#), "{s}");
    assert!(at("mkdir -p") < at("cat >") && at("cat >") < at("chmod 755"));
    assert!(at("chmod 755") < at("mv -n"));
    assert_eq!(h.inputs.lock().unwrap()[0], b.bytes, "binary sent on stdin");
    assert_eq!(h.cache.lock().unwrap().get(&want), Some(&b.bytes));
    // The hello: run the uploaded file itself.
    assert_eq!(calls[3], [want.clone(), "agent".into()]);
    let hello = String::from_utf8(h.inputs.lock().unwrap()[1].clone()).unwrap();
    assert!(hello.contains(r#""op":"hello""#), "{hello}");
}

#[test]
fn an_agent_only_host_is_online_through_the_agent_tier() {
    // Only the commands LOCATE/UPLOAD need exist: no find, stat or checksum
    // tool. The shell tier can never resolve filesystem identity there, but
    // the agent that scanned the location can.
    let h = x86().with_tools(&[]);
    h.put("/storage/a.bin", b"a", T0);
    let b = test_bin();
    let uuid = "ssh://dg-test/a1b2c3d4";
    assert!(remote_location_online_agent(
        &h,
        "ssh://dg-test",
        "/storage",
        uuid,
        Some(&b)
    ));
    assert!(kinds(&h).contains(&"agent".to_string()));
    assert!(!kinds(&h).contains(&"find".to_string()));
    assert!(!remote_location_online_agent(
        &h,
        "ssh://dg-test",
        "/storage",
        "ssh://dg-test/deadbeef",
        Some(&b)
    ));
    // No configured scan agent means no agent fallback at all: a frontend
    // must never upload an executable that cannot serve the agent protocol.
    assert!(!remote_location_online_agent(
        &h,
        "ssh://dg-test",
        "/storage",
        uuid,
        None
    ));
    // adb is deliberately shell-only; without shell tools it stays offline
    // rather than secretly changing transport rules.
    assert!(!remote_location_online_agent(
        &h,
        "adb://serial",
        "/storage",
        "adb://serial/a1b2c3d4",
        Some(&b)
    ));
}

#[test]
fn a_second_run_reuses_the_uploaded_agent() {
    let h = x86();
    let b = test_bin();
    let (info, _) = probe_host(&h).unwrap();
    let first = ensure_agent(&h, &info, &b).unwrap();
    h.calls.lock().unwrap().clear();
    let again = ensure_agent(&h, &info, &b).unwrap();
    assert_eq!(first, again);
    assert_eq!(kinds(&h), ["locate", "agent"], "no second upload");
}

#[test]
fn unsupported_os_or_arch_never_uploads() {
    let b = test_bin();
    for h in [
        FakeHost::linux().with_arch("aarch64"),
        FakeHost::linux(), // no arch told
        FakeHost::bsd().with_arch("x86_64"),
    ] {
        let (info, _) = probe_host(&h).unwrap();
        assert_eq!(ensure_agent(&h, &info, &b).unwrap(), None);
        assert_eq!(kinds(&h), ["probe"], "{info:?}");
    }
    // A local binary for another target is not offered either.
    let h = x86();
    let (info, _) = probe_host(&h).unwrap();
    let mut arm = test_bin();
    arm.arch = "aarch64".into();
    assert_eq!(ensure_agent(&h, &info, &arm).unwrap(), None);
    assert_eq!(kinds(&h), ["probe"]);
}

#[test]
fn a_hello_mismatch_falls_back_to_the_shell_and_records_it() {
    let e = Estate::new("agent-mismatch");
    let h = x86();
    h.put("/storage/a.bin", &content(1), T0);
    h.put("/storage/b.bin", &content(1), T0);
    *h.hello.lock().unwrap() = Some(
        r#"{"v":1,"agent":"diskghost","ver":"0.0.1","os":"linux","arch":"x86_64","blake3":true}"#
            .into(),
    );
    let b = test_bin();
    let (info, _) = probe_host(&h).unwrap();
    assert_eq!(ensure_agent(&h, &info, &b).unwrap(), None);
    let s = e
        .add_remote_via(URL, &h, AgentMode::Auto, Some(&b))
        .unwrap();
    assert_eq!(s.transport.as_deref(), Some("shell"));
    let note = s.agent_note.clone().expect("the fallback is explained");
    assert!(note.contains("0.0.1") && note.contains("hello"), "{note}");
    assert_eq!((s.seen, s.hashed), (2, Some(2)));
    assert_eq!(transport_of(&e, UUID), "shell");
    // The broken agent is not uploaded again on the next run.
    let uploads = h.count(|c| kind(c) == "upload");
    e.add_remote_via(URL, &h, AgentMode::Auto, Some(&b))
        .unwrap();
    assert_eq!(h.count(|c| kind(c) == "upload"), uploads);
    assert_eq!(uploads, 1);
}

#[test]
fn a_failed_upload_falls_back_to_the_shell() {
    let e = Estate::new("agent-upload-fail");
    let h = x86();
    h.upload_fail.store(true, AtomicOrdering::SeqCst);
    h.put("/storage/a.bin", &content(1), T0);
    let s = e
        .add_remote_via(URL, &h, AgentMode::Auto, Some(&test_bin()))
        .unwrap();
    assert_eq!(s.transport.as_deref(), Some("shell"));
    let note = s.agent_note.clone().expect("the fallback is explained");
    assert!(
        note.contains("upload") && note.contains("No space left"),
        "{note}"
    );
    assert!(
        !kinds(&h).contains(&"agent".to_string()),
        "no hello of a failed upload"
    );
}

#[test]
fn agent_never_forces_the_shell_tier_without_a_single_agent_call() {
    let e = Estate::new("agent-never");
    let h = x86();
    h.put("/storage/a.bin", &content(1), T0);
    let s = e
        .add_remote_via(URL, &h, AgentMode::Never, Some(&test_bin()))
        .unwrap();
    assert_eq!(s.transport.as_deref(), Some("shell"));
    assert_eq!(s.agent_note, None, "never asked for: nothing to explain");
    for k in kinds(&h) {
        assert!(!["locate", "upload", "agent"].contains(&k.as_str()), "{k}");
    }
}

#[test]
fn an_sftp_only_host_says_files_would_be_read_over_the_network() {
    let e = Estate::new("agent-sftp-only");
    let h = x86();
    h.no_shell.store(true, AtomicOrdering::SeqCst);
    let err = e
        .add_remote_via(URL, &h, AgentMode::Auto, Some(&test_bin()))
        .unwrap_err();
    let m = err.to_string();
    assert!(m.contains("remote shell unavailable on dg-test"), "{m}");
    assert!(m.contains("read over the network"), "{m}");
    assert!(m.contains("upload an agent or enable shell"), "{m}");
    assert_eq!(location_count(&e), 0);
    // A host that cannot be reached at all is still "unreachable".
    let h = x86();
    h.down.store(true, AtomicOrdering::SeqCst);
    let err = e
        .add_remote_via(URL, &h, AgentMode::Auto, Some(&test_bin()))
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotConnected);
    assert!(err.to_string().contains("unreachable"), "{err}");
    assert!(!err.to_string().contains("read over the network"), "{err}");
}

#[test]
fn a_host_with_neither_tools_nor_an_agent_is_unusable() {
    let e = Estate::new("agent-unusable");
    let h = FakeHost::linux().with_arch("aarch64").with_tools(&["find"]);
    let err = e
        .add_remote_via(URL, &h, AgentMode::Auto, Some(&test_bin()))
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    assert!(err.to_string().contains("unusable"), "{err}");
}

fn transport_of(e: &Estate, uuid: &str) -> String {
    e.idx
        .conn
        .query_row(
            "SELECT transport FROM locations WHERE uuid = ?1",
            [uuid],
            |r| r.get(0),
        )
        .unwrap()
}

#[test]
fn a_v4_index_migrates_to_v5_keeping_its_rows_as_shell_locations() {
    let e = Estate::new("agent-migrate-v5");
    let path = e.dir.join("v4.db");
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        for m in &crate::index::MIGRATIONS[..4] {
            c.execute_batch(m).unwrap();
        }
        c.pragma_update(None, "user_version", 4).unwrap();
        c.execute(
            "INSERT INTO locations (uuid, host, root, online, last_seen) \
             VALUES ('ssh://h/1', 'ssh://h', '/', 1, 1)",
            [],
        )
        .unwrap();
        c.execute(
            "INSERT INTO files (location_id, path, size, mtime_ns, dev, ino, algo, full, seen) \
             VALUES (1, 'a', 5, 1, 0, 1, 'md5', ?1, 1)",
            [vec![7u8; 16]],
        )
        .unwrap();
        c.execute(
            "INSERT INTO scan_roots (location_id, path) VALUES (1, 'data')",
            [],
        )
        .unwrap();
    }
    let idx = crate::index::Index::open(&path).unwrap();
    let v: i64 = idx
        .conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, crate::index::SCHEMA_VERSION);
    let row: (Vec<u8>, String, String, String) = idx
        .conn
        .query_row(
            "SELECT f.full, f.algo, l.transport, (SELECT path FROM scan_roots) \
             FROM files f JOIN locations l ON l.id = f.location_id",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        row,
        (vec![7u8; 16], "md5".into(), "shell".into(), "data".into())
    );
    assert!(idx
        .conn
        .execute("UPDATE locations SET transport = 'ftp'", [])
        .is_err());
    assert!(idx
        .conn
        .execute("UPDATE locations SET transport = 'agent'", [])
        .is_ok());
}

/// The real commands on this machine (like [`LocalExec`]), with the agent
/// "already uploaded": `locate` answers `have`, and running it serves the
/// request frames in-process with [`crate::agent::serve`]. Records every
/// argv and every frame; refuses any upload.
#[cfg(unix)]
struct LocalAgent {
    calls: std::sync::Mutex<Vec<Vec<String>>>,
    frames: std::sync::Mutex<Vec<serde_json::Value>>,
    /// Cut an `enumerate` answer after its first file frame (a dropped
    /// connection, a killed agent).
    cut: std::sync::atomic::AtomicBool,
}

/// Where the "uploaded" agent sits (never created: `LocalAgent` serves it).
#[cfg(unix)]
const LOCAL_AGENT_DIR: &str = "/nonexistent/.cache/diskghost";

#[cfg(unix)]
impl LocalAgent {
    fn new() -> LocalAgent {
        LocalAgent {
            calls: std::sync::Mutex::new(Vec::new()),
            frames: std::sync::Mutex::new(Vec::new()),
            cut: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

#[cfg(unix)]
impl RemoteExec for LocalAgent {
    fn exec(&self, argv: &[&str]) -> io::Result<ExecOut> {
        self.calls
            .lock()
            .unwrap()
            .push(argv.iter().map(|s| s.to_string()).collect());
        match argv {
            ["sh", "-c", s, "sh", name] if *s == LOCATE_SCRIPT => Ok(ExecOut {
                stdout: format!("have {LOCAL_AGENT_DIR}/{name}\n").into_bytes(),
                ..ExecOut::default()
            }),
            _ => LocalExec.exec(argv),
        }
    }

    fn exec_stdin(&self, argv: &[&str], input: &[u8]) -> io::Result<ExecOut> {
        self.calls
            .lock()
            .unwrap()
            .push(argv.iter().map(|s| s.to_string()).collect());
        match argv {
            [p, "agent"] if p.starts_with(&format!("{LOCAL_AGENT_DIR}/")) => {
                for l in String::from_utf8_lossy(input).lines() {
                    self.frames
                        .lock()
                        .unwrap()
                        .push(serde_json::from_str(l).unwrap());
                }
                let mut out = Vec::new();
                crate::agent::serve(input, &mut out)?;
                let enumerate = String::from_utf8_lossy(input).contains(r#""op":"enumerate""#);
                if enumerate && self.cut.load(AtomicOrdering::SeqCst) {
                    let first = out.iter().position(|&b| b == b'\n').map_or(0, |i| i + 1);
                    out.truncate(first);
                    return Ok(ExecOut {
                        stdout: out,
                        stderr: b"Connection reset".to_vec(),
                        code: 1,
                    });
                }
                Ok(ExecOut {
                    stdout: out,
                    ..ExecOut::default()
                })
            }
            _ => Err(io::Error::other(format!("LocalAgent refuses {argv:?}"))),
        }
    }
}

/// A local agent whose protocol evidence is deliberately controlled: the
/// transport and file data are real, while the btrfs namespace fields model
/// an agent that first reports a valid tree UUID and then omits it.
#[cfg(unix)]
struct UuidControlledAgent {
    inner: LocalAgent,
    missing_uuid: std::sync::atomic::AtomicBool,
    missing_fsid: std::sync::atomic::AtomicBool,
    filesystem_wide: std::sync::atomic::AtomicBool,
    dev: std::sync::atomic::AtomicI64,
}

#[cfg(unix)]
impl UuidControlledAgent {
    const TREE: i64 = 101;
    const UUID: &'static str = "01010101010101010101010101010101";

    fn new() -> Self {
        Self {
            inner: LocalAgent::new(),
            missing_uuid: std::sync::atomic::AtomicBool::new(false),
            missing_fsid: std::sync::atomic::AtomicBool::new(false),
            filesystem_wide: std::sync::atomic::AtomicBool::new(false),
            dev: std::sync::atomic::AtomicI64::new(42),
        }
    }

    fn rewrite(&self, out: &mut ExecOut) {
        let missing = self.missing_uuid.load(AtomicOrdering::SeqCst);
        let missing_fsid = self.missing_fsid.load(AtomicOrdering::SeqCst);
        let filesystem_wide = self.filesystem_wide.load(AtomicOrdering::SeqCst);
        let dev = self.dev.load(AtomicOrdering::SeqCst);
        let text = String::from_utf8(std::mem::take(&mut out.stdout)).expect("agent JSON UTF-8");
        let mut rewritten = Vec::new();
        for line in text.lines().filter(|l| !l.is_empty()) {
            let mut v: serde_json::Value = serde_json::from_str(line).expect("agent JSON frame");
            if let Some(fs) = v.get_mut("fs") {
                fs["inode_space"] =
                    serde_json::json!(if filesystem_wide { -1 } else { Self::TREE });
                if missing_fsid {
                    fs["id"] = serde_json::Value::Null;
                }
            }
            if let Some(f) = v.get_mut("f") {
                f["d"] = serde_json::json!(dev);
                f["sv"] = serde_json::json!(if filesystem_wide { -1 } else { Self::TREE });
                f["su"] = if missing || filesystem_wide {
                    serde_json::Value::Null
                } else {
                    serde_json::json!(Self::UUID)
                };
            }
            serde_json::to_writer(&mut rewritten, &v).unwrap();
            rewritten.push(b'\n');
        }
        out.stdout = rewritten;
    }
}

#[cfg(unix)]
impl RemoteExec for UuidControlledAgent {
    fn exec(&self, argv: &[&str]) -> io::Result<ExecOut> {
        self.inner.exec(argv)
    }

    fn exec_stdin(&self, argv: &[&str], input: &[u8]) -> io::Result<ExecOut> {
        let mut out = self.inner.exec_stdin(argv, input)?;
        if matches!(argv, [p, "agent"] if p.starts_with(&format!("{LOCAL_AGENT_DIR}/"))) {
            self.rewrite(&mut out);
        }
        Ok(out)
    }
}

#[cfg(unix)]
fn local_target_ok() -> bool {
    let (info, _) = probe_host(&LocalExec).unwrap();
    (info.os.as_str(), info.arch.as_str()) == crate::remote::AGENT_TARGET
}

#[cfg(unix)]
type Row = (String, i64, i64, i64, Option<Vec<u8>>, String);

#[cfg(unix)]
fn all_rows(idx: &crate::index::Index, uuid: &str) -> Vec<Row> {
    let mut st = idx
        .conn
        .prepare(
            "SELECT f.path, f.size, f.mtime_ns, f.ino, f.full, f.algo FROM files f \
             JOIN locations l ON l.id = f.location_id WHERE l.uuid = ?1 ORDER BY f.path",
        )
        .unwrap();
    let rows = st
        .query_map([uuid], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        })
        .unwrap();
    rows.map(Result::unwrap).collect()
}

#[test]
#[cfg(unix)]
fn agent_stat_paths_distinguish_file_directory_missing_and_permission_unknown() {
    if !local_target_ok() {
        return;
    }
    use std::os::unix::fs::PermissionsExt;

    let e = Estate::new("agent-stat-paths");
    let dir = e.loc("stats");
    let file = dir.join("f.bin");
    write(&file, b"abc");
    let locked_parent = dir.join("locked");
    let locked_file = locked_parent.join("hidden.bin");
    write(&locked_file, b"hidden");
    let x = LocalAgent::new();
    let agent = AgentExec {
        exec: &x,
        agent: format!("{LOCAL_AGENT_DIR}/diskghost-agent-test"),
    };
    let missing = dir.join("missing.bin");
    let paths = [
        file.to_str().unwrap().to_string(),
        missing.to_str().unwrap().to_string(),
        dir.to_str().unwrap().to_string(),
        locked_file.to_str().unwrap().to_string(),
    ];
    std::fs::set_permissions(&locked_parent, std::fs::Permissions::from_mode(0o000)).unwrap();
    let stats_result = agent.stat_paths(&paths);
    std::fs::set_permissions(&locked_parent, std::fs::Permissions::from_mode(0o755)).unwrap();
    let stats = stats_result.unwrap();
    assert_eq!(stats.len(), 4);
    let meta = std::fs::metadata(&file).unwrap();
    let st = match stats[0] {
        RemotePathEvidence::Occupied(st) => st,
        other => panic!("file stat missing: {other:?}"),
    };
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(st.size, 3);
        assert_eq!(
            st.mtime_ns,
            meta.mtime() as u64 * 1_000_000_000 + meta.mtime_nsec() as u64
        );
        assert!(st.mtime_exact);
        assert_eq!(st.dev, meta.dev());
        assert_eq!(st.ino, meta.ino());
        assert!(!st.is_dir);
        assert!(st.is_file);
    }
    assert_eq!(
        stats[1],
        RemotePathEvidence::Missing,
        "agent ENOENT is positive absence"
    );
    assert!(
        matches!(
            stats[2],
            RemotePathEvidence::Occupied(RemotePathStat {
                is_dir: true,
                is_file: false,
                ..
            })
        ),
        "directory input must stay typed occupied evidence: {:?}",
        stats[2]
    );
    assert_ne!(
        stats[3],
        RemotePathEvidence::Missing,
        "permission failure must never collapse into absence"
    );
    if unsafe { libc::geteuid() } != 0 {
        assert_eq!(
            stats[3],
            RemotePathEvidence::Unknown,
            "unprivileged permission failure must stay unknown"
        );
    }
    assert!(
        x.frames.lock().unwrap().iter().any(|f| f["op"] == "stat"),
        "the request must use protocol stat, not shell probes"
    );
}

#[test]
fn agent_stat_error_kinds_other_than_missing_are_unknown() {
    use serde_json::json;

    for kind in ["permission", "error", "unexpected"] {
        let frame = json!({"p": "/x", "err": kind, "kind": kind});
        assert_eq!(
            crate::remote::agent_stat_evidence(&frame),
            Some(RemotePathEvidence::Unknown),
            "{kind} must stay unknown"
        );
    }
    let missing = json!({"p": "/x", "err": "not found", "kind": "missing"});
    assert_eq!(
        crate::remote::agent_stat_evidence(&missing),
        Some(RemotePathEvidence::Missing)
    );
    let malformed = json!({"p": "/x", "err": null, "s": 1});
    assert_eq!(crate::remote::agent_stat_evidence(&malformed), None);
}

#[test]
#[cfg(unix)]
fn the_agent_tier_resolves_the_same_location_as_the_shell_tier() {
    if !local_target_ok() {
        return;
    }
    let e = Estate::new("agent-statfs-parity");
    let root = e.loc("r");
    write(&root.join("a.bin"), b"a");
    let c = probe(&LocalExec).unwrap();
    let shell = resolve_root(&LocalExec, &c, root.to_str().unwrap()).unwrap();
    let a = crate::remote::AgentExec {
        exec: &LocalAgent::new(),
        agent: format!("{LOCAL_AGENT_DIR}/{}", test_bin().name()),
    };
    let fs = a.stat_fs(root.to_str().unwrap()).unwrap();
    assert_eq!(fs.root.root, shell.root);
    if c.stat == StatFlavor::Gnu {
        // Same fs id and mountpoint as GNU `stat -f -c %i` / `stat -c %m`:
        // one remote filesystem is one location whichever tier lists it.
        assert_eq!(fs.root.fsid, shell.fsid);
        assert_eq!(fs.root.mount, shell.mount);
        assert_eq!(fs.root.mount_root, shell.mount_root);
    }
}

#[test]
#[cfg(unix)]
fn the_agent_tier_and_the_shell_tier_index_the_same_rows() {
    if !local_target_ok() {
        return;
    }
    let e = Estate::new("agent-parity");
    let root = e.loc("r");
    write(&root.join("a.bin"), &content(1));
    write(&root.join("sub dir/it's b.bin"), &content(1));
    write(&root.join("c.bin"), &content(2));
    write(&root.join("u.txt"), b"unique");
    std::fs::hard_link(root.join("a.bin"), root.join("a-link.bin")).unwrap();
    let url = format!("ssh://local/{}", root.display());
    let shell = e
        .add_remote_via(&url, &LocalExec, AgentMode::Never, None)
        .unwrap();
    assert_eq!(shell.transport.as_deref(), Some("shell"));

    let idx2 = crate::index::Index::open(&e.dir.join("db2/index.db")).unwrap();
    let la = LocalAgent::new();
    let agent = crate::index::remote_scan_with(
        &idx2,
        &url,
        &la,
        AgentMode::Auto,
        Some(&test_bin()),
        &crate::Progress::default(),
    )
    .unwrap();
    assert_eq!(agent.transport.as_deref(), Some("agent"));
    assert_eq!(agent.algo.as_deref(), Some("blake3"));
    assert_eq!(agent.uuid, shell.uuid, "one filesystem, one location");
    assert_eq!(agent.root, shell.root);
    assert_eq!((agent.seen, agent.new), (shell.seen, shell.new));
    assert_eq!(agent.hashed, Some(4), "a, its link, b and c collide");
    assert!(agent.complete);
    assert_eq!(transport_of_idx(&idx2, &agent.uuid), "agent");
    let (s_rows, a_rows) = (all_rows(&e.idx, &shell.uuid), all_rows(&idx2, &agent.uuid));
    assert_eq!(s_rows.len(), 5);
    let strip = |r: &[Row]| -> Vec<(String, i64, i64, i64)> {
        r.iter()
            .map(|(p, s, m, i, ..)| (p.clone(), *s, *m, *i))
            .collect()
    };
    assert_eq!(strip(&a_rows), strip(&s_rows));
    for r in &a_rows {
        // Rows are relative to the location root (the mountpoint).
        let bytes = std::fs::read(agent.root.join(&r.0)).unwrap();
        let want = (r.1 == BIG as i64).then(|| blake3::hash(&bytes).as_bytes().to_vec());
        assert_eq!(r.4, want, "{}", r.0);
    }
    if shell.algo.as_deref() == Some("blake3") {
        assert_eq!(a_rows, s_rows);
    }
    // Rescan through the agent: nothing changed, nothing re-hashed.
    let again = crate::index::remote_scan_with(
        &idx2,
        &url,
        &la,
        AgentMode::Auto,
        Some(&test_bin()),
        &crate::Progress::default(),
    )
    .unwrap();
    assert_eq!((again.unchanged, again.hashed), (5, Some(0)));
}

#[test]
#[cfg(unix)]
fn positive_tree_without_uuid_invalidates_possible_hardlink_aliases() {
    if !local_target_ok() {
        return;
    }
    let e = Estate::new("agent-positive-tree-missing-uuid-propagation");
    let root = e.loc("r");
    let inside = root.join("inside/x.bin");
    let outside = root.join("outside.bin");
    write(&inside, b"aaaa");
    std::fs::hard_link(&inside, &outside).unwrap();
    write(&e.loc("lv").join("copy.bin"), b"aaaa");
    e.add("lv");

    let x = UuidControlledAgent::new();
    let root_url = format!("ssh://local/{}", root.display());
    let first = e
        .add_remote_via(&root_url, &x, AgentMode::Auto, Some(&test_bin()))
        .unwrap();
    assert_eq!(first.transport.as_deref(), Some("agent"));
    assert_eq!((first.new, first.hashed), (2, Some(2)), "{first:?}");

    let before: (i64, i64, i64) = e
        .idx
        .conn
        .query_row(
            "SELECT mtime_ns, dev, ino FROM files WHERE path LIKE '%/outside.bin'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();

    std::fs::write(&inside, b"bbbb").unwrap();
    x.missing_uuid.store(true, AtomicOrdering::SeqCst);
    let inside_url = format!("ssh://local/{}", root.join("inside").display());
    let second = e
        .add_remote_via(&inside_url, &x, AgentMode::Auto, Some(&test_bin()))
        .unwrap();
    assert_eq!(second.transport.as_deref(), Some("agent"));
    assert_eq!(
        (second.changed, second.unchanged, second.hashed),
        (1, 0, Some(2)),
        "{second:?}"
    );

    let scanned: (Option<Vec<u8>>, bool, i64, Option<String>) = e
        .idx
        .conn
        .query_row(
            "SELECT full, evidence_invalidated, subvol, subvol_uuid FROM files WHERE path LIKE '%/inside/x.bin'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        scanned,
        (
            Some(blake3::hash(b"bbbb").as_bytes().to_vec()),
            false,
            UuidControlledAgent::TREE,
            None
        ),
        "the scanned UUID-less row must rehash its own changed bytes: {scanned:?}"
    );

    let alias: (Option<Vec<u8>>, bool, i64, i64, i64, i64, Option<String>) = e
        .idx
        .conn
        .query_row(
            "SELECT full, evidence_invalidated, mtime_ns, dev, ino, subvol, subvol_uuid \
             FROM files WHERE path LIKE '%/outside.bin'",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(
        alias,
        (
            Some(blake3::hash(b"bbbb").as_bytes().to_vec()),
            false,
            before.0,
            before.1,
            before.2,
            UuidControlledAgent::TREE,
            Some(UuidControlledAgent::UUID.to_string())
        ),
        "UUID-less positive evidence must withdraw or rehash but never rewrite a possible alias: {alias:?}"
    );

    let report = e.report(&crate::index_report::IndexReportOptions {
        min_size: 1,
        ..Default::default()
    });
    let local_copy = e.loc("lv").join("copy.bin");
    let local_copy = local_copy.to_str().unwrap();
    assert!(
        !report.groups.iter().any(|g| g
            .copies
            .iter()
            .any(|c| c.path.as_path() == std::path::Path::new(local_copy))),
        "stale alias evidence became a confirmed duplicate with the local copy: {report:#?}"
    );
}

#[test]
#[cfg(unix)]
fn positive_tree_without_uuid_invalidates_same_tree_aliases_across_dev_generations() {
    if !local_target_ok() {
        return;
    }
    let e = Estate::new("agent-positive-tree-missing-uuid-dev-generations");
    let root = e.loc("r");
    let a = root.join("a/x.bin");
    let b = root.join("b/y.bin");
    write(&a, b"aaaa");
    std::fs::create_dir_all(b.parent().unwrap()).unwrap();
    std::fs::hard_link(&a, &b).unwrap();
    write(&e.loc("lv").join("copy.bin"), b"aaaa");
    e.add("lv");

    let x = UuidControlledAgent::new();
    let a_url = format!("ssh://local/{}", root.join("a").display());
    let b_url = format!("ssh://local/{}", root.join("b").display());
    let first = e
        .add_remote_via(&a_url, &x, AgentMode::Auto, Some(&test_bin()))
        .unwrap();
    assert_eq!(first.transport.as_deref(), Some("agent"));
    assert_eq!((first.new, first.hashed), (1, Some(1)), "{first:?}");

    x.dev.store(43, AtomicOrdering::SeqCst);
    let second = e
        .add_remote_via(&b_url, &x, AgentMode::Auto, Some(&test_bin()))
        .unwrap();
    assert_eq!(second.transport.as_deref(), Some("agent"));
    assert_eq!((second.new, second.hashed), (1, Some(1)), "{second:?}");

    let before: (i64, i64, i64) = e
        .idx
        .conn
        .query_row(
            "SELECT mtime_ns, dev, ino FROM files WHERE path LIKE '%/b/y.bin'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(before.1, 43, "test setup lost the second device generation");

    std::fs::write(&a, b"bbbb").unwrap();
    x.dev.store(44, AtomicOrdering::SeqCst);
    x.missing_uuid.store(true, AtomicOrdering::SeqCst);
    let third = e
        .add_remote_via(&a_url, &x, AgentMode::Auto, Some(&test_bin()))
        .unwrap();
    assert_eq!(third.transport.as_deref(), Some("agent"));
    assert_eq!(
        (third.changed, third.unchanged, third.hashed),
        (1, 0, Some(2)),
        "the scanned alias and the possible hardlink alias must both be rehashed: {third:?}"
    );

    let scanned: (Option<Vec<u8>>, bool, i64, i64, Option<String>) = e
        .idx
        .conn
        .query_row(
            "SELECT full, evidence_invalidated, dev, subvol, subvol_uuid \
             FROM files WHERE path LIKE '%/a/x.bin'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    assert_eq!(
        scanned,
        (
            Some(blake3::hash(b"bbbb").as_bytes().to_vec()),
            false,
            44,
            UuidControlledAgent::TREE,
            None
        ),
        "the scanned UUID-less row must rehash its own changed bytes: {scanned:?}"
    );

    let alias: (Option<Vec<u8>>, bool, i64, i64, i64, i64, Option<String>) = e
        .idx
        .conn
        .query_row(
            "SELECT full, evidence_invalidated, mtime_ns, dev, ino, subvol, subvol_uuid \
             FROM files WHERE path LIKE '%/b/y.bin'",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(
        alias,
        (
            Some(blake3::hash(b"bbbb").as_bytes().to_vec()),
            false,
            before.0,
            43,
            before.2,
            UuidControlledAgent::TREE,
            Some(UuidControlledAgent::UUID.to_string())
        ),
        "volatile st_dev must not preserve stale proof on a possible same-tree alias: {alias:?}"
    );

    let report = e.report(&crate::index_report::IndexReportOptions {
        min_size: 1,
        ..Default::default()
    });
    let local_copy = e.loc("lv").join("copy.bin");
    let local_copy = local_copy.to_str().unwrap();
    assert!(
        !report.groups.iter().any(|g| g
            .copies
            .iter()
            .any(|c| c.path.as_path() == std::path::Path::new(local_copy))),
        "stale alias evidence became a confirmed duplicate with the local copy: {report:#?}"
    );
}

#[cfg(unix)]
type FallbackAliasRow = (
    i64,
    Option<Vec<u8>>,
    bool,
    i64,
    i64,
    i64,
    i64,
    Option<String>,
);

#[test]
#[cfg(unix)]
fn positive_tree_without_uuid_invalidates_aliases_across_fallback_locations() {
    if !local_target_ok() {
        return;
    }
    let e = Estate::new("agent-positive-tree-missing-uuid-fallback-locations");
    let root = e.loc("r");
    let a = root.join("a/x.bin");
    let b = root.join("b/y.bin");
    write(&a, b"aaaa");
    std::fs::create_dir_all(b.parent().unwrap()).unwrap();
    std::fs::hard_link(&a, &b).unwrap();
    write(&e.loc("lv").join("copy.bin"), b"aaaa");
    e.add("lv");

    let x = UuidControlledAgent::new();
    x.missing_fsid.store(true, AtomicOrdering::SeqCst);
    let a_url = format!("ssh://local/{}", root.join("a").display());
    let b_url = format!("ssh://local/{}", root.join("b").display());
    let first = e
        .add_remote_via(&a_url, &x, AgentMode::Auto, Some(&test_bin()))
        .unwrap();
    assert_eq!(first.transport.as_deref(), Some("agent"));
    assert_eq!((first.new, first.hashed), (1, Some(1)), "{first:?}");
    assert!(
        first.uuid.starts_with("ssh://local:"),
        "missing filesystem id must use the fallback location form: {first:?}"
    );

    x.dev.store(43, AtomicOrdering::SeqCst);
    let second = e
        .add_remote_via(&b_url, &x, AgentMode::Auto, Some(&test_bin()))
        .unwrap();
    assert_eq!(second.transport.as_deref(), Some("agent"));
    assert_eq!((second.new, second.hashed), (1, Some(1)), "{second:?}");
    assert_ne!(
        first.uuid, second.uuid,
        "the fixture must keep the two no-fsid scan roots in separate locations"
    );

    let before: (i64, i64, i64, i64) = e
        .idx
        .conn
        .query_row(
            "SELECT location_id, mtime_ns, dev, ino FROM files WHERE path = 'y.bin'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(before.2, 43, "test setup lost the second device generation");

    std::fs::write(&a, b"bbbb").unwrap();
    x.dev.store(44, AtomicOrdering::SeqCst);
    x.missing_uuid.store(true, AtomicOrdering::SeqCst);
    let third = e
        .add_remote_via(&a_url, &x, AgentMode::Auto, Some(&test_bin()))
        .unwrap();
    assert_eq!(third.transport.as_deref(), Some("agent"));
    assert_eq!(
        (third.changed, third.unchanged, third.hashed),
        (1, 0, Some(1)),
        "only the scanned fallback location is answerable for immediate rehashing: {third:?}"
    );

    let scanned: (i64, Option<Vec<u8>>, bool, i64, i64, Option<String>) = e
        .idx
        .conn
        .query_row(
            "SELECT location_id, full, evidence_invalidated, dev, subvol, subvol_uuid \
             FROM files WHERE path = 'x.bin'",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(
        scanned.1,
        Some(blake3::hash(b"bbbb").as_bytes().to_vec()),
        "the scanned UUID-less fallback row must rehash its own changed bytes: {scanned:?}"
    );
    assert_eq!(
        (scanned.2, scanned.3, scanned.4, scanned.5.as_deref()),
        (false, 44, UuidControlledAgent::TREE, None),
        "the scanned UUID-less fallback row kept wrong namespace evidence: {scanned:?}"
    );

    let alias: FallbackAliasRow = e
        .idx
        .conn
        .query_row(
            "SELECT location_id, full, evidence_invalidated, mtime_ns, dev, ino, subvol, subvol_uuid \
             FROM files WHERE path = 'y.bin'",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )
        .unwrap();
    assert_ne!(
        scanned.0, alias.0,
        "the fixture collapsed the fallback locations, so it cannot test cross-location propagation"
    );
    assert_eq!(
        alias,
        (
            before.0,
            None,
            true,
            before.1,
            43,
            before.3,
            UuidControlledAgent::TREE,
            Some(UuidControlledAgent::UUID.to_string())
        ),
        "fallback location identity is not proof of independence; the possible alias must be \
         invalidated without coordinate rewriting: {alias:?}"
    );

    let report = e.report(&crate::index_report::IndexReportOptions {
        min_size: 1,
        ..Default::default()
    });
    let local_copy = e.loc("lv").join("copy.bin");
    let local_copy = local_copy.to_str().unwrap();
    assert!(
        !report.groups.iter().any(|g| g
            .copies
            .iter()
            .any(|c| c.path.as_path() == std::path::Path::new(local_copy))),
        "stale fallback-location alias evidence became a confirmed duplicate with the local copy: {report:#?}"
    );
}

#[test]
#[cfg(unix)]
fn first_scan_positive_tree_without_uuid_invalidates_existing_fallback_alias() {
    if !local_target_ok() {
        return;
    }
    let e = Estate::new("agent-first-scan-positive-tree-fallback");
    let root = e.loc("r");
    let a = root.join("a/x.bin");
    let b = root.join("b/y.bin");
    write(&a, b"aaaa");
    std::fs::create_dir_all(b.parent().unwrap()).unwrap();
    std::fs::hard_link(&a, &b).unwrap();
    write(&e.loc("lv").join("copy.bin"), b"aaaa");
    e.add("lv");

    let x = UuidControlledAgent::new();
    x.missing_fsid.store(true, AtomicOrdering::SeqCst);
    x.dev.store(43, AtomicOrdering::SeqCst);
    let b_url = format!("ssh://local/{}", root.join("b").display());
    let first = e
        .add_remote_via(&b_url, &x, AgentMode::Auto, Some(&test_bin()))
        .unwrap();
    assert_eq!((first.new, first.hashed), (1, Some(1)), "{first:?}");
    let before: (i64, i64, i64) = e
        .idx
        .conn
        .query_row(
            "SELECT location_id, mtime_ns, ino FROM files WHERE path = 'y.bin'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();

    std::fs::write(&a, b"bbbb").unwrap();
    x.dev.store(44, AtomicOrdering::SeqCst);
    x.missing_uuid.store(true, AtomicOrdering::SeqCst);
    let a_url = format!("ssh://local/{}", root.join("a").display());
    let first_scan = e
        .add_remote_via(&a_url, &x, AgentMode::Auto, Some(&test_bin()))
        .unwrap();
    assert_eq!(
        (first_scan.new, first_scan.changed, first_scan.hashed),
        (1, 0, Some(1)),
        "the conflicting alias is first seen only after the mutation: {first_scan:?}"
    );

    let alias: FallbackAliasRow = e
        .idx
        .conn
        .query_row(
            "SELECT location_id, full, evidence_invalidated, mtime_ns, dev, ino, subvol, subvol_uuid \
             FROM files WHERE path = 'y.bin'",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(
        alias,
        (
            before.0,
            None,
            true,
            before.1,
            43,
            before.2,
            UuidControlledAgent::TREE,
            Some(UuidControlledAgent::UUID.to_string())
        ),
        "a first scan in another fallback root must invalidate conflicting stale alias evidence: {alias:?}"
    );

    let report = e.report(&crate::index_report::IndexReportOptions {
        min_size: 1,
        ..Default::default()
    });
    let local_copy = e.loc("lv").join("copy.bin");
    let local_copy = local_copy.to_str().unwrap();
    assert!(
        !report.groups.iter().any(|g| g
            .copies
            .iter()
            .any(|c| c.path.as_path() == std::path::Path::new(local_copy))),
        "stale first-scan fallback alias evidence became a confirmed duplicate: {report:#?}"
    );
}

#[test]
#[cfg(unix)]
fn first_scan_overlapping_fallback_root_invalidates_narrow_alias() {
    if !local_target_ok() {
        return;
    }
    let e = Estate::new("agent-overlapping-fallback-root");
    let root = e.loc("r");
    let narrow_file = root.join("b/y.bin");
    write(&narrow_file, b"aaaa");
    write(&e.loc("lv").join("copy.bin"), b"aaaa");
    e.add("lv");

    let x = UuidControlledAgent::new();
    x.missing_fsid.store(true, AtomicOrdering::SeqCst);
    x.dev.store(43, AtomicOrdering::SeqCst);
    let narrow_url = format!("ssh://local/{}", root.join("b").display());
    let first = e
        .add_remote_via(&narrow_url, &x, AgentMode::Auto, Some(&test_bin()))
        .unwrap();
    assert_eq!((first.new, first.hashed), (1, Some(1)), "{first:?}");
    let before: (i64, i64, i64) = e
        .idx
        .conn
        .query_row(
            "SELECT location_id, mtime_ns, ino FROM files WHERE path = 'y.bin'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();

    std::fs::write(&narrow_file, b"bbbb").unwrap();
    x.dev.store(44, AtomicOrdering::SeqCst);
    x.missing_uuid.store(true, AtomicOrdering::SeqCst);
    let parent_url = format!("ssh://local/{}", root.display());
    let parent_scan = e
        .add_remote_via(&parent_url, &x, AgentMode::Auto, Some(&test_bin()))
        .unwrap();
    assert_eq!(
        (parent_scan.new, parent_scan.changed, parent_scan.hashed),
        (1, 0, Some(1)),
        "the overlapping parent root first sees the mutated file: {parent_scan:?}"
    );

    let narrow: FallbackAliasRow = e
        .idx
        .conn
        .query_row(
            "SELECT location_id, full, evidence_invalidated, mtime_ns, dev, ino, subvol, subvol_uuid \
             FROM files WHERE path = 'y.bin'",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(
        narrow,
        (
            before.0,
            None,
            true,
            before.1,
            43,
            before.2,
            UuidControlledAgent::TREE,
            Some(UuidControlledAgent::UUID.to_string())
        ),
        "the overlapping parent scan must invalidate the narrow stale alias evidence: {narrow:?}"
    );

    let parent: (Option<Vec<u8>>, bool, i64, Option<String>) = e
        .idx
        .conn
        .query_row(
            "SELECT full, evidence_invalidated, dev, subvol_uuid FROM files WHERE path = 'b/y.bin'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        parent,
        (
            Some(blake3::hash(b"bbbb").as_bytes().to_vec()),
            false,
            44,
            None
        ),
        "the parent row itself must keep the fresh digest and unrewritten missing UUID evidence: {parent:?}"
    );

    let report = e.report(&crate::index_report::IndexReportOptions {
        min_size: 1,
        ..Default::default()
    });
    let local_copy = e.loc("lv").join("copy.bin");
    let local_copy = local_copy.to_str().unwrap();
    assert!(
        !report.groups.iter().any(|g| g
            .copies
            .iter()
            .any(|c| c.path.as_path() == std::path::Path::new(local_copy))),
        "stale overlapping-root alias evidence became a confirmed duplicate: {report:#?}"
    );
}

#[test]
#[cfg(unix)]
fn first_scan_without_coordinate_conflict_preserves_fallback_alias_digest() {
    if !local_target_ok() {
        return;
    }
    let e = Estate::new("agent-first-scan-no-conflict-fallback");
    let root = e.loc("r");
    let a = root.join("a/x.bin");
    let b = root.join("b/y.bin");
    write(&a, b"aaaa");
    std::fs::create_dir_all(b.parent().unwrap()).unwrap();
    std::fs::hard_link(&a, &b).unwrap();
    write(&e.loc("lv").join("copy.bin"), b"aaaa");
    e.add("lv");

    let x = UuidControlledAgent::new();
    x.missing_fsid.store(true, AtomicOrdering::SeqCst);
    x.dev.store(43, AtomicOrdering::SeqCst);
    let b_url = format!("ssh://local/{}", root.join("b").display());
    let first = e
        .add_remote_via(&b_url, &x, AgentMode::Auto, Some(&test_bin()))
        .unwrap();
    assert_eq!((first.new, first.hashed), (1, Some(1)), "{first:?}");

    x.dev.store(44, AtomicOrdering::SeqCst);
    x.missing_uuid.store(true, AtomicOrdering::SeqCst);
    let a_url = format!("ssh://local/{}", root.join("a").display());
    let first_scan = e
        .add_remote_via(&a_url, &x, AgentMode::Auto, Some(&test_bin()))
        .unwrap();
    assert_eq!((first_scan.new, first_scan.hashed), (1, Some(1)));

    let alias: (Option<Vec<u8>>, bool) = e
        .idx
        .conn
        .query_row(
            "SELECT full, evidence_invalidated FROM files WHERE path = 'y.bin'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        alias,
        (Some(blake3::hash(b"aaaa").as_bytes().to_vec()), false),
        "volatile dev/missing UUID alone is not mutation evidence when exact size+mtime still agree: {alias:?}"
    );
}

#[test]
#[cfg(unix)]
fn filesystem_wide_scan_invalidates_aliases_across_fallback_locations() {
    if !local_target_ok() {
        return;
    }
    let e = Estate::new("agent-filesystem-wide-fallback-locations");
    let root = e.loc("r");
    let a = root.join("a/x.bin");
    let b = root.join("b/y.bin");
    write(&a, b"aaaa");
    std::fs::create_dir_all(b.parent().unwrap()).unwrap();
    std::fs::hard_link(&a, &b).unwrap();
    write(&e.loc("lv").join("copy.bin"), b"aaaa");
    e.add("lv");

    let x = UuidControlledAgent::new();
    x.missing_fsid.store(true, AtomicOrdering::SeqCst);
    x.filesystem_wide.store(true, AtomicOrdering::SeqCst);
    let a_url = format!("ssh://local/{}", root.join("a").display());
    let b_url = format!("ssh://local/{}", root.join("b").display());
    let first = e
        .add_remote_via(&a_url, &x, AgentMode::Auto, Some(&test_bin()))
        .unwrap();
    assert_eq!(first.transport.as_deref(), Some("agent"));
    assert_eq!((first.new, first.hashed), (1, Some(1)), "{first:?}");
    assert!(
        first.uuid.starts_with("ssh://local:"),
        "missing filesystem id must use the fallback location form: {first:?}"
    );

    x.dev.store(43, AtomicOrdering::SeqCst);
    let second = e
        .add_remote_via(&b_url, &x, AgentMode::Auto, Some(&test_bin()))
        .unwrap();
    assert_eq!(second.transport.as_deref(), Some("agent"));
    assert_eq!((second.new, second.hashed), (1, Some(1)), "{second:?}");
    assert_ne!(first.uuid, second.uuid);

    let before: (i64, i64, i64, i64) = e
        .idx
        .conn
        .query_row(
            "SELECT location_id, mtime_ns, dev, ino FROM files WHERE path = 'y.bin'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(before.2, 43, "test setup lost the second device generation");

    std::fs::write(&a, b"bbbb").unwrap();
    x.dev.store(44, AtomicOrdering::SeqCst);
    let third = e
        .add_remote_via(&a_url, &x, AgentMode::Auto, Some(&test_bin()))
        .unwrap();
    assert_eq!(third.transport.as_deref(), Some("agent"));
    assert_eq!(
        (third.changed, third.unchanged, third.hashed),
        (1, 0, Some(1)),
        "only the scanned fallback location is answerable for immediate rehashing: {third:?}"
    );

    let scanned: (i64, Option<Vec<u8>>, bool, i64, i64, Option<String>) = e
        .idx
        .conn
        .query_row(
            "SELECT location_id, full, evidence_invalidated, dev, subvol, subvol_uuid \
             FROM files WHERE path = 'x.bin'",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(
        scanned.1,
        Some(blake3::hash(b"bbbb").as_bytes().to_vec()),
        "the scanned filesystem-wide fallback row must rehash its own changed bytes: {scanned:?}"
    );
    assert_eq!(
        (scanned.2, scanned.3, scanned.4, scanned.5.as_deref()),
        (false, 44, -1, None),
        "the scanned filesystem-wide fallback row kept wrong namespace evidence: {scanned:?}"
    );

    let alias: FallbackAliasRow = e
        .idx
        .conn
        .query_row(
            "SELECT location_id, full, evidence_invalidated, mtime_ns, dev, ino, subvol, subvol_uuid \
             FROM files WHERE path = 'y.bin'",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )
        .unwrap();
    assert_ne!(scanned.0, alias.0);
    assert_eq!(
        alias,
        (
            before.0,
            None,
            true,
            before.1,
            43,
            before.3,
            -1,
            None
        ),
        "fallback location identity is not proof of independence for a filesystem-wide inode either: {alias:?}"
    );

    let report = e.report(&crate::index_report::IndexReportOptions {
        min_size: 1,
        ..Default::default()
    });
    let local_copy = e.loc("lv").join("copy.bin");
    let local_copy = local_copy.to_str().unwrap();
    assert!(
        !report.groups.iter().any(|g| g
            .copies
            .iter()
            .any(|c| c.path.as_path() == std::path::Path::new(local_copy))),
        "stale fallback-location filesystem-wide alias evidence became a confirmed duplicate: {report:#?}"
    );
}

#[cfg(unix)]
fn transport_of_idx(idx: &crate::index::Index, uuid: &str) -> String {
    idx.conn
        .query_row(
            "SELECT transport FROM locations WHERE uuid = ?1",
            [uuid],
            |r| r.get(0),
        )
        .unwrap()
}

#[test]
#[cfg(unix)]
fn a_whole_agent_run_only_ever_sends_read_requests() {
    if !local_target_ok() {
        return;
    }
    let e = Estate::new("agent-readonly");
    let root = e.loc("r");
    write(&root.join("a.bin"), &content(1));
    write(&root.join("b.bin"), &content(1));
    let url = format!("ssh://local/{}", root.display());
    let la = LocalAgent::new();
    let s = e
        .add_remote_via(&url, &la, AgentMode::Auto, Some(&test_bin()))
        .unwrap();
    assert_eq!(s.transport.as_deref(), Some("agent"));
    assert!(std::fs::read(root.join("a.bin")).unwrap() == content(1));
    let frames = la.frames.lock().unwrap().clone();
    assert!(!frames.is_empty());
    for f in &frames {
        let op = f["op"].as_str().unwrap_or("");
        assert!(
            ["hello", "enumerate", "stat_fs", "hash"].contains(&op),
            "{f}"
        );
    }
    for argv in la.calls.lock().unwrap().iter() {
        let k = kind(argv);
        assert_ne!(k, "upload", "agent already there: no upload");
        for w in argv {
            for bad in ["rm ", "mv ", "chmod", "truncate", "touch ", "cat >"] {
                assert!(!w.contains(bad), "{argv:?}");
            }
        }
    }
}

#[test]
fn the_upload_is_the_only_writing_command_and_stays_in_the_cache_dir() {
    let e = Estate::new("agent-upload-scope");
    let h = x86();
    h.put("/storage/a.bin", &content(1), T0);
    // The fake agent answers hello only, so the scan itself errors out
    // after the handshake; what matters here is every argv sent.
    let _ = e.add_remote_via(URL, &h, AgentMode::Auto, Some(&test_bin()));
    let writing: Vec<Vec<String>> = h
        .calls()
        .into_iter()
        .filter(|argv| {
            argv.iter().any(|w| {
                ["mkdir", "cat >", "chmod", "mv "]
                    .iter()
                    .any(|bad| w.contains(bad))
            })
        })
        .collect();
    assert_eq!(writing.len(), 1, "{writing:#?}");
    assert_eq!(kind(&writing[0]), "upload");
    let script = &writing[0][2];
    // Cleanup is confined to the one temporary upload path. No broader
    // removal primitive may appear in the only writing command.
    for w in ["rm -r", "rm -f $", "unlink", "-delete", "truncate"] {
        assert!(!script.contains(w), "{script}");
    }
    assert!(script.contains("trap 'rm -f \"$t\"' EXIT"), "{script}");
    // Every path the script writes is under the cache dir.
    for line in script.lines() {
        if line.contains("cat >") || line.contains("chmod") || line.contains("mv -n") {
            assert!(line.contains("\"$t\"") || line.contains("\"$d/"), "{line}");
        }
    }
    assert!(script.contains(r#"d="$HOME/.cache/diskghost""#), "{script}");
    let cached: Vec<String> = h.cache.lock().unwrap().keys().cloned().collect();
    for p in cached {
        assert!(p.starts_with(&h.agent_dir()), "{p}");
    }
}

#[test]
#[cfg(unix)]
fn the_exact_upload_script_removes_a_truncated_temp_file() {
    let e = Estate::new("agent-upload-temp-cleanup");
    let home = e.dir.join("remote-home");
    std::fs::create_dir_all(&home).unwrap();
    let run = |bytes: &[u8], claimed: &str| {
        let mut child = std::process::Command::new("sh")
            .arg("-c")
            .arg(UPLOAD_SCRIPT)
            .arg("sh")
            .arg("agent-test")
            .arg(claimed)
            .env("HOME", &home)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        child.stdin.as_mut().unwrap().write_all(bytes).unwrap();
        child.wait_with_output().unwrap()
    };
    let short = run(b"abc", "5");
    assert_eq!(short.status.code(), Some(4));
    let cache = home.join(".cache/diskghost");
    let left: Vec<_> = std::fs::read_dir(&cache).unwrap().collect();
    assert!(left.is_empty(), "truncated upload left {left:?}");
    let full = run(b"abcde", "5");
    assert!(full.status.success(), "{full:?}");
    let names: Vec<String> = std::fs::read_dir(&cache)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["agent-test"]);
    // If the content-addressed destination appeared concurrently, `mv -n`
    // is a no-op; the exit trap must still remove the losing temp file.
    let again = run(b"abcde", "5");
    assert!(again.status.success(), "{again:?}");
    let names: Vec<String> = std::fs::read_dir(&cache)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["agent-test"]);
}

#[test]
fn an_unsupported_host_says_why_the_agent_was_not_used() {
    let e = Estate::new("agent-note-arch");
    let h = FakeHost::linux().with_arch("aarch64");
    h.put("/storage/a.bin", &content(1), T0);
    let s = e
        .add_remote_via(URL, &h, AgentMode::Auto, Some(&test_bin()))
        .unwrap();
    assert_eq!(s.transport.as_deref(), Some("shell"));
    let note = s.agent_note.expect("explained");
    assert!(
        note.contains("aarch64") && note.contains("x86_64"),
        "{note}"
    );
    // No agent binary for this build at all: said too.
    let h = x86();
    h.put("/storage/a.bin", &content(1), T0);
    let s = e.add_remote_via(URL, &h, AgentMode::Auto, None).unwrap();
    assert!(s.agent_note.is_some_and(|n| n.contains("this build")));
    // The agent ran: nothing to explain.
    let e2 = Estate::new("agent-note-none");
    let h = x86();
    let s = e2.add_remote_via(URL, &h, AgentMode::Auto, Some(&test_bin()));
    // (the fake agent answers hello only, so the scan fails after it)
    assert!(s.is_err());
}

// ---- AgentExec frame parsing and batching (characterization) ---------

/// Answers every `exec_stdin` with `answer(stdin)`; records each stdin.
struct Canned<F: Fn(&[u8]) -> ExecOut + Sync> {
    answer: F,
    inputs: std::sync::Mutex<Vec<Vec<u8>>>,
}

impl<F: Fn(&[u8]) -> ExecOut + Sync> RemoteExec for Canned<F> {
    fn exec(&self, _argv: &[&str]) -> io::Result<ExecOut> {
        Err(io::Error::other("Canned: exec_stdin only"))
    }
    fn exec_stdin(&self, _argv: &[&str], input: &[u8]) -> io::Result<ExecOut> {
        self.inputs.lock().unwrap().push(input.to_vec());
        Ok((self.answer)(input))
    }
}

fn canned<F: Fn(&[u8]) -> ExecOut + Sync>(answer: F) -> Canned<F> {
    Canned {
        answer,
        inputs: std::sync::Mutex::new(Vec::new()),
    }
}

fn answer(stdout: &str, code: i32) -> ExecOut {
    ExecOut {
        stdout: stdout.as_bytes().to_vec(),
        stderr: b"agent: killed".to_vec(),
        code,
    }
}

#[test]
fn an_enumerate_stream_without_its_end_frame_is_incomplete() {
    let f = r#"{"f":{"p":"a.bin","s":5,"m":7,"d":1,"i":9}}"#;
    for (out, code) in [
        (format!("{f}\n"), 0),
        (format!("{f}\n"), 1),
        (
            format!("{f}\n{{\"end\":{{\"n\":1,\"complete\":true}}}}\n"),
            0,
        ),
    ] {
        let c = canned(|_| answer(&out, code));
        let a = crate::remote::AgentExec {
            exec: &c,
            agent: "/a".into(),
        };
        let l = a.enumerate("/r").unwrap();
        assert_eq!(l.files.len(), 1);
        assert_eq!(
            (
                l.files[0].path.as_str(),
                l.files[0].size,
                l.files[0].mtime_ns,
                l.files[0].ino
            ),
            ("a.bin", 5, 7, 9)
        );
        assert_eq!(l.complete, out.contains("end") && code == 0, "{out} {code}");
    }
    // Bad frames: an absolute or empty path is skipped, never stored.
    let c = canned(|_| {
        answer(
            "{\"f\":{\"p\":\"/etc/x\",\"s\":1,\"m\":1,\"i\":1}}\n\
             {\"f\":{\"p\":\"\",\"s\":1,\"m\":1,\"i\":1}}\n\
             {\"skip\":{\"p\":\"x\",\"why\":\"y\"}}\n\
             {\"end\":{\"n\":0,\"complete\":true}}\n",
            0,
        )
    });
    let a = crate::remote::AgentExec {
        exec: &c,
        agent: "/a".into(),
    };
    let l = a.enumerate("/r").unwrap();
    assert!(l.files.is_empty());
    assert_eq!((l.skipped, l.complete), (3, true));
}

#[test]
fn a_line_that_is_not_json_is_an_error_not_a_guess() {
    let c = canned(|_| answer("{\"f\":{}}\nSegmentation fault\n", 0));
    let a = crate::remote::AgentExec {
        exec: &c,
        agent: "/a".into(),
    };
    assert_eq!(
        a.enumerate("/r").unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    // An error frame is an error too.
    let c = canned(|_| answer(r#"{"error":{"code":"not_found","msg":"gone"}}"#, 0));
    let a = crate::remote::AgentExec {
        exec: &c,
        agent: "/a".into(),
    };
    assert_eq!(a.stat_fs("x").unwrap_err().kind(), io::ErrorKind::NotFound);
}

#[test]
fn hash_requests_are_batched_in_one_session_and_aligned_by_path() {
    let n = crate::remote::AGENT_HASH_BATCH * 2 + 5;
    let paths: Vec<String> = (0..n).map(|i| format!("/r/f{i}")).collect();
    // The agent answers every path but the 7th, in reverse order.
    let c = canned(|input| {
        let mut out = String::new();
        for line in String::from_utf8_lossy(input).lines() {
            let req: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(req["op"], "hash");
            let ps: Vec<&str> = req["paths"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| p.as_str().unwrap())
                .collect();
            for p in ps.iter().rev().filter(|p| **p != "/r/f7") {
                let full = blake3::hash(p.as_bytes()).to_hex();
                out += &format!(
                    "{}\n",
                    serde_json::json!({"h": {"p": p, "full": full.as_str(), "sample": null, "err": null}})
                );
            }
            out += &format!("{}\n", serde_json::json!({"end": {"n": ps.len()}}));
        }
        answer(&out, 0)
    });
    let a = crate::remote::AgentExec {
        exec: &c,
        agent: "/a".into(),
    };
    let d = a.hash(&paths).unwrap();
    let inputs = c.inputs.lock().unwrap().clone();
    assert_eq!(inputs.len(), 1, "one ssh session");
    let lines = String::from_utf8(inputs[0].clone()).unwrap();
    assert_eq!(
        lines.lines().count(),
        3,
        "batches of {}",
        crate::remote::AGENT_HASH_BATCH
    );
    assert_eq!(d.len(), n);
    for (i, (p, got)) in paths.iter().zip(&d).enumerate() {
        if i == 7 {
            assert_eq!(*got, None, "no h frame: unknown, not a guess");
        } else {
            assert_eq!(
                got.as_deref(),
                Some(&blake3::hash(p.as_bytes()).as_bytes()[..])
            );
        }
    }
    assert!(a.hash(&[]).unwrap().is_empty());
    assert_eq!(
        c.inputs.lock().unwrap().len(),
        1,
        "nothing sent for nothing"
    );
}

#[test]
#[cfg(unix)]
fn an_agent_scan_cut_short_drops_no_rows() {
    if !local_target_ok() {
        return;
    }
    let e = Estate::new("agent-cut");
    let root = e.loc("r");
    for n in ["a", "b", "c"] {
        write(&root.join(format!("{n}.bin")), &content(1));
    }
    let url = format!("ssh://local/{}", root.display());
    let la = LocalAgent::new();
    let s = e
        .add_remote_via(&url, &la, AgentMode::Auto, Some(&test_bin()))
        .unwrap();
    assert_eq!((s.new, s.transport.as_deref()), (3, Some("agent")));
    // Now the agent's stream dies after its first file frame.
    la.cut.store(true, AtomicOrdering::SeqCst);
    let s = e
        .add_remote_via(&url, &la, AgentMode::Auto, Some(&test_bin()))
        .unwrap();
    assert!(!s.complete);
    assert_eq!((s.seen, s.vanished), (1, 0));
    assert_eq!(all_rows(&e.idx, &s.uuid).len(), 3, "nothing dropped");
}

// ---- ssh:// scans (GUI / `diskghost scan`): a tree, no index ----------

fn tree_listing(url: &str, h: &dyn RemoteExec) -> io::Result<RemoteListing> {
    remote_listing_with(url, h, AgentMode::Never, None, &Progress::default())
}

#[test]
fn a_remote_folder_becomes_a_tree_rooted_at_its_ssh_url() {
    let h = FakeHost::linux();
    h.put("/storage/a.bin", &[0; 10], T0);
    h.put("/storage/sub/b.bin", &[0; 100], T0);
    h.put("/storage/sub/deep/c.bin", &[0; 1000], T0);
    // Sorts between `sub` and `sub/…` byte-wise: folders must still come
    // out whole.
    h.put("/storage/sub-x.txt", &[0; 7], T0);
    h.put("/storage/sub.d/e.bin", &[0; 3], T0);
    h.put("/storage/z.bin", &[0; 5], T0);
    let l = tree_listing(URL, &h).unwrap();
    assert_eq!(l.root, "/storage");
    assert_eq!(l.host, "dg-test");
    assert_eq!(l.url(), "ssh://dg-test//storage");
    assert!(l.listing.complete && !l.cancelled);
    let t = l.tree();
    let root = PathBuf::from("ssh://dg-test//storage");
    assert_eq!(t.root(), root.as_path());
    assert!(t.complete());
    let r = t.root_report(10);
    assert_eq!(r.total_size, 10 + 100 + 1000 + 7 + 3 + 5);
    assert_eq!(r.total_files, 6);
    assert_eq!(r.total_dirs, 3, "sub, sub/deep, sub.d");
    let sub = t.report(&root.join("sub"), 10).unwrap();
    assert_eq!((sub.total_size, sub.total_files), (1100, 2));
    let deep = t.report(&root.join("sub").join("deep"), 10).unwrap();
    assert_eq!(deep.total_size, 1000);
    let kids: Vec<PathBuf> = t
        .children(&root, 10)
        .unwrap()
        .into_iter()
        .map(|c| c.path)
        .collect();
    assert!(kids.contains(&root.join("sub")) && kids.contains(&root.join("sub.d")));
    // The URL root round-trips: a rescan of it lists the same folder.
    assert_eq!(parse_ssh_url(&l.url()).unwrap().1, "/storage");
}

#[test]
fn hard_links_on_the_remote_count_once_in_the_tree() {
    let h = FakeHost::linux();
    h.put_ino("/storage/a.bin", &[0; 50], T0, 77);
    h.put_ino("/storage/backup/a.bin", &[0; 50], T0, 77);
    h.put_ino("/storage/b.bin", &[0; 9], T0, 78);
    let t = tree_listing(URL, &h).unwrap().tree();
    let r = t.root_report(10);
    assert_eq!((r.total_size, r.total_files), (59, 2));
}

#[test]
fn an_incomplete_remote_listing_gives_a_partial_tree_never_a_complete_one() {
    let h = FakeHost::linux();
    h.put("/storage/a.bin", &[0; 10], T0);
    h.find_code.store(1, AtomicOrdering::SeqCst);
    let l = tree_listing(URL, &h).unwrap();
    assert!(!l.listing.complete);
    let t = l.tree();
    assert!(!t.complete(), "a partial listing must never be snapshotted");
    assert!(!t.cancelled(), "partial, not cancelled");
}

#[test]
fn a_cancelled_remote_scan_lists_nothing_and_is_marked_cancelled() {
    let h = FakeHost::linux();
    h.put("/storage/a.bin", &[0; 10], T0);
    let p = Progress::default();
    p.cancel();
    let l = remote_listing_with(URL, &h, AgentMode::Never, None, &p).unwrap();
    assert!(l.cancelled);
    assert_eq!(h.count(|c| kind(c) == "find"), 0, "{:?}", kinds(&h));
    let t = l.tree();
    assert!(t.cancelled() && !t.complete());
}

#[test]
fn a_remote_scan_only_probes_resolves_and_lists() {
    let h = FakeHost::linux();
    h.put("/storage/a.bin", &[0; 10], T0);
    h.put("/storage/b.bin", &[0; 10], T0);
    let l = tree_listing(URL, &h).unwrap();
    assert_eq!(kinds(&h), ["probe", "resolve", "find"]);
    assert_eq!(l.transport, "shell");
    assert_eq!(l.agent_note, None);
    // Neither tier reports free space: unknown, never made up.
    assert_eq!(l.disk, None);
}

#[test]
fn a_remote_scan_says_why_the_agent_was_not_used() {
    let h = FakeHost::linux().with_arch("aarch64");
    h.put("/storage/a.bin", &[0; 10], T0);
    let l = remote_listing_with(
        URL,
        &h,
        AgentMode::Auto,
        Some(&test_bin()),
        &Progress::default(),
    )
    .unwrap();
    assert_eq!(l.transport, "shell");
    let note = l.agent_note.unwrap();
    assert!(note.contains("aarch64"), "{note}");
    assert_eq!(h.count(|c| kind(c) == "upload"), 0);
}

#[test]
fn remote_scan_errors_carry_the_hosts_own_message() {
    // Not there.
    let h = FakeHost::linux();
    let err = tree_listing("ssh://dg-test//nope", &h).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
    assert!(err.to_string().contains("not found"), "{err}");
    // Unreachable.
    let h = FakeHost::linux();
    h.down.store(true, AtomicOrdering::SeqCst);
    let err = tree_listing(URL, &h).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotConnected);
    assert!(err.to_string().contains("unreachable"), "{err}");
    // SFTP-only.
    let h = x86();
    h.no_shell.store(true, AtomicOrdering::SeqCst);
    let err = remote_listing_with(
        URL,
        &h,
        AgentMode::Auto,
        Some(&test_bin()),
        &Progress::default(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("read over the network"), "{err}");
    // Not an ssh URL / a bad host.
    let h = FakeHost::linux();
    assert_eq!(
        tree_listing("ssh://-oProxyCommand=x/", &h)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert!(h.calls().is_empty());
}

#[test]
#[cfg(unix)]
fn the_agent_tier_and_the_shell_tier_build_the_same_tree() {
    if !local_target_ok() {
        return;
    }
    let e = Estate::new("tree-agent-parity");
    let root = e.loc("r");
    write(&root.join("a.bin"), &content(1));
    write(&root.join("sub dir/it's b.bin"), &content(2));
    write(&root.join("sub dir/deeper/c.bin"), b"c");
    let url = format!("ssh://localhost/{}", root.to_str().unwrap());
    let shell = tree_listing(&url, &LocalExec).unwrap();
    let a = LocalAgent::new();
    let agent = remote_listing_with(
        &url,
        &a,
        AgentMode::Auto,
        Some(&test_bin()),
        &Progress::default(),
    )
    .unwrap();
    assert_eq!((shell.transport, agent.transport), ("shell", "agent"));
    let (ts, ta) = (shell.tree(), agent.tree());
    let (rs, ra) = (ts.root_report(10), ta.root_report(10));
    assert_eq!(
        (rs.total_size, rs.total_files, rs.total_dirs),
        (ra.total_size, ra.total_files, ra.total_dirs)
    );
    assert_eq!(rs.total_files, 3);
    assert_eq!(rs.total_dirs, 2);
    assert!(ts.complete() && ta.complete());
}

// ---- live progress while a remote listing streams --------------------

/// Delivers its stdout in `chunks` through `exec_live` and records the
/// progress counter after every chunk: a streamed listing must count what
/// arrived so far, not only store totals at the end.
struct Chunked {
    chunks: Vec<Vec<u8>>,
    progress: Progress,
    seen: std::sync::Mutex<Vec<u64>>,
}

impl RemoteExec for Chunked {
    fn exec(&self, _argv: &[&str]) -> io::Result<ExecOut> {
        Err(io::Error::other("Chunked answers exec_live only"))
    }
    fn exec_live(
        &self,
        _argv: &[&str],
        _stdin: Option<&[u8]>,
        on_chunk: &mut dyn FnMut(&[u8]),
    ) -> io::Result<ExecOut> {
        let mut all = Vec::new();
        for ch in &self.chunks {
            all.extend_from_slice(ch);
            on_chunk(ch);
            self.seen.lock().unwrap().push(self.progress.files());
        }
        Ok(ExecOut {
            stdout: all,
            stderr: Vec::new(),
            code: 0,
        })
    }
}

#[test]
fn a_streamed_find_listing_ticks_progress_as_records_arrive() {
    let rec = |p: &str, s: u64| format!("{s}\t1700000000\t9\t31\t/r/{p}\0").into_bytes();
    let progress = Progress::default();
    let x = Chunked {
        chunks: vec![rec("a.bin", 5), rec("b.bin", 7)],
        progress: progress.clone(),
        seen: std::sync::Mutex::new(Vec::new()),
    };
    let caps = Capabilities {
        os: "Linux".into(),
        tools: vec![],
        find_printf: true,
        find_dev: true,
        stat: StatFlavor::Gnu,
        hash: HashAlgo::Md5,
    };
    let l = enum_remote_live(&x, &caps, "/r", &progress).unwrap();
    assert_eq!(l.files.len(), 2);
    // The progress counter already held the first chunk's record.
    assert_eq!(*x.seen.lock().unwrap(), vec![1, 2]);
    assert_eq!((progress.files(), progress.bytes()), (2, 12));
}

#[test]
fn an_agent_enumerate_ticks_progress_per_file_frame() {
    let progress = Progress::default();
    let f1 = r#"{"f":{"p":"a.bin","s":5,"m":7,"i":9}}"#;
    let f2 = r#"{"f":{"p":"b.bin","s":7,"m":7,"i":10}}"#;
    let x = Chunked {
        chunks: vec![
            format!("{f1}\n").into_bytes(),
            format!("{f2}\n{{\"end\":{{\"n\":2,\"complete\":true}}}}\n").into_bytes(),
        ],
        progress: progress.clone(),
        seen: std::sync::Mutex::new(Vec::new()),
    };
    let a = AgentExec {
        exec: &x,
        agent: "agent".into(),
    };
    let l = a.enumerate_live("/r", &progress).unwrap();
    assert_eq!(l.files.len(), 2);
    assert_eq!(*x.seen.lock().unwrap(), vec![1, 2]);
    assert_eq!((progress.files(), progress.bytes()), (2, 12));
}

#[test]
#[cfg(unix)]
fn a_live_listing_on_real_tools_ends_with_exact_counts() {
    let e = Estate::new("remote-live-exec");
    let root = e.loc("r");
    write(&root.join("a.bin"), &content(1));
    write(&root.join("b.bin"), &content(2));
    let c = probe(&LocalExec).unwrap();
    let p = Progress::default();
    let l = enum_remote_live(&LocalExec, &c, root.to_str().unwrap(), &p).unwrap();
    assert_eq!(l.files.len(), 2);
    assert_eq!(p.files(), 2);
    assert_eq!(p.bytes(), l.files.iter().map(|f| f.size).sum::<u64>());
}

#[test]
fn unproven_collision_debris_does_not_consume_a_proven_legacy_row() {
    let scan = "/storage/remote";
    let trigger = format!("{scan}/trigger");
    let file = format!("{scan}/indexed/shared.bin");
    let h = btrfs_boundary_fixture(scan);
    let ino = h.put(&file, b"f", T0);
    h.put(&format!("{trigger}/t.bin"), b"t", T0);
    let e = Estate::new("review1801-unproven-collision-order");
    let uuid = "ssh://dg-test/b7f5ca11";
    let loc = seed_remote_location(&e, uuid, "/");
    let digest = FakeHost::digest("md5sum", b"f");
    seed_file(
        &e,
        loc,
        "indexed/shared.bin",
        1,
        0,
        ino,
        Some(digest.clone()),
    );
    // Index debris already occupies the corrected coordinate, but live
    // metadata proves neither coordinate interpretation for it. The proved
    // legacy row must win after that debris is discarded.
    e.idx
        .conn
        .execute(
            "INSERT INTO files (location_id, path, size, mtime_ns, dev, ino, algo, full, seen) \
             VALUES (?1, 'storage/remote/indexed/shared.bin', 999, ?2, 0, ?3, 'md5', ?4, 1)",
            rusqlite::params![loc, T0 as i64, ino as i64 + 999, vec![9u8; 16]],
        )
        .unwrap();

    let outcome = scan_unless_covered(&e, &trigger, &h);
    assert!(matches!(
        outcome,
        crate::index::RemoteIndexOutcome::Indexed(_)
    ));
    let row = match e.idx.conn.query_row(
        "SELECT path, full FROM files \
         WHERE location_id = ?1 AND path = 'storage/remote/indexed/shared.bin'",
        [loc],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)),
    ) {
        Ok(v) => Some(v),
        Err(rusqlite::Error::QueryReturnedNoRows) => None,
        Err(e) => panic!("query failed: {e}"),
    };
    assert_eq!(
        row,
        Some(("storage/remote/indexed/shared.bin".to_string(), digest)),
        "the live-proven legacy row must survive removal of unproven collision debris"
    );
}

#[test]
fn an_unproven_row_stays_inert_instead_of_inheriting_a_scan_generation() {
    let scan = "/storage/remote";
    let trigger = format!("{scan}/trigger");
    let h = btrfs_boundary_fixture(scan);
    let correct_ino = h.put("/indexed/correct.bin", b"c", T0);
    let lost = format!("{scan}/indexed/lost.bin");
    let lost_ino = h.put(&lost, b"l", T0);
    h.remove(&lost);
    h.put(&format!("{trigger}/t.bin"), b"t", T0);

    let e = Estate::new("review1801-mixed-root-inheritance");
    let uuid = "ssh://dg-test/b7f5ca11";
    let loc = seed_remote_location(&e, uuid, "/");
    seed_scan_root(&e, loc, "indexed");
    seed_file(
        &e,
        loc,
        "indexed/correct.bin",
        1,
        0,
        correct_ino,
        Some(vec![7u8; 16]),
    );
    seed_file(
        &e,
        loc,
        "indexed/lost.bin",
        1,
        0,
        lost_ino,
        Some(vec![8u8; 16]),
    );

    let outcome = scan_unless_covered(&e, &trigger, &h);
    assert!(matches!(
        outcome,
        crate::index::RemoteIndexOutcome::Indexed(_)
    ));
    let paths = seed_file_paths(&e, loc);
    assert!(
        paths.contains(&"indexed/correct.bin".to_string()),
        "the live-proven correct row should survive: {paths:?}"
    );
    assert!(
        !paths.contains(&"storage/remote/indexed/lost.bin".to_string()),
        "an unreadable/missing row must never inherit a scan generation: {paths:?}"
    );
    let lost_version: i64 = e
        .idx
        .conn
        .query_row(
            "SELECT coordinate_version FROM files WHERE location_id = ?1 AND path = 'indexed/lost.bin'",
            [loc],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        lost_version, 0,
        "the row may remain only as inert unknown-generation evidence"
    );
}

#[test]
fn a_complete_scan_does_not_drop_an_unknown_row_it_cannot_interpret() {
    let scan = "/storage/remote";
    let trigger = format!("{scan}/trigger");
    let row_path = "storage/remote/trigger/lost.bin";
    let legacy_abs = format!("{scan}/{row_path}");
    let h = btrfs_boundary_fixture(scan);
    h.put(&legacy_abs, b"occupant", T0);
    h.remove(&legacy_abs);
    h.dirs.lock().unwrap().insert(legacy_abs.clone());
    h.set_unprobeable(&legacy_abs);
    h.put(&format!("{trigger}/seen.bin"), b"seen", T0 + 1);

    let e = Estate::new("remote-unknown-row-not-vanished");
    let uuid = "ssh://dg-test/b7f5ca11";
    let loc = seed_remote_location(&e, uuid, "/");
    seed_scan_root(&e, loc, "");
    seed_file(&e, loc, row_path, 4, 0, 4242, Some(vec![8u8; 16]));
    e.idx
        .conn
        .execute(
            "UPDATE files SET seen = 0 WHERE location_id = ?1 AND path = ?2",
            rusqlite::params![loc, row_path],
        )
        .unwrap();

    let sum = match scan_unless_covered(&e, &trigger, &h) {
        crate::index::RemoteIndexOutcome::Indexed(scan) => *scan,
        crate::index::RemoteIndexOutcome::AlreadyCovered { .. } => {
            panic!("unknown scan roots must not satisfy coverage")
        }
    };
    assert!(sum.complete);
    let row: Option<i64> = e
        .idx
        .conn
        .query_row(
            "SELECT coordinate_version FROM files WHERE location_id = ?1 AND path = ?2",
            rusqlite::params![loc, row_path],
            |r| r.get(0),
        )
        .optional()
        .unwrap();
    assert_eq!(
        row,
        Some(0),
        "a complete scan of one coordinate must not delete evidence whose other coordinate it never covered"
    );
}

#[test]
fn an_unprobeable_directory_occupant_stays_inert_unknown_evidence() {
    let scan = "/storage/remote";
    let trigger = format!("{scan}/trigger");
    let gone = format!("{scan}/indexed/gone.bin");
    let visible = format!("{scan}/visible.bin");
    let h = btrfs_boundary_fixture(scan);
    let visible_ino = h.put(&visible, b"visible", T0);
    let gone_ino = h.put(&gone, b"lost", T0);
    h.remove(&gone);
    h.dirs.lock().unwrap().insert(gone.clone());
    h.set_unprobeable(&gone);
    h.put(&format!("{trigger}/t.bin"), b"trigger", T0 + 2);

    let e = Estate::new("remote-unprobeable-occupant");
    let uuid = "ssh://dg-test/b7f5ca11";
    let loc = seed_remote_location(&e, uuid, "/");
    seed_scan_root(&e, loc, "");
    seed_file(
        &e,
        loc,
        "visible.bin",
        7,
        0,
        visible_ino,
        Some(FakeHost::digest("md5sum", b"visible")),
    );
    seed_file(
        &e,
        loc,
        "indexed/gone.bin",
        4,
        0,
        gone_ino,
        Some(FakeHost::digest("md5sum", b"lost")),
    );
    write(&e.loc("lv").join("gone-copy.bin"), b"lost");
    e.add("lv");

    let outcome = scan_unless_covered(&e, &trigger, &h);
    assert!(matches!(
        outcome,
        crate::index::RemoteIndexOutcome::Indexed(_)
    ));
    let paths = seed_file_paths(&e, loc);
    assert!(
        paths.contains(&"storage/remote/visible.bin".to_string()),
        "exact visible evidence still repairs: {paths:?}"
    );
    assert!(
        paths.contains(&"indexed/gone.bin".to_string())
            && !paths.contains(&"storage/remote/indexed/gone.bin".to_string()),
        "an unprobeable occupant is unknown, never absence or legacy proof: {paths:?}"
    );
    let gone_version: i64 = e
        .idx
        .conn
        .query_row(
            "SELECT coordinate_version FROM files WHERE location_id = ?1 AND path = 'indexed/gone.bin'",
            [loc],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(gone_version, 0);
    let report = e.report(&crate::index_report::IndexReportOptions {
        min_size: 1,
        ..Default::default()
    });
    assert!(
        report.groups.is_empty(),
        "the locked occupant must not become a confirmed duplicate: {report:#?}"
    );
}

#[test]
fn whole_second_fallback_scan_evidence_does_not_keep_an_unknown_rows_digest() {
    let scan = "/storage/remote";
    let target = format!("{scan}/indexed");
    let file = format!("{target}/shared.bin");
    let mut h = btrfs_boundary_fixture(scan);
    h.printf = false;
    let second = T0 / 1_000_000_000 * 1_000_000_000;
    let ino = h.put(&file, b"bbbb", second + 987_654_321);

    let e = Estate::new("remote-whole-second-scan-touch");
    let uuid = "ssh://dg-test/b7f5ca11";
    let loc = seed_remote_location(&e, uuid, "/");
    seed_scan_root(&e, loc, "");
    let original = FakeHost::digest("md5sum", b"aaaa");
    // This row is already lexically at the current coordinate. A whole-second
    // fallback listing sees the same truncated metadata as the old row even
    // though the bytes changed within that second.
    seed_file(
        &e,
        loc,
        "storage/remote/indexed/shared.bin",
        4,
        0,
        ino,
        Some(original.clone()),
    );
    e.idx
        .conn
        .execute(
            "UPDATE files SET mtime_ns = ?3 WHERE location_id = ?1 AND path = ?2",
            rusqlite::params![loc, "storage/remote/indexed/shared.bin", second as i64],
        )
        .unwrap();
    write(&e.loc("lv").join("shared.bin"), b"aaaa");
    e.add("lv");

    let outcome = scan_unless_covered(&e, &target, &h);
    assert!(matches!(
        outcome,
        crate::index::RemoteIndexOutcome::Indexed(_)
    ));
    let row: (i64, Option<Vec<u8>>) = e
        .idx
        .conn
        .query_row(
            "SELECT coordinate_version, full FROM files WHERE location_id = ?1 AND path = ?2",
            rusqlite::params![loc, "storage/remote/indexed/shared.bin"],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(row.0, 1, "the scan did observe this current path");
    assert_ne!(
        row.1,
        Some(original),
        "whole-second equality must not preserve digest evidence for changed bytes"
    );
    assert_eq!(
        row.1,
        Some(FakeHost::digest("b3sum", b"bbbb")),
        "the current bytes are rehashed instead"
    );
    let report = e.report(&crate::index_report::IndexReportOptions {
        min_size: 1,
        ..Default::default()
    });
    assert!(
        report.groups.is_empty(),
        "the stale original bytes must not form a phantom duplicate: {report:#?}"
    );
}

#[test]
fn whole_second_fallback_scan_evidence_never_keeps_a_current_rows_digest() {
    let scan = "/storage/remote";
    let target = format!("{scan}/indexed");
    let file = format!("{target}/shared.bin");
    let mut h = FakeHost::linux();
    h.printf = false;
    let second = T0 / 1_000_000_000 * 1_000_000_000;
    let ino = h.put(&file, b"aaaa", second + 100_000_000);

    let e = Estate::new("remote-whole-second-current-row");
    write(&e.loc("lv").join("shared.bin"), b"aaaa");
    e.add("lv");
    let url = format!("ssh://dg-test/{target}");
    let first = crate::index::remote_scan_with(
        &e.idx,
        &url,
        &h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap();
    assert_eq!((first.new, first.changed, first.unchanged), (1, 0, 0));
    let first_digest: Option<Vec<u8>> = e
        .idx
        .conn
        .query_row(
            "SELECT full FROM files WHERE path = ?1",
            ["storage/remote/indexed/shared.bin"],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        first_digest,
        Some(FakeHost::digest("b3sum", b"aaaa")),
        "the regression is vacuous unless the first scan really stored the old digest"
    );

    // The first coarse scan legitimately promotes the row to current
    // coordinates, but its stored mtime is only the whole second. Rewriting
    // the same inode to different bytes inside that second must still be a
    // change: coarse equality cannot prove that any row is unchanged.
    h.put_ino(&file, b"bbbb", second + 200_000_000, ino);
    let second_scan = crate::index::remote_scan_with(
        &e.idx,
        &url,
        &h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap();
    assert_eq!(
        (second_scan.new, second_scan.changed, second_scan.unchanged),
        (0, 1, 0)
    );
    assert_eq!(second_scan.hashed, Some(1));

    let row: (i64, Option<Vec<u8>>) = e
        .idx
        .conn
        .query_row(
            "SELECT coordinate_version, full FROM files WHERE path = ?1",
            ["storage/remote/indexed/shared.bin"],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(row.0, 1);
    assert_eq!(
        row.1,
        Some(FakeHost::digest("b3sum", b"bbbb")),
        "coarse metadata equality must cause a fresh hash, never digest preservation"
    );
    let report = e.report(&crate::index_report::IndexReportOptions {
        min_size: 1,
        ..Default::default()
    });
    assert!(
        report.groups.is_empty(),
        "the stale first-scan bytes must not form a phantom duplicate: {report:#?}"
    );
}

#[test]
fn scanning_one_remote_hardlink_invalidates_and_rehashes_every_alias() {
    let scan = "/storage/remote";
    let inside_target = format!("{scan}/zscan");
    let outside = format!("{scan}/aoutside/shared.bin");
    let inside = format!("{inside_target}/shared.bin");
    let mut h = FakeHost::linux();
    h.printf = false;
    let second = T0 / 1_000_000_000 * 1_000_000_000;
    let ino = h.put(&outside, b"aaaa", second + 100_000_000);
    h.put_ino(&inside, b"aaaa", second + 100_000_000, ino);

    let e = Estate::new("remote-hardlink-alias-evidence");
    write(&e.loc("lv").join("shared.bin"), b"aaaa");
    e.add("lv");
    let root_url = format!("ssh://dg-test/{scan}");
    let first = crate::index::remote_scan_with(
        &e.idx,
        &root_url,
        &h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap();
    assert_eq!((first.new, first.hashed), (2, Some(2)));

    // FakeHost keeps independent byte arrays for the two names; updating both
    // here models the one inode they share. The targeted scan below sees only
    // `zscan`, so `aoutside` must be reconciled through physical-inode evidence.
    h.put_ino(&outside, b"bbbb", second + 200_000_000, ino);
    h.put_ino(&inside, b"bbbb", second + 200_000_000, ino);
    let zscan_url = format!("ssh://dg-test/{inside_target}");
    let second_scan = crate::index::remote_scan_with(
        &e.idx,
        &zscan_url,
        &h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap();
    assert_eq!(second_scan.changed, 1);
    assert_eq!(second_scan.unchanged, 0);

    let fresh = FakeHost::digest("b3sum", b"bbbb");
    let mut st = e
        .idx
        .conn
        .prepare(
            "SELECT path, full FROM files WHERE path LIKE 'storage/remote/%/shared.bin' ORDER BY path",
        )
        .unwrap();
    let rows: Vec<(String, Option<Vec<u8>>)> = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(
        rows.iter().all(|(_, d)| d.as_ref() == Some(&fresh)),
        "every alias of the rewritten inode must carry the fresh digest: {rows:?}"
    );
    let report = e.report(&crate::index_report::IndexReportOptions {
        min_size: 1,
        ..Default::default()
    });
    assert!(
        report.groups.is_empty(),
        "no stale alias digest may form a phantom duplicate: {report:#?}"
    );
}

#[test]
fn scanning_one_remote_hardlink_reconciles_aliases_across_subtree_namespaces() {
    let mut h = FakeHost::linux()
        .with_mount(Some("/"))
        .with_nested_mount_same_fsid_for_test("/a", "/alpha")
        .with_nested_mount_same_fsid_for_test("/b", "/beta");
    h.printf = false;
    let second = T0 / 1_000_000_000 * 1_000_000_000;
    let ino = h.put("/a/x.bin", b"aaaa", second + 100_000_000);
    h.put_ino("/b/y.bin", b"aaaa", second + 100_000_000, ino);

    let e = Estate::new("remote-hardlink-cross-location-evidence");
    write(&e.loc("lv").join("shared.bin"), b"aaaa");
    e.add("lv");
    for url in ["ssh://dg-test//a", "ssh://dg-test//b"] {
        let scan = crate::index::remote_scan_with(
            &e.idx,
            url,
            &h,
            AgentMode::Never,
            None,
            &Progress::default(),
        )
        .unwrap();
        assert_eq!(scan.new, 1, "{url}: {scan:?}");
    }

    // FakeHost stores the two hardlink names independently; update both to
    // model the one inode they share. Only `/a` is scanned below.
    h.put_ino("/a/x.bin", b"bbbb", second + 200_000_000, ino);
    h.put_ino("/b/y.bin", b"bbbb", second + 200_000_000, ino);
    let targeted = crate::index::remote_scan_with(
        &e.idx,
        "ssh://dg-test//a",
        &h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap();
    assert_eq!(targeted.changed, 1, "{targeted:?}");

    let fresh = FakeHost::digest("b3sum", b"bbbb");
    let mut st = e
        .idx
        .conn
        .prepare(
            "SELECT path, full, evidence_invalidated FROM files WHERE ino = ?1 ORDER BY location_id, path",
        )
        .unwrap();
    let rows: Vec<(String, Option<Vec<u8>>, bool)> = st
        .query_map([ino as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(
        rows[0],
        ("x.bin".to_string(), Some(fresh), false),
        "the scanned alias keeps only evidence read in this scan: {rows:?}"
    );
    assert_eq!(
        rows[1],
        ("y.bin".to_string(), None, true),
        "the unscanned cross-namespace alias must be invalidated, never resealed by inference: {rows:?}"
    );
    let report = e.report(&crate::index_report::IndexReportOptions {
        min_size: 1,
        ..Default::default()
    });
    assert!(
        report.groups.is_empty(),
        "a stale cross-location alias digest manufactured a phantom duplicate: {report:#?}"
    );
    assert_eq!(
        report.unverifiable.len(),
        1,
        "the withdrawn hardlink evidence is reported as unverifiable, not as a duplicate: {report:#?}"
    );
}

fn btrfs_two_namespace_fixture(same_subvol: bool) -> (FakeHost, u64) {
    let mut h = FakeHost::linux()
        .with_mount(Some("/"))
        .with_subvol_for_test("/a", 101)
        .with_subvol_for_test("/b", if same_subvol { 101 } else { 102 });
    let fsid = h.fsid.clone().unwrap();
    h.nested_mounts
        .lock()
        .unwrap()
        .insert("/a".into(), (fsid.clone(), "btrfs".into(), "/nsA".into()));
    h.nested_mounts
        .lock()
        .unwrap()
        .insert("/b".into(), (fsid, "btrfs".into(), "/nsB".into()));
    h.dev_overrides.insert("/a".into(), 42);
    h.dev_overrides
        .insert("/b".into(), if same_subvol { 42 } else { 41 });
    let ino = 999;
    let mtime = T0 + 100_000_000;
    h.put_ino("/a/x.bin", b"aaaa", mtime, ino);
    h.put_ino("/b/y.bin", b"aaaa", mtime, ino);
    (h, ino)
}

fn scan_ab(e: &Estate, h: &FakeHost) {
    for url in ["ssh://dg-test//a", "ssh://dg-test//b"] {
        let scan = crate::index::remote_scan_with(
            &e.idx,
            url,
            h,
            AgentMode::Never,
            None,
            &Progress::default(),
        )
        .unwrap();
        assert_eq!(scan.new, 1, "{url}: {scan:?}");
    }
}

#[test]
fn btrfs_subvolume_inode_collisions_never_merge_or_invalidate_independent_files() {
    let (mut h, ino) = btrfs_two_namespace_fixture(false);
    h.printf = false;
    let e = Estate::new("remote-btrfs-dev-reuse-collision");
    write(&e.loc("lv").join("copy.bin"), b"aaaa");
    e.add("lv");
    scan_ab(&e, &h);

    let opts = crate::index_report::IndexReportOptions {
        min_size: 1,
        ..Default::default()
    };
    let before = e.report(&opts);
    assert_eq!(before.groups.len(), 1, "{before:#?}");
    assert_eq!(
        before.groups[0].unique_copies, 3,
        "distinct btrfs subvolume files are three physical copies even with equal inode numbers: {before:#?}"
    );

    // Anonymous st_dev reuse after the scans must not make the independent
    // subvolume files one hardlinked inode.
    h.dev_overrides.insert("/b".into(), 42);
    let reused = e.report(&opts);
    assert_eq!(reused.groups.len(), 1, "{reused:#?}");
    assert_eq!(
        reused.groups[0].unique_copies, 3,
        "st_dev reuse hid an independent btrfs copy as a shared inode: {reused:#?}"
    );

    // Mutating only `/a` must not withdraw `/b`'s independently valid digest:
    // they merely collide on the reused anonymous device number.
    h.put_ino("/a/x.bin", b"bbbb", T0 + 200_000_000, ino);
    let scan = crate::index::remote_scan_with(
        &e.idx,
        "ssh://dg-test//a",
        &h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap();
    assert_eq!(scan.changed, 1, "{scan:?}");
    let b_row: (Option<Vec<u8>>, bool, i64) = e
        .idx
        .conn
        .query_row(
            "SELECT full, evidence_invalidated, subvol FROM files WHERE path = 'y.bin'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        b_row,
        (Some(FakeHost::digest("b3sum", b"aaaa")), false, 102),
        "cross-subvolume invalidation destroyed valid evidence: {b_row:?}"
    );
    let after = e.report(&opts);
    assert_eq!(after.groups.len(), 1, "{after:#?}");
    assert_eq!(
        after.groups[0].unique_copies, 2,
        "the valid local + independent-B duplicate disappeared: {after:#?}"
    );
}

#[test]
fn unknown_remote_filesystem_type_never_proves_filesystem_wide_inodes() {
    let mut h = FakeHost::linux();
    h.fstype = None;
    h.put("/remote/x.bin", b"aaaa", T0);
    let e = Estate::new("remote-unknown-fstype-subvol");
    crate::index::remote_scan_with(
        &e.idx,
        "ssh://dg-test//remote",
        &h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap();
    let subvol: i64 = e
        .idx
        .conn
        .query_row(
            "SELECT subvol FROM files WHERE path = 'remote/x.bin'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(subvol, 0);
}

#[test]
fn a_parent_btrfs_scan_keeps_per_file_subvolume_identities() {
    let mut h = FakeHost::linux()
        .with_subvol_for_test("/tree/a", 101)
        .with_subvol_for_test("/tree/b", 102);
    h.fstype = Some("btrfs".into());
    h.printf = false;
    // `numdevs=1`: both independent subvolumes report the same st_dev, so
    // the scan root's tree id cannot be imputed to every listed file.
    h.dev_overrides.insert("/tree".into(), 42);
    let ino = 999;
    let mtime = T0 + 100_000_000;
    h.put_ino("/tree/a/shared.bin", b"aaaa", mtime, ino);
    h.put_ino("/tree/b/shared.bin", b"aaaa", mtime, ino);

    let e = Estate::new("remote-btrfs-parent-scan-subvols");
    write(&e.loc("lv").join("copy.bin"), b"aaaa");
    e.add("lv");
    let scan = crate::index::remote_scan_with(
        &e.idx,
        "ssh://dg-test//tree",
        &h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap();
    assert_eq!(scan.new, 2, "{scan:?}");
    let subvols: Vec<i64> = e
        .idx
        .conn
        .prepare("SELECT subvol FROM files WHERE path LIKE 'tree/%/shared.bin' ORDER BY path")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(subvols, [101, 102]);
    let opts = crate::index_report::IndexReportOptions {
        min_size: 1,
        ..Default::default()
    };
    let before = e.report(&opts);
    assert_eq!(before.groups.len(), 1, "{before:#?}");
    assert_eq!(before.groups[0].unique_copies, 3, "{before:#?}");

    h.put_ino("/tree/a/shared.bin", b"bbbb", T0 + 200_000_000, ino);
    let targeted = crate::index::remote_scan_with(
        &e.idx,
        "ssh://dg-test//tree/a",
        &h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap();
    assert_eq!(targeted.changed, 1, "{targeted:?}");
    let b_row: (Option<Vec<u8>>, bool) = e
        .idx
        .conn
        .query_row(
            "SELECT full, evidence_invalidated FROM files WHERE path = 'tree/b/shared.bin'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        b_row,
        (Some(FakeHost::digest("b3sum", b"aaaa")), false),
        "a parent-scan row lost its independent subvolume identity: {b_row:?}"
    );
    let after = e.report(&opts);
    assert_eq!(after.groups.len(), 1, "{after:#?}");
    assert_eq!(after.groups[0].unique_copies, 2, "{after:#?}");
}

#[test]
fn unknown_inode_namespace_invalidation_never_rewrites_independent_coordinates() {
    let (mut h, ino) = btrfs_two_namespace_fixture(false);
    h.printf = false;
    // bcachefs also has subvolume inode namespaces, but the shell probe is
    // the btrfs ioctl. The scanner must therefore treat the namespace as
    // unknown, never as filesystem-wide.
    for v in h.nested_mounts.lock().unwrap().values_mut() {
        v.1 = "bcachefs".into();
    }
    let e = Estate::new("remote-unknown-inode-namespace-invalidation");
    scan_ab(&e, &h);
    h.dev_overrides.insert("/b".into(), 42);
    crate::index::remote_scan_with(
        &e.idx,
        "ssh://dg-test//b",
        &h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap();

    let before: (i64, i64, i64, i64) = e
        .idx
        .conn
        .query_row(
            "SELECT mtime_ns, dev, ino, subvol FROM files WHERE path = 'y.bin'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();

    h.put_ino("/a/x.bin", b"bbbb", T0 + 200_000_000, ino);
    let scan = crate::index::remote_scan_with(
        &e.idx,
        "ssh://dg-test//a",
        &h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap();
    assert_eq!(scan.changed, 1, "{scan:?}");
    let after: (Option<Vec<u8>>, bool, i64, i64, i64, i64) = e
        .idx
        .conn
        .query_row(
            "SELECT full, evidence_invalidated, mtime_ns, dev, ino, subvol FROM files WHERE path = 'y.bin'",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(
        after,
        (None, true, before.0, before.1, before.2, before.3),
        "unknown hardlink evidence rewrote an independent row's coordinates: {after:?}"
    );
}

#[test]
fn a_positive_btrfs_scan_invalidates_an_unknown_namespace_alias_without_rewriting_it() {
    let (mut h, ino) = btrfs_two_namespace_fixture(true);
    h.printf = false;
    let e = Estate::new("remote-btrfs-positive-scan-unknown-alias");
    scan_ab(&e, &h);
    // A pre-v13 or otherwise unproven alias may be the same hardlink, but
    // that is not positive evidence. Record its coordinates before the scan.
    e.idx
        .conn
        .execute("UPDATE files SET subvol = 0 WHERE path = 'y.bin'", [])
        .unwrap();
    let before: (i64, i64, i64) = e
        .idx
        .conn
        .query_row(
            "SELECT mtime_ns, dev, ino FROM files WHERE path = 'y.bin'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();

    h.put_ino("/a/x.bin", b"bbbb", T0 + 200_000_000, ino);
    h.put_ino("/b/y.bin", b"bbbb", T0 + 200_000_000, ino);
    let scan = crate::index::remote_scan_with(
        &e.idx,
        "ssh://dg-test//a",
        &h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap();
    assert_eq!(scan.changed, 1, "{scan:?}");
    let after: (Option<Vec<u8>>, bool, i64, i64, i64, i64) = e
        .idx
        .conn
        .query_row(
            "SELECT full, evidence_invalidated, mtime_ns, dev, ino, subvol FROM files WHERE path = 'y.bin'",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(
        after,
        (None, true, before.0, before.1, before.2, 0),
        "an ambiguous alias must be invalidated without being rewritten as proven hardlink metadata: {after:?}"
    );
}

#[test]
fn btrfs_hardlinks_in_one_subvolume_still_reconcile_across_namespaces() {
    let (mut h, ino) = btrfs_two_namespace_fixture(true);
    h.printf = false;
    let e = Estate::new("remote-btrfs-hardlink-same-subvol");
    scan_ab(&e, &h);

    h.put_ino("/a/x.bin", b"bbbb", T0 + 200_000_000, ino);
    h.put_ino("/b/y.bin", b"bbbb", T0 + 200_000_000, ino);
    let scan = crate::index::remote_scan_with(
        &e.idx,
        "ssh://dg-test//a",
        &h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap();
    assert_eq!(scan.changed, 1, "{scan:?}");
    let b_row: (Option<Vec<u8>>, bool, i64) = e
        .idx
        .conn
        .query_row(
            "SELECT full, evidence_invalidated, subvol FROM files WHERE path = 'y.bin'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        b_row,
        (None, true, 101),
        "same-subvolume hardlink evidence was not withdrawn: {b_row:?}"
    );
}

#[test]
fn btrfs_tree_identity_survives_anonymous_dev_renumbering() {
    let (mut h, _ino) = btrfs_two_namespace_fixture(true);
    let e = Estate::new("remote-btrfs-dev-renumber-same-tree");
    scan_ab(&e, &h);

    h.dev_overrides.insert("/a".into(), 100);
    h.dev_overrides.insert("/b".into(), 100);
    let scan = crate::index::remote_scan_with(
        &e.idx,
        "ssh://dg-test//a",
        &h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap();
    assert_eq!((scan.unchanged, scan.changed), (1, 0), "{scan:?}");
    let row: (i64, i64) = e
        .idx
        .conn
        .query_row(
            "SELECT dev, subvol FROM files WHERE path = 'y.bin'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        row,
        (100, 101),
        "tree identity did not carry the anonymous device renumbering to the alias: {row:?}"
    );
    let report = e.report(&crate::index_report::IndexReportOptions {
        min_size: 1,
        ..Default::default()
    });
    assert!(
        report.groups.is_empty(),
        "btrfs st_dev renumbering split one hardlinked inode into copies: {report:#?}"
    );
}

#[test]
fn a_replaced_cross_namespace_alias_never_inherits_the_scanned_inode_digest() {
    let mut h = FakeHost::linux()
        .with_mount(Some("/"))
        .with_nested_mount_same_fsid_for_test("/a", "/alpha")
        .with_nested_mount_same_fsid_for_test("/b", "/beta");
    h.printf = false;
    let second = T0 / 1_000_000_000 * 1_000_000_000;
    let old_ino = h.put("/a/x.bin", b"aaaa", second + 100_000_000);
    h.put_ino("/b/y.bin", b"aaaa", second + 100_000_000, old_ino);

    let e = Estate::new("remote-hardlink-cross-location-replacement");
    for url in ["ssh://dg-test//a", "ssh://dg-test//b"] {
        crate::index::remote_scan_with(
            &e.idx,
            url,
            &h,
            AgentMode::Never,
            None,
            &Progress::default(),
        )
        .unwrap();
    }

    // Only `/a` is scanned after the write. `/b` is no longer a name of that
    // inode at all, so the fresh `/a` digest must never be copied onto it.
    h.put_ino("/a/x.bin", b"bbbb", second + 200_000_000, old_ino);
    let replacement_ino = h.put("/b/y.bin", b"bbbb", second + 200_000_000);
    assert_ne!(replacement_ino, old_ino);
    let scan = crate::index::remote_scan_with(
        &e.idx,
        "ssh://dg-test//a",
        &h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap();
    assert_eq!(scan.hashed, Some(1), "{scan:?}");

    let stale_row: (Option<Vec<u8>>, bool) = e
        .idx
        .conn
        .query_row(
            "SELECT full, evidence_invalidated FROM files WHERE path = 'y.bin'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        stale_row,
        (None, true),
        "an unscanned replacement path must stay evidenceless until its own scan"
    );
}

#[test]
fn exact_dev_renumbering_does_not_split_remote_hardlink_aliases() {
    let scan = "/storage/remote";
    let inside_target = format!("{scan}/zscan");
    let outside = format!("{scan}/aoutside/shared.bin");
    let inside = format!("{inside_target}/shared.bin");
    let mut h = FakeHost::linux().with_dev_under_for_test(scan, 100);
    let mtime = T0 + 100_000_000;
    let ino = h.put(&outside, b"aaaa", mtime);
    h.put_ino(&inside, b"aaaa", mtime, ino);

    let e = Estate::new("remote-hardlink-exact-dev-renumber");
    let root_url = format!("ssh://dg-test/{scan}");
    let first = crate::index::remote_scan_with(
        &e.idx,
        &root_url,
        &h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap();
    assert_eq!(first.new, 2, "{first:?}");

    h.dev_overrides.insert(scan.to_string(), 200);
    let zscan_url = format!("ssh://dg-test/{inside_target}");
    let second_scan = crate::index::remote_scan_with(
        &e.idx,
        &zscan_url,
        &h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap();
    assert_eq!(second_scan.unchanged, 1, "{second_scan:?}");
    assert_eq!(second_scan.changed, 0, "{second_scan:?}");

    let rows: Vec<(String, i64, Option<Vec<u8>>)> = e
        .idx
        .conn
        .prepare("SELECT path, dev, full FROM files WHERE ino = ?1 ORDER BY path")
        .unwrap()
        .query_map([ino as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(
        rows.iter()
            .all(|(_, dev, full)| *dev == 200 && full.is_some()),
        "exact inode continuity must carry the device renumbering to every alias: {rows:?}"
    );
    let report = e.report(&crate::index_report::IndexReportOptions {
        min_size: 1,
        ..Default::default()
    });
    assert!(
        report.groups.is_empty(),
        "device renumbering must not turn one hardlinked inode into copies: {report:#?}"
    );
}

#[test]
fn failed_cross_namespace_hardlink_hash_never_becomes_a_probable_duplicate() {
    let mut h = FakeHost::linux()
        .with_mount(Some("/"))
        .with_nested_mount_same_fsid_for_test("/a", "/alpha")
        .with_nested_mount_same_fsid_for_test("/b", "/beta");
    h.printf = false;
    let second = T0 / 1_000_000_000 * 1_000_000_000;
    let ino = h.put("/a/x.bin", b"aaaa", second + 100_000_000);
    h.put_ino("/b/y.bin", b"aaaa", second + 100_000_000, ino);

    let e = Estate::new("remote-hardlink-cross-location-hash-failure");
    write(&e.loc("lv").join("shared.bin"), b"aaaa");
    e.add("lv");
    for url in ["ssh://dg-test//a", "ssh://dg-test//b"] {
        crate::index::remote_scan_with(
            &e.idx,
            url,
            &h,
            AgentMode::Never,
            None,
            &Progress::default(),
        )
        .unwrap();
    }

    h.put_ino("/a/x.bin", b"bbbb", second + 200_000_000, ino);
    h.put_ino("/b/y.bin", b"bbbb", second + 200_000_000, ino);
    h.set_unreadable("/a/x.bin");
    let scan = crate::index::remote_scan_with(
        &e.idx,
        "ssh://dg-test//a",
        &h,
        AgentMode::Never,
        None,
        &Progress::default(),
    )
    .unwrap();
    assert_eq!(scan.hashed, Some(0), "{scan:?}");

    let rows: Vec<(String, Option<Vec<u8>>, bool)> = e
        .idx
        .conn
        .prepare("SELECT path, full, evidence_invalidated FROM files WHERE ino = ?1 ORDER BY path")
        .unwrap()
        .query_map([ino as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(
        rows.iter().all(|(_, full, bad)| full.is_none() && *bad),
        "hash failure must leave every alias explicitly evidenceless: {rows:?}"
    );
    let report = e.report(&crate::index_report::IndexReportOptions {
        min_size: 1,
        ..Default::default()
    });
    assert!(
        report.groups.is_empty(),
        "withdrawn evidence must not become a probable duplicate: {report:#?}"
    );
    assert_eq!(
        report.unverifiable.len(),
        1,
        "the unknown physical file belongs in unverifiable evidence: {report:#?}"
    );
}

#[test]
fn whole_second_shell_stat_collision_is_not_positive_coordinate_evidence() {
    let scan = "/storage/remote";
    let trigger = format!("{scan}/trigger");
    let file = format!("{scan}/indexed/precise.bin");
    let h = btrfs_boundary_fixture(scan);
    let ino = h.put(&file, b"aaaa", T0);
    h.remove(&file);
    // Same inode, same size and same whole second, but a different nanosecond
    // mtime and different bytes. Whole-second shell stat evidence must never
    // prove that the old digest still describes this file.
    h.put_ino(&file, b"bbbb", T0 + 400_000_000, ino);
    h.put(&format!("{trigger}/t.bin"), b"t", T0 + 2);

    let e = Estate::new("remote-mtime-precision-repair");
    let uuid = "ssh://dg-test/b7f5ca11";
    let loc = seed_remote_location(&e, uuid, "/");
    seed_scan_root(&e, loc, "");
    seed_file(
        &e,
        loc,
        "indexed/precise.bin",
        4,
        0,
        ino,
        Some(FakeHost::digest("md5sum", b"aaaa")),
    );
    write(&e.loc("lv").join("copy.bin"), b"aaaa");
    e.add("lv");

    let outcome = scan_unless_covered(&e, &trigger, &h);
    assert!(matches!(
        outcome,
        crate::index::RemoteIndexOutcome::Indexed(_)
    ));
    let row: (String, i64) = e
        .idx
        .conn
        .query_row(
            "SELECT path, coordinate_version FROM files \
             WHERE location_id = ?1 AND path = 'indexed/precise.bin'",
            [loc],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        row,
        ("indexed/precise.bin".to_string(), 0),
        "same-second shell metadata must leave the row unknown rather than prove it"
    );
    let report = e.report(&crate::index_report::IndexReportOptions {
        min_size: 1,
        ..Default::default()
    });
    assert!(
        report.groups.is_empty(),
        "the changed remote file must not be reported with the old digest: {report:#?}"
    );
}

#[test]
fn unknown_boundary_rows_do_not_enter_the_dupes_report() {
    let scan = "/storage/remote";
    let trigger = format!("{scan}/trigger");
    let file = format!("{scan}/indexed/shared.bin");
    let mut h = btrfs_boundary_fixture(scan);
    // The target has a statfs id, but the enclosing mount does not yield one:
    // the boundary is neither proved nor disproved. That is exactly the case
    // that must not turn unknown coordinates into report evidence.
    h.fsid = None;
    let ino = h.put(&file, b"f", T0);
    h.put(&format!("{trigger}/trigger.bin"), b"trigger", T0 + 1);

    let e = Estate::new("review1801-unknown-boundary-report");
    let uuid = "ssh://dg-test/b7f5ca11";
    let loc = seed_remote_location(&e, uuid, scan);
    seed_scan_root(&e, loc, "indexed");
    seed_file(
        &e,
        loc,
        "indexed/shared.bin",
        1,
        0,
        ino,
        Some(FakeHost::digest("md5sum", b"f")),
    );
    write(&e.loc("lv").join("shared.bin"), b"f");
    e.add("lv");

    let outcome = scan_unless_covered(&e, &trigger, &h);
    assert!(matches!(
        outcome,
        crate::index::RemoteIndexOutcome::Indexed(_)
    ));
    let finds_before = h.count(|c| c.first().map(String::as_str) == Some("find"));
    let second = scan_unless_covered(&e, &trigger, &h);
    assert!(
        matches!(
            second,
            crate::index::RemoteIndexOutcome::AlreadyCovered { .. }
        ),
        "inert unknown rows must not invalidate current coverage forever"
    );
    assert_eq!(
        h.count(|c| c.first().map(String::as_str) == Some("find")),
        finds_before,
        "inert unknown rows must not cause an unbounded rescan loop"
    );
    let report = e.report(&crate::index_report::IndexReportOptions {
        min_size: 1,
        ..Default::default()
    });
    let remote_paths: Vec<PathBuf> = report
        .groups
        .iter()
        .flat_map(|g| g.copies.iter())
        .filter(|c| c.location_uuid == uuid)
        .map(|c| c.path.clone())
        .collect();
    assert!(
        !remote_paths
            .iter()
            .any(|p| p == &PathBuf::from("/indexed/shared.bin")),
        "an unproved legacy coordinate became a phantom report copy: {remote_paths:?}; report={report:#?}"
    );
}

#[test]
fn missing_rows_never_inherit_scan_generation_provenance() {
    let scan = "/storage/remote";
    let visible = format!("{scan}/visible.bin");
    let lost = format!("{scan}/blocked/lost.bin");
    let h = btrfs_boundary_fixture(scan);
    let visible_ino = h.put(&visible, b"visible", T0);
    let lost_ino = h.put(&lost, b"lost-evidence", T0 + 1);
    h.remove(&lost);
    h.put(&format!("{scan}/trigger.bin"), b"trigger", T0 + 2);

    let e = Estate::new("remote-generation-provenance");
    let uuid = "ssh://dg-test/b7f5ca11";
    let loc = seed_remote_location(&e, uuid, "/");
    seed_scan_root(&e, loc, "");
    seed_file(
        &e,
        loc,
        "visible.bin",
        7,
        0,
        visible_ino,
        Some(vec![7u8; 16]),
    );
    seed_file(
        &e,
        loc,
        "blocked/lost.bin",
        13,
        0,
        lost_ino,
        Some(FakeHost::digest("md5sum", b"lost-evidence")),
    );
    write(&e.loc("lv").join("lost-copy.bin"), b"lost-evidence");
    e.add("lv");

    let outcome = scan_unless_covered(&e, scan, &h);
    assert!(matches!(
        outcome,
        crate::index::RemoteIndexOutcome::Indexed(_)
    ));
    let paths = seed_file_paths(&e, loc);
    assert!(
        paths.contains(&"storage/remote/visible.bin".to_string()),
        "the exact legacy row must be repaired: {paths:?}"
    );
    assert!(
        !paths.contains(&"storage/remote/blocked/lost.bin".to_string()),
        "a missing row must not become current evidence through its scan generation: {paths:?}"
    );
    let lost_version: i64 = e
        .idx
        .conn
        .query_row(
            "SELECT coordinate_version FROM files WHERE location_id = ?1 AND path = 'blocked/lost.bin'",
            [loc],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        lost_version, 0,
        "genuine absence is not proof of the other coordinate either; the row stays inert"
    );
    let finds_before = h.count(|c| c.first().map(String::as_str) == Some("find"));
    let second = scan_unless_covered(&e, scan, &h);
    assert!(
        matches!(
            second,
            crate::index::RemoteIndexOutcome::AlreadyCovered { .. }
        ),
        "an inert missing row must not force the same current scan forever"
    );
    assert_eq!(
        h.count(|c| c.first().map(String::as_str) == Some("find")),
        finds_before,
        "inert unknown rows must not cause an unbounded rescan loop"
    );

    let report = e.report(&crate::index_report::IndexReportOptions {
        min_size: 1,
        ..Default::default()
    });
    assert!(
        report.groups.is_empty(),
        "the missing remote row must not become a confirmed duplicate: {report:#?}"
    );
}
#[test]
fn directory_occupants_block_coordinate_repair() {
    let scan = "/storage/remote";
    let visible = format!("{scan}/visible.bin");
    let legacy_dir = format!("{scan}/indexed/gone.bin");
    let correct_dir = "/corrected.bin";
    let trigger = format!("{scan}/trigger.bin");
    let h = btrfs_boundary_fixture(scan);
    let visible_ino = h.put(&visible, b"visible", T0);
    let legacy_gone_ino = h.put(&legacy_dir, b"gone", T0 + 1);
    let correct_gone_ino = h.put(correct_dir, b"correct-gone", T0 + 2);
    h.remove(&legacy_dir);
    h.remove(correct_dir);
    // The exact file is gone and a directory now occupies each interpretation.
    // A typed shell stat record must prove occupancy; otherwise scan-generation
    // inheritance would move stale digest evidence onto the directory.
    h.dirs.lock().unwrap().insert(legacy_dir.clone());
    h.dirs.lock().unwrap().insert(correct_dir.to_string());
    h.put(&trigger, b"trigger", T0 + 3);

    let e = Estate::new("remote-directory-coordinate-occupant");
    let uuid = "ssh://dg-test/b7f5ca11";
    let loc = seed_remote_location(&e, uuid, "/");
    seed_scan_root(&e, loc, "");
    seed_file(
        &e,
        loc,
        "visible.bin",
        7,
        0,
        visible_ino,
        Some(vec![7u8; 16]),
    );
    seed_file(
        &e,
        loc,
        "indexed/gone.bin",
        4,
        0,
        legacy_gone_ino,
        Some(vec![8u8; 16]),
    );
    seed_file(
        &e,
        loc,
        "corrected.bin",
        11,
        0,
        correct_gone_ino,
        Some(vec![9u8; 16]),
    );

    let outcome = scan_unless_covered(&e, scan, &h);
    assert!(matches!(
        outcome,
        crate::index::RemoteIndexOutcome::Indexed(_)
    ));
    let paths = seed_file_paths(&e, loc);
    assert!(
        paths.contains(&"storage/remote/visible.bin".to_string()),
        "the exact legacy row must still be repaired: {paths:?}"
    );
    assert!(
        !paths
            .iter()
            .any(|p| p.contains("storage/remote/indexed/gone.bin")
                || p == "storage/remote/corrected.bin"),
        "a directory occupant must never receive stale file evidence: {paths:?}"
    );
    for path in ["indexed/gone.bin", "corrected.bin"] {
        let version: i64 = e
            .idx
            .conn
            .query_row(
                "SELECT coordinate_version FROM files WHERE location_id = ?1 AND path = ?2",
                rusqlite::params![loc, path],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            version, 0,
            "{path} may remain only as inert unknown-generation evidence"
        );
    }
}
