//! `diskghost mcp`: the MCP server (stdio, JSON-RPC 2.0) — protocol
//! handshake, the exact read-only tool allowlist, hostile-input rejection,
//! the fixed plans directory, and the one-writer-per-index rule.
//!
//! Every server here runs against a scratch index (`--db`) with HOME,
//! XDG_DATA_HOME and XDG_STATE_HOME pointed into a throwaway directory:
//! no test ever opens the owner's index or writes outside its tempdir.

mod common;

use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::time::{Duration, Instant};

use common::*;
use serde_json::json;
#[cfg(unix)]
use serde_json::Value;

// ---------------------------------------------------------------- protocol

#[test]
fn mcp_handshake_2025_06_18() {
    let sb = Sandbox::new("hs-0618");
    let mut m = sb.spawn(&[]);
    let r = m.handshake("2025-06-18");
    assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
    assert!(r["result"]["capabilities"]["tools"].is_object());
    assert_eq!(r["result"]["serverInfo"]["name"], "diskghost");
    assert_eq!(
        r["result"]["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );
    // ping answers an empty result.
    let p = m.request("ping", json!({}));
    assert_eq!(p["result"], json!({}));
}

#[test]
fn mcp_handshake_2025_11_25() {
    let sb = Sandbox::new("hs-1125");
    let mut m = sb.spawn(&[]);
    let r = m.handshake("2025-11-25");
    assert_eq!(r["result"]["protocolVersion"], "2025-11-25");
    assert!(r["result"]["capabilities"]["tools"].is_object());
}

#[test]
fn mcp_unsupported_client_version_gets_the_newest_supported() {
    let sb = Sandbox::new("hs-future");
    let mut m = sb.spawn(&[]);
    let r = m.handshake("2099-01-01");
    assert_eq!(r["result"]["protocolVersion"], "2025-11-25");
}

#[test]
fn mcp_unknown_method_is_an_error_and_unknown_notifications_are_ignored() {
    let sb = Sandbox::new("unknown");
    let mut m = sb.spawn(&[]);
    m.handshake("2025-06-18");
    m.notify("notifications/definitely-not-real", json!({"x": 1}));
    let r = m.request("resources/subscribe", json!({}));
    assert_eq!(r["error"]["code"], -32601, "{r}");
    // The ignored notification produced no frame: the next frame is this ping's.
    let p = m.request("ping", json!({}));
    assert_eq!(p["result"], json!({}));
}

// 2026-07-28: no `initialize`; every request names its version in `_meta`,
// `server/discover` says what the server speaks.
#[test]
fn mcp_2026_07_28_is_stateless_with_server_discover() {
    let sb = Sandbox::new("modern");
    let mut m = sb.spawn(&[]);
    let meta = json!({"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}});
    // No handshake at all.
    let d = m.request("server/discover", meta.clone());
    let r = &d["result"];
    assert_eq!(r["resultType"], "complete");
    assert_eq!(
        r["supportedVersions"],
        json!(["2025-06-18", "2025-11-25", "2026-07-28"])
    );
    assert!(r["capabilities"]["tools"].is_object());
    assert_eq!(
        r["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "diskghost"
    );
    assert!(r["ttlMs"].as_u64().is_some() && r["cacheScope"].is_string());
    // tools/list carries resultType + ttlMs + cacheScope on the result.
    let l = m.request("tools/list", meta.clone());
    assert_eq!(l["result"]["resultType"], "complete");
    assert!(l["result"]["ttlMs"].as_u64().is_some());
    assert!(l["result"]["cacheScope"].is_string());
    assert_eq!(
        l["result"]["tools"].as_array().unwrap().len(),
        ALLOWLIST.len()
    );
    // tools/call too.
    let c = m.request(
        "tools/call",
        json!({"name": "list_jobs", "arguments": {}, "_meta": meta["_meta"].clone()}),
    );
    assert_eq!(c["result"]["resultType"], "complete");
    // An unknown version is refused with the supported list.
    let bad = m.request(
        "tools/list",
        json!({"_meta": {"io.modelcontextprotocol/protocolVersion": "2099-01-01"}}),
    );
    assert_eq!(bad["error"]["code"], -32022, "{bad}");
    assert_eq!(bad["error"]["data"]["requested"], "2099-01-01");
    assert!(bad["error"]["data"]["supported"].is_array());
}

// --------------------------------------------------- the read-only surface

#[test]
fn mcp_tool_allowlist_is_exact() {
    let sb = Sandbox::new("allow");
    let mut m = sb.spawn(&[]);
    m.handshake("2025-06-18");
    let r = m.request("tools/list", json!({}));
    let tools = r["result"]["tools"].as_array().expect("tools array");
    let mut names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    names.sort_unstable();
    assert_eq!(names, ALLOWLIST, "the tool list must equal the allowlist");

    let read_only = [
        "diff_since",
        "find_files",
        "index_status",
        "job_status",
        "list_drives",
        "list_jobs",
        "list_locations",
        "list_snapshots",
    ];
    for t in tools {
        let name = t["name"].as_str().unwrap();
        assert_eq!(t["inputSchema"]["type"], "object", "{name}");
        assert!(t["description"].as_str().is_some_and(|d| d.len() > 20));
        let a = &t["annotations"];
        assert_eq!(
            a["readOnlyHint"],
            json!(read_only.contains(&name)),
            "{name}: readOnlyHint must be honest"
        );
        assert_eq!(a["destructiveHint"], json!(false), "{name}");
        // No caller-chosen output / cache path anywhere in any schema.
        let props = t["inputSchema"]["properties"].as_object().cloned();
        for key in props.iter().flat_map(|p| p.keys()) {
            assert!(
                !matches!(
                    key.as_str(),
                    "output"
                        | "output_path"
                        | "out"
                        | "file"
                        | "cache"
                        | "cache_file"
                        | "plan_path"
                ),
                "{name} takes a caller path: {key}"
            );
        }
    }
    // plan_dedup in particular: the policy, never a destination.
    let plan = tools.iter().find(|t| t["name"] == "plan_dedup").unwrap();
    let keys: Vec<&String> = plan["inputSchema"]["properties"]
        .as_object()
        .unwrap()
        .keys()
        .collect();
    assert!(keys.iter().any(|k| *k == "min_copies"), "{keys:?}");
}

/// Strip `//` comments and string/char literals from Rust source, so the
/// scan below sees code only (a doc line may *say* "apply"; a call may not).
fn code_only(src: &str) -> String {
    let b: Vec<char> = src.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == '/' && b.get(i + 1) == Some(&'/') {
            while i < b.len() && b[i] != '\n' {
                i += 1;
            }
        } else if c == '"' {
            i += 1;
            while i < b.len() && b[i] != '"' {
                if b[i] == '\\' {
                    i += 1;
                }
                i += 1;
            }
            i += 1;
            out.push_str("\"\"");
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

fn words(src: &str) -> Vec<String> {
    src.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect()
}

#[test]
fn mcp_module_has_no_mutating_symbols() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/mcp");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "rs"))
        .collect();
    files.sort();
    assert!(
        !files.is_empty(),
        "no mcp module sources in {}",
        dir.display()
    );
    let forbidden = [
        "apply",
        "undo",
        "reclaim",
        "remove_path",
        "RemoveMode",
        "ReclaimAction",
        // `forget` is allowed: forget_location drops index rows only (like
        // set_location_role it mutates the index, never a user file).
        "rename",
        "remove_file",
        "remove_dir",
        "remove_dir_all",
        "trash",
        "hard_link",
        "symlink",
        "set_permissions",
        "set_modified",
        "truncate",
    ];
    let mut hits = Vec::new();
    for f in &files {
        let name = f.file_name().unwrap().to_string_lossy();
        if name == "tests.rs" {
            continue; // the module's own tests may name what they forbid
        }
        let code = code_only(&std::fs::read_to_string(f).unwrap());
        for w in words(&code) {
            if forbidden.contains(&w.as_str()) {
                hits.push(format!("{name}: {w}"));
            }
        }
        // `fs::write` / `File::create` would be a free-form file write; only
        // `create_new` on the plans directory is allowed.
        for needle in ["fs::write", "File::create(", "fs::remove", "fs::rename"] {
            if code.contains(needle) {
                hits.push(format!("{name}: {needle}"));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "mutating symbols in the mcp module: {hits:?}"
    );
}

// ------------------------------------------------------ hostile arguments

#[test]
fn mcp_hostile_ssh_urls_are_rejected_before_any_process_is_spawned() {
    let sb = Sandbox::new("hostile");
    let mut m = sb.spawn(&[]);
    m.handshake("2025-06-18");
    for url in [
        "ssh://-oProxyCommand=x//p",
        "ssh://a b//p",
        "ssh://host;rm//p",
        "ssh://$(id)//p",
        "ssh://host`id`//p",
        // The path half is model input too: relative paths (a leading dash
        // reads as an option to remote `find`) are refused, only
        // `ssh://host//absolute/path` is accepted.
        "ssh://h/-delete",
        "ssh://h/rel/dir",
        "ssh://h",
        "ssh://h/",
    ] {
        for tool in ["add_location", "start_scan"] {
            let r = m.call(tool, json!({"path": url}));
            assert_eq!(r["isError"], json!(true), "{tool} {url}: {r}");
            assert_eq!(
                r["structuredContent"]["error"]["code"], "invalid_argument",
                "{tool} {url}: {r}"
            );
        }
    }
    // A relative local path is ambiguous for a server whose cwd is unknown.
    let r = m.call("add_location", json!({"path": "relative/dir"}));
    assert_eq!(r["isError"], json!(true), "{r}");
    assert!(
        !sb.ssh_marker.exists(),
        "ssh was spawned: {}",
        std::fs::read_to_string(&sb.ssh_marker).unwrap_or_default()
    );
}

// ------------------------------------------------------------- plans dir

#[test]
#[cfg(unix)]
fn mcp_plan_goes_to_the_fixed_plans_dir_and_never_overwrites() {
    let sb = Sandbox::new("plans");
    let tree = sb.fixture("tree");
    let mut m = sb.spawn(&[]);
    m.handshake("2025-06-18");
    let add = m.ok("add_location", json!({"path": tree.to_str().unwrap()}));
    m.wait_job(add["job_id"].as_str().unwrap(), "done");

    let policy = json!({"min_copies": 1, "distinct": "none"});
    let p1 = m.ok("plan_dedup", policy.clone());
    let path1 = PathBuf::from(p1["plan_path"].as_str().expect("plan_path"));
    let plans = sb.state.join("diskghost/plans");
    assert_eq!(path1.parent().unwrap(), plans, "{path1:?}");
    let fname = path1.file_name().unwrap().to_string_lossy().to_string();
    let ok_name = fname.starts_with("plan-")
        && fname.ends_with(".json")
        && fname.len() == "plan-20260101T000000Z-0123abcd.json".len()
        && fname[5..13].chars().all(|c| c.is_ascii_digit())
        && fname[13..14] == *"T"
        && fname[20..21] == *"Z";
    assert!(ok_name, "unexpected plan file name {fname}");
    assert_eq!(
        p1["next_step"],
        format!("diskghost apply {} --dry-run", path1.display())
    );
    let plan: Value = serde_json::from_str(&std::fs::read_to_string(&path1).unwrap()).unwrap();
    assert_eq!(plan["version"], 1);
    assert!(plan["summary"]["actions"].as_u64().unwrap() >= 2, "{plan}");
    assert_eq!(p1["summary"], plan["summary"]);
    let file_group = &plan["groups"][0];
    assert_eq!(file_group["proof_algos"], json!(["blake3"]));
    assert!(file_group["kept"].as_array().unwrap().iter().all(|k| {
        k["proof_algo"] == "blake3" && k["proof_digest"].as_str().is_some_and(|d| d.len() == 64)
    }));
    assert!(file_group["actions"].as_array().unwrap().iter().all(|a| {
        a["proof_algo"] == "blake3" && a["proof_digest"].as_str().is_some_and(|d| d.len() == 64)
    }));
    let returned_group = &p1["groups"][0];
    assert_eq!(returned_group["proof_algos"], file_group["proof_algos"]);
    assert_eq!(returned_group["kept"], file_group["kept"]);
    assert_eq!(returned_group["actions"], file_group["actions"]);

    // A second plan is a new file; the first is byte-identical afterwards.
    let before = std::fs::read(&path1).unwrap();
    let p2 = m.ok("plan_dedup", policy);
    let path2 = PathBuf::from(p2["plan_path"].as_str().unwrap());
    assert_ne!(path1, path2);
    assert_eq!(std::fs::read(&path1).unwrap(), before);
    let mut listed: Vec<_> = std::fs::read_dir(&plans)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    listed.sort();
    assert_eq!(listed.len(), 2, "{listed:?}");

    // The fixture is untouched (no quarantine folder, same files).
    let mut names: Vec<_> = std::fs::read_dir(&tree)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    names.sort();
    assert_eq!(names, ["a", "b"]);
}

// ----------------------------------------------- one writer, honest busy

#[test]
#[cfg(unix)]
fn mcp_writer_jobs_are_serialized_and_queued() {
    let sb = Sandbox::new("serial");
    let t1 = sb.fixture("one");
    let t2 = sb.fixture("two");
    // The test-only hold keeps the first writer inside its turn long
    // enough to observe the second one queued behind it.
    let mut m = sb.spawn(&[("DISKGHOST_MCP_JOB_HOLD_MS", "1500")]);
    m.handshake("2025-06-18");
    let a = m.ok("add_location", json!({"path": t1.to_str().unwrap()}));
    let b = m.ok("add_location", json!({"path": t2.to_str().unwrap()}));
    let (ja, jb) = (a["job_id"].as_str().unwrap(), b["job_id"].as_str().unwrap());
    assert_ne!(ja, jb);
    let t = Instant::now();
    let mut saw_queue = false;
    loop {
        let sa = m.ok("job_status", json!({"job_id": ja}));
        let sb_ = m.ok("job_status", json!({"job_id": jb}));
        let running = |s: &Value| s["state"] == "running";
        assert!(
            !(running(&sa) && running(&sb_)),
            "two writer jobs running at once: {sa} / {sb_}"
        );
        if running(&sa) && sb_["state"] == "queued" {
            saw_queue = true;
        }
        if sa["state"] == "done" && sb_["state"] == "done" {
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(60), "stuck: {sa} / {sb_}");
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(
        saw_queue,
        "never saw the second job queued behind the first"
    );
    let jobs = m.ok("list_jobs", json!({}));
    assert_eq!(jobs["jobs"].as_array().unwrap().len(), 2);
}

// ------------------------------------------------ shared job registry

#[cfg(unix)]
#[test]
fn mcp_jobs_are_visible_across_server_processes() {
    // The shared job registry (index-jobs.db): a job queued on server A is
    // reported by server B's list_jobs and job_status, with the same field
    // shape a same-process job has.
    let sb = Sandbox::new("shared");
    let tree = sb.fixture("tree");
    let mut a = sb.spawn(&[("DISKGHOST_MCP_JOB_HOLD_MS", "1500")]);
    a.handshake("2025-06-18");
    let add = a.ok("add_location", json!({"path": tree.to_str().unwrap()}));
    let id = add["job_id"].as_str().unwrap();

    let mut b = sb.spawn(&[]);
    b.handshake("2025-06-18");
    let st = b.ok("job_status", json!({"job_id": id}));
    for key in [
        "job_id",
        "kind",
        "target",
        "state",
        "phase",
        "files",
        "bytes",
        "total_files",
        "total_bytes",
        "elapsed_ms",
        "queued_ms",
    ] {
        assert!(st.get(key).is_some(), "foreign job row lacks {key}: {st}");
    }
    assert_eq!(st["job_id"], id);
    assert_eq!(st["target"], tree.to_str().unwrap());
    assert!(
        ["queued", "running"].contains(&st["state"].as_str().unwrap()),
        "{st}"
    );
    let foreign = b.ok("list_jobs", json!({}));
    let rows = foreign["jobs"].as_array().unwrap();
    let row = rows
        .iter()
        .find(|j| j["job_id"] == id)
        .unwrap_or_else(|| panic!("server B cannot see A's job {id}: {rows:?}"));
    assert_eq!(row["kind"], "scan", "{row}");

    // When A's job finishes, B reads its final state and result.
    a.wait_job(id, "done");
    let done = b.ok("job_status", json!({"job_id": id}));
    assert_eq!(done["state"], "done", "{done}");
    assert!(done["result"]["summaries"].is_array(), "{done}");

    // A foreign job cannot be cancelled here — with an honest answer.
    let add2 = a.ok("add_location", json!({"path": tree.to_str().unwrap()}));
    let id2 = add2["job_id"].as_str().unwrap();
    let c = b.call("cancel_job", json!({"job_id": id2}));
    assert_eq!(c["isError"], json!(true));
    assert_eq!(
        c["structuredContent"]["error"]["code"], "foreign_job",
        "{c}"
    );
    // And an id nobody knows still answers unknown_job.
    let u = b.call("cancel_job", json!({"job_id": "job-0-999"}));
    assert_eq!(
        u["structuredContent"]["error"]["code"], "unknown_job",
        "{u}"
    );
    a.wait_job(id2, "done");
}

#[cfg(unix)]
#[test]
fn mcp_a_killed_writers_job_reports_interrupted() {
    // A writer that dies mid-job stops heartbeating: its 'running' row ages
    // past the stale threshold and reads 'interrupted', never 'running'
    // forever — through a second process's job_status.
    let sb = Sandbox::new("killed");
    let tree = sb.fixture("tree");
    let mut a = sb.spawn(&[("DISKGHOST_MCP_JOB_HOLD_MS", "60000")]);
    a.handshake("2025-06-18");
    let add = a.ok("add_location", json!({"path": tree.to_str().unwrap()}));
    let id = add["job_id"].as_str().unwrap().to_string();
    a.wait_job(&id, "running");

    let mut b = sb.spawn(&[]);
    b.handshake("2025-06-18");
    assert_eq!(
        b.ok("job_status", json!({"job_id": id}))["state"],
        "running"
    );
    a.kill(); // SIGKILL: no cleanup, heartbeats stop here.

    let t = Instant::now();
    loop {
        let s = b.ok("job_status", json!({"job_id": id}));
        if s["state"] == "interrupted" {
            break;
        }
        assert_eq!(s["state"], "running", "unexpected state: {s}");
        assert!(
            t.elapsed() < Duration::from_secs(60),
            "never interrupted: {s}"
        );
        std::thread::sleep(Duration::from_secs(1));
    }
    // The interruption is visible in list_jobs too.
    let jobs = b.ok("list_jobs", json!({}));
    let row = jobs["jobs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|j| j["job_id"] == id)
        .unwrap();
    assert_eq!(row["state"], "interrupted", "{row}");
}

#[test]
fn mcp_cancel_job_ends_cancelled() {
    let sb = Sandbox::new("cancel");
    let t1 = sb.fixture("one");
    let t2 = sb.fixture("two");
    let mut m = sb.spawn(&[("DISKGHOST_MCP_JOB_HOLD_MS", "30000")]);
    m.handshake("2025-06-18");
    let a = m.ok("add_location", json!({"path": t1.to_str().unwrap()}));
    let b = m.ok("add_location", json!({"path": t2.to_str().unwrap()}));
    let (ja, jb) = (a["job_id"].as_str().unwrap(), b["job_id"].as_str().unwrap());
    // Cancelling the queued one first, then the running one.
    let c = m.ok("cancel_job", json!({"job_id": jb}));
    assert_eq!(c["cancel_requested"], json!(true));
    m.wait_job(jb, "cancelled");
    m.ok("cancel_job", json!({"job_id": ja}));
    m.wait_job(ja, "cancelled");
    let r = m.call("cancel_job", json!({"job_id": "job-nope"}));
    assert_eq!(r["isError"], json!(true));
}

#[test]
#[cfg(unix)]
fn mcp_index_busy_is_honest_when_another_process_holds_the_lock() {
    let sb = Sandbox::new("busy");
    let tree = sb.fixture("tree");
    let mut m = sb.spawn(&[("DISKGHOST_MCP_BUSY_MS", "300")]);
    m.handshake("2025-06-18");
    // Seed the scratch index first, through the server itself.
    let add = m.ok("add_location", json!({"path": tree.to_str().unwrap()}));
    m.wait_job(add["job_id"].as_str().unwrap(), "done");

    // Another process (as `diskghost index add` is for #1366) takes the
    // write lock and keeps it.
    let other = rusqlite::Connection::open(&sb.db).unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();

    let started = Instant::now();
    for (tool, args) in [
        ("add_location", json!({"path": tree.to_str().unwrap()})),
        ("dupes_report", json!({"min_size_bytes": 1})),
        ("plan_dedup", json!({"min_copies": 1, "distinct": "none"})),
    ] {
        let r = m.call(tool, args);
        assert_eq!(r["isError"], json!(true), "{tool} must not succeed: {r}");
        let e = &r["structuredContent"]["error"];
        assert_eq!(e["code"], "index_busy", "{tool}: {r}");
        assert_eq!(e["db"], sb.db.to_str().unwrap(), "{tool}: {r}");
    }
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "busy must be bounded, took {:?}",
        started.elapsed()
    );
    // Reads are not blocked by the other writer.
    let locs = m.ok("list_locations", json!({}));
    assert_eq!(locs["locations"].as_array().unwrap().len(), 1);

    // Lock released → the same call works.
    other.execute_batch("ROLLBACK").unwrap();
    drop(other);
    let again = m.ok("add_location", json!({"path": tree.to_str().unwrap()}));
    m.wait_job(again["job_id"].as_str().unwrap(), "done");
}

// ------------------------------------------ parity tools (#1410)

/// Seed a scratch index with the fixture and return (tree, location uuid).
#[cfg(unix)]
fn seeded(m: &mut common::Mcp, sb: &Sandbox) -> (PathBuf, String) {
    let tree = sb.fixture("tree");
    let add = m.ok("add_location", json!({"path": tree.to_str().unwrap()}));
    m.wait_job(add["job_id"].as_str().unwrap(), "done");
    let locs = m.ok("list_locations", json!({"probe_remote": false}));
    let uuid = locs["locations"][0]["uuid"].as_str().unwrap().to_string();
    (tree, uuid)
}

#[test]
#[cfg(unix)]
fn mcp_forget_location_drops_index_rows_and_no_file() {
    let sb = Sandbox::new("forget");
    let mut m = sb.spawn(&[]);
    m.handshake("2025-06-18");
    let (tree, uuid) = seeded(&mut m, &sb);

    let bad = m.call("forget_location", json!({"uuid": ""}));
    assert_eq!(bad["isError"], json!(true), "{bad}");
    let none = m.ok("forget_location", json!({"uuid": "no-such-uuid"}));
    assert_eq!(none["forgotten"], json!(false));

    let r = m.ok("forget_location", json!({"uuid": uuid}));
    assert_eq!(r["forgotten"], json!(true), "{r}");
    let locs = m.ok("list_locations", json!({"probe_remote": false}));
    assert!(locs["locations"].as_array().unwrap().is_empty(), "{locs}");
    assert!(tree.join("a/one.bin").is_file(), "a user file was touched");
}

#[test]
#[cfg(unix)]
fn mcp_find_files_matches_substrings_and_pages() {
    let sb = Sandbox::new("find");
    let mut m = sb.spawn(&[]);
    m.handshake("2025-06-18");
    let (tree, uuid) = seeded(&mut m, &sb);

    // Case-insensitive substring over the full path.
    let r = m.ok("find_files", json!({"pattern": "TWO.BIN"}));
    let files = r["files"].as_array().unwrap();
    assert_eq!(files.len(), 1, "{r}");
    assert_eq!(files[0]["location_uuid"], json!(uuid));
    assert!(files[0]["path"].as_str().unwrap().ends_with("b/two.bin"));
    assert_eq!(files[0]["size"], json!(64 * 1024));
    assert_eq!(r["has_more"], json!(false));

    // `%` and `_` are literal, not wildcards.
    let wild = m.ok("find_files", json!({"pattern": "%"}));
    assert_eq!(wild["count"], json!(0), "{wild}");

    // Paging: 4 files, 3 matches of .bin under b/ and a/ → pages of 1.
    let p1 = m.ok("find_files", json!({"pattern": ".bin", "limit": 1}));
    assert_eq!(p1["count"], json!(1));
    assert_eq!(p1["has_more"], json!(true), "{p1}");
    let p2 = m.ok(
        "find_files",
        json!({"pattern": ".bin", "limit": 1, "offset": 3}),
    );
    assert_eq!(p2["count"], json!(1), "{p2}");
    assert_eq!(p2["has_more"], json!(false));

    // location = uuid or a root prefix; a foreign one matches nothing.
    let by_uuid = m.ok("find_files", json!({"pattern": "bin", "location": uuid}));
    assert_eq!(by_uuid["count"], json!(4), "{by_uuid}");
    let prefix = format!("{}/b/", tree.display());
    let by_prefix = m.ok("find_files", json!({"pattern": "bin", "location": prefix}));
    assert_eq!(by_prefix["count"], json!(2), "{by_prefix}");
    let other = m.ok(
        "find_files",
        json!({"pattern": "bin", "location": "/nowhere"}),
    );
    assert_eq!(other["count"], json!(0));

    for bad in [
        json!({}),
        json!({"pattern": ""}),
        json!({"pattern": "x", "limit": 1001}),
    ] {
        let r = m.call("find_files", bad);
        assert_eq!(r["isError"], json!(true), "{r}");
    }
}

#[test]
#[cfg(unix)]
fn mcp_index_status_reports_per_location_detail() {
    let sb = Sandbox::new("istatus");
    let mut m = sb.spawn(&[]);
    m.handshake("2025-06-18");
    let (_, uuid) = seeded(&mut m, &sb);

    let all = m.ok("index_status", json!({"probe_remote": false}));
    assert_eq!(all["locations"].as_array().unwrap().len(), 1, "{all}");
    let one = m.ok("index_status", json!({"location": uuid}));
    let l = &one["locations"][0];
    assert_eq!(l["uuid"], json!(uuid));
    assert_eq!(l["files"], json!(4), "{l}");
    assert_eq!(l["reachability"], json!("online"), "{l}");
    assert_eq!(l["role"], json!("normal"));
    assert!(l["last_scan_unix"].as_u64().unwrap() > 0);

    let r = m.call("index_status", json!({"location": "no-such-uuid"}));
    assert_eq!(r["isError"], json!(true), "{r}");
    assert_eq!(r["structuredContent"]["error"]["code"], "unknown_location");
}

/// Store two snapshots of `dir` the way the GUI does (`<ts>.dgs` under
/// `<data dir>/org.diskghost.app/snapshots/<root key>`).
#[cfg(unix)]
fn store_two_snapshots(sb: &Sandbox, dir: &Path) {
    use diskghost_core::{Options, Progress, ScanTree, Snapshot};
    let capture = || {
        Snapshot::capture(&ScanTree::build(
            dir,
            &Options::default(),
            &Progress::default(),
        ))
    };
    #[cfg(target_os = "macos")]
    let store = sb
        .root
        .join("home/Library/Application Support/org.diskghost.app/snapshots")
        .join(Snapshot::root_key(dir));
    #[cfg(not(target_os = "macos"))]
    let store = sb
        .root
        .join("data/org.diskghost.app/snapshots")
        .join(Snapshot::root_key(dir));
    std::fs::create_dir_all(&store).unwrap();
    capture().save(&store.join("100.dgs")).unwrap();
    std::fs::write(dir.join("a/new.bin"), vec![1u8; 10 * 1024]).unwrap();
    capture().save(&store.join("200.dgs")).unwrap();
}

#[test]
#[cfg(unix)]
fn mcp_list_snapshots_reads_the_gui_store() {
    let sb = Sandbox::new("snaplist");
    let tree = sb.fixture("tree");
    let mut m = sb.spawn(&[]);
    m.handshake("2025-06-18");
    let root = tree.to_str().unwrap();

    let none = m.ok("list_snapshots", json!({"root": root}));
    assert!(none["snapshots"].as_array().unwrap().is_empty(), "{none}");

    store_two_snapshots(&sb, &tree);
    let r = m.ok("list_snapshots", json!({"root": root}));
    let s = r["snapshots"].as_array().unwrap();
    assert_eq!(s.len(), 2, "{r}");
    assert_eq!(s[0]["taken_at"], json!(200), "newest first: {r}");
    assert_eq!(s[1]["taken_at"], json!(100));
    assert_eq!(s[0]["files"], json!(true));

    let rel = m.call("list_snapshots", json!({"root": "relative"}));
    assert_eq!(rel["isError"], json!(true), "{rel}");
}

#[test]
#[cfg(unix)]
fn mcp_diff_since_compares_two_stored_snapshots() {
    let sb = Sandbox::new("snapdiff");
    let tree = sb.fixture("tree");
    let mut m = sb.spawn(&[]);
    m.handshake("2025-06-18");
    let root = tree.to_str().unwrap();
    store_two_snapshots(&sb, &tree);

    let r = m.ok("diff_since", json!({"root": root, "snapshot": 100}));
    assert_eq!(r["new_files_count"], json!(1), "{r}");
    assert!(r["delta"].as_i64().unwrap() > 0, "{r}");

    let unknown = m.call("diff_since", json!({"root": root, "snapshot": 5}));
    assert_eq!(unknown["isError"], json!(true), "{unknown}");
    assert_eq!(
        unknown["structuredContent"]["error"]["code"],
        "unknown_snapshot"
    );
    let same = m.call("diff_since", json!({"root": root, "snapshot": 200}));
    assert_eq!(same["isError"], json!(true), "{same}");
}
