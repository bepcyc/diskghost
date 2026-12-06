"use strict";

// Unit tests for the pure UI helpers. Run with: node --test gui/ui/lib.test.js
const test = require("node:test");
const assert = require("node:assert/strict");
const lib = require("./lib.js");

test("human formats bytes like the Rust side", () => {
  assert.equal(lib.human(0), "0 B");
  assert.equal(lib.human(1023), "1023 B");
  assert.equal(lib.human(1024), "1.0 KB");
  assert.equal(lib.human(1536), "1.5 KB");
  assert.equal(lib.human(1024 ** 3 * 2.25), "2.3 GB");
  assert.equal(lib.human(1024 ** 5), "1.0 PB");
  assert.equal(lib.human(1024 ** 6), "1024.0 PB"); // capped at PB
});

test("sizes of folders the depth limit cut off are never shown as empty", () => {
  const fmt = (n) => String(n);
  const full = { size: 1536, file_count: 3 };
  assert.equal(lib.sizeText(full, "n/m"), "1.5 KB");
  assert.equal(lib.countText(full, fmt), "3");
  assert.equal(lib.unmeasured(full), false);
  const empty = { size: 0, file_count: 0, complete: true };
  assert.equal(lib.sizeText(empty, "n/m"), "0 B");
  assert.equal(lib.countText(empty, fmt), "0");
  const partly = { size: 1536, file_count: 3, complete: false };
  assert.equal(lib.sizeText(partly, "n/m"), "≥ 1.5 KB");
  assert.equal(lib.countText(partly, fmt), "≥ 3");
  assert.equal(lib.unmeasured(partly), false);
  const unread = { size: 0, file_count: 0, complete: false };
  assert.equal(lib.sizeText(unread, "n/m"), "n/m");
  assert.equal(lib.countText(unread, fmt), "—");
  assert.equal(lib.unmeasured(unread), true);
});

test("humanDelta carries the sign", () => {
  assert.equal(lib.humanDelta(0), "0 B");
  assert.equal(lib.humanDelta(1536), "+1.5 KB");
  assert.equal(lib.humanDelta(-1536), "-1.5 KB");
  assert.equal(lib.humanDelta(-1), "-1 B");
});

test("fmtMs picks a unit", () => {
  assert.equal(lib.fmtMs(12.4), "12 ms");
  assert.equal(lib.fmtMs(1500), "1.5 s");
  assert.equal(lib.fmtMs(61_000), "1m 1s");
});

test("baseName takes the last segment on either separator", () => {
  assert.equal(lib.baseName("C:\\Users\\me\\Downloads"), "Downloads");
  assert.equal(lib.baseName("/home/me/x/"), "x");
  assert.equal(lib.baseName("/"), "/");
});

test("fmtDate renders local YYYY-MM-DD HH:MM", () => {
  const s = lib.fmtDate(1_600_000_000);
  assert.match(s, /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$/);
  assert.equal(s.slice(0, 4), String(new Date(1_600_000_000 * 1000).getFullYear()));
});

test("crumbs keeps a drive root scannable", () => {
  assert.deepEqual(lib.crumbs("C:\\Users\\me"), [
    { label: "C:", target: "C:\\" },
    { label: "Users", target: "C:\\Users" },
    { label: "me", target: "C:\\Users\\me" },
  ]);
  assert.deepEqual(lib.crumbs("C:\\"), [{ label: "C:", target: "C:\\" }]);
  assert.deepEqual(lib.crumbs("D:\\Media\\"), [
    { label: "D:", target: "D:\\" },
    { label: "Media", target: "D:\\Media" },
  ]);
});

test("crumbs handles POSIX, UNC and relative paths", () => {
  assert.deepEqual(lib.crumbs("/home/me"), [
    { label: "/", target: "/" },
    { label: "home", target: "/home" },
    { label: "me", target: "/home/me" },
  ]);
  assert.deepEqual(lib.crumbs("/"), [{ label: "/", target: "/" }]);
  assert.deepEqual(lib.crumbs("\\\\server\\share\\x"), [
    { label: "\\\\server\\share", target: "\\\\server\\share" },
    { label: "x", target: "\\\\server\\share\\x" },
  ]);
  assert.deepEqual(lib.crumbs("foo/bar"), [
    { label: "foo", target: "foo" },
    { label: "bar", target: "foo/bar" },
  ]);
});

test("squarify tiles the whole area proportionally", () => {
  const items = [{ size: 6 }, { size: 3 }, { size: 1 }];
  const rects = lib.squarify(items, 0, 0, 100, 50);
  assert.equal(rects.length, 3);
  const area = rects.reduce((a, r) => a + r.w * r.h, 0);
  assert.ok(Math.abs(area - 5000) < 1e-6, `area ${area}`);
  assert.ok(Math.abs(rects[0].w * rects[0].h - 3000) < 1e-6);
  for (const r of rects) {
    assert.ok(r.x >= 0 && r.y >= 0 && r.x + r.w <= 100 + 1e-9 && r.y + r.h <= 50 + 1e-9);
  }
  assert.deepEqual(lib.squarify([], 0, 0, 10, 10), []);
});

test("deltaTint scales against the biggest change", () => {
  assert.deepEqual(lib.deltaTint(0, 100), { cls: "", strength: 0 });
  assert.deepEqual(lib.deltaTint(50, 100), { cls: "grow", strength: 0.5 });
  assert.deepEqual(lib.deltaTint(-100, 100), { cls: "shrink", strength: 1 });
  assert.deepEqual(lib.deltaTint(500, 100), { cls: "grow", strength: 1 });
  assert.deepEqual(lib.deltaTint(7, 0), { cls: "grow", strength: 1 });
});

test("changesByPath indexes grown, shrunk and added folders", () => {
  const { map, maxAbs } = lib.changesByPath({
    grown: [{ path: "/a", delta: 300 }],
    shrunk: [{ path: "/b", delta: -50 }],
    added: [{ path: "/c", size: 900 }],
    removed: [{ path: "/d", size: 10 }],
  });
  assert.equal(maxAbs, 900);
  assert.deepEqual(map.get("/a"), { delta: 300 });
  assert.deepEqual(map.get("/b"), { delta: -50 });
  assert.deepEqual(map.get("/c"), { added: true, delta: 900 });
  assert.equal(map.has("/d"), false);
  assert.equal(lib.changesByPath({}).maxAbs, 0);
});

test("pct rounds by magnitude and handles empty wholes", () => {
  assert.equal(lib.pct(1, 0), "");
  assert.equal(lib.pct(50, 100), "50%");
  assert.equal(lib.pct(5, 100), "5.0%");
  assert.equal(lib.pct(1, 100_000), "<0.1%");
  assert.equal(lib.pct(0, 100), "0.0%");
});

test("mergeSettings keeps valid values and repairs the rest", () => {
  assert.deepEqual(lib.mergeSettings(null), lib.DEFAULT_SETTINGS);
  const s = lib.mergeSettings({
    version: 2, top: 5000, parallel: 0, max_depth: 3, trash: false, presets: ["node", "nope"],
    custom: [{ pattern: " *.iso " }, { pattern: "", on: true }, { pattern: "x", on: false }, null],
    window_size: "8k", language: "de", bogus: 1, engine: "gentle", keep_snapshots: 0,
  });
  assert.equal(s.top, 1000);
  assert.equal(s.parallel, 1);
  assert.equal(s.engine, "gentle");
  assert.equal(s.keep_snapshots, 1);
  assert.equal(s.max_depth, 3);
  assert.equal(s.trash, false);
  assert.deepEqual(s.presets, ["node"]);
  assert.deepEqual(s.custom, [{ pattern: "*.iso", on: true }, { pattern: "x", on: false }]);
  assert.equal(s.window_size, "auto");
  assert.equal(s.language, "de");
  assert.equal("bogus" in s, false);
  // The defaults themselves are never shared or mutated.
  s.presets.push("rust");
  assert.deepEqual(lib.DEFAULT_SETTINGS.presets, []);
  // Settings saved before version 2 drop the old "2 at once" default.
  assert.equal(lib.mergeSettings({ parallel: 2 }).parallel, lib.DEFAULT_SETTINGS.parallel);
  assert.equal(lib.mergeSettings({ version: 2, parallel: 2 }).parallel, 2);
  assert.equal(lib.mergeSettings({ engine: "turbo" }).engine, "fast");
});

test("activeExcludes unions templates and custom patterns", () => {
  const s = lib.mergeSettings({
    presets: ["rust", "vcs"],
    preset_off: ["vcs:.hg"],
    custom: [{ pattern: "target", on: true }, { pattern: "*.iso", on: true }, { pattern: "*.bak", on: false }],
  });
  assert.deepEqual(lib.activeExcludes(s), [".git", ".svn", "target", "*.iso"]);
  assert.deepEqual(lib.activeExcludes(lib.mergeSettings({})), []);
  // Every template has a unique id and at least one pattern.
  const ids = lib.EXCLUDE_PRESETS.map((p) => p.id);
  assert.equal(new Set(ids).size, ids.length);
  assert.ok(lib.EXCLUDE_PRESETS.every((p) => p.patterns.length > 0));
});

test("categorize folds extensions into categories", () => {
  assert.equal(lib.categoryOf("MKV"), "video");
  assert.equal(lib.categoryOf(""), "other");
  const cats = lib.categorize([
    { ext: "mkv", size: 100, count: 1 },
    { ext: "jpg", size: 30, count: 3 },
    { ext: "mp4", size: 200, count: 2 },
    { ext: "weird", size: 5, count: 1 },
  ]);
  assert.deepEqual(cats.map((c) => [c.id, c.size, c.count]), [["video", 300, 3], ["image", 30, 3], ["other", 5, 1]]);
  assert.deepEqual(cats[0].exts.map((e) => e.ext), ["mp4", "mkv"]);
  assert.deepEqual(lib.categorize(undefined), []);
});

test("bucketLabel names open and closed ranges", () => {
  const b = [{ upper: 4096 }, { upper: 65536 }, { upper: null }];
  assert.equal(lib.bucketLabel(b, 0), "< 4 KB");
  assert.equal(lib.bucketLabel(b, 1), "4 KB – 64 KB");
  assert.equal(lib.bucketLabel(b, 2), "≥ 64 KB");
});

test("jobsToStart fills free slots oldest first", () => {
  const jobs = [
    { id: 1, state: "done", root: "C:\\" }, { id: 2, state: "running", root: "C:\\" },
    { id: 3, state: "queued", root: "C:\\a" }, { id: 4, state: "queued", root: "C:\\b" }, { id: 5, state: "queued", root: "C:\\c" },
  ];
  assert.deepEqual(lib.jobsToStart(jobs, 3).map((j) => j.id), [3, 4]);
  assert.deepEqual(lib.jobsToStart(jobs, 1), []);
  assert.deepEqual(lib.jobsToStart([], 2), []);
});

test("jobsToStart prefers drives nothing is reading", () => {
  // "Scan all drives" while C: is busy: D: and G: start before more C: work.
  const jobs = [
    { id: 1, state: "running", root: "C:\\" },
    { id: 2, state: "queued", root: "C:\\Users" },
    { id: 3, state: "queued", root: "D:\\" },
    { id: 4, state: "queued", root: "g:\\Games" },
    { id: 5, state: "queued", root: "D:\\x" },
  ];
  assert.deepEqual(lib.jobsToStart(jobs, 3).map((j) => j.id), [3, 4]);
  assert.deepEqual(lib.jobsToStart(jobs, 5).map((j) => j.id), [3, 4, 2, 5]);
  assert.equal(lib.driveKey("c:\\x"), "c:");
  assert.equal(lib.driveKey("/home/me"), "/");
  assert.equal(lib.driveKey("\\\\srv\\share\\x"), "\\\\srv\\share");
});

test("mapItems adds direct files and unlisted folders so areas add up", () => {
  const items = lib.mapItems(100, [{ path: "/a", size: 60 }, { path: "/b", size: 0 }], 15);
  assert.deepEqual(items.map((i) => [i.path, i.size, i.rest]), [
    ["/a", 60, undefined], [null, 25, "other"], [null, 15, "files"],
  ]);
  assert.equal(items.reduce((a, i) => a + i.size, 0), 100);
  assert.deepEqual(lib.mapItems(10, [{ path: "/a", size: 10 }], 0).length, 1);
});

test("parentPath walks up to the root and stops there", () => {
  assert.equal(lib.parentPath("C:\\Users\\me"), "C:\\Users");
  assert.equal(lib.parentPath("C:\\Users"), "C:\\");
  assert.equal(lib.parentPath("C:\\"), null);
  assert.equal(lib.parentPath("/home/me"), "/home");
  assert.equal(lib.parentPath("/home"), "/");
  assert.equal(lib.parentPath("/"), null);
  assert.equal(lib.parentPath("\\\\srv\\share\\x"), "\\\\srv\\share");
});

test("isUnder respects separators and Windows case rules", () => {
  assert.ok(lib.isUnder("C:\\Users\\me", "C:\\"));
  assert.ok(lib.isUnder("c:\\users\\ME\\x", "C:\\Users\\me"));
  assert.ok(lib.isUnder("C:\\Users", "C:\\Users\\"));
  assert.ok(lib.isUnder("C:/Users/me", "C:\\Users"));
  assert.ok(!lib.isUnder("C:\\Users2", "C:\\Users"));
  assert.ok(!lib.isUnder("D:\\x", "C:\\"));
  assert.ok(lib.isUnder("/home/me", "/"));
  assert.ok(lib.isUnder("/home/me", "/home"));
  assert.ok(!lib.isUnder("/home/Me", "/home/me"));
  assert.ok(!lib.isUnder("/homer", "/home"));
});

test("driveLines puts the distinguishing name first and the whole path second", () => {
  // Mounts sharing a prefix: the basename, not a truncated "/media/<user>/…".
  assert.deepEqual(lib.driveLines({ path: "/media/bepcyc/games", label: "games" }),
    { title: "games", sub: "/media/bepcyc/games" });
  assert.equal(lib.driveLines({ path: "/media/bepcyc/photos", label: "" }).title, "photos");
  // A trailing slash still names the mount.
  assert.equal(lib.driveLines({ path: "/media/bepcyc/hdd_farm2/", label: "" }).title, "hdd_farm2");
  // Roots: the path itself is the name, shown on both lines.
  assert.deepEqual(lib.driveLines({ path: "/", label: "" }), { title: "/", sub: "/" });
  // Windows: a volume label wins over the bare letter; the path stays below.
  assert.deepEqual(lib.driveLines({ path: "C:\\", label: "System" }), { title: "System", sub: "C:\\" });
  assert.deepEqual(lib.driveLines({ path: "D:\\", label: "" }), { title: "D:", sub: "D:\\" });
  assert.deepEqual(lib.driveLines({ path: "E:\\Games\\", label: "Games" }), { title: "Games", sub: "E:\\Games\\" });
  // A remembered remote shows the scan root and host separately.
  const remote = lib.remoteDrive({ url: "ssh://nas//storage", label: "" });
  assert.deepEqual(lib.driveLines(remote), { title: "/storage", sub: "nas" });
});

test("NETWORK indexed rows show the full scan root beside same-host rows and retain their own targets", () => {
  const host = "adb://192.168.1.3:5555";
  const parent = "/storage/3ADEA79FDEA75245";
  const child = `${parent}/diskghost-acceptance`;
  const sameTail = "/storage/other/diskghost-acceptance";
  const rows = [
    { host, root: parent, roots: [] },
    { host, root: parent, roots: [child] },
    { host, root: "/storage/other", roots: [sameTail] },
  ].map(lib.locationRemoteDrive);
  const { network } = lib.deviceTree(rows);

  assert.deepEqual(network.map(lib.driveLines), [parent, child, sameTail].map((title) => ({
    title, sub: "192.168.1.3:5555",
  })));
  assert.deepEqual(network.map(({ indexed, path }) => [indexed, path]), [
    [true, `${host}/${parent}`],
    [true, `${host}/${child}`],
    [true, `${host}/${sameTail}`],
  ]);
});

test("isProtectedPath tells program and game files from the user's own", () => {
  // By folder (any depth, any case) ...
  assert.ok(lib.isProtectedPath("G:\\Steam\\steamapps\\common\\Patron\\Data\\Maps\\Map_16\\Forest.bmp"));
  assert.ok(lib.isProtectedPath("C:\\Program Files\\App\\readme.txt"));
  assert.ok(lib.isProtectedPath("G:\\Epic Games\\Games\\GTAV\\x64\\metadata.dat"));
  assert.ok(lib.isProtectedPath("/home/me/proj/node_modules/a/index.js"));
  // ... or by file type, wherever it sits.
  assert.ok(lib.isProtectedPath("D:\\Downloads\\setup\\libcef.DLL"));
  assert.ok(lib.isProtectedPath("D:\\Stuff\\sound.pck"));
  // The user's own files are not.
  assert.ok(!lib.isProtectedPath("D:\\Photos\\2024\\IMG_0001.jpg"));
  assert.ok(!lib.isProtectedPath("C:\\Users\\me\\Videos\\clip.mp4"));
  assert.ok(!lib.isProtectedPath("/home/me/Documents/report.pdf"));
});

test("folderSets groups duplicates by the folders their copies are in", () => {
  const a = "G:\\Halo\\Sound\\SFX", b = "G:\\Halo\\subgames\\CampaignS1\\Sound\\SFX";
  const sets = lib.folderSets([
    { files: [`${a}\\x.pck`, `${b}\\x.pck`], wasted: 100 },
    { files: [`${b}\\y.pck`, `${a}\\y.pck`], wasted: 50 },
    { files: ["D:\\P\\1.jpg", "D:\\P\\copy of 1.jpg"], wasted: 500 },
  ]);
  assert.equal(sets.length, 2);
  assert.deepEqual(sets[0].dirs, ["D:\\P"]);
  assert.deepEqual(sets[1].dirs, [a, b]);
  assert.equal(sets[1].groups, 2);
  assert.equal(sets[1].files, 4);
  assert.equal(sets[1].wasted, 150);
  assert.deepEqual(lib.folderSets([]), []);
});

test("protectedExcludes covers the protected folders and program file types", () => {
  const ex = lib.protectedExcludes();
  assert.ok(ex.includes("steamapps"));
  assert.ok(ex.includes("program files"));
  assert.ok(ex.includes("*.dll"));
  assert.ok(ex.includes("*.pak"));
  assert.ok(ex.includes("*.pck"));
  assert.ok(!ex.includes("*.jpg"));
  assert.equal(new Set(ex).size, ex.length);
  assert.equal(lib.mergeSettings({ engine: "mft" }).engine, "mft");
});

test("dropReclaimed removes handled copies and finished groups", () => {
  const groups = [
    { hash: "a", size: 10, files: ["/k/a", "/x/a", "/y/a"], reclaimable_by_file: [0, 0, 4], wasted: 4 },
    { hash: "b", size: 5, files: ["/k/b", "/x/b"], reclaimable_by_file: [5, 5], wasted: 5 },
    { hash: "c", size: 7, files: ["/k/c", "/x/c"], reclaimable_by_file: [7, 7], wasted: 7 },
  ];
  const left = lib.dropReclaimed(groups, ["/x/a", "/x/b"]);
  assert.deepEqual(left.map((g) => [g.hash, g.files, g.reclaimable_by_file, g.wasted]), [
    ["a", ["/k/a", "/y/a"], [0, 4], 4],
    ["c", ["/k/c", "/x/c"], [7, 7], 7],
  ]);
  assert.equal(groups[0].files.length, 3); // the input is not modified
  const remoteMeta = [
    { files: ["/local/a.bin", "/local/b.bin", "ssh://nas//storage/a.bin"], reclaimable_by_file: [8, 8, 0], wasted: 8,
      copies: [{ remote: false, available: true }, { remote: false, available: true }, { remote: true, available: true }],
      prot: [false, false, false] },
  ];
  const synced = lib.dropReclaimed(remoteMeta, ["/local/a.bin"])[0];
  assert.deepEqual(synced.files, ["/local/b.bin", "ssh://nas//storage/a.bin"]);
  assert.deepEqual(synced.copies.map((c) => c.remote), [false, true], "copy metadata stays on its own path");
  assert.equal(lib.dupCopyActionable(synced, 1), false, "the remote copy never becomes actionable");
  assert.deepEqual(synced.prot, [false, false]);
  const remoteFirst = [{
    files: ["ssh://nas//storage/a.bin", "/local/a.bin", "/local/b.bin"], reclaimable_by_file: [0, 8, 8], wasted: 8, size: 8,
    copies: [{ remote: true, available: true }, { remote: false, available: true }, { remote: false, available: true }],
    prot: [false, false, false],
  }];
  const drained = lib.dropReclaimed(remoteFirst, ["/local/b.bin"])[0];
  assert.equal(drained.wasted, 0, "remote evidence alone does not leave local-default reclaimable bytes");
  assert.deepEqual(lib.dropReclaimed(groups, []).length, 3);
});

test("partial views name every real cause and never default to the depth limit", () => {
  const whole = lib.partialCauses({ complete: true }, null);
  assert.equal(whole.partial, false);
  assert.deepEqual(whole.causes, []);
  // Cut by a filesystem boundary only: no depth limit was set, so none is named.
  const cut = lib.partialCauses({ complete: false, boundary_cuts: 3 }, null);
  assert.equal(cut.partial, true);
  assert.deepEqual(cut.causes, [{ kind: "boundary", n: 3 }]);
  // Boundary cuts and a depth limit at once: both are reported.
  const both = lib.partialCauses({ complete: false, boundary_cuts: 2 }, 4);
  assert.deepEqual(both.causes.map((c) => c.kind), ["boundary", "depth"]);
  // Incomplete but nothing the UI knows explains it: say so, do not invent.
  assert.deepEqual(lib.partialCauses({ complete: false }, null).causes, [{ kind: "unknown" }]);
  // A cancelled walk whose viewed folder was read in full is not partial here.
  const cw = lib.partialCauses({ complete: true, cancelled: true }, null);
  assert.equal(cw.partial, false);
  assert.equal(cw.cancelledWalk, true);
  assert.deepEqual(lib.partialCauses({ complete: false, cancelled: true }, null).causes, [{ kind: "cancelled" }]);
});

test("a cancelled duplicate search is never reported as 'no duplicates'", () => {
  // Engine returns [] on cancel: with Cancel pressed that is a cancelled search.
  assert.deepEqual(lib.dupesOutcome(true, [], 2), { state: "cancelled", hashesKept: true });
  // Cancelled while still listing files: nothing was hashed, nothing kept.
  assert.deepEqual(lib.dupesOutcome(true, [], 0), { state: "cancelled", hashesKept: false });
  // Groups arrived: the engine finished before it saw the cancel — complete.
  assert.equal(lib.dupesOutcome(true, [{ hash: "a" }], 2).state, "done");
  // No cancel and no groups: genuinely no duplicates.
  assert.equal(lib.dupesOutcome(false, [], 2).state, "done");
});

test("latestOnly drops answers that arrive after a newer request", () => {
  const g = lib.latestOnly();
  const first = g.next();
  const second = g.next();
  assert.equal(g.current(first), false);
  assert.equal(g.current(second), true);
});

test("clampInt clamps typed numbers and maps junk to null", () => {
  assert.equal(lib.clampInt("5000", 1, 1000), 1000);
  assert.equal(lib.clampInt("0", 1, 8), 1);
  assert.equal(lib.clampInt(" 12 ", 1, 100), 12);
  assert.equal(lib.clampInt("", 1, 100), null);
  assert.equal(lib.clampInt("abc", 1, 100), null);
  assert.equal(lib.clampInt(null, 1, 100), null);
});

test("reclaimPlan counts every passed group and never removes protected copies while hidden", () => {
  const groups = [
    { hash: "a", size: 10, files: ["/u/a1.jpg", "/u/a2.jpg", "/u/a3.jpg"], reclaimable_by_file: [8, 0, 4] },
    { hash: "b", size: 100, files: ["/u/b.dll.bak", "/Program Files/x/b.jpg"], reclaimable_by_file: [0, 100] },
    { hash: "c", size: 7, files: ["/u/c1.txt", "/u/c2.txt"], reclaimable_by_file: [7, 2] },
  ];
  const keep = new Map([["c", "/u/c2.txt"]]);
  const p = lib.reclaimPlan(groups, keep, false);
  assert.equal(p.groups, 3);
  // a: keep first, remove 2; b: keep the program's copy, remove the user's; c: keep chosen.
  assert.deepEqual(p.jobs.map((j) => j.keep), ["/u/a1.jpg", "/Program Files/x/b.jpg", "/u/c2.txt"]);
  assert.equal(p.files, 4);
  assert.equal(p.bytes, 4 + 0 + 7);
  assert.equal(p.prot, false);
  // A chosen copy that is no longer in the group falls back to the default.
  const stale = lib.reclaimPlan([groups[2]], new Map([["c", "/gone"]]), false);
  assert.equal(stale.jobs[0].keep, "/u/c1.txt");
  assert.equal(stale.bytes, 2);
  // Only protected copies to remove and protection on: nothing to do.
  const protectedGroup = { hash: "p", size: 5, files: ["/steamapps/a.pak", "/steamapps/b.pak"], reclaimable_by_file: [5, 5] };
  const prot = lib.reclaimPlan([protectedGroup], new Map(), false);
  assert.equal(prot.groups, 0);
  const protOn = lib.reclaimPlan([protectedGroup], new Map(), true);
  assert.equal(protOn.files, 1);
  assert.equal(protOn.prot, true);
});

test("locationForPath resolves SSH and ADB targets to their longest indexed root", () => {
  const locations = [
    { uuid: "local-root", host: "local", root: "/media/disk", roots: ["/media/disk"] },
    { uuid: "local-nested", host: "local", root: "/media/disk", roots: ["/media/disk/photos"] },
    { uuid: "ssh-root", host: "ssh://nas", root: "/storage", roots: ["/storage"] },
    { uuid: "ssh-music", host: "ssh://nas", root: "/storage", roots: ["/storage/music"] },
    { uuid: "adb-download", host: "adb://192.168.1.3:5555", root: "/storage/emulated/0", roots: ["/storage/emulated/0/Download"] },
  ];

  assert.equal(lib.locationForPath(locations, "/media/disk/photos/2024").uuid, "local-nested");
  assert.equal(lib.locationForPath(locations, "ssh://nas//storage/music/album/a.flac").uuid, "ssh-music");
  assert.equal(lib.locationForPath(locations, "ssh://nas//storage/other/a.bin").uuid, "ssh-root");
  assert.equal(lib.locationForPath(locations, "adb://192.168.1.3:5555//storage/emulated/0/Download/a.jpg").uuid, "adb-download");
  assert.equal(lib.locationForPath(locations, "ssh://other//storage/music/album/a.flac"), null);
  assert.equal(lib.locationForPath(locations, "ssh://nas//elsewhere/a.bin"), null);
});

test("defaultDupKeeper prefers a local copy but honours an explicit remote keeper", () => {
  const copy = (remote, available = true, probable = false) => ({ remote, available, probable });
  const g = {
    files: ["ssh://nas//storage/a.bin", "/local/a.bin", "/local/b.bin"],
    copies: [copy(true), copy(false), copy(false)],
    prot: [false, false, false],
  };
  assert.equal(lib.defaultDupKeeper(g, null), "/local/a.bin");
  assert.equal(lib.defaultDupKeeper(g, "ssh://nas//storage/a.bin"), "ssh://nas//storage/a.bin");
  const protectedRemote = { ...g, prot: [true, false, false] };
  assert.equal(lib.defaultDupKeeper(protectedRemote, null), "/local/a.bin", "a protected remote copy is evidence, not the default mutation keeper");
  const protectedLocal = { ...g, prot: [false, true, false] };
  assert.equal(lib.defaultDupKeeper(protectedLocal, null), "/local/a.bin", "a protected local copy keeps the protected-keeper rule");
});

test("reclaimPlan treats remote copies as evidence but never as mutation targets", () => {
  const copy = (remote, available = true, probable = false) => ({ remote, available, probable });
  const remoteKept = {
    hash: "r", size: 10,
    files: ["ssh://nas//data/a.bin", "/local/a.bin", "/local/b.bin"],
    reclaimable_by_file: [0, 10, 10],
    copies: [copy(true), copy(false), copy(false)],
  };
  const p = lib.reclaimPlan([remoteKept], new Map(), false);
  assert.deepEqual(p.jobs, [{ keep: "/local/a.bin", remove: ["/local/b.bin"], size: 10, prot: false, bytes: 10 }]);
  assert.equal(p.bytes, 10);
  const explicitRemote = lib.reclaimPlan([remoteKept], new Map([["r", "ssh://nas//data/a.bin"]]), false);
  assert.deepEqual(explicitRemote.jobs[0], { keep: "ssh://nas//data/a.bin", remove: ["/local/a.bin", "/local/b.bin"], size: 10, prot: false, bytes: 20 },
    "an explicitly chosen remote keeper is evidence for removing both local copies");
  assert.equal(lib.hasRemoteKeeper(explicitRemote), true, "hardlink validation can reject the remote keeper before touching anything");
  assert.equal(lib.hasRemoteKeeper(p), false);

  const localKept = {
    ...remoteKept,
    files: ["/local/a.bin", "ssh://nas//data/a.bin", "/local/b.bin"],
    reclaimable_by_file: [10, 0, 10],
    copies: [copy(false), copy(true), copy(false)],
  };
  const q = lib.reclaimPlan([localKept], new Map(), false);
  assert.deepEqual(q.jobs[0].remove, ["/local/b.bin"], "the remote copy is never removed");

  const uncertain = {
    hash: "u", size: 5,
    files: ["/local/a.bin", "/local/off.bin", "adb://phone//storage/a.bin"],
    reclaimable_by_file: [5, 5, 0],
    copies: [copy(false), copy(false, false), copy(true, true, true)],
  };
  const u = lib.reclaimPlan([uncertain], new Map(), false);
  assert.deepEqual(u.jobs, [], "offline and probable copies do not make a mutation plan");
});

test("theme setting survives a round trip and rejects junk", () => {
  assert.equal(lib.mergeSettings(null).theme, "auto");
  assert.equal(lib.mergeSettings({ theme: "light" }).theme, "light");
  assert.equal(lib.mergeSettings({ theme: "neon" }).theme, "auto");
});

test("duplicate proof text does not claim every copy is BLAKE3-proven", () => {
  const I18N = require("./i18n.js");
  for (const lang of ["en", "de"]) {
    assert.doesNotMatch(I18N[lang].dupHint, /BLAKE3/i, `${lang}.dupHint must cover cross-algorithm remote proof honestly`);
  }
});

test("English and German carry the same UI strings", () => {
  const I18N = require("./i18n.js");
  const en = Object.keys(I18N.en).sort();
  const de = Object.keys(I18N.de).sort();
  assert.deepEqual(de.filter((k) => !en.includes(k)), [], "keys only in de");
  assert.deepEqual(en.filter((k) => !de.includes(k)), [], "keys only in en");
});

test("every string key app.js asks for exists", () => {
  const I18N = require("./i18n.js");
  const src = require("node:fs").readFileSync(require("node:path").join(__dirname, "app.js"), "utf8");
  // t("key") / tf("key", …) and string keys picked by a ternary inside t(…)
  const keys = new Set([
    ...[...src.matchAll(/\btf?\(\s*"([A-Za-z_]+)"/g)].map((m) => m[1]),
    ...[...src.matchAll(/\bt\([^()]*\?\s*"([A-Za-z_]+)"\s*:\s*"([A-Za-z_]+)"\)/g)].flatMap((m) => [m[1], m[2]]),
  ]);
  const missing = [...keys].filter((k) => !(k in I18N.en));
  assert.deepEqual(missing, []);
  const html = require("node:fs").readFileSync(require("node:path").join(__dirname, "index.html"), "utf8");
  const htmlKeys = [...html.matchAll(/data-i18n(?:-ph|-title|-label)?="([A-Za-z_]+)"/g)].map((m) => m[1]);
  assert.deepEqual(htmlKeys.filter((k) => !(k in I18N.en)), []);
});

test("no emoji left in UI strings (icons come from icons.js)", () => {
  const I18N = require("./i18n.js");
  const emoji = /[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/u;
  for (const lang of ["en", "de"]) {
    for (const [k, v] of Object.entries(I18N[lang])) {
      if (typeof v === "string") assert.ok(!emoji.test(v), `${lang}.${k} has an emoji: ${v}`);
    }
  }
});

test("crumbs of a remote ssh:// scan stay remote and reach its root", () => {
  assert.deepEqual(lib.crumbs("ssh://nas//storage/sub"), [
    { label: "nas:/", target: "ssh://nas//" },
    { label: "storage", target: "ssh://nas//storage" },
    { label: "sub", target: "ssh://nas//storage/sub" },
  ]);
  assert.deepEqual(lib.crumbs("ssh://u@nas//"), [{ label: "u@nas:/", target: "ssh://u@nas//" }]);
  // Up from a remote folder is its remote parent, inside the scan.
  const root = "ssh://nas//storage";
  assert.equal(lib.parentPath("ssh://nas//storage/sub"), root);
  assert.ok(lib.isUnder(lib.parentPath("ssh://nas//storage/sub"), root));
  assert.ok(!lib.isUnder(lib.parentPath(root), root));
});

test("each remote host is a drive of its own for scheduling", () => {
  assert.equal(lib.driveKey("ssh://nas//storage"), "ssh://nas");
  assert.equal(lib.driveKey("ssh://U@NAS//x"), "ssh://u@nas");
  const jobs = [
    { id: 1, state: "running", root: "/" },
    { id: 2, state: "queued", root: "/home" },
    { id: 3, state: "queued", root: "ssh://nas//storage" },
  ];
  assert.deepEqual(lib.jobsToStart(jobs, 2).map((j) => j.id), [3]);
});

test("drive rows group by media for the tree view", () => {
  const ds = [
    { path: "/", media: "ssd", kind: "fixed" },
    { path: "/media/pool", media: "hdd", kind: "removable" },
    { path: "/media/big", media: "ssd", kind: "removable" },
    { path: "ssh://nas//data", media: "remote", kind: "network" },
  ];
  assert.deepEqual(
    lib.groupDrives(ds).map((g) => [g.key, g.items.length]),
    [
      ["ssd", 2],
      ["hdd", 1],
      ["remote", 1],
    ],
  );
  // Empty groups are dropped; unknown media lands in "other", last.
  assert.deepEqual(lib.groupDrives([{ path: "/x" }]).map((g) => g.key), ["other"]);
  assert.deepEqual(lib.groupDrives([]), []);
});

test("remembered remotes become drive rows under the remote group", () => {
  const r = lib.remoteDrive({ url: "ssh://nas//storage" });
  assert.equal(r.media, "remote");
  assert.equal(r.kind, "network");
  assert.equal(r.path, "ssh://nas//storage");
  assert.equal(r.label, "nas");
  const a = lib.remoteDrive({ url: "adb://192.168.1.3:5555//storage/x" });
  assert.equal(a.fs, "adb");
  assert.equal(a.label, "192.168.1.3:5555");
  // The fallback media label covers drives with no backend report.
  assert.equal(lib.driveMedia({ media: "hdd" }), "hdd");
  assert.equal(lib.driveMedia({ kind: "network" }), "remote");
  assert.equal(lib.driveMedia({}), "other");
});

test("settings keep the drives view and remembered remotes", () => {
  const s = lib.mergeSettings({
    drive_view: "tree",
    remotes: [{ url: "ssh://a//x", label: "a" }, { url: "adb://serial//x", label: "serial" }, { url: 5 }, "no"],
  });
  assert.equal(s.drive_view, "tree");
  assert.deepEqual(s.remotes, [{ url: "ssh://a//x", label: "a" }, { url: "adb://serial//x", label: "serial" }]);
  assert.equal(lib.mergeSettings({}).drive_view, "flat");
  assert.deepEqual(lib.mergeSettings({}).remotes, []);
});

test("indexed remote URLs cover every scan root and skip local locations", () => {
  const locations = [
    { host: "ssh://adroid", root: "/", roots: ["/first", "/second"] },
    { host: "adb://serial", root: "/storage", roots: [] },
    { host: "local", root: "/", roots: ["/home"] },
  ];
  assert.deepEqual([...lib.indexedRemoteUrls(locations)], [
    "ssh://adroid//first",
    "ssh://adroid//second",
    "adb://serial//storage",
  ]);
});

test("diskOf strips a partition off its disk by kernel name rules", () => {
  // `pN` after a name ending in a digit: NVMe, MMC, and md partitions.
  assert.equal(lib.diskOf("/dev/nvme0n1p5"), "nvme0n1");
  assert.equal(lib.diskOf("/dev/nvme1n1p1"), "nvme1n1");
  assert.equal(lib.diskOf("/dev/mmcblk0p2"), "mmcblk0");
  assert.equal(lib.diskOf("/dev/md0p1"), "md0");
  // A trailing number on a letters-only base: sd, vd, hd, xvd.
  assert.equal(lib.diskOf("/dev/sda2"), "sda");
  assert.equal(lib.diskOf("/dev/sdb13"), "sdb");
  assert.equal(lib.diskOf("/dev/vda1"), "vda");
  // Whole disks and stacked/virtual devices keep their names.
  assert.equal(lib.diskOf("/dev/sda"), "sda");
  assert.equal(lib.diskOf("/dev/nvme0n1"), "nvme0n1");
  assert.equal(lib.diskOf("/dev/dm-0"), "dm-0");
  assert.equal(lib.diskOf("/dev/mmcblk0"), "mmcblk0");
  assert.equal(lib.diskOf("/dev/loop0"), "loop0");
  // No block device at all: no disk.
  for (const src of ["tank/data", "tmpfs", "overlay", "//nas/share", "", null])
    assert.equal(lib.diskOf(src), null, JSON.stringify(src));
});

test("deviceKey prefers the backend's device, then the source's disk", () => {
  // Sysfs already told us: a dm over one disk groups under it.
  assert.equal(lib.deviceKey({ source: "/dev/dm-0", device: "sda" }), "sda");
  // No backend answer: the partition's own disk.
  assert.equal(lib.deviceKey({ source: "/dev/nvme0n1p5" }), "nvme0n1");
  // No disk behind the source: volumes group by filesystem type.
  assert.equal(lib.deviceKey({ source: "tank/data", fs: "zfs" }), "fs:zfs");
  // Nothing at all (a remembered row, Windows): each drive is its own device.
  assert.equal(lib.deviceKey({ path: "C:\\" }), "self:C:\\");
  assert.equal(lib.deviceKey({}), "self:other");
});

test("volumeName names the partition, else the label or mount basename", () => {
  assert.equal(lib.volumeName({ source: "/dev/nvme0n1p5", label: "games" }), "nvme0n1p5");
  assert.equal(lib.volumeName({ source: "tank/data", label: "data" }), "data");
  assert.equal(lib.volumeName({ source: "", label: "", path: "/media/x" }), "x");
});

test("deviceTree nests volumes under their disk and multi-mounts under their volume", () => {
  // The owner's table: two NVMe disks, a USB disk with two partitions, a
  // filesystem seen at /home and /mnt/fast, a ZFS dataset, and remotes.
  const ds = [
    { path: "/media/bepcyc/games", source: "/dev/nvme1n1p1", device: "nvme1n1", device_model: "SAMSUNG MZPLJ3T2HBJR", device_size: 3_200_000_000_000, transport: "nvme", media: "ssd", total: 1_000, free: 353, mounts: ["/media/bepcyc/games"] },
    { path: "/media/bepcyc/photo", source: "/dev/nvme1n1p3", device: "nvme1n1", device_model: "SAMSUNG MZPLJ3T2HBJR", device_size: 3_200_000_000_000, transport: "nvme", media: "ssd", total: 500, free: 91, mounts: ["/media/bepcyc/photo"] },
    { path: "/home", source: "/dev/nvme1n1p4", device: "nvme1n1", device_model: "SAMSUNG MZPLJ3T2HBJR", device_size: 3_200_000_000_000, transport: "nvme", media: "ssd", total: 400, free: 100, mounts: ["/home", "/mnt/fast"] },
    { path: "/media/bepcyc/games1", source: "/dev/nvme0n1p5", device: "nvme0n1", device_model: "Lexar NM790 4TB", device_size: 4_000_000_000_000, transport: "nvme", media: "ssd", total: 800, free: 200, mounts: ["/media/bepcyc/games1"] },
    { path: "/media/bepcyc/X9 Pro1", source: "/dev/sda2", device: "sda", device_model: "CT4000X9PROSSD9", device_size: 4_000_000_000_000, transport: "usb", media: "ssd", total: 900, free: 300, mounts: ["/media/bepcyc/X9 Pro1"] },
    { path: "/media/bepcyc/dev_portable", source: "/dev/sda3", device: "sda", device_model: "CT4000X9PROSSD9", device_size: 4_000_000_000_000, transport: "usb", media: "ssd", total: 900, free: 300, mounts: ["/media/bepcyc/dev_portable"] },
    { path: "/tank/data", source: "tank/data", fs: "zfs", media: "hdd", total: 100, free: 50, mounts: ["/tank/data"] },
    { path: "ssh://adroid//storage", media: "remote", kind: "network", total: 0, free: 0 },
  ];
  const t = lib.deviceTree(ds);
  // Remotes never enter the hardware tree.
  assert.equal(t.network.length, 1);
  assert.equal(t.network[0].path, "ssh://adroid//storage");
  // Three physical disks, sorted by name, then the virtual ZFS group.
  assert.deepEqual(t.disks.map((n) => n.key), ["nvme0n1", "nvme1n1", "sda", "fs:zfs"]);
  const nvme1 = t.disks[1];
  assert.equal(nvme1.model, "SAMSUNG MZPLJ3T2HBJR");
  assert.equal(nvme1.size, 3_200_000_000_000);
  assert.equal(nvme1.transport, "nvme");
  assert.equal(nvme1.total, 1_900); // partitions add up, not the disk size
  assert.equal(nvme1.free, 544);
  assert.deepEqual(nvme1.volumes.map((v) => v.name), ["nvme1n1p1", "nvme1n1p3", "nvme1n1p4"]);
  // One filesystem, two mountpoints: one volume, a second alias row.
  const home = nvme1.volumes[2];
  assert.deepEqual(home.mounts, [
    { path: "/home", alias: false },
    { path: "/mnt/fast", alias: true },
  ]);
  // Both USB partitions sit under sda.
  const sda = t.disks[2];
  assert.equal(sda.transport, "usb");
  assert.deepEqual(sda.volumes.map((v) => v.name), ["sda2", "sda3"]);
  // ZFS without a device is a virtual group named by its filesystem.
  assert.equal(t.disks[3].virtual, true);
  assert.equal(t.disks[3].name, "zfs");
});

test("deviceTree falls back gracefully without backend device fields", () => {
  // Old backend / Windows / macOS: no device info — sources still group
  // partitions under their disk, bare drives stand alone.
  const ds = [
    { path: "/media/a", source: "/dev/sdb1", media: "ssd" },
    { path: "/media/b", source: "/dev/sdb2", media: "ssd" },
    { path: "C:\\", label: "System", media: "ssd" },
  ];
  const t = lib.deviceTree(ds);
  assert.deepEqual(t.disks.map((n) => n.key), ["sdb", "self:C:\\"]);
  assert.equal(t.disks[0].volumes.length, 2);
  assert.equal(t.disks[1].virtual, true);
  // A drive carrying no `mounts` lists its own path once.
  assert.deepEqual(t.disks[1].volumes[0].mounts, [{ path: "C:\\", alias: false }]);
  assert.deepEqual(lib.deviceTree([]).disks, []);
  assert.deepEqual(lib.deviceTree(undefined).network, []);
});

// In the browser lib.js exports bare globals (Object.assign on the global
// object) — there is no `lib` namespace. app.js must call the helpers
// unqualified, like it already does for human()/mergeSettings().
test("remote and folder duplicate entry points use the shared indexed search", () => {
  const src = require("node:fs").readFileSync(require("node:path").join(__dirname, "app.js"), "utf8");
  assert.match(src, /btn\("copies", t\("dupes"\), \{ class: "small quiet", onclick: \(\) => startDupes\(d\.path\) \}\)/);
  assert.match(src, /btn\("copies", t\("dupesHere"\), \{ class: "quiet", "data-fk": "act-dupes", onclick: \(\) => startDupes\(j\.path\) \}\)/);
  assert.match(src, /const j = enqueue\("dupes", "\*"\)/);
  assert.match(src, /invoke\("find_dupes", \{ job: j\.id, mb: j\.mb, limit: DUP_RENDER_CAP, offset: 0 \}\)/);
});

test("the main duplicate button never inherits the active scan root", () => {
  const src = require("node:fs").readFileSync(require("node:path").join(__dirname, "app.js"), "utf8");
  const line = src.split("\n").find((l) => l.includes('$("btn-dupes")'));
  assert.equal(line && line.trim(), '$("btn-dupes").addEventListener("click", () => startDupes($("path").value.trim()));');
  assert.equal(line.includes("active()?.path"), false);

  const { runInNewContext } = require("node:vm");
  const clicks = new Map();
  const elements = new Map();
  const enqueued = [];
  const element = (id) => {
    if (!elements.has(id)) {
      elements.set(id, {
        value: "",
        addEventListener(event, callback) {
          if (event === "click") clicks.set(id, callback);
        },
        focus() {},
        select() {},
      });
    }
    return elements.get(id);
  };
  runInNewContext(
    src + `
    renderAll = renderQueueInfo = () => {};
    enqueue = (kind, path) => {
      enqueued.push(kind + ":" + path);
      return { kind, root: path, state: "queued" };
    };
    jobs.push({ id: 1, kind: "scan", root: "/", path: "/", state: "done" });
    activeId = 1;
    `,
    {
      ...lib,
      enqueued,
      navigator: { userAgent: "Linux" },
      window: { __TAURI__: { core: { invoke: () => new Promise(() => {}) } }, addEventListener() {} },
      document: {
        addEventListener() {},
        getElementById: element,
      },
      setInterval() {},
    },
    { filename: "app.js" },
  );
  element("path").value = "";
  clicks.get("btn-dupes")();
  assert.deepEqual(enqueued, ["dupes:*"], "an empty path starts the all-locations report, never index:/");
});

test("app.js uses the lib helpers as bare globals", () => {
  const fs = require("fs");
  const src = fs.readFileSync(__dirname + "/app.js", "utf8");
  assert.equal(/\blib\.[a-zA-Z_$]+\(/.test(src), false, "app.js references lib.<name>( but lib is not a browser global");
  for (const name of ["remoteDrive", "driveMedia", "groupDrives"])
    assert.equal(typeof lib[name], "function", `${name} must be exported`);
});

// A scan's "% of used space" estimate compares logical bytes found to the
// drive's physically used space. On compressing filesystems (btrfs, zfs,
// bcachefs) logical > physical, so the estimate saturates at the 99% cap
// early and looks frozen — there it must honestly report "no estimate".
test("estimateScan: a drive-root estimate, honest on compressing filesystems", () => {
  const ext4 = { fs: "ext4", total: 200, free: 100 };
  assert.equal(lib.estimateScan(50, ext4), 0.5);
  assert.equal(lib.estimateScan(500, ext4), 0.99);
  for (const fs of ["btrfs", "zfs", "bcachefs", "BTRFS"])
    assert.equal(lib.estimateScan(50, { ...ext4, fs }), null, fs);
  assert.equal(lib.estimateScan(50, { ...ext4, free: 200 }), null);
  assert.equal(lib.estimateScan(50, null), null);
});

test("exceedsUsed marks scans larger than the physical used space", () => {
  assert.equal(lib.exceedsUsed(102, 100), true);
  assert.equal(lib.exceedsUsed(100, 100), false);
  assert.equal(lib.exceedsUsed(10, 0), false);
});

// An "add location" target: an absolute local path or
// ssh://host//abs/path — the same gate the backend and `diskghost index
// add` apply (a relative remote path could be read as an option by the
// host's own `find`).
test("locationTarget accepts absolute local paths", () => {
  assert.deepEqual(lib.locationTarget("/data"), { kind: "local", path: "/data" });
  assert.deepEqual(lib.locationTarget(" /data/with space "), { kind: "local", path: "/data/with space" });
  assert.deepEqual(lib.locationTarget("C:\\Media"), { kind: "local", path: "C:\\Media" });
  assert.deepEqual(lib.locationTarget("D:/Games"), { kind: "local", path: "D:/Games" });
  assert.deepEqual(lib.locationTarget("\\\\server\\share"), { kind: "local", path: "\\\\server\\share" });
  for (const bad of ["", "   ", "\t/a", "/a\nb"]) assert.equal(lib.locationTarget(bad).error, "locBadPath", bad);
  for (const bad of ["rel/path", "./x", "C:rel", "data", "ssh:/x"])
    assert.equal(lib.locationTarget(bad).error, "locNotAbsolute", bad);
});

test("locationTarget accepts only ssh/adb absolute remote paths", () => {
  assert.deepEqual(lib.locationTarget("ssh://nas//storage"), { kind: "remote", url: "ssh://nas//storage", scheme: "ssh", host: "nas" });
  assert.deepEqual(lib.locationTarget("ssh://u@nas//"), { kind: "remote", url: "ssh://u@nas//", scheme: "ssh", host: "u@nas" });
  assert.deepEqual(lib.locationTarget("ssh://nas-1.example//a/b"), { kind: "remote", url: "ssh://nas-1.example//a/b", scheme: "ssh", host: "nas-1.example" });
  // no path, an empty one, or a relative one: the remote path must be absolute
  for (const bad of ["ssh://nas", "ssh://nas/", "ssh://nas/rel", "ssh://nas/rel/abs"])
    assert.equal(lib.locationTarget(bad).error, "locNotAbsolute", bad);
  assert.deepEqual(lib.locationTarget("adb://192.168.1.3:5555//storage/x"), { kind: "remote", url: "adb://192.168.1.3:5555//storage/x", scheme: "adb", host: "192.168.1.3:5555" });
  // empty or unsafe hosts are refused before any ssh/adb runs
  for (const bad of ["ssh://", "ssh:////a", "ssh://-x//a", "ssh://a b//x", "ssh://a@b@c//x", "ssh://@//x", "ssh://u@//x", "adb://", "adb://-x//a", "adb://a b//x", "adb://1:2:3//x"])
    assert.equal(lib.locationTarget(bad).error, "locBadHost", bad);
});

test("indexJobView maps shared-registry rows to sidebar state", () => {
  // A job written by another process (list_index_jobs → index-jobs.db):
  // the sidebar needs icon, label key, display name and live-ness from it.
  const run = lib.indexJobView({
    job_id: "job-4242-1", kind: "scan", target: "/media/disk2",
    state: "running", phase: "walk", files: 1200, bytes: 4_000_000, elapsed_ms: 5000,
  });
  assert.deepEqual([run.icon, run.key, run.state, run.name, run.live],
    ["clock", "stRunning", "running", "disk2", true]);
  assert.equal(run.files, 1200);

  const dead = lib.indexJobView({ job_id: "job-7-1", kind: "scan", target: "/data", state: "interrupted" });
  assert.deepEqual([dead.icon, dead.key, dead.live], ["alert", "stInterrupted", false]);

  const failed = lib.indexJobView({ target: "C:\\Media", state: "failed" });
  assert.deepEqual([failed.icon, failed.key, failed.name], ["alert", "stError", "Media"]);
  const driveRoot = lib.indexJobView({ target: "C:\\", state: "done" });
  assert.equal(driveRoot.name, "C:\\");

  // A row no one recognizes still renders — as interrupted, never running.
  const odd = lib.indexJobView({ target: "", state: "bogus" });
  assert.deepEqual([odd.icon, odd.key, odd.state], ["alert", "stInterrupted", "bogus"]);
  assert.equal(lib.indexJobView(null).state, "interrupted");
});

test("scanAllTargets covers drives and every indexed location root once", () => {
  const targets = lib.scanAllTargets(
    [{ path: "/adhoc" }, { path: "/indexed", indexed: true }, { path: "ssh://adroid//first" }],
    [
      { uuid: "ssh-1", host: "ssh://adroid", root: "/", roots: ["/first", "/second"] },
      { uuid: "adb-1", host: "adb://serial", root: "/storage", roots: [] },
      { uuid: "local-1", host: "local", root: "/", roots: ["/indexed", "/local-only"] },
    ],
  );
  assert.deepEqual(targets, [
    { kind: "scan", path: "/adhoc" },
    { kind: "index", path: "/indexed" },
    { kind: "index", path: "ssh://adroid//first" },
    { kind: "index", path: "ssh://adroid//second" },
    { kind: "index", path: "adb://serial//storage" },
    { kind: "index", path: "/local-only" },
  ]);
});

test("Scan all restarts finished scans and keeps active targets deduplicated", () => {
  const { readFileSync } = require("node:fs");
  const { join } = require("node:path");
  const { runInNewContext } = require("node:vm");
  const clicks = new Map();
  const starts = [];
  const scenario = runInNewContext(
    readFileSync(join(__dirname, "app.js"), "utf8") + `
    renderAll = renderQueueInfo = () => {};
    runJob = (job) => {
      job.state = "running";
      starts.push(job.kind + ":" + job.root);
    };
    settings.parallel = 1;
    drives = [{ path: "/adhoc" }, { path: "/indexed", indexed: true }, { path: "ssh://adroid//first" }];
    locations = [
      { uuid: "ssh-1", host: "ssh://adroid", root: "/", roots: ["/first", "/second"] },
      { uuid: "adb-1", host: "adb://serial", root: "/storage", roots: [] },
      { uuid: "local-1", host: "local", root: "/", roots: ["/indexed", "/local-only"] },
    ];
    ({
      finishNext() {
        jobs.find((job) => job.state === "running").state = "done";
        pump();
      },
      finishAll() { while (jobs.some((job) => job.state === "running")) this.finishNext(); },
      singleRowClick() { enqueue("scan", "/adhoc"); },
    });
    `,
    {
      ...lib,
      starts,
      navigator: { userAgent: "Linux" },
      window: { __TAURI__: { core: { invoke: () => new Promise(() => {}) } }, addEventListener() {} },
      document: {
        addEventListener() {},
        getElementById(id) {
          return { addEventListener(event, callback) {
            if (event === "click") clicks.set(id, callback);
          } };
        },
      },
      setInterval() {},
    },
    { filename: "app.js" },
  );
  const firstCycle = [
    "scan:/adhoc",
    "index:/indexed",
    "index:ssh://adroid//first",
    "index:ssh://adroid//second",
    "index:adb://serial//storage",
    "index:/local-only",
  ];
  const scanAll = clicks.get("btn-scan-all");
  scanAll();
  scanAll(); // One running, the rest queued; no target is duplicated.
  assert.deepEqual(starts, ["scan:/adhoc"]);
  for (const expected of firstCycle.slice(1)) {
    scenario.finishNext();
    assert.equal(starts[starts.length - 1], expected);
  }
  scenario.finishNext(); // The last started job is complete before the refresh click.
  assert.deepEqual(starts, firstCycle);
  assert.equal(starts.filter((s) => s === "index:/indexed").length, 1);
  scenario.singleRowClick();
  assert.equal(starts.length, firstCycle.length, "single-row click still selects its completed result");

  scanAll();
  assert.deepEqual(starts, [...firstCycle, "scan:/adhoc"]);
  for (const expected of firstCycle.slice(1)) {
    scenario.finishNext();
    assert.equal(starts[starts.length - 1], expected);
  }
  scenario.finishNext();
  assert.deepEqual(starts, [...firstCycle, ...firstCycle]);
});
