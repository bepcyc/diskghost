//! Linux `/proc/self/mountinfo` parsing shared by the shell-tier resolution
//! and the remote agent. Field 4 is the root of the filesystem subtree
//! exposed by the mount, field 5 the mountpoint. Both use octal escaping for
//! whitespace and backslash; other bytes may be raw and need not be UTF-8.

/// One mountinfo path pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MountEntry {
    /// Kernel mount id (mountinfo field 1).
    pub(crate) id: u64,
    /// Kernel mount id of the mount this one is attached to (field 2).
    pub(crate) parent: u64,
    /// Filesystem-relative subtree exposed at `point` (`/` for a whole
    /// filesystem, `/subtree` for a bind of one), as raw path bytes.
    pub(crate) root: Vec<u8>,
    /// Where that subtree is mounted, as raw path bytes.
    pub(crate) point: Vec<u8>,
}

/// mountinfo octal-escapes space, tab, newline and backslash as `\040` etc.
fn unescape(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'\\' && i + 3 < s.len() {
            let oct = &s[i + 1..i + 4];
            if oct.iter().all(|c| matches!(c, b'0'..=b'7')) {
                let n = u16::from(oct[0] - b'0') * 64
                    + u16::from(oct[1] - b'0') * 8
                    + u16::from(oct[2] - b'0');
                if let Ok(n) = u8::try_from(n) {
                    out.push(n);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(s[i]);
        i += 1;
    }
    out
}

/// Losslessly encode raw path bytes into ASCII for an opaque namespace.
/// `%` itself is encoded, making the mapping injective: a raw byte `0xff`,
/// valid UTF-8 text containing U+FFFD, and literal text `%FF` can never
/// collapse into one another.
pub(crate) fn encode_path_bytes(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn fields(line: &[u8]) -> Vec<&[u8]> {
    // mountinfo fields are separated by spaces. Tabs and newlines inside
    // paths are octal-escaped, while other control bytes can occur raw and
    // must not become accidental field separators.
    line.split(|b| *b == b' ')
        .filter(|f| !f.is_empty())
        .collect()
}

/// The root/mountpoint pairs in raw mountinfo bytes. Malformed lines are
/// ignored: mountinfo is a kernel format, and a partial answer must never
/// become a guessed path.
pub(crate) fn parse(info: &[u8]) -> Vec<MountEntry> {
    info.split(|b| *b == b'\n')
        .filter_map(|line| {
            let f = fields(line);
            if f.len() < 5 {
                return None;
            }
            let id = std::str::from_utf8(f[0]).ok()?.parse().ok()?;
            let parent = std::str::from_utf8(f[1]).ok()?.parse().ok()?;
            let root = unescape(f[3]);
            let point = unescape(f[4]);
            (root.starts_with(b"/") && point.starts_with(b"/")).then_some(MountEntry {
                id,
                parent,
                root,
                point,
            })
        })
        .collect()
}

/// The exposed subtree root of exactly `mountpoint`, encoded losslessly.
pub(crate) fn root_at(info: &[u8], mountpoint: &str) -> Option<String> {
    parse(info)
        .into_iter()
        .rev()
        .find(|e| e.point == mountpoint.as_bytes())
        .map(|e| encode_path_bytes(&e.root))
}

/// Whether `path` is `point` or below it, in whole path components.
fn under_bytes(path: &[u8], point: &[u8]) -> bool {
    point == b"/"
        || path == point
        || (path.len() > point.len()
            && path.starts_with(point)
            && path.get(point.len()) == Some(&b'/'))
}

/// The visibility states of a mount table, resolved through parent ids.
///
/// Line order is not authoritative: `mount --move` and propagation can
/// reorder it. A mount hidden by an overmount remains in mountinfo together
/// with its children; the kernel links each overmount to the mount it covers
/// as its parent at the same mountpoint. `visible` is therefore a topology
/// question, not a lexical longest-prefix question.
fn visibility(entries: &[MountEntry]) -> std::collections::HashMap<u64, bool> {
    use std::collections::{HashMap, HashSet};
    let by_id: HashMap<u64, &MountEntry> = entries.iter().map(|e| (e.id, e)).collect();
    let covered: HashSet<u64> = entries
        .iter()
        .filter_map(|child| {
            by_id
                .get(&child.parent)
                .filter(|parent| parent.point == child.point)
                .map(|_| child.parent)
        })
        .collect();
    let mut vis = HashMap::new();
    let mut ctx = HashMap::new();

    fn context_visible(
        id: u64,
        by_id: &HashMap<u64, &MountEntry>,
        covered: &HashSet<u64>,
        vis: &mut HashMap<u64, bool>,
        ctx: &mut HashMap<u64, bool>,
        stack: &mut HashSet<(u64, bool)>,
    ) -> bool {
        if let Some(v) = ctx.get(&id) {
            return *v;
        }
        if !stack.insert((id, true)) {
            return false;
        }
        let Some(e) = by_id.get(&id) else {
            stack.remove(&(id, true));
            return true;
        };
        let out = if e.parent == id {
            true
        } else if let Some(parent) = by_id.get(&e.parent) {
            if parent.point == e.point {
                context_visible(parent.id, by_id, covered, vis, ctx, stack)
            } else {
                visible(parent.id, by_id, covered, vis, ctx, stack)
            }
        } else {
            true
        };
        stack.remove(&(id, true));
        ctx.insert(id, out);
        out
    }

    fn visible(
        id: u64,
        by_id: &HashMap<u64, &MountEntry>,
        covered: &HashSet<u64>,
        vis: &mut HashMap<u64, bool>,
        ctx: &mut HashMap<u64, bool>,
        stack: &mut HashSet<(u64, bool)>,
    ) -> bool {
        if let Some(v) = vis.get(&id) {
            return *v;
        }
        if !stack.insert((id, false)) {
            return false;
        }
        let out = !covered.contains(&id) && context_visible(id, by_id, covered, vis, ctx, stack);
        stack.remove(&(id, false));
        vis.insert(id, out);
        out
    }

    let mut stack = HashSet::new();
    for e in entries {
        visible(e.id, &by_id, &covered, &mut vis, &mut ctx, &mut stack);
    }
    vis
}

/// The visible mount entry covering `path`, if mountinfo proves one.
///
/// This is the shell tier's approximation of the agent's statx mount-id
/// answer. It deliberately ignores hidden entries left behind by an
/// overmount; without that, a longer hidden mountpoint can impersonate the
/// filesystem an accessible path really belongs to.
pub(crate) fn visible_covering(info: &[u8], path: &[u8]) -> Option<MountEntry> {
    let entries = parse(info);
    let vis = visibility(&entries);
    entries
        .into_iter()
        .filter(|e| vis.get(&e.id).copied().unwrap_or(false) && under_bytes(path, &e.point))
        .max_by_key(|e| (e.point.len(), e.id))
}

/// The entry with exactly this kernel mount id.
pub(crate) fn by_id(info: &[u8], id: u64) -> Option<MountEntry> {
    parse(info).into_iter().find(|e| e.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mountinfo_paths_are_unescaped_and_ids_are_read() {
        let info = b"10 0 0:1 / / rw - ext4 /dev/root rw\n\
                     20 10 0:2 /sub /mnt/bind rw - tmpfs tmpfs rw\n\
                     30 10 0:3 / /mnt/my\\040dir rw - tmpfs tmpfs rw\n";
        let entries = parse(info);
        assert_eq!(entries[1].id, 20);
        assert_eq!(entries[1].root, b"/sub");
        assert_eq!(entries[2].point, b"/mnt/my dir");
        assert_eq!(root_at(info, "/mnt/my dir").as_deref(), Some("%2F"));
        assert_eq!(by_id(info, 20).unwrap().point, b"/mnt/bind");
        assert_eq!(unescape(b"/bad\\777"), b"/bad\\777");
    }

    #[test]
    fn a_later_overmount_at_the_same_mountpoint_wins() {
        let info = b"1 0 0:1 /alpha /mnt rw - tmpfs tmpfs rw\n\
                     2 1 0:1 /beta /mnt rw - tmpfs tmpfs rw\n";
        assert_eq!(root_at(info, "/mnt").as_deref(), Some("%2Fbeta"));
    }

    #[test]
    fn an_overmount_hides_its_child_even_when_its_name_is_longer() {
        let info = b"1 0 0:1 / / rw - tmpfs tmpfs rw\n\
                     2 1 0:2 / /mnt rw - tmpfs tmpfs rw\n\
                     3 2 0:3 / /mnt/sub rw - tmpfs tmpfs rw\n\
                     4 2 0:4 / /mnt rw - tmpfs tmpfs rw\n";
        assert_eq!(
            visible_covering(info, b"/mnt/sub/file").map(|e| e.id),
            Some(4),
            "the accessible outer overmount, not hidden mount 3"
        );
        assert_eq!(
            visible_covering(info, b"/mnt/other/file").map(|e| e.id),
            Some(4)
        );
        assert_eq!(visible_covering(info, b"/elsewhere").map(|e| e.id), Some(1));
    }

    #[test]
    fn an_overmount_chain_keeps_only_the_top_visible() {
        let info = b"1 0 0:1 / / rw - tmpfs tmpfs rw\n\
                     2 1 0:2 / /mnt rw - tmpfs tmpfs rw\n\
                     3 2 0:3 / /mnt rw - tmpfs tmpfs rw\n\
                     4 3 0:4 / /mnt rw - tmpfs tmpfs rw\n";
        assert_eq!(visible_covering(info, b"/mnt/x").map(|e| e.id), Some(4));
    }

    #[test]
    fn raw_non_utf8_and_replacement_text_never_collapse() {
        let raw = encode_path_bytes(b"/bad/\xff");
        let replacement = encode_path_bytes("/bad/\u{fffd}".as_bytes());
        let literal = encode_path_bytes(b"/bad/%FF");
        assert_eq!(raw, "%2Fbad%2F%FF");
        assert_eq!(replacement, "%2Fbad%2F%EF%BF%BD");
        assert_eq!(literal, "%2Fbad%2F%25FF");
        assert_ne!(raw, replacement);
        assert_ne!(raw, literal);
    }
}
