//! Linux `/proc/self/mountinfo` parsing shared by the shell-tier resolution
//! and the remote agent. Only the two path fields are needed here: field 4
//! is the root of the filesystem subtree exposed by the mount, field 5 the
//! mountpoint. Both use octal escaping for whitespace and backslash.

/// One mountinfo path pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MountEntry {
    /// Filesystem-relative subtree exposed at `point` (`/` for a whole
    /// filesystem, `/subtree` for a bind of one).
    pub(crate) root: String,
    /// Where that subtree is mounted.
    pub(crate) point: String,
}

/// mountinfo octal-escapes space, tab, newline and backslash as `\040` etc.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() {
            let oct = &s[i + 1..i + 4];
            if oct.bytes().all(|c| matches!(c, b'0'..=b'7')) {
                if let Ok(n) = u8::from_str_radix(oct, 8) {
                    out.push(n);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The root/mountpoint pairs in mountinfo text. Malformed lines are ignored:
/// mountinfo is a kernel format, and a partial answer must never become a
/// guessed path.
pub(crate) fn parse(info: &str) -> Vec<MountEntry> {
    info.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 5 {
                return None;
            }
            let root = unescape(fields[3]);
            let point = unescape(fields[4]);
            (root.starts_with('/') && point.starts_with('/')).then_some(MountEntry { root, point })
        })
        .collect()
}

fn within(path: &str, mount: &str) -> bool {
    mount == "/" || path == mount || path.starts_with(&format!("{mount}/"))
}

/// The entry with the longest mountpoint containing `path`.
pub(crate) fn longest_containing<'e>(
    entries: &'e [MountEntry],
    path: &str,
) -> Option<&'e MountEntry> {
    // mountinfo is ordered so an overmount/rebind at the same mountpoint
    // appears after the mount it covers. With equal lengths the later entry
    // is therefore the effective one.
    let mut best: Option<&MountEntry> = None;
    for e in entries.iter().filter(|e| within(path, &e.point)) {
        if best.is_none_or(|b| e.point.len() >= b.point.len()) {
            best = Some(e);
        }
    }
    best
}

/// The exposed subtree root of exactly `mountpoint`.
pub(crate) fn root_at(info: &str, mountpoint: &str) -> Option<String> {
    parse(info)
        .into_iter()
        .rev()
        .find(|e| e.point == mountpoint)
        .map(|e| e.root)
}

/// Parse one mountinfo stream and find the entry covering `path`.
pub(crate) fn covering(info: &str, path: &str) -> Option<MountEntry> {
    longest_containing(&parse(info), path).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mountinfo_paths_are_unescaped_and_longest_wins() {
        let info = "1 0 0:1 / / rw - ext4 /dev/root rw\n\
                    2 1 0:2 /sub /mnt/bind rw - tmpfs tmpfs rw\n\
                    3 1 0:3 / /mnt/my\\040dir rw - tmpfs tmpfs rw\n";
        let entries = parse(info);
        assert_eq!(entries[1].root, "/sub");
        assert_eq!(entries[2].point, "/mnt/my dir");
        let e = covering(info, "/mnt/bind/file").unwrap();
        assert_eq!((e.root.as_str(), e.point.as_str()), ("/sub", "/mnt/bind"));
        assert_eq!(root_at(info, "/mnt/my dir").as_deref(), Some("/"));
    }

    #[test]
    fn a_later_overmount_at_the_same_mountpoint_wins() {
        let info = "1 0 0:1 /alpha /mnt rw - tmpfs tmpfs rw\n\
                    2 1 0:1 /beta /mnt rw - tmpfs tmpfs rw\n";
        assert_eq!(root_at(info, "/mnt").as_deref(), Some("/beta"));
        assert_eq!(covering(info, "/mnt/file").unwrap().root, "/beta");
    }
}
