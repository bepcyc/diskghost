//! Remote locations over SSH (`ssh://host/path`). The files are enumerated
//! and hashed *on the host*; only names, sizes, times, inode numbers and
//! digests cross the network — never file content. Two tiers:
//!
//! 1. **Agent** (mutagen / `borg serve` style): on a Linux x86_64 host this
//!    program uploads itself once to `~/.cache/diskghost/` under a
//!    content-addressed name ([`AgentBinary::name`]), checks its `hello`,
//!    and speaks the JSON-lines protocol of [`crate::agent`] with it over
//!    ssh stdio ([`AgentExec`]). BLAKE3 everywhere, like local files.
//! 2. **Shell** (rclone style, nothing installed): the host's own `find`,
//!    `stat` and hash tools, as described below.
//!
//! [`ensure_agent`] picks the tier: any failure of the agent (unsupported
//! os/arch, upload refused, a `hello` that does not match — e.g. a
//! dynamically linked build on a host without its libraries) falls back to
//! the shell tier; `index add --agent never` forces it. The tier used is
//! recorded per location (`locations.transport`). A host that answers ssh
//! but runs no command at all (an SFTP-only account) fails with
//! [`shell_unavailable`]: diskghost will not read every file over the
//! network instead.
//!
//! # Read-only
//!
//! The protocol has no operation that writes or removes anything. The only
//! remote write is the agent upload itself ([`UPLOAD_SCRIPT`]), confined to
//! `$HOME/.cache/diskghost/` and never replacing a file. Every shell-tier
//! command is a reader: `uname`, `command -v`,
//! `find` (`-printf` / `-print0`, never `-delete` or `-exec`), `stat`, `cd` +
//! `pwd`, `test -d`, and a hash tool fed from `<`. No command writes,
//! renames or removes anything on the remote host; a test records every
//! argv a whole remote scan sends and checks it.
//!
//! # Steps of `index add ssh://host/path`
//!
//! 1. [`probe`] (one ssh call): `uname -s`; which of `b3sum`, `md5sum`,
//!    `sha1sum`, `find`, `stat` exist (`command -v`); whether `find` takes
//!    `-printf` with a fixed-width nanosecond `%T@` (a tiny test run — BSD
//!    and BusyBox `find` lack it, and toybox prints `%T@` with unpadded
//!    nanoseconds, so it is not exact evidence); which `stat` dialect answers
//!    (GNU `-c` or BSD `-f`). A host with none of the
//!    three hash tools is unusable, and the error names what was probed.
//! 2. [`resolve_root`] (one call): `cd` + `pwd -P` canonicalises the root;
//!    GNU `stat -f -c '%i %T'` gives the filesystem id and type (BSD: the
//!    device number of the root, type unknown); GNU `stat -c %m` gives the
//!    filesystem's mountpoint (BSD, or when that fails: the last field of
//!    `df -P .`).
//!
//! # The location
//!
//! Like a local volume, a remote location is a filesystem *namespace*, not
//! merely a folder: uuid `ssh://host/<fs id>` for the root mount, or
//! `ssh://host/<fs id>@<escaped mountpoint>` for another mountpoint. The
//! suffix is deliberate conservatism: a bind/subtree mount may share the
//! filesystem id while exposing a different path namespace, and scan roots
//! are relative to their mountpoint. `root` = the remote mountpoint, file
//! paths relative to it, and the folder given recorded as a scan root
//! relative to the mountpoint (`''` = the mountpoint itself). Two folders
//! below the same mountpoint fill one location, and a rescan of one folder
//! only drops vanished rows below that folder. When the host tells no fs id,
//! or no mountpoint that is a path prefix of the folder, the fs id is not
//! used: the uuid is `ssh://host:<folder>`, `root` = the folder, scan root
//! `''`.
//! 3. [`enum_remote`]: GNU `find ROOT -xdev -type f -printf
//!    '%s\t%T@\t%i\t%p\0'` — one call for the whole tree. Without `-printf`:
//!    `find ROOT -xdev -type f -print0`, then `stat` in batches of
//!    [`BATCH`] paths. Every file is a size-collision candidate until its
//!    size is known, so the fallback stats *all* files: ⌈files / 200⌉ extra
//!    ssh calls, and mtimes in whole seconds. `-xdev`: a location is one
//!    filesystem.
//! 4. [`hash_remote`]: the files whose size collides with another indexed
//!    file are hashed whole on the remote host, in batches of at most
//!    [`BATCH`] paths and [`BATCH_BYTES`] of argument text, with the first
//!    available tool of `b3sum` → `md5sum` → `sha1sum`. One output record per
//!    input path, empty when the file could not be read: results align by
//!    position, never by parsing names back.
//!
//! # Digests of different algorithms
//!
//! Local files are hashed with BLAKE3; a remote host without `b3sum` gives
//! MD5 or SHA-1 digests. The digest itself still cannot be rewritten or
//! compared across algorithms, so the indexed duplicate report hashes the
//! reachable local candidate under the remote algorithm too (in one pass
//! that also computes its canonical BLAKE3) and persists that compatibility
//! digest. No remote file content crosses the network, yet identical bytes
//! group together instead of staying `unverifiable` merely because the
//! remote shell lacked `b3sum`. A mixed set remains unverifiable when no
//! reachable local file can supply the missing comparison digest.

use std::io;
use std::process::{Command, Stdio};

/// What one remote command printed and how it ended.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecOut {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// Exit code; `-1` when killed by a signal. ssh itself exits 255 when
    /// it cannot reach the host.
    pub code: i32,
}

/// Runs one command on a remote host — the seam tests replace.
pub trait RemoteExec: Sync {
    /// Run `argv` (program and arguments, no shell syntax: each element is
    /// one word) on the host.
    fn exec(&self, argv: &[&str]) -> io::Result<ExecOut>;

    /// [`RemoteExec::exec`] with `input` written to the command's stdin
    /// (the agent upload, and the agent's request frames).
    fn exec_stdin(&self, argv: &[&str], input: &[u8]) -> io::Result<ExecOut> {
        let _ = (argv, input);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this transport cannot send input to a remote command",
        ))
    }

    /// [`RemoteExec::exec`]/[`RemoteExec::exec_stdin`] reporting `on_chunk`
    /// with stdout pieces as they arrive — live progress for a listing
    /// that can run for hours. The default reports one chunk once the
    /// command ends (a transport that cannot stream).
    fn exec_live(
        &self,
        argv: &[&str],
        stdin: Option<&[u8]>,
        on_chunk: &mut dyn FnMut(&[u8]),
    ) -> io::Result<ExecOut> {
        let out = match stdin {
            Some(input) => self.exec_stdin(argv, input)?,
            None => self.exec(argv)?,
        };
        on_chunk(&out.stdout);
        Ok(out)
    }
}

/// The real thing: `ssh <extra> -- <host> <argv, shell-quoted>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshExec {
    /// `host` or `user@host` (anything `ssh` resolves, e.g. a `Host` alias).
    pub host: String,
    /// The ssh program: `ssh`, or `$DISKGHOST_SSH` when set.
    pub ssh: String,
    pub extra: Vec<String>,
}

impl SshExec {
    pub fn new(host: &str) -> SshExec {
        SshExec {
            host: host.to_string(),
            ssh: std::env::var("DISKGHOST_SSH").unwrap_or_else(|_| "ssh".to_string()),
            extra: ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        }
    }

    /// The arguments given to the ssh program for `argv`.
    pub fn args(&self, argv: &[&str]) -> Vec<String> {
        let command: Vec<String> = argv.iter().map(|a| shell_quote(a)).collect();
        let mut out = self.extra.clone();
        out.push("--".into());
        out.push(self.host.clone());
        out.push(command.join(" "));
        out
    }
}

impl RemoteExec for SshExec {
    fn exec(&self, argv: &[&str]) -> io::Result<ExecOut> {
        let out = Command::new(&self.ssh)
            .args(self.args(argv))
            .stdin(Stdio::null())
            .output()?;
        Ok(ExecOut {
            stdout: out.stdout,
            stderr: out.stderr,
            code: out.status.code().unwrap_or(-1),
        })
    }

    fn exec_stdin(&self, argv: &[&str], input: &[u8]) -> io::Result<ExecOut> {
        use std::io::Write;
        let mut child = Command::new(&self.ssh)
            .args(self.args(argv))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut stdin = child.stdin.take().expect("piped stdin");
        // Written from another thread while this one drains stdout and
        // stderr: a big input and a big answer cannot deadlock each other.
        let out = std::thread::scope(|s| {
            let writer = s.spawn(move || {
                // A remote command that stops reading early is not an
                // error here: its exit code tells.
                let _ = stdin.write_all(input);
            });
            let out = child.wait_with_output();
            let _ = writer.join();
            out
        })?;
        Ok(ExecOut {
            stdout: out.stdout,
            stderr: out.stderr,
            code: out.status.code().unwrap_or(-1),
        })
    }

    fn exec_live(
        &self,
        argv: &[&str],
        input: Option<&[u8]>,
        on_chunk: &mut dyn FnMut(&[u8]),
    ) -> io::Result<ExecOut> {
        use std::io::{Read, Write};
        let mut child = Command::new(&self.ssh)
            .args(self.args(argv))
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut stdin = child.stdin.take();
        let mut stdout = child.stdout.take().expect("piped stdout");
        let mut stderr = child.stderr.take().expect("piped stderr");
        let (res, stdout_bytes, stderr_bytes) = std::thread::scope(|s| {
            let err = s.spawn(move || {
                let mut v = Vec::new();
                let _ = stderr.read_to_end(&mut v);
                v
            });
            let wr = stdin.take().map(|mut w| {
                let input = input.unwrap_or_default();
                s.spawn(move || {
                    // A remote command that stops reading early is not
                    // an error here: its exit code tells.
                    let _ = w.write_all(input);
                })
            });
            let mut out = Vec::new();
            let mut buf = [0u8; 64 * 1024];
            let res = loop {
                match stdout.read(&mut buf) {
                    Ok(0) => break Ok(()),
                    Ok(n) => {
                        out.extend_from_slice(&buf[..n]);
                        on_chunk(&buf[..n]);
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => break Err(e),
                }
            };
            if res.is_err() {
                let _ = child.kill();
            }
            if let Some(h) = wr {
                let _ = h.join();
            }
            let err = err.join().unwrap_or_default();
            (res, out, err)
        });
        res?;
        let status = child.wait()?;
        Ok(ExecOut {
            stdout: stdout_bytes,
            stderr: stderr_bytes,
            code: status.code().unwrap_or(-1),
        })
    }
}

/// The real Android Debug Bridge transport: `adb -s <serial> shell <argv, shell-quoted>`.
///
/// This is the shell tier only: an Android host cannot run the Linux x86_64
/// agent, but its own `find`/`stat`/`md5sum` tools enumerate and hash on the
/// device. Network debugging must already be authorised; `connect` is idempotent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdbExec {
    /// `host:port` or another adb serial (for example `192.168.1.3:5555`).
    pub serial: String,
    /// The adb program: `adb`, or `$DISKGHOST_ADB` when set.
    pub adb: String,
}

impl AdbExec {
    pub fn new(serial: &str) -> AdbExec {
        AdbExec {
            serial: serial.to_string(),
            adb: std::env::var("DISKGHOST_ADB").unwrap_or_else(|_| "adb".to_string()),
        }
    }

    /// Ask adb to connect to a network serial. Already-connected devices exit
    /// successfully as well; an authorisation problem surfaces in the shell probe.
    pub fn connect(&self) -> io::Result<()> {
        if !self.serial.contains(':') {
            return Ok(());
        }
        let out = Command::new(&self.adb)
            .args(["connect", &self.serial])
            .stdin(Stdio::null())
            .output()?;
        if out.status.success() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!(
                    "adb connect {} failed: {}",
                    self.serial,
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            ))
        }
    }

    /// The arguments given to adb for `argv`.
    pub fn args(&self, argv: &[&str]) -> Vec<String> {
        let command: Vec<String> = argv.iter().map(|a| shell_quote(a)).collect();
        vec![
            "-s".into(),
            self.serial.clone(),
            "shell".into(),
            command.join(" "),
        ]
    }

    fn command(&self, argv: &[&str]) -> Command {
        let mut c = Command::new(&self.adb);
        c.args(self.args(argv));
        c
    }
}

/// adb reports a missing/offline device as exit 1, not with a transport
/// status of its own. Normalize exactly those adb-client errors to the
/// transport-failure code `run` already understands; a remote command's own
/// failure keeps its real status.
fn adb_exec_out(stdout: Vec<u8>, stderr: Vec<u8>, code: i32) -> ExecOut {
    let err = String::from_utf8_lossy(&stderr).trim().to_lowercase();
    let transport = code != 0
        && (err.starts_with("adb: device ")
            || err.starts_with("error: device ")
            || err.starts_with("error: no devices")
            || err.starts_with("error: cannot connect to daemon")
            || err == "error: closed");
    ExecOut {
        stdout,
        stderr,
        code: if transport { 255 } else { code },
    }
}

impl RemoteExec for AdbExec {
    fn exec(&self, argv: &[&str]) -> io::Result<ExecOut> {
        let out = self.command(argv).stdin(Stdio::null()).output()?;
        Ok(adb_exec_out(
            out.stdout,
            out.stderr,
            out.status.code().unwrap_or(-1),
        ))
    }

    fn exec_stdin(&self, argv: &[&str], input: &[u8]) -> io::Result<ExecOut> {
        use std::io::Write;
        let mut child = self
            .command(argv)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut stdin = child.stdin.take().expect("piped stdin");
        let out = std::thread::scope(|s| {
            let writer = s.spawn(move || {
                let _ = stdin.write_all(input);
            });
            let out = child.wait_with_output();
            let _ = writer.join();
            out
        })?;
        Ok(adb_exec_out(
            out.stdout,
            out.stderr,
            out.status.code().unwrap_or(-1),
        ))
    }

    fn exec_live(
        &self,
        argv: &[&str],
        input: Option<&[u8]>,
        on_chunk: &mut dyn FnMut(&[u8]),
    ) -> io::Result<ExecOut> {
        use std::io::{Read, Write};
        let mut child = self
            .command(argv)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut stdin = child.stdin.take();
        let mut stdout = child.stdout.take().expect("piped stdout");
        let mut stderr = child.stderr.take().expect("piped stderr");
        let (res, stdout_bytes, stderr_bytes) = std::thread::scope(|s| {
            let err = s.spawn(move || {
                let mut v = Vec::new();
                let _ = stderr.read_to_end(&mut v);
                v
            });
            let wr = stdin.take().map(|mut w| {
                let input = input.unwrap_or_default();
                s.spawn(move || {
                    let _ = w.write_all(input);
                })
            });
            let mut out = Vec::new();
            let mut buf = [0u8; 64 * 1024];
            let res = loop {
                match stdout.read(&mut buf) {
                    Ok(0) => break Ok(()),
                    Ok(n) => {
                        out.extend_from_slice(&buf[..n]);
                        on_chunk(&buf[..n]);
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => break Err(e),
                }
            };
            if res.is_err() {
                let _ = child.kill();
            }
            if let Some(h) = wr {
                let _ = h.join();
            }
            let err = err.join().unwrap_or_default();
            (res, out, err)
        });
        res?;
        let status = child.wait()?;
        Ok(adb_exec_out(
            stdout_bytes,
            stderr_bytes,
            status.code().unwrap_or(-1),
        ))
    }
}

/// The transport a `ssh://` or `adb://` URL uses in a real scan.
pub enum RealExec {
    Ssh(SshExec),
    Adb(AdbExec),
}

impl RealExec {
    /// Build the executor for `url` and perform its cheap connection step.
    pub fn for_url(url: &str) -> io::Result<RealExec> {
        let (scheme, host, _) =
            parse_remote_url(url).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        match scheme.as_str() {
            "ssh" => Ok(RealExec::Ssh(SshExec::new(&host))),
            "adb" => {
                let x = AdbExec::new(&host);
                x.connect()?;
                Ok(RealExec::Adb(x))
            }
            _ => unreachable!("parse_remote_url accepts ssh/adb only"),
        }
    }
}

impl RemoteExec for RealExec {
    fn exec(&self, argv: &[&str]) -> io::Result<ExecOut> {
        match self {
            RealExec::Ssh(x) => x.exec(argv),
            RealExec::Adb(x) => x.exec(argv),
        }
    }

    fn exec_stdin(&self, argv: &[&str], input: &[u8]) -> io::Result<ExecOut> {
        match self {
            RealExec::Ssh(x) => x.exec_stdin(argv, input),
            RealExec::Adb(x) => x.exec_stdin(argv, input),
        }
    }

    fn exec_live(
        &self,
        argv: &[&str],
        input: Option<&[u8]>,
        on_chunk: &mut dyn FnMut(&[u8]),
    ) -> io::Result<ExecOut> {
        match self {
            RealExec::Ssh(x) => x.exec_live(argv, input, on_chunk),
            RealExec::Adb(x) => x.exec_live(argv, input, on_chunk),
        }
    }
}

/// POSIX shell single-quoting: `'…'`, with each `'` as `'\''`.
pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Whether `s` survives [`shell_quote`] under *any* login shell sshd may
/// hand the command to. POSIX shells take single quotes literally, but fish
/// reads `\'` and `\\` as escapes inside them, so a name with a backslash
/// could end the quoting early and run the rest as a command. The shell
/// tier never sends such a path (it is skipped / unhashed); the agent tier
/// frames paths as JSON and is unaffected.
pub fn shell_safe(s: &str) -> bool {
    !s.contains('\\')
}

/// Split `ssh://host/path` or `adb://serial/path` into (scheme, host, path).
/// The path is everything after the host's `/`: `scheme://h//storage` is
/// `/storage`, `scheme://h/data` is `data` relative to the remote home,
/// `scheme://h` and `scheme://h/` are the home itself (`.`).
pub fn parse_remote_url(url: &str) -> Result<(String, String, String), String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("not a remote URL: {url:?}"))?;
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    match scheme {
        "ssh" => validate_remote_host(host).map_err(|e| format!("{url:?}: {e}"))?,
        "adb" => validate_adb_serial(host).map_err(|e| format!("{url:?}: {e}"))?,
        _ => return Err(format!("not an ssh:// or adb:// URL: {url:?}")),
    }
    let path = if path.is_empty() { "." } else { path };
    Ok((scheme.to_string(), host.to_string(), path.to_string()))
}

/// Split `ssh://host/path` into (host, path); see [`parse_remote_url`].
pub fn parse_ssh_url(url: &str) -> Result<(String, String), String> {
    let (scheme, host, path) = parse_remote_url(url)?;
    if scheme != "ssh" {
        return Err(format!("not an ssh:// URL: {url:?}"));
    }
    Ok((host, path))
}

/// An adb serial can only be read as a serial, never as an option: letters,
/// digits, `.`, `-`, `_` and one optional `:port`.
pub fn validate_adb_serial(serial: &str) -> Result<(), String> {
    let ok = !serial.is_empty()
        && !serial.starts_with('-')
        && serial
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
        && serial.matches(':').count() <= 1;
    if ok {
        Ok(())
    } else {
        Err(format!(
            "bad adb serial {serial:?}: use host:port or a device serial              (letters, digits, '.', '-', '_', one ':')"
        ))
    }
}

/// A host name ssh can only read as a host: letters, digits, `.`, `-`, `_`
/// and one `user@`; never starting with `-` (it would be an ssh option).
pub fn validate_remote_host(host: &str) -> Result<(), String> {
    let word = |w: &str| {
        !w.is_empty()
            && !w.starts_with('-')
            && w.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    };
    let ok = match host.split_once('@') {
        Some((user, name)) => word(user) && word(name),
        None => word(host),
    };
    if ok {
        Ok(())
    } else {
        Err(format!(
            "bad remote host {host:?}: use host or user@host (letters, digits, \
             '.', '-', '_'; no port — set one in ~/.ssh/config)"
        ))
    }
}

/// Whether a location's `host` column names a remote host (`ssh://…` or `adb://…`).
pub fn is_remote_host(host: &str) -> bool {
    host.starts_with("ssh://") || host.starts_with("adb://")
}

/// A digest algorithm a row's `full` hash was made with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HashAlgo {
    Blake3,
    Md5,
    Sha1,
}

impl HashAlgo {
    /// The chain tried on a remote host, best first.
    pub const CHAIN: [HashAlgo; 3] = [HashAlgo::Blake3, HashAlgo::Md5, HashAlgo::Sha1];

    pub fn as_str(self) -> &'static str {
        match self {
            HashAlgo::Blake3 => "blake3",
            HashAlgo::Md5 => "md5",
            HashAlgo::Sha1 => "sha1",
        }
    }

    pub fn parse(s: &str) -> Option<HashAlgo> {
        match s {
            "blake3" => Some(HashAlgo::Blake3),
            "md5" => Some(HashAlgo::Md5),
            "sha1" => Some(HashAlgo::Sha1),
            _ => None,
        }
    }

    /// The remote tool computing it.
    pub fn tool(self) -> &'static str {
        match self {
            HashAlgo::Blake3 => "b3sum",
            HashAlgo::Md5 => "md5sum",
            HashAlgo::Sha1 => "sha1sum",
        }
    }

    /// Digest length in bytes.
    pub fn digest_len(self) -> usize {
        match self {
            HashAlgo::Blake3 => 32,
            HashAlgo::Md5 => 16,
            HashAlgo::Sha1 => 20,
        }
    }
}

/// Lowercase hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The `stat` dialect a host answers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatFlavor {
    /// GNU coreutils / BusyBox: `stat -c FORMAT`, `stat -f` = filesystem.
    Gnu,
    /// BSD / macOS: `stat -f FORMAT`.
    Bsd,
    None,
}

/// What [`probe`] found on a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capabilities {
    /// `uname -s`.
    pub os: String,
    /// The probed tools that exist, in probe order.
    pub tools: Vec<String>,
    /// `find -printf` is available and its `%T@` uses a fixed-width
    /// nanosecond fraction. Toybox also accepts `-printf`, but prints the
    /// nanoseconds as an unpadded integer after the dot; that is neither a
    /// decimal exact timestamp nor distinguishable from one after the fact.
    pub find_printf: bool,
    /// `find -printf` can report the decimal st_dev as `%D`.
    pub find_dev: bool,
    pub stat: StatFlavor,
    /// The first of b3sum → md5sum → sha1sum present.
    pub hash: HashAlgo,
}

/// Tools [`probe`] looks for, in order.
pub const PROBED_TOOLS: [&str; 5] = ["b3sum", "md5sum", "sha1sum", "find", "stat"];

/// The probe, as one shell script (one ssh call).
pub const PROBE_SCRIPT: &str = r#"echo "os $(uname -s 2>/dev/null)"
echo "arch $(uname -m 2>/dev/null)"
for t in b3sum md5sum sha1sum find stat; do
  if command -v "$t" >/dev/null 2>&1; then echo "tool $t yes"; else echo "tool $t no"; fi
done
if find / -maxdepth 0 -printf '' >/dev/null 2>&1; then
  t=$(find / -maxdepth 0 -printf '%T@' 2>/dev/null)
  exact=0
  case "$t" in
    *.*)
      frac=${t#*.}
      case "$frac" in
        ''|*[!0-9]*) ;;
        *) [ "${#frac}" -eq 10 ] && exact=1 ;;
      esac
      ;;
  esac
  if [ "$exact" = 1 ]; then
    echo "printf yes"
    d=$(find / -maxdepth 0 -printf '%D' 2>/dev/null)
    case "$d" in ''|*[!0-9]*) echo "printf_dev no" ;; *) echo "printf_dev yes" ;; esac
  else
    echo "printf no"
    echo "printf_dev no"
  fi
else
  echo "printf no"
  echo "printf_dev no"
fi
if stat -c %s / >/dev/null 2>&1; then echo "stat gnu"; elif stat -f %z / >/dev/null 2>&1; then echo "stat bsd"; else echo "stat none"; fi
"#;

/// `$1` = root as given, `$2` = stat flavor. Prints four NUL-terminated
/// fields: the canonical root, `<fs id> <fs type>` (GNU), `<device>` (BSD)
/// or empty, `mount <mountpoint>` or `df <last line of df -P .>`, and the
/// `mountinfo` sentinel; raw mount table bytes follow the fourth NUL.
/// Command substitution alone cannot represent a trailing newline, so each
/// captured command gets an `x` sentinel before capture; exactly the command's
/// own final newline is then removed. NUL framing makes CR, newline, tab and
/// spaces in a POSIX path data instead of record syntax.
pub const RESOLVE_SCRIPT: &str = r#"cd -- "$1" || exit 3
p=$(pwd -P; printf x) || exit 3
p=${p%x}
p=${p%?}
printf '%s\0' "$p"
case "$2" in
  gnu) fs=$(stat -f -c '%i %T' . 2>/dev/null) || fs= ;;
  bsd) fs=$(stat -f '%d' . 2>/dev/null) || fs= ;;
  *) fs= ;;
esac
printf '%s\0' "$fs"
mp=
if [ "$2" = gnu ]; then
  mp=$(stat -c %m . 2>/dev/null; printf x)
  mp=${mp%x}
  mp=${mp%?}
fi
case "$mp" in
  /*) printf 'mount %s\0' "$mp" ;;
  *) printf 'df %s\0' "$(df -P . 2>/dev/null | tail -n 1)" ;;
esac
printf 'mountinfo\0'
cat /proc/self/mountinfo 2>/dev/null || true
"#;

/// Batch `$1…` = paths inside a btrfs filesystem: print one NUL-terminated
/// subvolume/tree id per input, `-1` when the ioctl proves that input is not
/// btrfs, or an empty record when the host cannot answer. Python is only a
/// syscall launcher here; no file content leaves the host.
pub const SUBVOL_SCRIPT: &str = r#"python3 - "$@" <<'PY' 2>/dev/null
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
for p in sys.argv[1:]:
    v = ""
    try:
        b = ctypes.create_string_buffer(504)
        fd = os.open(p, os.O_RDONLY)
        try:
            ctypes.set_errno(0)
            rc = libc.ioctl(fd, 2180551740, b)  # BTRFS_IOC_GET_SUBVOL_INFO
            err = ctypes.get_errno()
        finally:
            os.close(fd)
        if rc == 0:
            v = str(int.from_bytes(b[:8], sys.byteorder)) + ":" + b[296:312].hex()
        elif err == 25:  # ENOTTY: not btrfs
            v = "-1"
    except OSError:
        pass
    sys.stdout.write(v + "\0")
PY
"#;
/// Ask the host for the inode namespace of `path`: `-1` when inode numbers
/// are filesystem-wide, a positive btrfs tree id, or `0` when unknown.
fn remote_inode_space(x: &dyn RemoteExec, path: &str, fstype: Option<&str>) -> i64 {
    if fstype.is_none() {
        // No filesystem-type evidence is not proof of filesystem-wide inode
        // numbers. Unknown must fail closed.
        return 0;
    }
    if fstype == Some("bcachefs") {
        // bcachefs also has subvolume inode namespaces. The shell probe
        // below is the btrfs ioctl, so without agent/statx evidence the only
        // honest answer here is a distinct internal unknown rather than
        // filesystem-wide. `-2` tells enumeration not to trust the btrfs
        // ioctl's ENOTTY answer as proof of a filesystem-wide namespace.
        return -2;
    }
    if fstype != Some("btrfs") {
        return -1;
    }
    let Ok(out) = run(x, &["sh", "-c", SUBVOL_SCRIPT, "sh", path]) else {
        return 0;
    };
    let recs = records(&out.stdout);
    let Some(first) = recs.first() else {
        return 0;
    };
    let Ok(text) = std::str::from_utf8(first) else {
        return 0;
    };
    let tree = text
        .trim()
        .split_once(':')
        .map_or_else(|| text.trim(), |(t, _)| t);
    match tree.parse::<i64>() {
        Ok(v) if v > 0 => v,
        // ENOTTY here is not evidence of a non-subvolume filesystem: the
        // caller already classified the filesystem as btrfs. It can also mean
        // an unsupported compat-ioctl path (notably older 32-bit userspace).
        _ => 0,
    }
}

/// `$1` = metadata flavor, then paths: one NUL-terminated
/// `size mtime dev ino type` record per path, empty when no portable shell
/// test can prove the path's state. POSIX type tests cannot distinguish a
/// missing path from an inaccessible one, so an empty record is unknown —
/// never positive absence. Type is 0 for another object, 1 for a regular
/// file and 2 for a directory. If type probing succeeds but metadata stat
/// fails, the metadata fields are zero; the record still proves that the
/// path is occupied and must never be read as absence. Flavor `find`
/// uses the already-probed `find -printf` dialect and its exact `%T@`
/// fractional mtime; `gnu`/`bsd` use whole-second stat metadata for callers
/// that only need scan-fallback metadata or a device number.
pub const STAT_SCRIPT: &str = r#"fl=$1; shift
for f do
  if [ -h "$f" ]; then k=0
  elif [ -d "$f" ]; then k=2
  elif [ -f "$f" ]; then k=1
  elif [ -e "$f" ]; then k=0
  else k=; fi
  if [ -n "$k" ]; then
    if [ "$fl" = find ]; then s=$(find "$f" -maxdepth 0 -printf '%s %T@ 0 %i' 2>/dev/null) || s=
    elif [ "$fl" = gnu ]; then s=$(stat -c '%s %Y %d %i' -- "$f" 2>/dev/null) || s=
    elif [ "$fl" = bsd ]; then s=$(stat -f '%z %m %d %i' -- "$f" 2>/dev/null) || s=
    else s=; fi
    if [ -n "$s" ]; then s="$s $k"; else s="0 0 0 0 $k"; fi
  else s=; fi
  printf '%s\0' "$s"
done
"#;

/// `$1` = hash tool, then paths: one NUL-terminated `<hex>  -` record per
/// path (the tool reads the file from stdin), empty when it cannot be read.
pub const HASH_SCRIPT: &str = r#"t=$1; shift
for f do
  h=$("$t" < "$f" 2>/dev/null) || h=
  printf '%s\0' "$h"
done
"#;

/// The `find -printf` format: size, mtime (seconds.fraction), inode, path.
/// Hosts without `%D` (notably toybox) use this legacy form; their device
/// is filled by the stat fallback below.
pub const PRINTF_FORMAT: &str = "%s\\t%T@\\t%i\\t%p\\0";

/// [`PRINTF_FORMAT`] plus the decimal device number before the path.
pub const PRINTF_DEV_FORMAT: &str = "%s\\t%T@\\t%i\\t%D\\t%p\\0";

/// Paths per stat or hash call at most.
pub const BATCH: usize = 200;

/// Bytes of (quoted) path text per call at most: sshd hands the command to
/// the remote shell as one string, and Linux caps one argument at 128 KiB.
pub const BATCH_BYTES: usize = 96 * 1024;

fn unreachable_err(x: &ExecOut) -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        format!(
            "host unreachable: {}",
            String::from_utf8_lossy(&x.stderr).trim()
        ),
    )
}

/// What sshd says when it reached the host but will not run a command
/// (`ForceCommand internal-sftp`, a restricted shell, `no-pty`+`command=`).
const EXEC_REFUSED: [&str; 6] = [
    "exec request failed",
    "shell request failed",
    "sftp connections only",
    "only sftp",
    "not allowed to execute",
    "command not allowed",
];

/// ssh's exit 255: either the host was not reached (DNS, timeout, refused,
/// no key — `NotConnected`), or it was and refuses to run commands
/// (`PermissionDenied`, the message being ssh's own words; see
/// [`shell_unavailable`]).
fn ssh_failure(x: &ExecOut) -> io::Error {
    let err = String::from_utf8_lossy(&x.stderr);
    let lower = err.to_lowercase();
    if EXEC_REFUSED.iter().any(|p| lower.contains(p)) {
        io::Error::new(io::ErrorKind::PermissionDenied, err.trim().to_string())
    } else {
        unreachable_err(x)
    }
}

/// The error for a host that answers ssh but runs no command: neither tier
/// can work there, and the only way left — reading every file over SFTP —
/// is what diskghost refuses to do silently.
pub fn shell_unavailable(host: &str, detail: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "remote shell unavailable on {host} — files would have to be read over the \
             network; upload an agent or enable shell (ssh: {detail})"
        ),
    )
}

/// Run `argv`; ssh's own failure (exit 255) is an error, a command's
/// non-zero exit is not.
pub(crate) fn run(x: &dyn RemoteExec, argv: &[&str]) -> io::Result<ExecOut> {
    let out = x.exec(argv)?;
    if out.code == 255 {
        return Err(ssh_failure(&out));
    }
    Ok(out)
}

/// [`run`] reporting stdout pieces to `on_chunk` as they arrive.
fn run_live(
    x: &dyn RemoteExec,
    argv: &[&str],
    on_chunk: &mut dyn FnMut(&[u8]),
) -> io::Result<ExecOut> {
    let out = x.exec_live(argv, None, on_chunk)?;
    if out.code == 255 {
        return Err(ssh_failure(&out));
    }
    Ok(out)
}

/// Probe what a host offers, in one call. `Err(NotConnected)` when it
/// cannot be reached; `Err(Unsupported)` when it has no hash tool.
pub fn probe(x: &dyn RemoteExec) -> io::Result<Capabilities> {
    probe_host(x)?.1
}

/// A remote root resolved: canonical path, filesystem id and type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteRoot {
    pub root: String,
    /// GNU `stat -f %i` (hex), or `dev<N>` from BSD `stat -f %d`; `None`
    /// when unknown (or 0).
    pub fsid: Option<String>,
    /// GNU `stat -f %T` (`ext2/ext3`, `btrfs`, …).
    pub fstype: Option<String>,
    /// The mountpoint of the root's filesystem; `None` when the host told
    /// none, or one that is not a path prefix of `root`.
    pub mount: Option<String>,
    /// The filesystem subtree exposed at `mount` (mountinfo field 4),
    /// losslessly ASCII-encoded as a namespace path: `%2F` for a whole
    /// filesystem, or another encoded path for a bind/subtree mount.
    /// `None` when the host cannot report mountinfo.
    pub mount_root: Option<String>,
    /// Inode-number namespace evidence at `root`: `-1` when inode numbers
    /// are filesystem-wide, a positive btrfs subvolume/tree id, or `0` when
    /// the transport could not prove it.
    pub inode_space: i64,
}

pub fn resolve_root(x: &dyn RemoteExec, caps: &Capabilities, path: &str) -> io::Result<RemoteRoot> {
    let flavor = match caps.stat {
        StatFlavor::Gnu => "gnu",
        StatFlavor::Bsd => "bsd",
        StatFlavor::None => "none",
    };
    resolve_root_flavor(x, path, flavor)
}

/// Collapse implementation-defined leading slashes in a shell canonical path.
/// bash's `pwd -P` preserves exactly `//tmp` while dash, busybox and the
/// agent's `canonicalize` all report `/tmp`. Linux gives leading repeats no
/// distinct meaning; keeping the shell spelling would miss every single-slash
/// mountinfo mountpoint and split shell/agent identity for one directory.
fn canonical_root_text(root: &str) -> String {
    if !root.starts_with("//") {
        return root.to_string();
    }
    let rest = root.trim_start_matches('/');
    if rest.is_empty() {
        "/".to_string()
    } else {
        format!("/{rest}")
    }
}

fn resolve_root_flavor(x: &dyn RemoteExec, path: &str, flavor: &str) -> io::Result<RemoteRoot> {
    if !shell_safe(path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("remote folder {path:?}: a backslash cannot reach the remote shell safely"),
        ));
    }
    let out = run(x, &["sh", "-c", RESOLVE_SCRIPT, "sh", path, flavor])?;
    // Root/fs/mount fields are NUL-terminated exact UTF-8. mountinfo may
    // contain raw non-UTF-8 bytes in unrelated names; those bytes are data
    // for a lookup, not the target path. POSIX filenames cannot contain NUL,
    // so neither newline nor CR can be mistaken for framing here.
    let mut ends = Vec::new();
    for (i, &b) in out.stdout.iter().enumerate() {
        if b == 0 {
            ends.push(i);
            if ends.len() == 4 {
                break;
            }
        }
    }
    if out.code == 0 && ends.len() != 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("remote folder {path:?}: malformed resolve answer"),
        ));
    }
    let field = |n: usize| -> io::Result<&str> {
        if ends.len() != 4 {
            return Ok("");
        }
        let start = if n == 0 { 0 } else { ends[n - 1] + 1 };
        std::str::from_utf8(&out.stdout[start..ends[n]])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "remote path is not UTF-8"))
    };
    let root = canonical_root_text(field(0)?);
    if out.code != 0 || !root.starts_with('/') {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "remote folder {path:?} not found: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    let fs: Vec<&str> = field(1)?.splitn(2, ' ').collect();
    let id = fs.first().copied().filter(|id| {
        !id.is_empty() && id.bytes().all(|b| b.is_ascii_hexdigit()) && id.bytes().any(|b| b != b'0')
    });
    let (fsid, fstype) = match flavor {
        "gnu" => (
            id.map(str::to_string),
            fs.get(1)
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty()),
        ),
        "bsd" => (id.map(|d| format!("dev{d}")), None),
        _ => (None, None),
    };
    let reported_mount = match field(2)?.split_once(' ') {
        Some(("mount", m)) => Some(m.to_string()),
        // `df -P`: the mountpoint is the last field (a mountpoint with
        // a space fails the prefix check below).
        Some(("df", d)) => d.split_whitespace().last().map(str::to_string),
        _ => None,
    }
    .filter(|m| is_under(&root, m));
    let mountinfo_bytes = (ends.len() == 4).then_some(&out.stdout[ends[3] + 1..]);
    // When Linux mountinfo is available it is the same source of truth the
    // agent uses through statx. GNU `stat -c %m` is only a fallback: on an
    // unmounted btrfs subvolume it reports the st_dev boundary rather than
    // the enclosing mount, and on a same-device bind it can stop above the
    // bind. Resolving the visible mountinfo topology keeps shell-written and
    // agent-written rows in one filesystem namespace.
    let resolved = mountinfo_bytes
        .filter(|info| !info.is_empty())
        .and_then(|info| {
            crate::mountinfo::visible_covering(info, root.as_bytes()).and_then(|entry| {
                std::str::from_utf8(&entry.point)
                    .ok()
                    .filter(|m| is_under(&root, m))
                    .map(|m| {
                        (
                            m.to_string(),
                            crate::mountinfo::encode_path_bytes(&entry.root),
                        )
                    })
            })
        });
    let (mount, mount_root) = match resolved {
        Some((m, r)) => (Some(m), Some(r)),
        None => {
            let mount_root = mountinfo_bytes.and_then(|info| {
                reported_mount
                    .as_deref()
                    .and_then(|m| crate::mountinfo::root_at(info, m))
            });
            (reported_mount, mount_root)
        }
    };
    let inode_space = remote_inode_space(x, &root, fstype.as_deref());
    Ok(RemoteRoot {
        root,
        fsid,
        fstype,
        mount,
        mount_root,
        inode_space,
    })
}

/// Whether an agent frame is canonical output of the byte-level namespace
/// encoder: safe bytes, plus `%` only before two uppercase hex digits.
fn canonical_encoded_namespace(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_alphanumeric() || matches!(b[i], b'.' | b'_' | b'-') {
            i += 1;
            continue;
        }
        if b[i] == b'%'
            && i + 2 < b.len()
            && (b[i + 1].is_ascii_digit() || matches!(b[i + 1], b'A'..=b'F'))
            && (b[i + 2].is_ascii_digit() || matches!(b[i + 2], b'A'..=b'F'))
        {
            i += 3;
            continue;
        }
        return false;
    }
    !b.is_empty()
}

/// Percent-encode a namespace path for the suffix of a remote volume uuid.
/// The uuid is opaque, but keeping it ASCII makes logs and SQL easy to
/// inspect.
pub(crate) fn encode_mount_namespace(path: &str) -> String {
    let mut out = String::new();
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The filesystem id and path namespace a resolved root belongs to. `None`
/// means the host gave no usable fsid/mountpoint pair. Inside the option,
/// `None` is the historical whole-filesystem namespace; `Some` is the
/// opaque suffix of a bind/subtree or conservative unknown namespace.
pub(crate) fn filesystem_namespace(rr: &RemoteRoot) -> Option<(&str, Option<String>)> {
    let (id, mount) = (rr.fsid.as_deref()?, rr.mount.as_deref()?);
    let namespace = match rr.mount_root.as_deref() {
        Some("%2F") => None,
        Some(root) => Some(format!("root:{root}")),
        None if mount == "/" => None,
        None => Some(format!("mount:{}", encode_mount_namespace(mount))),
    };
    Some((id, namespace))
}

/// Whether `path` is `mount` or below it (whole path components).
pub(crate) fn is_under(path: &str, mount: &str) -> bool {
    mount.starts_with('/')
        && (mount == "/" || path == mount || path.starts_with(&format!("{mount}/")))
}

/// The parent of a canonical absolute remote path (`/` has none).
fn parent_remote_path(path: &str) -> Option<String> {
    if path == "/" {
        return None;
    }
    match path.rfind('/') {
        Some(0) => Some("/".to_string()),
        Some(n) => Some(path[..n].to_string()),
        None => None,
    }
}

/// `rel` (relative, `''` = the base itself) joined to the absolute `base`.
pub fn join_remote(base: &str, rel: &str) -> String {
    match (base, rel) {
        (b, "") => b.to_string(),
        ("/", r) => format!("/{r}"),
        (b, r) => format!("{b}/{r}"),
    }
}

/// One remote file, path relative to the root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteFile {
    pub path: String,
    pub size: u64,
    pub mtime_ns: u64,
    /// `st_dev`: with `ino`, the physical file inside one remote filesystem.
    pub dev: u64,
    pub ino: u64,
    /// Inode namespace evidence (`-1`: filesystem-wide, `0`: unknown,
    /// positive: btrfs subvolume/tree id).
    pub subvol: i64,
    pub subvol_uuid: Option<String>,
}

/// Every regular file under a root.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Listing {
    pub files: Vec<RemoteFile>,
    /// Entries that could not be listed or stat'ed, or with a name that is
    /// not UTF-8.
    pub skipped: u64,
    /// A bounded sample of the skipped paths, newest first — enough to
    /// point a report at what was missed without copying a tree of names.
    pub skip_paths: Vec<String>,
    /// `find` finished without error: rows not listed are really gone.
    pub complete: bool,
    /// File mtimes are nanosecond-exact. The no-`printf` shell fallback knows
    /// only whole seconds, so equality of its mtime is not positive evidence
    /// that unchanged metadata still describes the same bytes.
    pub mtimes_exact: bool,
}

/// Parse `find -printf '%s\t%T@\t%i\t%p\0'` output of a scan of `root`.
/// Returns the files and how many records were unusable.
pub fn parse_printf(out: &[u8], root: &str) -> (Vec<RemoteFile>, u64) {
    parse_printf_kind(out, root, false)
}

/// [`parse_printf`] for a stream known to include (`true`) or omit (`false`)
/// the `%D` device field. The caller must say which: a tab is valid in a
/// path, so the two record shapes cannot be inferred from the bytes.
pub fn parse_printf_kind(out: &[u8], root: &str, with_dev: bool) -> (Vec<RemoteFile>, u64) {
    let mut files = Vec::new();
    let mut skipped = 0;
    for rec in out.split(|&b| b == 0).filter(|r| !r.is_empty()) {
        let nfields = if with_dev { 5 } else { 4 };
        let fields: Vec<&[u8]> = rec.splitn(nfields, |&b| b == b'\t').collect();
        let (size, mtime, ino, dev, path) = match (with_dev, fields.as_slice()) {
            (false, [size, mtime, ino, path]) => (*size, *mtime, *ino, &b"0"[..], *path),
            (true, [size, mtime, ino, dev, path]) => (*size, *mtime, *ino, *dev, *path),
            _ => {
                skipped += 1;
                continue;
            }
        };
        let num = |b: &[u8]| std::str::from_utf8(b).ok()?.parse::<u64>().ok();
        let parsed = (
            num(size),
            std::str::from_utf8(mtime).ok().and_then(parse_mtime),
            num(ino),
            num(dev),
            std::str::from_utf8(path)
                .ok()
                .and_then(|p| relative(p, root)),
        );
        match parsed {
            (Some(size), Some(mtime_ns), Some(ino), Some(dev), Some(path)) => {
                files.push(RemoteFile {
                    path,
                    size,
                    mtime_ns,
                    dev,
                    ino,
                    subvol: 0,
                    subvol_uuid: None,
                })
            }
            _ => skipped += 1,
        }
    }
    (files, skipped)
}

/// `abs` relative to `root`, when strictly below it.
fn relative(abs: &str, root: &str) -> Option<String> {
    let rest = if root == "/" {
        abs.strip_prefix('/')?
    } else {
        abs.strip_prefix(root)?.strip_prefix('/')?
    };
    (!rest.is_empty()).then(|| rest.to_string())
}

/// `%T@` (`seconds[.fraction]`) as nanoseconds, exactly (no float).
pub fn parse_mtime(s: &str) -> Option<u64> {
    let (secs, frac) = s.split_once('.').unwrap_or((s, ""));
    if secs.is_empty() || !secs.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut ns = String::from(&frac[..frac.len().min(9)]);
    while ns.len() < 9 {
        ns.push('0');
    }
    secs.parse::<u64>()
        .ok()?
        .checked_mul(1_000_000_000)?
        .checked_add(ns.parse::<u64>().ok()?)
}

/// Counts `find -printf` records as they stream in: files and their bytes
/// so far, for live progress. A record split across chunks is counted
/// when its `\0` terminator arrives.
#[derive(Default)]
struct PrintfProgress {
    pending: Vec<u8>,
    files: u64,
    bytes: u64,
}

impl PrintfProgress {
    fn feed(&mut self, chunk: &[u8], progress: &crate::Progress) {
        self.pending.extend_from_slice(chunk);
        let mut done = 0;
        for (i, &b) in self.pending.iter().enumerate() {
            if b == 0 {
                done = i + 1;
            }
        }
        for rec in self.pending[..done]
            .split(|&b| b == 0)
            .filter(|r| !r.is_empty())
        {
            // `%s\t…`: the size is the first field of a well-formed record.
            let size = rec
                .split(|&b| b == b'\t')
                .next()
                .and_then(|w| std::str::from_utf8(w).ok())
                .and_then(|w| w.parse::<u64>().ok());
            self.files += 1;
            self.bytes += size.unwrap_or(0);
        }
        self.pending.drain(..done);
        progress.set_counts(self.files, self.bytes);
    }
}

/// Metadata/state of absolute remote paths through the shell tier, aligned
/// with the input. Shell-unsafe paths and paths the host cannot probe stay
/// [`RemotePathEvidence::Unknown`]. Coordinate evidence prefers `find -printf` because `%T@` keeps the exact
/// fractional mtime; whole-second `stat` output is metadata fallback only and
/// is never exact enough to prove a legacy coordinate row.
fn stat_remote_paths(
    x: &dyn RemoteExec,
    caps: &Capabilities,
    paths: &[String],
) -> io::Result<Vec<RemotePathEvidence>> {
    // Even without a usable metadata-stat dialect the shell's type tests can
    // prove occupancy. That negative evidence is mandatory: a missing file and
    // a directory occupant must never collapse into the same migration state.
    let flavor = if caps.find_printf {
        "find"
    } else {
        match caps.stat {
            StatFlavor::Gnu => "gnu",
            StatFlavor::Bsd => "bsd",
            StatFlavor::None => "none",
        }
    };
    let mut out = vec![RemotePathEvidence::Unknown; paths.len()];
    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut current: Vec<usize> = Vec::new();
    let mut bytes = 0usize;
    for (i, path) in paths.iter().enumerate() {
        if !shell_safe(path) {
            continue;
        }
        let n = shell_quote(path).len() + 1;
        if !current.is_empty() && (current.len() == BATCH || bytes + n > BATCH_BYTES) {
            groups.push(std::mem::take(&mut current));
            bytes = 0;
        }
        current.push(i);
        bytes += n;
    }
    if !current.is_empty() {
        groups.push(current);
    }
    for group in groups {
        let mut argv = vec!["sh", "-c", STAT_SCRIPT, "sh", flavor];
        argv.extend(group.iter().map(|&i| paths[i].as_str()));
        let answer = run(x, &argv)?;
        let recs = records(&answer.stdout);
        if recs.len() != group.len() {
            continue;
        }
        for (rec, &i) in recs.iter().zip(&group) {
            let fields: Vec<&str> = std::str::from_utf8(rec)
                .unwrap_or("")
                .split_whitespace()
                .collect();
            let parsed = match fields.as_slice() {
                [size, mtime, dev, ino, kind] => {
                    // GNU find prints `%T@` with a fractional part even when
                    // it is zero. Treat a bare integer as unknown precision:
                    // it may be exact, but it may also be a dialect that
                    // truncates fractional seconds.
                    let exact_mtime = flavor == "find" && mtime.contains('.');
                    let mtime = if flavor == "find" {
                        parse_mtime(mtime)
                    } else {
                        mtime
                            .parse::<u64>()
                            .ok()
                            .map(|secs| secs.saturating_mul(1_000_000_000))
                    };
                    match (
                        size.parse::<u64>(),
                        mtime,
                        dev.parse::<u64>(),
                        ino.parse::<u64>(),
                        kind.parse::<u64>(),
                    ) {
                        (Ok(size), Some(mtime_ns), Ok(dev), Ok(ino), Ok(kind)) => {
                            Some((size, mtime_ns, exact_mtime, dev, ino, kind))
                        }
                        _ => None,
                    }
                }
                _ => None,
            };
            if let Some((size, mtime_ns, exact_mtime, dev, ino, kind)) = parsed {
                out[i] = RemotePathEvidence::Occupied(RemotePathStat {
                    size,
                    mtime_ns,
                    mtime_exact: exact_mtime,
                    dev,
                    ino,
                    is_dir: kind == 2,
                    is_file: kind == 1,
                    metadata_valid: ino != 0,
                });
            }
        }
    }
    Ok(out)
}

/// Fill `dev` for a `find -printf` host whose format cannot report `%D`
/// (toybox). The listing keeps its fractional printf mtimes; stat supplies
/// only the device, positionally and never as a guess across a misaligned
/// batch. A file that cannot be stat'ed keeps device 0, which is safe: zero
/// never proves physical identity.
fn fill_missing_dev(
    x: &dyn RemoteExec,
    caps: &Capabilities,
    root: &str,
    files: &mut [RemoteFile],
) -> io::Result<()> {
    let flavor = match caps.stat {
        StatFlavor::Gnu => "gnu",
        StatFlavor::Bsd => "bsd",
        StatFlavor::None => return Ok(()),
    };
    let abs: Vec<String> = files.iter().map(|f| join_remote(root, &f.path)).collect();
    if !abs.iter().all(|p| shell_safe(p)) {
        return Ok(());
    }
    let refs: Vec<&str> = abs.iter().map(String::as_str).collect();
    for range in batches(&refs) {
        let mut argv = vec!["sh", "-c", STAT_SCRIPT, "sh", flavor];
        argv.extend(&refs[range.clone()]);
        let out = run(x, &argv)?;
        let recs = records(&out.stdout);
        if recs.len() != range.len() {
            continue;
        }
        for (rec, f) in recs.iter().zip(&mut files[range]) {
            let nums: Vec<u64> = std::str::from_utf8(rec)
                .unwrap_or("")
                .split_whitespace()
                .filter_map(|w| w.parse().ok())
                .collect();
            if let [size, _secs, dev, ino, kind] = nums.as_slice() {
                if *kind == 1 && *ino != 0 && *size == f.size && *ino == f.ino {
                    f.dev = *dev;
                }
            }
        }
    }
    Ok(())
}

/// Fill every listed file's inode namespace in positional batches. A scan
/// root's own tree id is not enough: btrfs may share one anonymous st_dev
/// across subvolumes (`numdevs=1`), so `-xdev` does not necessarily keep a
/// parent scan inside one inode namespace. Output is positional and
/// NUL-framed; a path the host cannot classify stays unknown (`0`).
fn fill_inode_spaces(
    x: &dyn RemoteExec,
    root: &str,
    root_space: i64,
    files: &mut [RemoteFile],
) -> io::Result<()> {
    if root_space == -1 {
        for f in files {
            f.subvol = -1;
        }
        return Ok(());
    }
    for f in files.iter_mut() {
        f.subvol = 0;
        f.subvol_uuid = None;
    }
    if root_space == -2 {
        // bcachefs needs subvolume evidence too, but this shell probe is the
        // btrfs ioctl; its ENOTTY answer must not become filesystem-wide
        // identity there.
        return Ok(());
    }
    let abs: Vec<String> = files.iter().map(|f| join_remote(root, &f.path)).collect();
    if !abs.iter().all(|p| shell_safe(p)) {
        return Ok(());
    }
    let refs: Vec<&str> = abs.iter().map(String::as_str).collect();
    for range in batches(&refs) {
        let mut argv = vec!["sh", "-c", SUBVOL_SCRIPT, "sh"];
        argv.extend(&refs[range.clone()]);
        let out = run(x, &argv)?;
        let recs = records(&out.stdout);
        if recs.len() != range.len() {
            continue;
        }
        for (rec, f) in recs.iter().zip(&mut files[range]) {
            let Ok(text) = std::str::from_utf8(rec) else {
                continue;
            };
            if let Some((tree, uuid)) = text.trim().split_once(':') {
                if let Ok(v) = tree.parse::<i64>() {
                    if v > 0 && uuid.len() == 32 && uuid.bytes().all(|b| b.is_ascii_hexdigit()) {
                        f.subvol = v;
                        f.subvol_uuid = Some(uuid.to_string());
                    }
                }
            }
        }
    }
    Ok(())
}

/// List every regular file under `root` (canonical), staying on its
/// filesystem.
pub fn enum_remote(x: &dyn RemoteExec, caps: &Capabilities, root: &str) -> io::Result<Listing> {
    enum_remote_live(x, caps, root, &crate::Progress::default())
}

/// [`enum_remote`] reporting `progress` as the listing arrives — record
/// by record — instead of storing the totals once at the end.
pub fn enum_remote_live(
    x: &dyn RemoteExec,
    caps: &Capabilities,
    root: &str,
    progress: &crate::Progress,
) -> io::Result<Listing> {
    if caps.find_printf {
        let mut seen = PrintfProgress::default();
        let out = run_live(
            x,
            &[
                "find",
                root,
                "-xdev",
                "-type",
                "f",
                "-printf",
                if caps.find_dev {
                    PRINTF_DEV_FORMAT
                } else {
                    PRINTF_FORMAT
                },
            ],
            &mut |chunk| seen.feed(chunk, progress),
        )?;
        let (mut files, skipped) = parse_printf_kind(&out.stdout, root, caps.find_dev);
        if !caps.find_dev && caps.stat != StatFlavor::None {
            fill_missing_dev(x, caps, root, &mut files)?;
        }
        progress.set_counts(files.len() as u64, files.iter().map(|f| f.size).sum());
        return Ok(Listing {
            files,
            skipped,
            skip_paths: Vec::new(),
            complete: out.code == 0,
            mtimes_exact: true,
        });
    }
    // No -printf: names first, then sizes, times and inodes in batches.
    // Every `\0` ending a name counts one more file found.
    let mut names_seen = 0u64;
    let out = run_live(
        x,
        &["find", root, "-xdev", "-type", "f", "-print0"],
        &mut |chunk| {
            names_seen += chunk.iter().filter(|&&b| b == 0).count() as u64;
            progress.set_counts(names_seen, 0);
        },
    )?;
    let mut complete = out.code == 0;
    let mut skipped = 0;
    let mut names = Vec::new();
    for rec in out.stdout.split(|&b| b == 0).filter(|r| !r.is_empty()) {
        match std::str::from_utf8(rec)
            .ok()
            .and_then(|p| relative(p, root).map(|r| (p.to_string(), r)))
        {
            Some(n) if shell_safe(&n.0) => names.push(n),
            Some(_) => {
                // Cannot be stat'ed through the shell (see `shell_safe`):
                // not listed, so nothing may count as vanished.
                skipped += 1;
                complete = false;
            }
            None => skipped += 1,
        }
    }
    let flavor = match caps.stat {
        StatFlavor::Gnu => "gnu",
        StatFlavor::Bsd => "bsd",
        StatFlavor::None => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "remote host has neither `find -printf` nor a usable `stat`",
            ))
        }
    };
    let abs: Vec<&str> = names.iter().map(|(a, _)| a.as_str()).collect();
    let mut files = Vec::new();
    for range in batches(&abs) {
        let mut argv = vec!["sh", "-c", STAT_SCRIPT, "sh", flavor];
        argv.extend(&abs[range.clone()]);
        let out = run(x, &argv)?;
        let recs: Vec<&[u8]> = records(&out.stdout);
        if recs.len() != range.len() {
            skipped += range.len() as u64;
            complete = false;
            continue;
        }
        for (rec, (_, rel)) in recs.iter().zip(&names[range]) {
            let f: Vec<u64> = std::str::from_utf8(rec)
                .unwrap_or("")
                .split_whitespace()
                .filter_map(|w| w.parse().ok())
                .collect();
            match f.as_slice() {
                [size, secs, dev, ino, kind] if *kind == 1 && *ino != 0 => files.push(RemoteFile {
                    path: rel.clone(),
                    size: *size,
                    mtime_ns: secs.saturating_mul(1_000_000_000),
                    dev: *dev,
                    ino: *ino,
                    subvol: 0,
                    subvol_uuid: None,
                }),
                _ => {
                    // Gone between find and stat, or unreadable: not
                    // listed, so nothing may count as vanished.
                    skipped += 1;
                    complete = false;
                }
            }
        }
        progress.set_counts(names.len() as u64, files.iter().map(|f| f.size).sum());
    }
    progress.set_counts(files.len() as u64, files.iter().map(|f| f.size).sum());
    Ok(Listing {
        files,
        skipped,
        skip_paths: Vec::new(),
        complete,
        mtimes_exact: false,
    })
}

/// NUL-terminated records, one per input of a batch script.
fn records(out: &[u8]) -> Vec<&[u8]> {
    let mut v: Vec<&[u8]> = out.split(|&b| b == 0).collect();
    // The text after the last NUL (empty when well-formed).
    if v.last().is_some_and(|l| l.is_empty()) {
        v.pop();
    }
    v
}

/// Split `paths` into batches of at most [`BATCH`] paths and
/// [`BATCH_BYTES`] of quoted text (a longer single path is a batch alone).
pub fn batches<S: AsRef<str>>(paths: &[S]) -> Vec<std::ops::Range<usize>> {
    let mut out = Vec::new();
    let (mut start, mut bytes) = (0, 0);
    for (i, p) in paths.iter().enumerate() {
        let n = shell_quote(p.as_ref()).len() + 1;
        if i > start && (i - start == BATCH || bytes + n > BATCH_BYTES) {
            out.push(start..i);
            start = i;
            bytes = 0;
        }
        bytes += n;
    }
    if start < paths.len() {
        out.push(start..paths.len());
    }
    out
}

/// Hash the files `paths` (absolute) on the remote host with `caps.hash`:
/// one digest per path, `None` when it could not be read.
pub fn hash_remote(
    x: &dyn RemoteExec,
    caps: &Capabilities,
    paths: &[String],
) -> io::Result<Vec<Option<Vec<u8>>>> {
    hash_remote_with(x, caps, paths, |_| {})
}

/// Report the processed prefix of the original path list after each batch.
/// Shell-unsafe paths within that prefix are settled as unreadable.
fn hash_remote_with(
    x: &dyn RemoteExec,
    caps: &Capabilities,
    paths: &[String],
    mut batch_done: impl FnMut(usize),
) -> io::Result<Vec<Option<Vec<u8>>>> {
    let tool = caps.hash.tool();
    // Only shell-safe paths are sent; the rest stay `None` (unreadable).
    let send: Vec<usize> = (0..paths.len())
        .filter(|&i| shell_safe(&paths[i]))
        .collect();
    let sent: Vec<&str> = send.iter().map(|&i| paths[i].as_str()).collect();
    let mut out = vec![None; paths.len()];
    for range in batches(&sent) {
        let mut argv = vec!["sh", "-c", HASH_SCRIPT, "sh", tool];
        argv.extend(&sent[range.clone()]);
        let res = run(x, &argv)?;
        let recs = records(&res.stdout);
        let end = send[range.end - 1] + 1;
        // Misaligned output: trust none of it.
        if recs.len() == range.len() {
            for (r, &i) in recs.iter().zip(&send[range]) {
                out[i] = parse_digest(r, caps.hash);
            }
        }
        batch_done(end);
    }
    Ok(out)
}

/// The first field of a `<hex>  -` record, as bytes of the right length.
fn parse_digest(rec: &[u8], algo: HashAlgo) -> Option<Vec<u8>> {
    let hexs = std::str::from_utf8(rec).ok()?.split_whitespace().next()?;
    let hexs = hexs.strip_prefix('\\').unwrap_or(hexs);
    if hexs.len() != algo.digest_len() * 2 {
        return None;
    }
    (0..hexs.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hexs[i..i + 2], 16).ok())
        .collect()
}

/// Whether `root` is reachable now: the host answers and the folder exists.
/// Never panics; any failure is "offline".
pub fn remote_online(x: &dyn RemoteExec, root: &str) -> bool {
    shell_safe(root) && run(x, &["test", "-d", root]).is_ok_and(|o| o.code == 0)
}

/// Whether the remote location row is reachable now *as the same
/// filesystem namespace*. A bare `test -d` is not enough for a bind mount:
/// after a rebind the same path exists but exposes another subtree.
pub fn remote_location_online(x: &dyn RemoteExec, host: &str, root: &str, uuid: &str) -> bool {
    remote_location_online_scan_roots(x, host, root, &[], uuid)
}

/// [`remote_location_online`] probing the recorded scan roots. The location
/// root is only a mountpoint coordinate: on btrfs an unmounted subvolume has
/// its own filesystem id below that mountpoint, so asking the mountpoint can
/// prove the parent filesystem instead. Each scan root is a path known to be
/// inside the indexed namespace; one matching root is enough to keep the
/// location's indexed evidence available.
pub fn remote_location_online_scan_roots(
    x: &dyn RemoteExec,
    host: &str,
    root: &str,
    scan_roots: &[String],
    uuid: &str,
) -> bool {
    remote_location_online_scan_roots_lazy(x, host, root, scan_roots, uuid, &AgentBinary::current)
}

/// [`remote_location_online`] with an explicit agent binary (tests).
/// Availability uses the same identity source as scanning: first the shell
/// tier when it can resolve the filesystem, then the agent tier when the
/// shell toolset cannot. An agent-only host is therefore online exactly as
/// it was when scanned; it is not demoted to offline for lacking `find` or
/// a checksum tool it never needed.
pub fn remote_location_online_agent(
    x: &dyn RemoteExec,
    host: &str,
    root: &str,
    uuid: &str,
    bin: Option<&AgentBinary>,
) -> bool {
    remote_location_online_scan_roots_agent(x, host, root, &[], uuid, bin)
}

/// [`remote_location_online_scan_roots`] with an explicit agent binary.
pub fn remote_location_online_scan_roots_agent(
    x: &dyn RemoteExec,
    host: &str,
    root: &str,
    scan_roots: &[String],
    uuid: &str,
    bin: Option<&AgentBinary>,
) -> bool {
    remote_location_online_scan_roots_lazy(x, host, root, scan_roots, uuid, &|| bin.cloned())
}

/// Absolute remote paths worth probing for one location. With no recorded
/// scan root (legacy rows), the location root is the only evidence there is.
fn remote_probe_paths(root: &str, scan_roots: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    if scan_roots.is_empty() {
        out.push(root.to_string());
        return out;
    }
    for rel in scan_roots {
        let path = join_remote(root, rel);
        if !out.contains(&path) {
            out.push(path);
        }
    }
    out
}

fn remote_location_online_scan_roots_lazy(
    x: &dyn RemoteExec,
    host: &str,
    root: &str,
    scan_roots: &[String],
    uuid: &str,
    bin: &dyn Fn() -> Option<AgentBinary>,
) -> bool {
    let candidates = remote_probe_paths(root, scan_roots);
    let Ok((info, caps)) = probe_host(x) else {
        return false;
    };
    // The shell can pre-check only paths its quoting can represent. An agent
    // scan root may contain a backslash; such a path is still probed through
    // the agent's framed JSON below rather than being declared offline.
    let shell_existing: Vec<String> = candidates
        .iter()
        .filter(|path| remote_online(x, path))
        .cloned()
        .collect();
    let prefix = format!("{host}/");
    let expected = if uuid.starts_with(&prefix) {
        let expected = &uuid[prefix.len()..];
        if expected.is_empty() || expected.contains('/') {
            return false;
        }
        Some(expected.to_string())
    } else {
        // `host:<folder>` fallback locations have no filesystem identity to
        // compare; reachability of one recorded folder is all they ever meant.
        if !shell_existing.is_empty() {
            return true;
        }
        None
    };
    let identity = |rr: &RemoteRoot| {
        filesystem_namespace(rr).map(|(id, namespace)| match namespace {
            None => id.to_string(),
            Some(ns) => format!("{id}@{ns}"),
        })
    };
    if let Some(expected) = expected.as_deref() {
        if let Ok(caps) = caps {
            for path in &shell_existing {
                if let Ok(rr) = resolve_root(x, &caps, path) {
                    if identity(&rr).is_some_and(|actual| actual == expected) {
                        return true;
                    }
                }
            }
        }
    }
    // The shell tier could not prove the namespace at any recorded scan root
    // (typically an agent-only host with no find/stat/checksum tools, a btrfs
    // subvolume whose mountpoint is only a parent-filesystem path, or a path
    // the shell tier cannot quote). adb is deliberately shell-only; ssh may
    // prove availability with the same agent that made the rows.
    if host.starts_with("adb://") {
        return false;
    }
    let Some(bin) = bin() else { return false };
    let Ok(agent_path) = ensure_agent_why(x, &info, &bin) else {
        return false;
    };
    let Some(agent_path) = agent_path.to_str() else {
        return false;
    };
    let agent = AgentExec {
        exec: x,
        agent: agent_path.to_string(),
    };
    candidates.iter().any(|path| {
        let Ok(fs) = agent.stat_fs(path) else {
            return false;
        };
        match expected.as_deref() {
            None => true,
            Some(expected) => identity(&fs.root).is_some_and(|actual| actual == expected),
        }
    })
}

/// [`remote_location_online`] over the real transport, for a `host` column
/// (`ssh://h` or `adb://serial`). Kept under the historical name because
/// the index probe is generic over remote schemes.
pub fn ssh_online(host: &str, root: &str, uuid: &str) -> bool {
    let Some(x) = real_exec_for_host(host) else {
        return false;
    };
    remote_location_online(&x, host, root, uuid)
}

/// [`ssh_online`] with the agent binary a front-end uses for remote scans.
/// `None` means no agent fallback at all: a front-end whose own executable
/// cannot serve the agent must not upload itself accidentally.
pub fn ssh_online_agent(host: &str, root: &str, uuid: &str, bin: Option<&AgentBinary>) -> bool {
    let Some(x) = real_exec_for_host(host) else {
        return false;
    };
    remote_location_online_agent(&x, host, root, uuid, bin)
}

/// [`ssh_online`] for an indexed row whose scan transport is recorded.
/// Only `transport == "agent"` may use the agent tier: availability checks
/// must follow the transport that made the rows, never silently turn a
/// shell location into an agent-uploading one.
pub fn ssh_online_transport(host: &str, root: &str, uuid: &str, transport: &str) -> bool {
    ssh_online_transport_scan_roots(host, root, &[], uuid, transport)
}

/// [`ssh_online_transport`] probing the row's recorded scan roots.
pub fn ssh_online_transport_scan_roots(
    host: &str,
    root: &str,
    scan_roots: &[String],
    uuid: &str,
    transport: &str,
) -> bool {
    if transport == "agent" {
        ssh_online_scan_roots(host, root, scan_roots, uuid)
    } else {
        ssh_online_shell_scan_roots(host, root, scan_roots, uuid)
    }
}

/// [`ssh_online_transport`] with the front-end's scan agent, mirroring
/// [`ssh_online_agent`].
pub fn ssh_online_agent_transport(
    host: &str,
    root: &str,
    uuid: &str,
    transport: &str,
    bin: Option<&AgentBinary>,
) -> bool {
    ssh_online_agent_transport_scan_roots(host, root, &[], uuid, transport, bin)
}

/// [`ssh_online_agent_transport`] probing the row's recorded scan roots.
pub fn ssh_online_agent_transport_scan_roots(
    host: &str,
    root: &str,
    scan_roots: &[String],
    uuid: &str,
    transport: &str,
    bin: Option<&AgentBinary>,
) -> bool {
    if transport == "agent" {
        ssh_online_agent_scan_roots(host, root, scan_roots, uuid, bin)
    } else {
        ssh_online_shell_scan_roots(host, root, scan_roots, uuid)
    }
}

fn ssh_online_scan_roots(host: &str, root: &str, scan_roots: &[String], uuid: &str) -> bool {
    let Some(x) = real_exec_for_host(host) else {
        return false;
    };
    remote_location_online_scan_roots(&x, host, root, scan_roots, uuid)
}

fn ssh_online_agent_scan_roots(
    host: &str,
    root: &str,
    scan_roots: &[String],
    uuid: &str,
    bin: Option<&AgentBinary>,
) -> bool {
    let Some(x) = real_exec_for_host(host) else {
        return false;
    };
    remote_location_online_scan_roots_agent(&x, host, root, scan_roots, uuid, bin)
}

fn ssh_online_shell_scan_roots(host: &str, root: &str, scan_roots: &[String], uuid: &str) -> bool {
    let Some(x) = real_exec_for_host(host) else {
        return false;
    };
    remote_location_online_scan_roots_agent(&x, host, root, scan_roots, uuid, None)
}

fn real_exec_for_host(host: &str) -> Option<RealExec> {
    let (scheme, h) = host.split_once("://")?;
    match scheme {
        "ssh" if validate_remote_host(h).is_ok() => Some(RealExec::Ssh(SshExec::new(h))),
        "adb" if validate_adb_serial(h).is_ok() => {
            let a = AdbExec::new(h);
            a.connect().ok()?;
            Some(RealExec::Adb(a))
        }
        _ => None,
    }
}

// ---- the agent tier (M5) ---------------------------------------------

/// What [`probe_host`] tells about a host before any tool check.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostInfo {
    /// `uname -s` (`Linux`).
    pub os: String,
    /// `uname -m` (`x86_64`); empty when not told.
    pub arch: String,
}

/// Probe a host: its os/arch, and the shell-tier capabilities (`Err` when
/// it has no usable hash tool or `find` — the agent tier may still work).
/// The outer `Err` is a host that cannot be reached or runs no command.
pub fn probe_host(x: &dyn RemoteExec) -> io::Result<(HostInfo, io::Result<Capabilities>)> {
    let out = run(x, &["sh", "-c", PROBE_SCRIPT])?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut info = HostInfo::default();
    let mut told_os = false;
    let mut tools = Vec::new();
    let mut find_printf = false;
    let mut find_dev = false;
    let mut stat = StatFlavor::None;
    for line in text.lines() {
        let w: Vec<&str> = line.split_whitespace().collect();
        match w.as_slice() {
            ["os", rest @ ..] => {
                told_os = true;
                info.os = rest.join(" ");
            }
            ["arch", rest @ ..] => info.arch = rest.join(" "),
            ["tool", t, "yes"] if PROBED_TOOLS.contains(t) => tools.push(t.to_string()),
            ["printf", v] => find_printf = *v == "yes",
            ["printf_dev", v] => find_dev = *v == "yes",
            ["stat", "gnu"] => stat = StatFlavor::Gnu,
            ["stat", "bsd"] => stat = StatFlavor::Bsd,
            _ => {}
        }
    }
    if !told_os && out.code != 0 {
        // Connected, but the probe never ran: a host that runs no command.
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "the probe did not run (exit {}): {}",
                out.code,
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    let os = info.os.clone();
    let hash = HashAlgo::CHAIN
        .into_iter()
        .find(|a| tools.iter().any(|t| t == a.tool()));
    let caps = match hash {
        None => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "remote host unusable: none of b3sum, md5sum, sha1sum found \
                 (probed: uname -s, command -v {}; found: [{}], os {os:?}{})",
                PROBED_TOOLS.join(" "),
                tools.join(", "),
                if out.code == 0 {
                    String::new()
                } else {
                    format!(
                        "; probe exited {}: {}",
                        out.code,
                        String::from_utf8_lossy(&out.stderr).trim()
                    )
                }
            ),
        )),
        Some(_) if !tools.iter().any(|t| t == "find") => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "remote host unusable: no `find` (probed: {})",
                PROBED_TOOLS.join(" ")
            ),
        )),
        Some(hash) => Ok(Capabilities {
            os,
            tools,
            find_printf,
            find_dev,
            stat,
            hash,
        }),
    };
    Ok((info, caps))
}

/// Whether to try the agent tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentMode {
    /// Upload/reuse the agent where the host can run it, else the shell tier.
    Auto,
    /// Always the shell tier (parity tests, hosts that forbid binaries).
    Never,
}

/// How a remote location's files were listed and hashed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport {
    /// `diskghost agent` at `agent_path` on the host.
    Agent { agent_path: std::path::PathBuf },
    /// The host's own `find` / `stat` / hash tools.
    Shell,
}

impl Transport {
    /// The `locations.transport` value.
    pub fn as_str(&self) -> &'static str {
        match self {
            Transport::Agent { .. } => "agent",
            Transport::Shell => "shell",
        }
    }
}

/// The only (os, arch) an agent is built for today.
pub const AGENT_TARGET: (&str, &str) = ("Linux", "x86_64");

/// A binary that can serve as the agent: this program's own bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentBinary {
    pub bytes: Vec<u8>,
    /// Version it answers in `hello`.
    pub ver: String,
    /// `uname -s` / `uname -m` it runs on.
    pub os: String,
    pub arch: String,
}

impl AgentBinary {
    /// This very program, when it is built for [`AGENT_TARGET`].
    ///
    /// Read from [`std::env::current_exe`]: the static (musl) release is
    /// the artifact meant for this. A dynamically linked build uploads too,
    /// but a host without its libraries fails the `hello` check, and the
    /// shell tier is used — never a silently broken agent.
    pub fn current() -> Option<AgentBinary> {
        if !(cfg!(target_os = "linux") && cfg!(target_arch = "x86_64")) {
            return None;
        }
        let bytes = std::fs::read(std::env::current_exe().ok()?).ok()?;
        Some(AgentBinary {
            bytes,
            ver: env!("CARGO_PKG_VERSION").to_string(),
            os: AGENT_TARGET.0.to_string(),
            arch: AGENT_TARGET.1.to_string(),
        })
    }

    /// The `diskghost` program at `path` as the agent (a GUI is no agent
    /// itself: it ships the command-line program next to it). Assumed to be
    /// this version; a different one fails the `hello` check and the shell
    /// tier is used.
    pub fn from_file(path: &std::path::Path) -> Option<AgentBinary> {
        if !(cfg!(target_os = "linux") && cfg!(target_arch = "x86_64")) {
            return None;
        }
        Some(AgentBinary {
            bytes: std::fs::read(path).ok()?,
            ver: env!("CARGO_PKG_VERSION").to_string(),
            os: AGENT_TARGET.0.to_string(),
            arch: AGENT_TARGET.1.to_string(),
        })
    }

    /// Content-addressed remote file name:
    /// `diskghost-agent-<ver>-<first 8 hex of BLAKE3(bytes)>`.
    pub fn name(&self) -> String {
        format!(
            "diskghost-agent-{}-{}",
            self.ver,
            &blake3::hash(&self.bytes).to_hex()[..8]
        )
    }
}

/// `$1` = agent file name: `have <abs path>` when it is already there and
/// executable, else `need <abs path>`. Read-only.
pub const LOCATE_SCRIPT: &str = r#"[ -n "$HOME" ] || exit 5
d="$HOME/.cache/diskghost"
if [ -f "$d/$1" ] && [ -x "$d/$1" ]; then echo "have $d/$1"; else echo "need $d/$1"; fi
"#;

/// `$1` = agent file name, `$2` = its byte length; stdin = the binary.
/// The only command that writes on a remote host, and only inside
/// `$HOME/.cache/diskghost/`: a temp file, checked for its full length,
/// made executable and moved — never over an existing file (`mv -n`) —
/// to its content-addressed name. Prints the final path. The temp file is
/// removed on every failure or interruption and after a successful move, so
/// repeated failed uploads cannot grow the remote cache without bound.
pub const UPLOAD_SCRIPT: &str = r#"set -e
[ -n "$HOME" ] || exit 5
d="$HOME/.cache/diskghost"
mkdir -p "$d"
t="$d/.$1.tmp.$$"
trap 'rm -f "$t"' EXIT
trap 'exit 143' HUP INT TERM
cat > "$t"
[ "$(wc -c < "$t" | tr -d ' ')" = "$2" ] || exit 4
chmod 755 "$t"
mv -n "$t" "$d/$1"
echo "$d/$1"
"#;

/// Make sure the host has a working agent: reuse or upload it, then check
/// its `hello`. `Ok(None)` = use the shell tier (unsupported os/arch, any
/// upload failure, a hello that does not match).
pub fn ensure_agent(
    exec: &dyn RemoteExec,
    probe: &HostInfo,
    bin: &AgentBinary,
) -> io::Result<Option<std::path::PathBuf>> {
    Ok(ensure_agent_why(exec, probe, bin).ok())
}

/// [`ensure_agent`], telling why the agent cannot be used (`Err`): the
/// fallback to the shell tier is reported, never silent.
pub fn ensure_agent_why(
    exec: &dyn RemoteExec,
    probe: &HostInfo,
    bin: &AgentBinary,
) -> Result<std::path::PathBuf, String> {
    let (os, arch) = AGENT_TARGET;
    if (bin.os.as_str(), bin.arch.as_str()) != AGENT_TARGET {
        return Err(format!(
            "this build ({} {}) is not an agent for {os} {arch}",
            bin.os, bin.arch
        ));
    }
    if (probe.os.as_str(), probe.arch.as_str()) != AGENT_TARGET {
        let arch_told = if probe.arch.is_empty() {
            "an unknown machine type"
        } else {
            probe.arch.as_str()
        };
        return Err(format!(
            "the host runs {} on {arch_told}; agents exist for {os} {arch} only",
            if probe.os.is_empty() {
                "an unknown os"
            } else {
                probe.os.as_str()
            }
        ));
    }
    let name = bin.name();
    let stderr = |o: &ExecOut| String::from_utf8_lossy(&o.stderr).trim().to_string();
    let found = match run(exec, &["sh", "-c", LOCATE_SCRIPT, "sh", &name]) {
        Ok(o) if o.code == 0 => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        Ok(o) => {
            return Err(format!(
                "could not look for it in ~/.cache/diskghost (exit {}): {}",
                o.code,
                stderr(&o)
            ))
        }
        Err(e) => return Err(format!("could not look for it in ~/.cache/diskghost: {e}")),
    };
    let (have, path) = match found.split_once(' ') {
        Some(("have", p)) => (true, p.to_string()),
        Some(("need", p)) => (false, p.to_string()),
        _ => return Err(format!("unexpected answer looking for it: {found:?}")),
    };
    if !path.starts_with('/') || !path.ends_with(&format!("/.cache/diskghost/{name}")) {
        return Err(format!("unexpected agent path {path:?}"));
    }
    if !have {
        let len = bin.bytes.len().to_string();
        match exec.exec_stdin(&["sh", "-c", UPLOAD_SCRIPT, "sh", &name, &len], &bin.bytes) {
            Ok(o) if o.code == 0 && String::from_utf8_lossy(&o.stdout).trim() == path => {}
            Ok(o) => {
                return Err(format!(
                    "upload to {path} failed (exit {}): {}",
                    o.code,
                    stderr(&o)
                ))
            }
            Err(e) => return Err(format!("upload to {path} failed: {e}")),
        }
    }
    let agent = AgentExec {
        exec,
        agent: path.clone(),
    };
    match agent.hello() {
        Ok(h)
            if h.ver == bin.ver && h.arch == probe.arch && h.os.eq_ignore_ascii_case(&probe.os) =>
        {
            Ok(std::path::PathBuf::from(path))
        }
        Ok(h) => Err(format!(
            "{path} answered hello as {} {} {}, expected {} {} {}",
            h.ver, h.os, h.arch, bin.ver, probe.os, probe.arch
        )),
        Err(e) => Err(format!("{path} did not answer hello: {e}")),
    }
}

/// The agent's answer to `stat_fs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentFs {
    pub root: RemoteRoot,
    pub cow: bool,
    pub rotational: bool,
}

/// Evidence about one remote path. The shell cannot portably distinguish
/// ENOENT from permission failure when even the type test fails, so it fails
/// closed with [`RemotePathEvidence::Unknown`] rather than claiming absence.
/// The agent carries a structured error kind and can positively report
/// `Missing`; `Unknown` is never proof of absence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RemotePathEvidence {
    /// The agent proved ENOENT.
    Missing,
    /// Missing, unreadable, shell-unsafe or malformed evidence: no usable
    /// state either way.
    Unknown,
    /// Something occupies the path. Its type and metadata are in the stat.
    Occupied(RemotePathStat),
}

/// Metadata evidence for one remote path. The agent tier and the shell
/// `find -printf` dialect report exact nanoseconds; whole-second `stat`
/// fallback metadata does not, so `mtime_exact` records whether the
/// nanosecond value is exact or merely second precision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RemotePathStat {
    pub(crate) size: u64,
    pub(crate) mtime_ns: u64,
    pub(crate) mtime_exact: bool,
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    pub(crate) is_dir: bool,
    pub(crate) is_file: bool,
    /// Whether size/mtime/device/inode are real metadata. A typed shell record
    /// may instead prove only that the path is occupied; even then it is
    /// negative evidence against moving a stale row there, never usable proof.
    pub(crate) metadata_valid: bool,
}

/// The agent's answer to `hello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    pub ver: String,
    pub os: String,
    pub arch: String,
}

/// Talks to `agent` (`<agent_path> agent`) on the host through `exec`.
pub struct AgentExec<'a> {
    pub exec: &'a dyn RemoteExec,
    pub agent: String,
}

/// Normalize an agent-reported btrfs subvolume UUID. Anything malformed is
/// unknown evidence, never a namespace string invented by the transport.
pub(crate) fn agent_subvol_uuid(v: &serde_json::Value) -> Option<String> {
    let uuid = v.as_str()?;
    (uuid.len() == 32 && uuid.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| uuid.to_ascii_lowercase())
}

pub(crate) fn agent_stat_evidence(s: &serde_json::Value) -> Option<RemotePathEvidence> {
    if s["err"].is_null() {
        let (Some(size), Some(mtime_ns), Some(dev), Some(ino)) = (
            s["s"].as_u64(),
            s["m"].as_u64(),
            s["d"].as_u64(),
            s["i"].as_u64(),
        ) else {
            return None;
        };
        Some(RemotePathEvidence::Occupied(RemotePathStat {
            size,
            mtime_ns,
            mtime_exact: true,
            dev,
            ino,
            is_dir: s["dir"] == true,
            is_file: s["file"] == true,
            metadata_valid: true,
        }))
    } else if s["kind"] == "missing" {
        Some(RemotePathEvidence::Missing)
    } else {
        Some(RemotePathEvidence::Unknown)
    }
}

impl AgentExec<'_> {
    /// Send `reqs` in one session; every frame of the answer.
    fn request(&self, reqs: &[serde_json::Value]) -> io::Result<Vec<serde_json::Value>> {
        self.request_live(reqs, &mut |_| {})
    }

    /// `request` invoking `on_frame` with each frame as it arrives — a
    /// long `enumerate` stream reports progress this way.
    fn request_live(
        &self,
        reqs: &[serde_json::Value],
        on_frame: &mut dyn FnMut(&serde_json::Value),
    ) -> io::Result<Vec<serde_json::Value>> {
        let mut input = Vec::new();
        for r in reqs {
            serde_json::to_writer(&mut input, r)?;
            input.push(b'\n');
        }
        let mut pending: Vec<u8> = Vec::new();
        let mut frames = Vec::new();
        let mut parse_err = None;
        let mut take_lines = |pending: &mut Vec<u8>, all: bool| {
            let upto = if all {
                pending.len()
            } else {
                pending
                    .iter()
                    .rposition(|&b| b == b'\n')
                    .map(|i| i + 1)
                    .unwrap_or(0)
            };
            for line in pending[..upto]
                .split(|&b| b == b'\n')
                .filter(|l| !l.is_empty())
            {
                match serde_json::from_slice::<serde_json::Value>(line) {
                    Ok(v) => {
                        on_frame(&v);
                        frames.push(v);
                    }
                    Err(e) => {
                        parse_err = Some(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("agent sent a line that is not JSON: {e}"),
                        ))
                    }
                }
            }
            pending.drain(..upto);
        };
        let out = self
            .exec
            .exec_live(&[&self.agent, "agent"], Some(&input), &mut |chunk| {
                pending.extend_from_slice(chunk);
                take_lines(&mut pending, false);
            })?;
        // A last line without its terminator, when one ever arrives.
        take_lines(&mut pending, true);
        if out.code == 255 {
            return Err(ssh_failure(&out));
        }
        if let Some(e) = parse_err {
            return Err(e);
        }
        if out.code != 0 && frames.is_empty() {
            return Err(io::Error::other(format!(
                "agent exited {}: {}",
                out.code,
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(frames)
    }

    /// The `hello` handshake: a diskghost agent of this protocol.
    pub fn hello(&self) -> io::Result<Hello> {
        let f = self.request(&[serde_json::json!({"v": crate::agent::PROTOCOL, "op": "hello"})])?;
        let h = f.first().cloned().unwrap_or_default();
        if let Some(e) = agent_error(&h) {
            return Err(e);
        }
        if h["agent"] != "diskghost" || h["v"] != crate::agent::PROTOCOL || h["blake3"] != true {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "not a diskghost agent of protocol v{}: {h}",
                    crate::agent::PROTOCOL
                ),
            ));
        }
        let s = |k: &str| h[k].as_str().unwrap_or("").to_string();
        Ok(Hello {
            ver: s("ver"),
            os: s("os"),
            arch: s("arch"),
        })
    }

    /// Metadata/state of each absolute path, aligned with the input. A
    /// structured agent ENOENT is the only positive absence; every other
    /// error is unknown rather than evidence of absence.
    pub(crate) fn stat_paths(&self, paths: &[String]) -> io::Result<Vec<RemotePathEvidence>> {
        let reqs: Vec<serde_json::Value> = paths
            .chunks(AGENT_HASH_BATCH)
            .map(|c| serde_json::json!({"op": "stat", "paths": c}))
            .collect();
        let frames = self.request(&reqs)?;
        let mut by_path: std::collections::HashMap<String, RemotePathEvidence> =
            std::collections::HashMap::new();
        for fr in &frames {
            if let Some(e) = agent_error(fr) {
                return Err(e);
            }
            let s = &fr["s"];
            let Some(p) = s["p"].as_str() else {
                continue;
            };
            let Some(state) = agent_stat_evidence(s) else {
                continue;
            };
            by_path.insert(p.to_string(), state);
        }
        Ok(paths
            .iter()
            .map(|p| {
                by_path
                    .get(p.as_str())
                    .copied()
                    .unwrap_or(RemotePathEvidence::Unknown)
            })
            .collect())
    }

    /// `stat_fs` of `path` (relative paths: to the remote home).
    pub fn stat_fs(&self, path: &str) -> io::Result<AgentFs> {
        let f = self.request(&[serde_json::json!({"op": "stat_fs", "root": path})])?;
        let fr = f.first().cloned().unwrap_or_default();
        if let Some(e) = agent_error(&fr) {
            return Err(if e.kind() == io::ErrorKind::NotFound {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("remote folder {path:?} not found: {e}"),
                )
            } else {
                e
            });
        }
        let fs = &fr["fs"];
        let root = fs["root"]
            .as_str()
            .filter(|r| r.starts_with('/'))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("bad stat_fs frame: {fr}"),
                )
            })?
            .to_string();
        let fsid = fs["id"].as_str().filter(|id| {
            !id.is_empty()
                && id.bytes().all(|b| b.is_ascii_hexdigit())
                && id.bytes().any(|b| b != b'0')
        });
        let mount = fs["mount"].as_str().filter(|m| is_under(&root, m));
        Ok(AgentFs {
            root: RemoteRoot {
                fsid: fsid.map(str::to_string),
                fstype: None,
                mount: mount.map(str::to_string),
                mount_root: fs["mount_root"]
                    .as_str()
                    .filter(|r| canonical_encoded_namespace(r))
                    .map(str::to_string),
                inode_space: fs["inode_space"].as_i64().unwrap_or(0),
                root,
            },
            cow: fs["cow"] == true,
            rotational: fs["rotational"] == true,
        })
    }

    /// Every regular file under `root` (canonical), on its filesystem.
    pub fn enumerate(&self, root: &str) -> io::Result<Listing> {
        self.enumerate_live(root, &crate::Progress::default())
    }

    /// `enumerate` reporting `progress` per file frame as it arrives.
    pub fn enumerate_live(&self, root: &str, progress: &crate::Progress) -> io::Result<Listing> {
        let mut files = 0u64;
        let mut bytes = 0u64;
        let frames = self.request_live(
            &[serde_json::json!({"op": "enumerate", "root": root, "xdev": true})],
            &mut |fr| {
                if let Some(f) = fr.get("f") {
                    let valid = f["p"]
                        .as_str()
                        .is_some_and(|p| !p.is_empty() && !p.starts_with('/'));
                    if valid && f["m"].as_u64().is_some() && f["i"].as_u64().is_some() {
                        if let Some(size) = f["s"].as_u64() {
                            files += 1;
                            bytes += size;
                            progress.set_counts(files, bytes);
                        }
                    }
                }
            },
        )?;
        let mut l = Listing {
            mtimes_exact: true,
            ..Listing::default()
        };
        let mut ended = false;
        for fr in &frames {
            if let Some(e) = agent_error(fr) {
                return Err(e);
            }
            if let Some(f) = fr.get("f") {
                let (Some(p), Some(size), Some(mtime_ns), Some(ino)) = (
                    f["p"]
                        .as_str()
                        .filter(|p| !p.is_empty() && !p.starts_with('/')),
                    f["s"].as_u64(),
                    f["m"].as_u64(),
                    f["i"].as_u64(),
                ) else {
                    l.skipped += 1;
                    continue;
                };
                l.files.push(RemoteFile {
                    path: p.to_string(),
                    size,
                    mtime_ns,
                    dev: f["d"].as_u64().unwrap_or(0),
                    ino,
                    subvol: f["sv"].as_i64().unwrap_or(0),
                    subvol_uuid: agent_subvol_uuid(&f["su"]),
                });
            } else if let Some(skip) = fr.get("skip") {
                l.skipped += 1;
                if l.skip_paths.len() < 32 {
                    if let Some(p) = skip["p"].as_str() {
                        l.skip_paths.push(p.to_string());
                    }
                }
            } else if let Some(end) = fr.get("end") {
                ended = true;
                l.complete = end["complete"] == true;
            }
        }
        // A stream cut before its end frame lists only part of the tree.
        l.complete &= ended;
        Ok(l)
    }

    /// BLAKE3 of each of `paths` (absolute), hashed on the host: one digest
    /// per path, `None` when it could not be read.
    pub fn hash(&self, paths: &[String]) -> io::Result<Vec<Option<Vec<u8>>>> {
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        let reqs: Vec<serde_json::Value> = paths
            .chunks(AGENT_HASH_BATCH)
            .map(|c| serde_json::json!({"op": "hash", "paths": c, "sample": false}))
            .collect();
        let frames = self.request(&reqs)?;
        let mut by_path: std::collections::HashMap<&str, Vec<u8>> =
            std::collections::HashMap::new();
        for fr in &frames {
            if let Some(e) = agent_error(fr) {
                return Err(e);
            }
            let h = &fr["h"];
            if let (Some(p), Some(full)) = (h["p"].as_str(), h["full"].as_str()) {
                if let Some(d) = parse_digest(full.as_bytes(), HashAlgo::Blake3) {
                    by_path.insert(p, d);
                }
            }
        }
        Ok(paths
            .iter()
            .map(|p| by_path.get(p.as_str()).cloned())
            .collect())
    }
}

/// Paths per `hash` request (all requests of a run share one session).
pub const AGENT_HASH_BATCH: usize = 1000;

/// An `{"error":{..}}` frame as an error.
fn agent_error(frame: &serde_json::Value) -> Option<io::Error> {
    let e = frame.get("error")?;
    let code = e["code"].as_str().unwrap_or("error");
    let kind = match code {
        "not_found" => io::ErrorKind::NotFound,
        "version" => io::ErrorKind::Unsupported,
        _ => io::ErrorKind::Other,
    };
    Some(io::Error::new(
        kind,
        format!("agent: {code}: {}", e["msg"].as_str().unwrap_or("")),
    ))
}

/// What [`remote_listing`] found under one `ssh://` folder.
#[derive(Debug, Clone)]
pub struct RemoteListing {
    /// `ssh` or `adb`.
    pub scheme: String,
    /// The host as given (`host`, `user@host` or an adb serial).
    pub host: String,
    /// The folder's canonical absolute path on the host.
    pub root: String,
    pub listing: Listing,
    /// `agent` or `shell`: which tier listed it.
    pub transport: &'static str,
    /// Why the agent tier was not used, when it was wanted.
    pub agent_note: Option<String>,
    /// The remote filesystem's (total, free) bytes; `None`: the host was
    /// not asked (neither tier reports it today).
    pub disk: Option<(u64, u64)>,
    /// The scan was cancelled before the listing finished.
    pub cancelled: bool,
}

impl RemoteListing {
    /// `<scheme>://host//abs/root`: the tree's root — a URL that scans the
    /// same folder again and can never be mistaken for a local path.
    pub fn url(&self) -> String {
        format!("{}://{}/{}", self.scheme, self.host, self.root)
    }

    /// The listing as a browsable tree rooted at [`RemoteListing::url`].
    pub fn tree(&self) -> crate::ScanTree {
        let mut t = crate::ScanTree::from_remote(
            std::path::Path::new(&self.url()),
            &self.listing.files,
            self.listing.skipped,
            self.listing.complete,
            self.disk,
        );
        if self.cancelled {
            t.mark_cancelled();
        }
        t
    }
}

/// List every file under `url` (`ssh://host/path`) on the host itself —
/// the agent tier when it runs there, else the host's own tools — exactly
/// as `index add` does, without touching any index.
pub fn remote_listing(
    url: &str,
    mode: AgentMode,
    progress: &crate::Progress,
) -> io::Result<RemoteListing> {
    let bin = match mode {
        AgentMode::Auto => AgentBinary::current(),
        AgentMode::Never => None,
    };
    remote_listing_using(url, mode, bin.as_ref(), progress)
}

/// [`remote_listing`] offering `bin` as the agent (`None`: the shell tier,
/// with a note saying why).
pub fn remote_listing_using(
    url: &str,
    mode: AgentMode,
    bin: Option<&AgentBinary>,
    progress: &crate::Progress,
) -> io::Result<RemoteListing> {
    let x = RealExec::for_url(url)?;
    remote_listing_with(url, &x, mode, bin, progress)
}

/// [`remote_listing`] running its commands through `x`.
pub(crate) fn remote_listing_with(
    url: &str,
    x: &dyn RemoteExec,
    mode: AgentMode,
    bin: Option<&AgentBinary>,
    progress: &crate::Progress,
) -> io::Result<RemoteListing> {
    use std::sync::atomic::Ordering;
    let opened = open_remote(url, x, mode, bin)?;
    // One `find` (or one agent stream) lists everything: cancelling can
    // only stop the scan before it starts.
    let cancelled = progress.cancelled();
    let listing = if cancelled {
        Listing::default()
    } else {
        opened.enumerate(progress)?
    };
    progress
        .files
        .store(listing.files.len() as u64, Ordering::Relaxed);
    progress.bytes.store(
        listing.files.iter().map(|f| f.size).sum(),
        Ordering::Relaxed,
    );
    Ok(RemoteListing {
        scheme: opened.scheme.clone(),
        host: opened.host.clone(),
        root: opened.rr.root.clone(),
        listing,
        transport: opened.transport(),
        agent_note: opened.agent_note.clone(),
        // Neither `resolve_root` nor the agent's `stat_fs` reports space.
        disk: None,
        cancelled,
    })
}

/// Which tier lists and hashes a remote folder.
pub(crate) enum Tier<'a> {
    /// Our own agent on the host.
    Agent(AgentExec<'a>),
    /// The host's own `find` / `stat` / hash tools.
    Shell(Capabilities),
}

/// A remote folder ready to list: host probed, tier chosen, root resolved.
pub(crate) struct Opened<'a> {
    /// `ssh` or `adb`.
    pub(crate) scheme: String,
    pub(crate) host: String,
    x: &'a dyn RemoteExec,
    tier: Tier<'a>,
    pub(crate) rr: RemoteRoot,
    /// Whether the filesystem is copy-on-write, when known.
    pub(crate) cow: Option<bool>,
    /// Why the agent tier was not used, when it was wanted.
    pub(crate) agent_note: Option<String>,
}

/// What live statfs evidence proves about an inner filesystem-identity
/// boundary. `Unknown` is deliberately distinct from `NoInner`: absence of
/// proof must never be treated as proof of absence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum IdentityBoundary {
    /// The scan target and its mountpoint have the same filesystem identity.
    NoInner,
    /// The innermost identity boundary containing the scan target, strictly
    /// inside the visible mountpoint.
    Inner(String),
    /// The transport could not prove the boundary either way.
    Unknown,
}

impl Opened<'_> {
    /// `agent` or `shell`.
    pub(crate) fn transport(&self) -> &'static str {
        match self.tier {
            Tier::Agent(_) => "agent",
            Tier::Shell(_) => "shell",
        }
    }

    /// The digest [`Opened::hash`] makes.
    pub(crate) fn algo(&self) -> HashAlgo {
        match &self.tier {
            Tier::Agent(_) => HashAlgo::Blake3,
            Tier::Shell(c) => c.hash,
        }
    }

    /// The filesystem id the active transport measures at `path`.
    fn identity_at(&self, path: &str) -> io::Result<Option<String>> {
        match &self.tier {
            Tier::Agent(a) => Ok(a.stat_fs(path)?.root.fsid),
            Tier::Shell(c) => Ok(resolve_root(self.x, c, path)?.fsid),
        }
    }

    /// The innermost filesystem-identity boundary containing the scan root,
    /// when it is strictly inside the visible mountpoint. btrfs gives an
    /// unmounted subvolume its own statfs id and device number; the released
    /// GNU-stat shell scanner mistook that boundary for the mountpoint and
    /// wrote rows relative to it. A same-id remount has no such boundary and
    /// its mountpoint-relative rows must never be rewritten.
    pub(crate) fn identity_boundary(&self) -> io::Result<IdentityBoundary> {
        let Some(target_id) = self.rr.fsid.as_deref() else {
            return Ok(IdentityBoundary::Unknown);
        };
        let Some(mount) = self.rr.mount.as_deref() else {
            return Ok(IdentityBoundary::Unknown);
        };
        if !is_under(&self.rr.root, mount) {
            return Ok(IdentityBoundary::Unknown);
        }
        // Most scan targets are in the same identity as their mountpoint:
        // one stat proves that there is no inner boundary and avoids walking
        // every component of a deep scan target.
        let Some(mount_id) = self.identity_at(mount)? else {
            return Ok(IdentityBoundary::Unknown);
        };
        if mount_id == target_id {
            return Ok(IdentityBoundary::NoInner);
        }
        let mut boundary = self.rr.root.clone();
        let mut cur = self.rr.root.clone();
        while cur != mount {
            let Some(parent) = parent_remote_path(&cur) else {
                break;
            };
            if !is_under(&parent, mount) {
                break;
            }
            let Some(parent_id) = self.identity_at(&parent)? else {
                // Without proof that the parent is another identity there is
                // no safe coordinate rewrite.
                return Ok(IdentityBoundary::Unknown);
            };
            if parent_id == target_id {
                boundary = parent.clone();
                cur = parent;
            } else {
                break;
            }
        }
        if boundary == mount {
            // The target and mount identities already disagreed above, so
            // reaching the mount as the boundary means the filesystem changed
            // while it was being measured. That is no coordinate proof.
            Ok(IdentityBoundary::Unknown)
        } else {
            Ok(IdentityBoundary::Inner(boundary))
        }
    }

    /// Metadata/state of absolute paths, aligned with the input. Only the
    /// agent's structured ENOENT is positive absence; unknown is never proof
    /// of absence.
    pub(crate) fn stat_paths(&self, paths: &[String]) -> io::Result<Vec<RemotePathEvidence>> {
        match &self.tier {
            Tier::Agent(a) => a.stat_paths(paths),
            Tier::Shell(c) => stat_remote_paths(self.x, c, paths),
        }
    }

    /// Every regular file under the root, on its filesystem, reporting
    /// `progress` as the listing arrives.
    pub(crate) fn enumerate(&self, progress: &crate::Progress) -> io::Result<Listing> {
        match &self.tier {
            Tier::Agent(a) => a.enumerate_live(&self.rr.root, progress),
            Tier::Shell(c) => {
                let mut listing = enum_remote_live(self.x, c, &self.rr.root, progress)?;
                fill_inode_spaces(
                    self.x,
                    &self.rr.root,
                    self.rr.inode_space,
                    &mut listing.files,
                )?;
                Ok(listing)
            }
        }
    }

    /// Digest of each of `abs` (absolute paths), made on the host.
    /// Only the shell tier reports completed batches.
    pub(crate) fn hash(
        &self,
        abs: &[String],
        batch_done: impl FnMut(usize),
    ) -> io::Result<Vec<Option<Vec<u8>>>> {
        match &self.tier {
            Tier::Agent(a) => a.hash(abs),
            Tier::Shell(c) => hash_remote_with(self.x, c, abs, batch_done),
        }
    }
}

/// Probe the host of `url`, pick the tier (the agent when `mode` allows and
/// it runs there, else the shell tools) and resolve the folder. Read-only
/// apart from the agent upload into `~/.cache/diskghost/`.
pub(crate) fn open_remote<'a>(
    url: &str,
    x: &'a dyn RemoteExec,
    mode: AgentMode,
    bin: Option<&AgentBinary>,
) -> io::Result<Opened<'a>> {
    let (scheme, host, path) =
        parse_remote_url(url).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let (info, caps) = probe_host(x).map_err(|e| {
        if e.kind() == io::ErrorKind::PermissionDenied {
            shell_unavailable(&host, &e.to_string())
        } else {
            e
        }
    })?;
    // The top tier on ssh: our own agent on the host, when it runs there.
    // adb devices cannot run the Linux x86_64 agent, so adb deliberately uses
    // the device shell tier and nothing is uploaded.
    let (agent_path, agent_note) = if scheme == "adb" {
        (
            None,
            Some("adb uses the device shell tier; no agent is uploaded".into()),
        )
    } else {
        match (mode, bin) {
            (AgentMode::Never, _) => (None, None),
            (AgentMode::Auto, None) => (
                None,
                Some("this build cannot serve as an agent (only a Linux x86_64 build can)".into()),
            ),
            (AgentMode::Auto, Some(b)) => match ensure_agent_why(x, &info, b) {
                Ok(p) => (Some(p), None),
                Err(why) => (None, Some(why)),
            },
        }
    };
    // Without the agent, the host's own tools (and without those nothing:
    // the probe's "unusable" error).
    let tier = match agent_path.as_deref().and_then(std::path::Path::to_str) {
        Some(p) => Tier::Agent(AgentExec {
            exec: x,
            agent: p.to_string(),
        }),
        None => Tier::Shell(caps?),
    };
    let (rr, cow) = match &tier {
        Tier::Agent(a) => {
            let fs = a.stat_fs(&path)?;
            (fs.root, Some(fs.cow))
        }
        Tier::Shell(caps) => {
            let rr = resolve_root(x, caps, &path)?;
            let cow = rr.fstype.as_deref().map(|t| {
                matches!(
                    t,
                    "btrfs" | "zfs" | "xfs" | "bcachefs" | "overlayfs" | "overlay"
                )
            });
            (rr, cow)
        }
    };
    Ok(Opened {
        scheme,
        host,
        x,
        tier,
        rr,
        cow,
        agent_note,
    })
}

/// The folder `url` (`ssh://host/path`) as a browsable tree, listed on the
/// host (see [`remote_listing`]).
pub fn remote_tree(
    url: &str,
    mode: AgentMode,
    progress: &crate::Progress,
) -> io::Result<crate::ScanTree> {
    remote_listing(url, mode, progress).map(|l| l.tree())
}
