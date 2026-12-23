//! The `Cases` port over a directory of benchmark cases (ADR-100, D5).
//!
//! A case set is a directory, its root; every case is a directory in it
//! named by its id, which holds:
//!
//! - `case.toml`: the description (`case_file`), written by its author
//!   and never by this crate;
//! - `ticket.md`: the ticket's body;
//! - `oracle/<[oracle] file>`: the oracle's bytes;
//! - `fix.diff` for a real case or `injection.diff` for an injected one,
//!   never both;
//! - `<[replica] file>`: the replica configuration;
//! - `built.toml`: the build record (`built_file`), written only by
//!   [`Cases::write_built`].
//! - `probes/<SHA-256 of the model>.toml`: the probe records
//!   (`probe_file`), written only by [`Cases::write_probe`] and outside
//!   the stamp (ADR-115, D3).
//!
//! The format is `docs/cases.md`. Every file is opened beneath the case's
//! directory with `openat2` (`boneli_sys::fs::open_beneath`), so no name
//! leaves it or passes a symbolic link or a mount point, and is read only
//! when `fstat` shows a regular file, at most its cap plus one byte. The
//! source stamp is SHA-256 over the five source files (`stamp`).
#![doc(test(attr(forbid(unsafe_code))))]

mod built_file;
mod case_file;
mod probe_file;
#[cfg(test)]
mod tests;

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use boneli_app::{
    Case, CaseSource, Cases, CasesError, ImageOrigin, ReplicaConfig, SourceStamp, change_problem,
    check_probe_record,
};
use boneli_domain::{CaseId, Hidden, MAX_BODY, Probe};
use boneli_https::{Sha256, fill_random};
use boneli_sys::fs::{Met, Open, open_beneath, read_dir};

pub use built_file::MAX_BUILT_TOML;
pub use case_file::MAX_CASE_TOML;
pub use probe_file::{MAX_PROBE_RECORDS, MAX_PROBE_TOML, PROBE_DIR};

use case_file::Refusal;

/// The most entries the root lists, hidden ones included: more is refused
/// before any case is read, so `ids` never holds more than this many names
/// (ADR-100, D5).
pub const MAX_ENTRIES: usize = 10_000;

/// The longest oracle, a chosen bound on what the leakage scan's L8
/// compares with: every line of the oracle is a canary line, and L8's
/// cost grows with their summed length (ADR-100, D4). 42,000 is the same
/// number as the patch policy's bound on the bytes a fix changes
/// (ADR-013), so an oracle costs L8 no more than a fix the policy admits.
/// `BuildCase` holds the fix and the oracle together to that policy
/// (ADR-100, D6), so an oracle at the cap leaves no room for the fix; an
/// upstream test file is trimmed by the case's author to the tests the
/// case needs.
pub const MAX_ORACLE: usize = 42_000;

/// The longest `fix.diff` or `injection.diff`: the patch policy's 42,000
/// changed bytes, plus 25 file headers of at most 400 bytes and the
/// context of at most 1,000 changed lines (3 lines on either side) at
/// 160 bytes each, 1,012,000 bytes in all, rounded up to 1 MiB.
pub const MAX_CHANGE: usize = 1_048_576;

/// The longest replica configuration: the replica format's own cap
/// (`boneli-replica-toml`, `MAX_CONFIG_BYTES`, 256 KiB).
pub const MAX_REPLICA: usize = 262_144;

/// The prefix of the stamp's hash input, so a stamp of another format
/// version never equals one of this.
const STAMP_PREFIX: &[u8] = b"boneli-case-stamp-1\0";

/// The prefix of the temporary name `write_built` writes a record under
/// before it links it to `built.toml`; it starts with `.`, so no case file
/// is ever named so. The rest of the name is 16 random bytes in hex.
const TEMP_PREFIX: &str = ".built.toml.tmp-";

/// The prefix of the temporary name `write_probe` writes a record under in
/// `probes/` before it links it to the record's name; it starts with
/// `.`, which a read skips, and the rest is 16 random bytes in hex.
const PROBE_TEMP_PREFIX: &str = ".probe.toml.tmp-";

/// How many temporary names one `write_built` tries before it gives up.
/// A name is 128 random bits, so a name already taken is a leftover only
/// by chance, which never happens twice in a row; four names make an
/// error from a taken name a sign that the random source repeats itself
/// (ADR-100, D5).
pub const TEMP_TRIES: usize = 4;

/// The most bytes of an author's name (an unknown key, a root entry that
/// is no case id) an error shows, the playbook loader's bound for an
/// unknown key (ADR-099, D7): a longer name is shown by its first 16
/// bytes and its length.
pub const MAX_SHOWN_BYTES: usize = 16;

/// An author's name as an error shows it: as it is when it is at most
/// [`MAX_SHOWN_BYTES`] bytes of ASCII letters, digits, `-` and `_`; else
/// in quotes with every byte that is no printable ASCII, both quote
/// marks (`"` and `'`) and a backslash escaped (`\n`, `\x1b`, `\xc3`), cut to its first
/// [`MAX_SHOWN_BYTES`] bytes and followed by its length when longer. So
/// no name an error carries holds a line break, an escape sequence or
/// more than 16 of its bytes (ADR-100, D5).
pub(crate) fn shown(name: &[u8]) -> String {
    let cut = &name[..name.len().min(MAX_SHOWN_BYTES)];
    let bare = !name.is_empty()
        && cut.len() == name.len()
        && name
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    if bare {
        String::from_utf8_lossy(name).into_owned()
    } else if cut.len() == name.len() {
        format!("\"{}\"", cut.escape_ascii())
    } else {
        format!("\"{}\"... ({} bytes)", cut.escape_ascii(), name.len())
    }
}

/// A case set on the file system.
pub struct TomlCases {
    root: OwnedFd,
}

fn storage(case: &str, key: &str, detail: impl Into<String>) -> CasesError {
    CasesError::Storage {
        case: String::from(case),
        key: String::from(key),
        detail: detail.into(),
    }
}

fn invalid(case: &str, key: &str, detail: impl Into<String>) -> CasesError {
    CasesError::Invalid {
        case: String::from(case),
        key: String::from(key),
        detail: detail.into(),
    }
}

fn refused(case: &str, r: Refusal) -> CasesError {
    CasesError::Invalid {
        case: String::from(case),
        key: r.key,
        detail: r.detail,
    }
}

/// What an I/O error is, without a path: the kind only.
fn io_detail(e: &std::io::Error) -> String {
    format!("{:?}", e.kind())
}

fn root_rule(detail: &str) -> CasesError {
    storage("", "root", detail)
}

impl TomlCases {
    /// Opens the case set at `root`, in this order:
    ///
    /// - `root` is absolute, without a `.` or `..` component;
    /// - it exists and is no symbolic link;
    /// - resolved, it and every ancestor pass the store roots' ancestor
    ///   rule (`boneli_private_dir::check_ancestor_dirs`, ADR-021 D2): a
    ///   directory owned by root or the caller, not writable by its group
    ///   or others unless sticky;
    /// - the root is owned by the caller, with no group or other
    ///   permission bit;
    /// - the directory opened is the one checked (device and inode).
    ///
    /// Every refusal is [`CasesError::Storage`] with the key `root`. A
    /// missing root is refused, never created.
    pub fn open(root: &Path) -> Result<TomlCases, CasesError> {
        let dots = root
            .as_os_str()
            .as_encoded_bytes()
            .split(|b| *b == b'/')
            .any(|c| c == b"." || c == b"..");
        if !root.is_absolute() || dots {
            return Err(root_rule(
                "must be absolute, without a `.` or `..` component",
            ));
        }
        let meta = std::fs::symlink_metadata(root).map_err(|e| match e.kind() {
            ErrorKind::NotFound => root_rule("missing"),
            _ => storage("", "root", io_detail(&e)),
        })?;
        if meta.file_type().is_symlink() {
            return Err(root_rule("is a symbolic link"));
        }
        let resolved = root
            .canonicalize()
            .map_err(|e| storage("", "root", io_detail(&e)))?;
        boneli_private_dir::check_ancestor_dirs(&resolved).map_err(|e| match e {
            boneli_private_dir::Error::Rule { reason, .. } => root_rule(reason),
            boneli_private_dir::Error::Io { source, .. } => storage("", "root", io_detail(&source)),
        })?;
        let meta = std::fs::metadata(&resolved).map_err(|e| storage("", "root", io_detail(&e)))?;
        let me = std::fs::metadata("/proc/self")
            .map_err(|e| storage("", "root", io_detail(&e)))?
            .uid();
        if meta.uid() != me {
            return Err(root_rule("must be owned by the caller"));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(root_rule("must have no group or other permission bits"));
        }
        #[cfg(test)]
        tests::seam::between_checks(&resolved);
        let dir = File::open(&resolved).map_err(|e| storage("", "root", io_detail(&e)))?;
        let opened = dir
            .metadata()
            .map_err(|e| storage("", "root", io_detail(&e)))?;
        if !opened.is_dir() || opened.dev() != meta.dev() || opened.ino() != meta.ino() {
            return Err(root_rule("changed while it was checked"));
        }
        Ok(TomlCases {
            root: OwnedFd::from(dir),
        })
    }

    /// Opens the directory of the case `id`.
    fn case_dir(&self, id: &CaseId) -> Result<OwnedFd, CasesError> {
        let name = id.as_str();
        open_beneath(self.root.as_fd(), name.as_bytes(), Open::Directory).map_err(
            |e| match Met::of(&e) {
                Met::Nothing => CasesError::UnknownId(id.clone()),
                Met::NotADirectory | Met::Symlink => invalid(name, "directory", "not a directory"),
                Met::MountPoint => invalid(name, "directory", "crosses a mount point"),
                Met::Denied | Met::Other => storage(name, "directory", e.to_string()),
            },
        )
    }

    /// Reads the case in `dir`, stored as `name`, in this order:
    /// `case.toml` ([`case_file::decode`]), `ticket.md`, the rules
    /// ([`boneli_app::CaseText::assemble_as`]), the change files, the
    /// oracle, the replica configuration, then `built.toml`.
    fn read_in(&self, dir: BorrowedFd<'_>, name: &str) -> Result<Case, CasesError> {
        let mut hash = Sha256::new();
        hash.update(STAMP_PREFIX);
        let mut stamped = |path: &str, bytes: &[u8]| {
            hash.update(path.as_bytes());
            hash.update(&[0]);
            hash.update(&(bytes.len() as u64).to_le_bytes());
            hash.update(bytes);
        };
        let case_toml = read_file(dir, name, "case.toml", "case.toml", MAX_CASE_TOML)?
            .ok_or_else(|| invalid(name, "case.toml", "missing"))?;
        let file = case_file::decode(&case_toml).map_err(|r| refused(name, r))?;
        let ticket = read_file(dir, name, "ticket.md", "ticket.md", MAX_BODY)?
            .ok_or_else(|| invalid(name, "ticket.md", "missing"))?;
        let mut text = file.text;
        text.body = String::from_utf8(ticket.clone())
            .map_err(|_| invalid(name, "ticket.md", "not UTF-8"))?;
        let parts = text
            .assemble_as(name)
            .map_err(|p| invalid(name, &p.key, p.detail))?;
        let fix_there = present(dir, name, "fix.diff")?;
        let injection_there = present(dir, name, "injection.diff")?;
        if let Some(p) = change_problem(parts.hidden.kind(), fix_there, injection_there) {
            return Err(invalid(name, &p.key, p.detail));
        }
        let change_name = if fix_there {
            "fix.diff"
        } else {
            "injection.diff"
        };
        let change = read_file(dir, name, change_name, change_name, MAX_CHANGE)?
            .ok_or_else(|| invalid(name, change_name, "missing"))?;
        let oracle_path = format!("oracle/{}", file.oracle_file);
        let oracle = read_file(dir, name, &oracle_path, "oracle.file", MAX_ORACLE)?
            .ok_or_else(|| invalid(name, "oracle.file", "missing"))?;
        let replica = read_file(dir, name, &file.replica_file, "replica.file", MAX_REPLICA)?
            .ok_or_else(|| invalid(name, "replica.file", "missing"))?;
        stamped("case.toml", &case_toml);
        stamped("ticket.md", &ticket);
        stamped(&oracle_path, &oracle);
        stamped(change_name, &change);
        stamped(&file.replica_file, &replica);
        let stamp = format!("sha256:{}", hex(&hash.finish()));
        let built = match read_file(dir, name, "built.toml", "built.toml", MAX_BUILT_TOML)? {
            None => None,
            Some(bytes) => {
                let record = built_file::decode(&bytes).map_err(|r| refused(name, r))?;
                if record.source != stamp {
                    return Err(CasesError::Stale(parts.visible.id().clone()));
                }
                Some(record.built)
            }
        };
        let probes = read_probes(dir, name, &parts.hidden, parts.upstream.as_deref())?;
        let (fix, injection) = if fix_there {
            (Some(change), None)
        } else {
            (None, Some(change))
        };
        Ok(Case {
            visible: parts.visible,
            hidden: parts.hidden,
            source: CaseSource {
                repo: parts.repo,
                upstream: parts.upstream,
                commit: parts.commit,
                fix,
                injection,
                oracle,
                replica: ReplicaConfig {
                    bytes: replica,
                    origin: ImageOrigin::Operator,
                },
            },
            stamp: SourceStamp::new(stamp.into_bytes()),
            built,
            probes,
        })
    }
}

/// The records `write_probe` wrote for the case in `dir`, stored as
/// `case` (ADR-115, D3), in file-name order: none when `probes/` is
/// absent; refused, naming `probes`, when it is no directory, a symbolic
/// link or across a mount, lists more than [`MAX_ENTRIES`] names, holds a
/// name that is neither `.`-prefixed (a temporary name, skipped) nor a
/// record's, or more than [`MAX_PROBE_RECORDS`] records. Each record is
/// read as every case file is ([`read_file`]), decoded
/// ([`probe_file::decode`]), its name must be the SHA-256 of its model
/// (`probes.model`), and it is judged again against `hidden` and the
/// case's `upstream` ([`check_probe_record`]).
fn read_probes(
    dir: BorrowedFd<'_>,
    case: &str,
    hidden: &Hidden,
    upstream: Option<&str>,
) -> Result<Vec<Probe>, CasesError> {
    let probes = match open_beneath(dir, PROBE_DIR.as_bytes(), Open::Directory) {
        Ok(fd) => fd,
        Err(e) => match Met::of(&e) {
            Met::Nothing => return Ok(Vec::new()),
            Met::Symlink => return Err(invalid(case, PROBE_DIR, "a symbolic link")),
            Met::NotADirectory => return Err(invalid(case, PROBE_DIR, "not a directory")),
            Met::MountPoint => return Err(invalid(case, PROBE_DIR, "crosses a mount point")),
            Met::Denied | Met::Other => return Err(storage(case, PROBE_DIR, e.to_string())),
        },
    };
    let mut names = read_dir(probes.as_fd(), MAX_ENTRIES).map_err(|e| match e {
        boneli_sys::Error::TooManyEntries { .. } => {
            invalid(case, PROBE_DIR, "more than 10,000 entries")
        }
        e => storage(case, PROBE_DIR, e.to_string()),
    })?;
    names.sort();
    let mut records = Vec::new();
    for raw in names {
        if raw.first() == Some(&b'.') {
            continue;
        }
        if !probe_file::record_form(&raw) {
            return Err(invalid(
                case,
                PROBE_DIR,
                format!(
                    "{} is no record's name (64 lowercase hex digits and .toml)",
                    shown(&raw)
                ),
            ));
        }
        if records.len() == MAX_PROBE_RECORDS {
            return Err(invalid(case, PROBE_DIR, "more than 64 records"));
        }
        // The form above is ASCII.
        let file = String::from_utf8_lossy(&raw).into_owned();
        let path = format!("{PROBE_DIR}/{file}");
        let Some(bytes) = read_file(dir, case, &path, PROBE_DIR, MAX_PROBE_TOML)? else {
            // Removed since the listing: the operator's, as removing it
            // before the read would be.
            continue;
        };
        let probe = probe_file::decode(&bytes).map_err(|r| refused(case, r))?;
        if probe_file::file_name(probe.model()) != file {
            return Err(invalid(
                case,
                "probes.model",
                "not the model whose SHA-256 names the file",
            ));
        }
        check_probe_record(hidden, upstream, &probe)
            .map_err(|p| invalid(case, &p.key, p.detail))?;
        records.push(probe);
    }
    Ok(records)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Whether anything, of any type, is at `path` in `dir`.
fn present(dir: BorrowedFd<'_>, case: &str, path: &str) -> Result<bool, CasesError> {
    match open_beneath(dir, path.as_bytes(), Open::Path) {
        Ok(_) => Ok(true),
        Err(e) if Met::of(&e) == Met::Nothing => Ok(false),
        Err(e) => Err(storage(case, path, e.to_string())),
    }
}

/// The bytes of the regular file at `path` in `dir`, or `None` when
/// nothing is there; refused, naming `key`, when it is longer than `cap`,
/// when a component is a symbolic link, a mount point or no directory, or
/// when it is anything but a regular file. The node is first opened as
/// itself (`O_PATH`) and checked, so a FIFO or a device is never opened,
/// then opened for reading and checked to be the same regular file.
fn read_file(
    dir: BorrowedFd<'_>,
    case: &str,
    path: &str,
    key: &str,
    cap: usize,
) -> Result<Option<Vec<u8>>, CasesError> {
    let met = |e: boneli_sys::Error| match Met::of(&e) {
        Met::Symlink => invalid(case, key, "a symbolic link"),
        Met::MountPoint => invalid(case, key, "crosses a mount point"),
        Met::NotADirectory => invalid(case, key, "a component is not a directory"),
        Met::Nothing | Met::Denied | Met::Other => storage(case, key, e.to_string()),
    };
    let node = match open_beneath(dir, path.as_bytes(), Open::Path) {
        Ok(node) => node,
        Err(e) if Met::of(&e) == Met::Nothing => return Ok(None),
        Err(e) => return Err(met(e)),
    };
    let first = File::from(node)
        .metadata()
        .map_err(|e| storage(case, key, io_detail(&e)))?;
    if !first.file_type().is_file() {
        return Err(invalid(case, key, "not a regular file"));
    }
    #[cfg(test)]
    tests::seam::between_checks(Path::new(path));
    let file = File::from(open_beneath(dir, path.as_bytes(), Open::Read).map_err(met)?);
    let meta = file
        .metadata()
        .map_err(|e| storage(case, key, io_detail(&e)))?;
    if !meta.file_type().is_file() || meta.dev() != first.dev() || meta.ino() != first.ino() {
        return Err(invalid(case, key, "replaced while it was read"));
    }
    let mut bytes = Vec::new();
    file.take(cap as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| storage(case, key, io_detail(&e)))?;
    if bytes.len() > cap {
        return Err(invalid(
            case,
            key,
            format!("longer than {} bytes", group(cap)),
        ));
    }
    Ok(Some(bytes))
}

/// `n` with a comma between groups of three digits.
fn group(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// A temporary name for `write_built` or `write_probe`: `prefix` and 16
/// random bytes in hex.
fn temp_name(prefix: &str) -> Option<String> {
    #[cfg(test)]
    if let Some(forced) = tests::seam::temp_name() {
        return forced;
    }
    let mut bytes = [0u8; 16];
    fill_random(&mut bytes).ok()?;
    Some(format!("{prefix}{}", hex(&bytes)))
}

/// Creates a new temporary file in `dir` for case `case`: only where no
/// name exists (`O_CREAT | O_EXCL`, so an existing name, a symbolic link
/// included, is never opened), mode 0600. A taken name is left as it is
/// and the next tried, [`TEMP_TRIES`] names in all.
fn create_temp(
    dir: BorrowedFd<'_>,
    case: &str,
    prefix: &str,
    key: &str,
) -> Result<(PathBuf, File), CasesError> {
    for _ in 0..TEMP_TRIES {
        let temp = temp_name(prefix)
            .ok_or_else(|| storage(case, key, "no random bytes for a temporary name"))?;
        let path = in_dir(dir, &temp);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(storage(case, key, io_detail(&e))),
        }
    }
    Err(storage(
        case,
        key,
        format!("all {TEMP_TRIES} temporary names tried were taken"),
    ))
}

/// The path of `name` in the directory `dir` through `/proc/self/fd`, for
/// the calls std has only by path: the directory is the one opened, not
/// one found by name again.
fn in_dir(dir: BorrowedFd<'_>, name: &str) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}/{name}", dir.as_raw_fd()))
}

impl Cases for TomlCases {
    /// The root's entries whose names do not start with `.` (a `.git` of a
    /// checkout, a hidden file), each of which must be a case id naming a
    /// directory; at most [`MAX_ENTRIES`] entries in all.
    fn ids(&self) -> Result<Vec<CaseId>, CasesError> {
        let names = read_dir(self.root.as_fd(), MAX_ENTRIES).map_err(|e| match e {
            boneli_sys::Error::TooManyEntries { .. } => {
                invalid("", "root", "more than 10,000 entries")
            }
            e => storage("", "root", e.to_string()),
        })?;
        let mut ids = Vec::new();
        for raw in names {
            if raw.first() == Some(&b'.') {
                continue;
            }
            // A name that is no case id is shown escaped and cut; a case id
            // ([a-z0-9-], at most 64 bytes) is shown whole.
            let id = std::str::from_utf8(&raw)
                .ok()
                .and_then(|name| CaseId::parse(name).ok())
                .ok_or_else(|| invalid(&shown(&raw), "directory", "not a case id"))?;
            let shown = id.as_str();
            let node =
                open_beneath(self.root.as_fd(), &raw, Open::Path).map_err(|e| {
                    match Met::of(&e) {
                        Met::MountPoint => invalid(shown, "directory", "crosses a mount point"),
                        _ => storage(shown, "directory", e.to_string()),
                    }
                })?;
            let meta = File::from(node)
                .metadata()
                .map_err(|e| storage(shown, "directory", io_detail(&e)))?;
            if !meta.is_dir() {
                return Err(invalid(shown, "directory", "not a directory"));
            }
            ids.push(id);
        }
        ids.sort();
        Ok(ids)
    }

    fn read(&self, id: &CaseId) -> Result<Case, CasesError> {
        let dir = self.case_dir(id)?;
        self.read_in(dir.as_fd(), id.as_str())
    }

    /// Writes `built.toml` create-only: the record goes to a temporary
    /// file in the case's directory under a random name starting with `.`
    /// (which no read opens), created only where no name exists, synced,
    /// then linked to `built.toml`, which fails when that name exists, so
    /// of two writers exactly one links. A taken temporary name is left as
    /// it is and another tried, at most [`TEMP_TRIES`] in all. The
    /// temporary name this call created is removed on every path; a failed
    /// removal is an error only after this call linked. Only a call whose
    /// link and removal succeeded syncs the directory: one that gets
    /// [`CasesError::AlreadyBuilt`] or whose write, sync, link or removal
    /// fails returns before it. A crash before that sync leaves no
    /// `built.toml` or a whole one (synced before the link), and may bring
    /// a removed temporary name back, which no read opens.
    fn write_built(
        &self,
        id: &CaseId,
        stamp: &SourceStamp,
        built: &boneli_app::Built,
    ) -> Result<(), CasesError> {
        let name = id.as_str();
        let dir = self.case_dir(id)?;
        let case = self.read_in(dir.as_fd(), name)?;
        if case.built.is_some() {
            return Err(CasesError::AlreadyBuilt(id.clone()));
        }
        if case.stamp != *stamp {
            return Err(CasesError::Stale(id.clone()));
        }
        let source = String::from_utf8_lossy(case.stamp.as_bytes()).into_owned();
        let record = built_file::render(&source, built);
        let (temp, mut file) = create_temp(dir.as_fd(), name, TEMP_PREFIX, "built.toml")?;
        let written = file
            .write_all(record.as_bytes())
            .and_then(|()| file.sync_all());
        drop(file);
        if let Err(e) = written {
            // The name is this call's: `create_temp` made it.
            let _ = std::fs::remove_file(&temp);
            return Err(storage(name, "built.toml", io_detail(&e)));
        }
        let linked = std::fs::hard_link(&temp, in_dir(dir.as_fd(), "built.toml"));
        let removed = std::fs::remove_file(&temp);
        match linked {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                return Err(CasesError::AlreadyBuilt(id.clone()));
            }
            Err(e) => return Err(storage(name, "built.toml", io_detail(&e))),
        }
        removed.map_err(|e| storage(name, "built.toml", io_detail(&e)))?;
        File::from(dir)
            .sync_all()
            .map_err(|e| storage(name, "built.toml", io_detail(&e)))
    }

    /// Writes `probes/<SHA-256 of the model>.toml`, as `write_built`
    /// writes `built.toml`: after the port's checks in their order,
    /// `probes/` is made at mode 0700 where it is absent (never through a
    /// link: an existing name is opened beneath the case's directory,
    /// which refuses a link and a mount), the record goes to a temporary
    /// name starting with `.` in it (which no read opens) and is synced.
    /// A miss is then linked to the record's name, which fails when that
    /// name exists, so a miss never replaces a record; a hit is renamed
    /// over the name, so it replaces a miss a racing writer linked after
    /// the check, and the record kept is a hit whenever a writer wrote
    /// one. The temporary name is removed on every path. A call that
    /// wrote the record syncs `probes/`, and the case's directory when it
    /// made `probes/`. Nothing of the case's sources or `built.toml` is
    /// touched, so the stamp stays (ADR-115, D3).
    fn write_probe(
        &self,
        id: &CaseId,
        stamp: &SourceStamp,
        probe: &Probe,
    ) -> Result<(), CasesError> {
        let name = id.as_str();
        let dir = self.case_dir(id)?;
        let case = self.read_in(dir.as_fd(), name)?;
        if case.built.is_none() {
            return Err(CasesError::NotBuilt(id.clone()));
        }
        if case.stamp != *stamp {
            return Err(CasesError::Stale(id.clone()));
        }
        // A hit replaces a miss of its model; anything else is refused.
        if case
            .probes
            .iter()
            .any(|p| p.model() == probe.model() && (p.hit() || !probe.hit()))
        {
            return Err(CasesError::AlreadyProbed(id.clone()));
        }
        check_probe_record(&case.hidden, case.source.upstream.as_deref(), probe)
            .map_err(|p| invalid(name, &p.key, p.detail))?;
        let made = match std::fs::DirBuilder::new()
            .mode(0o700)
            .create(in_dir(dir.as_fd(), PROBE_DIR))
        {
            Ok(()) => true,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => false,
            Err(e) => return Err(storage(name, PROBE_DIR, io_detail(&e))),
        };
        let probes =
            open_beneath(dir.as_fd(), PROBE_DIR.as_bytes(), Open::Directory).map_err(|e| {
                match Met::of(&e) {
                    Met::Symlink => invalid(name, PROBE_DIR, "a symbolic link"),
                    Met::NotADirectory => invalid(name, PROBE_DIR, "not a directory"),
                    Met::MountPoint => invalid(name, PROBE_DIR, "crosses a mount point"),
                    Met::Nothing | Met::Denied | Met::Other => {
                        storage(name, PROBE_DIR, e.to_string())
                    }
                }
            })?;
        let record = probe_file::render(probe);
        let (temp, mut file) = create_temp(probes.as_fd(), name, PROBE_TEMP_PREFIX, PROBE_DIR)?;
        let written = file
            .write_all(record.as_bytes())
            .and_then(|()| file.sync_all());
        drop(file);
        if let Err(e) = written {
            // The name is this call's: `create_temp` made it.
            let _ = std::fs::remove_file(&temp);
            return Err(storage(name, PROBE_DIR, io_detail(&e)));
        }
        let target = in_dir(probes.as_fd(), &probe_file::file_name(probe.model()));
        if probe.hit() {
            // A hit replaces whatever record a racing writer of the model
            // made since the check above: a miss loses to it, and a hit
            // it replaces says the same.
            if let Err(e) = std::fs::rename(&temp, target) {
                let _ = std::fs::remove_file(&temp);
                return Err(storage(name, PROBE_DIR, io_detail(&e)));
            }
        } else {
            let linked = std::fs::hard_link(&temp, target);
            let removed = std::fs::remove_file(&temp);
            match linked {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    return Err(CasesError::AlreadyProbed(id.clone()));
                }
                Err(e) => return Err(storage(name, PROBE_DIR, io_detail(&e))),
            }
            removed.map_err(|e| storage(name, PROBE_DIR, io_detail(&e)))?;
        }
        File::from(probes)
            .sync_all()
            .map_err(|e| storage(name, PROBE_DIR, io_detail(&e)))?;
        if made {
            File::from(dir)
                .sync_all()
                .map_err(|e| storage(name, PROBE_DIR, io_detail(&e)))?;
        }
        Ok(())
    }
}
