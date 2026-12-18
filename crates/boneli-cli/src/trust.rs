//! `boneli trust refresh` (ADR-095, ADR-041 D4): keeps `trusted_root.json`
//! of each configured TUF root current through `boneli-tuf`, Sigstore's
//! first and GitHub's second, each in its own trust directory below
//! `trust.base` (ADR-041, D2). A root that fails does not keep the other
//! from its refresh; the exit code is 1 when any failed.
//!
//! Before each refresh the trust directories are checked against each
//! other by identity, `(st_dev, st_ino)`: no two may be one directory, and
//! none may be one of the directories in another's `tuf/` (ADR-041, known
//! limit on aliases). Before it, `work`, the stores and each root's
//! trust directory, `tuf/` and `lock` are compared again as loading the
//! file compares them (ADR-095, amendment of 2026-12-18), and no `tuf/`
//! may hold a mount. Both checks run again before the second refresh, so a
//! directory the first one made is seen.

use std::collections::BTreeSet;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use boneli_oci::{IO_TIMEOUT, PROXIED_SETUP_TIMEOUT};
use boneli_tuf::{
    InitialRoot, MAX_ROOT_BYTES, Outcome, Refresh, RefreshError, Repository, Timeouts,
    refresh_trusted_root,
};

use crate::config::{self, Config, Trust};
use crate::log::{self, Level, Log};
use crate::tls::KexRouter;
use crate::{EXIT_CONFIG, EXIT_FAILED, EXIT_OK};

/// A TUF root this program keeps, by the name of its trust directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RootName {
    /// Sigstore's public-good instance (ADR-033).
    Sigstore,
    /// GitHub's private-repository instance (ADR-041).
    Github,
}

/// Every root, in the order a refresh of all takes them.
pub const ROOTS: [RootName; 2] = [RootName::Sigstore, RootName::Github];

/// The most entries a `tuf/` may hold for the identity check to walk it:
/// it holds four files (`root.json`, `timestamp.json`, `snapshot.json`,
/// `pin`) and after a crash at most one `.tmp-` file for each, 8 in all,
/// and 1,024 is 128 times that. More is not TUF state, and the check fails
/// closed rather than walk a tree of any size (ADR-095, D3).
pub const MAX_TUF_ENTRIES: usize = 1_024;

impl RootName {
    /// The name: of the trust directory, of `[trust.<name>]` and of
    /// `--root`.
    pub fn name(self) -> &'static str {
        match self {
            RootName::Sigstore => "sigstore",
            RootName::Github => "github",
        }
    }

    /// The root with exactly this name.
    pub fn from_name(name: &[u8]) -> Option<RootName> {
        ROOTS.into_iter().find(|r| r.name().as_bytes() == name)
    }

    /// The TUF repository, fixed per root: a mirror would be one more
    /// place whose availability the operator has to judge, and TUF already
    /// makes the host's answers untrusted (ADR-033).
    pub fn repository(self) -> &'static str {
        match self {
            RootName::Sigstore => "https://tuf-repo-cdn.sigstore.dev",
            RootName::Github => "https://tuf-repo.github.com",
        }
    }
}

/// What runs one refresh: `refresh_trusted_root`, or a test's stand-in.
type Refresher<'a> = &'a dyn Fn(RootName, &Refresh<'_>) -> Result<Outcome, RefreshError>;

/// Runs the command and gives its exit code.
pub fn command(path: &Path, root: Option<RootName>, out: &mut dyn Write, log: &Log) -> u8 {
    with(
        path,
        root,
        &|_, refresh| refresh_trusted_root(refresh),
        out,
        log,
    )
}

fn with(
    path: &Path,
    root: Option<RootName>,
    refresher: Refresher<'_>,
    out: &mut dyn Write,
    log: &Log,
) -> u8 {
    let config = match config::load(path) {
        Ok(config) => config,
        Err(e) => {
            for problem in e.problems {
                let fields = [("file", log::path(path)), ("error", problem.into())];
                log.event(Level::Error, "config.error", fields);
            }
            return EXIT_CONFIG;
        }
    };
    let refused = |why: String| {
        let fields = [("file", log::path(path)), ("error", why.into())];
        log.event(Level::Error, "config.error", fields);
        EXIT_CONFIG
    };
    let Some(trust) = &config.trust else {
        return refused(String::from("trust is missing: no root to refresh"));
    };
    let roots: Vec<RootName> = match root {
        Some(root) if trust.root(root).is_none() => {
            let name = root.name();
            return refused(format!(
                "--root {name}: trust.{name} is missing, so the root is not configured"
            ));
        }
        Some(root) => vec![root],
        None => ROOTS
            .into_iter()
            .filter(|r| trust.root(*r).is_some())
            .collect(),
    };
    if roots.is_empty() {
        return refused(String::from(
            "trust configures no root: trust.sigstore and trust.github are both missing",
        ));
    }
    let dial = match KexRouter::new(&config.tls, log) {
        Ok(dial) => dial,
        Err(why) => {
            log.event(Level::Error, "start.failed", [("error", why.into())]);
            return EXIT_CONFIG;
        }
    };
    let timeouts = timeouts(config.tls.proxy.is_some());
    let mut failed = 0;
    for root in roots {
        let name = root.name();
        // A closed standard output is the reader's choice; the exit code
        // says the same.
        match refresh(&config, trust, root, &dial, timeouts, refresher) {
            Ok(outcome) => {
                let (said, report) = match &outcome {
                    Outcome::Updated(r) => ("updated", r),
                    Outcome::Unchanged(r) => ("unchanged", r),
                };
                let sha256 = hex(&report.sha256);
                log.event(
                    Level::Info,
                    "trust.refreshed",
                    [
                        ("root", name.into()),
                        ("outcome", said.into()),
                        ("root_version", report.root_version.into()),
                        ("timestamp_version", report.timestamp_version.into()),
                        ("snapshot_version", report.snapshot_version.into()),
                        ("targets_version", report.targets_version.into()),
                        ("sha256", sha256.as_str().into()),
                    ],
                );
                let _ = writeln!(
                    out,
                    "{name}: {said}: root v{}, timestamp v{}, snapshot v{}, targets v{}, \
                     trusted_root.json sha256 {sha256}",
                    report.root_version,
                    report.timestamp_version,
                    report.snapshot_version,
                    report.targets_version,
                );
            }
            Err(Failure { step, detail }) => {
                failed += 1;
                log.event(
                    Level::Error,
                    "trust.failed",
                    [
                        ("root", name.into()),
                        ("step", step.as_str().into()),
                        ("error", detail.into()),
                    ],
                );
                let _ = writeln!(out, "{name}: failed at {step}");
            }
        }
    }
    if failed == 0 { EXIT_OK } else { EXIT_FAILED }
}

/// Where a root's refresh failed, and why.
struct Failure {
    step: String,
    detail: String,
}

impl Failure {
    fn new(step: &str, detail: impl Into<String>) -> Failure {
        Failure {
            step: step.to_owned(),
            detail: detail.into(),
        }
    }
}

impl From<RefreshError> for Failure {
    fn from(e: RefreshError) -> Failure {
        Failure {
            step: e.step.to_string(),
            detail: e.detail,
        }
    }
}

/// One root: the configured directories apart again, the identity check
/// over both trust directories, the initial
/// root and its pin, then the refresh with the start time read now
/// (ADR-095, D2).
fn refresh(
    config: &Config,
    trust: &Trust,
    root: RootName,
    dial: &KexRouter,
    timeouts: Timeouts,
    refresher: Refresher<'_>,
) -> Result<Outcome, Failure> {
    config
        .directories_apart()
        .map_err(|why| Failure::new("directories apart", why))?;
    let dirs: Vec<_> = ROOTS.into_iter().map(|r| (r, trust.dir(r))).collect();
    check_apart(&dirs).map_err(|why| Failure::new("identity", why))?;
    let keys = trust
        .root(root)
        .ok_or_else(|| Failure::new("initial root", "the root is not configured"))?;
    let bytes = read_initial_root(&keys.initial_root).map_err(|why| {
        Failure::new(
            "initial root",
            format!("trust.{}.initial_root: {why}", root.name()),
        )
    })?;
    let initial = InitialRoot::new(bytes, &keys.pin)?;
    let repository = Repository::parse(root.repository())
        .map_err(|e| Failure::new("repository", e.to_string()))?;
    let dir = trust.dir(root);
    let start_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Failure::new("clock", "the clock is before 1970"))?
        .as_secs();
    Ok(refresher(
        root,
        &Refresh {
            repository: &repository,
            initial_root: &initial,
            dir: &dir,
            dial,
            timeouts,
            start_secs,
        },
    )?)
}

/// The fetches' time limits: `boneli-tuf`'s own, and through a proxy the
/// image store's longer setup (ADR-039, D9), since the same dial waits for
/// the proxy's answer to `CONNECT` before the handshake.
fn timeouts(proxied: bool) -> Timeouts {
    if proxied {
        Timeouts::new(IO_TIMEOUT, PROXIED_SETUP_TIMEOUT, 1_048_576).unwrap_or_default()
    } else {
        Timeouts::default()
    }
}

/// The initial root's bytes: a regular file of at most
/// [`MAX_ROOT_BYTES`], read before `InitialRoot::new` hashes and parses
/// it. Who owns it does not matter: the pin in the configuration file
/// decides whether the bytes are the ones the operator chose. Opened
/// without waiting, so a FIFO is refused instead of hanging the refresh.
fn read_initial_root(path: &Path) -> Result<Vec<u8>, String> {
    let file = boneli_sys::fs::open_read_nonblocking(path).map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err(String::from("must be a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_ROOT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > MAX_ROOT_BYTES {
        return Err(format!("is larger than {MAX_ROOT_BYTES} bytes"));
    }
    Ok(bytes)
}

/// A directory by what it is.
type Identity = (u64, u64);

/// Refuses trust directories that are aliases of each other (ADR-095,
/// D3): two that are one directory, or one that is `tuf/` of another or a
/// directory anywhere in it; two whose `tuf/` share an entry, `tuf/`
/// itself included, so that one is the other or lies below it; and two
/// whose `lock` is one file, or one's `lock` a file in the other's `tuf/`.
/// That holds however each is reached (a symlink above it, a bind mount, a
/// volume, a hard link). A directory that does not exist yet is not
/// compared; one that cannot be read refuses. Symlinks inside a `tuf/` are
/// not followed: the refresh writes no file through one. An entry of a
/// `tuf/` on another mount than `tuf/` itself refuses: the refresh makes
/// no mount, and the remedy, removing `tuf/`, would cross it into what it
/// shows (ADR-095, amendment of 2026-12-18).
pub fn check_apart(dirs: &[(RootName, PathBuf)]) -> Result<(), String> {
    let mut found: Vec<Found> = Vec::new();
    for (root, dir) in dirs {
        let meta = match fs::metadata(dir) {
            Ok(meta) => meta,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("{}: {e}", dir.display())),
        };
        // A file there fails the refresh itself, at its lock.
        let (tuf, lock) = if meta.is_dir() {
            (
                tuf_identities(&dir.join("tuf"))?,
                lock_identity(&dir.join("lock"))?,
            )
        } else {
            (BTreeSet::new(), None)
        };
        found.push(Found {
            root: *root,
            id: (meta.dev(), meta.ino()),
            tuf,
            lock,
        });
    }
    for (at, one) in found.iter().enumerate() {
        for other in &found[at + 1..] {
            let (a, b) = (one.root.name(), other.root.name());
            if one.id == other.id {
                return Err(format!(
                    "the trust directories of {a} and {b} are one directory"
                ));
            }
            if one.lock.is_some() && one.lock == other.lock {
                return Err(format!(
                    "the trust directories of {a} and {b} share their lock"
                ));
            }
            if !one.tuf.is_disjoint(&other.tuf) {
                return Err(format!(
                    "the tuf/ of the trust directories of {a} and {b} share an entry"
                ));
            }
        }
    }
    for one in &found {
        for other in &found {
            if other.root == one.root {
                continue;
            }
            let (a, b) = (one.root.name(), other.root.name());
            if other.tuf.contains(&one.id) {
                return Err(format!(
                    "the trust directory of {a} lies in the tuf/ of the trust directory of {b}"
                ));
            }
            if one.lock.is_some_and(|lock| other.tuf.contains(&lock)) {
                return Err(format!(
                    "the lock of the trust directory of {a} lies in the tuf/ of the trust directory of {b}"
                ));
            }
        }
    }
    Ok(())
}

/// What [`check_apart`] knows of one trust directory that exists.
struct Found {
    root: RootName,
    id: Identity,
    /// `tuf/` and every entry beneath it.
    tuf: BTreeSet<Identity>,
    lock: Option<Identity>,
}

/// The identity of the lock file at `path`, `None` while there is none.
/// The refresh opens it with symlinks followed and creates it where a
/// dangling one leads, and never makes it a symlink itself, so a symlink
/// there is refused: it could lead to the other root's lock or into its
/// `tuf/`.
fn lock_identity(path: &Path) -> Result<Option<Identity>, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(format!("{}: the lock is a symlink", path.display()))
        }
        Ok(meta) => Ok(Some((meta.dev(), meta.ino()))),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// The identities of `tuf` and of every entry beneath it, by `lstat`,
/// walking at most [`MAX_TUF_ENTRIES`] entries, each of which must be on
/// the mount of `tuf`. Empty when there is no `tuf` directory (a symlink
/// or a file there fails the refresh at its lock).
fn tuf_identities(tuf: &Path) -> Result<BTreeSet<Identity>, String> {
    let said = |at: &Path, e: std::io::Error| format!("{}: {e}", at.display());
    let meta = match fs::symlink_metadata(tuf) {
        Ok(meta) if meta.is_dir() => meta,
        Ok(_) => return Ok(BTreeSet::new()),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(e) => return Err(said(tuf, e)),
    };
    let mount =
        |at: &Path| boneli_sys::fs::mount_id(at).map_err(|e| format!("{}: {e}", at.display()));
    let on = mount(tuf)?;
    let mut ids = BTreeSet::from([(meta.dev(), meta.ino())]);
    let mut entries = 0;
    let mut to_walk = vec![tuf.to_path_buf()];
    while let Some(dir) = to_walk.pop() {
        for entry in fs::read_dir(&dir).map_err(|e| said(&dir, e))? {
            let entry = entry.map_err(|e| said(&dir, e))?;
            entries += 1;
            if entries > MAX_TUF_ENTRIES {
                return Err(format!(
                    "{}: holds more than {MAX_TUF_ENTRIES} entries, which is no TUF state",
                    tuf.display()
                ));
            }
            // Not followed: `DirEntry::metadata` is an `lstat`.
            let meta = entry.metadata().map_err(|e| said(&entry.path(), e))?;
            if mount(&entry.path())? != on {
                return Err(format!(
                    "{}: a mount inside tuf/, which removing tuf/ would cross",
                    entry.path().display()
                ));
            }
            ids.insert((meta.dev(), meta.ino()));
            if meta.is_dir() {
                to_walk.push(entry.path());
            }
        }
    }
    Ok(ids)
}

/// Lower-case hex.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests;
