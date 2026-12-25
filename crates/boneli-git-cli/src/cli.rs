//! `GitCli`, the `Git` port over the git binary (ADR-010, D6 and D7).
//!
//! The adapter never gives git a working tree it did not build itself:
//!
//! - Each `fetch_base` makes a fresh bare store under `<root>/stores/` and
//!   fetches the base commit alone, depth 1, by URL: no remote, no refs,
//!   no `FETCH_HEAD`. A checkout is a tree id in a store, so a checkout
//!   never changes. When that fetch fails, the remote's tips and a probe
//!   fetch of the commit alone, in a throwaway repository under
//!   `<root>/tmp/<n>`, decide between `UnknownCommit` and `Failed`.
//! - `diff` decodes the workspace with the strict codec, drops repository
//!   metadata, refuses a name that is `.git` on another file system,
//!   writes the rest into a fresh `<root>/scratch/<n>` and runs
//!   `git add -A` there with an explicit `--git-dir`, a throwaway index
//!   and a throwaway object directory under `<root>/tmp/<n>`, so the store
//!   keeps nothing of the workspace. Both directories are removed on every
//!   path.
//! - `apply` is `git apply --cached` on a throwaway index; a result that
//!   holds a path `snapshot` refuses is refused.
//! - `snapshot` is the tree's files plus a generated one-commit `.git`
//!   with no remote, hook or credential; a tree that holds a path the
//!   workspace cannot carry or a name `diff` refuses, gitlinks included,
//!   is refused. Paths are [`TreePath`]s, so a backslash, a blank name and
//!   a name that is not UTF-8 are carried (ADR-018, D4).
//! - `push` (ADR-014, D1 and D2) is `commit-tree` of the checkout's tree
//!   with the base as the only parent, then `ls-remote` of the branch,
//!   where an existing branch is `BranchExists` and nothing is pushed,
//!   then a push whose empty lease means "must not exist", so a branch
//!   created in between is refused by the remote too. The URL is the one
//!   the base was fetched from. A push to a `file://` repository also hands
//!   the receiving side its configuration, so it runs no hook or other
//!   command that repository names and writes no working tree (ADR-133).
//! - With [`Credentials`], every network call (`fetch`, `ls-remote`,
//!   `push`) gets a fresh `Authorization` value, checked before the
//!   process starts (ADR-014, D3).
//! - `patch_between` (ADR-023, D4) merge-joins the `ls-tree -r` listings
//!   of both trees by raw path bytes, so gitlinks are seen, and reads only
//!   the changed blobs and the base's link targets, each side from its
//!   own store.
//! - `changes_between` (ADR-079, D3) decodes both workspaces with the
//!   strict codec under the node cap, keeps their repository metadata and
//!   merge-joins the entries by raw path bytes; no process starts and
//!   nothing is written.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use boneli_app::{
    AddedLink, BranchName, CheckoutId, CommitInfo, Git, GitError, RelativePath, RepoUrl, TreeFiles,
    TreePath, WorkspaceChanges,
};
use boneli_domain::{BaseLink, Change, CommitSha, Entry, EntryKind, Patch, UnreadablePath};

use crate::credentials::{Credentials, refused};
use crate::lookalike::names_git_elsewhere;
use crate::run::{Authorization, Call, MIN_GIT_VERSION, Runner, local_receive_pack, parse_version};
use crate::url::{Remote, Transports};
use crate::{Kind, Metadata, Workspace, materialize};

/// What `GitCli::open` needs.
#[derive(Clone)]
pub struct GitCliConfig {
    /// The git binary, an absolute path; `PATH` is never searched.
    pub git: PathBuf,
    /// The adapter's own directory, an absolute path without a `.` or `..`
    /// component. It must not exist; its parent must, and the parent and
    /// each of its ancestors must be a directory owned by root or the
    /// runner and not writable by its group or others unless it is sticky.
    /// `open` creates it with mode 0700 under the resolved parent (ADR-024).
    pub root: PathBuf,
    /// The URL forms `fetch_base` accepts.
    pub transports: Transports,
    /// The node cap of a workspace and of a snapshot (ADR-010, D2):
    /// [`DEFAULT_MAX_NODES`](crate::DEFAULT_MAX_NODES) in production.
    pub max_workspace_nodes: usize,
    /// Where the network calls get their `Authorization` value; `None` for
    /// repositories that need none (ADR-014, D3).
    pub credentials: Option<Arc<dyn Credentials>>,
}

impl fmt::Debug for GitCliConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitCliConfig")
            .field("git", &self.git)
            .field("root", &self.root)
            .field("transports", &self.transports)
            .field("max_workspace_nodes", &self.max_workspace_nodes)
            .field("credentials", &CredentialSource(self.credentials.clone()))
            .finish()
    }
}

/// The credentials of a `GitCli`; its `Debug` shows only whether there are
/// any.
#[derive(Clone)]
struct CredentialSource(Option<Arc<dyn Credentials>>);

impl fmt::Debug for CredentialSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_some() { "Some(..)" } else { "None" })
    }
}

/// Why `GitCli::open` refused.
#[derive(Debug)]
pub enum OpenError {
    /// The git path is relative.
    GitNotAbsolute,
    /// The root is relative.
    RootNotAbsolute,
    /// The root, or one of its ancestors at `path`, breaks a rule of
    /// ADR-024.
    Root {
        /// The path that breaks it: the root as given or as it would be
        /// created, or an ancestor.
        path: PathBuf,
        /// The rule.
        reason: &'static str,
    },
    /// The root already exists.
    RootExists,
    /// The root could not be created; the error names the path.
    Io(std::io::Error),
    /// `git version` failed; the detail is its error.
    Git(String),
    /// git is older than [`MIN_GIT_VERSION`], or its version is
    /// unreadable.
    Version {
        /// What `git version` printed.
        found: String,
    },
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenError::GitNotAbsolute => f.write_str("the git binary must be an absolute path"),
            OpenError::RootNotAbsolute => f.write_str("the adapter root must be an absolute path"),
            OpenError::Root { path, reason } => {
                write!(f, "adapter root {}: {reason}", path.display())
            }
            OpenError::RootExists => f.write_str("the adapter root already exists"),
            OpenError::Io(e) => write!(f, "cannot create the adapter root: {e}"),
            OpenError::Git(detail) => write!(f, "git version failed: {detail}"),
            OpenError::Version { found } => {
                let (major, minor, patch) = MIN_GIT_VERSION;
                write!(
                    f,
                    "git {major}.{minor}.{patch} or newer is required, found {found:?}"
                )
            }
        }
    }
}

impl std::error::Error for OpenError {}

/// One fetched base commit: a bare store holding it and nothing newer.
#[derive(Debug)]
struct Store {
    dir: PathBuf,
    /// The repository it was fetched from; `push` pushes there.
    url: RepoUrl,
    base: String,
    base_tree: String,
    sha256: bool,
}

/// A checkout: a tree in a store, the base's or an applied one.
#[derive(Clone, Debug)]
struct Checkout {
    store: Arc<Store>,
    tree: String,
}

#[derive(Debug, Default)]
struct State {
    issued: u64,
    checkouts: BTreeMap<CheckoutId, Checkout>,
}

/// The `Git` port over the git binary (#30, ADR-010).
#[derive(Debug)]
pub struct GitCli {
    root: PathBuf,
    runner: Runner,
    transports: Transports,
    max_nodes: usize,
    credentials: CredentialSource,
    state: Mutex<State>,
    next_dir: AtomicU64,
}

/// `<path>` removed on drop unless kept.
struct Removed {
    path: PathBuf,
    keep: bool,
}

impl Removed {
    fn new(path: PathBuf) -> Removed {
        Removed { path, keep: false }
    }
}

impl Drop for Removed {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// Creates a new directory with mode 0700, whatever the umask.
fn private_dir(path: &Path) -> std::io::Result<()> {
    fs::DirBuilder::new().mode(0o700).create(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

/// Maps a refusal of `create_new_root` into `OpenError` (ADR-024, D3): an
/// error of the support crate never reaches the adapter's public API.
fn root_error(e: boneli_private_dir::Error) -> OpenError {
    match e {
        boneli_private_dir::Error::Rule { path, reason } => OpenError::Root { path, reason },
        boneli_private_dir::Error::Io { source, .. }
            if source.kind() == ErrorKind::AlreadyExists =>
        {
            OpenError::RootExists
        }
        boneli_private_dir::Error::Io { path, source } => OpenError::Io(std::io::Error::new(
            source.kind(),
            format!("{}: {source}", path.display()),
        )),
    }
}

fn failed(detail: impl Into<String>) -> GitError {
    GitError::Failed {
        detail: detail.into(),
    }
}

fn os(text: &str) -> &OsStr {
    OsStr::new(text)
}

/// One record of `git ls-tree -z`.
struct TreeEntry {
    mode: String,
    oid: String,
    path: Vec<u8>,
}

/// Parses `git ls-tree -z` output: `<mode> SP <type> SP <oid> TAB <path>`,
/// each record ended by NUL.
fn ls_tree(bytes: &[u8]) -> Result<Vec<TreeEntry>, GitError> {
    let bad = || failed("git ls-tree printed a record that is not <mode> <type> <oid>\\t<path>");
    let mut out = Vec::new();
    let mut records = bytes.split(|b| *b == 0);
    // The output ends with NUL, so the last piece is empty.
    let last = records.next_back();
    if last.is_some_and(|l| !l.is_empty()) {
        return Err(bad());
    }
    for record in records {
        let tab = record.iter().position(|b| *b == b'\t').ok_or_else(bad)?;
        let head = std::str::from_utf8(&record[..tab]).map_err(|_| bad())?;
        let mut fields = head.split(' ');
        let (Some(mode), Some(_kind), Some(oid), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(bad());
        };
        out.push(TreeEntry {
            mode: mode.to_owned(),
            oid: oid.to_owned(),
            path: record[tab + 1..].to_vec(),
        });
    }
    Ok(out)
}

/// A path for a `Failed` detail, lossless: a UTF-8 path as its `Debug`
/// string, as before ADR-018, any other in quotes with its bytes escaped
/// to ASCII (`"x\xff"`), so a detail never carries an invalid byte.
fn shown(path: &[u8]) -> String {
    match std::str::from_utf8(path) {
        Ok(text) => format!("{text:?}"),
        Err(_) => format!("\"{}\"", path.escape_ascii()),
    }
}

/// A path git listed, as a `TreePath`, or `Failed` naming it.
fn tree_path(raw: &[u8]) -> Result<TreePath, GitError> {
    TreePath::parse(raw).map_err(|problem| {
        failed(format!(
            "the tree has a path a workspace cannot carry: {} ({problem:?})",
            shown(raw)
        ))
    })
}

/// The kinds of tree entry a patch carries: git's modes 100644, 100755,
/// 120000 and 160000 (ADR-013, D1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    File,
    Executable,
    Symlink,
    Gitlink,
}

impl Mode {
    fn kind(self) -> EntryKind {
        match self {
            Mode::File => EntryKind::File,
            Mode::Executable => EntryKind::Executable,
            Mode::Symlink => EntryKind::Symlink,
            Mode::Gitlink => EntryKind::Gitlink,
        }
    }
}

/// One entry of a checked `ls-tree -r` listing.
#[derive(Debug)]
struct Listed {
    mode: Mode,
    oid: String,
    path: Vec<u8>,
}

/// A listing checked for the merge join of `patch_between` (ADR-023, D4):
/// at most `max` entries, each of a mode a patch carries and at a path a
/// tree can hold, in strictly ascending byte order of the full paths, the
/// order `ls-tree -r` prints. Anything else is `Failed`: a tree that
/// breaks it is not one git wrote, and a join over it could pair the wrong
/// entries. `which` names the side in the detail.
fn listed(entries: Vec<TreeEntry>, max: usize, which: &str) -> Result<Vec<Listed>, GitError> {
    if entries.len() > max {
        return Err(failed(format!(
            "the {which} tree lists {} entries, more than the cap of {max}",
            entries.len()
        )));
    }
    let mut out: Vec<Listed> = Vec::with_capacity(entries.len());
    for entry in entries {
        let mode = match entry.mode.as_str() {
            "100644" => Mode::File,
            "100755" => Mode::Executable,
            "120000" => Mode::Symlink,
            "160000" => Mode::Gitlink,
            other => {
                return Err(failed(format!(
                    "the {which} tree has an entry of mode {other:?}, which a patch cannot carry"
                )));
            }
        };
        tree_path(&entry.path)?;
        if out.last().is_some_and(|last| last.path >= entry.path) {
            return Err(failed(format!(
                "the {which} tree's listing is not in ascending path order at {}",
                shown(&entry.path)
            )));
        }
        out.push(Listed {
            mode,
            oid: entry.oid,
            path: entry.path,
        });
    }
    Ok(out)
}

/// One side of a joined path: its mode and object id, `None` where the
/// path is absent.
type Side = Option<(Mode, String)>;

/// One path whose entry differs between two listings: its mode and object
/// id on each side, `None` where it is absent.
#[derive(Debug)]
struct Joined {
    path: Vec<u8>,
    before: Side,
    after: Side,
}

/// The merge join of two checked listings by raw path bytes: every path
/// whose `(mode, oid)` differs, in path order.
fn join(base: &[Listed], after: &[Listed]) -> Vec<Joined> {
    let side = |l: &Listed| Some((l.mode, l.oid.clone()));
    let (mut i, mut j) = (0, 0);
    let mut out = Vec::new();
    loop {
        let joined = match (base.get(i), after.get(j)) {
            (None, None) => break,
            (Some(b), a) if a.is_none_or(|a| b.path < a.path) => {
                i += 1;
                Joined {
                    path: b.path.clone(),
                    before: side(b),
                    after: None,
                }
            }
            (b, Some(a)) if b.is_none_or(|b| a.path < b.path) => {
                j += 1;
                Joined {
                    path: a.path.clone(),
                    before: None,
                    after: side(a),
                }
            }
            (Some(b), Some(a)) => {
                i += 1;
                j += 1;
                if (b.mode, &b.oid) == (a.mode, &a.oid) {
                    continue;
                }
                Joined {
                    path: b.path.clone(),
                    before: side(b),
                    after: side(a),
                }
            }
            // Unreachable: a missing side is taken by an arm above.
            (None, Some(_)) | (Some(_), None) => break,
        };
        out.push(joined);
    }
    out
}

/// What differs from `from` to `to` (ADR-079, D3): the merge join of the
/// two workspaces' entries, which both iterate in byte order of the paths,
/// so each list is ascending. A path in both is changed when its kind or
/// its bytes differ. Repository metadata is an entry like any other. An
/// added symlink is listed a second time with its target (ADR-121).
fn workspace_changes(from: &Workspace, to: &Workspace) -> WorkspaceChanges {
    let mut changes = WorkspaceChanges::default();
    let mut left = from.iter().peekable();
    let mut right = to.iter().peekable();
    loop {
        match (left.peek(), right.peek()) {
            (None, None) => break,
            (Some((a, _, _)), b) if b.is_none_or(|(b, _, _)| a < b) => {
                changes
                    .removed
                    .extend(left.next().map(|(p, _, _)| p.clone()));
            }
            (a, Some((b, _, _))) if a.is_none_or(|(a, _, _)| b < a) => {
                if let Some((path, kind, data)) = right.next() {
                    if kind == Kind::Symlink {
                        changes.added_links.push(AddedLink {
                            path: path.clone(),
                            target: data.to_vec(),
                        });
                    }
                    changes.added.push(path.clone());
                }
            }
            _ => {
                if let (Some((path, kind, data)), Some((_, now_kind, now))) =
                    (left.next(), right.next())
                    && (kind, data) != (now_kind, now)
                {
                    changes.changed.push(path.clone());
                }
            }
        }
    }
    changes
}

/// One side of a change: a gitlink's data is its commit id in hex, any
/// other entry's is the next blob of its store's batch.
fn side_entry(
    side: &Side,
    blobs: &mut impl Iterator<Item = Vec<u8>>,
) -> Result<Option<Entry>, GitError> {
    let Some((mode, oid)) = side else {
        return Ok(None);
    };
    let data = match mode {
        Mode::Gitlink => oid.clone().into_bytes(),
        _ => blobs
            .next()
            .ok_or_else(|| failed("git cat-file --batch returned fewer blobs than asked for"))?,
    };
    Ok(Some(Entry {
        kind: mode.kind(),
        data,
    }))
}

/// The object ids of the blob sides of `sides`, in order.
fn blob_ids<'a>(sides: impl Iterator<Item = &'a Side>) -> Vec<String> {
    sides
        .flatten()
        .filter(|(mode, _)| *mode != Mode::Gitlink)
        .map(|(_, oid)| oid.clone())
        .collect()
}

/// The `Authorization` of a call to `url`, when there is a value.
fn scoped<'a>(url: &'a str, value: Option<&'a str>) -> Option<Authorization<'a>> {
    value.map(|value| Authorization { url, value })
}

/// Whether some component of `path`, split at `/` and `\`, is `.git` on
/// another file system (`src/lookalike.rs`).
fn lookalike(path: &TreePath) -> bool {
    names_git_elsewhere(path.as_bytes())
}

/// `Failed` for a tree path with a component that is `.git` on another
/// file system.
fn refuse_lookalike(path: &TreePath) -> Result<(), GitError> {
    if lookalike(path) {
        return Err(failed(format!(
            "the tree has a path that is .git on another file system: {}",
            shown(path.as_bytes())
        )));
    }
    Ok(())
}

/// The object id `ls-remote` output gives for exactly `refname`.
fn tip_of(refs: &[u8], refname: &str) -> Option<String> {
    refs.split(|b| *b == b'\n').find_map(|line| {
        let (oid, name) = line.split_at(line.iter().position(|b| *b == b'\t')?);
        (&name[1..] == refname.as_bytes()).then(|| String::from_utf8_lossy(oid).into_owned())
    })
}

/// Whether `ls-remote` output, `<oid> TAB <ref>` lines, names `sha` as an
/// object id.
fn advertises(refs: &[u8], sha: &str) -> bool {
    refs.split(|b| *b == b'\n')
        .any(|line| line.split(|b| *b == b'\t').next() == Some(sha.as_bytes()))
}

/// The fixed config of a snapshot's `.git`: no remote, credential, URL,
/// http, include or hooks path.
fn snapshot_config(sha256: bool) -> String {
    let mut config = format!(
        "[core]\n\
         \trepositoryformatversion = {}\n\
         \tfilemode = true\n\
         \tbare = false\n\
         \tlogallrefupdates = true\n",
        if sha256 { 1 } else { 0 }
    );
    if sha256 {
        config.push_str("[extensions]\n\tobjectformat = sha256\n");
    }
    config
}

impl GitCli {
    /// Creates the root and checks the git version (ADR-010, D7). The root
    /// is checked and created by the rules of ADR-024 before git runs, and
    /// every later call uses it as created, under the resolved parent.
    pub fn open(config: GitCliConfig) -> Result<GitCli, OpenError> {
        if !config.git.is_absolute() {
            return Err(OpenError::GitNotAbsolute);
        }
        // Every call runs with its store as the working directory and the
        // same path in `--git-dir`, so a relative root names another
        // directory there.
        if !config.root.is_absolute() {
            return Err(OpenError::RootNotAbsolute);
        }
        // No text rule: a root may hold `:` and `#`, which the adapter
        // quotes where git would read them as separators (ADR-010, D4).
        let root = boneli_private_dir::create_new_root(&config.root, &|_: &Path| Ok(()))
            .map_err(root_error)?;
        // Created here, so removed here if `open` fails.
        let mut guard = Removed::new(root.clone());
        let home = root.join("home");
        for dir in [
            &home,
            &root.join("stores"),
            &root.join("scratch"),
            &root.join("tmp"),
        ] {
            private_dir(dir).map_err(OpenError::Io)?;
        }
        let runner = Runner::new(config.git, home, config.transports);
        let call = Call {
            git_dir: None,
            ..Call::on(Path::new("/"))
        };
        let out = runner
            .run(call, &[os("version")])
            .map_err(|e| OpenError::Git(e.detail))?;
        let found = String::from_utf8_lossy(&out).trim().to_owned();
        match parse_version(&found) {
            Some(version) if version >= MIN_GIT_VERSION => {}
            _ => return Err(OpenError::Version { found }),
        }
        guard.keep = true;
        Ok(GitCli {
            root,
            runner,
            transports: config.transports,
            max_nodes: config.max_workspace_nodes,
            credentials: CredentialSource(config.credentials),
            state: Mutex::new(State::default()),
            next_dir: AtomicU64::new(0),
        })
    }

    /// The adapter's root, as created: under the resolved parent of the
    /// configured one (ADR-024).
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn state(&self) -> Result<MutexGuard<'_, State>, GitError> {
        Mutex::lock(&self.state).map_err(|_| failed("the adapter's checkout table is poisoned"))
    }

    fn checkout(&self, id: &CheckoutId) -> Result<Checkout, GitError> {
        self.state()?
            .checkouts
            .get(id)
            .cloned()
            .ok_or(GitError::UnknownCheckout)
    }

    /// Issues the next id for `checkout`; ids never repeat.
    fn issue(&self, checkout: Checkout) -> Result<CheckoutId, GitError> {
        let mut state = self.state()?;
        state.issued += 1;
        let id = CheckoutId::new(format!("checkout-{}", state.issued));
        state.checkouts.insert(id.clone(), checkout);
        Ok(id)
    }

    /// A new private directory `<root>/<kind>/<n>`, removed on drop.
    fn fresh(&self, kind: &str) -> Result<Removed, GitError> {
        let n = self.next_dir.fetch_add(1, Ordering::Relaxed);
        let dir = self.root.join(kind).join(n.to_string());
        private_dir(&dir).map_err(|e| failed(format!("cannot create a {kind} directory: {e}")))?;
        Ok(Removed::new(dir))
    }

    fn git(&self, call: Call<'_>, args: &[&OsStr]) -> Result<Vec<u8>, GitError> {
        self.runner.run(call, args).map_err(|e| failed(e.detail))
    }

    /// Like [`Self::git`], for a call whose refusal is itself an answer:
    /// `Ok(None)` when git ran and exited with a non-zero status, `Err`
    /// when git gave no answer (it could not start, be waited for or read,
    /// or a signal ended it).
    fn answer(&self, call: Call<'_>, args: &[&OsStr]) -> Result<Option<Vec<u8>>, GitError> {
        match self.runner.run(call, args) {
            Ok(out) => Ok(Some(out)),
            Err(e) if e.answered => Ok(None),
            Err(e) => Err(failed(e.detail)),
        }
    }

    /// One line of output without its newline, as text.
    fn line(&self, call: Call<'_>, args: &[&OsStr]) -> Result<String, GitError> {
        let out = self.git(call, args)?;
        let text = String::from_utf8(out).map_err(|_| failed("git printed non-UTF-8"))?;
        Ok(text.trim_end_matches('\n').to_owned())
    }

    /// The `Authorization` value for one network call to `url`, fresh from
    /// the credentials and checked (ADR-014, D3); `None` without
    /// credentials or when they give none. Never quoted in an error.
    fn authorization(&self, url: &RepoUrl) -> Result<Option<String>, GitError> {
        let Some(credentials) = &self.credentials.0 else {
            return Ok(None);
        };
        let value = credentials
            .authorization(url)
            .map_err(|e| failed(format!("the credentials failed: {e}")))?;
        if let Some(problem) = value.as_deref().and_then(refused) {
            return Err(failed(format!(
                "the credentials' authorization value is refused: {problem}"
            )));
        }
        Ok(value)
    }

    /// `init --bare` of an empty repository at `dir` for objects of `sha`'s
    /// format.
    fn init(&self, dir: &Path, sha: &str) -> Result<(), GitError> {
        let format = if sha.len() == 64 {
            "--object-format=sha256"
        } else {
            "--object-format=sha1"
        };
        self.git(
            Call::on(dir),
            &[
                os("init"),
                os("--bare"),
                os("-q"),
                os("--template="),
                os(format),
            ],
        )
        .map(drop)
    }

    /// Whether the remote has `sha` as a commit: a fetch of that commit
    /// alone, `--depth=1 --filter=tree:0`, into a throwaway repository
    /// `<root>/tmp/<n>` that is removed on every path, so no store sees
    /// it. `Ok(false)` when git refuses that fetch (it ran and exited
    /// non-zero) or the fetch gets something other than a commit; `Err`
    /// when the probe could not be set up or a step gave no answer from git
    /// (it could not start, or a signal ended it), which is no evidence
    /// either way.
    fn remote_has_commit(&self, repo: &RepoUrl, sha: &str) -> Result<bool, GitError> {
        let url = repo.as_str();
        let value = self.authorization(repo)?;
        let tmp = self.fresh("tmp")?;
        self.init(&tmp.path, sha)?;
        let probe = Call {
            authorization: scoped(url, value.as_deref()),
            ..Call::on(&tmp.path)
        };
        let fetched = self.answer(
            probe,
            &[
                os("fetch"),
                os("-q"),
                os("--depth=1"),
                os("--filter=tree:0"),
                os("--no-tags"),
                os("--no-write-fetch-head"),
                os("--no-recurse-submodules"),
                os("--"),
                os(url),
                os(sha),
            ],
        )?;
        if fetched.is_none() {
            return Ok(false);
        }
        let kind = self.answer(Call::on(&tmp.path), &[os("cat-file"), os("-t"), os(sha)])?;
        Ok(
            kind.is_some_and(|out| {
                String::from_utf8_lossy(&out).trim_end_matches('\n') == "commit"
            }),
        )
    }

    /// Fetches `sha` alone into a new store; `value` is the `Authorization`
    /// of the fetch, taken before any process started.
    fn fetch(
        &self,
        store: &Path,
        repo: &RepoUrl,
        sha: &str,
        value: Option<&str>,
    ) -> Result<String, GitError> {
        let url = repo.as_str();
        self.init(store, sha)?;
        // Attributes are neutral, so `add` stores bytes as written and no
        // agent-written `.gitattributes` converts or filters content.
        let info = store.join("info");
        fs::create_dir(&info).map_err(|e| failed(format!("cannot create info/: {e}")))?;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(info.join("attributes"))
            .and_then(|mut f| f.write_all(b"* -text -eol -filter -ident -working-tree-encoding\n"))
            .map_err(|e| failed(format!("cannot write info/attributes: {e}")))?;
        let fetched = self.git(
            Call {
                authorization: scoped(url, value),
                ..Call::on(store)
            },
            &[
                os("fetch"),
                os("-q"),
                os("--depth=1"),
                os("--no-tags"),
                os("--no-write-fetch-head"),
                os("--no-recurse-submodules"),
                os("--"),
                os(url),
                os(sha),
            ],
        );
        if let Err(error) = fetched {
            // Evidence decides; git's message is never parsed. A remote
            // that does not answer, that advertises the commit, or that
            // hands it out alone to the probe has it, so the fetch failed
            // for another reason (the network, a full disk, a broken
            // remote). Only a remote that answers, does not advertise the
            // SHA and fails the probe too leaves `UnknownCommit`.
            // A credentials failure here is no evidence either way.
            let advertised = match self.authorization(repo) {
                Ok(value) => self.git(
                    Call {
                        authorization: scoped(url, value.as_deref()),
                        ..Call::on(store)
                    },
                    &[os("ls-remote"), os("-q"), os("--"), os(url)],
                ),
                Err(e) => Err(e),
            };
            return Err(match advertised {
                Ok(refs) if !advertises(&refs, sha) => match self.remote_has_commit(repo, sha) {
                    Ok(false) => GitError::UnknownCommit,
                    Ok(true) | Err(_) => error,
                },
                _ => error,
            });
        }
        match self.line(Call::on(store), &[os("cat-file"), os("-t"), os(sha)]) {
            Ok(kind) if kind == "commit" => {}
            _ => return Err(GitError::UnknownCommit),
        }
        let tree = format!("{sha}^{{tree}}");
        self.line(
            Call::on(store),
            &[os("rev-parse"), os("--verify"), os("-q"), os(&tree)],
        )
    }

    /// The tip of `refname` on the remote, from `ls-remote --refs` with a
    /// fresh `Authorization`; `None` when the remote has no such ref.
    fn remote_tip(
        &self,
        repo: &RepoUrl,
        store: &Path,
        refname: &str,
    ) -> Result<Option<String>, GitError> {
        let url = repo.as_str();
        let value = self.authorization(repo)?;
        let refs = self.git(
            Call {
                authorization: scoped(url, value.as_deref()),
                ..Call::on(store)
            },
            &[
                os("ls-remote"),
                os("--refs"),
                os("--"),
                os(url),
                os(refname),
            ],
        )?;
        Ok(tip_of(&refs, refname))
    }

    /// The gitlinks of a tree.
    fn gitlinks(&self, store: &Path, tree: &str) -> Result<Vec<TreePath>, GitError> {
        let out = self.git(
            Call::on(store),
            &[
                os("ls-tree"),
                os("-r"),
                os("-z"),
                os("--full-tree"),
                os(tree),
            ],
        )?;
        ls_tree(&out)?
            .into_iter()
            .filter(|e| e.mode == "160000")
            .map(|e| tree_path(&e.path))
            .collect()
    }

    /// The checkout's whole tree as `ls-tree -r` lists it, checked by
    /// [`listed`]; `which` names the side in a detail.
    fn listing(&self, c: &Checkout, which: &str) -> Result<Vec<Listed>, GitError> {
        let out = self.git(
            Call::on(&c.store.dir),
            &[
                os("ls-tree"),
                os("-r"),
                os("-z"),
                os("--full-tree"),
                os(&c.tree),
            ],
        )?;
        listed(ls_tree(&out)?, self.max_nodes, which)
    }

    /// The blobs `oids` name, in order, through `cat-file --batch` (raw, no
    /// filters).
    fn blobs(&self, store: &Path, oids: &[String]) -> Result<Vec<Vec<u8>>, GitError> {
        if oids.is_empty() {
            return Ok(Vec::new());
        }
        let mut input = Vec::new();
        for oid in oids {
            input.extend_from_slice(oid.as_bytes());
            input.push(b'\n');
        }
        let call = Call {
            stdin: Some(&input),
            ..Call::on(store)
        };
        let out = self.git(call, &[os("cat-file"), os("--batch")])?;
        let bad =
            || failed("git cat-file --batch printed something other than the blobs asked for");
        let mut rest = out.as_slice();
        let mut blobs = Vec::with_capacity(oids.len());
        for oid in oids {
            let eol = rest.iter().position(|b| *b == b'\n').ok_or_else(bad)?;
            let header = std::str::from_utf8(&rest[..eol]).map_err(|_| bad())?;
            let mut fields = header.split(' ');
            let (Some(got), Some("blob"), Some(size), None) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                return Err(bad());
            };
            if got != oid {
                return Err(bad());
            }
            let size: usize = size.parse().map_err(|_| bad())?;
            let body = &rest[eol + 1..];
            let end = size.checked_add(1).ok_or_else(bad)?;
            if body.len() < end || body[size] != b'\n' {
                return Err(bad());
            }
            blobs.push(body[..size].to_vec());
            rest = &body[end..];
        }
        if !rest.is_empty() {
            return Err(bad());
        }
        Ok(blobs)
    }

    /// The generated `.git` of a store's base commit, in path order.
    fn generated_git(&self, store: &Store) -> Result<Vec<(TreePath, Kind, Vec<u8>)>, GitError> {
        let tmp = self.fresh("tmp")?;
        let index = tmp.path.join("index");
        self.git(
            Call {
                index: Some(&index),
                ..Call::on(&store.dir)
            },
            &[os("read-tree"), os(&store.base_tree)],
        )?;
        let index = fs::read(&index).map_err(|e| failed(format!("cannot read the index: {e}")))?;
        let prefix = tmp.path.join("pack");
        let mut input = store.base.clone().into_bytes();
        input.push(b'\n');
        let name = self.line(
            Call {
                stdin: Some(&input),
                ..Call::on(&store.dir)
            },
            &[
                os("pack-objects"),
                os("--revs"),
                os("-q"),
                prefix.as_os_str(),
            ],
        )?;
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(failed("git pack-objects printed no pack name"));
        }
        let read = |ext: &str| {
            fs::read(tmp.path.join(format!("pack-{name}.{ext}")))
                .map_err(|e| failed(format!("cannot read the {ext} file: {e}")))
        };
        let line = format!("{}\n", store.base);
        let mut entries = vec![
            (".git/HEAD".to_owned(), b"ref: refs/heads/main\n".to_vec()),
            (
                ".git/config".to_owned(),
                snapshot_config(store.sha256).into_bytes(),
            ),
            (".git/index".to_owned(), index),
            (format!(".git/objects/pack/pack-{name}.idx"), read("idx")?),
            (format!(".git/objects/pack/pack-{name}.pack"), read("pack")?),
            (".git/refs/heads/main".to_owned(), line.clone().into_bytes()),
            (".git/shallow".to_owned(), line.into_bytes()),
        ];
        entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        entries
            .into_iter()
            .map(|(p, data)| {
                TreePath::parse(p.as_bytes())
                    .map(|p| (p, Kind::File, data))
                    .map_err(|_| failed("a generated .git path is refused"))
            })
            .collect()
    }
}

impl GitCli {
    /// Every path of `tree`, gitlinks included, gets the checks `snapshot`
    /// makes, so no checkout holds a path that `snapshot` or `diff` would
    /// refuse: git refuses its own look-alikes only, and accepts paths a
    /// workspace cannot carry (a NUL-free tree path always parses, so that
    /// check is defense in depth). `what` names the tree's source.
    fn carried(&self, store: &Path, tree: &str, what: &str) -> Result<(), GitError> {
        let out = self.git(
            Call::on(store),
            &[
                os("ls-tree"),
                os("-r"),
                os("-z"),
                os("--full-tree"),
                os(tree),
            ],
        )?;
        for (n, entry) in ls_tree(&out)?.into_iter().enumerate() {
            let shown = shown(&entry.path);
            let path = tree_path(&entry.path).map_err(|_| {
                failed(format!(
                    "{what} leaves a path a workspace cannot carry: entry {n}, {shown}"
                ))
            })?;
            if lookalike(&path) {
                return Err(failed(format!(
                    "{what} leaves a path that is .git on another file system: entry {n}, {shown}"
                )));
            }
        }
        Ok(())
    }
}

impl Git for GitCli {
    fn fetch_base(&self, repo: &RepoUrl, base: &CommitSha) -> Result<CheckoutId, GitError> {
        let url = repo.as_str();
        self.transports
            .check(url)
            .map_err(|problem| failed(format!("the repository URL is refused: {problem}")))?;
        let sha = base.as_str();
        // Before any process starts: a credentials failure starts none.
        let value = self.authorization(repo)?;
        let mut store = self.fresh("stores")?;
        let base_tree = self.fetch(&store.path, repo, sha, value.as_deref())?;
        let id = self.issue(Checkout {
            store: Arc::new(Store {
                dir: store.path.clone(),
                url: repo.clone(),
                base: sha.to_owned(),
                base_tree: base_tree.clone(),
                sha256: sha.len() == 64,
            }),
            tree: base_tree,
        })?;
        store.keep = true;
        Ok(id)
    }

    fn read(&self, id: &CheckoutId, path: &RelativePath) -> Result<Option<Vec<u8>>, GitError> {
        let c = self.checkout(id)?;
        let store = &c.store.dir;
        let out = self.git(
            Call::on(store),
            &[
                os("ls-tree"),
                os("-z"),
                os("--full-tree"),
                os(&c.tree),
                os("--"),
                os(path.as_str()),
            ],
        )?;
        let want = path.as_str().as_bytes();
        let Some(entry) = ls_tree(&out)?.into_iter().find(|e| e.path == want) else {
            return Ok(None);
        };
        if entry.mode != "100644" && entry.mode != "100755" {
            return Ok(None);
        }
        self.blobs(store, &[entry.oid]).map(|mut blobs| blobs.pop())
    }

    fn files(&self, id: &CheckoutId) -> Result<TreeFiles, GitError> {
        let c = self.checkout(id)?;
        let out = self.git(
            Call::on(&c.store.dir),
            &[
                os("ls-tree"),
                os("-r"),
                os("-z"),
                os("--full-tree"),
                os(&c.tree),
            ],
        )?;
        let mut listed = TreeFiles::default();
        for entry in ls_tree(&out)? {
            let path = tree_path(&entry.path)?;
            // `ls-tree -r` lists in the byte order of full paths; a
            // listing out of order is refused, not sorted.
            let last = listed
                .files
                .last()
                .map(|f| f.as_str().as_bytes())
                .max(listed.others.last().map(TreePath::as_bytes));
            if last.is_some_and(|last| last >= path.as_bytes()) {
                return Err(failed(format!(
                    "git listed {} out of order",
                    shown(path.as_bytes())
                )));
            }
            // The files `read` gives content for; a symlink, a gitlink or
            // a path no file can be cited at is an other entry, which no
            // block can be put into and Node runs all the same (ADR-072,
            // D13).
            // The entries that are no file are links as well (ADR-096,
            // D6).
            let regular = entry.mode == "100644" || entry.mode == "100755";
            if !regular {
                listed.links.push(path.clone());
            }
            match path.citable() {
                Ok(file) if regular => listed.files.push(file),
                _ => listed.others.push(path),
            }
        }
        Ok(listed)
    }

    fn with_files(
        &self,
        id: &CheckoutId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<CheckoutId, GitError> {
        let c = self.checkout(id)?;
        if files.is_empty() {
            return self.issue(c);
        }
        // The paths first: nothing runs for one no checkout may hold.
        for (n, (path, _)) in files.iter().enumerate() {
            let at = TreePath::from(path);
            if at.is_repository_metadata() || lookalike(&at) {
                return Err(failed(format!(
                    "file {n} is repository metadata or .git on another file system: {}",
                    shown(at.as_bytes())
                )));
            }
        }
        let store = &c.store.dir;
        // Every entry of the tree by path, directories (`040000`) included.
        let out = self.git(
            Call::on(store),
            &[
                os("ls-tree"),
                os("-r"),
                os("-t"),
                os("-z"),
                os("--full-tree"),
                os(&c.tree),
            ],
        )?;
        let mut modes: BTreeMap<Vec<u8>, String> = ls_tree(&out)?
            .into_iter()
            .map(|e| (e.path, e.mode))
            .collect();
        const DIRECTORY: &str = "040000";
        let mut wanted = Vec::with_capacity(files.len());
        for (n, (path, _)) in files.iter().enumerate() {
            let raw = path.as_str().as_bytes();
            // `update-index --index-info` would replace a file by a
            // directory, or a directory by a file, without a word: each
            // conflict is refused here, the files given before included.
            for (at, _) in raw.iter().enumerate().filter(|(_, b)| **b == b'/') {
                match modes.get(&raw[..at]) {
                    Some(mode) if mode != DIRECTORY => {
                        return Err(failed(format!(
                            "file {n} lies beneath a file or a symlink: {}",
                            shown(raw)
                        )));
                    }
                    Some(_) => {}
                    None => {
                        modes.insert(raw[..at].to_vec(), String::from(DIRECTORY));
                    }
                }
            }
            let mode = match modes.get(raw).map(String::as_str) {
                Some(mode @ ("100644" | "100755")) => mode.to_owned(),
                Some(other) => {
                    return Err(failed(format!(
                        "file {n} is an entry of mode {other:?}, not a regular file: {}",
                        shown(raw)
                    )));
                }
                None => String::from("100644"),
            };
            modes.insert(raw.to_vec(), mode.clone());
            wanted.push(mode);
        }
        // The blobs, by one `hash-object` over files of a fresh directory.
        let tmp = self.fresh("tmp")?;
        let mut listed = Vec::new();
        for (n, (_, bytes)) in files.iter().enumerate() {
            let blob = tmp.path.join(format!("blob-{n}"));
            fs::write(&blob, bytes)
                .map_err(|e| failed(format!("cannot write the content of file {n}: {e}")))?;
            listed.extend_from_slice(blob.as_os_str().as_encoded_bytes());
            listed.push(b'\n');
        }
        let oids = self.git(
            Call {
                stdin: Some(&listed),
                ..Call::on(store)
            },
            &[
                os("hash-object"),
                os("-w"),
                os("--no-filters"),
                os("--stdin-paths"),
            ],
        )?;
        let oids: Vec<&str> = std::str::from_utf8(&oids)
            .map_err(|_| failed("git hash-object printed non-UTF-8"))?
            .lines()
            .collect();
        if oids.len() != files.len() {
            return Err(failed(format!(
                "git hash-object printed {} object ids for {} files",
                oids.len(),
                files.len()
            )));
        }
        let mut info = Vec::new();
        for (((path, _), mode), oid) in files.iter().zip(&wanted).zip(&oids) {
            info.extend_from_slice(format!("{mode} {oid}\t").as_bytes());
            info.extend_from_slice(path.as_str().as_bytes());
            info.push(0);
        }
        let index = tmp.path.join("index");
        let indexed = || Call {
            index: Some(&index),
            ..Call::on(store)
        };
        self.git(indexed(), &[os("read-tree"), os(&c.tree)])?;
        self.git(
            Call {
                stdin: Some(&info),
                ..indexed()
            },
            &[os("update-index"), os("-z"), os("--index-info")],
        )?;
        let tree = self.line(indexed(), &[os("write-tree")])?;
        self.carried(store, &tree, "the files")?;
        self.issue(Checkout {
            store: Arc::clone(&c.store),
            tree,
        })
    }

    fn snapshot(&self, id: &CheckoutId) -> Result<Vec<u8>, GitError> {
        let c = self.checkout(id)?;
        let store = &c.store.dir;
        let out = self.git(
            Call::on(store),
            &[
                os("ls-tree"),
                os("-r"),
                os("-z"),
                os("--full-tree"),
                os(&c.tree),
            ],
        )?;
        let mut files = Vec::new();
        let mut oids = Vec::new();
        for entry in ls_tree(&out)? {
            let kind = match entry.mode.as_str() {
                // Not in the snapshot, but `diff` reads its path and
                // `apply` checks it: the same refusals, before anything is
                // written.
                "160000" => {
                    refuse_lookalike(&tree_path(&entry.path)?)?;
                    continue;
                }
                "100644" => Kind::File,
                "100755" => Kind::Executable,
                "120000" => Kind::Symlink,
                other => {
                    return Err(failed(format!(
                        "the tree has an entry of mode {other:?}, which a workspace cannot carry"
                    )));
                }
            };
            let path = tree_path(&entry.path)?;
            if path.is_repository_metadata() {
                return Err(failed(format!(
                    "the tree holds repository metadata at {}",
                    shown(path.as_bytes())
                )));
            }
            // `diff` refuses these names, so a checkout that holds one
            // could never return a diff.
            refuse_lookalike(&path)?;
            files.push((path, kind));
            oids.push(entry.oid);
        }
        let blobs = self.blobs(store, &oids)?;
        let generated = self.generated_git(&c.store)?;
        // Both lists are in path order (`ls-tree -r` lists a tree in the
        // byte order of full paths); merging keeps git's order as it came,
        // so a listing out of order still fails in `from_sorted`.
        let mut tree = files
            .into_iter()
            .zip(blobs)
            .map(|((p, k), d)| (p, k, d))
            .peekable();
        let mut git = generated.into_iter().peekable();
        let mut merged = Vec::new();
        loop {
            let take_tree = match (tree.peek(), git.peek()) {
                (Some(t), Some(g)) => t.0.as_bytes() < g.0.as_bytes(),
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => break,
            };
            let next = if take_tree { tree.next() } else { git.next() };
            merged.extend(next);
        }
        Workspace::from_sorted(merged, self.max_nodes)
            .map(|w| w.encode())
            .map_err(|e| failed(format!("the checkout is not a workspace: {e}")))
    }

    fn diff(&self, id: &CheckoutId, workspace: &[u8]) -> Result<Vec<u8>, GitError> {
        let c = self.checkout(id)?;
        let store = &c.store.dir;
        let workspace = Workspace::decode(workspace, self.max_nodes)
            .map_err(|e| failed(format!("the workspace is refused: {e}")))?
            .without_metadata();
        // Before anything is written: on a case-insensitive scratch
        // directory git would read `sub/.GIT` as `sub/.git` while it walks
        // the tree, before its own path checks see the name.
        if let Some((path, _, _)) = workspace.iter().find(|(p, _, _)| lookalike(p)) {
            return Err(failed(format!(
                "the workspace has a path that is .git on another file system: {}",
                shown(path.as_bytes())
            )));
        }
        let gitlinks = self.gitlinks(store, &c.tree)?;
        let scratch = self.fresh("scratch")?;
        let tmp = self.fresh("tmp")?;
        materialize(
            &workspace,
            &scratch.path,
            &gitlinks,
            self.max_nodes,
            Metadata::Refuse,
        )
        .map_err(|e| failed(format!("the workspace cannot be written: {e}")))?;
        let index = tmp.path.join("index");
        // The workspace's blobs and trees go here and are removed with
        // `tmp`; the store is only read.
        let objects = tmp.path.join("objects");
        private_dir(&objects)
            .map_err(|e| failed(format!("cannot create an object directory: {e}")))?;
        let throwaway = || Call {
            objects: Some(&objects),
            ..Call::on(store)
        };
        let in_tree = || Call {
            work_tree: Some(&scratch.path),
            index: Some(&index),
            ..throwaway()
        };
        self.git(in_tree(), &[os("read-tree"), os(&c.tree)])?;
        self.git(in_tree(), &[os("add"), os("-A")])?;
        let new = self.line(
            Call {
                index: Some(&index),
                ..throwaway()
            },
            &[os("write-tree")],
        )?;
        if new == c.tree {
            return Ok(Vec::new());
        }
        self.git(
            throwaway(),
            &[
                os("diff-tree"),
                os("-r"),
                os("-p"),
                os("--binary"),
                os("--full-index"),
                os("--no-renames"),
                os("--no-ext-diff"),
                os("--no-textconv"),
                os("--no-color"),
                os("--src-prefix=a/"),
                os("--dst-prefix=b/"),
                os(&c.tree),
                os(&new),
            ],
        )
    }

    fn changes_between(&self, from: &[u8], to: &[u8]) -> Result<WorkspaceChanges, GitError> {
        // Without `without_metadata`: a `.git` an open wrote is a write too.
        let decode = |bytes: &[u8], which: &str| {
            Workspace::decode(bytes, self.max_nodes)
                .map_err(|e| failed(format!("the {which} workspace is refused: {e}")))
        };
        let before = decode(from, "first")?;
        let after = decode(to, "second")?;
        Ok(workspace_changes(&before, &after))
    }

    fn apply(&self, id: &CheckoutId, diff: &[u8]) -> Result<CheckoutId, GitError> {
        let c = self.checkout(id)?;
        if diff.is_empty() {
            return self.issue(c);
        }
        let store = &c.store.dir;
        let tmp = self.fresh("tmp")?;
        let index = tmp.path.join("index");
        let indexed = || Call {
            index: Some(&index),
            ..Call::on(store)
        };
        self.git(indexed(), &[os("read-tree"), os(&c.tree)])?;
        self.git(
            Call {
                stdin: Some(diff),
                ..indexed()
            },
            &[os("apply"), os("--cached"), os("--whitespace=nowarn")],
        )?;
        let tree = self.line(indexed(), &[os("write-tree")])?;
        self.carried(store, &tree, "the diff")?;
        self.issue(Checkout {
            store: Arc::clone(&c.store),
            tree,
        })
    }

    fn patch_between(
        &self,
        base: &CheckoutId,
        after: &CheckoutId,
    ) -> Result<Result<Patch, UnreadablePath>, GitError> {
        // Both handles before any process starts.
        let from = self.checkout(base)?;
        let to = self.checkout(after)?;
        let before = self.listing(&from, "base")?;
        let now = self.listing(&to, "after")?;
        let joined = join(&before, &now);
        let links: Vec<&Listed> = before.iter().filter(|l| l.mode == Mode::Symlink).collect();
        // The paths as text first: an unreadable one is the answer, and no
        // blob needs reading for it (ADR-018, D5).
        let mut paths = Vec::with_capacity(joined.len());
        for (index, j) in joined.iter().enumerate() {
            match String::from_utf8(j.path.clone()) {
                Ok(text) => paths.push(text),
                Err(_) => return Ok(Err(UnreadablePath::Change { index })),
            }
        }
        let mut link_paths = Vec::with_capacity(links.len());
        for (index, l) in links.iter().enumerate() {
            match String::from_utf8(l.path.clone()) {
                Ok(text) => link_paths.push(text),
                Err(_) => return Ok(Err(UnreadablePath::BaseLink { index })),
            }
        }
        // Each side from its own store: two fetches make two stores. The
        // base's batch holds the before sides, then the link targets.
        let mut base_ids = blob_ids(joined.iter().map(|j| &j.before));
        base_ids.extend(links.iter().map(|l| l.oid.clone()));
        let after_ids = blob_ids(joined.iter().map(|j| &j.after));
        let mut base_blobs = self.blobs(&from.store.dir, &base_ids)?.into_iter();
        let mut after_blobs = self.blobs(&to.store.dir, &after_ids)?.into_iter();
        let mut changes = Vec::with_capacity(joined.len());
        for (j, path) in joined.iter().zip(paths) {
            changes.push(Change {
                path,
                before: side_entry(&j.before, &mut base_blobs)?,
                after: side_entry(&j.after, &mut after_blobs)?,
            });
        }
        let mut base_links = Vec::with_capacity(links.len());
        for path in link_paths {
            let target = base_blobs.next().ok_or_else(|| {
                failed("git cat-file --batch returned fewer blobs than asked for")
            })?;
            base_links.push(BaseLink { path, target });
        }
        Ok(Ok(Patch {
            changes,
            base_links,
        }))
    }

    fn push(
        &self,
        id: &CheckoutId,
        branch: &BranchName,
        commit: &CommitInfo,
    ) -> Result<CommitSha, GitError> {
        let c = self.checkout(id)?;
        let store = &c.store;
        let repo = &store.url;
        let url = repo.as_str();
        // Checked again, as at `fetch_base`: the URL reaches git after `--`
        // only.
        let remote = self
            .transports
            .remote(url)
            .map_err(|problem| failed(format!("the repository URL is refused: {problem}")))?;
        let refname = format!("refs/heads/{}", branch.as_str());
        // Before any process starts: a credentials failure starts none.
        let first = self.authorization(repo)?;
        let new = self.line(
            Call {
                stdin: Some(commit.message().as_bytes()),
                identity: Some(commit),
                ..Call::on(&store.dir)
            },
            &[
                os("commit-tree"),
                os(&c.tree),
                os("-p"),
                os(&store.base),
                os("-F"),
                os("-"),
            ],
        )?;
        let sha = CommitSha::parse(&new)
            .map_err(|_| failed("git commit-tree printed something other than a commit id"))?;
        let refs = self.git(
            Call {
                authorization: scoped(url, first.as_deref()),
                ..Call::on(&store.dir)
            },
            &[
                os("ls-remote"),
                os("--refs"),
                os("--"),
                os(url),
                os(&refname),
            ],
        )?;
        if tip_of(&refs, &refname).is_some() {
            return Err(GitError::BranchExists);
        }
        // The empty lease means "must not exist": a branch created since
        // `ls-remote` is refused by the remote, never overwritten.
        let lease = format!("--force-with-lease={refname}:");
        let refspec = format!("{new}:{refname}");
        let value = self.authorization(repo)?;
        // A local repository runs its receiving side here, as this user;
        // a server's hooks and settings are its own (ADR-133).
        let receive_pack = match remote {
            Remote::File => Some(local_receive_pack()),
            Remote::Https => None,
        };
        let mut args = vec![os("push"), os("--porcelain"), os("--no-verify")];
        args.extend(receive_pack.as_deref().map(os));
        args.extend([os(&lease), os("--"), os(url), os(&refspec)]);
        let pushed = self.git(
            Call {
                authorization: scoped(url, value.as_deref()),
                ..Call::on(&store.dir)
            },
            &args,
        );
        if let Err(error) = pushed {
            // Evidence decides, as in `fetch_base`: the branch now holds
            // another commit (it was created in between) or ours (the push
            // landed and only its answer was lost). Anything else, a failed
            // lookup included, is the push's own error.
            return match self.remote_tip(repo, &store.dir, &refname) {
                Ok(Some(tip)) if tip == new => Ok(sha),
                Ok(Some(_)) => Err(GitError::BranchExists),
                _ => Err(error),
            };
        }
        Ok(sha)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ls_tree_parses_records() {
        let out = b"100644 blob abc\ta b\x00160000 commit def\tmod\x00";
        let entries = ls_tree(out).expect("parses");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].path, b"a b");
        assert_eq!(entries[1].mode, "160000");
        assert!(ls_tree(b"").expect("empty").is_empty());
        for bad in [
            &b"100644 blob abc a\0"[..],
            b"100644 blob\tabc\0",
            b"100644 blob abc\ta",
        ] {
            assert!(ls_tree(bad).is_err(), "{bad:?}");
        }
    }

    /// A detail names a UTF-8 path as before and any other with its bytes
    /// escaped, so it is lossless and ASCII-safe (ADR-018, D4).
    #[test]
    fn details_render_paths_losslessly() {
        assert_eq!(shown(b"a\\b"), "\"a\\\\b\"");
        assert_eq!(shown(" ".as_bytes()), "\" \"");
        assert_eq!(shown("\u{17E}".as_bytes()), "\"\u{17E}\"");
        assert_eq!(shown(b".g\xffit"), "\".g\\xffit\"");
        assert_eq!(shown(b"x\xff\"\\"), "\"x\\xff\\\"\\\\\"");
        let detail = match tree_path(b"a//b") {
            Err(GitError::Failed { detail }) => detail,
            other => panic!("{other:?}"),
        };
        assert!(detail.contains("\"a//b\" (EmptyComponent)"), "{detail}");
        let detail = match refuse_lookalike(&TreePath::parse(b".g\xffit").expect("a tree path")) {
            Err(GitError::Failed { detail }) => detail,
            other => panic!("{other:?}"),
        };
        assert!(detail.contains("\\xff"), "{detail}");
    }

    fn listing(out: &[u8], max: usize) -> Result<Vec<Listed>, GitError> {
        listed(ls_tree(out).expect("parses"), max, "base")
    }

    /// A mode outside the four a patch can carry is `Failed`, wherever it
    /// sits in the listing; the four map to their kinds (ADR-023, D4).
    #[test]
    fn merge_join_refuses_unknown_mode() {
        for mode in ["040000", "100664", "120755", "000000", "644", "x"] {
            let out = format!("100644 blob a1\ta\x00{mode} blob b1\tb\x00");
            let detail = match listing(out.as_bytes(), 10) {
                Err(GitError::Failed { detail }) => detail,
                other => panic!("{mode}: {:?}", other.map(|l| l.len())),
            };
            assert!(detail.contains(&format!("{mode:?}")), "{detail}");
        }
        let out =
            b"100644 blob a\ta\x00100755 blob b\tb\x00120000 blob c\tc\x00160000 commit d\td\x00";
        let modes: Vec<Mode> = listing(out, 10)
            .expect("the four modes")
            .into_iter()
            .map(|l| l.mode)
            .collect();
        assert_eq!(
            modes,
            [Mode::File, Mode::Executable, Mode::Symlink, Mode::Gitlink]
        );
    }

    /// A listing that is not strictly ascending in the byte order of the
    /// full paths (a duplicate included) is `Failed`, so the merge join
    /// never pairs the wrong entries.
    #[test]
    fn merge_join_refuses_unsorted_listing() {
        for out in [
            &b"100644 blob a\tb\x00100644 blob a\ta\x00"[..],
            b"100644 blob a\ta\x00100644 blob b\ta\x00",
            b"100644 blob a\ta/b\x00100644 blob a\ta.c\x00",
        ] {
            let detail = match listing(out, 10) {
                Err(GitError::Failed { detail }) => detail,
                other => panic!("{out:?}: {:?}", other.map(|l| l.len())),
            };
            assert!(detail.contains("ascending"), "{detail}");
        }
        // git's own order: `a.c` sorts before the directory `a`.
        assert!(listing(b"100644 blob a\ta.c\x00100644 blob a\ta/b\x00", 10).is_ok());
        // A path a tree cannot hold is refused too.
        assert!(listing(b"100644 blob a\ta//b\x00", 10).is_err());
    }

    /// The node cap bounds the entries of one listing.
    #[test]
    fn merge_join_entry_cap() {
        let out = b"100644 blob a\ta\x00100644 blob b\tb\x00";
        assert!(listing(out, 2).is_ok());
        let detail = match listing(out, 1) {
            Err(GitError::Failed { detail }) => detail,
            other => panic!("{:?}", other.map(|l| l.len())),
        };
        assert!(
            detail.contains("2 entries, more than the cap of 1"),
            "{detail}"
        );
    }

    /// The join pairs equal paths, keeps only differing ones and takes the
    /// head and the tail of either side.
    #[test]
    fn merge_join_pairs_paths() {
        let base = listing(
            b"100644 blob 1\tb\x00100644 blob 2\tc\x00100755 blob 3\td\x00100644 blob 4\ty\x00",
            10,
        )
        .expect("base");
        let after = listing(
            b"100644 blob 0\ta\x00100644 blob 1\tb\x00100644 blob 9\tc\x00100644 blob 3\td\x00",
            10,
        )
        .expect("after");
        let got: Vec<(Vec<u8>, Side, Side)> = join(&base, &after)
            .into_iter()
            .map(|j| (j.path, j.before, j.after))
            .collect();
        let side = |mode, oid: &str| Some((mode, oid.to_owned()));
        assert_eq!(
            got,
            [
                (b"a".to_vec(), None, side(Mode::File, "0")),
                (b"c".to_vec(), side(Mode::File, "2"), side(Mode::File, "9")),
                (
                    b"d".to_vec(),
                    side(Mode::Executable, "3"),
                    side(Mode::File, "3")
                ),
                (b"y".to_vec(), side(Mode::File, "4"), None),
            ]
        );
    }

    #[test]
    fn tip_of_matches_the_whole_ref() {
        let a = "0123456789abcdef0123456789abcdef01234567";
        let refs = format!(
            "{a}\trefs/heads/boneli/ab\n1111111111111111111111111111111111111111\trefs/heads/boneli/a\n"
        );
        assert_eq!(
            tip_of(refs.as_bytes(), "refs/heads/boneli/a").as_deref(),
            Some("1111111111111111111111111111111111111111")
        );
        assert_eq!(tip_of(refs.as_bytes(), "refs/heads/boneli/a/b"), None);
        assert_eq!(tip_of(refs.as_bytes(), "heads/boneli/a"), None);
        // A tail match of `ls-remote`'s pattern is not the ref.
        let tail = format!("{a}\trefs/x/refs/heads/boneli/a\n");
        assert_eq!(tip_of(tail.as_bytes(), "refs/heads/boneli/a"), None);
        assert_eq!(tip_of(b"", "refs/heads/boneli/a"), None);
    }

    #[test]
    fn advertises_matches_whole_ids() {
        let a = "0123456789abcdef0123456789abcdef01234567";
        let refs = format!("{a}\tHEAD\n{a}\trefs/heads/main\n");
        assert!(advertises(refs.as_bytes(), a));
        assert!(!advertises(refs.as_bytes(), &a[..39]));
        assert!(!advertises(b"", a));
        // A ref name is not an id.
        let named = format!("1111111111111111111111111111111111111111\trefs/heads/{a}\n");
        assert!(!advertises(named.as_bytes(), a));
    }

    /// A workspace of `entries`, given in any order.
    fn workspace(entries: &[(&[u8], Kind, &[u8])]) -> Workspace {
        let mut list: Vec<(TreePath, Kind, Vec<u8>)> = entries
            .iter()
            .map(|(p, kind, data)| {
                (
                    TreePath::parse(p).expect("a tree path"),
                    *kind,
                    data.to_vec(),
                )
            })
            .collect();
        list.sort_by(|a, b| a.0.cmp(&b.0));
        Workspace::from_sorted(list, usize::MAX).expect("a workspace")
    }

    fn paths(list: &[&[u8]]) -> Vec<TreePath> {
        list.iter()
            .map(|p| TreePath::parse(p).expect("a tree path"))
            .collect()
    }

    fn changes(changed: &[&[u8]], removed: &[&[u8]], added: &[&[u8]]) -> WorkspaceChanges {
        WorkspaceChanges {
            changed: paths(changed),
            removed: paths(removed),
            added: paths(added),
            added_links: Vec::new(),
        }
    }

    /// A file that becomes a folder is the file removed and the path beneath
    /// it added, and back the other way (ADR-079, D3). `a-c` sorts between
    /// `a` and `a/b` (`-` is 0x2D, `/` 0x2F), so the walk must interleave.
    #[test]
    fn changes_between_file_to_folder() {
        let file = workspace(&[
            (b"a", Kind::File, b"x"),
            (b"a-c", Kind::File, b"c"),
            (b"z", Kind::File, b"z"),
        ]);
        let folder = workspace(&[
            (b"a-c", Kind::File, b"c"),
            (b"a/b", Kind::File, b"x"),
            (b"z", Kind::File, b"z"),
        ]);
        assert_eq!(
            workspace_changes(&file, &folder),
            changes(&[], &[b"a"], &[b"a/b"])
        );
        assert_eq!(
            workspace_changes(&folder, &file),
            changes(&[], &[b"a/b"], &[b"a"])
        );
        assert!(workspace_changes(&file, &file).is_empty());
    }

    /// The walk goes by the bytes of the whole path, the order of the
    /// entries, not by path components, where `a/b` comes before `a-c`: a
    /// walk in that order reports the unchanged `a/b` as added and removed
    /// (ADR-079, D3).
    #[test]
    fn changes_between_walks_in_byte_order() {
        let both = workspace(&[(b"a-c", Kind::File, b"c"), (b"a/b", Kind::File, b"x")]);
        let one = workspace(&[(b"a/b", Kind::File, b"x")]);
        assert_eq!(workspace_changes(&both, &one), changes(&[], &[b"a-c"], &[]));
        assert_eq!(workspace_changes(&one, &both), changes(&[], &[], &[b"a-c"]));
    }

    /// Repository metadata is reported like any other path, unlike in
    /// `diff`: an added `.git/config` and a changed nested `sub/.git/HEAD`
    /// (ADR-079, D3).
    #[test]
    fn changes_between_reports_repository_metadata() {
        let from = workspace(&[
            (b"src/a.ts", Kind::File, b"a"),
            (b"sub/.git/HEAD", Kind::File, b"ref: refs/heads/main\n"),
        ]);
        let to = workspace(&[
            (b".git/config", Kind::File, b"[core]\n\tfsmonitor = x\n"),
            (b"src/a.ts", Kind::File, b"a"),
            (b"sub/.git/HEAD", Kind::File, b"ref: refs/heads/other\n"),
        ]);
        assert_eq!(
            workspace_changes(&from, &to),
            changes(&[b"sub/.git/HEAD"], &[], &[b".git/config"])
        );
    }

    /// A path whose kind alone changes is changed: a mode flip with the same
    /// bytes, a file turned into a symlink whose target is the file's old
    /// content, and a symlink retargeted (ADR-079, D3).
    #[test]
    fn changes_between_reports_kind_changes() {
        let from = workspace(&[
            (b"link", Kind::Symlink, b"a"),
            (b"run.sh", Kind::File, b"echo\n"),
            (b"same", Kind::Executable, b"x"),
            (b"to-link", Kind::File, b"target"),
        ]);
        let to = workspace(&[
            (b"link", Kind::Symlink, b"b"),
            (b"run.sh", Kind::Executable, b"echo\n"),
            (b"same", Kind::Executable, b"x"),
            (b"to-link", Kind::Symlink, b"target"),
        ]);
        assert_eq!(
            workspace_changes(&from, &to),
            changes(&[b"link", b"run.sh", b"to-link"], &[], &[])
        );
    }

    /// An added symlink is in both lists, with the bytes of its target as
    /// they are, not UTF-8 ones, an absolute one and one in repository
    /// metadata included, in the order of the paths; an added file is in
    /// one (ADR-121, R7).
    #[test]
    fn added_links_hold_path_and_target() {
        let from = workspace(&[(b"src/a.ts", Kind::File, b"a")]);
        let to = workspace(&[
            (b".git/l", Kind::Symlink, b"/"),
            (b"gen", Kind::Symlink, b"./src//../src"),
            (b"gen-file", Kind::File, b"src"),
            (b"src/a.ts", Kind::File, b"a"),
            (b"src/run", Kind::Executable, b"src"),
            (b"src/z", Kind::Symlink, b"\xff\xfe"),
            (b"z\xff", Kind::Symlink, b"a"),
        ]);
        let mut want = changes(
            &[],
            &[],
            &[
                b".git/l",
                b"gen",
                b"gen-file",
                b"src/run",
                b"src/z",
                b"z\xff",
            ],
        );
        let links: [(&[u8], &[u8]); 4] = [
            (b".git/l", b"/"),
            (b"gen", b"./src//../src"),
            (b"src/z", b"\xff\xfe"),
            (b"z\xff", b"a"),
        ];
        want.added_links = links
            .iter()
            .map(|(path, target)| AddedLink {
                path: TreePath::parse(path).expect("a tree path"),
                target: target.to_vec(),
            })
            .collect();
        assert_eq!(workspace_changes(&from, &to), want);
    }

    /// A symlink both workspaces hold, retargeted or not, one a file
    /// became, one that became a file and one that is gone are no added
    /// link (ADR-121): `changed` and `removed` name them.
    #[test]
    fn changed_and_removed_links_are_not_added() {
        let from = workspace(&[
            (b"gone", Kind::Symlink, b"x"),
            (b"moved", Kind::Symlink, b"x"),
            (b"same", Kind::Symlink, b"x"),
            (b"to-file", Kind::Symlink, b"x"),
            (b"to-link", Kind::File, b"x"),
        ]);
        let to = workspace(&[
            (b"moved", Kind::Symlink, b"y"),
            (b"same", Kind::Symlink, b"x"),
            (b"to-file", Kind::File, b"x"),
            (b"to-link", Kind::Symlink, b"x"),
        ]);
        assert_eq!(
            workspace_changes(&from, &to),
            changes(&[b"moved", b"to-file", b"to-link"], &[b"gone"], &[])
        );
    }

    /// Paths compare by their bytes, with no normalisation: a zero-width
    /// space, a Cyrillic `е` (U+0435), a trailing space and another case
    /// are other paths, and so is a name that is not UTF-8 next to its
    /// U+FFFD rendering (ADR-079, D3).
    #[test]
    fn changes_between_is_byte_exact() {
        let original: &[u8] = b"vitest.config.mts";
        let lookalikes: [&[u8]; 4] = [
            "vitest.config.mts\u{200B}".as_bytes(),
            "vit\u{0435}st.config.mts".as_bytes(),
            b"vitest.config.mts ",
            b"Vitest.config.mts",
        ];
        let from = workspace(&[(original, Kind::File, b"export {}\n")]);
        for lookalike in lookalikes {
            let to = workspace(&[(lookalike, Kind::File, b"export {}\n")]);
            assert_eq!(
                workspace_changes(&from, &to),
                changes(&[], &[original], &[lookalike]),
                "{lookalike:?}"
            );
        }
        let raw = workspace(&[(b"x\xff", Kind::File, b"x")]);
        let rendered = workspace(&[("x\u{FFFD}".as_bytes(), Kind::File, b"x")]);
        assert_eq!(
            workspace_changes(&raw, &rendered),
            changes(&[], &[b"x\xff"], &["x\u{FFFD}".as_bytes()])
        );
    }
}
