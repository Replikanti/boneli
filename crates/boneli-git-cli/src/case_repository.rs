//! The case repository rule (ADR-100 D11, ADR-113, ADR-117, ADR-120,
//! ADR-127, ADR-131): which local git repositories a build of benchmark
//! cases may push into. A build creates two branches per case, so a case
//! must live in a repository of its own: never in the repository the build
//! runs from ("this repository" below, named by a checkout of it), nor in
//! one whose git directories share a write path or a file with its git
//! directories or lead into one of its working trees, nor in one whose
//! configuration lets a push write a working tree.
//!
//! [`repository_rule`] judges a case's URL against [`Outside`], the
//! directories a case must lie outside of; [`working_trees`] gives the
//! checkouts among them. [`working_tree_root`] and [`holds_one_of`] are
//! what a caller needs to know another clone of a project (ADR-119, D3).
//! Every function that asks git takes the program's
//! absolute path, as [`crate::GitCliConfig::git`] is given; none searches
//! `PATH`.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirEntryExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use boneli_app::RepoUrl;
use boneli_domain::CommitSha;
use boneli_sys::Error as SysError;
use boneli_sys::fs::mount_id;
use boneli_sys::places::Mounts;

/// Why a case repository is refused before any fetch (ADR-100, D11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RepoRule {
    /// Not `file:///` followed by an absolute path.
    NotFileUrl,
    /// The URL's path has a `%`: git decodes percent escapes, so it could
    /// push into another repository than the one judged (ADR-131).
    PercentInUrl,
    /// Nothing at the path, or it cannot be resolved.
    Missing,
    /// Neither a git repository's working tree nor a bare repository.
    NotGit,
    /// Owned by another user.
    OtherOwner,
    /// This repository's git directory: the case path, a directory above
    /// it, or the git or common directory git resolves at the case path
    /// is one of this repository's git directories or beneath one, by
    /// identity (device and inode); or a push to the case writes through a
    /// link or a bind mount in its git directories, or
    /// through its `packed-refs`, into this repository's (ADR-113). A
    /// file that is this repository's under a name of the case's own is
    /// [`RepoRule::SharesFile`].
    ThisRepository,
    /// A file in the case's git directories, or one a link there leads
    /// to, has the device and inode of a file in this repository's git
    /// directories, or of one a link there leads to: a hard link of it, a
    /// bind mount, or one file elsewhere that both link to (ADR-120).
    /// Or it is a hard link of a file in one of this repository's working
    /// trees (ADR-127). Files beneath the case's own object store, which a
    /// local `git clone` hard-links, do not count.
    SharesFile,
    /// A push to the case reaches a working tree of this repository through
    /// a link or a bind mount in its git directories, or one of these
    /// directories lies in a working tree itself (ADR-127).
    LeadsIntoWorkingTree,
    /// Whether the rule above, or [`RepoRule::SharesFile`] for a file of a
    /// working tree, holds cannot be told: the mount table does not say
    /// where a path lies, or the working trees cannot be searched whole
    /// (ADR-127).
    TreesUncompared,
    /// git resolves no git directory at the case path (the push would
    /// fail anyway), so the rule above cannot be judged.
    GitDirUnresolved,
    /// A path a push writes through in the case's git directories, or the
    /// same paths of this repository's, cannot be read: a link that
    /// resolves to nothing or loops, a directory that cannot be listed,
    /// more directories than the walk reads (ADR-113, D4 and D5), a file
    /// in a folder that can be listed but not searched (ADR-120), or a
    /// case whose entries vanish under every one of [`WALK_ATTEMPTS`]
    /// walks (ADR-117).
    GitDirUnreadable,
    /// The case's configuration names where git keeps its refs
    /// (`extensions.refStorage` with a path): a push would write them
    /// there, wherever that is (ADR-113, D6).
    RefStoreNamed,
    /// The case's configuration lets a push write a working tree:
    /// `receive.denyCurrentBranch` has the value `updateInstead`. Which
    /// working tree that would be is not judged (ADR-131).
    PushUpdatesWorkingTree,
    /// Inside the target directory.
    InsideTarget,
    /// Inside a working tree of this repository.
    InsideWorkingTree,
    /// Inside the case set.
    InsideCaseSet,
    /// Inside the work directory.
    InsideWork,
}

impl RepoRule {
    /// The rule's fixed name.
    pub fn name(self) -> &'static str {
        match self {
            RepoRule::NotFileUrl => "not a file:/// URL",
            RepoRule::PercentInUrl => "named by a URL with a %, which git decodes",
            RepoRule::Missing => "missing",
            RepoRule::NotGit => "not a git repository",
            RepoRule::OtherOwner => "owned by another user",
            RepoRule::ThisRepository => "this repository's git directory",
            RepoRule::SharesFile => "a file in its git directories is also this repository's",
            RepoRule::LeadsIntoWorkingTree => {
                "a path in its git directories leads into a working tree of this repository"
            }
            RepoRule::TreesUncompared => "cannot be compared with this repository's working trees",
            RepoRule::GitDirUnresolved => "git resolves no git directory there",
            RepoRule::GitDirUnreadable => "a path git writes in a git directory cannot be read",
            RepoRule::RefStoreNamed => "its configuration names where git keeps its refs",
            RepoRule::PushUpdatesWorkingTree => {
                "its configuration lets a push write a working tree"
            }
            RepoRule::InsideTarget => "inside the target directory",
            RepoRule::InsideWorkingTree => "inside a working tree of this repository",
            RepoRule::InsideCaseSet => "inside the case set",
            RepoRule::InsideWork => "inside the work directory",
        }
    }
}

/// What a case repository must lie outside of.
#[derive(Clone, Debug)]
pub struct Outside {
    /// The user's uid, the case repository's owner.
    pub uid: Option<u32>,
    /// This repository's git directory and common git directory, resolved
    /// ([`git_dirs`]).
    pub git_dirs: Vec<PathBuf>,
    /// The target directory of the checkout's build.
    pub target: PathBuf,
    /// This repository's working trees ([`working_trees`]).
    pub trees: Vec<PathBuf>,
    /// The case set.
    pub cases: PathBuf,
    /// The work directory.
    pub work: PathBuf,
}

impl Outside {
    /// The directories of a build from `checkout`, resolved where they
    /// exist; the case set `cases` and the work directory `work` are given
    /// resolved. Fails as [`working_trees`] and [`git_dirs`] do, so a
    /// checkout that exists but cannot be told is never taken as one
    /// without a repository. A `checkout` that does not exist is the
    /// caller's to rule out.
    pub fn of(
        git: &Path,
        checkout: &Path,
        target: &Path,
        cases: &Path,
        work: &Path,
    ) -> Result<Outside, &'static str> {
        let resolve = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
        let trees = working_trees(git, checkout)?;
        Ok(Outside {
            uid: fs::metadata("/proc/self").ok().map(|m| m.uid()),
            git_dirs: git_dirs(git, checkout)?,
            target: resolve(target),
            trees: trees.iter().map(|t| resolve(t)).collect(),
            cases: cases.to_path_buf(),
            work: work.to_path_buf(),
        })
    }
}

/// Why the working tree a directory lies in cannot be told.
const NO_ROOT: &str = "cannot tell the repository's working trees: git cannot read it";

/// The root of the working tree `dir` lies in, resolved, as git finds it
/// from there (`rev-parse --show-toplevel`) in a plain environment (no
/// inherited `GIT_*`, no user or system configuration); `None` where
/// there is no working tree: git finds no repository, or only a bare
/// one's own directory. Anything else is an error: git says why it found
/// none and only those two answers count, and a `.git` at `dir` or above
/// it that git passed over is a repository that cannot be read, not none.
pub fn working_tree_root(git: &Path, dir: &Path) -> Result<Option<PathBuf>, &'static str> {
    let resolved = dir.canonicalize().map_err(|_| NO_ROOT)?;
    let out = plain_git(git, &resolved)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .map_err(|_| NO_ROOT)?;
    if out.status.success() {
        let root = out
            .stdout
            .strip_suffix(b"\n")
            .filter(|r| !r.is_empty())
            .ok_or(NO_ROOT)?;
        return Path::new(OsStr::from_bytes(root))
            .canonicalize()
            .map(Some)
            .map_err(|_| NO_ROOT);
    }
    let none = [
        &b"fatal: not a git repository"[..],
        b"fatal: this operation must be run in a work tree",
    ];
    if !none.iter().any(|n| out.stderr.starts_with(n)) {
        return Err(NO_ROOT);
    }
    for above in resolved.ancestors() {
        match fs::symlink_metadata(above.join(".git")) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            _ => return Err(NO_ROOT),
        }
    }
    Ok(None)
}

/// Every working tree of the repository `checkout` lies in a working tree
/// of, `checkout` itself or a directory beneath one: that tree's root, as
/// git finds it ([`working_tree_root`]); through its `.git` (a directory,
/// or in a linked worktree a file naming its git directory) the common
/// git directory (`commondir`), the main working tree beside a common
/// directory named `.git`, and every linked worktree the common directory
/// lists under `worktrees/<name>/gitdir`. A repository that cannot be read
/// is refused; a listed worktree that no longer exists is skipped by the
/// caller's `canonicalize`. A checkout in no working tree (a source
/// archive) is one of its own only.
pub fn working_trees(git: &Path, checkout: &Path) -> Result<Vec<PathBuf>, &'static str> {
    let root = working_tree_root(git, checkout)?;
    let checkout = root.as_deref().unwrap_or(checkout);
    let unreadable = |_| "cannot tell the repository's working trees: its .git is unreadable";
    let mut trees = vec![checkout.to_path_buf()];
    let dot_git = checkout.join(".git");
    let meta = match fs::metadata(&dot_git) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(trees),
        Err(e) => return Err(unreadable(e)),
    };
    let relative = |base: &Path, text: &str| -> PathBuf {
        let named = Path::new(text.trim_end_matches(['\n', '\r']));
        if named.is_absolute() {
            named.to_path_buf()
        } else {
            base.join(named)
        }
    };
    let git_dir = if meta.is_dir() {
        dot_git.clone()
    } else {
        let text = fs::read_to_string(&dot_git).map_err(unreadable)?;
        let named = text
            .strip_prefix("gitdir: ")
            .ok_or("cannot tell the repository's working trees: its .git file names no gitdir")?;
        relative(checkout, named)
    };
    let common = match fs::read_to_string(git_dir.join("commondir")) {
        Ok(text) => relative(&git_dir, &text),
        Err(e) if e.kind() == ErrorKind::NotFound => git_dir,
        Err(e) => return Err(unreadable(e)),
    };
    let common = common.canonicalize().map_err(unreadable)?;
    if common.file_name().is_some_and(|n| n == ".git")
        && let Some(main) = common.parent()
    {
        trees.push(main.to_path_buf());
    }
    match fs::read_dir(common.join("worktrees")) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.map_err(unreadable)?;
                match fs::read_to_string(entry.path().join("gitdir")) {
                    Ok(text) => {
                        let linked = relative(&entry.path(), &text);
                        if let Some(tree) = linked.parent() {
                            trees.push(tree.to_path_buf());
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    Err(e) => return Err(unreadable(e)),
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(unreadable(e)),
    }
    Ok(trees)
}

/// This repository's git directories as git itself finds them from
/// `checkout` (`rev-parse --git-dir --git-common-dir`) in a plain
/// environment, so an exported `GIT_DIR` never stands in for the
/// checkout's own: the plain clone's `.git`, a linked worktree's directory
/// and its common directory, a bare clone's own directory when the
/// checkout is a worktree of it, a separate git directory. Resolved. A
/// checkout without `.git` that git says it finds no repository from has
/// none; any other failure refuses the build, so the rule never runs
/// without them.
pub fn git_dirs(git: &Path, checkout: &Path) -> Result<Vec<PathBuf>, &'static str> {
    let why = "cannot tell this repository's git directory";
    let out = plain_git(git, checkout)
        .args([
            "rev-parse",
            "--path-format=absolute",
            "--git-dir",
            "--git-common-dir",
        ])
        .output()
        .map_err(|_| why)?;
    if !out.status.success() {
        let none = out.stderr.starts_with(b"fatal: not a git repository")
            && fs::symlink_metadata(checkout.join(".git"))
                .is_err_and(|e| e.kind() == ErrorKind::NotFound);
        return if none { Ok(Vec::new()) } else { Err(why) };
    }
    let mut dirs = Vec::new();
    for line in out.stdout.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        let dir = Path::new(OsStr::from_bytes(line))
            .canonicalize()
            .map_err(|_| why)?;
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    if dirs.is_empty() {
        return Err(why);
    }
    Ok(dirs)
}

/// The git and common directories git resolves at the case path `dir`,
/// as a push there would reach them: a `.git` directory, gitfile or link,
/// a bare directory, a `commondir` file, a moved linked worktree. Run in
/// a plain environment (no inherited `GIT_*`, no user or system
/// configuration) and with `dir`'s parent as the ceiling, so git looks
/// at `dir` alone and never at a repository above it. Resolved; `None`
/// when git resolves none or its answer is not two existing paths.
pub fn case_git_dirs(git: &Path, dir: &Path) -> Option<Vec<PathBuf>> {
    let out = case_git(git, dir)
        .args([
            "rev-parse",
            "--path-format=absolute",
            "--git-dir",
            "--git-common-dir",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let lines: Vec<&[u8]> = out
        .stdout
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() != 2 {
        return None;
    }
    lines
        .into_iter()
        .map(|l| Path::new(OsStr::from_bytes(l)).canonicalize().ok())
        .collect()
}

/// git at the case path `dir` in a plain environment (no inherited
/// `GIT_*`, no user or system configuration), with `dir`'s parent as the
/// ceiling, so git looks at `dir` alone.
fn case_git(git: &Path, dir: &Path) -> Command {
    let mut git = plain_git(git, dir);
    git.env("GIT_CEILING_DIRECTORIES", dir.parent().unwrap_or(dir));
    git
}

/// A home directory that cannot exist: nobody can make a name in `/proc`.
/// Not one beneath a file such as `/dev/null`: git resolves the home for
/// `includeIf "gitdir:~/..."` and ends on the "Not a directory" it gets
/// there, while a missing last name is a condition that does not hold.
const NO_HOME: &str = "/proc/no-home";

/// git at `dir` in a plain environment: no inherited `GIT_*`, no user or
/// system configuration, messages in English. The home is one that cannot
/// exist: without any, git dies on a `~/` path in the repository's own
/// configuration, and with the user's it would read what such a path
/// names.
fn plain_git(git: &Path, dir: &Path) -> Command {
    let mut git = Command::new(git);
    git.arg("-C")
        .arg(dir)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", NO_HOME)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("LC_ALL", "C")
        // Inherited, not `/dev/null`, which a root of its own may lack;
        // the commands run here read no input.
        .stdin(Stdio::inherit());
    git
}

/// Why a repository cannot be asked which commits it holds
/// ([`holds_one_of`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoAnswer {
    /// It is shallow: its history was cut, so an object it lacks may lie
    /// behind the cut.
    Shallow,
    /// It is a partial clone (a remote that promises objects): an object
    /// it lacks may have been left out, a commit among them
    /// (`--filter=object:type=tree`).
    Partial,
    /// git failed, warned beside its answer or gave another one.
    Unreadable,
}

/// Whether the repository at `dir` has the object of one of `commits`,
/// reachable from a ref or not: a fetch that made no ref, a history cut by
/// a replace ref and an alternate object store count. Asked of `dir` alone
/// in the plain environment of [`case_git_dirs`]. A shallow repository and
/// a partial clone are [`NoAnswer`] whatever they hold, and are told before
/// the objects are looked up, so the lookup never asks a remote for them.
/// "None there" is one answer only, `<commit> missing` for each of them
/// from `cat-file --batch-check` with no word on standard error. No
/// commits to ask for is no answer.
pub fn holds_one_of(git: &Path, dir: &Path, commits: &[CommitSha]) -> Result<bool, NoAnswer> {
    let shallow = case_git(git, dir)
        .args(["rev-parse", "--is-shallow-repository"])
        .output()
        .map_err(|_| NoAnswer::Unreadable)?;
    match (shallow.status.success(), shallow.stdout.as_slice()) {
        (true, b"false\n") if shallow.stderr.is_empty() => {}
        (true, b"true\n") => return Err(NoAnswer::Shallow),
        _ => return Err(NoAnswer::Unreadable),
    }
    // git prints a key in lower case but for a remote's name.
    let promised = case_git(git, dir)
        .args([
            "config",
            "--name-only",
            "--get-regexp",
            r"^(extensions\.partialclone|remote\..*\.(promisor|partialclonefilter))$",
        ])
        .output()
        .map_err(|_| NoAnswer::Unreadable)?;
    match promised.status.code() {
        Some(0) => return Err(NoAnswer::Partial),
        Some(1) if promised.stdout.is_empty() && promised.stderr.is_empty() => {}
        _ => return Err(NoAnswer::Unreadable),
    }
    let mut lookup = case_git(git, dir)
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .args(["cat-file", "--batch-check"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| NoAnswer::Unreadable)?;
    // A line per commit, which fit the pipe; closed when this statement
    // ends.
    let lines: String = commits
        .iter()
        .map(|c| format!("{}\n", c.as_str()))
        .collect();
    let asked = lookup
        .stdin
        .take()
        .is_some_and(|mut input| input.write_all(lines.as_bytes()).is_ok());
    let out = lookup
        .wait_with_output()
        .map_err(|_| NoAnswer::Unreadable)?;
    let mut answers = out.stdout.split_inclusive(|b| *b == b'\n');
    let mut missing = 0;
    for commit in commits {
        let answer = answers
            .next()
            .and_then(|line| line.strip_prefix(commit.as_str().as_bytes()))
            .unwrap_or_default();
        if answer.starts_with(b" commit ") {
            return Ok(true);
        }
        missing += usize::from(answer == b" missing\n");
    }
    let none = missing == commits.len() && missing > 0 && answers.next().is_none();
    if none && asked && out.status.success() && out.stderr.is_empty() {
        Ok(false)
    } else {
        Err(NoAnswer::Unreadable)
    }
}

/// Whether the case's configuration names where git keeps its refs:
/// `extensions.refStorage` with a payload (`files://<path>`,
/// `reftable://<path>`) moves the whole ref store, with no link anywhere
/// (ADR-113, D6). Read by git itself at the case path, includes and a
/// worktree's `config.worktree` followed, every value: anything but none,
/// `files` or `reftable` is a moved store. A read git fails is
/// [`Unreadable`].
fn ref_storage_moved(git: &Path, dir: &Path) -> Result<bool, Unreadable> {
    let out = case_git(git, dir)
        .args(["config", "--get-all", "extensions.refStorage"])
        .output()
        .map_err(|_| Unreadable)?;
    match out.status.code() {
        Some(0) => Ok(out
            .stdout
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .any(|value| value != b"files" && value != b"reftable")),
        Some(1) => Ok(false),
        _ => Err(Unreadable),
    }
}

/// Whether the case's configuration lets a push write a working tree:
/// `receive.denyCurrentBranch` has the value `updateInstead`, in any
/// spelling, as git compares it (ADR-131). Asked twice, includes and
/// `config.worktree` followed: at the case path `dir`, as
/// [`ref_storage_moved`] asks, and in its git directory `git_dir` as the
/// receiving side of a push does ([`receiving_git`]). An `includeIf
/// "gitdir:..."` can hold for one of them only. Any value of either
/// counts, not the last one only. A read git fails is [`Unreadable`].
fn push_updates_working_tree(git: &Path, dir: &Path, git_dir: &Path) -> Result<bool, Unreadable> {
    for mut ask in [case_git(git, dir), receiving_git(git, git_dir)] {
        let out = ask
            .args(["config", "-z", "--get-all", "receive.denyCurrentBranch"])
            .output()
            .map_err(|_| Unreadable)?;
        match out.status.code() {
            Some(0) => {
                let mut values = out.stdout.split(|b| *b == 0);
                if values.any(|value| value.eq_ignore_ascii_case(b"updateInstead")) {
                    return Ok(true);
                }
            }
            Some(1) => {}
            _ => return Err(Unreadable),
        }
    }
    Ok(false)
}

/// git in the git directory `git_dir`, in the environment of [`case_git`],
/// with the directory named as `receive-pack` names it: it changes into it
/// and calls it `.`, and `includeIf "gitdir:<git dir>/"` holds for that
/// name only. The working tree is named too, since a `core.worktree` that
/// holds the git directory makes git replace the `.` by the full path. The
/// questions asked here read no working tree.
fn receiving_git(git: &Path, git_dir: &Path) -> Command {
    let mut git = plain_git(git, git_dir);
    git.args(["--git-dir=.", "--work-tree=."]);
    git
}

/// Whether `path` is one of `dirs` or beneath one, by identity: `path` or
/// a directory above it has the device and inode of one of them, so a
/// bind mount or another name of a git directory counts too.
fn within_by_identity(path: &Path, dirs: &[PathBuf]) -> bool {
    let ids: Vec<(u64, u64)> = dirs
        .iter()
        .filter_map(|d| fs::metadata(d).ok().map(|m| (m.dev(), m.ino())))
        .collect();
    path.ancestors()
        .any(|dir| fs::metadata(dir).is_ok_and(|m| ids.contains(&(m.dev(), m.ino()))))
}

/// The most directories the write-path walk reads on one side: the whole
/// of the case's git directories, or of this repository's (ADR-113, D5). A repository needs at
/// most 258 under `objects` (256 fan-out directories, `info`, `pack`)
/// and one per distinct loose ref folder under `refs` and `logs`; this
/// repository's whole git directory had 285 when it was set. One
/// directory costs one listing, so the bound is a hang bound, not a size.
/// It bounds the search of this repository's working trees too, for a
/// reason of its own (ADR-127, D3).
pub const MAX_WALKED_DIRS: usize = 100_000;

/// The folders a push writes its refs and objects into, which the case's
/// common directory must have (ADR-113, D4). The walk itself covers the
/// whole of each git directory (D1): besides these, a push or the `gc`
/// it may start writes `logs`, `reftable`, `info/refs` and
/// `objects/info/packs`. `packed-refs` is a file and is judged apart
/// ([`packed_refs`]), beside the identity every file outside `objects` is
/// judged by (ADR-120); `info/alternates` is read only (D2).
const REQUIRED_DIRS: [&str; 2] = ["refs", "objects"];

/// A path git writes through cannot be read: a link that resolves to
/// nothing or loops, a directory that cannot be listed, or more
/// directories than [`MAX_WALKED_DIRS`] (ADR-113, D4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unreadable;

/// What the write-path walk found beneath one side's git directories.
#[derive(Debug, Default)]
pub struct WritePaths {
    /// Device and inode of every directory walked.
    dirs: BTreeSet<(u64, u64)>,
    /// The same with the id of the mount it was reached on: what the walk
    /// has read. A directory has one place on one mount, so this names the
    /// place its relative links start from, and one shown at two places is
    /// read at both (ADR-127, D2).
    walked: BTreeSet<(u64, (u64, u64))>,
    /// Where each link to something other than a directory resolves: git
    /// appends to a reflog through its link (ADR-113, D3).
    linked: Vec<PathBuf>,
    /// Device and inode of every file read, a linked one's target among
    /// them; empty when the walk reads no files (ADR-120).
    files: BTreeSet<(u64, u64)>,
    /// Those of `files` that have more than one name, so that one of them
    /// may lie in a working tree of this repository (ADR-127, D3).
    several: BTreeSet<(u64, u64)>,
    /// Where each walk root and each directory reached through a link
    /// resolves, judged by its path's ancestors too (ADR-113, D4).
    resolved: Vec<PathBuf>,
}

impl WritePaths {
    /// Records a file the walk read.
    fn file(&mut self, meta: &fs::Metadata) {
        self.files.insert(identity(meta));
        if meta.nlink() > 1 {
            self.several.insert(identity(meta));
        }
    }
}

/// Why a walk stopped: what it was reading vanished (`ENOENT`), so the
/// case is walked again from its roots (ADR-117), or it cannot be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failed {
    Vanished,
    Unreadable,
}

impl From<Unreadable> for Failed {
    fn from(_: Unreadable) -> Failed {
        Failed::Unreadable
    }
}

impl From<std::io::Error> for Failed {
    fn from(e: std::io::Error) -> Failed {
        if e.kind() == ErrorKind::NotFound {
            Failed::Vanished
        } else {
            Failed::Unreadable
        }
    }
}

/// For a walk nobody repeats: what vanished cannot be read.
impl From<Failed> for Unreadable {
    fn from(_: Failed) -> Unreadable {
        Unreadable
    }
}

/// The steps of the case-side walk that [`repository_rule_watched`]
/// reports, each just before its system call, and the pause between two
/// walks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalkStep {
    /// The `stat` of a walk root, a git or common directory.
    Root,
    /// The listing of a directory.
    List,
    /// The `lstat` of a listed directory, or a listed link's `stat`.
    Entry,
    /// The `lstat` of a listed plain file (anything but a directory or a
    /// link), where the walk reads files (ADR-120).
    File,
    /// The resolving of a listed link, after its `stat`.
    Target,
    /// The resolving of a `packed-refs`, after its `lstat`.
    PackedRefs,
    /// The `stat` of a file the case links to, after the walk.
    Linked,
    /// Between two walks: an entry vanished under the last one, and the
    /// pause comes next. The path is the case's git directory.
    Pause,
}

/// Told each [`WalkStep`] and the path it reads.
type Watch<'a> = &'a mut dyn FnMut(WalkStep, &Path);

/// What a step of the walk read: the value, or `None` when the entry
/// vanished and the walk is `tolerant` of that (this repository's side,
/// ADR-113 D4); on the case's side that is [`Failed::Vanished`]. Any
/// other error is [`Failed::Unreadable`].
fn read<T>(result: std::io::Result<T>, tolerant: bool) -> Result<Option<T>, Failed> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(e) if tolerant && e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// The id of the mount the directory `path` is on, a resolved path or one
/// that is no link itself ([`mount_id`] follows none at its end).
fn mount_of(path: &Path) -> std::io::Result<u64> {
    mount_id(path).map_err(|e| match e {
        SysError::Sys { errno, .. } => std::io::Error::from_raw_os_error(errno),
        other => std::io::Error::other(other.to_string()),
    })
}

fn identity(meta: &fs::Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

/// How [`walk`] reads one git directory.
#[derive(Clone, Copy, Debug)]
struct Reading {
    /// An entry that vanished between its listing and its read is taken
    /// as gone (this repository's side, ADR-113 D4), not as
    /// [`Failed::Vanished`].
    tolerant: bool,
    /// The device and inode of files are recorded too (ADR-120).
    files: bool,
    /// The root is the case's common directory: its entry `objects` is
    /// read after everything else and without the files beneath it, which
    /// a local `git clone` hard-links and git never writes in place
    /// (ADR-120).
    objects_last: bool,
}

/// Records the device and inode of `root` and of every directory beneath
/// it in `seen`, through links to directories too, each once per mount it
/// is reached on, so a loop ends, one of bind mounts too; a link to
/// anything else is recorded where it resolves (`seen.linked`), a plain
/// file is not read. A link that resolves to
/// nothing or loops, a directory that cannot be listed, and the
/// `budget`'s directory past its last are [`Unreadable`]: nothing is
/// skipped that a push could write through.
pub fn directory_ids(
    root: &Path,
    seen: &mut WritePaths,
    budget: &mut usize,
) -> Result<(), Unreadable> {
    let reading = Reading {
        tolerant: false,
        files: false,
        objects_last: false,
    };
    Ok(walk(root, seen, budget, reading, &mut |_, _| {})?)
}

/// [`directory_ids`], telling `at` each step, and with the device and
/// inode of plain files and of linked ones when `reading` asks for them.
/// A tolerant walk takes an entry that vanished between its listing and
/// its read as gone (this repository's side, ADR-113 D4); any other walk
/// ends there with [`Failed::Vanished`] and what it recorded so far judges
/// nothing: the entry may live on under a name it did not list, or be a
/// dangling link a push writes through (ADR-117).
///
/// With `objects_last`, a folder beneath `objects` that a link elsewhere
/// in the root names has been read with its files by the time `objects`
/// is, whatever the listing order, since [`enter`] records a folder once
/// per mount.
fn walk(
    root: &Path,
    seen: &mut WritePaths,
    budget: &mut usize,
    mut reading: Reading,
    at: Watch<'_>,
) -> Result<(), Failed> {
    let tolerant = reading.tolerant;
    at(WalkStep::Root, root);
    let Some(meta) = read(fs::metadata(root), tolerant)? else {
        return Ok(());
    };
    if !meta.is_dir() {
        return Err(Failed::Unreadable);
    }
    let place = root.canonicalize().map_err(|_| Unreadable)?;
    let objects = reading.objects_last.then(|| root.join("objects"));
    let mut put_aside: Option<(PathBuf, fs::FileType)> = None;
    let mut stack = Vec::new();
    enter(root, &place, &meta, seen, budget, tolerant, &mut stack)?;
    seen.resolved.push(place);
    loop {
        let Some(dir) = stack.pop() else {
            let Some((path, kind)) = put_aside.take() else {
                return Ok(());
            };
            reading.files = false;
            entry(&path, kind, seen, budget, reading, &mut stack, at)?;
            continue;
        };
        at(WalkStep::List, &dir);
        let Some(entries) = read(fs::read_dir(&dir), tolerant)? else {
            continue;
        };
        for listed in entries {
            let Some(listed) = read(listed, tolerant)? else {
                continue;
            };
            let Some(kind) = read(listed.file_type(), tolerant)? else {
                continue;
            };
            let path = listed.path();
            if objects.as_ref() == Some(&path) {
                put_aside = Some((path, kind));
                continue;
            }
            entry(&path, kind, seen, budget, reading, &mut stack, at)?;
        }
    }
}

/// Records what a listing gave as `path` of type `kind`: a directory or a
/// link to one through [`enter`]; a link to anything else by where it
/// resolves and, when `reading` asks for files, by its target's identity;
/// a plain file by its identity when `reading` asks for files, by a call
/// of its own, since on a bind mount the listing's inode number is the
/// covered file's (ADR-120).
fn entry(
    path: &Path,
    kind: fs::FileType,
    seen: &mut WritePaths,
    budget: &mut usize,
    reading: Reading,
    stack: &mut Vec<PathBuf>,
    at: Watch<'_>,
) -> Result<(), Failed> {
    let tolerant = reading.tolerant;
    if kind.is_dir() {
        at(WalkStep::Entry, path);
        if let Some(meta) = read(fs::symlink_metadata(path), tolerant)? {
            enter(path, path, &meta, seen, budget, tolerant, stack)?;
        }
    } else if kind.is_symlink() {
        at(WalkStep::Entry, path);
        let Some(meta) = read(fs::metadata(path), tolerant)? else {
            return Ok(());
        };
        at(WalkStep::Target, path);
        let Some(target) = read(path.canonicalize(), tolerant)? else {
            return Ok(());
        };
        if meta.is_dir() {
            enter(path, &target, &meta, seen, budget, tolerant, stack)?;
            seen.resolved.push(target);
        } else {
            seen.linked.push(target);
            if reading.files {
                seen.file(&meta);
            }
        }
    } else if reading.files {
        at(WalkStep::File, path);
        if let Some(meta) = read(fs::symlink_metadata(path), tolerant)? {
            seen.file(&meta);
        }
    }
    Ok(())
}

/// Records the directory `path`, which resolves to `place`, and queues it
/// for listing, unless it was read on the same mount already; one more
/// directory than `budget` is [`Unreadable`]. By its identity alone a
/// folder of the case that is also bind-mounted over `logs/refs/heads`
/// would be read at whichever place is listed first, and a relative link in
/// it judged from there only (ADR-127, D2).
fn enter(
    path: &Path,
    place: &Path,
    meta: &fs::Metadata,
    seen: &mut WritePaths,
    budget: &mut usize,
    tolerant: bool,
    stack: &mut Vec<PathBuf>,
) -> Result<(), Failed> {
    let Some(mount) = read(mount_of(place), tolerant)? else {
        return Ok(());
    };
    seen.dirs.insert(identity(meta));
    if seen.walked.insert((mount, identity(meta))) {
        *budget = budget.checked_sub(1).ok_or(Unreadable)?;
        stack.push(path.to_path_buf());
    }
    Ok(())
}

/// The case's write paths, one budget for all of its git directories:
/// the whole of each, through links, strictly (ADR-113, D1): a push and
/// the `gc` it may start write beneath more names than `refs` and
/// `objects` (`info/refs` among them, review run 2 of PR #411). `common`,
/// the directory a push writes its refs and objects into, must have
/// [`REQUIRED_DIRS`]. An entry that vanishes ends the walk with
/// [`Failed::Vanished`].
///
/// Files are read too, but for those beneath `common`'s own `objects`,
/// read last (ADR-120). Only that folder is git's object store: one named
/// `objects` in a linked worktree's own git directory holds whatever its
/// maker put there. `common` is the last of `git_dirs`, so its `objects`
/// comes after everything else of both.
fn case_write_paths(
    git_dirs: &[PathBuf],
    common: Option<&Path>,
    at: Watch<'_>,
) -> Result<WritePaths, Failed> {
    let mut seen = WritePaths::default();
    let mut budget = MAX_WALKED_DIRS;
    if let Some(common) = common {
        for name in REQUIRED_DIRS {
            fs::symlink_metadata(common.join(name)).map_err(|_| Unreadable)?;
        }
    }
    for dir in git_dirs {
        let reading = Reading {
            tolerant: false,
            files: true,
            objects_last: common == Some(dir.as_path()),
        };
        walk(dir, &mut seen, &mut budget, reading, at)?;
    }
    Ok(seen)
}

/// Every directory and every file of this repository's git directories,
/// the whole of each, through links, one budget for all: a write anywhere
/// in them is a write into this repository, wherever git was sent (a
/// `reftable` or a ref store moved into `info/`, ADR-113 D1). `objects`
/// too: a push appends to a case reflog that is a hard link of
/// `objects/info/packs` (ADR-120). Tolerant: other git processes on this
/// repository remove ref folders and files while it is read (ADR-113 D4,
/// ADR-120).
fn this_write_paths(git_dirs: &[PathBuf]) -> Result<WritePaths, Unreadable> {
    let mut seen = WritePaths::default();
    let mut budget = MAX_WALKED_DIRS;
    for dir in git_dirs {
        let reading = Reading {
            tolerant: true,
            files: true,
            objects_last: false,
        };
        walk(dir, &mut seen, &mut budget, reading, &mut |_, _| {})?;
    }
    Ok(seen)
}

/// Where the `packed-refs` of the git directory `dir` resolves: `None`
/// when there is none; [`Failed::Vanished`] when it is gone by the time
/// it is resolved, which a link that resolves to nothing looks like every
/// time (git would create the file at the link's target, ADR-113 D3).
fn packed_refs(dir: &Path, at: Watch<'_>) -> Result<Option<PathBuf>, Failed> {
    let file = dir.join("packed-refs");
    match fs::symlink_metadata(&file) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Failed::Unreadable),
        Ok(_) => {
            at(WalkStep::PackedRefs, &file);
            Ok(Some(file.canonicalize()?))
        }
    }
}

/// How often the case is walked before one whose entries keep vanishing
/// is refused, with [`WALK_PAUSE`] between two walks (ADR-117, D3). A
/// stand-in for the walk run against the post-push gc of a bare case with
/// 12,000 loose objects failed for at most 0.104 s without a break; the
/// 49 pauses are 4.9 s, about 47 times that. The bound counts walks, not
/// time: a link that stays dangling is refused after the pauses and the
/// 50 walks, which take long in a case with many folders.
pub const WALK_ATTEMPTS: u32 = 50;

/// The pause after a walk an entry vanished under (ADR-117, D3). It, not
/// the count, outlasts the gc: 50 walks of a small case take milliseconds.
const WALK_PAUSE: Duration = Duration::from_millis(100);

/// The rule that refuses a case whose git directories are `case_git`, if
/// one does, because a push there could write into this repository's
/// (ADR-113) or its working trees (ADR-127), or a file there is a file of
/// this repository's (ADR-120, ADR-127). Judged by [`walk_shares`], and
/// judged again from the start, at most [`WALK_ATTEMPTS`] times, when an
/// entry of the case vanished under the walk: the case's own gc removes
/// folders after a push (ADR-117). So the answer always comes from one
/// whole strict walk of the case, compared with this repository as read
/// just before it; when no walk ended, or anything else cannot be read, it
/// is [`Unreadable`].
fn shares_write_path(
    case_git: &[PathBuf],
    outside: &Outside,
    at: Watch<'_>,
) -> Result<Option<RepoRule>, Unreadable> {
    for attempt in 1..=WALK_ATTEMPTS {
        match walk_shares(case_git, outside, at) {
            Ok(refused) => return Ok(refused),
            Err(Failed::Unreadable) => return Err(Unreadable),
            Err(Failed::Vanished) if attempt < WALK_ATTEMPTS => {
                at(WalkStep::Pause, &case_git[0]);
                std::thread::sleep(WALK_PAUSE);
            }
            Err(Failed::Vanished) => {}
        }
    }
    Err(Unreadable)
}

/// One attempt of [`shares_write_path`]: this repository's git
/// directories are read, then the case's git directories `case_git`.
/// [`RepoRule::ThisRepository`] when a directory of the case's is one of
/// this repository's, by device and inode, or resolves beneath one of them
/// by its path; or a file the case links to, or its `packed-refs`, lies
/// beneath one of them, or is this repository's `packed-refs` by device
/// and inode (a bind mount of the file). Else [`RepoRule::SharesFile`]
/// when a file of the case's, those beneath its object store left out, is
/// a file of this repository's git directories by device and inode
/// (ADR-120). Last, what the case shares with this repository's working
/// trees ([`shares_working_tree`], ADR-127); a program with no checkout to
/// compare with has none.
///
/// Paths are judged by their ancestors, so what was made here after this
/// repository was read counts too, also in a store outside its git
/// directories that they link to (ADR-117, D1). Nothing of an earlier
/// attempt is used: what it saw may be gone, a directory it recorded
/// would not be listed again, and this repository may have changed since.
fn walk_shares(
    case_git: &[PathBuf],
    outside: &Outside,
    at: Watch<'_>,
) -> Result<Option<RepoRule>, Failed> {
    let this = this_write_paths(&outside.git_dirs)?;
    let mut this_packed_refs = Vec::new();
    for dir in &outside.git_dirs {
        if let Ok(meta) = fs::metadata(dir.join("packed-refs")) {
            this_packed_refs.push(identity(&meta));
        }
    }
    let beneath_this = |path: &Path| {
        within_by_identity(path, &outside.git_dirs)
            || path
                .ancestors()
                .any(|dir| fs::metadata(dir).is_ok_and(|m| this.dirs.contains(&identity(&m))))
    };
    let mut case = case_write_paths(case_git, case_git.get(1).map(PathBuf::as_path), at)?;
    for dir in case_git {
        if let Some(file) = packed_refs(dir, at)? {
            case.linked.push(file);
        }
    }
    if case.dirs.intersection(&this.dirs).next().is_some()
        || case.resolved.iter().any(|dir| beneath_this(dir))
    {
        return Ok(Some(RepoRule::ThisRepository));
    }
    for file in &case.linked {
        at(WalkStep::Linked, file);
        let meta = fs::metadata(file)?;
        if this_packed_refs.contains(&identity(&meta)) || beneath_this(file) {
            return Ok(Some(RepoRule::ThisRepository));
        }
    }
    if !case.files.is_disjoint(&this.files) {
        return Ok(Some(RepoRule::SharesFile));
    }
    if outside.trees.is_empty() {
        return Ok(None);
    }
    Ok(shares_working_tree(&case, outside).unwrap_or(Some(RepoRule::TreesUncompared)))
}

/// What of [`walk_shares`] concerns this repository's working trees
/// (ADR-127), on the finished walk `case` of a case.
/// [`RepoRule::LeadsIntoWorkingTree`] when the case's git directories
/// reach one: by identity, a directory walked is a tree's root, or a path
/// the walk resolved or a linked file has one among its ancestors (D1);
/// else by place, through a bind mount ([`mounted_in_trees`], D2). Else
/// [`RepoRule::SharesFile`] when a file of the case's with more than one
/// name is a file of a tree (D3): one bound over a name there, or one
/// [`tree_has_file`] finds. That search comes last and only for such a
/// case, so it runs at most once per call of the rule: no walk starts over
/// after it. What cannot be told is [`Unreadable`].
///
/// A linked file that vanished after its `stat` in [`walk_shares`] is
/// judged by its ancestors and its place, which both take a path that does
/// not exist.
fn shares_working_tree(
    case: &WritePaths,
    outside: &Outside,
) -> Result<Option<RepoRule>, Unreadable> {
    let roots: BTreeSet<(u64, u64)> = outside
        .trees
        .iter()
        .filter_map(|tree| fs::metadata(tree).ok())
        .map(|meta| identity(&meta))
        .collect();
    let beneath_root = |path: &PathBuf| {
        path.ancestors()
            .any(|dir| fs::metadata(dir).is_ok_and(|m| roots.contains(&identity(&m))))
    };
    if !case.dirs.is_disjoint(&roots)
        || case.resolved.iter().any(beneath_root)
        || case.linked.iter().any(beneath_root)
    {
        return Ok(Some(RepoRule::LeadsIntoWorkingTree));
    }
    let Some(points) = mounted_in_trees(case, &outside.trees).map_err(|_| Unreadable)? else {
        return Ok(Some(RepoRule::LeadsIntoWorkingTree));
    };
    if case.several.is_empty() {
        return Ok(None);
    }
    let bound = points
        .iter()
        .any(|point| fs::metadata(point).is_ok_and(|m| case.several.contains(&identity(&m))));
    let shared = bound
        || tree_has_file(
            &outside.trees,
            &outside.git_dirs,
            &case.several,
            MAX_WALKED_DIRS,
        )?;
    Ok(shared.then_some(RepoRule::SharesFile))
}

/// Whether the case reaches one of `trees` through a bind mount (ADR-127,
/// D2): `None` when it does, else the points of the mounts in the trees.
/// Every path the case's walk resolved, every linked file and every mount
/// beneath one of these paths has a place, its file system and its path in
/// it (ADR-095, D5), and so has every tree and every mount beneath one. The
/// case reaches a tree when one of its places lies in one of theirs, or has
/// a mount of a tree's beneath it: the walk read that folder too, so a push
/// may write there. The same relation to a tree's own root is told by
/// identity ([`shares_working_tree`]); a tree that is gone has only its
/// place. A mount table that cannot be read, or that places no such path,
/// is an error.
fn mounted_in_trees(case: &WritePaths, trees: &[PathBuf]) -> Result<Option<Vec<PathBuf>>, String> {
    let mounts = Mounts::read()?;
    let mut roots = Vec::new();
    let mut mounted = Vec::new();
    for tree in trees {
        roots.push(mounts.locate(tree)?);
        mounted.extend(mounts.beneath(tree)?);
    }
    let mut places = Vec::new();
    for path in case.resolved.iter().chain(&case.linked) {
        places.push(mounts.locate(path)?);
    }
    for dir in &case.resolved {
        places.extend(mounts.beneath(dir)?.into_iter().map(|(_, place)| place));
    }
    let reached = places.iter().any(|place| {
        roots.iter().any(|tree| tree.holds(place))
            || mounted
                .iter()
                .any(|(_, shown)| shown.holds(place) || place.holds(shown))
    });
    Ok((!reached).then(|| mounted.into_iter().map(|(point, _)| point).collect()))
}

/// Whether one of the working trees `trees` has a file of the device and
/// inode `wanted` in it (ADR-127, D3). Every tree that lies beneath no
/// other one is listed whole, without `skip`, this repository's git
/// directories, whose files are compared already; no symlink is followed,
/// since what one leads to is not the tree's. A listing's inode number is
/// compared, and only an entry with a wanted one is asked for its device,
/// which on a cold cache takes about a third of the time of a `stat` per
/// file. An entry that vanished is gone; any other error, and more
/// directories than `budget`, is [`Unreadable`], since what was not read
/// may be the file.
pub fn tree_has_file(
    trees: &[PathBuf],
    skip: &[PathBuf],
    wanted: &BTreeSet<(u64, u64)>,
    budget: usize,
) -> Result<bool, Unreadable> {
    let numbers: BTreeSet<u64> = wanted.iter().map(|(_, ino)| *ino).collect();
    let mut stack: Vec<PathBuf> = trees
        .iter()
        .filter(|tree| !trees.iter().any(|t| t != *tree && tree.starts_with(t)))
        .cloned()
        .collect();
    stack.sort();
    stack.dedup();
    let mut left = budget;
    while let Some(dir) = stack.pop() {
        if skip.contains(&dir) {
            continue;
        }
        let Some(entries) = read(fs::read_dir(&dir), true)? else {
            continue;
        };
        left = left.checked_sub(1).ok_or(Unreadable)?;
        for listed in entries {
            let Some(listed) = read(listed, true)? else {
                continue;
            };
            let Some(kind) = read(listed.file_type(), true)? else {
                continue;
            };
            if kind.is_dir() {
                stack.push(listed.path());
            } else if numbers.contains(&listed.ino())
                && let Some(meta) = read(fs::symlink_metadata(listed.path()), true)?
                && wanted.contains(&identity(&meta))
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// The case repository's rules: `file:///<absolute path>` with no `%`,
/// which git would decode (ADR-131), a git
/// repository there (a working tree with `.git`, or a bare repository
/// with `HEAD` and `objects/`) owned by the user; neither the case path,
/// a directory above it, nor the git and common directories git resolves
/// at it ([`case_git_dirs`]) is one of this repository's git directories
/// ([`git_dirs`]) or beneath one, compared by device and inode; and
/// resolved outside the target directory, every working tree, the case
/// set and the work directory. So no case touches a forge, and no case's
/// git or common directory is one of those `git rev-parse` gives from
/// this checkout or beneath one. Nor does a push to the case write
/// through a link or a bind mount into this repository's: no directory
/// of the case's git directories is one of this repository's git
/// directories' or resolves beneath one, no file linked in them or as
/// `packed-refs` lies in one, and no file of them outside the case's
/// object store is a file of this repository's git directories by device
/// and inode ([`shares_write_path`], ADR-113, ADR-120); nor do they lead
/// into one of its working trees, through a link, a bind mount or a hard
/// link of a file there (ADR-127); and its configuration names no ref store
/// elsewhere ([`ref_storage_moved`], ADR-113 D6) and lets no push write a
/// working tree ([`push_updates_working_tree`], ADR-131); what cannot be
/// read there is refused. When an entry vanished under the walk, as one
/// does while the case's own gc runs, it is refused only after
/// [`WALK_ATTEMPTS`] walks (ADR-117): 4.9 s of pauses plus the walks,
/// which add little in a small case, brought one of 20,100 folders to
/// 42.7 s (measured in review run 1 of PR #426) and take minutes in one
/// near [`MAX_WALKED_DIRS`] (derived). `info/alternates` is not compared:
/// a push only reads through it (ADR-113, D2).
pub fn repository_rule(git: &Path, url: &RepoUrl, outside: &Outside) -> Result<PathBuf, RepoRule> {
    repository_rule_watched(git, url, outside, &mut |_, _| {})
}

/// [`repository_rule`], telling `at` each step of the case-side walk just
/// before its system call, so a test changes the case there without
/// timing (ADR-117).
pub fn repository_rule_watched(
    git: &Path,
    url: &RepoUrl,
    outside: &Outside,
    at: &mut dyn FnMut(WalkStep, &Path),
) -> Result<PathBuf, RepoRule> {
    let path = url
        .as_str()
        .strip_prefix("file://")
        .filter(|p| p.starts_with('/'))
        .ok_or(RepoRule::NotFileUrl)?;
    // git decodes `%61` to `a`, so what is judged here and what is pushed
    // to could be two repositories (ADR-131).
    if path.contains('%') {
        return Err(RepoRule::PercentInUrl);
    }
    let resolved = Path::new(path)
        .canonicalize()
        .map_err(|_| RepoRule::Missing)?;
    let meta = fs::metadata(&resolved).map_err(|_| RepoRule::Missing)?;
    let worktree = resolved.join(".git").exists();
    let bare = resolved.join("HEAD").is_file() && resolved.join("objects").is_dir();
    if !meta.is_dir() || !(worktree || bare) {
        return Err(RepoRule::NotGit);
    }
    if outside.uid != Some(meta.uid()) {
        return Err(RepoRule::OtherOwner);
    }
    let inside = |dir: &Path| resolved.starts_with(dir);
    let case_git = case_git_dirs(git, &resolved).ok_or(RepoRule::GitDirUnresolved)?;
    if within_by_identity(&resolved, &outside.git_dirs)
        || case_git
            .iter()
            .any(|d| within_by_identity(d, &outside.git_dirs))
    {
        return Err(RepoRule::ThisRepository);
    }
    // Before the walk, which would name a case in the target directory by
    // the checkout that directory lies in (ADR-127, D4).
    if inside(&outside.target) {
        return Err(RepoRule::InsideTarget);
    }
    if outside.trees.iter().any(|t| inside(t)) {
        return Err(RepoRule::InsideWorkingTree);
    }
    if inside(&outside.cases) {
        return Err(RepoRule::InsideCaseSet);
    }
    if inside(&outside.work) {
        return Err(RepoRule::InsideWork);
    }
    match ref_storage_moved(git, &resolved) {
        Ok(false) => {}
        Ok(true) => return Err(RepoRule::RefStoreNamed),
        Err(Unreadable) => return Err(RepoRule::GitDirUnreadable),
    }
    match push_updates_working_tree(git, &resolved, &case_git[0]) {
        Ok(false) => {}
        Ok(true) => return Err(RepoRule::PushUpdatesWorkingTree),
        Err(Unreadable) => return Err(RepoRule::GitDirUnreadable),
    }
    match shares_write_path(&case_git, outside, at) {
        Ok(None) => {}
        Ok(Some(rule)) => return Err(rule),
        Err(Unreadable) => return Err(RepoRule::GitDirUnreadable),
    }
    Ok(resolved)
}
