//! The benchmark cases' test root (#16 part 6, ADR-100 D10 and D11): the
//! real rigs of `BuildCase` and `RunBench`, and the by-hand build of an
//! operator's case set. Both pod targets compile it: the sandbox target's
//! `case::fixture_end_to_end` builds and runs a synthetic case set on it
//! in `oci-acceptance`, and the Claude Code target's `bench::build_cases`
//! builds the operator's private set by hand, never in a workflow.
//!
//! - [`open_inputs`]: the by-hand build's inputs (ADR-100, D11), named by
//!   variables: `BONELI_BENCH_CASES` (the case set), `BONELI_BENCH_WORK`
//!   (the work directory, locked) and `BONELI_BENCH_CASE` (one case, or
//!   every case). A refusal names the variable and the rule, never a value.
//! - [`CaseRoot`]: the adapters of one run in a run directory of the work
//!   directory: the image store `<work>/store`, kept between runs, the
//!   sandbox, the pod adapter over the data adapter, the egress proxy
//!   (one session per prepare) and the run's ids and clock.
//! - [`PodCaseRigs`]: the root's `CaseRigs` on one case repository's
//!   `GitCli`: `check` is the pod adapter's own, `open` prepares the
//!   replica from the base's snapshot through the egress and builds the
//!   replica verifier, the agent (a control's answers, the test's scripted
//!   measured agent, or none) and an in-memory forge; `close` releases the
//!   prepared layer.
//! - [`build_cases_with`]: `BuildCase` per case in ascending id order, one
//!   `GitCli` root per case, its terminal lines ([`BuildLine`], enums and
//!   numbers only) and its private report `build-<n>.txt`.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use boneli_app::{
    Agent, BuildCase, BuildCaseError, BuildOutcome, Built, Case, CaseRig, CaseRigs, CaseView,
    Cases, CasesError, CheckoutId, Clock, ControlAnswers, Egress as EgressPort, EgressSession,
    Forge, Git, GitCall, JobFailure, PreparedId, Replica, RepoUrl, RigCall, RigFailure,
    RootCauseReport, Side, SourceStamp, TriageReport, Verifier, VerifierCall, WorkspaceBytes,
    Written,
};
use boneli_cases_toml::TomlCases;
use boneli_domain::{
    CaseId, Citation, CitationStatus, CommitSha, FixChecks, TestStatus, Transcript, TriageVerdict,
};
use boneli_git_cli::{DEFAULT_MAX_NODES, GitCli, GitCliConfig, Transports};
use boneli_memory::{AgentRequest, AgentScript, MemoryAgent, MemoryForge, Response};
use boneli_oci::{OciImageStore, SignaturePolicy, StoreConfig};
use boneli_replica_toml::{LoadPolicy, ReplicaPods};
use boneli_sandbox_linux::{
    DEFAULT_LAYER_DISK_BUDGET, DEFAULT_TOTAL_LAYER_DISK_BUDGET, HostOverrides, LinuxSandbox,
    LinuxSandboxConfig,
};
use boneli_verifier_replica::{ReplicaVerifier, VerifierConfig};

use super::bench::inputs::{DirFacts, InputError, OutDir, out_dir_problem, working_trees};
use super::egress::{EGRESS_BUILD, EGRESS_VAR, RecordedEgress};
use super::env_builder::{Pods, RandomIds, WallClock, parts};
use super::{OciRootfs, SHIM_VAR, Scratch, dial, host_git, parent};

/// The variable that names the case set.
pub const CASES_VAR: &str = "BONELI_BENCH_CASES";
/// The variable that names the work directory.
pub const WORK_VAR: &str = "BONELI_BENCH_WORK";
/// The variable that names the one case to build; unset or empty for all.
pub const CASE_VAR: &str = "BONELI_BENCH_CASE";

/// The longest path a variable may name: `PATH_MAX` (4,096) less its NUL,
/// the longest path the kernel resolves in one call (ADR-100, D11).
pub const MAX_PATH_BYTES: usize = 4_095;

/// How a by-hand build reads a variable: the process's environment, or a
/// test's own values.
pub type Vars<'a> = &'a dyn Fn(&str) -> Option<OsString>;

/// The rule an input breaks. No variant holds a value of the input: a
/// path, an id or a name the operator chose (ADR-100, D11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rule {
    /// The variable is unset or empty.
    Unset,
    /// Longer than [`MAX_PATH_BYTES`].
    TooLong,
    /// Not an absolute path.
    NotAbsolute,
    /// The directory rules of ADR-078 D8 (a directory of mode 0700 owned
    /// by the user, not a symlink, outside the target directory and every
    /// working tree), as their fixed texts give them.
    Directory(&'static str),
    /// The case set and the work directory lie one inside the other.
    InsideTheOther,
    /// Another build holds the work directory's lock.
    Locked,
    /// The directory could not be read.
    Io(ErrorKind),
    /// `TomlCases::open` or `ids` refused the case set: the key and the
    /// adapter's fixed rule text, never the case or entry it names.
    CaseSet { key: String, detail: String },
    /// Not a case id.
    NotCaseId,
    /// No case of the set has this id.
    UnknownId,
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Rule::Unset => f.write_str("is unset or empty"),
            Rule::TooLong => write!(f, "is longer than {MAX_PATH_BYTES} bytes"),
            Rule::NotAbsolute => f.write_str("is not an absolute path"),
            Rule::Directory(why) => write!(f, "names a directory that {why}"),
            Rule::InsideTheOther => {
                f.write_str("lies inside the other directory of the build, or holds it")
            }
            Rule::Locked => f.write_str("is locked by another build"),
            Rule::Io(kind) => write!(f, "cannot be read: {kind:?}"),
            Rule::CaseSet { key, detail } => write!(f, "is refused as a case set: {key}: {detail}"),
            Rule::NotCaseId => f.write_str(
                "is not a case id (1 to 64 bytes of a-z, 0-9 and -, a letter or digit at \
                 either end)",
            ),
            Rule::UnknownId => f.write_str("names no case of the set"),
        }
    }
}

/// An input refused: the variable and the rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseInputError {
    pub var: &'static str,
    pub rule: Rule,
}

impl fmt::Display for CaseInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.var, self.rule)
    }
}

fn refused(var: &'static str, rule: Rule) -> CaseInputError {
    CaseInputError { var, rule }
}

/// The by-hand build's inputs, checked: the case set open, the work
/// directory locked.
pub struct Inputs {
    pub cases: TomlCases,
    /// The case set, resolved.
    pub cases_dir: PathBuf,
    /// The work directory, its lock held until this drops.
    pub work: OutDir,
    /// The ids to build, ascending: the one `BONELI_BENCH_CASE` names, or
    /// every case of the set.
    pub ids: Vec<CaseId>,
}

/// A path variable: set, not empty, at most [`MAX_PATH_BYTES`] bytes,
/// absolute.
pub fn path_var(get: Vars<'_>, var: &'static str) -> Result<PathBuf, CaseInputError> {
    let value = get(var)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| refused(var, Rule::Unset))?;
    if value.as_encoded_bytes().len() > MAX_PATH_BYTES {
        return Err(refused(var, Rule::TooLong));
    }
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        return Err(refused(var, Rule::NotAbsolute));
    }
    Ok(path)
}

/// The optional case id: unset or empty for every case.
pub fn case_var(get: Vars<'_>) -> Result<Option<CaseId>, CaseInputError> {
    let Some(value) = get(CASE_VAR).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    value
        .to_str()
        .and_then(|v| CaseId::parse(v).ok())
        .map(Some)
        .ok_or_else(|| refused(CASE_VAR, Rule::NotCaseId))
}

/// The user's uid.
fn own_uid() -> Result<u32, ErrorKind> {
    fs::metadata("/proc/self")
        .map(|m| m.uid())
        .map_err(|e| e.kind())
}

/// The case set's directory rules, ADR-078 D8's out-directory rules
/// without the lock: a directory of mode 0700 owned by the user, not a
/// symlink, and resolved outside `target` and every working tree of
/// `checkout`'s repository. Returns it resolved.
pub fn case_set_dir(path: &Path, checkout: &Path, target: &Path) -> Result<PathBuf, Rule> {
    let meta = fs::symlink_metadata(path).map_err(|e| Rule::Io(e.kind()))?;
    let facts = DirFacts {
        symlink: meta.file_type().is_symlink(),
        directory: meta.is_dir(),
        uid: meta.uid(),
        mode: meta.mode(),
    };
    let uid = own_uid().map_err(Rule::Io)?;
    if let Some(why) = out_dir_problem(facts, uid) {
        return Err(Rule::Directory(why));
    }
    let resolved = path.canonicalize().map_err(|e| Rule::Io(e.kind()))?;
    let trees = working_trees(checkout).map_err(|e| match e {
        InputError::OutDir { why } => Rule::Directory(why),
        _ => Rule::Directory("cannot tell the repository's working trees"),
    })?;
    let mut outside: Vec<(PathBuf, &'static str)> = trees
        .into_iter()
        .map(|t| (t, "lies inside a working tree of the repository"))
        .collect();
    outside.push((target.to_path_buf(), "lies inside the target directory"));
    for (outside, why) in outside {
        if let Ok(outside) = outside.canonicalize()
            && resolved.starts_with(&outside)
        {
            return Err(Rule::Directory(why));
        }
    }
    Ok(resolved)
}

/// The rule of `OutDir::open`'s error.
fn work_rule(error: InputError) -> Rule {
    match error {
        InputError::OutDir { why } => Rule::Directory(why),
        InputError::Locked => Rule::Locked,
        InputError::Io(kind) => Rule::Io(kind),
        _ => Rule::Directory("is refused"),
    }
}

/// A `CasesError` of the set as a rule: its key and fixed detail only.
fn case_set_rule(error: CasesError) -> Rule {
    match error {
        CasesError::Invalid { key, detail, .. } | CasesError::Storage { key, detail, .. } => {
            Rule::CaseSet { key, detail }
        }
        CasesError::UnknownId(_) => Rule::UnknownId,
        CasesError::Stale(_) | CasesError::AlreadyBuilt(_) => Rule::CaseSet {
            key: String::from("case"),
            detail: String::from("unexpected answer"),
        },
    }
}

/// Reads and checks the inputs of ADR-100 D11 in this order: each
/// variable's presence and form (`BONELI_BENCH_CASES`,
/// `BONELI_BENCH_WORK`, then `BONELI_BENCH_CASE`), before any file is
/// read; the case set's directory rules; the work directory's (ADR-078
/// D8's out-directory rules and its lock); neither inside the other;
/// `TomlCases::open` and `ids`; the one id the set must hold.
pub fn open_inputs(
    get: Vars<'_>,
    checkout: &Path,
    target: &Path,
) -> Result<Inputs, CaseInputError> {
    let cases = path_var(get, CASES_VAR)?;
    let work = path_var(get, WORK_VAR)?;
    let only = case_var(get)?;
    let cases_dir =
        case_set_dir(&cases, checkout, target).map_err(|rule| refused(CASES_VAR, rule))?;
    let work =
        OutDir::open(&work, checkout, target).map_err(|e| refused(WORK_VAR, work_rule(e)))?;
    if work.path().starts_with(&cases_dir) || cases_dir.starts_with(work.path()) {
        return Err(refused(WORK_VAR, Rule::InsideTheOther));
    }
    let set = TomlCases::open(&cases_dir).map_err(|e| refused(CASES_VAR, case_set_rule(e)))?;
    let mut ids = set
        .ids()
        .map_err(|e| refused(CASES_VAR, case_set_rule(e)))?;
    if let Some(only) = only {
        if !ids.contains(&only) {
            return Err(refused(CASE_VAR, Rule::UnknownId));
        }
        ids = vec![only];
    }
    Ok(Inputs {
        cases: set,
        cases_dir,
        work,
        ids,
    })
}

/// Why a case repository is refused before any fetch (ADR-100, D11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RepoRule {
    /// Not `file:///` followed by an absolute path.
    NotFileUrl,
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
    /// through its `packed-refs`, into this repository's (ADR-113).
    ThisRepository,
    /// git resolves no git directory at the case path (the push would
    /// fail anyway), so the rule above cannot be judged.
    GitDirUnresolved,
    /// A path a push writes through in the case's git directories, or the
    /// same paths of this repository's, cannot be read: a link that
    /// resolves to nothing or loops, a directory that cannot be listed,
    /// more directories than the walk reads (ADR-113, D4 and D5), or a
    /// case whose entries vanish under every one of [`WALK_ATTEMPTS`]
    /// walks (ADR-117).
    GitDirUnreadable,
    /// The case's configuration names where git keeps its refs
    /// (`extensions.refStorage` with a path): a push would write them
    /// there, wherever that is (ADR-113, D6).
    RefStoreNamed,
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
            RepoRule::Missing => "missing",
            RepoRule::NotGit => "not a git repository",
            RepoRule::OtherOwner => "owned by another user",
            RepoRule::ThisRepository => "this repository's git directory",
            RepoRule::GitDirUnresolved => "git resolves no git directory there",
            RepoRule::GitDirUnreadable => "a path git writes in a git directory cannot be read",
            RepoRule::RefStoreNamed => "its configuration names where git keeps its refs",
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
    pub target: PathBuf,
    pub trees: Vec<PathBuf>,
    pub cases: PathBuf,
    pub work: PathBuf,
}

impl Outside {
    /// The directories of a build on `inputs`, resolved where they exist.
    pub fn of(inputs: &Inputs, checkout: &Path, target: &Path) -> Outside {
        let resolve = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
        Outside {
            uid: own_uid().ok(),
            git_dirs: git_dirs(checkout, &[]).unwrap_or_else(|why| panic!("{why}")),
            target: resolve(target),
            trees: working_trees(checkout)
                .unwrap_or_else(|_| vec![checkout.to_path_buf()])
                .iter()
                .map(|t| resolve(t))
                .collect(),
            cases: inputs.cases_dir.clone(),
            work: inputs.work.path().to_path_buf(),
        }
    }
}

/// This repository's git directories as git itself finds them from
/// `checkout` (`rev-parse --git-dir --git-common-dir`, with `env` added
/// to the process's environment, so `GIT_DIR` counts): the plain clone's
/// `.git`, a linked worktree's directory and its common directory, a bare
/// clone's own directory when the checkout is a worktree of it, a
/// separate git directory. Resolved. A checkout without `.git` and no
/// `GIT_DIR` that git finds no repository from has none; any other
/// failure refuses the build, so the rule never runs without them.
pub fn git_dirs(checkout: &Path, env: &[(&str, &OsStr)]) -> Result<Vec<PathBuf>, &'static str> {
    let why = "cannot tell this repository's git directory";
    let mut git = Command::new(super::host_git());
    git.arg("-C").arg(checkout).args([
        "rev-parse",
        "--path-format=absolute",
        "--git-dir",
        "--git-common-dir",
    ]);
    for (name, value) in env {
        git.env(name, value);
    }
    let out = git.output().map_err(|_| why)?;
    if !out.status.success() {
        let named = env.iter().any(|(n, _)| *n == "GIT_DIR")
            || std::env::var_os("GIT_DIR").is_some()
            || fs::symlink_metadata(checkout.join(".git")).is_ok();
        return if named { Err(why) } else { Ok(Vec::new()) };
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
pub fn case_git_dirs(dir: &Path) -> Option<Vec<PathBuf>> {
    let out = case_git(dir)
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
fn case_git(dir: &Path) -> Command {
    let mut git = Command::new(super::host_git());
    git.arg("-C")
        .arg(dir)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CEILING_DIRECTORIES", dir.parent().unwrap_or(dir))
        .env("LC_ALL", "C")
        // Inherited, not `/dev/null`, which a root of its own may lack;
        // the commands run here read no input.
        .stdin(std::process::Stdio::inherit());
    git
}

/// Whether the case's configuration names where git keeps its refs:
/// `extensions.refStorage` with a payload (`files://<path>`,
/// `reftable://<path>`) moves the whole ref store, with no link anywhere
/// (ADR-113, D6). Read by git itself at the case path, includes and a
/// worktree's `config.worktree` followed, every value: anything but none,
/// `files` or `reftable` is a moved store. A read git fails is
/// [`Unreadable`].
fn ref_storage_moved(dir: &Path) -> Result<bool, Unreadable> {
    let out = case_git(dir)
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
pub const MAX_WALKED_DIRS: usize = 100_000;

/// The folders a push writes its refs and objects into, which the case's
/// common directory must have (ADR-113, D4). The walk itself covers the
/// whole of each git directory (D1): besides these, a push or the `gc`
/// it may start writes `logs`, `reftable`, `info/refs` and
/// `objects/info/packs`. `packed-refs` is a file and is judged apart
/// ([`packed_refs`]); `info/alternates` is read only (D2).
const REQUIRED_DIRS: [&str; 2] = ["refs", "objects"];

/// A path git writes through cannot be read: a link that resolves to
/// nothing or loops, a directory that cannot be listed, or more
/// directories than [`MAX_WALKED_DIRS`] (ADR-113, D4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unreadable;

/// What the write-path walk found beneath one side's git directories.
#[derive(Debug, Default)]
pub struct WritePaths {
    /// Device and inode of every directory walked, each once.
    dirs: BTreeSet<(u64, u64)>,
    /// Where each link to something other than a directory resolves: git
    /// appends to a reflog through its link (ADR-113, D3).
    linked: Vec<PathBuf>,
    /// Where each walk root and each directory reached through a link
    /// resolves, judged by its path's ancestors too (ADR-113, D4).
    resolved: Vec<PathBuf>,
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

fn identity(meta: &fs::Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

/// Records the device and inode of `root` and of every directory beneath
/// it in `seen`, through links to directories too, each identity once,
/// so a loop ends; a link to anything else is recorded where it resolves
/// (`seen.linked`), a plain file is skipped. A link that resolves to
/// nothing or loops, a directory that cannot be listed, and the
/// `budget`'s directory past its last are [`Unreadable`]: nothing is
/// skipped that a push could write through.
pub fn directory_ids(
    root: &Path,
    seen: &mut WritePaths,
    budget: &mut usize,
) -> Result<(), Unreadable> {
    Ok(walk(root, seen, budget, false, &mut |_, _| {})?)
}

/// [`directory_ids`], telling `at` each step. A `tolerant` walk takes an
/// entry that vanished between its listing and its read as gone (this
/// repository's side, ADR-113 D4); any other walk ends there with
/// [`Failed::Vanished`] and what it recorded so far judges nothing: the
/// entry may live on under a name it did not list, or be a dangling link
/// a push writes through (ADR-117).
fn walk(
    root: &Path,
    seen: &mut WritePaths,
    budget: &mut usize,
    tolerant: bool,
    at: Watch<'_>,
) -> Result<(), Failed> {
    at(WalkStep::Root, root);
    let Some(meta) = read(fs::metadata(root), tolerant)? else {
        return Ok(());
    };
    if !meta.is_dir() {
        return Err(Failed::Unreadable);
    }
    seen.resolved
        .push(root.canonicalize().map_err(|_| Unreadable)?);
    let mut stack = Vec::new();
    enter(root, &meta, seen, budget, &mut stack)?;
    while let Some(dir) = stack.pop() {
        at(WalkStep::List, &dir);
        let Some(entries) = read(fs::read_dir(&dir), tolerant)? else {
            continue;
        };
        for entry in entries {
            let Some(entry) = read(entry, tolerant)? else {
                continue;
            };
            let Some(kind) = read(entry.file_type(), tolerant)? else {
                continue;
            };
            let path = entry.path();
            if kind.is_dir() {
                at(WalkStep::Entry, &path);
                if let Some(meta) = read(fs::symlink_metadata(&path), tolerant)? {
                    enter(&path, &meta, seen, budget, &mut stack)?;
                }
            } else if kind.is_symlink() {
                at(WalkStep::Entry, &path);
                let Some(meta) = read(fs::metadata(&path), tolerant)? else {
                    continue;
                };
                at(WalkStep::Target, &path);
                let Some(target) = read(path.canonicalize(), tolerant)? else {
                    continue;
                };
                if meta.is_dir() {
                    seen.resolved.push(target);
                    enter(&path, &meta, seen, budget, &mut stack)?;
                } else {
                    seen.linked.push(target);
                }
            }
        }
    }
    Ok(())
}

/// Records the directory `path` and queues it for listing, unless its
/// identity was seen; one more directory than `budget` is [`Unreadable`].
fn enter(
    path: &Path,
    meta: &fs::Metadata,
    seen: &mut WritePaths,
    budget: &mut usize,
    stack: &mut Vec<PathBuf>,
) -> Result<(), Unreadable> {
    if seen.dirs.insert(identity(meta)) {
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
        walk(dir, &mut seen, &mut budget, false, at)?;
    }
    Ok(seen)
}

/// Every directory of this repository's git directories, the whole of
/// each, through links, one budget for all: a write anywhere in them is
/// a write into this repository, wherever git was sent (a `reftable` or a
/// ref store moved into `info/`, ADR-113 D1). Tolerant: other git
/// processes on this repository remove ref folders while it is read
/// (ADR-113, D4).
fn this_write_paths(git_dirs: &[PathBuf]) -> Result<WritePaths, Unreadable> {
    let mut seen = WritePaths::default();
    let mut budget = MAX_WALKED_DIRS;
    for dir in git_dirs {
        walk(dir, &mut seen, &mut budget, true, &mut |_, _| {})?;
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

/// Whether a push to the case's git directories `case_git` could write
/// into this repository's (ADR-113): judged by [`walk_shares`], and judged
/// again from the start, at most [`WALK_ATTEMPTS`] times, when an entry of
/// the case vanished under the walk: the case's own gc removes folders
/// after a push (ADR-117). So the answer always comes from one whole
/// strict walk of the case, compared with this repository as read just
/// before it; when no walk ended, or anything else cannot be read, it is
/// [`Unreadable`].
fn shares_write_path(
    case_git: &[PathBuf],
    outside: &Outside,
    at: Watch<'_>,
) -> Result<bool, Unreadable> {
    for attempt in 1..=WALK_ATTEMPTS {
        match walk_shares(case_git, outside, at) {
            Ok(shares) => return Ok(shares),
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
/// Whether a directory of the case's is one of this repository's, by
/// device and inode, or resolves beneath one of them by its path; or a
/// file the case links to, or its `packed-refs`, lies beneath one of
/// them, or is this repository's `packed-refs` by device and inode (a
/// bind mount of the file). Paths are judged by their ancestors, so what
/// was made here after this repository was read counts too, also in a
/// store outside its git directories that they link to (ADR-117, D1).
/// Nothing of an earlier attempt is used: what it saw may be gone, a
/// directory it recorded would not be listed again, and this repository
/// may have changed since.
fn walk_shares(case_git: &[PathBuf], outside: &Outside, at: Watch<'_>) -> Result<bool, Failed> {
    let this = this_write_paths(&outside.git_dirs)?;
    let mut this_files = Vec::new();
    for dir in &outside.git_dirs {
        if let Ok(meta) = fs::metadata(dir.join("packed-refs")) {
            this_files.push(identity(&meta));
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
        return Ok(true);
    }
    for file in &case.linked {
        at(WalkStep::Linked, file);
        let meta = fs::metadata(file)?;
        if this_files.contains(&identity(&meta)) || beneath_this(file) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The case repository's rules: `file:///<absolute path>`, a git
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
/// `packed-refs` lies in one
/// ([`shares_write_path`], ADR-113), and its configuration names no ref
/// store elsewhere ([`ref_storage_moved`], D6); what cannot be read
/// there is refused. When an entry vanished under the walk, as one does
/// while the case's own gc runs, it is refused only after
/// [`WALK_ATTEMPTS`] walks (ADR-117): 4.9 s of pauses plus the walks,
/// which add little in a small case, brought one of 20,100 folders to
/// 42.7 s (measured in review run 1 of PR #426) and take minutes in one
/// near [`MAX_WALKED_DIRS`] (derived). `info/alternates` is not compared:
/// a push only reads through it (ADR-113, D2).
pub fn repository_rule(url: &RepoUrl, outside: &Outside) -> Result<PathBuf, RepoRule> {
    repository_rule_watched(url, outside, &mut |_, _| {})
}

/// [`repository_rule`], telling `at` each step of the case-side walk just
/// before its system call, so a test changes the case there without
/// timing (ADR-117).
pub fn repository_rule_watched(
    url: &RepoUrl,
    outside: &Outside,
    at: &mut dyn FnMut(WalkStep, &Path),
) -> Result<PathBuf, RepoRule> {
    let path = url
        .as_str()
        .strip_prefix("file://")
        .filter(|p| p.starts_with('/'))
        .ok_or(RepoRule::NotFileUrl)?;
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
    let case_git = case_git_dirs(&resolved).ok_or(RepoRule::GitDirUnresolved)?;
    if within_by_identity(&resolved, &outside.git_dirs)
        || case_git
            .iter()
            .any(|d| within_by_identity(d, &outside.git_dirs))
    {
        return Err(RepoRule::ThisRepository);
    }
    match ref_storage_moved(&resolved) {
        Ok(false) => {}
        Ok(true) => return Err(RepoRule::RefStoreNamed),
        Err(Unreadable) => return Err(RepoRule::GitDirUnreadable),
    }
    match shares_write_path(&case_git, outside, at) {
        Ok(false) => {}
        Ok(true) => return Err(RepoRule::ThisRepository),
        Err(Unreadable) => return Err(RepoRule::GitDirUnreadable),
    }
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
    Ok(resolved)
}

// ------------------------------------------------------------ the root

/// The run directory `<work>/run-<pid>`: the sandbox's root, the shim's
/// copy and one git root per case. Removed on drop, a panic included; the
/// next run removes one whose process is gone.
pub struct RunDir(PathBuf);

impl RunDir {
    /// Removes every `run-<pid>` of `work` whose process is gone, then
    /// makes this run's, mode 0700.
    pub fn new(work: &Path) -> RunDir {
        if let Ok(entries) = fs::read_dir(work) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let pid = name
                    .to_str()
                    .and_then(|n| n.strip_prefix("run-"))
                    .and_then(|p| p.parse::<u32>().ok());
                if let Some(pid) = pid
                    && !Path::new(&format!("/proc/{pid}")).exists()
                {
                    let _ = fs::remove_dir_all(entry.path());
                }
            }
        }
        let dir = work.join(format!("run-{}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .unwrap_or_else(|e| panic!("the run directory: {:?}", e.kind()));
        RunDir(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for RunDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The adapters of one run on a work directory. Its fields drop in
/// order: the pod adapter, the sandbox, the store, the egress (which
/// ends every session) and its socket directory, the run directory last.
pub struct CaseRoot {
    pub pods: Arc<Pods>,
    pub sandbox: Arc<LinuxSandbox>,
    pub store: Arc<OciImageStore>,
    egress: RecordedEgress,
    pub ids: Arc<RandomIds>,
    pub clock: WallClock,
    /// Every git root made so far, by its number.
    git_roots: Mutex<u32>,
    /// The egress sessions' sockets, outside the work directory: a socket
    /// path holds 107 bytes, and a work directory may be 4,095.
    _sockets: Scratch,
    /// The work directory as named and resolved, which an error of
    /// [`CaseRoot::git`] is scrubbed of.
    work: Vec<PathBuf>,
    run: RunDir,
}

impl CaseRoot {
    /// The root on `work`: the image store `<work>/store` (signatures off,
    /// as in every acceptance root, ADR-032; the pulls are the operator's
    /// configurations'), a run directory, the sandbox with a copy of the
    /// static shim named by `shim`, the pod adapter and the egress proxy
    /// named by `egress`.
    pub fn open(work: &Path, shim: &Path, egress: &Path) -> CaseRoot {
        CaseRoot::try_open(work, shim, egress).unwrap_or_else(|e| panic!("{e}"))
    }

    /// [`CaseRoot::open`], its failure as text: the adapter's error, which
    /// may name a path, so the by-hand build [`scrub`]s it.
    pub fn try_open(work: &Path, shim: &Path, egress: &Path) -> Result<CaseRoot, String> {
        let run = RunDir::new(work);
        let mut config =
            StoreConfig::new(dial()).map_err(|e| format!("the store's config: {e}"))?;
        config.signatures = SignaturePolicy::off();
        let store = Arc::new(
            OciImageStore::open(&work.join("store"), config)
                .map_err(|e| format!("the image store: {e}"))?,
        );
        let shim_copy = run.path().join("shim");
        fs::copy(shim, &shim_copy).map_err(|e| format!("copy the shim: {:?}", e.kind()))?;
        fs::set_permissions(&shim_copy, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod the shim: {:?}", e.kind()))?;
        let sandbox = Arc::new(
            LinuxSandbox::new(LinuxSandboxConfig {
                parent: parent(),
                root: run.path().join("sandbox"),
                rootfs: Box::new(OciRootfs(Arc::clone(&store))),
                host: HostOverrides {
                    allow_runner_swap: false,
                    allow_module_autoload: true,
                    allow_supplementary_groups: true,
                    allow_binfmt_interpreters: true,
                    allow_ext4_fast_commit: false,
                    allow_yama_ptrace_scope: true,
                },
                shim: Some(shim_copy),
                layer_disk_budget: DEFAULT_LAYER_DISK_BUDGET,
                total_layer_disk_budget: DEFAULT_TOTAL_LAYER_DISK_BUDGET,
            })
            .map_err(|e| format!("the sandbox: {e}"))?,
        );
        let pods = ReplicaPods::new(parts(&sandbox, &store, LoadPolicy::default()))
            .map_err(|e| format!("the replica parts: {e}"))?;
        // The verifier holds its ports in `Arc`s (ADR-065), and the pod
        // adapter is not `Sync` (its data factory is a boxed closure); a
        // build runs on one thread.
        #[allow(clippy::arc_with_non_send_sync)]
        let pods = Arc::new(pods);
        let sockets = Scratch::private("case-egress");
        let egress = RecordedEgress::new(egress, &sockets, "s");
        Ok(CaseRoot {
            pods,
            sandbox,
            store,
            egress,
            ids: Arc::new(RandomIds),
            clock: WallClock::new(),
            git_roots: Mutex::new(0),
            _sockets: sockets,
            work: work_names(work),
            run,
        })
    }

    pub fn run_dir(&self) -> &Path {
        self.run.path()
    }

    /// The directory of the egress sessions' sockets.
    pub fn egress_sockets(&self) -> PathBuf {
        self._sockets.path("")
    }

    /// What the root holds now that no case should: pods, layers, layer
    /// charges, git roots and egress proxies.
    pub fn leftovers(&self) -> Leftovers {
        let count = |dir: PathBuf, keep: &dyn Fn(&str) -> bool| {
            fs::read_dir(dir).map_or(0, |entries| {
                entries
                    .flatten()
                    .filter(|e| e.file_name().to_str().is_some_and(keep))
                    .count()
            })
        };
        let sandbox = self.run.path().join("sandbox");
        let disk = self.sandbox.layer_disk();
        Leftovers {
            pods: count(sandbox.join("pods"), &|_| true),
            layers: count(sandbox.join("layers"), &|_| true),
            kept: disk.kept,
            sealing: disk.sealing,
            git_roots: count(self.run.path().to_path_buf(), &|n| n.starts_with("git-")),
            egress: processes_naming(&self.egress_sockets()),
        }
    }

    /// A new `GitCli` on a root of its own in the run directory
    /// (`git-<n>`), `file://` and HTTPS, no credentials: a case
    /// repository is local (ADR-100, D1).
    pub fn git(&self) -> (Arc<GitCli>, PathBuf) {
        let n = {
            let mut n = self
                .git_roots
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *n += 1;
            *n
        };
        let root = self.run.path().join(format!("git-{n}"));
        let git = GitCli::open(GitCliConfig {
            git: host_git(),
            root: root.clone(),
            transports: Transports::HttpsAndFile,
            max_workspace_nodes: DEFAULT_MAX_NODES,
            credentials: None,
        })
        .unwrap_or_else(|e| panic!("{}", git_open_failure(&e, &self.work)));
        (Arc::new(git), root)
    }

    /// The rigs of one case repository's `git`; `measured` answers in a
    /// measured round, where `None` is an agent that answers nothing.
    pub fn rigs<'r>(
        &'r self,
        git: Arc<GitCli>,
        measured: Option<&'r Measured<'r>>,
    ) -> PodCaseRigs<'r> {
        PodCaseRigs {
            root: self,
            git,
            measured,
            log: Mutex::new(Vec::new()),
            inputs: Mutex::new(Vec::new()),
        }
    }
}

/// The work directory as named and, where it resolves elsewhere, as
/// resolved: the names [`git_open_failure`] scrubs.
pub fn work_names(work: &Path) -> Vec<PathBuf> {
    let mut names = vec![work.to_path_buf()];
    if let Ok(resolved) = work.canonicalize()
        && resolved != work
    {
        names.push(resolved);
    }
    names
}

/// The panic text of a `GitCli` that would not open on a git root: its
/// error with every path beneath the work directory, named as given or
/// resolved, replaced by `<BONELI_BENCH_WORK>` ([`scrub`]), so a failed
/// build prints no local path of its own (ADR-100, D11).
pub fn git_open_failure(error: &dyn fmt::Display, work: &[PathBuf]) -> String {
    let named: Vec<(PathBuf, &'static str)> = work.iter().map(|w| (w.clone(), WORK_VAR)).collect();
    format!("open git: {}", scrub(&error.to_string(), &named))
}

/// A measured round's scripted agent: its answers for the case's view and
/// base, as the test chooses them. A by-hand build has none.
pub type Measured<'m> = dyn Fn(&CaseView, &CommitSha) -> AgentScript + 'm;

/// One request an agent received, split by who wrote what, every part as
/// the bytes the agent got (no `Debug` form, which escapes `"`, `\\`, tab
/// and line breaks and so would hide a value holding one).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Request {
    /// The job: `triage`, `reproduction`, `root cause` or `fix`.
    pub job: &'static str,
    /// What the runner wrote, field by field: the ticket's key, title and
    /// body, the base's id and, for a triage after questions, the previous
    /// run's id, its outcome and each question it asked, which the runner
    /// hands back.
    pub runner: Vec<(&'static str, Vec<u8>)>,
    /// What the request carries back of the agent's own earlier answers:
    /// the test, then the analysis.
    pub echoed: Vec<(&'static str, Vec<u8>)>,
}

/// The ticket and base fields of a request, as the agent got them.
fn runner_fields(ticket: &boneli_domain::Ticket, base: &CommitSha) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("key", ticket.key.as_bytes().to_vec()),
        ("title", ticket.title.as_bytes().to_vec()),
        ("body", ticket.body.as_bytes().to_vec()),
        ("base", base.as_str().as_bytes().to_vec()),
    ]
}

/// The parts of one recorded request, split as [`Request`] says. A
/// triage after questions also carries the previous run's id and its
/// outcome: the questions comment's reference, raw, for the
/// `NeedsInformation` outcome the port always hands over, and the
/// outcome's `Debug` form for any other.
pub fn request(r: &AgentRequest) -> Request {
    match r {
        AgentRequest::Triage(q) => {
            let mut runner = runner_fields(&q.ticket, &q.base);
            if let Some(previous) = &q.previous {
                runner.push(("previous run", previous.run.as_str().as_bytes().to_vec()));
                let outcome = match &previous.outcome {
                    boneli_domain::Outcome::NeedsInformation { comment } => {
                        comment.as_bytes().to_vec()
                    }
                    other => format!("{other:?}").into_bytes(),
                };
                runner.push(("previous outcome", outcome));
                runner.extend(
                    previous
                        .questions
                        .iter()
                        .map(|t| ("question", t.as_bytes().to_vec())),
                );
            }
            Request {
                job: "triage",
                runner,
                echoed: Vec::new(),
            }
        }
        AgentRequest::WriteReproduction(q) => Request {
            job: "reproduction",
            runner: runner_fields(&q.ticket, &q.base),
            echoed: Vec::new(),
        },
        AgentRequest::AnalyzeRootCause(q) => Request {
            job: "root cause",
            runner: runner_fields(&q.ticket, &q.base),
            echoed: vec![("test", q.test.clone())],
        },
        AgentRequest::WriteFix(q) => Request {
            job: "fix",
            runner: runner_fields(&q.ticket, &q.base),
            echoed: vec![("test", q.test.clone()), ("analysis", q.analysis.clone())],
        },
    }
}

/// What a rig's agent was scripted to write: its first test and first
/// analysis, empty when it has none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wrote {
    pub test: Vec<u8>,
    pub analysis: Vec<u8>,
}

impl Wrote {
    fn of(script: &AgentScript) -> Wrote {
        let test = script
            .write_reproduction
            .iter()
            .find_map(|r| match r {
                Response::Answer(w) => Some(w.content.clone()),
                Response::Fail(_) => None,
            })
            .unwrap_or_default();
        let analysis = script
            .analyze_root_cause
            .iter()
            .find_map(|r| match r {
                Response::Answer(a) => Some(a.analysis.clone()),
                Response::Fail(_) => None,
            })
            .unwrap_or_default();
        Wrote { test, analysis }
    }
}

/// The first way `request` breaks the hidden part, or `None`: a hidden
/// value in any field the runner wrote, searched in the raw bytes at any
/// length (an empty value is skipped), a ticket key that is not neutral
/// (`CASE-<n>`), or an echoed part that is not byte for byte what the
/// agent wrote (`wrote`), so the runner can hand back nothing but the
/// agent's own text. The text names the field and the job, never the
/// value.
pub fn leak(request: &Request, hidden: &[Vec<u8>], wrote: &Wrote) -> Option<String> {
    let holds = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    for (field, bytes) in &request.runner {
        if let Some(i) = hidden.iter().position(|v| !v.is_empty() && holds(bytes, v)) {
            return Some(format!(
                "the {} request's {field} holds hidden value {i}",
                request.job
            ));
        }
    }
    let key = request
        .runner
        .iter()
        .find(|(f, _)| *f == "key")
        .map(|(_, b)| b.as_slice());
    let neutral = key
        .and_then(|k| k.strip_prefix(b"CASE-"))
        .is_some_and(|n| !n.is_empty() && n.iter().all(u8::is_ascii_digit));
    if !neutral {
        return Some(format!("the {} request's key is not neutral", request.job));
    }
    for (part, bytes) in &request.echoed {
        let own: &[u8] = match *part {
            "test" => &wrote.test,
            "analysis" => &wrote.analysis,
            _ => &[],
        };
        if bytes.as_slice() != own {
            return Some(format!(
                "the {} request's {part} is not what the agent wrote",
                request.job
            ));
        }
    }
    None
}

/// One verifier call of a rig: which, how long, whether it answered.
#[derive(Clone, Debug)]
pub struct Call {
    pub what: &'static str,
    pub ms: u64,
    pub ok: bool,
}

/// One egress session's record: each host and port with its connections,
/// then each refused host.
pub type EgressSeen = (Vec<(String, u64)>, Vec<String>);

/// What one rig did, for the test's assertions and the lines.
#[derive(Clone, Debug, Default)]
pub struct RigEntry {
    /// The case's id (the root sees it, ADR-100 D2; no line prints it).
    pub case: String,
    /// Whether a control's answers were handed over.
    pub control: bool,
    /// The fetch, snapshot, egress session and prepare, in milliseconds.
    pub open_ms: u64,
    /// `None` when the rig opened; else the failure's origin and detail.
    pub failed: Option<RigFailure>,
    /// The egress session's connections per host and the hosts it refused.
    pub egress: Option<EgressSeen>,
    pub calls: Vec<Call>,
    /// Every request the agent received: what the runner gave it and
    /// what it echoes of the agent's own answers, as raw bytes.
    pub requests: Vec<Request>,
    /// What the agent was scripted to write.
    pub wrote: Wrote,
    /// How many calls the forge received.
    pub forge: usize,
    /// The prepared layer's release: `None` until the rig closed.
    pub released: Option<bool>,
    pub close_ms: u64,
}

/// The root's `CaseRigs` on one case repository (ADR-100, D6).
pub struct PodCaseRigs<'r> {
    root: &'r CaseRoot,
    git: Arc<GitCli>,
    measured: Option<&'r Measured<'r>>,
    log: Mutex<Vec<RigEntry>>,
    /// Each `check_inputs` call: whether it passed and its milliseconds.
    inputs: Mutex<Vec<(bool, u64)>>,
}

impl PodCaseRigs<'_> {
    /// Every `check_inputs` call so far: whether it passed and its
    /// milliseconds (#403).
    pub fn inputs(&self) -> Vec<(bool, u64)> {
        self.inputs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Every rig opened so far, the failed ones included.
    pub fn entries(&self) -> Vec<RigEntry> {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn push(&self, entry: RigEntry) -> usize {
        let mut log = self.log.lock().unwrap_or_else(PoisonError::into_inner);
        log.push(entry);
        log.len() - 1
    }

    fn with<T>(&self, index: usize, f: impl FnOnce(&mut RigEntry) -> T) -> T {
        let mut log = self.log.lock().unwrap_or_else(PoisonError::into_inner);
        f(&mut log[index])
    }

    /// Fetch, snapshot, egress session, prepare; the session is closed on
    /// every path.
    fn prepare(
        &self,
        view: &CaseView,
        base: &CommitSha,
    ) -> Result<(PreparedId, Option<EgressSeen>), RigFailure> {
        let host = |detail: String| RigFailure {
            detail,
            origin: boneli_app::FaultOrigin::Host,
        };
        let checkout = self
            .git
            .fetch_base(view.repo(), base)
            .map_err(|e| host(format!("fetch the base: {e}")))?;
        let snapshot = self
            .git
            .snapshot(&checkout)
            .map_err(|e| host(format!("snapshot the base: {e}")))?;
        let pods = &self.root.pods;
        let hosts = pods.egress(view.replica()).map_err(|e| RigFailure {
            detail: e.to_string(),
            origin: e.origin(),
        })?;
        let session: Option<EgressSession> = if hosts.is_empty() {
            None
        } else {
            Some(
                self.root
                    .egress
                    .open(&hosts)
                    .map_err(|e| host(format!("the egress: {e}")))?,
            )
        };
        let report = pods.prepare(
            view.replica(),
            &WorkspaceBytes::new(snapshot),
            session.as_ref().map(|s| s.broker.clone()),
        );
        let record = match &session {
            Some(s) => match self.root.egress.close(s) {
                Ok(r) => Some((r.connections, r.refused)),
                Err(e) => {
                    if let Ok(prepared) = &report.result {
                        let _ = pods.release(prepared);
                    }
                    return Err(host(format!("close the egress: {e}")));
                }
            },
            None => None,
        };
        let prepared = report.result.map_err(|e| RigFailure {
            detail: e.to_string(),
            origin: e.origin(),
        })?;
        Ok((prepared, record))
    }
}

/// The agent of a rig: a control's answers as a script, a measured
/// round's scripted agent, or one with no answer at all, so every job
/// fails without a call of anything (a build needs no agent, ADR-100 D11).
fn agent_of(
    control: Option<ControlAnswers>,
    measured: Option<AgentScript>,
) -> (MemoryAgent, Wrote) {
    let script = match (control, measured) {
        (Some(c), _) => {
            let verdict = if c.questions().is_empty() {
                TriageVerdict::Ready
            } else {
                TriageVerdict::NeedsInformation {
                    questions: c.questions().to_vec(),
                }
            };
            AgentScript {
                triage: vec![Response::Answer(TriageReport {
                    verdict,
                    cost_micro_usd: 0,
                    transcript: Transcript::NotProduced,
                })],
                write_reproduction: vec![Response::Answer(Written {
                    content: c.test().to_vec(),
                    cost_micro_usd: 0,
                    transcript: Transcript::NotProduced,
                })],
                analyze_root_cause: vec![Response::Answer(RootCauseReport {
                    analysis: c.analysis().to_vec(),
                    citations: c.citations().to_vec(),
                    cost_micro_usd: 0,
                    transcript: Transcript::NotProduced,
                })],
                write_fix: vec![Response::Answer(Written {
                    content: c.fix().to_vec(),
                    cost_micro_usd: 0,
                    transcript: Transcript::NotProduced,
                })],
            }
        }
        (None, Some(script)) => script,
        (None, None) => AgentScript::default(),
    };
    let wrote = Wrote::of(&script);
    (MemoryAgent::new(script), wrote)
}

/// The replica verifier with every call timed.
struct Timed {
    inner: ReplicaVerifier<GitCli, Pods, RandomIds>,
    calls: Mutex<Vec<Call>>,
}

impl Timed {
    fn time<T>(
        &self,
        what: &'static str,
        f: impl FnOnce() -> Result<T, JobFailure>,
    ) -> Result<T, JobFailure> {
        let started = Instant::now();
        let out = f();
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Call {
                what,
                ms: millis(started),
                ok: out.is_ok(),
            });
        out
    }
}

impl Verifier for Timed {
    fn check_reproduction(&self, base: &CommitSha, test: &[u8]) -> Result<TestStatus, JobFailure> {
        self.time("reproduction", || self.inner.check_reproduction(base, test))
    }

    fn verify_citations(
        &self,
        base: &CommitSha,
        citations: &[Citation],
    ) -> Result<Vec<CitationStatus>, JobFailure> {
        self.time("citations", || self.inner.verify_citations(base, citations))
    }

    fn verify_fix(
        &self,
        base: &CommitSha,
        diff: &[u8],
        test: &[u8],
    ) -> Result<FixChecks, JobFailure> {
        self.time("fix gate", || self.inner.verify_fix(base, diff, test))
    }
}

fn millis(since: Instant) -> u64 {
    u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX)
}

struct PodRig<'a, 'r> {
    rigs: &'a PodCaseRigs<'r>,
    index: usize,
    prepared: PreparedId,
    verifier: Timed,
    agent: MemoryAgent,
    forge: MemoryForge,
}

impl CaseRig for PodRig<'_, '_> {
    fn verifier(&self) -> &dyn Verifier {
        &self.verifier
    }

    fn agent(&self) -> &dyn Agent {
        &self.agent
    }

    fn forge(&self) -> &dyn Forge {
        &self.forge
    }

    fn close(self: Box<Self>) {
        let started = Instant::now();
        let released = self.rigs.root.pods.release(&self.prepared).is_ok();
        let calls = self
            .verifier
            .calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let requests = self.agent.requests().iter().map(request).collect();
        let forge = self.forge.requests().len();
        self.rigs.with(self.index, |e| {
            e.released = Some(released);
            e.calls = calls;
            e.requests = requests;
            e.forge = forge;
            e.close_ms = millis(started);
        });
    }
}

impl CaseRigs for PodCaseRigs<'_> {
    fn check(&self, view: &CaseView) -> Result<(), RigFailure> {
        self.root
            .pods
            .check(view.replica())
            .map_err(|e| RigFailure {
                detail: e.to_string(),
                origin: e.origin(),
            })
    }

    /// The verifier's pod-less rules on `B0` through BuildCase's own git,
    /// with the rule values from the configuration (#403, ADR-116): no
    /// pod, no prepare. Timed for its build line.
    fn check_inputs(
        &self,
        view: &CaseView,
        git: &dyn Git,
        base: &CheckoutId,
        test: &[u8],
        fix: &[u8],
    ) -> Result<(), JobFailure> {
        let started = Instant::now();
        let out = boneli_verifier_replica::check_inputs(
            git,
            &*self.root.pods,
            view.replica(),
            base,
            test,
            fix,
        );
        self.inputs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((out.is_ok(), millis(started)));
        out
    }

    fn open(
        &self,
        view: &CaseView,
        base: &CommitSha,
        control: Option<ControlAnswers>,
    ) -> Result<Box<dyn CaseRig + '_>, RigFailure> {
        let started = Instant::now();
        let index = self.push(RigEntry {
            case: view.visible().id().as_str().to_owned(),
            control: control.is_some(),
            ..RigEntry::default()
        });
        let prepared = self.prepare(view, base);
        let open_ms = millis(started);
        let (prepared, egress) = match prepared {
            Ok(p) => p,
            Err(failure) => {
                self.with(index, |e| {
                    e.open_ms = open_ms;
                    e.failed = Some(failure.clone());
                });
                return Err(failure);
            }
        };
        self.with(index, |e| {
            e.open_ms = open_ms;
            e.egress = egress;
        });
        let measured = match (&control, self.measured) {
            (None, Some(m)) => Some(m(view, base)),
            _ => None,
        };
        let (agent, wrote) = agent_of(control, measured);
        self.with(index, |e| e.wrote = wrote);
        Ok(Box::new(PodRig {
            rigs: self,
            index,
            verifier: Timed {
                inner: ReplicaVerifier::new(
                    Arc::clone(&self.git),
                    Arc::clone(&self.root.pods),
                    Arc::clone(&self.root.ids),
                    VerifierConfig {
                        repo: view.repo().clone(),
                        prepared: prepared.clone(),
                    },
                ),
                calls: Mutex::new(Vec::new()),
            },
            prepared,
            agent,
            forge: MemoryForge::new(),
        }))
    }
}

/// How many processes have `dir` in their command line.
pub fn processes_naming(dir: &Path) -> usize {
    let needle = dir.as_os_str().as_encoded_bytes();
    let Ok(entries) = fs::read_dir("/proc") else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
        })
        .filter(|e| {
            fs::read(e.path().join("cmdline"))
                .is_ok_and(|c| !needle.is_empty() && c.windows(needle.len()).any(|w| w == needle))
        })
        .count()
}

// ------------------------------------------------------------ the lines

/// How one case's build ended, from the outcome's and the error's
/// variants alone: no id, path, commit or text (ADR-100, D11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    Built,
    AlreadyBuilt,
    Stale,
    /// The case directory or a source breaks the format (`Invalid`), or
    /// the id is not in the set.
    Invalid,
    /// A record raced in (`write_built`'s `AlreadyBuilt`).
    Raced,
    /// The case set's storage failed.
    Storage,
    /// A rule refused the case; the key it names.
    Refused(&'static str),
    Leak,
    AlreadyPushed,
    FixedPushed,
    Git(GitCall),
    Rig(RigCall, Origin),
    Verifier(VerifierCall, Side),
    Repository(RepoRule),
}

/// `FaultOrigin` with an order, for the counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Origin {
    Workload,
    Host,
}

impl Ended {
    /// The end of `BuildCase::run`'s result.
    pub fn of(result: &Result<BuildOutcome, BuildCaseError>) -> Ended {
        match result {
            Ok(BuildOutcome::Built { .. }) => Ended::Built,
            Ok(BuildOutcome::AlreadyBuilt(_)) => Ended::AlreadyBuilt,
            Err(e) => match e {
                BuildCaseError::Cases(c) => match c {
                    CasesError::Stale(_) => Ended::Stale,
                    CasesError::UnknownId(_) | CasesError::Invalid { .. } => Ended::Invalid,
                    CasesError::AlreadyBuilt(_) => Ended::Raced,
                    CasesError::Storage { .. } => Ended::Storage,
                },
                BuildCaseError::Refused(r) => Ended::Refused(r.key()),
                BuildCaseError::Leak(_) => Ended::Leak,
                BuildCaseError::AlreadyPushed { .. } => Ended::AlreadyPushed,
                BuildCaseError::FixedPushed { .. } => Ended::FixedPushed,
                BuildCaseError::Git { call, .. } => Ended::Git(*call),
                BuildCaseError::Rig { call, origin, .. } => Ended::Rig(
                    *call,
                    match origin {
                        boneli_app::FaultOrigin::Workload => Origin::Workload,
                        boneli_app::FaultOrigin::Host => Origin::Host,
                    },
                ),
                BuildCaseError::Verifier { call, .. } => Ended::Verifier(*call, e.side()),
            },
        }
    }

    /// Whether the by-hand build counts the case as done.
    pub fn done(self) -> bool {
        matches!(self, Ended::Built | Ended::AlreadyBuilt)
    }
}

impl fmt::Display for Ended {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Ended::Built => f.write_str("built"),
            Ended::AlreadyBuilt => f.write_str("already built"),
            Ended::Stale => f.write_str("stale (author)"),
            Ended::Invalid => f.write_str("invalid (author)"),
            Ended::Raced => f.write_str("record written by another build"),
            Ended::Storage => f.write_str("case set storage (host)"),
            Ended::Refused(key) => write!(f, "refused: {key} (author)"),
            Ended::Leak => f.write_str("refused: the visible text leaks (author)"),
            Ended::AlreadyPushed => f.write_str("already pushed (operator)"),
            Ended::FixedPushed => f.write_str("fixed branch already pushed (operator)"),
            Ended::Git(call) => write!(f, "git {call:?} failed (host)"),
            Ended::Rig(call, origin) => write!(f, "rig {call:?} failed ({origin:?})"),
            Ended::Verifier(call, side) => write!(f, "verifier {call:?} failed ({side:?})"),
            Ended::Repository(rule) => write!(f, "case repository {} (operator)", rule.name()),
        }
    }
}

/// A step of one case's build as the root sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The case repository's rules.
    Repository,
    /// The verifier's pod-less rules on `B0`, before the pushes (#403).
    Inputs,
    /// The rig's open: fetch, snapshot, egress session, prepare.
    Prepare,
    /// The pre-check.
    Reproduction,
    /// A fix gate, 1 or 2.
    FixGate(u8),
    /// Another verifier call.
    Verifier,
    /// The rig's close.
    Close,
    /// The whole build, with its end.
    Build,
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Step::Repository => f.write_str("repository"),
            Step::Inputs => f.write_str("inputs"),
            Step::Prepare => f.write_str("prepare"),
            Step::Reproduction => f.write_str("reproduction"),
            Step::FixGate(n) => write!(f, "fix gate {n}"),
            Step::Verifier => f.write_str("verifier"),
            Step::Close => f.write_str("close"),
            Step::Build => f.write_str("build"),
        }
    }
}

/// What a step gave: a step inside the build passed or failed; the build
/// step carries the case's end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineOutcome {
    Ok,
    Failed,
    Ended(Ended),
}

/// One terminal line: `case <k> of <n>: <step>: <outcome>, <seconds> s`.
/// Enums and numbers only, so the by-hand build's terminal output may be
/// pasted into a public pull request (ADR-100, D11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuildLine {
    pub case: usize,
    pub of: usize,
    pub step: Step,
    pub outcome: LineOutcome,
    pub ms: u64,
}

impl fmt::Display for BuildLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let outcome = match self.outcome {
            LineOutcome::Ok => String::from("ok"),
            LineOutcome::Failed => String::from("failed"),
            LineOutcome::Ended(end) => end.to_string(),
        };
        write!(
            f,
            "case {} of {}: {}: {}, {}.{} s",
            self.case,
            self.of,
            self.step,
            outcome,
            self.ms / 1000,
            (self.ms % 1000) / 100
        )
    }
}

/// The lines of a rig's entry: its open, each verifier call (the first
/// reproduction call is the pre-check, the fix gates are numbered) and
/// its close.
pub fn rig_lines(case: usize, of: usize, entry: &RigEntry) -> Vec<BuildLine> {
    let line = |step, outcome, ms| BuildLine {
        case,
        of,
        step,
        outcome,
        ms,
    };
    let ok = |ok: bool| {
        if ok {
            LineOutcome::Ok
        } else {
            LineOutcome::Failed
        }
    };
    let mut lines = vec![line(
        Step::Prepare,
        ok(entry.failed.is_none()),
        entry.open_ms,
    )];
    let mut gates = 0u8;
    for call in &entry.calls {
        let step = match call.what {
            "reproduction" => Step::Reproduction,
            "fix gate" => {
                gates = gates.saturating_add(1);
                Step::FixGate(gates)
            }
            _ => Step::Verifier,
        };
        lines.push(line(step, ok(call.ok), call.ms));
    }
    if let Some(released) = entry.released {
        lines.push(line(Step::Close, ok(released), entry.close_ms));
    }
    lines
}

/// The lines of one case that reached `BuildCase`: each rig's lines, then
/// the build line with its end.
pub fn case_lines(
    case: usize,
    of: usize,
    entries: &[RigEntry],
    end: Ended,
    ms: u64,
) -> Vec<BuildLine> {
    let mut lines: Vec<BuildLine> = entries
        .iter()
        .flat_map(|entry| rig_lines(case, of, entry))
        .collect();
    lines.push(BuildLine {
        case,
        of,
        step: Step::Build,
        outcome: LineOutcome::Ended(end),
        ms,
    });
    lines
}

/// The counts per end, each end once in the order it first came:
/// `cases <n>: <end>: <count>, ...`.
pub fn counts_line(ends: &[Ended]) -> String {
    let mut counts: Vec<(Ended, usize)> = Vec::new();
    for end in ends {
        match counts.iter_mut().find(|(e, _)| e == end) {
            Some((_, n)) => *n += 1,
            None => counts.push((*end, 1)),
        }
    }
    let parts: Vec<String> = counts.iter().map(|(e, n)| format!("{e}: {n}")).collect();
    format!("cases {}: {}", ends.len(), parts.join(", "))
}

/// One case of a build: its end, its rigs and its calls of the Git port
/// (the rigs' own git calls not counted).
pub struct CaseRun {
    pub id: CaseId,
    pub end: Ended,
    /// Every rig opened for it, in order.
    pub rigs: Vec<RigEntry>,
    /// `BuildCase`'s `fetch_base` calls.
    pub fetches: usize,
    /// `BuildCase`'s `push` calls.
    pub pushes: usize,
}

/// What the root holds after a build, read before it drops: none of it
/// may be left (ADR-100, D11, "Nothing left open").
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Leftovers {
    /// Entries in the sandbox's pods directory.
    pub pods: usize,
    /// Entries in the sandbox's layers directory.
    pub layers: usize,
    /// The layer disk's live charges and seal grants, in bytes.
    pub kept: u64,
    pub sealing: u64,
    /// Git roots in the run directory.
    pub git_roots: usize,
    /// Egress proxies whose socket lies in the root's socket directory.
    pub egress: usize,
}

/// What a by-hand build gave.
pub struct BuildSummary {
    /// Every case's line, in the order printed.
    pub lines: Vec<BuildLine>,
    /// Every line printed, as printed: the case lines, then [`end_lines`].
    pub printed: Vec<String>,
    /// Each case, in the order built.
    pub cases: Vec<CaseRun>,
    /// The private report's path.
    pub report: PathBuf,
    /// The run's wall time.
    pub ms: u64,
    /// What the root held at the end, before it dropped.
    pub left: Leftovers,
    /// The run directory, gone once the root dropped.
    pub run_dir: PathBuf,
}

/// The `Git` port over a case's `GitCli`, counting `BuildCase`'s fetches
/// and pushes.
struct Counted {
    inner: Arc<GitCli>,
    calls: Mutex<(usize, usize)>,
}

impl Counted {
    fn count(&self, push: bool) {
        let mut calls = self.calls.lock().unwrap_or_else(PoisonError::into_inner);
        if push {
            calls.1 += 1;
        } else {
            calls.0 += 1;
        }
    }
}

impl Git for Counted {
    fn fetch_base(
        &self,
        repo: &RepoUrl,
        base: &CommitSha,
    ) -> Result<boneli_app::CheckoutId, boneli_app::GitError> {
        self.count(false);
        self.inner.fetch_base(repo, base)
    }
    fn read(
        &self,
        checkout: &boneli_app::CheckoutId,
        path: &boneli_app::RelativePath,
    ) -> Result<Option<Vec<u8>>, boneli_app::GitError> {
        self.inner.read(checkout, path)
    }
    fn files(
        &self,
        checkout: &boneli_app::CheckoutId,
    ) -> Result<boneli_app::TreeFiles, boneli_app::GitError> {
        self.inner.files(checkout)
    }
    fn with_files(
        &self,
        checkout: &boneli_app::CheckoutId,
        files: &[(boneli_app::RelativePath, Vec<u8>)],
    ) -> Result<boneli_app::CheckoutId, boneli_app::GitError> {
        self.inner.with_files(checkout, files)
    }
    fn snapshot(&self, checkout: &boneli_app::CheckoutId) -> Result<Vec<u8>, boneli_app::GitError> {
        self.inner.snapshot(checkout)
    }
    fn diff(
        &self,
        checkout: &boneli_app::CheckoutId,
        workspace: &[u8],
    ) -> Result<Vec<u8>, boneli_app::GitError> {
        self.inner.diff(checkout, workspace)
    }
    fn changes_between(
        &self,
        from: &[u8],
        to: &[u8],
    ) -> Result<boneli_app::WorkspaceChanges, boneli_app::GitError> {
        self.inner.changes_between(from, to)
    }
    fn apply(
        &self,
        checkout: &boneli_app::CheckoutId,
        diff: &[u8],
    ) -> Result<boneli_app::CheckoutId, boneli_app::GitError> {
        self.inner.apply(checkout, diff)
    }
    fn patch_between(
        &self,
        base: &boneli_app::CheckoutId,
        after: &boneli_app::CheckoutId,
    ) -> Result<Result<boneli_domain::Patch, boneli_domain::UnreadablePath>, boneli_app::GitError>
    {
        self.inner.patch_between(base, after)
    }
    fn push(
        &self,
        checkout: &boneli_app::CheckoutId,
        branch: &boneli_app::BranchName,
        commit: &boneli_app::CommitInfo,
    ) -> Result<CommitSha, boneli_app::GitError> {
        self.count(true);
        self.inner.push(checkout, branch, commit)
    }
}

/// `build-<n>.txt` in `work`, `n` one above the highest there.
pub fn next_report(work: &Path) -> PathBuf {
    let highest = fs::read_dir(work)
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|e| {
                    e.file_name()
                        .to_str()
                        .and_then(|n| n.strip_prefix("build-"))
                        .and_then(|n| n.strip_suffix(".txt"))
                        .and_then(|n| n.parse::<u32>().ok())
                })
                .max()
                .unwrap_or(0)
        })
        .unwrap_or(0);
    work.join(format!("build-{}.txt", highest + 1))
}

/// The private report's text of one case: its ordinal and id, then its
/// end and, for a failure, the error's text and its withheld detail.
fn report_lines(
    k: usize,
    id: &CaseId,
    result: &Result<BuildOutcome, BuildCaseError>,
) -> Vec<String> {
    let mut lines = vec![format!("case {k}: {}", id.as_str())];
    match result {
        Ok(_) => lines.push(format!("case {k}: {}", Ended::of(result))),
        Err(e) => {
            lines.push(format!("case {k}: {}: {e}", Ended::of(result)));
            let detail = match e {
                BuildCaseError::Leak(w) => format!("{:?}", w.get()),
                BuildCaseError::Git { error, .. } => format!("{:?}", error.get()),
                BuildCaseError::Rig { detail, .. } => detail.get().clone(),
                BuildCaseError::Verifier { failure, .. } => format!("{:?}", failure.get()),
                other => format!("{other:?}"),
            };
            lines.push(format!("case {k}: detail: {detail}"));
        }
    }
    lines
}

/// Writes the private report, a new file of mode 0600.
pub fn write_report(path: &Path, lines: &[String]) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap_or_else(|e| panic!("the report: {:?}", e.kind()));
    let mut text = lines.join("\n");
    text.push('\n');
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_data())
        .unwrap_or_else(|e| panic!("the report: {:?}", e.kind()));
}

/// The case store a build hands to `BuildCase`: `read` of its one case
/// gives the result read before the repository's rules, so the rules
/// judge the bytes the build goes on with, and a case rewritten between
/// the two reads is not built from bytes no rule saw (ADR-100, D11).
/// Every other call is the store's.
pub struct ReadOnce<'a> {
    inner: &'a dyn Cases,
    id: CaseId,
    read: Result<Case, CasesError>,
}

impl ReadOnce<'_> {
    /// `BuildCase` on the case as read once: its step 1 reads this store,
    /// never the one beneath it.
    pub fn build(
        &self,
        git: &dyn Git,
        rigs: &dyn CaseRigs,
        clock: &dyn Clock,
    ) -> Result<BuildOutcome, BuildCaseError> {
        BuildCase {
            cases: self,
            git,
            rigs,
            clock,
        }
        .run(&self.id)
    }
}

impl Cases for ReadOnce<'_> {
    fn ids(&self) -> Result<Vec<CaseId>, CasesError> {
        self.inner.ids()
    }

    fn read(&self, id: &CaseId) -> Result<Case, CasesError> {
        if *id == self.id {
            self.read.clone()
        } else {
            self.inner.read(id)
        }
    }

    fn write_built(
        &self,
        id: &CaseId,
        stamp: &SourceStamp,
        built: &Built,
    ) -> Result<(), CasesError> {
        self.inner.write_built(id, stamp, built)
    }
}

/// Reads the case `id` of `cases` once and, when it read and is not built
/// yet, judges its repository ([`repository_rule`]). Gives the rule's
/// verdict, `None` when it did not run (a failed read, which `BuildCase`
/// then ends the case with, or a built case, which costs no fetch), and
/// the store `BuildCase` must read the case from.
pub fn check_case<'a>(
    cases: &'a dyn Cases,
    id: &CaseId,
    outside: &Outside,
) -> (Option<Result<PathBuf, RepoRule>>, ReadOnce<'a>) {
    let read = cases.read(id);
    let verdict = match &read {
        Ok(case) if case.built.is_none() => Some(repository_rule(&case.source.repo, outside)),
        _ => None,
    };
    (
        verdict,
        ReadOnce {
            inner: cases,
            id: id.clone(),
            read,
        },
    )
}

/// Prints a line, the only way the build writes to the terminal.
fn say(text: String, printed: &mut Vec<String>) {
    println!("{text}");
    printed.push(text);
}

/// The lines that end a build's output: the counts per end and the
/// private report's name, never its directory. Of the ends and the
/// report's path only, so they name no case (`build_lines_name_no_case`).
pub fn end_lines(ends: &[Ended], report: &Path) -> Vec<String> {
    let mut lines = vec![format!("case build: {}", counts_line(ends))];
    if let Some(name) = report.file_name().and_then(|n| n.to_str()) {
        lines.push(format!(
            "case build: the private report is {name} in the work directory"
        ));
    }
    lines
}

/// Builds every case of `inputs` on `root`, in ascending id order (ADR-100,
/// D11): the case repository's rules before any fetch, then `BuildCase` on
/// a `GitCli` root of the case's own, removed when the case ends. Prints
/// every line as it comes, then the counts, and writes the private report.
pub fn build_cases(inputs: &Inputs, root: &CaseRoot, outside: &Outside) -> BuildSummary {
    let started = Instant::now();
    let of = inputs.ids.len();
    let mut lines = Vec::new();
    let mut printed = Vec::new();
    let mut report = Vec::new();
    let mut cases: Vec<CaseRun> = Vec::new();
    for (i, id) in inputs.ids.iter().enumerate() {
        let k = i + 1;
        let case_started = Instant::now();
        let mut emit = |line: BuildLine, lines: &mut Vec<BuildLine>| {
            say(format!("case build: {line}"), &mut printed);
            lines.push(line);
        };
        // The case read once; the repository's rules, for a case not
        // built yet, judge what `BuildCase` then reads.
        let rule_started = Instant::now();
        let (verdict, store) = check_case(&inputs.cases, id, outside);
        if let Some(checked) = verdict {
            emit(
                BuildLine {
                    case: k,
                    of,
                    step: Step::Repository,
                    outcome: if checked.is_ok() {
                        LineOutcome::Ok
                    } else {
                        LineOutcome::Failed
                    },
                    ms: millis(rule_started),
                },
                &mut lines,
            );
            if let Err(rule) = checked {
                let end = Ended::Repository(rule);
                emit(
                    BuildLine {
                        case: k,
                        of,
                        step: Step::Build,
                        outcome: LineOutcome::Ended(end),
                        ms: millis(case_started),
                    },
                    &mut lines,
                );
                report.push(format!("case {k}: {}", id.as_str()));
                report.push(format!("case {k}: {end}"));
                cases.push(CaseRun {
                    id: id.clone(),
                    end,
                    rigs: Vec::new(),
                    fetches: 0,
                    pushes: 0,
                });
                continue;
            }
        }
        let (git, git_root) = root.git();
        let case_rigs = root.rigs(Arc::clone(&git), None);
        let counted = Counted {
            inner: Arc::clone(&git),
            calls: Mutex::new((0, 0)),
        };
        let result = store.build(&counted, &case_rigs, &root.clock);
        let entries = case_rigs.entries();
        let inputs = case_rigs.inputs();
        let (fetches, pushes) = *counted.calls.lock().unwrap_or_else(PoisonError::into_inner);
        drop(counted);
        drop(case_rigs);
        drop(git);
        let _ = fs::remove_dir_all(&git_root);
        let end = Ended::of(&result);
        for (passed, ms) in inputs {
            emit(
                BuildLine {
                    case: k,
                    of,
                    step: Step::Inputs,
                    outcome: if passed {
                        LineOutcome::Ok
                    } else {
                        LineOutcome::Failed
                    },
                    ms,
                },
                &mut lines,
            );
        }
        for line in case_lines(k, of, &entries, end, millis(case_started)) {
            emit(line, &mut lines);
        }
        report.extend(report_lines(k, id, &result));
        cases.push(CaseRun {
            id: id.clone(),
            end,
            rigs: entries,
            fetches,
            pushes,
        });
    }
    let all: Vec<Ended> = cases.iter().map(|c| c.end).collect();
    let path = next_report(inputs.work.path());
    write_report(&path, &report);
    for text in end_lines(&all, &path) {
        say(text, &mut printed);
    }
    BuildSummary {
        lines,
        printed,
        cases,
        report: path,
        ms: millis(started),
        left: root.leftovers(),
        run_dir: root.run_dir().to_path_buf(),
    }
}

/// The by-hand build (ADR-100, D11): its inputs through `get`, the shim
/// and the egress binary it names, then [`build_cases`] on a root of its
/// own, which goes, its run directory with it, before this returns.
/// Panics, naming the variable and the rule, on an input refused, before
/// any case is read.
pub fn build_cases_with(get: Vars<'_>, checkout: &Path, target: &Path) -> BuildSummary {
    let binary = |var: &'static str| -> PathBuf {
        let path = path_var(get, var).unwrap_or_else(|e| match e.rule {
            Rule::Unset => panic!(
                "{e}: the shim is {} and the egress {EGRESS_BUILD}",
                "the static shim (cargo build --release --locked -p boneli-shim --target \
                 <arch>-unknown-linux-musl)"
            ),
            _ => panic!("{e}"),
        });
        path.canonicalize()
            .unwrap_or_else(|e| panic!("{var} cannot be read: {:?}", e.kind()))
    };
    let shim = binary(SHIM_VAR);
    let egress = binary(EGRESS_VAR);
    let inputs = open_inputs(get, checkout, target).unwrap_or_else(|e| panic!("{e}"));
    let outside = Outside::of(&inputs, checkout, target);
    let named = [
        (inputs.work.path().to_path_buf(), WORK_VAR),
        (inputs.cases_dir.clone(), CASES_VAR),
        (shim.clone(), SHIM_VAR),
        (egress.clone(), EGRESS_VAR),
    ];
    let root = CaseRoot::try_open(inputs.work.path(), &shim, &egress)
        .unwrap_or_else(|e| panic!("{}", scrub(&e, &named)));
    build_cases(&inputs, &root, &outside)
}

/// `text` with every named path, and every path beneath it, replaced by
/// `<VAR>`: an adapter's error names paths, and the by-hand build's
/// output names none (ADR-100, D11). The longest path first, so a path
/// beneath another is replaced whole.
pub fn scrub(text: &str, named: &[(PathBuf, &'static str)]) -> String {
    let mut named: Vec<(String, &str)> = named
        .iter()
        .filter_map(|(p, v)| p.to_str().map(|p| (p.to_owned(), *v)))
        .filter(|(p, _)| p.len() > 1)
        .collect();
    named.sort_by_key(|(p, _)| std::cmp::Reverse(p.len()));
    let mut out = text.to_owned();
    for (path, var) in named {
        out = out.replace(&path, &format!("<{var}>"));
    }
    out
}
