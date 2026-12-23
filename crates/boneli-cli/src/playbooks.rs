//! The playbooks (ADR-099, #11): one private directory of TOML files, one
//! per stage, each named by its id and versioned by ADR-078's playbook
//! version of its two texts.
//!
//! The texts are the service and belong to the private repository; this
//! module holds the format and the loader only. What it loads stays in
//! memory: `Debug`, the log and every error name a playbook by its file,
//! id and version, never by a text.

use std::cell::RefCell;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use boneli_agent_claude_code::{
    JobKind, MAX_TASK_BYTES, Playbook, Playbooks, check_playbook, playbook_version,
};
use boneli_private_dir::{Error as RuleError, check_ancestor_dirs};
use boneli_toml::{Limits, Value};

use crate::config::{Keys, read_checked_file};
use crate::log::{Level, Log, escaped};

/// The most files the directory may hold: five stages are needed at most,
/// so 64 is room for none but mistakes; it bounds what one load reads at
/// 64 × [`MAX_PLAYBOOK_FILE_BYTES`], about 17 MB.
pub const MAX_PLAYBOOK_FILES: usize = 64;

/// The largest playbook file, 266,238 bytes: its two texts at
/// [`MAX_TASK_BYTES`] each, the most one argv string carries, and 4,096
/// bytes for the keys, the quotes and the escapes of a few characters.
pub const MAX_PLAYBOOK_FILE_BYTES: usize = 2 * MAX_TASK_BYTES + 4_096;

/// The one version of the format this program reads, the value of
/// `format`.
pub const FORMAT: i64 = 1;

/// The one agent this program runs, the value of `agent`.
pub const AGENT: &str = "claude-code";

/// The name every playbook file ends in.
const SUFFIX: &str = ".toml";

/// The most bytes of an unknown key a problem shows; a longer one is
/// named by its first 16 bytes and its length, so text written where a
/// key should be stays out of the log (ADR-099, D7).
pub const MAX_ECHOED_KEY_BYTES: usize = 16;

/// What a playbook is for: a job of the debugging line, or the
/// environment job of the env builder (ADR-072, D11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    /// `triage`.
    Triage,
    /// `reproduction`.
    Reproduction,
    /// `root_cause`.
    RootCause,
    /// `fix`.
    Fix,
    /// `environment`, at most once; `boneli onboard` runs it (ADR-112, D4).
    Environment,
}

impl Stage {
    /// Every stage, the four the directory must have first.
    pub const ALL: [Stage; 5] = [
        Stage::Triage,
        Stage::Reproduction,
        Stage::RootCause,
        Stage::Fix,
        Stage::Environment,
    ];

    /// Its value of `stage`.
    pub fn name(self) -> &'static str {
        match self {
            Stage::Triage => "triage",
            Stage::Reproduction => "reproduction",
            Stage::RootCause => "root_cause",
            Stage::Fix => "fix",
            Stage::Environment => "environment",
        }
    }

    /// The job that runs it.
    pub fn job(self) -> JobKind {
        match self {
            Stage::Triage => JobKind::Triage,
            Stage::Reproduction => JobKind::Reproduction,
            Stage::RootCause => JobKind::RootCause,
            Stage::Fix => JobKind::Fix,
            Stage::Environment => JobKind::Environment,
        }
    }

    /// The stage `name` is the value of, exactly: no case folding, no
    /// white space.
    fn named(name: &str) -> Option<Stage> {
        Stage::ALL.into_iter().find(|s| s.name() == name)
    }

    /// Its place in [`Stage::ALL`].
    fn index(self) -> usize {
        self as usize
    }
}

/// The playbooks of one directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loaded {
    /// The four of the debugging line.
    pub agent: Playbooks,
    /// The environment job's, when the directory has one.
    pub environment: Option<Playbook>,
}

impl Loaded {
    /// Every playbook with its stage, in the order of [`Stage::ALL`].
    pub fn each(&self) -> Vec<(Stage, &Playbook)> {
        let mut each: Vec<_> = Stage::ALL
            .into_iter()
            .filter_map(|stage| Some((stage, self.agent.get(stage.job())?)))
            .collect();
        if let Some(environment) = &self.environment {
            each.push((Stage::Environment, environment));
        }
        each
    }

    /// One `playbook.loaded` line per playbook: its stage, id and version.
    pub fn log(&self, log: &Log) {
        for (stage, playbook) in self.each() {
            log.event(
                Level::Info,
                "playbook.loaded",
                [
                    ("stage", stage.name().into()),
                    ("id", playbook.id.as_str().into()),
                    ("version", playbook.version.as_str().into()),
                ],
            );
        }
    }
}

/// Why the directory is refused: every problem found, at least one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaybookError {
    /// One sentence each, naming the file where there is one, never
    /// quoting a text.
    pub problems: Vec<String>,
}

impl PlaybookError {
    fn one(problem: String) -> PlaybookError {
        PlaybookError {
            problems: vec![problem],
        }
    }
}

impl fmt::Display for PlaybookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.problems.join("; "))
    }
}

impl std::error::Error for PlaybookError {}

/// Loads the directory `dir`. Only root or the runner's user may be able
/// to change what a job is told, and the texts are private, so the
/// directory, with its symlinks resolved, and every file in it fit one of
/// the two layouts of ADR-099 D4, the same one, checked before each is
/// opened: owned by the runner's user and read by it alone (directory
/// 0700 or 0500, files 0600 or 0400), or owned by root and read by the
/// runner through one of its groups (0750 or 0550, 0640 or 0440). No
/// directory above it can be changed by anyone else, and it holds nothing
/// but regular files named `<name>.toml`, at most [`MAX_PLAYBOOK_FILES`]
/// of them.
pub fn load(dir: &Path) -> Result<Loaded, PlaybookError> {
    let at_dir = |why: String| PlaybookError::one(format!("the playbook directory: {why}"));
    let runner = Runner::current().map_err(at_dir)?;
    let resolved = dir.canonicalize().map_err(|e| at_dir(e.to_string()))?;
    // Before it is opened: a layout this program cannot read is named,
    // not left to the listing's `EACCES`.
    let meta = fs::symlink_metadata(&resolved).map_err(|e| at_dir(e.to_string()))?;
    if !meta.is_dir() {
        return Err(at_dir(String::from("it is not a directory")));
    }
    let layout = layout_problem(
        Entry::Directory,
        meta.uid(),
        meta.gid(),
        meta.mode(),
        &runner,
    )
    .map_err(at_dir)?;
    check_ancestor_dirs(&resolved).map_err(|e| at_dir(ancestor_problem(&resolved, e)))?;
    if layout == Layout::RootOwned {
        let configured = if dir.is_absolute() { dir } else { &resolved };
        root_path_on_disk(configured).map_err(at_dir)?;
    }
    let opened = fs::File::open(&resolved).map_err(|e| at_dir(e.to_string()))?;
    same_file(&opened, &meta).map_err(at_dir)?;
    if let Some(why) = acl_problem(&opened) {
        return Err(at_dir(why));
    }
    let names = entries(&resolved).map_err(at_dir)?;
    let mut problems = Vec::new();
    let mut files = Vec::new();
    for name in names {
        let shown = escaped(name.as_bytes());
        let path = resolved.join(&name);
        if let Some(why) = entry_problem(&path, name.as_bytes()) {
            problems.push(format!(
                "{shown} {why}; the directory holds nothing but regular files named <name>.toml"
            ));
            continue;
        }
        let read = read_checked_file(
            &path,
            MAX_PLAYBOOK_FILE_BYTES,
            &|meta| match layout_problem(Entry::File, meta.uid(), meta.gid(), meta.mode(), &runner)
            {
                Ok(file) => layout_mismatch(layout, file),
                Err(why) => Some(why),
            },
            &acl_problem,
        )
        .map_err(|e| vec![format!("{shown}: {e}")])
        .and_then(|bytes| parse(&shown, &bytes));
        match read {
            Ok((stage, playbook)) => files.push((shown, stage, playbook)),
            Err(found) => problems.extend(found),
        }
    }
    // A stage whose file was refused would be said to be missing too.
    if !problems.is_empty() {
        return Err(PlaybookError { problems });
    }
    assemble(files).map_err(|problems| PlaybookError { problems })
}

/// Who this program runs as, as file permissions see it: its effective
/// user and group and its supplementary groups (`/proc/self/status`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Runner {
    /// The effective user id.
    pub uid: u32,
    /// The effective group id.
    pub gid: u32,
    /// The supplementary groups.
    pub groups: Vec<u32>,
}

impl Runner {
    /// This process's ids.
    pub fn current() -> Result<Runner, String> {
        let text = fs::read_to_string("/proc/self/status")
            .map_err(|e| format!("/proc/self/status: {e}"))?;
        Runner::from_status(&text)
            .ok_or_else(|| String::from("/proc/self/status: no Uid, Gid and Groups lines"))
    }

    /// The ids of a `/proc/<pid>/status` text: the second of the four ids
    /// on `Uid:` and `Gid:` (real, effective, saved, file system) and the
    /// list on `Groups:`.
    fn from_status(text: &str) -> Option<Runner> {
        let line = |name: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))
        };
        let ids = |name: &str| -> Option<Vec<u32>> {
            line(name)?
                .split_ascii_whitespace()
                .map(|id| id.parse().ok())
                .collect()
        };
        let effective = |name: &str| -> Option<u32> {
            let ids = ids(name)?;
            (ids.len() == 4).then(|| ids[1])
        };
        Some(Runner {
            uid: effective("Uid")?,
            gid: effective("Gid")?,
            groups: ids("Groups")?,
        })
    }

    /// Whether `group` is its effective group or a supplementary one.
    fn in_group(&self, group: u32) -> bool {
        self.gid == group || self.groups.contains(&group)
    }

    /// Its groups as a problem lists them.
    fn shown_groups(&self) -> String {
        let mut all = vec![self.gid];
        all.extend(self.groups.iter().filter(|&&g| g != self.gid));
        all.iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// What a layout rule is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    /// The playbook directory.
    Directory,
    /// A playbook file.
    File,
}

/// The two layouts of ADR-099 D4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// (a): owned by the runner's user, which alone may read it.
    RunnerOwned,
    /// (b): owned by root, read by the runner through one of its groups.
    RootOwned,
}

/// The layout an entry of `owner`, `group` and `mode` fits for `runner`,
/// or why it fits neither (ADR-099 D4).
pub fn layout_problem(
    entry: Entry,
    owner: u32,
    group: u32,
    mode: u32,
    runner: &Runner,
) -> Result<Layout, String> {
    let (what, own, shared) = match entry {
        Entry::Directory => ("a playbook directory", [0o700, 0o500], [0o750, 0o550]),
        Entry::File => ("a playbook file", [0o600, 0o400], [0o640, 0o440]),
    };
    let mode = mode & 0o7777;
    let modes = |two: [u32; 2]| format!("{:04o} or {:04o}", two[0], two[1]);
    if owner == runner.uid {
        return if own.contains(&mode) {
            Ok(Layout::RunnerOwned)
        } else {
            Err(format!(
                "it is owned by the user this program runs as, so its mode must be {}, \
                 not {mode:04o}: no one else may read a playbook",
                modes(own)
            ))
        };
    }
    if owner != 0 {
        return Err(format!(
            "it is owned by uid {owner}; {what} is owned by the user this program runs as \
             (mode {}) or by root with a group of this program's (mode {})",
            modes(own),
            modes(shared)
        ));
    }
    if !runner.in_group(group) {
        return Err(format!(
            "it is owned by root and its group {group} is not one of this program's \
             groups ({}), so this program could not read it",
            runner.shown_groups()
        ));
    }
    if shared.contains(&mode) {
        Ok(Layout::RootOwned)
    } else {
        Err(format!(
            "it is owned by root, so its mode must be {}, not {mode:04o}: only root writes \
             a playbook, this program reads it through the group and no one else may",
            modes(shared)
        ))
    }
}

/// Why a file of layout `file` may not lie in a directory of layout
/// `dir`.
pub fn layout_mismatch(dir: Layout, file: Layout) -> Option<String> {
    let owned = |layout| match layout {
        Layout::RunnerOwned => "the user this program runs as",
        Layout::RootOwned => "root",
    };
    (dir != file).then(|| {
        format!(
            "it is owned by {}, but the directory is owned by {}; every playbook file is \
             owned as its directory is",
            owned(file),
            owned(dir)
        )
    })
}

/// One entry of a path as the rule of layout (b) looks at it, without
/// following a symlink.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathEntry {
    /// Its owner.
    pub owner: u32,
    /// `st_mode`, type bits included.
    pub mode: u32,
    /// Where it leads, when it is a symlink.
    pub link: Option<PathBuf>,
}

/// The most symlinks one resolution follows, Linux's own bound
/// (`MAXSYMLINKS`).
const MAX_SYMLINKS: usize = 40;

/// The rule of layout (b) on the path it is reached by (ADR-106, D9,
/// closing ADR-099 D4's first gap): every entry the resolution of `path`
/// looks at, from `/` on, the configured components, each symlink and
/// every entry its target's path passes through, is owned by root, and
/// every one that is not a symlink is writable by neither group nor
/// others, the sticky bit no exception. So no process of the runner's
/// user, nor anyone else but root, can rename the directory away or
/// point the path elsewhere and put a tree of its own in its place.
/// `look` gives an entry without following a symlink. The first entry
/// that breaks the rule is named.
pub fn root_path_problem(
    path: &Path,
    look: &dyn Fn(&Path) -> std::io::Result<PathEntry>,
) -> Result<(), String> {
    use std::collections::VecDeque;
    use std::path::Component;
    let shown = |p: &Path| escaped(p.as_os_str().as_bytes());
    let check = |at: &Path| -> Result<PathEntry, String> {
        let entry = look(at).map_err(|e| format!("{}: {e}", shown(at)))?;
        if entry.owner != 0 {
            return Err(format!(
                "{} is owned by uid {}; on the path of a playbook directory owned by root \
                 every directory and symlink is root's",
                shown(at),
                entry.owner
            ));
        }
        if entry.link.is_none() && entry.mode & 0o022 != 0 {
            return Err(format!(
                "{} has mode {:04o} and is writable by its group or others; on the path of a \
                 playbook directory owned by root no directory is",
                shown(at),
                entry.mode & 0o7777
            ));
        }
        Ok(entry)
    };
    let mut at = PathBuf::from("/");
    check(&at)?;
    let mut rest: VecDeque<_> = path
        .components()
        .collect::<Vec<_>>()
        .into_iter()
        .map(|c| c.as_os_str().to_os_string())
        .collect();
    let mut followed = 0;
    while let Some(part) = rest.pop_front() {
        match Path::new(&part).components().next() {
            Some(Component::RootDir) | Some(Component::CurDir) | None => continue,
            Some(Component::ParentDir) => {
                at.pop();
                continue;
            }
            _ => {}
        }
        let next = at.join(&part);
        let entry = check(&next)?;
        let Some(target) = entry.link else {
            at = next;
            continue;
        };
        followed += 1;
        if followed > MAX_SYMLINKS {
            return Err(format!(
                "{} leads through more than {MAX_SYMLINKS} symlinks",
                shown(path)
            ));
        }
        if target.is_absolute() {
            at = PathBuf::from("/");
        }
        for part in target.components().rev() {
            rest.push_front(part.as_os_str().to_os_string());
        }
    }
    Ok(())
}

/// [`root_path_problem`] on the file system.
fn root_path_on_disk(path: &Path) -> Result<(), String> {
    root_path_problem(path, &|at| {
        let meta = fs::symlink_metadata(at)?;
        let link = if meta.file_type().is_symlink() {
            Some(fs::read_link(at)?)
        } else {
            None
        };
        Ok(PathEntry {
            owner: meta.uid(),
            mode: meta.mode(),
            link,
        })
    })
}

/// Whether `opened` is the entry `meta` described: a directory swapped
/// between the checks and the open is refused.
fn same_file(opened: &fs::File, meta: &fs::Metadata) -> Result<(), String> {
    let now = opened.metadata().map_err(|e| e.to_string())?;
    if (now.dev(), now.ino()) == (meta.dev(), meta.ino()) {
        Ok(())
    } else {
        Err(String::from("it was replaced while it was read"))
    }
}

/// Why an open playbook file or directory is refused for who else may
/// read it beyond its mode bits (ADR-106, D9, closing ADR-099 D4's second
/// gap): its file system decides that elsewhere, or it carries an ACL.
fn acl_problem(file: &fs::File) -> Option<String> {
    use std::os::fd::AsFd;
    acl_verdict(
        boneli_sys::fs::file_system_type(file.as_fd()).map_err(|e| e.to_string()),
        boneli_sys::places::mount_type(file),
        boneli_sys::fs::acl_names(file.as_fd()).map_err(|e| e.to_string()),
    )
}

/// [`acl_problem`] on what was read: the descriptor's file system type, by
/// `fstatfs` and by the name its mount has in mountinfo, and the ACL names
/// it carries. Any read failing is a refusal. The name is there for a
/// stacking file system that answers `statfs` with its lower one's type
/// (ADR-110, D8).
fn acl_verdict(
    file_system: Result<u64, String>,
    mount_type: Result<Vec<u8>, String>,
    names: Result<Vec<&str>, String>,
) -> Option<String> {
    match (file_system, mount_type) {
        (Err(e), _) | (_, Err(e)) => {
            return Some(format!("its file system cannot be told: {e}"));
        }
        (Ok(kind), Ok(mounted)) => {
            // The runner's one list of file systems that are not the host's
            // own (ADR-106, D9), the one `boneli-data-postgres` refuses a
            // dump on: a server, a daemon or a hidden lower file system
            // decides who reads a file there.
            let not_local =
                boneli_sys::fs::NOT_LOCAL_FILE_SYSTEMS
                    .iter()
                    .find(|(magic, names, ..)| {
                        *magic == kind || names.iter().any(|n| n.as_bytes() == mounted)
                    });
            if let Some((_, _, name, _)) = not_local {
                return Some(format!(
                    "it is on {name}, where a server, a daemon or a hidden lower file system \
                     decides who reads it by rules the mode bits do not show; keep the \
                     playbooks on a local file system"
                ));
            }
        }
    }
    match names {
        Ok(names) if names.is_empty() => None,
        Ok(names) if names.iter().all(|n| n.starts_with("system.posix_acl_")) => Some(format!(
            "it carries an extended ACL ({}), which can let others read or write what the \
             mode bits do not show; remove it (setfacl -b)",
            names.join(", ")
        )),
        Ok(names) => Some(format!(
            "it carries the ACL of a network file system ({}), which can let others read what \
             the mode bits do not show; keep the playbooks on a local file system",
            names.join(", ")
        )),
        Err(e) => Some(format!("its ACL cannot be read: {e}")),
    }
}

/// The ancestor rule's refusal of `resolved` (ADR-021, D2) in the
/// playbook directory's words: the directory above it that breaks the
/// rule, and the rule.
fn ancestor_problem(resolved: &Path, error: RuleError) -> String {
    match error {
        RuleError::Rule { path, reason } => {
            let rule = reason
                .strip_prefix("an ancestor of the root ")
                .unwrap_or(reason);
            if path == resolved {
                format!("it {rule}")
            } else {
                format!("{} above it {rule}", escaped(path.as_os_str().as_bytes()))
            }
        }
        RuleError::Io { path, source } => {
            format!("{}: {source}", escaped(path.as_os_str().as_bytes()))
        }
    }
}

/// The names in `dir`, sorted by their bytes; more than
/// [`MAX_PLAYBOOK_FILES`] are an error before any is looked at.
fn entries(dir: &Path) -> Result<Vec<OsString>, String> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        if names.len() == MAX_PLAYBOOK_FILES {
            return Err(format!(
                "it holds more than {MAX_PLAYBOOK_FILES} entries, the most a playbook directory may hold"
            ));
        }
        names.push(entry.file_name());
    }
    names.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    Ok(names)
}

/// What is wrong with the entry `name` at `path` that no playbook file
/// has: its name, or its kind, which is told without following a symlink.
fn entry_problem(path: &Path, name: &[u8]) -> Option<String> {
    if name.len() <= SUFFIX.len() || !name.ends_with(SUFFIX.as_bytes()) {
        return Some(String::from("is not named <name>.toml"));
    }
    let kind = match fs::symlink_metadata(path) {
        Ok(meta) => meta.file_type(),
        Err(e) => return Some(format!("cannot be looked at: {e}")),
    };
    let what = if kind.is_file() {
        return None;
    } else if kind.is_symlink() {
        "a symlink"
    } else if kind.is_dir() {
        "a directory"
    } else if kind.is_fifo() {
        "a FIFO"
    } else {
        "a socket or a device"
    };
    Some(format!("is {what}"))
}

/// Reads one file's bytes, `name` being how problems name it: exactly the
/// keys `format` (1), `id`, `stage`, `agent` (`claude-code`), `system` and
/// `task`, and then [`check_playbook`] for the stage's job. The version is
/// ADR-078's [`playbook_version`] of the two texts, so a comment, the
/// order of the keys or how a text is quoted do not change it.
pub fn parse(name: &str, bytes: &[u8]) -> Result<(Stage, Playbook), Vec<String>> {
    let named = |found: Vec<String>| -> Vec<String> {
        found.into_iter().map(|p| format!("{name}: {p}")).collect()
    };
    // The file is one flat table: depth 2 lets an array or a table in it
    // be named as the wrong type rather than as too deep.
    let limits = Limits::new(MAX_PLAYBOOK_FILE_BYTES, 2)
        .map_err(|e| named(vec![format!("the limits: {e}")]))?;
    let table = boneli_toml::parse(bytes, &limits)
        .map_err(|e| named(vec![format!("it is no TOML this program reads: {e}")]))?;
    let problems = RefCell::new(Vec::new());
    let mut keys =
        Keys::new(String::new(), Some(&table), &problems).echo_at_most(MAX_ECHOED_KEY_BYTES);
    let format = keys.required(integer, "format");
    if format.is_some_and(|f| f != FORMAT) {
        keys.problem(
            "format",
            "must be 1, the one version of the format this program reads",
        );
    }
    let id = keys.required(Keys::text, "id").map(str::to_owned);
    let stage = keys.required(Keys::text, "stage").and_then(|text| {
        let stage = Stage::named(text);
        if stage.is_none() {
            keys.problem(
                "stage",
                "must be one of triage, reproduction, root_cause, fix and environment",
            );
        }
        stage
    });
    let agent = keys.required(Keys::text, "agent");
    if agent.is_some_and(|a| a != AGENT) {
        keys.problem(
            "agent",
            "must be \"claude-code\", the one agent this program runs",
        );
    }
    let system = keys.required(Keys::text, "system").map(str::to_owned);
    let task = keys.required(Keys::text, "task").map(str::to_owned);
    keys.done();
    let problems = problems.into_inner();
    let (Some(stage), Some(id), Some(system), Some(task), true) =
        (stage, id, system, task, problems.is_empty())
    else {
        return Err(named(problems));
    };
    let playbook = Playbook {
        id,
        version: playbook_version(&system, &task),
        system,
        task,
    };
    check_playbook(stage.job(), &playbook).map_err(|e| named(vec![e.to_string()]))?;
    Ok((stage, playbook))
}

/// An integer key.
fn integer(keys: &mut Keys<'_>, key: &'static str) -> Option<i64> {
    let value = keys.get(key)?;
    keys.typed(key, value, "an integer", Value::as_integer)
}

/// The playbooks of the files read, each with its file's name: one per
/// debugging stage, at most one for `environment`.
pub fn assemble(files: Vec<(String, Stage, Playbook)>) -> Result<Loaded, Vec<String>> {
    let mut problems = Vec::new();
    let mut slots: [Option<(String, Playbook)>; 5] = Default::default();
    for (name, stage, playbook) in files {
        match &slots[stage.index()] {
            Some((first, _)) => problems.push(format!(
                "the stage {} is in both {first} and {name}; a directory has one playbook per stage",
                stage.name()
            )),
            None => slots[stage.index()] = Some((name, playbook)),
        }
    }
    let [triage, reproduction, root_cause, fix, environment] =
        slots.map(|slot| slot.map(|(_, playbook)| playbook));
    let (Some(triage), Some(reproduction), Some(root_cause), Some(fix), true) = (
        triage.clone(),
        reproduction.clone(),
        root_cause.clone(),
        fix.clone(),
        problems.is_empty(),
    ) else {
        for (stage, slot) in Stage::ALL
            .into_iter()
            .zip([&triage, &reproduction, &root_cause, &fix])
        {
            if slot.is_none() {
                problems.push(format!(
                    "no playbook has the stage {}; triage, reproduction, root_cause and fix \
                     need one each",
                    stage.name()
                ));
            }
        }
        return Err(problems);
    };
    let agent =
        Playbooks::new(triage, reproduction, root_cause, fix).map_err(|e| vec![e.to_string()])?;
    Ok(Loaded { agent, environment })
}

#[cfg(test)]
pub(crate) mod tests;
