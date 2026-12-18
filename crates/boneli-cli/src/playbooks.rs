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
use std::path::Path;

use boneli_agent_claude_code::{
    JobKind, MAX_TASK_BYTES, Playbook, Playbooks, check_playbook, playbook_version,
};
use boneli_private_dir::{Error as RuleError, check_ancestor_dirs};
use boneli_toml::{Limits, Value};

use crate::config::{Keys, read_checked_file, runner_uid, writer_problem};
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

/// The modes a playbook file may have: no one but its owner reads a
/// playbook, as the token file's rules have it (ADR-099, D4).
const FILE_MODES: [u32; 2] = [0o600, 0o400];

/// The modes the playbook directory may have: no one but its owner lists
/// or enters it.
const DIR_MODES: [u32; 2] = [0o700, 0o500];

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
    /// `environment`, at most once; nothing in this version runs it.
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
/// to change what a job is told, so the rules of the configuration file
/// hold for the directory and for each file in it (ADR-093, D4), and the
/// texts are private (ADR-099, D4): the directory, with its symlinks
/// resolved, is owned by one of the two with mode 0700 or 0500, no
/// directory above it can be changed by anyone else, and it holds nothing
/// but regular files named `<name>.toml` under the same owner rule with
/// mode 0600 or 0400, at most [`MAX_PLAYBOOK_FILES`] of them.
pub fn load(dir: &Path) -> Result<Loaded, PlaybookError> {
    let at_dir = |why: String| PlaybookError::one(format!("the playbook directory: {why}"));
    let resolved = dir.canonicalize().map_err(|e| at_dir(e.to_string()))?;
    let meta = fs::metadata(&resolved).map_err(|e| at_dir(e.to_string()))?;
    if !meta.is_dir() {
        return Err(at_dir(String::from("it is not a directory")));
    }
    if let Some(why) = private_problem(meta.mode(), DIR_MODES, "a playbook directory") {
        return Err(at_dir(why));
    }
    if let Some(why) = writer_problem(meta.uid(), meta.mode(), runner_uid().map_err(at_dir)?) {
        return Err(at_dir(why.to_owned()));
    }
    check_ancestor_dirs(&resolved).map_err(|e| at_dir(ancestor_problem(&resolved, e)))?;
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
        let read = read_checked_file(&path, MAX_PLAYBOOK_FILE_BYTES, &|meta| {
            private_problem(meta.mode(), FILE_MODES, "a playbook file")
        })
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

/// Why `mode` is none of `modes`, the two that let only the owner read:
/// `what` is private.
fn private_problem(mode: u32, modes: [u32; 2], what: &str) -> Option<String> {
    let mode = mode & 0o7777;
    (!modes.contains(&mode)).then(|| {
        format!(
            "it must have mode {:04o} or {:04o}, it has {mode:04o}: {what} is private, \
             no one but its owner may read it",
            modes[0], modes[1]
        )
    })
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
