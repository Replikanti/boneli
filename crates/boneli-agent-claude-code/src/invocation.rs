//! The commands a job runs in its pod: the writers that put the four
//! input files under `/tmp/boneli`, and the claude exec under the shim
//! (ADR-053, D2 to D5).
//!
//! Argv carries the playbook's task, constant flags and the constant JSON
//! schemas, nothing else: the ticket, which the reporter controls, and the
//! system text go into files, and the token goes into the claude exec's
//! environment only. A file is written by `/bin/sh` from one environment
//! variable `C` per chunk, because argv is world-readable in
//! `/proc/<pid>/cmdline` and the environment only to the same uid.
//!
//! The base environment is split ([`split_base_environment`]): the claude
//! process gets the adapter's own names and `PATH` under the `PATH` rule;
//! every other entry is a workload variable, written to
//! [`WORKLOAD_ENV_PATH`], which Claude Code runs before each Bash command
//! in that command's shell (`CLAUDE_ENV_FILE`), so it never enters the
//! claude process (ADR-053, D5).

use std::collections::BTreeSet;
use std::fmt;

use boneli_app::{Command, ContainerName};
use boneli_domain::values::is_blank;

use crate::credential::{Access, CREDENTIAL_MARKER, Redactor, TOKEN_VARIABLE, access_environment};
use crate::output::{ROOT_CAUSE_SCHEMA, TRIAGE_SCHEMA};

/// The playbook's system text, passed with `--append-system-prompt-file`.
pub const SYSTEM_PATH: &str = "/tmp/boneli/system.md";
/// The job's request, `request_json` (`crate::request`).
pub const REQUEST_PATH: &str = "/tmp/boneli/request.json";
/// Claude Code's `HOME`.
pub const HOME_DIR: &str = "/tmp/boneli/home";
/// Claude Code's `CLAUDE_CONFIG_DIR`, which holds the user settings file.
pub const CONFIG_DIR: &str = "/tmp/boneli/config";
/// The user settings file, [`USER_SETTINGS_JSON`].
pub const SETTINGS_PATH: &str = "/tmp/boneli/config/settings.json";
/// The workload variables, [`workload_env_file`]: `CLAUDE_ENV_FILE` of the
/// claude exec. On the pod's `/tmp` tmpfs, outside the workspace, so it is
/// never exported or diffed.
pub const WORKLOAD_ENV_PATH: &str = "/tmp/boneli/workload.env";
/// The shell Claude Code's Bash tool runs commands in, `CLAUDE_CODE_SHELL`:
/// bash, so zsh's start files never run. Where the image has no working
/// `/bin/bash`, Claude Code falls back to its own detection.
pub const WORKLOAD_SHELL: &str = "/bin/bash";
/// The first line of [`WORKLOAD_ENV_PATH`], so the file exists and is not
/// empty also without a workload variable.
pub const WORKLOAD_HEADER: &str = "# boneli workload environment\n";

/// The pod locations the workload can write (ADR-050, D5; ADR-042, D4):
/// no `PATH` entry of the claude process may lie at or beneath one, or a
/// file the agent's commands wrote could be started by claude itself.
pub const WRITABLE_MOUNTS: [&str; 4] = ["/workspace", "/tmp", "/dev/shm", "/dev"];

/// The user settings file, constant: it sets the built-in `AGENTS.md`
/// reader to read `CLAUDE.md` files only, which
/// `CLAUDE_CODE_DISABLE_CLAUDE_MDS` turns off in turn. That plugin option
/// is read only from user, `--settings` or managed settings, never from a
/// project's (ADR-053, D5).
pub const USER_SETTINGS_JSON: &str = r#"{"pluginConfigs":{"cc-plugin-agents-md@builtin":{"options":{"instructionFiles":"claude-md"}}}}"#;

/// The broker the shim forwards the proxy port to: the egress proxy,
/// `boneli-egress --allow api.anthropic.com:443` (ADR-006; ADR-050, D6).
pub const EGRESS_BROKER: &str = "egress";

/// The default loopback port of the shim's forwarder in the pod
/// ([`MIN_PROXY_PORT`]).
pub const DEFAULT_PROXY_PORT: u16 = 61_000;

/// The lowest proxy port accepted: one above the kernel's default
/// ephemeral range 32,768..=60,999, so that no outgoing connection in the
/// pod takes the port first.
pub const MIN_PROXY_PORT: u16 = 61_000;

/// The longest chunk a writer carries, in bytes: `C=`, the chunk and its
/// NUL must fit `MAX_ARG_STRLEN`, 131,072 (32 pages of 4,096; the limit of
/// ADR-048, D3): 131,072 - 2 - 1 = 131,069. A chunk ends on a UTF-8
/// character boundary, so it may be up to 3 bytes shorter.
pub const MAX_CHUNK_BYTES: usize = 131_069;

/// The longest task, in bytes: it is one argv string, and with its NUL it
/// must fit `MAX_ARG_STRLEN`, 131,072.
pub const MAX_TASK_BYTES: usize = 131_071;

/// The longest base environment entry, `NAME=value`, in bytes: with its
/// NUL it must fit `MAX_ARG_STRLEN`, 131,072, or every exec that carries
/// it fails with `E2BIG`: claude's for `PATH`, every command of the
/// agent's Bash shell for a workload variable, which the file exports.
pub const MAX_ENTRY_BYTES: usize = 131_071;

/// The longest playbook id or version, in bytes.
pub const MAX_PLAYBOOK_NAME_BYTES: usize = 64;

/// The longest model name, in bytes.
pub const MAX_MODEL_BYTES: usize = 128;

/// The writers' `PATH`, constant: `mkdir` from the image's system
/// directories only.
pub const WRITER_PATH: &str = "/usr/bin:/bin";

/// The writer: creates the job's directories private to the pod's user
/// and appends `$C` to the file named by `$1`.
const WRITER_SCRIPT: &str =
    r#"umask 077; mkdir -p /tmp/boneli/home /tmp/boneli/config; printf %s "$C" >> "$1""#;

/// The four jobs of the `Agent` port.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum JobKind {
    /// `Agent::triage`.
    Triage,
    /// `Agent::write_reproduction`.
    Reproduction,
    /// `Agent::analyze_root_cause`.
    RootCause,
    /// `Agent::write_fix`.
    Fix,
}

impl JobKind {
    /// Every job, in the order of the debugging line.
    pub const ALL: [JobKind; 4] = [
        JobKind::Triage,
        JobKind::Reproduction,
        JobKind::RootCause,
        JobKind::Fix,
    ];

    /// The job's name in the request file: the port method's name.
    pub fn as_str(self) -> &'static str {
        match self {
            JobKind::Triage => "triage",
            JobKind::Reproduction => "write_reproduction",
            JobKind::RootCause => "analyze_root_cause",
            JobKind::Fix => "write_fix",
        }
    }

    /// The tools the job gets.
    pub fn tools(self) -> Tools {
        match self {
            JobKind::Triage | JobKind::RootCause => Tools::Read,
            JobKind::Reproduction | JobKind::Fix => Tools::Write,
        }
    }

    /// The JSON schema of the job's structured output, for the jobs that
    /// answer with one; the code-writing jobs answer with their workspace.
    pub fn schema(self) -> Option<&'static str> {
        match self {
            JobKind::Triage => Some(TRIAGE_SCHEMA),
            JobKind::RootCause => Some(ROOT_CAUSE_SCHEMA),
            JobKind::Reproduction | JobKind::Fix => None,
        }
    }
}

/// The tool sets, passed as both `--tools` and `--allowedTools`. Bash is
/// in both: Glob and Grep are not in the Linux default set, and search
/// goes through Bash's `find` and `grep`. No web tool, no agent tool, no
/// skill tool (ADR-053, D1, D4 and D5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tools {
    /// `Bash,Read`: triage and root cause.
    Read,
    /// `Bash,Read,Edit,Write`: the reproduction and the fix.
    Write,
}

impl Tools {
    /// The comma-separated list.
    pub fn as_str(self) -> &'static str {
        match self {
            Tools::Read => "Bash,Read",
            Tools::Write => "Bash,Read,Edit,Write",
        }
    }
}

/// One job's prompt: written by #11's playbook format, filled in by #32.
/// No playbook text lives in this repository.
#[derive(Clone, PartialEq, Eq)]
pub struct Playbook {
    /// Its id, `[A-Za-z0-9._-]`, 1 to 64 bytes.
    pub id: String,
    /// Its version, the same form as the id.
    pub version: String,
    /// The text appended to Claude Code's system prompt, from a file.
    pub system: String,
    /// The task, the one prompt in argv.
    pub task: String,
}

impl fmt::Debug for Playbook {
    /// Id and version only: the texts are the service and stay out of
    /// logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Playbook")
            .field("id", &self.id)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

/// Which text of a playbook a problem is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlaybookField {
    /// [`Playbook::id`].
    Id,
    /// [`Playbook::version`].
    Version,
    /// [`Playbook::system`].
    System,
    /// [`Playbook::task`].
    Task,
}

/// Why a playbook was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlaybookProblem {
    /// An id or a version outside `[A-Za-z0-9._-]{1,64}`.
    Name {
        /// The job.
        job: JobKind,
        /// [`PlaybookField::Id`] or [`PlaybookField::Version`].
        field: PlaybookField,
    },
    /// A text that renders as nothing (`is_blank`).
    Blank {
        /// The job.
        job: JobKind,
        /// The text.
        field: PlaybookField,
    },
    /// A text that holds a NUL, which neither an argv string nor an
    /// environment value can carry.
    Nul {
        /// The job.
        job: JobKind,
        /// The text.
        field: PlaybookField,
    },
    /// A task over [`MAX_TASK_BYTES`].
    TaskTooLong {
        /// The job.
        job: JobKind,
        /// Its length in bytes.
        length: usize,
    },
    /// A task that starts with `-`, which would parse as an option.
    TaskStartsWithDash {
        /// The job.
        job: JobKind,
    },
    /// A text that holds `[playbook ` or `[credential]`: redaction would
    /// make such a text again from model output after it was replaced.
    HoldsMarker {
        /// The job.
        job: JobKind,
        /// The text.
        field: PlaybookField,
    },
    /// A text shorter than its own marker `[playbook <id> <version>]`:
    /// replacing it would make a line longer.
    ShorterThanMarker {
        /// The job.
        job: JobKind,
        /// The text.
        field: PlaybookField,
        /// Its length in bytes.
        length: usize,
        /// The marker's length in bytes.
        marker: usize,
    },
}

impl fmt::Display for PlaybookProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlaybookProblem::Name { job, field } => write!(
                f,
                "the {} playbook's {field:?} is not 1 to {MAX_PLAYBOOK_NAME_BYTES} bytes of [A-Za-z0-9._-]",
                job.as_str()
            ),
            PlaybookProblem::Blank { job, field } => {
                write!(f, "the {} playbook's {field:?} is blank", job.as_str())
            }
            PlaybookProblem::Nul { job, field } => {
                write!(f, "the {} playbook's {field:?} holds a NUL", job.as_str())
            }
            PlaybookProblem::TaskTooLong { job, length } => write!(
                f,
                "the {} playbook's task is {length} bytes, over {MAX_TASK_BYTES}",
                job.as_str()
            ),
            PlaybookProblem::TaskStartsWithDash { job } => write!(
                f,
                "the {} playbook's task starts with '-' and would parse as an option",
                job.as_str()
            ),
            PlaybookProblem::HoldsMarker { job, field } => write!(
                f,
                "the {} playbook's {field:?} holds a redaction marker",
                job.as_str()
            ),
            PlaybookProblem::ShorterThanMarker {
                job,
                field,
                length,
                marker,
            } => write!(
                f,
                "the {} playbook's {field:?} is {length} bytes, shorter than its {marker}-byte marker",
                job.as_str()
            ),
        }
    }
}

/// One playbook per job, each checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Playbooks {
    triage: Playbook,
    reproduction: Playbook,
    root_cause: Playbook,
    fix: Playbook,
}

impl Playbooks {
    /// The four playbooks, each checked by [`check_playbook`].
    pub fn new(
        triage: Playbook,
        reproduction: Playbook,
        root_cause: Playbook,
        fix: Playbook,
    ) -> Result<Playbooks, PlaybookProblem> {
        check_playbook(JobKind::Triage, &triage)?;
        check_playbook(JobKind::Reproduction, &reproduction)?;
        check_playbook(JobKind::RootCause, &root_cause)?;
        check_playbook(JobKind::Fix, &fix)?;
        Ok(Playbooks {
            triage,
            reproduction,
            root_cause,
            fix,
        })
    }

    /// The playbook of `job`.
    pub fn get(&self, job: JobKind) -> &Playbook {
        match job {
            JobKind::Triage => &self.triage,
            JobKind::Reproduction => &self.reproduction,
            JobKind::RootCause => &self.root_cause,
            JobKind::Fix => &self.fix,
        }
    }

    /// The four playbooks in job order.
    pub fn iter(&self) -> impl Iterator<Item = &Playbook> + '_ {
        JobKind::ALL.into_iter().map(|job| self.get(job))
    }
}

/// The rules of one job's playbook: id and version of
/// `[A-Za-z0-9._-]{1,64}`, since they name the playbook in the redaction
/// marker `[playbook <id> <version>]`; system text and task neither blank
/// nor holding a NUL, a redaction marker (`[playbook ` or `[credential]`)
/// or fewer bytes than their own marker, so that redaction never makes a
/// line longer; the task at most [`MAX_TASK_BYTES`] and not starting with
/// `-`. A task that starts with a space and then `-` is text, not an
/// option, and passes.
pub fn check_playbook(job: JobKind, playbook: &Playbook) -> Result<(), PlaybookProblem> {
    for (field, name) in [
        (PlaybookField::Id, &playbook.id),
        (PlaybookField::Version, &playbook.version),
    ] {
        let good = !name.is_empty()
            && name.len() <= MAX_PLAYBOOK_NAME_BYTES
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if !good {
            return Err(PlaybookProblem::Name { job, field });
        }
    }
    for (field, text) in [
        (PlaybookField::System, &playbook.system),
        (PlaybookField::Task, &playbook.task),
    ] {
        if text.contains('\0') {
            return Err(PlaybookProblem::Nul { job, field });
        }
        if is_blank(text) {
            return Err(PlaybookProblem::Blank { job, field });
        }
        if text.contains(PLAYBOOK_MARKER_START) || text.contains(CREDENTIAL_MARKER) {
            return Err(PlaybookProblem::HoldsMarker { job, field });
        }
    }
    if playbook.task.len() > MAX_TASK_BYTES {
        return Err(PlaybookProblem::TaskTooLong {
            job,
            length: playbook.task.len(),
        });
    }
    if playbook.task.starts_with('-') {
        return Err(PlaybookProblem::TaskStartsWithDash { job });
    }
    let marker = playbook_marker(&playbook.id, &playbook.version).len();
    for (field, text) in [
        (PlaybookField::System, &playbook.system),
        (PlaybookField::Task, &playbook.task),
    ] {
        if text.len() < marker {
            return Err(PlaybookProblem::ShorterThanMarker {
                job,
                field,
                length: text.len(),
                marker,
            });
        }
    }
    Ok(())
}

/// How every playbook marker starts.
pub(crate) const PLAYBOOK_MARKER_START: &str = "[playbook ";

/// The marker that replaces a playbook's texts: `[playbook <id> <version>]`.
pub(crate) fn playbook_marker(id: &str, version: &str) -> String {
    format!("{PLAYBOOK_MARKER_START}{id} {version}]")
}

/// Why the invocation's configuration was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InvocationProblem {
    /// A proxy port under [`MIN_PROXY_PORT`].
    ProxyPort {
        /// The port.
        port: u16,
    },
    /// A model name that is empty, over [`MAX_MODEL_BYTES`], not printable
    /// ASCII without space, or starts with `-`.
    Model,
    /// `max_turns` of 0.
    MaxTurns,
    /// A per-job budget of 0 micro-USD.
    Budget,
    /// A shim or claude path that is not absolute or holds a NUL.
    Path {
        /// Which: `shim` or `claude`.
        which: &'static str,
    },
    /// A base environment entry the adapter does not take.
    Environment(EnvironmentProblem),
}

impl fmt::Display for InvocationProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InvocationProblem::ProxyPort { port } => write!(
                f,
                "proxy port {port} is under {MIN_PROXY_PORT}, inside the default ephemeral range"
            ),
            InvocationProblem::Model => write!(
                f,
                "the model is not 1 to {MAX_MODEL_BYTES} bytes of printable ASCII without space, or starts with '-'"
            ),
            InvocationProblem::MaxTurns => f.write_str("max_turns is 0"),
            InvocationProblem::Budget => f.write_str("the job budget is 0 micro-USD"),
            InvocationProblem::Path { which } => {
                write!(f, "the {which} path is not absolute or holds a NUL")
            }
            InvocationProblem::Environment(problem) => problem.fmt(f),
        }
    }
}

/// Why a base environment entry was refused. Names the variable, never a
/// value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnvironmentProblem {
    /// A name the adapter sets itself, one starting `ANTHROPIC_` or
    /// `CLAUDE_`, or a proxy variable, each in any ASCII case: refused also
    /// as a workload variable, because it would change the credential, the
    /// egress route or the instruction sources for the agent's commands.
    Owned {
        /// The name.
        name: String,
    },
    /// A name outside `[A-Za-z_][A-Za-z0-9_]*`.
    Malformed {
        /// The name.
        name: String,
    },
    /// A name given twice.
    Duplicate {
        /// The name.
        name: String,
    },
    /// A value that holds a NUL.
    Nul {
        /// The name.
        name: String,
    },
    /// `NAME=value` is longer than [`MAX_ENTRY_BYTES`]: no exec could
    /// carry it.
    TooLong {
        /// The name.
        name: String,
        /// `NAME=value`'s length in bytes.
        bytes: usize,
    },
    /// A value, or its line in the workload file, that holds the token.
    HoldsToken {
        /// The name.
        name: String,
    },
    /// A name that holds the token; it is not printed.
    NameHoldsToken {
        /// The entry's index in the base environment, from 0.
        index: usize,
    },
    /// No `PATH`: claude starts `git` and its Bash shell by `PATH` lookup.
    MissingPath,
    /// An entry of `PATH` breaks the `PATH` rule.
    PathEntry {
        /// The entry's index in `PATH`, from 0.
        index: usize,
        /// Why.
        reason: PathProblem,
    },
}

/// Why an entry of `PATH` was refused ([`split_base_environment`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathProblem {
    /// An empty entry, which resolves against the working directory.
    Empty,
    /// An entry that does not start with `/`, which resolves against the
    /// working directory, `/workspace`, repository content.
    Relative,
    /// An empty, `.` or `..` component: `//`, a trailing `/`, `/./` or
    /// `/../`.
    Component,
    /// An entry at or beneath a pod location the workload can write.
    Writable {
        /// The location, one of [`WRITABLE_MOUNTS`].
        mount: &'static str,
    },
}

impl fmt::Display for PathProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PathProblem::Empty => f.write_str("is empty"),
            PathProblem::Relative => f.write_str("is not absolute"),
            PathProblem::Component => f.write_str("has an empty, . or .. component"),
            PathProblem::Writable { mount } => {
                write!(
                    f,
                    "lies at or beneath {mount}, which the workload can write"
                )
            }
        }
    }
}

impl fmt::Display for EnvironmentProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EnvironmentProblem::Owned { name } => {
                write!(f, "base environment name {name:?} is the adapter's own")
            }
            EnvironmentProblem::Malformed { name } => write!(
                f,
                "base environment name {name:?} is outside [A-Za-z_][A-Za-z0-9_]*"
            ),
            EnvironmentProblem::Duplicate { name } => {
                write!(f, "base environment name {name:?} is given twice")
            }
            EnvironmentProblem::Nul { name } => {
                write!(f, "base environment value of {name:?} holds a NUL")
            }
            EnvironmentProblem::TooLong { name, bytes } => write!(
                f,
                "base environment entry {name:?} is {bytes} bytes, more than the \
                 {MAX_ENTRY_BYTES} an exec can carry"
            ),
            EnvironmentProblem::HoldsToken { name } => {
                write!(f, "base environment value of {name:?} holds the credential")
            }
            EnvironmentProblem::NameHoldsToken { index } => {
                write!(f, "base environment name {index} holds the credential")
            }
            EnvironmentProblem::MissingPath => {
                f.write_str("the base environment has no PATH, which claude needs")
            }
            EnvironmentProblem::PathEntry { index, reason } => {
                write!(f, "PATH entry {index} {reason}")
            }
        }
    }
}

/// The proxy variables, matched in any ASCII case.
const PROXY_NAMES: [&str; 4] = ["http_proxy", "https_proxy", "all_proxy", "no_proxy"];

/// The prefixes of Claude Code's and Anthropic's own variables, matched in
/// any ASCII case.
const OWNED_PREFIXES: [&str; 2] = ["anthropic_", "claude_"];

/// The one base environment name the claude process gets: claude starts
/// `git` and its Bash shell by `PATH` lookup, and the commands of that
/// shell inherit it.
pub const ALLOWED_NAME: &str = "PATH";

/// The base environment split by [`split_base_environment`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitEnvironment {
    /// `PATH`, which passed the `PATH` rule: the one base value the claude
    /// process gets.
    pub path: String,
    /// Every other entry, in input order: the workload variables, which
    /// reach only the agent's Bash commands, through [`WORKLOAD_ENV_PATH`].
    pub workload: Vec<(String, String)>,
}

/// Splits the base environment (the image's and the operator's, as the
/// composition root passes it) into the claude process's `PATH` and the
/// workload variables (ADR-053, D5).
///
/// Refused, each naming the variable and never a value: a name outside
/// `[A-Za-z_][A-Za-z0-9_]*` or given twice; in any ASCII case a name the
/// adapter sets (the token's included), one starting `ANTHROPIC_` or
/// `CLAUDE_`, or a proxy variable, also as a workload variable; a NUL in a
/// value; a value, or its line of the workload file, that holds the token;
/// a missing `PATH`; and a `PATH` that breaks the `PATH` rule
/// ([`check_path`]). Every other name, the runtime families of part 1
/// (`LD_*`, `BUN_*`, `NODE_*`, ...) and lowercase `path` included, is a
/// workload variable.
pub(crate) fn split_base_environment(
    entries: &[(String, String)],
    redactor: &Redactor,
) -> Result<SplitEnvironment, EnvironmentProblem> {
    let owned: BTreeSet<String> = owned_names();
    let mut seen = BTreeSet::new();
    let mut path = None;
    let mut workload = Vec::new();
    for (index, (name, value)) in entries.iter().enumerate() {
        if redactor.contains_token(name.as_bytes()) {
            return Err(EnvironmentProblem::NameHoldsToken { index });
        }
        let mut bytes = name.bytes();
        let well_formed = bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !well_formed {
            return Err(EnvironmentProblem::Malformed { name: name.clone() });
        }
        let folded = name.to_ascii_lowercase();
        if owned.contains(&folded)
            || PROXY_NAMES.contains(&folded.as_str())
            || OWNED_PREFIXES.iter().any(|p| folded.starts_with(p))
        {
            return Err(EnvironmentProblem::Owned { name: name.clone() });
        }
        if !seen.insert(name.as_str()) {
            return Err(EnvironmentProblem::Duplicate { name: name.clone() });
        }
        if value.contains('\0') {
            return Err(EnvironmentProblem::Nul { name: name.clone() });
        }
        let bytes = name.len() + 1 + value.len();
        if bytes > MAX_ENTRY_BYTES {
            return Err(EnvironmentProblem::TooLong {
                name: name.clone(),
                bytes,
            });
        }
        if name == ALLOWED_NAME {
            if redactor.contains_token(value.as_bytes()) {
                return Err(EnvironmentProblem::HoldsToken { name: name.clone() });
            }
            check_path(value)
                .map_err(|(index, reason)| EnvironmentProblem::PathEntry { index, reason })?;
            path = Some(value.clone());
        } else {
            // The line as the file holds it: no rendering may make the
            // token from a value and its quoting.
            if redactor.contains_token(workload_line(name, value).as_bytes()) {
                return Err(EnvironmentProblem::HoldsToken { name: name.clone() });
            }
            workload.push((name.clone(), value.clone()));
        }
    }
    let path = path.ok_or(EnvironmentProblem::MissingPath)?;
    Ok(SplitEnvironment { path, workload })
}

/// The `PATH` rule (ADR-053, D5): split at `:`, every entry non-empty and
/// absolute, with no empty, `.` or `..` component (so no `//` and no
/// trailing `/`), and at or beneath none of [`WRITABLE_MOUNTS`], compared
/// by whole components (`/workspacefoo` passes). An empty or relative
/// entry resolves against claude's working directory, `/workspace`, which
/// is repository content; an entry under a writable mount would let a file
/// the agent's commands wrote be started by claude itself, for example as
/// its `git`. The error is the first entry's index and why.
pub fn check_path(value: &str) -> Result<(), (usize, PathProblem)> {
    for (index, entry) in value.split(':').enumerate() {
        if entry.is_empty() {
            return Err((index, PathProblem::Empty));
        }
        let Some(rest) = entry.strip_prefix('/') else {
            return Err((index, PathProblem::Relative));
        };
        let components: Vec<&str> = rest.split('/').collect();
        if components
            .iter()
            .any(|c| c.is_empty() || *c == "." || *c == "..")
        {
            return Err((index, PathProblem::Component));
        }
        for mount in WRITABLE_MOUNTS {
            let parts: Vec<&str> = mount.trim_start_matches('/').split('/').collect();
            if components.len() >= parts.len() && components[..parts.len()] == parts[..] {
                return Err((index, PathProblem::Writable { mount }));
            }
        }
    }
    Ok(())
}

/// The workload file: [`WORKLOAD_HEADER`], then one line per entry in
/// input order, `export NAME='<value>'`, each `'` of the value written as
/// `'\''`. Inside single quotes sh, bash and zsh take every byte
/// literally, newlines included; values are UTF-8 without NUL and names
/// match `[A-Za-z_][A-Za-z0-9_]*` ([`split_base_environment`]), so every
/// value comes back as it was.
pub fn workload_env_file(entries: &[(String, String)]) -> String {
    let mut out = String::from(WORKLOAD_HEADER);
    for (name, value) in entries {
        out.push_str(&workload_line(name, value));
    }
    out
}

/// One line of the workload file.
fn workload_line(name: &str, value: &str) -> String {
    format!("export {name}='{}'\n", value.replace('\'', r"'\''"))
}

/// Every name the adapter sets in the claude exec, ASCII lowercase.
fn owned_names() -> BTreeSet<String> {
    fixed_environment(DEFAULT_PROXY_PORT)
        .into_iter()
        .map(|(name, _)| name)
        .chain([TOKEN_VARIABLE.to_owned()])
        .map(|name| name.to_ascii_lowercase())
        .collect()
}

/// The environment the adapter sets on every claude exec, besides the
/// credential (ADR-053, D3 to D5).
fn fixed_environment(proxy_port: u16) -> Vec<(String, String)> {
    let proxy = format!("http://127.0.0.1:{proxy_port}");
    [
        // D4: every request through the shim's forwarder to the egress
        // proxy; loopback stays direct; trust is the binary's own Mozilla
        // set; no traffic beyond the API.
        ("HTTPS_PROXY", proxy.as_str()),
        ("HTTP_PROXY", proxy.as_str()),
        ("NO_PROXY", "127.0.0.1,localhost,::1"),
        ("CLAUDE_CODE_CERT_STORE", "bundled"),
        ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1"),
        ("DISABLE_UPDATES", "1"),
        ("ENABLE_CLAUDEAI_MCP_SERVERS", "false"),
        ("CLAUDE_CODE_DISABLE_ARTIFACT", "1"),
        // D5: all state on the pod's /tmp tmpfs.
        ("HOME", HOME_DIR),
        ("CLAUDE_CONFIG_DIR", CONFIG_DIR),
        ("CLAUDE_CODE_TMPDIR", "/tmp"),
        ("TMPDIR", "/tmp"),
        ("CLAUDE_CODE_DISABLE_AUTO_MEMORY", "1"),
        ("CLAUDE_CODE_DISABLE_BACKGROUND_TASKS", "1"),
        // D5: no memory file of the repository is loaded on its own.
        ("CLAUDE_CODE_DISABLE_CLAUDE_MDS", "1"),
        // D3: the token stays out of Bash's subprocesses.
        ("CLAUDE_CODE_SUBPROCESS_ENV_SCRUB", "1"),
        // D5: the workload variables reach the Bash commands through this
        // file, run in each command's own shell, never claude's; bash, so
        // zsh's start files never run.
        ("CLAUDE_ENV_FILE", WORKLOAD_ENV_PATH),
        ("CLAUDE_CODE_SHELL", WORKLOAD_SHELL),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
    .collect()
}

/// `micro_usd` as the exact decimal `--max-budget-usd` takes: 1 is
/// `0.000001`, 2,500,000 is `2.5`, 1,000,000 is `1`. `None` for 0, which
/// would allow nothing.
pub fn budget_flag(micro_usd: u64) -> Option<String> {
    if micro_usd == 0 {
        return None;
    }
    let whole = micro_usd / 1_000_000;
    let fraction = micro_usd % 1_000_000;
    if fraction == 0 {
        return Some(whole.to_string());
    }
    let digits = format!("{fraction:06}");
    Some(format!("{whole}.{}", digits.trim_end_matches('0')))
}

/// `text` cut into chunks of at most [`MAX_CHUNK_BYTES`], each ending on a
/// character boundary; their concatenation is `text`. An empty text is one
/// empty chunk, so its file is still created.
pub fn chunks(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = text;
    while rest.len() > MAX_CHUNK_BYTES {
        let mut cut = MAX_CHUNK_BYTES;
        while !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        let (head, tail) = rest.split_at(cut);
        out.push(head);
        rest = tail;
    }
    out.push(rest);
    out
}

/// What the commands of one job are built from: the configuration, checked
/// once by [`Invocation::new`].
#[derive(Clone, Debug)]
pub(crate) struct Invocation {
    container: ContainerName,
    shim_path: String,
    claude_path: String,
    proxy_port: u16,
    model: String,
    max_turns: u32,
    budget: String,
    access: Access,
    playbooks: Playbooks,
    /// `PATH` of the claude exec, under the `PATH` rule.
    path: String,
    /// [`WORKLOAD_ENV_PATH`]'s content, rendered once.
    workload_file: String,
}

/// The values [`Invocation::new`] checks.
#[derive(Clone, Debug)]
pub(crate) struct InvocationConfig<'a> {
    /// The container the writers and claude run in.
    pub(crate) container: ContainerName,
    /// The shim in the pod, `boneli_sandbox_linux::SHIM_PATH` from #32: an
    /// adapter cannot depend on another adapter.
    pub(crate) shim_path: &'a str,
    /// The claude binary in its sealed layer.
    pub(crate) claude_path: &'a str,
    /// The shim's loopback forwarder port.
    pub(crate) proxy_port: u16,
    /// The model alias or name, `--model`.
    pub(crate) model: &'a str,
    /// `--max-turns`.
    pub(crate) max_turns: u32,
    /// The per-job cap in micro-USD, `--max-budget-usd`.
    pub(crate) budget_micro_usd: u64,
    /// The credential.
    pub(crate) access: &'a Access,
    /// The playbooks.
    pub(crate) playbooks: &'a Playbooks,
    /// The image's and the operator's environment,
    /// [`split_base_environment`].
    pub(crate) base_environment: &'a [(String, String)],
    /// The redaction rule of `access` and `playbooks`, whose token check
    /// the environment split uses.
    pub(crate) redactor: &'a Redactor,
}

impl Invocation {
    /// The invocation of `config`, or the first rule it breaks.
    pub(crate) fn new(config: InvocationConfig<'_>) -> Result<Invocation, InvocationProblem> {
        if config.proxy_port < MIN_PROXY_PORT {
            return Err(InvocationProblem::ProxyPort {
                port: config.proxy_port,
            });
        }
        let model = config.model;
        let model_ok = !model.is_empty()
            && model.len() <= MAX_MODEL_BYTES
            && !model.starts_with('-')
            && model.bytes().all(|b| b.is_ascii_graphic());
        if !model_ok {
            return Err(InvocationProblem::Model);
        }
        if config.max_turns == 0 {
            return Err(InvocationProblem::MaxTurns);
        }
        let budget = budget_flag(config.budget_micro_usd).ok_or(InvocationProblem::Budget)?;
        for (which, path) in [("shim", config.shim_path), ("claude", config.claude_path)] {
            if !path.starts_with('/') || path.contains('\0') {
                return Err(InvocationProblem::Path { which });
            }
        }
        let split = split_base_environment(config.base_environment, config.redactor)
            .map_err(InvocationProblem::Environment)?;
        Ok(Invocation {
            container: config.container,
            shim_path: config.shim_path.to_owned(),
            claude_path: config.claude_path.to_owned(),
            proxy_port: config.proxy_port,
            model: model.to_owned(),
            max_turns: config.max_turns,
            budget,
            access: config.access.clone(),
            playbooks: config.playbooks.clone(),
            workload_file: workload_env_file(&split.workload),
            path: split.path,
        })
    }

    /// The claude exec of `job` under the shim:
    /// `<shim> --forward egress=<port> -- <claude> -p <task> <flags>`.
    ///
    /// The task follows `-p` at once: `--tools` and `--allowedTools` take
    /// a variadic list, which would swallow a prompt placed after them, so
    /// they come last. Its environment is `PATH`, the credential and the
    /// adapter's own names, nothing else of the base environment (ADR-053,
    /// D5).
    pub(crate) fn claude_command(&self, job: JobKind) -> Command {
        let tools = job.tools().as_str();
        let mut args: Vec<String> = [
            "--forward",
            &format!("{EGRESS_BROKER}={}", self.proxy_port),
            "--",
            &self.claude_path,
            "-p",
            &self.playbooks.get(job).task,
            "--output-format",
            "stream-json",
            "--verbose",
            "--no-session-persistence",
            "--permission-mode",
            "dontAsk",
            // D5: user settings only, no MCP server, no skill or command.
            "--setting-sources",
            "user",
            "--strict-mcp-config",
            "--disable-slash-commands",
            "--append-system-prompt-file",
            SYSTEM_PATH,
            "--model",
            &self.model,
            "--max-turns",
            &self.max_turns.to_string(),
            "--max-budget-usd",
            &self.budget,
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        if let Some(schema) = job.schema() {
            args.push("--json-schema".to_owned());
            args.push(schema.to_owned());
        }
        for flag in ["--tools", "--allowedTools"] {
            args.push(flag.to_owned());
            args.push(tools.to_owned());
        }
        let mut environment = vec![(ALLOWED_NAME.to_owned(), self.path.clone())];
        environment.extend(access_environment(&self.access));
        environment.extend(fixed_environment(self.proxy_port));
        Command {
            container: self.container.clone(),
            program: self.shim_path.clone(),
            args,
            environment,
        }
    }

    /// The writers of `job`'s four files, in order: the user settings
    /// file, the system text, the request and the workload variables.
    pub(crate) fn setup_commands(&self, job: JobKind, request_json: &str) -> Vec<Command> {
        let files = [
            (SETTINGS_PATH, USER_SETTINGS_JSON),
            (SYSTEM_PATH, self.playbooks.get(job).system.as_str()),
            (REQUEST_PATH, request_json),
            (WORKLOAD_ENV_PATH, self.workload_file.as_str()),
        ];
        files
            .into_iter()
            .flat_map(|(path, text)| self.writer_commands(path, text))
            .collect()
    }

    /// One writer per chunk of `text`, appending to `path`. Its environment
    /// is [`WRITER_PATH`] and `C`: never the image's `PATH`, which could
    /// name a directory of the repository, and never the credential.
    pub(crate) fn writer_commands(&self, path: &str, text: &str) -> Vec<Command> {
        chunks(text)
            .into_iter()
            .map(|chunk| {
                let environment = vec![
                    ("PATH".to_owned(), WRITER_PATH.to_owned()),
                    ("C".to_owned(), chunk.to_owned()),
                ];
                Command {
                    container: self.container.clone(),
                    program: "/bin/sh".to_owned(),
                    args: vec![
                        "-c".to_owned(),
                        WRITER_SCRIPT.to_owned(),
                        "sh".to_owned(),
                        path.to_owned(),
                    ],
                    environment,
                }
            })
            .collect()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::credential::OauthToken;
    use crate::credential::tests::{holds_part_of, random_token};
    use crate::request::{JobRequest, request_json};
    use boneli_domain::{CommitSha, Ticket, TicketSource};

    /// A placeholder playbook written for these tests, never a real one.
    pub(crate) fn playbook(id: &str) -> Playbook {
        Playbook {
            id: id.to_owned(),
            version: "1".to_owned(),
            system: format!(
                "Placeholder system text for an adapter test, marker {id}-1f0c. End your final reply with the word done."
            ),
            task: format!("Append one line with the word checked to notes.txt ({id})."),
        }
    }

    /// Four placeholder playbooks.
    pub(crate) fn playbooks() -> Playbooks {
        Playbooks::new(playbook("t"), playbook("r"), playbook("c"), playbook("f"))
            .expect("playbooks")
    }

    impl Playbooks {
        /// The fix playbook, for tests that change it.
        pub(crate) fn fix_mut(&mut self) -> &mut Playbook {
            &mut self.fix
        }

        /// The triage playbook.
        pub(crate) fn triage(&self) -> &Playbook {
            &self.triage
        }

        /// The fix playbook.
        pub(crate) fn fix(&self) -> &Playbook {
            &self.fix
        }
    }

    pub(crate) fn base() -> Vec<(String, String)> {
        vec![("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned())]
    }

    fn config<'a>(
        access: &'a Access,
        playbooks: &'a Playbooks,
        base_environment: &'a [(String, String)],
    ) -> InvocationConfig<'a> {
        // Leaked: a test's few bytes, so the config can borrow it.
        let redactor: &'static Redactor = Box::leak(Box::new(
            Redactor::new(access, playbooks).expect("redactor"),
        ));
        InvocationConfig {
            container: ContainerName::parse("app").expect("name"),
            shim_path: "/run/boneli/shim",
            claude_path: "/workspace/.boneli-claude-code/claude",
            proxy_port: DEFAULT_PROXY_PORT,
            model: "haiku",
            max_turns: 10,
            budget_micro_usd: 1_000_000,
            access,
            playbooks,
            base_environment,
            redactor,
        }
    }

    /// `entries` split under a fresh token's rule.
    fn split(entries: &[(String, String)]) -> Result<SplitEnvironment, EnvironmentProblem> {
        let access = Access::Subscription(random_token());
        let redactor = Redactor::new(&access, &playbooks()).expect("redactor");
        split_base_environment(entries, &redactor)
    }

    fn pair(name: &str, value: &str) -> (String, String) {
        (name.to_owned(), value.to_owned())
    }

    fn with_task(task: &str) -> Result<Playbooks, PlaybookProblem> {
        let mut fix = playbook("f");
        fix.task = task.to_owned();
        Playbooks::new(playbook("t"), playbook("r"), playbook("c"), fix)
    }

    #[test]
    fn task_starting_with_a_dash_is_refused() {
        for task in ["-p", "--model opus", "-"] {
            assert_eq!(
                with_task(task),
                Err(PlaybookProblem::TaskStartsWithDash { job: JobKind::Fix }),
                "{task}"
            );
        }
        assert!(with_task(" -p is text, not an option").is_ok());
    }

    #[test]
    fn task_length_bound_is_max_arg_strlen() {
        assert!(with_task(&"a".repeat(131_071)).is_ok());
        assert_eq!(
            with_task(&"a".repeat(131_072)),
            Err(PlaybookProblem::TaskTooLong {
                job: JobKind::Fix,
                length: 131_072
            })
        );
        assert_eq!(MAX_TASK_BYTES + 1, 131_072);
    }

    #[test]
    fn playbook_text_rules() {
        for (system, task, field) in [
            ("a\0b", "task", PlaybookField::System),
            ("system", "a\0b", PlaybookField::Task),
        ] {
            let mut fix = playbook("f");
            fix.system = system.to_owned();
            fix.task = task.to_owned();
            assert_eq!(
                check_playbook(JobKind::Fix, &fix),
                Err(PlaybookProblem::Nul {
                    job: JobKind::Fix,
                    field
                })
            );
        }
        for blank in ["", "   ", "\u{200B}", "\u{200B}\u{200B}"] {
            let mut fix = playbook("f");
            fix.system = blank.to_owned();
            assert_eq!(
                check_playbook(JobKind::Fix, &fix),
                Err(PlaybookProblem::Blank {
                    job: JobKind::Fix,
                    field: PlaybookField::System
                }),
                "{blank:?}"
            );
            let mut fix = playbook("f");
            fix.task = blank.to_owned();
            assert_eq!(
                check_playbook(JobKind::Fix, &fix),
                Err(PlaybookProblem::Blank {
                    job: JobKind::Fix,
                    field: PlaybookField::Task
                }),
                "{blank:?}"
            );
        }
        for bad in ["", "a b", "a]", "é", &"a".repeat(65)] {
            let mut fix = playbook("f");
            fix.id = bad.to_owned();
            assert_eq!(
                check_playbook(JobKind::Fix, &fix),
                Err(PlaybookProblem::Name {
                    job: JobKind::Fix,
                    field: PlaybookField::Id
                }),
                "{bad:?}"
            );
            let mut fix = playbook("f");
            fix.version = bad.to_owned();
            assert!(check_playbook(JobKind::Fix, &fix).is_err(), "{bad:?}");
        }
        let mut fix = playbook("f");
        fix.id = "a".repeat(64);
        fix.version = "2026.12-03_b".to_owned();
        let marker = playbook_marker(&fix.id, &fix.version).len();
        assert_eq!(marker, 12 + 64 + 12);
        fix.task = "t".repeat(marker);
        fix.system = "s".repeat(marker);
        assert!(check_playbook(JobKind::Fix, &fix).is_ok());
        // Debug prints no text.
        let printed = format!("{:?}", playbook("f"));
        assert!(!printed.contains("Placeholder"), "{printed}");
    }

    #[test]
    fn playbook_text_holding_a_marker_is_refused() {
        for (text, field) in [
            (
                "Read the file [playbook t 1] before you start, then append the line.",
                PlaybookField::System,
            ),
            (
                "Write [credential] where the key goes, then stop.",
                PlaybookField::Task,
            ),
            (
                "Text with [playbook  inside it, long enough.",
                PlaybookField::Task,
            ),
        ] {
            let mut fix = playbook("f");
            match field {
                PlaybookField::System => fix.system = text.to_owned(),
                _ => fix.task = text.to_owned(),
            }
            assert_eq!(
                check_playbook(JobKind::Fix, &fix),
                Err(PlaybookProblem::HoldsMarker {
                    job: JobKind::Fix,
                    field
                }),
                "{text}"
            );
        }
        // A bracket alone is text.
        let mut fix = playbook("f");
        fix.task = "Append [playbook] and [credentials] to notes.txt.".to_owned();
        assert!(check_playbook(JobKind::Fix, &fix).is_ok());
    }

    #[test]
    fn playbook_text_shorter_than_its_marker_is_refused() {
        // `[playbook f 1]` is 14 bytes.
        assert_eq!(playbook_marker("f", "1"), "[playbook f 1]");
        for field in [PlaybookField::System, PlaybookField::Task] {
            let mut fix = playbook("f");
            let short = "a".repeat(13);
            match field {
                PlaybookField::System => fix.system = short,
                _ => fix.task = short,
            }
            assert_eq!(
                check_playbook(JobKind::Fix, &fix),
                Err(PlaybookProblem::ShorterThanMarker {
                    job: JobKind::Fix,
                    field,
                    length: 13,
                    marker: 14
                })
            );
            let mut fix = playbook("f");
            match field {
                PlaybookField::System => fix.system = "a".repeat(14),
                _ => fix.task = "a".repeat(14),
            }
            assert!(check_playbook(JobKind::Fix, &fix).is_ok());
        }
        // So redaction never makes a line longer.
        let set = playbooks();
        let redactor =
            crate::credential::Redactor::new(&Access::Subscription(random_token()), &set)
                .expect("redactor");
        for playbook in set.iter() {
            for text in [&playbook.system, &playbook.task] {
                assert!(redactor.redact_text(text).len() <= text.len());
            }
        }
    }

    #[test]
    fn chunks_split_on_char_boundaries() {
        assert_eq!(chunks(&"a".repeat(131_069)).len(), 1);
        let two = "a".repeat(131_070);
        let split = chunks(&two);
        assert_eq!(split.len(), 2);
        assert_eq!(split[0].len(), 131_069);
        assert_eq!(split.concat(), two);
        let mut wide = "a".repeat(131_067);
        wide.push('\u{1F600}');
        wide.push_str("bc");
        let split = chunks(&wide);
        assert_eq!(split[0].len(), 131_067);
        assert_eq!(split.concat(), wide);
        for chunk in &split {
            // `C=`, the chunk and its NUL fit MAX_ARG_STRLEN.
            assert!(2 + chunk.len() < 131_072);
        }
        assert_eq!(chunks(""), vec![""]);
        let big = "é".repeat(400_000);
        let split = chunks(&big);
        assert_eq!(split.concat(), big);
        assert!(split.iter().all(|c| c.len() <= MAX_CHUNK_BYTES));
        assert_eq!(split.len(), 800_000_usize.div_ceil(131_068));
        assert_eq!(chunks(&"a".repeat(1_048_576)).len(), 9);
    }

    #[test]
    fn budget_flag_is_exact_decimal() {
        assert_eq!(budget_flag(1).as_deref(), Some("0.000001"));
        assert_eq!(budget_flag(1_000_000).as_deref(), Some("1"));
        assert_eq!(budget_flag(2_500_000).as_deref(), Some("2.5"));
        assert_eq!(budget_flag(10_000).as_deref(), Some("0.01"));
        assert_eq!(
            budget_flag(u64::MAX).as_deref(),
            Some("18446744073709.551615")
        );
        assert_eq!(budget_flag(0), None);
        let token = random_token();
        let access = Access::Subscription(token);
        let set = playbooks();
        let env = base();
        let mut zero = config(&access, &set, &env);
        zero.budget_micro_usd = 0;
        assert_eq!(Invocation::new(zero).err(), Some(InvocationProblem::Budget));
    }

    #[test]
    fn proxy_port_range() {
        let access = Access::Subscription(random_token());
        let set = playbooks();
        let env = base();
        for (port, ok) in [(60_999, false), (61_000, true), (65_535, true), (0, false)] {
            let mut c = config(&access, &set, &env);
            c.proxy_port = port;
            assert_eq!(Invocation::new(c).is_ok(), ok, "{port}");
        }
        assert_eq!(DEFAULT_PROXY_PORT, MIN_PROXY_PORT);
    }

    #[test]
    fn invocation_rules() {
        let access = Access::Subscription(random_token());
        let set = playbooks();
        let env = base();
        for model in ["", "-x", "a b", "é", &"m".repeat(129)] {
            let mut c = config(&access, &set, &env);
            c.model = model;
            assert_eq!(
                Invocation::new(c).err(),
                Some(InvocationProblem::Model),
                "{model:?}"
            );
        }
        let mut c = config(&access, &set, &env);
        c.model = "claude-opus-4-5[1m]";
        assert!(Invocation::new(c).is_ok());
        let mut c = config(&access, &set, &env);
        c.max_turns = 0;
        assert_eq!(Invocation::new(c).err(), Some(InvocationProblem::MaxTurns));
        for path in ["relative/shim", "/a\0b"] {
            let mut c = config(&access, &set, &env);
            c.shim_path = path;
            assert!(Invocation::new(c).is_err(), "{path:?}");
            let mut c = config(&access, &set, &env);
            c.claude_path = path;
            assert!(Invocation::new(c).is_err(), "{path:?}");
        }
    }

    #[test]
    fn owned_environment_names_are_refused() {
        let refused = [
            "HTTPS_PROXY",
            "https_proxy",
            "Https_Proxy",
            "HTTP_PROXY",
            "ALL_PROXY",
            "all_proxy",
            "NO_PROXY",
            "no_proxy",
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_BASE_URL",
            "anthropic_api_key",
            "CLAUDE_CONFIG_DIR",
            "CLAUDE_CODE_ANYTHING",
            "CLAUDE_CODE_DISABLE_CLAUDE_MDS",
            "CLAUDE_CODE_OAUTH_TOKEN",
            "CLAUDE_ENV_FILE",
            "claude_env_file",
            "CLAUDE_CODE_SHELL",
            "HOME",
            "home",
            "TMPDIR",
            "DISABLE_UPDATES",
            "ENABLE_CLAUDEAI_MCP_SERVERS",
        ];
        for name in refused {
            // Before and after PATH: the rule holds for every workload
            // name, wherever it stands.
            for entries in [
                vec![pair("PATH", "/bin"), pair(name, "x")],
                vec![pair(name, "x"), pair("PATH", "/bin")],
            ] {
                assert_eq!(
                    split(&entries),
                    Err(EnvironmentProblem::Owned {
                        name: name.to_owned()
                    }),
                    "{name}"
                );
            }
        }
        for name in ["\u{041D}TTPS_PROXY", "A=B", "", "1PATH", "PA TH", "PATH\0"] {
            let entries = vec![pair("PATH", "/bin"), pair(name, "x")];
            assert_eq!(
                split(&entries),
                Err(EnvironmentProblem::Malformed {
                    name: name.to_owned()
                }),
                "{name:?}"
            );
        }
        let twice = vec![pair("PATH", "/bin"), pair("PATH", "/usr/bin")];
        assert_eq!(
            split(&twice),
            Err(EnvironmentProblem::Duplicate {
                name: "PATH".to_owned()
            })
        );
        let twice = vec![pair("PATH", "/bin"), pair("LANG", "C"), pair("LANG", "C")];
        assert_eq!(
            split(&twice),
            Err(EnvironmentProblem::Duplicate {
                name: "LANG".to_owned()
            })
        );
        for nul in [
            vec![pair("PATH", "/bin\0")],
            vec![pair("PATH", "/bin"), pair("LANG", "C\0")],
        ] {
            assert!(
                matches!(split(&nul), Err(EnvironmentProblem::Nul { .. })),
                "{nul:?}"
            );
        }
        assert!(split(&base()).is_ok());
        // Every name the adapter sets is refused, so none can be undone.
        let access = Access::Subscription(random_token());
        let set = playbooks();
        let env = base();
        let invocation = Invocation::new(config(&access, &set, &env)).expect("invocation");
        let command = invocation.claude_command(JobKind::Fix);
        assert_eq!(command.environment[0].0, "PATH");
        for (name, _) in command.environment.iter().skip(1) {
            let entries = vec![pair("PATH", "/bin"), pair(name, "x")];
            assert!(
                matches!(split(&entries), Err(EnvironmentProblem::Owned { .. })),
                "{name}"
            );
        }
        // And through the invocation.
        let mut c = config(&access, &set, &env);
        let bad = vec![pair("PATH", "/bin"), pair("CLAUDE_CONFIG_DIR", "/x")];
        c.base_environment = &bad;
        assert!(matches!(
            Invocation::new(c).err(),
            Some(InvocationProblem::Environment(
                EnvironmentProblem::Owned { .. }
            ))
        ));
    }

    #[test]
    fn entry_length_bound_is_max_arg_strlen() {
        // `NAME=value` and its NUL fit 131,072 bytes, or no exec carries it.
        let limit = MAX_ENTRY_BYTES - "BIG=".len();
        let fits = vec![pair("PATH", "/bin"), pair("BIG", &big_value(limit))];
        assert!(split(&fits).is_ok());
        let over = vec![pair("PATH", "/bin"), pair("BIG", &big_value(limit + 1))];
        assert_eq!(
            split(&over),
            Err(EnvironmentProblem::TooLong {
                name: "BIG".to_owned(),
                bytes: 131_072
            })
        );
        // `PATH` too: claude's exec carries it.
        let long_path = format!("/{}", "a".repeat(MAX_ENTRY_BYTES - "PATH=/".len()));
        assert!(split(&[pair("PATH", &long_path)]).is_ok());
        let longer = format!("{long_path}a");
        assert!(matches!(
            split(&[pair("PATH", &longer)]),
            Err(EnvironmentProblem::TooLong { .. })
        ));
        // The message names the variable and the length, never the value.
        let text = split(&over).expect_err("too long").to_string();
        assert!(
            text.contains("\"BIG\"") && text.contains("131072"),
            "{text}"
        );
        assert!(!text.contains("x'y"));
    }

    #[test]
    fn path_is_required() {
        assert_eq!(split(&[]), Err(EnvironmentProblem::MissingPath));
        assert_eq!(
            split(&[pair("LANG", "C"), pair("path", "/bin")]),
            Err(EnvironmentProblem::MissingPath)
        );
        let access = Access::Subscription(random_token());
        let set = playbooks();
        let mut c = config(&access, &set, &[]);
        let none = vec![pair("TERM", "dumb")];
        c.base_environment = &none;
        assert_eq!(
            Invocation::new(c).err(),
            Some(InvocationProblem::Environment(
                EnvironmentProblem::MissingPath
            ))
        );
    }

    #[test]
    fn path_entries_rule() {
        for good in [
            "/usr/local/bin:/usr/bin:/bin",
            "/workspacefoo",
            "/devices",
            "/tmpfs",
            "/w\u{043E}rkspace",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "/opt/dev/bin",
            "/var/tmp/bin",
        ] {
            assert_eq!(check_path(good), Ok(()), "{good}");
            assert!(split(&[pair("PATH", good)]).is_ok(), "{good}");
        }
        let writable = |mount| PathProblem::Writable { mount };
        for (bad, index, reason) in [
            ("", 0, PathProblem::Empty),
            ("/usr/bin::/bin", 1, PathProblem::Empty),
            ("/usr/bin:", 1, PathProblem::Empty),
            (":/usr/bin", 0, PathProblem::Empty),
            ("bin", 0, PathProblem::Relative),
            ("./bin", 0, PathProblem::Relative),
            ("/usr/bin:node_modules/.bin", 1, PathProblem::Relative),
            ("/usr//bin", 0, PathProblem::Component),
            ("/usr/bin/", 0, PathProblem::Component),
            ("/", 0, PathProblem::Component),
            ("/usr/./bin", 0, PathProblem::Component),
            ("/usr/bin/../../workspace", 0, PathProblem::Component),
            ("/workspace", 0, writable("/workspace")),
            ("/workspace/node_modules/.bin", 0, writable("/workspace")),
            ("/tmp", 0, writable("/tmp")),
            ("/usr/bin:/tmp/x", 1, writable("/tmp")),
            ("/dev/shm/x", 0, writable("/dev/shm")),
            ("/dev", 0, writable("/dev")),
            ("/dev/fd", 0, writable("/dev")),
        ] {
            assert_eq!(check_path(bad), Err((index, reason)), "{bad:?}");
            assert_eq!(
                split(&[pair("PATH", bad)]),
                Err(EnvironmentProblem::PathEntry { index, reason }),
                "{bad:?}"
            );
        }
        // The error names the entry by index, never its text.
        let text = EnvironmentProblem::PathEntry {
            index: 1,
            reason: writable("/tmp"),
        }
        .to_string();
        assert_eq!(
            text,
            "PATH entry 1 lies at or beneath /tmp, which the workload can write"
        );
    }

    /// The values a POSIX shell's single-quote reader takes from one
    /// `export NAME='...'` line after another: `'...'` literally, `\'`
    /// outside quotes as `'`. Fails on anything else, so a line that
    /// would not read back in a shell fails the test.
    fn read_workload_file(file: &str) -> Vec<(String, String)> {
        let rest = file.strip_prefix(WORKLOAD_HEADER).expect("the header");
        let mut out = Vec::new();
        let mut rest = rest;
        while !rest.is_empty() {
            let line = rest.strip_prefix("export ").expect("export");
            let (name, after) = line.split_once('=').expect("=");
            let mut value = String::new();
            let mut chars = after.chars();
            loop {
                match chars.next() {
                    Some('\'') => {
                        for c in chars.by_ref() {
                            if c == '\'' {
                                break;
                            }
                            value.push(c);
                        }
                    }
                    Some('\\') => {
                        assert_eq!(chars.next(), Some('\''), "only \\' outside quotes");
                        value.push('\'');
                    }
                    Some('\n') => break,
                    other => panic!("unquoted {other:?} in {name}"),
                }
            }
            out.push((name.to_owned(), value));
            rest = chars.as_str();
        }
        out
    }

    /// `x'y` repeated to `len` bytes.
    pub(crate) fn big_value(len: usize) -> String {
        "x'y".repeat(len / 3 + 1)[..len].to_owned()
    }

    /// The hostile values of the plan's edge cases.
    pub(crate) fn hostile_values() -> Vec<(String, String)> {
        [
            ("Q1", "'"),
            ("Q2", "''"),
            ("Q3", r"'\''"),
            ("NL", "a\nb\n"),
            ("SUB", "$(id)"),
            ("TICK", "`id`"),
            ("BS", "\\"),
            ("BANG", "!"),
            ("PCT", "%s%n"),
            ("E_ACUTE", "\u{e9}"),
            ("EMOJI", "\u{1F600}"),
            ("EMPTY", ""),
        ]
        .into_iter()
        .map(|(n, v)| pair(n, v))
        // The longest value an exec carries under this name: `BIG=`, the
        // value and the NUL are 131,072 bytes; its line in the file is far
        // longer, as every `'` is written as four bytes.
        .chain([pair("BIG", &big_value(MAX_ENTRY_BYTES - "BIG=".len()))])
        .collect()
    }

    #[test]
    fn workload_file_quotes_every_value() {
        let values = hostile_values();
        assert_eq!(values.last().map(|(_, v)| v.len()), Some(131_067));
        let file = workload_env_file(&values);
        assert_eq!(read_workload_file(&file), values);
        // Through the split, in input order, PATH left out.
        let mut entries = vec![pair("PATH", "/bin")];
        entries.extend(values.clone());
        let split = split(&entries).expect("split");
        assert_eq!(split.path, "/bin");
        assert_eq!(split.workload, values);
        // A `'` is closed, escaped and reopened, nothing else.
        assert_eq!(
            workload_env_file(&[pair("A", "it's")]),
            format!("{WORKLOAD_HEADER}export A='it'\\''s'\n")
        );
    }

    #[test]
    fn empty_workload_still_writes_the_file() {
        assert_eq!(workload_env_file(&[]), WORKLOAD_HEADER);
        assert!(!WORKLOAD_HEADER.trim().is_empty());
        let access = Access::Subscription(random_token());
        let set = playbooks();
        let env = base();
        let invocation = Invocation::new(config(&access, &set, &env)).expect("invocation");
        let setup = invocation.setup_commands(JobKind::Triage, "{}");
        assert_eq!(written(&setup, WORKLOAD_ENV_PATH), WORKLOAD_HEADER);
    }

    #[test]
    fn token_never_enters_the_workload_file() {
        let token = random_token();
        let value = token.expose().to_owned();
        let access = Access::Subscription(token);
        let set = playbooks();
        let redactor = Redactor::new(&access, &set).expect("redactor");
        for (name, holder) in [
            ("PGPASSWORD", value.clone()),
            ("WRAPPED", format!("Bearer {value} trailing")),
            ("PATH", format!("/usr/bin:/opt/{value}")),
        ] {
            let mut entries = vec![pair("LANG", "C")];
            if name != "PATH" {
                entries.push(pair("PATH", "/bin"));
            }
            entries.push(pair(name, &holder));
            let problem = split_base_environment(&entries, &redactor).expect_err(name);
            assert_eq!(
                problem,
                EnvironmentProblem::HoldsToken {
                    name: name.to_owned()
                }
            );
            let text = problem.to_string();
            assert!(text.contains(name), "{text}");
            assert!(!holds_part_of(&text, &value), "{text}");
        }
        // A name that is the token is refused without printing it.
        let shaped = OauthToken::new("AbCdEfGhIjKlMnOpQrStUvWxYz0123".to_owned()).expect("token");
        let name = shaped.expose().to_owned();
        let access = Access::Subscription(shaped);
        let redactor = Redactor::new(&access, &set).expect("redactor");
        let problem = split_base_environment(&[pair("PATH", "/bin"), pair(&name, "x")], &redactor)
            .expect_err("a name holding the token");
        assert_eq!(problem, EnvironmentProblem::NameHoldsToken { index: 1 });
        assert!(!problem.to_string().contains(&name));
        // What an accepted configuration writes never holds the token.
        let access = Access::Subscription(random_token());
        let value = match &access {
            Access::Subscription(token) => token.expose().to_owned(),
        };
        let mut env = base();
        env.extend(hostile_values());
        let invocation = Invocation::new(config(&access, &set, &env)).expect("invocation");
        let setup = invocation.setup_commands(JobKind::Fix, "{}");
        assert!(!holds_part_of(&written(&setup, WORKLOAD_ENV_PATH), &value));
    }

    #[test]
    fn runtime_names_travel_through_the_channel() {
        let names = [
            "NODE_ENV",
            "NODE_VERSION",
            "LD_PRELOAD",
            "BUN_OPTIONS",
            "BASH_ENV",
            "ENV",
            "LANG",
            "LC_ALL",
            "TZ",
            "TERM",
            "path",
            "SHELL",
            "ZDOTDIR",
            "GIT_CONFIG_PARAMETERS",
            "XDG_CONFIG_HOME",
            "MIMALLOC_VERBOSE",
            "SSL_CERT_FILE",
            "REQUESTS_CA_BUNDLE",
            "GLIBC_TUNABLES",
        ];
        let mut env = base();
        env.extend(names.iter().map(|n| pair(n, "--preload /workspace/x.js")));
        let access = Access::Subscription(random_token());
        let set = playbooks();
        let invocation = Invocation::new(config(&access, &set, &env)).expect("invocation");
        let claude = invocation.claude_command(JobKind::Fix);
        let file = written(
            &invocation.setup_commands(JobKind::Fix, "{}"),
            WORKLOAD_ENV_PATH,
        );
        let read = read_workload_file(&file);
        for name in names {
            assert!(
                claude.environment.iter().all(|(n, _)| n != name),
                "{name} reached the claude process"
            );
            assert!(
                read.contains(&pair(name, "--preload /workspace/x.js")),
                "{name} is not in the workload file"
            );
        }
        assert_eq!(read.len(), names.len());
    }

    #[test]
    fn claude_environment_is_owned_names_and_path() {
        let access = Access::Subscription(random_token());
        let set = playbooks();
        let mut env = vec![pair("LANG", "C.UTF-8")];
        env.extend(base());
        env.push(pair("NODE_VERSION", "22"));
        let invocation = Invocation::new(config(&access, &set, &env)).expect("invocation");
        let owned = owned_names();
        for job in JobKind::ALL {
            let command = invocation.claude_command(job);
            let names: Vec<&str> = command
                .environment
                .iter()
                .map(|(n, _)| n.as_str())
                .collect();
            // Exactly the owned names and PATH, each once.
            let mut folded: Vec<String> = names.iter().map(|n| n.to_ascii_lowercase()).collect();
            folded.sort();
            let mut expected: Vec<String> =
                owned.iter().cloned().chain(["path".to_owned()]).collect();
            expected.sort();
            assert_eq!(folded, expected, "{job:?}");
            assert_eq!(
                variable(&command, "PATH"),
                Some("/usr/local/bin:/usr/bin:/bin")
            );
        }
    }

    #[test]
    fn claude_environment_names_the_workload_file() {
        let access = Access::Subscription(random_token());
        let set = playbooks();
        let env = base();
        let invocation = Invocation::new(config(&access, &set, &env)).expect("invocation");
        for job in JobKind::ALL {
            let command = invocation.claude_command(job);
            assert_eq!(
                variable(&command, "CLAUDE_ENV_FILE"),
                Some(WORKLOAD_ENV_PATH)
            );
            assert_eq!(variable(&command, "CLAUDE_CODE_SHELL"), Some("/bin/bash"));
        }
        assert!(WORKLOAD_ENV_PATH.starts_with("/tmp/boneli/"));
    }

    #[test]
    fn setup_writes_four_files_in_order() {
        let access = Access::Subscription(random_token());
        let set = playbooks();
        let mut env = base();
        env.push(pair("NODE_ENV", "test"));
        let invocation = Invocation::new(config(&access, &set, &env)).expect("invocation");
        let setup = invocation.setup_commands(JobKind::Triage, "{\"r\":1}");
        let order: Vec<&str> = setup
            .iter()
            .map(|c| c.args.last().map(String::as_str).unwrap_or(""))
            .collect();
        assert_eq!(
            order,
            [SETTINGS_PATH, SYSTEM_PATH, REQUEST_PATH, WORKLOAD_ENV_PATH]
        );
        assert_eq!(
            written(&setup, WORKLOAD_ENV_PATH),
            format!("{WORKLOAD_HEADER}export NODE_ENV='test'\n")
        );
        // A workload file of several chunks follows the others whole.
        let mut env = base();
        env.extend(hostile_values());
        let invocation = Invocation::new(config(&access, &set, &env)).expect("invocation");
        let setup = invocation.setup_commands(JobKind::Fix, "{}");
        let first_workload = setup
            .iter()
            .position(|c| c.args.last().map(String::as_str) == Some(WORKLOAD_ENV_PATH))
            .expect("a workload writer");
        assert_eq!(first_workload, 3);
        let workload_writers = chunks(&workload_env_file(&hostile_values())).len();
        assert!(workload_writers >= 2, "{workload_writers}");
        assert_eq!(setup.len(), 3 + workload_writers);
        assert_eq!(
            read_workload_file(&written(&setup, WORKLOAD_ENV_PATH)),
            hostile_values()
        );
    }

    /// The value of `name` in `command`'s environment, if set once.
    fn variable<'c>(command: &'c Command, name: &str) -> Option<&'c str> {
        let mut found = command.environment.iter().filter(|(n, _)| n == name);
        let first = found.next().map(|(_, v)| v.as_str());
        assert!(found.next().is_none(), "{name} twice");
        first
    }

    /// The argument after `flag`, if `flag` occurs once.
    fn after<'c>(command: &'c Command, flag: &str) -> Option<&'c str> {
        let at: Vec<usize> = command
            .args
            .iter()
            .enumerate()
            .filter(|(_, a)| *a == flag)
            .map(|(i, _)| i)
            .collect();
        assert!(at.len() <= 1, "{flag} twice");
        at.first()
            .and_then(|&i| command.args.get(i + 1))
            .map(String::as_str)
    }

    /// The bytes the writers of `path` append, in order.
    fn written(commands: &[Command], path: &str) -> String {
        commands
            .iter()
            .filter(|c| c.args.last().map(String::as_str) == Some(path))
            .map(|c| variable(c, "C").expect("C"))
            .collect()
    }

    #[test]
    fn claude_command_shape() {
        let access = Access::Subscription(random_token());
        let set = playbooks();
        let env = base();
        let invocation = Invocation::new(config(&access, &set, &env)).expect("invocation");
        for job in JobKind::ALL {
            let command = invocation.claude_command(job);
            assert_eq!(command.program, "/run/boneli/shim");
            assert_eq!(
                command.args[..6],
                [
                    "--forward",
                    "egress=61000",
                    "--",
                    "/workspace/.boneli-claude-code/claude",
                    "-p",
                    set.get(job).task.as_str()
                ]
            );
            assert_eq!(after(&command, "--output-format"), Some("stream-json"));
            assert!(command.args.contains(&"--verbose".to_owned()));
            assert!(
                command
                    .args
                    .contains(&"--no-session-persistence".to_owned())
            );
            assert_eq!(after(&command, "--permission-mode"), Some("dontAsk"));
            assert_eq!(
                after(&command, "--append-system-prompt-file"),
                Some(SYSTEM_PATH)
            );
            assert_eq!(after(&command, "--model"), Some("haiku"));
            assert_eq!(after(&command, "--max-turns"), Some("10"));
            assert_eq!(after(&command, "--max-budget-usd"), Some("1"));
            assert_eq!(after(&command, "--json-schema"), job.schema());
            let tools = job.tools().as_str();
            assert_eq!(after(&command, "--tools"), Some(tools));
            assert_eq!(after(&command, "--allowedTools"), Some(tools));
            // The variadic tool lists come last, so nothing follows them
            // that they could swallow.
            assert_eq!(command.args[command.args.len() - 2], "--allowedTools");
            assert_eq!(command.args[command.args.len() - 4], "--tools");
            for arg in &command.args {
                assert!(!arg.contains("WebSearch") && !arg.contains("WebFetch"));
                assert!(!arg.contains("bypassPermissions"));
                assert!(!arg.contains("--resume") && !arg.contains("--continue"));
            }
            assert_eq!(
                variable(&command, "HTTPS_PROXY"),
                Some("http://127.0.0.1:61000")
            );
            assert_eq!(
                variable(&command, "HTTP_PROXY"),
                Some("http://127.0.0.1:61000")
            );
            assert_eq!(
                variable(&command, "NO_PROXY"),
                Some("127.0.0.1,localhost,::1")
            );
            assert_eq!(
                variable(&command, "CLAUDE_CODE_CERT_STORE"),
                Some("bundled")
            );
            assert_eq!(variable(&command, "HOME"), Some(HOME_DIR));
            assert_eq!(variable(&command, "CLAUDE_CONFIG_DIR"), Some(CONFIG_DIR));
            assert_eq!(variable(&command, "TMPDIR"), Some("/tmp"));
            assert_eq!(variable(&command, "CLAUDE_CODE_TMPDIR"), Some("/tmp"));
            assert_eq!(
                variable(&command, "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB"),
                Some("1")
            );
            assert_eq!(
                variable(&command, "PATH"),
                Some("/usr/local/bin:/usr/bin:/bin")
            );
        }
        assert_eq!(Tools::Read.as_str(), "Bash,Read");
        assert_eq!(Tools::Write.as_str(), "Bash,Read,Edit,Write");
    }

    #[test]
    fn instruction_source_switches_are_all_set() {
        let access = Access::Subscription(random_token());
        let set = playbooks();
        let env = base();
        let invocation = Invocation::new(config(&access, &set, &env)).expect("invocation");
        for job in JobKind::ALL {
            let command = invocation.claude_command(job);
            assert_eq!(after(&command, "--setting-sources"), Some("user"));
            assert!(command.args.contains(&"--strict-mcp-config".to_owned()));
            assert!(
                command
                    .args
                    .contains(&"--disable-slash-commands".to_owned())
            );
            assert!(!command.args.iter().any(|a| a.starts_with("--mcp-config")));
            assert!(!command.args.iter().any(|a| a.starts_with("--settings")));
            assert!(!command.args.iter().any(|a| a.starts_with("--add-dir")));
            assert_eq!(
                variable(&command, "CLAUDE_CODE_DISABLE_CLAUDE_MDS"),
                Some("1")
            );
            assert_eq!(
                variable(&command, "CLAUDE_CODE_DISABLE_AUTO_MEMORY"),
                Some("1")
            );
            let setup = invocation.setup_commands(job, "{}");
            assert_eq!(
                written(&setup, SETTINGS_PATH),
                r#"{"pluginConfigs":{"cc-plugin-agents-md@builtin":{"options":{"instructionFiles":"claude-md"}}}}"#
            );
            // The settings file lies under the configuration directory
            // Claude Code reads user settings from.
            assert_eq!(
                SETTINGS_PATH,
                format!(
                    "{}/settings.json",
                    variable(&command, "CLAUDE_CONFIG_DIR").expect("dir")
                )
            );
        }
        let parsed = boneli_json::parse(
            USER_SETTINGS_JSON.as_bytes(),
            &boneli_json::Limits::new(4_096, 8, 64).expect("limits"),
        )
        .expect("settings JSON");
        assert_eq!(
            boneli_json::to_string(&parsed).expect("serialize"),
            USER_SETTINGS_JSON
        );
    }

    #[test]
    fn setup_files_round_trip() {
        let access = Access::Subscription(random_token());
        let set = playbooks();
        let env = base();
        let invocation = Invocation::new(config(&access, &set, &env)).expect("invocation");
        let request = format!("{{\"x\":\"{}\"}}", "é".repeat(100_000));
        let setup = invocation.setup_commands(JobKind::RootCause, &request);
        assert_eq!(written(&setup, REQUEST_PATH), request);
        assert_eq!(
            written(&setup, SYSTEM_PATH),
            set.get(JobKind::RootCause).system
        );
        assert_eq!(setup.len(), 1 + 1 + 2 + 1);
        for command in &setup {
            assert_eq!(command.program, "/bin/sh");
            assert_eq!(command.args[..3], ["-c", WRITER_SCRIPT, "sh"]);
            assert_eq!(variable(command, "PATH"), Some("/usr/bin:/bin"));
            assert_eq!(command.environment.len(), 2);
        }
        // Neither the image's PATH nor a workload variable reaches a
        // writer.
        let env = vec![
            pair("PATH", "/opt/node/bin:/usr/bin"),
            pair("path", "node_modules/.bin"),
            pair("BASH_ENV", "/workspace/x.sh"),
        ];
        let other = Invocation::new(config(&access, &set, &env)).expect("invocation");
        for command in other.setup_commands(JobKind::Fix, "{}") {
            assert_eq!(command.environment[0], pair("PATH", WRITER_PATH));
            assert_eq!(command.environment[1].0, "C");
            assert_eq!(command.environment.len(), 2);
        }
    }

    #[test]
    fn token_reaches_only_the_claude_environment() {
        let token = random_token();
        let value = token.expose().to_owned();
        let access = Access::Subscription(token);
        let set = playbooks();
        let env = base();
        let invocation = Invocation::new(config(&access, &set, &env)).expect("invocation");
        for job in JobKind::ALL {
            let claude = invocation.claude_command(job);
            let mut commands = invocation.setup_commands(job, "{\"job\":1}");
            commands.push(claude);
            let mut holders = Vec::new();
            for (i, command) in commands.iter().enumerate() {
                assert!(!holds_part_of(&command.program, &value));
                for arg in &command.args {
                    assert!(!holds_part_of(arg, &value), "argv of command {i}");
                }
                for (name, var) in &command.environment {
                    assert!(!holds_part_of(name, &value));
                    if holds_part_of(var, &value) {
                        holders.push((i, name.clone(), var == &value));
                    }
                }
            }
            assert_eq!(
                holders,
                vec![(commands.len() - 1, TOKEN_VARIABLE.to_owned(), true)]
            );
            assert!(!format!("{invocation:?}").contains(&value));
        }
    }

    #[test]
    fn ticket_text_never_reaches_argv() {
        // The command builder never sees the ticket: argv is a function of
        // the configuration and the job only, and the ticket reaches the pod
        // in the request file, byte for byte.
        let access = Access::Subscription(random_token());
        let set = playbooks();
        let env = base();
        let invocation = Invocation::new(config(&access, &set, &env)).expect("invocation");
        let ticket = Ticket {
            source: TicketSource::GitHub,
            key: "acme/app#7".to_owned(),
            title: "--model opus \"$(id)\" `id`".to_owned(),
            body: "--dangerously-skip-permissions\nnext \"quoted\" $(id) `id`".to_owned(),
        };
        let sha = CommitSha::parse(&"a".repeat(40)).expect("sha");
        for job in JobKind::ALL {
            let request = request_json(&JobRequest {
                job,
                ticket: &ticket,
                base: &sha,
                previous_questions: &[],
                test_paths: &[],
                analysis: None,
            })
            .expect("request");
            let mut commands = invocation.setup_commands(job, &request);
            assert_eq!(written(&commands, REQUEST_PATH), request);
            commands.push(invocation.claude_command(job));
            for command in &commands {
                for arg in &command.args {
                    for text in ["--model opus", "$(id)", "`id`", "--dangerously", "quoted"] {
                        assert!(!arg.contains(text), "{arg}");
                    }
                }
            }
        }
    }
}
