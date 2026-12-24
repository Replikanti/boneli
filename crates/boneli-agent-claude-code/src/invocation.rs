//! The commands a job runs in its pod: the writers that put the two input
//! files under `/tmp/boneli`, before any service starts, and the claude
//! exec under the shim (ADR-053, D2 to D5).
//!
//! Argv carries the playbook's task and system text, constant flags, the
//! constant JSON schemas and, in the root cause job's schema, the path of
//! the run's own reproduction test ([`crate::root_cause_schema`], ADR-128),
//! nothing else: the ticket, which the reporter controls, goes into the
//! request file, and the token goes into the claude exec's environment
//! only. A file is written by `/bin/sh` from one
//! environment variable `C` per chunk, because argv is world-readable in
//! `/proc/<pid>/cmdline` and the environment only to the same uid.
//!
//! Claude Code's configuration directory, its `HOME` and the file
//! `CLAUDE_ENV_FILE` names lie on the sealed binary layer
//! ([`crate::binary_tree`]), read-only in the pod (ADR-053, D5).
//!
//! The base environment is split ([`split_base_environment`]): the claude
//! process gets the adapter's own names and `PATH` under the `PATH` rule;
//! every other entry is a workload variable, written to
//! [`WORKLOAD_ENV_PATH`], which the constant [`ENV_INDIRECTION`] sources
//! before each Bash command in that command's shell (`CLAUDE_ENV_FILE`),
//! so it never enters the claude process (ADR-053, D5).

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;

use boneli_app::{Command, ContainerName};
use boneli_domain::values::is_blank;
use boneli_https::Sha256;

use crate::credential::{Access, CREDENTIAL_MARKER, Redactor, TOKEN_VARIABLE, access_environment};
use crate::output::{
    ENVIRONMENT_SCHEMA, GUESS_SCHEMA, ROOT_CAUSE_SCHEMA, TRIAGE_SCHEMA, root_cause_schema,
};

/// The job's request, `request_json` (`crate::request`).
pub const REQUEST_PATH: &str = "/tmp/boneli/request.json";
/// Claude Code's own `HOME`: a directory of the sealed binary layer,
/// read-only in the pod, holding only an empty anchor file.
pub const HOME_DIR: &str = "/workspace/.boneli-claude-code/home";
/// Claude Code's `CLAUDE_CONFIG_DIR`, on the sealed binary layer: the
/// user settings file [`USER_SETTINGS_JSON`] and `.claude.json`
/// ([`CLAUDE_JSON`]), read-only in the pod.
pub const CONFIG_DIR: &str = "/workspace/.boneli-claude-code/config";
/// The file `CLAUDE_ENV_FILE` names, on the sealed binary layer:
/// [`ENV_INDIRECTION`]. Claude Code reads it in its own process (ADR-053,
/// D5), so it is a constant nothing in the pod can write.
pub const ENV_INDIRECTION_PATH: &str = "/workspace/.boneli-claude-code/workload-env.sh";
/// The two lines of shell [`ENV_INDIRECTION_PATH`] holds after its comment.
/// The first unsets the token in the shell of each Bash command, so the
/// command and what it starts do not inherit it (claude's own environment
/// keeps it, readable by the same uid through `/proc`: D3). The second
/// sources [`WORKLOAD_ENV_PATH`] in that shell, and
/// a missing or unreadable file ends that command with 125 rather than
/// running it without the workload. Claude Code joins the file to the
/// command with a newline, so a failed `.` alone would not stop it.
pub const ENV_INDIRECTION: &str = "# boneli workload environment\nunset CLAUDE_CODE_OAUTH_TOKEN\n. /tmp/boneli/workload.env || exit 125\n";
/// The `.claude.json` of the configuration directory: an empty object, so
/// claude finds the file and does not try to create it.
pub const CLAUDE_JSON: &str = "{}";
/// The `HOME` of the commands the agent runs, set by the workload file's
/// first line: on the pod's `/tmp`, writable, so the caches of `npm`,
/// `pip` and `git` work. Claude's own `HOME` is [`HOME_DIR`].
pub const COMMANDS_HOME: &str = "/tmp/boneli/home";
/// The workload variables, [`workload_env_file`], sourced through
/// [`ENV_INDIRECTION`]. On the pod's `/tmp` tmpfs, outside the workspace,
/// so it is never exported or diffed; only the shell of the agent's
/// commands reads it.
pub const WORKLOAD_ENV_PATH: &str = "/tmp/boneli/workload.env";
/// The shell Claude Code's Bash tool runs commands in, `CLAUDE_CODE_SHELL`:
/// bash, so zsh's start files never run. Where the image has no working
/// `/bin/bash`, Claude Code falls back to its own detection.
pub const WORKLOAD_SHELL: &str = "/bin/bash";
/// The first line of [`WORKLOAD_ENV_PATH`]: the commands' `HOME`,
/// [`COMMANDS_HOME`]. `HOME` is an owned name, so no workload entry can
/// set it, and the file is never empty.
pub const WORKLOAD_HEADER: &str = "export HOME='/tmp/boneli/home'\n";

/// The pod locations the workload can write (ADR-050, D5; ADR-042, D4):
/// no `PATH` entry of the claude process may lie at or beneath one, or a
/// file the agent's commands wrote could be started by claude itself.
pub const WRITABLE_MOUNTS: [&str; 4] = ["/workspace", "/tmp", "/dev/shm", "/dev"];

/// The kernel's file systems in the pod: no `PATH` entry may lie at or
/// beneath one either. They hold no programs of their own, and `/proc`'s
/// links lead back to the writable locations: `/proc/self/cwd` is
/// `/workspace`, `/proc/<pid>/root/tmp` is `/tmp`.
pub const KERNEL_MOUNTS: [&str; 2] = ["/proc", "/sys"];

/// The user settings file, constant. `crossSessionInbound` `refuse`: the
/// pinned build listens on a Unix socket under `/tmp` for messages from
/// other sessions, unauthenticated, and any process of the pod's uid can
/// reach it; refused, no message sent there reaches the model (ADR-053,
/// D5, "Shut in part 3"). The plugin option sets the built-in `AGENTS.md`
/// reader to read `CLAUDE.md` files only, which
/// `CLAUDE_CODE_DISABLE_CLAUDE_MDS` turns off in turn; it is read only
/// from user, `--settings` or managed settings, never from a project's
/// (ADR-053, D5).
pub const USER_SETTINGS_JSON: &str = r#"{"crossSessionInbound":"refuse","pluginConfigs":{"cc-plugin-agents-md@builtin":{"options":{"instructionFiles":"claude-md"}}}}"#;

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

/// The longest task, and the longest system text, in bytes: each is one
/// argv string, and with its NUL it must fit `MAX_ARG_STRLEN`, 131,072. A
/// format rule, not a measured size: no private playbook exists yet to
/// measure against.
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

/// The longest sum of the workload variables' cost in an exec, in bytes:
/// for each entry `NAME=value`, its NUL and its 8-byte `envp` pointer, as
/// the kernel counts them against the argv and environment limit of
/// `execve`. That limit is a quarter of the stack rlimit, 2 MiB
/// (2,097,152 bytes) at the default 8 MiB. Half of it goes to the
/// workload; the other half is left for what every command of the
/// agent's shell also carries: the claude process's own environment
/// (`PATH` up to 131,072 bytes, the token up to 8,192, the fixed names
/// under 2,048) and the command's argv, so a sourced file never pushes a
/// later exec over the limit (ADR-053, D5).
pub const MAX_WORKLOAD_BYTES: usize = 1 << 20;

/// What one workload entry costs in an exec's environment, in bytes:
/// `NAME=value`, its NUL and its pointer.
pub fn workload_entry_cost(name: &str, value: &str) -> usize {
    name.len() + 1 + value.len() + 1 + 8
}

/// The writers' `PATH`, constant: `mkdir` from the image's system
/// directories only.
pub const WRITER_PATH: &str = "/usr/bin:/bin";

/// The job's first writer: makes `/tmp/boneli` and the commands' `HOME`
/// in it ([`COMMANDS_HOME`]) with a plain `mkdir`, which fails when
/// anything exists at `/tmp/boneli`, a symlink included, so a directory it
/// made is the writer's own, mode 0700; then creates the file named by
/// `$1` under `set -C` (noclobber), mode 0600, holding `$C`. Nothing in
/// the script comes from the text or the path. The writers alone do not
/// keep every planted path out (see [`WRITER_CREATE`]); the guarantee is
/// the order: no process of the pod's uid runs before or between them
/// (ADR-053, D2).
const WRITER_FIRST: &str =
    r#"set -eC; umask 077; mkdir /tmp/boneli /tmp/boneli/home; printf %s "$C" > "$1""#;

/// The first chunk of every other file, under `set -C`: an existing
/// regular file at `$1` (also through a symlink), a dangling symlink
/// (`O_EXCL`) or a directory fails the writer; a symlink to a FIFO or a
/// device is opened, as POSIX noclobber allows.
const WRITER_CREATE: &str = r#"set -eC; umask 077; printf %s "$C" > "$1""#;

/// Every later chunk: appended to the file its first chunk created.
const WRITER_APPEND: &str = r#"set -e; umask 077; printf %s "$C" >> "$1""#;

/// The four jobs of the `Agent` port, the environment job of the
/// `EnvironmentAgent` port (ADR-072, D11) and the probe job of the
/// `ContaminationAgent` port (ADR-115, D1).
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
    /// `EnvironmentAgent::propose_environment`: a replica configuration or
    /// a question, from the commit's tree (ADR-072, D11).
    Environment,
    /// `ContaminationAgent::guess_paths`: the paths a ticket's fix
    /// changes, guessed from the ticket alone in an empty workspace
    /// (ADR-115, D1).
    GuessPaths,
}

impl JobKind {
    /// Every job of the `Agent` port, in the order of the debugging line;
    /// [`JobKind::Environment`] is the builder's and
    /// [`JobKind::GuessPaths`] the guesser's.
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
            JobKind::Environment => "propose_environment",
            JobKind::GuessPaths => "guess_paths",
        }
    }

    /// The tools the job gets.
    pub fn tools(self) -> Tools {
        match self {
            JobKind::Triage | JobKind::RootCause | JobKind::Environment => Tools::Read,
            JobKind::Reproduction | JobKind::Fix => Tools::Write,
            JobKind::GuessPaths => Tools::ReadOnly,
        }
    }

    /// The JSON schema of the job's structured output, for the jobs that
    /// answer with one; the code-writing jobs answer with their workspace.
    pub fn schema(self) -> Option<&'static str> {
        match self {
            JobKind::Triage => Some(TRIAGE_SCHEMA),
            JobKind::RootCause => Some(ROOT_CAUSE_SCHEMA),
            JobKind::Environment => Some(ENVIRONMENT_SCHEMA),
            JobKind::GuessPaths => Some(GUESS_SCHEMA),
            JobKind::Reproduction | JobKind::Fix => None,
        }
    }

    /// The schema of one job of this kind: [`JobKind::schema`], but for
    /// the root cause job with `test_path`, the file the run's own
    /// reproduction test adds, [`root_cause_schema`], which excludes that
    /// path from the citations (ADR-128).
    pub fn schema_for(self, test_path: Option<&str>) -> Option<Cow<'static, str>> {
        match (self, test_path) {
            (JobKind::RootCause, Some(_)) => Some(Cow::Owned(root_cause_schema(test_path))),
            _ => self.schema().map(Cow::Borrowed),
        }
    }

    /// The environment the job adds to [`fixed_environment`] by its kind:
    /// [`ONE_MODEL_ENVIRONMENT`] for the probe, whose record names one model
    /// (ADR-115, D6), none for the other jobs, which set it only under
    /// `ClaudeCodeConfig::one_model`.
    pub fn environment(self) -> &'static [(&'static str, &'static str)] {
        match self {
            JobKind::GuessPaths => &ONE_MODEL_ENVIRONMENT,
            JobKind::Triage
            | JobKind::Reproduction
            | JobKind::RootCause
            | JobKind::Fix
            | JobKind::Environment => &[],
        }
    }
}

/// The tool sets, passed as both `--tools` and `--allowedTools`. Bash is
/// in both of the debugging and environment jobs' sets: Glob and Grep are
/// not in the Linux default set, and search goes through Bash's `find` and
/// `grep`. No web tool, no agent tool, no skill tool (ADR-053, D1, D4 and
/// D5). The probe job reads its request file and nothing else it needs,
/// so it gets `Read` alone: no command, so no process of its own in the
/// pod (ADR-115, D1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tools {
    /// `Bash,Read`: triage, root cause and the environment job.
    Read,
    /// `Bash,Read,Edit,Write`: the reproduction and the fix.
    Write,
    /// `Read`: the probe job, which reads its request file in an empty
    /// workspace (ADR-115, D1).
    ReadOnly,
}

impl Tools {
    /// The comma-separated list.
    pub fn as_str(self) -> &'static str {
        match self {
            Tools::Read => "Bash,Read",
            Tools::Write => "Bash,Read,Edit,Write",
            Tools::ReadOnly => "Read",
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
    /// The text appended to Claude Code's system prompt, in argv with
    /// `--append-system-prompt`.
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
    /// A system text over [`MAX_TASK_BYTES`]: it is one argv string too.
    SystemTooLong {
        /// The job.
        job: JobKind,
        /// Its length in bytes.
        length: usize,
    },
    /// A system text that starts with `-`, which would parse as an option.
    SystemStartsWithDash {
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
            PlaybookProblem::SystemTooLong { job, length } => write!(
                f,
                "the {} playbook's system text is {length} bytes, over {MAX_TASK_BYTES}",
                job.as_str()
            ),
            PlaybookProblem::SystemStartsWithDash { job } => write!(
                f,
                "the {} playbook's system text starts with '-' and would parse as an option",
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

    /// The playbook of `job`; `None` for [`JobKind::Environment`] and
    /// [`JobKind::GuessPaths`], whose playbooks are the builder's and the
    /// guesser's own (`BuilderConfig::playbook`, `GuesserConfig::playbook`).
    pub fn get(&self, job: JobKind) -> Option<&Playbook> {
        match job {
            JobKind::Triage => Some(&self.triage),
            JobKind::Reproduction => Some(&self.reproduction),
            JobKind::RootCause => Some(&self.root_cause),
            JobKind::Fix => Some(&self.fix),
            JobKind::Environment | JobKind::GuessPaths => None,
        }
    }

    /// The four playbooks in job order.
    pub fn iter(&self) -> impl Iterator<Item = &Playbook> + '_ {
        self.into_iter()
    }
}

impl<'p> IntoIterator for &'p Playbooks {
    type Item = &'p Playbook;
    type IntoIter = std::array::IntoIter<&'p Playbook, 4>;

    /// The four playbooks in job order.
    fn into_iter(self) -> Self::IntoIter {
        [
            &self.triage,
            &self.reproduction,
            &self.root_cause,
            &self.fix,
        ]
        .into_iter()
    }
}

/// The rules of one job's playbook: id and version of
/// `[A-Za-z0-9._-]{1,64}`, since they name the playbook in the redaction
/// marker `[playbook <id> <version>]`; system text and task neither blank
/// nor holding a NUL, a redaction marker (`[playbook ` or `[credential]`)
/// or fewer bytes than their own marker, so that redaction never makes a
/// line longer; the task and the system text, each one argv string, at
/// most [`MAX_TASK_BYTES`] and not starting with `-`. A text that starts
/// with a space and then `-`, or with a dash that is not ASCII (U+2010,
/// U+2212), is text, not an option, and passes.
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
    if playbook.system.len() > MAX_TASK_BYTES {
        return Err(PlaybookProblem::SystemTooLong {
            job,
            length: playbook.system.len(),
        });
    }
    if playbook.system.starts_with('-') {
        return Err(PlaybookProblem::SystemStartsWithDash { job });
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

/// The version a playbook is named by (ADR-078): `sha256-` and the first
/// 16 lower-case hex digits of the SHA-256 of its system text, a NUL and
/// its task, so a block, a build log or a log line says which texts ran
/// without holding a byte of them. The NUL keeps a split of one text from
/// moving bytes unseen. Not the whole digest: the marker holds the
/// version, and every text must be at least as long as its marker
/// ([`check_playbook`]). The playbook files of the CLI (ADR-099) and the
/// benchmark's playbook directory are named by this one function.
pub fn playbook_version(system: &str, task: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(system.as_bytes());
    hash.update(&[0]);
    hash.update(task.as_bytes());
    let digest = hash.finish();
    let mut version = String::from("sha256-");
    for byte in &digest[..8] {
        version.push_str(&format!("{byte:02x}"));
    }
    version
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
    /// A workload name bash cannot carry: readonly in bash, a variable
    /// bash computes or ignores assignments to ([`BASH_READONLY`],
    /// [`BASH_DYNAMIC`]), or `POSIXLY_CORRECT`, which turns the agent's
    /// shell into POSIX mode.
    ShellSpecial {
        /// The name.
        name: String,
    },
    /// The workload variables cost more than [`MAX_WORKLOAD_BYTES`] in an
    /// exec's environment.
    WorkloadTooLarge {
        /// Their cost in bytes, [`workload_entry_cost`] summed.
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
    /// An entry at or beneath one of the kernel's file systems.
    Kernel {
        /// The file system, one of [`KERNEL_MOUNTS`].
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
            PathProblem::Kernel { mount } => {
                write!(
                    f,
                    "lies at or beneath {mount}, a kernel file system whose links reach \
                     the workload's files"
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
            EnvironmentProblem::ShellSpecial { name } => write!(
                f,
                "base environment name {name:?} is one bash cannot carry as a workload variable"
            ),
            EnvironmentProblem::WorkloadTooLarge { bytes } => write!(
                f,
                "the workload variables take {bytes} bytes of an exec's environment, more \
                 than the {MAX_WORKLOAD_BYTES} left to them"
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

/// The variables bash 5.2 makes readonly ("Bash Variables" of the bash
/// manual; `node:22` has 5.2.15): exporting one fails and prints an error
/// before every command of the agent's shell.
pub const BASH_READONLY: [&str; 6] = [
    "BASHOPTS",
    "BASH_VERSINFO",
    "EUID",
    "PPID",
    "SHELLOPTS",
    "UID",
];

/// The variables bash computes, resets or ignores assignments to (the
/// same section; `_` and `PIPESTATUS` bash sets after every command), and
/// arrays bash does not export: a value set for one never comes back as
/// it was. Taken from bash 5.2.15, plus 5.3's `BASH_MONOSECONDS`.
pub const BASH_DYNAMIC: [&str; 23] = [
    "BASHPID",
    "BASH_ALIASES",
    "BASH_ARGC",
    "BASH_ARGV",
    "BASH_CMDS",
    "BASH_COMMAND",
    "BASH_LINENO",
    "BASH_MONOSECONDS",
    "BASH_SOURCE",
    "BASH_SUBSHELL",
    "DIRSTACK",
    "EPOCHREALTIME",
    "EPOCHSECONDS",
    "FUNCNAME",
    "GROUPS",
    "HISTCMD",
    "LINENO",
    "PIPESTATUS",
    "RANDOM",
    "SECONDS",
    "SHLVL",
    "SRANDOM",
    "_",
];

/// Turns bash into POSIX mode, where a failing special builtin ends the
/// shell before the agent's command runs.
pub const POSIX_MODE_NAME: &str = "POSIXLY_CORRECT";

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
/// a missing `PATH`; a `PATH` that breaks the `PATH` rule
/// ([`check_path`]); as a workload variable, a name of [`BASH_READONLY`]
/// or [`BASH_DYNAMIC`] or `POSIXLY_CORRECT`; and workload variables that
/// cost more than [`MAX_WORKLOAD_BYTES`] together. Every other name, the runtime families of part 1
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
    let mut workload_bytes = 0;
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
            || OWNED_ENVIRONMENT_PREFIXES
                .iter()
                .any(|p| name.to_ascii_uppercase().starts_with(p))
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
            if BASH_READONLY.contains(&name.as_str())
                || BASH_DYNAMIC.contains(&name.as_str())
                || name == POSIX_MODE_NAME
            {
                return Err(EnvironmentProblem::ShellSpecial { name: name.clone() });
            }
            // The line as the file holds it: no rendering may make the
            // token from a value and its quoting.
            if redactor.contains_token(workload_line(name, value).as_bytes()) {
                return Err(EnvironmentProblem::HoldsToken { name: name.clone() });
            }
            workload_bytes += workload_entry_cost(name, value);
            workload.push((name.clone(), value.clone()));
        }
    }
    if workload_bytes > MAX_WORKLOAD_BYTES {
        return Err(EnvironmentProblem::WorkloadTooLarge {
            bytes: workload_bytes,
        });
    }
    let path = path.ok_or(EnvironmentProblem::MissingPath)?;
    Ok(SplitEnvironment { path, workload })
}

/// The `PATH` rule (ADR-053, D5): split at `:`, every entry non-empty and
/// absolute, with no empty, `.` or `..` component (so no `//` and no
/// trailing `/`), and at or beneath none of [`WRITABLE_MOUNTS`] and
/// [`KERNEL_MOUNTS`], compared by whole components (`/workspacefoo`
/// passes). An empty or relative entry resolves against claude's working
/// directory, `/workspace`, which is repository content; an entry under a
/// writable mount would let a file the agent's commands wrote be started
/// by claude itself, for example as its `git`, and so would one under
/// `/proc`, whose links lead there (`/proc/self/cwd`). The rule reads the
/// text only: an entry that is a symlink in the image into a writable
/// location passes it (ADR-053, D5). The error is the first entry's index
/// and why.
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
        let beneath = |mount: &str| {
            let parts: Vec<&str> = mount.trim_start_matches('/').split('/').collect();
            components.len() >= parts.len() && components[..parts.len()] == parts[..]
        };
        if let Some(mount) = WRITABLE_MOUNTS.into_iter().find(|m| beneath(m)) {
            return Err((index, PathProblem::Writable { mount }));
        }
        if let Some(mount) = KERNEL_MOUNTS.into_iter().find(|m| beneath(m)) {
            return Err((index, PathProblem::Kernel { mount }));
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

/// The prefixes of Claude Code's and Anthropic's own variables in ASCII
/// upper case: no base environment name may begin with one, in any ASCII
/// case. [`split_base_environment`] refuses by this list itself, so the
/// format's copy that `boneli-replica-toml` keeps is compared with the
/// list the adapter enforces (ADR-098, D4).
pub const OWNED_ENVIRONMENT_PREFIXES: [&str; 2] = ["ANTHROPIC_", "CLAUDE_"];

/// Every name a base environment entry of the agent's pod may not have, in
/// ASCII upper case, sorted and each once: the names the adapter sets on
/// the claude exec (`HOME` and `TMPDIR` among them) and the token's, the
/// proxy variables, [`BASH_READONLY`], [`BASH_DYNAMIC`] and
/// [`POSIX_MODE_NAME`]. Besides them, every name that begins with one of
/// [`OWNED_ENVIRONMENT_PREFIXES`] is the adapter's. `PATH` is not in the
/// list: it passes under the `PATH` rule ([`check_path`]).
///
/// [`split_base_environment`] refuses each of them in a provided pod's
/// base environment (`Pods::Provided`), the bash names in their exact case
/// and the rest in any ASCII case; `boneli-replica-toml` keeps its own
/// copy for the `[agent] environment` table and refuses them there in any
/// ASCII case, since it cannot depend on this crate (ADR-098, D4).
pub fn owned_environment_names() -> Vec<String> {
    let mut names: BTreeSet<String> = owned_names()
        .into_iter()
        .chain(PROXY_NAMES.iter().map(|n| (*n).to_owned()))
        .map(|n| n.to_ascii_uppercase())
        .collect();
    names.extend(
        BASH_READONLY
            .iter()
            .chain(BASH_DYNAMIC.iter())
            .chain([POSIX_MODE_NAME].iter())
            .map(|n| (*n).to_owned()),
    );
    names.into_iter().collect()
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
        // D5: configuration and HOME on the sealed layer, read-only;
        // temporary files on the pod's /tmp tmpfs.
        ("HOME", HOME_DIR),
        ("CLAUDE_CONFIG_DIR", CONFIG_DIR),
        ("CLAUDE_CODE_TMPDIR", "/tmp"),
        ("TMPDIR", "/tmp"),
        ("CLAUDE_CODE_DISABLE_AUTO_MEMORY", "1"),
        ("CLAUDE_CODE_DISABLE_BACKGROUND_TASKS", "1"),
        ("CLAUDE_CODE_DISABLE_FILE_CHECKPOINTING", "1"),
        // D5: no memory file of the repository is loaded on its own, no
        // workflow runs, no git status snapshot enters the context.
        ("CLAUDE_CODE_DISABLE_CLAUDE_MDS", "1"),
        ("CLAUDE_CODE_DISABLE_WORKFLOWS", "1"),
        ("CLAUDE_CODE_DISABLE_GIT_INSTRUCTIONS", "1"),
        // D5 (B10): no attachments claude adds on its own between turns,
        // above all the file-change note, which put the lines of a file the
        // model wrote or edited, as the workload left them, into a
        // system-role message of every later request.
        ("CLAUDE_CODE_DISABLE_ATTACHMENTS", "1"),
        // D5 (B4): every command starts in the project directory and claude
        // puts the shell back there after it, without a word; otherwise a
        // changed directory, whose name the workload can choose, went into
        // a system-role message of every later request.
        ("CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR", "1"),
        // D5: no compaction, automatic, reactive or manual. After its
        // summary claude reads the five files of the session read or wrote
        // last again and puts their current text, as the workload left it,
        // into a user message outside any tool result. A session at the
        // context window ends as a failed job instead.
        ("DISABLE_COMPACT", "1"),
        // D3: no CLAUDE_CODE_SUBPROCESS_ENV_SCRUB. The pinned build refuses
        // to start with it unless bubblewrap is installed, and bubblewrap
        // would need the namespaces the sandbox refuses (T5).
        // D5: the workload variables reach the Bash commands through the
        // constant this names, which sources the workload file in each
        // command's own shell, never claude's; bash, so zsh's start files
        // never run.
        ("CLAUDE_ENV_FILE", ENV_INDIRECTION_PATH),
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

/// The part of an invocation every job shares: the configuration, checked
/// once by [`FixedInvocation::new`] whichever way the pods come
/// (`crate::Pods`).
#[derive(Clone, Debug)]
pub(crate) struct FixedInvocation {
    shim_path: String,
    claude_path: String,
    proxy_port: u16,
    model: String,
    one_model: bool,
    max_turns: u32,
    budget: String,
    access: Access,
}

/// What the commands of one job are built from: the fixed part and the
/// environment part of its pod, the container the writers and claude run
/// in, `PATH` and the workload file ([`FixedInvocation::for_pod`]).
#[derive(Clone, Debug)]
pub(crate) struct Invocation {
    fixed: FixedInvocation,
    container: ContainerName,
    /// `PATH` of the claude exec, under the `PATH` rule.
    path: String,
    /// [`WORKLOAD_ENV_PATH`]'s content, rendered once.
    workload_file: String,
}

/// The two switches that keep claude on the model it was started with, for
/// a job whose answer must come from that model alone: the probe's
/// (ADR-115, D6) and those of a benchmark round
/// (`ClaudeCodeConfig::one_model`; ADR-119, D8). After a refusal claude
/// 2.1.332 can go on under another model unless
/// `CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK` is set, and it may switch models
/// when one is not available unless `CLAUDE_CODE_NO_MODEL_FALLBACK` is. The
/// pinned binary reads both through its truthy rule, which takes `1` (review
/// run 1 of #360 part 2, by a string search of the pinned build).
pub const ONE_MODEL_ENVIRONMENT: [(&str, &str); 2] = [
    ("CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK", "1"),
    ("CLAUDE_CODE_NO_MODEL_FALLBACK", "1"),
];

/// The values [`FixedInvocation::new`] checks.
#[derive(Clone, Debug)]
pub(crate) struct FixedConfig<'a> {
    /// The shim in the pod, `boneli_sandbox_linux::SHIM_PATH` from #32: an
    /// adapter cannot depend on another adapter.
    pub(crate) shim_path: &'a str,
    /// The claude binary in its sealed layer.
    pub(crate) claude_path: &'a str,
    /// The shim's loopback forwarder port.
    pub(crate) proxy_port: u16,
    /// The model alias or name, `--model`.
    pub(crate) model: &'a str,
    /// Whether to set [`ONE_MODEL_ENVIRONMENT`].
    pub(crate) one_model: bool,
    /// `--max-turns`.
    pub(crate) max_turns: u32,
    /// The per-job cap in micro-USD, `--max-budget-usd`.
    pub(crate) budget_micro_usd: u64,
    /// The credential.
    pub(crate) access: &'a Access,
}

/// The values [`Invocation::new`] checks: the fixed part and one pod's
/// environment part together.
#[cfg(test)]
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
    /// Whether to set [`ONE_MODEL_ENVIRONMENT`].
    pub(crate) one_model: bool,
    /// `--max-turns`.
    pub(crate) max_turns: u32,
    /// The per-job cap in micro-USD, `--max-budget-usd`.
    pub(crate) budget_micro_usd: u64,
    /// The credential.
    pub(crate) access: &'a Access,
    /// The image's and the operator's environment,
    /// [`split_base_environment`].
    pub(crate) base_environment: &'a [(String, String)],
    /// The redaction rule of `access` and the playbooks, whose token check
    /// the environment split uses.
    pub(crate) redactor: &'a Redactor,
}

/// Whether `model` is a `--model` value the adapter takes: 1 to
/// [`MAX_MODEL_BYTES`] bytes of printable ASCII without space, not
/// starting with `-`. Public so a composition root refuses a configured
/// model at load (ADR-106, D2).
pub fn valid_model(model: &str) -> bool {
    !model.is_empty()
        && model.len() <= MAX_MODEL_BYTES
        && !model.starts_with('-')
        && model.bytes().all(|b| b.is_ascii_graphic())
}

impl FixedInvocation {
    /// The fixed part of `config`, or the first rule it breaks.
    pub(crate) fn new(config: FixedConfig<'_>) -> Result<FixedInvocation, InvocationProblem> {
        if config.proxy_port < MIN_PROXY_PORT {
            return Err(InvocationProblem::ProxyPort {
                port: config.proxy_port,
            });
        }
        let model = config.model;
        if !valid_model(model) {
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
        Ok(FixedInvocation {
            shim_path: config.shim_path.to_owned(),
            claude_path: config.claude_path.to_owned(),
            proxy_port: config.proxy_port,
            model: model.to_owned(),
            one_model: config.one_model,
            max_turns: config.max_turns,
            budget,
            access: config.access.clone(),
        })
    }

    /// The invocation of one pod: its first container, which holds the
    /// workspace, and its base environment under
    /// [`split_base_environment`], or the first rule the environment
    /// breaks. Under `Pods::Own` it runs once, at construction; under
    /// `Pods::Provided` once per job, on the environment the provider
    /// gave with the pod.
    pub(crate) fn for_pod(
        &self,
        container: ContainerName,
        base_environment: &[(String, String)],
        redactor: &Redactor,
    ) -> Result<Invocation, EnvironmentProblem> {
        let split = split_base_environment(base_environment, redactor)?;
        Ok(Invocation {
            fixed: self.clone(),
            container,
            workload_file: workload_env_file(&split.workload),
            path: split.path,
        })
    }
}

impl Invocation {
    /// The invocation of `config`, the fixed part and the environment part
    /// together, or the first rule it breaks.
    #[cfg(test)]
    pub(crate) fn new(config: InvocationConfig<'_>) -> Result<Invocation, InvocationProblem> {
        FixedInvocation::new(FixedConfig {
            shim_path: config.shim_path,
            claude_path: config.claude_path,
            proxy_port: config.proxy_port,
            model: config.model,
            one_model: config.one_model,
            max_turns: config.max_turns,
            budget_micro_usd: config.budget_micro_usd,
            access: config.access,
        })?
        .for_pod(config.container, config.base_environment, config.redactor)
        .map_err(InvocationProblem::Environment)
    }

    /// The claude exec of `job` with `playbook` under the shim:
    /// `<shim> --relay-output --forward egress=<port> -- <claude> -p <task>
    /// --append-system-prompt <system> <flags>`.
    ///
    /// `--relay-output` makes claude's standard output and error sockets
    /// the shim relays to the runner: no command claude runs can reopen
    /// them, and a write on standard output by any process but claude
    /// fails the exec with 125 (ADR-062, D1 and D2).
    ///
    /// The task follows `-p` at once and the system text follows it:
    /// `--tools` and `--allowedTools` take a variadic list, which would
    /// swallow a prompt placed after them, so they come last. Its
    /// environment is `PATH`, the credential and the adapter's own names,
    /// nothing else of the base environment (ADR-053, D5).
    ///
    /// `test_path` is the file the run's own reproduction test adds, which
    /// the root cause job's schema excludes ([`JobKind::schema_for`]).
    pub(crate) fn claude_command(
        &self,
        job: JobKind,
        playbook: &Playbook,
        test_path: Option<&str>,
    ) -> Command {
        let tools = job.tools().as_str();
        let mut args: Vec<String> = [
            // ADR-062 D1: the stream the result comes on is the shim's.
            "--relay-output",
            "--forward",
            &format!("{EGRESS_BROKER}={}", self.fixed.proxy_port),
            "--",
            &self.fixed.claude_path,
            "-p",
            &playbook.task,
            // D2: the system text in argv, memory only; never a file.
            "--append-system-prompt",
            &playbook.system,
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
            // D5: CLAUDE.md, skills, installed plugins, hooks, MCP servers,
            // commands, agents, output styles and workflows off in one flag;
            // the scripted session of T5 ran the same with and without it.
            "--safe-mode",
            "--model",
            &self.fixed.model,
            "--max-turns",
            &self.fixed.max_turns.to_string(),
            "--max-budget-usd",
            &self.fixed.budget,
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        if let Some(schema) = job.schema_for(test_path) {
            args.push("--json-schema".to_owned());
            args.push(schema.into_owned());
        }
        for flag in ["--tools", "--allowedTools"] {
            args.push(flag.to_owned());
            args.push(tools.to_owned());
        }
        let mut environment = vec![(ALLOWED_NAME.to_owned(), self.path.clone())];
        environment.extend(access_environment(&self.fixed.access));
        environment.extend(fixed_environment(self.fixed.proxy_port));
        let switches: &[(&str, &str)] = if self.fixed.one_model {
            &ONE_MODEL_ENVIRONMENT
        } else {
            job.environment()
        };
        environment.extend(
            switches
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
        );
        Command {
            container: self.container.clone(),
            program: self.fixed.shim_path.clone(),
            args,
            environment,
        }
    }

    /// The writers of a job's two files, in order: the request and the
    /// workload variables. Everything else claude reads is on the sealed
    /// layer or in argv (ADR-053, D2 and D5).
    pub(crate) fn setup_commands(&self, request_json: &str) -> Vec<Command> {
        let files = [
            (REQUEST_PATH, request_json),
            (WORKLOAD_ENV_PATH, self.workload_file.as_str()),
        ];
        files
            .into_iter()
            .enumerate()
            .flat_map(|(index, (path, text))| self.writer_commands(index == 0, path, text))
            .collect()
    }

    /// One writer per chunk of `text`: the first creates `path` (and, for
    /// the job's `first` file, `/tmp/boneli`), refusing anything already
    /// there; the others append. Its environment is [`WRITER_PATH`] and
    /// `C`: never the image's `PATH`, which could name a directory of the
    /// repository, and never the credential.
    pub(crate) fn writer_commands(&self, first: bool, path: &str, text: &str) -> Vec<Command> {
        chunks(text)
            .into_iter()
            .enumerate()
            .map(|(index, chunk)| {
                let script = match (index, first) {
                    (0, true) => WRITER_FIRST,
                    (0, false) => WRITER_CREATE,
                    _ => WRITER_APPEND,
                };
                let environment = vec![
                    ("PATH".to_owned(), WRITER_PATH.to_owned()),
                    ("C".to_owned(), chunk.to_owned()),
                ];
                Command {
                    container: self.container.clone(),
                    program: "/bin/sh".to_owned(),
                    args: vec![
                        "-c".to_owned(),
                        script.to_owned(),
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
    use crate::output::root_cause_schema;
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
            one_model: false,
            max_turns: 10,
            budget_micro_usd: 1_000_000,
            access,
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
    fn the_version_names_both_texts() {
        // Known answer: `printf 's\0t' | sha256sum`, the first 16 digits.
        assert_eq!(playbook_version("s", "t"), "sha256-12dce344856d5b2d");
        let a = playbook_version("s", "t");
        assert!(a.starts_with("sha256-") && a.len() == 7 + 16, "{a}");
        assert_ne!(a, playbook_version("s", "u"));
        assert_ne!(a, playbook_version("t", "s"));
        // The NUL between them: no split of one text moves bytes unseen.
        assert_ne!(playbook_version("ab", "c"), playbook_version("a", "bc"));
        // A name `check_playbook` takes.
        let mut named = playbook("v");
        named.version = a;
        assert_eq!(check_playbook(JobKind::Fix, &named), Ok(()));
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

    fn with_system(system: &str) -> Result<Playbooks, PlaybookProblem> {
        let mut fix = playbook("f");
        fix.system = system.to_owned();
        Playbooks::new(playbook("t"), playbook("r"), playbook("c"), fix)
    }

    #[test]
    fn system_text_bound_is_inclusive() {
        assert!(with_system(&"a".repeat(131_071)).is_ok());
        assert_eq!(
            with_system(&"a".repeat(131_072)),
            Err(PlaybookProblem::SystemTooLong {
                job: JobKind::Fix,
                length: 131_072
            })
        );
        // Bytes, not characters: a 3-byte character ending at byte
        // 131,071 passes, one ending at byte 131,072 does not.
        let mut at = "a".repeat(131_068);
        at.push('\u{20AC}');
        assert_eq!(at.len(), 131_071);
        assert!(with_system(&at).is_ok());
        let mut over = "a".repeat(131_069);
        over.push('\u{20AC}');
        assert_eq!(
            with_system(&over),
            Err(PlaybookProblem::SystemTooLong {
                job: JobKind::Fix,
                length: 131_072
            })
        );
        // Blank stays blank, whatever the bound.
        for blank in ["", "   "] {
            assert_eq!(
                with_system(blank),
                Err(PlaybookProblem::Blank {
                    job: JobKind::Fix,
                    field: PlaybookField::System
                })
            );
        }
        let text = PlaybookProblem::SystemTooLong {
            job: JobKind::Fix,
            length: 131_072,
        }
        .to_string();
        assert!(text.contains("system text is 131072 bytes"), "{text}");
    }

    #[test]
    fn system_text_starting_with_dash_is_refused() {
        for system in [
            "-",
            "--append-system-prompt more text here",
            "-p some placeholder text",
        ] {
            assert_eq!(
                with_system(system),
                Err(PlaybookProblem::SystemStartsWithDash { job: JobKind::Fix }),
                "{system}"
            );
        }
        // Not an ASCII dash, or a space first: text, not an option.
        for system in [
            "\u{2010}hyphen first, a placeholder system text",
            "\u{2212}minus first, a placeholder system text",
            " -p is text, not an option, a placeholder",
        ] {
            assert!(with_system(system).is_ok(), "{system}");
        }
    }

    #[test]
    fn claude_command_passes_the_system_text_after_the_task() {
        let access = Access::Subscription(random_token());
        let set = playbooks();
        let env = base();
        let invocation = Invocation::new(config(&access, &set, &env)).expect("invocation");
        for job in JobKind::ALL {
            let command = invocation.claude_command(job, set.get(job).expect("playbook"), None);
            let args: Vec<&str> = command.args.iter().map(String::as_str).collect();
            let playbook = set.get(job).expect("playbook");
            assert_eq!(
                args[5..9],
                [
                    "-p",
                    playbook.task.as_str(),
                    "--append-system-prompt",
                    playbook.system.as_str()
                ]
            );
            let tools = args.iter().position(|a| *a == "--tools").expect("--tools");
            assert!(8 < tools, "{job:?}");
            // The text is one argument, exactly once, and in no
            // environment value.
            assert_eq!(args.iter().filter(|a| **a == playbook.system).count(), 1);
            assert!(
                command
                    .environment
                    .iter()
                    .all(|(_, v)| !v.contains(&playbook.system))
            );
        }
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
        let command = invocation.claude_command(JobKind::Fix, set.fix(), None);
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
            "/procfs/bin",
            "/system/bin",
        ] {
            assert_eq!(check_path(good), Ok(()), "{good}");
            assert!(split(&[pair("PATH", good)]).is_ok(), "{good}");
        }
        let writable = |mount| PathProblem::Writable { mount };
        let kernel = |mount| PathProblem::Kernel { mount };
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
            // `/proc` links lead to the writable locations (review of
            // part 2): `/proc/self/cwd` is `/workspace`.
            ("/proc/self/cwd:/usr/bin", 0, kernel("/proc")),
            ("/usr/bin:/proc/self/root/tmp/x", 1, kernel("/proc")),
            ("/proc/1/root/workspace", 0, kernel("/proc")),
            ("/proc/self/root/dev/shm", 0, kernel("/proc")),
            ("/proc", 0, kernel("/proc")),
            ("/sys/fs/cgroup", 0, kernel("/sys")),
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

    #[test]
    fn bash_readonly_names_are_refused() {
        for name in BASH_READONLY {
            assert_eq!(
                split(&[pair("PATH", "/bin"), pair(name, "1")]),
                Err(EnvironmentProblem::ShellSpecial {
                    name: name.to_owned()
                }),
                "{name}"
            );
        }
        // Bash's names are case-sensitive: another case is a plain name.
        assert!(split(&[pair("PATH", "/bin"), pair("uid", "1")]).is_ok());
    }

    #[test]
    fn bash_dynamic_names_are_refused() {
        for name in BASH_DYNAMIC {
            assert_eq!(
                split(&[pair("PATH", "/bin"), pair(name, "1")]),
                Err(EnvironmentProblem::ShellSpecial {
                    name: name.to_owned()
                }),
                "{name}"
            );
        }
        // The two bash sets after every command.
        for name in ["_", "PIPESTATUS"] {
            assert_eq!(
                split(&[pair("PATH", "/bin"), pair(name, "x")]),
                Err(EnvironmentProblem::ShellSpecial {
                    name: name.to_owned()
                }),
                "{name}"
            );
        }
        // Bash variables whose values come back stay workload variables.
        for name in ["BASH_ENV", "BASH_VERSION", "OPTARG", "HOSTNAME", "IFS"] {
            assert!(
                split(&[pair("PATH", "/bin"), pair(name, "x")]).is_ok(),
                "{name}"
            );
        }
    }

    #[test]
    fn posix_mode_name_is_refused() {
        let refused = split(&[pair("POSIXLY_CORRECT", "1"), pair("PATH", "/bin")]);
        assert_eq!(
            refused,
            Err(EnvironmentProblem::ShellSpecial {
                name: "POSIXLY_CORRECT".to_owned()
            })
        );
        assert_eq!(
            refused.expect_err("refused").to_string(),
            "base environment name \"POSIXLY_CORRECT\" is one bash cannot carry as a workload \
             variable"
        );
    }

    #[test]
    fn workload_total_is_bounded() {
        // Entries that cost exactly MAX_WORKLOAD_BYTES together: 8 values
        // of `W<i>=` plus a value, its NUL and its pointer.
        let per = MAX_WORKLOAD_BYTES / 8;
        let at_bound: Vec<(String, String)> = (0..8)
            .map(|i| {
                let name = format!("W{i}");
                let value = "v".repeat(per - name.len() - 1 - 1 - 8);
                (name, value)
            })
            .collect();
        let cost: usize = at_bound
            .iter()
            .map(|(n, v)| workload_entry_cost(n, v))
            .sum();
        assert_eq!(cost, MAX_WORKLOAD_BYTES);
        let mut env = vec![pair("PATH", "/bin")];
        env.extend(at_bound.iter().cloned());
        assert!(split(&env).is_ok());
        // One byte more is refused, naming the total and never a value.
        env.push(pair("Z", ""));
        let refused = split(&env).expect_err("over the bound");
        assert_eq!(
            refused,
            EnvironmentProblem::WorkloadTooLarge {
                bytes: MAX_WORKLOAD_BYTES + workload_entry_cost("Z", "")
            }
        );
        assert!(!refused.to_string().contains("vvv"));
        // PATH is the claude process's and does not count.
        assert_eq!(workload_entry_cost("A", "b"), "A=b".len() + 1 + 8);
        assert_eq!(MAX_WORKLOAD_BYTES, 2_097_152 / 2);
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
    fn workload_file_sets_the_commands_home_first() {
        // An empty workload is the HOME line alone, and valid.
        assert_eq!(workload_env_file(&[]), "export HOME='/tmp/boneli/home'\n");
        assert_eq!(WORKLOAD_HEADER, format!("export HOME='{COMMANDS_HOME}'\n"));
        let access = Access::Subscription(random_token());
        let set = playbooks();
        let env = base();
        let invocation = Invocation::new(config(&access, &set, &env)).expect("invocation");
        let setup = invocation.setup_commands("{}");
        assert_eq!(
            written(&setup, WORKLOAD_ENV_PATH),
            "export HOME='/tmp/boneli/home'\n"
        );
        // With entries, the HOME line still comes first and once.
        let file = workload_env_file(&[pair("LANG", "C"), pair("NODE_ENV", "test")]);
        assert_eq!(
            file,
            "export HOME='/tmp/boneli/home'\nexport LANG='C'\nexport NODE_ENV='test'\n"
        );
        assert_eq!(file.matches("HOME=").count(), 1);
        // The commands' HOME is not claude's, which is on the layer, and
        // the first writer makes it.
        assert_ne!(COMMANDS_HOME, HOME_DIR);
        assert!(WRITER_FIRST.contains("mkdir /tmp/boneli /tmp/boneli/home;"));
        // HOME is owned: no workload entry can set it a second time.
        assert_eq!(
            split(&[pair("PATH", "/bin"), pair("HOME", "/workspace")]),
            Err(EnvironmentProblem::Owned {
                name: "HOME".to_owned()
            })
        );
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
        let setup = invocation.setup_commands("{}");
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
        let claude = invocation.claude_command(JobKind::Fix, set.fix(), None);
        let file = written(&invocation.setup_commands("{}"), WORKLOAD_ENV_PATH);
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
            let command = invocation.claude_command(job, set.get(job).expect("playbook"), None);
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
    fn claude_environment_names_the_layer() {
        let access = Access::Subscription(random_token());
        let set = playbooks();
        let env = base();
        let invocation = Invocation::new(config(&access, &set, &env)).expect("invocation");
        for job in JobKind::ALL {
            let command = invocation.claude_command(job, set.get(job).expect("playbook"), None);
            // Configuration, HOME and the env script: all on the sealed
            // layer, under the binary's own directory.
            for (name, path) in [
                ("CLAUDE_CONFIG_DIR", "/workspace/.boneli-claude-code/config"),
                ("HOME", "/workspace/.boneli-claude-code/home"),
                (
                    "CLAUDE_ENV_FILE",
                    "/workspace/.boneli-claude-code/workload-env.sh",
                ),
            ] {
                assert_eq!(variable(&command, name), Some(path), "{name}");
            }
            assert_eq!(variable(&command, "CLAUDE_CODE_SHELL"), Some("/bin/bash"));
            // No name of the claude exec points into /tmp/boneli, which
            // the pod's uid can write; temporary files go to /tmp.
            for (name, value) in &command.environment {
                assert!(!value.contains("/tmp/boneli"), "{name}={value}");
            }
        }
        // The indirection unsets the token, then names the workload file,
        // which stays on /tmp.
        assert!(ENV_INDIRECTION.contains(&format!(
            "\nunset {TOKEN_VARIABLE}\n. {WORKLOAD_ENV_PATH} || exit 125\n"
        )));
        assert!(WORKLOAD_ENV_PATH.starts_with("/tmp/boneli/"));
        // ADR-053 D5 states the inlined text's length: the header, the
        // unset line and the source line, 98 characters trimmed.
        assert_eq!(ENV_INDIRECTION.lines().count(), 3);
        assert_eq!(ENV_INDIRECTION.trim().len(), 98);
    }

    #[test]
    fn owned_environment_fits_the_reserve() {
        // Each entry as the kernel counts it: `NAME=value`, its NUL and an
        // 8-byte pointer, at the longest proxy port (ADR-053, D5).
        let cost = |entries: &[(String, String)]| -> usize {
            entries.iter().map(|(n, v)| workload_entry_cost(n, v)).sum()
        };
        let owned = cost(&fixed_environment(65_535));
        // `--safe-mode` sets CLAUDE_CODE_SAFE_MODE=1 in claude's own
        // environment, which its commands inherit.
        let with_safe_mode = owned + workload_entry_cost("CLAUDE_CODE_SAFE_MODE", "1");
        // 997 and 1,029 with CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1 (43 bytes),
        // which the pinned build does not start with (D3, T5);
        // CLAUDE_CODE_DISABLE_ATTACHMENTS=1 (D5, B10) is 42 and
        // CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR=1 (D5, B4) 51 and
        // DISABLE_COMPACT=1 (D5, compaction) 26.
        assert_eq!((owned, with_safe_mode), (980, 1_012));
        assert!(with_safe_mode < 2_048);
        // The two fallback switches of the probe job (ADR-115, D6) and of a
        // round's jobs (ADR-119, D8), 47 and 40.
        let switches: usize = ONE_MODEL_ENVIRONMENT
            .iter()
            .map(|(name, value)| workload_entry_cost(name, value))
            .sum();
        assert_eq!(JobKind::GuessPaths.environment(), ONE_MODEL_ENVIRONMENT);
        assert_eq!(with_safe_mode + switches, 1_099);
        assert!(with_safe_mode + switches < 2_048);
    }

    /// Both switches are on the claude exec of every job of a
    /// configuration that keeps its model, and on none of another's; the
    /// probe job has them in both, each once.
    #[test]
    fn one_model_sets_both_fallback_switches() {
        let access = Access::Subscription(random_token());
        let set = playbooks();
        let env = base();
        for one_model in [false, true] {
            let invocation = Invocation::new(InvocationConfig {
                one_model,
                ..config(&access, &set, &env)
            })
            .expect("invocation");
            for job in JobKind::ALL.into_iter().chain([JobKind::GuessPaths]) {
                let playbook = set.get(job).unwrap_or(&set.triage);
                let command = invocation.claude_command(job, playbook, None);
                for name in [
                    "CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK",
                    "CLAUDE_CODE_NO_MODEL_FALLBACK",
                ] {
                    let set: Vec<&str> = command
                        .environment
                        .iter()
                        .filter(|(n, _)| n == name)
                        .map(|(_, v)| v.as_str())
                        .collect();
                    let keeps = one_model || job == JobKind::GuessPaths;
                    let want: &[&str] = if keeps { &["1"] } else { &[] };
                    assert_eq!(set, want, "{job:?}: {name}");
                }
            }
        }
    }

    #[test]
    fn setup_writes_the_request_then_the_workload() {
        let access = Access::Subscription(random_token());
        let set = playbooks();
        let mut env = base();
        env.push(pair("NODE_ENV", "test"));
        let invocation = Invocation::new(config(&access, &set, &env)).expect("invocation");
        let setup = invocation.setup_commands("{\"r\":1}");
        let order: Vec<&str> = setup
            .iter()
            .map(|c| c.args.last().map(String::as_str).unwrap_or(""))
            .collect();
        assert_eq!(order, [REQUEST_PATH, WORKLOAD_ENV_PATH]);
        assert_eq!(
            order,
            ["/tmp/boneli/request.json", "/tmp/boneli/workload.env"]
        );
        assert_eq!(
            written(&setup, WORKLOAD_ENV_PATH),
            format!("{WORKLOAD_HEADER}export NODE_ENV='test'\n")
        );
        // No playbook text is written anywhere: it is in argv only.
        for job in JobKind::ALL {
            for command in &setup {
                let text = variable(command, "C").expect("C");
                assert!(
                    !text.contains(&set.get(job).expect("playbook").system),
                    "{job:?}"
                );
                assert!(
                    !text.contains(&set.get(job).expect("playbook").task),
                    "{job:?}"
                );
            }
        }
        // A workload file of several chunks follows the request whole.
        let mut env = base();
        env.extend(hostile_values());
        let invocation = Invocation::new(config(&access, &set, &env)).expect("invocation");
        let setup = invocation.setup_commands("{}");
        let first_workload = setup
            .iter()
            .position(|c| c.args.last().map(String::as_str) == Some(WORKLOAD_ENV_PATH))
            .expect("a workload writer");
        assert_eq!(first_workload, 1);
        let workload_writers = chunks(&workload_env_file(&hostile_values())).len();
        assert!(workload_writers >= 2, "{workload_writers}");
        assert_eq!(setup.len(), 1 + workload_writers);
        assert_eq!(
            read_workload_file(&written(&setup, WORKLOAD_ENV_PATH)),
            hostile_values()
        );
    }

    /// A private directory for one test, removed on drop.
    struct Private(std::path::PathBuf);

    impl Private {
        fn new(tag: &str) -> Private {
            use std::os::unix::fs::DirBuilderExt;
            static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("boneli-agent-{tag}-{}-{n}", std::process::id()));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .expect("a private directory");
            Private(path)
        }
    }

    impl Drop for Private {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Runs `writer` as the pod would, with `/tmp/boneli` moved to
    /// `<root>/boneli` (the scripts hold that path and nothing else
    /// variable but `$1` and `$C`): its exit code.
    fn run_writer(root: &std::path::Path, writer: &Command) -> i32 {
        let moved = format!("{}/boneli", root.display());
        let args: Vec<String> = writer
            .args
            .iter()
            .map(|a| a.replace("/tmp/boneli", &moved))
            .collect();
        let status = std::process::Command::new(&writer.program)
            .args(&args)
            .env_clear()
            .envs(writer.environment.iter().map(|(n, v)| (n, v)))
            .stderr(std::process::Stdio::null())
            .status()
            .expect("run /bin/sh");
        status.code().expect("an exit code")
    }

    fn mode(path: &std::path::Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::symlink_metadata(path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o7777
    }

    #[test]
    fn writers_refuse_planted_paths() {
        use std::fs;
        let access = Access::Subscription(random_token());
        let set = playbooks();
        let env = base();
        let invocation = Invocation::new(config(&access, &set, &env)).expect("invocation");
        let request = format!("{{\"x\":\"{}\"}}", "r".repeat(200_000));
        let setup = invocation.setup_commands(&request);
        let file_of = |c: &Command| c.args.last().cloned().expect("a path");

        // Nothing planted: every writer succeeds, the directories are
        // 0700, the files 0600, and each holds its text.
        let root = Private::new("writers");
        for writer in &setup {
            assert_eq!(run_writer(&root.0, writer), 0, "{}", file_of(writer));
        }
        let dir = root.0.join("boneli");
        let listed: BTreeSet<String> = fs::read_dir(&dir)
            .expect("list")
            .map(|e| e.expect("entry").file_name().into_string().expect("name"))
            .collect();
        assert_eq!(
            listed,
            ["home", "request.json", "workload.env"]
                .map(str::to_owned)
                .into()
        );
        for d in ["", "home"] {
            assert_eq!(mode(&dir.join(d)), 0o700, "{d}");
        }
        for (path, text) in [
            (REQUEST_PATH, request.clone()),
            (WORKLOAD_ENV_PATH, workload_env_file(&[])),
        ] {
            let on_disk = dir.join(path.trim_start_matches("/tmp/boneli/"));
            assert_eq!(mode(&on_disk), 0o600, "{path}");
            assert_eq!(fs::read_to_string(&on_disk).expect("read"), text, "{path}");
        }

        // A directory, or a symlink to one, already at /tmp/boneli: the
        // first writer fails and writes no file (its `mkdir` still makes
        // the later operand through the link).
        let root = Private::new("writers");
        fs::create_dir(root.0.join("boneli")).expect("plant");
        assert_ne!(run_writer(&root.0, &setup[0]), 0);
        assert!(!root.0.join("boneli/request.json").exists());
        let root = Private::new("writers");
        fs::create_dir(root.0.join("elsewhere")).expect("plant");
        std::os::unix::fs::symlink(root.0.join("elsewhere"), root.0.join("boneli")).expect("plant");
        assert_ne!(run_writer(&root.0, &setup[0]), 0);
        assert!(root.0.join("elsewhere/home").is_dir());
        assert!(!root.0.join("elsewhere/request.json").exists());

        // A file, a symlink to a regular file, a dangling symlink or a
        // directory at the workload file's path, planted after the first
        // writer: its writer fails and nothing changes. (A symlink to a
        // FIFO or a device would be opened: noclobber refuses only regular
        // files, and the order of the writers is what keeps such a plant
        // out, ADR-053, D2.)
        let workload = setup
            .iter()
            .position(|c| file_of(c) == WORKLOAD_ENV_PATH)
            .expect("the workload writer");
        for plant in ["file", "symlink", "dangling", "directory"] {
            let root = Private::new("writers");
            assert_eq!(run_writer(&root.0, &setup[0]), 0);
            let target = root.0.join("target");
            fs::write(&target, "PLANTED\n").expect("target");
            let at = root.0.join("boneli/workload.env");
            match plant {
                "file" => fs::write(&at, "PLANTED\n").expect("plant"),
                "symlink" => std::os::unix::fs::symlink(&target, &at).expect("plant"),
                "dangling" => {
                    std::os::unix::fs::symlink(root.0.join("absent"), &at).expect("plant");
                }
                _ => fs::create_dir(&at).expect("plant"),
            }
            assert_ne!(run_writer(&root.0, &setup[workload]), 0, "{plant}");
            assert_eq!(fs::read_to_string(&target).expect("target"), "PLANTED\n");
            assert!(!root.0.join("absent").exists(), "{plant}");
            if plant == "file" {
                assert_eq!(fs::read_to_string(&at).expect("read"), "PLANTED\n");
            }
        }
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
            let command = invocation.claude_command(job, set.get(job).expect("playbook"), None);
            assert_eq!(command.program, "/run/boneli/shim");
            // ADR-062 D1: the shim relays claude's output through sockets
            // of its own, so no command claude runs can reopen it.
            assert_eq!(
                command.args[..7],
                [
                    "--relay-output",
                    "--forward",
                    "egress=61000",
                    "--",
                    "/workspace/.boneli-claude-code/claude",
                    "-p",
                    set.get(job).expect("playbook").task.as_str()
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
                after(&command, "--append-system-prompt"),
                Some(set.get(job).expect("playbook").system.as_str())
            );
            assert!(
                !command
                    .args
                    .iter()
                    .any(|a| a.starts_with("--append-system-prompt-file"))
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
            // D3: the scrub is not set; claude does not start with it.
            assert_eq!(variable(&command, "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB"), None);
            assert_eq!(
                variable(&command, "PATH"),
                Some("/usr/local/bin:/usr/bin:/bin")
            );
        }
        assert_eq!(Tools::Read.as_str(), "Bash,Read");
        assert_eq!(Tools::Write.as_str(), "Bash,Read,Edit,Write");
        assert_eq!(Tools::ReadOnly.as_str(), "Read");
        assert_eq!(JobKind::GuessPaths.tools(), Tools::ReadOnly);
        assert_eq!(JobKind::GuessPaths.as_str(), "guess_paths");
        assert_eq!(JobKind::GuessPaths.schema(), Some(GUESS_SCHEMA));
        // Only the probe job keeps claude on its model (ADR-115, D6).
        let names = |kind: JobKind| -> Vec<&str> {
            kind.environment().iter().map(|(name, _)| *name).collect()
        };
        assert_eq!(
            names(JobKind::GuessPaths),
            [
                "CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK",
                "CLAUDE_CODE_NO_MODEL_FALLBACK"
            ]
        );
        for kind in JobKind::ALL.into_iter().chain([JobKind::Environment]) {
            assert!(kind.environment().is_empty(), "{kind:?}");
        }
    }

    /// The excluded path is the root cause job's alone (ADR-128): the
    /// other jobs' commands do not change with it, the fix job's
    /// included, which has a test too.
    #[test]
    fn only_the_root_cause_job_excludes_the_test() {
        let access = Access::Subscription(random_token());
        let set = playbooks();
        let env = base();
        let invocation = Invocation::new(config(&access, &set, &env)).expect("invocation");
        let test = "test/a \"b\".js";
        for job in JobKind::ALL
            .into_iter()
            .chain([JobKind::Environment, JobKind::GuessPaths])
        {
            let playbook = set.get(job).unwrap_or(set.fix());
            assert_eq!(job.schema_for(None).as_deref(), job.schema(), "{job:?}");
            let plain = invocation.claude_command(job, playbook, None);
            let with = invocation.claude_command(job, playbook, Some(test));
            if job == JobKind::RootCause {
                let schema = root_cause_schema(Some(test));
                assert_eq!(job.schema_for(Some(test)).as_deref(), Some(&*schema));
                assert_eq!(after(&with, "--json-schema"), Some(&*schema));
                let differ: Vec<&String> = with
                    .args
                    .iter()
                    .zip(&plain.args)
                    .filter_map(|(a, b)| (a != b).then_some(a))
                    .collect();
                assert_eq!(differ, [&schema]);
                assert_eq!(with.args.len(), plain.args.len());
                assert_eq!(with.environment, plain.environment);
            } else {
                assert_eq!(job.schema_for(Some(test)).as_deref(), job.schema());
                assert_eq!(with, plain, "{job:?}");
            }
        }
    }

    #[test]
    fn instruction_source_switches_are_all_set() {
        let access = Access::Subscription(random_token());
        let set = playbooks();
        let env = base();
        let invocation = Invocation::new(config(&access, &set, &env)).expect("invocation");
        for job in JobKind::ALL {
            let command = invocation.claude_command(job, set.get(job).expect("playbook"), None);
            assert_eq!(after(&command, "--setting-sources"), Some("user"));
            assert!(command.args.contains(&"--strict-mcp-config".to_owned()));
            assert!(
                command
                    .args
                    .contains(&"--disable-slash-commands".to_owned())
            );
            assert_eq!(
                command.args.iter().filter(|a| *a == "--safe-mode").count(),
                1
            );
            assert!(!command.args.iter().any(|a| a.starts_with("--mcp-config")));
            assert!(!command.args.iter().any(|a| a.starts_with("--settings")));
            assert!(!command.args.iter().any(|a| a.starts_with("--add-dir")));
            assert_eq!(
                variable(&command, "CLAUDE_CODE_DISABLE_CLAUDE_MDS"),
                Some("1")
            );
            for name in [
                "CLAUDE_CODE_DISABLE_AUTO_MEMORY",
                "CLAUDE_CODE_DISABLE_FILE_CHECKPOINTING",
                "CLAUDE_CODE_DISABLE_WORKFLOWS",
                "CLAUDE_CODE_DISABLE_GIT_INSTRUCTIONS",
                "CLAUDE_CODE_DISABLE_ATTACHMENTS",
                "CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR",
                "DISABLE_COMPACT",
            ] {
                assert_eq!(variable(&command, name), Some("1"), "{name}");
            }
            // The settings file is the layer's, under the configuration
            // directory Claude Code reads user settings from, and no
            // writer writes it.
            let tree = crate::layer::binary_tree(Vec::new());
            let dir = variable(&command, "CLAUDE_CONFIG_DIR").expect("dir");
            let settings = tree
                .iter()
                .find(|(p, _, _)| format!("/workspace/{p}") == format!("{dir}/settings.json"))
                .expect("the settings file on the layer");
            assert_eq!(
                settings.2,
                br#"{"crossSessionInbound":"refuse","pluginConfigs":{"cc-plugin-agents-md@builtin":{"options":{"instructionFiles":"claude-md"}}}}"#
            );
            for writer in invocation.setup_commands("{}") {
                assert!(!writer.args.iter().any(|a| a.contains("settings")));
                assert!(!writer.args.iter().any(|a| a.contains(dir)));
            }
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
        let setup = invocation.setup_commands(&request);
        assert_eq!(written(&setup, REQUEST_PATH), request);
        assert_eq!(setup.len(), 2 + 1);
        // The job's first writer makes the directory, every file's first
        // chunk creates its file, later chunks append.
        let scripts: Vec<&str> = setup.iter().map(|c| c.args[1].as_str()).collect();
        assert_eq!(scripts, [WRITER_FIRST, WRITER_APPEND, WRITER_CREATE]);
        for command in &setup {
            assert_eq!(command.program, "/bin/sh");
            assert_eq!(command.args[0], "-c");
            assert_eq!(command.args[2], "sh");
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
        for command in other.setup_commands("{}") {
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
            let claude = invocation.claude_command(job, set.get(job).expect("playbook"), None);
            let mut commands = invocation.setup_commands("{\"job\":1}");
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
        // the configuration, the job and the reproduction test's path only,
        // and the ticket reaches the pod in the request file, byte for byte.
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
            let mut commands = invocation.setup_commands(&request);
            assert_eq!(written(&commands, REQUEST_PATH), request);
            commands.push(invocation.claude_command(job, set.get(job).expect("playbook"), None));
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
