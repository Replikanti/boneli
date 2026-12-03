//! Boneli adapter: the `Agent` port on Claude Code (ADR-053,
//! `docs/adr/053-claude-code-as-the-agent-adapter.md`;
//! `docs/ARCHITECTURE.md`, "LLM access and egress").
//!
//! Each job gets one fresh pod of the `Sandbox` port and runs one
//! `claude -p --output-format stream-json` process in it, started by the
//! shim (ADR-050), which forwards a loopback port to the egress proxy. No
//! session is resumed, so a job sees only its request, and a fresh pod
//! leaves nothing for the next.
//!
//! [`ClaudeCodeAgent`] runs the jobs through the `Git`, `Sandbox` and
//! `Evidence` ports, built from a [`ClaudeCodeConfig`]; [`prepare_binary`]
//! checks the Claude Code binary against its [`Pin`] and seals it as the
//! layer every agent pod mounts. Under them: the credential and the
//! redaction rule ([`Access`], [`OauthToken`]), the commands a job runs
//! (argv, environment, the file writers), the stream-json reader, the cost
//! conversion ([`micro_usd`]), the output schemas and their validators,
//! and the request file.
//!
//! # Jobs
//!
//! | Method | Pod workspace | Tools (`--tools` = `--allowedTools`) | Output |
//! |---|---|---|---|
//! | `triage` | base | `Bash,Read` | `structured_output` per [`TRIAGE_SCHEMA`] |
//! | `write_reproduction` | base | `Bash,Read,Edit,Write` | `Git::diff(base, export)` |
//! | `analyze_root_cause` | base + test | `Bash,Read` | `structured_output` per [`ROOT_CAUSE_SCHEMA`]; every citation's commit is the base |
//! | `write_fix` | base + test | `Bash,Read,Edit,Write` | `Git::diff(base, export)`: the test unchanged plus the fix |
//!
//! A code-writing job whose export equals its starting tree fails, and so
//! does a fix that changes any path of the reproduction test.
//!
//! In each pod: the writers, then the environment's services, then the
//! claude exec, then the export of a code-writing job, then `destroy`.
//!
//! # The files a playbook is written against
//!
//! Everything a job reads lies on the pod's `/tmp` tmpfs, written before
//! any service starts and before claude starts, while no other process of
//! the pod's uid runs. The first writer makes `/tmp/boneli` and fails when
//! it exists; every file is created by its writer under noclobber; so each
//! file is mode 0600 in directories of mode 0700, the pod user's:
//!
//! - `/tmp/boneli/system.md`: the playbook's system text, appended to
//!   Claude Code's system prompt with `--append-system-prompt-file`;
//! - `/tmp/boneli/request.json`: the job's request, one JSON object; its
//!   members are listed in [`request_json`]'s module, the format tag is
//!   [`REQUEST_FORMAT`];
//! - `/tmp/boneli/config/settings.json`: the constant user settings file,
//!   [`USER_SETTINGS_JSON`];
//! - `/tmp/boneli/workload.env`: the workload variables, every entry of
//!   the image's and the operator's environment but `PATH`, one
//!   `export NAME='value'` line each ([`workload_env_file`]); Claude Code
//!   sources it before every Bash command (`CLAUDE_ENV_FILE`), so the
//!   commands the agent runs see them and the claude process does not
//!   (ADR-053, D5);
//! - `/tmp/boneli/home`: `HOME`; `/tmp/boneli/config`: `CLAUDE_CONFIG_DIR`.
//!
//! The playbook's task is the one prompt in argv. The ticket, which the
//! reporter controls, is only in `request.json`.
//!
//! # Output schemas
//!
//! Triage ([`TRIAGE_SCHEMA`]):
//!
//! ```json
//! {"verdict": "ready" | "needs_information", "questions": ["..."]}
//! ```
//!
//! `ready` has no questions, `needs_information` at least one; no question
//! is blank.
//!
//! Root cause ([`ROOT_CAUSE_SCHEMA`]):
//!
//! ```json
//! {"analysis": "...", "citations": [{"path": "src/a.rs", "line": 12, "quote": "..."}]}
//! ```
//!
//! A line is 1 to 4,294,967,295; the analysis, paths and quotes are not
//! blank. No other member is allowed in either. Claude Code checks the
//! schema in the pod; the adapter checks it again.
//!
//! # Instruction sources
//!
//! The playbook is the only instruction source. Instruction and
//! configuration files of any agent in the repository are data the agent
//! may read with its tools, never instructions or configuration it loads
//! on its own: `--setting-sources user`, `--strict-mcp-config` without an
//! MCP configuration, `--disable-slash-commands`,
//! `CLAUDE_CODE_DISABLE_CLAUDE_MDS=1` and the user settings file turn off
//! every loader (ADR-053, D5).
#![doc(test(attr(forbid(unsafe_code))))]

mod agent;
mod cost;
mod credential;
mod invocation;
mod layer;
mod output;
mod pin;
mod request;
mod stream;

pub use agent::{
    ClaudeCodeAgent, ClaudeCodeConfig, ConfigProblem, Environment, JobLimits, JobRecord,
};

pub use cost::{CostProblem, EXPONENT_CLAMP, MAX_COST_LEXEME_BYTES, micro_usd};
pub use credential::{
    Access, CREDENTIAL_MARKER, MAX_TOKEN_BYTES, MIN_TOKEN_BYTES, OauthToken, PlaybookHoldsToken,
    TOKEN_VARIABLE, TokenProblem,
};
pub use invocation::{
    BASH_DYNAMIC, BASH_READONLY, DEFAULT_PROXY_PORT, EnvironmentProblem, InvocationProblem,
    JobKind, KERNEL_MOUNTS, MAX_CHUNK_BYTES, MAX_ENTRY_BYTES, MAX_TASK_BYTES, MAX_WORKLOAD_BYTES,
    MIN_PROXY_PORT, PathProblem, Playbook, PlaybookField, PlaybookProblem, Playbooks, Tools,
    USER_SETTINGS_JSON, WORKLOAD_ENV_PATH, WRITABLE_MOUNTS, check_path, check_playbook,
    workload_entry_cost, workload_env_file,
};
pub use layer::{
    BINARY_DIR, BINARY_PATH, BINARY_PROGRAM, BinaryLayer, BinarySpec, PrepareError, prepare_binary,
    prepare_limits,
};
pub use output::{OutputProblem, ROOT_CAUSE_SCHEMA, TRIAGE_SCHEMA, root_cause, triage_verdict};
pub use pin::{Pin, PinProblem};
pub use request::{JobRequest, REQUEST_FORMAT, RequestProblem, request_json};
pub use stream::ModelUsage;
