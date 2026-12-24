//! Boneli adapter: the `Agent`, `EnvironmentAgent` and
//! `ContaminationAgent` ports on Claude Code (ADR-053,
//! `docs/adr/053-claude-code-as-the-agent-adapter.md`; ADR-072, D11;
//! ADR-115, D1; `docs/ARCHITECTURE.md`, "LLM access and egress").
//!
//! Each job gets one fresh pod of the `Sandbox` port and runs one
//! `claude -p --output-format stream-json` process in it, started by the
//! shim (ADR-050), which forwards a loopback port to the egress proxy. No
//! session is resumed, so a job sees only its request, and a fresh pod
//! leaves nothing for the next.
//!
//! [`ClaudeCodeAgent`] runs the jobs through the `Git`, `Sandbox` and
//! `Evidence` ports, built from a [`ClaudeCodeConfig`];
//! [`ClaudeCodeBuilder`] runs the environment job the same way, built from
//! a [`BuilderConfig`] with a playbook of its own; [`ClaudeCodeGuesser`]
//! runs the probe job on an empty workspace with no `Git` port, built
//! from a [`GuesserConfig`]; [`prepare_binary`]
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
//! | `analyze_root_cause` | base + test | `Bash,Read` | `structured_output` per [`root_cause_schema`]; every citation's commit is the base |
//! | `write_fix` | base + test | `Bash,Read,Edit,Write` | `Git::diff(base, export)`: the test unchanged plus the fix |
//! | `propose_environment` | the request's commit | `Bash,Read` | `structured_output` per [`ENVIRONMENT_SCHEMA`]: a configuration with its suite plans, or a question |
//! | `guess_paths` | empty | `Read` | `structured_output` per [`GUESS_SCHEMA`]: 1 to 5 entries of at most 4,095 bytes ([`guessed_paths`]), the cap on the paths they name judged in the domain (`boneli_domain::judge_guess`); `modelUsage` must hold the configured model and no other |
//!
//! A code-writing job whose export equals its starting tree fails, and so
//! does a fix that changes any path of the reproduction test.
//!
//! In each pod: the writers, then the environment's services, then the
//! claude exec, then the export of a code-writing job, then `destroy`.
//!
//! # The files a playbook is written against
//!
//! The playbook's task is the one prompt in argv, and its system text is
//! appended to Claude Code's system prompt with `--append-system-prompt`,
//! in argv too: neither is ever written to a file. The ticket, which the
//! reporter controls, is only in `request.json`.
//!
//! The job's data lies on the pod's `/tmp` tmpfs, written before any
//! service starts and before claude starts, while no other process of the
//! pod's uid runs. The first writer makes `/tmp/boneli` and fails when
//! anything exists there; every file is created by its writer under
//! noclobber; so each file is mode 0600 in directories of mode 0700, the
//! pod user's:
//!
//! - `/tmp/boneli/request.json`: the job's request, one JSON object; its
//!   members are listed in [`request_json`]'s module, the format tag is
//!   [`REQUEST_FORMAT`];
//! - `/tmp/boneli/workload.env`: the commands' `HOME`, then the workload
//!   variables, every entry of the image's and the operator's environment
//!   but `PATH`, one `export NAME='value'` line each
//!   ([`workload_env_file`]); the constant file `CLAUDE_ENV_FILE` names
//!   sources it before every Bash command, so the commands the agent runs
//!   see them and the claude process does not (ADR-053, D5);
//! - `/tmp/boneli/home`: the `HOME` of the agent's commands.
//!
//! Claude Code's own configuration is constant and read-only, on the
//! sealed layer under `/workspace/.boneli-claude-code` ([`binary_tree`]):
//! `config/` (`CLAUDE_CONFIG_DIR`, with [`USER_SETTINGS_JSON`] and an
//! empty `.claude.json`), `home/` (claude's `HOME`) and `workload-env.sh`
//! (`CLAUDE_ENV_FILE`, [`ENV_INDIRECTION`]). Nothing in the pod can write
//! them (ADR-053, D5).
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
//! Root cause ([`ROOT_CAUSE_SCHEMA`], with the test's path excluded by
//! [`root_cause_schema`]):
//!
//! ```json
//! {"analysis": "...", "citations": [{"path": "src/a.rs", "line": 12, "quote": "..."}]}
//! ```
//!
//! A line is 1 to 4,294,967,295; the analysis, paths and quotes are not
//! blank. No other member is allowed in either. Claude Code checks the
//! schema in the pod; the adapter checks it again.
//!
//! A citation names a file as it is at the base commit, never the run's
//! own reproduction test (`test_paths` in the request file), and there is
//! at least one. The schema says so in its descriptions, and Claude Code
//! hands an answer that cites the test, or nothing, back to the agent,
//! which costs a turn; after 5 refused answers the job fails. One that
//! still arrives is not refused by the adapter: the citation gate fails it
//! (ADR-128).
//!
//! # Instruction sources
//!
//! The playbook is the only instruction source. Instruction and
//! configuration files of any agent in the repository are data the agent
//! may read with its tools, never instructions or configuration it loads
//! on its own: `--setting-sources user`, `--strict-mcp-config` without an
//! MCP configuration, `--disable-slash-commands`, `--safe-mode`,
//! `CLAUDE_CODE_DISABLE_CLAUDE_MDS=1` and the user settings file turn off
//! every loader, and the user-level sources are the read-only layer's
//! constants (ADR-053, D5).
#![doc(test(attr(forbid(unsafe_code))))]

mod agent;
mod builder;
mod cost;
mod credential;
mod guesser;
mod invocation;
mod layer;
mod output;
mod pin;
mod pod_job;
mod request;
mod stream;

pub use agent::{
    ClaudeCodeAgent, ClaudeCodeConfig, ConfigProblem, Environment, JobLimits, JobRecord,
};

pub use builder::{BuilderConfig, ClaudeCodeBuilder};
pub use cost::{CostProblem, EXPONENT_CLAMP, MAX_COST_LEXEME_BYTES, micro_usd};
pub use credential::{
    Access, CREDENTIAL_MARKER, MAX_TOKEN_BYTES, MIN_TOKEN_BYTES, OauthToken, PlaybookHoldsToken,
    TOKEN_VARIABLE, TokenProblem,
};
pub use guesser::{ClaudeCodeGuesser, GuesserConfig};
pub use invocation::{
    BASH_DYNAMIC, BASH_READONLY, CLAUDE_JSON, COMMANDS_HOME, CONFIG_DIR, DEFAULT_PROXY_PORT,
    ENV_INDIRECTION, ENV_INDIRECTION_PATH, EnvironmentProblem, HOME_DIR, InvocationProblem,
    JobKind, KERNEL_MOUNTS, MAX_CHUNK_BYTES, MAX_ENTRY_BYTES, MAX_MODEL_BYTES, MAX_TASK_BYTES,
    MAX_WORKLOAD_BYTES, MIN_PROXY_PORT, ONE_MODEL_ENVIRONMENT, OWNED_ENVIRONMENT_PREFIXES,
    PathProblem, Playbook, PlaybookField, PlaybookProblem, Playbooks, REQUEST_PATH, Tools,
    USER_SETTINGS_JSON, WORKLOAD_ENV_PATH, WORKLOAD_HEADER, WRITABLE_MOUNTS, check_path,
    check_playbook, owned_environment_names, playbook_version, valid_model, workload_entry_cost,
    workload_env_file,
};
pub use layer::{
    BINARY_DIR, BINARY_PATH, BINARY_PROGRAM, BinaryLayer, BinarySpec, CLAUDE_JSON_PATH,
    ENV_INDIRECTION_FILE, HOME_ANCHOR_PATH, PrepareError, SETTINGS_PATH, binary_tree,
    prepare_binary, prepare_limits,
};
pub use output::{
    ENVIRONMENT_SCHEMA, GUESS_SCHEMA, MAX_GUESSED_PATH_CHARS, MAX_PROPOSAL_CONFIG_BYTES,
    MAX_QUESTION_BYTES, MAX_QUESTION_CHARS, NOT_BLANK_PATTERN, OutputProblem, ROOT_CAUSE_SCHEMA,
    TRIAGE_SCHEMA, environment_proposal, guessed_paths, root_cause, root_cause_schema,
    triage_verdict,
};
pub use pin::{
    DOWNLOAD_BASE, LINUX_ARM64, LINUX_ARM64_MUSL, LINUX_X64, LINUX_X64_MUSL, MANIFEST_SHA256, PINS,
    Pin, PinProblem, VERSION,
};
pub use pod_job::{JobPod, JobPods, Pods};
pub use request::{
    ENVIRONMENT_REQUEST_FORMAT, GUESS_REQUEST_FORMAT, JobRequest, MAX_FEEDBACK_DETAIL_BYTES,
    REQUEST_FORMAT, RequestProblem, environment_request_json, guess_request_json, request_json,
};
pub use stream::{ModelUsage, only_model};
