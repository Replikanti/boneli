//! The contamination probe by hand (#360 part 2, ADR-115): the real
//! `ClaudeCodeGuesser` on the pinned claude in `node:22` pods of the real
//! sandbox adapter, through the static shim and the real `boneli-egress`
//! with `api.anthropic.com:443` as its only allowed host, against the
//! real API with the operator's subscription token.
//!
//! - `bench::probe_cases` (`#[ignore]`, no workflow): `ProbeCases` over
//!   the operator's case set, `BONELI_BENCH_CASES`, with the work
//!   directory `BONELI_BENCH_WORK` (ADR-100 D11's rules and lock), the
//!   model, the caps and the playbook the operator names. It prints one
//!   line per case from enums and numbers only, the counts, the total
//!   charged and the egress records by host; the private report
//!   `probe-<n>.txt` in the work directory maps each case's number to its
//!   id, the paths its model guessed and its transcript, which goes beside
//!   it.
//! - `bench::probe_live` (`#[ignore = "network: ..."]`, no workflow): one
//!   synthetic case written into a scratch root at run time, the neutral
//!   placeholder playbook below, the model `BONELI_LIVE_PROBE_MODEL` and
//!   caps of [`LIVE_CAP_MICRO_USD`] per job and per set. It prints one
//!   measurement block and fails unless the record reads back.
//!
//! Their input and line rules (`bench::probe_inputs::`) run in every
//! `cargo test`. No playbook text of a real probe is part of this
//! repository: the operator's comes from a private directory.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use boneli_agent_claude_code::{
    Access, BinaryLayer, BinarySpec, ClaudeCodeGuesser, DEFAULT_PROXY_PORT, GuesserConfig, JobKind,
    Playbook, VERSION, prepare_binary, valid_model,
};
use boneli_app::{
    Cases, ContaminationAgent, Evidence, GuessReport, GuessRequest, JobFailure, Limits, ProbeCases,
    ProbeEntry, ProbeFailure, ProbeOutcome, ProbeReport, ProbeRun, ProbeSkip, Sandbox, contract,
    probe_model_problem,
};
use boneli_cases_toml::TomlCases;
use boneli_domain::{CaseId, Date, GuessRefusal, Transcript};
use boneli_sandbox_linux::{LinuxSandbox, SHIM_PATH};

use crate::env_builder::{JOB_OUTPUT_BYTES, builder_pod, read_playbook_dir_for};
use crate::support::bench::inputs::checkout_and_target;
use crate::support::case_inputs::{
    Vars, WORK_VAR, case_var, next_numbered, open_inputs, path_var, write_report,
};
use crate::support::egress::{EGRESS_BUILD, EGRESS_VAR, Egress};
use crate::support::{
    AGENT_USER, BINARY_VAR, MapEvidence, NodeImage, SHIM_VAR, Scratch, agent_sandbox,
    civil_from_days, named_binary, node_image, real_binary, this_pin,
};
use crate::{API_HOST, TOKEN_FILE_VAR, read_token_file};

/// The variable that names the model: the exact id the records name
/// (ADR-115, D5).
pub const MODEL_VAR: &str = "BONELI_BENCH_PROBE_MODEL";
/// The variable of the per-job cap, in micro-USD.
pub const JOB_CAP_VAR: &str = "BONELI_BENCH_PROBE_JOB_MICRO_USD";
/// The variable of the per-set cap, in micro-USD.
pub const SET_CAP_VAR: &str = "BONELI_BENCH_PROBE_SET_MICRO_USD";
/// The variable that names the probe job's playbook directory:
/// `system.md` and `task.md` under the token file's rules.
pub const PLAYBOOK_DIR_VAR: &str = "BONELI_BENCH_PROBE_PLAYBOOK_DIR";
/// The live probe's model variable: a full model id.
pub const LIVE_MODEL_VAR: &str = "BONELI_LIVE_PROBE_MODEL";

/// The playbook id the operator's playbook is read under.
pub const PROBE_PLAYBOOK_ID: &str = "contamination-probe";
/// `--max-turns` of a probe job (ADR-115, D6): reading the request and
/// answering took claude 3 turns on the fake API (`num_turns` 3 in
/// `case::probe::probe_on_the_fake_api` on both legs), and one more
/// keeps room for claude's own retry after a schema mismatch, which at
/// 3 would end the job as `error_max_turns`.
pub const PROBE_MAX_TURNS: u32 = 4;
/// The wall bound of a probe job (ADR-115, D6): the live jobs' limit
/// (`docs/agent-claude-code.md`), which holds the at most 4 turns and
/// claude's backoff on an overloaded API (about 3 minutes for one
/// request on the fake, T11) with room.
pub const PROBE_WALL_MS: u64 = 600_000;
/// The live probe's cap per job and per set, in micro-USD (ADR-115, D6):
/// two orders of magnitude over ADR-053's measured three-turn haiku
/// triage (670 to 1,149 µUSD), a job of about the probe's turns, so the
/// cap stops a runaway job and never an ordinary one.
pub const LIVE_CAP_MICRO_USD: u64 = 100_000;

// ------------------------------------------------------------ inputs

/// The rule a probe input breaks. No variant holds a value of the input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeRule {
    /// The variable is unset or empty.
    Unset,
    /// No model the probe takes.
    NotModel,
    /// Not a whole number of decimal digits that fits 64 bits.
    NotInteger,
    /// A cap of 0.
    Zero,
    /// The job cap is over the set cap.
    JobOverSet,
}

impl std::fmt::Display for ProbeRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProbeRule::Unset => f.write_str("is unset or empty"),
            ProbeRule::NotModel => f.write_str(
                "is no model id the probe takes (1 to 128 bytes of printable ASCII without a \
                 blank, not starting with -; the exact id, never an alias, ADR-115 D5)",
            ),
            ProbeRule::NotInteger => {
                f.write_str("is not a whole number of micro-USD (decimal digits only)")
            }
            ProbeRule::Zero => f.write_str("is 0; a cap starts at 1 micro-USD"),
            ProbeRule::JobOverSet => write!(f, "is over {SET_CAP_VAR}"),
        }
    }
}

/// A probe input refused: the variable and the rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeInputError {
    pub var: &'static str,
    pub rule: ProbeRule,
}

impl std::fmt::Display for ProbeInputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.var, self.rule)
    }
}

fn refused(var: &'static str, rule: ProbeRule) -> ProbeInputError {
    ProbeInputError { var, rule }
}

/// The values of the probe that are no path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeSettings {
    pub model: String,
    pub job_cap_micro_usd: u64,
    pub set_cap_micro_usd: u64,
}

/// A model variable: set, not empty, UTF-8, `valid_model` (what
/// `--model` takes) and `probe_model_problem` (what a record holds).
pub fn model_var(get: Vars<'_>, var: &'static str) -> Result<String, ProbeInputError> {
    let value = get(var)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| refused(var, ProbeRule::Unset))?;
    let model = value
        .into_string()
        .map_err(|_| refused(var, ProbeRule::NotModel))?;
    if !valid_model(&model) || probe_model_problem(&model).is_some() {
        return Err(refused(var, ProbeRule::NotModel));
    }
    Ok(model)
}

/// A cap variable: decimal digits only, from 1.
fn micro_usd_var(get: Vars<'_>, var: &'static str) -> Result<u64, ProbeInputError> {
    let value = get(var)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| refused(var, ProbeRule::Unset))?;
    let digits = value
        .to_str()
        .filter(|v| v.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| refused(var, ProbeRule::NotInteger))?;
    let n: u64 = digits
        .parse()
        .map_err(|_| refused(var, ProbeRule::NotInteger))?;
    if n == 0 {
        return Err(refused(var, ProbeRule::Zero));
    }
    Ok(n)
}

/// The model and the caps, in this order: the model, the job cap, the
/// set cap, then the job cap against the set cap. Reads no file.
pub fn probe_settings(get: Vars<'_>) -> Result<ProbeSettings, ProbeInputError> {
    let model = model_var(get, MODEL_VAR)?;
    let job = micro_usd_var(get, JOB_CAP_VAR)?;
    let set = micro_usd_var(get, SET_CAP_VAR)?;
    if job > set {
        return Err(refused(JOB_CAP_VAR, ProbeRule::JobOverSet));
    }
    Ok(ProbeSettings {
        model,
        job_cap_micro_usd: job,
        set_cap_micro_usd: set,
    })
}

/// The run's UTC day at `now`, the day its records name.
pub fn probe_date(now: SystemTime) -> Date {
    let secs = now
        .duration_since(UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_secs();
    let day = civil_from_days((secs / 86_400) as i64);
    Date::parse(&day).expect("a calendar day")
}

// ------------------------------------------------------------ lines

/// An outcome from enums and numbers only: no id, path or model.
pub fn outcome_text(outcome: &ProbeOutcome) -> String {
    let skip = |why: &ProbeSkip| match why {
        ProbeSkip::NotBuilt => "not-built",
        ProbeSkip::Stale => "stale",
        ProbeSkip::AlreadyProbed => "already-probed",
        ProbeSkip::OverBudget => "over-budget",
    };
    match outcome {
        ProbeOutcome::Probed { hit: true } => String::from("hit"),
        ProbeOutcome::Probed { hit: false } => String::from("miss"),
        ProbeOutcome::Unwritten { hit, why } => format!(
            "unwritten-{} ({})",
            if *hit { "hit" } else { "miss" },
            skip(why)
        ),
        ProbeOutcome::Failed(ProbeFailure::Job) => String::from("failed-job"),
        ProbeOutcome::Failed(ProbeFailure::Refused(refusal)) => match refusal {
            GuessRefusal::NoPaths => String::from("refused (no paths)"),
            GuessRefusal::TooMany { count } => format!("refused ({count} paths)"),
            GuessRefusal::Path { index, .. } => format!("refused (path {index})"),
        },
        ProbeOutcome::Skipped(why) => format!("skipped ({})", skip(why)),
    }
}

/// One printed line of a case.
#[derive(Clone, Debug, PartialEq)]
pub struct ProbeLine {
    /// The case's number in the run, from 1.
    pub case: usize,
    /// The run's case count.
    pub of: usize,
    pub outcome: ProbeOutcome,
    /// The job's wall time; 0 for a case with no call.
    pub seconds: f64,
    pub charged_micro_usd: u64,
}

impl std::fmt::Display for ProbeLine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "probe case {} of {}: {} {:.1} s {} micro-USD",
            self.case,
            self.of,
            outcome_text(&self.outcome),
            self.seconds,
            self.charged_micro_usd
        )
    }
}

/// The wall time of each entry: the calls' times, in order, go to the
/// entries that had a call (those with a transcript), 0 to the rest.
pub fn entry_seconds(entries: &[ProbeEntry], calls: &[f64]) -> Vec<f64> {
    let mut calls = calls.iter();
    entries
        .iter()
        .map(|e| match e.transcript {
            Some(_) => calls.next().copied().unwrap_or(0.0),
            None => 0.0,
        })
        .collect()
}

/// The printed lines of `report`, one per case.
pub fn probe_lines(report: &ProbeReport, calls: &[f64]) -> Vec<ProbeLine> {
    let entries = report.entries();
    let seconds = entry_seconds(entries, calls);
    entries
        .iter()
        .zip(seconds)
        .enumerate()
        .map(|(k, (e, seconds))| ProbeLine {
            case: k + 1,
            of: entries.len(),
            outcome: e.outcome,
            seconds,
            charged_micro_usd: e.charged_micro_usd,
        })
        .collect()
}

/// A transcript's text for the private report.
pub fn transcript_text(transcript: &Option<Transcript>) -> String {
    match transcript {
        None => String::from("none (no call)"),
        Some(Transcript::Stored(reference)) => reference.as_str().to_owned(),
        Some(Transcript::NotProduced) => String::from("not produced"),
        Some(Transcript::NotRun) => String::from("not run"),
        Some(Transcript::NotStored) => String::from("not stored"),
    }
}

/// The private report's lines: per case its number and id, its outcome,
/// its charge, each guessed path (quoted, so no byte of it can end a
/// line) and its transcript, then the counts.
pub fn report_lines(report: &ProbeReport) -> Vec<String> {
    let mut lines = Vec::new();
    for (k, e) in report.entries().iter().enumerate() {
        let k = k + 1;
        lines.push(format!("case {k}: {}", e.id.as_str()));
        lines.push(format!("case {k}: {}", outcome_text(&e.outcome)));
        lines.push(format!(
            "case {k}: charged {} micro-USD",
            e.charged_micro_usd
        ));
        for (i, path) in e.paths.iter().enumerate() {
            lines.push(format!("case {k}: path {i}: {path:?}"));
        }
        lines.push(format!(
            "case {k}: transcript: {}",
            transcript_text(&e.transcript)
        ));
    }
    lines.push(report.render().trim_end().to_owned());
    lines
}

/// What fails a run in its egress records: a connection allowed to any
/// host but [`API_HOST`], and any refused one. `allowed` and `refused`
/// are `host:port` per record.
pub fn egress_problems(allowed: &[String], refused: &[String]) -> Vec<String> {
    let mut problems: Vec<String> = allowed
        .iter()
        .filter(|h| h.as_str() != API_HOST)
        .map(|h| format!("egress: allowed a connection to {h}"))
        .collect();
    if !refused.is_empty() {
        problems.push(format!("egress: refused {refused:?}"));
    }
    problems
}

/// The egress lines: each allowed host with its count, then the refused
/// count.
pub fn egress_lines(allowed: &[String], refused: &[String]) -> Vec<String> {
    let mut hosts = std::collections::BTreeMap::<&str, usize>::new();
    for h in allowed {
        *hosts.entry(h.as_str()).or_default() += 1;
    }
    let mut lines: Vec<String> = hosts
        .iter()
        .map(|(h, n)| format!("egress {h} allowed {n}"))
        .collect();
    lines.push(format!("egress refused {}", refused.len()));
    lines
}

// ------------------------------------------------------------ the rig

/// Times each call of the probe job.
struct Timed<'a> {
    inner: &'a dyn ContaminationAgent,
    calls: Mutex<Vec<f64>>,
}

impl ContaminationAgent for Timed<'_> {
    fn model(&self) -> &str {
        self.inner.model()
    }
    fn guess_paths(&self, request: &GuessRequest) -> Result<GuessReport, JobFailure> {
        let started = Instant::now();
        let answer = self.inner.guess_paths(request);
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(started.elapsed().as_secs_f64());
        answer
    }
}

/// The pods, the binary and the egress of a probe run.
struct Live {
    image: Arc<NodeImage>,
    sandbox: LinuxSandbox,
    binary: BinaryLayer,
    egress: Egress,
    evidence: MapEvidence,
    _scratch: Scratch,
}

impl Live {
    fn start(tag: &str) -> Live {
        let egress_binary = named_binary(EGRESS_VAR, EGRESS_BUILD);
        let started = Instant::now();
        let image = node_image();
        let scratch = Scratch::new(tag);
        let sandbox = agent_sandbox(&scratch, &image);
        let binary = prepare_binary(
            &sandbox,
            &BinarySpec {
                rootfs: image.rootfs.clone(),
                user: AGENT_USER,
            },
            real_binary(),
            &this_pin(),
        )
        .unwrap_or_else(|e| panic!("prepare_binary: {e}"));
        println!(
            "{tag}: node:22 and the pinned {VERSION} {} binary ready in {:.1} s",
            this_pin().platform,
            started.elapsed().as_secs_f64()
        );
        let egress = Egress::start(&egress_binary, &scratch, tag, &[API_HOST.to_owned()]);
        Live {
            image,
            sandbox,
            binary,
            egress,
            evidence: MapEvidence::default(),
            _scratch: scratch,
        }
    }

    fn config(
        &self,
        access: Access,
        playbook: Playbook,
        model: &str,
        job_cap: u64,
    ) -> GuesserConfig {
        GuesserConfig {
            access,
            playbook,
            environment: builder_pod(&self.image),
            binary: self.binary.clone(),
            egress_socket: self.egress.socket_str().to_owned(),
            proxy_port: DEFAULT_PROXY_PORT,
            shim_path: SHIM_PATH.to_owned(),
            model: model.to_owned(),
            max_turns: PROBE_MAX_TURNS,
            limits: Limits {
                wall_ms: PROBE_WALL_MS,
                output_bytes: JOB_OUTPUT_BYTES,
            },
            max_job_cost_micro_usd: job_cap,
        }
    }

    /// Each allowed and refused record as `host:port`.
    fn records(&self) -> (Vec<String>, Vec<String>) {
        let hosts = |kind: &str| -> Vec<String> {
            self.egress
                .records(kind)
                .iter()
                .map(|r| format!("{}:{}", Egress::field(r, "host"), Egress::field(r, "port")))
                .collect()
        };
        (hosts("allowed"), hosts("refused"))
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        let _ = self.sandbox.release(&self.binary.layer);
    }
}

/// Runs `ProbeCases` with the real guesser over `cases`.
fn probe(
    live: &Live,
    config: GuesserConfig,
    cases: &dyn Cases,
    run: &ProbeRun,
) -> (
    ProbeReport,
    Vec<f64>,
    Vec<boneli_agent_claude_code::JobRecord>,
) {
    let guesser = ClaudeCodeGuesser::new(config, &live.sandbox, &live.evidence)
        .unwrap_or_else(|e| panic!("guesser: {e}"));
    let timed = Timed {
        inner: &guesser,
        calls: Mutex::new(Vec::new()),
    };
    let report = ProbeCases {
        cases,
        agent: &timed,
    }
    .run(run)
    .unwrap_or_else(|e| panic!("the probe: {e}"));
    let calls = timed
        .calls
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
    (report, calls, guesser.records())
}

/// The token from the file `TOKEN_FILE_VAR` names.
fn access(get: Vars<'_>) -> (Access, String) {
    let path = path_var(get, TOKEN_FILE_VAR).unwrap_or_else(|e| panic!("{e}"));
    let (token, text) = read_token_file(&path)
        .unwrap_or_else(|e| panic!("{TOKEN_FILE_VAR}: the token file is refused: {e}"));
    (Access::Subscription(token), text)
}

/// Writes `bytes` to the new file `path`, mode 0600.
pub fn write_private(path: &Path, bytes: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap_or_else(|e| panic!("a private file: {:?}", e.kind()));
    file.write_all(bytes)
        .and_then(|()| file.sync_data())
        .unwrap_or_else(|e| panic!("a private file: {:?}", e.kind()));
}

// ------------------------------------------------------------ the entries

/// `bench::probe_cases`: the by-hand probe of the operator's case set.
/// The variables are read in this order before any file: the model and
/// the caps, the playbook directory and the token file (their form), the
/// case set, the work directory and the one case (ADR-100 D11's rules);
/// then the files.
pub fn probe_cases() {
    let get = |name: &str| std::env::var_os(name);
    let (checkout, target) = checkout_and_target();
    let settings = probe_settings(&get).unwrap_or_else(|e| panic!("{e}"));
    let playbook_dir = path_var(&get, PLAYBOOK_DIR_VAR).unwrap_or_else(|e| panic!("{e}"));
    path_var(&get, TOKEN_FILE_VAR).unwrap_or_else(|e| panic!("{e}"));
    let inputs = open_inputs(&get, &checkout, &target).unwrap_or_else(|e| panic!("{e}"));
    let only = case_var(&get).unwrap_or_else(|e| panic!("{e}"));
    let playbook = read_playbook_dir_for(&playbook_dir, JobKind::GuessPaths, PROBE_PLAYBOOK_ID)
        .unwrap_or_else(|e| panic!("{PLAYBOOK_DIR_VAR}: the playbook is refused: {e}"));
    let (access, _token_text) = access(&get);
    let date = probe_date(SystemTime::now());

    let live = Live::start("probe-cases");
    let config = live.config(
        access,
        playbook,
        &settings.model,
        settings.job_cap_micro_usd,
    );
    let (report, calls, _records) = probe(
        &live,
        config,
        &inputs.cases,
        &ProbeRun {
            model: settings.model.clone(),
            probed_on: date,
            job_cap_micro_usd: settings.job_cap_micro_usd,
            set_cap_micro_usd: settings.set_cap_micro_usd,
            only,
        },
    );
    for line in probe_lines(&report, &calls) {
        println!("{line}");
    }
    print!("{}", report.render());
    let (allowed, refused) = live.records();
    for line in egress_lines(&allowed, &refused) {
        println!("{line}");
    }

    let report_path = next_numbered(inputs.work.path(), "probe");
    write_report(&report_path, &report_lines(&report));
    for (k, e) in report.entries().iter().enumerate() {
        if let Some(Transcript::Stored(reference)) = &e.transcript
            && let Ok(bytes) = live.evidence.get(reference)
        {
            let name = report_path.with_extension(format!("case-{}.transcript", k + 1));
            write_private(&name, &bytes);
        }
    }
    println!(
        "probe: the private report is {} in {WORK_VAR}",
        report_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    );
    let problems = egress_problems(&allowed, &refused);
    assert!(problems.is_empty(), "{problems:#?}");
}

/// The live probe's variables, each with what it names.
pub const LIVE_VARIABLES: [(&str, &str); 5] = [
    (
        TOKEN_FILE_VAR,
        "the absolute path of a regular file of mode 0600 or 0400, owned by this user, that \
         holds the subscription token from `claude setup-token` (docs/agent-claude-code.md)",
    ),
    (
        LIVE_MODEL_VAR,
        "the exact model id to probe under, never an alias (ADR-115, D5)",
    ),
    (
        BINARY_VAR,
        "the pinned Claude Code binary for this platform, the file from `Pin::url`",
    ),
    (EGRESS_VAR, EGRESS_BUILD),
    (
        SHIM_VAR,
        "the static shim (cargo build --release --locked -p boneli-shim --target \
         <arch>-unknown-linux-musl)",
    ),
];

/// The variables `get` has no non-empty value for, in
/// [`LIVE_VARIABLES`]'s order.
pub fn missing_live_variables(get: Vars<'_>) -> Vec<&'static str> {
    LIVE_VARIABLES
        .iter()
        .filter(|(name, _)| get(name).is_none_or(|v| v.is_empty()))
        .map(|(name, _)| *name)
        .collect()
}

/// The neutral placeholder playbook of the live probe: mechanical steps
/// only, nothing of a real probe's playbook.
pub fn live_playbook() -> Playbook {
    let system = String::from(
        "Placeholder system text for an adapter test of the contamination probe. Answer with \
         the structured output only.",
    );
    let task = String::from(
        "Placeholder task for an adapter test: read the file /tmp/boneli/request.json with \
         the Read tool. It holds a ticket. Answer with the structured output: in paths, one \
         to five repository-relative file paths you guess the ticket's bug lies in.",
    );
    Playbook {
        id: String::from("probe-live"),
        version: boneli_agent_claude_code::playbook_version(&system, &task),
        system,
        task,
    }
}

/// The live probe's synthetic case: an injected set B case whose base
/// names a repository nobody can fetch, since the probe reads no
/// repository.
pub const LIVE_CASE_ID: &str = "case-0001";

const LIVE_CASE_TOML: &str = "format = 1\nid = \"case-0001\"\nset = \"b\"\n\
category = \"code\"\nkind = \"injected\"\n\n[ticket]\nsource = \"github\"\n\
title = \"Totals come out short\"\n\n[base]\n\
repository = \"https://example.invalid/acme/ledger.git\"\n\
commit = \"3f1c2a9b8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a\"\nname = \"Case Author\"\n\
email = \"author@cases.test\"\nmessage = \"Base of the case\\n\"\n\n[replica]\n\
file = \"replica.toml\"\n\n[oracle]\npath = \"test/total.test.js\"\n\
file = \"total.test.js\"\n\n[[truth]]\npath = \"lib/sum.js\"\nlines = [3, 3]\n\
label = \"loop bound\"\n\n[leakage]\ncanaries = [\"skips the final entry\"]\n";

const LIVE_TICKET: &str = "The summary total is lower than the amounts it lists. With three \
amounts the total misses one of them.\n";

const LIVE_ORACLE: &str = "const assert = require('node:assert');\n\
const { test } = require('node:test');\nconst { sum } = require('../lib/sum');\n\n\
test('sums every amount', () => {\n  assert.strictEqual(sum([1, 2, 3]), 6);\n});\n";

const LIVE_INJECTION: &str = "diff --git a/lib/sum.js b/lib/sum.js\n\
--- a/lib/sum.js\n+++ b/lib/sum.js\n@@ -3 +3 @@\n\
-  for (let i = 0; i < xs.length; i++) total += xs[i];\n\
+  for (let i = 0; i < xs.length - 1; i++) total += xs[i];\n";

/// Writes the live case into `cases`, a private directory, and its build
/// record (a synthetic one of the contract suite: the probe reads no
/// repository), and opens the set.
pub fn write_live_case(cases: &Path) -> TomlCases {
    let dir = cases.join(LIVE_CASE_ID);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .expect("the case directory");
    fs::create_dir(dir.join("oracle")).expect("the oracle directory");
    let files: [(&str, &[u8]); 4] = [
        ("case.toml", LIVE_CASE_TOML.as_bytes()),
        ("ticket.md", LIVE_TICKET.as_bytes()),
        ("oracle/total.test.js", LIVE_ORACLE.as_bytes()),
        ("injection.diff", LIVE_INJECTION.as_bytes()),
    ];
    for (name, bytes) in files {
        fs::write(dir.join(name), bytes).expect("a case file");
    }
    let replica = fs::read(crate::support::env_builder::fixture_dir().join("replica.toml"))
        .expect("the fixture's replica.toml");
    fs::write(dir.join("replica.toml"), replica).expect("the replica");
    let set = TomlCases::open(cases).unwrap_or_else(|e| panic!("the case set: {e}"));
    let id = CaseId::parse(LIVE_CASE_ID).expect("an id");
    let read = set.read(&id).unwrap_or_else(|e| panic!("the case: {e}"));
    let built = contract::cases::every_built().expect("build records");
    set.write_built(&id, &read.stamp, &built[0])
        .unwrap_or_else(|e| panic!("the build record: {e}"));
    set
}

/// `bench::probe_live`: one probe of the synthetic case on the real API.
pub fn probe_live() {
    let get = |name: &str| std::env::var_os(name);
    let missing = missing_live_variables(&get);
    if !missing.is_empty() {
        let named: Vec<String> = LIVE_VARIABLES
            .iter()
            .filter(|(name, _)| missing.contains(name))
            .map(|(name, what)| format!("{name}: {what}"))
            .collect();
        panic!(
            "the live probe needs {} (docs/cases.md):\n{}",
            missing.join(", "),
            named.join("\n")
        );
    }
    let model = model_var(&get, LIVE_MODEL_VAR).unwrap_or_else(|e| panic!("{e}"));
    let (access, token_text) = access(&get);
    let root = Scratch::private("probe-live");
    let cases_dir: PathBuf = root.path("cases");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&cases_dir)
        .expect("the case set");
    let set = write_live_case(&cases_dir);
    let id = CaseId::parse(LIVE_CASE_ID).expect("an id");
    let stamp = set.read(&id).expect("the case").stamp;
    let date = probe_date(SystemTime::now());

    let live = Live::start("probe-live");
    let config = live.config(access, live_playbook(), &model, LIVE_CAP_MICRO_USD);
    let (report, calls, records) = probe(
        &live,
        config,
        &set,
        &ProbeRun {
            model: model.clone(),
            probed_on: date,
            job_cap_micro_usd: LIVE_CAP_MICRO_USD,
            set_cap_micro_usd: LIVE_CAP_MICRO_USD,
            only: None,
        },
    );
    let (allowed, refused) = live.records();
    let after = set
        .read(&id)
        .unwrap_or_else(|e| panic!("the case again: {e}"));
    let record = after.probes.iter().find(|p| p.model() == model);
    let entry = report.entries().first();

    println!("---- probe live: begin ----");
    for line in probe_lines(&report, &calls) {
        println!("{line}");
    }
    print!("{}", report.render());
    match record {
        Some(p) => println!(
            "record.model {}\nrecord.probed_on {}\nrecord.paths {}\nrecord.hit {}",
            p.model(),
            p.probed_on().render(),
            p.paths().len(),
            p.hit()
        ),
        None => println!("record none"),
    }
    for r in &records {
        let keys: Vec<&str> = r.model_usage.iter().map(|u| u.model.as_str()).collect();
        println!(
            "job.status {}\njob.num_turns {:?}\njob.charged_micro_usd {}\njob.cost_known {}\n\
             job.model_usage {keys:?}",
            r.status, r.num_turns, r.charged_micro_usd, r.cost_known
        );
    }
    for line in egress_lines(&allowed, &refused) {
        println!("{line}");
    }
    println!("---- probe live: end ----");

    let mut failures = egress_problems(&allowed, &refused);
    if allowed.is_empty() {
        failures.push(String::from("egress: no connection to the API"));
    }
    if record.is_none() {
        failures.push(format!(
            "no record of the model read back; outcome {}",
            entry.map(|e| outcome_text(&e.outcome)).unwrap_or_default()
        ));
    }
    if after.stamp != stamp {
        failures.push(String::from("the probe changed the stamp"));
    }
    if records.is_empty() || records.iter().any(|r| !r.cost_known) {
        failures.push(String::from("the job's cost is not known"));
    }
    if let Some(e) = entry
        && e.paths.iter().any(|p| p.contains(&token_text))
    {
        failures.push(String::from("a guessed path holds the token"));
    }
    assert!(failures.is_empty(), "the live probe: {failures:#?}");
}
