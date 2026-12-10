//! The adapter: [`ClaudeCodeAgent`], the `Agent` port on Claude Code
//! (ADR-053, D1).
//!
//! Each job runs in a fresh `Agent` pod, in this order: the workspace from
//! the `Git` port (the base, or the base with the reproduction test
//! applied), `create`, the writers of the two files, the services, the
//! claude exec under the shim, the export (code-writing jobs), `destroy`
//! (always; its error joins the detail), the scans for the token, the
//! transcript into the `Evidence` port, and the result. Every failure after
//! claude ran names the transcript's reference and charges the job's
//! cost: the reported one when the transcript is whole and the exec
//! exited, the per-job cap otherwise (ADR-053, D8).
//!
//! The port's [`Transcript`] says the same to the run log (ADR-069, D6):
//! `Stored` with the reference on every success and on every failure after
//! the transcript was stored, `NotStored` when claude's exec failed in the
//! sandbox or the transcript's `put` failed, and `NotRun` on a failure
//! before the claude exec.

use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};

use boneli_app::{
    Agent, Broker, BrokerName, CheckoutId, Command, ContainerSpec, Evidence, ExecResult,
    ExitStatus, FixRequest, Git, JobFailure, LayerRef, Limits, Phase, PodLimits, Refusals, RepoUrl,
    ReproductionRequest, RootCauseReport, RootCauseRequest, Sandbox, SandboxError, SandboxId,
    SandboxSpec, TriageReport, TriageRequest, WorkspaceBytes, Written,
};
use boneli_domain::{CommitSha, EvidenceRef, Ticket, Transcript};
use boneli_workspace::{DEFAULT_MAX_NODES, Workspace};

use crate::credential::{Access, PlaybookHoldsToken, Redactor};
use crate::invocation::{
    EGRESS_BROKER, Invocation, InvocationConfig, InvocationProblem, JobKind, Playbooks,
};
use crate::layer::{BinaryLayer, TreeRule};
use crate::output::{root_cause, triage_verdict};
use crate::request::{JobRequest, request_json};
use crate::stream::{ModelUsage, ResultMessage, judge, line_limits, read_transcript};

/// The pod a job runs in, besides the workspace, the binary layer and the
/// egress broker, which the adapter adds. #13 chooses the limits, #32
/// fills it in from the environment definition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Environment {
    /// The containers; the first holds the workspace, and the writers and
    /// claude run in it.
    pub containers: Vec<ContainerSpec>,
    /// The environment's own sealed layers (dependencies), mounted
    /// read-only; the binary's layer is added to them.
    pub dependencies: Vec<LayerRef>,
    /// The services, started as given before the writers; the adapter
    /// adds nothing to their environments, the token included.
    pub services: Vec<Command>,
    /// The pod's limits.
    pub limits: PodLimits,
    /// The user every process runs as.
    pub user: u32,
    /// The image's environment and the operator's definition: `PATH` goes
    /// to the claude process under the `PATH` rule, every other entry is
    /// a workload variable (ADR-053, D5).
    pub base_environment: Vec<(String, String)>,
}

/// The limits of the claude exec of each job (#13 chooses them); the
/// writers run under the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobLimits {
    /// `triage`.
    pub triage: Limits,
    /// `write_reproduction`.
    pub reproduction: Limits,
    /// `analyze_root_cause`.
    pub root_cause: Limits,
    /// `write_fix`.
    pub fix: Limits,
}

impl JobLimits {
    /// The limits of `job`.
    pub fn get(&self, job: JobKind) -> Limits {
        match job {
            JobKind::Triage => self.triage,
            JobKind::Reproduction => self.reproduction,
            JobKind::RootCause => self.root_cause,
            JobKind::Fix => self.fix,
        }
    }
}

/// Everything the adapter is built from. No defaults: the values are #13's
/// and #32's.
#[derive(Clone, Debug)]
pub struct ClaudeCodeConfig {
    /// The repository every job works on: the requests carry none, so the
    /// adapter is built per run from the run's `DebugRequest.repo`.
    pub repo: RepoUrl,
    /// The credential.
    pub access: Access,
    /// One playbook per job.
    pub playbooks: Playbooks,
    /// The pod.
    pub environment: Environment,
    /// The sealed Claude Code binary ([`prepare_binary`](crate::prepare_binary)).
    pub binary: BinaryLayer,
    /// The egress proxy's socket on the host, bound into the pod as the
    /// broker `egress`.
    pub egress_socket: String,
    /// The shim's loopback forwarder port, 61,000 or above.
    pub proxy_port: u16,
    /// The shim in the pod, `boneli_sandbox_linux::SHIM_PATH`: an adapter
    /// cannot depend on another adapter, so #32 passes it.
    pub shim_path: String,
    /// `--model`.
    pub model: String,
    /// `--max-turns`.
    pub max_turns: u32,
    /// The limits of each job's exec.
    pub job_limits: JobLimits,
    /// The per-job cap in micro-USD: `--max-budget-usd`, and what a job
    /// whose cost is unknown is charged.
    pub max_job_cost_micro_usd: u64,
}

/// Why a configuration was refused. Names a field or a variable, never a
/// value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigProblem {
    /// A playbook text holds the token.
    Playbook(PlaybookHoldsToken),
    /// The invocation's rules, the environment's included.
    Invocation(InvocationProblem),
    /// The environment has no container.
    NoContainers,
    /// A service's program, an argument or an environment entry holds the
    /// token, which reaches only the claude exec.
    ServiceHoldsToken {
        /// The service's index, from 0.
        index: usize,
    },
}

impl fmt::Display for ConfigProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigProblem::Playbook(problem) => problem.fmt(f),
            ConfigProblem::Invocation(problem) => problem.fmt(f),
            ConfigProblem::NoContainers => f.write_str("the environment has no container"),
            ConfigProblem::ServiceHoldsToken { index } => {
                write!(f, "service {index} holds the credential")
            }
        }
    }
}

impl std::error::Error for ConfigProblem {}

/// What one job that reached the claude exec left behind (ADR-053, D1).
/// The run log names the transcript through the port's [`Transcript`]
/// (ADR-069); the record keeps the rest: the playbook, the status, the
/// charge, the result's figures and the refused calls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobRecord {
    /// The job.
    pub job: JobKind,
    /// Its playbook's id.
    pub playbook_id: String,
    /// Its playbook's version.
    pub playbook_version: String,
    /// The stored transcript; `None` when the exec returned nothing or the
    /// store failed.
    pub transcript: Option<EvidenceRef>,
    /// How the claude exec ended, as the failure detail says it.
    pub status: String,
    /// What the job was charged, in micro-USD.
    pub charged_micro_usd: u64,
    /// Whether that was the reported cost rather than the cap.
    pub cost_known: bool,
    /// The result's `subtype`, if there was a result.
    pub subtype: Option<String>,
    /// The result's `num_turns`.
    pub num_turns: Option<u64>,
    /// The result's `modelUsage`.
    pub model_usage: Vec<ModelUsage>,
    /// How many entries the result's `permission_denials` has.
    pub permission_denials: usize,
    /// The calls the sandbox refused the claude exec and its tree.
    pub refusals: Refusals,
    /// The most values a stored line held (ADR-053, D9).
    pub max_line_values: usize,
    /// Lines stored as the playbook placeholder (ADR-053, D3).
    pub playbook_lines_withheld: u64,
}

/// The `Agent` port on Claude Code over the `Git`, `Sandbox` and
/// `Evidence` ports.
pub struct ClaudeCodeAgent<'a> {
    config: ClaudeCodeConfig,
    invocation: Invocation,
    redactor: Redactor,
    git: &'a dyn Git,
    sandbox: &'a dyn Sandbox,
    evidence: &'a dyn Evidence,
    records: Mutex<Vec<JobRecord>>,
}

impl fmt::Debug for ClaudeCodeAgent<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaudeCodeAgent")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// Locks a mutex, recovering a poisoned one: a record list is never left
/// half-written.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One job's inputs.
struct Job<'r> {
    kind: JobKind,
    ticket: &'r Ticket,
    base: &'r CommitSha,
    previous_questions: &'r [String],
    test: Option<&'r [u8]>,
    analysis: Option<&'r [u8]>,
}

/// What a job that ran cleanly hands to its method.
struct Done {
    result: ResultMessage,
    /// The checkouts: the base, and where the job started.
    base: CheckoutId,
    start: CheckoutId,
    /// The exported workspace of a code-writing job.
    export: Option<Vec<u8>>,
    /// The paths the reproduction test changes, which a fix must leave as
    /// they are.
    test_paths: Vec<String>,
    charged: u64,
    /// The status text with the transcript's reference.
    status: String,
    /// The stored transcript: a job that ran cleanly always has one.
    transcript: EvidenceRef,
}

/// What happened in the pod.
enum InPod {
    /// The writers or the services failed; claude did not run.
    Setup(String),
    /// The claude exec, and the export of a code-writing job.
    Ran {
        exec: Result<ExecResult, SandboxError>,
        export: Option<Result<Vec<u8>, SandboxError>>,
    },
}

/// How an exec ended, as the detail says it (ADR-053, D8; the shim's own
/// codes, ADR-050, D7).
fn status_text(status: ExitStatus, wall_ms: u64) -> String {
    match status {
        ExitStatus::Code(125) => "exit status 125 (the shim's own failure)".to_owned(),
        ExitStatus::Code(126) => "exit status 126 (the shim could not execute claude)".to_owned(),
        ExitStatus::Code(127) => "exit status 127 (the shim found no claude)".to_owned(),
        ExitStatus::Code(code @ 129..=192) => {
            format!("exit status {code} (claude ended by signal {})", code - 128)
        }
        ExitStatus::Code(code) => format!("exit status {code}"),
        ExitStatus::Signal(signal) => format!("killed by signal {signal}"),
        ExitStatus::TimedOut => format!("timed out after {wall_ms} ms"),
    }
}

impl<'a> ClaudeCodeAgent<'a> {
    /// The adapter of `config` over these ports, or the first rule the
    /// configuration breaks.
    pub fn new(
        config: ClaudeCodeConfig,
        git: &'a dyn Git,
        sandbox: &'a dyn Sandbox,
        evidence: &'a dyn Evidence,
    ) -> Result<ClaudeCodeAgent<'a>, ConfigProblem> {
        let redactor =
            Redactor::new(&config.access, &config.playbooks).map_err(ConfigProblem::Playbook)?;
        let container = config
            .environment
            .containers
            .first()
            .ok_or(ConfigProblem::NoContainers)?
            .name
            .clone();
        let invocation = Invocation::new(InvocationConfig {
            container,
            shim_path: &config.shim_path,
            claude_path: &config.binary.program,
            proxy_port: config.proxy_port,
            model: &config.model,
            max_turns: config.max_turns,
            budget_micro_usd: config.max_job_cost_micro_usd,
            access: &config.access,
            playbooks: &config.playbooks,
            base_environment: &config.environment.base_environment,
            redactor: &redactor,
        })
        .map_err(ConfigProblem::Invocation)?;
        for (index, service) in config.environment.services.iter().enumerate() {
            let held = redactor.contains_token(service.program.as_bytes())
                || service
                    .args
                    .iter()
                    .any(|a| redactor.contains_token(a.as_bytes()))
                || service.environment.iter().any(|(n, v)| {
                    redactor.contains_token(n.as_bytes()) || redactor.contains_token(v.as_bytes())
                });
            if held {
                return Err(ConfigProblem::ServiceHoldsToken { index });
            }
        }
        Ok(ClaudeCodeAgent {
            config,
            invocation,
            redactor,
            git,
            sandbox,
            evidence,
            records: Mutex::new(Vec::new()),
        })
    }

    /// Every job that reached the claude exec, in order.
    pub fn records(&self) -> Vec<JobRecord> {
        lock(&self.records).clone()
    }

    /// A failure detail as it may leave the adapter: the token and the
    /// playbook texts replaced, cut to the detail cap after that.
    fn clean(&self, detail: &str) -> String {
        self.redactor.stderr_detail(detail.as_bytes())
    }

    /// A failure before claude ran: nothing was spent, and no transcript
    /// exists (`NotRun`, the default of `JobFailure::new`).
    fn before(&self, detail: &str) -> JobFailure {
        JobFailure::new(&self.clean(detail), "", 0)
    }

    /// The pod of a job: the environment's containers and limits, the
    /// workspace, the environment's layers plus the binary's, the egress
    /// broker.
    fn spec(&self, workspace: Vec<u8>) -> Result<SandboxSpec, JobFailure> {
        let environment = &self.config.environment;
        let name = BrokerName::parse(EGRESS_BROKER)
            .map_err(|e| self.before(&format!("the egress broker's name: {e}")))?;
        let mut dependencies = environment.dependencies.clone();
        dependencies.push(self.config.binary.layer.clone());
        Ok(SandboxSpec {
            phase: Phase::Agent,
            containers: environment.containers.clone(),
            workspace: WorkspaceBytes::new(workspace),
            dependencies,
            brokers: vec![Broker {
                name,
                socket: self.config.egress_socket.clone(),
            }],
            limits: environment.limits,
            user: environment.user,
        })
    }

    /// The writers, the services, the claude exec and the export, in the
    /// pod `id`. The writers run first, so no process of the pod's uid
    /// runs while they create the job's files: the order, not the writers'
    /// own checks, keeps a planted path out (ADR-053, D2).
    fn in_pod(&self, id: &SandboxId, kind: JobKind, request: &str) -> InPod {
        let limits = self.config.job_limits.get(kind);
        for writer in self.invocation.setup_commands(request) {
            let file = writer.args.last().cloned().unwrap_or_default();
            match self.sandbox.exec(id, &writer, &limits) {
                Ok(out) if out.status == ExitStatus::Code(0) => {}
                Ok(out) => {
                    return InPod::Setup(format!(
                        "writing {file} failed: {}: {}",
                        status_text(out.status, limits.wall_ms),
                        self.redactor.stderr_detail(&out.stderr)
                    ));
                }
                Err(e) => return InPod::Setup(format!("writing {file} failed: {e}")),
            }
        }
        for (index, service) in self.config.environment.services.iter().enumerate() {
            if let Err(e) = self.sandbox.start(id, service) {
                return InPod::Setup(format!("starting service {index} failed: {e}"));
            }
        }
        let exec = self
            .sandbox
            .exec(id, &self.invocation.claude_command(kind), &limits);
        let export = (exec.is_ok() && kind.tools() == crate::invocation::Tools::Write)
            .then(|| self.sandbox.export(id));
        InPod::Ran { exec, export }
    }

    /// Runs one job to the point where its method reads the result.
    fn run(&self, job: &Job<'_>) -> Result<Done, JobFailure> {
        let kind = job.kind;
        let base = self
            .git
            .fetch_base(&self.config.repo, job.base)
            .map_err(|e| self.before(&format!("fetching the base commit failed: {e}")))?;
        let (start, test_paths) = match job.test {
            None => (base.clone(), Vec::new()),
            Some(test) => {
                let start = self.git.apply(&base, test).map_err(|e| {
                    self.before(&format!(
                        "the reproduction test does not apply to the base commit: {e}"
                    ))
                })?;
                let paths = match self.git.patch_between(&base, &start) {
                    Ok(Ok(patch)) => patch.changes.into_iter().map(|c| c.path).collect(),
                    Ok(Err(unreadable)) => {
                        return Err(self.before(&format!(
                            "the reproduction test touches a path that is not UTF-8 ({unreadable:?})"
                        )));
                    }
                    Err(e) => {
                        return Err(
                            self.before(&format!("reading the reproduction test failed: {e}"))
                        );
                    }
                };
                (start, paths)
            }
        };
        let request = request_json(&JobRequest {
            job: kind,
            ticket: job.ticket,
            base: job.base,
            previous_questions: job.previous_questions,
            test_paths: &test_paths,
            analysis: job.analysis,
        })
        .map_err(|e| self.before(&e.to_string()))?;
        let snapshot = self
            .git
            .snapshot(&start)
            .map_err(|e| self.before(&format!("the workspace snapshot failed: {e}")))?;
        let spec = self.spec(snapshot)?;
        let id = self
            .sandbox
            .create(&spec)
            .map_err(|e| self.before(&format!("creating the pod failed: {e}")))?;
        drop(spec);
        let in_pod = self.in_pod(&id, kind, &request);
        let destroyed = self.sandbox.destroy(&id);
        let destroy_problem = destroyed
            .err()
            .map(|e| format!("destroying the pod failed: {e}"));
        match in_pod {
            InPod::Setup(detail) => {
                let mut detail = detail;
                if let Some(problem) = destroy_problem {
                    detail = format!("{detail}; {problem}");
                }
                Err(self.before(&detail))
            }
            InPod::Ran { exec, export } => self
                .judged(kind, base, start, exec, export, destroy_problem)
                .map(|done| Done { test_paths, ..done }),
        }
    }

    /// Reads, scans and stores what the claude exec left, and decides
    /// whether the job failed and what it is charged.
    fn judged(
        &self,
        kind: JobKind,
        base: CheckoutId,
        start: CheckoutId,
        exec: Result<ExecResult, SandboxError>,
        export: Option<Result<Vec<u8>, SandboxError>>,
        destroy_problem: Option<String>,
    ) -> Result<Done, JobFailure> {
        let cap = self.config.max_job_cost_micro_usd;
        let limits = self.config.job_limits.get(kind);
        let playbook = self.config.playbooks.get(kind);
        let out = match exec {
            Ok(out) => out,
            Err(e) => {
                // No output to read: the cost is unknown.
                let status = "the claude exec failed; no transcript".to_owned();
                self.record(JobRecord {
                    job: kind,
                    playbook_id: playbook.id.clone(),
                    playbook_version: playbook.version.clone(),
                    transcript: None,
                    status: status.clone(),
                    charged_micro_usd: cap,
                    cost_known: false,
                    subtype: None,
                    num_turns: None,
                    model_usage: Vec::new(),
                    permission_denials: 0,
                    refusals: Refusals::none(),
                    max_line_values: 0,
                    playbook_lines_withheld: 0,
                });
                let mut detail = e.to_string();
                if let Some(problem) = destroy_problem {
                    detail = format!("{detail}; {problem}");
                }
                return Err(JobFailure::new(&self.clean(&detail), &status, cap)
                    .with_transcript(Transcript::NotStored));
            }
        };
        let transcript = read_transcript(
            &out.stdout,
            &line_limits(limits.output_bytes),
            &self.redactor,
        );
        let judgement = judge(&transcript, cap);
        let exited = matches!(out.status, ExitStatus::Code(_));
        let charged = if exited {
            judgement.charged_micro_usd
        } else {
            cap
        };
        let mut problems: Vec<String> = Vec::new();
        if let Some(problem) = &judgement.problem {
            problems.push(problem.to_string());
        }
        if self.redactor.contains_token(&out.stderr) {
            problems.push("the credential appeared in the error output".to_owned());
        }
        let export = match export {
            None => None,
            Some(Err(e)) => {
                problems.push(format!("exporting the workspace failed: {e}"));
                None
            }
            Some(Ok(bytes)) => {
                if self.redactor.contains_token(&bytes) {
                    problems.push(format!(
                        "the exported workspace holds the credential{}",
                        self.token_path(&bytes)
                    ));
                }
                if self.redactor.contains_playbook_bytes(&bytes) {
                    problems.push("the exported workspace holds a playbook text".to_owned());
                }
                Some(bytes)
            }
        };
        if let Some(problem) = destroy_problem {
            problems.push(problem);
        }
        let reference = match self.evidence.put(&transcript.lines) {
            Ok(reference) => Some(reference),
            Err(e) => {
                problems.push(format!("storing the transcript failed: {e}"));
                None
            }
        };
        let status = format!(
            "{}; transcript {}",
            status_text(out.status, limits.wall_ms),
            reference.as_ref().map_or("not stored", EvidenceRef::as_str)
        );
        let result = transcript.result.as_ref();
        self.record(JobRecord {
            job: kind,
            playbook_id: playbook.id.clone(),
            playbook_version: playbook.version.clone(),
            transcript: reference.clone(),
            status: status.clone(),
            charged_micro_usd: charged,
            cost_known: exited && judgement.cost_known,
            subtype: result.map(|r| r.subtype.clone()),
            num_turns: result.and_then(|r| r.num_turns),
            model_usage: result.map(|r| r.model_usage.clone()).unwrap_or_default(),
            permission_denials: result.map_or(0, |r| r.permission_denials),
            refusals: out.refusals.clone(),
            max_line_values: transcript.max_line_values,
            playbook_lines_withheld: transcript.playbook_lines_withheld,
        });
        let failed = out.status != ExitStatus::Code(0) || !problems.is_empty();
        match (transcript.result, reference) {
            (Some(result), Some(reference)) if !failed => Ok(Done {
                result,
                base,
                start,
                export,
                test_paths: Vec::new(),
                charged,
                status,
                transcript: reference,
            }),
            (_, reference) => {
                if !out.stderr.iter().all(u8::is_ascii_whitespace) {
                    problems.push(format!(
                        "error output: {}",
                        self.redactor.stderr_detail(&out.stderr)
                    ));
                }
                let named = reference.map_or(Transcript::NotStored, Transcript::Stored);
                Err(
                    JobFailure::new(&self.clean(&problems.join("; ")), &status, charged)
                        .with_transcript(named),
                )
            }
        }
    }

    /// ` at <path>` for the first entry of an exported workspace whose path
    /// or content holds the token, the path redacted; empty when the
    /// export is not in the workspace format.
    fn token_path(&self, export: &[u8]) -> String {
        let Ok(workspace) = Workspace::<TreeRule>::decode(export, DEFAULT_MAX_NODES) else {
            return String::new();
        };
        workspace
            .iter()
            .find(|(path, _, data)| {
                self.redactor.contains_token(path.as_bytes()) || self.redactor.contains_token(data)
            })
            .map(|(path, _, _)| {
                format!(
                    " at {}",
                    self.redactor.redact_bytes(path.as_bytes()).escape_ascii()
                )
            })
            .unwrap_or_default()
    }

    fn record(&self, record: JobRecord) {
        lock(&self.records).push(record);
    }

    /// A failure after claude ran, charged what the job cost and naming
    /// its stored transcript.
    fn after(&self, done: &Done, detail: &str) -> JobFailure {
        JobFailure::new(&self.clean(detail), &done.status, done.charged)
            .with_transcript(Transcript::Stored(done.transcript.clone()))
    }

    /// The diff of a code-writing job: against its start, which must not
    /// be empty and must leave every path of the reproduction test as it
    /// was, and against the base, which is returned.
    fn written(&self, done: &Done) -> Result<Written, JobFailure> {
        let Some(export) = &done.export else {
            return Err(self.after(done, "the job exported no workspace"));
        };
        let from_start = self
            .git
            .diff(&done.start, export)
            .map_err(|e| self.after(done, &format!("the diff failed: {e}")))?;
        if from_start.is_empty() {
            return Err(self.after(done, "the job changed nothing"));
        }
        if !done.test_paths.is_empty() {
            self.test_unchanged(done, &from_start)?;
        }
        let content = if done.start == done.base {
            from_start
        } else {
            self.git
                .diff(&done.base, export)
                .map_err(|e| self.after(done, &format!("the diff failed: {e}")))?
        };
        if self.redactor.contains_token(&content) {
            return Err(self.after(done, "the diff holds the credential"));
        }
        if self.redactor.contains_playbook_bytes(&content) {
            return Err(self.after(done, "the diff holds a playbook text"));
        }
        Ok(Written {
            content,
            cost_micro_usd: done.charged,
            transcript: Transcript::Stored(done.transcript.clone()),
        })
    }
}

impl ClaudeCodeAgent<'_> {
    /// Fails the job when `from_start`, the diff from the job's start,
    /// changes a path of the reproduction test: its content, its mode or
    /// its kind, or removes it (ADR-053, D1). The detail names the path,
    /// never content.
    fn test_unchanged(&self, done: &Done, from_start: &[u8]) -> Result<(), JobFailure> {
        let after = self.git.apply(&done.start, from_start).map_err(|e| {
            self.after(done, &format!("checking the reproduction test failed: {e}"))
        })?;
        let patch = match self.git.patch_between(&done.start, &after) {
            Ok(Ok(patch)) => patch,
            Ok(Err(unreadable)) => {
                return Err(self.after(
                    done,
                    &format!(
                        "the job changed a path that is not UTF-8 ({unreadable:?}), so the \
                         reproduction test cannot be checked"
                    ),
                ));
            }
            Err(e) => {
                return Err(
                    self.after(done, &format!("checking the reproduction test failed: {e}"))
                );
            }
        };
        match patch
            .changes
            .iter()
            .find(|c| done.test_paths.contains(&c.path))
        {
            Some(change) => Err(self.after(
                done,
                &format!("the job changed the reproduction test at {}", change.path),
            )),
            None => Ok(()),
        }
    }
}

impl Agent for ClaudeCodeAgent<'_> {
    fn triage(&self, request: &TriageRequest) -> Result<TriageReport, JobFailure> {
        let previous: &[String] = request
            .previous
            .as_ref()
            .map_or(&[], |p| p.questions.as_slice());
        let done = self.run(&Job {
            kind: JobKind::Triage,
            ticket: &request.ticket,
            base: &request.base,
            previous_questions: previous,
            test: None,
            analysis: None,
        })?;
        let verdict = triage_verdict(done.result.structured_output.as_ref())
            .map_err(|e| self.after(&done, &e.to_string()))?;
        if let boneli_domain::TriageVerdict::NeedsInformation { questions } = &verdict
            && questions
                .iter()
                .any(|q| self.redactor.contains_token(q.as_bytes()))
        {
            return Err(self.after(&done, "a question holds the credential"));
        }
        if let boneli_domain::TriageVerdict::NeedsInformation { questions } = &verdict
            && questions
                .iter()
                .any(|q| self.redactor.contains_playbook_bytes(q.as_bytes()))
        {
            return Err(self.after(&done, "a question holds a playbook text"));
        }
        Ok(TriageReport {
            verdict,
            cost_micro_usd: done.charged,
            transcript: Transcript::Stored(done.transcript.clone()),
        })
    }

    fn write_reproduction(&self, request: &ReproductionRequest) -> Result<Written, JobFailure> {
        let done = self.run(&Job {
            kind: JobKind::Reproduction,
            ticket: &request.ticket,
            base: &request.base,
            previous_questions: &[],
            test: None,
            analysis: None,
        })?;
        self.written(&done)
    }

    fn analyze_root_cause(
        &self,
        request: &RootCauseRequest,
    ) -> Result<RootCauseReport, JobFailure> {
        let done = self.run(&Job {
            kind: JobKind::RootCause,
            ticket: &request.ticket,
            base: &request.base,
            previous_questions: &[],
            test: Some(&request.test),
            analysis: None,
        })?;
        let (analysis, citations) =
            root_cause(done.result.structured_output.as_ref(), &request.base)
                .map_err(|e| self.after(&done, &e.to_string()))?;
        let leaked = self.redactor.contains_token(&analysis)
            || citations.iter().any(|c| {
                self.redactor.contains_token(c.path.as_bytes())
                    || self.redactor.contains_token(c.quote.as_bytes())
            });
        if leaked {
            return Err(self.after(&done, "the analysis or a citation holds the credential"));
        }
        if self.redactor.contains_playbook_bytes(&analysis) {
            return Err(self.after(&done, "the analysis holds a playbook text"));
        }
        if citations.iter().any(|c| {
            self.redactor.contains_playbook_bytes(c.path.as_bytes())
                || self.redactor.contains_playbook_bytes(c.quote.as_bytes())
        }) {
            return Err(self.after(&done, "a citation holds a playbook text"));
        }
        Ok(RootCauseReport {
            analysis,
            citations,
            cost_micro_usd: done.charged,
            transcript: Transcript::Stored(done.transcript.clone()),
        })
    }

    fn write_fix(&self, request: &FixRequest) -> Result<Written, JobFailure> {
        let done = self.run(&Job {
            kind: JobKind::Fix,
            ticket: &request.ticket,
            base: &request.base,
            previous_questions: &[],
            test: Some(&request.test),
            analysis: Some(&request.analysis),
        })?;
        self.written(&done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credential::tests::{holds_part_of, random_token};
    use crate::invocation::tests::{base, playbooks};
    use crate::layer::{BINARY_DIR, BINARY_PATH, BINARY_PROGRAM};
    use boneli_app::{
        BranchName, CommitInfo, ContainerName, GitError, RelativePath, RootfsRef, ServiceRefusals,
        TreePath, contract,
    };
    use boneli_domain::{Patch, TicketSource, TriageVerdict, UnreadablePath};
    use boneli_memory::{
        GitCommit, MemoryEvidence, MemoryGit, MemorySandbox, Program, Tree, Write, pack_diff,
        pack_tree,
    };
    use std::collections::BTreeMap;

    const CAP: u64 = 1_000_000;
    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
    const WALL_MS: u64 = 60_000;
    const OUTPUT_BYTES: u64 = 1 << 20;
    /// The reproduction test the `test` sample of the contract suite
    /// stands for: `MemoryGit` applies only its own diff format.
    const TEST_PATH: &str = "tests/repro.test";

    fn tree_path(path: &str) -> TreePath {
        TreePath::parse(path.as_bytes()).expect("path")
    }

    fn relative(path: &str) -> RelativePath {
        RelativePath::parse(path).expect("path")
    }

    /// `MemoryGit`, with the contract suite's sample test `b"test"` read
    /// as the diff that adds [`TEST_PATH`].
    struct TestGit(MemoryGit);

    impl Git for TestGit {
        fn fetch_base(&self, repo: &RepoUrl, base: &CommitSha) -> Result<CheckoutId, GitError> {
            self.0.fetch_base(repo, base)
        }
        fn read(
            &self,
            checkout: &CheckoutId,
            path: &RelativePath,
        ) -> Result<Option<Vec<u8>>, GitError> {
            self.0.read(checkout, path)
        }
        fn files(&self, checkout: &CheckoutId) -> Result<boneli_app::TreeFiles, GitError> {
            self.0.files(checkout)
        }
        fn with_files(
            &self,
            checkout: &CheckoutId,
            files: &[(RelativePath, Vec<u8>)],
        ) -> Result<CheckoutId, GitError> {
            self.0.with_files(checkout, files)
        }
        fn snapshot(&self, checkout: &CheckoutId) -> Result<Vec<u8>, GitError> {
            self.0.snapshot(checkout)
        }
        fn diff(&self, checkout: &CheckoutId, workspace: &[u8]) -> Result<Vec<u8>, GitError> {
            self.0.diff(checkout, workspace)
        }
        fn apply(&self, checkout: &CheckoutId, diff: &[u8]) -> Result<CheckoutId, GitError> {
            if diff == b"test" {
                let test = pack_diff(&[(tree_path(TEST_PATH), Some(b"assert\n".to_vec()))]);
                return self.0.apply(checkout, &test);
            }
            self.0.apply(checkout, diff)
        }
        fn patch_between(
            &self,
            base: &CheckoutId,
            after: &CheckoutId,
        ) -> Result<Result<Patch, UnreadablePath>, GitError> {
            self.0.patch_between(base, after)
        }
        fn push(
            &self,
            checkout: &CheckoutId,
            branch: &BranchName,
            commit: &CommitInfo,
        ) -> Result<CommitSha, GitError> {
            self.0.push(checkout, branch, commit)
        }
    }

    /// `MemorySandbox`, recording every pod's spec, create and destroy,
    /// failing `destroy` (after the pod is gone) when told to, and leaving
    /// the paths of `drop_on_export` out of an export, as a deletion in the
    /// pod would (`MemorySandbox` scripts no deletion).
    struct Pods {
        inner: MemorySandbox,
        fail_destroy: bool,
        /// The claude exec fails with a sandbox error that echoes its
        /// argv, as an error naming the command would.
        echo_argv: bool,
        drop_on_export: Vec<TreePath>,
        specs: Mutex<Vec<SandboxSpec>>,
        created: Mutex<Vec<SandboxId>>,
        destroyed: Mutex<Vec<SandboxId>>,
    }

    impl Sandbox for Pods {
        fn create(&self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
            lock(&self.specs).push(spec.clone());
            let id = self.inner.create(spec)?;
            lock(&self.created).push(id.clone());
            Ok(id)
        }
        fn exec(
            &self,
            id: &SandboxId,
            command: &Command,
            limits: &Limits,
        ) -> Result<ExecResult, SandboxError> {
            if self.echo_argv && command.program == "/run/boneli/shim" {
                return Err(SandboxError::Failed {
                    detail: format!("cannot run {:?}", command.args),
                });
            }
            self.inner.exec(id, command, limits)
        }
        fn start(&self, id: &SandboxId, command: &Command) -> Result<(), SandboxError> {
            self.inner.start(id, command)
        }
        fn service_refusals(&self, id: &SandboxId) -> Result<Vec<ServiceRefusals>, SandboxError> {
            self.inner.service_refusals(id)
        }
        fn copy_out(&self, id: &SandboxId, path: &RelativePath) -> Result<Vec<u8>, SandboxError> {
            self.inner.copy_out(id, path)
        }
        fn export(&self, id: &SandboxId) -> Result<Vec<u8>, SandboxError> {
            let export = self.inner.export(id)?;
            if self.drop_on_export.is_empty() {
                return Ok(export);
            }
            let mut tree = boneli_memory::unpack_tree(&export).expect("a packed tree");
            for path in &self.drop_on_export {
                tree.remove(path);
            }
            Ok(pack_tree(&tree))
        }
        fn seal(&self, id: &SandboxId, paths: &[RelativePath]) -> Result<LayerRef, SandboxError> {
            self.inner.seal(id, paths)
        }
        fn release(&self, layer: &LayerRef) -> Result<(), SandboxError> {
            self.inner.release(layer)
        }
        fn destroy(&self, id: &SandboxId) -> Result<(), SandboxError> {
            lock(&self.destroyed).push(id.clone());
            self.inner.destroy(id)?;
            if self.fail_destroy {
                return Err(SandboxError::Failed {
                    detail: "the pod's cgroup stayed populated".to_owned(),
                });
            }
            Ok(())
        }
    }

    /// `MemoryEvidence` whose `put` fails when told to.
    struct Store {
        inner: MemoryEvidence,
        fail: bool,
    }

    impl Evidence for Store {
        fn put(&self, content: &[u8]) -> Result<EvidenceRef, boneli_app::EvidenceError> {
            if self.fail {
                return Err(boneli_app::EvidenceError::Unavailable {
                    detail: "the store is full".to_owned(),
                });
            }
            self.inner.put(content)
        }
        fn get(&self, reference: &EvidenceRef) -> Result<Vec<u8>, boneli_app::EvidenceError> {
            self.inner.get(reference)
        }
    }

    /// A fake claude per job.
    type Script = dyn Fn(JobKind) -> Claude;

    /// What the fake claude does in one job.
    #[derive(Clone)]
    struct Claude {
        status: ExitStatus,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        runs_ms: u64,
        writes: Vec<(RelativePath, Write)>,
    }

    fn line(text: &str) -> Vec<u8> {
        let mut out = text.as_bytes().to_vec();
        out.push(b'\n');
        out
    }

    /// A transcript of an init line and a `success` result costing 0.01
    /// USD, with `structured` as its output when given.
    fn transcript(structured: Option<&str>) -> Vec<u8> {
        let output = structured.map_or(String::new(), |s| format!(",\"structured_output\":{s}"));
        let mut out = line(r#"{"type":"system","subtype":"init","tools":["Bash","Read"]}"#);
        out.extend(line(&format!(
            r#"{{"type":"result","subtype":"success","is_error":false,"num_turns":3,"total_cost_usd":0.01,"modelUsage":{{"claude-haiku":{{"inputTokens":10,"outputTokens":5,"webSearchRequests":0,"costUSD":0.01,"costBasis":"api"}}}},"permission_denials":[]{output}}}"#
        )));
        out
    }

    const COST: u64 = 10_000;
    const READY: &str = r#"{"verdict":"ready","questions":[]}"#;
    const CAUSE: &str = r#"{"analysis":"x is one","citations":[{"path":"src/a.rs","line":1,"quote":"let x = 1;"}]}"#;

    fn notes(content: &[u8]) -> Vec<(RelativePath, Write)> {
        vec![(relative("notes.txt"), Write::File(content.to_vec()))]
    }

    /// The fake claude of a job that succeeds.
    fn succeeding(kind: JobKind) -> Claude {
        let (structured, writes) = match kind {
            JobKind::Triage => (Some(READY), Vec::new()),
            JobKind::RootCause => (Some(CAUSE), Vec::new()),
            JobKind::Reproduction | JobKind::Fix => (None, notes(b"one\nchecked\n")),
        };
        Claude {
            status: ExitStatus::Code(0),
            stdout: transcript(structured),
            stderr: Vec::new(),
            runs_ms: 1,
            writes,
        }
    }

    fn exiting(code: i32) -> Claude {
        Claude {
            status: ExitStatus::Code(code),
            stdout: Vec::new(),
            stderr: Vec::new(),
            runs_ms: 1,
            writes: Vec::new(),
        }
    }

    fn limits() -> Limits {
        Limits {
            wall_ms: WALL_MS,
            output_bytes: OUTPUT_BYTES,
        }
    }

    fn container() -> ContainerName {
        ContainerName::parse("app").expect("name")
    }

    fn pod_limits() -> PodLimits {
        PodLimits {
            memory_bytes: 1 << 30,
            processes: 64,
            cpu_millis: 1_000,
            workspace_bytes: 1 << 20,
            workspace_inodes: 64,
            tmp_bytes: 1 << 20,
            shm_bytes: 1 << 20,
        }
    }

    fn configured(access: Access) -> ClaudeCodeConfig {
        ClaudeCodeConfig {
            repo: RepoUrl::new("file:///srv/repo.git".to_owned()),
            access,
            playbooks: playbooks(),
            environment: Environment {
                containers: vec![ContainerSpec {
                    name: container(),
                    rootfs: RootfsRef::new("rootfs-node".to_owned()),
                }],
                dependencies: Vec::new(),
                services: Vec::new(),
                limits: pod_limits(),
                user: 1000,
                base_environment: {
                    let mut env = base();
                    env.push(("NODE_ENV".to_owned(), "test".to_owned()));
                    env
                },
            },
            binary: BinaryLayer {
                layer: LayerRef::new("layer-1".to_owned()),
                program: BINARY_PROGRAM.to_owned(),
            },
            egress_socket: "/run/egress.sock".to_owned(),
            proxy_port: crate::invocation::DEFAULT_PROXY_PORT,
            shim_path: "/run/boneli/shim".to_owned(),
            model: "haiku".to_owned(),
            max_turns: 10,
            job_limits: JobLimits {
                triage: limits(),
                reproduction: limits(),
                root_cause: limits(),
                fix: limits(),
            },
            max_job_cost_micro_usd: CAP,
        }
    }

    /// The ports one test runs over.
    struct World {
        git: TestGit,
        sandbox: Pods,
        evidence: Store,
        config: ClaudeCodeConfig,
        token: String,
    }

    impl World {
        fn agent(&self) -> ClaudeCodeAgent<'_> {
            ClaudeCodeAgent::new(
                self.config.clone(),
                &self.git,
                &self.sandbox,
                &self.evidence,
            )
            .expect("agent")
        }

        /// Every command the sandbox ran or started.
        fn commands(&self) -> Vec<Command> {
            self.sandbox
                .inner
                .commands()
                .into_iter()
                .map(|(_, c)| c)
                .collect()
        }

        fn claude_execs(&self) -> Vec<Command> {
            self.commands()
                .into_iter()
                .filter(|c| c.program == "/run/boneli/shim")
                .collect()
        }

        /// Every pod was destroyed once.
        fn all_destroyed(&self) -> bool {
            let mut created = lock(&self.sandbox.created).clone();
            let mut destroyed = lock(&self.sandbox.destroyed).clone();
            created.sort();
            destroyed.sort();
            created == destroyed
        }
    }

    /// The base commit's files.
    fn files() -> Tree {
        [
            ("notes.txt", b"one\n".to_vec()),
            ("src/a.rs", b"let x = 1;\n".to_vec()),
        ]
        .into_iter()
        .map(|(p, c)| (tree_path(p), c))
        .collect()
    }

    /// A world whose claude does `claude(job)`, with `edit` applied to the
    /// configuration and `writer` scripting the writers.
    fn world_with(
        claude: impl Fn(JobKind) -> Claude,
        edit: impl FnOnce(&mut ClaudeCodeConfig),
        writer: ExitStatus,
        files: Tree,
    ) -> World {
        let token = random_token();
        let value = token.expose().to_owned();
        let mut config = configured(Access::Subscription(token));
        edit(&mut config);
        // The commands the adapter will issue, read from an adapter over
        // throwaway ports.
        let probe_git = MemoryGit::default();
        let probe_sandbox = MemorySandbox::default();
        let probe_evidence = MemoryEvidence::new();
        let probe =
            ClaudeCodeAgent::new(config.clone(), &probe_git, &probe_sandbox, &probe_evidence)
                .expect("agent");
        let mut programs: BTreeMap<(String, Vec<String>), Program> = BTreeMap::new();
        let program = |command: &Command, result: ExecResult, runs_ms, writes| Program {
            name: command.program.clone(),
            args: command.args.clone(),
            result,
            runs_ms,
            writes,
            outside: Vec::new(),
            copies: Vec::new(),
            provokes: Vec::new(),
            ends: Vec::new(),
        };
        for kind in JobKind::ALL {
            for command in probe.invocation.setup_commands("{}") {
                let result = ExecResult {
                    status: writer,
                    stdout: Vec::new(),
                    stderr: b"sh: cannot create".to_vec(),
                    refusals: Refusals::none(),
                };
                let p = program(&command, result, 0, Vec::new());
                programs.insert((p.name.clone(), p.args.clone()), p);
            }
            let fake = claude(kind);
            let command = probe.invocation.claude_command(kind);
            let result = ExecResult {
                status: fake.status,
                stdout: fake.stdout,
                stderr: fake.stderr,
                refusals: Refusals::none(),
            };
            let p = program(&command, result, fake.runs_ms, fake.writes);
            programs.insert((p.name.clone(), p.args.clone()), p);
        }
        for service in &config.environment.services {
            let result = ExecResult {
                status: ExitStatus::Code(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
                refusals: Refusals::none(),
            };
            let p = program(service, result, 0, Vec::new());
            programs.insert((p.name.clone(), p.args.clone()), p);
        }
        let inner = MemorySandbox::new(programs.into_values().collect());
        // The binary's layer, sealed as `prepare_binary` seals it, in this
        // adapter's workspace format.
        let mut binary = Tree::new();
        binary.insert(tree_path(BINARY_PATH), b"#!/bin/sh\n".to_vec());
        let prepare = inner
            .create(&SandboxSpec {
                phase: Phase::Prepare,
                containers: vec![ContainerSpec {
                    name: container(),
                    rootfs: RootfsRef::new("rootfs-node".to_owned()),
                }],
                workspace: WorkspaceBytes::new(pack_tree(&binary)),
                dependencies: Vec::new(),
                brokers: Vec::new(),
                limits: pod_limits(),
                user: 1000,
            })
            .expect("prepare pod");
        let layer = inner.seal(&prepare, &[relative(BINARY_DIR)]).expect("seal");
        inner.destroy(&prepare).expect("destroy");
        assert_eq!(layer, config.binary.layer);
        World {
            git: TestGit(MemoryGit::new(vec![GitCommit {
                repo: config.repo.clone(),
                sha: sha(),
                files,
            }])),
            sandbox: Pods {
                inner,
                fail_destroy: false,
                echo_argv: false,
                drop_on_export: Vec::new(),
                specs: Mutex::new(Vec::new()),
                created: Mutex::new(Vec::new()),
                destroyed: Mutex::new(Vec::new()),
            },
            evidence: Store {
                inner: MemoryEvidence::new(),
                fail: false,
            },
            config,
            token: value,
        }
    }

    fn scripted(claude: impl Fn(JobKind) -> Claude) -> World {
        world_with(claude, |_| {}, ExitStatus::Code(0), files())
    }

    fn sha() -> CommitSha {
        CommitSha::parse(SHA).expect("sha")
    }

    fn ticket() -> Ticket {
        Ticket {
            source: TicketSource::GitHub,
            key: "BUG-1".to_owned(),
            title: "A placeholder bug".to_owned(),
            body: "--help $(id) `id`".to_owned(),
        }
    }

    fn triage(agent: &ClaudeCodeAgent<'_>) -> Result<TriageReport, JobFailure> {
        agent.triage(&TriageRequest {
            ticket: ticket(),
            base: sha(),
            previous: None,
        })
    }

    fn reproduction(agent: &ClaudeCodeAgent<'_>) -> Result<Written, JobFailure> {
        agent.write_reproduction(&ReproductionRequest {
            ticket: ticket(),
            base: sha(),
        })
    }

    fn cause(agent: &ClaudeCodeAgent<'_>) -> Result<RootCauseReport, JobFailure> {
        agent.analyze_root_cause(&RootCauseRequest {
            ticket: ticket(),
            base: sha(),
            test: b"test".to_vec(),
        })
    }

    fn fix(agent: &ClaudeCodeAgent<'_>) -> Result<Written, JobFailure> {
        agent.write_fix(&FixRequest {
            ticket: ticket(),
            base: sha(),
            test: b"test".to_vec(),
            analysis: b"x is one".to_vec(),
        })
    }

    /// Runs `kind` and returns its failure.
    fn failure(agent: &ClaudeCodeAgent<'_>, kind: JobKind) -> JobFailure {
        match kind {
            JobKind::Triage => triage(agent).map(|_| ()),
            JobKind::Reproduction => reproduction(agent).map(|_| ()),
            JobKind::RootCause => cause(agent).map(|_| ()),
            JobKind::Fix => fix(agent).map(|_| ()),
        }
        .expect_err("the job fails")
    }

    /// The tree `diff` makes of the base commit.
    fn applied(world: &World, diff: &[u8]) -> BTreeMap<String, Vec<u8>> {
        let git = MemoryGit::new(vec![GitCommit {
            repo: world.config.repo.clone(),
            sha: sha(),
            files: files(),
        }]);
        let base = git.fetch_base(&world.config.repo, &sha()).expect("base");
        let after = git.apply(&base, diff).expect("apply");
        let mut out = BTreeMap::new();
        for path in ["notes.txt", "src/a.rs", TEST_PATH] {
            if let Some(content) = git.read(&after, &relative(path)).expect("read") {
                out.insert(path.to_owned(), content);
            }
        }
        out
    }

    /// The suite with the three ends of `transcript-stored` (ADR-069, D4):
    /// claude succeeds, claude exits 3 after the model ran, a writer exits
    /// 1 before claude.
    #[test]
    fn agent_contract_holds() {
        let world = scripted(|_| exiting(3));
        let succeeds = scripted(succeeding);
        let before = world_with(succeeding, |_| {}, ExitStatus::Code(1), files());
        contract::agent::run(
            || contract::SilentFailure {
                adapter: world.agent(),
                status: "exit status 3".to_owned(),
            },
            contract::agent::Produces::Transcripts,
            |end| {
                let world = match end {
                    contract::agent::JobEnd::Succeeds => &succeeds,
                    contract::agent::JobEnd::FailsAfterModel => &world,
                    contract::agent::JobEnd::FailsBeforeModel => &before,
                };
                contract::agent::Transcribed {
                    adapter: world.agent(),
                    evidence: &world.evidence,
                }
            },
        )
        .expect("contract");
        assert!(world.all_destroyed() && succeeds.all_destroyed() && before.all_destroyed());
    }

    /// The `Stored` reference a port answer names, which must be the
    /// record's and hold what claude wrote (ADR-069, D6).
    fn stored(world: &World, record: &JobRecord, transcript: &Transcript) -> Vec<u8> {
        let Transcript::Stored(reference) = transcript else {
            panic!("{transcript:?}");
        };
        assert_eq!(record.transcript.as_ref(), Some(reference));
        world.evidence.get(reference).expect("stored")
    }

    #[test]
    fn jobs_succeed_over_the_ports() {
        let world = scripted(succeeding);
        let agent = world.agent();
        let report = triage(&agent).expect("triage");
        assert_eq!(report.verdict, TriageVerdict::Ready);
        assert_eq!(report.cost_micro_usd, COST);
        let mut named = vec![report.transcript];
        let written = reproduction(&agent).expect("reproduction");
        assert_eq!(written.cost_micro_usd, COST);
        named.push(written.transcript.clone());
        let tree = applied(&world, &written.content);
        assert_eq!(tree["notes.txt"], b"one\nchecked\n");
        assert!(!tree.contains_key(TEST_PATH));
        let report = cause(&agent).expect("root cause");
        assert_eq!(report.analysis, b"x is one");
        assert_eq!(report.citations.len(), 1);
        assert_eq!(report.citations[0].sha, sha());
        assert_eq!(report.cost_micro_usd, COST);
        named.push(report.transcript);
        named.push(fix(&agent).expect("fix").transcript);
        let records = agent.records();
        // Each success names the record's stored transcript.
        for (record, answer) in records.iter().zip(&named) {
            let kind = record.job;
            let structured = match kind {
                JobKind::Triage => Some(READY),
                JobKind::RootCause => Some(CAUSE),
                JobKind::Reproduction | JobKind::Fix => None,
            };
            assert_eq!(stored(&world, record, answer), transcript(structured));
        }
        assert_eq!(named.len(), 4);
        assert_eq!(
            records.iter().map(|r| r.job).collect::<Vec<_>>(),
            JobKind::ALL
        );
        for record in &records {
            assert_eq!(record.charged_micro_usd, COST);
            assert!(record.cost_known);
            assert_eq!(record.subtype.as_deref(), Some("success"));
            assert_eq!(record.num_turns, Some(3));
            assert_eq!(record.model_usage.len(), 1);
            assert_eq!(record.playbook_version, "1");
            assert!(record.status.starts_with("exit status 0; transcript "));
            let stored = world
                .evidence
                .get(record.transcript.as_ref().expect("transcript"))
                .expect("stored");
            assert!(stored.ends_with(b"\n") && stored.starts_with(b"{\"type\":\"system\""));
        }
        assert_eq!(records[0].playbook_id, "t");
        assert_eq!(records[3].playbook_id, "f");
        assert!(world.all_destroyed());
        // Each pod: the job's environment, the binary's layer, the egress
        // broker.
        for spec in lock(&world.sandbox.specs).iter() {
            assert_eq!(spec.phase, Phase::Agent);
            assert_eq!(
                spec.dependencies,
                std::slice::from_ref(&world.config.binary.layer)
            );
            assert_eq!(spec.brokers.len(), 1);
            assert_eq!(spec.brokers[0].name.as_str(), "egress");
            assert_eq!(spec.brokers[0].socket, "/run/egress.sock");
        }
    }

    /// The fake claude of a run end to end: as [`succeeding`], but the fix
    /// job edits `src/a.rs`, so its export is a change from its start (the
    /// base with the reproduction test) that leaves the test alone.
    fn delivering(kind: JobKind) -> Claude {
        match kind {
            JobKind::Fix => Claude {
                writes: vec![(relative("src/a.rs"), Write::File(b"let x = 2;\n".to_vec()))],
                ..succeeding(kind)
            },
            _ => succeeding(kind),
        }
    }

    /// One `DebugTicket` run over this adapter and the in-memory ports,
    /// with the adapter's `Evidence` store as the run's: the report and the
    /// logged events.
    fn debug_ticket(world: &World) -> (boneli_app::DebugReport, Vec<boneli_domain::RunEvent>) {
        use boneli_app::{DebugRequest, DebugTicket, EventStore};
        use boneli_domain::{
            Budget, CheckStatus, CitationStatus, FixChecks, PatchLimits, TestStatus,
        };
        use boneli_memory::{
            ForgeScript, MemoryEventStore, MemoryForge, MemoryVerifier, Response, SequentialIds,
            StepClock, VerifierScript,
        };
        let agent = world.agent();
        let verifier = MemoryVerifier::new(VerifierScript {
            check_reproduction: vec![Response::Answer(TestStatus::FailedOnAssertion)],
            verify_citations: vec![Response::Answer(vec![CitationStatus::Verified])],
            verify_fix: vec![Response::Answer(FixChecks {
                reproduction_test: TestStatus::Passed,
                reproduction_test_unchanged: CheckStatus::Passed,
                previously_green_tests: CheckStatus::Passed,
                lint: CheckStatus::Passed,
                typecheck: CheckStatus::Passed,
            })],
        });
        let forge = MemoryForge::scripted(ForgeScript::default());
        let events = MemoryEventStore::new();
        let clock = StepClock::new(1_000, 10);
        let ids = SequentialIds::new();
        let report = DebugTicket {
            agent: &agent,
            verifier: &verifier,
            forge: &forge,
            git: &world.git,
            events: &events,
            evidence: &world.evidence,
            clock: &clock,
            ids: &ids,
        }
        .run(DebugRequest {
            ticket: ticket(),
            base: sha(),
            repo: world.config.repo.clone(),
            // Room for a job charged the cap after three charged COST.
            budget: Budget {
                cost_micro_usd: 2 * CAP,
                duration_ms: 600_000,
            },
            patch_limits: PatchLimits::DEFAULT,
            previous: None,
        })
        .expect("a finished run");
        let log = events.load(report.run.id()).expect("the log");
        let (replayed, _) = boneli_app::replay(report.run.id(), &log).expect("replays");
        assert_eq!(replayed, report.run);
        (report, log.events)
    }

    /// `DebugTicket` over this adapter logs every agent job's transcript as
    /// the reference the adapter stored, which resolves in the one
    /// `Evidence` store; a fix job that exits 3 logs its `JobFailed` with
    /// its stored transcript (ADR-069, D3 and D6).
    #[test]
    fn debug_ticket_logs_every_transcript() {
        use boneli_domain::{EventKind, Outcome, RunEvent, Stage};
        let world = scripted(delivering);
        let (report, events) = debug_ticket(&world);
        assert!(
            matches!(report.run.stage(), Stage::Done(Outcome::Delivered { .. })),
            "{:?}",
            report.run.stage()
        );
        let named: Vec<&Transcript> = events.iter().filter_map(RunEvent::transcript).collect();
        assert_eq!(named.len(), 4, "{events:?}");
        let kept: Vec<_> = report.run.transcripts().iter().map(|t| t.job).collect();
        assert_eq!(
            kept,
            [
                EventKind::TriageFinished,
                EventKind::ReproductionWritten,
                EventKind::RootCauseProposed,
                EventKind::FixWritten,
            ]
        );
        for (entry, transcript) in report.run.transcripts().iter().zip(&named) {
            assert_eq!(&&entry.transcript, transcript);
            let Transcript::Stored(reference) = transcript else {
                panic!("{transcript:?}");
            };
            let content = world.evidence.get(reference).expect("resolves");
            assert!(content.starts_with(b"{\"type\":\"system\""));
        }
        // The fix job exits 3 after the model ran.
        let world = scripted(|kind| match kind {
            JobKind::Fix => exiting(3),
            _ => delivering(kind),
        });
        let (report, events) = debug_ticket(&world);
        let Some(RunEvent::JobFailed { transcript, .. }) = events.last() else {
            panic!("{events:?}");
        };
        assert!(
            matches!(
                report.run.stage(),
                Stage::Done(Outcome::JobFailed {
                    awaiting: EventKind::FixWritten,
                    ..
                })
            ),
            "{:?}",
            report.run.stage()
        );
        let Transcript::Stored(reference) = transcript else {
            panic!("{transcript:?}");
        };
        world.evidence.get(reference).expect("resolves");
        assert_eq!(
            report.run.transcripts().last().map(|t| &t.transcript),
            Some(transcript)
        );
    }

    #[test]
    fn fix_diff_is_against_the_base_and_holds_the_test() {
        let world = scripted(succeeding);
        let agent = world.agent();
        let written = fix(&agent).expect("fix");
        let tree = applied(&world, &written.content);
        assert_eq!(tree["notes.txt"], b"one\nchecked\n");
        assert_eq!(tree[TEST_PATH], b"assert\n");
        assert_eq!(tree["src/a.rs"], b"let x = 1;\n");
        // The pod started from the base with the test applied.
        let specs = lock(&world.sandbox.specs);
        let started = boneli_memory::unpack_tree(specs[0].workspace.as_bytes()).expect("tree");
        assert!(started.contains_key(&tree_path(TEST_PATH)));
        // The request names the test's paths.
        let request = request_file(&world);
        assert!(request.contains("\"tests/repro.test\""), "{request}");
    }

    /// The request file the writers wrote in the last job.
    fn request_file(world: &World) -> String {
        world
            .commands()
            .iter()
            .filter(|c| c.args.last().map(String::as_str) == Some("/tmp/boneli/request.json"))
            .map(|c| c.environment[1].1.clone())
            .collect()
    }

    #[test]
    fn unchanged_workspace_fails_the_job() {
        let world = scripted(|kind| Claude {
            writes: Vec::new(),
            ..succeeding(kind)
        });
        let agent = world.agent();
        for kind in [JobKind::Reproduction, JobKind::Fix] {
            let failure = failure(&agent, kind);
            assert!(
                failure.detail().contains("the job changed nothing"),
                "{failure:?}"
            );
            assert!(failure.detail().starts_with("exit status 0; transcript "));
            assert_eq!(failure.cost_micro_usd(), COST);
        }
        // The fix job starts from the test: an unchanged export is the
        // test alone, which is not a change either.
        assert!(world.all_destroyed());
    }

    #[test]
    fn test_that_does_not_apply_fails_before_the_pod() {
        let world = scripted(succeeding);
        let agent = world.agent();
        let failure = agent
            .write_fix(&FixRequest {
                ticket: ticket(),
                base: sha(),
                test: b"not a diff".to_vec(),
                analysis: b"x".to_vec(),
            })
            .expect_err("refused");
        assert!(
            failure
                .detail()
                .contains("the reproduction test does not apply to the base commit"),
            "{failure:?}"
        );
        assert_eq!(failure.cost_micro_usd(), 0);
        assert_eq!(failure.transcript(), &Transcript::NotRun);
        assert!(lock(&world.sandbox.specs).is_empty());
        assert!(agent.records().is_empty());
    }

    /// Every failure before the claude exec names no transcript and leaves
    /// no record: a writer that fails, a pod that cannot be created, a
    /// base that cannot be fetched (ADR-069, D6).
    #[test]
    fn failures_before_claude_name_no_transcript() {
        let world = world_with(succeeding, |_| {}, ExitStatus::Code(1), files());
        let agent = world.agent();
        for kind in JobKind::ALL {
            let failure = failure(&agent, kind);
            assert_eq!(failure.transcript(), &Transcript::NotRun, "{failure:?}");
            assert_eq!(failure.cost_micro_usd(), 0);
        }
        assert!(agent.records().is_empty());
        assert!(world.claude_execs().is_empty());
        let mut files = files();
        files.insert(tree_path(".boneli-claude-code/x"), b"x".to_vec());
        let world = world_with(succeeding, |_| {}, ExitStatus::Code(0), files);
        let failure = triage(&world.agent()).expect_err("refused");
        assert!(failure.detail().starts_with("creating the pod failed: "));
        assert_eq!(failure.transcript(), &Transcript::NotRun);
        let world = scripted(succeeding);
        let agent = world.agent();
        let failure = agent
            .triage(&TriageRequest {
                ticket: ticket(),
                base: CommitSha::parse(&"f".repeat(40)).expect("sha"),
                previous: None,
            })
            .expect_err("unknown base");
        assert!(
            failure
                .detail()
                .starts_with("fetching the base commit failed")
        );
        assert_eq!(failure.transcript(), &Transcript::NotRun);
        assert!(agent.records().is_empty());
    }

    /// Every failure after claude ran names the record's stored transcript:
    /// a nonzero exit, a kill by signal, a timeout, and with exit 0 an
    /// unchanged workspace (the code-writing jobs) or output that does not
    /// parse (triage, root cause). A playbook text in a question is
    /// `playbook_text_in_a_question_fails_the_job`.
    #[test]
    fn every_failure_after_claude_names_its_transcript() {
        let ends: [(&str, Box<Script>); 4] = [
            (
                "exit status 1",
                Box::new(|kind| Claude {
                    status: ExitStatus::Code(1),
                    ..succeeding(kind)
                }),
            ),
            (
                "killed by signal 9",
                Box::new(|kind| Claude {
                    status: ExitStatus::Signal(9),
                    ..succeeding(kind)
                }),
            ),
            (
                "timed out after 60000 ms",
                Box::new(|kind| Claude {
                    runs_ms: WALL_MS + 1,
                    ..succeeding(kind)
                }),
            ),
            (
                "exit status 0",
                Box::new(|kind| Claude {
                    writes: Vec::new(),
                    stdout: transcript(Some("{}")),
                    ..succeeding(kind)
                }),
            ),
        ];
        for (status, claude) in ends {
            let world = scripted(claude);
            let agent = world.agent();
            for kind in JobKind::ALL {
                let failure = failure(&agent, kind);
                assert!(failure.detail().starts_with(status), "{failure:?}");
                let records = agent.records();
                let record = records.last().expect("a record");
                assert_eq!(record.job, kind);
                let content = stored(&world, record, failure.transcript());
                assert!(content.starts_with(b"{\"type\":\"system\""), "{status}");
            }
        }
    }

    #[test]
    fn reserved_path_in_the_repository_fails_the_job() {
        let mut files = files();
        files.insert(tree_path(".boneli-claude-code/x"), b"x".to_vec());
        let world = world_with(succeeding, |_| {}, ExitStatus::Code(0), files);
        let agent = world.agent();
        let failure = triage(&agent).expect_err("refused");
        assert!(failure.detail().starts_with("creating the pod failed: "));
        assert!(
            failure.detail().contains("overlaps the workspace file"),
            "{failure:?}"
        );
        assert_eq!(failure.cost_micro_usd(), 0);
        assert!(lock(&world.sandbox.created).is_empty());
        // Look-alikes of the layer's name are ordinary repository files:
        // claude is given the layer's paths as exact ASCII constants.
        for look_alike in [
            ".boneli-claude-c\u{043E}de/config/settings.json",
            ".boneli-claude-code\u{200D}/config/settings.json",
        ] {
            let mut tree = super::tests::files();
            tree.insert(tree_path(look_alike), b"{}".to_vec());
            let world = world_with(succeeding, |_| {}, ExitStatus::Code(0), tree);
            let report = triage(&world.agent()).expect(look_alike);
            assert_eq!(report.verdict, TriageVerdict::Ready);
            let specs = lock(&world.sandbox.specs);
            let started = boneli_memory::unpack_tree(specs[0].workspace.as_bytes()).expect("tree");
            assert!(started.contains_key(&tree_path(look_alike)));
        }
    }

    #[test]
    fn failure_detail_redacts_the_system_text() {
        // A sandbox error that echoes the claude exec's argv, which holds
        // the system text and the task: the detail carries their markers.
        let mut world = scripted(succeeding);
        world.sandbox.echo_argv = true;
        let agent = world.agent();
        let failure = triage(&agent).expect_err("the exec failed");
        let triage_playbook = world.config.playbooks.triage();
        let detail = failure.detail();
        assert!(detail.contains("--append-system-prompt"), "{detail}");
        assert!(!detail.contains(&triage_playbook.system), "{detail}");
        assert!(!detail.contains(&triage_playbook.task), "{detail}");
        assert!(detail.contains("[playbook t 1]"), "{detail}");
        assert_eq!(failure.cost_micro_usd(), CAP);
        // Error output that echoes the system text: the same.
        let system = triage_playbook.system.clone();
        let sandbox = rescripted_stderr(&world, format!("usage: {system}\n").into_bytes());
        let world = World { sandbox, ..world };
        let failure = triage(&world.agent()).expect_err("exit 1");
        assert!(!failure.detail().contains(&system), "{failure:?}");
        assert!(failure.detail().contains("[playbook t 1]"), "{failure:?}");
    }

    #[test]
    fn every_pod_is_destroyed() {
        // The scan failure (a token in the export) is checked in
        // `token_in_workspace_fails_the_job`, which needs the world's token.
        let cases: Vec<(&str, Box<Script>)> = vec![
            ("success", Box::new(succeeding)),
            ("exit status 3", Box::new(|_| exiting(3))),
            (
                "timeout",
                Box::new(|kind| Claude {
                    runs_ms: WALL_MS + 1,
                    ..succeeding(kind)
                }),
            ),
            (
                "output cap",
                Box::new(|kind| Claude {
                    stdout: vec![b'x'; OUTPUT_BYTES as usize + 1],
                    ..succeeding(kind)
                }),
            ),
            (
                "parse failure",
                Box::new(|kind| Claude {
                    stdout: b"not json\n".to_vec(),
                    ..succeeding(kind)
                }),
            ),
        ];
        for (name, claude) in cases {
            let world = scripted(claude);
            let agent = world.agent();
            for kind in JobKind::ALL {
                let _ = match kind {
                    JobKind::Triage => triage(&agent).map(|_| ()),
                    JobKind::Reproduction => reproduction(&agent).map(|_| ()),
                    JobKind::RootCause => cause(&agent).map(|_| ()),
                    JobKind::Fix => fix(&agent).map(|_| ()),
                };
            }
            assert_eq!(lock(&world.sandbox.created).len(), 4, "{name}");
            assert!(world.all_destroyed(), "{name}");
        }
        // A writer that fails: no claude exec, the pod destroyed anyway.
        let world = world_with(succeeding, |_| {}, ExitStatus::Code(2), files());
        let agent = world.agent();
        let failure = triage(&agent).expect_err("writer");
        assert!(
            failure
                .detail()
                .starts_with("writing /tmp/boneli/request.json failed: exit status 2"),
            "{failure:?}"
        );
        assert_eq!(failure.cost_micro_usd(), 0);
        assert!(world.claude_execs().is_empty());
        assert!(agent.records().is_empty());
        assert!(world.all_destroyed());
    }

    #[test]
    fn destroy_failure_fails_the_job() {
        let mut world = scripted(succeeding);
        world.sandbox.fail_destroy = true;
        let agent = world.agent();
        for kind in JobKind::ALL {
            let failure = failure(&agent, kind);
            assert!(
                failure
                    .detail()
                    .contains("destroying the pod failed: the sandbox failed: the pod's cgroup stayed populated"),
                "{failure:?}"
            );
            // Claude ran: the job is charged what it cost.
            assert_eq!(failure.cost_micro_usd(), COST, "{kind:?}");
        }
        // Also after a failure, and before claude ran.
        let mut world = world_with(succeeding, |_| {}, ExitStatus::Code(2), files());
        world.sandbox.fail_destroy = true;
        let failure = triage(&world.agent()).expect_err("writer");
        assert!(failure.detail().contains("; destroying the pod failed"));
        let mut world = scripted(|_| exiting(3));
        world.sandbox.fail_destroy = true;
        let failure = triage(&world.agent()).expect_err("exit");
        assert!(
            failure
                .detail()
                .contains("no result message; destroying the pod failed")
        );
    }

    #[test]
    fn timeout_and_sandbox_failure_are_charged_the_cap() {
        let world = scripted(|kind| Claude {
            runs_ms: WALL_MS + 1,
            ..succeeding(kind)
        });
        let agent = world.agent();
        for kind in JobKind::ALL {
            let failure = failure(&agent, kind);
            assert!(
                failure
                    .detail()
                    .starts_with("timed out after 60000 ms; transcript "),
                "{failure:?}"
            );
            // The transcript carries a cost; a killed exec's is not taken.
            assert_eq!(failure.cost_micro_usd(), CAP);
            assert!(matches!(failure.transcript(), Transcript::Stored(_)));
        }
        assert!(agent.records().iter().all(|r| !r.cost_known));
        let world = scripted(|kind| Claude {
            stdout: vec![b'x'; OUTPUT_BYTES as usize + 1],
            ..succeeding(kind)
        });
        let agent = world.agent();
        let failure = triage(&agent).expect_err("output cap");
        assert!(
            failure
                .detail()
                .starts_with("the claude exec failed; no transcript: "),
            "{failure:?}"
        );
        assert!(failure.detail().contains("passed output_bytes"));
        assert_eq!(failure.cost_micro_usd(), CAP);
        // The exec failed in the sandbox: claude may have run, but there is
        // no transcript to store (ADR-069, D6).
        assert_eq!(failure.transcript(), &Transcript::NotStored);
        let records = agent.records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].transcript, None);
        assert!(!records[0].cost_known);
        // A signal is charged the cap too.
        let world = scripted(|kind| Claude {
            status: ExitStatus::Signal(9),
            ..succeeding(kind)
        });
        let failure = triage(&world.agent()).expect_err("signal");
        assert!(
            failure
                .detail()
                .starts_with("killed by signal 9; transcript ")
        );
        assert_eq!(failure.cost_micro_usd(), CAP);
    }

    #[test]
    fn unknown_cost_is_charged_the_cap() {
        // No result line, exit 0.
        let world = scripted(|kind| Claude {
            stdout: line(r#"{"type":"system","subtype":"init"}"#),
            ..succeeding(kind)
        });
        let agent = world.agent();
        let failure = triage(&agent).expect_err("no result");
        assert!(
            failure.detail().contains("no result message"),
            "{failure:?}"
        );
        assert_eq!(failure.cost_micro_usd(), CAP);
        assert!(!agent.records()[0].cost_known);
        // A nonzero exit with a whole transcript is charged what it cost.
        let world = scripted(|kind| Claude {
            status: ExitStatus::Code(1),
            ..succeeding(kind)
        });
        let failure = triage(&world.agent()).expect_err("exit 1");
        assert!(failure.detail().starts_with("exit status 1; transcript "));
        assert_eq!(failure.cost_micro_usd(), COST);
    }

    #[test]
    fn transcript_store_failure_fails_the_job() {
        let mut world = scripted(succeeding);
        world.evidence.fail = true;
        let agent = world.agent();
        for kind in JobKind::ALL {
            let failure = failure(&agent, kind);
            assert!(
                failure
                    .detail()
                    .starts_with("exit status 0; transcript not stored: "),
                "{failure:?}"
            );
            assert!(failure.detail().contains("storing the transcript failed: "));
            assert_eq!(failure.cost_micro_usd(), COST);
            assert_eq!(failure.transcript(), &Transcript::NotStored);
        }
        assert!(agent.records().iter().all(|r| r.transcript.is_none()));
    }

    #[test]
    fn shim_codes_are_named() {
        for (code, words) in [
            (125, "exit status 125 (the shim's own failure)"),
            (126, "exit status 126 (the shim could not execute claude)"),
            (127, "exit status 127 (the shim found no claude)"),
            (137, "exit status 137 (claude ended by signal 9)"),
            (3, "exit status 3"),
        ] {
            assert_eq!(status_text(ExitStatus::Code(code), 1), words);
            let world = scripted(|_| exiting(code));
            let failure = triage(&world.agent()).expect_err("exit");
            assert!(failure.detail().starts_with(words), "{failure:?}");
        }
        assert_eq!(status_text(ExitStatus::Code(128), 1), "exit status 128");
        assert_eq!(status_text(ExitStatus::Code(193), 1), "exit status 193");
        assert_eq!(
            status_text(ExitStatus::Signal(15), 1),
            "killed by signal 15"
        );
        assert_eq!(status_text(ExitStatus::TimedOut, 7), "timed out after 7 ms");
    }

    /// Every place a value of `command` can hold the token.
    fn token_places(command: &Command, token: &str) -> Vec<String> {
        let mut places = Vec::new();
        if holds_part_of(&command.program, token) {
            places.push("program".to_owned());
        }
        for (k, arg) in command.args.iter().enumerate() {
            if holds_part_of(arg, token) {
                places.push(format!("arg {k}"));
            }
        }
        for (name, value) in &command.environment {
            if holds_part_of(name, token) || holds_part_of(value, token) {
                places.push(name.clone());
            }
        }
        places
    }

    #[test]
    fn token_reaches_only_the_claude_exec_over_the_ports() {
        let service = Command {
            container: container(),
            program: "/usr/bin/postgres".to_owned(),
            args: vec!["-D".to_owned(), "/tmp/data".to_owned()],
            environment: vec![("PGDATA".to_owned(), "/tmp/data".to_owned())],
        };
        let started = service.clone();
        let world = world_with(
            succeeding,
            move |c| c.environment.services = vec![started],
            ExitStatus::Code(0),
            files(),
        );
        let agent = world.agent();
        triage(&agent).expect("triage");
        reproduction(&agent).expect("reproduction");
        cause(&agent).expect("root cause");
        fix(&agent).expect("fix");
        let commands = world.commands();
        let mut claude = 0;
        for command in &commands {
            let places = token_places(command, &world.token);
            if command.program == "/run/boneli/shim" {
                claude += 1;
                assert_eq!(places, ["CLAUDE_CODE_OAUTH_TOKEN"]);
            } else {
                assert!(places.is_empty(), "{places:?} in {}", command.program);
            }
        }
        assert_eq!(claude, 4);
        // The service started as given in each pod.
        let services: Vec<&Command> = commands
            .iter()
            .filter(|c| c.program == "/usr/bin/postgres")
            .collect();
        assert_eq!(services.len(), 4);
        assert!(services.iter().all(|c| **c == service));
        // No pod's workspace holds it.
        for spec in lock(&world.sandbox.specs).iter() {
            assert!(!holds_part_of(
                &String::from_utf8_lossy(spec.workspace.as_bytes()),
                &world.token
            ));
        }
        // The workload variable is in the workload file, not the claude
        // process.
        for command in world.claude_execs() {
            assert!(command.environment.iter().all(|(n, _)| n != "NODE_ENV"));
            assert_eq!(
                command.environment[0],
                ("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned())
            );
        }
        let workload: String = commands
            .iter()
            .filter(|c| c.args.last().map(String::as_str) == Some("/tmp/boneli/workload.env"))
            .take(1)
            .map(|c| c.environment[1].1.clone())
            .collect();
        assert!(workload.ends_with("export NODE_ENV='test'\n"), "{workload}");
    }

    #[test]
    fn service_holding_the_token_is_refused() {
        let token = random_token();
        let value = token.expose().to_owned();
        let holder = |command: Command| {
            let mut config = configured(Access::Subscription(token.clone()));
            config.environment.services = vec![command];
            let git = MemoryGit::default();
            let sandbox = MemorySandbox::default();
            let evidence = MemoryEvidence::new();
            ClaudeCodeAgent::new(config, &git, &sandbox, &evidence).err()
        };
        let plain = Command {
            container: container(),
            program: "/usr/bin/postgres".to_owned(),
            args: Vec::new(),
            environment: Vec::new(),
        };
        assert_eq!(holder(plain.clone()), None);
        for command in [
            Command {
                args: vec![format!("--password={value}")],
                ..plain.clone()
            },
            Command {
                environment: vec![("PGPASSWORD".to_owned(), value.clone())],
                ..plain.clone()
            },
            Command {
                program: format!("/usr/bin/{value}"),
                ..plain.clone()
            },
        ] {
            let problem = holder(command).expect("refused");
            assert_eq!(problem, ConfigProblem::ServiceHoldsToken { index: 0 });
            assert!(!holds_part_of(&problem.to_string(), &value));
        }
        // A base environment holding it is refused through the invocation.
        let mut config = configured(Access::Subscription(token.clone()));
        config
            .environment
            .base_environment
            .push(("PGPASSWORD".to_owned(), value.clone()));
        let (git, sandbox, evidence) = (
            MemoryGit::default(),
            MemorySandbox::default(),
            MemoryEvidence::new(),
        );
        let problem = ClaudeCodeAgent::new(config, &git, &sandbox, &evidence).expect_err("refused");
        assert!(!holds_part_of(&problem.to_string(), &value));
        assert!(problem.to_string().contains("PGPASSWORD"), "{problem}");
        // And no container at all.
        let mut config = configured(Access::Subscription(token));
        config.environment.containers.clear();
        assert_eq!(
            ClaudeCodeAgent::new(config, &git, &sandbox, &evidence).err(),
            Some(ConfigProblem::NoContainers)
        );
    }

    #[test]
    fn token_in_workspace_fails_the_job() {
        for in_name in [false, true] {
            let world = scripted(succeeding);
            // The token is the world's: rescript the fix job to write it.
            let token = world.token.clone();
            let writes = if in_name {
                vec![(
                    relative(&format!("leak-{token}.txt")),
                    Write::File(b"x".to_vec()),
                )]
            } else {
                notes(format!("one\n{token}\n").as_bytes())
            };
            let world = World {
                sandbox: rescripted(&world, JobKind::Fix, writes),
                ..world
            };
            let agent = world.agent();
            let failure = failure(&agent, JobKind::Fix);
            assert!(
                failure
                    .detail()
                    .contains("the exported workspace holds the credential"),
                "{failure:?}"
            );
            assert!(!holds_part_of(failure.detail(), &token));
            assert_eq!(failure.cost_micro_usd(), COST);
            assert!(world.all_destroyed());
        }
    }

    /// `world`'s sandbox with `kind`'s claude writing `writes`; the binary
    /// layer sealed again.
    fn rescripted(world: &World, kind: JobKind, writes: Vec<(RelativePath, Write)>) -> Pods {
        let config = world.config.clone();
        let rebuilt = world_with(
            |k| {
                if k == kind {
                    Claude {
                        writes: writes.clone(),
                        ..succeeding(k)
                    }
                } else {
                    succeeding(k)
                }
            },
            |c| *c = config,
            ExitStatus::Code(0),
            files(),
        );
        rebuilt.sandbox
    }

    #[test]
    fn token_in_stderr_never_reaches_the_detail_over_the_ports() {
        // A token longer than the detail's own prefix: the cut of the error
        // output falls about 480 bytes into it, so a cut before redaction
        // would leave more of it than the detail's later cut removes.
        let token = crate::credential::tests::random_token_text(1024);
        let access = Access::Subscription(crate::OauthToken::new(token.clone()).expect("token"));
        let world = world_with(
            |_| exiting(1),
            |c| c.access = access,
            ExitStatus::Code(0),
            files(),
        );
        let mut stderr = vec![b'e'; boneli_app::MAX_DETAIL_BYTES - 512];
        stderr.extend_from_slice(token.as_bytes());
        let mut world = World {
            sandbox: rescripted_stderr(&world, stderr),
            ..world
        };
        world.config.job_limits.triage.output_bytes = 4 << 20;
        let failure = triage(&world.agent()).expect_err("exit 1");
        assert!(
            failure
                .detail()
                .contains("the credential appeared in the error output")
        );
        assert!(!holds_part_of(failure.detail(), &token));
        assert!(failure.detail().len() <= boneli_app::MAX_DETAIL_BYTES + 64);
    }

    fn rescripted_stderr(world: &World, stderr: Vec<u8>) -> Pods {
        let config = world.config.clone();
        world_with(
            |_| Claude {
                stderr: stderr.clone(),
                ..exiting(1)
            },
            |c| *c = config,
            ExitStatus::Code(0),
            files(),
        )
        .sandbox
    }

    #[test]
    fn records_keep_the_withheld_playbook_lines() {
        use crate::invocation::tests::playbook;
        // A fix system text that ends in a prefix of a marker: the triage
        // task written in place of the `[` comes back from redaction as
        // the whole fix text, so the line is withheld (ADR-053, D3).
        let fix_system =
            "Placeholder fix text for an adapter test, check each line against the notes in [";
        let echoed = format!(
            "Placeholder fix text for an adapter test, check each line against the notes in {}",
            playbook("t").task
        );
        let world = world_with(
            move |kind| {
                let mut stdout = line(&format!(
                    r#"{{"type":"assistant","message":{{"content":[{{"type":"text","text":"{echoed}"}}]}}}}"#
                ));
                stdout.extend(transcript(Some(READY)));
                Claude {
                    stdout,
                    ..succeeding(kind)
                }
            },
            |c| {
                let mut fix = playbook("f");
                fix.system = fix_system.to_owned();
                c.playbooks =
                    Playbooks::new(playbook("t"), playbook("r"), playbook("c"), fix).expect("set");
            },
            ExitStatus::Code(0),
            files(),
        );
        let agent = world.agent();
        triage(&agent).expect("triage");
        let record = &agent.records()[0];
        assert_eq!(record.playbook_lines_withheld, 1);
        let stored = world
            .evidence
            .get(record.transcript.as_ref().expect("stored"))
            .expect("get");
        assert!(!String::from_utf8_lossy(&stored).contains(fix_system));
    }
    #[test]
    fn writers_run_before_services() {
        let service = Command {
            container: container(),
            program: "/usr/bin/svc".to_owned(),
            args: Vec::new(),
            environment: Vec::new(),
        };
        let started = service.clone();
        let world = world_with(
            succeeding,
            move |c| c.environment.services = vec![started],
            ExitStatus::Code(0),
            files(),
        );
        triage(&world.agent()).expect("triage");
        let commands = world.commands();
        let first_service = commands
            .iter()
            .position(|c| *c == service)
            .expect("the service started");
        let last_writer = commands
            .iter()
            .rposition(|c| c.program == "/bin/sh")
            .expect("the writers ran");
        let claude = commands
            .iter()
            .position(|c| c.program == "/run/boneli/shim")
            .expect("claude ran");
        assert!(last_writer < first_service, "{commands:?}");
        assert!(first_service < claude, "{commands:?}");
        // A writer that fails ends the job before any service or claude
        // starts, at cost 0 (a file was already there, ADR-053, D5).
        let started = service.clone();
        let world = world_with(
            succeeding,
            move |c| c.environment.services = vec![started],
            ExitStatus::Code(1),
            files(),
        );
        let agent = world.agent();
        let failure = triage(&agent).expect_err("the writer failed");
        assert!(
            failure
                .detail()
                .contains("writing /tmp/boneli/request.json failed")
        );
        assert_eq!(failure.cost_micro_usd(), 0);
        assert!(world.commands().iter().all(|c| *c != service));
        assert!(world.claude_execs().is_empty());
        assert!(agent.records().is_empty());
        assert!(world.all_destroyed());
    }

    /// A world whose fix job also does `writes`, after the notes edit.
    fn fix_world(writes: Vec<(RelativePath, Write)>) -> World {
        world_with(
            move |kind| {
                let mut claude = succeeding(kind);
                if kind == JobKind::Fix {
                    claude.writes.extend(writes.clone());
                }
                claude
            },
            |_| {},
            ExitStatus::Code(0),
            files(),
        )
    }

    /// The fix of `world` fails for a changed reproduction test, naming
    /// its path and none of its content, charged what it cost.
    fn assert_test_changed(world: &World) {
        let failure = fix(&world.agent()).expect_err("the test changed");
        assert!(
            failure
                .detail()
                .contains("the job changed the reproduction test at tests/repro.test"),
            "{failure:?}"
        );
        assert!(!failure.detail().contains("assert"), "{failure:?}");
        assert_eq!(failure.cost_micro_usd(), COST);
        assert!(world.all_destroyed());
    }

    #[test]
    fn fix_that_edits_the_test_fails() {
        assert_test_changed(&fix_world(vec![(
            relative(TEST_PATH),
            Write::File(b"assert true\n".to_vec()),
        )]));
    }

    /// A test replaced by a symlink or made executable is the pod test
    /// `fix_must_leave_the_test_unchanged_in_the_pod`: the in-memory
    /// snapshot format carries neither symlinks nor modes.
    #[test]
    fn fix_that_deletes_the_test_fails() {
        let world = fix_world(Vec::new());
        let world = World {
            sandbox: Pods {
                drop_on_export: vec![tree_path(TEST_PATH)],
                ..world.sandbox
            },
            ..world
        };
        assert_test_changed(&world);
    }

    /// The fix playbook's system text: written by a command in the pod,
    /// it is raw in the export.
    fn fix_system() -> String {
        playbooks().get(JobKind::Fix).system.clone()
    }

    #[test]
    fn playbook_text_in_the_export_fails_the_job() {
        let world = fix_world(vec![(
            relative("copied.md"),
            Write::File(format!("{}\n", fix_system()).into_bytes()),
        )]);
        let failure = fix(&world.agent()).expect_err("a playbook text");
        assert!(
            failure
                .detail()
                .contains("the exported workspace holds a playbook text"),
            "{failure:?}"
        );
        assert!(!failure.detail().contains(&fix_system()));
        assert_eq!(failure.cost_micro_usd(), COST);
    }

    /// `TestGit` whose diffs carry `extra` too: a rendering that joins what
    /// no single exported file holds.
    struct JoiningGit<'g> {
        inner: &'g TestGit,
        extra: Vec<u8>,
    }

    impl Git for JoiningGit<'_> {
        fn fetch_base(&self, repo: &RepoUrl, base: &CommitSha) -> Result<CheckoutId, GitError> {
            self.inner.fetch_base(repo, base)
        }
        fn read(
            &self,
            checkout: &CheckoutId,
            path: &RelativePath,
        ) -> Result<Option<Vec<u8>>, GitError> {
            self.inner.read(checkout, path)
        }
        fn files(&self, checkout: &CheckoutId) -> Result<boneli_app::TreeFiles, GitError> {
            self.inner.files(checkout)
        }
        fn with_files(
            &self,
            checkout: &CheckoutId,
            files: &[(RelativePath, Vec<u8>)],
        ) -> Result<CheckoutId, GitError> {
            self.inner.with_files(checkout, files)
        }
        fn snapshot(&self, checkout: &CheckoutId) -> Result<Vec<u8>, GitError> {
            self.inner.snapshot(checkout)
        }
        fn diff(&self, checkout: &CheckoutId, workspace: &[u8]) -> Result<Vec<u8>, GitError> {
            let mut diff = self.inner.diff(checkout, workspace)?;
            diff.extend_from_slice(&self.extra);
            Ok(diff)
        }
        fn apply(&self, checkout: &CheckoutId, diff: &[u8]) -> Result<CheckoutId, GitError> {
            self.inner.apply(checkout, diff)
        }
        fn patch_between(
            &self,
            base: &CheckoutId,
            after: &CheckoutId,
        ) -> Result<Result<Patch, UnreadablePath>, GitError> {
            self.inner.patch_between(base, after)
        }
        fn push(
            &self,
            checkout: &CheckoutId,
            branch: &BranchName,
            commit: &CommitInfo,
        ) -> Result<CommitSha, GitError> {
            self.inner.push(checkout, branch, commit)
        }
    }

    #[test]
    fn playbook_text_in_the_diff_fails_the_job() {
        let world = scripted(succeeding);
        let system = playbooks().get(JobKind::Reproduction).system.clone();
        let git = JoiningGit {
            inner: &world.git,
            extra: system.clone().into_bytes(),
        };
        let agent =
            ClaudeCodeAgent::new(world.config.clone(), &git, &world.sandbox, &world.evidence)
                .expect("agent");
        let failure = reproduction(&agent).expect_err("a playbook text");
        assert!(
            failure.detail().contains("the diff holds a playbook text"),
            "{failure:?}"
        );
        assert!(!failure.detail().contains(&system));
        assert_eq!(failure.cost_micro_usd(), COST);
    }

    /// A world whose fix system text ends in a prefix of a marker, so that
    /// redaction of the transcript rebuilds it from `echoed` (the prefix
    /// and the triage task), as in `records_keep_the_withheld_playbook_lines`:
    /// the one way a playbook text reaches a returned value, which the
    /// transcript reader has redacted.
    fn rebuilt_world(structured: impl Fn(&str) -> String + 'static) -> (World, String) {
        use crate::invocation::tests::playbook;
        let prefix =
            "Placeholder fix text for an adapter test, check each line against the notes in ";
        let fix_system = format!("{prefix}[");
        let echoed = format!("{prefix}{}", playbook("t").task);
        let output = structured(&echoed);
        let system = fix_system.clone();
        let world = world_with(
            move |kind| Claude {
                stdout: transcript(Some(&output)),
                ..succeeding(kind)
            },
            move |c| {
                let mut fix = playbook("f");
                fix.system = system;
                c.playbooks =
                    Playbooks::new(playbook("t"), playbook("r"), playbook("c"), fix).expect("set");
            },
            ExitStatus::Code(0),
            files(),
        );
        (world, fix_system)
    }

    #[test]
    fn playbook_text_in_a_question_fails_the_job() {
        let (world, text) = rebuilt_world(|echoed| {
            format!(r#"{{"verdict":"needs_information","questions":["Which one?","{echoed}"]}}"#)
        });
        let failure = triage(&world.agent()).expect_err("a playbook text");
        assert!(
            failure
                .detail()
                .contains("a question holds a playbook text"),
            "{failure:?}"
        );
        assert!(!failure.detail().contains(&text));
        assert_eq!(failure.cost_micro_usd(), COST);
        assert!(matches!(failure.transcript(), Transcript::Stored(_)));
    }

    #[test]
    fn playbook_text_in_the_analysis_fails_the_job() {
        let (world, text) = rebuilt_world(|echoed| {
            format!(
                r#"{{"analysis":"{echoed}","citations":[{{"path":"src/a.rs","line":1,"quote":"let x = 1;"}}]}}"#
            )
        });
        let failure = cause(&world.agent()).expect_err("a playbook text");
        assert!(
            failure
                .detail()
                .contains("the analysis holds a playbook text"),
            "{failure:?}"
        );
        assert!(!failure.detail().contains(&text));
        assert_eq!(failure.cost_micro_usd(), COST);
    }

    #[test]
    fn playbook_text_in_a_citation_fails_the_job() {
        let (world, text) = rebuilt_world(|echoed| {
            format!(
                r#"{{"analysis":"x is one","citations":[{{"path":"src/a.rs","line":1,"quote":"{echoed}"}}]}}"#
            )
        });
        let failure = cause(&world.agent()).expect_err("a playbook text");
        assert!(
            failure
                .detail()
                .contains("a citation holds a playbook text"),
            "{failure:?}"
        );
        assert!(!failure.detail().contains(&text));
        assert_eq!(failure.cost_micro_usd(), COST);
    }
}
