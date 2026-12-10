//! One job in its pod, shared by the debugging agent ([`ClaudeCodeAgent`],
//! ADR-053) and the environment builder ([`ClaudeCodeBuilder`], ADR-072
//! D11): the workspace from the `Git` port, `create`, the writers, the
//! services, the claude exec under the shim, the export of a code-writing
//! job, `destroy` (always; its error joins the detail), the scans for the
//! token and the playbook texts, the transcript into the `Evidence` port,
//! and the charge (ADR-053, D1 to D10). The jobs differ only in their
//! playbook, their limits, their request file and how their result is
//! read, which the callers give.
//!
//! [`ClaudeCodeAgent`]: crate::ClaudeCodeAgent
//! [`ClaudeCodeBuilder`]: crate::ClaudeCodeBuilder

use std::sync::{Mutex, MutexGuard, PoisonError};

use boneli_app::{
    Broker, BrokerName, CheckoutId, Evidence, ExecResult, ExitStatus, Git, JobFailure, Limits,
    Phase, Refusals, RepoUrl, Sandbox, SandboxError, SandboxId, SandboxSpec, WorkspaceBytes,
    Written,
};
use boneli_domain::{CommitSha, EvidenceRef, Transcript};
use boneli_workspace::{DEFAULT_MAX_NODES, Workspace};

use crate::agent::{ConfigProblem, Environment, JobRecord};
use crate::credential::{Access, Redactor};
use crate::invocation::{EGRESS_BROKER, Invocation, InvocationConfig, JobKind, Playbook, Tools};
use crate::layer::{BinaryLayer, TreeRule};
use crate::stream::{ResultMessage, judge, line_limits, read_transcript};

/// Locks a mutex, recovering a poisoned one: a record list is never left
/// half-written.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What both adapters are built from besides their playbooks and limits.
pub(crate) struct Common<'c> {
    /// The repository every job works on.
    pub(crate) repo: &'c RepoUrl,
    /// The credential.
    pub(crate) access: &'c Access,
    /// The pod.
    pub(crate) environment: &'c Environment,
    /// The sealed Claude Code binary.
    pub(crate) binary: &'c BinaryLayer,
    /// The egress proxy's socket on the host.
    pub(crate) egress_socket: &'c str,
    /// The shim's loopback forwarder port.
    pub(crate) proxy_port: u16,
    /// The shim in the pod.
    pub(crate) shim_path: &'c str,
    /// `--model`.
    pub(crate) model: &'c str,
    /// `--max-turns`.
    pub(crate) max_turns: u32,
    /// The per-job cap in micro-USD.
    pub(crate) max_job_cost_micro_usd: u64,
}

/// One job's inputs.
pub(crate) struct JobSpec<'r> {
    /// The job.
    pub(crate) kind: JobKind,
    /// Its playbook.
    pub(crate) playbook: &'r Playbook,
    /// The limits of its writers and its claude exec.
    pub(crate) limits: Limits,
    /// The commit its workspace starts from.
    pub(crate) base: &'r CommitSha,
    /// The reproduction test, applied to the base before the pod.
    pub(crate) test: Option<&'r [u8]>,
    /// Its request file, from the paths the test touches (none without a
    /// test); an error is a failure before the pod.
    pub(crate) request: &'r dyn Fn(&[String]) -> Result<String, String>,
}

/// The jobs of one adapter over its ports.
pub(crate) struct PodJobs<'a> {
    repo: RepoUrl,
    environment: Environment,
    binary: BinaryLayer,
    egress_socket: String,
    cap: u64,
    pub(crate) invocation: Invocation,
    pub(crate) redactor: Redactor,
    git: &'a dyn Git,
    sandbox: &'a dyn Sandbox,
    evidence: &'a dyn Evidence,
    records: Mutex<Vec<JobRecord>>,
}

/// What a job that ran cleanly hands to its method.
pub(crate) struct Done {
    pub(crate) result: ResultMessage,
    /// The checkouts: the base, and where the job started.
    base: CheckoutId,
    start: CheckoutId,
    /// The exported workspace of a code-writing job.
    export: Option<Vec<u8>>,
    /// The paths the reproduction test changes, which a fix must leave as
    /// they are.
    test_paths: Vec<String>,
    pub(crate) charged: u64,
    /// The status text with the transcript's reference.
    status: String,
    /// The stored transcript: a job that ran cleanly always has one.
    pub(crate) transcript: EvidenceRef,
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
pub(crate) fn status_text(status: ExitStatus, wall_ms: u64) -> String {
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

impl<'a> PodJobs<'a> {
    /// The jobs of `common` with `playbooks` over these ports, or the
    /// first rule the configuration breaks.
    pub(crate) fn new<'p>(
        common: Common<'_>,
        playbooks: impl IntoIterator<Item = &'p Playbook>,
        git: &'a dyn Git,
        sandbox: &'a dyn Sandbox,
        evidence: &'a dyn Evidence,
    ) -> Result<PodJobs<'a>, ConfigProblem> {
        let redactor = Redactor::new(common.access, playbooks).map_err(ConfigProblem::Playbook)?;
        let container = common
            .environment
            .containers
            .first()
            .ok_or(ConfigProblem::NoContainers)?
            .name
            .clone();
        let invocation = Invocation::new(InvocationConfig {
            container,
            shim_path: common.shim_path,
            claude_path: &common.binary.program,
            proxy_port: common.proxy_port,
            model: common.model,
            max_turns: common.max_turns,
            budget_micro_usd: common.max_job_cost_micro_usd,
            access: common.access,
            base_environment: &common.environment.base_environment,
            redactor: &redactor,
        })
        .map_err(ConfigProblem::Invocation)?;
        for (index, service) in common.environment.services.iter().enumerate() {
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
        Ok(PodJobs {
            repo: common.repo.clone(),
            environment: common.environment.clone(),
            binary: common.binary.clone(),
            egress_socket: common.egress_socket.to_owned(),
            cap: common.max_job_cost_micro_usd,
            invocation,
            redactor,
            git,
            sandbox,
            evidence,
            records: Mutex::new(Vec::new()),
        })
    }

    /// Every job that reached the claude exec, in order.
    pub(crate) fn records(&self) -> Vec<JobRecord> {
        lock(&self.records).clone()
    }

    /// A failure detail as it may leave the adapter: the token and the
    /// playbook texts replaced, cut to the detail cap after that.
    pub(crate) fn clean(&self, detail: &str) -> String {
        self.redactor.stderr_detail(detail.as_bytes())
    }

    /// A failure before claude ran: nothing was spent, and no transcript
    /// exists (`NotRun`, the default of `JobFailure::new`).
    pub(crate) fn before(&self, detail: &str) -> JobFailure {
        JobFailure::new(&self.clean(detail), "", 0)
    }

    /// The pod of a job: the environment's containers and limits, the
    /// workspace, the environment's layers plus the binary's, the egress
    /// broker.
    fn spec(&self, workspace: Vec<u8>) -> Result<SandboxSpec, JobFailure> {
        let environment = &self.environment;
        let name = BrokerName::parse(EGRESS_BROKER)
            .map_err(|e| self.before(&format!("the egress broker's name: {e}")))?;
        let mut dependencies = environment.dependencies.clone();
        dependencies.push(self.binary.layer.clone());
        Ok(SandboxSpec {
            phase: Phase::Agent,
            containers: environment.containers.clone(),
            workspace: WorkspaceBytes::new(workspace),
            dependencies,
            brokers: vec![Broker {
                name,
                socket: self.egress_socket.clone(),
            }],
            limits: environment.limits,
            user: environment.user,
        })
    }

    /// The writers, the services, the claude exec and the export, in the
    /// pod `id`. The writers run first, so no process of the pod's uid
    /// runs while they create the job's files: the order, not the writers'
    /// own checks, keeps a planted path out (ADR-053, D2).
    fn in_pod(&self, id: &SandboxId, job: &JobSpec<'_>, request: &str) -> InPod {
        let limits = job.limits;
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
        for (index, service) in self.environment.services.iter().enumerate() {
            if let Err(e) = self.sandbox.start(id, service) {
                return InPod::Setup(format!("starting service {index} failed: {e}"));
            }
        }
        let command = self.invocation.claude_command(job.kind, job.playbook);
        let exec = self.sandbox.exec(id, &command, &limits);
        let export =
            (exec.is_ok() && job.kind.tools() == Tools::Write).then(|| self.sandbox.export(id));
        InPod::Ran { exec, export }
    }

    /// Runs one job to the point where its method reads the result.
    pub(crate) fn run(&self, job: &JobSpec<'_>) -> Result<Done, JobFailure> {
        let base = self
            .git
            .fetch_base(&self.repo, job.base)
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
        let request = (job.request)(&test_paths).map_err(|e| self.before(&e))?;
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
        let in_pod = self.in_pod(&id, job, &request);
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
                .judged(job, base, start, exec, export, destroy_problem)
                .map(|done| Done { test_paths, ..done }),
        }
    }

    /// Reads, scans and stores what the claude exec left, and decides
    /// whether the job failed and what it is charged.
    fn judged(
        &self,
        job: &JobSpec<'_>,
        base: CheckoutId,
        start: CheckoutId,
        exec: Result<ExecResult, SandboxError>,
        export: Option<Result<Vec<u8>, SandboxError>>,
        destroy_problem: Option<String>,
    ) -> Result<Done, JobFailure> {
        let cap = self.cap;
        let kind = job.kind;
        let limits = job.limits;
        let playbook = job.playbook;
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
    pub(crate) fn after(&self, done: &Done, detail: &str) -> JobFailure {
        JobFailure::new(&self.clean(detail), &done.status, done.charged)
            .with_transcript(Transcript::Stored(done.transcript.clone()))
    }

    /// The diff of a code-writing job: against its start, which must not
    /// be empty and must leave every path of the reproduction test as it
    /// was, and against the base, which is returned.
    pub(crate) fn written(&self, done: &Done) -> Result<Written, JobFailure> {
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

impl PodJobs<'_> {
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
