//! One job in its pod, shared by the debugging agent ([`ClaudeCodeAgent`],
//! ADR-053), the environment builder ([`ClaudeCodeBuilder`], ADR-072
//! D11) and the contamination probe ([`ClaudeCodeGuesser`], ADR-115 D1):
//! the workspace from the `Git` port, or an empty one ([`Start`]), the pod, the writers, the
//! claude exec under the shim, the export of a code-writing job, the end
//! of the pod (always; its error joins the detail), the scans for the
//! token and the playbook texts, the transcript into the `Evidence` port,
//! and the charge (ADR-053, D1 to D10). The jobs differ only in their
//! playbook, their limits, their request file and how their result is
//! read, which the callers give.
//!
//! The pod comes one of two ways ([`Pods`], ADR-098): the adapter creates
//! it from an [`Environment`] and starts its services after the writers
//! (`Own`, ADR-053 D10), or a composition root opens it, a replica pod
//! with its services, setup and data, and hands it over (`Provided`).
//!
//! [`ClaudeCodeAgent`]: crate::ClaudeCodeAgent
//! [`ClaudeCodeBuilder`]: crate::ClaudeCodeBuilder
//! [`ClaudeCodeGuesser`]: crate::ClaudeCodeGuesser

use std::fmt;
use std::rc::Rc;
use std::sync::{Mutex, MutexGuard, PoisonError};

use boneli_app::{
    Broker, BrokerName, CheckoutId, ContainerName, Evidence, ExecResult, ExitStatus, FaultOrigin,
    Git, JobFailure, LayerRef, Limits, Phase, Refusals, RepoUrl, Sandbox, SandboxError, SandboxId,
    SandboxSpec, WorkspaceBytes, Written,
};
use boneli_domain::{CommitSha, EntryKind, EvidenceRef, Patch, Transcript};
use boneli_workspace::{DEFAULT_MAX_NODES, Workspace};

use crate::agent::{ConfigProblem, Environment, JobRecord};
use crate::credential::{Access, Redactor};
use crate::invocation::{
    EGRESS_BROKER, FixedConfig, FixedInvocation, Invocation, InvocationProblem, JobKind, Playbook,
    Tools,
};
use crate::layer::{BinaryLayer, TreeRule};
use crate::stream::{ResultMessage, judge, line_limits, read_transcript};

/// The pods of the jobs, opened and closed by a composition root
/// ([`Pods::Provided`], ADR-098): a replica's pod with its services
/// running, its setup and data steps done and its first container's
/// scratch storage emptied.
///
/// **The contract** (ADR-098, D2), which replaces ADR-053 D10's "the
/// writers before the services" for these pods: when `open` returns, no
/// process of the pod can reach the first container's `/tmp`, so nothing
/// runs while the writers create `/tmp/boneli` and its files. The pod has
/// no service in its first container, no process an exec of the open
/// started is alive, and every other container has a `/tmp` of its own;
/// the first container's `/tmp` and `/dev/shm` are empty but for the
/// folders the replica's suites name. A provider that leaves anything at
/// `/tmp/boneli` fails the job at its first writer.
///
/// The pod is one of the `Sandbox` port the adapter was built with: the
/// adapter runs its writers, claude and the export through that port on
/// [`JobPod::sandbox`].
///
/// No `Send` or `Sync` bound, and [`Pods::Provided`] holds it in an `Rc`:
/// the adapter calls it from the thread that runs the job, as it calls
/// its ports, and the replica adapter a provider wraps (`ReplicaPods`) is
/// neither (ADR-098, D1).
pub trait JobPods {
    /// Opens the pod of one job of `job` on `workspace`, with `layers`
    /// mounted read-only after the provider's own (the binary's layer)
    /// and `egress` as its one broker beside the provider's own. Nothing
    /// it gets holds the token. The error is a detail for the job's
    /// failure: whatever it says is redacted before it leaves the adapter.
    fn open(
        &self,
        job: JobKind,
        workspace: WorkspaceBytes,
        layers: &[LayerRef],
        egress: Broker,
    ) -> Result<JobPod, String>;

    /// Ends the pod `pod` of an earlier `open`. The adapter calls it once
    /// for every pod `open` gave, whatever happened in it; an error fails
    /// the job, as a failed `destroy` does (ADR-053, D10).
    fn close(&self, pod: &SandboxId) -> Result<(), String>;
}

/// A pod [`JobPods::open`] gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobPod {
    /// The pod in the adapter's `Sandbox` port.
    pub sandbox: SandboxId,
    /// Its first container, which holds the workspace; the writers and
    /// claude run in it.
    pub container: ContainerName,
    /// Its base environment: the first container's image `Env` with the
    /// replica's `[agent] environment` laid over it, each name once (a
    /// name both set takes the `[agent]` value; ADR-098, D3), since a name
    /// given twice is refused. The adapter checks it under
    /// ADR-053 D5's rules for every job before the writers run; a refused
    /// entry fails the job before claude, at cost 0.
    pub base_environment: Vec<(String, String)>,
}

/// Where a job's pod comes from (ADR-098, D1).
#[derive(Clone)]
pub enum Pods {
    /// The adapter creates each pod from this environment, as ADR-053
    /// D10 has it: the writers, then the environment's services.
    Own(Environment),
    /// A composition root opens and closes each pod.
    Provided(Rc<dyn JobPods>),
}

impl fmt::Debug for Pods {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Pods::Own(environment) => f.debug_tuple("Own").field(environment).finish(),
            Pods::Provided(_) => f.write_str("Provided(..)"),
        }
    }
}

/// Locks a mutex, recovering a poisoned one: a record list is never left
/// half-written.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What every adapter is built from besides its playbooks and limits.
pub(crate) struct Common<'c> {
    /// The repository every job works on; `None` for an adapter whose
    /// jobs all start from an empty workspace ([`Start::Empty`]).
    pub(crate) repo: Option<&'c RepoUrl>,
    /// The credential.
    pub(crate) access: &'c Access,
    /// The pods.
    pub(crate) pods: &'c Pods,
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
    /// `ClaudeCodeConfig::one_model`.
    pub(crate) one_model: bool,
    /// `--max-turns`.
    pub(crate) max_turns: u32,
    /// The per-job cap in micro-USD.
    pub(crate) max_job_cost_micro_usd: u64,
}

/// The checkouts of a job on a commit and what its reproduction test is.
struct Checkouts {
    /// The base.
    base: CheckoutId,
    /// Where the job starts: the base with the test applied.
    start: CheckoutId,
    /// The paths the test changes, none without one.
    test_paths: Vec<String>,
    /// The file the test adds ([`added_test_file`]).
    added_test: Option<String>,
}

/// The file `patch`, the run's reproduction test against the base, adds:
/// its path when the patch is exactly one new regular file, the one shape
/// the reproduction gate passes (ADR-065, D4). Anything else gives `None`,
/// so a path that exists on the base is never taken for the run's own
/// test, and a citation of it is judged on the base (ADR-128).
fn added_test_file(patch: &Patch) -> Option<String> {
    let [change] = patch.changes.as_slice() else {
        return None;
    };
    match (&change.before, &change.after) {
        (None, Some(after)) if after.kind == EntryKind::File => Some(change.path.clone()),
        _ => None,
    }
}

/// Where a job's workspace starts.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Start<'r> {
    /// The commit's tree from the `Git` port, with the reproduction test
    /// applied to it before the pod when one is given.
    Commit {
        /// The commit.
        base: &'r CommitSha,
        /// The reproduction test.
        test: Option<&'r [u8]>,
    },
    /// An empty workspace: no `Git` call and no repository (the
    /// contamination probe, ADR-115 D1), so nothing of a tree reaches the
    /// pod.
    Empty,
}

/// The workspace of a [`Start::Empty`] job: `boneli-workspace`'s
/// encoding of no entries, the snapshot format of `boneli-git-cli` that
/// the production sandbox (`boneli-sandbox-linux`) reads, as every export
/// this module decodes is (`token_path`).
pub(crate) fn empty_workspace() -> Vec<u8> {
    Workspace::<TreeRule>::default().encode()
}

/// One job's inputs.
pub(crate) struct JobSpec<'r> {
    /// The job.
    pub(crate) kind: JobKind,
    /// Its playbook.
    pub(crate) playbook: &'r Playbook,
    /// The limits of its writers and its claude exec.
    pub(crate) limits: Limits,
    /// Where its workspace starts.
    pub(crate) start: Start<'r>,
    /// Its request file, from the paths the test touches (none without a
    /// test); an error is a failure before the pod.
    pub(crate) request: &'r dyn Fn(&[String]) -> Result<String, String>,
}

/// What a job's commands in the pod are made from besides its [`JobSpec`].
struct Inputs {
    /// The request file.
    request: String,
    /// The file the reproduction test adds, which the root cause job's
    /// schema excludes from the citations (ADR-128).
    added_test: Option<String>,
}

/// Where the adapter's pods come from, checked.
enum Source {
    /// [`Pods::Own`]: the environment and the invocation of its pods,
    /// checked once at construction.
    Own {
        environment: Environment,
        invocation: Box<Invocation>,
    },
    /// [`Pods::Provided`]: each pod's invocation is checked once per job.
    Provided(Rc<dyn JobPods>),
}

/// The jobs of one adapter over its ports.
pub(crate) struct PodJobs<'a> {
    repo: Option<RepoUrl>,
    source: Source,
    binary: BinaryLayer,
    egress_socket: String,
    cap: u64,
    fixed: FixedInvocation,
    pub(crate) redactor: Redactor,
    git: Option<&'a dyn Git>,
    sandbox: &'a dyn Sandbox,
    evidence: &'a dyn Evidence,
    records: Mutex<Vec<JobRecord>>,
}

/// What a job that ran cleanly hands to its method.
pub(crate) struct Done {
    pub(crate) result: ResultMessage,
    /// The checkouts: the base, and where the job started; `None` for a
    /// job that started from an empty workspace.
    base: Option<CheckoutId>,
    start: Option<CheckoutId>,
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
    /// The pod's environment, the writers or the services failed; claude
    /// did not run.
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
    /// first rule the configuration breaks. `git` is `None` for an adapter
    /// whose jobs all start from an empty workspace; a [`Start::Commit`]
    /// job then fails before the pod.
    pub(crate) fn new<'p>(
        common: Common<'_>,
        playbooks: impl IntoIterator<Item = &'p Playbook>,
        git: Option<&'a dyn Git>,
        sandbox: &'a dyn Sandbox,
        evidence: &'a dyn Evidence,
    ) -> Result<PodJobs<'a>, ConfigProblem> {
        let redactor = Redactor::new(common.access, playbooks).map_err(ConfigProblem::Playbook)?;
        let fixed = FixedInvocation::new(FixedConfig {
            shim_path: common.shim_path,
            claude_path: &common.binary.program,
            proxy_port: common.proxy_port,
            model: common.model,
            one_model: common.one_model,
            max_turns: common.max_turns,
            budget_micro_usd: common.max_job_cost_micro_usd,
            access: common.access,
        })
        .map_err(ConfigProblem::Invocation)?;
        let source = match common.pods {
            Pods::Own(environment) => {
                let container = environment
                    .containers
                    .first()
                    .ok_or(ConfigProblem::NoContainers)?
                    .name
                    .clone();
                let invocation = fixed
                    .for_pod(container, &environment.base_environment, &redactor)
                    .map_err(|e| ConfigProblem::Invocation(InvocationProblem::Environment(e)))?;
                for (index, service) in environment.services.iter().enumerate() {
                    let held = redactor.contains_token(service.program.as_bytes())
                        || service
                            .args
                            .iter()
                            .any(|a| redactor.contains_token(a.as_bytes()))
                        || service.environment.iter().any(|(n, v)| {
                            redactor.contains_token(n.as_bytes())
                                || redactor.contains_token(v.as_bytes())
                        });
                    if held {
                        return Err(ConfigProblem::ServiceHoldsToken { index });
                    }
                }
                Source::Own {
                    environment: environment.clone(),
                    invocation: Box::new(invocation),
                }
            }
            Pods::Provided(provider) => Source::Provided(Rc::clone(provider)),
        };
        Ok(PodJobs {
            repo: common.repo.cloned(),
            source,
            binary: common.binary.clone(),
            egress_socket: common.egress_socket.to_owned(),
            cap: common.max_job_cost_micro_usd,
            fixed,
            redactor,
            git,
            sandbox,
            evidence,
            records: Mutex::new(Vec::new()),
        })
    }

    /// The invocation of an adapter's own pods; `None` under
    /// [`Pods::Provided`], where each pod has its own.
    #[cfg(test)]
    pub(crate) fn own_invocation(&self) -> Option<&Invocation> {
        match &self.source {
            Source::Own { invocation, .. } => Some(invocation),
            Source::Provided(_) => None,
        }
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

    /// The egress broker on the egress socket.
    fn egress(&self) -> Result<Broker, JobFailure> {
        let name = BrokerName::parse(EGRESS_BROKER)
            .map_err(|e| self.before(&format!("the egress broker's name: {e}")))?;
        Ok(Broker {
            name,
            socket: self.egress_socket.clone(),
        })
    }

    /// The pod of a job under [`Pods::Own`]: the environment's containers
    /// and limits, the workspace, the environment's layers plus the
    /// binary's, the egress broker.
    fn spec(
        &self,
        environment: &Environment,
        workspace: Vec<u8>,
    ) -> Result<SandboxSpec, JobFailure> {
        let mut dependencies = environment.dependencies.clone();
        dependencies.push(self.binary.layer.clone());
        Ok(SandboxSpec {
            phase: Phase::Agent,
            containers: environment.containers.clone(),
            workspace: WorkspaceBytes::new(workspace),
            dependencies,
            brokers: vec![self.egress()?],
            limits: environment.limits,
            user: environment.user,
        })
    }

    /// The writers, the services of an own pod, the claude exec and the
    /// export, in the pod `id`. In an own pod the writers run first, so no
    /// process of the pod's uid runs while they create the job's files:
    /// the order, not the writers' own checks, keeps a planted path out
    /// (ADR-053, D2). In a provided pod the provider's contract does
    /// ([`JobPods`], ADR-098 D2), and `services` is empty.
    fn in_pod(
        &self,
        id: &SandboxId,
        invocation: &Invocation,
        services: &[boneli_app::Command],
        job: &JobSpec<'_>,
        inputs: &Inputs,
    ) -> InPod {
        let limits = job.limits;
        for writer in invocation.setup_commands(&inputs.request) {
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
        for (index, service) in services.iter().enumerate() {
            if let Err(e) = self.sandbox.start(id, service) {
                return InPod::Setup(format!("starting service {index} failed: {e}"));
            }
        }
        let command =
            invocation.claude_command(job.kind, job.playbook, inputs.added_test.as_deref());
        let exec = self.sandbox.exec(id, &command, &limits);
        let export =
            (exec.is_ok() && job.kind.tools() == Tools::Write).then(|| self.sandbox.export(id));
        InPod::Ran { exec, export }
    }

    /// The `Git` port, which a job that starts from a commit needs; an
    /// adapter built without one fails such a job before the pod.
    fn git(&self) -> Result<&'a dyn Git, JobFailure> {
        self.git
            .ok_or_else(|| self.before("the adapter has no Git port for a job on a commit"))
    }

    /// The repository of a job that starts from a commit.
    fn repo(&self) -> Result<&RepoUrl, JobFailure> {
        self.repo
            .as_ref()
            .ok_or_else(|| self.before("the adapter has no repository for a job on a commit"))
    }

    /// The checkouts of a job on `base`, with `test` applied where it
    /// starts, and what the test changes.
    fn checkouts(&self, base: &CommitSha, test: Option<&[u8]>) -> Result<Checkouts, JobFailure> {
        let git = self.git()?;
        let base = git
            .fetch_base(self.repo()?, base)
            .map_err(|e| self.before(&format!("fetching the base commit failed: {e}")))?;
        let Some(test) = test else {
            return Ok(Checkouts {
                start: base.clone(),
                base,
                test_paths: Vec::new(),
                added_test: None,
            });
        };
        let start = git.apply(&base, test).map_err(|e| {
            self.before(&format!(
                "the reproduction test does not apply to the base commit: {e}"
            ))
        })?;
        let patch = match git.patch_between(&base, &start) {
            Ok(Ok(patch)) => patch,
            Ok(Err(unreadable)) => {
                return Err(self.before(&format!(
                    "the reproduction test touches a path that is not UTF-8 ({unreadable:?})"
                )));
            }
            Err(e) => {
                return Err(self.before(&format!("reading the reproduction test failed: {e}")));
            }
        };
        Ok(Checkouts {
            base,
            start,
            added_test: added_test_file(&patch),
            test_paths: patch.changes.into_iter().map(|c| c.path).collect(),
        })
    }

    /// Runs one job to the point where its method reads the result.
    pub(crate) fn run(&self, job: &JobSpec<'_>) -> Result<Done, JobFailure> {
        let (checkouts, test_paths, inputs, snapshot) = match job.start {
            Start::Empty => {
                // No `Git` call: the workspace is the empty tree, and the
                // request is the job's alone.
                let inputs = Inputs {
                    request: (job.request)(&[]).map_err(|e| self.before(&e))?,
                    added_test: None,
                };
                (None, Vec::new(), inputs, empty_workspace())
            }
            Start::Commit { base, test } => {
                let Checkouts {
                    base,
                    start,
                    test_paths,
                    added_test,
                } = self.checkouts(base, test)?;
                let inputs = Inputs {
                    request: (job.request)(&test_paths).map_err(|e| self.before(&e))?,
                    added_test,
                };
                let snapshot = self
                    .git()?
                    .snapshot(&start)
                    .map_err(|e| self.before(&format!("the workspace snapshot failed: {e}")))?;
                (Some((base, start)), test_paths, inputs, snapshot)
            }
        };
        let (in_pod, end_problem) = match &self.source {
            Source::Own {
                environment,
                invocation,
            } => {
                let spec = self.spec(environment, snapshot)?;
                let id = self
                    .sandbox
                    .create(&spec)
                    .map_err(|e| self.before(&format!("creating the pod failed: {e}")))?;
                drop(spec);
                let in_pod = self.in_pod(&id, invocation, &environment.services, job, &inputs);
                let destroyed = self.sandbox.destroy(&id);
                let problem = destroyed
                    .err()
                    .map(|e| format!("destroying the pod failed: {e}"));
                (in_pod, problem)
            }
            Source::Provided(provider) => {
                let pod = provider
                    .open(
                        job.kind,
                        WorkspaceBytes::new(snapshot),
                        core::slice::from_ref(&self.binary.layer),
                        self.egress()?,
                    )
                    .map_err(|e| self.before(&format!("opening the pod failed: {e}")))?;
                let in_pod = match self.fixed.for_pod(
                    pod.container.clone(),
                    &pod.base_environment,
                    &self.redactor,
                ) {
                    Ok(invocation) => self.in_pod(&pod.sandbox, &invocation, &[], job, &inputs),
                    Err(problem) => InPod::Setup(format!("the pod's base environment: {problem}")),
                };
                let closed = provider.close(&pod.sandbox);
                let problem = closed.err().map(|e| format!("closing the pod failed: {e}"));
                (in_pod, problem)
            }
        };
        match in_pod {
            InPod::Setup(detail) => {
                let mut detail = detail;
                if let Some(problem) = end_problem {
                    detail = format!("{detail}; {problem}");
                }
                Err(self.before(&detail))
            }
            InPod::Ran { exec, export } => {
                let (base, start) = checkouts.map_or((None, None), |(b, s)| (Some(b), Some(s)));
                self.judged(job, base, start, exec, export, end_problem)
                    .map(|done| Done { test_paths, ..done })
            }
        }
    }

    /// Reads, scans and stores what the claude exec left, and decides
    /// whether the job failed and what it is charged.
    fn judged(
        &self,
        job: &JobSpec<'_>,
        base: Option<CheckoutId>,
        start: Option<CheckoutId>,
        exec: Result<ExecResult, SandboxError>,
        export: Option<Result<Vec<u8>, SandboxError>>,
        end_problem: Option<String>,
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
                    // The workload's own failure is its output cap, which
                    // claude's lines reach only with a model's answers.
                    model_answered: e.origin() == FaultOrigin::Workload,
                    api_error_status: None,
                    permission_denials: 0,
                    refusals: Refusals::none(),
                    max_line_values: 0,
                    playbook_lines_withheld: 0,
                });
                let mut detail = e.to_string();
                if let Some(problem) = end_problem {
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
        if let Some(problem) = end_problem {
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
            model_answered: transcript.model_answered,
            api_error_status: result.and_then(|r| r.api_error_status),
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
        let (Some(git), Some(base), Some(start)) = (self.git, &done.base, &done.start) else {
            return Err(self.after(done, "the job started from no commit"));
        };
        let from_start = git
            .diff(start, export)
            .map_err(|e| self.after(done, &format!("the diff failed: {e}")))?;
        if from_start.is_empty() {
            return Err(self.after(done, "the job changed nothing"));
        }
        if !done.test_paths.is_empty() {
            self.test_unchanged(git, done, start, &from_start)?;
        }
        let content = if start == base {
            from_start
        } else {
            git.diff(base, export)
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
    fn test_unchanged(
        &self,
        git: &dyn Git,
        done: &Done,
        start: &CheckoutId,
        from_start: &[u8],
    ) -> Result<(), JobFailure> {
        let after = git.apply(start, from_start).map_err(|e| {
            self.after(done, &format!("checking the reproduction test failed: {e}"))
        })?;
        let patch = match git.patch_between(start, &after) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use boneli_domain::{Change, Entry, EntryKind};

    fn entry(kind: EntryKind, data: &[u8]) -> Option<Entry> {
        Some(Entry {
            kind,
            data: data.to_vec(),
        })
    }

    fn change(path: &str, before: Option<Entry>, after: Option<Entry>) -> Change {
        Change {
            path: path.to_owned(),
            before,
            after,
        }
    }

    /// Only exactly one added regular file is the run's own test: a path
    /// that exists on the base is never excluded.
    #[test]
    fn added_test_file_table() {
        let file = |data| entry(EntryKind::File, data);
        let added = |path| change(path, None, file(b"x"));
        let of = |changes| {
            added_test_file(&Patch {
                changes,
                base_links: Vec::new(),
            })
        };
        assert_eq!(of(vec![added("test/a.js")]), Some("test/a.js".to_owned()));
        for (what, changes) in [
            ("nothing", vec![]),
            ("two files", vec![added("test/a.js"), added("test/b.js")]),
            (
                "a modified base file",
                vec![change("test/a.js", file(b"x"), file(b"y"))],
            ),
            (
                "a removed base file",
                vec![change("test/a.js", file(b"x"), None)],
            ),
            (
                "a file added beside a modified one",
                vec![
                    added("test/a.js"),
                    change("src/a.js", file(b"x"), file(b"y")),
                ],
            ),
            (
                "a base symlink turned into a file",
                vec![change(
                    "test/a.js",
                    entry(EntryKind::Symlink, b"b.js"),
                    file(b"x"),
                )],
            ),
            (
                "a symlink",
                vec![change("test/a.js", None, entry(EntryKind::Symlink, b"b"))],
            ),
            (
                "an executable",
                vec![change(
                    "test/a.js",
                    None,
                    entry(EntryKind::Executable, b"x"),
                )],
            ),
            (
                "a gitlink",
                vec![change("test/a", None, entry(EntryKind::Gitlink, b"0"))],
            ),
            ("no entry", vec![change("test/a.js", None, None)]),
        ] {
            assert_eq!(of(changes), None, "{what}");
        }
    }
}
