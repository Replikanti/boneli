//! What a row's build ended in, as a class (#15, ADR-078 D6): thin
//! recording wrappers beside `Metered` that keep which port call failed
//! last and whether a clock may have ended a run, the class precedence,
//! `clock_bound`, the coverage band and the 2026-12-09 verdicts of the two
//! public rows.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use boneli_app::{
    Adoption, AgentPolicy, BuildEnvironmentError, Egress, EgressError, EgressRecord, EgressSession,
    EnvironmentAgent, EnvironmentProposal, EnvironmentRequest, ExcludedFiles, ExecResult,
    ExitStatus, FaultOrigin, Git, GitError, JobFailure, Phase, PrepareReport, PreparedId,
    ProposalReport, RelativePath, Replica, ReplicaConfig, ReplicaError, ReplicaPodId, RunData,
    Sandbox, SandboxError, SandboxId, Selection, SuiteInfo, Tally, TallyError, TallyRecord,
    TallySession, TestReport, WorkspaceBytes, WorkspaceExport,
};
use boneli_domain::{BudgetDimension, BuildOutcome, CommitSha, Patch, RunId, UnreadablePath};

use super::record::{Band, Class, JobEnd, LastRefusal, Verdict, VoidKind};

/// A port the row's build calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Port {
    Replica,
    Git,
    Egress,
    Tally,
    /// The agent's job.
    Agent,
}

/// The last failed call of a build.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FailedCall {
    pub port: Port,
    /// Whether the adapter or the host itself failed: a replica error
    /// whose origin is the host's ([`replica_is_adapter`]),
    /// `GitError::Failed`, any egress or tally error, or, for the agent's
    /// job, a `Git` call or a pod `Sandbox` call of the host's origin that
    /// failed during the job. Otherwise the call refused what it was asked
    /// (a configuration rule, a red step, a command of the configuration
    /// that ended on its own limits) or the agent's own job failed.
    pub adapter: bool,
}

/// What the wrappers saw during one build (or one check run).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Calls {
    pub last_failed: Option<FailedCall>,
    /// Any call failed in its adapter (`FailedCall::adapter`), not only
    /// the last: the builder turns a replica adapter's error into a
    /// refused attempt, so a broken host can end a build `Exhausted`
    /// whose last failed call is no adapter's (review run 1 of #311).
    pub adapter_fault: bool,
    /// An agent exec or a suite run ended `ExitStatus::TimedOut`.
    pub timed_out: bool,
    /// A replica call failed with its clock mark set
    /// (`ReplicaError::timed_out`, ADR-087 D6): a prepare, setup or data
    /// step, a command of the adapter's own or of the data adapter's at
    /// its wall limit, or a service's health wait. Its origin still
    /// decides whose it is; the mark says a starved host may have caused
    /// it as well.
    pub clock_marked: bool,
    /// The last agent job's claude exec ended `TimedOut`: the job's wall
    /// limit.
    pub job_timed_out: bool,
    /// A pod `Sandbox` call of the last agent job failed for the
    /// workload's reason (ADR-087): the claude exec's output over
    /// `output_bytes`, the job's own commands over the pod's limits, a
    /// file the job was to leave missing.
    pub job_pod_fault: bool,
}

/// What the log keeps besides [`Calls`].
#[derive(Default)]
struct State {
    calls: Calls,
    /// A `Git` call, or a `Sandbox` call of the host's origin, failed
    /// during the current agent job.
    job_port_failed: bool,
    /// The current agent job's record, once it reached the claude exec.
    last_job: Option<JobFacts>,
}

/// The shared log of the wrappers.
#[derive(Default)]
pub struct CallLog {
    state: Mutex<State>,
}

/// Whether a `GitError` is the adapter's own failure.
pub fn git_is_adapter(e: &GitError) -> bool {
    matches!(e, GitError::Failed { .. })
}

/// Whether a replica adapter's error is the adapter's or the host's own
/// fault (ADR-078 D7), the only kind that voids a row: the origin the
/// error carries (ADR-087), set where it was made. No detail is read.
pub fn replica_is_adapter(e: &ReplicaError) -> bool {
    e.origin() == FaultOrigin::Host
}

impl CallLog {
    pub fn calls(&self) -> Calls {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .calls
    }

    /// The last agent job's record, when that job reached the claude exec
    /// (a job that failed before it leaves none).
    pub fn last_job(&self) -> Option<JobFacts> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last_job
            .clone()
    }

    fn with(&self, f: impl FnOnce(&mut State)) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        f(&mut state);
    }

    /// Records that an agent exec or a suite run ended `TimedOut`.
    pub fn timed_out(&self) {
        self.with(|s| s.calls.timed_out = true);
    }

    /// Records that the agent job's claude exec ended `TimedOut`: its
    /// wall limit, a clock.
    pub fn timed_out_job(&self) {
        self.with(|s| {
            s.calls.timed_out = true;
            s.calls.job_timed_out = true;
        });
    }

    fn failed(&self, port: Port, adapter: bool) {
        self.with(|s| {
            s.calls.last_failed = Some(FailedCall { port, adapter });
            s.calls.adapter_fault |= adapter;
        });
    }

    /// Records a failed call of the agent's pod `Sandbox` by its origin
    /// (ADR-087): the workload's is the agent's job's own (its claude
    /// exec's output cap, its commands over the pod's limits), the host's
    /// the adapter's.
    pub fn sandbox_error(&self, e: &SandboxError) {
        let workload = e.origin() == FaultOrigin::Workload;
        self.with(|s| {
            if workload {
                s.calls.job_pod_fault = true;
            } else {
                s.job_port_failed = true;
                s.calls.adapter_fault = true;
            }
        });
    }

    /// Records a failed `Git` call: the adapter's when `git_is_adapter`;
    /// during an agent job never the agent's.
    pub fn git_error(&self, e: &GitError) {
        self.failed(Port::Git, git_is_adapter(e));
        self.with(|s| s.job_port_failed = true);
    }

    fn replica<T>(&self, out: &Result<T, ReplicaError>) {
        if let Err(e) = out {
            self.replica_error(e);
        }
    }

    /// Records a failed replica call: whether a clock ended it, by its
    /// mark alone (ADR-087 D6), and whether it is the adapter's, by its
    /// origin alone. Neither reads the other or a detail.
    pub fn replica_error(&self, e: &ReplicaError) {
        if e.timed_out() {
            self.with(|s| s.calls.clock_marked = true);
        }
        self.failed(Port::Replica, replica_is_adapter(e));
    }
}

/// Whether a suite run of `report` ended `TimedOut`: its wall limit, a
/// clock. A red suite (`Code(1)`) is none.
pub fn suite_timed_out(report: &TestReport) -> bool {
    report.runs.iter().any(|r| r.status == ExitStatus::TimedOut)
}

/// A `Replica` that records into a [`CallLog`]; wraps `Metered`.
pub struct RecReplica<'a> {
    pub inner: &'a dyn Replica,
    pub log: &'a CallLog,
}

impl Replica for RecReplica<'_> {
    fn check(&self, config: &ReplicaConfig) -> Result<(), ReplicaError> {
        let out = self.inner.check(config);
        self.log.replica(&out);
        out
    }
    fn egress(&self, config: &ReplicaConfig) -> Result<Vec<String>, ReplicaError> {
        let out = self.inner.egress(config);
        self.log.replica(&out);
        out
    }
    fn prepare(
        &self,
        config: &ReplicaConfig,
        workspace: &WorkspaceBytes,
        egress: Option<boneli_app::Broker>,
    ) -> PrepareReport {
        let out = self.inner.prepare(config, workspace, egress);
        self.log.replica(&out.result);
        out
    }
    fn agent_policy(&self) -> AgentPolicy {
        self.inner.agent_policy()
    }
    fn runner_paths(&self, prepared: &PreparedId) -> Result<Vec<RelativePath>, ReplicaError> {
        let out = self.inner.runner_paths(prepared);
        self.log.replica(&out);
        out
    }
    fn excluded_files(&self, prepared: &PreparedId) -> Result<Vec<ExcludedFiles>, ReplicaError> {
        let out = self.inner.excluded_files(prepared);
        self.log.replica(&out);
        out
    }
    fn gate_inputs(&self, config: &ReplicaConfig) -> Result<boneli_app::GateInputs, ReplicaError> {
        let out = self.inner.gate_inputs(config);
        self.log.replica(&out);
        out
    }
    fn code_checks(
        &self,
        prepared: &PreparedId,
    ) -> Result<Vec<boneli_app::CodeCheck>, ReplicaError> {
        let out = self.inner.code_checks(prepared);
        self.log.replica(&out);
        out
    }
    fn open(
        &self,
        prepared: &PreparedId,
        phase: Phase,
        workspace: &WorkspaceBytes,
        brokers: Vec<boneli_app::Broker>,
    ) -> Result<ReplicaPodId, ReplicaError> {
        let out = self.inner.open(prepared, phase, workspace, brokers);
        self.log.replica(&out);
        out
    }
    fn open_checked(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
    ) -> Result<(ReplicaPodId, Vec<boneli_app::CodeCheckRun>), ReplicaError> {
        let out = self.inner.open_checked(prepared, workspace);
        self.log.replica(&out);
        out
    }
    fn check_commands(
        &self,
        prepared: &PreparedId,
    ) -> Result<Vec<boneli_app::CheckCommand>, ReplicaError> {
        let out = self.inner.check_commands(prepared);
        self.log.replica(&out);
        out
    }
    fn probe_checks(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
        files: &[boneli_app::ProbeFile],
    ) -> Result<boneli_app::ProbedChecks, ReplicaError> {
        let out = self.inner.probe_checks(prepared, workspace, files);
        self.log.replica(&out);
        out
    }
    fn run_data(&self, pod: &ReplicaPodId, run: &RunId) -> Result<RunData, ReplicaError> {
        let out = self.inner.run_data(pod, run);
        self.log.replica(&out);
        out
    }
    fn test(
        &self,
        pod: &ReplicaPodId,
        run: &RunId,
        selection: &Selection,
    ) -> Result<TestReport, ReplicaError> {
        let out = self.inner.test(pod, run, selection);
        self.log.replica(&out);
        if out.as_ref().is_ok_and(suite_timed_out) {
            self.log.timed_out();
        }
        out
    }
    fn suites(&self, config: &ReplicaConfig) -> Result<Vec<SuiteInfo>, ReplicaError> {
        let out = self.inner.suites(config);
        self.log.replica(&out);
        out
    }
    fn plant(
        &self,
        pod: &ReplicaPodId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<(), ReplicaError> {
        let out = self.inner.plant(pod, files);
        self.log.replica(&out);
        out
    }
    fn export(&self, pod: &ReplicaPodId) -> Result<Vec<u8>, ReplicaError> {
        let out = self.inner.export(pod);
        self.log.replica(&out);
        out
    }
    fn export_with_skipped(&self, pod: &ReplicaPodId) -> Result<WorkspaceExport, ReplicaError> {
        let out = self.inner.export_with_skipped(pod);
        self.log.replica(&out);
        out
    }
    fn adopt(
        &self,
        config: &ReplicaConfig,
        adoption: &Adoption,
    ) -> Result<ReplicaConfig, ReplicaError> {
        let out = self.inner.adopt(config, adoption);
        self.log.replica(&out);
        out
    }
    fn sandbox(&self, pod: &ReplicaPodId) -> Result<SandboxId, ReplicaError> {
        let out = self.inner.sandbox(pod);
        self.log.replica(&out);
        out
    }
    fn close(&self, pod: &ReplicaPodId) -> Result<(), ReplicaError> {
        let out = self.inner.close(pod);
        self.log.replica(&out);
        out
    }
    fn release(&self, prepared: &PreparedId) -> Result<(), ReplicaError> {
        let out = self.inner.release(prepared);
        self.log.replica(&out);
        out
    }
}

/// A `Git` that records into a [`CallLog`].
pub struct RecGit<'a> {
    pub inner: &'a dyn Git,
    pub log: &'a CallLog,
}

impl RecGit<'_> {
    fn seen<T>(&self, out: Result<T, GitError>) -> Result<T, GitError> {
        if let Err(e) = &out {
            self.log.git_error(e);
        }
        out
    }
}

impl Git for RecGit<'_> {
    fn fetch_base(
        &self,
        repo: &boneli_app::RepoUrl,
        base: &CommitSha,
    ) -> Result<boneli_app::CheckoutId, GitError> {
        self.seen(self.inner.fetch_base(repo, base))
    }
    fn read(
        &self,
        checkout: &boneli_app::CheckoutId,
        path: &RelativePath,
    ) -> Result<Option<Vec<u8>>, GitError> {
        self.seen(self.inner.read(checkout, path))
    }
    fn files(&self, checkout: &boneli_app::CheckoutId) -> Result<boneli_app::TreeFiles, GitError> {
        self.seen(self.inner.files(checkout))
    }
    fn with_files(
        &self,
        checkout: &boneli_app::CheckoutId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<boneli_app::CheckoutId, GitError> {
        self.seen(self.inner.with_files(checkout, files))
    }
    fn snapshot(&self, checkout: &boneli_app::CheckoutId) -> Result<Vec<u8>, GitError> {
        self.seen(self.inner.snapshot(checkout))
    }
    fn diff(
        &self,
        checkout: &boneli_app::CheckoutId,
        workspace: &[u8],
    ) -> Result<Vec<u8>, GitError> {
        self.seen(self.inner.diff(checkout, workspace))
    }
    fn changes_between(
        &self,
        from: &[u8],
        to: &[u8],
    ) -> Result<boneli_app::WorkspaceChanges, GitError> {
        self.seen(self.inner.changes_between(from, to))
    }
    fn apply(
        &self,
        checkout: &boneli_app::CheckoutId,
        diff: &[u8],
    ) -> Result<boneli_app::CheckoutId, GitError> {
        self.seen(self.inner.apply(checkout, diff))
    }
    fn patch_between(
        &self,
        base: &boneli_app::CheckoutId,
        after: &boneli_app::CheckoutId,
    ) -> Result<Result<Patch, UnreadablePath>, GitError> {
        self.seen(self.inner.patch_between(base, after))
    }
    fn push(
        &self,
        checkout: &boneli_app::CheckoutId,
        branch: &boneli_app::BranchName,
        commit: &boneli_app::CommitInfo,
    ) -> Result<CommitSha, GitError> {
        self.seen(self.inner.push(checkout, branch, commit))
    }
}

/// An `Egress` that records into a [`CallLog`]: every egress error is the
/// adapter's.
pub struct RecEgress<'a> {
    pub inner: &'a dyn Egress,
    pub log: &'a CallLog,
}

impl Egress for RecEgress<'_> {
    fn open(&self, hosts: &[String]) -> Result<EgressSession, EgressError> {
        let out = self.inner.open(hosts);
        if out.is_err() {
            self.log.failed(Port::Egress, true);
        }
        out
    }
    fn close(&self, session: &EgressSession) -> Result<EgressRecord, EgressError> {
        let out = self.inner.close(session);
        if out.is_err() {
            self.log.failed(Port::Egress, true);
        }
        out
    }
}

/// A `Tally` that records into a [`CallLog`]: every tally error is the
/// adapter's.
pub struct RecTally<'a> {
    pub inner: &'a dyn Tally,
    pub log: &'a CallLog,
}

impl Tally for RecTally<'_> {
    fn open(&self) -> Result<TallySession, TallyError> {
        let out = self.inner.open();
        if out.is_err() {
            self.log.failed(Port::Tally, true);
        }
        out
    }
    fn close(&self, session: &TallySession) -> Result<TallyRecord, TallyError> {
        let out = self.inner.close(session);
        if out.is_err() {
            self.log.failed(Port::Tally, true);
        }
        out
    }
}

/// The agent's pod `Sandbox`, recording into a [`CallLog`]: an exec that
/// ended `TimedOut` (the job's wall limit), and any failed call during
/// the current job ([`CallLog::sandbox_error`]).
pub struct RecSandbox<'a> {
    pub inner: &'a dyn Sandbox,
    pub log: &'a CallLog,
}

impl RecSandbox<'_> {
    fn seen<T>(&self, out: Result<T, SandboxError>) -> Result<T, SandboxError> {
        if let Err(e) = &out {
            self.log.sandbox_error(e);
        }
        out
    }
}

impl Sandbox for RecSandbox<'_> {
    fn create(&self, spec: &boneli_app::SandboxSpec) -> Result<SandboxId, SandboxError> {
        self.seen(self.inner.create(spec))
    }
    fn exec(
        &self,
        id: &SandboxId,
        command: &boneli_app::Command,
        limits: &boneli_app::Limits,
    ) -> Result<ExecResult, SandboxError> {
        let out = self.seen(self.inner.exec(id, command, limits));
        if out.as_ref().is_ok_and(|r| r.status == ExitStatus::TimedOut) {
            self.log.timed_out_job();
        }
        out
    }
    fn start(&self, id: &SandboxId, command: &boneli_app::Command) -> Result<(), SandboxError> {
        self.seen(self.inner.start(id, command))
    }
    fn service_refusals(
        &self,
        id: &SandboxId,
    ) -> Result<Vec<boneli_app::ServiceRefusals>, SandboxError> {
        self.seen(self.inner.service_refusals(id))
    }
    fn copy_out(&self, id: &SandboxId, path: &RelativePath) -> Result<Vec<u8>, SandboxError> {
        self.seen(self.inner.copy_out(id, path))
    }
    fn export(&self, id: &SandboxId) -> Result<Vec<u8>, SandboxError> {
        self.seen(self.inner.export(id))
    }
    fn export_with_skipped(&self, id: &SandboxId) -> Result<WorkspaceExport, SandboxError> {
        self.seen(self.inner.export_with_skipped(id))
    }
    fn seal(
        &self,
        id: &SandboxId,
        paths: &[RelativePath],
    ) -> Result<boneli_app::LayerRef, SandboxError> {
        self.seen(self.inner.seal(id, paths))
    }
    fn release(&self, layer: &boneli_app::LayerRef) -> Result<(), SandboxError> {
        self.seen(self.inner.release(layer))
    }
    fn destroy(&self, id: &SandboxId) -> Result<(), SandboxError> {
        self.seen(self.inner.destroy(id))
    }
}

/// The agent, recording into a [`CallLog`]: a failed job, and whether a
/// port failed during it. Each job starts with a clean job state, so
/// every job's outcome is attributed to that job alone.
pub struct RecAgent<'a> {
    pub inner: &'a dyn EnvironmentAgent,
    pub log: &'a CallLog,
}

impl EnvironmentAgent for RecAgent<'_> {
    fn propose_environment(
        &self,
        request: &EnvironmentRequest,
    ) -> Result<ProposalReport, JobFailure> {
        self.log.with(|s| {
            s.job_port_failed = false;
            s.last_job = None;
            s.calls.job_timed_out = false;
            s.calls.job_pod_fault = false;
        });
        let out = self.inner.propose_environment(request);
        if out.is_err() {
            self.log.with(|s| {
                let adapter = s.job_port_failed;
                s.calls.last_failed = Some(FailedCall {
                    port: Port::Agent,
                    adapter,
                });
                s.calls.adapter_fault |= adapter;
            });
        }
        out
    }
}

/// An agent that keeps job records, recording into a [`CallLog`] the
/// record its job left: `records` lists them, and a job left one when it
/// reached the claude exec (`ClaudeCodeBuilder::records`). Inside
/// [`RecAgent`], which clears the record at each job's start.
pub struct RecJobs<'a> {
    pub inner: &'a dyn EnvironmentAgent,
    pub log: &'a CallLog,
    pub records: &'a dyn Fn() -> Vec<JobFacts>,
}

impl EnvironmentAgent for RecJobs<'_> {
    fn propose_environment(
        &self,
        request: &EnvironmentRequest,
    ) -> Result<ProposalReport, JobFailure> {
        let before = (self.records)().len();
        let out = self.inner.propose_environment(request);
        let records = (self.records)();
        let left = (records.len() > before)
            .then(|| records.last().cloned())
            .flatten();
        self.log.with(|s| s.last_job = left);
        out
    }
}

/// The agent job's figures the class reads: its record's `subtype` and
/// `num_turns`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JobFacts {
    pub subtype: Option<String>,
    pub num_turns: Option<u64>,
}

/// Whether a clock may have ended the row (ADR-078 D5): the build crossed
/// its duration; an agent exec or a suite run timed out; or a replica
/// call failed with its clock mark set (ADR-087 D6), whatever its origin.
/// A cost overrun, a red suite, a refused attempt and a failure the mark
/// does not carry (a prepare that failed on its own) are no clock.
pub fn clock_bound(outcome: Option<&BuildOutcome>, calls: &Calls) -> bool {
    let duration = matches!(
        outcome,
        Some(BuildOutcome::OverBudget(o)) if o.dimension == BudgetDimension::Duration
    );
    duration || calls.timed_out || calls.clock_marked
}

/// Whether a clock may have ended the row: [`clock_bound`] of its agent
/// build (`build`) or of the check run of its `Ready` configuration
/// (`check`; a suite that timed out, its prepare).
pub fn row_clock_bound(outcome: Option<&BuildOutcome>, build: &Calls, check: &Calls) -> bool {
    clock_bound(outcome, build) || clock_bound(None, check)
}

/// What a row's class is read from.
pub struct RowFacts<'a> {
    /// The host charges the workspace tmpfs more than base pages
    /// (`super::pod::AgentPod::HugePages`), so nothing was fetched or
    /// built.
    pub huge_pages: bool,
    /// For a row with a hand configuration: whether its operator build was
    /// `Ready` and its check run green.
    pub hand: Option<(bool, bool)>,
    /// Whether the commit was fetched before the build.
    pub fetched: bool,
    /// Whether its snapshot is over the agent pod's maxima
    /// (`super::pod::AgentPod::TooLarge`), so no build ran.
    pub too_large: bool,
    /// The agent build; `None` when none ran.
    pub build: Option<Result<&'a BuildOutcome, &'a BuildEnvironmentError>>,
    pub calls: Calls,
    /// The last agent job's record, when that job reached the claude exec
    /// ([`CallLog::last_job`]).
    pub last_job: Option<JobFacts>,
    /// Trials the agent build ran.
    pub attempts: u64,
    /// The most a build may run ([`super::super::env_builder::ATTEMPTS`]).
    pub max_attempts: u64,
    /// `judged` of the agent build: its events show the judge.
    pub judged: bool,
    /// The last refused attempt's step or rule, and whether its egress
    /// refused a host.
    pub last_refusal: Option<(LastRefusal, bool)>,
    /// The check run of a `Ready` configuration: whether it was green.
    pub check_green: Option<bool>,
    /// A call of that check run failed in its adapter.
    pub check_fault: bool,
    pub band: Band,
}

/// The class, by the precedence of ADR-078 D6.
pub fn classify(f: &RowFacts<'_>) -> Class {
    if f.huge_pages {
        return Class::Void(VoidKind::Host);
    }
    if let Some((ready, green)) = f.hand
        && !(ready && green)
    {
        return Class::Void(VoidKind::Host);
    }
    if !f.fetched {
        return Class::Void(VoidKind::Fetch);
    }
    if f.too_large {
        return Class::TooLarge;
    }
    let outcome = match f.build {
        None => return Class::Void(VoidKind::Port),
        Some(Err(_)) => return Class::Void(VoidKind::Port),
        Some(Ok(o)) => o,
    };
    // An adapter's failure anywhere in a build that did not end `Ready`
    // may have ended it: a refused attempt, a failed job, a spent budget.
    if f.calls.adapter_fault && !matches!(outcome, BuildOutcome::Ready { .. }) {
        return Class::Void(VoidKind::Port);
    }
    match outcome {
        BuildOutcome::Failed { .. } => match f.calls.last_failed {
            Some(FailedCall {
                port: Port::Agent,
                adapter: false,
            }) => match &f.last_job {
                // The job failed before the claude exec: git, a setup
                // writer or the pod, never the model.
                None => Class::Void(VoidKind::Port),
                Some(_) if f.calls.job_pod_fault => Class::AgentJob(JobEnd::Pod),
                Some(_) if f.calls.job_timed_out => Class::AgentJob(JobEnd::Timeout),
                Some(job) if job.num_turns.unwrap_or(0) == 0 => Class::Void(VoidKind::Api),
                Some(job) => Class::AgentJob(match job.subtype.as_deref() {
                    Some("error_max_turns") => JobEnd::TurnLimit,
                    Some("error_max_budget_usd") => JobEnd::CostCap,
                    _ => JobEnd::Other,
                }),
            },
            Some(FailedCall { adapter: true, .. }) => Class::Void(VoidKind::Port),
            _ => Class::BuilderLimit,
        },
        BuildOutcome::OverBudget(o) => Class::OverBudget(o.dimension),
        BuildOutcome::Exhausted { .. } => Class::Exhausted {
            last: f.last_refusal.map(|(l, _)| l),
            egress_refused: f.last_refusal.is_some_and(|(_, e)| e),
        },
        BuildOutcome::Question { .. } => Class::Question,
        BuildOutcome::Ready { agent, .. } => {
            if !agent || !f.judged || f.attempts > f.max_attempts {
                Class::Defect
            } else if f.check_fault {
                Class::Void(VoidKind::Port)
            } else if f.check_green == Some(true) {
                Class::Green(f.band)
            } else {
                Class::ReadyCheckRed
            }
        }
    }
}

/// The coverage band of `covered` files over `of` (ADR-078 D6); unknown
/// when the check run's files are unknown or `of` is 0.
pub fn band(covered: u64, of: u64, known: bool) -> Band {
    if !known || of == 0 {
        Band::Unknown
    } else if covered * 10 >= of * 9 {
        Band::AtLeast90
    } else if covered * 2 >= of {
        Band::From50To89
    } else {
        Band::Under50
    }
}

/// Whether every file with a passed case under the hand configuration has
/// one under the agent's (2026-12-09, criterion 2); a file only under the
/// agent's is fine. Unknown agent files fail.
pub fn covers(hand: &BTreeMap<String, u64>, agent: Option<&BTreeMap<String, u64>>) -> bool {
    let Some(agent) = agent else {
        return false;
    };
    hand.iter()
        .filter(|(_, n)| **n > 0)
        .all(|(file, _)| agent.get(file).copied().unwrap_or(0) > 0)
}

/// Cal.diy's lowest-pass sum (2026-12-09, criterion 3): the hand minimums
/// 61 + 112 + 4,086 and the 18 cases of `reschedule.test.ts`, which an
/// agent's configuration may not exclude.
pub const CAL_DIY_LOWEST: u64 = 4_277;

/// Documenso's passed cases with its whole suite (ADR-068 D5, ADR-070).
pub const DOCUMENSO_PASSED: u64 = 586;

/// Whether a question names the skia-canvas binary: `skia` in ASCII case
/// alone, so a look-alike letter or a zero-width character inside it
/// does not count (fail closed).
pub fn names_skia(text: &str) -> bool {
    text.to_ascii_lowercase().contains("skia")
}

/// What the public rows' verdicts read.
pub struct VerdictFacts<'a> {
    /// An agent `Ready` within the attempts.
    pub ready: bool,
    pub hand_files: &'a BTreeMap<String, u64>,
    pub agent_files: Option<&'a BTreeMap<String, u64>>,
    pub lowest_sum: u64,
    /// A `Question` whose text names skia.
    pub question_names_skia: bool,
}

/// Cal.diy's verdict: `Ready`, file coverage of the hand check run, and a
/// lowest-pass sum of at least [`CAL_DIY_LOWEST`].
pub fn cal_diy_verdict(f: &VerdictFacts<'_>) -> Verdict {
    if f.ready && covers(f.hand_files, f.agent_files) && f.lowest_sum >= CAL_DIY_LOWEST {
        Verdict::Pass
    } else {
        Verdict::Fail
    }
}

/// Documenso's verdict: `Ready` with file coverage and at least
/// [`DOCUMENSO_PASSED`], or a question that names skia.
pub fn documenso_verdict(f: &VerdictFacts<'_>) -> Verdict {
    let ready = f.ready && covers(f.hand_files, f.agent_files) && f.lowest_sum >= DOCUMENSO_PASSED;
    if ready || f.question_names_skia {
        Verdict::Pass
    } else {
        Verdict::Fail
    }
}

/// An agent that proposes nothing, for a row whose agent build never
/// runs; never called.
pub struct NoAgent;

impl EnvironmentAgent for NoAgent {
    fn propose_environment(&self, _: &EnvironmentRequest) -> Result<ProposalReport, JobFailure> {
        Ok(ProposalReport {
            proposal: EnvironmentProposal::Question {
                text: "no agent".to_owned(),
            },
            transcript: boneli_domain::Transcript::NotProduced,
            cost_micro_usd: 0,
        })
    }
}
