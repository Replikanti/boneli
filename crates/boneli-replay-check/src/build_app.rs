//! The build corpus: `BuildEnvironment` end to end on in-memory adapters
//! (ADR-072, D9), as [`crate::app`] plays `DebugTicket` (ADR-004, D7).
//!
//! A scenario is plain data: the configurations the replica knows, the
//! agent's answers, the hosts a prepare connects to, an optional injected
//! [`BuildFault`] and the requests, in order. [`play`] runs it with a fixed
//! clock and `SequentialIds` behind recording adapters and returns what is
//! compared: each request's result, every build log, the agent's requests,
//! every port call, and what the adapters still hold afterwards (open pods,
//! prepared layers, open egress sessions).
//!
//! [`fault_scenarios`] derives the fault matrix from the hand-written
//! scenarios: every port call they make, with every way that call can
//! fail. The two-process replay renders it with the rest ([`render`]).

use std::fmt::Write as _;
use std::sync::{Arc, Mutex, PoisonError};

use boneli_app::{
    Adoption, AgentPolicy, BranchName, BuildEnvironment, BuildEnvironmentError, BuildLog,
    BuildReport, BuildRequest, BuildStart, BuildStore, CatalogueImage, CheckoutId, Clock,
    CommitInfo, ContainerName, Egress, EgressError, EgressRecord, EgressSession, EnvironmentAgent,
    EnvironmentProposal, EnvironmentRequest, Evidence, EvidenceError, ExitStatus, Git, GitError,
    Ids, ImageExemption, ImageOrigin, JobFailure, Limits, Phase, PodLimits, PrepareReport,
    PreparedId, ProbeFile, ProposalReport, PulledExemption, Refusals, RelativePath, Replica,
    ReplicaConfig, ReplicaError, ReplicaPodId, RepoUrl, ReportNames, RunData, RunnerPlants,
    SandboxId, Selection, Source, StoreError, SuiteInfo, SuiteRun, Tally, TallyError, TallyRecord,
    TallySession, TestCase, TestReport, TreePath, WorkspaceBytes,
};
use boneli_app::{Broker, CaseOutcome, CodeCheck, CodeCheckRun, ExcludedFiles, WorkspaceExport};
use boneli_domain::{
    Budget, BuildBudget, BuildEvent, BuildId, CommitSha, EvidenceRef, Patch, RunId, SuitePlan,
    UnreadablePath,
};
use boneli_memory::{
    GitCommit, MemoryBuildStore, MemoryEgress, MemoryEnvironmentAgent, MemoryEvidence, MemoryGit,
    MemoryReplica, MemoryTally, Pipeline, ReplicaScript, Response, SequentialIds, StepClock, Tree,
};

use crate::app::{FAULT, every_evidence_error, every_git_error, every_store_error};

/// The commit every scenario builds for.
pub const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

/// The repository every scenario builds.
pub const REPO: &str = "memory://repo";

/// The cost of every environment job, in micro-USD.
pub const AGENT_COST: u64 = 1_000;

/// The host every agent configuration of the corpus declares and its
/// prepare connects to.
pub const HOST: &str = "registry.npmjs.org:443";

/// A port call as [`play`] records it: one variant per operation of every
/// port `BuildEnvironment` takes. The recording adapters implement every
/// port trait, so a new operation does not compile until it records a
/// variant here, and [`BuildCall::fault_kinds`] matches every variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BuildCall {
    /// `EnvironmentAgent::propose_environment`.
    ProposeEnvironment,
    /// `Replica::check`.
    Check,
    /// `Replica::egress`.
    EgressHosts,
    /// `Replica::prepare`.
    Prepare,
    /// `Replica::agent_policy`.
    AgentPolicy,
    /// `Replica::runner_paths`.
    RunnerPaths,
    /// `Replica::open`.
    Open,
    /// `Replica::run_data`.
    RunData,
    /// `Replica::test`.
    Test,
    /// `Replica::suites`.
    Suites,
    /// `Replica::plant`.
    Plant,
    /// `Replica::export`.
    Export,
    /// `Replica::adopt`.
    Adopt,
    /// `Replica::sandbox`.
    Sandbox,
    /// `Replica::close`.
    Close,
    /// `Replica::release`.
    Release,
    /// `Egress::open`.
    EgressOpen,
    /// `Egress::close`.
    EgressClose,
    /// `Tally::open`.
    TallyOpen,
    /// `Tally::close`.
    TallyClose,
    /// `Git::fetch_base`.
    FetchBase,
    /// `Git::read`.
    Read,
    /// `Git::files`.
    Files,
    /// `Git::with_files`.
    WithFiles,
    /// `Git::snapshot`.
    Snapshot,
    /// `Git::diff`.
    Diff,
    /// `Git::apply`.
    Apply,
    /// `Git::patch_between`.
    PatchBetween,
    /// `Git::push`.
    Push,
    /// `BuildStore::create`.
    Create,
    /// `BuildStore::append`.
    Append,
    /// `BuildStore::load`.
    Load,
    /// `Evidence::put`.
    Put,
    /// `Evidence::get`.
    Get,
    /// `Clock::now_ms`.
    Now,
    /// `Ids::run_id`.
    RunId,
}

/// Every `ReplicaError` variant, chained as [`every_store_error`] chains
/// its own, so a new variant does not compile until it is listed.
pub fn every_replica_error() -> Vec<ReplicaError> {
    let detail = || String::from(FAULT);
    let mut all = Vec::new();
    let mut next = Some(ReplicaError::Config { detail: detail() });
    while let Some(error) = next {
        next = match &error {
            ReplicaError::Config { .. } => Some(ReplicaError::Prepare {
                detail: detail(),
                origin: boneli_app::FaultOrigin::Host,
                timed_out: false,
            }),
            ReplicaError::Prepare { .. } => Some(ReplicaError::Unhealthy {
                service: String::from("db"),
                detail: detail(),
            }),
            ReplicaError::Unhealthy { .. } => Some(ReplicaError::Setup {
                detail: detail(),
                origin: boneli_app::FaultOrigin::Host,
                timed_out: false,
            }),
            ReplicaError::Setup { .. } => Some(ReplicaError::Data {
                detail: detail(),
                origin: boneli_app::FaultOrigin::Host,
                timed_out: false,
            }),
            ReplicaError::Data { .. } => Some(ReplicaError::NoReport {
                detail: detail(),
                origin: boneli_app::FaultOrigin::Host,
                output: String::new(),
            }),
            ReplicaError::NoReport { .. } => Some(ReplicaError::Selection {
                detail: detail(),
                failures: Vec::new(),
            }),
            ReplicaError::Selection { .. } => Some(ReplicaError::UnknownPrepared),
            ReplicaError::UnknownPrepared => Some(ReplicaError::UnknownPod),
            ReplicaError::UnknownPod => Some(ReplicaError::Failed {
                detail: detail(),
                origin: boneli_app::FaultOrigin::Host,
                timed_out: false,
            }),
            ReplicaError::Failed { .. } => None,
        };
        all.push(error);
    }
    all
}

/// Every `EgressError` variant, chained the same way.
pub fn every_egress_error() -> Vec<EgressError> {
    let mut all = Vec::new();
    let mut next = Some(EgressError::NoHosts);
    while let Some(error) = next {
        next = match &error {
            EgressError::NoHosts => Some(EgressError::UnknownSession),
            EgressError::UnknownSession => Some(EgressError::Failed {
                detail: String::from(FAULT),
            }),
            EgressError::Failed { .. } => None,
        };
        all.push(error);
    }
    all
}

/// Every `TallyError` variant, chained the same way.
pub fn every_tally_error() -> Vec<TallyError> {
    let mut all = Vec::new();
    let mut next = Some(TallyError::UnknownSession);
    while let Some(error) = next {
        next = match &error {
            TallyError::UnknownSession => Some(TallyError::Failed {
                detail: String::from(FAULT),
            }),
            TallyError::Failed { .. } => None,
        };
        all.push(error);
    }
    all
}

/// How an injected fault fails a call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuildFaultKind {
    /// The environment job fails with [`injected_failure`].
    Fails,
    /// A replica call returns this error; `prepare` reports it as its
    /// result and nothing pulled.
    Replica(ReplicaError),
    /// An egress call returns this error.
    Egress(EgressError),
    /// A tally call returns this error.
    Tally(TallyError),
    /// A git call returns this error.
    Git(GitError),
    /// A build-store call returns this error.
    Store(StoreError),
    /// An evidence call returns this error.
    Evidence(EvidenceError),
    /// The clock reads 1 ms below its previous reading.
    Backwards,
}

impl BuildFaultKind {
    /// The kind's name in scenario names: the variant's `Debug` without
    /// its fields.
    pub fn name(&self) -> String {
        let debug = match self {
            BuildFaultKind::Fails => String::from("fails"),
            BuildFaultKind::Replica(e) => format!("replica-{e:?}"),
            BuildFaultKind::Egress(e) => format!("egress-{e:?}"),
            BuildFaultKind::Tally(e) => format!("tally-{e:?}"),
            BuildFaultKind::Git(e) => format!("git-{e:?}"),
            BuildFaultKind::Store(e) => format!("store-{e:?}"),
            BuildFaultKind::Evidence(e) => format!("evidence-{e:?}"),
            BuildFaultKind::Backwards => String::from("backwards"),
        };
        debug
            .split([' ', '{', '('])
            .next()
            .unwrap_or_default()
            .to_lowercase()
    }
}

impl BuildCall {
    /// Every way this call can fail.
    pub fn fault_kinds(self) -> Vec<BuildFaultKind> {
        match self {
            BuildCall::ProposeEnvironment => vec![BuildFaultKind::Fails],
            BuildCall::Check
            | BuildCall::EgressHosts
            | BuildCall::Prepare
            | BuildCall::RunnerPaths
            | BuildCall::Open
            | BuildCall::RunData
            | BuildCall::Test
            | BuildCall::Suites
            | BuildCall::Plant
            | BuildCall::Export
            | BuildCall::Adopt
            | BuildCall::Sandbox
            | BuildCall::Close
            | BuildCall::Release => every_replica_error()
                .into_iter()
                .map(BuildFaultKind::Replica)
                .collect(),
            BuildCall::EgressOpen | BuildCall::EgressClose => every_egress_error()
                .into_iter()
                .map(BuildFaultKind::Egress)
                .collect(),
            BuildCall::TallyOpen | BuildCall::TallyClose => every_tally_error()
                .into_iter()
                .map(BuildFaultKind::Tally)
                .collect(),
            BuildCall::FetchBase
            | BuildCall::Read
            | BuildCall::Files
            | BuildCall::WithFiles
            | BuildCall::Snapshot
            | BuildCall::Diff
            | BuildCall::Apply
            | BuildCall::PatchBetween
            | BuildCall::Push => every_git_error()
                .into_iter()
                .map(BuildFaultKind::Git)
                .collect(),
            BuildCall::Create | BuildCall::Append | BuildCall::Load => every_store_error()
                .into_iter()
                .map(BuildFaultKind::Store)
                .collect(),
            BuildCall::Put | BuildCall::Get => every_evidence_error()
                .into_iter()
                .map(BuildFaultKind::Evidence)
                .collect(),
            BuildCall::Now => vec![BuildFaultKind::Backwards],
            BuildCall::AgentPolicy | BuildCall::RunId => Vec::new(),
        }
    }
}

/// One injected fault: the `occurrence`-th call (from 1, over the whole
/// scenario) of `call` fails as `kind`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildFault {
    /// The call.
    pub call: BuildCall,
    /// Which of its calls.
    pub occurrence: usize,
    /// How it fails.
    pub kind: BuildFaultKind,
}

/// The failure an injected `Fails` fault returns: 700 µUSD, unlike a
/// job's 1,000, so charging it as a success or as zero changes the total.
pub fn injected_failure() -> JobFailure {
    JobFailure::new("injected failure", "exit status 70", 700)
}

/// One named build scenario.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildAppScenario {
    /// Unique, `[a-z0-9-]+`.
    pub name: String,
    /// The configurations the replica knows.
    pub configs: Vec<(Vec<u8>, ReplicaScript)>,
    /// The agent's answers.
    pub agent: Vec<Response<ProposalReport>>,
    /// The injected fault, if any.
    pub fault: Option<BuildFault>,
    /// For a fault-matrix scenario, the hand-written scenario it varies.
    pub base: Option<String>,
    /// The requests, played in order on the same adapters.
    pub requests: Vec<BuildRequest>,
}

/// Everything a played scenario left behind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildPlayed {
    /// Each request's result, in order.
    pub results: Vec<Result<BuildReport, BuildEnvironmentError>>,
    /// Every build log in the store, in `BuildId` order.
    pub logs: Vec<(BuildId, BuildLog)>,
    /// The requests the agent received.
    pub agent: Vec<EnvironmentRequest>,
    /// Every port call, with the index of the request it belonged to.
    pub calls: Vec<(usize, BuildCall)>,
    /// The pods still open after the last request.
    pub open_pods: usize,
    /// The layers still prepared after the last request.
    pub prepared_layers: usize,
    /// The egress sessions still open after the last request.
    pub open_sessions: usize,
    /// The tally sessions still open after the last request.
    pub open_tally_sessions: usize,
}

#[derive(Debug, Default)]
struct Recorder {
    fault: Option<BuildFault>,
    request: Mutex<usize>,
    calls: Mutex<Vec<(usize, BuildCall)>>,
}

impl Recorder {
    fn record(&self, call: BuildCall) -> Option<BuildFaultKind> {
        let request = *self.request.lock().unwrap_or_else(PoisonError::into_inner);
        let mut calls = self.calls.lock().unwrap_or_else(PoisonError::into_inner);
        calls.push((request, call));
        let occurrence = calls.iter().filter(|(_, c)| *c == call).count();
        self.fault
            .as_ref()
            .filter(|f| f.call == call && f.occurrence == occurrence)
            .map(|f| f.kind.clone())
    }
}

struct Recording<'a, P> {
    inner: P,
    recorder: &'a Recorder,
}

impl<P> Recording<'_, P> {
    fn replica<T>(
        &self,
        call: BuildCall,
        run: impl FnOnce() -> Result<T, ReplicaError>,
    ) -> Result<T, ReplicaError> {
        match self.recorder.record(call) {
            Some(BuildFaultKind::Replica(error)) => Err(error),
            _ => run(),
        }
    }

    fn git<T>(
        &self,
        call: BuildCall,
        run: impl FnOnce() -> Result<T, GitError>,
    ) -> Result<T, GitError> {
        match self.recorder.record(call) {
            Some(BuildFaultKind::Git(error)) => Err(error),
            _ => run(),
        }
    }

    fn egress<T>(
        &self,
        call: BuildCall,
        run: impl FnOnce() -> Result<T, EgressError>,
    ) -> Result<T, EgressError> {
        match self.recorder.record(call) {
            Some(BuildFaultKind::Egress(error)) => Err(error),
            _ => run(),
        }
    }

    fn tally<T>(
        &self,
        call: BuildCall,
        run: impl FnOnce() -> Result<T, TallyError>,
    ) -> Result<T, TallyError> {
        match self.recorder.record(call) {
            Some(BuildFaultKind::Tally(error)) => Err(error),
            _ => run(),
        }
    }

    fn store<T>(
        &self,
        call: BuildCall,
        run: impl FnOnce() -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        match self.recorder.record(call) {
            Some(BuildFaultKind::Store(error)) => Err(error),
            _ => run(),
        }
    }

    fn evidence<T>(
        &self,
        call: BuildCall,
        run: impl FnOnce() -> Result<T, EvidenceError>,
    ) -> Result<T, EvidenceError> {
        match self.recorder.record(call) {
            Some(BuildFaultKind::Evidence(error)) => Err(error),
            _ => run(),
        }
    }
}

impl EnvironmentAgent for Recording<'_, MemoryEnvironmentAgent> {
    fn propose_environment(
        &self,
        request: &EnvironmentRequest,
    ) -> Result<ProposalReport, JobFailure> {
        let result = self.inner.propose_environment(request);
        match self.recorder.record(BuildCall::ProposeEnvironment) {
            Some(_) => Err(injected_failure()),
            None => result,
        }
    }
}

impl Replica for Recording<'_, MemoryReplica> {
    fn check(&self, config: &ReplicaConfig) -> Result<(), ReplicaError> {
        self.replica(BuildCall::Check, || self.inner.check(config))
    }
    fn egress(&self, config: &ReplicaConfig) -> Result<Vec<String>, ReplicaError> {
        self.replica(BuildCall::EgressHosts, || self.inner.egress(config))
    }
    fn prepare(
        &self,
        config: &ReplicaConfig,
        workspace: &WorkspaceBytes,
        egress: Option<Broker>,
    ) -> PrepareReport {
        match self.recorder.record(BuildCall::Prepare) {
            Some(BuildFaultKind::Replica(error)) => PrepareReport {
                exemptions: Vec::new(),
                result: Err(error),
            },
            _ => self.inner.prepare(config, workspace, egress),
        }
    }
    fn agent_policy(&self) -> AgentPolicy {
        let _ = self.recorder.record(BuildCall::AgentPolicy);
        self.inner.agent_policy()
    }
    fn runner_paths(&self, prepared: &PreparedId) -> Result<Vec<RelativePath>, ReplicaError> {
        self.replica(BuildCall::RunnerPaths, || self.inner.runner_paths(prepared))
    }
    fn excluded_files(&self, prepared: &PreparedId) -> Result<Vec<ExcludedFiles>, ReplicaError> {
        self.inner.excluded_files(prepared)
    }
    fn code_checks(&self, prepared: &PreparedId) -> Result<Vec<CodeCheck>, ReplicaError> {
        self.inner.code_checks(prepared)
    }
    fn gate_inputs(&self, config: &ReplicaConfig) -> Result<boneli_app::GateInputs, ReplicaError> {
        self.inner.gate_inputs(config)
    }
    fn check_commands(
        &self,
        prepared: &PreparedId,
    ) -> Result<Vec<boneli_app::CheckCommand>, ReplicaError> {
        self.inner.check_commands(prepared)
    }
    fn open(
        &self,
        prepared: &PreparedId,
        phase: Phase,
        workspace: &WorkspaceBytes,
        brokers: Vec<Broker>,
    ) -> Result<ReplicaPodId, ReplicaError> {
        self.replica(BuildCall::Open, || {
            self.inner.open(prepared, phase, workspace, brokers)
        })
    }
    fn open_checked(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
    ) -> Result<(ReplicaPodId, Vec<CodeCheckRun>), ReplicaError> {
        self.inner.open_checked(prepared, workspace)
    }
    fn probe_checks(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
        files: &[ProbeFile],
    ) -> Result<boneli_app::ProbedChecks, ReplicaError> {
        self.inner.probe_checks(prepared, workspace, files)
    }
    fn run_data(&self, pod: &ReplicaPodId, run: &RunId) -> Result<RunData, ReplicaError> {
        self.replica(BuildCall::RunData, || self.inner.run_data(pod, run))
    }
    fn test(
        &self,
        pod: &ReplicaPodId,
        run: &RunId,
        selection: &Selection,
    ) -> Result<TestReport, ReplicaError> {
        self.replica(BuildCall::Test, || self.inner.test(pod, run, selection))
    }
    fn suites(&self, config: &ReplicaConfig) -> Result<Vec<SuiteInfo>, ReplicaError> {
        self.replica(BuildCall::Suites, || self.inner.suites(config))
    }
    fn plant(
        &self,
        pod: &ReplicaPodId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<(), ReplicaError> {
        self.replica(BuildCall::Plant, || self.inner.plant(pod, files))
    }
    fn export(&self, pod: &ReplicaPodId) -> Result<Vec<u8>, ReplicaError> {
        self.replica(BuildCall::Export, || self.inner.export(pod))
    }
    /// Only the gates read the listing (ADR-089); the env builder never
    /// calls it, so it has no fault point.
    fn export_with_skipped(&self, pod: &ReplicaPodId) -> Result<WorkspaceExport, ReplicaError> {
        self.inner.export_with_skipped(pod)
    }
    fn adopt(
        &self,
        config: &ReplicaConfig,
        adoption: &Adoption,
    ) -> Result<ReplicaConfig, ReplicaError> {
        self.replica(BuildCall::Adopt, || self.inner.adopt(config, adoption))
    }
    fn sandbox(&self, pod: &ReplicaPodId) -> Result<SandboxId, ReplicaError> {
        self.replica(BuildCall::Sandbox, || self.inner.sandbox(pod))
    }
    fn close(&self, pod: &ReplicaPodId) -> Result<(), ReplicaError> {
        self.replica(BuildCall::Close, || self.inner.close(pod))
    }
    fn release(&self, prepared: &PreparedId) -> Result<(), ReplicaError> {
        self.replica(BuildCall::Release, || self.inner.release(prepared))
    }
}

/// The scenario's egress: [`MemoryEgress`], with one connection to each
/// allowed host that is [`HOST`] through every session it opens, as a
/// prepare would make.
struct ConnectingEgress(MemoryEgress);

impl Egress for Recording<'_, ConnectingEgress> {
    fn open(&self, hosts: &[String]) -> Result<EgressSession, EgressError> {
        self.egress(BuildCall::EgressOpen, || {
            let session = self.inner.0.open(hosts)?;
            if hosts.iter().any(|h| h == HOST) {
                self.inner.0.connect(&session, HOST);
            }
            Ok(session)
        })
    }
    fn close(&self, session: &EgressSession) -> Result<EgressRecord, EgressError> {
        self.egress(BuildCall::EgressClose, || self.inner.0.close(session))
    }
}

/// The scenario's tally: the one the replica's pods report to.
impl Tally for Recording<'_, Arc<MemoryTally>> {
    fn open(&self) -> Result<TallySession, TallyError> {
        self.tally(BuildCall::TallyOpen, || self.inner.open())
    }
    fn close(&self, session: &TallySession) -> Result<TallyRecord, TallyError> {
        self.tally(BuildCall::TallyClose, || self.inner.close(session))
    }
}

impl Git for Recording<'_, MemoryGit> {
    fn fetch_base(&self, repo: &RepoUrl, base: &CommitSha) -> Result<CheckoutId, GitError> {
        self.git(BuildCall::FetchBase, || self.inner.fetch_base(repo, base))
    }
    fn read(
        &self,
        checkout: &CheckoutId,
        path: &RelativePath,
    ) -> Result<Option<Vec<u8>>, GitError> {
        self.git(BuildCall::Read, || self.inner.read(checkout, path))
    }

    fn files(&self, checkout: &CheckoutId) -> Result<boneli_app::TreeFiles, GitError> {
        self.git(BuildCall::Files, || self.inner.files(checkout))
    }
    fn with_files(
        &self,
        checkout: &CheckoutId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<CheckoutId, GitError> {
        self.git(BuildCall::WithFiles, || {
            self.inner.with_files(checkout, files)
        })
    }
    fn snapshot(&self, checkout: &CheckoutId) -> Result<Vec<u8>, GitError> {
        self.git(BuildCall::Snapshot, || self.inner.snapshot(checkout))
    }
    fn diff(&self, checkout: &CheckoutId, workspace: &[u8]) -> Result<Vec<u8>, GitError> {
        self.git(BuildCall::Diff, || self.inner.diff(checkout, workspace))
    }
    fn changes_between(
        &self,
        from: &[u8],
        to: &[u8],
    ) -> Result<boneli_app::WorkspaceChanges, GitError> {
        // `OnboardRepo` never compares workspaces, so there is no call to
        // record.
        self.inner.changes_between(from, to)
    }
    fn apply(&self, checkout: &CheckoutId, diff: &[u8]) -> Result<CheckoutId, GitError> {
        self.git(BuildCall::Apply, || self.inner.apply(checkout, diff))
    }
    fn patch_between(
        &self,
        base: &CheckoutId,
        after: &CheckoutId,
    ) -> Result<Result<Patch, UnreadablePath>, GitError> {
        self.git(BuildCall::PatchBetween, || {
            self.inner.patch_between(base, after)
        })
    }
    fn push(
        &self,
        checkout: &CheckoutId,
        branch: &BranchName,
        commit: &CommitInfo,
    ) -> Result<CommitSha, GitError> {
        self.git(BuildCall::Push, || {
            self.inner.push(checkout, branch, commit)
        })
    }
}

impl BuildStore for Recording<'_, MemoryBuildStore> {
    fn create(&self, id: &BuildId, start: &BuildStart) -> Result<(), StoreError> {
        self.store(BuildCall::Create, || self.inner.create(id, start))
    }
    fn append(&self, id: &BuildId, event: &BuildEvent) -> Result<(), StoreError> {
        self.store(BuildCall::Append, || self.inner.append(id, event))
    }
    fn load(&self, id: &BuildId) -> Result<BuildLog, StoreError> {
        self.store(BuildCall::Load, || self.inner.load(id))
    }
}

impl Evidence for Recording<'_, MemoryEvidence> {
    fn put(&self, content: &[u8]) -> Result<EvidenceRef, EvidenceError> {
        self.evidence(BuildCall::Put, || self.inner.put(content))
    }
    fn get(&self, reference: &EvidenceRef) -> Result<Vec<u8>, EvidenceError> {
        self.evidence(BuildCall::Get, || self.inner.get(reference))
    }
}

/// The scenario's clock; a `Backwards` fault reads 1 ms below the reading
/// before it.
struct RecordingClock<'a> {
    inner: StepClock,
    recorder: &'a Recorder,
    last: Mutex<Option<u64>>,
}

impl Clock for RecordingClock<'_> {
    fn now_ms(&self) -> u64 {
        let reading = self.inner.now_ms();
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        let now = match (self.recorder.record(BuildCall::Now), *last) {
            (Some(BuildFaultKind::Backwards), Some(previous)) => previous.saturating_sub(1),
            _ => reading,
        };
        *last = Some(now);
        now
    }
}

impl Ids for Recording<'_, SequentialIds> {
    fn run_id(&self) -> RunId {
        let _ = self.recorder.record(BuildCall::RunId);
        self.inner.run_id()
    }
}

/// Plays one scenario on fresh adapters.
pub fn play(scenario: &BuildAppScenario) -> BuildPlayed {
    let recorder = Recorder {
        fault: scenario.fault.clone(),
        ..Recorder::default()
    };
    let agent = Recording {
        inner: MemoryEnvironmentAgent::new(scenario.agent.clone()),
        recorder: &recorder,
    };
    let reported = Arc::new(MemoryTally::new());
    let replica = Recording {
        inner: MemoryReplica::new(scenario.configs.clone())
            .with_policy(policy())
            .with_tally(Arc::clone(&reported)),
        recorder: &recorder,
    };
    let tally = Recording {
        inner: reported,
        recorder: &recorder,
    };
    let git = Recording {
        inner: MemoryGit::new(vec![GitCommit {
            repo: RepoUrl::new(String::from(REPO)),
            sha: commit(),
            files: tree(),
        }]),
        recorder: &recorder,
    };
    let egress = Recording {
        inner: ConnectingEgress(MemoryEgress::new()),
        recorder: &recorder,
    };
    let builds = Recording {
        inner: MemoryBuildStore::new(),
        recorder: &recorder,
    };
    let evidence = Recording {
        inner: MemoryEvidence::new(),
        recorder: &recorder,
    };
    let ids = Recording {
        inner: SequentialIds::new(),
        recorder: &recorder,
    };
    let clock = RecordingClock {
        inner: StepClock::new(1_000, 10),
        recorder: &recorder,
        last: Mutex::new(None),
    };
    let builder = BuildEnvironment {
        agent: &agent,
        replica: &replica,
        git: &git,
        egress: &egress,
        tally: &tally,
        builds: &builds,
        evidence: &evidence,
        clock: &clock,
        ids: &ids,
    };
    let mut results = Vec::new();
    for (k, request) in scenario.requests.iter().enumerate() {
        *recorder
            .request
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = k;
        results.push(builder.run(request.clone()));
    }
    let calls = recorder
        .calls
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    BuildPlayed {
        results,
        logs: builds.inner.logs(),
        agent: agent.inner.requests(),
        calls,
        open_pods: replica.inner.open_pods(),
        prepared_layers: replica.inner.prepared_layers(),
        open_sessions: egress.inner.0.open_sessions().len(),
        open_tally_sessions: tally.inner.open_sessions().len(),
    }
}

/// For each scenario, in order: `build-app-scenario <name>`, the pretty
/// `Debug` of [`play`]'s result, then `display <k>: <error>` for every
/// request `k` that returned an error.
pub fn render(scenarios: &[BuildAppScenario]) -> String {
    let mut out = String::new();
    for scenario in scenarios {
        let played = play(scenario);
        // Writing to a String cannot fail.
        let _ = write!(out, "build-app-scenario {}\n{played:#?}\n", scenario.name);
        for (k, result) in played.results.iter().enumerate() {
            if let Err(error) = result {
                let _ = writeln!(out, "display {k}: {error}");
            }
        }
    }
    out
}

// ------------------------------------------------------------------ Corpus

/// The commit every scenario builds for.
pub fn commit() -> CommitSha {
    // A literal of 40 lowercase hexadecimal digits.
    CommitSha::parse(COMMIT).unwrap_or_else(|_| unreachable!())
}

fn path(text: &str) -> RelativePath {
    // Every literal below is a valid path.
    RelativePath::parse(text).unwrap_or_else(|_| unreachable!())
}

/// The commit's files: a manifest and one test file.
pub fn tree() -> Tree {
    let mut tree = Tree::new();
    for (p, content) in [("package.json", "{}"), ("src/a.test.ts", "tests of a")] {
        tree.insert(TreePath::from(&path(p)), content.as_bytes().to_vec());
    }
    tree
}

/// The runner of the corpus: the memory replica's planted-file form.
pub fn memory_runner() -> RunnerPlants {
    RunnerPlants {
        name: String::from("memory"),
        pass_fail: String::from(
            "pass boneli plant pass\nfail boneli plant fail\nflaky boneli plant flaky\n\
             snapshot boneli plant snapshot\n",
        ),
        counted: String::from(
            "\ncpass boneli plant pass\nerror boneli plant flaky\n\
             assertion boneli plant flaky assertion\nuncaught boneli plant flaky uncaught\n\
             timeout boneli plant flaky timeout\n\
             slow boneli plant flaky slow\nhook boneli plant flaky hook\n\
             suite boneli plant suite one\nsuite boneli plant suite two\n\
             suite boneli plant suite three\nsuite boneli plant suite hook\n\
             depths \"boneli plant depths\"\n",
        ),
        unhandled: String::from("unhandled boneli plant unhandled\n"),
        guard: None,
        tests: vec![String::from("*.test.ts"), String::from("*.spec.ts")],
        dot_names: false,
        links: true,
        haste: false,
        names: ReportNames::Joined,
    }
}

fn node() -> CatalogueImage {
    CatalogueImage {
        image: String::from("library/node"),
        digest: format!("sha256:{}", "1".repeat(64)),
    }
}

/// The policy every scenario's replica holds agent configurations to.
pub fn policy() -> AgentPolicy {
    AgentPolicy {
        platform: String::from("linux/amd64"),
        egress: vec![String::from(HOST)],
        images: vec![node()],
        max_pod: PodLimits {
            memory_bytes: 1 << 30,
            processes: 64,
            cpu_millis: 1000,
            workspace_bytes: 1 << 26,
            workspace_inodes: 10_000,
            tmp_bytes: 1 << 26,
            shm_bytes: 1 << 26,
        },
        max_command: Limits {
            wall_ms: 60_000,
            output_bytes: 65_536,
        },
    }
}

/// A sound configuration: one suite of two passing cases, the image
/// [`node`] let in by the `library/` exemption, egress [`HOST`].
pub fn sound() -> ReplicaScript {
    let case = |name: &str| TestCase {
        file: String::from("src/a.test.ts"),
        name: String::from(name),
        outcome: CaseOutcome::Passed,
        failures: Vec::new(),
    };
    ReplicaScript {
        min_passed: vec![2],
        max_live_copies: 2,
        egress: vec![String::from(HOST)],
        suites: vec![SuiteRun {
            suite: String::from("unit"),
            status: ExitStatus::Code(0),
            cases: vec![case("adds"), case("subtracts")],
            refusals: Refusals::none(),
        }],
        suffixes: vec![vec![String::from(".test.ts")]],
        no_report: Vec::new(),
        runner_paths: Vec::new(),
        excluded: Vec::new(),
        artifacts: false,
        exclusions: false,
        images: vec![node()],
        pod: policy().max_pod,
        command: policy().max_command,
        exemptions: ContainerName::parse("app")
            .map(|container| PulledExemption {
                container,
                image: node().image,
                digest: node().digest,
                exemption: ImageExemption {
                    registry: String::from("docker.io"),
                    scope: String::from("library/"),
                },
            })
            .into_iter()
            .collect(),
        prepare_fails: false,
        setup_writes: Vec::new(),
        setup_links: Vec::new(),
        baseline_writes: Vec::new(),
        pipeline: Pipeline::default(),
        single_pipeline: None,
        racy: None,
        uncovered: Vec::new(),
        command_suffixes: Vec::new(),
        checks: Vec::new(),
        setup_fails_on: Vec::new(),
        setup_needs: Vec::new(),
        data_fails: false,
        overlapping: false,
        suite_pipelines: Vec::new(),
        scratch: None,
        skipped_nodes: Vec::new(),
    }
}

/// The transcript every scripted environment job names (ADR-072, D11).
fn job_transcript() -> boneli_domain::Transcript {
    boneli_domain::Transcript::Stored(
        boneli_domain::EvidenceRef::parse("sha256:environment-transcript").expect("a reference"),
    )
}

fn proposal(bytes: &[u8]) -> Response<ProposalReport> {
    Response::Answer(ProposalReport {
        proposal: EnvironmentProposal::Config {
            bytes: bytes.to_vec(),
            suites: vec![SuitePlan {
                suite: String::from("unit"),
                runner: String::from("memory"),
            }],
        },
        transcript: job_transcript(),
        cost_micro_usd: AGENT_COST,
    })
}

/// A request for the corpus's commit with `attempts` attempts.
pub fn request(source: Source, attempts: u32) -> BuildRequest {
    BuildRequest {
        repo: RepoUrl::new(String::from(REPO)),
        commit: commit(),
        source,
        budget: BuildBudget {
            attempts,
            budget: Budget {
                cost_micro_usd: 1_000_000,
                duration_ms: 100_000_000,
            },
        },
        runners: vec![memory_runner()],
    }
}

/// The operator's configuration of the corpus.
pub fn operator() -> ReplicaConfig {
    ReplicaConfig {
        bytes: b"hand".to_vec(),
        origin: ImageOrigin::Operator,
    }
}

fn scenario(
    name: &str,
    agent: Vec<Response<ProposalReport>>,
    requests: Vec<BuildRequest>,
) -> BuildAppScenario {
    let mut hand = sound();
    hand.exemptions = Vec::new();
    BuildAppScenario {
        name: String::from(name),
        configs: vec![(b"cfg".to_vec(), sound()), (b"hand".to_vec(), hand)],
        agent,
        fault: None,
        base: None,
        requests,
    }
}

/// The hand-written scenarios, in a fixed order. The fault matrix varies
/// those named in [`FAULT_BASES`].
pub fn hand_written() -> Vec<BuildAppScenario> {
    let question = Response::Answer(ProposalReport {
        proposal: EnvironmentProposal::Question {
            text: String::from("which image has node 22?"),
        },
        transcript: job_transcript(),
        cost_micro_usd: AGENT_COST,
    });
    vec![
        scenario(
            "agent-ready",
            vec![proposal(b"cfg")],
            vec![request(Source::Agent, 1)],
        ),
        scenario(
            "operator-ready",
            Vec::new(),
            vec![request(Source::Operator(operator()), 1)],
        ),
        scenario(
            "refused-then-ready",
            vec![proposal(b"unknown"), proposal(b"cfg")],
            vec![request(Source::Agent, 2)],
        ),
        scenario("question", vec![question], vec![request(Source::Agent, 4)]),
    ]
}

/// The hand-written scenarios the fault matrix varies: the agent's and
/// the operator's whole paths, which make every call the others make.
pub const FAULT_BASES: [&str; 2] = ["agent-ready", "operator-ready"];

/// The fault matrix (ADR-004, D7): for every port call a base of
/// [`FAULT_BASES`] made, one scenario per fault kind of that call. The
/// first clock reading of a request is no fault point: no earlier reading
/// exists to go back from.
pub fn fault_scenarios() -> Vec<BuildAppScenario> {
    let mut all = Vec::new();
    for base in hand_written()
        .into_iter()
        .filter(|s| FAULT_BASES.contains(&s.name.as_str()))
    {
        let played = play(&base);
        let mut seen: Vec<BuildCall> = Vec::new();
        let mut timed: Vec<usize> = Vec::new();
        for &(request, call) in &played.calls {
            seen.push(call);
            let occurrence = seen.iter().filter(|c| **c == call).count();
            if call == BuildCall::Now && !timed.contains(&request) {
                timed.push(request);
                continue;
            }
            for kind in call.fault_kinds() {
                all.push(BuildAppScenario {
                    name: format!("fault-{}-{call:?}-{occurrence}-{}", base.name, kind.name())
                        .to_lowercase(),
                    base: Some(base.name.clone()),
                    fault: Some(BuildFault {
                        call,
                        occurrence,
                        kind,
                    }),
                    ..base.clone()
                });
            }
        }
    }
    all
}

/// The corpus: the hand-written scenarios, then the fault matrix.
pub fn scenarios() -> Vec<BuildAppScenario> {
    let mut all = hand_written();
    all.extend(fault_scenarios());
    all
}
