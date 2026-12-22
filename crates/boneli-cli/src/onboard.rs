//! `boneli onboard` (ADR-112, D4): one build of a repository's replica
//! configuration by `OnboardRepo`, the sweep after it, and the record
//! stored for the operator. Generic over the ports, so every stage and
//! every fault is tested on `boneli-memory`; [`crate::wire::onboard`]
//! builds the real adapters.
//!
//! The order: seal the Claude Code binary's layer (an agent's build only),
//! open the API egress session (`egress::phase`, `api.anthropic.com:443`
//! alone), build the agent, run `OnboardRepo`, sweep, end the session,
//! release the binary's layer, end the host's part (the git root) and
//! store the record last, so that it names everything left behind. An
//! operator's build (`--replica`) runs no agent: no layer, no session,
//! and an [`EnvironmentAgent`] that fails if the builder ever asks it.
//!
//! **The sweep.** The builder ends what it opens on every path, and says
//! what it could not end (`BuildReport::cleanup`). The sweep does not take
//! its word: decorators on the `Replica`, `Egress` and `Tally` ports the
//! builder sees keep every prepared layer, pod and session it opened until
//! the port ended it, and after `OnboardRepo::run` returns, however it
//! returned, each one still held is ended once more on the undecorated
//! port: pods, then prepared layers, then egress and tally sessions. One
//! whose end the builder tried and that failed is retried; one it never
//! tried to end is a builder bug, logged `onboard.left_open`. What still
//! fails is named in the record's `left` and logged
//! `onboard.cleanup_failed`. Either fails the command.
//!
//! **What is printed.** Standard output gets one line: `ok` or `failed`,
//! the build, the outcome's kind and the record's reference. The log
//! names stages, kinds, ids and errors of the runner's ports. Neither
//! ever holds agent text (a question, a failure's detail, a declared
//! command): the record does, and `docs/cli.md` says how to read it.

pub mod record;

use std::cell::RefCell;
use std::fmt;
use std::time::Instant;

use boneli_agent_claude_code::BinaryLayer;
use boneli_app::{
    Adoption, Broker, BuildEnvironment, BuildEnvironmentError, BuildStore, CheckCommand, Clock,
    CodeCheck, CodeCheckRun, Egress, EgressError, EgressRecord, EgressSession, EnvironmentAgent,
    EnvironmentRequest, Evidence, ExcludedFiles, GateInputs, Git, Ids, JobFailure, OnboardRepo,
    OnboardRequest, Onboarded, Phase, PrepareReport, PreparedId, ProbeFile, ProbedChecks,
    ProposalReport, RelativePath, Replica, ReplicaConfig, ReplicaError, ReplicaPodId, RepoUrl,
    RunData, RunnerPlants, SandboxId, Selection, SuiteInfo, Tally, TallyError, TallyRecord,
    TallySession, TestReport, WorkspaceBytes, WorkspaceExport,
};
use boneli_app::{AgentPolicy, ImageOrigin};
use boneli_domain::{BuildBudget, BuildId, BuildOutcome, CommitSha, EvidenceRef, RunId};

use crate::egress::{self, Sessions};
use crate::log::{Level, Log};
use crate::onboard::record::Record;

/// The egress phase of the environment job, as the log names it.
pub const PHASE: &str = "environment";

/// What one onboarding is about: everything read and checked before the
/// first port call.
pub struct Plan {
    /// `--repository`.
    pub repo: RepoUrl,
    /// `--commit`.
    pub commit: CommitSha,
    /// `--replica`: the operator's configuration, which the builder runs
    /// unjudged; `None` for an agent's build.
    pub operator: Option<ReplicaConfig>,
    /// `[env_builder.budget]`.
    pub budget: BuildBudget,
    /// The runners a suite plan may name.
    pub runners: Vec<RunnerPlants>,
}

/// What the host gives an onboarding beyond the ports.
pub trait OnboardHost {
    /// Seals the Claude Code binary as a layer, once per process
    /// (`prepare_binary`, which checks size and SHA-256 against the pin
    /// before anything else).
    fn seal_binary(&self) -> Result<BinaryLayer, String>;
    /// Releases the layer [`OnboardHost::seal_binary`] gave.
    fn release_binary(&self, binary: &BinaryLayer) -> Result<(), String>;
    /// Removes what the onboarding made on the host outside the ports: its
    /// git root. Runs once, at the end of every onboarding.
    fn end(&self) -> Result<(), String>;
}

/// Builds the environment agent of one onboarding.
pub trait Builders {
    /// The agent whose jobs run `binary` and reach the API through the
    /// egress socket `egress_socket` on the host.
    fn environment<'a>(
        &'a self,
        binary: &BinaryLayer,
        egress_socket: &str,
    ) -> Result<Box<dyn EnvironmentAgent + 'a>, String>;
}

/// The ports of one onboarding.
pub struct Ports<'a> {
    /// The repository.
    pub git: &'a dyn Git,
    /// The replica adapter, under the operator's load policy.
    pub replica: &'a dyn Replica,
    /// The prepare's egress sessions.
    pub egress: &'a dyn Egress,
    /// The counted pods' tally.
    pub tally: &'a dyn Tally,
    /// The build logs.
    pub builds: &'a dyn BuildStore,
    /// The one evidence store: configurations, egress logs, transcripts
    /// and the record.
    pub evidence: &'a dyn Evidence,
    /// The build's clock.
    pub clock: &'a dyn Clock,
    /// The build's ids.
    pub ids: &'a dyn Ids,
    /// The API session of the environment job, whose log comes back
    /// however it ended.
    pub sessions: &'a dyn Sessions,
    /// The host.
    pub host: &'a dyn OnboardHost,
    /// The agent.
    pub builders: &'a dyn Builders,
    /// The log.
    pub log: &'a Log,
}

/// What an onboarding gave.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The build, when `OnboardRepo` gave one.
    pub build: Option<BuildId>,
    /// Its outcome's kind (`boneli_app::outcome_kind`).
    pub outcome: Option<&'static str>,
    /// The stored record.
    pub record: Option<EvidenceRef>,
    /// What the sweep found the builder had never tried to end.
    pub left_open: Vec<String>,
    /// What stays after its second try: a handle the sweep could not end,
    /// the binary's layer, the git root.
    pub left: Vec<String>,
    /// Every other problem: the first failure of a stage, a cut egress
    /// log, a record that could not be stored.
    pub problems: Vec<String>,
}

impl Report {
    /// Whether the onboarding did what it was asked: a `Ready` build whose
    /// record is stored, with nothing left behind and no other problem.
    pub fn held(&self) -> bool {
        self.outcome == Some("ready")
            && self.record.is_some()
            && self.left_open.is_empty()
            && self.left.is_empty()
            && self.problems.is_empty()
    }

    /// The exit code: 0 only when [`Report::held`].
    pub fn exit_code(&self) -> u8 {
        if self.held() {
            crate::EXIT_OK
        } else {
            crate::EXIT_FAILED
        }
    }

    /// The line on standard output: runner-made words and ids only.
    pub fn line(&self) -> String {
        let verdict = if self.held() { "ok" } else { "failed" };
        match (&self.build, self.outcome) {
            (Some(build), Some(kind)) => format!(
                "{verdict}: build {} {kind} record {}",
                build.as_str(),
                self.record
                    .as_ref()
                    .map_or("not stored", EvidenceRef::as_str)
            ),
            _ => format!("{verdict}: onboarding ended without a record"),
        }
    }
}

/// A monotonic clock in milliseconds since it was made: the build measures
/// durations only, and a wall clock that steps back would shorten them.
pub struct WallClock {
    start: Instant,
}

impl WallClock {
    /// A clock that starts at 0 now.
    pub fn new() -> WallClock {
        WallClock {
            start: Instant::now(),
        }
    }
}

impl Default for WallClock {
    fn default() -> WallClock {
        WallClock::new()
    }
}

impl Clock for WallClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// The agent of an operator's build: the builder runs an operator's
/// configuration unjudged and never asks it. If it ever does, the build
/// fails instead of running a model.
struct NoAgent;

impl EnvironmentAgent for NoAgent {
    fn propose_environment(&self, _: &EnvironmentRequest) -> Result<ProposalReport, JobFailure> {
        Err(JobFailure::new(
            "an operator's build has no environment agent",
            "",
            0,
        ))
    }
}

/// One thing the builder opened and the port has not ended yet.
#[derive(Clone, Debug)]
enum Opened {
    Pod(ReplicaPodId),
    Prepared(PreparedId),
    Egress(EgressSession),
    Tally(TallySession),
}

impl Opened {
    /// The sweep's order: pods before the layers they stand on, sessions
    /// after the pods that use them.
    fn rank(&self) -> u8 {
        match self {
            Opened::Pod(_) => 0,
            Opened::Prepared(_) => 1,
            Opened::Egress(_) => 2,
            Opened::Tally(_) => 3,
        }
    }

    fn same(&self, other: &Opened) -> bool {
        match (self, other) {
            (Opened::Pod(a), Opened::Pod(b)) => a == b,
            (Opened::Prepared(a), Opened::Prepared(b)) => a == b,
            (Opened::Egress(a), Opened::Egress(b)) => a.id == b.id,
            (Opened::Tally(a), Opened::Tally(b)) => a.id == b.id,
            _ => false,
        }
    }
}

impl fmt::Display for Opened {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Opened::Pod(id) => write!(f, "pod {}", id.as_str()),
            Opened::Prepared(id) => write!(f, "prepared layer {}", id.as_str()),
            Opened::Egress(s) => write!(f, "egress session {}", s.id.as_str()),
            Opened::Tally(s) => write!(f, "tally session {}", s.id.as_str()),
        }
    }
}

/// What the decorators saw: every handle still held, and whether the
/// builder tried to end it.
#[derive(Default)]
struct Track {
    held: RefCell<Vec<(Opened, bool)>>,
}

impl Track {
    fn opened(&self, opened: Opened) {
        self.held.borrow_mut().push((opened, false));
    }

    /// Records the end of `what`: gone when it ended, marked when it
    /// failed.
    fn ended(&self, what: &Opened, ok: bool) {
        let mut held = self.held.borrow_mut();
        if ok {
            held.retain(|(h, _)| !h.same(what));
        } else {
            for (h, tried) in held.iter_mut() {
                if h.same(what) {
                    *tried = true;
                }
            }
        }
    }

    fn take(&self) -> Vec<(Opened, bool)> {
        let mut held = std::mem::take(&mut *self.held.borrow_mut());
        held.sort_by_key(|(h, _)| h.rank());
        held
    }
}

/// The `Replica` port the builder sees: the inner one, with what it opens
/// kept in `track`.
struct TrackedReplica<'a> {
    inner: &'a dyn Replica,
    track: &'a Track,
}

impl Replica for TrackedReplica<'_> {
    fn check(&self, config: &ReplicaConfig) -> Result<(), ReplicaError> {
        self.inner.check(config)
    }
    fn egress(&self, config: &ReplicaConfig) -> Result<Vec<String>, ReplicaError> {
        self.inner.egress(config)
    }
    fn gate_inputs(&self, config: &ReplicaConfig) -> Result<GateInputs, ReplicaError> {
        self.inner.gate_inputs(config)
    }
    fn prepare(
        &self,
        config: &ReplicaConfig,
        workspace: &WorkspaceBytes,
        egress: Option<Broker>,
    ) -> PrepareReport {
        let report = self.inner.prepare(config, workspace, egress);
        if let Ok(prepared) = &report.result {
            self.track.opened(Opened::Prepared(prepared.clone()));
        }
        report
    }
    fn agent_policy(&self) -> AgentPolicy {
        self.inner.agent_policy()
    }
    fn runner_paths(&self, prepared: &PreparedId) -> Result<Vec<RelativePath>, ReplicaError> {
        self.inner.runner_paths(prepared)
    }
    fn code_checks(&self, prepared: &PreparedId) -> Result<Vec<CodeCheck>, ReplicaError> {
        self.inner.code_checks(prepared)
    }
    fn check_commands(&self, prepared: &PreparedId) -> Result<Vec<CheckCommand>, ReplicaError> {
        self.inner.check_commands(prepared)
    }
    fn excluded_files(&self, prepared: &PreparedId) -> Result<Vec<ExcludedFiles>, ReplicaError> {
        self.inner.excluded_files(prepared)
    }
    fn open(
        &self,
        prepared: &PreparedId,
        phase: Phase,
        workspace: &WorkspaceBytes,
        brokers: Vec<Broker>,
    ) -> Result<ReplicaPodId, ReplicaError> {
        let pod = self.inner.open(prepared, phase, workspace, brokers)?;
        self.track.opened(Opened::Pod(pod.clone()));
        Ok(pod)
    }
    fn open_checked(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
    ) -> Result<(ReplicaPodId, Vec<CodeCheckRun>), ReplicaError> {
        let (pod, runs) = self.inner.open_checked(prepared, workspace)?;
        self.track.opened(Opened::Pod(pod.clone()));
        Ok((pod, runs))
    }
    fn probe_checks(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
        files: &[ProbeFile],
    ) -> Result<ProbedChecks, ReplicaError> {
        self.inner.probe_checks(prepared, workspace, files)
    }
    fn run_data(&self, pod: &ReplicaPodId, run: &RunId) -> Result<RunData, ReplicaError> {
        self.inner.run_data(pod, run)
    }
    fn test(
        &self,
        pod: &ReplicaPodId,
        run: &RunId,
        selection: &Selection,
    ) -> Result<TestReport, ReplicaError> {
        self.inner.test(pod, run, selection)
    }
    fn suites(&self, config: &ReplicaConfig) -> Result<Vec<SuiteInfo>, ReplicaError> {
        self.inner.suites(config)
    }
    fn plant(
        &self,
        pod: &ReplicaPodId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<(), ReplicaError> {
        self.inner.plant(pod, files)
    }
    fn export(&self, pod: &ReplicaPodId) -> Result<Vec<u8>, ReplicaError> {
        self.inner.export(pod)
    }
    fn export_with_skipped(&self, pod: &ReplicaPodId) -> Result<WorkspaceExport, ReplicaError> {
        self.inner.export_with_skipped(pod)
    }
    fn adopt(
        &self,
        config: &ReplicaConfig,
        adoption: &Adoption,
    ) -> Result<ReplicaConfig, ReplicaError> {
        self.inner.adopt(config, adoption)
    }
    fn sandbox(&self, pod: &ReplicaPodId) -> Result<SandboxId, ReplicaError> {
        self.inner.sandbox(pod)
    }
    fn close(&self, pod: &ReplicaPodId) -> Result<(), ReplicaError> {
        let result = self.inner.close(pod);
        self.track.ended(&Opened::Pod(pod.clone()), result.is_ok());
        result
    }
    fn release(&self, prepared: &PreparedId) -> Result<(), ReplicaError> {
        let result = self.inner.release(prepared);
        self.track
            .ended(&Opened::Prepared(prepared.clone()), result.is_ok());
        result
    }
}

/// The `Egress` port the builder sees, sessions kept in `track`.
struct TrackedEgress<'a> {
    inner: &'a dyn Egress,
    track: &'a Track,
}

impl Egress for TrackedEgress<'_> {
    fn open(&self, hosts: &[String]) -> Result<EgressSession, EgressError> {
        let session = self.inner.open(hosts)?;
        self.track.opened(Opened::Egress(session.clone()));
        Ok(session)
    }
    fn close(&self, session: &EgressSession) -> Result<EgressRecord, EgressError> {
        let result = self.inner.close(session);
        self.track
            .ended(&Opened::Egress(session.clone()), result.is_ok());
        result
    }
}

/// The `Tally` port the builder sees, sessions kept in `track`.
struct TrackedTally<'a> {
    inner: &'a dyn Tally,
    track: &'a Track,
}

impl Tally for TrackedTally<'_> {
    fn open(&self) -> Result<TallySession, TallyError> {
        let session = self.inner.open()?;
        self.track.opened(Opened::Tally(session.clone()));
        Ok(session)
    }
    fn close(&self, session: &TallySession) -> Result<TallyRecord, TallyError> {
        let result = self.inner.close(session);
        self.track
            .ended(&Opened::Tally(session.clone()), result.is_ok());
        result
    }
}

/// What the sweep found.
#[derive(Default)]
struct Swept {
    left_open: Vec<String>,
    left: Vec<String>,
}

/// Ends every handle `track` still holds on the undecorated ports.
fn sweep(ports: &Ports<'_>, track: &Track) -> Swept {
    let mut swept = Swept::default();
    for (opened, tried) in track.take() {
        let what = opened.to_string();
        if !tried {
            let fields = [("handle", what.as_str().into())];
            ports.log.event(Level::Error, "onboard.left_open", fields);
            swept.left_open.push(what.clone());
        }
        let result = match &opened {
            Opened::Pod(pod) => ports.replica.close(pod).map_err(|e| e.to_string()),
            Opened::Prepared(id) => ports.replica.release(id).map_err(|e| e.to_string()),
            Opened::Egress(s) => ports.egress.close(s).map(drop).map_err(|e| e.to_string()),
            Opened::Tally(s) => ports.tally.close(s).map(drop).map_err(|e| e.to_string()),
        };
        match result {
            Ok(()) => {
                let fields = [("handle", what.as_str().into())];
                ports.log.event(Level::Info, "onboard.swept", fields);
            }
            Err(e) => {
                let line = format!("ending the {what}: {e}");
                let fields = [("error", line.as_str().into())];
                ports
                    .log
                    .event(Level::Error, "onboard.cleanup_failed", fields);
                swept.left.push(line);
            }
        }
    }
    swept
}

fn stage(log: &Log, name: &'static str) {
    log.event(Level::Info, "onboard.stage", [("stage", name.into())]);
}

fn failed(log: &Log, report: &mut Report, stage: &'static str, error: String) {
    let fields = [("stage", stage.into()), ("error", error.as_str().into())];
    log.event(Level::Error, "onboard.failed", fields);
    report.problems.push(format!("{stage}: {error}"));
}

/// The build and the sweep after it, with `agent` as the environment
/// agent.
fn build(
    ports: &Ports<'_>,
    plan: &Plan,
    agent: &dyn EnvironmentAgent,
) -> (Result<Onboarded, BuildEnvironmentError>, Swept) {
    let track = Track::default();
    let replica = TrackedReplica {
        inner: ports.replica,
        track: &track,
    };
    let egress = TrackedEgress {
        inner: ports.egress,
        track: &track,
    };
    let tally = TrackedTally {
        inner: ports.tally,
        track: &track,
    };
    let builder = BuildEnvironment {
        agent,
        replica: &replica,
        git: ports.git,
        egress: &egress,
        tally: &tally,
        builds: ports.builds,
        evidence: ports.evidence,
        clock: ports.clock,
        ids: ports.ids,
    };
    stage(ports.log, "build");
    let result = OnboardRepo { builder: &builder }.run(OnboardRequest {
        repo: plan.repo.clone(),
        commit: plan.commit.clone(),
        operator: plan.operator.clone(),
        budget: plan.budget,
        runners: plan.runners.clone(),
    });
    stage(ports.log, "sweep");
    (result, sweep(ports, &track))
}

/// Runs one onboarding of `plan` on `ports`.
pub fn onboard(ports: &Ports<'_>, plan: &Plan) -> Report {
    let mut report = Report::default();
    let mut binary = None;
    let mut environment_egress = None;
    let built = if plan.operator.is_some() {
        Some(build(ports, plan, &NoAgent))
    } else {
        stage(ports.log, "seal");
        match ports.host.seal_binary() {
            Err(e) => {
                failed(ports.log, &mut report, "seal", e);
                None
            }
            Ok(layer) => {
                binary = Some(layer.clone());
                let hosts = egress::agent_allowlist();
                let phase = egress::phase(
                    ports.sessions,
                    ports.evidence,
                    ports.log,
                    PHASE,
                    &hosts,
                    |broker| {
                        // The list is never empty, so the phase has a broker.
                        let socket = broker.map(|b| b.socket.as_str()).unwrap_or_default();
                        match ports.builders.environment(&layer, socket) {
                            Ok(agent) => Ok(build(ports, plan, agent.as_ref())),
                            Err(e) => Err(e),
                        }
                    },
                );
                match phase {
                    Err(e) => {
                        failed(ports.log, &mut report, "egress", e.to_string());
                        None
                    }
                    Ok(phase) => {
                        environment_egress = phase.log;
                        if let Some(problem) = phase.problem {
                            // `egress.closed` has logged it.
                            report.problems.push(format!("egress: {problem}"));
                        }
                        match phase.value {
                            Ok(built) => Some(built),
                            Err(e) => {
                                failed(ports.log, &mut report, "agent", e);
                                None
                            }
                        }
                    }
                }
            }
        }
    };
    let mut onboarded = None;
    if let Some((result, swept)) = built {
        report.left_open = swept.left_open;
        report.left = swept.left;
        match result {
            Ok(done) => onboarded = Some(done),
            Err(e) => failed(ports.log, &mut report, "build", e.to_string()),
        }
    }
    stage(ports.log, "release");
    // Each is tried once more after a failure, as the sweep does for the
    // builder's handles: room in the layers' total comes back only
    // through a release (ADR-073), and a git root left behind holds the
    // repository's files.
    if let Some(binary) = binary
        && let Err(e) = twice(ports.log, "binary", || ports.host.release_binary(&binary))
    {
        cleanup_failed(
            ports.log,
            &mut report,
            format!("releasing the binary's layer: {e}"),
        );
    }
    if let Err(e) = twice(ports.log, "host", || ports.host.end()) {
        cleanup_failed(
            ports.log,
            &mut report,
            format!("removing the git directory: {e}"),
        );
    }
    // Last, so the record names everything that was left, the binary's
    // layer and the git directory included.
    if let Some(onboarded) = onboarded {
        store(ports, plan, onboarded, environment_egress, &mut report);
    }
    report
}

/// Runs `end`, and once more when it fails; the second error.
fn twice(log: &Log, what: &str, end: impl Fn() -> Result<(), String>) -> Result<(), String> {
    end().or_else(|first| {
        let fields = [("what", what.into()), ("error", first.as_str().into())];
        log.event(Level::Info, "onboard.retried", fields);
        end()
    })
}

/// Something that stays after its second try: named in `left`, so the
/// record, stored after it, names it too.
fn cleanup_failed(log: &Log, report: &mut Report, problem: String) {
    let fields = [("error", problem.as_str().into())];
    log.event(Level::Error, "onboard.cleanup_failed", fields);
    report.left.push(problem);
}

/// Stores the record of `onboarded` and notes it in `report`.
fn store(
    ports: &Ports<'_>,
    plan: &Plan,
    onboarded: Onboarded,
    environment_egress: Option<EvidenceRef>,
    report: &mut Report,
) {
    stage(ports.log, "record");
    let kind = boneli_app::outcome_kind(&onboarded.outcome);
    let config = match &onboarded.outcome {
        BuildOutcome::Ready { config, agent, .. } => Some((
            config.clone(),
            if *agent {
                ImageOrigin::Agent
            } else {
                ImageOrigin::Operator
            },
        )),
        _ => None,
    };
    let record = Record {
        build: onboarded.build.clone(),
        outcome: onboarded.outcome,
        config,
        passed: onboarded.passed,
        checks: onboarded.checks,
        cleanup: onboarded.cleanup,
        left_open: report.left_open.clone(),
        left: report.left.clone(),
        environment_egress,
        budget: plan.budget,
    };
    report.build = Some(onboarded.build);
    report.outcome = Some(kind);
    let stored = record
        .render()
        .and_then(|bytes| ports.evidence.put(&bytes).map_err(|e| e.to_string()));
    match stored {
        Ok(reference) => report.record = Some(reference),
        Err(e) => {
            let line = format!("the record could not be stored: {e}");
            let fields = [("error", line.as_str().into())];
            ports.log.event(Level::Error, "onboard.record_lost", fields);
            report.problems.push(line);
        }
    }
    let build = report.build.as_ref().map_or("", BuildId::as_str);
    let reference = report
        .record
        .as_ref()
        .map_or(boneli_json::Value::Null, |r| r.as_str().into());
    let fields = [
        ("build", build.into()),
        ("outcome", kind.into()),
        ("record", reference),
    ];
    ports.log.event(Level::Info, "onboard.record", fields);
}

#[cfg(test)]
mod tests;
