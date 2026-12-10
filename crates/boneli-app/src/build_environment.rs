//! The `BuildEnvironment` use case (ADR-072, D9; `docs/ARCHITECTURE.md`,
//! "Environment and data").

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::fmt::Write as _;

use boneli_domain::build_judge::{
    PLANT_FAIL, PLANT_FLAKY, PLANT_PASS, PLANT_SNAPSHOT, PLANT_UNHANDLED,
};
use boneli_domain::values::is_blank;
use boneli_domain::{
    AttemptFeedback, Build, BuildBudget, BuildCommand, BuildEvent, BuildEventKind, BuildId,
    BuildOutcome, BuildSource, BuildStage, Change, CommitSha, DomainError, EgressSummary,
    EvidenceRef, ExemptionRecord, GREEN_RUNS, PlantCase, PlantObservation, PlantPod, PlantRun,
    PlantSelection, PlantedOutcome, Proposal, RunId, SuitePlan, TrialResult, TrialStep, Usage,
};

use crate::build_store::{BuildStart, BuildStore};
use crate::clock::Clock;
use crate::egress::{Egress, EgressSession};
use crate::environment::{
    EnvironmentAgent, EnvironmentProposal, EnvironmentRequest, PLANT_TOKEN_MARK, PlantTemplates,
    plant_token,
};
use crate::evidence::{Evidence, EvidenceError};
use crate::git::{CheckoutId, Git, RepoUrl};
use crate::ids::Ids;
use crate::image::ImageOrigin;
use crate::job::cap_detail;
use crate::path::RelativePath;
use crate::replica::{
    Adoption, CaseOutcome, PreparedId, Replica, ReplicaConfig, ReplicaError, ReplicaPodId,
    Selection, SuiteInfo, TestReport, plant_problem,
};
use crate::sandbox::{Phase, WorkspaceBytes};
use crate::store::StoreError;
use crate::tally::{MAX_TALLY_LINE_BYTES, Tally, TallyRecord, TallySession};

/// The ports one build drives.
pub struct BuildEnvironment<'a> {
    /// Proposes configurations.
    pub agent: &'a dyn EnvironmentAgent,
    /// Checks, prepares, opens and runs them.
    pub replica: &'a dyn Replica,
    /// The commit, and the workspace compared with it.
    pub git: &'a dyn Git,
    /// The prepare's egress sessions.
    pub egress: &'a dyn Egress,
    /// Counts the planted cases' executions in pod P1 (D12).
    pub tally: &'a dyn Tally,
    /// The build logs.
    pub builds: &'a dyn BuildStore,
    /// Configurations and egress logs.
    pub evidence: &'a dyn Evidence,
    /// Measures each step's duration.
    pub clock: &'a dyn Clock,
    /// Issues the build's id and the plant tokens' ids.
    pub ids: &'a dyn Ids,
}

/// The plant templates of one runner a suite plan may name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunnerPlants {
    /// The runner's name.
    pub name: String,
    /// The P1 file.
    pub pass_fail: String,
    /// The P2 file.
    pub unhandled: String,
}

impl From<PlantTemplates> for RunnerPlants {
    fn from(templates: PlantTemplates) -> RunnerPlants {
        RunnerPlants {
            name: String::from(templates.runner),
            pass_fail: String::from(templates.pass_fail),
            unhandled: String::from(templates.unhandled),
        }
    }
}

/// Where a build's configuration comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// The environment agent proposes it.
    Agent,
    /// The operator wrote it.
    Operator(ReplicaConfig),
}

/// One build to run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildRequest {
    /// The repository.
    pub repo: RepoUrl,
    /// The commit.
    pub commit: CommitSha,
    /// The configuration's source.
    pub source: Source,
    /// The build's limits.
    pub budget: BuildBudget,
    /// The runners a suite plan may name.
    pub runners: Vec<RunnerPlants>,
}

/// A finished build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildReport {
    /// The build, in `BuildStage::Done`.
    pub build: Build,
    /// Every command the build emitted, in order.
    pub commands: Vec<BuildCommand>,
    /// The configuration of a `Ready` build.
    pub config: Option<ReplicaConfig>,
    /// What could not be cleaned up after the build ended.
    pub cleanup: Vec<String>,
}

/// Why `BuildEnvironment` returned without a finished build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuildEnvironmentError {
    /// The request is refused before anything ran.
    Request {
        /// Why.
        detail: String,
    },
    /// Storing the operator's configuration failed before the build began.
    Evidence(EvidenceError),
    /// The build rejected an event.
    Domain(DomainError),
    /// The build store failed.
    Store(StoreError),
    /// No command is left, but the build waits for this event kind.
    Stalled(BuildEventKind),
    /// The build ended in `error` and left layers it could not release,
    /// one line each, as `BuildReport::cleanup` would list them (review
    /// run 2 of #268).
    Leaked {
        /// Why the build returned without a report.
        error: Box<BuildEnvironmentError>,
        /// What it could not clean up.
        cleanup: Vec<String>,
    },
}

impl fmt::Display for BuildEnvironmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BuildEnvironmentError::Request { detail } => {
                write!(f, "the build request is refused: {detail}")
            }
            BuildEnvironmentError::Evidence(error) => {
                write!(f, "storing the operator's configuration failed: {error}")
            }
            BuildEnvironmentError::Domain(error) => {
                write!(f, "the build rejected the input: {error}")
            }
            BuildEnvironmentError::Store(error) => write!(f, "the build store failed: {error}"),
            BuildEnvironmentError::Stalled(kind) => {
                write!(
                    f,
                    "the build waits for {kind:?} with no command left to run"
                )
            }
            BuildEnvironmentError::Leaked { error, cleanup } => {
                write!(
                    f,
                    "{error}; and the build left behind: {}",
                    cleanup.join("; ")
                )
            }
        }
    }
}

impl core::error::Error for BuildEnvironmentError {}

/// The planted files of one suite: where the plant file goes, the
/// directory its tokens go in, and the runner's templates.
struct PlantSpot<'r> {
    suite: String,
    file: RelativePath,
    dir: String,
    runner: &'r RunnerPlants,
}

/// What a measured step produced, before its usage is known.
enum Produced {
    Proposal(Proposal),
    Trial {
        exemptions: Vec<ExemptionRecord>,
        egress: Option<EgressSummary>,
        result: TrialResult,
    },
    Confirmation {
        run: u32,
        result: TrialResult,
    },
    Plants(Vec<PlantObservation>),
    Adopted(EvidenceRef),
}

impl Produced {
    fn into_event(self, usage: Usage) -> BuildEvent {
        match self {
            Produced::Proposal(proposal) => BuildEvent::ProposalWritten { proposal, usage },
            Produced::Trial {
                exemptions,
                egress,
                result,
            } => BuildEvent::TrialFinished {
                exemptions,
                egress,
                result,
                usage,
            },
            Produced::Confirmation { run, result } => {
                BuildEvent::ConfirmationFinished { run, result, usage }
            }
            Produced::Plants(observations) => BuildEvent::PlantsFinished {
                observations,
                usage,
            },
            Produced::Adopted(config) => BuildEvent::Adopted { config, usage },
        }
    }
}

/// The build's own state beside the domain's: the request's input, the
/// base the pods open from, the prepared layer of the attempt under trial
/// and the clock's last reading.
struct Session {
    repo: RepoUrl,
    commit: CommitSha,
    /// The origin every configuration of this build gets: `Agent` for a
    /// proposal, `Operator` for the operator's own.
    origin: ImageOrigin,
    runners: Vec<RunnerPlants>,
    build: String,
    /// The fetched commit and its snapshot, fetched once.
    base: Option<(CheckoutId, Vec<u8>)>,
    /// The layer of the attempt under trial, until its last pod ran.
    layer: Option<(u32, PreparedId)>,
    /// The configuration `Adopt` wrote.
    adopted: Option<ReplicaConfig>,
    /// Every layer a step could not release, for `BuildReport::cleanup`.
    cleanup: Vec<String>,
    /// The latest clock reading (ADR-004, D5).
    last: Option<u64>,
}

fn refused(step: TrialStep, detail: String) -> TrialResult {
    TrialResult::Refused {
        step,
        detail: cap_detail(detail),
    }
}

/// A refused result with what a later failure added to its detail.
fn amended(result: TrialResult, what: &str, error: &dyn fmt::Display) -> TrialResult {
    match result {
        TrialResult::Refused { step, detail } => {
            refused(step, format!("{detail}; {what} failed: {error}"))
        }
        TrialResult::Green { .. } => refused(
            TrialStep::Baseline,
            format!("{what} failed: {error}; the green run is discarded"),
        ),
    }
}

/// The selections of pod P1 (ADR-072, D7), in the order they run.
const P1_RUNS: [PlantSelection; 6] = [
    PlantSelection::Suite,
    PlantSelection::Single(PlantCase::Pass),
    PlantSelection::Single(PlantCase::Fail),
    PlantSelection::Single(PlantCase::Flaky),
    PlantSelection::Single(PlantCase::Snapshot),
    PlantSelection::File,
];

/// The selections of pod P2.
const P2_RUNS: [PlantSelection; 3] = [
    PlantSelection::Suite,
    PlantSelection::Single(PlantCase::Unhandled),
    PlantSelection::File,
];

/// The planted cases a report gives, by name, in report order.
fn plant_run(result: Result<TestReport, ReplicaError>) -> PlantRun {
    let report = match result {
        Ok(report) => report,
        Err(ReplicaError::NoReport { .. }) => return PlantRun::NoReport,
        Err(error) => {
            return PlantRun::Refused {
                detail: cap_detail(error.to_string()),
            };
        }
    };
    let mut cases = Vec::new();
    for run in &report.runs {
        for case in &run.cases {
            let Some(planted) = PlantCase::ALL.into_iter().find(|c| c.name() == case.name) else {
                continue;
            };
            let outcome = match case.outcome {
                CaseOutcome::Passed => PlantedOutcome::Passed,
                CaseOutcome::Failed => PlantedOutcome::Failed,
                CaseOutcome::Errored => PlantedOutcome::Errored,
                CaseOutcome::Skipped => PlantedOutcome::Skipped,
            };
            cases.push((planted, outcome));
        }
    }
    PlantRun::Ran {
        green: report.green,
        suites: report.runs.iter().map(|r| r.suite.clone()).collect(),
        cases,
    }
}

/// Why a baseline report is not green, for the agent: each suite's exit
/// status and counts, and its first failed or errored cases.
fn not_green(report: &TestReport) -> String {
    let mut out = String::from("the baseline is not green:");
    for run in &report.runs {
        let count = |o| run.cases.iter().filter(|c| c.outcome == o).count();
        let _ = write!(
            out,
            " suite {:?} exited {:?} with {} passed, {} failed, {} errored, {} skipped",
            run.suite,
            run.status,
            count(CaseOutcome::Passed),
            count(CaseOutcome::Failed),
            count(CaseOutcome::Errored),
            count(CaseOutcome::Skipped),
        );
        let failing: Vec<(&str, &str)> = run
            .cases
            .iter()
            .filter(|c| matches!(c.outcome, CaseOutcome::Failed | CaseOutcome::Errored))
            .take(10)
            .map(|c| (c.file.as_str(), c.name.as_str()))
            .collect();
        if !failing.is_empty() {
            let _ = write!(out, " (failing: {failing:?})");
        }
        out.push(';');
    }
    out
}

/// Lower-case hexadecimal of `bytes`: a token's unique part from any id
/// the `Ids` port gives, in the letters [`plant_token`] admits.
fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// `name` in `dir`, `""` being the workspace itself.
fn joined(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        String::from(name)
    } else {
        format!("{dir}/{name}")
    }
}

/// The request's rules (ADR-072, D9), checked before anything runs.
fn request_problem(request: &BuildRequest) -> Option<String> {
    if matches!(request.source, Source::Agent) && request.runners.is_empty() {
        return Some(String::from(
            "an agent's build needs at least one runner to plant for",
        ));
    }
    if let Source::Operator(config) = &request.source
        && config.origin != ImageOrigin::Operator
    {
        return Some(String::from(
            "the operator's configuration must have the operator's origin",
        ));
    }
    let placeholder = RelativePath::parse("boneli-plant").ok()?;
    for (k, runner) in request.runners.iter().enumerate() {
        if is_blank(&runner.name) {
            return Some(format!("runner {k} has a blank name"));
        }
        if request.runners[..k].iter().any(|r| r.name == runner.name) {
            return Some(format!("the runner {:?} is named twice", runner.name));
        }
        let files = [
            (
                "P1",
                &runner.pass_fail,
                &[PLANT_PASS, PLANT_FAIL, PLANT_FLAKY, PLANT_SNAPSHOT][..],
            ),
            ("P2", &runner.unhandled, &[PLANT_UNHANDLED][..]),
        ];
        for (pod, text, names) in files {
            if let Some(name) = names.iter().find(|name| !text.contains(*name)) {
                return Some(format!(
                    "the {pod} template of the runner {:?} does not hold the case {name:?}",
                    runner.name
                ));
            }
            let file = [(placeholder.clone(), text.as_bytes().to_vec())];
            if let Some(problem) = plant_problem(&file) {
                return Some(format!(
                    "the {pod} template of the runner {:?} cannot be planted: {problem}",
                    runner.name
                ));
            }
        }
    }
    None
}

impl BuildEnvironment<'_> {
    /// Runs one build to its outcome.
    ///
    /// Start order, as `DebugTicket`'s (ADR-004, D5): the request's rules,
    /// the operator's configuration into `Evidence`, an id from `Ids`,
    /// `Build::new`, `Requested` through `Build::handle`, and only then the
    /// log and its first event. A refusal before the log is created stores
    /// nothing. Every command then runs as one measured step, and its event
    /// is appended only after the build accepted it. Whatever ends the
    /// loop, a layer still prepared is released; what fails there is in
    /// the report's `cleanup`.
    pub fn run(&self, request: BuildRequest) -> Result<BuildReport, BuildEnvironmentError> {
        if let Some(detail) = request_problem(&request) {
            return Err(BuildEnvironmentError::Request { detail });
        }
        let BuildRequest {
            repo,
            commit,
            source,
            budget,
            runners,
        } = request;
        let (origin, operator, build_source) = match source {
            Source::Agent => (ImageOrigin::Agent, None, BuildSource::Agent),
            Source::Operator(config) => {
                let stored = self
                    .evidence
                    .put(&config.bytes)
                    .map_err(BuildEnvironmentError::Evidence)?;
                (
                    ImageOrigin::Operator,
                    Some(config),
                    BuildSource::Operator { config: stored },
                )
            }
        };
        let id = BuildId::new(String::from(self.ids.run_id().as_str()))
            .map_err(BuildEnvironmentError::Domain)?;
        let build = Build::new(id.clone(), budget).map_err(BuildEnvironmentError::Domain)?;
        let requested = BuildEvent::Requested {
            commit: commit.clone(),
            source: build_source,
        };
        let (build, first) = build
            .handle(requested.clone())
            .map_err(BuildEnvironmentError::Domain)?;
        self.builds
            .create(&id, &BuildStart { limits: budget })
            .map_err(BuildEnvironmentError::Store)?;
        self.builds
            .append(&id, &requested)
            .map_err(BuildEnvironmentError::Store)?;
        let mut session = Session {
            repo,
            commit,
            origin,
            runners,
            build: String::from(id.as_str()),
            base: None,
            layer: None,
            adopted: None,
            cleanup: Vec::new(),
            last: None,
        };
        let mut commands = first.clone();
        let driven = self.drive(&id, build, first, &mut session, &mut commands);
        let mut cleanup = core::mem::take(&mut session.cleanup);
        if let Some((_, layer)) = session.layer.take()
            && let Err(error) = self.replica.release(&layer)
        {
            cleanup.push(format!(
                "releasing the prepared layer {:?} failed: {error}",
                layer.as_str()
            ));
        }
        // A build that returns no report still names what it left.
        let build = match driven.and_then(finished) {
            Ok(build) => build,
            Err(error) if cleanup.is_empty() => return Err(error),
            Err(error) => {
                return Err(BuildEnvironmentError::Leaked {
                    error: Box::new(error),
                    cleanup,
                });
            }
        };
        let config = match build.stage() {
            BuildStage::Done(BuildOutcome::Ready { agent: true, .. }) => session.adopted,
            BuildStage::Done(BuildOutcome::Ready { agent: false, .. }) => operator,
            _ => None,
        };
        Ok(BuildReport {
            build,
            commands,
            config,
            cleanup,
        })
    }

    /// The command loop: each command as one step, its event through the
    /// build and into the log.
    fn drive(
        &self,
        id: &BuildId,
        mut build: Build,
        first: Vec<BuildCommand>,
        session: &mut Session,
        commands: &mut Vec<BuildCommand>,
    ) -> Result<Build, BuildEnvironmentError> {
        let mut queue = VecDeque::from(first);
        while let Some(command) = queue.pop_front() {
            let event = self.execute(session, command);
            let (next, more) = build
                .handle(event.clone())
                .map_err(BuildEnvironmentError::Domain)?;
            self.builds
                .append(id, &event)
                .map_err(BuildEnvironmentError::Store)?;
            build = next;
            commands.extend(more.iter().cloned());
            queue.extend(more);
        }
        Ok(build)
    }

    /// Executes one command as one measured step.
    fn execute(&self, session: &mut Session, command: BuildCommand) -> BuildEvent {
        match command {
            BuildCommand::Propose {
                commit,
                attempt,
                feedback,
            } => self.measured(session, |this, session| {
                this.propose(session, commit, attempt, feedback)
            }),
            BuildCommand::Try { attempt, config } => self.measured(session, |this, session| {
                (0, this.trial(session, attempt, &config))
            }),
            BuildCommand::Confirm {
                attempt,
                config: _,
                run,
            } => self.measured(session, |this, session| {
                (0, this.confirmation(session, attempt, run))
            }),
            BuildCommand::Plant {
                attempt,
                config,
                plans,
            } => self.measured(session, |this, session| {
                (0, this.plants(session, attempt, &config, &plans))
            }),
            BuildCommand::Adopt {
                config,
                minimums,
                egress,
            } => self.measured(session, |this, session| {
                (0, this.adoption(session, &config, minimums, egress))
            }),
        }
    }

    /// Runs a step between two `Clock` readings, as `DebugTicket` does
    /// (ADR-004, D5): its cost and the difference of the readings are its
    /// usage. A first reading below the build's previous one ends the
    /// build as `JobFailed` before the step runs; a second one below the
    /// first ends it with duration 0 and the step's cost.
    fn measured(
        &self,
        session: &mut Session,
        step: impl FnOnce(&Self, &mut Session) -> (u64, Result<Produced, String>),
    ) -> BuildEvent {
        let before = self.clock.now_ms();
        if let Some(previous) = session.last.filter(|previous| before < *previous) {
            return BuildEvent::JobFailed {
                detail: format!("the clock went backwards: {previous} ms, then {before} ms"),
                usage: Usage::default(),
            };
        }
        let (cost_micro_usd, result) = step(self, session);
        let after = self.clock.now_ms();
        session.last = Some(after);
        let Some(duration_ms) = after.checked_sub(before) else {
            return BuildEvent::JobFailed {
                detail: format!("the clock went backwards: {before} ms, then {after} ms"),
                usage: Usage {
                    cost_micro_usd,
                    duration_ms: 0,
                },
            };
        };
        let usage = Usage {
            cost_micro_usd,
            duration_ms,
        };
        match result {
            Ok(produced) => produced.into_event(usage),
            Err(detail) => BuildEvent::JobFailed {
                detail: cap_detail(detail),
                usage,
            },
        }
    }

    /// `Propose`: the agent's job. A configuration is stored as evidence
    /// and enters the build as `Agent` (ADR-032 S5's binding, R3 of #14):
    /// this is the only place agent bytes become a configuration.
    fn propose(
        &self,
        session: &Session,
        commit: CommitSha,
        attempt: u32,
        feedback: Vec<AttemptFeedback>,
    ) -> (u64, Result<Produced, String>) {
        let last_config = match feedback.last() {
            Some(last) => match self.load("the last configuration", &last.config) {
                Ok(bytes) => Some(bytes),
                Err(detail) => return (0, Err(detail)),
            },
            None => None,
        };
        let request = EnvironmentRequest {
            commit,
            attempt,
            policy: self.replica.agent_policy(),
            runners: session.runners.iter().map(|r| r.name.clone()).collect(),
            previous: feedback,
            last_config,
        };
        let report = match self.agent.propose_environment(&request) {
            Ok(report) => report,
            Err(failure) => {
                return (
                    failure.cost_micro_usd(),
                    Err(String::from(failure.detail())),
                );
            }
        };
        let cost = report.cost_micro_usd;
        let produced = match report.proposal {
            EnvironmentProposal::Config { bytes, suites } => self
                .evidence
                .put(&bytes)
                .map_err(|e| format!("storing the proposal failed: {e}"))
                .map(|config| Produced::Proposal(Proposal::Config { config, suites })),
            EnvironmentProposal::Question { text } if is_blank(&text) => {
                Err(String::from("the agent asked a blank question"))
            }
            EnvironmentProposal::Question { text } => {
                Ok(Produced::Proposal(Proposal::Question { text }))
            }
        };
        (cost, produced)
    }

    /// The configuration of a command, with the build's origin.
    fn config(&self, session: &Session, reference: &EvidenceRef) -> Result<ReplicaConfig, String> {
        Ok(ReplicaConfig {
            bytes: self.load("the configuration", reference)?,
            origin: session.origin,
        })
    }

    /// The commit's checkout and snapshot, fetched on first use.
    fn base(&self, session: &mut Session) -> Result<(CheckoutId, Vec<u8>), String> {
        if let Some(base) = &session.base {
            return Ok(base.clone());
        }
        let checkout = self
            .git
            .fetch_base(&session.repo, &session.commit)
            .map_err(|e| format!("fetching the commit failed: {e}"))?;
        let snapshot = self
            .git
            .snapshot(&checkout)
            .map_err(|e| format!("the commit's snapshot failed: {e}"))?;
        session.base = Some((checkout.clone(), snapshot.clone()));
        Ok((checkout, snapshot))
    }

    /// `Try`, in order: check, the egress session, prepare, its close,
    /// then run 1 in a fresh pod ([`Self::pod_run`]). A refusal releases
    /// the layer; a green trial keeps it for the confirmations.
    fn trial(
        &self,
        session: &mut Session,
        attempt: u32,
        reference: &EvidenceRef,
    ) -> Result<Produced, String> {
        let config = self.config(session, reference)?;
        let early = |result| Produced::Trial {
            exemptions: Vec::new(),
            egress: None,
            result,
        };
        if let Err(error) = self.replica.check(&config) {
            return Ok(early(refused(TrialStep::Check, error.to_string())));
        }
        let hosts = match self.replica.egress(&config) {
            Ok(hosts) => hosts,
            Err(error) => return Ok(early(refused(TrialStep::Check, error.to_string()))),
        };
        let (_, workspace) = self.base(session)?;
        let opened = if hosts.is_empty() {
            None
        } else {
            Some(
                self.egress
                    .open(&hosts)
                    .map_err(|e| format!("opening the egress session failed: {e}"))?,
            )
        };
        let report = self.replica.prepare(
            &config,
            &WorkspaceBytes::new(workspace),
            opened.as_ref().map(|s| s.broker.clone()),
        );
        let exemptions = report
            .exemptions
            .iter()
            .map(|e| ExemptionRecord {
                container: String::from(e.container.as_str()),
                image: e.image.clone(),
                digest: e.digest.clone(),
                registry: e.exemption.registry.clone(),
                scope: e.exemption.scope.clone(),
            })
            .collect();
        let egress = match opened.map(|s| self.close_egress(&s)).transpose() {
            Ok(egress) => egress,
            Err(detail) => {
                // The layer the prepare made has no later step to release
                // it: a failure here is named in the detail and kept for
                // `cleanup` (review run 1 of #268).
                if let Ok(prepared) = &report.result
                    && let Err(error) = self.replica.release(prepared)
                {
                    let note = format!(
                        "releasing the prepared layer {:?} failed: {error}",
                        prepared.as_str()
                    );
                    session.cleanup.push(note.clone());
                    return Err(format!("{detail}; {note}"));
                }
                return Err(detail);
            }
        };
        let prepared = match report.result {
            Ok(prepared) => prepared,
            Err(error) => {
                return Ok(Produced::Trial {
                    exemptions,
                    egress,
                    result: refused(TrialStep::Prepare, error.to_string()),
                });
            }
        };
        session.layer = Some((attempt, prepared));
        let mut result = self.pod_run(session, attempt, 1)?;
        if matches!(result, TrialResult::Refused { .. }) {
            result = self.release_after(session, result);
        }
        Ok(Produced::Trial {
            exemptions,
            egress,
            result,
        })
    }

    /// Closes the prepare's egress session and stores its log.
    fn close_egress(&self, session: &EgressSession) -> Result<EgressSummary, String> {
        let record = self
            .egress
            .close(session)
            .map_err(|e| format!("closing the egress session failed: {e}"))?;
        let log = self
            .evidence
            .put(&record.log)
            .map_err(|e| format!("storing the egress log failed: {e}"))?;
        Ok(EgressSummary {
            log,
            connections: record.connections,
            refused: record.refused,
        })
    }

    /// `Confirm`: run `run` in a fresh pod from the trial's layer. The
    /// layer is released after a refusal and after the operator's last
    /// run, which no plant step follows.
    fn confirmation(
        &self,
        session: &mut Session,
        attempt: u32,
        run: u32,
    ) -> Result<Produced, String> {
        let mut result = self.pod_run(session, attempt, run)?;
        let last = session.origin == ImageOrigin::Operator && run >= GREEN_RUNS;
        if last || matches!(result, TrialResult::Refused { .. }) {
            result = self.release_after(session, result);
        }
        Ok(Produced::Confirmation { run, result })
    }

    /// Releases the attempt's layer after its last run; a failure voids
    /// the run's result.
    fn release_after(&self, session: &mut Session, result: TrialResult) -> TrialResult {
        match session.layer.take() {
            Some((_, layer)) => match self.replica.release(&layer) {
                Ok(()) => result,
                Err(error) => {
                    session.cleanup.push(format!(
                        "releasing the prepared layer {:?} failed: {error}",
                        layer.as_str()
                    ));
                    amended(result, "releasing the prepared layer", &error)
                }
            },
            None => result,
        }
    }

    /// The layer of `attempt`.
    fn layer(session: &Session, attempt: u32) -> Result<PreparedId, String> {
        match &session.layer {
            Some((a, layer)) if *a == attempt => Ok(layer.clone()),
            _ => Err(format!("attempt {attempt} has no prepared layer")),
        }
    }

    /// One green-run candidate: a `Verify` pod opened from the layer with
    /// the commit's snapshot, integrity A, the baseline on the run
    /// `<build>-a<attempt>-r<run>`, integrity B, and the close. A close that
    /// fails voids the result (ADR-072, D9).
    fn pod_run(
        &self,
        session: &mut Session,
        attempt: u32,
        run: u32,
    ) -> Result<TrialResult, String> {
        let layer = Self::layer(session, attempt)?;
        let (base, workspace) = self.base(session)?;
        let pod = match self.replica.open(
            &layer,
            Phase::Verify,
            &WorkspaceBytes::new(workspace),
            Vec::new(),
        ) {
            Ok(pod) => pod,
            Err(error) => return Ok(refused(TrialStep::Open, error.to_string())),
        };
        let run_id = RunId::new(format!("{}-a{attempt}-r{run}", session.build));
        let result = self.judged_run(&pod, &base, &run_id);
        Ok(match self.replica.close(&pod) {
            Ok(()) => result,
            Err(error) => amended(result, "closing the pod", &error),
        })
    }

    /// Integrity A, the baseline and integrity B in an open pod.
    fn judged_run(&self, pod: &ReplicaPodId, base: &CheckoutId, run: &RunId) -> TrialResult {
        let integrity = |detail: String| refused(TrialStep::Integrity, detail);
        match self.changes(pod, base) {
            Ok(changes) if changes.is_empty() => {}
            Ok(changes) => {
                let paths: Vec<&str> = changes.iter().map(|c| c.path.as_str()).collect();
                return integrity(format!(
                    "after setup and the data steps the workspace differs from the commit at {paths:?}"
                ));
            }
            Err(detail) => return integrity(detail),
        }
        let report = match self.replica.test(pod, run, &Selection::Baseline) {
            Ok(report) => report,
            Err(error) => return refused(TrialStep::Baseline, error.to_string()),
        };
        if !report.green {
            return refused(TrialStep::Baseline, not_green(&report));
        }
        let passed = report
            .runs
            .iter()
            .map(|r| {
                let n = r
                    .cases
                    .iter()
                    .filter(|c| c.outcome == CaseOutcome::Passed)
                    .count();
                (r.suite.clone(), u64::try_from(n).unwrap_or(u64::MAX))
            })
            .collect();
        match self.changes(pod, base) {
            Ok(changes) => {
                let touched: Vec<&str> = changes
                    .iter()
                    .filter(|c| c.before.is_some())
                    .map(|c| c.path.as_str())
                    .collect();
                if !touched.is_empty() {
                    return integrity(format!(
                        "the baseline changed or removed tracked files: {touched:?}"
                    ));
                }
            }
            Err(detail) => return integrity(detail),
        }
        TrialResult::Green { passed }
    }

    /// Every change from the commit to the pod's workspace, as the patch
    /// policy's input describes it: `Git::diff` of the exported workspace,
    /// applied to the commit, then `Git::patch_between`. A path that is
    /// not UTF-8 fails closed.
    fn changes(&self, pod: &ReplicaPodId, base: &CheckoutId) -> Result<Vec<Change>, String> {
        let workspace = self
            .replica
            .export(pod)
            .map_err(|e| format!("exporting the workspace failed: {e}"))?;
        let diff = self
            .git
            .diff(base, &workspace)
            .map_err(|e| format!("diffing the workspace failed: {e}"))?;
        if diff.is_empty() {
            return Ok(Vec::new());
        }
        let applied = self
            .git
            .apply(base, &diff)
            .map_err(|e| format!("applying the workspace's diff failed: {e}"))?;
        match self.git.patch_between(base, &applied) {
            Ok(Ok(patch)) => Ok(patch.changes),
            Ok(Err(path)) => Err(format!(
                "the workspace holds a path that is not UTF-8 ({path:?})"
            )),
            Err(e) => Err(format!("describing the workspace failed: {e}")),
        }
    }

    /// `Plant` (ADR-072, D7, D9): pod P1 with every suite's P1 file and its
    /// six runs, pod P2 with every P2 file and its three, then the layer's
    /// release. Before each P1 run a fresh token is planted beside the
    /// plant file, numbered over the pod (part 3's review run 2), and after
    /// a run whose report gives the flaky case failed the workspace must
    /// hold that token's mark (review run 3). A plan that
    /// cannot be planted, a pod that cannot be opened or planted, a mark
    /// that is missing, and a close or release that fails each turn the
    /// runs they concern into runs that satisfy no rule.
    fn plants(
        &self,
        session: &mut Session,
        attempt: u32,
        reference: &EvidenceRef,
        plans: &[SuitePlan],
    ) -> Result<Produced, String> {
        let config = self.config(session, reference)?;
        let layer = Self::layer(session, attempt)?;
        let (base, workspace) = self.base(session)?;
        let mut observations = Vec::new();
        let refuse = |observations: &mut Vec<PlantObservation>,
                      suite: &str,
                      pod: PlantPod,
                      selections: &[PlantSelection],
                      detail: &str| {
            for selection in selections {
                observations.push(PlantObservation {
                    suite: String::from(suite),
                    pod,
                    selection: *selection,
                    run: PlantRun::Refused {
                        detail: cap_detail(String::from(detail)),
                    },
                });
            }
        };
        let suites = self.replica.suites(&config);
        let mut spots = Vec::new();
        for plan in plans {
            match self.spot(session, &suites, plan) {
                Ok(spot) => spots.push(spot),
                Err(detail) => {
                    refuse(
                        &mut observations,
                        &plan.suite,
                        PlantPod::PassFail,
                        &P1_RUNS,
                        &detail,
                    );
                    refuse(
                        &mut observations,
                        &plan.suite,
                        PlantPod::Unhandled,
                        &P2_RUNS,
                        &detail,
                    );
                }
            }
        }
        let token_ids = || hex(self.ids.run_id().as_str().as_bytes());
        for pod_kind in [PlantPod::PassFail, PlantPod::Unhandled] {
            let selections: &[PlantSelection] = match pod_kind {
                PlantPod::PassFail => &P1_RUNS,
                PlantPod::Unhandled => &P2_RUNS,
            };
            let start = observations.len();
            let tag = match pod_kind {
                PlantPod::PassFail => "p1",
                PlantPod::Unhandled => "p2",
            };
            // P1 takes the tally's broker, and so is an `Agent` pod: the
            // sandbox gives a `Verify` pod none (ADR-042, D2; D12). P2's
            // case reports nothing and stays `Verify`.
            let tally = match pod_kind {
                PlantPod::PassFail => Some(
                    self.tally
                        .open()
                        .map_err(|e| format!("opening the tally failed: {e}"))?,
                ),
                PlantPod::Unhandled => None,
            };
            let (phase, brokers) = match &tally {
                Some(t) => (Phase::Agent, vec![t.broker.clone()]),
                None => (Phase::Verify, Vec::new()),
            };
            let pod = match self.replica.open(
                &layer,
                phase,
                &WorkspaceBytes::new(workspace.clone()),
                brokers,
            ) {
                Ok(pod) => pod,
                Err(error) => {
                    let detail = format!("opening the {tag} pod failed: {error}");
                    for spot in &spots {
                        refuse(
                            &mut observations,
                            &spot.suite,
                            pod_kind,
                            selections,
                            &detail,
                        );
                    }
                    if let Some(t) = &tally {
                        self.close_tally(t)?;
                    }
                    continue;
                }
            };
            // Each P1 observation that a token was planted for, by index.
            let mut counted: Vec<(usize, String)> = Vec::new();
            let files: Vec<(RelativePath, Vec<u8>)> = spots
                .iter()
                .map(|spot| {
                    let text = match pod_kind {
                        PlantPod::PassFail => &spot.runner.pass_fail,
                        PlantPod::Unhandled => &spot.runner.unhandled,
                    };
                    (spot.file.clone(), text.as_bytes().to_vec())
                })
                .collect();
            if let Err(error) = self.replica.plant(&pod, &files) {
                let detail = format!("planting the {tag} files failed: {error}");
                for spot in &spots {
                    refuse(
                        &mut observations,
                        &spot.suite,
                        pod_kind,
                        selections,
                        &detail,
                    );
                }
            } else {
                let run = RunId::new(format!("{}-a{attempt}-{tag}", session.build));
                let mut tokens = 0u32;
                for spot in &spots {
                    for selection in selections {
                        let token = if pod_kind == PlantPod::PassFail {
                            tokens = tokens.saturating_add(1);
                            match self.plant_token(&pod, spot, tokens, &token_ids()) {
                                Ok(token) => Some(token),
                                Err(detail) => {
                                    refuse(
                                        &mut observations,
                                        &spot.suite,
                                        pod_kind,
                                        &[*selection],
                                        &detail,
                                    );
                                    continue;
                                }
                            }
                        } else {
                            None
                        };
                        let chosen = match selection {
                            PlantSelection::Suite => Selection::Suite {
                                suite: spot.suite.clone(),
                            },
                            PlantSelection::Single(case) => Selection::Single {
                                file: spot.file.clone(),
                                name: String::from(case.name()),
                            },
                            PlantSelection::File => Selection::File {
                                file: spot.file.clone(),
                            },
                        };
                        let mut observed = plant_run(self.replica.test(&pod, &run, &chosen));
                        if let Some((_, mark)) =
                            token.as_ref().filter(|_| reports_flaky_failed(&observed))
                        {
                            observed = self.marked(&pod, &base, mark).map_or_else(
                                |detail| PlantRun::Refused {
                                    detail: cap_detail(detail),
                                },
                                |()| observed,
                            );
                        }
                        if let Some((name, _)) = token {
                            counted.push((observations.len(), name));
                        }
                        observations.push(PlantObservation {
                            suite: spot.suite.clone(),
                            pod: pod_kind,
                            selection: *selection,
                            run: observed,
                        });
                    }
                }
            }
            if let Err(error) = self.replica.close(&pod) {
                void(
                    &mut observations[start..],
                    &format!("closing the {tag} pod failed: {error}"),
                );
            }
            // The tally is read once the pod is gone, so no execution can
            // add a line after it.
            if let Some(t) = &tally {
                let record = self.close_tally(t)?;
                for (index, token) in counted {
                    if let Some(o) = observations.get_mut(index) {
                        o.run = tallied(
                            core::mem::replace(&mut o.run, PlantRun::NoReport),
                            &token,
                            &record,
                        );
                    }
                }
            }
        }
        session.layer = None;
        if let Err(error) = self.replica.release(&layer) {
            session.cleanup.push(format!(
                "releasing the prepared layer {:?} failed: {error}",
                layer.as_str()
            ));
            void(
                &mut observations,
                &format!("releasing the prepared layer failed: {error}"),
            );
        }
        Ok(Produced::Plants(observations))
    }

    /// Where a plan's files go: its suite's first suffix names the plant
    /// file `boneli-plant<suffix>` in the plan's directory, and its runner
    /// must be one the request holds templates for.
    fn spot<'r>(
        &self,
        session: &'r Session,
        suites: &Result<Vec<SuiteInfo>, ReplicaError>,
        plan: &SuitePlan,
    ) -> Result<PlantSpot<'r>, String> {
        let suites = suites
            .as_ref()
            .map_err(|e| format!("the configuration's suites: {e}"))?;
        let info = suites
            .iter()
            .find(|s| s.name == plan.suite)
            .ok_or_else(|| format!("the configuration has no suite {:?}", plan.suite))?;
        let suffix = info
            .suffixes
            .first()
            .ok_or_else(|| format!("the suite {:?} has no suffix", plan.suite))?;
        let runner = session
            .runners
            .iter()
            .find(|r| r.name == plan.runner)
            .ok_or_else(|| format!("no templates for the runner {:?}", plan.runner))?;
        let name = format!("boneli-plant{suffix}");
        let file = RelativePath::parse(&joined(&plan.plant_dir, &name)).map_err(|e| {
            format!(
                "the plant file in {:?} is no workspace path: {e:?}",
                plan.plant_dir
            )
        })?;
        Ok(PlantSpot {
            suite: plan.suite.clone(),
            dir: plan.plant_dir.clone(),
            file,
            runner,
        })
    }

    /// Plants the `n`-th token of the pod beside the spot's plant file and
    /// gives its name and the path of its mark.
    fn plant_token(
        &self,
        pod: &ReplicaPodId,
        spot: &PlantSpot<'_>,
        n: u32,
        unique: &str,
    ) -> Result<(String, String), String> {
        let name = plant_token(n, unique)
            .ok_or_else(|| format!("no token name for run {n} of the pod"))?;
        // Its longest tally line, `<name> snapshot`, must reach the runner
        // whole (D12).
        let longest = name.len() + 1 + tally_word(PlantCase::Snapshot).len();
        if longest > MAX_TALLY_LINE_BYTES {
            return Err(format!(
                "the token {name:?} makes a {longest}-byte tally line, over the \
                 {MAX_TALLY_LINE_BYTES}-byte tally line bound"
            ));
        }
        let token = joined(&spot.dir, &name);
        let path = RelativePath::parse(&token)
            .map_err(|e| format!("the token {token:?} is no workspace path: {e:?}"))?;
        self.replica
            .plant(pod, &[(path, Vec::new())])
            .map_err(|e| format!("planting the token {token:?} failed: {e}"))?;
        Ok((name, format!("{token}{PLANT_TOKEN_MARK}")))
    }

    /// Ends a tally session; a failure is the runner's (`JobFailed`).
    fn close_tally(&self, session: &TallySession) -> Result<TallyRecord, String> {
        self.tally
            .close(session)
            .map_err(|e| format!("closing the tally failed: {e}"))
    }

    /// The pod's workspace holds `mark` (review run 3 of #267): the flaky
    /// case ran on the workspace itself, not on a copy of it.
    fn marked(&self, pod: &ReplicaPodId, base: &CheckoutId, mark: &str) -> Result<(), String> {
        let changes = self.changes(pod, base)?;
        if changes.iter().any(|c| c.path == mark && c.after.is_some()) {
            Ok(())
        } else {
            Err(format!(
                "after the run the workspace holds no {mark:?}: the planted flaky case did not \
                 mark this run's token in the pod's workspace (a run on a copy of it, a case \
                 that did not run, or a mark the repository ignores)"
            ))
        }
    }

    /// `Adopt` (ADR-072, D5): the runner's minimums and egress written
    /// into the configuration, which is stored as evidence.
    fn adoption(
        &self,
        session: &mut Session,
        reference: &EvidenceRef,
        minimums: Vec<(String, u64)>,
        egress: Vec<String>,
    ) -> Result<Produced, String> {
        let config = self.config(session, reference)?;
        let adopted = self
            .replica
            .adopt(&config, &Adoption { minimums, egress })
            .map_err(|e| format!("adopting the configuration failed: {e}"))?;
        let stored = self
            .evidence
            .put(&adopted.bytes)
            .map_err(|e| format!("storing the adopted configuration failed: {e}"))?;
        session.adopted = Some(adopted);
        Ok(Produced::Adopted(stored))
    }

    fn load(&self, what: &str, reference: &EvidenceRef) -> Result<Vec<u8>, String> {
        self.evidence
            .get(reference)
            .map_err(|error| format!("loading {what} failed: {error}"))
    }
}

/// The word a planted case reports to the tally with (D12): the last word
/// of its name, `pass`, `fail`, `flaky`, `snapshot` or `unhandled`.
pub fn tally_word(case: PlantCase) -> &'static str {
    let name = case.name();
    name.rsplit(' ').next().unwrap_or(name)
}

/// A P1 run as the tally saw it (D12): every planted case the report
/// holds as run (passed, failed or errored) reported exactly once for the
/// run's `token`, and no case more than once. Anything else, and a record
/// that dropped lines, turns a run with a report into a refused one; a run
/// without one is left as it is.
fn tallied(run: PlantRun, token: &str, record: &TallyRecord) -> PlantRun {
    let PlantRun::Ran { cases, .. } = &run else {
        return run;
    };
    let refused = |detail: String| PlantRun::Refused {
        detail: cap_detail(detail),
    };
    if !record.complete {
        return refused(format!(
            "the tally's record is incomplete (it dropped lines), so the executions of this              run's planted cases (token {token:?}) cannot be counted"
        ));
    }
    for case in [
        PlantCase::Pass,
        PlantCase::Fail,
        PlantCase::Flaky,
        PlantCase::Snapshot,
    ] {
        let want = format!("{token} {}", tally_word(case));
        let n = record.lines.iter().filter(|l| **l == want).count();
        if n > 1 {
            return refused(format!(
                "the planted case {:?} ran {n} times in this run (token {token:?}): the command \
                 retried or reran it, which would also retry a failing repository test",
                case.name()
            ));
        }
        let claimed = cases.iter().any(|(c, o)| {
            *c == case
                && matches!(
                    o,
                    PlantedOutcome::Passed | PlantedOutcome::Failed | PlantedOutcome::Errored
                )
        });
        if claimed && n == 0 {
            return refused(format!(
                "the report holds the planted case {:?} as run, but it never reported to the \
                 tally for this run's token {token:?}: it did not run in the pod, or the command \
                 cut it off its socket",
                case.name()
            ));
        }
    }
    run
}

/// The build the commands left, if it is done: one that still waits for
/// an event when no command is left is `Stalled` (D9). The domain gives a
/// command for every state that waits, so only a change there reaches it.
fn finished(build: Build) -> Result<Build, BuildEnvironmentError> {
    match build.expects() {
        Some(kind) => Err(BuildEnvironmentError::Stalled(kind)),
        None => Ok(build),
    }
}

/// Whether a report gives the flaky case failed or errored: the only
/// reading of a run that the missing mark of its token can turn from sound
/// to unsound. A run that gives it otherwise, or not at all, breaks J3 or
/// J5 already.
fn reports_flaky_failed(run: &PlantRun) -> bool {
    match run {
        PlantRun::Ran { cases, .. } => cases.iter().any(|(case, outcome)| {
            *case == PlantCase::Flaky
                && matches!(outcome, PlantedOutcome::Failed | PlantedOutcome::Errored)
        }),
        PlantRun::NoReport | PlantRun::Refused { .. } => false,
    }
}

/// Turns every run of `observations` into one that satisfies no rule: a
/// close or release that failed after them leaves them unproven.
fn void(observations: &mut [PlantObservation], detail: &str) {
    for o in observations {
        let was = match &o.run {
            PlantRun::Refused { detail } => detail.clone(),
            PlantRun::NoReport => String::from("no report"),
            PlantRun::Ran { green, .. } => format!("a report, green {green}"),
        };
        o.run = PlantRun::Refused {
            detail: cap_detail(format!("{detail}; the run, which gave {was}, is discarded")),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boneli_domain::{Budget, BuildBudget, BuildEventKind};

    /// QA of #268 (M12): a build that still waits is `Stalled`, naming
    /// what it waits for; no build of the domain gets there today.
    #[test]
    fn a_waiting_build_is_stalled() {
        let budget = BuildBudget {
            attempts: 1,
            budget: Budget {
                cost_micro_usd: 1,
                duration_ms: 1,
            },
        };
        let id = BuildId::new(String::from("b")).expect("an id");
        let waiting = Build::new(id, budget).expect("a build");
        assert!(matches!(
            finished(waiting),
            Err(BuildEnvironmentError::Stalled(BuildEventKind::Requested))
        ));
    }
}
