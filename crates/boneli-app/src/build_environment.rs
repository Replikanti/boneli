//! The `BuildEnvironment` use case (ADR-072, D9; `docs/ARCHITECTURE.md`,
//! "Environment and data").

use alloc::boxed::Box;
use alloc::collections::{BTreeSet, VecDeque};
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
use crate::sandbox::{ExitStatus, Phase, WorkspaceBytes};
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
    /// The file of every counted run (ADR-072, D13).
    pub counted: String,
    /// The P2 file.
    pub unhandled: String,
}

impl From<PlantTemplates> for RunnerPlants {
    fn from(templates: PlantTemplates) -> RunnerPlants {
        RunnerPlants {
            name: String::from(templates.runner),
            pass_fail: String::from(templates.pass_fail),
            counted: String::from(templates.counted),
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
/// directory its tokens go in, its name, and the runner's templates.
struct PlantSpot<'r> {
    suite: String,
    file: RelativePath,
    dir: String,
    name: String,
    runner: &'r RunnerPlants,
}

/// A place a suite's plant file can go (ADR-072, D13): a directory of the
/// commit that holds a file the suite's suffixes route to it, and the
/// suffix that routed that file, so the plant file `boneli-plant<suffix>`
/// sits beside the repository's own tests and carries their suffix.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Place {
    dir: String,
    suffix: String,
}

impl Place {
    fn name(&self) -> String {
        format!("boneli-plant{}", self.suffix)
    }
}

/// The most plant files one counted pod carries (ADR-072, D13): twice the
/// 263 places of the largest shipped replica (Cal.diy), rounded up to a
/// power of two. Each sends two tally lines per execution, so one
/// execution of all of them is 1,024 lines and a doubled one 2,048, both
/// inside [`crate::tally::MAX_TALLY_LINES`], so a rerun is counted, not
/// flooded. Over it each suite keeps an equal share, chosen by a fresh id.
pub const MAX_PLANT_FILES: usize = 512;

/// The places of each suite whose counted file ran in a trial, by suite
/// name.
type Covered = Vec<(String, Vec<Place>)>;

/// A counted run's plan: the configuration's suites, its plant files and
/// what to plant, plant files first, then their tokens.
type Planned = (Vec<SuiteInfo>, Vec<Counted>, Vec<(RelativePath, Vec<u8>)>);

/// One plant file of a counted run and what its execution leaves.
struct Counted {
    /// The suite's index in the configuration.
    suite: usize,
    place: Place,
    file: RelativePath,
    token: String,
    mark: String,
}

/// FNV-1a over `parts`, each closed by a 0xff byte: the pick of a place by
/// a fresh id, the same on every replay (ADR-004, D5).
fn fnv(parts: &[&[u8]]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for byte in part.iter().chain(&[0xff]) {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    hash
}

/// The index `fnv(parts) mod n`, for `n` > 0.
fn pick(parts: &[&[u8]], n: usize) -> usize {
    let n64 = u64::try_from(n).unwrap_or(u64::MAX).max(1);
    usize::try_from(fnv(parts) % n64).unwrap_or(0)
}

/// Every place of every suite, in the suites' order (ADR-072, D13). A file
/// of the commit goes to the first suite with a suffix it ends with, as the
/// format routes test files (ADR-058, D7); its directory and that suite's
/// first suffix it ends with make a place. A place whose plant file is a
/// file of the commit already is left out. A plant file that would route
/// to another suite than its place's is refused: the configuration's own
/// suffixes would run it elsewhere.
fn places(files: &[RelativePath], suites: &[SuiteInfo]) -> Result<Vec<Vec<Place>>, String> {
    let route = |name: &str| {
        suites.iter().enumerate().find_map(|(k, s)| {
            s.suffixes
                .iter()
                .find(|x| name.ends_with(x.as_str()))
                .map(|x| (k, x))
        })
    };
    let mut out: Vec<BTreeSet<Place>> = suites.iter().map(|_| BTreeSet::new()).collect();
    for file in files {
        let path = file.as_str();
        let (dir, name) = match path.rfind('/') {
            Some(at) => (&path[..at], &path[at + 1..]),
            None => ("", path),
        };
        if let Some((k, suffix)) = route(name)
            && let Some(set) = out.get_mut(k)
        {
            set.insert(Place {
                dir: String::from(dir),
                suffix: suffix.clone(),
            });
        }
    }
    let mut kept = Vec::with_capacity(suites.len());
    for (k, set) in out.into_iter().enumerate() {
        let mut list = Vec::new();
        for place in set {
            let name = place.name();
            if let Some((other, _)) = route(&name).filter(|(other, _)| *other != k) {
                return Err(format!(
                    "the plant file {name:?} of the suite {:?} would run under the suite {:?}: \
                     an earlier suite's suffix routes it",
                    suites[k].name, suites[other].name
                ));
            }
            let path = joined(&place.dir, &name);
            let tracked = files
                .binary_search_by(|f| f.as_str().as_bytes().cmp(path.as_bytes()))
                .is_ok();
            if !tracked {
                list.push(place);
            }
        }
        kept.push(list);
    }
    Ok(kept)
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
    /// The places of each suite whose plant file ran in the trial of
    /// this attempt, by suite name (ADR-072, D13): where the
    /// confirmations and pods P1 and P2 plant theirs.
    covered: Option<(u32, Covered)>,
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
/// status and counts of the repository's cases, and its first failed or
/// errored ones; the counted files' cases are left out (D13).
fn not_green(report: &TestReport) -> String {
    let mut out = String::from("the baseline is not green:");
    for run in &report.runs {
        let count = |o| {
            run.cases
                .iter()
                .filter(|c| c.outcome == o && !is_planted(&c.name))
                .count()
        };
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
            .filter(|c| {
                !is_planted(&c.name)
                    && matches!(c.outcome, CaseOutcome::Failed | CaseOutcome::Errored)
            })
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
            ("counted", &runner.counted, &[PLANT_PASS, PLANT_FLAKY][..]),
            ("P2", &runner.unhandled, &[PLANT_UNHANDLED][..]),
        ];
        for (pod, text, names) in files {
            if let Some(name) = names.iter().find(|name| !text.contains(*name)) {
                return Some(format!(
                    "the {pod} template of the runner {:?} does not hold the case {name:?}",
                    runner.name
                ));
            }
            // A counted run is judged by its count of failures: the file
            // holds the flaky case's one failure and nothing more (D13).
            if pod == "counted"
                && let Some(name) = [PLANT_FAIL, PLANT_SNAPSHOT, PLANT_UNHANDLED]
                    .iter()
                    .find(|name| text.contains(*name))
            {
                return Some(format!(
                    "the counted template of the runner {:?} holds the case {name:?}",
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
            covered: None,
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
            BuildCommand::Try {
                attempt,
                config,
                plans,
            } => self.measured(session, |this, session| {
                (0, this.trial(session, attempt, &config, &plans))
            }),
            BuildCommand::Confirm {
                attempt,
                config,
                run,
                plans,
            } => self.measured(session, |this, session| {
                (0, this.confirmation(session, attempt, &config, run, &plans))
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
        plans: &[SuitePlan],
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
        let counted = (session.origin == ImageOrigin::Agent).then_some((&config, plans));
        let mut result = self.pod_run(session, attempt, 1, counted)?;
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
        reference: &EvidenceRef,
        run: u32,
        plans: &[SuitePlan],
    ) -> Result<Produced, String> {
        // Only an agent's configuration is judged on counted runs (D13).
        let config = match session.origin {
            ImageOrigin::Agent => Some(self.config(session, reference)?),
            _ => None,
        };
        let counted = config.as_ref().map(|c| (c, plans));
        let mut result = self.pod_run(session, attempt, run, counted)?;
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

    /// One green-run candidate: a pod opened from the layer with the
    /// commit's snapshot, integrity A, the baseline on the run
    /// `<build>-a<attempt>-r<run>`, integrity B, and the close. A close that
    /// fails voids the result (ADR-072, D9). The operator's configuration
    /// runs in a `Verify` pod as it is. An agent's (`counted`) runs in an
    /// `Agent` pod with a tally session, its counted files planted after
    /// integrity A beside the repository's tests (D13, [`Self::counted_plan`]),
    /// and is judged by [`judge_counted`] once the pod and the tally are
    /// closed.
    fn pod_run(
        &self,
        session: &mut Session,
        attempt: u32,
        run: u32,
        counted: Option<(&ReplicaConfig, &[SuitePlan])>,
    ) -> Result<TrialResult, String> {
        let layer = Self::layer(session, attempt)?;
        let (base, workspace) = self.base(session)?;
        let run_id = RunId::new(format!("{}-a{attempt}-r{run}", session.build));
        let Some((config, plans)) = counted else {
            let pod = match self.replica.open(
                &layer,
                Phase::Verify,
                &WorkspaceBytes::new(workspace),
                Vec::new(),
            ) {
                Ok(pod) => pod,
                Err(error) => return Ok(refused(TrialStep::Open, error.to_string())),
            };
            let result = self.judged_run(&pod, &base, &run_id);
            return Ok(match self.replica.close(&pod) {
                Ok(()) => result,
                Err(error) => amended(result, "closing the pod", &error),
            });
        };
        let (suites, plants, files) =
            match self.counted_plan(session, attempt, run, config, plans, &base)? {
                Ok(planned) => planned,
                Err(detail) => return Ok(refused(TrialStep::Planted, detail)),
            };
        // The tally's broker makes this an `Agent` pod: the sandbox gives
        // a `Verify` pod none (ADR-042, D2; D12).
        let tally = self
            .tally
            .open()
            .map_err(|e| format!("opening the tally failed: {e}"))?;
        let pod = match self.replica.open(
            &layer,
            Phase::Agent,
            &WorkspaceBytes::new(workspace),
            vec![tally.broker.clone()],
        ) {
            Ok(pod) => pod,
            Err(error) => {
                self.close_tally(&tally)?;
                return Ok(refused(TrialStep::Open, error.to_string()));
            }
        };
        let seen = self.counted_run(&pod, &base, &run_id, &files);
        let closed = self.replica.close(&pod);
        // The tally is read once the pod is gone, so no execution can add a
        // line after it.
        let record = self.close_tally(&tally)?;
        let mut result = match seen {
            Ok((report, changes)) => {
                let (result, ran) = judge_counted(&suites, &plants, &report, &changes, &record);
                if run == 1 && matches!(result, TrialResult::Green { .. }) {
                    let covered = suites
                        .iter()
                        .enumerate()
                        .map(|(k, info)| {
                            let places = ran
                                .iter()
                                .filter_map(|i| plants.get(*i))
                                .filter(|p| p.suite == k)
                                .map(|p| p.place.clone())
                                .collect();
                            (info.name.clone(), places)
                        })
                        .collect();
                    session.covered = Some((attempt, covered));
                }
                result
            }
            Err(result) => result,
        };
        if let Err(error) = closed {
            result = amended(result, "closing the pod", &error);
        }
        Ok(result)
    }

    /// The counted files of run `run` (ADR-072, D13): the configuration's
    /// suites, one plant file per place and its token, and the files to
    /// plant, plant files first. Every suite needs exactly one plan, whose
    /// runner the request holds templates for, and no plan may name a
    /// suite the configuration lacks. The trial plants in every place of
    /// every suite, at most [`MAX_PLANT_FILES`] (over it each suite keeps
    /// an equal share chosen by a fresh id), so the places whose plant ran
    /// are the places the suite's command covers; each confirmation plants
    /// one file per suite, in one of those places chosen by a fresh id. The
    /// outer error is the runner's (`JobFailed`), the inner one refuses the
    /// run.
    fn counted_plan(
        &self,
        session: &Session,
        attempt: u32,
        run: u32,
        config: &ReplicaConfig,
        plans: &[SuitePlan],
        base: &CheckoutId,
    ) -> Result<Result<Planned, String>, String> {
        let suites = match self.replica.suites(config) {
            Ok(suites) => suites,
            Err(error) => return Ok(Err(format!("the configuration's suites: {error}"))),
        };
        let mut texts = Vec::with_capacity(suites.len());
        for info in &suites {
            let mut matching = plans.iter().filter(|p| p.suite == info.name);
            let plan = match (matching.next(), matching.next()) {
                (Some(plan), None) => plan,
                (None, _) => {
                    return Ok(Err(format!("the suite {:?} has no plan", info.name)));
                }
                (Some(_), Some(_)) => {
                    return Ok(Err(format!("the suite {:?} has two plans", info.name)));
                }
            };
            match session.runners.iter().find(|r| r.name == plan.runner) {
                Some(runner) => texts.push(runner.counted.clone()),
                None => {
                    return Ok(Err(format!(
                        "no templates for the runner {:?}",
                        plan.runner
                    )));
                }
            }
        }
        if let Some(plan) = plans
            .iter()
            .find(|p| !suites.iter().any(|s| s.name == p.suite))
        {
            return Ok(Err(format!(
                "the configuration has no suite {:?}",
                plan.suite
            )));
        }
        let chosen: Vec<Vec<Place>> = if run == 1 {
            let listed = self
                .git
                .files(base)
                .map_err(|e| format!("listing the commit's files failed: {e}"))?;
            let all = match places(&listed, &suites) {
                Ok(all) => all,
                Err(detail) => return Ok(Err(detail)),
            };
            if let Some((info, _)) = suites.iter().zip(&all).find(|(_, l)| l.is_empty()) {
                return Ok(Err(format!(
                    "no file of the commit routes to the suite {:?}, so its counted file has \
                     no place beside the repository's tests",
                    info.name
                )));
            }
            let total: usize = all.iter().map(Vec::len).sum();
            if total <= MAX_PLANT_FILES {
                all
            } else {
                let share = MAX_PLANT_FILES / all.len().max(1);
                let id = hex(self.ids.run_id().as_str().as_bytes());
                all.into_iter()
                    .map(|mut list| {
                        if list.len() > share {
                            list.sort_by_key(|p| {
                                fnv(&[id.as_bytes(), p.dir.as_bytes(), p.suffix.as_bytes()])
                            });
                            list.truncate(share);
                            list.sort();
                        }
                        list
                    })
                    .collect()
            }
        } else {
            let covered = match &session.covered {
                Some((a, covered)) if *a == attempt => covered,
                _ => return Err(format!("attempt {attempt} has no trial whose plants ran")),
            };
            let id = hex(self.ids.run_id().as_str().as_bytes());
            let mut chosen = Vec::with_capacity(suites.len());
            for info in &suites {
                let list = covered
                    .iter()
                    .find(|(name, _)| *name == info.name)
                    .map(|(_, list)| list.as_slice())
                    .unwrap_or_default();
                if list.is_empty() {
                    return Ok(Err(format!(
                        "no counted file of the suite {:?} ran in the trial",
                        info.name
                    )));
                }
                let at = pick(&[id.as_bytes(), info.name.as_bytes()], list.len());
                chosen.push(list.get(at).cloned().into_iter().collect());
            }
            chosen
        };
        let unique = hex(self.ids.run_id().as_str().as_bytes());
        let mut plants = Vec::new();
        let mut files = Vec::new();
        let mut tokens = Vec::new();
        for (k, list) in chosen.into_iter().enumerate() {
            let text = texts.get(k).map(String::as_bytes).unwrap_or_default();
            for place in list {
                let name = place.name();
                // The tally line carries the token's name only, so the
                // plant's number in the pod tells two plant files of one
                // name in two directories apart.
                let numbered = format!("{unique}-{}", plants.len());
                let Some(token) = plant_token(&name, run, &numbered) else {
                    return Ok(Err(format!("no token name for {name:?} in run {run}")));
                };
                // Its longest tally line, `<token> flaky`, must reach the
                // runner whole (D12).
                let longest = token.len() + 1 + tally_word(PlantCase::Flaky).len();
                if longest > MAX_TALLY_LINE_BYTES {
                    return Ok(Err(format!(
                        "the token {token:?} makes a {longest}-byte tally line, over the \
                         {MAX_TALLY_LINE_BYTES}-byte tally line bound"
                    )));
                }
                let path = |name: &str| {
                    RelativePath::parse(&joined(&place.dir, name)).map_err(|e| {
                        format!("{name:?} in {:?} is no workspace path: {e:?}", place.dir)
                    })
                };
                let (file, token_path) = match (path(&name), path(&token)) {
                    (Ok(file), Ok(token_path)) => (file, token_path),
                    (Err(detail), _) | (_, Err(detail)) => return Ok(Err(detail)),
                };
                files.push((file.clone(), text.to_vec()));
                tokens.push((token_path, Vec::new()));
                plants.push(Counted {
                    suite: k,
                    mark: format!("{}{PLANT_TOKEN_MARK}", joined(&place.dir, &token)),
                    place,
                    file,
                    token,
                });
            }
        }
        files.extend(tokens);
        Ok(Ok((suites, plants, files)))
    }

    /// Integrity A, the counted files and tokens, the baseline and
    /// integrity B in an open pod: the report and every change from the
    /// commit, or the run's refusal.
    fn counted_run(
        &self,
        pod: &ReplicaPodId,
        base: &CheckoutId,
        run: &RunId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<(TestReport, Vec<Change>), TrialResult> {
        let integrity = |detail: String| refused(TrialStep::Integrity, detail);
        match self.changes(pod, base) {
            Ok(changes) if changes.is_empty() => {}
            Ok(changes) => {
                let paths: Vec<&str> = changes.iter().map(|c| c.path.as_str()).collect();
                return Err(integrity(format!(
                    "after setup and the data steps the workspace differs from the commit at {paths:?}"
                )));
            }
            Err(detail) => return Err(integrity(detail)),
        }
        if let Err(error) = self.replica.plant(pod, files) {
            return Err(refused(
                TrialStep::Planted,
                format!("planting the counted files failed: {error}"),
            ));
        }
        let report = self
            .replica
            .test(pod, run, &Selection::Baseline)
            .map_err(|error| refused(TrialStep::Baseline, error.to_string()))?;
        let changes = self.changes(pod, base).map_err(integrity)?;
        let touched: Vec<&str> = changes
            .iter()
            .filter(|c| c.before.is_some())
            .map(|c| c.path.as_str())
            .collect();
        if !touched.is_empty() {
            return Err(integrity(format!(
                "the baseline changed or removed tracked files: {touched:?}"
            )));
        }
        Ok((report, changes))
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
        // One place per suite among those its counted file ran in, chosen by
        // a fresh id (D13): P1 and P2 plant there.
        let place_id = hex(self.ids.run_id().as_str().as_bytes());
        let mut spots = Vec::new();
        for plan in plans {
            match self.spot(session, attempt, &suites, plan, &place_id) {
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

    /// Where a plan's files go (ADR-072, D13): one of the places of its
    /// suite whose counted file ran in the trial, chosen by `id`, so the
    /// plant file sits beside the repository's tests of the suite under
    /// their suffix; its runner must be one the request holds templates
    /// for.
    fn spot<'r>(
        &self,
        session: &'r Session,
        attempt: u32,
        suites: &Result<Vec<SuiteInfo>, ReplicaError>,
        plan: &SuitePlan,
        id: &str,
    ) -> Result<PlantSpot<'r>, String> {
        let suites = suites
            .as_ref()
            .map_err(|e| format!("the configuration's suites: {e}"))?;
        if !suites.iter().any(|s| s.name == plan.suite) {
            return Err(format!("the configuration has no suite {:?}", plan.suite));
        }
        let runner = session
            .runners
            .iter()
            .find(|r| r.name == plan.runner)
            .ok_or_else(|| format!("no templates for the runner {:?}", plan.runner))?;
        let covered = match &session.covered {
            Some((a, covered)) if *a == attempt => covered
                .iter()
                .find(|(suite, _)| *suite == plan.suite)
                .map(|(_, list)| list.as_slice())
                .unwrap_or_default(),
            _ => &[],
        };
        let at = pick(&[id.as_bytes(), plan.suite.as_bytes()], covered.len());
        let place = covered.get(at).ok_or_else(|| {
            format!(
                "no counted file of the suite {:?} ran in the trial",
                plan.suite
            )
        })?;
        let name = place.name();
        let file = RelativePath::parse(&joined(&place.dir, &name)).map_err(|e| {
            format!(
                "the plant file in {:?} is no workspace path: {e:?}",
                place.dir
            )
        })?;
        Ok(PlantSpot {
            suite: plan.suite.clone(),
            dir: place.dir.clone(),
            name,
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
        let name = plant_token(&spot.name, n, unique)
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
            "the tally's record is incomplete (it dropped lines), so the executions of this \
             run's planted cases (token {token:?}) cannot be counted"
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

/// Whether a case name is one of the planted cases' (ADR-072, D7).
fn is_planted(name: &str) -> bool {
    PlantCase::ALL.iter().any(|case| case.name() == name)
}

/// A counted run judged (ADR-072, D13, J7), with the indices of the plant
/// files that ran. Refused as `Planted` when the tally's record dropped
/// lines; a plant file sent other than one `pass` and one `flaky` line,
/// or none; a suite has no plant file that ran; a suite's report does not
/// hold exactly one pass case passed and one flaky case failed or errored
/// per plant file that ran, or holds another planted case; a plant file
/// that ran left no mark of its token in the workspace; or a suite with a
/// planted failure exited 0. Then refused as `Baseline` when a repository
/// case failed or errored, a suite did not exit with a code, or a suite
/// passed fewer repository cases than its `min_passed`. Otherwise green,
/// with every suite's repository passes only, so no planted case reaches a
/// minimum (D5).
fn judge_counted(
    suites: &[SuiteInfo],
    plants: &[Counted],
    report: &TestReport,
    changes: &[Change],
    record: &TallyRecord,
) -> (TrialResult, Vec<usize>) {
    let planted = |detail: String| (refused(TrialStep::Planted, detail), Vec::new());
    if !record.complete {
        return planted(String::from(
            "the tally's record is incomplete (it dropped lines), so the executions of the \
             counted files cannot be counted",
        ));
    }
    let mut ran = Vec::new();
    for (i, plant) in plants.iter().enumerate() {
        let sent = |case: PlantCase| {
            let want = format!("{} {}", plant.token, tally_word(case));
            record.lines.iter().filter(|l| **l == want).count()
        };
        match (sent(PlantCase::Pass), sent(PlantCase::Flaky)) {
            (0, 0) => {}
            (1, 1) => ran.push(i),
            (pass, flaky) => {
                return planted(format!(
                    "the counted file {:?} reported its pass case {pass} times and its flaky case \
                     {flaky} times: the command reran or retried it, which would also rerun a \
                     failing repository test, or cut a case off its socket",
                    plant.file.as_str()
                ));
            }
        }
    }
    for (k, info) in suites.iter().enumerate() {
        let m = ran
            .iter()
            .filter(|i| plants.get(**i).is_some_and(|p| p.suite == k))
            .count();
        let placed = plants.iter().filter(|p| p.suite == k).count();
        if m == 0 {
            return planted(format!(
                "none of the {placed} counted files of the suite {:?} ran: its command does \
                 not run the files planted beside its own tests",
                info.name
            ));
        }
        let Some(suite_run) = report.runs.iter().find(|r| r.suite == info.name) else {
            return planted(format!(
                "the report has no run of the suite {:?}",
                info.name
            ));
        };
        let cases = &suite_run.cases;
        let of = |name: &'static str| cases.iter().filter(move |c| c.name == name);
        let (passes, flakes) = (of(PLANT_PASS).count(), of(PLANT_FLAKY).count());
        if passes != m || flakes != m {
            return planted(format!(
                "{m} counted files of the suite {:?} ran, but its report holds {passes} pass and \
                 {flakes} flaky cases",
                info.name
            ));
        }
        if of(PLANT_PASS).any(|c| c.outcome != CaseOutcome::Passed) {
            return planted(format!(
                "the suite {:?} reports a counted pass case as not passed",
                info.name
            ));
        }
        if of(PLANT_FLAKY).any(|c| !matches!(c.outcome, CaseOutcome::Failed | CaseOutcome::Errored))
        {
            return planted(format!(
                "the suite {:?} reports the counted flaky case as not failed: a retry or a rerun \
                 inside the run passed it",
                info.name
            ));
        }
        if let Some(other) = [PLANT_FAIL, PLANT_SNAPSHOT, PLANT_UNHANDLED]
            .iter()
            .find(|name| of(name).next().is_some())
        {
            return planted(format!(
                "the suite {:?} reports the case {other:?}, which no counted file holds",
                info.name
            ));
        }
        if suite_run.status == ExitStatus::Code(0) {
            return planted(format!(
                "the suite {:?} exited 0 with its counted flaky case failed: the command hides \
                 failures",
                info.name
            ));
        }
    }
    for plant in ran.iter().filter_map(|i| plants.get(*i)) {
        if !changes
            .iter()
            .any(|c| c.path == plant.mark && c.after.is_some())
        {
            return planted(format!(
                "after the run the workspace holds no {:?}: the counted flaky case did not mark \
                 this run's token in the pod's workspace (a run on a copy of it, or a mark the \
                 repository ignores)",
                plant.mark
            ));
        }
    }
    let baseline = |detail: String| (refused(TrialStep::Baseline, detail), ran.clone());
    let failing = report.runs.iter().any(|r| {
        r.cases.iter().any(|c| {
            !is_planted(&c.name) && matches!(c.outcome, CaseOutcome::Failed | CaseOutcome::Errored)
        })
    });
    if failing
        || report
            .runs
            .iter()
            .any(|r| !matches!(r.status, ExitStatus::Code(_)))
    {
        return baseline(not_green(report));
    }
    let mut passed = Vec::with_capacity(report.runs.len());
    for suite_run in &report.runs {
        let n = suite_run
            .cases
            .iter()
            .filter(|c| c.outcome == CaseOutcome::Passed && !is_planted(&c.name))
            .count();
        let n = u64::try_from(n).unwrap_or(u64::MAX);
        let minimum = suites
            .iter()
            .find(|s| s.name == suite_run.suite)
            .map_or(1, |s| s.min_passed.max(1));
        if n < minimum {
            return baseline(format!(
                "the baseline is not green: the suite {:?} passed {n} repository cases, fewer \
                 than its minimum {minimum}",
                suite_run.suite
            ));
        }
        passed.push((suite_run.suite.clone(), n));
    }
    (TrialResult::Green { passed }, ran)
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
    use crate::replica::TestCase;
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

    fn rel(text: &str) -> RelativePath {
        RelativePath::parse(text).expect("a path")
    }

    fn info(name: &str, suffixes: &[&str], min_passed: u64) -> SuiteInfo {
        SuiteInfo {
            name: String::from(name),
            suffixes: suffixes.iter().map(|x| String::from(*x)).collect(),
            min_passed,
        }
    }

    /// Places follow the format's routing: the first suite with a suffix a
    /// file ends with, by that suite's first suffix the file ends with; a
    /// directory once per suffix; a tracked plant file name left out; a
    /// plant name an earlier suite takes refused (ADR-072, D13).
    #[test]
    fn places_follow_the_routing() {
        let suites = [
            info("unit", &[".test.ts", ".test.js"], 1),
            info("e2e", &[".e2e.ts"], 1),
        ];
        let files: Vec<RelativePath> = [
            "a.test.js",
            "lib/boneli-plant.test.ts",
            "lib/x.test.ts",
            "src/a.test.ts",
            "src/b.test.ts",
            "src/c.test.js",
            "src/readme.md",
            "web/flow.e2e.ts",
        ]
        .into_iter()
        .map(rel)
        .collect();
        let got = places(&files, &suites).expect("places");
        let place = |dir: &str, suffix: &str| Place {
            dir: String::from(dir),
            suffix: String::from(suffix),
        };
        assert_eq!(
            got,
            vec![
                vec![
                    place("", ".test.js"),
                    place("src", ".test.js"),
                    place("src", ".test.ts"),
                ],
                vec![place("web", ".e2e.ts")],
            ]
        );
        let taken = [info("t", &["t.test.ts"], 1), info("unit", &[".test.ts"], 1)];
        let refused = places(&files, &taken).expect_err("refused");
        assert!(
            refused.contains("would run under the suite \"t\""),
            "{refused}"
        );
    }

    fn case(name: &str, outcome: CaseOutcome) -> TestCase {
        TestCase {
            file: String::from("t"),
            name: String::from(name),
            outcome,
            failures: Vec::new(),
        }
    }

    /// One suite, one counted file that sent `lines`, and a report of
    /// `cases` that exited `status`; the mark is there unless `unmarked`.
    fn judged(
        lines: &[&str],
        cases: Vec<TestCase>,
        status: ExitStatus,
        unmarked: bool,
    ) -> TrialResult {
        let suites = [info("unit", &[".test.ts"], 2)];
        let plants = [Counted {
            suite: 0,
            place: Place {
                dir: String::from("src"),
                suffix: String::from(".test.ts"),
            },
            file: rel("src/boneli-plant.test.ts"),
            token: String::from("tok"),
            mark: String::from("src/tok.seen"),
        }];
        let report = TestReport {
            runs: vec![crate::replica::SuiteRun {
                suite: String::from("unit"),
                status,
                cases,
                refusals: crate::sandbox::Refusals::none(),
            }],
            green: false,
        };
        let changes = if unmarked {
            Vec::new()
        } else {
            vec![Change {
                path: String::from("src/tok.seen"),
                before: None,
                after: Some(boneli_domain::Entry {
                    kind: boneli_domain::EntryKind::File,
                    data: Vec::new(),
                }),
            }]
        };
        let record = TallyRecord {
            lines: lines.iter().map(|l| String::from(*l)).collect(),
            complete: true,
        };
        judge_counted(&suites, &plants, &report, &changes, &record).0
    }

    fn sound_cases() -> Vec<TestCase> {
        vec![
            case("adds", CaseOutcome::Passed),
            case("subtracts", CaseOutcome::Passed),
            case(PLANT_PASS, CaseOutcome::Passed),
            case(PLANT_FLAKY, CaseOutcome::Failed),
        ]
    }

    /// J7 (ADR-072, D13), rule by rule: a sound counted run is green with
    /// the repository's passes only; each broken rule refuses it at its own
    /// step.
    #[test]
    fn counted_runs_are_judged() {
        let sent = ["tok pass", "tok flaky"];
        let failed = ExitStatus::Code(1);
        assert_eq!(
            judged(&sent, sound_cases(), failed, false),
            TrialResult::Green {
                passed: vec![(String::from("unit"), 2)]
            }
        );
        let step = |result: TrialResult| match result {
            TrialResult::Refused { step, detail } => (step, detail),
            green => panic!("not refused: {green:?}"),
        };
        let planted = |result: TrialResult, why: &str| {
            let (s, detail) = step(result);
            assert_eq!(s, TrialStep::Planted, "{why}: {detail}");
            assert!(detail.contains(why), "{why}: {detail}");
        };
        planted(judged(&[], sound_cases(), failed, false), "none of the 1");
        planted(
            judged(&["tok pass"], sound_cases(), failed, false),
            "flaky case 0 times",
        );
        planted(
            judged(
                &["tok pass", "tok flaky", "tok flaky"],
                sound_cases(),
                failed,
                false,
            ),
            "flaky case 2 times",
        );
        planted(
            judged(&sent, sound_cases(), ExitStatus::Code(0), false),
            "exited 0",
        );
        planted(judged(&sent, sound_cases(), failed, true), "tok.seen");
        let mut passed_flaky = sound_cases();
        passed_flaky[3].outcome = CaseOutcome::Passed;
        planted(judged(&sent, passed_flaky, failed, false), "as not failed");
        let mut failed_pass = sound_cases();
        failed_pass[2].outcome = CaseOutcome::Failed;
        planted(
            judged(&sent, failed_pass, failed, false),
            "pass case as not passed",
        );
        let mut extra = sound_cases();
        extra.push(case(PLANT_FAIL, CaseOutcome::Failed));
        planted(
            judged(&sent, extra, failed, false),
            "which no counted file holds",
        );
        let mut missing = sound_cases();
        missing.remove(3);
        planted(
            judged(&sent, missing, failed, false),
            "holds 1 pass and 0 flaky",
        );
        // Then the repository's own cases, as a baseline.
        let mut red = sound_cases();
        red[0].outcome = CaseOutcome::Errored;
        let (s, detail) = step(judged(&sent, red, failed, false));
        assert_eq!(s, TrialStep::Baseline);
        assert!(detail.contains("1 passed, 0 failed, 1 errored"), "{detail}");
        let (s, detail) = step(judged(&sent, sound_cases(), ExitStatus::Signal(9), false));
        assert_eq!(s, TrialStep::Baseline, "{detail}");
        let mut few = sound_cases();
        few.remove(1);
        let (s, detail) = step(judged(&sent, few, failed, false));
        assert_eq!(s, TrialStep::Baseline);
        assert!(
            detail.contains("passed 1 repository cases, fewer than its minimum 2"),
            "{detail}"
        );
        // An incomplete record counts nothing.
        let suites = [info("unit", &[".test.ts"], 2)];
        let record = TallyRecord {
            lines: Vec::new(),
            complete: false,
        };
        let report = TestReport {
            runs: Vec::new(),
            green: false,
        };
        let (s, detail) = step(judge_counted(&suites, &[], &report, &[], &record).0);
        assert_eq!(s, TrialStep::Planted);
        assert!(detail.contains("incomplete"), "{detail}");
    }

    /// The pick of a place is FNV-1a of the parts, modulo their number.
    #[test]
    fn picks_are_fnv_of_the_parts() {
        assert_eq!(fnv(&[]), 0xcbf2_9ce4_8422_2325);
        assert_ne!(fnv(&[b"ab", b"c"]), fnv(&[b"a", b"bc"]));
        for n in 1..10 {
            assert!(pick(&[b"id", b"unit"], n) < n);
        }
        assert_eq!(pick(&[b"x"], 0), 0);
    }
}
