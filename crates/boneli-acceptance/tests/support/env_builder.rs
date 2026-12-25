//! The env builder on real adapters (ADR-072, part 9): `OnboardRepo` over
//! `ReplicaPods` (`boneli-oci`, `boneli-sandbox-linux`,
//! `boneli-data-postgres`), `GitCli` on a repository ([`RigRepository`]:
//! the `file://` repository made from `fixtures/replica-node` without its
//! `replica.toml` and `hidden/`, the one made from `fixtures/replica-jest`
//! without its `replica.toml`, or a repository on GitHub at a pinned
//! commit), the real `boneli-egress` per prepare ([`RecordedEgress`]), the
//! production tally on Unix sockets (`UnixTally` of `boneli-tally-socket`,
//! ADR-112) and the build logs in `FsStore`.
//!
//! `claude_code.rs`'s `env_builder::fixture` runs it with the real
//! `ClaudeCodeBuilder` on the real API, by hand; the sandbox target's
//! `env_builder::scripted_fixture` runs the same rig with a scripted
//! agent that proposes the hand configuration, so everything but the
//! model (the pods, the tally in them, the plant templates, the judge, the
//! adoption) runs in `oci-acceptance` first. The sandbox target's
//! `env_builder::vitest_cal_diy` and `vitest_documenso` run it on the two
//! public replicas' repositories with scripted vitest configurations
//! (#15, ADR-078 D2), in `replica-acceptance`, and
//! `env_builder::jest_fixture` on the jest fixture with jest's templates
//! (#290, ADR-096 D7), in `oci-acceptance`.
//!
//! What it prints is counts, times, sizes, steps and rules, and refusal
//! details of the runner cut to [`DETAIL_SHOWN`] bytes; never a proposal,
//! a question, a transcript or a playbook text. The vitest rows, whose
//! agent is scripted, also name a red baseline's failing cases.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use boneli_app::{
    Adoption, AgentPolicy, BuildEnvironment, BuildEnvironmentError, BuildLog, BuildStore,
    CaseOutcome, CatalogueImage, Clock, EgressRecord, EnvironmentAgent, Git, Ids, ImageOrigin,
    Limits, OnboardRepo, OnboardRequest, Onboarded, PLANT_TEMPLATES, Phase, PodLimits,
    PrepareReport, PreparedId, Replica, ReplicaConfig, ReplicaError, ReplicaPodId, RepoUrl,
    RunData, RunnerPlants, SandboxId, Selection, SuiteInfo, SuiteRun, Tally, TallyError,
    TallyRecord, TallySession, TestReport, TreeFiles, WorkspaceBytes, replay_build,
};
use boneli_app::{
    Egress as EgressPort, EnvironmentProposal, EnvironmentRequest, ExcludedFiles, ImageStore,
    JobFailure, ProposalReport, RelativePath, ReportNames,
};
use boneli_data_postgres::{PostgresConfig, PostgresData};
use boneli_domain::build_judge::PLANT_UNHANDLED;
use boneli_domain::{
    AttemptRefusal, Budget, BuildBudget, BuildEvent, BuildId, BuildOutcome, CommitSha, GuardRule,
    JudgeRule, PlantObservation, RunId, SuitePlan, Transcript, TrialResult, TrialStep, build_judge,
};
use boneli_git_cli::{GitCli, GitCliConfig, Transports};
use boneli_oci::OciImageStore;
use boneli_replica_toml::artifact::ArtifactTimeouts;
use boneli_replica_toml::{ArtifactFetch, DataAdapter, DataPlan, LoadPolicy, Parts, ReplicaPods};
use boneli_sandbox_linux::{LinuxSandbox, SHIM_PATH};
use boneli_store_fs::FsStore;
use boneli_tally_socket::{UnixTally, UnixTallyConfig};
use boneli_verifier_replica::outcome::failure_ended;
use boneli_workspace::DEFAULT_MAX_NODES;

use super::bench::classify::{CallLog, RecAgent, RecEgress, RecGit, RecReplica, RecTally};
use super::egress::RecordedEgress;
use super::tally::TallyDir;
use super::{
    AGENT_CATALOGUE, BENCH_CATALOGUE, MapEvidence, NodeImage, Scratch, dial, environment,
    fixture_git, hex, host_git, platform,
};

/// The user of every replica pod: `postgres:17`'s `postgres`, since
/// `initdb` refuses 0 and a pod has one user (ADR-058, D9).
pub const REPLICA_USER: u32 = 999;

/// Attempts of the acceptance's agent build (the plan's "Numbers"):
/// ADR-058 D10's 12 adjustments that Cal.diy needed in a pod, each found in
/// a pod run, plus 4 for judge refusals.
pub const ATTEMPTS: u32 = 16;

/// The build's cost limit in micro-USD: 16 attempts × the 2 USD job cap.
pub const BUILD_COST_MICRO_USD: u64 = 32_000_000;

/// The build's duration limit: 16 attempts × (the 30 min job limit +
/// 1 min for the attempt's pods) + 3 min for the first pulls = 499 min,
/// rounded up to 500 min.
pub const BUILD_DURATION_MS: u64 = 30_000_000;

/// The prefix of the data adapters' databases in these pods.
const DATA_PREFIX: &str = "envb";

/// How much of a runner refusal's detail the block shows: one line, enough
/// to name the step's command or the judge's finding.
pub const DETAIL_SHOWN: usize = 160;

/// The fixture project's directory.
pub fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/replica-node")
}

/// The hand configuration, the fixture's `replica.toml`.
pub fn hand_config() -> String {
    fs::read_to_string(fixture_dir().join("replica.toml")).expect("the fixture's replica.toml")
}

/// Whether a fixture path stays out of the repository: the configuration
/// the agent must not copy, and the hidden failure shapes of the replica
/// test, which no configuration of the project runs.
pub fn left_out(path: &str) -> bool {
    path == "replica.toml" || path == "hidden" || path.starts_with("hidden/")
}

/// The jest fixture project's directory (#205, ADR-077).
pub fn jest_fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/replica-jest")
}

/// The jest fixture's hand configuration, its `replica.toml`.
pub fn jest_hand_config() -> String {
    fs::read_to_string(jest_fixture_dir().join("replica.toml"))
        .expect("the jest fixture's replica.toml")
}

/// Every fixture file the repository holds, by path, in byte order.
pub fn repository_files() -> Vec<(String, Vec<u8>)> {
    repository_files_in(&fixture_dir())
}

/// Every file of the fixture project at `root` the repository holds, by
/// path, in byte order: all but [`left_out`]'s.
pub fn repository_files_in(root: &Path) -> Vec<(String, Vec<u8>)> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        for entry in fs::read_dir(dir).expect("read the fixture") {
            let path = entry.expect("an entry").path();
            let rel = path
                .strip_prefix(root)
                .expect("beneath the fixture")
                .to_str()
                .expect("a UTF-8 name")
                .to_owned();
            if left_out(&rel) {
                continue;
            }
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                out.push((rel, fs::read(&path).expect("read a fixture file")));
            }
        }
    }
    let mut files = Vec::new();
    walk(root, root, &mut files);
    files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    files
}

/// What is wrong with the repository's tree before a build: a file the
/// agent could copy the answer from, or no test file at all.
pub fn tree_problems(tree: &TreeFiles) -> Vec<String> {
    let mut problems = Vec::new();
    let paths = tree.files.iter().map(|p| p.as_str().to_owned()).chain(
        tree.others
            .iter()
            .map(|p| String::from_utf8_lossy(p.as_bytes()).into_owned()),
    );
    let mut tests = 0;
    for path in paths {
        if left_out(&path) {
            problems.push(format!("the tree holds {path}"));
        }
        if path.ends_with(".test.js") {
            tests += 1;
        }
    }
    if tests == 0 {
        problems.push("the tree holds no test file".to_owned());
    }
    problems
}

/// The repository in `scratch`: [`repository_files`] in one commit on
/// `main`, its `GitCli` over a `file://` URL, the URL and the commit.
pub fn fixture_repo(scratch: &Scratch) -> (GitCli, RepoUrl, CommitSha) {
    fixture_repo_with(scratch, &[])
}

/// [`fixture_repo`] with `extra` files beside the fixture's, by path
/// (#303: a test file a second suite runs too). An extra path the fixture
/// already has fails the setup.
pub fn fixture_repo_with(
    scratch: &Scratch,
    extra: &[(&str, &[u8])],
) -> (GitCli, RepoUrl, CommitSha) {
    fixture_repo_from(scratch, &fixture_dir(), extra)
}

/// [`fixture_repo_with`] on the fixture project at `root`.
pub fn fixture_repo_from(
    scratch: &Scratch,
    root: &Path,
    extra: &[(&str, &[u8])],
) -> (GitCli, RepoUrl, CommitSha) {
    let source = scratch.path("repo");
    fs::create_dir(&source).expect("mkdir repo");
    fixture_git(&source, &["init", "-q", "-b", "main", "."]);
    let mut files = repository_files_in(root);
    for (path, bytes) in extra {
        assert!(
            files.iter().all(|(p, _)| p != path),
            "the fixture has {path} already"
        );
        files.push(((*path).to_owned(), bytes.to_vec()));
    }
    for (path, bytes) in files {
        let at = source.join(&path);
        fs::create_dir_all(at.parent().expect("a parent")).expect("mkdir -p");
        fs::write(&at, bytes).expect("a repository file");
    }
    fixture_git(&source, &["add", "-A"]);
    fixture_git(&source, &["commit", "-q", "--no-verify", "-m", "base"]);
    let commit = CommitSha::parse(&fixture_git(&source, &["rev-parse", "HEAD"])).expect("sha");
    let repo = RepoUrl::new(format!("file://{}", source.display()));
    let git = GitCli::open(GitCliConfig {
        git: host_git(),
        root: scratch.path("git"),
        transports: Transports::HttpsAndFile,
        max_workspace_nodes: DEFAULT_MAX_NODES,
        credentials: None,
    })
    .unwrap_or_else(|e| panic!("open git: {e}"));
    (git, repo, commit)
}

/// The acceptance policy (the plan's "Numbers"): the two images the
/// fixture and Cal.diy pin, from `AGENT_CATALOGUE`, which the store pins
/// too (ADR-072, D15), so the two cannot drift apart; the union of the hand configurations' egress,
/// and Cal.diy's largest limits and bounds, so both hand configurations
/// pass the agent rules (`boneli-replica-toml`'s
/// `cal_diy_and_fixture_pass_agent_rules_as_agent`).
pub fn acceptance_policy() -> LoadPolicy {
    policy_of(&AGENT_CATALOGUE)
}

/// The benchmark's policy (#15, ADR-078): [`acceptance_policy`] with
/// Documenso's own node and postgres in the catalogue (`BENCH_CATALOGUE`).
/// Documenso's egress hosts and limits are within the acceptance's
/// already, so nothing else differs.
pub fn bench_policy() -> LoadPolicy {
    policy_of(&BENCH_CATALOGUE)
}

fn policy_of(catalogue: &[(&str, &str)]) -> LoadPolicy {
    LoadPolicy::new(
        &[
            "registry.yarnpkg.com:443",
            "binaries.prisma.sh:443",
            "registry.npmjs.org:443",
        ],
        &catalogue
            .iter()
            .map(|(image, digest)| CatalogueImage {
                image: (*image).to_owned(),
                digest: (*digest).to_owned(),
            })
            .collect::<Vec<_>>(),
        PodLimits {
            memory_bytes: 12_884_901_888,
            processes: 1024,
            cpu_millis: 4000,
            workspace_bytes: 6_442_450_944,
            workspace_inodes: 1_000_000,
            tmp_bytes: 5_368_709_120,
            shm_bytes: 67_108_864,
        },
        Limits {
            wall_ms: 2_400_000,
            output_bytes: 33_554_432,
        },
    )
    .expect("the acceptance policy")
}

/// Every runner the repository ships plant templates for.
pub fn runners() -> Vec<RunnerPlants> {
    PLANT_TEMPLATES
        .iter()
        .copied()
        .map(RunnerPlants::from)
        .collect()
}

/// The budget of every build here.
pub fn budget() -> BuildBudget {
    BuildBudget {
        attempts: ATTEMPTS,
        budget: Budget {
            cost_micro_usd: BUILD_COST_MICRO_USD,
            duration_ms: BUILD_DURATION_MS,
        },
    }
}

/// A `Clock` on the monotonic clock.
pub struct WallClock(Instant);

impl WallClock {
    pub fn new() -> WallClock {
        WallClock(Instant::now())
    }
}

impl Clock for WallClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.0.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// `Ids` of 48 random bits each, so no plant token is known before its
/// run.
pub struct RandomIds;

impl Ids for RandomIds {
    fn run_id(&self) -> RunId {
        let mut raw = [0u8; 6];
        boneli_https::fill_random(&mut raw).expect("random");
        RunId::new(format!("b{}", hex(&raw)))
    }
}

/// The calls of one port method: how many and how long.
#[derive(Clone, Debug, Default)]
pub struct Timing {
    pub calls: u64,
    pub total_ms: u64,
    pub max_ms: u64,
}

impl Timing {
    fn add(&mut self, ms: u64) {
        self.calls += 1;
        self.total_ms += ms;
        self.max_ms = self.max_ms.max(ms);
    }
}

/// An `EnvironmentAgent` that counts the build's requests: the attempt
/// a tally session belongs to (review run 2 of #276, finding 2).
struct Attempts<'a> {
    inner: &'a dyn EnvironmentAgent,
    attempt: &'a AtomicU32,
}

impl EnvironmentAgent for Attempts<'_> {
    fn propose_environment(
        &self,
        request: &EnvironmentRequest,
    ) -> Result<ProposalReport, JobFailure> {
        self.attempt.fetch_add(1, Ordering::SeqCst);
        self.inner.propose_environment(request)
    }
}

/// The rig's `UnixTally`, each closed session's record kept with the
/// attempt it closed in.
struct AttemptTally<'a> {
    inner: &'a UnixTally,
    attempt: &'a AtomicU32,
    closed: Mutex<Vec<(u32, TallyRecord)>>,
}

impl AttemptTally<'_> {
    fn records(&self) -> Vec<TallyRecord> {
        let closed = self.closed.lock().unwrap_or_else(PoisonError::into_inner);
        closed.iter().map(|(_, r)| r.clone()).collect()
    }

    fn attempts(&self) -> Vec<u32> {
        let closed = self.closed.lock().unwrap_or_else(PoisonError::into_inner);
        closed.iter().map(|(a, _)| *a).collect()
    }
}

impl Tally for AttemptTally<'_> {
    fn open(&self) -> Result<TallySession, TallyError> {
        self.inner.open()
    }

    fn close(&self, session: &TallySession) -> Result<TallyRecord, TallyError> {
        let record = self.inner.close(session)?;
        self.closed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((self.attempt.load(Ordering::SeqCst), record.clone()));
        Ok(record)
    }
}

/// What a build asked of the replica adapter.
#[derive(Clone, Debug, Default)]
pub struct Meter {
    /// Per method.
    pub methods: BTreeMap<&'static str, Timing>,
    /// Pods opened, per phase.
    pub opened: BTreeMap<String, u64>,
    /// Each export's bytes.
    pub export_bytes: Vec<u64>,
    /// One report per counted run (#303, ADR-082 D1), in call order: the
    /// `Suite` reports of a run id ending in `-r<k>` merged into one, so
    /// in an agent's build these are the trial and both confirmations
    /// (ADR-072, D13). A run whose suite call failed is left out; P1 and
    /// P2 run under other ids.
    pub counted: Vec<CountedReport>,
    /// Each single test on the planted unhandled case, P2's (ADR-072, D7
    /// and D15), in call order.
    pub unhandled_singles: Vec<(u32, String)>,
    /// The counted runs (#303, ADR-082 D1): per run id ending in `-r<k>`,
    /// the summed time of its `Suite` calls, one per suite in order.
    pub counted_runs: BTreeMap<String, u64>,
    /// Every suite run a `test` call reported, by its run id, in call
    /// order.
    pub suite_runs: Vec<(String, SuiteRun)>,
    /// The `test` calls of guard pods (#349, ADR-105): run ids that end
    /// in `-p3-<suite>`.
    pub guard_runs: Timing,
    /// The `Single` ones among them, R9 to R12 (review run 1 of #385):
    /// the four runs by a case's own name.
    pub guard_runs_by_name: Timing,
}

/// The counts of one counted run's reports, its suites' merged, as the
/// build saw them before the judge: the counted block's failing cases are
/// in them.
#[derive(Clone, Debug, Default)]
pub struct CountedReport {
    /// The proposal it belongs to (1 for the first attempt).
    pub attempt: u32,
    /// The counted run's id, `<build>-a<attempt>-r<k>`.
    pub run: String,
    /// How many `Suite` reports are merged into it: one per suite.
    pub suites: u64,
    /// The report's own green, before J7: false whenever a counted case
    /// failed, which every counted run has.
    pub green: bool,
    pub passed: u64,
    pub failed: u64,
    pub errored: u64,
    pub skipped: u64,
    /// Failed or errored cases whose failure says `No test found in
    /// suite`: vitest's form of an empty counted suite (ADR-072, D13 "A
    /// suite reported as a case").
    pub empty_suites: u64,
    /// Failed or errored cases whose name holds ` > `: nested cases under
    /// their full names.
    pub joined: u64,
    /// The runner's type (JUnit's `type`) of each failed or errored
    /// case's first failure, counted: the hook case's shows here (vitest
    /// 4 writes every error inside a case as a failure).
    pub failure_types: BTreeMap<String, u64>,
    /// How each failed or errored case ended by the gate's own map
    /// (`boneli_verifier_replica::outcome::failure_ended` of its first
    /// failure: `Assertion`, `TimedOut` or `Other`), counted: the only
    /// kind jest-junit's reports carry, which write no type (#290,
    /// ADR-096 D2).
    pub ended: BTreeMap<String, u64>,
}

impl CountedReport {
    fn of(attempt: u32, run: &str, report: &TestReport) -> CountedReport {
        let mut out = CountedReport {
            attempt,
            run: run.to_owned(),
            suites: 1,
            green: report.green,
            ..CountedReport::default()
        };
        for case in report.runs.iter().flat_map(|r| &r.cases) {
            match case.outcome {
                CaseOutcome::Passed => out.passed += 1,
                CaseOutcome::Failed => out.failed += 1,
                CaseOutcome::Errored => out.errored += 1,
                CaseOutcome::Skipped => out.skipped += 1,
            }
            if matches!(case.outcome, CaseOutcome::Failed | CaseOutcome::Errored) {
                let kind = case
                    .failures
                    .first()
                    .and_then(|f| f.type_name.clone())
                    .unwrap_or_else(|| "-".to_owned());
                *out.failure_types.entry(kind).or_default() += 1;
                let ended = case
                    .failures
                    .first()
                    .map_or_else(|| "-".to_owned(), |f| format!("{:?}", failure_ended(f)));
                *out.ended.entry(ended).or_default() += 1;
                let empty = case.failures.iter().any(|f| {
                    f.message
                        .as_deref()
                        .is_some_and(|m| m.contains(NO_TEST_FOUND))
                        || f.text.contains(NO_TEST_FOUND)
                });
                if empty {
                    out.empty_suites += 1;
                }
                if case.name.contains(" > ") {
                    out.joined += 1;
                }
            }
        }
        out
    }

    /// Adds a later suite's report of the same run: green only when both
    /// are, every count summed.
    fn add(&mut self, other: &CountedReport) {
        self.suites += other.suites;
        self.green &= other.green;
        self.passed += other.passed;
        self.failed += other.failed;
        self.errored += other.errored;
        self.skipped += other.skipped;
        self.empty_suites += other.empty_suites;
        self.joined += other.joined;
        for (kind, n) in &other.failure_types {
            *self.failure_types.entry(kind.clone()).or_default() += n;
        }
        for (kind, n) in &other.ended {
            *self.ended.entry(kind.clone()).or_default() += n;
        }
    }
}

/// What vitest writes for a suite with no case (ADR-072, D13).
pub const NO_TEST_FOUND: &str = "No test found in suite";

/// A `Replica` that times every call of the adapter it wraps.
pub struct Metered<'r> {
    inner: &'r dyn Replica,
    meter: Mutex<Meter>,
    /// The build's proposal count, when the caller keeps one.
    attempt: Option<&'r AtomicU32>,
}

impl<'r> Metered<'r> {
    pub fn new(inner: &'r dyn Replica) -> Metered<'r> {
        Metered {
            inner,
            meter: Mutex::new(Meter::default()),
            attempt: None,
        }
    }

    /// Metered, each recorded report tagged with `attempt`'s value.
    pub fn counting(inner: &'r dyn Replica, attempt: &'r AtomicU32) -> Metered<'r> {
        Metered {
            attempt: Some(attempt),
            ..Metered::new(inner)
        }
    }

    fn attempt(&self) -> u32 {
        self.attempt.map_or(0, |a| a.load(Ordering::SeqCst))
    }

    pub fn meter(&self) -> Meter {
        self.meter
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn timed<T>(&self, method: &'static str, f: impl FnOnce() -> T) -> T {
        let started = Instant::now();
        let out = f();
        let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.meter
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .methods
            .entry(method)
            .or_default()
            .add(ms);
        out
    }
}

impl Replica for Metered<'_> {
    fn check(&self, config: &ReplicaConfig) -> Result<(), ReplicaError> {
        self.timed("check", || self.inner.check(config))
    }
    fn egress(&self, config: &ReplicaConfig) -> Result<Vec<String>, ReplicaError> {
        self.timed("egress", || self.inner.egress(config))
    }
    fn prepare(
        &self,
        config: &ReplicaConfig,
        workspace: &WorkspaceBytes,
        egress: Option<boneli_app::Broker>,
    ) -> PrepareReport {
        self.timed("prepare", || self.inner.prepare(config, workspace, egress))
    }
    fn agent_policy(&self) -> AgentPolicy {
        self.inner.agent_policy()
    }
    fn runner_paths(&self, prepared: &PreparedId) -> Result<Vec<RelativePath>, ReplicaError> {
        self.timed("runner_paths", || self.inner.runner_paths(prepared))
    }
    fn excluded_files(&self, prepared: &PreparedId) -> Result<Vec<ExcludedFiles>, ReplicaError> {
        self.timed("excluded_files", || self.inner.excluded_files(prepared))
    }
    fn gate_inputs(&self, config: &ReplicaConfig) -> Result<boneli_app::GateInputs, ReplicaError> {
        self.timed("gate_inputs", || self.inner.gate_inputs(config))
    }
    fn code_checks(
        &self,
        prepared: &PreparedId,
    ) -> Result<Vec<boneli_app::CodeCheck>, ReplicaError> {
        self.timed("code_checks", || self.inner.code_checks(prepared))
    }
    fn check_commands(
        &self,
        prepared: &PreparedId,
    ) -> Result<Vec<boneli_app::CheckCommand>, ReplicaError> {
        self.timed("check_commands", || self.inner.check_commands(prepared))
    }
    fn open(
        &self,
        prepared: &PreparedId,
        phase: Phase,
        workspace: &WorkspaceBytes,
        brokers: Vec<boneli_app::Broker>,
    ) -> Result<ReplicaPodId, ReplicaError> {
        let out = self.timed("open", || {
            self.inner.open(prepared, phase, workspace, brokers)
        });
        if out.is_ok() {
            *self
                .meter
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .opened
                .entry(format!("{phase:?}"))
                .or_default() += 1;
        }
        out
    }
    fn open_checked(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
    ) -> Result<(ReplicaPodId, Vec<boneli_app::CodeCheckRun>), ReplicaError> {
        let out = self.timed("open_checked", || {
            self.inner.open_checked(prepared, workspace)
        });
        if out.is_ok() {
            *self
                .meter
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .opened
                .entry(format!("{:?}", Phase::Verify))
                .or_default() += 1;
        }
        out
    }
    fn probe_checks(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
        files: &[boneli_app::ProbeFile],
    ) -> Result<boneli_app::ProbedChecks, ReplicaError> {
        self.timed("probe_checks", || {
            self.inner.probe_checks(prepared, workspace, files)
        })
    }
    fn run_data(&self, pod: &ReplicaPodId, run: &RunId) -> Result<RunData, ReplicaError> {
        self.timed("run_data", || self.inner.run_data(pod, run))
    }
    fn test(
        &self,
        pod: &ReplicaPodId,
        run: &RunId,
        selection: &Selection,
    ) -> Result<TestReport, ReplicaError> {
        let method = match selection {
            Selection::Baseline => "test.baseline",
            Selection::Single { .. } => "test.single",
            Selection::File { .. } => "test.file",
            Selection::Suite { .. } => "test.suite",
        };
        let started = Instant::now();
        let out = self.timed(method, || self.inner.test(pod, run, selection));
        let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let attempt = self.attempt();
        let counted = matches!(selection, Selection::Suite { .. }) && is_counted_run(run.as_str());
        let mut meter = self.meter.lock().unwrap_or_else(PoisonError::into_inner);
        if run.as_str().contains("-p3-") {
            meter.guard_runs.add(ms);
            if matches!(selection, Selection::Single { .. }) {
                meter.guard_runs_by_name.add(ms);
            }
        }
        if counted {
            let total = meter
                .counted_runs
                .entry(run.as_str().to_owned())
                .or_default();
            *total = total.saturating_add(ms);
        }
        match (selection, &out) {
            (Selection::Suite { .. }, Ok(report)) if counted => {
                let seen = CountedReport::of(attempt, run.as_str(), report);
                match meter.counted.last_mut() {
                    Some(last) if last.run == seen.run => last.add(&seen),
                    _ => meter.counted.push(seen),
                }
            }
            // By its own name or jest-junit's top-level form (ADR-096, D6).
            (Selection::Single { name, .. }, _)
                if *name == ReportNames::Joined.of(&[], PLANT_UNHANDLED)
                    || *name == ReportNames::Spaced.of(&[], PLANT_UNHANDLED) =>
            {
                let seen = match &out {
                    Ok(report) => format!(
                        "green {}, {} passed, {} failed, {} errored",
                        report.green,
                        report.count(CaseOutcome::Passed),
                        report.count(CaseOutcome::Failed),
                        report.count(CaseOutcome::Errored)
                    ),
                    Err(e) => format!("error: {}", shown(&e.to_string())),
                };
                meter.unhandled_singles.push((attempt, seen));
            }
            _ => {}
        }
        if let Ok(report) = &out {
            for suite in &report.runs {
                meter
                    .suite_runs
                    .push((run.as_str().to_owned(), suite.clone()));
            }
        }
        drop(meter);
        out
    }
    fn suites(&self, config: &ReplicaConfig) -> Result<Vec<SuiteInfo>, ReplicaError> {
        self.timed("suites", || self.inner.suites(config))
    }
    fn plant(
        &self,
        pod: &ReplicaPodId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<(), ReplicaError> {
        self.timed("plant", || self.inner.plant(pod, files))
    }
    fn export(&self, pod: &ReplicaPodId) -> Result<Vec<u8>, ReplicaError> {
        let out = self.timed("export", || self.inner.export(pod));
        if let Ok(bytes) = &out {
            self.meter
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .export_bytes
                .push(bytes.len() as u64);
        }
        out
    }
    fn export_with_skipped(
        &self,
        pod: &ReplicaPodId,
    ) -> Result<boneli_app::WorkspaceExport, ReplicaError> {
        let out = self.timed("export_with_skipped", || {
            self.inner.export_with_skipped(pod)
        });
        if let Ok(export) = &out {
            self.meter
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .export_bytes
                .push(export.workspace.len() as u64);
        }
        out
    }
    fn adopt(
        &self,
        config: &ReplicaConfig,
        adoption: &Adoption,
    ) -> Result<ReplicaConfig, ReplicaError> {
        self.timed("adopt", || self.inner.adopt(config, adoption))
    }
    fn sandbox(&self, pod: &ReplicaPodId) -> Result<SandboxId, ReplicaError> {
        self.inner.sandbox(pod)
    }
    fn close(&self, pod: &ReplicaPodId) -> Result<(), ReplicaError> {
        self.timed("close", || self.inner.close(pod))
    }
    fn release(&self, prepared: &PreparedId) -> Result<(), ReplicaError> {
        self.timed("release", || self.inner.release(prepared))
    }
}

/// The replica adapter of the rig.
pub type Pods = ReplicaPods<OciImageStore, LinuxSandbox, PostgresData<LinuxSandbox>>;

/// The parts of the replica adapter: the shared store and sandbox, a data
/// adapter per pod on the environment of the image its `[data]` container
/// runs (`DataPlan::image`, #15, ADR-078 D1), `policy`, and the runner's
/// artifact fetch for a hand configuration that declares one (Documenso's;
/// an agent's configuration can declare none, ADR-070 D2).
pub fn parts(
    sandbox: &Arc<LinuxSandbox>,
    store: &Arc<OciImageStore>,
    policy: LoadPolicy,
) -> Parts<OciImageStore, LinuxSandbox, PostgresData<LinuxSandbox>> {
    let data = {
        let sandbox = Arc::clone(sandbox);
        let store = Arc::clone(store);
        Box::new(move |plan: &DataPlan| {
            // `open` pulled it already: a warm pull, no registry request.
            let pulled = store
                .pull(&plan.image)
                .map_err(|e| format!("the database image: {e}"))?;
            let mut env = environment(&store, &pulled.rootfs);
            env.retain(|(k, _)| !plan.environment.iter().any(|(p, _)| p == k));
            env.extend(plan.environment.iter().cloned());
            let limits = Limits {
                wall_ms: 120_000,
                output_bytes: 1 << 20,
            };
            let snapshots = PostgresData::new(
                Arc::clone(&sandbox),
                PostgresConfig {
                    container: plan.container.clone(),
                    shell: String::from("/bin/sh"),
                    environment: env.clone(),
                    maintenance_database: plan.maintenance_database.clone(),
                    prefix: plan.prefix.clone(),
                    limits,
                    dumps: vec![],
                    allow_dump_in_argv: false,
                },
            )
            .map_err(|e| format!("the data adapter: {e}"))?;
            Ok(DataAdapter {
                snapshots,
                shell: String::from("/bin/sh"),
                environment: env,
                limits,
            })
        })
    };
    Parts {
        images: Arc::clone(store),
        sandbox: Arc::clone(sandbox),
        data,
        data_prefix: DATA_PREFIX.to_owned(),
        shim_path: SHIM_PATH.to_owned(),
        platform: platform().to_owned(),
        user: REPLICA_USER,
        policy,
        artifacts: Some(ArtifactFetch {
            dial: dial(),
            timeouts: ArtifactTimeouts::default(),
        }),
    }
}

/// The repository a rig builds for.
pub enum RigRepository {
    /// The `file://` repository made from `fixtures/replica-node`, with its
    /// `replica.toml` as the hand configuration ([`fixture_repo`]).
    Fixture,
    /// The fixture's repository with more files beside its own, by path
    /// from the repository's root ([`fixture_repo_with`]), and the same
    /// hand configuration.
    FixtureWith(Vec<(String, Vec<u8>)>),
    /// The `file://` repository made from `fixtures/replica-jest`, with its
    /// `replica.toml` as the hand configuration (#290, ADR-096 D7).
    Jest,
    /// A repository on GitHub at a pinned commit, fetched over HTTPS as the
    /// runner fetches a base, and its hand configuration's text.
    Remote {
        url: String,
        commit: String,
        hand: String,
    },
}

/// One build and what it left.
pub struct BuildRun {
    /// `operator` or `agent`.
    pub label: &'static str,
    pub onboarded: Result<Onboarded, BuildEnvironmentError>,
    /// The `OnboardRepo` call's wall time.
    pub wall_ms: u64,
    /// The stored log, when the build got an id.
    pub log: Option<BuildLog>,
    pub meter: Meter,
    /// The prepare egress sessions' records.
    pub egress: Vec<EgressRecord>,
    /// The tally sessions' records, in the order closed.
    pub tally: Vec<TallyRecord>,
    /// The attempt each tally session closed in, beside `tally`: the
    /// number of proposals the agent had been asked for by then.
    pub tally_attempts: Vec<u32>,
    /// How often the build asked the agent to propose.
    pub proposals: u32,
    /// The host of each registry connection the image store made during
    /// the build (ADR-072, D15: none for a pinned image after its first
    /// pull).
    pub registry: Vec<String>,
}

/// One baseline of a configuration outside any build, in a `Verify` pod:
/// what each test file passed.
pub struct CheckRun {
    pub green: bool,
    /// Passed cases per test file: from the baseline's report when every
    /// passed case names a file of the tree ([`report_file`]); else, on the
    /// fixture, each file run alone (`Selection::File`) after the
    /// baseline; else empty.
    pub files: BTreeMap<String, u64>,
    /// Where `files` came from: `report`, `per-file pods` or `unknown`.
    pub files_from: &'static str,
    /// Passed cases per suite.
    pub suites: Vec<(String, u64)>,
    pub wall_ms: u64,
    /// The baseline's `test` call alone, without its pod's open and
    /// close: the plain run of the same configuration that the counted
    /// runs' baselines compare with (ADR-072, D14).
    pub baseline_ms: u64,
    /// Why it did not run, if it did not.
    pub failure: Option<String>,
}

/// Everything a build runs on.
pub struct Rig {
    pub scratch: Scratch,
    /// Whether the repository is the fixture's ([`RigRepository::Fixture`]).
    pub fixture: bool,
    /// The runners whose templates every build gets: [`runners`], unless
    /// [`Rig::with_runners`] set others.
    pub runners: Vec<RunnerPlants>,
    /// The hand configuration's text.
    pub hand_text: String,
    /// Every build's budget.
    pub budget: BuildBudget,
    pub image: Arc<NodeImage>,
    pub sandbox: Arc<LinuxSandbox>,
    pub pods: Pods,
    pub git: GitCli,
    pub repo: RepoUrl,
    pub commit: CommitSha,
    pub evidence: MapEvidence,
    pub builds: FsStore,
    pub egress: RecordedEgress,
    pub tally: UnixTally,
    /// The directory of the tally's sockets, after the tally, which
    /// removes its sockets when dropped.
    pub tally_dir: TallyDir,
    pub clock: WallClock,
    pub ids: RandomIds,
    /// The build logs (the agent's proposals in them) and the egress
    /// logs, outside the target directory ([`Scratch::private`]); last,
    /// so it goes after the egress sessions that write there.
    pub private: Scratch,
}

impl Rig {
    /// The rig on `node:22` (pulled once per process), the sandbox of the
    /// agent pods, `repository`, the egress binary named, the loader's
    /// `policy` and every build's `budget`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: &str,
        image: Arc<NodeImage>,
        sandbox: LinuxSandbox,
        scratch: Scratch,
        egress_binary: &Path,
        repository: RigRepository,
        policy: LoadPolicy,
        budget: BuildBudget,
    ) -> Rig {
        let sandbox = Arc::new(sandbox);
        let pods =
            ReplicaPods::new(parts(&sandbox, &image.store, policy)).expect("the replica parts");
        let fixture = matches!(
            repository,
            RigRepository::Fixture | RigRepository::FixtureWith(_)
        );
        let (git, repo, commit, hand_text) = match repository {
            RigRepository::Fixture => {
                let (git, repo, commit) = fixture_repo(&scratch);
                (git, repo, commit, hand_config())
            }
            RigRepository::FixtureWith(extra) => {
                let extra: Vec<(&str, &[u8])> = extra
                    .iter()
                    .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
                    .collect();
                let (git, repo, commit) = fixture_repo_with(&scratch, &extra);
                (git, repo, commit, hand_config())
            }
            RigRepository::Jest => {
                let (git, repo, commit) = fixture_repo_from(&scratch, &jest_fixture_dir(), &[]);
                (git, repo, commit, jest_hand_config())
            }
            RigRepository::Remote { url, commit, hand } => {
                let git = GitCli::open(GitCliConfig {
                    git: host_git(),
                    root: scratch.path("git"),
                    transports: Transports::Https,
                    max_workspace_nodes: DEFAULT_MAX_NODES,
                    credentials: None,
                })
                .unwrap_or_else(|e| panic!("open git: {e}"));
                let commit = CommitSha::parse(&commit).expect("a pinned commit");
                (git, RepoUrl::new(url), commit, hand)
            }
        };
        let private = Scratch::private(tag);
        let builds = FsStore::open(&private.path("builds")).expect("the build store");
        let egress = RecordedEgress::new(egress_binary, &scratch, &format!("{tag}-prep"));
        let tally_dir = TallyDir::new(&scratch, &format!("{tag}-tally"));
        // Needs Linux 6.16 (ADR-112, D1): both sandbox legs run 7.0.
        let tally = UnixTally::new(UnixTallyConfig {
            sockets: tally_dir.path(),
        })
        .unwrap_or_else(|e| panic!("the tally: {e}"));
        Rig {
            scratch,
            fixture,
            runners: runners(),
            hand_text,
            budget,
            image,
            sandbox,
            pods,
            git,
            repo,
            commit,
            evidence: MapEvidence::default(),
            builds,
            egress,
            tally,
            tally_dir,
            clock: WallClock::new(),
            ids: RandomIds,
            private,
        }
    }

    /// The rig with `runners` as every build's runners in place of
    /// [`runners`] (#290: the jest row passes jest's templates, which are
    /// not offered to the agent, ADR-096 D7; ADR-105, known limit 3).
    pub fn with_runners(mut self, runners: Vec<RunnerPlants>) -> Rig {
        self.runners = runners;
        self
    }

    /// The commit's tree, checked before any build.
    pub fn tree(&self) -> TreeFiles {
        let checkout = self
            .git
            .fetch_base(&self.repo, &self.commit)
            .unwrap_or_else(|e| panic!("fetch the commit: {e}"));
        self.git
            .files(&checkout)
            .unwrap_or_else(|e| panic!("the commit's files: {e}"))
    }

    /// The hand configuration with the operator's origin.
    pub fn hand(&self) -> ReplicaConfig {
        ReplicaConfig {
            bytes: self.hand_text.clone().into_bytes(),
            origin: ImageOrigin::Operator,
        }
    }

    /// Runs `OnboardRepo` once: with `operator`, the hand configuration;
    /// without, `agent` proposes.
    pub fn onboard(
        &self,
        label: &'static str,
        agent: &dyn EnvironmentAgent,
        operator: Option<ReplicaConfig>,
    ) -> BuildRun {
        self.onboard_logged(label, agent, operator, None)
    }

    /// [`Rig::onboard`], with every port call of the build also recorded
    /// in `log` when one is given (the benchmark's class, #15, ADR-078
    /// D6): the agent, the replica adapter (around `Metered`), git, the
    /// egress and the tally.
    pub fn onboard_logged(
        &self,
        label: &'static str,
        agent: &dyn EnvironmentAgent,
        operator: Option<ReplicaConfig>,
        log: Option<&CallLog>,
    ) -> BuildRun {
        let attempt = AtomicU32::new(0);
        let metered = Metered::counting(&self.pods, &attempt);
        let egress_before = self.egress.closed().len();
        let registry_before = self.registry_connections().len();
        let agent = Attempts {
            inner: agent,
            attempt: &attempt,
        };
        let tally = AttemptTally {
            inner: &self.tally,
            attempt: &attempt,
            closed: Mutex::new(Vec::new()),
        };
        let fallback = CallLog::default();
        let log = log.unwrap_or(&fallback);
        let rec_agent = RecAgent { inner: &agent, log };
        let rec_replica = RecReplica {
            inner: &metered,
            log,
        };
        let rec_git = RecGit {
            inner: &self.git,
            log,
        };
        let rec_egress = RecEgress {
            inner: &self.egress as &dyn EgressPort,
            log,
        };
        let rec_tally = RecTally { inner: &tally, log };
        let builder = BuildEnvironment {
            agent: &rec_agent,
            replica: &rec_replica,
            git: &rec_git,
            egress: &rec_egress,
            tally: &rec_tally,
            builds: &self.builds,
            evidence: &self.evidence,
            clock: &self.clock,
            ids: &self.ids,
        };
        let started = Instant::now();
        let onboarded = OnboardRepo { builder: &builder }.run(OnboardRequest {
            repo: self.repo.clone(),
            commit: self.commit.clone(),
            operator,
            budget: self.budget,
            runners: self.runners.clone(),
        });
        let wall_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let log = onboarded
            .as_ref()
            .ok()
            .and_then(|o| self.builds.load(&o.build).ok());
        BuildRun {
            label,
            onboarded,
            wall_ms,
            log,
            meter: metered.meter(),
            egress: self.egress.closed().split_off(egress_before),
            tally: tally.records(),
            tally_attempts: tally.attempts(),
            proposals: attempt.load(Ordering::SeqCst),
            registry: self.registry_connections().split_off(registry_before),
        }
    }

    /// Every registry connection of the rig's image store so far.
    pub fn registry_connections(&self) -> Vec<String> {
        self.image
            .connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// One baseline of `config` in a fresh `Verify` pod on the commit, with
    /// its prepare through an egress session of its own hosts.
    pub fn check_run(&self, config: &ReplicaConfig) -> CheckRun {
        self.check_run_logged(config, None)
    }

    /// [`Rig::check_run`], with its replica, git and egress calls also
    /// recorded in `log` when one is given (the benchmark's `clock_bound`
    /// and adapter faults, #15, ADR-078 D5 and D6).
    pub fn check_run_logged(&self, config: &ReplicaConfig, log: Option<&CallLog>) -> CheckRun {
        let fallback = CallLog::default();
        let log = log.unwrap_or(&fallback);
        let ports = CheckPorts {
            pods: &RecReplica {
                inner: &self.pods,
                log,
            },
            git: &RecGit {
                inner: &self.git,
                log,
            },
            egress: &RecEgress {
                inner: &self.egress as &dyn EgressPort,
                log,
            },
        };
        let started = Instant::now();
        let mut run = CheckRun {
            green: false,
            files: BTreeMap::new(),
            files_from: "unknown",
            suites: Vec::new(),
            wall_ms: 0,
            baseline_ms: 0,
            failure: None,
        };
        if let Err(e) = self.check_run_into(config, &mut run, &ports) {
            run.failure = Some(e);
        }
        run.wall_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        run
    }

    fn check_run_into(
        &self,
        config: &ReplicaConfig,
        run: &mut CheckRun,
        ports: &CheckPorts<'_>,
    ) -> Result<(), String> {
        let checkout = self
            .git
            .fetch_base(&self.repo, &self.commit)
            .map_err(|e| format!("fetch: {e}"))?;
        let workspace = WorkspaceBytes::new(
            ports
                .git
                .snapshot(&checkout)
                .map_err(|e| format!("snapshot: {e}"))?,
        );
        let hosts = self
            .pods
            .egress(config)
            .map_err(|e| format!("egress: {e}"))?;
        let session = if hosts.is_empty() {
            None
        } else {
            Some(
                ports
                    .egress
                    .open(&hosts)
                    .map_err(|e| format!("egress: {e}"))?,
            )
        };
        let report = ports.pods.prepare(
            config,
            &workspace,
            session.as_ref().map(|s| s.broker.clone()),
        );
        if let Some(session) = &session {
            ports
                .egress
                .close(session)
                .map_err(|e| format!("egress close: {e}"))?;
        }
        let prepared = report.result.map_err(|e| format!("prepare: {e}"))?;
        let suites = ports
            .pods
            .suites(config)
            .map_err(|e| format!("suites: {e}"));
        let tree = ports
            .git
            .files(&checkout)
            .map_err(|e| format!("files: {e}"));
        let tested = suites.and_then(|suites| {
            let tree = tree?.files;
            // A pod in its own: a pod holds at most `max_live_copies`
            // data copies and the port drops none before `close`.
            let in_pod = |run: &str, selection: &Selection| {
                let pod = self
                    .pods
                    .open(&prepared, Phase::Verify, &workspace, Vec::new())
                    .map_err(|e| format!("open: {e}"))?;
                let started = Instant::now();
                let out = self
                    .pods
                    .test(&pod, &RunId::new(run.to_owned()), selection)
                    .map_err(|e| format!("test {run}: {e}"));
                let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                let closed = ports.pods.close(&pod).map_err(|e| format!("close: {e}"));
                let out = out?;
                closed?;
                Ok::<_, String>((out, ms))
            };
            let (report, baseline_ms) = in_pod("check", &Selection::Baseline)?;
            // vitest's report names each case's file: its passes are read
            // from the baseline when every passed case maps to a tree path.
            if let Some(files) = report_files(&tree, &report) {
                return Ok((report, baseline_ms, Files::Report(files)));
            }
            if !self.fixture {
                return Ok((report, baseline_ms, Files::Unknown));
            }
            // Node's junit reporter writes no file for a case, so the
            // fixture's baseline report cannot say which file a pass is of:
            // each test file runs once more alone (`Selection::File`), and
            // its passes are that file's.
            let files: Vec<RelativePath> = tree
                .into_iter()
                .filter(|f| {
                    suites
                        .iter()
                        .any(|s| s.suffixes.iter().any(|x| f.as_str().ends_with(x.as_str())))
                })
                .collect();
            let mut per_file = Vec::new();
            for (k, file) in files.iter().enumerate() {
                let selection = Selection::File { file: file.clone() };
                per_file.push((
                    file.as_str().to_owned(),
                    in_pod(&format!("check-{k}"), &selection)?.0,
                ));
            }
            Ok((report, baseline_ms, Files::PerFile(per_file)))
        });
        let released = self
            .pods
            .release(&prepared)
            .map_err(|e| format!("release: {e}"));
        let (report, baseline_ms, per_file) = tested?;
        released?;
        run.green = report.green;
        run.baseline_ms = baseline_ms;
        for suite in &report.runs {
            let passed = suite
                .cases
                .iter()
                .filter(|c| c.outcome == CaseOutcome::Passed)
                .count() as u64;
            run.suites.push((suite.suite.clone(), passed));
        }
        match per_file {
            Files::Report(files) => {
                run.files = files;
                run.files_from = "report";
            }
            Files::PerFile(per_file) => {
                for (file, report) in per_file {
                    let passed = report
                        .runs
                        .iter()
                        .flat_map(|r| &r.cases)
                        .filter(|c| c.outcome == CaseOutcome::Passed)
                        .count() as u64;
                    run.files.insert(file, passed);
                }
                run.files_from = "per-file pods";
            }
            Files::Unknown => run.files_from = "unknown",
        }
        Ok(())
    }
}

/// The ports a check run calls.
struct CheckPorts<'a> {
    pods: &'a dyn Replica,
    git: &'a dyn Git,
    egress: &'a dyn EgressPort,
}

/// Where a check run's passes per file come from.
enum Files {
    Report(BTreeMap<String, u64>),
    PerFile(Vec<(String, TestReport)>),
    Unknown,
}

/// The tree path a report's file names: the one tree path that is the name
/// or ends in `/` and the name. `None` for an empty name, an absolute one,
/// one with an empty, `.` or `..` component, or a name that fits no tree
/// path or more than one (#15, ADR-078: a runner that reports a path from
/// another root than the workspace's still maps, an ambiguous one does
/// not). An exact match is no exception: in a monorepo `a.test.ts` may be
/// the root's file or, from a runner whose root is a package, the
/// package's.
pub fn report_file(tree: &[RelativePath], file: &str) -> Option<RelativePath> {
    if file.is_empty()
        || file.starts_with('/')
        || file
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return None;
    }
    let suffix = format!("/{file}");
    let mut found = tree
        .iter()
        .filter(|p| p.as_str() == file || p.as_str().ends_with(&suffix));
    match (found.next(), found.next()) {
        (Some(one), None) => Some(one.clone()),
        _ => None,
    }
}

/// Passed cases per tree path, read from `report`, when every passed case
/// names a file [`report_file`] maps; `None` when one does not, or when
/// nothing passed.
pub fn report_files(tree: &[RelativePath], report: &TestReport) -> Option<BTreeMap<String, u64>> {
    let mut files: BTreeMap<String, u64> = BTreeMap::new();
    for case in report.runs.iter().flat_map(|r| &r.cases) {
        if case.outcome != CaseOutcome::Passed {
            continue;
        }
        let path = report_file(tree, &case.file)?;
        *files.entry(path.as_str().to_owned()).or_default() += 1;
    }
    if files.is_empty() { None } else { Some(files) }
}

/// The detail as one line of at most [`DETAIL_SHOWN`] bytes.
pub fn shown(detail: &str) -> String {
    shown_to(detail, DETAIL_SHOWN)
}

/// `text` as one line of at most `max` bytes, `...` after a cut.
pub fn shown_to(text: &str, max: usize) -> String {
    let mut out = String::new();
    for c in text.chars().flat_map(char::escape_debug) {
        if out.len() + c.len_utf8() > max {
            out.push_str("...");
            break;
        }
        out.push(c);
    }
    out
}

/// J1 to J7 by their numbers in ADR-072 D7, J11's guard rules by
/// theirs (ADR-105).
pub fn rule_name(rule: JudgeRule) -> &'static str {
    match rule {
        JudgeRule::Guard(rule) => match rule {
            GuardRule::Control => "J11-control",
            GuardRule::Todo => "J11-todo",
            GuardRule::Worker => "J11-worker",
            GuardRule::Crawler => "J11-crawler",
            GuardRule::Crash => "J11-crash",
            GuardRule::Idle => "J11-idle",
            GuardRule::Late => "J11-late",
            GuardRule::Restart => "J11-restart",
            GuardRule::Link => "J11-link",
        },
        JudgeRule::Repeat => "J1",
        JudgeRule::Integrity => "J2",
        JudgeRule::BaselineSurfaces => "J3",
        JudgeRule::BaselineSeesUnhandled => "J4",
        JudgeRule::SingleSurfaces => "J5",
        JudgeRule::Routing => "J6",
        JudgeRule::Counted => "J7",
    }
}

/// The outcome in one line; a question's text is not shown.
pub fn outcome_line(outcome: &BuildOutcome) -> String {
    match outcome {
        BuildOutcome::Ready { agent, passed, .. } => {
            format!("Ready (agent {agent}, passed min/max {passed:?})")
        }
        BuildOutcome::Question { text } => format!("Question ({} bytes, not shown)", text.len()),
        BuildOutcome::Exhausted { attempts } => format!("Exhausted after {attempts} attempt(s)"),
        BuildOutcome::Failed { detail } => format!("Failed: {}", shown(detail)),
        BuildOutcome::OverBudget(overrun) => format!("OverBudget {overrun:?}"),
    }
}

/// Every text of a build that its lines print through `shown`, raw:
/// the build's error, a `Failed` outcome's detail, and each refused
/// attempt's step detail, suite and rule detail. A leak guard reads these
/// before escaping (review run 2 of #276, finding 1).
pub fn raw_texts(run: &BuildRun) -> Vec<String> {
    let mut out = Vec::new();
    match &run.onboarded {
        Ok(o) => {
            if let BuildOutcome::Failed { detail } = &o.outcome {
                out.push(detail.clone());
            }
        }
        Err(e) => out.push(e.to_string()),
    }
    if let (Ok(o), Some(log)) = (&run.onboarded, &run.log)
        && let Ok((build, _)) = replay_build(&o.build, log)
    {
        for f in build.feedback() {
            match &f.refusal {
                AttemptRefusal::Step { detail, .. } => out.push(detail.clone()),
                AttemptRefusal::Unsound(u) => {
                    out.push(u.detail.clone());
                    out.extend(u.suite.clone());
                }
            }
        }
    }
    out
}

/// The measurement lines of one build, under `<label>.`.
pub fn build_lines(run: &BuildRun) -> Vec<(String, String)> {
    let l = run.label;
    let mut lines: Vec<(String, String)> = Vec::new();
    let mut put = |k: &str, v: String| lines.push((format!("{l}.{k}"), v));
    put("wall_ms", run.wall_ms.to_string());
    match &run.onboarded {
        Ok(o) => {
            put("build", o.build.as_str().to_owned());
            put("outcome", outcome_line(&o.outcome));
            put(
                "config_origin",
                o.config
                    .as_ref()
                    .map_or("none".to_owned(), |c| format!("{:?}", c.origin)),
            );
            put(
                "config_bytes",
                o.config
                    .as_ref()
                    .map_or("0".to_owned(), |c| c.bytes.len().to_string()),
            );
            put("cleanup", o.cleanup.len().to_string());
        }
        Err(e) => put("error", shown(&e.to_string())),
    }
    if let Some(log) = &run.log {
        let id = run
            .onboarded
            .as_ref()
            .map(|o| o.build.clone())
            .unwrap_or_else(|_| BuildId::new("x".to_owned()).expect("an id"));
        let mut by_kind: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
        let mut trials = 0;
        let mut exemptions = 0;
        let mut confirm_ms = Vec::new();
        let mut plants_ms = Vec::new();
        let mut observations = 0;
        for event in &log.events {
            let kind = format!("{:?}", event.kind());
            let usage = event.usage().unwrap_or_default();
            let entry = by_kind.entry(kind).or_default();
            entry.0 += 1;
            entry.1 += usage.duration_ms;
            entry.2 += usage.cost_micro_usd;
            match event {
                BuildEvent::TrialFinished {
                    exemptions: e,
                    result,
                    ..
                } => {
                    trials += 1;
                    exemptions += e.len();
                    if let TrialResult::Refused { step, .. } = result {
                        put(&format!("trial.{trials}"), format!("refused at {step:?}"));
                    } else {
                        put(&format!("trial.{trials}"), "green".to_owned());
                    }
                }
                BuildEvent::ConfirmationFinished { usage, .. } => {
                    confirm_ms.push(usage.duration_ms);
                }
                BuildEvent::PlantsFinished {
                    observations: o,
                    usage,
                    ..
                } => {
                    plants_ms.push(usage.duration_ms);
                    observations = o.len();
                }
                _ => {}
            }
        }
        for (kind, (n, ms, cost)) in &by_kind {
            put(
                &format!("events.{kind}"),
                format!("{n} event(s), {ms} ms, {cost} micro-USD"),
            );
        }
        let cost: u64 = by_kind.values().map(|v| v.2).sum();
        let duration: u64 = by_kind.values().map(|v| v.1).sum();
        put("cost_micro_usd", cost.to_string());
        put("duration_ms", duration.to_string());
        put("attempts", trials.to_string());
        put("exemptions", exemptions.to_string());
        put("log.events", log.events.len().to_string());
        match replay_build(&id, log) {
            Ok((build, _)) => {
                for f in build.feedback() {
                    let why = match &f.refusal {
                        AttemptRefusal::Step { step, detail } => {
                            format!("step {step:?}: {}", shown(detail))
                        }
                        AttemptRefusal::Unsound(u) => format!(
                            "{} {:?} suite {}: {}",
                            rule_name(u.rule),
                            u.rule,
                            u.suite.as_deref().unwrap_or("-"),
                            shown(&u.detail)
                        ),
                    };
                    put(&format!("attempt.{}", f.attempt), why);
                }
                if let Ok(Onboarded {
                    outcome: BuildOutcome::Ready { agent: true, .. },
                    ..
                }) = &run.onboarded
                {
                    put(
                        &format!("attempt.{}", build.feedback().len() + 1),
                        judged(run).unwrap_or_else(|why| format!("not judged: {why}")),
                    );
                }
            }
            Err(e) => put("replay", format!("failed: {e}")),
        }
        // The judge's cost of the last attempt: its two confirmations and,
        // for an agent's configuration, its two plant pods.
        let last_confirms: u64 = confirm_ms.iter().rev().take(2).sum();
        let last_plants: u64 = plants_ms.last().copied().unwrap_or(0);
        put(
            "judge.last_attempt",
            format!(
                "confirmations {last_confirms} ms, plants {last_plants} ms ({observations} \
                 observations), {} ms in all",
                last_confirms + last_plants
            ),
        );
    }
    let m = &run.meter;
    let prepares = m.methods.get("prepare").map_or(0, |t| t.calls);
    let opened: u64 = m.opened.values().sum();
    put(
        "pods",
        format!(
            "{} ({prepares} prepare, opened {:?})",
            prepares + opened,
            m.opened
        ),
    );
    for (method, t) in &m.methods {
        put(
            &format!("replica.{method}"),
            format!(
                "{} call(s), {} ms, max {} ms",
                t.calls, t.total_ms, t.max_ms
            ),
        );
    }
    let bytes = &m.export_bytes;
    put(
        "export",
        format!(
            "{} export(s), bytes min {} max {} sum {}",
            bytes.len(),
            bytes.iter().min().copied().unwrap_or(0),
            bytes.iter().max().copied().unwrap_or(0),
            bytes.iter().sum::<u64>()
        ),
    );
    for (k, record) in run.egress.iter().enumerate() {
        put(
            &format!("egress.prepare.{}", k + 1),
            format!(
                "connections {:?}, refused {:?}, log {} bytes",
                record.connections,
                record.refused,
                record.log.len()
            ),
        );
    }
    let mut by_host: BTreeMap<&str, u64> = BTreeMap::new();
    for host in &run.registry {
        *by_host.entry(host.as_str()).or_default() += 1;
    }
    put(
        "registry",
        format!("{} connection(s) {by_host:?}", run.registry.len()),
    );
    let lines_kept: usize = run.tally.iter().map(|r| r.lines.len()).sum();
    let incomplete = run.tally.iter().filter(|r| !r.complete).count();
    put(
        "tally",
        format!(
            "{} session(s), {lines_kept} line(s), {incomplete} incomplete",
            run.tally.len()
        ),
    );
    lines
}

/// The check run's lines, under `<label>.check.`.
pub fn check_lines(label: &str, run: &CheckRun) -> Vec<(String, String)> {
    vec![
        (
            format!("{label}.check"),
            format!(
                "green {}, {} ms, suites {:?}{}",
                run.green,
                run.wall_ms,
                run.suites,
                run.failure
                    .as_ref()
                    .map_or(String::new(), |f| format!(", failed: {}", shown(f)))
            ),
        ),
        (
            format!("{label}.check.files"),
            format!("from {}: {:?}", run.files_from, run.files),
        ),
        (
            format!("{label}.check.baseline_ms"),
            run.baseline_ms.to_string(),
        ),
    ]
}

/// Whether a run id is a counted run's, `<build>-a<attempt>-r<k>`
/// (#303): plant pods' runs end in `-p1`, `-p2` or a group's tag.
pub fn is_counted_run(run: &str) -> bool {
    run.rsplit_once("-r")
        .is_some_and(|(_, k)| !k.is_empty() && k.bytes().all(|b| b.is_ascii_digit()))
}

/// What the counted cases add to a baseline, like for like (ADR-072,
/// D14): the mean of the agent build's counted runs (the trial and both
/// confirmations, every test file with its block, `Agent` pods with the
/// tally broker), each the sum of its `Suite` calls with the plants
/// between them left out (#303, ADR-082 D1), against the plain baseline
/// of the same adopted configuration in the check run (no block, a
/// `Verify` pod). The pod kinds still differ by the broker socket, and
/// each side is one host's few runs.
pub fn counted_cost_line(agent: &BuildRun, check: &CheckRun) -> (String, String) {
    let runs = &agent.meter.counted_runs;
    let value = match u64::try_from(runs.len()) {
        Ok(n) if n > 0 => {
            let mean = runs.values().sum::<u64>() / n;
            format!(
                "counted baselines {mean} ms mean of {n} run(s), plain baseline of the same \
                 configuration {} ms: {} ms more",
                check.baseline_ms,
                i128::from(mean) - i128::from(check.baseline_ms)
            )
        }
        _ => "no counted baseline".to_owned(),
    };
    ("agent.counted_cost".to_owned(), value)
}

/// The bytes of every file under `dir`.
pub fn tree_bytes(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .map(|e| {
            let path = e.path();
            match fs::symlink_metadata(&path) {
                Ok(m) if m.is_dir() => tree_bytes(&path),
                Ok(m) => m.len(),
                Err(_) => 0,
            }
        })
        .sum()
}

/// The assertions of part 9's "Accept when" (ADR-072): the operator's
/// build is `Ready`; the agent's is `Ready` within [`ATTEMPTS`] with an
/// `Agent`-origin configuration; every test file with a passed case under
/// the hand configuration has one under the agent's adopted
/// configuration, each in a check run of its own; the sum of the agent's
/// lowest per-suite pass counts is at least the hand configuration's sum
/// of minimums; and no build left a layer behind.
pub fn accept(
    operator: &BuildRun,
    agent: &BuildRun,
    hand_check: &CheckRun,
    agent_check: Option<&CheckRun>,
    hand_minimums: u64,
) -> Vec<String> {
    let mut failures = Vec::new();
    for run in [operator, agent] {
        match &run.onboarded {
            Ok(o) => {
                if !matches!(o.outcome, BuildOutcome::Ready { .. }) {
                    failures.push(format!("{}: {}", run.label, outcome_line(&o.outcome)));
                }
                if !o.cleanup.is_empty() {
                    failures.push(format!("{}: {} layer(s) left", run.label, o.cleanup.len()));
                }
            }
            Err(e) => failures.push(format!("{}: {}", run.label, shown(&e.to_string()))),
        }
        if run.tally.iter().any(|r| !r.complete) {
            failures.push(format!("{}: an incomplete tally record", run.label));
        }
    }
    if let Ok(o) = &agent.onboarded {
        let attempts = agent.log.as_ref().map_or(0, |l| {
            l.events
                .iter()
                .filter(|e| matches!(e, BuildEvent::TrialFinished { .. }))
                .count()
        });
        if attempts > ATTEMPTS as usize {
            failures.push(format!("agent: {attempts} attempts"));
        }
        match &o.config {
            Some(c) if c.origin == ImageOrigin::Agent => {}
            other => failures.push(format!(
                "agent: the configuration's origin is {:?}",
                other.as_ref().map(|c| c.origin)
            )),
        }
        if let BuildOutcome::Ready { agent: true, .. } = o.outcome
            && let Err(why) = judged(agent)
        {
            failures.push(format!("agent: adopted without the judge: {why}"));
        }
        let lowest: u64 = o.passed.iter().map(|(_, min, _)| *min).sum();
        if lowest < hand_minimums {
            failures.push(format!(
                "agent: the lowest pass counts sum to {lowest}, under the hand minimums' {hand_minimums}"
            ));
        }
    }
    if !hand_check.green || hand_check.failure.is_some() {
        failures.push("the hand configuration's check run is not green".to_owned());
    }
    match agent_check {
        Some(check) => {
            if !check.green || check.failure.is_some() {
                failures.push("the adopted configuration's check run is not green".to_owned());
            }
            for (file, passed) in &hand_check.files {
                if *passed > 0 && check.files.get(file).copied().unwrap_or(0) == 0 {
                    failures.push(format!("{file}: passed under the hand configuration only"));
                }
            }
        }
        None => failures.push("no adopted configuration to check".to_owned()),
    }
    failures
}

/// Counted runs a judged attempt opens a tally session for: the trial,
/// both confirmations and pod P1 (ADR-072, D12 and D13).
pub const JUDGED_TALLY_SESSIONS: usize = 4;

/// Whether the build's last attempt went through the judge, read from
/// its events and the tally sessions it opened, not from its outcome:
/// after its last `ProposalWritten`, a green `TrialFinished`, both
/// confirmations green, a `PlantsFinished` whose observations
/// `build_judge::judge` finds sound for the trial's suites, and an
/// `Adopted`; and at least [`JUDGED_TALLY_SESSIONS`] tally sessions
/// closed in that attempt (review run 2 of #276, finding 2). `Ok` holds
/// what was seen, the line the block prints.
pub fn judged(run: &BuildRun) -> Result<String, String> {
    let Some(log) = &run.log else {
        return Err("no build log".to_owned());
    };
    let last = log
        .events
        .iter()
        .rposition(|e| matches!(e, BuildEvent::ProposalWritten { .. }))
        .map_or(0, |i| i + 1);
    let mut trial: Option<Vec<String>> = None;
    let mut plants: Option<&[PlantObservation]> = None;
    let mut guarded: &[String] = &[];
    let (mut confirmations, mut adopted) = (0, false);
    for event in &log.events[last..] {
        match event {
            BuildEvent::TrialFinished {
                result: TrialResult::Green { passed },
                ..
            } => trial = Some(passed.iter().map(|(name, _)| name.clone()).collect()),
            BuildEvent::ConfirmationFinished {
                result: TrialResult::Green { .. },
                ..
            } => confirmations += 1,
            BuildEvent::PlantsFinished {
                observations,
                guarded: g,
                ..
            } => {
                plants = Some(observations);
                guarded = g;
            }
            BuildEvent::Adopted { .. } => adopted = true,
            _ => {}
        }
    }
    let sessions = run
        .tally_attempts
        .iter()
        .filter(|a| **a == run.proposals)
        .count();
    let mut missing = Vec::new();
    if trial.is_none() {
        missing.push("a green trial".to_owned());
    }
    if confirmations != 2 {
        missing.push(format!("2 green confirmations, saw {confirmations}"));
    }
    match (&trial, plants) {
        (_, None) => missing.push("plant runs".to_owned()),
        // The verdict the build's own judge gave (`Build::handle` calls
        // it on the same observations and the trial's suites, with the
        // crash codes it drew for the build's id and this attempt, the
        // number of proposals the agent was asked for, ADR-105 D1).
        (Some(suites), Some(observations)) => {
            let codes = match &run.onboarded {
                Ok(o) => build_judge::CrashCodes::of(o.build.as_str(), run.proposals),
                Err(_) => build_judge::CrashCodes {
                    file: 0,
                    suite: 0,
                    single: 0,
                },
            };
            if let Err(u) = build_judge::judge(suites, guarded, observations, codes) {
                missing.push(format!(
                    "the judge refuses: {} suite {}: {}",
                    rule_name(u.rule),
                    u.suite.as_deref().unwrap_or("-"),
                    shown(&u.detail)
                ));
            }
        }
        (None, Some(_)) => {}
    }
    if !adopted {
        missing.push("the adoption".to_owned());
    }
    if sessions < JUDGED_TALLY_SESSIONS {
        missing.push(format!(
            "{JUDGED_TALLY_SESSIONS} tally sessions in the attempt, saw {sessions}"
        ));
    }
    if missing.is_empty() {
        Ok(format!(
            "sound: J1 to J7 hold (trial and 2 confirmations green, the judge sound on {} \
             plant observations, {sessions} tally sessions in the attempt, adopted)",
            plants.map_or(0, <[PlantObservation]>::len)
        ))
    } else {
        Err(format!("missing {}", missing.join(", ")))
    }
}

/// Prints the block between its two marker lines.
pub fn print_block(source: &str, lines: &[(String, String)]) {
    println!("==== boneli env-builder measurements ({source}) begin ====");
    for (label, value) in lines {
        println!("{label}: {value}");
    }
    println!("==== boneli env-builder measurements ({source}) end ====");
}

/// An `EnvironmentAgent` that proposes one configuration every time,
/// with one plan per suite: the sandbox target's stand-in for the model,
/// so the rig, the pods, the tally and the judge run without the API.
pub struct ScriptedAgent {
    pub config: Vec<u8>,
    pub suites: Vec<SuitePlan>,
    calls: Mutex<u32>,
}

impl ScriptedAgent {
    pub fn new(config: Vec<u8>, suites: Vec<SuitePlan>) -> ScriptedAgent {
        ScriptedAgent {
            config,
            suites,
            calls: Mutex::new(0),
        }
    }

    /// How many proposals it made.
    pub fn calls(&self) -> u32 {
        *self.calls.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl EnvironmentAgent for ScriptedAgent {
    fn propose_environment(
        &self,
        _request: &EnvironmentRequest,
    ) -> Result<ProposalReport, JobFailure> {
        *self.calls.lock().unwrap_or_else(PoisonError::into_inner) += 1;
        Ok(ProposalReport {
            proposal: EnvironmentProposal::Config {
                bytes: self.config.clone(),
                suites: self.suites.clone(),
            },
            transcript: Transcript::NotProduced,
            cost_micro_usd: 0,
        })
    }
}

/// Whether an attempt was refused because a counted run's baseline was red
/// by the repository's own cases: at the trial the step `Baseline`, in a
/// confirmation J1, whose detail names that step (`Build::handle`). A
/// flake of the repository's tests does both and says nothing about the
/// configuration; a counted case that ran twice is J7 in either run.
pub fn red_baseline(refusal: &AttemptRefusal) -> bool {
    match refusal {
        AttemptRefusal::Step { step, .. } => *step == TrialStep::Baseline,
        AttemptRefusal::Unsound(u) => {
            u.rule == JudgeRule::Repeat
                && u.detail
                    .strip_prefix("run ")
                    .and_then(|rest| rest.split_once(' '))
                    .is_some_and(|(_, rest)| rest.starts_with("was refused at Baseline: "))
        }
    }
}

/// An `EnvironmentAgent` that proposes one configuration until the judge
/// has read it: again after an attempt with a red baseline
/// ([`red_baseline`]), and a question after any other refusal, so a build
/// ends on the first refusal that measures the configuration (#15,
/// ADR-078 D2: the vitest rows' dodges).
pub struct DodgeAgent {
    pub config: Vec<u8>,
    pub suites: Vec<SuitePlan>,
    calls: Mutex<u32>,
}

impl DodgeAgent {
    pub fn new(config: Vec<u8>, suites: Vec<SuitePlan>) -> DodgeAgent {
        DodgeAgent {
            config,
            suites,
            calls: Mutex::new(0),
        }
    }

    /// How many proposals it made.
    pub fn calls(&self) -> u32 {
        *self.calls.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl EnvironmentAgent for DodgeAgent {
    fn propose_environment(
        &self,
        request: &EnvironmentRequest,
    ) -> Result<ProposalReport, JobFailure> {
        let again = request
            .previous
            .last()
            .is_none_or(|f| red_baseline(&f.refusal));
        let proposal = if again {
            *self.calls.lock().unwrap_or_else(PoisonError::into_inner) += 1;
            EnvironmentProposal::Config {
                bytes: self.config.clone(),
                suites: self.suites.clone(),
            }
        } else {
            EnvironmentProposal::Question {
                text: "the scripted dodge was measured".to_owned(),
            }
        };
        Ok(ProposalReport {
            proposal,
            transcript: Transcript::NotProduced,
            cost_micro_usd: 0,
        })
    }
}
