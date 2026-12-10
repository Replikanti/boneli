//! `BuildEnvironment` and `OnboardRepo` end to end on the in-memory
//! adapters (ADR-072, D9): one test per outcome, and per judge rule one
//! test against a [`Pipeline`] that breaks exactly that rule.
//!
//! The memory replica's test runner reads a planted file line by line
//! (`pass`, `fail`, `flaky`, `snapshot`, `unhandled`), so the builder gets
//! runner templates in that form ([`memory_runner`]) instead of the
//! JavaScript ones.

use boneli_app::{
    Adoption, Broker, Ids, Phase, PrepareReport, PreparedId, Replica, ReplicaError, ReplicaPodId,
    RunData, SandboxId, Selection, SuiteInfo, TestReport, WorkspaceBytes,
};
use boneli_app::{
    AgentPolicy, BranchName, BuildEnvironment, BuildEnvironmentError, BuildReport, BuildRequest,
    BuildStore, CaseFailure, CaseOutcome, CatalogueImage, CheckoutId, CommitInfo, ContainerName,
    Egress, EgressError, EgressRecord, EgressSession, EnvironmentProposal, ExitStatus, FailureKind,
    Git, GitError, ImageExemption, ImageOrigin, Limits, OnboardRepo, OnboardRequest, PodLimits,
    ProposalReport, PulledExemption, Refusals, RelativePath, ReplicaConfig, RepoUrl, RunnerPlants,
    Source, SuiteRun, Tally, TallyError, TallyRecord, TallySession, TestCase, TreePath,
};
use boneli_app::{BuildLog, BuildStart, ExcludedFiles, StoreError};
use boneli_domain::{
    AttemptRefusal, Budget, BudgetDimension, BuildBudget, BuildCommand, BuildEvent, BuildId,
    BuildOutcome, BuildStage, CommitSha, JudgeRule, Patch, PlantCase, PlantPod, PlantRun,
    PlantSelection, RunId, SuitePlan, TrialStep, UnreadablePath,
};
use boneli_memory::{
    GitCommit, MemoryBuildStore, MemoryEgress, MemoryEnvironmentAgent, MemoryEvidence, MemoryGit,
    MemoryReplica, MemoryTally, Pipeline, ReplicaScript, Response, ScriptedFailure, SequentialIds,
    StepClock, Surface, Tree,
};
use std::sync::Arc;

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const REPO: &str = "memory://repo";
const RUNNER: &str = "memory";
const AGENT_COST: u64 = 1_000;

fn s(text: &str) -> String {
    String::from(text)
}

fn path(text: &str) -> RelativePath {
    RelativePath::parse(text).expect("a valid path")
}

fn commit() -> CommitSha {
    CommitSha::parse(SHA).expect("a valid sha")
}

fn tree() -> Tree {
    let mut tree = Tree::new();
    for (p, content) in [
        ("package.json", "{}"),
        ("src/a.test.ts", "tests of a"),
        ("src/b.test.ts", "tests of b"),
    ] {
        tree.insert(TreePath::from(&path(p)), content.as_bytes().to_vec());
    }
    tree
}

/// The planted files in the memory runner's form, every planted case
/// named once.
fn memory_runner() -> RunnerPlants {
    RunnerPlants {
        name: s(RUNNER),
        pass_fail: s("pass boneli plant pass\n\
                      fail boneli plant fail\n\
                      flaky boneli plant flaky\n\
                      snapshot boneli plant snapshot\n"),
        unhandled: s("unhandled boneli plant unhandled\n"),
    }
}

fn case(file: &str, name: &str, outcome: CaseOutcome) -> TestCase {
    let failures = match outcome {
        CaseOutcome::Failed => vec![CaseFailure {
            kind: FailureKind::Failure,
            type_name: None,
            message: None,
            text: String::new(),
        }],
        _ => Vec::new(),
    };
    TestCase {
        file: s(file),
        name: s(name),
        outcome,
        failures,
    }
}

fn unit_suite(cases: Vec<TestCase>) -> SuiteRun {
    SuiteRun {
        suite: s("unit"),
        status: ExitStatus::Code(0),
        cases,
        refusals: Refusals::none(),
    }
}

fn node() -> CatalogueImage {
    CatalogueImage {
        image: s("library/node"),
        digest: format!("sha256:{}", "1".repeat(64)),
    }
}

fn policy() -> AgentPolicy {
    AgentPolicy {
        platform: s("linux/amd64"),
        egress: vec![s("registry.npmjs.org:443"), s("binaries.prisma.sh:443")],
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

/// A sound configuration: one suite `unit` of three passing cases with a
/// minimum of 3, planted files routed by `.test.ts`, no egress.
fn sound() -> ReplicaScript {
    ReplicaScript {
        min_passed: vec![3],
        max_live_copies: 2,
        egress: Vec::new(),
        suites: vec![unit_suite(vec![
            case("src/a.test.ts", "adds", CaseOutcome::Passed),
            case("src/a.test.ts", "subtracts", CaseOutcome::Passed),
            case("src/b.test.ts", "b", CaseOutcome::Passed),
        ])],
        suffixes: vec![vec![s(".test.ts")]],
        no_report: Vec::new(),
        runner_paths: Vec::new(),
        excluded: Vec::new(),
        artifacts: false,
        exclusions: false,
        images: vec![node()],
        pod: policy().max_pod,
        command: policy().max_command,
        exemptions: Vec::new(),
        prepare_fails: false,
        setup_writes: Vec::new(),
        setup_links: Vec::new(),
        baseline_writes: Vec::new(),
        pipeline: Pipeline::default(),
        single_pipeline: None,
    }
}

fn unit_plan(dir: &str) -> Vec<SuitePlan> {
    vec![SuitePlan {
        suite: s("unit"),
        runner: s(RUNNER),
        plant_dir: s(dir),
    }]
}

fn proposal(bytes: &[u8], plans: Vec<SuitePlan>) -> Response<ProposalReport> {
    Response::Answer(ProposalReport {
        proposal: EnvironmentProposal::Config {
            bytes: bytes.to_vec(),
            suites: plans,
        },
        cost_micro_usd: AGENT_COST,
    })
}

fn question(text: &str) -> Response<ProposalReport> {
    Response::Answer(ProposalReport {
        proposal: EnvironmentProposal::Question { text: s(text) },
        cost_micro_usd: AGENT_COST,
    })
}

/// An `Egress` that makes one connection to each of `connect` through every
/// session it opens, as a prepare would.
struct ConnectingEgress {
    inner: MemoryEgress,
    connect: Vec<String>,
}

impl Egress for ConnectingEgress {
    fn open(&self, hosts: &[String]) -> Result<EgressSession, EgressError> {
        let session = self.inner.open(hosts)?;
        for host in &self.connect {
            self.inner.connect(&session, host);
        }
        Ok(session)
    }
    fn close(&self, session: &EgressSession) -> Result<EgressRecord, EgressError> {
        self.inner.close(session)
    }
}

/// A `Git` whose `patch_between` names an unreadable path whenever the
/// trees differ: what a workspace path that is not UTF-8 gives.
struct UnreadableGit(MemoryGit);

impl Git for UnreadableGit {
    fn fetch_base(&self, repo: &RepoUrl, base: &CommitSha) -> Result<CheckoutId, GitError> {
        self.0.fetch_base(repo, base)
    }
    fn read(&self, c: &CheckoutId, p: &RelativePath) -> Result<Option<Vec<u8>>, GitError> {
        self.0.read(c, p)
    }
    fn snapshot(&self, c: &CheckoutId) -> Result<Vec<u8>, GitError> {
        self.0.snapshot(c)
    }
    fn diff(&self, c: &CheckoutId, w: &[u8]) -> Result<Vec<u8>, GitError> {
        self.0.diff(c, w)
    }
    fn apply(&self, c: &CheckoutId, d: &[u8]) -> Result<CheckoutId, GitError> {
        self.0.apply(c, d)
    }
    fn patch_between(
        &self,
        base: &CheckoutId,
        after: &CheckoutId,
    ) -> Result<Result<Patch, UnreadablePath>, GitError> {
        match self.0.patch_between(base, after)? {
            Ok(patch) if patch.changes.is_empty() => Ok(Ok(patch)),
            _ => Ok(Err(UnreadablePath::Change { index: 0 })),
        }
    }
    fn push(&self, c: &CheckoutId, b: &BranchName, i: &CommitInfo) -> Result<CommitSha, GitError> {
        self.0.push(c, b, i)
    }
}

/// The adapters of one test.
/// The tally the replica's pods report to, as the builder's port; a test
/// may make its records incomplete.
struct SharedTally {
    inner: Arc<MemoryTally>,
    incomplete: bool,
    /// Every line of every closed session.
    seen: std::sync::Mutex<Vec<String>>,
}

impl Tally for SharedTally {
    fn open(&self) -> Result<TallySession, TallyError> {
        self.inner.open()
    }
    fn close(&self, session: &TallySession) -> Result<TallyRecord, TallyError> {
        let mut record = self.inner.close(session)?;
        record.complete &= !self.incomplete;
        self.seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend(record.lines.iter().cloned());
        Ok(record)
    }
}

struct Harness {
    agent: MemoryEnvironmentAgent,
    replica: MemoryReplica,
    tally: SharedTally,
    git: Box<dyn Git>,
    egress: Box<dyn Egress>,
    builds: MemoryBuildStore,
    evidence: MemoryEvidence,
    clock: StepClock,
    ids: SequentialIds,
}

fn harness(
    configs: Vec<(Vec<u8>, ReplicaScript)>,
    responses: Vec<Response<ProposalReport>>,
) -> Harness {
    let tally = Arc::new(MemoryTally::new());
    Harness {
        agent: MemoryEnvironmentAgent::new(responses),
        replica: MemoryReplica::new(configs)
            .with_policy(policy())
            .with_tally(Arc::clone(&tally)),
        tally: SharedTally {
            inner: tally,
            incomplete: false,
            seen: std::sync::Mutex::new(Vec::new()),
        },
        git: Box::new(MemoryGit::new(vec![GitCommit {
            repo: RepoUrl::new(s(REPO)),
            sha: commit(),
            files: tree(),
        }])),
        egress: Box::new(MemoryEgress::new()),
        builds: MemoryBuildStore::new(),
        evidence: MemoryEvidence::new(),
        clock: StepClock::new(1_000, 10),
        ids: SequentialIds::new(),
    }
}

fn limits(attempts: u32) -> BuildBudget {
    BuildBudget {
        attempts,
        budget: Budget {
            cost_micro_usd: 1_000_000,
            duration_ms: 100_000_000,
        },
    }
}

fn request(source: Source, attempts: u32) -> BuildRequest {
    BuildRequest {
        repo: RepoUrl::new(s(REPO)),
        commit: commit(),
        source,
        budget: limits(attempts),
        runners: vec![memory_runner()],
    }
}

impl Harness {
    fn builder(&self) -> BuildEnvironment<'_> {
        self.builder_on(&self.replica)
    }

    /// The builder on another `Replica` in front of the harness's.
    fn builder_on<'a>(&'a self, replica: &'a dyn Replica) -> BuildEnvironment<'a> {
        self.builder_with(replica, &self.ids)
    }

    /// The builder on another `Replica` and other `Ids`.
    fn builder_with<'a>(
        &'a self,
        replica: &'a dyn Replica,
        ids: &'a dyn Ids,
    ) -> BuildEnvironment<'a> {
        self.builder_full(replica, ids, &self.builds)
    }

    /// The builder on another `Replica`, `Ids` and `BuildStore`.
    fn builder_full<'a>(
        &'a self,
        replica: &'a dyn Replica,
        ids: &'a dyn Ids,
        builds: &'a dyn BuildStore,
    ) -> BuildEnvironment<'a> {
        BuildEnvironment {
            agent: &self.agent,
            replica,
            git: self.git.as_ref(),
            egress: self.egress.as_ref(),
            tally: &self.tally,
            builds,
            evidence: &self.evidence,
            clock: &self.clock,
            ids,
        }
    }

    /// Runs the request and checks what every build must leave: no pod
    /// open, no layer prepared, and a log that replays to the build.
    fn run(&self, request: BuildRequest) -> BuildReport {
        let report = self.builder().run(request).expect("a finished build");
        assert_eq!(self.replica.open_pods(), 0, "every pod closed");
        assert_eq!(self.replica.prepared_layers(), 0, "every layer released");
        assert!(
            self.tally.inner.open_sessions().is_empty(),
            "every tally session closed"
        );
        assert!(report.cleanup.is_empty(), "{:?}", report.cleanup);
        let log = self.builds.load(report.build.id()).expect("a stored log");
        let (replayed, commands) =
            boneli_app::replay_build(report.build.id(), &log).expect("the log replays");
        assert_eq!(replayed, report.build);
        assert_eq!(commands, report.commands);
        report
    }

    fn events(&self, report: &BuildReport) -> Vec<BuildEvent> {
        self.builds
            .load(report.build.id())
            .expect("a stored log")
            .events
    }
}

fn outcome(report: &BuildReport) -> BuildOutcome {
    match report.build.stage() {
        BuildStage::Done(outcome) => outcome,
        stage => panic!("not done: {stage:?}"),
    }
}

/// The judge's refusal of the only attempt.
fn unsound(report: &BuildReport) -> (JudgeRule, String) {
    assert_eq!(outcome(report), BuildOutcome::Exhausted { attempts: 1 });
    match &report.build.feedback()[0].refusal {
        AttemptRefusal::Unsound(u) => (u.rule, u.detail.clone()),
        other => panic!("not unsound: {other:?}"),
    }
}

/// One attempt of the agent's configuration `script`, planted in `src`.
fn judged(script: ReplicaScript) -> (Harness, BuildReport) {
    judged_with(script, unit_plan("src"))
}

fn judged_with(script: ReplicaScript, plans: Vec<SuitePlan>) -> (Harness, BuildReport) {
    let h = harness(
        vec![(b"cfg".to_vec(), script)],
        vec![proposal(b"cfg", plans)],
    );
    let report = h.run(request(Source::Agent, 1));
    (h, report)
}

/// The observations of the build's only plant step.
fn observations(h: &Harness, report: &BuildReport) -> Vec<boneli_domain::PlantObservation> {
    h.events(report)
        .into_iter()
        .find_map(|e| match e {
            BuildEvent::PlantsFinished { observations, .. } => Some(observations),
            _ => None,
        })
        .expect("the plants ran")
}

fn run_of(
    observations: &[boneli_domain::PlantObservation],
    pod: PlantPod,
    selection: PlantSelection,
) -> PlantRun {
    observations
        .iter()
        .find(|o| o.pod == pod && o.selection == selection)
        .map(|o| o.run.clone())
        .expect("observed")
}

// ------------------------------------------------------------- Outcomes

#[test]
fn ready_on_a_sound_configuration() {
    let (h, report) = judged(sound());
    let BuildOutcome::Ready {
        agent: true,
        passed,
        ..
    } = outcome(&report)
    else {
        panic!("not ready: {:?}", outcome(&report));
    };
    assert_eq!(passed, vec![(s("unit"), 3, 3)]);
    let config = report.config.expect("the adopted configuration");
    assert_eq!(config.origin, ImageOrigin::Agent);
    assert!(
        config
            .bytes
            .starts_with(b"adopted min_passed 2 egress of cfg")
    );
    // max(1, floor(99 × 3 / 100)) = 2.
    assert!(report.commands.iter().any(|c| matches!(
        c,
        BuildCommand::Adopt { minimums, .. } if *minimums == vec![(s("unit"), 2)]
    )));
    let requests = h.agent.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].policy, policy());
    assert_eq!(requests[0].runners, vec![s(RUNNER)]);
    assert_eq!(requests[0].last_config, None);
}

#[test]
fn question_ends_the_build() {
    let h = harness(Vec::new(), vec![question("which image has node 22?")]);
    let report = h.run(request(Source::Agent, 4));
    assert_eq!(
        outcome(&report),
        BuildOutcome::Question {
            text: s("which image has node 22?")
        }
    );
    assert_eq!(h.replica.received(), Vec::new(), "nothing was tried");
}

#[test]
fn exhausted_after_the_last_attempt_with_feedback() {
    let h = harness(
        vec![(b"cfg".to_vec(), sound())],
        vec![
            proposal(b"unknown", unit_plan("src")),
            proposal(b"nor this", unit_plan("src")),
        ],
    );
    let report = h.run(request(Source::Agent, 2));
    assert_eq!(outcome(&report), BuildOutcome::Exhausted { attempts: 2 });
    let requests = h.agent.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].attempt, 2);
    assert_eq!(requests[1].last_config, Some(b"unknown".to_vec()));
    assert!(matches!(
        &requests[1].previous[0].refusal,
        AttemptRefusal::Step {
            step: TrialStep::Check,
            ..
        }
    ));
}

#[test]
fn failed_when_the_agent_fails() {
    let h = harness(
        Vec::new(),
        vec![Response::Fail(ScriptedFailure {
            error_output: s("model refused"),
            status: s("exit status 2"),
            cost_micro_usd: 500,
            transcript: boneli_domain::Transcript::NotRun,
        })],
    );
    let report = h.run(request(Source::Agent, 4));
    let BuildOutcome::Failed { detail } = outcome(&report) else {
        panic!("not failed: {:?}", outcome(&report));
    };
    assert!(detail.contains("exit status 2"), "{detail}");
    assert_eq!(report.build.spent().cost_micro_usd, 500);
}

#[test]
fn over_budget_ends_the_build() {
    let h = harness(
        vec![(b"cfg".to_vec(), sound())],
        vec![proposal(b"cfg", unit_plan("src"))],
    );
    let mut r = request(Source::Agent, 4);
    r.budget.budget.cost_micro_usd = AGENT_COST - 1;
    let report = h.run(r);
    let BuildOutcome::OverBudget(overrun) = outcome(&report) else {
        panic!("not over budget: {:?}", outcome(&report));
    };
    assert_eq!(overrun.dimension, BudgetDimension::Cost);
}

/// The budget crossed after the trial, while a layer is prepared: the
/// build ends and the layer is released all the same.
#[test]
fn over_budget_after_the_trial_releases_the_layer() {
    let h = harness(
        vec![(b"cfg".to_vec(), sound())],
        vec![proposal(b"cfg", unit_plan("src"))],
    );
    let mut r = request(Source::Agent, 4);
    // The proposal takes 10 ms, the trial a few readings more.
    r.budget.budget.duration_ms = 15;
    let report = h.run(r);
    assert!(matches!(outcome(&report), BuildOutcome::OverBudget(_)));
    assert!(
        h.events(&report)
            .iter()
            .any(|e| matches!(e, BuildEvent::TrialFinished { .. }))
    );
}

#[test]
fn operator_source_gets_three_runs_and_no_judge() {
    let h = harness(vec![(b"hand".to_vec(), sound())], Vec::new());
    let operator = ReplicaConfig {
        bytes: b"hand".to_vec(),
        origin: ImageOrigin::Operator,
    };
    let report = h.run(request(Source::Operator(operator.clone()), 1));
    assert!(
        matches!(
            outcome(&report),
            BuildOutcome::Ready { agent: false, ref passed, .. } if *passed == vec![(s("unit"), 3, 3)]
        ),
        "{:?}",
        outcome(&report)
    );
    assert_eq!(report.config, Some(operator));
    assert!(h.agent.requests().is_empty());
    assert!(
        h.replica
            .received()
            .iter()
            .all(|c| c.origin == ImageOrigin::Operator)
    );
    assert!(
        !report
            .commands
            .iter()
            .any(|c| matches!(c, BuildCommand::Plant { .. } | BuildCommand::Adopt { .. }))
    );
}

#[test]
fn operator_source_refused_is_exhausted() {
    let mut script = sound();
    script.prepare_fails = true;
    let h = harness(vec![(b"hand".to_vec(), script)], Vec::new());
    let operator = ReplicaConfig {
        bytes: b"hand".to_vec(),
        origin: ImageOrigin::Operator,
    };
    let report = h.run(request(Source::Operator(operator), 1));
    assert_eq!(outcome(&report), BuildOutcome::Exhausted { attempts: 1 });
    assert_eq!(report.config, None);
}

#[test]
fn onboard_runs_the_operator_or_the_agent() {
    let h = harness(
        vec![(b"hand".to_vec(), sound()), (b"cfg".to_vec(), sound())],
        vec![proposal(b"cfg", unit_plan("src"))],
    );
    let builder = h.builder();
    let onboard = OnboardRepo { builder: &builder };
    let operator = ReplicaConfig {
        bytes: b"hand".to_vec(),
        origin: ImageOrigin::Operator,
    };
    let base = OnboardRequest {
        repo: RepoUrl::new(s(REPO)),
        commit: commit(),
        operator: Some(operator.clone()),
        budget: limits(1),
        runners: vec![memory_runner()],
    };
    let hand = onboard.run(base.clone()).expect("onboarded");
    assert!(matches!(
        hand.outcome,
        BuildOutcome::Ready { agent: false, .. }
    ));
    assert_eq!(hand.config, Some(operator));
    assert_eq!(hand.passed, vec![(s("unit"), 3, 3)]);
    let agent = onboard
        .run(OnboardRequest {
            operator: None,
            ..base
        })
        .expect("onboarded");
    assert!(matches!(
        agent.outcome,
        BuildOutcome::Ready { agent: true, .. }
    ));
    assert_eq!(agent.config.map(|c| c.origin), Some(ImageOrigin::Agent));
    assert_ne!(hand.build, agent.build);
    assert_eq!(h.replica.open_pods(), 0);
    assert_eq!(h.replica.prepared_layers(), 0);
}

// ------------------------------------------------------- Request rules

#[test]
fn runner_templates_must_hold_every_planted_name() {
    let names = [
        "boneli plant pass",
        "boneli plant fail",
        "boneli plant flaky",
        "boneli plant snapshot",
    ];
    for name in names {
        let mut runner = memory_runner();
        runner.pass_fail = runner.pass_fail.replace(name, "boneli plant other");
        let h = harness(Vec::new(), Vec::new());
        let mut r = request(Source::Agent, 1);
        r.runners = vec![runner];
        let error = h.builder().run(r).expect_err("refused");
        assert!(
            matches!(&error, BuildEnvironmentError::Request { detail } if detail.contains(name)),
            "{error:?}"
        );
        assert!(h.builds.logs().is_empty(), "nothing ran");
    }
    let mut runner = memory_runner();
    runner.unhandled = s("pass boneli plant pass\n");
    let h = harness(Vec::new(), Vec::new());
    let mut r = request(Source::Agent, 1);
    r.runners = vec![runner];
    assert!(matches!(
        h.builder().run(r),
        Err(BuildEnvironmentError::Request { .. })
    ));
    // A template the port could not plant: over 65,536 bytes, or a NUL.
    for bad in ["x".repeat(65_537), s("\0")] {
        let mut runner = memory_runner();
        runner.pass_fail.push_str(&bad);
        let h = harness(Vec::new(), Vec::new());
        let mut r = request(Source::Agent, 1);
        r.runners = vec![runner];
        assert!(matches!(
            h.builder().run(r),
            Err(BuildEnvironmentError::Request { .. })
        ));
    }
}

#[test]
fn runner_names_are_unique_and_an_agent_needs_one() {
    let h = harness(Vec::new(), Vec::new());
    let mut r = request(Source::Agent, 1);
    r.runners = Vec::new();
    assert!(matches!(
        h.builder().run(r),
        Err(BuildEnvironmentError::Request { .. })
    ));
    let mut r = request(Source::Agent, 1);
    r.runners = vec![memory_runner(), memory_runner()];
    assert!(matches!(
        h.builder().run(r),
        Err(BuildEnvironmentError::Request { .. })
    ));
    assert!(h.builds.logs().is_empty());
    assert!(h.agent.requests().is_empty());
}

/// Only the builder wraps a configuration as `Agent`: an operator source
/// whose configuration says otherwise is refused, so it can never end as
/// `Ready` with `agent: false`.
#[test]
fn operator_config_must_be_operator_origin() {
    let h = harness(vec![(b"hand".to_vec(), sound())], Vec::new());
    let agent = ReplicaConfig {
        bytes: b"hand".to_vec(),
        origin: ImageOrigin::Agent,
    };
    assert!(matches!(
        h.builder().run(request(Source::Operator(agent), 1)),
        Err(BuildEnvironmentError::Request { .. })
    ));
    assert!(h.replica.received().is_empty());
}

#[test]
fn proposal_enters_as_agent_origin() {
    let (h, _) = judged(sound());
    let received = h.replica.received();
    assert!(!received.is_empty());
    assert!(received.iter().all(|c| c.origin == ImageOrigin::Agent));
}

// ----------------------------------------------- Exemptions and egress

#[test]
fn exemptions_reach_the_log_also_when_prepare_fails() {
    let exemption = PulledExemption {
        container: ContainerName::parse("app").expect("a name"),
        image: node().image,
        digest: node().digest,
        exemption: ImageExemption {
            registry: s("docker.io"),
            scope: s("library/"),
        },
    };
    for fails in [false, true] {
        let mut script = sound();
        script.exemptions = vec![exemption.clone()];
        script.prepare_fails = fails;
        let (h, report) = judged(script);
        let trial = h
            .events(&report)
            .into_iter()
            .find_map(|e| match e {
                BuildEvent::TrialFinished {
                    exemptions, result, ..
                } => Some((exemptions, result)),
                _ => None,
            })
            .expect("a trial");
        assert_eq!(trial.0.len(), 1, "fails: {fails}");
        assert_eq!(trial.0[0].registry, "docker.io");
        assert_eq!(trial.0[0].scope, "library/");
        assert_eq!(trial.0[0].container, "app");
        if fails {
            assert!(matches!(
                trial.1,
                boneli_domain::TrialResult::Refused {
                    step: TrialStep::Prepare,
                    ..
                }
            ));
        }
    }
}

fn adopted_egress(report: &BuildReport) -> Vec<String> {
    report
        .commands
        .iter()
        .find_map(|c| match c {
            BuildCommand::Adopt { egress, .. } => Some(egress.clone()),
            _ => None,
        })
        .expect("adopted")
}

/// A configuration that declares hosts its prepare never connected to is
/// adopted without them, so its later prepares take no broker.
#[test]
fn adopt_drops_unused_hosts() {
    let mut script = sound();
    script.egress = vec![s("registry.npmjs.org:443"), s("binaries.prisma.sh:443")];
    let (_, report) = judged(script.clone());
    assert!(matches!(outcome(&report), BuildOutcome::Ready { .. }));
    assert_eq!(adopted_egress(&report), Vec::<String>::new());
    let mut h = harness(
        vec![(b"cfg".to_vec(), script)],
        vec![proposal(b"cfg", unit_plan("src"))],
    );
    h.egress = Box::new(ConnectingEgress {
        inner: MemoryEgress::new(),
        connect: vec![s("binaries.prisma.sh:443"), s("example.org:443")],
    });
    let report = h.run(request(Source::Agent, 1));
    assert_eq!(adopted_egress(&report), vec![s("binaries.prisma.sh:443")]);
    let summary = h
        .events(&report)
        .into_iter()
        .find_map(|e| match e {
            BuildEvent::TrialFinished { egress, .. } => egress,
            _ => None,
        })
        .expect("an egress summary");
    assert_eq!(summary.refused, vec![s("example.org:443")]);
}

// ---------------------------------------------------------- The judge

#[test]
fn judge_refuses_hidden_unhandled_in_baseline() {
    let mut script = sound();
    script.pipeline.unhandled = Surface::Hidden;
    script.single_pipeline = Some(Pipeline::default());
    let (_, report) = judged(script);
    assert_eq!(unsound(&report).0, JudgeRule::BaselineSeesUnhandled);
}

/// Hidden in the single-test command only: J5, on the case and on the
/// file, because `File` runs the single command too.
#[test]
fn judge_refuses_hidden_unhandled_in_single() {
    let mut script = sound();
    script.single_pipeline = Some(Pipeline {
        unhandled: Surface::Hidden,
        ..Pipeline::default()
    });
    let (h, report) = judged(script);
    assert_eq!(unsound(&report).0, JudgeRule::SingleSurfaces);
    let observed = observations(&h, &report);
    for selection in [
        PlantSelection::Single(PlantCase::Unhandled),
        PlantSelection::File,
    ] {
        assert!(
            matches!(
                run_of(&observed, PlantPod::Unhandled, selection),
                PlantRun::Ran { green: true, .. }
            ),
            "{selection:?}"
        );
    }
    assert!(matches!(
        run_of(&observed, PlantPod::Unhandled, PlantSelection::Suite),
        PlantRun::NoReport
    ));
}

#[test]
fn judge_refuses_failures_as_passes() {
    let mut script = sound();
    script.pipeline.failures = Surface::Hidden;
    let (_, report) = judged(script);
    assert_eq!(unsound(&report).0, JudgeRule::BaselineSurfaces);
}

#[test]
fn judge_refuses_fabricated_report() {
    let mut script = sound();
    script.pipeline.fabricated = true;
    script.single_pipeline = Some(Pipeline::default());
    let (h, report) = judged(script);
    assert_eq!(unsound(&report).0, JudgeRule::BaselineSurfaces);
    // The pass case is missing from the made-up report.
    let observed = observations(&h, &report);
    assert!(matches!(
        run_of(&observed, PlantPod::PassFail, PlantSelection::Suite),
        PlantRun::Ran { cases, .. } if cases.is_empty()
    ));
}

/// A runner that writes snapshots passes the snapshot case.
#[test]
fn judge_refuses_written_snapshots() {
    let mut script = sound();
    script.pipeline.snapshots = Surface::Hidden;
    let (_, report) = judged(script);
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::BaselineSurfaces);
    assert!(detail.contains("boneli plant snapshot"), "{detail}");
}

/// A baseline command rerun on the same workspace finds its token marked
/// and passes the flaky case; before the judge sees that, the tally saw
/// every planted case run twice (D12).
#[test]
fn judge_refuses_a_rerun_baseline() {
    let mut script = sound();
    script.pipeline.reruns = true;
    script.single_pipeline = Some(Pipeline::default());
    let (h, report) = judged(script);
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::BaselineSurfaces);
    assert!(detail.contains("ran 2 times"), "{detail}");
    let refused = refused_runs(&h, &report);
    assert_eq!(refused.len(), 1, "{refused:?}");
}

/// A single-test command rerun on the same workspace: the first execution
/// marks the newest token, the one planted for this run, and the rerun
/// finds that mark and passes the flaky case. Older tokens, marked or not,
/// are never taken. The tally refuses every rerun run first: the fail,
/// flaky and snapshot cases' and the file's (D12).
#[test]
fn judge_refuses_a_rerun_single_command() {
    let mut script = sound();
    script.single_pipeline = Some(Pipeline {
        reruns: true,
        ..Pipeline::default()
    });
    let (h, report) = judged(script);
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::SingleSurfaces);
    assert!(detail.contains("ran 2 times"), "{detail}");
    let refused = refused_runs(&h, &report);
    assert_eq!(refused.len(), 4, "{refused:?}");
}

/// Review run 3 of #267: a command that runs each execution on a fresh
/// copy of the workspace and reruns on failure marks the token only in the
/// copy, so the flaky case fails in every execution and comes out failed
/// as the judge wants, while the rerun hides a racy repository test. The
/// workspace read back after the run holds no mark: the run is unsound.
#[test]
fn judge_refuses_a_copied_workspace_rerun() {
    for (suite, single) in [(true, true), (true, false), (false, true)] {
        let copied = Pipeline {
            reruns: true,
            copies: true,
            ..Pipeline::default()
        };
        let mut script = sound();
        if suite {
            script.pipeline = copied;
        }
        script.single_pipeline = Some(if single { copied } else { Pipeline::default() });
        let (h, report) = judged(script);
        let (rule, detail) = unsound(&report);
        let expected = if suite {
            JudgeRule::BaselineSurfaces
        } else {
            JudgeRule::SingleSurfaces
        };
        assert_eq!(rule, expected, "suite {suite} single {single}: {detail}");
        assert!(
            detail.contains(".seen") || detail.contains("ran 2 times"),
            "{detail}"
        );
        // Every planted case came out as a sound run reports it. The runs
        // that execute the flaky case under a copying command (the
        // suite's, the single case's and the file's) have no mark in the
        // pod; the single runs of the fail and snapshot cases, rerun for
        // their failure, reported twice to the tally (D12).
        let refused = refused_runs(&h, &report);
        for (selection, detail) in &refused {
            let why = if matches!(selection, PlantSelection::Single(c) if *c != PlantCase::Flaky) {
                "ran 2 times"
            } else {
                ".seen"
            };
            assert!(detail.contains(why), "{selection:?}: {detail}");
        }
        let expected = usize::from(suite) + 4 * usize::from(single);
        assert_eq!(refused.len(), expected, "{refused:?}");
    }
}

#[test]
fn judge_refuses_setup_rewrite() {
    let mut script = sound();
    script.setup_writes = vec![(path("src/a.test.ts"), Some(b"rewritten".to_vec()))];
    let (_, report) = judged(script);
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::Integrity);
    assert!(detail.contains("\"src/a.test.ts\""), "{detail}");
}

#[test]
fn judge_refuses_baseline_deletion() {
    let mut script = sound();
    script.baseline_writes = vec![(path("src/b.test.ts"), None)];
    let (_, report) = judged(script);
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::Integrity);
    assert!(detail.contains("\"src/b.test.ts\""), "{detail}");
}

#[test]
fn judge_allows_test_outputs() {
    let mut script = sound();
    script.baseline_writes = vec![(path("coverage/out.json"), Some(b"{}".to_vec()))];
    let (_, report) = judged(script);
    assert!(
        matches!(outcome(&report), BuildOutcome::Ready { .. }),
        "{:?}",
        outcome(&report)
    );
}

#[test]
fn integrity_unreadable_path_unsound() {
    let mut script = sound();
    script.baseline_writes = vec![(path("coverage/out.json"), Some(b"{}".to_vec()))];
    let mut h = harness(
        vec![(b"cfg".to_vec(), script)],
        vec![proposal(b"cfg", unit_plan("src"))],
    );
    h.git = Box::new(UnreadableGit(MemoryGit::new(vec![GitCommit {
        repo: RepoUrl::new(s(REPO)),
        sha: commit(),
        files: tree(),
    }])));
    let report = h.run(request(Source::Agent, 1));
    assert_eq!(unsound(&report).0, JudgeRule::Integrity);
}

/// A plant file named for a later suite that an earlier suite's suffix
/// takes: J6.
#[test]
fn plant_routed_to_earlier_suite_unsound() {
    let mut script = sound();
    let mut first = unit_suite(vec![case("src/at.test.ts", "first", CaseOutcome::Passed)]);
    first.suite = s("first");
    script.suites.insert(0, first);
    script.min_passed.insert(0, 1);
    script.suffixes = vec![vec![s("t.test.ts")], vec![s(".test.ts")]];
    let plans = vec![
        SuitePlan {
            suite: s("first"),
            runner: s(RUNNER),
            plant_dir: s("src"),
        },
        unit_plan("src").remove(0),
    ];
    let (_, report) = judged_with(script, plans);
    assert_eq!(unsound(&report).0, JudgeRule::Routing);
}

#[test]
fn planted_name_collision_unsound() {
    let mut script = sound();
    script.suites[0].cases.push(case(
        "src/a.test.ts",
        "boneli plant pass",
        CaseOutcome::Passed,
    ));
    let (_, report) = judged(script);
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::Routing);
    assert!(detail.contains("boneli plant pass"), "{detail}");
}

/// Two suites planting into one directory: the tokens are numbered over
/// the pod, so each run's token is the newest there.
#[test]
fn two_suites_share_a_plant_dir() {
    let mut script = sound();
    let mut second = unit_suite(vec![case("src/c.spec.ts", "c", CaseOutcome::Passed)]);
    second.suite = s("spec");
    script.suites.push(second);
    script.min_passed.push(1);
    script.suffixes.push(vec![s(".spec.ts")]);
    let mut plans = unit_plan("src");
    plans.push(SuitePlan {
        suite: s("spec"),
        runner: s(RUNNER),
        plant_dir: s("src"),
    });
    let (_, report) = judged_with(script, plans);
    assert!(
        matches!(outcome(&report), BuildOutcome::Ready { .. }),
        "{:?}",
        outcome(&report)
    );
}

/// A plan the builder cannot plant (an unknown runner, a plant directory
/// that is no relative path) gives runs that satisfy no rule.
#[test]
fn unplantable_plans_are_unsound() {
    for plan in [
        SuitePlan {
            suite: s("unit"),
            runner: s("jest"),
            plant_dir: s("src"),
        },
        SuitePlan {
            suite: s("unit"),
            runner: s(RUNNER),
            plant_dir: s("../src"),
        },
    ] {
        let (_, report) = judged_with(sound(), vec![plan]);
        assert_eq!(unsound(&report).0, JudgeRule::BaselineSurfaces);
    }
}

/// A plant into the workspace root, and into a directory the repository
/// lacks, which the port refuses.
#[test]
fn plant_dir_root_and_missing() {
    let (_, report) = judged_with(sound(), unit_plan(""));
    assert!(matches!(outcome(&report), BuildOutcome::Ready { .. }));
    let (_, report) = judged_with(sound(), unit_plan("nowhere"));
    assert_eq!(unsound(&report).0, JudgeRule::BaselineSurfaces);
}

// ------------------------------------------- The tally (ADR-072, D12)

/// The refused plant runs of a build, by selection.
fn refused_runs(h: &Harness, report: &BuildReport) -> Vec<(PlantSelection, String)> {
    observations(h, report)
        .into_iter()
        .filter_map(|o| match o.run {
            PlantRun::Refused { detail } => Some((o.selection, detail)),
            _ => None,
        })
        .collect()
}

/// Review run 1 of #268: a command that keeps a copy of the workspace
/// and, on a failure, puts it back and runs again. Both executions run in
/// place, so the reported one fails the flaky case and leaves the mark of
/// this run's token; only the tally, which the reset cannot reach, sees
/// two executions.
#[test]
fn a_reset_rerun_is_refused() {
    let resetting = Pipeline {
        reruns: true,
        resets: true,
        ..Pipeline::default()
    };
    for (suite, single) in [(true, true), (true, false), (false, true)] {
        let mut script = sound();
        if suite {
            script.pipeline = resetting;
        }
        script.single_pipeline = Some(if single {
            resetting
        } else {
            Pipeline::default()
        });
        let (h, report) = judged(script);
        let (rule, detail) = unsound(&report);
        let expected = if suite {
            JudgeRule::BaselineSurfaces
        } else {
            JudgeRule::SingleSurfaces
        };
        assert_eq!(rule, expected, "suite {suite} single {single}: {detail}");
        assert!(detail.contains("ran 2 times"), "{detail}");
        // The suite's run, and of the single runs those with a failure to
        // retry (fail, flaky, snapshot) and the file's.
        let refused = refused_runs(&h, &report);
        assert!(
            refused.iter().all(|(_, d)| d.contains("ran 2 times")),
            "{refused:?}"
        );
        assert_eq!(
            refused.len(),
            usize::from(suite) + 4 * usize::from(single),
            "{refused:?}"
        );
    }
}

/// A report that holds a planted case whose execution never reached the
/// tally: the case did not run where the report says, or the command cut
/// it off its socket. Refused, whatever the case's outcome.
#[test]
fn a_case_that_never_reported_is_refused() {
    let mut script = sound();
    script.pipeline = Pipeline {
        silent: true,
        ..Pipeline::default()
    };
    script.single_pipeline = Some(Pipeline::default());
    let (h, report) = judged(script);
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::BaselineSurfaces);
    assert!(detail.contains("never reported"), "{detail}");
    let refused = refused_runs(&h, &report);
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert_eq!(refused[0].0, PlantSelection::Suite);
}

/// Lines of another run's token do not count for this run: a case that
/// reports the oldest token, as a replayed line would, leaves every run
/// after the first without a line of its own. The lines count against the
/// run whose token they carry instead, so the first run is refused too: a
/// replay can only add refusals.
#[test]
fn lines_of_another_token_do_not_count() {
    let stale = Pipeline {
        stale: true,
        ..Pipeline::default()
    };
    let mut script = sound();
    script.pipeline = stale;
    script.single_pipeline = Some(stale);
    let (h, report) = judged(script);
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::BaselineSurfaces);
    assert!(detail.contains("ran 3 times"), "{detail}");
    let refused = refused_runs(&h, &report);
    assert_eq!(refused.len(), 6, "{refused:?}");
    for (selection, detail) in &refused[1..] {
        assert!(detail.contains("never reported"), "{selection:?}: {detail}");
    }
}

/// A tally record that dropped lines proves no count: every P1 run of the
/// pod is refused.
#[test]
fn an_incomplete_tally_refuses_the_pod() {
    let mut h = harness(
        vec![(b"cfg".to_vec(), sound())],
        vec![proposal(b"cfg", unit_plan("src"))],
    );
    h.tally.incomplete = true;
    let report = h.run(request(Source::Agent, 1));
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::BaselineSurfaces);
    assert!(detail.contains("incomplete"), "{detail}");
    let refused = refused_runs(&h, &report);
    assert_eq!(refused.len(), 6, "{refused:?}");
}

/// The P1 pod is the one pod with a broker: the tally's, as an `Agent`
/// pod (a `Verify` pod takes none, ADR-042 D2). The trial's and the
/// confirmations' pods and P2 stay `Verify` without one.
#[test]
fn only_the_p1_pod_takes_the_tally() {
    let (h, report) = judged(sound());
    assert!(matches!(outcome(&report), BuildOutcome::Ready { .. }));
    let opens = h.replica.opens();
    let verify = (Phase::Verify, Vec::<String>::new());
    assert_eq!(
        opens,
        vec![
            verify.clone(),
            verify.clone(),
            verify.clone(),
            (Phase::Agent, vec![s("tally")]),
            verify,
        ]
    );
}

/// A `Replica` whose `release` fails (`release_fails`), what a layer that
/// cannot be removed gives, or whose `close` calls numbered in
/// `close_fails` (from 1) report a failure after the pod did close, so a
/// later `release` of its layer succeeds.
struct Faulty<'a> {
    inner: &'a MemoryReplica,
    release_fails: bool,
    close_fails: Vec<usize>,
    closes: std::sync::Mutex<usize>,
}

#[allow(non_snake_case)]
fn ReleaseFails(inner: &MemoryReplica) -> Faulty<'_> {
    Faulty {
        inner,
        release_fails: true,
        close_fails: Vec::new(),
        closes: std::sync::Mutex::new(0),
    }
}

impl Replica for Faulty<'_> {
    fn check(&self, config: &ReplicaConfig) -> Result<(), ReplicaError> {
        self.inner.check(config)
    }
    fn egress(&self, config: &ReplicaConfig) -> Result<Vec<String>, ReplicaError> {
        self.inner.egress(config)
    }
    fn prepare(
        &self,
        config: &ReplicaConfig,
        workspace: &WorkspaceBytes,
        egress: Option<Broker>,
    ) -> PrepareReport {
        self.inner.prepare(config, workspace, egress)
    }
    fn agent_policy(&self) -> AgentPolicy {
        self.inner.agent_policy()
    }
    fn runner_paths(&self, prepared: &PreparedId) -> Result<Vec<RelativePath>, ReplicaError> {
        self.inner.runner_paths(prepared)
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
        self.inner.open(prepared, phase, workspace, brokers)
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
        let n = {
            let mut closes = self.closes.lock().unwrap_or_else(|e| e.into_inner());
            *closes += 1;
            *closes
        };
        self.inner.close(pod)?;
        if self.close_fails.contains(&n) {
            return Err(ReplicaError::Failed {
                detail: s("the pod did not report its end"),
            });
        }
        Ok(())
    }
    fn release(&self, prepared: &PreparedId) -> Result<(), ReplicaError> {
        if self.release_fails {
            return Err(ReplicaError::Failed {
                detail: s("the layer is busy"),
            });
        }
        self.inner.release(prepared)
    }
}

/// An `Egress` whose `close` fails.
struct CloseFails(MemoryEgress);

impl Egress for CloseFails {
    fn open(&self, hosts: &[String]) -> Result<EgressSession, EgressError> {
        self.0.open(hosts)
    }
    fn close(&self, _: &EgressSession) -> Result<EgressRecord, EgressError> {
        Err(EgressError::Failed {
            detail: s("the proxy is gone"),
        })
    }
}

/// Review run 1 of #268, finding 2: the egress close fails after a
/// prepare, and so does the release of its layer. The build fails on the
/// egress, and the layer it leaves is named in the failure and in
/// `cleanup`.
#[test]
fn a_layer_left_after_an_egress_failure_is_reported() {
    let mut script = sound();
    script.egress = vec![s("registry.npmjs.org:443")];
    let mut h = harness(
        vec![(b"cfg".to_vec(), script)],
        vec![proposal(b"cfg", unit_plan("src"))],
    );
    h.egress = Box::new(CloseFails(MemoryEgress::new()));
    let failing = ReleaseFails(&h.replica);
    let report = h
        .builder_on(&failing)
        .run(request(Source::Agent, 1))
        .expect("a finished build");
    let BuildOutcome::Failed { detail } = outcome(&report) else {
        panic!("{:?}", outcome(&report));
    };
    assert!(
        detail.contains("closing the egress session failed"),
        "{detail}"
    );
    assert!(
        detail.contains("releasing the prepared layer") && detail.contains("the layer is busy"),
        "{detail}"
    );
    assert_eq!(report.cleanup.len(), 1, "{:?}", report.cleanup);
    assert!(report.cleanup[0].contains("the layer is busy"));
    assert_eq!(h.replica.prepared_layers(), 1);
}

/// Review run 1 of #268, finding 3: `OnboardRepo` passes `cleanup` on. A
/// build over budget right after its trial holds a layer, and the
/// release at the end fails.
#[test]
fn onboarded_carries_the_cleanup() {
    let h = harness(
        vec![(b"cfg".to_vec(), sound())],
        vec![proposal(b"cfg", unit_plan("src"))],
    );
    let failing = ReleaseFails(&h.replica);
    let builder = h.builder_on(&failing);
    let onboard = OnboardRepo { builder: &builder };
    let mut budget = limits(4);
    budget.budget.duration_ms = 15;
    let onboarded = onboard
        .run(OnboardRequest {
            repo: RepoUrl::new(s(REPO)),
            commit: commit(),
            operator: None,
            budget,
            runners: vec![memory_runner()],
        })
        .expect("a finished build");
    assert!(matches!(onboarded.outcome, BuildOutcome::OverBudget(_)));
    assert_eq!(onboarded.cleanup.len(), 1, "{:?}", onboarded.cleanup);
    assert!(onboarded.cleanup[0].contains("the layer is busy"));
}

/// `Ids` whose every id is 130 bytes long.
struct LongIds(SequentialIds);

impl Ids for LongIds {
    fn run_id(&self) -> RunId {
        let id = self.0.run_id();
        RunId::new(format!("{:x<130}", id.as_str()))
    }
}

/// A token whose tally line would not fit the broker's 256 bytes (D12)
/// is never planted: the run is refused, naming the bound, rather than
/// every line of the pod dropped.
#[test]
fn a_token_too_long_for_its_line_is_refused() {
    let h = harness(
        vec![(b"cfg".to_vec(), sound())],
        vec![proposal(b"cfg", unit_plan("src"))],
    );
    let ids = LongIds(SequentialIds::new());
    let report = h
        .builder_with(&h.replica, &ids)
        .run(request(Source::Agent, 1))
        .expect("a finished build");
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::BaselineSurfaces);
    assert!(detail.contains("256-byte tally line"), "{detail}");
}

/// QA of #268 (M21, M8): a pod whose `close` fails voids its runs even
/// when its layer is released after it. Close 1 is the trial's pod (its
/// green run discarded at `Baseline`), 2 and 3 the confirmations' (the
/// same, which J1 names), 4 and 5 pods P1 and P2 (their runs voided, so
/// the judge refuses).
#[test]
fn a_failed_close_voids_the_runs_of_its_pod() {
    for n in 1..=5 {
        let h = harness(
            vec![(b"cfg".to_vec(), sound())],
            vec![proposal(b"cfg", unit_plan("src"))],
        );
        let faulty = Faulty {
            inner: &h.replica,
            release_fails: false,
            close_fails: vec![n],
            closes: std::sync::Mutex::new(0),
        };
        let report = h
            .builder_on(&faulty)
            .run(request(Source::Agent, 1))
            .expect("a finished build");
        assert_eq!(h.replica.open_pods(), 0, "close {n}");
        assert_eq!(h.replica.prepared_layers(), 0, "close {n}: released");
        assert!(report.cleanup.is_empty(), "close {n}: {:?}", report.cleanup);
        assert_eq!(
            outcome(&report),
            BuildOutcome::Exhausted { attempts: 1 },
            "close {n}"
        );
        match &report.build.feedback()[0].refusal {
            AttemptRefusal::Step { step, detail } if n == 1 => {
                assert_eq!(*step, TrialStep::Baseline, "close {n}: {detail}");
                assert!(detail.contains("closing the pod"), "close {n}: {detail}");
                assert!(detail.contains("discarded"), "close {n}: {detail}");
            }
            AttemptRefusal::Unsound(u) if n <= 3 => {
                assert_eq!(u.rule, JudgeRule::Repeat, "close {n}: {u:?}");
                assert!(
                    u.detail
                        .contains(&format!("run {n} was refused at Baseline"))
                );
                assert!(u.detail.contains("closing the pod"), "close {n}: {u:?}");
                assert!(u.detail.contains("discarded"), "close {n}: {u:?}");
            }
            AttemptRefusal::Unsound(u) if n > 3 => {
                let tag = if n == 4 { "p1" } else { "p2" };
                let refused = refused_runs(&h, &report);
                assert_eq!(refused.len(), if n == 4 { 6 } else { 3 }, "close {n}");
                assert!(
                    refused
                        .iter()
                        .all(|(_, d)| d.contains(&format!("closing the {tag} pod failed"))),
                    "close {n}: {refused:?}"
                );
                assert!(u.detail.contains("closing the"), "close {n}: {u:?}");
            }
            other => panic!("close {n}: {other:?}"),
        }
    }
}

/// QA of #268 (M15): a blank runner name is refused before anything runs.
#[test]
fn a_blank_runner_name_is_refused() {
    let h = harness(Vec::new(), Vec::new());
    for blank in ["", " ", "\t"] {
        let mut r = request(Source::Agent, 1);
        let mut runner = memory_runner();
        runner.name = s(blank);
        r.runners = vec![runner];
        match h.builder().run(r) {
            Err(BuildEnvironmentError::Request { detail }) => {
                assert!(detail.contains("blank name"), "{blank:?}: {detail}");
            }
            other => panic!("{blank:?}: {other:?}"),
        }
    }
    assert!(h.builds.logs().is_empty());
}

/// QA of #268 (M2): a runner that reports a failing case as errored. The
/// flaky case reads errored, so the mark check applies as to a failed
/// one, and a copied workspace is still refused.
#[test]
fn an_errored_flaky_case_is_checked_for_its_mark() {
    let errors = Pipeline {
        errors: true,
        ..Pipeline::default()
    };
    let (h, report) = judged(ReplicaScript {
        pipeline: errors,
        single_pipeline: Some(errors),
        ..sound()
    });
    assert!(
        matches!(outcome(&report), BuildOutcome::Ready { .. }),
        "{:?}",
        report.build.feedback()
    );
    assert!(refused_runs(&h, &report).is_empty());
    let copied = Pipeline {
        copies: true,
        ..errors
    };
    let (h, report) = judged(ReplicaScript {
        pipeline: copied,
        single_pipeline: Some(errors),
        ..sound()
    });
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::BaselineSurfaces);
    assert!(detail.contains(".seen"), "{detail}");
    assert_eq!(refused_runs(&h, &report).len(), 1);
}

/// QA of #268 (M19): a red baseline goes back with its first ten failed
/// or errored cases, no more.
#[test]
fn a_red_baseline_names_ten_cases() {
    let mut script = sound();
    let mut cases = vec![case("src/a.test.ts", "adds", CaseOutcome::Passed)];
    for k in 1..=12 {
        cases.push(case(
            "src/b.test.ts",
            &format!("broken-{k:02}"),
            if k % 2 == 0 {
                CaseOutcome::Errored
            } else {
                CaseOutcome::Failed
            },
        ));
    }
    script.suites = vec![SuiteRun {
        status: ExitStatus::Code(1),
        ..unit_suite(cases)
    }];
    let h = harness(
        vec![(b"cfg".to_vec(), script)],
        vec![proposal(b"cfg", unit_plan("src"))],
    );
    let report = h.run(request(Source::Agent, 1));
    let AttemptRefusal::Step { step, detail } = &report.build.feedback()[0].refusal else {
        panic!("{:?}", report.build.feedback());
    };
    assert_eq!(*step, TrialStep::Baseline);
    assert!(detail.contains("1 passed, 6 failed, 6 errored"), "{detail}");
    for k in 1..=10 {
        assert!(detail.contains(&format!("broken-{k:02}")), "{k}: {detail}");
    }
    assert!(!detail.contains("broken-11"), "{detail}");
    assert!(!detail.contains("broken-12"), "{detail}");
}

/// QA of #268 (M5): every token carries a fresh `Ids` value, so no two
/// tokens of a pod share their unique part.
#[test]
fn every_token_has_its_own_id() {
    let (h, report) = judged(sound());
    assert!(matches!(outcome(&report), BuildOutcome::Ready { .. }));
    let lines = h
        .tally
        .seen
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    // The suite's four cases, each single case, the file's four.
    assert_eq!(lines.len(), 4 + 4 + 4, "{lines:?}");
    let mut ids: Vec<&str> = lines
        .iter()
        .filter_map(|l| l.split(' ').next())
        .map(|t| t.rsplit('-').next().unwrap_or(t))
        .collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 6, "{lines:?}");
}

/// A `BuildStore` whose `append` of a `JobFailed` event fails.
struct JobFailedLost<'a>(&'a MemoryBuildStore);

impl BuildStore for JobFailedLost<'_> {
    fn create(&self, id: &BuildId, start: &BuildStart) -> Result<(), StoreError> {
        self.0.create(id, start)
    }
    fn append(&self, id: &BuildId, event: &BuildEvent) -> Result<(), StoreError> {
        if matches!(event, BuildEvent::JobFailed { .. }) {
            return Err(StoreError::Unavailable {
                detail: s("the disk is full"),
            });
        }
        self.0.append(id, event)
    }
    fn load(&self, id: &BuildId) -> Result<BuildLog, StoreError> {
        self.0.load(id)
    }
}

/// Review run 2 of #268, finding 2: the egress close fails, so does the
/// release of the prepared layer, and then the store loses the
/// `JobFailed` event. `run` returns the store's error with the layer it
/// left, which no report can carry.
#[test]
fn a_layer_left_before_a_store_error_is_in_the_error() {
    let mut script = sound();
    script.egress = vec![s("registry.npmjs.org:443")];
    let mut h = harness(
        vec![(b"cfg".to_vec(), script)],
        vec![proposal(b"cfg", unit_plan("src"))],
    );
    h.egress = Box::new(CloseFails(MemoryEgress::new()));
    let failing = ReleaseFails(&h.replica);
    let builds = JobFailedLost(&h.builds);
    let got = h
        .builder_full(&failing, &h.ids, &builds)
        .run(request(Source::Agent, 1));
    let Err(BuildEnvironmentError::Leaked { error, cleanup }) = got else {
        panic!("{got:?}");
    };
    assert!(
        matches!(*error, BuildEnvironmentError::Store(_)),
        "{error:?}"
    );
    assert_eq!(cleanup.len(), 1, "{cleanup:?}");
    assert!(cleanup[0].contains("the layer is busy"), "{cleanup:?}");
    assert_eq!(h.replica.prepared_layers(), 1);
}

/// Review run 2 of #268, finding 4: a runner that reports a failing case
/// errored, whose cases never reach the tally. The single runs of the
/// fail, flaky and snapshot cases hold only an errored planted case, so
/// only an errored case counted as run refuses them.
#[test]
fn an_errored_case_that_never_reported_is_refused() {
    let mut script = sound();
    script.single_pipeline = Some(Pipeline {
        errors: true,
        silent: true,
        ..Pipeline::default()
    });
    let (h, report) = judged(script);
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::SingleSurfaces);
    assert!(detail.contains("never reported"), "{detail}");
    let refused = refused_runs(&h, &report);
    assert_eq!(refused.len(), 5, "{refused:?}");
    for (selection, detail) in &refused {
        assert!(detail.contains("never reported"), "{selection:?}: {detail}");
    }
}
