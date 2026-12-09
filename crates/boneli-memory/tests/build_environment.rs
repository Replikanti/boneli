//! `BuildEnvironment` and `OnboardRepo` end to end on the in-memory
//! adapters (ADR-072, D9): one test per outcome, and per judge rule one
//! test against a [`Pipeline`] that breaks exactly that rule.
//!
//! The memory replica's test runner reads a planted file line by line
//! (`pass`, `fail`, `flaky`, `snapshot`, `unhandled`), so the builder gets
//! runner templates in that form ([`memory_runner`]) instead of the
//! JavaScript ones.

use boneli_app::{
    AgentPolicy, BranchName, BuildEnvironment, BuildEnvironmentError, BuildReport, BuildRequest,
    BuildStore, CaseFailure, CaseOutcome, CatalogueImage, CheckoutId, CommitInfo, ContainerName,
    Egress, EgressError, EgressRecord, EgressSession, EnvironmentProposal, ExitStatus, FailureKind,
    Git, GitError, ImageExemption, ImageOrigin, Limits, OnboardRepo, OnboardRequest, PodLimits,
    ProposalReport, PulledExemption, Refusals, RelativePath, ReplicaConfig, RepoUrl, RunnerPlants,
    Source, SuiteRun, TestCase, TreePath,
};
use boneli_domain::{
    AttemptRefusal, Budget, BudgetDimension, BuildBudget, BuildCommand, BuildEvent, BuildOutcome,
    BuildStage, CommitSha, JudgeRule, Patch, PlantCase, PlantPod, PlantRun, PlantSelection,
    SuitePlan, TrialStep, UnreadablePath,
};
use boneli_memory::{
    GitCommit, MemoryBuildStore, MemoryEgress, MemoryEnvironmentAgent, MemoryEvidence, MemoryGit,
    MemoryReplica, Pipeline, ReplicaScript, Response, ScriptedFailure, SequentialIds, StepClock,
    Surface, Tree,
};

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
struct Harness {
    agent: MemoryEnvironmentAgent,
    replica: MemoryReplica,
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
    Harness {
        agent: MemoryEnvironmentAgent::new(responses),
        replica: MemoryReplica::new(configs).with_policy(policy()),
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
        BuildEnvironment {
            agent: &self.agent,
            replica: &self.replica,
            git: self.git.as_ref(),
            egress: self.egress.as_ref(),
            builds: &self.builds,
            evidence: &self.evidence,
            clock: &self.clock,
            ids: &self.ids,
        }
    }

    /// Runs the request and checks what every build must leave: no pod
    /// open, no layer prepared, and a log that replays to the build.
    fn run(&self, request: BuildRequest) -> BuildReport {
        let report = self.builder().run(request).expect("a finished build");
        assert_eq!(self.replica.open_pods(), 0, "every pod closed");
        assert_eq!(self.replica.prepared_layers(), 0, "every layer released");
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
/// and passes the flaky case.
#[test]
fn judge_refuses_a_rerun_baseline() {
    let mut script = sound();
    script.pipeline.reruns = true;
    script.single_pipeline = Some(Pipeline::default());
    let (_, report) = judged(script);
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::BaselineSurfaces);
    assert!(detail.contains("boneli plant flaky"), "{detail}");
}

/// A single-test command rerun on the same workspace: the first execution
/// marks the newest token, the one planted for this run, and the rerun
/// finds that mark and passes the flaky case. Older tokens, marked or not,
/// are never taken.
#[test]
fn judge_refuses_a_rerun_single_command() {
    let mut script = sound();
    script.single_pipeline = Some(Pipeline {
        reruns: true,
        ..Pipeline::default()
    });
    let (_, report) = judged(script);
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::SingleSurfaces);
    assert!(detail.contains("boneli plant flaky"), "{detail}");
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
        assert!(detail.contains(".seen"), "{detail}");
        // Every planted case came out as a sound run reports it: the only
        // runs refused are those whose token has no mark in the pod, one
        // per run that executes the flaky case under a copying command
        // (the suite's, then the single case's and the file's).
        let observed = observations(&h, &report);
        let refused: Vec<&String> = observed
            .iter()
            .filter_map(|o| match &o.run {
                PlantRun::Refused { detail } => Some(detail),
                _ => None,
            })
            .collect();
        assert!(refused.iter().all(|d| d.contains(".seen")), "{refused:?}");
        let expected = usize::from(suite) + 2 * usize::from(single);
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
