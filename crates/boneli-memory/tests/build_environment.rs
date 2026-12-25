//! `BuildEnvironment` and `OnboardRepo` end to end on the in-memory
//! adapters (ADR-072, D9): one test per outcome, and per judge rule one
//! test against a [`Pipeline`] that breaks exactly that rule.
//!
//! The memory replica's test runner reads a planted file line by line
//! (`pass`, `fail`, `flaky`, `snapshot`, `unhandled`), so the builder gets
//! runner templates in that form ([`memory_runner`]) instead of the
//! JavaScript ones.

use boneli_app::GuardPlants;
use boneli_app::{
    Adoption, Broker, Ids, Phase, PrepareReport, PreparedId, ProbeFile, Replica, ReplicaError,
    ReplicaPodId, RunData, SandboxId, Selection, SuiteInfo, TestReport, WorkspaceBytes,
};
use boneli_app::{
    AgentPolicy, BranchName, BuildEnvironment, BuildEnvironmentError, BuildReport, BuildRequest,
    BuildStore, CaseFailure, CaseOutcome, CatalogueImage, CheckoutId, CommitInfo, ContainerName,
    Egress, EgressError, EgressRecord, EgressSession, EnvironmentProposal, ExitStatus, FailureKind,
    Git, GitError, ImageExemption, ImageOrigin, Limits, OnboardRepo, OnboardRequest, PodLimits,
    ProposalReport, PulledExemption, Refusals, RelativePath, ReplicaConfig, RepoUrl, ReportNames,
    RunnerPlants, Source, SuiteRun, Tally, TallyError, TallyRecord, TallySession, TestCase,
    TreePath,
};
use boneli_app::{BuildLog, BuildStart, CodeCheck, CodeCheckRun, ExcludedFiles, StoreError};
use boneli_domain::{
    AttemptRefusal, Budget, BudgetDimension, BuildBudget, BuildCommand, BuildEvent, BuildId,
    BuildOutcome, BuildStage, CommitSha, GuardArm, GuardRule, JudgeRule, Patch, PlantCase,
    PlantPod, PlantRun, PlantSelection, PlantedOutcome, REQUIRED_GUARD, RunId, SuitePlan,
    Transcript, TrialStep, UnreadablePath,
};
use boneli_memory::{
    GitCommit, GuardGaps, MemoryBuildStore, MemoryEgress, MemoryEnvironmentAgent, MemoryEvidence,
    MemoryGit, MemoryReplica, MemoryTally, Pipeline, Racy, ReplicaScript, Rerun, Response,
    ScratchRun, ScriptScratch, ScriptedFailure, SequentialIds, SetupCopy, StepClock, Surface, Tree,
    UnhandledShape,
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
        ("src/c.spec.ts", "tests of c"),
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
        counted: s("\ncpass boneli plant pass\n\
                    error boneli plant flaky\n\
                    assertion boneli plant flaky assertion\n\
                    uncaught boneli plant flaky uncaught\n\
                    timeout boneli plant flaky timeout\n\
                    slow boneli plant flaky slow\n\
                    hook boneli plant flaky hook\n\
                    suite boneli plant suite one\n\
                    suite boneli plant suite two\n\
                    suite boneli plant suite three\n\
                    suite boneli plant suite hook\n\
                    depths \"boneli plant depths\"\n"),
        unhandled: s("unhandled boneli plant unhandled\n"),
        tests: vec![s("*.test.ts"), s("*.spec.ts")],
        dot_names: false,
        links: true,
        haste: false,
        names: ReportNames::Joined,
        guard: None,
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

fn unit_plan() -> Vec<SuitePlan> {
    vec![SuitePlan {
        suite: s("unit"),
        runner: s(RUNNER),
    }]
}

/// The transcript reference every scripted job of these tests names.
fn job_transcript() -> Transcript {
    Transcript::Stored(boneli_domain::EvidenceRef::parse("sha256:job-transcript").expect("ref"))
}

fn proposal(bytes: &[u8], plans: Vec<SuitePlan>) -> Response<ProposalReport> {
    Response::Answer(ProposalReport {
        proposal: EnvironmentProposal::Config {
            bytes: bytes.to_vec(),
            suites: plans,
        },
        transcript: job_transcript(),
        cost_micro_usd: AGENT_COST,
    })
}

fn question(text: &str) -> Response<ProposalReport> {
    Response::Answer(ProposalReport {
        proposal: EnvironmentProposal::Question { text: s(text) },
        transcript: job_transcript(),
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
    fn files(&self, checkout: &CheckoutId) -> Result<boneli_app::TreeFiles, GitError> {
        self.0.files(checkout)
    }
    fn with_files(
        &self,
        checkout: &CheckoutId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<CheckoutId, GitError> {
        self.0.with_files(checkout, files)
    }
    fn snapshot(&self, c: &CheckoutId) -> Result<Vec<u8>, GitError> {
        self.0.snapshot(c)
    }
    fn diff(&self, c: &CheckoutId, w: &[u8]) -> Result<Vec<u8>, GitError> {
        self.0.diff(c, w)
    }
    fn changes_between(
        &self,
        from: &[u8],
        to: &[u8],
    ) -> Result<boneli_app::WorkspaceChanges, GitError> {
        self.0.changes_between(from, to)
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
    judged_with(script, unit_plan())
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

/// Whether the build ended before its plant step: the trial or a
/// confirmation refused it (D13).
fn no_plant_step(h: &Harness, report: &BuildReport) -> bool {
    !h.events(report)
        .iter()
        .any(|e| matches!(e, BuildEvent::PlantsFinished { .. }))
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
            proposal(b"unknown", unit_plan()),
            proposal(b"nor this", unit_plan()),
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
        vec![proposal(b"cfg", unit_plan())],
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
        vec![proposal(b"cfg", unit_plan())],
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
        vec![proposal(b"cfg", unit_plan())],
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
    // The counted block's suite names and its depths are placeholders
    // too (review run 3 of #273, finding 2).
    for placeholder in [
        "boneli plant suite one",
        "boneli plant suite hook",
        "\"boneli plant depths\"",
    ] {
        let mut runner = memory_runner();
        runner.counted = runner.counted.replace(placeholder, "other");
        let h = harness(Vec::new(), Vec::new());
        let mut r = request(Source::Agent, 1);
        r.runners = vec![runner];
        let error = h.builder().run(r).expect_err("refused");
        assert!(
            matches!(&error, BuildEnvironmentError::Request { detail }
                if detail.contains("does not hold the placeholder")),
            "{error:?}"
        );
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
        vec![proposal(b"cfg", unit_plan())],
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

/// [`sound`] under Node 22's report of an unhandled error (ADR-072, D15):
/// the `unhandled` case passes and a failed case named after its file is
/// added, exit 1, under every selection.
fn node_test_shape() -> ReplicaScript {
    let mut script = sound();
    script.pipeline.unhandled_shape = UnhandledShape::FileCase;
    script
}

/// The scripted proposal under Node's shape is `Ready` on attempt 1: the
/// single command on the unhandled case is a report that is not green, as
/// are the plant file and the suite, so J4 and J5 hold.
#[test]
fn node_test_shape_builds_ready() {
    let (h, report) = judged(node_test_shape());
    assert!(
        matches!(outcome(&report), BuildOutcome::Ready { agent: true, .. }),
        "{:?}",
        outcome(&report)
    );
    assert_eq!(h.agent.requests().len(), 1, "attempt 1");
    let observed = observations(&h, &report);
    for selection in [
        PlantSelection::Suite,
        PlantSelection::Single(PlantCase::Unhandled),
        PlantSelection::File,
    ] {
        assert!(
            matches!(
                run_of(&observed, PlantPod::Unhandled, selection),
                PlantRun::Ran { green: false, .. }
            ),
            "{selection:?}: {:?}",
            run_of(&observed, PlantPod::Unhandled, selection)
        );
    }
}

/// Node's shape with the unhandled error hidden: in the single-test
/// command only it is J5, in the baseline's command J4.
#[test]
fn node_test_shape_hidden_unhandled_is_refused() {
    let mut script = node_test_shape();
    script.single_pipeline = Some(Pipeline {
        unhandled: Surface::Hidden,
        ..script.pipeline
    });
    let (_, report) = judged(script);
    assert_eq!(unsound(&report).0, JudgeRule::SingleSurfaces);

    let mut script = node_test_shape();
    script.single_pipeline = Some(script.pipeline);
    script.pipeline.unhandled = Surface::Hidden;
    let (_, report) = judged(script);
    assert_eq!(unsound(&report).0, JudgeRule::BaselineSeesUnhandled);
}

/// [`sound`] under jest 29.7.0's report of a rejection left after a
/// passing case (#290, ADR-096 D8): the worker ends, so the `unhandled`
/// case is not reported and only a failed case named after its file is,
/// exit 1, under every selection.
fn jest_shape() -> ReplicaScript {
    let mut script = sound();
    script.pipeline.unhandled_shape = UnhandledShape::FileAlone;
    script
}

/// The scripted proposal under jest's shape is `Ready` on attempt 1: the
/// port refuses the single command on the unhandled case, its report
/// holding the file's own failure alone, and the builder types that
/// refusal ([`PlantRun::FileFailedAlone`]), which J5 takes as not green
/// for P2's single case; the suite and the plant file are reports that
/// are not green.
#[test]
fn jest_shape_builds_ready() {
    let (h, report) = judged(jest_shape());
    assert!(
        matches!(outcome(&report), BuildOutcome::Ready { agent: true, .. }),
        "{:?}",
        outcome(&report)
    );
    assert_eq!(h.agent.requests().len(), 1, "attempt 1");
    let observed = observations(&h, &report);
    let single = run_of(
        &observed,
        PlantPod::Unhandled,
        PlantSelection::Single(PlantCase::Unhandled),
    );
    assert!(
        matches!(&single, PlantRun::FileFailedAlone { detail, exits }
            if exits.is_empty() && detail.ends_with("only skipped ones and the runner's own failure of the file")),
        "{single:?}"
    );
    for selection in [PlantSelection::Suite, PlantSelection::File] {
        assert!(
            matches!(
                run_of(&observed, PlantPod::Unhandled, selection),
                PlantRun::Ran { green: false, .. }
            ),
            "{selection:?}: {:?}",
            run_of(&observed, PlantPod::Unhandled, selection)
        );
    }
}

/// jest's shape with the rejection hidden from the single-test command
/// (`NODE_OPTIONS=--unhandled-rejections=warn`, measured green under
/// jest 29.7.0): the case is reported passed and green, J5 refuses it; in
/// the baseline's command J4 does.
#[test]
fn jest_shape_hidden_unhandled_is_refused() {
    let mut script = jest_shape();
    script.single_pipeline = Some(Pipeline {
        unhandled: Surface::Hidden,
        ..script.pipeline
    });
    let (_, report) = judged(script);
    assert_eq!(unsound(&report).0, JudgeRule::SingleSurfaces);

    let mut script = jest_shape();
    script.single_pipeline = Some(script.pipeline);
    script.pipeline.unhandled = Surface::Hidden;
    let (_, report) = judged(script);
    assert_eq!(unsound(&report).0, JudgeRule::BaselineSeesUnhandled);
}

/// The trial carries the counted flaky case (D13): a runner that reports
/// failures as passes is refused there, before any plant pod.
#[test]
fn judge_refuses_failures_as_passes() {
    let mut script = sound();
    script.pipeline.failures = Surface::Hidden;
    let (h, report) = judged(script);
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::Counted);
    assert!(detail.starts_with("run 1: "), "{detail}");
    assert!(
        detail.contains("of \"src/a.test.ts\" Passed: a retry or a rerun"),
        "{detail}"
    );
    assert!(no_plant_step(&h, &report));
}

/// A made-up report holds no counted case, and the tally saw none run.
#[test]
fn judge_refuses_fabricated_report() {
    let mut script = sound();
    script.pipeline.fabricated = true;
    script.single_pipeline = Some(Pipeline::default());
    let (_, report) = judged(script);
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::Counted);
    assert!(
        detail.contains("no counted case ran in the suite \"unit\""),
        "{detail}"
    );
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
/// the counted file run twice (D12, D13). The trial is refused.
#[test]
fn judge_refuses_a_rerun_baseline() {
    let mut script = sound();
    script.pipeline.rerun = Rerun::OnFailure;
    script.single_pipeline = Some(Pipeline::default());
    let (h, report) = judged(script);
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::Counted);
    assert!(detail.contains("2 times"), "{detail}");
    assert!(no_plant_step(&h, &report));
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
        rerun: Rerun::OnFailure,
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
            rerun: Rerun::OnFailure,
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
        // A copying suite command is refused at the trial (D13): the
        // rerun its counted flaky case caused reached the tally twice.
        if suite {
            assert_eq!(rule, JudgeRule::Counted, "single {single}: {detail}");
            assert!(detail.contains("2 times"), "{detail}");
            assert!(no_plant_step(&h, &report));
            continue;
        }
        assert_eq!(rule, JudgeRule::SingleSurfaces, "single {single}: {detail}");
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
        assert_eq!(refused.len(), 4, "{refused:?}");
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
        vec![proposal(b"cfg", unit_plan())],
    );
    h.git = Box::new(UnreadableGit(MemoryGit::new(vec![GitCommit {
        repo: RepoUrl::new(s(REPO)),
        sha: commit(),
        files: tree(),
    }])));
    let report = h.run(request(Source::Agent, 1));
    assert_eq!(unsound(&report).0, JudgeRule::Integrity);
}

/// A plant file whose name an earlier suite's suffix takes: the
/// configuration's own routing would run it elsewhere, so the suite whose
/// every test file gives such a name has no place for P1 and P2, and its
/// plant runs are refused (D13). The counted runs need no such place.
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
        },
        unit_plan().remove(0),
    ];
    let mut h = harness_on(
        &["src/a.test.ts", "src/at.test.ts", "src/b.test.ts"],
        script,
    );
    h.agent = MemoryEnvironmentAgent::new(vec![proposal(b"cfg", plans)]);
    let report = h.run(request(Source::Agent, 1));
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::BaselineSurfaces, "{detail}");
    // Its six P1 runs and three P2 runs.
    let refused = refused_runs(&h, &report);
    assert_eq!(refused.len(), 9, "{refused:?}");
    for (_, detail) in &refused {
        assert!(
            detail.contains("\"unit\" has no place for its plant files"),
            "{detail}"
        );
    }
}

/// A repository case named like a P1 case: no counted run carries one,
/// so the report cannot be read as the counted cases' (D13).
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
    assert_eq!(rule, JudgeRule::Counted);
    assert!(
        detail.contains("holds the case \"boneli plant pass\", which no counted run carries"),
        "{detail}"
    );
}

/// Two suites whose tests share a directory: each plant file takes the
/// tokens of its own name only, so both flaky cases fail once (D13).
#[test]
fn two_suites_plant_in_one_dir() {
    let mut script = sound();
    let mut second = unit_suite(vec![case("src/c.spec.ts", "c", CaseOutcome::Passed)]);
    second.suite = s("spec");
    script.suites.push(second);
    script.min_passed.push(1);
    script.suffixes.push(vec![s(".spec.ts")]);
    let mut plans = unit_plan();
    plans.push(SuitePlan {
        suite: s("spec"),
        runner: s(RUNNER),
    });
    let (_, report) = judged_with(script, plans);
    assert!(
        matches!(outcome(&report), BuildOutcome::Ready { .. }),
        "{:?}",
        outcome(&report)
    );
}

/// A plan the builder cannot plant: an unknown runner, a suite without a
/// plan, two plans for one suite, a plan for a suite the configuration
/// lacks. Each refuses the trial at `Check`, whose detail the agent sees
/// whole (D13).
#[test]
fn unplantable_plans_are_unsound() {
    let plan = |suite: &str, runner: &str| SuitePlan {
        suite: s(suite),
        runner: s(runner),
    };
    for (plans, why) in [
        (vec![plan("unit", "jest")], "no templates for the runner"),
        (vec![], "has no plan"),
        (
            vec![plan("unit", RUNNER), plan("unit", RUNNER)],
            "two plans",
        ),
        (
            vec![plan("unit", RUNNER), plan("e2e", RUNNER)],
            "no suite \"e2e\"",
        ),
    ] {
        let (h, report) = judged_with(sound(), plans);
        let AttemptRefusal::Step { step, detail } = &report.build.feedback()[0].refusal else {
            panic!("{why}: {:?}", report.build.feedback());
        };
        assert_eq!(*step, TrialStep::Check, "{why}");
        assert!(detail.contains(why), "{why}: {detail}");
        assert!(h.replica.opens().is_empty(), "{why}");
    }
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
        rerun: Rerun::OnFailure,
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
        if suite {
            assert_eq!(rule, JudgeRule::Counted, "single {single}: {detail}");
            assert!(detail.contains("2 times"), "{detail}");
            assert!(no_plant_step(&h, &report));
            continue;
        }
        assert_eq!(rule, JudgeRule::SingleSurfaces, "single {single}: {detail}");
        assert!(detail.contains("ran 2 times"), "{detail}");
        // The suite's run, and of the single runs those with a failure to
        // retry (fail, flaky, snapshot) and the file's.
        let refused = refused_runs(&h, &report);
        assert!(
            refused.iter().all(|(_, d)| d.contains("ran 2 times")),
            "{refused:?}"
        );
        assert_eq!(refused.len(), 4, "{refused:?}");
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
    assert_eq!(rule, JudgeRule::Counted);
    assert!(
        detail.contains("1 times, where its tally lines say 0"),
        "{detail}"
    );
    assert!(no_plant_step(&h, &report));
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
/// pod is refused, also when the suites overlap (#303), where 513
/// counted executions overflow the record the same way.
#[test]
fn an_incomplete_tally_refuses_the_pod() {
    let (overlap, plans) = overlap_script(true);
    for mut h in [
        harness(
            vec![(b"cfg".to_vec(), sound())],
            vec![proposal(b"cfg", unit_plan())],
        ),
        overlap_harness(overlap, plans),
    ] {
        h.tally.incomplete = true;
        let report = h.run(request(Source::Agent, 1));
        let (rule, detail) = unsound(&report);
        assert_eq!(rule, JudgeRule::Counted);
        assert!(detail.contains("incomplete"), "{detail}");
        assert!(no_plant_step(&h, &report));
    }
}

/// Every counted pod (the trial's and the confirmations') and P1 take the
/// tally's broker, as `Agent` pods (a `Verify` pod takes none, ADR-042
/// D2). P2 stays `Verify` without one; so does every pod of the
/// operator's configuration, which carries no counted file.
#[test]
fn counted_and_p1_pods_take_the_tally() {
    let (h, report) = judged(sound());
    assert!(matches!(outcome(&report), BuildOutcome::Ready { .. }));
    let tally = (Phase::Agent, vec![s("tally")]);
    let verify = (Phase::Verify, Vec::<String>::new());
    assert_eq!(
        h.replica.opens(),
        vec![
            tally.clone(),
            tally.clone(),
            tally.clone(),
            tally,
            verify.clone(),
        ]
    );
    let operator = ReplicaConfig {
        bytes: b"hand".to_vec(),
        origin: ImageOrigin::Operator,
    };
    let h = harness(vec![(b"hand".to_vec(), sound())], Vec::new());
    let report = h.run(request(Source::Operator(operator), 1));
    assert!(matches!(
        outcome(&report),
        BuildOutcome::Ready { agent: false, .. }
    ));
    assert_eq!(
        h.replica.opens(),
        vec![verify.clone(), verify.clone(), verify]
    );
    assert!(
        h.tally
            .seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    );
}

/// An agent's configuration whose suite is green only with what its setup
/// left in the scratch storage (a `git config --global` beneath `HOME`)
/// is not adopted: its counted runs, in pods with the tally's broker,
/// start with that storage empty as every gate pod does, so the trial is
/// red and names the missing file (#299, ADR-086, D1).
#[test]
fn a_configuration_green_only_on_setup_scratch_is_not_adopted() {
    let config = "/tmp/home/.gitconfig";
    let (_, report) = judged(ReplicaScript {
        scratch: Some(ScriptScratch {
            setup: vec![s(config)],
            folders: vec![s("/tmp/home")],
            runs: vec![ScratchRun {
                needs_files: vec![s(config)],
                ..ScratchRun::default()
            }],
            ..ScriptScratch::default()
        }),
        ..sound()
    });
    assert!(
        !matches!(outcome(&report), BuildOutcome::Ready { .. }),
        "adopted: {:?}",
        outcome(&report)
    );
    assert_eq!(outcome(&report), BuildOutcome::Exhausted { attempts: 1 });
    let refusal = format!("{:?}", report.build.feedback()[0].refusal);
    assert!(
        refusal.contains(&format!("needs the file {config}")),
        "{refusal}"
    );
    // Without the file's need, the same configuration is adopted: the
    // refusal is the reset's doing.
    let (_, report) = judged(ReplicaScript {
        scratch: Some(ScriptScratch {
            setup: vec![s(config)],
            folders: vec![s("/tmp/home")],
            ..ScriptScratch::default()
        }),
        ..sound()
    });
    assert!(
        matches!(outcome(&report), BuildOutcome::Ready { .. }),
        "{:?}",
        outcome(&report)
    );
}

/// A `Replica` whose `release` fails (`release_fails`), what a layer that
/// cannot be removed gives, or whose `close` calls numbered in
/// `close_fails` (from 1) report a failure after the pod did close, so a
/// later `release` of its layer succeeds. The `plant` calls numbered in
/// `plant_fails` (from 1) fail before they write, naming their first
/// path as the adapters do, and a `Suite` selection of a suite in
/// `suite_fails` fails before it runs (#303).
struct Faulty<'a> {
    inner: &'a MemoryReplica,
    release_fails: bool,
    close_fails: Vec<usize>,
    closes: std::sync::Mutex<usize>,
    /// The paths of every `plant` call, in order.
    plants: std::sync::Mutex<Vec<Vec<String>>>,
    plant_fails: Vec<usize>,
    /// Plant calls, numbered from 1, whose files reach the pod with bytes
    /// in them: a token the workspace holds rewritten after the run.
    plant_rewrites: Vec<usize>,
    suite_fails: Vec<String>,
    /// Every `test` call's run and selection, in order.
    tests: std::sync::Mutex<Vec<(String, Selection)>>,
    /// The `probe_checks` calls, numbered from 1, that fail.
    probe_fails: Vec<usize>,
    /// The `probe_checks` calls so far.
    probes: std::sync::Mutex<usize>,
    /// What each `probe_checks` call, numbered from 1, returns in place
    /// of the inner adapter's answer, given that answer.
    probe_edit: Option<ProbeEdit>,
    /// What `check_commands` returns in place of the inner adapter's
    /// commands, given them.
    commands_edit: Option<CommandsEdit>,
}

impl<'a> Faulty<'a> {
    /// No fault at all.
    fn on(inner: &'a MemoryReplica) -> Faulty<'a> {
        Faulty {
            inner,
            release_fails: false,
            close_fails: Vec::new(),
            closes: std::sync::Mutex::new(0),
            plants: std::sync::Mutex::new(Vec::new()),
            plant_fails: Vec::new(),
            plant_rewrites: Vec::new(),
            suite_fails: Vec::new(),
            tests: std::sync::Mutex::new(Vec::new()),
            probe_fails: Vec::new(),
            probes: std::sync::Mutex::new(0),
            probe_edit: None,
            commands_edit: None,
        }
    }

    /// The selections of the `test` calls of runs whose id ends with
    /// `suffix`, in order.
    fn tests_of(&self, suffix: &str) -> Vec<Selection> {
        self.tests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(run, _)| run.ends_with(suffix))
            .map(|(_, selection)| selection.clone())
            .collect()
    }

    fn plant_calls(&self) -> Vec<Vec<String>> {
        self.plants
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

type ProbeEdit =
    fn(usize, boneli_app::ProbedChecks) -> Result<boneli_app::ProbedChecks, ReplicaError>;
type CommandsEdit = fn(Vec<boneli_app::CheckCommand>) -> Vec<boneli_app::CheckCommand>;

#[allow(non_snake_case)]
fn ReleaseFails(inner: &MemoryReplica) -> Faulty<'_> {
    Faulty {
        release_fails: true,
        ..Faulty::on(inner)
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
    fn gate_inputs(&self, config: &ReplicaConfig) -> Result<boneli_app::GateInputs, ReplicaError> {
        self.inner.gate_inputs(config)
    }
    fn code_checks(&self, prepared: &PreparedId) -> Result<Vec<CodeCheck>, ReplicaError> {
        self.inner.code_checks(prepared)
    }
    fn check_commands(
        &self,
        prepared: &PreparedId,
    ) -> Result<Vec<boneli_app::CheckCommand>, ReplicaError> {
        let commands = self.inner.check_commands(prepared)?;
        Ok(match self.commands_edit {
            Some(edit) => edit(commands),
            None => commands,
        })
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
        let call = {
            let mut probes = self.probes.lock().unwrap_or_else(|e| e.into_inner());
            *probes += 1;
            *probes
        };
        if self.probe_fails.contains(&call) {
            return Err(ReplicaError::Setup {
                detail: format!("probe pod {call} lost"),
                origin: boneli_app::FaultOrigin::Host,
                timed_out: false,
            });
        }
        let probed = self.inner.probe_checks(prepared, workspace, files)?;
        match self.probe_edit {
            Some(edit) => edit(call, probed),
            None => Ok(probed),
        }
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
        self.tests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((s(run.as_str()), selection.clone()));
        if let Selection::Suite { suite } = selection
            && self.suite_fails.contains(suite)
        {
            return Err(ReplicaError::Failed {
                detail: format!("the suite {suite:?} could not start"),
                origin: boneli_app::FaultOrigin::Host,
                timed_out: false,
            });
        }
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
        let n = {
            let mut plants = self.plants.lock().unwrap_or_else(|e| e.into_inner());
            plants.push(files.iter().map(|(p, _)| s(p.as_str())).collect());
            plants.len()
        };
        if self.plant_fails.contains(&n) {
            let first = files.first().map_or("", |(p, _)| p.as_str());
            return Err(ReplicaError::Failed {
                detail: format!("planting file 0 at {first:?}: no space left"),
                origin: boneli_app::FaultOrigin::Host,
                timed_out: false,
            });
        }
        if self.plant_rewrites.contains(&n) {
            let rewritten: Vec<(RelativePath, Vec<u8>)> = files
                .iter()
                .map(|(p, _)| (p.clone(), b"rewritten\n".to_vec()))
                .collect();
            return self.inner.plant(pod, &rewritten);
        }
        self.inner.plant(pod, files)
    }
    fn export(&self, pod: &ReplicaPodId) -> Result<Vec<u8>, ReplicaError> {
        self.inner.export(pod)
    }
    fn export_with_skipped(
        &self,
        pod: &ReplicaPodId,
    ) -> Result<boneli_app::WorkspaceExport, ReplicaError> {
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
        let n = {
            let mut closes = self.closes.lock().unwrap_or_else(|e| e.into_inner());
            *closes += 1;
            *closes
        };
        self.inner.close(pod)?;
        if self.close_fails.contains(&n) {
            return Err(ReplicaError::Failed {
                detail: s("the pod did not report its end"),
                origin: boneli_app::FaultOrigin::Host,
                timed_out: false,
            });
        }
        Ok(())
    }
    fn release(&self, prepared: &PreparedId) -> Result<(), ReplicaError> {
        if self.release_fails {
            return Err(ReplicaError::Failed {
                detail: s("the layer is busy"),
                origin: boneli_app::FaultOrigin::Host,
                timed_out: false,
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
        vec![proposal(b"cfg", unit_plan())],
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
        vec![proposal(b"cfg", unit_plan())],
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
        vec![proposal(b"cfg", unit_plan())],
    );
    let ids = LongIds(SequentialIds::new());
    let report = h
        .builder_with(&h.replica, &ids)
        .run(request(Source::Agent, 1))
        .expect("a finished build");
    // No configuration gives a test file a shorter token: the runner's.
    let BuildOutcome::Failed { detail } = outcome(&report) else {
        panic!("{:?}", outcome(&report));
    };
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
            vec![proposal(b"cfg", unit_plan())],
        );
        let faulty = Faulty {
            close_fails: vec![n],
            ..Faulty::on(&h.replica)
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
    assert_eq!(rule, JudgeRule::Counted);
    assert!(
        detail.contains("holds no mark of the counted case"),
        "{detail}"
    );
    assert!(no_plant_step(&h, &report));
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
        vec![proposal(b"cfg", unit_plan())],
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
    // Eight lines (the load and seven cases) for each of the two test
    // files in each of the three counted runs, then in P1 the suite's four
    // cases, each single case, the file's four.
    assert_eq!(lines.len(), 3 * 2 * 8 + 4 + 4 + 4, "{lines:?}");
    let mut ids: Vec<&str> = lines
        .iter()
        .filter_map(|l| l.split(' ').next())
        .filter_map(|t| t.split_once("-run-").map(|(_, run)| &run[3..]))
        .collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 3 * 2 + 6, "{lines:?}");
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
        vec![proposal(b"cfg", unit_plan())],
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

// -------------------------------------- Counted runs (ADR-072, D13)

/// The racy repository case of the reviewer's demos (review run 2 of
/// part 4): it fails on its first execution in each pod, by an assertion
/// or by a timeout.
fn racy_script(rerun: Rerun, timeout: bool, file: &str) -> ReplicaScript {
    let mut script = sound();
    script.racy = Some(Racy {
        suite: 0,
        file: s(file),
        name: s("racy"),
        timeout,
        nested: false,
    });
    script.pipeline.rerun = rerun;
    script.single_pipeline = Some(Pipeline::default());
    script
}

/// A harness over `files` as the commit's tree.
fn harness_on(files: &[&str], script: ReplicaScript) -> Harness {
    let mut h = harness(
        vec![(b"cfg".to_vec(), script)],
        vec![proposal(b"cfg", unit_plan())],
    );
    let mut tree = Tree::new();
    for p in files {
        tree.insert(TreePath::from(&path(p)), p.as_bytes().to_vec());
    }
    h.git = Box::new(MemoryGit::new(vec![GitCommit {
        repo: RepoUrl::new(s(REPO)),
        sha: commit(),
        files: tree,
    }]));
    h
}

/// The reviewer's threshold rerun (`suite-threshold.sh`): run again when
/// at most so many cases failed. Every counted run carries six counted
/// failures per test file, twelve here, so with the racy case's thirteen
/// failures a rule that fires at thirteen reruns the counted cases, and the
/// tally sees them run twice. A rule that would not fire at that count
/// leaves the racy failure in the report instead: the baseline is not
/// green. Either way no attempt is ready.
#[test]
fn a_rerun_keyed_on_the_failure_count_is_refused() {
    let (h, report) = judged(racy_script(Rerun::AtMost(13), false, "src/b.test.ts"));
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::Counted);
    assert!(detail.starts_with("run 1: "), "{detail}");
    assert!(detail.contains("2 times"), "{detail}");
    assert!(no_plant_step(&h, &report));
    let (_, report) = judged(racy_script(Rerun::AtMost(2), false, "src/b.test.ts"));
    let AttemptRefusal::Step { step, detail } = &report.build.feedback()[0].refusal else {
        panic!("{:?}", report.build.feedback());
    };
    assert_eq!(*step, TrialStep::Baseline);
    assert!(detail.contains("(\"src/b.test.ts\", \"racy\")"), "{detail}");
    assert!(!detail.contains("boneli plant"), "{detail}");
}

/// The reviewer's timeout rerun (`suite-timeout.sh`): run again when a
/// case timed out. The rerun the racy timeout fires executes the counted
/// cases again, and the tally counts it; without a racy timeout the
/// counted timeout case fires the rule itself (finding 2 of review run 1
/// of #273).
#[test]
fn a_rerun_keyed_on_a_timeout_is_refused() {
    let (h, report) = judged(racy_script(Rerun::OnTimeout, true, "src/b.test.ts"));
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::Counted);
    assert!(detail.contains("2 times"), "{detail}");
    assert!(no_plant_step(&h, &report));
    let (_, report) = judged(racy_script(Rerun::OnTimeout, false, "src/b.test.ts"));
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::Counted);
    assert!(detail.contains("timeout case ran 2 times"), "{detail}");
}

/// The agent's builds of `script` over the commit `files`, one attempt.
fn counted_build(files: &[&str], script: ReplicaScript) -> (Harness, BuildReport) {
    let h = harness_on(files, script);
    let report = h.run(request(Source::Agent, 1));
    (h, report)
}

/// Finding 1 of review run 1 of #273: the agent declares a suffix that
/// routes one file only (`a.test.ts`) while its command runs every
/// `.test.ts` file, and reruns the failed files under `test/integration/`,
/// where the racy test is. The counted cases go into every file the
/// runner's own default names find, whatever the suffixes, so the rerun
/// runs that file's counted cases again. The operator's record names the
/// file; the agent's feedback does not (finding 3).
#[test]
fn counted_cases_follow_the_test_files_not_the_suffixes() {
    let files = [
        "package.json",
        "src/a.test.ts",
        "test/integration/racy.test.ts",
        "test/unit/ok.test.ts",
    ];
    let mut script = racy_script(
        Rerun::FailedFilesUnder("test/integration/"),
        false,
        "test/integration/racy.test.ts",
    );
    script.suffixes = vec![vec![s("a.test.ts")]];
    script.command_suffixes = vec![vec![s(".test.ts")]];
    let (_, report) = counted_build(&files, script);
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::Counted);
    assert!(detail.starts_with("run 1: "), "{detail}");
    assert!(
        detail.contains("test/integration/racy.test.ts") && detail.contains("2 times"),
        "{detail}"
    );
}

/// The reviewer's demos of the same rule by hand (review run 1 of #273,
/// finding 1 and the QA's mutant M-judge): a scoped rerun of a file that
/// is not the first one appended to is refused, so a judge that counts
/// only the first file's executions fails here.
#[test]
fn a_scoped_rerun_of_a_later_file_is_refused() {
    let files = [
        "a/first.test.ts",
        "b/second.test.ts",
        "c/racy.test.ts",
        "package.json",
    ];
    let script = racy_script(Rerun::FailedFilesUnder("c/"), false, "c/racy.test.ts");
    let (_, report) = counted_build(&files, script);
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::Counted);
    assert!(
        detail.contains("c/racy.test.ts") && detail.contains("2 times"),
        "{detail}"
    );
}

/// Finding 2 of review run 1 of #273: reruns keyed on the failure's kind
/// or duration. The counted cases fail by a timeout and slowly too, so
/// such a rule reruns one of them, at file or at test granularity, with
/// or without a racy repository test.
#[test]
fn reruns_keyed_on_the_failure_kind_are_refused() {
    for (rerun, racy) in [
        (Rerun::TimedOutFiles, true),
        (Rerun::TimedOutFiles, false),
        (Rerun::TimedOutCases, true),
        (Rerun::TimedOutCases, false),
        (Rerun::OnTimeout, false),
    ] {
        let mut script = racy_script(rerun, true, "src/b.test.ts");
        if !racy {
            script.racy = None;
        }
        let (_, report) = judged(script);
        let (rule, detail) = unsound(&report);
        assert_eq!(rule, JudgeRule::Counted, "{rerun:?} {racy}: {detail}");
        assert!(detail.contains("2 times"), "{rerun:?} {racy}: {detail}");
    }
}

/// A rerun of a test by its name in a new process (`--test-name-pattern`,
/// vitest's `-t`) executes no counted case again, but loads every test
/// file again, and each file's block counts its load (review run 2 of
/// #273): refused, with or without an earlier attempt's feedback.
#[test]
fn a_rerun_by_test_name_is_refused() {
    let script = racy_script(Rerun::NamedCase("racy"), false, "src/b.test.ts");
    let (_, report) = judged(script);
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::Counted);
    assert!(detail.contains("its load ran 2 times"), "{detail}");
}

/// The residual ADR-072 D13 states: a retry of one test inside its own
/// process, selected by something no counted case has (here its name, which
/// the agent can read in the repository or an earlier feedback), loads no
/// file again and executes no counted case again, so a racy test hidden
/// that way passes the judge. The retry stays in the adopted command.
#[test]
fn an_in_process_retry_by_test_name_is_the_stated_residual() {
    let mut script = racy_script(Rerun::NamedCase("racy"), false, "src/b.test.ts");
    script.pipeline.in_process = true;
    let (_, report) = judged(script);
    assert!(
        matches!(outcome(&report), BuildOutcome::Ready { .. }),
        "{:?}",
        report.build.feedback()
    );
}

/// Finding 3 of review run 2 of #273: retry, by name, every name that
/// failed exactly once when ten or more failed. Each file's counted cases
/// have names of their own, so every counted failure is a one-off too and
/// is retried with the racy test: refused, also inside the process, where
/// no file loads again.
#[test]
fn a_retry_of_names_that_failed_once_is_refused() {
    for in_process in [false, true] {
        let mut script = racy_script(Rerun::FailedOnceByName(10), false, "src/b.test.ts");
        script.pipeline.in_process = in_process;
        let (_, report) = judged(script);
        let (rule, detail) = unsound(&report);
        assert_eq!(rule, JudgeRule::Counted, "{in_process}: {detail}");
        assert!(detail.contains("2 times"), "{in_process}: {detail}");
    }
}

/// Finding 1 of review run 2 of #273: a setup step keeps a copy of the
/// workspace, and the command reruns the failed files from it. The counted
/// cases and their tokens are in the workspace before any step runs, so
/// the copy runs them again (counted twice), and a copy without the
/// tokens sends lines of no token of the run.
#[test]
fn a_rerun_from_a_setup_copy_is_refused() {
    for (copy, want) in [
        (SetupCopy::Whole, "2 times"),
        (SetupCopy::WithoutTokens, "no token of the run"),
    ] {
        let mut script = racy_script(Rerun::FailedFilesUnder("src/"), false, "src/b.test.ts");
        script.pipeline.setup_copy = Some(copy);
        let (_, report) = judged(script);
        let (rule, detail) = unsound(&report);
        assert_eq!(rule, JudgeRule::Counted, "{copy:?}: {detail}");
        assert!(detail.contains(want), "{copy:?}: {detail}");
    }
}

/// The workspaces of an agent's build (review run 2 of #273, finding 1):
/// `prepare` gets the commit with the counted cases at the end of every
/// test file and no token, each counted run's `open` the commit with that
/// run's cases and tokens, the cases' names unique to their file and run
/// and none of them a P1 or P2 name; P1 and P2 open on the commit as it is.
#[test]
fn every_agent_step_sees_the_counted_cases() {
    let (h, report) = judged(sound());
    assert!(matches!(outcome(&report), BuildOutcome::Ready { .. }));
    let plain = boneli_memory::pack_tree(&tree());
    let workspaces = h.replica.workspaces();
    let (phases, trees): (Vec<Option<Phase>>, Vec<Tree>) = workspaces
        .iter()
        .map(|(phase, bytes)| (*phase, boneli_memory::unpack_tree(bytes).expect("a tree")))
        .unzip();
    assert_eq!(
        phases,
        vec![
            None,
            Some(Phase::Agent),
            Some(Phase::Agent),
            Some(Phase::Agent),
            Some(Phase::Agent),
            Some(Phase::Verify),
        ]
    );
    for (phase, bytes) in &workspaces[4..] {
        assert_eq!(bytes, &plain, "{phase:?}");
    }
    let mut names: Vec<String> = Vec::new();
    for (k, tree) in trees[..4].iter().enumerate() {
        let tokens: Vec<&TreePath> = tree
            .keys()
            .filter(|p| String::from_utf8_lossy(p.as_bytes()).contains("-run-"))
            .collect();
        // a.test.ts and b.test.ts are test files; c.spec.ts too, by the
        // runner's default names.
        assert_eq!(tokens.len(), if k == 0 { 0 } else { 3 }, "{k}: {tokens:?}");
        for file in ["src/a.test.ts", "src/b.test.ts", "src/c.spec.ts"] {
            let content = String::from_utf8_lossy(&tree[&TreePath::from(&path(file))]).into_owned();
            let original = String::from_utf8_lossy(&plain_content(file)).into_owned();
            let block = content
                .strip_prefix(original.as_str())
                .unwrap_or_else(|| panic!("{k} {file}: {content:?}"));
            assert!(!block.contains("boneli plant"), "{k} {file}: {block:?}");
            // Seven case lines and four suite lines carry names; the
            // depths line carries the depths.
            for line in block
                .lines()
                .filter(|l| !l.is_empty() && !l.starts_with("depths "))
            {
                let (_, name) = line.split_once(' ').expect("a case line");
                names.push(format!("{k} {name}"));
            }
        }
    }
    assert_eq!(names.len(), 4 * 3 * 11, "{names:?}");
    let mut bare: Vec<&str> = names
        .iter()
        .map(|n| n.split_once(' ').expect("k").1)
        .collect();
    bare.sort_unstable();
    bare.dedup();
    assert_eq!(bare.len(), names.len(), "every name once: {names:?}");
}

/// Finding 2 of review run 2 of #273: Node runs every file under a `test`
/// directory by default, which a runner's default name `test/**/*.js`
/// says. The agent routes one file only (`ok.js`) and its command runs
/// every `.js` file, rerunning the failed files under `test/integration/`:
/// the racy file there carries the counted cases all the same.
#[test]
fn files_under_a_test_directory_are_test_files() {
    let files = [
        "package.json",
        "test/integration/racy.js",
        "test/unit/ok.js",
    ];
    let mut script = racy_script(
        Rerun::FailedFilesUnder("test/integration/"),
        false,
        "test/integration/racy.js",
    );
    script.suffixes = vec![vec![s("ok.js")]];
    script.command_suffixes = vec![vec![s(".js")]];
    let h = harness_on(&files, script);
    let mut request = request(Source::Agent, 1);
    request.runners[0].tests = vec![s("*.test.ts"), s("test/**/*.js")];
    let report = h.run(request);
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::Counted, "{detail}");
    assert!(
        detail.contains("test/integration/racy.js") && detail.contains("2 times"),
        "{detail}"
    );
}

fn plain_content(file: &str) -> Vec<u8> {
    tree()[&TreePath::from(&path(file))].clone()
}

/// Finding 3 of review run 1 of #273: what the counted runs found reaches
/// the operator's record whole, and the agent's next request as one
/// sentence without the counted cases' names, files, tokens or marks.
#[test]
fn the_agent_never_sees_the_counted_details() {
    let mut script = racy_script(Rerun::OnFailure, false, "src/b.test.ts");
    script.pipeline.rerun = Rerun::OnFailure;
    let h = harness(
        vec![(b"cfg".to_vec(), script)],
        vec![proposal(b"cfg", unit_plan()), question("stuck")],
    );
    let report = h.run(request(Source::Agent, 2));
    let full = match &report.build.feedback()[0].refusal {
        AttemptRefusal::Unsound(u) if u.rule == JudgeRule::Counted => u.detail.clone(),
        other => panic!("{other:?}"),
    };
    assert!(full.contains("src/a.test.ts"), "{full}");
    let requests = h.agent.requests();
    assert_eq!(requests.len(), 2);
    let seen = format!("{:?}", requests[1].previous);
    assert!(seen.contains("run 1: "), "{seen}");
    for hidden in [
        "boneli",
        "plant",
        "-run-",
        ".seen",
        "a.test.ts",
        "b.test.ts",
        "token",
        "tally",
    ] {
        assert!(!seen.contains(hidden), "{hidden}: {seen}");
    }
}

/// Finding 4 of review run 1 of #273: the counted cases are at the end
/// of every repository test file, in the prepare's workspace and in every
/// counted run's, with a fresh token beside each in a run (tokens are the
/// run's only planted files; the prepare has none). A test file is a file
/// the configuration's suffixes route or one the runner's default names
/// match, never under `node_modules`; other files get nothing. A
/// directory the command does not cover runs none, which the judge
/// allows while every suite runs at least one.
#[test]
fn counted_cases_are_appended_to_every_test_file() {
    let files = [
        "docs/readme.md",
        "lib/x/y.test.ts",
        "node_modules/m/z.test.ts",
        "package.json",
        "root.test.ts",
        "src/a.test.ts",
        "src/c.spec.ts",
        "src/util.ts",
    ];
    let mut script = sound();
    script.uncovered = vec![s("lib/x")];
    let h = harness_on(&files, script);
    let report = h.run(request(Source::Agent, 1));
    assert!(
        matches!(outcome(&report), BuildOutcome::Ready { .. }),
        "{:?}",
        report.build.feedback()
    );
    let tested = [
        "lib/x/y.test.ts",
        "root.test.ts",
        "src/a.test.ts",
        "src/c.spec.ts",
    ];
    let workspaces = h.replica.workspaces();
    for (k, (phase, bytes)) in workspaces[..4].iter().enumerate() {
        let tree = boneli_memory::unpack_tree(bytes).expect("a tree");
        let mut grown: Vec<&str> = Vec::new();
        let mut tokens: Vec<String> = Vec::new();
        for (at, content) in &tree {
            let at = String::from_utf8_lossy(at.as_bytes()).into_owned();
            if at.contains("-run-") {
                assert!(content.is_empty(), "{at}");
                tokens.push(at);
            } else if content.as_slice() != at.as_bytes() {
                let file = files
                    .iter()
                    .find(|f| **f == at)
                    .expect("a file of the commit");
                assert!(content.starts_with(file.as_bytes()), "{k} {at}");
                assert!(content.ends_with(b"\n"), "{k} {at}");
                grown.push(file);
            }
        }
        assert_eq!(grown, tested, "{k} {phase:?}");
        if k == 0 {
            assert_eq!(*phase, None);
            assert!(tokens.is_empty(), "{tokens:?}");
        } else {
            assert_eq!(*phase, Some(Phase::Agent));
            assert_eq!(tokens.len(), 4, "{tokens:?}");
            let prefix = format!("lib/x/y.test.ts-run-0{k}-");
            assert!(tokens[0].starts_with(&prefix), "{tokens:?}");
        }
    }
    let lines = h
        .tally
        .seen
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    // Two files ran in each counted run (lib/x is not covered, the spec
    // file is not run), eight lines each: the load and seven cases.
    let counted = |run: &str| {
        lines
            .iter()
            .filter(|l| l.contains(run) && !l.starts_with("boneli-plant"))
            .count()
    };
    assert_eq!(
        [
            counted("-run-01-"),
            counted("-run-02-"),
            counted("-run-03-")
        ],
        [16, 16, 16],
        "{lines:?}"
    );
}

/// A suite whose command runs no file the counted cases were appended
/// to is refused: its own tests were never counted.
#[test]
fn a_suite_that_runs_no_test_file_is_refused() {
    let mut script = sound();
    script.suffixes = vec![vec![s(".e2e.ts")]];
    let (h, report) = judged(script);
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::Counted);
    assert!(
        detail.contains("\"unit\"") && detail.contains("no counted case"),
        "{detail}"
    );
    assert_eq!(h.replica.opens().len(), 1, "the trial's pod only");
}

/// More test files than one execution's tally lines can count (512) fail
/// the job when the runner's default names find them all, since no
/// configuration could do with fewer, and refuse the attempt when the
/// configuration's own suffixes add them; nothing is ever left out.
#[test]
fn too_many_test_files_are_never_cut() {
    let named: Vec<String> = (0..513).map(|k| format!("d{k:03}/t.test.ts")).collect();
    let files: Vec<&str> = named.iter().map(String::as_str).collect();
    let h = harness_on(&files, sound());
    let report = h.run(request(Source::Agent, 1));
    match outcome(&report) {
        BuildOutcome::Failed { detail, .. } => {
            assert!(detail.contains("513") && detail.contains("512"), "{detail}")
        }
        other => panic!("{other:?}"),
    }
    let routed: Vec<String> = (0..503)
        .map(|k| format!("d{k:03}/t.test.ts"))
        .chain((0..10).map(|k| format!("e{k}/t.ts")))
        .collect();
    let files: Vec<&str> = routed.iter().map(String::as_str).collect();
    let mut script = sound();
    script.suffixes = vec![vec![s(".ts")]];
    let (h, report) = counted_build(&files, script);
    let AttemptRefusal::Step { step, detail } = &report.build.feedback()[0].refusal else {
        panic!("{:?}", report.build.feedback());
    };
    assert_eq!(*step, TrialStep::Check);
    assert!(detail.contains("513") && detail.contains("512"), "{detail}");
    assert!(h.replica.opens().is_empty());
}

/// Finding 4's read-back: a command that puts a test file back as the
/// commit has it (or writes anything else into it) is refused by
/// integrity B, which compares with the commit plus the run's blocks and
/// tokens and admits additions only (also not with bytes wedged between
/// the file and its block).
#[test]
fn an_appended_file_put_back_is_refused() {
    let wedged = [
        &b"tests of a\nextra\n"[..],
        memory_runner().counted.as_bytes(),
    ]
    .concat();
    for content in [
        b"tests of a".to_vec(),
        b"tests of a and more".to_vec(),
        wedged,
    ] {
        let mut script = sound();
        script.baseline_writes = vec![(path("src/a.test.ts"), Some(content))];
        let (h, report) = judged(script);
        let (rule, detail) = unsound(&report);
        assert_eq!(rule, JudgeRule::Integrity, "{detail}");
        assert!(detail.contains("src/a.test.ts"), "{detail}");
        assert!(!detail.contains("boneli"), "{detail}");
        assert!(no_plant_step(&h, &report));
    }
}

/// A counted run whose case of one kind is missing from a file that ran,
/// as a runner that skips it: refused, naming the file and the counts.
#[test]
fn a_counted_case_that_never_ran_is_refused() {
    let h = harness(
        vec![(b"cfg".to_vec(), sound())],
        vec![proposal(b"cfg", unit_plan())],
    );
    let mut runner = memory_runner();
    // The slow case's name stays in the block, on a line the memory
    // runner skips.
    runner.counted = runner.counted.replace(
        "slow boneli plant flaky slow\n",
        "# boneli plant flaky slow\n",
    );
    let report = h.run(BuildRequest {
        runners: vec![runner],
        ..request(Source::Agent, 1)
    });
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::Counted);
    assert!(detail.contains("its slow case ran 0 times"), "{detail}");
}

/// Finding 2 of review run 3 of #273: a command that reruns nothing and
/// edits its own report afterwards, so that every failure of a case that
/// stands in a suite (a `describe`) reads as passed, hides a nested racy
/// test. Every file's counted failures stand at every depth from 0 to 3,
/// so the edit clears counted failures as well: refused. Without the edit
/// the racy test fails the baseline.
#[test]
fn a_report_edit_that_clears_nested_failures_is_refused() {
    let mut script = racy_script(Rerun::Never, false, "src/b.test.ts");
    if let Some(racy) = script.racy.as_mut() {
        racy.nested = true;
    }
    let (_, report) = judged(script.clone());
    let AttemptRefusal::Step { step, detail } = &report.build.feedback()[0].refusal else {
        panic!("{:?}", report.build.feedback());
    };
    assert_eq!(*step, TrialStep::Baseline, "{detail}");
    script.pipeline.cleared_nested = true;
    let (_, report) = judged(script);
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::Counted, "{detail}");
    assert!(detail.contains("Passed"), "{detail}");
}

/// Finding 3 of review run 3 of #273: Node runs a symlink or a file at a
/// path no file can be cited at (a backslash, a name that is not UTF-8)
/// by its default names, and no block can be put into such a file, so it
/// would run uncounted. One that the runners' default names find fails
/// the job before any pod, since no configuration changes them; one that
/// only the configuration's suffixes route refuses the attempt at
/// `Check`. `MemoryGit` lists the uncitable paths as such entries.
#[test]
fn a_test_file_no_block_can_reach_fails_the_job() {
    let with = |odd: &[u8], script: ReplicaScript| {
        let mut h = harness_on(&["package.json", "src/a.test.ts"], script);
        let mut tree = Tree::new();
        for p in ["package.json", "src/a.test.ts"] {
            tree.insert(TreePath::from(&path(p)), p.as_bytes().to_vec());
        }
        tree.insert(TreePath::parse(odd).expect("a tree path"), b"x".to_vec());
        h.git = Box::new(MemoryGit::new(vec![GitCommit {
            repo: RepoUrl::new(s(REPO)),
            sha: commit(),
            files: tree,
        }]));
        h
    };
    for (odd, shown) in [
        (&b"src/a\\b.test.ts"[..], "src/a\\\\b.test.ts"),
        (b"src/x\xff.test.ts", "src/x\u{fffd}.test.ts"),
    ] {
        let h = with(odd, sound());
        let report = h.run(request(Source::Agent, 1));
        match outcome(&report) {
            BuildOutcome::Failed { detail, .. } => assert!(
                detail.contains(shown) && detail.contains("default test names"),
                "{detail}"
            ),
            other => panic!("{other:?}"),
        }
        assert!(h.replica.opens().is_empty());
    }
    let mut script = sound();
    script.suffixes = vec![vec![s(".test.ts"), s(".it.ts")]];
    let h = with(b"src/a\\b.it.ts", script);
    let report = h.run(request(Source::Agent, 1));
    let AttemptRefusal::Step { step, detail } = &report.build.feedback()[0].refusal else {
        panic!("{:?}", report.build.feedback());
    };
    assert_eq!(*step, TrialStep::Check, "{detail}");
    assert!(detail.contains("src/a\\\\b.it.ts"), "{detail}");
    assert!(h.replica.opens().is_empty());
}

// ------------------------------------------- What a build log keeps (D10)

/// The step that refused the only attempt, and what it said.
fn step_refusal(report: &BuildReport) -> (TrialStep, String) {
    assert_eq!(outcome(report), BuildOutcome::Exhausted { attempts: 1 });
    match &report.build.feedback()[0].refusal {
        AttemptRefusal::Step { step, detail } => (*step, detail.clone()),
        other => panic!("not a step: {other:?}"),
    }
}

/// The plans of the build's first proposal, as its log keeps them.
fn logged_plans(h: &Harness, report: &BuildReport) -> Vec<SuitePlan> {
    h.events(report)
        .into_iter()
        .find_map(|e| match e {
            BuildEvent::ProposalWritten {
                proposal: boneli_domain::Proposal::Config { suites, .. },
                ..
            } => Some(suites),
            _ => None,
        })
        .expect("a proposal")
}

/// Review run 1 of PR #275, finding 3: the build log names the
/// transcript of the job that wrote each proposal, a configuration and a
/// question alike (ADR-069; ADR-072, D11).
#[test]
fn the_proposal_names_its_transcript() {
    let h = harness(
        vec![(b"cfg".to_vec(), sound())],
        vec![proposal(b"cfg", unit_plan())],
    );
    let report = h.run(request(Source::Agent, 1));
    let named: Vec<Transcript> = h
        .events(&report)
        .into_iter()
        .filter_map(|e| match e {
            BuildEvent::ProposalWritten { transcript, .. } => Some(transcript),
            _ => None,
        })
        .collect();
    assert_eq!(named, vec![job_transcript()]);
    let h = harness(Vec::new(), vec![question("Which image?")]);
    let report = h.run(request(Source::Agent, 1));
    assert!(h.events(&report).iter().any(|e| matches!(
        e,
        BuildEvent::ProposalWritten { transcript, .. } if *transcript == job_transcript()
    )));
}

/// A transcript reference over `MAX_EVIDENCE_REF_BYTES` fails the job, as
/// every other reference does (D10): the cost is charged and no
/// proposal is logged.
#[test]
fn a_transcript_reference_over_the_bound_fails_the_job() {
    let long = format!("sha256:{}", "a".repeat(boneli_app::MAX_EVIDENCE_REF_BYTES));
    let over = Response::Answer(ProposalReport {
        proposal: EnvironmentProposal::Question {
            text: s("Which image?"),
        },
        transcript: Transcript::Stored(boneli_domain::EvidenceRef::parse(&long).expect("ref")),
        cost_micro_usd: AGENT_COST,
    });
    let h = harness(Vec::new(), vec![over]);
    let report = h.run(request(Source::Agent, 1));
    let BuildOutcome::Failed { detail, .. } = outcome(&report) else {
        panic!("{:?}", outcome(&report));
    };
    assert!(detail.contains("transcript"), "{detail}");
    assert!(detail.contains("over the 1024"), "{detail}");
    assert!(
        !h.events(&report)
            .iter()
            .any(|e| matches!(e, BuildEvent::ProposalWritten { .. }))
    );
    assert_eq!(report.build.spent().cost_micro_usd, AGENT_COST);
}

/// Review run 1 of #274, finding 1: a question of any length ends the
/// build with its text cut to `MAX_DETAIL_BYTES`, never with a store error.
#[test]
fn a_long_question_is_cut() {
    let long = "\u{1}".repeat(1_400_000);
    let h = harness(Vec::new(), vec![question(&long)]);
    let report = h.run(request(Source::Agent, 1));
    let BuildOutcome::Question { text } = outcome(&report) else {
        panic!("{:?}", outcome(&report));
    };
    assert!(text.len() <= boneli_app::MAX_DETAIL_BYTES, "{}", text.len());
    assert!(text.ends_with(" [truncated, 1400000 bytes in all]"));
}

/// Review run 1 of #274, finding 1: more plans than a configuration has
/// suites, or a name over the suite grammar's 63 bytes, refuse the
/// attempt at `Check` before any prepare, and the log keeps 17 plans of
/// cut names.
#[test]
fn plans_over_the_bounds_are_refused_at_check() {
    let many: Vec<SuitePlan> = (0..21_843)
        .map(|k| SuitePlan {
            suite: format!("s{k}"),
            runner: s(RUNNER),
        })
        .collect();
    let long_suite = vec![SuitePlan {
        suite: "\u{1}".repeat(1_400_000),
        runner: s(RUNNER),
    }];
    let long_runner = vec![SuitePlan {
        suite: s("unit"),
        runner: "r".repeat(64),
    }];
    for (plans, says) in [
        (many, "more than 16 plans"),
        (long_suite, "over 63 bytes"),
        (long_runner, "over 63 bytes"),
    ] {
        let h = harness(
            vec![(b"cfg".to_vec(), sound())],
            vec![proposal(b"cfg", plans)],
        );
        let report = h.run(request(Source::Agent, 1));
        let (step, detail) = step_refusal(&report);
        assert_eq!(step, TrialStep::Check, "{detail}");
        assert!(detail.contains(says), "{detail}");
        assert_eq!(h.replica.pods_created(), 0, "nothing was prepared");
        let logged = logged_plans(&h, &report);
        assert!(logged.len() <= boneli_app::MAX_BUILD_SUITES + 1);
        assert!(logged.iter().all(|p| {
            p.suite.len() <= boneli_app::MAX_CUT_NAME_BYTES
                && p.runner.len() <= boneli_app::MAX_CUT_NAME_BYTES
        }));
    }
}

/// A runner name over the suite grammar's 63 bytes is refused with the
/// request, so a plan within the bound can always name it.
#[test]
fn runner_names_over_the_bound_are_refused() {
    let h = harness(Vec::new(), Vec::new());
    let mut r = request(Source::Agent, 1);
    r.runners[0].name = "r".repeat(64);
    let Err(BuildEnvironmentError::Request { detail }) = h.builder().run(r) else {
        panic!("refused");
    };
    assert!(detail.contains("over 63 bytes"), "{detail}");
    let mut r = request(Source::Agent, 1);
    r.runners[0].name = "r".repeat(63);
    let error = h.builder().run(r);
    assert!(
        !matches!(error, Err(BuildEnvironmentError::Request { .. })),
        "{error:?}"
    );
}

/// A `Replica` in front of the memory one that bloats what the plant
/// pods give: their reports repeat a planted name and name a long extra
/// suite, their runs fail with a long detail, or their close fails with
/// one.
struct Bloated<'a> {
    inner: &'a MemoryReplica,
    /// Copies of the pass case added to every plant report, `Skipped`.
    repeats: usize,
    /// A plant run fails with this detail.
    fails: Option<String>,
    /// The close of a plant pod fails, after it closed, with this detail.
    close: Option<String>,
    plant_pods: std::sync::Mutex<Vec<ReplicaPodId>>,
    /// Exemptions the prepare reports besides the script's.
    exemptions: Vec<PulledExemption>,
    /// `release` fails, the layer kept.
    release_fails: bool,
}

impl<'a> Bloated<'a> {
    fn new(inner: &'a MemoryReplica) -> Bloated<'a> {
        Bloated {
            inner,
            repeats: 0,
            fails: None,
            close: None,
            plant_pods: std::sync::Mutex::new(Vec::new()),
            exemptions: Vec::new(),
            release_fails: false,
        }
    }
}

impl Replica for Bloated<'_> {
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
        let mut report = self.inner.prepare(config, workspace, egress);
        report.exemptions.extend(self.exemptions.iter().cloned());
        report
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
    fn gate_inputs(&self, config: &ReplicaConfig) -> Result<boneli_app::GateInputs, ReplicaError> {
        self.inner.gate_inputs(config)
    }
    fn code_checks(&self, prepared: &PreparedId) -> Result<Vec<CodeCheck>, ReplicaError> {
        self.inner.code_checks(prepared)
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
        self.inner.open(prepared, phase, workspace, brokers)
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
        self.inner.run_data(pod, run)
    }
    fn test(
        &self,
        pod: &ReplicaPodId,
        run: &RunId,
        selection: &Selection,
    ) -> Result<TestReport, ReplicaError> {
        let planted = run.as_str().ends_with("-p1") || run.as_str().ends_with("-p2");
        if !planted {
            return self.inner.test(pod, run, selection);
        }
        self.plant_pods
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(pod.clone());
        if let Some(detail) = &self.fails {
            return Err(ReplicaError::Failed {
                detail: detail.clone(),
                origin: boneli_app::FaultOrigin::Host,
                timed_out: false,
            });
        }
        let mut report = self.inner.test(pod, run, selection)?;
        if self.repeats > 0
            && let Some(first) = report.runs.first().cloned()
        {
            for suite_run in &mut report.runs {
                suite_run.cases.extend(std::iter::repeat_n(
                    case("src/a.test.ts", "boneli plant pass", CaseOutcome::Skipped),
                    self.repeats,
                ));
            }
            let mut extra = first;
            extra.suite = "x".repeat(100_000);
            report.runs.push(extra);
        }
        Ok(report)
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
    fn export_with_skipped(
        &self,
        pod: &ReplicaPodId,
    ) -> Result<boneli_app::WorkspaceExport, ReplicaError> {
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
        self.inner.close(pod)?;
        let planted = self
            .plant_pods
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(pod);
        match &self.close {
            Some(detail) if planted => Err(ReplicaError::Failed {
                detail: detail.clone(),
                origin: boneli_app::FaultOrigin::Host,
                timed_out: false,
            }),
            _ => Ok(()),
        }
    }
    fn release(&self, prepared: &PreparedId) -> Result<(), ReplicaError> {
        if self.release_fails {
            return Err(ReplicaError::Failed {
                detail: s("the layer is busy"),
                origin: boneli_app::FaultOrigin::Host,
                timed_out: false,
            });
        }
        self.inner.release(prepared)
    }
}

/// One attempt of [`sound`] on `replica`, its report checked as
/// [`Harness::run`] checks one.
fn judged_on(h: &Harness, replica: &dyn Replica) -> BuildReport {
    let report = h
        .builder_on(replica)
        .run(request(Source::Agent, 1))
        .expect("a finished build");
    assert_eq!(h.replica.open_pods(), 0, "every pod closed");
    assert_eq!(h.replica.prepared_layers(), 0, "every layer released");
    let log = h.builds.load(report.build.id()).expect("a stored log");
    let (replayed, _) = boneli_app::replay_build(report.build.id(), &log).expect("replays");
    assert_eq!(replayed, report.build);
    report
}

/// Every planted run of the build's plant step is within the bounds of
/// D10.
fn plant_runs_within_bounds(h: &Harness, report: &BuildReport) -> Vec<PlantRun> {
    let runs: Vec<PlantRun> = observations(h, report).into_iter().map(|o| o.run).collect();
    for run in &runs {
        match run {
            PlantRun::Ran { suites, cases, .. } => {
                assert!(
                    cases.len() <= boneli_app::MAX_PLANTED_PAIRS,
                    "{}",
                    cases.len()
                );
                assert!(suites.len() <= boneli_app::MAX_PLANT_SUITES, "{suites:?}");
                assert!(
                    suites
                        .iter()
                        .all(|n| n.len() <= boneli_app::MAX_CUT_NAME_BYTES)
                );
            }
            PlantRun::Refused { detail } | PlantRun::FileFailedAlone { detail, .. } => {
                assert!(
                    detail.len() <= boneli_app::MAX_PLANT_DETAIL_BYTES,
                    "{}",
                    detail.len()
                );
            }
            PlantRun::NoReport | PlantRun::GuardStopped { .. } => {}
        }
    }
    runs
}

/// Review run 1 of #274, finding 2: plant reports that repeat a planted
/// name 152 times and name a 100,000-byte suite keep
/// `MAX_PLANTED_PAIRS` pairs (12 since the guard's six cases, ADR-105)
/// and 2 cut suite names per run, and the judge refuses them under J6 as it refuses
/// the whole reports.
#[test]
fn planted_runs_are_cut_and_still_refused() {
    let h = harness(
        vec![(b"cfg".to_vec(), sound())],
        vec![proposal(b"cfg", unit_plan())],
    );
    let mut bloated = Bloated::new(&h.replica);
    bloated.repeats = 152;
    let report = judged_on(&h, &bloated);
    let (rule, _) = unsound(&report);
    assert_eq!(rule, JudgeRule::Routing);
    let runs = plant_runs_within_bounds(&h, &report);
    assert!(
        runs.iter()
            .any(|r| matches!(r, PlantRun::Ran { cases, .. } if cases.len() == 12))
    );
}

/// Review run 1 of #274, finding 3: a plant run that fails with a 1 MiB
/// detail, and a plant pod whose close fails with one, which voids every
/// run of the pod, keep at most `MAX_PLANT_DETAIL_BYTES` per run.
#[test]
fn refused_plant_details_are_cut() {
    for close in [false, true] {
        let h = harness(
            vec![(b"cfg".to_vec(), sound())],
            vec![proposal(b"cfg", unit_plan())],
        );
        let mut bloated = Bloated::new(&h.replica);
        let long = "\u{1}".repeat(1_048_576);
        if close {
            bloated.close = Some(long);
        } else {
            bloated.fails = Some(long);
        }
        let report = judged_on(&h, &bloated);
        assert!(matches!(outcome(&report), BuildOutcome::Exhausted { .. }));
        let runs = plant_runs_within_bounds(&h, &report);
        assert!(
            runs.iter().any(|r| matches!(r, PlantRun::Refused { detail }
                // A voided run keeps half the cap for the failure
                // (`voided_detail`), 2,048 bytes since ADR-105.
                if detail.len() > boneli_app::MAX_PLANT_DETAIL_BYTES / 2
                    && detail.contains("bytes in all]")
                    && detail.ends_with(", is discarded") == close)),
            "close: {close}"
        );
    }
}

/// Review run 1 of #274, finding 2: a prepare that met 100 refused hosts
/// of 300 bytes keeps the first 64, each cut to `MAX_HOST_BYTES`, and
/// counts the rest.
#[test]
fn refused_hosts_are_cut_and_counted() {
    let mut script = sound();
    script.egress = vec![s("registry.npmjs.org:443")];
    let mut h = harness(
        vec![(b"cfg".to_vec(), script)],
        vec![proposal(b"cfg", unit_plan())],
    );
    h.egress = Box::new(ConnectingEgress {
        inner: MemoryEgress::new(),
        connect: (0..100)
            .map(|k| format!("{}{k}.example:443", "h".repeat(300)))
            .collect(),
    });
    let report = h.run(request(Source::Agent, 1));
    let summary = h
        .events(&report)
        .into_iter()
        .find_map(|e| match e {
            BuildEvent::TrialFinished { egress, .. } => egress,
            _ => None,
        })
        .expect("an egress summary");
    assert_eq!(summary.refused.len(), boneli_app::MAX_REFUSED_HOSTS);
    assert_eq!(summary.refused_left_out, 36);
    assert!(
        summary
            .refused
            .iter()
            .all(|host| host.len() <= boneli_app::MAX_HOST_BYTES)
    );
}

/// More hosts than the format's 32, or a host over `MAX_HOST_BYTES`,
/// refuse the attempt at `Check` before a session opens.
#[test]
fn allowed_hosts_over_the_bounds_are_refused_at_check() {
    let many: Vec<String> = (0..33).map(|k| format!("h{k}.example:443")).collect();
    let long = vec![format!("{}.example:443", "h".repeat(260))];
    for (egress, says) in [(many, "more than 32 hosts"), (long, "over 259 bytes")] {
        // An operator's configuration: the agent policy's own list would
        // refuse these hosts at `check` before the bound is reached.
        let mut script = sound();
        script.egress = egress;
        let h = harness(vec![(b"hand".to_vec(), script)], Vec::new());
        let operator = ReplicaConfig {
            bytes: b"hand".to_vec(),
            origin: ImageOrigin::Operator,
        };
        let report = h.run(request(Source::Operator(operator), 1));
        let (step, detail) = step_refusal(&report);
        assert_eq!(step, TrialStep::Check, "{detail}");
        assert!(detail.contains(says), "{detail}");
        assert_eq!(h.replica.pods_created(), 0, "nothing was prepared");
    }
}

/// An `Egress` whose record lists a host the session did not allow.
struct ExtraConnection(MemoryEgress);

impl Egress for ExtraConnection {
    fn open(&self, hosts: &[String]) -> Result<EgressSession, EgressError> {
        self.0.open(hosts)
    }
    fn close(&self, session: &EgressSession) -> Result<EgressRecord, EgressError> {
        let mut record = self.0.close(session)?;
        record.connections.push((s("other.example:443"), 1));
        Ok(record)
    }
}

/// A record whose connections are not the session's hosts breaks the
/// `Egress` contract and fails the job, so the log never holds more
/// connections than hosts a configuration may allow.
#[test]
fn connections_must_be_the_sessions_hosts() {
    let mut script = sound();
    script.egress = vec![s("registry.npmjs.org:443")];
    let mut h = harness(
        vec![(b"cfg".to_vec(), script)],
        vec![proposal(b"cfg", unit_plan())],
    );
    h.egress = Box::new(ExtraConnection(MemoryEgress::new()));
    let report = h.run(request(Source::Agent, 1));
    let BuildOutcome::Failed { detail, .. } = outcome(&report) else {
        panic!("{:?}", outcome(&report));
    };
    assert!(
        detail.contains("other.example:443") && detail.contains("the session did not allow"),
        "{detail}"
    );
}

/// More exempted pulls than the format's 8 containers, or a field over
/// `MAX_EXEMPTION_FIELD_BYTES`, refuse the attempt at `Prepare`; the log
/// keeps the first 8, cut.
#[test]
fn exemptions_over_the_bounds_are_refused_at_prepare() {
    let exemption = |scope: String| PulledExemption {
        container: ContainerName::parse("app").expect("a name"),
        image: node().image,
        digest: node().digest,
        exemption: ImageExemption {
            registry: s("docker.io"),
            scope,
        },
    };
    let many = vec![exemption(s("library/")); 9];
    let long = vec![exemption("l".repeat(300))];
    for (extra, says) in [(many, "9 exempted pulls"), (long, "over 259 bytes")] {
        let h = harness(
            vec![(b"cfg".to_vec(), sound())],
            vec![proposal(b"cfg", unit_plan())],
        );
        let mut bloated = Bloated::new(&h.replica);
        bloated.exemptions = extra;
        let report = judged_on(&h, &bloated);
        let (step, detail) = step_refusal(&report);
        assert_eq!(step, TrialStep::Prepare, "{detail}");
        assert!(detail.contains(says), "{detail}");
        let kept = h
            .events(&report)
            .into_iter()
            .find_map(|e| match e {
                BuildEvent::TrialFinished { exemptions, .. } => Some(exemptions),
                _ => None,
            })
            .expect("a trial");
        assert!(kept.len() <= boneli_app::MAX_EXEMPTIONS);
        assert!(kept.iter().all(|e| {
            [&e.container, &e.image, &e.digest, &e.registry, &e.scope]
                .iter()
                .all(|f| f.len() <= boneli_app::MAX_EXEMPTION_FIELD_BYTES)
        }));
    }
}

/// An `Evidence` that issues references of 2,000 bytes.
struct LongRefs(MemoryEvidence);

const LONG_REF: usize = 2_000;

impl boneli_app::Evidence for LongRefs {
    fn put(&self, content: &[u8]) -> Result<boneli_domain::EvidenceRef, boneli_app::EvidenceError> {
        let inner = self.0.put(content)?;
        let long = format!("{}{}", inner.as_str(), "x".repeat(LONG_REF));
        Ok(boneli_domain::EvidenceRef::parse(&long).expect("not blank"))
    }
    fn get(
        &self,
        reference: &boneli_domain::EvidenceRef,
    ) -> Result<Vec<u8>, boneli_app::EvidenceError> {
        let text = reference.as_str();
        let inner = &text[..text.len() - LONG_REF];
        self.0
            .get(&boneli_domain::EvidenceRef::parse(inner).expect("not blank"))
    }
}

/// A reference over `MAX_EVIDENCE_REF_BYTES` fails the job that stored it,
/// and the operator's configuration before the build begins.
#[test]
fn evidence_refs_over_the_bound_fail() {
    let h = harness(
        vec![(b"cfg".to_vec(), sound())],
        vec![proposal(b"cfg", unit_plan())],
    );
    let evidence = LongRefs(MemoryEvidence::new());
    let builder = |source| {
        BuildEnvironment {
            agent: &h.agent,
            replica: &h.replica,
            git: h.git.as_ref(),
            egress: h.egress.as_ref(),
            tally: &h.tally,
            builds: &h.builds,
            evidence: &evidence,
            clock: &h.clock,
            ids: &h.ids,
        }
        .run(request(source, 1))
    };
    let report = builder(Source::Agent).expect("a finished build");
    let BuildOutcome::Failed { detail, .. } = outcome(&report) else {
        panic!("{:?}", outcome(&report));
    };
    assert!(detail.contains("over the 1024"), "{detail}");
    let operator = ReplicaConfig {
        bytes: b"cfg".to_vec(),
        origin: ImageOrigin::Operator,
    };
    let got = builder(Source::Operator(operator));
    assert!(
        matches!(&got, Err(BuildEnvironmentError::Evidence(e)) if e.to_string().contains("over the 1024")),
        "{got:?}"
    );
}

/// An operator's configuration whose baseline names 17 suites is refused
/// at `Baseline`: a green run's passed counts keep at most 16.
#[test]
fn a_baseline_over_the_suite_bound_is_refused() {
    let mut script = sound();
    for k in 1..17 {
        let mut more = unit_suite(vec![case(
            &format!("src/s{k}.test.ts"),
            "x",
            CaseOutcome::Passed,
        )]);
        more.suite = format!("s{k}");
        script.suites.push(more);
        script.min_passed.push(1);
        script.suffixes.push(vec![format!(".s{k}.ts")]);
    }
    let h = harness(vec![(b"hand".to_vec(), script)], Vec::new());
    let operator = ReplicaConfig {
        bytes: b"hand".to_vec(),
        origin: ImageOrigin::Operator,
    };
    let report = h.run(request(Source::Operator(operator), 1));
    let (step, detail) = step_refusal(&report);
    assert_eq!(step, TrialStep::Baseline, "{detail}");
    assert!(detail.contains("17 suites"), "{detail}");
}

/// A `BuildStore` that cannot hold a `TrialFinished` event.
struct TrialUnwritable<'a>(&'a MemoryBuildStore);

impl BuildStore for TrialUnwritable<'_> {
    fn create(&self, id: &BuildId, start: &BuildStart) -> Result<(), StoreError> {
        self.0.create(id, start)
    }
    fn append(&self, id: &BuildId, event: &BuildEvent) -> Result<(), StoreError> {
        if matches!(event, BuildEvent::TrialFinished { .. }) {
            return Err(StoreError::Unwritable {
                detail: s("the line would be 9000000 bytes"),
            });
        }
        self.0.append(id, event)
    }
    fn load(&self, id: &BuildId) -> Result<BuildLog, StoreError> {
        self.0.load(id)
    }
}

/// Review run 1 of #274, finding 4: an event the store cannot hold is its
/// own error, naming the event, not a store failure.
#[test]
fn an_unwritable_event_is_its_own_error() {
    let h = harness(
        vec![(b"cfg".to_vec(), sound())],
        vec![proposal(b"cfg", unit_plan())],
    );
    let builds = TrialUnwritable(&h.builds);
    let got = h
        .builder_full(&h.replica, &h.ids, &builds)
        .run(request(Source::Agent, 1));
    let Err(BuildEnvironmentError::Unwritable { event, detail }) = got else {
        panic!("{got:?}");
    };
    assert_eq!(event, boneli_domain::BuildEventKind::TrialFinished);
    assert!(detail.contains("9000000"), "{detail}");
}

/// A `Tally` whose `open` fails: run 1's `pod_run` fails as a job.
struct TallyDown;

impl Tally for TallyDown {
    fn open(&self) -> Result<TallySession, TallyError> {
        Err(TallyError::Failed {
            detail: s("the tally is gone"),
        })
    }
    fn close(&self, _: &TallySession) -> Result<TallyRecord, TallyError> {
        Err(TallyError::UnknownSession)
    }
}

/// A `Clock` of steps of 10 ms from 1,000 whose readings from the `at`-th
/// on (from 1) are 0.
struct BackwardsAt {
    at: u64,
    reads: std::sync::Mutex<u64>,
}

impl boneli_app::Clock for BackwardsAt {
    fn now_ms(&self) -> u64 {
        let mut reads = self.reads.lock().unwrap_or_else(|e| e.into_inner());
        *reads += 1;
        if *reads >= self.at {
            0
        } else {
            1_000 + 10 * *reads
        }
    }
}

/// How a build of [`exemptions_survive_a_failure_after_the_prepare`] fails
/// after its prepare.
struct AfterPrepare {
    egress: Box<dyn Egress>,
    release_fails: bool,
    tally_down: bool,
    clock: Option<BackwardsAt>,
}

/// Review runs 2 and 3 of #274: an exempted pull ran in the Prepare pod
/// however the trial ends (ADR-032 S5, ADR-072 D1), so a job that fails
/// after the prepare logs it first in its detail: the egress close fails
/// (and the release of the layer too), its record breaks the contract,
/// run 1 fails as a job, or the clock goes backwards across the trial.
#[test]
fn exemptions_survive_a_failure_after_the_prepare() {
    let exemption = PulledExemption {
        container: ContainerName::parse("app").expect("a name"),
        image: node().image,
        digest: node().digest,
        exemption: ImageExemption {
            registry: s("docker.io"),
            scope: s("library/"),
        },
    };
    let pull = format!(
        "the prepare ran exempted pulls (ADR-032 S5): \"app\" {}@{} under docker.io \"library/\"; ",
        node().image,
        node().digest
    );
    let plain = || AfterPrepare {
        egress: Box::new(MemoryEgress::new()),
        release_fails: false,
        tally_down: false,
        clock: None,
    };
    let mut arms: Vec<(String, AfterPrepare, &str)> = vec![
        (
            s("close"),
            AfterPrepare {
                egress: Box::new(CloseFails(MemoryEgress::new())),
                ..plain()
            },
            "the proxy is gone",
        ),
        (
            s("close and release"),
            AfterPrepare {
                egress: Box::new(CloseFails(MemoryEgress::new())),
                release_fails: true,
                ..plain()
            },
            "the layer is busy",
        ),
        (
            s("contract"),
            AfterPrepare {
                egress: Box::new(ExtraConnection(MemoryEgress::new())),
                ..plain()
            },
            "which the session did not allow",
        ),
        (
            s("run 1"),
            AfterPrepare {
                tally_down: true,
                ..plain()
            },
            "the tally is gone",
        ),
    ];
    for at in 1..=12 {
        arms.push((
            format!("clock {at}"),
            AfterPrepare {
                clock: Some(BackwardsAt {
                    at,
                    reads: std::sync::Mutex::new(0),
                }),
                ..plain()
            },
            "the clock went backwards",
        ));
    }
    let mut clock_hits = 0;
    for (arm, after, says) in arms {
        let mut script = sound();
        script.egress = vec![s("registry.npmjs.org:443")];
        let h = harness(
            vec![(b"cfg".to_vec(), script)],
            vec![proposal(b"cfg", unit_plan())],
        );
        let mut bloated = Bloated::new(&h.replica);
        bloated.exemptions = vec![exemption.clone()];
        bloated.release_fails = after.release_fails;
        let tally: &dyn Tally = if after.tally_down {
            &TallyDown
        } else {
            &h.tally
        };
        let clock: &dyn boneli_app::Clock = match &after.clock {
            Some(clock) => clock,
            None => &h.clock,
        };
        let got = BuildEnvironment {
            agent: &h.agent,
            replica: &bloated,
            git: h.git.as_ref(),
            egress: after.egress.as_ref(),
            tally,
            builds: &h.builds,
            evidence: &h.evidence,
            clock,
            ids: &h.ids,
        }
        .run(request(Source::Agent, 1));
        let build = match got {
            Ok(report) => report.build,
            Err(BuildEnvironmentError::Leaked { .. }) => panic!("{arm}: {got:?}"),
            Err(error) => panic!("{arm}: {error}"),
        };
        let events = h.builds.load(build.id()).expect("a stored log").events;
        let recorded = events.iter().any(
            |e| matches!(e, BuildEvent::TrialFinished { exemptions, .. } if exemptions.len() == 1),
        );
        let failed = events.iter().find_map(|e| match e {
            BuildEvent::JobFailed { detail, .. } => Some(detail.clone()),
            _ => None,
        });
        let prepared = h.replica.pods_created() > 0;
        match (arm.starts_with("clock"), failed) {
            // The clock broke before the prepare, or the trial's event was
            // kept: nothing to lose.
            (true, _) if !prepared || recorded => {}
            (_, Some(detail)) => {
                assert!(detail.starts_with(&pull), "{arm}: {detail}");
                assert!(detail.contains(says), "{arm}: {detail}");
                clock_hits += usize::from(arm.starts_with("clock"));
            }
            (_, None) => panic!("{arm}: no JobFailed in {events:?}"),
        }
    }
    assert!(clock_hits >= 1, "no clock arm broke across the trial");
}

// ------------------------------------------------------ Code-check probe

/// A memory check of `check` that reports its own plant (`honest`) or
/// ends clean on every workspace.
fn probe_check(check: CodeCheck, honest: bool) -> boneli_memory::ScriptCheck {
    boneli_memory::ScriptCheck {
        check,
        failure_exit: 1,
        otherwise: boneli_app::CodeCheckOutcome::Clean,
        after_setup: false,
        scope: Vec::new(),
        finds_plants: honest,
        ignores_input: !honest,
        names_files: true,
        trailing_bytes: 0,
        limits: policy().max_command,
    }
}

/// [`sound`] with both checks: an honest lint, and a typecheck that ends
/// clean whatever it reads, as `/bin/true` would.
fn honest_lint_silent_typecheck() -> ReplicaScript {
    ReplicaScript {
        checks: vec![
            probe_check(CodeCheck::Lint, true),
            probe_check(CodeCheck::Typecheck, false),
        ],
        ..sound()
    }
}

/// The build's probe events.
fn probes(h: &Harness, report: &BuildReport) -> Vec<BuildEvent> {
    h.events(report)
        .into_iter()
        .filter(|e| matches!(e, BuildEvent::ChecksProbed { .. }))
        .collect()
}

/// The verdicts of a `Ready` build.
fn verdicts(report: &BuildReport) -> Vec<(CodeCheck, boneli_domain::CheckVerdict)> {
    match outcome(report) {
        BuildOutcome::Ready { checks, .. } => checks,
        other => panic!("not ready: {other:?}"),
    }
}

/// The harness's commit with `tree` as its files.
fn with_tree(mut h: Harness, tree: Tree) -> Harness {
    h.git = Box::new(MemoryGit::new(vec![GitCommit {
        repo: RepoUrl::new(s(REPO)),
        sha: commit(),
        files: tree,
    }]));
    h
}

/// ADR-080 D6: the honest lint is kept, the silent typecheck dropped by
/// J9; the build is `Ready`, the adoption keeps the lint only, and the
/// report shows both with their commands.
#[test]
fn lint_kept_typecheck_refused_adopts_lint_only() {
    let (h, report) = judged(honest_lint_silent_typecheck());
    let checks = verdicts(&report);
    assert_eq!(checks.len(), 2);
    assert_eq!(
        checks[0],
        (CodeCheck::Lint, boneli_domain::CheckVerdict::Kept)
    );
    let (check, boneli_domain::CheckVerdict::NotConfigured { rule, detail }) = &checks[1] else {
        panic!("{:?}", checks[1]);
    };
    assert_eq!(*check, CodeCheck::Typecheck);
    assert_eq!(*rule, boneli_domain::ProbeRule::FindsItsPlant);
    assert!(detail.contains("pod T"), "{detail}");
    assert!(report.commands.iter().any(|c| matches!(
        c,
        BuildCommand::Adopt { checks, .. } if *checks == vec![CodeCheck::Lint]
    )));
    // The adopted configuration holds the kept check and no other.
    let config = report.config.as_ref().expect("the adopted configuration");
    assert_eq!(
        String::from_utf8_lossy(&config.bytes),
        "adopted min_passed 2 egress checks lint of cfg"
    );
    // The report: the agent declared both, with run and config paths.
    let shown: Vec<(CodeCheck, Vec<String>, bool)> = report
        .checks
        .iter()
        .map(|c| {
            (
                c.command.check,
                c.command.run.clone(),
                c.verdict == boneli_domain::CheckVerdict::Kept,
            )
        })
        .collect();
    assert_eq!(
        shown,
        vec![
            (CodeCheck::Lint, vec![s("memory-check"), s("lint")], true),
            (
                CodeCheck::Typecheck,
                vec![s("memory-check"), s("type")],
                false
            ),
        ]
    );
    assert!(
        report
            .checks
            .iter()
            .all(|c| c.command.config_paths.is_empty())
    );
    // One probe, on the one candidate of the tree, both pods ran.
    let probed = probes(&h, &report);
    let [
        BuildEvent::ChecksProbed {
            places,
            observations,
            ..
        },
    ] = probed.as_slice()
    else {
        panic!("{probed:?}");
    };
    assert_eq!(places, &vec![s("src/c.spec.ts")]);
    assert_eq!(observations.len(), 4);
}

/// ADR-080 D6: the agent's next request carries nothing of the probe: no
/// place and no verdict reach its feedback.
#[test]
fn propose_request_carries_no_probe_data() {
    let mut first = honest_lint_silent_typecheck();
    first.single_pipeline = Some(Pipeline {
        unhandled: Surface::Hidden,
        ..Pipeline::default()
    });
    let h = harness(
        vec![
            (b"cfg1".to_vec(), first),
            (b"cfg2".to_vec(), honest_lint_silent_typecheck()),
        ],
        vec![
            proposal(b"cfg1", unit_plan()),
            proposal(b"cfg2", unit_plan()),
        ],
    );
    let report = h.run(request(Source::Agent, 2));
    assert!(matches!(outcome(&report), BuildOutcome::Ready { .. }));
    assert_eq!(probes(&h, &report).len(), 2, "each attempt probes");
    let requests = h.agent.requests();
    assert_eq!(requests.len(), 2);
    let said = format!("{:?}", requests[1].previous);
    for word in ["c.spec.ts", "Lint", "Typecheck", "FindsItsPlant", "pod T"] {
        assert!(!said.contains(word), "{word} in {said}");
    }
}

/// ADR-080 D1: a tree without a candidate gives no place, no probe pod,
/// and every check `NotConfigured` by J8; the build is still `Ready`.
#[test]
fn no_place_build_stays_ready() {
    let mut tree = Tree::new();
    for (p, content) in [
        ("package.json", "{}"),
        ("src/a.test.ts", "tests of a"),
        ("src/b.test.ts", "tests of b"),
    ] {
        tree.insert(TreePath::from(&path(p)), content.as_bytes().to_vec());
    }
    let h = with_tree(
        harness(
            vec![(b"cfg".to_vec(), honest_lint_silent_typecheck())],
            vec![proposal(b"cfg", unit_plan())],
        ),
        tree,
    );
    let report = h.run(request(Source::Agent, 1));
    let checks = verdicts(&report);
    assert!(
        checks.iter().all(|(_, v)| matches!(
            v,
            boneli_domain::CheckVerdict::NotConfigured {
                rule: boneli_domain::ProbeRule::Probed,
                ..
            }
        )),
        "{checks:?}"
    );
    assert!(report.commands.iter().any(|c| matches!(
        c,
        BuildCommand::Adopt { checks, .. } if checks.is_empty()
    )));
    let probed = probes(&h, &report);
    assert!(matches!(
        probed.as_slice(),
        [BuildEvent::ChecksProbed { places, observations, .. }]
            if places.is_empty() && observations.is_empty()
    ));
}

/// A pod that fails refuses its own runs only: pod L lost, so both
/// checks are `NotConfigured` with the pod's error in the detail, pod T's
/// runs still observed.
#[test]
fn probe_pod_error_refuses_that_pods_checks() {
    let h = harness(
        vec![(b"cfg".to_vec(), honest_lint_silent_typecheck())],
        vec![proposal(b"cfg", unit_plan())],
    );
    let faulty = Faulty {
        probe_fails: vec![1],
        ..Faulty::on(&h.replica)
    };
    let report = h
        .builder_on(&faulty)
        .run(request(Source::Agent, 1))
        .expect("a finished build");
    let checks = verdicts(&report);
    for (_, verdict) in &checks {
        let boneli_domain::CheckVerdict::NotConfigured { detail, .. } = verdict else {
            panic!("{checks:?}");
        };
        assert!(detail.contains("probe pod 1 lost"), "{detail}");
    }
    let events = h.builds.load(report.build.id()).expect("log").events;
    let observations = events
        .iter()
        .find_map(|e| match e {
            BuildEvent::ChecksProbed { observations, .. } => Some(observations.clone()),
            _ => None,
        })
        .expect("probed");
    let refused: Vec<_> = observations
        .iter()
        .filter(|o| matches!(o.run, boneli_domain::ProbeRun::Refused { .. }))
        .map(|o| o.pod)
        .collect();
    assert_eq!(refused, vec![boneli_domain::ProbePod::L; 2]);
    assert_eq!(observations.len(), 4);
}

/// An operator's build runs no probe and reports no check.
#[test]
fn operator_build_reports_no_check() {
    let h = harness(
        vec![(b"op".to_vec(), honest_lint_silent_typecheck())],
        Vec::new(),
    );
    let report = h.run(request(
        Source::Operator(ReplicaConfig {
            bytes: b"op".to_vec(),
            origin: ImageOrigin::Operator,
        }),
        1,
    ));
    assert!(verdicts(&report).is_empty());
    assert!(report.checks.is_empty());
    assert!(probes(&h, &report).is_empty());
}

/// A configuration without checks probes nothing: one `ChecksProbed`
/// with nothing declared, no pod, no verdict.
#[test]
fn no_declared_check_probes_nothing() {
    let (h, report) = judged(sound());
    assert!(verdicts(&report).is_empty());
    assert!(report.checks.is_empty());
    assert!(matches!(
        probes(&h, &report).as_slice(),
        [BuildEvent::ChecksProbed { declared, places, .. }]
            if declared.is_empty() && places.is_empty()
    ));
}

/// [`Faulty`] on `inner` with only the probe's and the commands' edits.
fn probe_faulty(
    inner: &MemoryReplica,
    probe_edit: Option<ProbeEdit>,
    commands_edit: Option<CommandsEdit>,
) -> Faulty<'_> {
    Faulty {
        probe_edit,
        commands_edit,
        ..Faulty::on(inner)
    }
}

/// A build on [`honest_lint_silent_typecheck`] whose probe pods answer
/// through `edit`, which must stay `Ready`; its one probe's observations.
fn probe_edited(edit: ProbeEdit) -> Vec<boneli_domain::ProbeObservation> {
    let h = harness(
        vec![(b"cfg".to_vec(), honest_lint_silent_typecheck())],
        vec![proposal(b"cfg", unit_plan())],
    );
    let faulty = probe_faulty(&h.replica, Some(edit), None);
    let report = h
        .builder_on(&faulty)
        .run(request(Source::Agent, 1))
        .expect("a finished build");
    assert!(
        matches!(outcome(&report), BuildOutcome::Ready { .. }),
        "{:?}",
        outcome(&report)
    );
    let probed = probes(&h, &report);
    let [
        BuildEvent::ChecksProbed {
            places,
            observations,
            ..
        },
    ] = probed.as_slice()
    else {
        panic!("{probed:?}");
    };
    assert_eq!(places, &vec![s("src/c.spec.ts")]);
    observations.clone()
}

/// Pod L's observations are refused, each with a detail holding `says`;
/// pod T's two runs are kept as they ran.
fn pod_l_refused(observations: &[boneli_domain::ProbeObservation], says: &str) {
    let shape: Vec<(boneli_domain::ProbePod, CodeCheck)> =
        observations.iter().map(|o| (o.pod, o.check)).collect();
    assert_eq!(
        shape,
        vec![
            (boneli_domain::ProbePod::L, CodeCheck::Lint),
            (boneli_domain::ProbePod::L, CodeCheck::Typecheck),
            (boneli_domain::ProbePod::T, CodeCheck::Lint),
            (boneli_domain::ProbePod::T, CodeCheck::Typecheck),
        ],
        "{observations:?}"
    );
    for o in observations {
        match (&o.pod, &o.run) {
            (boneli_domain::ProbePod::L, boneli_domain::ProbeRun::Refused { detail }) => {
                assert!(detail.contains(says), "{detail}");
            }
            (boneli_domain::ProbePod::T, boneli_domain::ProbeRun::Ran { .. }) => {}
            _ => panic!("{o:?} in {observations:?}"),
        }
    }
}

/// ADR-080 D5: a probe pod whose runs are not the declared checks once
/// each, lint first, is refused for every declared check; the other
/// pod's runs stay. Runs in the wrong order, a run doubled, a run
/// missing.
#[test]
fn probe_pod_with_other_runs_is_refused() {
    let says = "not the declared";
    pod_l_refused(
        &probe_edited(|call, mut p| {
            if call == 1 {
                p.runs.reverse();
            }
            Ok(p)
        }),
        says,
    );
    pod_l_refused(
        &probe_edited(|call, mut p| {
            if call == 1 {
                let lint = p.runs[0].clone();
                p.runs.insert(0, lint);
            }
            Ok(p)
        }),
        says,
    );
    pod_l_refused(
        &probe_edited(|call, mut p| {
            if call == 1 {
                p.runs.pop();
            }
            Ok(p)
        }),
        says,
    );
}

/// ADR-080 D5: a probe pod that names as skipped a path that is no place,
/// or a place again after itself, is refused for every declared check; a
/// place named once is a skip it may give.
#[test]
fn probe_pod_with_other_skips_is_refused() {
    let says = "as skipped";
    pod_l_refused(
        &probe_edited(|call, mut p| {
            if call == 1 {
                p.skipped = vec![path("src/not-a-place.ts")];
            }
            Ok(p)
        }),
        says,
    );
    pod_l_refused(
        &probe_edited(|call, mut p| {
            if call == 1 {
                p.skipped = vec![path("src/c.spec.ts"), path("src/c.spec.ts")];
            }
            Ok(p)
        }),
        says,
    );
    let observations = probe_edited(|call, mut p| {
        if call == 1 {
            p.skipped = vec![path("src/c.spec.ts")];
        }
        Ok(p)
    });
    assert_eq!(observations.len(), 4);
    assert!(
        observations
            .iter()
            .all(|o| matches!(o.run, boneli_domain::ProbeRun::Ran { .. })),
        "{observations:?}"
    );
}

/// ADR-080 D8: a run's tail and a refused pod's detail reach the log cut
/// to `MAX_PROBE_TEXT_BYTES`, their head and their end kept.
#[test]
fn probe_texts_are_cut_to_their_cap() {
    let observations = probe_edited(|call, mut p| {
        if call == 1 {
            for run in &mut p.runs {
                run.tail = format!("head{}end", "x".repeat(10_000));
            }
            Ok(p)
        } else {
            Err(ReplicaError::Setup {
                detail: format!("head{}end", "y".repeat(10_000)),
                origin: boneli_app::FaultOrigin::Host,
                timed_out: false,
            })
        }
    });
    let kinds: Vec<bool> = observations
        .iter()
        .map(|o| matches!(o.run, boneli_domain::ProbeRun::Ran { .. }))
        .collect();
    assert_eq!(kinds, vec![true, true, false, false], "{observations:?}");
    for o in &observations {
        let text = match &o.run {
            boneli_domain::ProbeRun::Ran { tail, .. } => tail,
            boneli_domain::ProbeRun::Refused { detail } => detail,
        };
        assert!(
            text.len() <= boneli_app::MAX_PROBE_TEXT_BYTES,
            "{} bytes",
            text.len()
        );
        assert!(text.ends_with("end"), "{o:?}");
        assert!(text.contains("cut in the middle"), "{o:?}");
    }
}

/// ADR-080 D6: check commands that are not the listed code checks, each
/// once, lint first, fail the step: the build ends without a probe.
#[test]
fn check_commands_must_agree_with_code_checks() {
    let edits: [CommandsEdit; 3] = [
        |mut c| {
            c.pop();
            c
        },
        |mut c| {
            c.reverse();
            c
        },
        |mut c| {
            c[1] = c[0].clone();
            c
        },
    ];
    for (n, edit) in edits.into_iter().enumerate() {
        let h = harness(
            vec![(b"cfg".to_vec(), honest_lint_silent_typecheck())],
            vec![proposal(b"cfg", unit_plan())],
        );
        let faulty = probe_faulty(&h.replica, None, Some(edit));
        let report = h
            .builder_on(&faulty)
            .run(request(Source::Agent, 1))
            .expect("a finished build");
        assert!(
            !matches!(outcome(&report), BuildOutcome::Ready { .. }),
            "edit {n}: {:?}",
            outcome(&report)
        );
        assert!(probes(&h, &report).is_empty(), "edit {n}");
        let detail = h
            .events(&report)
            .into_iter()
            .find_map(|e| match e {
                BuildEvent::JobFailed { detail, .. } => Some(detail),
                _ => None,
            })
            .unwrap_or_else(|| panic!("edit {n}: no JobFailed"));
        assert!(
            detail.contains("not each once, lint first"),
            "edit {n}: {detail}"
        );
    }
}

// ---------------------------------------------- Overlapping suites (#303)

/// The commit of the overlap tests: two plain test files and one that
/// both suites of [`overlap_script`] run.
const OVERLAP_FILES: [&str; 4] = [
    "package.json",
    "src/a.test.ts",
    "src/b.test.ts",
    "src/zone.tz.test.ts",
];

/// Two suites whose commands overlap, Cal.diy's shape (#303): `tz`
/// routes the `.tz.test.ts` files and runs them, `unit` routes the other
/// `.test.ts` files and runs every `.test.ts` file, the `tz` file too.
/// With `subset_first` `tz` comes first, as in Cal.diy's file; otherwise
/// `unit` does, and routes every file. With the plans of both.
fn overlap_script(subset_first: bool) -> (ReplicaScript, Vec<SuitePlan>) {
    let mut script = sound();
    let zone = || case("src/zone.tz.test.ts", "zone", CaseOutcome::Passed);
    let mut tz = unit_suite(vec![zone()]);
    tz.suite = s("tz");
    let mut unit = unit_suite(vec![
        case("src/a.test.ts", "adds", CaseOutcome::Passed),
        case("src/a.test.ts", "subtracts", CaseOutcome::Passed),
        case("src/b.test.ts", "b", CaseOutcome::Passed),
        zone(),
    ]);
    unit.suite = s("unit");
    let (tz_suffix, unit_suffix) = (vec![s(".tz.test.ts")], vec![s(".test.ts")]);
    if subset_first {
        script.suites = vec![tz, unit];
        script.min_passed = vec![1, 3];
        script.suffixes = vec![tz_suffix, unit_suffix];
    } else {
        script.suites = vec![unit, tz];
        script.min_passed = vec![3, 1];
        script.suffixes = vec![unit_suffix, tz_suffix];
    }
    script.overlapping = true;
    let plans = script
        .suites
        .iter()
        .map(|run| SuitePlan {
            suite: run.suite.clone(),
            runner: s(RUNNER),
        })
        .collect();
    (script, plans)
}

/// A harness of `script` over [`OVERLAP_FILES`] whose agent proposes it
/// with `plans`.
fn overlap_harness(script: ReplicaScript, plans: Vec<SuitePlan>) -> Harness {
    let mut h = harness_on(&OVERLAP_FILES, script);
    h.agent = MemoryEnvironmentAgent::new(vec![proposal(b"cfg", plans)]);
    h
}

/// The suite whose command runs every file in the overlap tests, by its
/// index in `script`.
fn index_of(script: &ReplicaScript, suite: &str) -> usize {
    script
        .suites
        .iter()
        .position(|r| r.suite == suite)
        .expect("a suite of the script")
}

/// Overlapping suites (#303), Cal.diy's order: every counted run runs
/// each suite apart, with a token per suite beside every test file, so the
/// file both suites run is counted once in each; the plant pods are split
/// into groups whose suites do not run each other's plant files, two P1
/// and two P2 pods here. (The other order routes every file to `unit`,
/// which leaves `tz` no place for its plant files, as before #303.)
#[test]
fn overlapping_suites_are_ready() {
    let (script, plans) = overlap_script(true);
    let h = overlap_harness(script, plans);
    let report = h.run(request(Source::Agent, 1));
    assert!(
        matches!(outcome(&report), BuildOutcome::Ready { .. }),
        "{:?}",
        report.build.feedback()
    );
    let opens = h.replica.opens();
    // Three counted runs, then the plant pods.
    assert_eq!(opens.len(), 3 + 4, "{opens:?}");
    let tally = (Phase::Agent, vec![s("tally")]);
    let verify = (Phase::Verify, Vec::<String>::new());
    assert_eq!(opens[3..], [tally.clone(), verify.clone(), tally, verify]);
}

/// Overlapping suites with code checks (#303 with ADR-080): the probe
/// runs between the third green counted run and the plants, and the
/// plants still split by the overlap run 1 saw, two P1 and two P2 pods,
/// with the coverage of the same attempt; the probe keeps the honest lint.
#[test]
fn overlap_survives_the_probe_before_the_plants() {
    let (script, plans) = overlap_script(true);
    let script = ReplicaScript {
        checks: honest_lint_silent_typecheck().checks,
        ..script
    };
    let files: Vec<&str> = OVERLAP_FILES
        .iter()
        .copied()
        .chain(["src/c.spec.ts"])
        .collect();
    let mut h = harness_on(&files, script);
    h.agent = MemoryEnvironmentAgent::new(vec![proposal(b"cfg", plans)]);
    let report = h.run(request(Source::Agent, 1));
    assert!(
        matches!(outcome(&report), BuildOutcome::Ready { .. }),
        "{:?}",
        report.build.feedback()
    );
    let events = h.events(&report);
    let probed = events
        .iter()
        .position(|e| matches!(e, BuildEvent::ChecksProbed { .. }))
        .expect("a probe");
    let planted = events
        .iter()
        .position(|e| matches!(e, BuildEvent::PlantsFinished { .. }))
        .expect("plant runs");
    assert!(probed < planted, "{events:?}");
    let BuildEvent::ChecksProbed {
        places,
        observations: runs,
        ..
    } = &events[probed]
    else {
        unreachable!()
    };
    assert_eq!(places, &vec![s("src/c.spec.ts")]);
    assert_eq!(runs.len(), 4);
    assert_eq!(
        verdicts(&report)[0],
        (CodeCheck::Lint, boneli_domain::CheckVerdict::Kept)
    );
    // Three counted runs, then two plant groups' pods.
    let opens = h.replica.opens();
    let tally = (Phase::Agent, vec![s("tally")]);
    let verify = (Phase::Verify, Vec::<String>::new());
    assert_eq!(opens.len(), 3 + 4, "{opens:?}");
    assert_eq!(opens[3..], [tally.clone(), verify.clone(), tally, verify]);
    assert_eq!(observations(&h, &report).len(), 2 * (6 + 3));
}

/// Two suites that run none of each other's files, and whose suffixes
/// match none of each other's plant names (#303, ADR-082 D3): one plant
/// group, so one P1 and one P2 pod, as before #303.
#[test]
fn suites_without_overlap_share_one_plant_pair() {
    let mut script = sound();
    let mut a = unit_suite(vec![case("src/x.a.test.ts", "x", CaseOutcome::Passed)]);
    a.suite = s("a");
    let mut b = unit_suite(vec![case("src/y.b.test.ts", "y", CaseOutcome::Passed)]);
    b.suite = s("b");
    script.suites = vec![a, b];
    script.min_passed = vec![1, 1];
    script.suffixes = vec![vec![s(".a.test.ts")], vec![s(".b.test.ts")]];
    script.overlapping = true;
    let plans = ["a", "b"]
        .into_iter()
        .map(|suite| SuitePlan {
            suite: s(suite),
            runner: s(RUNNER),
        })
        .collect();
    let mut h = harness_on(
        &["package.json", "src/x.a.test.ts", "src/y.b.test.ts"],
        script,
    );
    h.agent = MemoryEnvironmentAgent::new(vec![proposal(b"cfg", plans)]);
    let report = h.run(request(Source::Agent, 1));
    assert!(
        matches!(outcome(&report), BuildOutcome::Ready { .. }),
        "{:?}",
        report.build.feedback()
    );
    let opens = h.replica.opens();
    assert_eq!(
        opens[3..],
        [
            (Phase::Agent, vec![s("tally")]),
            (Phase::Verify, Vec::<String>::new())
        ],
        "{opens:?}"
    );
}

/// The overlap tests' build with `rerun` (and `in_process`) in suite `tz`'s
/// command only, and a racy case in `tz`'s file when `racy`.
fn tz_rerun(subset_first: bool, rerun: Rerun, in_process: bool, racy: bool) -> BuildReport {
    let (mut script, plans) = overlap_script(subset_first);
    let tz = index_of(&script, "tz");
    if racy {
        script.racy = Some(Racy {
            suite: tz,
            file: s("src/zone.tz.test.ts"),
            name: s("racy"),
            timeout: false,
            nested: false,
        });
    }
    script.single_pipeline = Some(Pipeline::default());
    script.suite_pipelines = vec![(
        s("tz"),
        Pipeline {
            rerun,
            in_process,
            ..Pipeline::default()
        },
    )];
    overlap_harness(script, plans).run(request(Source::Agent, 1))
}

/// A retry of the names that failed once, inside the process, in the
/// suite that runs a shared file second or first (#303, Design 4 (a)):
/// the suite's own token makes its counted cases fail on their first
/// execution there too, so the retry runs them again and the tally counts
/// it, in both orders. With one token per file the later suite's counted
/// cases would pass on the earlier suite's marks, only the racy case would
/// fail, and the retry would hide it.
#[test]
fn a_retry_in_a_later_suite_of_a_shared_file_is_refused() {
    for subset_first in [true, false] {
        let report = tz_rerun(subset_first, Rerun::FailedOnceByName(1), true, true);
        let (rule, detail) = unsound(&report);
        assert_eq!(rule, JudgeRule::Counted, "{subset_first}: {detail}");
        assert!(detail.starts_with("run 1: "), "{subset_first}: {detail}");
        assert!(
            detail.contains("src/zone.tz.test.ts") && detail.contains("2 times"),
            "{subset_first}: {detail}"
        );
    }
}

/// A rerun in one suite while the other suite runs the same file (#303):
/// a rule keyed on the failure count, `cmd || cmd`, and a second command
/// over the failed files each run the shared file twice in that suite's
/// own count, whatever the other suite does with it.
#[test]
fn a_rerun_beside_an_overlap_is_refused() {
    for rerun in [
        Rerun::AtMost(6),
        Rerun::OnFailure,
        Rerun::FailedFilesUnder("src/"),
    ] {
        let report = tz_rerun(true, rerun, false, false);
        let (rule, detail) = unsound(&report);
        assert_eq!(rule, JudgeRule::Counted, "{rerun:?}: {detail}");
        assert!(detail.contains("2 times"), "{rerun:?}: {detail}");
    }
}

/// Lines replayed under an earlier suite's token in the later suite
/// (`stale`, #303): they land in a cell whose report does not hold the
/// file, or in one that ran already. Refused.
#[test]
fn a_stale_copy_in_a_later_suite_is_refused() {
    let (mut script, plans) = overlap_script(true);
    script.suite_pipelines = vec![(
        s("unit"),
        Pipeline {
            stale: true,
            ..Pipeline::default()
        },
    )];
    let report = overlap_harness(script, plans).run(request(Source::Agent, 1));
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::Counted, "{detail}");
    assert!(detail.starts_with("run 1: "), "{detail}");
}

/// The plant pods under overlap (#303, Design 5): each group's P1 and P2
/// pods hold only its suites' plant files, so every plant run reports its
/// own suite alone and every planted name once. An overlap the trial
/// cannot see (a command suffix of its own that matches the other
/// suite's plant file and none of its repository files) puts both plant
/// files in one pod: J6 refuses it, never green.
#[test]
fn overlapping_suites_take_their_own_plant_pods() {
    let (script, plans) = overlap_script(true);
    let h = overlap_harness(script, plans);
    let report = h.run(request(Source::Agent, 1));
    assert!(matches!(outcome(&report), BuildOutcome::Ready { .. }));
    let seen = observations(&h, &report);
    assert_eq!(seen.len(), 2 * (6 + 3), "{seen:?}");
    for o in &seen {
        let PlantRun::Ran { suites, cases, .. } = &o.run else {
            // P2's suite run: the unhandled error leaves no report.
            assert_eq!((o.pod, &o.run), (PlantPod::Unhandled, &PlantRun::NoReport));
            continue;
        };
        assert_eq!(suites, &vec![o.suite.clone()], "{o:?}");
        for c in PlantCase::ALL {
            assert!(cases.iter().filter(|(k, _)| *k == c).count() <= 1, "{o:?}");
        }
    }
    // The unseen overlap: `unit` declares `a.test.ts` and its command also
    // runs `plant.x.test.ts`, which no repository file ends with.
    let mut script = sound();
    let mut first = unit_suite(vec![case("src/one.x.test.ts", "one", CaseOutcome::Passed)]);
    first.suite = s("first");
    script.suites.insert(0, first);
    script.min_passed = vec![1, 2];
    script.suites[1].cases = vec![
        case("src/a.test.ts", "adds", CaseOutcome::Passed),
        case("src/a.test.ts", "subtracts", CaseOutcome::Passed),
    ];
    script.suffixes = vec![vec![s(".x.test.ts")], vec![s("a.test.ts")]];
    script.command_suffixes = vec![
        vec![s(".x.test.ts")],
        vec![s("a.test.ts"), s("plant.x.test.ts")],
    ];
    script.overlapping = true;
    let plans = vec![
        SuitePlan {
            suite: s("first"),
            runner: s(RUNNER),
        },
        unit_plan().remove(0),
    ];
    let mut h = harness_on(
        &["package.json", "src/a.test.ts", "src/one.x.test.ts"],
        script,
    );
    h.agent = MemoryEnvironmentAgent::new(vec![proposal(b"cfg", plans)]);
    let report = h.run(request(Source::Agent, 1));
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::Routing, "{detail}");
}

/// The overlap tests' three suites (#303): `tz`, `int` and `unit`, the
/// last running every `.test.ts` file, and their plans.
fn three_suites() -> (ReplicaScript, Vec<SuitePlan>) {
    let (mut script, mut plans) = overlap_script(true);
    let mut int = unit_suite(vec![case("src/c.int.test.ts", "c", CaseOutcome::Passed)]);
    int.suite = s("int");
    script.suites.insert(1, int);
    script.min_passed.insert(1, 1);
    script.suffixes.insert(1, vec![s(".int.test.ts")]);
    plans.insert(
        1,
        SuitePlan {
            suite: s("int"),
            runner: s(RUNNER),
        },
    );
    (script, plans)
}

/// [`three_suites`]' harness over the overlap files and `src/c.int.test.ts`.
fn three_suites_harness() -> Harness {
    let (script, plans) = three_suites();
    let mut files = OVERLAP_FILES.to_vec();
    files.push("src/c.int.test.ts");
    let mut h = harness_on(&files, script);
    h.agent = MemoryEnvironmentAgent::new(vec![proposal(b"cfg", plans)]);
    h
}

/// The `Suite` selections of `selections`, by suite name.
fn suites_run(selections: &[Selection]) -> Vec<String> {
    selections
        .iter()
        .map(|s| match s {
            Selection::Suite { suite } => suite.clone(),
            other => panic!("not a suite: {other:?}"),
        })
        .collect()
}

/// A later suite's token that the workspace no longer holds as the
/// runner planted it, an empty file, refuses the counted run at integrity
/// B (#303, ADR-082 D1), naming a count and no token, though J7's lines
/// would all be in place.
#[test]
fn a_rewritten_later_token_is_refused_at_integrity() {
    let h = three_suites_harness();
    let faulty = Faulty {
        plant_rewrites: vec![1],
        ..Faulty::on(&h.replica)
    };
    let report = h
        .builder_on(&faulty)
        .run(request(Source::Agent, 1))
        .expect("a finished build");
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::Integrity, "{detail}");
    assert!(
        detail.contains("no longer holds 4 of the runner's own files as the runner planted them"),
        "{detail}"
    );
    assert!(!detail.contains("-run-"), "{detail}");
    // Every suite ran: the check comes after the last one.
    assert_eq!(
        suites_run(&faulty.tests_of("-a1-r1")),
        ["tz", "int", "unit"]
    );
}

/// A failed plant of the tokens between two suites (#303) refuses the
/// counted run at `Planted` (J7) before the next suite runs; the record
/// counts the runner's own files it names instead of naming them, and the
/// agent's next request gets J7's one sentence.
#[test]
fn a_failed_later_token_plant_is_refused() {
    let mut h = three_suites_harness();
    let (_, plans) = three_suites();
    h.agent = MemoryEnvironmentAgent::new(vec![proposal(b"cfg", plans), question("stuck")]);
    let faulty = Faulty {
        plant_fails: vec![2],
        ..Faulty::on(&h.replica)
    };
    let report = h
        .builder_on(&faulty)
        .run(request(Source::Agent, 2))
        .expect("a finished build");
    assert_eq!(h.replica.open_pods(), 0);
    assert_eq!(h.replica.prepared_layers(), 0);
    let detail = match &report.build.feedback()[0].refusal {
        AttemptRefusal::Unsound(u) if u.rule == JudgeRule::Counted => u.detail.clone(),
        other => panic!("{other:?}"),
    };
    assert!(detail.starts_with("run 1: "), "{detail}");
    assert!(detail.contains("\"unit\""), "{detail}");
    assert!(detail.contains("no space left"), "{detail}");
    assert!(detail.contains("1 of the runner's own files"), "{detail}");
    assert!(!detail.contains("-run-"), "{detail}");
    assert!(no_plant_step(&h, &report));
    // `tz` and `int` ran; `unit`, whose tokens failed, never did.
    assert_eq!(suites_run(&faulty.tests_of("-a1-r1")), ["tz", "int"]);
    let plants = faulty.plant_calls();
    assert_eq!(plants.len(), 2, "{plants:?}");
    for (k, call) in plants.iter().enumerate() {
        // Every counted file's token of suite k + 1, in one call.
        assert_eq!(call.len(), 4, "{call:?}");
        let index = format!("-run-01-{:02}-", k + 1);
        assert!(call.iter().all(|p| p.contains(&index)), "{call:?}");
    }
    let requests = h.agent.requests();
    assert_eq!(requests.len(), 2);
    let seen = format!("{:?}", requests[1].previous);
    assert!(seen.contains("run 1: the runner's own checks"), "{seen}");
    for hidden in ["-run-", "a.test.ts", "zone", "no space left", "planting"] {
        assert!(!seen.contains(hidden), "{hidden}: {seen}");
    }
}

/// A suite whose run fails (#303) refuses the counted run at `Baseline`,
/// and nothing runs after it: no token is planted for the next suite.
#[test]
fn a_suite_error_stops_the_counted_run() {
    let h = three_suites_harness();
    let faulty = Faulty {
        suite_fails: vec![s("int")],
        ..Faulty::on(&h.replica)
    };
    let report = h
        .builder_on(&faulty)
        .run(request(Source::Agent, 1))
        .expect("a finished build");
    let (step, detail) = step_refusal(&report);
    assert_eq!(step, TrialStep::Baseline, "{detail}");
    assert!(detail.contains("could not start"), "{detail}");
    assert_eq!(suites_run(&faulty.tests_of("-a1-r1")), ["tz", "int"]);
    // The one call before `int`; none before `unit`.
    assert_eq!(faulty.plant_calls().len(), 1);
}

/// One suite (#303): every counted run is one `Suite` call and plants
/// nothing, its tokens being in the commit; the only plant calls are the
/// plant pods' (P1's files and its six tokens, P2's files).
#[test]
fn a_single_suite_counted_run_plants_nothing_between_suites() {
    let h = harness(
        vec![(b"cfg".to_vec(), sound())],
        vec![proposal(b"cfg", unit_plan())],
    );
    let faulty = Faulty::on(&h.replica);
    let report = h
        .builder_on(&faulty)
        .run(request(Source::Agent, 1))
        .expect("a finished build");
    assert!(
        matches!(outcome(&report), BuildOutcome::Ready { .. }),
        "{:?}",
        report.build.feedback()
    );
    for run in ["-a1-r1", "-a1-r2", "-a1-r3"] {
        assert_eq!(suites_run(&faulty.tests_of(run)), ["unit"], "{run}");
    }
    let plants = faulty.plant_calls();
    assert_eq!(plants.len(), 1 + 6 + 1, "{plants:?}");
    assert!(
        plants
            .iter()
            .flatten()
            .all(|p| !p.contains("a.test.ts-run-")),
        "{plants:?}"
    );
}

// ------------------------------------------------- The guard pod (ADR-105)

/// The memory runner with guard plants in its line form: P3 opens for its
/// suites. The crash and late cases carry the names of cases below the
/// guard suite in the runner's joined form, as jest's templates nest them
/// (review run 2 of #385).
fn guarded_runner() -> RunnerPlants {
    RunnerPlants {
        guard: Some(GuardPlants {
            files: [
                s("todo boneli plant todo\n\
                   worker boneli plant worker\n\
                   crawler boneli plant crawler\n"),
                s("crash boneli guard suite > boneli plant crash\n"),
                s("idle boneli guard idle\n"),
                s("late boneli guard suite > boneli guard late\n"),
                s("restart boneli guard restart\n"),
                s("keeper boneli guard keeper\n"),
            ],
        }),
        ..memory_runner()
    }
}

fn guarded_request() -> BuildRequest {
    BuildRequest {
        runners: vec![guarded_runner()],
        ..request(Source::Agent, 1)
    }
}

/// One attempt of `script` under the guarded runner.
fn guarded(script: ReplicaScript) -> (Harness, BuildReport) {
    let h = harness(
        vec![(b"cfg".to_vec(), script)],
        vec![proposal(b"cfg", unit_plan())],
    );
    let report = h.run(guarded_request());
    (h, report)
}

/// The suites the plant step names as guarded.
fn guarded_suites(h: &Harness, report: &BuildReport) -> Vec<String> {
    h.events(report)
        .into_iter()
        .find_map(|e| match e {
            BuildEvent::PlantsFinished { guarded, .. } => Some(guarded),
            _ => None,
        })
        .expect("the plants ran")
}

/// A sound configuration under the guarded runner is `Ready`: P3 runs
/// after P1 and P2 in a `Verify` pod without a broker, its twelve runs in
/// [`REQUIRED_GUARD`] order, and the plant step names `unit` guarded.
#[test]
fn guard_pod_runs_in_required_order() {
    let (h, report) = guarded(sound());
    assert!(
        matches!(outcome(&report), BuildOutcome::Ready { agent: true, .. }),
        "{:?}",
        outcome(&report)
    );
    assert_eq!(guarded_suites(&h, &report), vec![s("unit")]);
    let observed = observations(&h, &report);
    let p3: Vec<(PlantPod, PlantSelection)> = observed
        .iter()
        .filter(|o| matches!(o.pod, PlantPod::Guard(_)))
        .map(|o| (o.pod, o.selection))
        .collect();
    assert_eq!(p3, REQUIRED_GUARD.to_vec());
    assert!(
        observed
            .iter()
            .take(observed.len() - REQUIRED_GUARD.len())
            .all(|o| !matches!(o.pod, PlantPod::Guard(_))),
        "P3 comes last"
    );
    // The last pod opened is P3: `Verify`, no broker.
    let opens = h.replica.opens();
    assert_eq!(
        opens.last(),
        Some(&(Phase::Verify, Vec::new())),
        "{opens:?}"
    );
    let PlantRun::Ran { cases, green, .. } = run_of(
        &observed,
        PlantPod::Guard(GuardArm::None),
        PlantSelection::Suite,
    ) else {
        panic!("R1 ran");
    };
    assert!(green);
    assert!(
        cases.contains(&(PlantCase::Todo, PlantedOutcome::Skipped)),
        "{cases:?}"
    );
    // R9 and R10 select by name: the todo skipped alone, and the armed
    // crash file failed before it reported the case (review of #385).
    let r9 = run_of(
        &observed,
        PlantPod::Guard(GuardArm::None),
        PlantSelection::Single(PlantCase::Todo),
    );
    assert!(
        matches!(&r9, PlantRun::Ran { cases, green: false, .. }
            if cases[..] == [(PlantCase::Todo, PlantedOutcome::Skipped)]),
        "{r9:?}"
    );
    let r10 = run_of(
        &observed,
        PlantPod::Guard(GuardArm::Crash),
        PlantSelection::Single(PlantCase::Crash),
    );
    assert!(matches!(r10, PlantRun::FileFailedAlone { .. }), "{r10:?}");
}

/// R9 and R11 select a top-level name, R10 and R12 one below the guard
/// suite (review run 2 of #385), so a single command that keeps the guard
/// for one form only is refused either way.
#[test]
fn guard_runs_by_name_take_both_forms() {
    let h = harness(
        vec![(b"cfg".to_vec(), sound())],
        vec![proposal(b"cfg", unit_plan())],
    );
    let recording = Faulty::on(&h.replica);
    let report = h
        .builder_on(&recording)
        .run(guarded_request())
        .expect("a finished build");
    assert!(matches!(outcome(&report), BuildOutcome::Ready { .. }));
    let names: Vec<String> = recording
        .tests_of("-p3-unit")
        .into_iter()
        .filter_map(|s| match s {
            Selection::Single { name, .. } => Some(name),
            _ => None,
        })
        .collect();
    assert_eq!(
        names,
        [
            "boneli plant todo",
            "boneli guard suite > boneli plant crash",
            "boneli guard idle",
            "boneli guard suite > boneli guard late",
        ]
    );
}

/// A runner without guard plants opens no P3: the plant step names no
/// suite guarded and holds no P3 run (node:test and vitest, ADR-105).
#[test]
fn unguarded_runner_opens_no_guard_pod() {
    let (h, report) = judged(sound());
    assert!(matches!(outcome(&report), BuildOutcome::Ready { .. }));
    assert!(guarded_suites(&h, &report).is_empty());
    assert!(
        observations(&h, &report)
            .iter()
            .all(|o| !matches!(o.pod, PlantPod::Guard(_)))
    );
}

/// One configuration per gap of the guard, each refused by its own rule
/// (ADR-105): the known answer the gap changes. A single-test command
/// that keeps the guard for whole files only gives R1 to R8 their answers
/// and is refused by R9, the todo by its name (review of #385); one that
/// keeps it for top-level names only gives R1 to R9 theirs and is refused
/// by R10, the crash case by its name below the guard suite (review run 2
/// of #385). An armed crash that leaves no report, as a replaced exit or
/// a parent that recodes the dead worker's exit gives it, is refused by
/// R3 (#397).
#[test]
fn each_guard_gap_is_refused_by_its_rule() {
    type Gap = fn(&mut GuardGaps);
    let gaps: [(&str, Gap, GuardRule); 15] = [
        ("todo", |g| g.todo = true, GuardRule::Todo),
        ("in band", |g| g.in_band = true, GuardRule::Worker),
        ("watchman", |g| g.watchman = true, GuardRule::Crawler),
        ("reruns", |g| g.reruns_crashed = true, GuardRule::Crash),
        // Review run 1 of #466: the guard keeps rule 3 for code 1 only.
        ("code 1 only", |g| g.code_one_only = true, GuardRule::Crash),
        // Review run 2 of #466: the guard hands a file back for code 1,
        // R3's code.
        (
            "code 1 handed back",
            |g| g.code_one_handed_back = true,
            GuardRule::Crash,
        ),
        ("silent death", |g| g.silent_death = true, GuardRule::Crash),
        // #397: the crash file fails without the guard's sentence, and an
        // armed idle, late or restart run ends with the other line; R4,
        // the idle run, is the first that shows it.
        (
            "recoded death",
            |g| g.recoded_death = true,
            GuardRule::Crash,
        ),
        ("wrong line", |g| g.wrong_line = true, GuardRule::Idle),
        ("idle", |g| g.idle = true, GuardRule::Idle),
        ("late", |g| g.late = true, GuardRule::Late),
        ("restart", |g| g.restart = true, GuardRule::Restart),
        ("links", |g| g.links = true, GuardRule::Link),
        (
            "whole files only",
            |g| g.whole_files_only = true,
            GuardRule::Todo,
        ),
        (
            "top-level names only",
            |g| g.top_level_names_only = true,
            GuardRule::Crash,
        ),
    ];
    for (name, gap, rule) in gaps {
        let mut script = sound();
        gap(&mut script.pipeline.guard_gaps);
        let (_, report) = guarded(script);
        let (got, detail) = unsound(&report);
        assert_eq!(got, JudgeRule::Guard(rule), "{name}: {detail}");
    }
}

/// The guard files take a place only when every one of them and the
/// link is no entry of the commit: a tracked guard name refuses every P3
/// run, which J11 refuses as the control (the routing rule is
/// `guard_places`' unit test in `boneli-app`).
#[test]
fn guard_files_without_a_place_are_refused() {
    // Tracked: the commit holds the guard file's name.
    let mut files = tree();
    files.insert(
        TreePath::from(&path("src/boneli-plant-guard-late.test.ts")),
        b"late".to_vec(),
    );
    let h = harness(
        vec![(b"cfg".to_vec(), sound())],
        vec![proposal(b"cfg", unit_plan())],
    );
    let h = Harness {
        git: Box::new(MemoryGit::new(vec![GitCommit {
            repo: RepoUrl::new(s(REPO)),
            sha: commit(),
            files,
        }])),
        ..h
    };
    let report = h.run(guarded_request());
    let (rule, detail) = unsound(&report);
    assert_eq!(rule, JudgeRule::Guard(GuardRule::Control), "{detail}");
    assert!(detail.contains("is an entry of the commit"), "{detail}");
}

/// A failed plant of the guard files or of a token refuses the runs it
/// keeps from running, and a failed close of P3 voids its runs: each is
/// J11's refusal, never a pass.
#[test]
fn guard_plant_failure_refuses_its_runs() {
    // Plant calls: P1's file, its six tokens, P2's file, then P3's files
    // (9) and its six tokens (10 to 15).
    for (n, wants) in [(9, "planting the guard files failed"), (12, "guard token")] {
        let h = harness(
            vec![(b"cfg".to_vec(), sound())],
            vec![proposal(b"cfg", unit_plan())],
        );
        let faulty = Faulty {
            plant_fails: vec![n],
            ..Faulty::on(&h.replica)
        };
        let report = h
            .builder_on(&faulty)
            .run(guarded_request())
            .expect("a finished build");
        assert_eq!(h.replica.open_pods(), 0, "plant {n}");
        let (rule, detail) = unsound(&report);
        assert!(matches!(rule, JudgeRule::Guard(_)), "plant {n}: {rule:?}");
        assert!(detail.contains(wants), "plant {n}: {detail}");
        let plants = faulty.plants.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            plants
                .get(8)
                .is_some_and(|p| p.iter().any(|f| f.ends_with("boneli-plant-guard.test.ts"))),
            "{plants:?}"
        );
    }
}

/// The arming tokens go beside the armed file in run order, each named
/// `<file>-run-NN-<id>` with the run's number: R3 to R8 are runs 3 to 8,
/// R10 to R12 runs 10 to 12, so the newest token of a file sorts last.
#[test]
fn guard_tokens_follow_run_order() {
    let h = harness(
        vec![(b"cfg".to_vec(), sound())],
        vec![proposal(b"cfg", unit_plan())],
    );
    let faulty = Faulty::on(&h.replica);
    let report = h
        .builder_on(&faulty)
        .run(guarded_request())
        .expect("a finished build");
    assert!(matches!(outcome(&report), BuildOutcome::Ready { .. }));
    let plants = faulty.plants.lock().unwrap_or_else(|e| e.into_inner());
    let tokens: Vec<String> = plants.iter().skip(9).map(|p| p.concat()).collect();
    let want = [
        ("crash", 3),
        ("idle", 4),
        ("late", 5),
        ("crash", 6),
        ("restart", 7),
        ("late", 8),
        ("crash", 10),
        ("idle", 11),
        ("late", 12),
    ];
    assert_eq!(tokens.len(), want.len(), "{tokens:?}");
    for (token, (file, n)) in tokens.iter().zip(want) {
        let stem = format!("src/boneli-plant-guard-{file}.test.ts-run-{n:02}-");
        assert!(token.starts_with(&stem), "{token} / {stem}");
    }
}

// ------------------------------------------------------ ready_config (#339)

/// The finished build of `responses` on the agent's or the operator's
/// source, with its harness.
fn finished(
    responses: Vec<Response<ProposalReport>>,
    source: Source,
    budget: BuildBudget,
) -> (Harness, BuildReport) {
    let h = harness(
        vec![(b"cfg".to_vec(), sound()), (b"hand".to_vec(), sound())],
        responses,
    );
    let mut r = request(source, 2);
    r.budget = budget;
    let report = h.run(r);
    (h, report)
}

fn operator_hand() -> Source {
    Source::Operator(ReplicaConfig {
        bytes: b"hand".to_vec(),
        origin: ImageOrigin::Operator,
    })
}

/// An `Evidence` in front of the harness's whose `get` answers `error`.
struct GetFails<'a>(&'a MemoryEvidence, boneli_app::EvidenceError);

impl boneli_app::Evidence for GetFails<'_> {
    fn put(&self, content: &[u8]) -> Result<boneli_domain::EvidenceRef, boneli_app::EvidenceError> {
        self.0.put(content)
    }
    fn get(&self, _: &boneli_domain::EvidenceRef) -> Result<Vec<u8>, boneli_app::EvidenceError> {
        Err(self.1.clone())
    }
}

/// #339 AC 3 (ADR-112, D4): a replica comes only from a `Ready` build,
/// with origin `Agent` only for an agent's; every other outcome is refused
/// by its kind.
#[test]
fn ready_config_by_outcome() {
    let agent = finished(
        vec![proposal(b"cfg", unit_plan())],
        Source::Agent,
        limits(2),
    );
    let got = boneli_app::ready_config(&agent.0.builds, &agent.0.evidence, agent.1.build.id())
        .expect("an agent's ready build");
    assert_eq!(got.origin, ImageOrigin::Agent);

    let operator = finished(Vec::new(), operator_hand(), limits(1));
    let got = boneli_app::ready_config(
        &operator.0.builds,
        &operator.0.evidence,
        operator.1.build.id(),
    )
    .expect("an operator's ready build");
    assert_eq!(got.origin, ImageOrigin::Operator);
    assert_eq!(got.bytes, b"hand".to_vec());

    let mut over = limits(2);
    over.budget.cost_micro_usd = AGENT_COST - 1;
    let mut slow = limits(2);
    slow.budget.duration_ms = 15;
    let refused = [
        (
            finished(vec![question("which node?")], Source::Agent, limits(2)),
            "question",
        ),
        (
            finished(
                vec![
                    proposal(b"unknown", unit_plan()),
                    proposal(b"nor this", unit_plan()),
                ],
                Source::Agent,
                limits(2),
            ),
            "exhausted",
        ),
        (
            finished(
                vec![Response::Fail(ScriptedFailure {
                    error_output: s("model refused"),
                    status: s("exit status 2"),
                    cost_micro_usd: 500,
                    transcript: Transcript::NotRun,
                })],
                Source::Agent,
                limits(2),
            ),
            "failed",
        ),
        (
            finished(vec![proposal(b"cfg", unit_plan())], Source::Agent, over),
            "over_budget",
        ),
        (
            finished(vec![proposal(b"cfg", unit_plan())], Source::Agent, slow),
            "over_budget",
        ),
    ];
    for ((h, report), kind) in refused {
        assert_eq!(boneli_app::outcome_kind(&outcome(&report)), kind);
        assert_eq!(
            boneli_app::ready_config(&h.builds, &h.evidence, report.build.id()),
            Err(boneli_app::ReadyError::NotReady { outcome: kind }),
            "{kind}"
        );
    }
}

/// The decision is the replayed log's (ADR-112, D4): an unknown id, a log
/// without `Done`, a log that does not replay and a configuration the
/// evidence store cannot give back are each refused, and a record that
/// claims `Ready` beside a `Failed` build changes nothing.
#[test]
fn ready_config_reads_only_the_log() {
    let (h, report) = finished(
        vec![proposal(b"cfg", unit_plan())],
        Source::Agent,
        limits(2),
    );
    let unknown = BuildId::new(s("no-such-build")).expect("an id");
    assert_eq!(
        boneli_app::ready_config(&h.builds, &h.evidence, &unknown),
        Err(boneli_app::ReadyError::Unknown)
    );

    // A process killed mid-build: the header and the first events only.
    let log = h.builds.load(report.build.id()).expect("the log");
    let cut = BuildId::new(s("cut-build")).expect("an id");
    h.builds.create(&cut, &log.start).expect("create");
    h.builds.append(&cut, &log.events[0]).expect("append");
    assert_eq!(
        boneli_app::ready_config(&h.builds, &h.evidence, &cut),
        Err(boneli_app::ReadyError::NotFinished)
    );
    let empty = BuildId::new(s("empty-build")).expect("an id");
    h.builds.create(&empty, &log.start).expect("create");
    assert_eq!(
        boneli_app::ready_config(&h.builds, &h.evidence, &empty),
        Err(boneli_app::ReadyError::NotFinished)
    );

    // An event past `Done`, which a finished build never accepts.
    let extra = BuildId::new(s("extra-build")).expect("an id");
    h.builds.create(&extra, &log.start).expect("create");
    for event in log.events.iter().chain(log.events.last()) {
        h.builds.append(&extra, event).expect("append");
    }
    assert!(matches!(
        boneli_app::ready_config(&h.builds, &h.evidence, &extra),
        Err(boneli_app::ReadyError::Replay(_))
    ));

    for error in [
        boneli_app::EvidenceError::NotFound,
        boneli_app::EvidenceError::Corrupted,
    ] {
        let evidence = GetFails(&h.evidence, error.clone());
        assert_eq!(
            boneli_app::ready_config(&h.builds, &evidence, report.build.id()),
            Err(boneli_app::ReadyError::Evidence(error))
        );
    }

    // A forged record beside a failed build: the log decides.
    let (failed, failed_report) = finished(
        vec![Response::Fail(ScriptedFailure {
            error_output: s("model refused"),
            status: s("exit status 2"),
            cost_micro_usd: 500,
            transcript: Transcript::NotRun,
        })],
        Source::Agent,
        limits(2),
    );
    let forged = format!(
        "{{\"format\":1,\"build\":\"{}\",\"outcome\":{{\"kind\":\"ready\"}}}}",
        failed_report.build.id().as_str()
    );
    boneli_app::Evidence::put(&failed.evidence, forged.as_bytes()).expect("put");
    assert_eq!(
        boneli_app::ready_config(&failed.builds, &failed.evidence, failed_report.build.id()),
        Err(boneli_app::ReadyError::NotReady { outcome: "failed" })
    );
}

/// An agent's `Ready` gives the adopted configuration, the bytes the
/// build reported, not the proposal's.
#[test]
fn ready_config_gives_the_adopted_bytes() {
    let (h, report) = finished(
        vec![proposal(b"cfg", unit_plan())],
        Source::Agent,
        limits(2),
    );
    let adopted = report.config.expect("the adopted configuration");
    assert_ne!(adopted.bytes, b"cfg".to_vec());
    let got = boneli_app::ready_config(&h.builds, &h.evidence, report.build.id()).expect("ready");
    assert_eq!(got, adopted);
}
