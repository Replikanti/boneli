//! `boneli onboard` on the in-memory ports (ADR-112, D4): both sources,
//! every fault at every port call, the sweep, the record and what reaches
//! standard output and the log.

use super::*;

use std::cell::Cell;
use std::sync::Arc;

use boneli_agent_claude_code::BINARY_PROGRAM;
use boneli_app::{
    BranchName, BuildLog, BuildStart, CaseFailure, CaseOutcome, CatalogueImage, CheckoutId,
    CommitInfo, EnvironmentProposal, EvidenceError, ExitStatus, FailureKind, FaultOrigin, GitError,
    LayerRef, Limits, PodLimits, Refusals, ReportNames, StoreError, SuiteRun, TestCase, TreePath,
};
use boneli_domain::{Budget, BuildEvent, Patch, SuitePlan, Transcript, UnreadablePath};
use boneli_egress_process::{Finished, SessionEnd};
use boneli_memory::{
    GitCommit, MemoryBuildStore, MemoryEgress, MemoryEnvironmentAgent, MemoryEvidence, MemoryGit,
    MemoryReplica, MemoryTally, Pipeline, ReplicaScript, Response, SequentialIds, StepClock, Tree,
};

use crate::log::tests::{Lines, text};

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const REPO: &str = "memory://repo";
const RUNNER: &str = "memory";
const AGENT_CONFIG: &[u8] = b"agent-config";
const OPERATOR_CONFIG: &[u8] = b"operator-config";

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

/// The planted files in the memory runner's form, as
/// `boneli-memory/tests/build_environment.rs` has them.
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
        tests: vec![s("*.test.ts")],
        dot_names: false,
        links: true,
        haste: false,
        names: ReportNames::Joined,
        guard: None,
    }
}

fn case(file: &str, name: &str) -> TestCase {
    TestCase {
        file: s(file),
        name: s(name),
        outcome: CaseOutcome::Passed,
        failures: Vec::<CaseFailure>::new(),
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
        egress: vec![s("registry.npmjs.org:443")],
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

/// A sound configuration whose prepare reaches the egress.
fn sound() -> ReplicaScript {
    let _ = FailureKind::Failure;
    ReplicaScript {
        min_passed: vec![3],
        max_live_copies: 2,
        egress: vec![s("registry.npmjs.org:443")],
        suites: vec![SuiteRun {
            suite: s("unit"),
            status: ExitStatus::Code(0),
            cases: vec![
                case("src/a.test.ts", "adds"),
                case("src/a.test.ts", "subtracts"),
                case("src/b.test.ts", "b"),
            ],
            refusals: Refusals::none(),
        }],
        suffixes: vec![vec![s(".test.ts")]],
        no_report: Vec::new(),
        runner_paths: Vec::new(),
        excluded: Vec::new(),
        artifacts: false,
        exclusions: false,
        baseline_files: Vec::new(),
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

fn proposal() -> Response<ProposalReport> {
    Response::Answer(ProposalReport {
        proposal: EnvironmentProposal::Config {
            bytes: AGENT_CONFIG.to_vec(),
            suites: vec![SuitePlan {
                suite: s("unit"),
                runner: s(RUNNER),
            }],
        },
        transcript: Transcript::NotStored,
        cost_micro_usd: 1_000,
    })
}

fn question(text: &str) -> Response<ProposalReport> {
    Response::Answer(ProposalReport {
        proposal: EnvironmentProposal::Question { text: s(text) },
        transcript: Transcript::NotStored,
        cost_micro_usd: 1_000,
    })
}

fn budget(attempts: u32) -> BuildBudget {
    BuildBudget {
        attempts,
        budget: Budget {
            cost_micro_usd: 1_000_000,
            duration_ms: 100_000_000,
        },
    }
}

/// Every port call of one play, and the one that fails.
#[derive(Default)]
struct Faults {
    calls: RefCell<Vec<String>>,
    fail_at: Cell<Option<usize>>,
    /// Calls by name that fail every time.
    always: RefCell<Vec<&'static str>>,
}

impl Faults {
    /// Counts the call `name`; whether it fails.
    fn hit(&self, name: &'static str) -> bool {
        let mut calls = self.calls.borrow_mut();
        calls.push(s(name));
        Some(calls.len()) == self.fail_at.get() || self.always.borrow().contains(&name)
    }
}

const FAULT: &str = "injected fault";

fn replica_fault() -> ReplicaError {
    ReplicaError::Failed {
        detail: s(FAULT),
        origin: FaultOrigin::Host,
        timed_out: false,
    }
}

/// A port that fails the call [`Faults`] names.
struct F<'a, T: ?Sized> {
    inner: &'a T,
    faults: &'a Faults,
}

impl<'a> Git for F<'a, dyn Git + 'a> {
    fn fetch_base(&self, repo: &RepoUrl, base: &CommitSha) -> Result<CheckoutId, GitError> {
        if self.faults.hit("git.fetch_base") {
            return Err(GitError::Failed { detail: s(FAULT) });
        }
        self.inner.fetch_base(repo, base)
    }
    fn read(&self, c: &CheckoutId, p: &RelativePath) -> Result<Option<Vec<u8>>, GitError> {
        if self.faults.hit("git.read") {
            return Err(GitError::Failed { detail: s(FAULT) });
        }
        self.inner.read(c, p)
    }
    fn files(&self, checkout: &CheckoutId) -> Result<boneli_app::TreeFiles, GitError> {
        if self.faults.hit("git.files") {
            return Err(GitError::Failed { detail: s(FAULT) });
        }
        self.inner.files(checkout)
    }
    fn with_files(
        &self,
        checkout: &CheckoutId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<CheckoutId, GitError> {
        if self.faults.hit("git.with_files") {
            return Err(GitError::Failed { detail: s(FAULT) });
        }
        self.inner.with_files(checkout, files)
    }
    fn snapshot(&self, c: &CheckoutId) -> Result<Vec<u8>, GitError> {
        if self.faults.hit("git.snapshot") {
            return Err(GitError::Failed { detail: s(FAULT) });
        }
        self.inner.snapshot(c)
    }
    fn diff(&self, c: &CheckoutId, w: &[u8]) -> Result<Vec<u8>, GitError> {
        if self.faults.hit("git.diff") {
            return Err(GitError::Failed { detail: s(FAULT) });
        }
        self.inner.diff(c, w)
    }
    fn changes_between(
        &self,
        from: &[u8],
        to: &[u8],
    ) -> Result<boneli_app::WorkspaceChanges, GitError> {
        if self.faults.hit("git.changes_between") {
            return Err(GitError::Failed { detail: s(FAULT) });
        }
        self.inner.changes_between(from, to)
    }
    fn apply(&self, c: &CheckoutId, d: &[u8]) -> Result<CheckoutId, GitError> {
        if self.faults.hit("git.apply") {
            return Err(GitError::Failed { detail: s(FAULT) });
        }
        self.inner.apply(c, d)
    }
    fn patch_between(
        &self,
        base: &CheckoutId,
        after: &CheckoutId,
    ) -> Result<Result<Patch, UnreadablePath>, GitError> {
        if self.faults.hit("git.patch_between") {
            return Err(GitError::Failed { detail: s(FAULT) });
        }
        self.inner.patch_between(base, after)
    }
    fn push(&self, c: &CheckoutId, b: &BranchName, i: &CommitInfo) -> Result<CommitSha, GitError> {
        if self.faults.hit("git.push") {
            return Err(GitError::Failed { detail: s(FAULT) });
        }
        self.inner.push(c, b, i)
    }
}

macro_rules! replica_call {
    ($self:ident, $name:literal, $call:expr) => {{
        if $self.faults.hit($name) {
            return Err(replica_fault());
        }
        $call
    }};
}

impl<'a> Replica for F<'a, dyn Replica + 'a> {
    fn check(&self, config: &ReplicaConfig) -> Result<(), ReplicaError> {
        replica_call!(self, "replica.check", self.inner.check(config))
    }
    fn egress(&self, config: &ReplicaConfig) -> Result<Vec<String>, ReplicaError> {
        replica_call!(self, "replica.egress", self.inner.egress(config))
    }
    fn gate_inputs(&self, config: &ReplicaConfig) -> Result<GateInputs, ReplicaError> {
        replica_call!(self, "replica.gate_inputs", self.inner.gate_inputs(config))
    }
    fn prepare(
        &self,
        config: &ReplicaConfig,
        workspace: &WorkspaceBytes,
        egress: Option<Broker>,
    ) -> PrepareReport {
        if self.faults.hit("replica.prepare") {
            return PrepareReport {
                exemptions: Vec::new(),
                result: Err(replica_fault()),
            };
        }
        self.inner.prepare(config, workspace, egress)
    }
    fn agent_policy(&self) -> AgentPolicy {
        self.inner.agent_policy()
    }
    fn runner_paths(&self, prepared: &PreparedId) -> Result<Vec<RelativePath>, ReplicaError> {
        replica_call!(
            self,
            "replica.runner_paths",
            self.inner.runner_paths(prepared)
        )
    }
    fn code_checks(&self, prepared: &PreparedId) -> Result<Vec<CodeCheck>, ReplicaError> {
        replica_call!(
            self,
            "replica.code_checks",
            self.inner.code_checks(prepared)
        )
    }
    fn check_commands(&self, prepared: &PreparedId) -> Result<Vec<CheckCommand>, ReplicaError> {
        replica_call!(
            self,
            "replica.check_commands",
            self.inner.check_commands(prepared)
        )
    }
    fn excluded_files(&self, prepared: &PreparedId) -> Result<Vec<ExcludedFiles>, ReplicaError> {
        replica_call!(
            self,
            "replica.excluded_files",
            self.inner.excluded_files(prepared)
        )
    }
    fn open(
        &self,
        prepared: &PreparedId,
        phase: Phase,
        workspace: &WorkspaceBytes,
        brokers: Vec<Broker>,
    ) -> Result<ReplicaPodId, ReplicaError> {
        replica_call!(
            self,
            "replica.open",
            self.inner.open(prepared, phase, workspace, brokers)
        )
    }
    fn open_checked(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
    ) -> Result<(ReplicaPodId, Vec<CodeCheckRun>), ReplicaError> {
        replica_call!(
            self,
            "replica.open_checked",
            self.inner.open_checked(prepared, workspace)
        )
    }
    fn probe_checks(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
        files: &[ProbeFile],
    ) -> Result<ProbedChecks, ReplicaError> {
        replica_call!(
            self,
            "replica.probe_checks",
            self.inner.probe_checks(prepared, workspace, files)
        )
    }
    fn run_data(&self, pod: &ReplicaPodId, run: &RunId) -> Result<RunData, ReplicaError> {
        replica_call!(self, "replica.run_data", self.inner.run_data(pod, run))
    }
    fn test(
        &self,
        pod: &ReplicaPodId,
        run: &RunId,
        selection: &Selection,
    ) -> Result<TestReport, ReplicaError> {
        replica_call!(self, "replica.test", self.inner.test(pod, run, selection))
    }
    fn suites(&self, config: &ReplicaConfig) -> Result<Vec<SuiteInfo>, ReplicaError> {
        replica_call!(self, "replica.suites", self.inner.suites(config))
    }
    fn plant(
        &self,
        pod: &ReplicaPodId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<(), ReplicaError> {
        replica_call!(self, "replica.plant", self.inner.plant(pod, files))
    }
    fn export(&self, pod: &ReplicaPodId) -> Result<Vec<u8>, ReplicaError> {
        replica_call!(self, "replica.export", self.inner.export(pod))
    }
    fn export_with_skipped(&self, pod: &ReplicaPodId) -> Result<WorkspaceExport, ReplicaError> {
        replica_call!(
            self,
            "replica.export_with_skipped",
            self.inner.export_with_skipped(pod)
        )
    }
    fn adopt(
        &self,
        config: &ReplicaConfig,
        adoption: &Adoption,
    ) -> Result<ReplicaConfig, ReplicaError> {
        replica_call!(self, "replica.adopt", self.inner.adopt(config, adoption))
    }
    fn sandbox(&self, pod: &ReplicaPodId) -> Result<SandboxId, ReplicaError> {
        replica_call!(self, "replica.sandbox", self.inner.sandbox(pod))
    }
    fn close(&self, pod: &ReplicaPodId) -> Result<(), ReplicaError> {
        replica_call!(self, "replica.close", self.inner.close(pod))
    }
    fn release(&self, prepared: &PreparedId) -> Result<(), ReplicaError> {
        replica_call!(self, "replica.release", self.inner.release(prepared))
    }
}

impl<'a> Egress for F<'a, dyn Egress + 'a> {
    fn open(&self, hosts: &[String]) -> Result<EgressSession, EgressError> {
        if self.faults.hit("egress.open") {
            return Err(EgressError::Failed { detail: s(FAULT) });
        }
        self.inner.open(hosts)
    }
    fn close(&self, session: &EgressSession) -> Result<EgressRecord, EgressError> {
        if self.faults.hit("egress.close") {
            return Err(EgressError::Failed { detail: s(FAULT) });
        }
        self.inner.close(session)
    }
}

impl<'a> Tally for F<'a, dyn Tally + 'a> {
    fn open(&self) -> Result<TallySession, TallyError> {
        if self.faults.hit("tally.open") {
            return Err(TallyError::Failed { detail: s(FAULT) });
        }
        self.inner.open()
    }
    fn close(&self, session: &TallySession) -> Result<TallyRecord, TallyError> {
        if self.faults.hit("tally.close") {
            return Err(TallyError::Failed { detail: s(FAULT) });
        }
        self.inner.close(session)
    }
}

impl<'a> BuildStore for F<'a, dyn BuildStore + 'a> {
    fn create(&self, id: &BuildId, start: &BuildStart) -> Result<(), StoreError> {
        if self.faults.hit("builds.create") {
            return Err(StoreError::Unavailable { detail: s(FAULT) });
        }
        self.inner.create(id, start)
    }
    fn append(&self, id: &BuildId, event: &BuildEvent) -> Result<(), StoreError> {
        if self.faults.hit("builds.append") {
            return Err(StoreError::Unavailable { detail: s(FAULT) });
        }
        self.inner.append(id, event)
    }
    fn load(&self, id: &BuildId) -> Result<BuildLog, StoreError> {
        if self.faults.hit("builds.load") {
            return Err(StoreError::Unavailable { detail: s(FAULT) });
        }
        self.inner.load(id)
    }
}

impl<'a> Evidence for F<'a, dyn Evidence + 'a> {
    fn put(&self, content: &[u8]) -> Result<EvidenceRef, EvidenceError> {
        if self.faults.hit("evidence.put") {
            return Err(EvidenceError::Unavailable { detail: s(FAULT) });
        }
        self.inner.put(content)
    }
    fn get(&self, reference: &EvidenceRef) -> Result<Vec<u8>, EvidenceError> {
        if self.faults.hit("evidence.get") {
            return Err(EvidenceError::Unavailable { detail: s(FAULT) });
        }
        self.inner.get(reference)
    }
}

impl<'a> EnvironmentAgent for F<'a, dyn EnvironmentAgent + 'a> {
    fn propose_environment(
        &self,
        request: &EnvironmentRequest,
    ) -> Result<ProposalReport, JobFailure> {
        if self.faults.hit("agent.propose") {
            return Err(JobFailure::new(FAULT, "1", 0));
        }
        self.inner.propose_environment(request)
    }
}

/// The API sessions over a memory egress.
struct FakeSessions<'a> {
    inner: &'a MemoryEgress,
    faults: &'a Faults,
}

impl Sessions for FakeSessions<'_> {
    fn open(&self, hosts: &[String]) -> Result<EgressSession, EgressError> {
        if self.faults.hit("sessions.open") {
            return Err(EgressError::Failed { detail: s(FAULT) });
        }
        Egress::open(self.inner, hosts)
    }
    fn finish(&self, session: &EgressSession) -> Result<Finished, EgressError> {
        let record = Egress::close(self.inner, session)?;
        if self.faults.hit("sessions.finish") {
            return Err(EgressError::Failed { detail: s(FAULT) });
        }
        Ok(Finished {
            log: record.log,
            end: SessionEnd::Whole,
        })
    }
}

/// The host: a binary layer that is sealed and released, and a git root
/// that ends.
#[derive(Default)]
struct FakeHost {
    faults: Faults,
    sealed: Cell<bool>,
    released: Cell<bool>,
    ended: Cell<bool>,
}

impl OnboardHost for FakeHost {
    fn seal_binary(&self) -> Result<BinaryLayer, String> {
        if self.faults.hit("host.seal") {
            return Err(s(FAULT));
        }
        self.sealed.set(true);
        Ok(BinaryLayer {
            layer: LayerRef::new(s("binary-layer")),
            program: s(BINARY_PROGRAM),
        })
    }
    fn release_binary(&self, binary: &BinaryLayer) -> Result<(), String> {
        assert_eq!(binary.layer.as_str(), "binary-layer");
        if self.faults.hit("host.release_binary") {
            return Err(s(FAULT));
        }
        self.released.set(true);
        Ok(())
    }
    fn end(&self) -> Result<(), String> {
        if self.faults.hit("host.end") {
            return Err(s(FAULT));
        }
        self.ended.set(true);
        Ok(())
    }
}

/// The agent the builders give: the memory agent behind the faults.
struct FakeBuilders<'a> {
    agent: &'a MemoryEnvironmentAgent,
    faults: &'a Faults,
    socket: RefCell<Option<String>>,
}

impl Builders for FakeBuilders<'_> {
    fn environment<'b>(
        &'b self,
        binary: &BinaryLayer,
        egress_socket: &str,
    ) -> Result<Box<dyn EnvironmentAgent + 'b>, String> {
        assert_eq!(binary.program, BINARY_PROGRAM);
        if self.faults.hit("builders.environment") {
            return Err(s(FAULT));
        }
        *self.socket.borrow_mut() = Some(s(egress_socket));
        Ok(Box::new(F::<dyn EnvironmentAgent> {
            inner: self.agent as &dyn EnvironmentAgent,
            faults: self.faults,
        }))
    }
}

/// The adapters of one play.
struct Rig {
    agent: MemoryEnvironmentAgent,
    replica: MemoryReplica,
    tally: Arc<MemoryTally>,
    git: MemoryGit,
    egress: MemoryEgress,
    api: MemoryEgress,
    builds: MemoryBuildStore,
    evidence: MemoryEvidence,
    clock: StepClock,
    ids: SequentialIds,
    host: FakeHost,
}

fn rig(responses: Vec<Response<ProposalReport>>) -> Rig {
    let tally = Arc::new(MemoryTally::new());
    Rig {
        agent: MemoryEnvironmentAgent::new(responses),
        replica: MemoryReplica::new(vec![
            (AGENT_CONFIG.to_vec(), sound()),
            (OPERATOR_CONFIG.to_vec(), sound()),
        ])
        .with_policy(policy())
        .with_tally(Arc::clone(&tally)),
        tally,
        git: MemoryGit::new(vec![GitCommit {
            repo: RepoUrl::new(s(REPO)),
            sha: commit(),
            files: tree(),
        }]),
        egress: MemoryEgress::new(),
        api: MemoryEgress::new(),
        builds: MemoryBuildStore::new(),
        evidence: MemoryEvidence::new(),
        clock: StepClock::new(1_000, 10),
        ids: SequentialIds::new(),
        host: FakeHost::default(),
    }
}

fn plan(operator: bool) -> Plan {
    Plan {
        repo: RepoUrl::new(s(REPO)),
        commit: commit(),
        operator: operator.then(|| ReplicaConfig {
            bytes: OPERATOR_CONFIG.to_vec(),
            origin: ImageOrigin::Operator,
        }),
        budget: budget(2),
        runners: vec![memory_runner()],
    }
}

/// One play of `plan` on `rig`, failing the call `fail_at` (1 the first)
/// of the ports; the report, every call made and the log.
fn play(rig: &Rig, plan: &Plan, fail_at: Option<usize>) -> (Report, Vec<String>, Lines) {
    rig.host.faults.fail_at.set(fail_at);
    let ((report, reached), lines) = with_ports(rig, |ports, builders| {
        let report = onboard(ports, plan);
        (report, builders.socket.borrow().is_some())
    });
    if plan.operator.is_none() && report.problems.is_empty() {
        // The agent reached the API session's broker, never another.
        assert!(reached);
    }
    let calls = rig.host.faults.calls.borrow().clone();
    (report, calls, lines)
}

/// Runs `f` on the rig's ports, each behind its faults.
fn with_ports<R>(rig: &Rig, f: impl FnOnce(&Ports<'_>, &FakeBuilders<'_>) -> R) -> (R, Lines) {
    let faults = &rig.host.faults;
    let git = F::<dyn Git> {
        inner: &rig.git as &dyn Git,
        faults,
    };
    let replica = F::<dyn Replica> {
        inner: &rig.replica as &dyn Replica,
        faults,
    };
    let egress = F::<dyn Egress> {
        inner: &rig.egress as &dyn Egress,
        faults,
    };
    let tally = F::<dyn Tally> {
        inner: &*rig.tally as &dyn Tally,
        faults,
    };
    let builds = F::<dyn BuildStore> {
        inner: &rig.builds as &dyn BuildStore,
        faults,
    };
    let evidence = F::<dyn Evidence> {
        inner: &rig.evidence as &dyn Evidence,
        faults,
    };
    let sessions = FakeSessions {
        inner: &rig.api,
        faults,
    };
    let builders = FakeBuilders {
        agent: &rig.agent,
        faults,
        socket: RefCell::new(None),
    };
    let (log, lines) = Lines::log();
    let ports = Ports {
        git: &git,
        replica: &replica,
        egress: &egress,
        tally: &tally,
        builds: &builds,
        evidence: &evidence,
        clock: &rig.clock,
        ids: &rig.ids,
        sessions: &sessions,
        host: &rig.host,
        builders: &builders,
        log: &log,
    };
    (f(&ports, &builders), lines)
}

/// Nothing a play opened is left open.
fn nothing_open(rig: &Rig, name: &str) {
    assert_eq!(rig.replica.open_pods(), 0, "{name}: a pod is open");
    assert_eq!(
        rig.replica.prepared_layers(),
        0,
        "{name}: a prepared layer is held"
    );
    assert!(
        rig.egress.open_sessions().is_empty(),
        "{name}: a prepare egress session is open"
    );
    assert!(
        rig.api.open_sessions().is_empty(),
        "{name}: an API session is open"
    );
    assert!(
        rig.tally.open_sessions().is_empty(),
        "{name}: a tally session is open"
    );
    assert_eq!(
        rig.host.sealed.get(),
        rig.host.released.get(),
        "{name}: the binary's layer was not released"
    );
    assert!(rig.host.ended.get(), "{name}: the git root was not removed");
}

fn stored(rig: &Rig, report: &Report) -> Record {
    let reference = report.record.as_ref().expect("a record");
    Record::parse(&rig.evidence.get(reference).expect("the record")).expect("a valid record")
}

fn events(lines: &Lines, name: &str) -> usize {
    lines
        .objects()
        .iter()
        .filter(|o| text(o, "event") == name)
        .count()
}

#[test]
fn agent_ready_onboards() {
    let rig = rig(vec![proposal()]);
    let (report, calls, lines) = play(&rig, &plan(false), None);
    assert!(report.held(), "{report:?}");
    assert_eq!(report.exit_code(), crate::EXIT_OK);
    assert_eq!(report.outcome, Some("ready"));
    assert!(calls.iter().any(|c| c == "host.seal"));
    assert!(calls.iter().any(|c| c == "sessions.open"));
    assert!(calls.iter().any(|c| c == "tally.open"));
    assert!(calls.iter().any(|c| c == "egress.open"));
    nothing_open(&rig, "agent");
    let record = stored(&rig, &report);
    assert_eq!(record.build, report.build.clone().expect("a build"));
    let (config, origin) = record.config.clone().expect("a configuration");
    assert_eq!(origin, ImageOrigin::Agent);
    assert!(record.environment_egress.is_some());
    assert!(record.left.is_empty());
    assert_eq!(record.budget, budget(2));
    // The record names the configuration ready_config gives.
    let ready = boneli_app::ready_config(&rig.builds, &rig.evidence, &record.build)
        .expect("a ready configuration");
    assert_eq!(ready.origin, ImageOrigin::Agent);
    assert_eq!(ready.bytes, rig.evidence.get(&config).expect("the config"));
    assert_eq!(
        report.line(),
        format!(
            "ok: build {} ready record {}",
            record.build.as_str(),
            report.record.as_ref().expect("stored").as_str()
        )
    );
    assert_eq!(events(&lines, "onboard.left_open"), 0);
    assert_eq!(events(&lines, "onboard.cleanup_failed"), 0);
}

#[test]
fn operator_ready_onboards() {
    let rig = rig(Vec::new());
    let (report, calls, _) = play(&rig, &plan(true), None);
    assert!(report.held(), "{report:?}");
    // No agent: no layer, no API session, no question to the agent.
    for absent in [
        "host.seal",
        "sessions.open",
        "builders.environment",
        "agent.propose",
    ] {
        assert!(!calls.iter().any(|c| c == absent), "{absent} was called");
    }
    nothing_open(&rig, "operator");
    let record = stored(&rig, &report);
    let (_, origin) = record.config.clone().expect("a configuration");
    assert_eq!(origin, ImageOrigin::Operator);
    assert_eq!(record.environment_egress, None);
    let ready = boneli_app::ready_config(&rig.builds, &rig.evidence, &record.build)
        .expect("a ready configuration");
    assert_eq!(ready.origin, ImageOrigin::Operator);
}

/// The no-agent stand-in fails rather than run anything.
#[test]
fn an_operators_build_never_asks_an_agent() {
    let request_error = NoAgent
        .propose_environment(&EnvironmentRequest {
            commit: commit(),
            attempt: 1,
            policy: policy(),
            runners: Vec::new(),
            previous: Vec::new(),
            last_config: None,
        })
        .expect_err("no agent");
    assert!(request_error.detail().contains("operator"));
}

/// Acceptance criterion 2: every port call of both bases fails once, and
/// nothing is left open; the sweep finds nothing the builder never tried
/// to end.
#[test]
fn every_fault_leaves_nothing_open() {
    let mut played = 0;
    for operator in [false, true] {
        let base = rig(vec![proposal()]);
        let (report, calls, _) = play(&base, &plan(operator), None);
        assert!(report.held(), "base {operator}: {report:?}");
        for at in 1..=calls.len() {
            let name = format!("operator={operator} fault {at} {}", calls[at - 1]);
            let rig = rig(vec![proposal()]);
            let (report, _, lines) = play(&rig, &plan(operator), Some(at));
            nothing_open(&rig, &name);
            assert!(report.left_open.is_empty(), "{name}: {report:?}");
            assert!(report.left.is_empty(), "{name}: {report:?}");
            assert_eq!(events(&lines, "onboard.left_open"), 0, "{name}");
            // The binary's release and the host's end are retried once; every
            // other fault fails the command.
            if !["host.release_binary", "host.end"].contains(&calls[at - 1].as_str()) {
                assert!(!report.held(), "{name}: a failed call passed");
                assert_eq!(report.exit_code(), crate::EXIT_FAILED, "{name}");
            }
            played += 1;
        }
    }
    println!("{played} faults played");
    assert!(played > 50, "only {played} faults played");
}

#[test]
fn a_failed_release_is_retried_after_the_build() {
    let rig = rig(vec![proposal()]);
    // The first release of a prepared layer fails; the sweep's succeeds.
    let (base, calls, _) = play(&rig, &plan(false), None);
    assert!(base.held());
    let first = calls
        .iter()
        .position(|c| c == "replica.release")
        .expect("a release");
    let rig2 = self::rig(vec![proposal()]);
    let (report, _, lines) = play(&rig2, &plan(false), Some(first + 1));
    nothing_open(&rig2, "retried");
    assert!(report.left.is_empty(), "{report:?}");
    assert!(report.left_open.is_empty(), "{report:?}");
    assert_eq!(events(&lines, "onboard.swept"), 1);
    let record = stored(&rig2, &report);
    assert!(!record.cleanup.is_empty(), "the builder named the layer");
    assert!(record.left.is_empty());
}

#[test]
fn a_layer_that_stays_is_named_and_fails_the_command() {
    let rig = rig(vec![proposal()]);
    rig.host.faults.always.borrow_mut().push("replica.release");
    let (report, _, lines) = play(&rig, &plan(false), None);
    assert!(!report.left.is_empty(), "{report:?}");
    assert!(report.left_open.is_empty(), "{report:?}");
    assert_eq!(report.exit_code(), crate::EXIT_FAILED);
    assert!(events(&lines, "onboard.cleanup_failed") >= 1);
    let record = stored(&rig, &report);
    assert_eq!(record.left, report.left);
    assert!(
        record.left[0].contains("prepared layer"),
        "{:?}",
        record.left
    );
}

/// The builder fails a build whose pod, layer or session it could not
/// end, so the sweep's `left` comes with another outcome than `Ready`
/// (here an egress session whose close always fails: the outcome is
/// `failed`, the record names the session). `held` does not lean on that:
/// a `Ready` report with its record and anything in `left` fails too.
#[test]
fn what_the_sweep_cannot_end_fails_the_command() {
    let rig = rig(vec![proposal()]);
    rig.host.faults.always.borrow_mut().push("egress.close");
    let (report, _, lines) = play(&rig, &plan(false), None);
    assert_eq!(report.outcome, Some("failed"), "{report:?}");
    assert!(report.left_open.is_empty(), "{report:?}");
    assert_eq!(report.left.len(), 1, "{report:?}");
    assert!(report.left[0].contains("egress session"), "{report:?}");
    assert_eq!(report.exit_code(), crate::EXIT_FAILED);
    assert!(events(&lines, "onboard.cleanup_failed") >= 1);
    assert_eq!(stored(&rig, &report).left, report.left);

    let ready = Report {
        build: report.build.clone(),
        outcome: Some("ready"),
        record: report.record.clone(),
        left_open: Vec::new(),
        left: report.left.clone(),
        problems: Vec::new(),
    };
    assert!(!ready.held());
    assert_eq!(ready.exit_code(), crate::EXIT_FAILED);
    assert!(
        ready.line().starts_with("failed: build "),
        "{}",
        ready.line()
    );
    let whole = Report {
        left: Vec::new(),
        ..ready
    };
    assert!(whole.held());
    assert_eq!(whole.exit_code(), crate::EXIT_OK);
}

/// The record is stored after the binary's layer is released and the git
/// directory removed, so what stays after its second try is in the
/// record's `left` as in the report's (review run 1 of #421: the record
/// was stored first and said nothing was left).
#[test]
fn what_the_host_keeps_is_in_the_record() {
    for (fault, named) in [
        ("host.end", "removing the git directory"),
        ("host.release_binary", "releasing the binary's layer"),
    ] {
        let rig = rig(vec![proposal()]);
        rig.host.faults.always.borrow_mut().push(fault);
        let (report, _, lines) = play(&rig, &plan(false), None);
        assert_eq!(report.outcome, Some("ready"), "{fault}: {report:?}");
        assert!(report.problems.is_empty(), "{fault}: {report:?}");
        assert_eq!(report.left.len(), 1, "{fault}: {report:?}");
        assert!(report.left[0].starts_with(named), "{fault}: {report:?}");
        assert_eq!(report.exit_code(), crate::EXIT_FAILED, "{fault}");
        assert_eq!(events(&lines, "onboard.cleanup_failed"), 1, "{fault}");
        assert_eq!(events(&lines, "onboard.retried"), 1, "{fault}");
        let record = stored(&rig, &report);
        assert_eq!(record.left, report.left, "{fault}");
        assert!(record.left_open.is_empty(), "{fault}");
    }
}

/// The record names what the builder left open as the report does.
#[test]
fn the_record_names_what_was_left_open() {
    let rig = rig(vec![proposal()]);
    let mut report = Report {
        left_open: vec![s("pod pod-7")],
        left: vec![s("ending the pod pod-7: busy")],
        ..Report::default()
    };
    let onboarded = Onboarded {
        build: BuildId::new(s("run-9")).expect("an id"),
        outcome: BuildOutcome::Question { text: s("which?") },
        config: None,
        passed: Vec::new(),
        checks: Vec::new(),
        cleanup: Vec::new(),
    };
    with_ports(&rig, |ports, _| {
        store(ports, &plan(false), onboarded, None, &mut report);
    });
    let record = stored(&rig, &report);
    assert_eq!(record.left_open, report.left_open);
    assert_eq!(record.left, report.left);
}

#[test]
fn a_handle_the_builder_never_ended_is_left_open() {
    let rig = rig(vec![proposal()]);
    let checkout = rig
        .git
        .fetch_base(&RepoUrl::new(s(REPO)), &commit())
        .expect("a checkout");
    let base = WorkspaceBytes::new(rig.git.snapshot(&checkout).expect("a snapshot"));
    let track = Track::default();
    let tracked = TrackedReplica {
        inner: &rig.replica,
        track: &track,
    };
    let egress = TrackedEgress {
        inner: &rig.egress,
        track: &track,
    };
    let session = egress
        .open(&[s("registry.npmjs.org:443")])
        .expect("a session");
    let prepared = tracked
        .prepare(
            &ReplicaConfig {
                bytes: OPERATOR_CONFIG.to_vec(),
                origin: ImageOrigin::Operator,
            },
            &base,
            Some(session.broker.clone()),
        )
        .result
        .expect("prepared");
    let pod = tracked
        .open(&prepared, Phase::Verify, &base, Vec::new())
        .expect("a pod");
    let faults = Faults::default();
    let sessions = FakeSessions {
        inner: &rig.api,
        faults: &faults,
    };
    let builders = FakeBuilders {
        agent: &rig.agent,
        faults: &faults,
        socket: RefCell::new(None),
    };
    let (log, lines) = Lines::log();
    let ports = Ports {
        git: &rig.git,
        replica: &rig.replica,
        egress: &rig.egress,
        tally: &*rig.tally,
        builds: &rig.builds,
        evidence: &rig.evidence,
        clock: &rig.clock,
        ids: &rig.ids,
        sessions: &sessions,
        host: &rig.host,
        builders: &builders,
        log: &log,
    };
    let swept = sweep(&ports, &track);
    assert_eq!(
        swept.left_open,
        vec![
            format!("pod {}", pod.as_str()),
            format!("prepared layer {}", prepared.as_str()),
            format!("egress session {}", session.id.as_str()),
        ]
    );
    assert!(swept.left.is_empty());
    assert_eq!(rig.replica.open_pods(), 0);
    assert_eq!(rig.replica.prepared_layers(), 0);
    assert!(rig.egress.open_sessions().is_empty());
    assert_eq!(events(&lines, "onboard.left_open"), 3);
    let report = Report {
        build: None,
        outcome: Some("ready"),
        record: Some(EvidenceRef::parse("sha256:aa").expect("ref")),
        left_open: swept.left_open,
        ..Report::default()
    };
    assert_eq!(report.exit_code(), crate::EXIT_FAILED);
}

#[test]
fn an_error_stores_no_record_and_still_sweeps() {
    // Every append fails after the build started: `Store`.
    let base = rig(vec![proposal()]);
    let (_, calls, _) = play(&base, &plan(false), None);
    let creates = calls
        .iter()
        .position(|c| c == "builds.create")
        .expect("create");
    let rig = rig(vec![proposal()]);
    rig.host.faults.always.borrow_mut().push("builds.append");
    let _ = creates;
    let (report, _, lines) = play(&rig, &plan(false), None);
    assert_eq!(report.record, None);
    assert_eq!(report.build, None);
    assert_eq!(report.exit_code(), crate::EXIT_FAILED);
    assert_eq!(report.line(), "failed: onboarding ended without a record");
    nothing_open(&rig, "store error");
    let failures: Vec<_> = lines
        .objects()
        .into_iter()
        .filter(|o| text(o, "event") == "onboard.failed")
        .collect();
    assert_eq!(failures.len(), 1);
    assert_eq!(text(&failures[0], "stage"), "build");
    // The build log stays: nothing the command does removes it.
    assert!(
        rig.host
            .faults
            .calls
            .borrow()
            .iter()
            .any(|c| c == "builds.create")
    );
}

#[test]
fn exit_is_zero_only_for_ready() {
    let cases: Vec<(&str, Vec<Response<ProposalReport>>, u32)> = vec![
        ("question", vec![question("which database?")], 2),
        (
            "exhausted",
            vec![Response::Answer(ProposalReport {
                proposal: EnvironmentProposal::Config {
                    bytes: b"unknown".to_vec(),
                    suites: Vec::new(),
                },
                transcript: Transcript::NotStored,
                cost_micro_usd: 1,
            })],
            1,
        ),
        (
            "failed",
            vec![Response::Fail(boneli_memory::ScriptedFailure {
                error_output: s("boom"),
                status: s("1"),
                cost_micro_usd: 1,
                transcript: Transcript::NotStored,
            })],
            2,
        ),
    ];
    for (kind, responses, attempts) in cases {
        let rig = rig(responses);
        let mut plan = plan(false);
        plan.budget = budget(attempts);
        let (report, _, _) = play(&rig, &plan, None);
        assert_eq!(report.outcome, Some(kind), "{report:?}");
        assert!(report.record.is_some(), "{kind}: no record");
        assert_eq!(report.exit_code(), crate::EXIT_FAILED, "{kind}");
        assert!(report.line().starts_with("failed: build "), "{kind}");
        assert!(
            report.line().contains(&format!(" {kind} record ")),
            "{kind}"
        );
        nothing_open(&rig, kind);
    }
    // Over budget: one job alone costs more than the build may.
    let rig = rig(vec![proposal()]);
    let mut plan = plan(false);
    plan.budget.budget.cost_micro_usd = 1;
    let (report, _, _) = play(&rig, &plan, None);
    assert_eq!(report.outcome, Some("over_budget"), "{report:?}");
    assert_eq!(report.exit_code(), crate::EXIT_FAILED);
    nothing_open(&rig, "over budget");
    let ready = self::rig(vec![proposal()]);
    let (report, _, _) = play(&ready, &self::plan(false), None);
    assert_eq!(report.exit_code(), crate::EXIT_OK);
}

#[test]
fn agent_text_stays_out_of_stdout_and_the_log() {
    let mut text_of_agent = String::from("\"\\\n\u{2028}\u{202e}\u{1b}[2J\u{200b}marker");
    while text_of_agent.len() < 4_096 {
        text_of_agent.push('q');
    }
    text_of_agent.truncate(4_096);
    let rig = rig(vec![question(&text_of_agent)]);
    let (report, _, lines) = play(&rig, &plan(false), None);
    assert_eq!(report.outcome, Some("question"));
    let record = stored(&rig, &report);
    assert_eq!(
        record.outcome,
        BuildOutcome::Question {
            text: text_of_agent.clone()
        }
    );
    let line = report.line();
    let log = lines
        .objects()
        .iter()
        .map(|o| boneli_json::to_string(&boneli_json::Value::Object(o.clone())).expect("json"))
        .collect::<Vec<_>>()
        .join("\n");
    for needle in [
        "marker", "qqqq", "\u{202e}", "\u{2028}", "\\u2028", "\\u202e",
    ] {
        assert!(!line.contains(needle), "stdout holds {needle:?}");
        assert!(!log.contains(needle), "the log holds {needle:?}");
    }
}
