//! The stages of `boneli debug` on the in-memory ports (ADR-114, D2): the
//! base check before any paid job, an egress session and job pods of its
//! own per job, the budget, the previous run, the summary, and a fault at
//! every port call the command makes, after which nothing is left.

use super::*;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::sync::Arc;

use boneli_agent_claude_code::{BINARY_PROGRAM, BinaryLayer, JobKind, JobPod, JobPods, JobRecord};
use boneli_app::{
    Adoption, Agent, AgentPolicy, BranchName, Broker, BrokerName, CaseOutcome, CheckCommand,
    CheckoutId, CodeCheck, CodeCheckOutcome, CodeCheckRun, CommitInfo, EgressError, EgressSession,
    EgressSessionId, EvidenceError, ExcludedFiles, FixRequest, ForgeRef, GateInputs, GitError,
    ImageOrigin, LayerRef, Limits, Phase, PodLimits, PrepareReport, ProbeFile, ProbedChecks,
    PullRequest, Refusals, RelativePath, Replica, ReplicaError, ReplicaPodId, ReproductionRequest,
    RootCauseReport, RootCauseRequest, RunData, RunLog, RunStart, SandboxError, SandboxId,
    SandboxSpec, Selection, ServiceRefusals, StoreError, SuiteInfo, SuiteRun, TestCase, TestReport,
    TreeFiles, TreePath, TriageReport, TriageRequest, WorkspaceBytes, WorkspaceChanges,
    WorkspaceExport, Written,
};
use boneli_domain::{
    CitationStatus, CodeCheckStatus, ExitStatus, GateFailure, Outcome, Patch, RunEvent, TestStatus,
    TicketSource, Transcript, TriageVerdict, UnreadablePath,
};
use boneli_egress_process::{Finished, SessionEnd};
use boneli_json::{Limits as JsonLimits, Value};
use boneli_memory::{
    AgentRequest, AgentScript, ForgeRequest, ForgeScript, GitCommit, MemoryAgent, MemoryEventStore,
    MemoryEvidence, MemoryForge, MemoryGit, MemoryReplica, MemoryVerifier, Pipeline, ReplicaScript,
    Response, ScriptCheck, ScriptedFailure, SequentialIds, StepClock, VerifierScript, pack_diff,
};
use boneli_sandbox_linux::LayerDisk;
use boneli_verifier_replica::{BaseProblem, CaseCounts};

use crate::egress::Sessions;
use crate::log::tests::Lines;

const CONFIG: &[u8] = b"replica";
const REPO: &str = "https://github.com/acme/invoices.git";
const BASE: &str = "0123456789abcdef0123456789abcdef01234567";
const REPLICA_COMMIT: &str = "89abcdef0123456789abcdef0123456789abcdef";
const INVOICE: &str = "fn total(a: u64) -> u64 {\n    a + 1\n}\n";
const INVOICE_FIXED: &str = "fn total(a: u64) -> u64 {\n    a\n}\n";
const AGENT_COST: u64 = 1_000;
const BINARY_LAYER: &str = "layer-binary";
const INJECTED: &str = "injected";
const JOB_LOG: &[u8] = b"allowed t=4 id=1 host=api.anthropic.com port=443\n";
const PREPARE_LOG: &[u8] = b"allowed t=1 id=1 host=registry.npmjs.org port=443\n";

/// Every port call of a run, by name, and the one that fails (from 1; 0
/// fails none).
#[derive(Default)]
struct Faults {
    at: Cell<usize>,
    calls: RefCell<Vec<&'static str>>,
}

impl Faults {
    fn hit(&self, call: &'static str) -> bool {
        let mut calls = self.calls.borrow_mut();
        calls.push(call);
        calls.len() == self.at.get()
    }
}

fn host_fault() -> FaultOrigin {
    FaultOrigin::Host
}

fn replica_error() -> ReplicaError {
    ReplicaError::Setup {
        detail: String::from(INJECTED),
        origin: host_fault(),
        timed_out: false,
    }
}

fn git_error() -> GitError {
    GitError::Failed {
        detail: String::from(INJECTED),
    }
}

fn job_failure() -> JobFailure {
    JobFailure::new(INJECTED, "exit status 70", 700).with_origin(host_fault())
}

struct FGit {
    inner: MemoryGit,
    f: Rc<Faults>,
}

impl Git for FGit {
    fn fetch_base(&self, repo: &RepoUrl, base: &CommitSha) -> Result<CheckoutId, GitError> {
        if self.f.hit("git.fetch_base") {
            return Err(git_error());
        }
        self.inner.fetch_base(repo, base)
    }

    fn read(
        &self,
        checkout: &CheckoutId,
        path: &RelativePath,
    ) -> Result<Option<Vec<u8>>, GitError> {
        if self.f.hit("git.read") {
            return Err(git_error());
        }
        self.inner.read(checkout, path)
    }

    fn files(&self, checkout: &CheckoutId) -> Result<TreeFiles, GitError> {
        if self.f.hit("git.files") {
            return Err(git_error());
        }
        self.inner.files(checkout)
    }

    fn with_files(
        &self,
        checkout: &CheckoutId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<CheckoutId, GitError> {
        if self.f.hit("git.with_files") {
            return Err(git_error());
        }
        self.inner.with_files(checkout, files)
    }

    fn snapshot(&self, checkout: &CheckoutId) -> Result<Vec<u8>, GitError> {
        if self.f.hit("git.snapshot") {
            return Err(git_error());
        }
        self.inner.snapshot(checkout)
    }

    fn diff(&self, checkout: &CheckoutId, workspace: &[u8]) -> Result<Vec<u8>, GitError> {
        if self.f.hit("git.diff") {
            return Err(git_error());
        }
        self.inner.diff(checkout, workspace)
    }

    fn changes_between(&self, from: &[u8], to: &[u8]) -> Result<WorkspaceChanges, GitError> {
        if self.f.hit("git.changes_between") {
            return Err(git_error());
        }
        self.inner.changes_between(from, to)
    }

    fn apply(&self, checkout: &CheckoutId, diff: &[u8]) -> Result<CheckoutId, GitError> {
        if self.f.hit("git.apply") {
            return Err(git_error());
        }
        self.inner.apply(checkout, diff)
    }

    fn patch_between(
        &self,
        base: &CheckoutId,
        after: &CheckoutId,
    ) -> Result<Result<Patch, UnreadablePath>, GitError> {
        if self.f.hit("git.patch_between") {
            return Err(git_error());
        }
        self.inner.patch_between(base, after)
    }

    fn push(
        &self,
        checkout: &CheckoutId,
        branch: &BranchName,
        commit: &CommitInfo,
    ) -> Result<CommitSha, GitError> {
        if self.f.hit("git.push") {
            return Err(git_error());
        }
        self.inner.push(checkout, branch, commit)
    }
}

/// The replica port over a `MemoryReplica`, every fallible call counted.
struct FReplica {
    inner: MemoryReplica,
    f: Rc<Faults>,
}

impl FReplica {
    fn call<T>(
        &self,
        name: &'static str,
        run: impl FnOnce() -> Result<T, ReplicaError>,
    ) -> Result<T, ReplicaError> {
        if self.f.hit(name) {
            return Err(replica_error());
        }
        run()
    }
}

impl Replica for FReplica {
    fn check(&self, config: &ReplicaConfig) -> Result<(), ReplicaError> {
        self.call("replica.check", || self.inner.check(config))
    }

    fn egress(&self, config: &ReplicaConfig) -> Result<Vec<String>, ReplicaError> {
        self.call("replica.egress", || self.inner.egress(config))
    }

    fn prepare(
        &self,
        config: &ReplicaConfig,
        workspace: &WorkspaceBytes,
        egress: Option<Broker>,
    ) -> PrepareReport {
        if self.f.hit("replica.prepare") {
            return PrepareReport {
                exemptions: Vec::new(),
                result: Err(replica_error()),
            };
        }
        self.inner.prepare(config, workspace, egress)
    }

    fn agent_policy(&self) -> AgentPolicy {
        self.inner.agent_policy()
    }

    fn runner_paths(&self, prepared: &PreparedId) -> Result<Vec<RelativePath>, ReplicaError> {
        self.call("replica.runner_paths", || self.inner.runner_paths(prepared))
    }

    fn code_checks(&self, prepared: &PreparedId) -> Result<Vec<CodeCheck>, ReplicaError> {
        self.call("replica.code_checks", || self.inner.code_checks(prepared))
    }

    fn check_commands(&self, prepared: &PreparedId) -> Result<Vec<CheckCommand>, ReplicaError> {
        self.call("replica.check_commands", || {
            self.inner.check_commands(prepared)
        })
    }

    fn excluded_files(&self, prepared: &PreparedId) -> Result<Vec<ExcludedFiles>, ReplicaError> {
        self.call("replica.excluded_files", || {
            self.inner.excluded_files(prepared)
        })
    }

    fn gate_inputs(&self, config: &ReplicaConfig) -> Result<GateInputs, ReplicaError> {
        self.call("replica.gate_inputs", || self.inner.gate_inputs(config))
    }

    fn open(
        &self,
        prepared: &PreparedId,
        phase: Phase,
        workspace: &WorkspaceBytes,
        brokers: Vec<Broker>,
    ) -> Result<ReplicaPodId, ReplicaError> {
        self.call("replica.open", || {
            self.inner.open(prepared, phase, workspace, brokers)
        })
    }

    fn open_checked(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
    ) -> Result<(ReplicaPodId, Vec<CodeCheckRun>), ReplicaError> {
        self.call("replica.open_checked", || {
            self.inner.open_checked(prepared, workspace)
        })
    }

    fn probe_checks(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
        files: &[ProbeFile],
    ) -> Result<ProbedChecks, ReplicaError> {
        self.call("replica.probe_checks", || {
            self.inner.probe_checks(prepared, workspace, files)
        })
    }

    fn run_data(&self, pod: &ReplicaPodId, run: &RunId) -> Result<RunData, ReplicaError> {
        self.call("replica.run_data", || self.inner.run_data(pod, run))
    }

    fn test(
        &self,
        pod: &ReplicaPodId,
        run: &RunId,
        selection: &Selection,
    ) -> Result<TestReport, ReplicaError> {
        self.call("replica.test", || self.inner.test(pod, run, selection))
    }

    fn suites(&self, config: &ReplicaConfig) -> Result<Vec<SuiteInfo>, ReplicaError> {
        self.call("replica.suites", || self.inner.suites(config))
    }

    fn plant(
        &self,
        pod: &ReplicaPodId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<(), ReplicaError> {
        self.call("replica.plant", || self.inner.plant(pod, files))
    }

    fn export(&self, pod: &ReplicaPodId) -> Result<Vec<u8>, ReplicaError> {
        self.call("replica.export", || self.inner.export(pod))
    }

    fn export_with_skipped(&self, pod: &ReplicaPodId) -> Result<WorkspaceExport, ReplicaError> {
        self.call("replica.export_with_skipped", || {
            self.inner.export_with_skipped(pod)
        })
    }

    fn adopt(
        &self,
        config: &ReplicaConfig,
        adoption: &Adoption,
    ) -> Result<ReplicaConfig, ReplicaError> {
        self.call("replica.adopt", || self.inner.adopt(config, adoption))
    }

    fn sandbox(&self, pod: &ReplicaPodId) -> Result<SandboxId, ReplicaError> {
        self.call("replica.sandbox", || self.inner.sandbox(pod))
    }

    fn close(&self, pod: &ReplicaPodId) -> Result<(), ReplicaError> {
        // A failed close still closes in memory, so the run's end can
        // only be told by what it reports.
        let failed = self.f.hit("replica.close");
        let closed = self.inner.close(pod);
        if failed { Err(replica_error()) } else { closed }
    }

    fn release(&self, prepared: &PreparedId) -> Result<(), ReplicaError> {
        let failed = self.f.hit("replica.release");
        let released = self.inner.release(prepared);
        if failed {
            Err(replica_error())
        } else {
            released
        }
    }
}

/// The agent side of the replica adapter: an `Agent` open with the
/// brokers, and an environment.
struct FakePods {
    replica: FReplica,
    f: Rc<Faults>,
}

impl AgentPods for FakePods {
    fn replica(&self) -> &dyn Replica {
        &self.replica
    }

    fn open_agent(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
        brokers: Vec<Broker>,
        _: Vec<LayerRef>,
        _: AgentExtra,
    ) -> Result<ReplicaPodId, ReplicaError> {
        if self.f.hit("pods.open_agent") {
            return Err(ReplicaError::Setup {
                detail: String::from("a setup step failed"),
                origin: FaultOrigin::Workload,
                timed_out: false,
            });
        }
        Replica::open(&self.replica, prepared, Phase::Agent, workspace, brokers)
    }

    fn agent_environment(
        &self,
        _: &ReplicaPodId,
        _: &RunId,
    ) -> Result<Vec<(String, String)>, ReplicaError> {
        if self.f.hit("pods.agent_environment") {
            return Err(replica_error());
        }
        Ok(vec![(String::from("NODE_ENV"), String::from("test"))])
    }
}

/// Sessions with fixed logs: the first is the prepare's, every other a
/// job's.
struct FSessions {
    f: Rc<Faults>,
    pods: Rc<FakePods>,
    opened: RefCell<Vec<Vec<String>>>,
    finished: Cell<usize>,
    open_at_finish: RefCell<Vec<usize>>,
    /// The session, by its number (1 the first), whose log is cut.
    cut: Option<usize>,
}

impl Sessions for FSessions {
    fn open(&self, hosts: &[String]) -> Result<EgressSession, EgressError> {
        if self.f.hit("egress.open") {
            return Err(EgressError::Failed {
                detail: String::from(INJECTED),
            });
        }
        let mut opened = self.opened.borrow_mut();
        opened.push(hosts.to_vec());
        Ok(EgressSession {
            id: EgressSessionId::new(format!("egress-{}", opened.len())),
            broker: Broker {
                name: BrokerName::parse("egress").expect("a name"),
                socket: format!("/s/{}", opened.len()),
            },
        })
    }

    fn finish(&self, session: &EgressSession) -> Result<Finished, EgressError> {
        self.finished.set(self.finished.get() + 1);
        self.open_at_finish
            .borrow_mut()
            .push(self.pods.replica.inner.open_pods());
        if self.f.hit("egress.finish") {
            return Err(EgressError::Failed {
                detail: String::from(INJECTED),
            });
        }
        let number = session
            .id
            .as_str()
            .trim_start_matches("egress-")
            .parse::<usize>()
            .expect("a number");
        let end = if self.cut == Some(number) {
            SessionEnd::Truncated
        } else {
            SessionEnd::Whole
        };
        Ok(Finished {
            log: if number == 1 { PREPARE_LOG } else { JOB_LOG }.to_vec(),
            end,
        })
    }
}

/// A sandbox in which the run only releases the binary's layer.
struct ReleaseSandbox {
    f: Rc<Faults>,
    released: RefCell<Vec<LayerRef>>,
}

fn no_sandbox<T>() -> Result<T, SandboxError> {
    Err(SandboxError::Failed {
        detail: String::from("not in this test"),
        origin: FaultOrigin::Host,
    })
}

impl Sandbox for ReleaseSandbox {
    fn create(&self, _: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        no_sandbox()
    }

    fn exec(
        &self,
        _: &SandboxId,
        _: &boneli_app::Command,
        _: &boneli_app::Limits,
    ) -> Result<boneli_app::ExecResult, SandboxError> {
        no_sandbox()
    }

    fn start(&self, _: &SandboxId, _: &boneli_app::Command) -> Result<(), SandboxError> {
        no_sandbox()
    }

    fn service_refusals(&self, _: &SandboxId) -> Result<Vec<ServiceRefusals>, SandboxError> {
        no_sandbox()
    }

    fn copy_out(&self, _: &SandboxId, _: &RelativePath) -> Result<Vec<u8>, SandboxError> {
        no_sandbox()
    }

    fn export(&self, _: &SandboxId) -> Result<Vec<u8>, SandboxError> {
        no_sandbox()
    }

    fn export_with_skipped(&self, _: &SandboxId) -> Result<WorkspaceExport, SandboxError> {
        no_sandbox()
    }

    fn seal(&self, _: &SandboxId, _: &[RelativePath]) -> Result<LayerRef, SandboxError> {
        no_sandbox()
    }

    fn release(&self, layer: &LayerRef) -> Result<(), SandboxError> {
        self.released.borrow_mut().push(layer.clone());
        if self.f.hit("sandbox.release") {
            return no_sandbox();
        }
        Ok(())
    }

    fn destroy(&self, _: &SandboxId) -> Result<(), SandboxError> {
        no_sandbox()
    }
}

struct FHost {
    f: Rc<Faults>,
    seals: Cell<u32>,
    ends: Cell<u32>,
}

impl RunHost for FHost {
    fn seal_binary(&self, _: &dyn Sandbox) -> Result<BinaryLayer, String> {
        self.seals.set(self.seals.get() + 1);
        if self.f.hit("host.seal_binary") {
            return Err(String::from(INJECTED));
        }
        Ok(BinaryLayer {
            layer: LayerRef::new(String::from(BINARY_LAYER)),
            program: String::from(BINARY_PROGRAM),
        })
    }

    fn image_env(&self) -> Result<Vec<(String, String)>, String> {
        if self.f.hit("host.image_env") {
            return Err(String::from(INJECTED));
        }
        Ok(vec![(String::from("PATH"), String::from("/usr/bin"))])
    }

    fn disk(&self) -> Option<LayerDisk> {
        Some(LayerDisk {
            budget: 1_000,
            kept: 0,
            sealing: 0,
            removing: 0,
        })
    }

    fn net_namespace(&self) -> Result<String, String> {
        Ok(String::from("net:[1]"))
    }

    fn end(&self) -> Result<(), String> {
        self.ends.set(self.ends.get() + 1);
        if self.f.hit("host.end") {
            return Err(String::from(INJECTED));
        }
        Ok(())
    }
}

struct FEvidence {
    inner: MemoryEvidence,
    f: Rc<Faults>,
}

impl Evidence for FEvidence {
    fn put(&self, content: &[u8]) -> Result<EvidenceRef, EvidenceError> {
        if self.f.hit("evidence.put") {
            return Err(EvidenceError::Unavailable {
                detail: String::from(INJECTED),
            });
        }
        self.inner.put(content)
    }

    fn get(&self, reference: &EvidenceRef) -> Result<Vec<u8>, EvidenceError> {
        if self.f.hit("evidence.get") {
            return Err(EvidenceError::Unavailable {
                detail: String::from(INJECTED),
            });
        }
        self.inner.get(reference)
    }
}

struct FEvents {
    inner: MemoryEventStore,
    f: Rc<Faults>,
}

fn store_error() -> StoreError {
    StoreError::Unavailable {
        detail: String::from(INJECTED),
    }
}

impl EventStore for FEvents {
    fn create(&self, id: &RunId, start: &RunStart) -> Result<(), StoreError> {
        if self.f.hit("events.create") {
            return Err(store_error());
        }
        self.inner.create(id, start)
    }

    fn append(&self, id: &RunId, event: &RunEvent) -> Result<(), StoreError> {
        if self.f.hit("events.append") {
            return Err(store_error());
        }
        self.inner.append(id, event)
    }

    fn load(&self, id: &RunId) -> Result<RunLog, StoreError> {
        if self.f.hit("events.load") {
            return Err(store_error());
        }
        self.inner.load(id)
    }
}

struct FForge {
    inner: MemoryForge,
    f: Rc<Faults>,
}

impl Forge for FForge {
    fn post_questions(
        &self,
        ticket: &Ticket,
        questions: &[String],
    ) -> Result<ForgeRef, JobFailure> {
        if self.f.hit("forge.post_questions") {
            return Err(job_failure());
        }
        self.inner.post_questions(ticket, questions)
    }

    fn open_pull_request(&self, request: &PullRequest) -> Result<ForgeRef, JobFailure> {
        if self.f.hit("forge.open_pull_request") {
            return Err(job_failure());
        }
        self.inner.open_pull_request(request)
    }

    /// Asked by the wiring before the stages, never inside them.
    fn contains_base(&self, base: &CommitSha) -> Result<bool, JobFailure> {
        self.inner.contains_base(base)
    }
}

/// The verifier of a run: the gates as scripted, the base check as given.
struct FVerifier<'a> {
    inner: MemoryVerifier,
    parent: &'a FakeVerifiers,
}

impl FVerifier<'_> {
    fn call<T>(
        &self,
        name: &'static str,
        run: impl FnOnce() -> Result<T, JobFailure>,
    ) -> Result<T, JobFailure> {
        if self.parent.f.hit(name) {
            return Err(job_failure());
        }
        run()
    }
}

impl Verifier for FVerifier<'_> {
    fn check_reproduction(&self, base: &CommitSha, test: &[u8]) -> Result<TestStatus, JobFailure> {
        self.call("verifier.check_reproduction", || {
            self.inner.check_reproduction(base, test)
        })
    }

    fn verify_citations(
        &self,
        base: &CommitSha,
        citations: &[Citation],
    ) -> Result<Vec<CitationStatus>, JobFailure> {
        self.call("verifier.verify_citations", || {
            self.inner.verify_citations(base, citations)
        })
    }

    fn verify_fix(
        &self,
        base: &CommitSha,
        diff: &[u8],
        test: &[u8],
    ) -> Result<FixChecks, JobFailure> {
        self.call("verifier.verify_fix", || {
            self.inner.verify_fix(base, diff, test)
        })
    }
}

impl RunVerifier for FVerifier<'_> {
    fn check_base(&self, base: &CommitSha) -> Result<BaseCheck, JobFailure> {
        self.parent.based.borrow_mut().push(base.clone());
        self.call("verifier.check_base", || Ok(self.parent.base.clone()))
    }
}

struct FakeVerifiers {
    f: Rc<Faults>,
    script: RefCell<Option<VerifierScript>>,
    base: BaseCheck,
    /// The repository and layer each verifier was built for.
    built: RefCell<Vec<(RepoUrl, PreparedId)>>,
    /// The commits the base check ran on.
    based: RefCell<Vec<CommitSha>>,
}

impl Verifiers for FakeVerifiers {
    fn verifier(&self, repo: &RepoUrl, prepared: &PreparedId) -> Box<dyn RunVerifier + '_> {
        self.built
            .borrow_mut()
            .push((repo.clone(), prepared.clone()));
        let script = self.script.borrow_mut().take().unwrap_or_default();
        Box::new(FVerifier {
            inner: MemoryVerifier::new(script),
            parent: self,
        })
    }
}

/// The agent of every job: opens a pod through the job's `JobPods` as the
/// adapter does, closes it (but in `leaves`), stores a transcript and
/// answers from one `MemoryAgent`.
struct FakeJobAgents {
    f: Rc<Faults>,
    agent: MemoryAgent,
    evidence: Rc<FEvidence>,
    base: Vec<u8>,
    leaves: Option<JobKind>,
    /// Each job's egress socket and repository, in order.
    sessions: RefCell<Vec<(String, RepoUrl)>>,
}

impl JobAgents for FakeJobAgents {
    fn agent<'s>(&'s self, session: JobSession<'_>) -> Result<Box<dyn JobAgent + 's>, String> {
        if self.f.hit("agents.agent") {
            return Err(String::from(INJECTED));
        }
        self.sessions
            .borrow_mut()
            .push((session.egress_socket.to_owned(), session.repo.clone()));
        Ok(Box::new(FakeJob {
            parent: self,
            pods: session.pods,
            layer: session.binary.layer.clone(),
            socket: session.egress_socket.to_owned(),
            records: RefCell::new(Vec::new()),
        }))
    }
}

struct FakeJob<'a> {
    parent: &'a FakeJobAgents,
    pods: Rc<dyn JobPods>,
    layer: LayerRef,
    socket: String,
    records: RefCell<Vec<JobRecord>>,
}

impl FakeJob<'_> {
    fn run<T>(
        &self,
        kind: JobKind,
        call: &'static str,
        answer: impl FnOnce() -> Result<T, JobFailure>,
        stored: impl FnOnce(&mut T, Transcript),
    ) -> Result<T, JobFailure> {
        let egress = Broker {
            name: BrokerName::parse("egress").expect("a name"),
            socket: self.socket.clone(),
        };
        let workspace = WorkspaceBytes::new(self.parent.base.clone());
        let pod: JobPod = self
            .pods
            .open(kind, workspace, std::slice::from_ref(&self.layer), egress)
            .map_err(|e| JobFailure::new(&format!("the job pod: {e}"), "", 0))?;
        if self.parent.leaves != Some(kind) {
            self.pods
                .close(&pod.sandbox)
                .map_err(|e| JobFailure::new(&format!("closing the job pod: {e}"), "", 0))?;
        }
        let reference = self
            .parent
            .evidence
            .put(format!("transcript of {kind:?}").as_bytes())
            .map_err(|e| JobFailure::new(&format!("the transcript: {e}"), "", 0))?;
        let transcript = Transcript::Stored(reference.clone());
        self.records.borrow_mut().push(JobRecord {
            job: kind,
            playbook_id: String::from("p"),
            playbook_version: "a".repeat(64),
            transcript: Some(reference),
            status: String::from("success"),
            charged_micro_usd: AGENT_COST,
            cost_known: true,
            subtype: None,
            num_turns: Some(3),
            model_usage: Vec::new(),
            permission_denials: 0,
            refusals: Refusals::none(),
            max_line_values: 0,
            playbook_lines_withheld: 0,
        });
        let answer = answer();
        if self.parent.f.hit(call) {
            return Err(JobFailure::new(INJECTED, "exit status 70", 700)
                .with_transcript(transcript)
                .with_origin(host_fault()));
        }
        answer.map(|mut a| {
            stored(&mut a, transcript);
            a
        })
    }
}

impl Agent for FakeJob<'_> {
    fn triage(&self, request: &TriageRequest) -> Result<TriageReport, JobFailure> {
        self.run(
            JobKind::Triage,
            "agent.triage",
            || self.parent.agent.triage(request),
            |a, t| a.transcript = t,
        )
    }

    fn write_reproduction(&self, request: &ReproductionRequest) -> Result<Written, JobFailure> {
        self.run(
            JobKind::Reproduction,
            "agent.write_reproduction",
            || self.parent.agent.write_reproduction(request),
            |a, t| a.transcript = t,
        )
    }

    fn analyze_root_cause(
        &self,
        request: &RootCauseRequest,
    ) -> Result<RootCauseReport, JobFailure> {
        self.run(
            JobKind::RootCause,
            "agent.analyze_root_cause",
            || self.parent.agent.analyze_root_cause(request),
            |a, t| a.transcript = t,
        )
    }

    fn write_fix(&self, request: &FixRequest) -> Result<Written, JobFailure> {
        self.run(
            JobKind::Fix,
            "agent.write_fix",
            || self.parent.agent.write_fix(request),
            |a, t| a.transcript = t,
        )
    }
}

impl JobAgent for FakeJob<'_> {
    fn records(&self) -> Vec<JobRecord> {
        self.records.borrow().clone()
    }
}

fn tree_path(path: &str) -> TreePath {
    TreePath::parse(path.as_bytes()).expect("a path")
}

fn tree() -> BTreeMap<TreePath, Vec<u8>> {
    let mut files = BTreeMap::new();
    files.insert(tree_path("src/invoice.rs"), INVOICE.as_bytes().to_vec());
    files.insert(
        tree_path("test/a.test.js"),
        b"test('adds', () => {})\n".to_vec(),
    );
    files
}

fn fix_diff() -> Vec<u8> {
    pack_diff(&[(
        tree_path("src/invoice.rs"),
        Some(INVOICE_FIXED.as_bytes().to_vec()),
    )])
}

fn base() -> CommitSha {
    CommitSha::parse(BASE).expect("a sha")
}

fn citations() -> Vec<Citation> {
    [42, 7]
        .into_iter()
        .map(|line| Citation {
            path: String::from("src/invoice.rs"),
            line,
            sha: base(),
            quote: String::from("a + 1"),
        })
        .collect()
}

fn ready() -> Response<TriageReport> {
    Response::Answer(TriageReport {
        verdict: TriageVerdict::Ready,
        cost_micro_usd: AGENT_COST,
        transcript: Transcript::NotRun,
    })
}

fn needs(questions: &[&str]) -> Response<TriageReport> {
    Response::Answer(TriageReport {
        verdict: TriageVerdict::NeedsInformation {
            questions: questions.iter().map(|q| String::from(*q)).collect(),
        },
        cost_micro_usd: AGENT_COST,
        transcript: Transcript::NotRun,
    })
}

fn written(content: Vec<u8>, cost: u64) -> Response<Written> {
    Response::Answer(Written {
        content,
        cost_micro_usd: cost,
        transcript: Transcript::NotRun,
    })
}

fn agent_script(triage: Response<TriageReport>, cost: u64) -> AgentScript {
    AgentScript {
        triage: vec![triage],
        write_reproduction: vec![written(b"test('one cent')".to_vec(), cost)],
        analyze_root_cause: vec![Response::Answer(RootCauseReport {
            analysis: b"cause".to_vec(),
            citations: citations(),
            cost_micro_usd: cost,
            transcript: Transcript::NotRun,
        })],
        write_fix: vec![written(fix_diff(), cost)],
    }
}

fn passing_checks() -> FixChecks {
    FixChecks {
        reproduction_test: TestStatus::Passed,
        reproduction_test_unchanged: boneli_domain::CheckStatus::Passed,
        previously_green_tests: boneli_domain::CheckStatus::Passed,
        lint: CodeCheckStatus::Passed {
            places: std::num::NonZeroU32::MIN,
        },
        typecheck: CodeCheckStatus::Passed {
            places: std::num::NonZeroU32::MIN,
        },
    }
}

fn verifier_script() -> VerifierScript {
    VerifierScript {
        check_reproduction: vec![Response::Answer(TestStatus::FailedOnAssertion)],
        verify_citations: vec![Response::Answer(vec![CitationStatus::Verified; 2])],
        verify_fix: vec![Response::Answer(passing_checks())],
    }
}

fn green_base() -> BaseCheck {
    BaseCheck {
        green: true,
        baseline: CaseCounts {
            passed: 2,
            failed: 0,
            errored: 0,
            skipped: 0,
        },
        problems: Vec::new(),
    }
}

fn lint() -> ScriptCheck {
    ScriptCheck {
        check: CodeCheck::Lint,
        failure_exit: 1,
        otherwise: CodeCheckOutcome::Clean,
        after_setup: false,
        scope: Vec::new(),
        finds_plants: true,
        ignores_input: false,
        names_files: false,
        trailing_bytes: 0,
        limits: Limits {
            wall_ms: 60_000,
            output_bytes: 1 << 20,
        },
    }
}

fn replica_script() -> ReplicaScript {
    let case = |name: &str| TestCase {
        file: String::from("test/a.test.js"),
        name: String::from(name),
        outcome: CaseOutcome::Passed,
        failures: Vec::new(),
    };
    ReplicaScript {
        egress: vec![String::from("registry.npmjs.org:443")],
        min_passed: vec![2],
        max_live_copies: 4,
        suites: vec![SuiteRun {
            suite: String::from("unit"),
            status: ExitStatus::Code(0),
            cases: vec![case("adds"), case("subtracts")],
            refusals: Refusals::none(),
        }],
        no_report: Vec::new(),
        runner_paths: Vec::new(),
        excluded: Vec::new(),
        artifacts: false,
        exclusions: false,
        images: Vec::new(),
        pod: PodLimits {
            memory_bytes: 1 << 30,
            processes: 64,
            cpu_millis: 1_000,
            workspace_bytes: 1 << 20,
            workspace_inodes: 1_000,
            tmp_bytes: 1 << 20,
            shm_bytes: 1 << 20,
        },
        command: Limits {
            wall_ms: 60_000,
            output_bytes: 1 << 20,
        },
        exemptions: Vec::new(),
        prepare_fails: false,
        suffixes: vec![vec![String::from(".test.js")]],
        setup_writes: Vec::new(),
        setup_links: Vec::new(),
        baseline_writes: Vec::new(),
        pipeline: Pipeline::default(),
        single_pipeline: None,
        racy: None,
        uncovered: Vec::new(),
        command_suffixes: Vec::new(),
        checks: vec![lint()],
        setup_fails_on: Vec::new(),
        setup_needs: Vec::new(),
        data_fails: false,
        overlapping: false,
        suite_pipelines: Vec::new(),
        scratch: None,
        skipped_nodes: Vec::new(),
    }
}

fn ticket() -> Ticket {
    Ticket {
        source: TicketSource::GitHub,
        key: String::from("acme/invoices#17"),
        title: String::from("Invoice total is one cent too high"),
        body: String::from("Three-line invoices are one cent off."),
    }
}

/// What a test changes of a run that delivers.
struct Knobs {
    /// The port call that fails (from 1); 0, none.
    at: usize,
    base: BaseCheck,
    agent: AgentScript,
    verifier: VerifierScript,
    forge: ForgeScript,
    /// Each measured job's length.
    step: u64,
    budget: Budget,
    patch_limits: PatchLimits,
    leaves: Option<JobKind>,
    cut: Option<usize>,
    previous: Option<RunId>,
    ticket: Ticket,
    dry_run: bool,
}

impl Default for Knobs {
    fn default() -> Knobs {
        Knobs {
            at: 0,
            base: green_base(),
            agent: agent_script(ready(), AGENT_COST),
            verifier: verifier_script(),
            forge: ForgeScript::default(),
            step: 300,
            budget: Budget {
                cost_micro_usd: 1_000_000,
                duration_ms: 600_000,
            },
            patch_limits: PatchLimits::DEFAULT,
            leaves: None,
            cut: None,
            previous: None,
            ticket: ticket(),
            dry_run: false,
        }
    }
}

/// What a run shares with a later one: the run logs, the evidence and the
/// ids.
struct Shared {
    events: MemoryEventStore,
    evidence: MemoryEvidence,
    ids: Arc<SequentialIds>,
}

impl Shared {
    fn new() -> Shared {
        Shared {
            events: MemoryEventStore::new(),
            evidence: MemoryEvidence::new(),
            ids: Arc::new(SequentialIds::new()),
        }
    }
}

/// A run and everything it touched.
struct Ran {
    plan: DebugPlan,
    summary: DebugSummary,
    stored: Option<EvidenceRef>,
    line: String,
    calls: Vec<&'static str>,
    sessions: Vec<Vec<String>>,
    finished: usize,
    open_at_finish: Vec<usize>,
    open_pods: usize,
    prepared_layers: usize,
    released: Vec<LayerRef>,
    seals: u32,
    ends: u32,
    jobs: Vec<(String, RepoUrl)>,
    agent: Vec<AgentRequest>,
    forge: Vec<ForgeRequest>,
    built: Vec<(RepoUrl, PreparedId)>,
    based: Vec<CommitSha>,
    gate_calls: usize,
    lines: Lines,
    events: MemoryEventStore,
    evidence: MemoryEvidence,
}

impl Ran {
    fn outcome(&self) -> &Outcome {
        self.summary.outcome.as_ref().expect("an outcome")
    }

    fn failure(&self) -> &Failure {
        self.summary.failure.as_ref().expect("a failure")
    }

    fn json(&self) -> boneli_json::Object {
        let stored = self.stored.as_ref().expect("a stored summary");
        let bytes = self.evidence.get(stored).expect("the summary");
        match parse(&bytes) {
            Value::Object(o) => o,
            other => panic!("{other:?}"),
        }
    }

    /// What every debug run leaves behind, however it ended.
    fn assert_clean(&self, what: &str) {
        assert_eq!(self.open_pods, 0, "{what}: a pod is open");
        assert_eq!(
            self.prepared_layers, 0,
            "{what}: the prepared layer is kept"
        );
        let sealed = self
            .summary
            .failure
            .as_ref()
            .is_none_or(|f| f.stage != "seal");
        if sealed {
            assert_eq!(
                self.released,
                [LayerRef::new(String::from(BINARY_LAYER))],
                "{what}: the binary's layer"
            );
        } else {
            assert!(self.released.is_empty(), "{what}");
        }
        assert_eq!(self.ends, 1, "{what}: the git root");
        assert_eq!(
            self.sessions.len(),
            self.finished,
            "{what}: a session is left"
        );
        assert!(
            self.open_at_finish.iter().all(|n| *n == 0),
            "{what}: a session ended under an open pod: {:?}",
            self.open_at_finish
        );
        assert_eq!(self.summary.run, self.plan.run.as_str(), "{what}");
    }
}

fn parse(bytes: &[u8]) -> Value {
    let limits = JsonLimits::new(1 << 22, 16, 100_000).expect("limits");
    boneli_json::parse(bytes, &limits).expect("JSON")
}

fn go(knobs: Knobs) -> Ran {
    go_on(knobs, Shared::new())
}

fn go_on(knobs: Knobs, shared: Shared) -> Ran {
    let f = Rc::new(Faults::default());
    f.at.set(knobs.at);
    let git = FGit {
        inner: MemoryGit::new(vec![GitCommit {
            repo: RepoUrl::new(String::from(REPO)),
            sha: base(),
            files: tree(),
        }]),
        f: Rc::clone(&f),
    };
    let pods = Rc::new(FakePods {
        replica: FReplica {
            inner: MemoryReplica::new(vec![(CONFIG.to_vec(), replica_script())]),
            f: Rc::clone(&f),
        },
        f: Rc::clone(&f),
    });
    let sessions = FSessions {
        f: Rc::clone(&f),
        pods: Rc::clone(&pods),
        opened: RefCell::new(Vec::new()),
        finished: Cell::new(0),
        open_at_finish: RefCell::new(Vec::new()),
        cut: knobs.cut,
    };
    let sandbox = ReleaseSandbox {
        f: Rc::clone(&f),
        released: RefCell::new(Vec::new()),
    };
    let evidence = Rc::new(FEvidence {
        inner: shared.evidence,
        f: Rc::clone(&f),
    });
    let events = FEvents {
        inner: shared.events,
        f: Rc::clone(&f),
    };
    let host = FHost {
        f: Rc::clone(&f),
        seals: Cell::new(0),
        ends: Cell::new(0),
    };
    let agents = FakeJobAgents {
        f: Rc::clone(&f),
        agent: MemoryAgent::new(knobs.agent),
        evidence: Rc::clone(&evidence),
        base: boneli_memory::pack_tree(&tree()),
        leaves: knobs.leaves,
        sessions: RefCell::new(Vec::new()),
    };
    let verifiers = FakeVerifiers {
        f: Rc::clone(&f),
        script: RefCell::new(Some(knobs.verifier)),
        base: knobs.base,
        built: RefCell::new(Vec::new()),
        based: RefCell::new(Vec::new()),
    };
    let forge = FForge {
        inner: MemoryForge::scripted(knobs.forge),
        f: Rc::clone(&f),
    };
    let clock = StepClock::new(1_000, knobs.step);
    // As the wiring draws it: `dry-` for a dry run (ADR-114, D8).
    let run = plan_id(&*shared.ids, knobs.dry_run);
    let ids = crate::ids::FirstThen::new(run.clone(), Arc::clone(&shared.ids));
    let plan = DebugPlan {
        run,
        replica: ReplicaConfig {
            bytes: CONFIG.to_vec(),
            origin: ImageOrigin::Operator,
        },
        repo: RepoUrl::new(String::from(REPO)),
        base: base(),
        replica_commit: CommitSha::parse(REPLICA_COMMIT).expect("a sha"),
        first: ContainerName::parse("app").expect("a name"),
        ticket: knobs.ticket,
        budget: knobs.budget,
        patch_limits: knobs.patch_limits,
        previous: knobs.previous,
        dry_run: knobs.dry_run,
        extra: AgentExtra {
            memory_bytes: 1 << 30,
            processes: 512,
        },
    };
    let (log, lines) = Lines::log();
    let ports = DebugPorts {
        git: &git,
        pods: Rc::clone(&pods) as Rc<dyn AgentPods>,
        sandbox: &sandbox,
        sessions: &sessions,
        evidence: &*evidence,
        events: &events,
        host: &host,
        agents: &agents,
        verifiers: &verifiers,
        forge: &forge,
        clock: &clock,
        ids: &ids,
        pod_ids: Rc::new(SequentialIds::new()),
        log: &log,
    };
    let (summary, stored) = debug(&ports, &plan);
    let line = report::report(
        &log,
        &summary,
        stored.as_ref(),
        std::path::Path::new("/var/lib/boneli/store"),
    );
    drop(ports);
    let calls = f.calls.borrow().clone();
    let gate_calls = calls
        .iter()
        .filter(|c| c.starts_with("verifier.") && **c != "verifier.check_base")
        .count();
    let agent = agents.agent.requests();
    let jobs = agents.sessions.borrow().clone();
    drop(agents);
    let evidence = Rc::into_inner(evidence).expect("one owner").inner;
    Ran {
        plan,
        summary,
        stored,
        line,
        calls,
        sessions: sessions.opened.into_inner(),
        finished: sessions.finished.get(),
        open_at_finish: sessions.open_at_finish.into_inner(),
        open_pods: pods.replica.inner.open_pods(),
        prepared_layers: pods.replica.inner.prepared_layers(),
        released: sandbox.released.into_inner(),
        seals: host.seals.get(),
        ends: host.ends.get(),
        jobs,
        agent,
        forge: forge.inner.requests(),
        built: verifiers.built.into_inner(),
        based: verifiers.based.into_inner(),
        gate_calls,
        lines,
        events: events.inner,
        evidence,
    }
}

fn share(ran: Ran) -> Shared {
    // The next run draws after this one's ids.
    let ids = Arc::new(SequentialIds::new());
    let _ = ids.run_id();
    Shared {
        events: ran.events,
        evidence: ran.evidence,
        ids,
    }
}

#[test]
fn a_debug_run_that_delivers() {
    let ran = go(Knobs::default());
    assert!(ran.summary.held(), "{:?}", ran.summary.failure);
    ran.assert_clean("delivered");
    assert!(
        matches!(ran.outcome(), Outcome::Delivered { overrun: None, .. }),
        "{:?}",
        ran.outcome()
    );
    assert_eq!(exit_code(&ran.summary, ran.stored.as_ref()), crate::EXIT_OK);
    // One session for the prepare, then one per job, each on the agent's
    // list alone.
    let agent = vec![String::from("api.anthropic.com:443")];
    assert_eq!(
        ran.sessions,
        [
            vec![String::from("registry.npmjs.org:443")],
            agent.clone(),
            agent.clone(),
            agent.clone(),
            agent,
        ]
    );
    // Each job got its own session's socket.
    let sockets: Vec<&str> = ran.jobs.iter().map(|(s, _)| s.as_str()).collect();
    assert_eq!(sockets, ["/s/2", "/s/3", "/s/4", "/s/5"]);
    assert_eq!(ran.summary.egress_logs.jobs.len(), 4);
    let names: Vec<&str> = ran
        .summary
        .egress_logs
        .jobs
        .iter()
        .map(|(n, _)| n.as_str())
        .collect();
    assert_eq!(names, ["triage", "reproduction", "root_cause", "fix"]);
    assert!(
        ran.summary
            .egress_logs
            .jobs
            .iter()
            .all(|(_, l)| l.is_some())
    );
    assert_eq!(ran.summary.jobs.len(), 4);
    assert_eq!(ran.seals, 1);
    // The base check ran on `--base`, before the gates, once.
    assert_eq!(ran.based, [base()]);
    let first_base = ran.calls.iter().position(|c| *c == "verifier.check_base");
    let first_agent = ran.calls.iter().position(|c| *c == "agents.agent");
    assert!(first_base < first_agent, "{:?}", ran.calls);
    let json = ran.json();
    assert_eq!(text(&json, "kind"), "debug");
    assert_eq!(text(&json, "run"), ran.plan.run.as_str());
    assert!(
        ran.line
            .starts_with("ok: run run-1 outcome delivered pull_request pull-1 summary "),
        "{}",
        ran.line
    );
    assert!(
        ran.line.ends_with(" store /var/lib/boneli/store"),
        "{}",
        ran.line
    );
}

fn text<'a>(o: &'a boneli_json::Object, key: &str) -> &'a str {
    match o.get(key) {
        Some(Value::String(s)) => s,
        other => panic!("{key}: {other:?}"),
    }
}

fn object<'a>(o: &'a boneli_json::Object, key: &str) -> &'a boneli_json::Object {
    match o.get(key) {
        Some(Value::Object(o)) => o,
        other => panic!("{key}: {other:?}"),
    }
}

/// The plan's edge case: a red base ends the run at the base check, with
/// no paid job, no run log, no agent session and the base's problems in
/// the summary.
#[test]
fn red_base_costs_nothing() {
    let ran = go(Knobs {
        base: BaseCheck {
            green: false,
            baseline: CaseCounts {
                passed: 1,
                failed: 1,
                errored: 0,
                skipped: 0,
            },
            problems: vec![BaseProblem::BaselineNotGreen],
        },
        ..Knobs::default()
    });
    ran.assert_clean("red base");
    let failure = ran.failure();
    assert_eq!(failure.stage, "base");
    assert_eq!(failure.origin, Origin::Fault(FaultOrigin::Workload));
    assert!(ran.jobs.is_empty());
    assert!(ran.agent.is_empty());
    assert_eq!(ran.gate_calls, 0);
    assert!(ran.forge.is_empty());
    assert_eq!(ran.sessions.len(), 1, "only the prepare's");
    assert!(ran.events.logs().is_empty(), "a run log");
    assert!(ran.summary.spent.is_none());
    assert_eq!(
        exit_code(&ran.summary, ran.stored.as_ref()),
        crate::EXIT_FAILED
    );
    let json = ran.json();
    let check = object(&json, "base_check");
    assert_eq!(check.get("green"), Some(&Value::Bool(false)));
    assert_eq!(
        check.get("problems"),
        Some(&Value::Array(vec![Value::from("baseline_not_green")]))
    );
}

/// The plan's edge case: a duration that crosses the budget at the fix
/// gate still delivers, with the overrun named; a smaller budget ends the
/// run before the pull request.
#[test]
fn duration_overrun_at_the_fix_gate_still_delivers() {
    // Every measured job takes 300 ms; the delivered path measures eight.
    let delivered = go(Knobs::default());
    let spent = delivered.summary.spent.expect("spent").duration_ms;
    assert_eq!(spent, 8 * 300);
    let over = go(Knobs {
        budget: Budget {
            cost_micro_usd: 1_000_000,
            duration_ms: 2_100,
        },
        ..Knobs::default()
    });
    match over.outcome() {
        Outcome::Delivered {
            overrun: Some(overrun),
            ..
        } => {
            assert_eq!(overrun.spent.duration_ms, 2_400);
            assert_eq!(overrun.spent.duration_ms - overrun.budget.duration_ms, 300);
        }
        other => panic!("{other:?}"),
    }
    assert!(over.summary.held());
    let short = go(Knobs {
        budget: Budget {
            cost_micro_usd: 1_000_000,
            duration_ms: 2_000,
        },
        ..Knobs::default()
    });
    // The crossing is at job 7, the patch check (2,100 > 2,000).
    assert!(short.summary.gates.patch.is_some());
    assert!(short.summary.gates.fix.is_none());
    assert!(
        matches!(short.outcome(), Outcome::BudgetExceeded(_)),
        "{:?}",
        short.outcome()
    );
    assert!(short.forge.is_empty());
    assert_eq!(
        exit_code(&short.summary, short.stored.as_ref()),
        crate::EXIT_FAILED
    );
    short.assert_clean("budget");
}

/// The plan's edge case: a job whose cost crosses the budget stops all
/// further spending: every agent job charges 250,000 µUSD against a
/// budget of 600,000, so the root cause crosses (750,000) and no fix is
/// asked for and no forge called.
#[test]
fn cost_crossing_stops_spending() {
    const JOB: u64 = 250_000;
    let ran = go(Knobs {
        agent: agent_script(
            Response::Answer(TriageReport {
                verdict: TriageVerdict::Ready,
                cost_micro_usd: JOB,
                transcript: Transcript::NotRun,
            }),
            JOB,
        ),
        budget: Budget {
            cost_micro_usd: 600_000,
            duration_ms: 600_000,
        },
        ..Knobs::default()
    });
    assert!(
        matches!(ran.outcome(), Outcome::BudgetExceeded(_)),
        "{:?}",
        ran.outcome()
    );
    let asked: Vec<&str> = ran
        .agent
        .iter()
        .map(|r| match r {
            AgentRequest::Triage(_) => "triage",
            AgentRequest::WriteReproduction(_) => "reproduction",
            AgentRequest::AnalyzeRootCause(_) => "root_cause",
            AgentRequest::WriteFix(_) => "fix",
        })
        .collect();
    assert_eq!(asked, ["triage", "reproduction", "root_cause"]);
    assert!(ran.forge.is_empty());
    let spent = ran.summary.spent.expect("spent").cost_micro_usd;
    assert_eq!(spent, 3 * JOB);
    assert!(spent <= 600_000 + JOB);
    ran.assert_clean("cost");
}

/// A fix that adds `n` one-line files.
fn wide_fix(n: usize) -> Vec<u8> {
    let changes: Vec<(TreePath, Option<Vec<u8>>)> = (0..n)
        .map(|i| (tree_path(&format!("src/f{i:02}.rs")), Some(b"x\n".to_vec())))
        .collect();
    pack_diff(&changes)
}

/// The plan's edge case: the budget and the patch limits reach the run
/// unchanged: its log starts with the budget, and a fix of 26 files is
/// refused at a limit of 25 and passes at 26.
#[test]
fn limits_reach_the_run() {
    let budget = Budget {
        cost_micro_usd: 123_456,
        duration_ms: 654_321,
    };
    for (files, passes) in [(25, false), (26, true)] {
        let limit = std::num::NonZeroU32::new(files).expect("a limit");
        let ran = go(Knobs {
            agent: AgentScript {
                write_fix: vec![written(wide_fix(26), AGENT_COST)],
                ..agent_script(ready(), AGENT_COST)
            },
            budget,
            patch_limits: PatchLimits {
                max_changed_files: limit,
                ..PatchLimits::DEFAULT
            },
            ..Knobs::default()
        });
        let logs = ran.events.logs();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].1.start.budget, budget);
        assert_eq!(ran.summary.patch_limits.max_changed_files, limit);
        assert_eq!(ran.summary.budget, budget);
        if passes {
            assert!(
                matches!(ran.outcome(), Outcome::Delivered { .. }),
                "{files}: {:?}",
                ran.outcome()
            );
        } else {
            assert!(
                matches!(
                    ran.outcome(),
                    Outcome::GateFailed(GateFailure::PatchRefused(_))
                ),
                "{files}: {:?}",
                ran.outcome()
            );
            assert!(ran.summary.gates.patch.is_some());
            assert!(ran.summary.gates.fix.is_none());
        }
        ran.assert_clean("patch");
    }
}

/// The plan's edge case: one repository value: the fetch, the verifier,
/// every job and the forge's pull request all name the replica's
/// `[repository] url`.
#[test]
fn one_repository_value() {
    let ran = go(Knobs::default());
    let repo = RepoUrl::new(String::from(REPO));
    assert!(ran.built.iter().all(|(r, _)| *r == repo), "{:?}", ran.built);
    assert_eq!(ran.built.len(), 1);
    assert_eq!(ran.jobs.len(), 4);
    assert!(ran.jobs.iter().all(|(_, r)| *r == repo));
    assert_eq!(text(&ran.json(), "repository"), REPO);
    assert_eq!(text(&ran.json(), "base"), BASE);
    assert_eq!(text(&ran.json(), "replica_commit"), REPLICA_COMMIT);
}

/// The plan's edge case: each job's pods are closed before its session
/// ends; a job that leaves one fails, keeping its charge, and the pod is
/// closed all the same.
#[test]
fn job_pods_closed_before_their_session_ends() {
    let ran = go(Knobs {
        leaves: Some(JobKind::RootCause),
        ..Knobs::default()
    });
    ran.assert_clean("left pod");
    match ran.outcome() {
        Outcome::JobFailed { detail, .. } => {
            assert!(detail.contains("left 1 job pod(s) open"), "{detail}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        ran.summary.job_origin,
        Some(Origin::Fault(FaultOrigin::Host))
    );
    // Triage, the reproduction and the root cause were charged.
    assert_eq!(
        ran.summary.spent.expect("spent").cost_micro_usd,
        3 * AGENT_COST
    );
    assert!(!ran.summary.held());
}

/// The plan's edge case: a job whose egress log is cut fails, keeping
/// the job's charge and transcript; the run acts on nothing it answered.
#[test]
fn lost_job_egress_log_fails_the_job() {
    let ran = go(Knobs {
        cut: Some(2),
        ..Knobs::default()
    });
    ran.assert_clean("cut");
    match ran.outcome() {
        Outcome::JobFailed { detail, .. } => {
            assert!(detail.contains("not a whole record"), "{detail}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(ran.summary.spent.expect("spent").cost_micro_usd, AGENT_COST);
    assert_eq!(ran.summary.transcripts.len(), 1);
    assert!(matches!(
        ran.summary.transcripts[0].transcript,
        Transcript::Stored(_)
    ));
    assert_eq!(ran.sessions.len(), 2, "no job after triage");
}

/// Every transcript and egress log the summary names resolves in the
/// store the line on standard output names: here the one evidence store.
#[test]
fn transcripts_resolve_in_the_reported_store() {
    let ran = go(Knobs::default());
    assert_eq!(ran.summary.transcripts.len(), 4);
    for t in &ran.summary.transcripts {
        let Transcript::Stored(r) = &t.transcript else {
            panic!("{t:?}");
        };
        assert!(ran.evidence.get(r).is_ok(), "{r:?}");
    }
    for job in &ran.summary.jobs {
        let r = job.transcript.as_ref().expect("a transcript");
        assert!(ran.evidence.get(r).is_ok());
    }
    for (_, log) in &ran.summary.egress_logs.jobs {
        assert!(ran.evidence.get(log.as_ref().expect("a log")).is_ok());
    }
    let prepare = ran.summary.egress_logs.prepare.as_ref().expect("a log");
    assert_eq!(ran.evidence.get(prepare).expect("the log"), PREPARE_LOG);
}

/// The plan's edge case: triage questions end the run with exit 0, and a
/// second run that names it reaches triage with the earlier questions,
/// in the same store.
#[test]
fn previous_reaches_triage() {
    let first = go(Knobs {
        agent: agent_script(needs(&["Which invoice?"]), AGENT_COST),
        ..Knobs::default()
    });
    assert!(
        matches!(first.outcome(), Outcome::NeedsInformation { .. }),
        "{:?}",
        first.outcome()
    );
    assert_eq!(
        exit_code(&first.summary, first.stored.as_ref()),
        crate::EXIT_OK
    );
    first.assert_clean("questions");
    assert_eq!(first.jobs.len(), 1);
    let id = first.plan.run.clone();
    let shared = share(first);
    let (log, lines) = Lines::log();
    assert!(check_previous(&shared.events, &id, &ticket(), false, &log));
    assert!(lines.events().is_empty());
    let second = go_on(
        Knobs {
            previous: Some(id.clone()),
            ..Knobs::default()
        },
        shared,
    );
    assert_ne!(second.plan.run, id);
    let AgentRequest::Triage(request) = &second.agent[0] else {
        panic!("{:?}", second.agent);
    };
    let previous = request.previous.as_ref().expect("the previous triage");
    assert!(format!("{previous:?}").contains("Which invoice?"));
    assert_eq!(text(&second.json(), "previous"), id.as_str());
    assert!(second.summary.held());
}

/// The plan's edge case: every refusal of `--previous` names its reason
/// and is logged as `previous.error`.
#[test]
fn previous_refusals_name_their_reason() {
    let delivered = go(Knobs::default());
    let id = delivered.plan.run.clone();
    let shared = share(delivered);
    let other = Ticket {
        key: String::from("acme/invoices#18"),
        ..ticket()
    };
    let cases = [
        (RunId::new(String::from("run-404")), ticket(), "unknown"),
        (id.clone(), ticket(), "did not end with triage questions"),
    ];
    for (run, ticket, want) in cases {
        let (log, lines) = Lines::log();
        assert!(!check_previous(&shared.events, &run, &ticket, false, &log));
        let objects = lines.objects();
        assert_eq!(objects.len(), 1);
        assert_eq!(
            crate::log::tests::text(&objects[0], "event"),
            "previous.error"
        );
        let error = crate::log::tests::text(&objects[0], "error");
        assert!(error.contains(want), "{error}");
    }
    let questions = go_on(
        Knobs {
            agent: agent_script(needs(&["Which?"]), AGENT_COST),
            ..Knobs::default()
        },
        shared,
    );
    let (log, lines) = Lines::log();
    assert!(!check_previous(
        &questions.events,
        &questions.plan.run,
        &other,
        false,
        &log
    ));
    let error = crate::log::tests::text(&lines.objects()[0], "error").to_owned();
    assert!(error.contains("about another ticket"), "{error}");
    // A log that does not replay: a run that opened a pull request before
    // anything else.
    let broken = RunId::new(String::from("run-broken"));
    questions
        .events
        .create(
            &broken,
            &RunStart {
                budget: Knobs::default().budget,
                previous: None,
            },
        )
        .expect("created");
    questions
        .events
        .append(
            &broken,
            &RunEvent::PullRequestOpened {
                reference: String::from("pull-1"),
            },
        )
        .expect("appended");
    let (log, lines) = Lines::log();
    assert!(!check_previous(
        &questions.events,
        &broken,
        &ticket(),
        false,
        &log
    ));
    let error = crate::log::tests::text(&lines.objects()[0], "error").to_owned();
    assert!(error.contains("does not replay"), "{error}");
}

/// The plan's edge case: a fault reading the previous run refuses it, with
/// the store's error, before anything is made.
#[test]
fn previous_load_fault_makes_nothing() {
    let f = Rc::new(Faults::default());
    f.at.set(1);
    let events = FEvents {
        inner: MemoryEventStore::new(),
        f: Rc::clone(&f),
    };
    let (log, lines) = Lines::log();
    let id = RunId::new(String::from("run-1"));
    assert!(!check_previous(&events, &id, &ticket(), false, &log));
    assert_eq!(*f.calls.borrow(), ["events.load"]);
    let error = crate::log::tests::text(&lines.objects()[0], "error").to_owned();
    assert!(
        error.contains(INJECTED) || error.contains("unavailable"),
        "{error}"
    );
}

/// The plan's edge case: a fault at every port call a debug run makes,
/// one at a time: the run ends with exit 1 (a dry run included), its
/// summary names the run, and nothing is left: no pod, no prepared layer,
/// the binary's layer released, the git root removed, every session
/// finished and never under an open pod.
#[test]
fn a_fault_at_every_port_call_leaves_nothing() {
    let clean = go(Knobs::default());
    assert!(clean.summary.held());
    let n = clean.calls.len();
    assert!(n >= 40, "{n} calls: {:?}", clean.calls);
    println!("{n} fallible port calls in a delivered run");
    let mut kinds: Vec<&str> = clean.calls.clone();
    kinds.sort_unstable();
    kinds.dedup();
    for port in [
        "git.",
        "replica.",
        "pods.",
        "egress.",
        "sandbox.",
        "host.",
        "evidence.",
        "events.",
        "forge.",
        "verifier.",
        "agents.",
        "agent.",
    ] {
        assert!(
            kinds.iter().any(|k| k.starts_with(port)),
            "no {port} call: {kinds:?}"
        );
    }
    for at in 1..=n {
        let ran = go(Knobs {
            at,
            ..Knobs::default()
        });
        let what = format!("fault at call {at} ({})", ran.calls[at - 1]);
        assert_eq!(
            ran.calls[at - 1],
            clean.calls[at - 1],
            "{what}: calls differ"
        );
        ran.assert_clean(&what);
        if ran.calls[at - 1] == "events.create" {
            let failure = ran.summary.failure.as_ref().expect("a failure");
            assert_eq!(
                (failure.stage, failure.origin),
                ("debug", Origin::Fault(FaultOrigin::Host)),
                "{what}"
            );
        }
        // A pull request the forge opened before the fault is reported,
        // whatever failed after it (reviewer R1).
        let opened = ran.calls[..at - 1].contains(&"forge.open_pull_request");
        let named = ran.summary.forge.iter().any(|f| f.call == "pull_request");
        assert_eq!(named, opened, "{what}: the pull request in the summary");
        assert_eq!(
            ran.line.contains(" pull_request pull-"),
            opened,
            "{what}: {}",
            ran.line
        );
        assert!(!ran.summary.held() || ran.stored.is_none(), "{what}: held");
        assert!(ran.line.starts_with("failed: "), "{what}: {}", ran.line);
        assert_eq!(
            exit_code(&ran.summary, ran.stored.as_ref()),
            crate::EXIT_FAILED,
            "{what}"
        );
        if ran.stored.is_none() {
            assert!(
                ran.lines.events().iter().any(|e| e == "run.summary_lost"),
                "{what}"
            );
        }
    }
}

/// Reviewer R1: the run log's append after the pull request fails. The
/// pull request exists, so the summary, the log and the line name it.
#[test]
fn a_pull_request_the_run_log_lost_is_reported() {
    let clean = go(Knobs::default());
    let open = clean
        .calls
        .iter()
        .position(|c| *c == "forge.open_pull_request")
        .expect("a pull request");
    assert_eq!(clean.calls[open + 1], "events.append");
    let ran = go(Knobs {
        at: open + 2,
        ..Knobs::default()
    });
    assert_eq!(ran.calls[open + 1], "events.append");
    assert_eq!(ran.forge.len(), 1, "{:?}", ran.forge);
    let failure = ran.failure();
    assert_eq!(
        (failure.stage, failure.origin),
        ("debug", Origin::Fault(FaultOrigin::Host))
    );
    assert!(ran.summary.outcome.is_none());
    let pull = ForgeRef::parse("pull-1").expect("not blank");
    assert_eq!(
        ran.summary.forge,
        [ForgeReference {
            call: "pull_request",
            reference: pull.clone(),
        }]
    );
    let json = ran.json();
    let forge = json
        .get("forge")
        .and_then(boneli_json::Value::as_array)
        .expect("a forge array");
    assert_eq!(forge.len(), 1);
    let entry = forge[0].as_object().expect("an object");
    assert_eq!(
        (text(entry, "call"), text(entry, "reference")),
        ("pull_request", "pull-1")
    );
    assert!(
        ran.line.starts_with(&format!(
            "failed: run {} outcome none pull_request pull-1 summary ",
            ran.plan.run.as_str()
        )),
        "{}",
        ran.line
    );
    let logged: Vec<_> = ran
        .lines
        .objects()
        .into_iter()
        .filter(|o| text(o, "event") == "forge.reference")
        .collect();
    assert_eq!(logged.len(), 1);
    assert_eq!(text(&logged[0], "reference"), pull.as_str());
    assert_eq!(text(&logged[0], "call"), "pull_request");
    ran.assert_clean("the append after the pull request");
}

/// Reviewer R2: the forge's branch must contain `--base`. A base off it
/// and a forge that cannot tell are each a `base.error` naming the base;
/// the in-memory forge of a dry run contains every commit.
#[test]
fn a_base_off_the_target_branch_is_refused() {
    let (log, lines) = Lines::log();
    assert!(check_target(&MemoryForge::new(), &base(), &log));
    assert!(lines.events().is_empty());
    let off = MemoryForge::scripted(ForgeScript {
        outside: vec![base()],
        ..ForgeScript::default()
    });
    let failing = MemoryForge::scripted(ForgeScript {
        contains_base: vec![Response::Fail(ScriptedFailure {
            error_output: String::new(),
            status: String::from("HTTP 404"),
            cost_micro_usd: 0,
            transcript: Transcript::NotRun,
        })],
        ..ForgeScript::default()
    });
    for (forge, want) in [
        (&off, "does not contain it"),
        (&failing, "could not compare it"),
    ] {
        let (log, lines) = Lines::log();
        assert!(!check_target(forge, &base(), &log), "{want}");
        let objects = lines.objects();
        assert_eq!(objects.len(), 1, "{objects:?}");
        assert_eq!(text(&objects[0], "event"), "base.error");
        assert_eq!(text(&objects[0], "base"), base().as_str());
        let error = text(&objects[0], "error");
        assert!(error.contains(want), "{error}");
    }
}

/// Reviewer R6: a dry run's id starts with `dry-`, so a live run refuses
/// it as `--previous` by name before reading the store: its questions
/// went to the in-memory forge, which no reporter reads. Another dry run
/// takes it.
#[test]
fn a_dry_runs_questions_are_no_live_runs_previous() {
    let first = go(Knobs {
        agent: agent_script(needs(&["Which invoice?"]), AGENT_COST),
        dry_run: true,
        ..Knobs::default()
    });
    assert!(
        matches!(first.outcome(), Outcome::NeedsInformation { .. }),
        "{:?}",
        first.outcome()
    );
    let id = first.plan.run.clone();
    assert_eq!(id.as_str(), "dry-1");
    assert_eq!(first.summary.run, "dry-1");
    assert!(first.summary.dry_run);
    let shared = share(first);
    let (log, lines) = Lines::log();
    assert!(!check_previous(&shared.events, &id, &ticket(), false, &log));
    let objects = lines.objects();
    assert_eq!(objects.len(), 1, "{objects:?}");
    assert_eq!(text(&objects[0], "event"), "previous.error");
    assert_eq!(text(&objects[0], "run"), "dry-1");
    assert!(
        text(&objects[0], "error").contains("it was a dry run"),
        "{objects:?}"
    );
    // Refused before the store is read: an empty store says the same.
    let (log, lines) = Lines::log();
    assert!(!check_previous(
        &MemoryEventStore::new(),
        &id,
        &ticket(),
        false,
        &log
    ));
    assert!(text(&lines.objects()[0], "error").contains("it was a dry run"));
    let (log, lines) = Lines::log();
    assert!(check_previous(&shared.events, &id, &ticket(), true, &log));
    assert!(lines.events().is_empty());
    // Live ids keep their `run-`.
    let ids = SequentialIds::new();
    assert_eq!(plan_id(&ids, false).as_str(), "run-1");
    assert_eq!(plan_id(&ids, true).as_str(), "dry-2");
}

/// The plan's edge case: a summary the store refuses still names the run
/// on standard output and in the log, and the command fails.
#[test]
fn store_failure_still_names_the_run() {
    let clean = go(Knobs::default());
    let last = clean.calls.len();
    assert_eq!(clean.calls[last - 1], "evidence.put");
    let ran = go(Knobs {
        at: last,
        ..Knobs::default()
    });
    assert!(ran.stored.is_none());
    assert!(ran.line.starts_with("failed: run run-1 "), "{}", ran.line);
    assert!(ran.line.contains(" summary not stored "), "{}", ran.line);
    assert!(ran.lines.events().iter().any(|e| e == "run.summary_lost"));
    assert_eq!(exit_code(&ran.summary, None), crate::EXIT_FAILED);
}

/// The summary survives its own JSON: what is stored parses back to the
/// same value, and each outcome has its own form.
#[test]
fn debug_summary_round_trips() {
    for knobs in [
        Knobs::default(),
        Knobs {
            agent: agent_script(needs(&["Which?"]), AGENT_COST),
            ..Knobs::default()
        },
        Knobs {
            leaves: Some(JobKind::Fix),
            ..Knobs::default()
        },
    ] {
        let ran = go(knobs);
        let value = ran.summary.to_json();
        let text = boneli_json::to_string(&value).expect("JSON");
        assert_eq!(parse(text.as_bytes()), value);
        let stored = ran
            .evidence
            .get(ran.stored.as_ref().expect("stored"))
            .expect("bytes");
        assert_eq!(stored, text.as_bytes());
        let outcome = object(&ran.json(), "outcome").clone();
        assert_eq!(text_of(&outcome, "kind"), ran.summary.outcome_name());
    }
}

fn text_of<'a>(o: &'a boneli_json::Object, key: &str) -> &'a str {
    text(o, key)
}

/// The plan's edge case: the gate report says who declared each code
/// check, with its command and configuration paths, next to its status.
#[test]
fn gate_report_marks_who_declared_a_check() {
    let ran = go(Knobs::default());
    let json = ran.json();
    let gates = object(&json, "gates");
    let fix = object(gates, "fix");
    let lint = object(fix, "lint");
    assert_eq!(text(lint, "declared_by"), "operator");
    assert!(matches!(lint.get("run"), Some(Value::Array(a)) if !a.is_empty()));
    assert!(lint.get("config_paths").is_some());
    let typecheck = object(fix, "typecheck");
    assert!(typecheck.get("declared_by").is_none(), "{typecheck:?}");
    let Some(Value::Array(checks)) = json.get("code_checks") else {
        panic!("{json:?}");
    };
    assert_eq!(checks.len(), 1);
    // An agent's configuration is marked as the agent's.
    let mut summary = ran.summary.clone();
    summary.declared_by = ImageOrigin::Agent;
    let Value::Object(json) = summary.to_json() else {
        panic!();
    };
    let lint = object(object(object(&json, "gates"), "fix"), "lint").clone();
    assert_eq!(text(&lint, "declared_by"), "agent");
}

/// The plan's edge case: the summary and the line on standard output hold
/// no secret and no ticket text: not a token-shaped string in the ticket,
/// not its title with a right-to-left override and a NUL, not a 1 MiB
/// title.
#[test]
fn summary_holds_no_secret() {
    const TOKEN: &str = "planted-token-0123456789abcdef";
    for title in [format!("a\u{202e}b\0c {TOKEN}"), "x".repeat(1 << 20)] {
        let ran = go(Knobs {
            ticket: Ticket {
                title: title.clone(),
                body: format!("the token is {TOKEN}"),
                ..ticket()
            },
            ..Knobs::default()
        });
        let stored = ran
            .stored
            .as_ref()
            .map(|r| ran.evidence.get(r).expect("the summary"))
            .expect("stored");
        let summary = String::from_utf8(stored).expect("UTF-8");
        let debug = format!("{:?}", ran.summary);
        for said in [&summary, &ran.line, &debug] {
            assert!(!said.contains(TOKEN), "{said}");
            assert!(!said.contains('\u{202e}'));
            assert!(!said.contains('\0'));
            assert!(!said.contains(&"x".repeat(1 << 10)));
        }
        assert!(summary.len() < 1 << 16, "{}", summary.len());
        assert!(ran.line.chars().all(|c| !c.is_control()), "{}", ran.line);
        ran.assert_clean("hostile ticket");
    }
}

/// The plan's edge case: the exit code by outcome (ADR-114, D9): 0 for a
/// delivery and for triage questions, 1 for every other outcome, for a
/// failure, a failed cleanup and a summary not stored.
#[test]
fn exit_codes_by_outcome() {
    let delivered = go(Knobs::default());
    let stored = delivered.stored.clone();
    assert_eq!(
        exit_code(&delivered.summary, stored.as_ref()),
        crate::EXIT_OK
    );
    assert_eq!(exit_code(&delivered.summary, None), crate::EXIT_FAILED);
    let mut cleanup = delivered.summary.clone();
    cleanup.cleanup.push(String::from("releasing: busy"));
    assert_eq!(exit_code(&cleanup, stored.as_ref()), crate::EXIT_FAILED);
    let mut none = delivered.summary.clone();
    none.outcome = None;
    assert_eq!(exit_code(&none, stored.as_ref()), crate::EXIT_FAILED);
    let gate = go(Knobs {
        verifier: VerifierScript {
            check_reproduction: vec![Response::Answer(TestStatus::Passed)],
            ..verifier_script()
        },
        ..Knobs::default()
    });
    assert!(
        matches!(gate.outcome(), Outcome::GateFailed(_)),
        "{:?}",
        gate.outcome()
    );
    assert_eq!(
        exit_code(&gate.summary, gate.stored.as_ref()),
        crate::EXIT_FAILED
    );
    let invalid = go(Knobs {
        agent: AgentScript {
            analyze_root_cause: vec![Response::Answer(RootCauseReport {
                analysis: b"cause".to_vec(),
                citations: Vec::new(),
                cost_micro_usd: AGENT_COST,
                transcript: Transcript::NotRun,
            })],
            ..agent_script(ready(), AGENT_COST)
        },
        ..Knobs::default()
    });
    assert_eq!(
        exit_code(&invalid.summary, invalid.stored.as_ref()),
        crate::EXIT_FAILED
    );
    let failed = go(Knobs {
        agent: AgentScript {
            triage: vec![Response::Fail(ScriptedFailure {
                error_output: String::from("claude exited"),
                status: String::from("exit status 1"),
                cost_micro_usd: 10,
                transcript: Transcript::NotStored,
            })],
            ..agent_script(ready(), AGENT_COST)
        },
        ..Knobs::default()
    });
    assert!(
        matches!(failed.outcome(), Outcome::JobFailed { .. }),
        "{:?}",
        failed.outcome()
    );
    // The adapter's failure names no origin: the host's, fail closed
    // (ADR-087 D2, ADR-114 D2).
    assert_eq!(
        failed.summary.job_origin,
        Some(Origin::Fault(FaultOrigin::Host))
    );
    assert_eq!(
        exit_code(&failed.summary, failed.stored.as_ref()),
        crate::EXIT_FAILED
    );
    let json = failed.json();
    assert_eq!(text(object(&json, "outcome"), "origin"), "host");
}

/// A forge that refuses the pull request fails the job as the forge's;
/// the gates stay in the summary.
#[test]
fn a_refused_pull_request_keeps_the_gates() {
    let ran = go(Knobs {
        forge: ForgeScript {
            open_pull_request: vec![Response::Fail(ScriptedFailure {
                error_output: String::from("422"),
                status: String::new(),
                cost_micro_usd: 0,
                transcript: Transcript::NotRun,
            })],
            ..ForgeScript::default()
        },
        ..Knobs::default()
    });
    assert!(
        matches!(ran.outcome(), Outcome::JobFailed { .. }),
        "{:?}",
        ran.outcome()
    );
    assert!(ran.summary.gates.fix.is_some());
    assert!(ran.summary.gates.reproduction.is_some());
    assert_eq!(
        ran.summary.job_origin,
        Some(Origin::Fault(FaultOrigin::Host))
    );
    ran.assert_clean("forge");
}

/// The command's files and its refusals before anything is made: the
/// forge, the repository rule, `--dry-run` and `--previous`.
mod wiring {
    use super::*;

    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::forge::TokenSource;
    use crate::forge::tests::Counting;
    use crate::images::tests::{config_text, memory};
    use crate::wire::{Files, Seams, host_platform};
    use crate::work::tests::Scratch;

    const OWNER_NAME: &str = "acme/invoices";

    fn write(scratch: &Scratch, name: &str, bytes: &[u8]) -> PathBuf {
        let path = scratch.path().join(name);
        fs::write(&path, bytes).expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        path
    }

    /// The shipped Documenso replica with its repository at `url`.
    fn replica(url: &str) -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../replicas/documenso.toml");
        let text = fs::read_to_string(path).expect("replicas/documenso.toml");
        text.replace("https://github.com/documenso/documenso", url)
    }

    /// The forge crate's test key, which protects nothing.
    fn app_key(scratch: &Scratch) -> PathBuf {
        let pem = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../boneli-forge-github/tests/data/test-only-rsa-2048.key");
        let keys = scratch.path().join("keys");
        fs::create_dir_all(&keys).expect("mkdir");
        fs::set_permissions(&keys, fs::Permissions::from_mode(0o700)).expect("chmod");
        let path = keys.join("app.pem");
        fs::write(&path, fs::read(pem).expect("the test key")).expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        path
    }

    /// The files of a debug run: `[debug]`, the agent's keys and, with
    /// `forge`, `[forge.github]` naming `repository` and `key_file`.
    fn files(
        scratch: &Scratch,
        url: &str,
        forge: Option<(&str, &Path)>,
    ) -> ([PathBuf; 3], Scratch) {
        let playbooks = crate::playbooks::tests::four();
        let binary = write(scratch, "claude", b"#!/bin/sh\n");
        let token = write(scratch, "token", &[b'a'; 128]);
        let mut text = config_text(scratch, "");
        text += &format!(
            "[agent.claude_code]\nbinary = \"{}\"\ntoken_file = \"{}\"\nplaybooks = \"{}\"\n\
             model = \"haiku\"\nmax_turns = 1\nmax_job_cost_micro_usd = 1\n",
            binary.display(),
            token.display(),
            playbooks.path().display()
        );
        for job in ["triage", "reproduction", "root_cause", "fix"] {
            text +=
                &format!("[agent.claude_code.limits.{job}]\nwall_ms = 1000\noutput_bytes = 1000\n");
        }
        text += crate::config::tests::DEBUG_KEYS;
        if let Some((repository, key_file)) = forge {
            text += "[forge.github]\n";
            text += &crate::config::tests::FORGE_KEYS
                .replace("owner/name", repository)
                .replace("/etc/boneli/app.pem", &key_file.display().to_string());
        }
        let paths = [
            write(scratch, "boneli.toml", text.as_bytes()),
            write(scratch, "replica.toml", replica(url).as_bytes()),
            write(
                scratch,
                "ticket.toml",
                b"source = \"github\"\nkey = \"acme/invoices#1\"\ntitle = \"t\"\nbody = \"b\"\n",
            ),
        ];
        // The playbooks' directory goes when the caller drops it.
        (paths, playbooks)
    }

    fn inputs_of(paths: &[PathBuf; 3], dry_run: bool) -> Result<wire::DebugInputs, String> {
        let files = Files {
            config: &paths[0],
            replica: &paths[1],
            ticket: &paths[2],
        };
        wire::inputs(&files, dry_run, host_platform().expect("a platform"))
            .map_err(|e| format!("{} {}", e.event, e.problems.join("; ")))
    }

    const GIT_URL: &str = "https://github.com/acme/invoices.git";

    /// The plan's edge case: only the forge's git URL, byte for byte,
    /// passes; every other spelling of the replica's repository is
    /// refused before anything is made, a dry run with `[forge.github]`
    /// included: by the replica format where it is no https URL of
    /// visible ASCII, else by the forge rule, which names the keys and
    /// neither repository (reviewer R5).
    #[test]
    fn forge_repository_must_be_the_replicas() {
        let scratch = Scratch::new();
        let key = app_key(&scratch);
        let (paths, _playbooks) = files(&scratch, GIT_URL, Some((OWNER_NAME, &key)));
        let inputs = inputs_of(&paths, false).expect("the inputs");
        assert_eq!(inputs.run.repo.as_str(), GIT_URL);
        assert!(inputs.forge.is_some());
        assert_eq!(inputs.run.replica.origin, ImageOrigin::Operator);
        for other in [
            "https://github.com/Acme/Invoices.git",
            "https://github.com/acme/invoices",
            "https://github.com/acme/invoices.git/",
            "http://github.com/acme/invoices.git",
            "git@github.com:acme/invoices.git",
            "https://github.com/\u{430}cme/invoices.git",
        ] {
            let scratch = Scratch::new();
            let key = app_key(&scratch);
            let (paths, _playbooks) = files(&scratch, other, Some((OWNER_NAME, &key)));
            for dry_run in [false, true] {
                let Err(why) = inputs_of(&paths, dry_run) else {
                    panic!("{other} passed");
                };
                assert!(why.starts_with("replica.error "), "{other}: {why}");
                // The format refuses what is no https URL of visible ASCII
                // already; the rest is the forge rule's.
                assert!(
                    why.contains("forge.github.repository")
                        || why.contains("repository.url: an https:// URL"),
                    "{why}"
                );
                for value in ["acme", "invoices", "Acme", "Invoices"] {
                    assert!(!why.contains(value), "{value} in {why}");
                }
            }
        }
    }

    /// The plan's edge case: without `[forge.github]` a run is refused
    /// unless it is dry; a dry run takes any repository.
    #[test]
    fn debug_needs_a_forge_unless_dry_run() {
        let scratch = Scratch::new();
        let (paths, _playbooks) = files(&scratch, "https://example.org/any", None);
        let why = inputs_of(&paths, false).err().expect("refused");
        assert!(
            why.starts_with("config.error forge.github is missing"),
            "{why}"
        );
        let dry = inputs_of(&paths, true).expect("a dry run");
        assert!(dry.forge.is_none());
        assert_eq!(dry.debug.budget.duration_ms, 9_200_000);
    }

    /// The plan's edge case: a dry run opens no App, so a key file it
    /// could not read is no refusal, and its git adapter gets no
    /// credentials, so the token source is asked 0 times.
    #[test]
    fn dry_run_mints_no_token() {
        let scratch = Scratch::new();
        let missing = scratch.path().join("no-key.pem");
        let (paths, _playbooks) = files(&scratch, GIT_URL, Some((OWNER_NAME, &missing)));
        let dry = inputs_of(&paths, true).expect("a dry run");
        assert!(dry.forge.is_none());
        let why = inputs_of(&paths, false).err().expect("the key is read");
        assert!(
            why.starts_with("config.error forge.github.key_file "),
            "{why}"
        );
        let source = Arc::new(Counting {
            url: RepoUrl::new(String::from(GIT_URL)),
            minted: AtomicUsize::new(0),
        });
        let live = Some(Arc::clone(&source) as Arc<dyn TokenSource>);
        let tokens = if dry.forge.is_some() { live } else { None };
        assert!(wire::credentials(tokens).is_none());
        assert_eq!(source.minted.load(Ordering::SeqCst), 0);
        let live = wire::credentials(Some(Arc::clone(&source) as Arc<dyn TokenSource>))
            .expect("credentials");
        let url = RepoUrl::new(String::from(GIT_URL));
        assert!(live.authorization(&url).expect("asked").is_some());
        assert_eq!(source.minted.load(Ordering::SeqCst), 1);
    }

    /// The plan's edge case: an unknown `--previous` is refused with exit
    /// 2 before anything is made: no work directory, so no pull, no pod
    /// and no git root.
    #[test]
    fn unknown_previous_is_reported_before_anything() {
        for previous in ["run-x", "../run-x", "run-X"] {
            let scratch = Scratch::new();
            let (paths, _playbooks) = files(&scratch, GIT_URL, None);
            let files = Files {
                config: &paths[0],
                replica: &paths[1],
                ticket: &paths[2],
            };
            let args = wire::DebugArgs {
                base: base(),
                previous: Some(RunId::new(String::from(previous))),
                dry_run: true,
            };
            let (log, lines) = Lines::log();
            let mut out = Vec::new();
            let seams = Seams::production().expect("a pin for this host");
            let code = wire::with(&files, &args, &[("linux", memory)], seams, &mut out, &log);
            let objects = lines.objects();
            assert_eq!(code, crate::EXIT_CONFIG, "{previous}: {objects:?}");
            assert_eq!(objects.len(), 1, "{objects:?}");
            assert_eq!(
                crate::log::tests::text(&objects[0], "event"),
                "previous.error"
            );
            assert!(
                crate::log::tests::text(&objects[0], "error")
                    .contains("the previous run is unknown"),
                "{objects:?}"
            );
            assert!(out.is_empty());
            assert!(!scratch.path().join("w").exists(), "{previous}: work made");
        }
    }

    /// No `[debug]` table, no debug run: the budget has no default.
    #[test]
    fn debug_needs_its_budget() {
        let scratch = Scratch::new();
        let (paths, _playbooks) = files(&scratch, GIT_URL, None);
        let text = fs::read_to_string(&paths[0]).expect("the configuration");
        let start = text.find("[debug.budget]").expect("the table");
        fs::write(&paths[0], &text[..start]).expect("write");
        let why = inputs_of(&paths, true).err().expect("refused");
        assert!(why.starts_with("config.error debug is missing"), "{why}");
    }

    /// Reviewer R5: a refused App key is logged against the configuration
    /// file, as `boneli check` logs it, and no problem holds the key's
    /// path.
    #[test]
    fn a_refused_key_names_the_configuration_not_its_path() {
        let scratch = Scratch::new();
        let key = write(&scratch, "app.pem", b"no key here\n");
        let (paths, _playbooks) = files(&scratch, GIT_URL, Some((OWNER_NAME, &key)));
        let files = Files {
            config: &paths[0],
            replica: &paths[1],
            ticket: &paths[2],
        };
        let Err(refused) = wire::inputs(&files, false, host_platform().expect("a platform")) else {
            panic!("a key file without a key passed");
        };
        assert_eq!(refused.event, "config.error");
        assert_eq!(refused.file, paths[0]);
        let key_text = key.display().to_string();
        for problem in &refused.problems {
            assert!(problem.starts_with("forge.github.key_file "), "{problem}");
            assert!(!problem.contains(&key_text), "{problem}");
        }
    }

    /// Reviewer R6 through the wiring: a live run refuses a dry run's id as
    /// `--previous` with 2 before anything is made.
    #[test]
    fn a_dry_run_is_no_live_previous_before_anything() {
        let scratch = Scratch::new();
        let key = app_key(&scratch);
        let (paths, _playbooks) = files(&scratch, GIT_URL, Some((OWNER_NAME, &key)));
        let files = Files {
            config: &paths[0],
            replica: &paths[1],
            ticket: &paths[2],
        };
        let args = wire::DebugArgs {
            base: base(),
            previous: Some(RunId::new(String::from("dry-1"))),
            dry_run: false,
        };
        let (log, lines) = Lines::log();
        let mut out = Vec::new();
        let seams = Seams::production().expect("a pin for this host");
        let code = wire::with(&files, &args, &[("linux", memory)], seams, &mut out, &log);
        let objects = lines.objects();
        assert_eq!(code, crate::EXIT_CONFIG, "{objects:?}");
        assert_eq!(objects.len(), 1, "{objects:?}");
        assert_eq!(text(&objects[0], "event"), "previous.error");
        assert!(text(&objects[0], "error").contains("it was a dry run"));
        assert!(out.is_empty());
        assert!(!scratch.path().join("w").exists(), "work made");
    }

    /// QA (exit codes): a start that fails before any stage ends with 2
    /// and one `start.failed` (ADR-114, D9).
    #[test]
    fn a_failed_start_exits_2() {
        let (log, lines) = Lines::log();
        assert_eq!(
            wire::start_failed(&log, String::from("the forge: refused")),
            crate::EXIT_CONFIG
        );
        let objects = lines.objects();
        assert_eq!(objects.len(), 1);
        assert_eq!(text(&objects[0], "event"), "start.failed");
        assert_eq!(text(&objects[0], "error"), "the forge: refused");
    }

    /// QA (exit codes): a git adapter that does not open ends the run with
    /// 2, one `start.failed` and nothing on standard output.
    #[test]
    fn a_git_adapter_that_does_not_open_exits_2() {
        let scratch = Scratch::new();
        let (paths, _playbooks) = files(&scratch, GIT_URL, None);
        let files = Files {
            config: &paths[0],
            replica: &paths[1],
            ticket: &paths[2],
        };
        let args = wire::DebugArgs {
            base: base(),
            previous: None,
            dry_run: true,
        };
        let seams = Seams {
            git: scratch.path().join("no-git"),
            ..Seams::production().expect("a pin for this host")
        };
        let (log, lines) = Lines::log();
        let mut out = Vec::new();
        let code = wire::with(&files, &args, &[("linux", memory)], seams, &mut out, &log);
        let objects = lines.objects();
        assert_eq!(code, crate::EXIT_CONFIG, "{objects:?}");
        let failed: Vec<_> = objects
            .iter()
            .filter(|o| text(o, "event") == "start.failed")
            .collect();
        assert_eq!(failed.len(), 1, "{objects:?}");
        assert!(
            text(failed[0], "error").starts_with("the git adapter: "),
            "{objects:?}"
        );
        assert!(!lines.events().iter().any(|e| e == "debug.stage"));
        assert!(out.is_empty());
    }

    /// QA (exit codes): the forge and the replica adapter refuse their
    /// parts as a start failure, which `wired` ends with 2
    /// ([`wire::start_failed`]).
    #[test]
    fn forge_and_replica_refusals_are_start_failures() {
        use boneli_forge_github::{InstallationTokens, Limits, SystemClock};
        use boneli_memory::{MemoryDataSnapshot, MemoryImageStore, MemorySandbox};
        use boneli_replica_toml::{LoadPolicy, Parts};

        struct NoDial;
        impl boneli_https::Dial for NoDial {
            fn dial(
                &self,
                _host: &str,
                _port: u16,
                _deadline: std::time::Instant,
            ) -> std::io::Result<Box<dyn boneli_https::Stream>> {
                Err(std::io::Error::other("no network in this test"))
            }
        }

        let scratch = Scratch::new();
        let key = app_key(&scratch);
        let (paths, _playbooks) = files(&scratch, GIT_URL, Some((OWNER_NAME, &key)));
        let inputs = inputs_of(&paths, false).expect("the inputs");
        let (mut keys, app) = inputs.forge.expect("a forge");
        keys.commit_name = String::from("a<b");
        let tokens = Arc::new(InstallationTokens::open(
            app,
            keys.repository.clone(),
            Arc::new(NoDial),
            Arc::new(SystemClock),
            Limits::GITHUB,
        ));
        let git: Arc<dyn Git + Send + Sync> = Arc::new(MemoryGit::new(Vec::new()));
        let Err(why) = wire::open_forge(Some((keys, tokens)), Arc::clone(&git)) else {
            panic!("a commit name git refuses passed");
        };
        assert!(why.starts_with("the forge: "), "{why}");
        assert!(wire::open_forge(None, git).is_ok(), "the dry run's forge");

        let parts = |user| Parts {
            images: Arc::new(MemoryImageStore::new(Vec::new())),
            sandbox: Arc::new(MemorySandbox::new(Vec::new())),
            data: Box::new(|_: &boneli_replica_toml::DataPlan| {
                Err::<boneli_replica_toml::DataAdapter<MemoryDataSnapshot>, String>(String::from(
                    "no data",
                ))
            }) as boneli_replica_toml::DataFactory<MemoryDataSnapshot>,
            data_prefix: crate::wire::DATA_PREFIX.to_owned(),
            shim_path: boneli_sandbox_linux::SHIM_PATH.to_owned(),
            platform: String::from("linux/amd64"),
            user,
            policy: LoadPolicy::default(),
            artifacts: None,
        };
        assert!(wire::open_replicas(parts(1000)).is_ok());
        let Err(why) = wire::open_replicas(parts(u32::MAX)) else {
            panic!("user u32::MAX passed");
        };
        assert!(why.starts_with("the replica adapter: "), "{why}");
    }
}
