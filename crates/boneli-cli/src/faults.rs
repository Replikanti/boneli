//! The in-memory ports of the unit tests with a fault at one call of all
//! those made, shared by the tests of `boneli debug` and `boneli case
//! build`: every fallible call is recorded by name in one [`Faults`], and
//! the one it is set to fails with [`INJECTED`].

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use boneli_app::{
    Adoption, AgentPolicy, BranchName, Broker, BrokerName, CaseOutcome, CheckCommand, CheckoutId,
    CodeCheck, CodeCheckOutcome, CodeCheckRun, CommitInfo, EgressError, EgressSession,
    EgressSessionId, Evidence, EvidenceError, ExcludedFiles, FaultOrigin, GateInputs, Git,
    GitError, JobFailure, Limits, Phase, PodLimits, PrepareReport, PreparedId, ProbeFile,
    ProbedChecks, Refusals, RelativePath, Replica, ReplicaConfig, ReplicaError, ReplicaPodId,
    RepoUrl, RunData, SandboxId, Selection, SuiteInfo, SuiteRun, TestCase, TestReport, TreeFiles,
    WorkspaceBytes, WorkspaceChanges, WorkspaceExport,
};
use boneli_domain::{CommitSha, EvidenceRef, ExitStatus, Patch, RunId, UnreadablePath};
use boneli_egress_process::{Finished, SessionEnd};
use boneli_memory::{
    MemoryEvidence, MemoryGit, MemoryReplica, Pipeline, ReplicaScript, ScriptCheck,
};

use crate::egress::Sessions;

pub(crate) const INJECTED: &str = "injected";
pub(crate) const JOB_LOG: &[u8] = b"allowed t=4 id=1 host=api.anthropic.com port=443\n";
pub(crate) const PREPARE_LOG: &[u8] = b"allowed t=1 id=1 host=registry.npmjs.org port=443\n";

/// Every port call of a run, by name, and the one that fails (from 1; 0
/// fails none).
#[derive(Default)]
pub(crate) struct Faults {
    pub(crate) at: Cell<usize>,
    pub(crate) calls: RefCell<Vec<&'static str>>,
}

impl Faults {
    pub(crate) fn hit(&self, call: &'static str) -> bool {
        let mut calls = self.calls.borrow_mut();
        calls.push(call);
        calls.len() == self.at.get()
    }
}

pub(crate) fn host_fault() -> FaultOrigin {
    FaultOrigin::Host
}

pub(crate) fn replica_error() -> ReplicaError {
    ReplicaError::Setup {
        detail: String::from(INJECTED),
        origin: host_fault(),
        timed_out: false,
    }
}

pub(crate) fn git_error() -> GitError {
    GitError::Failed {
        detail: String::from(INJECTED),
    }
}

pub(crate) fn job_failure() -> JobFailure {
    JobFailure::new(INJECTED, "exit status 70", 700).with_origin(host_fault())
}

pub(crate) struct FGit {
    pub(crate) inner: MemoryGit,
    pub(crate) f: Rc<Faults>,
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

/// A lint check that finds nothing.
pub(crate) fn lint() -> ScriptCheck {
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

/// A replica of one suite whose tests are `*.test.js`, with a lint check
/// and one egress host.
pub(crate) fn replica_script() -> ReplicaScript {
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
        baseline_files: Vec::new(),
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

/// The replica port over a `MemoryReplica`, every fallible call counted.
pub(crate) struct FReplica {
    pub(crate) inner: MemoryReplica,
    pub(crate) f: Rc<Faults>,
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

/// Sessions with fixed logs: the first is the prepare's, every other a
/// job's.
pub(crate) struct FSessions {
    pub(crate) f: Rc<Faults>,
    pub(crate) replica: Rc<FReplica>,
    pub(crate) opened: RefCell<Vec<Vec<String>>>,
    pub(crate) finished: Cell<usize>,
    pub(crate) open_at_finish: RefCell<Vec<usize>>,
    /// The session, by its number (1 the first), whose log is cut.
    pub(crate) cut: Option<usize>,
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
            .push(self.replica.inner.open_pods());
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

pub(crate) struct FEvidence {
    pub(crate) inner: MemoryEvidence,
    pub(crate) f: Rc<Faults>,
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
