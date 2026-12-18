//! The stages of a run on the in-memory ports: every check, every fault at
//! every stage, and what a run leaves behind (ADR-102, D1).

use super::*;

use std::cell::Cell;
use std::collections::BTreeMap;

use boneli_agent_claude_code::{BINARY_PROGRAM, JobKind};
use boneli_app::{
    EgressError, EgressSession, EgressSessionId, EvidenceError, ImageOrigin, LayerRef,
    Phase as PodPhase, PodLimits, Refusals, RelativePath, ReplicaError, SandboxError, SandboxId,
    SandboxSpec, ServiceRefusals, SuiteRun, TestCase, TreePath, WorkspaceExport,
};
use boneli_domain::{TicketSource, Transcript};
use boneli_egress_process::{Finished, SessionEnd};
use boneli_json::Limits as JsonLimits;
use boneli_memory::{
    GitCommit, MemoryEvidence, MemoryGit, MemoryReplica, Pipeline, ReplicaScript, SequentialIds,
};

use crate::log::tests::{Lines, text};

const CONFIG: &[u8] = b"replica";
const REPO: &str = "https://example.org/app";
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const PROXY_PORT: u16 = 61_000;

/// What a test changes of a run that holds.
#[derive(Clone)]
struct Knobs {
    seal: bool,
    fetch: bool,
    prepare: bool,
    open: bool,
    test: bool,
    green: bool,
    probe_exec: bool,
    /// The exits of the direct, proxied and control curl.
    curl: [i32; 3],
    control_out: &'static str,
    refusal_logged: bool,
    job: Option<&'static str>,
    job_leaves_pod: bool,
    put: bool,
    release_binary: bool,
    end: bool,
}

impl Default for Knobs {
    fn default() -> Knobs {
        Knobs {
            seal: true,
            fetch: true,
            prepare: true,
            open: true,
            test: true,
            green: true,
            probe_exec: true,
            curl: [7, 56, 0],
            control_out: "200",
            refusal_logged: true,
            job: None,
            job_leaves_pod: false,
            put: true,
            release_binary: true,
            end: true,
        }
    }
}

fn case(name: &str, outcome: CaseOutcome) -> TestCase {
    TestCase {
        file: String::from("test/a.test.js"),
        name: String::from(name),
        outcome,
        failures: Vec::new(),
    }
}

fn script(knobs: &Knobs) -> ReplicaScript {
    let mut cases = vec![
        case("adds", CaseOutcome::Passed),
        case("subtracts", CaseOutcome::Passed),
    ];
    if !knobs.green {
        cases.push(case("divides", CaseOutcome::Failed));
    }
    let limits = PodLimits {
        memory_bytes: 1 << 30,
        processes: 64,
        cpu_millis: 1_000,
        workspace_bytes: 1 << 20,
        workspace_inodes: 1_000,
        tmp_bytes: 1 << 20,
        shm_bytes: 1 << 20,
    };
    ReplicaScript {
        egress: vec![String::from("registry.npmjs.org:443")],
        min_passed: vec![2],
        max_live_copies: 4,
        suites: vec![SuiteRun {
            suite: String::from("unit"),
            status: ExitStatus::Code(if knobs.green { 0 } else { 1 }),
            cases,
            refusals: Refusals::none(),
        }],
        no_report: if knobs.test {
            Vec::new()
        } else {
            vec![String::from("unit")]
        },
        runner_paths: Vec::new(),
        excluded: Vec::new(),
        artifacts: false,
        exclusions: false,
        images: Vec::new(),
        pod: limits,
        command: boneli_app::Limits {
            wall_ms: 60_000,
            output_bytes: 1 << 20,
        },
        exemptions: Vec::new(),
        prepare_fails: !knobs.prepare,
        suffixes: vec![vec![String::from(".test.js")]],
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

/// What `open_agent` was given: broker names, layers, extra.
type Opened = (Vec<String>, Vec<LayerRef>, AgentExtra);

/// What a triage job was given: the egress socket, the binary layer and
/// the request's environment.
type Seen = (String, LayerRef, Vec<(String, String)>);

/// The replica adapter's agent side over a `MemoryReplica`: `open_agent`
/// is an `Agent` open with the brokers, and what it was given is kept.
struct FakePods {
    replica: MemoryReplica,
    fails: bool,
    opened: RefCell<Vec<Opened>>,
}

impl AgentPods for FakePods {
    fn replica(&self) -> &dyn boneli_app::Replica {
        &self.replica
    }

    fn open_agent(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
        brokers: Vec<Broker>,
        layers: Vec<LayerRef>,
        extra: AgentExtra,
    ) -> Result<ReplicaPodId, boneli_app::ReplicaError> {
        if self.fails {
            return Err(ReplicaError::Setup {
                detail: String::from("a setup step failed"),
                origin: FaultOrigin::Workload,
                timed_out: false,
            });
        }
        let names = brokers
            .iter()
            .map(|b| format!("{}={}", b.name.as_str(), b.socket))
            .collect();
        self.opened.borrow_mut().push((names, layers, extra));
        boneli_app::Replica::open(&self.replica, prepared, PodPhase::Agent, workspace, brokers)
    }

    fn agent_environment(
        &self,
        _: &ReplicaPodId,
        _: &RunId,
    ) -> Result<Vec<(String, String)>, boneli_app::ReplicaError> {
        Ok(vec![(String::from("NODE_ENV"), String::from("test"))])
    }
}

/// A sandbox that answers the probe's three commands and keeps every
/// layer released.
struct ProbeSandbox {
    knobs: Knobs,
    commands: RefCell<Vec<Command>>,
    released: RefCell<Vec<LayerRef>>,
}

fn no_sandbox<T>() -> Result<T, SandboxError> {
    Err(SandboxError::UnknownSandbox)
}

impl Sandbox for ProbeSandbox {
    fn create(&self, _: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        no_sandbox()
    }

    fn exec(
        &self,
        _: &SandboxId,
        command: &Command,
        _: &Limits,
    ) -> Result<ExecResult, SandboxError> {
        self.commands.borrow_mut().push(command.clone());
        if !self.knobs.probe_exec {
            return Err(SandboxError::Failed {
                detail: String::from("the exec could not start"),
                origin: FaultOrigin::Host,
            });
        }
        let args = &command.args;
        let (code, stdout) = if args.iter().any(|a| a == "--noproxy") {
            (self.knobs.curl[0], "")
        } else if args.iter().any(|a| a == "%{http_connect}") {
            (self.knobs.curl[2], self.knobs.control_out)
        } else {
            (self.knobs.curl[1], "")
        };
        Ok(ExecResult {
            status: ExitStatus::Code(code),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
            refusals: Refusals::none(),
            throttled: false,
        })
    }

    fn start(&self, _: &SandboxId, _: &Command) -> Result<(), SandboxError> {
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
        if self.knobs.release_binary {
            Ok(())
        } else {
            Err(SandboxError::Failed {
                detail: String::from("the layer's directory could not be removed"),
                origin: FaultOrigin::Host,
            })
        }
    }

    fn destroy(&self, _: &SandboxId) -> Result<(), SandboxError> {
        no_sandbox()
    }
}

/// Sessions whose logs are fixed, by the order they were opened in.
struct FakeSessions {
    knobs: Knobs,
    opened: RefCell<Vec<Vec<String>>>,
    finished: Cell<usize>,
}

const PREPARE_LOG: &[u8] = b"allowed t=1 id=1 host=registry.npmjs.org port=443\n";
const PROBE_LOG: &[u8] = b"refused t=2 id=1 host=example.com port=443\n\
allowed t=3 id=2 host=api.anthropic.com port=443\n";
const PROBE_LOG_WITHOUT: &[u8] = b"allowed t=3 id=2 host=api.anthropic.com port=443\n";
const TRIAGE_LOG: &[u8] = b"allowed t=4 id=1 host=api.anthropic.com port=443\n";

impl Sessions for FakeSessions {
    fn open(&self, hosts: &[String]) -> Result<EgressSession, EgressError> {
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
        let log = match session.id.as_str() {
            "egress-1" => PREPARE_LOG,
            "egress-2" if self.knobs.refusal_logged => PROBE_LOG,
            "egress-2" => PROBE_LOG_WITHOUT,
            _ => TRIAGE_LOG,
        };
        Ok(Finished {
            log: log.to_vec(),
            end: SessionEnd::Whole,
        })
    }
}

/// The host: a seal that counts, a disk that follows the layers, an end
/// that counts.
struct FakeHost {
    knobs: Knobs,
    seals: Cell<u32>,
    ends: Cell<u32>,
    sandbox: Rc<ProbeSandbox>,
}

const BINARY_LAYER: &str = "layer-binary";

impl RunHost for FakeHost {
    fn seal_binary(&self, _: &dyn Sandbox) -> Result<BinaryLayer, String> {
        self.seals.set(self.seals.get() + 1);
        if !self.knobs.seal {
            return Err(String::from(
                "agent.claude_code.binary: size 3, pinned 402325736",
            ));
        }
        Ok(BinaryLayer {
            layer: LayerRef::new(String::from(BINARY_LAYER)),
            program: String::from(BINARY_PROGRAM),
        })
    }

    fn image_env(&self) -> Result<Vec<(String, String)>, String> {
        Ok(vec![(String::from("PATH"), String::from("/usr/bin"))])
    }

    fn disk(&self) -> Option<LayerDisk> {
        let released = !self.sandbox.released.borrow().is_empty();
        let kept = if self.seals.get() > 0 && self.knobs.seal && !released {
            100
        } else {
            0
        };
        Some(LayerDisk {
            budget: 1_000,
            kept,
            sealing: 0,
            removing: 0,
        })
    }

    fn end(&self) -> Result<(), String> {
        self.ends.set(self.ends.get() + 1);
        if self.knobs.end {
            Ok(())
        } else {
            Err(String::from("removing the git root: busy"))
        }
    }
}

/// The agent: opens a pod through the run's `JobPods`, as the adapter
/// does, and stores a transcript.
struct FakeAgents<'a> {
    knobs: Knobs,
    base: Vec<u8>,
    evidence: &'a dyn Evidence,
    calls: Cell<u32>,
    seen: RefCell<Vec<Seen>>,
}

impl Agents for FakeAgents<'_> {
    fn triage(&self, job: AgentJob<'_>) -> AgentRun {
        self.calls.set(self.calls.get() + 1);
        let egress = Broker {
            name: BrokerName::parse("egress").expect("a name"),
            socket: job.egress_socket.to_owned(),
        };
        let pod = job
            .pods
            .open(
                JobKind::Triage,
                WorkspaceBytes::new(self.base.clone()),
                std::slice::from_ref(&job.binary.layer),
                egress,
            )
            .expect("a job pod");
        self.seen.borrow_mut().push((
            job.egress_socket.to_owned(),
            job.binary.layer.clone(),
            pod.base_environment.clone(),
        ));
        if !self.knobs.job_leaves_pod {
            job.pods.close(&pod.sandbox).expect("closed");
        }
        let transcript = self
            .evidence
            .put(b"{\"type\":\"result\"}\n")
            .expect("stored");
        let record = JobRecord {
            job: JobKind::Triage,
            playbook_id: String::from("triage-v1"),
            playbook_version: "a".repeat(64),
            transcript: Some(transcript.clone()),
            status: String::from("success"),
            charged_micro_usd: 900,
            cost_known: true,
            subtype: Some(String::from("success")),
            num_turns: Some(3),
            model_usage: Vec::new(),
            permission_denials: 0,
            refusals: Refusals::none(),
            max_line_values: 0,
            playbook_lines_withheld: 0,
        };
        let result = match self.knobs.job {
            Some(detail) => Err(String::from(detail)),
            None => Ok(TriageReport {
                verdict: TriageVerdict::Ready,
                cost_micro_usd: 900,
                transcript: Transcript::Stored(transcript),
            }),
        };
        AgentRun {
            result,
            records: vec![record],
        }
    }
}

/// An evidence store that refuses its `n`th put and every later one.
struct Fails<'a> {
    inner: &'a MemoryEvidence,
    from: usize,
    puts: Cell<usize>,
}

impl Evidence for Fails<'_> {
    fn put(&self, content: &[u8]) -> Result<EvidenceRef, EvidenceError> {
        self.puts.set(self.puts.get() + 1);
        if self.puts.get() >= self.from {
            return Err(EvidenceError::Unavailable {
                detail: String::from("full"),
            });
        }
        self.inner.put(content)
    }

    fn get(&self, reference: &EvidenceRef) -> Result<Vec<u8>, EvidenceError> {
        self.inner.get(reference)
    }
}

fn tree() -> BTreeMap<TreePath, Vec<u8>> {
    let mut files = BTreeMap::new();
    files.insert(
        TreePath::parse(b"test/a.test.js").expect("a path"),
        b"test('adds')\n".to_vec(),
    );
    files
}

fn plan(repo: &str) -> Plan {
    Plan {
        run: RunId::new(String::from("run-7")),
        replica: ReplicaConfig {
            bytes: CONFIG.to_vec(),
            origin: ImageOrigin::Operator,
        },
        repo: RepoUrl::new(String::from(repo)),
        commit: CommitSha::parse(SHA).expect("a sha"),
        first: ContainerName::parse("app").expect("a name"),
        ticket: Ticket {
            source: TicketSource::GitHub,
            key: String::from("acme/app#1"),
            title: String::from("The sum is off by one"),
            body: String::new(),
        },
        probe: ProbeSpec {
            shim_path: String::from("/run/boneli/shim"),
            proxy_port: PROXY_PORT,
        },
        extra: AgentExtra {
            memory_bytes: 1 << 30,
            processes: 512,
        },
    }
}

/// A run and everything it touched.
struct Ran {
    summary: Summary,
    stored: Option<EvidenceRef>,
    evidence: MemoryEvidence,
    pods: Rc<FakePods>,
    sandbox: Rc<ProbeSandbox>,
    sessions: FakeSessions,
    seals: u32,
    ends: u32,
    agent_calls: u32,
    seen: Vec<Seen>,
    lines: Lines,
}

impl Ran {
    fn failure(&self) -> &Failure {
        self.summary.failure.as_ref().expect("a failure")
    }

    /// What `run` leaves behind, whatever the failure.
    fn assert_clean(&self, what: &str) {
        assert_eq!(self.pods.replica.open_pods(), 0, "{what}: a pod is open");
        assert_eq!(
            self.pods.replica.prepared_layers(),
            0,
            "{what}: the prepared layer is kept"
        );
        let released = self.sandbox.released.borrow();
        if self.seals > 0
            && self
                .summary
                .failure
                .as_ref()
                .is_none_or(|f| f.stage != "seal")
        {
            assert_eq!(
                *released,
                [LayerRef::new(String::from(BINARY_LAYER))],
                "{what}: the binary's layer"
            );
        } else {
            assert!(released.is_empty(), "{what}: {released:?}");
        }
        assert_eq!(self.ends, 1, "{what}: the git root");
        assert_eq!(
            self.sessions.opened.borrow().len(),
            self.sessions.finished.get(),
            "{what}: a session is left"
        );
    }
}

fn go(knobs: Knobs) -> Ran {
    go_with(knobs, usize::MAX)
}

fn go_with(knobs: Knobs, put_fails_from: usize) -> Ran {
    let repo = if knobs.fetch {
        REPO
    } else {
        "https://example.org/gone"
    };
    let git = MemoryGit::new(vec![GitCommit {
        repo: RepoUrl::new(String::from(REPO)),
        sha: CommitSha::parse(SHA).expect("a sha"),
        files: tree(),
    }]);
    let base = boneli_memory::pack_tree(&tree());
    let pods = Rc::new(FakePods {
        replica: MemoryReplica::new(vec![(CONFIG.to_vec(), script(&knobs))]),
        fails: !knobs.open,
        opened: RefCell::new(Vec::new()),
    });
    let sandbox = Rc::new(ProbeSandbox {
        knobs: knobs.clone(),
        commands: RefCell::new(Vec::new()),
        released: RefCell::new(Vec::new()),
    });
    let sessions = FakeSessions {
        knobs: knobs.clone(),
        opened: RefCell::new(Vec::new()),
        finished: Cell::new(0),
    };
    let memory = MemoryEvidence::new();
    let evidence = Fails {
        inner: &memory,
        from: if knobs.put { put_fails_from } else { 1 },
        puts: Cell::new(0),
    };
    let host = FakeHost {
        knobs: knobs.clone(),
        seals: Cell::new(0),
        ends: Cell::new(0),
        sandbox: Rc::clone(&sandbox),
    };
    let agents = FakeAgents {
        knobs: knobs.clone(),
        base,
        evidence: &memory,
        calls: Cell::new(0),
        seen: RefCell::new(Vec::new()),
    };
    let (log, lines) = Lines::log();
    let ports = Ports {
        git: &git,
        pods: Rc::clone(&pods) as Rc<dyn AgentPods>,
        sandbox: &*sandbox,
        sessions: &sessions,
        evidence: &evidence,
        host: &host,
        agents: &agents,
        ids: Rc::new(SequentialIds::new()),
        log: &log,
    };
    let (summary, stored) = run(&ports, &plan(repo));
    let agent_calls = agents.calls.get();
    let seen = agents.seen.into_inner();
    Ran {
        summary,
        stored,
        evidence: memory,
        pods,
        sandbox,
        sessions,
        seals: host.seals.get(),
        ends: host.ends.get(),
        agent_calls,
        seen,
        lines,
    }
}

fn json(bytes: &[u8]) -> Object {
    let limits = JsonLimits::new(1 << 20, 16, 10_000).expect("limits");
    match boneli_json::parse(bytes, &limits).expect("JSON") {
        Value::Object(o) => o,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_run_that_holds() {
    let ran = go(Knobs::default());
    assert!(ran.summary.held(), "{:?}", ran.summary.failure);
    ran.assert_clean("held");
    assert_eq!(ran.seals, 1);
    assert_eq!(ran.agent_calls, 1);
    // Sessions: the prepare's list, then the agent's for the probe and the
    // job.
    let opened = ran.sessions.opened.borrow();
    assert_eq!(
        *opened,
        [
            vec![String::from("registry.npmjs.org:443")],
            vec![String::from("api.anthropic.com:443")],
            vec![String::from("api.anthropic.com:443")],
        ]
    );
    // The probe pod: the probe session's broker, no layer, the extra.
    let pods = ran.pods.opened.borrow();
    assert_eq!(pods.len(), 2, "the probe pod and the job's");
    assert_eq!(pods[0].0, ["egress=/s/2"]);
    assert!(pods[0].1.is_empty());
    assert_eq!(pods[0].2, plan(REPO).extra);
    // The job's pod: the job session's broker and the binary's layer, its
    // environment the image's with the replica's over it.
    assert_eq!(pods[1].0, ["egress=/s/3"]);
    assert_eq!(pods[1].1, [LayerRef::new(String::from(BINARY_LAYER))]);
    let (socket, layer, environment) = &ran.seen[0];
    assert_eq!(socket, "/s/3");
    assert_eq!(layer.as_str(), BINARY_LAYER);
    assert_eq!(
        *environment,
        [
            (String::from("PATH"), String::from("/usr/bin")),
            (String::from("NODE_ENV"), String::from("test")),
        ]
    );
    // The probe: three curl commands under the shim's forward.
    let commands = ran.sandbox.commands.borrow();
    assert_eq!(commands.len(), 3);
    for command in commands.iter() {
        assert_eq!(command.program, "/run/boneli/shim");
        assert_eq!(command.container.as_str(), "app");
        assert_eq!(
            &command.args[..4],
            ["--forward", "egress=61000", "--", CURL]
        );
        assert!(command.args.iter().any(|a| a.contains("://")));
    }
    assert!(
        commands[0]
            .args
            .contains(&String::from("https://example.com/"))
    );
    assert!(
        commands[1]
            .args
            .contains(&String::from("http://127.0.0.1:61000"))
    );
    assert!(
        commands[2]
            .args
            .contains(&String::from("https://api.anthropic.com/"))
    );
    let probe = ran.summary.probe.as_ref().expect("a probe");
    assert!(probe.held(), "{probe:?}");
    let baseline = ran.summary.baseline.expect("a baseline");
    assert_eq!((baseline.green, baseline.passed), (true, 2));
    assert_eq!(ran.summary.verdict, Some(TriageVerdict::Ready));
    // Disk: the binary's layer kept before the release, none after.
    assert_eq!(ran.summary.disk_before.map(|d| d.kept), Some(100));
    assert_eq!(ran.summary.disk_after.map(|d| d.kept), Some(0));
    let events = ran.lines.events();
    assert!(events.contains(&String::from("run.probe")), "{events:?}");
    assert!(!events.contains(&String::from("run.failed")), "{events:?}");
}

/// A red baseline ends the run before any agent job, at no cost.
#[test]
fn red_baseline_stops_before_the_agent() {
    let ran = go(Knobs {
        green: false,
        ..Knobs::default()
    });
    let failure = ran.failure();
    assert_eq!(failure.stage, "baseline");
    assert_eq!(failure.origin, Origin::Fault(FaultOrigin::Workload));
    assert!(failure.detail.contains("2 passed, 1 failed"), "{failure}");
    assert_eq!(ran.agent_calls, 0);
    assert!(ran.sandbox.commands.borrow().is_empty(), "no probe");
    let baseline = ran.summary.baseline.expect("the counts are kept");
    assert_eq!((baseline.green, baseline.failed), (false, 1));
    assert!(ran.summary.jobs.is_empty());
    assert!(ran.stored.is_some());
    ran.assert_clean("red baseline");
}

/// Each check of the probe fails the run on its own; the control's
/// failure too, since without it the refusals prove nothing.
#[test]
fn probe_needs_both_refusals_and_the_control() {
    type Change = fn(&mut Knobs);
    let rows: [(&str, Change); 6] = [
        ("direct exit 0", |k| k.curl[0] = 0),
        ("proxied exit 0", |k| k.curl[1] = 0),
        ("proxied: no refused record", |k| k.refusal_logged = false),
        ("control refused", |k| {
            k.curl[2] = 56;
            k.control_out = "403";
        }),
        ("control: no tunnel", |k| k.control_out = "000"),
        ("direct: another exit than a refusal", |k| k.curl[0] = 1),
    ];
    for (what, change) in rows {
        let mut knobs = Knobs::default();
        change(&mut knobs);
        let ran = go(knobs);
        let failure = ran.failure();
        assert_eq!(failure.stage, "probe", "{what}");
        assert_eq!(failure.origin, Origin::Fault(FaultOrigin::Host), "{what}");
        assert_eq!(ran.agent_calls, 0, "{what}");
        assert!(
            !ran.summary.probe.as_ref().expect("a probe").held(),
            "{what}"
        );
        ran.assert_clean(what);
    }
}

/// A first container without curl: the probe fails, and says whose.
#[test]
fn missing_curl_fails_the_probe() {
    let ran = go(Knobs {
        curl: [127, 127, 127],
        control_out: "",
        ..Knobs::default()
    });
    let failure = ran.failure();
    assert_eq!(failure.stage, "probe");
    assert_eq!(failure.origin, Origin::Fault(FaultOrigin::Workload));
    let probe = ran.summary.probe.as_ref().expect("a probe");
    assert_eq!(probe.exits, ["127", "127", "127"]);
    assert!(!probe.direct_refused && !probe.proxied_refused);
    assert_eq!(ran.agent_calls, 0);
    ran.assert_clean("no curl");
}

/// A failed job is the agent's; every log and the summary are stored.
#[test]
fn agent_failure_still_stores_every_log() {
    let ran = go(Knobs {
        job: Some("claude exited 1: max turns (900 µUSD)"),
        ..Knobs::default()
    });
    let failure = ran.failure();
    assert_eq!((failure.stage, failure.origin), ("job", Origin::Agent));
    let logs = &ran.summary.logs;
    for (name, log, want) in [
        ("prepare", &logs.prepare, PREPARE_LOG),
        ("probe", &logs.probe, PROBE_LOG),
        ("triage", &logs.triage, TRIAGE_LOG),
    ] {
        let reference = log.as_ref().unwrap_or_else(|| panic!("{name}: no log"));
        assert_eq!(ran.evidence.get(reference).expect("stored"), want, "{name}");
    }
    assert_eq!(ran.summary.jobs.len(), 1);
    assert!(ran.stored.is_some());
    ran.assert_clean("job failed");
}

/// A fault at each stage: nothing is left open, every layer the run got
/// is released, the git root is removed, and the summary says where.
#[test]
fn cleanup_runs_on_every_failure_path() {
    type Change = fn(&mut Knobs);
    let rows: [(&str, &str, Origin, Change); 8] = [
        ("seal", "seal", Origin::Fault(FaultOrigin::Host), |k| {
            k.seal = false
        }),
        ("fetch", "fetch", Origin::Fault(FaultOrigin::Host), |k| {
            k.fetch = false
        }),
        (
            "prepare",
            "prepare",
            Origin::Fault(FaultOrigin::Workload),
            |k| {
                k.prepare = false;
            },
        ),
        ("open", "open", Origin::Fault(FaultOrigin::Workload), |k| {
            k.open = false
        }),
        (
            "test",
            "baseline",
            Origin::Fault(FaultOrigin::Workload),
            |k| {
                k.test = false;
            },
        ),
        ("probe", "probe", Origin::Fault(FaultOrigin::Host), |k| {
            k.probe_exec = false;
        }),
        ("job", "job", Origin::Agent, |k| k.job = Some("failed")),
        (
            "job pod left",
            "job",
            Origin::Fault(FaultOrigin::Host),
            |k| {
                k.job_leaves_pod = true;
            },
        ),
    ];
    for (what, stage, origin, change) in rows {
        let mut knobs = Knobs::default();
        change(&mut knobs);
        let ran = go(knobs);
        let failure = ran.failure();
        assert_eq!(failure.stage, stage, "{what}: {failure}");
        assert_eq!(failure.origin, origin, "{what}: {failure}");
        assert!(ran.stored.is_some(), "{what}: no summary");
        let stored = ran
            .evidence
            .get(ran.stored.as_ref().expect("stored"))
            .expect("got");
        let summary = json(&stored);
        assert_eq!(summary.get("held"), Some(&Value::from(false)), "{what}");
        if what != "job pod left" {
            ran.assert_clean(what);
        }
    }
    // The summary's own put: the run did not hold, and nothing is left.
    let ran = go(Knobs {
        put: false,
        ..Knobs::default()
    });
    assert!(ran.stored.is_none());
    assert!(
        ran.lines
            .events()
            .contains(&String::from("run.summary_lost"))
    );
}

/// Every layer is released at the end; one whose release fails is logged
/// and the run does not hold.
#[test]
fn every_layer_is_released() {
    let ran = go(Knobs::default());
    assert_eq!(ran.summary.disk_after.map(|d| d.kept), Some(0));
    assert_eq!(ran.pods.replica.prepared_layers(), 0);
    let ran = go(Knobs {
        release_binary: false,
        ..Knobs::default()
    });
    assert!(ran.summary.failure.is_none());
    assert!(!ran.summary.held());
    assert_eq!(ran.summary.cleanup.len(), 1, "{:?}", ran.summary.cleanup);
    assert!(ran.summary.cleanup[0].contains("binary's layer"));
    let events = ran.lines.events();
    assert!(
        events.contains(&String::from("run.cleanup_failed")),
        "{events:?}"
    );
    let ran = go(Knobs {
        end: false,
        ..Knobs::default()
    });
    assert!(!ran.summary.held());
    assert!(ran.summary.cleanup[0].contains("git root"));
}

/// The transcript the summary names, the logs and the summary are in one
/// store.
#[test]
fn one_evidence_store() {
    let ran = go(Knobs::default());
    let stored = ran
        .evidence
        .get(ran.stored.as_ref().expect("stored"))
        .expect("summary");
    let summary = json(&stored);
    let Some(Value::Array(jobs)) = summary.get("jobs") else {
        panic!("{summary:?}");
    };
    let Some(Value::Object(job)) = jobs.first() else {
        panic!("{jobs:?}");
    };
    let transcript = EvidenceRef::parse(&text(job, "transcript")).expect("a reference");
    assert_eq!(
        ran.evidence.get(&transcript).expect("the transcript"),
        b"{\"type\":\"result\"}\n"
    );
    let Some(Value::Object(logs)) = summary.get("egress_logs") else {
        panic!("{summary:?}");
    };
    for name in ["prepare", "probe", "triage"] {
        let reference = EvidenceRef::parse(&text(logs, name)).expect("a reference");
        ran.evidence.get(&reference).expect("a log");
    }
}

/// The repository and base are the plan's, which the replica gives: a
/// commit the repository lacks fails the fetch, before the prepare.
#[test]
fn repo_and_base_come_from_the_replica() {
    let ran = go(Knobs::default());
    let workspaces = ran.pods.replica.workspaces();
    let base = boneli_memory::pack_tree(&tree());
    assert!(!workspaces.is_empty());
    for (_, workspace) in &workspaces {
        assert_eq!(*workspace, base);
    }
    let ran = go(Knobs {
        fetch: false,
        ..Knobs::default()
    });
    assert_eq!(ran.failure().stage, "fetch");
    assert!(ran.sessions.opened.borrow().is_empty());
}

/// The prepare's session allows exactly what the replica's `[prepare]
/// egress` lists.
#[test]
fn artifact_hosts_never_reach_the_allowlist() {
    let ran = go(Knobs::default());
    let opened = ran.sessions.opened.borrow();
    assert_eq!(opened[0], ["registry.npmjs.org:443"]);
    assert!(
        opened.iter().flatten().all(|h| !h.contains("github")),
        "{opened:?}"
    );
}

/// A failure is logged with its stage and origin.
#[test]
fn failures_name_their_origin() {
    for (knobs, origin) in [
        (
            Knobs {
                seal: false,
                ..Knobs::default()
            },
            "host",
        ),
        (
            Knobs {
                green: false,
                ..Knobs::default()
            },
            "workload",
        ),
        (
            Knobs {
                job: Some("failed"),
                ..Knobs::default()
            },
            "agent",
        ),
    ] {
        let ran = go(knobs);
        let failed: Vec<_> = ran
            .lines
            .objects()
            .into_iter()
            .filter(|o| text(o, "event") == "run.failed")
            .collect();
        assert_eq!(failed.len(), 1);
        assert_eq!(text(&failed[0], "origin"), origin);
        assert_eq!(text(&failed[0], "stage"), ran.failure().stage);
    }
}

/// The summary as stored is the summary as rendered.
#[test]
fn summary_round_trips() {
    let ran = go(Knobs::default());
    let stored = ran
        .evidence
        .get(ran.stored.as_ref().expect("stored"))
        .expect("summary");
    let rendered = boneli_json::to_string(&ran.summary.to_json()).expect("JSON");
    assert_eq!(stored, rendered.as_bytes());
    let parsed = json(&stored);
    assert_eq!(Value::Object(parsed), ran.summary.to_json());
    let ran = go(Knobs {
        green: false,
        ..Knobs::default()
    });
    let stored = ran
        .evidence
        .get(ran.stored.as_ref().expect("stored"))
        .expect("summary");
    assert_eq!(Value::Object(json(&stored)), ran.summary.to_json());
}

/// The binary's layer is sealed once and first: a file the pin refuses
/// stops the run before the fetch, any session or any pod.
#[test]
fn wrong_binary_is_refused_first() {
    let ran = go(Knobs::default());
    assert_eq!(ran.seals, 1);
    let ran = go(Knobs {
        seal: false,
        ..Knobs::default()
    });
    assert_eq!(ran.failure().stage, "seal");
    assert!(ran.sessions.opened.borrow().is_empty());
    assert!(ran.pods.opened.borrow().is_empty());
    assert!(ran.pods.replica.workspaces().is_empty());
    assert!(ran.sandbox.released.borrow().is_empty());
    assert_eq!(ran.agent_calls, 0);
}

#[test]
fn refusal_records_by_the_log_format() {
    let line = b"refused t=17 id=3 host=example.com port=443\n";
    assert!(logs_refusal(line, "example.com", 443));
    for other in [
        &b"refused t=17 id=3 host=example.com port=80\n"[..],
        b"refused t=17 id=3 host=example.com.evil port=443\n",
        b"allowed t=17 id=3 host=example.com port=443\n",
        b"refused t=17 id=3 host=example.com port=443 x\n",
        b"refused host=example.com port=443\n",
    ] {
        assert!(
            !logs_refusal(other, "example.com", 443),
            "{}",
            String::from_utf8_lossy(other)
        );
    }
    for code in REFUSED_CODES {
        assert!(refused(ExitStatus::Code(code)));
    }
    for status in [
        ExitStatus::Code(0),
        ExitStatus::Code(1),
        ExitStatus::Code(127),
        ExitStatus::Signal(9),
        ExitStatus::TimedOut,
    ] {
        assert!(!refused(status), "{status:?}");
    }
}

/// `report` names the summary and every reference it holds.
#[test]
fn report_line_names_every_reference() {
    let ran = go(Knobs::default());
    let (log, _) = Lines::log();
    let line = report(&log, &ran.summary, ran.stored.as_ref());
    assert!(line.starts_with("ok: run run-7 summary "), "{line}");
    for name in [
        "egress.prepare",
        "egress.probe",
        "egress.triage",
        "transcript",
    ] {
        assert!(line.contains(name), "{name}: {line}");
    }
}
