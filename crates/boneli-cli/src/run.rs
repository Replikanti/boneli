//! The stages of `boneli run` (ADR-106, D1), the M0 run: the replica's
//! repository at its commit, the replica prepared through the egress, a
//! green baseline in an agent pod, the probe of that pod's network, the
//! triage job in a pod of its own, and a summary in the evidence store.
//! Generic over the ports, so every stage and every failure is tested on
//! `boneli-memory`; [`crate::wire`] builds the real adapters.
//!
//! Whatever a stage gives, the run ends the same way: every pod it opened
//! is closed, the prepared layer and the binary's layer are released
//! (room in the total comes back only through a release, ADR-073), each
//! egress session has ended with its log stored (`egress::phase`), and the
//! summary is stored and its reference printed. A failure names its stage
//! and its origin (ADR-087).

use std::cell::RefCell;
use std::fmt;
use std::rc::Rc;

use boneli_agent_claude_code::{BinaryLayer, JobPods, JobRecord};
use boneli_app::{
    Broker, BrokerName, CaseOutcome, Command, ContainerName, Evidence, ExecResult, ExitStatus,
    FaultOrigin, Git, Ids, Limits, PreparedId, PulledExemption, ReplicaConfig, ReplicaPodId,
    RepoUrl, Sandbox, Selection, TriageReport, TriageRequest, WorkspaceBytes,
};
use boneli_domain::{CommitSha, EvidenceRef, RunId, Ticket, TriageVerdict};
use boneli_json::{Object, Value};
use boneli_replica_toml::{AgentExtra, EGRESS_BROKER};
use boneli_sandbox_linux::LayerDisk;

use crate::egress::{self, Sessions};
use crate::log::{Level, Log};
use crate::pods::{AgentPods, ReplicaJobPods};

/// The host the proxied probe asks the egress for: IANA-reserved (RFC
/// 2606) and on no allowlist, so a refusal is the egress's and not the
/// name's.
pub const PROBE_HOST: &str = "example.com";

/// The addresses the direct probe connects to, IPv4 and IPv6, literals so
/// that no name is looked up: every pod's `resolv.conf` names no server,
/// so a lookup fails whether or not the pod has a route out (ADR-106,
/// D7). Public anycast addresses that answer TLS on 443 with a certificate
/// for the address itself, so a pod with a route to them connects (curl
/// exits 0). A failed connect is only the second signal: a firewall's
/// reject gives the same exit as no route, so the probe's proof is the
/// pod's network namespace itself ([`PROBE_SCRIPT`]).
pub const PROBE_ADDRESSES: [&str; 2] = ["1.1.1.1", "[2606:4700:4700::1111]"];

/// The shell of the namespace probe in the first container.
pub const SHELL: &str = "/bin/sh";

/// The namespace probe (ADR-106, D7): the network namespace the pod's
/// processes are in (`readlink` of `/proc/self/ns/net`, `net:[<inode>]`,
/// the inode the runner compares with its own) and the pod's interfaces
/// (`/proc/net/dev`, read by the shell's own `read`). The Sandbox port has
/// no call that names a pod's namespace; this is what the pod's own
/// procfs says, through the pinned image's `sh` and `readlink`, both the
/// image's, the same trust as curl's exits.
pub const PROBE_SCRIPT: &str = "readlink /proc/self/ns/net && \
while IFS= read -r line; do printf '%s\\n' \"$line\"; done < /proc/net/dev";

/// The fallback tunnel devices the kernel adds to every network namespace,
/// the pod's included, while the module that owns one is loaded and
/// `net.core.fb_tunnels_only_for_init_net` is 0 (the default), by the
/// names Linux v7.3 gives them: `tunl0` (`net/ipv4/ipip.c`), `sit0`
/// (`net/ipv6/sit.c`), `ip6tnl0` (`net/ipv6/ip6_tunnel.c`), `gre0`,
/// `gretap0` and `erspan0` (`net/ipv4/ip_gre.c`; `gre0` is the `gre%d` of
/// `__ip_tunnel_create` in `net/ipv4/ip_tunnel.c`, the only one at a new
/// namespace's init), `ip6gre0` (`net/ipv6/ip6_gre.c`), `ip_vti0`
/// (`net/ipv4/ip_vti.c`) and `ip6_vti0` (`net/ipv6/ip6_vti.c`). They carry
/// nothing out of the pod (ADR-106, D7): created down, with no address,
/// no route and no underlay device, and setting one up needs
/// `CAP_NET_ADMIN` over the pod's namespace, which no pod process holds
/// (every capability set empty, ADR-007 D9). Any other name beside `lo`
/// fails the probe.
pub const FALLBACK_TUNNELS: [&str; 9] = [
    "tunl0", "sit0", "ip6tnl0", "gre0", "gretap0", "erspan0", "ip6gre0", "ip_vti0", "ip6_vti0",
];

/// Whether `interfaces`, as the pod's `/proc/net/dev` lists them, lead
/// nowhere: `lo` first, then only [`FALLBACK_TUNNELS`], each at most once.
pub fn no_interface_out(interfaces: &[String]) -> bool {
    let Some((first, rest)) = interfaces.split_first() else {
        return false;
    };
    first == "lo"
        && rest
            .iter()
            .enumerate()
            .all(|(i, name)| FALLBACK_TUNNELS.contains(&name.as_str()) && !rest[..i].contains(name))
}

/// The control's host: the one the agent's egress allows (ADR-053, D4).
pub const CONTROL_HOST: &str = "api.anthropic.com";

/// The probe's program in the first container.
pub const CURL: &str = "/usr/bin/curl";

/// Each probe command's limits: curl's own `--max-time` of 10 s and room
/// for the shim around it.
const PROBE_LIMITS: Limits = Limits {
    wall_ms: 30_000,
    output_bytes: 65_536,
};

/// curl's exit when it could not connect (`CURLE_COULDNT_CONNECT`): what
/// a pod whose network namespace holds no route but loopback gives for a
/// connect to [`PROBE_ADDRESSES`] (`ENETUNREACH`, at once). The only exit of
/// the direct probe that holds: a lookup failure (6), a timeout (28), a
/// failed handshake (35) or anything else is no proof that the pod has no
/// network, and fails the run.
const DIRECT_HELD_CODE: i32 = 7;

/// curl's exit when the proxy answered the `CONNECT` with an error
/// (`CURLE_RECV_ERROR`): the egress's `403` for a host off its list. The
/// only exit of the proxied probe that holds.
const PROXIED_REFUSED_CODE: i32 = 56;

/// The direct probe's curl arguments for `address`, after the common
/// ones: no proxy, the literal address, nothing written. The end-to-end
/// test runs the same command on the host, which has a network, as the
/// probe's control.
pub fn direct_probe_args(address: &str) -> Vec<String> {
    vec![
        String::from("--noproxy"),
        String::from("*"),
        String::from("--output"),
        String::from("/dev/null"),
        format!("https://{address}/"),
    ]
}

/// The arguments every probe command starts its curl with.
pub fn curl_common_args() -> Vec<String> {
    vec![
        String::from("--silent"),
        String::from("--show-error"),
        String::from("--max-time"),
        String::from("10"),
    ]
}

/// What a run is about: everything read and checked before the first port
/// call.
pub struct Plan {
    /// The run's id, also the name of its git root.
    pub run: RunId,
    /// The replica's configuration, as the operator wrote it.
    pub replica: ReplicaConfig,
    /// `[repository] url`.
    pub repo: RepoUrl,
    /// `[repository] commit`.
    pub commit: CommitSha,
    /// The replica's first container, which holds the workspace.
    pub first: ContainerName,
    /// The ticket.
    pub ticket: Ticket,
    /// How the probe reaches the egress.
    pub probe: ProbeSpec,
    /// The agent's share of a pod beyond `[limits.run]` (ADR-106, D6).
    pub extra: AgentExtra,
}

/// The shim in the pod and its forwarder's port, as the agent's exec has
/// them (ADR-053, D4).
#[derive(Clone, Debug)]
pub struct ProbeSpec {
    /// `boneli_sandbox_linux::SHIM_PATH`.
    pub shim_path: String,
    /// `[agent.claude_code] proxy_port`.
    pub proxy_port: u16,
}

/// What the host gives a run beyond the ports: the binary's layer, the
/// first container's image `Env`, and the sealed layers' disk.
pub trait RunHost {
    /// Seals the Claude Code binary as a layer on `sandbox`, once per
    /// process (`prepare_binary`, which checks size and SHA-256 against
    /// the pin before anything else); a second call is refused.
    fn seal_binary(&self, sandbox: &dyn Sandbox) -> Result<BinaryLayer, String>;
    /// The `Env` of the first container's image.
    fn image_env(&self) -> Result<Vec<(String, String)>, String>;
    /// The sealed layers' disk, when the adapter tells it.
    fn disk(&self) -> Option<LayerDisk>;
    /// The runner's own network namespace, as `/proc/self/ns/net` names it
    /// (`net:[<inode>]`).
    fn net_namespace(&self) -> Result<String, String>;
    /// Removes what the run made on the host outside the ports: its git
    /// root. Runs once, at the end of every run.
    fn end(&self) -> Result<(), String>;
}

/// The triage job of one run.
pub struct AgentJob<'a> {
    /// The pods each job runs in.
    pub pods: Rc<dyn JobPods>,
    /// The binary's layer.
    pub binary: &'a BinaryLayer,
    /// The egress session's socket on the host.
    pub egress_socket: &'a str,
    /// What the job is asked.
    pub request: &'a TriageRequest,
}

/// What a job gave, and the adapter's records of what reached claude.
pub struct AgentRun {
    /// The report, or the failure's detail.
    pub result: Result<TriageReport, String>,
    /// One record per job that reached the claude exec (ADR-053, D1).
    pub records: Vec<JobRecord>,
}

/// Builds the agent of one run and runs its triage.
pub trait Agents {
    /// Runs `job`.
    fn triage(&self, job: AgentJob<'_>) -> AgentRun;
}

/// The ports of one run.
pub struct Ports<'a> {
    /// The replica's repository.
    pub git: &'a dyn Git,
    /// The replica adapter.
    pub pods: Rc<dyn AgentPods>,
    /// The sandbox of the replica's pods: the probe runs there, and the
    /// binary's layer is sealed and released there.
    pub sandbox: &'a dyn Sandbox,
    /// The egress sessions of the prepare, the probe and the job.
    pub sessions: &'a dyn Sessions,
    /// The one evidence store: the logs, the transcripts and the summary
    /// (ADR-069, D3).
    pub evidence: &'a dyn Evidence,
    /// The host.
    pub host: &'a dyn RunHost,
    /// The agent.
    pub agents: &'a dyn Agents,
    /// The ids of the jobs' database copies.
    pub ids: Rc<dyn Ids>,
    /// The log.
    pub log: &'a Log,
}

/// Whose a failure is (ADR-087), and the agent's, which is neither.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// The host's or the runner's.
    Fault(FaultOrigin),
    /// The agent job's.
    Agent,
}

impl Origin {
    fn as_str(self) -> &'static str {
        match self {
            Origin::Fault(FaultOrigin::Host) => "host",
            Origin::Fault(FaultOrigin::Workload) => "workload",
            Origin::Agent => "agent",
        }
    }
}

/// Why a run did not hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    /// The stage: `seal`, `fetch`, `prepare`, `open`, `baseline`, `probe`,
    /// `job`, `release` or `summary`.
    pub stage: &'static str,
    /// Whose it is.
    pub origin: Origin,
    /// What happened.
    pub detail: String,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ({}): {}",
            self.stage,
            self.origin.as_str(),
            self.detail
        )
    }
}

fn failure(stage: &'static str, origin: FaultOrigin, detail: impl fmt::Display) -> Failure {
    Failure {
        stage,
        origin: Origin::Fault(origin),
        detail: detail.to_string(),
    }
}

/// The baseline's counts over every suite.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Baseline {
    /// Whether it was green (ADR-058, D7).
    pub green: bool,
    /// Passed cases.
    pub passed: u64,
    /// Failed cases.
    pub failed: u64,
    /// Errored cases.
    pub errored: u64,
    /// Skipped cases.
    pub skipped: u64,
}

/// The probe's results (ADR-106, D7).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Probe {
    /// The pod's network namespace is not the runner's: both read and
    /// well formed, and different.
    pub namespace_apart: bool,
    /// The pod's network namespace holds `lo` and at most the kernel's
    /// fallback tunnel devices ([`no_interface_out`]).
    pub no_interface_out: bool,
    /// The interfaces the pod's `/proc/net/dev` lists, as read.
    pub interfaces: Vec<String>,
    /// `curl --noproxy '*'` to each of [`PROBE_ADDRESSES`] could not
    /// connect (exit 7).
    pub direct_refused: bool,
    /// curl through the forward to [`PROBE_HOST`] got the egress's refusal
    /// of the `CONNECT` (exit 56).
    pub proxied_refused: bool,
    /// The session's log holds a `refused` record of the probe host, port
    /// 443.
    pub refusal_logged: bool,
    /// The control: the egress opened a tunnel to the control host.
    pub control_connected: bool,
    /// Each command's exit, as the sandbox gave it.
    pub exits: Vec<String>,
}

impl Probe {
    /// Whether every check held: both refusals, the record and the
    /// control. Without the control the refusals prove nothing.
    pub fn held(&self) -> bool {
        self.namespace_apart
            && self.no_interface_out
            && self.direct_refused
            && self.proxied_refused
            && self.refusal_logged
            && self.control_connected
    }
}

/// The egress logs of a run's three sessions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Logs {
    /// The prepare's.
    pub prepare: Option<EvidenceRef>,
    /// The probe pod's.
    pub probe: Option<EvidenceRef>,
    /// The triage job's.
    pub triage: Option<EvidenceRef>,
}

/// What `boneli run` stores as its summary and prints the reference of.
#[derive(Clone, Debug, Default)]
pub struct Summary {
    /// The run.
    pub run: String,
    /// The first failure, `None` when every check held.
    pub failure: Option<Failure>,
    /// Problems after the first failure: a cleanup that failed.
    pub cleanup: Vec<String>,
    /// The egress logs.
    pub logs: Logs,
    /// The baseline.
    pub baseline: Option<Baseline>,
    /// The probe.
    pub probe: Option<Probe>,
    /// The prepare's exemptions.
    pub exemptions: Vec<PulledExemption>,
    /// The layers' disk before and after the release.
    pub disk_before: Option<LayerDisk>,
    /// As `disk_before`, after.
    pub disk_after: Option<LayerDisk>,
    /// The triage verdict.
    pub verdict: Option<TriageVerdict>,
    /// The adapter's records of the jobs.
    pub jobs: Vec<JobRecord>,
}

impl Summary {
    /// Whether the run held: no failure and no failed cleanup.
    pub fn held(&self) -> bool {
        self.failure.is_none() && self.cleanup.is_empty()
    }

    /// The summary as one JSON object (ADR-106, D8).
    pub fn to_json(&self) -> Value {
        let reference =
            |r: &Option<EvidenceRef>| r.as_ref().map_or(Value::Null, |r| r.as_str().into());
        let disk = |d: &Option<LayerDisk>| match d {
            None => Value::Null,
            Some(d) => {
                let mut o = Object::new();
                o.insert("budget", d.budget);
                o.insert("kept", d.kept);
                o.insert("sealing", d.sealing);
                o.insert("removing", d.removing);
                Value::Object(o)
            }
        };
        let mut out = Object::new();
        out.insert("format", 1u64);
        out.insert("run", self.run.as_str());
        out.insert("held", self.held());
        out.insert(
            "failure",
            self.failure.as_ref().map_or(Value::Null, |f| {
                let mut o = Object::new();
                o.insert("stage", f.stage);
                o.insert("origin", f.origin.as_str());
                o.insert("detail", f.detail.as_str());
                Value::Object(o)
            }),
        );
        out.insert(
            "cleanup",
            Value::Array(self.cleanup.iter().map(|c| c.as_str().into()).collect()),
        );
        let mut logs = Object::new();
        logs.insert("prepare", reference(&self.logs.prepare));
        logs.insert("probe", reference(&self.logs.probe));
        logs.insert("triage", reference(&self.logs.triage));
        out.insert("egress_logs", Value::Object(logs));
        out.insert(
            "baseline",
            self.baseline.map_or(Value::Null, |b| {
                let mut o = Object::new();
                o.insert("green", b.green);
                o.insert("passed", b.passed);
                o.insert("failed", b.failed);
                o.insert("errored", b.errored);
                o.insert("skipped", b.skipped);
                Value::Object(o)
            }),
        );
        out.insert(
            "probe",
            self.probe.as_ref().map_or(Value::Null, |p| {
                let mut o = Object::new();
                o.insert("namespace_apart", p.namespace_apart);
                o.insert("no_interface_out", p.no_interface_out);
                o.insert(
                    "interfaces",
                    Value::Array(p.interfaces.iter().map(|i| i.as_str().into()).collect()),
                );
                o.insert("direct_refused", p.direct_refused);
                o.insert("proxied_refused", p.proxied_refused);
                o.insert("refusal_logged", p.refusal_logged);
                o.insert("control_connected", p.control_connected);
                o.insert(
                    "exits",
                    Value::Array(p.exits.iter().map(|e| e.as_str().into()).collect()),
                );
                Value::Object(o)
            }),
        );
        out.insert(
            "exemptions",
            Value::Array(
                self.exemptions
                    .iter()
                    .map(|e| {
                        let mut o = Object::new();
                        o.insert("container", e.container.as_str());
                        o.insert("image", e.image.as_str());
                        o.insert("digest", e.digest.as_str());
                        o.insert("registry", e.exemption.registry.as_str());
                        o.insert("scope", e.exemption.scope.as_str());
                        Value::Object(o)
                    })
                    .collect(),
            ),
        );
        let mut layers = Object::new();
        layers.insert("before_release", disk(&self.disk_before));
        layers.insert("after_release", disk(&self.disk_after));
        out.insert("layer_disk", Value::Object(layers));
        out.insert(
            "verdict",
            match &self.verdict {
                None => Value::Null,
                Some(TriageVerdict::Ready) => {
                    let mut o = Object::new();
                    o.insert("verdict", "ready");
                    Value::Object(o)
                }
                Some(TriageVerdict::NeedsInformation { questions }) => {
                    let mut o = Object::new();
                    o.insert("verdict", "needs_information");
                    o.insert(
                        "questions",
                        Value::Array(questions.iter().map(|q| q.as_str().into()).collect()),
                    );
                    Value::Object(o)
                }
            },
        );
        out.insert(
            "jobs",
            Value::Array(
                self.jobs
                    .iter()
                    .map(|j| {
                        let mut o = Object::new();
                        o.insert("job", format!("{:?}", j.job).to_lowercase());
                        o.insert("transcript", reference(&j.transcript));
                        o.insert("playbook_id", j.playbook_id.as_str());
                        o.insert("playbook_version", j.playbook_version.as_str());
                        o.insert("status", j.status.as_str());
                        o.insert("charged_micro_usd", j.charged_micro_usd);
                        o.insert("cost_known", j.cost_known);
                        Value::Object(o)
                    })
                    .collect(),
            ),
        );
        Value::Object(out)
    }
}

/// What a run left to clean up: every handle it holds until the end.
#[derive(Default)]
struct Held {
    prepared: Option<PreparedId>,
    binary: Option<BinaryLayer>,
}

/// Runs `plan` on `ports` and gives the summary, stored with the reference
/// it was stored under (`None` when the store failed, which the summary's
/// cleanup list cannot say any more: the log does).
pub fn run(ports: &Ports<'_>, plan: &Plan) -> (Summary, Option<EvidenceRef>) {
    let mut summary = Summary {
        run: plan.run.as_str().to_owned(),
        ..Summary::default()
    };
    let held = RefCell::new(Held::default());
    if let Err(failure) = stages(ports, plan, &held, &mut summary) {
        let fields = [
            ("stage", failure.stage.into()),
            ("origin", failure.origin.as_str().into()),
            ("error", failure.detail.as_str().into()),
        ];
        ports.log.event(Level::Error, "run.failed", fields);
        summary.failure = Some(failure);
    }
    summary.disk_before = ports.host.disk();
    let held = held.into_inner();
    clean_up(ports, held, &mut summary);
    summary.disk_after = ports.host.disk();
    let json = summary.to_json();
    let stored = match boneli_json::to_string(&json) {
        Ok(text) => match ports.evidence.put(text.as_bytes()) {
            Ok(reference) => Some(reference),
            Err(e) => {
                let fields = [("error", e.to_string().into())];
                ports.log.event(Level::Error, "run.summary_lost", fields);
                None
            }
        },
        Err(e) => {
            let fields = [("error", e.to_string().into())];
            ports.log.event(Level::Error, "run.summary_lost", fields);
            None
        }
    };
    (summary, stored)
}

/// Releases the prepared layer and the binary's and ends the host's part:
/// each is tried whatever the one before gave, and a failure is kept. The
/// probe pod is closed inside its egress phase, before the session ends.
fn clean_up(ports: &Ports<'_>, held: Held, summary: &mut Summary) {
    let replica = ports.pods.replica();
    let mut problems = Vec::new();
    if let Some(prepared) = held.prepared
        && let Err(e) = replica.release(&prepared)
    {
        problems.push(format!("releasing the prepared layer: {e}"));
    }
    if let Some(binary) = held.binary
        && let Err(e) = ports.sandbox.release(&binary.layer)
    {
        problems.push(format!("releasing the binary's layer: {e}"));
    }
    if let Err(e) = ports.host.end() {
        problems.push(e);
    }
    for problem in &problems {
        ports.log.event(
            Level::Error,
            "run.cleanup_failed",
            [("error", problem.as_str().into())],
        );
    }
    summary.cleanup = problems;
}

fn stage(log: &Log, name: &'static str) {
    log.event(Level::Info, "run.stage", [("stage", name.into())]);
}

fn stages(
    ports: &Ports<'_>,
    plan: &Plan,
    held: &RefCell<Held>,
    summary: &mut Summary,
) -> Result<(), Failure> {
    let replica = ports.pods.replica();
    // 1. The binary's layer, once per process: the pin is checked before
    // anything else, so a wrong file never reaches a pod.
    stage(ports.log, "seal");
    let binary = ports
        .host
        .seal_binary(ports.sandbox)
        .map_err(|e| failure("seal", FaultOrigin::Host, e))?;
    held.borrow_mut().binary = Some(binary.clone());

    // 2. The base, from the replica's own repository and commit.
    stage(ports.log, "fetch");
    let checkout = ports
        .git
        .fetch_base(&plan.repo, &plan.commit)
        .map_err(|e| failure("fetch", FaultOrigin::Host, e))?;
    let base = ports
        .git
        .snapshot(&checkout)
        .map_err(|e| failure("fetch", FaultOrigin::Host, e))?;
    let base = WorkspaceBytes::new(base);

    // 3. The prepare, through an egress of the replica's own list.
    stage(ports.log, "prepare");
    let hosts = egress::prepare_allowlist(replica, &plan.replica)
        .map_err(|e| failure("prepare", FaultOrigin::Workload, e))?;
    let phase = egress::phase(
        ports.sessions,
        ports.evidence,
        ports.log,
        "prepare",
        &hosts,
        |broker| replica.prepare(&plan.replica, &base, broker.cloned()),
    )
    .map_err(|e| failure("prepare", FaultOrigin::Host, e))?;
    summary.logs.prepare = phase.log;
    summary.exemptions = phase.value.exemptions;
    let prepared = phase
        .value
        .result
        .map_err(|e| failure("prepare", e.origin(), e))?;
    held.borrow_mut().prepared = Some(prepared.clone());
    if let Some(problem) = phase.problem {
        return Err(failure("prepare", FaultOrigin::Host, problem));
    }

    // 4 to 6. The probe pod: a green baseline, then the network probe.
    stage(ports.log, "open");
    let agent_hosts = egress::agent_allowlist();
    let baseline_slot = &mut summary.baseline;
    let phase = egress::phase(
        ports.sessions,
        ports.evidence,
        ports.log,
        "probe",
        &agent_hosts,
        |broker| -> Result<Probe, Failure> {
            let broker = broker.ok_or_else(|| {
                failure("open", FaultOrigin::Host, "the probe got no egress broker")
            })?;
            let egress = Broker {
                name: BrokerName::parse(EGRESS_BROKER)
                    .map_err(|e| failure("open", FaultOrigin::Host, format!("{e:?}")))?,
                socket: broker.socket.clone(),
            };
            let pod = ports
                .pods
                .open_agent(&prepared, &base, vec![egress], Vec::new(), plan.extra)
                .map_err(|e| failure("open", e.origin(), e))?;
            let ended = probe_pod(ports, plan, &pod, baseline_slot);
            // The session ends when this returns: never under a live pod.
            let closed = replica.close(&pod);
            let value = ended?;
            closed.map_err(|e| failure("open", e.origin(), e))?;
            Ok(value)
        },
    )
    .map_err(|e| failure("open", FaultOrigin::Host, e))?;
    summary.logs.probe = phase.log.clone();
    let mut probe = phase.value?;
    if let Some(problem) = phase.problem {
        summary.probe = Some(probe);
        return Err(failure("probe", FaultOrigin::Host, problem));
    }
    probe.refusal_logged = phase
        .log
        .as_ref()
        .and_then(|r| ports.evidence.get(r).ok())
        .is_some_and(|bytes| logs_refusal(&bytes, PROBE_HOST, 443));
    let held_probe = probe.held();
    let missing = probe.exits.iter().any(|e| e == "127" || e == "126");
    summary.probe = Some(probe);
    if !held_probe {
        let origin = if missing {
            FaultOrigin::Workload
        } else {
            FaultOrigin::Host
        };
        return Err(failure(
            "probe",
            origin,
            "the probe did not hold: a network namespace apart from the runner's with \
             no interface out, both refusals, the refused record and the control are required",
        ));
    }

    // 7. The triage job, in a pod of its own.
    stage(ports.log, "job");
    let image_env = ports
        .host
        .image_env()
        .map_err(|e| failure("job", FaultOrigin::Host, e))?;
    let job_pods: Rc<ReplicaJobPods> = Rc::new(ReplicaJobPods::new(
        Rc::clone(&ports.pods),
        prepared.clone(),
        plan.first.clone(),
        image_env,
        plan.extra,
        Rc::clone(&ports.ids),
    ));
    let request = TriageRequest {
        ticket: plan.ticket.clone(),
        base: plan.commit.clone(),
        previous: None,
    };
    let phase = egress::phase(
        ports.sessions,
        ports.evidence,
        ports.log,
        "triage",
        &agent_hosts,
        |broker| {
            let ran = match broker {
                None => AgentRun {
                    result: Err(String::from("the job got no egress broker")),
                    records: Vec::new(),
                },
                Some(broker) => ports.agents.triage(AgentJob {
                    pods: Rc::clone(&job_pods) as Rc<dyn JobPods>,
                    binary: &binary,
                    egress_socket: &broker.socket,
                    request: &request,
                }),
            };
            // The session ends when this returns: never under a live pod.
            let left = job_pods.close_left();
            (ran, left)
        },
    )
    .map_err(|e| failure("job", FaultOrigin::Host, e))?;
    summary.logs.triage = phase.log;
    let (ran, left) = phase.value;
    summary.jobs = ran.records;
    // A pod whose open failed is the cause of whatever the job then gave.
    if let Some((origin, detail)) = job_pods.open_failure() {
        return Err(failure("job", origin, format!("a job pod: {detail}")));
    }
    if left.pods != 0 {
        let mut detail = format!("the adapter left {} job pod(s) open", left.pods);
        for problem in &left.problems {
            detail.push_str(&format!("; closing one: {problem}"));
        }
        return Err(failure("job", FaultOrigin::Host, detail));
    }
    let report = ran.result.map_err(|detail| Failure {
        stage: "job",
        origin: Origin::Agent,
        detail,
    })?;
    summary.verdict = Some(report.verdict);
    if let Some(problem) = phase.problem {
        return Err(failure("job", FaultOrigin::Host, problem));
    }
    Ok(())
}

/// The baseline, kept in `slot` whatever it was, and the probe in the open
/// pod `pod`.
fn probe_pod(
    ports: &Ports<'_>,
    plan: &Plan,
    pod: &ReplicaPodId,
    slot: &mut Option<Baseline>,
) -> Result<Probe, Failure> {
    let replica = ports.pods.replica();
    stage(ports.log, "baseline");
    let report = replica
        .test(pod, &plan.run, &Selection::Baseline)
        .map_err(|e| failure("baseline", e.origin(), e))?;
    let baseline = Baseline {
        green: report.green,
        passed: report.count(CaseOutcome::Passed),
        failed: report.count(CaseOutcome::Failed),
        errored: report.count(CaseOutcome::Errored),
        skipped: report.count(CaseOutcome::Skipped),
    };
    let fields = [
        ("green", baseline.green.into()),
        ("passed", baseline.passed.into()),
        ("failed", baseline.failed.into()),
        ("errored", baseline.errored.into()),
        ("skipped", baseline.skipped.into()),
    ];
    ports.log.event(Level::Info, "run.baseline", fields);
    *slot = Some(baseline);
    if !baseline.green {
        return Err(failure(
            "baseline",
            FaultOrigin::Workload,
            format!(
                "the baseline is not green: {} passed, {} failed, {} errored",
                baseline.passed, baseline.failed, baseline.errored
            ),
        ));
    }
    stage(ports.log, "probe");
    let sandbox = replica
        .sandbox(pod)
        .map_err(|e| failure("probe", e.origin(), e))?;
    let proxy = format!("http://127.0.0.1:{}", plan.probe.proxy_port);
    let mut probe = Probe::default();
    let runner_namespace = ports.host.net_namespace();
    let mut exec = |program: &str, args: &[String]| -> Result<ExecResult, Failure> {
        let mut argv = vec![
            String::from("--forward"),
            format!("{EGRESS_BROKER}={}", plan.probe.proxy_port),
            String::from("--"),
            program.to_owned(),
        ];
        argv.extend(args.iter().cloned());
        let command = Command {
            container: plan.first.clone(),
            program: plan.probe.shim_path.clone(),
            args: argv,
            environment: vec![(String::from("PATH"), String::from("/usr/bin:/bin"))],
        };
        let out = ports
            .sandbox
            .exec(&sandbox, &command, &PROBE_LIMITS)
            .map_err(|e| failure("probe", e.origin(), e))?;
        probe.exits.push(exit_text(out.status));
        Ok(out)
    };
    // The proof: the pod's own network namespace, holding loopback alone.
    let seen = exec(SHELL, &[String::from("-c"), String::from(PROBE_SCRIPT)])?;
    let structure = (seen.status == ExitStatus::Code(0))
        .then(|| namespace_report(&seen.stdout))
        .flatten();
    let mut curl = |args: Vec<String>| -> Result<ExecResult, Failure> {
        let mut all = curl_common_args();
        all.extend(args);
        exec(CURL, &all)
    };
    let owned = |args: &[&str]| -> Vec<String> { args.iter().map(|a| (*a).to_owned()).collect() };
    let url = format!("https://{PROBE_HOST}/");
    let mut direct = Vec::new();
    for address in PROBE_ADDRESSES {
        direct.push(curl(direct_probe_args(address))?.status);
    }
    let proxied = curl(owned(&["--proxy", &proxy, "--output", "/dev/null", &url]))?;
    let control_url = format!("https://{CONTROL_HOST}/");
    let control = curl(owned(&[
        "--proxy",
        &proxy,
        "--output",
        "/dev/null",
        "--write-out",
        "%{http_connect}",
        &control_url,
    ]))?;
    if let Some((namespace, interfaces)) = structure {
        probe.namespace_apart = runner_namespace
            .as_deref()
            .ok()
            .and_then(namespace_inode)
            .is_some_and(|runner| namespace_inode(&namespace) != Some(runner));
        probe.no_interface_out = no_interface_out(&interfaces);
        probe.interfaces = interfaces;
    }
    if let Err(e) = &runner_namespace {
        let fields = [("error", e.as_str().into())];
        ports.log.event(Level::Error, "run.probe_namespace", fields);
    }
    probe.direct_refused = direct.iter().all(|status| direct_held(*status));
    probe.proxied_refused = proxied_refused(proxied.status);
    probe.control_connected = String::from_utf8_lossy(&control.stdout).trim() == "200";
    let fields = [
        ("namespace_apart", probe.namespace_apart.into()),
        ("no_interface_out", probe.no_interface_out.into()),
        (
            "interfaces",
            Value::Array(probe.interfaces.iter().map(|i| i.as_str().into()).collect()),
        ),
        ("direct_refused", probe.direct_refused.into()),
        ("proxied_refused", probe.proxied_refused.into()),
        ("control_connected", probe.control_connected.into()),
        (
            "exits",
            Value::Array(probe.exits.iter().map(|e| e.as_str().into()).collect()),
        ),
    ];
    ports.log.event(Level::Info, "run.probe", fields);
    Ok(probe)
}

fn exit_text(status: ExitStatus) -> String {
    match status {
        ExitStatus::Code(code) => code.to_string(),
        other => format!("{other:?}"),
    }
}

/// The inode of a network namespace as `/proc/<pid>/ns/net` names it,
/// `net:[<inode>]`; anything else is `None`.
pub fn namespace_inode(link: &str) -> Option<u64> {
    let digits = link.strip_prefix("net:[")?.strip_suffix(']')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// What [`PROBE_SCRIPT`] printed: the namespace link, then
/// `/proc/net/dev`, two header lines and one line per interface,
/// `<name>: <counters>`. `None` for anything else, so an output that does
/// not read as the kernel's fails the probe.
pub fn namespace_report(stdout: &[u8]) -> Option<(String, Vec<String>)> {
    let text = std::str::from_utf8(stdout).ok()?;
    let mut lines = text.lines();
    let namespace = lines.next()?.to_owned();
    namespace_inode(&namespace)?;
    let first = lines.next()?;
    let second = lines.next()?;
    if !first.starts_with("Inter-|") || !second.trim_start().starts_with("face |") {
        return None;
    }
    let mut interfaces = Vec::new();
    for line in lines {
        let (name, counters) = line.split_once(':')?;
        let name = name.trim();
        if name.is_empty() || counters.split_whitespace().count() != 16 {
            return None;
        }
        interfaces.push(name.to_owned());
    }
    Some((namespace, interfaces))
}

/// Whether the direct probe's exit `status` shows a pod without a route
/// out: curl could not connect, and nothing else.
pub fn direct_held(status: ExitStatus) -> bool {
    status == ExitStatus::Code(DIRECT_HELD_CODE)
}

/// Whether the proxied probe's exit `status` is the egress's refusal of
/// the `CONNECT`.
pub fn proxied_refused(status: ExitStatus) -> bool {
    status == ExitStatus::Code(PROXIED_REFUSED_CODE)
}

/// Whether the egress log `bytes` holds a `refused` record of `host` and
/// `port` (ADR-006, D8: `refused t=<u64> id=<u64> host=<host> port=<port>`).
pub fn logs_refusal(bytes: &[u8], host: &str, port: u16) -> bool {
    let want_host = format!("host={host}");
    let want_port = format!("port={port}");
    bytes.split(|b| *b == b'\n').any(|line| {
        let Ok(line) = std::str::from_utf8(line) else {
            return false;
        };
        let fields: Vec<&str> = line.split(' ').collect();
        fields.len() == 5
            && fields[0] == "refused"
            && fields[1].starts_with("t=")
            && fields[2].starts_with("id=")
            && fields[3] == want_host
            && fields[4] == want_port
    })
}

/// The log line of a summary's stored reference, and the line on
/// standard output.
pub fn report(log: &Log, summary: &Summary, stored: Option<&EvidenceRef>) -> String {
    let reference = stored.map_or(Value::Null, |r| r.as_str().into());
    let fields = [
        ("run", summary.run.as_str().into()),
        ("held", summary.held().into()),
        ("summary", reference),
    ];
    log.event(Level::Info, "run.summary", fields);
    let mut line = format!(
        "{}: run {} summary {}",
        if summary.held() { "ok" } else { "failed" },
        summary.run,
        stored.map_or("not stored", EvidenceRef::as_str)
    );
    let logs = [
        ("prepare", &summary.logs.prepare),
        ("probe", &summary.logs.probe),
        ("triage", &summary.logs.triage),
    ];
    for (name, reference) in logs {
        if let Some(r) = reference {
            line.push_str(&format!(" egress.{name} {}", r.as_str()));
        }
    }
    for job in &summary.jobs {
        if let Some(r) = &job.transcript {
            line.push_str(&format!(" transcript {}", r.as_str()));
        }
    }
    line
}

#[cfg(test)]
mod tests;
