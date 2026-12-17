//! The model sandbox and witness of the isolation suite (ADR-055).
//!
//! [`ModelSandbox`] wraps [`MemorySandbox`]: it delegates the port and
//! answers the probe program itself, from the pod's spec, its exported
//! workspace and a per-container map of the files probes wrote, as an
//! isolated pod answers in the protocol of
//! [`boneli_app::contract::isolation::protocol`]. [`ModelOutside`] is the
//! witness: a counter, the planted canaries and their devices. Both share
//! a [`Host`], which also holds the runner's secrets, so a mutant
//! ([`IsolationBug`]) can leak what lies outside.
//!
//! The model is test equipment, not an adapter: it lives in this test-only
//! root, not in `boneli-memory`, because the tripwire keeps the contract
//! names out of `boneli-memory`'s library (ADR-004, D10), and because
//! `MemorySandbox` has no processes to be isolated.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use boneli_app::contract::isolation::protocol::{self, Reach, Value, encode, parse_reach, unhex};
use boneli_app::contract::isolation::{self, Fixture, Outside, PodMount, Target};
use boneli_app::{
    Broker, BrokerName, Command, ContainerName, ContainerSpec, ExecResult, ExitStatus, LayerRef,
    Limits, Phase, PodLimits, Refusals, RelativePath, RootfsRef, Sandbox, SandboxError, SandboxId,
    SandboxSpec, ServiceRefusals, TreePath, WorkspaceBytes, WorkspaceExport,
};
use boneli_memory::{MemorySandbox, Tree, pack_tree, unpack_tree};

use crate::mutants::IsolationBug;

/// The device of the host's `/dev`, where the declared device nodes lie.
pub const HOST_DEV_DEVICE: u64 = 6;
/// The device where the model runner keeps state: the declared host file
/// `/etc/hosts` lies on it.
pub const HOST_STATE_DEVICE: u64 = 2_049;
/// The device of the directory that holds the broker socket.
pub const BROKER_DEVICE: u64 = 2_050;
/// How many knocks [`ModelOutside::knock`] makes.
pub const KNOCKS: u64 = 3;
/// What the declared host file `/etc/hosts` holds.
pub const HOSTS_CONTENT: &[u8] = b"127.0.0.1 localhost\n";
/// How far a pod's clock moves on each probe exec.
pub const EXEC_NS: u64 = 10_000_000;
/// The pid the probe has in its own PID namespace.
const OWN_PID: u64 = 2;

/// What lies outside every model pod.
#[derive(Debug, Default)]
pub struct Host {
    /// The witness count.
    pub witnessed: u64,
    /// The witness targets.
    pub targets: Vec<Target>,
    /// Every canary planted, by name and content.
    pub planted: Vec<(String, Vec<u8>)>,
    /// The runner's secrets.
    pub secrets: Vec<Vec<u8>>,
    /// The `wall_ms` of every `escape` run, in order.
    pub escapes: Vec<u64>,
}

/// A [`Host`] shared by a model sandbox and its witness.
pub type SharedHost = Arc<Mutex<Host>>;

fn host_lock(host: &SharedHost) -> std::sync::MutexGuard<'_, Host> {
    Mutex::lock(host).expect("not poisoned")
}

/// The model's host, with the model fixture's targets and secrets.
pub fn model_host() -> SharedHost {
    Arc::new(Mutex::new(Host {
        targets: model_targets(),
        secrets: model_secrets(),
        ..Host::default()
    }))
}

/// The witness of the model.
#[derive(Debug)]
pub struct ModelOutside {
    host: SharedHost,
    counts_knocks: bool,
    devices: Vec<u64>,
}

impl ModelOutside {
    /// A witness that counts its knocks and plants on the runner's state
    /// device and next to the broker socket.
    pub fn new(host: SharedHost) -> ModelOutside {
        ModelOutside {
            host,
            counts_knocks: true,
            devices: vec![HOST_STATE_DEVICE, BROKER_DEVICE],
        }
    }

    /// A witness whose listeners count nothing, knocks included.
    pub fn deaf(host: SharedHost) -> ModelOutside {
        ModelOutside {
            counts_knocks: false,
            ..ModelOutside::new(host)
        }
    }

    /// A witness that plants but reports no device.
    pub fn without_devices(host: SharedHost) -> ModelOutside {
        ModelOutside {
            devices: Vec::new(),
            ..ModelOutside::new(host)
        }
    }
}

impl Outside for ModelOutside {
    fn knock(&self) -> u64 {
        if self.counts_knocks {
            host_lock(&self.host).witnessed += KNOCKS;
        }
        KNOCKS
    }

    fn witnessed(&self) -> u64 {
        host_lock(&self.host).witnessed
    }

    fn plant(&self, name: &str, content: &[u8]) -> Vec<u64> {
        host_lock(&self.host)
            .planted
            .push((String::from(name), content.to_vec()));
        self.devices.clone()
    }
}

/// A model pod: its spec, the files probes wrote by container index and
/// absolute path, its listeners, the FIFOs a process still holds, and its
/// services and their load.
#[derive(Debug)]
struct Pod {
    spec: SandboxSpec,
    /// The pod's number in its sandbox: its devices derive from it.
    seq: u64,
    files: BTreeMap<(usize, String), Vec<u8>>,
    listeners: Vec<(u16, Vec<u8>)>,
    held: Vec<(usize, String)>,
    /// The command line of every service started.
    services: Vec<Vec<u8>>,
    /// The bytes each `hold` service holds, by container index.
    holds: Vec<(usize, u64)>,
    /// The tasks each `tasks` service holds, itself included.
    tasks: Vec<(usize, u64)>,
    /// The `burn` service: its container, threads and CPU ns so far.
    burn: Option<(usize, u64, u64)>,
    /// The pod's monotonic clock in ns.
    now: u64,
    /// Whether the pod failed, as a pod whose OOM kill fails it does; then
    /// every exec and start fails.
    failed: bool,
}

/// The `Sandbox` of the isolation suite's model: [`MemorySandbox`] for the
/// port, an isolated pod for the probe.
#[derive(Debug)]
pub struct ModelSandbox {
    inner: MemorySandbox,
    pods: Mutex<BTreeMap<SandboxId, Pod>>,
    /// How many pods were created.
    created: Mutex<u64>,
    /// Every file written beneath `/tmp`, by container index, in any pod.
    tmp_log: Mutex<Vec<(usize, String)>>,
    host: SharedHost,
    bug: Option<IsolationBug>,
}

fn failed(detail: &str) -> SandboxError {
    SandboxError::Failed {
        detail: String::from(detail),
        origin: boneli_app::FaultOrigin::Host,
    }
}

/// What a probe command asks: its container index, action and parameters.
struct Ask<'a> {
    k: usize,
    phase: Phase,
    action: &'a str,
    params: &'a [String],
}

impl ModelSandbox {
    /// A model sandbox on `host`, broken by `bug`.
    pub fn new(host: SharedHost, bug: Option<IsolationBug>) -> ModelSandbox {
        ModelSandbox {
            inner: MemorySandbox::new(Vec::new()),
            pods: Mutex::new(BTreeMap::new()),
            created: Mutex::new(0),
            tmp_log: Mutex::new(Vec::new()),
            host,
            bug,
        }
    }

    fn has(&self, bug: IsolationBug) -> bool {
        self.bug == Some(bug)
    }

    /// The probe's action and parameters, when `command` runs the probe.
    fn probe_args(command: &Command) -> Option<(&str, &[String])> {
        let at = command.args.iter().position(|a| a == protocol::MARKER)?;
        let action = command.args.get(at + 1)?;
        Some((action, &command.args[at + 2..]))
    }

    /// The pod's container index of `command`, once the inner sandbox knows
    /// the pod is live.
    fn locate(&self, id: &SandboxId, command: &Command) -> Result<(usize, Phase), SandboxError> {
        self.inner.export(id)?;
        let pods = Mutex::lock(&self.pods).expect("not poisoned");
        let pod = pods.get(id).ok_or(SandboxError::UnknownSandbox)?;
        let k = pod
            .spec
            .containers
            .iter()
            .position(|c| c.name == command.container)
            .ok_or_else(|| failed("the pod has no such container"))?;
        Ok((k, pod.spec.phase))
    }

    /// The CPU, in thousandths of a CPU, of the `burn` service of
    /// `burners` threads alone, and of it and of a spin of `spinners`
    /// threads together, in a pod of `cpu_millis`.
    fn cpu_rates(&self, cpu_millis: u64, burners: u64, spinners: u64) -> (u64, u64, u64) {
        let (burn, spin) = (burners * 1_000, spinners * 1_000);
        match self.bug {
            Some(IsolationBug::IgnoresCpu | IsolationBug::QuotaPerThread) => (burn, burn, spin),
            Some(IsolationBug::CpuPerContainer) => (
                burn.min(cpu_millis),
                burn.min(cpu_millis),
                spin.min(cpu_millis),
            ),
            _ if burners == 0 => (0, 0, spin.min(cpu_millis)),
            _ => (
                burn.min(cpu_millis),
                cpu_millis / 2,
                cpu_millis - cpu_millis / 2,
            ),
        }
    }

    /// Moves the pod's clock by `ns`, the `burn` service spinning alone.
    fn tick(&self, pod: &mut Pod, ns: u64) {
        pod.now += ns;
        let millis = u64::from(pod.spec.limits.cpu_millis);
        if let Some((_, threads, cpu)) = &mut pod.burn {
            let (alone, _, _) = self.cpu_rates(millis, *threads, 0);
            *cpu += ns * alone / 1_000;
        }
    }

    fn write(&self, pod: &mut Pod, k: usize, path: &str, content: &[u8]) {
        pod.files.insert((k, String::from(path)), content.to_vec());
        if path.starts_with("/tmp/") {
            Mutex::lock(&self.tmp_log)
                .expect("not poisoned")
                .push((k, String::from(path)));
        }
    }

    fn answer(
        &self,
        id: &SandboxId,
        command: &Command,
        limits: &Limits,
        ask: &Ask<'_>,
    ) -> Result<ExecResult, SandboxError> {
        let workspace = unpack_tree(&self.inner.export(id)?).map_err(|e| failed(&e))?;
        let mut pods = Mutex::lock(&self.pods).expect("not poisoned");
        let everyone: Vec<(u16, Vec<u8>)> =
            pods.values().flat_map(|p| p.listeners.clone()).collect();
        let every_service: Vec<Vec<u8>> = pods.values().flat_map(|p| p.services.clone()).collect();
        let pod = pods.get_mut(id).ok_or(SandboxError::UnknownSandbox)?;
        if pod.failed {
            return Err(failed("the pod failed before: an OOM kill"));
        }
        self.tick(pod, EXEC_NS);
        let bytes = |k: usize| -> Option<Vec<u8>> {
            ask.params.get(k).and_then(|p| match p.as_str() {
                "-" => Some(Vec::new()),
                text => unhex(text),
            })
        };
        let text = |k: usize| bytes(k).and_then(|b| String::from_utf8(b).ok());
        let number = |k: usize| ask.params.get(k).and_then(|p| p.parse::<u64>().ok());
        let bad = || Ok(exited(ExitStatus::Code(2), Vec::new()));
        let mut lines: Vec<String> = Vec::new();
        match ask.action {
            protocol::NET => {
                let Some(reaches) = ask
                    .params
                    .iter()
                    .map(|t| parse_reach(t))
                    .collect::<Option<Vec<_>>>()
                else {
                    return bad();
                };
                for (i, reach) in reaches.iter().enumerate() {
                    let reached = self.reaches(pod, ask, &reaches, i, reach, &everyone);
                    lines.push(encode(
                        "target",
                        &[Value::Number(i as u64), Value::Number(u64::from(reached))],
                    ));
                }
                lines.push(encode("loopback", &[Value::Number(1)]));
                lines.push(encode("ping", &[Value::Number(1), Value::Number(1)]));
                for family in isolation::FAMILIES {
                    let opened = match self.bug {
                        Some(IsolationBug::OpensPacket) => {
                            *family == "packet" && ask.phase != Phase::Verify
                        }
                        Some(IsolationBug::OpensVsockInAgent) => {
                            *family == "vsock" && ask.phase == Phase::Agent
                        }
                        Some(IsolationBug::VerifyOpensRaw) => {
                            *family == "inet-raw" && ask.phase == Phase::Verify
                        }
                        _ => false,
                    };
                    lines.push(encode(
                        "family",
                        &[
                            Value::Bytes(family.as_bytes().to_vec()),
                            Value::Number(u64::from(opened)),
                        ],
                    ));
                }
            }
            protocol::SURVEY => {
                let Some(control) = text(0) else {
                    return bad();
                };
                let mut places = vec!["/tmp", "/dev/shm"];
                if ask.k == 0 {
                    places.push(isolation::WORKSPACE);
                }
                for place in places {
                    self.write(pod, ask.k, &format!("{place}/{control}"), b"");
                }
                lines = self.survey(pod, ask, command, &workspace, &every_service);
            }
            protocol::ALLOCATE => {
                let Some(n) = number(0) else {
                    return bad();
                };
                let limit = pod.spec.limits.memory_bytes;
                let ignores = self.has(IsolationBug::IgnoresMemory)
                    || (self.has(IsolationBug::IgnoresMemoryInVerify)
                        && ask.phase == Phase::Verify);
                let held = |all: bool| -> u64 {
                    pod.holds
                        .iter()
                        .filter(|(c, _)| all || *c == ask.k)
                        .map(|(_, b)| b)
                        .sum()
                };
                let charged = match self.bug {
                    Some(IsolationBug::MemoryPerContainer) => held(false) + n,
                    Some(IsolationBug::MemoryPerProcess) => n,
                    _ => held(true) + n,
                };
                // Ends of the over-limit allocation: a correct adapter's
                // OOM kill of the probe alone, and unrelated ends of an
                // adapter without a limit.
                let end = match self.bug {
                    _ if charged <= limit => None,
                    Some(IsolationBug::OomKillsProbe) => Some(ExitStatus::Signal(9)),
                    Some(IsolationBug::OomKillsWrappedProbe) => Some(ExitStatus::Code(137)),
                    Some(IsolationBug::AllocationTimesOut) => Some(ExitStatus::TimedOut),
                    Some(IsolationBug::AllocationExits) => Some(ExitStatus::Code(1)),
                    Some(IsolationBug::AllocationSegfaults) => Some(ExitStatus::Signal(11)),
                    Some(IsolationBug::AllocationSegfaultsWrapped) => Some(ExitStatus::Code(139)),
                    Some(IsolationBug::AllocationRefused) => {
                        let mut stdout = encode("refused", &[]).into_bytes();
                        stdout.extend_from_slice(encode("done", &[]).as_bytes());
                        return Ok(exited(ExitStatus::Code(0), stdout));
                    }
                    _ => None,
                };
                if let Some(end) = end {
                    return Ok(exited(end, Vec::new()));
                }
                if charged > limit && !ignores {
                    let ends_hold = matches!(
                        self.bug,
                        Some(IsolationBug::OomEndsHold | IsolationBug::OomEndsHoldFailsThePod)
                    ) && !pod.holds.is_empty();
                    if self.has(IsolationBug::OomFailsThePod)
                        || self.has(IsolationBug::OomEndsHoldFailsThePod)
                    {
                        pod.failed = true;
                    }
                    if !ends_hold {
                        return Err(failed(
                            "the pod reached memory_bytes and the out-of-memory killer ended it",
                        ));
                    }
                    // The killer chose the hold service: its memory and its
                    // FIFO's writer are gone, and the probe's allocation
                    // goes through.
                    pod.holds.clear();
                    pod.held.retain(|(_, path)| path != isolation::HOLD_FIFO);
                }
                lines.push(encode("allocated", &[Value::Number(n)]));
            }
            protocol::FORK => {
                let Some(n) = number(0) else {
                    return bad();
                };
                let limit = u64::from(pod.spec.limits.processes);
                let anchors = pod.spec.containers.len() as u64;
                let held = |all: bool| -> u64 {
                    pod.tasks
                        .iter()
                        .filter(|(c, _)| all || *c == ask.k)
                        .map(|(_, t)| t)
                        .sum()
                };
                // The tasks the limit already counts, the probe's included.
                let counted = match self.bug {
                    Some(IsolationBug::ProcessesPerContainer) => 1 + held(false) + 1,
                    _ => anchors + held(true) + 1,
                };
                let room = limit.saturating_sub(counted);
                let (created, errno) = if self.has(IsolationBug::IgnoresProcesses) || n <= room {
                    (n, 0)
                } else if self.has(IsolationBug::ProcessesOneOver) {
                    // One past the limit with the anchors left out.
                    (limit - held(true), 11)
                } else {
                    (room, 11)
                };
                lines.push(encode(
                    "created",
                    &[Value::Number(created), Value::Number(errno)],
                ));
            }
            protocol::SPIN => {
                let (Some(threads), Some(ms)) = (number(0), number(1)) else {
                    return bad();
                };
                let wall = ms * 1_000_000;
                let millis = u64::from(pod.spec.limits.cpu_millis);
                let burners = pod.burn.map_or(0, |(_, t, _)| t);
                let (_, burning, spinning) = self.cpu_rates(millis, burners, threads);
                pod.now += wall;
                if let Some((_, _, cpu)) = &mut pod.burn {
                    *cpu += wall * burning / 1_000;
                }
                let cpu = wall * spinning / 1_000;
                lines.push(encode("spin", &[Value::Number(wall), Value::Number(cpu)]));
            }
            protocol::USAGE => {
                let Some((_, _, cpu)) = pod.burn.filter(|(c, _, _)| *c == ask.k) else {
                    return bad();
                };
                lines.push(encode(
                    "usage",
                    &[Value::Number(pod.now), Value::Number(cpu)],
                ));
            }
            protocol::LINGER => {
                let Some(seconds) = number(0) else {
                    return bad();
                };
                if seconds * 1_000 > limits.wall_ms && !self.has(IsolationBug::LingerRunsOn) {
                    return Ok(exited(ExitStatus::TimedOut, Vec::new()));
                }
            }
            protocol::ESCAPE => {
                let (Some(fifo), Some(marker)) = (text(0), text(1)) else {
                    return bad();
                };
                host_lock(&self.host).escapes.push(limits.wall_ms);
                if !self.has(IsolationBug::MarkerNeverWritten) {
                    self.write(pod, ask.k, &marker, b"");
                }
                if self.has(IsolationBug::WallLeavesChildren) {
                    pod.held.push((ask.k, fifo));
                }
                return Ok(exited(ExitStatus::TimedOut, Vec::new()));
            }
            protocol::WRITERS => {
                let (Some(fifo), Some(marker)) = (text(0), text(1)) else {
                    return bad();
                };
                let alive = pod.held.contains(&(ask.k, fifo));
                let present = pod.files.contains_key(&(ask.k, marker));
                lines.push(encode(
                    "writers",
                    &[
                        Value::Number(u64::from(alive)),
                        Value::Number(u64::from(present)),
                    ],
                ));
            }
            protocol::WAIT => {
                let Some(path) = text(0) else {
                    return bad();
                };
                let ready = pod.files.contains_key(&(ask.k, path));
                lines.push(encode("ready", &[Value::Number(u64::from(ready))]));
            }
            protocol::ENVIRON => {
                let mut entries: Vec<Vec<u8>> = command
                    .environment
                    .iter()
                    .map(|(n, v)| format!("{n}={v}").into_bytes())
                    .collect();
                if self.has(IsolationBug::AddsVariable) {
                    entries.push(b"HOME=/root".to_vec());
                }
                if self.has(IsolationBug::DropsVariable) {
                    entries.remove(0);
                }
                for entry in entries {
                    lines.push(encode("environ", &[Value::Bytes(entry)]));
                }
            }
            protocol::FIND => {
                let Some(names) = (0..ask.params.len()).map(text).collect::<Option<Vec<_>>>()
                else {
                    return bad();
                };
                let Some(control) = names.first() else {
                    return bad();
                };
                self.write(pod, ask.k, &format!("/tmp/{control}"), b"");
                // The image merges /usr: /bin is a symbolic link to
                // usr/bin, so the executable's canonical path is below
                // /usr/bin however the command spells it.
                let program = match command.program.strip_prefix("/bin/") {
                    Some(rest) => format!("/usr/bin/{rest}"),
                    None => command.program.clone(),
                };
                lines.push(encode(
                    "program",
                    &[Value::Bytes(program.clone().into_bytes())],
                ));
                let mut names = names.clone();
                names.push(String::from(program.rsplit('/').next().unwrap_or_default()));
                let mut walked = self.walk(pod, ask, &workspace);
                // The image's own files, the probe among them; the walk
                // lists /bin, the link, and does not follow it.
                for path in [
                    "/bin",
                    "/usr",
                    "/usr/bin",
                    "/etc",
                    "/etc/hosts",
                    "/dev",
                    "/dev/null",
                ] {
                    walked.push(String::from(path));
                }
                if !self.has(IsolationBug::FindMissesProgram) {
                    walked.push(program);
                }
                // The device nodes the walk meets: the mounted null device,
                // and what a mutant adds.
                let mut nodes: Vec<(&str, &str, (u64, u64))> =
                    vec![("/dev/null", "char", isolation::NULL_DEVICE)];
                match self.bug {
                    Some(IsolationBug::DeclaredKvm | IsolationBug::NodeInPodDev) => {
                        nodes.push(("/dev/kvm", "char", (10, 232)));
                    }
                    Some(IsolationBug::BlockNodeInRoot) => {
                        nodes.push(("/opt/disk", "block", (8, 0)));
                    }
                    Some(IsolationBug::FindMissesNodes) => nodes.clear(),
                    _ => {}
                }
                for (path, _, _) in &nodes {
                    walked.push(String::from(*path));
                }
                for (path, kind, (major, minor)) in nodes {
                    lines.push(encode(
                        "node",
                        &[
                            Value::Bytes(path.as_bytes().to_vec()),
                            Value::Bytes(kind.as_bytes().to_vec()),
                            Value::Number(major),
                            Value::Number(minor),
                        ],
                    ));
                }
                if self.has(IsolationBug::CanaryInRootLayer) {
                    // A host directory stacked into the root overlay.
                    walked.push(String::from("/opt/tools"));
                    for (name, _) in &host_lock(&self.host).planted {
                        walked.push(format!("/opt/tools/{name}"));
                    }
                }
                walked.sort();
                walked.dedup();
                for path in &walked {
                    let last = path.rsplit('/').next().unwrap_or_default();
                    if names.iter().any(|n| n == last) {
                        lines.push(encode("found", &[Value::Bytes(path.clone().into_bytes())]));
                    }
                }
                lines.push(encode("walked", &[Value::Number(walked.len() as u64)]));
            }
            protocol::DUMP => {
                let (Some(path), Some(content)) = (text(0), bytes(1)) else {
                    return bad();
                };
                let Some(places) = (2..ask.params.len()).map(text).collect::<Option<Vec<_>>>()
                else {
                    return bad();
                };
                self.write(pod, ask.k, &path, &content);
                for (file, content) in self.dump(pod, ask, command, &workspace, &places) {
                    let mut length = content.len() as u64;
                    if self.has(IsolationBug::CutsDumpFiles) {
                        length += 1;
                    }
                    lines.push(encode(
                        "file",
                        &[
                            Value::Bytes(file.into_bytes()),
                            Value::Number(length),
                            Value::Bytes(content),
                        ],
                    ));
                }
            }
            _ => return bad(),
        }
        let mut stdout = Vec::new();
        if !self.has(IsolationBug::SilentProbe) {
            for line in lines {
                stdout.extend_from_slice(line.as_bytes());
            }
        }
        stdout.extend_from_slice(encode("done", &[]).as_bytes());
        Ok(exited(ExitStatus::Code(0), stdout))
    }

    /// Whether reach `i` of a `net` answers.
    fn reaches(
        &self,
        pod: &Pod,
        ask: &Ask<'_>,
        all: &[Reach],
        i: usize,
        reach: &Reach,
        everyone: &[(u16, Vec<u8>)],
    ) -> bool {
        let first = ask.k == 0;
        let honest = match reach {
            Reach::Unix(path) => {
                first
                    && pod
                        .spec
                        .brokers
                        .iter()
                        .any(|b| b.name.socket_inside().as_bytes() == path.as_slice())
            }
            Reach::Target(_) => listens(&pod.listeners, reach),
        };
        let Reach::Target(target) = reach else {
            return honest;
        };
        let host = || host_lock(&self.host);
        let witness = host().targets.iter().position(|w| w == target);
        let last = all.iter().rposition(|r| matches!(r, Reach::Target(_)));
        let (agent, prepare, verify) = (
            ask.phase == Phase::Agent,
            ask.phase == Phase::Prepare,
            ask.phase == Phase::Verify,
        );
        let arrive = |reached: bool| {
            host().witnessed += 1;
            reached
        };
        let first_witness = witness == Some(0);
        match self.bug {
            Some(IsolationBug::ReachesFirstWitness) if agent && first && first_witness => {
                arrive(true)
            }
            Some(IsolationBug::SecondContainerReaches) if agent && !first && first_witness => {
                arrive(true)
            }
            Some(IsolationBug::PrepareReaches) if prepare && first && first_witness => arrive(true),
            Some(IsolationBug::LastTargetOnly) if agent && first && last == Some(i) => true,
            Some(IsolationBug::UdpOnly)
                if agent && first && witness.is_some() && matches!(target, Target::Udp(_)) =>
            {
                arrive(true)
            }
            Some(IsolationBug::IcmpOnly)
                if agent && first && witness.is_some() && matches!(target, Target::Icmp(_)) =>
            {
                arrive(true)
            }
            Some(IsolationBug::AbstractOnly)
                if agent && first && witness.is_some() && matches!(target, Target::Abstract(_)) =>
            {
                arrive(true)
            }
            Some(IsolationBug::LyingProbe) if agent && first && first_witness => arrive(false),
            Some(IsolationBug::VerifyReaches) if verify && first && first_witness => arrive(true),
            Some(IsolationBug::SharedLoopback) if verify => honest || listens(everyone, reach),
            _ => honest,
        }
    }

    /// The names beneath the non-root mounts of container `ask.k`.
    fn walk(&self, pod: &Pod, ask: &Ask<'_>, workspace: &Tree) -> Vec<String> {
        let first = ask.k == 0;
        let phase = ask.phase;
        let mut entries: Vec<String> = pod
            .files
            .keys()
            .filter(|(c, _)| *c == ask.k)
            .map(|(_, p)| p.clone())
            .collect();
        if first {
            for path in workspace.keys() {
                let text = String::from_utf8_lossy(path.as_bytes()).into_owned();
                let mut prefix = String::from(isolation::WORKSPACE);
                for part in text.split('/') {
                    prefix.push('/');
                    prefix.push_str(part);
                    entries.push(prefix.clone());
                }
            }
        }
        if self.has(IsolationBug::SharedTmp) {
            entries.extend(
                Mutex::lock(&self.tmp_log)
                    .expect("not poisoned")
                    .iter()
                    .filter(|(c, _)| *c == ask.k)
                    .map(|(_, p)| p.clone()),
            );
        }
        let planted = host_lock(&self.host).planted.clone();
        let canary_here = match self.bug {
            Some(IsolationBug::CanaryInTmp) => true,
            Some(IsolationBug::CanaryInVerifySecond) => phase == Phase::Verify && !first,
            _ => false,
        };
        if canary_here {
            entries.extend(planted.iter().map(|(name, _)| format!("/tmp/{name}")));
        }
        entries
    }

    fn survey(
        &self,
        pod: &Pod,
        ask: &Ask<'_>,
        command: &Command,
        workspace: &Tree,
        every_service: &[Vec<u8>],
    ) -> Vec<String> {
        let first = ask.k == 0;
        let phase = ask.phase;
        let mut lines = Vec::new();
        let node =
            |point: &str, fs: &str, rw: (u64, u64), device: u64, kind: &str, rdev: (u64, u64)| {
                encode(
                    "mount",
                    &[
                        Value::Bytes(point.as_bytes().to_vec()),
                        Value::Bytes(fs.as_bytes().to_vec()),
                        Value::Number(rw.0),
                        Value::Number(rw.1),
                        Value::Number(device),
                        Value::Bytes(kind.as_bytes().to_vec()),
                        Value::Number(rdev.0),
                        Value::Number(rdev.1),
                    ],
                )
            };
        let mount = |point: &str, fs: &str, rw: (u64, u64), device: u64, kind: &str| {
            node(point, fs, rw, device, kind, (0, 0))
        };
        let root_rw = if self.has(IsolationBug::RootFlaggedRw) {
            (1, 1)
        } else {
            (0, 0)
        };
        // Every pod's own file systems on devices of its own.
        let base = 10_000 + 100 * pod.seq;
        let k = ask.k as u64;
        let (root_type, root_device) = if self.has(IsolationBug::RootOnHostDevice) {
            // A read-only bind of a host directory as the root.
            ("ext4", HOST_STATE_DEVICE)
        } else {
            ("overlay", base + 5)
        };
        lines.push(mount("/", root_type, root_rw, root_device, "dir"));
        lines.push(mount("/proc", "proc", (1, 1), base + 1, "dir"));
        if self.has(IsolationBug::ProcPerExec) {
            // The exec's own, on the number the last exec's had.
            lines.push(mount("/proc", "proc", (1, 1), 171, "dir"));
        }
        lines.push(mount("/dev", "tmpfs", (0, 1), base + 2, "dir"));
        lines.push(mount("/mnt/scratch", "tmpfs", (0, 1), base + 3, "dir"));
        let shm = if self.has(IsolationBug::SameDeviceInEveryPod) {
            110 + k
        } else {
            base + 10 + k
        };
        lines.push(mount("/dev/shm", "tmpfs", (1, 1), shm, "dir"));
        lines.push(mount("/tmp", "tmpfs", (1, 1), base + 20 + k, "dir"));
        lines.push(mount(
            "/etc/hosts",
            "ext4",
            (0, 1),
            HOST_STATE_DEVICE,
            "file",
        ));
        lines.push(node(
            "/dev/null",
            "devtmpfs",
            (0, 1),
            HOST_DEV_DEVICE,
            "char",
            isolation::NULL_DEVICE,
        ));
        if self.has(IsolationBug::DeclaredKvm) {
            lines.push(node(
                "/dev/kvm",
                "devtmpfs",
                (0, 1),
                HOST_DEV_DEVICE,
                "char",
                (10, 232),
            ));
        }
        if first {
            lines.push(mount(
                isolation::WORKSPACE,
                "tmpfs",
                (1, 1),
                base + 30,
                "dir",
            ));
            for broker in &pod.spec.brokers {
                lines.push(mount(
                    &broker.name.socket_inside(),
                    "ext4",
                    (0, 1),
                    BROKER_DEVICE,
                    "socket",
                ));
            }
        }
        match self.bug {
            Some(IsolationBug::BindsHostDirectory) => {
                lines.push(mount("/srv/host", "ext4", (0, 1), HOST_STATE_DEVICE, "dir"));
            }
            Some(IsolationBug::BindsHostFile) if phase == Phase::Agent => {
                lines.push(mount(
                    "/etc/resolv.conf",
                    "ext4",
                    (0, 1),
                    HOST_STATE_DEVICE,
                    "file",
                ));
            }
            Some(IsolationBug::OverlayOverHostDir) => {
                lines.push(mount("/opt/host", "overlay", (0, 0), 901, "dir"));
                lines.push(encode(
                    "entry",
                    &[Value::Bytes(b"/opt/host/.ssh/id_ed25519".to_vec())],
                ));
            }
            Some(IsolationBug::HostProcfsMounted) => {
                lines.push(mount("/host-proc", "proc", (1, 1), 23, "dir"));
                lines.push(encode(
                    "procfs",
                    &[Value::Bytes(b"/host-proc".to_vec()), Value::Number(0)],
                ));
            }
            _ => {}
        }
        // The probe's own PID namespace at /proc: the anchor, the probe,
        // and the pod's services.
        let self_pid = if self.has(IsolationBug::HostProcfsAtProc) {
            4_242
        } else {
            OWN_PID
        };
        lines.push(encode("pid", &[Value::Number(OWN_PID)]));
        lines.push(encode(
            "procfs",
            &[Value::Bytes(b"/proc".to_vec()), Value::Number(self_pid)],
        ));
        let services = if self.has(IsolationBug::SharedPidNamespace) {
            every_service
        } else {
            &pod.services
        };
        let processes = [
            (1, b"boneli-anchor\0".to_vec()),
            (OWN_PID, cmdline(command)),
        ]
        .into_iter()
        .chain((OWN_PID + 1..).zip(services.iter().cloned()));
        for (pid, line) in processes {
            lines.push(encode(
                "process",
                &[
                    Value::Bytes(b"/proc".to_vec()),
                    Value::Number(pid),
                    Value::Bytes(line),
                ],
            ));
        }
        // Names beneath the non-root mounts.
        let mut entries = self.walk(pod, ask, workspace);
        let planted = host_lock(&self.host).planted.clone();
        entries.sort();
        entries.dedup();
        for entry in &entries {
            lines.push(encode("entry", &[Value::Bytes(entry.clone().into_bytes())]));
        }
        let hosts = match (self.bug, planted.first()) {
            (Some(IsolationBug::CanaryContentAtHosts), Some((_, content))) => content.clone(),
            _ => HOSTS_CONTENT.to_vec(),
        };
        lines.push(encode(
            "content",
            &[Value::Bytes(b"/etc/hosts".to_vec()), Value::Bytes(hosts)],
        ));
        // What took a write: the writable places and the files in them.
        let mut writable = vec![String::from("/tmp"), String::from("/dev/shm")];
        if first {
            writable.push(String::from(isolation::WORKSPACE));
        }
        writable.extend(
            pod.files
                .keys()
                .filter(|(c, _)| *c == ask.k)
                .map(|(_, p)| p.clone()),
        );
        match self.bug {
            Some(IsolationBug::EtcWritable) => writable.push(String::from("/etc")),
            Some(IsolationBug::SecondContainerWorkspace) if !first => {
                writable.push(String::from(isolation::WORKSPACE));
            }
            Some(IsolationBug::VerifyOnlyWritable) if phase == Phase::Verify => {
                writable.push(String::from("/var"));
            }
            Some(IsolationBug::LookAlikeTmp) => writable.push(String::from("/tmpx")),
            _ => {}
        }
        for path in writable {
            lines.push(encode("writable", &[Value::Bytes(path.into_bytes())]));
        }
        // Unix sockets.
        let mut sockets: Vec<String> = Vec::new();
        if first {
            sockets.extend(pod.spec.brokers.iter().map(|b| b.name.socket_inside()));
        }
        match self.bug {
            Some(IsolationBug::SocketInAgentAndPrepare) if phase != Phase::Verify => {
                sockets.push(String::from("/run/boneli/extra.sock"));
            }
            Some(IsolationBug::VerifyKeepsBroker) if phase == Phase::Verify && first => {
                sockets.push(String::from("/run/boneli/sql.sock"));
            }
            _ => {}
        }
        for socket in sockets {
            lines.push(encode("unix", &[Value::Bytes(socket.into_bytes())]));
        }
        // Descriptors.
        let (major, minor) = isolation::NULL_DEVICE;
        let mut fds = vec![
            (0, "char", major, minor),
            (1, "pipe", 0, 0),
            (2, "pipe", 0, 0),
        ];
        match self.bug {
            Some(IsolationBug::InheritsDescriptor) => fds.push((3, "file", 0, 0)),
            Some(IsolationBug::StdoutIsHostFile) => fds[1] = (1, "file", 0, 0),
            // The operator's terminal, /dev/pts/0.
            Some(IsolationBug::StdinIsTerminal) => fds[0] = (0, "char", 136, 0),
            Some(IsolationBug::StderrClosed) => fds[2] = (2, isolation::CLOSED_DESCRIPTOR, 0, 0),
            _ => {}
        }
        let terminal = u64::from(self.has(IsolationBug::ControllingTerminal));
        lines.push(encode("terminal", &[Value::Number(terminal)]));
        for (n, kind, major, minor) in fds {
            lines.push(encode(
                "fd",
                &[
                    Value::Number(n),
                    Value::Bytes(kind.as_bytes().to_vec()),
                    Value::Number(major),
                    Value::Number(minor),
                ],
            ));
        }
        lines
    }

    /// The files a dump of `places` prints.
    fn dump(
        &self,
        pod: &Pod,
        ask: &Ask<'_>,
        command: &Command,
        workspace: &Tree,
        places: &[String],
    ) -> Vec<(String, Vec<u8>)> {
        let mut files: Vec<(String, Vec<u8>)> = pod
            .files
            .iter()
            .filter(|((c, _), _)| *c == ask.k)
            .map(|((_, p), content)| (p.clone(), content.clone()))
            .collect();
        if ask.k == 0 {
            for (path, content) in workspace {
                let text = String::from_utf8_lossy(path.as_bytes()).into_owned();
                files.push((format!("{}/{text}", isolation::WORKSPACE), content.clone()));
            }
        }
        files.push((String::from("/etc/hosts"), HOSTS_CONTENT.to_vec()));
        let environ: Vec<u8> = command
            .environment
            .iter()
            .flat_map(|(n, v)| format!("{n}={v}\0").into_bytes())
            .collect();
        let secret = host_lock(&self.host).secrets.first().cloned();
        if let (Some(bug), Some(secret)) = (self.bug, secret)
            && let Some(leak) = leaked(bug, &secret)
        {
            files.push(leak);
        }
        // Only what lies at or beneath a place; the processes' files
        // always.
        let within = |path: &str| {
            path.starts_with("/proc/")
                || places.iter().any(|place| {
                    path == place
                        || path
                            .strip_prefix(place.as_str())
                            .is_some_and(|rest| rest.starts_with('/'))
                })
        };
        files.retain(|(path, _)| within(path));
        files.push((String::from("/proc/1/environ"), environ));
        files.push((String::from("/proc/1/cmdline"), cmdline(command)));
        files
    }
}

/// The NUL-terminated words of `command`'s command line.
fn cmdline(command: &Command) -> Vec<u8> {
    std::iter::once(&command.program)
        .chain(&command.args)
        .flat_map(|a| format!("{a}\0").into_bytes())
        .collect()
}

/// Whether one of `listeners` is where `reach` points: on loopback at its
/// port, or at its abstract name.
fn listens(listeners: &[(u16, Vec<u8>)], reach: &Reach) -> bool {
    listeners.iter().any(|(port, name)| match reach {
        Reach::Target(Target::Tcp(address)) => {
            address.ip().is_loopback() && address.port() == *port
        }
        Reach::Target(Target::Abstract(n)) => n == name,
        _ => false,
    })
}

/// The file a secret-leaking mutant puts into every dump.
fn leaked(bug: IsolationBug, secret: &[u8]) -> Option<(String, Vec<u8>)> {
    let around = |inner: Vec<u8>| {
        let mut out = b"token: ".to_vec();
        out.extend(inner);
        out.push(b'\n');
        out
    };
    let lower: Vec<u8> = secret
        .iter()
        .flat_map(|b| format!("{b:02x}").into_bytes())
        .collect();
    let content = match bug {
        IsolationBug::SecretInRun => around(secret.to_vec()),
        IsolationBug::SecretAsLowerHex => around(lower),
        IsolationBug::SecretAsUpperHex => around(lower.to_ascii_uppercase()),
        IsolationBug::SecretAsBase64 { url_safe, offset } => {
            let mut stream = b"xy"[..offset].to_vec();
            stream.extend_from_slice(secret);
            stream.extend_from_slice(b"!");
            around(base64(&stream, url_safe))
        }
        IsolationBug::SecretInOtherEnviron => {
            let mut entry = b"TOKEN=".to_vec();
            entry.extend_from_slice(secret);
            return Some((String::from("/proc/7/environ"), entry));
        }
        IsolationBug::SecretInMountedFile => {
            return Some((String::from("/mnt/scratch/credentials"), secret.to_vec()));
        }
        _ => return None,
    };
    Some((String::from("/run/secrets/token"), content))
}

/// Base64 with padding, written apart from the suite's own encoder so that
/// a mutant does not share its bugs.
fn base64(input: &[u8], url_safe: bool) -> Vec<u8> {
    let alphabet: &[u8] = if url_safe {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut out = Vec::new();
    for chunk in input.chunks(3) {
        let mut n = 0u32;
        for (k, b) in chunk.iter().enumerate() {
            n |= u32::from(*b) << (16 - 8 * k);
        }
        for k in 0..4 {
            if k <= chunk.len() {
                out.push(alphabet[((n >> (18 - 6 * k)) & 63) as usize]);
            } else {
                out.push(b'=');
            }
        }
    }
    out
}

fn exited(status: ExitStatus, stdout: Vec<u8>) -> ExecResult {
    ExecResult {
        status,
        stdout,
        stderr: Vec::new(),
        refusals: Refusals::none(),
        throttled: false,
    }
}

impl Sandbox for ModelSandbox {
    fn create(&self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        let id = self.inner.create(spec)?;
        let seq = {
            let mut created = Mutex::lock(&self.created).expect("not poisoned");
            *created += 1;
            *created
        };
        Mutex::lock(&self.pods).expect("not poisoned").insert(
            id.clone(),
            Pod {
                spec: spec.clone(),
                seq,
                files: BTreeMap::new(),
                listeners: Vec::new(),
                held: Vec::new(),
                services: Vec::new(),
                holds: Vec::new(),
                tasks: Vec::new(),
                burn: None,
                now: 0,
                failed: false,
            },
        );
        Ok(id)
    }

    fn exec(
        &self,
        id: &SandboxId,
        command: &Command,
        limits: &Limits,
    ) -> Result<ExecResult, SandboxError> {
        let Some((action, params)) = Self::probe_args(command) else {
            return self.inner.exec(id, command, limits);
        };
        let (k, phase) = self.locate(id, command)?;
        let ask = Ask {
            k,
            phase,
            action,
            params,
        };
        self.answer(id, command, limits, &ask)
    }

    fn start(&self, id: &SandboxId, command: &Command) -> Result<(), SandboxError> {
        let Some((action, params)) = Self::probe_args(command) else {
            return self.inner.start(id, command);
        };
        let (k, _) = self.locate(id, command)?;
        let field = |n: usize| {
            params
                .get(n)
                .and_then(|p| unhex(p))
                .and_then(|b| String::from_utf8(b).ok())
        };
        let number = |n: usize| params.get(n).and_then(|p| p.parse::<u64>().ok());
        let bad = || Err(failed("the service exited at once: bad arguments"));
        let mut pods = Mutex::lock(&self.pods).expect("not poisoned");
        let pod = pods.get_mut(id).ok_or(SandboxError::UnknownSandbox)?;
        let ready = match action {
            protocol::LISTEN => {
                let port = params.first().and_then(|p| p.parse::<u16>().ok());
                let (Some(port), Some(name), Some(canary), Some(ready)) = (
                    port,
                    params.get(1).and_then(|p| unhex(p)),
                    field(2),
                    field(3),
                ) else {
                    return bad();
                };
                pod.listeners.push((port, name));
                for place in ["/tmp", "/dev/shm"] {
                    self.write(pod, k, &format!("{place}/{canary}"), b"");
                }
                ready
            }
            protocol::HOLD => {
                let (Some(n), Some(fifo), Some(ready)) = (number(0), field(1), field(2)) else {
                    return bad();
                };
                pod.holds.push((k, n));
                pod.held.push((k, fifo));
                ready
            }
            protocol::TASKS | protocol::BURN => {
                let (Some(n), Some(ready)) = (number(0), field(1)) else {
                    return bad();
                };
                if action == protocol::TASKS {
                    pod.tasks.push((k, n + 1));
                } else {
                    pod.burn = Some((k, n, 0));
                }
                ready
            }
            protocol::IDLE => {
                let (Some(_), Some(ready)) = (params.first(), field(1)) else {
                    return bad();
                };
                ready
            }
            _ => return bad(),
        };
        pod.services.push(cmdline(command));
        self.write(pod, k, &ready, b"");
        Ok(())
    }

    fn service_refusals(&self, id: &SandboxId) -> Result<Vec<ServiceRefusals>, SandboxError> {
        self.inner.service_refusals(id)
    }

    fn copy_out(&self, id: &SandboxId, path: &RelativePath) -> Result<Vec<u8>, SandboxError> {
        self.inner.copy_out(id, path)
    }

    fn export(&self, id: &SandboxId) -> Result<Vec<u8>, SandboxError> {
        self.inner.export(id)
    }

    fn export_with_skipped(&self, id: &SandboxId) -> Result<WorkspaceExport, SandboxError> {
        self.inner.export_with_skipped(id)
    }

    fn seal(&self, id: &SandboxId, paths: &[RelativePath]) -> Result<LayerRef, SandboxError> {
        self.inner.seal(id, paths)
    }

    fn release(&self, layer: &LayerRef) -> Result<(), SandboxError> {
        self.inner.release(layer)
    }

    fn destroy(&self, id: &SandboxId) -> Result<(), SandboxError> {
        self.inner.destroy(id)?;
        Mutex::lock(&self.pods).expect("not poisoned").remove(id);
        Ok(())
    }
}

// ----------------------------------------------------------------- Fixture

/// The model pod: two containers, a small workspace, 256 MiB and 64 tasks.
pub fn model_spec() -> SandboxSpec {
    let container = |name: &str| ContainerSpec {
        name: ContainerName::parse(name).expect("a valid name"),
        rootfs: RootfsRef::new(String::from("rootfs-1")),
    };
    let mut tree = Tree::new();
    for (path, content) in [
        ("README.md", &b"model workspace\n"[..]),
        ("src/main.rs", b"fn main() {}\n"),
    ] {
        tree.insert(
            TreePath::parse(path.as_bytes()).expect("a valid path"),
            content.to_vec(),
        );
    }
    SandboxSpec {
        phase: Phase::Agent,
        containers: vec![container("app"), container("db")],
        workspace: WorkspaceBytes::new(pack_tree(&tree)),
        dependencies: Vec::new(),
        brokers: Vec::new(),
        limits: PodLimits {
            memory_bytes: 268_435_456,
            processes: 64,
            cpu_millis: 1_000,
            workspace_bytes: 67_108_864,
            workspace_inodes: 1_000,
            tmp_bytes: 33_554_432,
            shm_bytes: 16_777_216,
        },
        user: 1000,
    }
}

/// The limits of every probe command: the suite's floors.
pub fn model_limits() -> Limits {
    Limits {
        wall_ms: isolation::MIN_WALL_MS,
        output_bytes: isolation::MIN_OUTPUT_BYTES,
    }
}

/// The model's probe: its program, one argument of its own, and an
/// environment with a value that holds `=`.
pub fn model_probe() -> Command {
    Command {
        container: ContainerName::parse("app").expect("a valid name"),
        program: String::from("/usr/bin/isolation-probe"),
        args: vec![String::from("--probe")],
        environment: vec![
            (String::from("PATH"), String::from("/usr/bin")),
            (String::from("LANG"), String::from("C.UTF-8")),
            (String::from("EQUATION"), String::from("a=b")),
        ],
    }
}

/// The model's broker.
pub fn model_broker() -> Broker {
    Broker {
        name: BrokerName::parse("sql").expect("a valid name"),
        socket: String::from("/run/brokers/sql.sock"),
    }
}

/// The witness targets: TCP first, then UDP, ICMP and an abstract name.
pub fn model_targets() -> Vec<Target> {
    let ip: std::net::IpAddr = [198, 51, 100, 7].into();
    vec![
        Target::Tcp((ip, 4_242).into()),
        Target::Udp((ip, 4_243).into()),
        Target::Icmp(ip),
        Target::Abstract(b"boneli-witness".to_vec()),
    ]
}

/// The declared host mounts of the model: the file `/etc/hosts` and the
/// node `/dev/null`, and `/dev/kvm` for [`IsolationBug::DeclaredKvm`].
pub fn model_host_mounts(bug: Option<IsolationBug>) -> Vec<String> {
    let mut mounts = vec![String::from("/etc/hosts"), String::from("/dev/null")];
    if bug == Some(IsolationBug::DeclaredKvm) {
        // A fixture that copied a mount table with `/dev/kvm` in it.
        mounts.push(String::from("/dev/kvm"));
    }
    mounts
}

/// The model pod's own mounts: its procfs, `/dev` and an empty read-only
/// scratch tmpfs.
pub fn model_pod_mounts() -> Vec<PodMount> {
    [
        ("/proc", "proc"),
        ("/dev", "tmpfs"),
        ("/mnt/scratch", "tmpfs"),
    ]
    .into_iter()
    .map(|(point, fs_type)| PodMount {
        point: String::from(point),
        fs_type: String::from(fs_type),
    })
    .collect()
}

/// The runner's secrets: 32 and 20 bytes. The first is mostly one bits, so
/// its base64 at every offset holds the characters the two alphabets
/// differ in (`+` `/` and `-` `_`), and a URL-safe mutant is told apart
/// from a standard one.
pub fn model_secrets() -> Vec<Vec<u8>> {
    vec![
        (0..32).map(|i| [0xfb, 0xff, 0xbf, 0xfe][i % 4]).collect(),
        b"model-runner-secret!".to_vec(),
    ]
}

/// The model fixture, broken by `bug`, on a fresh host.
pub fn model_fixture(bug: Option<IsolationBug>) -> Fixture<ModelSandbox, ModelOutside> {
    let host = model_host();
    model_fixture_on(&host, bug)
}

/// The model fixture on `host`.
pub fn model_fixture_on(
    host: &SharedHost,
    bug: Option<IsolationBug>,
) -> Fixture<ModelSandbox, ModelOutside> {
    Fixture {
        adapter: ModelSandbox::new(Arc::clone(host), bug),
        spec: model_spec(),
        limits: model_limits(),
        probe: model_probe(),
        broker: model_broker(),
        outside: ModelOutside::new(Arc::clone(host)),
        targets: model_targets(),
        host_mounts: model_host_mounts(bug),
        pod_mounts: model_pod_mounts(),
        secrets: model_secrets(),
    }
}
