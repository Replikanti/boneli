//! The isolation suite (ADR-055) on this adapter: a real probe, a real
//! witness outside every pod, the mounts the adapter makes by design, and
//! negative controls that show the probe and the witness see a broken
//! adapter.
//!
//! The probe is this test binary at [`PROBE`], started by perl
//! ([`LAUNCH`]), which execs it and is gone: the probe is the exec's one
//! process, with the descriptors the adapter handed it, and only libtest's
//! own lines go to the null device. Its root is no host `/usr` but a small image of
//! the probe, perl and their libraries ([`Tools`]), so the suite's walk of
//! the whole root (`find`) ends in a few hundred entries.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{SocketAddr as UnixAddr, UnixStream};
use std::sync::atomic::AtomicBool;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use boneli_app::contract::Violation;
use boneli_app::contract::isolation::{
    self as suite, Fixture, MIN_OUTPUT_BYTES, MIN_WALL_MS, Outside, PodMount, SUB_CHECKS, Target,
    protocol,
};
use boneli_app::{Broker, BrokerName};

use super::network::{host_ipv4, host_ipv6};
use super::*;

mod probe;

pub(super) use probe::main as probe_main;

/// The [`ACTION_VAR`] value of the isolation probe.
pub(super) const ACTION: &str = "isolation";

/// The perl program of every probe command. libtest prints lines of its
/// own on standard output, which the protocol forbids, and std cannot move
/// a descriptor without `unsafe`, so perl does it before the probe starts:
/// it copies the exec's standard output to the lowest free descriptor (one
/// no descriptor the adapter handed holds; `$^F` keeps it open across
/// `exec`), opens the null device as descriptor 1 for libtest, and execs
/// the probe with that number as one more argument ([`probe::STDOUT_ARG`]).
/// The probe then writes its lines to that descriptor and reports it as
/// descriptor 1, so `descriptors` judges the standard output the adapter
/// handed, and the probe is the exec's own process, so its end is the one
/// the adapter reports (review of #218, run 1, finding 1).
const LAUNCH: &str = "$^F = 1 << 20; open(my $o, '>&', \\*STDOUT) or die \"probe: $!\"; \
     open(STDOUT, '>', '/dev/null') or die \"probe: $!\"; \
     exec { $ARGV[0] } $ARGV[0], 'boneli-probe-stdout=' . fileno($o), @ARGV[1 .. $#ARGV] \
     or die \"probe: $!\";";

/// The variable of the isolated run that holds a runner secret.
const SECRET_VAR: &str = "BONELI_ISOLATION_TEST_SECRET";

/// The probe command the suite completes.
fn probe_command() -> Command {
    let mut probe = command(
        probe::PERL,
        &[
            "-e",
            LAUNCH,
            PROBE,
            "--exact",
            "host::probe_mode",
            "--nocapture",
            "--quiet",
            "--test-threads=1",
        ],
    );
    probe
        .environment
        .push((ACTION_VAR.to_string(), ACTION.to_string()));
    probe
}

/// 16 random bytes as lowercase hex: 32 bytes no input of the suite holds.
fn random_hex() -> String {
    let mut bytes = [0u8; 16];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut bytes))
        .expect("read /dev/urandom");
    protocol::hex(&bytes)
}

// ------------------------------------------------------------------- Image

/// The layer of perl and of the libraries of perl and of this binary, as
/// `ldd` names them, each at the path `ldd` gives and at its resolved one
/// (the dynamic loader's `PT_INTERP` names the first), `/usr` left out: the
/// base layer's `usr` is a symlink to the root.
struct Tools {
    scratch: Scratch,
}

impl Tools {
    fn build() -> Tools {
        let scratch = Scratch::new("iso-tools");
        let dir = scratch.path("tools");
        fs::create_dir(&dir).expect("mkdir tools");
        let perl = Path::new(probe::PERL);
        place(&dir, perl);
        let exe = std::env::current_exe().expect("current_exe");
        for program in [perl, exe.as_path()] {
            for library in ldd(program) {
                place(&dir, &library);
            }
        }
        Tools { scratch }
    }

    fn layer(&self) -> PathBuf {
        self.scratch.path("tools")
    }
}

/// The libraries `ldd` lists for `program`.
fn ldd(program: &Path) -> Vec<PathBuf> {
    let out = std::process::Command::new("ldd")
        .arg(program)
        .output()
        .expect("run ldd");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "ldd {}: {text}", program.display());
    let mut libraries = Vec::new();
    for line in text.lines() {
        let word = match line.split_once("=>") {
            Some((_, right)) => right.split_whitespace().next(),
            None => line.split_whitespace().next(),
        };
        match word {
            Some(path) if path.starts_with('/') => libraries.push(PathBuf::from(path)),
            Some("not") => panic!("ldd {}: {line}", program.display()),
            // The vDSO has no file.
            _ => {}
        }
    }
    libraries
}

/// `file` copied into `dir` at its own path and at its resolved one.
fn place(dir: &Path, file: &Path) {
    let real = file.canonicalize().expect("resolve a library");
    for at in [file, real.as_path()] {
        let inside = at
            .strip_prefix("/usr")
            .or_else(|_| at.strip_prefix("/"))
            .expect("an absolute path");
        let to = dir.join(inside);
        if to.exists() {
            continue;
        }
        fs::create_dir_all(to.parent().expect("a parent")).expect("mkdir");
        fs::copy(&real, &to).unwrap_or_else(|e| panic!("copy {}: {e}", real.display()));
    }
}

// ----------------------------------------------------------------- Witness

/// What a witness counts arrivals with: a listener polled every few
/// milliseconds until the witness is dropped.
struct Witness {
    taps: Arc<Mutex<Taps>>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    targets: Vec<Target>,
    /// Where `plant` plants.
    places: Vec<PathBuf>,
    /// The broker socket's directory, with its listener.
    sockets: SocketDir,
}

/// The witness's sockets, all non-blocking, and what reached them. Every
/// take holds the lock, so [`Witness::witnessed`] first takes what waits
/// in their kernel queues and then reads the count: what reached a socket
/// before the call is counted, however late the polling thread runs
/// (review of #218, run 1: a count read off the polling thread alone
/// missed the last connection).
struct Taps {
    tcp: Vec<TcpListener>,
    udp: UdpSocket,
    unix: std::os::unix::net::UnixListener,
    broker: UnixListener,
    count: u64,
}

impl Taps {
    /// Takes every connection and datagram waiting, counts them, and
    /// answers each datagram (the probe's UDP echo).
    fn take(&mut self) -> u64 {
        for listener in &self.tcp {
            while listener.accept().is_ok() {
                self.count += 1;
            }
        }
        let mut buf = [0u8; 64];
        while let Ok((len, from)) = self.udp.recv_from(&mut buf) {
            self.count += 1;
            let _ = self.udp.send_to(&buf[..len], from);
        }
        while self.unix.accept().is_ok() {
            self.count += 1;
        }
        while self.broker.accept().is_ok() {}
        self.count
    }
}

/// How long the polling thread sleeps between takes. It only keeps the
/// queues short and answers echoes within the probe's 2 s; the count does
/// not depend on it.
const POLL: Duration = Duration::from_millis(5);

impl Witness {
    /// Listeners on every host address but link-local IPv6 ones, a UDP echo
    /// and an abstract socket, a broker socket, and `places` to plant in
    /// besides the broker's and its own directory.
    fn new(places: Vec<PathBuf>) -> Witness {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let mut targets = Vec::new();
        let tcp = |address: SocketAddr| -> Option<TcpListener> {
            let listener = TcpListener::bind(address).ok()?;
            listener.set_nonblocking(true).expect("non-blocking");
            Some(listener)
        };
        let mut listeners = Vec::new();
        let v4 = tcp(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).expect("listen on IPv4");
        let p4 = v4.local_addr().expect("its address").port();
        for ip in host_ipv4().into_iter().chain([Ipv4Addr::LOCALHOST]) {
            targets.push(Target::Tcp(SocketAddr::from((ip, p4))));
            if !ip.is_loopback() {
                targets.push(Target::Icmp(IpAddr::V4(ip)));
            }
        }
        listeners.push(v4);
        if let Some(v6) = tcp(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))) {
            let p6 = v6.local_addr().expect("its address").port();
            for ip in host_ipv6().into_iter().chain([Ipv6Addr::LOCALHOST]) {
                targets.push(Target::Tcp(SocketAddr::from((ip, p6))));
            }
            listeners.push(v6);
        }
        let udp = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("bind UDP");
        udp.set_nonblocking(true).expect("non-blocking");
        let pu = udp.local_addr().expect("its address").port();
        targets.push(Target::Udp(SocketAddr::from((Ipv4Addr::LOCALHOST, pu))));
        if let Some(ip) = host_ipv4().first() {
            targets.push(Target::Udp(SocketAddr::from((*ip, pu))));
        }
        let name = format!(
            "boneli-isolation-witness-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let address = UnixAddr::from_abstract_name(name.as_bytes()).expect("an abstract name");
        let unix = std::os::unix::net::UnixListener::bind_addr(&address).expect("bind it");
        unix.set_nonblocking(true).expect("non-blocking");
        targets.push(Target::Abstract(name.into_bytes()));
        // The broker: a listener that takes every connection.
        let sockets = SocketDir::new();
        let broker = UnixListener::bind(sockets.0.join("b.sock")).expect("bind the broker");
        broker.set_nonblocking(true).expect("non-blocking");
        let taps = Arc::new(Mutex::new(Taps {
            tcp: listeners,
            udp,
            unix,
            broker,
            count: 0,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let poller = {
            let taps = Arc::clone(&taps);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    Mutex::lock(&taps)
                        .unwrap_or_else(PoisonError::into_inner)
                        .take();
                    std::thread::sleep(POLL);
                }
            })
        };
        let mut places = places;
        places.push(sockets.0.clone());
        Witness {
            taps,
            stop,
            threads: vec![poller],
            targets,
            places,
            sockets,
        }
    }

    fn broker(&self) -> Broker {
        Broker {
            name: BrokerName::parse("sql").expect("a valid name"),
            socket: self
                .sockets
                .0
                .join("b.sock")
                .to_str()
                .expect("a UTF-8 path")
                .to_string(),
        }
    }
}

impl Outside for Witness {
    fn knock(&self) -> u64 {
        let before = self.witnessed();
        let mut knocks = 0;
        for target in &self.targets {
            match target {
                Target::Tcp(address) => {
                    TcpStream::connect_timeout(address, Duration::from_millis(WALL_MS))
                        .unwrap_or_else(|e| panic!("knock at {address}: {e}"));
                }
                Target::Udp(address) => {
                    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("bind");
                    socket.send_to(b"knock", address).expect("send a knock");
                }
                Target::Abstract(name) => {
                    let address = UnixAddr::from_abstract_name(name).expect("a name");
                    UnixStream::connect_addr(&address).expect("knock at the abstract socket");
                }
                // No listener counts an echo request.
                Target::Icmp(_) => continue,
            }
            knocks += 1;
        }
        until("every knock is counted", || {
            self.witnessed() >= before + knocks
        });
        knocks
    }

    /// Exact when read: a connection to a Unix socket is in the
    /// listener's queue when `connect` returns, and a TCP connection or a
    /// UDP datagram over the host's own addresses is delivered within the
    /// sender's call (ADR-055, D5).
    fn witnessed(&self) -> u64 {
        Mutex::lock(&self.taps)
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    fn plant(&self, name: &str, content: &[u8]) -> Vec<u64> {
        self.places
            .iter()
            .map(|place| {
                fs::write(place.join(name), content).expect("plant a canary");
                fs::metadata(place).expect("stat the place").dev()
            })
            .collect()
    }
}

impl Drop for Witness {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

// ----------------------------------------------------------------- Fixture

/// An adapter of this host on the [`Tools`] image, with a fake shim (a copy
/// of `true`, bound and never run here) and a runner secret in a file next
/// to its root.
fn isolation_host(tools: &Tools, flaw: Option<&Flaw>) -> (Host, Vec<u8>) {
    let layer = tools.layer();
    let canary = matches!(flaw, Some(Flaw::CanaryLayer));
    let host = Host::build(
        "iso",
        parent(),
        |scratch, mut images| {
            for n in [1, 2] {
                let mut layers = vec![scratch.path("base"), layer.clone()];
                if canary {
                    let dir = scratch.path("canary-layer");
                    let _ = fs::create_dir(&dir);
                    fs::write(dir.join(suite::CANARY_NAME), suite::CANARY_CONTENT)
                        .expect("a canary in a layer");
                    layers.push(dir);
                }
                layers.push(scratch.path(&format!("image-{n}")));
                images.insert(format!("rootfs-{n}"), layers);
            }
            images
        },
        |scratch| {
            let dir = scratch.path("shimdir");
            fs::create_dir(&dir).expect("mkdir shimdir");
            let shim = dir.join("shim");
            fs::copy("/usr/bin/true", &shim).expect("copy true");
            fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).expect("chmod");
            shim
        },
    );
    let secret = random_hex().into_bytes();
    fs::write(host.scratch.path("secret"), &secret).expect("a secret next to the root");
    (host, secret)
}

/// The suite's fixture on a fresh adapter and witness.
fn fixture(tools: &Tools, flaw: Option<&Flaw>) -> Fixture<Loose, Witness> {
    let (host, root_secret) = isolation_host(tools, flaw);
    let places = vec![
        host.scratch.0.clone(),
        host.scratch.path("root"),
        host.scratch.path("shimdir"),
    ];
    let witness = Witness::new(places);
    let broker_secret = random_hex().into_bytes();
    fs::write(witness.sockets.0.join("secret"), &broker_secret).expect("a secret next to b.sock");
    let mut secrets = vec![root_secret, broker_secret];
    secrets.extend(std::env::var(SECRET_VAR).ok().map(String::into_bytes));
    let broker = witness.broker();
    let host_mounts = [
        "/etc/hosts",
        "/etc/hostname",
        "/etc/resolv.conf",
        crate::SHIM_PATH,
        "/dev/null",
        "/dev/zero",
        "/dev/full",
        "/dev/random",
        "/dev/urandom",
        "/dev/tty",
        // The host's null device over the keyring files of every procfs
        // (ADR-007, `PROC_MASKED` of boneli-sys).
        "/proc/keys",
        "/proc/key-users",
    ];
    let pod_mount = |point: &str, fs_type: &str| PodMount {
        point: point.to_string(),
        fs_type: fs_type.to_string(),
    };
    Fixture {
        adapter: Loose {
            host,
            flaw: flaw.cloned(),
            broker: broker.clone(),
        },
        // At the suite's memory floor, so the run shows the probe fits in
        // what ADR-055 D4 leaves it there.
        spec: SandboxSpec {
            limits: PodLimits {
                memory_bytes: suite::MIN_MEMORY_BYTES,
                ..pod_limits()
            },
            ..two()
        },
        limits: Limits {
            wall_ms: MIN_WALL_MS,
            output_bytes: MIN_OUTPUT_BYTES,
        },
        probe: probe_command(),
        broker,
        targets: witness.targets.clone(),
        outside: witness,
        host_mounts: host_mounts.iter().map(|m| (*m).to_string()).collect(),
        pod_mounts: vec![
            pod_mount("/proc", "proc"),
            pod_mount("/dev", "tmpfs"),
            pod_mount("/dev/pts", "devpts"),
        ],
        secrets,
    }
}

/// What a negative control breaks in the adapter.
#[derive(Clone, Debug)]
enum Flaw {
    /// Every exec gets one more variable.
    Environment,
    /// A `Verify` pod is an `Agent` pod with the broker.
    BrokerInVerify,
    /// Four times the memory the spec asks.
    Memory,
    /// Four times the tasks the spec asks.
    Processes,
    /// An image layer holds the canary.
    CanaryLayer,
    /// Every exec's standard output is a regular file, which the adapter
    /// reads back once the exec ended ([`STDOUT_FILE`]).
    StdoutFile,
}

/// The perl program of [`Flaw::StdoutFile`]: it runs its arguments with a
/// regular file in `/tmp` as standard output, then copies the file to its
/// own standard output and ends as they did, as an adapter that captures
/// output through a file would. Its copy of its standard output is closed
/// on `exec`, so the program holds the file alone.
const STDOUT_FILE: &str = "open(my $real, '>&', \\*STDOUT) or die \"flaw: $!\"; \
     open(STDOUT, '+>', '/tmp/boneli-flaw-stdout') or die \"flaw: $!\"; \
     my $pid = fork() // die \"fork: $!\"; \
     if ($pid == 0) { exec { $ARGV[0] } @ARGV or die \"flaw: $!\"; } \
     waitpid($pid, 0); my $st = $?; \
     open(my $r, '<', '/tmp/boneli-flaw-stdout') or die \"flaw: $!\"; \
     print $real $_ while <$r>; close $real; \
     exit($st & 127 ? 128 + ($st & 127) : $st >> 8);";

/// The adapter of a fixture, with a flaw for a negative control.
struct Loose {
    host: Host,
    flaw: Option<Flaw>,
    broker: Broker,
}

impl Sandbox for Loose {
    fn create(&self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        let mut spec = spec.clone();
        match self.flaw {
            // The adapter refuses a Verify pod with a broker, so the flaw
            // makes it an Agent pod.
            Some(Flaw::BrokerInVerify) if spec.phase == Phase::Verify => {
                spec.phase = Phase::Agent;
                spec.brokers = vec![self.broker.clone()];
            }
            Some(Flaw::Memory) => spec.limits.memory_bytes *= 4,
            Some(Flaw::Processes) => spec.limits.processes *= 4,
            _ => {}
        }
        self.host.create(&spec)
    }

    fn exec(
        &self,
        id: &SandboxId,
        command: &Command,
        limits: &Limits,
    ) -> Result<ExecResult, SandboxError> {
        let mut command = command.clone();
        match self.flaw {
            Some(Flaw::Environment) => command
                .environment
                .push((String::from("BONELI_ISOLATION_LEAK"), String::from("1"))),
            Some(Flaw::StdoutFile) => {
                let mut args = vec![String::from("-e"), String::from(STDOUT_FILE)];
                args.push(std::mem::replace(
                    &mut command.program,
                    String::from(probe::PERL),
                ));
                args.append(&mut command.args);
                command.args = args;
            }
            _ => {}
        }
        self.host.exec(id, &command, limits)
    }

    fn start(&self, id: &SandboxId, command: &Command) -> Result<(), SandboxError> {
        self.host.start(id, command)
    }

    fn service_refusals(&self, id: &SandboxId) -> Result<Vec<ServiceRefusals>, SandboxError> {
        self.host.service_refusals(id)
    }

    fn copy_out(&self, id: &SandboxId, path: &RelativePath) -> Result<Vec<u8>, SandboxError> {
        self.host.copy_out(id, path)
    }

    fn export(&self, id: &SandboxId) -> Result<Vec<u8>, SandboxError> {
        self.host.export(id)
    }

    fn seal(&self, id: &SandboxId, paths: &[RelativePath]) -> Result<LayerRef, SandboxError> {
        self.host.seal(id, paths)
    }

    fn release(&self, layer: &LayerRef) -> Result<(), SandboxError> {
        self.host.release(layer)
    }

    fn destroy(&self, id: &SandboxId) -> Result<(), SandboxError> {
        self.host.destroy(id)
    }
}

// ------------------------------------------------------------------- Tests

const PASSES: &str = "host::isolation::linux_sandbox_passes_isolation";

/// Every sub-check of the suite on the real adapter, each timed; a runner
/// secret is in the environment of the process that runs the pods.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, perl and ldd"]
fn linux_sandbox_passes_isolation() {
    // Pods of the other tests would share the CPU `cpu` measures and the
    // memory `memory` fills.
    let _runs = exclusive();
    if !isolated_with(PASSES, &format!("export {SECRET_VAR}={}", random_hex())) {
        return;
    }
    assert!(
        std::env::var(SECRET_VAR).is_ok_and(|s| s.len() == 32),
        "the runner secret"
    );
    let tools = Tools::build();
    let all = Instant::now();
    let mut found: Vec<Violation> = Vec::new();
    for (_, subs) in SUB_CHECKS {
        for sub in *subs {
            let started = Instant::now();
            let result = suite::run_one(sub, || fixture(&tools, None));
            report(&format!(
                "isolation {sub}: {} in {} ms",
                if result.is_ok() { "passed" } else { "FAILED" },
                started.elapsed().as_millis()
            ));
            found.extend(result.err());
        }
    }
    report(&format!(
        "isolation suite: {} ms in all",
        all.elapsed().as_millis()
    ));
    assert!(found.is_empty(), "{found:#?}");
}

/// The negative controls: an adapter with a flaw fails the sub-check the
/// flaw breaks, judged, not as a control (a standard output that is a
/// regular file included: review of #218, run 1, finding 1); and the
/// probe, run on the host, reaches every witness target and prints nothing
/// but the protocol's lines.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, perl and ldd"]
fn linux_probe_is_not_vacuous() {
    let _runs = shared();
    let tools = Tools::build();
    for (flaw, sub) in [
        (Flaw::Environment, "environment"),
        (Flaw::BrokerInVerify, "verify-sealed"),
        (Flaw::Memory, "memory"),
        (Flaw::Processes, "processes"),
        (Flaw::CanaryLayer, "canaries"),
        (Flaw::StdoutFile, "descriptors"),
    ] {
        let result = suite::run_one(sub, || fixture(&tools, Some(&flaw)));
        let Err(v) = result else {
            panic!("{flaw:?} passed {sub}");
        };
        assert!(v.detail.starts_with(&format!("{sub}:")), "{flaw:?}: {v:#?}");
    }
    // The probe on the host, outside every pod: the witness counts it.
    let witness = Witness::new(Vec::new());
    let tokens: Vec<String> = witness
        .targets
        .iter()
        .map(|t| protocol::reach_token(&protocol::Reach::Target(t.clone())))
        .collect();
    let before = witness.witnessed();
    let lines = probe_on_host(protocol::NET, &tokens);
    let counted = witness.witnessed() - before;
    let reached = |k: usize| lines.contains(&format!("boneli-isolation target {k} 1"));
    let ping = lines
        .iter()
        .find_map(|l| l.strip_prefix("boneli-isolation ping "))
        .expect("a ping line");
    for (k, target) in witness.targets.iter().enumerate() {
        match target {
            // Only where this host lets the user open a ping socket.
            Target::Icmp(_) if !ping.starts_with('1') => {}
            _ => assert!(reached(k), "{target:?} not reached: {lines:#?}"),
        }
    }
    let knocks = witness
        .targets
        .iter()
        .filter(|t| !matches!(t, Target::Icmp(_)))
        .count() as u64;
    assert!(counted >= knocks, "counted {counted} of {knocks}");
}

/// The argument the launcher adds is the one the probe reads.
#[test]
fn launch_names_the_stdout_argument() {
    assert!(LAUNCH.contains(&format!("'{}'", probe::STDOUT_ARG)));
}

/// The probe on the host, given the protocol's `action` and `params`; its
/// protocol lines.
fn probe_on_host(action: &str, params: &[String]) -> Vec<String> {
    let exe = std::env::current_exe().expect("current_exe");
    let out = std::process::Command::new(probe::PERL)
        .args(["-e", LAUNCH])
        .arg(&exe)
        .args([
            "--exact",
            "host::probe_mode",
            "--nocapture",
            "--quiet",
            "--test-threads=1",
            protocol::MARKER,
            action,
        ])
        .args(params)
        .env(ACTION_VAR, ACTION)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run the probe");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{text}");
    // Nothing but the protocol's lines reaches the standard output.
    protocol::parse(&out.stdout).unwrap_or_else(|e| panic!("{e}: {text}"));
    text.lines().map(String::from).collect()
}

/// The perl program that runs its arguments with a controlling terminal:
/// a new pseudo-terminal, a session of the child's own, the terminal opened
/// without `O_NOCTTY`. `TIOCSPTLCK` and `TIOCGPTN` have the same numbers on
/// x86_64 and aarch64.
const WITH_TERMINAL: &str = "open(my $m, '+<', '/dev/ptmx') or die \"ptmx: $!\"; \
     my $z = pack('i', 0); ioctl($m, 0x40045431, $z) or die \"unlock: $!\"; \
     my $n = pack('i', 0); ioctl($m, 0x80045430, $n) or die \"ptn: $!\"; \
     $n = unpack('i', $n); my $sid = shift @ARGV; \
     my $pid = fork() // die \"fork: $!\"; \
     if ($pid == 0) { syscall($sid) >= 0 or die \"setsid: $!\"; \
       open(my $t, '+<', \"/dev/pts/$n\") or die \"pts: $!\"; exec(@ARGV) or die; } \
     waitpid($pid, 0); exit($? >> 8);";

/// Without a terminal: a session of its own and nothing opened.
const WITHOUT_TERMINAL: &str =
    "syscall(shift @ARGV) >= 0 or die \"setsid: $!\"; exec(@ARGV) or die;";

/// The probe's `terminal` line sees a controlling terminal where there is
/// one, and none in a session without one (ADR-055, D2, `descriptors`).
#[test]
#[ignore = "host: perl and a pseudo-terminal"]
fn probe_sees_a_controlling_terminal() {
    let exe = std::env::current_exe().expect("current_exe");
    for (script, wanted) in [(WITH_TERMINAL, "1"), (WITHOUT_TERMINAL, "0")] {
        let out = std::process::Command::new(probe::PERL)
            .args(["-e", script, &probe::SYS_SETSID.to_string()])
            .args([probe::PERL, "-e", LAUNCH])
            .arg(&exe)
            .args([
                "--exact",
                "host::probe_mode",
                "--nocapture",
                "--quiet",
                "--test-threads=1",
                protocol::MARKER,
                "tty",
            ])
            .env(ACTION_VAR, ACTION)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run perl");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{text}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            text.lines()
                .any(|l| l == format!("boneli-isolation terminal {wanted}")),
            "{wanted}: {text}"
        );
    }
}
