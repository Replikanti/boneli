//! The harness of the shim's host tests: the shim binary under test, the
//! delegated cgroup, scratch directories, and an adapter whose pods have
//! the shim bound in, built as the adapter's own host tests build theirs
//! (ADR-042: the host's `/usr` as a layer, so a pod binds nothing of the
//! host).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

use boneli_app::{
    Broker, BrokerName, Command, ContainerName, ContainerSpec, ExecResult, Limits, Phase,
    PodLimits, RootfsRef, Sandbox, SandboxId, SandboxSpec, WorkspaceBytes,
};
use boneli_private_dir::remove_tree;
use boneli_sandbox_linux::{
    DEFAULT_LAYER_DISK_BUDGET, DEFAULT_TOTAL_LAYER_DISK_BUDGET, HostOverrides, LeasedRootfs,
    LinuxSandbox, LinuxSandboxConfig, Rootfs, RootfsError, SHIM_PATH,
};
use boneli_sys::Parent;
use boneli_workspace::MAGIC;

/// The shim binary the tests run, when set: CI names the static musl
/// build (ADR-050, D8). A relative path is taken from the workspace root.
pub const BINARY_VAR: &str = "BONELI_SHIM_BINARY";

/// Set to `self` in a delegated scope of the run's own (CLAUDE.md, "Host
/// tests"); the variable of `boneli-sys`'s harness.
const TEST_CGROUP_VAR: &str = "BONELI_SYS_TEST_CGROUP";

/// The name `Parent::vacate_and_delegate` moves the scope's processes to.
const LEAF: &str = "leaf";

/// What a line of [`report`] starts with.
pub const REPORT: &str = "boneli-shim test: ";

/// A hang bound for anything a test waits for.
pub const HANG: Duration = Duration::from_secs(120);

/// Writes one line to stderr past libtest's capture.
pub fn report(line: &str) {
    let _ = writeln!(std::io::stderr(), "{REPORT}{line}");
}

/// Where [`BINARY_VAR`]'s value `p` points: an absolute path as it is,
/// a relative one beneath the workspace root. Only a relative one needs
/// the source tree, which the floor guest does not have.
fn named_binary(p: &std::ffi::OsStr, root: impl FnOnce() -> PathBuf) -> PathBuf {
    let p = Path::new(p);
    if p.is_absolute() {
        return p.to_path_buf();
    }
    root().join(p)
}

/// The workspace root, from the source tree.
fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("the workspace root, for a relative BONELI_SHIM_BINARY")
}

#[test]
fn an_absolute_binary_needs_no_source_tree() {
    let absolute = named_binary("/w/target/release/boneli-shim".as_ref(), || {
        panic!("the source tree was read for an absolute path")
    });
    assert_eq!(absolute, Path::new("/w/target/release/boneli-shim"));
    let relative = named_binary("target/boneli-shim".as_ref(), || {
        PathBuf::from("/root-of-tree")
    });
    assert_eq!(relative, Path::new("/root-of-tree/target/boneli-shim"));
}

/// The shim binary: [`BINARY_VAR`], else cargo's build of this crate's
/// binary. The first call reports which one and whether it is static.
pub fn shim_binary() -> PathBuf {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY
        .get_or_init(|| {
            let (path, from) = match std::env::var_os(BINARY_VAR) {
                Some(p) if !p.is_empty() => (named_binary(&p, workspace_root), BINARY_VAR),
                _ => (
                    PathBuf::from(env!("CARGO_BIN_EXE_boneli-shim")),
                    "CARGO_BIN_EXE_boneli-shim",
                ),
            };
            let path = path
                .canonicalize()
                .unwrap_or_else(|e| panic!("the shim binary {}: {e}", path.display()));
            let kind = match crate::binary::elf_facts(&fs::read(&path).expect("read the shim")) {
                Ok(facts) if facts.is_static() => String::from("static"),
                Ok(facts) => format!("dynamic ({} needed)", facts.needed),
                Err(e) => format!("unreadable ELF: {e}"),
            };
            report(&format!(
                "shim binary from {from}: {}, {kind}",
                path.display()
            ));
            path
        })
        .clone()
}

/// The delegated parent of every test sandbox's cgroup, as in
/// `boneli-sys`'s harness: only with `BONELI_SYS_TEST_CGROUP=self`.
pub fn parent() -> Parent {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    let path = PATH.get_or_init(|| {
        let mode = std::env::var(TEST_CGROUP_VAR).unwrap_or_default();
        assert_eq!(
            mode, "self",
            "host tests need {TEST_CGROUP_VAR}=self in a delegated scope of their own \
             (systemd-run --user --scope -p Delegate=yes, CLAUDE.md \"Host tests\")"
        );
        let text = fs::read_to_string("/proc/self/cgroup").expect("read /proc/self/cgroup");
        let own = text
            .lines()
            .find_map(|l| l.strip_prefix("0::"))
            .expect("a cgroup v2 line");
        let own = Path::new("/sys/fs/cgroup").join(own.trim_start_matches('/'));
        if own.file_name().is_some_and(|n| n == LEAF) {
            let up = own.parent().expect("leaf/ has a parent");
            if Parent::open(up).is_ok() {
                return up.to_path_buf();
            }
        }
        let parent = Parent::vacate_and_delegate(&own)
            .unwrap_or_else(|e| panic!("delegate {}: {e}", own.display()));
        parent.path().to_path_buf()
    });
    Parent::open(path).unwrap_or_else(|e| panic!("open {}: {e}", path.display()))
}

/// The tasks in every cgroup under [`parent`] but `leaf/`, counted
/// recursively: what this binary's sandboxes hold.
pub fn sandbox_tasks() -> usize {
    fn count(dir: &Path) -> usize {
        let own = fs::read_to_string(dir.join("cgroup.threads"))
            .map(|t| t.lines().count())
            .unwrap_or(0);
        let below: usize = fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .map(|e| count(&e.path()))
            .sum();
        own + below
    }
    let parent = parent();
    fs::read_dir(parent.path())
        .expect("list the parent")
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()) && e.file_name() != LEAF)
        .map(|e| count(&e.path()))
        .sum()
}

/// The sandboxes of this binary: a test that counts what they hold takes
/// it exclusively, every other one shared.
static RUNS: RwLock<()> = RwLock::new(());

pub fn shared() -> RwLockReadGuard<'static, ()> {
    RUNS.read().unwrap_or_else(PoisonError::into_inner)
}

pub fn exclusive() -> RwLockWriteGuard<'static, ()> {
    RUNS.write().unwrap_or_else(PoisonError::into_inner)
}

/// Waits until `done` answers true; a hang fails the test.
pub fn until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + HANG;
    while !done() {
        assert!(
            Instant::now() < deadline,
            "{what} did not happen within {HANG:?}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A directory next to the test binary, on the target directory's file
/// system, of mode 0700, unique per process and call, removed on drop.
pub struct Scratch(PathBuf);

impl Scratch {
    pub fn new(tag: &str) -> Scratch {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let exe = std::env::current_exe().expect("current_exe");
        let dir = exe
            .parent()
            .expect("the test binary's directory")
            .canonicalize()
            .expect("resolve it")
            .join(format!("bshim-{tag}-{}-{n}", std::process::id()));
        remove_tree(&dir).expect("remove a leftover");
        fs::create_dir(&dir).expect("create the scratch directory");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        Scratch(dir)
    }

    pub fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }

    /// A copy of the shim binary at `rel`, mode 0755.
    pub fn shim(&self, rel: &str) -> PathBuf {
        let path = self.path(rel);
        fs::copy(shim_binary(), &path).expect("copy the shim");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod the shim");
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // Overlay leaves a `work/work` of mode 0.
        fn open_up(dir: &Path) {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o755));
            for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    open_up(&entry.path());
                }
            }
        }
        open_up(&self.0);
        if let Err(e) = remove_tree(&self.0) {
            let message = format!("{} left behind: {e}", self.0.display());
            if std::thread::panicking() {
                eprintln!("{message}");
            } else {
                panic!("{message}");
            }
        }
    }
}

/// A short directory for Unix sockets (`sun_path` holds 108 bytes), with
/// no symlink in its path, removed on drop.
pub struct SocketDir(pub PathBuf);

impl SocketDir {
    pub fn new() -> SocketDir {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().canonicalize().expect("the temp dir");
        let dir = base.join(format!(
            "bshim-sock-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).expect("the socket's directory");
        SocketDir(dir)
    }

    /// A listening socket `<name>.sock` here, and its path as a string.
    pub fn listen(&self, name: &str) -> (UnixListener, String) {
        let path = self.0.join(format!("{name}.sock"));
        let listener = UnixListener::bind(&path).expect("bind");
        (listener, path.to_str().expect("a UTF-8 path").to_string())
    }
}

impl Drop for SocketDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A rootfs source over the directories the test made.
struct TestRootfs {
    images: BTreeMap<String, Vec<PathBuf>>,
}

struct TestLease {
    layers: Vec<PathBuf>,
}

impl Rootfs for TestRootfs {
    fn lease(&self, rootfs: &RootfsRef) -> Result<Box<dyn LeasedRootfs>, RootfsError> {
        let layers = self
            .images
            .get(rootfs.as_str())
            .ok_or_else(|| format!("no root filesystem {:?}", rootfs.as_str()))?;
        Ok(Box::new(TestLease {
            layers: layers.clone(),
        }))
    }
}

impl LeasedRootfs for TestLease {
    fn layers(&self) -> &[PathBuf] {
        &self.layers
    }

    fn pin_descriptors(&self) -> Result<Vec<OwnedFd>, RootfsError> {
        let mut pins = Vec::new();
        for layer in &self.layers {
            pins.push(fs::File::open(layer)?.into());
        }
        Ok(pins)
    }
}

/// Where this test binary is inside a container.
pub const PROBE: &str = "/probe";

/// The probe action of a re-executed test binary.
pub const ACTION_VAR: &str = "BONELI_SHIM_PROBE";

/// The base layer of a test image: `usr` as a symlink to the root, which
/// the host's `/usr` is a layer of; this binary at [`PROBE`]; what name
/// lookups and the dynamic loader read; and an `/etc/passwd`.
fn base_layer(dir: &Path) {
    fs::create_dir_all(dir.join("etc")).expect("mkdir etc");
    symlink(".", dir.join("usr")).expect("symlink usr");
    fs::write(dir.join("etc/nsswitch.conf"), "hosts: files dns\n").expect("nsswitch.conf");
    fs::write(dir.join("etc/passwd"), "root:x:0:0::/:/bin/sh\n").expect("passwd");
    if let Ok(cache) = fs::read("/etc/ld.so.cache") {
        fs::write(dir.join("etc/ld.so.cache"), cache).expect("copy ld.so.cache");
    }
    let exe = std::env::current_exe().expect("current_exe");
    let probe = dir.join(PROBE.trim_start_matches('/'));
    if fs::hard_link(&exe, &probe).is_err() {
        fs::copy(&exe, &probe).expect("copy the probe");
    }
}

/// An adapter on this host with the shim, and two images, `rootfs-1` and
/// `rootfs-2`.
pub struct Host {
    pub adapter: LinuxSandbox,
    /// After the adapter, whose root lies in it.
    _scratch: Scratch,
}

/// The overrides every host test of the adapter but the preflight's sets
/// (ADR-042 D9): supplementary groups, module autoload, `F` interpreters
/// and Yama's scope (ADR-060) are this host's, not the shim's concern.
fn overrides() -> HostOverrides {
    HostOverrides {
        allow_runner_swap: false,
        allow_module_autoload: true,
        allow_supplementary_groups: true,
        allow_binfmt_interpreters: true,
        allow_ext4_fast_commit: false,
        allow_yama_ptrace_scope: true,
    }
}

impl Host {
    pub fn new(tag: &str) -> Host {
        let scratch = Scratch::new(tag);
        let base = scratch.path("base");
        fs::create_dir(&base).expect("mkdir base");
        base_layer(&base);
        let mut images = BTreeMap::new();
        for n in [1, 2] {
            let own = scratch.path(&format!("image-{n}"));
            fs::create_dir(&own).expect("mkdir image");
            fs::write(own.join("image"), format!("{n}\n")).expect("the image file");
            images.insert(
                format!("rootfs-{n}"),
                vec![PathBuf::from("/usr"), base.clone(), own],
            );
        }
        let shim = scratch.shim("shim");
        let adapter = LinuxSandbox::new(LinuxSandboxConfig {
            parent: parent(),
            root: scratch.path("root"),
            rootfs: Box::new(TestRootfs { images }),
            host: overrides(),
            shim: Some(shim),
            layer_disk_budget: DEFAULT_LAYER_DISK_BUDGET,
            total_layer_disk_budget: DEFAULT_TOTAL_LAYER_DISK_BUDGET,
        })
        .unwrap_or_else(|e| panic!("new: {e}"));
        Host {
            adapter,
            _scratch: scratch,
        }
    }

    pub fn pod(&self, spec: &SandboxSpec) -> SandboxId {
        self.adapter
            .create(spec)
            .unwrap_or_else(|e| panic!("create: {e}"))
    }

    pub fn run(&self, id: &SandboxId, command: &Command) -> ExecResult {
        self.run_for(id, command, WALL_MS)
    }

    pub fn run_for(&self, id: &SandboxId, command: &Command, wall_ms: u64) -> ExecResult {
        self.run_limited(id, command, wall_ms, 1 << 20)
    }

    /// An exec with `output_bytes` per stream.
    pub fn run_limited(
        &self,
        id: &SandboxId,
        command: &Command,
        wall_ms: u64,
        output_bytes: u64,
    ) -> ExecResult {
        let limits = Limits {
            wall_ms,
            output_bytes,
        };
        self.adapter
            .exec(id, command, &limits)
            .unwrap_or_else(|e| panic!("exec of {command:?}: {e}"))
    }
}

/// The wall limit of a command that is to end by itself: a hang bound.
pub const WALL_MS: u64 = 120_000;

pub fn container_name(text: &str) -> ContainerName {
    ContainerName::parse(text).expect("a valid name")
}

fn container(name: &str, rootfs: &str) -> ContainerSpec {
    ContainerSpec {
        name: container_name(name),
        rootfs: RootfsRef::new(rootfs.to_string()),
    }
}

/// 256 MiB, 64 tasks, one CPU, small storage.
fn pod_limits() -> PodLimits {
    PodLimits {
        memory_bytes: 256 << 20,
        processes: 64,
        cpu_millis: 1_000,
        workspace_bytes: 16 << 20,
        workspace_inodes: 1_000,
        tmp_bytes: 16 << 20,
        shm_bytes: 4 << 20,
    }
}

/// One container, `app`, with an empty workspace and these brokers.
pub fn spec(brokers: Vec<Broker>) -> SandboxSpec {
    SandboxSpec {
        phase: Phase::Agent,
        containers: vec![container("app", "rootfs-1")],
        workspace: WorkspaceBytes::new(MAGIC.to_vec()),
        dependencies: vec![],
        brokers,
        limits: pod_limits(),
        user: 1000,
    }
}

/// [`spec`] with a second container, `db`.
pub fn two(brokers: Vec<Broker>) -> SandboxSpec {
    SandboxSpec {
        containers: vec![container("app", "rootfs-1"), container("db", "rootfs-2")],
        ..spec(brokers)
    }
}

pub fn broker(name: &str, socket: String) -> Broker {
    Broker {
        name: BrokerName::parse(name).expect("a valid name"),
        socket,
    }
}

/// `program args` in `app`, with a `PATH`.
pub fn command(program: &str, args: &[&str]) -> Command {
    Command {
        container: container_name("app"),
        program: program.to_string(),
        args: args.iter().map(|a| (*a).to_string()).collect(),
        environment: vec![(String::from("PATH"), String::from("/usr/bin:/bin"))],
    }
}

/// `command` run through the shim with `forwards` (`broker=port`).
pub fn shimmed(forwards: &[&str], inner: &Command) -> Command {
    let mut args = Vec::new();
    for f in forwards {
        args.push(String::from("--forward"));
        args.push((*f).to_string());
    }
    args.push(String::from("--"));
    args.push(inner.program.clone());
    args.extend(inner.args.iter().cloned());
    Command {
        program: SHIM_PATH.to_string(),
        args,
        ..inner.clone()
    }
}

pub fn sh(script: &str) -> Command {
    command("/bin/sh", &["-c", script])
}

pub fn perl(script: &str) -> Command {
    command("/usr/bin/perl", &["-e", script])
}

/// This binary inside the pod as a probe for `action`.
pub fn probe(action: &str, env: &[(&str, &str)]) -> Command {
    let mut command = command(
        PROBE,
        &["--exact", "probe::probe_mode", "--nocapture", "--quiet"],
    );
    command
        .environment
        .push((ACTION_VAR.to_string(), action.to_string()));
    for (k, v) in env {
        command
            .environment
            .push(((*k).to_string(), (*v).to_string()));
    }
    command
}

/// The output as text.
pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Stdout and stderr of a result, for a failure message.
pub fn shown(out: &ExecResult) -> String {
    format!(
        "{:?}\n--- stdout\n{}--- stderr\n{}",
        out.status,
        text(&out.stdout),
        text(&out.stderr)
    )
}

/// `command` run through the shim with `--relay-output` and `forwards`
/// (ADR-062).
pub fn relayed(forwards: &[&str], inner: &Command) -> Command {
    let mut command = shimmed(forwards, inner);
    command.args.insert(0, String::from("--relay-output"));
    command
}

/// [`shimmed`], or [`relayed`] when `relay`.
pub fn shimmed_with(relay: bool, forwards: &[&str], inner: &Command) -> Command {
    if relay {
        relayed(forwards, inner)
    } else {
        shimmed(forwards, inner)
    }
}

/// Yama's `ptrace_scope` on this host, which a pod shares; `none` without
/// Yama.
pub fn yama_scope() -> String {
    match fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope") {
        Ok(text) => text.trim_end().to_string(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::from("none"),
        Err(e) => panic!("read Yama's scope: {e}"),
    }
}
