//! The host tests of the adapter (ADR-042): pods on this host, started in a
//! delegated scope (CLAUDE.md, "Host tests"). They are unit tests, not an
//! integration target, because the faults they inject exist only under
//! `cfg(test)` ([`crate::faults`]) and an integration target could reach
//! them only through a feature of this crate, which the architecture check
//! allows no crate to enable on itself.
//!
//! A container's root is the host's `/usr`, as a read-only layer of its own
//! under a generated base layer whose `usr` is a symlink to the root. So a
//! pod of these tests has no host bind at all, and what it runs are the
//! host's own programs: `sh`, `unshare`, `getent`, and `perl` where a
//! program must make a system call of its own (a libtest binary has
//! threads, so it is refused `clone3` as well, and Rust needs `unsafe` for
//! a raw call). `probe` re-runs this binary inside for what std can do.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use boneli_app::{
    Command, ContainerName, ContainerSpec, ExecResult, ExitStatus, LayerRef, Limits, Phase,
    PodLimits, RelativePath, RootfsRef, Sandbox, SandboxError, SandboxId, SandboxSpec,
    ServiceRefusals, TreePath, WorkspaceBytes, WorkspaceExport,
};
use boneli_private_dir::remove_tree;
use boneli_sys::Parent;
use boneli_workspace::{DEFAULT_MAX_NODES, Kind, MAGIC};

use crate::tree::Workspace;
use crate::{
    DEFAULT_LAYER_DISK_BUDGET, DEFAULT_TOTAL_LAYER_DISK_BUDGET, HostOverrides, LeasedRootfs,
    LinuxSandbox, LinuxSandboxConfig, Rootfs, RootfsError,
};

mod contract;
mod isolation;
mod lifecycle;
mod network;
mod outcomes;
mod preflight;
mod probe;
mod storage;
mod timing;

/// Set to `self` when the run has a delegated scope of its own (CLAUDE.md,
/// "Host tests"); the same variable as `boneli-sys`'s harness.
const TEST_CGROUP_VAR: &str = "BONELI_SYS_TEST_CGROUP";

/// The name `Parent::vacate_and_delegate` moves the scope's processes to.
const LEAF: &str = "leaf";

/// The overrides of the host tests (ADR-042 D9, STOP 1 decision 3 of #8):
/// the dev host and the CI runners have supplementary groups, the dev host
/// has no `install` lines for the classifiers, a host may have an
/// interpreter registered with `F`, and the dev host and the floor guest
/// have Yama's scope at 0 (ADR-060). Not the runner's swap, which every
/// host here can turn off. `preflight_matches_this_host` checks the verdict
/// without them.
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

/// The wall limit of a command that is to end by itself: a hang bound.
const WALL_MS: u64 = 120_000;

/// What a line of [`report`] starts with.
const REPORT: &str = "boneli-sandbox-linux test: ";

/// Writes one line to stderr past libtest's capture.
fn report(line: &str) {
    let _ = writeln!(std::io::stderr(), "{REPORT}{line}");
}

/// The run's own cgroup, from `/proc/self/cgroup`.
fn own_cgroup() -> PathBuf {
    crate::config::runner_cgroup().expect("the run's own cgroup")
}

/// The delegated parent of every test pod's cgroup, as in `boneli-sys`'s
/// harness: only with `BONELI_SYS_TEST_CGROUP=self`, so a terminal's cgroup
/// is never reorganized.
fn parent() -> Parent {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    let path = PATH.get_or_init(|| {
        let mode = std::env::var(TEST_CGROUP_VAR).unwrap_or_default();
        assert_eq!(
            mode, "self",
            "host tests need {TEST_CGROUP_VAR}=self in a delegated scope of their own \
             (systemd-run --user --scope -p Delegate=yes, CLAUDE.md \"Host tests\")"
        );
        let own = own_cgroup();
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

/// The pods of this binary: a test that measures or counts holds it
/// exclusively, every other one shared.
static RUNS: RwLock<()> = RwLock::new(());

fn shared() -> RwLockReadGuard<'static, ()> {
    RUNS.read().unwrap_or_else(PoisonError::into_inner)
}

fn exclusive() -> RwLockWriteGuard<'static, ()> {
    RUNS.write().unwrap_or_else(PoisonError::into_inner)
}

/// Set to a test's name in the process [`isolated`] runs it in.
const ISOLATED_VAR: &str = "BONELI_SANDBOX_LINUX_ISOLATED";

/// For a test that counts what its process holds, or that leaves something
/// in it: runs the test `name` again in a process of its own, and returns
/// false; true in that process.
fn isolated(name: &str) -> bool {
    isolated_with(name, ":")
}

/// [`isolated`], after the shell command `before` in that process.
fn isolated_with(name: &str, before: &str) -> bool {
    isolated_in(name, name, before)
}

/// [`isolated`] for one `case` of a test, which runs its cases in processes
/// of their own, one after another.
fn isolated_as(name: &str, case: &str) -> bool {
    isolated_in(name, &format!("{name} {case}"), ":")
}

fn isolated_in(name: &str, marker: &str, before: &str) -> bool {
    match std::env::var(ISOLATED_VAR) {
        Ok(case) if case == marker => return true,
        // Another case's process.
        Ok(case) if case.split(' ').next() == Some(name) => return false,
        _ => {}
    }
    // Before the child, which would otherwise move this process's cgroup.
    drop(parent());
    let exe = std::env::current_exe().expect("current_exe");
    let out = std::process::Command::new("/bin/sh")
        .args(["-c", &format!("{before} && exec \"$0\" \"$@\"")])
        .arg(exe)
        .args([
            "--exact",
            name,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(ISOLATED_VAR, marker)
        .output()
        .expect("run the test alone");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{name} alone: {}\n{text}", out.status);
    assert!(text.contains("1 passed"), "{name} did not run:\n{text}");
    for line in text.lines().filter(|l| l.contains(REPORT)) {
        let _ = writeln!(std::io::stderr(), "{line}");
    }
    false
}

/// A directory next to the test binary, on the target directory's file
/// system, of mode 0700, unique per process and call, removed on drop. A
/// tree left behind fails the test that made it.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let exe = std::env::current_exe().expect("current_exe");
        let dir = exe
            .parent()
            .expect("the test binary's directory")
            .canonicalize()
            .expect("resolve it")
            .join(format!("bslh-{tag}-{}-{n}", std::process::id()));
        // A run that was killed may have had this process id.
        remove_tree(&dir).expect("remove a leftover");
        fs::create_dir(&dir).expect("create the scratch directory");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        Scratch(dir)
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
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

/// What a test sees of the leases its adapter took.
#[derive(Debug, Default)]
struct Leases {
    live: usize,
    taken: usize,
    /// For every lease that was dropped: which of `watched` still existed.
    alive_at_drop: Vec<Vec<i32>>,
    /// Processes to look for when a lease is dropped.
    watched: Vec<i32>,
}

type SharedLeases = Arc<Mutex<Leases>>;

fn leases(shared: &SharedLeases) -> std::sync::MutexGuard<'_, Leases> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A rootfs source over directories the test made; one it does not know is
/// an error.
struct TestRootfs {
    images: BTreeMap<String, Vec<PathBuf>>,
    leases: SharedLeases,
}

struct TestLease {
    layers: Vec<PathBuf>,
    leases: SharedLeases,
}

impl Rootfs for TestRootfs {
    fn lease(&self, rootfs: &RootfsRef) -> Result<Box<dyn LeasedRootfs>, RootfsError> {
        let layers = self
            .images
            .get(rootfs.as_str())
            .ok_or_else(|| format!("no root filesystem {:?}", rootfs.as_str()))?;
        let mut shared = leases(&self.leases);
        shared.live += 1;
        shared.taken += 1;
        Ok(Box::new(TestLease {
            layers: layers.clone(),
            leases: Arc::clone(&self.leases),
        }))
    }
}

impl LeasedRootfs for TestLease {
    fn layers(&self) -> &[PathBuf] {
        &self.layers
    }

    fn pin_descriptors(&self) -> Result<Vec<OwnedFd>, RootfsError> {
        // What a pin is made of does not matter here; boneli-sys tests that
        // an anchor holds exactly its pins.
        let mut pins = Vec::new();
        for layer in &self.layers {
            pins.push(fs::File::open(layer)?.into());
        }
        Ok(pins)
    }
}

impl Drop for TestLease {
    fn drop(&mut self) {
        let mut shared = leases(&self.leases);
        shared.live -= 1;
        let alive = shared
            .watched
            .iter()
            .copied()
            .filter(|pid| Path::new(&format!("/proc/{pid}")).exists())
            .collect();
        shared.alive_at_drop.push(alive);
    }
}

/// Where this test binary is inside a container.
const PROBE: &str = "/probe";

/// The probe action of a re-executed test binary.
const ACTION_VAR: &str = "BONELI_SANDBOX_LINUX_PROBE";

/// The probe mode of this binary; a no-op in a normal test run.
#[test]
fn probe_mode() {
    match std::env::var_os(ACTION_VAR) {
        Some(action) if action == isolation::ACTION => isolation::probe_main(),
        Some(action) => probe::main(&action.to_string_lossy()),
        None => {}
    }
}

/// The base layer of a test image: `usr` as a symlink to the root, which the
/// host's `/usr` is a layer of; this binary at [`PROBE`]; and what name
/// lookups and the dynamic loader read.
fn base_layer(dir: &Path) {
    fs::create_dir_all(dir.join("etc")).expect("mkdir etc");
    symlink(".", dir.join("usr")).expect("symlink usr");
    fs::write(dir.join("etc/nsswitch.conf"), "hosts: files dns\n").expect("nsswitch.conf");
    if let Ok(cache) = fs::read("/etc/ld.so.cache") {
        fs::write(dir.join("etc/ld.so.cache"), cache).expect("copy ld.so.cache");
    }
    let exe = std::env::current_exe().expect("current_exe");
    let probe = dir.join(PROBE.trim_start_matches('/'));
    if fs::hard_link(&exe, &probe).is_err() {
        fs::copy(&exe, &probe).expect("copy the probe");
    }
}

/// An adapter on this host, with two images: `rootfs-1` and `rootfs-2`,
/// which differ in the file `/image`.
struct Host {
    adapter: LinuxSandbox,
    leases: SharedLeases,
    /// After the adapter, whose root lies in it unless the test chose
    /// another.
    scratch: Scratch,
    /// The adapter's root.
    root: PathBuf,
    broker: OnceLock<(SocketDir, UnixListener)>,
}

impl Host {
    fn new(tag: &str) -> Host {
        Host::with_images(tag, |_, images| images)
    }

    /// With `change` made to the images, given the scratch directory.
    fn with_images(
        tag: &str,
        change: impl FnOnce(&Scratch, BTreeMap<String, Vec<PathBuf>>) -> BTreeMap<String, Vec<PathBuf>>,
    ) -> Host {
        Host::under(tag, parent(), change)
    }

    /// An adapter with the shim that `shim` makes in the scratch directory
    /// (ADR-050).
    fn with_shim(tag: &str, shim: impl FnOnce(&Scratch) -> PathBuf) -> Host {
        Host::build(tag, parent(), |_, images| images, shim)
    }

    /// [`Host::with_images`], with the pods' cgroups under `parent`.
    fn under(
        tag: &str,
        parent: Parent,
        change: impl FnOnce(&Scratch, BTreeMap<String, Vec<PathBuf>>) -> BTreeMap<String, Vec<PathBuf>>,
    ) -> Host {
        Host::build(tag, parent, change, |_| PathBuf::new())
    }

    /// [`Host::under`] with a shim, unless `shim` returns an empty path.
    fn build(
        tag: &str,
        parent: Parent,
        change: impl FnOnce(&Scratch, BTreeMap<String, Vec<PathBuf>>) -> BTreeMap<String, Vec<PathBuf>>,
        shim: impl FnOnce(&Scratch) -> PathBuf,
    ) -> Host {
        Host::build_at(
            tag,
            parent,
            change,
            shim,
            None,
            DEFAULT_LAYER_DISK_BUDGET,
            DEFAULT_TOTAL_LAYER_DISK_BUDGET,
        )
    }

    /// An adapter whose sealed layers have the disk budget `budget`
    /// (ADR-064), with its root at `root`, a path that does not exist yet,
    /// or in the scratch directory.
    fn with_disk(tag: &str, root: Option<PathBuf>, budget: u64) -> Host {
        Host::with_total_at(tag, root, budget, DEFAULT_TOTAL_LAYER_DISK_BUDGET)
    }

    /// An adapter whose sealed layers have the disk budget `layer` each and
    /// `total` together (ADR-073), with its root in the scratch directory.
    fn with_total(tag: &str, layer: u64, total: u64) -> Host {
        Host::with_total_at(tag, None, layer, total)
    }

    /// [`Host::with_total`] with its root at `root`, a path that does not
    /// exist yet, or in the scratch directory.
    fn with_total_at(tag: &str, root: Option<PathBuf>, layer: u64, total: u64) -> Host {
        Host::build_at(
            tag,
            parent(),
            |_, images| images,
            |_| PathBuf::new(),
            root,
            layer,
            total,
        )
    }

    /// [`Host::build`] with the root at `root`, or in the scratch directory,
    /// the layer disk budget `budget` and the total layer disk budget
    /// `total`.
    fn build_at(
        tag: &str,
        parent: Parent,
        change: impl FnOnce(&Scratch, BTreeMap<String, Vec<PathBuf>>) -> BTreeMap<String, Vec<PathBuf>>,
        shim: impl FnOnce(&Scratch) -> PathBuf,
        root: Option<PathBuf>,
        budget: u64,
        total: u64,
    ) -> Host {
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
        let images = change(&scratch, images);
        let shim = Some(shim(&scratch)).filter(|p| !p.as_os_str().is_empty());
        let shared = SharedLeases::default();
        let root = root.unwrap_or_else(|| scratch.path("root"));
        let adapter = LinuxSandbox::new(LinuxSandboxConfig {
            parent,
            root: root.clone(),
            rootfs: Box::new(TestRootfs {
                images,
                leases: Arc::clone(&shared),
            }),
            host: overrides(),
            shim,
            layer_disk_budget: budget,
            total_layer_disk_budget: total,
        })
        .unwrap_or_else(|e| panic!("new: {e}"));
        Host {
            adapter,
            leases: shared,
            scratch,
            root,
            broker: OnceLock::new(),
        }
    }

    /// The path of a listening Unix socket on the host.
    fn broker_socket(&self) -> String {
        let (dir, _) = self.broker.get_or_init(|| {
            let dir = SocketDir::new();
            let listener = UnixListener::bind(dir.0.join("b.sock")).expect("bind");
            (dir, listener)
        });
        let socket = dir.0.join("b.sock");
        socket.to_str().expect("a UTF-8 path").to_string()
    }

    fn pod(&self, spec: &SandboxSpec) -> SandboxId {
        self.adapter
            .create(spec)
            .unwrap_or_else(|e| panic!("create: {e}"))
    }

    fn run(&self, id: &SandboxId, command: &Command) -> ExecResult {
        self.adapter
            .exec(id, command, &limits())
            .unwrap_or_else(|e| panic!("exec of {command:?}: {e}"))
    }

    /// `sh -c script` in the first container, which must exit 0.
    fn sh(&self, id: &SandboxId, script: &str) -> String {
        self.sh_in(id, "app", script)
    }

    fn sh_in(&self, id: &SandboxId, container: &str, script: &str) -> String {
        let out = self.run(id, &sh_in(container, script));
        assert_eq!(
            out.status,
            ExitStatus::Code(0),
            "{script}\n--- stdout\n{}--- stderr\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// The file `file` of the pod's cgroup.
    fn cgroup_file(&self, id: &SandboxId, file: &str) -> String {
        let path = self.cgroup(id).join(file);
        fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
    }

    fn cgroup(&self, id: &SandboxId) -> PathBuf {
        let pod = self.adapter.pod(id).expect("a live pod");
        pod.cgroup_path().expect("a live cgroup")
    }

    /// The tasks of the pod: one per container at rest.
    fn tasks(&self, id: &SandboxId) -> usize {
        self.cgroup_file(id, "cgroup.threads").lines().count()
    }

    /// The pod's anchors' pids.
    fn anchors(&self, id: &SandboxId) -> Vec<i32> {
        self.adapter.pod(id).expect("a live pod").anchor_pids()
    }

    /// The entries of the adapter's pod directory.
    fn pod_dirs(&self) -> usize {
        fs::read_dir(self.root.join("pods"))
            .expect("list the pod directories")
            .count()
    }

    /// The entries of the adapter's layer directory.
    fn layer_dirs(&self) -> usize {
        fs::read_dir(self.root.join("layers"))
            .expect("list the layer directories")
            .count()
    }
}

impl Sandbox for Host {
    fn create(&self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        self.adapter.create(spec)
    }

    fn exec(
        &self,
        id: &SandboxId,
        command: &Command,
        limits: &Limits,
    ) -> Result<ExecResult, SandboxError> {
        self.adapter.exec(id, command, limits)
    }

    fn start(&self, id: &SandboxId, command: &Command) -> Result<(), SandboxError> {
        self.adapter.start(id, command)
    }

    fn service_refusals(&self, id: &SandboxId) -> Result<Vec<ServiceRefusals>, SandboxError> {
        self.adapter.service_refusals(id)
    }

    fn copy_out(&self, id: &SandboxId, path: &RelativePath) -> Result<Vec<u8>, SandboxError> {
        self.adapter.copy_out(id, path)
    }

    fn export(&self, id: &SandboxId) -> Result<Vec<u8>, SandboxError> {
        self.adapter.export(id)
    }

    fn export_with_skipped(&self, id: &SandboxId) -> Result<WorkspaceExport, SandboxError> {
        self.adapter.export_with_skipped(id)
    }

    fn seal(&self, id: &SandboxId, paths: &[RelativePath]) -> Result<LayerRef, SandboxError> {
        self.adapter.seal(id, paths)
    }

    fn release(&self, layer: &LayerRef) -> Result<(), SandboxError> {
        self.adapter.release(layer)
    }

    fn destroy(&self, id: &SandboxId) -> Result<(), SandboxError> {
        self.adapter.destroy(id)
    }
}

/// A short directory for a Unix socket: `sun_path` holds 108 bytes, less
/// than a path below the target directory may take. Its path has no
/// symlink, which a broker's must not.
struct SocketDir(PathBuf);

impl SocketDir {
    fn new() -> SocketDir {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().canonicalize().expect("the temp dir");
        let dir = base.join(format!(
            "bsl-sock-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).expect("the socket's directory");
        SocketDir(dir)
    }
}

impl Drop for SocketDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn limits() -> Limits {
    Limits {
        wall_ms: WALL_MS,
        output_bytes: 1 << 20,
    }
}

fn name(text: &str) -> ContainerName {
    ContainerName::parse(text).expect("a valid name")
}

fn path(text: &str) -> RelativePath {
    RelativePath::parse(text).expect("a valid path")
}

fn container(container: &str, rootfs: &str) -> ContainerSpec {
    ContainerSpec {
        name: name(container),
        rootfs: RootfsRef::new(rootfs.to_string()),
    }
}

/// 256 MiB, 64 tasks, one CPU, and 56 MiB of storage for two containers.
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

/// One container, `app`, with an empty workspace, for the agent phase.
fn spec() -> SandboxSpec {
    SandboxSpec {
        phase: Phase::Agent,
        containers: vec![container("app", "rootfs-1")],
        workspace: WorkspaceBytes::new(MAGIC.to_vec()),
        dependencies: vec![],
        brokers: vec![],
        limits: pod_limits(),
        user: 1000,
    }
}

/// [`spec`] with a second container, `db`.
fn two() -> SandboxSpec {
    SandboxSpec {
        containers: vec![container("app", "rootfs-1"), container("db", "rootfs-2")],
        ..spec()
    }
}

fn command(program: &str, args: &[&str]) -> Command {
    Command {
        container: name("app"),
        program: program.to_string(),
        args: args.iter().map(|a| (*a).to_string()).collect(),
        environment: vec![(String::from("PATH"), String::from("/usr/bin:/bin"))],
    }
}

fn sh(script: &str) -> Command {
    command("/bin/sh", &["-c", script])
}

fn sh_in(container: &str, script: &str) -> Command {
    Command {
        container: name(container),
        ..sh(script)
    }
}

/// A perl one-liner with what a raw call needs: no module is loaded.
fn perl(script: &str) -> Command {
    command("/usr/bin/perl", &["-e", script])
}

/// This binary inside `container` as a probe for `action`.
fn probe_in(container: &str, action: &str, env: &[(&str, &str)]) -> Command {
    let mut command = Command {
        container: name(container),
        ..command(
            PROBE,
            &["--exact", "host::probe_mode", "--nocapture", "--quiet"],
        )
    };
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

/// A workspace of these files, all regular and not executable.
fn workspace(files: &[(&str, &[u8])]) -> WorkspaceBytes {
    let sorted: BTreeMap<&[u8], &[u8]> = files.iter().map(|(p, d)| (p.as_bytes(), *d)).collect();
    let entries = sorted.into_iter().map(|(p, d)| {
        (
            TreePath::parse(p).expect("a valid path"),
            Kind::File,
            d.to_vec(),
        )
    });
    let workspace = Workspace::from_sorted(entries, DEFAULT_MAX_NODES).expect("a valid workspace");
    WorkspaceBytes::new(workspace.encode())
}

/// The detail of a `Failed`.
fn detail<T: std::fmt::Debug>(result: Result<T, SandboxError>) -> String {
    match result {
        Err(SandboxError::Failed { detail, .. }) => detail,
        other => panic!("expected Failed, got {other:?}"),
    }
}

/// Waits until `done` answers true; a hang fails the test.
fn until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(WALL_MS);
    while !done() {
        assert!(
            std::time::Instant::now() < deadline,
            "{what} did not happen within {WALL_MS} ms"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}
