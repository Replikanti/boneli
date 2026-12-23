//! What the two pod targets of this crate share: `boneli_acceptance_sandbox`
//! (`tests/sandbox.rs`, the no-model pod tests, in `oci-acceptance`) and
//! `boneli_acceptance_claude_code` (`tests/claude_code.rs`, the live run
//! of the Claude Code adapter, by hand). No test lives here: everything
//! the live run uses that can run without the real API is exercised by
//! the pod tests first (ADR-053, part 3b).
//!
//! - this module: the pod's root filesystem from `boneli-oci`, the
//!   delegated cgroup parent, scratch directories, `node:22`, the sandbox
//!   with the static shim, the `file://` fixture repository and its
//!   `GitCli`, an evidence store in memory and the pinned binary;
//! - [`egress`]: the real `boneli-egress` on a socket of its own, and
//!   `RecordedEgress`, the `Egress` port over it (ADR-072, D8);
//! - [`tally`]: the socket directory of the rig's `UnixTally`, the runner's
//!   `Tally` adapter (`boneli-tally-socket`, ADR-072 D12, ADR-112);
//! - [`env_builder`]: the env builder's rig on the real adapters, run by
//!   the live test with the real agent and by the sandbox target with a
//!   scripted one (ADR-072, part 9);
//! - [`case_inputs`]: the by-hand contamination probe's inputs
//!   (`bench::probe_cases`, ADR-115 D4);
//! - [`plants`]: the placeholder plants of the instruction-source checks;
//! - [`live`]: the live jobs, what they print and what they assert, run
//!   on the real API by `claude_code.rs` and on the fake one by the
//!   sandbox target's check T11.
#![allow(dead_code)]

pub mod bench;
pub mod case_inputs;
pub mod egress;
pub mod env_builder;
pub mod live;
pub mod plants;
pub mod private_file;
pub mod tally;

use std::fs;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::Instant;

use boneli_agent_claude_code::{Pin, VERSION};
use boneli_app::{
    BranchName, CheckoutId, CommitInfo, ContainerName, Evidence, EvidenceError, Git, GitError,
    ImageOrigin, ImageRef, ImageStore, Refusals, RelativePath, RepoUrl, RootfsRef, TreePath,
    TreePathProblem,
};
use boneli_domain::{CommitSha, EvidenceRef, Patch, UnreadablePath};
use boneli_git_cli::{GitCli, GitCliConfig, Transports};
use boneli_https::{ConnectOptions, Dial, Roots, Sha256, Stream, TlsConfig};
use boneli_oci::{
    AgentExemption, AgentPin, CONNECT_TIMEOUT, HANDSHAKE_TIMEOUT, IO_TIMEOUT, OciImageStore,
    SignaturePolicy, StoreConfig, TlsDial,
};
use boneli_sandbox_linux::{
    DEFAULT_LAYER_DISK_BUDGET, DEFAULT_TOTAL_LAYER_DISK_BUDGET, HostOverrides, LeasedRootfs,
    LinuxSandbox, LinuxSandboxConfig, Rootfs, RootfsError,
};
use boneli_sys::Parent;
use boneli_workspace::{DEFAULT_MAX_NODES, Kind, PathRule, Workspace};

/// `library/node:22`, the index boneli-oci's acceptance pins (measured
/// 2026-11-16, ADR-009).
pub const NODE: &str = "sha256:e13726ca604184d7a91fcacab1fc09eefd642dc28e79ac34e85540dd93b78cfb";

/// `library/postgres:17`, the index boneli-oci's acceptance pins (measured
/// 2026-11-16, ADR-009).
pub const POSTGRES: &str =
    "sha256:0d938e975177bef9f1f61f3f9dbcf2e0aa0a139568f66d3415ed8892eb97f6ac";

/// The operator's catalogue of the acceptance (ADR-072, D2): the images an
/// agent's configuration may name, as repository and digest on
/// `docker.io`. The store pins these pairs as part of [`BENCH_CATALOGUE`]
/// (ADR-072, D15), so the loader's catalogue and the store's pins come
/// from one list.
pub const AGENT_CATALOGUE: [(&str, &str); 2] =
    [("library/node", NODE), ("library/postgres", POSTGRES)];

/// `library/node:24`, the index `replicas/documenso.toml` pins (ADR-068).
pub const DOCUMENSO_NODE: &str =
    "sha256:9a870218441ce75f25e49dff2ab2a8eefd47004b77da810b4b51986adf4cffcc";

/// `library/postgres:15`, the index `replicas/documenso.toml` pins
/// (ADR-068).
pub const DOCUMENSO_POSTGRES: &str =
    "sha256:868b5ee219026c0f34c99d696d4494ccb3705cf1a18bed1e0b9de64d9c011ccd";

/// The catalogue of the onboarding benchmark (#15, ADR-078): the
/// acceptance's [`AGENT_CATALOGUE`] and Documenso's own node and postgres,
/// so an agent's configuration of either public replica names only images
/// of the catalogue. `bench_catalogue_matches_the_replicas` checks every
/// digest against the one `replicas/*.toml` pins.
pub const BENCH_CATALOGUE: [(&str, &str); 4] = [
    AGENT_CATALOGUE[0],
    AGENT_CATALOGUE[1],
    ("library/node", DOCUMENSO_NODE),
    ("library/postgres", DOCUMENSO_POSTGRES),
];

/// [`BENCH_CATALOGUE`] as the store's agent pins (ADR-072, D15): the store
/// pins the whole catalogue, so a warm pull of any image an agent's
/// configuration may name makes no registry request, whichever of the two
/// catalogues the loader holds it to.
pub fn agent_pins() -> Vec<AgentPin> {
    BENCH_CATALOGUE
        .iter()
        .map(|(repository, digest)| AgentPin {
            registry: String::from("docker.io"),
            repository: String::from(*repository),
            digest: String::from(*digest),
        })
        .collect()
}

/// The variable that names the shim binary, as in the shim's own host
/// tests (ADR-050, D8).
pub const SHIM_VAR: &str = "BONELI_SHIM_BINARY";

/// The variable that names the pinned Claude Code binary.
pub const BINARY_VAR: &str = "BONELI_CLAUDE_CODE_BINARY";

/// The pod user of the agent tests: `node:22`'s `node`.
pub const AGENT_USER: u32 = 1000;

/// Where the claude exec writes its debug log in the pod, when a test
/// adds `--debug-file`.
pub const DEBUG_LOG: &str = "/tmp/claude-debug.log";

/// The binary layer's directory in the pod.
pub const LAYER: &str = "/workspace/.boneli-claude-code";

/// The image store as the adapter's `Rootfs` seam: an adapter cannot
/// depend on another adapter, so a composition root wires them (ADR-042,
/// D4).
pub struct OciRootfs(pub Arc<OciImageStore>);

struct OciLease(boneli_oci::Lease);

impl Rootfs for OciRootfs {
    fn lease(&self, rootfs: &RootfsRef) -> Result<Box<dyn LeasedRootfs>, RootfsError> {
        Ok(Box::new(OciLease(self.0.lease(rootfs)?)))
    }
}

impl LeasedRootfs for OciLease {
    fn layers(&self) -> &[PathBuf] {
        self.0.layers()
    }

    fn pin_descriptors(&self) -> Result<Vec<OwnedFd>, RootfsError> {
        Ok(self.0.pin_descriptors()?)
    }
}

/// The `YYYY-MM-DD` date of day `z` since 1970-01-01 (Howard Hinnant's
/// `civil_from_days`): the screen's draw dates and the probe's record
/// date (`bench::probe`).
pub fn civil_from_days(z: i64) -> String {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// A directory next to the test binary, on the target directory's disk,
/// of mode 0700, removed on drop.
pub struct Scratch(PathBuf);

impl Scratch {
    pub fn new(tag: &str) -> Scratch {
        let exe = std::env::current_exe().expect("current_exe");
        let dir = exe
            .parent()
            .expect("the test binary's directory")
            .canonicalize()
            .expect("resolve it")
            .join(format!("bacc-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).expect("create the scratch directory");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        Scratch(dir)
    }

    /// A directory for what a run must not leave behind (build logs with
    /// the agent's proposals, egress logs): outside the target directory,
    /// in the runtime directory (`XDG_RUNTIME_DIR`, the user's own tmpfs)
    /// or else the temporary directory, mode 0700, under a name no other
    /// run can guess. Removed on drop, so also when the test panics; a run
    /// that was killed leaves it behind, and the next one with the same
    /// `tag` removes it once its process is gone (review run 1 of #276,
    /// finding 6).
    pub fn private(tag: &str) -> Scratch {
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let prefix = format!("bacc-private-{tag}-");
        sweep_dead(&base, &prefix);
        let mut random = [0_u8; 8];
        fs::File::open("/dev/urandom")
            .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut random))
            .expect("random bytes");
        let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let dir = base.join(format!("{prefix}{}-{suffix}", std::process::id()));
        std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), 0o700)
            .create(&dir)
            .unwrap_or_else(|e| panic!("create the private directory: {e}"));
        Scratch(dir)
    }

    pub fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

/// Removes every directory under `base` named `<prefix><pid>-...` whose
/// process is gone: what a killed run left.
fn sweep_dead(base: &Path, prefix: &str) {
    let Ok(entries) = fs::read_dir(base) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(rest) = name.to_str().and_then(|n| n.strip_prefix(prefix)) else {
            continue;
        };
        let Some(pid) = rest.split('-').next().and_then(|p| p.parse::<u32>().ok()) else {
            continue;
        };
        let owned = entry
            .metadata()
            .is_ok_and(|m| m.is_dir() && std::os::unix::fs::MetadataExt::uid(&m) == own_uid());
        if owned && !Path::new(&format!("/proc/{pid}")).exists() {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

/// The real user id, read from `/proc/self/status`.
fn own_uid() -> u32 {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("Uid:"))
                .and_then(|l| l.split_whitespace().next())
                .and_then(|u| u.parse().ok())
        })
        .unwrap_or(u32::MAX)
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The delegated parent of the pods' cgroups, as the host tests of
/// `boneli-sys` and `boneli-sandbox-linux` make it: only with
/// `BONELI_SYS_TEST_CGROUP=self`, so a terminal's cgroup is never
/// reorganized. The first caller vacates and delegates the run's own
/// cgroup; every later one opens the same path, because a second vacate
/// would move the test process into `leaf/leaf`.
pub fn parent() -> Parent {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    let path = PATH.get_or_init(|| {
        let mode = std::env::var("BONELI_SYS_TEST_CGROUP").unwrap_or_default();
        assert_eq!(
            mode, "self",
            "this test needs BONELI_SYS_TEST_CGROUP=self in a delegated scope of its own \
             (systemd-run --user --scope -p Delegate=yes, CLAUDE.md \"Host tests\")"
        );
        let text = fs::read_to_string("/proc/self/cgroup").expect("/proc/self/cgroup");
        let own = text
            .lines()
            .find_map(|l| l.strip_prefix("0::"))
            .expect("a cgroup v2 line");
        let own = Path::new("/sys/fs/cgroup").join(own.trim_start_matches('/'));
        let parent = Parent::vacate_and_delegate(&own)
            .unwrap_or_else(|e| panic!("delegate {}: {e}", own.display()));
        parent.path().to_path_buf()
    });
    Parent::open(path).unwrap_or_else(|e| panic!("open {}: {e}", path.display()))
}

/// The registry dial of every store here.
pub fn dial() -> Box<TlsDial> {
    let tls = TlsConfig::new(Roots::mozilla()).expect("tls");
    let options =
        ConnectOptions::new(CONNECT_TIMEOUT, HANDSHAKE_TIMEOUT, IO_TIMEOUT).expect("options");
    Box::new(TlsDial::new(tls, options))
}

pub fn platform() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "linux/amd64",
        "aarch64" => "linux/arm64",
        other => panic!("no first-stack platform for {other}"),
    }
}

pub fn name(text: &str) -> ContainerName {
    ContainerName::parse(text).expect("a valid name")
}

/// An image's `Env` as a command's environment.
pub fn environment(store: &OciImageStore, rootfs: &RootfsRef) -> Vec<(String, String)> {
    let config = store
        .config(rootfs)
        .unwrap_or_else(|e| panic!("config of {}: {e}", rootfs.as_str()));
    config
        .env
        .iter()
        .filter_map(|e| e.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

pub fn print_refusals(what: &str, refusals: &Refusals) {
    println!(
        "sandbox acceptance: refusals of {what}: {} kind(s), complete {}",
        refusals.entries.len(),
        refusals.complete
    );
    for r in &refusals.entries {
        println!(
            "sandbox acceptance:   {} {} {} -> {} x{} (pid {:?}, comm {:?})",
            r.row, r.syscall, r.arguments, r.errno, r.count, r.pid, r.comm
        );
    }
}

/// The tree path rule of the sandbox's workspace (ADR-018), for building
/// a workspace that holds one file.
pub struct TreeRule;

impl PathRule for TreeRule {
    type Path = TreePath;
    type Problem = TreePathProblem;

    fn check(path: &[u8]) -> Result<TreePath, TreePathProblem> {
        TreePath::parse(path)
    }

    fn is_metadata(path: &[u8]) -> bool {
        TreePath::parse(path).map_or(true, |p| p.is_repository_metadata())
    }

    fn bytes(path: &TreePath) -> &[u8] {
        path.as_bytes()
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(bytes);
    hash.finish()
}

/// A binary a variable names; a relative path is taken from the workspace
/// root. `build` says how to make it when the variable is unset.
pub fn named_binary(var: &str, build: &str) -> PathBuf {
    let named = std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| panic!("this test needs {var}: {build}"));
    let path = PathBuf::from(named);
    let path = if path.is_absolute() {
        path
    } else {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(path)
    };
    path.canonicalize()
        .unwrap_or_else(|e| panic!("{var} {}: {e}", path.display()))
}

/// The shim binary [`SHIM_VAR`] names.
pub fn shim_binary() -> PathBuf {
    let named = std::env::var_os(SHIM_VAR)
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| {
            panic!(
                "the agent pod tests need {SHIM_VAR}: the static shim (cargo build --release \
                 --locked -p boneli-shim --target <arch>-unknown-linux-musl)"
            )
        });
    let path = PathBuf::from(named);
    let path = if path.is_absolute() {
        path
    } else {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(path)
    };
    path.canonicalize()
        .unwrap_or_else(|e| panic!("{SHIM_VAR} {}: {e}", path.display()))
}

/// The pin of this machine's glibc build: `node:22` is glibc.
pub fn this_pin() -> Pin {
    let platform = match std::env::consts::ARCH {
        "x86_64" => "linux-x64",
        "aarch64" => "linux-arm64",
        other => panic!("no Claude Code pin for {other}"),
    };
    Pin::for_platform(platform).expect("a pin")
}

/// The pinned binary's bytes.
pub fn real_binary() -> Vec<u8> {
    let path = std::env::var_os(BINARY_VAR)
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| {
            panic!(
                "the real-claude pod tests need {BINARY_VAR}: the pinned Claude Code {VERSION} \
                 binary for this platform ({})",
                this_pin().url()
            )
        });
    std::fs::read(&path).unwrap_or_else(|e| panic!("{BINARY_VAR}: {e}"))
}

/// `node:22`, pulled once into the agent tests' own store for as long as
/// one of them runs.
pub struct NodeImage {
    pub rootfs: RootfsRef,
    pub env: Vec<(String, String)>,
    pub store: Arc<OciImageStore>,
    /// The host of every connection the store's dial made, in order,
    /// the first pull of `node:22` included: the env builder's rig reports
    /// a build's share (ADR-072, D14 and D15).
    pub connections: Arc<Mutex<Vec<String>>>,
    _scratch: Scratch,
}

pub fn node_image() -> Arc<NodeImage> {
    static SHARED: Mutex<Weak<NodeImage>> = Mutex::new(Weak::new());
    let mut shared = SHARED.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(image) = shared.upgrade() {
        return image;
    }
    let image = Arc::new(pull_node_image());
    *shared = Arc::downgrade(&image);
    image
}

/// A dial that records the host of every connection it makes.
struct CountedDial {
    inner: Box<TlsDial>,
    hosts: Arc<Mutex<Vec<String>>>,
}

impl Dial for CountedDial {
    fn dial(&self, host: &str, port: u16, deadline: Instant) -> io::Result<Box<dyn Stream>> {
        self.hosts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(format!("{host}:{port}"));
        self.inner.dial(host, port, deadline)
    }
}

/// A store with the acceptance's signature policy, the agent exemption
/// and the catalogue's pins (ADR-072, D15), every registry connection
/// recorded, and `node:22` pulled into it as an agent's reference.
fn pull_node_image() -> NodeImage {
    let scratch = Scratch::new("agent-image");
    let connections = Arc::new(Mutex::new(Vec::new()));
    let dial = CountedDial {
        inner: dial(),
        hosts: Arc::clone(&connections),
    };
    let mut config = StoreConfig::new(Box::new(dial)).expect("config");
    config.signatures = SignaturePolicy::off()
        .with_agent_exemptions(vec![AgentExemption::docker_official_images()])
        .and_then(|p| p.with_agent_pins(agent_pins()))
        .expect("policy");
    let store = Arc::new(OciImageStore::open(&scratch.path("store"), config).expect("open"));
    let started = Instant::now();
    let pulled = store
        .pull(&ImageRef {
            name: "library/node".to_owned(),
            digest: NODE.to_owned(),
            platform: platform().to_owned(),
            origin: ImageOrigin::Agent,
        })
        .unwrap_or_else(|e| panic!("pull node: {e}"));
    println!(
        "agent acceptance: pulled node:22 for {} in {:.1} s",
        platform(),
        started.elapsed().as_secs_f64()
    );
    let env = environment(&store, &pulled.rootfs);
    NodeImage {
        rootfs: pulled.rootfs,
        env,
        store,
        connections,
        _scratch: scratch,
    }
}

/// The sandbox of the agent pods: the image store's leases as root
/// filesystems and a copy of the static shim in `scratch`.
pub fn agent_sandbox(scratch: &Scratch, image: &NodeImage) -> LinuxSandbox {
    let shim = scratch.path("shim");
    fs::copy(shim_binary(), &shim).expect("copy the shim");
    fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).expect("chmod the shim");
    LinuxSandbox::new(LinuxSandboxConfig {
        parent: parent(),
        root: scratch.path("sandbox"),
        rootfs: Box::new(OciRootfs(Arc::clone(&image.store))),
        host: HostOverrides {
            allow_runner_swap: false,
            allow_module_autoload: true,
            allow_supplementary_groups: true,
            allow_binfmt_interpreters: true,
            allow_ext4_fast_commit: false,
            allow_yama_ptrace_scope: true,
        },
        shim: Some(shim),
        layer_disk_budget: DEFAULT_LAYER_DISK_BUDGET,
        total_layer_disk_budget: DEFAULT_TOTAL_LAYER_DISK_BUDGET,
    })
    .unwrap_or_else(|e| panic!("new: {e}"))
}

/// An `Evidence` store in memory, by SHA-256.
#[derive(Default)]
pub struct MapEvidence(Mutex<std::collections::BTreeMap<String, Vec<u8>>>);

impl Evidence for MapEvidence {
    fn put(&self, content: &[u8]) -> Result<EvidenceRef, EvidenceError> {
        let key = format!("sha256:{}", hex(&sha256(content)));
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.clone(), content.to_vec());
        EvidenceRef::parse(&key).map_err(|e| EvidenceError::Unavailable {
            detail: e.to_string(),
        })
    }

    fn get(&self, reference: &EvidenceRef) -> Result<Vec<u8>, EvidenceError> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(reference.as_str())
            .cloned()
            .ok_or(EvidenceError::NotFound)
    }
}

/// `GitCli` over the fixture repository, with the contract suite's samples
/// read as the fixture's: its base names no commit here, so every base is
/// the fixture's, and its test `b"test"` is the diff that adds
/// `tests/repro.test`.
pub struct FixtureGit {
    pub inner: GitCli,
    pub base: CommitSha,
    pub test: Vec<u8>,
}

impl Git for FixtureGit {
    fn fetch_base(&self, repo: &RepoUrl, _base: &CommitSha) -> Result<CheckoutId, GitError> {
        self.inner.fetch_base(repo, &self.base)
    }
    fn read(
        &self,
        checkout: &CheckoutId,
        path: &RelativePath,
    ) -> Result<Option<Vec<u8>>, GitError> {
        self.inner.read(checkout, path)
    }
    fn files(&self, checkout: &CheckoutId) -> Result<boneli_app::TreeFiles, GitError> {
        self.inner.files(checkout)
    }
    fn with_files(
        &self,
        checkout: &CheckoutId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<CheckoutId, GitError> {
        self.inner.with_files(checkout, files)
    }
    fn snapshot(&self, checkout: &CheckoutId) -> Result<Vec<u8>, GitError> {
        self.inner.snapshot(checkout)
    }
    fn diff(&self, checkout: &CheckoutId, workspace: &[u8]) -> Result<Vec<u8>, GitError> {
        self.inner.diff(checkout, workspace)
    }
    fn changes_between(
        &self,
        from: &[u8],
        to: &[u8],
    ) -> Result<boneli_app::WorkspaceChanges, GitError> {
        self.inner.changes_between(from, to)
    }
    fn apply(&self, checkout: &CheckoutId, diff: &[u8]) -> Result<CheckoutId, GitError> {
        if diff == b"test" {
            return self.inner.apply(checkout, &self.test);
        }
        self.inner.apply(checkout, diff)
    }
    fn patch_between(
        &self,
        base: &CheckoutId,
        after: &CheckoutId,
    ) -> Result<Result<Patch, UnreadablePath>, GitError> {
        self.inner.patch_between(base, after)
    }
    fn push(
        &self,
        checkout: &CheckoutId,
        branch: &BranchName,
        commit: &CommitInfo,
    ) -> Result<CommitSha, GitError> {
        self.inner.push(checkout, branch, commit)
    }
}

/// The fixture repository in `scratch`: `notes.txt`, `src/a.js` and
/// `files` (path, bytes) in one commit on `main`, its `GitCli` over a
/// `file://` URL, and the reproduction test `tests/repro.test` as a diff
/// of it.
pub fn fixture_repository(scratch: &Scratch, files: &[(&str, &[u8])]) -> (FixtureGit, RepoUrl) {
    let source = scratch.path("repo");
    fs::create_dir(&source).expect("mkdir repo");
    fixture_git(&source, &["init", "-q", "-b", "main", "."]);
    fs::write(source.join("notes.txt"), "one\n").expect("notes.txt");
    fs::create_dir(source.join("src")).expect("mkdir src");
    fs::write(source.join("src/a.js"), "module.exports = 1;\n").expect("a.js");
    for (path, bytes) in files {
        let at = source.join(path);
        fs::create_dir_all(at.parent().expect("a parent")).expect("mkdir -p");
        fs::write(&at, bytes).expect("a repository file");
    }
    fixture_git(&source, &["add", "-A"]);
    fixture_git(&source, &["commit", "-q", "--no-verify", "-m", "base"]);
    let base = CommitSha::parse(&fixture_git(&source, &["rev-parse", "HEAD"])).expect("sha");
    let repo = RepoUrl::new(format!("file://{}", source.display()));
    let cli = GitCli::open(GitCliConfig {
        git: host_git(),
        root: scratch.path("git"),
        transports: Transports::HttpsAndFile,
        max_workspace_nodes: DEFAULT_MAX_NODES,
        credentials: None,
    })
    .unwrap_or_else(|e| panic!("open git: {e}"));
    // The reproduction test as a diff of this repository.
    let checkout = cli.fetch_base(&repo, &base).expect("fetch the base");
    let snapshot = cli.snapshot(&checkout).expect("snapshot");
    let workspace = Workspace::<TreeRule>::decode(&snapshot, DEFAULT_MAX_NODES).expect("decode");
    let mut entries: Vec<(TreePath, Kind, Vec<u8>)> = workspace
        .iter()
        .map(|(p, k, d)| (p.clone(), k, d.to_vec()))
        .collect();
    entries.push((
        TreePath::parse(b"tests/repro.test").expect("path"),
        Kind::File,
        b"assert notes\n".to_vec(),
    ));
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let with_test = Workspace::<TreeRule>::from_sorted(entries, DEFAULT_MAX_NODES)
        .expect("workspace")
        .encode();
    let test = cli.diff(&checkout, &with_test).expect("the test diff");
    (
        FixtureGit {
            inner: cli,
            base,
            test,
        },
        repo,
    )
}

/// The host's git, from `PATH`.
pub fn host_git() -> PathBuf {
    let path = std::env::var_os("PATH").expect("PATH");
    std::env::split_paths(&path)
        .map(|dir| dir.join("git"))
        .find(|p| p.is_file())
        .expect("git on PATH")
}

/// Writes the script `text` to `file` with mode 0755 through a child
/// process, so the test process never holds it open for writing: a child
/// another test thread forks holds a copy of every descriptor until it
/// execs, and running a file some process has open for writing fails with
/// "Text file busy". As `boneli-git-cli`'s tests write theirs.
pub fn write_executable(file: &Path, text: &str) {
    use std::io::Write;
    let mut child = std::process::Command::new("/bin/sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(file)
        .stdin(Stdio::piped())
        .spawn()
        .expect("start the writer");
    child
        .stdin
        .take()
        .expect("the writer's stdin")
        .write_all(text.as_bytes())
        .expect("feed the writer");
    let status = child.wait().expect("wait for the writer");
    assert!(status.success(), "writing the script: {status}");
}

/// The test's own git, with a cleared environment and fixed identities.
pub fn fixture_git(cwd: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new(host_git())
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", cwd)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_AUTHOR_DATE", "2026-01-01T00:00:00Z")
        .env("GIT_COMMITTER_NAME", "Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_DATE", "2026-01-01T00:00:00Z")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .expect("UTF-8")
        .trim_end()
        .to_owned()
}
