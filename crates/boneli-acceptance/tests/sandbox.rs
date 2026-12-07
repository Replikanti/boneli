//! The real-image pod (#8, ADR-042): `node:22` and `postgres:17` from
//! Docker Hub in one pod of `boneli-sandbox-linux`, their root filesystems
//! leased from `boneli-oci` through the adapter's `Rootfs` seam.
//!
//! It needs the network and a prepared host (CLAUDE.md, "Host tests"), and
//! runs in a delegated scope of its own with `BONELI_SYS_TEST_CGROUP=self`:
//!
//! ```sh
//! systemd-run --user --scope -q -p Delegate=yes env BONELI_SYS_TEST_CGROUP=self \
//!   BONELI_SHIM_BINARY=target/x86_64-unknown-linux-musl/release/boneli-shim \
//!   BONELI_EGRESS_BINARY=target/release/boneli-egress \
//!   cargo test -p boneli-acceptance --test boneli_acceptance_sandbox -- --ignored --nocapture
//! ```
//!
//! The data tests (#31, ADR-048) run `boneli-data-postgres` on PostgreSQL
//! in such a pod: its contract suite (`postgres_data_passes_contract`) and
//! its source forms, sessions and refusals
//! (`postgres_data_forms_and_sessions`), noisy seeds and late kills
//! (`postgres_data_noise_and_late_kills`), and late kills under a
//! misconfigured prefix or session name (`postgres_data_misconfiguration`,
//! #191, ADR-052), and a registered dump of 1 GiB carried from the host
//! into a pod, measured (`postgres_data_registered_dump_at_size`, #182,
//! ADR-056). They share one pull of `postgres:17` into a store of their
//! own while they run.
//!
//! The agent tests (`agent`, #12, ADR-053) run `boneli-agent-claude-code`
//! in `node:22` pods on the static shim named by `BONELI_SHIM_BINARY`,
//! with a fake `claude` sealed as the binary layer.
//!
//! The replica test (`replica`, #13, ADR-058 D9) runs the pod adapter of
//! `boneli-replica-toml` on the fixture project `fixtures/replica-node`,
//! with the real egress proxy named by `BONELI_EGRESS_BINARY`.
//!
//! CI runs the whole target in the `oci-acceptance` workflow on x86_64 and
//! arm64: weekly, and on every pull request that touches
//! `crates/boneli-data-postgres/**`, `crates/boneli-agent-claude-code/**` or
//! `crates/boneli-replica-toml/**`.
#![doc(test(attr(forbid(unsafe_code))))]

mod agent;
mod replica;

use std::fs;
use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

use boneli_app::contract;
use boneli_app::{
    Command, ContainerName, ContainerSpec, DataError, DataSnapshot, DatabaseCopy, ExecResult,
    ExitStatus, ImageExemption, ImageOrigin, ImageRef, ImageStore, LayerRef, Limits, Phase,
    PodLimits, Refusals, RelativePath, RootfsRef, Sandbox, SandboxError, SandboxId, SandboxSpec,
    ServiceRefusals, SnapshotId, SnapshotSource, TreePath, TreePathProblem, WorkspaceBytes,
};
use boneli_data_postgres::{DumpFormat, PostgresConfig, PostgresData, RegisteredDump};
use boneli_domain::RunId;
use boneli_https::{ConnectOptions, Roots, Sha256, TlsConfig};
use boneli_oci::{
    AgentExemption, CONNECT_TIMEOUT, HANDSHAKE_TIMEOUT, IO_TIMEOUT, OciImageStore, SignaturePolicy,
    StoreConfig, TlsDial,
};
use boneli_sandbox_linux::{
    HostOverrides, LeasedRootfs, LinuxSandbox, LinuxSandboxConfig, Rootfs, RootfsError,
};
use boneli_sys::Parent;
use boneli_workspace::{DEFAULT_MAX_NODES, Kind, MAGIC, PathRule, Workspace};

/// `library/node:22`, the index boneli-oci's acceptance pins (measured
/// 2026-11-16, ADR-009).
const NODE: &str = "sha256:e13726ca604184d7a91fcacab1fc09eefd642dc28e79ac34e85540dd93b78cfb";
/// `library/postgres:17`, likewise.
const POSTGRES: &str = "sha256:0d938e975177bef9f1f61f3f9dbcf2e0aa0a139568f66d3415ed8892eb97f6ac";

/// The image's `postgres` user, and the pod's (ADR-007 D1: one id).
const USER: u32 = 999;

/// A hang bound for the commands that end by themselves.
const WALL_MS: u64 = 120_000;

/// How long PostgreSQL may take to accept connections: initdb and the
/// first start on a loaded runner take seconds (a hang bound, not a
/// target).
const READY: Duration = Duration::from_secs(120);

/// The image store as the adapter's `Rootfs` seam: an adapter cannot
/// depend on another adapter, so a composition root wires them (ADR-042,
/// D4).
struct OciRootfs(Arc<OciImageStore>);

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

/// A directory next to the test binary, on the target directory's disk,
/// of mode 0700, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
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

    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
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
fn parent() -> Parent {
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
fn dial() -> Box<TlsDial> {
    let tls = TlsConfig::new(Roots::mozilla()).expect("tls");
    let options =
        ConnectOptions::new(CONNECT_TIMEOUT, HANDSHAKE_TIMEOUT, IO_TIMEOUT).expect("options");
    Box::new(TlsDial::new(tls, options))
}

fn platform() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "linux/amd64",
        "aarch64" => "linux/arm64",
        other => panic!("no first-stack platform for {other}"),
    }
}

fn name(text: &str) -> ContainerName {
    ContainerName::parse(text).expect("a valid name")
}

/// An image's `Env` as a command's environment.
fn environment(store: &OciImageStore, rootfs: &RootfsRef) -> Vec<(String, String)> {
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

fn command(container: &str, env: &[(String, String)], script: &str) -> Command {
    Command {
        container: name(container),
        program: String::from("/bin/sh"),
        args: vec![String::from("-c"), script.to_string()],
        environment: env.to_vec(),
    }
}

fn limits() -> Limits {
    Limits {
        wall_ms: WALL_MS,
        output_bytes: 1 << 20,
    }
}

fn shown(out: &ExecResult) -> String {
    format!(
        "status {:?}\n--- stdout\n{}--- stderr\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn print_refusals(what: &str, refusals: &Refusals) {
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

/// `node:22` and `postgres:17` as one pod: PostgreSQL as a service with its
/// data and socket under `/tmp`, node reaching it on 127.0.0.1:5432,
/// `localhost` resolving inside (the requirement of #140's review), no
/// address outside loopback (the M0 criterion), every record of refused
/// calls complete and printed (#45), and a second store's trim with a
/// budget of 1 byte keeps the layers of the live pod (ADR-025).
#[test]
#[ignore = "network: pulls node:22 and postgres:17 from Docker Hub; host: user namespaces, cgroup v2 delegation"]
fn pod_of_node_and_postgres() {
    let parent = parent();
    let scratch = Scratch::new("pod");
    let mut config = StoreConfig::new(dial()).expect("config");
    config.signatures = SignaturePolicy::off()
        .with_agent_exemptions(vec![AgentExemption::docker_official_images()])
        .expect("policy");
    let store_root = scratch.path("store");
    let store = Arc::new(OciImageStore::open(&store_root, config).expect("open the store"));

    let mut rootfs = Vec::new();
    for (image, digest) in [("library/node", NODE), ("library/postgres", POSTGRES)] {
        let started = Instant::now();
        let pulled = store
            .pull(&ImageRef {
                name: image.to_owned(),
                digest: digest.to_owned(),
                platform: platform().to_owned(),
                origin: ImageOrigin::Agent,
            })
            .unwrap_or_else(|e| panic!("pull {image}: {e}"));
        assert_eq!(
            pulled.exemption,
            Some(ImageExemption {
                registry: "docker.io".to_owned(),
                scope: "library/".to_owned(),
            })
        );
        println!(
            "sandbox acceptance: pulled {image} for {} in {:.1} s",
            platform(),
            started.elapsed().as_secs_f64()
        );
        rootfs.push(pulled.rootfs);
    }
    let node_env = environment(&store, &rootfs[0]);
    let mut pg_env = environment(&store, &rootfs[1]);
    pg_env.retain(|(k, _)| k != "PGDATA");
    pg_env.push((String::from("PGDATA"), String::from("/tmp/pgdata")));

    // What the dev host and the CI runners lack is overridden, and printed:
    // their users have supplementary groups, and the dev host has no
    // `install` lines (ADR-042, D9).
    let adapter = LinuxSandbox::new(LinuxSandboxConfig {
        parent,
        root: scratch.path("sandbox"),
        rootfs: Box::new(OciRootfs(Arc::clone(&store))),
        host: HostOverrides {
            allow_runner_swap: false,
            allow_module_autoload: true,
            allow_supplementary_groups: true,
            allow_binfmt_interpreters: true,
            allow_ext4_fast_commit: false,
            allow_yama_ptrace_scope: true,
        },
        shim: None,
    })
    .unwrap_or_else(|e| panic!("new: {e}"));
    let spec = SandboxSpec {
        phase: Phase::Agent,
        containers: vec![
            ContainerSpec {
                name: name("app"),
                rootfs: rootfs[0].clone(),
            },
            ContainerSpec {
                name: name("db"),
                rootfs: rootfs[1].clone(),
            },
        ],
        workspace: WorkspaceBytes::new(MAGIC.to_vec()),
        dependencies: vec![],
        brokers: vec![],
        limits: PodLimits {
            memory_bytes: 1536 << 20,
            processes: 256,
            cpu_millis: 2_000,
            workspace_bytes: 64 << 20,
            workspace_inodes: 10_000,
            tmp_bytes: 256 << 20,
            shm_bytes: 64 << 20,
        },
        user: USER,
    };
    let id = adapter
        .create(&spec)
        .unwrap_or_else(|e| panic!("create: {e}"));
    for o in adapter.overridden() {
        println!("sandbox acceptance: overridden: {o}");
    }

    adapter
        .start(
            &id,
            &command(
                "db",
                &pg_env,
                "initdb --no-sync -U postgres --auth=trust >/tmp/initdb.log 2>&1 && \
                 exec postgres -k /tmp -c listen_addresses=127.0.0.1 >/tmp/postgres.log 2>&1",
            ),
        )
        .unwrap_or_else(|e| panic!("start postgres: {e}"));
    let run = |container: &str, env: &[(String, String)], script: &str| {
        let out = adapter
            .exec(&id, &command(container, env, script), &limits())
            .unwrap_or_else(|e| panic!("exec of {script}: {e}"));
        print_refusals(script, &out.refusals);
        assert!(out.refusals.complete, "{script}: an incomplete record");
        out
    };
    let ready = Instant::now();
    loop {
        let out = run("db", &pg_env, "pg_isready -h 127.0.0.1 -p 5432");
        if out.status == ExitStatus::Code(0) {
            break;
        }
        if ready.elapsed() > READY {
            let logs = run("db", &pg_env, "cat /tmp/initdb.log /tmp/postgres.log");
            panic!(
                "PostgreSQL did not accept connections within {READY:?}:\n{}\n{}",
                shown(&out),
                shown(&logs)
            );
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    println!(
        "sandbox acceptance: PostgreSQL ready after {:.1} s",
        ready.elapsed().as_secs_f64()
    );

    // node reaches PostgreSQL over the pod's loopback: an SSLRequest is
    // answered with `N`, which only a PostgreSQL server sends.
    let node = run(
        "app",
        &node_env,
        "node -e \"const s = require('net').connect(5432, '127.0.0.1', () => \
         s.write(Buffer.from([0, 0, 0, 8, 4, 210, 22, 47]))); \
         s.on('data', d => { console.log('answer ' + d.toString()); s.end(); }); \
         s.on('error', e => { console.error(e); process.exit(1); });\"",
    );
    assert_eq!(node.status, ExitStatus::Code(0), "{}", shown(&node));
    assert_eq!(String::from_utf8_lossy(&node.stdout), "answer N\n");

    // `localhost` resolves inside, through the files and through node's
    // resolver (#140).
    let names = run(
        "app",
        &node_env,
        "getent hosts localhost && getent hosts db && node -e \"require('dns').lookup('localhost', \
         (e, a) => { if (e) { console.error(e); process.exit(1); } console.log('node ' + a); })\"",
    );
    assert_eq!(names.status, ExitStatus::Code(0), "{}", shown(&names));
    let text = String::from_utf8_lossy(&names.stdout);
    // `::1` comes first where the pod's `lo` has it (ADR-042, D7).
    assert!(
        text.contains("localhost")
            && (text.contains("node 127.0.0.1") || text.contains("node ::1")),
        "{text}"
    );

    // Nothing outside loopback (M0): no name resolves, and an address
    // fails to connect at once (curl's 7) rather than after its 10 s (28).
    for target in ["https://example.com", "http://1.1.1.1/"] {
        let started = Instant::now();
        let curl = run("app", &node_env, &format!("curl -sS -m 10 {target}"));
        println!(
            "sandbox acceptance: curl {target}: {:?} after {:.1} s: {}",
            curl.status,
            started.elapsed().as_secs_f64(),
            String::from_utf8_lossy(&curl.stderr).trim()
        );
        assert_ne!(curl.status, ExitStatus::Code(0), "{}", shown(&curl));
        assert_ne!(curl.status, ExitStatus::Code(28), "{}", shown(&curl));
    }

    // The layers stay while the pod lives: a second store on the same root
    // trims with a budget of 1 byte and must keep them (ADR-025).
    let mut config = StoreConfig::new(dial()).expect("config");
    config.cache_budget = 1;
    let other = OciImageStore::open(&store_root, config).expect("open a second store");
    let trimmed = other.trim().expect("trim");
    println!("sandbox acceptance: a second store's trim with a budget of 1: {trimmed:?}");
    for rootfs in &rootfs {
        let lease = store.lease(rootfs).expect("the layers are still there");
        for layer in lease.layers() {
            assert!(layer.is_dir(), "{} was trimmed", layer.display());
        }
    }
    let after = run("app", &node_env, "node --version");
    assert_eq!(after.status, ExitStatus::Code(0), "{}", shown(&after));

    let services = adapter.service_refusals(&id).expect("service refusals");
    assert_eq!(services.len(), 1);
    for service in &services {
        print_refusals(
            &format!("the service in {}", service.container.as_str()),
            &service.refusals,
        );
        assert!(
            service.refusals.complete,
            "the service's record is incomplete"
        );
    }
    adapter.destroy(&id).expect("destroy");
}

// ------------------------------------------------------------ DataSnapshot

/// The data tests' pod (ADR-048, D8): 2 GiB of memory; each container's
/// `/tmp` of 768 MiB holds PostgreSQL's data directory, every database the
/// contract run leaves (about 28, each an empty PostgreSQL 17 database of
/// about 7.5 MB, an estimate the tests print the measured sum next to),
/// the WAL held near `max_wal_size` 128 MB and the seed file. 64 MiB +
/// 2 × (768 + 64) MiB = 1,728 MiB fits the 2,048 MiB (`PodLimits::check`).
fn data_limits() -> PodLimits {
    PodLimits {
        memory_bytes: 2048 << 20,
        processes: 256,
        cpu_millis: 2_000,
        workspace_bytes: 64 << 20,
        workspace_inodes: 10_000,
        tmp_bytes: 768 << 20,
        shm_bytes: 64 << 20,
    }
}

/// The size of the contract's seed file: 3 chunks of the adapter's
/// transport, 98,301 + 98,301 + 53,398 bytes.
const SEED_BYTES: usize = 250_000;

/// `seed.sql`: a table `seed (v text)` and rows `row-000001`, ..., padded
/// with a comment to exactly [`SEED_BYTES`].
fn seed_sql() -> Vec<u8> {
    let mut out = String::from("CREATE TABLE seed (v text);\n");
    let mut k = 0;
    // Each INSERT is 40 bytes; the comment that pads takes at least 4.
    while out.len() + 40 + 4 <= SEED_BYTES {
        k += 1;
        out.push_str(&format!("INSERT INTO seed VALUES ('row-{k:06}');\n"));
    }
    let pad = SEED_BYTES - out.len() - 4;
    out.push_str(&format!("-- {}\n", "x".repeat(pad)));
    assert_eq!(out.len(), SEED_BYTES);
    out.into_bytes()
}

/// The tree path rule of the sandbox's workspace (ADR-018), for building
/// a workspace that holds one file.
struct TreeRule;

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

/// A workspace that holds one file.
fn workspace_with(path: &str, data: Vec<u8>) -> WorkspaceBytes {
    workspace_of(vec![(path, data)])
}

/// A workspace that holds these files, in sorted order.
fn workspace_of(files: Vec<(&str, Vec<u8>)>) -> WorkspaceBytes {
    let entries = files.into_iter().map(|(path, data)| {
        let path = TreePath::parse(path.as_bytes()).expect("a tree path");
        (path, Kind::File, data)
    });
    let workspace =
        Workspace::<TreeRule>::from_sorted(entries, DEFAULT_MAX_NODES).expect("the files");
    WorkspaceBytes::new(workspace.encode())
}

/// A seed that prints far more than the 1 MiB of `output_bytes` (#188
/// review): 3,000,000 bytes of query results, 2,000 large objects made the
/// way a plain `pg_dump` makes them, 1,000 "does not exist, skipping"
/// NOTICEs, 20,000 NOTICEs and 20,000 WARNINGs of 100 bytes each (about
/// 2.4 MB each with psql's prefix), then the row it loads. `fail` ends it
/// with an error instead.
fn noisy_sql(fail: bool) -> Vec<u8> {
    let mut out = String::from(
        "CREATE TABLE seed (v text);\n\
         SELECT repeat('r', 999) FROM generate_series(1, 3000);\n\
         SELECT pg_catalog.lo_create(0) FROM generate_series(1, 2000);\n\
         DO $$BEGIN FOR i IN 1..20000 LOOP RAISE NOTICE '%', repeat('n', 100); END LOOP; END$$;\n\
         DO $$BEGIN FOR i IN 1..20000 LOOP RAISE WARNING '%', repeat('w', 100); END LOOP; END$$;\n",
    );
    for k in 0..1000 {
        out.push_str(&format!("DROP TABLE IF EXISTS absent_{k};\n"));
    }
    if fail {
        out.push_str("SELECT * FROM the_last_error;\n");
    }
    out.push_str("INSERT INTO seed VALUES ('loaded');\n");
    out.into_bytes()
}

/// `postgres:17`, pulled once into the data tests' own store for as long
/// as one of them runs. The store goes before its directory.
struct DataImage {
    store: Arc<OciImageStore>,
    rootfs: RootfsRef,
    env: Vec<(String, String)>,
    _scratch: Scratch,
}

fn data_image() -> Arc<DataImage> {
    static SHARED: Mutex<Weak<DataImage>> = Mutex::new(Weak::new());
    let mut shared = SHARED.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(image) = shared.upgrade() {
        return image;
    }
    let scratch = Scratch::new("data");
    let mut config = StoreConfig::new(dial()).expect("config");
    config.signatures = SignaturePolicy::off()
        .with_agent_exemptions(vec![AgentExemption::docker_official_images()])
        .expect("policy");
    let store = Arc::new(OciImageStore::open(&scratch.path("store"), config).expect("open"));
    let started = Instant::now();
    let pulled = store
        .pull(&ImageRef {
            name: "library/postgres".to_owned(),
            digest: POSTGRES.to_owned(),
            platform: platform().to_owned(),
            origin: ImageOrigin::Agent,
        })
        .unwrap_or_else(|e| panic!("pull postgres: {e}"));
    println!(
        "data acceptance: pulled postgres:17 for {} in {:.1} s",
        platform(),
        started.elapsed().as_secs_f64()
    );
    let mut env = environment(&store, &pulled.rootfs);
    env.retain(|(k, _)| k != "PGDATA");
    env.push((String::from("PGDATA"), String::from("/tmp/pgdata")));
    let image = Arc::new(DataImage {
        store,
        rootfs: pulled.rootfs,
        env,
        _scratch: scratch,
    });
    *shared = Arc::downgrade(&image);
    image
}

/// A pod of two containers from `postgres:17`, `app` (first, with the
/// workspace) and `db`, PostgreSQL running in `db` as a service and
/// accepting connections.
struct DbPod {
    sandbox: Arc<LinuxSandbox>,
    id: SandboxId,
    env: Vec<(String, String)>,
    _scratch: Scratch,
}

impl DbPod {
    fn start(image: &DataImage, tag: &str, workspace: WorkspaceBytes) -> DbPod {
        DbPod::start_with(image, tag, &["app", "db"], data_limits(), workspace)
    }

    /// A pod of these containers from `postgres:17` under these limits;
    /// one of them must be `db`. With `["db"]` the database container is
    /// the first and holds the workspace.
    fn start_with(
        image: &DataImage,
        tag: &str,
        containers: &[&str],
        limits: PodLimits,
        workspace: WorkspaceBytes,
    ) -> DbPod {
        let scratch = Scratch::new(tag);
        let sandbox = Arc::new(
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
                shim: None,
            })
            .unwrap_or_else(|e| panic!("new: {e}")),
        );
        let container = |n: &str| ContainerSpec {
            name: name(n),
            rootfs: image.rootfs.clone(),
        };
        let id = sandbox
            .create(&SandboxSpec {
                phase: Phase::Agent,
                containers: containers.iter().map(|c| container(c)).collect(),
                workspace,
                dependencies: vec![],
                brokers: vec![],
                limits,
                user: USER,
            })
            .unwrap_or_else(|e| panic!("create: {e}"));
        let pod = DbPod {
            sandbox,
            id,
            env: image.env.clone(),
            _scratch: scratch,
        };
        pod.service(
            "initdb --no-sync -U postgres --auth=trust >/tmp/initdb.log 2>&1 && \
             exec postgres -k /tmp -c listen_addresses=127.0.0.1 -c max_wal_size=128MB \
             >/tmp/postgres.log 2>&1",
        );
        let ready = Instant::now();
        loop {
            let out = pod.sh("pg_isready -h 127.0.0.1 -p 5432", &[]);
            if out.status == ExitStatus::Code(0) {
                break;
            }
            if ready.elapsed() > READY {
                let logs = pod.sh("cat /tmp/initdb.log /tmp/postgres.log", &[]);
                panic!(
                    "PostgreSQL did not accept connections within {READY:?}:\n{}\n{}",
                    shown(&out),
                    shown(&logs)
                );
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        println!(
            "data acceptance: {tag}: PostgreSQL ready after {:.1} s",
            ready.elapsed().as_secs_f64()
        );
        pod
    }

    /// libpq's variables for the pod's server, next to the image's `Env`.
    fn libpq_env(&self) -> Vec<(String, String)> {
        let mut env = self.env.clone();
        for (k, v) in [
            ("PGHOST", "127.0.0.1"),
            ("PGPORT", "5432"),
            ("PGUSER", "postgres"),
        ] {
            env.push((k.to_owned(), v.to_owned()));
        }
        env
    }

    /// A script in `db` with positional arguments, under `limits`.
    fn sh_limited(&self, script: &str, args: &[&str], limits: Limits) -> ExecResult {
        let mut argv = vec![String::from("-c"), script.to_owned(), String::from("sh")];
        argv.extend(args.iter().map(|a| (*a).to_owned()));
        let command = Command {
            container: name("db"),
            program: String::from("/bin/sh"),
            args: argv,
            environment: self.libpq_env(),
        };
        self.sandbox
            .exec(&self.id, &command, &limits)
            .unwrap_or_else(|e| panic!("exec of {script}: {e}"))
    }

    fn sh(&self, script: &str, args: &[&str]) -> ExecResult {
        self.sh_limited(script, args, limits())
    }

    fn service(&self, script: &str) {
        self.sandbox
            .start(&self.id, &command("db", &self.libpq_env(), script))
            .unwrap_or_else(|e| panic!("start {script}: {e}"));
    }

    /// psql on `database`, its output with `-A -t`.
    fn psql(&self, database: &str, statement: &str) -> ExecResult {
        self.sh(
            "exec psql -X -q -A -t -v ON_ERROR_STOP=1 \"$@\"",
            &[&format!("--dbname={database}"), "-c", statement],
        )
    }

    /// psql that must succeed; its output.
    fn query(&self, database: &str, statement: &str) -> String {
        let out = self.psql(database, statement);
        assert_eq!(
            out.status,
            ExitStatus::Code(0),
            "{statement}: {}",
            shown(&out)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// A session that holds `database` open: psql sleeping in it, then a
    /// shell that stays, so the service never ends when a `FORCE` ends the
    /// session (a service that ends fails the pod, ADR-042 D8). Returns
    /// once the server lists the session.
    fn hold_open(&self, database: &str) {
        self.service(&format!(
            "psql -X -q --dbname={database} -c 'SELECT pg_sleep(600)' >/dev/null 2>&1; \
             exec sleep 86400"
        ));
        let started = Instant::now();
        let count = format!("SELECT count(*) FROM pg_stat_activity WHERE datname = '{database}'");
        while self.query("postgres", &count).trim() != "1" {
            assert!(
                started.elapsed() < READY,
                "no session on {database} after {READY:?}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn config(&self, prefix: &str) -> PostgresConfig {
        self.registered(prefix, vec![])
    }

    /// [`Self::config`] with these registered dumps (ADR-056).
    fn registered(&self, prefix: &str, dumps: Vec<RegisteredDump>) -> PostgresConfig {
        PostgresConfig {
            container: name("db"),
            shell: String::from("/bin/sh"),
            environment: self.libpq_env(),
            maintenance_database: String::from("postgres"),
            prefix: prefix.to_owned(),
            limits: limits(),
            dumps,
            // The CI runners mount /proc without hidepid, and the test
            // dumps are no secret (ADR-056, D8).
            allow_dump_in_argv: true,
        }
    }

    /// The names of the databases with this prefix.
    fn databases(&self, prefix: &str) -> String {
        self.query(
            "postgres",
            &format!(
                "SELECT string_agg(datname, ',' ORDER BY datname) FROM pg_database \
                 WHERE datname LIKE '{prefix}\\_%'"
            ),
        )
        .trim()
        .to_owned()
    }

    /// What the adapter's seed directory holds in `db`.
    fn seed_files(&self) -> String {
        let out = self.sh("ls -A /tmp/boneli-data 2>/dev/null; true", &[]);
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// Copies the file `inside` of `db` to `host` in slices of 64 MiB
    /// through exec stdout, so the runner holds one slice at a time, and
    /// registers it: its size and the SHA-256 computed here, which must
    /// equal the pod's `sha256sum`.
    fn take_out(
        &self,
        inside: &str,
        host: &Path,
        format: DumpFormat,
        transfer_ms: u64,
    ) -> RegisteredDump {
        const SLICE_MIB: u64 = 64;
        let size: u64 = self
            .query_sh("wc -c < \"$1\"", &[inside])
            .trim()
            .parse()
            .expect("a size");
        let mut file = fs::File::create(host).expect("the host file");
        let mut hash = Sha256::new();
        let mut written = 0u64;
        for k in 0..size.div_ceil(SLICE_MIB << 20) {
            let skip = (k * SLICE_MIB).to_string();
            let out = self.sh_limited(
                "exec dd if=\"$1\" bs=1048576 skip=\"$2\" count=64 status=none",
                &[inside, &skip],
                Limits {
                    wall_ms: WALL_MS,
                    output_bytes: SLICE_MIB << 20,
                },
            );
            assert_eq!(
                out.status,
                ExitStatus::Code(0),
                "slice {k}: {}",
                shown(&out)
            );
            hash.update(&out.stdout);
            file.write_all(&out.stdout).expect("write the slice");
            written += out.stdout.len() as u64;
        }
        file.sync_all().expect("sync");
        assert_eq!(written, size, "{inside}");
        let sha256 = hex(&hash.finish());
        let in_pod = self.query_sh("sha256sum < \"$1\"", &[inside]);
        assert_eq!(in_pod.split(' ').next(), Some(sha256.as_str()), "{inside}");
        RegisteredDump {
            name: host
                .file_name()
                .and_then(|n| n.to_str())
                .expect("a UTF-8 name")
                .to_owned(),
            path: host.to_path_buf(),
            bytes: size,
            sha256,
            format,
            transfer_ms,
        }
    }

    /// A script in `db` that must succeed; its stdout.
    fn query_sh(&self, script: &str, args: &[&str]) -> String {
        let out = self.sh(script, args);
        assert_eq!(out.status, ExitStatus::Code(0), "{script}: {}", shown(&out));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// What the server holds: databases and their summed size in bytes.
    fn footprint(&self) -> String {
        self.query(
            "postgres",
            "SELECT count(*) || ' databases, ' || sum(pg_database_size(oid)) || ' bytes' \
             FROM pg_database",
        )
        .trim()
        .to_owned()
    }
}

/// The lower-case hex of a digest, as `sha256sum` prints it.
fn hex(digest: &[u8]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// A registration of `bytes`, written to `path` on the host.
fn register(path: &Path, bytes: &[u8], format: DumpFormat) -> RegisteredDump {
    fs::write(path, bytes).expect("the host file");
    RegisteredDump {
        name: path
            .file_name()
            .and_then(|n| n.to_str())
            .expect("a UTF-8 name")
            .to_owned(),
        path: path.to_path_buf(),
        bytes: bytes.len() as u64,
        sha256: hex(&Sha256::digest(bytes)),
        format,
        transfer_ms: WALL_MS,
    }
}

/// The adapter's sandbox, counting and timing its execs; the appends are
/// the execs whose script decodes base64.
struct Timed {
    pod: Arc<LinuxSandbox>,
    execs: AtomicU64,
    appends: AtomicU64,
    append_micros: AtomicU64,
    /// The slowest exec so far.
    slowest_micros: AtomicU64,
    /// Every exec: what it was and how long it took, in microseconds.
    log: Mutex<Vec<(&'static str, u64)>>,
}

impl Timed {
    fn new(pod: &Arc<LinuxSandbox>) -> Arc<Timed> {
        Arc::new(Timed {
            pod: Arc::clone(pod),
            execs: AtomicU64::new(0),
            appends: AtomicU64::new(0),
            append_micros: AtomicU64::new(0),
            slowest_micros: AtomicU64::new(0),
            log: Mutex::new(Vec::new()),
        })
    }

    /// What an exec of the adapter is, by its script and its statements.
    fn kind(command: &Command) -> &'static str {
        let script = command.args.get(1).map_or("", String::as_str);
        if script.contains("base64 -d") {
            "append"
        } else if script.contains("mkdir -p /tmp/boneli-data") {
            "prepare"
        } else if script.contains("pg_restore") || script.contains("--file=") {
            "restore"
        } else if command.args.iter().any(|a| a.starts_with("ALTER DATABASE")) {
            "make template"
        } else if command
            .args
            .iter()
            .any(|a| a.starts_with("CREATE DATABASE"))
        {
            "create"
        } else {
            "other"
        }
    }

    /// The durations of the execs of this kind since entry `from` of the
    /// log, in microseconds.
    fn times(&self, from: usize, kind: &str) -> Vec<u64> {
        let log = self.log.lock().unwrap_or_else(PoisonError::into_inner);
        log[from..]
            .iter()
            .filter(|(k, _)| *k == kind)
            .map(|(_, t)| *t)
            .collect()
    }

    fn logged(&self) -> usize {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

impl Sandbox for Timed {
    fn create(&self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        self.pod.create(spec)
    }

    fn exec(
        &self,
        id: &SandboxId,
        command: &Command,
        limits: &Limits,
    ) -> Result<ExecResult, SandboxError> {
        let started = Instant::now();
        let result = self.pod.exec(id, command, limits);
        let micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.execs.fetch_add(1, Ordering::SeqCst);
        self.slowest_micros.fetch_max(micros, Ordering::SeqCst);
        let kind = Timed::kind(command);
        if kind == "append" {
            self.appends.fetch_add(1, Ordering::SeqCst);
            self.append_micros.fetch_add(micros, Ordering::SeqCst);
        }
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((kind, micros));
        result
    }

    fn start(&self, id: &SandboxId, command: &Command) -> Result<(), SandboxError> {
        self.pod.start(id, command)
    }

    fn service_refusals(&self, id: &SandboxId) -> Result<Vec<ServiceRefusals>, SandboxError> {
        self.pod.service_refusals(id)
    }

    fn copy_out(&self, id: &SandboxId, path: &RelativePath) -> Result<Vec<u8>, SandboxError> {
        self.pod.copy_out(id, path)
    }

    fn export(&self, id: &SandboxId) -> Result<Vec<u8>, SandboxError> {
        self.pod.export(id)
    }

    fn seal(&self, id: &SandboxId, paths: &[RelativePath]) -> Result<LayerRef, SandboxError> {
        self.pod.seal(id, paths)
    }

    fn release(&self, layer: &LayerRef) -> Result<(), SandboxError> {
        self.pod.release(layer)
    }

    fn destroy(&self, id: &SandboxId) -> Result<(), SandboxError> {
        self.pod.destroy(id)
    }
}

/// What [`Late`] does to the next psql run whose last statement starts
/// with the text.
enum Kill {
    Nothing,
    /// The run ends in the server, then the exec reports a wall-time
    /// kill: the server committed.
    After(String),
    /// The run goes to a service that sleeps 5 s in its session before
    /// the statements, with the adapter's own psql flags, and the exec
    /// reports a wall-time kill once the server lists that session: a
    /// backend that runs on after its psql was killed, and commits unless
    /// the adapter ends it.
    Before(String),
    /// The same, waiting for the session under this listed name (one a
    /// setting of the configuration gives it, #191).
    BeforeAs(String, String),
}

/// The adapter's sandbox with a late kill to order (#188 review).
struct Late {
    pod: Arc<LinuxSandbox>,
    kill: Mutex<Kill>,
}

impl Late {
    fn arm(&self, kill: Kill) {
        *self.kill.lock().unwrap_or_else(PoisonError::into_inner) = kill;
    }

    /// The order for `command`, taken once it matches.
    fn take(&self, command: &Command) -> Kill {
        let mut kill = self.kill.lock().unwrap_or_else(PoisonError::into_inner);
        let last = command.args.last().map_or("", String::as_str);
        let matches = match &*kill {
            Kill::After(p) | Kill::Before(p) | Kill::BeforeAs(p, _) => last.starts_with(p.as_str()),
            Kill::Nothing => false,
        };
        if matches {
            std::mem::replace(&mut *kill, Kill::Nothing)
        } else {
            Kill::Nothing
        }
    }

    fn killed(refusals: Refusals) -> Result<ExecResult, SandboxError> {
        Ok(ExecResult {
            status: ExitStatus::TimedOut,
            stdout: vec![],
            stderr: vec![],
            refusals,
        })
    }
}

impl Sandbox for Late {
    fn create(&self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        self.pod.create(spec)
    }

    fn exec(
        &self,
        id: &SandboxId,
        command: &Command,
        limits: &Limits,
    ) -> Result<ExecResult, SandboxError> {
        match self.take(command) {
            Kill::Nothing => self.pod.exec(id, command, limits),
            Kill::After(_) => {
                let result = self.pod.exec(id, command, limits)?;
                assert_eq!(result.status, ExitStatus::Code(0), "{}", shown(&result));
                Late::killed(result.refusals)
            }
            kill @ (Kill::Before(_) | Kill::BeforeAs(..)) => {
                let application = match kill {
                    Kill::BeforeAs(_, listed) => listed,
                    _ => command
                        .environment
                        .iter()
                        .rev()
                        .find(|(k, _)| k == "PGAPPNAME")
                        .map(|(_, v)| v.clone())
                        .expect("the adapter names its session"),
                };
                let mut args = vec![
                    String::from("-c"),
                    String::from(
                        "psql -X -q -v ON_ERROR_STOP=1 -c 'SELECT pg_sleep(5)' \"$@\" \
                         >/dev/null 2>&1; exec sleep 86400",
                    ),
                    String::from("late"),
                ];
                args.extend(command.args.iter().skip(3).cloned());
                self.pod.start(
                    id,
                    &Command {
                        container: command.container.clone(),
                        program: String::from("/bin/sh"),
                        args,
                        environment: command.environment.clone(),
                    },
                )?;
                let environment: Vec<_> = command
                    .environment
                    .iter()
                    .filter(|(k, _)| k != "PGAPPNAME")
                    .cloned()
                    .collect();
                let listed = Command {
                    container: command.container.clone(),
                    program: String::from("/bin/sh"),
                    args: vec![
                        String::from("-c"),
                        String::from("exec psql -X -q -A -t -c \"$1\""),
                        String::from("sh"),
                        format!(
                            "SELECT count(*) FROM pg_stat_activity \
                             WHERE application_name = '{application}' \
                             AND pid <> pg_backend_pid()"
                        ),
                    ],
                    environment,
                };
                let started = Instant::now();
                loop {
                    let out = self.pod.exec(id, &listed, limits)?;
                    if String::from_utf8_lossy(&out.stdout).trim() == "1" {
                        break;
                    }
                    assert!(started.elapsed() < READY, "no session {application}");
                    std::thread::sleep(Duration::from_millis(50));
                }
                Late::killed(Refusals::none())
            }
        }
    }

    fn start(&self, id: &SandboxId, command: &Command) -> Result<(), SandboxError> {
        self.pod.start(id, command)
    }

    fn service_refusals(&self, id: &SandboxId) -> Result<Vec<ServiceRefusals>, SandboxError> {
        self.pod.service_refusals(id)
    }

    fn copy_out(&self, id: &SandboxId, path: &RelativePath) -> Result<Vec<u8>, SandboxError> {
        self.pod.copy_out(id, path)
    }

    fn export(&self, id: &SandboxId) -> Result<Vec<u8>, SandboxError> {
        self.pod.export(id)
    }

    fn seal(&self, id: &SandboxId, paths: &[RelativePath]) -> Result<LayerRef, SandboxError> {
        self.pod.seal(id, paths)
    }

    fn release(&self, layer: &LayerRef) -> Result<(), SandboxError> {
        self.pod.release(layer)
    }

    fn destroy(&self, id: &SandboxId) -> Result<(), SandboxError> {
        self.pod.destroy(id)
    }
}

/// Changes and reads a copy through psql in `db`.
struct SqlProbe<'a>(&'a DbPod);

impl<S: Sandbox + ?Sized> contract::data::Probe<PostgresData<S>> for SqlProbe<'_> {
    fn change(&self, _: &PostgresData<S>, copy: &DatabaseCopy) -> Result<(), String> {
        let out = self
            .0
            .psql(copy.as_str(), "INSERT INTO seed VALUES ('changed')");
        if out.status == ExitStatus::Code(0) {
            Ok(())
        } else {
            Err(shown(&out))
        }
    }

    fn changed(&self, _: &PostgresData<S>, copy: &DatabaseCopy) -> Result<bool, String> {
        let out = self.0.psql(
            copy.as_str(),
            "SELECT count(*) FROM seed WHERE v = 'changed'",
        );
        match (out.status, String::from_utf8_lossy(&out.stdout).trim()) {
            (ExitStatus::Code(0), "0") => Ok(false),
            (ExitStatus::Code(0), "1") => Ok(true),
            _ => Err(shown(&out)),
        }
    }

    fn exists(&self, _: &PostgresData<S>, copy: &DatabaseCopy) -> Result<bool, String> {
        let out = self.0.psql(
            "postgres",
            &format!(
                "SELECT count(*) FROM pg_database WHERE datname = '{}'",
                copy.as_str()
            ),
        );
        match (out.status, String::from_utf8_lossy(&out.stdout).trim()) {
            (ExitStatus::Code(0), "0") => Ok(false),
            (ExitStatus::Code(0), "1") => Ok(true),
            _ => Err(shown(&out)),
        }
    }

    /// The workspace as `Sandbox::export` returns it: the input of the
    /// diff and of the patch policy (ADR-056, D5).
    fn workspace(&self, _: &PostgresData<S>, id: &SandboxId) -> Result<Vec<u8>, String> {
        self.0.sandbox.export(id).map_err(|e| e.to_string())
    }
}

fn secs(d: Duration) -> String {
    format!("{:.3} s", d.as_secs_f64())
}

/// The `DataSnapshot` contract suite on real PostgreSQL (ADR-048, D8),
/// with `sql:seed.sql` of 250,000 bytes, then the timings ADR-048 records:
/// one load (bytes, execs, appends and their throughput) and five copies
/// and removals.
#[test]
#[ignore = "network: pulls postgres:17 from Docker Hub; host: user namespaces, cgroup v2 delegation"]
fn postgres_data_passes_contract() {
    let image = data_image();
    let seed = seed_sql();
    let pod = DbPod::start(&image, "contract", workspace_with("seed.sql", seed.clone()));
    let timed = Timed::new(&pod.sandbox);
    let n = AtomicU64::new(0);
    let make = || {
        let k = n.fetch_add(1, Ordering::SeqCst) + 1;
        contract::data::Database {
            adapter: PostgresData::new(Arc::clone(&timed), pod.config(&format!("k{k}")))
                .expect("a valid config"),
            sandbox: pod.id.clone(),
            source: SnapshotSource::new(String::from("sql:seed.sql")),
        }
    };
    let started = Instant::now();
    assert_eq!(contract::data::run(make, &SqlProbe(&pod)), Ok(()));
    println!(
        "data acceptance: contract ({} clauses) passed in {}; the server holds {}",
        contract::data::CLAUSES.len(),
        secs(started.elapsed()),
        pod.footprint()
    );

    // The timings: one load, five copies and removals.
    let data = PostgresData::new(Arc::clone(&timed), pod.config("t")).expect("a valid config");
    let (execs, appends, append_micros) = (
        timed.execs.load(Ordering::SeqCst),
        timed.appends.load(Ordering::SeqCst),
        timed.append_micros.load(Ordering::SeqCst),
    );
    let started = Instant::now();
    let snapshot = data
        .load(&pod.id, &SnapshotSource::new(String::from("sql:seed.sql")))
        .unwrap_or_else(|e| panic!("load: {e}"));
    let load = started.elapsed();
    let load_execs = timed.execs.load(Ordering::SeqCst) - execs;
    let load_appends = timed.appends.load(Ordering::SeqCst) - appends;
    let load_append_micros = timed.append_micros.load(Ordering::SeqCst) - append_micros;
    assert_eq!(load_appends, 3, "250,000 bytes are 3 chunks");
    println!(
        "data acceptance: load of {} bytes: {} in {load_execs} execs; {load_appends} appends in \
         {:.1} ms ({:.1} ms each, {:.2} MB/s of seed)",
        seed.len(),
        secs(load),
        load_append_micros as f64 / 1e3,
        load_append_micros as f64 / 1e3 / load_appends as f64,
        seed.len() as f64 / load_append_micros as f64,
    );
    let mut copies = Vec::new();
    for k in 0..5 {
        let started = Instant::now();
        let copy = data
            .copy(&snapshot, &RunId::new(format!("timing-{k}")))
            .unwrap_or_else(|e| panic!("copy: {e}"));
        copies.push((copy, started.elapsed()));
    }
    let mut removes = Vec::new();
    for (copy, _) in &copies {
        let started = Instant::now();
        data.remove_copy(copy)
            .unwrap_or_else(|e| panic!("remove_copy: {e}"));
        removes.push(started.elapsed());
    }
    let mut copy_times: Vec<Duration> = copies.iter().map(|(_, d)| *d).collect();
    copy_times.sort();
    removes.sort();
    println!(
        "data acceptance: copy min {} median {} max {}; remove min {} median {} max {}",
        secs(copy_times[0]),
        secs(copy_times[2]),
        secs(copy_times[4]),
        secs(removes[0]),
        secs(removes[2]),
        secs(removes[4]),
    );
    // The per-command hang bound against the slowest exec of the whole
    // test, the contract's included (ADR-048, D8).
    let slowest = timed.slowest_micros.load(Ordering::SeqCst);
    println!(
        "data acceptance: slowest exec {:.3} s of {} execs; the {} ms bound is {:.0}x it",
        slowest as f64 / 1e6,
        timed.execs.load(Ordering::SeqCst),
        WALL_MS,
        WALL_MS as f64 * 1e3 / slowest.max(1) as f64,
    );
    pod.sandbox.destroy(&pod.id).expect("destroy");

    // The suite once more with a registered dump (ADR-056), on a pod whose
    // one container `db` holds the workspace: the dump lands in that
    // container's `/tmp`, and `load-leaves-workspace` checks the export.
    let host = Scratch::new("registered-small");
    let pod = DbPod::start_with(
        &image,
        "contract-registered",
        &["db"],
        data_limits(),
        workspace_with("README", b"the workspace of the registered run\n".to_vec()),
    );
    pod.query("postgres", "CREATE DATABASE src");
    pod.query(
        "src",
        "CREATE TABLE seed (v text); \
         INSERT INTO seed SELECT 'row-' || lpad(g::text, 6, '0') FROM generate_series(1, 6249) g",
    );
    let dump = pod.sh_limited(
        "exec pg_dump -Fc --dbname=src",
        &[],
        Limits {
            wall_ms: WALL_MS,
            output_bytes: 8 << 20,
        },
    );
    assert_eq!(dump.status, ExitStatus::Code(0), "{}", shown(&dump));
    let small = register(&host.path("small"), &dump.stdout, DumpFormat::Custom);
    let timed = Timed::new(&pod.sandbox);
    let n = AtomicU64::new(0);
    let make = || {
        let k = n.fetch_add(1, Ordering::SeqCst) + 1;
        contract::data::Database {
            adapter: PostgresData::new(
                Arc::clone(&timed),
                pod.registered(&format!("r{k}"), vec![small.clone()]),
            )
            .expect("a valid config"),
            sandbox: pod.id.clone(),
            source: SnapshotSource::new(String::from("registered:small")),
        }
    };
    let started = Instant::now();
    assert_eq!(contract::data::run(make, &SqlProbe(&pod)), Ok(()));
    assert!(pod.seed_files().is_empty(), "{}", pod.seed_files());
    println!(
        "data acceptance: contract with registered:small ({} bytes) passed in {} in a \
         one-container pod",
        small.bytes,
        secs(started.elapsed()),
    );
    pod.sandbox.destroy(&pod.id).expect("destroy");
}

/// The source forms, sessions and refusals of ADR-048 on real PostgreSQL:
/// independent copies for runs `bug-1` and `bug-2` (#31's acceptance), the
/// template refusing connections and `DROP`, `FORCE` with an open session,
/// `database:` with a session on the source, a prefix collision, and the
/// `dump:` round trip through `pg_dump -Fc` into a second pod.
#[test]
#[ignore = "network: pulls postgres:17 from Docker Hub; host: user namespaces, cgroup v2 delegation"]
fn postgres_data_forms_and_sessions() {
    let image = data_image();
    let pod = DbPod::start(&image, "forms", workspace_with("seed.sql", seed_sql()));
    let data = PostgresData::new(Arc::clone(&pod.sandbox), pod.config("f")).expect("config");
    let source = |text: &str| SnapshotSource::new(text.to_owned());
    let snapshot = data
        .load(&pod.id, &source("sql:seed.sql"))
        .unwrap_or_else(|e| panic!("load: {e}"));

    // #31's acceptance: two bugs on one snapshot, independent copies.
    let one = data
        .copy(&snapshot, &RunId::new(String::from("bug-1")))
        .expect("copy for bug-1");
    let two = data
        .copy(&snapshot, &RunId::new(String::from("bug-2")))
        .expect("copy for bug-2");
    pod.query(one.as_str(), "INSERT INTO seed VALUES ('bug-1 only')");
    let count = "SELECT count(*) FROM seed WHERE v = 'bug-1 only'";
    assert_eq!(pod.query(one.as_str(), count).trim(), "1");
    assert_eq!(pod.query(two.as_str(), count).trim(), "0");

    // The template takes no connection and no DROP.
    let connect = pod.psql(snapshot.as_str(), "SELECT 1");
    assert_ne!(connect.status, ExitStatus::Code(0), "{}", shown(&connect));
    assert!(
        String::from_utf8_lossy(&connect.stderr).contains("not currently accepting connections"),
        "{}",
        shown(&connect)
    );
    let dropped = pod.psql(
        "postgres",
        &format!("DROP DATABASE \"{}\"", snapshot.as_str()),
    );
    assert_ne!(dropped.status, ExitStatus::Code(0), "{}", shown(&dropped));
    assert!(
        String::from_utf8_lossy(&dropped.stderr).contains("cannot drop a template database"),
        "{}",
        shown(&dropped)
    );

    // FORCE: a copy with a session open is removed.
    pod.hold_open(two.as_str());
    data.remove_copy(&two)
        .unwrap_or_else(|e| panic!("remove_copy with a session open: {e}"));
    let gone = format!(
        "SELECT count(*) FROM pg_database WHERE datname = '{}'",
        two.as_str()
    );
    assert_eq!(pod.query("postgres", &gone).trim(), "0");

    // `database:`: a database a program seeded, copied as the template.
    pod.query("postgres", "CREATE DATABASE seeded");
    pod.query(
        "seeded",
        "CREATE TABLE t (v text); INSERT INTO t VALUES ('a'), ('b')",
    );
    let from_db = data
        .load(&pod.id, &source("database:seeded"))
        .unwrap_or_else(|e| panic!("load database:seeded: {e}"));
    let three = data
        .copy(&from_db, &RunId::new(String::from("bug-3")))
        .expect("copy");
    assert_eq!(
        pod.query(three.as_str(), "SELECT v FROM t ORDER BY v"),
        "a\nb\n"
    );
    pod.query(three.as_str(), "INSERT INTO t VALUES ('c')");
    assert_eq!(pod.query("seeded", "SELECT count(*) FROM t").trim(), "2");

    // A session on the source: the load fails and names it.
    pod.hold_open("seeded");
    match data.load(&pod.id, &source("database:seeded")) {
        Err(DataError::Failed { detail }) => {
            println!("data acceptance: a busy source: {detail}");
            assert!(detail.contains("being accessed by other users"), "{detail}");
        }
        other => panic!("a busy source gave {other:?}"),
    }

    // A second adapter with the same prefix fails at its first load and
    // leaves the first adapter's snapshot as it was.
    let other = PostgresData::new(Arc::clone(&pod.sandbox), pod.config("f")).expect("config");
    match other.load(&pod.id, &source("sql:seed.sql")) {
        Err(DataError::Failed { detail }) => {
            assert!(detail.contains("already exists"), "{detail}");
        }
        result => panic!("a colliding prefix gave {result:?}"),
    }
    let flags = format!(
        "SELECT datistemplate, datallowconn FROM pg_database WHERE datname = '{}'",
        snapshot.as_str()
    );
    assert_eq!(pod.query("postgres", &flags), "t|f\n");
    assert!(
        data.copy(&snapshot, &RunId::new(String::from("bug-4")))
            .is_ok()
    );
    assert_eq!(
        other.copy(&snapshot, &RunId::new(String::from("bug-5"))),
        Err(DataError::UnknownSnapshot)
    );

    // `dump:`: `pg_dump -Fc` of a copy, read raw from stdout, loaded in a
    // second pod, gives a copy with the same rows.
    let rows = pod.query(one.as_str(), "SELECT v FROM seed ORDER BY v");
    let dump = pod.sh_limited(
        "exec pg_dump -Fc \"$1\"",
        &[&format!("--dbname={}", one.as_str())],
        Limits {
            wall_ms: WALL_MS,
            output_bytes: 8 << 20,
        },
    );
    assert_eq!(dump.status, ExitStatus::Code(0), "{}", shown(&dump));
    println!("data acceptance: pg_dump -Fc: {} bytes", dump.stdout.len());

    // `registered:` (ADR-056): the same dump registered on the host, loaded
    // here (the agent's pod) and below in the second pod (the verify pod).
    // An unregistered name runs no exec; a registration with another
    // file's digest fails in the pod, before any restore, and leaves no
    // database and no file.
    let host = Scratch::new("registered-forms");
    let forms = register(&host.path("forms"), &dump.stdout, DumpFormat::Custom);
    let mut wrong = register(&host.path("wrong"), &dump.stdout, DumpFormat::Custom);
    wrong.sha256 = hex(&Sha256::digest(b"another file"));
    let timed = Timed::new(&pod.sandbox);
    let registered = PostgresData::new(
        Arc::clone(&timed),
        pod.registered("r", vec![forms.clone(), wrong]),
    )
    .expect("config");
    let agent_copy = {
        let snapshot = registered
            .load(&pod.id, &source("registered:forms"))
            .unwrap_or_else(|e| panic!("load registered:forms: {e}"));
        registered
            .copy(&snapshot, &RunId::new(String::from("bug-1")))
            .expect("copy")
    };
    let agent_rows = pod.query(agent_copy.as_str(), "SELECT v FROM seed ORDER BY v");
    assert_eq!(agent_rows, rows);
    let before = timed.execs.load(Ordering::SeqCst);
    match registered.load(&pod.id, &source("registered:absent")) {
        Err(DataError::Failed { detail }) => {
            assert!(detail.contains("is not registered"), "{detail}");
        }
        other => panic!("an unregistered name gave {other:?}"),
    }
    assert_eq!(timed.execs.load(Ordering::SeqCst), before, "an exec ran");
    let databases = pod.databases("r");
    match registered.load(&pod.id, &source("registered:wrong")) {
        Err(DataError::Failed { detail }) => {
            println!("data acceptance: a wrong digest: {detail}");
            assert!(detail.contains("has SHA-256"), "{detail}");
        }
        other => panic!("a wrong digest gave {other:?}"),
    }
    assert_eq!(pod.databases("r"), databases, "a database was left");
    assert!(pod.seed_files().is_empty(), "{}", pod.seed_files());

    let services = pod.sandbox.service_refusals(&pod.id).expect("records");
    for service in &services {
        print_refusals(
            &format!("the service {}", service.program),
            &service.refusals,
        );
    }
    println!(
        "data acceptance: forms: the server holds {}",
        pod.footprint()
    );
    pod.sandbox.destroy(&pod.id).expect("destroy");

    let second = DbPod::start(&image, "dump", workspace_with("seed.dump", dump.stdout));
    let restored =
        PostgresData::new(Arc::clone(&second.sandbox), second.config("g")).expect("config");
    let snapshot = restored
        .load(&second.id, &source("dump:seed.dump"))
        .unwrap_or_else(|e| panic!("load dump:seed.dump: {e}"));
    let copy = restored
        .copy(&snapshot, &RunId::new(String::from("bug-1")))
        .expect("copy");
    assert_eq!(
        second.query(copy.as_str(), "SELECT v FROM seed ORDER BY v"),
        rows
    );
    let verify = PostgresData::new(
        Arc::clone(&second.sandbox),
        second.registered("v", vec![forms]),
    )
    .expect("config");
    let verify_copy = verify
        .load(&second.id, &source("registered:forms"))
        .and_then(|snapshot| verify.copy(&snapshot, &RunId::new(String::from("bug-1"))))
        .unwrap_or_else(|e| panic!("registered:forms in the verify pod: {e}"));
    assert_eq!(
        second.query(verify_copy.as_str(), "SELECT v FROM seed ORDER BY v"),
        agent_rows
    );
    assert_eq!(
        restored.copy(
            &SnapshotId::new(format!("{}x", snapshot.as_str())),
            &RunId::new(String::from("bug-2"))
        ),
        Err(DataError::UnknownSnapshot)
    );
    second.sandbox.destroy(&second.id).expect("destroy");
}

/// The #188 review on real PostgreSQL. A seed that prints far more than
/// `output_bytes` loads, and one that fails after as much noise reports
/// its error. A late kill after the server committed a copy's `CREATE` or
/// a snapshot's `ALTER` (a half-made template), and one while the server
/// still runs a copy's session, leave no database behind.
#[test]
#[ignore = "network: pulls postgres:17 from Docker Hub; host: user namespaces, cgroup v2 delegation"]
fn postgres_data_noise_and_late_kills() {
    let image = data_image();
    let pod = DbPod::start(
        &image,
        "late",
        workspace_of(vec![
            ("bad.sql", noisy_sql(true)),
            ("noisy.sql", noisy_sql(false)),
        ]),
    );
    let late = Arc::new(Late {
        pod: Arc::clone(&pod.sandbox),
        kill: Mutex::new(Kill::Nothing),
    });
    let data = PostgresData::new(Arc::clone(&late), pod.config("l")).expect("config");
    let source = |text: &str| SnapshotSource::new(text.to_owned());
    let run = |text: &str| RunId::new(text.to_owned());
    let ours = || {
        pod.query(
            "postgres",
            "SELECT datname FROM pg_database WHERE datname LIKE 'l\\_%' ORDER BY datname",
        )
    };
    let sorted = |names: &[&str]| {
        let mut names: Vec<String> = names.iter().map(|n| format!("{n}\n")).collect();
        names.sort();
        names.concat()
    };

    // Noise: neither results nor NOTICEs count, and the WARNINGs are cut
    // to their tail.
    let noisy = data
        .load(&pod.id, &source("sql:noisy.sql"))
        .unwrap_or_else(|e| panic!("load sql:noisy.sql: {e}"));
    let copy = data.copy(&noisy, &run("bug-1")).expect("copy");
    assert_eq!(pod.query(copy.as_str(), "SELECT v FROM seed"), "loaded\n");
    match data.load(&pod.id, &source("sql:bad.sql")) {
        Err(DataError::Failed { detail }) => {
            println!(
                "data acceptance: a noisy failing seed: {} bytes of detail",
                detail.len()
            );
            assert!(detail.contains("the_last_error"), "{detail}");
            assert!(detail.len() < 300_000, "{} bytes", detail.len());
        }
        other => panic!("sql:bad.sql gave {other:?}"),
    }
    assert_eq!(ours(), sorted(&[noisy.as_str(), copy.as_str()]));

    // A copy's CREATE committed, then the kill.
    pod.query("postgres", "CREATE DATABASE seeded");
    pod.query(
        "seeded",
        "CREATE TABLE t (v text); INSERT INTO t VALUES ('a')",
    );
    let snapshot = data
        .load(&pod.id, &source("database:seeded"))
        .unwrap_or_else(|e| panic!("load database:seeded: {e}"));
    let kept = sorted(&[noisy.as_str(), snapshot.as_str(), copy.as_str()]);
    late.arm(Kill::After(String::from("CREATE DATABASE")));
    match data.copy(&snapshot, &run("bug-2")) {
        Err(DataError::Failed { detail }) => {
            assert!(detail.starts_with("copy: timed out"), "{detail}");
            assert!(!detail.contains("may remain"), "{detail}");
        }
        other => panic!("a late-killed copy gave {other:?}"),
    }
    assert_eq!(ours(), kept);

    // A copy's session still running when the adapter cleans up: ended
    // before its CREATE, which would otherwise commit 5 s later.
    late.arm(Kill::Before(String::from("CREATE DATABASE")));
    let started = Instant::now();
    match data.copy(&snapshot, &run("bug-3")) {
        Err(DataError::Failed { detail }) => {
            assert!(detail.starts_with("copy: timed out"), "{detail}");
            assert!(!detail.contains("may remain"), "{detail}");
        }
        other => panic!("a copy killed while running gave {other:?}"),
    }
    std::thread::sleep(Duration::from_secs(6).saturating_sub(started.elapsed()));
    assert_eq!(ours(), kept);

    // A snapshot's ALTER committed, then the kill: a closed template that
    // the cleanup opens again to drop.
    late.arm(Kill::After(String::from("ALTER DATABASE")));
    match data.load(&pod.id, &source("database:seeded")) {
        Err(DataError::Failed { detail }) => {
            assert!(detail.starts_with("make template: timed out"), "{detail}");
            assert!(!detail.contains("may remain"), "{detail}");
        }
        other => panic!("a late-killed template gave {other:?}"),
    }
    assert_eq!(ours(), kept);
    assert!(data.copy(&snapshot, &run("bug-4")).is_ok());
    pod.sandbox.destroy(&pod.id).expect("destroy");
}

/// #191 on real PostgreSQL: a misconfigured prefix and settings that
/// rename the adapter's sessions, each under a kill while the server
/// still runs the session (ADR-052).
///
/// - R1: a second adapter with the first's prefix, killed before its
///   `CREATE` of the name the first adapter's snapshot has: its cleanup
///   leaves that snapshot as it was.
/// - R2: a service file that sets `application_name`: a killed copy
///   leaves no database, and a copy that is not killed fails at the
///   session's guard.
/// - R3: `PGOPTIONS` with `-c application_name=` and `track_activities`
///   off: the startup packet's name wins and stays listed, so loads and
///   copies run and a killed copy leaves no database.
#[test]
#[ignore = "network: pulls postgres:17 from Docker Hub; host: user namespaces, cgroup v2 delegation"]
fn postgres_data_misconfiguration() {
    let image = data_image();
    let pod = DbPod::start(&image, "misconfig", workspace_with("seed.sql", seed_sql()));
    let late = Arc::new(Late {
        pod: Arc::clone(&pod.sandbox),
        kill: Mutex::new(Kill::Nothing),
    });
    let source = |text: &str| SnapshotSource::new(text.to_owned());
    let run = |text: &str| RunId::new(text.to_owned());
    let names = |prefix: &str| {
        pod.query(
            "postgres",
            &format!(
                "SELECT datname FROM pg_database WHERE datname LIKE '{prefix}\\_%' \
                 ORDER BY datname"
            ),
        )
    };
    // A killed session sleeps 5 s before its statements.
    let after_the_sleep = |started: Instant| {
        std::thread::sleep(Duration::from_secs(6).saturating_sub(started.elapsed()))
    };
    pod.query("postgres", "CREATE DATABASE seeded");
    pod.query(
        "seeded",
        "CREATE TABLE t (v text); INSERT INTO t VALUES ('a')",
    );

    // R1: the same prefix twice.
    let first = PostgresData::new(Arc::clone(&late), pod.config("m")).expect("config");
    let snapshot = first
        .load(&pod.id, &source("database:seeded"))
        .unwrap_or_else(|e| panic!("load database:seeded: {e}"));
    assert_eq!(snapshot.as_str(), "m_s1");
    let second = PostgresData::new(Arc::clone(&late), pod.config("m")).expect("config");
    late.arm(Kill::Before(String::from("CREATE DATABASE")));
    let started = Instant::now();
    match second.load(&pod.id, &source("database:seeded")) {
        Err(DataError::Failed { detail }) => {
            println!("data acceptance: a killed load under the same prefix: {detail}");
            assert!(detail.starts_with("create: timed out"), "{detail}");
            assert!(detail.contains("not the one this call created"), "{detail}");
        }
        other => panic!("a killed load under the same prefix gave {other:?}"),
    }
    after_the_sleep(started);
    let flags = "SELECT datistemplate, datallowconn FROM pg_database WHERE datname = 'm_s1'";
    assert_eq!(pod.query("postgres", flags), "t|f\n");
    let copy = first
        .copy(&snapshot, &run("bug-1"))
        .unwrap_or_else(|e| panic!("copy of m_s1: {e}"));
    assert_eq!(pod.query(copy.as_str(), "SELECT v FROM t"), "a\n");

    // R2: a service file. It names the server only, then also the
    // session.
    let service = |lines: &[&str]| {
        let out = pod.sh("printf '%s\\n' \"$@\" > /tmp/pg_service.conf", lines);
        assert_eq!(out.status, ExitStatus::Code(0), "{}", shown(&out));
    };
    service(&["[boneli]", "host=127.0.0.1", "port=5432", "user=postgres"]);
    let mut config = pod.config("o");
    config.environment.extend([
        (String::from("PGSERVICE"), String::from("boneli")),
        (
            String::from("PGSERVICEFILE"),
            String::from("/tmp/pg_service.conf"),
        ),
    ]);
    let data = PostgresData::new(Arc::clone(&late), config).expect("config");
    let snapshot = data
        .load(&pod.id, &source("database:seeded"))
        .unwrap_or_else(|e| panic!("load through the service: {e}"));
    service(&[
        "[boneli]",
        "host=127.0.0.1",
        "port=5432",
        "user=postgres",
        "application_name=operator",
    ]);
    late.arm(Kill::BeforeAs(
        String::from("CREATE DATABASE"),
        String::from("operator"),
    ));
    let started = Instant::now();
    match data.copy(&snapshot, &run("bug-2")) {
        Err(DataError::Failed { detail }) => {
            assert!(detail.starts_with("copy: timed out"), "{detail}");
            assert!(!detail.contains("may remain"), "{detail}");
        }
        other => panic!("a killed copy under the service gave {other:?}"),
    }
    after_the_sleep(started);
    assert_eq!(names("o"), format!("{}\n", snapshot.as_str()));
    match data.copy(&snapshot, &run("bug-3")) {
        Err(DataError::Failed { detail }) => {
            println!("data acceptance: a copy under the service: {detail}");
            assert!(detail.starts_with("copy: exit code 1"), "{detail}");
            assert!(detail.contains("listed as \\\"operator\\\""), "{detail}");
        }
        other => panic!("a copy under the service gave {other:?}"),
    }
    assert_eq!(names("o"), format!("{}\n", snapshot.as_str()));

    // R3: options in the startup packet.
    let mut config = pod.config("p");
    config.environment.push((
        String::from("PGOPTIONS"),
        String::from("-c application_name=operator -c track_activities=off"),
    ));
    let data = PostgresData::new(Arc::clone(&late), config).expect("config");
    let snapshot = data
        .load(&pod.id, &source("database:seeded"))
        .unwrap_or_else(|e| panic!("load under PGOPTIONS: {e}"));
    let copy = data
        .copy(&snapshot, &run("bug-4"))
        .unwrap_or_else(|e| panic!("copy under PGOPTIONS: {e}"));
    let kept = format!("{}\n{}\n", copy.as_str(), snapshot.as_str());
    assert_eq!(names("p"), kept);
    late.arm(Kill::Before(String::from("CREATE DATABASE")));
    let started = Instant::now();
    match data.copy(&snapshot, &run("bug-5")) {
        Err(DataError::Failed { detail }) => {
            assert!(detail.starts_with("copy: timed out"), "{detail}");
            assert!(!detail.contains("may remain"), "{detail}");
        }
        other => panic!("a killed copy under PGOPTIONS gave {other:?}"),
    }
    after_the_sleep(started);
    assert_eq!(names("p"), kept);
    pod.sandbox.destroy(&pod.id).expect("destroy");
}

/// The size the at-size acceptance carries: the registration cap, 1 GiB
/// (ADR-056, D3; #182 STOP 1).
const AT_SIZE: u64 = boneli_data_postgres::MAX_DUMP_BYTES;

/// Rows of 1,024 random bytes in the sample that sizes the generated
/// table. `pg_dump -Fd` writes a `bytea` as hex text, which gzip packs to
/// about 1,172 bytes per row (measured on the dev host at level 6: 990,000
/// rows gave a tar of 1,160,560,640 bytes twice); the sample's own dump
/// gives the bytes per row of this image's gzip, and the table gets as
/// many rows as fill 98 % of [`AT_SIZE`], so the tar ends just under it,
/// and zero blocks then fill it to exactly [`AT_SIZE`].
const SAMPLE_ROWS: u64 = 20_000;

/// `transfer_ms` of the 1 GiB registration (ADR-056, D3): 2 x the slowest
/// transport measured, the dev host's 162.2 s, rounded up to a whole
/// minute (CI: 74.3 s on x86_64, 127.9 s on arm64).
const BIG_TRANSFER_MS: u64 = 360_000;

/// `limits.wall_ms` of the 1 GiB load (ADR-056, D3): 2 x its slowest
/// exec, the restore, 20.0 s on the dev host, rounded up to a whole
/// minute (CI: 10.8 s on x86_64, 9.2 s on arm64).
const BIG_WALL_MS: u64 = 60_000;

/// The wall time of each command that makes the dump: a hang bound of the
/// test's own setup, not a value ADR-056 decides (`pg_dump` took up to
/// 47 s on the dev host).
const MAKE_WALL_MS: u64 = 1_800_000;

/// The pods of the at-size test (ADR-056, D3): each container's `/tmp` of
/// 4 GiB holds the 1 GiB tar, the 1 GiB it extracts to, the restored
/// snapshot, a copy and the WAL; 64 MiB + 2 x (4 GiB + 64 MiB) =
/// 8,791,261,184 bytes fits 9 GiB (`PodLimits::check`).
fn big_limits() -> PodLimits {
    PodLimits {
        memory_bytes: 9 << 30,
        processes: 256,
        cpu_millis: 2_000,
        workspace_bytes: 64 << 20,
        workspace_inodes: 10_000,
        tmp_bytes: 4 << 30,
        shm_bytes: 64 << 20,
    }
}

/// The time of `f` and its result.
fn timed<T>(f: impl FnOnce() -> T) -> (T, Duration) {
    let started = Instant::now();
    let out = f();
    (out, started.elapsed())
}

/// Min, median and max of microsecond times, in milliseconds.
fn spread(mut micros: Vec<u64>) -> String {
    micros.sort_unstable();
    let ms = |v: u64| v as f64 / 1e3;
    match micros.as_slice() {
        [] => String::from("none"),
        all => format!(
            "min {:.1} ms, median {:.1} ms, max {:.1} ms",
            ms(all[0]),
            ms(all[all.len() / 2]),
            ms(all[all.len() - 1])
        ),
    }
}

/// #182's acceptance at size (ADR-056, D7): a directory-format dump of
/// random data, packed as tar and filled to exactly 1 GiB, made in one pod
/// and copied to the runner's disk, is registered and loaded into a fresh
/// two-container pod. The workspace's export is the same before and after
/// and holds none of the dump; the restored rows and their checksum equal
/// the source's; the database container has loopback only and no route.
/// Prints what ADR-056's measurement table records.
#[test]
#[ignore = "network: pulls postgres:17 from Docker Hub; host: user namespaces, cgroup v2 delegation"]
fn postgres_data_registered_dump_at_size() {
    let image = data_image();
    let host = Scratch::new("registered-big");
    let memtotal = fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|m| m.lines().next().map(str::to_owned))
        .unwrap_or_default();
    println!("data acceptance: at size: host {memtotal}");
    let marker = {
        use std::hash::BuildHasher;
        let r = std::collections::hash_map::RandomState::new().hash_one(0u8);
        format!("t_{r:016x}")
    };
    let long = Limits {
        wall_ms: MAKE_WALL_MS,
        output_bytes: 1 << 20,
    };
    let workspace = || workspace_with("README", b"the workspace of the at-size run\n".to_vec());

    // The dump, made in a pod of its own.
    let make = DbPod::start_with(&image, "big-make", &["db"], big_limits(), workspace());
    let ok = |pod: &DbPod, script: &str, args: &[&str]| {
        let (out, took) = timed(|| pod.sh_limited(script, args, long));
        assert_eq!(out.status, ExitStatus::Code(0), "{script}: {}", shown(&out));
        (String::from_utf8_lossy(&out.stdout).into_owned(), took)
    };
    let psql = "exec psql -X -q -A -t -v ON_ERROR_STOP=1 \"$@\"";
    ok(
        &make,
        psql,
        &["--dbname=postgres", "-c", "CREATE DATABASE big"],
    );
    // gzip level 1: level 6 took 111 s on the dev host for the same rows.
    let dump = "exec pg_dump -Fd -Z 1 -f \"$1\" --dbname=big";
    let rows = |from: u64, to: u64| {
        format!(
            "INSERT INTO {marker} SELECT g, gen_random_bytes(1024) \
             FROM generate_series({from}, {to}) g"
        )
    };
    let create = format!("CREATE EXTENSION pgcrypto; CREATE TABLE {marker} (id int, v bytea)");
    ok(&make, psql, &["--dbname=big", "-c", &create]);
    ok(&make, psql, &["--dbname=big", "-c", &rows(1, SAMPLE_ROWS)]);
    ok(&make, dump, &["/tmp/sample"]);
    let (sample, _) = ok(
        &make,
        "tar -cf - -C /tmp/sample . | wc -c && rm -rf /tmp/sample",
        &[],
    );
    let per_row = sample.trim().parse::<u64>().expect("a size") as f64 / SAMPLE_ROWS as f64;
    let total = (AT_SIZE as f64 * 0.98 / per_row) as u64;
    let (_, took) = ok(
        &make,
        psql,
        &["--dbname=big", "-c", &rows(SAMPLE_ROWS + 1, total)],
    );
    println!(
        "data acceptance: at size: {per_row:.1} bytes per row in the sample's dump; {total} \
         random rows of 1,024 bytes ({} more in {})",
        total - SAMPLE_ROWS,
        secs(took)
    );
    let sum = format!(
        "SELECT count(*) || ' ' || sum(('x' || left(md5(v), 15))::bit(60)::bigint) FROM {marker}"
    );
    let (source_sum, _) = ok(&make, psql, &["--dbname=big", "-c", &sum]);
    let (_, took) = ok(&make, dump, &["/tmp/dumpdir"]);
    println!(
        "data acceptance: at size: pg_dump -Fd -Z 1 in {}",
        secs(took)
    );
    let (found, _) = ok(&make, "grep -c \"$1\" /tmp/dumpdir/toc.dat", &[&marker]);
    assert_ne!(found.trim(), "0", "the table name is not in toc.dat");
    ok(
        &make,
        psql,
        &["--dbname=postgres", "-c", "DROP DATABASE big"],
    );
    let (packed, took) = ok(
        &make,
        "tar -cf /tmp/dump.tar -C /tmp/dumpdir . && rm -rf /tmp/dumpdir && wc -c < /tmp/dump.tar",
        &[],
    );
    let packed: u64 = packed.trim().parse().expect("a size");
    println!(
        "data acceptance: at size: tar of {packed} bytes in {}, filled with zero blocks to \
         {AT_SIZE}",
        secs(took)
    );
    assert!(
        (AT_SIZE / 10 * 9..=AT_SIZE).contains(&packed),
        "the tar is {packed} bytes, not just under {AT_SIZE}: the sample's estimate failed"
    );
    ok(
        &make,
        "exec truncate -s \"$1\" /tmp/dump.tar",
        &[&AT_SIZE.to_string()],
    );
    // The floor of any transport into the pod's tmpfs, and the parts of
    // the restore script before pg_restore, on the same bytes.
    let (_, cat) = ok(
        &make,
        "cat /tmp/dump.tar > /tmp/copy.tar && rm /tmp/copy.tar",
        &[],
    );
    let (_, digest) = ok(&make, "sha256sum < /tmp/dump.tar", &[]);
    let (_, extract) = ok(
        &make,
        "mkdir /tmp/x && tar -x -o -f /tmp/dump.tar -C /tmp/x && rm -rf /tmp/x",
        &[],
    );
    let big = make.take_out(
        "/tmp/dump.tar",
        &host.path("big"),
        DumpFormat::DirectoryTar,
        BIG_TRANSFER_MS,
    );
    assert_eq!(big.bytes, AT_SIZE);
    make.sandbox.destroy(&make.id).expect("destroy");

    // The load, into a fresh pod of two containers.
    let pod = DbPod::start_with(
        &image,
        "big-load",
        &["app", "db"],
        big_limits(),
        workspace(),
    );
    let before = pod.sandbox.export(&pod.id).expect("export");
    let timed_pod = Timed::new(&pod.sandbox);
    let mut config = pod.registered("b", vec![big.clone()]);
    config.limits = Limits {
        wall_ms: BIG_WALL_MS,
        output_bytes: 1 << 20,
    };
    let data = PostgresData::new(Arc::clone(&timed_pod), config).expect("config");
    let from = timed_pod.logged();
    let (snapshot, load) = timed(|| {
        data.load(
            &pod.id,
            &SnapshotSource::new(String::from("registered:big")),
        )
        .unwrap_or_else(|e| panic!("load registered:big: {e}"))
    });
    // What the override let through on this host, as the operator's log
    // shows it (ADR-056, D8): nothing where /proc hides processes.
    for overridden in data.overridden() {
        println!("overridden: {overridden}");
    }
    let after = pod.sandbox.export(&pod.id).expect("export");
    assert!(
        after == before,
        "the export changed: {} bytes, {} before",
        after.len(),
        before.len()
    );
    assert!(
        !after.windows(marker.len()).any(|w| w == marker.as_bytes()),
        "the dump's table name is in the export"
    );
    assert!(pod.seed_files().is_empty(), "{}", pod.seed_files());

    let appends = timed_pod.times(from, "append");
    let prepare = timed_pod.times(from, "prepare");
    let restore = timed_pod.times(from, "restore");
    let template = timed_pod.times(from, "make template");
    let others: u64 = timed_pod.times(from, "other").iter().sum::<u64>()
        + timed_pod.times(from, "create").iter().sum::<u64>();
    assert_eq!(
        appends.len() as u64,
        AT_SIZE.div_ceil(98_301),
        "one append per chunk"
    );
    assert_eq!(appends.len(), 10_924);
    let append_sum: u64 = appends.iter().sum();
    let transport_micros = load.as_micros() as u64
        - restore.iter().sum::<u64>()
        - template.iter().sum::<u64>()
        - others;
    println!(
        "data acceptance: at size: {} bytes in {} chunks; load {}: transport {:.3} s (prepare \
         {:.1} ms, appends {:.3} s: {}, {:.2} MB/s over the appends), restore {:.3} s (checks, \
         extraction and pg_restore), make template {:.3} s, version and create {:.3} s",
        big.bytes,
        appends.len(),
        secs(load),
        transport_micros as f64 / 1e6,
        prepare.iter().sum::<u64>() as f64 / 1e3,
        append_sum as f64 / 1e6,
        spread(appends.clone()),
        big.bytes as f64 / append_sum.max(1) as f64,
        restore.iter().sum::<u64>() as f64 / 1e6,
        template.iter().sum::<u64>() as f64 / 1e6,
        others as f64 / 1e6,
    );
    println!(
        "data acceptance: at size: on the same {} bytes in the pod: cat from /tmp to /tmp {}, \
         sha256sum {}, tar extraction and removal {}",
        big.bytes,
        secs(cat),
        secs(digest),
        secs(extract)
    );
    let (copy, copied) = timed(|| {
        data.copy(&snapshot, &RunId::new(String::from("bug-1")))
            .unwrap_or_else(|e| panic!("copy: {e}"))
    });
    let restored = pod.query(copy.as_str(), &sum);
    assert_eq!(restored, source_sum, "rows or checksum differ");
    let size = pod.query(
        "postgres",
        &format!("SELECT pg_database_size('{}')", snapshot.as_str()),
    );
    let df = pod.query_sh("df -k /tmp | tail -n 1", &[]);
    println!(
        "data acceptance: at size: copy {}; {} rows, checksum equal; pg_database_size {} bytes; \
         /tmp of db (1 KiB blocks): {}",
        secs(copied),
        source_sum.split(' ').next().unwrap_or_default(),
        size.trim(),
        df.trim()
    );

    // No way out of the pod (ADR-056, D6).
    let dev = pod.query_sh("cat /proc/net/dev", &[]);
    let interfaces: Vec<&str> = dev
        .lines()
        .skip(2)
        .filter_map(|l| l.split(':').next())
        .map(str::trim)
        .collect();
    assert_eq!(interfaces, ["lo"], "{dev}");
    let route = pod.query_sh("cat /proc/net/route", &[]);
    assert_eq!(route.lines().count(), 1, "a route: {route}");
    let (out, took) = timed(|| pod.sh("exec bash -c 'exec 3<>/dev/tcp/192.0.2.1/443'", &[]));
    assert_ne!(out.status, ExitStatus::Code(0), "{}", shown(&out));
    assert!(took < Duration::from_secs(2), "the connect took {took:?}");
    println!(
        "data acceptance: at size: interfaces {interfaces:?}, no route, a connect out failed in \
         {} ({})",
        secs(took),
        String::from_utf8_lossy(&out.stderr).trim()
    );
    let slowest = timed_pod.slowest_micros.load(Ordering::SeqCst);
    println!(
        "data acceptance: at size: slowest exec {:.3} s; transfer_ms {BIG_TRANSFER_MS}, wall_ms \
         {BIG_WALL_MS}",
        slowest as f64 / 1e6
    );
    data.remove_copy(&copy).expect("remove_copy");
    pod.sandbox.destroy(&pod.id).expect("destroy");
}
