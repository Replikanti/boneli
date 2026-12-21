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
//! The gate test (`verifier::gates_end_to_end`, #17, ADR-065) runs
//! `boneli-verifier-replica` on the real `boneli-git-cli` over a `file://`
//! scratch repository and that pod adapter, with the same two binaries.
//!
//! The benchmark cases end to end (`case::fixture_end_to_end`, #16 part
//! 6, ADR-100 D10 and D11) build a synthetic case set with the by-hand
//! build's own code on the same two binaries, three passes, then run the
//! oracle, decoy, questions and a scripted measured round over it;
//! `case::files::` run the case set's file adapter in a root of their own
//! under `unshare -Urm`, with no binary.
//!
//! The pod-order measurement (`pod_order::*`, #285, ADR-076) repeats B,
//! Q1, Q2 chains of `Verify` pods on the fixture replica (with and
//! without a planted CPU burner during Q1, the control) and on Cal.diy,
//! one TSV row per run, and `pod_order::summary` pools a run's rows per
//! cell. They run only in the `pod-order` workflow, which dispatches the
//! full measurement by hand and a smoke run on every pull request that
//! touches it or `tests/pod_order/`; `oci-acceptance` skips all four by
//! name, and each panics, naming the variable, without its
//! `BONELI_POD_ORDER_*` settings.
//!
//! CI runs the target in the `oci-acceptance` workflow on x86_64 and
//! arm64, weekly and on every pull request that touches the workflow,
//! `crates/boneli-data-postgres/**`, `crates/boneli-agent-claude-code/**`,
//! `crates/boneli-replica-toml/**`, `crates/boneli-verifier-replica/**`,
//! `crates/boneli-shim/**` or `crates/boneli-acceptance/**`; `postgres_data_registered_dump_at_size`
//! runs alone there, in a job of its own (#271). `replica::cal_diy` and
//! `replica::twenty` run only in the `replica-acceptance` workflow, weekly and on every pull
//! request that touches that workflow, `replicas/**`,
//! `crates/boneli-replica-toml/**`, `tests/replica/` or this file.
#![doc(test(attr(forbid(unsafe_code))))]

mod agent;
mod case;
mod pod_order;
mod replica;
mod starvation;
mod support;
mod verifier;

use std::fs;
use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use boneli_app::contract;
use boneli_app::{
    Command, ContainerName, ContainerSpec, DataError, DataSnapshot, DatabaseCopy, ExecResult,
    ExitStatus, ImageExemption, ImageOrigin, ImageRef, ImageStore, LayerRef, Limits, Phase,
    PodLimits, Refusals, RelativePath, RootfsRef, Sandbox, SandboxError, SandboxId, SandboxSpec,
    ServiceRefusals, SnapshotId, SnapshotSource, TreePath, WorkspaceBytes,
};
use boneli_data_postgres::{DumpFormat, PostgresConfig, PostgresData, RegisteredDump};
use boneli_domain::RunId;
use boneli_https::Sha256;
use boneli_oci::{AgentExemption, OciImageStore, SignaturePolicy, StoreConfig};
use boneli_sandbox_linux::{
    DEFAULT_LAYER_DISK_BUDGET, DEFAULT_TOTAL_LAYER_DISK_BUDGET, HostOverrides, LeasedRootfs,
    LinuxSandbox, LinuxSandboxConfig, Rootfs, RootfsError,
};
use boneli_sys::Parent;
use boneli_workspace::{DEFAULT_MAX_NODES, Kind, MAGIC, Workspace};
use starvation::witness::{Reader, Witness};
use starvation::{Expiry, Factor, Judgement, Outcome, Scale, Verdict};
use support::{
    NODE, OciRootfs, POSTGRES, Scratch, TreeRule, dial, environment, name, parent, platform,
    print_refusals,
};

/// The image's `postgres` user, and the pod's (ADR-007 D1: one id).
const USER: u32 = 999;

/// A hang bound for the commands that end by themselves.
const WALL_MS: u64 = 120_000;

/// How long PostgreSQL may take to accept connections: initdb and the
/// first start on a loaded runner take seconds (a hang bound, not a
/// target).
const READY: Duration = Duration::from_secs(120);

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
        layer_disk_budget: DEFAULT_LAYER_DISK_BUDGET,
        total_layer_disk_budget: DEFAULT_TOTAL_LAYER_DISK_BUDGET,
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

/// `base` with these files added (#17, ADR-065): the scratch test files
/// the replica tests measure report shapes on.
fn workspace_plus(base: &WorkspaceBytes, files: Vec<(&str, Vec<u8>)>) -> WorkspaceBytes {
    let base = Workspace::<TreeRule>::decode(base.as_bytes(), DEFAULT_MAX_NODES)
        .expect("the base workspace");
    let mut entries: Vec<(TreePath, Kind, Vec<u8>)> = base
        .iter()
        .map(|(path, kind, data)| (path.clone(), kind, data.to_vec()))
        .collect();
    for (path, data) in files {
        let path = TreePath::parse(path.as_bytes()).expect("a tree path");
        entries.push((path, Kind::File, data));
    }
    entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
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
/// The role the contract and forms tests run the adapter as: `LOGIN
/// CREATEDB`, member of nothing, no superuser, as the data role of a gate
/// pod is once the server is locked (#324). The noise, late-kill,
/// misconfiguration and at-size tests keep the superuser, so both roles
/// stay covered.
const DATA_ROLE: &str = "boneli_data_test";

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
        DbPod::start_in(parent(), image, tag, containers, limits, workspace, READY)
    }

    /// [`Self::start_with`] under this cgroup parent, with this bound on
    /// PostgreSQL's start.
    fn start_in(
        parent: Parent,
        image: &DataImage,
        tag: &str,
        containers: &[&str],
        limits: PodLimits,
        workspace: WorkspaceBytes,
        ready_within: Duration,
    ) -> DbPod {
        let scratch = Scratch::new(tag);
        let sandbox = Arc::new(
            LinuxSandbox::new(LinuxSandboxConfig {
                parent,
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
                layer_disk_budget: DEFAULT_LAYER_DISK_BUDGET,
                total_layer_disk_budget: DEFAULT_TOTAL_LAYER_DISK_BUDGET,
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
            if ready.elapsed() > ready_within {
                let logs = pod.sh("cat /tmp/initdb.log /tmp/postgres.log", &[]);
                panic!(
                    "PostgreSQL did not accept connections within {ready_within:?}:\n{}\n{}",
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
        self.libpq_env_as("postgres")
    }

    /// [`Self::libpq_env`] as `user`.
    fn libpq_env_as(&self, user: &str) -> Vec<(String, String)> {
        let mut env = self.env.clone();
        for (k, v) in [
            ("PGHOST", "127.0.0.1"),
            ("PGPORT", "5432"),
            ("PGUSER", user),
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
        self.service_as("postgres", script);
    }

    /// [`Self::service`] with libpq's user `user`.
    fn service_as(&self, user: &str, script: &str) {
        self.sandbox
            .start(&self.id, &command("db", &self.libpq_env_as(user), script))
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
    /// once the server lists the session. The session runs as `user`.
    fn hold_open_as(&self, database: &str, user: &str) {
        self.service_as(
            user,
            &format!(
                "psql -X -q --dbname={database} -c 'SELECT pg_sleep(600)' >/dev/null 2>&1; \
             exec sleep 86400"
            ),
        );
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
        self.registered_as("postgres", prefix, dumps)
    }

    /// The adapter as [`DATA_ROLE`], which [`Self::data_role`] made: no
    /// superuser, as in a gate pod (#324).
    fn unprivileged(&self, prefix: &str) -> PostgresConfig {
        self.registered_as(DATA_ROLE, prefix, vec![])
    }

    /// [`Self::registered`] as [`DATA_ROLE`].
    fn unprivileged_registered(&self, prefix: &str, dumps: Vec<RegisteredDump>) -> PostgresConfig {
        self.registered_as(DATA_ROLE, prefix, dumps)
    }

    /// Makes [`DATA_ROLE`], `LOGIN CREATEDB` and a member of no role, as
    /// the data role of a gate pod is once the server is locked (#324),
    /// and prints its `rolsuper` and its memberships.
    fn data_role(&self) {
        self.query(
            "postgres",
            &format!("CREATE ROLE {DATA_ROLE} LOGIN CREATEDB"),
        );
        let flags = self.query(
            "postgres",
            &format!(
                "SELECT rolsuper, (SELECT count(*) FROM pg_catalog.pg_auth_members m \
                 WHERE m.member = r.oid) FROM pg_catalog.pg_roles r WHERE rolname = '{DATA_ROLE}'"
            ),
        );
        println!(
            "data acceptance: the adapter as {DATA_ROLE} (rolsuper, memberships): {}",
            flags.trim()
        );
        assert_eq!(flags.trim(), "f|0", "{DATA_ROLE}");
    }

    /// [`Self::registered`] with libpq's user `user`.
    fn registered_as(
        &self,
        user: &str,
        prefix: &str,
        dumps: Vec<RegisteredDump>,
    ) -> PostgresConfig {
        PostgresConfig {
            container: name("db"),
            shell: String::from("/bin/sh"),
            environment: self.libpq_env_as(user),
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

    /// Drops `database`, a template or not, with its sessions.
    fn drop_database(&self, database: &str) {
        self.query(
            "postgres",
            &format!("ALTER DATABASE {database} IS_TEMPLATE false"),
        );
        self.query(
            "postgres",
            &format!("DROP DATABASE {database} WITH (FORCE)"),
        );
    }

    /// What the adapter's seed directory holds in `db`.
    fn seed_files(&self) -> String {
        let out = self.sh("ls -A /tmp/boneli-data 2>/dev/null; true", &[]);
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// Copies the file `inside` of `db` to `host` in slices of 64 MiB
    /// through exec stdout, so the runner holds one slice at a time, and
    /// registers it: its size and the SHA-256 computed here, which must
    /// equal the pod's `sha256sum`. Each slice and the digest run under
    /// `wall_ms`.
    fn take_out(
        &self,
        inside: &str,
        host: &Path,
        format: DumpFormat,
        transfer_ms: u64,
        wall_ms: u64,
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
                    wall_ms,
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
        let in_pod = self.sh_limited(
            "sha256sum < \"$1\"",
            &[inside],
            Limits {
                wall_ms,
                output_bytes: 1 << 20,
            },
        );
        assert_eq!(in_pod.status, ExitStatus::Code(0), "{}", shown(&in_pod));
        let in_pod = String::from_utf8_lossy(&in_pod.stdout);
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

/// The witness's pod of the at-size test (#221): one container `w` from
/// `postgres:17` with no service, next to the load pod under the run's
/// parent. Its `cpu_millis` is the load pod's, so the witness's pod side
/// has the load's quota; its storage of 96 MiB fits its memory.
struct WitnessPod {
    sandbox: Arc<LinuxSandbox>,
    id: SandboxId,
    env: Vec<(String, String)>,
    _scratch: Scratch,
}

impl WitnessPod {
    fn start(parent: Parent, image: &DataImage) -> WitnessPod {
        let scratch = Scratch::new("witness");
        let sandbox = Arc::new(
            LinuxSandbox::new(LinuxSandboxConfig {
                parent,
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
                layer_disk_budget: DEFAULT_LAYER_DISK_BUDGET,
                total_layer_disk_budget: DEFAULT_TOTAL_LAYER_DISK_BUDGET,
            })
            .unwrap_or_else(|e| panic!("new: {e}")),
        );
        let id = sandbox
            .create(&SandboxSpec {
                phase: Phase::Agent,
                containers: vec![ContainerSpec {
                    name: name("w"),
                    rootfs: image.rootfs.clone(),
                }],
                workspace: workspace_with("README", b"the witness of the at-size run\n".to_vec()),
                dependencies: vec![],
                brokers: vec![],
                limits: PodLimits {
                    memory_bytes: 256 << 20,
                    processes: 64,
                    cpu_millis: 2_000,
                    workspace_bytes: 64 << 20,
                    workspace_inodes: 10_000,
                    tmp_bytes: 16 << 20,
                    shm_bytes: 16 << 20,
                },
                user: USER,
            })
            .unwrap_or_else(|e| panic!("create the witness pod: {e}"));
        WitnessPod {
            sandbox,
            id,
            env: image.env.clone(),
            _scratch: scratch,
        }
    }

    /// One unit of the load's work: encode a fixed chunk of
    /// [`starvation::WITNESS_CHUNK`] bytes and run the product's append
    /// script with it in `w`, writing with `>` so `/tmp` holds one chunk.
    /// `Err` on a sandbox error or a non-zero exit.
    fn unit(&self) -> impl FnMut() -> Result<(), String> + Send + 'static {
        let sandbox = Arc::clone(&self.sandbox);
        let id = self.id.clone();
        let env = self.env.clone();
        // A fixed seed (xorshift64), so every run encodes the same bytes.
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let chunk: Vec<u8> = (0..starvation::WITNESS_CHUNK)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state.to_le_bytes()[0]
            })
            .collect();
        move || {
            let payload = starvation::encode(&chunk);
            let command = Command {
                container: name("w"),
                program: String::from("/bin/sh"),
                args: vec![
                    String::from("-c"),
                    String::from("printf '%s' \"$1\" | base64 -d > /tmp/w"),
                    String::from("sh"),
                    payload,
                ],
                environment: env.clone(),
            };
            let out = sandbox
                .exec(
                    &id,
                    &command,
                    &Limits {
                        wall_ms: MAKE_WALL_MS,
                        output_bytes: 1 << 20,
                    },
                )
                .map_err(|e| format!("exec: {e}"))?;
            if out.status == ExitStatus::Code(0) {
                Ok(())
            } else {
                Err(format!(
                    "{:?}; stderr: {}",
                    out.status,
                    shortened(&String::from_utf8_lossy(&out.stderr))
                ))
            }
        }
    }
}

impl Drop for WitnessPod {
    fn drop(&mut self) {
        if let Err(e) = self.sandbox.destroy(&self.id) {
            println!("data acceptance: at size: destroy the witness pod: {e}");
        }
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

/// One exec of the adapter, as [`Timed`] saw it.
#[derive(Debug, Clone, Copy)]
struct Record {
    kind: &'static str,
    /// How long it took.
    micros: u64,
    /// The `wall_ms` the adapter handed the sandbox for it.
    wall_ms: u64,
    /// When it started and returned, for the witness's factor of its
    /// span (#221).
    at: (Instant, Instant),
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
    /// Every exec: what it was, how long it took and under which limits.
    log: Mutex<Vec<Record>>,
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

    /// The records since entry `from` of the log.
    fn records(&self, from: usize) -> Vec<Record> {
        let log = self.log.lock().unwrap_or_else(PoisonError::into_inner);
        log[from..].to_vec()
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
            .filter(|r| r.kind == kind)
            .map(|r| r.micros)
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
        let ended = Instant::now();
        let micros = u64::try_from((ended - started).as_micros()).unwrap_or(u64::MAX);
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
            .push(Record {
                kind,
                micros,
                wall_ms: limits.wall_ms,
                at: (started, ended),
            });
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

    fn export_with_skipped(
        &self,
        id: &SandboxId,
    ) -> Result<boneli_app::WorkspaceExport, SandboxError> {
        self.pod.export_with_skipped(id)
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
            throttled: false,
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

    fn export_with_skipped(
        &self,
        id: &SandboxId,
    ) -> Result<boneli_app::WorkspaceExport, SandboxError> {
        self.pod.export_with_skipped(id)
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
/// and removals. The adapter runs as [`DATA_ROLE`], no superuser (#324).
#[test]
#[ignore = "network: pulls postgres:17 from Docker Hub; host: user namespaces, cgroup v2 delegation"]
fn postgres_data_passes_contract() {
    let image = data_image();
    let seed = seed_sql();
    let pod = DbPod::start(&image, "contract", workspace_with("seed.sql", seed.clone()));
    pod.data_role();
    let timed = Timed::new(&pod.sandbox);
    let n = AtomicU64::new(0);
    let make = || {
        let k = n.fetch_add(1, Ordering::SeqCst) + 1;
        contract::data::Database {
            adapter: PostgresData::new(Arc::clone(&timed), pod.unprivileged(&format!("k{k}")))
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
    let data =
        PostgresData::new(Arc::clone(&timed), pod.unprivileged("t")).expect("a valid config");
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
    pod.data_role();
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
                pod.unprivileged_registered(&format!("r{k}"), vec![small.clone()]),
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
/// `dump:` round trip through `pg_dump -Fc` into a second pod. The adapter
/// runs as [`DATA_ROLE`], no superuser, and so do the sessions it ends
/// (#324).
#[test]
#[ignore = "network: pulls postgres:17 from Docker Hub; host: user namespaces, cgroup v2 delegation"]
fn postgres_data_forms_and_sessions() {
    let image = data_image();
    let pod = DbPod::start(&image, "forms", workspace_with("seed.sql", seed_sql()));
    pod.data_role();
    let data = PostgresData::new(Arc::clone(&pod.sandbox), pod.unprivileged("f")).expect("config");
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
    pod.hold_open_as(two.as_str(), DATA_ROLE);
    data.remove_copy(&two)
        .unwrap_or_else(|e| panic!("remove_copy with a session open: {e}"));
    let gone = format!(
        "SELECT count(*) FROM pg_database WHERE datname = '{}'",
        two.as_str()
    );
    assert_eq!(pod.query("postgres", &gone).trim(), "0");

    // `database:`: a database a program seeded, copied as the template.
    pod.query(
        "postgres",
        &format!("CREATE DATABASE seeded OWNER {DATA_ROLE}"),
    );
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
    pod.hold_open_as("seeded", DATA_ROLE);
    match data.load(&pod.id, &source("database:seeded")) {
        Err(DataError::Failed { detail, .. }) => {
            println!("data acceptance: a busy source: {detail}");
            assert!(detail.contains("being accessed by other users"), "{detail}");
        }
        other => panic!("a busy source gave {other:?}"),
    }

    // A second adapter with the same prefix fails at its first load and
    // leaves the first adapter's snapshot as it was.
    let other = PostgresData::new(Arc::clone(&pod.sandbox), pod.unprivileged("f")).expect("config");
    match other.load(&pod.id, &source("sql:seed.sql")) {
        Err(DataError::Failed { detail, .. }) => {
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
        pod.unprivileged_registered("r", vec![forms.clone(), wrong]),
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
        Err(DataError::Failed { detail, .. }) => {
            assert!(detail.contains("is not registered"), "{detail}");
        }
        other => panic!("an unregistered name gave {other:?}"),
    }
    assert_eq!(timed.execs.load(Ordering::SeqCst), before, "an exec ran");
    let databases = pod.databases("r");
    match registered.load(&pod.id, &source("registered:wrong")) {
        Err(DataError::Failed { detail, .. }) => {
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
    second.data_role();
    let restored =
        PostgresData::new(Arc::clone(&second.sandbox), second.unprivileged("g")).expect("config");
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
        second.unprivileged_registered("v", vec![forms]),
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
        Err(DataError::Failed { detail, .. }) => {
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
        Err(DataError::Failed { detail, .. }) => {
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
        Err(DataError::Failed { detail, .. }) => {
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
        Err(DataError::Failed { detail, .. }) => {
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
        Err(DataError::Failed { detail, .. }) => {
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
        Err(DataError::Failed { detail, .. }) => {
            assert!(detail.starts_with("copy: timed out"), "{detail}");
            assert!(!detail.contains("may remain"), "{detail}");
        }
        other => panic!("a killed copy under the service gave {other:?}"),
    }
    after_the_sleep(started);
    assert_eq!(names("o"), format!("{}\n", snapshot.as_str()));
    match data.copy(&snapshot, &run("bug-3")) {
        Err(DataError::Failed { detail, .. }) => {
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
        Err(DataError::Failed { detail, .. }) => {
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
/// minute. On CI the test runs alone, in a job of its own per architecture
/// (#271): there its transport took 58.8-90.4 s on x86_64 and 74.9-135.2 s
/// on arm64, at most 37.6 % of this value (12 runs per leg, run
/// 48454700095). Beside the rest of the target it took up to 353.8 s on
/// arm64 (98.3 %), and 2 of 24 such runs there expired it, so 2 x the
/// slowest run no longer fitted this value.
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
/// Prints what ADR-056's measurement table records. CI runs it alone, in
/// the `at-size` job of `oci-acceptance`, so no other test of the target
/// runs beside its transport (#271).
///
/// `transfer_ms` and `wall_ms` are product limits on the adapter's real
/// clock, so a host that starves the CPU expires them while the code is
/// fine (#221). An expiry is judged by the normalized time of the span the
/// limit covers (`starvation`): the whole load call for `transfer_ms`, the
/// slowest exec of the failing call for `wall_ms` and the statement
/// timeout. The normalized time is the wall time over max(W, 1), where W
/// is how much slower a witness ran over the span than in its 10 s
/// calibration before the load pod starts: a thread that encodes one
/// chunk of the load and runs the product's append script with it in a
/// second, small pod, busy a fifth of the time. At most 3/4 of the
/// acceptance's value (270 s, 45 s, 22.5 s) the attempt is inconclusive:
/// printed, cleaned up, and repeated in the same pod with both values
/// scaled by W (at most [`starvation::CAP`]x, rounded up to the second;
/// the cap when the witness has no factor for the span), at most
/// [`starvation::ATTEMPTS`] attempts, after which the test fails with `no
/// verdict`. Above 3/4 it fails and names the bound: each value is 2x the
/// slowest measured run, so there the code ran at least 1.54x slower than
/// the slowest unloaded transport once the load is divided out. A
/// completed attempt keeps the transport, the restore and the copy's
/// `CREATE` under the acceptance's values in normalized time too (J2), so
/// wider bounds pass no code that is slow once W is divided out; it keeps
/// the transport and the restore above a quarter of their fastest measured
/// run (J3), so a witness that overstated the slowdown cannot empty J2;
/// and the restore must run under the configured `wall_ms`. The tight arm
/// then loads the same file under `transfer_ms` 10 s, which must expire
/// inside the append loop with every append cut to what is left of it.
/// The witness measures the host, not this path: a wait in the code that
/// does not slow down with the host is divided by W too, so a run on a
/// starved host can pass a wait regression that an unloaded run (W about
/// 1, as on CI) fails.
///
/// The run under load, by hand: 24 busy loops and the test in one scope at
/// 300 % (build first with `--no-run`, and start it only when `heavy.slice`
/// holds no other scope and nothing else will start before the witness's
/// reference line: a calibration on a busy host fails the run). The loops
/// start when the load pod is ready, so the pull and the making of the
/// dump, whose bounds are hang bounds of the test's own, run unloaded; the
/// last line is the scope's CPU use over the loaded part.
///
/// ```sh
/// systemd-run --user --scope -q --slice=heavy.slice -p CPUQuota=300% -p MemoryMax=8G -p Delegate=yes \
///   sh -c 'n=24; scope=/sys/fs/cgroup$(sed -n "s/^0:://p" /proc/self/cgroup); log=$(mktemp)
///     env BONELI_SYS_TEST_CGROUP=self cargo test -p boneli-acceptance --test boneli_acceptance_sandbox \
///       -- --ignored --nocapture postgres_data_registered_dump_at_size >"$log" 2>&1 & test=$!
///     until grep -q "big-load: PostgreSQL ready" "$log" || ! kill -0 "$test" 2>/dev/null; do sleep 1; done
///     u0=$(sed -n "s/^usage_usec //p" "$scope/cpu.stat"); t0=$(date +%s); pids=; i=0
///     while [ "$i" -lt "$n" ]; do timeout 7200 sh -c "while :; do :; done" & pids="$pids $!"; i=$((i + 1)); done
///     wait "$test"; rc=$?; kill $pids
///     u1=$(sed -n "s/^usage_usec //p" "$scope/cpu.stat"); t1=$(date +%s)
///     cat "$log"; rm -f "$log"
///     echo "scope cpu $(( (u1 - u0) / ((t1 - t0) * 10000) )) % over $((t1 - t0)) s with $n loops"; exit "$rc"'
/// ```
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
        MAKE_WALL_MS,
    );
    assert_eq!(big.bytes, AT_SIZE);
    make.sandbox.destroy(&make.id).expect("destroy");

    // The witness of the starvation judgement (#221), calibrated before
    // the load pod starts. Declared after its pod, so it is dropped first.
    let witness_pod = WitnessPod::start(parent(), &image);
    let witness = Witness::start(witness_pod.unit());
    witness.calibrate();

    // The load, into a fresh pod of two containers.
    let pod = DbPod::start_in(
        parent(),
        &image,
        "big-load",
        &["app", "db"],
        big_limits(),
        workspace(),
        Duration::from_millis(MAKE_WALL_MS),
    );
    let before = pod.sandbox.export(&pod.id).expect("export");
    let timed_pod = Timed::new(&pod.sandbox);
    let judged = Judged {
        pod: &pod,
        timed: &timed_pod,
        witness: &witness,
        export: &before,
    };
    let mut outcomes = Vec::new();
    let mut notes = Vec::new();
    let mut bounds = (BIG_TRANSFER_MS, BIG_WALL_MS);
    let (data, snapshot, copy, load, copied, from, copy_from, load_at) = loop {
        let i = outcomes.len() + 1;
        let prefix = format!("b{i}");
        let (transfer_ms, wall_ms) = bounds;
        let attempt = judged.load(
            &prefix,
            RegisteredDump {
                transfer_ms,
                ..big.clone()
            },
            wall_ms,
        );
        let (call, detail, call_from, call_at, call_took) = match attempt.result {
            Ok(snapshot) => {
                let copy_from = timed_pod.logged();
                let started = Instant::now();
                let (copied, took) = timed(|| {
                    attempt
                        .data
                        .copy(&snapshot, &RunId::new(String::from("bug-1")))
                });
                let at = (started, Instant::now());
                match copied {
                    Ok(copy) => {
                        outcomes.push(Outcome::Complete);
                        assert_eq!(starvation::verdict(&outcomes), Verdict::Pass);
                        break (
                            attempt.data,
                            snapshot,
                            copy,
                            attempt.took,
                            took,
                            attempt.from,
                            copy_from,
                            attempt.at,
                        );
                    }
                    Err(DataError::Failed { detail, .. }) => {
                        // The load's snapshot stays; dropped here, so the
                        // next attempt starts from an empty server.
                        pod.drop_database(snapshot.as_str());
                        ("copy", detail, copy_from, at, took)
                    }
                    Err(other) => panic!("copy: {other}"),
                }
            }
            Err(detail) => (
                "load registered:big",
                detail,
                attempt.from,
                attempt.at,
                attempt.took,
            ),
        };
        let scale = judged.judge(
            &mut outcomes,
            call,
            &detail,
            (transfer_ms, wall_ms),
            BIG_TRANSFER_MS,
            call_from,
            (call_at, call_took),
        );
        bounds = (
            starvation::next_bound(BIG_TRANSFER_MS, scale, starvation::ROUND_MS),
            starvation::next_bound(BIG_WALL_MS, scale, starvation::ROUND_MS),
        );
        println!(
            "data acceptance: at size: attempt {i} inconclusive, {}; next transfer_ms {}, wall_ms \
             {}",
            scale.describe(),
            bounds.0,
            bounds.1
        );
        notes.push(format!("attempt {i} starved ({})", scale.describe()));
        judged.clean(&prefix, &attempt.reader);
    };
    let (transfer_ms, wall_ms) = bounds;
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

    // The restore ran under the configured wall time: the `Limits` handed
    // to the port are the adapter's only control of it, and the sandbox
    // kills at them (the contract's `wall-limit`; #221).
    let records = timed_pod.records(from);
    let restores: Vec<&Record> = records.iter().filter(|r| r.kind == "restore").collect();
    assert_eq!(restores.len(), 1, "one restore");
    for r in &restores {
        assert!(
            r.wall_ms == wall_ms,
            "restore ran under wall_ms {}, not the configured {wall_ms}",
            r.wall_ms
        );
    }
    // A completed attempt keeps its normalized times under the
    // acceptance's values (J2), so a repeat with wider bounds passes no
    // code that is slow once the witness's factor is divided out (#221).
    let prepare_at = records
        .iter()
        .position(|r| r.kind == "prepare")
        .expect("a prepare");
    let next_at = records[prepare_at..]
        .iter()
        .position(|r| r.kind != "prepare" && r.kind != "append")
        .map(|k| k + prepare_at)
        .expect("an exec after the transport");
    let transport = judged.span(records[prepare_at].at.0, records[next_at].at.0);
    let restore_span = judged.span(restores[0].at.0, restores[0].at.1);
    let create = timed_pod
        .records(copy_from)
        .into_iter()
        .find(|r| r.kind == "create")
        .expect("the copy's create");
    let create_span = judged.span(create.at.0, create.at.1);
    for (what, span, acceptance) in [
        ("transport", &transport, BIG_TRANSFER_MS),
        ("restore", &restore_span, BIG_WALL_MS),
        ("copy's create", &create_span, BIG_WALL_MS / 2),
    ] {
        assert!(
            span.n < Duration::from_millis(acceptance),
            "the {what} took {} in normalized time {}, not under the acceptance's {acceptance} ms",
            secs(span.n),
            starvation::witnessed(span.wall, span.factor)
        );
    }
    // J3: the witness did not overstate the path's slowdown so much that
    // the check above was empty (#221).
    for (what, span, floor) in [
        ("transport", &transport, starvation::TRANSPORT_FLOOR_MS),
        ("restore", &restore_span, starvation::RESTORE_FLOOR_MS),
    ] {
        if let Err(e) = starvation::floor(what, span.n, span.factor, floor) {
            panic!("{e} {}", starvation::witnessed(span.wall, span.factor));
        }
    }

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
    let (restored, _) = ok(
        &pod,
        psql,
        &[&format!("--dbname={}", copy.as_str()), "-c", &sum],
    );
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
        "data acceptance: at size: slowest exec {:.3} s; transfer_ms {transfer_ms}, wall_ms \
         {wall_ms}",
        slowest as f64 / 1e6
    );
    notes.push(format!("attempt {} ran through", notes.len() + 1));
    let load_span = judged.span(load_at.0, load_at.1);
    println!(
        "data acceptance: at size: {}; witness reference {}, {} units; normalized times: load \
         call {} {}, transport {} {}, restore {} {}, copy's create {} {}",
        notes.join(", "),
        witness.reference().map_or_else(
            || String::from("none"),
            |w0| format!("{:.3} ms", w0.as_secs_f64() * 1e3)
        ),
        witness.units(),
        secs(load_span.n),
        starvation::witnessed(load_span.wall, load_span.factor),
        secs(transport.n),
        starvation::witnessed(transport.wall, transport.factor),
        secs(restore_span.n),
        starvation::witnessed(restore_span.wall, restore_span.factor),
        secs(create_span.n),
        starvation::witnessed(create_span.wall, create_span.factor)
    );
    data.remove_copy(&copy).expect("remove_copy");
    pod.drop_database(snapshot.as_str());

    // The tight arm (#221): the same dump under a transfer_ms the append
    // loop cannot meet, so the loop must enforce it, and each append must
    // run under what is left of it.
    let mut outcomes = Vec::new();
    let mut bounds = (TIGHT_TRANSFER_MS, BIG_WALL_MS);
    loop {
        let i = outcomes.len() + 1;
        let prefix = format!("t{i}");
        let (transfer_ms, wall_ms) = bounds;
        let attempt = judged.load(
            &prefix,
            RegisteredDump {
                name: String::from("tight"),
                transfer_ms,
                ..big.clone()
            },
            wall_ms,
        );
        let detail = match attempt.result {
            Ok(_) => panic!(
                "a load under transfer_ms {transfer_ms} returned a snapshot: the append loop does \
                 not enforce transfer_ms"
            ),
            Err(detail) => detail,
        };
        for (j, r) in timed_pod
            .records(attempt.from)
            .iter()
            .filter(|r| r.kind == "append")
            .enumerate()
        {
            assert!(
                r.wall_ms <= transfer_ms,
                "append chunk {} of {} ran under wall_ms {}, above transfer_ms {transfer_ms}",
                j + 1,
                AT_SIZE.div_ceil(98_301),
                r.wall_ms
            );
        }
        let expiry = Expiry::classify(&detail, transfer_ms, wall_ms);
        if expiry.is_some_and(|e| e.in_append_loop()) {
            judged.clean(&prefix, &attempt.reader);
            println!(
                "data acceptance: at size: tight arm, attempt {i}: transfer_ms {transfer_ms} \
                 expired inside the append loop after {}: {}",
                secs(attempt.took),
                shortened(&detail)
            );
            break;
        }
        let scale = judged.judge(
            &mut outcomes,
            "load registered:tight",
            &detail,
            (transfer_ms, wall_ms),
            TIGHT_TRANSFER_MS,
            attempt.from,
            (attempt.at, attempt.took),
        );
        bounds = (
            starvation::next_bound(TIGHT_TRANSFER_MS, scale, starvation::ROUND_MS),
            starvation::next_bound(BIG_WALL_MS, scale, starvation::ROUND_MS),
        );
        println!(
            "data acceptance: at size: tight arm, attempt {i} inconclusive, {}; next transfer_ms \
             {}, wall_ms {}",
            scale.describe(),
            bounds.0,
            bounds.1
        );
        judged.clean(&prefix, &attempt.reader);
    }
    // The witness stops before its pod goes.
    drop(witness);
    drop(witness_pod);
    pod.sandbox.destroy(&pod.id).expect("destroy");
}

/// `transfer_ms` of the tight arm (#221): it must expire inside the append
/// loop. At the fastest append measured (3.0 ms) the 10,924 appends alone
/// take 32.8 s, 3.3x the bound; the slowest prepare measured (31.4 ms) is
/// 318x below it, 19.6x at the worst step factor measured under load
/// (16.3x).
const TIGHT_TRANSFER_MS: u64 = 10_000;

/// At most the first 4 KiB of a detail, for a line that is printed.
fn shortened(detail: &str) -> &str {
    let mut end = detail.len().min(4096);
    while !detail.is_char_boundary(end) {
        end -= 1;
    }
    &detail[..end]
}

/// One load of an attempt.
struct Attempt {
    data: PostgresData<Timed>,
    /// The log entry where its execs start.
    from: usize,
    /// The snapshot, or the detail of `DataError::Failed`.
    result: Result<SnapshotId, String>,
    took: Duration,
    /// When the call started and returned.
    at: (Instant, Instant),
    /// The threads before the call, so its reader is the new one.
    reader: Reader,
}

/// A span as the witness judges it (#221).
struct Span {
    wall: Duration,
    factor: Option<Factor>,
    /// The normalized time, wall / max(W, 1).
    n: Duration,
}

/// The at-size load pod and the witness of the starvation judgement
/// (#221).
struct Judged<'a> {
    pod: &'a DbPod,
    timed: &'a Arc<Timed>,
    witness: &'a Witness,
    /// The pod's export before the first load.
    export: &'a [u8],
}

impl Judged<'_> {
    /// A new adapter with `prefix` and `wall_ms`, and a load of `dump`.
    fn load(&self, prefix: &str, dump: RegisteredDump, wall_ms: u64) -> Attempt {
        let source = SnapshotSource::new(format!("registered:{}", dump.name));
        let mut config = self.pod.registered(prefix, vec![dump]);
        config.limits = Limits {
            wall_ms,
            output_bytes: 1 << 20,
        };
        let data = PostgresData::new(Arc::clone(self.timed), config).expect("config");
        let reader = Reader::arm();
        let from = self.timed.logged();
        let started = Instant::now();
        let result = data.load(&self.pod.id, &source);
        let ended = Instant::now();
        let result = result.map_err(|e| match e {
            DataError::Failed { detail, .. } => detail,
            other => panic!("load {}: {other}", source.as_str()),
        });
        Attempt {
            data,
            from,
            result,
            took: ended - started,
            at: (started, ended),
            reader,
        }
    }

    /// The witness's factor of `[a, b]`; a witness whose unit failed
    /// fails the test, never inconclusive.
    fn factor(&self, a: Instant, b: Instant) -> Option<Factor> {
        self.witness
            .factor(a, b)
            .unwrap_or_else(|failed| panic!("{failed}"))
    }

    /// The span `[a, b]`, its factor and its normalized time.
    fn span(&self, a: Instant, b: Instant) -> Span {
        let wall = b.saturating_duration_since(a);
        let factor = self.factor(a, b);
        Span {
            wall,
            factor,
            n: starvation::normalized(wall, factor),
        }
    }

    /// Judges the failure `detail` of `call` under `(transfer_ms, wall_ms)`
    /// whose execs start at entry `from`: a failure that is no expiry of
    /// a product limit, a cleanup that failed, or an expiry whose
    /// normalized time is above 3/4 of the acceptance's value fails the
    /// test, and so does the last starved attempt. Otherwise the attempt
    /// is starved: printed, and its scale returned. The span is the whole
    /// call (`call`: when it ran, how long) for `transfer_ms`, the slowest
    /// exec of the call for the others.
    #[allow(clippy::too_many_arguments)]
    fn judge(
        &self,
        outcomes: &mut Vec<Outcome>,
        call: &str,
        detail: &str,
        (transfer_ms, wall_ms): (u64, u64),
        transfer_acceptance: u64,
        from: usize,
        (at, took): ((Instant, Instant), Duration),
    ) -> Scale {
        let i = outcomes.len() + 1;
        let Some(expiry) = Expiry::classify(detail, transfer_ms, wall_ms) else {
            panic!("{call}: {detail}");
        };
        assert!(
            !detail.contains("may remain"),
            "{call}: its cleanup failed: {detail}"
        );
        let (acceptance, bound) = match expiry {
            Expiry::Transfer { .. } => (transfer_acceptance, transfer_ms),
            Expiry::Wall => (BIG_WALL_MS, wall_ms),
            Expiry::Statement => (BIG_WALL_MS / 2, wall_ms / 2),
        };
        let (wall, (a, b)) = match expiry {
            Expiry::Transfer { .. } => (took, at),
            Expiry::Wall | Expiry::Statement => self
                .timed
                .records(from)
                .iter()
                .max_by_key(|r| r.micros)
                .map_or((took, at), |r| (Duration::from_micros(r.micros), r.at)),
        };
        let factor = self.factor(a, b);
        let figures = format!(
            "{} {bound} expired in normalized time {} {}",
            expiry.name(),
            secs(starvation::normalized(wall, factor)),
            starvation::witnessed(wall, factor)
        );
        let judgement = starvation::judge(acceptance, wall, factor);
        outcomes.push(match judgement {
            Judgement::Starved(_) => Outcome::Starved,
            Judgement::Slow => Outcome::Slow,
        });
        match (starvation::verdict(outcomes), judgement) {
            (Verdict::Fail(_), _) => panic!(
                "{call}, attempt {i}: {figures}, above 3/4 of {acceptance} ms: not starvation; \
                 {detail}"
            ),
            (Verdict::Undecided, _) => panic!(
                "no verdict: {call}: {} attempts expired a limit while starved, the last: \
                 {figures}, at most 3/4 of {acceptance} ms; {detail}",
                starvation::ATTEMPTS
            ),
            (Verdict::Repeat, Judgement::Starved(scale)) => {
                println!(
                    "data acceptance: at size: {call}, attempt {i} inconclusive: {figures}, at \
                     most 3/4 of {acceptance} ms; {}",
                    shortened(detail)
                );
                scale
            }
            (verdict, judgement) => unreachable!("{verdict:?} after {judgement:?}"),
        }
    }

    /// After a starved attempt: the failure cleaned up after itself, and
    /// the load's reader has ended. Only this check says so: every load has
    /// its own adapter, which knows no earlier reader (ADR-059, D2).
    fn clean(&self, prefix: &str, reader: &Reader) {
        let seed = self.pod.seed_files();
        assert!(seed.is_empty(), "seed files left: {seed}");
        let left = self.pod.databases(prefix);
        assert!(left.is_empty(), "databases left: {left}");
        let export = self.pod.sandbox.export(&self.pod.id).expect("export");
        assert!(export == self.export, "the export changed");
        assert!(
            reader.wait_gone(Duration::from_millis(MAKE_WALL_MS)),
            "the reader of the load did not end within {MAKE_WALL_MS} ms"
        );
    }
}
