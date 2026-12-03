//! The real-image pod (#8, ADR-042): `node:22` and `postgres:17` from
//! Docker Hub in one pod of `boneli-sandbox-linux`, their root filesystems
//! leased from `boneli-oci` through the adapter's `Rootfs` seam.
//!
//! It needs the network and a prepared host (CLAUDE.md, "Host tests"), and
//! runs in a delegated scope of its own with `BONELI_SYS_TEST_CGROUP=self`:
//!
//! ```sh
//! systemd-run --user --scope -q -p Delegate=yes env BONELI_SYS_TEST_CGROUP=self \
//!   cargo test -p boneli-acceptance --test boneli_acceptance_sandbox -- --ignored --nocapture
//! ```
//!
//! CI runs it in the weekly `oci-acceptance` workflow on x86_64 and arm64.
#![doc(test(attr(forbid(unsafe_code))))]

use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use boneli_app::{
    Command, ContainerName, ContainerSpec, ExecResult, ExitStatus, ImageExemption, ImageOrigin,
    ImageRef, ImageStore, Limits, Phase, PodLimits, Refusals, RootfsRef, Sandbox, SandboxSpec,
    WorkspaceBytes,
};
use boneli_https::{ConnectOptions, Roots, TlsConfig};
use boneli_oci::{
    AgentExemption, CONNECT_TIMEOUT, HANDSHAKE_TIMEOUT, IO_TIMEOUT, OciImageStore, SignaturePolicy,
    StoreConfig, TlsDial,
};
use boneli_sandbox_linux::{
    HostOverrides, LeasedRootfs, LinuxSandbox, LinuxSandboxConfig, Rootfs, RootfsError,
};
use boneli_sys::Parent;
use boneli_workspace::MAGIC;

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
/// reorganized.
fn parent() -> Parent {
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
    Parent::vacate_and_delegate(&own).unwrap_or_else(|e| panic!("delegate {}: {e}", own.display()))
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
    let dial = || {
        let tls = TlsConfig::new(Roots::mozilla()).expect("tls");
        let options =
            ConnectOptions::new(CONNECT_TIMEOUT, HANDSHAKE_TIMEOUT, IO_TIMEOUT).expect("options");
        Box::new(TlsDial::new(tls, options))
    };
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
