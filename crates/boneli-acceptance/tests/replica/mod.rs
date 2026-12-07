//! The pod adapter of `boneli-replica-toml` end to end (#13, part 3;
//! ADR-058, D9): the fixture project under `fixtures/replica-node/`,
//! dependency-free but for one npm package, in real pods of
//! `boneli-sandbox-linux` with images from `boneli-oci` and its data
//! through `boneli-data-postgres`.
//!
//! `node_fixture_end_to_end` starts the real `boneli-egress` named by
//! `BONELI_EGRESS_BINARY` with the configuration's own allowlist
//! (`Replica::egress`), prepares (pulls, `npm ci` through the static shim
//! named by `BONELI_SHIM_BINARY` and the proxy, the seal of the
//! discovered `node_modules`), opens an offline `Verify` pod (PostgreSQL,
//! its health, the setup step on the sealed package, the seed step, the
//! snapshot and the sizing), gives two runs their own database copies, runs
//! the baseline and single tests with Node's `junit` reporter, and checks
//! two hidden failure shapes Node can write (ADR-058, D7). It prints the
//! wall time of every step, what the egress let through and refused, and
//! the Node version the reporter layout of `boneli_replica_toml::junit`
//! was measured on.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use boneli_app::{
    Broker, BrokerName, CaseOutcome, Command, ExitStatus, ImageOrigin, ImageRef, ImageStore,
    Limits, Phase, PreparedId, RelativePath, Replica, ReplicaConfig, ReplicaError, ReplicaPodId,
    Sandbox, Selection, TestReport, WorkspaceBytes,
};
use boneli_data_postgres::{PostgresConfig, PostgresData};
use boneli_domain::RunId;
use boneli_oci::{OciImageStore, SignaturePolicy, StoreConfig};
use boneli_replica_toml::{
    DataAdapter, DataPlan, EGRESS_BROKER, LoadPolicy, Parts, ReplicaPods, load,
};
use boneli_sandbox_linux::{HostOverrides, LinuxSandbox, LinuxSandboxConfig, SHIM_PATH};

mod cal;

use super::{NODE, OciRootfs, POSTGRES, Scratch, USER, dial, environment, parent, platform};

/// The variable that names the egress proxy's binary.
const EGRESS_VAR: &str = "BONELI_EGRESS_BINARY";

/// The variable that names the static shim, as in the agent tests.
const SHIM_VAR: &str = "BONELI_SHIM_BINARY";

/// The prefix of the data adapter's databases in these pods.
const PREFIX: &str = "replica";

/// How long the egress may take to bind its socket (a hang bound).
const EGRESS_READY: Duration = Duration::from_secs(10);

type Pods = ReplicaPods<OciImageStore, LinuxSandbox, PostgresData<LinuxSandbox>>;

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/replica-node")
}

fn fixture_config() -> String {
    fs::read_to_string(fixture_dir().join("replica.toml")).expect("the fixture's replica.toml")
}

fn operator(text: &str) -> ReplicaConfig {
    ReplicaConfig {
        bytes: text.as_bytes().to_vec(),
        origin: ImageOrigin::Operator,
    }
}

/// The fixture's configuration with its baseline running `files` instead.
fn with_baseline_files(files: &str) -> ReplicaConfig {
    let text = fixture_config();
    let from = "\"test/*.test.js\"]";
    assert!(text.contains(from), "the baseline's file pattern moved");
    operator(&text.replacen(from, &format!("\"{files}\"]"), 1))
}

/// The fixture's workspace: every file under the fixture directory but
/// the configuration, in sorted order.
fn fixture_workspace() -> WorkspaceBytes {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        for entry in fs::read_dir(dir).expect("read the fixture") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let rel = path
                    .strip_prefix(root)
                    .expect("beneath the fixture")
                    .to_str()
                    .expect("a UTF-8 name")
                    .to_owned();
                if rel != "replica.toml" {
                    out.push((rel, fs::read(&path).expect("read a fixture file")));
                }
            }
        }
    }
    let root = fixture_dir();
    let mut files = Vec::new();
    walk(&root, &root, &mut files);
    files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    super::workspace_of(files.iter().map(|(p, d)| (p.as_str(), d.clone())).collect())
}

/// A binary a variable names; a relative path is taken from the workspace
/// root.
fn named_binary(var: &str, build: &str) -> PathBuf {
    let named = std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| panic!("the replica pod test needs {var}: {build}"));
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

/// The real egress proxy on a socket of its own, its log in a file.
struct Egress {
    child: Child,
    socket: PathBuf,
    log: PathBuf,
    dir: PathBuf,
}

impl Egress {
    fn start(scratch: &Scratch, allow: &[String]) -> Egress {
        let binary = named_binary(
            EGRESS_VAR,
            "the egress proxy (cargo build --release --locked -p boneli-egress)",
        );
        // A socket address holds 107 bytes; a deep target directory passes
        // it, so the socket then lies in the runtime directory.
        let mut dir = scratch.path("egress");
        if dir.as_os_str().len() > 90 {
            let base = std::env::var_os("XDG_RUNTIME_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            dir = base.join(format!("bacc-replica-{}", std::process::id()));
        }
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).expect("the egress directory");
        let socket = dir.join("egress.sock");
        let log = scratch.path("egress.log");
        let mut command = std::process::Command::new(&binary);
        command.arg("--socket").arg(&socket);
        for entry in allow {
            command.arg("--allow").arg(entry);
        }
        let child = command
            .stdin(Stdio::null())
            .stdout(fs::File::create(&log).expect("the egress log"))
            .stderr(fs::File::create(scratch.path("egress.err")).expect("the egress stderr"))
            .spawn()
            .unwrap_or_else(|e| panic!("start {}: {e}", binary.display()));
        let mut egress = Egress {
            child,
            socket,
            log,
            dir,
        };
        let started = Instant::now();
        while !egress.socket.exists() {
            if let Ok(Some(status)) = egress.child.try_wait() {
                panic!(
                    "the egress exited with {status}: {}",
                    fs::read_to_string(scratch.path("egress.err")).unwrap_or_default()
                );
            }
            assert!(
                started.elapsed() < EGRESS_READY,
                "the egress did not bind within {EGRESS_READY:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        egress
    }

    fn broker(&self) -> Broker {
        Broker {
            name: BrokerName::parse(EGRESS_BROKER).expect("the broker name"),
            socket: self.socket.to_str().expect("a UTF-8 path").to_owned(),
        }
    }

    /// The records of one kind in the connection log, as their fields.
    fn records(&self, kind: &str) -> Vec<String> {
        fs::read_to_string(&self.log)
            .expect("the egress log")
            .lines()
            .filter_map(|l| l.strip_prefix(kind)?.strip_prefix(' ').map(str::to_owned))
            .collect()
    }

    fn field<'a>(record: &'a str, key: &str) -> &'a str {
        record
            .split(' ')
            .find_map(|f| f.strip_prefix(key)?.strip_prefix('='))
            .unwrap_or("")
    }
}

impl Drop for Egress {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Closes the pods and releases the prepared layers it holds, whatever
/// the test did.
struct Held<'a, R: Replica> {
    pods: &'a R,
    open: Vec<ReplicaPodId>,
    prepared: Vec<PreparedId>,
}

impl<R: Replica> Drop for Held<'_, R> {
    fn drop(&mut self) {
        for pod in self.open.drain(..) {
            if let Err(e) = self.pods.close(&pod) {
                println!("replica acceptance: close {}: {e}", pod.as_str());
            }
        }
        for prepared in self.prepared.drain(..) {
            if let Err(e) = self.pods.release(&prepared) {
                println!("replica acceptance: release {}: {e}", prepared.as_str());
            }
        }
    }
}

fn timed<T>(what: &str, f: impl FnOnce() -> T) -> T {
    let started = Instant::now();
    let out = f();
    println!(
        "replica acceptance: {what}: {:.1} s",
        started.elapsed().as_secs_f64()
    );
    out
}

fn run(name: &str) -> RunId {
    RunId::new(String::from(name))
}

fn single(file: &str, name: &str) -> Selection {
    Selection::Single {
        file: RelativePath::parse(file).expect("a path"),
        name: String::from(name),
    }
}

fn shown(report: &TestReport) -> String {
    let mut out = format!("green {}", report.green);
    for r in &report.runs {
        out.push_str(&format!("\n  suite {} {:?}:", r.suite, r.status));
        for c in &r.cases {
            out.push_str(&format!(" [{:?} {:?} {:?}]", c.file, c.name, c.outcome));
        }
    }
    out
}

/// One command in a container of an open pod.
fn exec<S: Sandbox>(
    pods: &ReplicaPods<OciImageStore, S, PostgresData<LinuxSandbox>>,
    pod: &ReplicaPodId,
    container: &str,
    program: &str,
    args: &[&str],
) -> String {
    let id = pods.sandbox(pod).expect("the pod's sandbox");
    let out = pods
        .sandbox_port()
        .exec(
            &id,
            &Command {
                container: super::name(container),
                program: program.to_owned(),
                args: args.iter().map(|a| (*a).to_owned()).collect(),
                environment: vec![],
            },
            &Limits {
                wall_ms: 60_000,
                output_bytes: 1 << 20,
            },
        )
        .unwrap_or_else(|e| panic!("exec {program}: {e}"));
    assert_eq!(
        out.status,
        ExitStatus::Code(0),
        "{program} {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn psql<S: Sandbox>(
    pods: &ReplicaPods<OciImageStore, S, PostgresData<LinuxSandbox>>,
    pod: &ReplicaPodId,
    url: &str,
    sql: &str,
) -> String {
    exec(
        pods,
        pod,
        "db",
        "/usr/lib/postgresql/17/bin/psql",
        &[
            "-X",
            "-q",
            "-A",
            "-t",
            "-v",
            "ON_ERROR_STOP=1",
            "-d",
            url,
            "-c",
            sql,
        ],
    )
}

/// The static shim, copied into the scratch directory with mode 0755.
fn shim_copy(scratch: &Scratch) -> PathBuf {
    let shim = scratch.path("shim");
    fs::copy(
        named_binary(
            SHIM_VAR,
            "the static shim (cargo build --release --locked -p boneli-shim --target \
             <arch>-unknown-linux-musl)",
        ),
        &shim,
    )
    .expect("copy the shim");
    fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).expect("chmod the shim");
    shim
}

/// A store of the test's own. Docker Official Images carry no signature;
/// the configurations are the operator's, so their pulls are `Operator`
/// pulls (ADR-032).
fn image_store(scratch: &Scratch) -> Arc<OciImageStore> {
    let mut store_config = StoreConfig::new(dial()).expect("config");
    store_config.signatures = SignaturePolicy::off();
    Arc::new(OciImageStore::open(&scratch.path("store"), store_config).expect("open"))
}

/// Pulls `node:22` and `postgres:17` by the pinned digests, timed.
fn pull_images(store: &OciImageStore) {
    for (image, digest) in [("library/node", NODE), ("library/postgres", POSTGRES)] {
        timed(&format!("pull {image}"), || {
            store
                .pull(&ImageRef {
                    name: image.to_owned(),
                    digest: digest.to_owned(),
                    platform: platform().to_owned(),
                    origin: ImageOrigin::Operator,
                })
                .unwrap_or_else(|e| panic!("pull {image}: {e}"))
        });
    }
}

fn linux_sandbox(
    scratch: &Scratch,
    store: &Arc<OciImageStore>,
    shim: PathBuf,
) -> Arc<LinuxSandbox> {
    Arc::new(
        LinuxSandbox::new(LinuxSandboxConfig {
            parent: parent(),
            root: scratch.path("sandbox"),
            rootfs: Box::new(OciRootfs(Arc::clone(store))),
            host: HostOverrides {
                allow_runner_swap: false,
                allow_module_autoload: true,
                allow_supplementary_groups: true,
                allow_binfmt_interpreters: true,
                allow_ext4_fast_commit: false,
                allow_yama_ptrace_scope: true,
            },
            shim: Some(shim),
        })
        .unwrap_or_else(|e| panic!("new: {e}")),
    )
}

/// The parts of a replica adapter over `sandbox`, its data adapters on the
/// plain Linux sandbox: the database image's `Env` (PATH) next to the
/// configuration's libpq variables.
fn parts<S: Sandbox>(
    sandbox: Arc<S>,
    linux: &Arc<LinuxSandbox>,
    store: &Arc<OciImageStore>,
) -> Parts<OciImageStore, S, PostgresData<LinuxSandbox>> {
    let data = {
        let sandbox = Arc::clone(linux);
        let store = Arc::clone(store);
        Box::new(move |plan: &DataPlan| {
            let pulled = store
                .pull(&ImageRef {
                    name: "library/postgres".to_owned(),
                    digest: POSTGRES.to_owned(),
                    platform: platform().to_owned(),
                    origin: ImageOrigin::Operator,
                })
                .map_err(|e| format!("the database image: {e}"))?;
            let mut env = environment(&store, &pulled.rootfs);
            env.retain(|(k, _)| !plan.environment.iter().any(|(p, _)| p == k));
            env.extend(plan.environment.iter().cloned());
            let limits = Limits {
                wall_ms: 120_000,
                output_bytes: 1 << 20,
            };
            let snapshots = PostgresData::new(
                Arc::clone(&sandbox),
                PostgresConfig {
                    container: plan.container.clone(),
                    shell: String::from("/bin/sh"),
                    environment: env.clone(),
                    maintenance_database: plan.maintenance_database.clone(),
                    prefix: plan.prefix.clone(),
                    limits,
                    dumps: vec![],
                    allow_dump_in_argv: false,
                },
            )
            .map_err(|e| format!("the data adapter: {e}"))?;
            Ok(DataAdapter {
                snapshots,
                shell: String::from("/bin/sh"),
                environment: env,
                limits,
            })
        })
    };
    Parts {
        images: Arc::clone(store),
        sandbox,
        data,
        data_prefix: PREFIX.to_owned(),
        shim_path: SHIM_PATH.to_owned(),
        platform: platform().to_owned(),
        user: USER,
        policy: LoadPolicy::default(),
    }
}

/// The fixture's configuration loads, and its images are the ones every
/// pod test here pulls: a test with no host, run by every `cargo test`.
#[test]
fn fixture_config_loads() {
    let config = load(&operator(&fixture_config()), &LoadPolicy::default()).expect("loads");
    let digests: Vec<&str> = config
        .containers
        .iter()
        .map(|c| c.digest.as_str())
        .collect();
    assert_eq!(digests, [NODE, POSTGRES]);
    assert_eq!(config.prepare.egress, ["registry.npmjs.org:443"]);
    for files in ["hidden/throws.test.js", "hidden/late.test.js"] {
        load(&with_baseline_files(files), &LoadPolicy::default()).expect("a hidden variant");
    }
    fixture_workspace();
}

#[test]
#[ignore = "network: pulls node:22 and postgres:17 from Docker Hub and one npm package through boneli-egress; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn node_fixture_end_to_end() {
    let total = Instant::now();
    let scratch = Scratch::new("replica");
    let shim = shim_copy(&scratch);
    let store = image_store(&scratch);
    pull_images(&store);
    let sandbox = linux_sandbox(&scratch, &store, shim);
    let pods: Pods =
        ReplicaPods::new(parts(Arc::clone(&sandbox), &sandbox, &store)).expect("the parts");
    let mut held = Held {
        pods: &pods,
        open: Vec::new(),
        prepared: Vec::new(),
    };

    let config = operator(&fixture_config());
    let allow = pods.egress(&config).expect("the egress allowlist");
    let egress = Egress::start(&scratch, &allow);
    let workspace = fixture_workspace();

    // Prepare: pulls (cached now), `npm ci` through the shim and the
    // egress, the discovery and the seal.
    let prepared = timed("prepare (npm ci through the egress, seal)", || {
        pods.prepare(&config, &workspace, Some(egress.broker()))
    })
    .unwrap_or_else(|e| panic!("prepare: {e}"));
    held.prepared.push(prepared.clone());
    let allowed = egress.records("allowed");
    let refused = egress.records("refused");
    let down: u64 = egress
        .records("close")
        .iter()
        .map(|r| Egress::field(r, "down").parse::<u64>().unwrap_or(0))
        .sum();
    let hosts: Vec<String> = allowed
        .iter()
        .map(|r| format!("{}:{}", Egress::field(r, "host"), Egress::field(r, "port")))
        .collect();
    println!(
        "replica acceptance: egress allowed {} connection(s) to {hosts:?}, refused {}, \
         {down} bytes down",
        allowed.len(),
        refused.len()
    );
    assert!(!allowed.is_empty(), "npm ci reached no registry");
    assert!(refused.is_empty(), "the egress refused {refused:?}");
    assert!(
        hosts.iter().all(|h| h == "registry.npmjs.org:443"),
        "{hosts:?}"
    );

    // Open: an offline `Verify` pod with the sealed layer.
    let pod = timed(
        "open (PostgreSQL, health, setup, seed, snapshot, sizing)",
        || pods.open(&prepared, Phase::Verify, &workspace, vec![]),
    )
    .unwrap_or_else(|e| panic!("open: {e}"));
    held.open.push(pod.clone());
    println!(
        "replica acceptance: node {} in the pod",
        exec(&pods, &pod, "app", "/usr/local/bin/node", &["--version"])
    );

    // A copy per run, isolated from the other run's.
    let (r1, r2) = timed("two runs' data copies", || {
        let r1 = pods.run_data(&pod, &run("r1")).expect("r1's data");
        let r2 = pods.run_data(&pod, &run("r2")).expect("r2's data");
        (r1, r2)
    });
    let (u1, u2) = (
        r1.database_url.expect("r1's url"),
        r2.database_url.expect("r2's url"),
    );
    assert_ne!(u1, u2);
    for url in [&u1, &u2] {
        assert!(
            url.starts_with(&format!("postgresql://postgres@127.0.0.1:5432/{PREFIX}_c")),
            "{url}"
        );
    }
    psql(&pods, &pod, &u1, "INSERT INTO fixture_rows VALUES ('r1')");
    assert_eq!(
        psql(&pods, &pod, &u1, "SELECT count(*) FROM fixture_rows"),
        "2"
    );
    assert_eq!(
        psql(
            &pods,
            &pod,
            &u2,
            "SELECT string_agg(v, ',') FROM fixture_rows"
        ),
        "seeded"
    );
    assert_eq!(
        pods.run_data(&pod, &run("r1"))
            .expect("r1 again")
            .database_url
            .as_deref(),
        Some(u1.as_str())
    );
    let third = pods.run_data(&pod, &run("r3"));
    assert!(matches!(third, Err(ReplicaError::Data { .. })), "{third:?}");

    // The baseline: green, every case of both files, the skipped one too.
    let report = timed("baseline", || {
        pods.test(&pod, &run("r1"), &Selection::Baseline)
    })
    .unwrap_or_else(|e| panic!("baseline: {e}"));
    println!("replica acceptance: baseline: {}", shown(&report));
    assert!(report.green, "{}", shown(&report));
    assert_eq!(report.count(CaseOutcome::Passed), 5, "{}", shown(&report));
    assert_eq!(report.count(CaseOutcome::Skipped), 1, "{}", shown(&report));
    // The reporter's layout the reader's Node rule rests on (ADR-058, D6):
    // `classname="test"` and no `file` on every case, so no case has a
    // file. Printed whole, so a change of layout shows here first.
    let xml = exec(&pods, &pod, "app", "/bin/cat", &["/tmp/junit.xml"]);
    println!("replica acceptance: the baseline's report:\n{xml}");
    assert!(xml.contains("classname=\"test\""), "{xml}");
    assert!(!xml.contains(" file=\""), "{xml}");
    assert!(
        report
            .runs
            .iter()
            .flat_map(|r| &r.cases)
            .all(|c| c.file.is_empty()),
        "{}",
        shown(&report)
    );

    // Single tests: a nested case and a top-level one pass; a skipped one
    // is no pass; a name with no case is `Selection`.
    for (file, name) in [
        ("test/unit.test.js", "deep case"),
        ("test/unit.test.js", "top level"),
        ("test/db.test.js", "postgres accepts a connection"),
    ] {
        let report = timed(&format!("single {name:?}"), || {
            pods.test(&pod, &run("r2"), &single(file, name))
        })
        .unwrap_or_else(|e| panic!("single {name}: {e}"));
        assert!(report.green, "{name}: {}", shown(&report));
        assert_eq!(report.count(CaseOutcome::Passed), 1, "{}", shown(&report));
    }
    let skipped = pods
        .test(
            &pod,
            &run("r2"),
            &single("test/unit.test.js", "skipped one"),
        )
        .expect("the skipped single");
    assert!(!skipped.green, "{}", shown(&skipped));
    assert_eq!(
        skipped.count(CaseOutcome::Skipped),
        1,
        "{}",
        shown(&skipped)
    );
    let absent = pods.test(
        &pod,
        &run("r2"),
        &single("test/unit.test.js", "no such case"),
    );
    assert!(
        matches!(absent, Err(ReplicaError::Selection { .. })),
        "{absent:?}"
    );

    timed("close", || pods.close(&pod)).expect("close");
    held.open.clear();
    timed("release", || pods.release(&prepared)).expect("release");
    held.prepared.clear();

    // The hidden failure shapes, each a baseline over one file (ADR-058,
    // D7): a parent that throws after its passing subtest exits 1 with no
    // failed case (the exit and the report disagree), and an exception
    // after the last test is a failed file-level case.
    for (files, expect) in [
        ("hidden/throws.test.js", "disagree"),
        ("hidden/late.test.js", "failed"),
    ] {
        let config = with_baseline_files(files);
        let prepared = pods
            .prepare(&config, &workspace, Some(egress.broker()))
            .unwrap_or_else(|e| panic!("prepare {files}: {e}"));
        held.prepared.push(prepared.clone());
        let pod = pods
            .open(&prepared, Phase::Verify, &workspace, vec![])
            .unwrap_or_else(|e| panic!("open {files}: {e}"));
        held.open.push(pod.clone());
        let got = timed(&format!("baseline of {files}"), || {
            pods.test(&pod, &run("h"), &Selection::Baseline)
        });
        match (&got, expect) {
            (Err(ReplicaError::NoReport { detail }), "disagree") => {
                assert!(detail.contains("disagree"), "{detail}");
            }
            (Ok(report), "failed") => {
                println!("replica acceptance: {files}: {}", shown(report));
                assert!(!report.green);
                assert!(report.count(CaseOutcome::Failed) >= 1, "{}", shown(report));
            }
            _ => panic!("{files}: {got:?}"),
        }
        println!("replica acceptance: {files}: {got:?}");
        pods.close(&pod).expect("close");
        held.open.clear();
        pods.release(&prepared).expect("release");
        held.prepared.clear();
    }
    let refused = egress.records("refused");
    assert!(refused.is_empty(), "the egress refused {refused:?}");
    drop(held);
    println!(
        "replica acceptance: total {:.1} s",
        total.elapsed().as_secs_f64()
    );
}

/// Cal.diy at its pinned commit through the shipped configuration
/// `replicas/cal-diy.toml` (#13, part 4): the install through the egress,
/// the seal, an offline Verify pod and its vitest suites (`cal.rs`). The
/// `replica-acceptance` workflow runs it on both architectures; the
/// `oci-acceptance` workflow skips it.
#[test]
#[ignore = "network: GitHub, Docker Hub, registry.yarnpkg.com and binaries.prisma.sh; host: user namespaces, cgroup v2 delegation, about 10 GiB of memory; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn cal_diy() {
    cal::cal_diy();
}
