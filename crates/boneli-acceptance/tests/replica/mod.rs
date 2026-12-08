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
//! two hidden failure shapes Node can write (ADR-058, D7). It runs whole
//! files (`Selection::File`, ADR-065 D1) and prints the reports of six
//! scratch files: four that fail in four ways, one with no test and one
//! that exits 0 early. It prints the
//! wall time of every step, what the egress let through and refused, and
//! the Node version the reporter layout of `boneli_replica_toml::junit`
//! was measured on.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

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
use boneli_sandbox_linux::{
    DEFAULT_LAYER_DISK_BUDGET, HostOverrides, LinuxSandbox, LinuxSandboxConfig, SHIM_PATH,
};

mod cal;
mod documenso;
mod driver;

use super::{
    NODE, OciRootfs, POSTGRES, Scratch, USER, dial, environment, parent, platform, workspace_plus,
};
use crate::support::egress::{EGRESS_BUILD, EGRESS_VAR, Egress};

/// The variable that names the static shim, as in the agent tests.
const SHIM_VAR: &str = "BONELI_SHIM_BINARY";

/// `psql` of the fixture's `postgres:17`.
const PSQL: &str = "/usr/lib/postgresql/17/bin/psql";

/// The prefix of the data adapter's databases in these pods.
const PREFIX: &str = "replica";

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

/// The real egress's socket as the broker `egress` of the prepare pod.
impl Egress {
    fn broker(&self) -> Broker {
        Broker {
            name: BrokerName::parse(EGRESS_BROKER).expect("the broker name"),
            socket: self.socket_str().to_owned(),
        }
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

fn file(file: &str) -> Selection {
    Selection::File {
        file: RelativePath::parse(file).expect("a path"),
    }
}

/// The scratch files of the File shapes (ADR-065, D1): a failed `assert`
/// after a passing case, a thrown `TypeError`, a syntax error and a
/// missing `require`, each in a file of its own; and two that end with
/// exit 0 and no test reported: one that registers no test and one that
/// calls `process.exit(0)` inside its second test.
const NODE_SCRATCH: [(&str, &str); 6] = [
    (
        "scratch/assert.test.js",
        "const test = require('node:test');\nconst assert = require('node:assert');\n\n\
         test('passes first', () => {});\n\n\
         test('fails an assert', () => {\n  assert.strictEqual(1, 2);\n});\n",
    ),
    (
        "scratch/typeerror.test.js",
        "const test = require('node:test');\n\n\
         test('throws a TypeError', () => {\n  const o = null;\n  return o.x;\n});\n",
    ),
    (
        "scratch/syntax.test.js",
        "const test = require('node:test');\n\ntest('never parsed', () => {\n",
    ),
    (
        "scratch/require.test.js",
        "require('./no-such-module');\nconst test = require('node:test');\n\n\
         test('never runs', () => {});\n",
    ),
    ("scratch/none.test.js", "// no test registered\n"),
    (
        "scratch/exit.test.js",
        "const test = require('node:test');\nconst assert = require('node:assert');\n\n\
         test('passes first', () => {});\n\n\
         test('exits', () => {\n  process.exit(0);\n  assert.equal(1, 2);\n});\n\n\
         test('never reported', () => {\n  assert.equal(1, 2);\n});\n",
    ),
];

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

/// `sql` on `url` through the database image's `psql` at `program`.
fn psql<S: Sandbox>(
    pods: &ReplicaPods<OciImageStore, S, PostgresData<LinuxSandbox>>,
    pod: &ReplicaPodId,
    program: &str,
    url: &str,
    sql: &str,
) -> String {
    exec(
        pods,
        pod,
        "db",
        program,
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

/// Pulls each image by its pinned digest, timed.
fn pull_images<'a>(store: &OciImageStore, images: impl IntoIterator<Item = (&'a str, &'a str)>) {
    for (image, digest) in images {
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
            layer_disk_budget: DEFAULT_LAYER_DISK_BUDGET,
        })
        .unwrap_or_else(|e| panic!("new: {e}")),
    )
}

/// The parts of a replica adapter over `sandbox`, its data adapters on the
/// plain Linux sandbox: the database image `db`'s `Env` (PATH) next to the
/// configuration's libpq variables.
fn parts<S: Sandbox>(
    sandbox: Arc<S>,
    linux: &Arc<LinuxSandbox>,
    store: &Arc<OciImageStore>,
    db: ImageRef,
) -> Parts<OciImageStore, S, PostgresData<LinuxSandbox>> {
    let data = {
        let sandbox = Arc::clone(linux);
        let store = Arc::clone(store);
        Box::new(move |plan: &DataPlan| {
            let pulled = store
                .pull(&db)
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
    pull_images(
        &store,
        [("library/node", NODE), ("library/postgres", POSTGRES)],
    );
    let sandbox = linux_sandbox(&scratch, &store, shim);
    let db = ImageRef {
        name: "library/postgres".to_owned(),
        digest: POSTGRES.to_owned(),
        platform: platform().to_owned(),
        origin: ImageOrigin::Operator,
    };
    let pods: Pods =
        ReplicaPods::new(parts(Arc::clone(&sandbox), &sandbox, &store, db)).expect("the parts");
    let mut held = Held {
        pods: &pods,
        open: Vec::new(),
        prepared: Vec::new(),
    };

    let config = operator(&fixture_config());
    let allow = pods.egress(&config).expect("the egress allowlist");
    let egress = Egress::start(
        &named_binary(EGRESS_VAR, EGRESS_BUILD),
        &scratch,
        "replica",
        &allow,
    );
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

    // Open: an offline `Verify` pod with the sealed layer, and the
    // scratch files of the File shapes beside the fixture's tests, where
    // the baseline's glob does not reach them.
    let opened = workspace_plus(
        &workspace,
        NODE_SCRATCH
            .iter()
            .map(|(p, text)| (*p, text.as_bytes().to_vec()))
            .collect(),
    );
    let pod = timed(
        "open (PostgreSQL, health, setup, seed, snapshot, sizing)",
        || pods.open(&prepared, Phase::Verify, &opened, vec![]),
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
    psql(
        &pods,
        &pod,
        PSQL,
        &u1,
        "INSERT INTO fixture_rows VALUES ('r1')",
    );
    assert_eq!(
        psql(&pods, &pod, PSQL, &u1, "SELECT count(*) FROM fixture_rows"),
        "2"
    );
    assert_eq!(
        psql(
            &pods,
            &pod,
            PSQL,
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

    // Whole files (ADR-065, D1): every case of the file runs under the
    // match-all name pattern, the nested and the skipped one included.
    let db = timed("file test/db.test.js", || {
        pods.test(&pod, &run("r2"), &file("test/db.test.js"))
    })
    .unwrap_or_else(|e| panic!("file db: {e}"));
    println!("replica acceptance: file test/db.test.js: {}", shown(&db));
    assert!(db.green, "{}", shown(&db));
    assert_eq!(db.count(CaseOutcome::Passed), 2, "{}", shown(&db));
    let unit = timed("file test/unit.test.js", || {
        pods.test(&pod, &run("r2"), &file("test/unit.test.js"))
    })
    .unwrap_or_else(|e| panic!("file unit: {e}"));
    println!(
        "replica acceptance: file test/unit.test.js: {}",
        shown(&unit)
    );
    let mut names: Vec<(&str, CaseOutcome)> = unit
        .runs
        .iter()
        .flat_map(|r| &r.cases)
        .map(|c| (c.name.as_str(), c.outcome))
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            ("deep case", CaseOutcome::Passed),
            ("sibling", CaseOutcome::Passed),
            ("skipped one", CaseOutcome::Skipped),
            ("top level", CaseOutcome::Passed),
        ],
        "{}",
        shown(&unit)
    );
    assert!(!unit.green, "a file with a skipped case is no pass");
    // The hidden shapes as files: never green.
    let throws = timed("file hidden/throws.test.js", || {
        pods.test(&pod, &run("r2"), &file("hidden/throws.test.js"))
    });
    println!("replica acceptance: file hidden/throws.test.js: {throws:?}");
    assert!(
        matches!(&throws, Err(ReplicaError::NoReport { detail }) if detail.contains("disagree")),
        "{throws:?}"
    );
    let late = timed("file hidden/late.test.js", || {
        pods.test(&pod, &run("r2"), &file("hidden/late.test.js"))
    })
    .unwrap_or_else(|e| panic!("file late: {e}"));
    println!(
        "replica acceptance: file hidden/late.test.js: {}",
        shown(&late)
    );
    assert!(!late.green, "{}", shown(&late));
    assert!(
        late.runs
            .iter()
            .flat_map(|r| &r.cases)
            .any(|c| c.name == "hidden/late.test.js" && c.outcome == CaseOutcome::Failed),
        "{}",
        shown(&late)
    );
    // The four shapes a reproduction test can take when it fails: the
    // report each leaves, printed whole.
    for (path, _) in NODE_SCRATCH {
        let got = timed(&format!("file {path}"), || {
            pods.test(&pod, &run("r2"), &file(path))
        });
        let xml = exec(&pods, &pod, "app", "/bin/cat", &["/tmp/junit.xml"]);
        println!(
            "replica acceptance: file {path}: {}\nits report:\n{xml}",
            match &got {
                Ok(r) => shown(r),
                Err(e) => format!("{e:?}"),
            }
        );
        // Exit 0 with one passed case named after the file, the runner's
        // own case: no test of it, so `Selection` (ADR-065, D1).
        if matches!(path, "scratch/none.test.js" | "scratch/exit.test.js") {
            assert!(
                matches!(&got, Err(ReplicaError::Selection { detail })
                    if detail.contains("named after the file")),
                "{path}: {got:?}"
            );
            continue;
        }
        let report = got.unwrap_or_else(|e| panic!("file {path}: {e}"));
        let cases: Vec<(&str, CaseOutcome)> = report
            .runs
            .iter()
            .flat_map(|r| &r.cases)
            .map(|c| (c.name.as_str(), c.outcome))
            .collect();
        // Measured (ADR-065, D1): a failure inside a case is that case
        // failed, after the cases that passed; a file that does not load
        // is one failed case named after the file. Every one exits 1.
        let expected: &[(&str, CaseOutcome)] = match path {
            "scratch/assert.test.js" => &[
                ("passes first", CaseOutcome::Passed),
                ("fails an assert", CaseOutcome::Failed),
            ],
            "scratch/typeerror.test.js" => &[("throws a TypeError", CaseOutcome::Failed)],
            other => &[(other, CaseOutcome::Failed)],
        };
        assert_eq!(cases, expected, "{path}: {}", shown(&report));
        assert!(
            report.runs.iter().all(|r| r.status == ExitStatus::Code(1)),
            "{path}: {}",
            shown(&report)
        );
        assert!(!report.green, "{path}: {}", shown(&report));
    }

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

/// Documenso at its pinned commit through the shipped configuration
/// `replicas/documenso.toml` (#204, ADR-068): the same sequence as
/// `cal_diy`, with the two files that load the skia-canvas binary
/// excluded and a template from the migrations (`documenso.rs`). The
/// `replica-acceptance` workflow runs it on both architectures, and the
/// `oci-acceptance` workflow runs it with the other pod tests.
#[test]
#[ignore = "network: GitHub, Docker Hub, registry.npmjs.org and binaries.prisma.sh; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn documenso() {
    documenso::documenso();
}
