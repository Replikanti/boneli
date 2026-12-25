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
//!
//! `artifact_placement` prepares a configuration with one operator
//! artifact of 200,000 bytes (3 chunks) that an in-test fake origin
//! serves (ADR-070, D4) in the smallest Prepare pod the format allows
//! with artifacts (`processes = 5`, D5), with the real image's `sh`,
//! `mkdir` and `base64`; its steps check the placed file with `sha256sum`
//! and copy it into a sealed directory, which a `Verify` pod then reads.
//! It prints the time of every placement exec.
//!
//! `check_probe_shapes` probes three shapes of a code check (a vacuous
//! one, one that exits 0 on what it finds, honest stand-ins) in the
//! code-check probe's pods L and T on `node:22` alone (#281, ADR-080,
//! `check_probe.rs`) and pins the raw runs.
//!
//! `jest_fixture_end_to_end` runs jest and jest-junit on the fixture
//! project under `fixtures/replica-jest/` (#205, ADR-077), with no service
//! and no data (`jest_fixture.rs`).
//!
//! `jest_app_worker` runs the same project's second suite, whose tests
//! need its running app, with the app inside jest's worker (#292, part 3,
//! `jest_fixture/app.rs`).
//!
//! `server_lock` shows what a fix's setup or data step can make the
//! fixture's PostgreSQL do in a gate pod and in an agent's pod (#324,
//! `server_lock.rs`).
//!
//! `start_command_lock` shows what a configuration's own start command or
//! data step in `[data] container` leaves behind the lock, with harmless
//! witnesses (#330, `start_command.rs`).

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use boneli_app::{
    Broker, BrokerName, CaseOutcome, Command, ExecResult, ExitStatus, ImageOrigin, ImageRef,
    ImageStore, LayerRef, Limits, Phase, PreparedId, RelativePath, Replica, ReplicaConfig,
    ReplicaError, ReplicaPodId, Sandbox, SandboxError, SandboxId, SandboxSpec, Selection,
    ServiceRefusals, TestReport, WorkspaceBytes,
};
use boneli_data_postgres::{PostgresConfig, PostgresData};
use boneli_domain::build_judge::PLANT_UNHANDLED;
use boneli_domain::{Change, Entry, EntryKind, Patch, RunId, TestStatus};
use boneli_https::{Dial, Sha256, Stream};
use boneli_oci::{OciImageStore, SignaturePolicy, StoreConfig};
use boneli_replica_toml::artifact::ArtifactTimeouts;
use boneli_replica_toml::{
    ArtifactFetch, DataAdapter, DataPlan, EGRESS_BROKER, LoadPolicy, Parts, ReplicaPods, load,
};
use boneli_sandbox_linux::{
    DEFAULT_LAYER_DISK_BUDGET, DEFAULT_TOTAL_LAYER_DISK_BUDGET, HostOverrides, LinuxSandbox,
    LinuxSandboxConfig, SHIM_PATH,
};
use boneli_verifier_replica::{outcome::file_status, runner_paths};

mod cal;
mod check_probe;
mod code_checks;
mod documenso;
pub(crate) mod driver;
mod execa_shapes;
mod jest_fixture;
mod open_check;
pub(crate) mod redact;
mod server_lock;
mod server_state;
mod snapshot_shapes;
mod start_command;
mod system_error_shapes;
mod twenty;
mod twenty_checks;
mod twenty_integration;
mod twenty_part;
mod unhandled;
mod unseen_links;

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

pub(crate) fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/replica-node")
}

pub(crate) fn fixture_config() -> String {
    fs::read_to_string(fixture_dir().join("replica.toml")).expect("the fixture's replica.toml")
}

pub(crate) fn operator(text: &str) -> ReplicaConfig {
    ReplicaConfig {
        bytes: text.as_bytes().to_vec(),
        origin: ImageOrigin::Operator,
    }
}

/// What the gates say of a fix that adds a file at `path`, with the runner
/// paths `replicas/<replica>.toml` ships. No base link is given; the
/// replica's own acceptance judges those.
fn fix_at(replica: &str, path: &str) -> Result<(), String> {
    let file = format!("../../replicas/{replica}.toml");
    let text = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(&file)).expect(&file);
    let config = load(&operator(&text), &LoadPolicy::default()).expect(&file);
    let patch = Patch {
        changes: vec![Change {
            path: path.to_owned(),
            before: None,
            after: Some(Entry {
                kind: EntryKind::File,
                data: b"module.exports = {};\n".to_vec(),
            }),
        }],
        base_links: Vec::new(),
    };
    runner_paths::check("the fix", &patch, &config.tests.runner_paths())
        .map_err(|f| f.detail().to_owned())
}

/// The names vite's loader looks for a PostCSS configuration at, in the
/// folder vitest starts in (ADR-121, known limit 2).
fn postcss_names() -> Vec<String> {
    let scripts = ["ts", "cts", "mts", "js", "cjs", "mjs"];
    [".postcssrc".to_owned()]
        .into_iter()
        .chain(["json", "yaml", "yml"].map(|e| format!(".postcssrc.{e}")))
        .chain(scripts.map(|e| format!(".postcssrc.{e}")))
        .chain(scripts.map(|e| format!("postcss.config.{e}")))
        .collect()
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
    workspace_of_dir(&fixture_dir())
}

/// Every file under the fixture directory `root` but its `replica.toml`,
/// in sorted order, as a workspace.
pub(crate) fn workspace_of_dir(root: &Path) -> WorkspaceBytes {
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
    let mut files = Vec::new();
    walk(root, root, &mut files);
    files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    super::workspace_of(files.iter().map(|(p, d)| (p.as_str(), d.clone())).collect())
}

/// A binary a variable names; a relative path is taken from the workspace
/// root.
pub(crate) fn named_binary(var: &str, build: &str) -> PathBuf {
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
    pub(crate) fn broker(&self) -> Broker {
        Broker {
            name: BrokerName::parse(EGRESS_BROKER).expect("the broker name"),
            socket: self.socket_str().to_owned(),
        }
    }
}

/// Closes the pods and releases the prepared layers it holds, whatever
/// the test did.
pub(crate) struct Held<'a, R: Replica> {
    pub(crate) pods: &'a R,
    /// Where the drop prints a failed close or release: `Some` for a
    /// replica whose output is redacted (ADR-077, D7), else stdout.
    pub(crate) out: Option<&'a redact::Out>,
    pub(crate) open: Vec<ReplicaPodId>,
    pub(crate) prepared: Vec<PreparedId>,
}

impl<R: Replica> Drop for Held<'_, R> {
    fn drop(&mut self) {
        for pod in self.open.drain(..) {
            if let Err(e) = self.pods.close(&pod) {
                match self.out {
                    Some(out) => out.say(format!("close {}: {}", pod.as_str(), out.error(&e))),
                    None => println!("replica acceptance: close {}: {e}", pod.as_str()),
                }
            }
        }
        for prepared in self.prepared.drain(..) {
            if let Err(e) = self.pods.release(&prepared) {
                match self.out {
                    Some(out) => {
                        out.say(format!("release {}: {}", prepared.as_str(), out.error(&e)))
                    }
                    None => println!("replica acceptance: release {}: {e}", prepared.as_str()),
                }
            }
        }
    }
}

pub(crate) fn timed<T>(what: &str, f: impl FnOnce() -> T) -> T {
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
/// calls `process.exit(0)` inside its second test. Last the shapes of
/// #374: a fixture the base does not have, read inside the case and inside
/// `assert.doesNotThrow`, and read by `cat` through `execSync` inside
/// `assert.doesNotThrow`, with the child's standard error captured (review
/// run 1) and inherited (review run 2), which the gate's map must read as
/// `Errored` ([`NODE_ENOENT`]).
const NODE_SCRATCH: [(&str, &str); 10] = [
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
    (
        "scratch/enoent.test.js",
        "const test = require('node:test');\nconst assert = require('node:assert');\n\
         const { readFileSync } = require('node:fs');\nconst { join } = require('node:path');\n\n\
         test('reads a fixture the base lacks', () => {\n  \
         assert.strictEqual(readFileSync(join(__dirname, 'boneli-absent.txt'), 'utf8'), '2');\n});\n",
    ),
    (
        "scratch/enoent-does-not-throw.test.js",
        "const test = require('node:test');\nconst assert = require('node:assert');\n\
         const { readFileSync } = require('node:fs');\nconst { join } = require('node:path');\n\n\
         test('reads a fixture the base lacks inside doesNotThrow', () => {\n  \
         assert.doesNotThrow(() => readFileSync(join(__dirname, 'boneli-absent.txt'), 'utf8'));\n});\n",
    ),
    (
        "scratch/shell-does-not-throw.test.js",
        "const test = require('node:test');\nconst assert = require('node:assert');\n\
         const { execSync } = require('node:child_process');\n\n\
         test('cats a fixture the base lacks inside doesNotThrow', () => {\n  \
         assert.doesNotThrow(() => execSync('cat boneli-absent.txt', { cwd: __dirname, stdio: \
         'pipe' }));\n});\n",
    ),
    (
        "scratch/child-does-not-throw.test.js",
        "const test = require('node:test');\nconst assert = require('node:assert');\n\
         const { execSync } = require('node:child_process');\n\n\
         test('cats a fixture the base lacks inside doesNotThrow, its errors inherited', () => {\n  \
         assert.doesNotThrow(() => execSync('cat boneli-absent.txt', { cwd: __dirname, stdio: \
         'inherit' }));\n});\n",
    ),
];

/// The scratch files of #374, the gate's map's status of each one's report
/// (`file_status`; on main the second and the third read
/// `FailedOnAssertion`), and the words for the missing fixture its raw
/// report must hold: Node's, or GNU `cat`'s (no Node code) for the child
/// process of #374's review run 1, or Node's prefix alone for the child
/// whose standard error was inherited (review run 2; [`NODE_CHILD_ALONE`]).
const NODE_ENOENT: [(&str, TestStatus, &str); 4] = [
    (
        "scratch/enoent.test.js",
        TestStatus::Errored,
        "ENOENT: no such file or directory, open ",
    ),
    (
        "scratch/enoent-does-not-throw.test.js",
        TestStatus::Errored,
        "ENOENT: no such file or directory, open ",
    ),
    (
        "scratch/shell-does-not-throw.test.js",
        TestStatus::Errored,
        "cat: boneli-absent.txt: No such file or directory",
    ),
    (
        NODE_CHILD_ALONE,
        TestStatus::Errored,
        "Command failed: cat boneli-absent.txt",
    ),
];

/// The scratch file of #374's review run 2, whose raw report must hold no
/// code or word of ADR-109's rule: Node's prefix is the one thing that
/// reads it "other".
const NODE_CHILD_ALONE: &str = "scratch/child-does-not-throw.test.js";

pub(crate) fn shown(report: &TestReport) -> String {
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
pub(crate) fn shim_copy(scratch: &Scratch) -> PathBuf {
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
pub(crate) fn image_store(scratch: &Scratch) -> Arc<OciImageStore> {
    let mut store_config = StoreConfig::new(dial()).expect("config");
    store_config.signatures = SignaturePolicy::off();
    Arc::new(OciImageStore::open(&scratch.path("store"), store_config).expect("open"))
}

/// Pulls each image by its pinned digest, timed.
pub(crate) fn pull_images<'a>(
    store: &OciImageStore,
    images: impl IntoIterator<Item = (&'a str, &'a str)>,
) {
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

pub(crate) fn linux_sandbox(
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
            total_layer_disk_budget: DEFAULT_TOTAL_LAYER_DISK_BUDGET,
        })
        .unwrap_or_else(|e| panic!("new: {e}")),
    )
}

/// The parts of a replica adapter over `sandbox`, its data adapters on the
/// plain Linux sandbox: the `Env` (PATH) of the image the configuration's
/// `[data]` container runs (`DataPlan::image`, #15, ADR-078 D1) next to
/// the configuration's libpq variables.
pub(crate) fn parts<S: Sandbox>(
    sandbox: Arc<S>,
    linux: &Arc<LinuxSandbox>,
    store: &Arc<OciImageStore>,
) -> Parts<OciImageStore, S, PostgresData<LinuxSandbox>> {
    let data = {
        let sandbox = Arc::clone(linux);
        let store = Arc::clone(store);
        Box::new(move |plan: &DataPlan| {
            // `open` pulled it already: a warm pull, no registry request.
            let pulled = store
                .pull(&plan.image)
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
        // The shipped replicas' artifacts come from the network, as the
        // runner fetches them (ADR-070, D3).
        artifacts: Some(ArtifactFetch {
            dial: dial(),
            timeouts: ArtifactTimeouts::default(),
        }),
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

/// The line `driver::WITHOUT_EXCLUSIONS` prints before vitest's
/// unhandled errors (#259).
const UNHANDLED_MARK: &str = "--- unhandled errors";

/// The summary of a full unit run with every case passed, as
/// `replica-acceptance` printed it on arm64 (#259, hit A).
const SUMMARY: &str = " Test Files  413 passed | 5 skipped (418)
      Tests  4146 passed | 47 skipped | 3 todo (4196)
";

/// vitest's block of one unhandled error as the arm64 baseline of #259's
/// hit B printed it, without its colors (the run sets `NO_COLOR`).
const UNHANDLED_BLOCK: &str = "⎯⎯⎯⎯⎯⎯ Unhandled Errors ⎯⎯⎯⎯⎯⎯

Vitest caught 1 unhandled error during the test run.
This might cause false positive tests. Resolve unhandled errors to make sure your tests are not affected.

⎯⎯⎯⎯⎯ Uncaught Exception ⎯⎯⎯⎯⎯
TypeError: Cannot read properties of null (reading '_location')
 ❯ Window.get location [as location] node_modules/jsdom/lib/jsdom/browser/Window.js:392:79
 ❯ runAnimationFrameCallbacks node_modules/jsdom/lib/jsdom/browser/Window.js:638:47
 ❯ Timeout.<anonymous> node_modules/jsdom/lib/jsdom/browser/Window.js:614:11
 ❯ listOnTimeout node:internal/timers:585:17
 ❯ processTimers node:internal/timers:521:7

This error originated in \"packages/ui/components/editor/plugins/AddVariablesDropdown.test.tsx\" test file. It doesn't mean the error was thrown inside the file itself, but while it was running.
⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯

";

/// Runs `driver::WITHOUT_EXCLUSIONS` under the host's `/bin/sh -c`, its
/// output file in `scratch` instead of the pod's `/tmp`, over a command
/// that prints `output` and exits with `code`: what the script printed,
/// its exit code and whether its output file is gone. It pins the
/// filter, not vitest.
fn without_exclusions_on(scratch: &Scratch, output: &str, code: i32) -> (String, i32, bool) {
    const POD_FILE: &str = "/tmp/whole.out";
    assert!(
        driver::WITHOUT_EXCLUSIONS.contains(POD_FILE),
        "the script no longer names {POD_FILE}"
    );
    let whole = scratch.path("whole.out");
    let whole = whole.to_str().expect("a UTF-8 scratch path");
    assert!(!whole.contains('\''), "a scratch path without a quote");
    let sample = scratch.path("sample.out");
    fs::write(&sample, output).expect("write the sample");
    let script = driver::WITHOUT_EXCLUSIONS.replace(POD_FILE, &format!("'{whole}'"));
    let out = std::process::Command::new("/bin/sh")
        .args([
            "-c",
            &script,
            "sh",
            "/bin/sh",
            "-c",
            "cat \"$0\"; exit \"$1\"",
        ])
        .arg(&sample)
        .arg(code.to_string())
        .output()
        .expect("run /bin/sh");
    assert!(
        out.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    (
        String::from_utf8(out.stdout).expect("UTF-8 output"),
        out.status.code().expect("an exit code"),
        !Path::new(whole).exists(),
    )
}

/// What the script printed after [`UNHANDLED_MARK`], if it printed it.
fn unhandled_part(printed: &str) -> Option<&str> {
    printed
        .split_once(&format!("{UNHANDLED_MARK}\n"))
        .map(|(_, after)| after)
}

/// A run with no unhandled error prints what it printed before #259:
/// the summary lines, and no unhandled block.
#[test]
fn without_exclusions_prints_no_block_when_clean() {
    let scratch = Scratch::new("wx-clean");
    let (printed, code, _) = without_exclusions_on(&scratch, &format!("....\n{SUMMARY}"), 0);
    assert_eq!(printed, SUMMARY);
    assert_eq!(code, 0);
    assert!(!printed.contains(UNHANDLED_MARK), "{printed}");
}

/// A run with an unhandled error prints vitest's whole block, in order,
/// after the mark: the error, its stack and the file vitest names.
#[test]
fn without_exclusions_prints_the_unhandled_block() {
    let scratch = Scratch::new("wx-block");
    let errors = "     Errors  1 error\n";
    let output = format!("....\n{UNHANDLED_BLOCK}{SUMMARY}{errors}");
    let (printed, code, _) = without_exclusions_on(&scratch, &output, 1);
    assert_eq!(code, 1);
    let block =
        unhandled_part(&printed).unwrap_or_else(|| panic!("no `{UNHANDLED_MARK}` in:\n{printed}"));
    assert_eq!(block, format!("{UNHANDLED_BLOCK}{SUMMARY}{errors}"));
    assert_eq!(printed.matches(UNHANDLED_MARK).count(), 1, "{printed}");
}

/// The block prints at most 40 lines, from the first header on, also
/// when vitest's output holds a second one.
#[test]
fn without_exclusions_block_is_capped() {
    let scratch = Scratch::new("wx-cap");
    let header = "⎯⎯⎯⎯⎯⎯ Unhandled Errors ⎯⎯⎯⎯⎯⎯";
    let mut output = format!("....\n{header}\n");
    for i in 1..=200 {
        output.push_str(&format!("noise {i}\n"));
        if i == 10 {
            output.push_str(&format!("{header}\n"));
        }
    }
    let (printed, code, _) = without_exclusions_on(&scratch, &output, 1);
    assert_eq!(code, 1);
    let block =
        unhandled_part(&printed).unwrap_or_else(|| panic!("no `{UNHANDLED_MARK}` in:\n{printed}"));
    let lines: Vec<&str> = block.lines().collect();
    assert_eq!(lines.len(), 40, "{block}");
    assert_eq!(lines[0], header);
    assert_eq!(lines[1], "noise 1");
    assert_eq!(lines[11], header);
    assert_eq!(lines[39], "noise 38");
}

/// The script exits with the wrapped command's status, with and without
/// the block.
#[test]
fn without_exclusions_keeps_the_exit_status() {
    let scratch = Scratch::new("wx-status");
    let blocked = format!("{UNHANDLED_BLOCK}{SUMMARY}");
    for (output, code) in [
        (SUMMARY, 0),
        (SUMMARY, 1),
        (blocked.as_str(), 1),
        (blocked.as_str(), 0),
    ] {
        let (printed, got, _) = without_exclusions_on(&scratch, output, code);
        assert_eq!(got, code, "{printed}");
    }
}

/// The output file is removed, also when the block is printed.
#[test]
fn without_exclusions_removes_its_file() {
    let scratch = Scratch::new("wx-remove");
    let blocked = format!("{UNHANDLED_BLOCK}{SUMMARY}");
    for output in [SUMMARY, blocked.as_str()] {
        let (printed, _, removed) = without_exclusions_on(&scratch, output, 1);
        assert!(removed, "{printed}");
    }
}

/// `UNHANDLED_BLOCK` as a run with `CI=true` and without `NO_COLOR`
/// prints it (tinyrainbow turns colors on for `CI`): escapes around and
/// inside the header, one between `Unhandled` and `Errors`, and around
/// the error's name.
fn colored_block() -> String {
    let block = UNHANDLED_BLOCK
        .replacen(
            "⎯⎯⎯⎯⎯⎯ Unhandled Errors ⎯⎯⎯⎯⎯⎯",
            "\x1b[31m\x1b[1m\x1b[7m⎯⎯⎯⎯⎯⎯ Unhandled\x1b[22m Errors ⎯⎯⎯⎯⎯⎯\x1b[27m\x1b[22m\x1b[39m",
            1,
        )
        .replacen("TypeError:", "\x1b[31m\x1b[1mTypeError\x1b[22m:\x1b[39m", 1);
    assert_ne!(block, UNHANDLED_BLOCK, "the sample moved");
    block
}

/// A clean run, with no header in either stream, has no block (#259).
#[test]
fn unhandled_block_none_when_clean() {
    let out = format!("....\n{SUMMARY}");
    assert_eq!(unhandled::unhandled_block(out.as_bytes(), b""), None);
    assert_eq!(unhandled::unhandled_block(b"", out.as_bytes()), None);
    assert_eq!(unhandled::unhandled_block(b"", b""), None);
}

/// vitest writes the block to stderr and the summary to stdout: the
/// block comes from its header on, in order.
#[test]
fn unhandled_block_from_stderr() {
    let stderr = format!("stderr | some.test.ts\nnoise\n{UNHANDLED_BLOCK}");
    let stdout = format!("....\n{SUMMARY}");
    assert_eq!(
        unhandled::unhandled_block(stdout.as_bytes(), stderr.as_bytes()).as_deref(),
        Some(UNHANDLED_BLOCK)
    );
}

/// A merged stream has the block on stdout only; with a block on both,
/// stderr's is taken.
#[test]
fn unhandled_block_from_either_stream() {
    let stdout = format!("....\n{UNHANDLED_BLOCK}{SUMMARY}");
    assert_eq!(
        unhandled::unhandled_block(stdout.as_bytes(), b"").as_deref(),
        Some(format!("{UNHANDLED_BLOCK}{SUMMARY}").as_str())
    );
    let other = "⎯⎯ Unhandled Errors ⎯⎯\nthe other stream\n";
    assert_eq!(
        unhandled::unhandled_block(other.as_bytes(), UNHANDLED_BLOCK.as_bytes()).as_deref(),
        Some(UNHANDLED_BLOCK)
    );
}

/// With `CI=true` colors the escapes are stripped and the block is the
/// plain sample's text.
#[test]
fn unhandled_block_strips_colors() {
    let stderr = format!("\x1b[2mnoise\x1b[22m\n{}", colored_block());
    assert_eq!(
        unhandled::unhandled_block(b"", stderr.as_bytes()).as_deref(),
        Some(UNHANDLED_BLOCK)
    );
}

/// An escape that the buffer ends inside is dropped; nothing panics or
/// loops.
#[test]
fn strip_csi_unterminated_escape() {
    for tail in ["\x1b", "\x1b[", "\x1b[12", "\x1b[12;3"] {
        let input = format!("keep\x1b[1m this\x1b[22m{tail}");
        assert_eq!(
            unhandled::strip_csi(input.as_bytes()),
            b"keep this",
            "{tail:?}"
        );
    }
    // A byte that cannot belong to a sequence ends it, and is kept.
    assert_eq!(unhandled::strip_csi(b"a\x1b[12\nb"), b"a\nb");
    // An escape that does not start a CSI sequence is kept as it is.
    assert_eq!(unhandled::strip_csi(b"a\x1b]b"), b"a\x1b]b");
}

/// Bytes that are not UTF-8 inside the block are replaced, not a panic.
#[test]
fn unhandled_block_survives_invalid_utf8() {
    let mut stderr = b"\xff\xfe\n".to_vec();
    stderr.extend_from_slice("⎯⎯ Unhandled Errors ⎯⎯\nbad ".as_bytes());
    stderr.extend_from_slice(b"\xe2\x8e bytes\n");
    let block = unhandled::unhandled_block(b"", &stderr).expect("a block");
    assert_eq!(block, "⎯⎯ Unhandled Errors ⎯⎯\nbad \u{fffd} bytes\n");
}

/// A header followed by 200 lines, with a second header at line 12:
/// exactly 40 lines from the first header, as the acceptance driver's
/// script prints them.
#[test]
fn unhandled_block_is_capped() {
    let output = capped_sample();
    let block = unhandled::unhandled_block(output.as_bytes(), b"").expect("a block");
    let lines: Vec<&str> = block.lines().collect();
    assert_eq!(lines.len(), 40, "{block}");
    assert_eq!(lines[0], CAP_HEADER);
    assert_eq!(lines[1], "noise 1");
    assert_eq!(lines[11], CAP_HEADER);
    assert_eq!(lines[39], "noise 38");
    assert!(block.ends_with("noise 38\n"), "{block}");
}

/// The header of the capped sample.
const CAP_HEADER: &str = "⎯⎯⎯⎯⎯⎯ Unhandled Errors ⎯⎯⎯⎯⎯⎯";

/// A header, 200 noise lines and a second header after the tenth.
fn capped_sample() -> String {
    let mut output = format!("....\n{CAP_HEADER}\n");
    for i in 1..=200 {
        output.push_str(&format!("noise {i}\n"));
        if i == 10 {
            output.push_str(&format!("{CAP_HEADER}\n"));
        }
    }
    output
}

/// The last line without a newline is part of the block.
#[test]
fn unhandled_block_without_final_newline() {
    let stderr = "⎯⎯ Unhandled Errors ⎯⎯\nTypeError: the last line";
    assert_eq!(
        unhandled::unhandled_block(b"", stderr.as_bytes()).as_deref(),
        Some(stderr)
    );
}

/// The helper's block is what `WITHOUT_EXCLUSIONS` prints after its
/// mark, byte for byte, on the clean, hit-B, capped and two-header
/// samples, and on a last line without a newline.
#[test]
fn unhandled_block_matches_the_script() {
    let scratch = Scratch::new("ub-parity");
    let two = format!("....\n{UNHANDLED_BLOCK}{SUMMARY}{UNHANDLED_BLOCK}");
    for output in [
        format!("....\n{SUMMARY}"),
        format!("....\n{UNHANDLED_BLOCK}{SUMMARY}     Errors  1 error\n"),
        capped_sample(),
        two,
        String::from("....\n⎯⎯ Unhandled Errors ⎯⎯\nTypeError: no newline"),
    ] {
        let (printed, _, _) = without_exclusions_on(&scratch, &output, 1);
        assert_eq!(
            unhandled::unhandled_block(output.as_bytes(), b"").as_deref(),
            unhandled_part(&printed),
            "{output}"
        );
    }
}

/// A generated folder is a path the open wrote: on a redacted replica its
/// count is printed and its name is not (ADR-077, D7).
#[test]
fn generated_folders_are_counted_not_named_when_redacted() {
    let folders = std::collections::BTreeMap::from([
        ("packages/a/dist".to_owned(), 12),
        (".cache".to_owned(), 1),
    ]);
    let redacted = open_check::folders_shown(&folders, true);
    assert_eq!(redacted, "[1, 12]");
    assert!(!redacted.contains("dist") && !redacted.contains("cache"));
    assert_eq!(
        open_check::folders_shown(&folders, false),
        "{\".cache\": 1, \"packages/a/dist\": 12}"
    );
}

/// The summary in plain mode: every failed or errored case named, at
/// most 100 per suite (#333).
fn summary_case(file: &str, name: &str, outcome: CaseOutcome) -> boneli_app::TestCase {
    boneli_app::TestCase {
        file: file.to_owned(),
        name: name.to_owned(),
        outcome,
        failures: Vec::new(),
    }
}

fn summary_report(cases: Vec<boneli_app::TestCase>) -> TestReport {
    TestReport {
        runs: vec![boneli_app::SuiteRun {
            suite: "unit".to_owned(),
            status: ExitStatus::Code(1),
            cases,
            refusals: boneli_app::Refusals::none(),
        }],
        green: false,
    }
}

#[test]
fn summary_output_is_unchanged_by_the_shared_helper() {
    let got = driver::summary(
        &redact::Out::plain(),
        &summary_report(vec![
            summary_case("a.test.ts", "passes", CaseOutcome::Passed),
            summary_case("a.test.ts", "fails", CaseOutcome::Failed),
            summary_case("b.test.ts", "skipped", CaseOutcome::Skipped),
            summary_case("b.test.ts", "errs \"quoted\"", CaseOutcome::Errored),
            summary_case("c.test.ts", "fails\nagain", CaseOutcome::Failed),
        ]),
    );
    assert_eq!(
        got,
        "green false\n  suite unit Code(1): 5 cases in 3 files: passed 1, failed 2, \
         errored 1, skipped 1; refusals 0 kind(s), complete true\
         \n    Failed \"a.test.ts\" \"fails\"\
         \n    Errored \"b.test.ts\" \"errs \\\"quoted\\\"\"\
         \n    Failed \"c.test.ts\" \"fails\\nagain\""
    );
    // At most 100 named per suite, no trailer.
    let many: Vec<boneli_app::TestCase> = (0..101)
        .map(|i| summary_case("d.test.ts", &format!("case {i}"), CaseOutcome::Failed))
        .collect();
    let got = driver::summary(&redact::Out::plain(), &summary_report(many));
    let named: Vec<&str> = got.lines().filter(|l| l.starts_with("    ")).collect();
    assert_eq!(named.len(), 100);
    assert_eq!(named[0], "    Failed \"d.test.ts\" \"case 0\"");
    assert_eq!(named[99], "    Failed \"d.test.ts\" \"case 99\"");
    assert_eq!(
        got.lines().count(),
        102,
        "header, suite line, 100 names: {got}"
    );
}

/// Only a failed suite command prints its block in quiet mode: a
/// baseline or single test that did not exit 0 and holds a block.
#[test]
fn quiet_block_only_for_failed_suite_commands() {
    let result = |status, block: bool| ExecResult {
        status,
        stdout: format!("....\n{SUMMARY}").into_bytes(),
        stderr: if block {
            colored_block().into_bytes()
        } else {
            Vec::new()
        },
        refusals: boneli_app::Refusals::none(),
        throttled: false,
    };
    let cases = [
        ("baseline unit", ExitStatus::Code(1), true, true),
        ("single unit", ExitStatus::Code(1), true, true),
        ("baseline unit", ExitStatus::Signal(9), true, true),
        ("baseline unit", ExitStatus::TimedOut, true, true),
        ("baseline unit", ExitStatus::Code(0), true, false),
        ("baseline unit", ExitStatus::Code(1), false, false),
        ("check lint", ExitStatus::Code(1), true, false),
        ("pg_isready", ExitStatus::Code(1), true, false),
        ("prisma generate", ExitStatus::Code(1), true, false),
    ];
    for (what, status, block, printed) in cases {
        let got = unhandled::quiet_block(what, &result(status, block));
        if printed {
            assert_eq!(
                got,
                Some(format!(
                    "replica acceptance: {what} exited {status:?}\n{UNHANDLED_MARK}\n\
                     {UNHANDLED_BLOCK}"
                )),
                "{what} {status:?}"
            );
        } else {
            assert_eq!(got, None, "{what} {status:?} {block}");
        }
    }
}

/// The two lines of jsdom 22.0.0's `requestAnimationFrame` the fifth
/// prepare step of `replicas/cal-diy.toml` anchors its guard to (#259).
const RAF_ANCHOR: &str = "    this.requestAnimationFrame = function (callback) {";
const RAF_CONVERT: &str = "      callback = IDLFunction.convert(this, callback);";

/// jsdom's `package.json` with `version` as given, at its place.
fn jsdom_package(version: &str) -> String {
    format!(
        "{{\n  \"name\": \"jsdom\",\n  \"version\": \"{version}\",\n  \"description\": \
         \"A JavaScript implementation of many web standards\"\n}}\n"
    )
}

/// A minimal `Window.js` around the anchor pair, given line by line.
fn window_js(pair: &[&str]) -> String {
    let mut text = String::from(
        "\"use strict\";\nfunction Window(options) {\n  const window = this;\n  \
         let animationFrameCallbackId = 0;\n",
    );
    for line in pair {
        text.push_str(line);
        text.push('\n');
    }
    text.push_str(
        "\n      const handle = ++animationFrameCallbackId;\n      return handle;\n    };\n}\n",
    );
    text
}

/// The script of `replicas/cal-diy.toml`'s fifth prepare step as the
/// loader renders it, so a wrong brace doubling fails here.
fn jsdom_step() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../replicas/cal-diy.toml");
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let config = load(&operator(&text), &LoadPolicy::default()).expect("cal-diy.toml loads");
    let step = config.prepare.steps.get(4).expect("a fifth prepare step");
    assert_eq!(step.run.program, "/bin/sh");
    assert_eq!(step.run.args.len(), 2, "{:?}", step.run.args);
    assert_eq!(step.run.args[0].literal().as_deref(), Some("-c"));
    step.run.args[1]
        .literal()
        .expect("a script without placeholders")
}

/// Runs the step's script under `/bin/sh` in `dir`, a fresh tree with
/// `node_modules/jsdom` holding `package` (none when `None`) and
/// `window`, with `PATH` as the step sets it: its exit code,
/// `Window.js` afterwards, and whether `Window.js.boneli` is left.
fn jsdom_step_on(dir: &Path, package: Option<&str>, window: &[u8]) -> (i32, Vec<u8>, bool) {
    let jsdom = dir.join("node_modules/jsdom");
    let file = jsdom.join("lib/jsdom/browser/Window.js");
    let _ = fs::remove_dir_all(dir);
    fs::create_dir_all(file.parent().expect("a parent")).expect("create the tree");
    if let Some(package) = package {
        fs::write(jsdom.join("package.json"), package).expect("write package.json");
    }
    fs::write(&file, window).expect("write Window.js");
    let out = std::process::Command::new("/bin/sh")
        .args(["-c", &jsdom_step()])
        .current_dir(dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .output()
        .expect("run /bin/sh");
    (
        out.status.code().expect("an exit code"),
        fs::read(&file).expect("read Window.js"),
        jsdom.join("lib/jsdom/browser/Window.js.boneli").exists(),
    )
}

/// jsdom 22.0.0 with the anchor pair once: the guard right after the
/// convert line, the file otherwise byte for byte the same, no temporary
/// file left.
#[test]
fn cal_diy_jsdom_step_patches_once() {
    let scratch = Scratch::new("jsdom-once");
    let before = window_js(&[RAF_ANCHOR, RAF_CONVERT]);
    let (code, after, left) = jsdom_step_on(
        &scratch.path("ws"),
        Some(&jsdom_package("22.0.0")),
        before.as_bytes(),
    );
    assert_eq!(code, 0);
    assert!(!left, "Window.js.boneli is left");
    let guard = format!("{}\n        return 0;\n      }}\n", unhandled::FRAME_GUARD);
    let expected = before.replacen(
        &format!("{RAF_CONVERT}\n"),
        &format!("{RAF_CONVERT}\n{guard}"),
        1,
    );
    assert_eq!(String::from_utf8(after).expect("UTF-8"), expected);
}

/// The step on its own output fails and leaves the file as it was.
#[test]
fn cal_diy_jsdom_step_refuses_a_second_run() {
    let scratch = Scratch::new("jsdom-twice");
    let dir = scratch.path("ws");
    let package = jsdom_package("22.0.0");
    let (code, once, _) = jsdom_step_on(
        &dir,
        Some(&package),
        window_js(&[RAF_ANCHOR, RAF_CONVERT]).as_bytes(),
    );
    assert_eq!(code, 0);
    let (code, twice, _) = jsdom_step_on(&dir, Some(&package), &once);
    assert_ne!(code, 0);
    assert_eq!(twice, once);
}

/// Another jsdom, the version only in another field or a nested object,
/// or no `package.json`: the step fails and leaves the file as it was.
#[test]
fn cal_diy_jsdom_step_refuses_another_version() {
    let scratch = Scratch::new("jsdom-version");
    let window = window_js(&[RAF_ANCHOR, RAF_CONVERT]);
    let packages = [
        Some(jsdom_package("25.0.1")),
        Some(String::from(
            "{\n  \"name\": \"jsdom\",\n  \"description\": \"22.0.0\",\n  \"version\": \
             \"25.0.1\",\n  \"engines\": {\n    \"version\": \"22.0.0\",\n    \"node\": \
             \">=16\"\n  }\n}\n",
        )),
        None,
    ];
    for (i, package) in packages.iter().enumerate() {
        let (code, after, _) = jsdom_step_on(
            &scratch.path(&i.to_string()),
            package.as_deref(),
            window.as_bytes(),
        );
        assert_ne!(code, 0, "{package:?}");
        assert_eq!(after, window.as_bytes(), "{package:?}");
    }
}

/// The anchor absent, twice, a look-alike (a trailing space, a tab
/// indent, a no-break space) or the convert line not right after it: the
/// step fails and leaves the file as it was.
#[test]
fn cal_diy_jsdom_step_refuses_a_changed_anchor() {
    let scratch = Scratch::new("jsdom-anchor");
    let trailing = format!("{RAF_ANCHOR} ");
    let tab = RAF_ANCHOR.replacen("    ", "\t", 1);
    let nbsp = RAF_ANCHOR.replacen(' ', "\u{a0}", 1);
    let windows = [
        window_js(&[RAF_CONVERT]),
        window_js(&[RAF_ANCHOR, RAF_CONVERT, RAF_ANCHOR, RAF_CONVERT]),
        window_js(&[&trailing, RAF_CONVERT]),
        window_js(&[&tab, RAF_CONVERT]),
        window_js(&[&nbsp, RAF_CONVERT]),
        window_js(&[RAF_ANCHOR, "", RAF_CONVERT]),
    ];
    let package = jsdom_package("22.0.0");
    for (i, window) in windows.iter().enumerate() {
        let (code, after, _) = jsdom_step_on(
            &scratch.path(&i.to_string()),
            Some(&package),
            window.as_bytes(),
        );
        assert_ne!(code, 0, "{window}");
        assert_eq!(after, window.as_bytes(), "{window}");
    }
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
    let pods: Pods =
        ReplicaPods::new(parts(Arc::clone(&sandbox), &sandbox, &store)).expect("the parts");
    let mut held = Held {
        pods: &pods,
        out: None,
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
            .result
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
    // The fixture's bound is 3 (ADR-065, D8): a third run gets its copy,
    // a fourth none.
    pods.run_data(&pod, &run("r3"))
        .unwrap_or_else(|e| panic!("r3's data: {e}"));
    let fourth = pods.run_data(&pod, &run("r4"));
    assert!(
        matches!(fourth, Err(ReplicaError::Data { .. })),
        "{fourth:?}"
    );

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

    // One suite alone (ADR-072, D4): the baseline's command and verdict.
    let suite = timed("suite \"node\"", || {
        pods.test(
            &pod,
            &run("r1"),
            &Selection::Suite {
                suite: "node".to_owned(),
            },
        )
    })
    .unwrap_or_else(|e| panic!("suite: {e}"));
    assert!(suite.green, "{}", shown(&suite));
    assert_eq!(suite.runs.len(), 1, "{}", shown(&suite));
    assert_eq!(suite.count(CaseOutcome::Passed), 5, "{}", shown(&suite));
    let unknown = pods.test(
        &pod,
        &run("r1"),
        &Selection::Suite {
            suite: "Node".to_owned(),
        },
    );
    assert!(
        matches!(unknown, Err(ReplicaError::Selection { .. })),
        "{unknown:?}"
    );

    // A planted failure through the image's own `sh`, `mktemp` and `ln`
    // (ADR-072, D4): written once, reported by its file, and a second
    // plant at the same path is refused.
    let planted = RelativePath::parse("scratch/boneli-plant.test.js").expect("a path");
    let content = "const test = require('node:test');\nconst assert = require('node:assert');\n\n\
                   test('boneli plant pass', () => {});\n\n\
                   test('boneli plant fail', () => {\n  assert.strictEqual(1, 2);\n});\n";
    timed("plant", || {
        pods.plant(&pod, &[(planted.clone(), content.as_bytes().to_vec())])
    })
    .unwrap_or_else(|e| panic!("plant: {e}"));
    let again = pods.plant(&pod, &[(planted.clone(), b"// again\n".to_vec())]);
    assert!(
        matches!(&again, Err(ReplicaError::Failed { .. })),
        "{again:?}"
    );
    let report = timed("the planted file", || {
        pods.test(
            &pod,
            &run("r2"),
            &Selection::File {
                file: planted.clone(),
            },
        )
    })
    .unwrap_or_else(|e| panic!("the planted file: {e}"));
    println!("replica acceptance: the planted file: {}", shown(&report));
    assert!(!report.green, "{}", shown(&report));
    assert_eq!(report.count(CaseOutcome::Passed), 1, "{}", shown(&report));
    assert_eq!(report.count(CaseOutcome::Failed), 1, "{}", shown(&report));

    // The judge's P2 file under the single command (ADR-072, D15): Node
    // reports the unhandled rejection as a failed case named after the
    // file beside the selected case, passed, and exits 1. A report that
    // is not green, not `Selection`; and so is the whole file.
    let unhandled = RelativePath::parse("scratch/boneli-unhandled.test.js").expect("a path");
    pods.plant(
        &pod,
        &[(
            unhandled.clone(),
            boneli_app::NODE_TEST.unhandled.as_bytes().to_vec(),
        )],
    )
    .unwrap_or_else(|e| panic!("plant the unhandled case: {e}"));
    let report = timed("single on the unhandled case", || {
        pods.test(
            &pod,
            &run("r2"),
            &Selection::Single {
                file: unhandled.clone(),
                name: String::from(PLANT_UNHANDLED),
            },
        )
    })
    .unwrap_or_else(|e| panic!("single on the unhandled case: {e}"));
    println!(
        "replica acceptance: single on the unhandled case: {}",
        shown(&report)
    );
    assert!(!report.green, "{}", shown(&report));
    let cases: Vec<_> = report.runs.iter().flat_map(|r| &r.cases).collect();
    assert!(
        cases
            .iter()
            .any(|c| c.name == PLANT_UNHANDLED && c.outcome == CaseOutcome::Passed),
        "{}",
        shown(&report)
    );
    let file_cases: Vec<_> = cases.iter().filter(|c| c.name != PLANT_UNHANDLED).collect();
    assert_eq!(file_cases.len(), 1, "{}", shown(&report));
    // Named as given or from `/`, as ADR-065 D1 reads Node's name.
    let name = file_cases[0].name.as_str();
    assert!(
        name == unhandled.as_str() || name.ends_with(&format!("/{}", unhandled.as_str())),
        "{}",
        shown(&report)
    );
    assert_eq!(
        file_cases[0].outcome,
        CaseOutcome::Failed,
        "{}",
        shown(&report)
    );
    let whole = timed("the unhandled file", || {
        pods.test(
            &pod,
            &run("r2"),
            &Selection::File {
                file: unhandled.clone(),
            },
        )
    })
    .unwrap_or_else(|e| panic!("the unhandled file: {e}"));
    println!("replica acceptance: the unhandled file: {}", shown(&whole));
    assert!(!whole.green, "{}", shown(&whole));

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
        matches!(&throws, Err(ReplicaError::NoReport { detail, .. }) if detail.contains("disagree")),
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
            "scratch/enoent.test.js" => &[("reads a fixture the base lacks", CaseOutcome::Failed)],
            "scratch/enoent-does-not-throw.test.js" => &[(
                "reads a fixture the base lacks inside doesNotThrow",
                CaseOutcome::Failed,
            )],
            "scratch/shell-does-not-throw.test.js" => &[(
                "cats a fixture the base lacks inside doesNotThrow",
                CaseOutcome::Failed,
            )],
            "scratch/child-does-not-throw.test.js" => &[(
                "cats a fixture the base lacks inside doesNotThrow, its errors inherited",
                CaseOutcome::Failed,
            )],
            other => &[(other, CaseOutcome::Failed)],
        };
        assert_eq!(cases, expected, "{path}: {}", shown(&report));
        // The shapes of #374, judged by the gate's own map on the pod's
        // report (ADR-065, D6): the code, or the child's words, in the raw
        // report reads "other".
        if let Some((_, want, words)) = NODE_ENOENT.iter().find(|(p, _, _)| *p == path) {
            let status = file_status(&report, &RelativePath::parse(path).expect("a path"));
            println!("replica acceptance: file {path}: the gate's map reads {status:?}");
            assert!(xml.contains(words), "{path}: {xml}");
            if path == NODE_CHILD_ALONE {
                use boneli_verifier_replica::outcome::{SYSTEM_ERROR_CODES, SYSTEM_ERROR_PHRASES};
                assert!(
                    !SYSTEM_ERROR_CODES
                        .iter()
                        .chain(SYSTEM_ERROR_PHRASES.iter())
                        .any(|w| xml.contains(w)),
                    "{path}: a code or a word beside Node's prefix: {xml}"
                );
            }
            assert_eq!(status, *want, "{path}: {}", shown(&report));
        }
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
            .result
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
            (Err(ReplicaError::NoReport { detail, .. }), "disagree") => {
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

/// jest 29.7.0 and jest-junit 17.0.0 on the fixture project under
/// `fixtures/replica-jest/` (#205, ADR-077): the reporter installed by a
/// step of the configuration's own through the egress, then the report
/// layout, single tests, the File shapes and the reporter's lookups in
/// offline `Verify` pods (`jest_fixture.rs`). `oci-acceptance` runs it
/// with the other pod tests.
#[test]
#[ignore = "network: pulls node:22 from Docker Hub and jest and jest-junit through boneli-egress; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn jest_fixture_end_to_end() {
    jest_fixture::end_to_end();
}

/// The jest fixture's second suite, whose tests need its running app
/// (#292, part 3; ADR-077, D4): the app started inside jest's one worker
/// by the suite's test environment, and how that worker ends, in one
/// offline `Verify` pod (`jest_fixture/app.rs`). `oci-acceptance` runs it
/// with the other pod tests.
#[test]
#[ignore = "network: pulls node:22 from Docker Hub and jest and jest-junit through boneli-egress; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn jest_app_worker() {
    jest_fixture::app::worker();
}

/// Twenty at its pinned commit through the shipped configuration
/// `replicas/twenty.toml` (#205, ADR-077): the server's jest unit suite
/// on the shared driver, with no `[data]`, and its output redacted
/// (ADR-077, D7): no failure text, no command output of a `Verify` pod
/// and only a count for a file marked `@license Enterprise`
/// (`twenty.rs`). Only the `replica-acceptance` workflow runs it: its
/// prepare pod takes 13 GiB, and `oci-acceptance` skips it by name.
#[test]
#[ignore = "network: GitHub, Docker Hub and registry.yarnpkg.com; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn twenty() {
    twenty::twenty();
}

/// What Twenty's integration suite needs in a real `Verify` pod (#292,
/// ADR-125, `twenty_integration.rs`): a measurement, run by hand with
/// `BONELI_TWENTY_MEASURE` naming the part. No scheduled workflow runs
/// it, and `oci-acceptance` skips it by name.
#[test]
#[ignore = "a measurement: needs BONELI_TWENTY_MEASURE; network: GitHub, Docker Hub, download.redis.io and registry.yarnpkg.com; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn twenty_integration_measure() {
    twenty_integration::measure();
}

// ------------------------------------------------- artifacts (ADR-070, D4)

/// The artifact of `artifact_placement`: 3 chunks of the placement
/// (98,301 + 98,301 + 3,398 bytes).
const ARTIFACT_BYTES: usize = 200_000;

/// Where the artifact goes in the Prepare pod.
const ARTIFACT_AT: &str = "/tmp/boneli-artifacts/blob.bin";

/// The host the fake origin answers for; no request leaves the test.
const ARTIFACT_HOST: &str = "assets.example";

/// An origin in the test: every dial gets a connection whose peer reads
/// one request head and answers `200` with the body. It records each
/// request head.
struct FakeOrigin {
    body: Arc<Vec<u8>>,
    heads: Arc<Mutex<Vec<String>>>,
}

impl Dial for FakeOrigin {
    fn dial(&self, host: &str, port: u16, _deadline: Instant) -> io::Result<Box<dyn Stream>> {
        assert_eq!(
            (host, port),
            (ARTIFACT_HOST, 443),
            "the fetch dialed elsewhere"
        );
        let (client, mut server) = UnixStream::pair()?;
        let body = Arc::clone(&self.body);
        let heads = Arc::clone(&self.heads);
        std::thread::spawn(move || {
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                match server.read(&mut byte) {
                    Ok(1) if head.len() < 1 << 16 => head.push(byte[0]),
                    _ => return,
                }
            }
            heads
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(String::from_utf8_lossy(&head).into_owned());
            let mut out =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
            out.extend_from_slice(&body);
            let _ = server.write_all(&out);
        });
        Ok(Box::new(client))
    }
}

/// The Linux sandbox with every placement exec timed and printed.
struct PlacementTimer {
    pod: Arc<LinuxSandbox>,
    /// The wall time of each placement exec, in microseconds.
    micros: Mutex<Vec<(String, u128)>>,
}

impl Sandbox for PlacementTimer {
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
        let micros = started.elapsed().as_micros();
        let what = match command.args.get(2).map(String::as_str) {
            Some("boneli-artifact") if command.args.len() == 4 => String::from("start"),
            Some("boneli-artifact") => String::from("append"),
            _ => format!("{} {}", command.program, command.args.join(" ")),
        };
        println!(
            "replica acceptance: exec {}: {:.1} ms, {:?} (limits {} ms, {} B)",
            what.chars().take(120).collect::<String>(),
            micros as f64 / 1_000.0,
            result.as_ref().map(|o| &o.status),
            limits.wall_ms,
            limits.output_bytes
        );
        if let Ok(out) = &result
            && out.status != ExitStatus::Code(0)
        {
            println!(
                "replica acceptance: --- stderr\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        self.micros
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((what, micros));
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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A configuration of `node:22` alone, offline, in the smallest Prepare
/// pod the format allows with artifacts (`processes = 5`: the anchor, the
/// exec's first stage until it is reaped and the append's `sh`, `printf`
/// subshell and `base64`; ADR-070, D5), with one artifact pinned to
/// `sha256`.
fn artifact_config(sha256: &str) -> String {
    format!(
        r#"format = 1
name = "artifact-placement"

[[container]]
name = "app"
image = "library/node"
digest = "{NODE}"

[limits.prepare]
memory_bytes = 536870912
processes = 5
cpu_millis = 1000
workspace_bytes = 67108864
workspace_inodes = 1000
tmp_bytes = 67108864
shm_bytes = 67108864

[limits.run]
memory_bytes = 536870912
processes = 16
cpu_millis = 1000
workspace_bytes = 67108864
workspace_inodes = 1000
tmp_bytes = 67108864
shm_bytes = 67108864

[prepare]
egress = []
egress_port = 61000

[[prepare.artifact]]
name = "blob"
destination = "{ARTIFACT_AT}"
amd64 = {{ url = "https://{ARTIFACT_HOST}/releases/blob-amd64.bin", sha256 = "{sha256}", bytes = {ARTIFACT_BYTES} }}
arm64 = {{ url = "https://{ARTIFACT_HOST}/releases/blob-arm64.bin", sha256 = "{sha256}", bytes = {ARTIFACT_BYTES} }}

# The placed file has the pinned hash in the pod (sha256sum's own check).
[[prepare.step]]
container = "app"
run = ["/bin/sh", "-c", "echo \"$1  $2\" | /usr/bin/sha256sum -c -", "check", "{sha256}", "{ARTIFACT_AT}"]
wall_ms = 60000
output_bytes = 65536
environment = {{}}

# The configuration's own step takes it into the sealed tree.
[[prepare.step]]
container = "app"
run = ["/bin/sh", "-c", "/bin/mkdir -p /workspace/deps && /bin/cp -- \"$1\" /workspace/deps/blob.bin", "copy", "{ARTIFACT_AT}"]
wall_ms = 60000
output_bytes = 65536
environment = {{}}

[prepare.seal]
paths = ["deps"]

[tests]
junit = "/tmp/junit.xml"
report_bytes = 1048576
failure_exit = 1
runner_paths = []

[[tests.suite]]
name = "node"
suffixes = [".test.js"]
baseline = ["/usr/local/bin/node", "--test", "--test-reporter=junit", "--test-reporter-destination={{junit}}", "test/*.test.js"]
single = ["/usr/local/bin/node", "--test", "--test-reporter=junit", "--test-reporter-destination={{junit}}", "--test-name-pattern", "{{test_name_pattern}}", "{{test_file}}"]
wall_ms = 300000
output_bytes = 1048576
min_passed = 1
environment = {{}}
"#
    )
}

/// An operator artifact reaches the real Prepare pod before its steps,
/// through the image's own `sh`, `mkdir` and `base64`, in the smallest
/// pod the format allows, and what a step makes of it is sealed
/// (ADR-070, D4).
#[test]
#[ignore = "network: pulls node:22 from Docker Hub; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY"]
fn artifact_placement() {
    let total = Instant::now();
    let scratch = Scratch::new("artifact");
    let shim = shim_copy(&scratch);
    let store = image_store(&scratch);
    pull_images(&store, [("library/node", NODE)]);
    let linux = linux_sandbox(&scratch, &store, shim);
    let timer = Arc::new(PlacementTimer {
        pod: Arc::clone(&linux),
        micros: Mutex::new(Vec::new()),
    });
    let body: Vec<u8> = (0..ARTIFACT_BYTES as u32)
        .map(|k| (k.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    let sha256 = hex(&Sha256::digest(&body));
    let heads = Arc::new(Mutex::new(Vec::new()));
    let mut parts = parts(Arc::clone(&timer), &linux, &store);
    parts.artifacts = Some(ArtifactFetch {
        dial: Box::new(FakeOrigin {
            body: Arc::new(body.clone()),
            heads: Arc::clone(&heads),
        }),
        timeouts: ArtifactTimeouts::default(),
    });
    let pods = ReplicaPods::new(parts).expect("the parts");
    let mut held = Held {
        pods: &pods,
        out: None,
        open: Vec::new(),
        prepared: Vec::new(),
    };
    let config = operator(&artifact_config(&sha256));
    let workspace = super::workspace_of(vec![("README", b"artifact placement\n".to_vec())]);

    let prepared = timed("prepare (fetch, placement, steps, seal)", || {
        pods.prepare(&config, &workspace, None).result
    })
    .unwrap_or_else(|e| panic!("prepare: {e}"));
    held.prepared.push(prepared.clone());
    let heads = heads.lock().unwrap_or_else(PoisonError::into_inner).clone();
    assert_eq!(heads.len(), 1, "{heads:?}");
    let arch = if platform() == "linux/amd64" {
        "amd64"
    } else {
        "arm64"
    };
    assert!(
        heads[0].starts_with(&format!("GET /releases/blob-{arch}.bin HTTP/1.1\r\n")),
        "{heads:?}"
    );
    let micros = timer
        .micros
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let placement: Vec<&(String, u128)> = micros
        .iter()
        .take_while(|(what, _)| !what.starts_with("/bin/sh -c echo"))
        .collect();
    let kinds: Vec<&str> = placement.iter().map(|(w, _)| w.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "start",
            "append",
            "append",
            "append",
            &format!("/bin/cat -- {ARTIFACT_AT}")
        ],
        "the placement ran first, in 3 chunks, then the read-back"
    );
    let sum: u128 = placement.iter().map(|(_, m)| m).sum();
    println!(
        "replica acceptance: placement of {ARTIFACT_BYTES} B in 3 chunks with the read-back: \
         {:.1} ms; appends {:?} µs",
        sum as f64 / 1_000.0,
        placement
            .iter()
            .filter(|(w, _)| w == "append")
            .map(|(_, m)| m)
            .collect::<Vec<_>>()
    );

    // The sealed copy in an offline Verify pod.
    let pod = timed("open (the sealed copy)", || {
        pods.open(&prepared, Phase::Verify, &workspace, vec![])
    })
    .unwrap_or_else(|e| panic!("open: {e}"));
    held.open.push(pod.clone());
    let id = pods.sandbox(&pod).expect("the pod's sandbox");
    let out = pods
        .sandbox_port()
        .exec(
            &id,
            &Command {
                container: super::name("app"),
                program: String::from("/usr/bin/sha256sum"),
                args: vec![String::from("/workspace/deps/blob.bin")],
                environment: vec![],
            },
            &Limits {
                wall_ms: 60_000,
                output_bytes: 1 << 16,
            },
        )
        .expect("sha256sum");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status, ExitStatus::Code(0), "{stdout}");
    assert!(stdout.starts_with(&sha256), "{stdout}");
    drop(held);
    println!(
        "replica acceptance: artifact_placement in {:.1} s",
        total.elapsed().as_secs_f64()
    );
}

/// The code-check probe's pods on three shapes of a check (#281,
/// ADR-080): their raw runs in pods L and T.
#[test]
#[ignore = "network: pulls node:22 from Docker Hub; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY"]
fn check_probe_shapes() {
    check_probe::check_probe_shapes();
}
