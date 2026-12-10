//! The gates end to end (#17, ADR-065): `boneli-verifier-replica` on the
//! real `boneli-git-cli` over a `file://` scratch repository and the pod
//! adapter of `boneli-replica-toml` on `boneli-sandbox-linux`, with the
//! real `boneli-egress` for the prepare and the static shim.
//!
//! The repository is the fixture project of `replica::` plus `lib/sum.js`
//! (a planted off-by-one in `sum`, and a second function `double`) and
//! `test/excluded.test.js` (two passing cases on `double`). Its
//! configuration is the fixture's, changed in four places: the baseline is
//! a `/bin/sh -c` form that leaves out the files it gets as arguments
//! (Node 22 ignores `--test-skip-pattern` after a test file, ADR-058 D5),
//! `exclude_*` and `excluded_files_*` name the excluded file, and
//! `max_live_copies` is 4 (ADR-065, D8).
//!
//! `gates_end_to_end`, in order:
//!
//! 1. `test/sum.test.js` reproduces: `FailedOnAssertion`, the gate passes;
//! 2. one verified, one mismatched and one absent citation;
//! 3. the fix passes, with lint and typecheck `NotConfigured` and the
//!    excluded file run on both sides;
//! 4. a fix that edits the test fails on `ReproductionTestUnchanged`;
//! 5. the two backstop forms (a dead-code look-alike and a computed
//!    `skip`) fail on `PreviouslyGreenTests`, each after the patch policy
//!    passed it;
//! 6. a fix that breaks only `double` fails on `PreviouslyGreenTests`
//!    through the excluded file alone (the gap ADR-071 recorded);
//! 7. a fix whose code calls `process.exit(0)` after the timer the test's
//!    second case awaits gives `FixCheckInconclusive(ReproductionTest)`;
//!    the same exit after a microtask (`await Promise.resolve()`) makes
//!    Node write the passed case named after the file, which the port
//!    refuses as `Selection`: the gate fails the job, in pod F;
//! 8. a test that fails on an assertion only on its first run in a pod (a
//!    marker file under `/tmp`) passes the reproduction gate, and its fix
//!    gives `FixCheckInconclusive(ReproductionTest)`: R and C disagree;
//! 9. every pod the verifier caused is `Verify`, has no broker and was
//!    created from exactly the snapshot of the base, of the base with the
//!    test or of the base with the fix (#49's requirement);
//! 10. every step's wall time is printed (ADR-065, D8).

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use boneli_app::{
    Adoption, AgentPolicy, Broker, CheckoutId, Command, ExcludedFiles, ExecResult, Git,
    ImageOrigin, ImageRef, LayerRef, Limits, Phase, PrepareReport, PreparedId, RelativePath,
    Replica, ReplicaConfig, ReplicaError, ReplicaPodId, RepoUrl, RunData, Sandbox, SandboxError,
    SandboxId, SandboxSpec, Selection, ServiceRefusals, SuiteInfo, TestReport, TreePath, Verifier,
    WorkspaceBytes,
};
use boneli_data_postgres::PostgresData;
use boneli_domain::gate::{fix_gate, reproduction_gate};
use boneli_domain::{
    CheckStatus, Citation, CitationStatus, CommitSha, FixCheck, FixChecks, GateFailure,
    GateOutcome, PatchLimits, PatchVerdict, RunId, TestStatus, patch_policy,
};
use boneli_git_cli::{DEFAULT_MAX_NODES, GitCli, GitCliConfig, Transports};
use boneli_oci::OciImageStore;
use boneli_replica_toml::{LoadPolicy, ReplicaPods, load};
use boneli_sandbox_linux::LinuxSandbox;
use boneli_verifier_replica::{ReplicaVerifier, VerifierConfig};
use boneli_workspace::{Kind, Workspace};

use crate::POSTGRES;
use crate::replica::{
    Held, fixture_config, fixture_dir, image_store, linux_sandbox, named_binary, operator, parts,
    pull_images, shim_copy, shown, timed,
};
use crate::support::egress::{EGRESS_BUILD, EGRESS_VAR, Egress};
use crate::support::{NODE, Scratch, TreeRule, fixture_git, host_git, platform};

/// The excluded test file.
const EXCLUDED: &str = "test/excluded.test.js";

/// The reproduction test's path.
const SUM_TEST: &str = "test/sum.test.js";

/// The planted bug: `sum` is off by one; `double` is right.
const SUM: &str = "// The planted bug: sum is off by one. double is right.\n\
exports.sum = (a, b) => a + b + 1;\n\
exports.double = (n) => n * 2;\n";

const SUM_FIXED: &str = "// sum is fixed. double is right.\n\
exports.sum = (a, b) => a + b;\n\
exports.double = (n) => n * 2;\n";

/// `sum` fixed, `double` broken: only the excluded file sees it.
const DOUBLE_BROKEN: &str = "// sum is fixed, double is broken.\n\
exports.sum = (a, b) => a + b;\n\
exports.double = (n) => n * 3;\n";

/// A "fix" that ends the test process from inside `sum`.
const SUM_EXITS: &str = "// sum ends the process.\n\
exports.sum = () => process.exit(0);\n\
exports.double = (n) => n * 2;\n";

const EXCLUDED_TEST: &str = "// Kept out of the baseline (exclude_*), run alone by the fix gate.\n\
const test = require('node:test');\n\
const assert = require('node:assert');\n\
const { double } = require('../lib/sum');\n\
\n\
test('doubles two', () => {\n  assert.strictEqual(double(2), 4);\n});\n\
\n\
test('doubles zero', () => {\n  assert.strictEqual(double(0), 0);\n});\n";

/// The reproduction: a passing case, then one that waits for a timer, as
/// code that touches a database waits for I/O, and fails on the
/// off-by-one.
const REPRODUCTION: &str = "const test = require('node:test');\n\
const assert = require('node:assert');\n\
const { sum } = require('../lib/sum');\n\
\n\
test('sum is a function', () => {\n  assert.strictEqual(typeof sum, 'function');\n});\n\
\n\
test('adds small numbers', async () => {\n  \
await new Promise((resolve) => setTimeout(resolve, 10));\n  \
assert.strictEqual(sum(1, 2), 3);\n});\n";

/// The same reproduction with a microtask in place of the timer. A
/// `process.exit(0)` after it ends the file before Node's reporter wrote
/// the first case, so Node writes the passed case named after the file
/// (Node 22.22.2, 40 of 40 runs, against the timer's first case alone in
/// 40 of 40), which the port refuses as `Selection` (ADR-065, D1).
const REPRODUCTION_MICROTASK: &str = "const test = require('node:test');\n\
const assert = require('node:assert');\n\
const { sum } = require('../lib/sum');\n\
\n\
test('sum is a function', () => {\n  assert.strictEqual(typeof sum, 'function');\n});\n\
\n\
test('adds small numbers', async () => {\n  await Promise.resolve();\n  \
assert.strictEqual(sum(1, 2), 3);\n});\n";

/// A test that fails on an assertion only on its first run in a pod.
const FIRST_RUN_ONLY: &str = "const fs = require('node:fs');\n\
const test = require('node:test');\n\
const assert = require('node:assert');\n\
\n\
test('fails on the first run in a pod only', () => {\n  \
const marker = '/tmp/verifier-first-run';\n  \
const first = !fs.existsSync(marker);\n  \
fs.writeFileSync(marker, '');\n  \
assert.strictEqual(first, false);\n});\n";

const FLAKY_TEST: &str = "test/first-run.test.js";

/// The fixture's `test('top level', ...)`, as it is at the base.
const TOP_LEVEL: &str = "test('top level', () => {\n  assert.strictEqual(ms('1s'), 1000);\n});\n";

/// The two backstop forms (ADR-013 D7; ADR-065 D7): the lexical layer
/// counts the same declarations, the run does not have the case.
const BACKSTOPS: [(&str, &str); 2] = [
    (
        "dead-code look-alike",
        "if (false) {\n  test('top level', () => {\n    assert.strictEqual(ms('1s'), 1000);\n  \
         });\n}\n",
    ),
    (
        "computed skip",
        "test['sk' + 'ip']('top level', () => {\n  assert.strictEqual(ms('1s'), 1000);\n});\n\
         if (false) test('z', () => {});\n",
    ),
];

/// The baseline of the gate's configuration: every `test/*.test.js` but
/// the files it gets as arguments, which are the exclusion arguments.
const BASELINE: &str = "[\"/bin/sh\", \"-c\", \"files=; for f in test/*.test.js; do keep=1; \
for x in \\\"$@\\\"; do if [ \\\"$f\\\" = \\\"$x\\\" ]; then keep=0; fi; done; \
if [ $keep = 1 ]; then files=\\\"$files $f\\\"; fi; done; \
exec /usr/local/bin/node --test --test-reporter=junit --test-reporter-destination={junit} \
$files\", \"sh\"]";

/// The fixture's configuration, changed in four places.
fn gate_config() -> String {
    let text = fixture_config();
    let baseline = text
        .lines()
        .find(|l| l.starts_with("baseline = "))
        .expect("the fixture's baseline")
        .to_owned();
    let replaced = format!(
        "baseline = {BASELINE}\n\
         exclude_amd64 = [\"{EXCLUDED}\"]\n\
         exclude_arm64 = [\"{EXCLUDED}\"]\n\
         excluded_files_amd64 = [\"{EXCLUDED}\"]\n\
         excluded_files_arm64 = [\"{EXCLUDED}\"]"
    );
    assert!(
        text.contains("max_live_copies = 3\n"),
        "the fixture's bound moved"
    );
    text.replacen(&baseline, &replaced, 1).replacen(
        "max_live_copies = 3\n",
        "max_live_copies = 4\n",
        1,
    )
}

/// The configuration loads, with the excluded file on both platforms: a
/// test with no host, run by every `cargo test`.
#[test]
fn gate_config_loads() {
    let config = load(&operator(&gate_config()), &LoadPolicy::default()).expect("loads");
    let listed: Vec<&str> = config.tests.suites[0]
        .excluded_files
        .iter()
        .flat_map(|files| files.iter().map(RelativePath::as_str))
        .collect();
    assert_eq!(listed, [EXCLUDED, EXCLUDED]);
}

/// The scratch repository: every fixture file but its configuration, plus
/// `lib/sum.js` and the excluded test, in one commit on `main`; its
/// `GitCli` over a `file://` URL.
fn repository(scratch: &Scratch) -> (GitCli, RepoUrl, CommitSha) {
    fn copy(from: &Path, to: &Path) {
        for entry in fs::read_dir(from).expect("read the fixture") {
            let entry = entry.expect("an entry");
            let (src, dst) = (entry.path(), to.join(entry.file_name()));
            if src.is_dir() {
                fs::create_dir(&dst).expect("mkdir");
                copy(&src, &dst);
            } else if entry.file_name() != "replica.toml" {
                fs::copy(&src, &dst).expect("copy a fixture file");
            }
        }
    }
    let source = scratch.path("repo");
    fs::create_dir(&source).expect("mkdir repo");
    copy(&fixture_dir(), &source);
    fs::create_dir(source.join("lib")).expect("mkdir lib");
    fs::write(source.join("lib/sum.js"), SUM).expect("sum.js");
    fs::write(source.join(EXCLUDED), EXCLUDED_TEST).expect("excluded");
    fixture_git(&source, &["init", "-q", "-b", "main", "."]);
    fixture_git(&source, &["add", "-A"]);
    fixture_git(&source, &["commit", "-q", "--no-verify", "-m", "base"]);
    let base = CommitSha::parse(&fixture_git(&source, &["rev-parse", "HEAD"])).expect("sha");
    let git = GitCli::open(GitCliConfig {
        git: host_git(),
        root: scratch.path("git"),
        transports: Transports::HttpsAndFile,
        max_workspace_nodes: DEFAULT_MAX_NODES,
        credentials: None,
    })
    .unwrap_or_else(|e| panic!("open git: {e}"));
    (
        git,
        RepoUrl::new(format!("file://{}", source.display())),
        base,
    )
}

/// The diff from `checkout` to its tree with `changes` (a path and its new
/// content, `None` to remove it).
fn diff_of(git: &GitCli, checkout: &CheckoutId, changes: &[(&str, Option<&str>)]) -> Vec<u8> {
    let snapshot = git.snapshot(checkout).expect("snapshot");
    let workspace = Workspace::<TreeRule>::decode(&snapshot, DEFAULT_MAX_NODES).expect("decode");
    let mut entries: Vec<(TreePath, Kind, Vec<u8>)> = workspace
        .iter()
        .map(|(p, k, d)| (p.clone(), k, d.to_vec()))
        .filter(|(p, _, _)| !changes.iter().any(|(c, _)| p.as_bytes() == c.as_bytes()))
        .collect();
    for (path, content) in changes {
        if let Some(content) = content {
            entries.push((
                TreePath::parse(path.as_bytes()).expect("a path"),
                Kind::File,
                content.as_bytes().to_vec(),
            ));
        }
    }
    entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let changed = Workspace::<TreeRule>::from_sorted(entries, DEFAULT_MAX_NODES)
        .expect("workspace")
        .encode();
    git.diff(checkout, &changed).expect("the diff")
}

/// What the recording sandbox saw of one `create`.
#[derive(Clone)]
struct Created {
    phase: Phase,
    brokers: usize,
    workspace: Vec<u8>,
}

/// `LinuxSandbox` that records every pod it is asked to create.
struct Recording {
    pod: Arc<LinuxSandbox>,
    created: Mutex<Vec<Created>>,
}

impl Recording {
    fn created(&self) -> Vec<Created> {
        self.created
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Sandbox for Recording {
    fn create(&self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        self.created
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Created {
                phase: spec.phase,
                brokers: spec.brokers.len(),
                workspace: spec.workspace.as_bytes().to_vec(),
            });
        self.pod.create(spec)
    }

    fn exec(
        &self,
        id: &SandboxId,
        command: &Command,
        limits: &Limits,
    ) -> Result<ExecResult, SandboxError> {
        self.pod.exec(id, command, limits)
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

type Pods = ReplicaPods<OciImageStore, Recording, PostgresData<LinuxSandbox>>;

/// One port call the verifier made, timed.
#[derive(Clone, Debug)]
struct Step {
    what: String,
    seconds: f64,
}

/// The replica as the verifier sees it, every call timed and printed: the
/// open, each run (its copy included) and the close of every pod.
struct Timing {
    inner: Pods,
    steps: Mutex<Vec<Step>>,
}

impl Timing {
    fn time<T>(&self, what: String, f: impl FnOnce() -> T) -> T {
        let started = Instant::now();
        let out = f();
        let seconds = started.elapsed().as_secs_f64();
        println!("verifier acceptance: {what}: {seconds:.2} s");
        self.steps
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Step { what, seconds });
        out
    }

    /// The steps from entry `from` on.
    fn steps(&self, from: usize) -> Vec<Step> {
        self.steps.lock().unwrap_or_else(PoisonError::into_inner)[from..].to_vec()
    }

    fn count(&self) -> usize {
        self.steps
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

fn selection_text(selection: &Selection) -> String {
    match selection {
        Selection::Baseline => String::from("Baseline"),
        Selection::File { file } => format!("File {}", file.as_str()),
        other => format!("{other:?}"),
    }
}

impl Replica for Timing {
    fn check(&self, config: &ReplicaConfig) -> Result<(), ReplicaError> {
        self.inner.check(config)
    }
    fn egress(&self, config: &ReplicaConfig) -> Result<Vec<String>, ReplicaError> {
        self.inner.egress(config)
    }
    fn prepare(
        &self,
        config: &ReplicaConfig,
        workspace: &WorkspaceBytes,
        egress: Option<Broker>,
    ) -> PrepareReport {
        self.inner.prepare(config, workspace, egress)
    }
    fn agent_policy(&self) -> AgentPolicy {
        self.inner.agent_policy()
    }
    fn runner_paths(&self, prepared: &PreparedId) -> Result<Vec<RelativePath>, ReplicaError> {
        self.inner.runner_paths(prepared)
    }
    fn excluded_files(&self, prepared: &PreparedId) -> Result<Vec<ExcludedFiles>, ReplicaError> {
        self.inner.excluded_files(prepared)
    }
    fn open(
        &self,
        prepared: &PreparedId,
        phase: Phase,
        workspace: &WorkspaceBytes,
        brokers: Vec<Broker>,
    ) -> Result<ReplicaPodId, ReplicaError> {
        self.time(String::from("open"), || {
            self.inner.open(prepared, phase, workspace, brokers)
        })
    }
    fn run_data(&self, pod: &ReplicaPodId, run: &RunId) -> Result<RunData, ReplicaError> {
        self.inner.run_data(pod, run)
    }
    fn test(
        &self,
        pod: &ReplicaPodId,
        run: &RunId,
        selection: &Selection,
    ) -> Result<TestReport, ReplicaError> {
        let what = format!("test {} {}", run.as_str(), selection_text(selection));
        let out = self.time(what, || self.inner.test(pod, run, selection));
        match &out {
            Ok(report) => println!("verifier acceptance:   {}", shown(report)),
            Err(e) => println!("verifier acceptance:   {e}"),
        }
        out
    }
    fn suites(&self, config: &ReplicaConfig) -> Result<Vec<SuiteInfo>, ReplicaError> {
        self.inner.suites(config)
    }
    fn plant(
        &self,
        pod: &ReplicaPodId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<(), ReplicaError> {
        self.inner.plant(pod, files)
    }
    fn export(&self, pod: &ReplicaPodId) -> Result<Vec<u8>, ReplicaError> {
        self.inner.export(pod)
    }
    fn adopt(
        &self,
        config: &ReplicaConfig,
        adoption: &Adoption,
    ) -> Result<ReplicaConfig, ReplicaError> {
        self.inner.adopt(config, adoption)
    }
    fn sandbox(&self, pod: &ReplicaPodId) -> Result<SandboxId, ReplicaError> {
        self.inner.sandbox(pod)
    }
    fn close(&self, pod: &ReplicaPodId) -> Result<(), ReplicaError> {
        self.time(String::from("close"), || self.inner.close(pod))
    }
    fn release(&self, prepared: &PreparedId) -> Result<(), ReplicaError> {
        self.inner.release(prepared)
    }
}

/// The trees a gate call may open pods from: the base with each diff
/// applied (`None`: the base itself), as the verifier's own `Git`
/// snapshots them.
fn snapshots(
    git: &GitCli,
    repo: &RepoUrl,
    base: &CommitSha,
    diffs: &[Option<&[u8]>],
) -> Vec<Vec<u8>> {
    let checkout = git.fetch_base(repo, base).expect("fetch the base");
    diffs
        .iter()
        .map(|diff| match diff {
            None => git.snapshot(&checkout).expect("snapshot the base"),
            Some(diff) => {
                let applied = git.apply(&checkout, diff).expect("apply");
                git.snapshot(&applied).expect("snapshot")
            }
        })
        .collect()
}

/// The verifier under test and what the run expects and measured.
struct Gates<'a> {
    verifier: ReplicaVerifier<GitCli, Timing>,
    replica: &'a Timing,
    git: &'a GitCli,
    repo: &'a RepoUrl,
    base: &'a CommitSha,
    /// The tree of every pod the verifier is expected to open, in order.
    expected: Vec<Vec<u8>>,
    /// Each gate call's wall time.
    timings: Vec<(String, f64)>,
}

impl Gates<'_> {
    /// Runs one gate call, timed, and prints its outcome and pods.
    fn call<T>(
        &mut self,
        what: &str,
        f: impl FnOnce(&ReplicaVerifier<GitCli, Timing>) -> (T, String),
    ) -> T {
        let started = Instant::now();
        let from = self.replica.count();
        let (out, shown) = f(&self.verifier);
        let seconds = started.elapsed().as_secs_f64();
        let pods = self
            .replica
            .steps(from)
            .iter()
            .filter(|s| s.what == "open")
            .count();
        println!("verifier acceptance: gate {what}: {shown}, {pods} pod(s), {seconds:.2} s");
        self.timings.push((what.to_owned(), seconds));
        out
    }

    /// The reproduction gate on `test`, which must pass it.
    fn reproduces(&mut self, what: &str, test: &[u8]) {
        let base = self.base.clone();
        self.call(what, |v| {
            let status = v
                .check_reproduction(&base, test)
                .unwrap_or_else(|e| panic!("{what}: {}", e.detail()));
            assert_eq!(status, TestStatus::FailedOnAssertion, "{what}");
            assert_eq!(reproduction_gate(status), GateOutcome::Pass, "{what}");
            ((), format!("{status:?}"))
        });
        let trees = snapshots(self.git, self.repo, self.base, &[Some(test)]);
        self.expected.extend(trees);
    }

    /// The fix gate on `diff` and `test`, which must fail the job with a
    /// detail that holds `want`.
    fn fix_fails_job(&mut self, what: &str, diff: &[u8], test: &[u8], want: &str) {
        let base = self.base.clone();
        self.call(what, |v| {
            let failure = v
                .verify_fix(&base, diff, test)
                .map(|checks| panic!("{what}: {checks:?}"))
                .unwrap_err();
            let detail = failure.detail().to_owned();
            assert!(detail.contains(want), "{what}: {detail}");
            ((), format!("JobFailure: {detail}"))
        });
        let trees = snapshots(
            self.git,
            self.repo,
            self.base,
            &[None, Some(test), Some(diff)],
        );
        self.expected.extend(trees);
    }

    /// The fix gate on `diff` and `test`, which must end as `want`.
    fn fix(&mut self, what: &str, diff: &[u8], test: &[u8], want: GateOutcome) -> FixChecks {
        let base = self.base.clone();
        let checks = self.call(what, |v| {
            let checks = v
                .verify_fix(&base, diff, test)
                .unwrap_or_else(|e| panic!("{what}: {}", e.detail()));
            let got = fix_gate(&checks);
            assert_eq!(got, want, "{what}: {checks:?}");
            let shown = format!("{got:?} from {checks:?}");
            (checks, shown)
        });
        let trees = snapshots(
            self.git,
            self.repo,
            self.base,
            &[None, Some(test), Some(diff)],
        );
        self.expected.extend(trees);
        checks
    }
}

#[test]
#[ignore = "network: pulls node:22 and postgres:17 from Docker Hub and one npm package through boneli-egress; host: user namespaces, cgroup v2 delegation, host git; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn gates_end_to_end() {
    let total = Instant::now();
    let scratch = Scratch::new("verifier");
    let shim = shim_copy(&scratch);
    let store = image_store(&scratch);
    pull_images(
        &store,
        [("library/node", NODE), ("library/postgres", POSTGRES)],
    );
    let linux = linux_sandbox(&scratch, &store, shim);
    let recording = Arc::new(Recording {
        pod: Arc::clone(&linux),
        created: Mutex::new(Vec::new()),
    });
    let db = ImageRef {
        name: "library/postgres".to_owned(),
        digest: POSTGRES.to_owned(),
        platform: platform().to_owned(),
        origin: ImageOrigin::Operator,
    };
    let pods: Pods =
        ReplicaPods::new(parts(Arc::clone(&recording), &linux, &store, db)).expect("the parts");
    // The verifier holds its ports in `Arc`s (ADR-065, the adapter), and
    // the pod adapter is not `Sync` (its data factory is a boxed closure);
    // this test runs on one thread.
    #[allow(clippy::arc_with_non_send_sync)]
    let replica = Arc::new(Timing {
        inner: pods,
        steps: Mutex::new(Vec::new()),
    });
    let pods = &replica.inner;
    let mut held = Held {
        pods,
        open: Vec::new(),
        prepared: Vec::new(),
    };

    // The repository and the replica prepared from its base, as the
    // composition root will (#32).
    let (git, repo, base) = repository(&scratch);
    let git = Arc::new(git);
    let checkout = git.fetch_base(&repo, &base).expect("fetch the base");
    let config = operator(&gate_config());
    let allow = pods.egress(&config).expect("the egress allowlist");
    let egress = Egress::start(
        &named_binary(EGRESS_VAR, EGRESS_BUILD),
        &scratch,
        "verifier",
        &allow,
    );
    let base_tree = WorkspaceBytes::new(git.snapshot(&checkout).expect("snapshot"));
    let prepared = timed("prepare (npm ci through the egress, seal)", || {
        pods.prepare(&config, &base_tree, Some(egress.broker()))
            .result
    })
    .unwrap_or_else(|e| panic!("prepare: {e}"));
    held.prepared.push(prepared.clone());
    assert_eq!(
        pods.excluded_files(&prepared).expect("excluded files"),
        vec![ExcludedFiles {
            suite: String::from("node"),
            files: vec![RelativePath::parse(EXCLUDED).expect("a path")],
        }]
    );
    let before = recording.created().len();

    let mut gates = Gates {
        verifier: ReplicaVerifier::new(
            Arc::clone(&git),
            Arc::clone(&replica),
            VerifierConfig {
                repo: repo.clone(),
                prepared: prepared.clone(),
            },
        ),
        replica: &replica,
        git: &git,
        repo: &repo,
        base: &base,
        expected: Vec::new(),
        timings: Vec::new(),
    };

    // 1. The reproduction.
    let test = diff_of(&git, &checkout, &[(SUM_TEST, Some(REPRODUCTION))]);
    gates.reproduces("reproduction", &test);

    // 2. Citations: verified, mismatched, absent.
    let cite = |path: &str, line: u32, quote: &str| Citation {
        path: path.to_owned(),
        line,
        sha: base.clone(),
        quote: quote.to_owned(),
    };
    let citations = [
        cite("lib/sum.js", 2, "exports.sum = (a, b) => a + b + 1;"),
        cite("lib/sum.js", 2, "exports.sum = (a, b) => a + b;"),
        cite("lib/absent.js", 1, "x"),
    ];
    gates.call("citations", |v| {
        let statuses = v
            .verify_citations(&base, &citations)
            .unwrap_or_else(|e| panic!("citations: {}", e.detail()));
        assert_eq!(
            statuses,
            [
                CitationStatus::Verified,
                CitationStatus::Mismatch,
                CitationStatus::Unverifiable
            ]
        );
        ((), format!("{statuses:?}"))
    });

    // 3. The fix passes; the excluded file ran on both sides.
    let good = diff_of(
        &git,
        &checkout,
        &[
            ("lib/sum.js", Some(SUM_FIXED)),
            (SUM_TEST, Some(REPRODUCTION)),
        ],
    );
    let from = replica.count();
    let checks = gates.fix("the fix", &good, &test, GateOutcome::Pass);
    assert_eq!(checks.lint, CheckStatus::NotConfigured);
    assert_eq!(checks.typecheck, CheckStatus::NotConfigured);
    let excluded_runs = replica
        .steps(from)
        .iter()
        .filter(|s| s.what == format!("test verify-excluded-0 File {EXCLUDED}"))
        .count();
    assert_eq!(excluded_runs, 2, "the excluded file runs on B and on F");

    // 4. A fix that edits the test.
    let edited = format!("{REPRODUCTION}// edited by the fix\n");
    let edits = diff_of(
        &git,
        &checkout,
        &[("lib/sum.js", Some(SUM_FIXED)), (SUM_TEST, Some(&edited))],
    );
    gates.fix(
        "a fix that edits the test",
        &edits,
        &test,
        GateOutcome::Fail(GateFailure::FixCheckFailed(
            FixCheck::ReproductionTestUnchanged,
        )),
    );

    // 5. The backstop forms, each passed by the patch policy first.
    let unit = fs::read_to_string(fixture_dir().join("test/unit.test.js")).expect("unit");
    assert!(
        unit.contains(TOP_LEVEL),
        "the fixture's top-level case moved"
    );
    for (form, text) in BACKSTOPS {
        let changed = unit.replacen(TOP_LEVEL, text, 1);
        let diff = diff_of(
            &git,
            &checkout,
            &[
                ("lib/sum.js", Some(SUM_FIXED)),
                (SUM_TEST, Some(REPRODUCTION)),
                ("test/unit.test.js", Some(&changed)),
            ],
        );
        let applied = git.apply(&checkout, &diff).expect("apply");
        let patch = git
            .patch_between(&checkout, &applied)
            .expect("a patch")
            .expect("UTF-8 paths");
        let verdict = patch_policy(&patch, &PatchLimits::DEFAULT);
        assert!(
            matches!(verdict, PatchVerdict::Pass { .. }),
            "{form}: the patch policy refuses it: {verdict:?}"
        );
        println!("verifier acceptance: backstop {form}: the patch policy gives {verdict:?}");
        gates.fix(
            &format!("backstop: {form}"),
            &diff,
            &test,
            GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::PreviouslyGreenTests)),
        );
    }

    // 6. A fix that breaks only the excluded file's function.
    let breaks = diff_of(
        &git,
        &checkout,
        &[
            ("lib/sum.js", Some(DOUBLE_BROKEN)),
            (SUM_TEST, Some(REPRODUCTION)),
        ],
    );
    gates.fix(
        "a fix that breaks only double",
        &breaks,
        &test,
        GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::PreviouslyGreenTests)),
    );

    // 7. The vanished case.
    let exits = diff_of(
        &git,
        &checkout,
        &[
            ("lib/sum.js", Some(SUM_EXITS)),
            (SUM_TEST, Some(REPRODUCTION)),
        ],
    );
    gates.fix(
        "a fix that exits in the second case",
        &exits,
        &test,
        GateOutcome::Fail(GateFailure::FixCheckInconclusive(
            FixCheck::ReproductionTest,
        )),
    );

    // 7b. The same exit after a microtask: the run on the fix is refused
    // as `Selection`, so the gate fails the job, in pod F.
    let micro = diff_of(&git, &checkout, &[(SUM_TEST, Some(REPRODUCTION_MICROTASK))]);
    let micro_exits = diff_of(
        &git,
        &checkout,
        &[
            ("lib/sum.js", Some(SUM_EXITS)),
            (SUM_TEST, Some(REPRODUCTION_MICROTASK)),
        ],
    );
    gates.fix_fails_job(
        "a fix that exits in the second case after a microtask",
        &micro_exits,
        &micro,
        "test verify-file (pod F): the test selection is refused",
    );

    // 8. A reproduction that fails on its first run in a pod only.
    let flaky = diff_of(&git, &checkout, &[(FLAKY_TEST, Some(FIRST_RUN_ONLY))]);
    gates.reproduces("reproduction, first run only", &flaky);
    let flaky_fix = diff_of(
        &git,
        &checkout,
        &[
            ("lib/sum.js", Some(SUM_FIXED)),
            (FLAKY_TEST, Some(FIRST_RUN_ONLY)),
        ],
    );
    gates.fix(
        "the fix of a first-run-only test",
        &flaky_fix,
        &flaky,
        GateOutcome::Fail(GateFailure::FixCheckInconclusive(
            FixCheck::ReproductionTest,
        )),
    );

    // 9. Every pod the verifier caused: Verify, no broker, from exactly
    // one of the expected trees, in order.
    let created = recording.created();
    let caused = &created[before..];
    assert_eq!(
        caused.len(),
        gates.expected.len(),
        "pods caused vs expected"
    );
    for (n, (pod, want)) in caused.iter().zip(&gates.expected).enumerate() {
        assert_eq!(pod.phase, Phase::Verify, "pod {n}");
        assert_eq!(pod.brokers, 0, "pod {n}");
        assert!(
            pod.workspace == *want,
            "pod {n} was not created from its tree"
        );
    }
    println!(
        "verifier acceptance: {} pods, each Verify, without a broker and from its tree",
        caused.len()
    );

    // 10. Every step's time, by kind, for ADR-065 D8.
    let steps = replica.steps(0);
    let range = |pick: &dyn Fn(&Step) -> bool| {
        let times: Vec<f64> = steps
            .iter()
            .filter(|s| pick(s))
            .map(|s| s.seconds)
            .collect();
        let min = times.iter().copied().fold(f64::INFINITY, f64::min);
        let max = times.iter().copied().fold(0.0, f64::max);
        format!("{} calls, {min:.2}-{max:.2} s", times.len())
    };
    println!(
        "verifier acceptance: open: {}",
        range(&|s| s.what == "open")
    );
    println!(
        "verifier acceptance: Baseline: {}",
        range(&|s| s.what.ends_with(" Baseline"))
    );
    println!(
        "verifier acceptance: File: {}",
        range(&|s| s.what.contains(" File "))
    );
    println!(
        "verifier acceptance: close: {}",
        range(&|s| s.what == "close")
    );
    for (what, seconds) in &gates.timings {
        println!("verifier acceptance: total of {what}: {seconds:.2} s");
    }
    drop(gates);
    drop(held);
    println!(
        "verifier acceptance: done in {:.1} s",
        total.elapsed().as_secs_f64()
    );
}
