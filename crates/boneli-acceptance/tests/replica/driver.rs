//! The replica-neutral part of the shipped replicas' acceptance (#13, part
//! 4; #204; #205; ADR-058, ADR-057, ADR-077): a configuration from
//! `replicas/`, the repository at its pinned commit fetched by
//! `boneli-git-cli`, prepared through the real `boneli-egress`, sealed,
//! and its suites run in an offline `Verify` pod, with PostgreSQL when the
//! configuration has `[data]`. What differs per replica is a [`Checks`]
//! value (`cal.rs`, `documenso.rs`, `twenty.rs`): its test runner (vitest
//! or jest), its data checks, and whether the output is redacted.
//!
//! Every exec the adapter makes goes through [`Recorder`], which prints its
//! wall time and output sizes as it ends: the numbers the configurations'
//! limits and the ADRs' tables come from. The test also prints the egress
//! records, the sealed layer's nodes and bytes as the seal's walk counts
//! them (ADR-057, D1), the per-suite case counts and exclusions, the
//! report layout of the runner's reporter (ADR-058, D6; ADR-077, D2), the
//! `memory.peak` of every pod as it is destroyed and of the delegated
//! cgroup, and `df` before and after. For operator artifacts (ADR-070) it
//! prints each connection of the fetch with its bytes and time and a
//! summary of the placement's execs, and for the data steps their time per
//! `open`, the template's size and the sizing rule's free and needed bytes.
//!
//! Everything it prints or fails with goes through [`Out`] (ADR-077, D7):
//! as given for Cal.diy and Documenso, screened for Twenty, where no
//! command output of a `Verify` pod, no failure text and nothing of a file
//! marked `@license Enterprise` but counts reaches the log.
//!
//! Whole files run as `Selection::File` (ADR-065, D1): the file of each
//! of the replica's own single tests and of a name with two spaces in a
//! row must run every case the baseline ran of it, and each selection
//! that must not be green must not be green as a file either; in a pod
//! of their own, six scratch files show the File shapes: four that fail
//! in four ways, one whose test name holds a line break and one with no
//! test. The runner paths (ADR-065, D2) come through the port, and the
//! ones the replica names as present must be in the pod.
//!
//! What every open wrote into its workspace is judged as the gates judge it
//! (ADR-079, `open_check.rs`): in two pods on the base, whose opens must
//! add the same paths, and in the scratch files' pod.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use boneli_app::{
    CaseOutcome, CheckoutId, CodeCheck, CodeCheckRun, Command, ExcludedFiles, ExecResult,
    ExitStatus, Git, LayerRef, Limits, Phase, PreparedId, Refusals, RelativePath, Replica,
    ReplicaError, ReplicaPodId, RepoUrl, Sandbox, SandboxError, SandboxId, SandboxSpec, Selection,
    ServiceRefusals, SuiteRun, TestCase, TestReport, TreePath, WorkspaceBytes,
};
use boneli_domain::CommitSha;
use boneli_git_cli::{DEFAULT_MAX_NODES, GitCli, GitCliConfig, Transports};
use boneli_http::{IdleCheck, Transport};
use boneli_https::{Dial, Sha256, Stream};
use boneli_oci::OciImageStore;
use boneli_replica_toml::artifact::ArtifactTimeouts;
use boneli_replica_toml::config::{Argv, Suite};
use boneli_replica_toml::template::Values;
use boneli_replica_toml::verdict::{self, SuiteOutput, file_test};
use boneli_replica_toml::{Arch, ArtifactFetch, Config, LoadPolicy, ReplicaPods, junit, load};
use boneli_sandbox_linux::tree::{
    FIEMAP_ABOVE_BYTES, MAX_SEAL_NODES, ONE_EXTENT_BYTES, SEAL_METADATA_BUDGET, most_extents,
};
use boneli_sandbox_linux::{
    DEFAULT_LAYER_DISK_BUDGET, DEFAULT_TOTAL_LAYER_DISK_BUDGET, LinuxSandbox,
};
use boneli_verifier_replica::open_writes::OpenAdded;

use super::code_checks::{self, CodeCheckProbes, LintTool};
use super::execa_shapes;
use super::open_check::{self, Judge};
use super::redact::{Marked, Out};
use super::snapshot_shapes;
use super::system_error_shapes;
use super::unhandled::{FrameProbe, frame_probe, quiet_block};
use super::unseen_links;
use super::{
    EGRESS_BUILD, EGRESS_VAR, Egress, Held, file as whole, image_store, linux_sandbox,
    named_binary, operator, parts, pull_images, run, shim_copy, single,
};
use crate::{Scratch, dial, parent, platform, workspace_plus};

/// The test runner of a replica's suites: what the File shapes are written
/// in, how a baseline is listed and what its report looks like.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Runner {
    /// vitest's `junit` reporter (ADR-058, D6).
    Vitest,
    /// jest with jest-junit and the guard (ADR-077).
    Jest,
}

/// The scratch files of the File shapes (ADR-065, D1), by stem within
/// [`Checks::scratch_dir`], each with [`Checks::scratch_suffix`]: a failed
/// assertion after a passing case, a thrown `TypeError`, a syntax error and
/// a missing import; a passing test whose name holds a line break (a
/// template literal over two lines), and a file that registers no test.
const VITEST_SCRATCH: [(&str, &str); 6] = [
    (
        "assert",
        "import { expect, test } from \"vitest\";\n\n\
         test(\"passes first\", () => {\n  expect(1).toBe(1);\n});\n\n\
         test(\"fails an assertion\", () => {\n  expect(1).toBe(2);\n});\n",
    ),
    (
        "typeerror",
        "import { test } from \"vitest\";\n\n\
         test(\"throws a TypeError\", () => {\n  const o = null as unknown as { x: number };\n  \
         return o.x;\n});\n",
    ),
    (
        "syntax",
        "import { test } from \"vitest\";\n\ntest(\"never parsed\", () => {\n",
    ),
    (
        "import",
        "import \"./no-such-module\";\nimport { test } from \"vitest\";\n\n\
         test(\"never runs\", () => {});\n",
    ),
    (
        "linebreak",
        "import { expect, test } from \"vitest\";\n\n\
         test(`spans\ntwo lines`, () => {\n  expect(1).toBe(1);\n});\n",
    ),
    ("none", "// no test registered\n"),
];

/// The same shapes for jest, with its globals, as the jest fixture writes
/// them (ADR-077, D4): one `describe` around the cases, so their names
/// are `shape <title>`.
const JEST_SCRATCH: [(&str, &str); 6] = [
    (
        "assert",
        "describe(\"shape\", () => {\n  test(\"passes first\", () => {\n    expect(1).toBe(1);\n  \
         });\n\n  test(\"fails an expect\", () => {\n    expect(1).toBe(2);\n  });\n});\n",
    ),
    (
        "typeerror",
        "describe(\"shape\", () => {\n  test(\"throws a TypeError\", () => {\n    \
         const o = null as unknown as { x: number };\n    return o.x;\n  });\n});\n",
    ),
    (
        "syntax",
        "describe(\"shape\", () => {\n  test(\"never parsed\", () => {\n",
    ),
    (
        "import",
        "require(\"./no-such-module\");\n\ntest(\"never runs\", () => {});\n",
    ),
    (
        "linebreak",
        "describe(\"shape\", () => {\n  test(`two\nlines`, () => {\n    expect(2).toBe(2);\n  \
         });\n});\n",
    ),
    ("none", "// no test registered\n"),
];

/// Names and outcomes, sorted: what two reports of one file are compared
/// by.
fn named(cases: &[&TestCase]) -> Vec<(String, CaseOutcome)> {
    let mut out: Vec<(String, CaseOutcome)> =
        cases.iter().map(|c| (c.name.clone(), c.outcome)).collect();
    out.sort();
    out
}

/// A query a fresh copy of the template answers, what it counts, and
/// whether an answer is the expected one.
pub(super) type FreshCopy = (&'static str, &'static str, fn(&str) -> bool);

/// A single test that must be green: why, and which passed case of the
/// baseline is meant.
pub(super) type Pick = (&'static str, fn(&TestCase) -> bool);

/// A file the sealed layers must hold exactly once: its path from the
/// layer root, and its lower-case hex SHA-256 on amd64 and on arm64.
pub(crate) type SealedFile = (&'static str, [&'static str; 2]);

/// What a replica's own check in the first open pod gets: the adapter,
/// the pod, the loaded configuration, the baseline's report, the output
/// and the paths the pod's open added to its workspace, the nodes its
/// export skips included, which the gates judge by ADR-079 and ADR-089.
pub(super) struct PodCheck<'a> {
    pub pods: &'a Pods,
    pub pod: &'a ReplicaPodId,
    pub config: &'a Config,
    pub report: &'a TestReport,
    pub out: &'a Out,
    pub added: &'a [TreePath],
}

/// A check of the replica's own in an open pod.
pub(super) type InPod = fn(&PodCheck<'_>);

/// What a replica's own gate calls get (#290): the git adapter and the
/// pod adapter, shared as `ReplicaVerifier::new` takes them, the
/// repository and its pinned commit, the driver's checkout of it, the
/// prepared replica and the output.
pub(super) struct GateCheck<'a> {
    pub git: &'a Arc<GitCli>,
    pub pods: &'a Arc<Pods>,
    pub repo: RepoUrl,
    pub base: CommitSha,
    pub checkout: &'a CheckoutId,
    pub prepared: &'a PreparedId,
    pub out: &'a Out,
}

/// Gate calls of the replica's own, after every pod of the shared
/// sequence is closed and before the prepared replica is released.
pub(super) type Gates = fn(&GateCheck<'_>);

/// The data checks of a replica with `[data]`.
pub(super) struct DataChecks {
    /// `psql` in the database container's image.
    pub psql: &'static str,
    /// A query a fresh copy of the template answers, what it counts, and
    /// whether an answer is the expected one.
    pub fresh_copy: FreshCopy,
}

/// What one replica's acceptance checks beyond the shared sequence.
pub(super) struct Checks {
    /// The suites' test runner.
    pub runner: Runner,
    /// `Some` exactly when the configuration has `[data]`.
    pub data: Option<DataChecks>,
    /// Whether the output is redacted (ADR-077, D7).
    pub redacted: bool,
    /// The packages whose versions are printed from the pod: their
    /// directories from the workspace root.
    pub versions: &'static [&'static str],
    /// The suite whose most deeply nested passed case runs as a single
    /// test.
    pub nested_in: &'static str,
    /// Suites whose first passed case runs as a single test.
    pub first_of: &'static [&'static str],
    /// More single tests that must be green: why, and the passed case of
    /// the baseline that is meant (exactly one must match).
    pub singles: &'static [Pick],
    /// Selections that must not be green (a refusal counts): why, the
    /// file and the name.
    pub not_green: &'static [(&'static str, &'static str, &'static str)],
    /// Files the baseline must not report (they are excluded).
    pub unreported: &'static [&'static str],
    /// A file the sealed layers must hold exactly once: its path from the
    /// layer root, and its SHA-256 on amd64 and on arm64.
    pub sealed_file: Option<SealedFile>,
    /// More checks in the first open pod, after the data copies.
    pub in_pod: Option<InPod>,
    /// Whether the baseline must hold a passed case whose name has two
    /// spaces in a row, whose file then runs whole (ADR-065, D1).
    pub two_spaces: bool,
    /// Runner paths (ADR-065, D2) the checkout must hold: the files the
    /// configuration's derivation names as present.
    pub runner_present: &'static [&'static str],
    /// The directory, from the workspace root, the scratch files of the
    /// File shapes go to: inside the suite's reach, outside every
    /// directory of the checkout.
    pub scratch_dir: &'static str,
    /// The suffix of the scratch files, one of a suite's.
    pub scratch_suffix: &'static str,
    /// A test file planted in a suite whose cases pass and whose
    /// rejections go unhandled: its run must still be `NoReport` under the
    /// suite's exclusions (ADR-071, D3).
    pub rejection_probe: Option<Probe>,
    /// The sealed jsdom the configuration patches with jsdom's
    /// closed-window guard (#259, ADR-090): [`frame_probe`] checks it in
    /// the main pod, and the rejection probe gets a frame case.
    pub frame_probe: Option<FrameProbe>,
    /// What the code checks' pods plant and replace (#233, ADR-075):
    /// `Some` exactly when the configuration declares a check.
    pub code_checks: Option<CodeCheckProbes>,
    /// The copies of execa whose failures the scratch pod measures (#396,
    /// ADR-118): each one's directory from the workspace root, and its
    /// version. Empty on a replica whose runner cannot load them.
    pub execa: &'static [(&'static str, &'static str)],
    /// Gate calls of the replica's own (#290): Twenty's reproduction gate
    /// on planted files of ours.
    pub gates: Option<Gates>,
}

/// Where [`rejection_probe`] plants its file: the suite whose baseline
/// runs it and the file's path from the workspace root.
#[derive(Clone, Copy)]
pub(super) struct Probe {
    pub suite: &'static str,
    pub file: &'static str,
}

/// The probe's two cases (ADR-071, D3): one that rejects a promise nobody
/// handles, and one that leaves a `vi.waitFor` unawaited until it times
/// out while the case waits, which is how the excluded
/// `reschedule.test.ts` rejects. Both pass; the rejections do not belong
/// to a case.
const PROBE_SOURCE: &str = r#"import { expect, test, vi } from "vitest";

test("boneli probe: a rejection nobody handles", () => {
  void Promise.reject(new Error("boneli probe: unhandled rejection"));
  expect(1).toBe(1);
});

test("boneli probe: an unawaited vi.waitFor", async () => {
  void vi.waitFor(
    () => {
      throw new Error("boneli probe: vi.waitFor timed out");
    },
    { timeout: 50, interval: 10 },
  );
  await new Promise((resolve) => setTimeout(resolve, 500));
  expect(1).toBe(1);
});
"#;

/// The rejection probe's third case where the replica patches jsdom
/// (ADR-090, D3): a frame callback that throws while the window is open,
/// and a wait of about six frames. The guard must leave it an unhandled
/// error that fails the run.
const PROBE_FRAME_CASE: &str = r#"
test("boneli probe: a frame callback that throws", async () => {
  requestAnimationFrame(() => {
    throw new Error("boneli probe: animation frame");
  });
  await new Promise((resolve) => setTimeout(resolve, 100));
  expect(1).toBe(1);
});
"#;

/// The probe's report, apart from `tests.junit`, so the layout check
/// below the baseline still reads the baseline's report.
const PROBE_REPORT: &str = "/tmp/boneli-probe.xml";

/// The shipped configuration `file`, from the workspace root.
fn config_text(out: &Out, file: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../replicas")
        .join(file);
    out.must(fs::read_to_string(&path), &path.display().to_string())
}

/// The host's git, the first `git` on `PATH`.
fn host_git(out: &Out) -> PathBuf {
    let path = out.some(std::env::var_os("PATH"), "PATH is set");
    out.some(
        std::env::split_paths(&path)
            .map(|dir| dir.join("git"))
            .find(|candidate| candidate.is_absolute() && candidate.is_file()),
        "a git on PATH",
    )
}

/// How much of a failing command's output is printed.
const TAIL: usize = 6_000;

/// A directory that keeps every command's whole output, when set: what a
/// failing baseline needs to be read case by case.
const KEEP: &str = "BONELI_REPLICA_KEEP_OUTPUT";

/// What jest prints once when jest-worker force-exited a worker at the end
/// of a run (`jest-runner` 29.7.0).
const JEST_FORCE_EXIT: &str = "A worker process has failed to exit gracefully";

/// The prefix of every message of the guard (ADR-077, D4).
const GUARD: &str = "boneli jest guard: ";

/// The guard's counts in one suite command's standard error (ADR-077,
/// D4): workers that ran a test file and were force-exited at the end, and
/// those restarted for memory after a test file.
#[derive(Clone, Copy, Default)]
struct GuardCounts {
    forced: u64,
    restarted: u64,
    /// The slowest exit of a worker that ran a test file, in ms: in a
    /// restart for memory, and at the end of the run.
    slowest: [u64; 2],
}

/// The guard's lines in a command's standard error, each as its kind (the
/// numbers in it cut), and its counts.
fn guard_kinds(stderr: &[u8]) -> (BTreeMap<String, usize>, GuardCounts) {
    let text = String::from_utf8_lossy(stderr);
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    let mut counts = GuardCounts::default();
    for line in text.lines() {
        let Some((_, message)) = line.split_once(GUARD) else {
            continue;
        };
        let leading = || {
            message
                .split(' ')
                .next()
                .and_then(|n| n.parse::<u64>().ok())
                .unwrap_or(0)
        };
        if message.contains("force-exited at the end of the run") {
            counts.forced += leading();
        }
        if message.contains("restarted for memory after a test file") {
            counts.restarted += leading();
        }
        if message.contains("restarted for memory after a test file, the slowest exit") {
            let numbers: Vec<u64> = message
                .split(|c: char| !c.is_ascii_digit())
                .filter_map(|n| n.parse().ok())
                .collect();
            for (at, n) in numbers.iter().skip(1).take(2).enumerate() {
                counts.slowest[at] = counts.slowest[at].max(*n);
            }
        }
        let kind: String = message
            .chars()
            .map(|c| if c.is_ascii_digit() { 'N' } else { c })
            .take(100)
            .collect();
        *kinds.entry(kind).or_default() += 1;
    }
    (kinds, counts)
}

/// The status of an exec the sandbox failed, as `out` may print it.
pub(super) fn error_status(out: &Out, error: &SandboxError) -> String {
    format!("error: {}", out.detail(error))
}

/// The ends of a failed command's two outputs, as `out` may print them.
pub(super) fn output_tails(out: &Out, what: &str, got: &ExecResult) -> String {
    format!(
        "--- stdout tail of {what}\n{}\n--- stderr tail\n{}",
        out.detail(&Recorder::tail(&got.stdout)),
        out.detail(&Recorder::tail(&got.stderr))
    )
}

/// A file of the egress's after a failed install, as `out` may print it.
pub(super) fn egress_file(out: &Out, file: &str, text: &str) -> String {
    format!("--- {file}\n{}", out.detail(&text))
}

/// One exec as the recorder saw it.
#[derive(Clone)]
pub(crate) struct Seen {
    pub(crate) what: String,
    /// Whether it is a data step: a command with the seed database's URL
    /// in its environment.
    pub(super) data_step: bool,
    pub(crate) millis: u64,
    pub(super) status: String,
    pub(crate) stdout: usize,
    pub(crate) stderr: usize,
    /// The pod's `memory.peak` after the command: its own cgroup's peak
    /// so far, tmpfs pages included, the figure `memory_bytes` bounds.
    pub(crate) pod_peak: u64,
    /// When it ended: with `millis`, the window its memory is read in.
    pub(crate) ended: Instant,
}

/// The `boneli-*` cgroups beside the test's own: the pods'.
pub(super) fn pod_cgroups() -> BTreeSet<PathBuf> {
    fs::read_dir(parent().path())
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("boneli-"))
        .map(|e| e.path())
        .collect()
}

/// A cgroup's `memory.peak`, 0 when it cannot be read.
fn peak_of(cgroup: &Path) -> u64 {
    fs::read_to_string(cgroup.join("memory.peak"))
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

/// The largest `memory.peak` of the pods' cgroups beside the test's own.
fn pod_peak() -> u64 {
    pod_cgroups().iter().map(|c| peak_of(c)).max().unwrap_or(0)
}

/// `script` under `/bin/sh -c` in the pod's first container, with `args`
/// as its positional parameters and the given variables.
pub(super) fn sh_in_pod(
    out: &Out,
    pods: &Pods,
    pod: &ReplicaPodId,
    environment: &[(String, String)],
    script: &str,
    args: &[String],
) -> ExecResult {
    let id = out.must_replica(pods.sandbox(pod), "the pod's sandbox");
    let mut argv = vec!["-c".to_owned(), script.to_owned(), "sh".to_owned()];
    argv.extend(args.iter().cloned());
    out.must(
        pods.sandbox_port().exec(
            &id,
            &Command {
                container: crate::name("app"),
                program: "/bin/sh".to_owned(),
                args: argv,
                environment: environment.to_vec(),
            },
            &Limits {
                wall_ms: 2_400_000,
                output_bytes: 8 << 20,
            },
        ),
        &format!("sh -c {script}"),
    )
}

/// One command in a container of an open pod, which must exit 0: its
/// standard output, trimmed. A failure names the command and, in plain
/// mode only, its standard error.
pub(super) fn exec_in(
    out: &Out,
    pods: &Pods,
    pod: &ReplicaPodId,
    container: &str,
    program: &str,
    args: &[&str],
) -> String {
    let id = out.must_replica(pods.sandbox(pod), "the pod's sandbox");
    let got = out.must(
        pods.sandbox_port().exec(
            &id,
            &Command {
                container: crate::name(container),
                program: program.to_owned(),
                args: args.iter().map(|a| (*a).to_owned()).collect(),
                environment: vec![],
            },
            &Limits {
                wall_ms: 60_000,
                output_bytes: 1 << 20,
            },
        ),
        &format!("exec {program}"),
    );
    out.check(got.status == ExitStatus::Code(0), || {
        if out.is_redacted() {
            format!(
                "{program}: {:?}, stdout {} B, stderr {} B (withheld)",
                got.status,
                got.stdout.len(),
                got.stderr.len()
            )
        } else {
            format!(
                "{program} {args:?}: {:?}: {}",
                got.status,
                String::from_utf8_lossy(&got.stderr)
            )
        }
    });
    String::from_utf8_lossy(&got.stdout).trim().to_owned()
}

/// `sql` on `url` through the database image's `psql` at `program`.
fn psql(out: &Out, pods: &Pods, pod: &ReplicaPodId, program: &str, url: &str, sql: &str) -> String {
    exec_in(
        out,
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

/// A suite's baseline as the helpers below run it: the program and its
/// literal arguments, without the reporters and their output files (and
/// so without the `{junit}` placeholder), and without this platform's
/// exclusions, which the loader appends to the baseline only (ADR-058,
/// D5). jest's `--reporters` takes every argument after it that is no
/// option (ADR-077, D1), so those go with it.
fn plain_baseline(suite: &Suite) -> Vec<String> {
    let mut out = vec![suite.baseline.program.clone()];
    let mut reporters = false;
    for arg in suite.baseline.args.iter().filter_map(|a| a.literal()) {
        if arg == "--reporters" {
            reporters = true;
            continue;
        }
        if reporters && !arg.starts_with('-') {
            continue;
        }
        reporters = false;
        if !arg.starts_with("--reporter") && !arg.starts_with("--outputFile") {
            out.push(arg);
        }
    }
    out
}

/// The same command with vitest's `run` subcommand replaced by `list`, or
/// jest's `--listTests` added.
fn listing(out: &Out, runner: Runner, suite: &Suite) -> Vec<String> {
    let mut argv = plain_baseline(suite);
    if runner == Runner::Jest {
        argv.push("--listTests".to_owned());
        return argv;
    }
    let at = out.some(
        argv.iter().position(|a| a == "run"),
        &format!("suite {}: no `run` in the baseline {argv:?}", suite.name),
    );
    argv[at] = "list".to_owned();
    argv
}

/// The runner's listing in the pod under a suite's literal variables,
/// with `extra` arguments: for vitest the listed entries of its `--json`
/// file, counted by `key` (`"file":` for `--filesOnly`, one per file;
/// `"name":` for cases); for jest the listed test files, one per line.
/// And how the command ended.
#[allow(clippy::too_many_arguments)]
fn listed(
    out: &Out,
    runner: Runner,
    pods: &Pods,
    pod: &ReplicaPodId,
    environment: &[(String, String)],
    suite: &Suite,
    extra: &[&str],
    key: &str,
) -> (usize, ExitStatus) {
    let mut args = listing(out, runner, suite);
    args.extend(extra.iter().map(|a| (*a).to_owned()));
    let got = if runner == Runner::Jest {
        sh_in_pod(
            out,
            pods,
            pod,
            environment,
            "\"$@\" >/tmp/listed.out 2>/dev/null; s=$?; grep -c '^/' /tmp/listed.out; \
             rm -f /tmp/listed.out; exit $s",
            &args,
        )
    } else {
        args.push("--json=/tmp/listed.json".to_owned());
        sh_in_pod(
            out,
            pods,
            pod,
            environment,
            "rm -f /tmp/listed.json; \"$@\" >/tmp/listed.out 2>&1; s=$?; \
             [ $s = 0 ] || tail -c 2000 /tmp/listed.out >&2; cat /tmp/listed.json 2>/dev/null; \
             rm -f /tmp/listed.json /tmp/listed.out; exit $s",
            &args,
        )
    };
    let text = String::from_utf8_lossy(&got.stdout);
    let n = if runner == Runner::Jest {
        text.trim().parse::<usize>().unwrap_or(0)
    } else {
        text.matches(key).count()
    };
    if got.status != ExitStatus::Code(0) {
        out.say(format!(
            "list {extra:?}: {:?}{}",
            got.status,
            if out.is_redacted() {
                String::new()
            } else {
                format!("\n{}", String::from_utf8_lossy(&got.stderr))
            }
        ));
    }
    (n, got.status)
}

/// The values of a suite's exclusion arguments: vitest's `--exclude
/// <glob>` and jest's `--testPathIgnorePatterns <regex>`.
fn exclusion_values(args: &[String]) -> Vec<&String> {
    args.windows(2)
        .filter(|w| w[0] == "--exclude" || w[0] == "--testPathIgnorePatterns")
        .map(|w| &w[1])
        .collect()
}

/// The flag that keeps one value out of a suite, and the one that runs
/// only it: vitest takes the glob as a file filter, jest the regex as a
/// path pattern.
fn exclusion_flag(runner: Runner) -> &'static str {
    match runner {
        Runner::Vitest => "--exclude",
        Runner::Jest => "--testPathIgnorePatterns",
    }
}

/// Runs the files `filter` names on their own, as the evidence an
/// exclusion names (ADR-058, D5): the exit status and, for vitest, its
/// summary, unhandled errors included; for jest the exit status only
/// (ADR-077, D7). Printed, not judged: it shows whether the excluded file
/// still fails on this platform.
fn excluded_alone(
    out: &Out,
    runner: Runner,
    pods: &Pods,
    pod: &ReplicaPodId,
    environment: &[(String, String)],
    suite: &Suite,
    filter: &str,
) -> String {
    let mut environment = environment.to_vec();
    environment.push(("NO_COLOR".to_owned(), "1".to_owned()));
    let mut args = plain_baseline(suite);
    if runner == Runner::Jest {
        args.extend(["--testPathPattern".to_owned(), filter.to_owned()]);
        let got = sh_in_pod(
            out,
            pods,
            pod,
            &environment,
            "\"$@\" >/dev/null 2>&1",
            &args,
        );
        return format!("{:?}", got.status);
    }
    args.extend(["--reporter=dot".to_owned(), filter.to_owned()]);
    let got = sh_in_pod(
        out,
        pods,
        pod,
        &environment,
        "\"$@\" >/tmp/excluded.out 2>&1; s=$?; \
         grep -E 'Test Files|Tests  |Errors  |Unhandled|originated in|Cannot find|Error:' \
         /tmp/excluded.out | head -n 20; rm -f /tmp/excluded.out; exit $s",
        &args,
    );
    format!(
        "{:?}\n{}",
        got.status,
        String::from_utf8_lossy(&got.stdout).trim_end()
    )
}

/// The script [`without_exclusions`] runs the suite under in the pod:
/// the exit status of `"$@"`, its failed tests and vitest's summary,
/// then, when vitest caught an unhandled error, at most 40 lines of its
/// block from the first `Unhandled Errors` header on under the line
/// `--- unhandled errors`. The run is not judged, so this block is the
/// only place its error text and stack reach the log (#259: a first hit
/// named a file and left no cause). The header is matched as plain text,
/// which holds because the caller sets `NO_COLOR`; with colors the
/// escapes around it would hide it and the block would not print.
pub(super) const WITHOUT_EXCLUSIONS: &str = "\"$@\" >/tmp/whole.out 2>&1; s=$?; \
     grep -E '^ FAIL |Test Files|Tests  |Errors  |Unhandled|originated in|to be greater|Cannot find' \
     /tmp/whole.out | head -n 60; \
     if grep -q 'Unhandled Errors' /tmp/whole.out; then echo '--- unhandled errors'; \
     sed -n '/Unhandled Errors/,$p' /tmp/whole.out | head -n 40; fi; \
     rm -f /tmp/whole.out; exit $s";

/// A suite with exclusions on this platform: the suite, its literal
/// variables and its exclusion arguments.
type Excluding<'a> = (&'a Suite, Vec<(String, String)>, Vec<String>);

/// The suite as its baseline runs it, but without this platform's
/// exclusion arguments, after the baseline: the evidence, run by run, that
/// an exclusion is still needed (ADR-058, D5), under the same load as the
/// baseline. For vitest the exit status, the failed tests and its
/// summary; for jest the exit status only (ADR-077, D7). Printed, not
/// judged.
fn without_exclusions(
    out: &Out,
    runner: Runner,
    pods: &Pods,
    pod: &ReplicaPodId,
    environment: &[(String, String)],
    suite: &Suite,
) -> String {
    let mut environment = environment.to_vec();
    environment.push(("NO_COLOR".to_owned(), "1".to_owned()));
    let mut args = plain_baseline(suite);
    if runner == Runner::Jest {
        let got = sh_in_pod(
            out,
            pods,
            pod,
            &environment,
            "\"$@\" >/dev/null 2>&1",
            &args,
        );
        return format!("{:?}", got.status);
    }
    args.push("--reporter=dot".to_owned());
    let got = sh_in_pod(out, pods, pod, &environment, WITHOUT_EXCLUSIONS, &args);
    format!(
        "{:?}\n{}",
        got.status,
        String::from_utf8_lossy(&got.stdout).trim_end()
    )
}

/// A suite's commands as the recorder tells them apart: its name, the
/// literal head of its baseline and of its single command, and its
/// literal variables.
struct Named {
    name: String,
    baseline: Vec<String>,
    single: Vec<String>,
    environment: Vec<(String, String)>,
}

impl Named {
    fn of(config: &Config) -> Vec<Named> {
        let head = |argv: &Argv| -> Vec<String> {
            std::iter::once(argv.program.clone())
                .chain(argv.args.iter().map_while(|a| a.literal()))
                .collect()
        };
        config
            .tests
            .suites
            .iter()
            .map(|s| Named {
                name: s.name.clone(),
                baseline: head(&s.baseline),
                single: head(&s.single),
                environment: literal_environment(s),
            })
            .collect()
    }
}

/// A suite's variables that hold no placeholder.
fn literal_environment(suite: &Suite) -> Vec<(String, String)> {
    suite
        .environment
        .0
        .iter()
        .filter_map(|(k, v)| Some((k.clone(), v.literal()?)))
        .collect()
}

/// The adapter's sandbox, printing and keeping every exec it makes.
pub(crate) struct Recorder {
    pod: Arc<LinuxSandbox>,
    /// Where it prints.
    out: Arc<Out>,
    /// Whether the exec lines and failing commands' tails are left out:
    /// the pod-order chain (#285) prints one line per pod instead, and a
    /// failed suite command's unhandled-error block ([`quiet_block`]).
    quiet: AtomicBool,
    /// Whether the suites run jest: then every suite command's guard
    /// messages and jest's force-exit notice are counted (ADR-077, D4).
    jest: bool,
    suites: Vec<Named>,
    seen: Mutex<Vec<Seen>>,
    /// Each sandbox's phase and cgroup, from its `create`: a `Verify`
    /// pod's command output is not printed in redacted mode (R1), and a
    /// pod's `memory.peak` is printed as it is destroyed.
    pods: Mutex<BTreeMap<String, (Phase, Option<PathBuf>)>>,
    /// The guard's counts per suite command run (ADR-077, D4), and the
    /// times its standard error held jest's notice.
    forced: Mutex<Vec<(String, GuardCounts, usize)>>,
    /// The last report the adapter read (`cat --`), for a refused one.
    report: Mutex<Vec<u8>>,
    /// The disk charge of every layer sealed, as the seal counted it
    /// (ADR-064).
    charges: Mutex<Vec<u64>>,
    /// The artifacts' destinations (ADR-070, D1), whose read-back is a
    /// `cat` that is not a report.
    artifacts: Vec<String>,
    /// `/` and the seed database's name: a data step's URL ends in it;
    /// `None` without `[data]`.
    seed_suffix: Option<String>,
    /// The code checks (ADR-075): each one's name and whole command,
    /// whose exec is `check <name>`.
    checks: Vec<(String, Vec<String>)>,
    /// The suites' literal `HOME`, listed as a location of its own.
    home: Option<String>,
    /// What each open left outside the workspace before each reset of its
    /// scratch (#299, ADR-086), by sandbox.
    scratch: Mutex<Vec<ScratchListing>>,
    /// Each server exec (#324, ADR-092; #329, ADR-094): the sandbox,
    /// `server lock`, `server check` (after setup) or `session end` (after
    /// the data steps, with its state check), its milliseconds and its
    /// standard output (the lock's is the data directory).
    locks: Mutex<Vec<(String, String, u64, String)>>,
    /// Each service start not yet followed by an exec that exited 0 in its
    /// container (#330): the sandbox, the container and when it started.
    started: Mutex<Vec<(String, String, Instant)>>,
    /// Each pod's start to healthy (#330): the sandbox and the
    /// milliseconds from the service's start to the end of the first exec
    /// in its container that exited 0, the health command's passing try.
    healthy: Mutex<Vec<(String, u64)>>,
}

/// What a pod's first container held in `/tmp`, `HOME` and `/dev/shm`
/// right before one reset of its scratch (#299, ADR-086), and the reset.
#[derive(Clone)]
pub(crate) struct ScratchListing {
    pub(crate) sandbox: String,
    /// The folders the reset makes, its arguments after the three roots.
    pub(crate) folders: Vec<String>,
    /// Each entry as `<location> <type> <size> <sha256 or -> <path>`.
    pub(crate) entries: Vec<String>,
    pub(crate) reset_millis: u64,
}

/// Lists, in a pod's first container, every entry of `/tmp` outside
/// `HOME` (`$1`, empty for none), of `HOME` and of `/dev/shm`, one line
/// each with its type, its size and a file's SHA-256, then the lines of
/// `/proc/sysvipc/{shm,msg,sem}` and the native addons beneath
/// `/workspace` (the sealed layers included) whose bytes name `mq_open`
/// (#299, ADR-086 known limit 1). It writes nothing.
const SCRATCH_LISTING: &str = "PATH=/usr/bin:/bin; h=$1; \
one() { if [ ! -d \"$2\" ]; then echo \"absent $1\"; return 0; fi; \
if [ \"$1\" = tmp ] && [ -n \"$h\" ]; then \
find \"$2\" -xdev -mindepth 1 -path \"$h\" -prune -o -printf '%y %s %p\\n'; \
else find \"$2\" -xdev -mindepth 1 -printf '%y %s %p\\n'; fi | \
while IFS=' ' read -r y z p; do \
if [ \"$y\" = f ]; then x=$(sha256sum < \"$p\" | cut -c1-64); else x=-; fi; \
echo \"entry $1 $y $z $x $p\"; done; }; \
one tmp /tmp; [ -z \"$h\" ] || one home \"$h\"; one shm /dev/shm; \
for f in shm msg sem; do if [ -r /proc/sysvipc/$f ]; then \
echo \"sysvipc $f $(wc -l < /proc/sysvipc/$f)\"; else echo \"sysvipc $f absent\"; fi; done; \
echo \"addons $(find /workspace -name '*.node' -type f 2>/dev/null | wc -l)\"; \
find /workspace -name '*.node' -type f -exec grep -l -a mq_open {} + 2>/dev/null | \
while IFS= read -r f; do echo \"mq_open $f\"; done; echo end";

impl Recorder {
    /// Leaves out (or prints again) the line of every exec and the tails
    /// of a failing command.
    pub(crate) fn set_quiet(&self, quiet: bool) {
        self.quiet.store(quiet, Ordering::Relaxed);
    }

    /// A short name for a command: `baseline <suite>` or `single <suite>`
    /// for a suite's command (the suite whose argument head it starts with
    /// and whose literal variables it carries), `sh: <script>` for a
    /// script of the configuration's or the test's own (its first 100
    /// bytes), else the program's or the node script's name and its first
    /// argument, past the shim's own arguments.
    fn what(&self, command: &Command) -> String {
        let mut words: Vec<&str> = std::iter::once(command.program.as_str())
            .chain(command.args.iter().map(String::as_str))
            .collect();
        if let Some(at) = words.iter().position(|w| *w == "--")
            && words.first().is_some_and(|p| p.ends_with("/shim"))
        {
            words.drain(..=at);
        }
        let carries = |named: &Named| {
            named
                .environment
                .iter()
                .all(|pair| command.environment.contains(pair))
        };
        // The placement's lines (ADR-070, D4): the script, the name
        // `boneli-artifact` as `$0`, the destination and, to append, a
        // chunk.
        if words.first() == Some(&"/bin/sh") && words.get(3) == Some(&"boneli-artifact") {
            let kind = if words.len() == 5 { "start" } else { "append" };
            return format!("artifact {kind}");
        }
        // The reset of the open's scratch (#299, ADR-086): the script with
        // the name `boneli-reset` as `$0`.
        if words.first() == Some(&"/bin/sh")
            && words.get(3) == Some(&boneli_replica_toml::pod::RESET_NAME)
        {
            return String::from("reset");
        }
        // The server lock and the session end after the data steps
        // (#324, ADR-092): the lock's script, and the one statement that
        // runs the probe.
        if words.contains(&boneli_replica_toml::server_lock::LOCK_SCRIPT) {
            return String::from("server lock");
        }
        if words
            .last()
            .is_some_and(|w| w.contains(boneli_replica_toml::server_lock::PROBE_NO_PROGRAM))
        {
            return String::from("session end");
        }
        // The session end and state check after setup (#329, ADR-094):
        // the one statement that holds the check and not the probe.
        if words
            .last()
            .is_some_and(|w| w.contains(boneli_replica_toml::server_lock::STATE_MESSAGE))
        {
            return String::from("server check");
        }
        // The code-check probe's writes (ADR-080, D3): the look after
        // setup, the start line and the appends under the name
        // `boneli-probe`, then a `cat` of the workspace file.
        if words.first() == Some(&"/bin/sh") && words.get(3) == Some(&"boneli-probe") {
            let kind = match words.get(2) {
                Some(&boneli_replica_toml::pod::PROBE_LOOK) => "look",
                Some(&boneli_replica_toml::pod::PROBE_START) => "start",
                _ => "append",
            };
            return format!("probe {kind}");
        }
        if words.first().is_some_and(|w| w.ends_with("/cat"))
            && words.get(1) == Some(&"--")
            && words.last().is_some_and(|w| w.starts_with("/workspace/"))
        {
            return String::from("probe read-back");
        }
        if let Some((name, _)) = self.checks.iter().find(|(_, argv)| {
            words.len() == argv.len() && words.iter().zip(argv).all(|(w, a)| w == a)
        }) {
            return format!("check {name}");
        }
        if words.first().is_some_and(|w| w.ends_with("/cat"))
            && words
                .last()
                .is_some_and(|w| self.artifacts.iter().any(|a| a == w))
        {
            return String::from("artifact read-back");
        }
        for named in &self.suites {
            for (kind, head) in [("baseline", &named.baseline), ("single", &named.single)] {
                if words.len() >= head.len()
                    && words.iter().zip(head).all(|(w, h)| *w == h.as_str())
                    && carries(named)
                {
                    return format!("{kind} {}", named.name);
                }
            }
        }
        if self.jest && words.first() == Some(&"/bin/sh") && words.get(1) == Some(&"-c") {
            let script = words.get(2).copied().unwrap_or("");
            let cut: String = script.chars().take(100).collect();
            return format!("sh: {cut}");
        }
        if words.first() == Some(&"/usr/local/bin/node") {
            words.remove(0);
            // A script of the configuration's own, named by its flag only.
            if words.first() == Some(&"-e") {
                return String::from("node -e");
            }
        }
        let base = |w: &str| w.rsplit('/').next().unwrap_or(w).to_owned();
        let head = words.first().map_or(String::new(), |w| base(w));
        match words.get(1) {
            Some(arg) if !arg.starts_with('/') && arg.len() < 40 => format!("{head} {arg}"),
            Some(arg) => format!("{head} {}", base(arg)),
            None => head,
        }
    }

    fn tail(bytes: &[u8]) -> String {
        let from = bytes.len().saturating_sub(TAIL);
        String::from_utf8_lossy(&bytes[from..]).into_owned()
    }

    /// The last report around the byte a refusal names: from the suite
    /// element that holds it to 1,500 bytes past it. In redacted mode its
    /// tags and attribute names only, every element's text and every
    /// attribute's value replaced by its length (ADR-077, D7).
    fn report_near(&self, error: &str) -> String {
        let report = self.report.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(at) = error
            .split_once("at byte ")
            .and_then(|(_, n)| n.trim().parse::<usize>().ok())
            .map(|n| n.min(report.len()))
        else {
            return format!("(no byte named; the report is {} B)", report.len());
        };
        let head = &report[..at];
        let from = head
            .windows(11)
            .rposition(|w| w == b"<testsuite ")
            .unwrap_or(at.saturating_sub(TAIL))
            .max(at.saturating_sub(4 * TAIL));
        let to = (at + 1_500).min(report.len());
        let text = String::from_utf8_lossy(&report[from..to]).into_owned();
        if !self.out.is_redacted() {
            return text;
        }
        let mut tags = String::new();
        let (mut inside, mut quoted, mut value) = (false, false, 0_usize);
        for c in text.chars() {
            match c {
                '"' if inside => {
                    if quoted {
                        tags.push_str(&format!("{value} B"));
                        value = 0;
                    }
                    quoted = !quoted;
                    tags.push(c);
                }
                _ if quoted => value += c.len_utf8(),
                '<' => {
                    inside = true;
                    tags.push(c);
                }
                '>' => {
                    inside = false;
                    tags.push(c);
                }
                _ if inside => tags.push(c),
                _ => {}
            }
        }
        tags
    }

    pub(crate) fn seen(&self) -> Vec<Seen> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The guard's counts per suite command run so far.
    fn forced(&self) -> Vec<(String, GuardCounts, usize)> {
        self.forced
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The server locks and session ends of `sandbox` (#324, ADR-092): what
    /// each was, its milliseconds and its standard output, in order.
    pub(crate) fn locks_of(&self, sandbox: &SandboxId) -> Vec<(String, u64, String)> {
        self.locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|l| l.0 == sandbox.as_str())
            .map(|l| (l.1.clone(), l.2, l.3.clone()))
            .collect()
    }

    /// Prints the start to healthy of every pod and of the locked ones
    /// (those that ran a server lock) as count, median, least and most
    /// (#330).
    pub(crate) fn print_start_to_healthy(&self) {
        let locked: Vec<String> = self
            .locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|l| l.1 == "server lock")
            .map(|l| l.0.clone())
            .collect();
        let healthy = self
            .healthy
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        for (which, only_locked) in [("every pod", false), ("locked pods", true)] {
            let mut millis: Vec<u64> = healthy
                .iter()
                .filter(|(id, _)| !only_locked || locked.contains(id))
                .map(|(_, m)| *m)
                .collect();
            millis.sort_unstable();
            let Some((least, most)) = millis.first().zip(millis.last()) else {
                self.out.say(format!("start to healthy, {which}: none"));
                continue;
            };
            let n = millis.len();
            let median = if n % 2 == 1 {
                millis[n / 2] as f64
            } else {
                (millis[n / 2 - 1] + millis[n / 2]) as f64 / 2.0
            };
            self.out.say(format!(
                "start to healthy, {which}: {n} pod(s), median {:.3} s, least {:.3} s, most \
                 {:.3} s (#330)",
                median / 1_000.0,
                *least as f64 / 1_000.0,
                *most as f64 / 1_000.0
            ));
        }
    }

    /// The listings before each reset of `sandbox`'s scratch, in order.
    pub(crate) fn scratch_of(&self, sandbox: &SandboxId) -> Vec<ScratchListing> {
        self.scratch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|l| l.sandbox == sandbox.as_str())
            .cloned()
            .collect()
    }

    /// Lists what the open left before the reset `command` (#299,
    /// ADR-086), in its container, prints the counts per location and
    /// every file, and keeps the entries. On a redacted replica the counts
    /// only: the names are what the open wrote, and a cache names its
    /// entries after the sources (ADR-077, D7).
    fn list_scratch(&self, id: &SandboxId, command: &Command, folders: Vec<String>) -> Vec<String> {
        let printer = &self.out;
        let listing = Command {
            container: command.container.clone(),
            program: String::from("/bin/sh"),
            args: vec![
                String::from("-c"),
                String::from(SCRATCH_LISTING),
                String::from("boneli-listing"),
                self.home.clone().unwrap_or_default(),
            ],
            environment: Vec::new(),
        };
        let limits = Limits {
            wall_ms: 600_000,
            output_bytes: 64 << 20,
        };
        let out = match self.pod.exec(id, &listing, &limits) {
            Ok(out) if out.status == ExitStatus::Code(0) => out,
            Ok(out) if printer.is_redacted() => {
                printer.fail(format!("listing the scratch: {:?}", out.status))
            }
            Ok(out) => printer.fail(format!(
                "listing the scratch: {:?}: {}",
                out.status,
                Recorder::tail(&out.stderr)
            )),
            Err(e) => printer.fail(format!("listing the scratch: {}", printer.detail(&e))),
        };
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        printer.check(text.ends_with("end\n"), || {
            if printer.is_redacted() {
                format!(
                    "the listing ended early, after {} line(s)",
                    text.lines().count()
                )
            } else {
                format!("the listing ended early: {text}")
            }
        });
        let named = if printer.is_redacted() {
            0
        } else {
            LISTED_FILES
        };
        let n = self
            .scratch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|l| l.sandbox == id.as_str())
            .count();
        let when = if n == 0 {
            "the first reset (after setup, or the only one)"
        } else {
            "the second reset (at the end of the open)"
        };
        let entries: Vec<String> = text
            .lines()
            .filter_map(|l| l.strip_prefix("entry "))
            .map(str::to_owned)
            .collect();
        for location in ["tmp", "home", "shm"] {
            let of: Vec<Vec<&str>> = entries
                .iter()
                .map(|e| e.splitn(5, ' ').collect::<Vec<_>>())
                .filter(|f| f.len() == 5 && f[0] == location)
                .collect();
            let count = |kind: &str| of.iter().filter(|f| f[1] == kind).count();
            let files: Vec<&Vec<&str>> = of.iter().filter(|f| f[1] == "f").collect();
            let bytes: u64 = files.iter().filter_map(|f| f[2].parse::<u64>().ok()).sum();
            let absent = text.lines().any(|l| l == format!("absent {location}"));
            printer.say(format!(
                "scratch before {when} in {}: {location}{}: {} folder(s), {} file(s), {} other, \
                 {bytes} B in files",
                id.as_str(),
                if absent { " (absent)" } else { "" },
                count("d"),
                files.len(),
                of.len() - count("d") - files.len()
            ));
            for f in files.iter().take(named) {
                printer.say(format!(
                    "  {location} file {} {} B sha256 {}",
                    f[4], f[2], f[3]
                ));
            }
            if files.len() > named {
                printer.say(format!("  and {} more file(s)", files.len() - named));
            }
            let others: Vec<&Vec<&str>> =
                of.iter().filter(|f| f[1] != "d" && f[1] != "f").collect();
            for f in others.iter().take(named) {
                printer.say(format!("  {location} {} {} B {}", f[1], f[2], f[4]));
            }
        }
        let others: Vec<&str> = text
            .lines()
            .filter(|l| l.starts_with("sysvipc ") || l.starts_with("addons "))
            .collect();
        let addons: Vec<&str> = text.lines().filter(|l| l.starts_with("mq_open ")).collect();
        printer.say(format!(
            "scratch before {when} in {}: {}{}; addons with mq_open: {}; made folders {folders:?}",
            id.as_str(),
            others.join(", "),
            addons
                .iter()
                .take(named)
                .map(|l| format!(", {l}"))
                .collect::<String>(),
            addons.len()
        ));
        entries
    }
}

/// How many files of one location a listing prints.
const LISTED_FILES: usize = 300;

impl Sandbox for Recorder {
    fn create(&self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        let before = pod_cgroups();
        let id = self.pod.create(spec)?;
        let mut new: Vec<PathBuf> = pod_cgroups().difference(&before).cloned().collect();
        let cgroup = (new.len() == 1).then(|| new.remove(0));
        self.pods
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id.as_str().to_owned(), (spec.phase, cgroup));
        Ok(id)
    }

    fn exec(
        &self,
        id: &SandboxId,
        command: &Command,
        limits: &Limits,
    ) -> Result<ExecResult, SandboxError> {
        let what = self.what(command);
        // Before a reset of the open's scratch, what the open left there
        // (#299, ADR-086).
        let listed = (what == "reset" && !self.quiet.load(Ordering::Relaxed)).then(|| {
            let words: Vec<&str> = command.args.iter().map(String::as_str).collect();
            let at = self.out.some(
                words
                    .iter()
                    .position(|w| *w == boneli_replica_toml::pod::RESET_NAME),
                "the reset's name",
            );
            let folders: Vec<String> = words[at + 4..].iter().map(|w| (*w).to_owned()).collect();
            let entries = self.list_scratch(id, command, folders.clone());
            (folders, entries)
        });
        let started = Instant::now();
        let result = self.pod.exec(id, command, limits);
        let millis = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let ended = Instant::now();
        if let Some((folders, entries)) = listed {
            let mut scratch = self.scratch.lock().unwrap_or_else(PoisonError::into_inner);
            scratch.push(ScratchListing {
                sandbox: id.as_str().to_owned(),
                folders,
                entries,
                reset_millis: millis,
            });
            let of_pod: Vec<u64> = scratch
                .iter()
                .filter(|l| l.sandbox == id.as_str())
                .map(|l| l.reset_millis)
                .collect();
            self.out.say(format!(
                "scratch reset {} of {}: {:.3} s, {:.3} s for the pod so far",
                of_pod.len(),
                id.as_str(),
                millis as f64 / 1_000.0,
                of_pod.iter().sum::<u64>() as f64 / 1_000.0
            ));
        }
        let data_step = self.seed_suffix.as_ref().is_some_and(|suffix| {
            command
                .environment
                .iter()
                .any(|(_, v)| v.ends_with(suffix.as_str()))
        });
        let seen = match &result {
            Ok(got) => Seen {
                what,
                data_step,
                millis,
                status: format!("{:?}", got.status),
                stdout: got.stdout.len(),
                stderr: got.stderr.len(),
                pod_peak: pod_peak(),
                ended,
            },
            Err(e) => Seen {
                what,
                data_step,
                millis,
                status: error_status(&self.out, e),
                stdout: 0,
                stderr: 0,
                pod_peak: pod_peak(),
                ended,
            },
        };
        let phase = self
            .pods
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id.as_str())
            .map(|(phase, _)| *phase);
        // R1 (ADR-077, D7): no output of a command in a pod where
        // checkout code runs, in redacted mode.
        let tails = !self.out.is_redacted() || phase == Some(Phase::Prepare);
        // A placement's appends are summed after the prepare, not printed
        // one by one: 127 of them for a 12 MB artifact.
        let quiet = self.quiet.load(Ordering::Relaxed);
        // The probe's writes are summed per pod (24 per write on Cal.diy).
        let summed = seen.what == "artifact append" || seen.what.starts_with("probe ");
        if !quiet && (!summed || seen.status != "Code(0)") {
            self.out.say(format!(
                "exec {}: {:.1} s, {}, stdout {} B, stderr {} B, pod memory.peak {} B (limits \
                 {} ms, {} B)",
                seen.what,
                millis as f64 / 1_000.0,
                seen.status,
                seen.stdout,
                seen.stderr,
                seen.pod_peak,
                limits.wall_ms,
                limits.output_bytes
            ));
        }
        if let Ok(got) = &result
            && self.jest
            && (seen.what.starts_with("baseline ") || seen.what.starts_with("single "))
        {
            let (kinds, counts) = guard_kinds(&got.stderr);
            let notice = String::from_utf8_lossy(&got.stderr)
                .matches(JEST_FORCE_EXIT)
                .count();
            let kinds = if self.out.is_measuring() {
                kinds.values().sum::<usize>().to_string()
            } else {
                format!("{kinds:?}")
            };
            self.out.say(format!(
                "{}: workers the guard counted force-exited {}, restarted for memory {}, \
                 the slowest exit in a restart and at the end {:?} ms, jest's force-exit \
                 notice {notice} time(s), guard messages by kind {kinds}",
                seen.what, counts.forced, counts.restarted, counts.slowest
            ));
            self.forced
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((seen.what.clone(), counts, notice));
        }
        if let Ok(got) = &result
            && !quiet
            && tails
            && got.status != ExitStatus::Code(0)
            && !seen.what.starts_with("pg_isready")
        {
            self.out.say(output_tails(&self.out, &seen.what, got));
        }
        if let Ok(got) = &result
            && quiet
            && !self.out.is_redacted()
            && let Some(block) = quiet_block(&seen.what, got)
        {
            self.out.say(block.trim_end_matches('\n'));
        }
        if let (Ok(got), Some(dir)) = (&result, std::env::var_os(KEEP)) {
            let n = self
                .seen
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len();
            let name = seen.what.replace(|c: char| !c.is_ascii_alphanumeric(), "-");
            let dir = Path::new(&dir);
            for (kind, bytes) in [("stdout", &got.stdout), ("stderr", &got.stderr)] {
                let path = dir.join(format!("{n:03}-{name}.{kind}"));
                self.out
                    .must(fs::write(&path, bytes), &path.display().to_string());
            }
        }
        if seen.what == "server lock" || seen.what == "server check" || seen.what == "session end" {
            let stdout = result
                .as_ref()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
                .unwrap_or_default();
            let mut locks = self.locks.lock().unwrap_or_else(PoisonError::into_inner);
            locks.push((id.as_str().to_owned(), seen.what.clone(), millis, stdout));
            let of_pod: u64 = locks
                .iter()
                .filter(|l| l.0 == id.as_str())
                .map(|l| l.2)
                .sum();
            self.out.say(format!(
                "{} of {}: {:.3} s, {:.3} s for the pod's server execs so far (ADR-092, ADR-094)",
                seen.what,
                id.as_str(),
                millis as f64 / 1_000.0,
                of_pod as f64 / 1_000.0
            ));
        }
        // Start to healthy (#330): the adapter runs nothing but the health
        // command in a service's container between the start and its first
        // passing try, so the first exec there that exits 0 is that try.
        if let Ok(got) = &result
            && got.status == ExitStatus::Code(0)
        {
            let mut started = self.started.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(at) = started
                .iter()
                .position(|s| s.0 == id.as_str() && s.1 == command.container.as_str())
            {
                let (_, _, at) = started.remove(at);
                let millis = u64::try_from(at.elapsed().as_millis()).unwrap_or(u64::MAX);
                self.healthy
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push((id.as_str().to_owned(), millis));
                self.out.say(format!(
                    "start to healthy of {}: {:.3} s ({})",
                    id.as_str(),
                    millis as f64 / 1_000.0,
                    seen.what
                ));
            }
        }
        if let Ok(got) = &result
            && seen.what.starts_with("cat")
        {
            *self.report.lock().unwrap_or_else(PoisonError::into_inner) = got.stdout.clone();
        }
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(seen);
        result
    }

    fn start(&self, id: &SandboxId, command: &Command) -> Result<(), SandboxError> {
        let at = Instant::now();
        let result = self.pod.start(id, command);
        if result.is_ok() {
            self.started
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((
                    id.as_str().to_owned(),
                    command.container.as_str().to_owned(),
                    at,
                ));
        }
        result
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
        let started = Instant::now();
        let layer = self.pod.seal(id, paths);
        let charge = layer.as_ref().ok().and_then(|l| self.pod.layer_charge(l));
        self.out.say(format!(
            "seal of {} path(s): {:.1} s, {}, charged {charge:?} B",
            paths.len(),
            started.elapsed().as_secs_f64(),
            if layer.is_ok() { "ok" } else { "failed" }
        ));
        if let Some(charge) = charge {
            self.charges
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(charge);
        }
        layer
    }

    fn release(&self, layer: &LayerRef) -> Result<(), SandboxError> {
        self.pod.release(layer)
    }

    fn destroy(&self, id: &SandboxId) -> Result<(), SandboxError> {
        let known = self
            .pods
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id.as_str());
        if let Some((phase, cgroup)) = known
            && !self.quiet.load(Ordering::Relaxed)
        {
            self.out.say(format!(
                "pod {} ({phase:?}) memory.peak {} B",
                id.as_str(),
                cgroup.as_deref().map_or(0, peak_of)
            ));
        }
        self.pod.destroy(id)
    }
}

/// One connection of an artifact fetch (ADR-070, D3): its host, when it
/// was dialed, the bytes read from it and when the last of them arrived.
#[derive(Clone)]
struct Hop {
    host: String,
    dialed: Instant,
    bytes: u64,
    last: Option<Instant>,
}

/// The runner's real dial (`TlsDial`), with every connection's bytes and
/// time kept: what the fetch of each artifact cost.
struct CountingDial {
    inner: Box<dyn Dial>,
    hops: Arc<Mutex<Vec<Hop>>>,
}

impl Dial for CountingDial {
    fn dial(&self, host: &str, port: u16, deadline: Instant) -> io::Result<Box<dyn Stream>> {
        let dialed = Instant::now();
        let stream = self.inner.dial(host, port, deadline)?;
        let mut hops = self.hops.lock().unwrap_or_else(PoisonError::into_inner);
        hops.push(Hop {
            host: host.to_owned(),
            dialed,
            bytes: 0,
            last: None,
        });
        Ok(Box::new(Counted {
            inner: stream,
            hops: Arc::clone(&self.hops),
            at: hops.len() - 1,
        }))
    }
}

/// A connection of [`CountingDial`].
struct Counted {
    inner: Box<dyn Stream>,
    hops: Arc<Mutex<Vec<Hop>>>,
    at: usize,
}

impl Read for Counted {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            let mut hops = self.hops.lock().unwrap_or_else(PoisonError::into_inner);
            hops[self.at].bytes += n as u64;
            hops[self.at].last = Some(Instant::now());
        }
        Ok(n)
    }
}

impl Write for Counted {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl Transport for Counted {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_write_timeout(timeout)
    }
}

impl IdleCheck for Counted {
    fn is_idle(&mut self) -> io::Result<Option<bool>> {
        self.inner.is_idle()
    }
}

/// The fetch, from its connections: each with its bytes and the time
/// from its dial to its last byte, and the whole from the first dial to
/// the last byte.
fn fetch_summary(hops: &[Hop]) -> String {
    let mut out: Vec<String> = hops
        .iter()
        .map(|h| {
            let ms = h
                .last
                .map_or(0.0, |l| l.duration_since(h.dialed).as_secs_f64() * 1_000.0);
            format!("{} {} B in {ms:.0} ms", h.host, h.bytes)
        })
        .collect();
    if let (Some(first), Some(last)) = (hops.first(), hops.iter().filter_map(|h| h.last).max()) {
        out.push(format!(
            "{:.0} ms in all",
            last.duration_since(first.dialed).as_secs_f64() * 1_000.0
        ));
    }
    out.join(", ")
}

/// The placement's execs among `seen` (ADR-070, D4): the start, the
/// appends and the read-back, each kind's count, sum and slowest.
fn placement_summary(seen: &[Seen]) -> String {
    ["artifact start", "artifact append", "artifact read-back"]
        .iter()
        .map(|kind| {
            let of: Vec<u64> = seen
                .iter()
                .filter(|s| s.what == *kind)
                .map(|s| s.millis)
                .collect();
            format!(
                "{kind} {} exec(s), {:.2} s in all, slowest {:.3} s",
                of.len(),
                of.iter().sum::<u64>() as f64 / 1_000.0,
                of.iter().max().copied().unwrap_or(0) as f64 / 1_000.0
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// The data steps among `seen`, the execs of one `open`: each by name
/// and time, and their sum in milliseconds.
fn data_steps(seen: &[Seen]) -> (String, u64) {
    let steps: Vec<&Seen> = seen.iter().filter(|s| s.data_step).collect();
    let sum = steps.iter().map(|s| s.millis).sum();
    let each = steps
        .iter()
        .map(|s| format!("{} {:.1} s", s.what, s.millis as f64 / 1_000.0))
        .collect::<Vec<_>>()
        .join(", ");
    (each, sum)
}

pub(crate) type Pods =
    ReplicaPods<OciImageStore, Recorder, boneli_data_postgres::PostgresData<LinuxSandbox>>;

/// The sealed layers as [`sealed`] counts them.
pub(super) struct Sealed {
    /// Every file and symlink, and every directory above one once.
    pub(super) nodes: u64,
    /// 17 bytes, the path and the data or link target per file or symlink.
    pub(super) bytes: u64,
    /// The files and symlinks.
    pub(super) files: u64,
    /// The regular files' data, each rounded up to a 4 KiB page: what the
    /// install's tree took of the prepare pod's workspace tmpfs, which
    /// keeps a file in whole pages.
    pub(super) pages: u64,
    /// The files and symlinks named `wanted`, wherever they lie: from
    /// the layer root, and on the host.
    found: Vec<(PathBuf, PathBuf)>,
}

/// The regular files of the sealed layers under `layers` by the bytes of
/// their blocks, as the seal's extent charge tells them apart (ADR-064,
/// D1): of one block; up to [`FIEMAP_ABOVE_BYTES`], charged the most
/// extents their blocks can form, which is printed with what FIEMAP counts
/// for them now that the layer is on disk; above it, counted with FIEMAP.
/// Within those, files are also printed up to 16 KiB, 64 KiB and 1 MiB.
fn extent_classes(out: &Out, layers: &Path) {
    let edges = [
        ONE_EXTENT_BYTES,
        16_384,
        65_536,
        FIEMAP_ABOVE_BYTES,
        1 << 20,
        u64::MAX,
    ];
    let mut classes = [(0_u64, 0_u64); 6];
    let (mut unasked, mut counted, mut asked) = (0_u64, 0_u64, 0_u64);
    let mut pending: Vec<PathBuf> = vec![layers.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in out.must(fs::read_dir(&dir), "a sealed directory") {
            let path = out.must(entry, "an entry").path();
            let meta = out.must(fs::symlink_metadata(&path), "lstat");
            if meta.is_dir() {
                pending.push(path);
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            let b = meta.blocks() * 512;
            let class = edges
                .iter()
                .position(|e| b <= *e)
                .unwrap_or(edges.len() - 1);
            classes[class].0 += 1;
            classes[class].1 += b;
            if b <= ONE_EXTENT_BYTES {
                continue;
            }
            let file = out.must(fs::File::open(&path), "open a sealed file");
            let extents = out
                .must(
                    boneli_sys::fs::extent_count(std::os::fd::AsFd::as_fd(&file)),
                    "fiemap",
                )
                .unwrap_or(1);
            if b <= FIEMAP_ABOVE_BYTES {
                unasked += (most_extents(b) - 1) * 512;
                counted += extents.saturating_sub(1) * 512;
            } else {
                asked += extents.saturating_sub(1) * 512;
            }
        }
    }
    out.say(format!(
        "sealed files by bytes of blocks, (count, bytes) up to {edges:?}: {classes:?}; extent \
         charge up to {FIEMAP_ABOVE_BYTES} B: {unasked} B unasked, {counted} B by FIEMAP; \
         above: {asked} B (ADR-064)"
    ));
}

/// The nodes and bytes of the sealed layers under `layers`, counted as
/// the seal's walk counts them (ADR-057, D1; ADR-042, D5), and the
/// files named `wanted`. Its own failures name the layer directory only.
pub(super) fn sealed(layers: &Path, wanted: Option<&str>) -> Sealed {
    let out = Out::plain();
    let (mut nodes, mut bytes, mut files, mut pages) = (0_u64, 0_u64, 0_u64, 0_u64);
    let mut found = Vec::new();
    for layer in out.must(fs::read_dir(layers), "the layer directory") {
        let root = out.must(layer, "a layer").path();
        let mut pending: Vec<PathBuf> = vec![root.clone()];
        let mut counted: BTreeSet<PathBuf> = BTreeSet::new();
        counted.insert(root.clone());
        while let Some(dir) = pending.pop() {
            for entry in out.must(fs::read_dir(&dir), "a sealed directory") {
                let entry = out.must(entry, "an entry");
                let path = entry.path();
                let meta = out.must(fs::symlink_metadata(&path), "lstat");
                if meta.is_dir() {
                    pending.push(path);
                    continue;
                }
                let rel = out.must(path.strip_prefix(&root), "beneath the layer");
                let data = if meta.file_type().is_symlink() {
                    out.must(fs::read_link(&path), "a link").as_os_str().len() as u64
                } else {
                    pages += meta.size().div_ceil(4096) * 4096;
                    meta.size()
                };
                files += 1;
                if wanted.is_some_and(|name| entry.file_name() == name) {
                    found.push((rel.to_path_buf(), path.clone()));
                }
                nodes += 1;
                bytes += 17 + rel.as_os_str().len() as u64 + data;
                let mut up = path.parent();
                while let Some(d) = up {
                    if !counted.insert(d.to_path_buf()) {
                        break;
                    }
                    nodes += 1;
                    up = d.parent();
                }
            }
        }
    }
    Sealed {
        nodes,
        bytes,
        files,
        pages,
        found,
    }
}

fn df(out: &Out, when: &str, paths: &[&Path]) {
    for flag in ["-h", "-i"] {
        let got = out.must(
            std::process::Command::new("df")
                .arg(flag)
                .args(paths)
                .output(),
            "df",
        );
        out.say(format!(
            "df {flag} {when}:\n{}",
            String::from_utf8_lossy(&got.stdout).trim_end()
        ));
    }
}

fn outcome_counts(cases: &[TestCase]) -> [usize; 4] {
    let mut n = [0; 4];
    for c in cases {
        n[match c.outcome {
            CaseOutcome::Passed => 0,
            CaseOutcome::Failed => 1,
            CaseOutcome::Errored => 2,
            CaseOutcome::Skipped => 3,
        }] += 1;
    }
    n
}

/// The first `cap` failed or errored cases of `run`, one line each, and
/// how many were left out. `Debug` quotes the names, so a name with a
/// newline or a control character stays on its line.
pub(crate) fn failed_cases(run: &SuiteRun, cap: usize) -> (Vec<String>, usize) {
    let mut failed = run
        .cases
        .iter()
        .filter(|c| matches!(c.outcome, CaseOutcome::Failed | CaseOutcome::Errored));
    let named: Vec<String> = failed
        .by_ref()
        .take(cap)
        .map(|c| format!("{:?} {:?} {:?}", c.outcome, c.file, c.name))
        .collect();
    (named, failed.count())
}

/// Per suite: status and counts, and the failed or errored cases (at most
/// 100 per suite) with their files; never a failure's text. In redacted
/// mode a failed or errored case of a marked file is no line of its own
/// but counted in one line per suite (R3, ADR-077 D7).
pub(super) fn summary(out: &Out, report: &TestReport) -> String {
    let mut text = format!("green {}", report.green);
    for r in &report.runs {
        let [p, f, e, s] = outcome_counts(&r.cases);
        let files: BTreeSet<&str> = r.cases.iter().map(|c| c.file.as_str()).collect();
        text.push_str(&format!(
            "\n  suite {} {:?}: {} cases in {} files: passed {p}, failed {f}, errored {e}, \
             skipped {s}; refusals {} kind(s), complete {}",
            r.suite,
            r.status,
            r.cases.len(),
            files.len(),
            r.refusals.entries.len(),
            r.refusals.complete
        ));
        let red: Vec<&TestCase> = r
            .cases
            .iter()
            .filter(|c| matches!(c.outcome, CaseOutcome::Failed | CaseOutcome::Errored))
            .collect();
        let (marked, plain): (Vec<&TestCase>, Vec<&TestCase>) =
            red.iter().partition(|c| out.is_marked_file(&c.file));
        for c in plain.iter().take(100) {
            text.push_str(&format!("\n    {:?} {:?} {:?}", c.outcome, c.file, c.name));
        }
        if out.is_redacted() {
            let marked_files: BTreeSet<&str> = marked.iter().map(|c| c.file.as_str()).collect();
            text.push_str(&format!(
                "\n    {} failed or errored case(s) in {} marked file(s)",
                marked.len(),
                marked_files.len()
            ));
        }
    }
    text
}

/// The pod's version of each package, by its directory from the
/// workspace root.
fn versions(out: &Out, pods: &Pods, pod: &ReplicaPodId, packages: &[&str]) -> String {
    packages
        .iter()
        .map(|dir| {
            let v = exec_in(
                out,
                pods,
                pod,
                "app",
                "/usr/local/bin/node",
                &[
                    "-p",
                    &format!("require('/workspace/{dir}/package.json').version"),
                ],
            );
            let name = dir.rsplit_once("node_modules/").map_or(*dir, |(_, n)| n);
            format!("{name} {v}")
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Prints one line per installed copy of execa: its directory from the
/// workspace root and its version. Links are not followed, so a copy
/// counts once, where the install put it.
const EXECA_COPIES: &str = "PATH=/usr/bin:/bin; cd /workspace && \
     find . -path '*/node_modules/execa/package.json' -type f | sort | \
     while read -r p; do \
     v=$(/usr/local/bin/node -p 'require(process.argv[1]).version' \"$p\") || exit 1; \
     p=${p#./}; printf '%s %s\\n' \"${p%/package.json}\" \"$v\"; done";

/// Every copy of execa in the pod as (directory, version), printed; on a
/// redacted replica the versions and how many copies each has.
fn execa_copies(out: &Out, pods: &Pods, pod: &ReplicaPodId) -> Vec<(String, String)> {
    let listed = exec_in(out, pods, pod, "app", "/bin/sh", &["-c", EXECA_COPIES]);
    let copies: Vec<(String, String)> = listed
        .lines()
        .filter_map(|line| line.rsplit_once(' '))
        .map(|(dir, version)| (dir.to_owned(), version.to_owned()))
        .collect();
    out.check(copies.len() == listed.lines().count(), || {
        "the listing of execa's copies".to_owned()
    });
    if out.is_redacted() {
        let mut versions: BTreeMap<&str, usize> = BTreeMap::new();
        for (_, version) in &copies {
            *versions.entry(version).or_default() += 1;
        }
        out.say(format!("copies of execa by version: {versions:?}"));
    } else {
        out.say(format!("copies of execa: {copies:?}"));
    }
    copies
}

/// This platform's exclusion arguments of a suite (ADR-058, D5).
fn exclusions(suite: &Suite, arch: Arch) -> Vec<String> {
    suite.exclude[usize::from(arch == Arch::Arm64)]
        .iter()
        .map(|t| t.literal().unwrap_or_default())
        .collect()
}

/// Plants `probe.file` in the pod and runs its suite's baseline on this
/// platform on that file alone, exclusions included, with the report at
/// [`PROBE_REPORT`] and the suite's literal variables (ADR-071, D3). The
/// file filter goes after the baseline's own arguments and before the
/// exclusions, where vitest reads `--exclude` after a file filter
/// (ADR-058, D5). The verdict of the suite alone must be `NoReport`
/// because the exit status and the report disagree: every case passed,
/// only the rejections failed the run. A probe vitest did not collect, or
/// whose rejections did not fire, fails here. The file and the report are
/// removed afterwards. With `frame` the file also holds
/// [`PROBE_FRAME_CASE`] (ADR-090, D3), and each probe error must be in the
/// printed lines.
fn rejection_probe(
    out: &Out,
    pods: &Pods,
    pod: &ReplicaPodId,
    loaded: &Config,
    arch: Arch,
    probe: Probe,
    frame: bool,
) {
    let suite = out.some(
        loaded.tests.suites.iter().find(|s| s.name == probe.suite),
        &format!("suite {}", probe.suite),
    );
    let values = Values {
        junit: Some(PROBE_REPORT.to_owned()),
        ..Values::default()
    };
    let argv = suite.baseline_on(arch);
    let mut args: Vec<String> = argv
        .args
        .iter()
        .map(|a| out.must(a.render(&values), "a baseline argument renders"))
        .collect();
    args.insert(suite.baseline.args.len(), probe.file.to_owned());
    let mut command = vec![argv.program.clone()];
    command.extend(args);
    let mut environment = literal_environment(suite);
    environment.push(("NO_COLOR".to_owned(), "1".to_owned()));
    let mut script_args = vec![
        format!("/workspace/{}", probe.file),
        if frame {
            format!("{PROBE_SOURCE}{PROBE_FRAME_CASE}")
        } else {
            PROBE_SOURCE.to_owned()
        },
        PROBE_REPORT.to_owned(),
    ];
    script_args.extend(command);
    let got = sh_in_pod(
        out,
        pods,
        pod,
        &environment,
        "f=$1 src=$2 report=$3; shift 3; mkdir -p \"${f%/*}\" && printf '%s' \"$src\" >\"$f\" \
         || exit 99; rm -f \"$report\"; \"$@\" >/tmp/probe.out 2>&1; s=$?; \
         grep -E 'Test Files|Tests  |Errors  |Unhandled|originated in|boneli probe' \
         /tmp/probe.out | head -n 40; rm -f /tmp/probe.out; exit $s",
        &script_args,
    );
    let lines = String::from_utf8_lossy(&got.stdout).trim_end().to_owned();
    let report = sh_in_pod(
        out,
        pods,
        pod,
        &[],
        "cat -- \"$1\"; s=$?; rm -f -- \"$1\" \"$2\"; rmdir -- \"${2%/*}\"; exit $s",
        &[
            PROBE_REPORT.to_owned(),
            format!("/workspace/{}", probe.file),
        ],
    );
    let bytes = (report.status == ExitStatus::Code(0)).then_some(report.stdout);
    // What the report holds: the probe's two cases, both passed, and no
    // case of another file. Without it the verdict below could be
    // `NoReport` for a report that was never written.
    let cases = bytes
        .as_deref()
        .map(|b| junit::read(b, loaded.tests.report_bytes));
    let mut tests = loaded.tests.clone();
    tests.suites.retain(|s| s.name == probe.suite);
    let verdict = verdict::baseline(
        &tests,
        vec![SuiteOutput {
            suite: probe.suite.to_owned(),
            status: got.status,
            report: bytes,
            refusals: Refusals::none(),
            output: String::new(),
        }],
    );
    out.say(format!(
        "rejection probe {} in suite {} on {}: {:?}, {}\n{lines}",
        probe.file,
        probe.suite,
        platform(),
        got.status,
        match &verdict {
            Ok(r) => summary(out, r),
            Err(e) => out.error(e),
        }
    ));
    let cases = match cases {
        Some(Ok(cases)) => cases,
        Some(Err(e)) => out.fail(format!("the rejection probe's report: {e}")),
        None => out.fail("the rejection probe wrote no report"),
    };
    let shown: Vec<(&str, &str, CaseOutcome)> = cases
        .iter()
        .map(|c| (c.file.as_str(), c.name.as_str(), c.outcome))
        .collect();
    let expected = if frame { 3 } else { 2 };
    out.check(cases.len() == expected, || {
        format!("the rejection probe's cases: {shown:?}")
    });
    if frame {
        for error in [
            "boneli probe: unhandled rejection",
            "boneli probe: vi.waitFor timed out",
            "boneli probe: animation frame",
        ] {
            out.check(lines.contains(error), || {
                format!("the rejection probe printed no `{error}`:\n{lines}")
            });
        }
    }
    out.check(
        cases
            .iter()
            .all(|c| c.file == probe.file && c.outcome == CaseOutcome::Passed),
        || format!("the rejection probe's cases: {shown:?}"),
    );
    out.check(
        got.status == ExitStatus::Code(loaded.tests.failure_exit),
        || format!("the rejection probe's exit: {:?}", got.status),
    );
    out.check(
        matches!(&verdict, Err(ReplicaError::NoReport { detail, .. }) if detail.contains("disagree")),
        || match &verdict {
            Ok(r) => format!("the rejection probe: {}", summary(out, r)),
            Err(e) => format!("the rejection probe: {}", out.error(e)),
        },
    );
}

/// A shipped replica prepared as its acceptance and the pod-order
/// measurement (#285) use it: the configuration loaded, the repository at
/// its pinned commit, the images pulled, the install through the egress
/// and the seal, with every check of the prepare.
pub(crate) struct Shipped {
    // Fields drop in this order: the egress and the pods first, the
    // scratch directory they live in last.
    pub(crate) egress: Egress,
    pub(crate) pods: Arc<Pods>,
    pub(crate) recorder: Arc<Recorder>,
    pub(crate) git: Arc<GitCli>,
    pub(crate) checkout: CheckoutId,
    pub(crate) workspace: WorkspaceBytes,
    pub(crate) prepared: PreparedId,
    pub(crate) loaded: Config,
    pub(crate) arch: Arch,
    /// The runner paths (ADR-065, D2) through the port.
    pub(crate) runner_paths: Vec<String>,
    /// The excluded files (ADR-065, D7) through the port.
    pub(crate) excluded_files: Vec<ExcludedFiles>,
    pub(crate) scratch: Scratch,
}

/// The shipped configuration `file` fetched, pulled, prepared through the
/// egress and sealed, each step checked and printed through `out`;
/// `sealed_file` is a file the sealed layers must hold exactly once, with
/// its SHA-256 per platform. In redacted mode the checkout's marked files
/// are listed before anything runs (ADR-077, D7). The prepared layer is
/// the caller's to release.
pub(crate) fn shipped(file: &str, sealed_file: Option<SealedFile>, out: Arc<Out>) -> Shipped {
    let text = config_text(&out, file);
    shipped_text(&text, sealed_file, ArtifactTimeouts::default(), out)
}

/// [`shipped`] on a configuration's text: a shipped one with what a
/// measurement adds to it, with its own limits for the artifacts (#292).
pub(crate) fn shipped_text(
    text: &str,
    sealed_file: Option<SealedFile>,
    timeouts: ArtifactTimeouts,
    out: Arc<Out>,
) -> Shipped {
    let config = operator(text);
    let loaded = out.must(
        load(&config, &LoadPolicy::default()),
        "the configuration loads",
    );
    let repository = out.some(loaded.repository.clone(), "a pinned repository");
    let arch = if platform() == "linux/arm64" {
        Arch::Arm64
    } else {
        Arch::Amd64
    };
    out.say(format!(
        "{} {} at {}; configuration {} B; {}; kernel {}; {} CPU(s)",
        loaded.name,
        repository.url,
        repository.commit,
        text.len(),
        platform(),
        fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap_or_default()
            .trim(),
        std::thread::available_parallelism().map_or(0, |n| n.get())
    ));
    let scratch = Scratch::new(&loaded.name);
    df(&out, "before", &[&scratch.path(""), Path::new("/tmp")]);

    // The checkout, as the runner fetches a base commit.
    let git = out.must(
        GitCli::open(GitCliConfig {
            git: host_git(&out),
            root: scratch.path("git"),
            transports: Transports::Https,
            max_workspace_nodes: DEFAULT_MAX_NODES,
            credentials: None,
        }),
        "GitCli",
    );
    let commit = out.must(CommitSha::parse(&repository.commit), "a commit");
    let checkout = out.must(
        out.timed("fetch at the pinned commit (depth 1)", || {
            git.fetch_base(&RepoUrl::new(repository.url.clone()), &commit)
        }),
        "fetch",
    );
    let workspace = WorkspaceBytes::new(out.must(git.snapshot(&checkout), "the snapshot"));
    out.say(format!("the checkout's workspace: {} B", workspace.len()));
    if out.is_redacted() {
        let marked = out.must(Marked::of_workspace(&workspace), "the marked files");
        out.say(format!(
            "files marked `@license Enterprise` in the checkout: {} (ADR-077, D7)",
            marked.len()
        ));
        out.marked(|m| *m = marked);
    }

    let shim = shim_copy(&scratch);
    let store = image_store(&scratch);
    pull_images(
        &store,
        loaded
            .containers
            .iter()
            .map(|c| (c.image.as_str(), c.digest.as_str())),
    );
    let linux = linux_sandbox(&scratch, &store, shim);
    let data = loaded.data.as_ref();
    let recorder = Arc::new(Recorder {
        pod: Arc::clone(&linux),
        out: Arc::clone(&out),
        quiet: AtomicBool::new(false),
        jest: loaded.tests.suites.iter().any(|s| {
            s.baseline
                .args
                .iter()
                .filter_map(|a| a.literal())
                .any(|a| a.ends_with("/jest/bin/jest.js"))
        }),
        suites: Named::of(&loaded),
        seen: Mutex::new(Vec::new()),
        pods: Mutex::new(BTreeMap::new()),
        forced: Mutex::new(Vec::new()),
        report: Mutex::new(Vec::new()),
        charges: Mutex::new(Vec::new()),
        artifacts: loaded
            .prepare
            .artifacts
            .iter()
            .map(|a| a.destination.clone())
            .collect(),
        seed_suffix: data.map(|d| format!("/{}", d.seed_database)),
        home: Named::of(&loaded)
            .iter()
            .flat_map(|n| n.environment.iter())
            .find(|(k, _)| k == "HOME")
            .map(|(_, v)| v.clone()),
        scratch: Mutex::new(Vec::new()),
        locks: Mutex::new(Vec::new()),
        started: Mutex::new(Vec::new()),
        healthy: Mutex::new(Vec::new()),
        checks: loaded
            .checks
            .declared()
            .map(|(check, spec)| {
                let argv = std::iter::once(spec.run.program.clone())
                    .chain(spec.run.args.iter().filter_map(|a| a.literal()))
                    .collect();
                (check.to_string(), argv)
            })
            .collect(),
    });
    // The runner's own dial for the artifacts (ADR-070, D3), counted.
    let hops = Arc::new(Mutex::new(Vec::new()));
    let mut parts = parts(Arc::clone(&recorder), &linux, &store);
    parts.artifacts = Some(ArtifactFetch {
        dial: Box::new(CountingDial {
            inner: dial(),
            hops: Arc::clone(&hops),
        }),
        timeouts,
    });
    let pods: Pods = out.must(ReplicaPods::new(parts), "the parts");
    let mut held = Held {
        pods: &pods,
        out: Some(&out),
        open: Vec::new(),
        prepared: Vec::new(),
    };

    // Prepare: the install through the egress, then the seal of every
    // `node_modules` the install made.
    let allow = out.must_replica(pods.egress(&config), "the egress allowlist");
    let egress = Egress::start(
        &named_binary(EGRESS_VAR, EGRESS_BUILD),
        &scratch,
        // Its own runtime-directory name, apart from the fixture's
        // `replica` when both run in one process.
        &format!("replica-{}", loaded.name),
        &allow,
    );
    let prepared = match out.timed("prepare (install through the egress, seal)", || {
        pods.prepare(&config, &workspace, Some(egress.broker()))
            .result
    }) {
        Ok(prepared) => prepared,
        Err(e) => {
            // The egress's side of a failed install: its connection log and
            // its stderr, whole.
            for file in ["egress.log", "egress.err"] {
                let text = fs::read_to_string(scratch.path(file)).unwrap_or_default();
                out.say(egress_file(&out, file, &text));
            }
            out.say(format!(
                "artifact placement so far: {}",
                placement_summary(&recorder.seen())
            ));
            out.fail(format!("prepare: {}", out.error(&e)))
        }
    };
    held.prepared.push(prepared.clone());
    // The artifacts of this platform: fetched on the runner, then placed
    // before the first step (ADR-070, D3 and D4).
    let hops = hops.lock().unwrap_or_else(PoisonError::into_inner).clone();
    for a in &loaded.prepare.artifacts {
        out.say(format!(
            "artifact {} on {}: {:?}",
            a.name,
            platform(),
            a.source_on(arch).map(|s| (s.url.to_string(), s.bytes))
        ));
    }
    out.say(format!(
        "artifact fetch: {} connection(s): {}",
        hops.len(),
        fetch_summary(&hops)
    ));
    out.say(format!(
        "artifact placement: {}",
        placement_summary(&recorder.seen())
    ));
    let placed = loaded
        .prepare
        .artifacts
        .iter()
        .filter(|a| a.source_on(arch).is_some())
        .count();
    let read_back = recorder
        .seen()
        .iter()
        .filter(|s| s.what == "artifact read-back")
        .count();
    out.check(read_back == placed, || {
        format!("one read-back per artifact of this platform: {read_back} of {placed}")
    });
    // The runner paths (ADR-065, D2) through the port: the declared ones,
    // those the suite commands name and the code checks' (ADR-075, D1).
    let runner_paths: Vec<String> = out
        .must_replica(pods.runner_paths(&prepared), "the runner paths")
        .iter()
        .map(|p| p.as_str().to_owned())
        .collect();
    let loaded_paths: Vec<String> = loaded
        .runner_paths()
        .iter()
        .map(|p| p.as_str().to_owned())
        .collect();
    out.check(runner_paths == loaded_paths, || {
        format!("runner paths {runner_paths:?} against {loaded_paths:?}")
    });
    // The excluded files (ADR-065, D7) through the port: this platform's
    // lists, which are exactly the files the baseline must not report.
    let excluded_files = out.must_replica(pods.excluded_files(&prepared), "the excluded files");
    out.check(excluded_files == loaded.tests.excluded_files(arch), || {
        "the excluded files through the port".to_owned()
    });
    let allowed = egress.records("allowed");
    let refused = egress.records("refused");
    let down: u64 = egress
        .records("close")
        .iter()
        .map(|r| Egress::field(r, "down").parse::<u64>().unwrap_or(0))
        .sum();
    let mut hosts: BTreeMap<String, usize> = BTreeMap::new();
    for r in &allowed {
        *hosts
            .entry(format!(
                "{}:{}",
                Egress::field(r, "host"),
                Egress::field(r, "port")
            ))
            .or_default() += 1;
    }
    out.say(format!(
        "egress allowed {} connection(s) {hosts:?}, refused {} {refused:?}, {down} bytes down",
        allowed.len(),
        refused.len()
    ));
    out.check(refused.is_empty(), || {
        format!("the egress refused {refused:?}")
    });
    out.check(hosts.keys().all(|h| allow.contains(h)), || {
        format!("{hosts:?} against {allow:?}")
    });
    // The pod never reached GitHub: the artifacts came from the runner.
    out.check(hosts.keys().all(|h| !h.contains("github")), || {
        format!("a GitHub host in the egress records: {hosts:?}")
    });
    let wanted = sealed_file.map(|(path, _)| path.rsplit('/').next().unwrap_or(path));
    let layer = sealed(&scratch.path("sandbox/layers"), wanted);
    let budget = loaded.prepare_limits.workspace_bytes + SEAL_METADATA_BUDGET;
    out.say(format!(
        "sealed {} nodes ({} files and symlinks) of at most {MAX_SEAL_NODES}, {} B of at most \
         {budget} B (ADR-057); file data in 4 KiB pages {} B of the prepare workspace's {} B",
        layer.nodes, layer.files, layer.bytes, layer.pages, loaded.prepare_limits.workspace_bytes
    ));
    out.check(
        layer.nodes <= MAX_SEAL_NODES as u64 && layer.bytes <= budget,
        || "the sealed layer is over ADR-057's caps".to_owned(),
    );
    let charges = recorder
        .charges
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    out.say(format!(
        "sealed layers charged {charges:?} B of disk, each of at most \
         {DEFAULT_LAYER_DISK_BUDGET} B (ADR-064)"
    ));
    out.check(
        !charges.is_empty() && charges.iter().all(|c| *c <= DEFAULT_LAYER_DISK_BUDGET),
        || format!("the disk charges {charges:?}"),
    );
    let disk = linux.layer_disk();
    out.say(format!(
        "sealed layers hold {} B of the {} B total layer disk budget (ADR-073); sealing {} B, \
         removing {} B",
        disk.kept, disk.budget, disk.sealing, disk.removing
    ));
    out.check(
        disk.budget == DEFAULT_TOTAL_LAYER_DISK_BUDGET
            && disk.kept <= DEFAULT_TOTAL_LAYER_DISK_BUDGET
            && (disk.sealing, disk.removing) == (0, 0),
        || "the total layer disk budget".to_owned(),
    );
    extent_classes(&out, &scratch.path("sandbox/layers"));
    if let Some((path, sha256)) = sealed_file {
        let at: Vec<&Path> = layer.found.iter().map(|(rel, _)| rel.as_path()).collect();
        out.say(format!("sealed files named like {path}: {at:?}"));
        out.check(at == [Path::new(path)], || {
            format!("exactly one, at {path}")
        });
        let bytes = out.must(fs::read(&layer.found[0].1), "read the sealed file");
        let got = super::hex(&Sha256::digest(&bytes));
        out.say(format!("sealed {path}: {} B, SHA-256 {got}", bytes.len()));
        out.check(got == sha256[usize::from(arch == Arch::Arm64)], || {
            format!("{path}: SHA-256 {got}")
        });
    }

    // The caller holds the prepared layer from here on.
    held.prepared.clear();
    drop(held);
    // The verifier holds its ports in `Arc`s (ADR-065, the adapter), and
    // the pod adapter is not `Sync` (its data factory is a boxed closure);
    // the driver runs on one thread.
    #[allow(clippy::arc_with_non_send_sync)]
    Shipped {
        egress,
        pods: Arc::new(pods),
        recorder,
        git: Arc::new(git),
        checkout,
        workspace,
        prepared,
        loaded,
        arch,
        runner_paths,
        excluded_files,
        scratch,
    }
}

/// The counts of a report's runs, summed: passed, failed, errored and
/// skipped.
fn counts(report: &TestReport) -> [usize; 4] {
    report
        .runs
        .iter()
        .map(|r| outcome_counts(&r.cases))
        .fold([0; 4], |a, b| {
            [a[0] + b[0], a[1] + b[1], a[2] + b[2], a[3] + b[3]]
        })
}

/// Whether a case name is one jest's `-t` cannot select alone in its
/// file: another case of the file has the same name ignoring case (jest
/// matches without case, ADR-077 D3), which includes an equal name.
fn collides(report: &TestReport, case: &TestCase) -> bool {
    let lower = case.name.to_lowercase();
    report
        .runs
        .iter()
        .flat_map(|r| &r.cases)
        .filter(|c| c.file == case.file && c.name.to_lowercase() == lower)
        .count()
        > 1
}

/// The shipped configuration `file` end to end: the fetch at its pinned
/// commit, the prepare through the egress, the seal, an offline Verify
/// pod, the baseline with its exclusions and their evidence, the data
/// copies per run when the replica has data and the single tests, with
/// what `checks` adds.
pub(super) fn end_to_end(file: &str, checks: &Checks) {
    let total = Instant::now();
    let out = Arc::new(if checks.redacted {
        Out::redacted()
    } else {
        Out::plain()
    });
    let out_ref: &Out = &out;
    let shipped = shipped(file, checks.sealed_file, Arc::clone(&out));
    let out = out_ref;
    let Shipped {
        egress,
        pods,
        recorder,
        git,
        checkout,
        workspace,
        prepared,
        loaded,
        arch,
        runner_paths,
        excluded_files,
        scratch,
    } = &shipped;
    let (pods, git): (&Pods, &GitCli) = (pods, git);
    let arch = *arch;
    let runner = checks.runner;
    out.check(loaded.data.is_some() == checks.data.is_some(), || {
        "the replica's data checks against the configuration's [data]".to_owned()
    });
    let listed_files: Vec<&str> = excluded_files
        .iter()
        .flat_map(|e| e.files.iter().map(RelativePath::as_str))
        .collect();
    out.check(listed_files == checks.unreported, || {
        format!("the excluded files {listed_files:?}")
    });
    out.say(format!(
        "excluded files on {}: {listed_files:?}",
        platform()
    ));
    // The data-step time of every `open`, in milliseconds.
    let mut opens: Vec<u64> = Vec::new();
    let mut held = Held {
        pods,
        out: Some(out),
        open: Vec::new(),
        prepared: vec![prepared.clone()],
    };

    // The code checks (ADR-075) through the port: none on a replica that
    // declares none, which then runs as before.
    let declared = out.must_replica(pods.code_checks(prepared), "the code checks");
    let loaded_checks: Vec<CodeCheck> = loaded.checks.declared().map(|(c, _)| c).collect();
    out.check(declared == loaded_checks, || {
        format!("the declared checks {declared:?}")
    });
    out.check(declared.is_empty() == checks.code_checks.is_none(), || {
        format!("the replica's probes against the declared checks {declared:?}")
    });
    // What each open wrote into the workspace, judged as the gates do
    // (ADR-079): in a first pod on the base, the main pod and the scratch
    // files' pod.
    let judge = Judge {
        pods,
        git,
        checkout,
        runner: out.must_replica(pods.runner_paths(prepared), "the runner paths"),
        seal: &loaded.prepare.seal,
        out,
    };
    judge.base_links();
    snapshot_shapes::counts(out, workspace);
    let mut first_added = OpenAdded::default();
    let mut first_outside = BTreeSet::new();
    let mut first_scratch = Vec::new();
    let mut first_open = |pod: &ReplicaPodId| {
        first_added = judge.check(pod, "the first base pod", workspace, &[], None);
        first_outside = open_check::outside_workspace(out, pods, pod, "the first base pod");
        first_scratch =
            recorder.scratch_of(&out.must_replica(pods.sandbox(pod), "the pod's sandbox"));
    };
    // Pod K: the checks on the base in a pod of their own, before the
    // main pod, whose runs must equal them. Without checks the first pod on
    // the base is a plain one.
    let pod_k = match &checks.code_checks {
        None => {
            out.say("no code checks");
            let pod = out.must_replica(
                out.timed("open (the first base pod)", || {
                    pods.open(prepared, Phase::Verify, workspace, vec![])
                }),
                "open the first base pod",
            );
            held.open.push(pod.clone());
            first_open(&pod);
            out.must_replica(
                out.timed("close (the first base pod)", || pods.close(&pod)),
                "close the first base pod",
            );
            held.open.clear();
            None
        }
        Some(_) => {
            out.say(format!("code checks {declared:?}"));
            code_checks::base_links(out, workspace, runner_paths);
            Some(code_checks::pod_k(
                out, pods, recorder, &mut held, prepared, workspace, &declared, first_open,
            ))
        }
    };
    // The probe's places (#281, ADR-080 D1), drawn from the checkout.
    let probe_places = checks
        .code_checks
        .as_ref()
        .map(|probes| code_checks::probe_places(out, git, checkout, loaded, runner_paths, probes));

    // An offline Verify pod: the services, the setup, the data steps and
    // the template when there is data; with code checks through
    // `open_checked`, as the fix gate's pods B and F.
    let mark = recorder.seen().len();
    let pod = match &pod_k {
        None => {
            let pod = out.must_replica(
                out.timed(
                    if checks.data.is_some() {
                        "open (PostgreSQL, health, setup, data steps, snapshot, sizing)"
                    } else {
                        "open (setup)"
                    },
                    || pods.open(prepared, Phase::Verify, workspace, vec![]),
                ),
                "open",
            );
            held.open.push(pod.clone());
            pod
        }
        Some(k) => {
            let (pod, runs) = out.must_replica(
                code_checks::open_checked(
                    out,
                    pods,
                    recorder,
                    &mut held,
                    prepared,
                    workspace,
                    "main pod",
                    &[],
                ),
                "open_checked (main pod)",
            );
            code_checks::assert_clean(out, &runs, &declared, "main pod");
            let statuses = |r: &[CodeCheckRun]| -> Vec<(CodeCheck, ExitStatus)> {
                r.iter().map(|r| (r.check, r.status)).collect()
            };
            out.check(statuses(&runs) == statuses(k), || {
                "the main pod's checks against pod K's".to_owned()
            });
            pod
        }
    };
    // M2 (ADR-079): the same open again, judged against the first one's
    // additions as the gate judges its later pods.
    let added = judge.check(&pod, "the main pod", workspace, &[], Some(&first_added));
    judge.same_paths(&first_added, &added);
    // Where the links no checkout holds lead (#321, ADR-121).
    unseen_links::check(&judge, &pod, &added);
    // Every path the main pod's open wrote: the export's additions and the
    // nodes it skips (ADR-089), for the replica's own check.
    let mut written: Vec<TreePath> = added
        .exported
        .iter()
        .cloned()
        .chain(added.skipped.iter().map(|n| n.path.clone()))
        .collect();
    written.sort();
    let outside = open_check::outside_workspace(out, pods, &pod, "the main pod");
    // M3 (ADR-089): each absent runner path the configuration lists, made a
    // FIFO and then an empty folder in the main pod, before any run, must be
    // refused by the gates' own judgement (R2); the pod is left as it was.
    out.timed("planted nodes the export skips", || {
        judge.planted_skipped_nodes(&pod, workspace, &loaded.tests.listed_runner_paths, &added)
    });
    // Names from a command in the pod or written by the open: counted only
    // on a redacted replica (ADR-077, D7, R1).
    let shown_max = if out.is_redacted() { 0 } else { 50 };
    // What the two base opens left before each of their resets (#299,
    // ADR-086), by entry with its SHA-256: printed, not asserted.
    let main_scratch =
        recorder.scratch_of(&out.must_replica(pods.sandbox(&pod), "the pod's sandbox"));
    for (n, (a, b)) in first_scratch.iter().zip(&main_scratch).enumerate() {
        let (a, b): (BTreeSet<&String>, BTreeSet<&String>) =
            (a.entries.iter().collect(), b.entries.iter().collect());
        out.say(format!(
            "scratch before reset {} of the two base opens: {} and {} entries, {} the same \
             (type, size, SHA-256, path), only in the first {} {:?}, only in the second {} {:?}",
            n + 1,
            a.len(),
            b.len(),
            a.intersection(&b).count(),
            a.difference(&b).count(),
            a.difference(&b).take(shown_max).collect::<Vec<_>>(),
            b.difference(&a).count(),
            b.difference(&a).take(shown_max).collect::<Vec<_>>()
        ));
    }
    out.say(format!(
        "scratch resets: {} in the first base pod ({:?} ms), {} in the main pod ({:?} ms)",
        first_scratch.len(),
        first_scratch
            .iter()
            .map(|l| l.reset_millis)
            .collect::<Vec<_>>(),
        main_scratch.len(),
        main_scratch
            .iter()
            .map(|l| l.reset_millis)
            .collect::<Vec<_>>()
    ));
    let differ: Vec<&String> = outside.symmetric_difference(&first_outside).collect();
    out.say(format!(
        "outside the workspace: {} entries in one base open and not in the other: {:?}",
        differ.len(),
        &differ[..differ.len().min(shown_max)]
    ));
    if let Some(probes) = &checks.code_checks {
        code_checks::after_open(out, pods, &pod, loaded, workspace, runner_paths, probes);
    }
    let setup_ms: u64 = recorder.seen()[mark..].iter().map(|s| s.millis).sum();
    out.say(format!(
        "the execs of this open: {:.1} s in all",
        setup_ms as f64 / 1_000.0
    ));
    if let Some(data_checks) = &checks.data {
        let data = out.some(loaded.data.as_ref(), "a [data] table");
        let (each, millis) = data_steps(&recorder.seen()[mark..]);
        out.say(format!(
            "data steps of this open: {each}; {:.1} s in all",
            millis as f64 / 1_000.0
        ));
        opens.push(millis);
        // The template against ADR-048's sizing rule, as the adapter read
        // it at the end of `open`: before any copy, the only database
        // besides the server's own.
        let maintenance = out.must(
            data.url.render(&Values {
                database: Some(data.maintenance_database.clone()),
                ..Values::default()
            }),
            "the maintenance database's URL",
        );
        // The main pod is locked (#324, ADR-092): it ran the lock once,
        // which printed the data directory, the state check after setup
        // once (#329, ADR-094) and the session end with its state check
        // once, and its one login role is the data role without
        // superuser. The data directory is readable by a superuser only,
        // so it comes from the lock.
        let locks = recorder.locks_of(&out.must_replica(pods.sandbox(&pod), "the pod's sandbox"));
        let kinds: Vec<&str> = locks.iter().map(|l| l.0.as_str()).collect();
        out.check(
            kinds == ["server lock", "server check", "session end"],
            || format!("the main pod's locks: {kinds:?}"),
        );
        let directory = locks[0].2.clone();
        let lock_millis: u64 = locks.iter().map(|l| l.1).sum();
        out.say(format!(
            "the main pod's lock, check after setup and session end: {:.3} s together (pass line \
             1.28 s, ADR-094 D5)",
            lock_millis as f64 / 1_000.0
        ));
        let roles = psql(
            out,
            pods,
            &pod,
            data_checks.psql,
            &maintenance,
            "SELECT rolname, rolsuper FROM pg_catalog.pg_roles WHERE rolcanlogin ORDER BY \
             rolname",
        );
        out.say(format!("login roles after the open: {roles:?}"));
        out.check(roles == "postgres|f", || {
            format!("the one login role (ADR-092, D2): {roles:?}")
        });
        let sizes = psql(
            out,
            pods,
            &pod,
            data_checks.psql,
            &maintenance,
            "SELECT datname || ' ' || pg_database_size(datname) || ' ' || \
             pg_size_bytes(current_setting('max_wal_size')) FROM pg_database \
             WHERE datname NOT IN ('postgres', 'template0', 'template1')",
        );
        let mut fields: Vec<&str> = sizes.split(' ').collect();
        out.check(fields.len() == 3, || format!("one template: {sizes:?}"));
        fields.push(&directory);
        let (size, wal) = (
            out.must(fields[1].parse::<u64>(), "a size"),
            out.must(fields[2].parse::<u64>(), "max_wal_size"),
        );
        let stat = exec_in(
            out,
            pods,
            &pod,
            data.container.as_str(),
            "/bin/sh",
            &["-c", "exec stat -f -c '%a %S' -- \"$1\"", "sh", fields[3]],
        );
        let (blocks, block) = out.some(stat.split_once(' '), "stat -f");
        let free =
            out.must(blocks.parse::<u64>(), "blocks") * out.must(block.parse::<u64>(), "bsize");
        let need = data.max_live_copies * size + wal;
        out.say(format!(
            "template {} {size} B; sizing rule (ADR-048): {free} B free in {}, need {} x {size} \
             + max_wal_size {wal} = {need} B",
            fields[0], fields[3], data.max_live_copies
        ));
        out.check(free >= need, || format!("{free} B free, {need} B needed"));
    }
    out.say(format!(
        "in the pod: node {}, {}",
        exec_in(
            out,
            pods,
            &pod,
            "app",
            "/usr/local/bin/node",
            &["--version"]
        ),
        versions(out, pods, &pod, checks.versions),
    ));

    // Which runner paths the pod's workspace holds: every one the
    // replica names as present must be there (its derivation, ADR-065
    // D2, against the pinned commit); the others are names that would
    // replace or join the configuration, absent at the commit.
    let mut args: Vec<&str> = vec![
        "-c",
        "for p; do [ -e \"/workspace/$p\" ] && echo \"$p\"; done; true",
        "sh",
    ];
    args.extend(runner_paths.iter().map(String::as_str));
    let held_paths = exec_in(out, pods, &pod, "app", "/bin/sh", &args);
    let held_paths: Vec<&str> = held_paths.lines().collect();
    out.say(format!(
        "runner paths {runner_paths:?}, in the pod {held_paths:?}"
    ));
    for path in checks.runner_present {
        out.check(held_paths.contains(path), || {
            format!("runner path {path} is not in the pod: {held_paths:?}")
        });
    }

    // The setup left the tracked tree as it was: the generated files and
    // the other outputs are ignored files.
    out.timed("export and diff against the commit", || {
        let id = out.must_replica(pods.sandbox(&pod), "the pod's sandbox");
        let exported = out.must(pods.sandbox_port().export(&id), "export");
        out.say(format!("the workspace after setup: {} B", exported.len()));
        let diff = out.must(git.diff(checkout, &exported), "diff");
        out.check(diff.is_empty(), || {
            let text = String::from_utf8_lossy(&diff);
            if out.is_redacted() {
                format!(
                    "the setup changed the tree: {} B of diff in {} file(s) (withheld)",
                    diff.len(),
                    text.matches("diff --git ").count()
                )
            } else {
                format!(
                    "the setup changed the tree:\n{}",
                    String::from_utf8_lossy(&diff[..diff.len().min(8_000)])
                )
            }
        });
    });

    // What this platform's exclusions keep out (ADR-058, D5). The run does
    // not report an excluded file, so the runner's listing counts it: the
    // files each value keeps out of the suite's own file list (vitest
    // imports no file to list it, so a file that cannot load is counted
    // too), which must be at least one, since a value that matches nothing
    // excludes nothing; and for vitest the cases, by a static parse of the
    // files, printed only.
    let mut excluded = 0_usize;
    let mut exclusion_runs: Vec<Excluding> = Vec::new();
    let files_only: &[&str] = match runner {
        Runner::Vitest => &["--filesOnly"],
        Runner::Jest => &[],
    };
    for suite in &loaded.tests.suites {
        let args = exclusions(suite, arch);
        if args.is_empty() {
            continue;
        }
        let environment = literal_environment(suite);
        let (all_files, status) = listed(
            out,
            runner,
            pods,
            &pod,
            &environment,
            suite,
            files_only,
            "\"file\":",
        );
        out.check(status == ExitStatus::Code(0), || {
            format!("the file listing: {status:?}")
        });
        let all_cases = match runner {
            Runner::Vitest => {
                listed(
                    out,
                    runner,
                    pods,
                    &pod,
                    &environment,
                    suite,
                    &["--staticParse"],
                    "\"name\":",
                )
                .0
            }
            Runner::Jest => 0,
        };
        for value in exclusion_values(&args) {
            let mut extra: Vec<&str> = files_only.to_vec();
            extra.extend([exclusion_flag(runner), value.as_str()]);
            let (files_left, status) = listed(
                out,
                runner,
                pods,
                &pod,
                &environment,
                suite,
                &extra,
                "\"file\":",
            );
            out.check(status == ExitStatus::Code(0), || {
                format!("the file listing without {value}: {status:?}")
            });
            let cases = match runner {
                Runner::Vitest => {
                    let (cases_left, _) = listed(
                        out,
                        runner,
                        pods,
                        &pod,
                        &environment,
                        suite,
                        &["--staticParse", "--exclude", value],
                        "\"name\":",
                    );
                    all_cases.saturating_sub(cases_left)
                }
                Runner::Jest => 0,
            };
            out.say(format!(
                "suite {} on {}: {} {value} keeps out {} of {all_files} file(s) and {cases} of \
                 {all_cases} listed case(s) (static parse)",
                suite.name,
                platform(),
                exclusion_flag(runner),
                all_files - files_left.min(all_files),
            ));
            out.check(files_left < all_files, || {
                format!("suite {}: {value} keeps out no file", suite.name)
            });
            excluded += cases;
        }
        exclusion_runs.push((suite, environment, args));
    }

    // The baseline, on run r1's copy of the data.
    let report = match out.timed("baseline", || {
        pods.test(&pod, &run("r1"), &Selection::Baseline)
    }) {
        Ok(report) => report,
        Err(e) => {
            let text = e.to_string();
            out.fail(format!(
                "baseline: {}\nthe report there:\n{}",
                out.error(&e),
                recorder.report_near(&text)
            ))
        }
    };
    out.marked(|m| m.add_names(&report));
    out.say(format!("baseline: {}", summary(out, &report)));
    if out.is_redacted() {
        let marked_files: BTreeSet<&str> = report
            .runs
            .iter()
            .flat_map(|r| &r.cases)
            .map(|c| c.file.as_str())
            .filter(|f| out.is_marked_file(f))
            .collect();
        let marked_cases = report
            .runs
            .iter()
            .flat_map(|r| &r.cases)
            .filter(|c| out.is_marked_file(&c.file))
            .count();
        out.say(format!(
            "baseline: {marked_cases} case(s) in {} marked file(s); {} marked case name(s) kept \
             for the screen",
            marked_files.len(),
            out.marked(|m| m.names()).unwrap_or(0)
        ));
    }
    if let Some(probes) = &checks.code_checks {
        for (suite, before) in probes.passed_before {
            let now = report
                .runs
                .iter()
                .filter(|r| r.suite == *suite)
                .flat_map(|r| &r.cases)
                .filter(|c| c.outcome == CaseOutcome::Passed)
                .count();
            out.say(format!(
                "suite {suite} after the checks: {now} passed, {before} measured before them"
            ));
        }
    }
    for suite in &loaded.tests.suites {
        let args = exclusions(suite, arch);
        out.say(format!(
            "suite {} on {}: min_passed {}, {} exclusion argument(s) {args:?}",
            suite.name,
            platform(),
            suite.min_passed,
            args.len()
        ));
    }
    let reported = report.runs.iter().map(|r| r.cases.len()).sum::<usize>();
    out.say(format!(
        "excluded on {}: {excluded} case(s) of {} ({:.2} %)",
        platform(),
        excluded + reported,
        100.0 * excluded as f64 / (excluded + reported).max(1) as f64
    ));
    let seen = recorder.seen();
    for (i, s) in seen.iter().enumerate() {
        if s.what.starts_with("cat") {
            let of = seen[..i]
                .iter()
                .rev()
                .find(|p| p.what.starts_with("baseline ") || p.what.starts_with("single "))
                .map_or("?", |p| p.what.as_str());
            out.say(format!("report of {of}: {} B", s.stdout));
        }
    }
    for (suite, environment, args) in &exclusion_runs {
        let whole = out.timed(
            &format!("suite {} without its exclusions", suite.name),
            || without_exclusions(out, runner, pods, &pod, environment, suite),
        );
        out.say(format!(
            "suite {} without its exclusions: {whole}",
            suite.name
        ));
        for value in exclusion_values(args) {
            let alone = out.timed(&format!("the excluded {value} on its own"), || {
                excluded_alone(out, runner, pods, &pod, environment, suite, value)
            });
            out.say(format!("the excluded {value} on its own: {alone}"));
        }
    }
    let leaked: Vec<(&str, &str)> = report
        .runs
        .iter()
        .flat_map(|r| &r.cases)
        .filter(|c| checks.unreported.contains(&c.file.as_str()))
        .map(|c| (c.file.as_str(), c.name.as_str()))
        .collect();
    out.check(leaked.is_empty(), || {
        format!("excluded files reported: {leaked:?}")
    });
    // Each excluded file alone, as the fix gate runs it (ADR-065, D7):
    // the time and the report, which holds only that file's cases and
    // only its suite's run. A `NoReport` is printed as such, not failed:
    // a file excluded for a late rejection may end that way (ADR-071), and
    // the acceptance does not turn its flake into its own.
    for e in excluded_files {
        for file in &e.files {
            let got = out.timed(&format!("File of the excluded {}", file.as_str()), || {
                pods.test(&pod, &run("r1"), &Selection::File { file: file.clone() })
            });
            match got {
                Ok(r) => {
                    out.say(format!(
                        "File of the excluded {}: {}",
                        file.as_str(),
                        summary(out, &r)
                    ));
                    out.check(r.runs.iter().all(|run| run.suite == e.suite), || {
                        format!("{}: {}", file.as_str(), summary(out, &r))
                    });
                    let cases: Vec<&TestCase> = r.runs.iter().flat_map(|run| &run.cases).collect();
                    out.check(!cases.is_empty(), || format!("{}: no case", file.as_str()));
                    out.check(cases.iter().all(|c| c.file == file.as_str()), || {
                        format!("{}: {}", file.as_str(), summary(out, &r))
                    });
                }
                Err(ReplicaError::NoReport { detail, .. }) => out.say(format!(
                    "File of the excluded {}: NoReport (ADR-071): {detail}",
                    file.as_str()
                )),
                Err(other) => out.fail(format!(
                    "File of the excluded {}: {}",
                    file.as_str(),
                    out.error(&other)
                )),
            }
        }
    }

    match runner {
        // vitest's junit layout (ADR-058, D6): the file relative to the
        // root in `classname`, no `file` attribute, describe blocks joined
        // by ` > `.
        Runner::Vitest => {
            let xml = exec_in(
                out,
                pods,
                &pod,
                "app",
                "/bin/sh",
                &[
                    "-c",
                    "head -c 1200 /tmp/junit.xml; echo; grep -c '<testcase ' /tmp/junit.xml",
                ],
            );
            out.say(format!("the last report's head and case count:\n{xml}"));
            out.check(xml.contains(" classname=\""), || xml.clone());
            out.check(!xml.contains(" file=\""), || xml.clone());
        }
        // jest-junit's layout as ADR-077 D2 configures it: every case
        // carries `file`, and the reader's `file` of every case is
        // relative to the workspace. Counts only: the report's text is
        // Twenty's (ADR-077, D7).
        Runner::Jest => {
            let counts = exec_in(
                out,
                pods,
                &pod,
                "app",
                "/bin/sh",
                &[
                    "-c",
                    "grep -o '<testcase ' /tmp/junit.xml | wc -l; \
                     grep -o ' file=\"' /tmp/junit.xml | wc -l",
                ],
            );
            let n: Vec<usize> = counts
                .split_whitespace()
                .filter_map(|w| w.parse().ok())
                .collect();
            let absolute = report
                .runs
                .iter()
                .flat_map(|r| &r.cases)
                .filter(|c| c.file.starts_with('/') || c.file.starts_with("workspace/"))
                .count();
            out.say(format!(
                "the last report's `<testcase ` and `file` attributes: {n:?}; reported cases \
                 {reported}, of which {absolute} with an absolute `file`"
            ));
            out.check(
                n.len() == 2 && n[0] == reported && n[1] == reported && absolute == 0,
                || format!("jest-junit's layout: {n:?}, {absolute} absolute"),
            );
        }
    }
    out.check(report.green, || summary(out, &report));
    for (suite, r) in loaded.tests.suites.iter().zip(&report.runs) {
        let passed = r
            .cases
            .iter()
            .filter(|c| c.outcome == CaseOutcome::Passed)
            .count() as u64;
        out.check(passed >= suite.min_passed, || {
            format!(
                "{}: {passed} passed, min_passed {}",
                suite.name, suite.min_passed
            )
        });
    }

    // Data per run: a row r1 writes is absent from r2's copy, which is
    // made from the template only now.
    if let Some(data_checks) = &checks.data {
        out.timed("data copies per run", || {
            let u1 = out.some(
                out.must_replica(pods.run_data(&pod, &run("r1")), "r1's data")
                    .database_url,
                "r1's url",
            );
            psql(
                out,
                pods,
                &pod,
                data_checks.psql,
                &u1,
                "CREATE TABLE boneli_marker (v text); INSERT INTO boneli_marker VALUES ('r1')",
            );
            let u2 = out.some(
                out.must_replica(pods.run_data(&pod, &run("r2")), "r2's data")
                    .database_url,
                "r2's url",
            );
            out.check(u1 != u2, || "r1 and r2 share a copy".to_owned());
            let fresh = psql(
                out,
                pods,
                &pod,
                data_checks.psql,
                &u2,
                "SELECT to_regclass('boneli_marker') IS NULL",
            );
            out.check(fresh == "t", || {
                format!("r2's copy holds r1's row: {fresh}")
            });
            let (sql, what, holds) = data_checks.fresh_copy;
            let answer = psql(out, pods, &pod, data_checks.psql, &u2, sql);
            out.say(format!("{what} in r2's fresh copy: {answer}"));
            out.check(holds(&answer), || format!("{what}: {answer}"));
            let again = out
                .must_replica(pods.run_data(&pod, &run("r1")), "r1 again")
                .database_url;
            out.check(again.as_deref() == Some(u1.as_str()), || {
                "r1's copy changed".to_owned()
            });
            // Every run up to the bound gets its copy, the next one none.
            let bound = loaded.data.as_ref().map_or(0, |d| d.max_live_copies);
            for k in 3..=bound {
                out.must_replica(
                    pods.run_data(&pod, &run(&format!("r{k}"))),
                    &format!("r{k}'s data"),
                );
            }
            let past = pods.run_data(&pod, &run(&format!("r{}", bound + 1)));
            out.check(matches!(past, Err(ReplicaError::Data { .. })), || {
                format!(
                    "a copy past the bound: {}",
                    match &past {
                        Ok(_) => "given".to_owned(),
                        Err(e) => out.error(e),
                    }
                )
            });
        });
    }
    if let Some(check) = checks.in_pod {
        check(&PodCheck {
            pods,
            pod: &pod,
            config: loaded,
            report: &report,
            out,
            added: &written,
        });
    }

    // Single tests from the baseline: the most deeply nested case, the
    // first case of the suites `checks` names, the longest name and the
    // replica's own. vitest writes a line break in a name raw into the
    // `name` attribute, which XML reads as a space (ADR-058, D6), so a
    // name with two spaces in a row is most likely such a name and cannot
    // be selected; one of them is run below and must not be green. In
    // redacted mode every pick is of an unmarked file (R4, ADR-077 D7);
    // under jest no pick has a name another case of its file shares
    // ignoring case (ADR-077, D3).
    let multiline = |c: &&TestCase| c.name.contains("  ");
    let passed = |suite: &str| -> Vec<&TestCase> {
        let mut cases: Vec<&TestCase> = report
            .runs
            .iter()
            .filter(|r| r.suite == suite)
            .flat_map(|r| &r.cases)
            .filter(|c| c.outcome == CaseOutcome::Passed && !c.name.contains(['\n', '\r']))
            .filter(|c| !multiline(c))
            .filter(|c| !out.is_marked_file(&c.file))
            .filter(|c| runner == Runner::Vitest || !collides(&report, c))
            // jest-junit fills its templates with `String.replace`, so a
            // title with `$` may be written changed (ADR-077, D3).
            .filter(|c| runner == Runner::Vitest || !c.name.contains('$'))
            // The guard writes U+FFFD for what XML 1.0 cannot hold, so
            // such a name is not jest's (ADR-077, D4).
            .filter(|c| runner == Runner::Vitest || !c.name.contains('\u{fffd}'))
            .collect();
        cases.sort_by(|a, b| (&a.file, &a.name).cmp(&(&b.file, &b.name)));
        cases
    };
    let mut picks: Vec<(String, &TestCase)> = Vec::new();
    let nested = out.some(
        passed(checks.nested_in).into_iter().max_by_key(|c| {
            (
                c.name.matches(" > ").count(),
                std::cmp::Reverse((&c.file, &c.name)),
            )
        }),
        "a case to nest",
    );
    picks.push(("nested".to_owned(), nested));
    for suite in checks.first_of {
        let first = out.some(
            passed(suite).into_iter().next(),
            &format!("a passed case of {suite}"),
        );
        picks.push(((*suite).to_owned(), first));
    }
    let longest = out.some(
        loaded
            .tests
            .suites
            .iter()
            .flat_map(|s| passed(&s.name))
            .max_by_key(|c| (c.name.len(), std::cmp::Reverse((&c.file, &c.name)))),
        "a case",
    );
    picks.push(("longest name".to_owned(), longest));
    for (why, matches) in checks.singles {
        let found: Vec<&TestCase> = loaded
            .tests
            .suites
            .iter()
            .flat_map(|s| passed(&s.name))
            .filter(|c| matches(c))
            .collect();
        let shown: Vec<(&str, &str)> = found
            .iter()
            .map(|c| (c.file.as_str(), c.name.as_str()))
            .collect();
        out.check(found.len() == 1, || format!("{why}: {shown:?}"));
        picks.push(((*why).to_owned(), found[0]));
    }
    for (why, case) in &picks {
        let got = out.must_replica(
            out.timed(
                &format!("single ({why}) {:?} in {}", case.name, case.file),
                || pods.test(&pod, &run("r2"), &single(&case.file, &case.name)),
            ),
            &format!("single {:?}", case.name),
        );
        let [p, f, e, s] = counts(&got);
        out.say(format!(
            "single ({why}): green {}, passed {p}, failed {f}, errored {e}, skipped {s}",
            got.green
        ));
        out.check(got.green, || summary(out, &got));
        out.check(p >= 1, || summary(out, &got));
    }
    let lines: Vec<&TestCase> = report
        .runs
        .iter()
        .flat_map(|r| &r.cases)
        .filter(|c| c.outcome == CaseOutcome::Passed && multiline(c))
        .filter(|c| !out.is_marked_file(&c.file))
        .collect();
    out.say(format!(
        "passed cases of unmarked files whose name holds two spaces in a row (a line break in \
         vitest's name): {}",
        lines.len()
    ));
    let mut refused: Vec<(String, String, String)> = checks
        .not_green
        .iter()
        .map(|(why, file, name)| ((*why).to_owned(), (*file).to_owned(), (*name).to_owned()))
        .collect();
    if let Some(case) = lines
        .iter()
        .max_by_key(|c| (c.name.len(), std::cmp::Reverse((&c.file, &c.name))))
    {
        refused.push((
            "line break".to_owned(),
            case.file.clone(),
            case.name.clone(),
        ));
    }
    for (why, file, name) in &refused {
        let got = out.timed(&format!("single ({why}) {name:?} in {file}"), || {
            pods.test(&pod, &run("r2"), &single(file, name))
        });
        out.say(format!(
            "single ({why}): {}",
            match &got {
                Ok(r) => summary(out, r),
                Err(e) => out.error(e),
            }
        ));
        out.check(!got.as_ref().is_ok_and(|r| r.green), || {
            format!("single ({why}) {name:?} in {file} was green")
        });
    }

    // Whole files (ADR-065, D1): the file of a name with two spaces in a
    // row (on Cal.diy a describe title that ends in a space, not a line
    // break; the scratch pod below measures a real one) and the file of
    // each of the replica's own single tests. Each must run every case
    // its suite's baseline ran of it, under the same names and with the
    // same outcomes, and is green exactly when all of them passed.
    let mut line_files: Vec<&str> = lines.iter().map(|c| c.file.as_str()).collect();
    line_files.sort();
    line_files.dedup();
    out.say(format!(
        "files with two spaces in a row in a passed case's name: {line_files:?}"
    ));
    out.check(!checks.two_spaces || !line_files.is_empty(), || {
        "no passed case's name holds two spaces in a row".to_owned()
    });
    let all_passed = |f: &str| {
        report
            .runs
            .iter()
            .flat_map(|r| &r.cases)
            .filter(|c| c.file == f)
            .all(|c| c.outcome == CaseOutcome::Passed)
    };
    let mut files: Vec<(String, String)> = Vec::new();
    // The first such file whose baseline cases all passed, so its run
    // must be green; else the first.
    if let Some(f) = line_files
        .iter()
        .find(|f| all_passed(f))
        .or(line_files.first())
    {
        files.push(("two spaces in a name".to_owned(), (*f).to_owned()));
    }
    for (why, case) in &picks {
        if checks.singles.iter().any(|(own, _)| own == why) {
            files.push((why.clone(), case.file.clone()));
        }
    }
    for (why, f) in &files {
        let path = out.some(RelativePath::parse(f).ok(), "a path");
        let suite = &out
            .must_replica(file_test(&loaded.tests, &path), "a suite takes the file")
            .0
            .name;
        let before: Vec<&TestCase> = report
            .runs
            .iter()
            .filter(|r| &r.suite == suite)
            .flat_map(|r| &r.cases)
            .filter(|c| &c.file == f)
            .collect();
        let got = out.must_replica(
            out.timed(&format!("file ({why}) {f}"), || {
                pods.test(&pod, &run("r2"), &whole(f))
            }),
            &format!("file {f}"),
        );
        let after: Vec<&TestCase> = got.runs.iter().flat_map(|r| &r.cases).collect();
        let [p, fl, e, sk] = counts(&got);
        out.say(format!(
            "file ({why}) {f} in suite {suite}: green {}, {} case(s) (baseline {}): passed {p}, \
             failed {fl}, errored {e}, skipped {sk}",
            got.green,
            after.len(),
            before.len()
        ));
        out.check(named(&after) == named(&before), || summary(out, &got));
        let every = before.iter().all(|c| c.outcome == CaseOutcome::Passed);
        out.check(got.green == every, || summary(out, &got));
    }
    // What must not be green as a single test must not be green as a
    // file either (a refusal counts).
    for (why, f, _) in checks.not_green {
        let got = out.timed(&format!("file ({why}) {f}"), || {
            pods.test(&pod, &run("r2"), &whole(f))
        });
        out.say(format!(
            "file ({why}) {f}: {}",
            match &got {
                Ok(r) => summary(out, r),
                Err(e) => out.error(e),
            }
        ));
        out.check(!got.as_ref().is_ok_and(|r| r.green), || {
            format!("file ({why}) {f} was green")
        });
    }

    if let Some(probe) = checks.frame_probe {
        out.timed("frame probe", || frame_probe(out, pods, &pod, probe));
    }
    // Last before the pod closes, so the planted file touches no other
    // check (ADR-071, D3).
    let frame = checks.frame_probe.is_some();
    if let Some(probe) = checks.rejection_probe {
        out.timed(&format!("rejection probe in {}", probe.suite), || {
            rejection_probe(out, pods, &pod, loaded, arch, probe, frame)
        });
    }

    // Last in the main pod: the trace of setup's inputs, the exposure
    // probe and the tools' exit codes (#233).
    if let Some(probes) = &checks.code_checks {
        code_checks::trace_and_probe(out, pods, &pod, loaded, runner_paths, probes);
    }
    // Then Biome per rule of the lint plant on the probe's places (#281),
    // on a Biome lint.
    if let (Some(probes), Some(places)) = (&checks.code_checks, &probe_places)
        && probes.lint_tool == LintTool::Biome
    {
        code_checks::biome_per_rule(out, pods, &pod, loaded, probes, &places.drawn);
    }
    // Then the replica's own evidence of its checks (#291).
    if let (Some(probes), Some(places)) = (&checks.code_checks, &probe_places)
        && let Some(evidence) = probes.evidence
    {
        evidence(
            &PodCheck {
                pods,
                pod: &pod,
                config: loaded,
                report: &report,
                out,
                added: &written,
            },
            places,
        );
    }

    out.must_replica(out.timed("close", || pods.close(&pod)), "close");
    held.open.clear();

    // Pods P (planted findings) and G (the guarded link changed, on a
    // replica with a guard), each alone.
    if let Some(probes) = &checks.code_checks {
        code_checks::pod_p(
            out, pods, recorder, &mut held, prepared, workspace, loaded, probes,
        );
        if let Some(guard) = &probes.guard {
            code_checks::pod_g(out, pods, recorder, &mut held, prepared, workspace, guard);
        }
    }
    // Pods L and T of the code-check probe (#281, ADR-080), each alone.
    if let Some(places) = &probe_places {
        code_checks::probe_pods(
            out, pods, recorder, &held, prepared, workspace, loaded, places,
        );
    }
    // The per-fix probe's pods (#296, ADR-084 D7), alone.
    if let Some(probes) = &checks.code_checks
        && let Some(cases) = &probes.fix_probe
    {
        code_checks::fix_probe_pods(
            out,
            pods,
            &held,
            git,
            checkout,
            prepared,
            loaded,
            runner_paths,
            probes.lint_tool,
            cases,
        );
    }

    // The shapes a failing reproduction test can take, in a pod of their
    // own: in the checkout's pod the baseline would run them too.
    let shapes: &[(&str, &str)] = match runner {
        Runner::Vitest => &VITEST_SCRATCH,
        Runner::Jest => &JEST_SCRATCH,
    };
    let scratch_files: Vec<(String, &str, &str)> = shapes
        .iter()
        .map(|(stem, text)| {
            (
                format!("{}/{stem}{}", checks.scratch_dir, checks.scratch_suffix),
                *stem,
                *text,
            )
        })
        .collect();
    // The snapshot shapes and their support files (#354), vitest only.
    let snapshot_shapes = match runner {
        Runner::Vitest => snapshot_shapes::shapes(),
        Runner::Jest => Vec::new(),
    };
    // The file-system error shapes (#374), vitest only, with no support
    // file: what they read is not there. Then the same differences met by
    // a child process (#374's review run 1), by a child whose standard
    // error never reaches the error (review run 2), and by that child's
    // message inside a sentence of the test's own helper (review run 3).
    let system_shapes = match runner {
        Runner::Vitest => system_error_shapes::shapes()
            .into_iter()
            .chain(system_error_shapes::shell_shapes())
            .chain(system_error_shapes::child_shapes())
            .chain(system_error_shapes::wrap_shapes())
            .collect(),
        Runner::Jest => Vec::new(),
    };
    // The execa shapes (#396), one file per copy the replica names.
    let execa_files: Vec<(String, &str, &str)> = checks
        .execa
        .iter()
        .enumerate()
        .map(|(n, (dir, version))| {
            (
                format!(
                    "{}/execa-{n}-{version}{}",
                    checks.scratch_dir, checks.scratch_suffix
                ),
                *dir,
                *version,
            )
        })
        .collect();
    let snapshot_files: Vec<(String, Vec<u8>)> = snapshot_shapes
        .iter()
        .chain(&system_shapes)
        .map(|s| {
            (
                format!("{}/{}{}", checks.scratch_dir, s.stem, checks.scratch_suffix),
                s.text.clone().into_bytes(),
            )
        })
        .chain(if snapshot_shapes.is_empty() {
            Vec::new()
        } else {
            snapshot_shapes::support(checks.scratch_dir, checks.scratch_suffix)
        })
        .chain(execa_files.iter().map(|(path, dir, version)| {
            (
                path.clone(),
                execa_shapes::vitest_file(dir, version).into_bytes(),
            )
        }))
        .collect();
    let scratch_workspace = workspace_plus(
        workspace,
        scratch_files
            .iter()
            .map(|(p, _, text)| (p.as_str(), text.as_bytes().to_vec()))
            .chain(
                snapshot_files
                    .iter()
                    .map(|(p, data)| (p.as_str(), data.clone())),
            )
            .collect(),
    );
    let mark = recorder.seen().len();
    let spod = out.must_replica(
        out.timed("open (the scratch files' pod)", || {
            pods.open(prepared, Phase::Verify, &scratch_workspace, vec![])
        }),
        "open the scratch pod",
    );
    held.open.push(spod.clone());
    // As the gates judge pods T and F: opened without the code checks, from
    // the base with new files.
    let extra: Vec<&str> = scratch_files
        .iter()
        .map(|(p, _, _)| p.as_str())
        .chain(snapshot_files.iter().map(|(p, _)| p.as_str()))
        .collect();
    judge.check(
        &spod,
        "the scratch files' pod",
        &scratch_workspace,
        &extra,
        Some(&first_added),
    );
    if checks.data.is_some() {
        let (each, millis) = data_steps(&recorder.seen()[mark..]);
        out.say(format!(
            "data steps of this open: {each}; {:.1} s in all",
            millis as f64 / 1_000.0
        ));
        opens.push(millis);
    }
    for (path, stem, _) in &scratch_files {
        let path = path.as_str();
        let got = out.timed(&format!("file {path}"), || {
            pods.test(&spod, &run("s"), &whole(path))
        });
        let cases = match &got {
            Ok(r) => r
                .runs
                .iter()
                .flat_map(|r| &r.cases)
                .map(|c| format!("\n    {:?} {:?} {:?}", c.outcome, c.file, c.name))
                .collect::<String>(),
            Err(_) => String::new(),
        };
        // The report of our own file, printed whole in plain mode; in
        // redacted mode not, as a failure text can quote what the file
        // imported (ADR-077, D7).
        let xml = if out.is_redacted() {
            String::from("(withheld)")
        } else {
            exec_in(
                out,
                pods,
                &spod,
                "app",
                "/bin/sh",
                &["-c", "head -c 6000 /tmp/junit.xml 2>&1 || true"],
            )
        };
        out.say(format!(
            "file {path}: {}{cases}\nits report:\n{xml}",
            match &got {
                Ok(r) => summary(out, r),
                Err(e) => out.error(e),
            }
        ));
        if *stem == "none" && runner == Runner::Vitest {
            // Whatever vitest writes for a file with no test, it is no
            // pass: under Cal.diy's `passWithNoTests` it exits 0 with an
            // empty suite, so `Selection`; without it (Documenso) it
            // fails one case named after the file (ADR-065, D1; ADR-078,
            // D2).
            out.check(!got.as_ref().is_ok_and(|r| r.green), || {
                format!("{path}: green")
            });
            continue;
        }
        let report = out.must_replica(got, &format!("file {path}"));
        if *stem == "linebreak" {
            // A name with a real line break (ADR-065, D1): green by its
            // file, one passed case, though no single test can select it.
            let cases: Vec<&TestCase> = report.runs.iter().flat_map(|r| &r.cases).collect();
            out.check(
                report.green && cases.len() == 1 && cases[0].outcome == CaseOutcome::Passed,
                || format!("{path}: {}", summary(out, &report)),
            );
            let case = cases[0].name.clone();
            let alone = out.timed(&format!("single (line break) {case:?}"), || {
                pods.test(&spod, &run("s"), &single(path, &case))
            });
            out.say(format!(
                "single (line break) {case:?} in {path}: {}",
                match &alone {
                    Ok(r) => summary(out, r),
                    Err(e) => out.error(e),
                }
            ));
            out.check(!alone.as_ref().is_ok_and(|r| r.green), || {
                format!("the line-break test {case:?} was green alone")
            });
            continue;
        }
        let cases: Vec<(&str, &str, CaseOutcome)> = report
            .runs
            .iter()
            .flat_map(|r| &r.cases)
            .map(|c| (c.file.as_str(), c.name.as_str(), c.outcome))
            .collect();
        // Measured (ADR-065, D1; ADR-077, D4): a failure inside a case is
        // that case failed, after the cases that passed. A file that does
        // not load is one failed case named after the file under vitest,
        // and under jest two cases named after it, its `<error>` and then
        // the `<failure>` of the suite's execution error; so is a jest
        // file with no test. Every one exits 1.
        let expected: Vec<(&str, &str, CaseOutcome)> = match (runner, *stem) {
            (Runner::Vitest, "assert") => vec![
                (path, "passes first", CaseOutcome::Passed),
                (path, "fails an assertion", CaseOutcome::Failed),
            ],
            (Runner::Vitest, "typeerror") => {
                vec![(path, "throws a TypeError", CaseOutcome::Failed)]
            }
            (Runner::Vitest, _) => vec![(path, path, CaseOutcome::Failed)],
            (Runner::Jest, "assert") => vec![
                (path, "shape passes first", CaseOutcome::Passed),
                (path, "shape fails an expect", CaseOutcome::Failed),
            ],
            (Runner::Jest, "typeerror") => {
                vec![(path, "shape throws a TypeError", CaseOutcome::Failed)]
            }
            (Runner::Jest, _) => vec![
                (path, path, CaseOutcome::Errored),
                (path, path, CaseOutcome::Failed),
            ],
        };
        out.check(cases == expected, || {
            format!("{path}: {cases:?}, expected {expected:?}")
        });
        out.check(
            report.runs.iter().all(|r| r.status == ExitStatus::Code(1)) && !report.green,
            || format!("{path}: {}", summary(out, &report)),
        );
    }
    // Each snapshot shape run whole and judged by the gate's own map; what
    // does not hold fails the test after the gates ran, so one run shows
    // every shape and every gate.
    let mut snapshot_wrong: Vec<String> = Vec::new();
    for shape in &snapshot_shapes {
        let path = format!(
            "{}/{}{}",
            checks.scratch_dir, shape.stem, checks.scratch_suffix
        );
        let got = out.timed(&format!("file {path}"), || {
            pods.test(&spod, &run("s"), &whole(&path))
        });
        let xml = exec_in(
            out,
            pods,
            &spod,
            "app",
            "/bin/sh",
            &["-c", "head -c 6000 /tmp/junit.xml 2>&1 || true"],
        );
        let report = out.must_replica(got, &format!("file {path}"));
        out.say(format!(
            "file {path}: {}\nits report:\n{xml}",
            summary(out, &report)
        ));
        snapshot_wrong.extend(snapshot_shapes::judge(out, &path, shape, &report));
    }
    // Each file-system error shape the same way (#374).
    let mut system_wrong: Vec<String> = Vec::new();
    for shape in &system_shapes {
        let path = format!(
            "{}/{}{}",
            checks.scratch_dir, shape.stem, checks.scratch_suffix
        );
        let got = out.timed(&format!("file {path}"), || {
            pods.test(&spod, &run("s"), &whole(&path))
        });
        let xml = exec_in(
            out,
            pods,
            &spod,
            "app",
            "/bin/sh",
            &["-c", "head -c 6000 /tmp/junit.xml 2>&1 || true"],
        );
        let report = out.must_replica(got, &format!("file {path}"));
        out.say(format!(
            "file {path}: {}\nits report:\n{xml}",
            summary(out, &report)
        ));
        system_wrong.extend(snapshot_shapes::judge_as(
            out,
            "system error shape",
            &path,
            shape,
            &report,
        ));
    }
    // The execa shapes (#396): the copies the pod holds, then each named
    // copy's file, every case judged by the gate's own rule.
    let mut execa_wrong: Vec<String> = Vec::new();
    let copies = execa_copies(out, pods, &spod);
    for (path, dir, version) in &execa_files {
        let label = format!("execa {version}");
        if !copies.iter().any(|(d, v)| d == dir && v == version) {
            execa_wrong.push(format!("{label}: not at {dir}, the pod holds {copies:?}"));
            continue;
        }
        out.say(format!("execa shapes on {version} at {dir}"));
        let got = out.timed(&format!("file {path}"), || {
            pods.test(&spod, &run("s"), &whole(path))
        });
        let xml = exec_in(
            out,
            pods,
            &spod,
            "app",
            "/bin/sh",
            &["-c", "cat /tmp/junit.xml 2>&1 || true"],
        );
        let report = match got {
            Ok(report) => report,
            Err(e) => {
                execa_wrong.push(format!("{label}: {}", out.error(&e)));
                continue;
            }
        };
        out.say(format!(
            "file {path}: {}\nits report:\n{xml}",
            summary(out, &report)
        ));
        if !report.runs.iter().all(|r| r.status == ExitStatus::Code(1)) || report.green {
            execa_wrong.push(format!("{label}: not one run that exits 1"));
        }
        let cases: Vec<&TestCase> = report.runs.iter().flat_map(|r| &r.cases).collect();
        execa_wrong.extend(execa_shapes::judge(
            out,
            &label,
            execa_shapes::Runner::Vitest,
            &cases,
        ));
    }
    out.must_replica(
        out.timed("close (the scratch files' pod)", || pods.close(&spod)),
        "close",
    );
    held.open.clear();
    if let Some(gates) = checks.gates {
        let repository = out.some(loaded.repository.as_ref(), "a pinned repository");
        gates(&GateCheck {
            git: &shipped.git,
            pods: &shipped.pods,
            repo: RepoUrl::new(repository.url.clone()),
            base: out.must(CommitSha::parse(&repository.commit), "a commit"),
            checkout,
            prepared,
            out,
        });
    }
    out.check(snapshot_wrong.is_empty(), || {
        format!("snapshot shapes (#354): {}", snapshot_wrong.join("\n"))
    });
    out.check(system_wrong.is_empty(), || {
        format!("system error shapes (#374): {}", system_wrong.join("\n"))
    });
    out.check(execa_wrong.is_empty(), || {
        format!("execa shapes (#396): {}", execa_wrong.join("\n"))
    });
    out.must_replica(out.timed("release", || pods.release(prepared)), "release");
    held.prepared.clear();
    drop(held);
    let refused = egress.records("refused");
    out.check(refused.is_empty(), || {
        format!("the egress refused {refused:?}")
    });
    let peak = fs::read_to_string(parent().path().join("memory.peak")).unwrap_or_default();
    out.say(format!(
        "memory.peak of the delegated cgroup: {} B",
        peak.trim()
    ));
    let mut table: BTreeMap<String, (usize, u64, usize, u64)> = BTreeMap::new();
    for s in recorder.seen() {
        let e = table.entry(s.what).or_default();
        e.0 += 1;
        e.1 = e.1.max(s.millis);
        e.2 = e.2.max(s.stdout + s.stderr);
        e.3 = e.3.max(s.pod_peak);
    }
    for (what, (n, millis, size, peak)) in &table {
        out.say(format!(
            "command {what}: {n} run(s), slowest {:.1} s, largest output {size} B, pod \
             memory.peak after it {peak} B",
            *millis as f64 / 1_000.0
        ));
    }
    if runner == Runner::Jest {
        let forced = recorder.forced();
        let baseline: Vec<&GuardCounts> = forced
            .iter()
            .filter(|(what, _, _)| what.starts_with("baseline "))
            .map(|(_, c, _)| c)
            .collect();
        out.say(format!(
            "force-exited workers (ADR-077, D4): baseline {:?}; every suite command run {} \
             run(s), {} worker(s) in all, jest's notice in {} run(s)",
            baseline.iter().map(|c| c.forced).collect::<Vec<_>>(),
            forced.len(),
            forced.iter().map(|(_, c, _)| c.forced).sum::<u64>(),
            forced.iter().filter(|(_, _, n)| *n > 0).count()
        ));
        out.say(format!(
            "workers restarted for memory after a test file (ADR-077, D4): baseline {:?}; \
             every suite command run {} worker(s) in all; the slowest exit in a restart {} \
             ms and at the end of a run {} ms",
            baseline.iter().map(|c| c.restarted).collect::<Vec<_>>(),
            forced.iter().map(|(_, c, _)| c.restarted).sum::<u64>(),
            forced
                .iter()
                .map(|(_, c, _)| c.slowest[0])
                .max()
                .unwrap_or(0),
            forced
                .iter()
                .map(|(_, c, _)| c.slowest[1])
                .max()
                .unwrap_or(0)
        ));
    }
    df(out, "after", &[&scratch.path(""), Path::new("/tmp")]);
    recorder.print_start_to_healthy();
    if checks.data.is_some() {
        out.say(format!(
            "data steps per open: {:?} s",
            opens
                .iter()
                .map(|m| *m as f64 / 1_000.0)
                .collect::<Vec<_>>()
        ));
    }
    out.say(format!("total {:.1} s", total.elapsed().as_secs_f64()));
}
