//! The replica-neutral part of the shipped replicas' acceptance (#13, part
//! 4; #204; ADR-058, ADR-057): a configuration from `replicas/`, the
//! repository at its pinned commit fetched by `boneli-git-cli`, prepared
//! through the real `boneli-egress`, sealed, and its suites run in an
//! offline `Verify` pod with PostgreSQL. What differs per replica is a
//! [`Checks`] value (`cal.rs`, `documenso.rs`).
//!
//! Every exec the adapter makes goes through [`Recorder`], which prints its
//! wall time and output sizes as it ends: the numbers the configurations'
//! limits and the ADRs' tables come from. The test also prints the egress
//! records, the sealed layer's nodes and bytes as the seal's walk counts
//! them (ADR-057, D1), the per-suite case counts and exclusions, the
//! report layout of vitest's `junit` reporter (ADR-058, D6), the
//! delegated cgroup's `memory.peak` and `df` before and after. For
//! operator artifacts (ADR-070) it prints each connection of the fetch
//! with its bytes and time and a summary of the placement's execs, and
//! for the data steps their time per `open`, the template's size and the
//! sizing rule's free and needed bytes.
//!
//! Whole files run as `Selection::File` (ADR-065, D1): the file of each
//! of the replica's own single tests and of a name with two spaces in a
//! row must run every case the baseline ran of it, and each selection
//! that must not be green must not be green as a file either; in a pod
//! of their own, six vitest scratch files show the File shapes: four
//! that fail in four ways, one whose test name holds a line break and
//! one with no test. The runner paths (ADR-065, D2) come through the
//! port, and the ones the replica names as present must be in the pod.
//!
//! What every open wrote into its workspace is judged as the gates judge it
//! (ADR-079, `open_check.rs`): in two pods on the base, whose opens must
//! add the same paths, and in the scratch files' pod.

use std::collections::BTreeMap;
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
    ServiceRefusals, SuiteRun, TestCase, TestReport, WorkspaceBytes,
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

use super::code_checks::{self, CodeCheckProbes};
use super::open_check::{self, Judge};
use super::unhandled::{FrameProbe, frame_probe, quiet_block};
use super::{
    EGRESS_BUILD, EGRESS_VAR, Egress, Held, exec, file as whole, image_store, linux_sandbox,
    named_binary, operator, parts, psql, pull_images, run, shim_copy, single, timed,
};
use crate::{Scratch, dial, parent, platform, workspace_plus};

/// The scratch files of the File shapes (ADR-065, D1), by name within
/// [`Checks::scratch_dir`]: a failed assertion after a passing case, a
/// thrown `TypeError`, a syntax error and a missing import; a passing
/// test whose name holds a line break (a template literal over two
/// lines), and a file that registers no test.
const VITEST_SCRATCH: [(&str, &str); 6] = [
    (
        "assert.test.ts",
        "import { expect, test } from \"vitest\";\n\n\
         test(\"passes first\", () => {\n  expect(1).toBe(1);\n});\n\n\
         test(\"fails an assertion\", () => {\n  expect(1).toBe(2);\n});\n",
    ),
    (
        "typeerror.test.ts",
        "import { test } from \"vitest\";\n\n\
         test(\"throws a TypeError\", () => {\n  const o = null as unknown as { x: number };\n  \
         return o.x;\n});\n",
    ),
    (
        "syntax.test.ts",
        "import { test } from \"vitest\";\n\ntest(\"never parsed\", () => {\n",
    ),
    (
        "import.test.ts",
        "import \"./no-such-module\";\nimport { test } from \"vitest\";\n\n\
         test(\"never runs\", () => {});\n",
    ),
    (
        "linebreak.test.ts",
        "import { expect, test } from \"vitest\";\n\n\
         test(`spans\ntwo lines`, () => {\n  expect(1).toBe(1);\n});\n",
    ),
    ("none.test.ts", "// no test registered\n"),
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

/// A check of the replica's own in an open pod: the adapter, the pod and
/// the loaded configuration.
pub(super) type InPod = fn(&Pods, &ReplicaPodId, &Config);

/// What one replica's acceptance checks beyond the shared sequence.
pub(super) struct Checks {
    /// `psql` in the database container's image.
    pub psql: &'static str,
    /// A query a fresh copy of the template answers, what it counts, and
    /// whether an answer is the expected one.
    pub fresh_copy: FreshCopy,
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
fn config_text(file: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../replicas")
        .join(file);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The host's git, the first `git` on `PATH`.
fn host_git() -> PathBuf {
    let path = std::env::var_os("PATH").expect("PATH is set");
    std::env::split_paths(&path)
        .map(|dir| dir.join("git"))
        .find(|candidate| candidate.is_absolute() && candidate.is_file())
        .expect("a git on PATH")
}

/// How much of a failing command's output is printed.
const TAIL: usize = 6_000;

/// A directory that keeps every command's whole output, when set: what a
/// failing baseline needs to be read case by case.
const KEEP: &str = "BONELI_REPLICA_KEEP_OUTPUT";

/// One exec as the recorder saw it.
#[derive(Clone)]
pub(crate) struct Seen {
    pub(crate) what: String,
    /// Whether it is a data step: a command with the seed database's URL
    /// in its environment.
    data_step: bool,
    pub(crate) millis: u64,
    status: String,
    pub(crate) stdout: usize,
    pub(crate) stderr: usize,
    /// The pod's `memory.peak` after the command: its own cgroup's peak
    /// so far, tmpfs pages included, the figure `memory_bytes` bounds.
    pub(crate) pod_peak: u64,
}

/// The largest `memory.peak` of the pods' cgroups beside the test's own.
fn pod_peak() -> u64 {
    fs::read_dir(parent().path())
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("boneli-"))
        .filter_map(|e| fs::read_to_string(e.path().join("memory.peak")).ok())
        .filter_map(|v| v.trim().parse::<u64>().ok())
        .max()
        .unwrap_or(0)
}

/// `script` under `/bin/sh -c` in the pod's first container, with `args`
/// as its positional parameters and the given variables.
pub(super) fn sh_in_pod(
    pods: &Pods,
    pod: &ReplicaPodId,
    environment: &[(String, String)],
    script: &str,
    args: &[String],
) -> ExecResult {
    let id = pods.sandbox(pod).expect("the pod's sandbox");
    let mut argv = vec!["-c".to_owned(), script.to_owned(), "sh".to_owned()];
    argv.extend(args.iter().cloned());
    pods.sandbox_port()
        .exec(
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
        )
        .unwrap_or_else(|e| panic!("sh -c {script}: {e}"))
}

/// A suite's baseline as the helpers below run it: the program and its
/// literal arguments, without the reporters and their output files (and
/// so without the `{junit}` placeholder), and without this platform's
/// exclusions, which the loader appends to the baseline only (ADR-058,
/// D5).
fn plain_baseline(suite: &Suite) -> Vec<String> {
    std::iter::once(suite.baseline.program.clone())
        .chain(suite.baseline.args.iter().filter_map(|a| a.literal()))
        .filter(|a| !a.starts_with("--reporter") && !a.starts_with("--outputFile"))
        .collect()
}

/// The same command with its `run` subcommand replaced by `list`.
fn listing(suite: &Suite) -> Vec<String> {
    let mut argv = plain_baseline(suite);
    let at = argv
        .iter()
        .position(|a| a == "run")
        .unwrap_or_else(|| panic!("suite {}: no `run` in the baseline {argv:?}", suite.name));
    argv[at] = "list".to_owned();
    argv
}

/// vitest's `list` in the pod under a suite's literal variables, with
/// `extra` arguments: the listed entries of its `--json` file, counted by
/// `key` (`"file":` for `--filesOnly`, one per file; `"name":` for
/// cases), and how the command ended.
fn listed(
    pods: &Pods,
    pod: &ReplicaPodId,
    environment: &[(String, String)],
    suite: &Suite,
    extra: &[&str],
    key: &str,
) -> (usize, ExitStatus) {
    let mut args = listing(suite);
    args.extend(extra.iter().map(|a| (*a).to_owned()));
    args.push("--json=/tmp/listed.json".to_owned());
    let out = sh_in_pod(
        pods,
        pod,
        environment,
        "rm -f /tmp/listed.json; \"$@\" >/tmp/listed.out 2>&1; s=$?; \
         [ $s = 0 ] || tail -c 2000 /tmp/listed.out >&2; cat /tmp/listed.json 2>/dev/null; \
         rm -f /tmp/listed.json /tmp/listed.out; exit $s",
        &args,
    );
    let n = String::from_utf8_lossy(&out.stdout).matches(key).count();
    if out.status != ExitStatus::Code(0) {
        println!(
            "replica acceptance: list {extra:?}: {:?}\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    (n, out.status)
}

/// Runs the files `filter` names on their own, as the evidence an
/// exclusion names (ADR-058, D5): the exit status and vitest's summary,
/// unhandled errors included. Printed, not judged: it shows whether the
/// excluded file still fails on this platform.
fn excluded_alone(
    pods: &Pods,
    pod: &ReplicaPodId,
    environment: &[(String, String)],
    suite: &Suite,
    filter: &str,
) -> String {
    let mut environment = environment.to_vec();
    environment.push(("NO_COLOR".to_owned(), "1".to_owned()));
    let mut args = plain_baseline(suite);
    args.extend(["--reporter=dot".to_owned(), filter.to_owned()]);
    let out = sh_in_pod(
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
        out.status,
        String::from_utf8_lossy(&out.stdout).trim_end()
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
/// baseline. The exit status, the failed tests and vitest's summary;
/// printed, not judged.
fn without_exclusions(
    pods: &Pods,
    pod: &ReplicaPodId,
    environment: &[(String, String)],
    suite: &Suite,
) -> String {
    let mut environment = environment.to_vec();
    environment.push(("NO_COLOR".to_owned(), "1".to_owned()));
    let mut args = plain_baseline(suite);
    args.push("--reporter=dot".to_owned());
    let out = sh_in_pod(pods, pod, &environment, WITHOUT_EXCLUSIONS, &args);
    format!(
        "{:?}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout).trim_end()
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
    /// Whether the exec lines and failing commands' tails are left out:
    /// the pod-order chain (#285) prints one line per pod instead, and a
    /// failed suite command's unhandled-error block ([`quiet_block`]).
    quiet: AtomicBool,
    suites: Vec<Named>,
    seen: Mutex<Vec<Seen>>,
    /// The last report the adapter read (`cat --`), for a refused one.
    report: Mutex<Vec<u8>>,
    /// The disk charge of every layer sealed, as the seal counted it
    /// (ADR-064).
    charges: Mutex<Vec<u64>>,
    /// The artifacts' destinations (ADR-070, D1), whose read-back is a
    /// `cat` that is not a report.
    artifacts: Vec<String>,
    /// `/` and the seed database's name: a data step's URL ends in it.
    seed_suffix: String,
    /// The code checks (ADR-075): each one's name and whole command,
    /// whose exec is `check <name>`.
    checks: Vec<(String, Vec<String>)>,
    /// The suites' literal `HOME`, listed as a location of its own.
    home: Option<String>,
    /// What each open left outside the workspace before each reset of its
    /// scratch (#299, ADR-086), by sandbox.
    scratch: Mutex<Vec<ScratchListing>>,
    /// Each server lock and session end (#324, ADR-092): the sandbox,
    /// `server lock` or `session end`, its milliseconds and its standard
    /// output (the lock's is the data directory).
    locks: Mutex<Vec<(String, String, u64, String)>>,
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
    /// and whose literal variables it carries), else the program's or the
    /// node script's name and its first argument, past the shim's own
    /// arguments.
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
        if words.first() == Some(&"/usr/local/bin/node") {
            words.remove(0);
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
    /// element that holds it to 1,500 bytes past it.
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
        String::from_utf8_lossy(&report[from..to]).into_owned()
    }

    pub(crate) fn seen(&self) -> Vec<Seen> {
        self.seen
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
    /// every file, and keeps the entries.
    fn list_scratch(&self, id: &SandboxId, command: &Command, folders: Vec<String>) -> Vec<String> {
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
            other => panic!(
                "listing the scratch: {:?}",
                other.map(|o| (o.status, Recorder::tail(&o.stderr)))
            ),
        };
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(text.ends_with("end\n"), "the listing ended early: {text}");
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
            println!(
                "replica acceptance: scratch before {when} in {}: {location}{}: {} folder(s), {} \
                 file(s), {} other, {bytes} B in files",
                id.as_str(),
                if absent { " (absent)" } else { "" },
                count("d"),
                files.len(),
                of.len() - count("d") - files.len()
            );
            for f in files.iter().take(LISTED_FILES) {
                println!(
                    "replica acceptance:   {location} file {} {} B sha256 {}",
                    f[4], f[2], f[3]
                );
            }
            if files.len() > LISTED_FILES {
                println!(
                    "replica acceptance:   and {} more file(s)",
                    files.len() - LISTED_FILES
                );
            }
            for f in of.iter().filter(|f| f[1] != "d" && f[1] != "f") {
                println!(
                    "replica acceptance:   {location} {} {} B {}",
                    f[1], f[2], f[4]
                );
            }
        }
        let others: Vec<&str> = text
            .lines()
            .filter(|l| {
                l.starts_with("sysvipc ") || l.starts_with("addons ") || l.starts_with("mq_open ")
            })
            .collect();
        println!(
            "replica acceptance: scratch before {when} in {}: {}; addons with mq_open: {}; \
             made folders {folders:?}",
            id.as_str(),
            others.join(", "),
            others.iter().filter(|l| l.starts_with("mq_open ")).count()
        );
        entries
    }
}

/// How many files of one location a listing prints.
const LISTED_FILES: usize = 300;

impl Sandbox for Recorder {
    fn create(&self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        self.pod.create(spec)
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
            let at = words
                .iter()
                .position(|w| *w == boneli_replica_toml::pod::RESET_NAME)
                .expect("the reset's name");
            let folders: Vec<String> = words[at + 4..].iter().map(|w| (*w).to_owned()).collect();
            let entries = self.list_scratch(id, command, folders.clone());
            (folders, entries)
        });
        let started = Instant::now();
        let result = self.pod.exec(id, command, limits);
        let millis = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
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
            println!(
                "replica acceptance: scratch reset {} of {}: {:.3} s, {:.3} s for the pod so far",
                of_pod.len(),
                id.as_str(),
                millis as f64 / 1_000.0,
                of_pod.iter().sum::<u64>() as f64 / 1_000.0
            );
        }
        let data_step = command
            .environment
            .iter()
            .any(|(_, v)| v.ends_with(&self.seed_suffix));
        let seen = match &result {
            Ok(out) => Seen {
                what,
                data_step,
                millis,
                status: format!("{:?}", out.status),
                stdout: out.stdout.len(),
                stderr: out.stderr.len(),
                pod_peak: pod_peak(),
            },
            Err(e) => Seen {
                what,
                data_step,
                millis,
                status: format!("error: {e}"),
                stdout: 0,
                stderr: 0,
                pod_peak: pod_peak(),
            },
        };
        // A placement's appends are summed after the prepare, not printed
        // one by one: 127 of them for a 12 MB artifact.
        let quiet = self.quiet.load(Ordering::Relaxed);
        // The probe's writes are summed per pod (24 per write on Cal.diy).
        let summed = seen.what == "artifact append" || seen.what.starts_with("probe ");
        if !quiet && (!summed || seen.status != "Code(0)") {
            println!(
                "replica acceptance: exec {}: {:.1} s, {}, stdout {} B, stderr {} B, pod \
                 memory.peak {} B (limits {} ms, {} B)",
                seen.what,
                millis as f64 / 1_000.0,
                seen.status,
                seen.stdout,
                seen.stderr,
                seen.pod_peak,
                limits.wall_ms,
                limits.output_bytes
            );
        }
        if let Ok(out) = &result
            && !quiet
            && out.status != ExitStatus::Code(0)
            && !seen.what.starts_with("pg_isready")
        {
            println!(
                "replica acceptance: --- stdout tail of {}\n{}\n--- stderr tail\n{}",
                seen.what,
                Recorder::tail(&out.stdout),
                Recorder::tail(&out.stderr)
            );
        }
        if let Ok(out) = &result
            && quiet
            && let Some(block) = quiet_block(&seen.what, out)
        {
            println!("{}", block.trim_end_matches('\n'));
        }
        if let (Ok(out), Some(dir)) = (&result, std::env::var_os(KEEP)) {
            let n = self
                .seen
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len();
            let name = seen.what.replace(|c: char| !c.is_ascii_alphanumeric(), "-");
            let dir = Path::new(&dir);
            for (kind, bytes) in [("stdout", &out.stdout), ("stderr", &out.stderr)] {
                let path = dir.join(format!("{n:03}-{name}.{kind}"));
                fs::write(&path, bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            }
        }
        if seen.what == "server lock" || seen.what == "session end" {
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
            println!(
                "replica acceptance: {} of {}: {:.3} s, {:.3} s for the pod's lock and session \
                 end so far (ADR-092)",
                seen.what,
                id.as_str(),
                millis as f64 / 1_000.0,
                of_pod as f64 / 1_000.0
            );
        }
        if let Ok(out) = &result
            && seen.what.starts_with("cat")
        {
            *self.report.lock().unwrap_or_else(PoisonError::into_inner) = out.stdout.clone();
        }
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(seen);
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
        let started = Instant::now();
        let layer = self.pod.seal(id, paths);
        let charge = layer.as_ref().ok().and_then(|l| self.pod.layer_charge(l));
        println!(
            "replica acceptance: seal of {} path(s): {:.1} s, {}, charged {charge:?} B",
            paths.len(),
            started.elapsed().as_secs_f64(),
            if layer.is_ok() { "ok" } else { "failed" }
        );
        if let Some(charge) = charge {
            self.charges
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(charge);
        }
        layer
    }

    fn release(&self, layer: &LayerRef) -> Result<(), SandboxError> {
        self.pod.release(layer)
    }

    fn destroy(&self, id: &SandboxId) -> Result<(), SandboxError> {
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
fn extent_classes(layers: &Path) {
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
        for entry in fs::read_dir(&dir).expect("a sealed directory") {
            let path = entry.expect("an entry").path();
            let meta = fs::symlink_metadata(&path).expect("lstat");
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
            let file = fs::File::open(&path).expect("open a sealed file");
            let extents = boneli_sys::fs::extent_count(std::os::fd::AsFd::as_fd(&file))
                .expect("fiemap")
                .unwrap_or(1);
            if b <= FIEMAP_ABOVE_BYTES {
                unasked += (most_extents(b) - 1) * 512;
                counted += extents.saturating_sub(1) * 512;
            } else {
                asked += extents.saturating_sub(1) * 512;
            }
        }
    }
    println!(
        "replica acceptance: sealed files by bytes of blocks, (count, bytes) up to \
         {edges:?}: {classes:?}; extent charge up to {FIEMAP_ABOVE_BYTES} B: {unasked} B \
         unasked, {counted} B by FIEMAP; above: {asked} B (ADR-064)"
    );
}

/// The nodes and bytes of the sealed layers under `layers`, counted as
/// the seal's walk counts them (ADR-057, D1; ADR-042, D5), and the
/// files named `wanted`.
pub(super) fn sealed(layers: &Path, wanted: Option<&str>) -> Sealed {
    let (mut nodes, mut bytes, mut files, mut pages) = (0_u64, 0_u64, 0_u64, 0_u64);
    let mut found = Vec::new();
    for layer in fs::read_dir(layers).expect("the layer directory") {
        let root = layer.expect("a layer").path();
        let mut pending: Vec<PathBuf> = vec![root.clone()];
        let mut counted: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();
        counted.insert(root.clone());
        while let Some(dir) = pending.pop() {
            for entry in fs::read_dir(&dir).expect("a sealed directory") {
                let entry = entry.expect("an entry");
                let path = entry.path();
                let meta = fs::symlink_metadata(&path).expect("lstat");
                if meta.is_dir() {
                    pending.push(path);
                    continue;
                }
                let rel = path.strip_prefix(&root).expect("beneath the layer");
                let data = if meta.file_type().is_symlink() {
                    fs::read_link(&path).expect("a link").as_os_str().len() as u64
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

fn df(when: &str, paths: &[&Path]) {
    for flag in ["-h", "-i"] {
        let out = std::process::Command::new("df")
            .arg(flag)
            .args(paths)
            .output()
            .expect("df");
        println!(
            "replica acceptance: df {flag} {when}:\n{}",
            String::from_utf8_lossy(&out.stdout).trim_end()
        );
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
/// 100 per suite) with their files.
fn summary(report: &TestReport) -> String {
    let mut out = format!("green {}", report.green);
    for r in &report.runs {
        let [p, f, e, s] = outcome_counts(&r.cases);
        let files: std::collections::BTreeSet<&str> =
            r.cases.iter().map(|c| c.file.as_str()).collect();
        out.push_str(&format!(
            "\n  suite {} {:?}: {} cases in {} files: passed {p}, failed {f}, errored {e}, \
             skipped {s}; refusals {} kind(s), complete {}",
            r.suite,
            r.status,
            r.cases.len(),
            files.len(),
            r.refusals.entries.len(),
            r.refusals.complete
        ));
        for line in failed_cases(r, 100).0 {
            out.push_str(&format!("\n    {line}"));
        }
    }
    out
}

/// The pod's version of a package under `node_modules`.
fn version<S: Sandbox>(
    pods: &ReplicaPods<OciImageStore, S, boneli_data_postgres::PostgresData<LinuxSandbox>>,
    pod: &ReplicaPodId,
    package: &str,
) -> String {
    exec(
        pods,
        pod,
        "app",
        "/usr/local/bin/node",
        &[
            "-p",
            &format!("require('/workspace/node_modules/{package}/package.json').version"),
        ],
    )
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
    pods: &Pods,
    pod: &ReplicaPodId,
    loaded: &Config,
    arch: Arch,
    probe: Probe,
    frame: bool,
) {
    let suite = loaded
        .tests
        .suites
        .iter()
        .find(|s| s.name == probe.suite)
        .unwrap_or_else(|| panic!("no suite {}", probe.suite));
    let values = Values {
        junit: Some(PROBE_REPORT.to_owned()),
        ..Values::default()
    };
    let argv = suite.baseline_on(arch);
    let mut args: Vec<String> = argv
        .args
        .iter()
        .map(|a| a.render(&values).expect("a baseline argument renders"))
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
    let out = sh_in_pod(
        pods,
        pod,
        &environment,
        "f=$1 src=$2 report=$3; shift 3; mkdir -p \"${f%/*}\" && printf '%s' \"$src\" >\"$f\" \
         || exit 99; rm -f \"$report\"; \"$@\" >/tmp/probe.out 2>&1; s=$?; \
         grep -E 'Test Files|Tests  |Errors  |Unhandled|originated in|boneli probe' \
         /tmp/probe.out | head -n 40; rm -f /tmp/probe.out; exit $s",
        &script_args,
    );
    let lines = String::from_utf8_lossy(&out.stdout).trim_end().to_owned();
    let report = sh_in_pod(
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
    let got = verdict::baseline(
        &tests,
        vec![SuiteOutput {
            suite: probe.suite.to_owned(),
            status: out.status,
            report: bytes,
            refusals: Refusals::none(),
        }],
    );
    println!(
        "replica acceptance: rejection probe {} in suite {} on {}: {:?}, {}\n{lines}",
        probe.file,
        probe.suite,
        platform(),
        out.status,
        match &got {
            Ok(r) => summary(r),
            Err(e) => e.to_string(),
        }
    );
    let cases = match cases {
        Some(Ok(cases)) => cases,
        other => panic!("the rejection probe's report: {other:?}"),
    };
    let expected = if frame { 3 } else { 2 };
    assert_eq!(
        cases.len(),
        expected,
        "the rejection probe's cases: {cases:?}"
    );
    if frame {
        for error in [
            "boneli probe: unhandled rejection",
            "boneli probe: vi.waitFor timed out",
            "boneli probe: animation frame",
        ] {
            assert!(
                lines.contains(error),
                "the rejection probe printed no `{error}`:\n{lines}"
            );
        }
    }
    assert!(
        cases
            .iter()
            .all(|c| c.file == probe.file && c.outcome == CaseOutcome::Passed),
        "the rejection probe's cases: {cases:?}"
    );
    assert_eq!(
        out.status,
        ExitStatus::Code(loaded.tests.failure_exit),
        "the rejection probe's exit"
    );
    assert!(
        matches!(&got, Err(ReplicaError::NoReport { detail, .. }) if detail.contains("disagree")),
        "the rejection probe: {got:?}"
    );
}

/// The globs of `--exclude <glob>` pairs.
fn globs(args: &[String]) -> impl Iterator<Item = &String> {
    args.iter()
        .skip_while(|a| *a != "--exclude")
        .skip(1)
        .step_by(2)
}

/// A shipped replica prepared as its acceptance and the pod-order
/// measurement (#285) use it: the configuration loaded, the repository at
/// its pinned commit, the images pulled, the install through the egress
/// and the seal, with every check of the prepare.
pub(crate) struct Shipped {
    // Fields drop in this order: the egress and the pods first, the
    // scratch directory they live in last.
    pub(crate) egress: Egress,
    pub(crate) pods: Pods,
    pub(crate) recorder: Arc<Recorder>,
    pub(crate) git: GitCli,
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
/// egress and sealed, each step checked and printed; `sealed_file` is a
/// file the sealed layers must hold exactly once, with its SHA-256 per
/// platform. The prepared layer is the caller's to release.
pub(crate) fn shipped(file: &str, sealed_file: Option<SealedFile>) -> Shipped {
    let text = config_text(file);
    let config = operator(&text);
    let loaded = load(&config, &LoadPolicy::default()).expect("the configuration loads");
    let repository = loaded.repository.clone().expect("a pinned repository");
    let arch = if platform() == "linux/arm64" {
        Arch::Arm64
    } else {
        Arch::Amd64
    };
    println!(
        "replica acceptance: {} {} at {}; configuration {} B; {}; kernel {}; {} CPU(s)",
        loaded.name,
        repository.url,
        repository.commit,
        text.len(),
        platform(),
        fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap_or_default()
            .trim(),
        std::thread::available_parallelism().map_or(0, |n| n.get())
    );
    let scratch = Scratch::new(&loaded.name);
    df("before", &[&scratch.path(""), Path::new("/tmp")]);

    // The checkout, as the runner fetches a base commit.
    let git = GitCli::open(GitCliConfig {
        git: host_git(),
        root: scratch.path("git"),
        transports: Transports::Https,
        max_workspace_nodes: DEFAULT_MAX_NODES,
        credentials: None,
    })
    .expect("GitCli");
    let commit = CommitSha::parse(&repository.commit).expect("a commit");
    let checkout = timed("fetch at the pinned commit (depth 1)", || {
        git.fetch_base(&RepoUrl::new(repository.url.clone()), &commit)
    })
    .unwrap_or_else(|e| panic!("fetch: {e}"));
    let workspace = WorkspaceBytes::new(git.snapshot(&checkout).expect("the snapshot"));
    println!(
        "replica acceptance: the checkout's workspace: {} B",
        workspace.len()
    );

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
    let data = loaded.data.as_ref().expect("a [data] table");
    let recorder = Arc::new(Recorder {
        pod: Arc::clone(&linux),
        quiet: AtomicBool::new(false),
        suites: Named::of(&loaded),
        seen: Mutex::new(Vec::new()),
        report: Mutex::new(Vec::new()),
        charges: Mutex::new(Vec::new()),
        artifacts: loaded
            .prepare
            .artifacts
            .iter()
            .map(|a| a.destination.clone())
            .collect(),
        seed_suffix: format!("/{}", data.seed_database),
        home: Named::of(&loaded)
            .iter()
            .flat_map(|n| n.environment.iter())
            .find(|(k, _)| k == "HOME")
            .map(|(_, v)| v.clone()),
        scratch: Mutex::new(Vec::new()),
        locks: Mutex::new(Vec::new()),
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
        timeouts: ArtifactTimeouts::default(),
    });
    let pods: Pods = ReplicaPods::new(parts).expect("the parts");
    let mut held = Held {
        pods: &pods,
        open: Vec::new(),
        prepared: Vec::new(),
    };

    // Prepare: the install and the engines through the egress, then the
    // seal of every `node_modules` the install made.
    let allow = pods.egress(&config).expect("the egress allowlist");
    let egress = Egress::start(
        &named_binary(EGRESS_VAR, EGRESS_BUILD),
        &scratch,
        // Its own runtime-directory name, apart from the fixture's
        // `replica` when both run in one process.
        &format!("replica-{}", loaded.name),
        &allow,
    );
    let prepared = timed("prepare (install through the egress, seal)", || {
        pods.prepare(&config, &workspace, Some(egress.broker()))
            .result
    })
    .unwrap_or_else(|e| {
        // The egress's side of a failed install: its connection log and
        // its stderr, whole.
        for file in ["egress.log", "egress.err"] {
            println!(
                "replica acceptance: --- {file}\n{}",
                fs::read_to_string(scratch.path(file)).unwrap_or_default()
            );
        }
        panic!("prepare: {e}")
    });
    held.prepared.push(prepared.clone());
    // The artifacts of this platform: fetched on the runner, then placed
    // before the first step (ADR-070, D3 and D4).
    let hops = hops.lock().unwrap_or_else(PoisonError::into_inner).clone();
    for a in &loaded.prepare.artifacts {
        println!(
            "replica acceptance: artifact {} on {}: {:?}",
            a.name,
            platform(),
            a.source_on(arch).map(|s| (s.url.to_string(), s.bytes))
        );
    }
    println!(
        "replica acceptance: artifact fetch: {} connection(s): {}",
        hops.len(),
        fetch_summary(&hops)
    );
    println!(
        "replica acceptance: artifact placement: {}",
        placement_summary(&recorder.seen())
    );
    let placed = loaded
        .prepare
        .artifacts
        .iter()
        .filter(|a| a.source_on(arch).is_some())
        .count();
    assert_eq!(
        recorder
            .seen()
            .iter()
            .filter(|s| s.what == "artifact read-back")
            .count(),
        placed,
        "one read-back per artifact of this platform"
    );
    // The runner paths (ADR-065, D2) through the port: the declared ones,
    // those the suite commands name and the code checks' (ADR-075, D1).
    let runner_paths: Vec<String> = pods
        .runner_paths(&prepared)
        .expect("the runner paths")
        .iter()
        .map(|p| p.as_str().to_owned())
        .collect();
    assert_eq!(
        runner_paths,
        loaded
            .runner_paths()
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect::<Vec<_>>()
    );
    // The excluded files (ADR-065, D7) through the port: this platform's
    // lists, which are exactly the files the baseline must not report.
    let excluded_files = pods.excluded_files(&prepared).expect("the excluded files");
    assert_eq!(excluded_files, loaded.tests.excluded_files(arch));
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
    println!(
        "replica acceptance: egress allowed {} connection(s) {hosts:?}, refused {} {refused:?}, \
         {down} bytes down",
        allowed.len(),
        refused.len()
    );
    assert!(refused.is_empty(), "the egress refused {refused:?}");
    assert!(
        hosts.keys().all(|h| allow.contains(h)),
        "{hosts:?} against {allow:?}"
    );
    // The pod never reached GitHub: the artifacts came from the runner.
    assert!(
        hosts.keys().all(|h| !h.contains("github")),
        "a GitHub host in the egress records: {hosts:?}"
    );
    let wanted = sealed_file.map(|(path, _)| path.rsplit('/').next().unwrap_or(path));
    let layer = sealed(&scratch.path("sandbox/layers"), wanted);
    let budget = loaded.prepare_limits.workspace_bytes + SEAL_METADATA_BUDGET;
    println!(
        "replica acceptance: sealed {} nodes ({} files and symlinks) of at most \
         {MAX_SEAL_NODES}, {} B of at most {budget} B (ADR-057); file data in 4 KiB pages \
         {} B of the prepare workspace's {} B",
        layer.nodes, layer.files, layer.bytes, layer.pages, loaded.prepare_limits.workspace_bytes
    );
    assert!(layer.nodes <= MAX_SEAL_NODES as u64 && layer.bytes <= budget);
    let charges = recorder
        .charges
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    println!(
        "replica acceptance: sealed layers charged {charges:?} B of disk, each of at most \
         {DEFAULT_LAYER_DISK_BUDGET} B (ADR-064)"
    );
    assert!(!charges.is_empty() && charges.iter().all(|c| *c <= DEFAULT_LAYER_DISK_BUDGET));
    let disk = linux.layer_disk();
    println!(
        "replica acceptance: sealed layers hold {} B of the {} B total layer disk budget \
         (ADR-073); sealing {} B, removing {} B",
        disk.kept, disk.budget, disk.sealing, disk.removing
    );
    assert_eq!(disk.budget, DEFAULT_TOTAL_LAYER_DISK_BUDGET);
    assert!(disk.kept <= DEFAULT_TOTAL_LAYER_DISK_BUDGET);
    assert_eq!((disk.sealing, disk.removing), (0, 0));
    extent_classes(&scratch.path("sandbox/layers"));
    if let Some((path, sha256)) = sealed_file {
        let at: Vec<&Path> = layer.found.iter().map(|(rel, _)| rel.as_path()).collect();
        println!("replica acceptance: sealed files named like {path}: {at:?}");
        assert_eq!(at, [Path::new(path)], "exactly one, at {path}");
        let bytes = fs::read(&layer.found[0].1).expect("read the sealed file");
        let got = super::hex(&Sha256::digest(&bytes));
        println!(
            "replica acceptance: sealed {path}: {} B, SHA-256 {got}",
            bytes.len()
        );
        assert_eq!(got, sha256[usize::from(arch == Arch::Arm64)], "{path}");
    }

    // The caller holds the prepared layer from here on.
    held.prepared.clear();
    drop(held);
    Shipped {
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
    }
}

/// The shipped configuration `file` end to end: the fetch at its pinned
/// commit, the prepare through the egress, the seal, an offline Verify
/// pod, the baseline with its exclusions and their evidence, the data
/// copies per run and the single tests, with what `checks` adds.
pub(super) fn end_to_end(file: &str, checks: &Checks) {
    let total = Instant::now();
    let shipped = shipped(file, checks.sealed_file);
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
    let arch = *arch;
    let data = loaded.data.as_ref().expect("a [data] table");
    let listed_files: Vec<&str> = excluded_files
        .iter()
        .flat_map(|e| e.files.iter().map(RelativePath::as_str))
        .collect();
    assert_eq!(listed_files, checks.unreported, "the excluded files");
    println!(
        "replica acceptance: excluded files on {}: {listed_files:?}",
        platform()
    );
    // The data-step time of every `open`, in milliseconds.
    let mut opens: Vec<u64> = Vec::new();
    let mut held = Held {
        pods,
        open: Vec::new(),
        prepared: vec![prepared.clone()],
    };

    // The code checks (ADR-075) through the port: none on a replica that
    // declares none, which then runs as before.
    let declared = pods.code_checks(prepared).expect("the code checks");
    assert_eq!(
        declared,
        loaded.checks.declared().map(|(c, _)| c).collect::<Vec<_>>()
    );
    assert_eq!(
        declared.is_empty(),
        checks.code_checks.is_none(),
        "the replica's probes against the declared checks {declared:?}"
    );
    // What each open wrote into the workspace, judged as the gates do
    // (ADR-079): in a first pod on the base, the main pod and the scratch
    // files' pod.
    let judge = Judge {
        pods,
        git,
        checkout,
        runner: pods.runner_paths(prepared).expect("the runner paths"),
        seal: &loaded.prepare.seal,
    };
    judge.base_links();
    let mut first_added = OpenAdded::default();
    let mut first_outside = std::collections::BTreeSet::new();
    let mut first_scratch = Vec::new();
    let mut first_open = |pod: &ReplicaPodId| {
        first_added = judge.check(pod, "the first base pod", workspace, &[], None);
        first_outside = open_check::outside_workspace(pods, pod, "the first base pod");
        first_scratch = recorder.scratch_of(&pods.sandbox(pod).expect("the pod's sandbox"));
    };
    // Pod K: the checks on the base in a pod of their own, before the
    // main pod, whose runs must equal them. Without checks the first pod on
    // the base is a plain one.
    let pod_k = match &checks.code_checks {
        None => {
            println!("replica acceptance: no code checks");
            let pod = timed("open (the first base pod)", || {
                pods.open(prepared, Phase::Verify, workspace, vec![])
            })
            .unwrap_or_else(|e| panic!("open the first base pod: {e}"));
            held.open.push(pod.clone());
            first_open(&pod);
            timed("close (the first base pod)", || pods.close(&pod)).expect("close");
            held.open.clear();
            None
        }
        Some(_) => {
            println!("replica acceptance: code checks {declared:?}");
            code_checks::base_links(workspace, runner_paths);
            Some(code_checks::pod_k(
                pods, recorder, &mut held, prepared, workspace, &declared, first_open,
            ))
        }
    };
    // The probe's places (#281, ADR-080 D1), drawn from the checkout.
    let probe_places = checks
        .code_checks
        .as_ref()
        .map(|probes| code_checks::probe_places(git, checkout, loaded, runner_paths, probes));

    // An offline Verify pod: PostgreSQL, the setup, the data steps, the
    // template; with code checks through `open_checked`, as the fix
    // gate's pods B and F.
    let mark = recorder.seen().len();
    let pod = match &pod_k {
        None => {
            let pod = timed(
                "open (PostgreSQL, health, setup, data steps, snapshot, sizing)",
                || pods.open(prepared, Phase::Verify, workspace, vec![]),
            )
            .unwrap_or_else(|e| panic!("open: {e}"));
            held.open.push(pod.clone());
            pod
        }
        Some(k) => {
            let (pod, runs) = code_checks::open_checked(
                pods, recorder, &mut held, prepared, workspace, "main pod",
            )
            .unwrap_or_else(|e| panic!("open_checked (main pod): {e}"));
            code_checks::assert_clean(&runs, &declared, "main pod");
            let statuses = |r: &[CodeCheckRun]| -> Vec<(CodeCheck, ExitStatus)> {
                r.iter().map(|r| (r.check, r.status)).collect()
            };
            assert_eq!(
                statuses(&runs),
                statuses(k),
                "the main pod's checks against pod K's"
            );
            pod
        }
    };
    // M2 (ADR-079): the same open again, judged against the first one's
    // additions as the gate judges its later pods.
    let added = judge.check(&pod, "the main pod", workspace, &[], Some(&first_added));
    judge.same_paths(&first_added, &added);
    let outside = open_check::outside_workspace(pods, &pod, "the main pod");
    // M3 (ADR-089): each absent runner path the configuration lists, made a
    // FIFO and then an empty folder in the main pod, before any run, must be
    // refused by the gates' own judgement (R2); the pod is left as it was.
    timed("planted nodes the export skips", || {
        judge.planted_skipped_nodes(&pod, workspace, &loaded.tests.listed_runner_paths, &added)
    });
    // What the two base opens left before each of their resets (#299,
    // ADR-086), by entry with its SHA-256: printed, not asserted.
    let main_scratch = recorder.scratch_of(&pods.sandbox(&pod).expect("the pod's sandbox"));
    for (n, (a, b)) in first_scratch.iter().zip(&main_scratch).enumerate() {
        let (a, b): (
            std::collections::BTreeSet<&String>,
            std::collections::BTreeSet<&String>,
        ) = (a.entries.iter().collect(), b.entries.iter().collect());
        println!(
            "replica acceptance: scratch before reset {} of the two base opens: {} and {} \
             entries, {} the same (type, size, SHA-256, path), only in the first {:?}, only in \
             the second {:?}",
            n + 1,
            a.len(),
            b.len(),
            a.intersection(&b).count(),
            a.difference(&b).take(50).collect::<Vec<_>>(),
            b.difference(&a).take(50).collect::<Vec<_>>()
        );
    }
    println!(
        "replica acceptance: scratch resets: {} in the first base pod ({:?} ms), {} in the main \
         pod ({:?} ms)",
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
    );
    println!(
        "replica acceptance: outside the workspace: {} entries in one base open and not in the \
         other: {:?}",
        outside.symmetric_difference(&first_outside).count(),
        outside
            .symmetric_difference(&first_outside)
            .take(50)
            .collect::<Vec<_>>()
    );
    if checks.code_checks.is_some() {
        code_checks::after_open(pods, &pod, loaded, workspace, runner_paths);
    }
    let (each, millis) = data_steps(&recorder.seen()[mark..]);
    println!(
        "replica acceptance: data steps of this open: {each}; {:.1} s in all",
        millis as f64 / 1_000.0
    );
    opens.push(millis);
    // The template against ADR-048's sizing rule, as the adapter read it
    // at the end of `open`: before any copy, the only database besides
    // the server's own.
    let maintenance = data
        .url
        .render(&Values {
            database: Some(data.maintenance_database.clone()),
            ..Values::default()
        })
        .expect("the maintenance database's URL");
    // The main pod is locked (#324, ADR-092): it ran the lock once, which
    // printed the data directory, and the session end once, and its one
    // login role is the data role without superuser. The data directory
    // is readable by a superuser only, so it comes from the lock.
    let locks = recorder.locks_of(&pods.sandbox(&pod).expect("the pod's sandbox"));
    let kinds: Vec<&str> = locks.iter().map(|l| l.0.as_str()).collect();
    assert_eq!(kinds, ["server lock", "session end"], "{locks:?}");
    let directory = locks[0].2.clone();
    let millis: u64 = locks.iter().map(|l| l.1).sum();
    println!(
        "replica acceptance: the main pod's lock and session end: {:.3} s together (pass line \
         1.28 s, ADR-092 D8)",
        millis as f64 / 1_000.0
    );
    let roles = psql(
        pods,
        &pod,
        checks.psql,
        &maintenance,
        "SELECT rolname, rolsuper FROM pg_catalog.pg_roles WHERE rolcanlogin ORDER BY rolname",
    );
    println!("replica acceptance: login roles after the open: {roles:?}");
    assert_eq!(roles, "postgres|f", "the one login role (ADR-092, D2)");
    let sizes = psql(
        pods,
        &pod,
        checks.psql,
        &maintenance,
        "SELECT datname || ' ' || pg_database_size(datname) || ' ' || \
         pg_size_bytes(current_setting('max_wal_size')) FROM pg_database \
         WHERE datname NOT IN ('postgres', 'template0', 'template1')",
    );
    let mut fields: Vec<&str> = sizes.split(' ').collect();
    assert_eq!(fields.len(), 3, "one template: {sizes:?}");
    fields.push(&directory);
    let (size, wal) = (
        fields[1].parse::<u64>().expect("a size"),
        fields[2].parse::<u64>().expect("max_wal_size"),
    );
    let stat = exec(
        pods,
        &pod,
        data.container.as_str(),
        "/bin/sh",
        &["-c", "exec stat -f -c '%a %S' -- \"$1\"", "sh", fields[3]],
    );
    let (blocks, block) = stat.split_once(' ').expect("stat -f");
    let free = blocks.parse::<u64>().expect("blocks") * block.parse::<u64>().expect("bsize");
    let need = data.max_live_copies * size + wal;
    println!(
        "replica acceptance: template {} {size} B; sizing rule (ADR-048): {free} B free in {}, \
         need {} x {size} + max_wal_size {wal} = {need} B",
        fields[0], fields[3], data.max_live_copies
    );
    assert!(free >= need);
    println!(
        "replica acceptance: in the pod: node {}, vitest {}, prisma {}",
        exec(pods, &pod, "app", "/usr/local/bin/node", &["--version"]),
        version(pods, &pod, "vitest"),
        version(pods, &pod, "prisma"),
    );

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
    let held_paths = exec(pods, &pod, "app", "/bin/sh", &args);
    let held_paths: Vec<&str> = held_paths.lines().collect();
    println!("replica acceptance: runner paths {runner_paths:?}, in the pod {held_paths:?}");
    for path in checks.runner_present {
        assert!(
            held_paths.contains(path),
            "runner path {path} is not in the pod: {held_paths:?}"
        );
    }

    // The setup left the tracked tree as it was: the generated client and
    // the other outputs are ignored files.
    timed("export and diff against the commit", || {
        let id = pods.sandbox(&pod).expect("the pod's sandbox");
        let exported = pods.sandbox_port().export(&id).expect("export");
        println!(
            "replica acceptance: the workspace after setup: {} B",
            exported.len()
        );
        let diff = git.diff(checkout, &exported).expect("diff");
        assert!(
            diff.is_empty(),
            "the setup changed the tree:\n{}",
            String::from_utf8_lossy(&diff[..diff.len().min(8_000)])
        );
    });

    // What this platform's exclusions keep out (ADR-058, D5). The run does
    // not report an excluded file, so `vitest list` counts it: the files
    // each glob keeps out of the suite's own file list (no file is
    // imported, so a file that cannot load is counted too), which must be
    // at least one, since a glob that matches nothing excludes nothing;
    // and the cases, by a static parse of the files, printed only.
    let mut excluded = 0_usize;
    let mut exclusion_runs: Vec<Excluding> = Vec::new();
    for suite in &loaded.tests.suites {
        let args = exclusions(suite, arch);
        if args.is_empty() {
            continue;
        }
        let environment = literal_environment(suite);
        let (all_files, status) = listed(
            pods,
            &pod,
            &environment,
            suite,
            &["--filesOnly"],
            "\"file\":",
        );
        assert_eq!(status, ExitStatus::Code(0), "vitest list --filesOnly");
        let (all_cases, _) = listed(
            pods,
            &pod,
            &environment,
            suite,
            &["--staticParse"],
            "\"name\":",
        );
        for glob in globs(&args) {
            let (files_left, status) = listed(
                pods,
                &pod,
                &environment,
                suite,
                &["--filesOnly", "--exclude", glob],
                "\"file\":",
            );
            assert_eq!(status, ExitStatus::Code(0), "vitest list --exclude {glob}");
            let (cases_left, _) = listed(
                pods,
                &pod,
                &environment,
                suite,
                &["--staticParse", "--exclude", glob],
                "\"name\":",
            );
            let cases = all_cases.saturating_sub(cases_left);
            println!(
                "replica acceptance: suite {} on {}: --exclude {glob} keeps out {} of {all_files} \
                 file(s) and {cases} of {all_cases} listed case(s) (static parse)",
                suite.name,
                platform(),
                all_files - files_left.min(all_files),
            );
            assert!(
                files_left < all_files,
                "suite {}: --exclude {glob} keeps out no file",
                suite.name
            );
            excluded += cases;
        }
        exclusion_runs.push((suite, environment, args));
    }

    // The baseline, on run r1's copy of the data.
    let report = timed("baseline", || {
        pods.test(&pod, &run("r1"), &Selection::Baseline)
    })
    .unwrap_or_else(|e| {
        let e = e.to_string();
        panic!(
            "baseline: {e}\nthe report there:\n{}",
            recorder.report_near(&e)
        )
    });
    println!("replica acceptance: baseline: {}", summary(&report));
    if let Some(probes) = &checks.code_checks {
        for (suite, before) in probes.passed_before {
            let now = report
                .runs
                .iter()
                .filter(|r| r.suite == *suite)
                .flat_map(|r| &r.cases)
                .filter(|c| c.outcome == CaseOutcome::Passed)
                .count();
            println!(
                "replica acceptance: suite {suite} after the checks: {now} passed, {before} \
                 measured before them"
            );
        }
    }
    for suite in &loaded.tests.suites {
        let args = exclusions(suite, arch);
        println!(
            "replica acceptance: suite {} on {}: min_passed {}, {} exclusion argument(s) {args:?}",
            suite.name,
            platform(),
            suite.min_passed,
            args.len()
        );
    }
    let reported = report.runs.iter().map(|r| r.cases.len()).sum::<usize>();
    println!(
        "replica acceptance: excluded on {}: {excluded} case(s) of {} ({:.2} %)",
        platform(),
        excluded + reported,
        100.0 * excluded as f64 / (excluded + reported).max(1) as f64
    );
    let seen = recorder.seen();
    for (i, s) in seen.iter().enumerate() {
        if s.what.starts_with("cat") {
            let of = seen[..i]
                .iter()
                .rev()
                .find(|p| p.what.starts_with("baseline ") || p.what.starts_with("single "))
                .map_or("?", |p| p.what.as_str());
            println!("replica acceptance: report of {of}: {} B", s.stdout);
        }
    }
    for (suite, environment, args) in &exclusion_runs {
        let whole = timed(
            &format!("suite {} without its exclusions", suite.name),
            || without_exclusions(pods, &pod, environment, suite),
        );
        println!(
            "replica acceptance: suite {} without its exclusions: {whole}",
            suite.name
        );
        for glob in globs(args) {
            let alone = timed(&format!("the excluded {glob} on its own"), || {
                excluded_alone(pods, &pod, environment, suite, glob)
            });
            println!("replica acceptance: the excluded {glob} on its own: {alone}");
        }
    }
    let leaked: Vec<&TestCase> = report
        .runs
        .iter()
        .flat_map(|r| &r.cases)
        .filter(|c| checks.unreported.contains(&c.file.as_str()))
        .collect();
    assert!(leaked.is_empty(), "excluded files reported: {leaked:?}");
    // Each excluded file alone, as the fix gate runs it (ADR-065, D7):
    // the time and the report, which holds only that file's cases and
    // only its suite's run. A `NoReport` is printed as such, not failed:
    // a file excluded for a late rejection may end that way (ADR-071), and
    // the acceptance does not turn its flake into its own.
    for e in excluded_files {
        for file in &e.files {
            let got = timed(&format!("File of the excluded {}", file.as_str()), || {
                pods.test(&pod, &run("r1"), &Selection::File { file: file.clone() })
            });
            match got {
                Ok(r) => {
                    println!(
                        "replica acceptance: File of the excluded {}: {}",
                        file.as_str(),
                        summary(&r)
                    );
                    assert!(
                        r.runs.iter().all(|run| run.suite == e.suite),
                        "{}: {}",
                        file.as_str(),
                        summary(&r)
                    );
                    let cases: Vec<&TestCase> = r.runs.iter().flat_map(|run| &run.cases).collect();
                    assert!(!cases.is_empty(), "{}: no case", file.as_str());
                    assert!(
                        cases.iter().all(|c| c.file == file.as_str()),
                        "{}: {cases:?}",
                        file.as_str()
                    );
                }
                Err(ReplicaError::NoReport { detail, .. }) => println!(
                    "replica acceptance: File of the excluded {}: NoReport (ADR-071): {detail}",
                    file.as_str()
                ),
                Err(other) => panic!("File of the excluded {}: {other}", file.as_str()),
            }
        }
    }

    // vitest's junit layout (ADR-058, D6): the file relative to the root
    // in `classname`, no `file` attribute, describe blocks joined by ` > `.
    let xml = exec(
        pods,
        &pod,
        "app",
        "/bin/sh",
        &[
            "-c",
            "head -c 1200 /tmp/junit.xml; echo; grep -c '<testcase ' /tmp/junit.xml",
        ],
    );
    println!("replica acceptance: the last report's head and case count:\n{xml}");
    assert!(xml.contains(" classname=\""), "{xml}");
    assert!(!xml.contains(" file=\""), "{xml}");
    assert!(report.green, "{}", summary(&report));
    for (suite, r) in loaded.tests.suites.iter().zip(&report.runs) {
        let passed = r
            .cases
            .iter()
            .filter(|c| c.outcome == CaseOutcome::Passed)
            .count() as u64;
        assert!(passed >= suite.min_passed, "{}: {passed}", suite.name);
    }

    // Data per run: a row r1 writes is absent from r2's copy, which is
    // made from the template only now.
    timed("data copies per run", || {
        let u1 = pods
            .run_data(&pod, &run("r1"))
            .expect("r1's data")
            .database_url
            .expect("r1's url");
        psql(
            pods,
            &pod,
            checks.psql,
            &u1,
            "CREATE TABLE boneli_marker (v text); INSERT INTO boneli_marker VALUES ('r1')",
        );
        let u2 = pods
            .run_data(&pod, &run("r2"))
            .expect("r2's data")
            .database_url
            .expect("r2's url");
        assert_ne!(u1, u2);
        assert_eq!(
            psql(
                pods,
                &pod,
                checks.psql,
                &u2,
                "SELECT to_regclass('boneli_marker') IS NULL"
            ),
            "t"
        );
        let (sql, what, holds) = checks.fresh_copy;
        let answer = psql(pods, &pod, checks.psql, &u2, sql);
        println!("replica acceptance: {what} in r2's fresh copy: {answer}");
        assert!(holds(&answer), "{what}: {answer}");
        assert_eq!(
            pods.run_data(&pod, &run("r1"))
                .expect("r1 again")
                .database_url
                .as_deref(),
            Some(u1.as_str())
        );
        // Every run up to the bound gets its copy, the next one none.
        let bound = loaded.data.as_ref().map_or(0, |d| d.max_live_copies);
        for k in 3..=bound {
            pods.run_data(&pod, &run(&format!("r{k}")))
                .unwrap_or_else(|e| panic!("r{k}'s data: {e}"));
        }
        let past = pods.run_data(&pod, &run(&format!("r{}", bound + 1)));
        assert!(matches!(past, Err(ReplicaError::Data { .. })), "{past:?}");
    });
    if let Some(check) = checks.in_pod {
        check(pods, &pod, loaded);
    }

    // Single tests from the baseline: the most deeply nested case, the
    // first case of the suites `checks` names, the longest name and the
    // replica's own. vitest writes a line break in a name raw into the
    // `name` attribute, which XML reads as a space (ADR-058, D6), so a
    // name with two spaces in a row is most likely such a name and cannot
    // be selected; one of them is run below and must not be green.
    let multiline = |c: &&TestCase| c.name.contains("  ");
    let passed = |suite: &str| -> Vec<&TestCase> {
        let mut cases: Vec<&TestCase> = report
            .runs
            .iter()
            .filter(|r| r.suite == suite)
            .flat_map(|r| &r.cases)
            .filter(|c| c.outcome == CaseOutcome::Passed && !c.name.contains(['\n', '\r']))
            .filter(|c| !multiline(c))
            .collect();
        cases.sort_by(|a, b| (&a.file, &a.name).cmp(&(&b.file, &b.name)));
        cases
    };
    let mut picks: Vec<(String, &TestCase)> = Vec::new();
    let nested = passed(checks.nested_in)
        .into_iter()
        .max_by_key(|c| {
            (
                c.name.matches(" > ").count(),
                std::cmp::Reverse((&c.file, &c.name)),
            )
        })
        .expect("a case to nest");
    picks.push(("nested".to_owned(), nested));
    for suite in checks.first_of {
        let first = passed(suite)
            .into_iter()
            .next()
            .unwrap_or_else(|| panic!("a passed case of {suite}"));
        picks.push(((*suite).to_owned(), first));
    }
    let longest = loaded
        .tests
        .suites
        .iter()
        .flat_map(|s| passed(&s.name))
        .max_by_key(|c| (c.name.len(), std::cmp::Reverse((&c.file, &c.name))))
        .expect("a case");
    picks.push(("longest name".to_owned(), longest));
    for (why, matches) in checks.singles {
        let found: Vec<&TestCase> = loaded
            .tests
            .suites
            .iter()
            .flat_map(|s| passed(&s.name))
            .filter(|c| matches(c))
            .collect();
        assert_eq!(found.len(), 1, "{why}: {found:?}");
        picks.push(((*why).to_owned(), found[0]));
    }
    for (why, case) in &picks {
        let got = timed(
            &format!("single ({why}) {:?} in {}", case.name, case.file),
            || pods.test(&pod, &run("r2"), &single(&case.file, &case.name)),
        )
        .unwrap_or_else(|e| panic!("single {:?}: {e}", case.name));
        let [p, f, e, s] = got
            .runs
            .iter()
            .map(|r| outcome_counts(&r.cases))
            .fold([0; 4], |a, b| {
                [a[0] + b[0], a[1] + b[1], a[2] + b[2], a[3] + b[3]]
            });
        println!(
            "replica acceptance: single ({why}): green {}, passed {p}, failed {f}, errored {e}, \
             skipped {s}",
            got.green
        );
        assert!(got.green, "{}", summary(&got));
        assert!(p >= 1);
    }
    let lines: Vec<&TestCase> = report
        .runs
        .iter()
        .flat_map(|r| &r.cases)
        .filter(|c| c.outcome == CaseOutcome::Passed && multiline(c))
        .collect();
    println!(
        "replica acceptance: passed cases whose name holds two spaces in a row (a line break \
         in vitest's name): {}",
        lines.len()
    );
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
        let got = timed(&format!("single ({why}) {name:?} in {file}"), || {
            pods.test(&pod, &run("r2"), &single(file, name))
        });
        println!(
            "replica acceptance: single ({why}): {}",
            match &got {
                Ok(r) => summary(r),
                Err(e) => e.to_string(),
            }
        );
        assert!(
            !got.as_ref().is_ok_and(|r| r.green),
            "single ({why}) {name:?} in {file} was green"
        );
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
    println!(
        "replica acceptance: files with two spaces in a row in a passed case's name: \
         {line_files:?}"
    );
    assert!(
        !checks.two_spaces || !line_files.is_empty(),
        "no passed case's name holds two spaces in a row"
    );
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
        let path = RelativePath::parse(f).expect("a path");
        let suite = &file_test(&loaded.tests, &path)
            .expect("a suite takes the file")
            .0
            .name;
        let before: Vec<&TestCase> = report
            .runs
            .iter()
            .filter(|r| &r.suite == suite)
            .flat_map(|r| &r.cases)
            .filter(|c| &c.file == f)
            .collect();
        let got = timed(&format!("file ({why}) {f}"), || {
            pods.test(&pod, &run("r2"), &whole(f))
        })
        .unwrap_or_else(|e| panic!("file {f}: {e}"));
        let after: Vec<&TestCase> = got.runs.iter().flat_map(|r| &r.cases).collect();
        let [p, fl, e, sk] = got
            .runs
            .iter()
            .map(|r| outcome_counts(&r.cases))
            .fold([0; 4], |a, b| {
                [a[0] + b[0], a[1] + b[1], a[2] + b[2], a[3] + b[3]]
            });
        println!(
            "replica acceptance: file ({why}) {f} in suite {suite}: green {}, {} case(s) \
             (baseline {}): passed {p}, failed {fl}, errored {e}, skipped {sk}",
            got.green,
            after.len(),
            before.len()
        );
        assert_eq!(named(&after), named(&before), "{}", summary(&got));
        let every = before.iter().all(|c| c.outcome == CaseOutcome::Passed);
        assert_eq!(got.green, every, "{}", summary(&got));
    }
    // What must not be green as a single test must not be green as a
    // file either (a refusal counts).
    for (why, f, _) in checks.not_green {
        let got = timed(&format!("file ({why}) {f}"), || {
            pods.test(&pod, &run("r2"), &whole(f))
        });
        println!(
            "replica acceptance: file ({why}) {f}: {}",
            match &got {
                Ok(r) => summary(r),
                Err(e) => e.to_string(),
            }
        );
        assert!(
            !got.as_ref().is_ok_and(|r| r.green),
            "file ({why}) {f} was green"
        );
    }

    if let Some(probe) = checks.frame_probe {
        timed("frame probe", || frame_probe(pods, &pod, probe));
    }
    // Last before the pod closes, so the planted file touches no other
    // check (ADR-071, D3).
    let frame = checks.frame_probe.is_some();
    if let Some(probe) = checks.rejection_probe {
        timed(&format!("rejection probe in {}", probe.suite), || {
            rejection_probe(pods, &pod, loaded, arch, probe, frame)
        });
    }

    // Last in the main pod: the trace of setup's inputs, the exposure
    // probe and the tools' exit codes (#233).
    if let Some(probes) = &checks.code_checks {
        code_checks::trace_and_probe(pods, &pod, loaded, runner_paths, probes);
    }
    // Then Biome per rule of the lint plant on the probe's places (#281).
    if let Some(places) = &probe_places {
        code_checks::biome_per_rule(pods, &pod, loaded, &places.drawn);
    }

    timed("close", || pods.close(&pod)).expect("close");
    held.open.clear();

    // Pods P (planted findings) and G (the guarded link changed), each
    // alone.
    if let Some(probes) = &checks.code_checks {
        code_checks::pod_p(
            pods, recorder, &mut held, prepared, workspace, loaded, probes,
        );
        code_checks::pod_g(pods, recorder, &mut held, prepared, workspace, probes);
    }
    // Pods L and T of the code-check probe (#281, ADR-080), each alone.
    if let Some(places) = &probe_places {
        code_checks::probe_pods(pods, recorder, &held, prepared, workspace, loaded, places);
    }
    // The per-fix probe's pods (#296, ADR-084 D7), alone.
    if checks.code_checks.is_some() {
        code_checks::fix_probe_pods(pods, &held, git, checkout, prepared, loaded, runner_paths);
    }

    // The shapes a failing reproduction test can take, in a pod of their
    // own: in the checkout's pod the baseline would run them too.
    let scratch_files: Vec<(String, &str)> = VITEST_SCRATCH
        .iter()
        .map(|(name, text)| (format!("{}/{name}", checks.scratch_dir), *text))
        .collect();
    let scratch_workspace = workspace_plus(
        workspace,
        scratch_files
            .iter()
            .map(|(p, text)| (p.as_str(), text.as_bytes().to_vec()))
            .collect(),
    );
    let mark = recorder.seen().len();
    let spod = timed("open (the scratch files' pod)", || {
        pods.open(prepared, Phase::Verify, &scratch_workspace, vec![])
    })
    .unwrap_or_else(|e| panic!("open the scratch pod: {e}"));
    held.open.push(spod.clone());
    // As the gates judge pods T and F: opened without the code checks, from
    // the base with new files.
    let extra: Vec<&str> = scratch_files.iter().map(|(p, _)| p.as_str()).collect();
    judge.check(
        &spod,
        "the scratch files' pod",
        &scratch_workspace,
        &extra,
        Some(&first_added),
    );
    let (each, millis) = data_steps(&recorder.seen()[mark..]);
    println!(
        "replica acceptance: data steps of this open: {each}; {:.1} s in all",
        millis as f64 / 1_000.0
    );
    opens.push(millis);
    for (path, _) in &scratch_files {
        let path = path.as_str();
        let got = timed(&format!("file {path}"), || {
            pods.test(&spod, &run("s"), &whole(path))
        });
        let xml = exec(
            pods,
            &spod,
            "app",
            "/bin/sh",
            &["-c", "head -c 6000 /tmp/junit.xml 2>&1 || true"],
        );
        let cases = match &got {
            Ok(r) => r
                .runs
                .iter()
                .flat_map(|r| &r.cases)
                .map(|c| format!("\n    {:?} {:?} {:?}", c.outcome, c.file, c.name))
                .collect::<String>(),
            Err(_) => String::new(),
        };
        println!(
            "replica acceptance: file {path}: {}{cases}\nits report:\n{xml}",
            match &got {
                Ok(r) => summary(r),
                Err(e) => format!("{e:?}"),
            }
        );
        let name = path.rsplit('/').next().unwrap_or(path);
        if name == "none.test.ts" {
            // Whatever vitest writes for a file with no test, it is no
            // pass: under Cal.diy's `passWithNoTests` it exits 0 with an
            // empty suite, so `Selection`; without it (Documenso) it
            // fails one case named after the file (ADR-065, D1; ADR-078,
            // D2).
            assert!(!got.as_ref().is_ok_and(|r| r.green), "{path}: {got:?}");
            continue;
        }
        let report = got.unwrap_or_else(|e| panic!("file {path}: {e}"));
        if name == "linebreak.test.ts" {
            // A name with a real line break (ADR-065, D1): green by its
            // file, one passed case, though no single test can select it.
            let cases: Vec<&TestCase> = report.runs.iter().flat_map(|r| &r.cases).collect();
            assert!(report.green, "{path}: {}", summary(&report));
            assert_eq!(cases.len(), 1, "{path}: {}", summary(&report));
            assert_eq!(cases[0].outcome, CaseOutcome::Passed);
            let case = cases[0].name.clone();
            let alone = timed(&format!("single (line break) {case:?}"), || {
                pods.test(&spod, &run("s"), &single(path, &case))
            });
            println!(
                "replica acceptance: single (line break) {case:?} in {path}: {}",
                match &alone {
                    Ok(r) => summary(r),
                    Err(e) => format!("{e:?}"),
                }
            );
            assert!(
                !alone.as_ref().is_ok_and(|r| r.green),
                "the line-break test {case:?} was green alone: {alone:?}"
            );
            continue;
        }
        let cases: Vec<(&str, &str, CaseOutcome)> = report
            .runs
            .iter()
            .flat_map(|r| &r.cases)
            .map(|c| (c.file.as_str(), c.name.as_str(), c.outcome))
            .collect();
        // Measured (ADR-065, D1), as with Node: a failure inside a case is
        // that case failed, after the cases that passed; a file that does
        // not load is one failed case named after the file. Every one
        // exits 1.
        let expected: &[(&str, &str, CaseOutcome)] = match name {
            "assert.test.ts" => &[
                (path, "passes first", CaseOutcome::Passed),
                (path, "fails an assertion", CaseOutcome::Failed),
            ],
            "typeerror.test.ts" => &[(path, "throws a TypeError", CaseOutcome::Failed)],
            _ => &[(path, path, CaseOutcome::Failed)],
        };
        assert_eq!(cases, expected, "{path}: {}", summary(&report));
        assert!(
            report.runs.iter().all(|r| r.status == ExitStatus::Code(1)),
            "{path}: {}",
            summary(&report)
        );
        assert!(!report.green, "{path}: {}", summary(&report));
    }
    timed("close (the scratch files' pod)", || pods.close(&spod)).expect("close");
    held.open.clear();
    timed("release", || pods.release(prepared)).expect("release");
    held.prepared.clear();
    drop(held);
    let refused = egress.records("refused");
    assert!(refused.is_empty(), "the egress refused {refused:?}");
    let peak = fs::read_to_string(parent().path().join("memory.peak")).unwrap_or_default();
    println!(
        "replica acceptance: memory.peak of the delegated cgroup: {} B",
        peak.trim()
    );
    let mut table: BTreeMap<String, (usize, u64, usize, u64)> = BTreeMap::new();
    for s in recorder.seen() {
        let e = table.entry(s.what).or_default();
        e.0 += 1;
        e.1 = e.1.max(s.millis);
        e.2 = e.2.max(s.stdout + s.stderr);
        e.3 = e.3.max(s.pod_peak);
    }
    for (what, (n, millis, out, peak)) in &table {
        println!(
            "replica acceptance: command {what}: {n} run(s), slowest {:.1} s, largest output \
             {out} B, pod memory.peak after it {peak} B",
            *millis as f64 / 1_000.0
        );
    }
    df("after", &[&scratch.path(""), Path::new("/tmp")]);
    println!(
        "replica acceptance: data steps per open: {:?} s",
        opens
            .iter()
            .map(|m| *m as f64 / 1_000.0)
            .collect::<Vec<_>>()
    );
    println!(
        "replica acceptance: total {:.1} s",
        total.elapsed().as_secs_f64()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn case(file: &str, name: &str, outcome: CaseOutcome) -> TestCase {
        TestCase {
            file: file.to_owned(),
            name: name.to_owned(),
            outcome,
            failures: Vec::new(),
        }
    }

    fn report(cases: Vec<TestCase>) -> TestReport {
        TestReport {
            runs: vec![SuiteRun {
                suite: "unit".to_owned(),
                status: ExitStatus::Code(1),
                cases,
                refusals: Refusals::none(),
            }],
            green: false,
        }
    }

    #[test]
    fn summary_output_is_unchanged_by_the_shared_helper() {
        let got = summary(&report(vec![
            case("a.test.ts", "passes", CaseOutcome::Passed),
            case("a.test.ts", "fails", CaseOutcome::Failed),
            case("b.test.ts", "skipped", CaseOutcome::Skipped),
            case("b.test.ts", "errs \"quoted\"", CaseOutcome::Errored),
            case("c.test.ts", "fails\nagain", CaseOutcome::Failed),
        ]));
        assert_eq!(
            got,
            "green false\n  suite unit Code(1): 5 cases in 3 files: passed 1, failed 2, \
             errored 1, skipped 1; refusals 0 kind(s), complete true\
             \n    Failed \"a.test.ts\" \"fails\"\
             \n    Errored \"b.test.ts\" \"errs \\\"quoted\\\"\"\
             \n    Failed \"c.test.ts\" \"fails\\nagain\""
        );
        // At most 100 named per suite, no trailer.
        let many: Vec<TestCase> = (0..101)
            .map(|i| case("d.test.ts", &format!("case {i}"), CaseOutcome::Failed))
            .collect();
        let got = summary(&report(many));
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
}
