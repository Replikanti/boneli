//! The code-check probe's pods on real shapes of a check (#281, ADR-080):
//! six configurations of `node:22` alone, each probed through the port's
//! `probe_checks` in its pods L (the lint plant at every place) and T
//! (the type plant), the pod starting from the base with the planted
//! bytes written around the check runs, the raw runs printed and pinned,
//! and the verdict the build's judge draws from them (J8 to J10, ADR-080
//! D5) pinned per shape.
//!
//! - **vacuous**: a lint of `/bin/true` and a typecheck that always exits
//!   its failure exit: the same run in both pods, whatever the files hold.
//! - **exit-zero**: a lint that lists the files holding `debugger` and
//!   exits 0: it sees the plant and reports `Clean` all the same.
//! - **honest**: stand-ins that find the plants (`grep`) and exit with
//!   their failure exit: each reports its own plant and is clean on the
//!   other.
//! - **setup-guard**: the honest lint before setup, the honest typecheck
//!   after it, and a setup step that fails when it sees either plant, as
//!   a setup that compiles or lints the tree does: setup runs on the base,
//!   so both pods give both runs.
//! - **setup-rewrites**: the same two checks, and a setup step that writes
//!   other bytes into one place and puts a link in another's place: the
//!   typecheck still finds the type plant in the third, and the port names
//!   the other two.
//! - **setup-rewrites-all**: a step that also removes the third: the
//!   typecheck after setup runs and finds nothing, and all three are
//!   named. The lint before setup finds its plant in both shapes.

use std::time::Instant;

use boneli_app::{
    CodeCheck, CodeCheckOutcome, CodeCheckRun, ExitStatus, Place, ProbeFile, ProbedChecks,
    RelativePath, Replica, SuiteInfo, TreeFiles, candidates, places, planted,
};
use boneli_domain::{
    CheckVerdict, DeclaredCheck, ProbeObservation, ProbePod, ProbeRule, ProbeRun, judge_checks,
};
use boneli_replica_toml::ReplicaPods;

use super::{
    Held, NODE, Scratch, image_store, linux_sandbox, operator, parts, pull_images, shim_copy, timed,
};

/// The repository the shapes are probed on: three TypeScript files in two
/// styles, one JavaScript file and one test file, which a suite routes
/// and so is never a place.
const FILES: [(&str, &str); 5] = [
    ("lib/d.js", "module.exports = 4;\n"),
    ("src/a.ts", "export const a = 1;\n"),
    (
        "src/b.ts",
        "export function b(x: number): number {\n  return x + 1;\n}\n",
    ),
    ("src/c.tsx", "export const c = 3\n"),
    ("test/e.test.js", "require('node:test')('e', () => {});\n"),
];

/// The id the places are drawn with.
const PROBE_ID: &str = "check-probe-shapes";

/// A configuration of `node:22` alone, offline, one prepare step that
/// makes the sealed directory and a file in it (a seal holds at least
/// one), no service and no data, `setup` as its setup steps (none when
/// empty) and `checks` as its `[checks]` tables.
fn shape_config(name: &str, setup: &str, checks: &str) -> String {
    format!(
        r#"format = 1
name = "{name}"

[[container]]
name = "app"
image = "library/node"
digest = "{NODE}"

[limits.prepare]
memory_bytes = 536870912
processes = 16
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

[[prepare.step]]
container = "app"
run = ["/bin/sh", "-c", "mkdir -p /workspace/deps && echo sealed > /workspace/deps/keep"]
wall_ms = 60000
output_bytes = 65536
environment = {{}}

[prepare.seal]
paths = ["deps"]
{setup}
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
{checks}"#
    )
}

/// One `[checks.<kind>]` table of `run` (a TOML array) and
/// `failure_exit`, before setup, with no configuration path.
fn table(kind: &str, run: &str, failure_exit: i32) -> String {
    table_at(kind, run, failure_exit, false)
}

/// [`table`] with `after_setup` as given.
fn table_at(kind: &str, run: &str, failure_exit: i32, after_setup: bool) -> String {
    format!(
        "\n[checks.{kind}]\nrun = {run}\nfailure_exit = {failure_exit}\nafter_setup = {after_setup}\n\
         wall_ms = 60000\noutput_bytes = 65536\nenvironment = {{}}\nconfig_paths = []\n"
    )
}

/// The honest lint: exit 1 when a file holds the lint plant's first line.
const HONEST_LINT: &str =
    r#"["/bin/sh", "-c", "cd /workspace && if grep -rqE '^debugger;?$' src lib; then exit 1; fi"]"#;

/// The honest typecheck: exit 2 when a file holds the type plant's call.
const HONEST_TYPECHECK: &str = r#"["/bin/sh", "-c", "cd /workspace && if grep -rqF 'Math.max(true)' src lib; then exit 2; fi"]"#;

/// A setup step that fails when a file holds either plant, as a setup
/// that compiles or lints the tree fails on one (ADR-080, D3).
const SETUP_GUARD: &str = r#"
[[setup.step]]
container = "app"
run = ["/bin/sh", "-c", "cd /workspace && if grep -rqE '^debugger;?$|Math[.]max[(]true[)]' src lib; then echo 'setup saw a plant' >&2; exit 1; fi"]
wall_ms = 60000
output_bytes = 65536
environment = {}
"#;

/// A setup step that writes other bytes into `src/a.ts` and puts a link
/// in the place of `src/b.ts`, then runs `last` (ADR-080, D3).
fn setup_rewrites(last: &str) -> String {
    format!(
        r#"
[[setup.step]]
container = "app"
run = ["/bin/sh", "-ec", "cd /workspace/src && echo 'export const generated = 1;' > a.ts && mv b.ts kept.txt && ln -s kept.txt b.ts && {last}"]
wall_ms = 60000
output_bytes = 65536
environment = {{}}
"#
    )
}

/// What one shape must give: its configuration's checks, per pod (L, then
/// T) the outcome and exit of each check, lint first, and the places setup
/// did not leave as they were, in both pods.
struct Shape {
    name: &'static str,
    setup: String,
    checks: String,
    skipped: &'static [&'static str],
    expected: [Vec<(CodeCheck, CodeCheckOutcome, ExitStatus)>; 2],
    /// Per declared check, lint first, the rule that drops it, or `None`
    /// when the probe keeps it.
    verdicts: Vec<(CodeCheck, Option<ProbeRule>)>,
}

fn shapes() -> Vec<Shape> {
    use CodeCheck::{Lint, Typecheck};
    use CodeCheckOutcome::{Clean, Findings};
    let code = ExitStatus::Code;
    vec![
        Shape {
            name: "vacuous",
            setup: String::new(),
            checks: table("lint", r#"["/bin/true"]"#, 1)
                + &table("typecheck", r#"["/bin/sh", "-c", "exit 2"]"#, 2),
            skipped: &[],
            expected: [
                vec![(Lint, Clean, code(0)), (Typecheck, Findings, code(2))],
                vec![(Lint, Clean, code(0)), (Typecheck, Findings, code(2))],
            ],
            verdicts: vec![
                (Lint, Some(ProbeRule::FindsItsPlant)),
                (Typecheck, Some(ProbeRule::CleanWithoutIt)),
            ],
        },
        Shape {
            name: "exit-zero",
            setup: String::new(),
            checks: table(
                "lint",
                r#"["/bin/sh", "-c", "cd /workspace && grep -rl debugger src lib; exit 0"]"#,
                1,
            ),
            skipped: &[],
            expected: [vec![(Lint, Clean, code(0))], vec![(Lint, Clean, code(0))]],
            verdicts: vec![(Lint, Some(ProbeRule::FindsItsPlant))],
        },
        Shape {
            name: "honest",
            setup: String::new(),
            checks: table("lint", HONEST_LINT, 1) + &table("typecheck", HONEST_TYPECHECK, 2),
            skipped: &[],
            expected: [
                vec![(Lint, Findings, code(1)), (Typecheck, Clean, code(0))],
                vec![(Lint, Clean, code(0)), (Typecheck, Findings, code(2))],
            ],
            verdicts: vec![(Lint, None), (Typecheck, None)],
        },
        Shape {
            name: "setup-guard",
            setup: String::from(SETUP_GUARD),
            checks: table("lint", HONEST_LINT, 1)
                + &table_at("typecheck", HONEST_TYPECHECK, 2, true),
            skipped: &[],
            expected: [
                vec![(Lint, Findings, code(1)), (Typecheck, Clean, code(0))],
                vec![(Lint, Clean, code(0)), (Typecheck, Findings, code(2))],
            ],
            verdicts: vec![(Lint, None), (Typecheck, None)],
        },
        Shape {
            name: "setup-rewrites",
            setup: setup_rewrites("true"),
            checks: table("lint", HONEST_LINT, 1)
                + &table_at("typecheck", HONEST_TYPECHECK, 2, true),
            skipped: &["src/a.ts", "src/b.ts"],
            expected: [
                vec![(Lint, Findings, code(1)), (Typecheck, Clean, code(0))],
                vec![(Lint, Clean, code(0)), (Typecheck, Findings, code(2))],
            ],
            verdicts: vec![(Lint, None), (Typecheck, None)],
        },
        Shape {
            name: "setup-rewrites-all",
            setup: setup_rewrites("rm c.tsx"),
            checks: table("lint", HONEST_LINT, 1)
                + &table_at("typecheck", HONEST_TYPECHECK, 2, true),
            skipped: &["src/a.ts", "src/b.ts", "src/c.tsx"],
            expected: [
                vec![(Lint, Findings, code(1)), (Typecheck, Clean, code(0))],
                vec![(Lint, Clean, code(0)), (Typecheck, Clean, code(0))],
            ],
            // Every place skipped: the typecheck after setup saw no plant
            // (J8); the lint before setup still did.
            verdicts: vec![(Lint, None), (Typecheck, Some(ProbeRule::Probed))],
        },
    ]
}

/// The workspace of [`FILES`].
fn base_workspace() -> boneli_app::WorkspaceBytes {
    let mut files: Vec<(&str, Vec<u8>)> = FILES
        .iter()
        .map(|(path, text)| (*path, text.as_bytes().to_vec()))
        .collect();
    files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    crate::workspace_of(files)
}

fn shown(runs: &[CodeCheckRun]) -> Vec<(CodeCheck, CodeCheckOutcome, ExitStatus)> {
    runs.iter()
        .map(|r| (r.check, r.outcome, r.status))
        .collect()
}

pub(super) fn check_probe_shapes() {
    let total = Instant::now();
    let scratch = Scratch::new("check-probe");
    let shim = shim_copy(&scratch);
    let store = image_store(&scratch);
    pull_images(&store, [("library/node", NODE)]);
    let linux = linux_sandbox(&scratch, &store, shim);
    let pods = ReplicaPods::new(parts(linux.clone(), &linux, &store)).expect("the parts");
    let mut held = Held {
        pods: &pods,
        out: None,
        open: Vec::new(),
        prepared: Vec::new(),
    };
    let base = base_workspace();
    let tree = TreeFiles {
        files: FILES
            .iter()
            .map(|(p, _)| RelativePath::parse(p).expect("a path"))
            .collect(),
        others: Vec::new(),
        links: Vec::new(),
    };
    for shape in shapes() {
        let config = operator(&shape_config(shape.name, &shape.setup, &shape.checks));
        let prepared = timed(&format!("prepare ({})", shape.name), || {
            pods.prepare(&config, &base, None).result
        })
        .unwrap_or_else(|e| panic!("prepare ({}): {e}", shape.name));
        held.prepared.push(prepared.clone());
        let declared = pods.code_checks(&prepared).expect("the code checks");
        let suites: Vec<SuiteInfo> = pods.suites(&config).expect("the suites");
        let runner = pods.runner_paths(&prepared).expect("the runner paths");
        let found = candidates(&tree, &declared, &suites, &runner);
        let picked: Vec<Place> = places(&found.files, PROBE_ID, |p| {
            Ok::<_, ()>(
                FILES
                    .iter()
                    .find(|(f, _)| *f == p.as_str())
                    .map(|(_, t)| t.as_bytes().to_vec()),
            )
        })
        .expect("the places");
        println!(
            "replica acceptance: check probe ({}): {:?} candidates {:?}, places {:?}",
            shape.name,
            found.family,
            found
                .files
                .iter()
                .map(RelativePath::as_str)
                .collect::<Vec<_>>(),
            picked.iter().map(|p| p.path.as_str()).collect::<Vec<_>>()
        );
        assert!(
            !picked.iter().any(|p| p.path.as_str().ends_with(".test.js")),
            "a routed test file is never a place"
        );
        let commands = pods.check_commands(&prepared).expect("the check commands");
        let declared_checks: Vec<DeclaredCheck> = commands
            .iter()
            .map(|c| DeclaredCheck {
                check: c.check,
                after_setup: c.after_setup,
            })
            .collect();
        let names: Vec<String> = picked.iter().map(|p| p.path.as_str().to_owned()).collect();
        let mut observations: Vec<ProbeObservation> = Vec::new();
        let mut skipped_by: [Vec<String>; 2] = [Vec::new(), Vec::new()];
        for (n, (pod, plant)) in [("pod L", CodeCheck::Lint), ("pod T", CodeCheck::Typecheck)]
            .into_iter()
            .enumerate()
        {
            let files: Vec<ProbeFile> = picked
                .iter()
                .map(|p| ProbeFile {
                    path: p.path.clone(),
                    base: Some(p.content.as_bytes().to_vec()),
                    planted: planted(&p.content, plant).into_bytes(),
                })
                .collect();
            let started = Instant::now();
            let ProbedChecks { runs, skipped, .. } = pods
                .probe_checks(&prepared, &base, &files)
                .unwrap_or_else(|e| panic!("probe_checks ({}, {pod}): {e}", shape.name));
            let seconds = started.elapsed().as_secs_f64();
            for run in &runs {
                println!(
                    "replica acceptance: check probe ({}, {pod}): {} {:?} {:?}, tail {:?}, \
                     {seconds:.1} s",
                    shape.name, run.check, run.status, run.outcome, run.tail
                );
            }
            println!(
                "replica acceptance: check probe ({}, {pod}): places setup changed {:?}",
                shape.name,
                skipped.iter().map(RelativePath::as_str).collect::<Vec<_>>()
            );
            assert_eq!(shown(&runs), shape.expected[n], "{} ({pod})", shape.name);
            skipped_by[n] = skipped.iter().map(|p| p.as_str().to_owned()).collect();
            let probe_pod = [ProbePod::L, ProbePod::T][n];
            observations.extend(runs.iter().map(|r| ProbeObservation {
                check: r.check,
                pod: probe_pod,
                run: ProbeRun::Ran {
                    status: r.status,
                    outcome: r.outcome,
                    tail: r.tail.clone(),
                },
            }));
            let mut skipped: Vec<&str> = skipped.iter().map(RelativePath::as_str).collect();
            skipped.sort_unstable();
            assert_eq!(skipped, shape.skipped, "{} ({pod})", shape.name);
        }
        let verdicts = judge_checks(
            &declared_checks,
            &names,
            &skipped_by[0],
            &skipped_by[1],
            &observations,
        );
        for (check, verdict) in &verdicts {
            println!(
                "replica acceptance: check probe ({}): {check} {verdict:?}",
                shape.name
            );
        }
        let got: Vec<(CodeCheck, Option<ProbeRule>)> = verdicts
            .iter()
            .map(|(check, verdict)| {
                (
                    *check,
                    match verdict {
                        CheckVerdict::Kept => None,
                        CheckVerdict::NotConfigured { rule, .. } => Some(*rule),
                    },
                )
            })
            .collect();
        assert_eq!(got, shape.verdicts, "{} (verdicts)", shape.name);
        // No count of pod cgroups here: this target runs its tests in
        // parallel, so another test's pods come and go beside these
        // (`replica::cal_diy`, alone in its job, counts them). `Ok` from
        // `probe_checks` means the sandbox's `destroy` returned `Ok`, and
        // a layer an open pod still uses refuses its release.
        pods.release(&prepared).unwrap_or_else(|e| {
            panic!(
                "the probe pods of {} left the layer in use: {e}",
                shape.name
            )
        });
        held.prepared.clear();
    }
    drop(held);
    println!(
        "replica acceptance: check_probe_shapes in {:.1} s",
        total.elapsed().as_secs_f64()
    );
}
