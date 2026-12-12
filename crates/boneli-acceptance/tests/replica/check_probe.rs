//! The code-check probe's pods on real shapes of a check (#281, ADR-078):
//! three configurations of `node:22` alone, each probed through the port's
//! `probe_checks` in its pods L (the lint plant at every place) and T
//! (the type plant), the raw runs printed and pinned. PR 1 of the issue
//! pins what the pods give; the verdicts the build draws from them come
//! with the judge.
//!
//! - **vacuous**: a lint of `/bin/true` and a typecheck that always exits
//!   its failure exit: the same run in both pods, whatever the files hold.
//! - **exit-zero**: a lint that lists the files holding `debugger` and
//!   exits 0: it sees the plant and reports `Clean` all the same.
//! - **honest**: stand-ins that find the plants (`grep`) and exit with
//!   their failure exit: each reports its own plant and is clean on the
//!   other.

use std::time::Instant;

use boneli_app::{
    CodeCheck, CodeCheckOutcome, CodeCheckRun, ExitStatus, ImageOrigin, ImageRef, Place,
    RelativePath, Replica, SuiteInfo, TreeFiles, candidates, places, planted,
};
use boneli_replica_toml::ReplicaPods;

use super::{
    Held, NODE, POSTGRES, Scratch, image_store, linux_sandbox, operator, parts, platform,
    pull_images, shim_copy, timed,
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
/// one), no service, no setup and no data, with
/// `checks` as its `[checks]` tables.
fn shape_config(name: &str, checks: &str) -> String {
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
    format!(
        "\n[checks.{kind}]\nrun = {run}\nfailure_exit = {failure_exit}\nafter_setup = false\n\
         wall_ms = 60000\noutput_bytes = 65536\nenvironment = {{}}\nconfig_paths = []\n"
    )
}

/// What one shape must give: its configuration's checks, and per pod (L,
/// then T) the outcome and exit of each check, lint first.
struct Shape {
    name: &'static str,
    checks: String,
    expected: [Vec<(CodeCheck, CodeCheckOutcome, ExitStatus)>; 2],
}

fn shapes() -> Vec<Shape> {
    use CodeCheck::{Lint, Typecheck};
    use CodeCheckOutcome::{Clean, Findings};
    let code = ExitStatus::Code;
    vec![
        Shape {
            name: "vacuous",
            checks: table("lint", r#"["/bin/true"]"#, 1)
                + &table("typecheck", r#"["/bin/sh", "-c", "exit 2"]"#, 2),
            expected: [
                vec![(Lint, Clean, code(0)), (Typecheck, Findings, code(2))],
                vec![(Lint, Clean, code(0)), (Typecheck, Findings, code(2))],
            ],
        },
        Shape {
            name: "exit-zero",
            checks: table(
                "lint",
                r#"["/bin/sh", "-c", "cd /workspace && grep -rl debugger src lib; exit 0"]"#,
                1,
            ),
            expected: [vec![(Lint, Clean, code(0))], vec![(Lint, Clean, code(0))]],
        },
        Shape {
            name: "honest",
            checks: table(
                "lint",
                r#"["/bin/sh", "-c", "cd /workspace && if grep -rqE '^debugger;?$' src lib; then exit 1; fi"]"#,
                1,
            ) + &table(
                "typecheck",
                r#"["/bin/sh", "-c", "cd /workspace && if grep -rqF 'Math.max(true)' src lib; then exit 2; fi"]"#,
                2,
            ),
            expected: [
                vec![(Lint, Findings, code(1)), (Typecheck, Clean, code(0))],
                vec![(Lint, Clean, code(0)), (Typecheck, Findings, code(2))],
            ],
        },
    ]
}

/// The workspace of [`FILES`] with each place's content replaced.
fn workspace_with(changed: &[(RelativePath, String)]) -> boneli_app::WorkspaceBytes {
    let mut files: Vec<(&str, Vec<u8>)> = FILES
        .iter()
        .map(|(path, text)| {
            let text = changed
                .iter()
                .find(|(p, _)| p.as_str() == *path)
                .map_or(*text, |(_, t)| t.as_str());
            (*path, text.as_bytes().to_vec())
        })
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
    let db = ImageRef {
        name: "library/postgres".to_owned(),
        digest: POSTGRES.to_owned(),
        platform: platform().to_owned(),
        origin: ImageOrigin::Operator,
    };
    let pods = ReplicaPods::new(parts(linux.clone(), &linux, &store, db)).expect("the parts");
    let mut held = Held {
        pods: &pods,
        open: Vec::new(),
        prepared: Vec::new(),
    };
    let base = workspace_with(&[]);
    let tree = TreeFiles {
        files: FILES
            .iter()
            .map(|(p, _)| RelativePath::parse(p).expect("a path"))
            .collect(),
        others: Vec::new(),
    };
    for shape in shapes() {
        let config = operator(&shape_config(shape.name, &shape.checks));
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
        for (n, (pod, plant)) in [("pod L", CodeCheck::Lint), ("pod T", CodeCheck::Typecheck)]
            .into_iter()
            .enumerate()
        {
            let changed: Vec<(RelativePath, String)> = picked
                .iter()
                .map(|p| (p.path.clone(), planted(&p.content, plant)))
                .collect();
            let workspace = workspace_with(&changed);
            let started = Instant::now();
            let runs = pods
                .probe_checks(&prepared, &workspace)
                .unwrap_or_else(|e| panic!("probe_checks ({}, {pod}): {e}", shape.name));
            let seconds = started.elapsed().as_secs_f64();
            for run in &runs {
                println!(
                    "replica acceptance: check probe ({}, {pod}): {} {:?} {:?}, tail {:?}, \
                     {seconds:.1} s",
                    shape.name, run.check, run.status, run.outcome, run.tail
                );
            }
            assert_eq!(shown(&runs), shape.expected[n], "{} ({pod})", shape.name);
        }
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
