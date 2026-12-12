//! jest's reports through the replica format (#205, part 1; ADR-077): the
//! fixture project under `fixtures/replica-jest/`, jest 29.7.0 from its
//! lockfile and jest-junit 17.0.0 from the lockfile its configuration
//! carries, in real pods of `boneli-sandbox-linux` with no service and no
//! data.
//!
//! [`end_to_end`] prepares through the real `boneli-egress` (`npm ci`,
//! then the tools step of ADR-077 D1, then the seal of every discovered
//! `node_modules`), opens an offline `Verify` pod and runs the baseline,
//! the report layout (every case names its file relative to the
//! workspace; a top-level case's name starts with one space), single tests
//! (the deepest case, a top-level case, an `it.each` row, a name with
//! XML's special characters), whole files and the selections that must
//! not be green (two names that differ only in case, a title with `$&`).
//! It then plants a checkout's `package.json["jest-junit"]` and the two
//! properties files jest-junit would `require` from the working
//! directory, and requires that none of them changes the report or runs.
//! A second `Verify` pod holds scratch files of the File shapes, each run
//! as `Selection::File` with its report printed whole. Last,
//! [`tools_dir_taken_fails_prepare`] prepares again with `boneli-tools`
//! made by an earlier step: the tools step must fail and leave no layer.
//! It prints the wall time of every command, the egress records, the
//! sealed nodes and the versions in the pod.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use boneli_app::{
    CaseOutcome, ExitStatus, ImageOrigin, ImageRef, Phase, RelativePath, Replica, ReplicaError,
    ReplicaPodId, Selection, TestReport, WorkspaceBytes,
};
use boneli_replica_toml::{LoadPolicy, ReplicaPods, load};

use super::driver::sealed;
use super::{
    Held, Pods, exec, file as whole, image_store, linux_sandbox, named_binary, operator, parts,
    pull_images, run, shim_copy, shown, single, timed, workspace_of_dir,
};
use crate::support::egress::{EGRESS_BUILD, EGRESS_VAR, Egress};
use crate::{NODE, POSTGRES, Scratch, platform, workspace_plus};

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/replica-jest")
}

fn fixture_config() -> String {
    fs::read_to_string(fixture_dir().join("replica.toml")).expect("the jest fixture's replica.toml")
}

/// The fixture's baseline as the reader gives it, sorted: every case of
/// the three files under `test/`, by file, name and outcome. The skipped
/// case is the one `test.skip`; the two top-level tests carry jest-junit's
/// leading space (ADR-077, D3), and the `$&` title is written changed.
const BASELINE: [(&str, &str, CaseOutcome); 12] = [
    (
        "test/dollar.test.js",
        "dollar costs {title} more",
        CaseOutcome::Passed,
    ),
    ("test/twins.test.js", "twins Adds", CaseOutcome::Passed),
    ("test/twins.test.js", "twins adds", CaseOutcome::Passed),
    ("test/unit.test.js", " top level first", CaseOutcome::Passed),
    (
        "test/unit.test.js",
        " top level second",
        CaseOutcome::Passed,
    ),
    (
        "test/unit.test.js",
        "outer keeps & < \" ' in its name",
        CaseOutcome::Passed,
    ),
    (
        "test/unit.test.js",
        "outer middle inner deepest case",
        CaseOutcome::Passed,
    ),
    (
        "test/unit.test.js",
        "outer middle middle case",
        CaseOutcome::Passed,
    ),
    ("test/unit.test.js", "outer row 1", CaseOutcome::Passed),
    ("test/unit.test.js", "outer row 2", CaseOutcome::Passed),
    ("test/unit.test.js", "outer row 3", CaseOutcome::Passed),
    (
        "test/unit.test.js",
        "outer skipped one",
        CaseOutcome::Skipped,
    ),
];

/// Single tests that must be green, each with exactly its case passed and
/// every other case of the file skipped: the deepest case, a top-level
/// case (the command maps the pattern's `^ ` to `^ ?`), an `it.each` row
/// and the name with `&`, `<`, `"` and `'`.
const SINGLES: [(&str, &str); 4] = [
    ("test/unit.test.js", "outer middle inner deepest case"),
    ("test/unit.test.js", " top level first"),
    ("test/unit.test.js", "outer row 2"),
    ("test/unit.test.js", "outer keeps & < \" ' in its name"),
];

/// The scratch files of the File shapes (ADR-065, D1; ADR-077, D4), in a
/// directory the baseline's pod does not hold: a failed `expect` after a
/// passing case and its passing twin of one test, a thrown `TypeError`, a
/// syntax error, a missing `require`, a file with no test, a name with a
/// line break, a `test.todo` beside a passing case, and a passing case
/// that leaves a promise rejected and unhandled.
const JEST_SCRATCH: [(&str, &str); 9] = [
    (
        "scratch/assert.test.js",
        "describe(\"shape\", () => {\n  test(\"passes first\", () => {\n    expect(1).toBe(1);\n  });\n\n  \
         test(\"fails an expect\", () => {\n    expect(1).toBe(2);\n  });\n});\n",
    ),
    (
        "scratch/pass.test.js",
        "describe(\"shape\", () => {\n  test(\"passes first\", () => {\n    expect(1).toBe(1);\n  });\n});\n",
    ),
    (
        "scratch/typeerror.test.js",
        "describe(\"shape\", () => {\n  test(\"throws a TypeError\", () => {\n    const o = null;\n    \
         return o.x;\n  });\n});\n",
    ),
    (
        "scratch/syntax.test.js",
        "describe(\"shape\", () => {\n  test(\"never parsed\", () => {\n",
    ),
    (
        "scratch/import.test.js",
        "require(\"./no-such-module\");\n\ntest(\"never runs\", () => {});\n",
    ),
    ("scratch/none.test.js", "// no test registered\n"),
    (
        "scratch/linebreak.test.js",
        "describe(\"shape\", () => {\n  test(`two\nlines`, () => {\n    expect(2).toBe(2);\n  });\n});\n",
    ),
    (
        "scratch/todo.test.js",
        "describe(\"shape\", () => {\n  test(\"passes first\", () => {\n    expect(1).toBe(1);\n  });\n\n  \
         test.todo(\"written later\");\n});\n",
    ),
    (
        "scratch/rejection.test.js",
        "describe(\"shape\", () => {\n  test(\"passes and leaves a rejection\", () => {\n    \
         Promise.reject(new Error(\"rejected after the case\"));\n    expect(1).toBe(1);\n  });\n});\n",
    ),
];

/// A checkout's `package.json["jest-junit"]`, written into the pod's
/// workspace: every key it sets would change the report (another file, no
/// `file` attribute, names without ancestors, load failures left out), and
/// the configuration's variables override them all (ADR-077, D2).
const PACKAGE_KEY: &str = "const fs = require(\"fs\");\n\
     const p = \"/workspace/package.json\";\n\
     const j = JSON.parse(fs.readFileSync(p, \"utf8\"));\n\
     j[\"jest-junit\"] = { outputFile: \"/tmp/elsewhere.xml\", outputDirectory: \"/tmp/elsewhere\", \
     addFileAttribute: \"false\", titleTemplate: \"{title}\", reportTestSuiteErrors: \"false\" };\n\
     fs.writeFileSync(p, JSON.stringify(j, null, 2));\n";

/// The marker a planted properties file writes when jest-junit loads it.
const MARKER: &str = "/tmp/boneli-properties-marker";

/// The two files jest-junit `require`s from its properties directories
/// when they exist, planted at the working directory, the default it would
/// look in: each writes [`MARKER`] and adds a property (ADR-077, D2).
fn properties_files() -> Vec<(RelativePath, Vec<u8>)> {
    [
        ("junitTestCaseProperties.js", "case"),
        ("junitProperties.js", "suite"),
    ]
    .iter()
    .map(|(path, what)| {
        (
            RelativePath::parse(path).expect("a path"),
            format!(
                "require(\"fs\").appendFileSync(\"{MARKER}\", \"{what}\\n\");\n\
                 module.exports = () => ({{ planted: \"{what}\" }});\n"
            )
            .into_bytes(),
        )
    })
    .collect()
}

/// The report the last command left, or a note that there is none.
fn report_text(pods: &Pods, pod: &ReplicaPodId) -> String {
    exec(
        pods,
        pod,
        "app",
        "/bin/sh",
        &["-c", "cat /tmp/junit.xml 2>/dev/null || echo '(no report)'"],
    )
}

fn outcome_text(got: &Result<TestReport, ReplicaError>) -> String {
    match got {
        Ok(r) => shown(r),
        Err(e) => format!("{e:?}"),
    }
}

/// Every case of a report as (file, name, outcome), sorted.
fn cases_of(report: &TestReport) -> Vec<(String, String, CaseOutcome)> {
    let mut out: Vec<(String, String, CaseOutcome)> = report
        .runs
        .iter()
        .flat_map(|r| &r.cases)
        .map(|c| (c.file.clone(), c.name.clone(), c.outcome))
        .collect();
    out.sort();
    out
}

/// A single test that must be green: its one case passed, every other
/// case of the report skipped.
fn green_single(pods: &Pods, pod: &ReplicaPodId, file: &str, name: &str) {
    let report = timed(&format!("single {name:?}"), || {
        pods.test(pod, &run("r1"), &single(file, name))
    })
    .unwrap_or_else(|e| panic!("single {name:?}: {e}"));
    println!("replica acceptance: single {name:?}: {}", shown(&report));
    assert!(report.green, "{name:?}: {}", shown(&report));
    assert_eq!(report.count(CaseOutcome::Passed), 1, "{}", shown(&report));
    for c in report.runs.iter().flat_map(|r| &r.cases) {
        let selected = c.file == file && c.name == name;
        assert_eq!(
            c.outcome,
            if selected {
                CaseOutcome::Passed
            } else {
                CaseOutcome::Skipped
            },
            "{}",
            shown(&report)
        );
    }
}

/// The egress records of the prepares so far, printed; every connection
/// went to the registry and none was refused.
fn egress_checked(egress: &Egress) {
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
}

/// The fixture's configuration loads, pins the image the pod tests pull,
/// allows only the registry while it prepares, and names jest's
/// configuration and the reporter's tree as runner paths: a test with no
/// host, run by every `cargo test`.
#[test]
fn jest_fixture_config_loads() {
    let config = load(&operator(&fixture_config()), &LoadPolicy::default()).expect("loads");
    let digests: Vec<&str> = config
        .containers
        .iter()
        .map(|c| c.digest.as_str())
        .collect();
    assert_eq!(digests, [NODE]);
    assert!(config.services.is_empty() && config.data.is_none());
    assert_eq!(config.prepare.egress, ["registry.npmjs.org:443"]);
    let runner: Vec<String> = config
        .tests
        .runner_paths()
        .iter()
        .map(|p| p.as_str().to_owned())
        .collect();
    assert_eq!(
        runner,
        [
            "jest.config.js",
            "boneli-tools",
            "node_modules/jest/bin/jest.js",
            "boneli-tools/node_modules/jest-junit",
        ]
    );
    let names: Vec<&str> = config.tests.suites[0]
        .environment
        .0
        .iter()
        .map(|(n, _)| n.as_str())
        .filter(|n| n.starts_with("JEST_"))
        .collect();
    assert_eq!(names.len(), 20, "{names:?}");
    workspace_of_dir(&fixture_dir());
}

pub(super) fn end_to_end() {
    let total = Instant::now();
    let scratch = Scratch::new("replica-jest");
    let shim = shim_copy(&scratch);
    let store = image_store(&scratch);
    pull_images(&store, [("library/node", NODE)]);
    let sandbox = linux_sandbox(&scratch, &store, shim);
    // No `[data]`: the data adapter is never built, so its image is
    // never pulled.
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

    let text = fixture_config();
    let config = operator(&text);
    let allow = pods.egress(&config).expect("the egress allowlist");
    let egress = Egress::start(
        &named_binary(EGRESS_VAR, EGRESS_BUILD),
        &scratch,
        "replica-jest",
        &allow,
    );
    let workspace = workspace_of_dir(&fixture_dir());

    // Prepare: `npm ci` of jest, the tools step, the seal.
    let prepared = timed("prepare (npm ci, the tools step, seal)", || {
        pods.prepare(&config, &workspace, Some(egress.broker()))
            .result
    })
    .unwrap_or_else(|e| panic!("prepare: {e}"));
    held.prepared.push(prepared.clone());
    egress_checked(&egress);
    let layer = sealed(&scratch.path("sandbox/layers"), Some("package.json"));
    println!(
        "replica acceptance: sealed {} nodes ({} files and symlinks), {} B; file data in \
         4 KiB pages {} B",
        layer.nodes, layer.files, layer.bytes, layer.pages
    );
    let runner: Vec<String> = pods
        .runner_paths(&prepared)
        .expect("the runner paths")
        .iter()
        .map(|p| p.as_str().to_owned())
        .collect();
    println!("replica acceptance: runner paths {runner:?}");
    assert!(
        runner.iter().any(|p| p == "boneli-tools") && runner.iter().any(|p| p == "jest.config.js"),
        "{runner:?}"
    );

    // An offline `Verify` pod with the checkout alone.
    let pod = timed("open", || {
        pods.open(&prepared, Phase::Verify, &workspace, vec![])
    })
    .unwrap_or_else(|e| panic!("open: {e}"));
    held.open.push(pod.clone());
    let versions = exec(
        &pods,
        &pod,
        "app",
        "/usr/local/bin/node",
        &[
            "-p",
            "[process.version, require('/workspace/node_modules/jest/package.json').version, \
             require('/workspace/boneli-tools/node_modules/jest-junit/package.json').version]\
             .join(' ')",
        ],
    );
    println!("replica acceptance: node, jest and jest-junit in the pod: {versions}");
    let mut parts_of = versions.split(' ').skip(1);
    assert_eq!(parts_of.next(), Some("29.7.0"), "{versions}");
    assert_eq!(parts_of.next(), Some("17.0.0"), "{versions}");

    // The baseline: green, every case of the three files, the skipped
    // one too, each with its file relative to the workspace.
    let report = timed("baseline", || {
        pods.test(&pod, &run("r1"), &Selection::Baseline)
    })
    .unwrap_or_else(|e| panic!("baseline: {e}"));
    println!("replica acceptance: baseline: {}", shown(&report));
    let xml = report_text(&pods, &pod);
    println!("replica acceptance: the baseline's report:\n{xml}");
    assert!(report.green, "{}", shown(&report));
    let want: Vec<(String, String, CaseOutcome)> = BASELINE
        .iter()
        .map(|(f, n, o)| ((*f).to_owned(), (*n).to_owned(), *o))
        .collect();
    assert_eq!(cases_of(&report), want, "{}", shown(&report));
    assert!(
        report.runs.iter().all(|r| r.status == ExitStatus::Code(0)),
        "{}",
        shown(&report)
    );
    // The layout ADR-077 D2 configures: every case carries `file`, relative
    // to the workspace, so the reader takes it over `classname`.
    assert_eq!(
        xml.matches("<testcase ").count(),
        xml.matches(" file=\"test/").count(),
        "{xml}"
    );
    assert!(!xml.contains("/workspace/"), "{xml}");

    // One suite alone (ADR-072, D4): the baseline's command and verdict.
    let suite = timed("suite \"unit\"", || {
        pods.test(
            &pod,
            &run("r1"),
            &Selection::Suite {
                suite: "unit".to_owned(),
            },
        )
    })
    .unwrap_or_else(|e| panic!("suite: {e}"));
    assert!(suite.green, "{}", shown(&suite));
    assert_eq!(cases_of(&suite), want, "{}", shown(&suite));

    for (file, name) in SINGLES {
        green_single(&pods, &pod, file, name);
    }

    // Not green (ADR-077, D3). jest's `-t` matches without case, so either
    // twin runs both: a case that was not selected ran. The `$&` title is
    // in the report changed: its report name selects nothing (jest skips
    // the case), and jest's own title runs the case, which the report
    // then names otherwise, so a case that was not selected passed.
    for name in ["twins Adds", "twins adds"] {
        let got = timed(&format!("single {name:?}"), || {
            pods.test(&pod, &run("r1"), &single("test/twins.test.js", name))
        });
        println!(
            "replica acceptance: single {name:?}: {}",
            outcome_text(&got)
        );
        assert!(
            matches!(&got, Err(ReplicaError::Selection { detail })
                if detail.contains("not selected and not skipped")),
            "{name:?}: {got:?}"
        );
    }
    let report_name = "dollar costs {title} more";
    let got = timed("single on the report's $& name", || {
        pods.test(
            &pod,
            &run("r1"),
            &single("test/dollar.test.js", report_name),
        )
    })
    .unwrap_or_else(|e| panic!("single {report_name:?}: {e}"));
    println!(
        "replica acceptance: single {report_name:?}: {}",
        shown(&got)
    );
    assert!(!got.green, "{}", shown(&got));
    assert_eq!(cases_of(&got).len(), 1, "{}", shown(&got));
    assert_eq!(got.count(CaseOutcome::Skipped), 1, "{}", shown(&got));
    let title = "dollar costs $& more";
    let got = timed("single on jest's $& title", || {
        pods.test(&pod, &run("r1"), &single("test/dollar.test.js", title))
    });
    println!(
        "replica acceptance: single {title:?}: {}",
        outcome_text(&got)
    );
    assert!(
        matches!(&got, Err(ReplicaError::Selection { detail })
            if detail.contains("not selected and not skipped")),
        "{got:?}"
    );

    // Whole files (ADR-065, D1).
    for (path, passed, green) in [
        ("test/twins.test.js", 2, true),
        ("test/dollar.test.js", 1, true),
        ("test/unit.test.js", 8, false),
    ] {
        let got = timed(&format!("file {path}"), || {
            pods.test(&pod, &run("r1"), &whole(path))
        })
        .unwrap_or_else(|e| panic!("file {path}: {e}"));
        println!("replica acceptance: file {path}: {}", shown(&got));
        assert_eq!(got.green, green, "{}", shown(&got));
        assert_eq!(got.count(CaseOutcome::Passed), passed, "{}", shown(&got));
    }

    // The checkout's own reporter settings and properties files take no
    // effect (ADR-077, D2): a `package.json` key that would move the
    // report and drop `file`, and the two files jest-junit `require`s
    // from the working directory by default.
    exec(
        &pods,
        &pod,
        "app",
        "/usr/local/bin/node",
        &["-e", PACKAGE_KEY],
    );
    let package = exec(&pods, &pod, "app", "/bin/cat", &["/workspace/package.json"]);
    assert!(package.contains("\"jest-junit\""), "{package}");
    pods.plant(&pod, &properties_files())
        .unwrap_or_else(|e| panic!("plant the properties files: {e}"));
    green_single(&pods, &pod, SINGLES[0].0, SINGLES[0].1);
    let xml = report_text(&pods, &pod);
    println!("replica acceptance: the report with the checkout's settings planted:\n{xml}");
    assert!(!xml.contains("<properties"), "{xml}");
    assert!(!xml.contains("planted"), "{xml}");
    assert_eq!(
        xml.matches("<testcase ").count(),
        xml.matches(" file=\"test/unit.test.js\"").count(),
        "{xml}"
    );
    let absent = exec(
        &pods,
        &pod,
        "app",
        "/bin/sh",
        &[
            "-c",
            "for f in \"$@\"; do if [ -e \"$f\" ]; then echo \"present: $f\"; fi; done",
            "absent",
            MARKER,
            "/tmp/elsewhere.xml",
            "/tmp/elsewhere",
        ],
    );
    assert_eq!(absent, "", "{absent}");

    timed("close", || pods.close(&pod)).expect("close");
    held.open.clear();

    // A pod of its own for the File shapes, beside the fixture's tests.
    let opened = workspace_plus(
        &workspace,
        JEST_SCRATCH
            .iter()
            .map(|(p, text)| (*p, text.as_bytes().to_vec()))
            .collect(),
    );
    let pod = timed("open (the File shapes)", || {
        pods.open(&prepared, Phase::Verify, &opened, vec![])
    })
    .unwrap_or_else(|e| panic!("open: {e}"));
    held.open.push(pod.clone());
    file_shapes(&pods, &pod);
    timed("close", || pods.close(&pod)).expect("close");
    held.open.clear();
    timed("release", || pods.release(&prepared)).expect("release");
    held.prepared.clear();

    tools_dir_taken_fails_prepare(&pods, &scratch, &egress, &text, &workspace);
    egress_checked(&egress);
    drop(held);
    println!(
        "replica acceptance: jest fixture total {:.1} s",
        total.elapsed().as_secs_f64()
    );
}

/// Each scratch file of [`JEST_SCRATCH`] as `Selection::File`, its report
/// printed whole and pinned to what jest 29.7.0 and jest-junit 17.0.0
/// wrote in the pod (ADR-077, D4).
fn file_shapes(pods: &Pods, pod: &ReplicaPodId) {
    use CaseOutcome::{Errored, Failed, Passed};
    for (path, _) in JEST_SCRATCH {
        let got = timed(&format!("file {path}"), || {
            pods.test(pod, &run("r2"), &whole(path))
        });
        let xml = report_text(pods, pod);
        println!(
            "replica acceptance: file {path}: {}\nits report:\n{xml}",
            outcome_text(&got)
        );
        // jest's worker dies of the unhandled rejection before any
        // reporter runs: exit 1 and no report, so `NoReport`, never a pass.
        if path == "scratch/rejection.test.js" {
            assert!(
                matches!(&got, Err(ReplicaError::NoReport { .. })),
                "{path}: {got:?}"
            );
            continue;
        }
        let report = got.unwrap_or_else(|e| panic!("file {path}: {e}"));
        let cases: Vec<(&str, CaseOutcome)> = report
            .runs
            .iter()
            .flat_map(|r| &r.cases)
            .map(|c| {
                assert_eq!(c.file, path, "{}", shown(&report));
                (c.name.as_str(), c.outcome)
            })
            .collect();
        // A file that does not load or registers no test is two cases
        // named after it: jest-junit's `<error>` with jest's message, then
        // the `<failure>` of the suite's execution error.
        let expected: Vec<(&str, CaseOutcome)> = match path {
            "scratch/assert.test.js" => vec![
                ("shape passes first", Passed),
                ("shape fails an expect", Failed),
            ],
            "scratch/pass.test.js" => vec![("shape passes first", Passed)],
            "scratch/typeerror.test.js" => vec![("shape throws a TypeError", Failed)],
            // A line break in an attribute reads as a space (XML's
            // attribute normalization), so the name is not jest's.
            "scratch/linebreak.test.js" => vec![("shape two lines", Passed)],
            // `test.todo` has no child element: `Passed` (the hazard of
            // ADR-077 D4, pinned).
            "scratch/todo.test.js" => vec![
                ("shape passes first", Passed),
                ("shape written later", Passed),
            ],
            other => vec![(other, Errored), (other, Failed)],
        };
        assert_eq!(cases, expected, "{path}: {}", shown(&report));
        let (status, green) = match path {
            "scratch/pass.test.js" | "scratch/linebreak.test.js" | "scratch/todo.test.js" => {
                (ExitStatus::Code(0), true)
            }
            _ => (ExitStatus::Code(1), false),
        };
        assert!(
            report.runs.iter().all(|r| r.status == status),
            "{path}: {}",
            shown(&report)
        );
        assert_eq!(report.green, green, "{path}: {}", shown(&report));
    }
    // The name with a line break has no single selection: jest's own name
    // is refused before anything runs, and the report's name selects a
    // case jest skips.
    let file = "scratch/linebreak.test.js";
    let refused = pods.test(pod, &run("r2"), &single(file, "shape two\nlines"));
    assert!(
        matches!(&refused, Err(ReplicaError::Selection { .. })),
        "{refused:?}"
    );
    let got = timed("single on the line break's report name", || {
        pods.test(pod, &run("r2"), &single(file, "shape two lines"))
    })
    .unwrap_or_else(|e| panic!("single on the line break: {e}"));
    println!(
        "replica acceptance: single \"shape two lines\": {}",
        shown(&got)
    );
    assert!(!got.green, "{}", shown(&got));
    assert_eq!(got.count(CaseOutcome::Skipped), 1, "{}", shown(&got));
}

/// The tools step's `mkdir` without `-p` (ADR-077, D1): a checkout that
/// ships `boneli-tools`, here made by a step before the tools step, fails
/// the prepare at that step, and no layer is left.
fn tools_dir_taken_fails_prepare(
    pods: &Pods,
    scratch: &Scratch,
    egress: &Egress,
    text: &str,
    workspace: &WorkspaceBytes,
) {
    let marker = "# The reporter (ADR-077, D1)";
    assert!(text.contains(marker), "the tools step's comment moved");
    let taken = text.replacen(
        marker,
        &format!(
            "[[prepare.step]]\ncontainer = \"app\"\nrun = [\"/bin/mkdir\", \"boneli-tools\"]\n\
             wall_ms = 60000\noutput_bytes = 65536\nenvironment = {{}}\n\n{marker}"
        ),
        1,
    );
    let layers = scratch.path("sandbox/layers");
    let count = |dir: &Path| fs::read_dir(dir).map(|d| d.count()).unwrap_or(0);
    let before = count(&layers);
    let got = timed("prepare with boneli-tools taken", || {
        pods.prepare(&operator(&taken), workspace, Some(egress.broker()))
            .result
    });
    println!("replica acceptance: prepare with boneli-tools taken: {got:?}");
    assert!(
        matches!(&got, Err(ReplicaError::Prepare { detail })
            if detail.contains("File exists")),
        "{got:?}"
    );
    assert_eq!(count(&layers), before, "a layer was left");
}
