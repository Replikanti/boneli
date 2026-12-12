//! Twenty as a replica (#205, ADR-077): the configuration shipped in
//! `replicas/twenty.toml` through the shared sequence of `driver.rs`, on
//! jest with jest-junit and the guard, with no `[data]`, and with its
//! output redacted (ADR-077, D7): every line goes through `Out`, which
//! withholds a text that names a file marked `@license Enterprise`, and
//! the driver prints no command output of a `Verify` pod, no failure text
//! and a count for the failing cases of marked files.
//!
//! Every path and case name below is of an unmarked file of the pinned
//! commit or of our own scratch files (ADR-077, D7, R4).

use std::collections::BTreeMap;
use std::path::Path;

use boneli_app::{CaseOutcome, Replica, TestCase, TestReport};
use boneli_replica_toml::config::Step;
use boneli_replica_toml::{LoadPolicy, load};

use super::driver::{Checks, PodCheck, Runner, end_to_end, exec_in, summary};
use super::jest_fixture::in_band_flags;
use super::redact::Out;
use super::{file as whole, operator, run, single};

/// The unmarked file the single tests pick from: describes three deep,
/// two top-level tests and two `it.each` tables.
const PICK: &str = "packages/twenty-server/src/engine/record-filter/utils/__tests__/\
                    find-postgres-default-null-equivalent-value.util.spec.ts";

/// A top-level test: its name starts with a space (ADR-077, D3).
fn top_level(case: &TestCase) -> bool {
    case.file == PICK && case.name == " should return undefined for unknown type"
}

/// The deepest case: three describes and the test.
fn deepest(case: &TestCase) -> bool {
    case.file == PICK
        && case.name
            == "findPostgresDefaultNullEquivalentValue Simple Types TEXT should return undefined \
                for non-null equivalent value"
}

/// A row of an `it.each` table, its title filled from the row.
fn each_row(case: &TestCase) -> bool {
    case.file == PICK
        && case.name
            == "findPostgresDefaultNullEquivalentValue ADDRESS should return text default \
                         for addressCity"
}

/// The server package's own directory, where jest's `rootDir` is.
const SERVER: &str = "packages/twenty-server";

/// Our own marked probe (ADR-077, D7): the licence line first, one passing
/// case and one that fails on a sentinel, so a failure text that reached
/// the log would carry the sentinel.
const MARKED_PROBE: &str = "packages/twenty-server/src/boneli-probe/marked.spec.ts";

/// Its unmarked twin, failing the same way: it must be named, its
/// failure text still not printed.
const PLAIN_PROBE: &str = "packages/twenty-server/src/boneli-probe/plain.spec.ts";

/// The sentinels the two probes fail on.
const MARKED_SENTINEL: &str = "boneli-sentinel-marked-4f1c";
const PLAIN_SENTINEL: &str = "boneli-sentinel-plain-9b2e";

/// Each probe's failing case and the describe around it: names of their
/// own, as the screen withholds a marked case's name wherever it appears.
const MARKED_FAILS: &str = "boneli marked probe fails on its sentinel";
const PLAIN_FAILS: &str = "boneli plain probe fails on its sentinel";

fn probe_source(marked: bool) -> String {
    let (head, sentinel, describe) = if marked {
        (
            "/* @license Enterprise */\n",
            MARKED_SENTINEL,
            "boneli marked probe",
        )
    } else {
        ("", PLAIN_SENTINEL, "boneli plain probe")
    };
    format!(
        "{head}describe(\"{describe}\", () => {{\n  it(\"passes\", () => {{\n    \
         expect(1).toBe(1);\n  }});\n\n  it(\"fails on its sentinel\", () => {{\n    \
         expect(\"{sentinel}\").toBe(\"other\");\n  }});\n}});\n"
    )
}

/// Writes `text` to `path` in the pod's workspace.
fn plant(check: &PodCheck<'_>, path: &str, text: &str) {
    exec_in(
        check.out,
        check.pods,
        check.pod,
        "app",
        "/bin/sh",
        &[
            "-c",
            "mkdir -p \"${1%/*}\" && printf '%s' \"$2\" >\"$1\"",
            "plant",
            &format!("/workspace/{path}"),
            text,
        ],
    );
}

/// One `/bin/sh -c` script in the pod, which must exit 0: its output.
fn sh(check: &PodCheck<'_>, script: &str, args: &[&str]) -> String {
    let mut argv = vec!["-c", script, "sh"];
    argv.extend(args);
    exec_in(check.out, check.pods, check.pod, "app", "/bin/sh", &argv)
}

/// A single test's verdict, as a short line: green, the counts.
fn verdict(out: &super::redact::Out, got: &Result<TestReport, boneli_app::ReplicaError>) -> String {
    match got {
        Ok(r) => summary(out, r),
        Err(e) => out.error(e),
    }
}

/// `marked_probe_prints_a_count_only` (ADR-077, D7): the two probes are
/// planted, each run as a File and its failing case as a single test, and
/// every line the driver prints for them is captured: the capture must
/// hold the count line of the marked file and none of its path, its file
/// name, its case names or its sentinel, and must name the unmarked twin
/// and its case without its sentinel. The probes are removed afterwards.
fn marked_probe(check: &PodCheck<'_>) {
    let out = check.out;
    plant(check, MARKED_PROBE, &probe_source(true));
    plant(check, PLAIN_PROBE, &probe_source(false));
    out.marked(|m| m.add_file(MARKED_PROBE));
    let ((), lines) = out.capture(|| {
        for (path, fails) in [(MARKED_PROBE, MARKED_FAILS), (PLAIN_PROBE, PLAIN_FAILS)] {
            let got = check.pods.test(check.pod, &run("r2"), &whole(path));
            if let Ok(r) = &got {
                out.marked(|m| m.add_names(r));
            }
            out.say(format!("probe file: {}", verdict(out, &got)));
            let alone = check.pods.test(check.pod, &run("r2"), &single(path, fails));
            out.say(format!("probe single: {}", verdict(out, &alone)));
        }
    });
    sh(
        check,
        "rm -f -- \"$1\" \"$2\" && rmdir -- \"${1%/*}\"",
        &[
            &format!("/workspace/{MARKED_PROBE}"),
            &format!("/workspace/{PLAIN_PROBE}"),
        ],
    );
    let text = lines.join("\n");
    let counted = lines
        .iter()
        .filter(|l| l.contains("1 failed or errored case(s) in 1 marked file(s)"))
        .count();
    let leaks: Vec<&str> = [
        MARKED_PROBE,
        "marked.spec.ts",
        "src/boneli-probe/marked",
        MARKED_SENTINEL,
        PLAIN_SENTINEL,
        "boneli marked probe",
    ]
    .into_iter()
    .filter(|word| text.contains(word))
    .collect();
    let named = text.contains(PLAIN_PROBE) && text.contains(PLAIN_FAILS);
    out.say(format!(
        "marked_probe_prints_a_count_only: {} captured line(s), {counted} with the marked \
         count, the unmarked twin named {named}, leaks {leaks:?}",
        lines.len()
    ));
    out.check(counted == 2 && leaks.is_empty() && named, || {
        format!(
            "marked_probe_prints_a_count_only: {counted} count line(s) of 2, leaks {leaks:?}, \
             twin named {named}"
        )
    });
    // The capture held only screened lines, so it may be printed: what a
    // reader of the log sees for the two probes.
    for line in &lines {
        out.say(format!("(captured) {line}"));
    }
}

/// Which `.swcrc` jest's transform reads (ADR-077, D2; ADR-065, D2): one
/// broken in the server's package, then one broken at the root, each
/// with jest's cache cleared before and after, and the top-level pick run
/// as a single test. A file that changes the outcome is read; printed,
/// both stay runner paths.
fn swcrc_probe(check: &PodCheck<'_>) {
    let out = check.out;
    let server = format!("/workspace/{SERVER}/.swcrc");
    for (which, path) in [
        ("the server's", server.as_str()),
        ("the root", "/workspace/.swcrc"),
    ] {
        sh(
            check,
            "rm -rf /tmp/jest-cache; if [ -e \"$1\" ]; then cp -p -- \"$1\" /tmp/boneli-swcrc; fi; \
             printf '{ not json' >\"$1\"",
            &[path],
        );
        let got = check.pods.test(
            check.pod,
            &run("r2"),
            &single(PICK, " should return undefined for unknown type"),
        );
        sh(
            check,
            "rm -rf /tmp/jest-cache; if [ -e /tmp/boneli-swcrc ]; then \
             mv -f -- /tmp/boneli-swcrc \"$1\"; else rm -f -- \"$1\"; fi",
            &[path],
        );
        out.say(format!(
            "swcrc probe, {which} .swcrc broken: green {}, {}",
            got.as_ref().is_ok_and(|r| r.green),
            verdict(out, &got)
        ));
    }
}

/// jest-junit's properties files (ADR-077, D2): a checkout's
/// `junitTestCaseProperties.js` and `junitProperties.js` at the working
/// directory and in the server's package, each writing a marker when
/// loaded, are never loaded, and the report holds no `<properties>`.
fn properties_probe(check: &PodCheck<'_>) {
    let out = check.out;
    let module = "require(\"fs\").writeFileSync(\"/tmp/boneli-properties-loaded\", \"x\");\n\
                  module.exports = () => ({ boneli: \"loaded\" });\n";
    let paths = [
        "junitTestCaseProperties.js",
        "junitProperties.js",
        "packages/twenty-server/junitTestCaseProperties.js",
        "packages/twenty-server/junitProperties.js",
    ];
    for path in paths {
        plant(check, path, module);
    }
    let got = check.pods.test(
        check.pod,
        &run("r2"),
        &single(PICK, " should return undefined for unknown type"),
    );
    let counts = sh(
        check,
        "if [ -e /tmp/boneli-properties-loaded ]; then echo loaded; else echo absent; fi; \
         grep -c '<properties' /tmp/junit.xml || true; \
         for p; do rm -f -- \"/workspace/$p\"; done; rm -f /tmp/boneli-properties-loaded",
        &paths,
    );
    out.say(format!(
        "properties probe: {}; marker and <properties> lines: {counts:?}",
        verdict(out, &got)
    ));
    out.check(got.as_ref().is_ok_and(|r| r.green), || {
        format!("properties probe: {}", verdict(out, &got))
    });
    out.check(
        counts.split_whitespace().collect::<Vec<_>>() == ["absent", "0"],
        || format!("properties probe: {counts:?}"),
    );
}

/// The pairs of names that one jest selection cannot tell apart, of
/// unmarked files: two cases of one file with the same name, and two
/// whose names differ only in case (ADR-077, D3). The first of each kind
/// runs as a single test, which must not be green unless every case it
/// ran passed in the baseline; the counts of both kinds are printed.
fn ambiguous_names(check: &PodCheck<'_>) {
    let out = check.out;
    let mut by_file: BTreeMap<(&str, String), Vec<&TestCase>> = BTreeMap::new();
    for case in check.report.runs.iter().flat_map(|r| &r.cases) {
        if out.is_marked_file(&case.file) || case.name.contains(['\n', '\r']) {
            continue;
        }
        by_file
            .entry((case.file.as_str(), case.name.to_lowercase()))
            .or_default()
            .push(case);
    }
    let groups: Vec<&Vec<&TestCase>> = by_file.values().filter(|g| g.len() > 1).collect();
    let same: Vec<&&Vec<&TestCase>> = groups
        .iter()
        .filter(|g| g.iter().all(|c| c.name == g[0].name))
        .collect();
    let twins: Vec<&&Vec<&TestCase>> = groups
        .iter()
        .filter(|g| g.iter().any(|c| c.name != g[0].name))
        .collect();
    out.say(format!(
        "names one selection cannot tell apart, in unmarked files: {} group(s) of one name, {} \
         of names that differ only in case",
        same.len(),
        twins.len()
    ));
    for (kind, group) in [("same name", same.first()), ("case twin", twins.first())] {
        let Some(group) = group else {
            continue;
        };
        let case = group[0];
        let all_passed = group.iter().all(|c| c.outcome == CaseOutcome::Passed);
        let got = check
            .pods
            .test(check.pod, &run("r2"), &single(&case.file, &case.name));
        out.say(format!(
            "single ({kind}) {:?} in {} ({} cases, all passed in the baseline: {all_passed}): {}",
            case.name,
            case.file,
            group.len(),
            verdict(out, &got)
        ));
        let green = got.as_ref().is_ok_and(|r| r.green);
        // A case twin is never green: the other case runs too, and its
        // name is not the one selected.
        out.check(
            if kind == "case twin" {
                !green
            } else {
                !green || all_passed
            },
            || format!("single ({kind}) {:?} in {} was green", case.name, case.file),
        );
    }
}

/// The first and the last case of an unmarked file in the report, and
/// the count: the report was read from its first `<testsuite>` to its
/// last (ADR-058, D7).
fn report_ends(check: &PodCheck<'_>) {
    let out = check.out;
    let cases: Vec<&TestCase> = check
        .report
        .runs
        .iter()
        .flat_map(|r| &r.cases)
        .filter(|c| !out.is_marked_file(&c.file))
        .collect();
    let all = check
        .report
        .runs
        .iter()
        .map(|r| r.cases.len())
        .sum::<usize>();
    let show = |c: Option<&&TestCase>| c.map(|c| format!("{:?} {:?}", c.file, c.name));
    out.say(format!(
        "report: {all} case(s), {} of unmarked files; first {:?}, last {:?}",
        cases.len(),
        show(cases.first()),
        show(cases.last())
    ));
}

fn in_pod(check: &PodCheck<'_>) {
    report_ends(check);
    ambiguous_names(check);
    properties_probe(check);
    swcrc_probe(check);
    marked_probe(check);
}

pub(super) fn twenty() {
    end_to_end(
        "twenty.toml",
        &Checks {
            runner: Runner::Jest,
            data: None,
            redacted: true,
            versions: &[
                "node_modules/jest",
                "node_modules/@swc/jest",
                "node_modules/@swc/core",
                "boneli-tools/node_modules/jest-junit",
            ],
            nested_in: "unit",
            first_of: &[],
            singles: &[
                ("top-level test", top_level),
                ("deepest case", deepest),
                ("`it.each` row", each_row),
            ],
            not_green: &[
                // jest's `rootDir` is the server's package: a spec file
                // outside it is no test file of the configuration.
                (
                    "a spec file outside the server's package",
                    "packages/twenty-front/src/boneli-absent.spec.ts",
                    "absent case",
                ),
                // Not a suffix of the suite: refused before anything runs.
                (
                    "an integration spec",
                    "packages/twenty-server/test/boneli-absent.integration-spec.ts",
                    "absent case",
                ),
            ],
            unreported: &[],
            sealed_file: None,
            in_pod: Some(in_pod),
            // A test file of an unmarked file whose name holds two spaces
            // in a row: its file runs whole and must be green.
            two_spaces: true,
            // The present files of the derivation in `twenty.toml`
            // (ADR-065, D2) and the runner the suite commands name.
            runner_present: &[
                "packages/twenty-server/jest.config.mjs",
                "packages/twenty-server/setupTests.ts",
                "packages/twenty-server/.swcrc",
                "packages/twenty-server/jest-failures-only-reporter.js",
                "boneli-tools",
                "node_modules/jest/bin/jest.js",
            ],
            // Within jest's `rootDir`, in no directory of the checkout.
            scratch_dir: "packages/twenty-server/boneli-scratch",
            scratch_suffix: ".spec.ts",
            rejection_probe: None,
            code_checks: None,
        },
    );
}

/// The tools step's variables of a configuration: the guard, the
/// reporter's package and its lockfile.
fn tools(out: &Out, steps: &[Step]) -> Vec<(String, String)> {
    let step = out.some(
        steps
            .iter()
            .find(|s| s.environment.0.iter().any(|(k, _)| k == "TOOLS_GUARD")),
        "the tools step",
    );
    step.environment
        .0
        .iter()
        .filter(|(k, _)| k.starts_with("TOOLS_"))
        .map(|(k, v)| (k.clone(), v.literal().unwrap_or_default()))
        .collect()
}

/// `replicas/twenty.toml` loads with the shape ADR-077 gives it, with no
/// host: one container, no service, no `[data]`, Yarn's registry only;
/// the runner paths; the guard, the reporter's package and its lockfile
/// byte for byte the jest fixture's, which `jest_fixture_end_to_end` runs;
/// in both commands the guard then jest-junit after `--reporters`,
/// upstream's `--workerIdleMemoryLimit=1GB` and no in-band flag (D1,
/// D4); and jest-junit's 20 variables, each non-empty (D2).
#[test]
fn twenty_config_loads() {
    let out = Out::plain();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |path: &Path| out.must(std::fs::read_to_string(path), &path.display().to_string());
    let config = out.must(
        load(
            &operator(&read(&root.join("../../replicas/twenty.toml"))),
            &LoadPolicy::default(),
        ),
        "twenty.toml loads",
    );
    let fixture = out.must(
        load(
            &operator(&read(&root.join("fixtures/replica-jest/replica.toml"))),
            &LoadPolicy::default(),
        ),
        "the jest fixture loads",
    );
    out.check(
        config.containers.len() == 1 && config.services.is_empty() && config.data.is_none(),
        || "one container, no service, no [data]".to_owned(),
    );
    out.check(
        config.prepare.egress == ["registry.yarnpkg.com:443"],
        || format!("egress {:?}", config.prepare.egress),
    );
    let runner: Vec<String> = config
        .tests
        .runner_paths()
        .iter()
        .map(|p| p.as_str().to_owned())
        .collect();
    let expected = [
        "packages/twenty-server/jest.config.mjs",
        "packages/twenty-server/setupTests.ts",
        "packages/twenty-server/.swcrc",
        ".swcrc",
        "packages/twenty-server/jest-failures-only-reporter.js",
        "boneli-tools",
        "node_modules/jest/bin/jest.js",
        "boneli-tools/node_modules/boneli-jest-guard.js",
        "boneli-tools/node_modules/jest-junit",
    ];
    out.check(runner == expected, || format!("runner paths {runner:?}"));
    let (ours, theirs) = (
        tools(&out, &config.prepare.steps),
        tools(&out, &fixture.prepare.steps),
    );
    out.check(ours.len() == 3 && ours == theirs, || {
        "the tools step's variables differ from the jest fixture's".to_owned()
    });
    let [suite] = config.tests.suites.as_slice() else {
        out.fail(format!("{} suites", config.tests.suites.len()))
    };
    let baseline: Vec<String> = suite
        .baseline
        .args
        .iter()
        .map(|a| a.literal().unwrap_or_default())
        .collect();
    let script = out.some(
        suite.single.args[1].literal(),
        "the single command's script",
    );
    let single: Vec<String> = script.split_whitespace().map(str::to_owned).collect();
    for (what, args) in [("baseline", &baseline), ("single", &single)] {
        let at = out.some(
            args.iter().position(|a| a == "--reporters"),
            &format!("{what}: --reporters"),
        );
        let listed: Vec<&str> = args[at + 1..]
            .iter()
            .take_while(|a| !a.starts_with('-'))
            .map(String::as_str)
            .collect();
        out.check(
            listed
                == [
                    "/workspace/boneli-tools/node_modules/boneli-jest-guard.js",
                    "/workspace/boneli-tools/node_modules/jest-junit",
                ],
            || format!("{what}: {args:?}"),
        );
        for flag in [
            "--config",
            "packages/twenty-server/jest.config.mjs",
            "--ci",
            "--maxWorkers=3",
            "--workerIdleMemoryLimit=1GB",
            "--cacheDirectory=/tmp/jest-cache",
        ] {
            out.check(args.iter().any(|a| a == flag), || {
                format!("{what}: no {flag}")
            });
        }
        out.check(
            args.iter().filter(|a| *a == "--reporters").count() == 1
                && in_band_flags(args).is_empty(),
            || format!("{what}: {args:?}"),
        );
    }
    let jest: Vec<(&str, String)> = suite
        .environment
        .0
        .iter()
        .filter(|(n, _)| n.starts_with("JEST_"))
        .map(|(n, v)| {
            (
                n.as_str(),
                v.literal().unwrap_or_else(|| "{junit}".to_owned()),
            )
        })
        .collect();
    out.check(
        jest.len() == 20 && jest.iter().all(|(_, v)| !v.is_empty()),
        || format!("jest-junit's variables {jest:?}"),
    );
    out.check(suite.environment.0.iter().all(|(n, _)| n != "CI"), || {
        "CI is set".to_owned()
    });
}
