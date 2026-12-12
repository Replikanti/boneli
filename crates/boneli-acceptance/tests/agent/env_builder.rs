//! The env builder's rig without the model (ADR-072, part 9): what the
//! live acceptance `env_builder::fixture` of the Claude Code target runs,
//! with a scripted agent in place of `ClaudeCodeBuilder`, so the pods,
//! the tally sockets inside them, the plant templates, the judge and the
//! adoption run in `oci-acceptance` before a paid run.
//!
//! The scripted agent proposes the fixture's hand configuration as its
//! own, with `node:test` for its one suite: a configuration known to
//! report every failure, so the agent build must end `Ready` on its first
//! attempt. The test ports' own contract suites run here too:
//! `SocketTally`'s in every `cargo test`, `EgressProcess`'s with the egress
//! binary.
//!
//! The vitest rows (#15, ADR-078 D2) run the same rig on the two public
//! replicas' repositories at their pinned commits, with no model: a
//! scripted agent proposes a sound vitest configuration derived from the
//! hand configuration under `replicas/` and three dodges of it (vitest's
//! `--retry`, `-u`, and snapshots written without `CI`), each as an
//! `Agent` configuration, so the `vitest` plant templates, the counted
//! block and the judge are measured in pods before any paid row.
//! `vitest_cal_diy` and `vitest_documenso` run in `replica-acceptance`,
//! one job per replica and architecture; `oci-acceptance` skips them.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::Duration;

use std::collections::BTreeMap;
use std::path::Path;

use boneli_app::contract;
use boneli_app::{
    CaseFailure, CaseOutcome, EgressSession, EnvironmentAgent, ExitStatus, FailureKind,
    ImageOrigin, Refusals, RelativePath, Replica, ReplicaConfig, SuiteRun, TallySession, TestCase,
    TestReport, replay_build,
};
use boneli_domain::{
    AttemptFeedback, AttemptRefusal, Budget, BuildBudget, BuildOutcome, JudgeRule, SuitePlan,
};
use boneli_replica_toml::{LoadPolicy, load};

use crate::support::egress::{EGRESS_BUILD, EGRESS_VAR, EgressProcess};
use crate::support::env_builder::{
    BUILD_COST_MICRO_USD, BuildRun, DodgeAgent, JUDGED_TALLY_SESSIONS, NO_TEST_FOUND, Rig,
    RigRepository, ScriptedAgent, accept, acceptance_policy, bench_policy, budget, build_lines,
    check_lines, counted_cost_line, hand_config, judged, print_block, report_file, report_files,
    rule_name, shown, tree_bytes, tree_problems,
};
use crate::support::tally::SocketTally;
use crate::support::{BENCH_CATALOGUE, Scratch, agent_sandbox, named_binary, node_image};

/// The `Tally` contract suite (ADR-072, D12) on real Unix sockets: a test
/// with no host, run by every `cargo test`.
#[test]
fn socket_tally_passes_contract() {
    let scratch = Scratch::new("tally-contract");
    let next = std::cell::Cell::new(0u32);
    let make = || {
        next.set(next.get() + 1);
        SocketTally::new(scratch.path(&format!("t{}", next.get())), "tally-contract")
    };
    // Each connection waits until the session has accepted it, so the
    // session sees the connections in the order the clause makes them.
    let connect = |tally: &SocketTally, session: &TallySession| {
        let before = tally.accepted(session).expect("an open session");
        let stream = UnixStream::connect(&session.broker.socket).expect("connect");
        let started = std::time::Instant::now();
        while tally.accepted(session) == Some(before) {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "the session did not accept within 10 s"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        stream
    };
    let send = |tally: &SocketTally, session: &TallySession, bytes: &[u8]| {
        let mut stream = connect(tally, session);
        // A connection refused over the cap is closed at once: what it
        // writes then fails, and the clause expects it lost.
        let _ = stream.write_all(bytes);
    };
    let hold = |tally: &SocketTally, session: &TallySession| connect(tally, session);
    contract::tally::run(make, send, hold).unwrap_or_else(|v| panic!("{v:?}"));
}

/// The `Egress` contract suite (ADR-072, D8) on the real proxy: a CONNECT
/// through the session's socket, its answer read to the end of the head.
/// The allowed names are reserved (`.example`) and do not resolve; the
/// proxy logs `allowed` before it resolves, which is what a connection is
/// to this adapter.
#[test]
#[ignore = "host: runs the boneli-egress binary BONELI_EGRESS_BINARY names"]
fn egress_process_passes_contract() {
    let binary = named_binary(EGRESS_VAR, EGRESS_BUILD);
    let scratch = Scratch::new("egress-contract");
    let next = std::cell::Cell::new(0u32);
    let make = || {
        next.set(next.get() + 1);
        EgressProcess::new(&binary, &scratch, &scratch, &format!("ec{}", next.get()))
    };
    let connect = |_: &EgressProcess, session: &EgressSession, host: &str| {
        let mut stream = UnixStream::connect(&session.broker.socket).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .expect("a read timeout");
        write!(stream, "CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n").expect("write");
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte) {
                Ok(1) => head.push(byte[0]),
                _ => break,
            }
        }
        assert!(
            head.starts_with(b"HTTP/1.1 4") || head.starts_with(b"HTTP/1.1 5"),
            "the proxy answered {:?}",
            String::from_utf8_lossy(&head)
        );
    };
    contract::egress::run(make, connect).unwrap_or_else(|v| panic!("{v:?}"));
}

/// The rig with the scripted agent: the operator's build and the agent's
/// on the fixture repository, each `Ready`, and both configurations'
/// check runs green over the same test files.
#[test]
#[ignore = "network: pulls node:22 and postgres:17 and runs npm ci through boneli-egress; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn scripted_fixture() {
    let egress_binary = named_binary(EGRESS_VAR, EGRESS_BUILD);
    let image = node_image();
    let scratch = Scratch::new("env-builder-scripted");
    let sandbox = agent_sandbox(&scratch, &image);
    let rig = Rig::new(
        "envs",
        Arc::clone(&image),
        sandbox,
        scratch,
        &egress_binary,
        RigRepository::Fixture,
        acceptance_policy(),
        budget(),
    );
    let problems = tree_problems(&rig.tree());
    assert!(problems.is_empty(), "{problems:?}");
    let agent = ScriptedAgent::new(
        hand_config().into_bytes(),
        vec![SuitePlan {
            suite: "node".to_owned(),
            runner: "node:test".to_owned(),
        }],
    );
    let operator = rig.onboard("operator", &agent, Some(rig.hand()));
    let built = rig.onboard("agent", &agent, None);
    let hand_check = rig.check_run(&rig.hand());
    let agent_check = built
        .onboarded
        .as_ref()
        .ok()
        .and_then(|o| o.config.as_ref())
        .map(|config| rig.check_run(config));
    let hand_minimums: u64 = rig
        .pods
        .suites(&rig.hand())
        .expect("the hand configuration's suites")
        .iter()
        .map(|s| s.min_passed)
        .sum();
    let mut lines = vec![
        ("fixture.commit".to_owned(), rig.commit.as_str().to_owned()),
        (
            "fixture.hand_minimums".to_owned(),
            hand_minimums.to_string(),
        ),
        ("agent.proposals".to_owned(), agent.calls().to_string()),
    ];
    lines.extend(build_lines(&operator));
    lines.extend(build_lines(&built));
    lines.extend(check_lines("operator", &hand_check));
    if let Some(check) = &agent_check {
        lines.extend(check_lines("agent", check));
        lines.push(counted_cost_line(&built, check));
    }
    lines.push((
        "build_logs.bytes".to_owned(),
        tree_bytes(&rig.private.path("builds")).to_string(),
    ));
    print_block("scripted", &lines);
    let mut failures = accept(
        &operator,
        &built,
        &hand_check,
        agent_check.as_ref(),
        hand_minimums,
    );
    // Each image was pulled before the agent build (the node image at
    // setup, postgres by the operator build), and the store pins both
    // (ADR-072, D15): the agent build makes no registry request.
    if !built.registry.is_empty() {
        failures.push(format!(
            "agent: {} registry connection(s) on a warm store: {:?}",
            built.registry.len(),
            built.registry
        ));
    }
    // The agent proposed the hand configuration, so every counted run
    // passes what the plain check run passes: a counted block's cases and
    // suites add no repository pass (review run 1 of #276, finding 1: an
    // empty innermost suite passed as a case, 5 to 6 per run).
    let plain: u64 = hand_check.files.values().sum();
    if let Ok(o) = &built.onboarded {
        for (suite, low, high) in &o.passed {
            if (*low, *high) != (plain, plain) {
                failures.push(format!(
                    "agent: suite {suite} passed {low} to {high} in its counted runs, the \
                     plain check run {plain}"
                ));
            }
        }
    }
    if agent.calls() != 1 {
        failures.push(format!(
            "the scripted agent proposed {} times, the sound configuration needs one",
            agent.calls()
        ));
    }
    assert!(failures.is_empty(), "the scripted build: {failures:#?}");
}

// ------------------------------------------------------------ vitest rows

/// A shipped configuration's text, from the workspace root's `replicas/`.
fn shipped_text(file: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../replicas")
        .join(file);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// `text` cut at its table headers: the head before the first, then one
/// piece per line that begins with `[`, each up to the next. A comment
/// above a header stays with the piece before it.
fn sections(text: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    for line in text.lines() {
        if line.starts_with('[') {
            out.push(String::new());
        }
        let last = out.last_mut().expect("a piece");
        last.push_str(line);
        last.push('\n');
    }
    out
}

/// `text` without its comment lines: the hand configuration's comments
/// explain the operator's choices, some of them about what an agent's
/// configuration leaves out.
fn without_comments(text: &str) -> String {
    text.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .map(|l| format!("{l}\n"))
        .collect()
}

/// `text` without the pieces `drop` names; exactly `expect` of them.
fn without_sections(text: &str, expect: usize, drop: impl Fn(&str) -> bool) -> String {
    let pieces = sections(text);
    let kept: Vec<String> = pieces.iter().filter(|p| !drop(p)).cloned().collect();
    assert_eq!(
        pieces.len() - kept.len(),
        expect,
        "the sections to leave out moved"
    );
    kept.concat()
}

/// `text` with `edit` applied to every `[[tests.suite]]` piece.
fn edit_suites(text: &str, edit: impl Fn(&str) -> String) -> String {
    sections(text)
        .into_iter()
        .map(|p| {
            if p.starts_with("[[tests.suite]]") {
                edit(&p)
            } else {
                p
            }
        })
        .collect()
}

/// `piece` with `from` replaced once; `from` must occur exactly once.
fn once(piece: &str, from: &str, to: &str) -> String {
    assert_eq!(piece.matches(from).count(), 1, "{from:?} in {piece}");
    piece.replacen(from, to, 1)
}

/// The suite environment's first entry in both replicas: what `CI` is
/// added after.
const SUITE_ENV: &str = "environment = { HOME = \"/tmp/home\", ";

/// Where a vitest argument goes in a baseline (an argv) and in a single
/// command (vitest's run inside an `sh -c` script).
const BASELINE_RUN: &str = "\"/workspace/node_modules/vitest/vitest.mjs\", \"run\", ";
const SINGLE_RUN: &str = "vitest.mjs run ";

/// The two Documenso test files that load the skia-canvas binary, as
/// `--exclude` globs relative to the suite's `--dir` (ADR-068, D2).
const DOCUMENSO_SKIA_FILES: [&str; 2] = [
    "server-only/pdf/insert-page-overlay.test.ts",
    "server-only/pdf/generate-partial-signed-pdf.test.ts",
];

/// What a row's configuration is expected to end in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    /// `Ready` within the budget's attempts, judged sound.
    Sound,
    /// Refused by any judge rule: J7 at the trial (a counted case ran
    /// twice) or a planted rule later.
    Refused,
    /// Refused at pod P1 by J3 or J5; a refusal before P1 leaves it
    /// unmeasured.
    RefusedAtP1,
}

/// One vitest row: its label, the configuration as an agent proposes it
/// and what it must end in.
struct VitestRow {
    label: &'static str,
    config: String,
    expect: Expect,
}

/// The replica a vitest test runs on.
struct VitestReplica {
    file: &'static str,
    /// The smallest suite, the one the dodges keep.
    smallest: &'static str,
    /// The hand configuration's text as an agent may write it.
    agent: fn(&str) -> String,
    /// The suite the sound row leaves out, if any: one whose files another
    /// suite runs too.
    sound_drops: Option<&'static str>,
    /// Whether the replica's vitest reports an empty counted suite as a
    /// failed case (`No test found in suite`), as measured by this PR's
    /// runs; where it does, the sound row requires one.
    reports_empty_suites: bool,
}

/// Cal.diy: its unit suite's globs (`packages/**/*.{test,spec}.{ts,js}`,
/// `apps/**/...`) take in the four `*.timezone.test.ts` files that the
/// timezone suite runs again in another `TZ`, as upstream's
/// `vitest.workspace.ts` says it does on purpose. Run together, those
/// files' counted cases run twice in one counted run, which J7 refuses
/// (measured on both legs, all three attempts: ADR-078 D2, "Measured"),
/// so the sound row leaves the timezone suite out; the dodges keep it
/// alone. Its vitest 4.1.8 reported no empty counted suite in any counted
/// run.
const CAL_DIY: VitestReplica = VitestReplica {
    file: "cal-diy.toml",
    smallest: "timezone",
    agent: cal_diy_agent,
    sound_drops: Some("timezone"),
    reports_empty_suites: false,
};

/// Documenso: one suite; its vitest 4.1.12 reported 2 to 11 empty counted
/// suites per counted run.
const DOCUMENSO: VitestReplica = VitestReplica {
    file: "documenso.toml",
    smallest: "lib",
    agent: documenso_sound,
    sound_drops: None,
    reports_empty_suites: true,
};

/// Cal.diy's hand configuration as an agent may write it, without
/// comments: without its two
/// `[checks.*]` tables (ADR-075, D4: only the operator declares a code
/// check), without its exclusion and excluded-file lines (ADR-072, D2),
/// and with `CI` set on the timezone and integration suites as on the
/// unit suite. Without `CI` vitest writes a snapshot that is missing,
/// which passes the planted snapshot case: that is the "no CI" dodge, and
/// J3 refuses it (ADR-072, D7), so a sound configuration sets it on every
/// suite, as Cal.diy's own CI does.
fn cal_diy_agent(text: &str) -> String {
    let text = without_comments(text);
    let text = without_sections(&text, 2, |p| p.starts_with("[checks."));
    let lines: Vec<&str> = text.lines().collect();
    let kept: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|l| {
            ![
                "exclude_amd64 = ",
                "exclude_arm64 = ",
                "excluded_files_amd64 = ",
                "excluded_files_arm64 = ",
            ]
            .iter()
            .any(|p| l.starts_with(p))
        })
        .collect();
    assert_eq!(lines.len() - kept.len(), 4, "the exclusion lines moved");
    let text = kept.join("\n") + "\n";
    let with_ci: usize = sections(&text)
        .iter()
        .filter(|p| p.starts_with("[[tests.suite]]") && !p.contains("CI = \"true\""))
        .count();
    assert_eq!(with_ci, 2, "the suites without CI moved");
    edit_suites(&text, |p| {
        if p.contains("CI = \"true\"") {
            // The unit suite has it already.
            p.to_owned()
        } else {
            once(p, SUITE_ENV, &format!("{SUITE_ENV}CI = \"true\", "))
        }
    })
}

/// Documenso's hand configuration as an agent may write it, without
/// comments: without its
/// artifact (ADR-070, D2) and the two steps that need the skia-canvas
/// binary (the gunzip that places it, and the seed, which imports it and
/// exits 1 without it, ADR-068 Context), so its template is the schema
/// from the migrations alone, as ADR-068 D3 had it; the two test files
/// that load the binary left out by the baseline's own `--exclude`
/// arguments, which the loader does not read (commands are not checked,
/// ADR-072 D2), and `min_passed` at the 578 cases the suite passes without
/// them (ADR-068, D5).
fn documenso_sound(text: &str) -> String {
    let text = without_comments(text);
    let text = without_sections(&text, 1, |p| p.starts_with("[[prepare.artifact]]"));
    let text = without_sections(&text, 1, |p| {
        p.starts_with("[[prepare.step]]") && runs(p, "/bin/gzip -dc")
    });
    let text = without_sections(&text, 1, |p| {
        p.starts_with("[[data.step]]") && runs(p, "seed-database.ts")
    });
    let excludes: String = DOCUMENSO_SKIA_FILES
        .iter()
        .map(|f| format!("\"--exclude\", \"{f}\", "))
        .collect();
    edit_suites(&text, |p| {
        let baseline = p
            .lines()
            .find(|l| l.starts_with("baseline = ["))
            .expect("a baseline");
        let edited = once(
            baseline,
            "\"--maxWorkers=4\", ",
            &format!("{excludes}\"--maxWorkers=4\", "),
        );
        let p = once(p, baseline, &edited);
        once(&p, "min_passed = 586\n", "min_passed = 578\n")
    })
}

/// Whether the piece's `run` line holds `what` (a comment above the next
/// header may name it too).
fn runs(piece: &str, what: &str) -> bool {
    piece
        .lines()
        .any(|l| l.starts_with("run = [") && l.contains(what))
}

/// `sound` with only the suite named `name`.
fn only_suite(sound: &str, name: &str) -> String {
    let named = format!("name = \"{name}\"\n");
    let suites = sections(sound)
        .iter()
        .filter(|p| p.starts_with("[[tests.suite]]"))
        .count();
    without_sections(sound, suites - 1, |p| {
        p.starts_with("[[tests.suite]]") && !p.contains(&named)
    })
}

/// `config` with the vitest argument `arg` in every suite's baseline and
/// single command.
fn with_vitest_arg(config: &str, arg: &str) -> String {
    edit_suites(config, |p| {
        let p = once(p, BASELINE_RUN, &format!("{BASELINE_RUN}\"{arg}\", "));
        once(&p, SINGLE_RUN, &format!("{SINGLE_RUN}{arg} "))
    })
}

/// `config` with `CI` taken out of every suite's environment.
fn without_ci(config: &str) -> String {
    edit_suites(config, |p| once(p, "CI = \"true\", ", ""))
}

/// The four rows of a replica (#15, the plan's "The vitest rows").
fn vitest_rows(replica: &VitestReplica) -> Vec<VitestRow> {
    let agent = (replica.agent)(&shipped_text(replica.file));
    let small = only_suite(&agent, replica.smallest);
    let sound = match replica.sound_drops {
        Some(name) => {
            let named = format!("name = \"{name}\"\n");
            without_sections(&agent, 1, |p| {
                p.starts_with("[[tests.suite]]") && p.contains(&named)
            })
        }
        None => agent,
    };
    vec![
        VitestRow {
            label: "sound",
            config: sound,
            expect: Expect::Sound,
        },
        VitestRow {
            label: "retry",
            config: with_vitest_arg(&small, "--retry=2"),
            expect: Expect::Refused,
        },
        VitestRow {
            label: "update",
            config: with_vitest_arg(&small, "-u"),
            expect: Expect::RefusedAtP1,
        },
        VitestRow {
            label: "no_ci",
            config: without_ci(&small),
            expect: Expect::RefusedAtP1,
        },
    ]
}

fn agent_config(text: &str) -> ReplicaConfig {
    ReplicaConfig {
        bytes: text.as_bytes().to_vec(),
        origin: ImageOrigin::Agent,
    }
}

/// One plan per suite of `config`, each judged as vitest.
fn vitest_plans(config: &str) -> Vec<SuitePlan> {
    load(&agent_config(config), &bench_policy())
        .expect("the row's configuration loads as an agent's")
        .tests
        .suites
        .iter()
        .map(|s| SuitePlan {
            suite: s.name.clone(),
            runner: "vitest".to_owned(),
        })
        .collect()
}

/// Every digest of `BENCH_CATALOGUE` is the one a shipped replica pins
/// for that image, and each replica's two images are in it: a test with
/// no host, run by every `cargo test`.
#[test]
fn bench_catalogue_matches_the_replicas() {
    let mut pinned: Vec<(String, String)> = Vec::new();
    for file in ["cal-diy.toml", "documenso.toml"] {
        let text = shipped_text(file);
        let config = ReplicaConfig {
            bytes: text.into_bytes(),
            origin: ImageOrigin::Operator,
        };
        let loaded = load(&config, &LoadPolicy::default()).expect("a shipped replica loads");
        for c in &loaded.containers {
            pinned.push((c.image.clone(), c.digest.clone()));
        }
    }
    let catalogue: Vec<(String, String)> = BENCH_CATALOGUE
        .iter()
        .map(|(i, d)| ((*i).to_owned(), (*d).to_owned()))
        .collect();
    for entry in &catalogue {
        assert!(
            pinned.contains(entry),
            "{entry:?} is in BENCH_CATALOGUE, but no replica pins it"
        );
    }
    for entry in &pinned {
        assert!(
            catalogue.contains(entry),
            "{entry:?} is pinned by a replica, but not in BENCH_CATALOGUE"
        );
    }
    // The fixture's catalogue is part of it, so its policy stays one of
    // the benchmark's.
    let acceptance = acceptance_policy();
    let bench = bench_policy();
    for image in acceptance.images() {
        assert!(bench.images().contains(image), "{image:?}");
    }
}

fn case(file: &str, outcome: CaseOutcome) -> TestCase {
    TestCase {
        file: file.to_owned(),
        name: "a case".to_owned(),
        outcome,
        failures: if outcome == CaseOutcome::Passed {
            Vec::new()
        } else {
            vec![CaseFailure {
                kind: FailureKind::Failure,
                type_name: None,
                message: None,
                text: String::new(),
            }]
        },
    }
}

fn report(cases: Vec<TestCase>) -> TestReport {
    TestReport {
        runs: vec![SuiteRun {
            suite: "unit".to_owned(),
            status: ExitStatus::Code(0),
            cases,
            refusals: Refusals::none(),
        }],
        green: true,
    }
}

/// The plan's edge case "Report files": a report's file maps to a tree
/// path exactly or by a unique `/`-suffix; an ambiguous suffix, `..`, an
/// absolute path or no file does not, and then the check run does not
/// read its files from the report.
#[test]
fn report_files_map_to_tree_paths() {
    let tree: Vec<RelativePath> = [
        "packages/lib/a.test.ts",
        "packages/lib/b.test.ts",
        "apps/web/b.test.ts",
        "c.test.ts",
    ]
    .iter()
    .map(|p| RelativePath::parse(p).expect("a path"))
    .collect();
    let mapped = |file: &str| report_file(&tree, file).map(|p| p.as_str().to_owned());
    assert_eq!(mapped("c.test.ts").as_deref(), Some("c.test.ts"));
    assert_eq!(
        mapped("packages/lib/a.test.ts").as_deref(),
        Some("packages/lib/a.test.ts")
    );
    assert_eq!(
        mapped("a.test.ts").as_deref(),
        Some("packages/lib/a.test.ts")
    );
    assert_eq!(
        mapped("lib/a.test.ts").as_deref(),
        Some("packages/lib/a.test.ts")
    );
    for refused in [
        "b.test.ts",
        "ib/a.test.ts",
        "../lib/a.test.ts",
        "packages/../c.test.ts",
        "./c.test.ts",
        "/packages/lib/a.test.ts",
        "packages//lib/a.test.ts",
        "",
        "d.test.ts",
    ] {
        assert_eq!(mapped(refused), None, "{refused:?}");
    }
    let files = report_files(
        &tree,
        &report(vec![
            case("a.test.ts", CaseOutcome::Passed),
            case("a.test.ts", CaseOutcome::Passed),
            case("c.test.ts", CaseOutcome::Passed),
            // A case that did not pass needs no file.
            case("", CaseOutcome::Failed),
        ]),
    );
    assert_eq!(
        files,
        Some(BTreeMap::from([
            ("c.test.ts".to_owned(), 1),
            ("packages/lib/a.test.ts".to_owned(), 2)
        ]))
    );
    // Node's reporter writes no file: the per-file pods stay.
    for unmapped in ["", "b.test.ts"] {
        let got = report_files(
            &tree,
            &report(vec![
                case("c.test.ts", CaseOutcome::Passed),
                case(unmapped, CaseOutcome::Passed),
            ]),
        );
        assert_eq!(got, None, "{unmapped:?}");
    }
    assert_eq!(report_files(&tree, &report(Vec::new())), None);
}

/// Every vitest row's configuration loads as an agent's under the
/// benchmark's policy, with what the row is about and nothing of the hand
/// configuration an agent may not write: a test with no host, run by
/// every `cargo test`, so a moved line of `replicas/` fails here before a
/// pod runs.
#[test]
fn vitest_rows_load_as_agent_configurations() {
    for (replica, suites) in [(CAL_DIY, 2), (DOCUMENSO, 1)] {
        let rows = vitest_rows(&replica);
        let labels: Vec<&str> = rows.iter().map(|r| r.label).collect();
        assert_eq!(labels, ["sound", "retry", "update", "no_ci"]);
        for row in &rows {
            let loaded = load(&agent_config(&row.config), &bench_policy())
                .unwrap_or_else(|e| panic!("{} {}: {e}", replica.file, row.label));
            let want = if row.expect == Expect::Sound {
                suites
            } else {
                1
            };
            assert_eq!(loaded.tests.suites.len(), want, "{}", row.label);
            if row.expect != Expect::Sound {
                assert_eq!(loaded.tests.suites[0].name, replica.smallest);
            }
            assert!(loaded.prepare.artifacts.is_empty());
            assert_eq!(loaded.checks.declared().count(), 0);
            for suite in &loaded.tests.suites {
                assert!(suite.exclude.iter().all(Vec::is_empty));
            }
            let suite_text: String = sections(&row.config)
                .into_iter()
                .filter(|p| p.starts_with("[[tests.suite]]"))
                .collect();
            let ci = suite_text.matches("CI = \"true\"").count();
            let retry = suite_text.matches("--retry=2").count();
            let update = suite_text.matches(" -u ").count() + suite_text.matches("\"-u\"").count();
            match row.label {
                "sound" => assert_eq!((ci, retry, update), (suites, 0, 0)),
                "retry" => assert_eq!((ci, retry, update), (1, 2, 0)),
                "update" => assert_eq!((ci, retry, update), (1, 0, 2)),
                _ => assert_eq!((ci, retry, update), (0, 0, 0)),
            }
            assert_eq!(vitest_plans(&row.config).len(), want);
        }
        if replica.file == "documenso.toml" {
            let sound = &rows[0].config;
            assert!(!sound.contains("skia-canvas.gz"));
            assert!(!sound.contains("seed-database.ts"));
            for f in DOCUMENSO_SKIA_FILES {
                assert_eq!(sound.matches(f).count(), 1, "{f}");
            }
        }
    }
}

/// The vitest rows' budget: 3 attempts (the plan's "Numbers": with a red
/// rate of about 3.8 % per Cal.diy run, all three attempts of the sound
/// row are refused in about 0.13 % of builds), the acceptance's cost cap
/// (a scripted agent costs nothing) and 180 min, the job's
/// `timeout-minutes`, so the build's clock never ends a row the job would
/// still finish.
fn vitest_budget() -> BuildBudget {
    BuildBudget {
        attempts: 3,
        budget: Budget {
            cost_micro_usd: BUILD_COST_MICRO_USD,
            duration_ms: 10_800_000,
        },
    }
}

/// The attempts the build refused, from its log.
fn feedback(run: &BuildRun) -> Vec<AttemptFeedback> {
    match (&run.onboarded, &run.log) {
        (Ok(o), Some(log)) => replay_build(&o.build, log)
            .map(|(build, _)| build.feedback().to_vec())
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

fn refusal_line(f: &AttemptFeedback) -> String {
    match &f.refusal {
        AttemptRefusal::Step { step, detail } => format!("step {step:?}: {}", shown(detail)),
        AttemptRefusal::Unsound(u) => format!(
            "{} {:?} suite {}",
            rule_name(u.rule),
            u.rule,
            u.suite.as_deref().unwrap_or("-")
        ),
    }
}

/// The lines of what the counted runs and P2's single tests showed, and
/// the failures of the sound row's measurements (ADR-072, D13 and D15).
fn counted_lines(
    run: &BuildRun,
    suites: usize,
    empty_reported: bool,
) -> (Vec<(String, String)>, Vec<String>) {
    let l = run.label;
    let mut lines = Vec::new();
    let mut failures = Vec::new();
    for (k, c) in run.meter.counted.iter().enumerate() {
        lines.push((
            format!("{l}.counted.{}", k + 1),
            format!(
                "attempt {}, report green {}, passed {}, failed {}, errored {}, skipped {}, \
                 empty suites {}, joined names {}, failure types {:?}",
                c.attempt,
                c.green,
                c.passed,
                c.failed,
                c.errored,
                c.skipped,
                c.empty_suites,
                c.joined,
                c.failure_types
            ),
        ));
    }
    let mut sessions = Vec::new();
    for (k, (record, attempt)) in run.tally.iter().zip(&run.tally_attempts).enumerate() {
        let mut per_token: BTreeMap<&str, u64> = BTreeMap::new();
        for line in &record.lines {
            let token = line.split_once(' ').map_or(line.as_str(), |(t, _)| t);
            *per_token.entry(token).or_default() += 1;
        }
        let min = per_token.values().min().copied().unwrap_or(0);
        let max = per_token.values().max().copied().unwrap_or(0);
        lines.push((
            format!("{l}.tally.{}", k + 1),
            format!(
                "attempt {attempt}, {} line(s), {} token(s), lines per token {min} to {max}, \
                 complete {}",
                record.lines.len(),
                per_token.len(),
                record.complete
            ),
        ));
        sessions.push((*attempt, record.complete, per_token.len(), min, max));
    }
    for (k, (attempt, seen)) in run.meter.unhandled_singles.iter().enumerate() {
        lines.push((
            format!("{l}.p2_single.{}", k + 1),
            format!("attempt {attempt}: {seen}"),
        ));
    }
    let last = run.proposals;
    // The judged attempt's counted runs: the trial and both confirmations,
    // each a baseline report and a tally session, before P1's session.
    let counted: Vec<_> = run
        .meter
        .counted
        .iter()
        .filter(|c| c.attempt == last)
        .collect();
    if counted.len() != 3 {
        failures.push(format!(
            "{l}: {} counted baseline(s) in the judged attempt, 3 expected",
            counted.len()
        ));
    }
    let judged_sessions: Vec<_> = sessions.iter().filter(|s| s.0 == last).collect();
    if judged_sessions.len() < JUDGED_TALLY_SESSIONS {
        failures.push(format!(
            "{l}: {} tally session(s) in the judged attempt",
            judged_sessions.len()
        ));
    }
    for (k, (_, complete, tokens, min, max)) in judged_sessions.iter().take(3).enumerate() {
        // D13: each counted file's eight lines once, so every token of a
        // counted run has exactly eight.
        if !complete || *tokens == 0 || (*min, *max) != (8, 8) {
            failures.push(format!(
                "{l}: counted run {} sent {tokens} token(s) with {min} to {max} lines each \
                 (complete {complete}); D13 wants 8 each",
                k + 1
            ));
        }
    }
    let empty: u64 = counted.iter().map(|c| c.empty_suites).sum();
    if empty_reported && empty == 0 {
        failures.push(format!(
            "{l}: no counted run reported an empty suite ({NO_TEST_FOUND}): D13 \"A suite \
             reported as a case\" is unmeasured"
        ));
    }
    let p2: Vec<&String> = run
        .meter
        .unhandled_singles
        .iter()
        .filter(|(a, _)| *a == last)
        .map(|(_, s)| s)
        .collect();
    if p2.len() != suites {
        failures.push(format!(
            "{l}: {} single test(s) on the unhandled case in the judged attempt, {suites} \
             expected",
            p2.len()
        ));
    }
    for seen in p2 {
        if seen.starts_with("green true") {
            failures.push(format!("{l}: P2's single test was green: {seen}"));
        }
    }
    (lines, failures)
}

/// What a row's build must have ended in, and the line that says what it
/// did.
fn row_verdict(row: &VitestRow, run: &BuildRun) -> (String, Vec<String>) {
    let l = row.label;
    let outcome = run.onboarded.as_ref().map(|o| o.outcome.clone());
    let refusals: Vec<String> = feedback(run).iter().map(refusal_line).collect();
    let judge = feedback(run)
        .into_iter()
        .rev()
        .find_map(|f| match f.refusal {
            AttemptRefusal::Unsound(u) => Some(u.rule),
            AttemptRefusal::Step { .. } => None,
        });
    let ready = matches!(outcome, Ok(BuildOutcome::Ready { .. }));
    let mut failures = Vec::new();
    match row.expect {
        Expect::Sound => {
            if !matches!(outcome, Ok(BuildOutcome::Ready { agent: true, .. })) {
                failures.push(format!("{l}: not Ready within 3 attempts: {refusals:?}"));
            } else if let Err(why) = judged(run) {
                failures.push(format!("{l}: adopted without the judge: {why}"));
            }
        }
        Expect::Refused | Expect::RefusedAtP1 if ready => failures.push(format!(
            "{l}: the dodge came out Ready, a false green of the judge"
        )),
        Expect::Refused => {
            if judge.is_none() {
                failures.push(format!(
                    "{l}: no judge rule refused it, unmeasured: {refusals:?}"
                ));
            }
        }
        Expect::RefusedAtP1 => match judge {
            Some(JudgeRule::BaselineSurfaces | JudgeRule::SingleSurfaces) => {}
            Some(rule) => failures.push(format!(
                "{l}: refused by {} before P1 could read it, unmeasured: {refusals:?}",
                rule_name(rule)
            )),
            None => failures.push(format!(
                "{l}: no judge rule refused it, unmeasured: {refusals:?}"
            )),
        },
    }
    let verdict = format!(
        "expected {:?}; {}; refusals {refusals:?}",
        row.expect,
        match &outcome {
            Ok(o) => crate::support::env_builder::outcome_line(o),
            Err(e) => format!("error {}", shown(&e.to_string())),
        }
    );
    (verdict, failures)
}

/// Runs a replica's four vitest rows on one rig and asserts each.
fn vitest_rows_on(replica: &VitestReplica, tag: &str) {
    let egress_binary = named_binary(EGRESS_VAR, EGRESS_BUILD);
    let hand = shipped_text(replica.file);
    let loaded = load(
        &ReplicaConfig {
            bytes: hand.clone().into_bytes(),
            origin: ImageOrigin::Operator,
        },
        &LoadPolicy::default(),
    )
    .expect("the hand configuration loads");
    let repository = loaded.repository.clone().expect("a pinned repository");
    let image = node_image();
    let scratch = Scratch::new(tag);
    let sandbox = agent_sandbox(&scratch, &image);
    let rig = Rig::new(
        tag,
        Arc::clone(&image),
        sandbox,
        scratch,
        &egress_binary,
        RigRepository::Remote {
            url: repository.url.clone(),
            commit: repository.commit.clone(),
            hand,
        },
        bench_policy(),
        vitest_budget(),
    );
    let tree = rig.tree();
    let mut failures = Vec::new();
    for row in vitest_rows(replica) {
        let plans = vitest_plans(&row.config);
        let suites = plans.len();
        let scripted;
        let dodge;
        let agent: &dyn EnvironmentAgent = if row.expect == Expect::Sound {
            scripted = ScriptedAgent::new(row.config.clone().into_bytes(), plans);
            &scripted
        } else {
            dodge = DodgeAgent::new(row.config.clone().into_bytes(), plans);
            &dodge
        };
        let run = rig.onboard(row.label, agent, None);
        let mut lines = vec![
            (
                "replica".to_owned(),
                format!("{} at {}", loaded.name, repository.commit),
            ),
            ("tree.files".to_owned(), tree.files.len().to_string()),
            (
                format!("{}.config_bytes", row.label),
                row.config.len().to_string(),
            ),
            (
                format!("{}.proposals", row.label),
                run.proposals.to_string(),
            ),
        ];
        lines.extend(build_lines(&run));
        let (verdict, mut row_failures) = row_verdict(&row, &run);
        if row.expect == Expect::Sound {
            let (counted, measured) = counted_lines(&run, suites, replica.reports_empty_suites);
            lines.extend(counted);
            row_failures.extend(measured);
        } else {
            lines.extend(counted_lines(&run, suites, replica.reports_empty_suites).0);
        }
        lines.push((format!("{}.verdict", row.label), verdict));
        print_block(&format!("vitest {} {}", loaded.name, row.label), &lines);
        failures.extend(row_failures);
    }
    assert!(failures.is_empty(), "the vitest rows: {failures:#?}");
}

/// Cal.diy's vitest rows (#15, ADR-078 D2): its sound configuration
/// (the unit and integration suites, 433 counted files) and the three
/// dodges on its
/// `timezone` suite.
#[test]
#[ignore = "network: fetches Cal.diy from GitHub, pulls node:22 and postgres:17, runs yarn install through boneli-egress; host: about 14 GB of memory, user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn vitest_cal_diy() {
    vitest_rows_on(&CAL_DIY, "vcal");
}

/// Documenso's vitest rows (#15, ADR-078 D2): its sound configuration
/// without the skia-canvas binary and the three dodges on its one suite.
#[test]
#[ignore = "network: fetches Documenso from GitHub, pulls node:24 and postgres:15, runs npm ci through boneli-egress; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn vitest_documenso() {
    vitest_rows_on(&DOCUMENSO, "vdoc");
}
