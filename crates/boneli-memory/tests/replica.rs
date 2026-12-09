//! `MemoryReplica` passes the `Replica` contract suite (#13, ADR-058), and
//! the suite refuses fixtures that would make a clause vacuous.

use boneli_app::contract;
use boneli_app::{
    Broker, BrokerName, CaseFailure, CaseOutcome, ExitStatus, FailureKind, ImageOrigin, Phase,
    Refusals, RelativePath, Replica, ReplicaConfig, ReplicaError, Selection, SuiteRun, TestCase,
    WorkspaceBytes,
};
use boneli_domain::RunId;
use boneli_memory::{MemoryReplica, ReplicaScript};

/// A case as a report gives it: a failed or errored case with the one
/// failure or error the report wrote for it, a passed or skipped one with
/// none.
fn case(file: &str, name: &str, outcome: CaseOutcome) -> TestCase {
    let kind = match outcome {
        CaseOutcome::Failed => Some(FailureKind::Failure),
        CaseOutcome::Errored => Some(FailureKind::Error),
        CaseOutcome::Passed | CaseOutcome::Skipped => None,
    };
    TestCase {
        file: String::from(file),
        name: String::from(name),
        outcome,
        failures: kind
            .map(|kind| CaseFailure {
                kind,
                type_name: Some(String::from("AssertionError")),
                message: Some(String::from("expected 1 to be 2")),
                text: String::new(),
            })
            .into_iter()
            .collect(),
    }
}

fn suite(name: &str, status: ExitStatus, cases: Vec<TestCase>) -> SuiteRun {
    SuiteRun {
        suite: String::from(name),
        status,
        cases,
        refusals: Refusals::none(),
    }
}

/// Three passing cases and one skipped one in one suite.
fn suites() -> Vec<SuiteRun> {
    vec![suite(
        "unit",
        ExitStatus::Code(0),
        vec![
            case("src/a.test.ts", "adds", CaseOutcome::Passed),
            case("src/a.test.ts", "subtracts", CaseOutcome::Passed),
            case("src/b.test.ts", "b > nested", CaseOutcome::Passed),
            case("src/b.test.ts", "todo", CaseOutcome::Skipped),
        ],
    )]
}

fn path(text: &str) -> RelativePath {
    RelativePath::parse(text).expect("a valid path")
}

/// A declared runner path and one a suite command names.
fn runner_paths() -> Vec<RelativePath> {
    vec![
        path("vitest.config.mts"),
        path("node_modules/vitest/vitest.mjs"),
    ]
}

fn script(min_passed: u64) -> ReplicaScript {
    ReplicaScript {
        min_passed: vec![min_passed],
        max_live_copies: 2,
        egress: vec![String::from("registry.npmjs.org:443")],
        suites: suites(),
        no_report: Vec::new(),
        runner_paths: runner_paths(),
        artifacts: false,
    }
}

/// [`script`] with operator artifacts (ADR-070, D2).
fn artifact_script() -> ReplicaScript {
    ReplicaScript {
        artifacts: true,
        ..script(3)
    }
}

/// The unit suite, then a second suite with a minimum of 1 that exits 0
/// with `cases`.
fn second_suite(name: &str, cases: Vec<TestCase>) -> ReplicaScript {
    let mut s = script(3);
    s.suites.push(suite(name, ExitStatus::Code(0), cases));
    s.min_passed.push(1);
    s
}

/// The unit suite, then a suite that exits 0 and writes no report.
fn silent_script() -> ReplicaScript {
    let mut s = second_suite(
        "silent",
        vec![case("src/s.test.ts", "quiet", CaseOutcome::Passed)],
    );
    s.no_report = vec![String::from("silent")];
    s
}

/// The unit suite with one failure, exiting with the failure code: green
/// but for the failure. The failing case is the second of its file.
fn failing_script() -> ReplicaScript {
    let mut s = script(3);
    s.suites[0].status = ExitStatus::Code(1);
    s.suites[0]
        .cases
        .push(case("src/flaky.test.ts", "steady", CaseOutcome::Passed));
    s.suites[0]
        .cases
        .push(case("src/flaky.test.ts", "flaky", CaseOutcome::Failed));
    // A file whose path holds `src/flaky.test.ts` (ADR-065, D1).
    s.suites[0]
        .cases
        .push(case("src/flaky.test.tsx", "near", CaseOutcome::Passed));
    // Node's own case for a file that registers no test.
    s.suites[0].cases.push(case(
        "src/none.test.ts",
        "src/none.test.ts",
        CaseOutcome::Passed,
    ));
    s
}

/// The unit suite exiting with the failure code, every case as before:
/// green but for the exit status.
fn nonzero_script() -> ReplicaScript {
    let mut s = script(3);
    s.suites[0].status = ExitStatus::Code(1);
    s
}

fn config(bytes: &[u8]) -> ReplicaConfig {
    ReplicaConfig {
        bytes: bytes.to_vec(),
        origin: ImageOrigin::Operator,
    }
}

fn broker(name: &str) -> Broker {
    Broker {
        name: BrokerName::parse(name).expect("a valid name"),
        socket: format!("/run/brokers/{name}.sock"),
    }
}

/// The configurations the fixture's adapter knows.
fn configs() -> Vec<(Vec<u8>, ReplicaScript)> {
    vec![
        (b"replica".to_vec(), script(3)),
        (b"replica-above".to_vec(), script(4)),
        (b"replica-silent".to_vec(), silent_script()),
        (
            b"replica-empty-suite".to_vec(),
            second_suite("integration", Vec::new()),
        ),
        (
            b"replica-skipped-suite".to_vec(),
            second_suite(
                "timezone",
                vec![
                    case("src/t.timezone.test.ts", "dst", CaseOutcome::Skipped),
                    case("src/t.timezone.test.ts", "utc", CaseOutcome::Skipped),
                ],
            ),
        ),
        (b"replica-failing".to_vec(), failing_script()),
        (b"replica-nonzero".to_vec(), nonzero_script()),
        (b"replica-artifact".to_vec(), artifact_script()),
    ]
}

fn replicas() -> contract::replica::Replicas<MemoryReplica> {
    contract::replica::Replicas {
        adapter: MemoryReplica::new(configs()),
        config: config(b"replica"),
        refused: config(b"format = 2"),
        above: config(b"replica-above"),
        egress_hosts: vec![String::from("registry.npmjs.org:443")],
        with_artifact: config(b"replica-artifact"),
        silent: config(b"replica-silent"),
        silent_single: Selection::Single {
            file: RelativePath::parse("src/s.test.ts").expect("a valid path"),
            name: String::from("quiet"),
        },
        empty_suite: config(b"replica-empty-suite"),
        skipped_suite: config(b"replica-skipped-suite"),
        failing: config(b"replica-failing"),
        failing_single: Selection::Single {
            file: RelativePath::parse("src/flaky.test.ts").expect("a valid path"),
            name: String::from("flaky"),
        },
        nonzero_exit: config(b"replica-nonzero"),
        skipped_single: Selection::Single {
            file: RelativePath::parse("src/t.timezone.test.ts").expect("a valid path"),
            name: String::from("dst"),
        },
        min_passed: 3,
        max_live_copies: 2,
        workspace: WorkspaceBytes::new(b"workspace".to_vec()),
        egress: Some(broker("egress")),
        broker: broker("sql"),
        empty: Selection::Single {
            file: RelativePath::parse("src/c.test.ts").expect("a valid path"),
            name: String::from("adds"),
        },
        failing_file: Selection::File {
            file: path("src/flaky.test.ts"),
        },
        skipped_file: Selection::File {
            file: path("src/b.test.ts"),
        },
        empty_file: Selection::File {
            file: path("src/c.test.ts"),
        },
        foreign_file: Selection::File {
            file: path("src/flaky.test.ts"),
        },
        file_named: Selection::File {
            file: path("src/none.test.ts"),
        },
        runner_paths: runner_paths(),
    }
}

struct Pods;

impl contract::replica::Probe<MemoryReplica> for Pods {
    fn pods_created(&self, adapter: &MemoryReplica) -> Result<u64, String> {
        Ok(adapter.pods_created())
    }
}

#[test]
fn in_memory_replica_passes_contract() {
    assert_eq!(contract::replica::run(replicas, &Pods), Ok(()));
}

/// The suite rejected the fixture itself, at `clause`.
fn assert_fixture(result: Result<(), contract::Violation>, clause: &str) {
    let violation = result.expect_err("a vacuous fixture must not pass");
    assert_eq!(violation.clause, clause, "{violation:?}");
    assert!(violation.detail.starts_with("fixture:"), "{violation:?}");
}

/// A baseline that passes more than its minimum would not show that the
/// bound is inclusive.
#[test]
fn baseline_fixture_must_sit_at_min_passed() {
    let loose = || contract::replica::Replicas {
        min_passed: 2,
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(loose, &Pods),
        "baseline-green-needs-min-passed",
    );
}

/// A bound of 0 checks nothing, and one past the suite's maximum would
/// make the clause ask for an unbounded number of runs.
#[test]
fn copy_bound_fixture_must_be_in_range() {
    for max in [0, contract::replica::MAX_FIXTURE_COPIES + 1] {
        let fixture = || contract::replica::Replicas {
            max_live_copies: max,
            ..replicas()
        };
        assert_fixture(
            contract::replica::run(fixture, &Pods),
            "live-copies-are-bounded",
        );
    }
}

/// A configuration without data gives every run the same `None`.
#[test]
fn per_run_fixture_needs_data() {
    let without = || {
        let mut s = script(3);
        s.max_live_copies = 0;
        contract::replica::Replicas {
            adapter: MemoryReplica::new(vec![
                (b"replica".to_vec(), s),
                (b"replica-artifact".to_vec(), artifact_script()),
            ]),
            ..replicas()
        }
    };
    assert_fixture(
        contract::replica::run(without, &Pods),
        "run-data-is-per-run",
    );
}

/// The empty selection must be a single test: the baseline is judged by
/// another clause.
#[test]
fn empty_fixture_must_be_a_single_test() {
    let baseline = || contract::replica::Replicas {
        empty: Selection::Baseline,
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(baseline, &Pods),
        "empty-selection-is-never-green",
    );
}

/// Fixtures that would make the egress, missing-report, starved-suite,
/// failure, non-zero exit and skipped single clauses vacuous.
#[test]
fn new_clause_fixtures_are_not_vacuous() {
    let no_hosts = || contract::replica::Replicas {
        egress_hosts: Vec::new(),
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(no_hosts, &Pods),
        "egress-is-declared-hosts",
    );
    let silent_baseline = || contract::replica::Replicas {
        silent_single: Selection::Baseline,
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(silent_baseline, &Pods),
        "missing-report-is-no-report",
    );
    let fed = || contract::replica::Replicas {
        skipped_suite: config(b"replica"),
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(fed, &Pods),
        "suite-below-min-passed-is-never-green",
    );
    let clean = || contract::replica::Replicas {
        failing: config(b"replica"),
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(clean, &Pods),
        "failed-baseline-is-never-green",
    );
    let passing = || contract::replica::Replicas {
        failing_single: Selection::Single {
            file: RelativePath::parse("src/a.test.ts").expect("a valid path"),
            name: String::from("adds"),
        },
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(passing, &Pods),
        "failed-single-is-never-green",
    );
    let exit_zero = || contract::replica::Replicas {
        nonzero_exit: config(b"replica"),
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(exit_zero, &Pods),
        "nonzero-exit-is-never-green",
    );
    let ran = || contract::replica::Replicas {
        skipped_single: Selection::Single {
            file: RelativePath::parse("src/a.test.ts").expect("a valid path"),
            name: String::from("adds"),
        },
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(ran, &Pods),
        "skipped-single-is-never-green",
    );
}

/// Fixtures that would make the four clauses of `File` and runner paths
/// vacuous (ADR-065): a failing file whose failure is its first case, a
/// file with no skip, selections of another kind, no runner path.
#[test]
fn file_and_runner_path_fixtures_are_not_vacuous() {
    let first_fails = || {
        let mut s = failing_script();
        s.suites[0].cases.retain(|c| c.name != "steady");
        let mut all = configs();
        for (bytes, script) in &mut all {
            if bytes.as_slice() == b"replica-failing" {
                *script = s.clone();
            }
        }
        contract::replica::Replicas {
            adapter: MemoryReplica::new(all),
            ..replicas()
        }
    };
    assert_fixture(
        contract::replica::run(first_fails, &Pods),
        "failed-file-is-never-green",
    );
    let passing_file = || contract::replica::Replicas {
        failing_file: Selection::File {
            file: path("src/a.test.ts"),
        },
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(passing_file, &Pods),
        "failed-file-is-never-green",
    );
    let unskipped = || contract::replica::Replicas {
        skipped_file: Selection::File {
            file: path("src/a.test.ts"),
        },
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(unskipped, &Pods),
        "skipped-file-is-never-green",
    );
    for (clause, change) in [
        (
            "failed-file-is-never-green",
            (|r: &mut contract::replica::Replicas<MemoryReplica>| {
                r.failing_file = Selection::Baseline;
            }) as fn(&mut contract::replica::Replicas<MemoryReplica>),
        ),
        ("skipped-file-is-never-green", |r| {
            r.skipped_file = Selection::Baseline;
        }),
        ("empty-file-is-never-green", |r| {
            r.empty_file = Selection::Single {
                file: path("src/c.test.ts"),
                name: String::from("adds"),
            };
        }),
        ("runner-paths-are-declared", |r| r.runner_paths.clear()),
        ("file-report-holds-only-its-file", |r| {
            r.foreign_file = Selection::Baseline;
        }),
        ("file-named-case-is-no-pass", |r| {
            r.file_named = Selection::Baseline;
        }),
    ] {
        let fixture = || {
            let mut r = replicas();
            change(&mut r);
            r
        };
        assert_fixture(contract::replica::run(fixture, &Pods), clause);
    }
}

/// A file is every case of it in the first suite that has one: a failed
/// case anywhere in it is no pass, a skipped one neither, and a file with
/// no case is `Selection` before any copy is made.
#[test]
fn memory_file_selection() {
    let r = replicas();
    let a = &r.adapter;
    let ws = &r.workspace;
    let prepared = a
        .prepare(&r.failing, ws, Some(broker("egress")))
        .expect("prepared");
    assert_eq!(a.runner_paths(&prepared), Ok(runner_paths()));
    let pod = a
        .open(&prepared, Phase::Verify, ws, vec![])
        .expect("opened");
    let file = |f: &str| Selection::File { file: path(f) };
    let run = |name: &str| RunId::new(String::from(name));
    let whole = a.test(&pod, &run("r1"), &file("src/a.test.ts")).expect("a");
    assert!(whole.green, "{whole:?}");
    assert_eq!(whole.count(CaseOutcome::Passed), 2);
    let flaky = a
        .test(&pod, &run("r1"), &file("src/flaky.test.ts"))
        .expect("flaky");
    assert!(!flaky.green);
    assert_eq!(flaky.runs[0].status, ExitStatus::Code(1));
    assert_eq!(flaky.runs[0].cases.len(), 2);
    let skipped = a.test(&pod, &run("r1"), &file("src/b.test.ts")).expect("b");
    assert!(!skipped.green);
    assert_eq!(skipped.runs[0].status, ExitStatus::Code(0));
    let none = a.test(&pod, &run("r2"), &file("src/c.test.ts"));
    assert!(
        matches!(none, Err(ReplicaError::Selection { .. })),
        "{none:?}"
    );
    // The second run was refused before its copy: a third run still fits.
    a.test(&pod, &run("r3"), &Selection::Baseline)
        .expect("a second copy");
    a.close(&pod).expect("closed");
    a.release(&prepared).expect("released");
    assert_eq!(
        a.runner_paths(&prepared),
        Err(ReplicaError::UnknownPrepared)
    );
}

/// One pass among many skipped cases does not carry a suite whose
/// minimum is higher, though the other suites pass (ADR-058, D7).
#[test]
fn one_pass_among_skips_is_below_the_minimum() {
    let mut s = second_suite(
        "timezone",
        vec![
            case("src/t.timezone.test.ts", "dst", CaseOutcome::Passed),
            case("src/t.timezone.test.ts", "utc", CaseOutcome::Skipped),
            case("src/t.timezone.test.ts", "pst", CaseOutcome::Skipped),
        ],
    );
    s.min_passed[1] = 2;
    let a = MemoryReplica::new(vec![(b"thin".to_vec(), s)]);
    let ws = WorkspaceBytes::new(b"workspace".to_vec());
    let prepared = a
        .prepare(&config(b"thin"), &ws, Some(broker("egress")))
        .expect("prepared");
    let pod = a
        .open(&prepared, Phase::Verify, &ws, vec![])
        .expect("opened");
    let report = a
        .test(&pod, &RunId::new(String::from("r")), &Selection::Baseline)
        .expect("tested");
    assert_eq!(report.count(CaseOutcome::Passed), 4);
    assert!(!report.green);
}

/// The in-memory rules the suite does not reach: `prepare` without the
/// broker its egress needs, an `Agent` pod with brokers, a failing single
/// test, and a pod's own copies past the bound through `test`; plus the
/// `Prepare` refusal and both `egress` answers the suite also checks.
#[test]
fn memory_replica_rules() {
    let r = replicas();
    let a = &r.adapter;
    let ws = &r.workspace;
    assert!(matches!(
        a.prepare(&r.config, ws, None),
        Err(ReplicaError::Config { .. })
    ));
    let prepared = a
        .prepare(&r.config, ws, Some(broker("egress")))
        .expect("prepared");
    assert!(matches!(
        a.open(&prepared, Phase::Prepare, ws, vec![]),
        Err(ReplicaError::Config { .. })
    ));
    let agent = a
        .open(&prepared, Phase::Agent, ws, vec![broker("sql")])
        .expect("an Agent pod may have brokers");
    let single = |file: &str, name: &str| Selection::Single {
        file: RelativePath::parse(file).expect("valid"),
        name: String::from(name),
    };
    let run = |name: &str| RunId::new(String::from(name));
    let report = a
        .test(&agent, &run("r1"), &single("src/a.test.ts", "adds"))
        .expect("tested");
    assert!(report.green);
    assert_eq!(report.runs.len(), 1);
    assert_eq!(report.count(CaseOutcome::Passed), 1);
    let skipped = a
        .test(&agent, &run("r1"), &single("src/b.test.ts", "todo"))
        .expect("tested");
    assert!(!skipped.green, "a skipped case is not a pass");
    assert_eq!(
        skipped.runs[0].status,
        ExitStatus::Code(0),
        "a skip is no failure: the runner exits 0"
    );
    a.test(&agent, &run("r2"), &Selection::Baseline)
        .expect("the second run");
    assert!(matches!(
        a.test(&agent, &run("r3"), &Selection::Baseline),
        Err(ReplicaError::Data { .. })
    ));
    assert_eq!(
        a.egress(&r.config),
        Ok(vec![String::from("registry.npmjs.org:443")])
    );
    assert!(matches!(
        a.egress(&r.refused),
        Err(ReplicaError::Config { .. })
    ));
}

/// The artifact clause needs the operator's configuration, one `check`
/// accepts; and the in-memory adapter refuses an agent's configuration
/// with artifacts in `check`, `egress` and `prepare` without a pod, while
/// an agent's configuration without them is served as before (ADR-070,
/// D2).
#[test]
fn agent_artifact_fixture_and_memory_rule() {
    let agent = || contract::replica::Replicas {
        with_artifact: ReplicaConfig {
            bytes: b"replica-artifact".to_vec(),
            origin: ImageOrigin::Agent,
        },
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(agent, &Pods),
        "agent-config-declares-no-artifact",
    );
    let unknown = || contract::replica::Replicas {
        with_artifact: config(b"no such configuration"),
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(unknown, &Pods),
        "agent-config-declares-no-artifact",
    );
    // A fixture that declares no artifact is a violation, not a pass.
    let plain = || contract::replica::Replicas {
        with_artifact: config(b"replica"),
        ..replicas()
    };
    let violation = contract::replica::run(plain, &Pods).expect_err("not vacuous");
    assert_eq!(violation.clause, "agent-config-declares-no-artifact");
    let r = replicas();
    let of_agent = |bytes: &[u8]| ReplicaConfig {
        bytes: bytes.to_vec(),
        origin: ImageOrigin::Agent,
    };
    let a = &r.adapter;
    assert!(a.check(&of_agent(b"replica")).is_ok());
    assert!(matches!(
        a.check(&of_agent(b"replica-artifact")),
        Err(ReplicaError::Config { .. })
    ));
    assert!(matches!(
        a.egress(&of_agent(b"replica-artifact")),
        Err(ReplicaError::Config { .. })
    ));
    assert!(matches!(
        a.prepare(
            &of_agent(b"replica-artifact"),
            &r.workspace,
            r.egress.clone()
        ),
        Err(ReplicaError::Config { .. })
    ));
    assert_eq!(a.pods_created(), 0);
}
