//! `MemoryReplica` passes the `Replica` contract suite (#13, ADR-058), and
//! the suite refuses fixtures that would make a clause vacuous.

use boneli_app::contract;
use boneli_app::{
    Broker, BrokerName, CaseOutcome, ExitStatus, ImageOrigin, Phase, Refusals, RelativePath,
    Replica, ReplicaConfig, ReplicaError, Selection, SuiteRun, TestCase, WorkspaceBytes,
};
use boneli_domain::RunId;
use boneli_memory::{MemoryReplica, ReplicaScript};

fn case(file: &str, name: &str, outcome: CaseOutcome) -> TestCase {
    TestCase {
        file: String::from(file),
        name: String::from(name),
        outcome,
    }
}

fn suite(name: &str, status: ExitStatus, cases: Vec<TestCase>) -> SuiteRun {
    SuiteRun {
        suite: String::from(name),
        status,
        cases,
        quarantined: 0,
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

fn script(min_passed: u64) -> ReplicaScript {
    ReplicaScript {
        min_passed,
        max_live_copies: 2,
        egress: vec![String::from("registry.npmjs.org:443")],
        suites: suites(),
        quarantine: Vec::new(),
        no_report: Vec::new(),
    }
}

/// The unit suite, then a suite that exits 0 and writes no report.
fn silent_script() -> ReplicaScript {
    let mut s = script(3);
    s.suites.push(suite(
        "silent",
        ExitStatus::Code(0),
        vec![case("src/s.test.ts", "quiet", CaseOutcome::Passed)],
    ));
    s.no_report = vec![String::from("silent")];
    s
}

/// The unit suite with one quarantined failure, exiting with the failure
/// code.
fn quarantined_script() -> ReplicaScript {
    let mut s = script(3);
    s.suites[0].status = ExitStatus::Code(1);
    s.suites[0]
        .cases
        .push(case("src/flaky.test.ts", "flaky", CaseOutcome::Failed));
    s.quarantine = vec![(String::from("src/flaky.test.ts"), String::from("flaky"))];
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

fn replicas() -> contract::replica::Replicas<MemoryReplica> {
    contract::replica::Replicas {
        adapter: MemoryReplica::new(vec![
            (b"replica".to_vec(), script(3)),
            (b"replica-above".to_vec(), script(4)),
            (b"replica-silent".to_vec(), silent_script()),
            (b"replica-quarantined".to_vec(), quarantined_script()),
        ]),
        config: config(b"replica"),
        refused: config(b"format = 2"),
        above: config(b"replica-above"),
        egress_hosts: vec![String::from("registry.npmjs.org:443")],
        silent: config(b"replica-silent"),
        silent_single: Selection::Single {
            file: RelativePath::parse("src/s.test.ts").expect("a valid path"),
            name: String::from("quiet"),
        },
        quarantined: config(b"replica-quarantined"),
        min_passed: 3,
        max_live_copies: 2,
        workspace: WorkspaceBytes::new(b"workspace".to_vec()),
        egress: Some(broker("egress")),
        broker: broker("sql"),
        empty: Selection::Single {
            file: RelativePath::parse("src/c.test.ts").expect("a valid path"),
            name: String::from("adds"),
        },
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
            adapter: MemoryReplica::new(vec![(b"replica".to_vec(), s)]),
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

/// Fixtures that would make the egress, missing-report and quarantine
/// clauses vacuous.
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
    let clean = || contract::replica::Replicas {
        quarantined: config(b"replica"),
        ..replicas()
    };
    assert_fixture(
        contract::replica::run(clean, &Pods),
        "quarantine-is-reported",
    );
}

/// A baseline suite whose report holds no case is not green, though it
/// exited 0 and the other suites reach `min_passed` (ADR-058, D7).
#[test]
fn empty_suite_is_never_green() {
    let mut s = script(3);
    s.suites
        .push(suite("integration", ExitStatus::Code(0), Vec::new()));
    let a = MemoryReplica::new(vec![(b"empty".to_vec(), s)]);
    let ws = WorkspaceBytes::new(b"workspace".to_vec());
    let prepared = a
        .prepare(&config(b"empty"), &ws, Some(broker("egress")))
        .expect("prepared");
    let pod = a
        .open(&prepared, Phase::Verify, &ws, vec![])
        .expect("opened");
    let report = a
        .test(&pod, &RunId::new(String::from("r")), &Selection::Baseline)
        .expect("tested");
    assert_eq!(report.count(CaseOutcome::Passed), 3);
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
