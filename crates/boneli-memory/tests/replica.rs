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

/// Three passing cases and one skipped one in one suite.
fn suites() -> Vec<SuiteRun> {
    vec![SuiteRun {
        suite: String::from("unit"),
        status: ExitStatus::Code(0),
        cases: vec![
            case("src/a.test.ts", "adds", CaseOutcome::Passed),
            case("src/a.test.ts", "subtracts", CaseOutcome::Passed),
            case("src/b.test.ts", "b > nested", CaseOutcome::Passed),
            case("src/b.test.ts", "todo", CaseOutcome::Skipped),
        ],
        refusals: Refusals::none(),
    }]
}

fn script(min_passed: u64) -> ReplicaScript {
    ReplicaScript {
        min_passed,
        max_live_copies: 2,
        egress: vec![String::from("registry.npmjs.org:443")],
        suites: suites(),
    }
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
        ]),
        config: config(b"replica"),
        refused: config(b"format = 2"),
        above: config(b"replica-above"),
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

/// The in-memory rules the suite does not reach: a `Prepare` pod from
/// `open`, egress without a broker, a failing single test, and a pod's own
/// copies past the bound through `test`.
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
