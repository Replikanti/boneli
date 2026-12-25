//! Every contract clause case is killed by its own mutant (ADR-004, D2).

use std::collections::BTreeSet;

use boneli_app::contract;
use boneli_replay_check::mutants::{
    blank_status_violations, cases_default_violations, cases_fixture_violations, mutants,
    regression_mutants, vacuous_fixture_violations,
};

/// Every mutant, and every regression mutant from review, fails its suite
/// at its own clause case.
#[test]
fn every_clause_is_killed() {
    for m in mutants().into_iter().chain(regression_mutants()) {
        let (port, clause, operation) = (m.port, m.clause, m.operation);
        match (m.run)() {
            Ok(()) => panic!("the {port} mutant for {clause} {operation} passed its suite"),
            Err(violation) => {
                assert_eq!(
                    (violation.port, violation.clause),
                    (port, clause),
                    "the {port} mutant for {clause} {operation} broke another clause first: \
                     {violation:?}"
                );
                // A per-operation mutant must be caught by that operation's
                // check, not an earlier one.
                assert!(
                    operation.is_empty() || violation.detail.starts_with(&format!("{operation}:")),
                    "the {port} mutant for {operation} was caught elsewhere: {violation:?}"
                );
            }
        }
    }
}

/// The four mutants of a declared part (ADR-125, D1) share one clause and
/// each breaks its own check of it: running the whole suite, and counting
/// as green a case of a foreign file, a missing file and a skipped one.
#[test]
fn each_part_mutant_fails_its_own_check() {
    let details: Vec<String> = mutants()
        .into_iter()
        .chain(regression_mutants())
        .filter(|m| m.clause == "declared-part-is-the-baseline")
        .map(|m| match (m.run)() {
            Ok(()) => panic!("a part mutant passed its suite"),
            Err(violation) => violation.detail,
        })
        .collect();
    let checks = [
        "Baseline of the suite with the part ",
        "Baseline of a suite with a part and a case of a file it does not list is green",
        "Baseline of a suite with a part and no case of a listed file is green",
        "Baseline of a suite with a part and only skipped cases of a listed file is green",
    ];
    assert_eq!(details.len(), checks.len(), "{details:?}");
    for (detail, check) in details.iter().zip(checks) {
        assert!(detail.starts_with(check), "{check}: {detail}");
    }
}

/// Every clause has a mutant, and a clause with sub-checks has one per
/// sub-check: `silent-failure-detail` per operation of its port,
/// `transcript-stored` per operation and job end (ADR-069),
/// `tampered-refused` and `exemption-reported` per pull,
/// `probe-checks-runs-setup-on-the-base`, `probe-checks-sees-the-workspace`,
/// `probe-checks-leaves-what-setup-changed`, `probe-checks-leaves-no-pod` and
/// `adopt-keeps-only-kept-checks` per sub-check (ADR-080),
/// `probe-checks-creates-an-absent-file` and
/// `probe-checks-names-what-its-output-names` per sub-check (ADR-091),
/// `workspace-metadata-inert`,
/// `uncitable-paths-carried`, `patch-uncitable-paths` and
/// `snapshot-holds-only-the-base` (ADR-100) per sub-check, and
/// every clause of the isolation suite per sub-check (ADR-055).
#[test]
fn mutant_table_covers_every_clause() {
    type SubChecks = &'static [(&'static str, &'static [&'static str])];
    let suites: [(&str, &[&str], SubChecks); 19] = [
        ("EventStore", contract::event_store::CLAUSES, &[]),
        ("Evidence", contract::evidence::CLAUSES, &[]),
        ("Clock", contract::clock::CLAUSES, &[]),
        ("Ids", contract::ids::CLAUSES, &[]),
        (
            "Agent",
            contract::agent::CLAUSES,
            &[
                ("silent-failure-detail", contract::agent::OPERATIONS),
                ("transcript-stored", contract::agent::TRANSCRIPT_CHECKS),
            ],
        ),
        (
            "Verifier",
            contract::verifier::CLAUSES,
            &[("silent-failure-detail", contract::verifier::OPERATIONS)],
        ),
        (
            "Forge",
            contract::forge::CLAUSES,
            &[("silent-failure-detail", contract::forge::OPERATIONS)],
        ),
        ("Sandbox", contract::sandbox::CLAUSES, &[]),
        (
            "Git",
            contract::git::CLAUSES,
            &[
                ("workspace-metadata-inert", contract::git::METADATA_CHECKS),
                ("push-keeps-the-tree", contract::git::PUSH_TREE_CHECKS),
                ("uncitable-paths-carried", contract::git::UNCITABLE_CHECKS),
                (
                    "patch-uncitable-paths",
                    contract::git::PATCH_UNCITABLE_CHECKS,
                ),
                (
                    "snapshot-holds-only-the-base",
                    contract::git::HISTORY_CHECKS,
                ),
            ],
        ),
        (
            "ImageStore",
            contract::image::CLAUSES,
            &[
                ("tampered-refused", contract::image::TAMPERED_PULLS),
                ("exemption-reported", contract::image::EXEMPTION_PULLS),
            ],
        ),
        ("DataSnapshot", contract::data::CLAUSES, &[]),
        (
            "EnvironmentAgent",
            contract::environment_agent::CLAUSES,
            &[(
                "silent-failure-detail",
                contract::environment_agent::OPERATIONS,
            )],
        ),
        (
            "ContaminationAgent",
            contract::contamination_agent::CLAUSES,
            &[(
                "silent-failure-detail",
                contract::contamination_agent::OPERATIONS,
            )],
        ),
        ("Egress", contract::egress::CLAUSES, &[]),
        ("Tally", contract::tally::CLAUSES, &[]),
        ("BuildStore", contract::build_store::CLAUSES, &[]),
        ("Cases", contract::cases::CLAUSES, &[]),
        (
            "Replica",
            contract::replica::CLAUSES,
            &[
                (
                    "agent-policy-bounds-check",
                    contract::replica::POLICY_CHECKS,
                ),
                (
                    "single-file-failure-is-not-green",
                    contract::replica::FILE_FAILURE_CHECKS,
                ),
                (
                    "probe-checks-runs-setup-on-the-base",
                    contract::replica::PROBE_BASE_CHECKS,
                ),
                (
                    "probe-checks-sees-the-workspace",
                    contract::replica::PROBE_SIDE_CHECKS,
                ),
                (
                    "probe-checks-leaves-what-setup-changed",
                    contract::replica::PROBE_CHANGED_CHECKS,
                ),
                (
                    "probe-checks-leaves-no-pod",
                    contract::replica::PROBE_POD_CHECKS,
                ),
                (
                    "probe-checks-creates-an-absent-file",
                    contract::replica::PROBE_ABSENT_CHECKS,
                ),
                (
                    "probe-checks-names-what-its-output-names",
                    contract::replica::PROBE_NAMED_CHECKS,
                ),
                (
                    "gate-inputs-are-the-prepared-layers",
                    contract::replica::GATE_INPUTS_CHECKS,
                ),
                (
                    "agent-checks-within-policy",
                    contract::replica::AGENT_CHECK_CHECKS,
                ),
                (
                    "adopt-keeps-only-kept-checks",
                    contract::replica::ADOPT_CHECK_CHECKS,
                ),
                (
                    "verify-runs-see-no-open-scratch",
                    contract::replica::SCRATCH_RUN_CHECKS,
                ),
                (
                    "later-checks-see-no-setup-scratch",
                    contract::replica::SCRATCH_CHECK_CHECKS,
                ),
            ],
        ),
        // The isolation suite (ADR-055): every clause has sub-checks.
        (
            "Sandbox",
            contract::isolation::CLAUSES,
            contract::isolation::SUB_CHECKS,
        ),
    ];
    let mut wanted = BTreeSet::new();
    let mut clauses = 0;
    for (port, names, sub_checks) in suites {
        for &clause in names {
            clauses += 1;
            match sub_checks.iter().find(|(c, _)| *c == clause) {
                Some((_, subs)) => {
                    for &sub in *subs {
                        wanted.insert((port, clause, sub));
                    }
                }
                None => {
                    wanted.insert((port, clause, ""));
                }
            }
        }
    }
    let table = mutants();
    let have: BTreeSet<(&str, &str, &str)> = table
        .iter()
        .map(|m| (m.port, m.clause, m.operation))
        .collect();
    assert_eq!(have.len(), table.len(), "a case has two mutants");
    assert_eq!(have, wanted, "mutants and clause cases are not a bijection");
    // The counts ADR-004 and the pull request quote come from here.
    println!(
        "contract counts: {clauses} clauses, {} mutant cases",
        table.len()
    );
}

/// A blank fixture status is a violation, not a pass: every detail
/// contains the empty string.
#[test]
fn blank_fixture_status_is_a_violation() {
    for (port, result) in blank_status_violations() {
        let violation = result.expect_err("a blank fixture status must not pass");
        assert_eq!(
            (violation.port, violation.clause),
            (port, "silent-failure-detail")
        );
        assert!(violation.detail.contains("is blank"), "{violation:?}");
    }
}

/// Regression mutants name clause cases that the bijective table already
/// covers, so the table stays one mutant per case.
#[test]
fn regression_mutants_name_covered_cases() {
    let table: BTreeSet<(&str, &str, &str)> = mutants()
        .iter()
        .map(|m| (m.port, m.clause, m.operation))
        .collect();
    let regressions = regression_mutants();
    assert!(!regressions.is_empty());
    for m in regressions {
        assert!(
            table.contains(&(m.port, m.clause, m.operation)),
            "{} {} {} has no primary mutant",
            m.port,
            m.clause,
            m.operation
        );
    }
}

/// Fixture hooks that review of #61 showed making the clause vacuous (an
/// `edit` that skips or drops metadata, a `retarget` that breaks diffs
/// pointed at it) are fixture violations of `workspace-metadata-inert`,
/// not passes; the vacuous fixtures of #64 (an `edit` that skips uncitable
/// paths, a list without a class, a twin at the base) are fixture
/// violations of `uncitable-paths-carried`. The two misconfigured
/// transcript fixtures of #196 (an after-model fixture that fails before
/// the model, a success whose store is another) are violations of
/// `transcript-stored` at the sub-check they misconfigure.
#[test]
fn vacuous_fixture_hooks_are_violations() {
    let rows = vacuous_fixture_violations();
    assert_eq!(rows.len(), 10);
    let mut transcript = Vec::new();
    for (bug, clause, result) in rows {
        let violation = result.expect_err("a vacuous fixture must not pass");
        if clause == "transcript-stored" {
            assert_eq!(violation.port, "Agent", "{bug}");
            assert_eq!(violation.clause, clause, "{bug}");
            transcript.push(violation.detail);
            continue;
        }
        assert_eq!((violation.port, violation.clause), ("Git", clause), "{bug}");
        assert!(
            violation.detail.starts_with("fixture:"),
            "{bug}: {violation:?}"
        );
    }
    assert_eq!(transcript.len(), 2);
    assert!(
        transcript[0].starts_with("triage/after-model:"),
        "{transcript:?}"
    );
    assert!(
        transcript[1].starts_with("triage/succeeds:"),
        "{transcript:?}"
    );
}

/// Author hooks that would make a `Cases` clause vacuous (an edit that
/// changes nothing or another part, one key or a blank key for every
/// break, a failing write, a raw probe record that stores nothing) are
/// `fixture:` violations of the clause whose guard holds them (ADR-100,
/// D5; ADR-115).
#[test]
fn vacuous_cases_hooks_are_violations() {
    let rows = cases_fixture_violations();
    assert_eq!(rows.len(), 9);
    for (bug, clause, result) in rows {
        let violation = result.expect_err("a vacuous fixture must not pass");
        assert_eq!(
            (violation.port, violation.clause),
            ("Cases", clause),
            "{bug}"
        );
        assert!(
            violation.detail.starts_with("fixture:"),
            "{bug}: {violation:?}"
        );
    }
}

/// Every `Cases` clause, run alone, fails on an adapter that answers
/// with defaults (no ids, every read unknown, every write accepted), and
/// not on a fixture guard.
#[test]
fn cases_clauses_fail_on_a_defaults_adapter() {
    let rows = cases_default_violations();
    assert_eq!(rows.len(), contract::cases::CLAUSES.len());
    for (clause, result) in rows {
        let violation = result.expect_err("a defaults adapter must not pass");
        assert_eq!((violation.port, violation.clause), ("Cases", clause));
        assert!(!violation.detail.starts_with("fixture:"), "{violation:?}");
    }
}
