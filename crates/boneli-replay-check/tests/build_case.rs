//! `BuildCase` end to end on in-memory adapters (ADR-100, D6 and D7;
//! ADR-004, D7): the hand-written scenarios, every fault kind at every
//! port call the bases make, every rule refused before any push or pod,
//! the validation's outcomes and what each failure leaves behind.
//!
//! The two-process replay renders the same corpus ([`case_app::render`]),
//! so every path these tests check is compared across address layouts too.
//! Every case is invented.

use std::collections::BTreeSet;

use boneli_app::{
    BuildCaseError, BuildOutcome, Case, CaseRefusal, CasesError, FaultOrigin, GitCall, GitError,
    OracleShape, Part, RigCall, Side, TruthProblem, VerifierCall, branch_names,
};
use boneli_app::{Cases, RepoUrl, TruthText};
use boneli_domain::{
    CheckStatus, CodeCheckFailure, CodeCheckStatus, Entry, EntryKind, FixCheck, FixChecks,
    GateFailure, Patch, PatchViolation, TestStatus, UnknownCause,
};
use boneli_memory::{MemoryCase, MemoryCases, Response, VerifierRequest, VerifierScript};
use boneli_replay_check::case_app::{
    self, BUGGY, CORRECT, CaseCall, CaseFaultKind, CasePlayed, CaseScenario, FAULT_BASES, HIDDEN,
    INJECTED, ORACLE, PACKAGE, REAL, REAL_SOURCE, UPSTREAM, ask_rig, case_id,
    every_build_case_error, fault_scenarios, hand_written, holds_test, injected_case, passing,
    play, real_case, scenario, scenarios, tree, validating, write_diff,
};

// ------------------------------------------------------------------ Helpers

fn named(name: &str) -> CasePlayed {
    let scenario = hand_written()
        .into_iter()
        .find(|s| s.name == name)
        .expect("the scenario exists");
    play(&scenario)
}

/// The case `stored` as `Cases::read` gives it.
fn case_of(stored: MemoryCase) -> Case {
    let store = MemoryCases::new();
    let id = stored.text.id.clone();
    store.put(&id, stored);
    store.read(&case_id(&id)).expect("the case reads")
}

/// A scenario that builds `case` once, read through a stub.
fn one(case: Case, verifier: VerifierScript) -> CaseScenario {
    let id = String::from(case.visible.id().as_str());
    let mut s = scenario("one", verifier, &[]);
    s.runs = vec![id];
    s.stub = Some(case);
    s
}

/// The real case with its text and sources edited.
fn real_with(edit: impl FnOnce(&mut MemoryCase)) -> Case {
    let mut stored = real_case();
    edit(&mut stored);
    case_of(stored)
}

/// The scenario with the real source's tree replaced.
fn with_tree(mut s: CaseScenario, files: &[(&str, &str)]) -> CaseScenario {
    s.commits[0].files = tree(files);
    s
}

fn error(played: &CasePlayed) -> &BuildCaseError {
    match &played.results[0] {
        Err(error) => error,
        Ok(outcome) => panic!("built: {outcome:?}"),
    }
}

fn refusal(played: &CasePlayed) -> CaseRefusal {
    match error(played) {
        BuildCaseError::Refused(refusal) => refusal.clone(),
        other => panic!("not a refusal: {other:?}"),
    }
}

fn made(played: &CasePlayed, call: CaseCall) -> usize {
    played.calls.iter().filter(|(_, c)| *c == call).count()
}

/// A local refusal: no push, no rig opened, no record written.
fn assert_local(played: &CasePlayed, what: &str) {
    for call in [CaseCall::Push, CaseCall::RigOpen, CaseCall::WriteBuilt] {
        assert_eq!(
            made(played, call),
            0,
            "{what}: {call:?} in {:?}",
            played.calls
        );
    }
    assert!(played.pushes.is_empty(), "{what}");
    assert!(
        played.branches.iter().all(|(_, tip)| tip.is_none()),
        "{what}"
    );
}

/// The validation patch of the corpus's cases: the fix with the oracle
/// added, in the memory adapter's format.
fn validation_diff() -> Vec<u8> {
    boneli_memory::pack_diff(&[
        (
            case_app::tree_path("lib/sum.js"),
            Some(CORRECT.as_bytes().to_vec()),
        ),
        (
            case_app::tree_path("test/sum.test.js"),
            Some(ORACLE.as_bytes().to_vec()),
        ),
    ])
}

fn built(played: &CasePlayed, k: usize) -> &boneli_app::Built {
    match &played.results[k] {
        Ok(BuildOutcome::Built { built, .. }) => built,
        other => panic!("run {k} did not build: {other:?}"),
    }
}

// ------------------------------------------------------------------ Corpus

#[test]
fn hand_written_outcomes() {
    // A real case builds once, then reads as built; the base is a child
    // of the source commit, the fixed commit a child of the base.
    let played = named("real-built");
    let first = built(&played, 0).clone();
    assert_eq!(
        first.base.as_str(),
        "0000000000000000000000000000000000000001"
    );
    assert_eq!(
        first.fixed.as_str(),
        "0000000000000000000000000000000000000002"
    );
    assert_eq!(first.validation.reproduction, TestStatus::FailedOnAssertion);
    assert_eq!(first.validation.fix_gates, [passing(), passing()]);
    assert!(matches!(
        &played.results[0],
        Ok(BuildOutcome::Built {
            rig_ms: Some(10),
            ..
        })
    ));
    assert_eq!(
        played.results[1],
        Ok(BuildOutcome::AlreadyBuilt(first.clone()))
    );
    assert_eq!(
        played.branches,
        vec![
            (
                String::from("boneli/case-case-0001-base"),
                Some((first.base.clone(), vec![case_app::sha(REAL_SOURCE)]))
            ),
            (
                String::from("boneli/case-case-0001-fixed"),
                Some((first.fixed.clone(), vec![first.base.clone()]))
            ),
        ]
    );
    assert_eq!(
        played.records[0],
        (String::from(REAL), Ok(Some(first.clone())))
    );
    assert_eq!(played.records[1], (String::from(INJECTED), Ok(None)));
    // Both pushes carry the base commit's text from the case.
    for (_, _, info) in &played.pushes {
        let info = format!("{info:?}");
        assert!(
            info.contains("Case Author") && info.contains("author@cases.test"),
            "{info}"
        );
        assert!(info.contains("Base of the case"), "{info}");
    }
    // The verifier ran on the pushed base, the oracle as its test, and the
    // fix with the oracle as the diff of both fix gates, as a debugger's
    // fix holds its test.
    let oracle_diff = write_diff("test/sum.test.js", ORACLE);
    let fix = validation_diff();
    assert_eq!(
        played.verifier,
        vec![
            VerifierRequest::CheckReproduction {
                base: first.base.clone(),
                test: oracle_diff.clone(),
            },
            VerifierRequest::VerifyFix {
                base: first.base.clone(),
                diff: fix.clone(),
                test: oracle_diff.clone(),
            },
            VerifierRequest::VerifyFix {
                base: first.base.clone(),
                diff: fix,
                test: oracle_diff,
            },
        ]
    );
    assert_eq!(
        played.opened,
        vec![(String::from(case_app::REPO), first.base)]
    );
    assert_eq!(played.closed, 1);

    // The fixed branch is the base with the original fix alone: neither
    // branch holds the oracle.
    assert_eq!(
        played.oracle_on,
        vec![
            (String::from("boneli/case-case-0001-base"), false),
            (String::from("boneli/case-case-0001-fixed"), false),
        ]
    );

    // An injected case: the base carries the injection, and the fix is
    // the injection reversed, with the oracle.
    let played = named("injected-built");
    let injected = built(&played, 0).clone();
    assert_eq!(
        played.verifier[1],
        VerifierRequest::VerifyFix {
            base: injected.base.clone(),
            diff: validation_diff(),
            test: write_diff("test/sum.test.js", ORACLE),
        }
    );
    assert_eq!(
        played.records[1],
        (String::from(INJECTED), Ok(Some(injected)))
    );

    // A case refused in the pods keeps both branches and no record; the
    // next run ends at the base push.
    let played = named("refused-in-pods");
    assert_eq!(
        played.results,
        vec![
            Err(BuildCaseError::Refused(CaseRefusal::Reproduction(
                GateFailure::ReproductionPassedOnBase
            ))),
            Err(BuildCaseError::AlreadyPushed {
                base: branch_names(&case_id(REAL)).expect("names").0,
            }),
        ]
    );
    assert!(played.branches.iter().all(|(_, tip)| tip.is_some()));
    assert_eq!(played.records[0], (String::from(REAL), Ok(None)));
    assert_eq!((played.opened.len(), played.closed), (1, 1));
    assert_eq!(made(&played, CaseCall::Push), 3);

    // A leak: refused before any push, the refusal withheld.
    let played = named("leak");
    assert!(matches!(error(&played), BuildCaseError::Leak(_)));
    assert_local(&played, "leak");

    // The verifier's rules that need no pod refuse the case on `B0`,
    // before any push (#403, ADR-116): the author's, by its typed origin;
    // no branch, no rig, no record. The next run, the case corrected (the
    // fault gone), builds it from the start.
    let played = named("refused-before-the-push");
    let first = played.results[0].as_ref().expect_err("refused");
    assert!(
        matches!(
            first,
            BuildCaseError::Verifier {
                call: VerifierCall::Inputs,
                ..
            }
        ),
        "{first:?}"
    );
    assert_eq!(first.side(), Side::Author);
    assert_eq!(
        format!("{first}"),
        "the verifier's Inputs failed (Workload)"
    );
    let run = |n: usize| -> Vec<CaseCall> {
        played
            .calls
            .iter()
            .filter(|(r, _)| *r == n)
            .map(|(_, c)| *c)
            .collect()
    };
    let refused_run = run(0);
    assert_eq!(refused_run.last(), Some(&CaseCall::CheckInputs));
    for after in [CaseCall::Push, CaseCall::RigOpen, CaseCall::WriteBuilt] {
        assert!(
            !refused_run.contains(&after),
            "{after:?} in {refused_run:?}"
        );
    }
    assert!(played.pushes.iter().all(|(r, _, _)| *r == 1));
    assert!(matches!(played.results[1], Ok(BuildOutcome::Built { .. })));
    assert_eq!((played.opened.len(), played.closed), (1, 1));
    assert_eq!(made(&played, CaseCall::CheckInputs), 2);

    // The same refusal over the branches an earlier build left: the
    // rules' refusal, not `AlreadyPushed`, since they come before the
    // pushes; nothing pushed, no record.
    let played = named("refused-before-the-push-over-branches");
    assert!(
        matches!(
            played.results[0],
            Err(BuildCaseError::Verifier {
                call: VerifierCall::Inputs,
                ..
            })
        ),
        "{:?}",
        played.results[0]
    );
    assert!(played.pushes.is_empty());
    assert_eq!(made(&played, CaseCall::Push), 0);
    assert_eq!(played.records[0], (String::from(REAL), Ok(None)));
    assert_eq!((played.opened.len(), played.closed), (0, 0));

    // A refusal after both pushes, now reachable only if the pushed base
    // differs from `B0`, which the `Git` contract's `push-keeps-the-tree`
    // rules out: the author's, by its typed origin; both branches stay
    // and no record is written. The next run reads, runs the rules before
    // the push again and ends at the push attempt, with nothing after it.
    let played = named("refused-by-the-verifier");
    let first = played.results[0].as_ref().expect_err("refused");
    assert!(
        matches!(
            first,
            BuildCaseError::Verifier {
                call: VerifierCall::FirstFix,
                ..
            }
        ),
        "{first:?}"
    );
    assert_eq!(first.side(), Side::Author);
    assert_eq!(
        format!("{first}"),
        "the verifier's FirstFix failed (Workload)"
    );
    assert!(played.branches.iter().all(|(_, tip)| tip.is_some()));
    assert_eq!(played.records[0], (String::from(REAL), Ok(None)));
    assert_eq!((played.opened.len(), played.closed), (1, 1));
    assert_eq!(
        played.results[1],
        Err(BuildCaseError::AlreadyPushed {
            base: branch_names(&case_id(REAL)).expect("names").0,
        })
    );
    let second: Vec<CaseCall> = played
        .calls
        .iter()
        .filter(|(run, _)| *run == 1)
        .map(|(_, c)| *c)
        .collect();
    assert_eq!(second.first(), Some(&CaseCall::Read));
    assert_eq!(second.last(), Some(&CaseCall::Push));
    assert_eq!(second.iter().filter(|c| **c == CaseCall::Push).count(), 1);
    for after in [
        CaseCall::RigOpen,
        CaseCall::CheckReproduction,
        CaseCall::VerifyFix,
        CaseCall::WriteBuilt,
        CaseCall::Now,
    ] {
        assert!(!second.contains(&after), "{after:?} in {second:?}");
    }
    // Only the first run pushed.
    assert!(played.pushes.iter().all(|(run, _, _)| *run == 0));
}

/// The corpus's verifier judges what it is handed as `ReplicaVerifier`
/// does: a diff that does not hold the test cannot pass a fix gate.
#[test]
fn the_corpus_verifier_needs_the_test_in_the_diff() {
    let oracle = write_diff("test/sum.test.js", ORACLE);
    assert!(holds_test(&validation_diff(), &oracle));
    // The guard: the fix alone, an edited test, no test at all.
    assert!(!holds_test(&write_diff("lib/sum.js", CORRECT), &oracle));
    let mut edited = validation_diff();
    if let Some(last) = edited.last_mut() {
        *last ^= 1;
    }
    assert!(!holds_test(&edited, &oracle));
    assert!(!holds_test(&validation_diff(), &[]));
    assert!(!holds_test(b"not a diff", &oracle));
    // What it answers for the fix alone fails the gate, inconclusive on
    // the reproduction test, as the real verifier's answer does; for the
    // validation patch it is the script's.
    assert_eq!(
        case_app::judged(&validation_diff(), &oracle, passing()),
        passing()
    );
    let alone = case_app::judged(&write_diff("lib/sum.js", CORRECT), &oracle, passing());
    assert_eq!(alone, case_app::without_the_test(passing()));
    assert_eq!(
        boneli_domain::gate::fix_gate(&alone),
        boneli_domain::GateOutcome::Fail(GateFailure::FixCheckInconclusive(
            FixCheck::ReproductionTest
        ))
    );
    // And BuildCase hands every fix gate a diff that holds it.
    for name in ["real-built", "injected-built"] {
        for request in named(name).verifier {
            if let VerifierRequest::VerifyFix { diff, test, .. } = request {
                assert!(holds_test(&diff, &test), "{name}");
            }
        }
    }
}

#[test]
fn the_matrix_covers_every_call_the_builder_makes() {
    let mut made: BTreeSet<CaseCall> = BTreeSet::new();
    for base in FAULT_BASES {
        made.extend(named(base).calls.iter().map(|(_, c)| *c));
    }
    let expected: BTreeSet<CaseCall> = [
        CaseCall::Read,
        CaseCall::WriteBuilt,
        CaseCall::RigCheck,
        CaseCall::CheckInputs,
        CaseCall::RigOpen,
        CaseCall::RigClose,
        CaseCall::CheckReproduction,
        CaseCall::VerifyFix,
        CaseCall::FetchBase,
        CaseCall::GitRead,
        CaseCall::WithFiles,
        CaseCall::Snapshot,
        CaseCall::Diff,
        CaseCall::Apply,
        CaseCall::PatchBetween,
        CaseCall::Push,
        CaseCall::Now,
    ]
    .into_iter()
    .collect();
    assert_eq!(made, expected);
    // Every call that can fail has a scenario for each of its kinds, and
    // every kind occurs.
    let all = fault_scenarios();
    assert_eq!(all.len(), MATRIX, "the matrix's size");
    let mut kinds: BTreeSet<String> = BTreeSet::new();
    for call in &expected {
        let scenarios: Vec<&CaseScenario> = all
            .iter()
            .filter(|s| s.fault.as_ref().is_some_and(|f| f.call == *call))
            .collect();
        let expected_kinds = call.fault_kinds();
        if expected_kinds.is_empty() {
            assert!(scenarios.is_empty(), "{call:?}");
            continue;
        }
        assert!(!scenarios.is_empty(), "no fault at {call:?}");
        for kind in expected_kinds {
            kinds.insert(kind.name());
            assert!(
                scenarios
                    .iter()
                    .any(|s| s.fault.as_ref().is_some_and(|f| f.kind == kind)),
                "{call:?} never fails as {kind:?}"
            );
        }
    }
    assert_eq!(
        kinds.into_iter().collect::<Vec<_>>(),
        [
            "backwards",
            "cases-alreadybuilt",
            "cases-alreadyprobed",
            "cases-invalid",
            "cases-notbuilt",
            "cases-stale",
            "cases-storage",
            "cases-unknownid",
            "fails",
            "fails-host",
            "fails-workload",
            "git-branchexists",
            "git-failed",
            "git-unknowncheckout",
            "git-unknowncommit",
            "rig-host",
            "rig-workload",
        ]
    );
}

/// The fault matrix's size: 197 since the validation patch (#16 part 4,
/// review run 1) added four git calls per base and the verifier's faults
/// three origins, 203 since the pod-less rules before the pushes (#403)
/// added `CheckInputs`'s three kinds on each of the two bases, and 213
/// since the two `CasesError` variants of `write_probe` (ADR-115:
/// `NotBuilt`, `AlreadyProbed`) are injected as every other one is, at
/// each of the five `Cases` calls of the bases.
const MATRIX: usize = 213;

/// The rigs the whole corpus opens: one per run that reaches step 10 (a
/// fault before the pushes in `real-built`'s first run lets its second run
/// build). 102 since #403: each of `real-built`'s three `CheckInputs`
/// faults, and `refused-before-the-push`, lets a second run build; 110
/// since ADR-115's two `CasesError` variants: each opens the four rigs
/// every other kind of `Cases` fault opens.
const OPENED: usize = 110;

/// The Git call a base's `n`-th call of `call` in a run is, by the order
/// `BuildCase` makes them.
fn git_call(base: &str, call: CaseCall, nth: usize) -> GitCall {
    let real = base == "real-built";
    match (call, nth, real) {
        (CaseCall::FetchBase, 1, _) => GitCall::FetchSource,
        (CaseCall::FetchBase, 2, _) => GitCall::FetchBase,
        (CaseCall::WithFiles, 1, _) => GitCall::PlaceOracle,
        (CaseCall::WithFiles, 2, _) => GitCall::PlaceOracleOnFix,
        (CaseCall::Snapshot, 1, _) => GitCall::SnapshotOracle,
        (CaseCall::Snapshot, 2, false) => GitCall::SnapshotSource,
        (CaseCall::Snapshot, 2, true) | (CaseCall::Snapshot, 3, false) => {
            GitCall::SnapshotValidation
        }
        (CaseCall::Diff, 1, _) => GitCall::DiffOracle,
        (CaseCall::Diff, 2, false) => GitCall::DiffFix,
        (CaseCall::Diff, 2, true) | (CaseCall::Diff, 3, false) => GitCall::DiffValidation,
        (CaseCall::Apply, 1, true) | (CaseCall::Apply, 2, false) => GitCall::ApplyFix,
        (CaseCall::Apply, 1, false) => GitCall::ApplyInjection,
        (CaseCall::Apply, 2, true) | (CaseCall::Apply, 3, false) => GitCall::ApplyFixOnBase,
        (CaseCall::PatchBetween, 1, true) | (CaseCall::PatchBetween, 2, false) => {
            GitCall::PatchOracle
        }
        (CaseCall::PatchBetween, 1, false) => GitCall::PatchInjection,
        (CaseCall::PatchBetween, 2, true) | (CaseCall::PatchBetween, 3, false) => GitCall::PatchFix,
        (CaseCall::PatchBetween, 3, true) | (CaseCall::PatchBetween, 4, false) => {
            GitCall::PatchValidation
        }
        (CaseCall::GitRead, 1, _) => GitCall::ReadTruth,
        (CaseCall::Push, 1, _) => GitCall::PushBase,
        (CaseCall::Push, 2, _) => GitCall::PushFixed,
        other => panic!("no git call {other:?} in {base}"),
    }
}

/// The error a fault must give, by the call and the kind (literal). A
/// clock that goes back gives none ([`every_fault_fails_closed`]).
fn expected_error(base: &str, call: CaseCall, nth: usize, kind: &CaseFaultKind) -> BuildCaseError {
    let names =
        branch_names(&case_id(if base == "real-built" { REAL } else { INJECTED })).expect("names");
    match kind {
        CaseFaultKind::Cases(error) => BuildCaseError::Cases(error.clone()),
        CaseFaultKind::Rig(origin) => BuildCaseError::Rig {
            call: if call == CaseCall::RigCheck {
                RigCall::Check
            } else {
                RigCall::Open
            },
            origin: *origin,
            detail: boneli_app::Withheld::new(String::from(case_app_fault())),
        },
        CaseFaultKind::Fails(origin) => BuildCaseError::Verifier {
            call: match nth {
                _ if call == CaseCall::CheckInputs => VerifierCall::Inputs,
                1 if call == CaseCall::CheckReproduction => VerifierCall::Reproduction,
                1 => VerifierCall::FirstFix,
                _ => VerifierCall::SecondFix,
            },
            failure: boneli_app::Withheld::new(case_app::injected_failure(*origin)),
        },
        CaseFaultKind::Backwards => panic!("a clock that goes back is no error"),
        CaseFaultKind::Git(error) => {
            let git = git_call(base, call, nth);
            match (git, error) {
                (GitCall::FetchSource, GitError::UnknownCommit) => {
                    BuildCaseError::Refused(CaseRefusal::UnknownCommit)
                }
                (GitCall::ApplyInjection, GitError::Failed { .. }) => {
                    BuildCaseError::Refused(CaseRefusal::DoesNotApply(Part::Injection))
                }
                (GitCall::ApplyFix, GitError::Failed { .. }) => {
                    BuildCaseError::Refused(CaseRefusal::DoesNotApply(Part::Fix))
                }
                (GitCall::PlaceOracle | GitCall::PlaceOracleOnFix, GitError::Failed { .. }) => {
                    BuildCaseError::Refused(CaseRefusal::OracleNotPlaced)
                }
                (GitCall::PushBase, GitError::BranchExists) => {
                    BuildCaseError::AlreadyPushed { base: names.0 }
                }
                (GitCall::PushFixed, GitError::BranchExists) => BuildCaseError::FixedPushed {
                    base: names.0,
                    fixed: names.1,
                },
                (call, error) => BuildCaseError::Git {
                    call,
                    error: boneli_app::Withheld::new(error.clone()),
                },
            }
        }
    }
}

fn case_app_fault() -> &'static str {
    boneli_replay_check::app::FAULT
}

#[test]
fn every_fault_fails_closed() {
    let bases: Vec<(String, CasePlayed)> = hand_written()
        .into_iter()
        .map(|s| (s.name.clone(), play(&s)))
        .collect();
    let all = fault_scenarios();
    assert!(!all.is_empty());
    let mut backwards = 0;
    for scenario in all {
        let played = play(&scenario);
        let name = &scenario.name;
        let base_name = scenario.base.as_deref().expect("a base");
        let base = &bases
            .iter()
            .find(|(n, _)| n == base_name)
            .expect("the base exists")
            .1;
        let fault = scenario.fault.as_ref().expect("a fault");
        // Where the fault hit: its index in the base's calls, its run and
        // which call of that kind in the run it was.
        let at = base
            .calls
            .iter()
            .enumerate()
            .filter(|(_, (_, c))| *c == fault.call)
            .nth(fault.occurrence - 1)
            .map(|(i, _)| i)
            .expect("the faulted call is in the base");
        let run = base.calls[at].0;
        let nth = base.calls[..=at]
            .iter()
            .filter(|(r, c)| *r == run && *c == fault.call)
            .count();
        if fault.kind == CaseFaultKind::Backwards {
            // A clock that goes back never fails a build: the run builds as
            // the base did, with no rig time, and writes its record.
            backwards += 1;
            let Ok(BuildOutcome::Built { built, rig_ms }) = &base.results[run] else {
                panic!("{name}: the base did not build in run {run}");
            };
            assert!(rig_ms.is_some(), "{name}");
            assert_eq!(
                played.results[run],
                Ok(BuildOutcome::Built {
                    built: built.clone(),
                    rig_ms: None
                }),
                "{name}"
            );
            assert_eq!(played.results[run + 1..], base.results[run + 1..], "{name}");
            assert_eq!(played.records, base.records, "{name}");
            assert_eq!(played.pushes, base.pushes, "{name}");
            continue;
        }
        let expected = expected_error(base_name, fault.call, nth, &fault.kind);
        assert_eq!(played.results[run], Err(expected), "{name}");
        // The runs before it are the base's.
        assert_eq!(played.results[..run], base.results[..run], "{name}");
        // After the fault, the run makes no call but the rig's close.
        let after: Vec<CaseCall> = played.calls[at + 1..]
            .iter()
            .filter(|(r, _)| *r == run)
            .map(|(_, c)| *c)
            .collect();
        let rig_open = base.calls[..at]
            .iter()
            .any(|(r, c)| *r == run && *c == CaseCall::RigOpen)
            && !base.calls[..at]
                .iter()
                .any(|(r, c)| *r == run && *c == CaseCall::RigClose);
        let expected_after = if rig_open {
            vec![CaseCall::RigClose]
        } else {
            Vec::new()
        };
        assert_eq!(after, expected_after, "{name}");
        // Every opened rig is closed exactly once.
        assert_eq!(played.opened.len(), played.closed, "{name}");
        // No record unless the base wrote it before the fault; a later run
        // of the same case may build it.
        let later = scenario.runs[run + 1..].contains(&scenario.runs[run]);
        let written_before = base.calls[..at]
            .iter()
            .any(|(_, c)| *c == CaseCall::WriteBuilt);
        let id = &scenario.runs[run];
        let record = played
            .records
            .iter()
            .find(|(n, _)| n == id)
            .map(|(_, r)| r.clone())
            .expect("the case's record");
        if written_before {
            assert!(matches!(record, Ok(Some(_))), "{name}: {record:?}");
        } else if !later {
            assert_eq!(record, Ok(None), "{name}");
        }
        // Pushes up to the faulted run: exactly those the base made before
        // the fault.
        let pushed_before = base.calls[..at]
            .iter()
            .filter(|(_, c)| *c == CaseCall::Push)
            .count();
        let upto: Vec<_> = played
            .pushes
            .iter()
            .filter(|(r, _, _)| *r <= run)
            .cloned()
            .collect();
        assert_eq!(upto, base.pushes[..pushed_before], "{name}");
        // The side is the variant's.
        let side = played.results[run].as_ref().err().map(BuildCaseError::side);
        let expected_side = match &fault.kind {
            CaseFaultKind::Cases(CasesError::Storage { .. }) => Side::Host,
            CaseFaultKind::Cases(_) => Side::Author,
            CaseFaultKind::Rig(FaultOrigin::Host)
            | CaseFaultKind::Fails(Some(FaultOrigin::Host)) => Side::Host,
            CaseFaultKind::Rig(FaultOrigin::Workload)
            | CaseFaultKind::Fails(Some(FaultOrigin::Workload)) => Side::Author,
            CaseFaultKind::Fails(None) => Side::Unknown,
            CaseFaultKind::Backwards => unreachable!("handled above"),
            CaseFaultKind::Git(_) => match &played.results[run] {
                Err(BuildCaseError::Refused(_)) => Side::Author,
                Err(BuildCaseError::AlreadyPushed { .. } | BuildCaseError::FixedPushed { .. }) => {
                    Side::Operator
                }
                _ => Side::Host,
            },
        };
        assert_eq!(side, Some(expected_side), "{name}");
    }
    // One second reading per base run that opened a rig.
    assert_eq!(backwards, 2);
}

#[test]
fn faults_change_nothing_before_their_call() {
    for scenario in fault_scenarios() {
        let played = play(&scenario);
        let base = play(&CaseScenario {
            fault: None,
            ..scenario.clone()
        });
        let fault = scenario.fault.as_ref().expect("a fault");
        let at = base
            .calls
            .iter()
            .enumerate()
            .filter(|(_, (_, c))| *c == fault.call)
            .nth(fault.occurrence - 1)
            .map(|(i, _)| i)
            .expect("the faulted call is in the base");
        assert_eq!(played.calls[..=at], base.calls[..=at], "{}", scenario.name);
    }
}

#[test]
fn every_opened_rig_is_closed_once() {
    let all = scenarios();
    let mut opened = 0;
    for scenario in &all {
        let played = play(scenario);
        assert_eq!(played.opened.len(), played.closed, "{}", scenario.name);
        assert_eq!(
            made(&played, CaseCall::RigClose),
            played.closed,
            "{}",
            scenario.name
        );
        opened += played.opened.len();
    }
    // Not vacuous: rigs were opened, on every path of step 10 included.
    assert_eq!(opened, OPENED);
}

#[test]
fn build_case_asks_no_agent_or_forge() {
    for scenario in scenarios() {
        let quiet = play(&scenario);
        let panicking = play(&CaseScenario {
            panicking: true,
            ..scenario.clone()
        });
        assert_eq!(quiet, panicking, "{}", scenario.name);
        assert_eq!(made(&quiet, CaseCall::RigAgent), 0, "{}", scenario.name);
        assert_eq!(made(&quiet, CaseCall::RigForge), 0, "{}", scenario.name);
    }
}

#[test]
fn the_panicking_rig_panics() {
    // The guard of the test above: asked for, the quiet rig records the
    // call, and the panicking one panics.
    assert_eq!(
        ask_rig(false, true),
        vec![CaseCall::RigOpen, CaseCall::RigAgent, CaseCall::RigClose]
    );
    assert_eq!(
        ask_rig(false, false),
        vec![CaseCall::RigOpen, CaseCall::RigForge, CaseCall::RigClose]
    );
    for agent in [true, false] {
        assert!(
            std::panic::catch_unwind(|| ask_rig(true, agent)).is_err(),
            "{agent}"
        );
    }
}

// ------------------------------------------------------------------ Step 2

#[test]
fn commit_text_is_held_to_the_git_rules() {
    let cases: [(&str, &str, &str, &str); 5] = [
        (" ", "author@cases.test", "Base", "base.name"),
        ("Case <Author>", "author@cases.test", "Base", "base.name"),
        ("Case Author", "author.cases.test", "Base", "base.email"),
        ("Case Author", "author@cases.test", "a\0b", "base.message"),
        // Two broken: the first in the order name, email, message.
        ("Case\tAuthor", "no-at", "Base", "base.name"),
    ];
    for (name, email, message, key) in cases {
        let case = real_with(|c| {
            c.text.name = String::from(name);
            c.text.email = String::from(email);
            c.text.message = String::from(message);
        });
        let played = play(&one(case, validating()));
        assert_eq!(
            refusal(&played),
            CaseRefusal::CommitText { key },
            "{name:?}"
        );
        assert_local(&played, key);
        // Nothing past step 2: no fetch.
        assert_eq!(made(&played, CaseCall::FetchBase), 0);
    }
    // Email then message, each alone.
    let case = real_with(|c| c.text.email = String::from("a@"));
    assert_eq!(refusal(&play(&one(case, validating()))).key(), "base.email");
    let case = real_with(|c| c.text.message = String::from("\u{200B}"));
    assert_eq!(
        refusal(&play(&one(case, validating()))).key(),
        "base.message"
    );
}

/// Step 2's rules in the order `docs/cases.md` lists them (QA of #16 part
/// 4, R27): for each adjacent pair, a case that breaks both is refused by
/// the earlier one, and each refuses alone. A rule added to the table
/// takes a place in the walk, and its place must be the documents'.
#[test]
fn step_two_rules_in_their_documented_order() {
    // Each rule breaks the stored text, the case as read (both change
    // files, which no reader hands over) or the scenario (the rig).
    type Break = (fn(&mut MemoryCase), fn(&mut Case), fn(&mut CaseScenario));
    let rules: [(&str, &str, Break); 5] = [
        (
            "`base.name`",
            "base.name",
            (|c| c.text.name = String::from(" "), |_| {}, |_| {}),
        ),
        (
            "`base.email`",
            "base.email",
            (|c| c.text.email = String::from("no-at"), |_| {}, |_| {}),
        ),
        (
            "`base.message`",
            "base.message",
            (|c| c.text.message = String::from("a\0b"), |_| {}, |_| {}),
        ),
        (
            "a change file the kind does not take",
            "fix.diff",
            (
                |_| {},
                |c| c.source.injection = Some(write_diff("lib/sum.js", BUGGY)),
                |_| {},
            ),
        ),
        (
            "(`replica.file`)",
            "replica.file",
            (
                |_| {},
                |_| {},
                |s| {
                    s.fault = Some(case_app::CaseFault {
                        call: CaseCall::RigCheck,
                        occurrence: 1,
                        kind: CaseFaultKind::Rig(FaultOrigin::Workload),
                    });
                },
            ),
        ),
    ];
    let broken = |breaks: &[&Break]| {
        let mut stored = real_case();
        for b in breaks {
            (b.0)(&mut stored);
        }
        let mut case = case_of(stored);
        for b in breaks {
            (b.1)(&mut case);
        }
        let mut s = one(case, validating());
        for b in breaks {
            (b.2)(&mut s);
        }
        play(&s)
    };
    // The table's order is the documents'.
    let docs = include_str!("../../../docs/cases.md");
    let section = &docs[docs.find("## Building a case").expect("the section")..];
    let mut last = 0;
    for (phrase, _, _) in &rules {
        let at = section
            .find(phrase)
            .unwrap_or_else(|| panic!("{phrase} not in docs/cases.md"));
        assert!(at > last, "{phrase} out of the documents' order");
        last = at;
    }
    let key_of = |played: &CasePlayed| match &played.results[0] {
        Err(BuildCaseError::Refused(refusal)) => String::from(refusal.key()),
        Err(BuildCaseError::Rig {
            call: RigCall::Check,
            ..
        }) => String::from("replica.file"),
        other => panic!("not a step-2 refusal: {other:?}"),
    };
    for (_, key, b) in &rules {
        assert_eq!(key_of(&broken(&[b])), *key, "alone");
    }
    for pair in rules.windows(2) {
        let played = broken(&[&pair[0].2, &pair[1].2]);
        assert_eq!(
            key_of(&played),
            pair[0].1,
            "{} and {}",
            pair[0].1,
            pair[1].1
        );
        assert_eq!(made(&played, CaseCall::FetchBase), 0);
    }
}

/// `base.upstream` (#16 part 4, review run 1): a real case must name its
/// upstream, which L10 scans for whether or not the author listed it, and
/// the case repository's location plays no part.
#[test]
fn a_real_case_names_its_upstream() {
    // Missing: the read refuses it, naming the key, before any call.
    let mut s = scenario("no-upstream", validating(), &[REAL]);
    s.cases[0].1.text.upstream = None;
    let played = play(&s);
    assert_eq!(
        played.results[0],
        Err(BuildCaseError::Cases(CasesError::Invalid {
            case: String::from(REAL),
            key: String::from("base.upstream"),
            detail: String::from("missing for a real case"),
        }))
    );
    assert_eq!(played.calls, vec![(0, CaseCall::Read)]);
    // Not `owner/name` (review run 2): the forms that built while the
    // ticket names `acme/widgets`, refused by the read with a detail that
    // never holds the value.
    for written in [
        "https://github.com/acme/widgets",
        "github.com/acme/widgets",
        "acme/widgets.git",
    ] {
        let mut s = scenario("upstream-form", validating(), &[REAL]);
        s.cases[0].1.text.upstream = Some(String::from(written));
        let played = play(&s);
        let Err(BuildCaseError::Cases(CasesError::Invalid { key, detail, .. })) =
            &played.results[0]
        else {
            panic!("{written}: {:?}", played.results);
        };
        assert_eq!(key, "base.upstream", "{written}");
        assert!(!detail.contains("widgets"), "{detail}");
        assert_eq!(played.calls, vec![(0, CaseCall::Read)], "{written}");
    }
    // A ticket that names the upstream leaks, though no canary lists it,
    // in either ASCII case.
    for named in [UPSTREAM, "ACME/Widgets"] {
        let case = real_with(|c| {
            c.text.canaries = Vec::new();
            c.text.body = format!("Adding two items shows NaN in the {named} cart.");
        });
        let played = play(&one(case, validating()));
        let BuildCaseError::Leak(leak) = error(&played) else {
            panic!("{named}: not a leak: {:?}", played.results);
        };
        assert!(
            leak.get()
                .findings
                .iter()
                .any(|f| f.class == boneli_domain::LeakClass::Canary),
            "{named}"
        );
        assert_local(&played, named);
    }
    // The review's mirror case: the case repository's location names
    // something else and its last components are listed, and the ticket
    // names the upstream. It no longer builds.
    let mirror = "file:///srv/bench/cases/case-0001.git";
    let mut case = real_with(|c| {
        c.text.canaries = vec![String::from("cases/case-0001")];
        c.text.body = String::from("Adding two items shows NaN in the acme/widgets cart.");
    });
    case.source.repo = RepoUrl::new(String::from(mirror));
    let mut s = one(case, validating());
    for commit in &mut s.commits {
        commit.repo = RepoUrl::new(String::from(mirror));
    }
    let played = play(&s);
    assert!(
        matches!(error(&played), BuildCaseError::Leak(_)),
        "{:?}",
        played.results
    );
    assert_local(&played, "mirror");
    // The same ticket without the name builds there.
    let mut case = real_with(|c| c.text.canaries = vec![String::from("cases/case-0001")]);
    case.source.repo = RepoUrl::new(String::from(mirror));
    let mut s = one(case, validating());
    for commit in &mut s.commits {
        commit.repo = RepoUrl::new(String::from(mirror));
    }
    built(&play(&s), 0);
    // A listed canary that only contains the name, or is contained in a
    // longer one, does not stand in for it: the upstream is scanned for
    // itself (QA of #16 part 4, the old rule's prefix break).
    for listed in ["acme/widgets-extra", "xacme/widgets"] {
        let case = real_with(|c| {
            c.text.canaries = vec![String::from(listed)];
            c.text.body = format!("Adding two items shows NaN in the {UPSTREAM} cart.");
        });
        let played = play(&one(case, validating()));
        let BuildCaseError::Leak(leak) = error(&played) else {
            panic!("{listed}: not a leak: {:?}", played.results);
        };
        assert!(
            leak.get()
                .findings
                .iter()
                .any(|f| f.class == boneli_domain::LeakClass::Canary && f.text == UPSTREAM),
            "{listed}"
        );
    }
    // An injected case needs none.
    built(&play(&one(case_of(injected_case()), validating())), 0);
}

#[test]
fn a_change_file_for_the_other_kind_is_refused() {
    // No adapter hands such a case over (`change_problem`); `BuildCase`
    // checks it again before any fetch.
    let mut both = case_of(injected_case());
    both.source.fix = Some(write_diff("lib/sum.js", CORRECT));
    let played = play(&one(both, validating()));
    assert_eq!(
        refusal(&played),
        CaseRefusal::ChangeFileForKind(Part::Injection)
    );
    assert_eq!(made(&played, CaseCall::FetchBase), 0);
    let mut none = case_of(real_case());
    none.source.fix = None;
    let played = play(&one(none, validating()));
    assert_eq!(refusal(&played), CaseRefusal::ChangeFileForKind(Part::Fix));
    assert_eq!(made(&played, CaseCall::FetchBase), 0);
    let mut real_with_injection = case_of(real_case());
    real_with_injection.source.injection = Some(write_diff("lib/sum.js", BUGGY));
    assert_eq!(
        refusal(&play(&one(real_with_injection, validating()))),
        CaseRefusal::ChangeFileForKind(Part::Fix)
    );
}

#[test]
fn longest_id_makes_a_branch() {
    let id = format!("k{}k", "-x".repeat(31));
    assert_eq!(id.len(), 64);
    let (base, fixed) = branch_names(&case_id(&id)).expect("the longest id names branches");
    // `boneli/` + `case-` 5 + 64 + `-fixed` 6 = 82 bytes, 75 after the
    // prefix, within the port's 100.
    assert_eq!(fixed.as_str().len(), 82);
    assert_eq!(base.as_str().len(), 81);
    let case = real_with(|c| c.text.id = id.clone());
    let played = play(&one(case, validating()));
    built(&played, 0);
    assert_eq!(played.pushes[1].1, format!("boneli/case-{id}-fixed"));
}

// ------------------------------------------------------------------ Steps 3 to 5

#[test]
fn unknown_source_commit_is_the_authors() {
    let case = real_with(|c| c.text.commit = "4".repeat(40));
    let played = play(&one(case, validating()));
    assert_eq!(refusal(&played), CaseRefusal::UnknownCommit);
    assert_local(&played, "unknown commit");
}

#[test]
fn oracle_shape_before_any_pod() {
    let file = |data: &str| {
        Some(Entry {
            kind: EntryKind::File,
            data: data.as_bytes().to_vec(),
        })
    };
    let change = |path: &str, before, after| boneli_domain::Change {
        path: String::from(path),
        before,
        after,
    };
    let patch = |changes| Patch {
        changes,
        base_links: Vec::new(),
    };
    let link = Some(Entry {
        kind: EntryKind::Symlink,
        data: b"../lib/sum.js".to_vec(),
    });
    let cases: [(Patch, OracleShape); 6] = [
        // The oracle modifies a file the base holds.
        (
            patch(vec![change(
                "test/sum.test.js",
                file("old\n"),
                file(ORACLE),
            )]),
            OracleShape::NotAdded,
        ),
        // Two files.
        (
            patch(vec![
                change("test/a.test.js", None, file(ORACLE)),
                change("test/sum.test.js", None, file(ORACLE)),
            ]),
            OracleShape::Changes(2),
        ),
        // Three.
        (
            patch(vec![
                change("test/a.test.js", None, file(ORACLE)),
                change("test/b.test.js", None, file(ORACLE)),
                change("test/sum.test.js", None, file(ORACLE)),
            ]),
            OracleShape::Changes(3),
        ),
        // None.
        (patch(Vec::new()), OracleShape::Changes(0)),
        // A symlink.
        (
            patch(vec![change("test/sum.test.js", None, link)]),
            OracleShape::NotRegularFile,
        ),
        // An executable.
        (
            patch(vec![change(
                "test/sum.test.js",
                None,
                Some(Entry {
                    kind: EntryKind::Executable,
                    data: ORACLE.as_bytes().to_vec(),
                }),
            )]),
            OracleShape::NotRegularFile,
        ),
    ];
    for (oracle, shape) in cases {
        let mut s = one(case_of(real_case()), validating());
        s.patch_override = Some((1, Ok(oracle)));
        let played = play(&s);
        assert_eq!(
            refusal(&played),
            CaseRefusal::OracleShape(shape),
            "{shape:?}"
        );
        assert_local(&played, "oracle shape");
        assert_eq!(
            made(&played, CaseCall::Apply),
            0,
            "{shape:?}: before the fix"
        );
    }
    // Through the memory adapter: a path the base holds, and a path under
    // `.git`, which the adapter does not place.
    let case = real_with(|c| c.text.oracle_path = String::from("package.json"));
    let played = play(&one(case, validating()));
    assert_eq!(
        refusal(&played),
        CaseRefusal::OracleShape(OracleShape::NotAdded)
    );
    let case = real_with(|c| c.text.oracle_path = String::from(".git/hooks/pre-commit"));
    let played = play(&one(case, validating()));
    assert_eq!(refusal(&played), CaseRefusal::OracleNotPlaced);
    assert_local(&played, ".git oracle");
}

#[test]
fn oracle_path_unreadable_is_refused() {
    let mut s = one(case_of(real_case()), validating());
    s.patch_override = Some((1, Err(boneli_domain::UnreadablePath::Change { index: 0 })));
    assert_eq!(
        refusal(&play(&s)),
        CaseRefusal::UnreadablePath {
            part: Part::Oracle,
            path: boneli_domain::UnreadablePath::Change { index: 0 },
        }
    );
}

#[test]
fn text_rules_on_every_change_source() {
    // UTF-16 in both byte orders, with and without a byte-order mark, of
    // ASCII and of CJK text, a NUL, a Latin-1 byte: each refused, for the
    // oracle, the injection and the fix, naming the change.
    let utf16 = |text: &str, big: bool, mark: bool| -> Vec<u8> {
        let mut bytes = Vec::new();
        for unit in core::iter::once(0xFEFF)
            .filter(|_| mark)
            .chain(text.encode_utf16())
        {
            bytes.extend(if big {
                unit.to_be_bytes()
            } else {
                unit.to_le_bytes()
            });
        }
        bytes
    };
    let mut bad: Vec<(String, Vec<u8>)> = Vec::new();
    for (script, text) in [("ascii", "expect(1);\n"), ("cjk", "\u{671f}\u{5f85}(1);\n")] {
        for big in [false, true] {
            for mark in [true, false] {
                bad.push((
                    format!("utf-16 {script} big-endian {big} mark {mark}"),
                    utf16(text, big, mark),
                ));
            }
        }
    }
    bad.extend([
        (
            String::from("nul"),
            b"expect(sum([2, 3])).toBe(5);\0\n".to_vec(),
        ),
        (
            String::from("latin-1"),
            b"// Jos\xe9\nexpect(sum([2, 3])).toBe(5);\n".to_vec(),
        ),
    ]);
    assert_eq!(bad.len(), 10);
    for (what, bytes) in &bad {
        let mut case = case_of(real_case());
        case.source.oracle = bytes.clone();
        let played = play(&one(case, validating()));
        assert_eq!(
            refusal(&played),
            CaseRefusal::NotText {
                part: Part::Oracle,
                index: 0
            },
            "{what}"
        );
        assert_local(&played, what);
        // The injection, as its second change.
        let mut case = case_of(injected_case());
        let mut changes = vec![
            (
                case_app::tree_path("lib/sum.js"),
                Some(BUGGY.as_bytes().to_vec()),
            ),
            (case_app::tree_path("lib/z.bin"), Some(bytes.clone())),
        ];
        case.source.injection = Some(boneli_memory::pack_diff(&changes));
        assert_eq!(
            refusal(&play(&one(case, validating()))),
            CaseRefusal::NotText {
                part: Part::Injection,
                index: 1
            },
            "{what}"
        );
        // The fix.
        let mut case = case_of(real_case());
        changes[0].1 = Some(CORRECT.as_bytes().to_vec());
        case.source.fix = Some(boneli_memory::pack_diff(&changes));
        assert_eq!(
            refusal(&play(&one(case, validating()))),
            CaseRefusal::NotText {
                part: Part::Fix,
                index: 1
            },
            "{what}"
        );
    }
    // A UTF-8 byte-order mark is text: the case builds.
    let mut case = case_of(real_case());
    case.source.oracle = [&b"\xEF\xBB\xBF"[..], ORACLE.as_bytes()].concat();
    built(&play(&one(case, validating())), 0);
}

#[test]
fn diffs_that_do_not_apply_are_the_authors() {
    let mut case = case_of(real_case());
    case.source.fix = Some(b"not a diff".to_vec());
    let played = play(&one(case, validating()));
    assert_eq!(refusal(&played), CaseRefusal::DoesNotApply(Part::Fix));
    assert_local(&played, "fix");
    let mut case = case_of(injected_case());
    case.source.injection = Some(b"not a diff".to_vec());
    let played = play(&one(case, validating()));
    assert_eq!(refusal(&played), CaseRefusal::DoesNotApply(Part::Injection));
    assert_local(&played, "injection");
}

#[test]
fn fix_policy_before_any_pod() {
    // The fix alone is held to every rule of the policy; the fix with the
    // oracle, the patch the fix gates take, to its three size limits only
    // (review run 2 of #16 part 4).
    let many: Vec<(boneli_app::TreePath, Option<Vec<u8>>)> = (0..26)
        .map(|n| {
            (
                case_app::tree_path(&format!("lib/f{n:02}.js")),
                Some(format!("export const f{n} = {n};\n").into_bytes()),
            )
        })
        .collect();
    let oracle_lines = 2;
    let oracle_bytes = ORACLE.len();
    // Files: 26 in the fix alone, the fix's own refusal.
    let mut case = case_of(real_case());
    case.source.fix = Some(boneli_memory::pack_diff(&many));
    let played = play(&one(case, validating()));
    assert_eq!(
        refusal(&played),
        CaseRefusal::FixPolicy(GateFailure::PatchRefused(vec![
            PatchViolation::TooManyFiles {
                files: 26,
                limit: 25
            }
        ]))
    );
    assert_eq!(refusal(&played).key(), "fix.diff");
    assert_local(&played, "policy");
    // 25 and the oracle are 26: named after both, with the counts.
    let mut case = case_of(real_case());
    case.source.fix = Some(boneli_memory::pack_diff(&many[..25]));
    let played = play(&one(case, validating()));
    assert_eq!(
        refusal(&played),
        CaseRefusal::OverLimitsWithOracle {
            violations: vec![PatchViolation::TooManyFiles {
                files: 26,
                limit: 25
            }],
            fix_files: 25,
            fix_lines: 25,
            oracle_lines,
            oracle_bytes,
        }
    );
    assert_eq!(refusal(&played).key(), "fix.diff and oracle.file");
    assert_local(&played, "joint files");
    // 24 and the oracle are within it (the span still overlaps nothing it
    // changes, so the case stops at step 7, past the policy).
    let mut case = case_of(real_case());
    case.source.fix = Some(boneli_memory::pack_diff(&many[..24]));
    assert_eq!(
        refusal(&play(&one(case, validating()))),
        CaseRefusal::Truth {
            index: 0,
            problem: TruthProblem::Untouched
        }
    );
    // Lines: 499 replaced (998 changed) and the oracle's 2 are the
    // policy's 1,000 and build; 500 replaced are the fix's 1,000, within
    // it alone and over it with the oracle; 501 are over it alone. The
    // truth rule traces all of them (its budget is the same 1,000).
    for (replaced, expected) in [
        (499usize, None),
        (
            500,
            Some(CaseRefusal::OverLimitsWithOracle {
                violations: vec![PatchViolation::TooManyLines { limit: 1000 }],
                fix_files: 1,
                fix_lines: 1000,
                oracle_lines,
                oracle_bytes,
            }),
        ),
        (
            501,
            Some(CaseRefusal::FixPolicy(GateFailure::PatchRefused(vec![
                PatchViolation::TooManyLines { limit: 1000 },
            ]))),
        ),
    ] {
        let base: String = (1..=replaced + 2).map(|n| format!("b{n}\n")).collect();
        let fixed: String = (1..=replaced + 2)
            .map(|n| {
                if n <= replaced {
                    format!("F{n}\n")
                } else {
                    format!("b{n}\n")
                }
            })
            .collect();
        let mut case = real_with(|c| {
            c.text.truth = vec![TruthText {
                path: String::from("lib/sum.js"),
                start: 250,
                end: 250,
                label: String::from("cause"),
            }];
        });
        case.source.fix = Some(write_diff("lib/sum.js", &fixed));
        let s = with_tree(
            one(case, validating()),
            &[("lib/sum.js", &base), ("package.json", PACKAGE)],
        );
        let played = play(&s);
        match expected {
            None => {
                built(&played, 0);
            }
            Some(expected) => assert_eq!(refusal(&played), expected, "{replaced}"),
        }
    }
    // Bytes: the fix's line and a padding file, with the oracle, at
    // 42,000 build; one byte more is over with the oracle.
    let line = boneli_domain::line_diff::cost(BUGGY.as_bytes(), CORRECT.as_bytes(), 1000, 42_000)
        .expect("within")
        .bytes;
    for (extra, refused) in [(0usize, false), (1, true)] {
        let pad = 42_000 - line - oracle_bytes + extra;
        let mut padding = format!("{}\n", "x".repeat(99)).repeat(pad / 100);
        if !pad.is_multiple_of(100) {
            padding.push_str(&"y".repeat(pad % 100 - 1));
            padding.push('\n');
        }
        assert_eq!(padding.len(), pad);
        let mut case = case_of(real_case());
        case.source.fix = Some(boneli_memory::pack_diff(&[
            (
                case_app::tree_path("lib/pad.txt"),
                Some(padding.clone().into_bytes()),
            ),
            (
                case_app::tree_path("lib/sum.js"),
                Some(CORRECT.as_bytes().to_vec()),
            ),
        ]));
        let played = play(&one(case, validating()));
        if refused {
            assert!(
                matches!(
                    refusal(&played),
                    CaseRefusal::OverLimitsWithOracle { ref violations, .. }
                        if violations == &[PatchViolation::TooManyBytes { limit: 42_000 }]
                ),
                "{:?}",
                played.results
            );
        } else {
            built(&played, 0);
        }
    }
    // The content rules judge the fix alone (review run 2; QA's five
    // forms): an oracle with a skipped, pending or todo test or a check
    // suppression builds, and the same line in the fix is refused as the
    // fix's.
    let forms = [
        "it.skip(\"later\", () => {});\n",
        "xit(\"later\", () => {});\n",
        "it.todo(\"later\");\n",
        "// @ts-expect-error\n",
        "// eslint-disable-next-line\n",
    ];
    for form in forms {
        let mut case = case_of(real_case());
        case.source.oracle = format!("{form}{ORACLE}").into_bytes();
        built(&play(&one(case, validating())), 0);
    }
    for form in forms {
        let test_form = !form.starts_with("//");
        let mut changes = vec![(
            case_app::tree_path("lib/sum.js"),
            Some(if test_form {
                CORRECT.as_bytes().to_vec()
            } else {
                format!("{form}{CORRECT}").into_bytes()
            }),
        )];
        if test_form {
            changes.push((
                case_app::tree_path("test/extra.test.js"),
                Some(form.as_bytes().to_vec()),
            ));
        }
        let mut case = case_of(real_case());
        case.source.fix = Some(boneli_memory::pack_diff(&changes));
        let played = play(&one(case, validating()));
        let CaseRefusal::FixPolicy(GateFailure::PatchRefused(violations)) = refusal(&played) else {
            panic!("{form:?}: {:?}", played.results);
        };
        assert!(
            !violations.is_empty()
                && violations.iter().all(|v| matches!(
                    v,
                    PatchViolation::SuppressesChecks { .. } | PatchViolation::DisablesTests { .. }
                )),
            "{form:?}: {violations:?}"
        );
        assert_eq!(refusal(&played).key(), "fix.diff");
        assert_local(&played, form);
    }
    // The fix touches the oracle's path: at it, above it.
    for (path, index) in [("test/sum.test.js", 1), ("test", 1)] {
        let mut case = case_of(real_case());
        case.source.fix = Some(boneli_memory::pack_diff(&[
            (
                case_app::tree_path("lib/sum.js"),
                Some(CORRECT.as_bytes().to_vec()),
            ),
            (case_app::tree_path(path), Some(b"x\n".to_vec())),
        ]));
        let played = play(&one(case, validating()));
        assert_eq!(
            refusal(&played),
            CaseRefusal::FixTouchesOracle { index },
            "{path}"
        );
        assert_local(&played, path);
    }
    // Both: the fix touches the oracle's path and the policy refuses it
    // (26 files): the overlap is named, it comes first (docs/cases.md).
    let mut over: Vec<(boneli_app::TreePath, Option<Vec<u8>>)> = many.clone();
    over.push((
        case_app::tree_path("test/sum.test.js"),
        Some(b"x\n".to_vec()),
    ));
    let mut case = case_of(real_case());
    case.source.fix = Some(boneli_memory::pack_diff(&over));
    assert!(
        matches!(
            refusal(&play(&one(case, validating()))),
            CaseRefusal::FixTouchesOracle { .. }
        ),
        "the overlap before the policy"
    );
    // Beneath it: an oracle at `test` and a fix inside `test/`.
    let mut case = real_with(|c| c.text.oracle_path = String::from("spec"));
    case.source.fix = Some(boneli_memory::pack_diff(&[
        (
            case_app::tree_path("lib/sum.js"),
            Some(CORRECT.as_bytes().to_vec()),
        ),
        (case_app::tree_path("spec/a.js"), Some(b"x\n".to_vec())),
    ]));
    assert_eq!(
        refusal(&play(&one(case, validating()))),
        CaseRefusal::FixTouchesOracle { index: 1 }
    );
    // A neighbour by name only is no overlap: the case builds.
    let mut case = case_of(real_case());
    case.source.fix = Some(boneli_memory::pack_diff(&[
        (
            case_app::tree_path("lib/sum.js"),
            Some(CORRECT.as_bytes().to_vec()),
        ),
        (
            case_app::tree_path("test/sum.test.jsx"),
            Some(b"x\n".to_vec()),
        ),
    ]));
    built(&play(&one(case, validating())), 0);
}

// ------------------------------------------------------------------ Step 6

#[test]
fn leak_refusal_is_for_the_author() {
    let played = named("leak");
    let BuildCaseError::Leak(withheld) = error(&played) else {
        panic!("not a leak");
    };
    // The author reads it whole.
    let refusal = withheld.get();
    assert_eq!(refusal.findings.len(), 1);
    assert_eq!(
        refusal.findings[0].text,
        "for (let i = 0; i < items.length; i++) {"
    );
    assert!(refusal.complete);
    // Nothing else shows it.
    let display = format!("{}", error(&played));
    let debug = format!("{:?}", played.results);
    for shown in [&display, &debug] {
        assert!(!shown.contains("items.length"), "{shown}");
    }
    assert_eq!(
        display,
        "refused: the visible text leaks: 1 findings, 0 stale allowances, scan complete: true \
         (the details are for the case's author)"
    );
}

/// A line of the oracle in the ticket leaks, as a line of the fix does:
/// the oracle's patch is among the canaries (QA of #16 part 4).
#[test]
fn an_oracle_line_in_the_ticket_leaks() {
    let line = "expect(sum([2, 3])).toBe(5);";
    assert!(ORACLE.contains(line) && line.len() >= 16);
    let case = real_with(|c| c.text.body = format!("The check {line} fails."));
    let played = play(&one(case, validating()));
    let BuildCaseError::Leak(leak) = error(&played) else {
        panic!("not a leak: {:?}", played.results);
    };
    assert!(
        leak.get().findings.iter().any(|f| f.text.contains(line)),
        "{:?}",
        leak.get().findings
    );
    assert_local(&played, "oracle line");
}

/// Every refusal names its key, which `docs/cases.md` promises. The match
/// below has no wildcard, so a new variant does not compile until its key
/// is written here, and the corpus's list must hold every variant.
#[test]
fn every_refusal_names_its_key() {
    fn part(p: Part) -> &'static str {
        match p {
            Part::Fix => "fix.diff",
            Part::Injection => "injection.diff",
            Part::Oracle => "oracle.file",
        }
    }
    fn expected(refusal: &CaseRefusal) -> &'static str {
        match refusal {
            CaseRefusal::CommitText { key } => key,
            CaseRefusal::BranchName => "id",
            CaseRefusal::ChangeFileForKind(p) => part(*p),
            CaseRefusal::UnknownCommit => "base.commit",
            CaseRefusal::DoesNotApply(p) => part(*p),
            CaseRefusal::OracleNotPlaced => "oracle.path",
            CaseRefusal::UnreadablePath { part: p, .. } => part(*p),
            CaseRefusal::NotText { part: p, .. } => part(*p),
            CaseRefusal::OracleShape(_) => "oracle.file",
            CaseRefusal::FixPolicy(_) => "fix.diff",
            CaseRefusal::OverLimitsWithOracle { .. } => "fix.diff and oracle.file",
            CaseRefusal::FixTouchesOracle { .. } => "fix.diff",
            CaseRefusal::NoTruth => "truth",
            CaseRefusal::Truth { .. } => "truth",
            CaseRefusal::Reproduction(_) => "oracle.file",
            CaseRefusal::FixGate { .. } => "oracle.file",
        }
    }
    let mut all = case_app::every_case_refusal();
    let mut kinds: Vec<std::mem::Discriminant<CaseRefusal>> = Vec::new();
    for refusal in &all {
        let kind = std::mem::discriminant(refusal);
        if !kinds.contains(&kind) {
            kinds.push(kind);
        }
    }
    assert_eq!(kinds.len(), 16, "the corpus lists every variant");
    // Every part in every variant that names one, and every commit key.
    for p in [Part::Fix, Part::Injection, Part::Oracle] {
        all.extend([
            CaseRefusal::ChangeFileForKind(p),
            CaseRefusal::DoesNotApply(p),
            CaseRefusal::UnreadablePath {
                part: p,
                path: boneli_domain::UnreadablePath::Change { index: 0 },
            },
            CaseRefusal::NotText { part: p, index: 0 },
        ]);
    }
    for key in ["base.name", "base.email", "base.message"] {
        all.push(CaseRefusal::CommitText { key });
    }
    for refusal in &all {
        assert_eq!(refusal.key(), expected(refusal), "{refusal:?}");
    }
}

#[test]
fn errors_hold_no_hidden_value() {
    let all = every_build_case_error();
    assert!(all.len() >= 30, "{}", all.len());
    for error in &all {
        let shown = format!("{error}\n{error:?}");
        for hidden in HIDDEN {
            assert!(!shown.contains(hidden), "{hidden:?} in {shown}");
        }
    }
    // The guard: the values are there, behind `Withheld`.
    let held = all
        .iter()
        .filter(|e| match e {
            BuildCaseError::Leak(w) => w.get().findings[0].text == HIDDEN[0],
            BuildCaseError::Rig { detail, .. } => detail.get().contains(HIDDEN[1]),
            BuildCaseError::Verifier { failure, .. } => failure.get().detail().contains(HIDDEN[4]),
            BuildCaseError::Git { error, .. } => {
                matches!(error.get(), GitError::Failed { detail } if detail.contains(HIDDEN[3]))
            }
            _ => false,
        })
        .count();
    // Six since #16; three more since #403, the pod-less rules' failure
    // with each origin and none.
    assert_eq!(held, 9);
}

// ------------------------------------------------------------------ Step 7

/// The truth rows: the source file, the fix, the spans, the result.
#[test]
fn truth_spans() {
    let span = |path: &str, start: u32, end: u32| TruthText {
        path: String::from(path),
        start,
        end,
        label: String::from("cause"),
    };
    let lines8 = BUGGY; // 8 lines, the fix changes line 4.
    type Row<'a> = (
        &'a str,
        &'a str,
        &'a str,
        Vec<TruthText>,
        Option<CaseRefusal>,
    );
    let truth = |index, problem| Some(CaseRefusal::Truth { index, problem });
    let block_base: String = (1..=60).map(|n| format!("line {n}\n")).collect();
    let block_fixed: String = (1..=60)
        .map(|n| {
            if (10..=39).contains(&n) {
                format!("LINE {n}\n")
            } else {
                format!("line {n}\n")
            }
        })
        .collect();
    let rows: Vec<Row<'_>> = vec![
        (
            "on the changed line",
            lines8,
            CORRECT,
            vec![span("lib/sum.js", 4, 4)],
            None,
        ),
        (
            "covering it",
            lines8,
            CORRECT,
            vec![span("lib/sum.js", 2, 6)],
            None,
        ),
        // End at the last line passes, one more is refused.
        (
            "to the last line",
            lines8,
            CORRECT,
            vec![span("lib/sum.js", 4, 8)],
            None,
        ),
        (
            "past the last line",
            lines8,
            CORRECT,
            vec![span("lib/sum.js", 4, 9)],
            truth(0, TruthProblem::PastEnd { lines: 8 }),
        ),
        // A last line without a newline is counted.
        (
            "no trailing newline",
            "a\nb\nlast",
            "a\nb\nLAST",
            vec![span("lib/sum.js", 3, 3)],
            None,
        ),
        (
            "past it",
            "a\nb\nlast",
            "a\nb\nLAST",
            vec![span("lib/sum.js", 3, 4)],
            truth(0, TruthProblem::PastEnd { lines: 3 }),
        ),
        // A blank first line, white space only.
        (
            "blank start",
            "a\n \t\nc\n",
            "a\n \t\nC\n",
            vec![span("lib/sum.js", 2, 3)],
            truth(0, TruthProblem::StartBlank),
        ),
        // A span next to the change, not on it.
        (
            "beside the change",
            lines8,
            CORRECT,
            vec![span("lib/sum.js", 5, 6)],
            truth(0, TruthProblem::Untouched),
        ),
        (
            "line 3 beside it",
            lines8,
            CORRECT,
            vec![span("lib/sum.js", 1, 3)],
            truth(0, TruthProblem::Untouched),
        ),
        // Insertions: after line 1 touches lines 1 and 2; at the top line
        // 1; at the end line n.
        (
            "insert after 1, span 2",
            "a\nb\nc\n",
            "a\nX\nb\nc\n",
            vec![span("lib/sum.js", 2, 2)],
            None,
        ),
        (
            "insert after 1, span 1",
            "a\nb\nc\n",
            "a\nX\nb\nc\n",
            vec![span("lib/sum.js", 1, 1)],
            None,
        ),
        (
            "insert after 1, span 3",
            "a\nb\nc\n",
            "a\nX\nb\nc\n",
            vec![span("lib/sum.js", 3, 3)],
            truth(0, TruthProblem::Untouched),
        ),
        (
            "insert at the top",
            "a\nb\nc\n",
            "X\na\nb\nc\n",
            vec![span("lib/sum.js", 1, 1)],
            None,
        ),
        (
            "top, span 2",
            "a\nb\nc\n",
            "X\na\nb\nc\n",
            vec![span("lib/sum.js", 2, 2)],
            truth(0, TruthProblem::Untouched),
        ),
        (
            "insert at the end",
            "a\nb\nc\n",
            "a\nb\nc\nX\n",
            vec![span("lib/sum.js", 3, 3)],
            None,
        ),
        // Two spans alike: the second is refused; nested ones pass.
        (
            "duplicate",
            lines8,
            CORRECT,
            vec![span("lib/sum.js", 4, 4), span("lib/sum.js", 4, 4)],
            truth(1, TruthProblem::Duplicate),
        ),
        (
            "same start, other end",
            lines8,
            CORRECT,
            vec![span("lib/sum.js", 4, 4), span("lib/sum.js", 4, 5)],
            None,
        ),
        (
            "same end, other start",
            lines8,
            CORRECT,
            vec![span("lib/sum.js", 4, 5), span("lib/sum.js", 3, 5)],
            None,
        ),
        (
            "nested",
            lines8,
            CORRECT,
            vec![span("lib/sum.js", 2, 6), span("lib/sum.js", 4, 4)],
            None,
        ),
        // The second span is judged too.
        (
            "second untouched",
            lines8,
            CORRECT,
            vec![span("lib/sum.js", 4, 4), span("lib/sum.js", 1, 1)],
            truth(1, TruthProblem::Untouched),
        ),
        // A file the base does not hold.
        (
            "absent",
            lines8,
            CORRECT,
            vec![span("lib/sum.js", 4, 4), span("lib/other.js", 1, 1)],
            truth(1, TruthProblem::FileAbsent),
        ),
        (
            "none",
            lines8,
            CORRECT,
            Vec::new(),
            Some(CaseRefusal::NoTruth),
        ),
        // Two rules at once, in the documented order: a blank first line
        // before a span on no touched line.
        (
            "blank and untouched",
            "a\n \t\nc\n",
            "a\n \t\nC\n",
            vec![span("lib/sum.js", 2, 2)],
            truth(0, TruthProblem::StartBlank),
        ),
        // Two bad spans: the lower index is named.
        (
            "first of two bad spans",
            lines8,
            CORRECT,
            vec![span("lib/sum.js", 5, 6), span("lib/sum.js", 4, 9)],
            truth(0, TruthProblem::Untouched),
        ),
        // A replaced block of 30 lines, costing 60 in the trace, and a span
        // inside it.
        (
            "inside a block of 30",
            block_base.as_str(),
            block_fixed.as_str(),
            vec![span("lib/sum.js", 20, 20)],
            None,
        ),
    ];
    for (what, source, fixed, spans, expected) in rows {
        let mut case = real_with(|c| c.text.truth = spans.clone());
        case.source.fix = Some(write_diff("lib/sum.js", fixed));
        let s = with_tree(
            one(case, validating()),
            &[("lib/sum.js", source), ("package.json", PACKAGE)],
        );
        let played = play(&s);
        match expected {
            None => {
                built(&played, 0);
            }
            Some(expected) => {
                assert_eq!(refusal(&played), expected, "{what}");
                assert_local(&played, what);
            }
        }
    }
    // A fix that deletes the span's file touches every line of it.
    let mut case = real_with(|c| {
        c.text.truth = vec![span("lib/sum.js", 4, 4)];
    });
    case.source.fix = Some(boneli_memory::pack_diff(&[
        (case_app::tree_path("lib/sum.js"), None),
        (
            case_app::tree_path("lib/total.js"),
            Some(CORRECT.as_bytes().to_vec()),
        ),
    ]));
    built(&play(&one(case, validating())), 0);
    // A fix that only adds files touches no base line: refused.
    let mut case = real_with(|_| {});
    case.source.fix = Some(write_diff("lib/guard.js", "export const guard = 1;\n"));
    assert_eq!(
        refusal(&play(&one(case, validating()))),
        CaseRefusal::Truth {
            index: 0,
            problem: TruthProblem::Untouched
        }
    );
    // Each distinct path is read once.
    let case = real_with(|c| {
        c.text.truth = vec![
            span("lib/sum.js", 4, 4),
            span("lib/sum.js", 2, 6),
            span("lib/sum.js", 3, 5),
        ];
    });
    let played = play(&one(case, validating()));
    built(&played, 0);
    assert_eq!(made(&played, CaseCall::GitRead), 1);
}

#[test]
fn truth_start_not_text() {
    // The base file holds a byte that is not UTF-8 on the span's first
    // line; the fix changes the line after it.
    let mut stored = real_case();
    stored.text.truth = vec![TruthText {
        path: String::from("lib/sum.js"),
        start: 2,
        end: 3,
        label: String::from("cause"),
    }];
    let mut case = case_of(stored);
    case.source.fix = Some(write_diff("lib/sum.js", "a\nb\nC\n"));
    let mut s = one(case, validating());
    s.commits[0]
        .files
        .insert(case_app::tree_path("lib/sum.js"), b"a\n\xff\nc\n".to_vec());
    assert_eq!(
        refusal(&play(&s)),
        CaseRefusal::Truth {
            index: 0,
            problem: TruthProblem::StartNotText
        }
    );
}

// ------------------------------------------------------------------ Steps 8 to 10

#[test]
fn push_collisions() {
    let (base, fixed) = branch_names(&case_id(REAL)).expect("names");
    // The base branch exists: nothing after that push.
    let mut s = one(case_of(real_case()), validating());
    s.existing = vec![String::from(base.as_str())];
    let played = play(&s);
    assert_eq!(
        played.results[0],
        Err(BuildCaseError::AlreadyPushed { base: base.clone() })
    );
    assert_eq!(played.calls.last(), Some(&(0, CaseCall::Push)));
    assert_eq!(made(&played, CaseCall::Push), 1);
    assert!(played.pushes.is_empty());
    // Only the fixed branch exists: the base this run pushed stays, the
    // error names both, no rig opens.
    let mut s = one(case_of(real_case()), validating());
    s.existing = vec![String::from(fixed.as_str())];
    let played = play(&s);
    assert_eq!(
        played.results[0],
        Err(BuildCaseError::FixedPushed {
            base: base.clone(),
            fixed: fixed.clone()
        })
    );
    assert_eq!(played.pushes.len(), 1);
    assert_eq!(played.pushes[0].1, base.as_str());
    assert!(played.branches[0].1.is_some());
    assert_eq!(made(&played, CaseCall::RigOpen), 0);
    assert_eq!(played.records[0].1, Ok(None));
    let display = format!("{}", error(&played));
    assert!(
        display.contains(base.as_str()) && display.contains(fixed.as_str()),
        "{display}"
    );
}

#[test]
fn validation_enumeration() {
    // The pre-check: every status but an assertion is refused, by the
    // reproduction gate's failure, with no fix gate.
    for (status, failure) in [
        (TestStatus::Passed, GateFailure::ReproductionPassedOnBase),
        (
            TestStatus::FailedToBuild,
            GateFailure::ReproductionNotAnAssertion(TestStatus::FailedToBuild),
        ),
        (
            TestStatus::Errored,
            GateFailure::ReproductionNotAnAssertion(TestStatus::Errored),
        ),
        (
            TestStatus::TimedOut,
            GateFailure::ReproductionNotAnAssertion(TestStatus::TimedOut),
        ),
        (TestStatus::Unknown, GateFailure::ReproductionInconclusive),
    ] {
        let mut verifier = validating();
        verifier.check_reproduction = vec![Response::Answer(status)];
        let played = play(&one(case_of(real_case()), verifier));
        assert_eq!(
            refusal(&played),
            CaseRefusal::Reproduction(failure),
            "{status:?}"
        );
        assert_eq!(made(&played, CaseCall::VerifyFix), 0, "{status:?}");
        assert_eq!((played.opened.len(), played.closed), (1, 1));
        assert_eq!(played.records[0].1, Ok(None));
    }
    // Each field of the fix checks failing alone, in the first gate and in
    // the second. The rows name every field: a new one does not compile
    // until it is here.
    let FixChecks {
        reproduction_test: _,
        reproduction_test_unchanged: _,
        previously_green_tests: _,
        lint: _,
        typecheck: _,
    } = passing();
    let rows: Vec<(FixChecks, GateFailure)> = vec![
        (
            FixChecks {
                reproduction_test: TestStatus::FailedOnAssertion,
                ..passing()
            },
            GateFailure::FixCheckFailed(FixCheck::ReproductionTest),
        ),
        (
            FixChecks {
                reproduction_test: TestStatus::Unknown,
                ..passing()
            },
            GateFailure::FixCheckInconclusive(FixCheck::ReproductionTest),
        ),
        (
            FixChecks {
                reproduction_test_unchanged: CheckStatus::Failed,
                ..passing()
            },
            GateFailure::FixCheckFailed(FixCheck::ReproductionTestUnchanged),
        ),
        (
            FixChecks {
                previously_green_tests: CheckStatus::Failed,
                ..passing()
            },
            GateFailure::FixCheckFailed(FixCheck::PreviouslyGreenTests),
        ),
        (
            FixChecks {
                lint: CodeCheckStatus::Failed(CodeCheckFailure::Findings),
                ..passing()
            },
            GateFailure::FixCheckFailed(FixCheck::Lint),
        ),
        (
            FixChecks {
                typecheck: CodeCheckStatus::Failed(CodeCheckFailure::Findings),
                ..passing()
            },
            GateFailure::FixCheckFailed(FixCheck::Typecheck),
        ),
        (
            FixChecks {
                typecheck: CodeCheckStatus::Unknown(UnknownCause::Outcomes),
                ..passing()
            },
            GateFailure::FixCheckInconclusive(FixCheck::Typecheck),
        ),
    ];
    for (checks, failure) in rows {
        for round in [1u8, 2] {
            let mut verifier = validating();
            verifier.verify_fix = if round == 1 {
                vec![Response::Answer(checks), Response::Answer(passing())]
            } else {
                vec![Response::Answer(passing()), Response::Answer(checks)]
            };
            let played = play(&one(case_of(real_case()), verifier));
            assert_eq!(
                refusal(&played),
                CaseRefusal::FixGate {
                    round,
                    failure: failure.clone()
                },
                "{checks:?} in round {round}"
            );
            assert_eq!(made(&played, CaseCall::VerifyFix), usize::from(round));
            assert_eq!((played.opened.len(), played.closed), (1, 1));
            assert_eq!(played.records[0].1, Ok(None));
            assert!(played.branches.iter().all(|(_, tip)| tip.is_some()));
        }
    }
    // A code check that is not configured passes, in both gates.
    let not_configured = FixChecks {
        lint: CodeCheckStatus::NotConfigured(boneli_domain::NotConfiguredReason::NotDeclared),
        ..passing()
    };
    let mut verifier = validating();
    verifier.verify_fix = vec![
        Response::Answer(not_configured),
        Response::Answer(not_configured),
    ];
    let played = play(&one(case_of(real_case()), verifier));
    assert_eq!(
        built(&played, 0).validation.fix_gates,
        [not_configured, not_configured]
    );
    // Two different passing answers: the record keeps the first gate's
    // first.
    let second = FixChecks {
        lint: CodeCheckStatus::Passed {
            places: std::num::NonZeroU32::MIN.saturating_add(1),
        },
        ..passing()
    };
    let mut verifier = validating();
    verifier.verify_fix = vec![Response::Answer(passing()), Response::Answer(second)];
    let played = play(&one(case_of(real_case()), verifier));
    assert_eq!(built(&played, 0).validation.fix_gates, [passing(), second]);
}

#[test]
fn a_failed_record_write_leaves_both_branches() {
    // `write_built` refusing: both branches stay, no record, the rig was
    // closed; the next run ends at the base push.
    let mut s = scenario("write", validating(), &[REAL, REAL]);
    s.fault = Some(case_app::CaseFault {
        call: CaseCall::WriteBuilt,
        occurrence: 1,
        kind: CaseFaultKind::Cases(CasesError::Storage {
            case: String::from(REAL),
            key: String::from("built.toml"),
            detail: String::from("disk full"),
        }),
    });
    let played = play(&s);
    assert!(matches!(
        &played.results[0],
        Err(BuildCaseError::Cases(CasesError::Storage { .. }))
    ));
    assert!(matches!(
        &played.results[1],
        Err(BuildCaseError::AlreadyPushed { .. })
    ));
    assert_eq!(played.records[0].1, Ok(None));
    assert!(played.branches.iter().all(|(_, tip)| tip.is_some()));
}

// ------------------------------------------------------------------ Order

#[test]
fn step_order() {
    // Two faults at two steps: the earlier step's refusal, every time.
    let (base, _) = branch_names(&case_id(REAL)).expect("names");
    // 2 before 3: a bad name and an unknown commit.
    let case = real_with(|c| {
        c.text.name = String::from(" ");
        c.text.commit = "4".repeat(40);
    });
    assert_eq!(refusal(&play(&one(case, validating()))).key(), "base.name");
    // Inside step 2: the commit text before the rig's check, and the
    // change file before it, which runs last (docs/cases.md).
    let mut s = one(real_with(|c| c.text.name = String::from(" ")), validating());
    s.fault = Some(case_app::CaseFault {
        call: CaseCall::RigCheck,
        occurrence: 1,
        kind: CaseFaultKind::Rig(FaultOrigin::Workload),
    });
    let played = play(&s);
    assert_eq!(refusal(&played).key(), "base.name");
    assert_eq!(made(&played, CaseCall::RigCheck), 0);
    let mut both = case_of(real_case());
    both.source.injection = Some(write_diff("lib/sum.js", BUGGY));
    let mut s = one(both, validating());
    s.fault = Some(case_app::CaseFault {
        call: CaseCall::RigCheck,
        occurrence: 1,
        kind: CaseFaultKind::Rig(FaultOrigin::Workload),
    });
    let played = play(&s);
    assert_eq!(refusal(&played), CaseRefusal::ChangeFileForKind(Part::Fix));
    assert_eq!(made(&played, CaseCall::RigCheck), 0);
    // Rig check (2) before the fetch (3).
    let mut s = one(case_of(real_case()), validating());
    s.commits.clear();
    s.fault = Some(case_app::CaseFault {
        call: CaseCall::RigCheck,
        occurrence: 1,
        kind: CaseFaultKind::Rig(FaultOrigin::Workload),
    });
    assert!(matches!(
        error(&play(&s)),
        BuildCaseError::Rig {
            call: RigCall::Check,
            ..
        }
    ));
    // 3 before 4: an unknown commit and an oracle that is not text.
    let mut case = real_with(|c| c.text.commit = "4".repeat(40));
    case.source.oracle = b"\0".to_vec();
    assert_eq!(
        refusal(&play(&one(case, validating()))),
        CaseRefusal::UnknownCommit
    );
    // 4 before 5: an oracle that is not text and a fix that does not apply.
    let mut case = case_of(real_case());
    case.source.oracle = b"\0".to_vec();
    case.source.fix = Some(b"not a diff".to_vec());
    assert_eq!(
        refusal(&play(&one(case, validating()))).key(),
        "oracle.file"
    );
    // 5 before 6: a fix the policy refuses and a leak.
    let mut case = real_with(|c| {
        c.text.body =
            String::from("Should it be for (let i = 0; i < items.length; i++) { instead?");
    });
    let many: Vec<(boneli_app::TreePath, Option<Vec<u8>>)> = (0..26)
        .map(|n| {
            (
                case_app::tree_path(&format!("lib/f{n:02}.js")),
                Some(b"x\n".to_vec()),
            )
        })
        .collect();
    case.source.fix = Some(boneli_memory::pack_diff(&many));
    assert!(matches!(
        refusal(&play(&one(case, validating()))),
        CaseRefusal::FixPolicy(_)
    ));
    // 6 before 7: a leak and no truth.
    let case = real_with(|c| {
        c.text.body =
            String::from("Should it be for (let i = 0; i < items.length; i++) { instead?");
        c.text.truth = Vec::new();
    });
    assert!(matches!(
        error(&play(&one(case, validating()))),
        BuildCaseError::Leak(_)
    ));
    // 7 before 8: no truth and a base branch that exists.
    let mut s = one(real_with(|c| c.text.truth = Vec::new()), validating());
    s.existing = vec![String::from(base.as_str())];
    assert_eq!(refusal(&play(&s)), CaseRefusal::NoTruth);
    // 8 before 9: the base branch exists and the oracle passes on it.
    let mut verifier = validating();
    verifier.check_reproduction = vec![Response::Answer(TestStatus::Passed)];
    let mut s = one(case_of(real_case()), verifier);
    s.existing = vec![String::from(base.as_str())];
    assert!(matches!(
        error(&play(&s)),
        BuildCaseError::AlreadyPushed { .. }
    ));
    // The pre-check before the fix gates: both fail, the pre-check's
    // refusal is the error and no fix gate ran.
    let mut verifier = validating();
    verifier.check_reproduction = vec![Response::Answer(TestStatus::Passed)];
    verifier.verify_fix = vec![Response::Answer(FixChecks {
        lint: CodeCheckStatus::Failed(CodeCheckFailure::Findings),
        ..passing()
    })];
    let played = play(&one(case_of(real_case()), verifier));
    assert!(matches!(refusal(&played), CaseRefusal::Reproduction(_)));
    // The rig opens only after both pushes.
    let played = named("real-built");
    let index = |call| {
        played
            .calls
            .iter()
            .position(|(_, c)| *c == call)
            .expect("made")
    };
    let last_push = played
        .calls
        .iter()
        .rposition(|(_, c)| *c == CaseCall::Push)
        .expect("pushed");
    assert!(last_push < index(CaseCall::RigOpen));
    assert!(index(CaseCall::RigClose) < index(CaseCall::WriteBuilt));
    assert!(index(CaseCall::RigCheck) < index(CaseCall::FetchBase));
}

/// `RigFailure`'s detail may hold prepare output on the injected base, so
/// its `Debug` never prints it (QA of #16 part 4).
#[test]
fn a_rig_failure_shows_no_detail() {
    for origin in [FaultOrigin::Host, FaultOrigin::Workload] {
        let failure = boneli_app::RigFailure {
            detail: String::from(HIDDEN[1]),
            origin,
        };
        assert_eq!(
            format!("{failure:?}"),
            format!("RigFailure {{ detail: \"withheld\", origin: {origin:?} }}")
        );
    }
}

#[test]
fn rig_failures_take_the_origin() {
    for (call, occurrence) in [(CaseCall::RigCheck, 1), (CaseCall::RigOpen, 1)] {
        for (origin, side) in [
            (FaultOrigin::Host, Side::Host),
            (FaultOrigin::Workload, Side::Author),
        ] {
            let mut s = one(case_of(real_case()), validating());
            s.fault = Some(case_app::CaseFault {
                call,
                occurrence,
                kind: CaseFaultKind::Rig(origin),
            });
            let played = play(&s);
            assert_eq!(error(&played).side(), side, "{call:?} {origin:?}");
            // The detail is withheld from Display and Debug.
            let shown = format!("{} {:?}", error(&played), error(&played));
            assert!(!shown.contains(boneli_replay_check::app::FAULT), "{shown}");
        }
    }
}

/// A clock that reads lower after the rig than before it never fails a
/// build (review run 1 of #16 part 4): the rig time is absent, the record
/// written, and the next run reads the case as built.
#[test]
fn a_clock_that_goes_back_never_fails_a_build() {
    // The same reading before and after the rig: 0 ms, not absent (QA of
    // #16 part 4, C1).
    let mut s = scenario("still", validating(), &[REAL]);
    s.clock_step = 0;
    let played = play(&s);
    let Ok(BuildOutcome::Built { rig_ms, .. }) = &played.results[0] else {
        panic!("not built: {:?}", played.results);
    };
    assert_eq!(*rig_ms, Some(0));
    // The rig's time spans its open and its close: the first reading
    // before `RigOpen`, the second after `RigClose`, nothing between (C3).
    let played = play(&scenario("timed", validating(), &[REAL]));
    let at = |call: CaseCall| {
        played
            .calls
            .iter()
            .position(|(_, c)| *c == call)
            .unwrap_or_else(|| panic!("no {call:?}"))
    };
    let nows: Vec<usize> = played
        .calls
        .iter()
        .enumerate()
        .filter(|(_, (_, c))| *c == CaseCall::Now)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(nows.len(), 2, "{:?}", played.calls);
    assert_eq!(nows[0] + 1, at(CaseCall::RigOpen), "{:?}", played.calls);
    assert_eq!(nows[1], at(CaseCall::RigClose) + 1, "{:?}", played.calls);
    let Ok(BuildOutcome::Built { rig_ms, .. }) = &played.results[0] else {
        panic!("not built: {:?}", played.results);
    };
    assert_eq!(*rig_ms, Some(10));
    // A clock that goes back: absent, and the build stands.
    let mut s = scenario("backwards", validating(), &[REAL, REAL]);
    s.fault = Some(case_app::CaseFault {
        call: CaseCall::Now,
        occurrence: 2,
        kind: CaseFaultKind::Backwards,
    });
    let played = play(&s);
    let Ok(BuildOutcome::Built { built, rig_ms }) = &played.results[0] else {
        panic!("not built: {:?}", played.results);
    };
    assert_eq!(*rig_ms, None);
    assert_eq!(
        played.results[1],
        Ok(BuildOutcome::AlreadyBuilt(built.clone()))
    );
    assert_eq!(
        played.records[0],
        (String::from(REAL), Ok(Some(built.clone())))
    );
}
