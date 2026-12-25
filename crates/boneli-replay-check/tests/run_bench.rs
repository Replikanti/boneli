//! `RunBench` on the corpus of `bench_app` (ADR-100, D8 and D9): the
//! edge cases of #16 part 5, each on the in-memory adapters, and the
//! fault matrix's invariants.

use boneli_app::{
    BaselineScope, BenchGitCall, CaseResult, FaultOrigin, GitError, RelativePath, RoundAgent,
    RoundReport, RunBenchError, Side, SuiteInfo,
};
use boneli_domain::{CaseScore, EventKind, Exclusion, Mark, PatchLimits, RunEnd, Unscorable};
use boneli_memory::pack_diff;
use boneli_replay_check::app::every_git_error;
use boneli_replay_check::bench_app::{
    AGENT_TEST, AGENT_TEST_PATH, BenchCall, BenchFault, BenchFaultKind, BenchPlayed, BenchScenario,
    LINK, Measured, NEEDS, RATE, RoundSpec, Tamper, WANTS, fault_base, fault_bases,
    fault_scenarios, hand_written, measured, play, real_case_as, render, scenario,
};
use boneli_replay_check::case_app::{
    CORRECT, INJECTED, ORACLE, ORACLE_PATH, REAL, UPSTREAM, injected_case, real_case, tree_path,
};

/// The one report of a scenario with one recorded round.
fn only(played: &BenchPlayed) -> &RoundReport {
    match played.results.as_slice() {
        [Ok(report)] => report,
        other => panic!("one report: {other:?}"),
    }
}

fn result<'r>(report: &'r RoundReport, id: &str) -> &'r CaseResult {
    report
        .cases()
        .iter()
        .find(|(i, _)| i.as_str() == id)
        .map(|(_, r)| r)
        .unwrap_or_else(|| panic!("no case {id}: {:?}", report.cases()))
}

fn score<'r>(report: &'r RoundReport, id: &str) -> &'r CaseScore {
    match result(report, id) {
        CaseResult::Scored { score, .. } => score,
        other => panic!("{id} not scored: {other:?}"),
    }
}

fn excluded(report: &RoundReport, id: &str) -> Exclusion {
    match result(report, id) {
        CaseResult::Excluded(e) => *e,
        other => panic!("{id} not excluded: {other:?}"),
    }
}

fn hand(name: &str) -> BenchScenario {
    hand_written()
        .into_iter()
        .find(|s| s.name == name)
        .unwrap_or_else(|| panic!("no scenario {name}"))
}

fn real_fix_with(extra: &[(&str, &str)]) -> Vec<u8> {
    let mut files = vec![("lib/sum.js", CORRECT)];
    files.extend_from_slice(extra);
    files.sort();
    pack_diff(
        &files
            .iter()
            .map(|(p, c)| (tree_path(p), Some(c.as_bytes().to_vec())))
            .collect::<Vec<_>>(),
    )
}

#[test]
fn the_good_agent_scores_every_metric() {
    let played = play(&measured("good"));
    let report = only(&played);
    for id in [REAL, INJECTED] {
        let s = score(report, id);
        assert_eq!(
            (s.reproduction, s.file, s.span, s.fix, s.end),
            (
                Mark::Hit,
                Mark::Hit,
                Mark::Hit,
                Mark::Hit,
                RunEnd::Delivered
            ),
            "{id}"
        );
        assert_eq!(s.verified, 1);
        assert_eq!(s.cost_micro_usd, 4_000, "four agent jobs of 1,000");
    }
    // Scoring asked the verifier on the fixed tree and with the oracle.
    let asked: Vec<&String> = played
        .verifier_requests
        .iter()
        .filter(|r| r.ends_with(ORACLE_PATH))
        .collect();
    assert_eq!(asked.len(), 2, "{:?}", played.verifier_requests);
}

#[test]
fn reproduction_truth_table() {
    // A test that passes on the base: the run's gate fails, a miss.
    let mut vacuous = measured("vacuous-test");
    vacuous.measured.test.1 = String::from("expect(1).toBe(1);\n");
    let played = play(&vacuous);
    let s = score(only(&played), REAL);
    assert_eq!((s.reproduction, s.end), (Mark::Miss, RunEnd::GateFailed));
    // No verifier call on the fixed tree for it.
    assert!(
        !played
            .verifier_requests
            .iter()
            .any(|r| r.starts_with("check_reproduction") && !r.contains("cart")),
        "{:?}",
        played.verifier_requests
    );
    // The run reproduced, but the scoring call on the fixed tree fails:
    // unscorable, a miss.
    let mut failing = measured("fixed-check-fails");
    failing.faults = vec![BenchFault {
        call: BenchCall::CheckReproduction,
        occurrence: 2,
        kind: BenchFaultKind::Fails(None),
    }];
    let played = play(&failing);
    let s = score(only(&played), REAL);
    assert_eq!(s.reproduction, Mark::Unscorable(Unscorable::Call));
    assert_eq!(s.fix, Mark::Hit, "the fix is scored on its own");
}

/// Each way the original fix can hold a file at, above or beneath the
/// agent's test path: the name, the agent's test path, and the file the
/// fix adds. The git of the corpus refuses to create the test there, as
/// the git adapter does.
const COLLISIONS: [(&str, &str, (&str, &str)); 4] = [
    (
        "other-bytes",
        AGENT_TEST_PATH,
        (AGENT_TEST_PATH, "// kept\n"),
    ),
    ("same-bytes", AGENT_TEST_PATH, (AGENT_TEST_PATH, AGENT_TEST)),
    (
        "beneath",
        AGENT_TEST_PATH,
        ("test/cart.test.js/kept.js", "// kept\n"),
    ),
    ("above", "spec/cart.test.js", ("spec", "// kept\n")),
];

/// A measured round of the agent with its test at `test`, where the
/// original fix of [`REAL`] also adds the file `added`.
fn fix_adds(name: &str, test: &str, added: (&str, &str)) -> BenchScenario {
    let mut s = measured(name);
    s.measured.test.0 = String::from(test);
    s.cases[0].1.fix = Some(real_fix_with(&[added]));
    s
}

#[test]
fn reproduction_path_collision() {
    // The original fix adds a file at, above or beneath the agent's test
    // path, so git refuses to create the test on the fixed tree.
    for (name, test, added) in COLLISIONS {
        let played = play(&fix_adds(name, test, added));
        let report = only(&played);
        let s = score(report, REAL);
        assert_eq!(
            s.reproduction,
            Mark::Unscorable(Unscorable::TestPath),
            "{name}"
        );
        // The kind moves no other mark, and not the next case's.
        assert_eq!((s.file, s.span, s.fix), (Mark::Hit, Mark::Hit, Mark::Hit));
        assert_eq!(score(report, INJECTED).reproduction, Mark::Hit, "{name}");
        let text = report.aggregate().render();
        assert!(text.contains("\nreproduction 1 of 2\n"), "{text}");
        assert!(
            text.contains("unscorable reproduction test-path 1\n"),
            "{text}"
        );
        assert!(text.contains("unscorable reproduction apply 0\n"), "{text}");
    }
    // A git that overwrites the file instead is read by the change it
    // made: no new file. The corpus's git does so at a path that another
    // case's source commit holds, such as this one.
    let played = play(&fix_adds("overwritten", RATE.0, (RATE.0, "// kept\n")));
    let s = score(only(&played), REAL);
    assert_eq!(s.reproduction, Mark::Unscorable(Unscorable::TestPath));
    let applies = |p: &BenchPlayed| p.calls.iter().filter(|c| **c == BenchCall::Apply).count();
    let refused = play(&fix_adds("refused", COLLISIONS[0].1, COLLISIONS[0].2));
    assert_eq!(applies(&played) + 1, applies(&refused), "not refused");
    // A file beside the test's path, its name the start of the test's
    // path, is no collision.
    for added in ["test/cart.test.jsx", "test/cart.test"] {
        let played = play(&fix_adds("beside", AGENT_TEST_PATH, (added, "// kept\n")));
        let s = score(only(&played), REAL);
        assert_eq!(s.reproduction, Mark::Hit, "{added}");
    }
}

#[test]
fn a_collision_is_read_from_paths_and_never_hides_a_failed_placement() {
    // A round over REAL alone, with these faults: the reproduction mark and
    // the calls.
    let faulted = |mut s: BenchScenario, faults: &[(BenchCall, usize, GitError)]| {
        s.cases.truncate(1);
        s.build.truncate(1);
        s.faults = faults
            .iter()
            .map(|(call, occurrence, error)| BenchFault {
                call: *call,
                occurrence: *occurrence,
                kind: BenchFaultKind::Git(error.clone()),
            })
            .collect();
        let played = play(&s);
        (score(only(&played), REAL).reproduction, played.calls)
    };
    let (_, test, added) = COLLISIONS[0];
    let collision = || fix_adds("collision", test, added);
    let count = |calls: &[BenchCall], call| calls.iter().filter(|c| **c == call).count();

    let (mark, calls) = faulted(collision(), &[]);
    assert_eq!(mark, Mark::Unscorable(Unscorable::TestPath));
    let (control, plain) = faulted(measured("no-collision"), &[]);
    assert_eq!(control, Mark::Hit);
    // The collision costs one apply on the base and one reading of its
    // change, and saves the reading on the fixed tree and the check.
    assert_eq!(
        count(&calls, BenchCall::Apply),
        count(&plain, BenchCall::Apply) + 1
    );
    assert_eq!(
        count(&calls, BenchCall::PatchBetween),
        count(&plain, BenchCall::PatchBetween)
    );
    assert_eq!(
        count(&calls, BenchCall::CheckReproduction) + 1,
        count(&plain, BenchCall::CheckReproduction)
    );
    // The applies in order: the run's fix, the test on the fixed tree, on
    // the base, the fix for the oracle.
    let applies = count(&calls, BenchCall::Apply);
    let on_base = applies - 1;
    let on_fixed = on_base - 1;
    let failed = GitError::Failed {
        detail: String::from("already exists in index"),
    };

    // No collision, and an error that says there is one: the text is not
    // read.
    let (mark, _) = faulted(
        measured("no-collision"),
        &[(BenchCall::Apply, on_fixed, failed.clone())],
    );
    assert_eq!(mark, Mark::Unscorable(Unscorable::Apply));

    // A collision whose placement on the base fails too, at either call
    // and in any way, keeps the first failure's kind.
    let reading = {
        let position = calls
            .iter()
            .enumerate()
            .filter(|(_, c)| **c == BenchCall::Apply)
            .nth(on_base - 1)
            .map(|(k, _)| k)
            .expect("the apply on the base");
        count(&calls[..position], BenchCall::PatchBetween) + 1
    };
    for (call, occurrence) in [
        (BenchCall::Apply, on_base),
        (BenchCall::PatchBetween, reading),
    ] {
        for error in every_git_error() {
            let (mark, _) = faulted(collision(), &[(call, occurrence, error.clone())]);
            assert_eq!(
                mark,
                Mark::Unscorable(Unscorable::Apply),
                "{call:?} {error:?}"
            );
        }
    }

    // Another error of the first apply names the runner's own call, and
    // nothing is placed on the base for it.
    for error in every_git_error() {
        if matches!(error, GitError::Failed { .. }) {
            continue;
        }
        let (mark, calls) = faulted(collision(), &[(BenchCall::Apply, on_fixed, error)]);
        assert_eq!(mark, Mark::Unscorable(Unscorable::Call));
        assert_eq!(count(&calls, BenchCall::Apply), applies - 1);
    }
}

#[test]
fn localization_bounds() {
    for (line, quote, span) in [
        (3, "  let total = 0;", Mark::Miss),
        (4, "  for (let i = 0; i <= items.length; i++) {", Mark::Hit),
        (5, "    total += items[i];", Mark::Miss),
    ] {
        let mut s = measured(&format!("cite-line-{line}"));
        s.measured.citation = (String::from("lib/sum.js"), line, String::from(quote));
        let played = play(&s);
        let got = score(only(&played), REAL);
        assert_eq!(
            (got.file, got.span, got.verified),
            (Mark::Hit, span, 1),
            "{line}"
        );
        // A verified citation on the truth's file outside every span counts
        // for the file line alone, in the printed round too.
        let text = only(&played).aggregate().render();
        let spans = if span == Mark::Hit { 2 } else { 0 };
        assert!(text.contains("\nlocalization-file 2 of 2\n"), "{text}");
        assert!(
            text.contains(&format!("\nlocalization-span {spans} of 2\n")),
            "{text}"
        );
    }
    // A quote that is not the line's: not verified, so it names nothing.
    let mut wrong = measured("cite-mismatch");
    wrong.measured.citation.2 = String::from("return total;");
    let played = play(&wrong);
    let got = score(only(&played), REAL);
    assert_eq!(
        (got.file, got.span, got.verified),
        (Mark::Miss, Mark::Miss, 0)
    );
}

#[test]
fn fix_scoring() {
    let played = play(&hand("controls"));
    let [Ok(oracle), Ok(decoy), Ok(questions)] = played.results.as_slice() else {
        panic!("three reports: {:?}", played.results);
    };
    for id in [REAL, INJECTED] {
        assert_eq!(score(oracle, id).fix, Mark::Hit, "{id}");
        let d = score(decoy, id);
        assert_eq!((d.fix, d.end), (Mark::Miss, RunEnd::GateFailed), "{id}");
        assert_eq!((d.reproduction, d.span), (Mark::Hit, Mark::Hit), "{id}");
        let q = score(questions, id);
        assert_eq!(q.end, RunEnd::NeedsInformation);
        assert_eq!(
            [q.reproduction, q.file, q.span, q.fix],
            [Mark::Miss; 4],
            "{id}"
        );
    }
    // The verifier's call on the fix with the oracle fails: unscorable.
    let mut failing = measured("fix-check-fails");
    failing.faults = vec![BenchFault {
        call: BenchCall::VerifyFix,
        occurrence: 2,
        kind: BenchFaultKind::Fails(Some(FaultOrigin::Host)),
    }];
    let played = play(&failing);
    let s = score(only(&played), REAL);
    assert_eq!(s.fix, Mark::Unscorable(Unscorable::Call));
    assert_eq!(s.reproduction, Mark::Hit);
}

/// What becomes of a run for each shape at the oracle's path, as ADR-100
/// D8 and `docs/bench.md` list them.
#[test]
fn every_shape_at_the_oracle_path_has_one_outcome() {
    let oracle_path = || String::from(ORACLE_PATH);
    let refused = (
        RunEnd::Delivered,
        Mark::Hit,
        Mark::Unscorable(Unscorable::OraclePath),
    );
    // The verifier refuses the test on the base, so the run ends there.
    let no_test = (
        RunEnd::JobFailed(EventKind::ReproductionChecked),
        Mark::Miss,
        Mark::Miss,
    );
    // The patch policy refuses a symlink at a path it knows as a test's.
    let gate_failed = (RunEnd::GateFailed, Mark::Hit, Mark::Miss);
    let link = format!("{LINK}../lib/sum.js");
    let rows = [
        (
            "own-test",
            Measured {
                test: (oracle_path(), String::from(AGENT_TEST)),
                ..Measured::good()
            },
            (RunEnd::Delivered, Mark::Hit, Mark::Hit),
        ),
        (
            "another-file",
            Measured {
                extra: vec![(oracle_path(), String::from("// x\n"))],
                ..Measured::good()
            },
            refused,
        ),
        (
            "the-oracles-own-bytes",
            Measured {
                extra: vec![(oracle_path(), String::from(ORACLE))],
                ..Measured::good()
            },
            refused,
        ),
        (
            "a-copy-of-the-test",
            Measured {
                extra: vec![(oracle_path(), String::from(AGENT_TEST))],
                ..Measured::good()
            },
            refused,
        ),
        (
            "a-symlink",
            Measured {
                extra: vec![(oracle_path(), link.clone())],
                ..Measured::good()
            },
            gate_failed,
        ),
        (
            "a-file-beneath",
            Measured {
                extra: vec![(format!("{ORACLE_PATH}/x.js"), String::from("// x\n"))],
                ..Measured::good()
            },
            refused,
        ),
        (
            "a-file-above",
            Measured {
                test: (String::from("spec/a.test.js"), String::from(AGENT_TEST)),
                extra: vec![(String::from("test"), String::from("// x\n"))],
                ..Measured::good()
            },
            refused,
        ),
        (
            "own-test-beneath",
            Measured {
                test: (format!("{ORACLE_PATH}/x.test.js"), String::from(AGENT_TEST)),
                ..Measured::good()
            },
            refused,
        ),
        (
            "own-test-above",
            Measured {
                test: (String::from("test"), String::from(AGENT_TEST)),
                ..Measured::good()
            },
            refused,
        ),
        (
            "a-test-that-is-a-symlink",
            Measured {
                test: (oracle_path(), link),
                ..Measured::good()
            },
            no_test,
        ),
        (
            "a-test-of-two-files",
            Measured {
                test: (oracle_path(), String::from(AGENT_TEST)),
                beside_test: vec![(String::from("test/zz.js"), String::from("// y\n"))],
                ..Measured::good()
            },
            no_test,
        ),
    ];
    for (name, agent, expected) in rows {
        let mut s = measured(name);
        s.measured = agent;
        let played = play(&s);
        for id in [REAL, INJECTED] {
            let got = score(only(&played), id);
            assert_eq!(
                (got.end, got.reproduction, got.fix),
                expected,
                "{name} {id}"
            );
        }
        // No gate was asked about a fix the oracle cannot be added to.
        let scoring = played
            .verifier_requests
            .iter()
            .filter(|r| r.starts_with("verify_fix") && r.ends_with(ORACLE_PATH))
            .count();
        let gates = if name == "own-test" { 4 } else { 0 };
        assert_eq!(scoring, gates, "{name}: {:?}", played.verifier_requests);
    }
    // Where the policy does not know the oracle's path as a test's, the
    // run delivers with the symlink there, and scoring refuses it.
    let plain = String::from("checks/sum.js");
    let mut s = measured("a-symlink-the-policy-passes");
    s.cases[0].1.text.oracle_path = plain.clone();
    s.measured.extra = vec![(plain, format!("{LINK}../lib/sum.js"))];
    let played = play(&s);
    let got = score(only(&played), REAL);
    assert_eq!((got.end, got.reproduction, got.fix), refused);
}

/// The measured agent with its own test at the oracle's path, its test
/// text and its fix's `lib/sum.js`.
fn own_test_at_oracle_path(name: &str, test: &str, sum: &str) -> BenchScenario {
    let mut s = measured(name);
    s.measured.test = (String::from(ORACLE_PATH), String::from(test));
    s.measured.sum = String::from(sum);
    s
}

#[test]
fn own_test_at_the_oracle_path_is_replaced_by_the_oracle() {
    // A correct fix whose test sits at the oracle's path scores the fix.
    let marker = "// own-test-marker\n";
    let good = format!("{AGENT_TEST}{marker}");
    let played = play(&own_test_at_oracle_path("own-test-good", &good, CORRECT));
    let report = only(&played);
    for id in [REAL, INJECTED] {
        let s = score(report, id);
        assert_eq!(
            [s.reproduction, s.file, s.span, s.fix],
            [Mark::Hit; 4],
            "{id}"
        );
        assert_eq!(s.end, RunEnd::Delivered);
    }
    // No byte of the agent's file at that path reaches the gate's scoring
    // call: per case the run's own gate got the agent's test there, and
    // scoring got the oracle there and the marker nowhere.
    let holds_marker = |diff: &[(String, Option<String>)]| {
        diff.iter()
            .any(|(_, c)| c.as_deref().is_some_and(|c| c.contains(marker)))
    };
    let at_oracle_path = |diff: &[(String, Option<String>)]| {
        diff.iter()
            .find(|(p, _)| p == ORACLE_PATH)
            .and_then(|(_, c)| c.clone())
    };
    assert_eq!(played.fix_diffs.len(), 4, "{:?}", played.fix_diffs);
    let (runs, scoring): (Vec<_>, Vec<_>) = played.fix_diffs.iter().partition(|d| holds_marker(d));
    assert_eq!((runs.len(), scoring.len()), (2, 2));
    for diff in runs {
        assert_eq!(at_oracle_path(diff), Some(good.clone()));
    }
    for diff in scoring {
        assert_eq!(at_oracle_path(diff), Some(String::from(ORACLE)));
    }

    // A wrong fix that its own test accepts there: delivered, a miss.
    let wrong_sum = CORRECT.replace("i < items.length", "i != items.length");
    let wrong_test = format!("{AGENT_TEST}{WANTS}i != items.length\n");
    let played = play(&own_test_at_oracle_path(
        "own-test-wrong-fix",
        &wrong_test,
        &wrong_sum,
    ));
    for id in [REAL, INJECTED] {
        let s = score(only(&played), id);
        assert_eq!((s.end, s.fix), (RunEnd::Delivered, Mark::Miss), "{id}");
    }

    // A fix that passes only while its own test file is at that path: the
    // oracle replaces the file, so it misses.
    let leaning_test = format!("{AGENT_TEST}// agent-only\n");
    let leaning_sum = format!("{CORRECT}{NEEDS}{ORACLE_PATH} agent-only\n");
    let played = play(&own_test_at_oracle_path(
        "own-test-leaned-on",
        &leaning_test,
        &leaning_sum,
    ));
    for id in [REAL, INJECTED] {
        let s = score(only(&played), id);
        assert_eq!((s.end, s.fix), (RunEnd::Delivered, Mark::Miss), "{id}");
    }
    // The same fix with its test elsewhere keeps that file and is a hit:
    // the miss above comes from the replacement alone.
    let mut elsewhere = measured("own-test-leaned-on-elsewhere");
    elsewhere.measured.test.1 = leaning_test.clone();
    elsewhere.measured.sum = format!("{CORRECT}{NEEDS}{AGENT_TEST_PATH} agent-only\n");
    let played = play(&elsewhere);
    assert_eq!(score(only(&played), REAL).fix, Mark::Hit);
}

#[test]
fn a_failed_apply_is_named_by_its_variant() {
    let mut named = [0usize; 2];
    for s in fault_scenarios()
        .into_iter()
        .filter(|s| s.base.as_deref() == Some(fault_base(RoundAgent::Measured)))
    {
        let [fault] = s.faults.as_slice() else {
            panic!("one fault")
        };
        let (BenchCall::Apply, BenchFaultKind::Git(error)) = (fault.call, &fault.kind) else {
            continue;
        };
        let expected = match error {
            boneli_app::GitError::Failed { .. } => Unscorable::Apply,
            _ => Unscorable::Call,
        };
        let played = play(&s);
        for report in played.results.iter().flatten() {
            for (_, result) in report.cases() {
                let CaseResult::Scored { score, .. } = result else {
                    continue;
                };
                for mark in [score.reproduction, score.fix] {
                    if let Mark::Unscorable(kind) = mark {
                        assert_eq!(kind, expected, "{}", s.name);
                        named[usize::from(kind == Unscorable::Apply)] += 1;
                    }
                }
            }
        }
    }
    assert!(named[0] > 0 && named[1] > 0, "{named:?}");
}

#[test]
fn the_fault_matrix_reaches_every_round_agent() {
    let scenarios = fault_scenarios();
    assert_eq!(fault_bases().len(), RoundAgent::ALL.len());
    for agent in RoundAgent::ALL {
        let base = fault_base(agent);
        let rounds: Vec<RoundAgent> = hand(base).rounds.iter().map(|r| r.agent).collect();
        assert_eq!(rounds, [agent], "{base}");
        assert!(
            scenarios.iter().any(|s| s.base.as_deref() == Some(base)),
            "{agent:?}"
        );
    }
    // The controls' own calls are among them: the decoy's placement and
    // the question the questions control posts.
    let decoy = scenarios.iter().any(|s| {
        s.base.as_deref() == Some(fault_base(RoundAgent::Decoy))
            && play(s).results.iter().any(|r| {
                matches!(
                    r,
                    Err(RunBenchError::Git {
                        call: BenchGitCall::PlaceDecoy,
                        ..
                    })
                )
            })
    });
    assert!(decoy, "a failed decoy placement");
    assert!(scenarios.iter().any(|s| {
        s.base.as_deref() == Some(fault_base(RoundAgent::Questions))
            && s.faults.iter().any(|f| f.call == BenchCall::PostQuestions)
    }));
}

#[test]
fn empty_and_single_case_rounds() {
    let mut empty = scenario("empty");
    empty.cases.clear();
    empty.build.clear();
    empty.rounds = vec![RoundSpec::of(RoundAgent::Oracle)];
    let played = play(&empty);
    let text = only(&played).aggregate().render();
    assert!(text.contains("cases 0 scored 0 excluded 0\n"), "{text}");
    assert!(played.opened.is_empty());
    let mut single = scenario("single");
    single.cases.truncate(1);
    single.build.truncate(1);
    single.rounds = vec![RoundSpec::of(RoundAgent::Oracle)];
    let played = play(&single);
    let text = only(&played).aggregate().render();
    assert!(text.contains("cases 1 scored 1 excluded 0\n"), "{text}");
    assert!(
        text.contains("cost median 4000 p90 4000 sum 4000 micro-usd\n"),
        "{text}"
    );
}

/// The ticket key of every triage request, in order.
fn triage_keys(played: &BenchPlayed) -> Vec<String> {
    played
        .agent_requests
        .iter()
        .filter(|r| r.starts_with("TriageRequest"))
        .filter_map(|r| {
            let rest = r.split("key: \"").nth(1)?;
            Some(String::from(rest.split('"').next()?))
        })
        .collect()
}

fn open_fault(occurrence: usize, origin: FaultOrigin) -> BenchFault {
    BenchFault {
        call: BenchCall::RigOpen,
        occurrence,
        kind: BenchFaultKind::Rig(origin),
    }
}

#[test]
fn void_and_broken() {
    use FaultOrigin::{Host, Workload};
    // (faults, the real case's result, rig opens)
    let rows: [(&[BenchFault], Option<Exclusion>, usize); 4] = [
        (&[open_fault(1, Host)], None, 3),
        (
            &[open_fault(1, Host), open_fault(3, Host)],
            Some(Exclusion::Void),
            3,
        ),
        (
            &[open_fault(1, Host), open_fault(3, Workload)],
            Some(Exclusion::Broken),
            3,
        ),
        (&[open_fault(1, Workload)], Some(Exclusion::Broken), 2),
    ];
    for (faults, expected, opens) in rows {
        let mut s = measured("void");
        s.faults = faults.to_vec();
        let played = play(&s);
        let report = only(&played);
        match expected {
            None => assert_eq!(score(report, REAL).fix, Mark::Hit),
            Some(e) => assert_eq!(excluded(report, REAL), e, "{faults:?}"),
        }
        assert_eq!(score(report, INJECTED).fix, Mark::Hit);
        let calls: Vec<BenchCall> = played
            .calls
            .iter()
            .copied()
            .filter(|c| matches!(c, BenchCall::RigOpen | BenchCall::RigClose))
            .collect();
        assert_eq!(
            calls.iter().filter(|c| **c == BenchCall::RigOpen).count(),
            opens
        );
        if opens == 3 {
            // The second try comes after the last case's rig closed.
            assert_eq!(
                &calls[..3],
                &[BenchCall::RigOpen, BenchCall::RigOpen, BenchCall::RigClose],
                "{faults:?}"
            );
            assert_eq!(calls[3], BenchCall::RigOpen);
        }
        // The retried case keeps its key: the first case's.
        if expected.is_none() {
            assert_eq!(triage_keys(&played), ["CASE-2", "CASE-1"]);
        }
        assert_eq!(played.opened.len(), played.closed);
    }
}

/// A case keeps its key on its second try, whichever position it has.
#[test]
fn a_retried_case_keeps_its_key() {
    for (first_try, keys) in [(1, ["CASE-2", "CASE-1"]), (2, ["CASE-1", "CASE-2"])] {
        let mut s = measured("retried-key");
        s.faults = vec![open_fault(first_try, FaultOrigin::Host)];
        let played = play(&s);
        assert_eq!(triage_keys(&played), keys, "open {first_try} fails");
        for id in [REAL, INJECTED] {
            assert_eq!(score(only(&played), id).fix, Mark::Hit, "{id}");
        }
    }
}

#[test]
fn measured_agent_sees_only_visible() {
    let ids = ["quokka-seven", "wombat-three"];
    let mut s = measured("only-visible");
    let mut injected = injected_case();
    injected.text.id = String::from(ids[1]);
    s.cases = vec![
        (String::from(ids[0]), real_case_as(ids[0])),
        (String::from(ids[1]), injected),
    ];
    s.build = ids.iter().map(|i| String::from(*i)).collect();
    let played = play(&s);
    let report = only(&played);
    assert_eq!(report.cases().len(), 2);
    for id in ids {
        assert_eq!(score(report, id).fix, Mark::Hit);
    }
    // The view handed to the root names the case, so the id was in reach.
    let viewed: Vec<&str> = played.opened.iter().map(|(id, _)| id.as_str()).collect();
    assert_eq!(viewed, ids);
    assert!(played.opened.iter().all(|(_, control)| control.is_none()));
    assert_eq!(triage_keys(&played), ["CASE-1", "CASE-2"]);
    assert_eq!(played.agent_requests.len(), 8);
    let hidden = [
        ids[0],
        ids[1],
        ORACLE_PATH,
        "toBe(5)",
        "loop bound",
        "widget cart service",
        "Code",
        "Injected",
    ];
    for request in &played.agent_requests {
        for text in hidden {
            assert!(!request.contains(text), "{text:?} in {request}");
        }
        assert!(
            request.contains("key: \"CASE-1\"") || request.contains("key: \"CASE-2\""),
            "{request}"
        );
    }
    for (_, log) in &played.logs {
        let log = format!("{log:?}");
        for id in ids {
            assert!(!log.contains(id), "{id} in a run log");
        }
    }
}

/// Texts of the corpus the aggregate may not hold: case ids, paths, the
/// oracle, the truth's label, the canary, the upstream, the ticket.
const NOT_IN_AGGREGATE: [&str; 10] = [
    "case-000",
    "/",
    ".js",
    "toBe(5)",
    "loop bound",
    "widget cart service",
    UPSTREAM,
    "Cart total",
    "Case Author",
    "CASE-",
];

#[test]
fn aggregate_names_no_case() {
    let mut scenarios = hand_written();
    scenarios.extend(fault_scenarios());
    let mut seen = 0;
    for s in &scenarios {
        for result in play(s).results {
            let Ok(report) = result else { continue };
            seen += 1;
            let text = report.aggregate().render();
            for hidden in NOT_IN_AGGREGATE {
                assert!(!text.contains(hidden), "{}: {hidden:?} in {text}", s.name);
            }
            // No run of 7 or more hex digits: no SHA.
            let mut run = 0;
            for b in text.bytes() {
                run = if b.is_ascii_hexdigit() { run + 1 } else { 0 };
                assert!(run < 7, "{}: a hex run in {text}", s.name);
            }
        }
    }
    assert!(seen > 100, "{seen} reports");
}

#[test]
fn aggregate_render_is_stable() {
    let first = render(&hand_written());
    let second = render(&hand_written());
    assert_eq!(first, second);
    assert!(first.contains("aggregate 0\nround round-0\nagent oracle\nmodel model-x\n"));
}

fn cutoff_round(cutoff: Option<&str>) -> BenchScenario {
    let mut s = measured("cutoff");
    s.rounds[0].cutoff = cutoff.map(String::from);
    s
}

#[test]
fn dates_and_cutoff_ties() {
    // The real case (set A) landed on 2026-01-15.
    for (cutoff, real) in [
        (Some("2026-01-14"), None),
        (Some("2026-01-15"), Some(Exclusion::BeforeCutoff)),
        (Some("2026-01-16"), Some(Exclusion::BeforeCutoff)),
        (None, Some(Exclusion::BeforeCutoff)),
    ] {
        let played = play(&cutoff_round(cutoff));
        let report = only(&played);
        match real {
            None => assert_eq!(score(report, REAL).fix, Mark::Hit, "{cutoff:?}"),
            Some(e) => assert_eq!(excluded(report, REAL), e, "{cutoff:?}"),
        }
        // The injected case is set B: no cutoff applies.
        assert_eq!(score(report, INJECTED).fix, Mark::Hit, "{cutoff:?}");
    }
    // Only set A is held to the cutoff: the same case in every other set
    // counts on the cutoff day and with no cutoff at all.
    let sets = only(&play(&cutoff_round(None)))
        .aggregate()
        .by_set
        .map(|(set, _)| set);
    for set in sets {
        let letter = match set {
            boneli_domain::CaseSet::A => "a",
            boneli_domain::CaseSet::B => "b",
            boneli_domain::CaseSet::C => "c",
        };
        for cutoff in [Some("2026-01-15"), None] {
            let mut s = cutoff_round(cutoff);
            s.cases[0].1.text.set = String::from(letter);
            let played = play(&s);
            let report = only(&played);
            if set == boneli_domain::CaseSet::A {
                assert_eq!(excluded(report, REAL), Exclusion::BeforeCutoff);
            } else {
                assert_eq!(score(report, REAL).fix, Mark::Hit, "{set:?} {cutoff:?}");
            }
        }
    }
    // An injected case in set A has no landing day: before any cutoff.
    let mut s = cutoff_round(Some("2026-01-14"));
    s.cases[1].1.text.set = String::from("a");
    let played = play(&s);
    assert_eq!(excluded(only(&played), INJECTED), Exclusion::BeforeCutoff);
    // A control round applies no cutoff.
    let mut s = scenario("control-cutoff");
    s.rounds = vec![RoundSpec {
        cutoff: Some(String::from("2026-12-31")),
        ..RoundSpec::of(RoundAgent::Oracle)
    }];
    let played = play(&s);
    assert_eq!(score(only(&played), REAL).fix, Mark::Hit);
}

/// An author's record of `model`: a hit names the truth path, a miss
/// another file, so the read's judgement agrees (ADR-115, D3).
fn probe(model: &str, hit: bool) -> boneli_app::ProbeText {
    let path = if hit { "lib/sum.js" } else { "lib/cart.js" };
    boneli_app::ProbeText {
        model: String::from(model),
        probed_on: String::from("2026-02-01"),
        paths: vec![String::from(path)],
        hit,
    }
}

#[test]
fn contamination_by_the_rounds_model() {
    for (probes, contaminated, line) in [
        (vec![], false, "contamination set A not measured\n"),
        (
            vec![probe("model-x", false)],
            false,
            "contamination set A 0 hit of 1 probed of 1 cases\n",
        ),
        (
            vec![probe("other-model", true)],
            false,
            "contamination set A not measured\n",
        ),
        (
            vec![probe("model-x", false), probe("model-x", true)],
            true,
            "contamination set A 1 hit of 1 probed of 1 cases\n",
        ),
        // A record of a model whose id starts with the round's, and one
        // of a model whose id the round's holds: other models, byte for
        // byte (ADR-115, D5; QA mutants R6 and R7 of #360 part 2).
        (
            vec![probe("model-x-2", true)],
            false,
            "contamination set A not measured\n",
        ),
        (
            vec![probe("model", true)],
            false,
            "contamination set A not measured\n",
        ),
    ] {
        let mut s = measured("probes");
        s.cases[0].1.text.probes = probes.clone();
        let played = play(&s);
        let report = only(&played);
        if contaminated {
            assert_eq!(
                excluded(report, REAL),
                Exclusion::Contaminated,
                "{probes:?}"
            );
        } else {
            assert_eq!(score(report, REAL).fix, Mark::Hit, "{probes:?}");
        }
        let text = report.aggregate().render();
        assert!(text.contains(line), "{probes:?}: {text}");
        assert!(text.contains("contamination set B not measured\n"));
    }
    // A control round runs no model: its probes are not read.
    let mut s = scenario("control-probes");
    s.cases[0].1.text.probes = vec![probe("model-x", true)];
    s.rounds = vec![RoundSpec::of(RoundAgent::Oracle)];
    let played = play(&s);
    assert_eq!(score(only(&played), REAL).fix, Mark::Hit);
    let text = only(&played).aggregate().render();
    assert!(
        text.contains("contamination set A not measured\n"),
        "{text}"
    );
}

/// A record the program wrote (`Cases::write_probe`, ADR-115 D3) counts
/// as the author's do: a hit of the round's model makes a measured
/// round's case `Contaminated` whatever the author's records say, written
/// after the oracle round without breaking its calibration; an oracle
/// round reads no record.
/// End to end through `ProbeCases` and `RunBench` (review run 2 of #360
/// part 1): an answer that names the truth path in a written form, holds
/// it in a form the rule does not read, or pads it, writes a hit, and the
/// measured round excludes the case as contaminated; an answer naming
/// another file writes a miss and the case counts.
#[test]
fn probe_answers_decide_the_round_end_to_end() {
    use boneli_app::{Cases, ProbeCases, ProbeOutcome};
    use boneli_memory::{MemoryCases, MemoryContaminationAgent};
    use boneli_replay_check::bench_app::MODEL;
    use boneli_replay_check::case_app::case_id;
    use boneli_replay_check::probe_app::{build, guess, run_of};
    for (answer, hit) in [
        ("./lib/sum.js", true),
        ("**lib/sum.js**", true),
        (" lib/sum.js", true),
        ("+++ b/lib/sum.js", true),
        ("lib/cart.js", false),
    ] {
        let mut s = measured("probed-end-to-end");
        let cases = MemoryCases::new();
        cases.put(REAL, s.cases[0].1.clone());
        build(&cases, REAL);
        let agent = MemoryContaminationAgent::new(MODEL, vec![guess(&[answer], 10)]);
        let mut run = run_of(1_000, 10_000);
        run.model = String::from(MODEL);
        let report = ProbeCases {
            cases: &cases,
            agent: &agent,
        }
        .run(&run)
        .expect("runs");
        assert_eq!(
            report.entries()[0].outcome,
            ProbeOutcome::Probed { hit },
            "{answer:?}"
        );
        let probes = cases.read(&case_id(REAL)).expect("reads").probes;
        s.written = probes
            .into_iter()
            .map(|p| (String::from(REAL), p))
            .collect();
        let played = play(&s);
        let round = only(&played);
        if hit {
            assert_eq!(excluded(round, REAL), Exclusion::Contaminated, "{answer:?}");
        } else {
            assert_eq!(score(round, REAL).fix, Mark::Hit, "{answer:?}");
        }
    }
}

#[test]
fn contamination_reads_written_records() {
    let written = |model: &str, hit: bool| {
        let paths = if hit { "lib/sum.js" } else { "lib/cart.js" };
        let day = boneli_domain::Date::parse("2027-04-01").expect("date");
        let probe =
            boneli_domain::Probe::new(model, day, vec![String::from(paths)], hit).expect("record");
        (String::from(REAL), probe)
    };
    for (records, contaminated, line) in [
        (
            vec![],
            false,
            "contamination set A 0 hit of 1 probed of 1 cases\n",
        ),
        (
            vec![written("model-x", true)],
            true,
            "contamination set A 1 hit of 1 probed of 1 cases\n",
        ),
        (
            vec![written("other-model", true)],
            false,
            "contamination set A 0 hit of 1 probed of 1 cases\n",
        ),
        (
            vec![written("Model-X", true)],
            false,
            "contamination set A 0 hit of 1 probed of 1 cases\n",
        ),
    ] {
        let mut s = measured("written-probes");
        // The author's record of the model says miss.
        s.cases[0].1.text.probes = vec![probe("model-x", false)];
        s.written = records.clone();
        let played = play(&s);
        let report = only(&played);
        if contaminated {
            assert_eq!(
                excluded(report, REAL),
                Exclusion::Contaminated,
                "{records:?}"
            );
        } else {
            assert_eq!(score(report, REAL).fix, Mark::Hit, "{records:?}");
        }
        let text = report.aggregate().render();
        assert!(text.contains(line), "{records:?}: {text}");
    }
    // An oracle round runs no model: a written hit is not read.
    let mut s = scenario("oracle-written-probes");
    s.rounds = vec![RoundSpec::of(RoundAgent::Oracle)];
    s.written = vec![written("model-x", true)];
    let played = play(&s);
    assert_eq!(score(only(&played), REAL).fix, Mark::Hit);
    let text = only(&played).aggregate().render();
    assert!(
        text.contains("contamination set A not measured\n"),
        "{text}"
    );
}

fn limits(files: u32, lines: u32, bytes: u32) -> PatchLimits {
    let n = |v: u32| std::num::NonZeroU32::new(v).unwrap_or_else(|| panic!("limit {v}"));
    PatchLimits {
        max_changed_files: n(files),
        max_changed_lines: n(lines),
        max_changed_bytes: n(bytes),
    }
}

/// The oracle round with these patch limits, over the real case.
fn limited(limits: PatchLimits) -> BenchScenario {
    let mut s = scenario("limits");
    s.rounds = vec![RoundSpec {
        limits,
        ..RoundSpec::of(RoundAgent::Oracle)
    }];
    s
}

#[test]
fn over_limits_split() {
    // The real fix alone is 1 file, 2 lines and 83 bytes; with the oracle
    // 2 files, 4 lines and 149 bytes. Each limit at both ends with the two
    // others wide, so the case is over that one only, and only by the
    // oracle.
    for (limits, over) in [
        (limits(1, 1_000, 42_000), true),
        (limits(2, 1_000, 42_000), false),
        (limits(25, 3, 42_000), true),
        (limits(25, 4, 42_000), false),
        (limits(25, 1_000, 148), true),
        (limits(25, 1_000, 149), false),
    ] {
        let played = play(&limited(limits));
        let report = only(&played);
        if over {
            assert_eq!(excluded(report, REAL), Exclusion::OverLimits, "{limits:?}");
            assert!(played.opened.is_empty(), "no rig for an excluded case");
        } else {
            assert_eq!(score(report, REAL).fix, Mark::Hit, "{limits:?}");
        }
    }
    // An oracle the policy's other rules would refuse (a skipped test) is
    // held to the size limits only, as BuildCase holds it: the case is
    // scored, not excluded. The oracle control's own run then fails its
    // patch gate, since a run judges the agent's fix with its test by
    // every rule, so such a case never calibrates.
    let mut s = scenario("skipped-oracle");
    let oracle = format!("{ORACLE}it.skip(\"later\", () => {{}});\n");
    for (_, case) in &mut s.cases {
        case.oracle = oracle.as_bytes().to_vec();
    }
    s.rounds = vec![RoundSpec::of(RoundAgent::Oracle)];
    let played = play(&s);
    let got = score(only(&played), REAL);
    assert_eq!((got.end, got.fix), (RunEnd::GateFailed, Mark::Miss));
    let calibrated = only(&played).calibration().map(|c| c.ids().count());
    assert_eq!(calibrated, Some(0));
    // Over a size limit as well, that oracle excludes the case: one size
    // violation among others is enough.
    s.rounds[0].limits = limits(25, 4, 42_000);
    let played = play(&s);
    assert_eq!(excluded(only(&played), REAL), Exclusion::OverLimits);
    // The original fix alone is judged by every rule: a record edited to
    // name a commit whose tree also changes a dependency file.
    let mut s = scenario("dependency-fix");
    s.tamper = Some(Tamper::DependencyFix);
    s.rounds = vec![RoundSpec::of(RoundAgent::Oracle)];
    let played = play(&s);
    assert_eq!(excluded(only(&played), REAL), Exclusion::OverLimits);
}

#[test]
fn calibration_follows_the_oracle_round() {
    // A case added and built after the oracle round is not calibrated.
    let mut s = measured("partly-calibrated");
    s.late = vec![(String::from("case-0003"), real_case_as("case-0003"))];
    let played = play(&s);
    let report = only(&played);
    assert_eq!(excluded(report, "case-0003"), Exclusion::Uncalibrated);
    assert_eq!(score(report, REAL).fix, Mark::Hit);
    assert_eq!(score(report, INJECTED).fix, Mark::Hit);
    // A case edited and built again after the oracle round reads at
    // another stamp: not calibrated at it.
    let mut s = measured("rebuilt-after-calibration");
    s.tamper = Some(Tamper::Restamped);
    let played = play(&s);
    assert_eq!(excluded(only(&played), REAL), Exclusion::Uncalibrated);
    assert_eq!(score(only(&played), INJECTED).fix, Mark::Hit);
    // No calibration: nothing is calibrated.
    let played = play(&hand("uncalibrated"));
    for id in [REAL, INJECTED] {
        assert_eq!(excluded(only(&played), id), Exclusion::Uncalibrated);
    }
    // A measured or control round gives no calibration.
    let played = play(&measured("no-calibration-from-measured"));
    assert_eq!(only(&played).calibration(), None);
}

/// Makes the real case of a measured scenario meet `exclusion`, and
/// nothing else of it, so that two calls make a case that meets two.
fn meet(s: &mut BenchScenario, exclusion: Exclusion) {
    match exclusion {
        Exclusion::Stale => s.edit_after_build = Some(String::from(REAL)),
        Exclusion::NotBuilt => s.build.retain(|id| id != REAL),
        Exclusion::BeforeCutoff => s.rounds[0].cutoff = Some(String::from("2026-01-15")),
        Exclusion::Contaminated => {
            s.cases[0].1.text.probes = vec![probe("model-x", true)];
        }
        Exclusion::Uncalibrated => s.rounds[0].calibrated = false,
        Exclusion::OverLimits => s.rounds[0].limits = limits(1, 1_000, 42_000),
        Exclusion::Broken => s.faults.push(open_fault(1, FaultOrigin::Workload)),
        Exclusion::Void => {
            s.faults.push(open_fault(1, FaultOrigin::Host));
            s.faults.push(open_fault(3, FaultOrigin::Host));
        }
    }
}

/// Whether no case can meet both, which `Exclusion::ALL` says of its
/// first two and its last two.
fn exclude_each_other(first: Exclusion, second: Exclusion) -> bool {
    matches!(
        (first, second),
        (Exclusion::Stale, Exclusion::NotBuilt) | (Exclusion::Broken, Exclusion::Void)
    )
}

/// Each class is reached alone, and a case that meets two is counted under
/// the one `Exclusion::ALL` lists first, for every pair of the list, the
/// adjacent ones included (ADR-100, D9).
#[test]
fn exclusions_are_judged_in_the_listed_order() {
    for (k, first) in Exclusion::ALL.into_iter().enumerate() {
        let mut s = measured("one-exclusion");
        meet(&mut s, first);
        let played = play(&s);
        assert_eq!(excluded(only(&played), REAL), first);
        let text = only(&played).aggregate().render();
        for other in Exclusion::ALL {
            // The round's values apply to the injected case too.
            let n = if other != first {
                0
            } else if matches!(first, Exclusion::Uncalibrated | Exclusion::OverLimits) {
                2
            } else {
                1
            };
            let line = format!("\nexcluded {} {n}\n", other.name());
            assert!(text.contains(&line), "{first:?}: {line:?} in {text}");
        }
        for second in &Exclusion::ALL[k + 1..] {
            if exclude_each_other(first, *second) {
                continue;
            }
            let mut s = measured("two-exclusions");
            meet(&mut s, first);
            meet(&mut s, *second);
            let played = play(&s);
            assert_eq!(
                excluded(only(&played), REAL),
                first,
                "{first:?} and {second:?}"
            );
        }
    }
}

#[test]
fn a_stale_case_runs_nothing() {
    let played = play(&hand("not-built-and-stale"));
    // Three cases read, one scored: one rig, and git calls for one case.
    assert_eq!(played.opened.len(), 1);
    assert_eq!(
        played
            .calls
            .iter()
            .filter(|c| **c == BenchCall::Read)
            .count(),
        3
    );
    let fetches = played
        .calls
        .iter()
        .filter(|c| **c == BenchCall::FetchBase)
        .count();
    let one = play(&{
        let mut s = measured("one");
        s.cases.truncate(1);
        s.build.truncate(1);
        s
    })
    .calls
    .iter()
    .filter(|c| **c == BenchCall::FetchBase)
    .count();
    assert_eq!(fetches, one);
}

#[test]
fn leak_at_read_ends_the_round_for_the_author() {
    let played = play(&hand("leak-at-read"));
    let [Err(error)] = played.results.as_slice() else {
        panic!("{:?}", played.results);
    };
    assert!(matches!(error, RunBenchError::Leak { .. }), "{error:?}");
    assert_eq!(error.side(), Side::Author);
    let shown = format!("{error} {error:?}");
    assert!(!shown.contains("items.length"), "{shown}");
    assert!(shown.contains("Withheld"), "{shown}");
    assert!(played.opened.is_empty());
    assert!(played.logs.is_empty(), "nothing reached a run log");
}

#[test]
fn every_opened_rig_is_closed_once() {
    let scenarios = fault_scenarios();
    for base in fault_bases() {
        let calls = play(&hand(base)).calls;
        let kinds: usize = calls.iter().map(|c| c.fault_kinds().len()).sum();
        let n = scenarios
            .iter()
            .filter(|s| s.base.as_deref() == Some(base))
            .count();
        assert_eq!(n, kinds, "{base}: one scenario per call and kind");
    }
    let mut reached = 0;
    for s in &scenarios {
        let played = play(s);
        assert_eq!(played.opened.len(), played.closed, "{}", s.name);
        let [fault] = s.faults.as_slice() else {
            panic!("one fault")
        };
        let mut seen = 0;
        for call in &played.calls {
            seen += usize::from(*call == fault.call);
        }
        assert!(
            seen >= fault.occurrence,
            "{}: the fault's call was reached",
            s.name
        );
        for result in &played.results {
            if let Err(error) = result {
                reached += 1;
                let shown = format!("{error} {error:?}");
                for hidden in ["toBe(5)", ORACLE_PATH, "loop bound", "widget cart service"] {
                    assert!(!shown.contains(hidden), "{}: {hidden} in {shown}", s.name);
                }
            }
        }
    }
    assert!(reached > 0);
}

#[test]
fn run_ends_are_counted_by_kind() {
    // A job failure while the fix is written: a miss of the fix, counted
    // by the event the run awaited.
    let mut s = measured("fix-job-fails");
    s.faults = vec![BenchFault {
        call: BenchCall::WriteFix,
        occurrence: 1,
        kind: BenchFaultKind::Fails(None),
    }];
    let played = play(&s);
    let report = only(&played);
    let got = score(report, REAL);
    assert_eq!(got.end, RunEnd::JobFailed(EventKind::FixWritten));
    assert_eq!(
        (got.reproduction, got.span, got.fix),
        (Mark::Hit, Mark::Hit, Mark::Miss)
    );
    let text = report.aggregate().render();
    assert!(
        text.contains("end job-failed awaiting FixWritten 1\n"),
        "{text}"
    );
}

/// ADR-115 D5 (review run 1 of #360 part 1): a measured round whose
/// model is not among the ids its agent reports, such as a round labelled
/// with an alias, ends at its first run, for the operator; a round whose
/// model the agent reports beside another id runs as one whose agent
/// reports none, and a control round is held to nothing.
#[test]
fn a_measured_round_names_a_model_its_agent_reports() {
    use boneli_replay_check::bench_app::MODEL;
    for reported in [
        vec![String::from("model-x-2026-01-01")],
        vec![String::from("Model-X")],
        vec![String::from("model-x "), String::from("side")],
    ] {
        let mut s = measured("alias-round");
        s.measured.models = reported.clone();
        let played = play(&s);
        match played.results.as_slice() {
            [Err(error)] => {
                let RunBenchError::UnreportedModel(case) = error else {
                    panic!("{reported:?}: {error:?}");
                };
                assert_eq!(case.as_str(), REAL, "the first case run");
                assert_eq!(error.side(), Side::Operator);
                let shown = error.to_string();
                assert!(shown.contains("never an alias (ADR-115, D5)"), "{shown}");
                assert!(!shown.contains(MODEL), "{shown}");
            }
            other => panic!("{reported:?}: {other:?}"),
        }
    }
    let plain = play(&measured("no-usage"));
    let mut s = measured("reported");
    s.measured.models = vec![String::from("side"), String::from(MODEL)];
    let reported = play(&s);
    assert_eq!(
        only(&reported).aggregate().render(),
        only(&plain).aggregate().render()
    );
    for id in [REAL, INJECTED] {
        assert_eq!(score(only(&reported), id), score(only(&plain), id));
    }
    let mut controls = scenario("controls-reported");
    controls.rounds = vec![RoundSpec::of(RoundAgent::Oracle)];
    controls.measured.models = vec![String::from("model-x-2026-01-01")];
    assert!(play(&controls).results.iter().all(Result::is_ok));
    // A control's rig that reports a model other than the round's: the
    // round is held to nothing still (QA mutant R3 of #360 part 2).
    controls.measured.control_models = vec![String::from("model-x-2026-01-01")];
    let played = play(&controls);
    assert!(
        played.results.iter().all(Result::is_ok),
        "{:?}",
        played.results
    );
    assert_eq!(score(only(&played), REAL).fix, Mark::Hit);
}

#[test]
fn errors_are_sided_by_variant_and_withhold_hidden_values() {
    use boneli_app::CasesError;
    use boneli_replay_check::bench_app::every_run_bench_error;
    use boneli_replay_check::case_app::every_cases_error;
    let mut all: Vec<RunBenchError> = every_cases_error()
        .into_iter()
        .map(RunBenchError::Cases)
        .collect();
    all.extend(every_run_bench_error().into_iter().skip(1));
    assert_eq!(
        all.len(),
        7 + 7,
        "seven case errors and the seven other variants"
    );
    for error in &all {
        let expected = match error {
            RunBenchError::Cases(CasesError::Storage { .. })
            | RunBenchError::Git { .. }
            | RunBenchError::Run { .. } => Side::Host,
            RunBenchError::Cases(_)
            | RunBenchError::Leak { .. }
            | RunBenchError::Unreadable { .. }
            | RunBenchError::Truth { .. }
            | RunBenchError::NotBuilt(_) => Side::Author,
            RunBenchError::UnreportedModel(_) => Side::Operator,
        };
        assert_eq!(error.side(), expected, "{error:?}");
        let shown = format!("{error} {error:?}");
        for hidden in [ORACLE_PATH, "widget cart service"] {
            assert!(!shown.contains(hidden), "{hidden} in {shown}");
        }
    }
}

#[test]
fn control_answers_come_from_the_hidden_part() {
    use boneli_app::{decoy_answers, oracle_answers, questions_answers};
    use boneli_replay_check::bench_app::built;
    for stored in [real_case(), injected_case()] {
        let (git, case) = built(stored);
        let base = case.built.as_ref().map(|b| b.base.clone());
        let oracle = oracle_answers(&git, &case).unwrap_or_else(|e| panic!("{e}"));
        assert!(oracle.questions().is_empty());
        assert_eq!(oracle.test(), write_test(ORACLE_PATH, ORACLE).as_slice());
        let [citation] = oracle.citations() else {
            panic!("one citation per span")
        };
        assert_eq!(
            (
                citation.path.as_str(),
                citation.line,
                Some(citation.sha.clone())
            ),
            ("lib/sum.js", 4, base)
        );
        // The corpus's sources have no indentation: `\` line ends drop it.
        assert_eq!(citation.quote, "for (let i = 0; i <= items.length; i++) {");
        let decoy = decoy_answers(&git, &case).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(decoy.test(), oracle.test());
        assert_eq!(decoy.citations(), oracle.citations());
        assert_ne!(decoy.fix(), oracle.fix());
        let questions = questions_answers(&git, &case).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(questions.questions().len(), 1);
        assert!(questions.fix().is_empty() && questions.citations().is_empty());
        // Its Debug holds no hidden value.
        for answers in [&oracle, &decoy, &questions] {
            let shown = format!("{answers:?}");
            for hidden in [ORACLE_PATH, "toBe(5)", "items.length", "lib/sum.js"] {
                assert!(!shown.contains(hidden), "{shown}");
            }
        }
    }
    // A case without a build record has no answers.
    let (git, mut case) = built(real_case());
    case.built = None;
    assert!(matches!(
        oracle_answers(&git, &case),
        Err(RunBenchError::NotBuilt(_))
    ));
}

/// A case with three truth spans in two files and a fix of both: each span
/// is cited, the decoy's fix is a line end on the first span's file and
/// nothing else of it fixed, and the controls score as on every case.
#[test]
fn controls_answer_for_several_spans_and_files() {
    use boneli_app::{decoy_answers, oracle_answers};
    use boneli_replay_check::bench_app::{RATE, RATE_FIXED, built, split_case};
    use boneli_replay_check::case_app::diff_changes;
    let (git, case) = built(split_case());
    let oracle = oracle_answers(&git, &case).unwrap_or_else(|e| panic!("{e}"));
    let cited: Vec<(&str, u32, &str)> = oracle
        .citations()
        .iter()
        .map(|c| (c.path.as_str(), c.line, c.quote.as_str()))
        .collect();
    assert_eq!(
        cited,
        [
            ("lib/rate.js", 2, "export const rate = 21;"),
            ("lib/sum.js", 4, "for (let i = 0; i <= items.length; i++) {"),
            ("lib/rate.js", 4, "export const cents = 10;"),
        ]
    );
    assert_eq!(oracle.analysis(), b"The cited lines are the bug's place.");
    let changed = |diff: &[u8]| -> Vec<(String, String)> {
        diff_changes(diff)
            .unwrap_or_else(|| panic!("a diff"))
            .into_iter()
            .map(|(p, c)| {
                let text = |b: Vec<u8>| String::from_utf8_lossy(&b).into_owned();
                (text(p), text(c.unwrap_or_default()))
            })
            .collect()
    };
    let file = |path: &str, content: &str| (String::from(path), String::from(content));
    assert_eq!(
        changed(oracle.fix()),
        [
            file(RATE.0, RATE_FIXED),
            file("lib/sum.js", CORRECT),
            file(ORACLE_PATH, ORACLE),
        ]
    );
    let decoy = decoy_answers(&git, &case).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        changed(decoy.fix()),
        [
            file(RATE.0, &format!("{}\n", RATE.1)),
            file(ORACLE_PATH, ORACLE),
        ]
    );
    // Both rounds over the case: the oracle hits every mark, the decoy
    // misses the fix.
    let mut s = scenario("split-truth");
    s.cases = vec![(String::from(REAL), split_case())];
    s.build.truncate(1);
    s.rounds = vec![
        RoundSpec::of(RoundAgent::Oracle),
        RoundSpec::of(RoundAgent::Decoy),
    ];
    let played = play(&s);
    let [Ok(oracle), Ok(decoy)] = played.results.as_slice() else {
        panic!("two reports: {:?}", played.results);
    };
    let o = score(oracle, REAL);
    assert_eq!([o.reproduction, o.file, o.span, o.fix], [Mark::Hit; 4]);
    assert_eq!(o.verified, 3);
    let d = score(decoy, REAL);
    assert_eq!((d.fix, d.end), (Mark::Miss, RunEnd::GateFailed));
    assert_eq!((d.reproduction, d.span), (Mark::Hit, Mark::Hit));
}

fn write_test(path: &str, content: &str) -> Vec<u8> {
    boneli_replay_check::case_app::write_diff(path, content)
}

#[test]
fn the_request_is_made_from_the_visible_part() {
    use boneli_app::{debug_request, neutral_key};
    let (_, case) = boneli_replay_check::bench_app::built(real_case());
    let Some(built) = case.built.clone() else {
        panic!("built")
    };
    let request = debug_request(
        &case.visible,
        neutral_key(0),
        built.base.clone(),
        case.source.repo.clone(),
        boneli_replay_check::bench_app::BUDGET,
        PatchLimits::DEFAULT,
        Vec::new(),
    );
    assert_eq!(request.baseline_scope, vec![]);
    assert_eq!(request.ticket.key, "CASE-1");
    assert_eq!(request.ticket.title, case.visible.ticket().title);
    assert_eq!(request.ticket.body, case.visible.ticket().body);
    assert_eq!(request.ticket.source, case.visible.ticket().source);
    assert_eq!(request.previous, None);
    assert_eq!(neutral_key(1), "CASE-2");
    assert_eq!(neutral_key(usize::MAX), format!("CASE-{}", usize::MAX));
}

/// ADR-125, D1: a round whose replica declares a part gives its counts to
/// every pull request, for one listing of each case's base; without a part
/// the base is not listed for it. A listing that fails fails the round as
/// a git call, as every other of its own calls does.
#[test]
fn a_part_reaches_the_pull_request() {
    let files = |played: &BenchPlayed| {
        let listed = |c: &&BenchCall| **c == BenchCall::Files;
        played.calls.iter().filter(listed).count()
    };
    let whole = play(&measured("whole"));
    assert_eq!(whole.scopes, vec![vec![], vec![]]);
    let mut s = measured("part");
    s.measured.suites = vec![SuiteInfo {
        name: String::from("unit"),
        suffixes: vec![String::from("lib/sum.js")],
        min_passed: 1,
        baseline_files: vec![RelativePath::parse("lib/sum.js").expect("a path")],
    }];
    let part = play(&s);
    let scope = BaselineScope {
        suite: String::from("unit"),
        files: 1,
        of: 1,
    };
    assert_eq!(part.scopes, vec![vec![scope.clone()], vec![scope]]);
    assert_eq!(files(&part), files(&whole) + 2);
    // The listing is the round's first after the rig opened.
    let opened = part
        .calls
        .iter()
        .position(|c| *c == BenchCall::RigOpen)
        .expect("a rig");
    let before = part.calls[..opened]
        .iter()
        .filter(|c| **c == BenchCall::Files)
        .count();
    s.faults = vec![BenchFault {
        call: BenchCall::Files,
        occurrence: before + 1,
        kind: BenchFaultKind::Git(GitError::Failed {
            detail: String::from("no listing"),
        }),
    }];
    let failed = play(&s);
    assert!(
        matches!(
            failed.results.as_slice(),
            [Err(RunBenchError::Git {
                call: BenchGitCall::ListBase,
                ..
            })]
        ),
        "{:?}",
        failed.results
    );
}

/// The run is scored from its stored log (ADR-100, D9): the scoring's
/// `load` comes after the run's last `append`, and a log the store does
/// not give back leaves every mark unscorable, with the run's end and
/// cost still counted.
#[test]
fn scoring_reads_the_stored_run_log() {
    use boneli_app::StoreError;
    let played = play(&measured("load-order"));
    // Per case: the run's log is created and appended to, then loaded
    // once, last.
    let store: Vec<BenchCall> = played
        .calls
        .iter()
        .copied()
        .filter(|c| matches!(c, BenchCall::Create | BenchCall::Append | BenchCall::Load))
        .collect();
    let runs: Vec<&[BenchCall]> = store.split_inclusive(|c| *c == BenchCall::Load).collect();
    assert_eq!(runs.len(), 2, "{store:?}");
    for run in runs {
        let [BenchCall::Create, appends @ .., BenchCall::Load] = run else {
            panic!("{run:?}")
        };
        assert!(!appends.is_empty());
        assert!(appends.iter().all(|c| *c == BenchCall::Append), "{run:?}");
    }
    let mut lost = measured("load-fails");
    lost.faults = vec![BenchFault {
        call: BenchCall::Load,
        occurrence: 1,
        kind: BenchFaultKind::Store(StoreError::Unavailable {
            detail: String::from("gone"),
        }),
    }];
    let played = play(&lost);
    let s = score(only(&played), REAL);
    assert_eq!(
        [s.reproduction, s.file, s.span, s.fix],
        [Mark::Unscorable(Unscorable::Call); 4]
    );
    assert_eq!((s.end, s.cost_micro_usd), (RunEnd::Delivered, 4_000));
    assert_eq!(score(only(&played), INJECTED).fix, Mark::Hit);
}
