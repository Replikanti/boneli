//! `RunBench` on the corpus of `bench_app` (ADR-100, D8 and D9): the
//! edge cases of #16 part 5, each on the in-memory adapters, and the
//! fault matrix's invariants.

use boneli_app::{CaseResult, FaultOrigin, RoundAgent, RoundReport, RunBenchError, Side};
use boneli_domain::{CaseScore, EventKind, Exclusion, Mark, PatchLimits, RunEnd, Unscorable};
use boneli_memory::pack_diff;
use boneli_replay_check::bench_app::{
    AGENT_TEST_PATH, BenchCall, BenchFault, BenchFaultKind, BenchPlayed, BenchScenario,
    FAULT_BASES, RoundSpec, Tamper, fault_scenarios, hand_written, measured, play, real_case_as,
    render, scenario,
};
use boneli_replay_check::case_app::{
    CORRECT, INJECTED, ORACLE, ORACLE_PATH, REAL, UPSTREAM, injected_case, tree_path,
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
        .cases
        .iter()
        .find(|(i, _)| i.as_str() == id)
        .map(|(_, r)| r)
        .unwrap_or_else(|| panic!("no case {id}: {:?}", report.cases))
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

#[test]
fn reproduction_path_collision() {
    // The original fix adds a file at the agent's test path, so the test
    // is no new file on the fixed tree.
    let mut collision = measured("test-path-collision");
    collision.cases[0].1.fix = Some(real_fix_with(&[(AGENT_TEST_PATH, "// kept\n")]));
    let played = play(&collision);
    let report = only(&played);
    let s = score(report, REAL);
    assert_eq!(s.reproduction, Mark::Unscorable(Unscorable::TestPath));
    assert_eq!(score(report, INJECTED).reproduction, Mark::Hit);
    assert!(
        report
            .aggregate
            .render()
            .contains("unscorable reproduction test-path 1\n")
    );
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
    // An agent file at the oracle's path that is not the oracle.
    let played = play(&hand("oracle-path-collision"));
    let report = only(&played);
    for id in [REAL, INJECTED] {
        let s = score(report, id);
        assert_eq!(s.fix, Mark::Unscorable(Unscorable::OraclePath), "{id}");
        assert_eq!(s.end, RunEnd::Delivered);
    }
    // A file of the fix beneath the oracle's path: refused the same way
    // (`with_files` would refuse it too, so scoring makes no such call).
    let mut beneath = measured("fix-beneath-oracle");
    beneath
        .measured
        .extra
        .push((format!("{ORACLE_PATH}/x.js"), String::from("// x\n")));
    let played = play(&beneath);
    assert_eq!(
        score(only(&played), REAL).fix,
        Mark::Unscorable(Unscorable::OraclePath)
    );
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

#[test]
fn empty_and_single_case_rounds() {
    let mut empty = scenario("empty");
    empty.cases.clear();
    empty.build.clear();
    empty.rounds = vec![RoundSpec::of(RoundAgent::Oracle)];
    let played = play(&empty);
    let text = only(&played).aggregate.render();
    assert!(text.contains("cases 0 scored 0 excluded 0\n"), "{text}");
    assert!(played.opened.is_empty());
    let mut single = scenario("single");
    single.cases.truncate(1);
    single.build.truncate(1);
    single.rounds = vec![RoundSpec::of(RoundAgent::Oracle)];
    let played = play(&single);
    let text = only(&played).aggregate.render();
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
    assert_eq!(report.cases.len(), 2);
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
            let text = report.aggregate.render();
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

fn probe(model: &str, hit: bool) -> boneli_app::ProbeText {
    boneli_app::ProbeText {
        model: String::from(model),
        probed_on: String::from("2026-02-01"),
        paths: vec![String::from("lib/sum.js")],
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
        let text = report.aggregate.render();
        assert!(text.contains(line), "{probes:?}: {text}");
        assert!(text.contains("contamination set B not measured\n"));
    }
    // A control round runs no model: its probes are not read.
    let mut s = scenario("control-probes");
    s.cases[0].1.text.probes = vec![probe("model-x", true)];
    s.rounds = vec![RoundSpec::of(RoundAgent::Oracle)];
    let played = play(&s);
    assert_eq!(score(only(&played), REAL).fix, Mark::Hit);
    let text = only(&played).aggregate.render();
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

#[test]
fn over_limits_split() {
    // The real fix is 1 file; with the oracle 2. Both ends of the file
    // limit.
    for (files, over) in [(2, false), (1, true)] {
        let mut s = measured("limits");
        s.setup.clear();
        s.rounds = vec![RoundSpec {
            limits: limits(files, 1_000, 42_000),
            ..RoundSpec::of(RoundAgent::Oracle)
        }];
        let played = play(&s);
        let report = only(&played);
        if over {
            assert_eq!(excluded(report, REAL), Exclusion::OverLimits);
            assert!(played.opened.is_empty(), "no rig for an excluded case");
        } else {
            assert_eq!(
                score(report, REAL).fix,
                Mark::Hit,
                "{:?}",
                score(report, REAL)
            );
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

#[test]
fn every_exclusion_class_is_reached() {
    for exclusion in Exclusion::ALL {
        let (s, id) = match exclusion {
            Exclusion::NotBuilt => (hand("not-built-and-stale"), "case-0003"),
            Exclusion::Stale => (hand("not-built-and-stale"), INJECTED),
            Exclusion::BeforeCutoff => (cutoff_round(Some("2026-01-15")), REAL),
            Exclusion::Contaminated => {
                let mut s = measured("contaminated");
                s.cases[0].1.text.probes = vec![probe("model-x", true)];
                (s, REAL)
            }
            Exclusion::Uncalibrated => (hand("uncalibrated"), REAL),
            Exclusion::OverLimits => {
                let mut s = scenario("over");
                s.rounds = vec![RoundSpec {
                    limits: limits(1, 1_000, 42_000),
                    ..RoundSpec::of(RoundAgent::Oracle)
                }];
                (s, REAL)
            }
            Exclusion::Broken => {
                let mut s = measured("broken");
                s.faults = vec![open_fault(1, FaultOrigin::Workload)];
                (s, REAL)
            }
            Exclusion::Void => (hand("void-and-retried"), REAL),
        };
        let played = play(&s);
        assert_eq!(excluded(only(&played), id), exclusion);
        let text = only(&played).aggregate.render();
        let zero = format!("excluded {} 0\n", exclusion.name());
        assert!(
            text.contains(&format!("excluded {} ", exclusion.name())),
            "{text}"
        );
        assert!(!text.contains(&zero), "{text}");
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
    for base in FAULT_BASES {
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
    let text = report.aggregate.render();
    assert!(
        text.contains("end job-failed awaiting FixWritten 1\n"),
        "{text}"
    );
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
        5 + 6,
        "five case errors and the six other variants"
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
    for id in [REAL, INJECTED] {
        let (git, case) = built(id);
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
    let (git, mut case) = built(REAL);
    case.built = None;
    assert!(matches!(
        oracle_answers(&git, &case),
        Err(RunBenchError::NotBuilt(_))
    ));
}

fn write_test(path: &str, content: &str) -> Vec<u8> {
    boneli_replay_check::case_app::write_diff(path, content)
}

#[test]
fn the_request_is_made_from_the_visible_part() {
    use boneli_app::{debug_request, neutral_key};
    let (_, case) = boneli_replay_check::bench_app::built(REAL);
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
    );
    assert_eq!(request.ticket.key, "CASE-1");
    assert_eq!(request.ticket.title, case.visible.ticket().title);
    assert_eq!(request.ticket.body, case.visible.ticket().body);
    assert_eq!(request.ticket.source, case.visible.ticket().source);
    assert_eq!(request.previous, None);
    assert_eq!(neutral_key(1), "CASE-2");
    assert_eq!(neutral_key(usize::MAX), format!("CASE-{}", usize::MAX));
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
