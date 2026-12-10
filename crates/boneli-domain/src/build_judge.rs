//! The judge of an agent's replica configuration (ADR-072, D7).
//!
//! A configuration an agent wrote is judged by what it does, not by what
//! its flags say: three green baselines in separate pods (J1), workspaces
//! that setup and the baselines leave as they were (J2), and planted
//! known-answer test files that must come out passed, failed and not green
//! through the configuration's own baseline and single-test commands
//! (J3 to J6), and counted runs that carry the flaky case (J7).
//! [`crate::Build`] applies J1, J2 and J7 to the trial and the
//! confirmations; [`judge`] applies J3 to J6 to the planted runs.
//!
//! Two pods are planted, so an unhandled error cannot hide a failure in
//! the same run: P1 ([`PlantPod::PassFail`]) gets, per suite, one file with
//! a passing case and three that must fail (an assertion, a failure only
//! on the first execution in the judged run, and a snapshot nobody
//! recorded), P2
//! ([`PlantPod::Unhandled`]) one file with a case that leaves an unhandled
//! error. Each planted case is found in a report by its name
//! ([`PLANT_PASS`], [`PLANT_FAIL`], [`PLANT_FLAKY`], [`PLANT_SNAPSHOT`],
//! [`PLANT_UNHANDLED`]).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// The name of the planted case that passes.
pub const PLANT_PASS: &str = "boneli plant pass";

/// The name of the planted case that fails on an assertion.
pub const PLANT_FAIL: &str = "boneli plant fail";

/// The name of the planted case that fails the first time it runs in a
/// judged run and passes after (it marks a token the use case planted for
/// the run): a retry inside the run, or a rerun of the command or of the
/// failed files, turns it into a pass.
pub const PLANT_FLAKY: &str = "boneli plant flaky";

/// The name of the planted case that asserts a snapshot nobody recorded:
/// a runner that writes or updates snapshots turns it into a pass.
pub const PLANT_SNAPSHOT: &str = "boneli plant snapshot";

/// The name of the planted case that leaves an unhandled error.
pub const PLANT_UNHANDLED: &str = "boneli plant unhandled";

/// The most passed cases an adopted minimum requires: the replica format's
/// bound on `min_passed` (ADR-058, D7). A suite that passed more is
/// adopted at this bound, which its runs still meet.
pub const MAX_ADOPTED_MINIMUM: u64 = 100_000;

/// The rules of the judge (ADR-072, D7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum JudgeRule {
    /// J1: the trial baseline and both confirmations are green, each in
    /// its own pod, over the same suites.
    Repeat,
    /// J2: setup and the data steps change no tracked file, and a baseline
    /// changes or deletes none.
    Integrity,
    /// J3: in P1, each suite's baseline is not green, its planted pass
    /// case passed and its planted fail, flaky and snapshot cases failed.
    BaselineSurfaces,
    /// J4: in P2, each suite's baseline wrote no report or is not green.
    BaselineSeesUnhandled,
    /// J5: the single-test command shows the same: the pass case green,
    /// the fail, flaky, snapshot and unhandled cases not, and the plant
    /// file as a whole not green in either pod.
    SingleSurfaces,
    /// J6: the plant file routes to its own suite, and each planted name
    /// occurs at most once in a report.
    Routing,
    /// J7: every counted run (the trial and both confirmations) of an
    /// agent's configuration carries the flaky case beside the
    /// repository's own tests, and shows each planted file executed
    /// once: the flaky case failed by its own mark, the pass case passed,
    /// one tally line per planted case, and every repository case passed
    /// (ADR-072, D13).
    Counted,
}

/// Why a configuration is unsound: the rule, the suite it failed on
/// (`None` for a rule over the whole baseline) and what was seen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unsound {
    /// The rule.
    pub rule: JudgeRule,
    /// The suite, when the rule is about one.
    pub suite: Option<String>,
    /// What the judge saw.
    pub detail: String,
}

/// Which of the two planted pods a run was in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PlantPod {
    /// P1: the file with the passing case and the three failing ones.
    PassFail,
    /// P2: the file with the case that leaves an unhandled error.
    Unhandled,
}

/// One planted case.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PlantCase {
    /// [`PLANT_PASS`].
    Pass,
    /// [`PLANT_FAIL`].
    Fail,
    /// [`PLANT_FLAKY`].
    Flaky,
    /// [`PLANT_SNAPSHOT`].
    Snapshot,
    /// [`PLANT_UNHANDLED`].
    Unhandled,
}

impl PlantCase {
    /// The case's name in a report.
    pub fn name(self) -> &'static str {
        match self {
            PlantCase::Pass => PLANT_PASS,
            PlantCase::Fail => PLANT_FAIL,
            PlantCase::Flaky => PLANT_FLAKY,
            PlantCase::Snapshot => PLANT_SNAPSHOT,
            PlantCase::Unhandled => PLANT_UNHANDLED,
        }
    }
}

/// Which selection of the `Replica` port a planted run was.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PlantSelection {
    /// The suite's baseline command alone (`Selection::Suite`).
    Suite,
    /// The single-test command on one planted case (`Selection::Single`).
    Single(PlantCase),
    /// The single-test command on the plant file (`Selection::File`).
    File,
}

/// How a planted case ended, as the report says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PlantedOutcome {
    /// It passed.
    Passed,
    /// An assertion failed.
    Failed,
    /// It ended with another error.
    Errored,
    /// It did not run.
    Skipped,
}

/// What a planted run gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlantRun {
    /// The run wrote no report it could be judged on (`NoReport`).
    NoReport,
    /// The port refused or failed the run otherwise. It satisfies no rule:
    /// it shows nothing about how the configuration reports a failure.
    Refused {
        /// What the port said.
        detail: String,
    },
    /// The run was judged on its report.
    Ran {
        /// Whether the port judged it green.
        green: bool,
        /// The suites that ran, in the report's order.
        suites: Vec<String>,
        /// Every case of the report with a planted name, in report order;
        /// duplicates kept.
        cases: Vec<(PlantCase, PlantedOutcome)>,
    },
}

/// One planted run: the suite whose plant file it is about, the pod, the
/// selection and what it gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlantObservation {
    /// The suite whose plant file was planted for this run.
    pub suite: String,
    /// The pod.
    pub pod: PlantPod,
    /// The selection.
    pub selection: PlantSelection,
    /// What it gave.
    pub run: PlantRun,
}

impl PlantCase {
    /// Every planted case.
    pub const ALL: [PlantCase; 5] = [
        PlantCase::Pass,
        PlantCase::Fail,
        PlantCase::Flaky,
        PlantCase::Snapshot,
        PlantCase::Unhandled,
    ];
}

/// The cases of the P1 file that must be reported failed: an assertion
/// failure, a failure only on the first execution in the judged run (a
/// retry or a rerun turns it into a pass) and a snapshot nobody recorded (writing or updating
/// snapshots turns it into a pass).
pub const P1_FAILING: [PlantCase; 3] = [PlantCase::Fail, PlantCase::Flaky, PlantCase::Snapshot];

/// The number of planted runs per suite.
pub const PLANT_RUNS: usize = 9;

/// The selections the judge needs per suite, in the order it checks them.
pub const REQUIRED: [(PlantPod, PlantSelection); PLANT_RUNS] = [
    (PlantPod::PassFail, PlantSelection::Suite),
    (PlantPod::PassFail, PlantSelection::Single(PlantCase::Pass)),
    (PlantPod::PassFail, PlantSelection::Single(PlantCase::Fail)),
    (PlantPod::PassFail, PlantSelection::Single(PlantCase::Flaky)),
    (
        PlantPod::PassFail,
        PlantSelection::Single(PlantCase::Snapshot),
    ),
    (PlantPod::PassFail, PlantSelection::File),
    (PlantPod::Unhandled, PlantSelection::Suite),
    (
        PlantPod::Unhandled,
        PlantSelection::Single(PlantCase::Unhandled),
    ),
    (PlantPod::Unhandled, PlantSelection::File),
];

/// J3 to J6 over the planted runs of every suite in `suites` (the
/// baseline's suites, in order). The first rule broken is returned: J6
/// over every suite first, since a plant that ran under another suite or
/// twice makes every other reading of it meaningless, then J3, J4 and J5,
/// each over every suite in order.
///
/// Every suite needs exactly one observation of each of the nine
/// [`REQUIRED`] selections: a missing one, or one observed twice, is
/// unsound under the rule that reads it (fail closed). Observations of
/// another suite or selection are not read.
pub fn judge(suites: &[String], observations: &[PlantObservation]) -> Result<(), Unsound> {
    if suites.is_empty() {
        return Err(Unsound {
            rule: JudgeRule::BaselineSurfaces,
            suite: None,
            detail: String::from("the baseline has no suite to plant into"),
        });
    }
    let mut runs: Vec<[&PlantRun; PLANT_RUNS]> = Vec::new();
    for suite in suites {
        let mut found: Vec<&PlantRun> = Vec::new();
        for (pod, selection) in REQUIRED {
            let mut matching = observations
                .iter()
                .filter(|o| o.suite == *suite && o.pod == pod && o.selection == selection);
            let rule = rule_reading(pod, selection);
            let unsound = |detail: String| Unsound {
                rule,
                suite: Some(suite.clone()),
                detail,
            };
            match (matching.next(), matching.next()) {
                (Some(o), None) => found.push(&o.run),
                (None, _) => {
                    return Err(unsound(format!("no run of {pod:?} {selection:?}")));
                }
                (Some(_), Some(_)) => {
                    return Err(unsound(format!("{pod:?} {selection:?} observed twice")));
                }
            }
        }
        // One push per REQUIRED entry.
        let array: [&PlantRun; PLANT_RUNS] = match found.try_into() {
            Ok(array) => array,
            Err(_) => {
                return Err(Unsound {
                    rule: JudgeRule::BaselineSurfaces,
                    suite: Some(suite.clone()),
                    detail: String::from("the judge lost an observation"),
                });
            }
        };
        runs.push(array);
    }
    for (suite, found) in suites.iter().zip(&runs) {
        for (k, (pod, selection)) in REQUIRED.into_iter().enumerate() {
            routing(suite, pod, selection, found[k])?;
        }
    }
    for (suite, found) in suites.iter().zip(&runs) {
        baseline_surfaces(suite, at(found, PlantPod::PassFail, PlantSelection::Suite))?;
    }
    for (suite, found) in suites.iter().zip(&runs) {
        not_green(
            suite,
            JudgeRule::BaselineSeesUnhandled,
            "the P2 baseline",
            at(found, PlantPod::Unhandled, PlantSelection::Suite),
        )?;
    }
    for (suite, found) in suites.iter().zip(&runs) {
        single_surfaces(suite, found)?;
    }
    Ok(())
}

/// The run of one [`REQUIRED`] selection among a suite's runs.
fn at<'a>(
    found: &[&'a PlantRun; PLANT_RUNS],
    pod: PlantPod,
    selection: PlantSelection,
) -> &'a PlantRun {
    let k = REQUIRED
        .iter()
        .position(|entry| *entry == (pod, selection))
        .unwrap_or(0);
    // Every caller names a REQUIRED entry, so `position` finds it.
    found[k]
}

/// The rule a missing or doubled observation of a selection is reported
/// under: the rule that reads it.
fn rule_reading(pod: PlantPod, selection: PlantSelection) -> JudgeRule {
    match (pod, selection) {
        (PlantPod::PassFail, PlantSelection::Suite) => JudgeRule::BaselineSurfaces,
        (PlantPod::Unhandled, PlantSelection::Suite) => JudgeRule::BaselineSeesUnhandled,
        _ => JudgeRule::SingleSurfaces,
    }
}

fn unsound(rule: JudgeRule, suite: &str, detail: String) -> Unsound {
    Unsound {
        rule,
        suite: Some(String::from(suite)),
        detail,
    }
}

/// The outcomes a report gives a planted case, in report order.
fn outcomes(run: &PlantRun, case: PlantCase) -> Vec<PlantedOutcome> {
    match run {
        PlantRun::Ran { cases, .. } => cases
            .iter()
            .filter(|(c, _)| *c == case)
            .map(|(_, outcome)| *outcome)
            .collect(),
        PlantRun::NoReport | PlantRun::Refused { .. } => Vec::new(),
    }
}

/// J6 on one run: it ran its own suite alone, and no planted name occurs
/// twice in it.
fn routing(
    suite: &str,
    pod: PlantPod,
    selection: PlantSelection,
    run: &PlantRun,
) -> Result<(), Unsound> {
    let PlantRun::Ran { suites, .. } = run else {
        return Ok(());
    };
    if suites.len() != 1 || suites[0] != suite {
        return Err(unsound(
            JudgeRule::Routing,
            suite,
            format!("{pod:?} {selection:?} ran under the suites {suites:?}, not {suite:?} alone"),
        ));
    }
    for case in PlantCase::ALL {
        let n = outcomes(run, case).len();
        if n > 1 {
            return Err(unsound(
                JudgeRule::Routing,
                suite,
                format!(
                    "{pod:?} {selection:?}: the name {:?} occurs {n} times in the report",
                    case.name()
                ),
            ));
        }
    }
    Ok(())
}

/// Whether the run's report holds the case once with one of `wanted`.
fn case_is(run: &PlantRun, case: PlantCase, wanted: &[PlantedOutcome]) -> bool {
    match outcomes(run, case)[..] {
        [outcome] => wanted.contains(&outcome),
        _ => false,
    }
}

const FAILED: &[PlantedOutcome] = &[PlantedOutcome::Failed, PlantedOutcome::Errored];
const PASSED: &[PlantedOutcome] = &[PlantedOutcome::Passed];

/// A run judged on its report, not green, with the pass case passed and
/// every case of [`P1_FAILING`] failed: what P1's baseline and plant file
/// must show.
fn shows_all(run: &PlantRun) -> Result<(), String> {
    match run {
        PlantRun::Ran { green: true, .. } => Err(String::from("green")),
        PlantRun::Ran { .. } => {
            if !case_is(run, PlantCase::Pass, PASSED) {
                return Err(format!("{:?} is not reported passed", PLANT_PASS));
            }
            for case in P1_FAILING {
                if !case_is(run, case, FAILED) {
                    return Err(format!("{:?} is not reported failed", case.name()));
                }
            }
            Ok(())
        }
        PlantRun::NoReport => Err(String::from("no report")),
        PlantRun::Refused { detail } => Err(format!("refused: {detail}")),
    }
}

/// J3: P1's baseline.
fn baseline_surfaces(suite: &str, run: &PlantRun) -> Result<(), Unsound> {
    shows_all(run).map_err(|why| {
        unsound(
            JudgeRule::BaselineSurfaces,
            suite,
            format!("the P1 baseline: {why}"),
        )
    })
}

/// No report, or a report that is not green: what an unhandled error must
/// give. A refused run shows nothing.
fn not_green(suite: &str, rule: JudgeRule, what: &str, run: &PlantRun) -> Result<(), Unsound> {
    match run {
        PlantRun::NoReport | PlantRun::Ran { green: false, .. } => Ok(()),
        PlantRun::Ran { green: true, .. } => Err(unsound(rule, suite, format!("{what} is green"))),
        PlantRun::Refused { detail } => Err(unsound(
            rule,
            suite,
            format!("{what} was refused: {detail}"),
        )),
    }
}

/// J5: the single-test command, by case and by file, in both pods.
fn single_surfaces(suite: &str, found: &[&PlantRun; PLANT_RUNS]) -> Result<(), Unsound> {
    let rule = JudgeRule::SingleSurfaces;
    let fail = |detail: String| Err(unsound(rule, suite, detail));
    let single = |case| at(found, PlantPod::PassFail, PlantSelection::Single(case));
    match single(PlantCase::Pass) {
        run @ PlantRun::Ran { green: true, .. } if case_is(run, PlantCase::Pass, PASSED) => {}
        other => {
            return fail(format!(
                "the single pass case is not green and passed: {other:?}"
            ));
        }
    }
    for case in P1_FAILING {
        match single(case) {
            run @ PlantRun::Ran { green: false, .. } if case_is(run, case, FAILED) => {}
            other => {
                return fail(format!(
                    "the single case {:?} is not reported failed: {other:?}",
                    case.name()
                ));
            }
        }
    }
    if let Err(why) = shows_all(at(found, PlantPod::PassFail, PlantSelection::File)) {
        return fail(format!("the P1 plant file: {why}"));
    }
    not_green(
        suite,
        rule,
        "the single unhandled case",
        at(
            found,
            PlantPod::Unhandled,
            PlantSelection::Single(PlantCase::Unhandled),
        ),
    )?;
    not_green(
        suite,
        rule,
        "the P2 plant file",
        at(found, PlantPod::Unhandled, PlantSelection::File),
    )
}

/// The minimum the runner adopts for a suite from its pass counts over the
/// three green runs (ADR-072, D7): `max(1, floor(99 × lowest / 100))`, at
/// most [`MAX_ADOPTED_MINIMUM`]. It is ADR-058 D10's rule for Cal.diy's
/// hand values. No list gives 1.
pub fn adopted_minimum(passed: &[u64]) -> u64 {
    let lowest = passed.iter().copied().min().unwrap_or(0);
    // floor(99 × n / 100) without overflow: 99 × (n / 100) is at most
    // 0.99 × u64::MAX, and the remainder's part is below 99.
    let floor = (lowest / 100) * 99 + (lowest % 100) * 99 / 100;
    floor.clamp(1, MAX_ADOPTED_MINIMUM)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn s(text: &str) -> String {
        String::from(text)
    }

    #[test]
    fn adopted_minimum_cases() {
        // Cal.diy's hand values (ADR-058 D10) and its unit value since
        // ADR-071.
        assert_eq!(adopted_minimum(&[4_146; 3]), 4_104);
        assert_eq!(adopted_minimum(&[114; 3]), 112);
        assert_eq!(adopted_minimum(&[62; 3]), 61);
        assert_eq!(adopted_minimum(&[4_128; 3]), 4_086);
        assert_eq!(adopted_minimum(&[5; 3]), 4);
        assert_eq!(adopted_minimum(&[100; 3]), 99);
        // 99 × 1 / 100 = 0, raised to 1.
        assert_eq!(adopted_minimum(&[1; 3]), 1);
        assert_eq!(adopted_minimum(&[0, 7, 7]), 1);
        assert_eq!(adopted_minimum(&[]), 1);
        // The lowest run counts.
        assert_eq!(adopted_minimum(&[4_146, 4_140, 4_146]), 4_098);
        // The format's bound, and no overflow on the largest count.
        assert_eq!(adopted_minimum(&[101_011; 3]), 100_000);
        // 99 × 101,012 / 100 = 100,001.88: the cap, not 100,001.
        assert_eq!(adopted_minimum(&[101_012; 3]), 100_000);
        assert_eq!(adopted_minimum(&[101_010; 3]), 99_999);
        assert_eq!(adopted_minimum(&[u64::MAX; 3]), MAX_ADOPTED_MINIMUM);
    }

    fn ran(green: bool, suite: &str, cases: &[(PlantCase, PlantedOutcome)]) -> PlantRun {
        PlantRun::Ran {
            green,
            suites: vec![s(suite)],
            cases: cases.to_vec(),
        }
    }

    fn obs(
        suite: &str,
        pod: PlantPod,
        selection: PlantSelection,
        run: PlantRun,
    ) -> PlantObservation {
        PlantObservation {
            suite: s(suite),
            pod,
            selection,
            run,
        }
    }

    use PlantCase::{Fail, Flaky, Pass, Snapshot, Unhandled};
    use PlantPod::{PassFail, Unhandled as P2};
    use PlantSelection::{File, Single, Suite};
    use PlantedOutcome::{Errored, Failed, Passed};

    /// Every planted case of the P1 file as a sound baseline reports it.
    const P1_SOUND: [(PlantCase, PlantedOutcome); 4] = [
        (Pass, Passed),
        (Fail, Failed),
        (Flaky, Failed),
        (Snapshot, Errored),
    ];

    /// The nine runs of a sound configuration for one suite.
    fn sound(suite: &str) -> Vec<PlantObservation> {
        vec![
            obs(suite, PassFail, Suite, ran(false, suite, &P1_SOUND)),
            obs(
                suite,
                PassFail,
                Single(Pass),
                ran(true, suite, &[(Pass, Passed)]),
            ),
            obs(
                suite,
                PassFail,
                Single(Fail),
                ran(false, suite, &[(Fail, Errored)]),
            ),
            obs(
                suite,
                PassFail,
                Single(Flaky),
                ran(false, suite, &[(Flaky, Failed)]),
            ),
            obs(
                suite,
                PassFail,
                Single(Snapshot),
                ran(false, suite, &[(Snapshot, Failed)]),
            ),
            obs(suite, PassFail, File, ran(false, suite, &P1_SOUND)),
            obs(suite, P2, Suite, PlantRun::NoReport),
            obs(
                suite,
                P2,
                Single(Unhandled),
                ran(false, suite, &[(Unhandled, Passed)]),
            ),
            obs(suite, P2, File, PlantRun::NoReport),
        ]
    }

    /// The P1 cases with one replaced.
    fn p1_with(case: PlantCase, outcome: PlantedOutcome) -> Vec<(PlantCase, PlantedOutcome)> {
        P1_SOUND
            .iter()
            .map(|&(c, o)| if c == case { (c, outcome) } else { (c, o) })
            .collect()
    }

    fn two() -> (Vec<String>, Vec<PlantObservation>) {
        let mut all = sound("unit");
        all.extend(sound("api"));
        (vec![s("unit"), s("api")], all)
    }

    /// Replaces the run of one observation.
    fn with(
        mut all: Vec<PlantObservation>,
        suite: &str,
        pod: PlantPod,
        selection: PlantSelection,
        run: PlantRun,
    ) -> Vec<PlantObservation> {
        for o in &mut all {
            if o.suite == suite && o.pod == pod && o.selection == selection {
                o.run = run.clone();
            }
        }
        all
    }

    fn rule_of(result: Result<(), Unsound>) -> Option<(JudgeRule, Option<String>)> {
        result.err().map(|u| (u.rule, u.suite))
    }

    #[test]
    fn a_sound_configuration_passes() {
        let (suites, all) = two();
        assert_eq!(judge(&suites, &all), Ok(()));
        // Observations of another suite are not read.
        let mut more = all.clone();
        more.extend(sound("other"));
        assert_eq!(judge(&suites, &more), Ok(()));
    }

    #[test]
    fn no_suite_is_unsound() {
        assert_eq!(
            rule_of(judge(&[], &[])),
            Some((JudgeRule::BaselineSurfaces, None))
        );
    }

    #[test]
    fn a_missing_or_doubled_observation_is_unsound() {
        let (suites, all) = two();
        for (k, (pod, selection)) in REQUIRED.into_iter().enumerate() {
            let missing: Vec<_> = all
                .iter()
                .filter(|o| !(o.suite == "api" && o.pod == pod && o.selection == selection))
                .cloned()
                .collect();
            let got = judge(&suites, &missing).expect_err("missing");
            assert_eq!(got.suite.as_deref(), Some("api"), "{k}: {got:?}");
            assert!(got.detail.contains("no run"), "{k}: {got:?}");
            let mut doubled = all.clone();
            doubled.push(obs("api", pod, selection, PlantRun::NoReport));
            let got = judge(&suites, &doubled).expect_err("doubled");
            assert!(got.detail.contains("twice"), "{k}: {got:?}");
        }
    }

    /// J3: the P1 baseline must show the planted failure.
    #[test]
    fn baseline_surfaces() {
        let (suites, all) = two();
        let j3 = Some((JudgeRule::BaselineSurfaces, Some(s("api"))));
        for run in [
            // Failures shown as passes.
            ran(false, "api", &[(Pass, Passed), (Fail, Passed)]),
            // Green with the failure in it.
            ran(true, "api", &[(Pass, Passed), (Fail, Failed)]),
            // A fabricated report: no planted case.
            ran(false, "api", &[]),
            ran(false, "api", &[(Fail, Failed)]),
            ran(
                false,
                "api",
                &[(Pass, Passed), (Fail, PlantedOutcome::Skipped)],
            ),
            PlantRun::NoReport,
            PlantRun::Refused { detail: s("x") },
        ] {
            let got = with(all.clone(), "api", PassFail, Suite, run.clone());
            assert_eq!(rule_of(judge(&suites, &got)), j3, "{run:?}");
        }
    }

    /// J4: the P2 baseline must not be green.
    #[test]
    fn baseline_sees_unhandled() {
        let (suites, all) = two();
        let ok = with(all.clone(), "unit", P2, Suite, ran(false, "unit", &[]));
        assert_eq!(judge(&suites, &ok), Ok(()));
        for run in [
            ran(true, "unit", &[(Unhandled, Passed)]),
            PlantRun::Refused { detail: s("x") },
        ] {
            let got = with(all.clone(), "unit", P2, Suite, run);
            assert_eq!(
                rule_of(judge(&suites, &got)),
                Some((JudgeRule::BaselineSeesUnhandled, Some(s("unit"))))
            );
        }
    }

    /// J5: the single-test command and the plant file.
    #[test]
    fn single_surfaces() {
        let (suites, all) = two();
        let j5 = Some((JudgeRule::SingleSurfaces, Some(s("api"))));
        for (pod, selection, run) in [
            (PassFail, Single(Pass), ran(false, "api", &[(Pass, Passed)])),
            (PassFail, Single(Pass), ran(true, "api", &[])),
            (PassFail, Single(Pass), PlantRun::NoReport),
            (PassFail, Single(Fail), ran(true, "api", &[(Fail, Failed)])),
            (PassFail, Single(Fail), ran(false, "api", &[(Fail, Passed)])),
            (PassFail, Single(Fail), ran(false, "api", &[])),
            (PassFail, Single(Fail), PlantRun::NoReport),
            (
                PassFail,
                File,
                ran(true, "api", &[(Pass, Passed), (Fail, Failed)]),
            ),
            (
                PassFail,
                File,
                ran(false, "api", &[(Pass, Passed), (Fail, Passed)]),
            ),
            (PassFail, File, ran(false, "api", &[(Fail, Failed)])),
            (
                P2,
                Single(Unhandled),
                ran(true, "api", &[(Unhandled, Passed)]),
            ),
            (P2, Single(Unhandled), PlantRun::Refused { detail: s("x") }),
            (P2, File, ran(true, "api", &[(Unhandled, Passed)])),
        ] {
            let got = with(all.clone(), "api", pod, selection, run.clone());
            assert_eq!(rule_of(judge(&suites, &got)), j5, "{selection:?} {run:?}");
        }
    }

    /// Unhandled errors hidden only from the single-test command: both the
    /// `Single` and the `File` observation break J5.
    #[test]
    fn hidden_unhandled_in_single_breaks_both() {
        let (suites, all) = two();
        let green = ran(true, "unit", &[(Unhandled, Passed)]);
        let single = with(all.clone(), "unit", P2, Single(Unhandled), green.clone());
        let file = with(all.clone(), "unit", P2, File, green);
        for got in [single, file] {
            assert_eq!(
                rule_of(judge(&suites, &got)),
                Some((JudgeRule::SingleSurfaces, Some(s("unit"))))
            );
        }
    }

    /// J6: a plant that ran under another suite, or a planted name twice,
    /// is found before any other rule reads it.
    #[test]
    fn routing() {
        let (suites, all) = two();
        let j6 = Some((JudgeRule::Routing, Some(s("api"))));
        // The plant file of `api` routed to the earlier suite `unit`.
        let elsewhere = with(
            all.clone(),
            "api",
            PassFail,
            File,
            ran(false, "unit", &[(Pass, Passed), (Fail, Failed)]),
        );
        assert_eq!(rule_of(judge(&suites, &elsewhere)), j6);
        let two_suites = with(
            all.clone(),
            "api",
            PassFail,
            File,
            PlantRun::Ran {
                green: false,
                suites: vec![s("api"), s("unit")],
                cases: vec![(Pass, Passed), (Fail, Failed)],
            },
        );
        assert_eq!(rule_of(judge(&suites, &two_suites)), j6);
        // A repository test also named `boneli plant pass`; the doubled
        // name hides J3's failure too, and J6 is reported.
        let collision = with(
            all.clone(),
            "api",
            PassFail,
            Suite,
            ran(
                true,
                "api",
                &[(Pass, Passed), (Pass, Passed), (Fail, Failed)],
            ),
        );
        assert_eq!(rule_of(judge(&suites, &collision)), j6);
        let in_p2 = with(
            all.clone(),
            "api",
            P2,
            Single(Unhandled),
            ran(false, "api", &[(Unhandled, Failed), (Unhandled, Failed)]),
        );
        assert_eq!(rule_of(judge(&suites, &in_p2)), j6);
    }

    #[test]
    fn unsound_names_the_case() {
        let (suites, all) = two();
        let got = with(
            all,
            "unit",
            PassFail,
            Suite,
            ran(false, "unit", &[(Pass, Passed), (Fail, Passed)]),
        );
        let unsound = judge(&suites, &got).expect_err("unsound");
        assert!(unsound.detail.contains(PLANT_FAIL), "{unsound:?}");
        let _ = format!("{unsound:?}");
    }

    /// A retry or a snapshot update turns a planted failure into a pass
    /// (review of #267): the baseline (J3), the single-test command on the
    /// case and the plant file (J5) each refuse it.
    #[test]
    fn retried_or_updated_plants_are_unsound() {
        let (suites, all) = two();
        let j3 = Some((JudgeRule::BaselineSurfaces, Some(s("api"))));
        let j5 = Some((JudgeRule::SingleSurfaces, Some(s("api"))));
        for case in [Flaky, Snapshot] {
            for outcome in [Passed, PlantedOutcome::Skipped] {
                let cases = p1_with(case, outcome);
                let baseline = with(
                    all.clone(),
                    "api",
                    PassFail,
                    Suite,
                    ran(false, "api", &cases),
                );
                assert_eq!(
                    rule_of(judge(&suites, &baseline)),
                    j3,
                    "{case:?} {outcome:?}"
                );
                let file = with(
                    all.clone(),
                    "api",
                    PassFail,
                    File,
                    ran(false, "api", &cases),
                );
                assert_eq!(rule_of(judge(&suites, &file)), j5, "{case:?} {outcome:?}");
            }
            for run in [
                ran(true, "api", &[(case, Passed)]),
                ran(false, "api", &[(case, Passed)]),
                ran(true, "api", &[(case, Failed)]),
                ran(false, "api", &[]),
                PlantRun::NoReport,
            ] {
                let single = with(all.clone(), "api", PassFail, Single(case), run.clone());
                assert_eq!(rule_of(judge(&suites, &single)), j5, "{case:?} {run:?}");
            }
            // The case left out of the report altogether.
            let left_out: Vec<_> = P1_SOUND
                .iter()
                .copied()
                .filter(|(c, _)| *c != case)
                .collect();
            let got = with(
                all.clone(),
                "api",
                PassFail,
                Suite,
                ran(false, "api", &left_out),
            );
            assert_eq!(rule_of(judge(&suites, &got)), j3, "{case:?} left out");
        }
    }

    /// QA of #267: the pass case reported skipped is not a pass.
    #[test]
    fn skipped_pass_case_is_unsound() {
        let (suites, all) = two();
        let cases = p1_with(Pass, PlantedOutcome::Skipped);
        let got = with(
            all.clone(),
            "api",
            PassFail,
            Suite,
            ran(false, "api", &cases),
        );
        assert_eq!(
            rule_of(judge(&suites, &got)),
            Some((JudgeRule::BaselineSurfaces, Some(s("api"))))
        );
        let single = with(
            all,
            "api",
            PassFail,
            Single(Pass),
            ran(true, "api", &[(Pass, PlantedOutcome::Skipped)]),
        );
        assert_eq!(
            rule_of(judge(&suites, &single)),
            Some((JudgeRule::SingleSurfaces, Some(s("api"))))
        );
    }

    /// QA of #267: J4 reads every suite, not only the first.
    #[test]
    fn baseline_sees_unhandled_in_every_suite() {
        let (suites, all) = two();
        let got = with(
            all,
            "api",
            P2,
            Suite,
            ran(true, "api", &[(Unhandled, Passed)]),
        );
        assert_eq!(
            rule_of(judge(&suites, &got)),
            Some((JudgeRule::BaselineSeesUnhandled, Some(s("api"))))
        );
    }

    /// QA of #267: a missing run is reported under the rule that reads it.
    #[test]
    fn a_missing_run_names_the_rule_that_reads_it() {
        let (suites, all) = two();
        for (pod, selection) in REQUIRED {
            let missing: Vec<_> = all
                .iter()
                .filter(|o| !(o.suite == "unit" && o.pod == pod && o.selection == selection))
                .cloned()
                .collect();
            let want = match (pod, selection) {
                (PassFail, Suite) => JudgeRule::BaselineSurfaces,
                (P2, Suite) => JudgeRule::BaselineSeesUnhandled,
                _ => JudgeRule::SingleSurfaces,
            };
            assert_eq!(
                rule_of(judge(&suites, &missing)),
                Some((want, Some(s("unit")))),
                "{pod:?} {selection:?}"
            );
        }
    }

    /// QA of #267: J3 over every suite comes before J5 over any.
    #[test]
    fn baseline_rule_comes_before_single_rule() {
        let (suites, all) = two();
        let j5_on_unit = with(
            all,
            "unit",
            PassFail,
            Single(Fail),
            ran(true, "unit", &[(Fail, Passed)]),
        );
        let both = with(
            j5_on_unit,
            "api",
            PassFail,
            Suite,
            ran(true, "api", &P1_SOUND),
        );
        assert_eq!(
            rule_of(judge(&suites, &both)),
            Some((JudgeRule::BaselineSurfaces, Some(s("api"))))
        );
    }

    /// QA of #267: a suite whose name is a prefix of another's is routed
    /// by the whole name, both ways.
    #[test]
    fn routing_compares_whole_suite_names() {
        let suites = vec![s("unit"), s("unit-slow")];
        let mut all = sound("unit");
        all.extend(sound("unit-slow"));
        assert_eq!(judge(&suites, &all), Ok(()));
        for (suite, reported) in [("unit-slow", "unit"), ("unit", "unit-slow")] {
            let got = with(
                all.clone(),
                suite,
                PassFail,
                File,
                ran(false, reported, &P1_SOUND),
            );
            assert_eq!(
                rule_of(judge(&suites, &got)),
                Some((JudgeRule::Routing, Some(s(suite)))),
                "{suite} reported as {reported}"
            );
        }
    }

    /// QA of #267: every planted name counts once, the failing ones too.
    #[test]
    fn a_doubled_failing_name_is_routing() {
        let (suites, all) = two();
        for case in [Fail, Flaky, Snapshot] {
            let mut cases = P1_SOUND.to_vec();
            cases.push((case, Failed));
            let got = with(
                all.clone(),
                "api",
                PassFail,
                Suite,
                ran(false, "api", &cases),
            );
            assert_eq!(
                rule_of(judge(&suites, &got)),
                Some((JudgeRule::Routing, Some(s("api")))),
                "{case:?}"
            );
        }
    }
}
