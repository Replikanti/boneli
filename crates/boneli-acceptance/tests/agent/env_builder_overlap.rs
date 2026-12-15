//! Two suites that run one test file in real pods (#303, ADR-082): the
//! scripted rig of `env_builder.rs` on the fixture repository plus
//! `test/clock.timers.test.js`, a file that turns Node's fake timers on at
//! its top and leaves them on. The scripted configuration has the suite
//! `timers`, which runs that file, then the suite `node`, whose
//! `test/*.test.js` runs it again: the shape of Cal.diy's timezone and unit
//! suites. Each suite's counted cases carry their own token, planted
//! between the suites, and the plants of the two suites take separate
//! pods, since `node`'s glob takes in the `timers` plant.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use boneli_app::{
    CaseOutcome, EnvironmentAgent, EnvironmentProposal, EnvironmentRequest, JobFailure,
    ProposalReport, replay_build,
};
use boneli_domain::{AttemptRefusal, BuildOutcome, JudgeRule, SuitePlan, Transcript};

use crate::support::egress::{EGRESS_BUILD, EGRESS_VAR};
use crate::support::env_builder::{
    BuildRun, Rig, RigRepository, acceptance_policy, budget, build_lines, hand_config,
    is_counted_run, outcome_line, print_block, tree_problems,
};
use crate::support::{Scratch, agent_sandbox, named_binary, node_image};

/// The test file both suites run.
const CLOCK_FILE: &str = "test/clock.timers.test.js";

/// Its content: fake timers on for the whole file, before the counted
/// block the build appends, and one case of its own.
const CLOCK: &str = "// Fake timers on for the whole file and never reset, as a test file\n\
// of a date library may leave them.\n\
const test = require('node:test');\n\
const assert = require('node:assert');\n\
\n\
test.mock.timers.enable();\n\
\n\
test('the clock is fake', () => {\n\
  assert.strictEqual(Date.now(), 0);\n\
});\n";

/// The suite `timers` of the scripted configuration, before the
/// fixture's `node` suite. `second` is a second file argument of its
/// command, if any.
fn timers_suite(second: Option<&str>) -> String {
    let second = second.map_or(String::new(), |s| format!(", \"{s}\""));
    format!(
        "[[tests.suite]]\n\
         name = \"timers\"\n\
         suffixes = [\".timers.test.js\"]\n\
         baseline = [\"/usr/local/bin/node\", \"--test\", \"--test-reporter=junit\", \
         \"--test-reporter-destination={{junit}}\", \"test/*.timers.test.js\"{second}]\n\
         single = [\"/usr/local/bin/node\", \"--test\", \"--test-reporter=junit\", \
         \"--test-reporter-destination={{junit}}\", \"--test-name-pattern\", \
         \"{{test_name_pattern}}\", \"{{test_file}}\"]\n\
         wall_ms = 300000\n\
         output_bytes = 1048576\n\
         min_passed = 1\n\
         environment = {{ PATH = \"/usr/local/bin:/usr/bin:/bin\" }}\n\n"
    )
}

/// The fixture's hand configuration with the suite `timers` first.
fn overlap_config(second: Option<&str>) -> Vec<u8> {
    let hand = hand_config();
    let at = hand.find("[[tests.suite]]").expect("the fixture's suite");
    let mut config = hand[..at].to_owned();
    config.push_str(&timers_suite(second));
    config.push_str(&hand[at..]);
    config.into_bytes()
}

/// Both suites, judged by `node:test`.
fn plans() -> Vec<SuitePlan> {
    ["timers", "node"]
        .into_iter()
        .map(|suite| SuitePlan {
            suite: suite.to_owned(),
            runner: "node:test".to_owned(),
        })
        .collect()
}

/// Proposes `config` once, then asks, so a refused first attempt ends the
/// build instead of repeating it.
struct OnceThenAsk {
    config: Vec<u8>,
    calls: Mutex<u32>,
}

impl EnvironmentAgent for OnceThenAsk {
    fn propose_environment(
        &self,
        _request: &EnvironmentRequest,
    ) -> Result<ProposalReport, JobFailure> {
        let mut calls = self.calls.lock().unwrap_or_else(PoisonError::into_inner);
        *calls += 1;
        let proposal = if *calls == 1 {
            EnvironmentProposal::Config {
                bytes: self.config.clone(),
                suites: plans(),
            }
        } else {
            EnvironmentProposal::Question {
                text: "stop after the first attempt".to_owned(),
            }
        };
        Ok(ProposalReport {
            proposal,
            transcript: Transcript::NotProduced,
            cost_micro_usd: 0,
        })
    }
}

/// The rig on the fixture plus the clock file.
fn rig(tag: &str) -> Rig {
    let egress_binary = named_binary(EGRESS_VAR, EGRESS_BUILD);
    let image = node_image();
    let scratch = Scratch::new(tag);
    let sandbox = agent_sandbox(&scratch, &image);
    let rig = Rig::new(
        tag,
        Arc::clone(&image),
        sandbox,
        scratch,
        &egress_binary,
        RigRepository::FixtureWith(vec![(CLOCK_FILE.to_owned(), CLOCK.as_bytes().to_vec())]),
        acceptance_policy(),
        budget(),
    );
    let problems = tree_problems(&rig.tree());
    assert!(problems.is_empty(), "{problems:?}");
    rig
}

/// The run tags of the plant pods' runs, `p1`, `p2`, `p1-g1`, ...
fn plant_tags(run: &BuildRun) -> Vec<String> {
    let mut tags: Vec<String> = run
        .meter
        .suite_runs
        .iter()
        .filter_map(|(id, _)| {
            let tag = id.rsplit_once("-a1-")?.1;
            tag.starts_with('p').then(|| tag.to_owned())
        })
        .collect();
    tags.sort();
    tags.dedup();
    tags
}

/// The failure types of the failing cases in one suite run, counted. Node's
/// junit reporter names no file, so the counted cases are told apart by
/// suite: the repository's own cases all pass, so every failure is a
/// counted case's.
fn failure_types(cases: &[boneli_app::TestCase]) -> BTreeMap<String, u32> {
    let mut types = BTreeMap::new();
    for case in cases {
        if matches!(case.outcome, CaseOutcome::Failed | CaseOutcome::Errored) {
            for failure in &case.failures {
                let name = failure.type_name.clone().unwrap_or_else(|| "-".to_owned());
                *types.entry(name).or_default() += 1;
            }
        }
    }
    types
}

/// The sound configuration: `Ready` on its first attempt with both
/// suites; the plants in two groups, so four plant pods; and in every
/// counted run every counted case fails by its own kind in both suites,
/// the clock file's under its fake timers included (ADR-082 D5), where a
/// block that waits on the global timers would see each of them
/// cancelled.
#[test]
#[ignore = "network: pulls node:22 and postgres:17 and runs npm ci through boneli-egress; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn scripted_overlap() {
    let rig = rig("env-builder-overlap");
    let agent = OnceThenAsk {
        config: overlap_config(None),
        calls: Mutex::new(0),
    };
    let built = rig.onboard("agent", &agent, None);
    let mut lines = vec![("fixture.commit".to_owned(), rig.commit.as_str().to_owned())];
    lines.extend(build_lines(&built));
    let tags = plant_tags(&built);
    lines.push(("overlap.plant_runs".to_owned(), tags.join(",")));
    let mut failures = Vec::new();
    let mut counted: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (id, run) in &built.meter.suite_runs {
        if !is_counted_run(id) {
            continue;
        }
        counted
            .entry(id.clone())
            .or_default()
            .push(run.suite.clone());
        let types = failure_types(&run.cases);
        lines.push((
            format!("overlap.{id}.{}.failures", run.suite),
            format!("{types:?}"),
        ));
        // `timers` runs the clock file alone, `node` the fixture's two
        // files and the clock file: each file's block fails by its kinds.
        let files = if run.suite == "timers" { 1 } else { 3 };
        let want: BTreeMap<String, u32> = [
            ("testCodeFailure", 3),
            ("testTimeoutFailure", 1),
            ("uncaughtException", 1),
            ("hookFailed", 1),
        ]
        .into_iter()
        .map(|(k, n)| (k.to_owned(), n * files))
        .collect();
        if types != want {
            failures.push(format!(
                "{id}: the counted cases in the suite {} failed as {types:?}, not by their \
                 kinds {want:?}",
                run.suite
            ));
        }
    }
    print_block("overlap", &lines);
    match &built.onboarded {
        Ok(o) => {
            if !matches!(o.outcome, BuildOutcome::Ready { agent: true, .. }) {
                failures.push(format!("not ready: {}", outcome_line(&o.outcome)));
            }
            let suites: Vec<&str> = o.passed.iter().map(|(s, _, _)| s.as_str()).collect();
            if suites != ["timers", "node"] {
                failures.push(format!("ready with the suites {suites:?}"));
            }
            if !o.cleanup.is_empty() {
                failures.push(format!("{} layer(s) left", o.cleanup.len()));
            }
        }
        Err(e) => failures.push(format!("the build failed: {e:?}")),
    }
    if *agent.calls.lock().unwrap_or_else(PoisonError::into_inner) != 1 {
        failures.push("the sound configuration took more than one attempt".to_owned());
    }
    if tags != ["p1", "p1-g1", "p2", "p2-g1"] {
        failures.push(format!("plant runs {tags:?}, not two groups of P1 and P2"));
    }
    // The trial and both confirmations, each one `Suite` call per suite in
    // configuration order.
    let orders: Vec<&Vec<String>> = counted.values().collect();
    if orders.len() != 3 || orders.iter().any(|o| *o != &["timers", "node"]) {
        failures.push(format!("counted runs {counted:?}"));
    }
    assert!(failures.is_empty(), "the overlap build: {failures:#?}");
}

/// The same configuration with the `timers` suite's command naming its
/// file twice, relative and absolute, so Node runs it twice in one
/// command while `node` runs it once more: the trial refuses attempt 1 by
/// J7 (ADR-082 D2), however the second suite's run looks.
#[test]
#[ignore = "network: pulls node:22 and postgres:17 and runs npm ci through boneli-egress; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn scripted_overlap_rerun() {
    let rig = rig("env-builder-overlap-rerun");
    let agent = OnceThenAsk {
        config: overlap_config(Some("/workspace/test/clock.timers.test.js")),
        calls: Mutex::new(0),
    };
    let built = rig.onboard("agent", &agent, None);
    let mut lines = vec![("fixture.commit".to_owned(), rig.commit.as_str().to_owned())];
    lines.extend(build_lines(&built));
    print_block("overlap-rerun", &lines);
    let onboarded = built.onboarded.as_ref().expect("the build ran");
    assert!(
        matches!(onboarded.outcome, BuildOutcome::Question { .. }),
        "{}",
        outcome_line(&onboarded.outcome)
    );
    let log = built.log.as_ref().expect("the build log");
    let (build, _) = replay_build(&onboarded.build, log).expect("the log replays");
    let first = build.feedback().first().expect("attempt 1 was refused");
    assert_eq!(first.attempt, 1);
    match &first.refusal {
        AttemptRefusal::Unsound(u) => {
            assert_eq!(u.rule, JudgeRule::Counted, "{u:?}");
            assert!(
                u.detail.contains("in the suite \"timers\""),
                "the refusal names another suite: {:?}",
                u.detail
            );
        }
        AttemptRefusal::Step { step, .. } => panic!("refused at the step {step:?}"),
    }
    // Refused at the trial: no plant pod ran.
    assert!(
        built
            .meter
            .suite_runs
            .iter()
            .all(|(id, _)| !id.contains("-a1-p")),
        "a plant pod ran after the trial was refused"
    );
}
