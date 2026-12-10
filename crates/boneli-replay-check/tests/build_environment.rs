//! `BuildEnvironment` end to end on in-memory adapters with every fault
//! kind at every port call its scenarios make (ADR-072, D9; ADR-004, D7).
//!
//! The two-process replay renders the same corpus ([`build_app::render`]),
//! so every path these tests check is compared across address layouts too.

use std::collections::BTreeSet;

use boneli_app::{BuildEnvironmentError, StoreError, replay_build};
use boneli_domain::{BuildOutcome, BuildStage};
use boneli_replay_check::build_app::{
    BuildAppScenario, BuildCall, BuildFaultKind, BuildPlayed, fault_scenarios, hand_written, play,
    scenarios,
};

fn outcome(played: &BuildPlayed, k: usize) -> BuildOutcome {
    match &played.results[k] {
        Ok(report) => match report.build.stage() {
            BuildStage::Done(outcome) => outcome,
            other => panic!("request {k} returned an unfinished build: {other:?}"),
        },
        Err(error) => panic!("request {k} failed: {error}"),
    }
}

fn named(name: &str) -> BuildPlayed {
    let scenario = hand_written()
        .into_iter()
        .find(|s| s.name == name)
        .expect("the scenario exists");
    play(&scenario)
}

#[test]
fn hand_written_outcomes() {
    let ready = named("agent-ready");
    assert!(matches!(
        outcome(&ready, 0),
        BuildOutcome::Ready { agent: true, .. }
    ));
    let config = ready.results[0]
        .as_ref()
        .ok()
        .and_then(|r| r.config.clone())
        .expect("a ready build names its configuration");
    assert!(config.bytes.starts_with(b"adopted"), "{config:?}");

    let operator = named("operator-ready");
    assert!(matches!(
        outcome(&operator, 0),
        BuildOutcome::Ready { agent: false, .. }
    ));
    assert!(operator.agent.is_empty());

    let second = named("refused-then-ready");
    assert!(matches!(
        outcome(&second, 0),
        BuildOutcome::Ready { agent: true, .. }
    ));
    assert_eq!(second.agent.len(), 2);
    assert_eq!(second.agent[1].previous.len(), 1);

    let question = named("question");
    assert!(matches!(
        outcome(&question, 0),
        BuildOutcome::Question { .. }
    ));

    for scenario in hand_written() {
        let played = play(&scenario);
        assert_eq!(
            (
                played.open_pods,
                played.prepared_layers,
                played.open_sessions,
                played.open_tally_sessions
            ),
            (0, 0, 0, 0),
            "{}",
            scenario.name
        );
    }
}

/// The calls the bases make are exactly those `BuildEnvironment` uses;
/// the others never happen, so the matrix has nothing to inject there.
#[test]
fn the_matrix_covers_every_call_the_builder_makes() {
    let made: BTreeSet<BuildCall> = fault_scenarios()
        .iter()
        .filter_map(|s| s.fault.as_ref().map(|f| f.call))
        .collect();
    let expected: BTreeSet<BuildCall> = [
        BuildCall::ProposeEnvironment,
        BuildCall::Check,
        BuildCall::EgressHosts,
        BuildCall::Prepare,
        BuildCall::Open,
        BuildCall::Test,
        BuildCall::Suites,
        BuildCall::Plant,
        BuildCall::Export,
        BuildCall::Adopt,
        BuildCall::Close,
        BuildCall::Release,
        BuildCall::EgressOpen,
        BuildCall::EgressClose,
        BuildCall::TallyOpen,
        BuildCall::TallyClose,
        BuildCall::FetchBase,
        BuildCall::Read,
        BuildCall::Files,
        BuildCall::WithFiles,
        BuildCall::Snapshot,
        BuildCall::Diff,
        BuildCall::Apply,
        BuildCall::PatchBetween,
        BuildCall::Create,
        BuildCall::Append,
        BuildCall::Put,
        BuildCall::Get,
        BuildCall::Now,
    ]
    .into_iter()
    .collect();
    assert_eq!(made, expected);
    for scenario in scenarios() {
        let played = play(&scenario);
        for (_, call) in &played.calls {
            assert!(
                !matches!(
                    call,
                    BuildCall::RunnerPaths
                        | BuildCall::RunData
                        | BuildCall::Sandbox
                        | BuildCall::Push
                        | BuildCall::Load
                ),
                "{}: {call:?}",
                scenario.name
            );
        }
    }
}

/// What a faulted call may leave behind: the pod whose close failed, the
/// layer whose release failed or that this pod still uses, the egress
/// session and the tally session whose close failed.
fn may_leave(scenario: &BuildAppScenario) -> (usize, usize, usize, usize) {
    let call = scenario.fault.as_ref().map(|f| f.call);
    (
        usize::from(call == Some(BuildCall::Close)),
        usize::from(matches!(call, Some(BuildCall::Release | BuildCall::Close))),
        usize::from(call == Some(BuildCall::EgressClose)),
        usize::from(call == Some(BuildCall::TallyClose)),
    )
}

/// Every fault ends the build closed: no panic, no stalled build, no
/// `Ready`, every pod closed and every layer released that the adapters
/// let go of, a layer left behind named in `cleanup`, and
/// every stored log replays to the build `run` returned.
#[test]
fn every_fault_fails_closed() {
    let bases: Vec<(String, BuildPlayed)> = hand_written()
        .into_iter()
        .map(|s| (s.name.clone(), play(&s)))
        .collect();
    let all = fault_scenarios();
    assert!(all.len() > 200, "{}", all.len());
    let mut invisible = 0;
    for scenario in all {
        let played = play(&scenario);
        let base = &bases
            .iter()
            .find(|(n, _)| Some(n) == scenario.base.as_ref())
            .expect("the base exists")
            .1;
        let name = &scenario.name;
        let (pods, layers, sessions, tallies) = may_leave(&scenario);
        assert!(played.open_pods <= pods, "{name}: {played:?}");
        assert!(played.prepared_layers <= layers, "{name}: {played:?}");
        assert!(played.open_sessions <= sessions, "{name}: {played:?}");
        assert!(played.open_tally_sessions <= tallies, "{name}: {played:?}");
        let result = &played.results[0];
        match result {
            Ok(report) => {
                let BuildStage::Done(outcome) = report.build.stage() else {
                    panic!("{name}: an unfinished build: {report:?}");
                };
                // Only a fault that changes nothing the build sees may end
                // it `Ready`: `NoReport` where the run gave none anyway.
                if matches!(outcome, BuildOutcome::Ready { .. }) {
                    assert_eq!(played.logs, base.logs, "{name}: a fault ended Ready");
                    invisible += 1;
                }
                // A layer left behind is named in `cleanup` (review run 1
                // of #268), and `cleanup` names nothing that was released.
                assert_eq!(
                    report.cleanup.len(),
                    played.prepared_layers,
                    "{name}: {report:?}"
                );
                let (id, log) = played
                    .logs
                    .iter()
                    .find(|(id, _)| id == report.build.id())
                    .expect("the build's log is stored");
                let (replayed, commands) = replay_build(id, log).expect("the log replays");
                assert_eq!(replayed, report.build, "{name}");
                assert_eq!(commands, report.commands, "{name}");
            }
            Err(BuildEnvironmentError::Stalled(kind)) => panic!("{name}: stalled at {kind:?}"),
            Err(error) => {
                let kind = &scenario.fault.as_ref().expect("a fault scenario").kind;
                assert!(
                    matches!(
                        (error, kind),
                        (BuildEnvironmentError::Store(_), BuildFaultKind::Store(_))
                            | (
                                BuildEnvironmentError::Unwritable { .. },
                                BuildFaultKind::Store(StoreError::Unwritable { .. })
                            )
                            | (
                                BuildEnvironmentError::Evidence(_),
                                BuildFaultKind::Evidence(_)
                            )
                    ),
                    "{name}: {error}"
                );
            }
        }
    }
    // The three P2 runs of the agent's base give `NoReport` already.
    assert_eq!(invisible, 3);
}

/// A fault-free run of each base and its every faulted run agree on
/// everything before the faulted call.
#[test]
fn faults_change_nothing_before_their_call() {
    let bases: Vec<(String, BuildPlayed)> = hand_written()
        .into_iter()
        .map(|s| (s.name.clone(), play(&s)))
        .collect();
    for scenario in fault_scenarios() {
        let fault = scenario.fault.as_ref().expect("a fault scenario");
        let base = &bases
            .iter()
            .find(|(n, _)| Some(n) == scenario.base.as_ref())
            .expect("the base exists")
            .1;
        let index = base
            .calls
            .iter()
            .enumerate()
            .filter(|(_, (_, c))| *c == fault.call)
            .nth(fault.occurrence - 1)
            .map(|(i, _)| i)
            .expect("the faulted call happens in the base");
        let played = play(&scenario);
        assert_eq!(
            played.calls[..=index],
            base.calls[..=index],
            "{}",
            scenario.name
        );
    }
}
