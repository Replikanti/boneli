//! The contamination probe end to end on the fake Messages API (#360
//! part 2, ADR-115): `ProbeCases` over a `TomlCases` set of three of the
//! fixture's synthetic cases, its job `ClaudeCodeGuesser` on the pinned
//! claude in `node:22` pods, then a measured `RunBench` round that reads
//! the records the probe wrote.
//!
//! The cases are `case-0001` (set A, real, truth `lib/sum.js`),
//! `case-0002` (set B, injected, truth `lib/compare.js`) and `case-0003`
//! (set B, injected, truth `data/limits.js`), with build records of
//! synthetic commits: with no calibration a measured round ends every
//! case at its step 2, before any git call (ADR-100, D9), so no build is
//! needed. The fake reads the request file with `Read` and answers
//! `lib/sum.js` (a hit), `lib/other.js` (a miss) and `data//limits.js`
//! (refused by the path rule, so no record). No model is called and no
//! credential is real (`agent::real`).

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use boneli_agent_claude_code::guess_request_json;
use boneli_app::{
    CaseRig, CaseRigs, CaseView, Cases, CheckoutId, ContaminationAgent, ControlAnswers,
    FaultOrigin, GuessReport, GuessRequest, JobFailure, ProbeCases, ProbeFailure, ProbeOutcome,
    ProbeRun, RigFailure, Round, RoundAgent, RunBench, contract,
};
use boneli_cases_toml::TomlCases;
use boneli_domain::{Budget, CommitSha, Date, Exclusion, PatchLimits};
use boneli_memory::{MemoryEventStore, MemoryEvidence, MemoryGit, SequentialIds, StepClock};

use super::{Base, excluded, id, repository, specs};
use crate::agent::{ProbeSeen, Rig, probe_job, probe_rig};

/// The model the probe runs under and the round measures: an exact id
/// (ADR-115, D5), which the fake echoes back as claude's `modelUsage` key.
const MODEL: &str = "claude-haiku-4-5-20251001";

/// The cases probed, in ascending order.
const PROBED: [&str; 3] = ["case-0001", "case-0002", "case-0003"];

/// The probe job, scripted per case by the ticket's title: each call runs
/// one job on the pinned binary and the fake, and keeps what it saw.
struct Scripted<'r> {
    rig: &'r Rig,
    answers: BTreeMap<String, Vec<&'static str>>,
    seen: Mutex<Vec<(GuessRequest, ProbeSeen)>>,
}

impl ContaminationAgent for Scripted<'_> {
    fn model(&self) -> &str {
        MODEL
    }
    fn guess_paths(&self, request: &GuessRequest) -> Result<GuessReport, JobFailure> {
        let paths = self
            .answers
            .get(&request.ticket.title)
            .unwrap_or_else(|| panic!("no answer for the ticket {:?}", request.ticket.title));
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let tag = format!("case{}", seen.len() + 1);
        let (answer, observed) = probe_job(self.rig, &tag, MODEL, paths, request);
        seen.push((request.clone(), observed));
        answer
    }
}

/// Rigs a round with no calibration never opens: it ends every case at
/// its step 2.
struct NoRigs;

impl CaseRigs for NoRigs {
    fn check(&self, _view: &CaseView) -> Result<(), RigFailure> {
        Err(RigFailure {
            detail: String::from("no rig"),
            origin: FaultOrigin::Workload,
        })
    }
    fn check_inputs(
        &self,
        _view: &CaseView,
        _git: &dyn boneli_app::Git,
        _base: &CheckoutId,
        _test: &[u8],
        _fix: &[u8],
    ) -> Result<(), JobFailure> {
        unreachable!("RunBench judges no inputs")
    }
    fn open(
        &self,
        _view: &CaseView,
        _base: &CommitSha,
        _control: Option<ControlAnswers>,
    ) -> Result<Box<dyn CaseRig + '_>, RigFailure> {
        unreachable!("a round with no calibration opens no rig")
    }
}

/// The text of the first main-loop request's `messages`: what reaches the
/// model outside claude's own system prompt and tool descriptions.
fn first_messages(seen: &ProbeSeen) -> String {
    let body = seen.bodies.first().expect("a first request");
    let value = boneli_json::parse(
        body.as_bytes(),
        &boneli_json::Limits::new(64 << 20, 256, 1 << 22).expect("limits"),
    )
    .expect("the first request's body");
    value
        .get("messages")
        .map(|m| boneli_json::to_string(m).unwrap_or_default())
        .unwrap_or_default()
}

#[test]
#[ignore = "network: pulls node:22 from Docker Hub; host: user namespaces, cgroup v2 delegation, host git; needs BONELI_SHIM_BINARY and BONELI_CLAUDE_CODE_BINARY"]
fn probe_on_the_fake_api() {
    let base = Base::named("probe");
    let repo = repository(&base);
    let cases_dir = base.private("cases");
    let all = specs(&base, &repo);
    let probed: Vec<_> = all.iter().filter(|s| PROBED.contains(&s.id)).collect();
    assert_eq!(probed.len(), 3);
    for spec in &probed {
        spec.write(&cases_dir, &repo);
    }
    let set = TomlCases::open(&cases_dir).expect("the case set");
    let builts = contract::cases::every_built().expect("build records");
    for (k, case) in PROBED.iter().enumerate() {
        let read = set.read(&id(case)).expect("read");
        set.write_built(&id(case), &read.stamp, &builts[k])
            .expect("a build record");
    }
    let stamps: Vec<_> = PROBED
        .iter()
        .map(|c| set.read(&id(c)).expect("read").stamp)
        .collect();

    let rig = probe_rig();
    let answers: BTreeMap<String, Vec<&'static str>> = probed
        .iter()
        .zip([
            vec!["lib/sum.js"],
            vec!["lib/other.js"],
            vec!["data//limits.js"],
        ])
        .map(|(spec, paths)| (spec.title.to_owned(), paths))
        .collect();
    let agent = Scripted {
        rig: &rig,
        answers,
        seen: Mutex::new(Vec::new()),
    };
    let report = ProbeCases {
        cases: &set,
        agent: &agent,
    }
    .run(&ProbeRun {
        model: MODEL.to_owned(),
        probed_on: Date::parse("2026-12-23").expect("a date"),
        job_cap_micro_usd: 1_000_000,
        set_cap_micro_usd: 3_000_000,
        only: None,
    })
    .unwrap_or_else(|e| panic!("the probe: {e}"));
    print!("probe: {}", report.render());
    let outcomes: Vec<(&str, ProbeOutcome)> = report
        .entries()
        .iter()
        .map(|e| (e.id.as_str(), e.outcome))
        .collect();
    assert_eq!(outcomes.len(), 3, "{outcomes:?}");
    assert_eq!(
        outcomes[..2],
        [
            ("case-0001", ProbeOutcome::Probed { hit: true }),
            ("case-0002", ProbeOutcome::Probed { hit: false }),
        ]
    );
    assert_eq!(outcomes[2].0, "case-0003");
    assert!(
        matches!(
            outcomes[2].1,
            ProbeOutcome::Failed(ProbeFailure::Refused(_))
        ),
        "{outcomes:?}"
    );
    for entry in report.entries() {
        assert!(
            entry.charged_micro_usd > 0,
            "{}: charged",
            entry.id.as_str()
        );
        assert!(
            matches!(entry.transcript, Some(boneli_domain::Transcript::Stored(_))),
            "{}: {:?}",
            entry.id.as_str(),
            entry.transcript
        );
    }

    // What each job saw: the request file is the ticket only, under the
    // neutral key; neither it nor the first request's messages hold a
    // value of the hidden part, and the first request holds no case id,
    // truth path, oracle path or later commit anywhere; every request
    // offers `Read` and the structured output only, under the exact id,
    // and the job's usage names that id.
    let seen = agent.seen.lock().unwrap_or_else(PoisonError::into_inner);
    assert_eq!(seen.len(), 3);
    for ((request, job), spec) in seen.iter().zip(&probed) {
        assert_eq!(request.ticket.key, "CASE-1", "{}", spec.id);
        assert_eq!(request.ticket.title, spec.title, "{}", spec.id);
        let file = guess_request_json(request);
        let results: Vec<&(String, bool, String)> = job.results.iter().collect();
        assert_eq!(results.len(), 1, "{}: {results:?}", spec.id);
        assert!(!results[0].1, "{}: the read failed", spec.id);
        assert!(
            results[0].2.contains(&file),
            "{}: the request file as read: {}",
            spec.id,
            results[0].2
        );
        let messages = first_messages(job);
        let hidden = spec.hidden(&repo);
        for value in &hidden {
            assert!(
                !file.contains(value.as_str()),
                "{}: the request file",
                spec.id
            );
            assert!(
                !messages.contains(value.as_str()),
                "{}: the first request's messages",
                spec.id
            );
        }
        let first = &job.bodies[0];
        for value in [
            spec.id,
            spec.name,
            spec.truth.0,
            spec.truth.2,
            spec.oracle_path,
            spec.canary,
            repo.later.as_str(),
        ] {
            assert!(!first.contains(value), "{}: the first request", spec.id);
        }
        for value in [&job.playbook.system, &job.playbook.task] {
            assert!(
                !file.contains(value.as_str()),
                "{}: a playbook text",
                spec.id
            );
        }
        for tools in &job.tools {
            let mut names = tools.clone();
            names.sort();
            assert_eq!(names, ["Read", "StructuredOutput"], "{}", spec.id);
        }
        assert!(
            job.models.iter().all(|m| m == MODEL),
            "{}: {:?}",
            spec.id,
            job.models
        );
        let record = job.record.as_ref().expect("a record");
        let keys: Vec<&str> = record
            .model_usage
            .iter()
            .map(|u| u.model.as_str())
            .collect();
        println!(
            "probe: {} num_turns {:?}, modelUsage {keys:?}, charged {} µUSD",
            spec.id, record.num_turns, record.charged_micro_usd
        );
        // The exact id alone (ADR-115, D6): a second key fails the job.
        assert_eq!(keys, [MODEL], "{}", spec.id);
    }
    // Two cases with equal visible parts would give equal requests: these
    // three differ only by their tickets.
    assert!(
        seen.iter()
            .all(|(r, _)| r.ticket.key == seen[0].0.ticket.key)
    );
    let first_request = seen[0].0.clone();
    drop(seen);

    // The records as the set reads them back: a hit and a miss of the
    // model, none for the refused guess, and no stamp changed (ADR-115,
    // D3).
    for (k, case) in PROBED.iter().enumerate() {
        let read = set.read(&id(case)).expect("read");
        assert_eq!(read.stamp, stamps[k], "{case}: the stamp");
        let hits: Vec<bool> = read
            .probes
            .iter()
            .filter(|p| p.model() == MODEL)
            .map(|p| p.hit())
            .collect();
        let expected: &[bool] = match k {
            0 => &[true],
            1 => &[false],
            _ => &[],
        };
        assert_eq!(hits, expected, "{case}: the records");
    }

    // D5 on the pinned binary: claude resolves an alias before it asks,
    // so the usage names another id and the job fails.
    let (answer, alias) = probe_job(&rig, "alias", "haiku", &["lib/sum.js"], &first_request);
    println!("probe: alias haiku asked as {:?}", alias.models);
    let failure = answer.expect_err("an alias is no exact id");
    assert!(
        failure
            .detail()
            .contains("modelUsage does not name the configured model"),
        "{failure:?}"
    );
    assert!(failure.cost_micro_usd() > 0);
    assert!(
        alias.models.iter().all(|m| m != "haiku"),
        "{:?}",
        alias.models
    );

    // A measured round of the model reads the records: case-0001 is
    // contaminated, the others count no calibration.
    let round = Round {
        label: String::from("probe fixture"),
        agent: RoundAgent::Measured,
        model: MODEL.to_owned(),
        cutoff: Some(Date::parse("2025-06-01").expect("a date")),
        budget: Budget {
            cost_micro_usd: 1_000_000,
            duration_ms: 86_400_000,
        },
        patch_limits: PatchLimits::DEFAULT,
        calibration: None,
    };
    let git = MemoryGit::default();
    let bench = RunBench {
        cases: &set,
        git: &git,
        rigs: &NoRigs,
        events: &MemoryEventStore::new(),
        evidence: &MemoryEvidence::new(),
        clock: &StepClock::new(1_000, 10),
        ids: &SequentialIds::new(),
    }
    .run(&round)
    .unwrap_or_else(|e| panic!("the measured round: {e}"));
    let text = bench.aggregate().render();
    print!("{text}");
    assert_eq!(excluded(&bench, "case-0001"), Exclusion::Contaminated);
    assert_eq!(excluded(&bench, "case-0002"), Exclusion::Uncalibrated);
    assert_eq!(excluded(&bench, "case-0003"), Exclusion::Uncalibrated);
    assert!(
        text.contains("contamination set A 1 hit of 1 probed of 1 cases\n"),
        "{text}"
    );
    assert!(
        text.contains("contamination set B 0 hit of 1 probed of 2 cases\n"),
        "{text}"
    );
}
