//! The contamination probe's use case on the in-memory adapters
//! (ADR-100, D8; ADR-115, D4): the edge cases of #360's plan.

use std::cell::Cell;

use boneli_app::{
    Built, Case, Cases, CasesError, GuessReport, ProbeCases, ProbeCasesError, ProbeFailure,
    ProbeOutcome, ProbeReport, ProbeRun, ProbeSkip, SourceStamp, guess_request,
};
use boneli_domain::{CaseId, GuessRefusal, Probe, Visible};
use boneli_memory::{MemoryCases, MemoryContaminationAgent, Response};
use boneli_replay_check::case_app::{INJECTED, REAL, case_id, real_case};
use boneli_replay_check::probe_app::{
    EDITED, LAST, MODEL, UNBUILT, build, failed, guess, probe_set, probe_set_with, run_of,
};

/// What [`Watched`] runs before the first probe write.
type Hook<'a> = Box<dyn FnOnce(&MemoryCases) + 'a>;

/// A case set that counts its reads and runs `before_write` once before
/// the first probe write it passes on.
struct Watched<'a> {
    inner: &'a MemoryCases,
    reads: Cell<usize>,
    before_write: Cell<Option<Hook<'a>>>,
}

impl<'a> Watched<'a> {
    fn new(inner: &'a MemoryCases) -> Watched<'a> {
        Watched {
            inner,
            reads: Cell::new(0),
            before_write: Cell::new(None),
        }
    }
}

impl Cases for Watched<'_> {
    fn ids(&self) -> Result<Vec<CaseId>, CasesError> {
        self.inner.ids()
    }
    fn read(&self, id: &CaseId) -> Result<Case, CasesError> {
        self.reads.set(self.reads.get() + 1);
        self.inner.read(id)
    }
    fn write_built(
        &self,
        id: &CaseId,
        stamp: &SourceStamp,
        built: &Built,
    ) -> Result<(), CasesError> {
        self.inner.write_built(id, stamp, built)
    }
    fn write_probe(
        &self,
        id: &CaseId,
        stamp: &SourceStamp,
        probe: &Probe,
    ) -> Result<(), CasesError> {
        if let Some(hook) = self.before_write.take() {
            hook(self.inner);
        }
        self.inner.write_probe(id, stamp, probe)
    }
}

fn run(
    cases: &dyn Cases,
    answers: Vec<Response<GuessReport>>,
    run: &ProbeRun,
) -> (
    Result<ProbeReport, ProbeCasesError>,
    MemoryContaminationAgent,
) {
    let agent = MemoryContaminationAgent::new(answers);
    let result = ProbeCases {
        cases,
        agent: &agent,
    }
    .run(run);
    (result, agent)
}

fn outcomes(report: &ProbeReport) -> Vec<(&str, ProbeOutcome)> {
    report
        .entries()
        .iter()
        .map(|e| (e.id.as_str(), e.outcome))
        .collect()
}

fn records(cases: &MemoryCases, name: &str) -> Vec<Probe> {
    cases.read(&case_id(name)).expect("reads").probes
}

/// Five built, current cases, each the real one under its own id.
fn five_built() -> MemoryCases {
    probe_set_with(|_, _| {})
}

/// A set of `n` built real cases, `case-0001` up.
fn built_set(n: usize) -> MemoryCases {
    let cases = MemoryCases::new();
    for k in 1..=n {
        let name = format!("case-{k:04}");
        let mut case = real_case();
        case.text.id = name.clone();
        cases.put(&name, case);
        build(&cases, &name);
    }
    cases
}

/// An empty answer is a refused guess (`NoPaths`): no record, and its
/// job is charged.
#[test]
fn empty_answer_writes_no_record() {
    let cases = built_set(1);
    let (result, agent) = run(&cases, vec![guess(&[], 250)], &run_of(1_000, 10_000));
    let report = result.expect("runs");
    assert_eq!(
        outcomes(&report),
        [(
            "case-0001",
            ProbeOutcome::Failed(ProbeFailure::Refused(GuessRefusal::NoPaths))
        )]
    );
    assert_eq!(report.charged_micro_usd(), 250);
    assert_eq!(agent.requests().len(), 1);
    assert_eq!(records(&cases, "case-0001"), []);
}

/// The set cap: a job starts only when the charges so far plus the job
/// cap stay within it, equal included; once one cannot start, no later
/// case is called. A failed job's charge counts, and the sum never wraps.
#[test]
fn set_cap_is_inclusive_and_stops_later_cases() {
    let hits = |n: usize| (0..n).map(|_| guess(&["lib/sum.js"], 100_000)).collect();
    // 0, 100,000 and 200,000 start; 300,000 + 100,000 > 350,000.
    let cases = built_set(5);
    let (result, agent) = run(&cases, hits(5), &run_of(100_000, 350_000));
    let report = result.expect("runs");
    assert_eq!(agent.requests().len(), 3);
    assert_eq!(report.charged_micro_usd(), 300_000);
    let over = ProbeOutcome::Skipped(ProbeSkip::OverBudget);
    assert_eq!(
        outcomes(&report)[3..],
        [("case-0004", over), ("case-0005", over)]
    );
    assert!(
        report.render().contains(" over-budget 2 "),
        "{}",
        report.render()
    );
    // A sum equal to the set cap starts; one below it does not.
    for (set, calls) in [(300_000, 3), (299_999, 2)] {
        let (result, agent) = run(&built_set(5), hits(5), &run_of(100_000, set));
        assert_eq!(agent.requests().len(), calls, "{set}");
        assert_eq!(
            result.expect("runs").charged_micro_usd(),
            100_000 * calls as u64
        );
    }
    // A failed job counts its charge: the second job cost 250,000.
    let (result, agent) = run(
        &built_set(5),
        vec![
            guess(&["lib/sum.js"], 100_000),
            failed(250_000),
            guess(&["lib/sum.js"], 1),
        ],
        &run_of(100_000, 350_000),
    );
    assert_eq!(agent.requests().len(), 2);
    assert_eq!(result.expect("runs").charged_micro_usd(), 350_000);
    // Near u64::MAX: jobs at 0, 2^62 and 2^63 start, a fourth would pass
    // 2^64 and does not; a job that reports u64::MAX saturates the total.
    let quarter = 1u64 << 62;
    let (result, agent) = run(
        &built_set(5),
        (0..5).map(|_| guess(&["lib/sum.js"], quarter)).collect(),
        &run_of(quarter, u64::MAX),
    );
    assert_eq!(agent.requests().len(), 3);
    assert_eq!(result.expect("runs").charged_micro_usd(), 3 * quarter);
    let (result, agent) = run(
        &built_set(3),
        vec![failed(u64::MAX), guess(&["lib/sum.js"], 1)],
        &run_of(1, u64::MAX),
    );
    assert_eq!(agent.requests().len(), 1);
    assert_eq!(result.expect("runs").charged_micro_usd(), u64::MAX);
}

/// A record of the run's model skips the case with no call, the author's
/// or a written one; another model's does not, and models differ by
/// ASCII case.
#[test]
fn existing_record_of_the_model_skips_the_case() {
    let cases = built_set(3);
    let day = boneli_domain::Date::parse("2027-04-01").expect("date");
    let record = |model: &str| {
        Probe::new(model, day, vec![String::from("lib/cart.js")], false).expect("record")
    };
    let stamp = |name: &str| cases.read(&case_id(name)).expect("reads").stamp;
    cases
        .write_probe(&case_id("case-0001"), &stamp("case-0001"), &record(MODEL))
        .expect("written");
    cases
        .write_probe(
            &case_id("case-0002"),
            &stamp("case-0002"),
            &record("model-y"),
        )
        .expect("written");
    let upper = MODEL.to_uppercase();
    cases
        .write_probe(&case_id("case-0003"), &stamp("case-0003"), &record(&upper))
        .expect("written");
    let (result, agent) = run(
        &cases,
        vec![guess(&["lib/sum.js"], 10), guess(&["lib/sum.js"], 10)],
        &run_of(1_000, 10_000),
    );
    let report = result.expect("runs");
    let hit = ProbeOutcome::Probed { hit: true };
    assert_eq!(
        outcomes(&report),
        [
            ("case-0001", ProbeOutcome::Skipped(ProbeSkip::AlreadyProbed)),
            ("case-0002", hit),
            ("case-0003", hit),
        ]
    );
    assert_eq!(agent.requests().len(), 2);
    // A second run finds every record and calls nothing.
    let (result, agent) = run(&cases, Vec::new(), &run_of(1_000, 10_000));
    let skipped = ProbeOutcome::Skipped(ProbeSkip::AlreadyProbed);
    assert!(
        outcomes(&result.expect("runs"))
            .iter()
            .all(|(_, o)| *o == skipped)
    );
    assert_eq!(agent.requests(), []);
    // The author's record of the model skips too.
    let authored = probe_set_with(|name, c| {
        if name == REAL {
            c.text.probes = vec![boneli_app::ProbeText {
                model: String::from(MODEL),
                probed_on: String::from("2027-04-01"),
                paths: vec![String::from("lib/cart.js")],
                hit: false,
            }];
        }
    });
    let (result, _) = run(
        &authored,
        vec![guess(&["lib/sum.js"], 10), guess(&["lib/sum.js"], 10)],
        &run_of(1_000, 10_000),
    );
    assert_eq!(outcomes(&result.expect("runs"))[0], (REAL, skipped));
}

/// Only built, current cases are called: an unbuilt and an edited case
/// are skipped with no call, the set's first and last are probed, and an
/// `only` the set lacks is refused before any read or call.
#[test]
fn only_current_built_cases_are_probed() {
    let cases = probe_set();
    let (result, agent) = run(
        &cases,
        vec![
            guess(&["lib/sum.js"], 1),
            guess(&["lib/cart.js"], 1),
            guess(&["lib/sum.js"], 1),
        ],
        &run_of(1_000, 10_000),
    );
    assert_eq!(
        outcomes(&result.expect("runs")),
        [
            (REAL, ProbeOutcome::Probed { hit: true }),
            (INJECTED, ProbeOutcome::Probed { hit: false }),
            (UNBUILT, ProbeOutcome::Skipped(ProbeSkip::NotBuilt)),
            (EDITED, ProbeOutcome::Skipped(ProbeSkip::Stale)),
            (LAST, ProbeOutcome::Probed { hit: true }),
        ]
    );
    assert_eq!(agent.requests().len(), 3);
    assert_eq!(records(&cases, LAST).len(), 1);
    let watched = Watched::new(&cases);
    let mut unknown = run_of(1_000, 10_000);
    unknown.only = Some(case_id("case-0099"));
    let (result, agent) = run(&watched, vec![guess(&["lib/sum.js"], 1)], &unknown);
    assert_eq!(
        result,
        Err(ProbeCasesError::UnknownId(case_id("case-0099")))
    );
    assert_eq!((watched.reads.get(), agent.requests().len()), (0, 0));
}

/// The run's own values are refused before any read: a blank model, a
/// job cap of 0, a job cap over the set cap.
#[test]
fn run_values_are_refused_first() {
    let cases = five_built();
    let mut blank = run_of(1_000, 10_000);
    blank.model = String::from("\t");
    let mut long = run_of(1_000, 10_000);
    long.model = "m".repeat(129);
    for (bad, want) in [
        (blank, ProbeCasesError::Model("blank")),
        (long, ProbeCasesError::Model("longer than 128 bytes")),
        (run_of(0, 10_000), ProbeCasesError::ZeroJobCap),
        (run_of(10_001, 10_000), ProbeCasesError::JobCapOverSetCap),
    ] {
        let watched = Watched::new(&cases);
        let (result, agent) = run(&watched, vec![guess(&["lib/sum.js"], 1)], &bad);
        assert_eq!(result, Err(want));
        assert_eq!((watched.reads.get(), agent.requests().len()), (0, 0));
    }
    // A model of exactly 128 bytes runs.
    let mut edge = run_of(1_000, 10_000);
    edge.model = "m".repeat(128);
    edge.only = Some(case_id(REAL));
    let (result, _) = run(&cases, vec![guess(&["lib/sum.js"], 1)], &edge);
    assert!(result.is_ok(), "{result:?}");
}

/// Two writers of one model: the other writes its record while this
/// job runs, so this write is `AlreadyProbed` and the case keeps one
/// record; both jobs are charged.
#[test]
fn racing_writers_one_record() {
    let cases = built_set(1);
    let watched = Watched::new(&cases);
    let day = boneli_domain::Date::parse("2027-04-01").expect("date");
    watched
        .before_write
        .set(Some(Box::new(move |inner: &MemoryCases| {
            let id = case_id("case-0001");
            let stamp = inner.read(&id).expect("reads").stamp;
            let other =
                Probe::new(MODEL, day, vec![String::from("lib/cart.js")], false).expect("record");
            inner
                .write_probe(&id, &stamp, &other)
                .expect("the other writer");
        })));
    let (result, _) = run(
        &watched,
        vec![guess(&["lib/sum.js"], 40)],
        &run_of(1_000, 10_000),
    );
    let report = result.expect("runs");
    assert_eq!(
        outcomes(&report),
        [("case-0001", ProbeOutcome::Skipped(ProbeSkip::AlreadyProbed))]
    );
    assert_eq!(report.charged_micro_usd(), 40);
    let kept = records(&cases, "case-0001");
    assert_eq!(kept.len(), 1);
    assert!(!kept[0].hit(), "the other writer's record is kept");
}

/// An edit of the case between its read and the record's write: the
/// write is `Stale` and nothing is recorded.
#[test]
fn edit_during_the_probe_writes_nothing() {
    let cases = built_set(1);
    let watched = Watched::new(&cases);
    watched
        .before_write
        .set(Some(Box::new(|inner: &MemoryCases| {
            assert!(inner.update("case-0001", |c| c.text.title.push_str(" (edited)")));
        })));
    let (result, _) = run(
        &watched,
        vec![guess(&["lib/sum.js"], 40)],
        &run_of(1_000, 10_000),
    );
    let report = result.expect("runs");
    assert_eq!(
        outcomes(&report),
        [("case-0001", ProbeOutcome::Skipped(ProbeSkip::Stale))]
    );
    assert_eq!(report.charged_micro_usd(), 40);
    assert!(matches!(
        cases.read(&case_id("case-0001")),
        Err(CasesError::Stale(_))
    ));
}

/// The request comes from the ticket alone, under the key `CASE-1`: two
/// cases with equal tickets and different ids and hidden parts give
/// equal requests, which never hold the id.
#[test]
fn guess_request_depends_on_visible_only() {
    let cases = probe_set();
    let real = cases.read(&case_id(REAL)).expect("reads");
    let injected = cases.read(&case_id(INJECTED)).expect("reads");
    assert_ne!(real.hidden, injected.hidden);
    let other = Visible::new(
        case_id("case-0042"),
        real.visible.ticket().source,
        real.visible.ticket().title.clone(),
        real.visible.ticket().body.clone(),
        injected.visible.commit().clone(),
    )
    .expect("visible");
    let a = guess_request(&real.visible);
    let b = guess_request(&other);
    assert_eq!(a, b);
    assert_eq!(a.ticket.key, "CASE-1");
    let shown = format!("{a:?}");
    assert!(
        !shown.contains("case-0001") && !shown.contains("case-0042"),
        "{shown}"
    );
    // The use case sends exactly that request.
    let mut only = run_of(1_000, 10_000);
    only.only = Some(case_id(REAL));
    let (_, agent) = run(&cases, vec![guess(&["lib/sum.js"], 1)], &only);
    assert_eq!(agent.requests(), [a]);
}

/// A path the record rule refuses after the guess rule passed it cannot
/// occur: both are the citation rule; a refused guess is a failed probe
/// with its refusal kept for the operator.
#[test]
fn a_refused_guess_keeps_its_refusal_and_paths() {
    let cases = built_set(1);
    let (result, _) = run(
        &cases,
        vec![guess(&["lib/sum.js", "./lib/sum.js"], 5)],
        &run_of(1_000, 10_000),
    );
    let report = result.expect("runs");
    let entry = &report.entries()[0];
    assert!(matches!(
        entry.outcome,
        ProbeOutcome::Failed(ProbeFailure::Refused(GuessRefusal::Path { index: 1, .. }))
    ));
    assert_eq!(entry.paths, ["lib/sum.js", "./lib/sum.js"]);
    assert_eq!(records(&cases, "case-0001"), []);
    // The rendered report names no case, path or model.
    let text = report.render();
    for hidden in ["case-0001", "lib/sum.js", MODEL] {
        assert!(!text.contains(hidden), "{hidden} in {text}");
    }
}
