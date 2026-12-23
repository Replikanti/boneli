//! The `ProbeCases` corpus (ADR-100, D8; ADR-115): invented cases on the
//! in-memory adapters, built by a record written straight into the set
//! (the probe reads a build record, it never makes one), and runs of the
//! contamination probe over them with a scripted agent. [`render`] prints
//! every played scenario and every `ProbeCasesError`, which the replay
//! gate compares across processes. Every case here is invented; none is a
//! real benchmark case.

use std::fmt::Write as _;

use boneli_app::contract::cases::every_built;
use boneli_app::{
    Cases, CasesError, GuessReport, ProbeCases, ProbeCasesError, ProbeRun, ProbeText,
};
use boneli_domain::{Date, Transcript};
use boneli_memory::{MemoryCase, MemoryCases, MemoryContaminationAgent, Response, ScriptedFailure};

use crate::case_app::{INJECTED, REAL, case_id, injected_case, real_case};

/// The model every scenario probes with.
pub const MODEL: &str = "model-x-2027-01-01";

/// The day the records name.
pub const PROBED_ON: &str = "2027-04-01";

/// A case without a build record.
pub const UNBUILT: &str = "case-0003";

/// A case edited since its build.
pub const EDITED: &str = "case-0004";

/// The last case of the set, built.
pub const LAST: &str = "case-0005";

/// The real case under `name`, with its id.
fn real_as(name: &str) -> MemoryCase {
    let mut case = real_case();
    case.text.id = String::from(name);
    case
}

/// The set the scenarios probe: [`REAL`] and [`INJECTED`] built, then
/// [`UNBUILT`], [`EDITED`] (built, then its title edited) and [`LAST`]
/// (built), in ascending order.
pub fn probe_set() -> MemoryCases {
    probe_set_with(|_, _| {})
}

/// [`probe_set`] with `change` made to each case before it is built.
pub fn probe_set_with(change: impl Fn(&str, &mut MemoryCase)) -> MemoryCases {
    let cases = MemoryCases::new();
    for (name, mut case) in [
        (REAL, real_case()),
        (INJECTED, injected_case()),
        (UNBUILT, real_as(UNBUILT)),
        (EDITED, real_as(EDITED)),
        (LAST, real_as(LAST)),
    ] {
        change(name, &mut case);
        cases.put(name, case);
    }
    for name in [REAL, INJECTED, EDITED, LAST] {
        build(&cases, name);
    }
    cases.update(EDITED, |c| c.text.title.push_str(" (edited)"));
    cases
}

/// Writes the first build record of the contract suite for `name`.
pub fn build(cases: &MemoryCases, name: &str) {
    let id = case_id(name);
    let stamp = cases
        .read(&id)
        .unwrap_or_else(|e| panic!("{name} reads: {e:?}"))
        .stamp;
    let built = every_built()
        .unwrap_or_else(|v| panic!("the suite's build records: {v:?}"))
        .remove(0);
    cases
        .write_built(&id, &stamp, &built)
        .unwrap_or_else(|e| panic!("{name} builds: {e:?}"));
}

/// A guess of `paths` that cost `cost` micro-USD.
pub fn guess(paths: &[&str], cost: u64) -> Response<GuessReport> {
    Response::Answer(GuessReport {
        paths: paths.iter().map(|p| String::from(*p)).collect(),
        cost_micro_usd: cost,
        transcript: Transcript::NotProduced,
    })
}

/// A failed job that cost `cost` micro-USD.
pub fn failed(cost: u64) -> Response<GuessReport> {
    Response::Fail(ScriptedFailure {
        error_output: String::from("the job stopped"),
        status: String::from("exit status 1"),
        cost_micro_usd: cost,
        transcript: Transcript::NotRun,
    })
}

/// A run of [`MODEL`] on [`PROBED_ON`] with these caps over every case.
pub fn run_of(job: u64, set: u64) -> ProbeRun {
    ProbeRun {
        model: String::from(MODEL),
        probed_on: Date::parse(PROBED_ON).unwrap_or_else(|e| panic!("{PROBED_ON}: {e:?}")),
        job_cap_micro_usd: job,
        set_cap_micro_usd: set,
        only: None,
    }
}

/// One scenario: a set, the agent's answers, the run.
pub struct ProbeScenario {
    /// Its name in the rendering.
    pub name: &'static str,
    /// The case set.
    pub cases: MemoryCases,
    /// The agent's answers, in order.
    pub answers: Vec<Response<GuessReport>>,
    /// The run.
    pub run: ProbeRun,
}

/// What a scenario played to: the run's result, the agent's requests and
/// each case's records afterwards.
pub struct Played {
    /// The run's result.
    pub result: Result<boneli_app::ProbeReport, ProbeCasesError>,
    /// Every request the agent got.
    pub requests: Vec<boneli_app::GuessRequest>,
    /// Each case's read afterwards: its records, or the error.
    pub after: Vec<(String, Result<Vec<boneli_domain::Probe>, CasesError>)>,
}

/// Plays `scenario`.
pub fn play(scenario: &ProbeScenario) -> Played {
    let agent = MemoryContaminationAgent::new(&scenario.run.model, scenario.answers.clone());
    let result = ProbeCases {
        cases: &scenario.cases,
        agent: &agent,
    }
    .run(&scenario.run);
    let after = scenario
        .cases
        .ids()
        .unwrap_or_default()
        .into_iter()
        .map(|id| {
            let read = scenario.cases.read(&id).map(|c| c.probes);
            (String::from(id.as_str()), read)
        })
        .collect();
    Played {
        result,
        requests: agent.requests(),
        after,
    }
}

/// The corpus.
pub fn scenarios() -> Vec<ProbeScenario> {
    let mut all = Vec::new();
    // Every outcome once: a hit on the real case, a miss on the injected
    // one, an unbuilt and an edited case skipped with no call, and a line
    // suffix of the truth path refused on the last.
    all.push(ProbeScenario {
        name: "every-outcome",
        cases: probe_set(),
        answers: vec![
            guess(&["lib/other.js", "lib/sum.js"], 700),
            guess(&["lib/cart.js"], 600),
            guess(&["lib/sum.js:4"], 500),
        ],
        run: run_of(1_000, 10_000),
    });
    // The set cap: two jobs of a cap of 1,000 fit 2,500, a third does
    // not, and every later case is over budget with no read.
    all.push(ProbeScenario {
        name: "set-cap",
        cases: probe_set(),
        answers: vec![guess(&["lib/sum.js"], 1_000), failed(1_000)],
        run: run_of(1_000, 2_500),
    });
    // A failed job and an empty answer: no record, both charged.
    all.push(ProbeScenario {
        name: "failed-and-empty",
        cases: probe_set(),
        answers: vec![failed(300), guess(&[], 200), guess(&["lib/sum.js"], 100)],
        run: run_of(1_000, 10_000),
    });
    // One case by `only`.
    let mut only = run_of(1_000, 10_000);
    only.only = Some(case_id(INJECTED));
    all.push(ProbeScenario {
        name: "only-one-case",
        cases: probe_set(),
        answers: vec![guess(&["lib/sum.js"], 400)],
        run: only,
    });
    // The author's record of the model skips the real case; another
    // model's and the model in other ASCII case do not count.
    let authored = probe_set_with(|name, c| {
        let (model, path, hit) = match name {
            REAL => (String::from(MODEL), "lib/cart.js", false),
            INJECTED => (MODEL.to_uppercase(), "lib/sum.js", true),
            _ => return,
        };
        c.text.probes = vec![ProbeText {
            model,
            probed_on: String::from(PROBED_ON),
            paths: vec![String::from(path)],
            hit,
        }];
    });
    all.push(ProbeScenario {
        name: "author-record-skips",
        cases: authored,
        answers: vec![guess(&["lib/cart.js"], 100), guess(&["lib/cart.js"], 100)],
        run: run_of(1_000, 10_000),
    });
    // The run's own values, refused before any read.
    let mut blank = run_of(1_000, 10_000);
    blank.model = String::from(" ");
    all.push(ProbeScenario {
        name: "blank-model",
        cases: probe_set(),
        answers: Vec::new(),
        run: blank,
    });
    all.push(ProbeScenario {
        name: "zero-job-cap",
        cases: probe_set(),
        answers: Vec::new(),
        run: run_of(0, 10_000),
    });
    all.push(ProbeScenario {
        name: "job-over-set",
        cases: probe_set(),
        answers: Vec::new(),
        run: run_of(10_001, 10_000),
    });
    let mut unknown = run_of(1_000, 10_000);
    unknown.only = Some(case_id("case-0099"));
    all.push(ProbeScenario {
        name: "unknown-only",
        cases: probe_set(),
        answers: Vec::new(),
        run: unknown,
    });
    all
}

/// Every `ProbeCasesError` variant, each listed by the one before it in an
/// exhaustive match, so a new variant does not compile until it is here.
pub fn every_probe_cases_error() -> Vec<ProbeCasesError> {
    let mut all = Vec::new();
    let mut next = Some(ProbeCasesError::Model("blank"));
    while let Some(error) = next {
        next = match &error {
            ProbeCasesError::Model(_) => Some(ProbeCasesError::AgentModel),
            ProbeCasesError::AgentModel => Some(ProbeCasesError::ZeroJobCap),
            ProbeCasesError::ZeroJobCap => Some(ProbeCasesError::JobCapOverSetCap),
            ProbeCasesError::JobCapOverSetCap => {
                Some(ProbeCasesError::UnknownId(case_id("case-0099")))
            }
            ProbeCasesError::UnknownId(_) => {
                Some(ProbeCasesError::Cases(CasesError::Stale(case_id(REAL))))
            }
            ProbeCasesError::Cases(_) => None,
        };
        all.push(error);
    }
    all
}

/// For each scenario: `probe-scenario <name>`, the pretty `Debug` of its
/// result, the rendered counts or the error's `Display`, the requests and
/// each case's records afterwards; then `probe-error` and the `Display`
/// and `Debug` of every `ProbeCasesError`.
pub fn render(scenarios: &[ProbeScenario]) -> String {
    let mut out = String::new();
    // Writing to a String cannot fail.
    for scenario in scenarios {
        let played = play(scenario);
        let _ = writeln!(out, "probe-scenario {}", scenario.name);
        let _ = writeln!(out, "{:#?}", played.result);
        match &played.result {
            Ok(report) => out.push_str(&report.render()),
            Err(error) => {
                let _ = writeln!(out, "{error}");
            }
        }
        let _ = writeln!(out, "{:#?}", played.requests);
        let _ = writeln!(out, "{:#?}", played.after);
    }
    for error in every_probe_cases_error() {
        let _ = writeln!(out, "probe-error {error}\n{error:#?}");
    }
    out
}
