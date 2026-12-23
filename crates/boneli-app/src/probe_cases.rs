//! `ProbeCases`: the contamination probe over a case set (ADR-100, D8;
//! ADR-115, D4).
//!
//! Before any read, `ProbeCases` refuses the run's own values (the
//! model rule, a job cap of 0 or over the set cap) and a run whose model
//! is not the agent's own ([`ContaminationAgent::model`]), so a record
//! names the model its job ran under. Then, for each case id, in
//! ascending order (or the one case a run names), it:
//!
//! 1. reads the case through [`Cases::read`]: a stale case is skipped
//!    ([`ProbeSkip::Stale`]) and any other error ends the run; a case
//!    without a build record is skipped ([`ProbeSkip::NotBuilt`]): only a
//!    built, current case's truth was checked against its base, and a
//!    truth path with a typo would make every guess a miss;
//! 2. skips a case that holds a record of the run's model, the author's
//!    or one written, each judged against the current truth on the read
//!    ([`ProbeSkip::AlreadyProbed`]);
//! 3. starts a job only when the set's charges so far plus the job cap
//!    stay within the set cap; otherwise this case and every later one are
//!    [`ProbeSkip::OverBudget`], with no call;
//! 4. asks the agent with a request made from the visible part alone
//!    ([`guess_request`]) and charges what the job reports, a failed
//!    job's cost included;
//! 5. judges the guess by the domain's rule
//!    ([`judge_guess`](boneli_domain::judge_guess)): a refusal is a failed
//!    probe and writes nothing (no path of it names a truth path, since a
//!    hit is judged first); a hit, its paths as a record holds them
//!    ([`recorded_paths`](boneli_domain::recorded_paths)), or a miss is
//!    written as the case's
//!    record of the model through [`Cases::write_probe`] with the stamp
//!    the case was read at, against the truth and the case's upstream
//!    name; a write that gives a skip keeps the judgement as
//!    [`ProbeOutcome::Unwritten`], so a hit the run saw is reported.
//!
//! [`ProbeReport::render`] prints counts only; the report's entries name
//! each case and the paths its model guessed, for the operator alone.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use boneli_domain::{
    CaseError, CaseId, Date, GuessPathProblem, GuessRefusal, Probe, Transcript, Visible,
    judge_guess, recorded_paths,
};

use crate::cases::{Case, Cases, CasesError, probe_model_problem};
use crate::contamination::{ContaminationAgent, GuessRequest};
use crate::run_bench::neutral_key;

/// The probe job's request for a case: its ticket under the key
/// `CASE-1`, never the case id, and nothing else. It takes the visible
/// part alone, so nothing of the hidden part can reach it: two cases with
/// equal visible parts give equal requests.
pub fn guess_request(visible: &Visible) -> GuessRequest {
    let mut ticket = visible.ticket().clone();
    ticket.key = neutral_key(0);
    GuessRequest { ticket }
}

/// One probe run over a case set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeRun {
    /// The model, as the records name it: the exact model id the job runs
    /// under (ADR-115, D5), held to `probe_model_problem`.
    pub model: String,
    /// The day the records name.
    pub probed_on: Date,
    /// The most one job may cost, in micro-USD, from 1: the budget rule's
    /// unit, the cap the agent's adapter is configured with.
    pub job_cap_micro_usd: u64,
    /// The most the run may charge before it starts no further job, in
    /// micro-USD, at least the job cap.
    pub set_cap_micro_usd: u64,
    /// One case to probe instead of every case of the set.
    pub only: Option<CaseId>,
}

/// Why a case got no call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeSkip {
    /// It has no build record.
    NotBuilt,
    /// A source changed since its build, or between its read and the
    /// record's write.
    Stale,
    /// It holds a record of the run's model, or one was written while its
    /// job ran.
    AlreadyProbed,
    /// The set cap leaves no room for another job.
    OverBudget,
}

/// Why a probe failed: no record is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeFailure {
    /// The job failed.
    Job,
    /// The guess is no list of paths the rule can judge.
    Refused(GuessRefusal),
}

/// What became of one case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// A record was written: a hit or a miss.
    Probed {
        /// Whether a guessed path is a truth path.
        hit: bool,
    },
    /// The guess was judged, but the write gave a skip (ADR-115, D4,
    /// step 5): a record of the model was written while the job ran
    /// (`AlreadyProbed`: the kept record is a hit when this one was, as a
    /// hit replaces a miss), a source changed (`Stale`) or the build
    /// record went (`NotBuilt`), so this judgement is not the record.
    /// Kept so the operator sees a hit the run observed.
    Unwritten {
        /// Whether a guessed path is a truth path.
        hit: bool,
        /// What the write gave.
        why: ProbeSkip,
    },
    /// The probe failed and wrote nothing.
    Failed(ProbeFailure),
    /// The case got no call.
    Skipped(ProbeSkip),
}

/// One case of a run, for the operator: it names the case and what its
/// model guessed, so it is never published.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeEntry {
    /// The case.
    pub id: CaseId,
    /// What became of it.
    pub outcome: ProbeOutcome,
    /// What its job cost, in micro-USD; 0 for a case with no call.
    pub charged_micro_usd: u64,
    /// The paths the model gave, as given; empty with no answer.
    pub paths: Vec<String>,
    /// The job's transcript, `None` for a case with no call.
    pub transcript: Option<Transcript>,
}

/// A run's result: each case in the order probed, and the total charged.
/// Only [`ProbeReport::render`] may be published.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeReport {
    entries: Vec<ProbeEntry>,
    charged_micro_usd: u64,
}

impl ProbeReport {
    /// Each case of the run, ascending.
    pub fn entries(&self) -> &[ProbeEntry] {
        &self.entries
    }

    /// What the run charged, in micro-USD, saturating.
    pub fn charged_micro_usd(&self) -> u64 {
        self.charged_micro_usd
    }

    /// Counts only: cases, written hits and misses, unwritten hits and
    /// misses, failed jobs, refused guesses, each skip, and the total
    /// charged. No id, path or model. Each case counts once.
    pub fn render(&self) -> String {
        let count = |want: fn(&ProbeOutcome) -> bool| {
            self.entries.iter().filter(|e| want(&e.outcome)).count()
        };
        format!(
            "probe cases {} hit {} miss {} unwritten-hit {} unwritten-miss {} \
             failed-job {} refused {} not-built {} stale {} already-probed {} \
             over-budget {} charged-micro-usd {}\n",
            self.entries.len(),
            count(|o| *o == ProbeOutcome::Probed { hit: true }),
            count(|o| *o == ProbeOutcome::Probed { hit: false }),
            count(|o| matches!(o, ProbeOutcome::Unwritten { hit: true, .. })),
            count(|o| matches!(o, ProbeOutcome::Unwritten { hit: false, .. })),
            count(|o| *o == ProbeOutcome::Failed(ProbeFailure::Job)),
            count(|o| matches!(o, ProbeOutcome::Failed(ProbeFailure::Refused(_)))),
            count(|o| *o == ProbeOutcome::Skipped(ProbeSkip::NotBuilt)),
            count(|o| *o == ProbeOutcome::Skipped(ProbeSkip::Stale)),
            count(|o| *o == ProbeOutcome::Skipped(ProbeSkip::AlreadyProbed)),
            count(|o| *o == ProbeOutcome::Skipped(ProbeSkip::OverBudget)),
            self.charged_micro_usd,
        )
    }
}

/// Why a run did not complete. A refusal of the run's own values comes
/// before any read; a `Cases` error names a case and a key, never a
/// hidden value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeCasesError {
    /// The model fails `probe_model_problem`; the reason.
    Model(&'static str),
    /// The run's model is not the model the probe job runs under
    /// ([`ContaminationAgent::model`]), byte for byte.
    AgentModel,
    /// The job cap is 0.
    ZeroJobCap,
    /// The job cap is over the set cap.
    JobCapOverSetCap,
    /// The run names a case the set lacks.
    UnknownId(CaseId),
    /// The case set failed.
    Cases(CasesError),
}

impl fmt::Display for ProbeCasesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProbeCasesError::Model(detail) => write!(f, "probe model: {detail}"),
            ProbeCasesError::AgentModel => {
                write!(f, "probe model: not the model the probe job runs under")
            }
            ProbeCasesError::ZeroJobCap => write!(f, "probe job cap: 0"),
            ProbeCasesError::JobCapOverSetCap => {
                write!(f, "probe job cap: over the set cap")
            }
            ProbeCasesError::UnknownId(id) => {
                write!(f, "case {}: not in the set", id.as_str())
            }
            ProbeCasesError::Cases(error) => write!(f, "{error}"),
        }
    }
}

/// The contamination probe over a case set.
pub struct ProbeCases<'a> {
    /// The case set.
    pub cases: &'a dyn Cases,
    /// The probe job.
    pub agent: &'a dyn ContaminationAgent,
}

/// A failed guess's refusal of a record's path: the rule the domain's
/// record constructor names, as the guess rule's.
fn record_refusal(error: CaseError) -> Option<GuessRefusal> {
    match error {
        CaseError::ProbePath { index, problem } => Some(GuessRefusal::Path {
            index,
            problem: GuessPathProblem::Rule(problem),
        }),
        _ => None,
    }
}

impl ProbeCases<'_> {
    /// Runs `run` over the set (or its one case).
    pub fn run(&self, run: &ProbeRun) -> Result<ProbeReport, ProbeCasesError> {
        if let Some(detail) = probe_model_problem(&run.model) {
            return Err(ProbeCasesError::Model(detail));
        }
        if run.job_cap_micro_usd == 0 {
            return Err(ProbeCasesError::ZeroJobCap);
        }
        if run.job_cap_micro_usd > run.set_cap_micro_usd {
            return Err(ProbeCasesError::JobCapOverSetCap);
        }
        // A record names the run's model, so the job must run under it:
        // a root that hands the run one model and the job another would
        // write the second's answers as records of the first (review run
        // 1 of #360 part 2).
        if self.agent.model() != run.model {
            return Err(ProbeCasesError::AgentModel);
        }
        let mut ids = self.cases.ids().map_err(ProbeCasesError::Cases)?;
        if let Some(only) = &run.only {
            if !ids.contains(only) {
                return Err(ProbeCasesError::UnknownId(only.clone()));
            }
            ids = alloc::vec![only.clone()];
        }
        let mut entries = Vec::new();
        let mut charged: u64 = 0;
        let mut over = false;
        for id in ids {
            let mut entry = ProbeEntry {
                id: id.clone(),
                outcome: ProbeOutcome::Skipped(ProbeSkip::OverBudget),
                charged_micro_usd: 0,
                paths: Vec::new(),
                transcript: None,
            };
            if !over {
                self.probe(run, &id, &mut charged, &mut over, &mut entry)?;
            }
            entries.push(entry);
        }
        Ok(ProbeReport {
            entries,
            charged_micro_usd: charged,
        })
    }

    /// Steps 1 to 5 for one case, into `entry`.
    fn probe(
        &self,
        run: &ProbeRun,
        id: &CaseId,
        charged: &mut u64,
        over: &mut bool,
        entry: &mut ProbeEntry,
    ) -> Result<(), ProbeCasesError> {
        let skip = |entry: &mut ProbeEntry, why| entry.outcome = ProbeOutcome::Skipped(why);
        let case = match self.cases.read(id) {
            Ok(case) => case,
            Err(CasesError::Stale(_)) => {
                skip(entry, ProbeSkip::Stale);
                return Ok(());
            }
            Err(error) => return Err(ProbeCasesError::Cases(error)),
        };
        if case.built.is_none() {
            skip(entry, ProbeSkip::NotBuilt);
            return Ok(());
        }
        if has_record(&case, &run.model) {
            skip(entry, ProbeSkip::AlreadyProbed);
            return Ok(());
        }
        let room = charged
            .checked_add(run.job_cap_micro_usd)
            .is_some_and(|sum| sum <= run.set_cap_micro_usd);
        if !room {
            *over = true;
            skip(entry, ProbeSkip::OverBudget);
            return Ok(());
        }
        let report = match self.agent.guess_paths(&guess_request(&case.visible)) {
            Ok(report) => report,
            Err(failure) => {
                *charged = charged.saturating_add(failure.cost_micro_usd());
                entry.charged_micro_usd = failure.cost_micro_usd();
                entry.transcript = Some(failure.transcript().clone());
                entry.outcome = ProbeOutcome::Failed(ProbeFailure::Job);
                return Ok(());
            }
        };
        *charged = charged.saturating_add(report.cost_micro_usd);
        entry.charged_micro_usd = report.cost_micro_usd;
        entry.transcript = Some(report.transcript);
        entry.paths = report.paths;
        let upstream = case.source.upstream.as_deref();
        let hit = match judge_guess(&entry.paths, case.hidden.truth(), upstream) {
            Ok(hit) => hit,
            Err(refusal) => {
                entry.outcome = ProbeOutcome::Failed(ProbeFailure::Refused(refusal));
                return Ok(());
            }
        };
        // A hit's record keeps what a record holds (ADR-115, D2); a miss
        // passed every per-path rule, so it keeps the paths as given.
        let kept = if hit {
            recorded_paths(&entry.paths, case.hidden.truth(), upstream)
        } else {
            entry.paths.clone()
        };
        let probe = match Probe::new(&run.model, run.probed_on, kept, hit) {
            Ok(probe) => probe,
            Err(error) => match record_refusal(error) {
                Some(refusal) => {
                    entry.outcome = ProbeOutcome::Failed(ProbeFailure::Refused(refusal));
                    return Ok(());
                }
                // The model passed `probe_model_problem`, so it is not
                // blank and `Probe::new` has no other refusal.
                None => return Err(ProbeCasesError::Model("blank")),
            },
        };
        let unwritten = |why| ProbeOutcome::Unwritten { hit, why };
        entry.outcome = match self.cases.write_probe(id, &case.stamp, &probe) {
            Ok(()) => ProbeOutcome::Probed { hit },
            Err(CasesError::AlreadyProbed(_)) => unwritten(ProbeSkip::AlreadyProbed),
            Err(CasesError::Stale(_)) => unwritten(ProbeSkip::Stale),
            Err(CasesError::NotBuilt(_)) => unwritten(ProbeSkip::NotBuilt),
            Err(error) => return Err(ProbeCasesError::Cases(error)),
        };
        Ok(())
    }
}

/// Whether `case` holds a record of `model`, the author's or a written
/// one, byte for byte.
fn has_record(case: &Case, model: &str) -> bool {
    case.hidden
        .probes()
        .iter()
        .chain(case.probes.iter())
        .any(|p| p.model() == model)
}
