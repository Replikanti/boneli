//! The event corpus of the run state machine (ADR-002).
//!
//! This module is test data, compiled into the library because core crates
//! declare no features (ADR-001). The domain's unit tests fold every
//! scenario through [`fold`] and compare it with a test-only table of
//! expected results; the `boneli-replay-check` harness folds the same list in
//! two child processes and in its own, and compares the `Debug` output byte
//! for byte. That comparison is the gate for address leaks from the domain
//! (ADR-001, decision D1), so the corpus runs every error path: every
//! rejected (state, event) pair, every gate failure, every outcome, and an
//! overrun both set and unset. The patch check sits between `FixWritten`
//! and `FixVerified` (ADR-023, D1 and D8). Agent results name stored
//! transcripts `evidence/transcript-<job>`; the transcript scenarios run
//! the other three cases and the rule for a `JobFailed` that names one
//! where no model runs (ADR-069, D2).
//!
//! [`builds`] is the corpus of the environment build (ADR-072, D6), folded
//! by [`fold_build`] the same way: every outcome, every refusal that goes
//! back to the agent and every rejected (state, event) pair.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::num::NonZeroU32;

use crate::budget::{Budget, Usage};
use crate::build::{
    Build, BuildBudget, BuildId, BuildSource, BuildStage, EgressSummary, ExemptionRecord,
    SuitePlan, TrialResult, TrialStep,
};
use crate::build_event::{BuildCommand, BuildEvent, BuildEventKind, Proposal};
use crate::build_judge::{
    CodeCheck, CodeCheckOutcome, CrashCodes, DeclaredCheck, GuardArm, GuardLine, PlantCase,
    PlantObservation, PlantPod, PlantRun, PlantSelection, PlantedOutcome, ProbeObservation,
    ProbePod, ProbeRun,
};
use crate::command::RunCommand;
use crate::error::DomainError;
use crate::event::{EventKind, RunEvent, TriageVerdict};
use crate::gate::{
    CheckStatus, CitationStatus, CodeCheckFailure, CodeCheckStatus, FixChecks, Misses,
    NotConfiguredReason, PatchCheck, Sample, SwitchBasis, TestStatus, UnknownCause,
};
use crate::patch::{PatchLimits, PatchVerdict, PatchViolation, TestDisabling, UnreadablePath};
use crate::patch_path::ForbiddenClass;
use crate::run::{Run, Stage};
use crate::values::{
    Citation, CommitSha, EvidenceRef, ExitStatus, RunId, Ticket, TicketSource, Transcript,
};

/// One named event sequence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scenario {
    /// Unique, `[a-z0-9-]+`.
    pub name: &'static str,
    /// The run's limits.
    pub budget: Budget,
    /// The events, in order.
    pub events: Vec<RunEvent>,
}

/// The result of folding one scenario.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trace {
    /// One entry per event.
    pub entries: Vec<TraceEntry>,
    /// The run after the last event.
    pub run: Run,
}

/// What one event did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceEntry {
    /// What the run waited for before the event.
    pub expected: Option<EventKind>,
    /// The event's kind.
    pub got: EventKind,
    /// The commands, or the error; on an error the run stays as it was.
    pub result: Result<Vec<RunCommand>, DomainError>,
    /// The stage after the event.
    pub stage: Stage,
}

/// Folds a scenario: a new run with the scenario's budget, then every event
/// through [`Run::handle`]. An error is recorded in the trace and the run
/// keeps its state; only [`Run::new`] can fail the fold.
pub fn fold(scenario: &Scenario) -> Result<Trace, DomainError> {
    let mut run = Run::new(RunId::new(String::from(scenario.name)), scenario.budget)?;
    let mut entries = Vec::with_capacity(scenario.events.len());
    for event in &scenario.events {
        let expected = run.expects();
        let got = event.kind();
        let result = match run.clone().handle(event.clone()) {
            Ok((next, commands)) => {
                run = next;
                Ok(commands)
            }
            Err(error) => Err(error),
        };
        entries.push(TraceEntry {
            expected,
            got,
            result,
            stage: run.stage(),
        });
    }
    Ok(Trace { entries, run })
}

pub(crate) const BASE: &str = "0123456789abcdef0123456789abcdef01234567";
pub(crate) const OTHER_SHA: &str = "fedcba9876543210fedcba9876543210fedcba98";

/// The budget of every scenario that does not test the budget.
pub(crate) const BUDGET: Budget = Budget {
    cost_micro_usd: 1_000_000,
    duration_ms: 1_000_000,
};

/// The usage of every job in scenarios that do not test the budget.
pub(crate) const JOB: Usage = Usage {
    cost_micro_usd: 1_000,
    duration_ms: 100,
};

/// The patch check of the default path. The application charges it no
/// cost (ADR-023, D1); the corpus gives it no duration either, so the
/// totals of the other scenarios stay those of their six agent and
/// verifier jobs. `patch-check-over-budget` and `patch-refused-over-budget`
/// charge it.
pub(crate) const CHECK: Usage = Usage {
    cost_micro_usd: 0,
    duration_ms: 0,
};

pub(crate) const PULL_REQUEST: &str = "pull/101";
pub(crate) const COMMENT: &str = "issue-comment/55";
pub(crate) const FAILURE: &str = "sandbox exited with status 137";

pub(crate) fn usage(cost_micro_usd: u64, duration_ms: u64) -> Usage {
    Usage {
        cost_micro_usd,
        duration_ms,
    }
}

pub(crate) fn base() -> CommitSha {
    CommitSha::from_corpus(BASE)
}

pub(crate) fn ticket() -> Ticket {
    Ticket {
        source: TicketSource::GitHub,
        key: String::from("BUG-17"),
        title: String::from("Invoice total is one cent too high"),
        body: String::from("Invoices with three lines show a total one cent above the sum."),
    }
}

pub(crate) fn test_ref() -> EvidenceRef {
    EvidenceRef::from_corpus("evidence/reproduction-test")
}

pub(crate) fn analysis_ref() -> EvidenceRef {
    EvidenceRef::from_corpus("evidence/analysis")
}

pub(crate) fn diff_ref() -> EvidenceRef {
    EvidenceRef::from_corpus("evidence/fix-diff")
}

/// The stored transcripts of the four agent jobs.
pub(crate) fn triage_transcript() -> Transcript {
    Transcript::Stored(EvidenceRef::from_corpus("evidence/transcript-triage"))
}

pub(crate) fn reproduction_transcript() -> Transcript {
    Transcript::Stored(EvidenceRef::from_corpus("evidence/transcript-reproduction"))
}

pub(crate) fn root_cause_transcript() -> Transcript {
    Transcript::Stored(EvidenceRef::from_corpus("evidence/transcript-root-cause"))
}

pub(crate) fn fix_transcript() -> Transcript {
    Transcript::Stored(EvidenceRef::from_corpus("evidence/transcript-fix"))
}

pub(crate) fn citation(path: &str, line: u32) -> Citation {
    Citation {
        path: String::from(path),
        line,
        sha: base(),
        quote: String::from("total += line.amount + 1;"),
    }
}

pub(crate) fn citations() -> Vec<Citation> {
    vec![
        citation("src/invoice.rs", 42),
        citation("src/invoice.rs", 7),
    ]
}

pub(crate) fn passing_checks() -> FixChecks {
    FixChecks {
        reproduction_test: TestStatus::Passed,
        reproduction_test_unchanged: CheckStatus::Passed,
        previously_green_tests: CheckStatus::Passed,
        lint: CodeCheckStatus::Passed {
            places: NonZeroU32::MIN,
        },
        typecheck: CodeCheckStatus::Passed {
            places: NonZeroU32::MIN,
        },
    }
}

/// The check of the default path: the default limits and a passing
/// verdict of one file and two lines.
pub(crate) fn passed_check() -> PatchCheck {
    PatchCheck::Judged {
        limits: PatchLimits::DEFAULT,
        verdict: PatchVerdict::Pass { files: 1, lines: 2 },
    }
}

/// A refused fix: it edits CI configuration and removes a test.
pub(crate) fn refusal() -> Vec<PatchViolation> {
    vec![
        PatchViolation::Forbidden {
            index: 0,
            class: ForbiddenClass::Ci,
        },
        PatchViolation::DisablesTests {
            index: 1,
            reason: TestDisabling::TestsRemoved,
        },
    ]
}

pub(crate) fn refused_check() -> PatchCheck {
    PatchCheck::Judged {
        limits: PatchLimits::DEFAULT,
        verdict: PatchVerdict::Reject(refusal()),
    }
}

pub(crate) fn questions() -> Vec<String> {
    vec![
        String::from("Which invoice shows the wrong total?"),
        String::from("Which version runs in production?"),
    ]
}

fn received() -> RunEvent {
    RunEvent::TicketReceived {
        ticket: ticket(),
        base: base(),
    }
}

fn received_with(key: &str, title: &str) -> RunEvent {
    RunEvent::TicketReceived {
        ticket: Ticket {
            key: String::from(key),
            title: String::from(title),
            ..ticket()
        },
        base: base(),
    }
}

fn ready(usage: Usage) -> RunEvent {
    ready_t(usage, triage_transcript())
}

fn ready_t(usage: Usage, transcript: Transcript) -> RunEvent {
    RunEvent::TriageFinished {
        verdict: TriageVerdict::Ready,
        usage,
        transcript,
    }
}

fn needs(questions: Vec<String>, usage: Usage) -> RunEvent {
    needs_t(questions, usage, triage_transcript())
}

fn needs_t(questions: Vec<String>, usage: Usage, transcript: Transcript) -> RunEvent {
    RunEvent::TriageFinished {
        verdict: TriageVerdict::NeedsInformation { questions },
        usage,
        transcript,
    }
}

fn posted() -> RunEvent {
    posted_as(COMMENT)
}

fn posted_as(reference: &str) -> RunEvent {
    RunEvent::QuestionsPosted {
        reference: String::from(reference),
    }
}

fn written(usage: Usage) -> RunEvent {
    written_t(usage, reproduction_transcript())
}

fn written_t(usage: Usage, transcript: Transcript) -> RunEvent {
    RunEvent::ReproductionWritten {
        test: test_ref(),
        usage,
        transcript,
    }
}

fn checked(status: TestStatus, usage: Usage) -> RunEvent {
    RunEvent::ReproductionChecked { status, usage }
}

fn proposed(citations: Vec<Citation>, usage: Usage) -> RunEvent {
    proposed_t(citations, usage, root_cause_transcript())
}

fn proposed_t(citations: Vec<Citation>, usage: Usage, transcript: Transcript) -> RunEvent {
    RunEvent::RootCauseProposed {
        analysis: analysis_ref(),
        citations,
        usage,
        transcript,
    }
}

fn cited(results: Vec<CitationStatus>, usage: Usage) -> RunEvent {
    RunEvent::CitationsChecked { results, usage }
}

fn fixed(usage: Usage) -> RunEvent {
    fixed_t(usage, fix_transcript())
}

fn fixed_t(usage: Usage, transcript: Transcript) -> RunEvent {
    RunEvent::FixWritten {
        diff: diff_ref(),
        usage,
        transcript,
    }
}

fn patched(check: PatchCheck, usage: Usage) -> RunEvent {
    RunEvent::PatchChecked { check, usage }
}

fn verified(checks: FixChecks, usage: Usage) -> RunEvent {
    RunEvent::FixVerified { checks, usage }
}

fn opened() -> RunEvent {
    opened_as(PULL_REQUEST)
}

fn opened_as(reference: &str) -> RunEvent {
    RunEvent::PullRequestOpened {
        reference: String::from(reference),
    }
}

/// A failed job that ran no model: legal in every waiting state.
fn failed(usage: Usage) -> RunEvent {
    failed_t(usage, Transcript::NotRun)
}

fn failed_t(usage: Usage, transcript: Transcript) -> RunEvent {
    failed_with_t(FAILURE, usage, transcript)
}

fn failed_with(detail: &str, usage: Usage) -> RunEvent {
    failed_with_t(detail, usage, Transcript::NotRun)
}

fn failed_with_t(detail: &str, usage: Usage, transcript: Transcript) -> RunEvent {
    RunEvent::JobFailed {
        detail: String::from(detail),
        usage,
        transcript,
    }
}

/// The full path to `Delivered`, every job spending `each`; the patch check
/// spends [`CHECK`] and the verify job `verify`.
fn path(each: Usage, verify: Usage) -> Vec<RunEvent> {
    vec![
        received(),
        ready(each),
        written(each),
        checked(TestStatus::FailedOnAssertion, each),
        proposed(citations(), each),
        cited(
            vec![CitationStatus::Verified, CitationStatus::Verified],
            each,
        ),
        fixed(each),
        patched(passed_check(), CHECK),
        verified(passing_checks(), verify),
        opened(),
    ]
}

/// The first `n` events of the default path.
fn head(n: usize) -> Vec<RunEvent> {
    let mut events = path(JOB, JOB);
    events.truncate(n);
    events
}

fn with(mut events: Vec<RunEvent>, more: Vec<RunEvent>) -> Vec<RunEvent> {
    events.extend(more);
    events
}

/// One event of each kind, used where the run must reject it.
fn sample(kind: EventKind) -> RunEvent {
    match kind {
        EventKind::TicketReceived => received(),
        EventKind::TriageFinished => ready(JOB),
        EventKind::QuestionsPosted => posted(),
        EventKind::ReproductionWritten => written(JOB),
        EventKind::ReproductionChecked => checked(TestStatus::FailedOnAssertion, JOB),
        EventKind::RootCauseProposed => proposed(citations(), JOB),
        EventKind::CitationsChecked => cited(vec![CitationStatus::Verified], JOB),
        EventKind::FixWritten => fixed(JOB),
        EventKind::PatchChecked => patched(passed_check(), JOB),
        EventKind::FixVerified => verified(passing_checks(), JOB),
        EventKind::PullRequestOpened => opened(),
        EventKind::JobFailed => failed(JOB),
    }
}

/// `prefix`, then one event of every kind the state after it rejects, in
/// [`EventKind::ALL`] order. `waits_for` is what that state expects.
fn rejections(prefix: Vec<RunEvent>, waits_for: Option<EventKind>) -> Vec<RunEvent> {
    let accepted = |kind: EventKind| match waits_for {
        None => false,
        Some(EventKind::TicketReceived) => kind == EventKind::TicketReceived,
        Some(expected) => kind == expected || kind == EventKind::JobFailed,
    };
    let illegal = EventKind::ALL.into_iter().filter(|&k| !accepted(k));
    with(prefix, illegal.map(sample).collect())
}

fn fix_checks(change: impl FnOnce(&mut FixChecks)) -> FixChecks {
    let mut checks = passing_checks();
    change(&mut checks);
    checks
}

/// The default checks with this lint.
fn lint(status: CodeCheckStatus) -> FixChecks {
    fix_checks(|c| c.lint = status)
}

/// The default checks with this typecheck.
fn typecheck(status: CodeCheckStatus) -> FixChecks {
    fix_checks(|c| c.typecheck = status)
}

/// A code check's count; a zero stops the build where a constant uses it.
const fn count(n: u32) -> NonZeroU32 {
    match NonZeroU32::new(n) {
        Some(n) => n,
        None => panic!("a code check's count is never 0"),
    }
}

// One value of each case and reason of a code check (ADR-084, D6); the
// default path's `Passed` is in `passing_checks`.
const FINDINGS: CodeCheckStatus = CodeCheckStatus::Failed(CodeCheckFailure::Findings);
const SWITCHED_OFF: CodeCheckStatus = CodeCheckStatus::Failed(CodeCheckFailure::SwitchedOff {
    missed: count(2),
    basis: SwitchBasis::Exit,
});
const SWITCHED_OFF_NAMED: CodeCheckStatus =
    CodeCheckStatus::Failed(CodeCheckFailure::SwitchedOff {
        missed: count(1),
        basis: SwitchBasis::Named,
    });
const OUTCOMES: CodeCheckStatus = CodeCheckStatus::Unknown(UnknownCause::Outcomes);
const PROBE_BROKEN: CodeCheckStatus = CodeCheckStatus::Unknown(UnknownCause::ProbeBroken);
const TOO_MANY_DROPPED: CodeCheckStatus = CodeCheckStatus::Unknown(UnknownCause::TooManyDropped);
const DROPPED_UNPLANTABLE: CodeCheckStatus =
    CodeCheckStatus::Unknown(UnknownCause::DroppedUnplantable);
const NOT_DECLARED: CodeCheckStatus =
    CodeCheckStatus::NotConfigured(NotConfiguredReason::NotDeclared);
const NOT_PROBED: CodeCheckStatus = CodeCheckStatus::NotConfigured(NotConfiguredReason::NotProbed);
const NO_PLACE: CodeCheckStatus = CodeCheckStatus::NotConfigured(NotConfiguredReason::NoPlace);
const UNPROBEABLE: CodeCheckStatus =
    CodeCheckStatus::NotConfigured(NotConfiguredReason::Unprobeable { files: count(3) });
const NOT_READ: CodeCheckStatus = CodeCheckStatus::NotConfigured(NotConfiguredReason::NotRead(
    match Misses::new(count(3), count(1)) {
        Some(misses) => misses,
        None => panic!("1 missed of 3 places"),
    },
));
const SETUP_CHANGED: CodeCheckStatus =
    CodeCheckStatus::NotConfigured(NotConfiguredReason::SetupChangedPlace { places: count(2) });
const TOO_MANY: CodeCheckStatus = CodeCheckStatus::NotConfigured(
    NotConfiguredReason::TooManyPlaces(match Sample::new(count(5), count(4)) {
        Some(sample) => sample,
        None => panic!("4 probed of 5 places"),
    }),
);

fn scenario(name: &'static str, events: Vec<RunEvent>) -> Scenario {
    Scenario {
        name,
        budget: BUDGET,
        events,
    }
}

fn limited(name: &'static str, budget: Budget, events: Vec<RunEvent>) -> Scenario {
    Scenario {
        name,
        budget,
        events,
    }
}

/// The budget of the fix-gate exception scenarios: cost far above what they
/// spend, 10 000 ms of job time.
pub(crate) const EXCEPTION_BUDGET: Budget = Budget {
    cost_micro_usd: 1_000_000,
    duration_ms: 10_000,
};

/// Each of the six jobs before verify in the exception scenarios.
pub(crate) const SIX_JOBS_EACH: Usage = Usage {
    cost_micro_usd: 10_000,
    duration_ms: 1_500,
};

/// The exception scenarios up to `PatchChecked`: 60 000 µUSD and
/// 9 000 ms.
fn exception_head() -> Vec<RunEvent> {
    let mut events = path(SIX_JOBS_EACH, SIX_JOBS_EACH);
    events.truncate(8);
    events
}

/// The budget of the scenarios that cross on one event late in the run.
pub(crate) const LATE_BUDGET: Budget = Budget {
    cost_micro_usd: 10_000,
    duration_ms: 1_000_000,
};

/// Every scenario, in a fixed order.
pub fn all() -> Vec<Scenario> {
    use CitationStatus::{Mismatch, Unverifiable, Verified};
    use EventKind as K;
    let max = Budget {
        cost_micro_usd: u64::MAX,
        duration_ms: u64::MAX,
    };
    let hundred = Budget {
        cost_micro_usd: 100,
        duration_ms: 1_000_000,
    };
    let short = Budget {
        cost_micro_usd: 1_000_000,
        duration_ms: 100,
    };
    let small = Budget {
        cost_micro_usd: 100,
        duration_ms: 100,
    };
    let after_triage = || with(head(1), vec![needs(questions(), JOB)]);
    vec![
        scenario("delivered", head(10)),
        // Every (state, event) pair the run rejects.
        scenario(
            "reject-in-intake",
            rejections(vec![], Some(K::TicketReceived)),
        ),
        scenario(
            "reject-in-triage",
            rejections(head(1), Some(K::TriageFinished)),
        ),
        scenario(
            "reject-in-questions",
            rejections(after_triage(), Some(K::QuestionsPosted)),
        ),
        scenario(
            "reject-in-reproduction-writing",
            rejections(head(2), Some(K::ReproductionWritten)),
        ),
        scenario(
            "reject-in-reproduction-check",
            rejections(head(3), Some(K::ReproductionChecked)),
        ),
        scenario(
            "reject-in-root-cause",
            rejections(head(4), Some(K::RootCauseProposed)),
        ),
        scenario(
            "reject-in-citation-check",
            rejections(head(5), Some(K::CitationsChecked)),
        ),
        scenario("reject-in-fix", rejections(head(6), Some(K::FixWritten))),
        scenario(
            "reject-in-patch-check",
            rejections(head(7), Some(K::PatchChecked)),
        ),
        scenario(
            "reject-in-verify",
            rejections(head(8), Some(K::FixVerified)),
        ),
        scenario(
            "reject-in-deliver",
            rejections(head(9), Some(K::PullRequestOpened)),
        ),
        scenario(
            "reject-in-done",
            rejections(with(head(1), vec![failed(JOB)]), None),
        ),
        // Triage.
        scenario("needs-information", with(after_triage(), vec![posted()])),
        scenario(
            "triage-no-questions",
            with(head(1), vec![needs(vec![], JOB)]),
        ),
        scenario(
            "triage-blank-question",
            with(
                head(1),
                vec![needs(
                    vec![
                        String::from("What total do you expect?"),
                        String::from("\u{200B}"),
                        String::from("\u{3000}"),
                        String::from("\u{3164}"),
                    ],
                    JOB,
                )],
            ),
        ),
        // A failed job in every waiting state.
        scenario(
            "job-failed-triage",
            with(head(1), vec![failed_t(JOB, triage_transcript())]),
        ),
        scenario(
            "job-failed-questions",
            with(after_triage(), vec![failed(JOB)]),
        ),
        scenario(
            "job-failed-reproduction-writing",
            with(head(2), vec![failed_t(JOB, reproduction_transcript())]),
        ),
        scenario(
            "job-failed-reproduction-check",
            with(head(3), vec![failed(JOB)]),
        ),
        scenario(
            "job-failed-root-cause",
            with(head(4), vec![failed_t(JOB, root_cause_transcript())]),
        ),
        scenario(
            "job-failed-citation-check",
            with(head(5), vec![failed(JOB)]),
        ),
        scenario(
            "job-failed-fix",
            with(head(6), vec![failed_t(JOB, fix_transcript())]),
        ),
        scenario("job-failed-verify", with(head(8), vec![failed(JOB)])),
        scenario("job-failed-pull-request", with(head(9), vec![failed(JOB)])),
        // Intake validation: rejected, then accepted.
        scenario(
            "ticket-blank-title",
            vec![
                received_with("BUG-17", "  \t"),
                received_with("BUG-17", "\u{FEFF}"),
                received(),
            ],
        ),
        scenario(
            "ticket-blank-key",
            vec![received_with("", "Invoice total"), received()],
        ),
        // Forge validation: a blank reference is rejected, then accepted.
        scenario(
            "reference-blank-questions",
            with(
                after_triage(),
                vec![posted_as(""), posted_as("\u{200B}"), posted()],
            ),
        ),
        scenario(
            "reference-blank-pull-request",
            with(head(9), vec![opened_as(""), opened_as(" \t"), opened()]),
        ),
        scenario(
            "job-failed-blank-detail",
            with(
                head(3),
                vec![
                    failed_with("", JOB),
                    failed_with("\u{3000}", JOB),
                    failed(JOB),
                ],
            ),
        ),
        // Reproduction gate.
        scenario(
            "reproduction-passes-on-base",
            with(head(3), vec![checked(TestStatus::Passed, JOB)]),
        ),
        scenario(
            "reproduction-fails-to-build",
            with(head(3), vec![checked(TestStatus::FailedToBuild, JOB)]),
        ),
        scenario(
            "reproduction-errors",
            with(head(3), vec![checked(TestStatus::Errored, JOB)]),
        ),
        scenario(
            "reproduction-times-out",
            with(head(3), vec![checked(TestStatus::TimedOut, JOB)]),
        ),
        scenario(
            "reproduction-unknown",
            with(head(3), vec![checked(TestStatus::Unknown, JOB)]),
        ),
        // Root-cause precheck and gate.
        scenario(
            "root-cause-no-citations",
            with(head(4), vec![proposed(vec![], JOB)]),
        ),
        scenario(
            "root-cause-off-base",
            with(
                head(4),
                vec![proposed(
                    vec![Citation {
                        sha: CommitSha::from_corpus(OTHER_SHA),
                        ..citation("src/invoice.rs", 42)
                    }],
                    JOB,
                )],
            ),
        ),
        scenario(
            "root-cause-line-zero",
            with(
                head(4),
                vec![proposed(vec![citation("src/invoice.rs", 0)], JOB)],
            ),
        ),
        scenario(
            "root-cause-malformed-path",
            with(
                head(4),
                vec![proposed(
                    vec![
                        citation("src/invoice.rs", 42),
                        citation("src/../invoice.rs", 42),
                        citation("/src/invoice.rs", 42),
                    ],
                    JOB,
                )],
            ),
        ),
        scenario(
            "root-cause-mismatch",
            with(head(5), vec![cited(vec![Mismatch, Verified], JOB)]),
        ),
        scenario(
            "root-cause-unverifiable",
            with(head(5), vec![cited(vec![Unverifiable, Mismatch], JOB)]),
        ),
        scenario(
            "root-cause-fewer-results",
            with(head(5), vec![cited(vec![Verified], JOB)]),
        ),
        scenario(
            "root-cause-more-results",
            with(
                head(5),
                vec![cited(vec![Verified, Verified, Verified], JOB)],
            ),
        ),
        // Patch gate (ADR-023, D2).
        scenario(
            "patch-refused",
            with(head(7), vec![patched(refused_check(), JOB)]),
        ),
        scenario(
            "patch-reject-empty-list",
            with(
                head(7),
                vec![patched(
                    PatchCheck::Judged {
                        limits: PatchLimits::DEFAULT,
                        verdict: PatchVerdict::Reject(vec![]),
                    },
                    JOB,
                )],
            ),
        ),
        scenario(
            "patch-unreadable",
            with(
                head(7),
                vec![patched(
                    PatchCheck::Unreadable(UnreadablePath::BaseLink { index: 2 }),
                    JOB,
                )],
            ),
        ),
        scenario("patch-check-job-failed", with(head(7), vec![failed(JOB)])),
        // Fix gate.
        scenario(
            "fix-reproduction-still-fails",
            with(
                head(8),
                vec![verified(
                    fix_checks(|c| c.reproduction_test = TestStatus::FailedOnAssertion),
                    JOB,
                )],
            ),
        ),
        scenario(
            "fix-test-changed",
            with(
                head(8),
                vec![verified(
                    fix_checks(|c| c.reproduction_test_unchanged = CheckStatus::Failed),
                    JOB,
                )],
            ),
        ),
        scenario(
            "fix-regression",
            with(
                head(8),
                vec![verified(
                    fix_checks(|c| c.previously_green_tests = CheckStatus::Failed),
                    JOB,
                )],
            ),
        ),
        scenario(
            "fix-lint-fails",
            with(
                head(8),
                vec![verified(fix_checks(|c| c.lint = FINDINGS), JOB)],
            ),
        ),
        scenario(
            "fix-typecheck-fails",
            with(
                head(8),
                vec![verified(fix_checks(|c| c.typecheck = FINDINGS), JOB)],
            ),
        ),
        scenario(
            "fix-check-unknown",
            with(
                head(8),
                vec![verified(
                    fix_checks(|c| c.previously_green_tests = CheckStatus::Unknown),
                    JOB,
                )],
            ),
        ),
        scenario(
            "fix-required-not-configured",
            with(
                head(8),
                vec![verified(
                    fix_checks(|c| c.reproduction_test_unchanged = CheckStatus::NotConfigured),
                    JOB,
                )],
            ),
        ),
        scenario(
            "fix-lint-not-configured",
            with(
                head(8),
                vec![verified(fix_checks(|c| c.lint = NOT_DECLARED), JOB)],
            ),
        ),
        // Every other case and reason of a code check (ADR-084, D6).
        scenario(
            "fix-lint-switched-off",
            with(
                head(8),
                vec![verified(
                    fix_checks(|c| {
                        c.lint = SWITCHED_OFF;
                        c.typecheck = SWITCHED_OFF_NAMED;
                    }),
                    JOB,
                )],
            ),
        ),
        scenario(
            "fix-lint-outcomes-unknown",
            with(head(8), vec![verified(lint(OUTCOMES), JOB)]),
        ),
        scenario(
            "fix-typecheck-probe-broken",
            with(head(8), vec![verified(typecheck(PROBE_BROKEN), JOB)]),
        ),
        scenario(
            "fix-typecheck-too-many-dropped",
            with(head(8), vec![verified(typecheck(TOO_MANY_DROPPED), JOB)]),
        ),
        scenario(
            "fix-lint-dropped-unplantable",
            with(head(8), vec![verified(lint(DROPPED_UNPLANTABLE), JOB)]),
        ),
        scenario(
            "fix-typecheck-not-probed",
            with(head(8), vec![verified(typecheck(NOT_PROBED), JOB)]),
        ),
        scenario(
            "fix-lint-no-place",
            with(head(8), vec![verified(lint(NO_PLACE), JOB)]),
        ),
        scenario(
            "fix-typecheck-unprobeable",
            with(head(8), vec![verified(typecheck(UNPROBEABLE), JOB)]),
        ),
        scenario(
            "fix-lint-not-read",
            with(head(8), vec![verified(lint(NOT_READ), JOB)]),
        ),
        scenario(
            "fix-typecheck-setup-changed-place",
            with(head(8), vec![verified(typecheck(SETUP_CHANGED), JOB)]),
        ),
        scenario(
            "fix-lint-too-many-places",
            with(head(8), vec![verified(lint(TOO_MANY), JOB)]),
        ),
        // Budget, the general rule: every usage-carrying kind crosses once.
        limited(
            "budget-exactly-spent",
            hundred,
            vec![received(), ready(usage(60, 10)), written(usage(40, 10))],
        ),
        limited(
            "budget-cost-exceeded",
            hundred,
            vec![received(), ready(usage(60, 10)), written(usage(41, 10))],
        ),
        limited(
            "budget-duration-exceeded",
            short,
            vec![received(), ready(usage(0, 101))],
        ),
        limited(
            "budget-both-exceeded",
            small,
            vec![
                received(),
                ready(usage(1, 1)),
                written(usage(1, 1)),
                checked(TestStatus::FailedOnAssertion, usage(200, 200)),
            ],
        ),
        limited(
            "budget-overflow",
            max,
            vec![
                received(),
                ready(usage(u64::MAX - 1, 1)),
                written(usage(0, 1)),
                checked(TestStatus::FailedOnAssertion, usage(0, 1)),
                proposed(citations(), usage(2, 1)),
            ],
        ),
        limited(
            "budget-stops-citations-gate-pass",
            LATE_BUDGET,
            with(
                head(5),
                vec![cited(vec![Verified, Verified], usage(6_001, 100))],
            ),
        ),
        limited(
            "budget-stops-fix-written",
            LATE_BUDGET,
            with(head(6), vec![fixed(usage(5_001, 100))]),
        ),
        // A patch check over the budget ends the run whatever its verdict:
        // only a passing FixVerified carries an overrun (ADR-002, D3).
        limited(
            "patch-check-over-budget",
            LATE_BUDGET,
            with(head(7), vec![patched(passed_check(), usage(4_001, 100))]),
        ),
        limited(
            "patch-refused-over-budget",
            LATE_BUDGET,
            with(head(7), vec![patched(refused_check(), usage(4_001, 100))]),
        ),
        limited(
            "budget-beats-job-failed",
            LATE_BUDGET,
            vec![received(), failed(usage(10_001, 100))],
        ),
        // Budget, the fix-gate exception (ADR-002).
        limited(
            "budget-over-fix-passes",
            EXCEPTION_BUDGET,
            with(
                exception_head(),
                vec![verified(passing_checks(), usage(0, 1_001)), opened()],
            ),
        ),
        limited(
            "budget-fix-at-limit",
            EXCEPTION_BUDGET,
            with(
                exception_head(),
                vec![verified(passing_checks(), usage(0, 1_000)), opened()],
            ),
        ),
        limited(
            "budget-over-fix-fails",
            EXCEPTION_BUDGET,
            with(
                exception_head(),
                vec![verified(
                    fix_checks(|c| c.previously_green_tests = CheckStatus::Failed),
                    usage(0, 1_001),
                )],
            ),
        ),
        limited(
            "budget-over-then-forge-fails",
            EXCEPTION_BUDGET,
            with(
                exception_head(),
                vec![
                    verified(passing_checks(), usage(0, 1_001)),
                    failed(usage(0, 0)),
                ],
            ),
        ),
        // The verify job overflows a u64::MAX cost limit: the saturated total
        // equals the limit, and the crossing must still stick.
        limited(
            "budget-overflow-fix-then-forge-fails",
            Budget {
                cost_micro_usd: u64::MAX,
                duration_ms: 1_000_000,
            },
            vec![
                received(),
                ready(usage(u64::MAX - 1, 1)),
                written(usage(0, 1)),
                checked(TestStatus::FailedOnAssertion, usage(0, 1)),
                proposed(citations(), usage(0, 1)),
                cited(vec![Verified, Verified], usage(0, 1)),
                fixed(usage(0, 1)),
                patched(passed_check(), CHECK),
                verified(passing_checks(), usage(2, 1)),
                failed(usage(0, 0)),
            ],
        ),
        // Transcripts (ADR-069, D2): the three cases besides a stored one,
        // and the rule for a JobFailed where no model runs.
        scenario("transcripts-not-produced", not_produced_path()),
        scenario(
            "transcript-not-stored",
            with(head(6), vec![failed_t(JOB, Transcript::NotStored)]),
        ),
        scenario(
            "agent-failed-before-model",
            with(head(1), vec![failed_t(JOB, Transcript::NotRun)]),
        ),
        scenario(
            "transcript-outside-agent-job",
            with(
                head(3),
                vec![failed_t(JOB, reproduction_transcript()), failed(JOB)],
            ),
        ),
        // The blank detail is checked first, then the transcript rule.
        scenario(
            "blank-detail-before-transcript-rule",
            with(
                head(5),
                vec![
                    failed_with_t("", JOB, root_cause_transcript()),
                    failed_t(JOB, root_cause_transcript()),
                    failed(JOB),
                ],
            ),
        ),
        // The root-cause job crosses the budget: its entry stays.
        limited(
            "transcript-kept-over-budget",
            LATE_BUDGET,
            with(head(4), vec![proposed(citations(), usage(7_001, 100))]),
        ),
    ]
}

// ------------------------------------------------------------- Builds

/// One named event sequence of an environment build (ADR-072, D6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildScenario {
    /// Unique, `[a-z0-9-]+`.
    pub name: &'static str,
    /// The build's limits.
    pub limits: BuildBudget,
    /// The events, in order.
    pub events: Vec<BuildEvent>,
}

/// The result of folding one build scenario.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildTrace {
    /// One entry per event.
    pub entries: Vec<BuildTraceEntry>,
    /// The build after the last event.
    pub build: Build,
}

/// What one event did to a build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildTraceEntry {
    /// What the build waited for before the event.
    pub expected: Option<BuildEventKind>,
    /// The event's kind.
    pub got: BuildEventKind,
    /// The commands, or the error; on an error the build stays as it was.
    pub result: Result<Vec<BuildCommand>, DomainError>,
    /// The stage after the event.
    pub stage: BuildStage,
}

/// Folds a build scenario as [`fold`] folds a run: a new build, then every
/// event through [`Build::handle`]; only the build's constructors can fail
/// the fold.
pub fn fold_build(scenario: &BuildScenario) -> Result<BuildTrace, DomainError> {
    let id = BuildId::new(String::from(scenario.name))?;
    let mut build = Build::new(id, scenario.limits)?;
    let mut entries = Vec::with_capacity(scenario.events.len());
    for event in &scenario.events {
        let expected = build.expects();
        let got = event.kind();
        let result = match build.clone().handle(event.clone()) {
            Ok((next, commands)) => {
                build = next;
                Ok(commands)
            }
            Err(error) => Err(error),
        };
        entries.push(BuildTraceEntry {
            expected,
            got,
            result,
            stage: build.stage(),
        });
    }
    Ok(BuildTrace { entries, build })
}

/// The limits of every build scenario that does not test them.
pub(crate) const BUILD_LIMITS: BuildBudget = BuildBudget {
    attempts: 3,
    budget: BUDGET,
};

fn build_config(n: u32) -> EvidenceRef {
    EvidenceRef::from_corpus(match n {
        1 => "evidence/config-1",
        2 => "evidence/config-2",
        _ => "evidence/config-3",
    })
}

fn b_requested(source: BuildSource) -> BuildEvent {
    BuildEvent::Requested {
        commit: base(),
        source,
    }
}

fn b_operator() -> BuildSource {
    BuildSource::Operator {
        config: EvidenceRef::from_corpus("evidence/operator-config"),
    }
}

fn b_plans() -> Vec<SuitePlan> {
    vec![SuitePlan {
        suite: String::from("unit"),
        runner: String::from("vitest"),
    }]
}

/// The environment job's transcript in the build corpus (ADR-072, D11).
fn proposal_transcript() -> Transcript {
    Transcript::Stored(EvidenceRef::from_corpus("evidence/transcript-proposal"))
}

fn b_proposed(n: u32) -> BuildEvent {
    BuildEvent::ProposalWritten {
        proposal: Proposal::Config {
            config: build_config(n),
            suites: b_plans(),
        },
        transcript: proposal_transcript(),
        usage: JOB,
    }
}

fn b_asked(text: &str) -> BuildEvent {
    BuildEvent::ProposalWritten {
        proposal: Proposal::Question {
            text: String::from(text),
        },
        transcript: proposal_transcript(),
        usage: JOB,
    }
}

fn b_green(passed: u64) -> TrialResult {
    TrialResult::Green {
        passed: vec![(String::from("unit"), passed)],
    }
}

fn b_refused(step: TrialStep) -> TrialResult {
    TrialResult::Refused {
        step,
        detail: String::from(FAILURE),
    }
}

fn b_exemption() -> ExemptionRecord {
    ExemptionRecord {
        container: String::from("app"),
        image: String::from("library/node"),
        digest: String::from(
            "sha256:e13726ca604184d7a91fcacab1fc09eefd642dc28e79ac34e85540dd93b78cfb",
        ),
        registry: String::from("docker.io"),
        scope: String::from("library/"),
    }
}

fn b_tried(exemptions: Vec<ExemptionRecord>, result: TrialResult) -> BuildEvent {
    BuildEvent::TrialFinished {
        exemptions,
        egress: Some(EgressSummary {
            log: EvidenceRef::from_corpus("evidence/egress-log"),
            connections: vec![
                (String::from("registry.npmjs.org:443"), 7),
                (String::from("registry.yarnpkg.com:443"), 0),
            ],
            refused: vec![String::from("github.com:443")],
            refused_left_out: 0,
        }),
        result,
        usage: JOB,
    }
}

fn b_confirmed(run: u32, result: TrialResult) -> BuildEvent {
    BuildEvent::ConfirmationFinished {
        run,
        result,
        usage: JOB,
    }
}

/// The code-check probe of a configuration that declares a lint before
/// setup and a typecheck after it (ADR-080): the lint finds its plant in
/// pod L and stays clean in T; the typecheck exits `typecheck_l` in L and
/// `typecheck_t` in T (its failure exit is 2), so the corpus holds a kept
/// check beside a refused one.
fn b_probed(typecheck_l: i32, typecheck_t: i32) -> BuildEvent {
    let ran = |code: i32, failure: i32| ProbeRun::Ran {
        status: ExitStatus::Code(code),
        outcome: CodeCheckOutcome::of(ExitStatus::Code(code), failure),
        tail: String::from("src/a.ts:12:1 lint/suspicious/noDebugger"),
    };
    let obs = |check, pod, run| ProbeObservation { check, pod, run };
    BuildEvent::ChecksProbed {
        declared: vec![
            DeclaredCheck {
                check: CodeCheck::Lint,
                after_setup: false,
            },
            DeclaredCheck {
                check: CodeCheck::Typecheck,
                after_setup: true,
            },
        ],
        places: vec![String::from("src/a.ts"), String::from("src/b.ts")],
        skipped_l: Vec::new(),
        skipped_t: Vec::new(),
        observations: vec![
            obs(CodeCheck::Lint, ProbePod::L, ran(1, 1)),
            obs(CodeCheck::Typecheck, ProbePod::L, ran(typecheck_l, 2)),
            obs(CodeCheck::Lint, ProbePod::T, ran(0, 1)),
            obs(CodeCheck::Typecheck, ProbePod::T, ran(typecheck_t, 2)),
        ],
        usage: JOB,
    }
}

/// A probe that keeps both checks.
fn b_sound_probe() -> BuildEvent {
    b_probed(0, 2)
}

/// A probe of a configuration that declares no check: no pod ran.
fn b_no_checks() -> BuildEvent {
    BuildEvent::ChecksProbed {
        declared: Vec::new(),
        places: Vec::new(),
        skipped_l: Vec::new(),
        skipped_t: Vec::new(),
        observations: Vec::new(),
        usage: Usage::default(),
    }
}

/// The nine planted runs of the suite `unit`, sound except that the P1
/// baseline reports the case `broken.0` as `broken.1`.
fn b_plants(broken: (PlantCase, PlantedOutcome), usage: Usage) -> BuildEvent {
    use PlantCase::{Fail, Flaky, Pass, Snapshot, Unhandled};
    use PlantPod::{PassFail, Unhandled as P2};
    use PlantSelection::{File, Single, Suite};
    use PlantedOutcome::{Errored, Failed, Passed};
    let ran = |green: bool, cases: Vec<(PlantCase, PlantedOutcome)>| PlantRun::Ran {
        green,
        suites: vec![String::from("unit")],
        cases,
        unplanted_failures: 0,
        exits: Vec::new(),
    };
    let obs = |pod, selection, run| PlantObservation {
        suite: String::from("unit"),
        pod,
        selection,
        run,
    };
    let p1 = vec![
        (Pass, Passed),
        (Fail, Failed),
        (Flaky, Failed),
        (Snapshot, Errored),
    ];
    let baseline = p1
        .iter()
        .map(|&(c, o)| if c == broken.0 { (c, broken.1) } else { (c, o) })
        .collect();
    BuildEvent::PlantsFinished {
        guarded: Vec::new(),
        observations: vec![
            obs(PassFail, Suite, ran(false, baseline)),
            obs(PassFail, Single(Pass), ran(true, vec![(Pass, Passed)])),
            obs(PassFail, Single(Fail), ran(false, vec![(Fail, Failed)])),
            obs(PassFail, Single(Flaky), ran(false, vec![(Flaky, Failed)])),
            obs(
                PassFail,
                Single(Snapshot),
                ran(false, vec![(Snapshot, Errored)]),
            ),
            obs(PassFail, File, ran(false, p1)),
            obs(P2, Suite, PlantRun::NoReport),
            obs(
                P2,
                Single(Unhandled),
                ran(false, vec![(Unhandled, Errored)]),
            ),
            obs(P2, File, ran(false, vec![(Unhandled, Passed)])),
        ],
        usage,
    }
}

/// The planted runs of a sound configuration whose suite `unit` is
/// guarded (ADR-105): its nine P1 and P2 runs and its twelve P3 runs, the
/// crash runs with the guard's sentence for each run's code of attempt 1
/// of the build `build` ([`CrashCodes::of`]) and the idle, restart
/// and late runs stopped on the guard's line (ADR-105, D8), the restart
/// run (R7) green when `restart_green`, which J11 refuses.
fn b_guarded_plants(build: &str, restart_green: bool) -> BuildEvent {
    use PlantCase::{Crash, Crawler, Idle, Late, Todo, Worker};
    use PlantSelection::{File, Single, Suite};
    use PlantedOutcome::{Passed, Skipped};
    let BuildEvent::PlantsFinished {
        mut observations,
        usage,
        ..
    } = b_sound_plants(JOB)
    else {
        return b_sound_plants(JOB);
    };
    let guard_file = vec![(Todo, Skipped), (Worker, Passed), (Crawler, Passed)];
    // The crash armed: no crash case, the other files' cases, and the
    // runner's own failure of the crash file, which has no planted name.
    let mut crashed = guard_file.clone();
    crashed.extend([(Idle, Passed), (Late, Passed)]);
    let mut whole = crashed.clone();
    whole.push((Crash, Passed));
    let ran = |green: bool, cases: Vec<(PlantCase, PlantedOutcome)>| PlantRun::Ran {
        green,
        suites: vec![String::from("unit")],
        cases,
        unplanted_failures: 0,
        exits: Vec::new(),
    };
    let codes = CrashCodes::of(build, 1);
    let file_failed = |selection, cases: Vec<(PlantCase, PlantedOutcome)>| PlantRun::Ran {
        green: false,
        suites: vec![String::from("unit")],
        cases,
        unplanted_failures: 1,
        exits: vec![(Crash, codes.at(selection))],
    };
    let stopped = |line| PlantRun::GuardStopped { line };
    let runs = [
        (GuardArm::None, Suite, ran(true, whole.clone())),
        (GuardArm::None, File, ran(false, guard_file.clone())),
        (GuardArm::Crash, File, file_failed(File, Vec::new())),
        (GuardArm::Idle, File, stopped(GuardLine::HeldNoFile)),
        (GuardArm::Late, File, stopped(GuardLine::ForcedExit)),
        (GuardArm::Crash, Suite, file_failed(Suite, crashed)),
        (
            GuardArm::Restart,
            Suite,
            if restart_green {
                ran(true, whole)
            } else {
                stopped(GuardLine::HeldNoFile)
            },
        ),
        (GuardArm::Late, Suite, stopped(GuardLine::ForcedExit)),
        (
            GuardArm::None,
            Single(Todo),
            ran(
                false,
                vec![(Todo, Skipped), (Worker, Skipped), (Crawler, Skipped)],
            ),
        ),
        (
            GuardArm::Crash,
            Single(Crash),
            PlantRun::FileFailedAlone {
                detail: String::from("the file failed"),
                exits: vec![(Crash, codes.single)],
            },
        ),
        (GuardArm::Idle, Single(Idle), stopped(GuardLine::HeldNoFile)),
        (GuardArm::Late, Single(Late), stopped(GuardLine::ForcedExit)),
    ];
    observations.extend(
        runs.into_iter()
            .map(|(arm, selection, run)| PlantObservation {
                suite: String::from("unit"),
                pod: PlantPod::Guard(arm),
                selection,
                run,
            }),
    );
    BuildEvent::PlantsFinished {
        observations,
        guarded: vec![String::from("unit")],
        usage,
    }
}

/// The planted runs of a sound configuration.
fn b_sound_plants(usage: Usage) -> BuildEvent {
    b_plants((PlantCase::Fail, PlantedOutcome::Failed), usage)
}

fn b_adopted() -> BuildEvent {
    BuildEvent::Adopted {
        config: EvidenceRef::from_corpus("evidence/adopted-config"),
        usage: JOB,
    }
}

fn b_failed(detail: &str) -> BuildEvent {
    BuildEvent::JobFailed {
        detail: String::from(detail),
        usage: JOB,
    }
}

/// Through the trial and both confirmations of attempt 1.
fn b_confirmed_path() -> Vec<BuildEvent> {
    vec![
        b_requested(BuildSource::Agent),
        b_proposed(1),
        b_tried(vec![b_exemption()], b_green(62)),
        b_confirmed(2, b_green(62)),
        b_confirmed(3, b_green(61)),
    ]
}

fn b_scenario(name: &'static str, events: Vec<BuildEvent>) -> BuildScenario {
    BuildScenario {
        name,
        limits: BUILD_LIMITS,
        events,
    }
}

/// One event of every build kind.
fn b_sample(kind: BuildEventKind) -> BuildEvent {
    match kind {
        BuildEventKind::Requested => b_requested(BuildSource::Agent),
        BuildEventKind::ProposalWritten => b_proposed(1),
        BuildEventKind::TrialFinished => b_tried(vec![], b_green(1)),
        BuildEventKind::ConfirmationFinished => b_confirmed(2, b_green(1)),
        BuildEventKind::ChecksProbed => b_sound_probe(),
        BuildEventKind::PlantsFinished => b_sound_plants(JOB),
        BuildEventKind::Adopted => b_adopted(),
        BuildEventKind::JobFailed => b_failed(FAILURE),
    }
}

/// `prefix`, then one event of every kind the state after it rejects.
fn b_rejections(prefix: Vec<BuildEvent>, waits_for: Option<BuildEventKind>) -> Vec<BuildEvent> {
    let accepted = |kind: BuildEventKind| match waits_for {
        None => false,
        Some(BuildEventKind::Requested) => kind == BuildEventKind::Requested,
        Some(expected) => kind == expected || kind == BuildEventKind::JobFailed,
    };
    let mut events = prefix;
    events.extend(
        BuildEventKind::ALL
            .into_iter()
            .filter(|&k| !accepted(k))
            .map(b_sample),
    );
    events
}

/// Every build scenario, in a fixed order: each outcome, each refusal
/// that goes back to the agent, every rejected (state, event) pair and
/// every build `DomainError` an event can cause.
pub fn builds() -> Vec<BuildScenario> {
    let mut adopted_path = b_confirmed_path();
    adopted_path.extend([b_sound_probe(), b_sound_plants(JOB), b_adopted()]);
    // One scenario per waiting state: the path up to it, then every kind
    // it rejects.
    let rejecting = [
        ("build-rejects-at-intake", BuildEventKind::Requested),
        ("build-rejects-at-propose", BuildEventKind::ProposalWritten),
        ("build-rejects-at-try", BuildEventKind::TrialFinished),
        (
            "build-rejects-at-confirm",
            BuildEventKind::ConfirmationFinished,
        ),
        ("build-rejects-at-probe", BuildEventKind::ChecksProbed),
        ("build-rejects-at-plant", BuildEventKind::PlantsFinished),
        ("build-rejects-at-adopt", BuildEventKind::Adopted),
    ];
    let prefix_len = [0, 1, 2, 3, 5, 6, 7];
    let rejections: Vec<BuildScenario> = rejecting
        .into_iter()
        .zip(prefix_len)
        .map(|((name, waits), n)| {
            let mut prefix = adopted_path.clone();
            prefix.truncate(n);
            b_scenario(name, b_rejections(prefix, Some(waits)))
        })
        .collect();
    let mut flaky = b_confirmed_path();
    flaky[4] = b_confirmed(3, b_refused(TrialStep::Baseline));
    flaky.push(b_asked("Which image has Python 3.12?"));
    let mut over = b_confirmed_path();
    over.extend([
        b_sound_probe(),
        b_sound_plants(usage(0, BUDGET.duration_ms)),
    ]);
    let mut unsound_plants = b_confirmed_path();
    unsound_plants.extend([
        b_no_checks(),
        b_plants((PlantCase::Fail, PlantedOutcome::Passed), JOB),
    ]);
    // A retry turns the flaky case into a pass, then a snapshot update the
    // snapshot case (review of #267): each attempt goes back to the agent.
    let mut retried = b_confirmed_path();
    retried.extend([
        b_sound_probe(),
        b_plants((PlantCase::Flaky, PlantedOutcome::Passed), JOB),
    ]);
    retried.extend([
        b_proposed(2),
        b_tried(vec![], b_green(62)),
        b_confirmed(2, b_green(62)),
        b_confirmed(3, b_green(62)),
        b_sound_probe(),
        b_plants((PlantCase::Snapshot, PlantedOutcome::Passed), JOB),
    ]);
    let mut wrong_run = b_confirmed_path();
    wrong_run.truncate(3);
    wrong_run.extend([
        b_confirmed(3, b_green(62)),
        b_confirmed(2, b_refused(TrialStep::Integrity)),
    ]);
    // The probe keeps the lint and drops the typecheck, once for a
    // typecheck that reports the lint plant too (J10) and once for one
    // that reports nothing (J9); a blank refusal is rejected first
    // (ADR-080, D4).
    let mut probe_drops = b_confirmed_path();
    let blank = BuildEvent::ChecksProbed {
        declared: vec![DeclaredCheck {
            check: CodeCheck::Lint,
            after_setup: false,
        }],
        places: vec![String::from("src/a.ts")],
        skipped_l: Vec::new(),
        skipped_t: Vec::new(),
        observations: vec![ProbeObservation {
            check: CodeCheck::Lint,
            pod: ProbePod::L,
            run: ProbeRun::Refused {
                detail: String::from("\u{200B}"),
            },
        }],
        usage: JOB,
    };
    probe_drops.extend([blank, b_probed(2, 2), b_sound_plants(JOB), b_adopted()]);
    let mut probe_silent = b_confirmed_path();
    probe_silent.extend([b_probed(0, 0), b_sound_plants(JOB), b_adopted()]);
    // J11 (ADR-105): a guarded suite whose twelve P3 runs give their known
    // answers is adopted; one whose armed restart run is green goes back.
    let mut guarded_path = b_confirmed_path();
    guarded_path.extend([
        b_sound_probe(),
        b_guarded_plants("build-guarded-ready", false),
        b_adopted(),
    ]);
    let mut guard_unsound = b_confirmed_path();
    guard_unsound.extend([
        b_sound_probe(),
        b_guarded_plants("build-guard-unsound", true),
    ]);
    let mut done_rejects = adopted_path.clone();
    done_rejects.extend(BuildEventKind::ALL.into_iter().map(b_sample));
    vec![
        b_scenario("build-agent-ready", adopted_path),
        b_scenario("build-probe-drops-a-check", probe_drops),
        b_scenario("build-probe-silent-typecheck", probe_silent),
        b_scenario(
            "build-operator-ready",
            vec![
                b_requested(b_operator()),
                b_tried(vec![], b_green(5)),
                b_confirmed(2, b_green(5)),
                b_confirmed(3, b_green(5)),
            ],
        ),
        b_scenario(
            "build-operator-refused",
            vec![
                b_requested(b_operator()),
                b_proposed(1),
                b_tried(vec![b_exemption()], b_green(5)),
                b_tried(vec![], b_refused(TrialStep::Check)),
            ],
        ),
        b_scenario(
            "build-question-first",
            vec![
                b_requested(BuildSource::Agent),
                b_asked("\u{200B}"),
                b_asked("\u{3164}"),
                b_asked("Which image has Python 3.12?"),
            ],
        ),
        b_scenario(
            "build-exhausted",
            vec![
                b_requested(BuildSource::Agent),
                b_proposed(1),
                b_tried(vec![], b_refused(TrialStep::Prepare)),
                b_proposed(2),
                b_tried(vec![], b_refused(TrialStep::Integrity)),
                b_proposed(3),
                b_tried(vec![], TrialResult::Green { passed: vec![] }),
            ],
        ),
        b_scenario("build-flaky-then-question", flaky),
        b_scenario("build-unsound-plants", unsound_plants),
        b_scenario("build-guarded-ready", guarded_path),
        b_scenario("build-guard-unsound", guard_unsound),
        b_scenario("build-retried-plants", retried),
        b_scenario("build-wrong-run", wrong_run),
        // J7 (ADR-072, D13): the trial's planted cases, then a
        // confirmation's, refused.
        b_scenario(
            "build-counted-unsound",
            vec![
                b_requested(BuildSource::Agent),
                b_proposed(1),
                b_tried(vec![], b_refused(TrialStep::Planted)),
                b_proposed(2),
                b_tried(vec![], b_green(62)),
                b_confirmed(2, b_refused(TrialStep::Planted)),
            ],
        ),
        b_scenario(
            "build-blank-fields",
            vec![
                b_requested(BuildSource::Agent),
                b_proposed(1),
                b_tried(
                    vec![],
                    TrialResult::Refused {
                        step: TrialStep::Open,
                        detail: String::from(" "),
                    },
                ),
                b_failed("\u{FEFF}"),
                b_failed(FAILURE),
            ],
        ),
        BuildScenario {
            name: "build-over-budget",
            limits: BuildBudget {
                attempts: 1,
                budget: BUDGET,
            },
            events: over,
        },
        b_scenario("build-rejects-when-done", done_rejects),
    ]
    .into_iter()
    .chain(rejections)
    .collect()
}

/// The default path with every agent result `NotProduced`: an adapter that
/// keeps no transcripts.
fn not_produced_path() -> Vec<RunEvent> {
    let none = || Transcript::NotProduced;
    let mut events = path(JOB, JOB);
    events[1] = ready_t(JOB, none());
    events[2] = written_t(JOB, none());
    events[4] = proposed_t(citations(), JOB, none());
    events[6] = fixed_t(JOB, none());
    events
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::budget::{BudgetDimension, Overrun};
    use crate::gate::{CitationProblem, FixCheck, GateFailure};
    use crate::run::{AgentOutputProblem, JobTranscript, Outcome, Record};
    use crate::values::TicketField;
    use alloc::collections::{BTreeMap, BTreeSet};

    /// What one event must do: its result and the stage after it.
    struct Want {
        result: Result<Vec<RunCommand>, DomainError>,
        stage: Stage,
    }

    struct Expectation {
        name: &'static str,
        wants: Vec<Want>,
        spent: Usage,
    }

    fn ok(commands: Vec<RunCommand>, stage: Stage) -> Want {
        Want {
            result: Ok(commands),
            stage,
        }
    }

    fn ends(outcome: Outcome) -> Want {
        Want {
            result: Ok(vec![]),
            stage: Stage::Done(outcome),
        }
    }

    fn refused(error: DomainError, stage: Stage) -> Want {
        Want {
            result: Err(error),
            stage,
        }
    }

    fn gate_failed(failure: GateFailure) -> Want {
        ends(Outcome::GateFailed(failure))
    }

    fn job_failed(awaiting: EventKind) -> Want {
        ends(Outcome::JobFailed {
            awaiting,
            detail: String::from(FAILURE),
        })
    }

    fn over(dimension: BudgetDimension, spent: Usage, budget: Budget) -> Overrun {
        Overrun {
            dimension,
            spent,
            budget,
        }
    }

    fn times(each: Usage, n: u64) -> Usage {
        usage(each.cost_micro_usd * n, each.duration_ms * n)
    }

    fn c_triage() -> RunCommand {
        RunCommand::Triage {
            ticket: ticket(),
            base: base(),
        }
    }

    fn c_post() -> RunCommand {
        RunCommand::PostQuestions {
            ticket: ticket(),
            questions: questions(),
        }
    }

    fn c_write_reproduction() -> RunCommand {
        RunCommand::WriteReproduction {
            ticket: ticket(),
            base: base(),
        }
    }

    fn c_check() -> RunCommand {
        RunCommand::CheckReproduction {
            base: base(),
            test: test_ref(),
        }
    }

    fn c_analyze() -> RunCommand {
        RunCommand::AnalyzeRootCause {
            ticket: ticket(),
            base: base(),
            test: test_ref(),
        }
    }

    fn c_verify_citations() -> RunCommand {
        RunCommand::VerifyCitations {
            base: base(),
            citations: citations(),
        }
    }

    fn c_write_fix() -> RunCommand {
        RunCommand::WriteFix {
            ticket: ticket(),
            base: base(),
            test: test_ref(),
            analysis: analysis_ref(),
        }
    }

    fn c_check_patch() -> RunCommand {
        RunCommand::CheckPatch {
            base: base(),
            diff: diff_ref(),
        }
    }

    fn c_verify_fix() -> RunCommand {
        RunCommand::VerifyFix {
            base: base(),
            diff: diff_ref(),
            test: test_ref(),
        }
    }

    fn c_open(checks: FixChecks, spent: Usage, overrun: Option<Overrun>) -> RunCommand {
        RunCommand::OpenPullRequest {
            ticket: ticket(),
            base: base(),
            diff: diff_ref(),
            test: test_ref(),
            analysis: analysis_ref(),
            citations: citations(),
            checks,
            spent,
            overrun,
        }
    }

    /// The first `n` wants of the default path (`head(n)`).
    fn head_wants(n: usize) -> Vec<Want> {
        let mut wants = vec![
            ok(vec![c_triage()], Stage::Triage),
            ok(vec![c_write_reproduction()], Stage::Reproduce),
            ok(vec![c_check()], Stage::Reproduce),
            ok(vec![c_analyze()], Stage::RootCause),
            ok(vec![c_verify_citations()], Stage::RootCause),
            ok(vec![c_write_fix()], Stage::Fix),
            ok(vec![c_check_patch()], Stage::Fix),
            ok(vec![c_verify_fix()], Stage::Verify),
            ok(
                vec![c_open(passing_checks(), times(JOB, 7), None)],
                Stage::Deliver,
            ),
            ends(Outcome::Delivered {
                pull_request: String::from(PULL_REQUEST),
                overrun: None,
            }),
        ];
        wants.truncate(n);
        wants
    }

    /// The independent legality rule: the expected kind, plus `JobFailed` in
    /// the ten waiting states.
    fn legal(expected: Option<EventKind>, got: EventKind) -> bool {
        match expected {
            None => false,
            Some(EventKind::TicketReceived) => got == EventKind::TicketReceived,
            Some(kind) => got == kind || got == EventKind::JobFailed,
        }
    }

    fn rejected_all(expected: Option<EventKind>, stage: Stage) -> Vec<Want> {
        EventKind::ALL
            .into_iter()
            .filter(|&got| !legal(expected, got))
            .map(|got| {
                refused(
                    DomainError::UnexpectedEvent { expected, got },
                    stage.clone(),
                )
            })
            .collect()
    }

    fn join(mut first: Vec<Want>, rest: Vec<Want>) -> Vec<Want> {
        first.extend(rest);
        first
    }

    fn x(name: &'static str, wants: Vec<Want>, spent: Usage) -> Expectation {
        Expectation { name, wants, spent }
    }

    fn expectations() -> Vec<Expectation> {
        use EventKind as K;
        let j = |n| times(JOB, n);
        let asked = || join(head_wants(1), vec![ok(vec![c_post()], Stage::Triage)]);
        let failed_triage = Outcome::JobFailed {
            awaiting: K::TriageFinished,
            detail: String::from(FAILURE),
        };
        let hundred = Budget {
            cost_micro_usd: 100,
            duration_ms: 1_000_000,
        };
        let short = Budget {
            cost_micro_usd: 1_000_000,
            duration_ms: 100,
        };
        let small = Budget {
            cost_micro_usd: 100,
            duration_ms: 100,
        };
        let max = Budget {
            cost_micro_usd: u64::MAX,
            duration_ms: u64::MAX,
        };
        let budget_ends = |o: Overrun| ends(Outcome::BudgetExceeded(o));
        let late = over(
            BudgetDimension::Duration,
            usage(60_000, 10_001),
            EXCEPTION_BUDGET,
        );
        let saturated = over(
            BudgetDimension::Cost,
            usage(u64::MAX, 7),
            Budget {
                cost_micro_usd: u64::MAX,
                duration_ms: 1_000_000,
            },
        );
        let fix_fails = |check| {
            join(
                head_wants(8),
                vec![gate_failed(GateFailure::FixCheckFailed(check))],
            )
        };
        let fix_unsure = |check| {
            join(
                head_wants(8),
                vec![gate_failed(GateFailure::FixCheckInconclusive(check))],
            )
        };
        // The fix gate passes with these checks: the pull request opens.
        let delivered = |checks| {
            join(
                head_wants(8),
                vec![ok(vec![c_open(checks, j(7), None)], Stage::Deliver)],
            )
        };
        let malformed = |index, problem| {
            join(
                head_wants(4),
                vec![gate_failed(GateFailure::CitationMalformed {
                    index,
                    problem,
                })],
            )
        };
        let reproduction = |failure| join(head_wants(3), vec![gate_failed(failure)]);
        let not_verified = |indices: Vec<usize>| {
            join(
                head_wants(5),
                vec![gate_failed(GateFailure::CitationsNotVerified { indices })],
            )
        };
        let result_count = |results| {
            join(
                head_wants(5),
                vec![gate_failed(GateFailure::CitationResultsMismatch {
                    citations: 2,
                    results,
                })],
            )
        };
        vec![
            x("delivered", head_wants(10), j(7)),
            x(
                "reject-in-intake",
                rejected_all(Some(K::TicketReceived), Stage::Intake),
                j(0),
            ),
            x(
                "reject-in-triage",
                join(
                    head_wants(1),
                    rejected_all(Some(K::TriageFinished), Stage::Triage),
                ),
                j(0),
            ),
            x(
                "reject-in-questions",
                join(
                    asked(),
                    rejected_all(Some(K::QuestionsPosted), Stage::Triage),
                ),
                j(1),
            ),
            x(
                "reject-in-reproduction-writing",
                join(
                    head_wants(2),
                    rejected_all(Some(K::ReproductionWritten), Stage::Reproduce),
                ),
                j(1),
            ),
            x(
                "reject-in-reproduction-check",
                join(
                    head_wants(3),
                    rejected_all(Some(K::ReproductionChecked), Stage::Reproduce),
                ),
                j(2),
            ),
            x(
                "reject-in-root-cause",
                join(
                    head_wants(4),
                    rejected_all(Some(K::RootCauseProposed), Stage::RootCause),
                ),
                j(3),
            ),
            x(
                "reject-in-citation-check",
                join(
                    head_wants(5),
                    rejected_all(Some(K::CitationsChecked), Stage::RootCause),
                ),
                j(4),
            ),
            x(
                "reject-in-fix",
                join(head_wants(6), rejected_all(Some(K::FixWritten), Stage::Fix)),
                j(5),
            ),
            x(
                "reject-in-patch-check",
                join(
                    head_wants(7),
                    rejected_all(Some(K::PatchChecked), Stage::Fix),
                ),
                j(6),
            ),
            x(
                "reject-in-verify",
                join(
                    head_wants(8),
                    rejected_all(Some(K::FixVerified), Stage::Verify),
                ),
                j(6),
            ),
            x(
                "reject-in-deliver",
                join(
                    head_wants(9),
                    rejected_all(Some(K::PullRequestOpened), Stage::Deliver),
                ),
                j(7),
            ),
            x(
                "reject-in-done",
                join(
                    join(head_wants(1), vec![ends(failed_triage.clone())]),
                    rejected_all(None, Stage::Done(failed_triage.clone())),
                ),
                j(1),
            ),
            x(
                "needs-information",
                join(
                    asked(),
                    vec![ends(Outcome::NeedsInformation {
                        comment: String::from(COMMENT),
                    })],
                ),
                j(1),
            ),
            x(
                "triage-no-questions",
                join(
                    head_wants(1),
                    vec![ends(Outcome::InvalidAgentOutput {
                        awaiting: K::TriageFinished,
                        problem: AgentOutputProblem::NoQuestions,
                    })],
                ),
                j(1),
            ),
            x(
                "triage-blank-question",
                join(
                    head_wants(1),
                    vec![ends(Outcome::InvalidAgentOutput {
                        awaiting: K::TriageFinished,
                        problem: AgentOutputProblem::BlankQuestion { index: 1 },
                    })],
                ),
                j(1),
            ),
            x(
                "job-failed-triage",
                join(head_wants(1), vec![job_failed(K::TriageFinished)]),
                j(1),
            ),
            x(
                "job-failed-questions",
                join(asked(), vec![job_failed(K::QuestionsPosted)]),
                j(2),
            ),
            x(
                "job-failed-reproduction-writing",
                join(head_wants(2), vec![job_failed(K::ReproductionWritten)]),
                j(2),
            ),
            x(
                "job-failed-reproduction-check",
                join(head_wants(3), vec![job_failed(K::ReproductionChecked)]),
                j(3),
            ),
            x(
                "job-failed-root-cause",
                join(head_wants(4), vec![job_failed(K::RootCauseProposed)]),
                j(4),
            ),
            x(
                "job-failed-citation-check",
                join(head_wants(5), vec![job_failed(K::CitationsChecked)]),
                j(5),
            ),
            x(
                "job-failed-fix",
                join(head_wants(6), vec![job_failed(K::FixWritten)]),
                j(6),
            ),
            x(
                "job-failed-verify",
                join(head_wants(8), vec![job_failed(K::FixVerified)]),
                j(7),
            ),
            x(
                "job-failed-pull-request",
                join(head_wants(9), vec![job_failed(K::PullRequestOpened)]),
                j(8),
            ),
            x(
                "ticket-blank-title",
                vec![
                    refused(
                        DomainError::InvalidTicket(TicketField::Title),
                        Stage::Intake,
                    ),
                    refused(
                        DomainError::InvalidTicket(TicketField::Title),
                        Stage::Intake,
                    ),
                    ok(vec![c_triage()], Stage::Triage),
                ],
                j(0),
            ),
            x(
                "ticket-blank-key",
                vec![
                    refused(DomainError::InvalidTicket(TicketField::Key), Stage::Intake),
                    ok(vec![c_triage()], Stage::Triage),
                ],
                j(0),
            ),
            x(
                "reference-blank-questions",
                join(
                    asked(),
                    vec![
                        refused(
                            DomainError::BlankEventField(K::QuestionsPosted),
                            Stage::Triage,
                        ),
                        refused(
                            DomainError::BlankEventField(K::QuestionsPosted),
                            Stage::Triage,
                        ),
                        ends(Outcome::NeedsInformation {
                            comment: String::from(COMMENT),
                        }),
                    ],
                ),
                j(1),
            ),
            x(
                "reference-blank-pull-request",
                join(
                    head_wants(9),
                    join(
                        vec![
                            refused(
                                DomainError::BlankEventField(K::PullRequestOpened),
                                Stage::Deliver,
                            ),
                            refused(
                                DomainError::BlankEventField(K::PullRequestOpened),
                                Stage::Deliver,
                            ),
                        ],
                        head_wants(10).split_off(9),
                    ),
                ),
                j(7),
            ),
            x(
                "job-failed-blank-detail",
                join(
                    head_wants(3),
                    vec![
                        refused(DomainError::BlankEventField(K::JobFailed), Stage::Reproduce),
                        refused(DomainError::BlankEventField(K::JobFailed), Stage::Reproduce),
                        job_failed(K::ReproductionChecked),
                    ],
                ),
                j(3),
            ),
            x(
                "reproduction-passes-on-base",
                reproduction(GateFailure::ReproductionPassedOnBase),
                j(3),
            ),
            x(
                "reproduction-fails-to-build",
                reproduction(GateFailure::ReproductionNotAnAssertion(
                    TestStatus::FailedToBuild,
                )),
                j(3),
            ),
            x(
                "reproduction-errors",
                reproduction(GateFailure::ReproductionNotAnAssertion(TestStatus::Errored)),
                j(3),
            ),
            x(
                "reproduction-times-out",
                reproduction(GateFailure::ReproductionNotAnAssertion(
                    TestStatus::TimedOut,
                )),
                j(3),
            ),
            x(
                "reproduction-unknown",
                reproduction(GateFailure::ReproductionInconclusive),
                j(3),
            ),
            x(
                "root-cause-no-citations",
                join(head_wants(4), vec![gate_failed(GateFailure::NoCitations)]),
                j(4),
            ),
            x(
                "root-cause-off-base",
                malformed(0, CitationProblem::NotOnBase),
                j(4),
            ),
            x(
                "root-cause-line-zero",
                malformed(0, CitationProblem::LineZero),
                j(4),
            ),
            x(
                "root-cause-malformed-path",
                malformed(1, CitationProblem::ParentComponent),
                j(4),
            ),
            x("root-cause-mismatch", not_verified(vec![0]), j(5)),
            x("root-cause-unverifiable", not_verified(vec![0, 1]), j(5)),
            x("root-cause-fewer-results", result_count(1), j(5)),
            x("root-cause-more-results", result_count(3), j(5)),
            x(
                "patch-refused",
                join(
                    head_wants(7),
                    vec![gate_failed(GateFailure::PatchRefused(refusal()))],
                ),
                j(7),
            ),
            x(
                "patch-reject-empty-list",
                join(
                    head_wants(7),
                    vec![gate_failed(GateFailure::PatchRefused(vec![]))],
                ),
                j(7),
            ),
            x(
                "patch-unreadable",
                join(
                    head_wants(7),
                    vec![gate_failed(GateFailure::PatchUnreadable(
                        UnreadablePath::BaseLink { index: 2 },
                    ))],
                ),
                j(7),
            ),
            x(
                "patch-check-job-failed",
                join(head_wants(7), vec![job_failed(K::PatchChecked)]),
                j(7),
            ),
            x(
                "fix-reproduction-still-fails",
                fix_fails(FixCheck::ReproductionTest),
                j(7),
            ),
            x(
                "fix-test-changed",
                fix_fails(FixCheck::ReproductionTestUnchanged),
                j(7),
            ),
            x(
                "fix-regression",
                fix_fails(FixCheck::PreviouslyGreenTests),
                j(7),
            ),
            x("fix-lint-fails", fix_fails(FixCheck::Lint), j(7)),
            x("fix-typecheck-fails", fix_fails(FixCheck::Typecheck), j(7)),
            x(
                "fix-check-unknown",
                fix_unsure(FixCheck::PreviouslyGreenTests),
                j(7),
            ),
            x(
                "fix-required-not-configured",
                fix_unsure(FixCheck::ReproductionTestUnchanged),
                j(7),
            ),
            x(
                "fix-lint-not-configured",
                join(
                    head_wants(8),
                    vec![ok(
                        vec![c_open(fix_checks(|c| c.lint = NOT_DECLARED), j(7), None)],
                        Stage::Deliver,
                    )],
                ),
                j(7),
            ),
            x("fix-lint-switched-off", fix_fails(FixCheck::Lint), j(7)),
            x(
                "fix-lint-outcomes-unknown",
                fix_unsure(FixCheck::Lint),
                j(7),
            ),
            x(
                "fix-typecheck-probe-broken",
                fix_unsure(FixCheck::Typecheck),
                j(7),
            ),
            x(
                "fix-typecheck-too-many-dropped",
                fix_unsure(FixCheck::Typecheck),
                j(7),
            ),
            x(
                "fix-lint-dropped-unplantable",
                fix_unsure(FixCheck::Lint),
                j(7),
            ),
            x(
                "fix-typecheck-not-probed",
                delivered(typecheck(NOT_PROBED)),
                j(7),
            ),
            x("fix-lint-no-place", delivered(lint(NO_PLACE)), j(7)),
            x(
                "fix-typecheck-unprobeable",
                delivered(typecheck(UNPROBEABLE)),
                j(7),
            ),
            x("fix-lint-not-read", delivered(lint(NOT_READ)), j(7)),
            x(
                "fix-typecheck-setup-changed-place",
                delivered(typecheck(SETUP_CHANGED)),
                j(7),
            ),
            x("fix-lint-too-many-places", delivered(lint(TOO_MANY)), j(7)),
            x("budget-exactly-spent", head_wants(3), usage(100, 20)),
            x(
                "budget-cost-exceeded",
                join(
                    head_wants(2),
                    vec![budget_ends(over(
                        BudgetDimension::Cost,
                        usage(101, 20),
                        hundred,
                    ))],
                ),
                usage(101, 20),
            ),
            x(
                "budget-duration-exceeded",
                join(
                    head_wants(1),
                    vec![budget_ends(over(
                        BudgetDimension::Duration,
                        usage(0, 101),
                        short,
                    ))],
                ),
                usage(0, 101),
            ),
            x(
                "budget-both-exceeded",
                join(
                    head_wants(3),
                    vec![budget_ends(over(
                        BudgetDimension::Cost,
                        usage(202, 202),
                        small,
                    ))],
                ),
                usage(202, 202),
            ),
            x(
                "budget-overflow",
                join(
                    head_wants(4),
                    vec![budget_ends(over(
                        BudgetDimension::Cost,
                        usage(u64::MAX, 4),
                        max,
                    ))],
                ),
                usage(u64::MAX, 4),
            ),
            x(
                "budget-stops-citations-gate-pass",
                join(
                    head_wants(5),
                    vec![budget_ends(over(
                        BudgetDimension::Cost,
                        usage(10_001, 500),
                        LATE_BUDGET,
                    ))],
                ),
                usage(10_001, 500),
            ),
            x(
                "budget-stops-fix-written",
                join(
                    head_wants(6),
                    vec![budget_ends(over(
                        BudgetDimension::Cost,
                        usage(10_001, 600),
                        LATE_BUDGET,
                    ))],
                ),
                usage(10_001, 600),
            ),
            x(
                "patch-check-over-budget",
                join(
                    head_wants(7),
                    vec![budget_ends(over(
                        BudgetDimension::Cost,
                        usage(10_001, 700),
                        LATE_BUDGET,
                    ))],
                ),
                usage(10_001, 700),
            ),
            x(
                "patch-refused-over-budget",
                join(
                    head_wants(7),
                    vec![budget_ends(over(
                        BudgetDimension::Cost,
                        usage(10_001, 700),
                        LATE_BUDGET,
                    ))],
                ),
                usage(10_001, 700),
            ),
            x(
                "budget-beats-job-failed",
                join(
                    head_wants(1),
                    vec![budget_ends(over(
                        BudgetDimension::Cost,
                        usage(10_001, 100),
                        LATE_BUDGET,
                    ))],
                ),
                usage(10_001, 100),
            ),
            x(
                "budget-over-fix-passes",
                join(
                    head_wants(8),
                    vec![
                        ok(
                            vec![c_open(passing_checks(), usage(60_000, 10_001), Some(late))],
                            Stage::Deliver,
                        ),
                        ends(Outcome::Delivered {
                            pull_request: String::from(PULL_REQUEST),
                            overrun: Some(late),
                        }),
                    ],
                ),
                usage(60_000, 10_001),
            ),
            x(
                "budget-fix-at-limit",
                join(
                    head_wants(8),
                    vec![
                        ok(
                            vec![c_open(passing_checks(), usage(60_000, 10_000), None)],
                            Stage::Deliver,
                        ),
                        ends(Outcome::Delivered {
                            pull_request: String::from(PULL_REQUEST),
                            overrun: None,
                        }),
                    ],
                ),
                usage(60_000, 10_000),
            ),
            x(
                "budget-over-fix-fails",
                join(head_wants(8), vec![budget_ends(late)]),
                usage(60_000, 10_001),
            ),
            x(
                "budget-over-then-forge-fails",
                join(
                    head_wants(8),
                    vec![
                        ok(
                            vec![c_open(passing_checks(), usage(60_000, 10_001), Some(late))],
                            Stage::Deliver,
                        ),
                        budget_ends(late),
                    ],
                ),
                usage(60_000, 10_001),
            ),
            x(
                "budget-overflow-fix-then-forge-fails",
                join(
                    head_wants(8),
                    vec![
                        ok(
                            vec![c_open(
                                passing_checks(),
                                usage(u64::MAX, 7),
                                Some(saturated),
                            )],
                            Stage::Deliver,
                        ),
                        budget_ends(saturated),
                    ],
                ),
                usage(u64::MAX, 7),
            ),
            x("transcripts-not-produced", head_wants(10), j(7)),
            x(
                "transcript-not-stored",
                join(head_wants(6), vec![job_failed(K::FixWritten)]),
                j(6),
            ),
            x(
                "agent-failed-before-model",
                join(head_wants(1), vec![job_failed(K::TriageFinished)]),
                j(1),
            ),
            x(
                "transcript-outside-agent-job",
                join(
                    head_wants(3),
                    vec![
                        refused(
                            DomainError::TranscriptOutsideAgentJob(K::ReproductionChecked),
                            Stage::Reproduce,
                        ),
                        job_failed(K::ReproductionChecked),
                    ],
                ),
                j(3),
            ),
            x(
                "blank-detail-before-transcript-rule",
                join(
                    head_wants(5),
                    vec![
                        refused(DomainError::BlankEventField(K::JobFailed), Stage::RootCause),
                        refused(
                            DomainError::TranscriptOutsideAgentJob(K::CitationsChecked),
                            Stage::RootCause,
                        ),
                        job_failed(K::CitationsChecked),
                    ],
                ),
                j(5),
            ),
            x(
                "transcript-kept-over-budget",
                join(
                    head_wants(4),
                    vec![budget_ends(over(
                        BudgetDimension::Cost,
                        usage(10_001, 400),
                        LATE_BUDGET,
                    ))],
                ),
                usage(10_001, 400),
            ),
        ]
    }

    fn traces() -> Vec<(Scenario, Trace)> {
        all()
            .into_iter()
            .map(|s| {
                let trace = fold(&s).expect("every corpus budget is valid");
                (s, trace)
            })
            .collect()
    }

    #[test]
    fn every_scenario_matches_its_expectation() {
        let expected: BTreeMap<&str, Expectation> =
            expectations().into_iter().map(|e| (e.name, e)).collect();
        for (scenario, trace) in traces() {
            let name = scenario.name;
            let want = expected
                .get(name)
                .expect("every scenario has an expectation");
            assert_eq!(trace.entries.len(), scenario.events.len(), "{name}");
            assert_eq!(
                trace.entries.len(),
                want.wants.len(),
                "{name}: number of events"
            );
            for (k, (entry, w)) in trace.entries.iter().zip(&want.wants).enumerate() {
                assert_eq!(entry.got, scenario.events[k].kind(), "{name} event {k}");
                assert_eq!(entry.result, w.result, "{name} event {k}: result");
                assert_eq!(entry.stage, w.stage, "{name} event {k}: stage");
            }
            let last = want.wants.last().map_or(Stage::Intake, |w| w.stage.clone());
            assert_eq!(trace.run.stage(), last, "{name}: final stage");
            assert_eq!(trace.run.spent(), want.spent, "{name}: spent");
            assert_eq!(trace.run.budget(), scenario.budget, "{name}: budget");
        }
    }

    /// The case and reason of a code-check status, without its counts.
    /// Exhaustive, so a new case or reason does not compile until it is
    /// named here.
    fn shape(status: CodeCheckStatus) -> (u8, u8) {
        use NotConfiguredReason as R;
        match status {
            CodeCheckStatus::Passed { .. } => (0, 0),
            CodeCheckStatus::Failed(CodeCheckFailure::Findings) => (1, 0),
            CodeCheckStatus::Failed(CodeCheckFailure::SwitchedOff {
                basis: SwitchBasis::Exit,
                ..
            }) => (1, 1),
            CodeCheckStatus::Failed(CodeCheckFailure::SwitchedOff {
                basis: SwitchBasis::Named,
                ..
            }) => (1, 2),
            CodeCheckStatus::Unknown(UnknownCause::Outcomes) => (2, 0),
            CodeCheckStatus::Unknown(UnknownCause::ProbeBroken) => (2, 1),
            CodeCheckStatus::Unknown(UnknownCause::TooManyDropped) => (2, 2),
            CodeCheckStatus::Unknown(UnknownCause::DroppedUnplantable) => (2, 3),
            CodeCheckStatus::NotConfigured(reason) => (
                3,
                match reason {
                    R::NotDeclared => 0,
                    R::NotProbed => 1,
                    R::NoPlace => 2,
                    R::Unprobeable { .. } => 3,
                    R::NotRead(_) => 4,
                    R::SetupChangedPlace { .. } => 5,
                    R::TooManyPlaces(_) => 6,
                },
            ),
        }
    }

    /// Every case and reason of a code check is in a `FixVerified` of the
    /// corpus (ADR-084, D6), so the replay gate renders each of them in
    /// its two child processes.
    #[test]
    fn every_code_check_status_reaches_a_scenario() {
        let mut seen = BTreeSet::new();
        for scenario in all() {
            for event in &scenario.events {
                if let RunEvent::FixVerified { checks, .. } = event {
                    seen.insert(shape(checks.lint));
                    seen.insert(shape(checks.typecheck));
                }
            }
        }
        let every: BTreeSet<(u8, u8)> = crate::gate::every_code_check_status()
            .into_iter()
            .map(shape)
            .collect();
        assert_eq!(every.len(), 15);
        assert_eq!(seen, every);
    }

    #[test]
    fn expectations_and_scenarios_are_a_bijection() {
        let scenarios: Vec<&str> = all().iter().map(|s| s.name).collect();
        let expected: Vec<&str> = expectations().iter().map(|e| e.name).collect();
        assert_eq!(scenarios.len(), 87);
        assert_eq!(scenarios.len(), expected.len());
        let a: BTreeSet<&str> = scenarios.into_iter().collect();
        let b: BTreeSet<&str> = expected.into_iter().collect();
        assert_eq!(a.len(), 87, "scenario names are unique");
        assert_eq!(a, b);
    }

    #[test]
    fn scenario_names_are_unique_and_kebab_case() {
        let mut names = BTreeSet::new();
        for s in all() {
            assert!(!s.name.is_empty());
            assert!(
                s.name
                    .bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-')),
                "{}",
                s.name
            );
            assert!(names.insert(s.name), "duplicate {}", s.name);
        }
    }

    #[test]
    fn corpus_evidence_refs_parse() {
        for r in [test_ref(), analysis_ref(), diff_ref()] {
            assert_eq!(EvidenceRef::parse(r.as_str()), Ok(r.clone()));
        }
        for t in [
            triage_transcript(),
            reproduction_transcript(),
            root_cause_transcript(),
            fix_transcript(),
        ] {
            match t {
                Transcript::Stored(r) => {
                    assert_eq!(EvidenceRef::parse(r.as_str()), Ok(r.clone()));
                }
                other => panic!("not a stored transcript: {other:?}"),
            }
        }
    }

    #[test]
    fn corpus_shas_parse() {
        assert_eq!(CommitSha::parse(BASE), Ok(base()));
        assert_eq!(
            CommitSha::parse(OTHER_SHA),
            Ok(CommitSha::from_corpus(OTHER_SHA))
        );
    }

    #[test]
    fn every_state_event_pair_is_exercised() {
        // A state is identified by what it expects: Intake, the ten
        // waiting states (each expects another kind) and Done (None).
        let states: Vec<Option<EventKind>> = core::iter::once(None)
            .chain(
                EventKind::ALL
                    .into_iter()
                    .filter(|&k| k != EventKind::JobFailed)
                    .map(Some),
            )
            .collect();
        assert_eq!(states.len(), 12);
        let mut seen = BTreeSet::new();
        let mut accepted = BTreeSet::new();
        for (_, trace) in traces() {
            for e in trace.entries {
                seen.insert((e.expected, e.got));
                if legal(e.expected, e.got) {
                    if e.result.is_ok() {
                        accepted.insert((e.expected, e.got));
                    }
                    assert!(
                        !matches!(e.result, Err(DomainError::UnexpectedEvent { .. })),
                        "legal pair rejected: {:?}",
                        (e.expected, e.got)
                    );
                } else {
                    assert_eq!(
                        e.result,
                        Err(DomainError::UnexpectedEvent {
                            expected: e.expected,
                            got: e.got,
                        })
                    );
                }
            }
        }
        let mut legal_pairs = 0;
        for &state in &states {
            for got in EventKind::ALL {
                assert!(
                    seen.contains(&(state, got)),
                    "not exercised: {:?}",
                    (state, got)
                );
                if legal(state, got) {
                    legal_pairs += 1;
                    assert!(
                        accepted.contains(&(state, got)),
                        "never accepted: {:?}",
                        (state, got)
                    );
                }
            }
        }
        assert_eq!(seen.len(), 144);
        assert_eq!(legal_pairs, 21);
        assert_eq!(accepted.len(), 21);
    }

    #[test]
    fn budget_rule_covers_every_usage_event() {
        let no_usage = [
            EventKind::TicketReceived,
            EventKind::QuestionsPosted,
            EventKind::PullRequestOpened,
        ];
        let usage_kinds: Vec<EventKind> = EventKind::ALL
            .into_iter()
            .filter(|k| !no_usage.contains(k))
            .collect();
        assert_eq!(usage_kinds.len(), 9);
        let traces = traces();
        for kind in usage_kinds {
            let crossed = traces.iter().any(|(_, t)| {
                t.entries.iter().any(|e| {
                    e.got == kind
                        && e.result.is_ok()
                        && matches!(e.stage, Stage::Done(Outcome::BudgetExceeded(_)))
                })
            });
            assert!(crossed, "no scenario crosses the budget on {kind:?}");
        }
        let delivered_over = traces.iter().any(|(_, t)| {
            let carried = t.entries.iter().find_map(|e| match (&e.got, &e.result) {
                (EventKind::FixVerified, Ok(commands)) => match commands.as_slice() {
                    [
                        RunCommand::OpenPullRequest {
                            overrun: Some(o), ..
                        },
                    ] => Some(*o),
                    _ => None,
                },
                _ => None,
            });
            let delivered = match t.run.stage() {
                Stage::Done(Outcome::Delivered {
                    overrun: Some(o), ..
                }) => Some(o),
                _ => None,
            };
            carried.is_some() && carried == delivered
        });
        assert!(
            delivered_over,
            "no over-budget fix is delivered with its overrun"
        );
    }

    #[test]
    fn new_rejects_zero_limits() {
        let id = || RunId::new(String::from("run-1"));
        assert_eq!(
            Run::new(id(), usage_budget(0, 1)),
            Err(DomainError::InvalidBudget(BudgetDimension::Cost))
        );
        assert_eq!(
            Run::new(id(), usage_budget(1, 0)),
            Err(DomainError::InvalidBudget(BudgetDimension::Duration))
        );
        assert_eq!(
            Run::new(id(), usage_budget(0, 0)),
            Err(DomainError::InvalidBudget(BudgetDimension::Cost))
        );
        let run = Run::new(id(), usage_budget(1, 1)).expect("1 and 1 are valid limits");
        assert_eq!(run.stage(), Stage::Intake);
        assert_eq!(run.expects(), Some(EventKind::TicketReceived));
        assert_eq!(run.spent(), Usage::default());
        assert_eq!(run.id().as_str(), "run-1");
    }

    fn usage_budget(cost_micro_usd: u64, duration_ms: u64) -> Budget {
        Budget {
            cost_micro_usd,
            duration_ms,
        }
    }

    fn final_record(name: &str) -> Record {
        let scenario = all()
            .into_iter()
            .find(|s| s.name == name)
            .expect("scenario exists");
        let trace = fold(&scenario).expect("valid budget");
        trace.run.record().expect("the run is past intake")
    }

    fn scenario_named(name: &str) -> Scenario {
        all()
            .into_iter()
            .find(|s| s.name == name)
            .expect("scenario exists")
    }

    #[test]
    fn blank_event_fields_leave_the_run_unchanged() {
        // Folding the events up to the first blank text and folding the same
        // events plus the two rejected ones must give the same run: nothing
        // advances and nothing is charged (the rejected JobFailed events
        // carry usage).
        for name in [
            "reference-blank-questions",
            "reference-blank-pull-request",
            "job-failed-blank-detail",
        ] {
            let full = scenario_named(name);
            let n = full.events.len();
            let before = Scenario {
                events: full.events[..n - 3].to_vec(),
                ..full.clone()
            };
            let rejected = Scenario {
                events: full.events[..n - 1].to_vec(),
                ..full.clone()
            };
            let a = fold(&before).expect("valid budget");
            let b = fold(&rejected).expect("valid budget");
            assert_eq!(a.run, b.run, "{name}");
            for entry in &b.entries[n - 3..] {
                assert_eq!(
                    entry.result,
                    Err(DomainError::BlankEventField(entry.got)),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn finished_runs_keep_their_evidence() {
        // Over budget with a failing fix gate: the failing checks stay.
        match final_record("budget-over-fix-fails") {
            Record::Verified(v) => {
                assert_eq!(v.checks.previously_green_tests, CheckStatus::Failed);
                assert_eq!(v.overrun, None);
            }
            other => panic!("unexpected record {other:?}"),
        }
        // Over budget, then the forge fails: the verified diff stays.
        match final_record("budget-over-then-forge-fails") {
            Record::Verified(v) => {
                assert_eq!(v.fixed.diff, diff_ref());
                assert!(v.overrun.is_some());
            }
            other => panic!("unexpected record {other:?}"),
        }
        // A refused patch keeps the diff, and so does one over the budget.
        for name in ["patch-refused", "patch-refused-over-budget"] {
            match final_record(name) {
                Record::Fixed(f) => assert_eq!(f.diff, diff_ref(), "{name}"),
                other => panic!("{name}: unexpected record {other:?}"),
            }
        }
        // A failed root-cause gate keeps the analysis and its citations.
        match final_record("root-cause-mismatch") {
            Record::Analyzed(a) => {
                assert_eq!(a.analysis, analysis_ref());
                assert_eq!(a.citations, citations());
            }
            other => panic!("unexpected record {other:?}"),
        }
        // A failed reproduction gate keeps the test.
        match final_record("reproduction-unknown") {
            Record::Reproduced(r) => assert_eq!(r.test, test_ref()),
            other => panic!("unexpected record {other:?}"),
        }
    }

    // Transcripts (ADR-069, D2).

    fn transcripts_of(name: &str) -> Vec<JobTranscript> {
        let trace = fold(&scenario_named(name)).expect("valid budget");
        trace.run.transcripts().to_vec()
    }

    fn entry(job: EventKind, transcript: Transcript) -> JobTranscript {
        JobTranscript { job, transcript }
    }

    /// The ten waiting states, each as the events that reach it.
    fn waiting_states() -> Vec<Vec<RunEvent>> {
        let mut states = vec![head(1), with(head(1), vec![needs(questions(), JOB)])];
        states.extend((2..=9).map(head));
        states
    }

    #[test]
    fn agent_result_kinds_are_the_four_that_carry_a_transcript() {
        let agent: Vec<EventKind> = EventKind::ALL
            .into_iter()
            .filter(|k| k.is_agent_result())
            .collect();
        assert_eq!(
            agent,
            vec![
                EventKind::TriageFinished,
                EventKind::ReproductionWritten,
                EventKind::RootCauseProposed,
                EventKind::FixWritten,
            ]
        );
        for kind in EventKind::ALL {
            let carries = sample(kind).transcript().is_some();
            assert_eq!(
                carries,
                kind.is_agent_result() || kind == EventKind::JobFailed,
                "{kind:?}"
            );
        }
    }

    #[test]
    fn transcript_rule_over_every_waiting_state() {
        let values = || {
            vec![
                triage_transcript(),
                Transcript::NotProduced,
                Transcript::NotRun,
                Transcript::NotStored,
            ]
        };
        let states = waiting_states();
        assert_eq!(states.len(), 10);
        let (mut accepted, mut rejected) = (0, 0);
        for prefix in states {
            let before = fold(&scenario("rule", prefix.clone())).expect("valid budget");
            let awaiting = before.run.expects().expect("a waiting state");
            for transcript in values() {
                let event = failed_t(JOB, transcript.clone());
                let after = fold(&scenario("rule", with(prefix.clone(), vec![event])))
                    .expect("valid budget");
                let last = after.entries.last().expect("one event more");
                let legal = awaiting.is_agent_result() || transcript == Transcript::NotRun;
                if legal {
                    accepted += 1;
                    assert_eq!(last.result, Ok(vec![]), "{awaiting:?} {transcript:?}");
                    assert!(
                        matches!(
                            after.run.stage(),
                            Stage::Done(Outcome::JobFailed { awaiting: a, .. }) if a == awaiting
                        ),
                        "{awaiting:?} {transcript:?}"
                    );
                    let mut want = before.run.transcripts().to_vec();
                    if awaiting.is_agent_result() {
                        want.push(entry(awaiting, transcript.clone()));
                    }
                    assert_eq!(after.run.transcripts(), want.as_slice());
                } else {
                    rejected += 1;
                    assert_eq!(
                        last.result,
                        Err(DomainError::TranscriptOutsideAgentJob(awaiting)),
                        "{transcript:?}"
                    );
                    // Not charged and not advanced: the run is the one before.
                    assert_eq!(after.run, before.run, "{awaiting:?} {transcript:?}");
                }
            }
        }
        assert_eq!(accepted, 22);
        assert_eq!(rejected, 18);
    }

    #[test]
    fn blank_detail_precedes_the_transcript_rule() {
        let trace =
            fold(&scenario_named("blank-detail-before-transcript-rule")).expect("valid budget");
        let n = trace.entries.len();
        assert_eq!(
            trace.entries[n - 3].expected,
            Some(EventKind::CitationsChecked)
        );
        assert_eq!(
            trace.entries[n - 3].result,
            Err(DomainError::BlankEventField(EventKind::JobFailed))
        );
        assert_eq!(
            trace.entries[n - 2].result,
            Err(DomainError::TranscriptOutsideAgentJob(
                EventKind::CitationsChecked
            ))
        );
        assert_eq!(trace.entries[n - 1].result, Ok(vec![]));
    }

    #[test]
    fn no_agent_job_no_transcript_entry() {
        for name in [
            "reject-in-intake",
            "ticket-blank-title",
            "ticket-blank-key",
            "reject-in-triage",
        ] {
            assert_eq!(transcripts_of(name), vec![], "{name}");
        }
        let intake = Run::new(RunId::new(String::from("run-1")), BUDGET).expect("valid");
        assert!(intake.transcripts().is_empty());
    }

    #[test]
    fn transcript_entries_follow_event_order() {
        use EventKind as K;
        assert_eq!(
            transcripts_of("delivered"),
            vec![
                entry(K::TriageFinished, triage_transcript()),
                entry(K::ReproductionWritten, reproduction_transcript()),
                entry(K::RootCauseProposed, root_cause_transcript()),
                entry(K::FixWritten, fix_transcript()),
            ]
        );
        let failed = transcripts_of("transcript-not-stored");
        assert_eq!(failed.len(), 4);
        assert_eq!(failed[0], entry(K::TriageFinished, triage_transcript()));
        assert_eq!(failed[3], entry(K::FixWritten, Transcript::NotStored));
        assert_eq!(
            transcripts_of("transcripts-not-produced"),
            [
                K::TriageFinished,
                K::ReproductionWritten,
                K::RootCauseProposed,
                K::FixWritten
            ]
            .into_iter()
            .map(|job| entry(job, Transcript::NotProduced))
            .collect::<Vec<_>>()
        );
        assert_eq!(
            transcripts_of("agent-failed-before-model"),
            vec![entry(K::TriageFinished, Transcript::NotRun)]
        );
        // A JobFailed outside an agent job adds no entry.
        assert_eq!(transcripts_of("transcript-outside-agent-job").len(), 2);
        assert_eq!(transcripts_of("job-failed-pull-request").len(), 4);
    }

    #[test]
    fn equal_transcript_references_are_both_kept() {
        let events = vec![received(), ready(JOB), written_t(JOB, triage_transcript())];
        let trace = fold(&scenario("equal", events)).expect("valid budget");
        assert_eq!(
            trace.run.transcripts(),
            [
                entry(EventKind::TriageFinished, triage_transcript()),
                entry(EventKind::ReproductionWritten, triage_transcript()),
            ]
            .as_slice()
        );
    }

    #[test]
    fn transcript_kept_when_the_budget_ends_the_run() {
        for (name, job, transcript) in [
            (
                "transcript-kept-over-budget",
                EventKind::RootCauseProposed,
                root_cause_transcript(),
            ),
            (
                "budget-stops-fix-written",
                EventKind::FixWritten,
                fix_transcript(),
            ),
            (
                "budget-beats-job-failed",
                EventKind::TriageFinished,
                Transcript::NotRun,
            ),
        ] {
            let trace = fold(&scenario_named(name)).expect("valid budget");
            assert!(
                matches!(trace.run.stage(), Stage::Done(Outcome::BudgetExceeded(_))),
                "{name}"
            );
            assert_eq!(
                trace.run.transcripts().last(),
                Some(&entry(job, transcript)),
                "{name}"
            );
        }
    }

    #[test]
    fn invalid_triage_keeps_its_transcript() {
        for name in ["triage-no-questions", "triage-blank-question"] {
            let trace = fold(&scenario_named(name)).expect("valid budget");
            assert!(
                matches!(
                    trace.run.stage(),
                    Stage::Done(Outcome::InvalidAgentOutput { .. })
                ),
                "{name}"
            );
            assert_eq!(
                trace.run.transcripts(),
                [entry(EventKind::TriageFinished, triage_transcript())].as_slice(),
                "{name}"
            );
        }
    }

    #[test]
    fn every_answered_agent_job_has_one_entry() {
        let traces = traces();
        assert_eq!(traces.len(), 87);
        for (scenario, trace) in traces {
            let name = scenario.name;
            let want: Vec<JobTranscript> = trace
                .entries
                .iter()
                .zip(&scenario.events)
                .filter(|(e, _)| e.result.is_ok())
                .filter_map(|(e, event)| {
                    let job = e.expected?;
                    let answered = e.got == job || e.got == EventKind::JobFailed;
                    (job.is_agent_result() && answered)
                        .then(|| entry(job, event.transcript().cloned().expect("carries one")))
                })
                .collect();
            assert_eq!(trace.run.transcripts(), want.as_slice(), "{name}");
        }
    }

    /// Where a build ended, as a label.
    fn end_of(stage: &BuildStage) -> &'static str {
        use crate::build::BuildOutcome;
        match stage {
            BuildStage::Done(BuildOutcome::Ready { .. }) => "ready",
            BuildStage::Done(BuildOutcome::Question { .. }) => "question",
            BuildStage::Done(BuildOutcome::Exhausted { .. }) => "exhausted",
            BuildStage::Done(BuildOutcome::Failed { .. }) => "failed",
            BuildStage::Done(BuildOutcome::OverBudget(_)) => "over-budget",
            BuildStage::Propose => "propose",
            BuildStage::Try => "try",
            BuildStage::Confirm => "confirm",
            BuildStage::Probe => "probe",
            BuildStage::Plant => "plant",
            BuildStage::Adopt => "adopt",
            BuildStage::Intake => "other",
        }
    }

    /// Every build scenario ends where it should, the corpus names are
    /// unique, and every build error an event can cause occurs in it.
    #[test]
    fn every_build_scenario_matches_its_expectation() {
        let want: BTreeMap<&str, &str> = [
            ("build-agent-ready", "ready"),
            ("build-probe-drops-a-check", "ready"),
            ("build-probe-silent-typecheck", "ready"),
            ("build-operator-ready", "ready"),
            ("build-operator-refused", "exhausted"),
            ("build-question-first", "question"),
            ("build-exhausted", "exhausted"),
            ("build-flaky-then-question", "question"),
            ("build-unsound-plants", "propose"),
            ("build-guarded-ready", "ready"),
            ("build-guard-unsound", "propose"),
            ("build-retried-plants", "propose"),
            ("build-wrong-run", "propose"),
            ("build-counted-unsound", "propose"),
            ("build-blank-fields", "failed"),
            ("build-over-budget", "over-budget"),
            ("build-rejects-when-done", "ready"),
            ("build-rejects-at-intake", "other"),
            ("build-rejects-at-propose", "propose"),
            ("build-rejects-at-try", "try"),
            ("build-rejects-at-confirm", "confirm"),
            ("build-rejects-at-probe", "probe"),
            ("build-rejects-at-plant", "plant"),
            ("build-rejects-at-adopt", "adopt"),
        ]
        .into_iter()
        .collect();
        let corpus = builds();
        let names: BTreeSet<&str> = corpus.iter().map(|s| s.name).collect();
        assert_eq!(names.len(), corpus.len(), "duplicate build scenario names");
        assert_eq!(
            names,
            want.keys().copied().collect(),
            "unlisted build scenario"
        );
        let mut errors = BTreeSet::new();
        for scenario in &corpus {
            let trace = fold_build(scenario).expect("valid limits");
            for entry in &trace.entries {
                match &entry.result {
                    Err(DomainError::UnexpectedBuildEvent { .. }) => errors.insert("unexpected"),
                    Err(DomainError::BlankBuildField(_)) => errors.insert("blank"),
                    Err(DomainError::OperatorExemption) => errors.insert("exemption"),
                    Err(DomainError::WrongConfirmationRun { .. }) => errors.insert("run"),
                    Err(other) => panic!("{}: {other:?}", scenario.name),
                    Ok(_) => false,
                };
            }
            assert_eq!(
                end_of(&trace.build.stage()),
                want[scenario.name],
                "{}",
                scenario.name
            );
        }
        assert_eq!(
            errors,
            ["unexpected", "blank", "exemption", "run"]
                .into_iter()
                .collect()
        );
    }

    /// Every rejected (state, event) pair of a build is in the corpus.
    #[test]
    fn build_rejections_cover_every_pair() {
        let corpus = builds();
        let mut pairs = BTreeSet::new();
        for scenario in &corpus {
            for entry in fold_build(scenario).expect("valid limits").entries {
                if let Err(DomainError::UnexpectedBuildEvent { expected, got }) = entry.result {
                    pairs.insert((expected, got));
                }
            }
        }
        let waits = [
            None,
            Some(BuildEventKind::Requested),
            Some(BuildEventKind::ProposalWritten),
            Some(BuildEventKind::TrialFinished),
            Some(BuildEventKind::ConfirmationFinished),
            Some(BuildEventKind::ChecksProbed),
            Some(BuildEventKind::PlantsFinished),
            Some(BuildEventKind::Adopted),
        ];
        for waiting in waits {
            for got in BuildEventKind::ALL {
                let accepted = match waiting {
                    None => false,
                    Some(BuildEventKind::Requested) => got == BuildEventKind::Requested,
                    Some(kind) => got == kind || got == BuildEventKind::JobFailed,
                };
                assert_eq!(
                    pairs.contains(&(waiting, got)),
                    !accepted,
                    "{waiting:?} / {got:?}"
                );
            }
        }
    }

    /// The probe's verdicts reach `Ready`, and the adoption keeps only the
    /// kept checks (ADR-080, D6): J10 and J9 each drop the typecheck, a
    /// sound probe keeps both, a configuration without checks has none.
    #[test]
    fn build_probe_verdicts_reach_ready_and_adopt() {
        use crate::build::BuildOutcome;
        use crate::build_judge::{CheckVerdict, ProbeRule};
        for (name, typecheck) in [
            ("build-agent-ready", None),
            ("build-probe-drops-a-check", Some(ProbeRule::CleanWithoutIt)),
            (
                "build-probe-silent-typecheck",
                Some(ProbeRule::FindsItsPlant),
            ),
        ] {
            let scenario = builds()
                .into_iter()
                .find(|s| s.name == name)
                .expect("in the corpus");
            let trace = fold_build(&scenario).expect("valid limits");
            let adopt = trace
                .entries
                .iter()
                .filter_map(|e| e.result.as_ref().ok())
                .flatten()
                .find_map(|c| match c {
                    BuildCommand::Adopt { checks, .. } => Some(checks.clone()),
                    _ => None,
                })
                .expect("adopted");
            let BuildStage::Done(BuildOutcome::Ready { checks, .. }) = trace.build.stage() else {
                panic!("{name}: not ready");
            };
            assert_eq!(checks.len(), 2, "{name}");
            assert_eq!(checks[0], (CodeCheck::Lint, CheckVerdict::Kept), "{name}");
            match typecheck {
                None => {
                    assert_eq!(checks[1], (CodeCheck::Typecheck, CheckVerdict::Kept));
                    assert_eq!(adopt, vec![CodeCheck::Lint, CodeCheck::Typecheck]);
                }
                Some(want) => {
                    assert!(
                        matches!(
                            &checks[1],
                            (CodeCheck::Typecheck, CheckVerdict::NotConfigured { rule, .. })
                                if *rule == want
                        ),
                        "{name}: {:?}",
                        checks[1]
                    );
                    assert_eq!(adopt, vec![CodeCheck::Lint], "{name}");
                }
            }
        }
        let scenario = builds()
            .into_iter()
            .find(|s| s.name == "build-unsound-plants")
            .expect("in the corpus");
        let trace = fold_build(&scenario).expect("valid limits");
        assert_eq!(end_of(&trace.build.stage()), "propose");
    }
    /// J11 (ADR-105): the guarded scenario goes back to the agent with the
    /// restart rule named.
    #[test]
    fn build_guard_unsound_names_the_restart_rule() {
        let scenario = builds()
            .into_iter()
            .find(|s| s.name == "build-guard-unsound")
            .expect("in the corpus");
        let trace = fold_build(&scenario).expect("valid limits");
        let text = alloc::format!("{:?}", trace.build);
        assert!(text.contains("Guard(Restart)"), "{text}");
    }
}
