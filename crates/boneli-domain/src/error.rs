//! Errors: input the run cannot accept (ADR-002).
//!
//! A [`DomainError`] means the caller sent something wrong: an event out of
//! sequence, invalid intake input, a blank forge reference, job failure detail
//! or evidence reference, a transcript on a job that ran no model, an
//! invalid budget or a malformed SHA; for a build (ADR-072, D6) also a
//! blank build id, attempts out of range, a blank question or refusal, an
//! exemption on the operator's configuration or a wrong confirmation run.
//! The
//! run does not advance. Bad agent output is not an error; it ends the run
//! with an outcome (fail closed, `docs/ARCHITECTURE.md`, "Debugging line").

use core::fmt;

use crate::budget::BudgetDimension;
use crate::build_event::BuildEventKind;
use crate::event::EventKind;
use crate::values::TicketField;

/// Input the run cannot accept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainError {
    /// The event is not legal in the run's current state.
    UnexpectedEvent {
        /// The event kind the run waits for; `None` once the run is done.
        expected: Option<EventKind>,
        /// The event kind that arrived.
        got: EventKind,
    },
    /// A required ticket field is blank.
    InvalidTicket(TicketField),
    /// An event carries a blank required text (see
    /// [`crate::values::is_blank`]): the forge reference of
    /// `QuestionsPosted` or `PullRequestOpened`, or the detail of
    /// `JobFailed`. The kind names the field; a finished run would point at
    /// no evidence.
    BlankEventField(EventKind),
    /// A blank evidence reference (see [`crate::values::is_blank`]).
    BlankEvidenceRef,
    /// A `JobFailed` while the run waits for a result that is not an agent
    /// job's carries a transcript other than
    /// [`crate::values::Transcript::NotRun`]: no model runs there
    /// (ADR-069, D2). The kind is the one the run waits for.
    TranscriptOutsideAgentJob(EventKind),
    /// A budget limit is zero.
    InvalidBudget(BudgetDimension),
    /// Not a full lowercase SHA-1 or SHA-256 object name.
    InvalidCommitSha,
    /// A blank build identifier (see [`crate::values::is_blank`]).
    BlankBuildId,
    /// A build's attempts outside 1 to 32 (ADR-072, D6).
    InvalidAttempts(u32),
    /// The event is not legal in the build's current state (ADR-072, D6).
    UnexpectedBuildEvent {
        /// The event kind the build waits for; `None` once it is done.
        expected: Option<BuildEventKind>,
        /// The event kind that arrived.
        got: BuildEventKind,
    },
    /// A build event carries a blank required text: a question, a refusal
    /// detail or a `JobFailed` detail. The kind names the event.
    BlankBuildField(BuildEventKind),
    /// A trial of the operator's configuration reports an exemption: an
    /// operator's reference is never exempted (ADR-072, D1).
    OperatorExemption,
    /// A confirmation names another run than the one the build waits for.
    WrongConfirmationRun {
        /// The run the build waits for.
        expected: u32,
        /// The run the event names.
        got: u32,
    },
}

impl fmt::Display for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DomainError::UnexpectedEvent {
                expected: Some(expected),
                got,
            } => write!(
                f,
                "unexpected event {got:?}, the run waits for {expected:?}"
            ),
            DomainError::UnexpectedEvent {
                expected: None,
                got,
            } => write!(f, "unexpected event {got:?}, the run is done"),
            DomainError::InvalidTicket(field) => write!(f, "ticket field {field:?} is blank"),
            DomainError::BlankEventField(kind) => {
                write!(f, "{kind:?} carries a blank required text")
            }
            DomainError::BlankEvidenceRef => f.write_str("blank evidence reference"),
            DomainError::TranscriptOutsideAgentJob(awaiting) => write!(
                f,
                "JobFailed names a transcript, but the run waits for {awaiting:?}, which runs no model"
            ),
            DomainError::InvalidBudget(dimension) => {
                write!(f, "budget limit {dimension:?} is zero")
            }
            DomainError::InvalidCommitSha => {
                f.write_str("not a full lowercase SHA-1 or SHA-256 object name")
            }
            DomainError::BlankBuildId => f.write_str("blank build identifier"),
            DomainError::InvalidAttempts(attempts) => {
                write!(f, "{attempts} attempts is outside 1 to 32")
            }
            DomainError::UnexpectedBuildEvent {
                expected: Some(expected),
                got,
            } => write!(
                f,
                "unexpected build event {got:?}, the build waits for {expected:?}"
            ),
            DomainError::UnexpectedBuildEvent {
                expected: None,
                got,
            } => write!(f, "unexpected build event {got:?}, the build is done"),
            DomainError::BlankBuildField(kind) => {
                write!(f, "{kind:?} carries a blank required text")
            }
            DomainError::OperatorExemption => {
                f.write_str("a trial of the operator's configuration reports an exemption")
            }
            DomainError::WrongConfirmationRun { expected, got } => write!(
                f,
                "the confirmation names run {got}, the build waits for run {expected}"
            ),
        }
    }
}

impl core::error::Error for DomainError {}
