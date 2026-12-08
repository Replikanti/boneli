//! Events: what the application reports back to a run (ADR-002).
//!
//! Every job result carries the job's [`Usage`]; the two forge results
//! (`QuestionsPosted`, `PullRequestOpened`) and the ticket spend no agent
//! budget and carry none. `PatchChecked` is the patch policy's result
//! between `FixWritten` and `FixVerified` (ADR-023, D1). The four agent
//! results and `JobFailed` also carry the job's [`Transcript`]: the
//! reference of the stored model transcript, or why there is none
//! (ADR-069, D2).

use alloc::string::String;
use alloc::vec::Vec;

use crate::budget::Usage;
use crate::gate::{CitationStatus, FixChecks, PatchCheck, TestStatus};
use crate::values::{Citation, CommitSha, EvidenceRef, Ticket, Transcript};

/// The result of triage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TriageVerdict {
    /// The ticket has enough information to start.
    Ready,
    /// Information is missing; the run posts these questions and ends.
    NeedsInformation {
        /// The questions for the reporter, at least one, none blank.
        questions: Vec<String>,
    },
}

/// One input to [`crate::Run::handle`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunEvent {
    /// Intake: the ticket and the base commit the run works on.
    TicketReceived {
        /// The bug report.
        ticket: Ticket,
        /// The commit everything is reproduced and verified against.
        base: CommitSha,
    },
    /// The triage job finished.
    TriageFinished {
        /// Its verdict.
        verdict: TriageVerdict,
        /// What the job consumed.
        usage: Usage,
        /// The job's model transcript (ADR-069).
        transcript: Transcript,
    },
    /// The forge posted the triage questions.
    QuestionsPosted {
        /// The forge's reference to the comment; must not be blank.
        reference: String,
    },
    /// The agent wrote a reproduction test.
    ReproductionWritten {
        /// The stored test.
        test: EvidenceRef,
        /// What the job consumed.
        usage: Usage,
        /// The job's model transcript (ADR-069).
        transcript: Transcript,
    },
    /// The reproduction test ran on the base SHA.
    ReproductionChecked {
        /// How it ended.
        status: TestStatus,
        /// What the job consumed.
        usage: Usage,
    },
    /// The agent proposed a root cause.
    RootCauseProposed {
        /// The stored analysis.
        analysis: EvidenceRef,
        /// Its citations.
        citations: Vec<Citation>,
        /// What the job consumed.
        usage: Usage,
        /// The job's model transcript (ADR-069).
        transcript: Transcript,
    },
    /// The citations were verified against the base SHA.
    CitationsChecked {
        /// One result per citation, in citation order.
        results: Vec<CitationStatus>,
        /// What the job consumed.
        usage: Usage,
    },
    /// The agent wrote a fix.
    FixWritten {
        /// The stored diff.
        diff: EvidenceRef,
        /// What the job consumed.
        usage: Usage,
        /// The job's model transcript (ADR-069).
        transcript: Transcript,
    },
    /// The patch policy judged the diff, applied to the base (ADR-023).
    PatchChecked {
        /// The limits it was judged against and the verdict, or the path
        /// that left it nothing to judge.
        check: PatchCheck,
        /// What the job consumed.
        usage: Usage,
    },
    /// The fix was checked in a clean sandbox.
    FixVerified {
        /// The observations of the fix gate.
        checks: FixChecks,
        /// What the job consumed.
        usage: Usage,
    },
    /// The forge opened the pull request.
    PullRequestOpened {
        /// The forge's reference to the pull request; must not be blank.
        reference: String,
    },
    /// The job or forge call the run waits for failed.
    JobFailed {
        /// What went wrong, as reported; must not be blank, because it is
        /// the only evidence of why the run ended.
        detail: String,
        /// What the job consumed before it failed.
        usage: Usage,
        /// The transcript of the agent job that failed; [`Transcript::NotRun`]
        /// when the run waited for a verifier, patch-check or forge result,
        /// because no model ran (ADR-069, D2).
        transcript: Transcript,
    },
}

/// The kind of a [`RunEvent`], without its data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EventKind {
    /// [`RunEvent::TicketReceived`].
    TicketReceived,
    /// [`RunEvent::TriageFinished`].
    TriageFinished,
    /// [`RunEvent::QuestionsPosted`].
    QuestionsPosted,
    /// [`RunEvent::ReproductionWritten`].
    ReproductionWritten,
    /// [`RunEvent::ReproductionChecked`].
    ReproductionChecked,
    /// [`RunEvent::RootCauseProposed`].
    RootCauseProposed,
    /// [`RunEvent::CitationsChecked`].
    CitationsChecked,
    /// [`RunEvent::FixWritten`].
    FixWritten,
    /// [`RunEvent::PatchChecked`].
    PatchChecked,
    /// [`RunEvent::FixVerified`].
    FixVerified,
    /// [`RunEvent::PullRequestOpened`].
    PullRequestOpened,
    /// [`RunEvent::JobFailed`].
    JobFailed,
}

impl EventKind {
    /// Every kind, in declaration order.
    pub const ALL: [EventKind; 12] = [
        EventKind::TicketReceived,
        EventKind::TriageFinished,
        EventKind::QuestionsPosted,
        EventKind::ReproductionWritten,
        EventKind::ReproductionChecked,
        EventKind::RootCauseProposed,
        EventKind::CitationsChecked,
        EventKind::FixWritten,
        EventKind::PatchChecked,
        EventKind::FixVerified,
        EventKind::PullRequestOpened,
        EventKind::JobFailed,
    ];

    /// Whether this kind is the result of an agent job, the four kinds
    /// that carry a model's [`Transcript`] (ADR-069, D2).
    pub fn is_agent_result(self) -> bool {
        matches!(
            self,
            EventKind::TriageFinished
                | EventKind::ReproductionWritten
                | EventKind::RootCauseProposed
                | EventKind::FixWritten
        )
    }
}

impl RunEvent {
    /// The event's kind.
    pub fn kind(&self) -> EventKind {
        match self {
            RunEvent::TicketReceived { .. } => EventKind::TicketReceived,
            RunEvent::TriageFinished { .. } => EventKind::TriageFinished,
            RunEvent::QuestionsPosted { .. } => EventKind::QuestionsPosted,
            RunEvent::ReproductionWritten { .. } => EventKind::ReproductionWritten,
            RunEvent::ReproductionChecked { .. } => EventKind::ReproductionChecked,
            RunEvent::RootCauseProposed { .. } => EventKind::RootCauseProposed,
            RunEvent::CitationsChecked { .. } => EventKind::CitationsChecked,
            RunEvent::FixWritten { .. } => EventKind::FixWritten,
            RunEvent::PatchChecked { .. } => EventKind::PatchChecked,
            RunEvent::FixVerified { .. } => EventKind::FixVerified,
            RunEvent::PullRequestOpened { .. } => EventKind::PullRequestOpened,
            RunEvent::JobFailed { .. } => EventKind::JobFailed,
        }
    }

    /// The usage the event carries; `None` for intake and forge results.
    pub fn usage(&self) -> Option<Usage> {
        match self {
            RunEvent::TicketReceived { .. }
            | RunEvent::QuestionsPosted { .. }
            | RunEvent::PullRequestOpened { .. } => None,
            RunEvent::TriageFinished { usage, .. }
            | RunEvent::ReproductionWritten { usage, .. }
            | RunEvent::ReproductionChecked { usage, .. }
            | RunEvent::RootCauseProposed { usage, .. }
            | RunEvent::CitationsChecked { usage, .. }
            | RunEvent::FixWritten { usage, .. }
            | RunEvent::PatchChecked { usage, .. }
            | RunEvent::FixVerified { usage, .. }
            | RunEvent::JobFailed { usage, .. } => Some(*usage),
        }
    }

    /// The transcript the event carries; `None` for the seven kinds that
    /// carry none (ADR-069, D2).
    pub fn transcript(&self) -> Option<&Transcript> {
        match self {
            RunEvent::TriageFinished { transcript, .. }
            | RunEvent::ReproductionWritten { transcript, .. }
            | RunEvent::RootCauseProposed { transcript, .. }
            | RunEvent::FixWritten { transcript, .. }
            | RunEvent::JobFailed { transcript, .. } => Some(transcript),
            RunEvent::TicketReceived { .. }
            | RunEvent::QuestionsPosted { .. }
            | RunEvent::ReproductionChecked { .. }
            | RunEvent::CitationsChecked { .. }
            | RunEvent::PatchChecked { .. }
            | RunEvent::FixVerified { .. }
            | RunEvent::PullRequestOpened { .. } => None,
        }
    }
}
