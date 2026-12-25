//! Events and commands of the environment build (ADR-072, D6).
//!
//! The application reports what a port did as a [`BuildEvent`], and
//! [`crate::Build::handle`] answers with the [`BuildCommand`]s to run next,
//! as a run does with `RunEvent` and `RunCommand` (ADR-002). Every result
//! of a job or a pod carries the [`Usage`] it spent; the build's start
//! carries none.

use alloc::string::String;
use alloc::vec::Vec;

use crate::budget::Usage;
use crate::build::{
    AttemptFeedback, BuildSource, EgressSummary, ExemptionRecord, SuitePlan, TrialResult,
};
use crate::build_judge::{
    CodeCheck, CrashCodes, DeclaredCheck, PlantObservation, ProbeObservation,
};
use crate::values::{CommitSha, EvidenceRef, Transcript};

/// What the environment agent answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Proposal {
    /// A replica configuration, stored as evidence, and how each of its
    /// suites is judged.
    Config {
        /// The configuration's bytes as the agent wrote them.
        config: EvidenceRef,
        /// One plan per suite: the runner its plant templates are for and
        /// the directory the planted file goes in.
        suites: Vec<SuitePlan>,
    },
    /// The agent cannot go on without the operator; the build ends with
    /// this text. Must not be blank.
    Question {
        /// The question.
        text: String,
    },
}

/// One input to [`crate::Build::handle`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuildEvent {
    /// The build's start: the commit it builds for and where its
    /// configuration comes from.
    Requested {
        /// The commit every pod of the build is opened at.
        commit: CommitSha,
        /// The agent, or the operator's configuration.
        source: BuildSource,
    },
    /// The environment agent answered.
    ProposalWritten {
        /// Its answer.
        proposal: Proposal,
        /// The job's transcript in `Evidence`, or why there is none
        /// (ADR-069; ADR-072, D11).
        transcript: Transcript,
        /// What the job consumed.
        usage: Usage,
    },
    /// The trial of a configuration ended: check, prepare, open, the
    /// integrity checks and the first baseline (ADR-072, D6).
    TrialFinished {
        /// Every pull of the prepare that an operator exemption let in
        /// (ADR-032 S5, ADR-072 D1); none for an operator's configuration.
        exemptions: Vec<ExemptionRecord>,
        /// The prepare's egress session; `None` when the configuration
        /// names no egress and no session was opened.
        egress: Option<EgressSummary>,
        /// How the trial ended.
        result: TrialResult,
        /// What it consumed.
        usage: Usage,
    },
    /// One confirmation run ended: a fresh pod, the integrity checks and
    /// one baseline.
    ConfirmationFinished {
        /// Which run, 2 or 3; the trial is run 1.
        run: u32,
        /// How it ended.
        result: TrialResult,
        /// What it consumed.
        usage: Usage,
    },
    /// The code-check probe ended (ADR-080, D5): both pods, or none when
    /// the configuration declares no check or the commit has no place.
    ChecksProbed {
        /// The checks the probed layer declares, lint first, each with the
        /// time it runs at.
        declared: Vec<DeclaredCheck>,
        /// The files both pods planted into, in the order they were
        /// drawn.
        places: Vec<String>,
        /// The places pod L left without a plant because setup changed
        /// them, in the order of `places` (ADR-080, D3).
        skipped_l: Vec<String>,
        /// The same for pod T.
        skipped_t: Vec<String>,
        /// Every run of both pods.
        observations: Vec<ProbeObservation>,
        /// What the pods consumed.
        usage: Usage,
    },
    /// The planted runs of the judge ended (ADR-072, D7).
    PlantsFinished {
        /// One observation per selection the judge ran.
        observations: Vec<PlantObservation>,
        /// The suites the runner opened the guard pod P3 for, in plan
        /// order (ADR-105): J11 needs their twelve runs, so a P3 that did
        /// not run fails closed instead of passing unread.
        guarded: Vec<String>,
        /// What they consumed.
        usage: Usage,
    },
    /// The runner wrote the configuration it keeps (ADR-072, D5).
    Adopted {
        /// The adopted configuration, stored as evidence.
        config: EvidenceRef,
        /// What the adoption consumed.
        usage: Usage,
    },
    /// The job or port call the build waits for failed. Must not be
    /// blank: it is the only evidence of why the build ended.
    JobFailed {
        /// What went wrong, as reported.
        detail: String,
        /// What was consumed before it failed.
        usage: Usage,
    },
}

/// The kind of a [`BuildEvent`], without its data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BuildEventKind {
    /// [`BuildEvent::Requested`].
    Requested,
    /// [`BuildEvent::ProposalWritten`].
    ProposalWritten,
    /// [`BuildEvent::TrialFinished`].
    TrialFinished,
    /// [`BuildEvent::ConfirmationFinished`].
    ConfirmationFinished,
    /// [`BuildEvent::ChecksProbed`].
    ChecksProbed,
    /// [`BuildEvent::PlantsFinished`].
    PlantsFinished,
    /// [`BuildEvent::Adopted`].
    Adopted,
    /// [`BuildEvent::JobFailed`].
    JobFailed,
}

impl BuildEventKind {
    /// Every kind, in declaration order.
    pub const ALL: [BuildEventKind; 8] = [
        BuildEventKind::Requested,
        BuildEventKind::ProposalWritten,
        BuildEventKind::TrialFinished,
        BuildEventKind::ConfirmationFinished,
        BuildEventKind::ChecksProbed,
        BuildEventKind::PlantsFinished,
        BuildEventKind::Adopted,
        BuildEventKind::JobFailed,
    ];
}

impl BuildEvent {
    /// The event's kind.
    pub fn kind(&self) -> BuildEventKind {
        match self {
            BuildEvent::Requested { .. } => BuildEventKind::Requested,
            BuildEvent::ProposalWritten { .. } => BuildEventKind::ProposalWritten,
            BuildEvent::TrialFinished { .. } => BuildEventKind::TrialFinished,
            BuildEvent::ConfirmationFinished { .. } => BuildEventKind::ConfirmationFinished,
            BuildEvent::ChecksProbed { .. } => BuildEventKind::ChecksProbed,
            BuildEvent::PlantsFinished { .. } => BuildEventKind::PlantsFinished,
            BuildEvent::Adopted { .. } => BuildEventKind::Adopted,
            BuildEvent::JobFailed { .. } => BuildEventKind::JobFailed,
        }
    }

    /// The usage the event carries; `None` for the start.
    pub fn usage(&self) -> Option<Usage> {
        match self {
            BuildEvent::Requested { .. } => None,
            BuildEvent::ProposalWritten { usage, .. }
            | BuildEvent::TrialFinished { usage, .. }
            | BuildEvent::ConfirmationFinished { usage, .. }
            | BuildEvent::ChecksProbed { usage, .. }
            | BuildEvent::PlantsFinished { usage, .. }
            | BuildEvent::Adopted { usage, .. }
            | BuildEvent::JobFailed { usage, .. } => Some(*usage),
        }
    }
}

/// One command of a build. The attempt numbers name the runs of an
/// attempt's pods (`<build>-a<attempt>-r<run>`, ADR-072 D9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuildCommand {
    /// Ask the environment agent for a configuration. Only an `Agent`
    /// source gets it.
    Propose {
        /// The commit the build is for.
        commit: CommitSha,
        /// This attempt, from 1.
        attempt: u32,
        /// Every earlier attempt, in order: what it tried and why it was
        /// refused. The last one's configuration is what the agent edits.
        feedback: Vec<AttemptFeedback>,
    },
    /// Check, prepare and open the configuration, check the workspace and
    /// run the baseline once (the trial, run 1).
    Try {
        /// The attempt.
        attempt: u32,
        /// The configuration.
        config: EvidenceRef,
        /// The proposal's suite plans, whose counted file the run carries
        /// (ADR-072, D13); none for the operator's configuration.
        plans: Vec<SuitePlan>,
    },
    /// Open a fresh pod from the trial's prepared layer and run the
    /// baseline again.
    Confirm {
        /// The attempt.
        attempt: u32,
        /// The configuration.
        config: EvidenceRef,
        /// Which run, 2 or 3.
        run: u32,
        /// The suite plans, as for `Try`.
        plans: Vec<SuitePlan>,
    },
    /// Probe every code check the configuration declares (ADR-080, D5):
    /// pods L and T from the trial's layer. Only an `Agent` source gets
    /// it, after the third green run and before the plants, which release
    /// the layer.
    ProbeChecks {
        /// The attempt.
        attempt: u32,
        /// The configuration.
        config: EvidenceRef,
    },
    /// Plant the known-answer files and run the judge's selections
    /// (ADR-072, D7). Only an `Agent` source gets it.
    Plant {
        /// The attempt.
        attempt: u32,
        /// The configuration.
        config: EvidenceRef,
        /// One plan per suite, as the proposal gave them.
        plans: Vec<SuitePlan>,
        /// The codes P3's armed crash plant dies with in the attempt's
        /// crash runs, [`crate::build_judge::CrashCodes::of`] (ADR-105,
        /// D8): the runner writes each into the plant's token of its run,
        /// and J11 wants it in the guard's sentence of that run.
        crash_codes: CrashCodes,
    },
    /// Write the configuration the runner keeps (ADR-072, D5). Only an
    /// `Agent` source gets it.
    Adopt {
        /// The configuration.
        config: EvidenceRef,
        /// Every suite's adopted minimum, in the baseline's suite order.
        minimums: Vec<(String, u64)>,
        /// The prepare egress hosts the trial connected to, in the order
        /// the egress session reported them.
        egress: Vec<String>,
        /// The code checks the probe kept, lint first (ADR-080, D6); a
        /// declared check left out is dropped from the configuration.
        checks: Vec<CodeCheck>,
    },
}
