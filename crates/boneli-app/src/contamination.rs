//! The `ContaminationAgent` port: the job that names the paths a model
//! would change, given a case's ticket alone (ADR-100, D8; ADR-115, D1).
//!
//! The request holds the ticket and nothing else: no repository, no
//! commit and nothing of the hidden part, so the model's answer can come
//! only from the ticket and from what the model remembers. `ProbeCases`
//! judges the answer by the domain's rule
//! ([`judge_guess`](boneli_domain::judge_guess)).

use alloc::string::String;
use alloc::vec::Vec;

use boneli_domain::{Ticket, Transcript};

use crate::job::JobFailure;

/// What the probe job gets: a case's ticket under a neutral key
/// (`probe_cases::guess_request`), and nothing else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuessRequest {
    /// The ticket.
    pub ticket: Ticket,
}

/// What the probe job answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuessReport {
    /// The paths the model would change, as it gave them; the domain's
    /// rule judges them.
    pub paths: Vec<String>,
    /// What the job cost, in micro-USD.
    pub cost_micro_usd: u64,
    /// The job's transcript in `Evidence`, or why there is none (ADR-069).
    pub transcript: Transcript,
}

/// The job that guesses which paths a ticket's fix changes.
pub trait ContaminationAgent {
    /// The exact model id every job of this agent runs under. A record
    /// names the run's model, so `ProbeCases` refuses a run whose model
    /// is not this one before any job (ADR-115, D6): the record's model
    /// and the model the job is checked against have one source.
    fn model(&self) -> &str;

    /// The model's guess for the request's ticket. A job that fails
    /// reports a [`JobFailure`] whose detail names the status it failed
    /// with (the contract clause `silent-failure-detail`), and what it
    /// cost.
    fn guess_paths(&self, request: &GuessRequest) -> Result<GuessReport, JobFailure>;
}
