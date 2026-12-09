//! [`MemoryEnvironmentAgent`]: the `EnvironmentAgent` port from a script.

use std::collections::VecDeque;
use std::sync::Mutex;

use boneli_app::{EnvironmentAgent, EnvironmentRequest, JobFailure, ProposalReport};

use crate::{Response, lock, next};

/// An `EnvironmentAgent` that answers from a queue of scripted responses,
/// front to back, and records every request. A used-up queue fails with
/// `no scripted response for propose_environment`.
#[derive(Debug, Default)]
pub struct MemoryEnvironmentAgent {
    responses: Mutex<VecDeque<Response<ProposalReport>>>,
    requests: Mutex<Vec<EnvironmentRequest>>,
}

impl MemoryEnvironmentAgent {
    /// An agent that answers with `responses`, in order.
    pub fn new(responses: Vec<Response<ProposalReport>>) -> MemoryEnvironmentAgent {
        MemoryEnvironmentAgent {
            responses: Mutex::new(responses.into()),
            requests: Mutex::new(Vec::new()),
        }
    }

    /// Every request received so far, in order.
    pub fn requests(&self) -> Vec<EnvironmentRequest> {
        lock(&self.requests).clone()
    }
}

impl EnvironmentAgent for MemoryEnvironmentAgent {
    fn propose_environment(
        &self,
        request: &EnvironmentRequest,
    ) -> Result<ProposalReport, JobFailure> {
        lock(&self.requests).push(request.clone());
        next(&self.responses, "propose_environment")
    }
}
