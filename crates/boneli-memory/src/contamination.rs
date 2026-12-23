//! [`MemoryContaminationAgent`]: the `ContaminationAgent` port from a
//! script.

use std::collections::VecDeque;
use std::sync::Mutex;

use boneli_app::{ContaminationAgent, GuessReport, GuessRequest, JobFailure};

use crate::{Response, lock, next};

/// A `ContaminationAgent` that answers from a queue of scripted
/// responses, front to back, and records every request. A used-up queue
/// fails with `no scripted response for guess_paths`.
#[derive(Debug, Default)]
pub struct MemoryContaminationAgent {
    model: String,
    responses: Mutex<VecDeque<Response<GuessReport>>>,
    requests: Mutex<Vec<GuessRequest>>,
}

impl MemoryContaminationAgent {
    /// An agent of `model` that answers with `responses`, in order.
    pub fn new(model: &str, responses: Vec<Response<GuessReport>>) -> MemoryContaminationAgent {
        MemoryContaminationAgent {
            model: model.to_owned(),
            responses: Mutex::new(responses.into()),
            requests: Mutex::new(Vec::new()),
        }
    }

    /// Every request received so far, in order.
    pub fn requests(&self) -> Vec<GuessRequest> {
        lock(&self.requests).clone()
    }
}

impl ContaminationAgent for MemoryContaminationAgent {
    fn model(&self) -> &str {
        &self.model
    }

    fn guess_paths(&self, request: &GuessRequest) -> Result<GuessReport, JobFailure> {
        lock(&self.requests).push(request.clone());
        next(&self.responses, "guess_paths")
    }
}
