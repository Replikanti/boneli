//! The `OnboardRepo` use case (ADR-072, D9).

use alloc::vec::Vec;

use alloc::string::String;
use boneli_domain::{BuildBudget, BuildEventKind, BuildId, BuildOutcome, BuildStage, CommitSha};

use crate::build_environment::{
    AgentCheck, BuildEnvironment, BuildEnvironmentError, BuildRequest, RunnerPlants, Source,
};
use crate::git::RepoUrl;
use crate::replica::ReplicaConfig;

/// The entry a composition root calls.
pub struct OnboardRepo<'a> {
    /// The builder it runs.
    pub builder: &'a BuildEnvironment<'a>,
}

/// One repository to onboard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnboardRequest {
    /// The repository.
    pub repo: RepoUrl,
    /// The commit.
    pub commit: CommitSha,
    /// The operator's configuration, if any.
    pub operator: Option<ReplicaConfig>,
    /// The build's limits.
    pub budget: BuildBudget,
    /// The runners a suite plan may name.
    pub runners: Vec<RunnerPlants>,
}

/// What onboarding gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Onboarded {
    /// The build.
    pub build: BuildId,
    /// How it ended.
    pub outcome: BuildOutcome,
    /// The configuration of a `Ready` build, bytes and origin.
    pub config: Option<ReplicaConfig>,
    /// Each suite's lowest and highest pass count of a `Ready` build.
    pub passed: Vec<(String, u64, u64)>,
    /// The code checks an agent declared, with their commands and what
    /// the probe kept of each ([`crate::BuildReport::checks`]).
    pub checks: Vec<AgentCheck>,
    /// What could not be cleaned up after the build ended
    /// ([`crate::BuildReport::cleanup`]): a layer that may be left behind.
    pub cleanup: Vec<String>,
}

impl OnboardRepo<'_> {
    /// Onboards one repository.
    pub fn run(&self, request: OnboardRequest) -> Result<Onboarded, BuildEnvironmentError> {
        let OnboardRequest {
            repo,
            commit,
            operator,
            budget,
            runners,
        } = request;
        let source = match operator {
            Some(config) => Source::Operator(config),
            None => Source::Agent,
        };
        let report = self.builder.run(BuildRequest {
            repo,
            commit,
            source,
            budget,
            runners,
        })?;
        let outcome = match report.build.stage() {
            BuildStage::Done(outcome) => outcome,
            // `run` returns only a finished build.
            _ => return Err(BuildEnvironmentError::Stalled(BuildEventKind::Requested)),
        };
        let passed = match &outcome {
            BuildOutcome::Ready { passed, .. } => passed.clone(),
            _ => Vec::new(),
        };
        Ok(Onboarded {
            build: report.build.id().clone(),
            outcome,
            config: report.config,
            passed,
            checks: report.checks,
            cleanup: report.cleanup,
        })
    }
}
