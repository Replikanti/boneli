//! The `OnboardRepo` use case (ADR-072, D9), and [`ready_config`], the one
//! way a later run gets a replica from a build (ADR-112, D4).

use alloc::vec::Vec;
use core::fmt;

use alloc::string::String;
use boneli_domain::{
    BuildBudget, BuildEventKind, BuildId, BuildOutcome, BuildStage, CommitSha, DomainError,
};

use crate::build_environment::{
    AgentCheck, BuildEnvironment, BuildEnvironmentError, BuildRequest, RunnerPlants, Source,
};
use crate::build_store::{BuildStore, replay_build};
use crate::evidence::{Evidence, EvidenceError};
use crate::git::RepoUrl;
use crate::image::ImageOrigin;
use crate::replica::ReplicaConfig;
use crate::store::StoreError;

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

/// Why [`ready_config`] gives no configuration. Every arm names what the
/// build's log or the stores gave, never a byte of the configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadyError {
    /// No build is stored under the id.
    Unknown,
    /// The build store failed.
    Store(StoreError),
    /// The stored log does not replay (ADR-072, D8): a log this version
    /// cannot read, or one that was changed.
    Replay(DomainError),
    /// The build has not finished: its log has no `Done`, as when the
    /// process was killed mid-build.
    NotFinished,
    /// The build finished, but not `Ready`.
    NotReady {
        /// The outcome's kind: `question`, `exhausted`, `failed` or
        /// `over_budget`.
        outcome: &'static str,
    },
    /// The configuration's bytes could not be read back from the evidence
    /// store, or not as they were put there.
    Evidence(EvidenceError),
}

impl fmt::Display for ReadyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadyError::Unknown => f.write_str("no build is stored under this id"),
            ReadyError::Store(e) => write!(f, "the build store failed: {e}"),
            ReadyError::Replay(e) => write!(f, "the build's log does not replay: {e}"),
            ReadyError::NotFinished => f.write_str("the build has not finished"),
            ReadyError::NotReady { outcome } => {
                write!(f, "the build ended {outcome}, not ready")
            }
            ReadyError::Evidence(e) => write!(f, "the configuration's bytes: {e}"),
        }
    }
}

impl core::error::Error for ReadyError {}

/// The name of an outcome's kind, as the record and the log write it.
pub fn outcome_kind(outcome: &BuildOutcome) -> &'static str {
    match outcome {
        BuildOutcome::Ready { .. } => "ready",
        BuildOutcome::Question { .. } => "question",
        BuildOutcome::Exhausted { .. } => "exhausted",
        BuildOutcome::Failed { .. } => "failed",
        BuildOutcome::OverBudget(_) => "over_budget",
    }
}

/// The configuration a finished `Ready` build gives a later run (#339,
/// ADR-112 D4): the build's log is loaded from `builds` and replayed, and
/// only `BuildStage::Done(BuildOutcome::Ready { .. })` gives one, whose
/// bytes come from `evidence` under the reference the log names. Its
/// origin is `Agent` only for a configuration an agent proposed, and
/// `Operator` for the operator's own.
///
/// The trust comes from the log alone: the evidence store also holds
/// blobs an agent wrote (transcripts, proposals, egress logs), addressed
/// by hash only, so nothing read from it can say that the runner wrote it.
/// The log is the runner's, kept by build id. No stored record of the
/// command is read here.
pub fn ready_config(
    builds: &dyn BuildStore,
    evidence: &dyn Evidence,
    build: &BuildId,
) -> Result<ReplicaConfig, ReadyError> {
    let log = builds.load(build).map_err(|e| match e {
        StoreError::UnknownRun => ReadyError::Unknown,
        other => ReadyError::Store(other),
    })?;
    let (replayed, _) = replay_build(build, &log).map_err(ReadyError::Replay)?;
    let (config, agent) = match replayed.stage() {
        BuildStage::Done(BuildOutcome::Ready { config, agent, .. }) => (config, agent),
        BuildStage::Done(other) => {
            return Err(ReadyError::NotReady {
                outcome: outcome_kind(&other),
            });
        }
        _ => return Err(ReadyError::NotFinished),
    };
    let bytes = evidence.get(&config).map_err(ReadyError::Evidence)?;
    Ok(ReplicaConfig {
        bytes,
        origin: if agent {
            ImageOrigin::Agent
        } else {
            ImageOrigin::Operator
        },
    })
}
