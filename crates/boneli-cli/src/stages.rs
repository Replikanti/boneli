//! The stages `boneli run` (ADR-106, D1) and `boneli debug` (ADR-114, D2)
//! share, over the ports: the binary's layer sealed, the repository
//! fetched at a commit, the replica prepared through an egress of its own
//! list, and the cleanup every run ends with, however it ended. Moved out
//! of [`mod@crate::run`] unchanged; each command names its own log events
//! (`run.stage`, `debug.stage`).
//!
//! A failure names its stage and its origin (ADR-087).

use std::cell::RefCell;
use std::fmt;

use boneli_agent_claude_code::BinaryLayer;
use boneli_app::{
    CheckoutId, Evidence, FaultOrigin, Git, PreparedId, PulledExemption, Replica, ReplicaConfig,
    RepoUrl, Sandbox, WorkspaceBytes,
};
use boneli_domain::{CommitSha, EvidenceRef};

use crate::egress::{self, Sessions};
use crate::log::{Level, Log};
use crate::run::RunHost;

/// Whose a failure is (ADR-087). A job that ended without an origin is
/// the host's (ADR-114, D2), so there is no third value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// The host's (the runner and the adapters) or the workload's.
    Fault(FaultOrigin),
}

impl Origin {
    /// The field `origin` of a summary or a log line.
    pub fn as_str(self) -> &'static str {
        match self {
            Origin::Fault(FaultOrigin::Host) => "host",
            Origin::Fault(FaultOrigin::Workload) => "workload",
        }
    }
}

/// Why a run did not hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    /// The stage: for `boneli run` `seal`, `fetch`, `prepare`, `open`,
    /// `baseline`, `probe`, `job`, `release` or `summary`; for
    /// `boneli debug` `seal`, `fetch`, `prepare`, `base`, `debug`.
    pub stage: &'static str,
    /// Whose it is.
    pub origin: Origin,
    /// What happened.
    pub detail: String,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ({}): {}",
            self.stage,
            self.origin.as_str(),
            self.detail
        )
    }
}

/// A failure of `stage`, whose by `origin`.
pub fn failure(stage: &'static str, origin: FaultOrigin, detail: impl fmt::Display) -> Failure {
    Failure {
        stage,
        origin: Origin::Fault(origin),
        detail: detail.to_string(),
    }
}

/// What a run left to clean up: every handle it holds until the end.
#[derive(Default)]
pub struct Held {
    /// The prepared layer.
    pub prepared: Option<PreparedId>,
    /// The binary's layer.
    pub binary: Option<BinaryLayer>,
}

/// Logs the start of stage `name` as the event `event` (`run.stage`,
/// `debug.stage`).
pub fn stage(log: &Log, event: &str, name: &'static str) {
    log.event(Level::Info, event, [("stage", name.into())]);
}

/// The seal: the binary's layer, once per process: the pin is checked before
/// anything else, so a wrong file never reaches a pod. Kept in `held`.
pub fn seal(
    host: &dyn RunHost,
    sandbox: &dyn Sandbox,
    held: &RefCell<Held>,
) -> Result<BinaryLayer, Failure> {
    let binary = host
        .seal_binary(sandbox)
        .map_err(|e| failure("seal", FaultOrigin::Host, e))?;
    held.borrow_mut().binary = Some(binary.clone());
    Ok(binary)
}

/// The base: `repo` at `commit`, as a checkout of `git` and as a workspace.
pub fn fetch(
    git: &dyn Git,
    repo: &RepoUrl,
    commit: &CommitSha,
) -> Result<(CheckoutId, WorkspaceBytes), Failure> {
    let checkout = git
        .fetch_base(repo, commit)
        .map_err(|e| failure("fetch", FaultOrigin::Host, e))?;
    let base = git
        .snapshot(&checkout)
        .map_err(|e| failure("fetch", FaultOrigin::Host, e))?;
    Ok((checkout, WorkspaceBytes::new(base)))
}

/// What a prepare left whatever it gave: its egress log and the
/// exemptions it pulled under.
#[derive(Debug, Default)]
pub struct PrepareRecord {
    /// The prepare session's egress log.
    pub log: Option<EvidenceRef>,
    /// The prepare's exemptions.
    pub exemptions: Vec<PulledExemption>,
}

/// The ports a prepare runs on.
pub struct PrepareOn<'a> {
    /// The replica adapter.
    pub replica: &'a dyn Replica,
    /// The egress sessions.
    pub sessions: &'a dyn Sessions,
    /// Where the egress log goes.
    pub evidence: &'a dyn Evidence,
    /// The log.
    pub log: &'a Log,
}

/// The prepare of `config` on `base`, through an egress of the replica's
/// own list. Its log and exemptions go to `record` whatever it gave; the
/// prepared layer goes to `held` as soon as there is one, before a cut log
/// fails the stage.
pub fn prepare(
    on: &PrepareOn<'_>,
    config: &ReplicaConfig,
    base: &WorkspaceBytes,
    held: &RefCell<Held>,
    record: &mut PrepareRecord,
) -> Result<PreparedId, Failure> {
    let hosts = egress::prepare_allowlist(on.replica, config)
        .map_err(|e| failure("prepare", FaultOrigin::Workload, e))?;
    let phase = egress::phase(
        on.sessions,
        on.evidence,
        on.log,
        "prepare",
        &hosts,
        |broker| on.replica.prepare(config, base, broker.cloned()),
    )
    .map_err(|e| failure("prepare", FaultOrigin::Host, e))?;
    record.log = phase.log;
    record.exemptions = phase.value.exemptions;
    let prepared = phase
        .value
        .result
        .map_err(|e| failure("prepare", e.origin(), e))?;
    held.borrow_mut().prepared = Some(prepared.clone());
    if let Some(problem) = phase.problem {
        return Err(failure("prepare", FaultOrigin::Host, problem));
    }
    Ok(prepared)
}

/// Releases the prepared layer and the binary's and ends the host's part:
/// each is tried whatever the one before gave, and every failure is
/// logged as `run.cleanup_failed` (the event `GitRoot` logs too) and
/// returned.
pub fn clean_up(
    replica: &dyn Replica,
    sandbox: &dyn Sandbox,
    host: &dyn RunHost,
    log: &Log,
    held: Held,
) -> Vec<String> {
    let mut problems = Vec::new();
    if let Some(prepared) = held.prepared
        && let Err(e) = replica.release(&prepared)
    {
        problems.push(format!("releasing the prepared layer: {e}"));
    }
    if let Some(binary) = held.binary
        && let Err(e) = sandbox.release(&binary.layer)
    {
        problems.push(format!("releasing the binary's layer: {e}"));
    }
    if let Err(e) = host.end() {
        problems.push(e);
    }
    for problem in &problems {
        log.event(
            Level::Error,
            "run.cleanup_failed",
            [("error", problem.as_str().into())],
        );
    }
    problems
}
