//! The seam the composition root implements for the benchmark: one rig
//! per case, opened on the case's base (ADR-100, D6).
//!
//! [`CaseRigs`] is no port: it has no state of its own and no adapter of
//! its own. The root prepares the replica from the base commit's snapshot
//! and hands out the verifier, the agent and the forge of one case; the
//! bench rig's forge is the in-memory one, so a round reaches nothing
//! outside the runner. [`CaseView`] holds what the root may see of a case:
//! the visible part, the repository and the replica configuration, never
//! the hidden part. `BuildCase` calls [`CaseRig::verifier`] alone, so
//! building a case reaches no agent, no model and no forge.

use alloc::boxed::Box;
use alloc::string::String;
use core::fmt;

use boneli_domain::Visible;

use crate::agent::Agent;
use crate::cases::Case;
use crate::forge::Forge;
use crate::git::RepoUrl;
use crate::replica::ReplicaConfig;
use crate::sandbox::FaultOrigin;
use crate::verifier::Verifier;

/// What the root sees of a case: the visible part, the repository the base
/// is fetched from and the replica configuration. Made only from a
/// [`Case`] by [`CaseView::of`], and it copies nothing of the hidden part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseView {
    visible: Visible,
    repo: RepoUrl,
    replica: ReplicaConfig,
}

impl CaseView {
    /// The view of `case`.
    pub fn of(case: &Case) -> CaseView {
        CaseView {
            visible: case.visible.clone(),
            repo: case.source.repo.clone(),
            replica: case.source.replica.clone(),
        }
    }

    /// The visible part.
    pub fn visible(&self) -> &Visible {
        &self.visible
    }

    /// The case repository.
    pub fn repo(&self) -> &RepoUrl {
        &self.repo
    }

    /// The replica configuration.
    pub fn replica(&self) -> &ReplicaConfig {
        &self.replica
    }
}

/// The answers a control agent gives in a calibration round (ADR-100, D9).
/// Opaque: its constructors land with `RunBench` (#16 part 5) and take a
/// [`Case`], so the measured agent can never be handed the hidden part
/// through this seam. Until then no value of it exists, and `BuildCase`
/// opens every rig with `None`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlAnswers {
    _sealed: (),
}

/// Why the root could not check a replica configuration or open a rig.
/// The origin is the replica port's (ADR-087): `Workload` for what the
/// case's configuration or repository caused, `Host` for the runner. Its
/// `Debug` prints the origin alone, never the detail.
#[derive(Clone, PartialEq, Eq)]
pub struct RigFailure {
    /// What failed, as the root reported it. It may hold output of the
    /// replica's prepare, which runs on the base tree, so for an injected
    /// case on the injected lines: a hidden value (ADR-100, D2).
    pub detail: String,
    /// Whose failure it is.
    pub origin: FaultOrigin,
}

impl fmt::Debug for RigFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RigFailure")
            .field("detail", &"withheld")
            .field("origin", &self.origin)
            .finish()
    }
}

/// The rigs of a case set.
pub trait CaseRigs {
    /// Checks the replica configuration of `view` by every rule of its
    /// format that needs no pod (`Replica::check`), so `BuildCase` refuses
    /// a broken configuration before its first push.
    fn check(&self, view: &CaseView) -> Result<(), RigFailure>;

    /// Opens the rig of one case on `base`: prepares the replica from the
    /// base's snapshot and builds the verifier, the agent and the forge.
    /// `control` is `None` but in a calibration round.
    fn open(
        &self,
        view: &CaseView,
        base: &boneli_domain::CommitSha,
        control: Option<ControlAnswers>,
    ) -> Result<Box<dyn CaseRig + '_>, RigFailure>;
}

/// One case's rig, open until [`CaseRig::close`].
pub trait CaseRig {
    /// The verifier on the case's prepared replica.
    fn verifier(&self) -> &dyn Verifier;

    /// The agent under measurement, or a control agent.
    fn agent(&self) -> &dyn Agent;

    /// The forge; the bench rig's reaches nothing outside the runner.
    fn forge(&self) -> &dyn Forge;

    /// Releases what the rig holds (the prepared replica). Infallible: what
    /// the root cannot release it reports itself, and the caller's result
    /// does not depend on it.
    fn close(self: Box<Self>);
}
