//! The seam the composition root implements for the benchmark: one rig
//! per case, opened on the case's base (ADR-100, D6).
//!
//! [`CaseRigs`] is no port: it has no state of its own and no adapter of
//! its own. The root prepares the replica from the base commit's snapshot
//! and hands out the verifier, the agent and the forge of one case; the
//! bench rig's forge is the in-memory one, so a round reaches nothing
//! outside the runner. [`CaseView`] holds what the root may see of a case:
//! the visible part, the repository and the replica configuration, never
//! the hidden part. `BuildCase` calls [`CaseRigs::check`],
//! [`CaseRigs::check_inputs`] and, in an open rig, [`CaseRig::verifier`],
//! and nothing else, so building a case reaches no agent, no model and no
//! forge.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use boneli_domain::{Citation, Visible};

use crate::agent::Agent;
use crate::cases::Case;
use crate::forge::Forge;
use crate::git::{CheckoutId, Git, RepoUrl};
use crate::job::JobFailure;
use crate::replica::{ReplicaConfig, SuiteInfo};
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

/// The answers a control agent gives in a control round (ADR-100, D9):
/// the questions triage asks (none when it proceeds), the reproduction
/// test, the root-cause analysis with its citations and the fix, each in
/// the Git port's diff format where it is one. The root builds the control agent
/// from them; a measured round opens every rig with `None`. Made only by
/// `RunBench`'s `oracle_answers`, `decoy_answers` and `questions_answers`,
/// which read the hidden part of a [`Case`], so the measured agent is
/// never handed the hidden part through this seam. It holds hidden values
/// (the oracle, the truth's lines, the fix), so its `Debug` prints none of
/// them.
#[derive(Clone, PartialEq, Eq)]
pub struct ControlAnswers {
    pub(crate) questions: Vec<String>,
    pub(crate) test: Vec<u8>,
    pub(crate) analysis: Vec<u8>,
    pub(crate) citations: Vec<Citation>,
    pub(crate) fix: Vec<u8>,
}

impl ControlAnswers {
    /// The questions triage asks; empty when it proceeds.
    pub fn questions(&self) -> &[String] {
        &self.questions
    }

    /// The reproduction test, as a diff against the base.
    pub fn test(&self) -> &[u8] {
        &self.test
    }

    /// The root-cause analysis.
    pub fn analysis(&self) -> &[u8] {
        &self.analysis
    }

    /// The citations of the analysis.
    pub fn citations(&self) -> &[Citation] {
        &self.citations
    }

    /// The fix with the test, as a diff against the base.
    pub fn fix(&self) -> &[u8] {
        &self.fix
    }
}

impl fmt::Debug for ControlAnswers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlAnswers")
            .field("questions", &self.questions.len())
            .field("citations", &self.citations.len())
            .finish_non_exhaustive()
    }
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

    /// Runs the verifier's own rules that need no pod on `base`, a
    /// checkout of `git`, with `test` as the reproduction test and `fix`
    /// as the fix diff, as the pre-check and the fix gate would judge them
    /// on a layer prepared from the view's replica configuration (#403,
    /// ADR-116): `BuildCase` calls it on `B0` before its first push, so a
    /// case those rules refuse leaves no branch behind.
    ///
    /// - `git` is `BuildCase`'s own port, which made `base`; the root
    ///   judges through it and no other.
    /// - It opens no pod and prepares nothing: the rule values come from
    ///   the replica configuration alone (`Replica::gate_inputs`).
    /// - Whose a refusal is follows ADR-087: a refusal by a rule is
    ///   `Workload`; a port error carries no origin.
    /// - `test` and `fix` are hidden values, as in the verifier's calls of
    ///   step 10; the root hands them to the verifier's rules alone.
    fn check_inputs(
        &self,
        view: &CaseView,
        git: &dyn Git,
        base: &CheckoutId,
        test: &[u8],
        fix: &[u8],
    ) -> Result<(), JobFailure>;

    /// Opens the rig of one case on `base`: prepares the replica from the
    /// base's snapshot and builds the verifier, the agent and the forge.
    /// `control` is `None` but in a control round, where the agent answers
    /// with it. The view names the case (its id); a root must not hand the
    /// id to the agent it builds (ADR-100, D2).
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

    /// The suites of the rig's prepared replica (`Replica::suites`), for
    /// the scope of its baseline (ADR-125, D1).
    fn suites(&self) -> &[SuiteInfo];

    /// The model ids the rig's agent reported in its usage for the jobs it
    /// ran since the rig opened, each once (the `modelUsage` keys of a
    /// Claude Code job): empty for an agent that reports none, such as a
    /// control or a scripted agent. A measured round's model must be one of
    /// them when there are any (ADR-115, D5): the records name the exact
    /// id a probe ran under, so a round labelled with an alias would match
    /// none of them.
    fn reported_models(&self) -> Vec<String>;

    /// Releases what the rig holds (the prepared replica). Infallible: what
    /// the root cannot release it reports itself, and the caller's result
    /// does not depend on it.
    fn close(self: Box<Self>);
}
