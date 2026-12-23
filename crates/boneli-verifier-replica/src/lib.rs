//! Boneli adapter: the `Verifier` port on the `Git` and `Replica` ports
//! (#17, ADR-065; ADR-004 D3; `docs/ARCHITECTURE.md`, "Debugging line").
//!
//! Every observation the gates of ADR-002 D2 decide on comes from here, so
//! every rule fails closed: what the verifier cannot tell is `Unknown`,
//! `Unverifiable` or a [`JobFailure`], never a pass.
//!
//! - **Citations** (ADR-065, D3): one `Git::fetch_base`, then one
//!   `Git::read` per distinct path, and each quote compared line by line
//!   with the file at the base ([`citations`]).
//! - **The reproduction gate**: the reproduction test is exactly one new
//!   regular file (D4, [`shape`]); neither it nor any change of a diff may
//!   touch a path the test runner loads, nor a name babel-plugin-macros
//!   loads as code (D5, [`runner_paths`]), nor a name swc or svgr reads
//!   its configuration from (ADR-077, D6); the file runs whole
//!   (`Selection::File`, D1) in a `Verify` pod with no broker, opened from
//!   `Git::snapshot` of the base with the test applied and nothing else;
//!   the open left that tree as it was (below); and its report maps to a
//!   `TestStatus` (D6, [`outcome`]).
//! - **The fix gate** (D7 and ADR-074, [`fix`]): the patches, the
//!   unchanged test and the runner-path rule on both the test and the fix
//!   before any pod; then up to five `Verify` pods with no broker, one
//!   after another, opened from the base (the baseline and each excluded
//!   file alone), from the base with the test (the test file twice, R and
//!   C), from the base with the fix (the test file twice, A and A', the
//!   baseline and each excluded file the fix keeps), and after a pass
//!   there from the base with the test again (R2) and, when R2 reproduces
//!   alike R, from the base with the fix again (A2). The reproduction test
//!   passes only when R and C both fail on an assertion, agree case by
//!   case, the fix changes something outside the test's path, A and A'
//!   both pass every case of C and agree ([`outcome::fix_status`]), and
//!   R2 fails alike R and A2 passes alike A ([`outcome::later_status`]),
//!   so a cause shared by a whole pod must change state three times in
//!   step with the pods to pass a fix; previously green tests
//!   stay green when every case B passed is passed as often with the fix,
//!   over the baseline and the excluded files alike
//!   ([`previously_green`]). Each code check the replica declares
//!   (ADR-075) runs first in the base's pod and first in the fix's, lint
//!   before typecheck: findings on a clean base fail, findings on a red
//!   base and a broken tool are `Unknown` ([`code_checks`]); a clean fix
//!   passes only when the per-fix probe ([`fix_probe`], ADR-084) shows
//!   that the check reported its plant in every file the fix changes that
//!   could carry one, after every test pod and only when the test fields
//!   passed (else `NotConfigured(NotProbed)`): a miss the base pod reports
//!   fails the gate (`SwitchedOff`), any other miss or a file it could not
//!   probe is `NotConfigured` with its reason; a check not declared is
//!   `NotConfigured(NotDeclared)`.
//!
//! - **What an open writes** (ADR-079, [`open_writes`]): in every pod of
//!   both gates, after the open and before the first run, the pod's
//!   workspace is read back with the nodes its export skips
//!   (`Replica::export_with_skipped`, ADR-089) and compared with the one
//!   the pod was opened from (`Git::changes_between`). An open that
//!   changed or removed a path of it, added one (a listed empty folder,
//!   FIFO, socket or device included) at a runner path or a
//!   babel-plugin-macros name, or in the fix gate's later pods added one
//!   the base's own open does not make, is a [`JobFailure`] with no run
//!   started.
//!
//! - **The base check** (#338, [`ReplicaVerifier::check_base`]): the fix
//!   gate's pod B alone, through the gate's own code, before a run's first
//!   paid job: a base link the patch policy or one of the gate's rules
//!   refuses, a baseline that is not green, an excluded file that is not
//!   clean or a declared check that is not clean on the base is named as a
//!   [`BaseProblem`], since no fix on such a base can pass the gate.
//!
//! - **The rules before anything is prepared** (#403, ADR-116,
//!   [`check_inputs`]): both gates' rules that need no pod, run through the
//!   gates' own functions on a checkout the caller made, with the
//!   replica's values from its configuration alone
//!   (`Replica::gate_inputs`): `BuildCase` judges a case's `B0` by them
//!   before its first push, so a refusal leaves no branch behind. It
//!   opens no pod and takes no snapshot; the gates still run every rule
//!   themselves.
//!
//! Every call fetches the base itself, so calls are stateless and none
//! trusts an earlier one. The verifier spends no provider budget: every
//! failure costs 0 µUSD.
#![doc(test(attr(forbid(unsafe_code))))]

mod base;
mod citations;
mod code_checks;
mod code_split;
mod fix;
pub mod fix_probe;
mod inputs;
mod lockfile;
mod manifest;
pub mod open_writes;
pub mod outcome;
mod previously_green;
mod reproduction;
pub mod runner_paths;
mod shape;
#[cfg(test)]
mod tests;
mod tsconfig;
#[cfg(test)]
mod unseen_links;

use std::sync::Arc;

use boneli_app::{
    CheckoutId, FaultOrigin, Git, GitError, Ids, JobFailure, PreparedId, Replica, ReplicaError,
    RepoUrl, Verifier,
};
use boneli_domain::{Citation, CitationStatus, CommitSha, FixChecks, TestStatus};

pub use base::{BaseCheck, BaseProblem, CaseCounts, MAX_NAMED_VIOLATIONS};
pub use inputs::check_inputs;

/// What one run's verifier works on: the run's repository and the replica
/// prepared from the run's base. Both are per run: the composition root
/// (#32) builds a verifier from the run's `DebugRequest.repo` and the
/// layer it prepared for that base.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierConfig {
    /// The repository the base is fetched from.
    pub repo: RepoUrl,
    /// The replica prepared from the run's base; every pod opens from it,
    /// and its runner paths are the ones the diffs are checked against.
    pub prepared: PreparedId,
}

/// The `Verifier` port on a `Git`, a `Replica` and an `Ids` (ADR-065;
/// ADR-091, D3): the ids draw the per-fix probe's sample and scan order,
/// one per probed gate after pod F2, so the composition root (#32) must
/// wire an `Ids` whose values the agent cannot predict.
pub struct ReplicaVerifier<G: ?Sized, R: ?Sized, I: ?Sized> {
    git: Arc<G>,
    replica: Arc<R>,
    ids: Arc<I>,
    config: VerifierConfig,
}

impl<G: ?Sized, R: ?Sized, I: ?Sized> std::fmt::Debug for ReplicaVerifier<G, R, I> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReplicaVerifier")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl<G: Git + ?Sized, R: Replica + ?Sized, I: Ids + ?Sized> ReplicaVerifier<G, R, I> {
    /// A verifier for one run.
    pub fn new(
        git: Arc<G>,
        replica: Arc<R>,
        ids: Arc<I>,
        config: VerifierConfig,
    ) -> ReplicaVerifier<G, R, I> {
        ReplicaVerifier {
            git,
            replica,
            ids,
            config,
        }
    }

    /// Fetches the base: the first step of every call.
    fn fetch(&self, base: &CommitSha) -> Result<CheckoutId, JobFailure> {
        self.git
            .fetch_base(&self.config.repo, base)
            .map_err(|e| git_failure("fetch_base", &e))
    }

    /// The base check (#338, [`base`]): fetches `base`, runs the fix
    /// gate's pod B on it and the gate's rules on its own links through
    /// the gate's own code, judges its links by the patch policy's own
    /// judgement of a base's links alone, and names every reason any of them gives that no
    /// fix on this base could pass the policy and the gate. A composition
    /// root runs it before a run's first paid job; it is no job of the run
    /// and spends no provider budget.
    pub fn check_base(&self, base: &CommitSha) -> Result<BaseCheck, JobFailure> {
        let checkout = self.fetch(base)?;
        base::check(&*self.git, &*self.replica, &self.config.prepared, &checkout)
    }
}

/// A failure of one step: the step's name and the port's error. The
/// detail is never blank: the step's name is not.
pub(crate) fn failure(step: &str, error: &str) -> JobFailure {
    JobFailure::new(&format!("{step}: {error}"), "", 0)
}

/// `failure` as a refusal of the gate's inputs by a rule that needs no
/// pod: what the test or the fix caused (ADR-087; ADR-100, D6).
pub(crate) fn input_refused(failure: JobFailure) -> JobFailure {
    failure.with_origin(FaultOrigin::Workload)
}

pub(crate) fn git_failure(step: &str, error: &GitError) -> JobFailure {
    failure(step, &error.to_string())
}

pub(crate) fn replica_failure(step: &str, error: &ReplicaError) -> JobFailure {
    failure(step, &error.to_string())
}

impl<G: Git + ?Sized, R: Replica + ?Sized, I: Ids + ?Sized> Verifier for ReplicaVerifier<G, R, I> {
    fn check_reproduction(&self, base: &CommitSha, test: &[u8]) -> Result<TestStatus, JobFailure> {
        let checkout = self.fetch(base)?;
        reproduction::check(
            &*self.git,
            &*self.replica,
            &self.config.prepared,
            &checkout,
            test,
        )
    }

    fn verify_citations(
        &self,
        base: &CommitSha,
        citations: &[Citation],
    ) -> Result<Vec<CitationStatus>, JobFailure> {
        let checkout = self.fetch(base)?;
        citations::verify(&*self.git, &checkout, base, citations)
    }

    fn verify_fix(
        &self,
        base: &CommitSha,
        diff: &[u8],
        test: &[u8],
    ) -> Result<FixChecks, JobFailure> {
        let checkout = self.fetch(base)?;
        fix::verify(
            &*self.git,
            &*self.replica,
            &*self.ids,
            &self.config.prepared,
            &checkout,
            diff,
            test,
        )
    }
}
