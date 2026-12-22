//! The gates' rules that need no pod, before anything is prepared (#403,
//! ADR-116).
//!
//! The reproduction gate and the fix gate each judge their inputs by rules
//! that need no pod before their first pod: the shape of the test, the
//! runner-path rule with its base-link part, the snapshot-file rule, a
//! fix path that is not UTF-8, the excluded files at the base and the
//! code-check name rule ([`reproduction`], [`fix`]). Both run them through
//! one function each, [`reproduction::rules`] and [`fix::rules`], over a
//! [`RuleInputs`]: the gates read the replica's values from the prepared
//! layer ([`Prepared`]), and [`check_inputs`] from the configuration alone
//! (`Replica::gate_inputs`), so `BuildCase` judges a case by exactly the
//! gates' rules before its first push, with no pod and no prepared layer.
//!
//! [`reproduction`]: crate::reproduction
//! [`fix`]: crate::fix

use boneli_app::{
    CheckoutId, CodeCheck, ExcludedFiles, GateInputs, Git, JobFailure, PreparedId, RelativePath,
    Replica, ReplicaConfig,
};

use crate::{failure, fix, replica_failure, reproduction};

/// What the pod-less rules read of a replica: its runner paths, its
/// excluded files and its declared code checks, as `Replica::runner_paths`,
/// `Replica::excluded_files` and `Replica::code_checks` give them. An
/// error names its step and carries no origin: no rule is behind it.
pub(crate) trait RuleInputs {
    /// The runner paths.
    fn runner_paths(&self) -> Result<Vec<RelativePath>, JobFailure>;

    /// The excluded files, by suite.
    fn excluded_files(&self) -> Result<Vec<ExcludedFiles>, JobFailure>;

    /// The declared code checks, as the adapter lists them.
    fn code_checks(&self) -> Result<Vec<CodeCheck>, JobFailure>;

    /// The declared checks in the gate's order, lint first, whatever order
    /// the adapter gave; a check listed twice is a [`JobFailure`] with no
    /// origin: the adapter broke its own contract.
    fn declared(&self) -> Result<Vec<CodeCheck>, JobFailure> {
        let listed = self.code_checks()?;
        for (index, check) in listed.iter().enumerate() {
            if listed[..index].contains(check) {
                return Err(failure(
                    "code_checks",
                    &format!("the adapter listed the {check} check twice ({listed:?})"),
                ));
            }
        }
        Ok(CodeCheck::ALL
            .into_iter()
            .filter(|check| listed.contains(check))
            .collect())
    }
}

/// The values of a prepared layer, each read through the port when a rule
/// first needs it, so the gates keep their order and their step names.
pub(crate) struct Prepared<'a, R: ?Sized> {
    pub(crate) replica: &'a R,
    pub(crate) prepared: &'a PreparedId,
}

impl<R: Replica + ?Sized> RuleInputs for Prepared<'_, R> {
    fn runner_paths(&self) -> Result<Vec<RelativePath>, JobFailure> {
        self.replica
            .runner_paths(self.prepared)
            .map_err(|e| replica_failure("runner_paths", &e))
    }

    fn excluded_files(&self) -> Result<Vec<ExcludedFiles>, JobFailure> {
        self.replica
            .excluded_files(self.prepared)
            .map_err(|e| replica_failure("excluded_files", &e))
    }

    fn code_checks(&self) -> Result<Vec<CodeCheck>, JobFailure> {
        self.replica
            .code_checks(self.prepared)
            .map_err(|e| replica_failure("code_checks", &e))
    }
}

/// The values `Replica::gate_inputs` gave for a configuration.
impl RuleInputs for GateInputs {
    fn runner_paths(&self) -> Result<Vec<RelativePath>, JobFailure> {
        Ok(self.runner_paths.clone())
    }

    fn excluded_files(&self) -> Result<Vec<ExcludedFiles>, JobFailure> {
        Ok(self.excluded_files.clone())
    }

    fn code_checks(&self) -> Result<Vec<CodeCheck>, JobFailure> {
        Ok(self.code_checks.clone())
    }
}

/// The reproduction gate's and the fix gate's rules that need no pod, on
/// `base` with `test` as the reproduction test and `diff` as the fix,
/// with the replica's values from `config` alone (`Replica::gate_inputs`):
/// the reproduction gate's first, then the fix gate's, each in its gate's
/// order, so a case both refuse is named by the reproduction gate's rule,
/// as the pre-check comes first in `BuildCase`. It opens no pod, prepares
/// nothing and takes no snapshot.
///
/// A refusal by a rule is the workload's (ADR-087), with the gate's own
/// detail; a port error, `gate_inputs`' included, carries no origin.
/// `base` must be a checkout of `git`.
pub fn check_inputs<G: Git + ?Sized, R: Replica + ?Sized>(
    git: &G,
    replica: &R,
    config: &ReplicaConfig,
    base: &CheckoutId,
    test: &[u8],
    diff: &[u8],
) -> Result<(), JobFailure> {
    let inputs = replica
        .gate_inputs(config)
        .map_err(|e| replica_failure("gate_inputs", &e))?;
    reproduction::rules(git, &inputs, base, test)?;
    fix::rules(git, &inputs, base, diff, test)?;
    Ok(())
}
