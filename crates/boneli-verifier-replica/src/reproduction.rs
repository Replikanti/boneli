//! The reproduction gate's observation (ADR-065; ADR-002 D2): the
//! reproduction test run whole on the base.
//!
//! In this order: apply the test to the fetched base, the shape rule (D4)
//! on the patch between them, the runner-path rule (D5) on the same
//! patch, the snapshot of the base with the test, one `Verify` pod opened
//! from it with no broker, `Selection::File` of the test under the run
//! `verify-file`, the close, and the outcome map (D6). Every port error is
//! a [`JobFailure`] that names its step. The pod is closed on every path
//! once it is open, and a close that fails discards the observation: a
//! status is never returned past a pod that may still hold the run.

use boneli_app::{
    CheckoutId, Git, JobFailure, Phase, PreparedId, Replica, Selection, WorkspaceBytes,
};
use boneli_domain::{RunId, TestStatus};

use crate::{failure, git_failure, outcome, replica_failure, runner_paths, shape};

/// The run id of every `File` selection the gates run (ADR-065, D6).
pub(crate) const FILE_RUN: &str = "verify-file";

pub(crate) fn check<G: Git + ?Sized, R: Replica + ?Sized>(
    git: &G,
    replica: &R,
    prepared: &PreparedId,
    base: &CheckoutId,
    test: &[u8],
) -> Result<TestStatus, JobFailure> {
    let with_test = git
        .apply(base, test)
        .map_err(|e| git_failure("apply", &e))?;
    let patch = git
        .patch_between(base, &with_test)
        .map_err(|e| git_failure("patch_between", &e))?;
    let (patch, file) = shape::new_test_file(patch)?;
    let runner = replica
        .runner_paths(prepared)
        .map_err(|e| replica_failure("runner_paths", &e))?;
    runner_paths::check("the reproduction test", &patch, &runner)?;
    let workspace = git
        .snapshot(&with_test)
        .map_err(|e| git_failure("snapshot", &e))?;
    let pod = replica
        .open(
            prepared,
            Phase::Verify,
            &WorkspaceBytes::new(workspace),
            Vec::new(),
        )
        .map_err(|e| replica_failure("open", &e))?;
    let observed = replica.test(
        &pod,
        &RunId::new(String::from(FILE_RUN)),
        &Selection::File { file: file.clone() },
    );
    let closed = replica.close(&pod);
    match (observed, closed) {
        (Ok(report), Ok(())) => Ok(outcome::file_status(&report, &file)),
        (Ok(report), Err(close)) => Err(failure(
            "close",
            &format!(
                "{close}; the run of the file, which gave {:?}, is discarded",
                outcome::file_status(&report, &file)
            ),
        )),
        (Err(test), Ok(())) => Err(replica_failure("test", &test)),
        (Err(test), Err(close)) => Err(failure("test", &format!("{test}; close: {close}"))),
    }
}
