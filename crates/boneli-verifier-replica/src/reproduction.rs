//! The reproduction gate's observation (ADR-065; ADR-002 D2): the
//! reproduction test run whole on the base.
//!
//! In this order: the rules that need no pod ([`rules`], shared with
//! `check_inputs`, #403): apply the test to the fetched base, the shape
//! rule (D4) on the patch between them, the runner-path rule (D5) on the
//! same patch, the listing of the base with the test and the rule against
//! a snapshot file at the test's default path on that listing (ADR-104,
//! D4); then the snapshot of the base with the test, one `Verify` pod
//! opened from it with no broker, the check of
//! what the open wrote into the workspace ([`open_writes`], without R4:
//! there is no earlier pod to compare with), `Selection::File` of the test
//! under the run `verify-file`, the close, and the outcome map (D6). Every
//! port error is
//! a [`JobFailure`] that names its step. The pod is closed on every path
//! once it is open, and a close that fails discards the observation: a
//! status is never returned past a pod that may still hold the run.

use boneli_app::{
    CheckoutId, Git, JobFailure, Phase, PreparedId, RelativePath, Replica, Selection, TreeFiles,
    WorkspaceBytes,
};
use boneli_domain::{RunId, TestStatus};

use crate::inputs::{Prepared, RuleInputs};
use crate::open_writes::{self, Opened};
use crate::{failure, git_failure, input_refused, outcome, replica_failure, runner_paths, shape};

/// The run id of every `File` selection the gates run (ADR-065, D6).
pub(crate) const FILE_RUN: &str = "verify-file";

/// What [`rules`] read and judged: the checkout of the base with the
/// test, the test's path, the runner paths and the listing of that
/// checkout.
pub(crate) struct Judged {
    pub(crate) with_test: CheckoutId,
    pub(crate) file: RelativePath,
    pub(crate) runner: Vec<RelativePath>,
    pub(crate) tree: TreeFiles,
}

/// The gate's rules that need no pod, in its order, on `base` with the
/// test; a refusal is the workload's ([`input_refused`]), a port error
/// names its step and carries no origin. No snapshot is taken.
pub(crate) fn rules<G: Git + ?Sized, I: RuleInputs + ?Sized>(
    git: &G,
    inputs: &I,
    base: &CheckoutId,
    test: &[u8],
) -> Result<Judged, JobFailure> {
    let with_test = git
        .apply(base, test)
        .map_err(|e| git_failure("apply", &e))?;
    let patch = git
        .patch_between(base, &with_test)
        .map_err(|e| git_failure("patch_between", &e))?;
    let (patch, file) = shape::new_test_file(patch).map_err(input_refused)?;
    let runner = inputs.runner_paths()?;
    runner_paths::check("the reproduction test", &patch, &runner).map_err(input_refused)?;
    let tree = git
        .files(&with_test)
        .map_err(|e| git_failure("files", &e))?;
    shape::snapshot_file_on_base(&file, &tree).map_err(input_refused)?;
    Ok(Judged {
        with_test,
        file,
        runner,
        tree,
    })
}

pub(crate) fn check<G: Git + ?Sized, R: Replica + ?Sized>(
    git: &G,
    replica: &R,
    prepared: &PreparedId,
    base: &CheckoutId,
    test: &[u8],
) -> Result<TestStatus, JobFailure> {
    let Judged {
        with_test,
        file,
        runner,
        tree,
    } = rules(git, &Prepared { replica, prepared }, base, test)?;
    let workspace = git
        .snapshot(&with_test)
        .map_err(|e| git_failure("snapshot", &e))?;
    let workspace = WorkspaceBytes::new(workspace);
    let pod = replica
        .open(prepared, Phase::Verify, &workspace, Vec::new())
        .map_err(|e| replica_failure("open", &e))?;
    let opened = Opened {
        name: "reproduction",
        workspace: &workspace,
        tree: &tree,
        base: None,
        runner: &runner,
    };
    let observed = open_writes::check(git, replica, &pod, &opened).and_then(|_| {
        replica
            .test(
                &pod,
                &RunId::new(String::from(FILE_RUN)),
                &Selection::File { file: file.clone() },
            )
            .map_err(|e| replica_failure("test", &e))
    });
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
        (Err(observed), Ok(())) => Err(observed),
        (Err(observed), Err(close)) => Err(JobFailure::new(
            &format!("{}; close: {close}", observed.detail()),
            "",
            0,
        )),
    }
}
