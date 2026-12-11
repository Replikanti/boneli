//! The fix gate's observations (ADR-065, D7; ADR-074; ADR-002 D2;
//! `docs/ARCHITECTURE.md`, "Debugging line", step 5): every field of
//! [`FixChecks`], measured in up to five `Verify` pods with no broker,
//! opened one after another, each from exactly one of three trees:
//!
//! - B, the base;
//! - T, the base with the test;
//! - F, the base with the fix diff, which holds the test (the agent adapter
//!   returns the fix against the base).
//!
//! | Pod | Opens | Runs, in order | Copies |
//! |---|---|---|---|
//! | B | always | the baseline, then each excluded file alone | 1 + n |
//! | T | always | the test file twice: R (`verify-file`), then C (`verify-file-again`) | 2 |
//! | F | always | the test file twice (A, `verify-file`, then A', `verify-file-again`) unless the fix changes nothing outside the test's path or F holds no regular file there, the baseline, then each excluded file F still holds | 3 + n (1 + n without A and A') |
//! | T2, T's tree | when R, C, A and A' give `Passed` | the test file once: R2 (`verify-file-later`) | 1 |
//! | F2, F's tree | when R2 reproduces alike R | the test file once: A2 (`verify-file-later`) | 1 |
//!
//! Before any pod: the test's shape (D4) on T's patch, the fix's patch
//! (a path that is not UTF-8 is a [`JobFailure`]), `unchanged`, the
//! runner-path rule (D5) on both patches, and one `Git::read` at the base
//! per excluded file (`Replica::excluded_files`): no regular file there is
//! a [`JobFailure`] that names the suite and the file, both the operator's.
//!
//! - `reproduction_test`: [`outcome::fix_status`] of R, C and what ran on
//!   F: nothing for a fix with no change outside the test's path (it fixed
//!   nothing), else A and A' when F holds the test file. A `Passed` there
//!   is then [`outcome::later_status`] of R2 and A2 (ADR-074, D1): the base
//!   and the fix observed again after F, so a cause that holds over a whole
//!   pod and ended between T and F (or came back for F2) is `Unknown`.
//!   T2 and F2 depend on this field's own runs only, so they open whatever
//!   the other fields give.
//! - `reproduction_test_unchanged`: `Passed` when F's patch has a change at
//!   the test's path equal to T's change there (kind and bytes), else
//!   `Failed`.
//! - `previously_green_tests`: [`previously_green`] of B's side and F's.
//! - `lint`, `typecheck`: `NotConfigured`, the replica format has no such
//!   commands yet (#17 STOP 1, decision 2).
//!
//! No field short-circuits another, so the gate reports the first field
//! that does not pass in field order. Every port error is a [`JobFailure`]
//! that names its step. Each pod is closed on every path once it is open,
//! and a close that fails discards that pod's observations: no status is
//! returned past a pod that may still hold a run. Data copies live until
//! the pod closes (ADR-058), so the pods take 1 + n, 2, 3 + n, 1 and 1
//! copies for n excluded files, F 1 + n when the file does not run there
//! (D8); T2 and F2 leave the bound 3 + n as it was. T2 and F2 are opened
//! from a second `Git::snapshot` of T's and F's checkouts, so no snapshot
//! is held across pods.

use boneli_app::{
    CheckoutId, Git, JobFailure, Phase, PreparedId, RelativePath, Replica, ReplicaPodId, Selection,
    TestReport, WorkspaceBytes,
};
use boneli_domain::{CheckStatus, EntryKind, FixChecks, Patch, RunId, TestStatus};

use crate::outcome::{FixRuns, Later};
use crate::previously_green::{Side, previously_green};
use crate::reproduction::FILE_RUN;
use crate::{failure, git_failure, outcome, replica_failure, runner_paths, shape};

/// The run of each baseline.
pub(crate) const BASELINE_RUN: &str = "verify-baseline";

/// The second run of the test file on base plus the test (C) and on base
/// plus the fix (A').
pub(crate) const AGAIN_RUN: &str = "verify-file-again";

/// The run of the test file in each later pod: R2 in T2 and A2 in F2
/// (ADR-074, D1).
pub(crate) const LATER_RUN: &str = "verify-file-later";

/// The run of the excluded file at `index` of the flattened list.
pub(crate) fn excluded_run(index: usize) -> String {
    format!("verify-excluded-{index}")
}

/// Whether an entry is a regular file, executable or not.
fn regular(kind: EntryKind) -> bool {
    matches!(kind, EntryKind::File | EntryKind::Executable)
}

/// Whether the tree after `patch` holds a regular file at `path`, given
/// whether the base did.
fn holds(patch: &Patch, path: &RelativePath, at_base: bool) -> bool {
    match patch.changes.iter().find(|c| c.path == path.as_str()) {
        Some(change) => change.after.as_ref().is_some_and(|e| regular(e.kind)),
        None => at_base,
    }
}

/// One `test` in an open pod; an error names the pod and the run.
fn run<R: Replica + ?Sized>(
    replica: &R,
    pod: &ReplicaPodId,
    name: &str,
    run: &str,
    selection: &Selection,
) -> Result<TestReport, JobFailure> {
    replica
        .test(pod, &RunId::new(String::from(run)), selection)
        .map_err(|e| replica_failure(&format!("test {run} (pod {name})"), &e))
}

/// Opens a `Verify` pod with no broker from `workspace`, runs `observe` in
/// it and closes it on every path. A close that fails discards what
/// `observe` gave and names both errors.
fn in_pod<R: Replica + ?Sized, T>(
    replica: &R,
    prepared: &PreparedId,
    name: &str,
    workspace: Vec<u8>,
    observe: impl FnOnce(&ReplicaPodId) -> Result<T, JobFailure>,
) -> Result<T, JobFailure> {
    let pod = replica
        .open(
            prepared,
            Phase::Verify,
            &WorkspaceBytes::new(workspace),
            Vec::new(),
        )
        .map_err(|e| replica_failure(&format!("open (pod {name})"), &e))?;
    let observed = observe(&pod);
    let closed = replica.close(&pod);
    match (observed, closed) {
        (Ok(observed), Ok(())) => Ok(observed),
        (Ok(_), Err(close)) => Err(failure(
            &format!("close (pod {name})"),
            &format!("{close}; the pod's observations are discarded"),
        )),
        (Err(observed), Ok(())) => Err(observed),
        (Err(observed), Err(close)) => Err(JobFailure::new(
            &format!("{}; close (pod {name}): {close}", observed.detail()),
            "",
            0,
        )),
    }
}

pub(crate) fn verify<G: Git + ?Sized, R: Replica + ?Sized>(
    git: &G,
    replica: &R,
    prepared: &PreparedId,
    base: &CheckoutId,
    diff: &[u8],
    test: &[u8],
) -> Result<FixChecks, JobFailure> {
    // T and the test's path (D4).
    let with_test = git
        .apply(base, test)
        .map_err(|e| git_failure("apply (the test)", &e))?;
    let test_patch = git
        .patch_between(base, &with_test)
        .map_err(|e| git_failure("patch_between (the test)", &e))?;
    let (test_patch, file) = shape::new_test_file(test_patch)?;
    // F and its patch.
    let with_fix = git
        .apply(base, diff)
        .map_err(|e| git_failure("apply (the fix)", &e))?;
    let fix_patch = match git
        .patch_between(base, &with_fix)
        .map_err(|e| git_failure("patch_between (the fix)", &e))?
    {
        Ok(patch) => patch,
        Err(unreadable) => {
            return Err(failure(
                "the fix",
                &format!(
                    "a path of the tree is not UTF-8 ({unreadable:?}), so no rule of the gate \
                     can read the change"
                ),
            ));
        }
    };
    // Unchanged: F's change at the test's path is T's change there.
    let at = |patch: &Patch| {
        patch
            .changes
            .iter()
            .find(|c| c.path == file.as_str())
            .cloned()
    };
    let test_change = at(&test_patch);
    let fix_change = at(&fix_patch);
    let unchanged = if test_change.is_some() && fix_change == test_change {
        CheckStatus::Passed
    } else {
        CheckStatus::Failed
    };
    // What writes the report (D5), on both patches, before any pod.
    let runner = replica
        .runner_paths(prepared)
        .map_err(|e| replica_failure("runner_paths", &e))?;
    runner_paths::check("the reproduction test", &test_patch, &runner)?;
    runner_paths::check("the fix", &fix_patch, &runner)?;
    // The excluded files, each a regular file at the base.
    let excluded: Vec<(String, RelativePath)> = replica
        .excluded_files(prepared)
        .map_err(|e| replica_failure("excluded_files", &e))?
        .into_iter()
        .flat_map(|list| {
            let suite = list.suite;
            list.files.into_iter().map(move |f| (suite.clone(), f))
        })
        .collect();
    for (suite, excluded) in &excluded {
        let read = git
            .read(base, excluded)
            .map_err(|e| git_failure("read (an excluded file)", &e))?;
        if read.is_none() {
            return Err(failure(
                "excluded_files",
                &format!(
                    "the suite {suite:?} excludes {:?}, which is no regular file at the base; \
                     the replica configuration lists it, so the operator corrects the list",
                    excluded.as_str()
                ),
            ));
        }
    }
    // A fix that changes nothing outside the test's path cannot have
    // fixed anything: the file is not run on F (ADR-065, D7).
    let test_only = fix_patch.changes.iter().all(|c| c.path == file.as_str());
    let fix_runs_test = !test_only && holds(&fix_patch, &file, false);
    let fix_holds: Vec<bool> = excluded
        .iter()
        .map(|(_, e)| holds(&fix_patch, e, true))
        .collect();
    let excluded_runs = |replica: &R, pod: &ReplicaPodId, name: &str, held: &[bool]| {
        let mut reports = Vec::new();
        for (index, ((_, e), held)) in excluded.iter().zip(held).enumerate() {
            if *held {
                reports.push(run(
                    replica,
                    pod,
                    name,
                    &excluded_run(index),
                    &Selection::File { file: e.clone() },
                )?);
            }
        }
        Ok::<_, JobFailure>(reports)
    };
    let all = vec![true; excluded.len()];

    // Pod B: the base.
    let workspace = git
        .snapshot(base)
        .map_err(|e| git_failure("snapshot (the base)", &e))?;
    let (b_baseline, b_files) = in_pod(replica, prepared, "B", workspace, |pod| {
        let baseline = run(replica, pod, "B", BASELINE_RUN, &Selection::Baseline)?;
        Ok((baseline, excluded_runs(replica, pod, "B", &all)?))
    })?;
    // Pod T: the base with the test, the file twice.
    let workspace = git
        .snapshot(&with_test)
        .map_err(|e| git_failure("snapshot (the test)", &e))?;
    let selection = Selection::File { file: file.clone() };
    let (r, c) = in_pod(replica, prepared, "T", workspace, |pod| {
        let r = run(replica, pod, "T", FILE_RUN, &selection)?;
        let c = run(replica, pod, "T", AGAIN_RUN, &selection)?;
        Ok((r, c))
    })?;
    // Pod F: the base with the fix.
    let workspace = git
        .snapshot(&with_fix)
        .map_err(|e| git_failure("snapshot (the fix)", &e))?;
    let (a, a_baseline, a_files) = in_pod(replica, prepared, "F", workspace, |pod| {
        let a = if fix_runs_test {
            let a = run(replica, pod, "F", FILE_RUN, &selection)?;
            let again = run(replica, pod, "F", AGAIN_RUN, &selection)?;
            Some((a, again))
        } else {
            None
        };
        let baseline = run(replica, pod, "F", BASELINE_RUN, &Selection::Baseline)?;
        Ok((a, baseline, excluded_runs(replica, pod, "F", &fix_holds)?))
    })?;

    let fix_runs = match &a {
        _ if test_only => FixRuns::TestOnly,
        Some((a, again)) => FixRuns::Ran(a, again),
        None => FixRuns::NotHeld,
    };
    // Pods T2 and F2 (ADR-074, D1): only after a pass on F, and F2 only
    // after R2 reproduced alike R. Each its own snapshot again.
    let reproduction_test = match (outcome::fix_status(&r, &c, fix_runs, &file), &a) {
        (TestStatus::Passed, Some((a, _))) => {
            let workspace = git
                .snapshot(&with_test)
                .map_err(|e| git_failure("snapshot (the test, again)", &e))?;
            let r2 = in_pod(replica, prepared, "T2", workspace, |pod| {
                run(replica, pod, "T2", LATER_RUN, &selection)
            })?;
            let later = if outcome::reproduces_alike(&r, &r2, &file) {
                let workspace = git
                    .snapshot(&with_fix)
                    .map_err(|e| git_failure("snapshot (the fix, again)", &e))?;
                let a2 = in_pod(replica, prepared, "F2", workspace, |pod| {
                    run(replica, pod, "F2", LATER_RUN, &selection)
                })?;
                Some(a2)
            } else {
                None
            };
            let later = match &later {
                Some(a2) => Later::Both(&r2, a2),
                None => Later::Base(&r2),
            };
            outcome::later_status(&r, &c, a, later, &file)
        }
        (first, _) => first,
    };
    Ok(FixChecks {
        reproduction_test,
        reproduction_test_unchanged: unchanged,
        previously_green_tests: previously_green(
            &Side {
                baseline: &b_baseline,
                files: b_files.iter().collect(),
            },
            &Side {
                baseline: &a_baseline,
                files: a_files.iter().collect(),
            },
        ),
        lint: CheckStatus::NotConfigured,
        typecheck: CheckStatus::NotConfigured,
    })
}
