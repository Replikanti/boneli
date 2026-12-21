//! The base check (#338): the fix gate's pod B alone, before any paid job
//! of a run, so a base on which no fix can pass the gate stops the run
//! before the agent spends anything.
//!
//! It runs [`fix::pod_b`], the code the fix gate runs for pod B, so it
//! reads the same inputs, opens the same pod (through `open_checked` when
//! a check is declared), judges what the open wrote by the same rules
//! (ADR-079) and runs the same baseline and excluded files. It then reads
//! pod B as the gate's B side reads it, through the same functions:
//!
//! - **The baseline not green** ([`BaseProblem::BaselineNotGreen`]): the
//!   adapter's `green`, which is false for a failed or errored case and
//!   below `min_passed` (ADR-058, D7). With it B gives the gate no
//!   reference, so `previously_green_tests` is `Unknown` for every fix
//!   ([`previously_green::reference`]) and the gate cannot pass.
//! - **An excluded file not clean** ([`BaseProblem::ExcludedFileNotClean`]):
//!   one suite's run, exit 0, at least one case and none failed or errored
//!   ([`previously_green::clean`]). Same reason as the baseline: no
//!   reference, so `Unknown` for every fix.
//! - **A declared check not clean** ([`BaseProblem::CheckNotClean`]):
//!   anything but `Clean` from [`code_checks::outcome`], which takes an
//!   outcome its exit contradicts as `Broken`. On such a base a fix passes
//!   the check only when it also clears every finding the base already
//!   has, or repairs the tool (ADR-075 D3's table in [`code_checks`]):
//!   F with findings there is `Unknown(Outcomes)` where a clean base gives
//!   `Failed(Findings)`, so the gate cannot tell the fix's findings from
//!   the base's.
//!
//! Every port error, an open whose writes the rules refuse, and a close
//! that fails are a [`JobFailure`], as in the gate: a close that fails
//! discards the pod's observations, so no verdict comes from a pod that
//! may still hold a run. The check spends no provider budget.

use boneli_app::{
    CaseOutcome, CheckoutId, CodeCheck, CodeCheckOutcome, Git, JobFailure, PreparedId,
    RelativePath, Replica, TestReport,
};

use crate::fix::{PodB, pod_b};
use crate::previously_green::{Side, clean, reference};

/// The number of cases per outcome in a report, over every suite's run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CaseCounts {
    /// Passed cases.
    pub passed: u64,
    /// Failed cases.
    pub failed: u64,
    /// Errored cases.
    pub errored: u64,
    /// Skipped cases.
    pub skipped: u64,
}

impl CaseCounts {
    /// The counts of `report`.
    pub fn of(report: &TestReport) -> CaseCounts {
        CaseCounts {
            passed: report.count(CaseOutcome::Passed),
            failed: report.count(CaseOutcome::Failed),
            errored: report.count(CaseOutcome::Errored),
            skipped: report.count(CaseOutcome::Skipped),
        }
    }
}

/// Why a base stops a run before its first paid job (module docs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BaseProblem {
    /// Pod B's baseline is not green.
    BaselineNotGreen,
    /// An excluded file, run alone in pod B, is not clean; the suite and
    /// the file are the replica configuration's.
    ExcludedFileNotClean {
        /// The suite that excludes the file.
        suite: String,
        /// The file.
        file: RelativePath,
    },
    /// A declared check's outcome in pod B is not `Clean`.
    CheckNotClean {
        /// The check.
        check: CodeCheck,
        /// Its outcome in pod B, as the gate takes it.
        outcome: CodeCheckOutcome,
    },
}

/// What the base check observed in pod B.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseCheck {
    /// Exactly when `problems` is empty.
    pub green: bool,
    /// The baseline's cases per outcome.
    pub baseline: CaseCounts,
    /// Every problem, in this order: the baseline, the excluded files in
    /// the configuration's order, the declared checks lint first.
    pub problems: Vec<BaseProblem>,
}

/// The base check of a pod B already run: its problems, in
/// [`BaseCheck::problems`]' order.
pub(crate) fn judge(pod: &PodB) -> BaseCheck {
    let mut problems = Vec::new();
    let side = Side {
        baseline: &pod.baseline,
        files: pod.files.iter().collect(),
    };
    if !reference(&side) {
        if !pod.baseline.green {
            problems.push(BaseProblem::BaselineNotGreen);
        }
        for ((suite, file), report) in pod.excluded.iter().zip(&pod.files) {
            if !clean(report) {
                problems.push(BaseProblem::ExcludedFileNotClean {
                    suite: suite.clone(),
                    file: file.clone(),
                });
            }
        }
    }
    for (check, outcome) in pod.checks.iter().zip(&pod.check_outcomes) {
        if *outcome != CodeCheckOutcome::Clean {
            problems.push(BaseProblem::CheckNotClean {
                check: *check,
                outcome: *outcome,
            });
        }
    }
    BaseCheck {
        green: problems.is_empty(),
        baseline: CaseCounts::of(&pod.baseline),
        problems,
    }
}

/// Runs pod B on the checkout of the base and judges it.
pub(crate) fn check<G: Git + ?Sized, R: Replica + ?Sized>(
    git: &G,
    replica: &R,
    prepared: &PreparedId,
    base: &CheckoutId,
) -> Result<BaseCheck, JobFailure> {
    let pod = pod_b(git, replica, prepared, base, None)?;
    Ok(judge(&pod))
}
