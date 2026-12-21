//! The fix gate's "previously green" check (ADR-065, D7; ADR-002 D2): the
//! dynamic backstop that ADR-013 D7 names for the patch policy's lexical
//! test rules.
//!
//! Each side is its baseline report plus the reports of the excluded
//! files it ran alone (`Replica::excluded_files`, ADR-071): B on the base,
//! A on base plus the fix, where a file the fix removed is not run and so
//! counts as no case. A file the configuration excludes is never taken as
//! covered by its suite.
//!
//! - `Unknown` when B's baseline is not green, when B's and A's baselines
//!   ran different suites, or when a file run on B is not clean: the base
//!   gives no reference to compare with (#17 STOP 1, decision 3; STOP 1 of
//!   part 3, decision 3).
//! - `Failed` when A's baseline is not green, when a file run on A is not
//!   clean, or when some case, by (suite, file, name), is passed fewer
//!   times on A's side than on B's.
//! - `Passed` otherwise.
//!
//! A file run is clean when it is one suite's run that exited 0 with at
//! least one case and no failed or errored case. Skipped cases are
//! allowed, as in a baseline: Documenso's `insert-page-overlay.test.ts`
//! reports 7 passed and 4 skipped run whole. Counts are by key, not a
//! set: Node's report drops describe titles and files, so the same name
//! can be one key several times.

use std::collections::BTreeMap;

use boneli_app::{CaseOutcome, ExitStatus, TestReport};
use boneli_domain::CheckStatus;

/// One side of the comparison: its baseline and the excluded files it
/// ran alone.
pub(crate) struct Side<'a> {
    pub(crate) baseline: &'a TestReport,
    pub(crate) files: Vec<&'a TestReport>,
}

impl Side<'_> {
    /// Every report of the side.
    fn reports(&self) -> impl Iterator<Item = &TestReport> {
        std::iter::once(self.baseline).chain(self.files.iter().copied())
    }

    /// Passed cases per (suite, file, name) over every report.
    fn passed(&self) -> BTreeMap<(&str, &str, &str), u64> {
        let mut passed = BTreeMap::new();
        for report in self.reports() {
            for run in &report.runs {
                for case in run
                    .cases
                    .iter()
                    .filter(|c| c.outcome == CaseOutcome::Passed)
                {
                    *passed
                        .entry((run.suite.as_str(), case.file.as_str(), case.name.as_str()))
                        .or_insert(0) += 1;
                }
            }
        }
        passed
    }

    fn suites(&self) -> Vec<&str> {
        self.baseline
            .runs
            .iter()
            .map(|r| r.suite.as_str())
            .collect()
    }
}

/// Whether one file's report is clean: one run, exit 0, at least one
/// case, no failed or errored case.
pub(crate) fn clean(report: &TestReport) -> bool {
    let [run] = report.runs.as_slice() else {
        return false;
    };
    run.status == ExitStatus::Code(0)
        && !run.cases.is_empty()
        && run
            .cases
            .iter()
            .all(|c| matches!(c.outcome, CaseOutcome::Passed | CaseOutcome::Skipped))
}

/// Whether B's side is a reference to compare with: its baseline green
/// and every excluded file it ran clean. The base check (#338) stops a run
/// on a base that is none, since every fix gate on it is `Unknown` here.
pub(crate) fn reference(b: &Side<'_>) -> bool {
    b.baseline.green && b.files.iter().all(|r| clean(r))
}

/// "Previously green" from B's side and A's side.
pub(crate) fn previously_green(b: &Side<'_>, a: &Side<'_>) -> CheckStatus {
    if !reference(b) || b.suites() != a.suites() {
        return CheckStatus::Unknown;
    }
    if !a.baseline.green || !a.files.iter().all(|r| clean(r)) {
        return CheckStatus::Failed;
    }
    let after = a.passed();
    let kept = b
        .passed()
        .into_iter()
        .all(|(key, n)| after.get(&key).copied().unwrap_or(0) >= n);
    if kept {
        CheckStatus::Passed
    } else {
        CheckStatus::Failed
    }
}
