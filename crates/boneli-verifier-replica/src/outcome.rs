//! A `Selection::File` report as a `TestStatus` (ADR-065, D6), and the
//! comparison with the run of the same file on the base that ADR-065 D1
//! requires of every run on base plus a fix.
//!
//! [`file_status`] maps one report; the first row that matches wins:
//!
//! | # | Observation | `TestStatus` |
//! |---|---|---|
//! | 1 | a run's status `TimedOut` | `TimedOut` |
//! | 2 | a run's status `Signal(_)` | `Errored` |
//! | 3 | not exactly one run, or no case | `Unknown` |
//! | 4 | any case `Errored` | `Errored` |
//! | 5 | any case `Skipped` (`.skip`, `.todo`) | `Unknown` |
//! | 6 | a case named after the file: failed, it is the runner's load failure (D1), else no test | `FailedToBuild`, else `Unknown` |
//! | 7 | a case `Failed`, status `Code(0)` | `Unknown` (the exit and the report disagree) |
//! | 8 | a case `Failed`, status `Code(n ≠ 0)` | `FailedOnAssertion` |
//! | 9 | every case `Passed`, status `Code(0)`, the report green | `Passed` |
//! | 10 | every case `Passed`, otherwise | `Errored` with `Code(n ≠ 0)`, else `Unknown` |
//!
//! Row 6 only ever maps away from `FailedOnAssertion`: a file that does
//! not load (a missing import, a syntax error) reads as one failed case
//! named after the file in Node's and vitest's reports (D1, measured), and
//! must not pass the reproduction gate as a reproduction.
//!
//! [`file_status_against`] is the same map with one more rule: a report
//! that maps to `Passed` is `Unknown` unless it reports as passed every
//! case the base run of the same file reported, as many times
//! (`TestReport::not_passed_from`). One report cannot show a test that
//! never reported (a `process.exit(0)` after an `await` leaves Node's
//! report green), so the fix gate (part 3 of #17) judges the run on base
//! plus the fix with it, never alone.

use boneli_app::{CaseOutcome, RelativePath, TestCase, TestReport};
use boneli_domain::TestStatus;

use boneli_app::ExitStatus;

/// Whether a case is the runner's own case for the file rather than a test
/// of it: named after the file, as Node names it from its working
/// directory (as given, absolute, from a subdirectory, relative to a
/// package) or as vitest names a file that does not load (ADR-065, D1).
/// The rule of `boneli-replica-toml`'s verdict, kept here because an
/// adapter cannot depend on another: the name is the file, or one of the
/// two ends with the other after a `/`.
fn file_level(case: &TestCase, file: &RelativePath) -> bool {
    let (name, file) = (case.name.as_str(), file.as_str());
    let beneath = |long: &str, short: &str| {
        long.strip_suffix(short)
            .is_some_and(|head| head.ends_with('/'))
    };
    name == file || beneath(name, file) || (!name.is_empty() && beneath(file, name))
}

/// The status of one `File` report of `file` (ADR-065, D6).
pub fn file_status(report: &TestReport, file: &RelativePath) -> TestStatus {
    if report.runs.iter().any(|r| r.status == ExitStatus::TimedOut) {
        return TestStatus::TimedOut;
    }
    if report
        .runs
        .iter()
        .any(|r| matches!(r.status, ExitStatus::Signal(_)))
    {
        return TestStatus::Errored;
    }
    let [run] = report.runs.as_slice() else {
        return TestStatus::Unknown;
    };
    let cases = &run.cases;
    let any = |outcome: CaseOutcome| cases.iter().any(|c| c.outcome == outcome);
    if cases.is_empty() {
        return TestStatus::Unknown;
    }
    if any(CaseOutcome::Errored) {
        return TestStatus::Errored;
    }
    if any(CaseOutcome::Skipped) {
        return TestStatus::Unknown;
    }
    if let Some(own) = cases.iter().find(|c| file_level(c, file)) {
        return if own.outcome == CaseOutcome::Failed {
            TestStatus::FailedToBuild
        } else {
            TestStatus::Unknown
        };
    }
    let code = match run.status {
        ExitStatus::Code(code) => code,
        // Rows 1 and 2 took every other status.
        ExitStatus::TimedOut | ExitStatus::Signal(_) => return TestStatus::Unknown,
    };
    if any(CaseOutcome::Failed) {
        return if code == 0 {
            TestStatus::Unknown
        } else {
            TestStatus::FailedOnAssertion
        };
    }
    match (code, report.green) {
        (0, true) => TestStatus::Passed,
        (0, false) => TestStatus::Unknown,
        _ => TestStatus::Errored,
    }
}

/// The status of a `File` report of `file` on base plus a fix, judged
/// against the run of the same file on the base (ADR-065, D1): `Passed`
/// only when [`file_status`] is `Passed` and every case of `base` is
/// reported as passed as many times; otherwise a pass is `Unknown`, and
/// any other status stays as [`file_status`] gives it.
pub fn file_status_against(
    after: &TestReport,
    base: &TestReport,
    file: &RelativePath,
) -> TestStatus {
    match file_status(after, file) {
        TestStatus::Passed if !after.not_passed_from(base).is_empty() => TestStatus::Unknown,
        status => status,
    }
}
