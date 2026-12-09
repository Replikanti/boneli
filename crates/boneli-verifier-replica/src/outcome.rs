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
//! | 8 | a failed case's failure is a per-test timeout | `TimedOut` |
//! | 9 | a failed case's failure is no failed assertion | `Errored` |
//! | 10 | a case `Failed`, every failure of every failed case an assertion | `FailedOnAssertion` |
//! | 11 | every case `Passed`, status `Code(0)`, the report green | `Passed` |
//! | 12 | every case `Passed`, otherwise | `Errored` with `Code(n ≠ 0)`, else `Unknown` |
//!
//! Row 6 only ever maps away from `FailedOnAssertion`: a file that does
//! not load (a missing import, a syntax error) reads as one failed case
//! named after the file in Node's and vitest's reports (D1, measured), and
//! must not pass the reproduction gate as a reproduction.
//!
//! Rows 8 to 10 read what the runner wrote for each failure
//! ([`failure_ended`]): vitest 4 and Node write every error inside a case
//! as a `<failure>`, so `CaseOutcome::Failed` alone holds a missing export
//! called inside the case, a timeout and a hook's error as well as a
//! failed assertion. Only a failure the runner names an assertion is one;
//! anything it does not name, a type this map does not know included, is
//! no assertion.
//!
//! [`file_status_against`] is the same map with one more rule: a report
//! that maps to `Passed` is `Unknown` unless it reports as passed every
//! case the base run of the same file reported, as many times
//! (`TestReport::not_passed_from`). One report cannot show a test that
//! never reported (a `process.exit(0)` after an `await` leaves Node's
//! report green), so the fix gate (part 3 of #17) judges the run on base
//! plus the fix with it, never alone.

use boneli_app::{CaseFailure, CaseOutcome, FailureKind, RelativePath, TestCase, TestReport};
use boneli_domain::TestStatus;

use boneli_app::ExitStatus;

/// vitest's `type` for a failed assertion: the error's name, which its
/// `expect`, `chai`'s `assert` and `node:assert` all throw (vitest 4.1.8
/// and 4.1.12, ADR-065 D6).
pub const VITEST_ASSERTION: &str = "AssertionError";

/// vitest's `type` for a test past its timeout, and the start of its
/// message. A hook past its timeout starts with `Hook timed out in `: a
/// hook's error.
pub const VITEST_TIMEOUT: (&str, &str) = ("Error", "Test timed out in ");

/// Node's `type` for an error the test's own code threw; whether it was
/// an assertion is in the text ([`NODE_ASSERTION_CAUSE`]).
pub const NODE_CODE_FAILURE: &str = "testCodeFailure";

/// Node's `type` for a test past its timeout.
pub const NODE_TIMEOUT: &str = "testTimeoutFailure";

/// The two lines of Node's text that name a failed `node:assert`
/// assertion as the cause of a [`NODE_CODE_FAILURE`]: the failure type
/// line, then the start of the cause line (Node 22.22.2 and 24.23.0).
pub const NODE_ASSERTION_CAUSE: (&str, &str) = (
    "  failureType: 'testCodeFailure',",
    "  cause: AssertionError [ERR_ASSERTION]: ",
);

/// How the runner says a failure inside a case ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// A failed assertion.
    Assertion,
    /// The test ran past its own timeout.
    TimedOut,
    /// Anything else: another error inside the case, a hook's error, a
    /// type this map does not know, or no type.
    Other,
}

/// How one failure ended, by the runner's own words for it (ADR-065, D6).
/// Only a `<failure>` is ever an assertion or a timeout: an `<error>` is
/// `Other`, whatever its type.
pub fn failure_ended(failure: &CaseFailure) -> Ended {
    if failure.kind != FailureKind::Failure {
        return Ended::Other;
    }
    let message = failure.message.as_deref().unwrap_or("");
    match failure.type_name.as_deref() {
        Some(VITEST_ASSERTION) => Ended::Assertion,
        Some(t) if t == VITEST_TIMEOUT.0 && message.starts_with(VITEST_TIMEOUT.1) => {
            Ended::TimedOut
        }
        Some(NODE_TIMEOUT) => Ended::TimedOut,
        Some(NODE_CODE_FAILURE) if node_assertion(&failure.text) => Ended::Assertion,
        _ => Ended::Other,
    }
}

/// Whether Node's text names a failed assertion as the cause: its first
/// failure type line is [`NODE_ASSERTION_CAUSE`]'s, and the line after it
/// starts with its cause.
fn node_assertion(text: &str) -> bool {
    let (failure_type, cause) = NODE_ASSERTION_CAUSE;
    let mut lines = text.split('\n');
    lines.any(|line| line == failure_type) && lines.next().is_some_and(|l| l.starts_with(cause))
}

/// How a failed case ended: a timeout if any of its failures is one; else
/// an assertion only when it has failures and every one of them is an
/// assertion.
fn case_ended(case: &TestCase) -> Ended {
    let each = || case.failures.iter().map(failure_ended);
    if each().any(|e| e == Ended::TimedOut) {
        Ended::TimedOut
    } else if case.failures.is_empty() || each().any(|e| e == Ended::Other) {
        Ended::Other
    } else {
        Ended::Assertion
    }
}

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
        if code == 0 {
            return TestStatus::Unknown;
        }
        let ended: Vec<Ended> = cases
            .iter()
            .filter(|c| c.outcome == CaseOutcome::Failed)
            .map(case_ended)
            .collect();
        return if ended.contains(&Ended::TimedOut) {
            TestStatus::TimedOut
        } else if ended.contains(&Ended::Other) {
            TestStatus::Errored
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
