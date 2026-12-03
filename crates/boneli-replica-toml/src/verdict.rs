//! Picking the suite of a single test and judging a run green
//! (ADR-058, D7): the rules of the format that need a report but no pod.
//!
//! The pod adapter (#13, part 3) runs the commands and reads the reports
//! with `cat`; it hands each suite's exit status and report bytes here and
//! returns what these functions return.

use boneli_app::{
    CaseOutcome, ExitStatus, Refusals, RelativePath, ReplicaError, SuiteRun, TestCase, TestReport,
};

use crate::config::{Arch, Suite, Tests};
use crate::junit;
use crate::template::{Values, escape_for_detail, name_pattern};

/// What one suite's command left: how it ended and the report it wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuiteOutput {
    /// The suite's name.
    pub suite: String,
    /// How its command ended.
    pub status: ExitStatus,
    /// The report's bytes, `None` when there was none to read.
    pub report: Option<Vec<u8>>,
    /// What the sandbox refused the command.
    pub refusals: Refusals,
}

fn selection(why: String) -> ReplicaError {
    ReplicaError::Selection { detail: why }
}

/// The suite that runs `file` and the values its `single` command takes:
/// the first suite in file order with a suffix `file` ends with, and the
/// anchored pattern of `name`. A file that starts with `-` (it would be read
/// as an option), a name [`name_pattern`] refuses and a file no suite takes
/// are `Selection`, before anything runs.
pub fn single_test<'a>(
    tests: &'a Tests,
    file: &RelativePath,
    name: &str,
) -> Result<(&'a Suite, Values), ReplicaError> {
    let path = file.as_str();
    if path.starts_with('-') {
        return Err(selection(format!(
            "the test file {:?} starts with -, which a test runner reads as an option",
            escape_for_detail(path)
        )));
    }
    let pattern = name_pattern(name).map_err(selection)?;
    let suite = tests
        .suites
        .iter()
        .find(|s| s.suffixes.iter().any(|x| path.ends_with(x.as_str())))
        .ok_or_else(|| {
            selection(format!(
                "no suite takes the test file {:?}: it ends with none of their suffixes",
                escape_for_detail(path)
            ))
        })?;
    let values = Values {
        test_file: Some(String::from(path)),
        test_name_pattern: Some(pattern),
        junit: Some(tests.junit.clone()),
        ..Values::default()
    };
    Ok((suite, values))
}

fn is_failure(case: &TestCase) -> bool {
    matches!(case.outcome, CaseOutcome::Failed | CaseOutcome::Errored)
}

/// The cases of one output under the exit rule: `Ok(None)` when its status
/// is neither 0 nor `failure_exit` and it left no readable report.
fn cases_of(tests: &Tests, out: &SuiteOutput) -> Result<Option<Vec<TestCase>>, ReplicaError> {
    let judged =
        out.status == ExitStatus::Code(0) || out.status == ExitStatus::Code(tests.failure_exit);
    let parsed = match &out.report {
        Some(bytes) => junit::read(bytes, tests.report_bytes),
        None => Err(junit::JunitError {
            offset: 0,
            reason: "the suite left no report",
        }),
    };
    match parsed {
        Ok(cases) => Ok(Some(cases)),
        Err(e) if judged => Err(ReplicaError::NoReport {
            detail: format!(
                "suite {:?} exited with {:?}: {e}",
                escape_for_detail(&out.suite),
                out.status
            ),
        }),
        Err(_) => Ok(None),
    }
}

/// Whether the status and the cases agree: `failure_exit` with no failed
/// or errored case is a contradiction, never a pass.
fn agree(tests: &Tests, out: &SuiteOutput, cases: &[TestCase]) -> Result<(), ReplicaError> {
    if out.status == ExitStatus::Code(tests.failure_exit) && !cases.iter().any(is_failure) {
        return Err(ReplicaError::NoReport {
            detail: format!(
                "suite {:?} exited with the failure code {} but its report holds no failed or \
                 errored case: the exit status and the report disagree",
                escape_for_detail(&out.suite),
                tests.failure_exit
            ),
        });
    }
    Ok(())
}

/// The baseline's report. Green only when every suite's report was read
/// whole, every suite exited 0 with at least one case and no failed or
/// errored case or exited with `failure_exit` with every failed or errored
/// case quarantined on `arch`, and at least `min_passed` cases passed over
/// all suites. A suite whose report holds no case is not green: one total
/// `min_passed` over all suites would not notice a suite that ran nothing.
/// A suite that exited otherwise (another code, a signal, the wall limit)
/// is never green; its report is read if it can be. Every run carries the
/// number of its failed or errored cases that are quarantined on `arch`.
/// A quarantine entry for `arch` that matches no case of a whole run is
/// stale: `Config`. `outputs` must hold one output per suite of `tests`,
/// in its order.
pub fn baseline(
    tests: &Tests,
    arch: Arch,
    outputs: Vec<SuiteOutput>,
) -> Result<TestReport, ReplicaError> {
    let names: Vec<&str> = outputs.iter().map(|o| o.suite.as_str()).collect();
    let wanted: Vec<&str> = tests.suites.iter().map(|s| s.name.as_str()).collect();
    if names != wanted {
        return Err(ReplicaError::Failed {
            detail: format!(
                "the baseline ran suites {:?}, the configuration has {:?}",
                names, wanted
            ),
        });
    }
    let quarantined = |case: &TestCase| {
        tests
            .quarantine
            .iter()
            .any(|q| q.applies_on(arch) && q.file.as_str() == case.file && q.name == case.name)
    };
    let mut green = true;
    let mut whole = true;
    let mut runs = Vec::new();
    for out in outputs {
        let cases = match cases_of(tests, &out)? {
            Some(cases) => {
                agree(tests, &out, &cases)?;
                cases
            }
            None => {
                whole = false;
                Vec::new()
            }
        };
        let ok = match out.status {
            ExitStatus::Code(0) => !cases.is_empty() && !cases.iter().any(is_failure),
            ExitStatus::Code(c) if c == tests.failure_exit => {
                cases.iter().filter(|c| is_failure(c)).all(quarantined)
            }
            _ => false,
        };
        green &= ok;
        let excused = cases
            .iter()
            .filter(|c| is_failure(c) && quarantined(c))
            .count();
        runs.push(SuiteRun {
            suite: out.suite,
            status: out.status,
            cases,
            quarantined: u64::try_from(excused).unwrap_or(u64::MAX),
            refusals: out.refusals,
        });
    }
    if whole {
        let present = |file: &str, name: &str| {
            runs.iter()
                .flat_map(|r| r.cases.iter())
                .any(|c| c.file == file && c.name == name)
        };
        if let Some((n, q)) = tests
            .quarantine
            .iter()
            .enumerate()
            .find(|(_, q)| q.applies_on(arch) && !present(q.file.as_str(), &q.name))
        {
            return Err(ReplicaError::Config {
                detail: format!(
                    "tests.quarantine[{n}]: stale, no case {:?} in {:?} ran",
                    escape_for_detail(&q.name),
                    q.file.as_str()
                ),
            });
        }
    }
    let report = TestReport { runs, green: false };
    let passed = report.count(CaseOutcome::Passed);
    Ok(TestReport {
        green: green && passed >= tests.min_passed,
        ..report
    })
}

/// A single test's report. The report must hold at least one case and
/// only cases of exactly `file` and `name` (a test runner's file filter
/// may match more files than the one asked for); otherwise `Selection`,
/// never green. Green only when the suite exited 0 and every case passed:
/// a skipped case is no pass, and quarantine does not apply to a test
/// selected by name.
pub fn single(
    tests: &Tests,
    file: &RelativePath,
    name: &str,
    output: SuiteOutput,
) -> Result<TestReport, ReplicaError> {
    let Some(cases) = cases_of(tests, &output)? else {
        return Ok(TestReport {
            runs: vec![SuiteRun {
                suite: output.suite,
                status: output.status,
                cases: Vec::new(),
                quarantined: 0,
                refusals: output.refusals,
            }],
            green: false,
        });
    };
    if cases.is_empty() {
        return Err(selection(format!(
            "the report of {:?} in {:?} holds no case",
            escape_for_detail(name),
            file.as_str()
        )));
    }
    if let Some(other) = cases
        .iter()
        .find(|c| c.file != file.as_str() || c.name != name)
    {
        return Err(selection(format!(
            "the report holds the case {:?} in {:?}, which was not selected",
            escape_for_detail(&other.name),
            escape_for_detail(&other.file)
        )));
    }
    agree(tests, &output, &cases)?;
    let green = output.status == ExitStatus::Code(0)
        && cases.iter().all(|c| c.outcome == CaseOutcome::Passed);
    Ok(TestReport {
        runs: vec![SuiteRun {
            suite: output.suite,
            status: output.status,
            cases,
            quarantined: 0,
            refusals: output.refusals,
        }],
        green,
    })
}
