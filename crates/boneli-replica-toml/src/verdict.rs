//! Picking the suite of a single test or a file and judging a run green
//! (ADR-058, D7; ADR-065, D1): the rules of the format that need a report
//! but no pod.
//!
//! The pod adapter (#13, part 3) runs the commands and reads the reports
//! with `cat`; it hands each suite's exit status and report bytes here and
//! returns what these functions return.

use boneli_app::{
    CaseOutcome, ExitStatus, FaultOrigin, Refusals, RelativePath, ReplicaError, SuiteRun,
    TAIL_BYTES, TestCase, TestReport,
};

use crate::config::{Suite, Tests};
use crate::junit;
use crate::template::{MATCH_ALL, Values, escape_for_detail, name_pattern};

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
    /// The end of what the command wrote ([`tail`]), which
    /// [`ReplicaError::NoReport`] carries when the status and the report
    /// disagree (ADR-105, D8).
    pub output: String,
}

fn selection(why: String) -> ReplicaError {
    ReplicaError::Selection {
        detail: why,
        failures: Vec::new(),
    }
}

/// The last [`TAIL_BYTES`] of a command's standard error, or of its
/// standard output when its standard error is empty (a command that sends
/// one into the other, `2>&1`), raw (ADR-105, D8). Cut, it starts at the
/// first line start in what was kept, so it holds whole lines only, and
/// none at all when no line starts in the kept bytes. Bytes that are no
/// UTF-8 become U+FFFD.
pub fn tail(stderr: &[u8], stdout: &[u8]) -> String {
    let text = if stderr.is_empty() { stdout } else { stderr };
    let kept = match text.len().checked_sub(TAIL_BYTES) {
        None | Some(0) => text,
        Some(cut) if text[cut - 1] == b'\n' => &text[cut..],
        Some(cut) => {
            let rest = &text[cut..];
            match rest.iter().position(|b| *b == b'\n') {
                Some(end) => &rest[end + 1..],
                None => &[],
            }
        }
    };
    String::from_utf8_lossy(kept).into_owned()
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
    refuse_option(file)?;
    let pattern = name_pattern(name).map_err(selection)?;
    route(tests, file, pattern)
}

/// The suite that runs every case of `file` and the values its `single`
/// command takes (ADR-065, D1): routed as [`single_test`] routes, with
/// [`MATCH_ALL`] as the name pattern. A file that starts with `-` and a
/// file no suite takes are `Selection`, before anything runs.
pub fn file_test<'a>(
    tests: &'a Tests,
    file: &RelativePath,
) -> Result<(&'a Suite, Values), ReplicaError> {
    refuse_option(file)?;
    route(tests, file, String::from(MATCH_ALL))
}

fn refuse_option(file: &RelativePath) -> Result<(), ReplicaError> {
    let path = file.as_str();
    if path.starts_with('-') {
        return Err(selection(format!(
            "the test file {:?} starts with -, which a test runner reads as an option",
            escape_for_detail(path)
        )));
    }
    Ok(())
}

fn route<'a>(
    tests: &'a Tests,
    file: &RelativePath,
    pattern: String,
) -> Result<(&'a Suite, Values), ReplicaError> {
    let path = file.as_str();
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

/// The characters a test runner that reads its file arguments as glob
/// patterns treats as such: Node 22's `node --test <pattern>` (measured
/// with Node 22.22.2: `t/[x].test.js` ran `t/x.test.js`) reads `*`, `?`,
/// `[`, `]`, `{`, `}`, the extended-glob `(`, `)`, `!`, `+`, `@`, and `\`
/// as an escape.
pub const GLOB_CHARACTERS: [char; 12] =
    ['*', '?', '[', ']', '{', '}', '(', ')', '!', '+', '@', '\\'];

/// Whether a case of a single test's report is of the selected file. A
/// case whose report names its file must name exactly that file. A case
/// whose report names none ([`junit::NO_FILE`], Node's reporter, ADR-058
/// D6) is taken as the selected file's only when that file names exactly
/// one path, with no [`GLOB_CHARACTERS`]: the suite's single command named
/// that one file and the runner ran nothing else, so every case came from
/// running it. Otherwise it is not, and the selection is refused.
fn of_selected_file(case: &TestCase, file: &RelativePath) -> bool {
    if case.file == junit::NO_FILE {
        return !file.as_str().contains(GLOB_CHARACTERS);
    }
    case.file == file.as_str()
}

/// Whether a case is the runner's own case for the file rather than a
/// test of it: named after the file (ADR-065, D1). Node 22 writes one,
/// passed, for a file that registers no test or exits synchronously before
/// its tests report, and one, failed, for a file that does not load;
/// vitest 4.1.8 writes the failed one. Node names it as its working
/// directory sees the file: as given, absolute (`/workspace/t/a.test.js`),
/// relative from a subdirectory (`../t/a.test.js`) or relative to a
/// package (`t/a.test.js` for `packages/api/t/a.test.js`). So the name is
/// the file, or one of the two ends with the other after a `/`. A test
/// really named like that is refused too: it fails closed.
fn file_level(case: &TestCase, file: &RelativePath) -> bool {
    let (name, file) = (case.name.as_str(), file.as_str());
    let beneath = |long: &str, short: &str| {
        long.strip_suffix(short)
            .is_some_and(|head| head.ends_with('/'))
    };
    name == file || beneath(name, file) || (!name.is_empty() && beneath(file, name))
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
            origin: FaultOrigin::Workload,
            output: String::new(),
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
            origin: FaultOrigin::Workload,
            output: out.output.clone(),
        });
    }
    Ok(())
}

/// The baseline's report. Green only when every suite's report was read
/// whole and every suite exited 0 with no failed or errored case and at
/// least its own `min_passed` passed cases (at least 1, so a suite whose
/// report holds no case or only skipped ones is never green). No failure
/// is ever tolerated: `failure_exit` only tells "tests failed" from "the
/// test runner broke", and a suite that exited with it is never green. A
/// suite that exited otherwise (another code, a signal, the wall limit) is
/// never green either; its report is read if it can be. `outputs` must
/// hold one output per suite of `tests`, in its order. The loader refuses
/// a configuration with no suite and a minimum of 0, but the verdict holds
/// without it: no suite is never green, and a minimum below 1 counts as 1.
pub fn baseline(tests: &Tests, outputs: Vec<SuiteOutput>) -> Result<TestReport, ReplicaError> {
    let names: Vec<&str> = outputs.iter().map(|o| o.suite.as_str()).collect();
    let wanted: Vec<&str> = tests.suites.iter().map(|s| s.name.as_str()).collect();
    if names != wanted {
        return Err(ReplicaError::Failed {
            detail: format!(
                "the baseline ran suites {:?}, the configuration has {:?}",
                names, wanted
            ),
            origin: FaultOrigin::Host,
            timed_out: false,
        });
    }
    let mut green = !tests.suites.is_empty();
    let mut runs = Vec::new();
    for (suite, out) in tests.suites.iter().zip(outputs) {
        let (run, suite_green) = judged(tests, suite, out)?;
        green &= suite_green;
        runs.push(run);
    }
    Ok(TestReport { runs, green })
}

/// One suite's run under the baseline's rule, and whether it is green.
fn judged(
    tests: &Tests,
    suite: &Suite,
    out: SuiteOutput,
) -> Result<(SuiteRun, bool), ReplicaError> {
    let cases = match cases_of(tests, &out)? {
        Some(cases) => {
            agree(tests, &out, &cases)?;
            cases
        }
        None => Vec::new(),
    };
    let passed = cases
        .iter()
        .filter(|c| c.outcome == CaseOutcome::Passed)
        .count();
    let green = out.status == ExitStatus::Code(0)
        && !cases.iter().any(is_failure)
        && u64::try_from(passed).unwrap_or(u64::MAX) >= suite.min_passed.max(1);
    let run = SuiteRun {
        suite: out.suite,
        status: out.status,
        cases,
        refusals: out.refusals,
    };
    Ok((run, green))
}

/// The suite named `name`, byte for byte (ADR-072, D4): no trimming, no
/// case folding, no Unicode normalization. Any other name is `Selection`,
/// before anything runs.
pub fn named_suite<'a>(tests: &'a Tests, name: &str) -> Result<&'a Suite, ReplicaError> {
    tests.suites.iter().find(|s| s.name == name).ok_or_else(|| {
        selection(format!(
            "no suite is named {:?}; the names are matched byte for byte",
            escape_for_detail(name)
        ))
    })
}

/// One suite's report (`Selection::Suite`, ADR-072 D4), judged as a
/// baseline of that suite alone: green only when its report was read
/// whole and it exited 0 with no failed or errored case and at least its
/// own `min_passed` passed cases. `output` must be that suite's.
pub fn suite(tests: &Tests, name: &str, output: SuiteOutput) -> Result<TestReport, ReplicaError> {
    let suite = named_suite(tests, name)?;
    if output.suite != suite.name {
        return Err(ReplicaError::Failed {
            detail: format!(
                "the suite selection of {:?} ran suite {:?}",
                escape_for_detail(&suite.name),
                escape_for_detail(&output.suite)
            ),
            origin: FaultOrigin::Host,
            timed_out: false,
        });
    }
    let (run, green) = judged(tests, suite, output)?;
    Ok(TestReport {
        runs: vec![run],
        green,
    })
}

/// A single test's report. The report must hold at least one case of
/// exactly `file` and `name`, and every other case must be skipped:
/// vitest's name filter marks the cases it does not select as skipped and
/// its `junit` reporter still writes them (measured on Cal.diy, part 4 of
/// #13, ADR-058 D6), and a runner's file filter may match more files than
/// the one asked for. One more case is taken beside the selection
/// (ADR-072, D15, amending ADR-058 D7): a failed or errored case of the
/// selected file named after it ([`file_level`]), the runner's own
/// failure of the file. Node 22 writes one for an unhandled error of the
/// selected file under its name filter, beside the selected case, passed,
/// and exits 1. A case of another file or name that is not skipped and is
/// no such failure ran, and makes the report `Selection`, never green; so
/// does a report with no case of the selection. Green only when the suite
/// exited 0, every selected case passed and no case of the report failed
/// or errored: a skipped case is no pass, and a failed one is never
/// tolerated, the file's own failure included.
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
    let selected = |c: &TestCase| of_selected_file(c, file) && c.name == name;
    let file_failure =
        |c: &TestCase| of_selected_file(c, file) && file_level(c, file) && is_failure(c);
    if let Some(other) = cases
        .iter()
        .find(|c| !selected(c) && c.outcome != CaseOutcome::Skipped && !file_failure(c))
    {
        return Err(selection(format!(
            "the report holds the case {:?} in {:?}, which was not selected and not skipped",
            escape_for_detail(&other.name),
            escape_for_detail(&other.file)
        )));
    }
    if !cases.iter().any(selected) {
        let rest = if cases.iter().any(file_failure) {
            "only skipped ones and the runner's own failure of the file"
        } else {
            "only skipped ones"
        };
        // The file's own failures, where a guard says why it failed
        // (ADR-105, D8).
        let failures = cases
            .iter()
            .filter(|c| file_failure(c))
            .flat_map(|c| c.failures.iter().cloned())
            .collect();
        return Err(ReplicaError::Selection {
            detail: format!(
                "the report of {:?} in {:?} holds no case of it, {rest}",
                escape_for_detail(name),
                file.as_str()
            ),
            failures,
        });
    }
    agree(tests, &output, &cases)?;
    let green = output.status == ExitStatus::Code(0)
        && cases
            .iter()
            .filter(|c| selected(c))
            .all(|c| c.outcome == CaseOutcome::Passed)
        && !cases.iter().any(is_failure);
    Ok(TestReport {
        runs: vec![SuiteRun {
            suite: output.suite,
            status: output.status,
            cases,
            refusals: output.refusals,
        }],
        green,
    })
}

/// A file's report (ADR-065, D1). The report must hold at least one case,
/// and every case must be of `file` ([`of_selected_file`], Node's no-file
/// rule included): vitest's file filter is a substring match, so a case of
/// another file may have run, and it makes the report `Selection` whatever
/// its outcome, skipped included. A case named after the file that did not
/// fail ([`file_level`]) makes it `Selection` too: no test of the file
/// passed. Green only when the suite exited 0 and every case passed: a
/// skipped case (`.skip`, `.todo`) is no pass, and a failed one is never
/// tolerated, wherever it stands in the file.
pub fn file(
    tests: &Tests,
    file: &RelativePath,
    output: SuiteOutput,
) -> Result<TestReport, ReplicaError> {
    let Some(cases) = cases_of(tests, &output)? else {
        return Ok(TestReport {
            runs: vec![SuiteRun {
                suite: output.suite,
                status: output.status,
                cases: Vec::new(),
                refusals: output.refusals,
            }],
            green: false,
        });
    };
    if cases.is_empty() {
        return Err(selection(format!(
            "the report of the file {:?} holds no case",
            file.as_str()
        )));
    }
    if let Some(other) = cases.iter().find(|c| !of_selected_file(c, file)) {
        let whose = if other.file == junit::NO_FILE {
            String::from(
                "which names no file, and the selected file holds a glob character the runner \
                 may have matched other files with",
            )
        } else {
            format!("of {:?}, another file", escape_for_detail(&other.file))
        };
        return Err(selection(format!(
            "the report of the file {:?} holds the case {:?}, {whose}",
            file.as_str(),
            escape_for_detail(&other.name),
        )));
    }
    if let Some(own) = cases.iter().find(|c| file_level(c, file) && !is_failure(c)) {
        return Err(selection(format!(
            "the report of the file {:?} holds a case named after the file that did not fail \
             ({:?}): the runner's own case for a file that registered no test or ended before \
             its tests reported, no test of it",
            file.as_str(),
            own.outcome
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
            refusals: output.refusals,
        }],
        green,
    })
}
