//! The `Replica` port: a repository prepared into sealed dependency
//! layers, opened as a pod with its services, setup steps and data, and its
//! tests run with their JUnit report read (#13, ADR-058;
//! `docs/ARCHITECTURE.md`, "Environment and data").
//!
//! The configuration is opaque here ([`ReplicaConfig`]): the format and
//! its rules belong to the adapter (`boneli-replica-toml`), and the core
//! never parses it. What the port promises is the flow: `prepare` runs the
//! install with the egress broker and seals the dependencies, `open` makes a
//! pod from the sealed layer for the agent or for the gates, `run_data`
//! gives every run its own copy of the template database (ADR-048, D5), and
//! `test` runs a selection and says whether it is green. Mapping a
//! [`CaseOutcome`] and its [`CaseFailure`]s to the domain's `TestStatus` is
//! the verifier's (#17).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use boneli_domain::RunId;

use crate::build_environment::route;
use crate::image::{ImageExemption, ImageOrigin};
use crate::path::RelativePath;
use crate::sandbox::{
    Broker, ContainerName, ExitStatus, FaultOrigin, Limits, Phase, PodLimits, Refusals, SandboxId,
    WorkspaceBytes, WorkspaceExport,
};

/// A replica configuration as it entered the runner: its bytes, opaque to
/// the core, and who wrote it. The origin is set where the configuration
/// enters and never changed after: every image the adapter pulls for it
/// carries the same origin (ADR-032).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaConfig {
    /// The configuration in the adapter's format.
    pub bytes: Vec<u8>,
    /// `Operator` for a file the operator wrote, `Agent` for one an agent
    /// proposed (#14).
    pub origin: ImageOrigin,
}

/// The adapter's handle to a prepared repository: its sealed dependency
/// layer and the configuration it was prepared from. Opaque; the adapter
/// issues it and never issues the same handle twice.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PreparedId(String);

impl PreparedId {
    /// Wraps a handle the adapter issued.
    pub fn new(id: String) -> PreparedId {
        PreparedId(id)
    }

    /// The handle as issued.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One image of a `prepare` that an operator exemption let in (ADR-032
/// S5, ADR-072 D1): which container, the reference as the configuration
/// pins it, and the exemption the image store reported. The caller writes
/// it to its log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PulledExemption {
    /// The container the image is for.
    pub container: ContainerName,
    /// The repository name as the configuration writes it.
    pub image: String,
    /// The digest the configuration pins.
    pub digest: String,
    /// The exemption, as `ImageStore::pull` reported it.
    pub exemption: ImageExemption,
}

/// What [`Replica::prepare`] gives: the exemptions of its pulls and how it
/// ended (ADR-072, D1). The exemptions are there whatever the result: an
/// image an exemption let in ran in the `Prepare` pod once it was pulled,
/// also when a later step failed, so its record cannot hang on success.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrepareReport {
    /// Every pull that reported an exemption, in configuration order;
    /// empty when nothing was pulled.
    pub exemptions: Vec<PulledExemption>,
    /// The prepared layer, or why there is none.
    pub result: Result<PreparedId, ReplicaError>,
}

/// One image an operator lets a configuration an agent wrote name: the
/// repository and the digest, compared byte for byte (ADR-072, D2).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CatalogueImage {
    /// The repository name, as a configuration writes it.
    pub image: String,
    /// The digest, `sha256:` and 64 lowercase hexadecimal digits.
    pub digest: String,
}

/// What the adapter admits from a configuration an agent wrote (ADR-072,
/// D3): the one source both the loader's rules and what the agent is told
/// come from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentPolicy {
    /// The image platform the replica runs on, `linux/amd64` or
    /// `linux/arm64`.
    pub platform: String,
    /// The prepare egress entries it may name, canonical `host:443`.
    pub egress: Vec<String>,
    /// The images it may name.
    pub images: Vec<CatalogueImage>,
    /// The most each field of `[limits.prepare]` and `[limits.run]` may
    /// be.
    pub max_pod: PodLimits,
    /// The most a command's wall time (a step's, a suite's, a service's
    /// whole health wait, which ends by its `health_ms`) and its output or
    /// report bound may be.
    pub max_command: Limits,
}

/// The adapter's handle to an open replica pod. Opaque; the adapter issues
/// it and never issues the same handle twice.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReplicaPodId(String);

impl ReplicaPodId {
    /// Wraps a handle the adapter issued.
    pub fn new(id: String) -> ReplicaPodId {
        ReplicaPodId(id)
    }

    /// The handle as issued.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What a run gets to reach its own data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunData {
    /// The connection URL of the run's own copy of the template database;
    /// `None` for a replica without data.
    pub database_url: Option<String>,
}

/// Which tests to run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selection {
    /// Every suite of the configuration, each judged against its own
    /// minimum of passing cases, which is at least 1: a suite whose report
    /// holds no case, or only skipped ones, is never green. A suite with a
    /// declared part runs that part ([`SuiteInfo::baseline_files`]).
    Baseline,
    /// One test: the case `name` in the file `file`. The report must hold
    /// at least one case of exactly this file and name; any other case
    /// must be skipped, or be the runner's own failed or errored case for
    /// this file, named after it (ADR-065 D1), which Node 22 writes for an
    /// unhandled error of the file beside the selected case (ADR-072,
    /// D15). Any other case that ran makes it `Selection`. A report that
    /// holds such a file failure is never green.
    Single {
        /// The test file, relative to the workspace.
        file: RelativePath,
        /// The case's full name as the report writes it.
        name: String,
    },
    /// Every case of one test file (#17, ADR-065 D1), routed as a single
    /// test is: the first suite with a suffix the file ends with runs its
    /// single command, with a name pattern that matches every name. The
    /// report must hold at least one case, and only cases of exactly this
    /// file: a case of another file is `Selection`, whatever its outcome.
    /// Green only on exit 0 with every case passed, so a skipped case is
    /// no pass.
    File {
        /// The test file, relative to the workspace.
        file: RelativePath,
    },
    /// One suite's baseline command, with this platform's exclusion
    /// arguments, judged as a baseline of that suite alone: green only on
    /// exit 0 with no failed or errored case and at least the suite's own
    /// minimum of passed cases (ADR-072, D4). A name that matches no suite
    /// byte for byte is `Selection`, before anything runs.
    Suite {
        /// The suite's name in the configuration.
        suite: String,
    },
}

/// One suite of a configuration as [`Replica::suites`] gives it (ADR-072,
/// D4): its name, the file-name suffixes that route a test file to it, its
/// minimum of passed cases and the part of its files its baseline runs, if
/// the configuration declares one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuiteInfo {
    /// The suite's name.
    pub name: String,
    /// Its file-name suffixes, in order; a test file goes to the first
    /// suite with a suffix it ends with.
    pub suffixes: Vec<String>,
    /// The fewest passed cases its baseline report must hold.
    pub min_passed: u64,
    /// The declared part (ADR-125, D1): the only test files its baseline
    /// runs, ascending by bytes; empty when the baseline runs the whole
    /// suite. A baseline and a suite selection run exactly these files and
    /// are green only when every case is of one of them and each has a
    /// passed case; a single test or a file selection still runs any file
    /// of the suite.
    pub baseline_files: Vec<RelativePath>,
}

/// How much of a suite its baseline runs when the configuration declares a
/// part of it (ADR-125, D1): what a green gate compared, for the pull
/// request's text and the operator's report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaselineScope {
    /// The suite's name.
    pub suite: String,
    /// The files its baseline runs, before and after the fix.
    pub files: u64,
    /// The base tree's files that route to the suite.
    pub of: u64,
}

/// The scope of every suite of `suites` that declares a part, in their
/// order; empty when none does. `paths` are the base tree's files
/// ([`crate::TreeFiles::files`]): each counts for the first suite with a
/// suffix it ends with, as the format routes a test file (ADR-058, D7).
pub fn baseline_scope(suites: &[SuiteInfo], paths: &[RelativePath]) -> Vec<BaselineScope> {
    let count = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    suites
        .iter()
        .enumerate()
        .filter(|(_, s)| !s.baseline_files.is_empty())
        .map(|(k, s)| BaselineScope {
            suite: s.name.clone(),
            files: count(s.baseline_files.len()),
            of: count(
                paths
                    .iter()
                    .filter(|p| route(p.as_str(), suites).is_some_and(|(n, _)| n == k))
                    .count(),
            ),
        })
        .collect()
}

/// The test files one suite's exclusion keeps out of its baseline on one
/// platform, as [`Replica::excluded_files`] gives them (#17, ADR-065 D7).
/// [`Selection::File`] routes each of them to this suite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExcludedFiles {
    /// The suite's name.
    pub suite: String,
    /// The files, in the configuration's order; never empty.
    pub files: Vec<RelativePath>,
}

/// What the gates' rules that need no pod read of a replica, from its
/// configuration alone (#403, ADR-116): [`Replica::gate_inputs`] gives
/// for a configuration what [`Replica::runner_paths`],
/// [`Replica::code_checks`] and [`Replica::excluded_files`] give for a
/// layer this adapter prepares from it, so `BuildCase` judges a case by
/// those rules before its first push, with no pod and no prepared layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateInputs {
    /// [`Replica::runner_paths`]' answer.
    pub runner_paths: Vec<RelativePath>,
    /// [`Replica::code_checks`]' answer.
    pub code_checks: Vec<CodeCheck>,
    /// [`Replica::excluded_files`]' answer.
    pub excluded_files: Vec<ExcludedFiles>,
}

/// What [`Replica::adopt`] replaces in a configuration (ADR-072, D5): every
/// suite's minimum of passed cases, by suite name, the prepare egress
/// entries the configuration keeps, and the code checks it keeps
/// (ADR-080, D6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adoption {
    /// One minimum per suite of the configuration, by name, each in
    /// 1..=[`MAX_ADOPTED_MIN_PASSED`].
    pub minimums: Vec<(String, u64)>,
    /// The prepare egress entries to keep, each one the configuration
    /// declares, in canonical form; any order, each once.
    pub egress: Vec<String>,
    /// The code checks to keep, each one the configuration declares; any
    /// order, each once. A declared check left out is dropped from the
    /// result, so the fix gate reports it `NotConfigured` (ADR-080, D6).
    pub checks: Vec<CodeCheck>,
}

/// An [`Adoption`] checked by [`adopted_values`]: every suite's minimum in
/// the suites' order, the egress entries kept in the configuration's
/// order, and the code checks kept, lint before typecheck.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adopted {
    /// One minimum per suite, in the suites' order.
    pub minimums: Vec<u64>,
    /// The kept egress entries, in the configuration's order.
    pub egress: Vec<String>,
    /// The kept code checks, lint first.
    pub checks: Vec<CodeCheck>,
}

/// The most bytes one planted file may hold, inclusive: 64 KiB (ADR-072,
/// D4). The pod adapter carries the content in one environment string,
/// and Linux takes at most 131,072 bytes in one (`MAX_ARG_STRLEN`), so
/// half of it is left.
pub const MAX_PLANT_BYTES: usize = 65_536;

/// The most passed cases an adopted minimum may require, inclusive: the
/// format's bound (ADR-058, D7).
pub const MAX_ADOPTED_MIN_PASSED: u64 = 100_000;

/// The longest configuration `adopt` gives, inclusive: 256 KiB, the
/// format's bound (ADR-058, D8).
pub const MAX_ADOPTED_CONFIG_BYTES: usize = 262_144;

/// Why files cannot be planted, before any of them is written (ADR-072,
/// D4): a path into repository metadata, content over
/// [`MAX_PLANT_BYTES`], content holding NUL, or content that is not
/// UTF-8 (a pod adapter carries it as an environment string). `None` when
/// every file passes; the first refusal otherwise, naming the file by its
/// index. An existing path or a missing parent directory is found only
/// where the file is written.
pub fn plant_problem(files: &[(RelativePath, Vec<u8>)]) -> Option<String> {
    files.iter().enumerate().find_map(|(n, (path, content))| {
        let why = if path.is_repository_metadata() {
            "its path is repository metadata"
        } else if content.len() > MAX_PLANT_BYTES {
            "its content is over 65,536 bytes"
        } else if content.contains(&0) {
            "its content holds NUL"
        } else if core::str::from_utf8(content).is_err() {
            "its content is not UTF-8"
        } else {
            return None;
        };
        Some(alloc::format!("planted file {n}: {why}"))
    })
}

/// The adoption checked against a configuration's suites, declared
/// egress and declared code checks (ADR-072, D5; ADR-080, D6): every
/// suite's minimum, in the suites' order, the egress entries to keep, in
/// the configuration's order, and the checks to keep, lint first. Each of
/// the following is `Config`: a suite of the configuration without a
/// minimum, a minimum for a name no suite has or named twice, a minimum
/// outside 1..=[`MAX_ADOPTED_MIN_PASSED`], an egress entry the
/// configuration does not declare byte for byte, or one named twice, a
/// check the configuration does not declare, or one named twice.
pub fn adopted_values(
    suites: &[SuiteInfo],
    declared: &[String],
    declared_checks: &[CodeCheck],
    adoption: &Adoption,
) -> Result<Adopted, ReplicaError> {
    let refuse = |detail: String| ReplicaError::Config { detail };
    for (n, (name, minimum)) in adoption.minimums.iter().enumerate() {
        if !suites.iter().any(|s| s.name == *name) {
            return Err(refuse(alloc::format!(
                "adoption minimum {n}: no suite is named {}",
                name.escape_debug()
            )));
        }
        if adoption.minimums[..n].iter().any(|(m, _)| m == name) {
            return Err(refuse(alloc::format!(
                "adoption minimum {n}: the suite {name:?} has a minimum already"
            )));
        }
        if !(1..=MAX_ADOPTED_MIN_PASSED).contains(minimum) {
            return Err(refuse(alloc::format!(
                "adoption minimum {n}: {minimum} is outside 1 to {MAX_ADOPTED_MIN_PASSED}"
            )));
        }
    }
    let mut minimums = Vec::new();
    for suite in suites {
        let Some((_, minimum)) = adoption.minimums.iter().find(|(m, _)| *m == suite.name) else {
            return Err(refuse(alloc::format!(
                "adoption: the suite {:?} has no minimum; every suite needs one",
                suite.name
            )));
        };
        minimums.push(*minimum);
    }
    for (n, entry) in adoption.egress.iter().enumerate() {
        if !declared.contains(entry) {
            return Err(refuse(alloc::format!(
                "adoption egress {n}: {} is not an entry the configuration declares",
                entry.escape_debug()
            )));
        }
        if adoption.egress[..n].contains(entry) {
            return Err(refuse(alloc::format!(
                "adoption egress {n}: {entry} is named twice"
            )));
        }
    }
    let egress = declared
        .iter()
        .filter(|entry| adoption.egress.contains(entry))
        .cloned()
        .collect();
    for (n, check) in adoption.checks.iter().enumerate() {
        if !declared_checks.contains(check) {
            return Err(refuse(alloc::format!(
                "adoption check {n}: the configuration declares no {check} check"
            )));
        }
        if adoption.checks[..n].contains(check) {
            return Err(refuse(alloc::format!(
                "adoption check {n}: the {check} check is named twice"
            )));
        }
    }
    let checks = CodeCheck::ALL
        .into_iter()
        .filter(|c| adoption.checks.contains(c))
        .collect();
    Ok(Adopted {
        minimums,
        egress,
        checks,
    })
}

/// How one test case ended, as its report says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CaseOutcome {
    /// It passed.
    Passed,
    /// The report wrote a failure for it. Not always a failed assertion:
    /// vitest 4 and Node write every error inside a case as a failure,
    /// and only the case's [`CaseFailure`]s say which it was.
    Failed,
    /// The report wrote an error for it and no failure.
    Errored,
    /// It did not run.
    Skipped,
}

/// How a report wrote a [`CaseFailure`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FailureKind {
    /// As a failure (JUnit's `<failure>`).
    Failure,
    /// As an error (JUnit's `<error>`).
    Error,
}

/// A failure or an error a report gives a case, as the runner wrote it.
/// [`CaseOutcome`] alone cannot tell an assertion from another error:
/// vitest 4 and Node write both as a failure, and say which it was only
/// in these fields, which the verifier reads (#17, ADR-065 D6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseFailure {
    /// How the report wrote it.
    pub kind: FailureKind,
    /// The runner's type for it (JUnit's `type`), `None` where the report
    /// writes none: vitest's error name (`AssertionError`, `TypeError`),
    /// Node's failure type (`testCodeFailure`, `testTimeoutFailure`).
    pub type_name: Option<String>,
    /// Its message (JUnit's `message`), `None` where the report writes
    /// none.
    pub message: Option<String>,
    /// Its text, with line ends as `\n`; empty where the report writes
    /// none. Node writes the error's name here only.
    pub text: String,
}

/// One case of a report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestCase {
    /// The test file, relative to the workspace, as the report names it.
    pub file: String,
    /// The case's full name, as the report writes it.
    pub name: String,
    /// How it ended.
    pub outcome: CaseOutcome,
    /// Every failure and error the report gives the case, in report
    /// order: none for a passed or skipped case, at least one for a failed
    /// or errored one.
    pub failures: Vec<CaseFailure>,
}

/// One suite's run: how its command ended and the cases its report holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuiteRun {
    /// The suite's name in the configuration.
    pub suite: String,
    /// How the suite's command ended.
    pub status: ExitStatus,
    /// The report's cases, in report order; duplicates are kept.
    pub cases: Vec<TestCase>,
    /// The calls the sandbox refused the suite's command (ADR-042, D10).
    pub refusals: Refusals,
}

/// The result of [`Replica::test`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestReport {
    /// One run per suite that ran, in configuration order.
    pub runs: Vec<SuiteRun>,
    /// Whether the selection is green (ADR-058, D7). A selection without
    /// any case is never green, and neither is one with a failed or
    /// errored case, whatever the configuration says: no failure is ever
    /// tolerated, and a test a configuration keeps out of the baseline is
    /// not run at all. A suite with a declared part is green only for that
    /// part: no case of another file, and a passed case of each listed
    /// file (ADR-125, D1).
    pub green: bool,
}

impl TestReport {
    /// The number of cases with this outcome over every run.
    pub fn count(&self, outcome: CaseOutcome) -> u64 {
        let n = self
            .runs
            .iter()
            .flat_map(|run| run.cases.iter())
            .filter(|case| case.outcome == outcome)
            .count();
        u64::try_from(n).unwrap_or(u64::MAX)
    }

    /// The cases of `base` that this report does not hold as passed as
    /// many times, by suite, file and name, in `base`'s order (ADR-065,
    /// D1): one entry per occurrence this report lacks. A key `base`
    /// reported `n` times (any outcome) and this report passed `k < n`
    /// times gives its last `n - k` occurrences in `base`.
    ///
    /// A single `File` report cannot show a test that never reported: a
    /// file that calls `process.exit(0)` after an `await` in its second
    /// test leaves Node with the first test passed, no trace of the
    /// second, and exit 0, a green report. The gates compare the run on
    /// base plus fix with the run on base of the same file through this:
    /// a case the base run reported that the fix run does not report as
    /// passed as often makes the fix run no pass. Counts, not a set: Node's
    /// report drops describe titles, so `it('x')` under two describe
    /// blocks is one key twice, and the fix run may report only one.
    pub fn not_passed_from<'a>(&self, base: &'a TestReport) -> Vec<(&'a str, &'a TestCase)> {
        let mut passed: BTreeMap<(&str, &str, &str), usize> = BTreeMap::new();
        for run in &self.runs {
            for c in run
                .cases
                .iter()
                .filter(|c| c.outcome == CaseOutcome::Passed)
            {
                *passed
                    .entry((run.suite.as_str(), c.file.as_str(), c.name.as_str()))
                    .or_default() += 1;
            }
        }
        base.runs
            .iter()
            .flat_map(|run| run.cases.iter().map(move |c| (run.suite.as_str(), c)))
            .filter(|(suite, c)| {
                match passed.get_mut(&(*suite, c.file.as_str(), c.name.as_str())) {
                    Some(left) if *left > 0 => {
                        *left -= 1;
                        false
                    }
                    _ => true,
                }
            })
            .collect()
    }
}

/// The code checks and how their commands ended are the domain's, so the
/// probe's judge reads them (ADR-075 D1 and D2, ADR-080 D4).
pub use boneli_domain::{CodeCheck, CodeCheckOutcome};

/// The most bytes of a code check's output [`CodeCheckRun::tail`] keeps,
/// from its end: 4 KiB, where both tools of the first replica write
/// their summary and the files it names (ADR-075, D5).
pub const CODE_CHECK_TAIL_BYTES: usize = 4_096;

/// One run of a code check, as [`Replica::open_checked`] gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeCheckRun {
    /// The check that ran.
    pub check: CodeCheck,
    /// How its command ended.
    pub status: ExitStatus,
    /// What that exit means under the check's failure exit.
    pub outcome: CodeCheckOutcome,
    /// The last [`CODE_CHECK_TAIL_BYTES`] of its standard error followed
    /// by its standard output, every byte that is not printable ASCII
    /// escaped, `...` in front when it was cut: hostile text, for a log,
    /// never parsed.
    pub tail: String,
    /// The calls the sandbox refused the command (ADR-042, D10).
    pub refusals: Refusals,
}

/// Why the replica did not do what was asked. Every detail is not blank.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplicaError {
    /// The configuration is refused: it does not parse, breaks a rule of
    /// the format, or does not fit what was asked of it.
    Config {
        /// Which rule, as the adapter reports it.
        detail: String,
    },
    /// Preparing failed: a step, the discovery or the seal.
    Prepare {
        /// What went wrong.
        detail: String,
        /// Whose the failure is: a step of the configuration's, the tree
        /// it left or its limits are the workload's; a pull, a pod's
        /// create, an artifact, the seal's disk or a destroy the host's.
        origin: FaultOrigin,
        /// A clock ended it: a step at its wall limit, or a command of the
        /// runner's own (the discovery) at its own, as `Setup`'s (ADR-087,
        /// D6).
        timed_out: bool,
    },
    /// A service did not become healthy in time: its wait always ends at
    /// the configuration's `health_ms`, a clock (ADR-087, D6).
    Unhealthy {
        /// The service's name in the configuration.
        service: String,
        /// The tries and the last output.
        detail: String,
    },
    /// A setup step of an opened pod failed.
    Setup {
        /// Which step and how.
        detail: String,
        /// Whose the failure is: a step that ended on its own is the
        /// workload's; one the sandbox could not run the host's.
        origin: FaultOrigin,
        /// The step ended at its wall limit (`ExitStatus::TimedOut`): a
        /// clock ended it, which a starved host causes too, so a caller
        /// judges it by its clock rule (ADR-087, D6).
        timed_out: bool,
    },
    /// The data could not be built, sized or copied, or the run's copy
    /// would pass the configuration's bound of live copies.
    Data {
        /// What went wrong.
        detail: String,
        /// Whose the failure is: the data steps' and the seed's are the
        /// workload's; the data adapter's own the host's.
        origin: FaultOrigin,
        /// A data step, a command of the data adapter or its restore ended
        /// at its wall limit, as `Setup`'s (ADR-087, D6).
        timed_out: bool,
    },
    /// A suite's report could not be read whole, or it contradicts the
    /// suite's exit status.
    NoReport {
        /// Which suite and why.
        detail: String,
        /// Whose the failure is: a report the suite did not write whole is
        /// the workload's; one the sandbox could not read the host's.
        origin: FaultOrigin,
    },
    /// The selection cannot be run or its report does not hold exactly
    /// what was selected.
    Selection {
        /// Why.
        detail: String,
    },
    /// No prepared repository with this handle exists: never prepared, or
    /// released.
    UnknownPrepared,
    /// No pod with this handle exists: never opened, or closed.
    UnknownPod,
    /// The adapter or a port it uses failed, or refused an operation in
    /// the state it was asked in.
    Failed {
        /// What went wrong.
        detail: String,
        /// Whose the failure is (ADR-087).
        origin: FaultOrigin,
        /// A clock ended it: a command of the adapter's own (removing or
        /// reading a report, a plant, a probe) at its wall limit, which only
        /// a starved host reaches on what the pod holds (ADR-087, D6).
        timed_out: bool,
    },
}

impl ReplicaError {
    /// Whose the failure is (ADR-087): a refused configuration, a service
    /// that did not become healthy and a selection the configuration cannot
    /// run are the workload's; a handle the adapter does not know is the
    /// host's (the caller holds it); the rest carry their own.
    pub fn origin(&self) -> FaultOrigin {
        match self {
            ReplicaError::Config { .. }
            | ReplicaError::Unhealthy { .. }
            | ReplicaError::Selection { .. } => FaultOrigin::Workload,
            ReplicaError::UnknownPrepared | ReplicaError::UnknownPod => FaultOrigin::Host,
            ReplicaError::Prepare { origin, .. }
            | ReplicaError::Setup { origin, .. }
            | ReplicaError::Data { origin, .. }
            | ReplicaError::NoReport { origin, .. }
            | ReplicaError::Failed { origin, .. } => *origin,
        }
    }

    /// Whether a clock ended the failure (ADR-087, D6): a prepare, setup
    /// or data step, a command of the adapter's own or of the data
    /// adapter's that ended at its wall limit, and every `Unhealthy`, whose
    /// wait ends at `health_ms`. Whose it is stays
    /// [`ReplicaError::origin`]; this says only that a starved host may
    /// have caused it as well. A `NoReport` never is: a report read that a
    /// clock ended is `Failed` (review run 2 of #317, finding 3).
    pub fn timed_out(&self) -> bool {
        match self {
            ReplicaError::Prepare { timed_out, .. }
            | ReplicaError::Setup { timed_out, .. }
            | ReplicaError::Data { timed_out, .. }
            | ReplicaError::Failed { timed_out, .. } => *timed_out,
            ReplicaError::Unhealthy { .. } => true,
            ReplicaError::Config { .. }
            | ReplicaError::NoReport { .. }
            | ReplicaError::Selection { .. }
            | ReplicaError::UnknownPrepared
            | ReplicaError::UnknownPod => false,
        }
    }
}

impl fmt::Display for ReplicaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReplicaError::Config { detail } => {
                write!(f, "the replica configuration is refused: {detail}")
            }
            ReplicaError::Prepare { detail, .. } => {
                write!(f, "preparing the replica failed: {detail}")
            }
            ReplicaError::Unhealthy { service, detail } => {
                write!(
                    f,
                    "the service {service:?} did not become healthy: {detail}"
                )
            }
            ReplicaError::Setup { detail, .. } => write!(f, "a setup step failed: {detail}"),
            ReplicaError::Data { detail, .. } => write!(f, "the replica's data failed: {detail}"),
            ReplicaError::NoReport { detail, .. } => {
                write!(f, "no test report could be read whole: {detail}")
            }
            ReplicaError::Selection { detail } => {
                write!(f, "the test selection is refused: {detail}")
            }
            ReplicaError::UnknownPrepared => f.write_str("unknown prepared replica"),
            ReplicaError::UnknownPod => f.write_str("unknown replica pod"),
            ReplicaError::Failed { detail, .. } => write!(f, "the replica failed: {detail}"),
        }
    }
}

impl core::error::Error for ReplicaError {}

/// A file the code-check probe changes in its pod (ADR-080, D3): the
/// bytes it holds in the base workspace, or none, and the bytes with a
/// plant. The caller reads both from the commit; the adapter writes back
/// exactly the base bytes it is given, or removes what it created, so it
/// needs no decoder of the workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeFile {
    /// Its path in the workspace: a regular file there, or nothing at all
    /// when [`ProbeFile::base`] is `None`.
    pub path: RelativePath,
    /// Its bytes in the base workspace; `None` when nothing is at its path
    /// there (#314, ADR-091 D1): the adapter creates the file, and every
    /// missing directory above it, only around the check runs, as
    /// [`Replica::probe_checks`] states.
    pub base: Option<Vec<u8>>,
    /// Its bytes with the plant.
    pub planted: Vec<u8>,
}

/// One declared code check as the configuration states it, for the probe
/// and the build's report (ADR-080, D4 and D6): when it runs, its command
/// and the configuration files it reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckCommand {
    /// Which check.
    pub check: CodeCheck,
    /// Whether it runs after setup, on what setup wrote (ADR-075, D3).
    pub after_setup: bool,
    /// Its program and arguments, as the configuration writes them.
    pub run: Vec<String>,
    /// The workspace paths of its configuration (`config_paths`).
    pub config_paths: Vec<RelativePath>,
}

/// What a code-check probe gives (ADR-080, D3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProbedChecks {
    /// One run per declared check, lint before typecheck.
    pub runs: Vec<CodeCheckRun>,
    /// The files setup did not leave as the base has them, in the order
    /// given: the checks after setup ran on what setup left there, without
    /// the planted bytes. Always empty when no check runs after setup.
    pub skipped: Vec<RelativePath>,
    /// One entry per run, in the order of [`ProbedChecks::runs`]: the
    /// files given whose path that run's whole standard error or whole
    /// standard output names as a tool names a file it read
    /// ([`crate::check_probe::output_names`], with the adapter's workspace
    /// root), in the order given (#314, ADR-091 D2). Computed over the
    /// whole output, not [`CodeCheckRun::tail`]: a red base's own
    /// diagnostics can fill the tail and push a planted file's name out of
    /// it.
    pub named: Vec<NamedFiles>,
}

/// The files one run of a code-check probe named (#314, ADR-091 D2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedFiles {
    /// Which check ran.
    pub check: CodeCheck,
    /// The files given whose path its output names, in the order given.
    pub files: Vec<RelativePath>,
}

/// Replicas of a repository: prepared once, opened per job, with one copy
/// of the data per run.
pub trait Replica {
    /// Every rule of the format the adapter can check without a pod. A
    /// configuration it refuses is `Config`, and `prepare` refuses it the
    /// same way before any pod exists. A configuration this runner cannot
    /// serve for a reason of its own making (an operator's artifacts and
    /// no fetcher) is `Failed` with the origin `Host` (ADR-087, D1).
    fn check(&self, config: &ReplicaConfig) -> Result<(), ReplicaError>;

    /// The `host:port` entries the composition root's egress proxy allows
    /// while the configuration prepares (ADR-006), in canonical form. A
    /// configuration `check` refuses is `Config`.
    fn egress(&self, config: &ReplicaConfig) -> Result<Vec<String>, ReplicaError>;

    /// Prepares the repository in `workspace`: runs the configuration's
    /// steps in a `Prepare` pod with `egress` as its only way out, seals the
    /// dependency directories and destroys the pod. A configuration without
    /// egress takes no broker; a broker given to one, or none given to a
    /// configuration with egress, is `Failed` with the origin `Host`: the
    /// runner chooses it (ADR-087, D1). The operator's artifacts, files the runner
    /// fetches and checks against their pins, are placed into the pod
    /// before the first step; a configuration an agent wrote declares none
    /// (ADR-070).
    ///
    /// Every image is pulled with the configuration's origin, and every
    /// pull that reports an operator exemption is in the report's
    /// `exemptions`, also when a later step fails (ADR-032 S5, ADR-072
    /// D1). A refusal before the first pull reports none.
    fn prepare(
        &self,
        config: &ReplicaConfig,
        workspace: &WorkspaceBytes,
        egress: Option<Broker>,
    ) -> PrepareReport;

    /// What the adapter admits from a configuration an agent wrote: the
    /// images, egress entries and limits its `check` holds an `Agent`
    /// configuration to (ADR-072, D3). A caller tells the agent exactly
    /// this, so the two never disagree.
    fn agent_policy(&self) -> AgentPolicy;

    /// The workspace paths the test runner and the code checks load
    /// besides the code they judge, from the configuration the layer was
    /// prepared from: the paths it declares and those its suite commands
    /// name (#17, ADR-065 D2), then each declared code check's
    /// configuration paths and the paths its command names (ADR-075, D1).
    /// The gates refuse a diff that changes one of them, a path above one
    /// or one beneath one, because the code there writes the report they
    /// judge or decides what the checks find. An unknown handle is
    /// `UnknownPrepared`.
    fn runner_paths(&self, prepared: &PreparedId) -> Result<Vec<RelativePath>, ReplicaError>;

    /// The code checks the configuration the layer was prepared from
    /// declares, each once, lint before typecheck; empty when it declares
    /// none (ADR-075, D2). An unknown handle is `UnknownPrepared`.
    fn code_checks(&self, prepared: &PreparedId) -> Result<Vec<CodeCheck>, ReplicaError>;

    /// The same checks as [`Replica::code_checks`], in its order, each
    /// with when it runs, its command and its configuration paths, as the
    /// configuration the layer was prepared from states them (ADR-080, D4
    /// and D6). The build's probe needs when each runs (J8) and its report
    /// shows the rest. An unknown handle is `UnknownPrepared`.
    fn check_commands(&self, prepared: &PreparedId) -> Result<Vec<CheckCommand>, ReplicaError>;

    /// The test files the baseline leaves out on the platform the layer
    /// was prepared for, from its configuration (#17, ADR-065 D7): for
    /// each suite that excludes files there, in the configuration's
    /// order, the files its exclusion keeps out. A suite that excludes
    /// none is not listed. The fix gate runs each of them alone with
    /// [`Selection::File`], which routes it to that suite, so a file the
    /// configuration excludes is never taken as covered by its suite. An
    /// unknown handle is `UnknownPrepared`.
    fn excluded_files(&self, prepared: &PreparedId) -> Result<Vec<ExcludedFiles>, ReplicaError>;

    /// What [`Replica::runner_paths`], [`Replica::code_checks`] and
    /// [`Replica::excluded_files`] give for a layer this adapter prepares
    /// from `config`, on this adapter's platform, each as whole as there
    /// (order and suite grouping included), read from the configuration
    /// alone (#403, ADR-116): it starts no pod and makes no pull. A
    /// configuration [`Replica::check`] refuses is refused the same way.
    fn gate_inputs(&self, config: &ReplicaConfig) -> Result<GateInputs, ReplicaError>;

    /// Opens an `Agent` or `Verify` pod from the prepared layer with
    /// `workspace` copied in: starts the services and waits for them,
    /// runs the setup steps and builds the template database. An adapter
    /// that pulls its images again requires, per container, the exemption
    /// `prepare` reported (none included); any other is `Failed` and no pod
    /// is created (ADR-072, D1). A `Verify`
    /// pod takes no broker; one asked with a broker is `Failed` with the
    /// origin `Host`, and so is a `Prepare` pod (ADR-087, D1).
    ///
    /// The first container of a `Verify` pod, and of an `Agent` pod given
    /// a broker named [`crate::tally::TALLY_BROKER`] (the env builder's
    /// counted and P1 pods, whose green runs adopt a configuration for the
    /// gates' pods), starts its runs with empty scratch storage (#299,
    /// ADR-086, D1): what setup and the data steps left in `/tmp` and
    /// `/dev/shm` is gone, and the folders its tests expect there (the
    /// report's folder, the suites' and checks' literal `HOME` and
    /// `TMPDIR`) are made again, empty; a System V IPC object left in its
    /// IPC namespace fails the open. An entry that cannot be removed fails
    /// the open as `Setup`, and no pod stays. Any other `Agent` pod
    /// keeps what its open wrote.
    fn open(
        &self,
        prepared: &PreparedId,
        phase: Phase,
        workspace: &WorkspaceBytes,
        brokers: Vec<Broker>,
    ) -> Result<ReplicaPodId, ReplicaError>;

    /// Opens a `Verify` pod with no broker as [`Replica::open`] does, and
    /// runs every declared code check in it at the time its configuration
    /// gives (ADR-075, D3), each one exec in the first container with its
    /// arguments, variables and limits, its exit classified by
    /// [`CodeCheckOutcome::of`]:
    ///
    /// - a check that needs no setup output runs on `workspace` as given,
    ///   before any service starts and before any setup or data step, so
    ///   no code of the workspace has run when it reads the tree;
    /// - a check that reads what setup writes runs right after the setup
    ///   steps and before any data step, on scratch storage emptied after
    ///   setup as [`Replica::open`] empties it (ADR-086).
    ///
    /// Returns the pod and one run per declared check, lint before
    /// typecheck; none when the configuration declares none. A check takes
    /// no data copy and touches no report (D2). An exec that fails (its
    /// output past its bound) is `Failed` naming the check, and no pod
    /// stays open; the errors of `open` are its errors.
    fn open_checked(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
    ) -> Result<(ReplicaPodId, Vec<CodeCheckRun>), ReplicaError>;

    /// Runs every declared code check in a pod of its own on `workspace`
    /// with `files` written over it around the check runs only, as
    /// [`Replica::open_checked`] runs the checks, and destroys the pod
    /// before it returns, on success and on error (ADR-080, D3). The pod
    /// starts from `workspace`, the base. When a check needs no setup
    /// output, each file's [`ProbeFile::planted`] bytes are written at its
    /// path, those checks run, and, when a check after setup follows, each
    /// file's [`ProbeFile::base`] bytes are written back. When a declared
    /// check reads what setup writes, the services and the setup steps run
    /// on the base tree, the scratch storage is emptied as
    /// [`Replica::open`] empties it (ADR-086), then the planted bytes are
    /// written and those checks run. Setup never sees a planted byte, and what setup left is
    /// never overwritten: a file that is no longer a regular file with
    /// exactly its [`ProbeFile::base`] bytes after setup (setup changed,
    /// removed or replaced it) gets no planted bytes and is named in
    /// [`ProbedChecks::skipped`]; with every file skipped the checks run
    /// all the same. Every write is read back and compared; a write or a
    /// read that fails for any other reason fails the call.
    ///
    /// A file whose [`ProbeFile::base`] is `None` is absent from the base
    /// (#314, ADR-091 D1). Its planted bytes go into a new regular file,
    /// with every missing directory above it made first; a link or a
    /// non-directory at an ancestor, or anything at its path, fails the
    /// call. Where a check after setup follows, the file is removed again
    /// before setup, and so are exactly the directories made for it,
    /// deepest first, so setup sees the base; a removal that fails (a
    /// check before setup wrote into such a directory) fails the call.
    /// After setup such a file gets its planted bytes only when nothing is
    /// at its path and every ancestor there is a directory and no link;
    /// otherwise setup made something there, and it is named in
    /// [`ProbedChecks::skipped`].
    ///
    /// [`ProbedChecks::named`] gives, for each run, the files given whose
    /// path its whole output names (#314, ADR-091 D2). No data step
    /// runs, no template
    /// database is built, no copy is taken and no broker is given. Returns
    /// one run per declared check, lint before typecheck; a configuration
    /// that declares none gives none, and no pod is created. The errors of
    /// `open_checked` are its errors; a write that fails is `Failed`.
    ///
    /// The code-check probe plants a known finding into a copy of the
    /// commit and requires each check to report it and to stay clean
    /// without it. The workspace's own code (setup, the data steps) runs
    /// only on the base: a setup that compiles or lints the tree would
    /// fail on a plant and lose the runs.
    fn probe_checks(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
        files: &[ProbeFile],
    ) -> Result<ProbedChecks, ReplicaError>;

    /// The run's own data: made on the run's first use, the same on every
    /// later one, and never another run's (ADR-048, D5). A run past the
    /// configuration's bound of live copies is `Data`.
    fn run_data(&self, pod: &ReplicaPodId, run: &RunId) -> Result<RunData, ReplicaError>;

    /// Runs the selection against the run's data and reads every suite's
    /// report. A suite's command that writes no report is `NoReport`
    /// under the exit statuses the verdict judges, and never judged on a
    /// report an earlier suite or run left at the same path (ADR-058, D7).
    fn test(
        &self,
        pod: &ReplicaPodId,
        run: &RunId,
        selection: &Selection,
    ) -> Result<TestReport, ReplicaError>;

    /// The configuration's suites, in its order (ADR-072, D4). A
    /// configuration `check` refuses is `Config`.
    fn suites(&self, config: &ReplicaConfig) -> Result<Vec<SuiteInfo>, ReplicaError>;

    /// Writes new files into the open pod's workspace, in order, each
    /// only if nothing is at its path (ADR-072, D4): the judge's planted
    /// test files. Every file is checked by [`plant_problem`] before any
    /// is written, and each refusal there is `Failed`. A path where a
    /// file or directory exists, or whose parent directory is missing,
    /// is `Failed` too, and nothing after it is written; the files before
    /// it stay. A parent directory that is a symlink is followed or fails,
    /// as the pod's own file system does. An unknown pod is `UnknownPod`.
    fn plant(
        &self,
        pod: &ReplicaPodId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<(), ReplicaError>;

    /// The open pod's workspace as `Sandbox::export` gives it, without the
    /// dependency layers (ADR-072, D4): what setup, the data steps and the
    /// runs wrote is in it. An unknown pod, a closed one included, is
    /// `UnknownPod`.
    fn export(&self, pod: &ReplicaPodId) -> Result<Vec<u8>, ReplicaError>;

    /// The open pod's workspace and the nodes its export skipped, as
    /// `Sandbox::export_with_skipped` gives them (ADR-089, D1): the
    /// workspace is byte for byte what [`Replica::export`] gives, the
    /// listing holds every empty directory, FIFO, socket and device of the
    /// workspace and nothing at or beneath a dependency path. An unknown
    /// pod, a closed one included, is `UnknownPod`.
    fn export_with_skipped(&self, pod: &ReplicaPodId) -> Result<WorkspaceExport, ReplicaError>;

    /// The configuration in the adapter's canonical form with every
    /// suite's minimum of passed cases and the prepare egress replaced,
    /// only the kept code checks left, and its origin kept (ADR-072, D5;
    /// ADR-080, D6). The adoption is checked by [`adopted_values`]; a
    /// configuration `check` refuses, and a result longer than
    /// [`MAX_ADOPTED_CONFIG_BYTES`], are `Config`. Nothing but the three
    /// replaced fields may differ from the input as the adapter reads
    /// them: an adapter that cannot show that is `Failed`.
    fn adopt(
        &self,
        config: &ReplicaConfig,
        adoption: &Adoption,
    ) -> Result<ReplicaConfig, ReplicaError>;

    /// The pod's sandbox, so a caller can run its own commands in it (the
    /// agent, the acceptance's checks).
    fn sandbox(&self, pod: &ReplicaPodId) -> Result<SandboxId, ReplicaError>;

    /// Removes the runs' copies and destroys the pod; its handle is
    /// unknown from then on.
    fn close(&self, pod: &ReplicaPodId) -> Result<(), ReplicaError>;

    /// Releases the prepared layer; its handle is unknown from then on. A
    /// layer an open pod uses is `Failed`, and stays prepared.
    fn release(&self, prepared: &PreparedId) -> Result<(), ReplicaError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;

    /// `n` is what the configuration lists; `m` is what of the base tree
    /// routes to the suite, by the first suite with a matching suffix.
    #[test]
    fn a_scope_counts_the_files_that_route_to_the_suite() {
        let paths = |list: &[&str]| -> Vec<RelativePath> {
            list.iter()
                .map(|p| RelativePath::parse(p).expect("a path"))
                .collect()
        };
        let suite = |name: &str, suffix: &str, part: &[&str]| SuiteInfo {
            name: String::from(name),
            suffixes: vec![String::from(suffix)],
            min_passed: 1,
            baseline_files: paths(part),
        };
        let scope = |suite: &str, files, of| BaselineScope {
            suite: String::from(suite),
            files,
            of,
        };
        let tree = paths(&[
            "a.api.spec.ts",
            "b.api.spec.ts",
            "c.spec.ts",
            "d.spec.ts",
            "src/index.ts",
        ]);
        let api = suite("api", ".api.spec.ts", &["b.api.spec.ts"]);
        let unit = suite("unit", ".spec.ts", &["c.spec.ts", "d.spec.ts"]);
        // `a.api.spec.ts` ends with both suffixes and counts once, for the
        // first suite.
        assert_eq!(
            baseline_scope(&[api.clone(), unit.clone()], &tree),
            vec![scope("api", 1, 2), scope("unit", 2, 2)]
        );
        assert_eq!(
            baseline_scope(&[unit.clone(), api.clone()], &tree),
            vec![scope("unit", 2, 4), scope("api", 1, 0)]
        );
        // Only a suite with a part has a scope.
        let whole = suite("unit", ".spec.ts", &[]);
        assert_eq!(
            baseline_scope(&[api, whole.clone()], &tree),
            vec![scope("api", 1, 2)]
        );
        assert_eq!(baseline_scope(&[whole], &tree), vec![]);
        assert_eq!(baseline_scope(&[], &tree), vec![]);
    }

    /// The review pair of #17's part 1, as the JUnit reader gives Node
    /// 22's reports: on base the reproduction test fails after a passing
    /// test; on base plus fix it calls `process.exit(0)` after an `await`,
    /// so only the passing test is reported, with exit 0.
    #[test]
    fn a_vanished_case_is_not_passed() {
        let node = |name: &str, outcome| TestCase {
            file: String::new(),
            name: String::from(name),
            outcome,
            failures: Vec::new(),
        };
        let report = |suite: &str, cases: Vec<TestCase>, green| TestReport {
            runs: vec![SuiteRun {
                suite: String::from(suite),
                status: ExitStatus::Code(if green { 0 } else { 1 }),
                cases,
                refusals: Refusals::none(),
            }],
            green,
        };
        let base = report(
            "unit",
            vec![
                node("passes", CaseOutcome::Passed),
                node("repro", CaseOutcome::Failed),
                node("repro", CaseOutcome::Failed),
            ],
            false,
        );
        // `repro` twice in base (one key under two describe blocks, as
        // Node writes it): each occurrence the later run lacks is listed.
        let vanished = report("unit", vec![node("passes", CaseOutcome::Passed)], true);
        let got = vanished.not_passed_from(&base);
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(
            got.iter()
                .all(|(s, c)| (*s, c.name.as_str()) == ("unit", "repro"))
        );
        let once = report(
            "unit",
            vec![
                node("passes", CaseOutcome::Passed),
                node("repro", CaseOutcome::Passed),
            ],
            true,
        );
        assert_eq!(once.not_passed_from(&base).len(), 1, "passed once of twice");
        let fixed = report(
            "unit",
            vec![
                node("passes", CaseOutcome::Passed),
                node("repro", CaseOutcome::Passed),
                node("repro", CaseOutcome::Passed),
            ],
            true,
        );
        assert!(fixed.not_passed_from(&base).is_empty());
        // Reported, but not passed: skipped or failed is no pass either.
        for outcome in [CaseOutcome::Skipped, CaseOutcome::Failed] {
            let other = report(
                "unit",
                vec![node("passes", CaseOutcome::Passed), node("repro", outcome)],
                false,
            );
            assert_eq!(other.not_passed_from(&base).len(), 2, "{outcome:?}");
        }
        // The same names under another suite or file are other cases.
        let elsewhere = report(
            "integration",
            vec![
                node("passes", CaseOutcome::Passed),
                node("repro", CaseOutcome::Passed),
            ],
            true,
        );
        assert_eq!(elsewhere.not_passed_from(&base).len(), 3);
        let mut moved = fixed.clone();
        moved.runs[0].cases[1].file = String::from("t/a.test.js");
        assert_eq!(moved.not_passed_from(&base).len(), 1);
    }

    fn case(outcome: CaseOutcome) -> TestCase {
        TestCase {
            file: String::from("a.test.ts"),
            name: String::from("a"),
            outcome,
            failures: Vec::new(),
        }
    }

    #[test]
    fn report_counts_every_run() {
        let run = |cases| SuiteRun {
            suite: String::from("unit"),
            status: ExitStatus::Code(0),
            cases,
            refusals: Refusals::none(),
        };
        let report = TestReport {
            runs: vec![
                run(vec![case(CaseOutcome::Passed), case(CaseOutcome::Skipped)]),
                run(vec![case(CaseOutcome::Passed), case(CaseOutcome::Failed)]),
            ],
            green: false,
        };
        assert_eq!(report.count(CaseOutcome::Passed), 2);
        assert_eq!(report.count(CaseOutcome::Skipped), 1);
        assert_eq!(report.count(CaseOutcome::Failed), 1);
        assert_eq!(report.count(CaseOutcome::Errored), 0);
    }

    fn path(text: &str) -> RelativePath {
        RelativePath::parse(text).expect("a valid path")
    }

    /// The checks before any file is written: metadata, size (65,536
    /// bytes pass, 65,537 do not), NUL and UTF-8, each naming the file.
    #[test]
    fn plant_problems_are_found_before_any_write() {
        let ok = (path("t/boneli-plant.test.ts"), b"pass x\n".to_vec());
        assert_eq!(plant_problem(&[]), None);
        assert_eq!(plant_problem(core::slice::from_ref(&ok)), None);
        assert_eq!(
            plant_problem(&[(path("t/a.test.ts"), vec![b'a'; MAX_PLANT_BYTES])]),
            None
        );
        for (bad, why) in [
            ((path(".git/x"), b"x".to_vec()), "repository metadata"),
            (
                (path("a/.git/hooks/x"), b"x".to_vec()),
                "repository metadata",
            ),
            (
                (path("t/a.test.ts"), vec![b'a'; MAX_PLANT_BYTES + 1]),
                "over 65,536",
            ),
            ((path("t/a.test.ts"), b"a\0b".to_vec()), "NUL"),
            ((path("t/a.test.ts"), vec![0xff, 0xfe]), "not UTF-8"),
        ] {
            let got = plant_problem(&[ok.clone(), bad]).expect("refused");
            assert!(got.starts_with("planted file 1: "), "{got}");
            assert!(got.contains(why), "{got}");
        }
    }

    fn info(name: &str, min_passed: u64) -> SuiteInfo {
        SuiteInfo {
            name: String::from(name),
            suffixes: vec![format!(".{name}.ts")],
            min_passed,
            baseline_files: Vec::new(),
        }
    }

    /// Minimums come back in the suites' order and the kept egress in the
    /// configuration's, whatever order the adoption names them in.
    #[test]
    fn adoption_values_follow_the_configuration() {
        let suites = [info("unit", 3), info("api", 1), info("e2e", 2)];
        let declared = vec![String::from("a.example:443"), String::from("b.example:443")];
        let adoption = Adoption {
            minimums: vec![
                (String::from("e2e"), 7),
                (String::from("unit"), 100_000),
                (String::from("api"), 1),
            ],
            egress: vec![String::from("b.example:443"), String::from("a.example:443")],
            checks: vec![CodeCheck::Typecheck, CodeCheck::Lint],
        };
        let both = [CodeCheck::Lint, CodeCheck::Typecheck];
        assert_eq!(
            adopted_values(&suites, &declared, &both, &adoption),
            Ok(Adopted {
                minimums: vec![100_000, 1, 7],
                egress: declared.clone(),
                checks: both.to_vec(),
            })
        );
        let none = Adoption {
            egress: Vec::new(),
            checks: Vec::new(),
            ..adoption.clone()
        };
        assert_eq!(
            adopted_values(&suites, &declared, &both, &none),
            Ok(Adopted {
                minimums: vec![100_000, 1, 7],
                egress: Vec::new(),
                checks: Vec::new(),
            })
        );
        let one = Adoption {
            checks: vec![CodeCheck::Typecheck],
            ..adoption.clone()
        };
        assert_eq!(
            adopted_values(&suites, &declared, &both, &one).map(|a| a.checks),
            Ok(vec![CodeCheck::Typecheck])
        );
    }

    /// A kept check the configuration does not declare, or one kept
    /// twice, is `Config` (ADR-080, D6).
    #[test]
    fn adoption_check_refusals_are_config() {
        let suites = [info("unit", 3)];
        let minimums = vec![(String::from("unit"), 3)];
        for (declared, checks, why) in [
            (
                vec![CodeCheck::Lint],
                vec![CodeCheck::Typecheck],
                "declares no typecheck",
            ),
            (Vec::new(), vec![CodeCheck::Lint], "declares no lint"),
            (
                vec![CodeCheck::Lint, CodeCheck::Typecheck],
                vec![CodeCheck::Lint, CodeCheck::Lint],
                "named twice",
            ),
        ] {
            let adoption = Adoption {
                minimums: minimums.clone(),
                egress: Vec::new(),
                checks,
            };
            let got = adopted_values(&suites, &[], &declared, &adoption);
            assert!(
                matches!(&got, Err(ReplicaError::Config { detail }) if detail.contains(why)),
                "{why}: {got:?}"
            );
        }
    }

    /// Each refusal of `adopt_refuses_partial_minimums` and
    /// `adopt_refuses_bounds` is `Config`.
    #[test]
    fn adoption_refusals_are_config() {
        let suites = [info("unit", 3), info("api", 1), info("e2e", 2)];
        let declared = vec![String::from("a.example:443")];
        let min = |pairs: &[(&str, u64)]| {
            pairs
                .iter()
                .map(|(n, m)| (String::from(*n), *m))
                .collect::<Vec<_>>()
        };
        let all = min(&[("unit", 3), ("api", 1), ("e2e", 2)]);
        for (minimums, egress, why) in [
            (min(&[("unit", 3), ("api", 1)]), vec![], "no minimum"),
            (min(&[]), vec![], "no minimum"),
            (
                min(&[("unit", 3), ("api", 1), ("e2e", 2), ("UNIT", 3)]),
                vec![],
                "no suite is named",
            ),
            (
                min(&[("unit", 3), ("api", 1), ("e2e", 2), ("unit", 4)]),
                vec![],
                "already",
            ),
            (
                min(&[("unit", 0), ("api", 1), ("e2e", 2)]),
                vec![],
                "outside",
            ),
            (
                min(&[("unit", 100_001), ("api", 1), ("e2e", 2)]),
                vec![],
                "outside",
            ),
            (
                all.clone(),
                vec![String::from("c.example:443")],
                "not an entry the configuration declares",
            ),
            (
                all.clone(),
                vec![String::from("A.example:443")],
                "not an entry the configuration declares",
            ),
            (
                all.clone(),
                vec![String::from("a.example:443"), String::from("a.example:443")],
                "twice",
            ),
        ] {
            let adoption = Adoption {
                minimums,
                egress,
                checks: Vec::new(),
            };
            let got = adopted_values(&suites, &declared, &[], &adoption);
            assert!(
                matches!(&got, Err(ReplicaError::Config { detail }) if detail.contains(why)),
                "{why}: {got:?}"
            );
        }
    }

    /// A check's exit by the failure exit: 0 is clean, the failure exit
    /// findings, and any other code, a signal or the wall limit broken.
    #[test]
    fn code_check_outcome_follows_the_exit() {
        use CodeCheckOutcome::{Broken, Clean, Findings};
        for (status, want) in [
            (ExitStatus::Code(0), Clean),
            (ExitStatus::Code(2), Findings),
            (ExitStatus::Code(1), Broken),
            (ExitStatus::Code(255), Broken),
            (ExitStatus::Code(-2), Broken),
            (ExitStatus::Signal(2), Broken),
            (ExitStatus::Signal(9), Broken),
            (ExitStatus::TimedOut, Broken),
        ] {
            assert_eq!(CodeCheckOutcome::of(status, 2), want, "{status:?}");
        }
        assert_eq!(CodeCheck::ALL, [CodeCheck::Lint, CodeCheck::Typecheck]);
        assert_eq!(
            format!("{} {}", CodeCheck::Lint, CodeCheck::Typecheck),
            "lint typecheck"
        );
    }

    /// Every error has a text that is not blank (ADR-004, D4).
    #[test]
    fn failure_details_are_never_blank() {
        let detail = || String::from("x");
        for error in [
            ReplicaError::Config { detail: detail() },
            ReplicaError::Prepare {
                detail: detail(),
                origin: FaultOrigin::Workload,
                timed_out: false,
            },
            ReplicaError::Setup {
                detail: detail(),
                origin: FaultOrigin::Host,
                timed_out: false,
            },
            ReplicaError::Data {
                detail: detail(),
                origin: FaultOrigin::Host,
                timed_out: false,
            },
            ReplicaError::NoReport {
                detail: detail(),
                origin: FaultOrigin::Host,
            },
            ReplicaError::Selection { detail: detail() },
            ReplicaError::UnknownPrepared,
            ReplicaError::UnknownPod,
            ReplicaError::Failed {
                detail: detail(),
                origin: FaultOrigin::Host,
                timed_out: false,
            },
        ] {
            let text = format!("{error}");
            assert!(!boneli_domain::values::is_blank(&text), "{error:?}");
            // No clock ended any of these.
            assert!(!error.timed_out(), "{error:?}");
        }
        let unhealthy = ReplicaError::Unhealthy {
            service: detail(),
            detail: detail(),
        };
        assert!(!format!("{unhealthy}").trim().is_empty());
        // Its wait always ends at `health_ms`, a clock.
        assert!(unhealthy.timed_out(), "{unhealthy:?}");
    }

    /// The clock mark is read from `Prepare`, `Setup`, `Data` and `Failed`
    /// as carried (ADR-087, D6; review run 2 of #317, finding 3).
    #[test]
    fn timed_out_reads_the_mark() {
        for timed_out in [false, true] {
            for error in [
                ReplicaError::Prepare {
                    detail: String::from("x"),
                    origin: FaultOrigin::Workload,
                    timed_out,
                },
                ReplicaError::Failed {
                    detail: String::from("x"),
                    origin: FaultOrigin::Host,
                    timed_out,
                },
                ReplicaError::Setup {
                    detail: String::from("x"),
                    origin: FaultOrigin::Workload,
                    timed_out,
                },
                ReplicaError::Data {
                    detail: String::from("x"),
                    origin: FaultOrigin::Workload,
                    timed_out,
                },
            ] {
                assert_eq!(error.timed_out(), timed_out, "{error:?}");
            }
            let data = crate::DataError::Failed {
                detail: String::from("x"),
                origin: FaultOrigin::Workload,
                timed_out,
            };
            assert_eq!(data.timed_out(), timed_out);
        }
        assert!(!crate::DataError::UnknownCopy.timed_out());
    }

    /// The origins a variant carries by itself (ADR-087, D1; QA of #317):
    /// a configuration, a service that failed its check and a selection are
    /// the workload's, as is a file the workspace does not have; a handle
    /// the runner gave that the adapter does not know is the host's.
    #[test]
    fn variant_origins() {
        let x = || String::from("x");
        for (error, origin) in [
            (ReplicaError::Config { detail: x() }, FaultOrigin::Workload),
            (
                ReplicaError::Unhealthy {
                    service: x(),
                    detail: x(),
                },
                FaultOrigin::Workload,
            ),
            (
                ReplicaError::Selection { detail: x() },
                FaultOrigin::Workload,
            ),
            (ReplicaError::UnknownPrepared, FaultOrigin::Host),
            (ReplicaError::UnknownPod, FaultOrigin::Host),
        ] {
            assert_eq!(error.origin(), origin, "{error:?}");
        }
        for (error, origin) in [
            (crate::SandboxError::UnknownSandbox, FaultOrigin::Host),
            (crate::SandboxError::NotFound, FaultOrigin::Workload),
        ] {
            assert_eq!(error.origin(), origin, "{error:?}");
        }
        for error in [
            crate::DataError::UnknownSnapshot,
            crate::DataError::UnknownCopy,
            crate::DataError::InvalidRunId,
        ] {
            assert_eq!(error.origin(), FaultOrigin::Host, "{error:?}");
        }
        // A carried origin is read as it was given.
        for origin in [FaultOrigin::Host, FaultOrigin::Workload] {
            let failed = ReplicaError::Failed {
                detail: x(),
                origin,
                timed_out: false,
            };
            assert_eq!(failed.origin(), origin);
            let failed = crate::SandboxError::Failed {
                detail: x(),
                origin,
            };
            assert_eq!(failed.origin(), origin);
            let failed = crate::DataError::Failed {
                detail: x(),
                origin,
                timed_out: false,
            };
            assert_eq!(failed.origin(), origin);
        }
    }
}
