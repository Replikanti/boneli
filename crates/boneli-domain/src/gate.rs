//! Gates as pure functions over observation values (`docs/ARCHITECTURE.md`,
//! "Debugging line"; ADR-002).
//!
//! Every gate is deterministic and fails closed: when the observations do
//! not prove a pass, it does not pass. The domain only decides; running the
//! tests, checking citations against git and verifying the fix in a clean
//! sandbox belong to the application and its adapters (#17).

use alloc::vec::Vec;
use core::num::NonZeroU32;

use crate::patch::{PatchLimits, PatchVerdict, PatchViolation, UnreadablePath};
use crate::values::{Citation, CommitSha, is_blank};

/// The result of one test run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TestStatus {
    /// The test ran and passed.
    Passed,
    /// The test ran and failed on an assertion.
    FailedOnAssertion,
    /// The test did not compile or build.
    FailedToBuild,
    /// The test ran and failed otherwise (panic, crash, setup error).
    Errored,
    /// The test hit its time limit.
    TimedOut,
    /// The runner could not tell.
    Unknown,
}

/// The result of one fix check other than the reproduction test.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CheckStatus {
    /// The check ran and passed.
    Passed,
    /// The check ran and failed.
    Failed,
    /// The repository configures no such check.
    NotConfigured,
    /// The runner could not tell.
    Unknown,
}

/// The result of the lint or the typecheck in the fix gate (ADR-084, D6):
/// [`CheckStatus`]'s four cases, each with what the gate observed. A
/// `Passed` cannot be built without the per-fix probe's count, and every
/// `NotConfigured` names why the check said nothing about this fix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CodeCheckStatus {
    /// The check was clean on the base with the fix and reported its plant
    /// in each of the `places` changed files that could carry one (the
    /// per-fix probe, ADR-084 D5). It claims nothing about the files the
    /// fix does not change (ADR-084, known limit 6).
    Passed {
        /// The changed files the probe planted, every one reported.
        places: NonZeroU32,
    },
    /// The check failed the fix.
    Failed(CodeCheckFailure),
    /// The gate could not tell.
    Unknown(UnknownCause),
    /// The check says nothing about this fix: not declared, or not shown
    /// to read the files the fix changes.
    NotConfigured(NotConfiguredReason),
}

/// Why a declared code check failed the fix (ADR-084, D5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CodeCheckFailure {
    /// Findings on the base with the fix, on a clean base (ADR-075, D3).
    Findings,
    /// Clean with the fix, and the probe showed that the fix stopped the
    /// check reading a file it reads on the base: a file the fix changes,
    /// adds or leaves as it is (ADR-084, D5; ADR-091, D6).
    SwitchedOff {
        /// The files planted on the base because the check did not read
        /// them with the fix: with [`SwitchBasis::Exit`] it read at least
        /// one of them on the base, with [`SwitchBasis::Named`] each
        /// (ADR-084, D4; ADR-091, D6).
        missed: NonZeroU32,
        /// What showed that the check read them on the base.
        basis: SwitchBasis,
    },
}

/// What showed that a check read on the base a file it did not read with
/// the fix (ADR-091, D6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SwitchBasis {
    /// The check was clean in pod B, and with the plants on the base it
    /// reported findings: it read at least one of the missed files there.
    Exit,
    /// The check had findings or broke in pod B, and its whole output in
    /// the base pod named each of the missed files at a diagnostic
    /// location (ADR-091, D2).
    Named,
}

/// Why the gate could not tell a declared code check's result (ADR-084,
/// D5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum UnknownCause {
    /// The outcomes on the base and on the base with the fix decide
    /// nothing (ADR-075, D3): findings on a red base, or a broken tool.
    Outcomes,
    /// A run of the per-fix probe was broken.
    ProbeBroken,
    /// The fix stopped importing more unchanged files than the per-fix
    /// probe has pods left for, or than its read bound lets it read: it
    /// plants every such file in a pod of its own or none, so it opened
    /// none (ADR-091, D4 and D5).
    TooManyDropped,
    /// The fix stopped importing, or took an import's resolution away
    /// from, an unchanged file of a probed check's family that the place
    /// rules refuse, or dropped an import of the repository's own or added
    /// a script at a package's name, whose file the probe cannot tell: it
    /// cannot plant that file, so it opened no pod (ADR-091, D4). Also
    /// when the base's module configuration cannot be relied on (a file
    /// not read, an external base, `rootDirs` with two or more folders,
    /// `moduleSuffixes` other than `""`, a configuration the fix changes),
    /// when the fix adds a script at an unscoped package's name under a
    /// `baseUrl`, and when setup changed a dropped target for a check that
    /// runs after setup, so its plant was not seen (ADR-101, D1 and D2).
    DroppedUnplantable,
}

/// Why a code check is `NotConfigured` for a fix (ADR-084, D5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NotConfiguredReason {
    /// The replica declares no such check.
    NotDeclared,
    /// Clean with the fix, but not probed: an earlier field of the gate
    /// did not pass, or no per-fix probe ran.
    NotProbed,
    /// The fix changes no file of the check's extension family except the
    /// reproduction test, and for the typecheck no JavaScript file either,
    /// so the probe has nothing to cover.
    NoPlace,
    /// Changed files of the check's extension family that are not the
    /// reproduction test and cannot be places: a path rule refuses them (a
    /// declaration extension, a `.config.` name, a component starting with
    /// `.`, `node_modules`, over 1,024 bytes), or their content does (not
    /// UTF-8, a suppression token, 1,048,576 bytes or more with the
    /// plants). For the typecheck in a tree whose typecheck family is
    /// TypeScript only, every changed JavaScript file but the reproduction
    /// test counts too: `tsc` may read it under `allowJs`, and it is never
    /// a typecheck place. Runner paths never count here: the gate refuses
    /// a fix that changes one before any pod (ADR-084, D1).
    Unprobeable {
        /// How many.
        files: NonZeroU32,
    },
    /// The check did not report its plant in some changed files.
    NotRead(Misses),
    /// Setup changed a place, so a check after setup saw no plant there.
    SetupChangedPlace {
        /// The changed files planted.
        places: NonZeroU32,
    },
    /// More places than the probe plants one pod each: it planted a sample
    /// a fresh id drew, one pod each, and the check read every sampled
    /// place, which claims nothing about the others (ADR-091, D3).
    TooManyPlaces(Sample),
}

/// The counts of [`NotConfiguredReason::TooManyPlaces`] (ADR-091, D3): the
/// changed files that are a place for the lint or the typecheck, each
/// once, as the cap counts them, and how many of them the sample probed,
/// fewer than all, since a probe that planted every place is no sample.
/// One checked value, as [`Misses`], so the gate, the in-memory store and
/// the run log's decoder accept exactly the same counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Sample {
    places: NonZeroU32,
    probed: NonZeroU32,
}

impl Sample {
    /// The counts, or `None` when `probed` is not below `places`.
    pub const fn new(places: NonZeroU32, probed: NonZeroU32) -> Option<Sample> {
        if probed.get() < places.get() {
            Some(Sample { places, probed })
        } else {
            None
        }
    }

    /// The changed files the cap counted.
    pub const fn places(self) -> NonZeroU32 {
        self.places
    }

    /// Those the sample probed, fewer than [`Sample::places`].
    pub const fn probed(self) -> NonZeroU32 {
        self.probed
    }
}

/// The counts of [`NotConfiguredReason::NotRead`] (ADR-084, D5 row 3):
/// the changed files the check's runs saw planted and those whose plant it
/// did not report, at most as many. One checked value, so every holder of
/// a `NotRead` (the gate, the in-memory store, the run log's decoder)
/// accepts exactly the same counts: `missed` above `places` cannot be
/// built.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Misses {
    places: NonZeroU32,
    missed: NonZeroU32,
}

impl Misses {
    /// The counts, or `None` when `missed` exceeds `places`.
    pub const fn new(places: NonZeroU32, missed: NonZeroU32) -> Option<Misses> {
        if missed.get() <= places.get() {
            Some(Misses { places, missed })
        } else {
            None
        }
    }

    /// The changed files the check's runs saw planted; a place setup
    /// changed is not one of them.
    pub const fn places(self) -> NonZeroU32 {
        self.places
    }

    /// Those whose plant the check did not report, at most
    /// [`Misses::places`].
    pub const fn missed(self) -> NonZeroU32 {
        self.missed
    }
}

impl CodeCheckStatus {
    /// The case without its observation, as [`fix_gate`] judges it.
    pub fn check_status(self) -> CheckStatus {
        match self {
            CodeCheckStatus::Passed { .. } => CheckStatus::Passed,
            CodeCheckStatus::Failed(_) => CheckStatus::Failed,
            CodeCheckStatus::Unknown(_) => CheckStatus::Unknown,
            CodeCheckStatus::NotConfigured(_) => CheckStatus::NotConfigured,
        }
    }
}

/// The result of verifying one citation against the base SHA.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CitationStatus {
    /// The quoted text is at that path and line at the base SHA.
    Verified,
    /// The path and line exist, but the text differs.
    Mismatch,
    /// The citation could not be checked (for example, no such path).
    Unverifiable,
}

/// The observations of the fix gate, checked in field order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixChecks {
    /// The reproduction test on base plus the diff.
    pub reproduction_test: TestStatus,
    /// Whether the reproduction test is byte for byte the one that was
    /// checked on the base.
    pub reproduction_test_unchanged: CheckStatus,
    /// Whether the tests that passed on the base still pass.
    pub previously_green_tests: CheckStatus,
    /// The repository's linter. `Passed` claims that the check was clean on
    /// the fix and read every changed file it could be probed in, and
    /// nothing about the files the fix does not change (ADR-084, D6).
    pub lint: CodeCheckStatus,
    /// The repository's type checker, as [`FixChecks::lint`].
    pub typecheck: CodeCheckStatus,
}

/// One field of [`FixChecks`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FixCheck {
    /// [`FixChecks::reproduction_test`].
    ReproductionTest,
    /// [`FixChecks::reproduction_test_unchanged`].
    ReproductionTestUnchanged,
    /// [`FixChecks::previously_green_tests`].
    PreviouslyGreenTests,
    /// [`FixChecks::lint`].
    Lint,
    /// [`FixChecks::typecheck`].
    Typecheck,
}

/// Why a citation is malformed, found before any verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CitationProblem {
    /// The path is blank.
    BlankPath,
    /// The path starts with `/`.
    AbsolutePath,
    /// The path contains `\`.
    Backslash,
    /// The path contains NUL.
    Nul,
    /// The path has an empty component (`a//b`, `a/`).
    EmptyComponent,
    /// The path has a `.` component.
    DotComponent,
    /// The path has a `..` component.
    ParentComponent,
    /// The line number is 0; lines are 1-based.
    LineZero,
    /// The quote is blank.
    BlankQuote,
    /// The citation names another commit than the run's base.
    NotOnBase,
}

/// What the patch check observed (ADR-023, D1): the policy's verdict and
/// the limits it judged against, or the first path that left the policy
/// nothing to judge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PatchCheck {
    /// The policy ran.
    Judged {
        /// The run's limits, as the policy got them.
        limits: PatchLimits,
        /// Its verdict.
        verdict: PatchVerdict,
    },
    /// A path the patch would carry is not UTF-8 (ADR-023, D6).
    Unreadable(UnreadablePath),
}

/// Why a gate did not pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GateFailure {
    /// The reproduction test passed on the base, so it does not reproduce.
    ReproductionPassedOnBase,
    /// The reproduction test failed, but not on an assertion.
    ReproductionNotAnAssertion(TestStatus),
    /// The runner could not tell how the reproduction test ended.
    ReproductionInconclusive,
    /// The analysis cites nothing.
    NoCitations,
    /// A citation is malformed; the first one is reported.
    CitationMalformed {
        /// Its index in the analysis.
        index: usize,
        /// What is wrong with it.
        problem: CitationProblem,
    },
    /// The verifier returned another number of results than there are
    /// citations (inconclusive).
    CitationResultsMismatch {
        /// Number of citations.
        citations: usize,
        /// Number of results.
        results: usize,
    },
    /// Citations that are not verified, every flagged index in ascending
    /// order.
    CitationsNotVerified {
        /// Indices of the citations that are not `Verified`.
        indices: Vec<usize>,
    },
    /// A fix check failed; the first in field order is reported.
    FixCheckFailed(FixCheck),
    /// A fix check is unknown, or a required one is not configured.
    FixCheckInconclusive(FixCheck),
    /// The patch policy refused the fix; every violation, in the policy's
    /// order. Empty only when the verdict was a `Reject` without one, which
    /// fails closed too (ADR-023, D2).
    PatchRefused(Vec<PatchViolation>),
    /// A path the patch would carry is not UTF-8, so the policy could not
    /// judge it (ADR-023, D6).
    PatchUnreadable(UnreadablePath),
}

/// The decision of one gate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GateOutcome {
    /// The gate passes.
    Pass,
    /// The gate does not pass.
    Fail(GateFailure),
}

/// Reproduction gate: on the base SHA the test runs and fails on an
/// assertion, not on compilation (`docs/ARCHITECTURE.md`, "Debugging line",
/// step 3).
pub fn reproduction_gate(status: TestStatus) -> GateOutcome {
    let failure = match status {
        TestStatus::FailedOnAssertion => return GateOutcome::Pass,
        TestStatus::Passed => GateFailure::ReproductionPassedOnBase,
        TestStatus::FailedToBuild | TestStatus::Errored | TestStatus::TimedOut => {
            GateFailure::ReproductionNotAnAssertion(status)
        }
        TestStatus::Unknown => GateFailure::ReproductionInconclusive,
    };
    GateOutcome::Fail(failure)
}

/// The first problem of one citation, checked before verification: the path
/// is relative and canonical, the line is 1-based, the quote is not blank
/// and the SHA is the run's base.
///
/// Only `/` and ASCII `.` are structural in a git path, so `~/x`, `file:x`
/// and look-alike dots are literal repository paths; verification against
/// the tree (#17) reports them `Unverifiable` when they are absent.
pub fn citation_problem(citation: &Citation, base: &CommitSha) -> Option<CitationProblem> {
    let problem = if let Some(problem) = path_problem(&citation.path) {
        problem
    } else if citation.line == 0 {
        CitationProblem::LineZero
    } else if is_blank(&citation.quote) {
        CitationProblem::BlankQuote
    } else if citation.sha != *base {
        CitationProblem::NotOnBase
    } else {
        return None;
    };
    Some(problem)
}

/// The first problem of a path inside a repository or a workspace: blank,
/// absolute, a backslash, NUL, or an empty, `.` or `..` component. The one
/// path rule of the citation precheck, shared with the paths that ports
/// take (ADR-004, D1), so a port path cannot leave the tree by a route a
/// citation could not.
pub fn path_problem(path: &str) -> Option<CitationProblem> {
    if is_blank(path) {
        Some(CitationProblem::BlankPath)
    } else if path.starts_with('/') {
        Some(CitationProblem::AbsolutePath)
    } else if path.contains('\\') {
        Some(CitationProblem::Backslash)
    } else if path.contains('\0') {
        Some(CitationProblem::Nul)
    } else {
        path.split('/').find_map(component_problem)
    }
}

fn component_problem(component: &str) -> Option<CitationProblem> {
    match component {
        "" => Some(CitationProblem::EmptyComponent),
        "." => Some(CitationProblem::DotComponent),
        ".." => Some(CitationProblem::ParentComponent),
        _ => None,
    }
}

/// Root-cause precheck on `RootCauseProposed`: at least one citation, none
/// malformed; the first malformed one is reported.
pub(crate) fn root_cause_precheck(citations: &[Citation], base: &CommitSha) -> GateOutcome {
    if citations.is_empty() {
        return GateOutcome::Fail(GateFailure::NoCitations);
    }
    let first = citations
        .iter()
        .enumerate()
        .find_map(|(index, c)| citation_problem(c, base).map(|problem| (index, problem)));
    match first {
        Some((index, problem)) => {
            GateOutcome::Fail(GateFailure::CitationMalformed { index, problem })
        }
        None => GateOutcome::Pass,
    }
}

/// Root-cause gate: one result per citation, all `Verified`. Unverifiable
/// citations are flagged, and a flagged citation fails the gate. No
/// citations at all never passes (the precheck stops that case earlier).
pub fn root_cause_gate(citations: &[Citation], results: &[CitationStatus]) -> GateOutcome {
    if citations.len() != results.len() {
        return GateOutcome::Fail(GateFailure::CitationResultsMismatch {
            citations: citations.len(),
            results: results.len(),
        });
    }
    if citations.is_empty() {
        return GateOutcome::Fail(GateFailure::NoCitations);
    }
    let indices: Vec<usize> = results
        .iter()
        .enumerate()
        .filter(|(_, status)| **status != CitationStatus::Verified)
        .map(|(index, _)| index)
        .collect();
    if indices.is_empty() {
        GateOutcome::Pass
    } else {
        GateOutcome::Fail(GateFailure::CitationsNotVerified { indices })
    }
}

/// Fix gate: the reproduction test passes, it is unchanged, previously green
/// tests stay green, and lint and typecheck pass where configured
/// (`docs/ARCHITECTURE.md`, "Debugging line", step 5). The first field in
/// that order that does not pass is reported.
pub fn fix_gate(checks: &FixChecks) -> GateOutcome {
    let test = match checks.reproduction_test {
        TestStatus::Passed => None,
        TestStatus::Unknown => Some(GateFailure::FixCheckInconclusive(
            FixCheck::ReproductionTest,
        )),
        _ => Some(GateFailure::FixCheckFailed(FixCheck::ReproductionTest)),
    };
    let fields = [
        (
            FixCheck::ReproductionTestUnchanged,
            checks.reproduction_test_unchanged,
            true,
        ),
        (
            FixCheck::PreviouslyGreenTests,
            checks.previously_green_tests,
            true,
        ),
        (FixCheck::Lint, checks.lint.check_status(), false),
        (FixCheck::Typecheck, checks.typecheck.check_status(), false),
    ];
    let failure = test.or_else(|| {
        fields
            .into_iter()
            .find_map(|(field, status, required)| check_failure(field, status, required))
    });
    match failure {
        Some(failure) => GateOutcome::Fail(failure),
        None => GateOutcome::Pass,
    }
}

/// Patch gate (ADR-023, D2): only a `Judged` check whose verdict is
/// `Pass` passes. A `Reject` fails with its violations, an empty list
/// included, and an unreadable path fails as such. The limits are not
/// checked against the verdict: the application runs the policy with the
/// limits it records, under the replay gate (ADR-023, D3).
pub fn patch_gate(check: &PatchCheck) -> GateOutcome {
    let failure = match check {
        PatchCheck::Judged {
            verdict: PatchVerdict::Pass { .. },
            ..
        } => return GateOutcome::Pass,
        PatchCheck::Judged {
            verdict: PatchVerdict::Reject(violations),
            ..
        } => GateFailure::PatchRefused(violations.clone()),
        PatchCheck::Unreadable(path) => GateFailure::PatchUnreadable(*path),
    };
    GateOutcome::Fail(failure)
}

fn check_failure(field: FixCheck, status: CheckStatus, required: bool) -> Option<GateFailure> {
    match status {
        CheckStatus::Passed => None,
        CheckStatus::NotConfigured if !required => None,
        CheckStatus::Failed => Some(GateFailure::FixCheckFailed(field)),
        CheckStatus::NotConfigured | CheckStatus::Unknown => {
            Some(GateFailure::FixCheckInconclusive(field))
        }
    }
}

/// One value of every case and every reason of [`CodeCheckStatus`], counts
/// at 1 and at their largest, for the tables of the gate, the corpus and
/// their tests.
#[cfg(test)]
pub(crate) fn every_code_check_status() -> Vec<CodeCheckStatus> {
    use CodeCheckStatus as S;
    use NotConfiguredReason as R;
    let mut all = Vec::new();
    for n in [NonZeroU32::MIN, NonZeroU32::MAX] {
        all.push(S::Passed { places: n });
        for basis in [SwitchBasis::Exit, SwitchBasis::Named] {
            all.push(S::Failed(CodeCheckFailure::SwitchedOff {
                missed: n,
                basis,
            }));
        }
        all.push(S::NotConfigured(R::Unprobeable { files: n }));
        all.push(S::NotConfigured(R::NotRead(
            Misses::new(n, n).expect("missed equal to places"),
        )));
        all.push(S::NotConfigured(R::SetupChangedPlace { places: n }));
    }
    // A sample: the fewest places and the most, one fewer probed.
    for (places, probed) in [(2, 1), (u32::MAX, u32::MAX - 1)] {
        let n = |v: u32| NonZeroU32::new(v).expect("not 0");
        all.push(S::NotConfigured(R::TooManyPlaces(
            Sample::new(n(places), n(probed)).expect("probed below places"),
        )));
    }
    all.extend([
        S::Failed(CodeCheckFailure::Findings),
        S::Unknown(UnknownCause::Outcomes),
        S::Unknown(UnknownCause::ProbeBroken),
        S::Unknown(UnknownCause::TooManyDropped),
        S::Unknown(UnknownCause::DroppedUnplantable),
        S::NotConfigured(R::NotDeclared),
        S::NotConfigured(R::NotProbed),
        S::NotConfigured(R::NoPlace),
    ]);
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec;

    const BASE: &str = "0123456789abcdef0123456789abcdef01234567";
    const OTHER: &str = "fedcba9876543210fedcba9876543210fedcba98";

    fn sha(hex: &str) -> CommitSha {
        CommitSha::parse(hex).expect("test SHA is valid")
    }

    fn citation(path: &str, line: u32) -> Citation {
        Citation {
            path: String::from(path),
            line,
            sha: sha(BASE),
            quote: String::from("total += 1;"),
        }
    }

    #[test]
    fn reproduction_gate_passes_only_on_assertion() {
        use TestStatus::*;
        assert_eq!(reproduction_gate(FailedOnAssertion), GateOutcome::Pass);
        assert_eq!(
            reproduction_gate(Passed),
            GateOutcome::Fail(GateFailure::ReproductionPassedOnBase)
        );
        for status in [FailedToBuild, Errored, TimedOut] {
            assert_eq!(
                reproduction_gate(status),
                GateOutcome::Fail(GateFailure::ReproductionNotAnAssertion(status))
            );
        }
        assert_eq!(
            reproduction_gate(Unknown),
            GateOutcome::Fail(GateFailure::ReproductionInconclusive)
        );
    }

    #[test]
    fn citation_problem_path_forms() {
        let base = sha(BASE);
        let rejected = [
            ("/abs", CitationProblem::AbsolutePath),
            ("..", CitationProblem::ParentComponent),
            ("a/../b", CitationProblem::ParentComponent),
            ("a\\b", CitationProblem::Backslash),
            ("a//b", CitationProblem::EmptyComponent),
            ("./a", CitationProblem::DotComponent),
            ("a/", CitationProblem::EmptyComponent),
            ("", CitationProblem::BlankPath),
            ("\u{200B}", CitationProblem::BlankPath),
            ("a\0b", CitationProblem::Nul),
        ];
        for (path, problem) in rejected {
            assert_eq!(
                citation_problem(&citation(path, 1), &base),
                Some(problem),
                "{path:?}"
            );
        }
        for path in ["src/lib.rs", "~/x", "file:x", "\u{2024}\u{2024}/x"] {
            assert_eq!(
                citation_problem(&citation(path, 1), &base),
                None,
                "{path:?}"
            );
        }
        assert_eq!(
            citation_problem(&citation("src/lib.rs", 0), &base),
            Some(CitationProblem::LineZero)
        );
        assert_eq!(
            citation_problem(&citation("src/lib.rs", u32::MAX), &base),
            None
        );
        let mut blank_quote = citation("src/lib.rs", 3);
        blank_quote.quote = String::from(" \u{FEFF}");
        assert_eq!(
            citation_problem(&blank_quote, &base),
            Some(CitationProblem::BlankQuote)
        );
        let mut off_base = citation("src/lib.rs", 3);
        off_base.sha = sha(OTHER);
        assert_eq!(
            citation_problem(&off_base, &base),
            Some(CitationProblem::NotOnBase)
        );
    }

    #[test]
    fn root_cause_precheck_reports_the_first_bad_citation() {
        let base = sha(BASE);
        assert_eq!(
            root_cause_precheck(&[], &base),
            GateOutcome::Fail(GateFailure::NoCitations)
        );
        let citations = [citation("a", 1), citation("/b", 1), citation("c", 0)];
        assert_eq!(
            root_cause_precheck(&citations, &base),
            GateOutcome::Fail(GateFailure::CitationMalformed {
                index: 1,
                problem: CitationProblem::AbsolutePath,
            })
        );
        assert_eq!(
            root_cause_precheck(&citations[..1], &base),
            GateOutcome::Pass
        );
    }

    #[test]
    fn root_cause_gate_flags_and_counts() {
        use CitationStatus::*;
        let two = [citation("a", 1), citation("b", 2)];
        assert_eq!(
            root_cause_gate(&two, &[Verified, Verified]),
            GateOutcome::Pass
        );
        assert_eq!(
            root_cause_gate(&two, &[Unverifiable, Mismatch]),
            GateOutcome::Fail(GateFailure::CitationsNotVerified {
                indices: vec![0, 1]
            })
        );
        assert_eq!(
            root_cause_gate(&two, &[Verified]),
            GateOutcome::Fail(GateFailure::CitationResultsMismatch {
                citations: 2,
                results: 1,
            })
        );
        assert_eq!(
            root_cause_gate(&two, &[Verified, Verified, Verified]),
            GateOutcome::Fail(GateFailure::CitationResultsMismatch {
                citations: 2,
                results: 3,
            })
        );
        assert_eq!(
            root_cause_gate(&[], &[]),
            GateOutcome::Fail(GateFailure::NoCitations)
        );
    }

    const ALL_CHECKS: [CheckStatus; 4] = [
        CheckStatus::Passed,
        CheckStatus::Failed,
        CheckStatus::NotConfigured,
        CheckStatus::Unknown,
    ];
    const ALL_TESTS: [TestStatus; 6] = [
        TestStatus::Passed,
        TestStatus::FailedOnAssertion,
        TestStatus::FailedToBuild,
        TestStatus::Errored,
        TestStatus::TimedOut,
        TestStatus::Unknown,
    ];

    fn passing() -> FixChecks {
        FixChecks {
            reproduction_test: TestStatus::Passed,
            reproduction_test_unchanged: CheckStatus::Passed,
            previously_green_tests: CheckStatus::Passed,
            lint: CodeCheckStatus::Passed { places: ONE },
            typecheck: CodeCheckStatus::Passed { places: ONE },
        }
    }

    const ONE: NonZeroU32 = NonZeroU32::MIN;

    /// One code-check status of each case, for the tables over [`CheckStatus`].
    fn code(status: CheckStatus) -> CodeCheckStatus {
        match status {
            CheckStatus::Passed => CodeCheckStatus::Passed { places: ONE },
            CheckStatus::Failed => CodeCheckStatus::Failed(CodeCheckFailure::Findings),
            CheckStatus::NotConfigured => {
                CodeCheckStatus::NotConfigured(NotConfiguredReason::NotDeclared)
            }
            CheckStatus::Unknown => CodeCheckStatus::Unknown(UnknownCause::Outcomes),
        }
    }

    // The rule per field, written out independently of fix_gate.
    fn expected_for_check(field: FixCheck, status: CheckStatus) -> Option<GateFailure> {
        let optional = matches!(field, FixCheck::Lint | FixCheck::Typecheck);
        match status {
            CheckStatus::Passed => None,
            CheckStatus::NotConfigured if optional => None,
            CheckStatus::Failed => Some(GateFailure::FixCheckFailed(field)),
            CheckStatus::NotConfigured | CheckStatus::Unknown => {
                Some(GateFailure::FixCheckInconclusive(field))
            }
        }
    }

    fn set(checks: &mut FixChecks, field: FixCheck, status: CheckStatus) {
        match field {
            FixCheck::ReproductionTest => {}
            FixCheck::ReproductionTestUnchanged => checks.reproduction_test_unchanged = status,
            FixCheck::PreviouslyGreenTests => checks.previously_green_tests = status,
            FixCheck::Lint => checks.lint = code(status),
            FixCheck::Typecheck => checks.typecheck = code(status),
        }
    }

    #[test]
    fn patch_gate_table() {
        let limits = PatchLimits::DEFAULT;
        let judged = |verdict| PatchCheck::Judged { limits, verdict };
        for (files, lines) in [(1, 2), (0, 0), (u32::MAX, u32::MAX)] {
            assert_eq!(
                patch_gate(&judged(PatchVerdict::Pass { files, lines })),
                GateOutcome::Pass,
                "{files} {lines}"
            );
        }
        let violations = vec![
            PatchViolation::Empty,
            PatchViolation::Gitlink { index: 3 },
            PatchViolation::TooManyLines { limit: 7 },
        ];
        assert_eq!(
            patch_gate(&judged(PatchVerdict::Reject(violations.clone()))),
            GateOutcome::Fail(GateFailure::PatchRefused(violations))
        );
        // A `Reject` without a violation never passes (fail closed).
        assert_eq!(
            patch_gate(&judged(PatchVerdict::Reject(vec![]))),
            GateOutcome::Fail(GateFailure::PatchRefused(vec![]))
        );
        for path in [
            UnreadablePath::Change { index: 0 },
            UnreadablePath::BaseLink { index: usize::MAX },
        ] {
            assert_eq!(
                patch_gate(&PatchCheck::Unreadable(path)),
                GateOutcome::Fail(GateFailure::PatchUnreadable(path))
            );
        }
    }

    #[test]
    fn fix_gate_table() {
        assert_eq!(fix_gate(&passing()), GateOutcome::Pass);
        for status in ALL_TESTS {
            let checks = FixChecks {
                reproduction_test: status,
                ..passing()
            };
            let expected = match status {
                TestStatus::Passed => GateOutcome::Pass,
                TestStatus::Unknown => GateOutcome::Fail(GateFailure::FixCheckInconclusive(
                    FixCheck::ReproductionTest,
                )),
                _ => GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::ReproductionTest)),
            };
            assert_eq!(fix_gate(&checks), expected, "{status:?}");
        }
        let fields = [
            FixCheck::ReproductionTestUnchanged,
            FixCheck::PreviouslyGreenTests,
            FixCheck::Lint,
            FixCheck::Typecheck,
        ];
        for field in fields {
            for status in ALL_CHECKS {
                let mut checks = passing();
                set(&mut checks, field, status);
                let expected = match expected_for_check(field, status) {
                    None => GateOutcome::Pass,
                    Some(failure) => GateOutcome::Fail(failure),
                };
                assert_eq!(fix_gate(&checks), expected, "{field:?} {status:?}");
            }
        }
        // Two failing fields: the first in field order is reported.
        for (k, first) in fields.iter().enumerate() {
            for later in &fields[k + 1..] {
                let mut checks = passing();
                set(&mut checks, *later, CheckStatus::Failed);
                set(&mut checks, *first, CheckStatus::Unknown);
                assert_eq!(
                    fix_gate(&checks),
                    GateOutcome::Fail(GateFailure::FixCheckInconclusive(*first)),
                    "{first:?} before {later:?}"
                );
            }
        }
        let both = FixChecks {
            reproduction_test: TestStatus::TimedOut,
            typecheck: code(CheckStatus::Failed),
            ..passing()
        };
        assert_eq!(
            fix_gate(&both),
            GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::ReproductionTest))
        );
    }

    /// Every case and reason of a code check, in either field: a `Passed`
    /// or any `NotConfigured` passes, any `Failed` is `FixCheckFailed`,
    /// any `Unknown` is `FixCheckInconclusive` (ADR-084, D6). Written out
    /// by case, independently of `check_status`.
    #[test]
    fn fix_gate_maps_code_check_statuses() {
        let all = every_code_check_status();
        assert_eq!(all.len(), 22);
        for field in [FixCheck::Lint, FixCheck::Typecheck] {
            for status in all.iter().copied() {
                let mut checks = passing();
                match field {
                    FixCheck::Lint => checks.lint = status,
                    _ => checks.typecheck = status,
                }
                let expected = match status {
                    CodeCheckStatus::Passed { .. } | CodeCheckStatus::NotConfigured(_) => {
                        GateOutcome::Pass
                    }
                    CodeCheckStatus::Failed(_) => {
                        GateOutcome::Fail(GateFailure::FixCheckFailed(field))
                    }
                    CodeCheckStatus::Unknown(_) => {
                        GateOutcome::Fail(GateFailure::FixCheckInconclusive(field))
                    }
                };
                assert_eq!(fix_gate(&checks), expected, "{field:?} {status:?}");
            }
        }
        // A switched-off lint fails before an unknown typecheck.
        let checks = FixChecks {
            lint: CodeCheckStatus::Failed(CodeCheckFailure::SwitchedOff {
                missed: ONE,
                basis: SwitchBasis::Named,
            }),
            typecheck: CodeCheckStatus::Unknown(UnknownCause::ProbeBroken),
            ..passing()
        };
        assert_eq!(
            fix_gate(&checks),
            GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::Lint))
        );
    }

    /// `NotRead`'s counts: `missed` up to `places` is built, one more is
    /// refused, at 1 and at the largest counts (ADR-084, D6).
    #[test]
    fn misses_refuse_more_missed_than_places() {
        let n = |v: u32| NonZeroU32::new(v).expect("not 0");
        for (places, missed, built) in [
            (1, 1, true),
            (3, 1, true),
            (3, 3, true),
            (3, 4, false),
            (1, 2, false),
            (u32::MAX, u32::MAX, true),
            (u32::MAX - 1, u32::MAX, false),
        ] {
            let got = Misses::new(n(places), n(missed));
            assert_eq!(got.is_some(), built, "{places} {missed}");
            if let Some(m) = got {
                assert_eq!((m.places().get(), m.missed().get()), (places, missed));
            }
        }
    }

    /// `TooManyPlaces`' counts: `probed` below `places` is built, equal
    /// or above is refused (a probe of every place is no sample), at the
    /// smallest and the largest counts (ADR-091, D3).
    #[test]
    fn sample_refuses_probing_every_place() {
        let n = |v: u32| NonZeroU32::new(v).expect("not 0");
        for (places, probed, built) in [
            (2, 1, true),
            (5, 4, true),
            (5, 5, false),
            (5, 6, false),
            (1, 1, false),
            (u32::MAX, u32::MAX - 1, true),
            (u32::MAX, u32::MAX, false),
        ] {
            let got = Sample::new(n(places), n(probed));
            assert_eq!(got.is_some(), built, "{places} {probed}");
            if let Some(s) = got {
                assert_eq!((s.places().get(), s.probed().get()), (places, probed));
            }
        }
    }
}
