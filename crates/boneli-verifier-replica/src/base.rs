//! The base check (#338): the fix gate's pod B alone, before any paid job
//! of a run, so a base on which no fix can pass the gate stops the run
//! before the agent spends anything.
//!
//! It runs [`fix::pod_b`], the code the fix gate runs for pod B, so it
//! reads the same inputs, opens the same pod (through `open_checked` when
//! a check is declared), judges what the open wrote by the same rules
//! (ADR-079) and runs the same baseline and excluded files. Before the
//! pod, at the points where the gate runs them, it runs the gate's rules
//! on the base's own links, the patch `Git::patch_between` gives from the
//! base to itself (no change, every base link). It then reads pod B as
//! the gate's B side reads it, through the same functions:
//!
//! - **A base link the gate refuses** ([`BaseProblem::BaseLinkRefused`]):
//!   the runner-path rule ([`check`](crate::runner_paths::check): a link
//!   at, above or beneath a runner path, at a macro name or a tool
//!   configuration name, or one that may come back into the workspace,
//!   ADR-079 D4, ADR-088) and, with a declared check, the code-check name
//!   rule (ADR-075, D1). These parts of the rules read only the base's
//!   links, which every patch on this base carries, so the gate refuses
//!   every test and every fix before any pod. A path of the tree that is
//!   not UTF-8 is one too: the gate refuses every test whose patch it
//!   cannot read.
//! - **Base links the patch policy refuses**: the policy's own judgement
//!   of the base's links alone, [`base_link_refusals`]. The run's patch
//!   policy judges every fix before the gate, so no fix it refuses reaches
//!   the gate.
//!   - [`BaseProblem::BaseLinksMalformed`]: its validation step (a path
//!     the path rule refuses, such as one holding a backslash, links out
//!     of order, an empty target or NUL in it; ADR-013 D2, ADR-018 D5),
//!     which refuses every patch. At most [`MAX_NAMED_VIOLATIONS`] are
//!     named, the rest counted, since their number is the base's.
//!   - [`BaseProblem::BaseLinksProtectEveryPath`]: a link at a protected
//!     path (a forbidden class or test configuration) whose resolution the
//!     policy gives up (a target not UTF-8 or too long, too many branches,
//!     the patch's work budget spent; ADR-013 D6), so the policy refuses
//!     every change of a fix that changes no base link. A fix that changes
//!     or deletes any base link builds another link tree and may pass: the
//!     work budget is shared by every protected link, so even a link off
//!     the protected link's way can free it. One that changes the
//!     protected link itself is refused for that. The check errs to red
//!     here, never to green.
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
//! may still hold a run. Pod B still runs after a refused base link, so
//! one check names every problem above. The check spends no provider
//! budget.
//!
//! Of the run's patch policy it runs the judgement of the base's links
//! alone: the rest of the policy judges the fix's changes, which no base
//! decides.

use boneli_app::{
    CaseOutcome, CheckoutId, CodeCheck, CodeCheckOutcome, Git, JobFailure, PreparedId,
    RelativePath, Replica, TestReport,
};
use boneli_domain::{BaseLinkRefusals, PatchViolation, ProtectedEverywhere, base_link_refusals};

use crate::fix::{Inputs, PodB, pod_b};
use crate::previously_green::{Side, clean, reference};
use crate::{failure, git_failure};

/// The most patch-policy violations [`BaseProblem::BaseLinksMalformed`]
/// names. Their number is the base's (up to three per link), so a list
/// left whole could make a line of the run log too long to append (a
/// verdict over 10,921 of them already is, `MAX_PATCH_FILES` in
/// boneli-store-fs). One violation is at most 6 values in the run log's
/// encoding of a violation, so 32 are at most 192 of its 65,536 values
/// per line; such links have one cause the operator removes (a checkout
/// with names the workspace cannot carry), which the first 32 show.
pub const MAX_NAMED_VIOLATIONS: usize = 32;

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
    /// A rule of the gate refuses a link of the base, so every test and
    /// every fix on this base: the refusal's detail, the rule's own, with
    /// `the base` where the gate names the test or the fix.
    BaseLinkRefused {
        /// The refusal's detail.
        detail: String,
    },
    /// The patch policy's base-link judgement refuses links of the base,
    /// so it refuses every fix on this base before the gate.
    BaseLinksMalformed {
        /// The first [`MAX_NAMED_VIOLATIONS`] violations, in the policy's
        /// order; each a `PatchViolation::BaseLinkMalformed`.
        violations: Vec<PatchViolation>,
        /// How many more the policy gives and this list leaves out.
        left_out: usize,
    },
    /// A link of the base at a protected path makes the patch policy give
    /// up its resolution, so the policy protects every path with these
    /// guards (at most the six forbidden classes and test configuration)
    /// and refuses every change of a fix that changes no base link.
    BaseLinksProtectEveryPath {
        /// The guards, in the policy's order.
        guards: Vec<ProtectedEverywhere>,
    },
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
    /// Every problem, in this order: the base links the patch policy
    /// refuses (malformed, then protecting every path), the base links in
    /// the gate's order (the runner-path rule, then the code-check name
    /// rule), the baseline, the excluded files in the configuration's
    /// order, the declared checks lint first.
    pub problems: Vec<BaseProblem>,
}

/// The base check of a pod B already run: its problems, in
/// [`BaseCheck::problems`]' order.
pub(crate) fn judge(pod: &PodB, policy: BaseLinkRefusals) -> BaseCheck {
    let mut problems = Vec::new();
    let BaseLinkRefusals {
        malformed,
        everywhere,
    } = policy;
    if !malformed.is_empty() {
        let left_out = malformed.len().saturating_sub(MAX_NAMED_VIOLATIONS);
        let mut violations: Vec<PatchViolation> = malformed;
        violations.truncate(MAX_NAMED_VIOLATIONS);
        problems.push(BaseProblem::BaseLinksMalformed {
            violations,
            left_out,
        });
    }
    if !everywhere.is_empty() {
        problems.push(BaseProblem::BaseLinksProtectEveryPath { guards: everywhere });
    }
    problems.extend(pod.refused.iter().map(|f| BaseProblem::BaseLinkRefused {
        detail: String::from(f.detail()),
    }));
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

/// Reads the base's own links, judges them by the patch policy's
/// base-link half, runs pod B on the checkout of the base with the gate's
/// rules on them, and judges it.
pub(crate) fn check<G: Git + ?Sized, R: Replica + ?Sized>(
    git: &G,
    replica: &R,
    prepared: &PreparedId,
    base: &CheckoutId,
) -> Result<BaseCheck, JobFailure> {
    let links = git
        .patch_between(base, base)
        .map_err(|e| git_failure("patch_between (the base)", &e))?;
    let (links, unreadable) = match links {
        Ok(links) => (Some(links), None),
        Err(unreadable) => (
            None,
            Some(failure(
                "the base",
                &format!(
                    "a path of the tree is not UTF-8 ({unreadable:?}), so no rule of the gate \
                     can read a test or a fix on it"
                ),
            )),
        ),
    };
    let policy = links
        .as_ref()
        .map_or_else(BaseLinkRefusals::default, |links| {
            base_link_refusals(&links.base_links)
        });
    let mut pod = pod_b(git, replica, prepared, base, Inputs::Base(links.as_ref()))?;
    pod.refused.splice(0..0, unreadable);
    Ok(judge(&pod, policy))
}
