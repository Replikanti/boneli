//! `BuildCase`: a benchmark case's sources turned into a built case
//! (ADR-100, D6 and D7).
//!
//! [`BuildCase::run`] reads one case and takes eleven steps, each only after
//! the one before it passed:
//!
//! 1. [`Cases::read`]. A case with a build record is
//!    [`BuildOutcome::AlreadyBuilt`] and nothing else runs.
//! 2. The rules that need no tree: the base commit's name, email and
//!    message under [`CommitInfo`]'s rules (`base.name`, `base.email`,
//!    `base.message`, the first that fails), the branch names, the change
//!    file the kind needs, and the replica configuration under every rule
//!    of its format that needs no pod ([`CaseRigs::check`]). A real case's
//!    upstream name (`base.upstream`) is required by [`Cases::read`] and
//!    is one of the canaries step 6 scans for.
//!    The ids, the bounds, the truth spans' form and the allowances' classes
//!    passed [`Cases::read`], whose types hold them.
//! 3. `fetch_base(repo, commit)`; for an injected case `apply(injection)`.
//!    The result, `B0`, is the tree the base will carry. Nothing is pushed.
//! 4. The oracle on `B0` (`with_files`), its `snapshot` and its `diff`,
//!    which is the test the verifier takes; `patch_between` must give
//!    exactly one added regular file.
//! 5. The original fix on `B0`: `fix.diff` for a real case, and for an
//!    injected case the diff from `B0` back to the source commit's
//!    snapshot, the injection reversed. `apply` and `patch_between` must
//!    pass, the fix must not touch the oracle's path, and the patch policy
//!    at [`PatchLimits::DEFAULT`] must pass the fix alone, every rule of
//!    it. Then the validation patch, the fix with the oracle added at its
//!    path, the diff the fix gates of step 10 take (`with_files`,
//!    `snapshot`, `diff`, `patch_between` on the fixed tree), is held to
//!    the policy's three size limits only: a debugger's fix and its test
//!    are judged together, so a fix that leaves its test no room cannot be
//!    delivered, while the oracle's own content (a directive, a skipped
//!    test, as upstream test files hold) is the pre-check's and the
//!    gates' to judge.
//! 6. Leakage over the visible text ([`findings`], [`leakage`]).
//! 7. Truth on `B0`: every span in a file `B0` holds, ending at or before
//!    its last line, starting on a line that is not blank, overlapping a
//!    line the fix touches ([`touched_lines`]); no two spans alike, and at
//!    least one span.
//! 8. The verifier's own rules that need no pod, on `B0`
//!    ([`CaseRigs::check_inputs`], #403, ADR-116), with the inputs step 10
//!    hands the verifier: the oracle's diff and the validation patch. The
//!    oracle's shape, its runner paths, the base-link rule and the
//!    snapshot-file rule of the pre-check, then a fix path that is not
//!    UTF-8, the fix's runner paths, the configuration's excluded files
//!    and, with code checks declared, the configuration names a fix may
//!    not touch, of the fix gate. No pod opens and nothing is prepared:
//!    the rule values come from the replica configuration alone. A
//!    refusal is the author's ([`JobFailure::origin`] is `Workload`).
//! 9. The pushes, the first write anywhere: `B0` to
//!    `boneli/case-<id>-base`, then the original fix alone on that base to
//!    `boneli/case-<id>-fixed`.
//! 10. Validation in the case's rig: the oracle must fail on an assertion
//!     on the base, then pass two fix gates with the validation patch. Only
//!     [`CaseRig::verifier`] is called, and the rig is closed on every path
//!     once it opened. Each verifier call runs every rule again, the
//!     pod-less ones included, on the pushed base: verifier calls are
//!     stateless and never trust an earlier one.
//! 11. [`Cases::write_built`].
//!
//! The rules of steps 1 to 8 run before the first push: the core's own,
//! the rig's check of the replica configuration and the verifier's rules
//! that need no pod. A case refused by one leaves nothing behind and
//! builds on the next run once it is corrected. A failure from step 9 on
//! leaves what was pushed: the base branch alone when the base push
//! succeeded and a later call of step 9 failed, both branches from the
//! fixed push on, and no build record. Its next run ends at the base push
//! with [`BuildCaseError::AlreadyPushed`] until the author takes a new id
//! or the operator removes the branches (`docs/cases.md`). A verifier
//! rule that refuses in step 10 what step 8 passed is reachable only when
//! the pushed base differs from `B0`, which the `Git` contract's
//! `push-keeps-the-tree` rules out.
//!
//! An error names what failed and whose it is ([`BuildCaseError::side`]),
//! and never shows a hidden value in its `Display` or `Debug`: a value that
//! may hold one (a leakage refusal, a git or verifier failure's detail, a
//! rig's detail) is [`Withheld`], readable through [`Withheld::get`] by the
//! case's author alone.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use boneli_domain::gate::{fix_gate, patch_gate, reproduction_gate};
use boneli_domain::line_diff::{line_count, touched_lines};
use boneli_domain::values::is_blank;
use boneli_domain::{
    Canaries, CaseId, CaseKind, CommitSha, EntryKind, FixChecks, GateFailure, GateOutcome, Hidden,
    LeakRefusal, Patch, PatchCheck, PatchLimits, PatchVerdict, PatchViolation, TestStatus,
    UnreadablePath, findings, leakage, patch_policy,
};

use crate::case_rig::{CaseRig, CaseRigs, CaseView};
use crate::cases::{Built, Case, Cases, CasesError, Validation};
use crate::clock::Clock;
use crate::git::{BranchName, CheckoutId, CommitInfo, Git, GitError};
use crate::job::JobFailure;
use crate::path::RelativePath;
use crate::sandbox::FaultOrigin;

/// The use case.
pub struct BuildCase<'a> {
    /// The case set.
    pub cases: &'a dyn Cases,
    /// The Git port on the case repositories.
    pub git: &'a dyn Git,
    /// The rigs the root builds.
    pub rigs: &'a dyn CaseRigs,
    /// The clock that times the rig.
    pub clock: &'a dyn Clock,
}

/// What a run of [`BuildCase`] gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuildOutcome {
    /// The case was built and its record written.
    Built {
        /// The record.
        built: Built,
        /// Milliseconds from just before the rig opened to just after it
        /// closed: the replica's prepare, the pre-check and both fix gates.
        /// `None` when the clock read lower after the rig than before it:
        /// a clock that went back never fails a build.
        rig_ms: Option<u64>,
    },
    /// The case already had a build record; nothing ran but the read.
    AlreadyBuilt(Built),
}

/// Whose a failure is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// The case's author: a source the rules or the validation refuse.
    Author,
    /// The operator: branches an earlier run pushed.
    Operator,
    /// The runner's host or an adapter.
    Host,
    /// Either: a verifier failure whose [`JobFailure::origin`] is `None`.
    Unknown,
}

/// A value kept out of `Debug` and `Display`, since it may hold a hidden
/// value of the case (ADR-100, D2): a fix or injection line, a listed
/// canary, the oracle's path or bytes, a truth path. Only the case's
/// author reads it, through [`Withheld::get`]; it never goes to a run log,
/// a stored event or anything public.
#[derive(Clone, PartialEq, Eq)]
pub struct Withheld<T>(T);

impl<T> Withheld<T> {
    /// Wraps a value.
    pub fn new(value: T) -> Withheld<T> {
        Withheld(value)
    }

    /// The value, for the case's author alone.
    pub fn get(&self) -> &T {
        &self.0
    }
}

impl<T> fmt::Debug for Withheld<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Withheld")
    }
}

/// The Git port call that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GitCall {
    /// `fetch_base` of the source commit (step 3).
    FetchSource,
    /// `apply` of the injection (step 3).
    ApplyInjection,
    /// `patch_between` the source commit and `B0` (step 3).
    PatchInjection,
    /// `with_files` of the oracle on `B0` (step 4).
    PlaceOracle,
    /// `snapshot` of `B0` with the oracle (step 4).
    SnapshotOracle,
    /// `diff` of `B0` and that snapshot (step 4).
    DiffOracle,
    /// `patch_between` `B0` and `B0` with the oracle (step 4).
    PatchOracle,
    /// `snapshot` of the source commit, for an injected case (step 5).
    SnapshotSource,
    /// `diff` of `B0` and the source snapshot (step 5).
    DiffFix,
    /// `apply` of the fix on `B0` (step 5).
    ApplyFix,
    /// `patch_between` `B0` and `B0` with the fix (step 5).
    PatchFix,
    /// `read` of a truth span's file on `B0` (step 7).
    ReadTruth,
    /// `with_files` of the oracle on the fixed tree (step 5).
    PlaceOracleOnFix,
    /// `snapshot` of the fixed tree with the oracle (step 5).
    SnapshotValidation,
    /// `diff` of `B0` and that snapshot, the validation patch (step 5).
    DiffValidation,
    /// `patch_between` `B0` and the fixed tree with the oracle (step 5).
    PatchValidation,
    /// `push` of `B0` to the base branch (step 9).
    PushBase,
    /// `fetch_base` of the pushed base (step 9).
    FetchBase,
    /// `apply` of the fix on the pushed base (step 9).
    ApplyFixOnBase,
    /// `push` of the fixed tree to the fixed branch (step 9).
    PushFixed,
}

/// The verifier call that failed (steps 8 and 10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifierCall {
    /// [`CaseRigs::check_inputs`] on `B0`, before the pushes (step 8).
    Inputs,
    /// `check_reproduction` of the oracle on the base.
    Reproduction,
    /// The first `verify_fix`.
    FirstFix,
    /// The second `verify_fix`.
    SecondFix,
}

/// Which rig call failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RigCall {
    /// [`CaseRigs::check`] (step 2).
    Check,
    /// [`CaseRigs::open`] (step 10).
    Open,
}

/// One of the three change sources of a case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// The original fix (`fix.diff`, or the injection reversed).
    Fix,
    /// The injection (`injection.diff`).
    Injection,
    /// The oracle (`oracle.file`).
    Oracle,
}

impl Part {
    /// The key a refusal names.
    pub fn key(self) -> &'static str {
        match self {
            Part::Fix => "fix.diff",
            Part::Injection => "injection.diff",
            Part::Oracle => "oracle.file",
        }
    }
}

/// Why the oracle's patch on `B0` is not one added regular file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleShape {
    /// It changes this many paths, not one.
    Changes(usize),
    /// Its path is in `B0` already.
    NotAdded,
    /// What it adds is no regular file.
    NotRegularFile,
}

/// Why a truth span is refused (step 7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TruthProblem {
    /// An earlier span has the same path and lines.
    Duplicate,
    /// `B0` holds no file at its path.
    FileAbsent,
    /// It ends past the file's last line; the file has this many.
    PastEnd {
        /// The file's lines.
        lines: usize,
    },
    /// Its first line is blank.
    StartBlank,
    /// Its first line is not UTF-8.
    StartNotText,
    /// It overlaps no line the fix touches.
    Untouched,
}

/// A refusal for the case's author: it names the key or file and holds no
/// hidden value (an index into a list or a change, a gate's failure).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaseRefusal {
    /// The base commit's text breaks [`CommitInfo`]'s rules; `key` is
    /// `base.name`, `base.email` or `base.message`, the first that does.
    CommitText {
        /// The key.
        key: &'static str,
    },
    /// A branch name for the id is refused by the Git port. Unreachable for
    /// an id of the case-id grammar: `case-<id>-fixed` is at most 75 bytes
    /// of `[a-z0-9-]`, and the port takes 100 after `boneli/`.
    BranchName,
    /// The change file for the kind is missing, or the other one is there:
    /// `fix.diff` for a real case, `injection.diff` for an injected one.
    ChangeFileForKind(Part),
    /// The source commit is not in the case repository.
    UnknownCommit,
    /// The Git port could not apply the fix or the injection on `B0`.
    DoesNotApply(Part),
    /// The Git port could not add the oracle at its path, on `B0` or on
    /// the fixed tree.
    OracleNotPlaced,
    /// A path of the patch is not UTF-8.
    UnreadablePath {
        /// Whose patch.
        part: Part,
        /// Which path.
        path: UnreadablePath,
    },
    /// The after side of the patch's change `index` is not UTF-8 or holds
    /// a NUL byte (a UTF-16 file included): the leakage rules could not
    /// read its lines.
    NotText {
        /// Whose patch.
        part: Part,
        /// The change's index in the patch.
        index: usize,
    },
    /// The oracle's patch is not one added regular file.
    OracleShape(OracleShape),
    /// The patch policy refuses the original fix alone, by any of its
    /// rules (ADR-013, ADR-081, ADR-083).
    FixPolicy(GateFailure),
    /// The fix passes the policy alone, but the validation patch, the fix
    /// with the oracle added, is over one of the policy's size limits
    /// (`TooManyFiles`, `TooManyLines` or `TooManyBytes`, as the policy
    /// gives them; the policy stops counting at a limit, so a violation
    /// names the limit). Named after both files, with the counts each
    /// takes: the fix's files and lines from its own verdict, the oracle's
    /// lines and bytes (an added file costs its lines and its bytes, and
    /// one file).
    OverLimitsWithOracle {
        /// The policy's size violations of the validation patch.
        violations: Vec<PatchViolation>,
        /// The fix's changed files.
        fix_files: u32,
        /// The fix's changed lines.
        fix_lines: u32,
        /// The oracle's lines.
        oracle_lines: usize,
        /// The oracle's bytes.
        oracle_bytes: usize,
    },
    /// The fix's change `index` is at the oracle's path, above or beneath it.
    FixTouchesOracle {
        /// The change's index.
        index: usize,
    },
    /// The case has no truth span.
    NoTruth,
    /// The truth span `index` is refused.
    Truth {
        /// The span's index.
        index: usize,
        /// Why.
        problem: TruthProblem,
    },
    /// The oracle does not fail on an assertion on the base.
    Reproduction(GateFailure),
    /// A fix gate does not pass; `round` is 1 or 2.
    FixGate {
        /// The gate's round.
        round: u8,
        /// Its failure.
        failure: GateFailure,
    },
}

impl CaseRefusal {
    /// The key or file the refusal names.
    pub fn key(&self) -> &'static str {
        match self {
            CaseRefusal::CommitText { key } => key,
            CaseRefusal::BranchName => "id",
            CaseRefusal::ChangeFileForKind(part)
            | CaseRefusal::DoesNotApply(part)
            | CaseRefusal::UnreadablePath { part, .. }
            | CaseRefusal::NotText { part, .. } => part.key(),
            CaseRefusal::UnknownCommit => "base.commit",
            CaseRefusal::OracleNotPlaced => "oracle.path",
            CaseRefusal::OracleShape(_)
            | CaseRefusal::Reproduction(_)
            | CaseRefusal::FixGate { .. } => "oracle.file",
            CaseRefusal::FixPolicy(_) | CaseRefusal::FixTouchesOracle { .. } => "fix.diff",
            CaseRefusal::OverLimitsWithOracle { .. } => "fix.diff and oracle.file",
            CaseRefusal::NoTruth | CaseRefusal::Truth { .. } => "truth",
        }
    }
}

/// Why [`BuildCase::run`] did not build a case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuildCaseError {
    /// The `Cases` port failed; its side is the variant's (ADR-100, D5).
    Cases(CasesError),
    /// A rule refused the case.
    Refused(CaseRefusal),
    /// The visible text leaks (step 6). The refusal holds hidden values.
    Leak(Withheld<LeakRefusal>),
    /// The base branch exists: an earlier run pushed this id. Nothing else
    /// ran after the push.
    AlreadyPushed {
        /// The branch.
        base: BranchName,
    },
    /// The fixed branch exists. The base branch this run pushed stays.
    FixedPushed {
        /// The base branch, pushed by this run.
        base: BranchName,
        /// The fixed branch, which was there.
        fixed: BranchName,
    },
    /// A Git port call failed.
    Git {
        /// Which.
        call: GitCall,
        /// The error; a `Failed` detail may echo a diff.
        error: Withheld<GitError>,
    },
    /// The rig could not be checked or opened.
    Rig {
        /// Which call.
        call: RigCall,
        /// Whose failure it is.
        origin: FaultOrigin,
        /// The root's detail.
        detail: Withheld<String>,
    },
    /// A verifier call failed (steps 8 and 10). Its side comes from
    /// [`JobFailure::origin`]: `Workload` is a rule of the gate refusing
    /// the case's inputs before any pod of that call, the author's.
    Verifier {
        /// Which.
        call: VerifierCall,
        /// The failure; its detail may hold the oracle's output.
        failure: Withheld<JobFailure>,
    },
}

impl BuildCaseError {
    /// Whose the failure is.
    pub fn side(&self) -> Side {
        match self {
            BuildCaseError::Cases(CasesError::Storage { .. })
            | BuildCaseError::Git { .. }
            | BuildCaseError::Rig {
                origin: FaultOrigin::Host,
                ..
            } => Side::Host,
            BuildCaseError::Cases(_)
            | BuildCaseError::Refused(_)
            | BuildCaseError::Leak(_)
            | BuildCaseError::Rig {
                origin: FaultOrigin::Workload,
                ..
            } => Side::Author,
            BuildCaseError::AlreadyPushed { .. } | BuildCaseError::FixedPushed { .. } => {
                Side::Operator
            }
            BuildCaseError::Verifier { failure, .. } => match failure.get().origin() {
                Some(FaultOrigin::Workload) => Side::Author,
                Some(FaultOrigin::Host) => Side::Host,
                None => Side::Unknown,
            },
        }
    }
}

impl fmt::Display for BuildCaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BuildCaseError::Cases(error) => write!(f, "{error}"),
            BuildCaseError::Refused(refusal) => {
                write!(f, "refused: {}: {refusal:?}", refusal.key())
            }
            BuildCaseError::Leak(refusal) => {
                let refusal = refusal.get();
                write!(
                    f,
                    "refused: the visible text leaks: {} findings, {} stale allowances, \
                     scan complete: {} (the details are for the case's author)",
                    refusal.findings.len(),
                    refusal.stale.len(),
                    refusal.complete
                )
            }
            BuildCaseError::AlreadyPushed { base } => write!(
                f,
                "branch {} exists: an earlier run pushed this case",
                base.as_str()
            ),
            BuildCaseError::FixedPushed { base, fixed } => write!(
                f,
                "branch {} exists; this run pushed {}, which stays",
                fixed.as_str(),
                base.as_str()
            ),
            BuildCaseError::Git { call, error } => {
                let kind = match error.get() {
                    GitError::UnknownCommit => "UnknownCommit",
                    GitError::UnknownCheckout => "UnknownCheckout",
                    GitError::BranchExists => "BranchExists",
                    GitError::Failed { .. } => "Failed",
                };
                write!(f, "git {call:?} failed: {kind}")
            }
            BuildCaseError::Rig {
                call: RigCall::Check,
                origin,
                ..
            } => write!(
                f,
                "replica.file: the rig's check refused the replica configuration ({origin:?})"
            ),
            BuildCaseError::Rig {
                call: RigCall::Open,
                origin,
                ..
            } => write!(f, "the rig failed to open ({origin:?})"),
            BuildCaseError::Verifier { call, failure } => match failure.get().origin() {
                Some(origin) => write!(f, "the verifier's {call:?} failed ({origin:?})"),
                None => write!(f, "the verifier's {call:?} failed"),
            },
        }
    }
}

/// The base and fixed branch names of a case: `boneli/case-<id>-base` and
/// `boneli/case-<id>-fixed`.
pub fn branch_names(id: &CaseId) -> Option<(BranchName, BranchName)> {
    let base = BranchName::parse(&format!("boneli/case-{}-base", id.as_str()))?;
    let fixed = BranchName::parse(&format!("boneli/case-{}-fixed", id.as_str()))?;
    Some((base, fixed))
}

/// The first change whose after side is not UTF-8 or holds a NUL byte.
fn not_text(patch: &Patch) -> Option<usize> {
    patch.changes.iter().position(|change| {
        change.after.as_ref().is_some_and(|after| {
            after.data.contains(&0) || core::str::from_utf8(&after.data).is_err()
        })
    })
}

/// Whether `a` is `b`, above it or beneath it, by whole components.
pub(crate) fn overlaps(a: &str, b: &str) -> bool {
    let under = |inner: &str, outer: &str| {
        inner
            .strip_prefix(outer)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    under(a, b) || under(b, a)
}

/// What steps 3 to 5 made: `B0`, the test the verifier takes, the fix as
/// a diff, the validation patch as a diff (the fix with the oracle), and
/// the three patches.
struct Trees {
    b0: CheckoutId,
    oracle_diff: Vec<u8>,
    fix_diff: Vec<u8>,
    validation_diff: Vec<u8>,
    fix: Patch,
    injection: Option<Patch>,
    oracle: Patch,
}

fn git(call: GitCall) -> impl Fn(GitError) -> BuildCaseError {
    move |error| BuildCaseError::Git {
        call,
        error: Withheld(error),
    }
}

fn refused(refusal: CaseRefusal) -> BuildCaseError {
    BuildCaseError::Refused(refusal)
}

impl BuildCase<'_> {
    /// Builds the case `id` (module doc, steps 1 to 11).
    pub fn run(&self, id: &CaseId) -> Result<BuildOutcome, BuildCaseError> {
        // 1.
        let case = self.cases.read(id).map_err(BuildCaseError::Cases)?;
        if let Some(built) = case.built {
            return Ok(BuildOutcome::AlreadyBuilt(built));
        }
        // 2.
        let (info, base_branch, fixed_branch, view) = self.static_rules(&case)?;
        // 3 to 5.
        let trees = self.trees(&case)?;
        // 6.
        let canaries = Canaries::new(
            &case.hidden,
            &trees.fix,
            trees.injection.as_ref(),
            &trees.oracle,
        )
        .map_err(|_| refused(CaseRefusal::ChangeFileForKind(kind_part(&case.hidden))))?;
        let scan = findings(&case.visible.text(), &canaries);
        leakage(&scan, case.hidden.allow())
            .map_err(|refusal| BuildCaseError::Leak(Withheld(refusal)))?;
        // 7.
        self.truth(&case.hidden, &trees.b0, &trees.fix)?;
        // 8. The verifier's rules that need no pod, on `B0`, with the
        // inputs step 10 hands the verifier.
        self.rigs
            .check_inputs(
                &view,
                self.git,
                &trees.b0,
                &trees.oracle_diff,
                &trees.validation_diff,
            )
            .map_err(|failure| BuildCaseError::Verifier {
                call: VerifierCall::Inputs,
                failure: Withheld(failure),
            })?;
        // 9.
        let base = match self.git.push(&trees.b0, &base_branch, &info) {
            Ok(base) => base,
            Err(GitError::BranchExists) => {
                return Err(BuildCaseError::AlreadyPushed { base: base_branch });
            }
            Err(error) => return Err(git(GitCall::PushBase)(error)),
        };
        let pushed = self
            .git
            .fetch_base(&case.source.repo, &base)
            .map_err(git(GitCall::FetchBase))?;
        let fixed_tree = self
            .git
            .apply(&pushed, &trees.fix_diff)
            .map_err(git(GitCall::ApplyFixOnBase))?;
        let fixed = match self.git.push(&fixed_tree, &fixed_branch, &info) {
            Ok(fixed) => fixed,
            Err(GitError::BranchExists) => {
                return Err(BuildCaseError::FixedPushed {
                    base: base_branch,
                    fixed: fixed_branch,
                });
            }
            Err(error) => return Err(git(GitCall::PushFixed)(error)),
        };
        // 10.
        let before = self.clock.now_ms();
        let rig = self
            .rigs
            .open(&view, &base, None)
            .map_err(|failure| BuildCaseError::Rig {
                call: RigCall::Open,
                origin: failure.origin,
                detail: Withheld(failure.detail),
            })?;
        let validation = validate(&*rig, &base, &trees);
        rig.close();
        let validation = validation?;
        let rig_ms = self.clock.now_ms().checked_sub(before);
        // 11.
        let built = Built {
            base,
            fixed,
            validation,
        };
        self.cases
            .write_built(id, &case.stamp, &built)
            .map_err(BuildCaseError::Cases)?;
        Ok(BuildOutcome::Built { built, rig_ms })
    }

    /// Step 2.
    fn static_rules(
        &self,
        case: &Case,
    ) -> Result<(CommitInfo, BranchName, BranchName, CaseView), BuildCaseError> {
        let text = case.visible.commit();
        // Valid placeholders for the other two fields name the key that
        // fails, in the order name, email, message.
        let (name, email, message) = ("Case Author", "case@example.invalid", "Base");
        for (key, ok) in [
            ("base.name", CommitInfo::new(&text.name, email, message)),
            ("base.email", CommitInfo::new(name, &text.email, message)),
            ("base.message", CommitInfo::new(name, email, &text.message)),
        ] {
            if ok.is_none() {
                return Err(refused(CaseRefusal::CommitText { key }));
            }
        }
        let info = CommitInfo::new(&text.name, &text.email, &text.message).ok_or_else(|| {
            refused(CaseRefusal::CommitText {
                key: "base.message",
            })
        })?;
        let (base, fixed) =
            branch_names(case.visible.id()).ok_or_else(|| refused(CaseRefusal::BranchName))?;
        let injected = matches!(case.hidden.kind(), CaseKind::Injected);
        let source = &case.source;
        if injected != source.injection.is_some() || injected == source.fix.is_some() {
            return Err(refused(CaseRefusal::ChangeFileForKind(kind_part(
                &case.hidden,
            ))));
        }
        let view = CaseView::of(case);
        self.rigs
            .check(&view)
            .map_err(|failure| BuildCaseError::Rig {
                call: RigCall::Check,
                origin: failure.origin,
                detail: Withheld(failure.detail),
            })?;
        Ok((info, base, fixed, view))
    }

    /// `patch_between` with its two failures mapped.
    fn patch(
        &self,
        from: &CheckoutId,
        to: &CheckoutId,
        call: GitCall,
        part: Part,
    ) -> Result<Patch, BuildCaseError> {
        let patch = self
            .git
            .patch_between(from, to)
            .map_err(git(call))?
            .map_err(|path| refused(CaseRefusal::UnreadablePath { part, path }))?;
        if let Some(index) = not_text(&patch) {
            return Err(refused(CaseRefusal::NotText { part, index }));
        }
        Ok(patch)
    }

    /// Steps 3 to 5.
    fn trees(&self, case: &Case) -> Result<Trees, BuildCaseError> {
        let source = &case.source;
        // 3.
        let fetched = match self.git.fetch_base(&source.repo, &source.commit) {
            Ok(fetched) => fetched,
            Err(GitError::UnknownCommit) => return Err(refused(CaseRefusal::UnknownCommit)),
            Err(error) => return Err(git(GitCall::FetchSource)(error)),
        };
        let (b0, injection) = match &source.injection {
            Some(diff) => {
                let b0 = apply(
                    self.git,
                    &fetched,
                    diff,
                    GitCall::ApplyInjection,
                    Part::Injection,
                )?;
                let patch = self.patch(&fetched, &b0, GitCall::PatchInjection, Part::Injection)?;
                (b0, Some(patch))
            }
            None => (fetched.clone(), None),
        };
        // 4.
        let path = RelativePath::parse(case.hidden.oracle_path())
            .map_err(|_| refused(CaseRefusal::OracleNotPlaced))?;
        let oracle_file = [(path, source.oracle.clone())];
        let with_oracle = place(self.git, &b0, &oracle_file, GitCall::PlaceOracle)?;
        let snapshot = self
            .git
            .snapshot(&with_oracle)
            .map_err(git(GitCall::SnapshotOracle))?;
        let oracle_diff = self
            .git
            .diff(&b0, &snapshot)
            .map_err(git(GitCall::DiffOracle))?;
        let oracle = self.patch(&b0, &with_oracle, GitCall::PatchOracle, Part::Oracle)?;
        let shape = match oracle.changes.as_slice() {
            [one] if one.before.is_some() => Some(OracleShape::NotAdded),
            [one] if one.after.as_ref().map(|e| e.kind) != Some(EntryKind::File) => {
                Some(OracleShape::NotRegularFile)
            }
            [_] => None,
            changes => Some(OracleShape::Changes(changes.len())),
        };
        if let Some(shape) = shape {
            return Err(refused(CaseRefusal::OracleShape(shape)));
        }
        // 5.
        let fix_diff = match &source.fix {
            Some(diff) => diff.clone(),
            None => {
                let snapshot = self
                    .git
                    .snapshot(&fetched)
                    .map_err(git(GitCall::SnapshotSource))?;
                self.git
                    .diff(&b0, &snapshot)
                    .map_err(git(GitCall::DiffFix))?
            }
        };
        let fixed = apply(self.git, &b0, &fix_diff, GitCall::ApplyFix, Part::Fix)?;
        let fix = self.patch(&b0, &fixed, GitCall::PatchFix, Part::Fix)?;
        let oracle_path = case.hidden.oracle_path();
        if let Some(index) = fix
            .changes
            .iter()
            .position(|change| overlaps(&change.path, oracle_path))
        {
            return Err(refused(CaseRefusal::FixTouchesOracle { index }));
        }
        // The policy on the fix alone, every rule.
        let verdict = patch_policy(&fix, &PatchLimits::DEFAULT);
        let (fix_files, fix_lines) = match &verdict {
            PatchVerdict::Pass { files, lines } => (*files, *lines),
            PatchVerdict::Reject(_) => (0, 0),
        };
        if let GateOutcome::Fail(failure) = patch_gate(&PatchCheck::Judged {
            limits: PatchLimits::DEFAULT,
            verdict,
        }) {
            return Err(refused(CaseRefusal::FixPolicy(failure)));
        }
        // The validation patch: what the fix gates take, held to the
        // policy's size limits, as a debugger's fix holds its test.
        let validation = place(self.git, &fixed, &oracle_file, GitCall::PlaceOracleOnFix)?;
        let snapshot = self
            .git
            .snapshot(&validation)
            .map_err(git(GitCall::SnapshotValidation))?;
        let validation_diff = self
            .git
            .diff(&b0, &snapshot)
            .map_err(git(GitCall::DiffValidation))?;
        let judged = self.patch(&b0, &validation, GitCall::PatchValidation, Part::Fix)?;
        if let PatchVerdict::Reject(violations) = patch_policy(&judged, &PatchLimits::DEFAULT) {
            let over: Vec<PatchViolation> = violations
                .into_iter()
                .filter(|v| {
                    matches!(
                        v,
                        PatchViolation::TooManyFiles { .. }
                            | PatchViolation::TooManyLines { .. }
                            | PatchViolation::TooManyBytes { .. }
                    )
                })
                .collect();
            if !over.is_empty() {
                return Err(refused(CaseRefusal::OverLimitsWithOracle {
                    violations: over,
                    fix_files,
                    fix_lines,
                    oracle_lines: line_count(&source.oracle),
                    oracle_bytes: source.oracle.len(),
                }));
            }
        }
        Ok(Trees {
            b0,
            oracle_diff,
            fix_diff,
            validation_diff,
            fix,
            injection,
            oracle,
        })
    }

    /// Step 7. Each distinct path is read once.
    fn truth(&self, hidden: &Hidden, b0: &CheckoutId, fix: &Patch) -> Result<(), BuildCaseError> {
        let spans = hidden.truth();
        if spans.is_empty() {
            return Err(refused(CaseRefusal::NoTruth));
        }
        let max_lines =
            usize::try_from(PatchLimits::DEFAULT.max_changed_lines.get()).unwrap_or(usize::MAX);
        let mut files: BTreeMap<&str, Option<Vec<u8>>> = BTreeMap::new();
        for (index, span) in spans.iter().enumerate() {
            let problem = |problem| refused(CaseRefusal::Truth { index, problem });
            let same = |other: &&boneli_domain::TruthSpan| {
                other.path() == span.path()
                    && other.start() == span.start()
                    && other.end() == span.end()
            };
            if spans[..index].iter().any(|other| same(&other)) {
                return Err(problem(TruthProblem::Duplicate));
            }
            if !files.contains_key(span.path()) {
                let data = match RelativePath::parse(span.path()) {
                    Ok(path) => self.git.read(b0, &path).map_err(git(GitCall::ReadTruth))?,
                    Err(_) => None,
                };
                files.insert(span.path(), data);
            }
            let Some(Some(data)) = files.get(span.path()) else {
                return Err(problem(TruthProblem::FileAbsent));
            };
            let lines = line_count(data);
            let start = usize::try_from(span.start()).unwrap_or(usize::MAX);
            let end = usize::try_from(span.end()).unwrap_or(usize::MAX);
            if end > lines {
                return Err(problem(TruthProblem::PastEnd { lines }));
            }
            // `1 <= start <= end <= lines` (`TruthSpan::new`, the check
            // above), so the line is there.
            let first = data
                .split(|b| *b == b'\n')
                .nth(start.saturating_sub(1))
                .unwrap_or(&[]);
            match core::str::from_utf8(first) {
                Err(_) => return Err(problem(TruthProblem::StartNotText)),
                Ok(text) if is_blank(text) => return Err(problem(TruthProblem::StartBlank)),
                Ok(_) => {}
            }
            let after = fix
                .changes
                .iter()
                .find(|change| change.path == span.path())
                .map(|change| change.after.as_ref().map_or(&[][..], |e| &e.data[..]));
            let touched = after
                .and_then(|after| touched_lines(data, after, max_lines))
                .unwrap_or_default();
            if !touched
                .iter()
                .any(|(from, to)| *from <= end && start <= *to)
            {
                return Err(problem(TruthProblem::Untouched));
            }
        }
        Ok(())
    }
}

/// The change file a case of this kind takes.
fn kind_part(hidden: &Hidden) -> Part {
    match hidden.kind() {
        CaseKind::Real { .. } => Part::Fix,
        CaseKind::Injected => Part::Injection,
    }
}

/// `with_files` of the oracle, whose `Failed` is the author's oracle that
/// cannot be placed at its path.
fn place(
    git_port: &dyn Git,
    on: &CheckoutId,
    files: &[(RelativePath, Vec<u8>)],
    call: GitCall,
) -> Result<CheckoutId, BuildCaseError> {
    match git_port.with_files(on, files) {
        Ok(placed) => Ok(placed),
        Err(GitError::Failed { .. }) => Err(refused(CaseRefusal::OracleNotPlaced)),
        Err(error) => Err(git(call)(error)),
    }
}

/// `apply`, whose `Failed` is the author's diff that does not apply.
fn apply(
    git_port: &dyn Git,
    on: &CheckoutId,
    diff: &[u8],
    call: GitCall,
    part: Part,
) -> Result<CheckoutId, BuildCaseError> {
    match git_port.apply(on, diff) {
        Ok(applied) => Ok(applied),
        Err(GitError::Failed { .. }) => Err(refused(CaseRefusal::DoesNotApply(part))),
        Err(error) => Err(git(call)(error)),
    }
}

/// Step 10 in an open rig: the pre-check, then two fix gates.
fn validate(
    rig: &dyn CaseRig,
    base: &CommitSha,
    trees: &Trees,
) -> Result<Validation, BuildCaseError> {
    let verifier = rig.verifier();
    let failed = |call| {
        move |failure| BuildCaseError::Verifier {
            call,
            failure: Withheld(failure),
        }
    };
    let reproduction: TestStatus = verifier
        .check_reproduction(base, &trees.oracle_diff)
        .map_err(failed(VerifierCall::Reproduction))?;
    if let GateOutcome::Fail(failure) = reproduction_gate(reproduction) {
        return Err(refused(CaseRefusal::Reproduction(failure)));
    }
    let gate = |round: u8, call: VerifierCall| -> Result<FixChecks, BuildCaseError> {
        let checks = verifier
            .verify_fix(base, &trees.validation_diff, &trees.oracle_diff)
            .map_err(failed(call))?;
        match fix_gate(&checks) {
            GateOutcome::Pass => Ok(checks),
            GateOutcome::Fail(failure) => Err(refused(CaseRefusal::FixGate { round, failure })),
        }
    };
    let first = gate(1, VerifierCall::FirstFix)?;
    let second = gate(2, VerifierCall::SecondFix)?;
    Ok(Validation {
        reproduction,
        fix_gates: [first, second],
    })
}
