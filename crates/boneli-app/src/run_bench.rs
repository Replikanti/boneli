//! `RunBench`: one round of the benchmark over a case set (ADR-100, D8 and
//! D9).
//!
//! For each case id, in ascending order, `RunBench`:
//!
//! 1. reads the case through [`Cases::read`]: a stale case is excluded
//!    ([`Exclusion::Stale`]) and nothing of it runs; any other error ends
//!    the round. A case without a build record is [`Exclusion::NotBuilt`].
//! 2. in a measured round only: a set-A case counts only when it is a
//!    real case whose fix landed after `cutoff` (the day itself, an
//!    injected case and a round without a cutoff are
//!    [`Exclusion::BeforeCutoff`]); a case a probe of the round's model
//!    hit is [`Exclusion::Contaminated`]; a case the round's calibration
//!    does not hold at its current stamp is [`Exclusion::Uncalibrated`].
//! 3. fetches the built base and fixed commits from the case repository,
//!    makes the oracle's diff on the base and scans the visible text again
//!    by the leakage rules, against the same canaries `BuildCase` used (the
//!    fix, the injection and the oracle as the build record's commits give
//!    them): a refusal ends the round, for the author.
//! 4. judges the original fix alone by every rule of the round's patch
//!    limits and the fix with the oracle by their three size limits: over
//!    either, [`Exclusion::OverLimits`].
//! 5. opens the case's rig on the built base, with the control answers in
//!    a control round; a rig failure of origin `Workload` is
//!    [`Exclusion::Broken`], one of origin `Host` is tried once more after
//!    the last case and, failing on the runner's side again,
//!    [`Exclusion::Void`].
//! 6. runs `DebugTicket` with the rig's agent, verifier and forge on a
//!    request made from the visible part alone ([`debug_request`]), whose
//!    ticket key is the case's position in the round ([`neutral_key`]).
//! 7. scores the run from its stored run log ([`EventStore::load`]), so
//!    nothing is scored that the store does not hold, then closes the rig.
//!    In a measured round, a rig whose agent reported model ids in its
//!    usage that do not include the round's model ends the round
//!    ([`RunBenchError::UnreportedModel`], ADR-115 D5).
//!
//! A round's only publishable text is its aggregate's render
//! ([`RoundAggregate::render`]). [`RoundReport`] also lists each case's id
//! with its result, for the operator. Nothing `RunBench` makes reaches a
//! run log but what `DebugTicket` appends; a leakage refusal, a git
//! failure's detail and the control answers hold hidden values and are
//! [`Withheld`] or print none of them in `Debug`.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use boneli_domain::case_text::Canaries;
use boneli_domain::{
    Budget, CaseId, CaseKind, CaseScore, CaseSet, Change, Citation, CommitSha, Date, Entry,
    EntryKind, EventKind, EvidenceRef, Exclusion, LeakRefusal, Mark, Outcome, Patch, PatchLimits,
    PatchVerdict, PatchViolation, Probed, RoundAggregate, RoundNames, RunEnd, RunEvent, RunId,
    Stage, TestStatus, Unscorable, Visible, findings, fix_mark, leakage, localization,
    patch_policy, reproduction_mark,
};

use crate::build_case::{Side, Withheld, overlaps};
use crate::case_rig::{CaseRig, CaseRigs, CaseView, ControlAnswers};
use crate::cases::{Built, Case, Cases, CasesError, SourceStamp};
use crate::clock::Clock;
use crate::debug_ticket::{DebugReport, DebugRequest, DebugTicket, DebugTicketError, base_scope};
use crate::evidence::Evidence;
use crate::git::{CheckoutId, Git, GitError, RepoUrl};
use crate::ids::Ids;
use crate::path::RelativePath;
use crate::replica::BaselineScope;
use crate::sandbox::FaultOrigin;
use crate::store::EventStore;

/// Which agent a round runs (ADR-100, D9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RoundAgent {
    /// The agent under measurement, as the root builds it.
    Measured,
    /// The control that gives the case's own answers: the oracle as its
    /// test, a citation of each truth span's first line and the original
    /// fix. A case it does not score on every metric is not calibrated.
    Oracle,
    /// The oracle's answers but a fix that only appends a line end to the
    /// first truth file, so its fix must fail.
    Decoy,
    /// A control whose triage asks one question.
    Questions,
}

impl RoundAgent {
    /// Every agent.
    pub const ALL: [RoundAgent; 4] = [
        RoundAgent::Measured,
        RoundAgent::Oracle,
        RoundAgent::Decoy,
        RoundAgent::Questions,
    ];

    /// The agent's name in the aggregate.
    pub fn name(self) -> &'static str {
        match self {
            RoundAgent::Measured => "measured",
            RoundAgent::Oracle => "oracle",
            RoundAgent::Decoy => "decoy",
            RoundAgent::Questions => "questions",
        }
    }
}

/// The cases an oracle round scored on every metric, each at the stamp it
/// was read with. Made only by [`RoundReport::calibration`] of an oracle
/// round, from what that round scored: a report has no public field or
/// constructor, so neither a `Calibration` nor the report it comes from
/// can be made or rewritten by hand (ADR-100, D9). Which host the oracle
/// round ran on and when are the root's duty, not this type's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Calibration {
    cases: Vec<(CaseId, SourceStamp)>,
}

impl Calibration {
    /// Whether the case `id` was calibrated at `stamp`.
    pub fn holds(&self, id: &CaseId, stamp: &SourceStamp) -> bool {
        self.cases.iter().any(|(i, s)| i == id && s == stamp)
    }

    /// The calibrated case ids, ascending.
    pub fn ids(&self) -> impl Iterator<Item = &CaseId> {
        self.cases.iter().map(|(id, _)| id)
    }
}

/// One round (ADR-100, D9): one agent, one model, one budget.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Round {
    /// The operator's label for the round, printed escaped and bounded.
    pub label: String,
    /// The agent.
    pub agent: RoundAgent,
    /// The measured model's name as the probe records write it; printed
    /// escaped and bounded.
    pub model: String,
    /// The model's training cutoff; a measured round without one counts no
    /// set-A case.
    pub cutoff: Option<Date>,
    /// Each run's budget.
    pub budget: Budget,
    /// The patch limits of each run, and of the original fix (step 4).
    pub patch_limits: PatchLimits,
    /// The oracle round's calibration; a measured round without one
    /// counts no case.
    pub calibration: Option<Calibration>,
}

/// What became of one case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaseResult {
    /// It was not scored.
    Excluded(Exclusion),
    /// Its run and its score.
    Scored {
        /// The run.
        run: RunId,
        /// The score.
        score: CaseScore,
    },
}

/// A round's result: the aggregate, and each case with its result for the
/// operator. Only [`RoundAggregate::render`] may be published. Made only
/// by [`RunBench::run`] and read only through its accessors, so its
/// calibration is the one the round scored (ADR-100, D9). Rewriting a
/// report's results does not compile:
///
/// ```compile_fail
/// fn rewrite(report: &mut boneli_app::RoundReport, hit: &boneli_app::CaseResult) {
///     for (_, result) in &mut report.cases {
///         *result = hit.clone();
///     }
/// }
/// ```
///
/// Reading them does:
///
/// ```
/// fn read(report: &boneli_app::RoundReport) -> usize {
///     report.cases().len()
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoundReport {
    aggregate: RoundAggregate,
    cases: Vec<(CaseId, CaseResult)>,
    agent: RoundAgent,
    stamps: Vec<(CaseId, SourceStamp)>,
}

impl RoundReport {
    /// The counts.
    pub fn aggregate(&self) -> &RoundAggregate {
        &self.aggregate
    }

    /// Each case id of the set, ascending, with its result.
    pub fn cases(&self) -> &[(CaseId, CaseResult)] {
        &self.cases
    }

    /// The calibration of an oracle round: every case it scored a hit on
    /// all four marks, at its stamp. `None` for any other round.
    pub fn calibration(&self) -> Option<Calibration> {
        if self.agent != RoundAgent::Oracle {
            return None;
        }
        let cases = self
            .cases
            .iter()
            .filter(|(_, result)| match result {
                CaseResult::Scored { score, .. } => {
                    [score.reproduction, score.file, score.span, score.fix]
                        .iter()
                        .all(|m| m.hit())
                }
                CaseResult::Excluded(_) => false,
            })
            .filter_map(|(id, _)| {
                let stamp = self.stamps.iter().find(|(i, _)| i == id)?;
                Some((id.clone(), stamp.1.clone()))
            })
            .collect();
        Some(Calibration { cases })
    }
}

/// A git call of `RunBench`, named in its errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BenchGitCall {
    /// Fetching the built base.
    FetchBase,
    /// Fetching the built fixed commit.
    FetchFixed,
    /// The original fix as a patch.
    PatchFix,
    /// The injection as a patch (the fixed tree to the base).
    PatchInjection,
    /// Placing the oracle on the base.
    PlaceOracle,
    /// The snapshot of the base with the oracle.
    SnapshotOracle,
    /// The oracle's diff.
    DiffOracle,
    /// The oracle as a patch.
    PatchOracle,
    /// Placing the oracle on the fixed tree.
    PlaceOracleOnFix,
    /// The fix with the oracle as a patch.
    PatchValidation,
    /// Listing the base's files, for the scope of a declared part.
    ListBase,
    /// Reading a truth file for a control's citations.
    ReadTruth,
    /// Placing the decoy's line end.
    PlaceDecoy,
    /// The snapshot of a control's fix.
    SnapshotControlFix,
    /// A control's fix as a diff.
    DiffControlFix,
}

impl BenchGitCall {
    /// The call's name in errors.
    pub fn name(self) -> &'static str {
        match self {
            BenchGitCall::FetchBase => "fetch the built base",
            BenchGitCall::FetchFixed => "fetch the built fixed commit",
            BenchGitCall::PatchFix => "patch of the original fix",
            BenchGitCall::PatchInjection => "patch of the injection",
            BenchGitCall::PlaceOracle => "place the oracle on the base",
            BenchGitCall::SnapshotOracle => "snapshot of the base with the oracle",
            BenchGitCall::DiffOracle => "diff of the oracle",
            BenchGitCall::PatchOracle => "patch of the oracle",
            BenchGitCall::PlaceOracleOnFix => "place the oracle on the fixed tree",
            BenchGitCall::PatchValidation => "patch of the fix with the oracle",
            BenchGitCall::ListBase => "list the base's files",
            BenchGitCall::ReadTruth => "read a truth file",
            BenchGitCall::PlaceDecoy => "place the decoy's fix",
            BenchGitCall::SnapshotControlFix => "snapshot of a control's fix",
            BenchGitCall::DiffControlFix => "diff of a control's fix",
        }
    }
}

/// Why a round ended before its last case. Each names the case; none
/// shows a hidden value: a leakage refusal and a git failure are
/// [`Withheld`], for the author or operator who reads the case anyway.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunBenchError {
    /// Listing or reading a case failed by other than staleness.
    Cases(CasesError),
    /// The case's visible text fails the leakage rules.
    Leak {
        /// The case.
        case: CaseId,
        /// The refusal: findings that hold hidden values.
        refusal: Withheld<LeakRefusal>,
    },
    /// A git call on a built case failed.
    Git {
        /// The case.
        case: CaseId,
        /// The call.
        call: BenchGitCall,
        /// What failed; its detail may name the oracle's path.
        error: Withheld<GitError>,
    },
    /// A built case's tree holds what the case's rules refuse: a path that
    /// is not UTF-8 in a patch, an oracle path the path rule refuses, or a
    /// patch the canaries cannot take; unreachable for a case `BuildCase`
    /// built from the sources it still has.
    Unreadable {
        /// The case.
        case: CaseId,
        /// The call that gave it.
        call: BenchGitCall,
    },
    /// A truth span's first line is not in its file at the base, or is not
    /// UTF-8, so a control cannot cite it.
    Truth {
        /// The case.
        case: CaseId,
        /// The span's index.
        span: usize,
    },
    /// Control answers were asked for a case without a build record.
    NotBuilt(CaseId),
    /// `DebugTicket` failed on the runner's side.
    Run {
        /// The case.
        case: CaseId,
        /// The error.
        error: DebugTicketError,
    },
    /// A measured round's model is not among the model ids the rig's
    /// agent reported in its usage for the case's run
    /// ([`CaseRig::reported_models`]): the round is labelled with an alias
    /// or another model, so it would match no probe record of the model
    /// that ran (ADR-115, D5). The operator's: the round names the model.
    UnreportedModel(CaseId),
}

impl RunBenchError {
    /// Whose the failure is (ADR-087), from the variant alone: a case
    /// error by its variant, as `BuildCase` sides it; a leak, a truth line
    /// and an unreadable tree are the author's; a git failure and a run
    /// failure the runner's.
    pub fn side(&self) -> Side {
        match self {
            RunBenchError::Cases(CasesError::Storage { .. }) => Side::Host,
            RunBenchError::Cases(_)
            | RunBenchError::Leak { .. }
            | RunBenchError::Unreadable { .. }
            | RunBenchError::Truth { .. }
            | RunBenchError::NotBuilt(_) => Side::Author,
            RunBenchError::Git { .. } | RunBenchError::Run { .. } => Side::Host,
            RunBenchError::UnreportedModel(_) => Side::Operator,
        }
    }
}

impl fmt::Display for RunBenchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RunBenchError::Cases(error) => write!(f, "{error}"),
            RunBenchError::Leak { case, .. } => write!(
                f,
                "case {}: its visible text fails the leakage rules (the findings are the author's)",
                case.as_str()
            ),
            RunBenchError::Git { case, call, .. } => {
                write!(f, "case {}: {} failed", case.as_str(), call.name())
            }
            RunBenchError::Unreadable { case, call } => write!(
                f,
                "case {}: {}: the built tree breaks a rule of the case",
                case.as_str(),
                call.name()
            ),
            RunBenchError::Truth { case, span } => write!(
                f,
                "case {}: truth span {span}: its first line cannot be read at the base",
                case.as_str()
            ),
            RunBenchError::NotBuilt(case) => {
                write!(f, "case {}: has no build record", case.as_str())
            }
            RunBenchError::Run { case, error } => {
                write!(f, "case {}: the run failed: {error}", case.as_str())
            }
            RunBenchError::UnreportedModel(case) => write!(
                f,
                "case {}: the agent's usage does not name the round's model; a measured round \
                 names the exact model id its agent runs under, never an alias (ADR-115, D5)",
                case.as_str()
            ),
        }
    }
}

/// The ticket key the debugger sees for the case at `position` (from 0)
/// of a round's ascending ids: `CASE-<position + 1>`. It names nothing of
/// the case, is never blank and holds no `#`, URL or reference word of the
/// leakage rules.
pub fn neutral_key(position: usize) -> String {
    format!("CASE-{}", position.saturating_add(1))
}

/// The debugger's request, made from the visible part alone: its ticket
/// with `key` in place of the case id, and the round's values. Nothing of
/// the hidden part can reach it, since it is not an argument.
pub fn debug_request(
    visible: &Visible,
    key: String,
    base: CommitSha,
    repo: RepoUrl,
    budget: Budget,
    patch_limits: PatchLimits,
    baseline_scope: Vec<BaselineScope>,
) -> DebugRequest {
    let mut ticket = visible.ticket().clone();
    ticket.key = key;
    DebugRequest {
        ticket,
        base,
        repo,
        budget,
        patch_limits,
        baseline_scope,
        previous: None,
    }
}

/// What step 3 made of a built case.
struct Prepared {
    base: CheckoutId,
    fixed: CheckoutId,
    with_oracle: CheckoutId,
    validation: CheckoutId,
    oracle: (RelativePath, Vec<u8>),
    oracle_diff: Vec<u8>,
    fix: Patch,
    validation_patch: Patch,
}

/// How one rig attempt ended.
enum Attempt {
    Scored(RunId, CaseScore),
    Excluded(Exclusion),
    Host,
}

/// Runs a round on these ports. `git` is the case repository's, which the
/// run's `DebugTicket` takes too.
pub struct RunBench<'a> {
    /// The case set.
    pub cases: &'a dyn Cases,
    /// The case repository.
    pub git: &'a dyn Git,
    /// The rigs.
    pub rigs: &'a dyn CaseRigs,
    /// The run logs.
    pub events: &'a dyn EventStore,
    /// The evidence of the runs.
    pub evidence: &'a dyn Evidence,
    /// The clock of the runs.
    pub clock: &'a dyn Clock,
    /// The run ids.
    pub ids: &'a dyn Ids,
}

/// The size limits of the policy, which the fix with the oracle is held to.
fn over_size(violation: &PatchViolation) -> bool {
    matches!(
        violation,
        PatchViolation::TooManyFiles { .. }
            | PatchViolation::TooManyLines { .. }
            | PatchViolation::TooManyBytes { .. }
    )
}

/// The 1-based `line` of `file`, split on `\n` with one trailing `\r`
/// removed, as the citation rule reads it; `None` past the end or for a
/// line that is not UTF-8.
fn line_of(file: &[u8], line: u32) -> Option<String> {
    let index = usize::try_from(line).ok()?.checked_sub(1)?;
    let mut lines: Vec<&[u8]> = file.split(|b| *b == b'\n').collect();
    if file.is_empty() || file.ends_with(b"\n") {
        lines.pop();
    }
    let text = *lines.get(index)?;
    let text = text.strip_suffix(b"\r").unwrap_or(text);
    String::from_utf8(Vec::from(text)).ok()
}

fn git_error(case: &Case, call: BenchGitCall) -> impl Fn(GitError) -> RunBenchError + '_ {
    move |error| RunBenchError::Git {
        case: case.visible.id().clone(),
        call,
        error: Withheld::new(error),
    }
}

fn patch(
    git: &dyn Git,
    case: &Case,
    from: &CheckoutId,
    to: &CheckoutId,
    call: BenchGitCall,
) -> Result<Patch, RunBenchError> {
    git.patch_between(from, to)
        .map_err(git_error(case, call))?
        .map_err(|_| RunBenchError::Unreadable {
            case: case.visible.id().clone(),
            call,
        })
}

/// Step 3.
fn prepare(git: &dyn Git, case: &Case, built: &Built) -> Result<Prepared, RunBenchError> {
    let repo = &case.source.repo;
    let base = git
        .fetch_base(repo, &built.base)
        .map_err(git_error(case, BenchGitCall::FetchBase))?;
    let fixed = git
        .fetch_base(repo, &built.fixed)
        .map_err(git_error(case, BenchGitCall::FetchFixed))?;
    let fix = patch(git, case, &base, &fixed, BenchGitCall::PatchFix)?;
    let injection = match case.hidden.kind() {
        CaseKind::Injected => Some(patch(
            git,
            case,
            &fixed,
            &base,
            BenchGitCall::PatchInjection,
        )?),
        CaseKind::Real { .. } => None,
    };
    let path =
        RelativePath::parse(case.hidden.oracle_path()).map_err(|_| RunBenchError::Unreadable {
            case: case.visible.id().clone(),
            call: BenchGitCall::PlaceOracle,
        })?;
    let oracle = (path, case.source.oracle.clone());
    let files = [oracle.clone()];
    let with_oracle = git
        .with_files(&base, &files)
        .map_err(git_error(case, BenchGitCall::PlaceOracle))?;
    let snapshot = git
        .snapshot(&with_oracle)
        .map_err(git_error(case, BenchGitCall::SnapshotOracle))?;
    let oracle_diff = git
        .diff(&base, &snapshot)
        .map_err(git_error(case, BenchGitCall::DiffOracle))?;
    let oracle_patch = patch(git, case, &base, &with_oracle, BenchGitCall::PatchOracle)?;
    let canaries =
        Canaries::new(&case.hidden, &fix, injection.as_ref(), &oracle_patch).map_err(|_| {
            RunBenchError::Unreadable {
                case: case.visible.id().clone(),
                call: BenchGitCall::PatchInjection,
            }
        })?;
    let scan = findings(&case.visible.text(), &canaries);
    leakage(&scan, case.hidden.allow()).map_err(|refusal| RunBenchError::Leak {
        case: case.visible.id().clone(),
        refusal: Withheld::new(refusal),
    })?;
    let validation = git
        .with_files(&fixed, &files)
        .map_err(git_error(case, BenchGitCall::PlaceOracleOnFix))?;
    let validation_patch = patch(git, case, &base, &validation, BenchGitCall::PatchValidation)?;
    Ok(Prepared {
        base,
        fixed,
        with_oracle,
        validation,
        oracle,
        oracle_diff,
        fix,
        validation_patch,
    })
}

/// The answers of a control round's agent; `None` in a measured round.
fn answers(
    git: &dyn Git,
    agent: RoundAgent,
    case: &Case,
    built: &Built,
    prepared: &Prepared,
) -> Result<Option<ControlAnswers>, RunBenchError> {
    if agent == RoundAgent::Measured {
        return Ok(None);
    }
    if agent == RoundAgent::Questions {
        return Ok(Some(ControlAnswers {
            questions: vec![String::from(
                "What did you expect to happen, and what happened instead?",
            )],
            test: Vec::new(),
            analysis: Vec::new(),
            citations: Vec::new(),
            fix: Vec::new(),
        }));
    }
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut citations = Vec::new();
    for (index, span) in case.hidden.truth().iter().enumerate() {
        let content = match files.iter().find(|(p, _)| p == span.path()) {
            Some((_, content)) => content.clone(),
            None => {
                let path = RelativePath::parse(span.path()).map_err(|_| RunBenchError::Truth {
                    case: case.visible.id().clone(),
                    span: index,
                })?;
                let content = git
                    .read(&prepared.base, &path)
                    .map_err(git_error(case, BenchGitCall::ReadTruth))?
                    .ok_or_else(|| RunBenchError::Truth {
                        case: case.visible.id().clone(),
                        span: index,
                    })?;
                files.push((String::from(span.path()), content.clone()));
                content
            }
        };
        let quote = line_of(&content, span.start()).ok_or_else(|| RunBenchError::Truth {
            case: case.visible.id().clone(),
            span: index,
        })?;
        citations.push(Citation {
            path: String::from(span.path()),
            line: span.start(),
            sha: built.base.clone(),
            quote,
        });
    }
    let fix_tree = match agent {
        RoundAgent::Decoy => {
            let (path, content) = files.first().cloned().ok_or(RunBenchError::Truth {
                case: case.visible.id().clone(),
                span: 0,
            })?;
            let path = RelativePath::parse(&path).map_err(|_| RunBenchError::Truth {
                case: case.visible.id().clone(),
                span: 0,
            })?;
            let mut content = content;
            content.push(b'\n');
            git.with_files(&prepared.with_oracle, &[(path, content)])
                .map_err(git_error(case, BenchGitCall::PlaceDecoy))?
        }
        _ => prepared.validation.clone(),
    };
    let snapshot = git
        .snapshot(&fix_tree)
        .map_err(git_error(case, BenchGitCall::SnapshotControlFix))?;
    let fix = git
        .diff(&prepared.base, &snapshot)
        .map_err(git_error(case, BenchGitCall::DiffControlFix))?;
    Ok(Some(ControlAnswers {
        questions: Vec::new(),
        test: prepared.oracle_diff.clone(),
        analysis: Vec::from(&b"The cited lines are the bug's place."[..]),
        citations,
        fix,
    }))
}

impl RunBench<'_> {
    /// Runs `round` over every case of the set.
    pub fn run(&self, round: &Round) -> Result<RoundReport, RunBenchError> {
        self.run_telling(round, &mut |_, _| {})
    }

    /// [`RunBench::run`], which also gives `finished` each case it tried, as
    /// soon as that case has its result. A round that ends with an error
    /// gives no report, and the cases it finished before were paid for.
    pub fn run_telling(
        &self,
        round: &Round,
        finished: &mut dyn FnMut(&CaseId, &CaseResult),
    ) -> Result<RoundReport, RunBenchError> {
        let ids = self.cases.ids().map_err(RunBenchError::Cases)?;
        let mut results: Vec<Option<CaseResult>> = vec![None; ids.len()];
        let mut stamps = Vec::new();
        let mut probed: Vec<(CaseSet, Probed)> = Vec::new();
        let mut retry: Vec<(usize, Case, Prepared)> = Vec::new();
        for (position, id) in ids.iter().enumerate() {
            let case = match self.cases.read(id) {
                Ok(case) => case,
                Err(CasesError::Stale(_)) => {
                    results[position] = Some(CaseResult::Excluded(Exclusion::Stale));
                    continue;
                }
                Err(error) => return Err(RunBenchError::Cases(error)),
            };
            stamps.push((id.clone(), case.stamp.clone()));
            let Some(built) = case.built.clone() else {
                results[position] = Some(CaseResult::Excluded(Exclusion::NotBuilt));
                continue;
            };
            if round.agent == RoundAgent::Measured {
                probed.push((case.hidden.set(), self.probe(round, &case)));
            }
            if let Some(exclusion) = self.excluded_before(round, &case) {
                results[position] = Some(CaseResult::Excluded(exclusion));
                continue;
            }
            let prepared = prepare(self.git, &case, &built)?;
            if self.over_limits(round, &prepared) {
                results[position] = Some(CaseResult::Excluded(Exclusion::OverLimits));
                continue;
            }
            match self.attempt(round, position, &case, &built, &prepared)? {
                Attempt::Host => retry.push((position, case, prepared)),
                attempt => {
                    let result = result(attempt, Exclusion::Broken);
                    finished(id, &result);
                    results[position] = Some(result);
                }
            }
        }
        // A rig the runner failed to open gets one more try, after the
        // last case.
        for (position, case, prepared) in retry {
            let built = case
                .built
                .clone()
                .ok_or_else(|| RunBenchError::NotBuilt(case.visible.id().clone()))?;
            let attempt = self.attempt(round, position, &case, &built, &prepared)?;
            let result = result(attempt, Exclusion::Void);
            finished(case.visible.id(), &result);
            results[position] = Some(result);
        }
        let mut cases = Vec::new();
        for (id, result) in ids.into_iter().zip(results) {
            let result = result.unwrap_or(CaseResult::Excluded(Exclusion::Void));
            cases.push((id, result));
        }
        let scores: Vec<CaseScore> = cases
            .iter()
            .filter_map(|(_, r)| match r {
                CaseResult::Scored { score, .. } => Some(*score),
                CaseResult::Excluded(_) => None,
            })
            .collect();
        let excluded: Vec<Exclusion> = cases
            .iter()
            .filter_map(|(_, r)| match r {
                CaseResult::Excluded(e) => Some(*e),
                CaseResult::Scored { .. } => None,
            })
            .collect();
        let aggregate = RoundAggregate::of(
            RoundNames {
                label: &round.label,
                agent: round.agent.name(),
                model: &round.model,
            },
            &scores,
            &excluded,
            &probed,
        );
        Ok(RoundReport {
            aggregate,
            cases,
            agent: round.agent,
            stamps,
        })
    }

    /// The probe records of `case` for the round's model: the author's
    /// and those `ProbeCases` wrote (ADR-115, D3).
    fn probe(&self, round: &Round, case: &Case) -> Probed {
        let mut records = case
            .hidden
            .probes()
            .iter()
            .chain(case.probes.iter())
            .filter(|p| p.model() == round.model)
            .peekable();
        records.peek()?;
        Some(records.any(|p| p.hit()))
    }

    /// Step 2.
    fn excluded_before(&self, round: &Round, case: &Case) -> Option<Exclusion> {
        if round.agent != RoundAgent::Measured {
            return None;
        }
        if case.hidden.set() == CaseSet::A {
            let fresh = match (case.hidden.kind(), round.cutoff) {
                (CaseKind::Real { fixed_on, .. }, Some(cutoff)) => *fixed_on > cutoff,
                _ => false,
            };
            if !fresh {
                return Some(Exclusion::BeforeCutoff);
            }
        }
        if self.probe(round, case) == Some(true) {
            return Some(Exclusion::Contaminated);
        }
        let calibrated = round
            .calibration
            .as_ref()
            .is_some_and(|c| c.holds(case.visible.id(), &case.stamp));
        if !calibrated {
            return Some(Exclusion::Uncalibrated);
        }
        None
    }

    /// Step 4: the original fix alone by every rule of the round's limits,
    /// the fix with the oracle by their three size limits only.
    fn over_limits(&self, round: &Round, prepared: &Prepared) -> bool {
        let fix = matches!(
            patch_policy(&prepared.fix, &round.patch_limits),
            PatchVerdict::Reject(_)
        );
        let sizes = match patch_policy(&prepared.validation_patch, &round.patch_limits) {
            PatchVerdict::Reject(violations) => violations.iter().any(over_size),
            PatchVerdict::Pass { .. } => false,
        };
        fix || sizes
    }

    /// Steps 5 to 7 for one case: the rig is closed once on every path
    /// that opened it.
    fn attempt(
        &self,
        round: &Round,
        position: usize,
        case: &Case,
        built: &Built,
        prepared: &Prepared,
    ) -> Result<Attempt, RunBenchError> {
        let control = answers(self.git, round.agent, case, built, prepared)?;
        let view = CaseView::of(case);
        let rig = match self.rigs.open(&view, &built.base, control) {
            Ok(rig) => rig,
            Err(failure) => {
                return Ok(match failure.origin {
                    FaultOrigin::Host => Attempt::Host,
                    FaultOrigin::Workload => Attempt::Excluded(Exclusion::Broken),
                });
            }
        };
        let scored = self.run_and_score(&*rig, round, position, case, built, prepared);
        let models = rig.reported_models();
        rig.close();
        let scored = scored?;
        // ADR-115 D5: the records name the exact id a probe ran under, so a
        // measured round's model must be the one its agent reports. An
        // agent that reports none (a control, a scripted agent) has no id
        // to hold the round to.
        if round.agent == RoundAgent::Measured
            && !models.is_empty()
            && !models.contains(&round.model)
        {
            return Err(RunBenchError::UnreportedModel(case.visible.id().clone()));
        }
        Ok(scored)
    }

    fn run_and_score(
        &self,
        rig: &dyn CaseRig,
        round: &Round,
        position: usize,
        case: &Case,
        built: &Built,
        prepared: &Prepared,
    ) -> Result<Attempt, RunBenchError> {
        let scope = base_scope(self.git, &prepared.base, rig.suites())
            .map_err(git_error(case, BenchGitCall::ListBase))?;
        let request = debug_request(
            &case.visible,
            neutral_key(position),
            built.base.clone(),
            case.source.repo.clone(),
            round.budget,
            round.patch_limits,
            scope,
        );
        let debug = DebugTicket {
            agent: rig.agent(),
            verifier: rig.verifier(),
            forge: rig.forge(),
            git: self.git,
            events: self.events,
            evidence: self.evidence,
            clock: self.clock,
            ids: self.ids,
        };
        let DebugReport { run, .. } = debug.run(request).map_err(|error| RunBenchError::Run {
            case: case.visible.id().clone(),
            error,
        })?;
        let Stage::Done(outcome) = run.stage() else {
            return Err(RunBenchError::Run {
                case: case.visible.id().clone(),
                error: DebugTicketError::Stalled(run.expects().unwrap_or(EventKind::JobFailed)),
            });
        };
        let end = RunEnd::of(&outcome);
        let spent = run.spent();
        let mut score = CaseScore {
            set: case.hidden.set(),
            category: case.hidden.category(),
            end,
            reproduction: Mark::Unscorable(Unscorable::Call),
            file: Mark::Unscorable(Unscorable::Call),
            span: Mark::Unscorable(Unscorable::Call),
            verified: 0,
            fix: Mark::Unscorable(Unscorable::Call),
            cost_micro_usd: spent.cost_micro_usd,
            duration_ms: spent.duration_ms,
        };
        // Scored from the stored log only: a run the store does not give
        // back is scored nowhere.
        let Ok(log) = self.events.load(run.id()) else {
            return Ok(Attempt::Scored(run.id().clone(), score));
        };
        let mut on_base = None;
        let mut test = None;
        let mut citations: &[Citation] = &[];
        let mut results: &[boneli_domain::CitationStatus] = &[];
        let mut fix = None;
        for event in &log.events {
            match event {
                RunEvent::ReproductionWritten { test: t, .. } => test = Some(t),
                RunEvent::ReproductionChecked { status, .. } => on_base = Some(*status),
                RunEvent::RootCauseProposed { citations: c, .. } => citations = c,
                RunEvent::CitationsChecked { results: r, .. } => results = r,
                RunEvent::FixWritten { diff, .. } => fix = Some(diff),
                _ => {}
            }
        }
        score.reproduction = reproduction_mark(on_base, || {
            let test = test.ok_or(Unscorable::Call)?;
            let test = self.evidence.get(test).map_err(|_| Unscorable::Call)?;
            self.reproduction_on_fixed(rig, built, prepared, &test)
        });
        let located = localization(citations, results, case.hidden.truth());
        score.file = located.file;
        score.span = located.span;
        score.verified = located.verified;
        let delivered = matches!(outcome, Outcome::Delivered { .. });
        score.fix = fix_mark(delivered, || {
            let fix = fix.ok_or(Unscorable::Call)?;
            let fix = self.evidence.get(fix).map_err(|_| Unscorable::Call)?;
            self.fix_with_oracle(rig, built, prepared, &fix, test)
        });
        Ok(Attempt::Scored(run.id().clone(), score))
    }

    /// The agent's test on the fixed tree: it must be one new regular file
    /// there, as the verifier requires of a test, else `TestPath`. The git
    /// adapter refuses to create a file where the original fix holds one
    /// at, above or beneath the path, so a refused test is looked up by its
    /// path ([`Self::refused_test`]).
    fn reproduction_on_fixed(
        &self,
        rig: &dyn CaseRig,
        built: &Built,
        prepared: &Prepared,
        test: &[u8],
    ) -> Result<TestStatus, Unscorable> {
        match self.new_file(&prepared.fixed, test) {
            Ok(Some(_)) => {}
            Ok(None) => return Err(Unscorable::TestPath),
            Err(Unscorable::Apply) => return Err(self.refused_test(prepared, test)),
            Err(other) => return Err(other),
        }
        rig.verifier()
            .check_reproduction(&built.fixed, test)
            .map_err(|_| Unscorable::Call)
    }

    /// The kind of a test that git did not apply to the fixed tree:
    /// `TestPath` when the one new file it is on the base lies at, above or
    /// beneath a file the original fix leaves, else `Apply`. A test that
    /// cannot be placed on the base either, or is no one new file there,
    /// gives no path to compare, so the first failure's `Apply` stands.
    fn refused_test(&self, prepared: &Prepared, test: &[u8]) -> Unscorable {
        match self.new_file(&prepared.base, test) {
            Ok(Some((path, _))) if meets(&prepared.fix, &path) => Unscorable::TestPath,
            _ => Unscorable::Apply,
        }
    }

    /// The one new regular file, its path and entry, that `patch` makes on
    /// `tree`, or `None` when the change it makes there is anything else.
    fn new_file(
        &self,
        tree: &CheckoutId,
        patch: &[u8],
    ) -> Result<Option<(String, Entry)>, Unscorable> {
        let placed = self.git.apply(tree, patch).map_err(apply_failure)?;
        let change = self
            .git
            .patch_between(tree, &placed)
            .map_err(|_| Unscorable::Call)?
            .map_err(|_| Unscorable::Call)?;
        Ok(added_file(&change))
    }

    /// The agent's fix with the oracle added, judged by the fix gate with
    /// the oracle as the test. A file of the fix at, above or beneath the
    /// oracle's path is `OraclePath`, but one: a file at exactly that path
    /// that is the run's own reproduction test, the one its stored log
    /// names (`test`) as it lands on the base, which the oracle replaces
    /// (ADR-100, D8).
    fn fix_with_oracle(
        &self,
        rig: &dyn CaseRig,
        built: &Built,
        prepared: &Prepared,
        fix: &[u8],
        test: Option<&EvidenceRef>,
    ) -> Result<boneli_domain::FixChecks, Unscorable> {
        let fixed = self.git.apply(&prepared.base, fix).map_err(apply_failure)?;
        let patch = self
            .git
            .patch_between(&prepared.base, &fixed)
            .map_err(|_| Unscorable::Call)?
            .map_err(|_| Unscorable::Call)?;
        let (path, _) = &prepared.oracle;
        for change in &patch.changes {
            if !overlaps(&change.path, path.as_str()) {
                continue;
            }
            // Only the run's own test, as the logged test lands on the
            // base, is replaced: same path, same entry.
            let own = match test {
                Some(test) if change.path == path.as_str() => {
                    let test = self.evidence.get(test).map_err(|_| Unscorable::Call)?;
                    self.new_file(&prepared.base, &test)?
                }
                _ => None,
            };
            if !is_own_test(change, own.as_ref()) {
                return Err(Unscorable::OraclePath);
            }
        }
        let with_oracle = self
            .git
            .with_files(&fixed, core::slice::from_ref(&prepared.oracle))
            .map_err(|_| Unscorable::Call)?;
        let snapshot = self
            .git
            .snapshot(&with_oracle)
            .map_err(|_| Unscorable::Call)?;
        let diff = self
            .git
            .diff(&prepared.base, &snapshot)
            .map_err(|_| Unscorable::Call)?;
        rig.verifier()
            .verify_fix(&built.base, &diff, &prepared.oracle_diff)
            .map_err(|_| Unscorable::Call)
    }
}

/// The one new regular file `patch` adds, its path and entry, or `None`
/// for any other patch: no change or several, a path the tree already
/// holds, a removal, or an executable, a symlink or a gitlink, as the
/// replica verifier requires of a test (ADR-065, D4).
fn added_file(patch: &Patch) -> Option<(String, Entry)> {
    match patch.changes.as_slice() {
        [one] if one.before.is_none() => match &one.after {
            Some(entry) if entry.kind == EntryKind::File => Some((one.path.clone(), entry.clone())),
            _ => None,
        },
        _ => None,
    }
}

/// Whether `patch` leaves a file at, above or beneath `path`: one it adds
/// or changes, not one it removes.
fn meets(patch: &Patch, path: &str) -> bool {
    patch
        .changes
        .iter()
        .any(|c| c.after.is_some() && overlaps(&c.path, path))
}

/// Whether `change`, at the oracle's path, is the run's own test `own`:
/// the same path and the same entry, its kind included.
fn is_own_test(change: &Change, own: Option<&(String, Entry)>) -> bool {
    own.is_some_and(|(path, entry)| *path == change.path && change.after.as_ref() == Some(entry))
}

/// The unscorable kind of a failed `Git::apply` of a run's patch, from the
/// error's variant alone (ADR-100, D8): `Failed` can be the patch's or the
/// host's, so it is `Apply`; the others name a commit, a checkout or a
/// branch of the runner's own calls, so they are `Call`. A reproduction
/// test's `Failed` on the fixed tree is then looked up by its path
/// (`RunBench::refused_test`).
fn apply_failure(error: GitError) -> Unscorable {
    match error {
        GitError::Failed { .. } => Unscorable::Apply,
        GitError::UnknownCommit | GitError::UnknownCheckout | GitError::BranchExists => {
            Unscorable::Call
        }
    }
}

/// A first attempt's result, with the exclusion a rig failure on the
/// runner's side gets on this attempt.
fn result(attempt: Attempt, host: Exclusion) -> CaseResult {
    match attempt {
        Attempt::Scored(run, score) => CaseResult::Scored { run, score },
        Attempt::Excluded(exclusion) => CaseResult::Excluded(exclusion),
        Attempt::Host => CaseResult::Excluded(host),
    }
}

/// The oracle's answers for `case`: the oracle as the test, a citation of
/// each truth span's first line as the base holds it and the original fix
/// with the oracle (ADR-100, D9).
pub fn oracle_answers(git: &dyn Git, case: &Case) -> Result<ControlAnswers, RunBenchError> {
    control_answers(git, case, RoundAgent::Oracle)
}

/// The decoy's answers: the oracle's, but a fix that only appends a line
/// end to the first truth span's file (with the oracle).
pub fn decoy_answers(git: &dyn Git, case: &Case) -> Result<ControlAnswers, RunBenchError> {
    control_answers(git, case, RoundAgent::Decoy)
}

/// The questions control's answers: triage asks one question.
pub fn questions_answers(git: &dyn Git, case: &Case) -> Result<ControlAnswers, RunBenchError> {
    control_answers(git, case, RoundAgent::Questions)
}

fn control_answers(
    git: &dyn Git,
    case: &Case,
    agent: RoundAgent,
) -> Result<ControlAnswers, RunBenchError> {
    let unbuilt = || RunBenchError::NotBuilt(case.visible.id().clone());
    let built = case.built.clone().ok_or_else(unbuilt)?;
    let prepared = prepare(git, case, &built)?;
    answers(git, agent, case, &built, &prepared)?.ok_or_else(unbuilt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use boneli_domain::{Category, Metric};

    fn scored(miss: Option<Metric>) -> CaseResult {
        let mut score = CaseScore {
            set: CaseSet::B,
            category: Category::Code,
            end: RunEnd::Delivered,
            reproduction: Mark::Hit,
            file: Mark::Hit,
            span: Mark::Hit,
            verified: 1,
            fix: Mark::Hit,
            cost_micro_usd: 1,
            duration_ms: 1,
        };
        match miss {
            Some(Metric::Reproduction) => score.reproduction = Mark::Miss,
            Some(Metric::File) => score.file = Mark::Miss,
            Some(Metric::Span) => score.span = Mark::Miss,
            Some(Metric::Fix) => score.fix = Mark::Miss,
            None => {}
        }
        CaseResult::Scored {
            run: RunId::new(String::from("run-1")),
            score,
        }
    }

    /// Every entry kind, each listed by the one before it in an exhaustive
    /// match, so a new kind does not compile until it is in the chain.
    fn every_entry_kind() -> Vec<EntryKind> {
        let mut all = Vec::new();
        let mut next = Some(EntryKind::File);
        while let Some(kind) = next {
            next = match kind {
                EntryKind::File => Some(EntryKind::Executable),
                EntryKind::Executable => Some(EntryKind::Symlink),
                EntryKind::Symlink => Some(EntryKind::Gitlink),
                EntryKind::Gitlink => None,
            };
            all.push(kind);
        }
        all
    }

    fn entry(kind: EntryKind, data: &str) -> Entry {
        Entry {
            kind,
            data: Vec::from(data.as_bytes()),
        }
    }

    fn change(path: &str, before: Option<Entry>, after: Option<Entry>) -> Change {
        Change {
            path: String::from(path),
            before,
            after,
        }
    }

    /// A test patch is one new regular file or nothing (ADR-100, D8): the
    /// kinds are generated, so a new one is judged here too.
    #[test]
    fn a_test_is_one_new_regular_file() {
        let patch = |changes: Vec<Change>| Patch {
            changes,
            base_links: Vec::new(),
        };
        let file = || Some(entry(EntryKind::File, "t"));
        for kind in every_entry_kind() {
            let expected = match kind {
                EntryKind::File => Some((String::from("test/a.js"), entry(kind, "t"))),
                EntryKind::Executable | EntryKind::Symlink | EntryKind::Gitlink => None,
            };
            let added = patch(vec![change("test/a.js", None, Some(entry(kind, "t")))]);
            assert_eq!(added_file(&added), expected, "{kind:?}");
        }
        for (what, changes) in [
            ("no change", vec![]),
            (
                "two new files",
                vec![
                    change("test/a.js", None, file()),
                    change("test/b.js", None, file()),
                ],
            ),
            (
                "a changed file",
                vec![change(
                    "test/a.js",
                    Some(entry(EntryKind::File, "o")),
                    file(),
                )],
            ),
            ("a removed file", vec![change("test/a.js", file(), None)]),
        ] {
            assert_eq!(added_file(&patch(changes)), None, "{what}");
        }
    }

    /// Only the logged test itself, same path, kind and bytes, is the
    /// run's own test: every other shape at the oracle's path stays the
    /// agent's work, which the oracle must not replace (ADR-100, D8).
    #[test]
    fn only_the_logged_test_is_replaced() {
        let path = "test/sum.test.js";
        let own = (String::from(path), entry(EntryKind::File, "t"));
        for kind in every_entry_kind() {
            for data in ["t", "x"] {
                let there = change(path, None, Some(entry(kind, data)));
                let expected = kind == EntryKind::File && data == "t";
                assert_eq!(is_own_test(&there, Some(&own)), expected, "{kind:?} {data}");
                assert!(
                    !is_own_test(&there, None),
                    "{kind:?} {data}: no logged test"
                );
            }
        }
        let removed = change(path, Some(entry(EntryKind::File, "t")), None);
        assert!(!is_own_test(&removed, Some(&own)));
        let elsewhere = (String::from("test/b.js"), entry(EntryKind::File, "t"));
        let there = change(path, None, Some(entry(EntryKind::File, "t")));
        assert!(!is_own_test(&there, Some(&elsewhere)), "a copy of the test");
    }

    /// A file the original fix leaves meets a test's path by whole
    /// components: at, above or beneath it. A file it removes is not there
    /// to meet (ADR-100, D8).
    #[test]
    fn a_fix_meets_a_path_by_the_files_it_leaves() {
        let test = "test/cart.test.js";
        let file = || Some(entry(EntryKind::File, "x"));
        let patch = |changes| Patch {
            changes,
            base_links: Vec::new(),
        };
        for (path, expected) in [
            (test, true),
            ("test", true),
            ("test/cart.test.js/a.js", true),
            ("test/cart.test.jsx", false),
            ("test/cart.test", false),
            ("tes", false),
            ("cart.test.js", false),
        ] {
            let other = || change("lib/sum.js", file(), file());
            for before in [None, file()] {
                let left = patch(vec![other(), change(path, before, file())]);
                assert_eq!(meets(&left, test), expected, "{path}");
            }
            let removed = patch(vec![other(), change(path, file(), None)]);
            assert!(!meets(&removed, test), "{path} removed");
        }
        assert!(!meets(&patch(Vec::new()), test));
    }

    /// The line a control quotes is the one the citation rule reads: split
    /// on `\n`, one `\r` before it dropped, and no line past the last.
    #[test]
    fn a_quoted_line_is_read_as_the_citation_rule_reads_it() {
        let rows: [(&[u8], u32, Option<&str>); 12] = [
            (b"a\r\nb\r\n", 1, Some("a")),
            (b"a\r\nb\r\n", 2, Some("b")),
            (b"a\r\nb\r\n", 3, None),
            (b"a\r\nb\r", 2, Some("b")),
            (b"a\r\r\n", 1, Some("a\r")),
            (b"a\rb\n", 1, Some("a\rb")),
            (b"a\nb", 2, Some("b")),
            (b"a\n\n", 2, Some("")),
            (b"a\n", 0, None),
            (b"a\n", u32::MAX, None),
            (b"", 1, None),
            (b"\xff\nb\n", 1, None),
        ];
        for (file, line, expected) in rows {
            assert_eq!(
                line_of(file, line).as_deref(),
                expected,
                "line {line} of {file:?}"
            );
        }
    }

    /// Each `Git::apply` error gets the kind its variant proves and no
    /// more (ADR-100, D8): `Failed` can be the patch's or the host's.
    #[test]
    fn apply_failures_are_classed_by_variant() {
        let every = [
            GitError::Failed {
                detail: String::from("x"),
            },
            GitError::UnknownCommit,
            GitError::UnknownCheckout,
            GitError::BranchExists,
        ];
        for error in every {
            // A new variant does not compile until it is listed here.
            let expected = match &error {
                GitError::Failed { .. } => Unscorable::Apply,
                GitError::UnknownCommit => Unscorable::Call,
                GitError::UnknownCheckout => Unscorable::Call,
                GitError::BranchExists => Unscorable::Call,
            };
            assert_eq!(apply_failure(error.clone()), expected, "{error:?}");
        }
    }

    /// A case calibrates only with a hit on every mark, generated over
    /// `Metric::ALL`, at the stamp it was read with, and only in an oracle
    /// round (ADR-100, D9).
    #[test]
    fn calibration_needs_every_mark() {
        let id = |n: usize| CaseId::parse(&format!("case-{n}")).unwrap_or_else(|e| panic!("{e:?}"));
        let stamp = |n: usize| SourceStamp::new(Vec::from(format!("stamp-{n}").as_bytes()));
        let mut cases = vec![(id(0), scored(None))];
        for (n, metric) in Metric::ALL.iter().enumerate() {
            cases.push((id(n + 1), scored(Some(*metric))));
        }
        cases.push((id(9), CaseResult::Excluded(Exclusion::OverLimits)));
        let stamps = (0..cases.len()).map(|n| (id(n), stamp(n))).collect();
        let report = |agent| RoundReport {
            aggregate: RoundAggregate::of(
                RoundNames {
                    label: "r",
                    agent: "a",
                    model: "m",
                },
                &[],
                &[],
                &[],
            ),
            cases: cases.clone(),
            agent,
            stamps: Vec::new(),
        };
        let mut oracle = report(RoundAgent::Oracle);
        oracle.stamps = stamps;
        let Some(calibration) = oracle.calibration() else {
            panic!("an oracle round calibrates")
        };
        assert_eq!(calibration.ids().collect::<Vec<_>>(), [&id(0)]);
        assert!(calibration.holds(&id(0), &stamp(0)));
        assert!(!calibration.holds(&id(0), &stamp(1)));
        for agent in RoundAgent::ALL {
            if agent != RoundAgent::Oracle {
                assert_eq!(report(agent).calibration(), None, "{agent:?}");
            }
        }
    }
}
