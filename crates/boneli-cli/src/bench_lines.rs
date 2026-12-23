//! The terminal lines of the benchmark commands (ADR-100, D11; ADR-119):
//! types of enums and numbers only, so that a line holds no case id, path,
//! commit or text and the output of `boneli case build` may be pasted into
//! a public pull request.

use std::fmt;
use std::path::Path;

use boneli_app::{BuildCaseError, BuildOutcome, CasesError, GitCall, RigCall, Side, VerifierCall};

use crate::case_dirs::CaseRepoRule;
use crate::rigs::RigEntry;

/// How one case's build ended, from the outcome's and the error's
/// variants alone: no id, path, commit or text (ADR-100, D11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// Built, its record written.
    Built,
    /// Its record is there and of its sources.
    AlreadyBuilt,
    /// Its record is of other sources.
    Stale,
    /// The case directory or a source breaks the format (`Invalid`), or
    /// the id is not in the set.
    Invalid,
    /// A record raced in (`write_built`'s `AlreadyBuilt`).
    Raced,
    /// The case set's storage failed.
    Storage,
    /// A rule refused the case; the key it names.
    Refused(&'static str),
    /// The visible text holds a hidden value.
    Leak,
    /// The base branch is there already.
    AlreadyPushed,
    /// The fixed branch is there already.
    FixedPushed,
    /// No git adapter of its own could be opened for the case.
    GitAdapter,
    /// A call of the git adapter failed.
    Git(GitCall),
    /// The case's rig failed.
    Rig(RigCall, Origin),
    /// The verifier failed or refused.
    Verifier(VerifierCall, Side),
    /// The case's repository was refused before any fetch.
    Repository(CaseRepoRule),
}

/// `FaultOrigin` with an order, for the counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Origin {
    /// The workload's.
    Workload,
    /// The host's.
    Host,
}

impl Ended {
    /// The end of `BuildCase::run`'s result.
    pub fn of(result: &Result<BuildOutcome, BuildCaseError>) -> Ended {
        match result {
            Ok(BuildOutcome::Built { .. }) => Ended::Built,
            Ok(BuildOutcome::AlreadyBuilt(_)) => Ended::AlreadyBuilt,
            Err(e) => match e {
                BuildCaseError::Cases(c) => match c {
                    CasesError::Stale(_) => Ended::Stale,
                    CasesError::UnknownId(_) | CasesError::Invalid { .. } => Ended::Invalid,
                    CasesError::AlreadyBuilt(_) => Ended::Raced,
                    // Answers of `write_probe`, which `BuildCase` never calls.
                    CasesError::Storage { .. }
                    | CasesError::NotBuilt(_)
                    | CasesError::AlreadyProbed(_) => Ended::Storage,
                },
                BuildCaseError::Refused(r) => Ended::Refused(r.key()),
                BuildCaseError::Leak(_) => Ended::Leak,
                BuildCaseError::AlreadyPushed { .. } => Ended::AlreadyPushed,
                BuildCaseError::FixedPushed { .. } => Ended::FixedPushed,
                BuildCaseError::Git { call, .. } => Ended::Git(*call),
                BuildCaseError::Rig { call, origin, .. } => Ended::Rig(
                    *call,
                    match origin {
                        boneli_app::FaultOrigin::Workload => Origin::Workload,
                        boneli_app::FaultOrigin::Host => Origin::Host,
                    },
                ),
                BuildCaseError::Verifier { call, .. } => Ended::Verifier(*call, e.side()),
            },
        }
    }

    /// Whether the build counts the case as done.
    pub fn done(self) -> bool {
        matches!(self, Ended::Built | Ended::AlreadyBuilt)
    }
}

impl fmt::Display for Ended {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Ended::Built => f.write_str("built"),
            Ended::AlreadyBuilt => f.write_str("already built"),
            Ended::Stale => f.write_str("stale (author)"),
            Ended::Invalid => f.write_str("invalid (author)"),
            Ended::Raced => f.write_str("record written by another build"),
            Ended::Storage => f.write_str("case set storage (host)"),
            Ended::Refused(key) => write!(f, "refused: {key} (author)"),
            Ended::Leak => f.write_str("refused: the visible text leaks (author)"),
            Ended::AlreadyPushed => f.write_str("already pushed (operator)"),
            Ended::FixedPushed => f.write_str("fixed branch already pushed (operator)"),
            Ended::GitAdapter => f.write_str("git adapter not opened (host)"),
            Ended::Git(call) => write!(f, "git {call:?} failed (host)"),
            Ended::Rig(call, origin) => write!(f, "rig {call:?} failed ({origin:?})"),
            Ended::Verifier(call, side) => write!(f, "verifier {call:?} failed ({side:?})"),
            Ended::Repository(rule) => write!(f, "case repository {} (operator)", rule.name()),
        }
    }
}

/// A step of one case's build as the root sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The case repository's rules.
    Repository,
    /// The verifier's pod-less rules on `B0`, before the pushes (#403).
    Inputs,
    /// The rig's open: fetch, snapshot, egress session, prepare.
    Prepare,
    /// The pre-check.
    Reproduction,
    /// A fix gate, 1 or 2.
    FixGate(u8),
    /// Another verifier call.
    Verifier,
    /// The rig's close.
    Close,
    /// The whole build, with its end.
    Build,
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Step::Repository => f.write_str("repository"),
            Step::Inputs => f.write_str("inputs"),
            Step::Prepare => f.write_str("prepare"),
            Step::Reproduction => f.write_str("reproduction"),
            Step::FixGate(n) => write!(f, "fix gate {n}"),
            Step::Verifier => f.write_str("verifier"),
            Step::Close => f.write_str("close"),
            Step::Build => f.write_str("build"),
        }
    }
}

/// What a step gave: a step inside the build passed or failed; the build
/// step carries the case's end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineOutcome {
    /// The step passed.
    Ok,
    /// The step failed.
    Failed,
    /// The build ended so.
    Ended(Ended),
}

/// One terminal line: `case <k> of <n>: <step>: <outcome>, <seconds> s`.
/// Enums and numbers only, so the build's terminal output may be pasted
/// into a public pull request (ADR-100, D11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuildLine {
    /// The case's place in the build's order, from 1.
    pub case: usize,
    /// How many cases the build has.
    pub of: usize,
    /// The step.
    pub step: Step,
    /// What it gave.
    pub outcome: LineOutcome,
    /// How long it took, in milliseconds.
    pub ms: u64,
}

impl fmt::Display for BuildLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let outcome = match self.outcome {
            LineOutcome::Ok => String::from("ok"),
            LineOutcome::Failed => String::from("failed"),
            LineOutcome::Ended(end) => end.to_string(),
        };
        write!(
            f,
            "case {} of {}: {}: {}, {}.{} s",
            self.case,
            self.of,
            self.step,
            outcome,
            self.ms / 1000,
            (self.ms % 1000) / 100
        )
    }
}

/// The lines of a rig's entry: its open, each verifier call (the first
/// reproduction call is the pre-check, the fix gates are numbered) and
/// its close.
pub fn rig_lines(case: usize, of: usize, entry: &RigEntry) -> Vec<BuildLine> {
    let line = |step, outcome, ms| BuildLine {
        case,
        of,
        step,
        outcome,
        ms,
    };
    let ok = |ok: bool| {
        if ok {
            LineOutcome::Ok
        } else {
            LineOutcome::Failed
        }
    };
    let mut lines = vec![line(
        Step::Prepare,
        ok(entry.failed.is_none()),
        entry.open_ms,
    )];
    let mut gates = 0u8;
    for call in &entry.calls {
        let step = match call.what {
            "reproduction" => Step::Reproduction,
            "fix gate" => {
                gates = gates.saturating_add(1);
                Step::FixGate(gates)
            }
            _ => Step::Verifier,
        };
        lines.push(line(step, ok(call.ok), call.ms));
    }
    if let Some(released) = entry.released {
        lines.push(line(Step::Close, ok(released), entry.close_ms));
    }
    lines
}

/// The lines of one case that reached `BuildCase`: each rig's lines, then
/// the build line with its end.
pub fn case_lines(
    case: usize,
    of: usize,
    entries: &[RigEntry],
    end: Ended,
    ms: u64,
) -> Vec<BuildLine> {
    let mut lines: Vec<BuildLine> = entries
        .iter()
        .flat_map(|entry| rig_lines(case, of, entry))
        .collect();
    lines.push(BuildLine {
        case,
        of,
        step: Step::Build,
        outcome: LineOutcome::Ended(end),
        ms,
    });
    lines
}

/// The counts per end, each end once in the order it first came:
/// `cases <n>: <end>: <count>, ...`, or `cases 0` alone.
pub fn counts_line(ends: &[Ended]) -> String {
    let mut counts: Vec<(Ended, usize)> = Vec::new();
    for end in ends {
        match counts.iter_mut().find(|(e, _)| e == end) {
            Some((_, n)) => *n += 1,
            None => counts.push((*end, 1)),
        }
    }
    if counts.is_empty() {
        return String::from("cases 0");
    }
    let parts: Vec<String> = counts.iter().map(|(e, n)| format!("{e}: {n}")).collect();
    format!("cases {}: {}", ends.len(), parts.join(", "))
}

/// The lines that end a build's output: the counts per end, how many
/// things the build could not remove when there are any, and the private
/// report's name when it was stored, never its directory. Of the ends, a
/// number and the report's path only, so they name no case
/// (`build_lines_name_no_case`).
pub fn end_lines(ends: &[Ended], left: usize, report: Option<&Path>) -> Vec<String> {
    let mut lines = vec![format!("case build: {}", counts_line(ends))];
    if left > 0 {
        lines.push(format!("case build: left behind: {left}"));
    }
    if let Some(name) = report.and_then(|r| r.file_name()).and_then(|n| n.to_str()) {
        lines.push(format!(
            "case build: the private report is {name} in the out directory"
        ));
    }
    lines
}

#[cfg(test)]
mod tests;
