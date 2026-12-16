//! Lint and typecheck in the fix gate (ADR-075, D3; ADR-084, D5): each
//! declared check runs first in pod B and first in pod F, and the two
//! outcomes decide the check's status unless F is clean. F with findings
//! fails on a clean base and is unknown on a red one; a broken tool says
//! nothing. A clean F would pass, but only the per-fix probe can show that
//! the check read the files the fix changes (ADR-084, D5), so it is a
//! [`Cell::WouldPass`] for the caller to settle.
//!
//! | B \ F | Clean | Findings | Broken |
//! |---|---|---|---|
//! | Clean | would pass | `Failed(Findings)` | `Unknown(Outcomes)` |
//! | Findings | would pass | `Unknown(Outcomes)` | `Unknown(Outcomes)` |
//! | Broken | would pass | `Unknown(Outcomes)` | `Unknown(Outcomes)` |

use boneli_app::{CodeCheckOutcome, CodeCheckRun, ExitStatus};
use boneli_domain::{CodeCheckFailure, CodeCheckStatus, UnknownCause};

/// A check's cell of the table above.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cell {
    /// F is clean: `Passed` only once the per-fix probe showed that the
    /// check read every changed file it could be probed in.
    WouldPass,
    /// The outcomes decide the status without a probe.
    Decided(CodeCheckStatus),
}

/// A check's cell from its outcome on the base (B) and on the base with
/// the fix (F), by the table above.
pub(crate) fn status(base: CodeCheckOutcome, fix: CodeCheckOutcome) -> Cell {
    match (base, fix) {
        (_, CodeCheckOutcome::Clean) => Cell::WouldPass,
        (CodeCheckOutcome::Clean, CodeCheckOutcome::Findings) => {
            Cell::Decided(CodeCheckStatus::Failed(CodeCheckFailure::Findings))
        }
        _ => Cell::Decided(CodeCheckStatus::Unknown(UnknownCause::Outcomes)),
    }
}

/// The outcome the gate takes from a run: the adapter's, while the exit
/// agrees with it. `Clean` needs `Code(0)` and `Findings` a non-zero
/// `Code`; anything else counts as `Broken`, so an adapter that
/// contradicts itself never passes or fails a fix.
pub(crate) fn outcome(run: &CodeCheckRun) -> CodeCheckOutcome {
    match (run.outcome, run.status) {
        (CodeCheckOutcome::Clean, ExitStatus::Code(0)) => CodeCheckOutcome::Clean,
        (CodeCheckOutcome::Findings, ExitStatus::Code(code)) if code != 0 => {
            CodeCheckOutcome::Findings
        }
        _ => CodeCheckOutcome::Broken,
    }
}
