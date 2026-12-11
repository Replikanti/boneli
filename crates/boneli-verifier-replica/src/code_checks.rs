//! Lint and typecheck in the fix gate (ADR-075, D3): each declared check
//! runs first in pod B and first in pod F, and the two outcomes give the
//! check's status. A clean F passes on its own; F with findings fails on
//! a clean base and is unknown on a red one; a broken tool says nothing.
//!
//! | B \ F | Clean | Findings | Broken |
//! |---|---|---|---|
//! | Clean | `Passed` | `Failed` | `Unknown` |
//! | Findings | `Passed` | `Unknown` | `Unknown` |
//! | Broken | `Passed` | `Unknown` | `Unknown` |

use boneli_app::{CodeCheckOutcome, CodeCheckRun, ExitStatus};
use boneli_domain::CheckStatus;

/// A check's status from its outcome on the base (B) and on the base with
/// the fix (F), by the table above.
pub(crate) fn status(base: CodeCheckOutcome, fix: CodeCheckOutcome) -> CheckStatus {
    match (base, fix) {
        (_, CodeCheckOutcome::Clean) => CheckStatus::Passed,
        (CodeCheckOutcome::Clean, CodeCheckOutcome::Findings) => CheckStatus::Failed,
        _ => CheckStatus::Unknown,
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
