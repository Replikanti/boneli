//! Boneli domain.
//!
//! Types, run and case state machines, policies, gates and budget accounting.
//! Pure functions: no I/O, no wall clock, no threads, no async and no
//! external dependencies. The domain takes an event and returns a new state
//! and a list of commands; the application executes them through ports.
//!
//! The crate is `#![no_std]` with `alloc` (ADR-001): the architecture check
//! builds it for a target without `std`.
//!
//! Design: `docs/ARCHITECTURE.md`, sections "Code architecture" and
//! "Debugging line"; the run model, budget units and gates are fixed in
//! ADR-002 (`docs/adr/002-run-state-machine-and-replay-gate.md`).
//!
//! The entry point is [`Run`]: [`Run::handle`] takes a [`RunEvent`] and
//! returns the next run and its [`RunCommand`]s. [`scenarios`] is the event
//! corpus the unit tests and the two-process replay gate fold.
//!
//! [`Build`] is the environment build (ADR-072, D6): [`Build::handle`]
//! takes a [`BuildEvent`] and returns [`BuildCommand`]s, and
//! [`build_judge`] holds the judge's rules for a configuration an agent
//! wrote (D7).
//!
//! [`case`] holds a benchmark case, split into what the debugger may see
//! and what it may not, and [`case_text`] the leakage rules over the
//! visible text (ADR-100, D2 to D4).
//!
//! [`contamination`] holds the probe rule that judges which paths a model
//! guessed from a case's ticket alone (ADR-100 D8, ADR-115).
//!
//! [`patch_policy`] judges a fix diff before it is verified: size,
//! forbidden paths, binaries, symlinks and disabled tests (ADR-013), and
//! the suppression directives a fix adds or ends (ADR-081). The
//! run asks for it with `CheckPatch` after `FixWritten` and gates on the
//! `PatchChecked` result (ADR-023).
//!
//! # Doctests in this crate cannot use `unsafe` (ADR-001)
//!
//! The workspace lints do not reach doctests, so the crate root forbids
//! `unsafe` in them. This example must not compile:
//!
//! ```compile_fail
//! let x = 0u8;
//! let p = &x as *const u8;
//! let _ = unsafe { *p };
//! ```
#![no_std]
#![doc(test(attr(forbid(unsafe_code))))]

extern crate alloc;

pub mod bench;
pub mod budget;
pub mod build;
pub mod build_event;
pub mod build_judge;
pub mod case;
pub mod case_text;
pub mod command;
pub mod contamination;
pub mod error;
pub mod event;
pub mod gate;
pub mod line_diff;
pub mod patch;
pub mod patch_corpus;
pub mod patch_directive;
pub mod patch_js;
pub mod patch_path;
pub mod patch_py;
pub mod run;
pub mod scenarios;
pub mod values;

pub use bench::{
    CaseScore, Contamination, Exclusion, Localization, Mark, Metric, Probed, Rate, RoundAggregate,
    RoundNames, RunEnd, Spread, Unscorable, fix_mark, localization, reproduction_mark,
};
pub use budget::{Budget, BudgetDimension, Overrun, Usage};
pub use build::{
    AttemptFeedback, AttemptRefusal, Build, BuildBudget, BuildId, BuildOutcome, BuildSource,
    BuildStage, EgressSummary, ExemptionRecord, GREEN_RUNS, MAX_BUILD_ATTEMPTS, SuitePlan,
    TrialResult, TrialStep,
};
pub use build_event::{BuildCommand, BuildEvent, BuildEventKind, Proposal};
pub use build_judge::{
    CheckVerdict, CodeCheck, CodeCheckOutcome, DeclaredCheck, GUARD_RUNS, GuardArm, GuardLine,
    GuardRule, JudgeRule, PlantCase, PlantObservation, PlantPod, PlantRun, PlantSelection,
    PlantedOutcome, ProbeObservation, ProbePod, ProbeRule, ProbeRun, REQUIRED_GUARD, Unsound,
    adopted_minimum, judge, judge_checks,
};
pub use case::{
    CaseError, CaseId, CaseKind, CaseSet, Category, CommitText, Date, Hidden, MAX_BODY,
    MAX_CASE_ID, MAX_TITLE, Probe, TruthSpan, Visible,
};
pub use case_text::{
    Allowance, Canaries, Field, Finding, LeakClass, LeakRefusal, MAX_FINDING_BYTES, MAX_FINDINGS,
    Scan, VisibleText, findings, leakage,
};
pub use command::RunCommand;
pub use contamination::{
    GuessPathProblem, GuessRefusal, MAX_GUESSED_PATH_BYTES, MAX_GUESSED_PATHS, guess_path_runs,
    judge_guess, recorded_paths,
};
pub use error::DomainError;
pub use event::{EventKind, RunEvent, TriageVerdict};
pub use gate::{
    CheckStatus, CitationProblem, CitationStatus, CodeCheckFailure, CodeCheckStatus, FixCheck,
    FixChecks, GateFailure, GateOutcome, Misses, NotConfiguredReason, PatchCheck, Sample,
    SwitchBasis, TestStatus, UnknownCause,
};
pub use patch::{
    BaseLink, BaseLinkRefusals, Change, ChangeProblem, Entry, EntryKind, LinkProblem,
    MAX_NAMED_VIOLATIONS, NotText, Patch, PatchLimits, PatchVerdict, PatchViolation,
    ProtectedEverywhere, TestDisabling, UnreadablePath, base_link_refusals, base_link_violations,
    patch_policy,
};
pub use patch_directive::Directive;
pub use patch_js::Marker;
pub use patch_path::ForbiddenClass;
pub use patch_py::PyMarker;
pub use run::{AgentOutputProblem, JobTranscript, Outcome, Run, Stage};
pub use values::{
    Citation, CommitSha, EvidenceRef, ExitStatus, RunId, Ticket, TicketField, TicketSource,
    Transcript,
};
