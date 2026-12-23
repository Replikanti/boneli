//! Two-process replay gate for the core (ADR-002, ADR-004; ADR-001,
//! decision D1).
//!
//! The binary prints a probe line with a heap and a code address, then the
//! pretty `Debug` output of every domain scenario folded through
//! [`boneli_domain::scenarios::fold`], then the verdict of every case of
//! the patch corpus ([`render_patch_cases`], ADR-013), then of every app
//! scenario played
//! through `DebugTicket` on in-memory adapters ([`app`]), then the
//! `Display` and `Debug` of every `boneli-app` error variant, then the
//! violation every contract mutant produces ([`mutants`]). The domain and
//! the application link statically into this one position-independent
//! binary, so one probe covers both. The integration test runs the binary
//! twice, checks that the two probes differ (address randomization is on, so
//! a leaked address would differ too), and compares the rest of both outputs
//! byte for byte with each other and with the test process's own rendering.
//! Equal output across three processes means the output of the domain and
//! the application holds no heap or code address.
//!
//! The harness cannot live in `boneli-domain`: the core token scan covers
//! every file of a core package, tests included, and bans `std`. It is a
//! test-only root, so no production crate can depend on it.
#![doc(test(attr(forbid(unsafe_code))))]

use std::fmt::Write as _;

pub mod app;
pub mod bench_app;
pub mod build_app;
pub mod case_app;
pub mod isolation;
pub mod mutants;
pub mod probe_app;

use boneli_domain::patch_corpus::PatchCase;
use boneli_domain::scenarios::{BuildScenario, Scenario, all, builds, fold, fold_build};
use boneli_domain::{
    Budget, Build, BuildBudget, BuildId, CommitSha, DomainError, EvidenceRef, Run, RunCommand,
    RunEvent, RunId, patch_corpus, patch_policy,
};

/// The first line of the binary's output.
pub const PROBE_PREFIX: &str = "probe ";

/// The heap and code addresses one process reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Probe {
    /// Address of a fresh heap allocation.
    pub heap: usize,
    /// Address of `boneli_domain::Run::handle`.
    pub code: usize,
}

type Handle = fn(Run, RunEvent) -> Result<(Run, Vec<RunCommand>), DomainError>;

/// `probe heap=<hex> code=<hex>\n` for this process: a fresh `Box<u64>` (heap
/// randomization) and the domain's `Run::handle` (the executable's load
/// bias). Both must differ between processes, or a leak of that kind would
/// compare equal.
pub fn probe() -> String {
    let boxed = Box::new(0u64);
    let heap = (&raw const *boxed).addr();
    let code = Run::handle as Handle as usize;
    format!("{PROBE_PREFIX}heap={heap:x} code={code:x}\n")
}

fn hex(text: &str) -> Option<usize> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    usize::from_str_radix(text, 16).ok()
}

/// Reads a probe line (without its newline) back; `None` unless it has
/// exactly the form [`probe`] prints.
pub fn parse_probe(line: &str) -> Option<Probe> {
    let rest = line.strip_prefix(PROBE_PREFIX)?;
    let mut fields = rest.split(' ');
    let heap = hex(fields.next()?.strip_prefix("heap=")?)?;
    let code = hex(fields.next()?.strip_prefix("code=")?)?;
    if fields.next().is_some() {
        return None;
    }
    Some(Probe { heap, code })
}

/// For each scenario, in the given order: `scenario <name>`, the trace's
/// pretty `Debug`, then `display <k>: <error>` for every entry `k` whose
/// result is an error.
///
/// `Debug` is derived everywhere in `boneli-domain` except where a type has
/// a hand-written formatting impl. Those impls are rendered too, or a leak in
/// them would pass the comparison: today the only one is `DomainError`'s
/// `Display`, and `every_hand_written_fmt_impl_is_rendered` fails when the
/// domain gains another `fn fmt`.
pub fn render_scenarios(scenarios: &[Scenario]) -> Result<String, DomainError> {
    let mut out = String::new();
    for scenario in scenarios {
        let trace = fold(scenario)?;
        // Writing to a String cannot fail.
        let _ = write!(out, "scenario {}\n{trace:#?}\n", scenario.name);
        for (k, entry) in trace.entries.iter().enumerate() {
            if let Err(error) = &entry.result {
                let _ = writeln!(out, "display {k}: {error}");
            }
        }
    }
    // The errors no trace can hold, from the real constructors.
    for error in constructor_errors() {
        let _ = writeln!(out, "display constructor: {error}\n{error:?}");
    }
    // The code checks' names, which the probe's details carry (ADR-080).
    for check in boneli_domain::CodeCheck::ALL {
        let _ = writeln!(out, "display check: {check}\n{check:?}");
    }
    // A leakage scan's `Debug`, which names counts only (ADR-100, D4).
    let scan = boneli_domain::Scan {
        findings: vec![boneli_domain::Finding {
            class: boneli_domain::LeakClass::Canary,
            field: boneli_domain::Field::Body,
            offset: 3,
            text: String::from("hidden canary"),
        }],
        complete: false,
    };
    let _ = writeln!(out, "debug scan: {scan:?}");
    Ok(out)
}

/// For each build scenario (ADR-072, D6), in the given order:
/// `build-scenario <name>`, the trace's pretty `Debug`, then
/// `display <k>: <error>` for every entry `k` whose result is an error, as
/// [`render_scenarios`] renders runs.
pub fn render_build_scenarios(scenarios: &[BuildScenario]) -> Result<String, DomainError> {
    let mut out = String::new();
    for scenario in scenarios {
        let trace = fold_build(scenario)?;
        // Writing to a String cannot fail.
        let _ = write!(out, "build-scenario {}\n{trace:#?}\n", scenario.name);
        for (k, entry) in trace.entries.iter().enumerate() {
            if let Err(error) = &entry.result {
                let _ = writeln!(out, "display {k}: {error}");
            }
        }
    }
    Ok(out)
}

/// The `DomainError` variants that only constructors return:
/// `Run::new` and `Build::new` with a zero limit, `Build::new` with
/// attempts out of range, `BuildId::new` of a blank id, `CommitSha::parse`
/// of a malformed name and `EvidenceRef::parse` of a blank reference.
fn constructor_errors() -> Vec<DomainError> {
    let id = || RunId::new(String::from("replay-check"));
    let zero_cost = Budget {
        cost_micro_usd: 0,
        duration_ms: 1,
    };
    let zero_duration = Budget {
        cost_micro_usd: 1,
        duration_ms: 0,
    };
    [
        Run::new(id(), zero_cost).err(),
        Run::new(id(), zero_duration).err(),
        CommitSha::parse("not a sha").err(),
        EvidenceRef::parse("\u{200B}").err(),
        BuildId::new(String::from("\u{200B}")).err(),
        BuildId::new(String::from("replay-check"))
            .and_then(|id| {
                Build::new(
                    id,
                    BuildBudget {
                        attempts: 33,
                        budget: zero_cost,
                    },
                )
            })
            .err(),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// The hand-written formatting impls of `boneli-domain` that
/// [`render_scenarios`] renders: one entry per `fn fmt` definition, as its
/// file and the `impl` line above it.
pub const RENDERED_FMT_IMPLS: &[&str] = &[
    "build_judge.rs: impl fmt::Display for CodeCheck {",
    "case_text.rs: impl fmt::Debug for Scan {",
    "error.rs: impl fmt::Display for DomainError {",
];

/// The hand-written formatting impls of `boneli-app` that
/// [`app::render_app_errors`] renders, in the same form as
/// [`RENDERED_FMT_IMPLS`].
pub const RENDERED_APP_FMT_IMPLS: &[&str] = &[
    "build_case.rs: impl<T> fmt::Debug for Withheld<T> {",
    "build_case.rs: impl fmt::Display for BuildCaseError {",
    "build_environment.rs: impl fmt::Display for BuildEnvironmentError {",
    "case_rig.rs: impl fmt::Debug for ControlAnswers {",
    "case_rig.rs: impl fmt::Debug for RigFailure {",
    "cases.rs: impl fmt::Display for CasesError {",
    "data.rs: impl fmt::Display for DataError {",
    "debug_ticket.rs: impl fmt::Display for DebugTicketError {",
    "egress.rs: impl fmt::Display for EgressError {",
    "evidence.rs: impl fmt::Display for EvidenceError {",
    "git.rs: impl fmt::Display for GitError {",
    "image.rs: impl fmt::Display for ImageError {",
    "onboard_repo.rs: impl fmt::Display for ReadyError {",
    "path.rs: impl fmt::Debug for TreePath {",
    "probe_cases.rs: impl fmt::Display for ProbeCasesError {",
    "replica.rs: impl fmt::Display for ReplicaError {",
    "run_bench.rs: impl fmt::Display for RunBenchError {",
    "sandbox.rs: impl fmt::Display for NameProblem {",
    "sandbox.rs: impl fmt::Debug for WorkspaceBytes {",
    "sandbox.rs: impl fmt::Debug for WorkspaceExport {",
    "sandbox.rs: impl fmt::Display for LimitProblem {",
    "sandbox.rs: impl fmt::Display for SpecProblem {",
    "sandbox.rs: impl fmt::Display for SandboxError {",
    "store.rs: impl fmt::Display for StoreError {",
    "tally.rs: impl fmt::Display for TallyError {",
];

/// For each case, in the given order: `patch-case <name>` and the pretty
/// `Debug` of the patch policy's verdict (ADR-013). Every violation is a
/// derived `Debug` of indices, counts and enum values, so the policy adds
/// no hand-written formatting impl.
pub fn render_patch_cases(cases: &[PatchCase]) -> String {
    let mut out = String::new();
    for case in cases {
        let verdict = patch_policy(&case.patch, &case.limits);
        // Writing to a String cannot fail.
        let _ = write!(out, "patch-case {}\n{verdict:#?}\n", case.name);
    }
    out
}

/// The domain section ([`render_scenarios`] over the whole corpus, in
/// [`all`] order, then [`render_build_scenarios`] over [`builds`], then
/// [`render_patch_cases`] over
/// [`patch_corpus::cases`]), then the app section ([`app::render_app`] over
/// [`app::scenarios`]), then [`app::render_app_errors`], then the
/// violation of every contract mutant ([`mutants::render_violations`]).
pub fn render() -> Result<String, DomainError> {
    let mut out = render_scenarios(&all())?;
    out.push_str(&render_build_scenarios(&builds())?);
    out.push_str(&render_patch_cases(&patch_corpus::cases()));
    out.push_str(&app::render_app(&app::scenarios()));
    out.push_str(&app::render_app_errors());
    out.push_str(&build_app::render(&build_app::scenarios()));
    out.push_str(&case_app::render(&case_app::scenarios()));
    out.push_str(&bench_app::render(&bench_app::scenarios()));
    out.push_str(&probe_app::render(&probe_app::scenarios()));
    out.push_str(&mutants::render_violations());
    Ok(out)
}

/// The first line where `a` and `b` differ: its 1-based number and both
/// versions (`None` past the end of one of them). `None` when equal.
pub fn first_difference<'a>(
    a: &'a str,
    b: &'a str,
) -> Option<(usize, Option<&'a str>, Option<&'a str>)> {
    let mut left = a.lines();
    let mut right = b.lines();
    let mut number = 0;
    loop {
        number += 1;
        match (left.next(), right.next()) {
            (None, None) => {
                return if a == b {
                    None
                } else {
                    Some((number, None, None))
                };
            }
            (l, r) if l != r => return Some((number, l, r)),
            _ => {}
        }
    }
}
