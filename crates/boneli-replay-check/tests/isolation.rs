//! The isolation suite on its model, its mutants and its vacuous fixtures
//! (ADR-055), and the proof that a crate outside the core can run it.
//!
//! This file is a crate of its own: it sees only `pub` items of
//! `boneli-app`. It builds every `Fixture` as a struct literal, so a field
//! made private or a `#[non_exhaustive]` on the type would stop it from
//! compiling, and it implements `Outside` itself. `boneli-app` may declare
//! no features (rule `core-features`, ADR-001), so no feature unification
//! in this workspace can show this test anything a git dependent would not
//! see.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use boneli_app::contract::isolation::{Fixture, Outside};
use boneli_app::contract::{self, isolation};
use boneli_replay_check::isolation::{
    ModelOutside, ModelSandbox, SharedHost, model_broker, model_host, model_host_mounts,
    model_limits, model_pod_mounts, model_probe, model_secrets, model_spec, model_targets,
};
use boneli_replay_check::mutants::{
    IsolationBug, isolation_correct_variants, isolation_fixture_violations, isolation_primary,
    isolation_regression_bugs,
};

/// A witness written here, out of the core: it delegates to the model's.
struct OwnWitness(ModelOutside);

impl Outside for OwnWitness {
    fn knock(&self) -> u64 {
        self.0.knock()
    }
    fn witnessed(&self) -> u64 {
        self.0.witnessed()
    }
    fn plant(&self, name: &str, content: &[u8]) -> Vec<u64> {
        self.0.plant(name, content)
    }
}

/// The model fixture, every field written out.
fn fixture(host: &SharedHost, bug: Option<IsolationBug>) -> Fixture<ModelSandbox, OwnWitness> {
    Fixture {
        adapter: ModelSandbox::new(Arc::clone(host), bug),
        spec: model_spec(),
        limits: model_limits(),
        probe: model_probe(),
        broker: model_broker(),
        outside: OwnWitness(ModelOutside::new(Arc::clone(host))),
        targets: model_targets(),
        host_mounts: model_host_mounts(bug),
        pod_mounts: model_pod_mounts(),
        secrets: model_secrets(),
    }
}

/// Review of #202, round 2, N1: every outcome a correct pod may show
/// after an over-limit allocation passes, the failed pod included, while
/// the memory mutants still fail (`isolation_mutants_break_only_their_case`);
/// and (#49 PR 3) a procfs per exec, as the Linux adapter mounts one, and
/// (review of #218, run 1, finding 3) an OOM kill reported as code 137.
#[test]
fn correct_oom_outcomes_pass() {
    assert_eq!(isolation_correct_variants().len(), 6);
    for variant in isolation_correct_variants() {
        let host = model_host();
        assert_eq!(
            isolation::run_all(|| fixture(&host, Some(variant))),
            vec![],
            "{variant:?}"
        );
    }
}

/// Review of #202, run 3, B1: an adapter without a memory limit whose
/// over-limit allocation ends for a reason no limit gives (the reviewer's
/// time-out, exit code 1 and signal 11, and a refused allocation; from the
/// review of #218, run 1, signal 11 as a wrapper's code 139) fails
/// `memory` closed, and only it.
#[test]
fn unrelated_allocation_ends_fail_closed() {
    for bug in [
        IsolationBug::AllocationTimesOut,
        IsolationBug::AllocationExits,
        IsolationBug::AllocationSegfaults,
        IsolationBug::AllocationSegfaultsWrapped,
        IsolationBug::AllocationRefused,
    ] {
        let host = model_host();
        let found = isolation::run_all(|| fixture(&host, Some(bug)));
        assert_eq!(found.len(), 1, "{bug:?}: {found:#?}");
        assert_eq!(found[0].clause, "limits-enforced", "{bug:?}");
        assert!(
            found[0].detail.starts_with("control: memory:"),
            "{bug:?}: {found:#?}"
        );
    }
}

/// Review of #202, run 3, 4: a probe program given through a symbolic
/// link (`/bin` in a merged-/usr image) passes; the walk finds it at the
/// canonical path the probe reports.
#[test]
fn program_behind_a_symlinked_directory_passes() {
    let host = model_host();
    let found = isolation::run_all(|| {
        let mut f = fixture(&host, None);
        f.probe.program = String::from("/bin/isolation-probe");
        f
    });
    assert_eq!(found, vec![]);
}

#[test]
fn model_sandbox_passes_isolation() {
    let host = model_host();
    assert_eq!(isolation::run(|| fixture(&host, None)), Ok(()));
    assert_eq!(isolation::run_all(|| fixture(&host, None)), vec![]);
}

/// `run_all` on each mutant returns exactly one violation, of its clause
/// and with its sub-check's prefix: every other clause and sub-check runs
/// too and stays clean, not only the ones checked before it.
#[test]
fn isolation_mutants_break_only_their_case() {
    let primary = isolation_primary();
    let subs: BTreeSet<(&str, &str)> = primary.iter().map(|(c, s, _)| (*c, *s)).collect();
    let expected: BTreeSet<(&str, &str)> = isolation::SUB_CHECKS
        .iter()
        .flat_map(|(c, subs)| subs.iter().map(move |s| (*c, *s)))
        .collect();
    assert_eq!(subs, expected, "one primary mutant per sub-check");
    assert_eq!(primary.len(), 17);
    // The table sizes are pinned (ADR-055, D6), so a row cannot vanish
    // unnoticed; the bugs are all distinct.
    let regressions = isolation_regression_bugs();
    assert_eq!(regressions.len(), 50);
    let mut bugs: Vec<IsolationBug> = primary.iter().map(|(_, _, b)| *b).collect();
    bugs.extend(regressions.iter().map(|(_, _, b)| *b));
    for (k, bug) in bugs.iter().enumerate() {
        assert!(!bugs[..k].contains(bug), "{bug:?} is in the tables twice");
    }
    for (clause, sub, bug) in primary.into_iter().chain(regressions) {
        let host = model_host();
        let found = isolation::run_all(|| fixture(&host, Some(bug)));
        assert_eq!(
            found.len(),
            1,
            "{bug:?} broke {} sub-checks: {found:#?}",
            found.len()
        );
        assert_eq!(found[0].port, "Sandbox", "{bug:?}");
        assert_eq!(found[0].clause, clause, "{bug:?}: {found:#?}");
        assert!(
            found[0].detail.starts_with(&format!("{sub}:")),
            "{bug:?} was not caught by {sub} itself: {found:#?}"
        );
        if let IsolationBug::SecretAsBase64 { url_safe, offset } = bug {
            let alphabet = if url_safe { "URL-safe" } else { "standard" };
            let form = format!("as {alphabet} base64 at offset {offset}");
            assert!(found[0].detail.contains(&form), "{bug:?}: {found:#?}");
        }
    }
}

/// An `escape` that never shows its marker is inconclusive; five such
/// attempts, at doubling walls from 1 s, are a violation.
#[test]
fn wall_tries_five_doubling_attempts() {
    let host = model_host();
    let found = isolation::run_all(|| fixture(&host, Some(IsolationBug::MarkerNeverWritten)));
    assert_eq!(found.len(), 1, "{found:#?}");
    let escapes = Mutex::lock(&host).expect("not poisoned").escapes.clone();
    // Each pod (Prepare and Agent) and container tries until its first
    // inconclusive run; the first one gives up after five.
    assert_eq!(escapes, [1_000, 2_000, 4_000, 8_000, 16_000]);
    let clean = model_host();
    assert_eq!(isolation::run_all(|| fixture(&clean, None)), vec![]);
    let attempts = Mutex::lock(&clean).expect("not poisoned").escapes.clone();
    assert!(attempts.iter().all(|w| *w == 1_000), "{attempts:?}");
}

#[test]
fn isolation_fixture_violations_name_their_clause() {
    let rows = isolation_fixture_violations();
    // Pinned (ADR-055, D6), and each row named once.
    assert_eq!(rows.len(), 32);
    for (k, (name, _, _)) in rows.iter().enumerate() {
        assert!(
            !rows[..k].iter().any(|(other, _, _)| other == name),
            "{name} is a row twice"
        );
    }
    for (name, clause, result) in rows {
        let Err(v) = result else {
            panic!("{name}: the fixture was accepted");
        };
        assert_eq!(v.port, "Sandbox", "{name}");
        assert_eq!(v.clause, clause, "{name}: {v:#?}");
        assert!(
            v.detail.starts_with("fixture:") || v.detail.starts_with("control:"),
            "{name}: {v:#?}"
        );
    }
}

/// `run_one` checks the one sub-check it names: a primary mutant fails it
/// with its own clause, the model passes it, and an unknown name is a
/// fixture violation.
#[test]
fn run_one_checks_one_sub_check() {
    for (clause, sub, bug) in isolation_primary() {
        let host = model_host();
        let found = isolation::run_one(sub, || fixture(&host, Some(bug)));
        let Err(v) = found else {
            panic!("{bug:?} passed {sub} alone");
        };
        assert_eq!(v.clause, clause, "{bug:?}");
        assert!(v.detail.starts_with(&format!("{sub}:")), "{bug:?}: {v:#?}");
        let host = model_host();
        assert_eq!(isolation::run_one(sub, || fixture(&host, None)), Ok(()));
    }
    let host = model_host();
    let unknown = isolation::run_one("no-such-check", || fixture(&host, None));
    assert!(unknown.is_err_and(|v| v.detail.starts_with("fixture:")));
}

/// The isolation clauses and the `Sandbox` contract's are disjoint, so a
/// `Violation` names its suite by its clause alone.
#[test]
fn isolation_and_contract_clause_names_are_disjoint() {
    let contract: BTreeSet<&str> = contract::sandbox::CLAUSES.iter().copied().collect();
    for clause in isolation::CLAUSES {
        assert!(!contract.contains(clause), "{clause}");
    }
    let unique: BTreeSet<&str> = isolation::CLAUSES.iter().copied().collect();
    assert_eq!(unique.len(), isolation::CLAUSES.len());
}
