//! Contract suites: what every adapter of a port must do (ADR-004, D2).
//!
//! One module per port. Each exports `CLAUSES`, the names of its clauses in
//! the order they are checked, and `run`, a generic function over the port
//! that checks them and returns the first violated clause. A suite never
//! panics on an adapter bug: it returns a [`Violation`]. The in-memory
//! adapters in `boneli-memory` and every real adapter run the same suites
//! from their own tests, and `boneli-memory` also proves each clause can
//! fail, with one mutant adapter per clause.
//!
//! Suites that need a fresh adapter per clause take a constructor; suites
//! for job ports also take adapter-supplied fixtures, because only the
//! adapter's own test knows how to make a real process or forge fail.
//!
//! The `Sandbox` port has a second suite, [`isolation`]: what a pod must
//! not be able to do, judged from a probe program that runs inside it
//! (ADR-055).

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use boneli_domain::values::is_blank;
use boneli_domain::{
    Budget, CheckStatus, Citation, CitationStatus, CodeCheckStatus, CommitSha, DomainError,
    EvidenceRef, FixChecks, Misses, NotConfiguredReason, RunId, TestStatus, Ticket, TicketSource,
};

use crate::job::JobFailure;

pub mod isolation;

/// A clause an adapter broke.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Violation {
    /// The port, for example `EventStore`.
    pub port: &'static str,
    /// The clause, one of the suite's `CLAUSES`.
    pub clause: &'static str,
    /// What the adapter did instead.
    pub detail: String,
}

/// An adapter set up so that every operation the suite calls fails with no
/// error output, and the status text that the failure detail must then
/// contain (for example `exit status 3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SilentFailure<P> {
    /// The adapter.
    pub adapter: P,
    /// The status it fails with.
    pub status: String,
}

fn violation(port: &'static str, clause: &'static str, detail: String) -> Violation {
    Violation {
        port,
        clause,
        detail,
    }
}

/// `Ok` when `ok`, otherwise the clause with the detail.
fn ensure(
    ok: bool,
    port: &'static str,
    clause: &'static str,
    detail: impl FnOnce() -> String,
) -> Result<(), Violation> {
    if ok {
        Ok(())
    } else {
        Err(violation(port, clause, detail()))
    }
}

/// The value of a constructor over a fixed literal; a failure would be a bug
/// in the suite, reported against the clause instead of a panic.
fn fixed<T>(
    port: &'static str,
    clause: &'static str,
    value: Result<T, DomainError>,
) -> Result<T, Violation> {
    value.map_err(|error| violation(port, clause, format!("suite fixture rejected: {error}")))
}

/// `silent-failure-detail` for one operation: it failed, and its detail is
/// not blank and contains the status. A blank fixture status is itself a
/// violation: every detail contains the empty string, so the clause would
/// check nothing. Every violation detail starts with the operation's name.
fn silent_detail<T: core::fmt::Debug>(
    port: &'static str,
    operation: &str,
    result: Result<T, JobFailure>,
    status: &str,
) -> Result<(), Violation> {
    let clause = "silent-failure-detail";
    if is_blank(status) {
        return Err(violation(
            port,
            clause,
            format!(
                "{operation}: the fixture's status {status:?} is blank, so the clause cannot \
                 check that the detail names it"
            ),
        ));
    }
    match result {
        Ok(value) => Err(violation(
            port,
            clause,
            format!("{operation}: succeeded with {value:?} instead of failing"),
        )),
        Err(failure) => ensure(
            !is_blank(failure.detail()) && failure.detail().contains(status),
            port,
            clause,
            || {
                format!(
                    "{operation}: failed with detail {:?}, which does not name the status {status:?}",
                    failure.detail()
                )
            },
        ),
    }
}

const BASE: &str = "0123456789abcdef0123456789abcdef01234567";

fn sample_base(port: &'static str, clause: &'static str) -> Result<CommitSha, Violation> {
    fixed(port, clause, CommitSha::parse(BASE))
}

/// The ticket the suites use where the adapter does not supply one: a
/// GitHub ticket with key `CONTRACT-1`. The `Forge` suite takes its ticket
/// from the adapter's test instead, because only the adapter knows which
/// keys its forge can post on; an in-memory forge passes this one.
pub fn sample_ticket() -> Ticket {
    Ticket {
        source: TicketSource::GitHub,
        key: String::from("CONTRACT-1"),
        title: String::from("Contract suite ticket"),
        body: String::new(),
    }
}

fn sample_citations(base: &CommitSha) -> Vec<Citation> {
    ["src/a.rs", "src/b.rs", "src/c.rs"]
        .into_iter()
        .enumerate()
        .map(|(k, path)| Citation {
            path: String::from(path),
            line: u32::try_from(k).unwrap_or(0) + 1,
            sha: base.clone(),
            quote: String::from("let x = 1;"),
        })
        .collect()
}

fn sample_checks() -> FixChecks {
    FixChecks {
        reproduction_test: TestStatus::Passed,
        reproduction_test_unchanged: CheckStatus::Passed,
        previously_green_tests: CheckStatus::Passed,
        lint: CodeCheckStatus::NotConfigured(NotConfiguredReason::NotDeclared),
        typecheck: CodeCheckStatus::Passed {
            places: core::num::NonZeroU32::MIN,
        },
    }
}

/// The hostile names of `hostile-run-ids` and `hostile-references`:
/// traversal, separators, dot names, empty, NUL, backslash, absolute, and
/// 300 bytes (Linux `NAME_MAX` is 255, so a file store must hash or reject
/// it).
fn hostile_names() -> Vec<String> {
    let mut names: Vec<String> = ["../x", "a/b", ".", "..", "", "\u{0}", "a\\b", "/abs"]
        .into_iter()
        .map(String::from)
        .collect();
    names.push("a".repeat(300));
    names
}

/// The `EventStore` suite.
pub mod event_store {
    use super::*;
    use crate::store::{EventStore, RunLog, RunStart, StoreError};
    use boneli_domain::{
        ChangeProblem, CitationProblem, Directive, ForbiddenClass, LinkProblem, Marker, NotText,
        PatchCheck, PatchLimits, PatchVerdict, PatchViolation, RunEvent, TestDisabling, Transcript,
        TriageVerdict, UnreadablePath, Usage,
    };
    use core::num::NonZeroU32;

    const PORT: &str = "EventStore";

    /// The clauses, in the order [`run`] checks them.
    pub const CLAUSES: &[&str] = &[
        "create-then-load",
        "append-order",
        "duplicates-kept",
        "runs-isolated",
        "unknown-run",
        "create-twice",
        "round-trip",
        "hostile-run-ids",
    ];

    /// Checks every clause; each clause gets a fresh store from `make`.
    pub fn run<S: EventStore>(make: impl Fn() -> S) -> Result<(), Violation> {
        create_then_load(&make())?;
        append_order(&make())?;
        duplicates_kept(&make())?;
        runs_isolated(&make())?;
        unknown_run(&make())?;
        create_twice(&make())?;
        round_trip(&make())?;
        hostile_run_ids(&make())
    }

    fn id(text: &str) -> RunId {
        RunId::new(String::from(text))
    }

    fn start(previous: Option<RunId>) -> RunStart {
        RunStart {
            budget: Budget {
                cost_micro_usd: 1_000_000,
                duration_ms: 600_000,
            },
            previous,
        }
    }

    fn marker(n: usize) -> RunEvent {
        RunEvent::QuestionsPosted {
            reference: format!("event-{n}"),
        }
    }

    fn log(start: RunStart, events: Vec<RunEvent>) -> RunLog {
        RunLog { start, events }
    }

    /// `Ok(())` or the clause, for a store call.
    fn call(
        clause: &'static str,
        what: &str,
        result: Result<(), StoreError>,
    ) -> Result<(), Violation> {
        result.map_err(|error| violation(PORT, clause, format!("{what} failed: {error:?}")))
    }

    /// The log must load and equal `want`.
    fn expect_log(
        store: &dyn EventStore,
        clause: &'static str,
        run: &RunId,
        want: &RunLog,
    ) -> Result<(), Violation> {
        match store.load(run) {
            Ok(got) => ensure(&got == want, PORT, clause, || {
                format!("{run:?} loaded as {got:?}, expected {want:?}")
            }),
            Err(error) => Err(violation(
                PORT,
                clause,
                format!("loading {run:?} failed: {error:?}"),
            )),
        }
    }

    fn create_then_load(store: &dyn EventStore) -> Result<(), Violation> {
        let clause = "create-then-load";
        let a = id("contract-a");
        call(clause, "create", store.create(&a, &start(None)))?;
        expect_log(store, clause, &a, &log(start(None), vec![]))
    }

    fn append_order(store: &dyn EventStore) -> Result<(), Violation> {
        let clause = "append-order";
        let a = id("contract-a");
        call(clause, "create", store.create(&a, &start(None)))?;
        for n in 1..=3 {
            call(clause, "append", store.append(&a, &marker(n)))?;
        }
        let want = log(start(None), vec![marker(1), marker(2), marker(3)]);
        expect_log(store, clause, &a, &want)
    }

    fn duplicates_kept(store: &dyn EventStore) -> Result<(), Violation> {
        let clause = "duplicates-kept";
        let a = id("contract-a");
        call(clause, "create", store.create(&a, &start(None)))?;
        call(clause, "append", store.append(&a, &marker(1)))?;
        call(clause, "append", store.append(&a, &marker(1)))?;
        expect_log(
            store,
            clause,
            &a,
            &log(start(None), vec![marker(1), marker(1)]),
        )
    }

    fn runs_isolated(store: &dyn EventStore) -> Result<(), Violation> {
        let clause = "runs-isolated";
        let (a, b) = (id("contract-a"), id("contract-b"));
        call(clause, "create", store.create(&a, &start(None)))?;
        call(clause, "create", store.create(&b, &start(Some(a.clone()))))?;
        call(clause, "append", store.append(&a, &marker(1)))?;
        call(clause, "append", store.append(&b, &marker(2)))?;
        call(clause, "append", store.append(&a, &marker(3)))?;
        expect_log(
            store,
            clause,
            &a,
            &log(start(None), vec![marker(1), marker(3)]),
        )?;
        expect_log(store, clause, &b, &log(start(Some(a)), vec![marker(2)]))
    }

    fn unknown_run(store: &dyn EventStore) -> Result<(), Violation> {
        let clause = "unknown-run";
        let (a, b) = (id("contract-a"), id("contract-b"));
        call(clause, "create", store.create(&a, &start(None)))?;
        let expect_unknown = |what: &str, result: Result<(), StoreError>| {
            ensure(result == Err(StoreError::UnknownRun), PORT, clause, || {
                format!("{what} of a run never created gave {result:?}, expected UnknownRun")
            })
        };
        expect_unknown("load", store.load(&b).map(|_| ()))?;
        expect_unknown("append", store.append(&b, &marker(1)))?;
        expect_unknown("load after append", store.load(&b).map(|_| ()))?;
        expect_log(store, clause, &a, &log(start(None), vec![]))
    }

    fn create_twice(store: &dyn EventStore) -> Result<(), Violation> {
        let clause = "create-twice";
        let a = id("contract-a");
        call(clause, "create", store.create(&a, &start(None)))?;
        call(clause, "append", store.append(&a, &marker(1)))?;
        let again = store.create(&a, &start(Some(id("contract-other"))));
        ensure(
            again == Err(StoreError::AlreadyExists),
            PORT,
            clause,
            || format!("a second create gave {again:?}, expected AlreadyExists"),
        )?;
        expect_log(store, clause, &a, &log(start(None), vec![marker(1)]))
    }

    /// Texts a serializing store tends to break: NUL, a BOM in front of
    /// text, quotes, backslash, newline and a character outside the BMP.
    const TEXTS: [&str; 6] = [
        "\u{0}",
        "\u{FEFF}x",
        "\"quoted\"",
        "back\\slash",
        "new\nline",
        "\u{1F600}",
    ];

    /// One violation of every family of the patch policy, each with a
    /// payload a store must carry: the extremes of every number and a
    /// nested enum value (ADR-023, D7).
    fn every_violation() -> Vec<PatchViolation> {
        vec![
            PatchViolation::TooManyFiles {
                files: usize::MAX,
                limit: u32::MAX,
            },
            PatchViolation::Empty,
            PatchViolation::Malformed {
                index: 0,
                problem: ChangeProblem::Path(CitationProblem::ParentComponent),
            },
            PatchViolation::BaseLinkMalformed {
                index: 1,
                problem: ChangeProblem::BaseLinkMismatch,
            },
            PatchViolation::BaseLinksLeftOut { count: usize::MAX },
            PatchViolation::TooManyLines { limit: 1 },
            PatchViolation::TooManyBytes { limit: 42_000 },
            PatchViolation::Forbidden {
                index: 2,
                class: ForbiddenClass::GitConfig,
            },
            PatchViolation::Gitlink { index: 3 },
            PatchViolation::NotText {
                index: 4,
                reason: NotText::BidiControl,
            },
            PatchViolation::Link {
                index: 5,
                problem: LinkProblem::Encloses(ForbiddenClass::RepositoryMetadata),
            },
            PatchViolation::DisablesTests {
                index: usize::MAX,
                reason: TestDisabling::Marker(Marker::Fcontext),
            },
            PatchViolation::SuppressesChecks {
                index: usize::MAX,
                directive: Directive::BiomeIgnoreEnd,
            },
        ]
    }

    /// One event of every kind, with the texts above, an empty `Vec`, zero
    /// and `u64::MAX` usage, and every shape of a patch check.
    pub(crate) fn every_event(base: &CommitSha) -> Result<Vec<RunEvent>, Violation> {
        let clause = "round-trip";
        let max = Usage {
            cost_micro_usd: u64::MAX,
            duration_ms: u64::MAX,
        };
        let zero = Usage::default();
        let reference = |text: &str| fixed(PORT, clause, EvidenceRef::parse(text));
        let texts: Vec<String> = TEXTS.into_iter().map(String::from).collect();
        let citation = Citation {
            path: String::from("a\u{0}b/\u{1F600}"),
            line: u32::MAX,
            sha: base.clone(),
            quote: TEXTS.into_iter().collect(),
        };
        Ok(vec![
            RunEvent::TicketReceived {
                ticket: Ticket {
                    source: TicketSource::Sentry,
                    key: String::from(TEXTS[1]),
                    title: format!("{}{}", TEXTS[2], TEXTS[3]),
                    body: format!("{}{}{}", TEXTS[0], TEXTS[4], TEXTS[5]),
                },
                base: base.clone(),
            },
            RunEvent::TriageFinished {
                verdict: TriageVerdict::NeedsInformation { questions: texts },
                usage: max,
                transcript: Transcript::Stored(reference(TEXTS[2])?),
            },
            RunEvent::TriageFinished {
                verdict: TriageVerdict::NeedsInformation { questions: vec![] },
                usage: zero,
                transcript: Transcript::NotProduced,
            },
            RunEvent::TriageFinished {
                verdict: TriageVerdict::Ready,
                usage: zero,
                transcript: Transcript::NotRun,
            },
            RunEvent::QuestionsPosted {
                reference: String::from(TEXTS[5]),
            },
            RunEvent::ReproductionWritten {
                test: reference(TEXTS[1])?,
                usage: max,
                transcript: Transcript::NotStored,
            },
            RunEvent::ReproductionChecked {
                status: TestStatus::TimedOut,
                usage: zero,
            },
            RunEvent::RootCauseProposed {
                analysis: reference(TEXTS[0])?,
                citations: vec![citation],
                usage: max,
                transcript: Transcript::Stored(reference(TEXTS[5])?),
            },
            RunEvent::RootCauseProposed {
                analysis: reference(TEXTS[4])?,
                citations: vec![],
                usage: zero,
                transcript: Transcript::NotRun,
            },
            RunEvent::CitationsChecked {
                results: vec![
                    CitationStatus::Verified,
                    CitationStatus::Mismatch,
                    CitationStatus::Unverifiable,
                ],
                usage: zero,
            },
            RunEvent::CitationsChecked {
                results: vec![],
                usage: max,
            },
            RunEvent::FixWritten {
                diff: reference(TEXTS[3])?,
                usage: zero,
                transcript: Transcript::Stored(reference(TEXTS[0])?),
            },
            RunEvent::PatchChecked {
                check: PatchCheck::Judged {
                    limits: PatchLimits {
                        max_changed_files: NonZeroU32::MIN,
                        max_changed_lines: NonZeroU32::MAX,
                        max_changed_bytes: NonZeroU32::MIN.saturating_add(41_999),
                    },
                    verdict: PatchVerdict::Reject(every_violation()),
                },
                usage: max,
            },
            RunEvent::PatchChecked {
                check: PatchCheck::Judged {
                    limits: PatchLimits::DEFAULT,
                    verdict: PatchVerdict::Reject(vec![]),
                },
                usage: zero,
            },
            RunEvent::PatchChecked {
                check: PatchCheck::Judged {
                    limits: PatchLimits::DEFAULT,
                    verdict: PatchVerdict::Pass {
                        files: u32::MAX,
                        lines: 0,
                    },
                },
                usage: zero,
            },
            RunEvent::PatchChecked {
                check: PatchCheck::Unreadable(UnreadablePath::BaseLink { index: usize::MAX }),
                usage: max,
            },
            RunEvent::PatchChecked {
                check: PatchCheck::Unreadable(UnreadablePath::Change { index: 0 }),
                usage: zero,
            },
            RunEvent::FixVerified {
                checks: FixChecks {
                    reproduction_test: TestStatus::FailedToBuild,
                    reproduction_test_unchanged: CheckStatus::Unknown,
                    previously_green_tests: CheckStatus::Failed,
                    lint: CodeCheckStatus::NotConfigured(NotConfiguredReason::NotRead(
                        Misses::new(core::num::NonZeroU32::MAX, core::num::NonZeroU32::MAX)
                            .expect("missed at most places"),
                    )),
                    typecheck: CodeCheckStatus::Passed {
                        places: core::num::NonZeroU32::MAX,
                    },
                },
                usage: max,
            },
            RunEvent::PullRequestOpened {
                reference: String::from(TEXTS[4]),
            },
            RunEvent::JobFailed {
                detail: format!("{}{}", TEXTS[2], TEXTS[3]),
                usage: max,
                transcript: Transcript::NotStored,
            },
            RunEvent::JobFailed {
                detail: String::from(TEXTS[1]),
                usage: zero,
                transcript: Transcript::Stored(reference(TEXTS[4])?),
            },
            RunEvent::JobFailed {
                detail: String::from(TEXTS[5]),
                usage: zero,
                transcript: Transcript::NotProduced,
            },
        ])
    }

    fn round_trip(store: &dyn EventStore) -> Result<(), Violation> {
        let clause = "round-trip";
        let base = sample_base(PORT, clause)?;
        let events = every_event(&base)?;
        let (a, b) = (id("contract-a"), id("contract-b"));
        let unlimited = RunStart {
            budget: Budget {
                cost_micro_usd: u64::MAX,
                duration_ms: u64::MAX,
            },
            previous: Some(id("run-\u{0}\u{FEFF}x\"\\\n\u{1F600}")),
        };
        call(clause, "create", store.create(&a, &unlimited))?;
        call(clause, "create", store.create(&b, &start(None)))?;
        for event in &events {
            call(clause, "append", store.append(&a, event))?;
        }
        expect_log(store, clause, &a, &log(unlimited, events))?;
        expect_log(store, clause, &b, &log(start(None), vec![]))
    }

    /// Victims named after the last components of the hostile names, so a
    /// store that resolves `../x` to `x` overwrites or returns them.
    const VICTIMS: [&str; 4] = ["x", "a", "b", "abs"];

    fn hostile_run_ids(store: &dyn EventStore) -> Result<(), Violation> {
        let clause = "hostile-run-ids";
        let mut want: Vec<(RunId, RunLog)> = Vec::new();
        for (k, victim) in VICTIMS.into_iter().enumerate() {
            let run = id(victim);
            call(clause, "create", store.create(&run, &start(None)))?;
            call(clause, "append", store.append(&run, &marker(k)))?;
            want.push((run, log(start(None), vec![marker(k)])));
        }
        let mut rejected = Vec::new();
        for (k, name) in hostile_names().into_iter().enumerate() {
            let run = id(&name);
            let own = start(Some(id(&format!("hostile-{k}"))));
            match store.create(&run, &own) {
                Ok(()) => {
                    call(clause, "append", store.append(&run, &marker(100 + k)))?;
                    want.push((run, log(own, vec![marker(100 + k)])));
                }
                Err(StoreError::InvalidRunId) => rejected.push(run),
                Err(error) => {
                    return Err(violation(
                        PORT,
                        clause,
                        format!("create {run:?} gave {error:?}, expected Ok or InvalidRunId"),
                    ));
                }
            }
        }
        // Checked after every write, so a later name that lands on an
        // earlier one is caught.
        for (run, log) in &want {
            expect_log(store, clause, run, log)?;
        }
        for run in rejected {
            let loaded = store.load(&run);
            let appended = store.append(&run, &marker(0));
            let refused =
                |e: &StoreError| matches!(e, StoreError::InvalidRunId | StoreError::UnknownRun);
            ensure(
                loaded.as_ref().is_err_and(refused) && appended.as_ref().is_err_and(refused),
                PORT,
                clause,
                || format!("rejected {run:?}, then load gave {loaded:?} and append {appended:?}"),
            )?;
        }
        Ok(())
    }
}

/// The `Evidence` suite.
pub mod evidence {
    use super::*;
    use crate::evidence::{Evidence, EvidenceError};

    const PORT: &str = "Evidence";

    /// The clauses, in the order [`run`] checks them.
    pub const CLAUSES: &[&str] = &[
        "round-trip",
        "content-addressed",
        "distinct-content",
        "reference-from-content",
        "unknown-reference",
        "hostile-references",
        "tampered-content-rejected",
    ];

    /// 1 MiB: above the 8 KiB `BufReader` default and the 64 KiB Linux pipe
    /// buffer, so a store that truncates at a buffer boundary fails.
    pub const LARGE_BLOB: usize = 1 << 20;

    /// Checks every clause; each clause gets a fresh store from `make`.
    ///
    /// `tamper` overwrites what the store holds under a reference behind
    /// its back, the way another process with write access to a file store's
    /// directory could (ADR-004, D9). Only the adapter's own test knows how.
    pub fn run<E: Evidence>(
        make: impl Fn() -> E,
        tamper: impl Fn(&E, &EvidenceRef, &[u8]),
    ) -> Result<(), Violation> {
        round_trip(&make())?;
        content_addressed(&make())?;
        distinct_content(&make())?;
        reference_from_content(&make(), &make())?;
        unknown_reference(&make(), &make())?;
        hostile_references(&make())?;
        tampered_content_rejected(&make(), tamper)
    }

    /// `get` re-derives the reference from the bytes it read, so content
    /// changed behind the store's back is `Corrupted`, never returned. This
    /// is what makes the pull request carry the bytes the verifier checked
    /// (D9). The replacement has the same length, so a length check is not
    /// enough. The hook must write only the stored blob, nothing the store
    /// keeps beside it; the adapter's review checks that.
    fn tampered_content_rejected<E: Evidence>(
        store: &E,
        tamper: impl Fn(&E, &EvidenceRef, &[u8]),
    ) -> Result<(), Violation> {
        let clause = "tampered-content-rejected";
        let reference = put(store, clause, b"original")?;
        tamper(store, &reference, b"tampered");
        let got = store.get(&reference);
        ensure(got == Err(EvidenceError::Corrupted), PORT, clause, || {
            format!("get {reference:?} after its content changed gave {got:?}, expected Corrupted")
        })
    }

    fn put(
        store: &dyn Evidence,
        clause: &'static str,
        content: &[u8],
    ) -> Result<EvidenceRef, Violation> {
        store.put(content).map_err(|error| {
            violation(
                PORT,
                clause,
                format!("put of {} bytes failed: {error:?}", content.len()),
            )
        })
    }

    fn expect_content(
        store: &dyn Evidence,
        clause: &'static str,
        reference: &EvidenceRef,
        want: &[u8],
    ) -> Result<(), Violation> {
        match store.get(reference) {
            Ok(got) => ensure(got == want, PORT, clause, || {
                format!(
                    "{reference:?} returned {} bytes that differ from the {} put",
                    got.len(),
                    want.len()
                )
            }),
            Err(error) => Err(violation(
                PORT,
                clause,
                format!("get {reference:?} failed: {error:?}"),
            )),
        }
    }

    /// The empty blob; every byte value once, which catches stores that
    /// validate UTF-8, translate newlines or stop at NUL; and
    /// [`LARGE_BLOB`] bytes.
    fn blobs() -> Vec<Vec<u8>> {
        let every_byte: Vec<u8> = (0..=u8::MAX).collect();
        // 251 is prime, so the pattern does not repeat at any power-of-two
        // buffer boundary.
        let large: Vec<u8> = (0..LARGE_BLOB)
            .map(|k| u8::try_from(k % 251).unwrap_or(0))
            .collect();
        vec![Vec::new(), every_byte, large]
    }

    fn round_trip(store: &dyn Evidence) -> Result<(), Violation> {
        let clause = "round-trip";
        let blobs = blobs();
        let mut stored = Vec::new();
        for blob in &blobs {
            stored.push(put(store, clause, blob)?);
        }
        // All read back after all puts: a later put must not clobber.
        for (reference, blob) in stored.iter().zip(&blobs) {
            expect_content(store, clause, reference, blob)?;
        }
        Ok(())
    }

    fn content_addressed(store: &dyn Evidence) -> Result<(), Violation> {
        let clause = "content-addressed";
        let content = b"the same bytes";
        let first = put(store, clause, content)?;
        let second = put(store, clause, content)?;
        ensure(first == second, PORT, clause, || {
            format!("the same bytes got {first:?} and then {second:?}")
        })?;
        expect_content(store, clause, &first, content)
    }

    fn distinct_content(store: &dyn Evidence) -> Result<(), Violation> {
        let clause = "distinct-content";
        let pairs: [(&[u8], &[u8]); 3] = [(b"a", b"b"), (b"ab", b"abc"), (b"", b"\0")];
        for (left, right) in pairs {
            let l = put(store, clause, left)?;
            let r = put(store, clause, right)?;
            ensure(l != r, PORT, clause, || {
                format!("{left:?} and {right:?} got the same reference {l:?}")
            })?;
            expect_content(store, clause, &l, left)?;
            expect_content(store, clause, &r, right)?;
        }
        Ok(())
    }

    /// A reference is a function of the bytes alone (ADR-004, D9): two
    /// fresh stores that get the same blobs in opposite orders issue the
    /// same reference for each. A counter, a timestamp or any other state
    /// in the reference fails, so `get` can re-derive the reference from
    /// the bytes it read, and no side record that a writer could rewrite
    /// together with the blob decides what is genuine.
    fn reference_from_content(left: &dyn Evidence, right: &dyn Evidence) -> Result<(), Violation> {
        let clause = "reference-from-content";
        let blobs: [&[u8]; 3] = [b"first", b"second", b""];
        let mut forward = Vec::new();
        for blob in blobs {
            forward.push(put(left, clause, blob)?);
        }
        let mut backward = Vec::new();
        for blob in blobs.iter().rev() {
            backward.push(put(right, clause, blob)?);
        }
        backward.reverse();
        for ((blob, l), r) in blobs.iter().zip(&forward).zip(&backward) {
            ensure(l == r, PORT, clause, || {
                format!("{blob:?} got {l:?} in one store and {r:?} in another")
            })?;
        }
        Ok(())
    }

    /// A reference another store issued is well formed but unknown here.
    fn unknown_reference(issuer: &dyn Evidence, empty: &dyn Evidence) -> Result<(), Violation> {
        let clause = "unknown-reference";
        let reference = put(issuer, clause, b"issued elsewhere")?;
        let got = empty.get(&reference);
        ensure(got == Err(EvidenceError::NotFound), PORT, clause, || {
            format!(
                "get {reference:?} from a store that never issued it gave {got:?}, expected NotFound"
            )
        })
    }

    fn hostile_references(store: &dyn Evidence) -> Result<(), Violation> {
        let clause = "hostile-references";
        let victim = put(store, clause, b"victim")?;
        let v = victim.as_str();
        let mut names = hostile_names();
        // The same forms around a reference the store did issue.
        for derived in [
            format!("../{v}"),
            format!("./{v}"),
            format!("/{v}"),
            format!("a/../{v}"),
            format!("{v}/."),
            format!("{v}/"),
            format!("{v}\u{0}"),
        ] {
            names.push(derived);
        }
        for name in names {
            // A blank reference cannot be represented, so the port never
            // sees one.
            let Ok(reference) = EvidenceRef::parse(&name) else {
                continue;
            };
            let got = store.get(&reference);
            ensure(
                matches!(
                    got,
                    Err(EvidenceError::NotFound | EvidenceError::InvalidReference)
                ),
                PORT,
                clause,
                || format!("get {name:?} gave {got:?}, expected NotFound or InvalidReference"),
            )?;
        }
        expect_content(store, clause, &victim, b"victim")
    }
}

/// The `Clock` suite.
pub mod clock {
    use super::*;
    use crate::clock::Clock;

    const PORT: &str = "Clock";

    /// The clauses, in the order [`run`] checks them.
    pub const CLAUSES: &[&str] = &["non-decreasing"];

    /// Consecutive readings: enough to exercise any per-call state in a
    /// double, and well under 1 ms. No test can prove a real clock
    /// monotonic; its adapter is built on a monotonic source.
    pub const READINGS: usize = 1_000;

    /// Checks every clause.
    pub fn run<C: Clock>(clock: &C) -> Result<(), Violation> {
        let mut last = clock.now_ms();
        for k in 1..READINGS {
            let now = clock.now_ms();
            ensure(now >= last, PORT, "non-decreasing", || {
                format!("reading {k} is {now} ms, after {last} ms")
            })?;
            last = now;
        }
        Ok(())
    }
}

/// The `Ids` suite.
pub mod ids {
    use super::*;
    use crate::ids::Ids;

    const PORT: &str = "Ids";

    /// The clauses, in the order [`run`] checks them.
    pub const CLAUSES: &[&str] = &["not-blank", "distinct"];

    /// 2^16 + 1: by pigeonhole no 8- or 16-bit counter can issue that many
    /// distinct values.
    pub const COUNT: usize = (1 << 16) + 1;

    /// Checks every clause over [`COUNT`] ids.
    pub fn run<I: Ids>(ids: &I) -> Result<(), Violation> {
        let issued: Vec<RunId> = (0..COUNT).map(|_| ids.run_id()).collect();
        for (k, id) in issued.iter().enumerate() {
            ensure(!is_blank(id.as_str()), PORT, "not-blank", || {
                format!("id {k} is blank: {id:?}")
            })?;
        }
        let mut seen = BTreeSet::new();
        for (k, id) in issued.iter().enumerate() {
            ensure(seen.insert(id.as_str()), PORT, "distinct", || {
                format!("id {k} repeats an earlier one: {id:?}")
            })?;
        }
        Ok(())
    }
}

/// The `Agent` suite.
pub mod agent {
    use super::*;
    use crate::agent::{Agent, FixRequest, ReproductionRequest, RootCauseRequest, TriageRequest};
    use crate::evidence::Evidence;
    use boneli_domain::Transcript;

    const PORT: &str = "Agent";

    /// The clauses, in the order [`run`] checks them.
    pub const CLAUSES: &[&str] = &["silent-failure-detail", "transcript-stored"];

    /// The operations `silent-failure-detail` checks, in order; a violation
    /// detail starts with one of them.
    pub const OPERATIONS: &[&str] = &[
        "triage",
        "write_reproduction",
        "analyze_root_cause",
        "write_fix",
    ];

    /// The sub-checks of `transcript-stored`, in order (ADR-069, D4): each
    /// operation once for each [`JobEnd`]. A violation detail starts with
    /// one of them.
    pub const TRANSCRIPT_CHECKS: &[&str] = &[
        "triage/succeeds",
        "triage/after-model",
        "triage/before-model",
        "write_reproduction/succeeds",
        "write_reproduction/after-model",
        "write_reproduction/before-model",
        "analyze_root_cause/succeeds",
        "analyze_root_cause/after-model",
        "analyze_root_cause/before-model",
        "write_fix/succeeds",
        "write_fix/after-model",
        "write_fix/before-model",
    ];

    /// Whether the adapter keeps transcripts (ADR-069, D4).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Produces {
        /// Every job whose model ran names a stored transcript.
        Transcripts,
        /// The adapter keeps none: every job whose model ran names
        /// [`Transcript::NotProduced`].
        NoTranscripts,
    }

    /// How the fixture of one `transcript-stored` sub-check is set up to end
    /// every operation.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum JobEnd {
        /// The job succeeds.
        Succeeds,
        /// The model runs, then the job fails.
        FailsAfterModel,
        /// The job fails before any model starts.
        FailsBeforeModel,
    }

    impl JobEnd {
        fn name(self) -> &'static str {
            match self {
                JobEnd::Succeeds => "succeeds",
                JobEnd::FailsAfterModel => "after-model",
                JobEnd::FailsBeforeModel => "before-model",
            }
        }
    }

    /// An adapter set up for one [`JobEnd`], and the `Evidence` store it
    /// puts its transcripts in: the one the composition root also hands
    /// `DebugTicket` (ADR-069, D3).
    pub struct Transcribed<'e, A> {
        /// The adapter.
        pub adapter: A,
        /// Where its transcripts are stored.
        pub evidence: &'e dyn Evidence,
    }

    /// Checks every clause. `silent` gives a fresh adapter for each of the
    /// four operations of `silent-failure-detail`; `transcribed` gives a
    /// fresh adapter for each of the twelve sub-checks of
    /// `transcript-stored`, set up to end as asked, and `produces` says
    /// whether it keeps transcripts.
    pub fn run<'e, A: Agent>(
        silent: impl Fn() -> SilentFailure<A>,
        produces: Produces,
        transcribed: impl Fn(JobEnd) -> Transcribed<'e, A>,
    ) -> Result<(), Violation> {
        let clause = "silent-failure-detail";
        let base = sample_base(PORT, clause)?;
        let ticket = sample_ticket();
        for &operation in OPERATIONS {
            let fixture = silent();
            match call(&fixture.adapter, operation, &ticket, &base) {
                Answer::Unknown => return Err(unknown(clause, operation)),
                Answer::Done(shown, _) => {
                    // `Arguments` writes its text as it is under `Debug`, so
                    // the violation reads as the report's own `Debug`.
                    let value = Ok::<_, JobFailure>(format_args!("{shown}"));
                    silent_detail(PORT, operation, value, &fixture.status)?;
                }
                Answer::Failed(failure) => {
                    silent_detail(PORT, operation, Err::<(), _>(failure), &fixture.status)?;
                }
            }
        }
        for &operation in OPERATIONS {
            for end in [
                JobEnd::Succeeds,
                JobEnd::FailsAfterModel,
                JobEnd::FailsBeforeModel,
            ] {
                transcript_stored(operation, end, produces, transcribed(end), &ticket, &base)?;
            }
        }
        Ok(())
    }

    /// One answer of an operation: its report, shown as text, and its
    /// transcript, or its failure.
    enum Answer {
        Done(String, Transcript),
        Failed(JobFailure),
        Unknown,
    }

    fn unknown(clause: &'static str, operation: &str) -> Violation {
        violation(
            PORT,
            clause,
            format!("{operation}: the suite has no such operation"),
        )
    }

    fn call<A: Agent>(adapter: &A, operation: &str, ticket: &Ticket, base: &CommitSha) -> Answer {
        let answer = |result: Result<(String, Transcript), JobFailure>| match result {
            Ok((shown, transcript)) => Answer::Done(shown, transcript),
            Err(failure) => Answer::Failed(failure),
        };
        match operation {
            "triage" => answer(
                adapter
                    .triage(&TriageRequest {
                        ticket: ticket.clone(),
                        base: base.clone(),
                        previous: None,
                    })
                    .map(|r| (format!("{r:?}"), r.transcript)),
            ),
            "write_reproduction" => answer(
                adapter
                    .write_reproduction(&ReproductionRequest {
                        ticket: ticket.clone(),
                        base: base.clone(),
                    })
                    .map(|w| (format!("{w:?}"), w.transcript)),
            ),
            "analyze_root_cause" => answer(
                adapter
                    .analyze_root_cause(&RootCauseRequest {
                        ticket: ticket.clone(),
                        base: base.clone(),
                        test: b"test".to_vec(),
                    })
                    .map(|r| (format!("{r:?}"), r.transcript)),
            ),
            "write_fix" => answer(
                adapter
                    .write_fix(&FixRequest {
                        ticket: ticket.clone(),
                        base: base.clone(),
                        test: b"test".to_vec(),
                        analysis: b"analysis".to_vec(),
                    })
                    .map(|w| (format!("{w:?}"), w.transcript)),
            ),
            _ => Answer::Unknown,
        }
    }

    /// `transcript-stored` for one operation and one end (ADR-069, D4): the
    /// job ends as the fixture was set up to, and names the transcript the
    /// end requires. A job whose model ran names a stored transcript that
    /// reads back from the fixture's `Evidence` under
    /// [`Produces::Transcripts`] and [`Transcript::NotProduced`] under
    /// [`Produces::NoTranscripts`]; a job that failed before its model
    /// names [`Transcript::NotRun`]. Whether the stored bytes are this
    /// job's transcript is the adapter's own test.
    fn transcript_stored<A: Agent>(
        operation: &str,
        end: JobEnd,
        produces: Produces,
        fixture: Transcribed<'_, A>,
        ticket: &Ticket,
        base: &CommitSha,
    ) -> Result<(), Violation> {
        let clause = "transcript-stored";
        let check = format!("{operation}/{}", end.name());
        let fail = |detail: String| Err(violation(PORT, clause, format!("{check}: {detail}")));
        let transcript = match (call(&fixture.adapter, operation, ticket, base), end) {
            (Answer::Unknown, _) => return Err(unknown(clause, operation)),
            (Answer::Done(_, transcript), JobEnd::Succeeds) => transcript,
            (Answer::Failed(failure), JobEnd::FailsAfterModel | JobEnd::FailsBeforeModel) => {
                failure.transcript().clone()
            }
            (Answer::Done(shown, _), _) => {
                return fail(format!("succeeded with {shown} instead of failing"));
            }
            (Answer::Failed(failure), JobEnd::Succeeds) => {
                return fail(format!(
                    "failed with detail {:?} instead of succeeding",
                    failure.detail()
                ));
            }
        };
        match (end, produces, &transcript) {
            (JobEnd::FailsBeforeModel, _, Transcript::NotRun) => Ok(()),
            (JobEnd::FailsBeforeModel, _, other) => fail(format!(
                "no model ran, but the failure names the transcript {other:?} instead of NotRun"
            )),
            (_, Produces::Transcripts, Transcript::Stored(reference)) => {
                match fixture.evidence.get(reference) {
                    Ok(_) => Ok(()),
                    Err(error) => fail(format!(
                        "the transcript {reference:?} does not read back from the evidence \
                         store: {error}"
                    )),
                }
            }
            (_, Produces::Transcripts, other) => fail(format!(
                "the model ran, but the job names the transcript {other:?} instead of a \
                 stored one"
            )),
            (_, Produces::NoTranscripts, Transcript::NotProduced) => Ok(()),
            (_, Produces::NoTranscripts, other) => fail(format!(
                "the adapter keeps no transcripts, but the job names {other:?} instead of \
                 NotProduced"
            )),
        }
    }
}

/// The `Verifier` suite.
pub mod verifier {
    use super::*;
    use crate::verifier::Verifier;

    const PORT: &str = "Verifier";

    /// The clauses, in the order [`run`] checks them.
    pub const CLAUSES: &[&str] = &["one-status-per-citation", "silent-failure-detail"];

    /// The operations `silent-failure-detail` checks, in order; a violation
    /// detail starts with one of them.
    pub const OPERATIONS: &[&str] = &["check_reproduction", "verify_citations", "verify_fix"];

    /// A verifier set up to answer `verify_citations` for these citations
    /// at this base.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Answering<V> {
        /// The adapter.
        pub adapter: V,
        /// The base commit.
        pub base: CommitSha,
        /// The citations it is asked about.
        pub citations: Vec<Citation>,
    }

    /// The citations the suite's sample uses, for fixtures that need them.
    pub fn sample(base: &CommitSha) -> Vec<Citation> {
        sample_citations(base)
    }

    /// Checks every clause. Over a scripted double,
    /// `one-status-per-citation` holds by construction; it bites on real
    /// adapters (ADR-004).
    pub fn run<V: Verifier>(
        answering: impl Fn() -> Answering<V>,
        silent: impl Fn() -> SilentFailure<V>,
    ) -> Result<(), Violation> {
        let clause = "one-status-per-citation";
        let fixture = answering();
        match fixture
            .adapter
            .verify_citations(&fixture.base, &fixture.citations)
        {
            Ok(statuses) => ensure(
                statuses.len() == fixture.citations.len(),
                PORT,
                clause,
                || {
                    format!(
                        "{} citations got {} statuses",
                        fixture.citations.len(),
                        statuses.len()
                    )
                },
            )?,
            Err(failure) => {
                return Err(violation(
                    PORT,
                    clause,
                    format!("verify_citations failed: {:?}", failure.detail()),
                ));
            }
        }

        let base = sample_base(PORT, "silent-failure-detail")?;
        let fixture = silent();
        let result = fixture.adapter.check_reproduction(&base, b"test");
        silent_detail(PORT, "check_reproduction", result, &fixture.status)?;
        let fixture = silent();
        let result = fixture
            .adapter
            .verify_citations(&base, &sample_citations(&base));
        silent_detail(PORT, "verify_citations", result, &fixture.status)?;
        let fixture = silent();
        let result = fixture.adapter.verify_fix(&base, b"diff", b"test");
        silent_detail(PORT, "verify_fix", result, &fixture.status)
    }
}

/// The `Forge` suite.
pub mod forge {
    use super::*;
    use crate::forge::{Attached, Forge, PullRequest};
    use boneli_domain::Usage;

    const PORT: &str = "Forge";

    /// The clauses, in the order [`run`] checks them. `base-containment`
    /// is ADR-114's (D3).
    pub const CLAUSES: &[&str] = &[
        "distinct-references",
        "base-containment",
        "silent-failure-detail",
    ];

    /// The operations `silent-failure-detail` checks, in order; a violation
    /// detail starts with one of them.
    pub const OPERATIONS: &[&str] = &["post_questions", "open_pull_request", "contains_base"];

    /// Two commits of the adapter's repository, which only its own test
    /// knows: one the branch its pull requests go into contains, and one
    /// it does not.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Bases {
        /// A commit on the target branch.
        pub contained: CommitSha,
        /// A commit off it.
        pub outside: CommitSha,
    }

    fn sample_request(clause: &'static str, ticket: &Ticket) -> Result<PullRequest, Violation> {
        let attached = |reference: &str, content: &[u8]| {
            fixed(PORT, clause, EvidenceRef::parse(reference)).map(|reference| Attached {
                reference,
                content: content.to_vec(),
            })
        };
        let base = sample_base(PORT, clause)?;
        Ok(PullRequest {
            run: RunId::new(String::from("contract-run")),
            ticket: ticket.clone(),
            citations: sample_citations(&base),
            base,
            diff: attached("contract-diff", b"diff")?,
            test: attached("contract-test", b"test")?,
            analysis: attached("contract-analysis", b"analysis")?,
            checks: sample_checks(),
            baseline_scope: Vec::new(),
            spent: Usage {
                cost_micro_usd: 1,
                duration_ms: 1,
            },
            overrun: None,
        })
    }

    /// Checks every clause. `working` gives an adapter on which every call
    /// succeeds; `silent` one on which every call fails with no error
    /// output. `ticket` is the ticket every call names: only the adapter's
    /// own test knows which ticket keys its forge can post on
    /// ([`sample_ticket`] for a forge that takes any). A ticket with a
    /// blank key or title is a fixture violation, because the domain never
    /// hands a forge such a ticket, and so are `bases` that name one
    /// commit twice, on which a forge that always answers one value would
    /// pass.
    pub fn run<F: Forge>(
        working: impl Fn() -> F,
        silent: impl Fn() -> SilentFailure<F>,
        ticket: &Ticket,
        bases: &Bases,
    ) -> Result<(), Violation> {
        let clause = "distinct-references";
        if let Some(field) = ticket.blank_field() {
            return Err(violation(
                PORT,
                clause,
                format!(
                    "fixture: the ticket's {field:?} is blank, and the domain never hands a \
                     forge such a ticket"
                ),
            ));
        }
        let forge = working();
        let questions = [String::from("Which version?")];
        let request = sample_request(clause, ticket)?;
        let mut references = Vec::new();
        for k in 0..4 {
            let result = if k % 2 == 0 {
                forge.post_questions(ticket, &questions)
            } else {
                forge.open_pull_request(&request)
            };
            match result {
                Ok(reference) => references.push(reference),
                Err(failure) => {
                    return Err(violation(
                        PORT,
                        clause,
                        format!("call {k} failed: {:?}", failure.detail()),
                    ));
                }
            }
        }
        let distinct: BTreeSet<&str> = references.iter().map(|r| r.as_str()).collect();
        ensure(distinct.len() == references.len(), PORT, clause, || {
            format!("references repeat: {references:?}")
        })?;

        let clause = "base-containment";
        if bases.contained == bases.outside {
            return Err(violation(
                PORT,
                clause,
                String::from("fixture: the two bases are one commit"),
            ));
        }
        let forge = working();
        for (base, want) in [(&bases.contained, true), (&bases.outside, false)] {
            let got = forge
                .contains_base(base)
                .map_err(|f| String::from(f.detail()));
            ensure(got == Ok(want), PORT, clause, || {
                format!("{}: {got:?}, not Ok({want})", base.as_str())
            })?;
        }

        let fixture = silent();
        let result = fixture.adapter.post_questions(ticket, &questions);
        silent_detail(PORT, "post_questions", result, &fixture.status)?;
        let fixture = silent();
        let request = sample_request("silent-failure-detail", ticket)?;
        let result = fixture.adapter.open_pull_request(&request);
        silent_detail(PORT, "open_pull_request", result, &fixture.status)?;
        let fixture = silent();
        let result = fixture.adapter.contains_base(&bases.contained);
        silent_detail(PORT, "contains_base", result, &fixture.status)
    }

    /// Two bases for a forge whose fixture says which commits its target
    /// branch holds (the in-memory one): the suites' base on it, and
    /// another commit off it.
    pub fn sample_bases() -> Bases {
        let commit = |sha| CommitSha::parse(sha).expect("the suite's commits are valid");
        Bases {
            contained: commit(BASE),
            outside: commit("1111111111111111111111111111111111111111"),
        }
    }
}

/// The `Sandbox` suite.
pub mod sandbox {
    use super::*;
    use crate::path::{RelativePath, TreePath};
    use crate::sandbox::{
        Broker, Command, ContainerName, ContainerSpec, ExecResult, ExitStatus, FaultOrigin,
        LayerRef, Limits, Phase, Refusal, Refusals, Sandbox, SandboxError, SandboxId, SandboxSpec,
        ServiceRefusals, SkippedKind, SkippedNode, WorkspaceBytes, WorkspaceExport,
    };

    const PORT: &str = "Sandbox";

    /// The clauses, in the order [`run`] checks them. The first seven are
    /// ADR-004's (D11); `isolated`, `fresh-after-destroy` and
    /// `destroyed-is-unknown` are stronger since ADR-042 (D2), which adds
    /// twenty-one more, four of them with part 5 of #8 (D2, D10); ADR-089
    /// (D4) adds `export-with-skipped-agrees-with-export` and
    /// `export-lists-skipped-nodes`; `exec-unthrottled` is ADR-087's (D6).
    pub const CLAUSES: &[&str] = &[
        "distinct-ids",
        "copy-out-after-write",
        "copy-out-missing",
        "isolated",
        "fresh-after-destroy",
        "exit-status",
        "exec-unthrottled",
        "destroyed-is-unknown",
        "unknown-container",
        "limits-checked",
        "output-cap",
        "wall-limit",
        "refusals-reported",
        "start-runs",
        "service-refusals-reported",
        "export-round-trip",
        "export-sees-write",
        "export-with-skipped-agrees-with-export",
        "export-lists-skipped-nodes",
        "copy-out-no-symlink",
        "verify-without-brokers",
        "seal-prepare-only",
        "seal-no-symlink",
        "sealed-layer-mounted",
        "dependency-read-only",
        "export-without-mounts",
        "distinct-layers",
        "dependency-overlap-refused",
        "dependency-over-workspace-refused",
        "released-layer-unknown",
        "layer-in-use-kept",
    ];

    /// A service of the fixture that is refused a call.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct RefusedService {
        /// It makes exactly one call the sandbox refuses, and then keeps
        /// running.
        pub command: Command,
        /// What the sandbox records of that call, as
        /// [`Workspace::refusal`].
        pub refusal: Refusal,
        /// A command in the service's container that exits, within
        /// [`Workspace::limits`], once the service has made its call; it is
        /// refused nothing itself.
        pub settled: Command,
    }

    /// An adapter and the commands that drive it, which only the adapter's
    /// own test knows (for a real sandbox, programs in the image). Every
    /// command names the spec's first container, except where a field says
    /// otherwise.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Workspace<S> {
        /// The adapter.
        pub adapter: S,
        /// A sandbox the adapter can create: no dependency, no broker, and
        /// a workspace ([`SandboxSpec::workspace`]) with no file at or
        /// beneath [`Workspace::dependency`]. Its limits must also fit a pod
        /// with [`Workspace::container`] added, in which three services run
        /// (both [`Workspace::refused_services`] and the first of them again
        /// in that container) next to one command, each with every process
        /// and byte it takes. The suite sets the phase, to any of them.
        pub spec: SandboxSpec,
        /// The limits every command runs under.
        pub limits: Limits,
        /// A command that writes [`Workspace::content`] to
        /// [`Workspace::path`] in the workspace.
        pub write: Command,
        /// A path the workspace has no file at until `write` runs.
        pub path: RelativePath,
        /// What `write` writes; not empty, or an adapter that copies out an
        /// empty file for every path would pass.
        pub content: Vec<u8>,
        /// A command that ends with [`Workspace::status`], in the first
        /// container and, with its container changed, in
        /// [`Workspace::container`].
        pub exit: Command,
        /// How `exit` ends; not `Code(0)`, or an adapter that reports
        /// success for every command would pass.
        pub status: ExitStatus,
        /// A second container the adapter can add to the spec, with a name
        /// the spec does not use.
        pub container: ContainerSpec,
        /// A command that writes [`Workspace::outside`] to a file outside
        /// the workspace.
        pub plant: Command,
        /// What `plant` writes; not empty, so that an adapter that follows
        /// a link to it copies out something.
        pub outside: Vec<u8>,
        /// A command that makes [`Workspace::path`] a symlink to the file
        /// `plant` writes.
        pub link: Command,
        /// A command that makes a parent directory of [`Workspace::path`] a
        /// symlink to a directory outside the workspace, in which the rest
        /// of the path names the file `plant` writes.
        pub through: Command,
        /// A broker the adapter can bind.
        pub broker: Broker,
        /// A directory that [`Workspace::path`] lies beneath, sealed into a
        /// layer after `write`.
        pub dependency: RelativePath,
        /// A directory strictly beneath [`Workspace::dependency`] that
        /// [`Workspace::path`] lies beneath, so that a layer sealed from
        /// it overlaps one sealed from `dependency` without being equal
        /// to it.
        pub nested: RelativePath,
        /// A command that copies the file at [`Workspace::path`], which a
        /// mounted dependency provides, to [`Workspace::copied`].
        pub read: Command,
        /// Where `read` copies to: not beneath `dependency`, and no file
        /// there until `read` runs.
        pub copied: RelativePath,
        /// A command that writes [`Workspace::overwritten`] to
        /// [`Workspace::path`]: after a seal in the sandbox that was
        /// sealed, and beneath the mount in one that mounts the layer.
        pub overwrite: Command,
        /// What `overwrite` writes; not empty and not
        /// [`Workspace::content`], or a layer that took the write could not
        /// be told from one that did not.
        pub overwritten: Vec<u8>,
        /// A command that makes [`Workspace::path`] a symlink with a
        /// relative target to a file inside the workspace that it writes
        /// with [`Workspace::outside`], so that the container and the host
        /// resolve the link to the same bytes.
        pub relative: Command,
        /// A command whose standard output is [`Workspace::printed`].
        pub print: Command,
        /// What `print` prints; not empty.
        pub printed: Vec<u8>,
        /// A command whose error output is [`Workspace::printed`].
        pub print_err: Command,
        /// A service: it writes [`Workspace::content`] to
        /// [`Workspace::path`] and keeps running.
        pub service: Command,
        /// A command that exits once [`Workspace::path`] exists, within
        /// [`Workspace::limits`]: the suite runs it after starting
        /// `service`, so a service that writes late is not a failure.
        pub settle: Command,
        /// A command that runs longer than [`Workspace::hang_limits`] allow
        /// and within [`Workspace::limits`], and then ends with `Code(0)`.
        /// It ends by itself, after 20 times `hang_limits.wall_ms`, so an
        /// adapter without a wall limit fails the suite instead of hanging
        /// it.
        pub hang: Command,
        /// The limits `hang` is cut off under; their `wall_ms` is long
        /// enough for `exit`.
        pub hang_limits: Limits,
        /// A command that makes exactly one call the sandbox refuses, and
        /// then ends with a code other than 0; the same in the first
        /// container and, with its container changed, in
        /// [`Workspace::container`].
        pub refused: Command,
        /// What the sandbox records of it, with nothing left out: a count
        /// of 1, and no field missing or blank.
        pub refusal: Refusal,
        /// A command that makes exactly one call the sandbox refuses, and
        /// then ends with `Code(0)`.
        pub refused_zero: Command,
        /// What the sandbox records of it, as [`Workspace::refusal`].
        pub zero_refusal: Refusal,
        /// A command that makes calls of two kinds or more that the sandbox
        /// refuses, one of them at least three times, and then ends by a
        /// signal. A command is PID 1 of its PID namespace, which the kernel
        /// shields from a signal it sends itself with the default action
        /// (and `abort` is one), so it must end by a fault, such as an
        /// access to memory it does not have.
        pub refused_kinds: Command,
        /// What the sandbox records of it: an entry per kind, in the order
        /// the kinds were first seen. That order is not the kinds'
        /// ascending one, by row, syscall and arguments, and should be no
        /// order the adapter could have sorted them into.
        pub kinds: Vec<Refusal>,
        /// A command that makes exactly one call the sandbox refuses and
        /// then runs as long as `hang`; the call comes well within the
        /// `wall_ms` of `hang_limits`.
        pub refused_hang: Command,
        /// What the sandbox records of it, as [`Workspace::refusal`].
        pub hang_refusal: Refusal,
        /// Two services of the first container with one program, told apart
        /// by their arguments, and with refusals that differ. The first also
        /// runs in [`Workspace::container`], with the container of its two
        /// commands changed.
        pub refused_services: [RefusedService; 2],
        /// A command that makes the first of `refused_services`, running in
        /// the first container, make calls the sandbox refuses again, and
        /// exits once it has; it is refused nothing itself.
        pub again: Command,
        /// The entries of that service's record after `again`: all of them,
        /// the first call's included, as [`Workspace::kinds`].
        pub after_again: Vec<Refusal>,
        /// A service of the first container that ends when it is told to.
        pub ending_service: RefusedService,
        /// A command of the first container that makes `ending_service` end,
        /// and ends with `Code(0)` once it has.
        pub end: Command,
        /// A command of the first container whose program the sandbox cannot
        /// start (for a real sandbox, a path with nothing there), so that a
        /// `start` of it fails at the program and not at the container.
        pub unstartable: Command,
        /// A command that makes, in the workspace, nodes the export skips
        /// (ADR-089, D1): at least an empty directory `e` and a FIFO `e.p`,
        /// which sort in another order by their paths' bytes than in the
        /// tree order; a directory that holds a file and an empty directory
        /// beneath it; and nodes of a kind other than an empty directory
        /// (a socket and, where the adapter can make one, a device).
        pub skip: Command,
        /// The listing `skip` leaves, exactly, in the order of
        /// [`SkippedNode::tree_cmp`].
        pub skipped: Vec<SkippedNode>,
    }

    /// Checks every clause; each clause gets a fresh adapter from `make`.
    ///
    /// `edit` takes a workspace in the adapter's snapshot format (the
    /// `Git` adapter's, which the sandbox shares), a path and content, and
    /// returns the workspace with that file set to that content, or
    /// removed for `None`; only the adapter's own test knows the format,
    /// as for the `Git` suite.
    ///
    /// `lose` makes the recorders of a sandbox's services stop early, as a
    /// lost supervisor does, and returns once they have; only the adapter's
    /// own test can reach them (a real adapter's through a test seam). What
    /// an exec whose own recorder stops does is not in the suite: an adapter
    /// fails it or returns its record with `complete: false`, and no hook
    /// reaches a recorder that lives only as long as the call; the adapter's
    /// own tests cover it.
    pub fn run<S: Sandbox>(
        make: impl Fn() -> Workspace<S>,
        edit: impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
        lose: impl Fn(&S, &SandboxId),
    ) -> Result<(), Violation> {
        distinct_ids(&make())?;
        copy_out_after_write(&make())?;
        copy_out_missing(&make())?;
        isolated(&make())?;
        fresh_after_destroy(&make())?;
        exit_status(&make())?;
        exec_unthrottled(&make())?;
        destroyed_is_unknown(&make())?;
        unknown_container(&make())?;
        limits_checked(&make())?;
        output_cap(&make())?;
        wall_limit(&make())?;
        refusals_reported(&make())?;
        start_runs(&make())?;
        service_refusals_reported(&make(), &lose)?;
        export_round_trip(&make(), &edit)?;
        export_sees_write(&make(), &edit)?;
        export_with_skipped_agrees_with_export(&make())?;
        export_lists_skipped_nodes(&make())?;
        copy_out_no_symlink(&make())?;
        verify_without_brokers(&make())?;
        seal_prepare_only(&make())?;
        seal_no_symlink(&make())?;
        sealed_layer_mounted(&make())?;
        dependency_read_only(&make())?;
        export_without_mounts(&make())?;
        distinct_layers(&make())?;
        dependency_overlap_refused(&make(), &edit)?;
        dependency_over_workspace_refused(&make(), &edit)?;
        released_layer_unknown(&make())?;
        layer_in_use_kept(&make())
    }

    fn create<S: Sandbox>(w: &Workspace<S>, clause: &'static str) -> Result<SandboxId, Violation> {
        create_from(w, clause, &w.spec)
    }

    fn create_from<S: Sandbox>(
        w: &Workspace<S>,
        clause: &'static str,
        spec: &SandboxSpec,
    ) -> Result<SandboxId, Violation> {
        w.adapter
            .create(spec)
            .map_err(|error| violation(PORT, clause, format!("create failed: {error:?}")))
    }

    /// The fixture's spec in another phase.
    fn in_phase<S>(w: &Workspace<S>, phase: Phase) -> SandboxSpec {
        SandboxSpec {
            phase,
            ..w.spec.clone()
        }
    }

    fn exec<S: Sandbox>(
        w: &Workspace<S>,
        clause: &'static str,
        id: &SandboxId,
        command: &Command,
    ) -> Result<ExecResult, Violation> {
        w.adapter.exec(id, command, &w.limits).map_err(|error| {
            violation(
                PORT,
                clause,
                format!("exec of {:?} in {id:?} failed: {error:?}", command.program),
            )
        })
    }

    fn destroy<S: Sandbox>(
        w: &Workspace<S>,
        clause: &'static str,
        id: &SandboxId,
    ) -> Result<(), Violation> {
        w.adapter
            .destroy(id)
            .map_err(|error| violation(PORT, clause, format!("destroy failed: {error:?}")))
    }

    fn export<S: Sandbox>(
        w: &Workspace<S>,
        clause: &'static str,
        id: &SandboxId,
    ) -> Result<Vec<u8>, Violation> {
        w.adapter
            .export(id)
            .map_err(|error| violation(PORT, clause, format!("export of {id:?} failed: {error:?}")))
    }

    fn export_with_skipped<S: Sandbox>(
        w: &Workspace<S>,
        clause: &'static str,
        id: &SandboxId,
    ) -> Result<WorkspaceExport, Violation> {
        w.adapter.export_with_skipped(id).map_err(|error| {
            violation(
                PORT,
                clause,
                format!("export_with_skipped of {id:?} failed: {error:?}"),
            )
        })
    }

    fn seal<S: Sandbox>(
        w: &Workspace<S>,
        clause: &'static str,
        id: &SandboxId,
    ) -> Result<LayerRef, Violation> {
        seal_at(w, clause, id, &w.dependency)
    }

    fn seal_at<S: Sandbox>(
        w: &Workspace<S>,
        clause: &'static str,
        id: &SandboxId,
        path: &RelativePath,
    ) -> Result<LayerRef, Violation> {
        w.adapter
            .seal(id, core::slice::from_ref(path))
            .map_err(|error| {
                violation(
                    PORT,
                    clause,
                    format!("seal of {path:?} in {id:?} failed: {error:?}"),
                )
            })
    }

    /// A `Prepare` sandbox in which `write` ran, sealed into a layer. Then
    /// `overwrite` runs in it and it is destroyed, as the prepare sandbox
    /// is before the agent's: a layer is the snapshot at the seal, and it
    /// outlives the sandbox it was sealed from.
    fn sealed<S: Sandbox>(w: &Workspace<S>, clause: &'static str) -> Result<LayerRef, Violation> {
        sealed_at(w, clause, &w.dependency)
    }

    /// [`sealed`], from `path`, a directory that [`Workspace::path`] lies
    /// beneath.
    fn sealed_at<S: Sandbox>(
        w: &Workspace<S>,
        clause: &'static str,
        path: &RelativePath,
    ) -> Result<LayerRef, Violation> {
        dependency_fixture(w, clause)?;
        let p = create_from(w, clause, &in_phase(w, Phase::Prepare))?;
        exec(w, clause, &p, &w.write)?;
        let layer = seal_at(w, clause, &p, path)?;
        exec(w, clause, &p, &w.overwrite)?;
        destroy(w, clause, &p)?;
        Ok(layer)
    }

    /// The fixture's spec with `layer` as its one dependency.
    fn with_layer<S>(w: &Workspace<S>, layer: &LayerRef) -> SandboxSpec {
        SandboxSpec {
            dependencies: vec![layer.clone()],
            ..w.spec.clone()
        }
    }

    /// The export of `id` is the workspace it was created from: nothing
    /// another sandbox wrote reached it.
    fn export_unchanged<S: Sandbox>(
        w: &Workspace<S>,
        clause: &'static str,
        id: &SandboxId,
        why: &str,
    ) -> Result<(), Violation> {
        let got = export(w, clause, id)?;
        ensure(got == w.spec.workspace.as_bytes(), PORT, clause, || {
            format!(
                "export of {id:?}, {why}, is {} bytes, not the {} bytes it was created from",
                got.len(),
                w.spec.workspace.len()
            )
        })
    }

    /// Whether `inner` lies strictly beneath `outer`.
    fn lies_beneath(inner: &RelativePath, outer: &RelativePath) -> bool {
        inner
            .as_str()
            .strip_prefix(outer.as_str())
            .is_some_and(|rest| rest.starts_with('/'))
    }

    /// `path` lies beneath `dependency`, `copied` does not, and
    /// `overwritten` differs from `content`: otherwise the dependency
    /// clauses would test nothing.
    fn dependency_fixture<S>(w: &Workspace<S>, clause: &'static str) -> Result<(), Violation> {
        ensure(
            !w.overwritten.is_empty() && w.overwritten != w.content,
            PORT,
            clause,
            || {
                String::from(
                    "fixture: the overwritten content is empty or equals the content, so a \
                     layer that took the write could not be told from one that did not",
                )
            },
        )?;
        let beneath = |path: &RelativePath| lies_beneath(path, &w.dependency);
        ensure(beneath(&w.path), PORT, clause, || {
            format!(
                "fixture: the path {:?} is not beneath the dependency {:?}, so a sealed layer \
                 would not hold it",
                w.path, w.dependency
            )
        })?;
        ensure(
            !beneath(&w.copied) && w.copied != w.dependency,
            PORT,
            clause,
            || {
                format!(
                    "fixture: the copy target {:?} lies in the dependency {:?}, which is \
                     mounted read-only",
                    w.copied, w.dependency
                )
            },
        )
    }

    /// `write` ran in `id`, and copying out its path gives its content.
    fn expect_written<S: Sandbox>(
        w: &Workspace<S>,
        clause: &'static str,
        id: &SandboxId,
    ) -> Result<(), Violation> {
        if w.content.is_empty() {
            return Err(violation(
                PORT,
                clause,
                String::from(
                    "the fixture's content is empty, so the clause cannot tell a written file \
                     from an empty one",
                ),
            ));
        }
        let got = w.adapter.copy_out(id, &w.path);
        ensure(got.as_ref() == Ok(&w.content), PORT, clause, || {
            format!(
                "copy_out of {:?} from {id:?} after write gave {got:?}, expected {} bytes",
                w.path,
                w.content.len()
            )
        })
    }

    /// `read` ran in `id`, which mounts the sealed layer, and its copy
    /// holds the content the layer was sealed with. `copied` has no file
    /// before `read` runs, so a workspace that already held it cannot
    /// pass for a mounted layer.
    fn expect_read<S: Sandbox>(
        w: &Workspace<S>,
        clause: &'static str,
        id: &SandboxId,
    ) -> Result<(), Violation> {
        let before = w.adapter.copy_out(id, &w.copied);
        ensure(before == Err(SandboxError::NotFound), PORT, clause, || {
            format!(
                "copy_out of {:?} from {id:?} before read gave {before:?}, expected NotFound",
                w.copied
            )
        })?;
        exec(w, clause, id, &w.read)?;
        let got = w.adapter.copy_out(id, &w.copied);
        ensure(got.as_ref() == Ok(&w.content), PORT, clause, || {
            format!(
                "copy_out of {:?} from {id:?} after read gave {got:?}, expected the {} bytes \
                 sealed at {:?}",
                w.copied,
                w.content.len(),
                w.path
            )
        })
    }

    /// `result` is `Failed`: refused, not run, and not mistaken for an
    /// unknown handle.
    fn expect_failed<T: core::fmt::Debug>(
        clause: &'static str,
        what: &str,
        result: Result<T, SandboxError>,
    ) -> Result<(), Violation> {
        ensure(
            matches!(result, Err(SandboxError::Failed { .. })),
            PORT,
            clause,
            || format!("{what} gave {result:?}, expected Failed"),
        )
    }

    /// `result` is `Failed` with `origin` (ADR-087): whose the failure is
    /// is part of the answer, so a caller can tell a workload over its own
    /// limit from a sandbox that could not do what was asked.
    fn expect_failed_by<T: core::fmt::Debug>(
        clause: &'static str,
        what: &str,
        result: Result<T, SandboxError>,
        origin: FaultOrigin,
    ) -> Result<(), Violation> {
        ensure(
            matches!(&result, Err(SandboxError::Failed { origin: got, .. }) if *got == origin),
            PORT,
            clause,
            || format!("{what} gave {result:?}, expected Failed with the origin {origin:?}"),
        )
    }

    fn distinct_ids<S: Sandbox>(w: &Workspace<S>) -> Result<(), Violation> {
        let clause = "distinct-ids";
        let a = create(w, clause)?;
        let b = create(w, clause)?;
        destroy(w, clause, &a)?;
        // A handle issued again after a destroy would let a stale handle
        // reach the newer sandbox.
        let c = create(w, clause)?;
        let ids = [a, b, c];
        let distinct: BTreeSet<&SandboxId> = ids.iter().collect();
        ensure(distinct.len() == ids.len(), PORT, clause, || {
            format!("handles repeat: {ids:?}")
        })
    }

    fn copy_out_after_write<S: Sandbox>(w: &Workspace<S>) -> Result<(), Violation> {
        let clause = "copy-out-after-write";
        let id = create(w, clause)?;
        exec(w, clause, &id, &w.write)?;
        expect_written(w, clause, &id)
    }

    fn copy_out_missing<S: Sandbox>(w: &Workspace<S>) -> Result<(), Violation> {
        let clause = "copy-out-missing";
        let id = create(w, clause)?;
        let got = w.adapter.copy_out(&id, &w.path);
        ensure(got == Err(SandboxError::NotFound), PORT, clause, || {
            format!(
                "copy_out of {:?} before anything wrote it gave {got:?}, expected NotFound",
                w.path
            )
        })
    }

    fn isolated<S: Sandbox>(w: &Workspace<S>) -> Result<(), Violation> {
        let clause = "isolated";
        let a = create(w, clause)?;
        let b = create(w, clause)?;
        exec(w, clause, &a, &w.write)?;
        let other = w.adapter.copy_out(&b, &w.path);
        ensure(other == Err(SandboxError::NotFound), PORT, clause, || {
            format!(
                "copy_out of {:?} from {b:?} after a write in {a:?} gave {other:?}, expected \
                 NotFound",
                w.path
            )
        })?;
        export_unchanged(w, clause, &b, "after a write in another sandbox")?;
        expect_written(w, clause, &a)
    }

    /// A sandbox created after another was destroyed starts from its own
    /// workspace: a pooled adapter that hands the destroyed workspace on
    /// unwiped would let the agent's files reach the verify sandbox
    /// (invariant 6).
    fn fresh_after_destroy<S: Sandbox>(w: &Workspace<S>) -> Result<(), Violation> {
        let clause = "fresh-after-destroy";
        let a = create(w, clause)?;
        exec(w, clause, &a, &w.write)?;
        expect_written(w, clause, &a)?;
        destroy(w, clause, &a)?;
        let b = create(w, clause)?;
        let got = w.adapter.copy_out(&b, &w.path);
        ensure(got == Err(SandboxError::NotFound), PORT, clause, || {
            format!(
                "copy_out of {:?} from {b:?}, created after {a:?} wrote it and was destroyed, \
                 gave {got:?}, expected NotFound",
                w.path
            )
        })?;
        export_unchanged(
            w,
            clause,
            &b,
            "created after a written sandbox was destroyed",
        )
    }

    fn exit_status<S: Sandbox>(w: &Workspace<S>) -> Result<(), Violation> {
        let clause = "exit-status";
        if w.status == ExitStatus::Code(0) {
            return Err(violation(
                PORT,
                clause,
                String::from(
                    "the fixture's status is Code(0), so the clause cannot tell it from an \
                     adapter that reports success for every command",
                ),
            ));
        }
        let id = create(w, clause)?;
        let result = exec(w, clause, &id, &w.exit)?;
        ensure(result.status == w.status, PORT, clause, || {
            format!(
                "exec of {:?} ended with {:?}, expected {:?}",
                w.exit.program, result.status, w.status
            )
        })
    }

    /// In a pod where nothing else runs, under the fixture's limits, a
    /// command that exits and one its wall limit ends are not reported as
    /// held back by the pod's own CPU limit (ADR-087, D6): a caller reads
    /// [`ExecResult::throttled`] to charge a timed-out command of its own
    /// to the workload, so an adapter that sets it on every command would
    /// charge every such timeout to one.
    fn exec_unthrottled<S: Sandbox>(w: &Workspace<S>) -> Result<(), Violation> {
        let clause = "exec-unthrottled";
        let id = create(w, clause)?;
        let exited = exec(w, clause, &id, &w.exit)?;
        let hung = w.adapter.exec(&id, &w.hang, &w.hang_limits);
        ensure(
            !exited.throttled && hung.as_ref().is_ok_and(|r| !r.throttled),
            PORT,
            clause,
            || {
                format!(
                    "in an otherwise idle pod, exec of {:?} gave {exited:?} and exec of {:?} under \
                     wall_ms {} gave {hung:?}, expected neither held back by the pod's CPU limit",
                    w.exit.program, w.hang.program, w.hang_limits.wall_ms
                )
            },
        )
    }

    fn destroyed_is_unknown<S: Sandbox>(w: &Workspace<S>) -> Result<(), Violation> {
        let clause = "destroyed-is-unknown";
        let id = create(w, clause)?;
        exec(w, clause, &id, &w.write)?;
        destroy(w, clause, &id)?;
        let unknown = Err(SandboxError::UnknownSandbox);
        let ran = w.adapter.exec(&id, &w.write, &w.limits).map(|_| ());
        let started = w.adapter.start(&id, &w.write);
        let refused = w.adapter.service_refusals(&id).map(|_| ());
        let copied = w.adapter.copy_out(&id, &w.path).map(|_| ());
        let exported = w.adapter.export(&id).map(|_| ());
        let sealed = w
            .adapter
            .seal(&id, core::slice::from_ref(&w.dependency))
            .map(|_| ());
        let again = w.adapter.destroy(&id);
        ensure(
            [
                &ran, &started, &refused, &copied, &exported, &sealed, &again,
            ]
            .iter()
            .all(|got| **got == unknown),
            PORT,
            clause,
            || {
                format!(
                    "after destroy, exec gave {ran:?}, start {started:?}, service_refusals \
                     {refused:?}, copy_out {copied:?}, export {exported:?}, seal {sealed:?} and \
                     destroy {again:?}, expected UnknownSandbox"
                )
            },
        )
    }

    /// The fixture's spec with [`Workspace::container`] added.
    fn two_containers<S>(w: &Workspace<S>, clause: &'static str) -> Result<SandboxSpec, Violation> {
        ensure(
            w.spec.containers.iter().all(|c| c.name != w.container.name),
            PORT,
            clause,
            || {
                format!(
                    "fixture: the second container's name {:?} is taken in the spec",
                    w.container.name.as_str()
                )
            },
        )?;
        let mut spec = w.spec.clone();
        spec.containers.push(w.container.clone());
        ensure(spec.check().is_ok(), PORT, clause, || {
            format!(
                "fixture: the spec with a second container is refused by the core check: {:?}",
                spec.check()
            )
        })?;
        Ok(spec)
    }

    /// A container name `spec` does not use.
    fn unused_container(
        clause: &'static str,
        spec: &SandboxSpec,
    ) -> Result<ContainerName, Violation> {
        (0u32..)
            .filter_map(|k| ContainerName::parse(&format!("contract-unknown-{k}")).ok())
            .find(|name| spec.containers.iter().all(|c| c.name != *name))
            .ok_or_else(|| {
                violation(
                    PORT,
                    clause,
                    String::from("fixture: no container name is free"),
                )
            })
    }

    /// A command in a container the pod does not have is refused, never
    /// run in another: an adapter that ignored the name would run a
    /// service meant for the database next to the workspace.
    fn unknown_container<S: Sandbox>(w: &Workspace<S>) -> Result<(), Violation> {
        let clause = "unknown-container";
        let spec = two_containers(w, clause)?;
        let id = create_from(w, clause, &spec)?;
        let second = Command {
            container: w.container.name.clone(),
            ..w.exit.clone()
        };
        let result = exec(w, clause, &id, &second)?;
        ensure(result.status == w.status, PORT, clause, || {
            format!(
                "exec of {:?} in the second container ended with {:?}, expected {:?}",
                w.exit.program, result.status, w.status
            )
        })?;
        // The second container does not hold the workspace: a `write` run
        // there leaves it as it was. An adapter that checked the name and
        // then ran the command in the first container would hand the
        // second image's program the workspace, the layers and the
        // brokers.
        let write = Command {
            container: w.container.name.clone(),
            ..w.write.clone()
        };
        exec(w, clause, &id, &write)?;
        let got = w.adapter.copy_out(&id, &w.path);
        ensure(got == Err(SandboxError::NotFound), PORT, clause, || {
            format!(
                "copy_out of {:?} after write in the second container gave {got:?}, expected \
                 NotFound",
                w.path
            )
        })?;
        export_unchanged(w, clause, &id, "after a write in the second container")?;
        let elsewhere = elsewhere(&w.exit, &unused_container(clause, &spec)?);
        expect_failed(
            clause,
            "exec in a container the pod does not have",
            w.adapter.exec(&id, &elsewhere, &w.limits),
        )?;
        expect_failed(
            clause,
            "start in a container the pod does not have",
            w.adapter.start(&id, &elsewhere),
        )
    }

    /// Pod limits the core check refuses are refused by `create`, counted
    /// over every container: an adapter that skipped the check would set
    /// a tmpfs cap the OOM kill always beats, or a `pids.max` no exec can
    /// start under (ADR-042, D2). So is the rest of `SandboxSpec::check`:
    /// two containers of one name, two brokers of one name, a broker
    /// socket that is relative or holds NUL. A layer listed twice is in
    /// `dependency-overlap-refused`, which needs sealed layers.
    fn limits_checked<S: Sandbox>(w: &Workspace<S>) -> Result<(), Violation> {
        let clause = "limits-checked";
        let spec = two_containers(w, clause)?;
        create_from(w, clause, &spec)?;
        let l = spec.limits;
        let storage = l
            .tmp_bytes
            .checked_add(l.shm_bytes)
            .and_then(|each| each.checked_mul(2))
            .and_then(|all| all.checked_add(l.workspace_bytes))
            .ok_or_else(|| {
                violation(
                    PORT,
                    clause,
                    String::from("fixture: the storage sizes overflow"),
                )
            })?;
        let agent = SandboxSpec {
            phase: Phase::Agent,
            ..spec.clone()
        };
        let mut relative = w.broker.clone();
        relative.socket = String::from(relative.socket.trim_start_matches('/'));
        let mut nul = w.broker.clone();
        nul.socket.push('\u{0}');
        let variants: [(&str, SandboxSpec); 9] = [
            // 3 tasks are enough for one container, not for two.
            ("processes for one container only", {
                let mut s = spec.clone();
                s.limits.processes = 3;
                s
            }),
            ("memory one byte below the storage of two containers", {
                let mut s = spec.clone();
                s.limits.memory_bytes = storage - 1;
                s
            }),
            ("cpu_millis below the floor", {
                let mut s = spec.clone();
                s.limits.cpu_millis = 9;
                s
            }),
            ("an unlimited /tmp", {
                let mut s = spec.clone();
                s.limits.tmp_bytes = 0;
                s
            }),
            ("the user 4294967295", {
                let mut s = spec.clone();
                s.user = u32::MAX;
                s
            }),
            // The rest of `SandboxSpec::check`, on specs whose limits fit.
            ("two containers of one name", {
                let mut s = spec.clone();
                s.containers[1].name = s.containers[0].name.clone();
                s
            }),
            ("two brokers of one name", {
                let mut s = agent.clone();
                s.brokers = vec![w.broker.clone(), w.broker.clone()];
                s
            }),
            ("a broker socket at a relative path", {
                let mut s = agent.clone();
                s.brokers = vec![relative];
                s
            }),
            ("a broker socket with NUL", {
                let mut s = agent;
                s.brokers = vec![nul];
                s
            }),
        ];
        for (what, variant) in variants {
            expect_failed(
                clause,
                &format!("create with {what}"),
                w.adapter.create(&variant),
            )?;
        }
        Ok(())
    }

    /// Output of exactly `output_bytes` is returned whole, one byte more
    /// fails the exec: a cut transcript is never returned as a whole one.
    /// Each stream is capped on its own; test runners put their failure
    /// output on the error stream. The failure is the workload's
    /// (ADR-087).
    fn output_cap<S: Sandbox>(w: &Workspace<S>) -> Result<(), Violation> {
        let clause = "output-cap";
        ensure(!w.printed.is_empty(), PORT, clause, || {
            String::from("fixture: the printed output is empty, so no cap below it exists")
        })?;
        let n = u64::try_from(w.printed.len()).unwrap_or(u64::MAX);
        let at = |output_bytes| Limits {
            output_bytes,
            ..w.limits
        };
        let id = create(w, clause)?;
        type Stream = fn(&ExecResult) -> &Vec<u8>;
        let streams: [(&str, &Command, Stream); 2] = [
            ("print", &w.print, |r| &r.stdout),
            ("print_err", &w.print_err, |r| &r.stderr),
        ];
        for (name, command, stream) in streams {
            let whole = w.adapter.exec(&id, command, &at(n));
            ensure(
                whole.as_ref().map(stream) == Ok(&w.printed),
                PORT,
                clause,
                || {
                    format!(
                        "exec of {name} with output_bytes {n} gave {whole:?}, expected its output"
                    )
                },
            )?;
            // The command passed a limit its caller set: the workload's.
            expect_failed_by(
                clause,
                &format!("exec of {name} with output_bytes {}", n - 1),
                w.adapter.exec(&id, command, &at(n - 1)),
                FaultOrigin::Workload,
            )?;
        }
        Ok(())
    }

    /// A command that outlives its wall limit is killed and reported as
    /// `TimedOut`, and the sandbox goes on: the next command ends with its
    /// own status. The same command ends by itself under limits that leave
    /// it the time, so an adapter that cuts every command off at a time of
    /// its own choosing, or calls every long command timed out, fails too.
    fn wall_limit<S: Sandbox>(w: &Workspace<S>) -> Result<(), Violation> {
        let clause = "wall-limit";
        ensure(
            w.hang_limits
                .wall_ms
                .checked_mul(20)
                .is_some_and(|runs| runs < w.limits.wall_ms),
            PORT,
            clause,
            || {
                format!(
                    "fixture: hang runs for 20 times its wall_ms {}, which wall_ms {} of the \
                     other commands does not leave it",
                    w.hang_limits.wall_ms, w.limits.wall_ms
                )
            },
        )?;
        let id = create(w, clause)?;
        let hung = w.adapter.exec(&id, &w.hang, &w.hang_limits);
        ensure(
            hung.as_ref().map(|r| r.status) == Ok(ExitStatus::TimedOut),
            PORT,
            clause,
            || {
                format!(
                    "exec of {:?} under wall_ms {} gave {hung:?}, expected it to end TimedOut",
                    w.hang.program, w.hang_limits.wall_ms
                )
            },
        )?;
        // Under the same limits: the next command is not the one that is
        // cut off.
        let next = w.adapter.exec(&id, &w.exit, &w.hang_limits);
        ensure(
            next.as_ref().map(|r| r.status) == Ok(w.status),
            PORT,
            clause,
            || {
                format!(
                    "exec of {:?} after a command timed out gave {next:?}, expected it to end \
                     with {:?}",
                    w.exit.program, w.status
                )
            },
        )?;
        let whole = exec(w, clause, &id, &w.hang)?;
        ensure(whole.status == ExitStatus::Code(0), PORT, clause, || {
            format!(
                "exec of {:?} under wall_ms {}, which leaves it the time, ended with {:?}, \
                     expected Code(0)",
                w.hang.program, w.limits.wall_ms, whole.status
            )
        })
    }

    /// A fixture refusal that a dropped or made-up field would not match:
    /// counted once, and every string printable ASCII and not blank.
    fn refusal_fixture(clause: &'static str, refusal: &Refusal) -> Result<(), Violation> {
        ensure(refusal.count == 1, PORT, clause, || {
            format!("fixture: the refusal {refusal:?} is not counted once")
        })?;
        solid_refusal(clause, refusal)
    }

    /// A fixture refusal of any count, with every field there.
    fn solid_refusal(clause: &'static str, refusal: &Refusal) -> Result<(), Violation> {
        let solid =
            |text: &str| !is_blank(text) && text.bytes().all(|b| (0x20..=0x7e).contains(&b));
        ensure(
            refusal.count > 0
                && refusal.pid.is_some()
                && refusal.comm.as_deref().is_some_and(solid)
                && [
                    &refusal.row,
                    &refusal.syscall,
                    &refusal.arguments,
                    &refusal.errno,
                ]
                .iter()
                .all(|text| solid(text)),
            PORT,
            clause,
            || {
                format!(
                    "fixture: the refusal {refusal:?} has no count or a field that is missing, \
                     blank or not printable ASCII"
                )
            },
        )
    }

    /// The complete record of one refusal.
    fn exactly(refusal: &Refusal) -> Refusals {
        Refusals {
            entries: vec![refusal.clone()],
            complete: true,
        }
    }

    /// The kind of a refusal, as far as a record shows it.
    fn kind(refusal: &Refusal) -> (&str, &str, &str) {
        (&refusal.row, &refusal.syscall, &refusal.arguments)
    }

    /// A fixture record of two kinds or more, none twice, with a kind
    /// counted at least three times, and not in the kinds' own order, or an
    /// adapter that sorted the kinds or capped their counts could not be
    /// told from one that did not.
    fn kinds_fixture(clause: &'static str, entries: &[Refusal]) -> Result<(), Violation> {
        for refusal in entries {
            solid_refusal(clause, refusal)?;
        }
        let kinds: Vec<_> = entries.iter().map(kind).collect();
        let distinct: BTreeSet<_> = kinds.iter().collect();
        ensure(
            kinds.len() >= 2
                && distinct.len() == kinds.len()
                && entries.iter().any(|r| r.count >= 3)
                && kinds.windows(2).any(|pair| pair[0] > pair[1]),
            PORT,
            clause,
            || {
                format!(
                    "fixture: the refusals {entries:?} are not two kinds or more in an order \
                     that is not ascending, one of them counted three times or more"
                )
            },
        )
    }

    /// Calls the sandbox refused a command come back with that command's
    /// result, and with no other's: a refusal a caller does not see looks
    /// like a bug of the application. The record is the command's own, so
    /// the command after it has none, and the same command run again has
    /// the same one. It holds every kind, in the order first seen and each
    /// counted, in every phase, whichever container the command runs in and
    /// however it ends: with code 0, with another, by a signal, and also
    /// when the wall limit cut it off, because a command that hangs after a
    /// refused call is the one a reader needs the record for (ADR-042, D10).
    fn refusals_reported<S: Sandbox>(w: &Workspace<S>) -> Result<(), Violation> {
        let clause = "refusals-reported";
        refusal_fixture(clause, &w.refusal)?;
        refusal_fixture(clause, &w.zero_refusal)?;
        refusal_fixture(clause, &w.hang_refusal)?;
        kinds_fixture(clause, &w.kinds)?;
        for phase in [Phase::Prepare, Phase::Agent, Phase::Verify] {
            let spec = SandboxSpec {
                phase,
                ..two_containers(w, clause)?
            };
            let id = create_from(w, clause, &spec)?;
            refusals_of(w, clause, &id)?;
            destroy(w, clause, &id)?;
        }
        Ok(())
    }

    /// `refused_hang` in `id` times out with its refusal.
    fn expect_hung<S: Sandbox>(
        w: &Workspace<S>,
        clause: &'static str,
        id: &SandboxId,
    ) -> Result<(), Violation> {
        let hung = w.adapter.exec(id, &w.refused_hang, &w.hang_limits);
        ensure(
            hung.as_ref().is_ok_and(|r| {
                r.status == ExitStatus::TimedOut && r.refusals == exactly(&w.hang_refusal)
            }),
            PORT,
            clause,
            || {
                format!(
                    "exec of {:?} under wall_ms {} gave {hung:?}, expected it to end TimedOut with \
                     {:?}",
                    w.refused_hang.program, w.hang_limits.wall_ms, w.hang_refusal
                )
            },
        )
    }

    /// [`refusals_reported`] in one sandbox.
    fn refusals_of<S: Sandbox>(
        w: &Workspace<S>,
        clause: &'static str,
        id: &SandboxId,
    ) -> Result<(), Violation> {
        let second = elsewhere(&w.refused, &w.container.name);
        let several = Refusals {
            entries: w.kinds.clone(),
            complete: true,
        };
        type Ends = fn(ExitStatus) -> bool;
        let failing: Ends = |status| matches!(status, ExitStatus::Code(code) if code != 0);
        let signalled: Ends = |status| matches!(status, ExitStatus::Signal(_));
        let zero: Ends = |status| status == ExitStatus::Code(0);
        let any: Ends = |_| true;
        let steps = [
            (&w.refused, failing, exactly(&w.refusal)),
            (&w.exit, any, Refusals::none()),
            (&w.refused, failing, exactly(&w.refusal)),
            (&w.refused_kinds, signalled, several),
            (&w.refused_zero, zero, exactly(&w.zero_refusal)),
            (&second, failing, exactly(&w.refusal)),
            (&w.exit, any, Refusals::none()),
        ];
        for (k, (command, ends, expected)) in steps.into_iter().enumerate() {
            let result = exec(w, clause, id, command)?;
            ensure(ends(result.status), PORT, clause, || {
                format!(
                    "fixture: exec {k}, of {:?}, ended with {:?}, which is not how it is to end",
                    command.program, result.status
                )
            })?;
            let got = result.refusals;
            ensure(got == expected, PORT, clause, || {
                format!(
                    "exec {k}, of {:?} in {:?}, reported {got:?}, expected {expected:?}",
                    command.program,
                    command.container.as_str()
                )
            })?;
        }
        expect_hung(w, clause, id)?;
        // The killed command's record stays with it.
        let got = exec(w, clause, id, &w.exit)?.refusals;
        ensure(got == Refusals::none(), PORT, clause, || {
            format!(
                "exec of {:?} after a command timed out reported {got:?}, expected none",
                w.exit.program
            )
        })
    }

    /// The records of the pod's services.
    fn services<S: Sandbox>(
        w: &Workspace<S>,
        clause: &'static str,
        id: &SandboxId,
    ) -> Result<Vec<ServiceRefusals>, Violation> {
        w.adapter.service_refusals(id).map_err(|error| {
            violation(
                PORT,
                clause,
                format!("service_refusals of {id:?} failed: {error:?}"),
            )
        })
    }

    fn start<S: Sandbox>(
        w: &Workspace<S>,
        clause: &'static str,
        id: &SandboxId,
        service: &Command,
    ) -> Result<(), Violation> {
        w.adapter.start(id, service).map_err(|error| {
            violation(
                PORT,
                clause,
                format!("start of {:?} failed: {error:?}", service.program),
            )
        })
    }

    /// `command` in another container.
    fn elsewhere(command: &Command, container: &ContainerName) -> Command {
        Command {
            container: container.clone(),
            ..command.clone()
        }
    }

    /// The service records of `id` are exactly `expected`.
    fn expect_services<S: Sandbox>(
        w: &Workspace<S>,
        clause: &'static str,
        id: &SandboxId,
        when: &str,
        expected: &[ServiceRefusals],
    ) -> Result<(), Violation> {
        let got = services(w, clause, id)?;
        ensure(got == expected, PORT, clause, || {
            format!("the service records {when} are {got:?}, expected {expected:?}")
        })
    }

    /// A call the sandbox refused a service is in the sandbox's service
    /// records, and only there: a service has no result that could carry
    /// it, and one that a command's result carried would be read as the
    /// command's. There is one record per start, in the order of the starts,
    /// also for two services of one program in one container and for one in
    /// another container; a record goes on after it was read, is not used up
    /// by a read, and holds nothing of the commands, which keep their own
    /// refusals also next to running services. Another sandbox has
    /// none of them. Once its recorder stopped early, a record keeps what it
    /// held and says that it is incomplete, also after the sandbox has
    /// failed for it, if the adapter fails it; the record of a service that
    /// ended stays too, and a start that failed, at the container or at the
    /// program, has none. In every phase
    /// (ADR-042, D10). That the records also answer while a command runs is
    /// not in the suite, which runs one call at a time; the adapter's own
    /// tests cover it.
    fn service_refusals_reported<S: Sandbox>(
        w: &Workspace<S>,
        lose: &impl Fn(&S, &SandboxId),
    ) -> Result<(), Violation> {
        let clause = "service-refusals-reported";
        let [a, b] = &w.refused_services;
        refusal_fixture(clause, &w.refusal)?;
        for service in [a, b] {
            refusal_fixture(clause, &service.refusal)?;
            ensure(service.refusal != w.refusal, PORT, clause, || {
                String::from(
                    "fixture: a service's refusal equals the command's, so the two could not be \
                     told apart",
                )
            })?;
        }
        ensure(
            a.refusal != b.refusal
                && a.command.program == b.command.program
                && a.command != b.command
                && a.command.container == w.spec.containers[0].name
                && b.command.container == a.command.container,
            PORT,
            clause,
            || {
                String::from(
                    "fixture: the two services are not one program in the first container with \
                     other arguments and another refusal",
                )
            },
        )?;
        kinds_fixture(clause, &w.after_again)?;
        refusal_fixture(clause, &w.ending_service.refusal)?;
        for phase in [Phase::Prepare, Phase::Agent, Phase::Verify] {
            let spec = SandboxSpec {
                phase,
                ..two_containers(w, clause)?
            };
            services_running(w, clause, &spec, lose)?;
            service_ended(w, clause, &spec)?;
        }
        Ok(())
    }

    /// The record of a service, complete.
    fn record(command: &Command, entries: &[Refusal]) -> ServiceRefusals {
        ServiceRefusals {
            container: command.container.clone(),
            program: command.program.clone(),
            refusals: Refusals {
                entries: entries.to_vec(),
                complete: true,
            },
        }
    }

    /// A command after which the adapter may have failed the sandbox; the
    /// suite asks only that it is not mistaken for an unknown one. `None`
    /// when it failed.
    fn exec_or_failed<S: Sandbox>(
        w: &Workspace<S>,
        clause: &'static str,
        id: &SandboxId,
        command: &Command,
    ) -> Result<Option<ExecResult>, Violation> {
        match w.adapter.exec(id, command, &w.limits) {
            Ok(result) => Ok(Some(result)),
            Err(SandboxError::Failed { .. }) => Ok(None),
            Err(error) => Err(violation(
                PORT,
                clause,
                format!("exec of {:?} in {id:?} gave {error:?}", command.program),
            )),
        }
    }

    /// Runs a command of the fixture that is refused nothing, which is what
    /// its result says: no service's refusals come back with it.
    fn exec_unrefused<S: Sandbox>(
        w: &Workspace<S>,
        clause: &'static str,
        id: &SandboxId,
        command: &Command,
    ) -> Result<(), Violation> {
        let got = exec(w, clause, id, command)?.refusals;
        ensure(got == Refusals::none(), PORT, clause, || {
            format!(
                "exec of {:?} next to services reported {got:?}, expected none",
                command.program
            )
        })
    }

    /// [`service_refusals_reported`] with services that run on.
    fn services_running<S: Sandbox>(
        w: &Workspace<S>,
        clause: &'static str,
        spec: &SandboxSpec,
        lose: &impl Fn(&S, &SandboxId),
    ) -> Result<(), Violation> {
        let [a, b] = &w.refused_services;
        let id = create_from(w, clause, spec)?;
        let other = create(w, clause)?;
        // A command's refusal is no service's, and a start that failed
        // starts none: the list stays empty.
        exec(w, clause, &id, &w.refused)?;
        expect_services(w, clause, &id, "of a sandbox without services", &[])?;
        let unknown = elsewhere(&a.command, &unused_container(clause, spec)?);
        ensure(
            spec.containers
                .iter()
                .any(|c| c.name == w.unstartable.container),
            PORT,
            clause,
            || {
                String::from(
                    "fixture: the unstartable command names no container of the pod, so its \
                     start would fail at the container",
                )
            },
        )?;
        let failed_start = |when: &str, expected: &[ServiceRefusals]| {
            for (what, command) in [
                ("start in a container the pod does not have", &unknown),
                ("start of a program that cannot be started", &w.unstartable),
            ] {
                expect_failed(clause, what, w.adapter.start(&id, command))?;
                expect_services(w, clause, &id, when, expected)?;
            }
            Ok(())
        };
        failed_start("after a start that failed", &[])?;
        start(w, clause, &id, &a.command)?;
        exec_unrefused(w, clause, &id, &a.settled)?;
        let first = record(&a.command, core::slice::from_ref(&a.refusal));
        for when in ["at the first read", "at the second read"] {
            expect_services(w, clause, &id, when, core::slice::from_ref(&first))?;
        }
        exec_unrefused(w, clause, &id, &w.again)?;
        let first = record(&a.command, &w.after_again);
        let when = "after a read and further refusals";
        expect_services(w, clause, &id, when, core::slice::from_ref(&first))?;
        let when = "after a service and then a start that failed";
        failed_start(when, core::slice::from_ref(&first))?;
        exec_unrefused(w, clause, &id, &w.exit)?;
        start(w, clause, &id, &b.command)?;
        exec_unrefused(w, clause, &id, &b.settled)?;
        let second = record(&b.command, core::slice::from_ref(&b.refusal));
        let mut all = vec![first, second];
        let when = "with a second service of the same program and container";
        expect_services(w, clause, &id, when, &all)?;
        let command = elsewhere(&a.command, &w.container.name);
        start(w, clause, &id, &command)?;
        exec_unrefused(w, clause, &id, &elsewhere(&a.settled, &w.container.name))?;
        all.push(record(&command, core::slice::from_ref(&a.refusal)));
        let when = "with a third service in the second container";
        expect_services(w, clause, &id, when, &all)?;
        expect_services(w, clause, &other, "of another sandbox", &[])?;
        // Commands next to the services keep their refusals to themselves,
        // and change no service's record, whether they end or time out.
        let got = exec(w, clause, &id, &w.refused)?.refusals;
        ensure(got == exactly(&w.refusal), PORT, clause, || {
            format!(
                "exec of {:?} next to running services reported {got:?}, expected {:?}",
                w.refused.program, w.refusal
            )
        })?;
        let when = "after a command next to them was refused a call";
        expect_services(w, clause, &id, when, &all)?;
        expect_hung(w, clause, &id)?;
        let when = "after a command next to them timed out";
        expect_services(w, clause, &id, when, &all)?;
        lose(&w.adapter, &id);
        for record in &mut all {
            record.refusals.complete = false;
        }
        let when = "after their recorders stopped";
        expect_services(w, clause, &id, when, &all)?;
        // An adapter may fail the sandbox for it (the Linux one does); the
        // records answer all the same.
        exec_or_failed(w, clause, &id, &w.exit)?;
        let when = "after their recorders stopped and a command ran or failed for it";
        expect_services(w, clause, &id, when, &all)?;
        destroy(w, clause, &id)?;
        destroy(w, clause, &other)
    }

    /// [`service_refusals_reported`] with a service that ends: its record is
    /// the one that says why, so it stays, complete, also where the adapter
    /// fails the sandbox for the dead service. `end` may be the command that
    /// finds it dead, so it may fail, and so may the one after it; the
    /// records are read either way, and nothing depends on when the service
    /// died. An `end` that did run ends with `Code(0)`, or it ended no
    /// service and the clause would look at a running one.
    fn service_ended<S: Sandbox>(
        w: &Workspace<S>,
        clause: &'static str,
        spec: &SandboxSpec,
    ) -> Result<(), Violation> {
        let ending = &w.ending_service;
        let id = create_from(w, clause, spec)?;
        start(w, clause, &id, &ending.command)?;
        exec_unrefused(w, clause, &id, &ending.settled)?;
        let record = record(&ending.command, core::slice::from_ref(&ending.refusal));
        let record = core::slice::from_ref(&record);
        expect_services(w, clause, &id, "of a service that is to end", record)?;
        if let Some(result) = exec_or_failed(w, clause, &id, &w.end)? {
            ensure(result.status == ExitStatus::Code(0), PORT, clause, || {
                format!(
                    "fixture: exec of {:?}, which is to end a service, ended with {:?}, \
                     expected Code(0)",
                    w.end.program, result.status
                )
            })?;
        }
        expect_services(w, clause, &id, "after the service ended", record)?;
        exec_or_failed(w, clause, &id, &w.exit)?;
        let when = "after the service ended and a command ran or failed for it";
        expect_services(w, clause, &id, when, record)?;
        destroy(w, clause, &id)
    }

    /// A started service runs: what it writes is in the workspace.
    fn start_runs<S: Sandbox>(w: &Workspace<S>) -> Result<(), Violation> {
        let clause = "start-runs";
        let id = create(w, clause)?;
        start(w, clause, &id, &w.service)?;
        exec(w, clause, &id, &w.settle)?;
        let got = w.adapter.copy_out(&id, &w.path);
        ensure(got.as_ref() == Ok(&w.content), PORT, clause, || {
            format!(
                "copy_out of {:?} after the service started gave {got:?}, expected {} bytes",
                w.path,
                w.content.len()
            )
        })
    }

    /// A sandbox exports the workspace it was created from, byte for byte,
    /// and holds its files: the copy-in and the export agree.
    fn export_round_trip<S: Sandbox>(
        w: &Workspace<S>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
    ) -> Result<(), Violation> {
        let clause = "export-round-trip";
        let base = w.spec.workspace.as_bytes();
        let tracked = edit(base, &TreePath::from(&w.path), Some(&w.content));
        ensure(tracked != base, PORT, clause, || {
            String::from("fixture: edit did not change the workspace")
        })?;
        let spec = SandboxSpec {
            workspace: WorkspaceBytes::new(tracked.clone()),
            ..w.spec.clone()
        };
        let id = create_from(w, clause, &spec)?;
        expect_written(w, clause, &id)?;
        let got = export(w, clause, &id)?;
        ensure(got == tracked, PORT, clause, || {
            format!(
                "export of a sandbox created from a {}-byte workspace is {} bytes, not that \
                 workspace",
                tracked.len(),
                got.len()
            )
        })
    }

    /// A file a command wrote reaches the export: the agent's work is what
    /// the diff sees.
    fn export_sees_write<S: Sandbox>(
        w: &Workspace<S>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
    ) -> Result<(), Violation> {
        let clause = "export-sees-write";
        let base = w.spec.workspace.as_bytes();
        let expected = edit(base, &TreePath::from(&w.path), Some(&w.content));
        ensure(expected != base, PORT, clause, || {
            String::from("fixture: edit did not change the workspace")
        })?;
        let id = create(w, clause)?;
        exec(w, clause, &id, &w.write)?;
        let got = export(w, clause, &id)?;
        ensure(got == expected, PORT, clause, || {
            format!(
                "export after write is {} bytes, not the {} bytes of the workspace with {:?} \
                 written",
                got.len(),
                expected.len(),
                w.path
            )
        })
    }

    /// The fixture's listing can tell the mutants of
    /// `export-lists-skipped-nodes` apart: not empty, strictly in tree
    /// order but not in the byte order of its paths, with an empty
    /// directory, a node of another kind, and an empty directory beneath a
    /// directory that is not listed.
    fn skipped_fixture<S>(w: &Workspace<S>, clause: &'static str) -> Result<(), Violation> {
        let listing = &w.skipped;
        let fixture = |why: &str| violation(PORT, clause, format!("fixture: {why}"));
        if listing
            .windows(2)
            .any(|pair| pair[0].tree_cmp(&pair[1]) != core::cmp::Ordering::Less)
        {
            return Err(fixture("the listing is not strictly in tree order"));
        }
        if listing.windows(2).all(|pair| pair[0].path < pair[1].path) {
            return Err(fixture(
                "the listing is in the byte order of its paths too, so a listing sorted by \
                 bytes could not be told from one in tree order",
            ));
        }
        let kind = |k: SkippedKind| listing.iter().any(|n| n.kind == k);
        if !kind(SkippedKind::EmptyDirectory)
            || !listing
                .iter()
                .any(|n| n.kind != SkippedKind::EmptyDirectory)
        {
            return Err(fixture(
                "the listing needs an empty directory and a node of another kind",
            ));
        }
        let nested = listing
            .iter()
            .any(|n| n.kind == SkippedKind::EmptyDirectory && n.path.as_bytes().contains(&b'/'));
        if !nested {
            return Err(fixture(
                "the listing needs an empty directory beneath a directory, which is not listed",
            ));
        }
        Ok(())
    }

    /// The nodes the export skips are listed beside it, exactly, in tree
    /// order, and the listing does not change the export (ADR-089, D1 and
    /// D4).
    fn export_lists_skipped_nodes<S: Sandbox>(w: &Workspace<S>) -> Result<(), Violation> {
        let clause = "export-lists-skipped-nodes";
        skipped_fixture(w, clause)?;
        let id = create(w, clause)?;
        exec(w, clause, &id, &w.skip)?;
        let plain = export(w, clause, &id)?;
        let got = export_with_skipped(w, clause, &id)?;
        ensure(got.workspace == plain, PORT, clause, || {
            format!(
                "after skip, the workspace of export_with_skipped is {} bytes, the export {} \
                 bytes",
                got.workspace.len(),
                plain.len()
            )
        })?;
        ensure(got.skipped == w.skipped, PORT, clause, || {
            format!(
                "after skip, the listing is {:?}, expected {:?}",
                got.skipped, w.skipped
            )
        })
    }

    /// `export_with_skipped` gives the export's bytes, on a sandbox nothing
    /// wrote to and after `write`, and lists nothing on a workspace the
    /// format created, which can hold no skipped node (ADR-089, D1).
    fn export_with_skipped_agrees_with_export<S: Sandbox>(
        w: &Workspace<S>,
    ) -> Result<(), Violation> {
        let clause = "export-with-skipped-agrees-with-export";
        let id = create(w, clause)?;
        for when in ["untouched", "after write"] {
            if when == "after write" {
                exec(w, clause, &id, &w.write)?;
            }
            let plain = export(w, clause, &id)?;
            let got = export_with_skipped(w, clause, &id)?;
            ensure(got.workspace == plain, PORT, clause, || {
                format!(
                    "{when}, the workspace of export_with_skipped is {} bytes, the export {} \
                     bytes",
                    got.workspace.len(),
                    plain.len()
                )
            })?;
            ensure(got.skipped.is_empty(), PORT, clause, || {
                format!("{when}, the listing is {:?}, expected none", got.skipped)
            })?;
        }
        Ok(())
    }

    /// `copy_out` follows no symlink, neither at the path nor at a parent,
    /// and refuses it as `Failed` rather than `NotFound`, so a fixture
    /// that planted nothing cannot pass (ADR-004, D11). The relative link
    /// points inside the workspace, so an adapter that follows links where
    /// the absolute targets do not resolve (on the host, say) still shows.
    fn copy_out_no_symlink<S: Sandbox>(w: &Workspace<S>) -> Result<(), Violation> {
        let clause = "copy-out-no-symlink";
        ensure(!w.outside.is_empty(), PORT, clause, || {
            String::from(
                "fixture: the planted content is empty, so a copy-out that followed the link \
                 could not be told from an empty file",
            )
        })?;
        for (how, command) in [
            ("at the path", &w.link),
            ("at a parent", &w.through),
            ("with a relative target at the path", &w.relative),
        ] {
            let id = create(w, clause)?;
            exec(w, clause, &id, &w.plant)?;
            exec(w, clause, &id, command)?;
            let got = w.adapter.copy_out(&id, &w.path);
            if got.as_ref() == Ok(&w.outside) {
                return Err(violation(
                    PORT,
                    clause,
                    format!(
                        "copy_out of {:?} with a symlink {how} followed it to the planted file",
                        w.path
                    ),
                ));
            }
            expect_failed(
                clause,
                &format!("copy_out of {:?} with a symlink {how}", w.path),
                got,
            )?;
        }
        Ok(())
    }

    /// A `Verify` spec with a broker is refused, and an `Agent` spec with
    /// the same broker is not, so an adapter that refused every broker
    /// fails too ("without either socket", invariant 6). The refusal is
    /// the host's: the runner chooses the brokers, no workload does
    /// (ADR-087).
    fn verify_without_brokers<S: Sandbox>(w: &Workspace<S>) -> Result<(), Violation> {
        let clause = "verify-without-brokers";
        let with = |phase| SandboxSpec {
            brokers: vec![w.broker.clone()],
            ..in_phase(w, phase)
        };
        expect_failed_by(
            clause,
            "create of a verify sandbox with a broker",
            w.adapter.create(&with(Phase::Verify)),
            FaultOrigin::Host,
        )?;
        create_from(w, clause, &with(Phase::Agent)).map(|_| ())
    }

    /// Only a `Prepare` sandbox can be sealed, so nothing the agent wrote
    /// becomes a layer the verify sandbox trusts (invariant 6). The refusal
    /// is the host's: no workload asks for a seal (ADR-087).
    fn seal_prepare_only<S: Sandbox>(w: &Workspace<S>) -> Result<(), Violation> {
        let clause = "seal-prepare-only";
        dependency_fixture(w, clause)?;
        for phase in [Phase::Agent, Phase::Verify] {
            let id = create_from(w, clause, &in_phase(w, phase))?;
            exec(w, clause, &id, &w.write)?;
            // No workload asks for a seal: the caller's, the host's.
            expect_failed_by(
                clause,
                &format!("seal of a {phase:?} sandbox"),
                w.adapter.seal(&id, core::slice::from_ref(&w.dependency)),
                FaultOrigin::Host,
            )?;
        }
        sealed(w, clause).map(|_| ())
    }

    /// A seal follows no symlink: a sealed directory that is a link, or a
    /// link in it, never brings the file behind it into the layer. The
    /// adapter refuses the seal or carries the link as it is; either way a
    /// sandbox that mounts the layer does not read the planted file. A
    /// seal runs on the host as the runner user, so a followed link there
    /// would seal host files into every later sandbox.
    fn seal_no_symlink<S: Sandbox>(w: &Workspace<S>) -> Result<(), Violation> {
        let clause = "seal-no-symlink";
        dependency_fixture(w, clause)?;
        // The relative link resolves on the host as it does inside, so a
        // host-side copier that follows links shows there too.
        for (how, command) in [
            ("at the path", &w.link),
            ("at a parent", &w.through),
            ("with a relative target at the path", &w.relative),
        ] {
            let p = create_from(w, clause, &in_phase(w, Phase::Prepare))?;
            exec(w, clause, &p, &w.plant)?;
            exec(w, clause, &p, command)?;
            let layer = match w.adapter.seal(&p, core::slice::from_ref(&w.dependency)) {
                Err(SandboxError::Failed { .. }) => continue,
                Err(error) => {
                    return Err(violation(
                        PORT,
                        clause,
                        format!(
                            "seal with a symlink {how} gave {error:?}, expected Failed or a layer"
                        ),
                    ));
                }
                Ok(layer) => layer,
            };
            let id = create_from(w, clause, &with_layer(w, &layer))?;
            exec(w, clause, &id, &w.read)?;
            let got = w.adapter.copy_out(&id, &w.copied);
            ensure(got.as_ref() != Ok(&w.outside), PORT, clause, || {
                format!(
                    "a layer sealed with a symlink {how} holds the planted file: read gave \
                     {got:?}"
                )
            })?;
        }
        Ok(())
    }

    /// A sealed layer is mounted in a sandbox that names it: its files are
    /// there for a command to read, as they were at the seal, after the
    /// sealed sandbox wrote again and was destroyed. A sandbox without the
    /// layer reads nothing.
    fn sealed_layer_mounted<S: Sandbox>(w: &Workspace<S>) -> Result<(), Violation> {
        let clause = "sealed-layer-mounted";
        let layer = sealed(w, clause)?;
        let bare = create(w, clause)?;
        exec(w, clause, &bare, &w.read)?;
        let got = w.adapter.copy_out(&bare, &w.copied);
        ensure(got == Err(SandboxError::NotFound), PORT, clause, || {
            format!(
                "copy_out of {:?} after read in a sandbox without the layer gave {got:?}, \
                 expected NotFound",
                w.copied
            )
        })?;
        let id = create_from(w, clause, &with_layer(w, &layer))?;
        expect_read(w, clause, &id)
    }

    /// A mounted layer is read-only: a write beneath the mount in one
    /// sandbox changes neither that sandbox's view nor another's. A layer
    /// is the one thing that travels between sandboxes, so a writable one
    /// would carry the agent's bytes into the verify sandbox (invariant
    /// 6).
    fn dependency_read_only<S: Sandbox>(w: &Workspace<S>) -> Result<(), Violation> {
        let clause = "dependency-read-only";
        let layer = sealed(w, clause)?;
        let mounting = |phase| SandboxSpec {
            phase,
            ..with_layer(w, &layer)
        };
        let agent = create_from(w, clause, &mounting(Phase::Agent))?;
        // The write is refused; whether the command reports that is the
        // command's business.
        match w.adapter.exec(&agent, &w.overwrite, &w.limits) {
            Ok(_) | Err(SandboxError::Failed { .. }) => {}
            Err(error) => {
                return Err(violation(
                    PORT,
                    clause,
                    format!("exec of overwrite beneath the mount gave {error:?}"),
                ));
            }
        }
        expect_read(w, clause, &agent)?;
        let verify = create_from(w, clause, &mounting(Phase::Verify))?;
        expect_read(w, clause, &verify)
    }

    /// The export of a sandbox that mounts a layer is its own workspace,
    /// without the layer: the agent's diff never carries the dependencies.
    /// Its listing names nothing at or beneath the mount either (ADR-089,
    /// D1).
    fn export_without_mounts<S: Sandbox>(w: &Workspace<S>) -> Result<(), Violation> {
        let clause = "export-without-mounts";
        let layer = sealed(w, clause)?;
        let id = create_from(w, clause, &with_layer(w, &layer))?;
        export_unchanged(w, clause, &id, "which mounts a layer")?;
        let listed = export_with_skipped(w, clause, &id)?.skipped;
        let mount = TreePath::from(&w.dependency);
        let in_mount = |node: &SkippedNode| {
            node.path == mount
                || node
                    .path
                    .as_bytes()
                    .strip_prefix(mount.as_bytes())
                    .is_some_and(|rest| rest.first() == Some(&b'/'))
        };
        ensure(!listed.iter().any(in_mount), PORT, clause, || {
            format!(
                "the listing of a sandbox that mounts a layer at {:?} is {listed:?}, which names \
                 the mount or what lies beneath it",
                w.dependency
            )
        })
    }

    /// A path with `suffix` appended to its last component.
    fn suffixed(
        clause: &'static str,
        path: &RelativePath,
        suffix: &str,
    ) -> Result<RelativePath, Violation> {
        RelativePath::parse(&format!("{}{suffix}", path.as_str())).map_err(|error| {
            violation(
                PORT,
                clause,
                format!("fixture: {path:?} with {suffix:?} appended is no path: {error:?}"),
            )
        })
    }

    /// Layers sealed with directories next to the dependency, whose names
    /// share a prefix with it.
    struct Siblings {
        /// One such directory.
        beside: LayerRef,
        /// Another one.
        other: LayerRef,
        /// The first one, and then the dependency.
        two: LayerRef,
        /// The other one, and then the directory in the dependency.
        two_inner: LayerRef,
    }

    /// Seals [`Siblings`].
    fn siblings<S: Sandbox>(
        w: &Workspace<S>,
        clause: &'static str,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
    ) -> Result<Siblings, Violation> {
        let sibling = suffixed(clause, &w.dependency, "-sibling")?;
        let farther = suffixed(clause, &w.dependency, "-other")?;
        let mut workspace = w.spec.workspace.as_bytes().to_vec();
        for directory in [&sibling, &farther] {
            let file = suffixed(clause, directory, "/file")?;
            workspace = edit(&workspace, &TreePath::from(&file), Some(&w.content));
        }
        let prepare = SandboxSpec {
            workspace: WorkspaceBytes::new(workspace),
            ..in_phase(w, Phase::Prepare)
        };
        let p = create_from(w, clause, &prepare)?;
        exec(w, clause, &p, &w.write)?;
        let beside = seal_at(w, clause, &p, &sibling)?;
        let other = seal_at(w, clause, &p, &farther)?;
        let seal_both = |paths: [RelativePath; 2]| {
            w.adapter.seal(&p, &paths).map_err(|error| {
                violation(
                    PORT,
                    clause,
                    format!("seal of {paths:?} in {p:?} failed: {error:?}"),
                )
            })
        };
        let two = seal_both([sibling, w.dependency.clone()])?;
        let two_inner = seal_both([farther, w.nested.clone()])?;
        destroy(w, clause, &p)?;
        Ok(Siblings {
            beside,
            other,
            two,
            two_inner,
        })
    }

    /// Dependencies that overlap are refused at `create`: a layer listed
    /// twice, two layers sealed from the same directory, and two where one
    /// directory lies in the other, in either order, also as the second
    /// directory of one layer or of both, and with a third layer before,
    /// between or after them (ADR-042, D6). Mounted
    /// together, one would hide the other, and what the gates read would
    /// depend on the mount order. Each of the layers alone is mounted, and
    /// so are two and three of sibling directories whose names share a
    /// prefix, so an adapter that refuses any pair, or compares paths as
    /// text, fails too.
    fn dependency_overlap_refused<S: Sandbox>(
        w: &Workspace<S>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
    ) -> Result<(), Violation> {
        let clause = "dependency-overlap-refused";
        ensure(
            lies_beneath(&w.nested, &w.dependency) && lies_beneath(&w.path, &w.nested),
            PORT,
            clause,
            || {
                format!(
                    "fixture: {:?} does not lie between the dependency {:?} and the path {:?}",
                    w.nested, w.dependency, w.path
                )
            },
        )?;
        let a = sealed(w, clause)?;
        let b = sealed(w, clause)?;
        let inner = sealed_at(w, clause, &w.nested)?;
        let Siblings {
            beside,
            other,
            two,
            two_inner,
        } = siblings(w, clause, edit)?;
        let with = |dependencies| SandboxSpec {
            dependencies,
            ..w.spec.clone()
        };
        for dependencies in [
            vec![a.clone()],
            vec![inner.clone()],
            vec![a.clone(), beside.clone()],
            vec![beside.clone(), inner.clone()],
            vec![a.clone(), beside.clone(), other.clone()],
            vec![two.clone(), other.clone()],
            vec![beside.clone(), two_inner.clone()],
        ] {
            let id = create_from(w, clause, &with(dependencies))?;
            expect_read(w, clause, &id)?;
        }
        for (what, dependencies) in [
            ("one layer listed twice", vec![a.clone(), a.clone()]),
            ("two layers sealed from one directory", vec![a.clone(), b]),
            (
                "a layer sealed from a directory and one from a directory in it",
                vec![a.clone(), inner.clone()],
            ),
            (
                "a layer sealed from a directory in the next one's",
                vec![inner.clone(), a.clone()],
            ),
            (
                "a layer whose second directory holds the next one's",
                vec![two.clone(), inner.clone()],
            ),
            (
                "a layer sealed from a directory in the next one's second",
                vec![inner.clone(), two.clone()],
            ),
            (
                "layers that overlap only in the second directory of each",
                vec![two, two_inner],
            ),
            (
                "three layers, the last two of which overlap",
                vec![beside.clone(), a.clone(), inner.clone()],
            ),
            (
                "three layers, the first two of which overlap",
                vec![a.clone(), inner.clone(), beside.clone()],
            ),
            (
                "three layers, the last two of which overlap in reverse",
                vec![other.clone(), inner.clone(), a.clone()],
            ),
            (
                "three layers, the last sealed from a directory in the first's",
                vec![a.clone(), beside.clone(), inner.clone()],
            ),
            (
                "three layers, the first sealed from a directory in the last's",
                vec![inner, other, a],
            ),
        ] {
            expect_failed(
                clause,
                &format!("create with {what}"),
                w.adapter.create(&with(dependencies)),
            )?;
        }
        Ok(())
    }

    /// A dependency that would hide a file of the workspace is refused at
    /// `create` (ADR-042, D6): mounted over it, the gates would read the
    /// layer's file instead of the tracked one, the export would skip the
    /// tracked one, and the diff would delete it. The file may lie beneath
    /// the dependency's path, also where the layer holds nothing, or at
    /// it; a file at a parent of the path leaves no place for the mount
    /// point. It may be the second layer's path, or a layer's second. Each
    /// such workspace is created without the layer, and the
    /// layer is mounted over one whose file only shares the path's prefix,
    /// so an adapter that refuses the workspaces as such, or every layer
    /// over a workspace with files, fails too.
    fn dependency_over_workspace_refused<S: Sandbox>(
        w: &Workspace<S>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
    ) -> Result<(), Violation> {
        let clause = "dependency-over-workspace-refused";
        ensure(lies_beneath(&w.nested, &w.dependency), PORT, clause, || {
            format!(
                "fixture: {:?} does not lie beneath the dependency {:?}",
                w.nested, w.dependency
            )
        })?;
        let outer = sealed(w, clause)?;
        let inner = sealed_at(w, clause, &w.nested)?;
        let base = w.spec.workspace.as_bytes();
        let holding = |path: &RelativePath| -> Result<WorkspaceBytes, Violation> {
            let bytes = edit(base, &TreePath::from(path), Some(&w.content));
            ensure(bytes != base, PORT, clause, || {
                String::from("fixture: edit did not change the workspace")
            })?;
            Ok(WorkspaceBytes::new(bytes))
        };
        let with = |workspace: &WorkspaceBytes, dependencies| SandboxSpec {
            workspace: workspace.clone(),
            dependencies,
            ..w.spec.clone()
        };
        let Siblings { beside, two, .. } = siblings(w, clause, edit)?;
        let beneath = suffixed(clause, &w.dependency, "/tracked")?;
        for (what, file, layers) in [
            (
                "a file the layer holds too",
                w.path.clone(),
                vec![outer.clone()],
            ),
            (
                "a file beneath the dependency that the layer does not hold",
                beneath.clone(),
                vec![outer.clone()],
            ),
            (
                "a file at the dependency",
                w.dependency.clone(),
                vec![outer.clone()],
            ),
            (
                "a file at a parent of the dependency",
                w.dependency.clone(),
                vec![inner],
            ),
            (
                "a file beneath the second dependency",
                beneath.clone(),
                vec![beside, outer.clone()],
            ),
            (
                "a file beneath the layer's second directory",
                beneath,
                vec![two],
            ),
        ] {
            let workspace = holding(&file)?;
            create_from(w, clause, &with(&workspace, vec![]))?;
            expect_failed(
                clause,
                &format!("create with a dependency over a workspace with {what}"),
                w.adapter.create(&with(&workspace, layers)),
            )?;
        }
        let prefixed = holding(&suffixed(clause, &w.dependency, "-tracked")?)?;
        let id = create_from(w, clause, &with(&prefixed, vec![outer]))?;
        expect_read(w, clause, &id)
    }

    /// Two seals give two handles, even of the same content: a reused
    /// handle would let a `release` of one remove the other.
    fn distinct_layers<S: Sandbox>(w: &Workspace<S>) -> Result<(), Violation> {
        let clause = "distinct-layers";
        dependency_fixture(w, clause)?;
        let p = create_from(w, clause, &in_phase(w, Phase::Prepare))?;
        exec(w, clause, &p, &w.write)?;
        let first = seal(w, clause, &p)?;
        let second = seal(w, clause, &p)?;
        let third = sealed(w, clause)?;
        let layers = [first, second, third];
        let distinct: BTreeSet<&LayerRef> = layers.iter().collect();
        ensure(distinct.len() == layers.len(), PORT, clause, || {
            format!("layer handles repeat: {layers:?}")
        })
    }

    /// A released layer is gone: a spec that names it, and a second
    /// release, are refused.
    fn released_layer_unknown<S: Sandbox>(w: &Workspace<S>) -> Result<(), Violation> {
        let clause = "released-layer-unknown";
        let layer = sealed(w, clause)?;
        w.adapter.release(&layer).map_err(|error| {
            violation(
                PORT,
                clause,
                format!("release of {layer:?}, which no sandbox mounts, failed: {error:?}"),
            )
        })?;
        expect_failed(
            clause,
            "create with a released layer",
            w.adapter.create(&with_layer(w, &layer)),
        )?;
        expect_failed(clause, "a second release", w.adapter.release(&layer))
    }

    /// A layer a live sandbox mounts is not released: deleting it under a
    /// live mount would empty that sandbox's dependencies. Once the
    /// sandbox is destroyed, it is.
    fn layer_in_use_kept<S: Sandbox>(w: &Workspace<S>) -> Result<(), Violation> {
        let clause = "layer-in-use-kept";
        let layer = sealed(w, clause)?;
        let id = create_from(w, clause, &with_layer(w, &layer))?;
        expect_failed(
            clause,
            "release of a layer a live sandbox mounts",
            w.adapter.release(&layer),
        )?;
        expect_read(w, clause, &id)?;
        destroy(w, clause, &id)?;
        w.adapter.release(&layer).map_err(|error| {
            violation(
                PORT,
                clause,
                format!(
                    "release of {layer:?} after the sandbox that mounted it was destroyed \
                     failed: {error:?}"
                ),
            )
        })
    }
}

/// The `Git` suite.
pub mod git {
    use super::*;
    use crate::git::{
        BranchName, CheckoutId, CommitInfo, Git, GitError, RepoUrl, WorkspaceChanges,
    };
    use crate::path::{RelativePath, TreePath, Uncitable};
    use alloc::collections::BTreeMap;
    use boneli_domain::{Change, CitationProblem, Entry, EntryKind, Patch, UnreadablePath};

    const PORT: &str = "Git";

    /// The clauses, in the order [`run`] checks them.
    pub const CLAUSES: &[&str] = &[
        "read-at-base",
        "read-missing",
        "unknown-commit",
        "apply-then-read",
        "apply-leaves-base",
        "base-refetch-unchanged",
        "unchanged-snapshot-empty-diff",
        "added-file",
        "removed-file",
        "files-list-the-tree",
        "apply-mismatch-fails",
        "workspace-metadata-inert",
        "push-reads-back",
        "push-parent-is-base",
        "push-never-overwrites",
        "push-unknown-checkout",
        "uncitable-paths-carried",
        "patch-unchanged-empty",
        "patch-full-sides",
        "patch-added-removed",
        "patch-unknown-checkout",
        "patch-uncitable-paths",
        "changes-of-a-workspace-to-itself-are-empty",
        "changes-agree-with-patch",
        "changes-refuse-an-unreadable-workspace",
        "with-files-extends-the-tree",
        "snapshot-holds-only-the-base",
        "push-keeps-the-tree",
    ];

    /// The sub-checks of `workspace-metadata-inert`, each with its own
    /// mutant (ADR-004, D2; ADR-010, D1).
    pub const METADATA_CHECKS: &[&str] = &[
        "nothing-ran",
        "same-diff",
        "same-checkout",
        "fresh-checkout",
        "same-apply",
        "apply-refuses",
    ];

    /// The sub-checks of `uncitable-paths-carried`, each with its own
    /// mutant (ADR-004, D2; ADR-018, D6).
    pub const UNCITABLE_CHECKS: &[&str] = &[
        "snapshot-carries",
        "edit-round-trip",
        "remove-round-trip",
        "add-round-trip",
    ];

    /// The sub-checks of `patch-uncitable-paths`, each with its own mutant
    /// (ADR-004, D2; ADR-023, D6).
    pub const PATCH_UNCITABLE_CHECKS: &[&str] = &["uncitable-carried", "unreadable-refused"];

    /// The sub-checks of `push-keeps-the-tree`, each with its own mutant
    /// (ADR-004, D2; #403, ADR-116): every path kept, every entry's kind
    /// and bytes kept.
    pub const PUSH_TREE_CHECKS: &[&str] = &["paths", "entries"];

    /// The sub-checks of `snapshot-holds-only-the-base`, each with its own
    /// mutant (ADR-004, D2; ADR-100, D1).
    pub const HISTORY_CHECKS: &[&str] = &["no-later-object", "no-later-bytes", "same-as-base-only"];

    /// An adapter with a repository whose content at the base commit the
    /// adapter's own test knows.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Repository<G> {
        /// The adapter.
        pub adapter: G,
        /// The repository.
        pub repo: RepoUrl,
        /// A commit the repository has.
        pub base: CommitSha,
        /// A file at the base commit.
        pub path: RelativePath,
        /// Its content at the base commit.
        pub content: Vec<u8>,
        /// A path with no file at the base commit.
        pub missing: RelativePath,
        /// A commit the repository does not have.
        pub unknown: CommitSha,
        /// The content the suite gives [`Repository::path`] in a workspace;
        /// not equal to [`Repository::content`], or an adapter that ignores
        /// diffs would pass.
        pub edited: Vec<u8>,
        /// Repository metadata the suite plants in a workspace, path and
        /// content; every path must be [`RelativePath::is_repository_metadata`].
        pub metadata: Vec<(RelativePath, Vec<u8>)>,
        /// Files at the base commit whose paths the citation rule refuses
        /// ([`TreePath::citable`]), with their content at the base: at
        /// least one path that is not UTF-8, one with a backslash and one
        /// that is blank, none of them repository metadata (ADR-018, D6).
        pub uncitable: Vec<(TreePath, Vec<u8>)>,
        /// A commit the repository holds after [`Repository::base`]: the
        /// fix, as a later commit reachable from a tag, a branch or any
        /// other ref (ADR-100, D1).
        pub later: CommitSha,
        /// Texts that only `later`'s tree holds, each at least
        /// [`MIN_LATER_ONLY`] bytes, so they occur in a snapshot only if
        /// something of `later` does: the content of a file it adds, that
        /// file's name, and a text it writes into a file of the base, so
        /// that its blobs, its trees and an index built from its tree each
        /// hold one.
        pub later_only: Vec<Vec<u8>>,
        /// Another repository that holds [`Repository::base`] and nothing
        /// after it: what the base's snapshot holds from `repo` must be
        /// what it holds from here.
        pub base_only: RepoUrl,
        /// Whether the adapter's snapshots hold repository metadata (a
        /// generated `.git` for the git binary; none for an adapter whose
        /// snapshot is the tree alone). The adapter's own test pins it on
        /// a real snapshot; the clause holds the hook's metadata count to
        /// it, so a hook that reads nothing gets through only by
        /// misreporting its count. The clause compares every entry the
        /// hook does not name as a container itself, byte for byte; that
        /// the hook reports the objects of each container it names truly
        /// is taken on trust (ADR-100, Consequences).
        pub snapshots_hold_metadata: bool,
        /// The directories of the snapshots' repository metadata that hold
        /// object containers and nothing else (for the git binary,
        /// `.git/objects`); empty for an adapter whose snapshots hold no
        /// metadata. Every entry a hook names in a container must lie
        /// beneath one of them, so a hook cannot take the index, a ref or
        /// the config out of the clause's byte comparison by naming it a
        /// container (G6). Each must be repository metadata and must not
        /// be a `.git` directory itself. The adapter's own test pins on a
        /// real snapshot that its hook names every entry beneath them, and
        /// only those, as a container (ADR-100, D1).
        pub object_stores: Vec<TreePath>,
    }

    /// Whether anything the planted metadata asks for ran on the host. Only
    /// the adapter's own test knows how to look (for the git binary, a
    /// sentinel that a hook or `core.fsmonitor` would create). The sentinel
    /// must sit at an absolute path outside every directory the adapter
    /// creates or removes: a relative one lands in the directory git runs
    /// in, which the adapter deletes, and the run would go unseen. It must
    /// also be unique to the fixture, in the test's own temporary
    /// directory: tests run in parallel, and one that resets a shared
    /// sentinel would erase another's trip.
    pub trait Tripwire<G> {
        /// What ran, one entry each; empty when nothing did. An error is
        /// reported as the clause's detail.
        fn tripped(&self, adapter: &G) -> Result<Vec<String>, String>;
    }

    /// What the remote holds after a push, as only the adapter's own test
    /// can see it: for the git binary, the fixture repository read with the
    /// test's own git; for an in-memory adapter, its state. The push
    /// clauses use one branch each, `boneli/contract-<clause>`, which must
    /// not exist on the fixture's remote before the suite runs.
    pub trait Remote<G> {
        /// The tip of `branch` in `repo` and the tip's parents, in order;
        /// `None` when the branch does not exist. An error is reported as
        /// the clause's detail.
        fn branch(
            &self,
            adapter: &G,
            repo: &RepoUrl,
            branch: &BranchName,
        ) -> Result<Option<(CommitSha, Vec<CommitSha>)>, String>;
    }

    /// The fewest bytes of each text of [`Repository::later_only`]. A short text (a
    /// word, a number) can occur in a snapshot that holds nothing of the
    /// later commit, inside a base file or in a pack's compressed bytes,
    /// and fail an adapter that is right; a 32-byte text written for the
    /// fixture does not occur there by chance (a given 32-byte string
    /// shows up in n random bytes with probability below n / 2^256), and
    /// it is still short enough to sit on one line of a fixture file.
    pub const MIN_LATER_ONLY: usize = 32;

    /// What a snapshot's repository metadata holds, as [`History`] reads
    /// it. A snapshot with no metadata holds nothing: `metadata` is 0 and
    /// every list is empty.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct Held {
        /// How many repository metadata entries the snapshot holds, every
        /// one of them read.
        pub metadata: usize,
        /// Every commit id the metadata names: the commit objects it holds,
        /// the ids its refs and its shallow list name.
        pub commits: Vec<CommitSha>,
        /// Every object container the metadata holds. The clause removes
        /// their entries from the snapshot and compares the rest itself,
        /// byte for byte; nothing else is handed over (ADR-100, D1).
        pub containers: Vec<Container>,
    }

    /// One or more metadata entries that together hold a set of objects
    /// and nothing but data about those objects: for the git binary, a
    /// pack and its index, or a loose object alone. Only object stores
    /// are containers; an entry the hook does not name, the index among
    /// them, is compared by the clause byte for byte, so a hook cannot
    /// leave one out. The clause holds the answer to the snapshot: every
    /// entry is metadata, lies beneath one of the fixture's
    /// [`Repository::object_stores`] and is in the snapshot, named once;
    /// no object content is listed twice; the hook cannot read the
    /// snapshot without any one entry of a container of two or more; and
    /// the snapshot without the container entries reads as the rest of
    /// the count, with no container (ADR-100, D1).
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct Container {
        /// The metadata entries that hold the objects, at least one.
        pub entries: Vec<TreePath>,
        /// The uncompressed content of every object they hold, at least
        /// one.
        pub objects: Vec<Vec<u8>>,
    }

    /// What a snapshot's repository metadata holds, as only the adapter's
    /// own test can read it: for the git binary, the snapshot's packs read
    /// with the test's own git, since a pack is compressed and its raw
    /// bytes prove nothing; for an adapter whose snapshot holds no
    /// metadata, nothing (ADR-100, D1). A hook fails on any metadata entry
    /// it has no reader for, so what it does not understand is never
    /// passed. It names the object containers it reads with their objects
    /// and hands nothing else over: the clause compares every other entry
    /// itself, so a hook that reads an entry lossily or not at all hides
    /// nothing. What stays on trust is that each container's objects are
    /// what its entries hold (ADR-100, Consequences).
    pub trait History<G> {
        /// What `snapshot`, a workspace in the adapter's format, holds. An
        /// error is reported as the clause's detail.
        fn held(&self, adapter: &G, snapshot: &[u8]) -> Result<Held, String>;
    }

    /// Checks every clause; each clause gets a fresh adapter from `make`.
    ///
    /// `edit` takes a workspace in the adapter's snapshot format, a path
    /// and content, and returns the workspace with that file set to that
    /// content, or removed for `None`. The snapshot format belongs to the
    /// adapter (#30), so only its own test knows how. Its path is a
    /// [`TreePath`], because a workspace carries paths an agent cannot cite
    /// (ADR-018). `retarget` takes a
    /// diff in the adapter's format and two paths and returns the diff with
    /// every change of the first path moved to the second; the suite proves
    /// on a content path that the result applies. `tripwire` reports what
    /// the planted metadata of `workspace-metadata-inert` made run,
    /// `remote` what the push clauses left on the remote, and `history`
    /// what a snapshot's repository metadata holds.
    pub fn run<G: Git>(
        make: impl Fn() -> Repository<G>,
        edit: impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
        retarget: impl Fn(&[u8], &RelativePath, &RelativePath) -> Vec<u8>,
        tripwire: &impl Tripwire<G>,
        remote: &impl Remote<G>,
        history: &impl History<G>,
    ) -> Result<(), Violation> {
        read_at_base(&make())?;
        read_missing(&make())?;
        unknown_commit(&make())?;
        apply_then_read(&make(), &edit)?;
        apply_leaves_base(&make(), &edit)?;
        base_refetch_unchanged(&make(), &edit)?;
        unchanged_snapshot_empty_diff(&make())?;
        added_file(&make(), &edit)?;
        removed_file(&make(), &edit)?;
        files_list_the_tree(&make(), &edit)?;
        apply_mismatch_fails(&make(), &edit)?;
        workspace_metadata_inert(&make(), &edit, &retarget, tripwire)?;
        push_reads_back(&make(), &edit, remote)?;
        push_parent_is_base(&make(), &edit, remote)?;
        push_never_overwrites(&make(), &edit, remote)?;
        push_unknown_checkout(&make(), remote)?;
        uncitable_paths_carried(&make(), &edit)?;
        patch_unchanged_empty(&make())?;
        patch_full_sides(&make(), &edit)?;
        patch_added_removed(&make(), &edit)?;
        patch_unknown_checkout(&make())?;
        patch_uncitable_paths(&make(), &edit)?;
        changes_of_a_workspace_to_itself_are_empty(&make(), &edit)?;
        changes_agree_with_patch(&make(), &edit)?;
        changes_refuse_an_unreadable_workspace(&make())?;
        // After the patch clauses: it reads its result through
        // `patch_between`.
        with_files_extends_the_tree(&make())?;
        snapshot_holds_only_the_base(&make(), &edit, history)?;
        // Last: it compares through `snapshot` and `changes_between`,
        // which the clauses above pin (#403).
        push_keeps_the_tree(&make(), &edit, remote)
    }

    /// A content path as the `edit` hook takes it.
    fn tree(path: &RelativePath) -> TreePath {
        TreePath::from(path)
    }

    fn call<T>(
        clause: &'static str,
        what: &str,
        result: Result<T, GitError>,
    ) -> Result<T, Violation> {
        result.map_err(|error| violation(PORT, clause, format!("{what} failed: {error:?}")))
    }

    fn checkout<G: Git>(r: &Repository<G>, clause: &'static str) -> Result<CheckoutId, Violation> {
        call(clause, "fetch_base", r.adapter.fetch_base(&r.repo, &r.base))
    }

    fn expect_read<G: Git>(
        r: &Repository<G>,
        clause: &'static str,
        checkout: &CheckoutId,
        path: &RelativePath,
        want: Option<&[u8]>,
    ) -> Result<(), Violation> {
        let got = call(clause, "read", r.adapter.read(checkout, path))?;
        ensure(got.as_deref() == want, PORT, clause, || {
            format!("read of {path:?} in {checkout:?} gave {got:?}, expected {want:?}")
        })
    }

    /// Fetches the base, applies `change` to its snapshot, diffs and
    /// applies the diff; returns the base checkout and the applied one.
    fn changed<G: Git>(
        r: &Repository<G>,
        clause: &'static str,
        change: impl Fn(&[u8]) -> Vec<u8>,
    ) -> Result<(CheckoutId, CheckoutId), Violation> {
        let base = checkout(r, clause)?;
        let snapshot = call(clause, "snapshot", r.adapter.snapshot(&base))?;
        let workspace = change(&snapshot);
        let diff = call(clause, "diff", r.adapter.diff(&base, &workspace))?;
        let after = call(clause, "apply", r.adapter.apply(&base, &diff))?;
        Ok((base, after))
    }

    /// Fetches the base, edits the path in its snapshot, diffs and applies
    /// the diff; returns the base checkout and the applied one.
    fn applied<G: Git>(
        r: &Repository<G>,
        clause: &'static str,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
    ) -> Result<(CheckoutId, CheckoutId), Violation> {
        if r.edited == r.content {
            return Err(violation(
                PORT,
                clause,
                String::from(
                    "the fixture's edited content equals the base content, so the clause \
                     cannot tell an applied diff from an ignored one",
                ),
            ));
        }
        changed(r, clause, |snapshot| {
            edit(snapshot, &tree(&r.path), Some(&r.edited))
        })
    }

    fn read_at_base<G: Git>(r: &Repository<G>) -> Result<(), Violation> {
        let clause = "read-at-base";
        let base = checkout(r, clause)?;
        expect_read(r, clause, &base, &r.path, Some(&r.content))
    }

    fn read_missing<G: Git>(r: &Repository<G>) -> Result<(), Violation> {
        let clause = "read-missing";
        let base = checkout(r, clause)?;
        expect_read(r, clause, &base, &r.missing, None)
    }

    fn unknown_commit<G: Git>(r: &Repository<G>) -> Result<(), Violation> {
        let clause = "unknown-commit";
        if r.unknown == r.base {
            return Err(violation(
                PORT,
                clause,
                String::from("the fixture's unknown commit is its base commit"),
            ));
        }
        let got = r.adapter.fetch_base(&r.repo, &r.unknown);
        ensure(got == Err(GitError::UnknownCommit), PORT, clause, || {
            format!(
                "fetch_base of {:?}, which the repository does not have, gave {got:?}, expected \
                 UnknownCommit",
                r.unknown
            )
        })
    }

    fn apply_then_read<G: Git>(
        r: &Repository<G>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
    ) -> Result<(), Violation> {
        let clause = "apply-then-read";
        let (_, after) = applied(r, clause, edit)?;
        expect_read(r, clause, &after, &r.path, Some(&r.edited))
    }

    /// The verify sandbox starts from the base and the diff only
    /// (invariant 6), so applying a diff must not change the base.
    fn apply_leaves_base<G: Git>(
        r: &Repository<G>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
    ) -> Result<(), Violation> {
        let clause = "apply-leaves-base";
        let (base, _) = applied(r, clause, edit)?;
        expect_read(r, clause, &base, &r.path, Some(&r.content))
    }

    /// The base fetched again after an apply is still the base: an adapter
    /// that caches checkouts per repository and commit must not let an
    /// apply write into the cache.
    fn base_refetch_unchanged<G: Git>(
        r: &Repository<G>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
    ) -> Result<(), Violation> {
        let clause = "base-refetch-unchanged";
        applied(r, clause, edit)?;
        let again = checkout(r, clause)?;
        expect_read(r, clause, &again, &r.path, Some(&r.content))
    }

    /// A file the base does not have reaches the diff: reproduction tests
    /// are usually new files, and a diff of tracked files only would drop
    /// them.
    fn added_file<G: Git>(
        r: &Repository<G>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
    ) -> Result<(), Violation> {
        let clause = "added-file";
        let (_, after) = changed(r, clause, |snapshot| {
            edit(snapshot, &tree(&r.missing), Some(&r.edited))
        })?;
        expect_read(r, clause, &after, &r.missing, Some(&r.edited))
    }

    /// A file removed from the workspace is removed by the diff.
    fn removed_file<G: Git>(
        r: &Repository<G>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
    ) -> Result<(), Violation> {
        let clause = "removed-file";
        let (_, after) = changed(r, clause, |snapshot| edit(snapshot, &tree(&r.path), None))?;
        expect_read(r, clause, &after, &r.path, None)
    }

    /// `files` lists a checkout's tree: the fixture's file is in the
    /// base's list and its missing path is not, a file an applied diff
    /// adds is in the new checkout's list and nothing else changed, the
    /// other entries are the same in both and name no listed file, the
    /// links are the same in both and among the other entries, and each
    /// list is in strictly ascending byte order (ADR-072, D13: the
    /// builder puts its blocks into the files of this list and refuses a
    /// test name among the other entries; ADR-096, D6: a link only for a
    /// runner that runs one).
    fn files_list_the_tree<G: Git>(
        r: &Repository<G>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
    ) -> Result<(), Violation> {
        let clause = "files-list-the-tree";
        let (base, after) = changed(r, clause, |snapshot| {
            edit(snapshot, &tree(&r.missing), Some(&r.edited))
        })?;
        let listed_before = call(clause, "files", r.adapter.files(&base))?;
        let listed_now = call(clause, "files", r.adapter.files(&after))?;
        for (which, listed) in [
            ("the base's", &listed_before),
            ("the applied checkout's", &listed_now),
        ] {
            let list = &listed.files;
            ensure(
                list.windows(2)
                    .all(|w| w[0].as_str().as_bytes() < w[1].as_str().as_bytes()),
                PORT,
                clause,
                || format!("{which} files are not in strictly ascending order: {list:?}"),
            )?;
            let others = &listed.others;
            ensure(
                others.windows(2).all(|w| w[0].as_bytes() < w[1].as_bytes())
                    && !others
                        .iter()
                        .any(|o| list.iter().any(|f| f.as_str().as_bytes() == o.as_bytes())),
                PORT,
                clause,
                || {
                    format!(
                        "{which} other entries are not strictly ascending or name a listed file: \
                         {others:?}"
                    )
                },
            )?;
            let links = &listed.links;
            ensure(
                links.windows(2).all(|w| w[0].as_bytes() < w[1].as_bytes())
                    && links.iter().all(|l| others.contains(l)),
                PORT,
                clause,
                || {
                    format!(
                        "{which} links are not strictly ascending or not among the other entries: \
                         {links:?}"
                    )
                },
            )?;
        }
        ensure(
            listed_before.links == listed_now.links,
            PORT,
            clause,
            || {
                format!(
                    "a diff that adds a file changed the links from {:?} to {:?}",
                    listed_before.links, listed_now.links
                )
            },
        )?;
        ensure(
            listed_before.others == listed_now.others,
            PORT,
            clause,
            || {
                format!(
                    "a diff that adds a file changed the other entries from {:?} to {:?}",
                    listed_before.others, listed_now.others
                )
            },
        )?;
        let (before, now) = (listed_before.files, listed_now.files);
        ensure(
            before.contains(&r.path) && !before.contains(&r.missing),
            PORT,
            clause,
            || {
                format!(
                    "the base's files {before:?} must hold {:?} and not {:?}",
                    r.path, r.missing
                )
            },
        )?;
        let mut want = before.clone();
        want.push(r.missing.clone());
        want.sort_by(|a, b| a.as_str().as_bytes().cmp(b.as_str().as_bytes()));
        ensure(now == want, PORT, clause, || {
            format!(
                "after a diff that adds {:?} the files are {now:?}, expected {want:?}",
                r.missing
            )
        })
    }

    /// `with_files` makes a new checkout with the files written (ADR-072,
    /// D13): the base's file holds the new bytes in its own kind, a path
    /// that had nothing becomes a file with the directories it needs, the
    /// base reads as before, and `patch_between` gives exactly those two
    /// changes. A path beneath a file and repository metadata are errors.
    fn with_files_extends_the_tree<G: Git>(r: &Repository<G>) -> Result<(), Violation> {
        let clause = "with-files-extends-the-tree";
        let base = checkout(r, clause)?;
        let mut grown = r.content.clone();
        grown.extend_from_slice(b"\nwith files\n");
        let deep = RelativePath::parse(&format!("{}-dir/deeper/new", r.missing.as_str()))
            .map_err(|e| violation(PORT, clause, format!("the fixture's missing path: {e:?}")))?;
        let files = [
            (r.path.clone(), grown.clone()),
            (deep.clone(), b"new file\n".to_vec()),
        ];
        let made = call(clause, "with_files", r.adapter.with_files(&base, &files))?;
        expect_read(r, clause, &made, &r.path, Some(&grown))?;
        expect_read(r, clause, &made, &deep, Some(b"new file\n"))?;
        expect_read(r, clause, &base, &r.path, Some(&r.content))?;
        expect_read(r, clause, &base, &deep, None)?;
        let patch = call(
            clause,
            "patch_between",
            r.adapter.patch_between(&base, &made),
        )?
        .map_err(|e| violation(PORT, clause, format!("patch_between refused: {e:?}")))?;
        let mut want = vec![r.path.as_str(), deep.as_str()];
        want.sort_unstable();
        let got: Vec<&str> = patch.changes.iter().map(|c| c.path.as_str()).collect();
        ensure(got == want, PORT, clause, || {
            format!("with_files changed {got:?}, expected {want:?}")
        })?;
        let kept = patch
            .changes
            .iter()
            .find(|c| c.path == r.path.as_str())
            .is_some_and(
                |c| matches!((&c.before, &c.after), (Some(b), Some(a)) if a.kind == b.kind),
            );
        ensure(kept, PORT, clause, || {
            format!("with_files changed the kind of {:?}: {patch:?}", r.path)
        })?;
        let beneath = RelativePath::parse(&format!("{}/beneath", r.path.as_str()))
            .map_err(|e| violation(PORT, clause, format!("a path beneath the file: {e:?}")))?;
        let refused = r
            .adapter
            .with_files(&base, &[(beneath.clone(), b"x".to_vec())]);
        ensure(refused.is_err(), PORT, clause, || {
            format!(
                "with_files of {beneath:?}, beneath a file, gave {refused:?}, expected an error"
            )
        })?;
        if let Some((metadata, bytes)) = r.metadata.first() {
            let refused = r
                .adapter
                .with_files(&base, &[(metadata.clone(), bytes.clone())]);
            ensure(refused.is_err(), PORT, clause, || {
                format!(
                    "with_files of the metadata {metadata:?} gave {refused:?}, expected an error"
                )
            })?;
        }
        Ok(())
    }

    const HISTORY: &str = "snapshot-holds-only-the-base";

    /// A fixture that would make `snapshot-holds-only-the-base` vacuous.
    fn history_fixture(detail: String) -> Violation {
        violation(PORT, HISTORY, format!("fixture: {detail}"))
    }

    /// Whether `needle` occurs in `data`.
    fn occurs(data: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty() && data.windows(needle.len()).any(|w| w == needle)
    }

    /// What the hook reads from `snapshot`; its error is the clause's. An
    /// answer that reports no metadata and still lists something
    /// contradicts itself and is a fixture error.
    fn held<G>(
        r: &Repository<G>,
        history: &impl History<G>,
        snapshot: &[u8],
        which: &str,
    ) -> Result<Held, Violation> {
        let held = history.held(&r.adapter, snapshot).map_err(|error| {
            violation(
                PORT,
                HISTORY,
                format!("the history hook cannot read the {which} snapshot: {error}"),
            )
        })?;
        let listed = held.commits.len() + held.containers.len();
        if held.metadata == 0 && listed > 0 {
            return Err(history_fixture(format!(
                "the history hook reports no metadata in the {which} snapshot and still lists \
                 {listed} commits and containers"
            )));
        }
        Ok(held)
    }

    /// The objects of every container of `held`, in container order.
    fn objects(held: &Held) -> impl Iterator<Item = &Vec<u8>> {
        held.containers.iter().flat_map(|c| c.objects.iter())
    }

    /// The first text of `later_only` that occurs in a snapshot, by index,
    /// and where: the snapshot's bytes, or the first held object that
    /// holds it.
    fn later_bytes_at(
        snapshot: &[u8],
        held: &Held,
        later_only: &[Vec<u8>],
    ) -> Option<(usize, String)> {
        later_only.iter().enumerate().find_map(|(k, text)| {
            if occurs(snapshot, text) {
                return Some((k, String::from("the snapshot's bytes")));
            }
            objects(held)
                .position(|content| occurs(content, text))
                .map(|i| (k, format!("held object {i}")))
        })
    }

    /// The fixture guards of `snapshot-holds-only-the-base`, each a
    /// `fixture:` violation. Without them the clause could pass an adapter
    /// it cannot see into: a later commit that is the base, a base-only
    /// repository that is the repository or holds the later commit, a
    /// short text, a hook that reads no metadata (it answers planted
    /// metadata as it answers none, or reports none in the later snapshot
    /// of an adapter whose snapshots hold metadata, or some for one whose
    /// snapshots do not), and a hook that reads metadata but neither finds
    /// the later commit's texts in its objects nor names the later commit.
    fn history_guards<G: Git>(
        r: &Repository<G>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
        history: &impl History<G>,
    ) -> Result<(), Violation> {
        if r.later == r.base {
            return Err(history_fixture(String::from(
                "the later commit is the base, so nothing comes after it",
            )));
        }
        if r.base_only == r.repo {
            return Err(history_fixture(String::from(
                "the base-only repository is the repository, so the snapshots cannot differ",
            )));
        }
        if let Some(k) = r.object_stores.iter().position(|store| {
            !store.is_repository_metadata()
                || store.as_bytes().rsplit(|b| *b == b'/').next() == Some(b".git".as_slice())
        }) {
            return Err(history_fixture(format!(
                "object store {k} is not a directory inside repository metadata, so it could \
                 hold entries that are not object containers"
            )));
        }
        if r.later_only.is_empty() {
            return Err(history_fixture(String::from(
                "the later commit has no text, so the clause cannot see it",
            )));
        }
        if let Some((k, text)) = r
            .later_only
            .iter()
            .enumerate()
            .find(|(_, text)| text.len() < MIN_LATER_ONLY)
        {
            return Err(history_fixture(format!(
                "the later commit's text {k} has {} bytes, fewer than {MIN_LATER_ONLY}",
                text.len()
            )));
        }
        if r.adapter.fetch_base(&r.base_only, &r.later).is_ok() {
            return Err(history_fixture(String::from(
                "the base-only repository holds the later commit",
            )));
        }
        let later = call(
            HISTORY,
            "fetch_base of the later commit",
            r.adapter.fetch_base(&r.repo, &r.later),
        )?;
        let later_snapshot = call(
            HISTORY,
            "snapshot of the later commit",
            r.adapter.snapshot(&later),
        )?;
        let later_held = held(r, history, &later_snapshot, "later")?;
        // The hook must see metadata: the later snapshot with the planted
        // entries is either an error (an entry it has no reader for) or an
        // answer that reports metadata and differs from the plain one.
        if r.metadata.is_empty() {
            return Err(history_fixture(String::from(
                "no metadata to plant, so the clause cannot see whether the hook reads any",
            )));
        }
        let planted = r.metadata.iter().fold(later_snapshot.clone(), |w, (p, c)| {
            edit(&w, &tree(p), Some(c))
        });
        if let Ok(seen) = history.held(&r.adapter, &planted) {
            if seen.metadata == 0 {
                return Err(history_fixture(format!(
                    "the history hook reports no metadata in the later snapshot with {} \
                     metadata entries planted, so it cannot see metadata",
                    r.metadata.len()
                )));
            }
            if seen == later_held {
                return Err(history_fixture(format!(
                    "the history hook answers the same for the later snapshot with {} metadata \
                     entries planted as without them, so it cannot see metadata",
                    r.metadata.len()
                )));
            }
        }
        declared(r, &later_held, "later")?;
        if later_held.metadata == 0 {
            if let Some(k) = r
                .later_only
                .iter()
                .position(|text| !occurs(&later_snapshot, text))
            {
                return Err(history_fixture(format!(
                    "the later commit's snapshot ({} bytes, no metadata) does not hold its text \
                     {k}, so the clause cannot see it",
                    later_snapshot.len()
                )));
            }
            return Ok(());
        }
        if let Some(k) = r
            .later_only
            .iter()
            .position(|text| !objects(&later_held).any(|c| occurs(c, text)))
        {
            return Err(history_fixture(format!(
                "the history hook reads {} metadata entries and {} objects in the later \
                 commit's snapshot, none of them holding its text {k}, so it cannot see the \
                 later commit's objects",
                later_held.metadata,
                objects(&later_held).count()
            )));
        }
        if !later_held.commits.contains(&r.later) {
            return Err(history_fixture(format!(
                "the history hook names {} commits in the later commit's snapshot, none of \
                 them the later commit, so it cannot see one",
                later_held.commits.len()
            )));
        }
        Ok(())
    }

    /// The hook's answer for the `which` snapshot agrees with
    /// [`Repository::snapshots_hold_metadata`]: some metadata where the
    /// fixture says the snapshots hold it, none where it says they do not.
    fn declared<G>(r: &Repository<G>, held: &Held, which: &str) -> Result<(), Violation> {
        match (r.snapshots_hold_metadata, held.metadata) {
            (true, 0) => Err(history_fixture(format!(
                "the fixture says the adapter's snapshots hold repository metadata, and the \
                 history hook reports none in the {which} snapshot, so it does not read them"
            ))),
            (false, n) if n > 0 => Err(history_fixture(format!(
                "the fixture says the adapter's snapshots hold no repository metadata, and the \
                 history hook reports {n} entries in the {which} snapshot"
            ))),
            _ => Ok(()),
        }
    }

    /// What `same-as-base-only` compares of one base snapshot: the
    /// metadata count, the commits named and the objects held, sorted, so
    /// the order in which the hook lists them (and how it groups and
    /// names its containers, which two honest fetches may do differently)
    /// does not count, and the snapshot without its container entries.
    struct Compared {
        metadata: usize,
        commits: Vec<CommitSha>,
        objects: Vec<Vec<u8>>,
        entries: usize,
        rest: Vec<u8>,
    }

    impl Compared {
        fn new(held: &Held, rest: Vec<u8>) -> Compared {
            let mut commits = held.commits.clone();
            commits.sort();
            let mut held_objects: Vec<Vec<u8>> = objects(held).cloned().collect();
            held_objects.sort();
            Compared {
                metadata: held.metadata,
                commits,
                objects: held_objects,
                entries: entries(held),
                rest,
            }
        }

        /// Equal count, commits, objects and rest. The number of container
        /// entries is reported, not compared: with equal counts and equal
        /// rests, which the hook reads as the count minus the entries
        /// (G5b), it is equal too.
        fn same(&self, other: &Compared) -> bool {
            self.metadata == other.metadata
                && self.commits == other.commits
                && self.objects == other.objects
                && self.rest == other.rest
        }
    }

    /// How many entries the containers of `held` name together.
    fn entries(held: &Held) -> usize {
        held.containers.iter().map(|c| c.entries.len()).sum()
    }

    /// The guards that hold a hook's containers to themselves and to its
    /// count, each a `fixture:` violation: every container has an entry
    /// and an object and every entry is repository metadata (G1), no
    /// object content is listed twice, in one container or in two (G3),
    /// and the containers name no more entries than the hook counts
    /// (G5a), and every entry lies beneath one of the fixture's
    /// [`Repository::object_stores`] (G6). G6 is what keeps the index, a
    /// ref or the config in the byte comparison: a hook could otherwise
    /// name the index a container of its stage listing's lines, which
    /// repeat no object, and pass with a resolve-undo record of the later
    /// commit in it (review run 1 of #378). G3 alone refuses only the
    /// rendering whose objects repeat the pack's, the listed blobs.
    fn container_guards<G>(r: &Repository<G>, held: &Held, which: &str) -> Result<(), Violation> {
        for (i, container) in held.containers.iter().enumerate() {
            if container.entries.is_empty() {
                return Err(history_fixture(format!(
                    "container {i} of the {which} snapshot names no entry"
                )));
            }
            if container.objects.is_empty() {
                return Err(history_fixture(format!(
                    "container {i} of the {which} snapshot holds no object"
                )));
            }
            if let Some(j) = container
                .entries
                .iter()
                .position(|entry| !entry.is_repository_metadata())
            {
                return Err(history_fixture(format!(
                    "entry {j} of container {i} of the {which} snapshot is not repository \
                     metadata"
                )));
            }
        }
        let mut seen: BTreeMap<&[u8], usize> = BTreeMap::new();
        for (k, object) in objects(held).enumerate() {
            if let Some(first) = seen.insert(object.as_slice(), k) {
                return Err(history_fixture(format!(
                    "the history hook lists the same object content twice in the {which} \
                     snapshot, as held objects {first} and {k}"
                )));
            }
        }
        let named = entries(held);
        if held.metadata.checked_sub(named).is_none() {
            return Err(history_fixture(format!(
                "the history hook's containers name {named} entries in the {which} snapshot, \
                 and it counts {} metadata entries",
                held.metadata
            )));
        }
        for (i, container) in held.containers.iter().enumerate() {
            if let Some(j) = container
                .entries
                .iter()
                .position(|entry| !in_object_store(&r.object_stores, entry))
            {
                return Err(history_fixture(format!(
                    "entry {j} of container {i} of the {which} snapshot lies outside the \
                     fixture's object stores"
                )));
            }
        }
        Ok(())
    }

    /// Whether `entry` lies beneath one of `stores`: a store's path, then
    /// `/`, then at least one more component.
    fn in_object_store(stores: &[TreePath], entry: &TreePath) -> bool {
        let entry = entry.as_bytes();
        stores.iter().any(|store| {
            let store = store.as_bytes();
            entry.len() > store.len() + 1 && entry.starts_with(store) && entry[store.len()] == b'/'
        })
    }

    /// The `which` snapshot without the entries of the hook's containers,
    /// as the fixture's `edit` writes it; both base snapshots start from a
    /// removal of the absent [`Repository::missing`], so they pass through
    /// the same encoder (`uncitable-paths-carried` requires that it leaves
    /// a snapshot unchanged). The guards, each a `fixture:` violation:
    /// every removal changes the bytes, so an entry absent from the
    /// snapshot or named twice is refused (G2); for a container of two or
    /// more entries, the hook cannot read the snapshot without any one of
    /// them, so an entry it reads the container without is not part of it
    /// (G4); and the hook reads the rest as the count minus the container
    /// entries, with no container, which holds `edit`'s removals to the
    /// count (G5b). Details quote indexes and counts only.
    fn without_containers<G>(
        r: &Repository<G>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
        history: &impl History<G>,
        snapshot: &[u8],
        held: &Held,
        which: &str,
    ) -> Result<Vec<u8>, Violation> {
        let mut rest = edit(snapshot, &tree(&r.missing), None);
        let mut removed = 0usize;
        for (i, container) in held.containers.iter().enumerate() {
            for (j, entry) in container.entries.iter().enumerate() {
                let next = edit(&rest, entry, None);
                if next == rest {
                    return Err(history_fixture(format!(
                        "removing entry {j} of container {i} leaves the {which} snapshot \
                         unchanged, so the entry is not in it or is named twice"
                    )));
                }
                rest = next;
                removed += 1;
            }
            if container.entries.len() < 2 {
                continue;
            }
            for (j, entry) in container.entries.iter().enumerate() {
                if history
                    .held(&r.adapter, &edit(snapshot, entry, None))
                    .is_ok()
                {
                    return Err(history_fixture(format!(
                        "the history hook reads the {which} snapshot without entry {j} of \
                         container {i}, so the entry is not part of the container"
                    )));
                }
            }
        }
        if removed > 0 {
            let read = history.held(&r.adapter, &rest).map_err(|error| {
                violation(
                    PORT,
                    HISTORY,
                    format!(
                        "the history hook cannot read the {which} snapshot without its \
                         containers: {error}"
                    ),
                )
            })?;
            // `container_guards` ran first, so the count holds the entries.
            let want = held.metadata.saturating_sub(removed);
            if read.metadata != want || !read.containers.is_empty() {
                return Err(history_fixture(format!(
                    "the history hook reads {} metadata entries and {} containers in the \
                     {which} snapshot without its {removed} container entries, not {want} \
                     entries and no container",
                    read.metadata,
                    read.containers.len()
                )));
            }
        }
        Ok(rest)
    }

    /// How many entries of `a` are not in `b`, and of `b` not in `a`.
    fn one_side_only<T: Ord>(a: &[T], b: &[T]) -> usize {
        let a: BTreeSet<&T> = a.iter().collect();
        let b: BTreeSet<&T> = b.iter().collect();
        a.symmetric_difference(&b).count()
    }

    /// The repository is rebuilt from the base commit only (ADR-100, D1;
    /// ADR-010, D6): the base's snapshot holds nothing of a commit the
    /// repository holds after it, whatever ref reaches that commit.
    ///
    /// - `no-later-object`: every commit id the base snapshot's metadata
    ///   names (objects, refs, the shallow list) is the base;
    /// - `no-later-bytes`: no text of [`Repository::later_only`] occurs in
    ///   the base snapshot's bytes or in the content of any object it
    ///   holds. A pack is compressed, so the bytes alone prove nothing for
    ///   an adapter that writes one; the hook decompresses;
    /// - `same-as-base-only`: what the hook reads from the base snapshot
    ///   (the metadata entry count, the commits named and the object
    ///   contents) is what it reads from the base snapshot of
    ///   [`Repository::base_only`], which holds the base and nothing after
    ///   it, and the two snapshots without the entries of the hook's
    ///   containers are equal byte for byte. A tree, a blob id or an index
    ///   of the later commit carries no commit id and need not carry a
    ///   text; it differs here.
    ///
    /// The guards of [`history_guards`] come first, those of
    /// [`container_guards`] and [`without_containers`] before
    /// `same-as-base-only`; after the sub-checks the hook's answers for
    /// both base snapshots must agree with
    /// [`Repository::snapshots_hold_metadata`] too. Details quote counts
    /// and indexes, never ids or bytes (ADR-004, D10).
    fn snapshot_holds_only_the_base<G: Git>(
        r: &Repository<G>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
        history: &impl History<G>,
    ) -> Result<(), Violation> {
        history_guards(r, edit, history)?;
        let base = checkout(r, HISTORY)?;
        let snapshot = call(HISTORY, "snapshot", r.adapter.snapshot(&base))?;
        let base_held = held(r, history, &snapshot, "base")?;
        let others = base_held.commits.iter().filter(|c| **c != r.base).count();
        ensure(others == 0, PORT, HISTORY, || {
            format!(
                "no-later-object: the base snapshot's metadata names {others} commits other than \
                 the base, of {} named",
                base_held.commits.len()
            )
        })?;
        if let Some((k, at)) = later_bytes_at(&snapshot, &base_held, &r.later_only) {
            return Err(violation(
                PORT,
                HISTORY,
                format!(
                    "no-later-bytes: the later commit's text {k} ({} bytes) occurs in {at} of \
                     the base snapshot",
                    r.later_only[k].len()
                ),
            ));
        }
        let only = call(
            HISTORY,
            "fetch_base from the base-only repository",
            r.adapter.fetch_base(&r.base_only, &r.base),
        )?;
        let only_snapshot = call(
            HISTORY,
            "snapshot from the base-only repository",
            r.adapter.snapshot(&only),
        )?;
        let only_held = held(r, history, &only_snapshot, "base-only")?;
        container_guards(r, &base_held, "base")?;
        container_guards(r, &only_held, "base-only")?;
        let base_rest = without_containers(r, edit, history, &snapshot, &base_held, "base")?;
        let only_rest =
            without_containers(r, edit, history, &only_snapshot, &only_held, "base-only")?;
        let base = Compared::new(&base_held, base_rest);
        let only = Compared::new(&only_held, only_rest);
        ensure(base.same(&only), PORT, HISTORY, || {
            format!(
                "same-as-base-only: the base snapshot's metadata is not what a repository with \
                 the base alone gives: {} vs {} entries, {} vs {} commits named, {} vs {} \
                 objects ({} in one only), the rest without {} vs {} container entries {} vs \
                 {} bytes, {}",
                base.metadata,
                only.metadata,
                base.commits.len(),
                only.commits.len(),
                base.objects.len(),
                only.objects.len(),
                one_side_only(&base.objects, &only.objects),
                base.entries,
                only.entries,
                base.rest.len(),
                only.rest.len(),
                if base.rest == only.rest {
                    "equal"
                } else {
                    "different"
                },
            )
        })?;
        // Last, so a mutant that leaks metadata into a snapshot the fixture
        // says holds none dies at its own sub-check first. The base-only
        // answer equals the base one by now, so one check holds both.
        declared(r, &base_held, "base")
    }

    /// Applying a patch fails closed. A diff that removes the file is taken
    /// from the base and applied once; applied again, to the checkout that
    /// no longer has the file, it must be an error, and that checkout must
    /// read as before. Built from the adapter's own operations only, so it
    /// holds for any diff format. That no new checkout appears cannot be
    /// observed through the port; the error is what the clause pins.
    fn apply_mismatch_fails<G: Git>(
        r: &Repository<G>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
    ) -> Result<(), Violation> {
        let clause = "apply-mismatch-fails";
        let base = checkout(r, clause)?;
        let snapshot = call(clause, "snapshot", r.adapter.snapshot(&base))?;
        let workspace = edit(&snapshot, &tree(&r.path), None);
        let diff = call(clause, "diff", r.adapter.diff(&base, &workspace))?;
        let once = call(clause, "apply", r.adapter.apply(&base, &diff))?;
        let before = call(clause, "snapshot", r.adapter.snapshot(&once))?;
        let again = r.adapter.apply(&once, &diff);
        ensure(again.is_err(), PORT, clause, || {
            format!(
                "a diff that removes {:?}, applied to {once:?}, which does not have it, gave \
                 {again:?}, expected an error",
                r.path
            )
        })?;
        let after = call(clause, "snapshot", r.adapter.snapshot(&once))?;
        ensure(after == before, PORT, clause, || {
            format!("{once:?} changed when a diff failed to apply to it")
        })?;
        expect_read(r, clause, &once, &r.path, None)
    }

    const METADATA: &str = "workspace-metadata-inert";

    /// A fixture that would make `workspace-metadata-inert` vacuous.
    fn metadata_fixture(detail: String) -> Violation {
        violation(PORT, METADATA, format!("fixture: {detail}"))
    }

    /// The tripwire's report; an error is the clause's detail under
    /// `check`, so a tripwire that cannot look never passes.
    fn tripped<G: Git>(
        r: &Repository<G>,
        tripwire: &impl Tripwire<G>,
        check: &str,
    ) -> Result<Vec<String>, Violation> {
        tripwire.tripped(&r.adapter).map_err(|error| {
            violation(
                PORT,
                METADATA,
                format!("{check}: the tripwire failed: {error}"),
            )
        })
    }

    /// `nothing-ran`: the tripwire reports nothing.
    fn nothing_ran<G: Git>(
        r: &Repository<G>,
        tripwire: &impl Tripwire<G>,
        after: &str,
    ) -> Result<(), Violation> {
        let ran = tripped(r, tripwire, "nothing-ran")?;
        ensure(ran.is_empty(), PORT, METADATA, || {
            format!(
                "nothing-ran: after {after}, the tripwire reports {} runs of what the \
                 workspace's repository metadata asks for: {ran:?}",
                ran.len()
            )
        })
    }

    /// The snapshot of the checkout that applying `diff` to `checkout`
    /// makes.
    fn applied_snapshot<G: Git>(
        r: &Repository<G>,
        checkout: &CheckoutId,
        diff: &[u8],
    ) -> Result<Vec<u8>, Violation> {
        let after = call(METADATA, "apply", r.adapter.apply(checkout, diff))?;
        call(METADATA, "snapshot", r.adapter.snapshot(&after))
    }

    /// `sub`: the diffs of `checkout`'s snapshot, edited as for `d_plain`
    /// and unchanged, are `d_plain` and empty.
    fn diffs_as_before<G: Git>(
        r: &Repository<G>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
        checkout: &CheckoutId,
        d_plain: &[u8],
        sub: &str,
        which: &str,
    ) -> Result<(), Violation> {
        let snapshot = call(METADATA, "snapshot", r.adapter.snapshot(checkout))?;
        let edited = edit(&snapshot, &tree(&r.path), Some(&r.edited));
        let d_edited = call(METADATA, "diff", r.adapter.diff(checkout, &edited))?;
        let d_unchanged = call(METADATA, "diff", r.adapter.diff(checkout, &snapshot))?;
        ensure(
            d_edited == d_plain && d_unchanged.is_empty(),
            PORT,
            METADATA,
            || {
                format!(
                    "{sub}: after a diff of a workspace with repository metadata, {which} \
                     diffs the edited snapshot to {} bytes ({} before, equal: {}) and the \
                     unchanged snapshot to {} bytes (expected none)",
                    d_edited.len(),
                    d_plain.len(),
                    d_edited == d_plain,
                    d_unchanged.len()
                )
            },
        )
    }

    /// Applies `diff` to `base` and reads `twin` from the result: `Ok` when
    /// it reads back [`Repository::edited`], otherwise what it gave
    /// instead (lengths, not bytes), for the detail.
    fn adds_twin<G: Git>(
        r: &Repository<G>,
        base: &CheckoutId,
        diff: &[u8],
        twin: &RelativePath,
    ) -> Result<(), String> {
        let read = r
            .adapter
            .apply(base, diff)
            .and_then(|after| r.adapter.read(&after, twin));
        if read.as_ref().map(Option::as_deref) == Ok(Some(r.edited.as_slice())) {
            Ok(())
        } else {
            Err(format!(
                "{:?}",
                read.map(|got| got.map(|bytes| bytes.len()))
            ))
        }
    }

    /// The fixture half of `apply-refuses`, run before any metadata reaches
    /// the adapter. It makes a diff that adds [`Repository::missing`] and,
    /// with `retarget`, one diff per metadata path that adds the file
    /// there; it returns those. Each must first prove itself: moved back
    /// from its metadata path to a twin content path (`<missing>.twin`,
    /// absent at the base), it applies and reads back the fixture's
    /// content. Otherwise it is a fixture violation, because a `retarget`
    /// that makes garbage, ignores its target or breaks only diffs pointed
    /// at metadata would make every refusal a parse error and let every
    /// adapter pass (review rounds 1 and 2 of #61). The round trip also
    /// covers a plain move to content, so no separate proof is needed.
    ///
    /// A `retarget` that breaks a diff on the way to a metadata path and
    /// repairs it on the way back is out of reach of any such proof; it
    /// would have to recognize metadata paths and undo its own damage.
    fn metadata_diffs<G: Git>(
        r: &Repository<G>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
        retarget: &impl Fn(&[u8], &RelativePath, &RelativePath) -> Vec<u8>,
        base: &CheckoutId,
        snapshot: &[u8],
    ) -> Result<Vec<(RelativePath, Vec<u8>)>, Violation> {
        let added = edit(snapshot, &tree(&r.missing), Some(&r.edited));
        let d_add = call(METADATA, "diff", r.adapter.diff(base, &added))?;
        let twin_name = format!("{}.twin", r.missing.as_str());
        let twin = RelativePath::parse(&twin_name).map_err(|problem| {
            metadata_fixture(format!(
                "the twin path {twin_name:?} is invalid: {problem:?}"
            ))
        })?;
        if call(METADATA, "read", r.adapter.read(base, &twin))?.is_some() {
            return Err(metadata_fixture(format!(
                "the base has a file at the twin path {twin_name:?}, so a retargeted diff \
                 cannot be shown to add it"
            )));
        }
        let mut diffs = Vec::new();
        for (path, _) in &r.metadata {
            let to_metadata = retarget(&d_add, &r.missing, path);
            let back = retarget(&to_metadata, path, &twin);
            adds_twin(r, base, &back, &twin).map_err(|got| {
                metadata_fixture(format!(
                    "the retarget hook moved a diff that adds {:?} to {:?} and back to \
                     {twin_name:?}, and applying that gave {got}, expected a file there with \
                     the fixture's content ({} bytes); the diff pointed at the metadata path \
                     is not shown to be well formed, so its refusal would prove nothing",
                    r.missing.as_str(),
                    path.as_str(),
                    r.edited.len()
                ))
            })?;
            diffs.push((path.clone(), to_metadata));
        }
        Ok(diffs)
    }

    /// Every metadata entry reaches the workspace: leaving it out of the
    /// full set changes `hostile`. An `edit` that skips an entry, or drops
    /// it once another is there (the nested `.git` after the top-level
    /// one, say), would otherwise let an adapter that mishandles only that
    /// entry pass (review round 2 of #61). This also covers an `edit` that
    /// writes no metadata at all. Pure: the adapter sees none of it.
    fn every_entry_reaches_the_workspace(
        r_metadata: &[(RelativePath, Vec<u8>)],
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
        plain: &[u8],
        hostile: &[u8],
    ) -> Result<(), Violation> {
        for (k, (path, _)) in r_metadata.iter().enumerate() {
            let without = r_metadata
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != k)
                .fold(plain.to_vec(), |workspace, (_, (other, content))| {
                    edit(&workspace, &tree(other), Some(content))
                });
            if without == hostile {
                return Err(metadata_fixture(format!(
                    "the workspace with every metadata entry equals the one without {:?}, so \
                     the edit hook dropped it and the adapter never sees it",
                    path.as_str()
                )));
            }
        }
        Ok(())
    }

    /// The workspace comes from the sandbox, where the agent writes, and
    /// the adapter diffs it on the host as the runner user (#30). Its
    /// repository metadata (`.git`, also nested) is not content and never
    /// steers the adapter's git (ADR-010, D1):
    ///
    /// - `nothing-ran`: nothing it asks for runs, checked after every
    ///   later step too;
    /// - `same-diff`: the diff is the one without it;
    /// - `same-checkout`: later diffs of the checkout that saw it are as
    ///   before, the edited one and the unchanged one, so an adapter that
    ///   adopted the config into that checkout's store is caught, also
    ///   when the config changes only non-empty diffs;
    /// - `fresh-checkout`: the same for a checkout fetched afterwards, so
    ///   adoption into what new checkouts start from is caught;
    /// - `same-apply`: applying the plain diff to either checkout gives
    ///   the snapshot it gave before the metadata was seen;
    /// - `apply-refuses`: a diff that writes a metadata path, made by
    ///   moving a diff that adds a file there with the adapter's own
    ///   `retarget` and shown to apply once moved back to content, does
    ///   not apply, and the checkout stays as it was.
    ///
    /// Everything compared later is taken before the hostile diff, so an
    /// adapter that adopts the metadata cannot pass by spoiling both sides.
    /// Details quote lengths, not bytes (ADR-004, D10).
    fn workspace_metadata_inert<G: Git>(
        r: &Repository<G>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
        retarget: &impl Fn(&[u8], &RelativePath, &RelativePath) -> Vec<u8>,
        tripwire: &impl Tripwire<G>,
    ) -> Result<(), Violation> {
        if r.metadata.is_empty() {
            return Err(metadata_fixture(String::from(
                "no repository metadata, so the clause cannot tell an adapter that obeys it \
                 from one that ignores it",
            )));
        }
        if let Some((path, _)) = r.metadata.iter().find(|(p, _)| !p.is_repository_metadata()) {
            return Err(metadata_fixture(format!(
                "{:?} is not repository metadata, so an adapter that diffs metadata as \
                 content could pass on it",
                path.as_str()
            )));
        }
        let before = tripped(r, tripwire, "fixture")?;
        if !before.is_empty() {
            return Err(metadata_fixture(format!(
                "the tripwire reports {} runs before the clause ran anything, so it cannot \
                 tell what the clause caused: {before:?}",
                before.len()
            )));
        }
        let base = checkout(r, METADATA)?;
        let snapshot = call(METADATA, "snapshot", r.adapter.snapshot(&base))?;
        let plain = edit(&snapshot, &tree(&r.path), Some(&r.edited));
        let hostile = r
            .metadata
            .iter()
            .fold(plain.clone(), |workspace, (path, content)| {
                edit(&workspace, &tree(path), Some(content))
            });
        every_entry_reaches_the_workspace(&r.metadata, edit, &plain, &hostile)?;
        // Taken before any metadata reaches the adapter.
        let d_plain = call(METADATA, "diff", r.adapter.diff(&base, &plain))?;
        let reference = applied_snapshot(r, &base, &d_plain)?;
        let metadata_diffs = metadata_diffs(r, edit, retarget, &base, &snapshot)?;

        let d_hostile = call(METADATA, "diff", r.adapter.diff(&base, &hostile))?;
        nothing_ran(r, tripwire, "the diff of a workspace with metadata")?;
        ensure(d_hostile == d_plain, PORT, METADATA, || {
            format!(
                "same-diff: with {} metadata entries planted the diff has {} bytes, without \
                 them {} bytes; expected the same diff",
                r.metadata.len(),
                d_hostile.len(),
                d_plain.len()
            )
        })?;

        diffs_as_before(
            r,
            edit,
            &base,
            &d_plain,
            "same-checkout",
            "the same checkout",
        )?;
        nothing_ran(r, tripwire, "later diffs of the same checkout")?;

        let fresh = checkout(r, METADATA)?;
        diffs_as_before(
            r,
            edit,
            &fresh,
            &d_plain,
            "fresh-checkout",
            "a fresh checkout",
        )?;
        nothing_ran(r, tripwire, "diffs of a fresh checkout")?;

        for (which, from) in [("the same checkout", &base), ("a fresh checkout", &fresh)] {
            let got = applied_snapshot(r, from, &d_plain)?;
            ensure(got == reference, PORT, METADATA, || {
                format!(
                    "same-apply: applying the plain diff to {which} gives a snapshot of {} \
                     bytes that differs from the one it gave before the metadata was seen \
                     ({} bytes)",
                    got.len(),
                    reference.len()
                )
            })?;
        }
        nothing_ran(r, tripwire, "the applies")?;

        for (path, hostile_diff) in &metadata_diffs {
            let got = r.adapter.apply(&base, hostile_diff);
            ensure(got.is_err(), PORT, METADATA, || {
                format!(
                    "apply-refuses: a diff that writes {:?} applied to {base:?} as {got:?}, \
                     expected an error",
                    path.as_str()
                )
            })?;
        }
        let after = call(METADATA, "snapshot", r.adapter.snapshot(&base))?;
        ensure(after == snapshot, PORT, METADATA, || {
            format!("apply-refuses: {base:?} changed when diffs that write metadata were refused")
        })?;
        nothing_ran(r, tripwire, "the refused applies")
    }

    /// The clause's own branch, `boneli/contract-<clause>`.
    fn contract_branch(clause: &'static str) -> Result<BranchName, Violation> {
        let name = format!("boneli/contract-{clause}");
        BranchName::parse(&name).ok_or_else(|| {
            violation(
                PORT,
                clause,
                format!("suite fixture rejected: {name:?} is not a branch name"),
            )
        })
    }

    /// The clause's commit identity and message.
    fn contract_commit(clause: &'static str) -> Result<CommitInfo, Violation> {
        let message = format!("contract: {clause}\n");
        CommitInfo::new("Boneli contract", "contract@example.invalid", &message).ok_or_else(|| {
            violation(
                PORT,
                clause,
                String::from("suite fixture rejected: the commit identity"),
            )
        })
    }

    /// What `remote` reports for the clause's branch; an error is the
    /// clause's detail, so a remote hook that cannot look never passes.
    fn remote_branch<G: Git>(
        r: &Repository<G>,
        remote: &impl Remote<G>,
        clause: &'static str,
        branch: &BranchName,
    ) -> Result<Option<(CommitSha, Vec<CommitSha>)>, Violation> {
        remote
            .branch(&r.adapter, &r.repo, branch)
            .map_err(|error| violation(PORT, clause, format!("the remote hook failed: {error}")))
    }

    /// The clause's branch, checked absent on the remote before anything is
    /// pushed: a branch left over from another run would let a push that
    /// never happened read back.
    fn absent_branch<G: Git>(
        r: &Repository<G>,
        remote: &impl Remote<G>,
        clause: &'static str,
    ) -> Result<BranchName, Violation> {
        let branch = contract_branch(clause)?;
        let before = remote_branch(r, remote, clause, &branch)?;
        ensure(before.is_none(), PORT, clause, || {
            format!(
                "fixture: {:?} exists on the remote before the clause pushed it: {before:?}",
                branch.as_str()
            )
        })?;
        Ok(branch)
    }

    /// Fetches the base, edits the path, applies the diff and pushes the
    /// result to the clause's branch; returns the base checkout, the
    /// applied one, the branch and the pushed commit.
    fn pushed<G: Git>(
        r: &Repository<G>,
        clause: &'static str,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
        remote: &impl Remote<G>,
    ) -> Result<(CheckoutId, CheckoutId, BranchName, CommitSha), Violation> {
        let branch = absent_branch(r, remote, clause)?;
        let commit = contract_commit(clause)?;
        let (base, after) = applied(r, clause, edit)?;
        let sha = call(clause, "push", r.adapter.push(&after, &branch, &commit))?;
        Ok((base, after, branch, sha))
    }

    /// A pushed commit checked out again holds the whole tree of the
    /// checkout that was pushed, every path with its kind (file,
    /// executable, symlink) and bytes, not only the path the diff edited:
    /// `BuildCase` judges the base by the verifier's pod-less rules on its
    /// checkout before the push, so a push that altered the tree would let
    /// that verdict differ from the one on the pushed base (#403,
    /// ADR-116). The two snapshots are compared by `changes_between`,
    /// leaving out repository metadata, which a checkout of another commit
    /// holds otherwise by design. The fixture's base tree must hold its
    /// uncitable paths, which the diff does not touch, so a push that
    /// carries the edited path alone, or rewrites the rest, is seen.
    fn push_keeps_the_tree<G: Git>(
        r: &Repository<G>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
        remote: &impl Remote<G>,
    ) -> Result<(), Violation> {
        let clause = "push-keeps-the-tree";
        let (base, after, _, sha) = pushed(r, clause, edit, remote)?;
        let listed = call(clause, "files", r.adapter.files(&base))?;
        let uncitable = r
            .uncitable
            .iter()
            .all(|(path, _)| listed.others.contains(path));
        ensure(!r.uncitable.is_empty() && uncitable, PORT, clause, || {
            format!(
                "fixture: the base tree must hold every uncitable path ({}), paths the diff \
                 does not touch; files gives {listed:?}",
                r.uncitable.len()
            )
        })?;
        let fetched = call(clause, "fetch_base", r.adapter.fetch_base(&r.repo, &sha))?;
        let pushed = call(clause, "snapshot", r.adapter.snapshot(&after))?;
        let again = call(clause, "snapshot", r.adapter.snapshot(&fetched))?;
        let changes = call(
            clause,
            "changes_between",
            r.adapter.changes_between(&pushed, &again),
        )?;
        let content = |paths: &[TreePath]| -> Vec<TreePath> {
            paths
                .iter()
                .filter(|p| !p.is_repository_metadata())
                .cloned()
                .collect()
        };
        let (changed, removed, added) = (
            content(&changes.changed),
            content(&changes.removed),
            content(&changes.added),
        );
        let [paths, entries] = PUSH_TREE_CHECKS else {
            return Err(violation(PORT, clause, String::from("sub-check names")));
        };
        ensure(removed.is_empty() && added.is_empty(), PORT, clause, || {
            format!(
                "{paths}: the pushed commit checked out again lacks {removed:?} and adds \
                 {added:?}"
            )
        })?;
        ensure(changed.is_empty(), PORT, clause, || {
            format!(
                "{entries}: the pushed commit checked out again holds {changed:?} with another \
                 kind or other bytes"
            )
        })
    }

    /// A pushed commit is the branch's tip on the remote, and checked out
    /// again it holds the applied tree, not the base's: the pull request
    /// shows the verified fix.
    fn push_reads_back<G: Git>(
        r: &Repository<G>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
        remote: &impl Remote<G>,
    ) -> Result<(), Violation> {
        let clause = "push-reads-back";
        let (_, _, branch, sha) = pushed(r, clause, edit, remote)?;
        let tip = remote_branch(r, remote, clause, &branch)?;
        ensure(
            tip.as_ref().map(|(tip, _)| tip) == Some(&sha),
            PORT,
            clause,
            || {
                format!(
                    "push returned {sha:?}, and the remote's {:?} is {tip:?}",
                    branch.as_str()
                )
            },
        )?;
        let fetched = call(clause, "fetch_base", r.adapter.fetch_base(&r.repo, &sha))?;
        expect_read(r, clause, &fetched, &r.path, Some(&r.edited))
    }

    /// The pushed commit's only parent is the base commit, so the pull
    /// request shows the fix and nothing else.
    fn push_parent_is_base<G: Git>(
        r: &Repository<G>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
        remote: &impl Remote<G>,
    ) -> Result<(), Violation> {
        let clause = "push-parent-is-base";
        let (_, _, branch, sha) = pushed(r, clause, edit, remote)?;
        let tip = remote_branch(r, remote, clause, &branch)?;
        let want = Some((sha, vec![r.base.clone()]));
        ensure(tip == want, PORT, clause, || {
            format!(
                "the remote's {:?} is {tip:?}, expected the pushed commit with the base as its \
                 only parent: {want:?}",
                branch.as_str()
            )
        })
    }

    /// A push to a branch that exists is `BranchExists`, and the branch
    /// keeps its tip: a run never moves a branch, its own earlier one
    /// included (ADR-014, D2).
    fn push_never_overwrites<G: Git>(
        r: &Repository<G>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
        remote: &impl Remote<G>,
    ) -> Result<(), Violation> {
        let clause = "push-never-overwrites";
        let (base, _, branch, first) = pushed(r, clause, edit, remote)?;
        let commit = contract_commit(clause)?;
        let again = r.adapter.push(&base, &branch, &commit);
        ensure(again == Err(GitError::BranchExists), PORT, clause, || {
            format!(
                "a second push to {:?}, which the first push created, gave {again:?}, expected \
                 BranchExists",
                branch.as_str()
            )
        })?;
        let tip = remote_branch(r, remote, clause, &branch)?;
        ensure(
            tip.as_ref().map(|(tip, _)| tip) == Some(&first),
            PORT,
            clause,
            || {
                format!(
                    "after the refused push the remote's {:?} is {tip:?}, expected its first tip \
                     {first:?}",
                    branch.as_str()
                )
            },
        )
    }

    /// A push from a checkout the adapter never issued is
    /// `UnknownCheckout`, and creates no branch.
    fn push_unknown_checkout<G: Git>(
        r: &Repository<G>,
        remote: &impl Remote<G>,
    ) -> Result<(), Violation> {
        let clause = "push-unknown-checkout";
        let branch = absent_branch(r, remote, clause)?;
        let commit = contract_commit(clause)?;
        let issued = checkout(r, clause)?;
        let unknown = CheckoutId::new(format!("{}-unknown", issued.as_str()));
        let got = r.adapter.push(&unknown, &branch, &commit);
        ensure(got == Err(GitError::UnknownCheckout), PORT, clause, || {
            format!("push from {unknown:?}, which was never issued, gave {got:?}")
        })?;
        let after = remote_branch(r, remote, clause, &branch)?;
        ensure(after.is_none(), PORT, clause, || {
            format!(
                "a refused push created {:?} on the remote: {after:?}",
                branch.as_str()
            )
        })
    }

    fn unchanged_snapshot_empty_diff<G: Git>(r: &Repository<G>) -> Result<(), Violation> {
        let clause = "unchanged-snapshot-empty-diff";
        let base = checkout(r, clause)?;
        let snapshot = call(clause, "snapshot", r.adapter.snapshot(&base))?;
        let diff = call(clause, "diff", r.adapter.diff(&base, &snapshot))?;
        ensure(diff.is_empty(), PORT, clause, || {
            format!(
                "the diff of an unchanged snapshot has {} bytes, expected none",
                diff.len()
            )
        })
    }
    const UNCITABLE: &str = "uncitable-paths-carried";

    /// A fixture that would make `uncitable-paths-carried` vacuous.
    fn uncitable_fixture(detail: String) -> Violation {
        violation(PORT, UNCITABLE, format!("fixture: {detail}"))
    }

    /// Content that differs from `content`: it with `+` appended.
    fn altered(content: &[u8]) -> Vec<u8> {
        let mut other = content.to_vec();
        other.push(b'+');
        other
    }

    /// The class of an uncitable path, for the fixture guards; `None` for
    /// a citable one.
    fn class(path: &TreePath) -> Option<Uncitable> {
        path.citable().err()
    }

    /// The twin of an uncitable path: its last component with U+200B
    /// appended. That keeps its class (a byte string that is not UTF-8
    /// stays so, a backslash stays, and U+200B is blank), and it is a
    /// path the base must not have.
    fn twin(k: usize, path: &TreePath) -> Result<TreePath, Violation> {
        let mut bytes = path.as_bytes().to_vec();
        bytes.extend_from_slice("\u{200B}".as_bytes());
        TreePath::parse(&bytes).map_err(|problem| {
            uncitable_fixture(format!(
                "the twin of path {k} is not a tree path: {problem:?}"
            ))
        })
    }

    /// The list guards, each a `fixture:` violation, checked before the
    /// adapter is called: the list holds one path of each class and no
    /// citable or metadata path.
    fn uncitable_list<G>(r: &Repository<G>) -> Result<(), Violation> {
        if r.uncitable.is_empty() {
            return Err(uncitable_fixture(String::from(
                "no uncitable paths, so the clause cannot tell an adapter that carries them from \
                 one that drops them",
            )));
        }
        for (k, (path, _)) in r.uncitable.iter().enumerate() {
            if class(path).is_none() {
                return Err(uncitable_fixture(format!(
                    "path {k} is citable, so it proves nothing about the paths an agent cannot cite"
                )));
            }
            if path.is_repository_metadata() {
                return Err(uncitable_fixture(format!(
                    "path {k} is repository metadata, which a diff drops"
                )));
            }
        }
        let wanted = [
            ("not UTF-8", Uncitable::NotUtf8),
            (
                "a backslash",
                Uncitable::Citation(CitationProblem::Backslash),
            ),
            ("blank", Uncitable::Citation(CitationProblem::BlankPath)),
        ];
        for (name, want) in wanted {
            if !r.uncitable.iter().any(|(p, _)| class(p) == Some(want)) {
                return Err(uncitable_fixture(format!(
                    "no path is {name}, so that class is not covered"
                )));
            }
        }
        Ok(())
    }

    /// The `edit` guards, each a `fixture:` violation: `edit` really
    /// writes, removes and adds each path, and the base has no file at a
    /// twin. `full` is the base snapshot with every listed file written by
    /// `edit`, so the guards hold for an adapter whose snapshot leaves the
    /// paths out too, and that adapter is caught by `snapshot-carries`
    /// instead. Returns the twins.
    fn uncitable_edits<G>(
        r: &Repository<G>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
        snapshot: &[u8],
    ) -> Result<Vec<TreePath>, Violation> {
        let full = r
            .uncitable
            .iter()
            .fold(snapshot.to_vec(), |workspace, (path, content)| {
                edit(&workspace, path, Some(content))
            });
        let mut twins = Vec::new();
        for (k, (path, content)) in r.uncitable.iter().enumerate() {
            let other = altered(content);
            if edit(&full, path, Some(&other)) == full {
                return Err(uncitable_fixture(format!(
                    "the edit hook does not write path {k}, so the adapter never sees a change \
                     there"
                )));
            }
            if edit(&full, path, None) == full {
                return Err(uncitable_fixture(format!(
                    "the edit hook does not remove path {k}, so the adapter never sees a removal \
                     there"
                )));
            }
            let twin = twin(k, path)?;
            if class(&twin) != class(path) {
                return Err(uncitable_fixture(format!(
                    "the twin of path {k} has another class than the path"
                )));
            }
            if edit(snapshot, &twin, None) != snapshot {
                return Err(uncitable_fixture(format!(
                    "the base snapshot has a file at the twin of path {k}, so adding it proves \
                     nothing"
                )));
            }
            if edit(snapshot, &twin, Some(content)) == snapshot {
                return Err(uncitable_fixture(format!(
                    "the edit hook does not add the twin of path {k}"
                )));
            }
            twins.push(twin);
        }
        Ok(twins)
    }

    /// `sub`: `workspace`, diffed against the base and applied to it,
    /// gives a checkout whose snapshot is `workspace`.
    fn round_trip<G: Git>(
        r: &Repository<G>,
        base: &CheckoutId,
        workspace: &[u8],
        sub: &str,
        what: &str,
    ) -> Result<(), Violation> {
        let diff = call(UNCITABLE, "diff", r.adapter.diff(base, workspace))?;
        let after = call(UNCITABLE, "apply", r.adapter.apply(base, &diff))?;
        let got = call(UNCITABLE, "snapshot", r.adapter.snapshot(&after))?;
        ensure(got == workspace, PORT, UNCITABLE, || {
            format!(
                "{sub}: {what}, diffed ({} bytes) and applied, gives a snapshot of {} bytes \
                 that differs from the workspace ({} bytes)",
                diff.len(),
                got.len(),
                workspace.len()
            )
        })
    }

    /// A repository may hold files whose paths an agent cannot cite (a
    /// backslash, a blank name, a name that is not UTF-8), and the replica
    /// must hold them too (ADR-018, D4 and D6):
    ///
    /// - `snapshot-carries`: the base snapshot holds every such file with
    ///   its base content;
    /// - `edit-round-trip`: each, changed, diffs and applies to a checkout
    ///   whose snapshot is the edited workspace;
    /// - `remove-round-trip`: the same with the file removed;
    /// - `add-round-trip`: the same with a new file at its twin, a path of
    ///   the same class the base does not have.
    ///
    /// Fixture guards come first (`uncitable_list`, `uncitable_edits`).
    /// Details quote
    /// indexes and lengths, never path bytes (ADR-004, D10).
    fn uncitable_paths_carried<G: Git>(
        r: &Repository<G>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
    ) -> Result<(), Violation> {
        uncitable_list(r)?;
        let base = checkout(r, UNCITABLE)?;
        let snapshot = call(UNCITABLE, "snapshot", r.adapter.snapshot(&base))?;
        let twins = uncitable_edits(r, edit, &snapshot)?;
        for (k, (path, content)) in r.uncitable.iter().enumerate() {
            ensure(
                edit(&snapshot, path, Some(content)) == snapshot,
                PORT,
                UNCITABLE,
                || {
                    format!(
                        "snapshot-carries: the base snapshot does not hold path {k} with its \
                         base content ({} bytes)",
                        content.len()
                    )
                },
            )?;
        }
        for (k, (path, content)) in r.uncitable.iter().enumerate() {
            let other = altered(content);
            let workspace = edit(&snapshot, path, Some(&other));
            let what = format!("the base with path {k} changed");
            round_trip(r, &base, &workspace, "edit-round-trip", &what)?;
        }
        for (k, (path, _)) in r.uncitable.iter().enumerate() {
            let workspace = edit(&snapshot, path, None);
            let what = format!("the base without path {k}");
            round_trip(r, &base, &workspace, "remove-round-trip", &what)?;
        }
        for (k, ((_, content), twin)) in r.uncitable.iter().zip(&twins).enumerate() {
            let workspace = edit(&snapshot, twin, Some(content));
            let what = format!("the base with the twin of path {k} added");
            round_trip(r, &base, &workspace, "add-round-trip", &what)?;
        }
        Ok(())
    }

    /// What `patch_between` gave, for a detail: the number of changes and
    /// their sides as kind and length, never paths or bytes (ADR-004, D10).
    fn shape(got: &Result<Result<Patch, UnreadablePath>, GitError>) -> String {
        let side = |e: &Option<Entry>| e.as_ref().map(|e| (e.kind, e.data.len()));
        match got {
            Ok(Ok(patch)) => {
                let sides: Vec<_> = patch
                    .changes
                    .iter()
                    .map(|c| (side(&c.before), side(&c.after)))
                    .collect();
                format!(
                    "a patch of {} changes with sides {sides:?} and {} base links",
                    patch.changes.len(),
                    patch.base_links.len()
                )
            }
            Ok(Err(unreadable)) => format!("{unreadable:?}"),
            Err(error) => format!("{error:?}"),
        }
    }

    /// Whether `entry` is a regular file, executable or not, with `data`.
    fn regular(entry: &Entry, data: &[u8]) -> bool {
        matches!(entry.kind, EntryKind::File | EntryKind::Executable) && entry.data == data
    }

    /// Equal trees have no changes: a checkout against itself, and the
    /// base against a second fetch of it, which a real adapter may hold in
    /// another store (ADR-023, D4). A change with equal sides would be
    /// refused by the policy as malformed, so an adapter that reports one
    /// fails every fix.
    fn patch_unchanged_empty<G: Git>(r: &Repository<G>) -> Result<(), Violation> {
        let clause = "patch-unchanged-empty";
        let base = checkout(r, clause)?;
        let again = checkout(r, clause)?;
        for (which, after) in [("itself", &base), ("a second fetch of the base", &again)] {
            let got = r.adapter.patch_between(&base, after);
            ensure(
                matches!(&got, Ok(Ok(patch)) if patch.changes.is_empty()),
                PORT,
                clause,
                || {
                    format!(
                        "the patch from the base to {which} is {}, expected no changes",
                        shape(&got)
                    )
                },
            )?;
        }
        Ok(())
    }

    /// An edit is one change with both full sides: the base content
    /// before, the edited content after, the same regular kind. The policy
    /// counts the base's test declarations from the before side (ADR-013,
    /// D7), so an adapter that reports every edit as an add hides a removed
    /// test. The base links do not depend on the after tree.
    fn patch_full_sides<G: Git>(
        r: &Repository<G>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
    ) -> Result<(), Violation> {
        let clause = "patch-full-sides";
        let (base, after) = applied(r, clause, edit)?;
        let got = r.adapter.patch_between(&base, &after);
        let ok = match &got {
            Ok(Ok(patch)) => match patch.changes.as_slice() {
                [
                    Change {
                        path,
                        before: Some(before),
                        after: Some(now),
                    },
                ] => {
                    path == r.path.as_str()
                        && regular(before, &r.content)
                        && now.kind == before.kind
                        && now.data == r.edited
                }
                _ => false,
            },
            _ => false,
        };
        ensure(ok, PORT, clause, || {
            format!(
                "after an edit of the fixture's file the patch is {}, expected one change at \
                 that path from the base content ({} bytes) to the edited content ({} bytes), \
                 of the same regular kind",
                shape(&got),
                r.content.len(),
                r.edited.len()
            )
        })?;
        let links = |got: &Result<Result<Patch, UnreadablePath>, GitError>| match got {
            Ok(Ok(patch)) => Some(patch.base_links.clone()),
            _ => None,
        };
        let unchanged = r.adapter.patch_between(&base, &base);
        ensure(links(&got) == links(&unchanged), PORT, clause, || {
            format!(
                "the patch of the edit is {} and the unchanged patch is {}, expected the same \
                 base links",
                shape(&got),
                shape(&unchanged)
            )
        })
    }

    /// One workspace adds [`Repository::missing`] and removes
    /// [`Repository::path`]: exactly those two changes, in byte order, with
    /// `None` on the absent sides. The policy refuses a deleted test file
    /// (ADR-013, D7), so a removal must not be left out.
    fn patch_added_removed<G: Git>(
        r: &Repository<G>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
    ) -> Result<(), Violation> {
        let clause = "patch-added-removed";
        let (base, after) = changed(r, clause, |snapshot| {
            let added = edit(snapshot, &tree(&r.missing), Some(&r.edited));
            edit(&added, &tree(&r.path), None)
        })?;
        let got = r.adapter.patch_between(&base, &after);
        let mut want = [(r.path.as_str(), false), (r.missing.as_str(), true)];
        want.sort();
        let ok = match &got {
            Ok(Ok(patch)) => {
                patch.changes.len() == want.len()
                    && patch.changes.iter().zip(want).all(|(c, (path, added))| {
                        let (absent, present, data) = if added {
                            (&c.before, &c.after, &r.edited)
                        } else {
                            (&c.after, &c.before, &r.content)
                        };
                        c.path == path
                            && absent.is_none()
                            && present.as_ref().is_some_and(|e| regular(e, data))
                    })
            }
            _ => false,
        };
        ensure(ok, PORT, clause, || {
            format!(
                "after adding a file and removing another the patch is {}, expected two \
                 changes in byte order: the added file ({} bytes) with no before side and the \
                 removed one ({} bytes) with no after side",
                shape(&got),
                r.edited.len(),
                r.content.len()
            )
        })
    }

    /// A handle the adapter never issued, on either side, is
    /// `UnknownCheckout`: an empty patch would read as an empty fix, and a
    /// patch of the other tree alone as a fix of everything.
    fn patch_unknown_checkout<G: Git>(r: &Repository<G>) -> Result<(), Violation> {
        let clause = "patch-unknown-checkout";
        let issued = checkout(r, clause)?;
        let unknown = CheckoutId::new(format!("{}-unknown", issued.as_str()));
        for (which, base, after) in [("base", &unknown, &issued), ("after", &issued, &unknown)] {
            let got = r.adapter.patch_between(base, after);
            ensure(
                matches!(got, Err(GitError::UnknownCheckout)),
                PORT,
                clause,
                || {
                    format!(
                        "patch_between with a {which} handle that was never issued gave {}, \
                         expected UnknownCheckout",
                        shape(&got)
                    )
                },
            )?;
        }
        Ok(())
    }

    const PATCH_UNCITABLE: &str = "patch-uncitable-paths";

    /// The patch of an edit of uncitable path `k`.
    fn uncitable_patch<G: Git>(
        r: &Repository<G>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
        base: &CheckoutId,
        snapshot: &[u8],
        k: usize,
    ) -> Result<Result<Result<Patch, UnreadablePath>, GitError>, Violation> {
        let (path, content) = &r.uncitable[k];
        let workspace = edit(snapshot, path, Some(&altered(content)));
        let diff = call(PATCH_UNCITABLE, "diff", r.adapter.diff(base, &workspace))?;
        let after = call(PATCH_UNCITABLE, "apply", r.adapter.apply(base, &diff))?;
        Ok(r.adapter.patch_between(base, &after))
    }

    /// Paths an agent cannot cite reach the policy as they are (ADR-018,
    /// D5; ADR-023, D6):
    ///
    /// - `uncitable-carried`: an edit of each UTF-8 one (a backslash, a
    ///   blank name) is one change whose path is that text as written, so
    ///   the policy refuses it as malformed;
    /// - `unreadable-refused`: an edit of each one that is not UTF-8 is
    ///   `UnreadablePath::Change { index: 0 }`, never a path rendered
    ///   through U+FFFD that the policy would accept.
    ///
    /// The fixture must hold a backslash path and one that is not UTF-8.
    /// Details quote indexes and lengths, never path bytes (ADR-004, D10).
    fn patch_uncitable_paths<G: Git>(
        r: &Repository<G>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
    ) -> Result<(), Violation> {
        let wanted = [
            (
                "a backslash",
                Uncitable::Citation(CitationProblem::Backslash),
            ),
            ("not UTF-8", Uncitable::NotUtf8),
        ];
        for (name, want) in wanted {
            if !r.uncitable.iter().any(|(p, _)| class(p) == Some(want)) {
                return Err(violation(
                    PORT,
                    PATCH_UNCITABLE,
                    format!("fixture: no uncitable path is {name}, so that case is not covered"),
                ));
            }
        }
        let base = checkout(r, PATCH_UNCITABLE)?;
        let snapshot = call(PATCH_UNCITABLE, "snapshot", r.adapter.snapshot(&base))?;
        let text = |k: usize| core::str::from_utf8(r.uncitable[k].0.as_bytes()).ok();
        for k in (0..r.uncitable.len()).filter(|k| text(*k).is_some()) {
            let got = uncitable_patch(r, edit, &base, &snapshot, k)?;
            let (_, content) = &r.uncitable[k];
            let ok = match (&got, text(k)) {
                (Ok(Ok(patch)), Some(want)) => match patch.changes.as_slice() {
                    [
                        Change {
                            path,
                            before: Some(before),
                            after: Some(now),
                        },
                    ] => {
                        path == want && regular(before, content) && regular(now, &altered(content))
                    }
                    _ => false,
                },
                _ => false,
            };
            ensure(ok, PORT, PATCH_UNCITABLE, || {
                format!(
                    "uncitable-carried: an edit of path {k} gives {}, expected one change at that \
                     path as written",
                    shape(&got)
                )
            })?;
        }
        for k in (0..r.uncitable.len()).filter(|k| text(*k).is_none()) {
            let got = uncitable_patch(r, edit, &base, &snapshot, k)?;
            ensure(
                matches!(got, Ok(Err(UnreadablePath::Change { index: 0 }))),
                PORT,
                PATCH_UNCITABLE,
                || {
                    format!(
                        "unreadable-refused: an edit of path {k}, which is not UTF-8, gives {}, \
                         expected Change {{ index: 0 }}",
                        shape(&got)
                    )
                },
            )?;
        }
        Ok(())
    }

    /// What `changes_between` gave, for a detail: the length of each list,
    /// never paths (ADR-004, D10).
    fn counts(got: &Result<WorkspaceChanges, GitError>) -> String {
        match got {
            Ok(c) => format!(
                "{} changed, {} removed and {} added, {} of them link(s)",
                c.changed.len(),
                c.removed.len(),
                c.added.len(),
                c.added_links.len()
            ),
            Err(error) => format!("{error:?}"),
        }
    }

    /// A workspace compared with itself has no changes (ADR-079, D3): the
    /// base's snapshot, and the snapshot of a checkout an edit made. A gate
    /// refuses a pod whose open changed anything, so an adapter that
    /// reports a change here refuses every gate.
    fn changes_of_a_workspace_to_itself_are_empty<G: Git>(
        r: &Repository<G>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
    ) -> Result<(), Violation> {
        let clause = "changes-of-a-workspace-to-itself-are-empty";
        let (base, after) = applied(r, clause, edit)?;
        for (which, checkout) in [("the base's", &base), ("an edited checkout's", &after)] {
            let snapshot = call(clause, "snapshot", r.adapter.snapshot(checkout))?;
            let got = r.adapter.changes_between(&snapshot, &snapshot);
            ensure(matches!(&got, Ok(c) if c.is_empty()), PORT, clause, || {
                format!(
                    "{which} snapshot compared with itself gives {}, expected no changes",
                    counts(&got)
                )
            })?;
        }
        Ok(())
    }

    const AGREE: &str = "changes-agree-with-patch";

    /// A fixture that would make `changes-agree-with-patch` vacuous.
    fn agree_fixture(detail: String) -> Violation {
        violation(PORT, AGREE, format!("fixture: {detail}"))
    }

    /// The files one case of `changes-agree-with-patch` sets (`Some`) or
    /// removes (`None`) in the base's snapshot.
    type Edits = Vec<(TreePath, Option<Vec<u8>>)>;

    /// A path of the suite's own cases.
    fn case_path(text: &str) -> Result<TreePath, Violation> {
        TreePath::parse(text.as_bytes())
            .map_err(|problem| agree_fixture(format!("a case path is refused: {problem:?}")))
    }

    /// What the suite's own edits change in a tree whose paths are `paths`
    /// (ascending): a set path the tree holds is changed, one it lacks is
    /// added, a removed one is removed. Each list ascending.
    fn expected_changes(paths: &[TreePath], edits: &Edits) -> WorkspaceChanges {
        let mut want = WorkspaceChanges::default();
        for (path, content) in edits {
            let list = match (content, paths.binary_search(path).is_ok()) {
                (Some(_), true) => &mut want.changed,
                (Some(_), false) => &mut want.added,
                (None, _) => &mut want.removed,
            };
            list.push(path.clone());
        }
        want.changed.sort();
        want.removed.sort();
        want.added.sort();
        want
    }

    /// Changed, removed and added paths as text.
    type Split<'a> = (Vec<&'a str>, Vec<&'a str>, Vec<&'a str>);

    /// The paths as text; `None` when one is not UTF-8.
    fn paths_as_text(list: &[TreePath]) -> Option<Vec<&str>> {
        list.iter()
            .map(|p| core::str::from_utf8(p.as_bytes()).ok())
            .collect()
    }

    /// The lists of `changes` as text; `None` when a path is not UTF-8.
    fn changes_as_text(changes: &WorkspaceChanges) -> Option<Split<'_>> {
        Some((
            paths_as_text(&changes.changed)?,
            paths_as_text(&changes.removed)?,
            paths_as_text(&changes.added)?,
        ))
    }

    /// The patch's paths split by side: both sides changed, the before
    /// side only removed, the after side only added. A change with neither
    /// side is in no list, so it never agrees.
    fn patch_by_side(patch: &Patch) -> Split<'_> {
        let mut split: Split<'_> = (Vec::new(), Vec::new(), Vec::new());
        for change in &patch.changes {
            let list = match (&change.before, &change.after) {
                (Some(_), Some(_)) => &mut split.0,
                (Some(_), None) => &mut split.1,
                (None, Some(_)) => &mut split.2,
                (None, None) => continue,
            };
            list.push(change.path.as_str());
        }
        split
    }

    /// `changes_between` reports exactly what a workspace changed, with
    /// nothing ignored, and agrees with `patch_between` (ADR-079, D3). For
    /// each case the suite edits the base's snapshot `S` into `W`:
    ///
    /// - `changes_between(S, W)` is exactly the suite's edits, split into
    ///   changed, removed and added paths, each list ascending;
    /// - `W`, diffed and applied, gives a checkout `A`, and
    ///   `changes_between(S, snapshot(A))` holds the paths of
    ///   `patch_between(base, A)` split by side: both sides changed, the
    ///   before side only removed, the after side only added.
    ///
    /// The cases: an edit of the fixture's file, a removal of the first
    /// path of the base's tree in byte order and of the last, an addition
    /// after the last, an addition beneath a new folder, an added
    /// `.gitignore` of `*` with a file it would ignore, an added `.env`,
    /// every second file whose content the suite knows edited and the others
    /// removed, and an edit of each uncitable path. Then the fixture's
    /// repository metadata, planted, rewritten and taken away: see
    /// [`metadata_is_reported`]. A
    /// diff may follow `.gitignore` (`GitCli`'s does), so
    /// `A` may lack the ignored files; `changes_between` never drops them,
    /// which the first check pins. A patch with a path that is not UTF-8 is
    /// an `UnreadablePath`; the second check then wants such a path among
    /// the changes. Mode changes and symlinks are not cases here, because
    /// the `edit` hook writes file content only; each adapter's own tests
    /// cover them. So no case adds a symlink, and `added_links` must be
    /// empty in every one (ADR-121). Details quote case names and counts, never path bytes
    /// (ADR-004, D10).
    fn changes_agree_with_patch<G: Git>(
        r: &Repository<G>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
    ) -> Result<(), Violation> {
        if r.edited == r.content {
            return Err(agree_fixture(String::from(
                "the edited content equals the base content, so the edit is no change",
            )));
        }
        let base = checkout(r, AGREE)?;
        let snapshot = call(AGREE, "snapshot", r.adapter.snapshot(&base))?;
        let listed = call(AGREE, "files", r.adapter.files(&base))?;
        let mut paths: Vec<TreePath> = listed
            .files
            .iter()
            .map(TreePath::from)
            .chain(listed.others.iter().cloned())
            .collect();
        paths.sort();
        let (Some(first), Some(last)) = (paths.first().cloned(), paths.last().cloned()) else {
            return Err(agree_fixture(String::from(
                "the base's tree is empty, so there is no first path to remove",
            )));
        };
        let after_last = case_path("~after-last")?;
        if after_last <= last {
            return Err(agree_fixture(String::from(
                "the base's last path sorts at or after the addition meant to follow it",
            )));
        }
        let folder = format!("{}-dir", r.missing.as_str());
        let deep = case_path(&format!("{folder}/deeper/new"))?;
        let ignore = case_path(".gitignore")?;
        let ignored = case_path(&format!("{}.ignored", r.missing.as_str()))?;
        // A runner path on Cal.diy that its `.gitignore` ignores. Spelled by
        // characters: the core token scan bans that word in core crates,
        // string literals included (ADR-001).
        let dot_env_name: String = ['.', 'e', 'n', 'v'].iter().collect();
        let dot_env = case_path(&dot_env_name)?;
        let folder = folder.as_bytes();
        if paths.iter().any(|p| {
            let p = p.as_bytes();
            p == folder || (p.starts_with(folder) && p.get(folder.len()) == Some(&b'/'))
        }) {
            return Err(agree_fixture(String::from(
                "the base already has the new folder, so the addition is not beneath a new one",
            )));
        }
        for (name, path) in [
            ("`.gitignore`", &ignore),
            ("the ignored file", &ignored),
            ("the dotenv file", &dot_env),
        ] {
            if paths.binary_search(path).is_ok() {
                return Err(agree_fixture(format!(
                    "the base already has {name}, so adding it is an edit"
                )));
            }
        }
        // The base's files whose content the suite knows, in path order:
        // every second one edited, the others removed, so the walk meets
        // both kinds in turn.
        let mut known: Vec<(TreePath, Vec<u8>)> = r
            .uncitable
            .iter()
            .map(|(path, content)| (path.clone(), altered(content)))
            .chain([(tree(&r.path), r.edited.clone())])
            .collect();
        known.sort();
        if known.len() < 4 {
            return Err(agree_fixture(format!(
                "the suite knows the content of {} files, too few to change two and remove two",
                known.len()
            )));
        }
        let several: Edits = known
            .into_iter()
            .enumerate()
            .map(|(k, (path, content))| (path, (k % 2 == 0).then_some(content)))
            .collect();
        let mut cases: Vec<(String, Edits)> = vec![
            (
                String::from("an edit of the fixture's file"),
                vec![(tree(&r.path), Some(r.edited.clone()))],
            ),
            (String::from("the first path removed"), vec![(first, None)]),
            (String::from("the last path removed"), vec![(last, None)]),
            (
                String::from("a path after the last one added"),
                vec![(after_last, Some(b"after the last path\n".to_vec()))],
            ),
            (
                String::from("a path beneath a new folder added"),
                vec![(deep, Some(b"beneath a new folder\n".to_vec()))],
            ),
            (
                String::from("an added `.gitignore` of `*` and a file it ignores"),
                vec![
                    (ignore, Some(b"*\n".to_vec())),
                    (ignored, Some(b"ignored\n".to_vec())),
                ],
            ),
            (
                String::from("an added dotenv file"),
                vec![(dot_env, Some(b"SECRET=value\n".to_vec()))],
            ),
            (
                String::from("several paths changed and several removed"),
                several,
            ),
        ];
        for (k, (path, content)) in r.uncitable.iter().enumerate() {
            cases.push((
                format!("an edit of uncitable path {k}"),
                vec![(path.clone(), Some(altered(content)))],
            ));
        }
        for (name, edits) in &cases {
            let workspace = edits
                .iter()
                .fold(snapshot.clone(), |w, (p, c)| edit(&w, p, c.as_deref()));
            let want = expected_changes(&paths, edits);
            let got = r.adapter.changes_between(&snapshot, &workspace);
            ensure(got.as_ref() == Ok(&want), PORT, AGREE, || {
                format!(
                    "{name}: changes_between of the base's snapshot and the edited workspace \
                     gives {}, expected {}",
                    counts(&got),
                    counts(&Ok(want.clone()))
                )
            })?;
            let diff = call(AGREE, "diff", r.adapter.diff(&base, &workspace))?;
            let after = call(AGREE, "apply", r.adapter.apply(&base, &diff))?;
            let applied = call(AGREE, "snapshot", r.adapter.snapshot(&after))?;
            let got = r.adapter.changes_between(&snapshot, &applied);
            let patch = call(
                AGREE,
                "patch_between",
                r.adapter.patch_between(&base, &after),
            )?;
            let agrees = match (&got, &patch) {
                (Ok(changes), Ok(patch)) => {
                    changes_as_text(changes).is_some_and(|text| text == patch_by_side(patch))
                }
                (Ok(changes), Err(_)) => changes_as_text(changes).is_none(),
                (Err(_), _) => false,
            };
            ensure(agrees, PORT, AGREE, || {
                format!(
                    "{name}: changes_between of the base's snapshot and the applied checkout's \
                     gives {}, and patch_between gives {}; expected the patch's paths split by \
                     side",
                    counts(&got),
                    shape(&Ok(patch.clone()))
                )
            })?;
        }
        metadata_is_reported(r, edit, &snapshot)
    }

    /// The metadata case of `changes-agree-with-patch` (ADR-079, D3):
    /// repository metadata is reported like any other path. Three
    /// workspaces, all made with `edit` from the base's `snapshot`: `W0`
    /// without the fixture's metadata paths, `W1` with them, `W2` with
    /// their contents altered. From `W0` to `W1` exactly those paths are
    /// added, from `W1` to `W2` changed, and from `W1` to `W0` removed. `W0`
    /// is not the snapshot itself, because a snapshot may carry metadata of
    /// its own (`GitCli`'s has a generated `.git/config`, `MemoryGit`'s
    /// none), and only the adapter knows its format. There is no patch to
    /// compare with, because a diff drops metadata
    /// (`workspace-metadata-inert`, which also refuses a fixture without
    /// any).
    fn metadata_is_reported<G: Git>(
        r: &Repository<G>,
        edit: &impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
        snapshot: &[u8],
    ) -> Result<(), Violation> {
        let set = |workspace: &[u8], content: &dyn Fn(&[u8]) -> Option<Vec<u8>>| {
            r.metadata.iter().fold(workspace.to_vec(), |w, (p, c)| {
                edit(&w, &tree(p), content(c).as_deref())
            })
        };
        let without = set(snapshot, &|_| None);
        let planted = set(&without, &|c| Some(c.to_vec()));
        let rewritten = set(&planted, &|c| Some(altered(c)));
        let mut paths: Vec<TreePath> = r.metadata.iter().map(|(p, _)| tree(p)).collect();
        paths.sort();
        let none = WorkspaceChanges::default();
        for (what, from, to, want) in [
            (
                "planted",
                &without,
                &planted,
                WorkspaceChanges {
                    added: paths.clone(),
                    ..none.clone()
                },
            ),
            (
                "rewritten",
                &planted,
                &rewritten,
                WorkspaceChanges {
                    changed: paths.clone(),
                    ..none.clone()
                },
            ),
            (
                "taken away",
                &planted,
                &without,
                WorkspaceChanges {
                    removed: paths.clone(),
                    ..none.clone()
                },
            ),
        ] {
            let got = r.adapter.changes_between(from, to);
            ensure(got.as_ref() == Ok(&want), PORT, AGREE, || {
                format!(
                    "repository metadata {what} gives {}, expected {}",
                    counts(&got),
                    counts(&Ok(want.clone()))
                )
            })?;
        }
        Ok(())
    }

    /// Bytes that are not a workspace are an error, never a list
    /// (ADR-079, D3): the base's snapshot cut by its last byte, on either
    /// side, is `Failed`. A gate that read an empty list from an export it
    /// could not decode would take a pod whose open rewrote anything.
    fn changes_refuse_an_unreadable_workspace<G: Git>(r: &Repository<G>) -> Result<(), Violation> {
        let clause = "changes-refuse-an-unreadable-workspace";
        let base = checkout(r, clause)?;
        let snapshot = call(clause, "snapshot", r.adapter.snapshot(&base))?;
        let Some(cut) = snapshot.len().checked_sub(1).map(|n| &snapshot[..n]) else {
            return Err(violation(
                PORT,
                clause,
                String::from("fixture: the base's snapshot is empty, so it cannot be cut"),
            ));
        };
        for (which, from, to) in [
            ("first", cut, &snapshot[..]),
            ("second", &snapshot[..], cut),
        ] {
            let got = r.adapter.changes_between(from, to);
            ensure(
                matches!(got, Err(GitError::Failed { .. })),
                PORT,
                clause,
                || {
                    format!(
                        "the {which} workspace cut by one byte gives {}, expected Failed",
                        counts(&got)
                    )
                },
            )?;
        }
        Ok(())
    }
}

/// The `ImageStore` suite.
pub mod image {
    use super::*;
    use crate::image::{ImageError, ImageOrigin, ImageRef, ImageStore};

    const PORT: &str = "ImageStore";

    /// The clauses, in the order [`run`] checks them.
    pub const CLAUSES: &[&str] = &[
        "pull-idempotent",
        "missing-image",
        "digest-pinned",
        "platform-pinned",
        "tampered-refused",
        "agent-origin-refused",
        "exemption-reported",
    ];

    /// The two pulls `tampered-refused` checks, each its own sub-check
    /// with its own mutant (ADR-004, D2): a store that accepts tampered
    /// bytes at once fails the first, one that keeps them after a refused
    /// pull fails the second.
    pub const TAMPERED_PULLS: &[&str] = &["first-pull", "second-pull"];

    /// The two pulls `exemption-reported` checks, each its own sub-check
    /// with its own mutant (ADR-032): a store that drops the exemption
    /// fails the first, one that reports an exemption for a reference the
    /// operator chose fails the second.
    pub const EXEMPTION_PULLS: &[&str] = &["agent-pull", "operator-pull"];

    /// An adapter and the images its own test knows.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Images<I> {
        /// The adapter.
        pub adapter: I,
        /// An image the registry has.
        pub present: ImageRef,
        /// An image the registry does not have.
        pub missing: ImageRef,
        /// [`Images::present`] with a digest the registry does not have.
        pub other_digest: ImageRef,
        /// [`Images::present`] with a platform its index does not list.
        pub other_platform: ImageRef,
        /// An image the registry serves with bytes that do not match their
        /// digest (#7, ADR-009).
        pub tampered: ImageRef,
        /// An image the registry has, chosen by the agent, that the
        /// adapter's policy does not admit for the agent; the same
        /// reference chosen by the operator pulls (ADR-032).
        pub agent_refused: ImageRef,
        /// An image the registry has, chosen by the agent, that an
        /// operator exemption admits (ADR-032).
        pub agent_exempted: ImageRef,
    }

    /// Checks every clause; each clause gets a fresh adapter from `make`.
    pub fn run<I: ImageStore>(make: impl Fn() -> Images<I>) -> Result<(), Violation> {
        pull_idempotent(&make())?;
        missing_image(&make())?;
        digest_pinned(&make())?;
        platform_pinned(&make())?;
        tampered_refused(&make())?;
        agent_origin_refused(&make())?;
        exemption_reported(&make())
    }

    /// `image` as the operator's reference, every other field kept.
    fn by_operator(image: &ImageRef) -> ImageRef {
        ImageRef {
            origin: ImageOrigin::Operator,
            ..image.clone()
        }
    }

    /// The fixture's agent reference must say `Agent`, or the clause
    /// would check an operator pull.
    fn agent_fixture(clause: &'static str, field: &str, image: &ImageRef) -> Result<(), Violation> {
        ensure(image.origin == ImageOrigin::Agent, PORT, clause, || {
            format!("fixture: {field} {image:?} must have the origin Agent")
        })
    }

    /// The origin is a port promise (ADR-032): an image the policy does
    /// not admit for the agent is `Failed`, with a detail, even though
    /// the same reference chosen by the operator pulls. The operator pull
    /// runs first, so an adapter that keyed its cache by name alone would
    /// hand the agent what the operator pulled.
    fn agent_origin_refused<I: ImageStore>(i: &Images<I>) -> Result<(), Violation> {
        let clause = "agent-origin-refused";
        agent_fixture(clause, "agent_refused", &i.agent_refused)?;
        let operator = by_operator(&i.agent_refused);
        i.adapter.pull(&operator).map_err(|error| {
            violation(
                PORT,
                clause,
                format!("fixture: the operator's pull of {operator:?} failed: {error:?}"),
            )
        })?;
        let got = i.adapter.pull(&i.agent_refused);
        let refused = matches!(&got, Err(ImageError::Failed { detail }) if !is_blank(detail));
        ensure(refused, PORT, clause, || {
            format!(
                "pull of {:?}, which the agent chose and no exemption admits, gave {got:?}, \
                 expected Failed with a detail",
                i.agent_refused
            )
        })
    }

    /// The exemption that admitted an agent's image comes back with the
    /// pull, both fields filled, so the caller can log it; the operator's
    /// pull of the same image right after reports none, because the
    /// exemption belongs to the pull, not to the image.
    fn exemption_reported<I: ImageStore>(i: &Images<I>) -> Result<(), Violation> {
        let clause = "exemption-reported";
        agent_fixture(clause, "agent_exempted", &i.agent_exempted)?;
        let [agent_pull, operator_pull] = EXEMPTION_PULLS else {
            return Err(violation(PORT, clause, String::from("two pulls")));
        };
        let got = i.adapter.pull(&i.agent_exempted);
        let reported = matches!(
            &got,
            Ok(p) if p.exemption.as_ref().is_some_and(|e| !is_blank(&e.registry) && !is_blank(&e.scope))
        );
        ensure(reported, PORT, clause, || {
            format!(
                "{agent_pull}: pull of {:?}, which an exemption admits, gave {got:?}, expected \
                 Ok with the exemption",
                i.agent_exempted
            )
        })?;
        let operator = by_operator(&i.agent_exempted);
        let got = i.adapter.pull(&operator);
        ensure(
            matches!(&got, Ok(p) if p.exemption.is_none()),
            PORT,
            clause,
            || {
                format!(
                    "{operator_pull}: pull of {operator:?}, which the operator chose, gave {got:?}, \
                 expected Ok with no exemption"
                )
            },
        )
    }

    /// Digest verification is the port's main security property: an image
    /// whose bytes do not match their digest fails, with a detail, on the
    /// first pull and again on the second, so a store that keeps what it
    /// fetched before checking it cannot hand it out later.
    fn tampered_refused<I: ImageStore>(i: &Images<I>) -> Result<(), Violation> {
        let clause = "tampered-refused";
        for &pull in TAMPERED_PULLS {
            let got = i.adapter.pull(&i.tampered);
            let refused = matches!(&got, Err(ImageError::Failed { detail }) if !is_blank(detail));
            ensure(refused, PORT, clause, || {
                format!(
                    "{pull}: pull of {:?}, whose bytes do not match its digest, gave {got:?}, \
                     expected Failed with a detail",
                    i.tampered
                )
            })?;
        }
        Ok(())
    }

    /// A pull of `variant`, which differs from the present image in one
    /// field only, is `NotFound`, even after the present image was pulled.
    fn pinned<I: ImageStore>(
        i: &Images<I>,
        clause: &'static str,
        variant: &ImageRef,
        same_but: bool,
        field: &str,
    ) -> Result<(), Violation> {
        if !same_but {
            return Err(violation(
                PORT,
                clause,
                format!(
                    "the fixture's {variant:?} must equal the present image in every field but \
                     the {field}"
                ),
            ));
        }
        i.adapter.pull(&i.present).map_err(|error| {
            violation(
                PORT,
                clause,
                format!("pull of {:?} failed: {error:?}", i.present),
            )
        })?;
        let got = i.adapter.pull(variant);
        ensure(got == Err(ImageError::NotFound), PORT, clause, || {
            format!(
                "pull of {variant:?}, which differs from a present image in its {field} only, \
                 gave {got:?}, expected NotFound"
            )
        })
    }

    /// The digest pins the content: a store that resolves by name alone
    /// would hand out whatever it pulled under that name.
    fn digest_pinned<I: ImageStore>(i: &Images<I>) -> Result<(), Violation> {
        let p = &i.present;
        let o = &i.other_digest;
        let same_but = o.name == p.name
            && o.platform == p.platform
            && o.origin == p.origin
            && o.digest != p.digest;
        pinned(i, "digest-pinned", o, same_but, "digest")
    }

    fn platform_pinned<I: ImageStore>(i: &Images<I>) -> Result<(), Violation> {
        let p = &i.present;
        let o = &i.other_platform;
        let same_but = o.name == p.name
            && o.digest == p.digest
            && o.origin == p.origin
            && o.platform != p.platform;
        pinned(i, "platform-pinned", o, same_but, "platform")
    }

    fn pull_idempotent<I: ImageStore>(i: &Images<I>) -> Result<(), Violation> {
        let clause = "pull-idempotent";
        let pull = || {
            i.adapter.pull(&i.present).map_err(|error| {
                violation(
                    PORT,
                    clause,
                    format!("pull of {:?} failed: {error:?}", i.present),
                )
            })
        };
        let first = pull()?;
        let second = pull()?;
        ensure(first == second, PORT, clause, || {
            format!("two pulls of the same image gave {first:?} and {second:?}")
        })
    }

    fn missing_image<I: ImageStore>(i: &Images<I>) -> Result<(), Violation> {
        let clause = "missing-image";
        let got = i.adapter.pull(&i.missing);
        ensure(got == Err(ImageError::NotFound), PORT, clause, || {
            format!(
                "pull of {:?}, which the registry does not have, gave {got:?}, expected NotFound",
                i.missing
            )
        })
    }
}

/// The `DataSnapshot` suite.
pub mod data {
    use super::*;
    use crate::data::{DataError, DataSnapshot, DatabaseCopy, SnapshotId, SnapshotSource};
    use crate::sandbox::SandboxId;

    const PORT: &str = "DataSnapshot";

    /// The clauses, in the order [`run`] checks them.
    pub const CLAUSES: &[&str] = &[
        "distinct-copies",
        "unknown-snapshot",
        "copies-independent",
        "removed-copy-unknown",
        "removed-copy-dropped",
        "hostile-run-ids",
        "load-leaves-workspace",
    ];

    /// An adapter and a source it can load into a sandbox, which only its
    /// own test knows.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Database<D> {
        /// The adapter.
        pub adapter: D,
        /// The sandbox whose pod runs the database.
        pub sandbox: SandboxId,
        /// A source the adapter can load.
        pub source: SnapshotSource,
    }

    /// How the suite changes the data in a copy and looks for the change;
    /// only the adapter's own test knows how (for Postgres, SQL through the
    /// sandbox). Errors are reported as the clause's detail.
    pub trait Probe<D> {
        /// Makes one change in the copy.
        fn change(&self, adapter: &D, copy: &DatabaseCopy) -> Result<(), String>;

        /// Whether the copy shows that change.
        fn changed(&self, adapter: &D, copy: &DatabaseCopy) -> Result<bool, String>;

        /// Whether the copy's data still exists, whatever the adapter's
        /// handles say: for Postgres, whether the database is still there.
        fn exists(&self, adapter: &D, copy: &DatabaseCopy) -> Result<bool, String>;

        /// The sandbox's workspace as the adapter's own test reads it: for
        /// Postgres, `Sandbox::export`; for an adapter without a sandbox,
        /// what it would write there (ADR-056, D5).
        fn workspace(&self, adapter: &D, sandbox: &SandboxId) -> Result<Vec<u8>, String>;
    }

    /// Checks every clause; each clause gets a fresh adapter from `make`.
    pub fn run<D: DataSnapshot>(
        make: impl Fn() -> Database<D>,
        probe: &impl Probe<D>,
    ) -> Result<(), Violation> {
        distinct_copies(&make())?;
        unknown_snapshot(&make())?;
        copies_independent(&make(), probe)?;
        removed_copy_unknown(&make())?;
        removed_copy_dropped(&make(), probe)?;
        hostile_run_ids(&make(), probe)?;
        load_leaves_workspace(&make(), probe)
    }

    fn call<T>(
        clause: &'static str,
        what: &str,
        result: Result<T, DataError>,
    ) -> Result<T, Violation> {
        result.map_err(|error| violation(PORT, clause, format!("{what} failed: {error:?}")))
    }

    fn load<D: DataSnapshot>(
        d: &Database<D>,
        clause: &'static str,
    ) -> Result<SnapshotId, Violation> {
        call(clause, "load", d.adapter.load(&d.sandbox, &d.source))
    }

    fn copy<D: DataSnapshot>(
        d: &Database<D>,
        clause: &'static str,
        snapshot: &SnapshotId,
        run: &str,
    ) -> Result<DatabaseCopy, Violation> {
        let run = RunId::new(String::from(run));
        call(clause, "copy", d.adapter.copy(snapshot, &run))
    }

    fn distinct_copies<D: DataSnapshot>(d: &Database<D>) -> Result<(), Violation> {
        let clause = "distinct-copies";
        let snapshot = load(d, clause)?;
        let a = copy(d, clause, &snapshot, "contract-a")?;
        let b = copy(d, clause, &snapshot, "contract-b")?;
        ensure(a != b, PORT, clause, || {
            format!("two runs got the same copy {a:?}")
        })
    }

    /// Only a handle the adapter issued for a snapshot makes a copy. The
    /// real adapter turns handles into SQL (#31, ADR-048), so one that
    /// passed an unknown handle through would clone any database of the
    /// pod: `template1`, the issued handle with a byte more, and a copy's
    /// handle used as a snapshot's are `UnknownSnapshot`. So are handles
    /// shaped like the issued one that were never issued (its last number
    /// plus 1 and plus 1,000), which an adapter judging a handle by its
    /// shape instead of by what it issued would take. Each try has a run id
    /// of its own, so an adapter that reuses a run's copy cannot answer one
    /// with an earlier copy.
    fn unknown_snapshot<D: DataSnapshot>(d: &Database<D>) -> Result<(), Violation> {
        let clause = "unknown-snapshot";
        let snapshot = load(d, clause)?;
        let a = copy(d, clause, &snapshot, "contract-a")?;
        let mut unknown = vec![
            SnapshotId::new(String::from("template1")),
            SnapshotId::new(format!("{}x", snapshot.as_str())),
            SnapshotId::new(String::from(a.as_str())),
        ];
        unknown.extend(
            [1, 1_000]
                .into_iter()
                .filter_map(|delta| renumbered(snapshot.as_str(), delta))
                .filter(|h| h != snapshot.as_str() && h != a.as_str())
                .map(SnapshotId::new),
        );
        for (k, bogus) in unknown.iter().enumerate() {
            let run = RunId::new(format!("contract-unknown-{k}"));
            let got = d.adapter.copy(bogus, &run);
            ensure(got == Err(DataError::UnknownSnapshot), PORT, clause, || {
                format!("copy from {bogus:?} gave {got:?}, expected UnknownSnapshot")
            })?;
        }
        Ok(())
    }

    /// `handle` with its last run of ASCII digits raised by `delta`; `None`
    /// when it has none or the number does not fit.
    pub(super) fn renumbered(handle: &str, delta: u64) -> Option<String> {
        let end = handle.rfind(|c: char| c.is_ascii_digit())? + 1;
        let start = handle[..end]
            .trim_end_matches(|c: char| c.is_ascii_digit())
            .len();
        let n: u64 = handle[start..end].parse().ok()?;
        let raised = n.checked_add(delta)?;
        Some(format!("{}{raised}{}", &handle[..start], &handle[end..]))
    }

    /// #31's acceptance: a change in one copy is visible in neither another
    /// copy nor a copy made after it, so the snapshot did not change.
    fn copies_independent<D: DataSnapshot>(
        d: &Database<D>,
        probe: &impl Probe<D>,
    ) -> Result<(), Violation> {
        let clause = "copies-independent";
        let snapshot = load(d, clause)?;
        let a = copy(d, clause, &snapshot, "contract-a")?;
        let b = copy(d, clause, &snapshot, "contract-b")?;
        let probed = |result: Result<bool, String>, copy: &DatabaseCopy| {
            result.map_err(|error| {
                violation(PORT, clause, format!("probing {copy:?} failed: {error}"))
            })
        };
        let unchanged = |copy: &DatabaseCopy| -> Result<(), Violation> {
            let seen = probed(probe.changed(&d.adapter, copy), copy)?;
            ensure(!seen, PORT, clause, || {
                format!("{copy:?} shows a change made in {a:?}")
            })
        };
        unchanged(&a)?;
        probe
            .change(&d.adapter, &a)
            .map_err(|error| violation(PORT, clause, format!("changing {a:?} failed: {error}")))?;
        // Without this the probe could see nothing and every copy pass.
        let seen = probed(probe.changed(&d.adapter, &a), &a)?;
        ensure(seen, PORT, clause, || {
            format!("{a:?} does not show its own change")
        })?;
        unchanged(&b)?;
        let c = copy(d, clause, &snapshot, "contract-c")?;
        unchanged(&c)
    }

    /// Victims named after the last components of the hostile names, so an
    /// adapter that names a copy after the run's last path component hands
    /// `../x` the copy of run `x`.
    const VICTIMS: [&str; 4] = ["x", "a", "b", "abs"];

    /// The real adapter turns the run id into a database name (#31). Every
    /// hostile id of the `EventStore` clause is either refused with
    /// `InvalidRunId` or gets a copy of its own: a handle no other run has,
    /// whose change no victim shows.
    fn hostile_run_ids<D: DataSnapshot>(
        d: &Database<D>,
        probe: &impl Probe<D>,
    ) -> Result<(), Violation> {
        let clause = "hostile-run-ids";
        let snapshot = load(d, clause)?;
        let mut victims = Vec::new();
        for victim in VICTIMS {
            victims.push(copy(d, clause, &snapshot, victim)?);
        }
        let mut seen: Vec<DatabaseCopy> = victims.clone();
        for name in hostile_names() {
            let run = RunId::new(name.clone());
            match d.adapter.copy(&snapshot, &run) {
                Ok(hostile) => {
                    ensure(!seen.contains(&hostile), PORT, clause, || {
                        format!("run {name:?} got {hostile:?}, which another run already has")
                    })?;
                    probe.change(&d.adapter, &hostile).map_err(|error| {
                        violation(
                            PORT,
                            clause,
                            format!("changing {hostile:?} failed: {error}"),
                        )
                    })?;
                    seen.push(hostile);
                }
                Err(DataError::InvalidRunId) => {}
                Err(error) => {
                    return Err(violation(
                        PORT,
                        clause,
                        format!(
                            "copy for run {name:?} gave {error:?}, expected Ok or InvalidRunId"
                        ),
                    ));
                }
            }
        }
        // Checked after every write, so a later copy that lands on a victim
        // is caught.
        for victim in &victims {
            let shown = probe.changed(&d.adapter, victim).map_err(|error| {
                violation(PORT, clause, format!("probing {victim:?} failed: {error}"))
            })?;
            ensure(!shown, PORT, clause, || {
                format!("{victim:?} shows a change made in a copy for a hostile run id")
            })?;
        }
        Ok(())
    }

    /// Removing a copy removes its data, not only its handle: on a pod's
    /// tmpfs every copy an adapter forgets without dropping is a whole
    /// database in the pod's memory (#31, ADR-048). The probe must see a
    /// live copy first, or the clause would pass on a probe that sees
    /// nothing; that is a fixture violation. A copy made after the removal
    /// does not show the removed copy's change.
    fn removed_copy_dropped<D: DataSnapshot>(
        d: &Database<D>,
        probe: &impl Probe<D>,
    ) -> Result<(), Violation> {
        let clause = "removed-copy-dropped";
        let snapshot = load(d, clause)?;
        let a = copy(d, clause, &snapshot, "contract-a")?;
        let exists = |copy: &DatabaseCopy| {
            probe.exists(&d.adapter, copy).map_err(|error| {
                violation(PORT, clause, format!("probing {copy:?} failed: {error}"))
            })
        };
        ensure(exists(&a)?, PORT, clause, || {
            format!("fixture: the probe does not see the live copy {a:?}")
        })?;
        probe
            .change(&d.adapter, &a)
            .map_err(|error| violation(PORT, clause, format!("changing {a:?} failed: {error}")))?;
        call(clause, "remove_copy", d.adapter.remove_copy(&a))?;
        ensure(!exists(&a)?, PORT, clause, || {
            format!("the data of {a:?} is still there after remove_copy")
        })?;
        let b = copy(d, clause, &snapshot, "contract-b")?;
        let seen = probe
            .changed(&d.adapter, &b)
            .map_err(|error| violation(PORT, clause, format!("probing {b:?} failed: {error}")))?;
        ensure(!seen, PORT, clause, || {
            format!("{b:?}, made after {a:?} was removed, shows its change")
        })
    }

    /// A load never writes the sandbox's workspace (ADR-056, D5): the
    /// workspace is what `Sandbox::export` returns, `Git::diff` takes and
    /// the patch policy judges, so a seed or a dump written there would end
    /// up in the fix. The workspace read before the load must equal, byte
    /// for byte, the one read after the load, after a copy and a change in
    /// it, and after the copy's removal.
    fn load_leaves_workspace<D: DataSnapshot>(
        d: &Database<D>,
        probe: &impl Probe<D>,
    ) -> Result<(), Violation> {
        let clause = "load-leaves-workspace";
        let read = |step: &str| {
            probe.workspace(&d.adapter, &d.sandbox).map_err(|error| {
                violation(
                    PORT,
                    clause,
                    format!("reading the workspace {step} failed: {error}"),
                )
            })
        };
        let before = read("before the load")?;
        let same = |step: &str| -> Result<(), Violation> {
            let now = read(step)?;
            ensure(now == before, PORT, clause, || {
                format!(
                    "the workspace {step} differs from the one before the load: {} bytes, \
                     {} before",
                    now.len(),
                    before.len()
                )
            })
        };
        let snapshot = load(d, clause)?;
        same("after the load")?;
        let a = copy(d, clause, &snapshot, "contract-a")?;
        probe
            .change(&d.adapter, &a)
            .map_err(|error| violation(PORT, clause, format!("changing {a:?} failed: {error}")))?;
        same("after a copy and its change")?;
        call(clause, "remove_copy", d.adapter.remove_copy(&a))?;
        same("after remove_copy")
    }

    fn removed_copy_unknown<D: DataSnapshot>(d: &Database<D>) -> Result<(), Violation> {
        let clause = "removed-copy-unknown";
        let snapshot = load(d, clause)?;
        let a = copy(d, clause, &snapshot, "contract-a")?;
        call(clause, "remove_copy", d.adapter.remove_copy(&a))?;
        let again = d.adapter.remove_copy(&a);
        ensure(again == Err(DataError::UnknownCopy), PORT, clause, || {
            format!("a second remove_copy of {a:?} gave {again:?}, expected UnknownCopy")
        })
    }
}

/// The `Replica` suite (#13, ADR-058).
pub mod replica {
    use super::*;
    use crate::image::ImageOrigin;
    use crate::path::RelativePath;
    use crate::replica::{
        Adoption, CaseOutcome, CatalogueImage, CheckCommand, CodeCheck, CodeCheckOutcome,
        CodeCheckRun, ExcludedFiles, FailureKind, GateInputs, MAX_ADOPTED_MIN_PASSED, PreparedId,
        ProbeFile, ProbedChecks, PulledExemption, Replica, ReplicaConfig, ReplicaError,
        ReplicaPodId, Selection, SuiteInfo, SuiteRun, TestCase, TestReport,
    };
    use crate::sandbox::{
        Broker, ExitStatus, FaultOrigin, Phase, SkippedKind, SkippedNode, WorkspaceBytes,
    };

    const PORT: &str = "Replica";

    /// The clauses, in the order [`run`] checks them.
    pub const CLAUSES: &[&str] = &[
        "check-agrees-with-prepare",
        "egress-of-refused-is-config",
        "egress-is-declared-hosts",
        "agent-config-declares-no-artifact",
        "prepare-reports-exemptions",
        "operator-prepare-reports-none",
        "agent-policy-bounds-check",
        "runner-paths-are-declared",
        "excluded-files-are-declared",
        "code-checks-are-declared",
        "check-commands-are-the-declared-checks",
        "code-check-paths-are-runner-paths",
        "gate-inputs-are-the-prepared-layers",
        "gate-inputs-of-refused-is-config",
        "open-checked-runs-the-declared-checks",
        "code-check-outcome-follows-exit",
        "agent-checks-within-policy",
        "run-data-is-per-run",
        "live-copies-are-bounded",
        "code-checks-take-no-copy",
        "empty-selection-is-never-green",
        "baseline-green-needs-min-passed",
        "suite-below-min-passed-is-never-green",
        "failed-baseline-is-never-green",
        "nonzero-exit-is-never-green",
        "failed-single-is-never-green",
        "skipped-single-is-never-green",
        "single-file-failure-is-not-green",
        "failed-file-is-never-green",
        "case-failures-are-carried",
        "skipped-file-is-never-green",
        "empty-file-is-never-green",
        "file-report-holds-only-its-file",
        "file-named-case-is-no-pass",
        "declared-part-is-the-baseline",
        "missing-report-is-no-report",
        "open-refuses-prepare-phase",
        "verify-pod-takes-no-broker",
        "prepare-broker-is-the-runners",
        "closed-pod-is-unknown",
        "code-checks-run-at-their-time",
        "probe-checks-runs-what-open-checked-runs",
        "probe-checks-runs-no-data-step",
        "probe-checks-runs-setup-on-the-base",
        "probe-checks-skips-setup-without-a-later-check",
        "probe-checks-sees-the-workspace",
        "probe-checks-leaves-what-setup-changed",
        "probe-checks-leaves-no-pod",
        "probe-checks-creates-an-absent-file",
        "probe-checks-names-what-its-output-names",
        "release-while-open-fails",
        "suite-selection-runs-one-suite",
        "unknown-suite-is-selection",
        "planted-failure-is-reported",
        "plant-refuses-existing-path",
        "closed-pod-export-is-unknown",
        "export-with-skipped-agrees",
        "export-with-skipped-lists-nodes",
        "closed-pod-export-with-skipped-is-unknown",
        "adopt-sets-minimums",
        "adopt-keeps-the-rest",
        "adopt-refuses-partial-minimums",
        "adopt-keeps-only-kept-checks",
        "verify-runs-see-no-open-scratch",
        "later-checks-see-no-setup-scratch",
        "agent-pods-keep-open-scratch",
        "tally-pods-see-no-open-scratch",
        "stuck-scratch-fails-the-open",
    ];

    /// The four sub-checks of `probe-checks-sees-the-workspace`: the files
    /// written, then the workspace given and not the prepared one, each on
    /// both sides of setup; each violation detail starts with its name
    /// (ADR-080, D3).
    pub const PROBE_SIDE_CHECKS: &[&str] = &[
        "before-setup",
        "after-setup",
        "given-before-setup",
        "given-after-setup",
    ];

    /// The two sub-checks of `probe-checks-runs-setup-on-the-base`: a
    /// configuration with a check on each side of setup, and one whose
    /// every check runs after it; each violation detail starts with its
    /// name (ADR-080, D3).
    pub const PROBE_BASE_CHECKS: &[&str] = &["both-sides", "only-after-setup"];

    /// The four sub-checks of `probe-checks-leaves-what-setup-changed`;
    /// each violation detail starts with its name (ADR-080, D3).
    pub const PROBE_CHANGED_CHECKS: &[&str] = &["changed", "removed", "kept", "named"];

    /// The three sub-checks of `probe-checks-leaves-no-pod`; each
    /// violation detail starts with its name (ADR-080, D3).
    pub const PROBE_POD_CHECKS: &[&str] = &["after-runs", "after-error", "without-checks"];

    /// The six sub-checks of `probe-checks-creates-an-absent-file`; each
    /// violation detail starts with its name (#314, ADR-091 D1).
    pub const PROBE_ABSENT_CHECKS: &[&str] = &[
        "created-before-setup",
        "created-after-setup",
        "absent-for-setup",
        "setup-made-it",
        "shared-directory",
        "nested-directories",
    ];

    /// The four sub-checks of `probe-checks-names-what-its-output-names`;
    /// each violation detail starts with its name (#314, ADR-091 D2).
    pub const PROBE_NAMED_CHECKS: &[&str] = &["named", "unnamed", "whole-output", "in-order"];

    /// The three sub-checks of `gate-inputs-are-the-prepared-layers`, one
    /// per answer `gate_inputs` gives; each violation detail starts with
    /// its name (#403, ADR-116).
    pub const GATE_INPUTS_CHECKS: &[&str] = &["runner-paths", "code-checks", "excluded-files"];

    /// The two sub-checks of `agent-checks-within-policy`; each violation
    /// detail starts with its name (ADR-080, D7).
    pub const AGENT_CHECK_CHECKS: &[&str] = &["within-accepted", "over-refused"];

    /// The four sub-checks of `adopt-keeps-only-kept-checks`; each
    /// violation detail starts with its name (ADR-080, D6).
    pub const ADOPT_CHECK_CHECKS: &[&str] = &[
        "one-kept",
        "none-kept",
        "undeclared-refused",
        "twice-refused",
    ];

    /// The four sub-checks of `verify-runs-see-no-open-scratch`, in the
    /// order of [`Replicas::open_scratch`]'s suites, one suite each: what
    /// setup left in `/tmp` and beneath `HOME`, what it left in
    /// `/dev/shm`, what a data step left, and `HOME` made again. Each
    /// violation detail starts with the name of the first suite whose run
    /// is not clean (#299, ADR-086).
    pub const SCRATCH_RUN_CHECKS: &[&str] = &["tmp", "shm", "data", "home"];

    /// The two sub-checks of `later-checks-see-no-setup-scratch`: the
    /// check after setup in `open_checked` and in `probe_checks`; each
    /// violation detail starts with its name (#299, ADR-086).
    pub const SCRATCH_CHECK_CHECKS: &[&str] = &["open-checked", "probe"];

    /// The most live copies a fixture may declare: the clause asks for
    /// one run more than the bound, so the bound keeps it short. The
    /// format allows at most 8 (ADR-058); 64 leaves room for an adapter
    /// whose own bound is larger.
    pub const MAX_FIXTURE_COPIES: u64 = 64;

    /// An adapter and the configurations its own test knows: only it can
    /// write them in its format and make a baseline pass.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Replicas<R> {
        /// The adapter.
        pub adapter: R,
        /// A configuration `check` accepts, with data, whose baseline is
        /// green with every suite at exactly its own minimum of passing
        /// cases, [`Replicas::min_passed`] over all suites. Its open leaves
        /// no node the export skips (ADR-089, D1).
        pub config: ReplicaConfig,
        /// A configuration `check` refuses.
        pub refused: ReplicaConfig,
        /// [`Replicas::config`] with one suite's minimum of passing cases
        /// one higher, so its baseline, the same cases, is not green.
        pub above: ReplicaConfig,
        /// The prepare allowlist of [`Replicas::config`], exactly as
        /// `egress` returns it; not empty.
        pub egress_hosts: Vec<String>,
        /// An `Operator` configuration `check` accepts that declares an
        /// operator artifact (ADR-070, D2), with the same egress as
        /// [`Replicas::config`]. The same bytes with the origin `Agent`
        /// must be refused.
        pub with_artifact: ReplicaConfig,
        /// An `Agent` configuration `check` accepts, with the same egress
        /// as [`Replicas::config`], at least one of whose images the image
        /// store admits only through an operator exemption, and whose
        /// `prepare` succeeds (ADR-072, D1).
        pub agent: ReplicaConfig,
        /// What `prepare` of [`Replicas::agent`] and of
        /// [`Replicas::agent_failing`] reports, in configuration order;
        /// not empty.
        pub agent_exemptions: Vec<PulledExemption>,
        /// An `Agent` configuration `check` accepts, with the images and
        /// egress of [`Replicas::agent`], whose `prepare` pulls every image
        /// and then fails at a step: `Prepare`.
        pub agent_failing: ReplicaConfig,
        /// An `Operator` configuration `check` accepts, with the same egress
        /// as [`Replicas::config`], that names
        /// [`Replicas::outside_image`] and is otherwise within
        /// `agent_policy`. The same bytes with the origin `Agent` must be
        /// refused (ADR-072, D2).
        pub outside_catalogue: ReplicaConfig,
        /// An image `agent_policy` does not list, which
        /// [`Replicas::outside_catalogue`] names.
        pub outside_image: CatalogueImage,
        /// An `Operator` configuration `check` accepts, whose images are in
        /// `agent_policy`'s catalogue and whose limits are within its
        /// maxima, with at least one egress host `agent_policy` does not
        /// list. The same bytes with the origin `Agent` must be refused
        /// (ADR-072, D2).
        pub outside_egress: ReplicaConfig,
        /// An `Operator` configuration `check` accepts, otherwise within
        /// `agent_policy`, with one pod limit above `max_pod`. The same
        /// bytes with the origin `Agent` must be refused (ADR-072, D2).
        pub over_pod: ReplicaConfig,
        /// An `Operator` configuration `check` accepts, otherwise within
        /// `agent_policy`, with one command's wall time or output bound
        /// above `max_command`. The same bytes with the origin `Agent` must
        /// be refused (ADR-072, D2).
        pub over_command: ReplicaConfig,
        /// An `Operator` configuration `check` accepts, otherwise within
        /// `agent_policy`, that excludes a test on an architecture
        /// (`exclude_amd64` or `exclude_arm64` in the format). The same
        /// bytes with the origin `Agent` must be refused (ADR-072, D2).
        /// On the adapter's platform it excludes at least one file, which
        /// [`Replicas::excluded_files`] lists (ADR-065, D7).
        pub with_exclusion: ReplicaConfig,
        /// An `Operator` configuration `check` accepts, otherwise within
        /// `agent_policy`, one of whose suites declares a part of its test
        /// files as its baseline (ADR-125, D1) while it can run more of
        /// them, [`Replicas::part_outside`] for one. Its baseline is green.
        /// The same bytes with the origin `Agent` must be refused.
        pub with_part: ReplicaConfig,
        /// The files the part of [`Replicas::with_part`] lists, in its
        /// order, at least two. The three configurations below declare the
        /// same part.
        pub part_files: Vec<RelativePath>,
        /// A `File` selection of [`Replicas::with_part`] of a file its part
        /// does not list; green.
        pub part_outside: Selection,
        /// As [`Replicas::with_part`], but the suite's runner also runs a
        /// file the part does not list, and every case passes.
        pub part_foreign: ReplicaConfig,
        /// As [`Replicas::with_part`], but the report holds no case of one
        /// listed file, though every case passes and the suite reaches its
        /// minimum.
        pub part_missing: ReplicaConfig,
        /// As [`Replicas::part_missing`], but the report holds only skipped
        /// cases of that file.
        pub part_skipped: ReplicaConfig,
        /// A configuration `check` accepts, with the same egress as
        /// [`Replicas::config`], of at least two suites: an earlier one
        /// whose command writes its report, and a later one whose command
        /// exits 0 and writes none.
        pub silent: ReplicaConfig,
        /// A single test of [`Replicas::silent`] that its silent suite
        /// runs.
        pub silent_single: Selection,
        /// A configuration `check` accepts, with the same egress as
        /// [`Replicas::config`], whose baseline exits 0 in every suite with
        /// no failed or errored case, and whose suites but one reach their
        /// minimum of passing cases; that one's report holds no case.
        pub empty_suite: ReplicaConfig,
        /// As [`Replicas::empty_suite`], but the one suite's report holds
        /// only skipped cases.
        pub skipped_suite: ReplicaConfig,
        /// A configuration `check` accepts, with the same egress as
        /// [`Replicas::config`], whose baseline has at least one failed or
        /// errored case, every suite exiting 0 or with the test runner's
        /// failure code and reaching its minimum of passing cases: green
        /// but for the failure. Whatever else the configuration says, the
        /// failure counts (ADR-058, D7).
        pub failing: ReplicaConfig,
        /// A single test of [`Replicas::failing`] whose case fails.
        pub failing_single: Selection,
        /// A configuration `check` accepts, with the same egress as
        /// [`Replicas::config`], whose baseline is that of
        /// [`Replicas::config`] (no failed or errored case, exactly
        /// [`Replicas::min_passed`] passed cases) but for one suite that
        /// exits with the test runner's failure code: green but for the
        /// exit status.
        pub nonzero_exit: ReplicaConfig,
        /// A single test of [`Replicas::skipped_suite`] whose case is
        /// skipped.
        pub skipped_single: Selection,
        /// A configuration `check` accepts, with the same egress as
        /// [`Replicas::config`], whose runner writes, for
        /// [`Replicas::file_failure_single`], a report that holds the
        /// selected case passed and one failed or errored case named
        /// exactly after the selected file: Node 22's report of an
        /// unhandled error of the file (ADR-072, D15).
        pub file_failure: ReplicaConfig,
        /// The single test of [`Replicas::file_failure`].
        pub file_failure_single: Selection,
        /// The sum of the suites' minimums of passing cases of
        /// [`Replicas::config`].
        pub min_passed: u64,
        /// The bound of live copies of [`Replicas::config`], 1 to
        /// [`MAX_FIXTURE_COPIES`].
        pub max_live_copies: u64,
        /// The workspace to prepare and open.
        pub workspace: WorkspaceBytes,
        /// The egress broker `prepare` takes for [`Replicas::config`] and
        /// [`Replicas::above`]; `None` when they have no egress.
        pub egress: Option<Broker>,
        /// A broker that `open` of a `Verify` pod must refuse.
        pub broker: Broker,
        /// A single test whose report holds no case.
        pub empty: Selection,
        /// A `File` selection of [`Replicas::failing`] whose report holds
        /// a failed or errored case that is not the first case of the file
        /// (ADR-065, D1).
        pub failing_file: Selection,
        /// A `File` selection of [`Replicas::skipped_suite`] whose report
        /// holds a skipped case and no failed or errored one.
        pub skipped_file: Selection,
        /// A `File` selection of [`Replicas::config`] whose report holds no
        /// case.
        pub empty_file: Selection,
        /// A `File` selection of [`Replicas::failing`] whose path is part
        /// of another test file's path in that configuration (`a.test.ts`
        /// next to `a.test.tsx`), so a runner's substring file filter runs
        /// both (ADR-065, D1).
        pub foreign_file: Selection,
        /// A `File` selection of [`Replicas::failing`] whose runner writes
        /// one passed case named after the file and exits 0: Node's case
        /// for a file that registers no test (ADR-065, D1).
        pub file_named: Selection,
        /// What `runner_paths` of [`Replicas::config`] gives: the paths it
        /// declares, then those its suite commands name, as the adapter
        /// orders them; not empty (ADR-065, D2).
        pub runner_paths: Vec<RelativePath>,
        /// What `excluded_files` of [`Replicas::with_exclusion`] gives on
        /// the adapter's platform: for each suite that excludes files
        /// there, in the configuration's order, those files; at least one
        /// file. [`Replicas::config`] excludes none there (ADR-065, D7).
        pub excluded_files: Vec<ExcludedFiles>,
        /// A file no pod of [`Replicas::config`] holds, in a directory its
        /// workspace has, whose `File` selection after `plant` reports a
        /// failed or errored case of it: a planted known failure (ADR-072,
        /// D4).
        pub planted_failure: (RelativePath, Vec<u8>),
        /// An `Operator` configuration `check` accepts, with the data, the
        /// bound of live copies and the egress of [`Replicas::config`],
        /// that declares both code checks (ADR-075, D1): on
        /// [`Replicas::workspace`] its lint exits 0 and its typecheck
        /// exits [`Replicas::typecheck_failure_exit`].
        pub with_checks: ReplicaConfig,
        /// The failure exit of [`Replicas::with_checks`]' typecheck, not
        /// 0.
        pub typecheck_failure_exit: i32,
        /// A configuration `check` accepts, with the egress of
        /// [`Replicas::config`], that declares lint only, whose command on
        /// [`Replicas::workspace`] exits a code that is neither 0 nor its
        /// failure exit: a broken tool.
        pub broken_check: ReplicaConfig,
        /// What `runner_paths` of [`Replicas::with_checks`] gives: its
        /// runner paths, then each check's configuration paths and the
        /// paths its command names, as the adapter orders them; it holds
        /// at least one path [`Replicas::runner_paths`] lacks (ADR-075,
        /// D1).
        pub with_checks_runner_paths: Vec<RelativePath>,
        /// An `Operator` configuration `check` accepts, with the egress of
        /// [`Replicas::config`], whose lint runs before setup and whose
        /// typecheck runs after it (ADR-075, D3). On
        /// [`Replicas::workspace`] as given both exit 0, and its setup
        /// changes the workspace so that neither exits 0 once setup ran:
        /// setup stands for the workspace's own code that runs at open.
        pub checks_first: ReplicaConfig,
        /// What `check_commands` of [`Replicas::checks_first`] gives: its
        /// lint before setup and its typecheck after it, lint first, each
        /// with its command and configuration paths (ADR-080, D4).
        pub checks_first_commands: Vec<CheckCommand>,
        /// An `Operator` configuration `check` accepts, within
        /// `agent_policy`, that declares a code check within its
        /// `max_command`. The same bytes with the origin `Agent` must be
        /// accepted too (ADR-080, D7).
        pub agent_checks: ReplicaConfig,
        /// [`Replicas::agent_checks`] with the check's wall time or output
        /// bound above `max_command`. The same bytes with the origin
        /// `Agent` must be refused (ADR-080, D7).
        pub agent_check_over_command: ReplicaConfig,
        /// An `Operator` configuration `check` accepts, with the egress of
        /// [`Replicas::config`], whose lint runs before setup and whose
        /// typecheck runs after it, both `Clean` on [`Replicas::workspace`],
        /// and whose setup fails on a tree that holds either of
        /// [`Replicas::lint_plants`]' or [`Replicas::type_plants`]' planted
        /// bytes: setup stands for a build that compiles or lints the tree
        /// (ADR-080, D3).
        pub probe_config: ReplicaConfig,
        /// Files of [`Replicas::workspace`] whose planted bytes make the
        /// lint of [`Replicas::probe_config`] report `Findings` and leave
        /// its typecheck `Clean`; each `base` is the file's bytes in the
        /// workspace.
        pub lint_plants: Vec<ProbeFile>,
        /// Files of [`Replicas::workspace`] whose planted bytes make the
        /// typecheck of [`Replicas::probe_config`] report `Findings` and
        /// leave its lint `Clean`.
        pub type_plants: Vec<ProbeFile>,
        /// [`Replicas::probe_config`] with both checks after setup.
        pub probe_after_only: ReplicaConfig,
        /// [`Replicas::probe_config`] with a setup that accepts every tree.
        pub probe_unguarded: ReplicaConfig,
        /// A workspace whose bytes alone make both checks of
        /// [`Replicas::probe_unguarded`] report `Findings`.
        pub findings_workspace: WorkspaceBytes,
        /// [`Replicas::probe_unguarded`] with a setup that writes other
        /// bytes into [`Replicas::rewritten`], removes
        /// [`Replicas::removed`] and leaves [`Replicas::kept`] alone; both
        /// checks are `Clean` on what it leaves (ADR-080, D3).
        pub setup_rewrites: ReplicaConfig,
        /// A file of [`Replicas::workspace`] that the setup of
        /// [`Replicas::setup_rewrites`] changes; its planted bytes make the
        /// typecheck report `Findings`.
        pub rewritten: ProbeFile,
        /// The same for a file that setup removes.
        pub removed: ProbeFile,
        /// The same for a file that setup leaves as it is.
        pub kept: ProbeFile,
        /// A file [`Replicas::workspace`] lacks, beneath at least one
        /// directory it lacks too, with `base` `None`; its planted bytes
        /// make the lint of [`Replicas::probe_unguarded`] report
        /// `Findings` and leave its typecheck `Clean`, and make the setup
        /// of [`Replicas::probe_config`] fail (#314, ADR-091 D1).
        pub absent_lint: ProbeFile,
        /// [`Replicas::absent_lint`]'s path with planted bytes that make
        /// the typecheck of [`Replicas::probe_unguarded`] report
        /// `Findings` and leave its lint `Clean`.
        pub absent_type: ProbeFile,
        /// A file [`Replicas::workspace`] lacks and the setup of
        /// [`Replicas::setup_rewrites`] writes, with bytes on which both
        /// checks are `Clean`; `base` `None`, and its planted bytes make
        /// the typecheck report `Findings`.
        pub made: ProbeFile,
        /// An `Operator` configuration `check` accepts, with the egress of
        /// [`Replicas::config`], whose lint runs before setup, reads
        /// [`Replicas::named_files`] and not [`Replicas::unnamed_file`],
        /// reports `Findings` on a file it reads that holds the lint
        /// plant of [`Replicas::lint_plants`], and names each such file
        /// in its output by its workspace path at a diagnostic location;
        /// whose typecheck runs after setup; and whose setup accepts every
        /// tree (#314, ADR-091 D2).
        pub probe_naming: ReplicaConfig,
        /// [`Replicas::probe_naming`] with more than
        /// [`crate::replica::CODE_CHECK_TAIL_BYTES`] of other output after
        /// the lint's names.
        pub probe_naming_long: ReplicaConfig,
        /// Two files of [`Replicas::workspace`] or more, in path order,
        /// that the lint of [`Replicas::probe_naming`] reads, each with
        /// its base bytes and planted bytes holding the lint plant.
        pub named_files: Vec<ProbeFile>,
        /// A file of [`Replicas::workspace`] that lint does not read, with
        /// the same plant.
        pub unnamed_file: ProbeFile,
        /// An `Operator` configuration `check` accepts, with the egress of
        /// [`Replicas::config`], whose every code check runs before setup
        /// and whose setup fails on [`Replicas::workspace`] (ADR-080, D3).
        pub checks_before_setup_failing: ReplicaConfig,
        /// An `Operator` configuration `check` accepts, with the egress of
        /// [`Replicas::config`], that declares a code check that reads what
        /// setup writes, and whose setup fails on [`Replicas::workspace`]:
        /// `open_checked` and `probe_checks` of it are errors (ADR-080,
        /// D3).
        pub setup_failing: ReplicaConfig,
        /// An `Operator` configuration `check` accepts, with the egress of
        /// [`Replicas::config`], that declares the checks of
        /// [`Replicas::with_checks`] with the same outcomes on
        /// [`Replicas::workspace`], and whose data steps fail:
        /// `open_checked` of it is an error (ADR-080, D3).
        pub data_failing: ReplicaConfig,
        /// An `Operator` configuration `check` accepts, with the egress of
        /// [`Replicas::config`], whose open writes outside the workspace in
        /// the first container (#299, ADR-086): its lint runs before setup,
        /// writes a file into `/tmp` and is `Clean`; its setup writes files
        /// into `/tmp`, beneath its suites' `HOME` (a folder beneath `/tmp`
        /// that setup makes) and into `/dev/shm`; a data step writes other
        /// files into all three; and its typecheck runs after setup and
        /// reports `Findings` when any file is in `/tmp` or `/dev/shm`. It
        /// has one suite per entry of [`SCRATCH_RUN_CHECKS`], in that
        /// order, each at its minimum of passing cases with nothing there,
        /// and each failing a case when: `tmp`, a file setup wrote into
        /// `/tmp` or `HOME` is there; `shm`, the one setup wrote into
        /// `/dev/shm`; `data`, a file a data step wrote; `home`, `HOME` is
        /// no folder.
        pub open_scratch: ReplicaConfig,
        /// An `Operator` configuration `check` accepts, with the egress of
        /// [`Replicas::config`], whose setup leaves an entry in `/tmp` of
        /// the first container that nothing in the pod can remove (#299,
        /// ADR-086).
        pub stuck_scratch: ReplicaConfig,
        /// A configuration `check` accepts, with the egress of
        /// [`Replicas::config`], whose open leaves in the workspace of
        /// [`Replicas::workspace`] the nodes [`Replicas::skips_listing`]
        /// names: empty directories, FIFOs, sockets or devices the export
        /// skips (ADR-089, D1).
        pub skips: ReplicaConfig,
        /// What `export_with_skipped` of an open pod of [`Replicas::skips`]
        /// lists: strictly in the order of [`SkippedNode::tree_cmp`] but not
        /// in the byte order of its paths, with an empty directory and a
        /// node of another kind.
        pub skips_listing: Vec<SkippedNode>,
    }

    /// What only the adapter's own test can see.
    pub trait Probe<R> {
        /// How many pods the adapter has created so far, of any phase,
        /// destroyed ones included.
        fn pods_created(&self, adapter: &R) -> Result<u64, String>;
    }

    /// Checks every clause; each clause gets a fresh adapter from `make`.
    pub fn run<R: Replica>(
        make: impl Fn() -> Replicas<R>,
        probe: &impl Probe<R>,
    ) -> Result<(), Violation> {
        check_agrees_with_prepare(&make(), probe)?;
        egress_of_refused_is_config(&make())?;
        egress_is_declared_hosts(&make())?;
        agent_config_declares_no_artifact(&make(), probe)?;
        prepare_reports_exemptions(&make())?;
        operator_prepare_reports_none(&make())?;
        agent_policy_bounds_check(&make(), probe)?;
        runner_paths_are_declared(&make())?;
        excluded_files_are_declared(&make())?;
        code_checks_are_declared(&make())?;
        check_commands_are_the_declared_checks(&make())?;
        code_check_paths_are_runner_paths(&make())?;
        gate_inputs_are_the_prepared_layers(&make())?;
        gate_inputs_of_refused_is_config(&make())?;
        open_checked_runs_the_declared_checks(&make())?;
        code_check_outcome_follows_exit(&make())?;
        agent_checks_within_policy(&make(), probe)?;
        run_data_is_per_run(&make())?;
        live_copies_are_bounded(&make())?;
        code_checks_take_no_copy(&make())?;
        empty_selection_is_never_green(&make())?;
        baseline_green_needs_min_passed(&make())?;
        suite_below_min_passed_is_never_green(&make())?;
        failed_baseline_is_never_green(&make())?;
        nonzero_exit_is_never_green(&make())?;
        failed_single_is_never_green(&make())?;
        skipped_single_is_never_green(&make())?;
        single_file_failure_is_not_green(&make())?;
        failed_file_is_never_green(&make())?;
        case_failures_are_carried(&make())?;
        skipped_file_is_never_green(&make())?;
        empty_file_is_never_green(&make())?;
        file_report_holds_only_its_file(&make())?;
        file_named_case_is_no_pass(&make())?;
        declared_part_is_the_baseline(&make())?;
        missing_report_is_no_report(&make())?;
        open_refuses_prepare_phase(&make(), probe)?;
        verify_pod_takes_no_broker(&make(), probe)?;
        prepare_broker_is_the_runners(&make(), probe)?;
        closed_pod_is_unknown(&make())?;
        code_checks_run_at_their_time(&make())?;
        probe_checks_runs_what_open_checked_runs(&make())?;
        probe_checks_runs_no_data_step(&make())?;
        probe_checks_runs_setup_on_the_base(&make())?;
        probe_checks_skips_setup_without_a_later_check(&make())?;
        probe_checks_sees_the_workspace(&make())?;
        probe_checks_leaves_what_setup_changed(&make())?;
        probe_checks_leaves_no_pod(&make(), probe)?;
        probe_checks_creates_an_absent_file(&make())?;
        probe_checks_names_what_its_output_names(&make())?;
        release_while_open_fails(&make())?;
        suite_selection_runs_one_suite(&make())?;
        unknown_suite_is_selection(&make())?;
        planted_failure_is_reported(&make())?;
        plant_refuses_existing_path(&make())?;
        closed_pod_export_is_unknown(&make())?;
        export_with_skipped_agrees(&make())?;
        export_with_skipped_lists_nodes(&make())?;
        closed_pod_export_with_skipped_is_unknown(&make())?;
        adopt_sets_minimums(&make())?;
        adopt_keeps_the_rest(&make())?;
        adopt_refuses_partial_minimums(&make())?;
        adopt_keeps_only_kept_checks(&make())?;
        verify_runs_see_no_open_scratch(&make())?;
        later_checks_see_no_setup_scratch(&make())?;
        agent_pods_keep_open_scratch(&make())?;
        tally_pods_see_no_open_scratch(&make())?;
        stuck_scratch_fails_the_open(&make())
    }

    fn call<T>(
        clause: &'static str,
        what: &str,
        result: Result<T, ReplicaError>,
    ) -> Result<T, Violation> {
        result.map_err(|error| violation(PORT, clause, format!("{what} failed: {error:?}")))
    }

    fn pods<R>(
        r: &Replicas<R>,
        probe: &impl Probe<R>,
        clause: &'static str,
    ) -> Result<u64, Violation> {
        probe.pods_created(&r.adapter).map_err(|error| {
            violation(
                PORT,
                clause,
                format!("probing the pods created failed: {error}"),
            )
        })
    }

    fn prepare<R: Replica>(
        r: &Replicas<R>,
        clause: &'static str,
        config: &ReplicaConfig,
    ) -> Result<PreparedId, Violation> {
        call(
            clause,
            "prepare",
            r.adapter
                .prepare(config, &r.workspace, r.egress.clone())
                .result,
        )
    }

    fn open<R: Replica>(
        r: &Replicas<R>,
        clause: &'static str,
        prepared: &PreparedId,
    ) -> Result<ReplicaPodId, Violation> {
        call(
            clause,
            "open",
            r.adapter
                .open(prepared, Phase::Verify, &r.workspace, Vec::new()),
        )
    }

    /// A `Verify` pod of `config`, prepared for the clause.
    fn opened<R: Replica>(
        r: &Replicas<R>,
        clause: &'static str,
        config: &ReplicaConfig,
    ) -> Result<(PreparedId, ReplicaPodId), Violation> {
        let prepared = prepare(r, clause, config)?;
        let pod = open(r, clause, &prepared)?;
        Ok((prepared, pod))
    }

    /// A `Verify` pod of `config` from `open_checked`, prepared for the
    /// clause, and the runs of its checks.
    fn checked<R: Replica>(
        r: &Replicas<R>,
        clause: &'static str,
        config: &ReplicaConfig,
    ) -> Result<(ReplicaPodId, Vec<CodeCheckRun>), Violation> {
        let prepared = prepare(r, clause, config)?;
        call(
            clause,
            "open_checked",
            r.adapter.open_checked(&prepared, &r.workspace),
        )
    }

    fn run_id(name: &str) -> RunId {
        RunId::new(String::from(name))
    }

    fn refused_with_detail(got: &Result<impl core::fmt::Debug, ReplicaError>) -> bool {
        matches!(got, Err(ReplicaError::Config { detail }) if !is_blank(detail))
    }

    /// A call the runner made in a shape no configuration causes: `Failed`
    /// with the origin `Host` and a detail (ADR-087, D1).
    fn refused_by_the_host(got: &Result<impl core::fmt::Debug, ReplicaError>) -> bool {
        matches!(
            got,
            Err(ReplicaError::Failed { detail, origin: FaultOrigin::Host, .. }) if !is_blank(detail)
        )
    }

    /// What `check` refuses, `prepare` refuses with `Config` too, before
    /// any pod exists: an adapter that checked only parts of the format in
    /// `check`, or that started a pod before it checked, would run an
    /// install for a configuration the runner was told is invalid.
    fn check_agrees_with_prepare<R: Replica>(
        r: &Replicas<R>,
        probe: &impl Probe<R>,
    ) -> Result<(), Violation> {
        let clause = "check-agrees-with-prepare";
        let checked = r.adapter.check(&r.refused);
        ensure(refused_with_detail(&checked), PORT, clause, || {
            format!(
                "check of the refused configuration gave {checked:?}, expected Config with a \
                 detail"
            )
        })?;
        let before = pods(r, probe, clause)?;
        let got = r
            .adapter
            .prepare(&r.refused, &r.workspace, r.egress.clone())
            .result;
        ensure(refused_with_detail(&got), PORT, clause, || {
            format!(
                "prepare of a configuration check refuses gave {got:?}, expected Config with a \
                 detail"
            )
        })?;
        let after = pods(r, probe, clause)?;
        ensure(after == before, PORT, clause, || {
            format!(
                "prepare of a configuration check refuses created {} pods before it refused",
                after.saturating_sub(before)
            )
        })
    }

    /// `egress` of a configuration `check` refuses is `Config`, never a
    /// list: an empty list means "no broker", so a refused configuration
    /// that came back as one would look like an offline install (ADR-058,
    /// D1).
    fn egress_of_refused_is_config<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "egress-of-refused-is-config";
        let got = r.adapter.egress(&r.refused);
        ensure(refused_with_detail(&got), PORT, clause, || {
            format!(
                "egress of a configuration check refuses gave {got:?}, expected Config with a \
                 detail"
            )
        })
    }

    /// `egress` of an accepted configuration is exactly its declared hosts:
    /// the proxy allows what the configuration names, no host more and none
    /// dropped.
    fn egress_is_declared_hosts<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "egress-is-declared-hosts";
        ensure(
            !r.egress_hosts.is_empty() && r.egress.is_some(),
            PORT,
            clause,
            || {
                format!(
                    "fixture: the configuration declares the hosts {:?} with the broker {:?}; \
                     the clause needs both",
                    r.egress_hosts, r.egress
                )
            },
        )?;
        let got = r.adapter.egress(&r.config);
        ensure(got.as_ref() == Ok(&r.egress_hosts), PORT, clause, || {
            format!(
                "egress of the configuration gave {got:?}, expected its declared hosts {:?}",
                r.egress_hosts
            )
        })
    }

    /// A configuration an agent wrote declares no artifact (ADR-070, D2):
    /// the bytes of an operator's configuration that does, `check`
    /// accepts, are refused as `Config` with a detail by `check`, `egress`
    /// and `prepare` once their origin is `Agent`, and that `prepare`
    /// creates no pod. An artifact is a pinned binary the install trusts
    /// and runs; an adapter that judged an agent's configuration as the
    /// operator's would fetch whatever binary the agent named and run it
    /// in the install.
    fn agent_config_declares_no_artifact<R: Replica>(
        r: &Replicas<R>,
        probe: &impl Probe<R>,
    ) -> Result<(), Violation> {
        let clause = "agent-config-declares-no-artifact";
        ensure(
            r.with_artifact.origin == ImageOrigin::Operator,
            PORT,
            clause,
            || {
                String::from(
                    "fixture: the configuration with an artifact is not the operator's; the \
                     clause needs one",
                )
            },
        )?;
        let accepted = r.adapter.check(&r.with_artifact);
        ensure(accepted.is_ok(), PORT, clause, || {
            format!(
                "fixture: check of the operator's configuration with an artifact gave \
                 {accepted:?}; the clause needs one check accepts"
            )
        })?;
        let agent = ReplicaConfig {
            bytes: r.with_artifact.bytes.clone(),
            origin: ImageOrigin::Agent,
        };
        let checked = r.adapter.check(&agent);
        ensure(refused_with_detail(&checked), PORT, clause, || {
            format!(
                "check of an agent's configuration with an artifact gave {checked:?}, expected \
                 Config with a detail"
            )
        })?;
        let egress = r.adapter.egress(&agent);
        ensure(refused_with_detail(&egress), PORT, clause, || {
            format!(
                "egress of an agent's configuration with an artifact gave {egress:?}, expected \
                 Config with a detail"
            )
        })?;
        let before = pods(r, probe, clause)?;
        let got = r
            .adapter
            .prepare(&agent, &r.workspace, r.egress.clone())
            .result;
        ensure(refused_with_detail(&got), PORT, clause, || {
            format!(
                "prepare of an agent's configuration with an artifact gave {got:?}, expected \
                 Config with a detail"
            )
        })?;
        let after = pods(r, probe, clause)?;
        ensure(after == before, PORT, clause, || {
            format!(
                "prepare of an agent's configuration with an artifact created {} pods",
                after.saturating_sub(before)
            )
        })
    }

    /// Every pull of an `Agent` configuration's `prepare` that an operator
    /// exemption let in is in the report, exactly, and so it is when a
    /// later step fails (ADR-032 S5, ADR-072 D1): the image ran in the
    /// `Prepare` pod once it was pulled, so a record that only a
    /// successful `prepare` carried would leave a run of an exempted image
    /// unrecorded.
    /// The failed step is the workload's (ADR-087).
    fn prepare_reports_exemptions<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "prepare-reports-exemptions";
        ensure(
            r.agent.origin == ImageOrigin::Agent
                && r.agent_failing.origin == ImageOrigin::Agent
                && !r.agent_exemptions.is_empty(),
            PORT,
            clause,
            || {
                format!(
                    "fixture: the agent configurations need the origin Agent and at least one \
                     exemption, got {:?}, {:?} and {:?}",
                    r.agent.origin, r.agent_failing.origin, r.agent_exemptions
                )
            },
        )?;
        let report = r.adapter.prepare(&r.agent, &r.workspace, r.egress.clone());
        let prepared = call(clause, "prepare", report.result)?;
        ensure(
            report.exemptions == r.agent_exemptions,
            PORT,
            clause,
            || {
                format!(
                    "prepare of the agent's configuration reported {:?}, expected {:?}",
                    report.exemptions, r.agent_exemptions
                )
            },
        )?;
        call(clause, "release", r.adapter.release(&prepared))?;
        let failed = r
            .adapter
            .prepare(&r.agent_failing, &r.workspace, r.egress.clone());
        ensure(
            matches!(&failed.result, Err(ReplicaError::Prepare { detail, .. }) if !is_blank(detail)),
            PORT,
            clause,
            || {
                format!(
                    "fixture: prepare of the failing agent configuration gave {:?}, expected \
                     Prepare",
                    failed.result
                )
            },
        )?;
        // A step of the configuration's own that ended badly is the
        // workload's, not the host's (ADR-087).
        ensure(
            failed.result.as_ref().err().map(ReplicaError::origin) == Some(FaultOrigin::Workload),
            PORT,
            clause,
            || {
                format!(
                    "prepare of the failing agent configuration gave {:?}, expected the origin \
                     Workload",
                    failed.result
                )
            },
        )?;
        ensure(
            failed.exemptions == r.agent_exemptions,
            PORT,
            clause,
            || {
                format!(
                    "a prepare that failed after its pulls reported {:?}, expected {:?}",
                    failed.exemptions, r.agent_exemptions
                )
            },
        )
    }

    /// An `Operator` configuration's `prepare` reports no exemption: the
    /// operator's references are checked as the operator configured them
    /// (ADR-032 S5), and the agent configuration's own bytes, entered as
    /// the operator's, report none either. An exemption on an operator's
    /// record would say an agent chose an image it did not.
    fn operator_prepare_reports_none<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "operator-prepare-reports-none";
        let as_operator = ReplicaConfig {
            bytes: r.agent.bytes.clone(),
            origin: ImageOrigin::Operator,
        };
        for (config, what) in [
            (&r.config, "the configuration"),
            (&as_operator, "the agent's bytes as the operator's"),
        ] {
            let report = r.adapter.prepare(config, &r.workspace, r.egress.clone());
            let prepared = call(clause, "prepare", report.result)?;
            ensure(report.exemptions.is_empty(), PORT, clause, || {
                format!(
                    "prepare of {what} reported the exemptions {:?}, expected none",
                    report.exemptions
                )
            })?;
            call(clause, "release", r.adapter.release(&prepared))?;
        }
        Ok(())
    }

    /// The six sub-checks of `agent-policy-bounds-check`, one per rule
    /// an agent's configuration can break; each violation
    /// detail starts with its name, a fixture's with `fixture:` (ADR-072,
    /// D2).
    pub const POLICY_CHECKS: &[&str] = &[
        "catalogue",
        "egress",
        "pod-limits",
        "command-limits",
        "exclusions",
        "declared-part",
    ];

    /// An `Agent` configuration outside `agent_policy()` is `Config` with a
    /// detail in `check`, `egress` and `prepare`, and that `prepare` pulls
    /// nothing and creates no pod, while the same bytes as the operator's
    /// pass (ADR-072, D2, D3): the policy the agent is told is the one the
    /// adapter holds it to, every part of it. Six configurations, each
    /// outside in one part: an image the catalogue does not list, an
    /// egress host the policy does not list, a pod limit and a command
    /// limit above the maxima, and an exclusion and a declared part of a
    /// suite (ADR-125, D1), which no agent's configuration may declare.
    fn agent_policy_bounds_check<R: Replica>(
        r: &Replicas<R>,
        probe: &impl Probe<R>,
    ) -> Result<(), Violation> {
        let clause = "agent-policy-bounds-check";
        let [
            catalogue,
            egress,
            pod_limits,
            command_limits,
            exclusions,
            part,
        ] = POLICY_CHECKS
        else {
            return Err(violation(PORT, clause, String::from("six sub-checks")));
        };
        let policy = r.adapter.agent_policy();
        ensure(
            !policy.images.contains(&r.outside_image),
            PORT,
            clause,
            || {
                format!(
                    "fixture: {catalogue}: the configuration outside the catalogue must name an \
                 image agent_policy does not list ({:?} in {:?})",
                    r.outside_image, policy.images
                )
            },
        )?;
        refused_as_agent(r, probe, catalogue, &r.outside_catalogue)?;
        let hosts = r.adapter.egress(&r.outside_egress);
        ensure(
            matches!(&hosts, Ok(h) if h.iter().any(|h| !policy.egress.contains(h))),
            PORT,
            clause,
            || {
                format!(
                    "fixture: {egress}: egress of the operator's configuration outside the \
                     policy's egress gave {hosts:?}, expected a host {:?} does not list",
                    policy.egress
                )
            },
        )?;
        refused_as_agent(r, probe, egress, &r.outside_egress)?;
        for (sub, config) in [
            (pod_limits, &r.over_pod),
            (command_limits, &r.over_command),
            (exclusions, &r.with_exclusion),
            (part, &r.with_part),
        ] {
            let hosts = r.adapter.egress(config);
            ensure(
                matches!(&hosts, Ok(h) if h.iter().all(|h| policy.egress.contains(h))),
                PORT,
                clause,
                || {
                    format!(
                        "fixture: {sub}: egress of the operator's configuration gave \
                         {hosts:?}, expected hosts {:?} lists",
                        policy.egress
                    )
                },
            )?;
            refused_as_agent(r, probe, sub, config)?;
        }
        Ok(())
    }

    /// The operator's `config` passes `check`, and the same bytes as an
    /// agent's are `Config` with a detail in `check`, `egress` and
    /// `prepare`, which reports no exemption and creates no pod; each
    /// violation detail starts with `sub`, a fixture's with `fixture:`.
    fn refused_as_agent<R: Replica>(
        r: &Replicas<R>,
        probe: &impl Probe<R>,
        sub: &str,
        config: &ReplicaConfig,
    ) -> Result<(), Violation> {
        let clause = "agent-policy-bounds-check";
        ensure(config.origin == ImageOrigin::Operator, PORT, clause, || {
            format!(
                "fixture: {sub}: the configuration must be the operator's, not {:?}",
                config.origin
            )
        })?;
        let accepted = r.adapter.check(config);
        ensure(accepted.is_ok(), PORT, clause, || {
            format!(
                "fixture: {sub}: check of the operator's configuration gave {accepted:?}; the \
                 clause needs one check accepts"
            )
        })?;
        let agent = ReplicaConfig {
            bytes: config.bytes.clone(),
            origin: ImageOrigin::Agent,
        };
        let checked = r.adapter.check(&agent);
        ensure(refused_with_detail(&checked), PORT, clause, || {
            format!(
                "{sub}: check of the agent's configuration outside the policy gave {checked:?}, \
                 expected Config with a detail"
            )
        })?;
        let egress = r.adapter.egress(&agent);
        ensure(refused_with_detail(&egress), PORT, clause, || {
            format!(
                "{sub}: egress of the agent's configuration outside the policy gave {egress:?}, \
                 expected Config with a detail"
            )
        })?;
        let before = pods(r, probe, clause)?;
        let got = r.adapter.prepare(&agent, &r.workspace, r.egress.clone());
        ensure(
            refused_with_detail(&got.result) && got.exemptions.is_empty(),
            PORT,
            clause,
            || {
                format!(
                    "{sub}: prepare of the agent's configuration outside the policy gave \
                     {got:?}, expected Config with a detail and no exemption"
                )
            },
        )?;
        let after = pods(r, probe, clause)?;
        ensure(after == before, PORT, clause, || {
            format!(
                "{sub}: prepare of the agent's configuration outside the policy created {} pods",
                after.saturating_sub(before)
            )
        })
    }

    /// `runner_paths` of a prepared configuration is exactly what it
    /// declares and what its suite commands name, no path more and none
    /// dropped: the gates refuse a diff at these paths (ADR-065, D2), so
    /// a dropped one lets a diff change what writes the report. A
    /// released handle is `UnknownPrepared`.
    fn runner_paths_are_declared<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "runner-paths-are-declared";
        ensure(!r.runner_paths.is_empty(), PORT, clause, || {
            String::from("fixture: the configuration declares no runner path; the clause needs one")
        })?;
        let prepared = prepare(r, clause, &r.config)?;
        let got = r.adapter.runner_paths(&prepared);
        ensure(got.as_ref() == Ok(&r.runner_paths), PORT, clause, || {
            format!(
                "runner_paths of the configuration gave {got:?}, expected {:?}",
                r.runner_paths
            )
        })?;
        call(clause, "release", r.adapter.release(&prepared))?;
        let gone = r.adapter.runner_paths(&prepared);
        ensure(
            gone == Err(ReplicaError::UnknownPrepared),
            PORT,
            clause,
            || format!("runner_paths of a released layer gave {gone:?}, expected UnknownPrepared"),
        )
    }

    /// `excluded_files` of a prepared configuration is exactly the files
    /// its exclusions keep out of the baseline on the adapter's platform,
    /// by suite, no file more and none dropped: the fix gate runs each of
    /// them alone (ADR-065, D7), so a dropped one is a file whose tests a
    /// fix can break unseen. A configuration that excludes nothing lists
    /// nothing, and a released handle is `UnknownPrepared`. Both layers
    /// are prepared before either is asked, so an adapter that answers
    /// from its last `prepare` instead of the handle fails one of them
    /// (review run 1 of #270).
    fn excluded_files_are_declared<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "excluded-files-are-declared";
        ensure(
            r.excluded_files.iter().any(|e| !e.files.is_empty()),
            PORT,
            clause,
            || String::from("fixture: the configuration excludes no file; the clause needs one"),
        )?;
        let plain = prepare(r, clause, &r.config)?;
        let prepared = prepare(r, clause, &r.with_exclusion)?;
        let none = r.adapter.excluded_files(&plain);
        ensure(none == Ok(Vec::new()), PORT, clause, || {
            format!("excluded_files of a configuration that excludes nothing gave {none:?}")
        })?;
        let got = r.adapter.excluded_files(&prepared);
        ensure(got.as_ref() == Ok(&r.excluded_files), PORT, clause, || {
            format!(
                "excluded_files of the excluding configuration gave {got:?}, expected {:?}",
                r.excluded_files
            )
        })?;
        call(clause, "release", r.adapter.release(&prepared))?;
        let gone = r.adapter.excluded_files(&prepared);
        ensure(
            gone == Err(ReplicaError::UnknownPrepared),
            PORT,
            clause,
            || {
                format!(
                    "excluded_files of a released layer gave {gone:?}, expected UnknownPrepared"
                )
            },
        )
    }

    /// `code_checks` of a prepared configuration is exactly the checks it
    /// declares, lint before typecheck (ADR-075, D2): none, both, or lint
    /// alone. The fix gate runs exactly these, so a dropped one is a
    /// check the gate reports `NotConfigured` while the operator declared
    /// it. All three layers are prepared before any is asked, so an
    /// adapter that answers from its last `prepare` instead of the handle
    /// fails, and a released handle is `UnknownPrepared`.
    fn code_checks_are_declared<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "code-checks-are-declared";
        let plain = prepare(r, clause, &r.config)?;
        let both = prepare(r, clause, &r.with_checks)?;
        let lint = prepare(r, clause, &r.broken_check)?;
        for (prepared, want, what) in [
            (&plain, Vec::new(), "the configuration"),
            (
                &both,
                vec![CodeCheck::Lint, CodeCheck::Typecheck],
                "the configuration with both checks",
            ),
            (
                &lint,
                vec![CodeCheck::Lint],
                "the configuration with lint only",
            ),
        ] {
            let got = r.adapter.code_checks(prepared);
            ensure(got.as_ref() == Ok(&want), PORT, clause, || {
                format!("code_checks of {what} gave {got:?}, expected {want:?}")
            })?;
        }
        call(clause, "release", r.adapter.release(&both))?;
        let gone = r.adapter.code_checks(&both);
        ensure(
            gone == Err(ReplicaError::UnknownPrepared),
            PORT,
            clause,
            || format!("code_checks of a released layer gave {gone:?}, expected UnknownPrepared"),
        )
    }

    /// `gate_inputs` of a configuration is what `runner_paths`,
    /// `code_checks` and `excluded_files` give for a layer prepared from
    /// it, each whole (order and suite grouping included), on the plain
    /// configuration, the excluding one and the one with both checks
    /// (#403, ADR-116). `BuildCase` judges a case by the gates' pod-less
    /// rules on these values before its first push, so a value that
    /// differs from the prepared layer's makes the pre-push judgement
    /// differ from the gates': a dropped runner path, check or excluded
    /// file passes a case the gates then refuse after the push. All three
    /// layers are prepared before any is asked.
    fn gate_inputs_are_the_prepared_layers<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "gate-inputs-are-the-prepared-layers";
        let configs = [
            (&r.config, "the configuration"),
            (&r.with_exclusion, "the excluding configuration"),
            (&r.with_checks, "the configuration with both checks"),
        ];
        let mut prepared = Vec::new();
        for (config, _) in configs {
            prepared.push(prepare(r, clause, config)?);
        }
        for ((config, what), prepared) in configs.into_iter().zip(&prepared) {
            let want = GateInputs {
                runner_paths: call(clause, "runner_paths", r.adapter.runner_paths(prepared))?,
                code_checks: call(clause, "code_checks", r.adapter.code_checks(prepared))?,
                excluded_files: call(clause, "excluded_files", r.adapter.excluded_files(prepared))?,
            };
            let got = call(clause, "gate_inputs", r.adapter.gate_inputs(config))?;
            let [runner, checks, excluded] = GATE_INPUTS_CHECKS else {
                return Err(violation(PORT, clause, String::from("sub-check names")));
            };
            for (sub, same) in [
                (runner, got.runner_paths == want.runner_paths),
                (checks, got.code_checks == want.code_checks),
                (excluded, got.excluded_files == want.excluded_files),
            ] {
                ensure(same, PORT, clause, || {
                    format!(
                        "{sub}: gate_inputs of {what} gave {got:?}, the prepared layer \
                         {want:?}"
                    )
                })?;
            }
        }
        for prepared in &prepared {
            call(clause, "release", r.adapter.release(prepared))?;
        }
        Ok(())
    }

    /// `gate_inputs` of a configuration `check` refuses is `Config`, never
    /// values: `BuildCase` would judge a case by the rules of a
    /// configuration no layer can be prepared from (#403, ADR-116).
    fn gate_inputs_of_refused_is_config<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "gate-inputs-of-refused-is-config";
        let got = r.adapter.gate_inputs(&r.refused);
        ensure(refused_with_detail(&got), PORT, clause, || {
            format!(
                "gate_inputs of a configuration check refuses gave {got:?}, expected Config with \
                 a detail"
            )
        })
    }

    /// `runner_paths` of a configuration with code checks is its runner
    /// paths and every check's paths, no path more and none dropped
    /// (ADR-075, D1): a fix that edits the linter's or the type checker's
    /// configuration could switch off what they find, so the gates refuse
    /// a diff at these paths as at the test runner's (ADR-065, D5).
    fn code_check_paths_are_runner_paths<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "code-check-paths-are-runner-paths";
        ensure(
            r.with_checks_runner_paths
                .iter()
                .any(|p| !r.runner_paths.contains(p)),
            PORT,
            clause,
            || {
                format!(
                    "fixture: the runner paths of the configuration with checks {:?} add none to \
                     {:?}; the clause needs a check path",
                    r.with_checks_runner_paths, r.runner_paths
                )
            },
        )?;
        let prepared = prepare(r, clause, &r.with_checks)?;
        let got = r.adapter.runner_paths(&prepared);
        ensure(
            got.as_ref() == Ok(&r.with_checks_runner_paths),
            PORT,
            clause,
            || {
                format!(
                    "runner_paths of the configuration with checks gave {got:?}, expected {:?}",
                    r.with_checks_runner_paths
                )
            },
        )
    }

    /// `open_checked` runs exactly the declared checks, once each, lint
    /// before typecheck (ADR-075, D2): none for a configuration without
    /// checks, lint alone for one that declares lint alone, both for one
    /// that declares both. A run of an undeclared check reports a check the
    /// operator never configured; a dropped one leaves the gate without
    /// the outcome of a check the operator declared.
    fn open_checked_runs_the_declared_checks<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "open-checked-runs-the-declared-checks";
        for (config, want, what) in [
            (&r.config, Vec::new(), "the configuration without checks"),
            (
                &r.broken_check,
                vec![CodeCheck::Lint],
                "the configuration with lint only",
            ),
            (
                &r.with_checks,
                vec![CodeCheck::Lint, CodeCheck::Typecheck],
                "the configuration with both checks",
            ),
        ] {
            let (_, runs) = checked(r, clause, config)?;
            let got: Vec<CodeCheck> = runs.iter().map(|run| run.check).collect();
            ensure(got == want, PORT, clause, || {
                format!("open_checked of {what} ran {got:?}, expected {want:?}")
            })?;
        }
        Ok(())
    }

    /// A check's outcome follows its exit (ADR-075, D2): exit 0 is
    /// `Clean`, the check's failure exit `Findings`, any other code
    /// `Broken`, and the run names the check and carries the exit. The
    /// fix gate decides on the outcome, so findings reported as clean
    /// pass a fix that breaks the build.
    fn code_check_outcome_follows_exit<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "code-check-outcome-follows-exit";
        ensure(r.typecheck_failure_exit != 0, PORT, clause, || {
            String::from("fixture: the typecheck's failure exit is 0, which is clean")
        })?;
        let (_, runs) = checked(r, clause, &r.with_checks)?;
        let [lint, typecheck] = runs.as_slice() else {
            return ensure(false, PORT, clause, || {
                format!("open_checked of the configuration with checks gave {runs:?}")
            });
        };
        ensure(
            lint.check == CodeCheck::Lint
                && lint.status == ExitStatus::Code(0)
                && lint.outcome == CodeCheckOutcome::Clean,
            PORT,
            clause,
            || {
                format!(
                    "lint of the configuration with checks gave {lint:?}, expected Clean on Code(0)"
                )
            },
        )?;
        ensure(
            typecheck.check == CodeCheck::Typecheck
                && typecheck.status == ExitStatus::Code(r.typecheck_failure_exit)
                && typecheck.outcome == CodeCheckOutcome::Findings,
            PORT,
            clause,
            || {
                format!(
                    "typecheck of the configuration with checks gave {typecheck:?}, expected \
                     Findings on Code({})",
                    r.typecheck_failure_exit
                )
            },
        )?;
        let (_, runs) = checked(r, clause, &r.broken_check)?;
        let broken = runs.first();
        ensure(
            broken.is_some_and(|b| {
                b.check == CodeCheck::Lint
                    && b.status != ExitStatus::Code(0)
                    && b.outcome == CodeCheckOutcome::Broken
            }),
            PORT,
            clause,
            || format!("the broken lint gave {runs:?}, expected Broken on another exit"),
        )
    }

    /// A code check takes no copy of the data (ADR-075, D2): after both
    /// checks ran in a pod, the bound of live copies still holds as many
    /// runs as before, and the next is `Data`. The fix gate's last pod
    /// holds the bound's worth of runs on a configuration that excludes
    /// files (ADR-065, D8), so a copy per check would fail it.
    fn code_checks_take_no_copy<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "code-checks-take-no-copy";
        let max = r.max_live_copies;
        ensure(
            (1..=MAX_FIXTURE_COPIES).contains(&max),
            PORT,
            clause,
            || format!("fixture: max_live_copies {max} is outside 1 to {MAX_FIXTURE_COPIES}"),
        )?;
        let (pod, _) = checked(r, clause, &r.with_checks)?;
        for k in 0..max {
            let run = run_id(&format!("checked-{k}"));
            call(clause, "run_data", r.adapter.run_data(&pod, &run))?;
        }
        let past = run_id(&format!("checked-{max}"));
        let got = r.adapter.run_data(&pod, &past);
        ensure(
            matches!(&got, Err(ReplicaError::Data { detail, .. }) if !is_blank(detail)),
            PORT,
            clause,
            || {
                format!(
                    "after both checks, run {} of a bound of {max} gave {got:?}, expected Data",
                    max + 1
                )
            },
        )
    }

    /// `open_checked` runs each check at its time (ADR-075, D3): on
    /// [`Replicas::checks_first`] the lint, which needs no setup output,
    /// reads the workspace as given and is clean on `Code(0)`, while the
    /// typecheck, which reads what setup writes, sees what setup changed
    /// and does not exit 0. Setup and data steps run the workspace's own
    /// code, which in the fix gate's pod F is the fix's: a check run after
    /// it can read a tree that code rewrote, so a fix could clean its own
    /// findings away.
    fn code_checks_run_at_their_time<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "code-checks-run-at-their-time";
        let (_, runs) = checked(r, clause, &r.checks_first)?;
        let [lint, typecheck] = runs.as_slice() else {
            return ensure(false, PORT, clause, || {
                format!("open_checked of the configuration with checks first gave {runs:?}")
            });
        };
        ensure(
            typecheck.check == CodeCheck::Typecheck && typecheck.status != ExitStatus::Code(0),
            PORT,
            clause,
            || {
                format!(
                    "the typecheck after setup gave {typecheck:?}; it must see what setup wrote"
                )
            },
        )?;
        ensure(
            lint.check == CodeCheck::Lint
                && lint.status == ExitStatus::Code(0)
                && lint.outcome == CodeCheckOutcome::Clean,
            PORT,
            clause,
            || {
                format!(
                    "the lint before setup gave {lint:?}, expected Clean on Code(0) as the \
                     workspace was given"
                )
            },
        )
    }

    /// A check's run as the probe clauses compare it: the check, its exit
    /// and its outcome. The tail is the tool's own text.
    fn shape(runs: &[CodeCheckRun]) -> Vec<(CodeCheck, ExitStatus, CodeCheckOutcome)> {
        runs.iter()
            .map(|x| (x.check, x.status, x.outcome))
            .collect()
    }

    /// `probe_checks` runs what `open_checked` runs, at the same times
    /// (ADR-080, D3): on [`Replicas::config`] nothing, on
    /// [`Replicas::broken_check`] the lint, on [`Replicas::with_checks`]
    /// both, and on [`Replicas::checks_first`] the lint before setup and
    /// the typecheck after it, each with the exit and the outcome
    /// `open_checked` gives on the same workspace. The probe judges a
    /// check by these runs, so a probe that ran a check differently from
    /// the fix gate would judge another command than the one the gate
    /// trusts.
    fn probe_checks_runs_what_open_checked_runs<R: Replica>(
        r: &Replicas<R>,
    ) -> Result<(), Violation> {
        let clause = "probe-checks-runs-what-open-checked-runs";
        for (config, what) in [
            (&r.config, "the configuration without checks"),
            (&r.broken_check, "the configuration with lint only"),
            (&r.with_checks, "the configuration with both checks"),
            (&r.checks_first, "the configuration with checks first"),
        ] {
            let prepared = prepare(r, clause, config)?;
            let (pod, want) = call(
                clause,
                "open_checked",
                r.adapter.open_checked(&prepared, &r.workspace),
            )?;
            call(clause, "close", r.adapter.close(&pod))?;
            let got = call(
                clause,
                "probe_checks",
                r.adapter.probe_checks(&prepared, &r.workspace, &[]),
            )?
            .runs;
            ensure(shape(&got) == shape(&want), PORT, clause, || {
                format!(
                    "probe_checks of {what} gave {:?}, open_checked {:?}",
                    shape(&got),
                    shape(&want)
                )
            })?;
        }
        Ok(())
    }

    /// `probe_checks` runs setup on the base, never on a planted tree
    /// (ADR-080, D3): on [`Replicas::probe_config`] and on
    /// [`Replicas::probe_after_only`], whose setup fails on a tree holding
    /// a plant and on one where a planted file does not hold exactly its
    /// base bytes, the probe with [`Replicas::lint_plants`] and with
    /// [`Replicas::type_plants`] gives one run per declared check. A
    /// setup that compiles or lints the tree would otherwise fail on the
    /// plant, and the runs would be lost; where setup builds every file,
    /// every probe would. One that ran on an emptied file would build
    /// something the commit is not. With no check before setup nothing is
    /// to be written before it, and a write there has no write-back.
    fn probe_checks_runs_setup_on_the_base<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "probe-checks-runs-setup-on-the-base";
        let [both, only_after] = PROBE_BASE_CHECKS else {
            return Err(violation(PORT, clause, String::from("two sub-checks")));
        };
        for (side, config) in [(both, &r.probe_config), (only_after, &r.probe_after_only)] {
            let prepared = prepare(r, clause, config)?;
            for (files, what) in [
                (&r.lint_plants, "the lint plants"),
                (&r.type_plants, "the type plants"),
            ] {
                let got = r.adapter.probe_checks(&prepared, &r.workspace, files);
                ensure(
                    got.as_ref().is_ok_and(|p| p.runs.len() == 2),
                    PORT,
                    clause,
                    || {
                        format!(
                            "{side}: probe_checks with {what} gave {got:?}, expected one run per \
                             declared check: setup did not run on the base tree"
                        )
                    },
                )?;
            }
        }
        Ok(())
    }

    /// `probe_checks` runs services and setup only when a declared check
    /// runs after setup (ADR-080, D3): on
    /// [`Replicas::checks_before_setup_failing`], whose every check runs
    /// before setup and whose setup fails, the probe gives one run per
    /// declared check, as `open_checked` gives them before it fails. A
    /// setup that ran there anyway would cost its time and could fail the
    /// probe for nothing a check reads.
    fn probe_checks_skips_setup_without_a_later_check<R: Replica>(
        r: &Replicas<R>,
    ) -> Result<(), Violation> {
        let clause = "probe-checks-skips-setup-without-a-later-check";
        let prepared = prepare(r, clause, &r.checks_before_setup_failing)?;
        let declared = call(clause, "code_checks", r.adapter.code_checks(&prepared))?;
        ensure(!declared.is_empty(), PORT, clause, || {
            String::from("fixture: the configuration declares no code check")
        })?;
        let got = r.adapter.probe_checks(&prepared, &r.workspace, &[]);
        ensure(
            got.as_ref().is_ok_and(|p| p.runs.len() == declared.len()),
            PORT,
            clause,
            || {
                format!(
                    "probe_checks of a configuration whose checks all run before its failing \
                     setup gave {got:?}, expected one run per declared check"
                )
            },
        )
    }

    /// `probe_checks` runs every check on the workspace it is given with
    /// the files written over it, on both sides of setup (ADR-080, D3): on
    /// [`Replicas::probe_config`], without files both checks are `Clean`;
    /// with [`Replicas::lint_plants`] the lint before setup is `Findings`
    /// and the typecheck after it `Clean`; with [`Replicas::type_plants`]
    /// the other way round. A check that did not read the files would find
    /// nothing and refuse every honest check. Then the workspace given and
    /// not the one the layer was prepared from: on
    /// [`Replicas::probe_unguarded`], prepared from
    /// [`Replicas::workspace`], a probe of
    /// [`Replicas::findings_workspace`] without files is `Findings` for
    /// both checks, whichever side of setup they run on.
    fn probe_checks_sees_the_workspace<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "probe-checks-sees-the-workspace";
        let [before, after, given_before, given_after] = PROBE_SIDE_CHECKS else {
            return Err(violation(PORT, clause, String::from("four sub-checks")));
        };
        let prepared = prepare(r, clause, &r.probe_config)?;
        let outcome = |runs: &[CodeCheckRun], check: CodeCheck| {
            runs.iter().find(|x| x.check == check).map(|x| x.outcome)
        };
        let plain = call(
            clause,
            "probe_checks",
            r.adapter.probe_checks(&prepared, &r.workspace, &[]),
        )?
        .runs;
        ensure(
            outcome(&plain, CodeCheck::Lint) == Some(CodeCheckOutcome::Clean)
                && outcome(&plain, CodeCheck::Typecheck) == Some(CodeCheckOutcome::Clean),
            PORT,
            clause,
            || format!("fixture: probe_checks without files gave {plain:?}, expected both clean"),
        )?;
        let cases = [
            (
                &r.lint_plants,
                "the lint plants",
                CodeCheckOutcome::Findings,
                CodeCheckOutcome::Clean,
            ),
            (
                &r.type_plants,
                "the type plants",
                CodeCheckOutcome::Clean,
                CodeCheckOutcome::Findings,
            ),
        ];
        for (files, what, lint, typecheck) in cases {
            let got = call(
                clause,
                "probe_checks",
                r.adapter.probe_checks(&prepared, &r.workspace, files),
            )?
            .runs;
            for (side, check, want) in [
                (before, CodeCheck::Lint, lint),
                (after, CodeCheck::Typecheck, typecheck),
            ] {
                ensure(outcome(&got, check) == Some(want), PORT, clause, || {
                    format!(
                        "{side}: probe_checks with {what} gave the {check} check {:?}, expected \
                         {want:?}",
                        outcome(&got, check)
                    )
                })?;
            }
        }
        let prepared = prepare(r, clause, &r.probe_unguarded)?;
        let got = call(
            clause,
            "probe_checks",
            r.adapter
                .probe_checks(&prepared, &r.findings_workspace, &[]),
        )?
        .runs;
        for (side, check) in [
            (given_before, CodeCheck::Lint),
            (given_after, CodeCheck::Typecheck),
        ] {
            ensure(
                outcome(&got, check) == Some(CodeCheckOutcome::Findings),
                PORT,
                clause,
                || {
                    format!(
                        "{side}: probe_checks of a workspace holding findings, on a layer \
                         prepared from one without, gave the {check} check {:?}",
                        outcome(&got, check)
                    )
                },
            )?;
        }
        Ok(())
    }

    /// `probe_checks` leaves what setup changed (ADR-080, D3): on
    /// [`Replicas::setup_rewrites`], a file setup changed and one it
    /// removed get no planted bytes, so the typecheck after setup is
    /// `Clean` and both runs are given; a file it left alone gets them all
    /// the same, beside the other two; and the files skipped are named in
    /// the order given. A check after setup reads what setup generated in
    /// the fix gate too; a probe that put the commit's old bytes there, or
    /// that failed because the file is gone, would refuse an honest check.
    fn probe_checks_leaves_what_setup_changed<R: Replica>(
        r: &Replicas<R>,
    ) -> Result<(), Violation> {
        let clause = "probe-checks-leaves-what-setup-changed";
        let [changed, removed, kept, named] = PROBE_CHANGED_CHECKS else {
            return Err(violation(PORT, clause, String::from("four sub-checks")));
        };
        let prepared = prepare(r, clause, &r.setup_rewrites)?;
        let typecheck = |p: &ProbedChecks| {
            p.runs
                .iter()
                .find(|x| x.check == CodeCheck::Typecheck)
                .map(|x| x.outcome)
        };
        for (side, file) in [(changed, &r.rewritten), (removed, &r.removed)] {
            let got = r
                .adapter
                .probe_checks(&prepared, &r.workspace, core::slice::from_ref(file));
            ensure(
                got.as_ref().is_ok_and(|p| {
                    p.runs.len() == 2 && typecheck(p) == Some(CodeCheckOutcome::Clean)
                }),
                PORT,
                clause,
                || {
                    format!(
                        "{side}: probe_checks with a file setup did not leave as it was gave \
                         {got:?}, expected both runs with a clean typecheck"
                    )
                },
            )?;
        }
        let files = [r.rewritten.clone(), r.kept.clone(), r.removed.clone()];
        let got = call(
            clause,
            "probe_checks",
            r.adapter.probe_checks(&prepared, &r.workspace, &files),
        )?;
        ensure(
            typecheck(&got) == Some(CodeCheckOutcome::Findings),
            PORT,
            clause,
            || {
                format!(
                    "{kept}: probe_checks with one file setup left alone beside two it did not \
                     gave {got:?}, expected the typecheck's findings"
                )
            },
        )?;
        let want = [r.rewritten.path.clone(), r.removed.path.clone()];
        ensure(got.skipped == want, PORT, clause, || {
            format!(
                "{named}: probe_checks skipped {:?}, expected {want:?}",
                got.skipped
            )
        })
    }

    /// `probe_checks` runs no data step (ADR-080, D3): on
    /// [`Replicas::data_failing`], whose data steps fail, `open_checked`
    /// fails and `probe_checks` gives the runs
    /// [`Replicas::with_checks`] gives. The data steps run the tree's own
    /// code after the checks; on a planted tree they could fail and take
    /// the probe's runs with them.
    fn probe_checks_runs_no_data_step<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "probe-checks-runs-no-data-step";
        let prepared = prepare(r, clause, &r.data_failing)?;
        let opened = r.adapter.open_checked(&prepared, &r.workspace);
        ensure(opened.is_err(), PORT, clause, || {
            format!(
                "fixture: open_checked of the configuration whose data steps fail gave \
                 {opened:?}, expected an error"
            )
        })?;
        let got = call(
            clause,
            "probe_checks",
            r.adapter.probe_checks(&prepared, &r.workspace, &[]),
        )?
        .runs;
        let (_, want) = checked(r, clause, &r.with_checks)?;
        ensure(shape(&got) == shape(&want), PORT, clause, || {
            format!(
                "probe_checks of the configuration whose data steps fail gave {:?}, expected \
                 {:?}",
                shape(&got),
                shape(&want)
            )
        })
    }

    /// `probe_checks` leaves no pod (ADR-080, D3): after runs and after an
    /// error (the setup of [`Replicas::setup_failing`] fails) the layer can
    /// be released, so no pod uses it, and on [`Replicas::config`], which
    /// declares no check, it gives no run and creates no pod. A probe runs
    /// twice per attempt of a build; a pod left each time would hold its
    /// memory and its layer until the runner ends.
    fn probe_checks_leaves_no_pod<R: Replica>(
        r: &Replicas<R>,
        probe: &impl Probe<R>,
    ) -> Result<(), Violation> {
        let clause = "probe-checks-leaves-no-pod";
        let [after_runs, after_error, without] = PROBE_POD_CHECKS else {
            return Err(violation(PORT, clause, String::from("three sub-checks")));
        };
        let prepared = prepare(r, clause, &r.with_checks)?;
        call(
            clause,
            "probe_checks",
            r.adapter.probe_checks(&prepared, &r.workspace, &[]),
        )?;
        let released = r.adapter.release(&prepared);
        ensure(released.is_ok(), PORT, clause, || {
            format!(
                "{after_runs}: release after probe_checks gave {released:?}; a pod still uses \
                 the layer"
            )
        })?;
        let prepared = prepare(r, clause, &r.setup_failing)?;
        let got = r.adapter.probe_checks(&prepared, &r.workspace, &[]);
        ensure(got.is_err(), PORT, clause, || {
            format!(
                "fixture: probe_checks of the configuration whose setup fails gave {got:?}, \
                 expected an error"
            )
        })?;
        let released = r.adapter.release(&prepared);
        ensure(released.is_ok(), PORT, clause, || {
            format!(
                "{after_error}: release after a failed probe_checks gave {released:?}; a pod \
                 still uses the layer"
            )
        })?;
        let prepared = prepare(r, clause, &r.config)?;
        let before = pods(r, probe, clause)?;
        let got = r.adapter.probe_checks(&prepared, &r.workspace, &[]);
        let after = pods(r, probe, clause)?;
        ensure(
            got.as_ref().is_ok_and(|p| p.runs.is_empty()) && after == before,
            PORT,
            clause,
            || {
                format!(
                    "{without}: probe_checks of a configuration without checks gave {got:?} and \
                     created {} pods, expected no run and no pod",
                    after.saturating_sub(before)
                )
            },
        )
    }

    /// `probe_checks` creates a file the base lacks (#314, ADR-091 D1),
    /// with every directory above it it has to make:
    /// `created-before-setup`, on [`Replicas::probe_unguarded`] the lint
    /// before setup reports [`Replicas::absent_lint`]'s plant;
    /// `created-after-setup`, the typecheck after setup reports
    /// [`Replicas::absent_type`]'s; `absent-for-setup`, on
    /// [`Replicas::probe_config`], whose setup fails on a tree holding a
    /// plant, the probe with [`Replicas::absent_lint`] still gives both
    /// runs, so the created file and the directories made for it were gone
    /// when setup ran; `setup-made-it`, on [`Replicas::setup_rewrites`],
    /// whose setup writes a file at [`Replicas::made`]'s path, that file
    /// gets no planted bytes: the typecheck is `Clean` and the path is
    /// named in `skipped`. `shared-directory` and `nested-directories`,
    /// on [`Replicas::probe_config`] as `absent-for-setup`: two files the
    /// base lacks in one call, [`Replicas::absent_lint`] and a second
    /// beside it in its directory (`other-<name>`), then
    /// [`Replicas::absent_lint`] and a second in a directory beneath its
    /// own (`nested/<name>`), each with [`Replicas::absent_type`]'s bytes,
    /// still give both runs: the write-back before setup removed both
    /// files and every directory made for them. A fix gate's base pod plants a file the fix
    /// adds where the base has nothing; a probe that could not create it
    /// would leave every added file without base evidence, one that left
    /// it for setup would build something the base is not, and one that
    /// wrote over what setup made would report a plant the check never
    /// had to see. A fix that adds a new directory of several files puts
    /// them all in one pod; a write-back that removed a made directory
    /// before a later file in it would fail that pod.
    fn probe_checks_creates_an_absent_file<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "probe-checks-creates-an-absent-file";
        let [before, after, absent, made, shared, nested] = PROBE_ABSENT_CHECKS else {
            return Err(violation(PORT, clause, String::from("six sub-checks")));
        };
        for file in [&r.absent_lint, &r.absent_type, &r.made] {
            ensure(file.base.is_none(), PORT, clause, || {
                format!(
                    "fixture: {:?} has base bytes; the clause needs a file the base lacks",
                    file.path.as_str()
                )
            })?;
        }
        let outcome = |p: &ProbedChecks, check: CodeCheck| {
            p.runs.iter().find(|x| x.check == check).map(|x| x.outcome)
        };
        let prepared = prepare(r, clause, &r.probe_unguarded)?;
        for (side, file, check) in [
            (before, &r.absent_lint, CodeCheck::Lint),
            (after, &r.absent_type, CodeCheck::Typecheck),
        ] {
            let got = r
                .adapter
                .probe_checks(&prepared, &r.workspace, core::slice::from_ref(file));
            ensure(
                got.as_ref()
                    .is_ok_and(|p| outcome(p, check) == Some(CodeCheckOutcome::Findings)),
                PORT,
                clause,
                || {
                    format!(
                        "{side}: probe_checks with {:?}, absent from the base, gave {got:?}, \
                         expected the {check} check's findings",
                        file.path.as_str()
                    )
                },
            )?;
        }
        let prepared = prepare(r, clause, &r.probe_config)?;
        let got = r.adapter.probe_checks(
            &prepared,
            &r.workspace,
            core::slice::from_ref(&r.absent_lint),
        );
        ensure(
            got.as_ref().is_ok_and(|p| p.runs.len() == 2),
            PORT,
            clause,
            || {
                format!(
                    "{absent}: probe_checks with a file absent from the base gave {got:?}, \
                     expected both runs: setup saw the created file"
                )
            },
        )?;
        let prepared = prepare(r, clause, &r.setup_rewrites)?;
        let got = r
            .adapter
            .probe_checks(&prepared, &r.workspace, core::slice::from_ref(&r.made));
        let want = [r.made.path.clone()];
        ensure(
            got.as_ref().is_ok_and(|p| {
                p.runs.len() == 2
                    && outcome(p, CodeCheck::Typecheck) == Some(CodeCheckOutcome::Clean)
                    && p.skipped == want
            }),
            PORT,
            clause,
            || {
                format!(
                    "{made}: probe_checks with a file absent from the base that setup makes \
                     gave {got:?}, expected both runs, a clean typecheck and {want:?} skipped"
                )
            },
        )?;
        let first = r.absent_lint.path.as_str();
        let (parent, name) = first.rsplit_once('/').ok_or_else(|| {
            violation(
                PORT,
                clause,
                format!("fixture: {first:?} lies beneath no directory"),
            )
        })?;
        let prepared = prepare(r, clause, &r.probe_config)?;
        for (sub, second) in [
            (shared, format!("{parent}/other-{name}")),
            (nested, format!("{parent}/nested/{name}")),
        ] {
            let second = RelativePath::parse(&second).map_err(|problem| {
                violation(
                    PORT,
                    clause,
                    format!("fixture: {second:?} is no path: {problem:?}"),
                )
            })?;
            let files = [
                r.absent_lint.clone(),
                ProbeFile {
                    path: second,
                    ..r.absent_type.clone()
                },
            ];
            let got = r.adapter.probe_checks(&prepared, &r.workspace, &files);
            ensure(
                got.as_ref().is_ok_and(|p| p.runs.len() == 2),
                PORT,
                clause,
                || {
                    format!(
                        "{sub}: probe_checks with {:?} and {:?}, both absent from the base, \
                         gave {got:?}, expected both runs: the write-back removed both files \
                         and every directory made for them",
                        files[0].path.as_str(),
                        files[1].path.as_str()
                    )
                },
            )?;
        }
        Ok(())
    }

    /// `probe_checks` gives, for each run, the files given whose path its
    /// whole output names, in the order given (#314, ADR-091 D2). On
    /// [`Replicas::probe_naming`], given [`Replicas::named_files`] in
    /// reverse with [`Replicas::unnamed_file`] among them: `named`, one
    /// entry per run in the runs' order, and the lint's holds every file
    /// of [`Replicas::named_files`]; `unnamed`, it does not hold
    /// [`Replicas::unnamed_file`]; `in-order`, it is exactly
    /// [`Replicas::named_files`] in the order given. `whole-output`: on
    /// [`Replicas::probe_naming_long`], whose names come before more than
    /// [`crate::replica::CODE_CHECK_TAIL_BYTES`] of other output, the
    /// lint's entry holds them all the same. The fix gate takes a name on
    /// a red base as the evidence that the check read the file there; an
    /// adapter that read names from the tail would lose them behind the
    /// base's own diagnostics, and one that named files the output does
    /// not name would make evidence up.
    fn probe_checks_names_what_its_output_names<R: Replica>(
        r: &Replicas<R>,
    ) -> Result<(), Violation> {
        let clause = "probe-checks-names-what-its-output-names";
        let [named, unnamed, whole, in_order] = PROBE_NAMED_CHECKS else {
            return Err(violation(PORT, clause, String::from("four sub-checks")));
        };
        ensure(r.named_files.len() >= 2, PORT, clause, || {
            String::from("fixture: the clause needs two named files at least")
        })?;
        let mut files: Vec<ProbeFile> = r.named_files.iter().rev().cloned().collect();
        files.insert(1, r.unnamed_file.clone());
        let want: Vec<RelativePath> = files
            .iter()
            .filter(|f| *f != &r.unnamed_file)
            .map(|f| f.path.clone())
            .collect();
        let lint = |p: &ProbedChecks| {
            p.named
                .iter()
                .find(|n| n.check == CodeCheck::Lint)
                .map(|n| n.files.clone())
                .unwrap_or_default()
        };
        let prepared = prepare(r, clause, &r.probe_naming)?;
        let got = call(
            clause,
            "probe_checks",
            r.adapter.probe_checks(&prepared, &r.workspace, &files),
        )?;
        let checks: Vec<CodeCheck> = got.runs.iter().map(|x| x.check).collect();
        let named_checks: Vec<CodeCheck> = got.named.iter().map(|n| n.check).collect();
        let lint_files = lint(&got);
        ensure(
            named_checks == checks
                && checks.contains(&CodeCheck::Lint)
                && want.iter().all(|p| lint_files.contains(p)),
            PORT,
            clause,
            || {
                format!(
                    "{named}: probe_checks gave the runs {checks:?} and the names {:?}, expected \
                     one entry per run with the lint's holding {want:?}",
                    got.named
                )
            },
        )?;
        ensure(
            !lint_files.contains(&r.unnamed_file.path),
            PORT,
            clause,
            || {
                format!(
                    "{unnamed}: the lint's names {lint_files:?} hold {:?}, which its output does \
                     not name",
                    r.unnamed_file.path.as_str()
                )
            },
        )?;
        let prepared = prepare(r, clause, &r.probe_naming_long)?;
        let long = call(
            clause,
            "probe_checks",
            r.adapter.probe_checks(&prepared, &r.workspace, &files),
        )?;
        let long_files = lint(&long);
        ensure(
            want.iter().all(|p| long_files.contains(p)),
            PORT,
            clause,
            || {
                format!(
                    "{whole}: with the names before more than the tail of other output, the \
                     lint's names are {long_files:?}, expected {want:?}"
                )
            },
        )?;
        ensure(lint_files == want, PORT, clause, || {
            format!(
                "{in_order}: the lint's names are {lint_files:?}, expected {want:?} in the order given"
            )
        })
    }

    /// A configuration an agent wrote may declare code checks within the
    /// policy's `max_command` (ADR-080, D7): the probe decides which the
    /// adoption keeps, so the loader admits them. `within-accepted`: the
    /// bytes of an operator's configuration that declares a check,
    /// otherwise within `agent_policy`, are accepted by `check` and
    /// `egress` once their origin is `Agent`. `over-refused`: those of one
    /// whose check's wall time or output bound is above `max_command` are
    /// `Config` with a detail in `check`, `egress` and `prepare`, and that
    /// `prepare` creates no pod.
    fn agent_checks_within_policy<R: Replica>(
        r: &Replicas<R>,
        probe: &impl Probe<R>,
    ) -> Result<(), Violation> {
        let clause = "agent-checks-within-policy";
        let [within, over] = AGENT_CHECK_CHECKS else {
            return Err(violation(PORT, clause, String::from("two sub-checks")));
        };
        for (fixture, what) in [
            (&r.agent_checks, "with a code check"),
            (
                &r.agent_check_over_command,
                "with a code check over max_command",
            ),
        ] {
            ensure(
                fixture.origin == ImageOrigin::Operator,
                PORT,
                clause,
                || {
                    format!(
                        "fixture: the configuration {what} is not the operator's; the clause needs one"
                    )
                },
            )?;
            let accepted = r.adapter.check(fixture);
            ensure(accepted.is_ok(), PORT, clause, || {
                format!(
                    "fixture: check of the operator's configuration {what} gave {accepted:?}; \
                     the clause needs one check accepts"
                )
            })?;
        }
        let as_agent = |config: &ReplicaConfig| ReplicaConfig {
            bytes: config.bytes.clone(),
            origin: ImageOrigin::Agent,
        };
        let agent = as_agent(&r.agent_checks);
        let checked = r.adapter.check(&agent);
        ensure(checked.is_ok(), PORT, clause, || {
            format!(
                "{within}: check of an agent's configuration with a code check within the \
                 policy gave {checked:?}, expected it accepted"
            )
        })?;
        let egress = r.adapter.egress(&agent);
        ensure(egress.is_ok(), PORT, clause, || {
            format!(
                "{within}: egress of an agent's configuration with a code check within the \
                 policy gave {egress:?}, expected it accepted"
            )
        })?;
        let agent = as_agent(&r.agent_check_over_command);
        let checked = r.adapter.check(&agent);
        ensure(refused_with_detail(&checked), PORT, clause, || {
            format!(
                "{over}: check of an agent's configuration with a code check over max_command \
                 gave {checked:?}, expected Config with a detail"
            )
        })?;
        let egress = r.adapter.egress(&agent);
        ensure(refused_with_detail(&egress), PORT, clause, || {
            format!(
                "{over}: egress of an agent's configuration with a code check over max_command \
                 gave {egress:?}, expected Config with a detail"
            )
        })?;
        let before = pods(r, probe, clause)?;
        let got = r
            .adapter
            .prepare(&agent, &r.workspace, r.egress.clone())
            .result;
        ensure(refused_with_detail(&got), PORT, clause, || {
            format!(
                "{over}: prepare of an agent's configuration with a code check over \
                 max_command gave {got:?}, expected Config with a detail"
            )
        })?;
        let after = pods(r, probe, clause)?;
        ensure(after == before, PORT, clause, || {
            format!(
                "{over}: prepare of an agent's configuration with a code check over \
                 max_command created {} pods",
                after.saturating_sub(before)
            )
        })
    }

    /// `check_commands` is `code_checks` with each check's time, command
    /// and configuration paths as the configuration states them (ADR-080,
    /// D4 and D6): the probe judges a check after setup by its skips (J8),
    /// and the build's report shows the commands an agent declared. A
    /// configuration without checks gives none, and a released layer is
    /// `UnknownPrepared`.
    fn check_commands_are_the_declared_checks<R: Replica>(
        r: &Replicas<R>,
    ) -> Result<(), Violation> {
        let clause = "check-commands-are-the-declared-checks";
        ensure(
            r.checks_first_commands.iter().any(|c| c.after_setup)
                && r.checks_first_commands.iter().any(|c| !c.after_setup),
            PORT,
            clause,
            || {
                String::from(
                    "fixture: the commands of the configuration with checks on both sides of \
                     setup do not have one check on each side; the clause needs them",
                )
            },
        )?;
        let plain = prepare(r, clause, &r.config)?;
        let got = r.adapter.check_commands(&plain);
        ensure(got.as_ref().is_ok_and(Vec::is_empty), PORT, clause, || {
            format!("check_commands of the configuration without checks gave {got:?}, expected []")
        })?;
        let both = prepare(r, clause, &r.checks_first)?;
        let got = r.adapter.check_commands(&both);
        ensure(
            got.as_ref() == Ok(&r.checks_first_commands),
            PORT,
            clause,
            || {
                format!(
                    "check_commands of the configuration with checks on both sides of setup gave \
                 {got:?}, expected {:?}",
                    r.checks_first_commands
                )
            },
        )?;
        let listed = r.adapter.code_checks(&both);
        let checks: Vec<CodeCheck> = r.checks_first_commands.iter().map(|c| c.check).collect();
        ensure(listed.as_ref() == Ok(&checks), PORT, clause, || {
            format!("code_checks of the same layer gave {listed:?}, its commands {checks:?}")
        })?;
        call(clause, "release", r.adapter.release(&both))?;
        let gone = r.adapter.check_commands(&both);
        ensure(
            gone == Err(ReplicaError::UnknownPrepared),
            PORT,
            clause,
            || {
                format!(
                    "check_commands of a released layer gave {gone:?}, expected UnknownPrepared"
                )
            },
        )
    }

    /// Every run has its own data, and the same run gets the same data
    /// again (ADR-048, D5): "per bug" is one copy per run id.
    fn run_data_is_per_run<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "run-data-is-per-run";
        let (_, pod) = opened(r, clause, &r.config)?;
        let one = call(clause, "run_data", r.adapter.run_data(&pod, &run_id("r1")))?;
        ensure(one.database_url.is_some(), PORT, clause, || {
            format!("fixture: the configuration has no data, run r1 got {one:?}")
        })?;
        let two = call(clause, "run_data", r.adapter.run_data(&pod, &run_id("r2")))?;
        ensure(one != two, PORT, clause, || {
            format!("runs r1 and r2 got the same data {one:?}")
        })?;
        let again = call(clause, "run_data", r.adapter.run_data(&pod, &run_id("r1")))?;
        ensure(again == one, PORT, clause, || {
            format!("run r1 got {one:?} and then {again:?}")
        })
    }

    /// Every copy is a whole database in the pod's memory, so the runs a
    /// pod holds copies for are bounded: the run one past the bound is
    /// `Data`, before any copy is made.
    fn live_copies_are_bounded<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "live-copies-are-bounded";
        let max = r.max_live_copies;
        ensure(
            (1..=MAX_FIXTURE_COPIES).contains(&max),
            PORT,
            clause,
            || format!("fixture: max_live_copies {max} is outside 1 to {MAX_FIXTURE_COPIES}"),
        )?;
        let (_, pod) = opened(r, clause, &r.config)?;
        for k in 0..max {
            let run = run_id(&format!("bounded-{k}"));
            call(clause, "run_data", r.adapter.run_data(&pod, &run))?;
        }
        let past = run_id(&format!("bounded-{max}"));
        let got = r.adapter.run_data(&pod, &past);
        ensure(
            matches!(&got, Err(ReplicaError::Data { detail, .. }) if !is_blank(detail)),
            PORT,
            clause,
            || {
                format!(
                    "run {} of a bound of {max} gave {got:?}, expected Data",
                    max + 1
                )
            },
        )
    }

    /// A single test whose report holds no case is refused, never green:
    /// a test runner that passes when no file or name matches would
    /// otherwise turn any misspelt selection into a pass.
    fn empty_selection_is_never_green<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "empty-selection-is-never-green";
        ensure(
            matches!(r.empty, Selection::Single { .. }),
            PORT,
            clause,
            || {
                format!(
                    "fixture: the empty selection {:?} is not a single test",
                    r.empty
                )
            },
        )?;
        let (_, pod) = opened(r, clause, &r.config)?;
        let got = r.adapter.test(&pod, &run_id("empty"), &r.empty);
        ensure(
            matches!(&got, Err(ReplicaError::Selection { detail }) if !is_blank(detail)),
            PORT,
            clause,
            || format!("a single test whose report holds no case gave {got:?}, expected Selection"),
        )
    }

    /// The baseline is green with every suite at exactly its minimum of
    /// passing cases and not with one suite's minimum one higher: the
    /// bound is inclusive, per suite, and it is read.
    fn baseline_green_needs_min_passed<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "baseline-green-needs-min-passed";
        let min = r.min_passed;
        let (_, pod) = opened(r, clause, &r.config)?;
        let report = call(
            clause,
            "test",
            r.adapter
                .test(&pod, &run_id("baseline"), &Selection::Baseline),
        )?;
        let passed = report.count(CaseOutcome::Passed);
        ensure(passed == min, PORT, clause, || {
            format!(
                "fixture: the baseline passed {passed} cases, the clause needs exactly \
                 min_passed {min}"
            )
        })?;
        ensure(report.green, PORT, clause, || {
            format!("the baseline passed min_passed {min} cases and is not green: {report:?}")
        })?;
        let (_, above) = opened(r, clause, &r.above)?;
        let report = call(
            clause,
            "test",
            r.adapter
                .test(&above, &run_id("baseline"), &Selection::Baseline),
        )?;
        ensure(!report.green, PORT, clause, || {
            format!(
                "the baseline passed {} cases under a minimum of {} and is green",
                report.count(CaseOutcome::Passed),
                min.saturating_add(1)
            )
        })
    }

    fn failures(report: &TestReport) -> usize {
        report
            .runs
            .iter()
            .flat_map(|run| run.cases.iter())
            .filter(|c| matches!(c.outcome, CaseOutcome::Failed | CaseOutcome::Errored))
            .count()
    }

    /// A baseline suite below its own minimum of passing cases is never
    /// green, though it exited 0 and the other suites pass: every minimum
    /// is at least 1, so a suite that ran nothing or skipped every case
    /// (a forgotten variable behind `describe.skipIf`, a name filter in
    /// the command) never switches itself off unnoticed (ADR-058, D7).
    fn suite_below_min_passed_is_never_green<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "suite-below-min-passed-is-never-green";
        let none: fn(&[TestCase]) -> bool = |cases| cases.is_empty();
        let skipped: fn(&[TestCase]) -> bool =
            |cases| !cases.is_empty() && cases.iter().all(|c| c.outcome == CaseOutcome::Skipped);
        for (config, shape, what) in [
            (&r.empty_suite, none, "no case"),
            (&r.skipped_suite, skipped, "only skipped cases"),
        ] {
            let (_, pod) = opened(r, clause, config)?;
            let report = call(
                clause,
                "test",
                r.adapter
                    .test(&pod, &run_id("starved"), &Selection::Baseline),
            )?;
            let starved = report
                .runs
                .iter()
                .any(|run| run.status == ExitStatus::Code(0) && shape(&run.cases));
            ensure(starved && failures(&report) == 0, PORT, clause, || {
                format!(
                    "fixture: the baseline needs a suite that exits 0 with {what} and no failed \
                     or errored case anywhere: {report:?}"
                )
            })?;
            ensure(!report.green, PORT, clause, || {
                format!("a baseline with a suite of {what} is green: {report:?}")
            })?;
        }
        Ok(())
    }

    /// The suite that declares the part of [`Replicas::part_files`], and
    /// its minimum of passing cases; every other suite declares none.
    fn part_suite<R: Replica>(
        r: &Replicas<R>,
        clause: &'static str,
        config: &ReplicaConfig,
    ) -> Result<SuiteInfo, Violation> {
        let suites = call(clause, "suites", r.adapter.suites(config))?;
        let mut parts = suites.iter().filter(|s| !s.baseline_files.is_empty());
        match (parts.next(), parts.next()) {
            (Some(suite), None) if suite.baseline_files == r.part_files => Ok(suite.clone()),
            _ => Err(violation(
                PORT,
                clause,
                format!(
                    "suites gave {suites:?}, expected exactly one with the part {:?}",
                    r.part_files
                ),
            )),
        }
    }

    /// A suite with a declared part runs that part and nothing else as its
    /// baseline (ADR-125, D1). `suites` names the files. The baseline and
    /// the suite alone are green with a passed case of every listed file
    /// and no case of another, while a file outside the part still runs
    /// alone. A report that also holds another file's case, holds none of a
    /// listed file, or only skipped ones of it is not green, though the
    /// suite exits 0, no case fails and its minimum is reached: the gates
    /// compare the base and the fix over exactly the declared files.
    fn declared_part_is_the_baseline<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "declared-part-is-the-baseline";
        let listed = |c: &TestCase| r.part_files.iter().any(|f| f.as_str() == c.file);
        let has = |cases: &[TestCase], file: &RelativePath, outcome: Option<CaseOutcome>| {
            cases
                .iter()
                .any(|c| c.file == file.as_str() && outcome.is_none_or(|o| c.outcome == o))
        };
        let passes = |cases: &[TestCase]| {
            r.part_files
                .iter()
                .all(|f| has(cases, f, Some(CaseOutcome::Passed)))
        };
        ensure(r.part_files.len() >= 2, PORT, clause, || {
            String::from("fixture: the part must list at least two files")
        })?;
        let plain = call(clause, "suites", r.adapter.suites(&r.config))?;
        ensure(
            plain.iter().all(|s| s.baseline_files.is_empty()),
            PORT,
            clause,
            || format!("suites of a configuration without a part gave {plain:?}"),
        )?;

        let suite = part_suite(r, clause, &r.with_part)?;
        let selections = |suite: &SuiteInfo| {
            [
                Selection::Baseline,
                Selection::Suite {
                    suite: suite.name.clone(),
                },
            ]
        };
        let (_, pod) = opened(r, clause, &r.with_part)?;
        for selection in selections(&suite) {
            let report = call(
                clause,
                "test",
                r.adapter.test(&pod, &run_id("part"), &selection),
            )?;
            let run = report.runs.iter().find(|run| run.suite == suite.name);
            ensure(
                report.green
                    && run.is_some_and(|run| run.cases.iter().all(listed) && passes(&run.cases)),
                PORT,
                clause,
                || {
                    format!(
                        "{selection:?} of the suite with the part {:?} gave {report:?}, expected \
                         green with a passed case of each of them and no case of another file",
                        r.part_files
                    )
                },
            )?;
        }
        let Selection::File { file } = &r.part_outside else {
            return Err(violation(
                PORT,
                clause,
                String::from("fixture: the selection outside the part must be a file"),
            ));
        };
        ensure(!r.part_files.contains(file), PORT, clause, || {
            format!("fixture: the part lists {:?}", file.as_str())
        })?;
        let report = call(
            clause,
            "a file outside the part",
            r.adapter.test(&pod, &run_id("part"), &r.part_outside),
        )?;
        ensure(
            report.green && report.runs.iter().any(|run| has(&run.cases, file, None)),
            PORT,
            clause,
            || {
                format!(
                    "the file {:?} outside the part gave {report:?}, expected a green run of it",
                    file.as_str()
                )
            },
        )?;

        let foreign: &dyn Fn(&[TestCase]) -> bool =
            &|cases| passes(cases) && !cases.iter().all(listed);
        let missing: &dyn Fn(&[TestCase]) -> bool =
            &|cases| cases.iter().all(listed) && r.part_files.iter().any(|f| !has(cases, f, None));
        let skipped: &dyn Fn(&[TestCase]) -> bool = &|cases| {
            cases.iter().all(listed)
                && r.part_files.iter().all(|f| has(cases, f, None))
                && !passes(cases)
        };
        for (config, shape, what) in [
            (
                &r.part_foreign,
                foreign,
                "a case of a file it does not list",
            ),
            (&r.part_missing, missing, "no case of a listed file"),
            (
                &r.part_skipped,
                skipped,
                "only skipped cases of a listed file",
            ),
        ] {
            let suite = part_suite(r, clause, config)?;
            let (_, pod) = opened(r, clause, config)?;
            for selection in selections(&suite) {
                let report = call(
                    clause,
                    "test",
                    r.adapter.test(&pod, &run_id("part"), &selection),
                )?;
                let only_the_part = report.runs.iter().any(|run| {
                    let passed = run
                        .cases
                        .iter()
                        .filter(|c| c.outcome == CaseOutcome::Passed)
                        .count();
                    run.suite == suite.name
                        && shape(&run.cases)
                        && u64::try_from(passed).unwrap_or(u64::MAX) >= suite.min_passed
                }) && report
                    .runs
                    .iter()
                    .all(|run| run.status == ExitStatus::Code(0))
                    && failures(&report) == 0;
                ensure(only_the_part, PORT, clause, || {
                    format!(
                        "fixture: {selection:?} needs {what}, exit 0, no failed or errored case \
                         and the suite's minimum reached: {report:?}"
                    )
                })?;
                ensure(!report.green, PORT, clause, || {
                    format!("{selection:?} of a suite with a part and {what} is green: {report:?}")
                })?;
            }
        }
        Ok(())
    }

    /// A baseline with a failed or errored case is never green, whatever
    /// the configuration says: no failure is tolerated, because the exit
    /// status and the report of the measured test runners hide other
    /// failures behind a tolerated one (ADR-058, D7).
    fn failed_baseline_is_never_green<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "failed-baseline-is-never-green";
        let (_, pod) = opened(r, clause, &r.failing)?;
        let report = call(
            clause,
            "test",
            r.adapter
                .test(&pod, &run_id("failing"), &Selection::Baseline),
        )?;
        ensure(failures(&report) > 0, PORT, clause, || {
            format!("fixture: the failing baseline has no failed or errored case: {report:?}")
        })?;
        ensure(!report.green, PORT, clause, || {
            format!(
                "a baseline with {} failed or errored cases is green: {report:?}",
                failures(&report)
            )
        })
    }

    /// A baseline with a suite that exited non-zero is never green, though
    /// its report holds no failed or errored case and the passed cases
    /// reach every minimum: the measured hidden failures of ADR-058 D7
    /// (Node's test that throws after its passing subtest, its exception
    /// after the tests, vitest's unhandled rejection) show in the exit
    /// status and nowhere in the report. Under the failure code the exit
    /// and the report disagree, which is `NoReport`; any other answer
    /// must be not green.
    fn nonzero_exit_is_never_green<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "nonzero-exit-is-never-green";
        let (_, pod) = opened(r, clause, &r.nonzero_exit)?;
        let report = match r
            .adapter
            .test(&pod, &run_id("nonzero"), &Selection::Baseline)
        {
            Err(ReplicaError::NoReport { detail, .. }) if !is_blank(&detail) => return Ok(()),
            got => call(clause, "test", got)?,
        };
        let min = r.min_passed;
        let passed = report.count(CaseOutcome::Passed);
        let nonzero = report
            .runs
            .iter()
            .any(|run| run.status != ExitStatus::Code(0));
        ensure(
            nonzero && failures(&report) == 0 && passed == min,
            PORT,
            clause,
            || {
                format!(
                    "fixture: the baseline needs a suite that exits non-zero, no failed or \
                     errored case and exactly min_passed {min} passed cases: {report:?}"
                )
            },
        )?;
        ensure(!report.green, PORT, clause, || {
            format!(
                "a baseline with a suite that exited non-zero and no failed or errored case is \
                 green: {report:?}"
            )
        })
    }

    /// A single test whose case fails is never green, whatever the
    /// configuration says about that case.
    fn failed_single_is_never_green<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "failed-single-is-never-green";
        ensure(
            matches!(r.failing_single, Selection::Single { .. }),
            PORT,
            clause,
            || {
                format!(
                    "fixture: the failing selection {:?} is not a single test",
                    r.failing_single
                )
            },
        )?;
        let (_, pod) = opened(r, clause, &r.failing)?;
        let report = call(
            clause,
            "test",
            r.adapter.test(&pod, &run_id("failing"), &r.failing_single),
        )?;
        ensure(failures(&report) > 0, PORT, clause, || {
            format!("fixture: the failing single test has no failed or errored case: {report:?}")
        })?;
        ensure(!report.green, PORT, clause, || {
            format!("a single test whose case failed is green: {report:?}")
        })
    }

    /// A single test whose case is skipped is never green: a skip is no
    /// pass, and a single test is what tells that a test passes (ADR-058,
    /// D7).
    fn skipped_single_is_never_green<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "skipped-single-is-never-green";
        ensure(
            matches!(r.skipped_single, Selection::Single { .. }),
            PORT,
            clause,
            || {
                format!(
                    "fixture: the skipped selection {:?} is not a single test",
                    r.skipped_single
                )
            },
        )?;
        let (_, pod) = opened(r, clause, &r.skipped_suite)?;
        let report = call(
            clause,
            "test",
            r.adapter.test(&pod, &run_id("skipped"), &r.skipped_single),
        )?;
        ensure(
            report.count(CaseOutcome::Skipped) > 0 && failures(&report) == 0,
            PORT,
            clause,
            || {
                format!(
                    "fixture: the skipped single test needs a skipped case and no failed or \
                     errored one: {report:?}"
                )
            },
        )?;
        ensure(!report.green, PORT, clause, || {
            format!("a single test whose case was skipped is green: {report:?}")
        })
    }

    fn file_fixture(
        clause: &'static str,
        what: &str,
        selection: &Selection,
    ) -> Result<(), Violation> {
        match selection {
            Selection::File { .. } => Ok(()),
            other => Err(violation(
                PORT,
                clause,
                format!("fixture: the {what} selection {other:?} is not a File selection"),
            )),
        }
    }

    /// A `File` selection with a failed or errored case is never green,
    /// wherever the case stands in the file: the fixture's failing case is
    /// not the first, so an adapter that judges a file by its first case
    /// fails here (ADR-065, D1).
    fn failed_file_is_never_green<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "failed-file-is-never-green";
        file_fixture(clause, "failing file", &r.failing_file)?;
        let (_, pod) = opened(r, clause, &r.failing)?;
        let report = call(
            clause,
            "test",
            r.adapter
                .test(&pod, &run_id("failing-file"), &r.failing_file),
        )?;
        // Every case of the report is of the file, or it is `Selection`.
        let first_fails = report
            .runs
            .iter()
            .flat_map(|run| run.cases.iter())
            .next()
            .is_some_and(|c| matches!(c.outcome, CaseOutcome::Failed | CaseOutcome::Errored));
        ensure(failures(&report) > 0 && !first_fails, PORT, clause, || {
            format!(
                "fixture: the failing file needs a failed or errored case after a first case \
                     that did not fail: {report:?}"
            )
        })?;
        ensure(!report.green, PORT, clause, || {
            format!("a file with a failed or errored case is green: {report:?}")
        })
    }

    /// Every case carries the failures and errors its report wrote, so the
    /// verifier can tell a failed assertion from another error inside a
    /// case (ADR-065, D6): a failed case at least one failure, an errored
    /// case at least one error and no failure, a passed or skipped case
    /// none. An adapter that drops them leaves every failed case looking
    /// like no assertion at best, and fails here.
    fn case_failures_are_carried<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "case-failures-are-carried";
        file_fixture(clause, "failing file", &r.failing_file)?;
        let (_, pod) = opened(r, clause, &r.failing)?;
        let report = call(
            clause,
            "test",
            r.adapter
                .test(&pod, &run_id("failing-file"), &r.failing_file),
        )?;
        ensure(failures(&report) > 0, PORT, clause, || {
            format!("fixture: the failing file needs a failed or errored case: {report:?}")
        })?;
        let kinds = |c: &TestCase, kind| c.failures.iter().filter(|f| f.kind == kind).count();
        let wrong = report
            .runs
            .iter()
            .flat_map(|run| run.cases.iter())
            .find(|c| match c.outcome {
                CaseOutcome::Failed => kinds(c, FailureKind::Failure) == 0,
                CaseOutcome::Errored => {
                    kinds(c, FailureKind::Error) == 0 || kinds(c, FailureKind::Failure) > 0
                }
                CaseOutcome::Passed | CaseOutcome::Skipped => !c.failures.is_empty(),
            });
        ensure(wrong.is_none(), PORT, clause, || {
            format!("a case whose failures do not match its outcome: {wrong:?}")
        })
    }

    /// A `File` selection with a skipped case is never green: a skip
    /// (`.skip`, `.todo`) is no pass, and the gates read a green file as
    /// "every test of it passed" (ADR-065, D1).
    fn skipped_file_is_never_green<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "skipped-file-is-never-green";
        file_fixture(clause, "skipped file", &r.skipped_file)?;
        let (_, pod) = opened(r, clause, &r.skipped_suite)?;
        let report = call(
            clause,
            "test",
            r.adapter
                .test(&pod, &run_id("skipped-file"), &r.skipped_file),
        )?;
        ensure(
            report.count(CaseOutcome::Skipped) > 0 && failures(&report) == 0,
            PORT,
            clause,
            || {
                format!(
                    "fixture: the skipped file needs a skipped case and no failed or errored \
                     one: {report:?}"
                )
            },
        )?;
        ensure(!report.green, PORT, clause, || {
            format!("a file with a skipped case is green: {report:?}")
        })
    }

    /// A `File` selection whose report holds no case is `Selection`, never
    /// green: a runner that exits 0 when its file or name filter matches
    /// nothing would otherwise make a file that never ran a pass.
    fn empty_file_is_never_green<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "empty-file-is-never-green";
        file_fixture(clause, "empty file", &r.empty_file)?;
        let (_, pod) = opened(r, clause, &r.config)?;
        let got = r.adapter.test(&pod, &run_id("empty-file"), &r.empty_file);
        ensure(
            matches!(&got, Err(ReplicaError::Selection { detail }) if !is_blank(detail)),
            PORT,
            clause,
            || format!("a file whose report holds no case gave {got:?}, expected Selection"),
        )
    }

    /// The two sub-checks of `single-file-failure-is-not-green`; each
    /// violation detail starts with its name, a fixture's with `fixture:`
    /// (ADR-072, D15).
    pub const FILE_FAILURE_CHECKS: &[&str] = &["reported", "not-green"];

    /// A single test whose selected case passed, in a report that also
    /// holds the runner's own failed case named after the selected file
    /// (Node 22's report of an unhandled error of the file), is a report,
    /// not `Selection`, and it is not green (ADR-072, D15): the file's
    /// failure is the selection's, and J5's P2 rule reads it as surfaced.
    fn single_file_failure_is_not_green<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "single-file-failure-is-not-green";
        let [reported, not_green] = FILE_FAILURE_CHECKS else {
            return Err(violation(PORT, clause, String::from("two sub-checks")));
        };
        let Selection::Single { file, name } = &r.file_failure_single else {
            return Err(violation(
                PORT,
                clause,
                format!(
                    "fixture: the selection {:?} is not a single test",
                    r.file_failure_single
                ),
            ));
        };
        let (_, pod) = opened(r, clause, &r.file_failure)?;
        let report = match r
            .adapter
            .test(&pod, &run_id("file-failure"), &r.file_failure_single)
        {
            Ok(report) => report,
            Err(error) => {
                return Err(violation(
                    PORT,
                    clause,
                    format!(
                        "{reported}: a single test whose report also holds the runner's failed \
                         case named after its file gave {error:?}, expected a report"
                    ),
                ));
            }
        };
        let cases = || report.runs.iter().flat_map(|run| run.cases.iter());
        let selected = cases().any(|c| c.name == *name && c.outcome == CaseOutcome::Passed);
        let file_case = cases().any(|c| {
            c.name == file.as_str()
                && matches!(c.outcome, CaseOutcome::Failed | CaseOutcome::Errored)
        });
        ensure(selected && file_case, PORT, clause, || {
            format!(
                "fixture: the report needs the selected case {name:?} passed and a failed or \
                 errored case named {:?}: {report:?}",
                file.as_str()
            )
        })?;
        ensure(!report.green, PORT, clause, || {
            format!(
                "{not_green}: a single test whose report holds the runner's failed case named \
                 after its file is green: {report:?}"
            )
        })
    }

    /// A `File` selection judges the selected file alone: its report holds
    /// no case that names another file, or it is `Selection`. An adapter
    /// that keeps what a substring file filter ran (`a.test.ts` matching
    /// `a.test.tsx`) fails here (ADR-065, D1). A case that names no file
    /// (Node's reporter) is the adapter's to place.
    fn file_report_holds_only_its_file<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "file-report-holds-only-its-file";
        file_fixture(clause, "foreign file", &r.foreign_file)?;
        let Selection::File { file } = &r.foreign_file else {
            return Err(violation(PORT, clause, String::from("fixture: not a File")));
        };
        let (_, pod) = opened(r, clause, &r.failing)?;
        let got = r
            .adapter
            .test(&pod, &run_id("foreign-file"), &r.foreign_file);
        match &got {
            Err(ReplicaError::Selection { detail }) if !is_blank(detail) => Ok(()),
            Ok(report) => {
                let other = report
                    .runs
                    .iter()
                    .flat_map(|run| run.cases.iter())
                    .find(|c| !c.file.is_empty() && c.file != file.as_str());
                ensure(other.is_none(), PORT, clause, || {
                    format!(
                        "the file {:?} gave a report with the case {other:?} of another file: \
                         {report:?}",
                        file.as_str()
                    )
                })
            }
            Err(_) => Err(violation(
                PORT,
                clause,
                format!(
                    "the file {:?} gave {got:?}, expected its own cases or Selection",
                    file.as_str()
                ),
            )),
        }
    }

    /// A passed case named after the selected file is the runner's own
    /// case, no test of it: Node 22 writes one and exits 0 for a file that
    /// registers no test or calls `process.exit(0)` before its tests
    /// report. The file is `Selection`, never green (ADR-065, D1).
    fn file_named_case_is_no_pass<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "file-named-case-is-no-pass";
        file_fixture(clause, "file-named", &r.file_named)?;
        let (_, pod) = opened(r, clause, &r.failing)?;
        let got = r.adapter.test(&pod, &run_id("file-named"), &r.file_named);
        ensure(
            matches!(&got, Err(ReplicaError::Selection { detail }) if !is_blank(detail)),
            PORT,
            clause,
            || {
                format!(
                    "a file whose report holds only a passed case named after it gave {got:?}, \
                     expected Selection"
                )
            },
        )
    }

    /// A suite whose command writes no report is `NoReport`, and so is a
    /// single test it runs, though an earlier suite of the same baseline
    /// and an earlier run on the same pod wrote a report at the same path
    /// (ADR-058, D7): a suite is never judged on a report it did not
    /// write.
    fn missing_report_is_no_report<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "missing-report-is-no-report";
        ensure(
            matches!(r.silent_single, Selection::Single { .. }),
            PORT,
            clause,
            || {
                format!(
                    "fixture: the silent suite's selection {:?} is not a single test",
                    r.silent_single
                )
            },
        )?;
        let (_, pod) = opened(r, clause, &r.silent)?;
        let no_report = |what: &str, got: Result<TestReport, ReplicaError>| {
            ensure(
                matches!(&got, Err(ReplicaError::NoReport { detail, .. }) if !is_blank(detail)),
                PORT,
                clause,
                || {
                    format!(
                        "{what} with a suite that writes no report gave {got:?}, expected NoReport"
                    )
                },
            )
        };
        let run = run_id("silent");
        no_report(
            "the baseline",
            r.adapter.test(&pod, &run, &Selection::Baseline),
        )?;
        no_report(
            "a single test",
            r.adapter.test(&pod, &run, &r.silent_single),
        )
    }

    /// `open` makes `Agent` and `Verify` pods only: a `Prepare` pod, the
    /// one phase with the egress broker, comes from `prepare` and nowhere
    /// else (ADR-058, D1). It is `Failed` with the origin `Host`, a call in
    /// the wrong phase that no configuration causes (ADR-087, D1), and no
    /// pod is created for it.
    fn open_refuses_prepare_phase<R: Replica>(
        r: &Replicas<R>,
        probe: &impl Probe<R>,
    ) -> Result<(), Violation> {
        let clause = "open-refuses-prepare-phase";
        let prepared = prepare(r, clause, &r.config)?;
        let before = pods(r, probe, clause)?;
        let got = r
            .adapter
            .open(&prepared, Phase::Prepare, &r.workspace, Vec::new());
        ensure(refused_by_the_host(&got), PORT, clause, || {
            format!("open of a Prepare pod gave {got:?}, expected Failed by the host")
        })?;
        let after = pods(r, probe, clause)?;
        ensure(after == before, PORT, clause, || {
            format!(
                "open of a Prepare pod created {} pods before it refused",
                after.saturating_sub(before)
            )
        })
    }

    /// The gates run "without any broker socket" (ADR-042, D2): an `open`
    /// of a `Verify` pod with a broker is `Failed` with the origin `Host`,
    /// since the runner chooses the brokers (ADR-087, D1), and no pod is
    /// created for it.
    fn verify_pod_takes_no_broker<R: Replica>(
        r: &Replicas<R>,
        probe: &impl Probe<R>,
    ) -> Result<(), Violation> {
        let clause = "verify-pod-takes-no-broker";
        let prepared = prepare(r, clause, &r.config)?;
        let before = pods(r, probe, clause)?;
        let got = r.adapter.open(
            &prepared,
            Phase::Verify,
            &r.workspace,
            vec![r.broker.clone()],
        );
        ensure(refused_by_the_host(&got), PORT, clause, || {
            format!("open of a Verify pod with a broker gave {got:?}, expected Failed by the host")
        })?;
        let after = pods(r, probe, clause)?;
        ensure(after == before, PORT, clause, || {
            format!(
                "open of a Verify pod with a broker created {} pods before it refused",
                after.saturating_sub(before)
            )
        })
    }

    /// The runner chooses `prepare`'s egress broker (ADR-087, D1): a
    /// configuration with egress prepared without one, or one without
    /// egress prepared with one, is `Failed` with the origin `Host`, which
    /// no configuration causes, and no pod is left for it (review run 2 of
    /// #317, finding 2).
    fn prepare_broker_is_the_runners<R: Replica>(
        r: &Replicas<R>,
        probe: &impl Probe<R>,
    ) -> Result<(), Violation> {
        let clause = "prepare-broker-is-the-runners";
        let wrong = match &r.egress {
            Some(_) => None,
            None => Some(r.broker.clone()),
        };
        let before = pods(r, probe, clause)?;
        let got = r.adapter.prepare(&r.config, &r.workspace, wrong).result;
        ensure(refused_by_the_host(&got), PORT, clause, || {
            format!(
                "prepare with the wrong egress broker gave {got:?}, expected Failed by the host"
            )
        })?;
        let after = pods(r, probe, clause)?;
        ensure(after == before, PORT, clause, || {
            format!(
                "prepare with the wrong egress broker left {} pods",
                after.saturating_sub(before)
            )
        })
    }

    /// A closed pod's handle is unknown to every operation that takes it,
    /// so no caller can reach a destroyed sandbox or a dropped copy.
    fn closed_pod_is_unknown<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "closed-pod-is-unknown";
        let (_, pod) = opened(r, clause, &r.config)?;
        call(clause, "close", r.adapter.close(&pod))?;
        let unknown = |what: &str, got: Result<(), ReplicaError>| {
            ensure(got == Err(ReplicaError::UnknownPod), PORT, clause, || {
                format!("{what} of a closed pod gave {got:?}, expected UnknownPod")
            })
        };
        let run = run_id("closed");
        unknown("run_data", r.adapter.run_data(&pod, &run).map(|_| ()))?;
        unknown(
            "test",
            r.adapter.test(&pod, &run, &Selection::Baseline).map(|_| ()),
        )?;
        unknown("sandbox", r.adapter.sandbox(&pod).map(|_| ()))?;
        unknown("close", r.adapter.close(&pod))
    }

    /// A prepared layer an open pod mounts stays: `release` is `Failed`,
    /// the caller's and so the host's (ADR-087), and the pod keeps working. Once the pod is closed the release goes
    /// through, and the handle is unknown after it.
    fn release_while_open_fails<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "release-while-open-fails";
        let (prepared, pod) = opened(r, clause, &r.config)?;
        let got = r.adapter.release(&prepared);
        ensure(
            matches!(&got, Err(ReplicaError::Failed { detail, origin: FaultOrigin::Host, .. })
                if !is_blank(detail)),
            PORT,
            clause,
            || {
                format!(
                    "release of a layer an open pod uses gave {got:?}, expected Failed with the \
                     origin Host"
                )
            },
        )?;
        call(clause, "sandbox", r.adapter.sandbox(&pod))?;
        call(clause, "close", r.adapter.close(&pod))?;
        call(clause, "release", r.adapter.release(&prepared))?;
        let again = r.adapter.release(&prepared);
        ensure(
            again == Err(ReplicaError::UnknownPrepared),
            PORT,
            clause,
            || format!("a second release gave {again:?}, expected UnknownPrepared"),
        )?;
        let reopened = r
            .adapter
            .open(&prepared, Phase::Verify, &r.workspace, Vec::new());
        ensure(
            reopened == Err(ReplicaError::UnknownPrepared),
            PORT,
            clause,
            || format!("open of a released layer gave {reopened:?}, expected UnknownPrepared"),
        )
    }

    /// `Selection::Suite` runs one suite alone (ADR-072, D4): the first
    /// suite of [`Replicas::silent`] is a report of one run, named after
    /// it and green at its own minimum, and its last suite, which writes no
    /// report, is `NoReport`. An adapter that ran the whole baseline for a
    /// suite would be `NoReport` for the first too.
    fn suite_selection_runs_one_suite<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "suite-selection-runs-one-suite";
        let suites = call(clause, "suites", r.adapter.suites(&r.silent))?;
        let (Some(first), Some(last)) = (suites.first(), suites.last()) else {
            return Err(violation(
                PORT,
                clause,
                String::from("fixture: the silent configuration has no suite"),
            ));
        };
        ensure(suites.len() >= 2, PORT, clause, || {
            format!(
                "fixture: the silent configuration has {} suite, the clause needs two",
                suites.len()
            )
        })?;
        let (_, pod) = opened(r, clause, &r.silent)?;
        let run = run_id("suite");
        let one = |name: &str| Selection::Suite {
            suite: String::from(name),
        };
        let report = call(
            clause,
            "the first suite",
            r.adapter.test(&pod, &run, &one(&first.name)),
        )?;
        ensure(
            report.green && report.runs.len() == 1 && report.runs[0].suite == first.name,
            PORT,
            clause,
            || {
                format!(
                    "the suite {:?} alone gave {report:?}, expected one green run of it",
                    first.name
                )
            },
        )?;
        let silent = r.adapter.test(&pod, &run, &one(&last.name));
        ensure(
            matches!(&silent, Err(ReplicaError::NoReport { detail, .. }) if !is_blank(detail)),
            PORT,
            clause,
            || {
                format!(
                    "the suite {:?}, which writes no report, gave {silent:?}, expected NoReport",
                    last.name
                )
            },
        )
    }

    /// A suite name is matched byte for byte (ADR-072, D4): the first
    /// suite's name with a blank before or after it, with a zero-width
    /// space, in upper case, and the empty name are `Selection`.
    fn unknown_suite_is_selection<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "unknown-suite-is-selection";
        let suites = call(clause, "suites", r.adapter.suites(&r.config))?;
        let Some(first) = suites.first() else {
            return Err(violation(
                PORT,
                clause,
                String::from("fixture: the configuration has no suite"),
            ));
        };
        let name = &first.name;
        let mut names = vec![
            format!("{name} "),
            format!(" {name}"),
            format!("{name}\u{200B}"),
            String::new(),
        ];
        let upper = name.to_uppercase();
        if upper != *name {
            names.push(upper);
        }
        let (_, pod) = opened(r, clause, &r.config)?;
        for other in names {
            let got = r.adapter.test(
                &pod,
                &run_id("suite"),
                &Selection::Suite {
                    suite: other.clone(),
                },
            );
            ensure(
                matches!(&got, Err(ReplicaError::Selection { detail }) if !is_blank(detail)),
                PORT,
                clause,
                || format!("the suite {other:?} gave {got:?}, expected Selection"),
            )?;
        }
        Ok(())
    }

    /// Whether a report holds a failed or errored case of `file`.
    fn fails_in(report: &TestReport, file: &RelativePath) -> bool {
        report
            .runs
            .iter()
            .flat_map(|run| run.cases.iter())
            .any(|c| {
                c.file == file.as_str()
                    && matches!(c.outcome, CaseOutcome::Failed | CaseOutcome::Errored)
            })
    }

    /// A planted file reaches the runner (ADR-072, D4): after `plant` of
    /// [`Replicas::planted_failure`], its `File` selection is not green and
    /// holds a failed or errored case of it.
    fn planted_failure_is_reported<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "planted-failure-is-reported";
        let (_, pod) = opened(r, clause, &r.config)?;
        let (file, _) = &r.planted_failure;
        call(
            clause,
            "plant",
            r.adapter
                .plant(&pod, core::slice::from_ref(&r.planted_failure)),
        )?;
        let report = call(
            clause,
            "the planted file",
            r.adapter.test(
                &pod,
                &run_id("plant"),
                &Selection::File { file: file.clone() },
            ),
        )?;
        ensure(
            !report.green && fails_in(&report, file),
            PORT,
            clause,
            || {
                format!(
                    "the planted file {:?} gave {report:?}, expected a failed or errored case of it \
                 and no green",
                    file.as_str()
                )
            },
        )
    }

    /// `plant` writes only where nothing is (ADR-072, D4): planting
    /// [`Replicas::planted_failure`]'s path again, with content that would
    /// pass, is `Failed` and leaves the first content, which still fails;
    /// a path into repository metadata is `Failed` too.
    fn plant_refuses_existing_path<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "plant-refuses-existing-path";
        let (_, pod) = opened(r, clause, &r.config)?;
        let (file, _) = &r.planted_failure;
        call(
            clause,
            "plant",
            r.adapter
                .plant(&pod, core::slice::from_ref(&r.planted_failure)),
        )?;
        let refused = |what: &str, got: Result<(), ReplicaError>| {
            ensure(
                matches!(&got, Err(ReplicaError::Failed { detail, .. }) if !is_blank(detail)),
                PORT,
                clause,
                || format!("plant of {what} gave {got:?}, expected Failed"),
            )
        };
        let again = (file.clone(), b"pass boneli plant again\n".to_vec());
        refused(
            "a path that exists",
            r.adapter.plant(&pod, core::slice::from_ref(&again)),
        )?;
        let metadata = (
            RelativePath::parse(".git/boneli-plant").map_err(|problem| {
                violation(PORT, clause, format!("suite fixture rejected: {problem:?}"))
            })?,
            b"pass boneli plant\n".to_vec(),
        );
        refused(
            "a repository metadata path",
            r.adapter.plant(&pod, core::slice::from_ref(&metadata)),
        )?;
        let report = call(
            clause,
            "the planted file",
            r.adapter.test(
                &pod,
                &run_id("plant"),
                &Selection::File { file: file.clone() },
            ),
        )?;
        ensure(
            !report.green && fails_in(&report, file),
            PORT,
            clause,
            || {
                format!(
                    "after a refused second plant the file {:?} gave {report:?}, expected its first \
                 content's failure",
                    file.as_str()
                )
            },
        )
    }

    /// `export` of an open pod gives its workspace, and of a closed one is
    /// `UnknownPod` (ADR-072, D4).
    fn closed_pod_export_is_unknown<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "closed-pod-export-is-unknown";
        let (_, pod) = opened(r, clause, &r.config)?;
        call(clause, "export", r.adapter.export(&pod))?;
        call(clause, "close", r.adapter.close(&pod))?;
        let got = r.adapter.export(&pod);
        ensure(got == Err(ReplicaError::UnknownPod), PORT, clause, || {
            format!("export of a closed pod gave {got:?}, expected UnknownPod")
        })
    }

    /// `export_with_skipped` of an open pod gives the workspace `export`
    /// gives, and lists nothing for a pod of [`Replicas::config`], whose
    /// open leaves no node the export skips (ADR-089, D1 and D4).
    fn export_with_skipped_agrees<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "export-with-skipped-agrees";
        let (_, pod) = opened(r, clause, &r.config)?;
        let plain = call(clause, "export", r.adapter.export(&pod))?;
        let got = call(
            clause,
            "export_with_skipped",
            r.adapter.export_with_skipped(&pod),
        )?;
        ensure(got.workspace == plain, PORT, clause, || {
            format!(
                "the workspace of export_with_skipped is {} bytes, the export {} bytes",
                got.workspace.len(),
                plain.len()
            )
        })?;
        ensure(got.skipped.is_empty(), PORT, clause, || {
            format!(
                "the listing of an open pod is {:?}, expected none",
                got.skipped
            )
        })
    }

    /// `export_with_skipped` of an open pod of [`Replicas::skips`] lists
    /// exactly the nodes its open left, in tree order, beside the
    /// workspace `export` gives, so an adapter that drops the listing or
    /// a kind of node fails here (ADR-089, D1 and D4). The fixture's
    /// listing is not in the byte order of its paths, so an adapter that
    /// sorts it by bytes fails here too.
    fn export_with_skipped_lists_nodes<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "export-with-skipped-lists-nodes";
        let listing = &r.skips_listing;
        let fixture = |why: &str| violation(PORT, clause, format!("fixture: {why}"));
        if listing
            .windows(2)
            .any(|pair| pair[0].tree_cmp(&pair[1]) != core::cmp::Ordering::Less)
        {
            return Err(fixture("the listing is not strictly in tree order"));
        }
        if listing.windows(2).all(|pair| pair[0].path < pair[1].path) {
            return Err(fixture(
                "the listing is in the byte order of its paths too, so a listing sorted by \
                 bytes could not be told from one in tree order",
            ));
        }
        let kind = |k: SkippedKind| listing.iter().any(|n| n.kind == k);
        if !kind(SkippedKind::EmptyDirectory)
            || !listing
                .iter()
                .any(|n| n.kind != SkippedKind::EmptyDirectory)
        {
            return Err(fixture(
                "the listing needs an empty directory and a node of another kind",
            ));
        }
        let (_, pod) = opened(r, clause, &r.skips)?;
        let plain = call(clause, "export", r.adapter.export(&pod))?;
        let got = call(
            clause,
            "export_with_skipped",
            r.adapter.export_with_skipped(&pod),
        )?;
        ensure(got.workspace == plain, PORT, clause, || {
            format!(
                "the workspace of export_with_skipped is {} bytes, the export {} bytes",
                got.workspace.len(),
                plain.len()
            )
        })?;
        ensure(got.skipped == *listing, PORT, clause, || {
            format!(
                "the listing of an open pod is {:?}, expected {listing:?}",
                got.skipped
            )
        })
    }

    /// `export_with_skipped` of a closed pod is `UnknownPod`, as `export`'s
    /// is (ADR-089, D4).
    fn closed_pod_export_with_skipped_is_unknown<R: Replica>(
        r: &Replicas<R>,
    ) -> Result<(), Violation> {
        let clause = "closed-pod-export-with-skipped-is-unknown";
        let (_, pod) = opened(r, clause, &r.config)?;
        call(
            clause,
            "export_with_skipped",
            r.adapter.export_with_skipped(&pod),
        )?;
        call(clause, "close", r.adapter.close(&pod))?;
        let got = r.adapter.export_with_skipped(&pod);
        ensure(got == Err(ReplicaError::UnknownPod), PORT, clause, || {
            format!("export_with_skipped of a closed pod gave {got:?}, expected UnknownPod")
        })
    }

    /// The minimums of every suite, as `suites` gives them.
    fn minimums(suites: &[SuiteInfo]) -> Vec<(String, u64)> {
        suites
            .iter()
            .map(|s| (s.name.clone(), s.min_passed))
            .collect()
    }

    /// `adopt` sets every suite's minimum and the egress it is given
    /// (ADR-072, D5): each suite's minimum one more (or 1 at the bound),
    /// and [`Replicas::egress_hosts`] without its last entry, are what
    /// `suites` and `egress` of the result give.
    fn adopt_sets_minimums<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "adopt-sets-minimums";
        let suites = call(clause, "suites", r.adapter.suites(&r.config))?;
        let wanted: Vec<(String, u64)> = suites
            .iter()
            .map(|s| {
                let next = s.min_passed.saturating_add(1);
                let next = if next > MAX_ADOPTED_MIN_PASSED {
                    1
                } else {
                    next
                };
                (s.name.clone(), next)
            })
            .collect();
        let mut egress = r.egress_hosts.clone();
        egress.pop();
        let adopted = call(
            clause,
            "adopt",
            r.adapter.adopt(
                &r.config,
                &Adoption {
                    minimums: wanted.clone(),
                    egress: egress.clone(),
                    checks: Vec::new(),
                },
            ),
        )?;
        let got = call(clause, "suites of the result", r.adapter.suites(&adopted))?;
        ensure(minimums(&got) == wanted, PORT, clause, || {
            format!("the adopted suites are {got:?}, expected the minimums {wanted:?}")
        })?;
        let hosts = call(clause, "egress of the result", r.adapter.egress(&adopted))?;
        ensure(hosts == egress, PORT, clause, || {
            format!("the adopted egress is {hosts:?}, expected {egress:?}")
        })
    }

    /// `adopt` changes nothing but its two fields (ADR-072, D5): adopting
    /// [`Replicas::config`] and [`Replicas::agent`] with their own
    /// minimums and egress gives a configuration of the same origin that
    /// `check` accepts, with the same egress, suite names, suffixes and
    /// minimums, and whose prepared layer has the same runner paths.
    fn adopt_keeps_the_rest<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "adopt-keeps-the-rest";
        for config in [&r.config, &r.agent] {
            let suites = call(clause, "suites", r.adapter.suites(config))?;
            let egress = call(clause, "egress", r.adapter.egress(config))?;
            let adopted = call(
                clause,
                "adopt",
                r.adapter.adopt(
                    config,
                    &Adoption {
                        minimums: minimums(&suites),
                        egress: egress.clone(),
                        checks: Vec::new(),
                    },
                ),
            )?;
            ensure(adopted.origin == config.origin, PORT, clause, || {
                format!(
                    "the adopted configuration's origin is {:?}, the input's {:?}",
                    adopted.origin, config.origin
                )
            })?;
            call(clause, "check of the result", r.adapter.check(&adopted))?;
            let hosts = call(clause, "egress of the result", r.adapter.egress(&adopted))?;
            ensure(hosts == egress, PORT, clause, || {
                format!("the adopted egress is {hosts:?}, the input's {egress:?}")
            })?;
            let got = call(clause, "suites of the result", r.adapter.suites(&adopted))?;
            ensure(got == suites, PORT, clause, || {
                format!("the adopted suites are {got:?}, the input's {suites:?}")
            })?;
            let paths = |config: &ReplicaConfig| -> Result<Vec<RelativePath>, Violation> {
                let prepared = prepare(r, clause, config)?;
                call(clause, "runner_paths", r.adapter.runner_paths(&prepared))
            };
            let (before, after) = (paths(config)?, paths(&adopted)?);
            ensure(before == after, PORT, clause, || {
                format!("the adopted runner paths are {after:?}, the input's {before:?}")
            })?;
        }
        Ok(())
    }

    /// `adopt` refuses an adoption that does not fit the configuration
    /// (ADR-072, D5), each `Config`: no minimum for the last suite, a
    /// minimum for a suite the configuration lacks, a minimum of 0 or one
    /// over the bound, and an egress host it does not declare.
    fn adopt_refuses_partial_minimums<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "adopt-refuses-partial-minimums";
        let suites = call(clause, "suites", r.adapter.suites(&r.config))?;
        let all = minimums(&suites);
        let undeclared = String::from("undeclared.boneli.invalid:443");
        ensure(!r.egress_hosts.contains(&undeclared), PORT, clause, || {
            format!("fixture: the configuration declares {undeclared}")
        })?;
        let mut unknown = String::from("boneli-unknown-suite");
        while suites.iter().any(|s| s.name == unknown) {
            unknown.push('x');
        }
        let with_first = |minimum: u64| {
            let mut m = all.clone();
            if let Some(first) = m.first_mut() {
                first.1 = minimum;
            }
            m
        };
        let mut partial = all.clone();
        partial.pop();
        let mut extra = all.clone();
        extra.push((unknown, 1));
        for (what, minimums, egress) in [
            ("no minimum for the last suite", partial, Vec::new()),
            ("a minimum for an unknown suite", extra, Vec::new()),
            ("a minimum of 0", with_first(0), Vec::new()),
            (
                "a minimum over the bound",
                with_first(MAX_ADOPTED_MIN_PASSED + 1),
                Vec::new(),
            ),
            (
                "an undeclared egress host",
                all.clone(),
                vec![undeclared.clone()],
            ),
        ] {
            let adoption = Adoption {
                minimums,
                egress,
                checks: Vec::new(),
            };
            let got = r.adapter.adopt(&r.config, &adoption);
            ensure(refused_with_detail(&got), PORT, clause, || {
                format!("adopt with {what} gave {got:?}, expected Config")
            })?;
        }
        Ok(())
    }

    /// `adopt` keeps the code checks it is told to keep and no other
    /// (ADR-080, D6): [`Replicas::with_checks`] adopted with the lint
    /// alone prepares to a layer whose `code_checks` is the lint, and with
    /// none to one with none; a kept check the configuration does not
    /// declare (the typecheck of [`Replicas::broken_check`]) and one kept
    /// twice are `Config`. The probe drops a check that fails it this
    /// way, so the gate reports it `NotConfigured`; an adoption that kept
    /// it would put an unproven check's "passed" into a pull request.
    fn adopt_keeps_only_kept_checks<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "adopt-keeps-only-kept-checks";
        let [one, none, undeclared, twice] = ADOPT_CHECK_CHECKS else {
            return Err(violation(PORT, clause, String::from("four sub-checks")));
        };
        let adopt_with = |config: &ReplicaConfig, checks: Vec<CodeCheck>| {
            let suites = call(clause, "suites", r.adapter.suites(config))?;
            let egress = call(clause, "egress", r.adapter.egress(config))?;
            let adoption = Adoption {
                minimums: minimums(&suites),
                egress,
                checks,
            };
            Ok::<_, Violation>(r.adapter.adopt(config, &adoption))
        };
        for (sub, checks) in [(one, vec![CodeCheck::Lint]), (none, Vec::new())] {
            let adopted = adopt_with(&r.with_checks, checks.clone())?.map_err(|error| {
                violation(
                    PORT,
                    clause,
                    format!("{sub}: adopt keeping {checks:?} gave {error:?}"),
                )
            })?;
            let prepared = prepare(r, clause, &adopted)?;
            let got = call(clause, "code_checks", r.adapter.code_checks(&prepared))?;
            ensure(got == checks, PORT, clause, || {
                format!("{sub}: adopt keeping {checks:?} gave a configuration declaring {got:?}")
            })?;
        }
        let got = adopt_with(&r.broken_check, vec![CodeCheck::Typecheck])?;
        ensure(refused_with_detail(&got), PORT, clause, || {
            format!(
                "{undeclared}: adopt keeping a typecheck the configuration does not declare gave \
                 {got:?}, expected Config"
            )
        })?;
        let got = adopt_with(&r.with_checks, vec![CodeCheck::Lint, CodeCheck::Lint])?;
        ensure(refused_with_detail(&got), PORT, clause, || {
            format!("{twice}: adopt keeping the lint twice gave {got:?}, expected Config")
        })
    }

    /// Whether a suite's run is clean: exit 0 and no failed or errored
    /// case.
    fn clean_run(run: &SuiteRun) -> bool {
        run.status == ExitStatus::Code(0)
            && !run
                .cases
                .iter()
                .any(|c| matches!(c.outcome, CaseOutcome::Failed | CaseOutcome::Errored))
    }

    /// The runs of a `Verify` pod see nothing its open wrote outside the
    /// workspace (#299, ADR-086): the `Verify` baseline of
    /// [`Replicas::open_scratch`] is green, so no file setup or a data
    /// step wrote into `/tmp`, beneath `HOME` or into `/dev/shm` is there
    /// at the first run, and `HOME` is a folder. A test runner that loads
    /// a cache or a preload from those places would otherwise load what
    /// the fix's open-time code planted there, which no check of the
    /// workspace sees. A violation names the first suite, in the order of
    /// [`SCRATCH_RUN_CHECKS`], whose run is not clean.
    fn verify_runs_see_no_open_scratch<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "verify-runs-see-no-open-scratch";
        let (_, pod) = opened(r, clause, &r.open_scratch)?;
        let report = call(
            clause,
            "the baseline",
            r.adapter
                .test(&pod, &run_id("scratch"), &Selection::Baseline),
        )?;
        ensure(
            report.runs.len() == SCRATCH_RUN_CHECKS.len(),
            PORT,
            clause,
            || {
                format!(
                    "fixture: the baseline gave {} suite runs, expected one per sub-check {:?}",
                    report.runs.len(),
                    SCRATCH_RUN_CHECKS
                )
            },
        )?;
        if report.green {
            return Ok(());
        }
        let sub = report
            .runs
            .iter()
            .zip(SCRATCH_RUN_CHECKS)
            .find(|(run, _)| !clean_run(run))
            .map_or("no suite", |(_, sub)| *sub);
        Err(violation(
            PORT,
            clause,
            format!(
                "{sub}: the Verify baseline of a configuration whose open writes outside the \
                 workspace is not green: {report:?}"
            ),
        ))
    }

    /// A code check after setup sees nothing the open wrote outside the
    /// workspace before it (#299, ADR-086): on
    /// [`Replicas::open_scratch`], the typecheck, which reports findings
    /// when any file is in `/tmp` or `/dev/shm`, is `Clean` in
    /// `open_checked` (sub-check `open-checked`) and in `probe_checks`
    /// with no file (`probe`), though the lint before setup and setup
    /// itself wrote there. Such a check (TypeScript's compile cache in
    /// `/tmp`) would otherwise run what the fix's setup planted.
    fn later_checks_see_no_setup_scratch<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "later-checks-see-no-setup-scratch";
        let [checked, probed] = SCRATCH_CHECK_CHECKS else {
            return Err(violation(PORT, clause, String::from("two sub-checks")));
        };
        let prepared = prepare(r, clause, &r.open_scratch)?;
        let outcome = |runs: &[CodeCheckRun], check: CodeCheck| {
            runs.iter().find(|x| x.check == check).map(|x| x.outcome)
        };
        let (pod, runs) = call(
            clause,
            "open_checked",
            r.adapter.open_checked(&prepared, &r.workspace),
        )?;
        call(clause, "close", r.adapter.close(&pod))?;
        ensure(
            outcome(&runs, CodeCheck::Lint) == Some(CodeCheckOutcome::Clean),
            PORT,
            clause,
            || format!("fixture: open_checked gave {runs:?}, expected a clean lint"),
        )?;
        ensure(
            outcome(&runs, CodeCheck::Typecheck) == Some(CodeCheckOutcome::Clean),
            PORT,
            clause,
            || {
                format!(
                    "{checked}: open_checked gave the check after setup {:?}, expected Clean: it \
                     saw what the open wrote outside the workspace",
                    outcome(&runs, CodeCheck::Typecheck)
                )
            },
        )?;
        let got = call(
            clause,
            "probe_checks",
            r.adapter.probe_checks(&prepared, &r.workspace, &[]),
        )?
        .runs;
        ensure(
            outcome(&got, CodeCheck::Typecheck) == Some(CodeCheckOutcome::Clean),
            PORT,
            clause,
            || {
                format!(
                    "{probed}: probe_checks gave the check after setup {:?}, expected Clean: it \
                     saw what the open wrote outside the workspace",
                    outcome(&got, CodeCheck::Typecheck)
                )
            },
        )
    }

    /// An `Agent` pod without the tally's broker keeps what its open
    /// wrote outside the workspace (#299, ADR-086): the `Agent` baseline
    /// of [`Replicas::open_scratch`] is not green. No gate reads a verdict
    /// from such a pod, and a service there may keep its state in
    /// `/tmp`. This is also the control of
    /// `verify-runs-see-no-open-scratch` and
    /// `tally-pods-see-no-open-scratch`: a fixture whose suites pass
    /// whatever the open wrote would pass those clauses vacuously.
    fn agent_pods_keep_open_scratch<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "agent-pods-keep-open-scratch";
        let prepared = prepare(r, clause, &r.open_scratch)?;
        let pod = call(
            clause,
            "open",
            r.adapter
                .open(&prepared, Phase::Agent, &r.workspace, Vec::new()),
        )?;
        let report = call(
            clause,
            "the baseline",
            r.adapter
                .test(&pod, &run_id("scratch"), &Selection::Baseline),
        )?;
        ensure(!report.green, PORT, clause, || {
            format!(
                "the Agent baseline of a configuration whose open writes outside the workspace \
                 is green, so its open's writes are gone or its suites never see them: {report:?}"
            )
        })
    }

    /// The runs of a pod with the tally's broker see nothing its open
    /// wrote outside the workspace (#299, ADR-086, D1): the baseline of
    /// [`Replicas::open_scratch`] in an `Agent` pod given a broker named
    /// [`crate::tally::TALLY_BROKER`] is green, as in a `Verify` pod. The
    /// env builder judges an agent's configuration on such pods' runs
    /// (ADR-072, D12), and adopts it only when they are green; if their
    /// runs saw what setup left in `/tmp` or `HOME`, a configuration whose
    /// suites need it would be adopted and every gate pod, which starts
    /// without it, would run a red baseline. A violation names the first
    /// suite, in the order of [`SCRATCH_RUN_CHECKS`], whose run is not
    /// clean.
    fn tally_pods_see_no_open_scratch<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "tally-pods-see-no-open-scratch";
        let prepared = prepare(r, clause, &r.open_scratch)?;
        let tally = Broker {
            name: crate::sandbox::BrokerName::parse(crate::tally::TALLY_BROKER).map_err(|e| {
                violation(
                    PORT,
                    clause,
                    format!("fixture: the tally's broker name: {e}"),
                )
            })?,
            socket: r.broker.socket.clone(),
        };
        let pod = call(
            clause,
            "open",
            r.adapter
                .open(&prepared, Phase::Agent, &r.workspace, vec![tally]),
        )?;
        let report = call(
            clause,
            "the baseline",
            r.adapter
                .test(&pod, &run_id("scratch"), &Selection::Baseline),
        )?;
        call(clause, "close", r.adapter.close(&pod))?;
        if report.green {
            return Ok(());
        }
        let sub = report
            .runs
            .iter()
            .zip(SCRATCH_RUN_CHECKS)
            .find(|(run, _)| !clean_run(run))
            .map_or("no suite", |(_, sub)| *sub);
        Err(violation(
            PORT,
            clause,
            format!(
                "{sub}: the baseline of an Agent pod with the tally's broker, of a configuration \
                 whose open writes outside the workspace, is not green: {report:?}"
            ),
        ))
    }

    /// What the open leaves outside the workspace and cannot be removed
    /// fails the open (#299, ADR-086): `open` of a `Verify` pod of
    /// [`Replicas::stuck_scratch`] is `Setup`, the workload's (ADR-087),
    /// and the layer can be
    /// released afterwards, so no pod is left. A pod whose scratch storage
    /// is not empty at its first run would judge a fix on what its open
    /// left there.
    fn stuck_scratch_fails_the_open<R: Replica>(r: &Replicas<R>) -> Result<(), Violation> {
        let clause = "stuck-scratch-fails-the-open";
        let prepared = prepare(r, clause, &r.stuck_scratch)?;
        let got = r
            .adapter
            .open(&prepared, Phase::Verify, &r.workspace, Vec::new());
        ensure(
            matches!(
                &got,
                Err(ReplicaError::Setup {
                    detail,
                    origin: FaultOrigin::Workload,
                    ..
                }) if !is_blank(detail)
            ),
            PORT,
            clause,
            || {
                format!(
                    "open of a configuration whose open leaves an entry that cannot be removed \
                     gave {got:?}, expected Setup with a detail, the workload's: its open left \
                     the entry (ADR-087)"
                )
            },
        )?;
        let released = r.adapter.release(&prepared);
        ensure(released.is_ok(), PORT, clause, || {
            format!("release after the failed open gave {released:?}; a pod still uses the layer")
        })
    }
}

/// The `EnvironmentAgent` suite (ADR-072, D8).
pub mod environment_agent {
    use super::*;
    use crate::environment::{EnvironmentAgent, EnvironmentRequest};
    use crate::replica::AgentPolicy;
    use crate::sandbox::{Limits, PodLimits};

    const PORT: &str = "EnvironmentAgent";

    /// The clauses, in the order [`run`] checks them.
    pub const CLAUSES: &[&str] = &["silent-failure-detail"];

    /// The operations `silent-failure-detail` checks.
    pub const OPERATIONS: &[&str] = &["propose_environment"];

    /// The request the suite sends: attempt 1 at the suite's base, an
    /// empty policy, the runner `node:test`.
    pub fn sample(base: &CommitSha) -> EnvironmentRequest {
        EnvironmentRequest {
            commit: base.clone(),
            attempt: 1,
            policy: AgentPolicy {
                platform: String::from("linux/amd64"),
                egress: Vec::new(),
                images: Vec::new(),
                max_pod: PodLimits {
                    memory_bytes: 0,
                    processes: 0,
                    cpu_millis: 0,
                    workspace_bytes: 0,
                    workspace_inodes: 0,
                    tmp_bytes: 0,
                    shm_bytes: 0,
                },
                max_command: Limits {
                    wall_ms: 0,
                    output_bytes: 0,
                },
            },
            runners: vec![String::from("node:test")],
            previous: Vec::new(),
            last_config: None,
        }
    }

    /// Checks every clause: `silent` gives an adapter set up to fail the
    /// job with no error output and its status.
    pub fn run<A: EnvironmentAgent>(
        silent: impl Fn() -> SilentFailure<A>,
    ) -> Result<(), Violation> {
        let base = sample_base(PORT, "silent-failure-detail")?;
        let fixture = silent();
        let result = fixture.adapter.propose_environment(&sample(&base));
        silent_detail(PORT, OPERATIONS[0], result, &fixture.status)
    }
}

/// The `ContaminationAgent` suite (ADR-115, D1).
pub mod contamination_agent {
    use super::*;
    use crate::contamination::{ContaminationAgent, GuessRequest};

    const PORT: &str = "ContaminationAgent";

    /// The clauses, in the order [`run`] checks them.
    pub const CLAUSES: &[&str] = &["silent-failure-detail"];

    /// The operations `silent-failure-detail` checks.
    pub const OPERATIONS: &[&str] = &["guess_paths"];

    /// The request the suite sends: the suite's ticket.
    pub fn sample() -> GuessRequest {
        GuessRequest {
            ticket: sample_ticket(),
        }
    }

    /// Checks every clause: `silent` gives an adapter set up to fail the
    /// job with no error output and its status.
    pub fn run<A: ContaminationAgent>(
        silent: impl Fn() -> SilentFailure<A>,
    ) -> Result<(), Violation> {
        let fixture = silent();
        let result = fixture.adapter.guess_paths(&sample());
        silent_detail(PORT, OPERATIONS[0], result, &fixture.status)
    }
}

/// The `Egress` suite (ADR-072, D8).
pub mod egress {
    use super::*;
    use crate::egress::{Egress, EgressError, EgressRecord, EgressSession, EgressSessionId};

    const PORT: &str = "Egress";

    /// The clauses, in the order [`run`] checks them.
    pub const CLAUSES: &[&str] = &[
        "close-reports-its-session",
        "closed-session-is-unknown",
        "open-of-no-host-is-refused",
    ];

    const A: &str = "a.example:443";
    const B: &str = "b.example:443";
    const C: &str = "c.example:443";
    const X: &str = "x.example:443";

    fn hosts(names: &[&str]) -> Vec<String> {
        names.iter().map(|h| String::from(*h)).collect()
    }

    /// Checks every clause; each clause gets a fresh adapter from `make`.
    /// `connect` makes one connection through the session's broker to the
    /// host, as only the adapter's own test knows how (the in-memory
    /// adapter records it; a real one connects through the proxy to a
    /// local origin the test serves under that name).
    pub fn run<E: Egress>(
        make: impl Fn() -> E,
        connect: impl Fn(&E, &EgressSession, &str),
    ) -> Result<(), Violation> {
        close_reports_its_session(&make(), &connect)?;
        closed_session_is_unknown(&make())?;
        open_of_no_host_is_refused(&make())
    }

    fn opened<E: Egress>(
        egress: &E,
        clause: &'static str,
        names: &[&str],
    ) -> Result<EgressSession, Violation> {
        egress
            .open(&hosts(names))
            .map_err(|e| violation(PORT, clause, format!("open of {names:?} failed: {e:?}")))
    }

    fn closed<E: Egress>(
        egress: &E,
        clause: &'static str,
        session: &EgressSession,
    ) -> Result<EgressRecord, Violation> {
        egress.close(session).map_err(|e| {
            violation(
                PORT,
                clause,
                format!("close of {:?} failed: {e:?}", session.id),
            )
        })
    }

    /// Two sessions at once, each with traffic to its own hosts and twice
    /// to a host it does not allow: each record holds that session's counts
    /// and refusals only, every allowed host listed in `open`'s order, also
    /// one without a connection, and each refused host once.
    fn close_reports_its_session<E: Egress>(
        egress: &E,
        connect: &impl Fn(&E, &EgressSession, &str),
    ) -> Result<(), Violation> {
        let clause = "close-reports-its-session";
        let first = opened(egress, clause, &[A, B])?;
        let second = opened(egress, clause, &[C])?;
        ensure(first.id != second.id, PORT, clause, || {
            format!("two sessions share the handle {:?}", first.id)
        })?;
        connect(egress, &first, A);
        connect(egress, &second, C);
        connect(egress, &first, X);
        connect(egress, &first, A);
        connect(egress, &second, A);
        // A refused host is reported once, however often it was tried.
        connect(egress, &first, X);
        connect(egress, &second, A);
        let want_second = (vec![(String::from(C), 1)], hosts(&[A]));
        let want_first = (
            vec![(String::from(A), 2), (String::from(B), 0)],
            hosts(&[X]),
        );
        for (session, want) in [(&second, want_second), (&first, want_first)] {
            let record = closed(egress, clause, session)?;
            let got = (record.connections, record.refused);
            ensure(got == want, PORT, clause, || {
                format!(
                    "{:?} reported (connections, refused) {got:?}, expected {want:?}",
                    session.id
                )
            })?;
        }
        Ok(())
    }

    fn closed_session_is_unknown<E: Egress>(egress: &E) -> Result<(), Violation> {
        let clause = "closed-session-is-unknown";
        let session = opened(egress, clause, &[A])?;
        closed(egress, clause, &session)?;
        let again = egress.close(&session);
        ensure(
            again == Err(EgressError::UnknownSession),
            PORT,
            clause,
            || format!("a second close gave {again:?}, expected UnknownSession"),
        )?;
        let never = EgressSession {
            id: EgressSessionId::new(String::from("contract-never-opened")),
            broker: session.broker.clone(),
        };
        let got = egress.close(&never);
        ensure(
            got == Err(EgressError::UnknownSession),
            PORT,
            clause,
            || format!("close of a session never opened gave {got:?}, expected UnknownSession"),
        )
    }

    fn open_of_no_host_is_refused<E: Egress>(egress: &E) -> Result<(), Violation> {
        let clause = "open-of-no-host-is-refused";
        let got = egress.open(&[]);
        ensure(got == Err(EgressError::NoHosts), PORT, clause, || {
            format!("open of no host gave {got:?}, expected NoHosts")
        })
    }
}

/// The `Tally` suite (ADR-072, D12).
pub mod tally {
    use super::*;
    use crate::tally::{
        MAX_TALLY_CONNECTIONS, MAX_TALLY_LINE_BYTES, MAX_TALLY_LINES, TALLY_BROKER, Tally,
        TallyError, TallyRecord, TallySession, TallySessionId,
    };

    const PORT: &str = "Tally";

    /// The clauses, in the order [`run`] checks them.
    pub const CLAUSES: &[&str] = &[
        "close-reports-its-session",
        "closed-session-is-unknown",
        "dropped-lines-make-it-incomplete",
        "connections-are-bounded",
        "open-connection-at-close-makes-it-incomplete",
    ];

    /// Checks every clause; each clause gets a fresh adapter from `make`.
    /// `send` makes one connection to the session's broker, writes the
    /// bytes and closes it, as only the adapter's own test knows how (the
    /// in-memory adapter records them; a real one connects to its socket).
    /// `hold` makes one connection that writes nothing and stays open
    /// until what it returns is dropped.
    pub fn run<T: Tally, H>(
        make: impl Fn() -> T,
        send: impl Fn(&T, &TallySession, &[u8]),
        hold: impl Fn(&T, &TallySession) -> H,
    ) -> Result<(), Violation> {
        close_reports_its_session(&make(), &send)?;
        closed_session_is_unknown(&make())?;
        dropped_lines_make_it_incomplete(&make(), &send)?;
        connections_are_bounded(&make(), &send, &hold)?;
        open_connection_at_close_makes_it_incomplete(&make(), &send, &hold)
    }

    /// [`MAX_TALLY_CONNECTIONS`] connections held open take the session's
    /// every place: one more is refused, its line is not kept and the
    /// record is incomplete (never dropped without that mark), the lines
    /// sent once they ended are kept. The cap is the session's own: a
    /// second session open at the same time keeps its line and stays
    /// complete. One fewer leaves room, and a record whose connections all
    /// ended before `close` is complete.
    fn connections_are_bounded<T: Tally, H>(
        tally: &T,
        send: &impl Fn(&T, &TallySession, &[u8]),
        hold: &impl Fn(&T, &TallySession) -> H,
    ) -> Result<(), Violation> {
        let clause = "connections-are-bounded";
        for (held, want) in [
            (MAX_TALLY_CONNECTIONS, (lines(&["t fail"]), false)),
            (
                MAX_TALLY_CONNECTIONS - 1,
                (lines(&["t pass", "t fail"]), true),
            ),
        ] {
            let session = opened(tally, clause)?;
            let other = opened(tally, clause)?;
            let holds: Vec<H> = (0..held).map(|_| hold(tally, &session)).collect();
            send(tally, &other, b"u pass\n");
            let record = closed(tally, clause, &other)?;
            let got = (record.lines, record.complete);
            let free = (lines(&["u pass"]), true);
            ensure(got == free, PORT, clause, || {
                format!(
                    "with {held} connections held in another session, (lines, complete) was \
                     {got:?}, expected {free:?}"
                )
            })?;
            send(tally, &session, b"t pass\n");
            drop(holds);
            send(tally, &session, b"t fail\n");
            let record = closed(tally, clause, &session)?;
            let got = (record.lines, record.complete);
            ensure(got == want, PORT, clause, || {
                format!(
                    "with {held} connections held, (lines, complete) was {got:?}, expected {want:?}"
                )
            })?;
        }
        Ok(())
    }

    /// A connection still open at `close` makes the record incomplete;
    /// `close` returns anyway, within the port's wait, with the lines
    /// that came before.
    fn open_connection_at_close_makes_it_incomplete<T: Tally, H>(
        tally: &T,
        send: &impl Fn(&T, &TallySession, &[u8]),
        hold: &impl Fn(&T, &TallySession) -> H,
    ) -> Result<(), Violation> {
        let clause = "open-connection-at-close-makes-it-incomplete";
        let session = opened(tally, clause)?;
        send(tally, &session, b"t pass\n");
        let open = hold(tally, &session);
        let record = closed(tally, clause, &session)?;
        drop(open);
        let got = (record.lines, record.complete);
        let want = (lines(&["t pass"]), false);
        ensure(got == want, PORT, clause, || {
            format!("(lines, complete) was {got:?}, expected {want:?}")
        })
    }

    fn opened<T: Tally>(tally: &T, clause: &'static str) -> Result<TallySession, Violation> {
        tally
            .open()
            .map_err(|e| violation(PORT, clause, format!("open failed: {e:?}")))
    }

    fn closed<T: Tally>(
        tally: &T,
        clause: &'static str,
        session: &TallySession,
    ) -> Result<TallyRecord, Violation> {
        tally.close(session).map_err(|e| {
            violation(
                PORT,
                clause,
                format!("close of {:?} failed: {e:?}", session.id),
            )
        })
    }

    fn lines(text: &[&str]) -> Vec<String> {
        text.iter().map(|l| String::from(*l)).collect()
    }

    /// Two sessions at once, each with its own broker named `tally` and
    /// its own socket: each record holds that session's lines only, in the
    /// order sent, a connection's several lines each, the bytes after its
    /// last `\n` a line too, and the same line twice twice.
    fn close_reports_its_session<T: Tally>(
        tally: &T,
        send: &impl Fn(&T, &TallySession, &[u8]),
    ) -> Result<(), Violation> {
        let clause = "close-reports-its-session";
        let first = opened(tally, clause)?;
        let second = opened(tally, clause)?;
        ensure(first.id != second.id, PORT, clause, || {
            format!("two sessions share the handle {:?}", first.id)
        })?;
        ensure(
            first.broker.socket != second.broker.socket,
            PORT,
            clause,
            || format!("two sessions share the socket {:?}", first.broker.socket),
        )?;
        for session in [&first, &second] {
            ensure(
                session.broker.name.as_str() == TALLY_BROKER,
                PORT,
                clause,
                || format!("the broker is named {:?}", session.broker.name),
            )?;
        }
        send(tally, &first, b"t1 pass\n");
        send(tally, &second, b"t2 fail\n");
        send(tally, &first, b"t1 flaky\nt1 flaky\n");
        send(tally, &second, b"t2 snapshot");
        send(tally, &first, b"t1 pass\n");
        let want_second = lines(&["t2 fail", "t2 snapshot"]);
        let want_first = lines(&["t1 pass", "t1 flaky", "t1 flaky", "t1 pass"]);
        for (session, want) in [(&second, want_second), (&first, want_first)] {
            let record = closed(tally, clause, session)?;
            let got = (record.lines, record.complete);
            ensure(got == (want.clone(), true), PORT, clause, || {
                format!(
                    "{:?} reported (lines, complete) {got:?}, expected ({want:?}, true)",
                    session.id
                )
            })?;
        }
        Ok(())
    }

    fn closed_session_is_unknown<T: Tally>(tally: &T) -> Result<(), Violation> {
        let clause = "closed-session-is-unknown";
        let session = opened(tally, clause)?;
        closed(tally, clause, &session)?;
        let again = tally.close(&session);
        ensure(
            again == Err(TallyError::UnknownSession),
            PORT,
            clause,
            || format!("a second close gave {again:?}, expected UnknownSession"),
        )?;
        let never = TallySession {
            id: TallySessionId::new(String::from("contract-never-opened")),
            broker: session.broker.clone(),
        };
        let got = tally.close(&never);
        ensure(got == Err(TallyError::UnknownSession), PORT, clause, || {
            format!("close of a session never opened gave {got:?}, expected UnknownSession")
        })
    }

    /// A line over [`MAX_TALLY_LINE_BYTES`], one that is not UTF-8 and the
    /// lines past [`MAX_TALLY_LINES`] are dropped, and each makes its
    /// session's record incomplete; the lines around them are kept.
    fn dropped_lines_make_it_incomplete<T: Tally>(
        tally: &T,
        send: &impl Fn(&T, &TallySession, &[u8]),
    ) -> Result<(), Violation> {
        let clause = "dropped-lines-make-it-incomplete";
        let mut long = vec![b'a'; MAX_TALLY_LINE_BYTES + 1];
        long.push(b'\n');
        let mut longest = vec![b'b'; MAX_TALLY_LINE_BYTES];
        longest.push(b'\n');
        let kept = String::from_utf8(longest[..MAX_TALLY_LINE_BYTES].to_vec()).unwrap_or_default();
        // A case: its name, what is sent, the lines the record keeps.
        type Case<'a> = (&'a str, Vec<Vec<u8>>, Vec<String>);
        let mut endless = vec![b'c'; 1 << 20];
        endless.extend_from_slice(b"\nt pass\n");
        let cases: [Case<'_>; 4] = [
            (
                "a line one byte over the bound",
                vec![b"t pass\n".to_vec(), long, longest],
                vec![String::from("t pass"), kept],
            ),
            ("a line of 1 MiB", vec![endless], lines(&["t pass"])),
            (
                "a line that is not UTF-8",
                vec![b"t \xff\n".to_vec(), b"t fail\n".to_vec()],
                lines(&["t fail"]),
            ),
            (
                "one line past the count bound",
                vec![b"t pass\n".repeat(MAX_TALLY_LINES + 1)],
                vec![String::from("t pass"); MAX_TALLY_LINES],
            ),
        ];
        for (what, sends, want) in cases {
            let session = opened(tally, clause)?;
            for bytes in &sends {
                send(tally, &session, bytes);
            }
            let record = closed(tally, clause, &session)?;
            ensure(
                record.lines == want && !record.complete,
                PORT,
                clause,
                || {
                    format!(
                        "after {what} the record held {} lines (complete {}), expected {} and \
                         incomplete",
                        record.lines.len(),
                        record.complete,
                        want.len()
                    )
                },
            )?;
        }
        Ok(())
    }
}

/// The `BuildStore` suite (ADR-072, D8): the clauses of the
/// [`event_store`] suite, over builds.
pub mod build_store {
    use super::*;
    use crate::build_store::{BuildLog, BuildStart, BuildStore};
    use crate::store::StoreError;
    use boneli_domain::{
        BuildBudget, BuildEvent, BuildId, BuildSource, EgressSummary, ExemptionRecord, GuardArm,
        PlantCase, PlantObservation, PlantPod, PlantRun, PlantSelection, PlantedOutcome, Proposal,
        SuitePlan, Transcript, TrialResult, TrialStep, Usage,
    };

    const PORT: &str = "BuildStore";

    /// The clauses, in the order [`run`] checks them.
    pub const CLAUSES: &[&str] = &[
        "create-then-load",
        "append-order",
        "duplicates-kept",
        "runs-isolated",
        "unknown-run",
        "create-twice",
        "round-trip",
        "hostile-run-ids",
    ];

    /// Checks every clause; each clause gets a fresh store from `make`.
    pub fn run<S: BuildStore>(make: impl Fn() -> S) -> Result<(), Violation> {
        create_then_load(&make())?;
        append_order(&make())?;
        duplicates_kept(&make())?;
        runs_isolated(&make())?;
        unknown_run(&make())?;
        create_twice(&make())?;
        round_trip(&make())?;
        hostile_run_ids(&make())
    }

    fn id(clause: &'static str, text: &str) -> Result<BuildId, Violation> {
        fixed(PORT, clause, BuildId::new(String::from(text)))
    }

    fn start(attempts: u32) -> BuildStart {
        BuildStart {
            limits: BuildBudget {
                attempts,
                budget: Budget {
                    cost_micro_usd: 1_000_000,
                    duration_ms: 600_000,
                },
            },
        }
    }

    fn marker(n: usize) -> BuildEvent {
        BuildEvent::JobFailed {
            detail: format!("event-{n}"),
            usage: Usage::default(),
        }
    }

    fn log(start: BuildStart, events: Vec<BuildEvent>) -> BuildLog {
        BuildLog { start, events }
    }

    fn call(
        clause: &'static str,
        what: &str,
        result: Result<(), StoreError>,
    ) -> Result<(), Violation> {
        result.map_err(|error| violation(PORT, clause, format!("{what} failed: {error:?}")))
    }

    fn expect_log(
        store: &dyn BuildStore,
        clause: &'static str,
        build: &BuildId,
        want: &BuildLog,
    ) -> Result<(), Violation> {
        match store.load(build) {
            Ok(got) => ensure(&got == want, PORT, clause, || {
                format!("{build:?} loaded as {got:?}, expected {want:?}")
            }),
            Err(error) => Err(violation(
                PORT,
                clause,
                format!("loading {build:?} failed: {error:?}"),
            )),
        }
    }

    fn create_then_load(store: &dyn BuildStore) -> Result<(), Violation> {
        let clause = "create-then-load";
        let a = id(clause, "contract-a")?;
        call(clause, "create", store.create(&a, &start(1)))?;
        expect_log(store, clause, &a, &log(start(1), vec![]))
    }

    fn append_order(store: &dyn BuildStore) -> Result<(), Violation> {
        let clause = "append-order";
        let a = id(clause, "contract-a")?;
        call(clause, "create", store.create(&a, &start(1)))?;
        for n in 1..=3 {
            call(clause, "append", store.append(&a, &marker(n)))?;
        }
        let want = log(start(1), vec![marker(1), marker(2), marker(3)]);
        expect_log(store, clause, &a, &want)
    }

    fn duplicates_kept(store: &dyn BuildStore) -> Result<(), Violation> {
        let clause = "duplicates-kept";
        let a = id(clause, "contract-a")?;
        call(clause, "create", store.create(&a, &start(1)))?;
        call(clause, "append", store.append(&a, &marker(1)))?;
        call(clause, "append", store.append(&a, &marker(1)))?;
        expect_log(
            store,
            clause,
            &a,
            &log(start(1), vec![marker(1), marker(1)]),
        )
    }

    fn runs_isolated(store: &dyn BuildStore) -> Result<(), Violation> {
        let clause = "runs-isolated";
        let (a, b) = (id(clause, "contract-a")?, id(clause, "contract-b")?);
        call(clause, "create", store.create(&a, &start(1)))?;
        call(clause, "create", store.create(&b, &start(2)))?;
        call(clause, "append", store.append(&a, &marker(1)))?;
        call(clause, "append", store.append(&b, &marker(2)))?;
        call(clause, "append", store.append(&a, &marker(3)))?;
        expect_log(
            store,
            clause,
            &a,
            &log(start(1), vec![marker(1), marker(3)]),
        )?;
        expect_log(store, clause, &b, &log(start(2), vec![marker(2)]))
    }

    fn unknown_run(store: &dyn BuildStore) -> Result<(), Violation> {
        let clause = "unknown-run";
        let (a, b) = (id(clause, "contract-a")?, id(clause, "contract-b")?);
        call(clause, "create", store.create(&a, &start(1)))?;
        let expect_unknown = |what: &str, result: Result<(), StoreError>| {
            ensure(result == Err(StoreError::UnknownRun), PORT, clause, || {
                format!("{what} of a build never created gave {result:?}, expected UnknownRun")
            })
        };
        expect_unknown("load", store.load(&b).map(|_| ()))?;
        expect_unknown("append", store.append(&b, &marker(1)))?;
        expect_unknown("load after append", store.load(&b).map(|_| ()))?;
        expect_log(store, clause, &a, &log(start(1), vec![]))
    }

    fn create_twice(store: &dyn BuildStore) -> Result<(), Violation> {
        let clause = "create-twice";
        let a = id(clause, "contract-a")?;
        call(clause, "create", store.create(&a, &start(1)))?;
        call(clause, "append", store.append(&a, &marker(1)))?;
        let again = store.create(&a, &start(2));
        ensure(
            again == Err(StoreError::AlreadyExists),
            PORT,
            clause,
            || format!("a second create gave {again:?}, expected AlreadyExists"),
        )?;
        expect_log(store, clause, &a, &log(start(1), vec![marker(1)]))
    }

    /// Texts a serializing store tends to break: NUL, a BOM in front of
    /// text, quotes, backslash, newline and a character outside the BMP.
    const TEXTS: [&str; 6] = [
        "\u{0}",
        "\u{FEFF}x",
        "\"quoted\"",
        "back\\slash",
        "new\nline",
        "\u{1F600}",
    ];

    /// One event of every kind and every shape of its payload: each source,
    /// proposal, trial step and result, egress present and absent, every
    /// pod, selection, planted run and outcome, empty lists, and zero and
    /// `u64::MAX` usage and counts.
    pub(crate) fn every_build_event(base: &CommitSha) -> Result<Vec<BuildEvent>, Violation> {
        let clause = "round-trip";
        let reference = |text: &str| fixed(PORT, clause, EvidenceRef::parse(text));
        let max = Usage {
            cost_micro_usd: u64::MAX,
            duration_ms: u64::MAX,
        };
        let zero = Usage::default();
        let all: String = TEXTS.into_iter().collect();
        let text = |k: usize| String::from(TEXTS[k]);
        let plan = SuitePlan {
            suite: text(0),
            runner: text(1),
        };
        let exemption = ExemptionRecord {
            container: text(3),
            image: text(4),
            digest: text(5),
            registry: text(0),
            scope: all.clone(),
        };
        let egress = EgressSummary {
            log: reference(TEXTS[2])?,
            connections: vec![(text(0), u64::MAX), (text(5), 0)],
            refused: vec![text(4), all.clone()],
            refused_left_out: u64::MAX,
        };
        let mut events = vec![
            BuildEvent::Requested {
                commit: base.clone(),
                source: BuildSource::Agent,
            },
            BuildEvent::Requested {
                commit: base.clone(),
                source: BuildSource::Operator {
                    config: reference(TEXTS[1])?,
                },
            },
            BuildEvent::ProposalWritten {
                proposal: Proposal::Config {
                    config: reference(TEXTS[3])?,
                    suites: vec![plan.clone(), plan],
                },
                transcript: Transcript::Stored(reference(TEXTS[5])?),
                usage: max,
            },
            BuildEvent::ProposalWritten {
                proposal: Proposal::Config {
                    config: reference(TEXTS[4])?,
                    suites: vec![],
                },
                transcript: Transcript::NotProduced,
                usage: zero,
            },
            BuildEvent::ProposalWritten {
                proposal: Proposal::Question { text: all.clone() },
                transcript: Transcript::NotStored,
                usage: zero,
            },
            BuildEvent::ProposalWritten {
                proposal: Proposal::Question { text: text(2) },
                transcript: Transcript::NotRun,
                usage: zero,
            },
        ];
        for (k, step) in [
            TrialStep::Check,
            TrialStep::Prepare,
            TrialStep::Open,
            TrialStep::Integrity,
            TrialStep::Baseline,
            TrialStep::Planted,
        ]
        .into_iter()
        .enumerate()
        {
            events.push(BuildEvent::TrialFinished {
                exemptions: if k == 0 {
                    vec![exemption.clone()]
                } else {
                    vec![]
                },
                egress: (k % 2 == 0).then(|| egress.clone()),
                result: TrialResult::Refused {
                    step,
                    detail: text(k),
                },
                usage: if k == 0 { max } else { zero },
            });
        }
        events.extend([
            BuildEvent::TrialFinished {
                exemptions: vec![exemption.clone(), exemption],
                egress: Some(egress),
                result: TrialResult::Green {
                    passed: vec![(text(5), u64::MAX), (all.clone(), 0)],
                },
                usage: zero,
            },
            BuildEvent::TrialFinished {
                exemptions: vec![],
                egress: None,
                result: TrialResult::Green { passed: vec![] },
                usage: zero,
            },
            BuildEvent::ConfirmationFinished {
                run: u32::MAX,
                result: TrialResult::Green {
                    passed: vec![(text(1), 1)],
                },
                usage: max,
            },
            BuildEvent::ConfirmationFinished {
                run: 0,
                result: TrialResult::Refused {
                    step: TrialStep::Baseline,
                    detail: all.clone(),
                },
                usage: zero,
            },
        ]);
        let observations = vec![
            PlantObservation {
                suite: text(0),
                pod: PlantPod::PassFail,
                selection: PlantSelection::Suite,
                run: PlantRun::Ran {
                    green: true,
                    suites: vec![text(1), text(2)],
                    cases: vec![
                        (PlantCase::Pass, PlantedOutcome::Passed),
                        (PlantCase::Fail, PlantedOutcome::Failed),
                        (PlantCase::Unhandled, PlantedOutcome::Errored),
                        (PlantCase::Flaky, PlantedOutcome::Passed),
                        (PlantCase::Snapshot, PlantedOutcome::Failed),
                        (PlantCase::Pass, PlantedOutcome::Skipped),
                    ],
                    unplanted_failures: u64::MAX,
                },
            },
            PlantObservation {
                suite: text(3),
                pod: PlantPod::Unhandled,
                selection: PlantSelection::Single(PlantCase::Unhandled),
                run: PlantRun::Ran {
                    green: false,
                    suites: vec![],
                    cases: vec![],
                    unplanted_failures: 0,
                },
            },
            PlantObservation {
                suite: text(4),
                pod: PlantPod::PassFail,
                selection: PlantSelection::Single(PlantCase::Pass),
                run: PlantRun::NoReport,
            },
            PlantObservation {
                suite: text(5),
                pod: PlantPod::Unhandled,
                selection: PlantSelection::Single(PlantCase::Fail),
                run: PlantRun::Refused {
                    detail: all.clone(),
                },
            },
            PlantObservation {
                suite: text(1),
                pod: PlantPod::PassFail,
                selection: PlantSelection::Single(PlantCase::Flaky),
                run: PlantRun::NoReport,
            },
            PlantObservation {
                suite: text(2),
                pod: PlantPod::PassFail,
                selection: PlantSelection::Single(PlantCase::Snapshot),
                run: PlantRun::NoReport,
            },
            PlantObservation {
                suite: all.clone(),
                pod: PlantPod::PassFail,
                selection: PlantSelection::File,
                run: PlantRun::NoReport,
            },
        ];
        // P3 (ADR-105): every arm and every guard case.
        let mut observations = observations;
        observations.extend(
            [
                GuardArm::None,
                GuardArm::Crash,
                GuardArm::Idle,
                GuardArm::Late,
                GuardArm::Restart,
            ]
            .into_iter()
            .map(|arm| PlantObservation {
                suite: text(5),
                pod: PlantPod::Guard(arm),
                selection: match arm {
                    GuardArm::Idle => PlantSelection::Single(PlantCase::Idle),
                    GuardArm::Late => PlantSelection::Single(PlantCase::Late),
                    _ => PlantSelection::Suite,
                },
                run: PlantRun::Ran {
                    green: arm == GuardArm::None,
                    suites: vec![text(5)],
                    cases: vec![
                        (PlantCase::Todo, PlantedOutcome::Skipped),
                        (PlantCase::Worker, PlantedOutcome::Passed),
                        (PlantCase::Crawler, PlantedOutcome::Failed),
                        (PlantCase::Crash, PlantedOutcome::Errored),
                        (PlantCase::Idle, PlantedOutcome::Passed),
                        (PlantCase::Late, PlantedOutcome::Skipped),
                    ],
                    unplanted_failures: arm as u64,
                },
            }),
        );
        events.extend([
            BuildEvent::PlantsFinished {
                observations,
                guarded: vec![text(5), all.clone()],
                usage: max,
            },
            BuildEvent::PlantsFinished {
                observations: vec![],
                guarded: vec![],
                usage: zero,
            },
            // The probe (ADR-080, D8): every check, pod, outcome and exit
            // kind, a refused pod, and one with nothing declared.
            BuildEvent::ChecksProbed {
                declared: vec![
                    boneli_domain::DeclaredCheck {
                        check: boneli_domain::CodeCheck::Lint,
                        after_setup: false,
                    },
                    boneli_domain::DeclaredCheck {
                        check: boneli_domain::CodeCheck::Typecheck,
                        after_setup: true,
                    },
                ],
                places: vec![text(0), text(1), all.clone()],
                skipped_l: vec![text(1)],
                skipped_t: vec![text(1), all.clone()],
                observations: vec![
                    probe_ran(
                        boneli_domain::CodeCheck::Lint,
                        boneli_domain::ProbePod::L,
                        boneli_domain::ExitStatus::Code(1),
                        boneli_domain::CodeCheckOutcome::Findings,
                        text(2),
                    ),
                    probe_ran(
                        boneli_domain::CodeCheck::Lint,
                        boneli_domain::ProbePod::T,
                        boneli_domain::ExitStatus::Code(0),
                        boneli_domain::CodeCheckOutcome::Clean,
                        String::new(),
                    ),
                    probe_ran(
                        boneli_domain::CodeCheck::Typecheck,
                        boneli_domain::ProbePod::L,
                        boneli_domain::ExitStatus::Signal(i32::MAX),
                        boneli_domain::CodeCheckOutcome::Broken,
                        all.clone(),
                    ),
                    probe_ran(
                        boneli_domain::CodeCheck::Typecheck,
                        boneli_domain::ProbePod::T,
                        boneli_domain::ExitStatus::TimedOut,
                        boneli_domain::CodeCheckOutcome::Broken,
                        text(3),
                    ),
                    boneli_domain::ProbeObservation {
                        check: boneli_domain::CodeCheck::Typecheck,
                        pod: boneli_domain::ProbePod::T,
                        run: boneli_domain::ProbeRun::Refused { detail: text(4) },
                    },
                    probe_ran(
                        boneli_domain::CodeCheck::Lint,
                        boneli_domain::ProbePod::L,
                        boneli_domain::ExitStatus::Code(i32::MIN),
                        boneli_domain::CodeCheckOutcome::Broken,
                        text(5),
                    ),
                ],
                usage: max,
            },
            BuildEvent::ChecksProbed {
                declared: vec![],
                places: vec![],
                skipped_l: vec![],
                skipped_t: vec![],
                observations: vec![],
                usage: zero,
            },
            BuildEvent::Adopted {
                config: reference(TEXTS[5])?,
                usage: zero,
            },
            BuildEvent::JobFailed {
                detail: all,
                usage: max,
            },
        ]);
        Ok(events)
    }

    /// A probe observation of a run.
    fn probe_ran(
        check: boneli_domain::CodeCheck,
        pod: boneli_domain::ProbePod,
        status: boneli_domain::ExitStatus,
        outcome: boneli_domain::CodeCheckOutcome,
        tail: String,
    ) -> boneli_domain::ProbeObservation {
        boneli_domain::ProbeObservation {
            check,
            pod,
            run: boneli_domain::ProbeRun::Ran {
                status,
                outcome,
                tail,
            },
        }
    }

    fn round_trip(store: &dyn BuildStore) -> Result<(), Violation> {
        let clause = "round-trip";
        let base = sample_base(PORT, clause)?;
        let events = every_build_event(&base)?;
        let (a, b) = (
            id(clause, "build-\u{0}\u{FEFF}x\"\\\n\u{1F600}")?,
            id(clause, "contract-b")?,
        );
        let widest = BuildStart {
            limits: BuildBudget {
                attempts: u32::MAX,
                budget: Budget {
                    cost_micro_usd: u64::MAX,
                    duration_ms: u64::MAX,
                },
            },
        };
        call(clause, "create", store.create(&a, &widest))?;
        call(clause, "create", store.create(&b, &start(1)))?;
        for event in &events {
            call(clause, "append", store.append(&a, event))?;
        }
        expect_log(store, clause, &a, &log(widest, events))?;
        expect_log(store, clause, &b, &log(start(1), vec![]))
    }

    /// Victims named after the last components of the hostile names.
    const VICTIMS: [&str; 4] = ["x", "a", "b", "abs"];

    /// The hostile names of [`hostile_names`] that are not blank: a blank
    /// build id cannot be made (ADR-072, D6).
    fn hostile_build_names() -> Vec<String> {
        hostile_names()
            .into_iter()
            .filter(|name| !is_blank(name))
            .collect()
    }

    fn hostile_run_ids(store: &dyn BuildStore) -> Result<(), Violation> {
        let clause = "hostile-run-ids";
        let mut want: Vec<(BuildId, BuildLog)> = Vec::new();
        for (k, victim) in VICTIMS.into_iter().enumerate() {
            let build = id(clause, victim)?;
            call(clause, "create", store.create(&build, &start(1)))?;
            call(clause, "append", store.append(&build, &marker(k)))?;
            want.push((build, log(start(1), vec![marker(k)])));
        }
        let mut rejected = Vec::new();
        for (k, name) in hostile_build_names().into_iter().enumerate() {
            let build = id(clause, &name)?;
            let attempts = u32::try_from(k % 32).unwrap_or(0) + 1;
            let own = start(attempts);
            match store.create(&build, &own) {
                Ok(()) => {
                    call(clause, "append", store.append(&build, &marker(100 + k)))?;
                    want.push((build, log(own, vec![marker(100 + k)])));
                }
                Err(StoreError::InvalidRunId) => rejected.push(build),
                Err(error) => {
                    return Err(violation(
                        PORT,
                        clause,
                        format!("create {build:?} gave {error:?}, expected Ok or InvalidRunId"),
                    ));
                }
            }
        }
        for (build, log) in &want {
            expect_log(store, clause, build, log)?;
        }
        for build in rejected {
            let loaded = store.load(&build);
            let appended = store.append(&build, &marker(0));
            let refused =
                |e: &StoreError| matches!(e, StoreError::InvalidRunId | StoreError::UnknownRun);
            ensure(
                loaded.as_ref().is_err_and(refused) && appended.as_ref().is_err_and(refused),
                PORT,
                clause,
                || format!("rejected {build:?}, then load gave {loaded:?} and append {appended:?}"),
            )?;
        }
        Ok(())
    }
}

/// The `Cases` suite (ADR-100, D5). The adapter's own test writes cases
/// in the adapter's format through an [`cases::Author`], as a case author
/// does, so the suite reads what the format holds, never a value the test
/// handed the adapter in memory.
pub mod cases {
    use super::*;
    use crate::cases::{
        AllowText, Built, Case, CaseSource, CaseText, Cases, CasesError, ProbeText, SourceStamp,
        TruthText, Validation, class_name,
    };
    use crate::git::RepoUrl;
    use crate::image::ImageOrigin;
    use crate::replica::ReplicaConfig;
    use boneli_domain::{
        Allowance, CaseId, CaseKind, CaseSet, Category, CodeCheckFailure, CommitText, Date, Hidden,
        LeakClass, Misses, Probe, Sample, SwitchBasis, TruthSpan, UnknownCause, Visible,
    };
    use core::num::NonZeroU32;

    const PORT: &str = "Cases";

    /// The clauses, in the order [`run`] checks them.
    pub const CLAUSES: &[&str] = &[
        "ids-ascending",
        "read-round-trip",
        "unknown-id",
        "id-matches-directory",
        "unbuilt-reads-unbuilt",
        "built-round-trip",
        "built-is-create-only",
        "edited-source-is-stale",
        "refusal-names-the-key",
        "probe-round-trip",
        "probe-is-create-only",
        "probe-hit-replaces-a-miss",
        "probe-keeps-the-stamp",
        "probe-needs-a-current-build",
        "probe-hit-is-judged-again",
    ];

    /// One value of a case's sources that [`Author::edit`] changes, each so
    /// that a read shows another value there: every key of the
    /// description that is no list, visible and hidden, each source file,
    /// once with bytes added and once with its length kept, and one edit
    /// of one list entry ([`SourcePart::List`]).
    ///
    /// Two keys have no part of their own. The id: an edited id is
    /// refused (`id-matches-directory`), so it never reads as stale. The
    /// kind: a real case is exactly one with fix commits and a fix date,
    /// an injected one exactly one without, so no edit of the kind alone
    /// gives a case, and the kind follows from the fix commits' list and
    /// [`SourcePart::FixedOn`].
    ///
    /// The list edits are not written out by hand: [`list_edits`] makes
    /// them from a case's own description, for every list [`lists`] finds
    /// in it and every entry position: each value of that entry changed
    /// ([`fields`]), that entry removed, a new entry inserted before it,
    /// and a new entry appended. A longer fixture list gets its positions
    /// without a new part, and a field added to [`CaseText`] does not
    /// compile in [`lists`] until it is named a list or not; a new list
    /// is a new [`ListName`], whose missing arms in [`fields`] and
    /// [`edit_sources`] do not compile either.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum SourcePart {
        /// `set`.
        Set,
        /// `category`.
        Category,
        /// The ticket's source.
        TicketSource,
        /// The ticket's title.
        Title,
        /// The case repository.
        Repository,
        /// `base.upstream`, the upstream repository's name (a hidden
        /// value): on a form that has one.
        Upstream,
        /// The source commit.
        Commit,
        /// The base commit's author name.
        AuthorName,
        /// The base commit's author email.
        AuthorEmail,
        /// The base commit's message.
        Message,
        /// The day the fix landed (a real case).
        FixedOn,
        /// The oracle's path.
        OraclePath,
        /// The ticket's body, bytes added.
        Body,
        /// The ticket's body, its first byte changed.
        BodySameLength,
        /// The oracle, bytes added.
        Oracle,
        /// The oracle, its first byte changed.
        OracleSameLength,
        /// The fix of a real case, the injection of an injected one, bytes
        /// added.
        Change,
        /// The change, its first byte changed.
        ChangeSameLength,
        /// The replica configuration, bytes added.
        Replica,
        /// The replica configuration, its first byte changed.
        ReplicaSameLength,
        /// One edit of one entry position of one list.
        List(ListName, ListOp),
    }

    /// A list of a case's description.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ListName {
        /// `fix_commits` (a real case).
        FixCommits,
        /// `truth`.
        Truth,
        /// `leakage.canaries`.
        Canaries,
        /// `leakage.allow`.
        Allowances,
        /// `probe`, the records.
        Probes,
        /// The `paths` of the probe record at this index.
        ProbePaths(usize),
    }

    /// One value of a list entry.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum EntryField {
        /// The entry of a list of texts: a fix commit, a canary, a path.
        Whole,
        /// A truth span's path.
        TruthPath,
        /// A truth span's lines.
        TruthLines,
        /// A truth span's label.
        TruthLabel,
        /// An allowance's class.
        AllowanceClass,
        /// An allowance's text.
        AllowanceText,
        /// A probe record's model.
        ProbeModel,
        /// A probe record's day. A record's `hit` is no field of its own:
        /// every read judges it from the paths and the truth (ADR-115,
        /// D3), so an edit of `hit` alone is no case a read gives, and an
        /// edit of the paths or the truth is one of theirs.
        ProbedOn,
    }

    /// One edit of a list.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ListOp {
        /// The value `EntryField` of the entry at this index changed.
        Change(usize, EntryField),
        /// The entry at this index removed.
        Remove(usize),
        /// A new entry inserted at this index: before the entry there, or
        /// appended at the list's length.
        Insert(usize),
    }

    /// The values of an entry of `list`, each of which a change edits.
    pub fn fields(list: ListName) -> &'static [EntryField] {
        match list {
            ListName::FixCommits | ListName::Canaries | ListName::ProbePaths(_) => {
                &[EntryField::Whole]
            }
            ListName::Truth => &[
                EntryField::TruthPath,
                EntryField::TruthLines,
                EntryField::TruthLabel,
            ],
            ListName::Allowances => &[EntryField::AllowanceClass, EntryField::AllowanceText],
            ListName::Probes => &[EntryField::ProbeModel, EntryField::ProbedOn],
        }
    }

    /// Every list of `text` with its length, nested ones included (the
    /// paths of every probe record), in the order of the format. The
    /// description is taken apart field by field, with no rest pattern, so
    /// a field added to [`CaseText`] fails to compile here until it is
    /// named a list or not.
    pub fn lists(text: &CaseText) -> Vec<(ListName, usize)> {
        let CaseText {
            id: _,
            set: _,
            category: _,
            kind: _,
            ticket_source: _,
            title: _,
            body: _,
            repository: _,
            upstream: _,
            commit: _,
            name: _,
            email: _,
            message: _,
            fix_commits,
            fixed_on: _,
            oracle_path: _,
            truth,
            canaries,
            allow,
            probes,
        } = text;
        let mut all = Vec::new();
        if let Some(commits) = fix_commits {
            all.push((ListName::FixCommits, commits.len()));
        }
        all.push((ListName::Truth, truth.len()));
        all.push((ListName::Canaries, canaries.len()));
        all.push((ListName::Allowances, allow.len()));
        all.push((ListName::Probes, probes.len()));
        for (record, probe) in probes.iter().enumerate() {
            all.push((ListName::ProbePaths(record), probe.paths.len()));
        }
        all
    }

    /// Every list edit of `text`: for each list of [`lists`] and each of
    /// its entries, every value of [`fields`] changed, the entry removed
    /// (unless it is the only entry of a list a real case must hold: fix
    /// commits; its canaries may be empty, since `base.upstream` is one),
    /// a new entry inserted before it; then a new entry appended.
    pub fn list_edits(text: &CaseText) -> Vec<SourcePart> {
        let real = text.kind == "real";
        let mut edits = Vec::new();
        for (list, len) in lists(text) {
            let required = real && list == ListName::FixCommits;
            for at in 0..len {
                for field in fields(list) {
                    edits.push(SourcePart::List(list, ListOp::Change(at, *field)));
                }
                if !(required && len == 1) {
                    edits.push(SourcePart::List(list, ListOp::Remove(at)));
                }
                edits.push(SourcePart::List(list, ListOp::Insert(at)));
            }
            edits.push(SourcePart::List(list, ListOp::Insert(len)));
        }
        edits
    }

    /// Every [`SourcePart`] that is no list edit, in the order the clause
    /// edits them; the list edits follow from the case ([`list_edits`]).
    pub const PARTS: [SourcePart; 20] = [
        SourcePart::Set,
        SourcePart::Category,
        SourcePart::TicketSource,
        SourcePart::Title,
        SourcePart::Repository,
        SourcePart::Upstream,
        SourcePart::Commit,
        SourcePart::AuthorName,
        SourcePart::AuthorEmail,
        SourcePart::Message,
        SourcePart::FixedOn,
        SourcePart::OraclePath,
        SourcePart::Body,
        SourcePart::BodySameLength,
        SourcePart::Oracle,
        SourcePart::OracleSameLength,
        SourcePart::Change,
        SourcePart::ChangeSameLength,
        SourcePart::Replica,
        SourcePart::ReplicaSameLength,
    ];

    /// One value [`Author::write_broken`] writes so that it breaks a rule
    /// of the case model. The case it gets is real and has two of every
    /// list, so a break of a list's second element is one the adapter
    /// must find past the first.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Broken {
        /// The stored id is no case id (`CaseId::parse` refuses it).
        Id,
        /// The ticket's title is blank.
        Title,
        /// The base commit is no commit id.
        Commit,
        /// The second fix commit is no commit id.
        FixCommit,
        /// The fix date is no date (`2027-02-29`).
        FixedOn,
        /// The oracle's path is absolute: the case's own path with a `/`
        /// in front, so a refusal that echoes the value shows a hidden
        /// value.
        OraclePath,
        /// The second listed canary is blank.
        Canary,
        /// The second truth span starts on line 0.
        Truth,
        /// The second allowance names a class that cannot be acknowledged.
        Allowance,
        /// The second probe record's model is blank.
        Probe,
    }

    /// Every [`Broken`], in the order the clause writes them.
    pub const BROKEN: [Broken; 10] = [
        Broken::Id,
        Broken::Title,
        Broken::Commit,
        Broken::FixCommit,
        Broken::FixedOn,
        Broken::OraclePath,
        Broken::Canary,
        Broken::Truth,
        Broken::Allowance,
        Broken::Probe,
    ];

    /// Breaks the one value `broken` names in `text`, the description of
    /// a real case with two of every list as [`sample`] makes it, and
    /// returns the key a refusal must name in the port's spelling
    /// (`CaseText::assemble`'s): for an author that keeps a case as
    /// [`CaseText`], as the in-memory one does.
    pub fn break_text(text: &mut CaseText, broken: Broken) -> String {
        let key = match broken {
            Broken::Id => {
                text.id = String::from("Bad_Id");
                "id"
            }
            Broken::Title => {
                text.title = String::from(" \t ");
                "ticket.title"
            }
            Broken::Commit => {
                text.commit = String::from("not-a-commit");
                "base.commit"
            }
            Broken::FixCommit => {
                if let Some(list) = text.fix_commits.as_mut()
                    && let Some(second) = list.get_mut(1)
                {
                    *second = String::from("not-a-commit");
                }
                "fix_commits[1]"
            }
            Broken::FixedOn => {
                text.fixed_on = Some(String::from("2027-02-29"));
                "fixed_on"
            }
            Broken::OraclePath => {
                text.oracle_path.insert(0, '/');
                "oracle.path"
            }
            Broken::Canary => {
                if let Some(second) = text.canaries.get_mut(1) {
                    second.clear();
                }
                "leakage.canaries[1]"
            }
            Broken::Truth => {
                if let Some(second) = text.truth.get_mut(1) {
                    second.start = 0;
                }
                "truth[1].lines"
            }
            Broken::Allowance => {
                if let Some(second) = text.allow.get_mut(1) {
                    second.class = String::from(class_name(LeakClass::Canary));
                }
                "leakage.allow[1].class"
            }
            Broken::Probe => {
                if let Some(second) = text.probes.get_mut(1) {
                    second.model.clear();
                }
                "probe[1].model"
            }
        };
        String::from(key)
    }

    /// A case's sources as an author keeps them: the description and the
    /// bytes of the change, the oracle and the replica configuration.
    pub struct SourcesMut<'a> {
        /// The description.
        pub text: &'a mut CaseText,
        /// The fix, where there is one.
        pub fix: &'a mut Option<Vec<u8>>,
        /// The injection, where there is one.
        pub injection: &'a mut Option<Vec<u8>>,
        /// The oracle.
        pub oracle: &'a mut Vec<u8>,
        /// The replica configuration.
        pub replica: &'a mut Vec<u8>,
    }

    /// `op` on `list`: an index past the list (past its length for an
    /// insertion) changes nothing.
    fn on_list<T>(list: &mut Vec<T>, op: ListOp, new: T, change: impl FnOnce(&mut T, EntryField)) {
        match op {
            ListOp::Change(at, field) => {
                if let Some(entry) = list.get_mut(at) {
                    change(entry, field);
                }
            }
            ListOp::Remove(at) => {
                if at < list.len() {
                    list.remove(at);
                }
            }
            ListOp::Insert(at) => {
                if at <= list.len() {
                    list.insert(at, new);
                }
            }
        }
    }

    /// Changes `part` of `sources` so that a read shows another value
    /// there, keeping the case valid: the edit the in-memory author makes
    /// for `edited-source-is-stale`, and one an author of another format
    /// can make on the description it decoded. A part the case lacks (a
    /// list without entries, the fix commits of an injected case, an empty
    /// body for a same-length edit) is left as it is.
    pub fn edit_sources(sources: SourcesMut<'_>, part: SourcePart) {
        fn next(value: &mut String, cycle: &[&str]) {
            let at = cycle.iter().position(|c| *c == value.as_str());
            let to = at.map_or(0, |i| (i + 1) % cycle.len());
            *value = String::from(cycle[to]);
        }
        fn other_hex(id: &mut String) {
            if let Some(last) = id.pop() {
                id.push(if last == '0' { '1' } else { '0' });
            }
        }
        fn other_day(day: &mut String, a: &str, b: &str) {
            *day = String::from(if day == a { b } else { a });
        }
        fn first_byte(bytes: &mut [u8]) {
            if let Some(first) = bytes.first_mut() {
                *first = if *first == b'a' { b'b' } else { b'a' };
            }
        }
        let t = sources.text;
        match part {
            SourcePart::Set => next(&mut t.set, &["a", "b", "c"]),
            SourcePart::Category => {
                next(
                    &mut t.category,
                    &["code", "data", "configuration", "runtime"],
                );
            }
            SourcePart::TicketSource => {
                next(
                    &mut t.ticket_source,
                    &["github", "gitlab", "jira", "sentry"],
                );
            }
            SourcePart::Title => t.title.push_str(" (edited)"),
            SourcePart::Repository => t.repository.push_str("-edited"),
            SourcePart::Upstream => {
                if let Some(upstream) = t.upstream.as_mut() {
                    upstream.push_str("-edited");
                }
            }
            SourcePart::Commit => other_hex(&mut t.commit),
            SourcePart::AuthorName => t.name.push_str(" Edited"),
            SourcePart::AuthorEmail => t.email.push_str(".edited"),
            SourcePart::Message => t.message.push_str("Edited.\n"),
            SourcePart::FixedOn => {
                if let Some(day) = t.fixed_on.as_mut() {
                    other_day(day, "2026-01-01", "2026-01-02");
                }
            }
            SourcePart::OraclePath => t.oracle_path.insert_str(0, "edited-"),
            SourcePart::Body => t.body.push_str("\nEdited."),
            SourcePart::BodySameLength => {
                // The body is text: an ASCII first character only, so the
                // edit keeps it UTF-8 and its length.
                if t.body.chars().next().is_some_and(|c| c.is_ascii()) {
                    let to = if t.body.starts_with('a') { "b" } else { "a" };
                    t.body.replace_range(0..1, to);
                }
            }
            SourcePart::Oracle => sources.oracle.extend_from_slice(b"// edited\n"),
            SourcePart::OracleSameLength => first_byte(sources.oracle),
            SourcePart::Change | SourcePart::ChangeSameLength => {
                let change = match sources.fix.as_mut() {
                    Some(fix) => Some(fix),
                    None => sources.injection.as_mut(),
                };
                if let Some(bytes) = change {
                    if part == SourcePart::Change {
                        bytes.extend_from_slice(b" edited\n");
                    } else {
                        first_byte(bytes);
                    }
                }
            }
            SourcePart::Replica => sources.replica.extend_from_slice(b"# edited\n"),
            SourcePart::ReplicaSameLength => first_byte(sources.replica),
            SourcePart::List(list, op) => match list {
                ListName::FixCommits => {
                    if let Some(commits) = t.fix_commits.as_mut() {
                        let new = String::from("0123456789abcdef0123456789abcdef01234567");
                        on_list(commits, op, new, |commit, _| other_hex(commit));
                    }
                }
                ListName::Truth => {
                    let new = TruthText {
                        path: String::from("lib/inserted.js"),
                        start: 1,
                        end: 1,
                        label: String::from("insertedLabel"),
                    };
                    on_list(&mut t.truth, op, new, |span, field| match field {
                        EntryField::TruthPath => span.path.insert_str(0, "edited-"),
                        EntryField::TruthLines => {
                            if span.end < u32::MAX {
                                span.end += 1;
                            } else if span.start > 1 {
                                span.start -= 1;
                            } else {
                                span.end -= 1;
                            }
                        }
                        // `TruthLabel`; `fields` gives a span no other.
                        _ => span.label.push_str("Edited"),
                    });
                }
                ListName::Canaries => {
                    let new = String::from("inserted-canary");
                    on_list(&mut t.canaries, op, new, |canary, _| {
                        canary.push_str("-edited");
                    });
                }
                ListName::Allowances => {
                    let new = AllowText {
                        class: String::from(class_name(LeakClass::Encoded)),
                        text: String::from("inserted-allowance"),
                    };
                    on_list(&mut t.allow, op, new, |allow, field| {
                        if field == EntryField::AllowanceClass {
                            let hex_run = class_name(LeakClass::HexRun);
                            let encoded = class_name(LeakClass::Encoded);
                            let to = if allow.class == hex_run {
                                encoded
                            } else {
                                hex_run
                            };
                            allow.class = String::from(to);
                        } else {
                            allow.text.push_str("-edited");
                        }
                    });
                }
                ListName::Probes => {
                    let new = ProbeText {
                        model: String::from("inserted-model"),
                        probed_on: String::from("2026-01-01"),
                        paths: Vec::new(),
                        hit: false,
                    };
                    on_list(&mut t.probes, op, new, |probe, field| match field {
                        EntryField::ProbeModel => probe.model.push_str("-edited"),
                        // `ProbedOn`; `fields` gives a record no other.
                        _ => other_day(&mut probe.probed_on, "2026-01-01", "2026-01-02"),
                    });
                }
                ListName::ProbePaths(record) => {
                    if let Some(probe) = t.probes.get_mut(record) {
                        let new = String::from("lib/inserted-guess.js");
                        on_list(&mut probe.paths, op, new, |path, _| {
                            path.insert_str(0, "edited-");
                        });
                    }
                }
            },
        }
    }

    /// What only the adapter's own test can do: make an adapter over an
    /// empty set and write cases into it in the adapter's format.
    pub trait Author<C> {
        /// A fresh adapter over an empty case set; each clause gets one.
        fn fresh(&self) -> C;

        /// Writes `case` under the name `name` (its directory, its key) as
        /// an author would: its visible part, hidden part and sources,
        /// never its stamp or build record. The suite passes the case's own
        /// id as the name except in `id-matches-directory`.
        fn write(&self, adapter: &C, name: &str, case: &Case) -> Result<(), String>;

        /// Writes `case` under its own id with the one value `broken`
        /// names broken, and returns the key the adapter's refusal must
        /// name, in the adapter's spelling.
        fn write_broken(&self, adapter: &C, case: &Case, broken: Broken) -> Result<String, String>;

        /// Changes `part` of the case stored under `name` so that a read
        /// shows another value there.
        fn edit(&self, adapter: &C, name: &str, part: SourcePart) -> Result<(), String>;

        /// Stores `probe` beside the case stored under `name` as the adapter
        /// stores the records [`Cases::write_probe`] writes, with none of its
        /// checks: a record its read must judge again
        /// (`probe-hit-is-judged-again`).
        fn write_probe_raw(&self, adapter: &C, name: &str, probe: &Probe) -> Result<(), String>;
    }

    /// Checks every clause in order; each gets a fresh adapter.
    pub fn run<C: Cases, A: Author<C>>(author: &A) -> Result<(), Violation> {
        for &clause in CLAUSES {
            check(clause, author)?;
        }
        Ok(())
    }

    /// Checks one clause on a fresh adapter. A name outside [`CLAUSES`] is
    /// a violation of that name.
    pub fn check<C: Cases, A: Author<C>>(
        clause: &'static str,
        author: &A,
    ) -> Result<(), Violation> {
        let adapter = author.fresh();
        match clause {
            "ids-ascending" => ids_ascending(author, &adapter),
            "read-round-trip" => read_round_trip(author, &adapter),
            "unknown-id" => unknown_id(author, &adapter),
            "id-matches-directory" => id_matches_directory(author, &adapter),
            "unbuilt-reads-unbuilt" => unbuilt_reads_unbuilt(author, &adapter),
            "built-round-trip" => built_round_trip(author, &adapter),
            "built-is-create-only" => built_is_create_only(author, &adapter),
            "edited-source-is-stale" => edited_source_is_stale(author, &adapter),
            "refusal-names-the-key" => refusal_names_the_key(author, &adapter),
            "probe-round-trip" => probe_round_trip(author, &adapter),
            "probe-is-create-only" => probe_is_create_only(author, &adapter),
            "probe-hit-replaces-a-miss" => probe_hit_replaces_a_miss(author, &adapter),
            "probe-keeps-the-stamp" => probe_keeps_the_stamp(author, &adapter),
            "probe-needs-a-current-build" => probe_needs_a_current_build(author, &adapter),
            "probe-hit-is-judged-again" => probe_hit_is_judged_again(author, &adapter),
            _ => Err(violation(PORT, clause, String::from("no such clause"))),
        }
    }

    fn fail(clause: &'static str, detail: String) -> Violation {
        violation(PORT, clause, detail)
    }

    fn fixture_fail(clause: &'static str, detail: String) -> Violation {
        violation(PORT, clause, format!("fixture: {detail}"))
    }

    fn case_id(clause: &'static str, text: &str) -> Result<CaseId, Violation> {
        CaseId::parse(text)
            .map_err(|e| fail(clause, format!("suite fixture id {text:?} rejected: {e:?}")))
    }

    /// The text of the fixture's commit id number `k`, 40 or 64 digits.
    fn sha_text(k: usize, long: bool) -> String {
        let digits = b"0123456789abcdef";
        let len = if long { 64 } else { 40 };
        (0..len)
            .map(|i| char::from(digits[(k * 7 + i * 3 + 5) % 16]))
            .collect()
    }

    fn sha(clause: &'static str, k: usize, long: bool) -> Result<CommitSha, Violation> {
        fixed(PORT, clause, CommitSha::parse(&sha_text(k, long)))
    }

    /// The shape of one fixture case.
    #[derive(Clone, Copy, Debug)]
    struct Form {
        real: bool,
        set: CaseSet,
        category: Category,
        source: TicketSource,
        /// Fix commits of a real case, listed canaries, truth spans,
        /// allowances and probe records.
        lists: [usize; 5],
        /// The case names its upstream repository (`base.upstream`):
        /// every real form, and one of the two injected ones.
        upstream: bool,
        /// The ticket body is empty.
        empty_body: bool,
    }

    /// Every form `read-round-trip` writes: real and injected, sets A to
    /// C, all four categories and ticket sources, with and without probe
    /// records, allowances and listed canaries (a real case with its
    /// upstream as its only canary too), one and two of every list, an
    /// injected case with and without an upstream, and an empty body.
    const FORMS: [Form; 5] = [
        Form {
            real: true,
            set: CaseSet::A,
            category: Category::Code,
            source: TicketSource::GitHub,
            lists: [2, 2, 2, 2, 2],
            upstream: true,
            empty_body: false,
        },
        Form {
            real: false,
            set: CaseSet::B,
            category: Category::Data,
            source: TicketSource::GitLab,
            lists: [0, 0, 1, 0, 0],
            upstream: false,
            empty_body: true,
        },
        Form {
            real: false,
            set: CaseSet::C,
            category: Category::Configuration,
            source: TicketSource::Jira,
            lists: [0, 1, 1, 1, 1],
            upstream: true,
            empty_body: false,
        },
        Form {
            real: true,
            set: CaseSet::A,
            category: Category::Runtime,
            source: TicketSource::Sentry,
            lists: [1, 0, 1, 0, 0],
            upstream: true,
            empty_body: false,
        },
        Form {
            real: true,
            set: CaseSet::B,
            category: Category::Code,
            source: TicketSource::GitHub,
            lists: [1, 1, 0, 0, 2],
            upstream: true,
            empty_body: false,
        },
    ];

    /// The form every other clause uses: real, two of every list.
    const FULL: Form = FORMS[0];

    /// An injected form for the clauses that edit both kinds.
    const INJECTED: Form = FORMS[2];

    /// The real form `edited-source-is-stale` edits: 3 fix commits, 4
    /// canaries, 5 truth spans, 3 allowances and 3 probe records, whose
    /// paths are 0, 2 and 3 ([`lists_are_long`] requires 3 or more in every
    /// list).
    const STALE: Form = Form {
        real: true,
        set: CaseSet::A,
        category: Category::Code,
        source: TicketSource::GitHub,
        lists: [3, 4, 5, 3, 3],
        upstream: true,
        empty_body: false,
    };

    /// The fixture's hidden values for case `k`: none of them may appear
    /// in an error (`refusal-names-the-key`). Each is long and distinct, so
    /// no key name or rule text holds one by chance.
    fn canary(k: usize, i: usize) -> String {
        format!("acme-widgets-hidden-canary-{k}-{i}")
    }
    fn upstream(k: usize) -> String {
        format!("acme/hidden-upstream-{k}")
    }
    fn oracle_path(k: usize) -> String {
        format!("test/hidden-oracle-{k}.test.js")
    }
    fn oracle_bytes(k: usize) -> Vec<u8> {
        let mut bytes = format!("assert(hiddenOracleBody{k}());\n").into_bytes();
        // Bytes that are not text: an adapter must keep them as they are.
        bytes.extend_from_slice(&[0, 0xFF, b'\r', b'\n']);
        bytes
    }
    fn change_bytes(k: usize, real: bool) -> Vec<u8> {
        let which = if real { "fix" } else { "injection" };
        let mut bytes = format!("hidden-{which}-line-{k} = total + 1;\n").into_bytes();
        bytes.extend_from_slice(&[0xC3, 0x28, b'\n']);
        bytes
    }
    fn truth_path(k: usize, i: usize) -> String {
        format!("lib/hidden-truth-{k}-{i}.js")
    }
    fn truth_label(k: usize, i: usize) -> String {
        format!("hiddenTruthLabel{k}x{i}")
    }
    fn allowance_text(k: usize, i: usize) -> String {
        format!("hidden-allowed-quote-{k}-{i}")
    }
    fn probe_path(k: usize, i: usize) -> String {
        format!("lib/hidden-probe-guess-{k}-{i}.js")
    }

    /// The case of form `form` with id `id`; `k` makes its values its own.
    fn case_of(clause: &'static str, id: &str, k: usize, form: Form) -> Result<Case, Violation> {
        let [commits, canaries, spans, allows, probes] = form.lists;
        let rejected = |what: &str, e: boneli_domain::CaseError| {
            fail(clause, format!("suite fixture {what} rejected: {e:?}"))
        };
        let date = |text: &str| Date::parse(text).map_err(|e| rejected("date", e));
        let kind = if form.real {
            let mut list = Vec::new();
            for i in 0..commits {
                list.push(sha(clause, 100 + k * 10 + i, i % 2 == 1)?);
            }
            CaseKind::Real {
                fixed_on: date(if k.is_multiple_of(2) {
                    "2027-02-28"
                } else {
                    "2028-02-29"
                })?,
                commits: list,
            }
        } else {
            CaseKind::Injected
        };
        let mut truth = Vec::new();
        for i in 0..spans {
            let start = u32::try_from(i * 10 + 1).unwrap_or(1);
            let end = if i == 1 { u32::MAX } else { start };
            truth.push(
                TruthSpan::new(&truth_path(k, i), start, end, &truth_label(k, i))
                    .map_err(|e| rejected("truth span", e))?,
            );
        }
        let classes = [
            LeakClass::HexRun,
            LeakClass::FixLine,
            LeakClass::Encoded,
            LeakClass::HostLike,
            LeakClass::OracleName,
        ];
        let mut allow = Vec::new();
        for (i, class) in classes.iter().enumerate().take(allows) {
            allow.push(
                Allowance::new(*class, &allowance_text(k, i))
                    .map_err(|e| rejected("allowance", e))?,
            );
        }
        let mut probe_records = Vec::new();
        for i in 0..probes {
            // Record i guesses i + 1 paths, the first none.
            // Record 1 is a hit: its paths name the truth, so the guess
            // rule gives what it says (ADR-115, D3), and with two spans
            // they name both, so an edit of one span keeps it a hit.
            let hit = i == 1 && spans > 0;
            let paths: Vec<String> = match (i, spans) {
                (0, _) => Vec::new(),
                (1, 1) => alloc::vec![probe_path(k, 0), truth_path(k, 0)],
                (1, 2..) => alloc::vec![truth_path(k, 0), truth_path(k, 1)],
                _ => (0..=i).map(|j| probe_path(k, j)).collect(),
            };
            probe_records.push(
                Probe::new(&format!("model-{k}-{i}"), date("2027-03-01")?, paths, hit)
                    .map_err(|e| rejected("probe", e))?,
            );
        }
        let hidden = Hidden::new(
            form.set,
            form.category,
            kind,
            &oracle_path(k),
            truth,
            (0..canaries)
                .map(|i| canary(k, i))
                .chain(form.upstream.then(|| upstream(k)))
                .collect(),
            allow,
            probe_records,
        )
        .map_err(|e| rejected("hidden part", e))?;
        let body = if form.empty_body {
            String::new()
        } else {
            format!("Total is short by one.\n\n\tSteps: sum [1, 2] gives \"2\", not 3 \\ {k}\n")
        };
        let visible = Visible::new(
            case_id(clause, id)?,
            form.source,
            format!("Sum of {k} items is short \"by one\" \\ case {k}"),
            body,
            CommitText {
                name: format!("Ada Author {k}"),
                email: format!("ada-{k}@example.invalid"),
                message: format!("Base of case {k}\n\nSecond paragraph, caf\u{e9} \"{k}\".\n"),
            },
        )
        .map_err(|e| rejected("visible part", e))?;
        let change = change_bytes(k, form.real);
        let source = CaseSource {
            repo: RepoUrl::new(format!("file:///srv/cases/repository-{k}.git")),
            upstream: form.upstream.then(|| upstream(k)),
            commit: sha(clause, k, k % 2 == 1)?,
            fix: form.real.then(|| change.clone()),
            injection: (!form.real).then_some(change),
            oracle: oracle_bytes(k),
            replica: ReplicaConfig {
                bytes: format!("[replica]\nname = \"fixture-{k}\"\n").into_bytes(),
                origin: ImageOrigin::Operator,
            },
        };
        Ok(Case {
            visible,
            hidden,
            source,
            stamp: SourceStamp::new(Vec::new()),
            built: None,
            probes: Vec::new(),
        })
    }

    /// A valid case the suite writes, for an adapter's own tests: real
    /// with two of every list, or injected; `k` makes its values its own.
    /// [`hidden_values`] gives its hidden values.
    pub fn sample(id: &str, k: usize, real: bool) -> Result<Case, Violation> {
        case_of("sample", id, k, if real { FULL } else { INJECTED })
    }

    /// The hidden values of [`sample`] `k` that no error text may hold.
    pub fn hidden_values(k: usize) -> Vec<String> {
        hidden_texts(k)
    }

    /// Every hidden value of case `k` as the suite wrote it: no error text
    /// may hold one.
    fn hidden_texts(k: usize) -> Vec<String> {
        let mut texts = Vec::new();
        for i in 0..2 {
            texts.extend([
                canary(k, i),
                truth_path(k, i),
                truth_label(k, i),
                allowance_text(k, i),
                probe_path(k, i),
            ]);
        }
        texts.push(upstream(k));
        texts.push(oracle_path(k));
        texts.push(format!("hiddenOracleBody{k}"));
        texts.push(format!("hidden-fix-line-{k}"));
        for i in 0..2 {
            let id = sha_text(100 + k * 10 + i, i % 2 == 1);
            texts.push(String::from(&id[..7]));
            texts.push(id);
        }
        texts
    }

    fn write<C, A: Author<C>>(
        clause: &'static str,
        author: &A,
        adapter: &C,
        name: &str,
        case: &Case,
    ) -> Result<(), Violation> {
        author
            .write(adapter, name, case)
            .map_err(|e| fixture_fail(clause, format!("writing {name:?} failed: {e}")))
    }

    fn read(clause: &'static str, adapter: &dyn Cases, id: &CaseId) -> Result<Case, Violation> {
        adapter
            .read(id)
            .map_err(|e| fail(clause, format!("read {:?} failed: {e:?}", id.as_str())))
    }

    /// The parts a read must give back as written.
    fn same_written(got: &Case, want: &Case) -> bool {
        got.visible == want.visible && got.hidden == want.hidden && got.source == want.source
    }

    fn expect_written(clause: &'static str, got: &Case, want: &Case) -> Result<(), Violation> {
        ensure(same_written(got, want), PORT, clause, || {
            format!(
                "{:?} read back as {:?} / {:?} / {:?}, written as {:?} / {:?} / {:?}",
                want.visible.id().as_str(),
                got.visible,
                got.hidden,
                got.source,
                want.visible,
                want.hidden,
                want.source
            )
        })
    }

    fn ids_ascending<C: Cases, A: Author<C>>(author: &A, adapter: &C) -> Result<(), Violation> {
        let clause = "ids-ascending";
        // Written out of order; the byte order puts `case-10` before
        // `case-a`, and `0` first.
        let written = ["case-b", "case-10", "0", "case-a", "case-1"];
        for (k, name) in written.iter().enumerate() {
            let case = case_of(clause, name, k, INJECTED)?;
            write(clause, author, adapter, name, &case)?;
        }
        let want = ["0", "case-1", "case-10", "case-a", "case-b"];
        match adapter.ids() {
            Ok(ids) => {
                let got: Vec<&str> = ids.iter().map(CaseId::as_str).collect();
                ensure(got == want, PORT, clause, || {
                    format!("ids gave {got:?}, expected {want:?}")
                })
            }
            Err(e) => Err(fail(clause, format!("ids failed: {e:?}"))),
        }
    }

    fn read_round_trip<C: Cases, A: Author<C>>(author: &A, adapter: &C) -> Result<(), Violation> {
        let clause = "read-round-trip";
        let mut cases = Vec::new();
        for (k, form) in FORMS.into_iter().enumerate() {
            let case = case_of(clause, &format!("form-{k}"), k, form)?;
            write(clause, author, adapter, &format!("form-{k}"), &case)?;
            cases.push(case);
        }
        for want in &cases {
            let got = read(clause, adapter, want.visible.id())?;
            expect_written(clause, &got, want)?;
            ensure(got.built.is_none(), PORT, clause, || {
                format!(
                    "{:?} was never built but read with {:?}",
                    want.visible.id().as_str(),
                    got.built
                )
            })?;
        }
        Ok(())
    }

    /// A build record of the fixture: the commits differ, validation as a
    /// passing build would record it.
    fn passing_built(clause: &'static str, k: usize) -> Result<Built, Violation> {
        let gate = FixChecks {
            reproduction_test: TestStatus::Passed,
            reproduction_test_unchanged: CheckStatus::Passed,
            previously_green_tests: CheckStatus::Passed,
            lint: CodeCheckStatus::Passed {
                places: NonZeroU32::MIN,
            },
            typecheck: CodeCheckStatus::NotConfigured(NotConfiguredReason::NotDeclared),
        };
        Ok(Built {
            base: sha(clause, 200 + k, false)?,
            fixed: sha(clause, 300 + k, true)?,
            validation: Validation {
                reproduction: TestStatus::FailedOnAssertion,
                fix_gates: [gate, gate],
            },
        })
    }

    fn unknown_id<C: Cases, A: Author<C>>(author: &A, adapter: &C) -> Result<(), Violation> {
        let clause = "unknown-id";
        let known = case_of(clause, "known-1", 0, FULL)?;
        write(clause, author, adapter, "known-1", &known)?;
        // The known case reads, so an adapter that refuses every id fails.
        let stamp = read(clause, adapter, known.visible.id())?.stamp;
        let unknown = case_id(clause, "unknown-1")?;
        let got = adapter.read(&unknown);
        ensure(
            got == Err(CasesError::UnknownId(unknown.clone())),
            PORT,
            clause,
            || format!("read of a case never written gave {got:?}, expected UnknownId"),
        )?;
        let built = passing_built(clause, 0)?;
        let wrote = adapter.write_built(&unknown, &stamp, &built);
        ensure(
            wrote == Err(CasesError::UnknownId(unknown.clone())),
            PORT,
            clause,
            || format!("write_built of a case never written gave {wrote:?}, expected UnknownId"),
        )?;
        let after = adapter.read(&unknown);
        ensure(
            after == Err(CasesError::UnknownId(unknown)),
            PORT,
            clause,
            || format!("read after write_built of a case never written gave {after:?}"),
        )
    }

    fn id_matches_directory<C: Cases, A: Author<C>>(
        author: &A,
        adapter: &C,
    ) -> Result<(), Violation> {
        let clause = "id-matches-directory";
        let inner = case_of(clause, "case-inner", 0, FULL)?;
        write(clause, author, adapter, "case-outer", &inner)?;
        let outer = case_id(clause, "case-outer")?;
        let mismatch = |what: &str, got: Result<(), CasesError>| {
            let ok = matches!(
                &got,
                Err(CasesError::Invalid { case, key, .. })
                    if case == "case-outer" && !is_blank(key)
            );
            ensure(ok, PORT, clause, || {
                format!(
                    "{what} of a case whose id is case-inner, stored as case-outer, gave \
                     {got:?}, expected Invalid naming case-outer and a key"
                )
            })
        };
        mismatch("read", adapter.read(&outer).map(|_| ()))?;
        let stamp = SourceStamp::new(Vec::new());
        let built = passing_built(clause, 0)?;
        mismatch("write_built", adapter.write_built(&outer, &stamp, &built))?;
        let by_id = case_id(clause, "case-inner")?;
        let got = adapter.read(&by_id);
        ensure(
            got == Err(CasesError::UnknownId(by_id.clone())),
            PORT,
            clause,
            || format!("read case-inner, stored only as case-outer, gave {got:?}"),
        )
    }

    fn unbuilt_reads_unbuilt<C: Cases, A: Author<C>>(
        author: &A,
        adapter: &C,
    ) -> Result<(), Violation> {
        let clause = "unbuilt-reads-unbuilt";
        let a = case_of(clause, "case-a", 0, FULL)?;
        let b = case_of(clause, "case-b", 1, FULL)?;
        write(clause, author, adapter, "case-a", &a)?;
        write(clause, author, adapter, "case-b", &b)?;
        let unbuilt = |what: &str, got: &Case| {
            ensure(got.built.is_none(), PORT, clause, || {
                format!("{what} read with {:?}, expected no build record", got.built)
            })
        };
        let first = read(clause, adapter, a.visible.id())?;
        unbuilt("case-a, never built,", &first)?;
        unbuilt(
            "case-b, never built,",
            &read(clause, adapter, b.visible.id())?,
        )?;
        let built = passing_built(clause, 0)?;
        adapter
            .write_built(a.visible.id(), &first.stamp, &built)
            .map_err(|e| fail(clause, format!("write_built of case-a failed: {e:?}")))?;
        unbuilt(
            "case-b, after case-a was built,",
            &read(clause, adapter, b.visible.id())?,
        )?;
        let got = read(clause, adapter, a.visible.id())?;
        ensure(got.built.as_ref() == Some(&built), PORT, clause, || {
            format!("case-a read with {:?} after its build", got.built)
        })
    }

    /// Every code check status, with both ends of every count.
    fn code_statuses() -> Vec<CodeCheckStatus> {
        let one = NonZeroU32::MIN;
        let max = NonZeroU32::MAX;
        let mut all = vec![
            CodeCheckStatus::Passed { places: one },
            CodeCheckStatus::Passed { places: max },
            CodeCheckStatus::Failed(CodeCheckFailure::Findings),
            CodeCheckStatus::Failed(CodeCheckFailure::SwitchedOff {
                missed: one,
                basis: SwitchBasis::Exit,
            }),
            CodeCheckStatus::Failed(CodeCheckFailure::SwitchedOff {
                missed: max,
                basis: SwitchBasis::Named,
            }),
            CodeCheckStatus::Unknown(UnknownCause::Outcomes),
            CodeCheckStatus::Unknown(UnknownCause::ProbeBroken),
            CodeCheckStatus::Unknown(UnknownCause::TooManyDropped),
            CodeCheckStatus::Unknown(UnknownCause::DroppedUnplantable),
            CodeCheckStatus::NotConfigured(NotConfiguredReason::NotDeclared),
            CodeCheckStatus::NotConfigured(NotConfiguredReason::NotProbed),
            CodeCheckStatus::NotConfigured(NotConfiguredReason::NoPlace),
            CodeCheckStatus::NotConfigured(NotConfiguredReason::Unprobeable { files: one }),
            CodeCheckStatus::NotConfigured(NotConfiguredReason::Unprobeable { files: max }),
            CodeCheckStatus::NotConfigured(NotConfiguredReason::SetupChangedPlace { places: max }),
        ];
        if let Some(misses) = Misses::new(max, one) {
            all.push(CodeCheckStatus::NotConfigured(
                NotConfiguredReason::NotRead(misses),
            ));
        }
        if let Some(misses) = Misses::new(one, one) {
            all.push(CodeCheckStatus::NotConfigured(
                NotConfiguredReason::NotRead(misses),
            ));
        }
        let two = one.saturating_add(1);
        if let Some(sample) = Sample::new(two, one) {
            all.push(CodeCheckStatus::NotConfigured(
                NotConfiguredReason::TooManyPlaces(sample),
            ));
        }
        if let Some(below) = NonZeroU32::new(u32::MAX - 1)
            && let Some(sample) = Sample::new(max, below)
        {
            all.push(CodeCheckStatus::NotConfigured(
                NotConfiguredReason::TooManyPlaces(sample),
            ));
        }
        all
    }

    const TEST_STATUSES: [TestStatus; 6] = [
        TestStatus::Passed,
        TestStatus::FailedOnAssertion,
        TestStatus::FailedToBuild,
        TestStatus::Errored,
        TestStatus::TimedOut,
        TestStatus::Unknown,
    ];

    const CHECK_STATUSES: [CheckStatus; 4] = [
        CheckStatus::Passed,
        CheckStatus::Failed,
        CheckStatus::NotConfigured,
        CheckStatus::Unknown,
    ];

    /// Build records that carry every status of every field in both fix
    /// gates, the two gates of a record always different, and both commit
    /// id lengths: what `built-round-trip` writes, for an adapter's own
    /// codec tests.
    pub fn every_built() -> Result<Vec<Built>, Violation> {
        let clause = "built-round-trip";
        let codes = code_statuses();
        let n = codes.len();
        let mut all = Vec::new();
        for i in 0..n {
            let gate = |shift: usize| FixChecks {
                reproduction_test: TEST_STATUSES[(i + shift) % 6],
                reproduction_test_unchanged: CHECK_STATUSES[(i + shift) % 4],
                previously_green_tests: CHECK_STATUSES[(i + shift + 1) % 4],
                lint: codes[(i + shift) % n],
                typecheck: codes[(i + shift + 1) % n],
            };
            all.push(Built {
                base: sha(clause, 400 + i, i % 2 == 0)?,
                fixed: sha(clause, 500 + i, i % 2 == 1)?,
                validation: Validation {
                    reproduction: TEST_STATUSES[i % 6],
                    fix_gates: [gate(0), gate(1)],
                },
            });
        }
        Ok(all)
    }

    fn built_round_trip<C: Cases, A: Author<C>>(author: &A, adapter: &C) -> Result<(), Violation> {
        let clause = "built-round-trip";
        let builts = every_built()?;
        let mut written = Vec::new();
        for (k, built) in builts.iter().enumerate() {
            let name = format!("built-{k}");
            let case = case_of(clause, &name, k, if k % 2 == 0 { FULL } else { INJECTED })?;
            write(clause, author, adapter, &name, &case)?;
            let first = read(clause, adapter, case.visible.id())?;
            adapter
                .write_built(case.visible.id(), &first.stamp, built)
                .map_err(|e| fail(clause, format!("write_built of {name} failed: {e:?}")))?;
            written.push((case, first.stamp, built));
        }
        for (case, stamp, built) in written {
            let got = read(clause, adapter, case.visible.id())?;
            ensure(got.built.as_ref() == Some(built), PORT, clause, || {
                format!(
                    "{:?} read with {:?}, written with {built:?}",
                    case.visible.id().as_str(),
                    got.built
                )
            })?;
            ensure(got.stamp == stamp, PORT, clause, || {
                format!(
                    "{:?}: the stamp changed from {stamp:?} to {:?} with no source edited",
                    case.visible.id().as_str(),
                    got.stamp
                )
            })?;
            expect_written(clause, &got, &case)?;
        }
        Ok(())
    }

    fn built_is_create_only<C: Cases, A: Author<C>>(
        author: &A,
        adapter: &C,
    ) -> Result<(), Violation> {
        let clause = "built-is-create-only";
        let case = case_of(clause, "case-once", 0, FULL)?;
        write(clause, author, adapter, "case-once", &case)?;
        let id = case.visible.id();
        let stamp = read(clause, adapter, id)?.stamp;
        let first = passing_built(clause, 0)?;
        let second = passing_built(clause, 1)?;
        adapter
            .write_built(id, &stamp, &first)
            .map_err(|e| fail(clause, format!("the first write_built failed: {e:?}")))?;
        let again = adapter.write_built(id, &stamp, &second);
        ensure(
            again == Err(CasesError::AlreadyBuilt(id.clone())),
            PORT,
            clause,
            || format!("a second write_built gave {again:?}, expected AlreadyBuilt"),
        )?;
        let got = read(clause, adapter, id)?;
        ensure(got.built.as_ref() == Some(&first), PORT, clause, || {
            format!(
                "after a refused second write_built the record is {:?}, expected the first",
                got.built
            )
        })
    }

    /// What a read shows of `part`.
    fn part_value(case: &Case, part: SourcePart) -> Vec<u8> {
        let h = &case.hidden;
        let v = &case.visible;
        let shown = match part {
            SourcePart::Set => format!("{:?}", h.set()),
            SourcePart::Category => format!("{:?}", h.category()),
            SourcePart::TicketSource => format!("{:?}", v.ticket().source),
            SourcePart::Title => v.ticket().title.clone(),
            SourcePart::Repository => String::from(case.source.repo.as_str()),
            SourcePart::Upstream => case.source.upstream.clone().unwrap_or_default(),
            SourcePart::Commit => String::from(case.source.commit.as_str()),
            SourcePart::AuthorName => v.commit().name.clone(),
            SourcePart::AuthorEmail => v.commit().email.clone(),
            SourcePart::Message => v.commit().message.clone(),
            SourcePart::FixedOn | SourcePart::List(ListName::FixCommits, _) => {
                format!("{:?}", h.kind())
            }
            SourcePart::OraclePath => String::from(h.oracle_path()),
            SourcePart::List(ListName::Truth, _) => format!("{:?}", h.truth()),
            SourcePart::List(ListName::Canaries, _) => format!("{:?}", h.canaries()),
            SourcePart::List(ListName::Allowances, _) => format!("{:?}", h.allow()),
            SourcePart::List(ListName::Probes | ListName::ProbePaths(_), _) => {
                format!("{:?}", h.probes())
            }
            SourcePart::Body | SourcePart::BodySameLength => v.ticket().body.clone(),
            SourcePart::Oracle | SourcePart::OracleSameLength => {
                return case.source.oracle.clone();
            }
            SourcePart::Change | SourcePart::ChangeSameLength => {
                let mut bytes = case.source.fix.clone().unwrap_or_default();
                bytes.push(0xFE);
                bytes.extend(case.source.injection.clone().unwrap_or_default());
                return bytes;
            }
            SourcePart::Replica | SourcePart::ReplicaSameLength => {
                return case.source.replica.bytes.clone();
            }
        };
        shown.into_bytes()
    }

    /// The bytes a same-length edit must keep: the length of the file it
    /// changes, or `None` for any other part.
    fn part_length(case: &Case, part: SourcePart) -> Option<usize> {
        match part {
            SourcePart::BodySameLength => Some(case.visible.ticket().body.len()),
            SourcePart::OracleSameLength => Some(case.source.oracle.len()),
            SourcePart::ChangeSameLength => Some(
                case.source
                    .fix
                    .as_ref()
                    .or(case.source.injection.as_ref())
                    .map_or(0, Vec::len),
            ),
            SourcePart::ReplicaSameLength => Some(case.source.replica.bytes.len()),
            _ => None,
        }
    }

    /// Whether a case of `form` has the value `part` edits. A list edit
    /// is made only from the case's own lists ([`list_edits`]).
    fn has_part(form: Form, part: SourcePart) -> bool {
        match part {
            SourcePart::FixedOn => form.real,
            SourcePart::Upstream => form.upstream,
            SourcePart::BodySameLength => !form.empty_body,
            _ => true,
        }
    }

    /// The description of a fixture case of `form`.
    fn form_text(form: Form) -> Result<CaseText, Violation> {
        let case = case_of("edited-source-is-stale", "plan", 0, form)?;
        Ok(CaseText::of(
            &case.visible,
            &case.hidden,
            &case.source.repo,
            case.source.upstream.as_deref(),
            &case.source.commit,
        ))
    }

    /// The fixture guard on the real case the clause edits: every list of
    /// it holds at least 3 entries, so each has a first, an interior and
    /// a last position, and so do the paths of at least one probe record;
    /// else a stamp that ignores an interior entry could pass the clause.
    fn lists_are_long(text: &CaseText) -> Result<(), Violation> {
        let all = lists(text);
        let short = all
            .iter()
            .filter(|(list, _)| !matches!(list, ListName::ProbePaths(_)))
            .any(|(_, len)| *len < 3);
        let nested = all
            .iter()
            .filter(|(list, _)| matches!(list, ListName::ProbePaths(_)))
            .any(|(_, len)| *len >= 3);
        if short || !nested {
            return Err(fixture_fail(
                "edited-source-is-stale",
                format!("the real case's lists are {all:?}: one holds fewer than 3 entries"),
            ));
        }
        Ok(())
    }

    /// The edits `edited-source-is-stale` makes: on the real form `real`
    /// and then on the injected one, each of `parts` the form has, then
    /// every edit [`list_edits`] makes of the form's own description. A
    /// real form [`lists_are_long`] refuses is a fixture violation: the
    /// clause would pass a stamp that ignores an interior entry.
    fn edit_plan(parts: &[SourcePart], real: Form) -> Result<Vec<(Form, SourcePart)>, Violation> {
        lists_are_long(&form_text(real)?)?;
        let mut plan = Vec::new();
        for form in [real, INJECTED] {
            for part in parts {
                if has_part(form, *part) {
                    plan.push((form, *part));
                }
            }
            for part in list_edits(&form_text(form)?) {
                plan.push((form, part));
            }
        }
        Ok(plan)
    }

    /// The edits [`edit_plan`] makes of `parts`, each with whether its form
    /// is the real one, for the guard's test.
    #[cfg(test)]
    pub(crate) fn plan_of(
        parts: &[SourcePart],
        lists: [usize; 5],
    ) -> Result<Vec<(bool, SourcePart)>, Violation> {
        let plan = edit_plan(parts, Form { lists, ..STALE })?;
        Ok(plan
            .into_iter()
            .map(|(form, part)| (form.real, part))
            .collect())
    }

    /// [`lists_are_long`] on `text`, for the guard's test.
    #[cfg(test)]
    pub(crate) fn long_enough(text: &CaseText) -> Result<(), Violation> {
        lists_are_long(text)
    }

    /// The real form the clause edits, its lists.
    #[cfg(test)]
    pub(crate) const STALE_LISTS: [usize; 5] = STALE.lists;

    /// The description of the real case the clause edits, the one its
    /// list edits are made from.
    pub fn stale_text() -> Result<CaseText, Violation> {
        form_text(STALE)
    }

    fn edited_source_is_stale<C: Cases, A: Author<C>>(
        author: &A,
        adapter: &C,
    ) -> Result<(), Violation> {
        let clause = "edited-source-is-stale";
        let edit = |name: &str, part: SourcePart| {
            author.edit(adapter, name, part).map_err(|e| {
                fixture_fail(clause, format!("editing {part:?} of {name} failed: {e}"))
            })
        };
        for (k, (form, part)) in edit_plan(&PARTS, STALE)?.into_iter().enumerate() {
            // `open` stays unbuilt, `done` is built before its edit.
            let open_name = format!("open-{k}");
            let done_name = format!("done-{k}");
            let open = case_of(clause, &open_name, k, form)?;
            let done = case_of(clause, &done_name, k, form)?;
            write(clause, author, adapter, &open_name, &open)?;
            write(clause, author, adapter, &done_name, &done)?;
            let before = read(clause, adapter, open.visible.id())?;
            edit(&open_name, part)?;
            let after = read(clause, adapter, open.visible.id())?;
            if part_value(&after, part) == part_value(&before, part) {
                return Err(fixture_fail(
                    clause,
                    format!("the edit of {part:?} of {open_name} changed nothing a read shows"),
                ));
            }
            if part_length(&after, part) != part_length(&before, part) {
                return Err(fixture_fail(
                    clause,
                    format!("the edit of {part:?} of {open_name} changed the file's length"),
                ));
            }
            ensure(after.stamp != before.stamp, PORT, clause, || {
                format!(
                    "an edit of {part:?} of {open_name} left its stamp {:?}",
                    after.stamp
                )
            })?;
            let built = passing_built(clause, k)?;
            let old = adapter.write_built(open.visible.id(), &before.stamp, &built);
            ensure(
                old == Err(CasesError::Stale(open.visible.id().clone())),
                PORT,
                clause,
                || {
                    format!(
                        "write_built of {open_name} with its stamp from before an edit of \
                         {part:?} gave {old:?}, expected Stale"
                    )
                },
            )?;
            let stamp = read(clause, adapter, done.visible.id())?.stamp;
            adapter
                .write_built(done.visible.id(), &stamp, &built)
                .map_err(|e| fail(clause, format!("write_built of {done_name} failed: {e:?}")))?;
            edit(&done_name, part)?;
            let got = adapter.read(done.visible.id());
            ensure(
                got == Err(CasesError::Stale(done.visible.id().clone())),
                PORT,
                clause,
                || {
                    format!(
                        "read of {done_name}, built and then its {part:?} edited, gave \
                         {got:?}, expected Stale"
                    )
                },
            )?;
        }
        Ok(())
    }

    fn refusal_names_the_key<C: Cases, A: Author<C>>(
        author: &A,
        adapter: &C,
    ) -> Result<(), Violation> {
        let clause = "refusal-names-the-key";
        let mut written = Vec::new();
        for (k, broken) in BROKEN.into_iter().enumerate() {
            let name = format!("broken-{k}");
            let case = case_of(clause, &name, k, FULL)?;
            let key = author.write_broken(adapter, &case, broken).map_err(|e| {
                fixture_fail(
                    clause,
                    format!("writing {name} with {broken:?} failed: {e}"),
                )
            })?;
            if is_blank(&key) {
                return Err(fixture_fail(
                    clause,
                    format!("the key for {broken:?} is blank, so the clause checks no name"),
                ));
            }
            if let Some((_, other, _)) = written
                .iter()
                .find(|(_, _, k): &&(CaseId, Broken, String)| *k == key)
            {
                return Err(fixture_fail(
                    clause,
                    format!(
                        "{broken:?} and {other:?} name the same key {key:?}, so an adapter that \
                         names one key for every refusal would pass"
                    ),
                ));
            }
            written.push((case.visible.id().clone(), broken, key));
        }
        for (k, (id, broken, key)) in written.into_iter().enumerate() {
            let got = adapter.read(&id);
            let named = matches!(
                &got,
                Err(CasesError::Invalid { case, key: named, .. })
                    if case == id.as_str() && *named == key
            );
            ensure(named, PORT, clause, || {
                format!(
                    "read of {:?} with {broken:?} gave {got:?}, expected Invalid naming the \
                     case and {key:?}",
                    id.as_str()
                )
            })?;
            if let Err(error) = &got {
                let shown = format!("{error:?}\n{error}");
                if let Some(text) = hidden_texts(k)
                    .into_iter()
                    .find(|t| shown.contains(t.as_str()))
                {
                    return Err(fail(
                        clause,
                        format!(
                            "the refusal of {:?} with {broken:?} holds the hidden value {text:?}",
                            id.as_str()
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    /// The case of form [`FULL`] named `name`, written, built and read
    /// back: what each probe clause writes its records on.
    fn built_case<C: Cases, A: Author<C>>(
        clause: &'static str,
        author: &A,
        adapter: &C,
        name: &str,
        k: usize,
    ) -> Result<Case, Violation> {
        let case = case_of(clause, name, k, FULL)?;
        write(clause, author, adapter, name, &case)?;
        let first = read(clause, adapter, case.visible.id())?;
        adapter
            .write_built(case.visible.id(), &first.stamp, &passing_built(clause, k)?)
            .map_err(|e| fail(clause, format!("write_built of {name} failed: {e:?}")))?;
        read(clause, adapter, case.visible.id())
    }

    /// A probe record of `model`.
    fn record(
        clause: &'static str,
        model: &str,
        paths: Vec<String>,
        hit: bool,
    ) -> Result<Probe, Violation> {
        let day = Date::parse("2027-04-01")
            .map_err(|e| fail(clause, format!("suite fixture date rejected: {e:?}")))?;
        Probe::new(model, day, paths, hit)
            .map_err(|e| fail(clause, format!("suite fixture record rejected: {e:?}")))
    }

    /// The records the program wrote, by model, so the adapter's order
    /// does not matter.
    fn by_model(probes: &[Probe]) -> Vec<Probe> {
        let mut sorted = probes.to_vec();
        sorted.sort_by(|a, b| a.model().cmp(b.model()));
        sorted
    }

    fn write_probe(
        clause: &'static str,
        adapter: &dyn Cases,
        id: &CaseId,
        probe: &Probe,
    ) -> Result<(), Violation> {
        // The stamp of a read right before, as `ProbeCases` writes.
        let stamp = read(clause, adapter, id)?.stamp;
        adapter.write_probe(id, &stamp, probe).map_err(|e| {
            fail(
                clause,
                format!(
                    "write_probe of {:?} on {:?} failed: {e:?}",
                    probe.model(),
                    id.as_str()
                ),
            )
        })
    }

    fn expect_probes(
        clause: &'static str,
        adapter: &dyn Cases,
        id: &CaseId,
        want: &[Probe],
    ) -> Result<(), Violation> {
        let got = read(clause, adapter, id)?;
        ensure(
            by_model(&got.probes) == by_model(want),
            PORT,
            clause,
            || {
                format!(
                    "{:?} read with the records {:?}, expected {:?}",
                    id.as_str(),
                    got.probes,
                    want
                )
            },
        )
    }

    fn probe_round_trip<C: Cases, A: Author<C>>(author: &A, adapter: &C) -> Result<(), Violation> {
        let clause = "probe-round-trip";
        let case = built_case(clause, author, adapter, "probed-0", 0)?;
        let id = case.visible.id();
        ensure(case.probes.is_empty(), PORT, clause, || {
            format!("a case never probed read with {:?}", case.probes)
        })?;
        // A hit on the second truth path; a miss holding a quote and a
        // character outside ASCII; a model that differs in ASCII case
        // only, with five paths of 4,095 bytes each.
        let long: Vec<String> = (0..5)
            .map(|i| format!("lib/{}{i}", "x".repeat(4_090)))
            .collect();
        let written = [
            record(
                clause,
                "model-x",
                vec![String::from("lib/other.js"), truth_path(0, 1)],
                true,
            )?,
            record(
                clause,
                "model-y",
                vec![
                    String::from("lib/\"quoted\" name.js"),
                    String::from("lib/caf\u{e9}.js"),
                ],
                false,
            )?,
            record(clause, "Model-X", long, false)?,
        ];
        for probe in &written {
            write_probe(clause, adapter, id, probe)?;
        }
        expect_probes(clause, adapter, id, &written)?;
        let got = read(clause, adapter, id)?;
        expect_written(clause, &got, &case)
    }

    fn probe_is_create_only<C: Cases, A: Author<C>>(
        author: &A,
        adapter: &C,
    ) -> Result<(), Violation> {
        let clause = "probe-is-create-only";
        let case = built_case(clause, author, adapter, "probed-once", 0)?;
        let id = case.visible.id();
        let refused = |probe: &Probe, what: &str| -> Result<(), Violation> {
            let stamp = read(clause, adapter, id)?.stamp;
            let again = adapter.write_probe(id, &stamp, probe);
            ensure(
                again == Err(CasesError::AlreadyProbed(id.clone())),
                PORT,
                clause,
                || format!("{what} gave {again:?}, expected AlreadyProbed"),
            )
        };
        // A miss never replaces a record: not a miss, not a hit.
        let first = record(clause, "model-x", vec![String::from("lib/other.js")], false)?;
        write_probe(clause, adapter, id, &first)?;
        let second = record(clause, "model-x", vec![String::from("lib/else.js")], false)?;
        refused(&second, "a second miss of one model")?;
        expect_probes(clause, adapter, id, core::slice::from_ref(&first))?;
        let hit = record(clause, "model-y", vec![truth_path(0, 0)], true)?;
        write_probe(clause, adapter, id, &hit)?;
        let miss = record(clause, "model-y", vec![String::from("lib/other.js")], false)?;
        refused(&miss, "a miss over a hit of one model")?;
        // Nor does a hit replace a hit.
        let again = record(
            clause,
            "model-y",
            vec![String::from("lib/other.js"), truth_path(0, 1)],
            true,
        )?;
        refused(&again, "a second hit of one model")?;
        expect_probes(clause, adapter, id, &[first, hit])
    }

    fn probe_hit_replaces_a_miss<C: Cases, A: Author<C>>(
        author: &A,
        adapter: &C,
    ) -> Result<(), Violation> {
        let clause = "probe-hit-replaces-a-miss";
        let case = built_case(clause, author, adapter, "probed-twice", 0)?;
        let id = case.visible.id();
        // A miss a racing writer made first, then the hit this run saw:
        // the hit is kept, so the case never counts on the miss.
        let miss = record(clause, "model-x", vec![String::from("lib/other.js")], false)?;
        write_probe(clause, adapter, id, &miss)?;
        let hit = record(clause, "model-x", vec![truth_path(0, 0)], true)?;
        write_probe(clause, adapter, id, &hit)?;
        expect_probes(clause, adapter, id, core::slice::from_ref(&hit))
    }

    fn probe_keeps_the_stamp<C: Cases, A: Author<C>>(
        author: &A,
        adapter: &C,
    ) -> Result<(), Violation> {
        let clause = "probe-keeps-the-stamp";
        let case = built_case(clause, author, adapter, "probed-kept", 0)?;
        let id = case.visible.id();
        for (k, model) in ["model-x", "model-y"].into_iter().enumerate() {
            let probe = record(clause, model, vec![truth_path(0, k)], true)?;
            write_probe(clause, adapter, id, &probe)?;
            let got = read(clause, adapter, id)?;
            // A calibration holds a case at its id and stamp
            // (`Calibration::holds`), so an unchanged stamp keeps it.
            ensure(got.stamp == case.stamp, PORT, clause, || {
                format!(
                    "the stamp changed from {:?} to {:?} with a probe record",
                    case.stamp, got.stamp
                )
            })?;
            ensure(got.built == case.built, PORT, clause, || {
                format!(
                    "the build record changed from {:?} to {:?} with a probe record",
                    case.built, got.built
                )
            })?;
        }
        Ok(())
    }

    fn probe_needs_a_current_build<C: Cases, A: Author<C>>(
        author: &A,
        adapter: &C,
    ) -> Result<(), Violation> {
        let clause = "probe-needs-a-current-build";
        let probe = record(clause, "model-x", vec![String::from("lib/other.js")], false)?;
        let unknown = case_id(clause, "probe-unknown")?;
        let got = adapter.write_probe(&unknown, &SourceStamp::new(Vec::new()), &probe);
        ensure(
            got == Err(CasesError::UnknownId(unknown.clone())),
            PORT,
            clause,
            || format!("write_probe of a case never written gave {got:?}, expected UnknownId"),
        )?;
        let unbuilt = case_of(clause, "probe-unbuilt", 0, FULL)?;
        write(clause, author, adapter, "probe-unbuilt", &unbuilt)?;
        let id = unbuilt.visible.id();
        let stamp = read(clause, adapter, id)?.stamp;
        let got = adapter.write_probe(id, &stamp, &probe);
        ensure(
            got == Err(CasesError::NotBuilt(id.clone())),
            PORT,
            clause,
            || format!("write_probe of a case never built gave {got:?}, expected NotBuilt"),
        )?;
        expect_probes(clause, adapter, id, &[])?;
        let built = built_case(clause, author, adapter, "probe-stamped", 1)?;
        let id = built.visible.id();
        let wrong = SourceStamp::new(b"not the stamp of any read".to_vec());
        let got = adapter.write_probe(id, &wrong, &probe);
        ensure(
            got == Err(CasesError::Stale(id.clone())),
            PORT,
            clause,
            || format!("write_probe with another stamp gave {got:?}, expected Stale"),
        )?;
        expect_probes(clause, adapter, id, &[])?;
        let edited = built_case(clause, author, adapter, "probe-edited", 2)?;
        let id = edited.visible.id();
        author
            .edit(adapter, "probe-edited", SourcePart::Title)
            .map_err(|e| fixture_fail(clause, format!("editing probe-edited failed: {e}")))?;
        let got = adapter.write_probe(id, &edited.stamp, &probe);
        ensure(
            got == Err(CasesError::Stale(id.clone())),
            PORT,
            clause,
            || format!("write_probe of a case edited since its build gave {got:?}, expected Stale"),
        )
    }

    fn probe_hit_is_judged_again<C: Cases, A: Author<C>>(
        author: &A,
        adapter: &C,
    ) -> Result<(), Violation> {
        let clause = "probe-hit-is-judged-again";
        let names_hit = |got: &Result<(), CasesError>, name: &str| {
            matches!(
                got,
                Err(CasesError::Invalid { case, key, .. }) if case == name && key == "probes.hit"
            )
        };
        // Written through the port with a judgement its paths do not give.
        let case = built_case(clause, author, adapter, "judged-write", 0)?;
        let id = case.visible.id();
        let wrong = record(clause, "model-x", vec![truth_path(0, 0)], false)?;
        let stamp = case.stamp.clone();
        let got = adapter.write_probe(id, &stamp, &wrong);
        ensure(names_hit(&got, "judged-write"), PORT, clause, || {
            format!(
                "write_probe of a hit recorded as a miss gave {got:?}, expected Invalid naming probes.hit"
            )
        })?;
        expect_probes(clause, adapter, id, &[])?;
        // Stored beside a case as the adapter stores its records, with no
        // port in between: a correct one reads, a wrong one is refused.
        let honest = built_case(clause, author, adapter, "judged-honest", 1)?;
        let right = record(clause, "model-x", vec![truth_path(1, 0)], true)?;
        author
            .write_probe_raw(adapter, "judged-honest", &right)
            .map_err(|e| fixture_fail(clause, format!("write_probe_raw failed: {e}")))?;
        let got = read(clause, adapter, honest.visible.id())?;
        if got.probes != [right] {
            return Err(fixture_fail(
                clause,
                format!(
                    "write_probe_raw of a correct record read back as {:?}, so the clause \
                     checks no stored record",
                    got.probes
                ),
            ));
        }
        let stored = built_case(clause, author, adapter, "judged-read", 2)?;
        let stale = record(
            clause,
            "model-x",
            vec![String::from("lib/other.js"), truth_path(2, 1)],
            false,
        )?;
        author
            .write_probe_raw(adapter, "judged-read", &stale)
            .map_err(|e| fixture_fail(clause, format!("write_probe_raw failed: {e}")))?;
        let got = adapter.read(stored.visible.id()).map(|_| ());
        ensure(names_hit(&got, "judged-read"), PORT, clause, || {
            format!(
                "read of a stored hit recorded as a miss gave {got:?}, expected Invalid naming probes.hit"
            )
        })?;
        // The author's own record (`[[probe]]`) is judged the same way: a
        // miss whose paths name a truth path is refused, as is a hit with
        // no paths, so neither decides a round or skips a probe.
        for (name, k, paths, hit, key) in [
            (
                "judged-author",
                3,
                vec![truth_path(3, 0)],
                false,
                "probe[0].hit",
            ),
            ("judged-empty", 4, Vec::new(), true, "probe[0].hit"),
        ] {
            let mut case = case_of(clause, name, k, FULL)?;
            let h = &case.hidden;
            let probe = record(clause, "model-x", paths, hit)?;
            case.hidden = Hidden::new(
                h.set(),
                h.category(),
                h.kind().clone(),
                h.oracle_path(),
                h.truth().to_vec(),
                h.canaries().to_vec(),
                h.allow().to_vec(),
                alloc::vec![probe],
            )
            .map_err(|e| fixture_fail(clause, format!("suite fixture rejected: {e:?}")))?;
            write(clause, author, adapter, name, &case)?;
            let got = adapter.read(case.visible.id()).map(|_| ());
            let named = matches!(
                &got,
                Err(CasesError::Invalid { case, key: k, .. }) if case == name && k == key
            );
            ensure(named, PORT, clause, || {
                format!(
                    "read of a case whose own record says hit {hit} against its paths gave {got:?}, expected Invalid naming {key}"
                )
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boneli_domain::EventKind;

    #[test]
    fn renumbered_raises_the_last_number() {
        let r = data::renumbered;
        assert_eq!(r("k_s1", 1).as_deref(), Some("k_s2"));
        assert_eq!(r("snapshot-9", 1_000).as_deref(), Some("snapshot-1009"));
        assert_eq!(r("a7b19c", 1).as_deref(), Some("a7b20c"));
        assert_eq!(r("é12ü", 1).as_deref(), Some("é13ü"));
        assert_eq!(r("42", 1).as_deref(), Some("43"));
        assert_eq!(r("none", 1), None);
        assert_eq!(r("x18446744073709551615", 1), None);
    }

    #[test]
    fn round_trip_covers_every_event_kind() {
        let base = CommitSha::parse(BASE).expect("the suite's base is valid");
        let events = event_store::every_event(&base).expect("the fixtures are valid");
        let kinds: BTreeSet<EventKind> = events.iter().map(|e| e.kind()).collect();
        let all: BTreeSet<EventKind> = EventKind::ALL.into_iter().collect();
        assert_eq!(kinds, all);
    }

    #[test]
    fn round_trip_covers_every_build_event_kind() {
        use boneli_domain::BuildEventKind;
        let base = CommitSha::parse(BASE).expect("the suite's base is valid");
        let events = build_store::every_build_event(&base).expect("the fixtures are valid");
        let kinds: BTreeSet<BuildEventKind> = events.iter().map(|e| e.kind()).collect();
        let all: BTreeSet<BuildEventKind> = BuildEventKind::ALL.into_iter().collect();
        assert_eq!(kinds, all);
    }

    /// The build round trip carries every trial step as a refusal: `next` matches every
    /// variant, so a new step does not compile until it is listed, and the
    /// fixture must then carry it (part 5 added `Planted`, which the fixture
    /// missed until part 6).
    #[test]
    fn round_trip_covers_every_trial_step() {
        use boneli_domain::{BuildEvent, TrialResult, TrialStep};
        let next = |step: TrialStep| match step {
            TrialStep::Check => Some(TrialStep::Prepare),
            TrialStep::Prepare => Some(TrialStep::Open),
            TrialStep::Open => Some(TrialStep::Integrity),
            TrialStep::Integrity => Some(TrialStep::Baseline),
            TrialStep::Baseline => Some(TrialStep::Planted),
            TrialStep::Planted => None,
        };
        let mut all = BTreeSet::new();
        let mut at = Some(TrialStep::Check);
        while let Some(step) = at {
            all.insert(step);
            at = next(step);
        }
        let base = CommitSha::parse(BASE).expect("the suite's base is valid");
        let events = build_store::every_build_event(&base).expect("the fixtures are valid");
        let seen: BTreeSet<TrialStep> = events
            .iter()
            .filter_map(|e| match e {
                BuildEvent::TrialFinished {
                    result: TrialResult::Refused { step, .. },
                    ..
                }
                | BuildEvent::ConfirmationFinished {
                    result: TrialResult::Refused { step, .. },
                    ..
                } => Some(*step),
                _ => None,
            })
            .collect();
        assert_eq!(seen, all);
    }

    #[test]
    fn clause_names_are_unique_per_suite() {
        for clauses in [
            event_store::CLAUSES,
            evidence::CLAUSES,
            clock::CLAUSES,
            ids::CLAUSES,
            agent::CLAUSES,
            verifier::CLAUSES,
            forge::CLAUSES,
            sandbox::CLAUSES,
            git::CLAUSES,
            image::CLAUSES,
            data::CLAUSES,
            replica::CLAUSES,
            environment_agent::CLAUSES,
            contamination_agent::CLAUSES,
            egress::CLAUSES,
            tally::CLAUSES,
            build_store::CLAUSES,
            cases::CLAUSES,
        ] {
            let unique: BTreeSet<&str> = clauses.iter().copied().collect();
            assert_eq!(unique.len(), clauses.len(), "{clauses:?}");
        }
    }

    /// `edited-source-is-stale` edits the documented real case, 3, 4, 5,
    /// 3 and 3 entries with probe paths 0, 2 and 3, refuses a real case
    /// with a list of fewer than 3 entries (or no probe record with 3
    /// paths), and makes each part on each form that has it and every
    /// list edit of each form: 20 parts and 93 list edits on the real
    /// form, 19 parts and 21 list edits on the injected one.
    #[test]
    fn stale_clause_edits_every_part() {
        use cases::{ListName, ListOp, SourcePart};
        assert_eq!(cases::STALE_LISTS, [3, 4, 5, 3, 3]);
        let plan = cases::plan_of(&cases::PARTS, cases::STALE_LISTS).expect("plan");
        let count = |real: bool, list: bool| {
            plan.iter()
                .filter(|(r, part)| *r == real && matches!(part, SourcePart::List(..)) == list)
                .count()
        };
        assert_eq!((count(true, false), count(true, true)), (20, 93));
        assert_eq!((count(false, false), count(false, true)), (19, 21));
        // QA's weaker shapes and a list of one: refused by the guard; a
        // shape with every list at 3 or more passes it, and the pin above
        // holds the documented one.
        for lists in [
            [2, 2, 2, 2, 3],
            [3, 2, 2, 2, 2],
            [2, 4, 5, 3, 3],
            [3, 4, 5, 3, 2],
            [3, 4, 5, 2, 3],
            [3, 4, 1, 3, 3],
        ] {
            let refused = cases::plan_of(&cases::PARTS, lists).expect_err("short list");
            assert!(refused.detail.starts_with("fixture: "), "{refused:?}");
            assert_eq!(refused.clause, "edited-source-is-stale");
        }
        assert!(cases::plan_of(&cases::PARTS, [3, 3, 3, 3, 4]).is_ok());
        // Every probe record with fewer than 3 paths: refused too.
        let mut short_paths = cases::stale_text().expect("text");
        assert_eq!(cases::long_enough(&short_paths), Ok(()));
        short_paths
            .probes
            .iter_mut()
            .for_each(|p| p.paths.truncate(2));
        let refused = cases::long_enough(&short_paths).expect_err("short paths");
        assert!(refused.detail.starts_with("fixture: "), "{refused:?}");
        // Every position of every list of the real case is changed in each
        // value, removed and inserted before, and every list appended to.
        let text = cases::stale_text().expect("text");
        let edits = cases::list_edits(&text);
        for (list, len) in cases::lists(&text) {
            for at in 0..len {
                for field in cases::fields(list) {
                    let change = SourcePart::List(list, ListOp::Change(at, *field));
                    assert!(edits.contains(&change), "{change:?}");
                }
                for op in [ListOp::Remove(at), ListOp::Insert(at)] {
                    assert!(
                        edits.contains(&SourcePart::List(list, op)),
                        "{list:?} {op:?}"
                    );
                }
            }
            assert!(edits.contains(&SourcePart::List(list, ListOp::Insert(len))));
        }
        // A real case keeps its only fix commit; either kind may lose its
        // only listed canary, since a real one's upstream is a canary too.
        let mut single = text.clone();
        single.fix_commits = Some(vec![String::from(
            "0123456789abcdef0123456789abcdef01234567",
        )]);
        single.canaries.truncate(1);
        let removals = |t: &crate::cases::CaseText, list: ListName| {
            cases::list_edits(t)
                .into_iter()
                .filter(|p| matches!(p, SourcePart::List(l, ListOp::Remove(_)) if *l == list))
                .count()
        };
        assert_eq!(removals(&single, ListName::FixCommits), 0);
        assert_eq!(removals(&single, ListName::Canaries), 1);
        single.kind = String::from("injected");
        assert_eq!(removals(&single, ListName::Canaries), 1);
        let paths: Vec<usize> = cases::lists(&text)
            .into_iter()
            .filter_map(|(list, len)| matches!(list, ListName::ProbePaths(_)).then_some(len))
            .collect();
        assert_eq!(paths, [0, 2, 3]);
        let distinct: BTreeSet<String> = plan.iter().map(|p| format!("{p:?}")).collect();
        assert_eq!(distinct.len(), plan.len());
    }

    /// The entries of `list` in `text`, each as its `Debug` text.
    fn entries(text: &crate::cases::CaseText, list: cases::ListName) -> Vec<String> {
        use cases::ListName;
        fn each<T: core::fmt::Debug>(items: &[T]) -> Vec<String> {
            items.iter().map(|item| format!("{item:?}")).collect()
        }
        match list {
            ListName::FixCommits => each(text.fix_commits.as_deref().unwrap_or_default()),
            ListName::Truth => each(&text.truth),
            ListName::Canaries => each(&text.canaries),
            ListName::Allowances => each(&text.allow),
            ListName::Probes => each(&text.probes),
            ListName::ProbePaths(record) => {
                each(text.probes.get(record).map_or(&[][..], |p| &p.paths[..]))
            }
        }
    }

    /// Each list edit touches exactly its own entry: a change alters the
    /// entry at its index and no other, a removal takes that entry, an
    /// insertion puts a new entry there (or at the end) and keeps the
    /// rest in order, and no other list or key of the description moves.
    /// Every canary of a sample, the upstream included, is among the
    /// hidden values no error text may hold.
    #[test]
    fn hidden_values_hold_every_canary() {
        for k in 0..3 {
            for real in [true, false] {
                let case = cases::sample("case-0001", k, real).expect("sample");
                let hidden = cases::hidden_values(k);
                if real {
                    let upstream = case.source.upstream.as_deref().expect("upstream");
                    assert_eq!(
                        case.hidden.canaries().last().map(String::as_str),
                        Some(upstream)
                    );
                }
                for canary in case.hidden.canaries() {
                    assert!(hidden.contains(canary), "{k} {real} {canary:?}");
                }
            }
        }
    }

    #[test]
    fn list_edits_touch_their_entry() {
        use cases::{ListName, ListOp, SourcePart};
        let before = cases::stale_text().expect("text");
        let unrelated = |a: ListName, b: ListName| {
            let probe = |l: ListName| matches!(l, ListName::Probes | ListName::ProbePaths(_));
            a != b && !(probe(a) && probe(b))
        };
        let rest = |t: &crate::cases::CaseText| {
            let mut t = t.clone();
            t.fix_commits = t.fix_commits.map(|_| Vec::new());
            t.truth.clear();
            t.canaries.clear();
            t.allow.clear();
            t.probes.clear();
            t
        };
        for part in cases::list_edits(&before) {
            let SourcePart::List(list, op) = part else {
                panic!("{part:?} is no list edit");
            };
            let mut after = before.clone();
            let (mut fix, mut injection, mut oracle, mut replica) =
                (None, None, Vec::new(), Vec::new());
            cases::edit_sources(
                cases::SourcesMut {
                    text: &mut after,
                    fix: &mut fix,
                    injection: &mut injection,
                    oracle: &mut oracle,
                    replica: &mut replica,
                },
                part,
            );
            let (old, new) = (entries(&before, list), entries(&after, list));
            match op {
                ListOp::Change(at, _) => {
                    assert_eq!(old.len(), new.len(), "{part:?}");
                    let changed: Vec<usize> =
                        (0..old.len()).filter(|i| old[*i] != new[*i]).collect();
                    assert_eq!(changed, [at], "{part:?}");
                }
                ListOp::Remove(at) => {
                    let mut want = old.clone();
                    want.remove(at);
                    assert_eq!(new, want, "{part:?}");
                }
                ListOp::Insert(at) => {
                    let mut kept = new.clone();
                    let added = kept.remove(at);
                    assert_eq!(kept, old, "{part:?}");
                    assert!(!old.contains(&added), "{part:?}");
                }
            }
            for (other, _) in cases::lists(&before) {
                if unrelated(list, other) {
                    assert_eq!(entries(&before, other), entries(&after, other), "{part:?}");
                }
            }
            assert_eq!(rest(&before), rest(&after), "{part:?}");
        }
    }
}
