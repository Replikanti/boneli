//! The run log format, version 6 (ADR-012, D3; ADR-023, D7; ADR-069, D5;
//! ADR-081, D5; ADR-084, D6; ADR-091, D7):
//! one JSON object per line, encoded and decoded by hand over
//! `boneli_json::Value` (ADR-008).
//!
//! Line 1 is the header,
//! `{"format":"boneli-run-log","version":6,"run":s,"budget":{"cost_micro_usd":n,"duration_ms":n},"previous":null|s}`;
//! every further line is one event, `{"event":"<RunEvent variant>", ...}`
//! with the variant's fields in declaration order and named as in
//! `boneli_domain`. Enums without data are their variant names, numbers
//! `u64` lexemes. Enums with data (the patch check, its verdict, its
//! violations and their payloads) are objects, `{"kind":"<variant>", ...}`
//! with the variant's fields in declaration order; a payload that is an
//! enum without data is named for its type (`problem`, `class`, `marker`,
//! `directive`).
//! The transcript of the four agent results and `JobFailed` is their last
//! key, `"transcript":{"kind":"Stored","reference":s}` or
//! `{"kind":"NotProduced"}`, `{"kind":"NotRun"}`, `{"kind":"NotStored"}`.
//! The lint and the typecheck of `FixVerified` are objects too (ADR-084,
//! D6): `{"kind":"Passed","places":n}`,
//! `{"kind":"Failed","failure":{"kind":"Findings"}}` or
//! `{"kind":"Failed","failure":{"kind":"SwitchedOff","missed":n,"basis":"Exit"|"Named"}}`,
//! `{"kind":"Unknown","cause":"Outcomes"|"ProbeBroken"|"TooManyDropped"|"DroppedUnplantable"}`, and
//! `{"kind":"NotConfigured","reason":{"kind":"<reason>", ...}}` with the
//! reason's counts (`{"kind":"NotRead","places":n,"missed":n}`,
//! `{"kind":"TooManyPlaces","places":n,"probed":n}`; a reason
//! without data is `{"kind":"NotDeclared"}`); the other three fields stay
//! names.
//!
//! Version 2 added `PatchChecked` between `FixWritten` and `FixVerified`,
//! version 3 the transcripts, version 4 the violation `SuppressesChecks`,
//! version 5 the code checks' statuses with their observations, version 6
//! the basis of a `SwitchedOff` and the sample of a `TooManyPlaces`
//! (ADR-091, D7).
//! The violation `BaseLinksLeftOut`, `{"kind":"BaseLinksLeftOut","count":n}`
//! (#408), came within version 6: no log written before it holds one, and
//! a reader before it refuses the unknown kind, so no log reads two ways.
//! The reasons `{"kind":"PyMarker","marker":"<name>"}` and
//! `{"kind":"UnreadableTests"}` of a `DisablesTests` (ADR-124, D8) came
//! within version 6 for the same two causes, and so did the class
//! `PythonDependencies` of a `Forbidden`, an `Into` and an `Encloses`
//! (ADR-130).
//! Logs of versions 1 and 2 are refused (ADR-069, D5): their agent events
//! name no transcript, and reading them would need a value that says "not
//! recorded", which the domain would then have to accept on events where
//! no model ran. Logs of version 3 are refused too (ADR-081, D5): a
//! `PatchChecked` pass in one was judged without suppression directives,
//! so reading it would record a pass the policy no longer gives. Logs of
//! version 4 are refused (ADR-084, D6): their lint and typecheck passes
//! were not probed per fix, and reading one would record a `Passed` the
//! gate no longer gives. Logs of version 5 are refused (ADR-091, D7): a
//! `SwitchedOff` there names no basis and a `TooManyPlaces` no sample, and
//! its `TooManyPlaces` came from one pod over every place, which the gate
//! no longer opens. No such log exists outside tests: nothing but the
//! replay gate writes run logs yet.
//!
//! Decoding is strict and fails closed: a wrong type, a missing or unknown
//! key, an unknown variant, a number that is not a `u64` (or a `u32` for a
//! citation's line, and a `u32` other than 0 for every count of a code
//! check), a `BaseLinksLeftOut` count of 0, a `NotRead` that missed more
//! places than it planted, a
//! `TooManyPlaces` that probed as many places as it counted or more, a
//! `CommitSha` or `EvidenceRef` the domain rejects.
//! On top of that a line must be byte for byte the encoding of what it
//! decodes to, so whitespace, `\r`, key order and escapes the serializer
//! never writes fail too: every line the store wrote passes, and nothing
//! else does. Errors are [`Malformed`]: static text and static key names,
//! never content from the line (ADR-008, D9).

pub(crate) mod build;

use std::fmt;

use boneli_app::RunStart;
use std::num::NonZeroU32;

use boneli_domain::{
    Budget, ChangeProblem, CheckStatus, Citation, CitationProblem, CitationStatus,
    CodeCheckFailure, CodeCheckStatus, CommitSha, Directive, EventKind, EvidenceRef, FixChecks,
    ForbiddenClass, LinkProblem, Marker, Misses, NotConfiguredReason, NotText, PatchCheck,
    PatchLimits, PatchVerdict, PatchViolation, PyMarker, RunEvent, RunId, Sample, SwitchBasis,
    TestDisabling, TestStatus, Ticket, TicketSource, Transcript, TriageVerdict, UnknownCause,
    UnreadablePath, Usage,
};
use boneli_json::{Limits, Object, Value};

/// The longest line, without its `\n`: 8 MiB (ADR-012, D3). Derived from
/// the largest ticket body the store must take, at the worst JSON escape
/// ratio of 6 bytes per input byte; a longer event fails its append.
pub const MAX_LINE_BYTES: usize = 8_388_608;

/// The deepest nesting of a line: the schema's own depth, event → `check`
/// → `verdict` → `violations` → violation → `problem` (ADR-023, D7; 3 in
/// version 1, ADR-012 D3). A transcript object adds depth 2 only, so
/// version 3 keeps the limit (ADR-069, D5), and so does version 4, whose
/// `SuppressesChecks` names its directive as a string (ADR-081, D5), and
/// version 5, whose deepest new path is event → `checks` → `lint` →
/// `reason` (or `failure`), depth 4 (ADR-084, D6), and version 6, whose new
/// keys sit at that same depth (ADR-091, D7).
pub const MAX_DEPTH: usize = 6;

/// The most values in one line: 2^16, where the per-value memory term of
/// ADR-008 D5 (136 B × 65,536 = 8.5 MiB) matches the byte term (ADR-012,
/// D3). Admits 13,105 citations or 65,525 questions in one event with a
/// stored transcript (ADR-069, D5): `TriageFinished` is 11 values plus one
/// per question, `RootCauseProposed` 10 plus 5 per citation.
pub const MAX_VALUES: usize = 65_536;

/// The most changed files a patch verdict can name and still fit one log
/// line (ADR-023, D7; ADR-081, D5). The bound covers the whole verdict
/// line, whatever the base. A judged rejection is 17 values for the event
/// and the size violation, plus at most 202 per change (134 before
/// ADR-081, plus 17 `SuppressesChecks` of 4 values each). So 324 changes
/// are 17 + 202 × 324 = 65,465 values, within [`MAX_VALUES`], and 325 are
/// 65,667, above it: a verdict on more files could not be appended and the
/// run would stop on a store error. A patch file limit above this bound is
/// therefore refused by the CLI (#338).
///
/// A malformed patch is never judged further, so its line holds none of
/// those families: at most 6 `Malformed` per change (one per
/// `ChangeProblem`, each at most 6 values, so 36 per change, far below
/// 202), then the base links' part. That part's length was the base's
/// (one `BaseLinkMalformed` per problem of every base link it cannot
/// carry, ADR-018 D5; with a one-file fix, 10,921 symlinks whose names
/// hold a backslash made a line over [`MAX_VALUES`], measured at the
/// review of #338 part 1); since #408 the policy names at most
/// `MAX_NAMED_VIOLATIONS` (32) of 6 values each and counts the rest in one
/// `BaseLinksLeftOut` of 3, at most 195 values. A malformed line is
/// therefore at most 17 + 36 × 324 + 195 = 11,876 values.
pub const MAX_PATCH_FILES: u32 = 324;

/// The `format` of the header.
const FORMAT: &str = "boneli-run-log";

/// The one version this store reads and writes (ADR-069, D5; ADR-081, D5;
/// ADR-084, D6; ADR-091, D7).
const VERSION: u64 = 6;

/// Why a line does not decode. Only static text, so no content of the line
/// can reach an error detail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Malformed {
    /// The line is not JSON within the limits; the parser's error kind.
    Json(boneli_json::ErrorKind),
    /// A value of the wrong type, or another wrong value, at a key.
    Field(&'static str, &'static str),
    /// A key the schema requires is missing.
    Missing(&'static str),
    /// The object holds a key the schema does not have.
    UnknownKey,
    /// Something at the top level of the line.
    Line(&'static str),
}

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Malformed::Json(kind) => write!(f, "not JSON within the log's limits ({kind:?})"),
            Malformed::Field(key, what) => write!(f, "\"{key}\": {what}"),
            Malformed::Missing(key) => write!(f, "missing key \"{key}\""),
            Malformed::UnknownKey => f.write_str("an unknown key"),
            Malformed::Line(what) => f.write_str(what),
        }
    }
}

pub(crate) type Decoded<T> = Result<T, Malformed>;

/// The limits every line is parsed with. `None` cannot happen (the
/// constants are non-zero and `MAX_DEPTH` is far below boneli-json's
/// ceiling, `limits_are_valid`); if it did, every line would fail to parse,
/// which fails closed.
pub(crate) fn limits() -> Option<Limits> {
    Limits::new(MAX_LINE_BYTES, MAX_DEPTH, MAX_VALUES).ok()
}

// ------------------------------------------------------------- Encoding

fn usage_value(usage: &Usage) -> Value {
    let mut o = Object::with_capacity(2);
    o.insert("cost_micro_usd", usage.cost_micro_usd);
    o.insert("duration_ms", usage.duration_ms);
    Value::Object(o)
}

fn budget_value(budget: &Budget) -> Value {
    let mut o = Object::with_capacity(2);
    o.insert("cost_micro_usd", budget.cost_micro_usd);
    o.insert("duration_ms", budget.duration_ms);
    Value::Object(o)
}

fn source_name(source: TicketSource) -> &'static str {
    match source {
        TicketSource::GitHub => "GitHub",
        TicketSource::GitLab => "GitLab",
        TicketSource::Jira => "Jira",
        TicketSource::Sentry => "Sentry",
    }
}

fn test_status_name(status: TestStatus) -> &'static str {
    match status {
        TestStatus::Passed => "Passed",
        TestStatus::FailedOnAssertion => "FailedOnAssertion",
        TestStatus::FailedToBuild => "FailedToBuild",
        TestStatus::Errored => "Errored",
        TestStatus::TimedOut => "TimedOut",
        TestStatus::Unknown => "Unknown",
    }
}

fn check_status_name(status: CheckStatus) -> &'static str {
    match status {
        CheckStatus::Passed => "Passed",
        CheckStatus::Failed => "Failed",
        CheckStatus::NotConfigured => "NotConfigured",
        CheckStatus::Unknown => "Unknown",
    }
}

fn citation_status_name(status: CitationStatus) -> &'static str {
    match status {
        CitationStatus::Verified => "Verified",
        CitationStatus::Mismatch => "Mismatch",
        CitationStatus::Unverifiable => "Unverifiable",
    }
}

/// Every value of each leaf enum, for decoding by name. A value missing
/// here encodes but never decodes, so its append fails its self-check
/// (closed), and `every_event_kind_round_trips` lists every value.
const SOURCES: [TicketSource; 4] = [
    TicketSource::GitHub,
    TicketSource::GitLab,
    TicketSource::Jira,
    TicketSource::Sentry,
];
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
const CITATION_STATUSES: [CitationStatus; 3] = [
    CitationStatus::Verified,
    CitationStatus::Mismatch,
    CitationStatus::Unverifiable,
];

const CITATION_PROBLEMS: [CitationProblem; 10] = [
    CitationProblem::BlankPath,
    CitationProblem::AbsolutePath,
    CitationProblem::Backslash,
    CitationProblem::Nul,
    CitationProblem::EmptyComponent,
    CitationProblem::DotComponent,
    CitationProblem::ParentComponent,
    CitationProblem::LineZero,
    CitationProblem::BlankQuote,
    CitationProblem::NotOnBase,
];
const NOT_TEXT: [NotText; 3] = [NotText::Nul, NotText::NotUtf8, NotText::BidiControl];

fn citation_problem_name(problem: CitationProblem) -> &'static str {
    match problem {
        CitationProblem::BlankPath => "BlankPath",
        CitationProblem::AbsolutePath => "AbsolutePath",
        CitationProblem::Backslash => "Backslash",
        CitationProblem::Nul => "Nul",
        CitationProblem::EmptyComponent => "EmptyComponent",
        CitationProblem::DotComponent => "DotComponent",
        CitationProblem::ParentComponent => "ParentComponent",
        CitationProblem::LineZero => "LineZero",
        CitationProblem::BlankQuote => "BlankQuote",
        CitationProblem::NotOnBase => "NotOnBase",
    }
}

fn forbidden_class_name(class: ForbiddenClass) -> &'static str {
    match class {
        ForbiddenClass::RepositoryMetadata => "RepositoryMetadata",
        ForbiddenClass::Ci => "Ci",
        ForbiddenClass::ContainerBuild => "ContainerBuild",
        ForbiddenClass::CodeOwners => "CodeOwners",
        ForbiddenClass::GitConfig => "GitConfig",
        ForbiddenClass::Dependencies => "Dependencies",
        ForbiddenClass::PythonDependencies => "PythonDependencies",
    }
}

fn not_text_name(reason: NotText) -> &'static str {
    match reason {
        NotText::Nul => "Nul",
        NotText::NotUtf8 => "NotUtf8",
        NotText::BidiControl => "BidiControl",
    }
}

fn marker_name(marker: Marker) -> &'static str {
    match marker {
        Marker::Skip => "Skip",
        Marker::Only => "Only",
        Marker::Todo => "Todo",
        Marker::Fixme => "Fixme",
        Marker::SkipIf => "SkipIf",
        Marker::RunIf => "RunIf",
        Marker::Fails => "Fails",
        Marker::Failing => "Failing",
        Marker::Fail => "Fail",
        Marker::Xit => "Xit",
        Marker::Xtest => "Xtest",
        Marker::Xdescribe => "Xdescribe",
        Marker::Xcontext => "Xcontext",
        Marker::Xspecify => "Xspecify",
        Marker::Fit => "Fit",
        Marker::Fdescribe => "Fdescribe",
        Marker::Fcontext => "Fcontext",
    }
}

fn py_marker_name(marker: PyMarker) -> &'static str {
    match marker {
        PyMarker::Skip => "Skip",
        PyMarker::Skipif => "Skipif",
        PyMarker::Xfail => "Xfail",
        PyMarker::Importorskip => "Importorskip",
        PyMarker::SkippedException => "SkippedException",
        PyMarker::XFailedException => "XFailedException",
        PyMarker::SkipIf => "SkipIf",
        PyMarker::SkipUnless => "SkipUnless",
        PyMarker::SkipTestMethod => "SkipTestMethod",
        PyMarker::SkipTestException => "SkipTestException",
        PyMarker::ExpectedFailure => "ExpectedFailure",
        PyMarker::DunderExpectingFailure => "DunderExpectingFailure",
        PyMarker::SkipIfDbFeature => "SkipIfDbFeature",
        PyMarker::SkipUnlessDbFeature => "SkipUnlessDbFeature",
        PyMarker::SkipUnlessAnyDbFeature => "SkipUnlessAnyDbFeature",
        PyMarker::DunderTest => "DunderTest",
    }
}

fn directive_name(directive: Directive) -> &'static str {
    match directive {
        Directive::TsIgnore => "TsIgnore",
        Directive::TsExpectError => "TsExpectError",
        Directive::TsNocheck => "TsNocheck",
        Directive::TsCheck => "TsCheck",
        Directive::EslintDisable => "EslintDisable",
        Directive::EslintDisableLine => "EslintDisableLine",
        Directive::EslintDisableNextLine => "EslintDisableNextLine",
        Directive::EslintEnable => "EslintEnable",
        Directive::EslintConfigComment => "EslintConfigComment",
        Directive::OxlintDisable => "OxlintDisable",
        Directive::OxlintDisableLine => "OxlintDisableLine",
        Directive::OxlintDisableNextLine => "OxlintDisableNextLine",
        Directive::OxlintEnable => "OxlintEnable",
        Directive::BiomeIgnore => "BiomeIgnore",
        Directive::BiomeIgnoreAll => "BiomeIgnoreAll",
        Directive::BiomeIgnoreStart => "BiomeIgnoreStart",
        Directive::BiomeIgnoreEnd => "BiomeIgnoreEnd",
    }
}

/// The event's variant name, the value of its `event` key.
fn kind_name(kind: EventKind) -> &'static str {
    match kind {
        EventKind::TicketReceived => "TicketReceived",
        EventKind::TriageFinished => "TriageFinished",
        EventKind::QuestionsPosted => "QuestionsPosted",
        EventKind::ReproductionWritten => "ReproductionWritten",
        EventKind::ReproductionChecked => "ReproductionChecked",
        EventKind::RootCauseProposed => "RootCauseProposed",
        EventKind::CitationsChecked => "CitationsChecked",
        EventKind::FixWritten => "FixWritten",
        EventKind::PatchChecked => "PatchChecked",
        EventKind::FixVerified => "FixVerified",
        EventKind::PullRequestOpened => "PullRequestOpened",
        EventKind::JobFailed => "JobFailed",
    }
}

fn strings(items: &[String]) -> Value {
    Value::Array(items.iter().map(|s| Value::from(s.as_str())).collect())
}

/// `{"kind":<name>}`, plus one payload member when the variant has one.
fn kind_object(name: &'static str, payload: Option<(&'static str, &'static str)>) -> Value {
    let mut o = Object::with_capacity(2);
    o.insert("kind", name);
    if let Some((key, value)) = payload {
        o.insert(key, value);
    }
    Value::Object(o)
}

fn change_problem_value(problem: ChangeProblem) -> Value {
    match problem {
        ChangeProblem::OutOfOrder => kind_object("OutOfOrder", None),
        ChangeProblem::Path(p) => kind_object("Path", Some(("problem", citation_problem_name(p)))),
        ChangeProblem::NoChange => kind_object("NoChange", None),
        ChangeProblem::EmptyLinkTarget => kind_object("EmptyLinkTarget", None),
        ChangeProblem::NulInLinkTarget => kind_object("NulInLinkTarget", None),
        ChangeProblem::BaseLinkMismatch => kind_object("BaseLinkMismatch", None),
    }
}

fn link_problem_value(problem: LinkProblem) -> Value {
    let class = |c| Some(("class", forbidden_class_name(c)));
    match problem {
        LinkProblem::NotUtf8 => kind_object("NotUtf8", None),
        LinkProblem::TooLong => kind_object("TooLong", None),
        LinkProblem::Absolute => kind_object("Absolute", None),
        LinkProblem::WindowsForm => kind_object("WindowsForm", None),
        LinkProblem::Escapes => kind_object("Escapes", None),
        LinkProblem::ThroughLink => kind_object("ThroughLink", None),
        LinkProblem::Into(c) => kind_object("Into", class(c)),
        LinkProblem::Encloses(c) => kind_object("Encloses", class(c)),
    }
}

fn test_disabling_value(reason: TestDisabling) -> Value {
    match reason {
        TestDisabling::Marker(m) => kind_object("Marker", Some(("marker", marker_name(m)))),
        TestDisabling::PyMarker(m) => kind_object("PyMarker", Some(("marker", py_marker_name(m)))),
        TestDisabling::DeletedTestFile => kind_object("DeletedTestFile", None),
        TestDisabling::TestsRemoved => kind_object("TestsRemoved", None),
        TestDisabling::TestConfigChanged => kind_object("TestConfigChanged", None),
        TestDisabling::UnreadableTests => kind_object("UnreadableTests", None),
    }
}

/// A `usize` as its `u64` lexeme; every supported target has a `usize` of
/// at most 64 bits, so `u64::MAX` is never written.
fn index_value(index: usize) -> u64 {
    u64::try_from(index).unwrap_or(u64::MAX)
}

/// One violation. The match is exhaustive, so a new variant does not
/// compile until it has an encoding.
fn violation_value(violation: &PatchViolation) -> Value {
    let mut o = Object::with_capacity(3);
    match violation {
        PatchViolation::TooManyFiles { files, limit } => {
            o.insert("kind", "TooManyFiles");
            o.insert("files", index_value(*files));
            o.insert("limit", u64::from(*limit));
        }
        PatchViolation::Empty => {
            o.insert("kind", "Empty");
        }
        PatchViolation::Malformed { index, problem } => {
            o.insert("kind", "Malformed");
            o.insert("index", index_value(*index));
            o.insert("problem", change_problem_value(*problem));
        }
        PatchViolation::BaseLinkMalformed { index, problem } => {
            o.insert("kind", "BaseLinkMalformed");
            o.insert("index", index_value(*index));
            o.insert("problem", change_problem_value(*problem));
        }
        PatchViolation::BaseLinksLeftOut { count } => {
            o.insert("kind", "BaseLinksLeftOut");
            o.insert("count", index_value(*count));
        }
        PatchViolation::TooManyLines { limit } => {
            o.insert("kind", "TooManyLines");
            o.insert("limit", u64::from(*limit));
        }
        PatchViolation::TooManyBytes { limit } => {
            o.insert("kind", "TooManyBytes");
            o.insert("limit", u64::from(*limit));
        }
        PatchViolation::Forbidden { index, class } => {
            o.insert("kind", "Forbidden");
            o.insert("index", index_value(*index));
            o.insert("class", forbidden_class_name(*class));
        }
        PatchViolation::Gitlink { index } => {
            o.insert("kind", "Gitlink");
            o.insert("index", index_value(*index));
        }
        PatchViolation::NotText { index, reason } => {
            o.insert("kind", "NotText");
            o.insert("index", index_value(*index));
            o.insert("reason", not_text_name(*reason));
        }
        PatchViolation::Link { index, problem } => {
            o.insert("kind", "Link");
            o.insert("index", index_value(*index));
            o.insert("problem", link_problem_value(*problem));
        }
        PatchViolation::DisablesTests { index, reason } => {
            o.insert("kind", "DisablesTests");
            o.insert("index", index_value(*index));
            o.insert("reason", test_disabling_value(*reason));
        }
        PatchViolation::SuppressesChecks { index, directive } => {
            o.insert("kind", "SuppressesChecks");
            o.insert("index", index_value(*index));
            o.insert("directive", directive_name(*directive));
        }
    }
    Value::Object(o)
}

fn patch_check_value(check: &PatchCheck) -> Value {
    let mut o = Object::with_capacity(3);
    match check {
        PatchCheck::Judged { limits, verdict } => {
            o.insert("kind", "Judged");
            let mut l = Object::with_capacity(3);
            l.insert(
                "max_changed_files",
                u64::from(limits.max_changed_files.get()),
            );
            l.insert(
                "max_changed_lines",
                u64::from(limits.max_changed_lines.get()),
            );
            l.insert(
                "max_changed_bytes",
                u64::from(limits.max_changed_bytes.get()),
            );
            o.insert("limits", Value::Object(l));
            let mut v = Object::with_capacity(3);
            match verdict {
                PatchVerdict::Pass { files, lines } => {
                    v.insert("kind", "Pass");
                    v.insert("files", u64::from(*files));
                    v.insert("lines", u64::from(*lines));
                }
                PatchVerdict::Reject(violations) => {
                    v.insert("kind", "Reject");
                    let list = violations.iter().map(violation_value).collect();
                    v.insert("violations", Value::Array(list));
                }
            }
            o.insert("verdict", Value::Object(v));
        }
        PatchCheck::Unreadable(path) => {
            o.insert("kind", "Unreadable");
            let mut p = Object::with_capacity(2);
            let (kind, index) = match path {
                UnreadablePath::Change { index } => ("Change", index),
                UnreadablePath::BaseLink { index } => ("BaseLink", index),
            };
            p.insert("kind", kind);
            p.insert("index", index_value(*index));
            o.insert("path", Value::Object(p));
        }
    }
    Value::Object(o)
}

/// A code check's status (ADR-084, D6): `{"kind":"Passed","places":n}`,
/// `{"kind":"Failed","failure":{"kind":<failure>, ...}}`,
/// `{"kind":"Unknown","cause":<cause>}` or
/// `{"kind":"NotConfigured","reason":{"kind":<reason>, ...}}`. The matches
/// are exhaustive, so a new case or reason does not compile until it has
/// an encoding.
fn code_check_value(status: CodeCheckStatus) -> Value {
    let mut o = Object::with_capacity(2);
    match status {
        CodeCheckStatus::Passed { places } => {
            o.insert("kind", "Passed");
            o.insert("places", u64::from(places.get()));
        }
        CodeCheckStatus::Failed(failure) => {
            o.insert("kind", "Failed");
            let mut f = Object::with_capacity(2);
            match failure {
                CodeCheckFailure::Findings => {
                    f.insert("kind", "Findings");
                }
                CodeCheckFailure::SwitchedOff { missed, basis } => {
                    f.insert("kind", "SwitchedOff");
                    f.insert("missed", u64::from(missed.get()));
                    f.insert("basis", switch_basis_name(basis));
                }
            }
            o.insert("failure", Value::Object(f));
        }
        CodeCheckStatus::Unknown(cause) => {
            o.insert("kind", "Unknown");
            o.insert("cause", unknown_cause_name(cause));
        }
        CodeCheckStatus::NotConfigured(reason) => {
            o.insert("kind", "NotConfigured");
            o.insert("reason", not_configured_value(reason));
        }
    }
    Value::Object(o)
}

fn switch_basis_name(basis: SwitchBasis) -> &'static str {
    match basis {
        SwitchBasis::Exit => "Exit",
        SwitchBasis::Named => "Named",
    }
}

fn unknown_cause_name(cause: UnknownCause) -> &'static str {
    match cause {
        UnknownCause::Outcomes => "Outcomes",
        UnknownCause::ProbeBroken => "ProbeBroken",
        UnknownCause::TooManyDropped => "TooManyDropped",
        UnknownCause::DroppedUnplantable => "DroppedUnplantable",
    }
}

fn not_configured_value(reason: NotConfiguredReason) -> Value {
    let mut o = Object::with_capacity(3);
    match reason {
        NotConfiguredReason::NotDeclared => {
            o.insert("kind", "NotDeclared");
        }
        NotConfiguredReason::NotProbed => {
            o.insert("kind", "NotProbed");
        }
        NotConfiguredReason::NoPlace => {
            o.insert("kind", "NoPlace");
        }
        NotConfiguredReason::Unprobeable { files } => {
            o.insert("kind", "Unprobeable");
            o.insert("files", u64::from(files.get()));
        }
        NotConfiguredReason::NotRead(misses) => {
            o.insert("kind", "NotRead");
            o.insert("places", u64::from(misses.places().get()));
            o.insert("missed", u64::from(misses.missed().get()));
        }
        NotConfiguredReason::SetupChangedPlace { places } => {
            o.insert("kind", "SetupChangedPlace");
            o.insert("places", u64::from(places.get()));
        }
        NotConfiguredReason::TooManyPlaces(sample) => {
            o.insert("kind", "TooManyPlaces");
            o.insert("places", u64::from(sample.places().get()));
            o.insert("probed", u64::from(sample.probed().get()));
        }
    }
    Value::Object(o)
}

pub(super) fn transcript_value(transcript: &Transcript) -> Value {
    let mut o = Object::with_capacity(2);
    match transcript {
        Transcript::Stored(reference) => {
            o.insert("kind", "Stored");
            o.insert("reference", reference.as_str());
        }
        Transcript::NotProduced => {
            o.insert("kind", "NotProduced");
        }
        Transcript::NotRun => {
            o.insert("kind", "NotRun");
        }
        Transcript::NotStored => {
            o.insert("kind", "NotStored");
        }
    }
    Value::Object(o)
}

/// The header of a run's log.
pub(crate) fn encode_header(id: &RunId, start: &RunStart) -> Value {
    let mut o = Object::with_capacity(5);
    o.insert("format", FORMAT);
    o.insert("version", VERSION);
    o.insert("run", id.as_str());
    o.insert("budget", budget_value(&start.budget));
    o.insert(
        "previous",
        match &start.previous {
            Some(previous) => Value::from(previous.as_str()),
            None => Value::Null,
        },
    );
    Value::Object(o)
}

/// One event. The match is exhaustive, so a new `RunEvent` variant does not
/// compile until it has an encoding.
pub(crate) fn encode_event(event: &RunEvent) -> Value {
    let mut o = Object::with_capacity(5);
    o.insert("event", kind_name(event.kind()));
    match event {
        RunEvent::TicketReceived { ticket, base } => {
            let mut t = Object::with_capacity(4);
            t.insert("source", source_name(ticket.source));
            t.insert("key", ticket.key.as_str());
            t.insert("title", ticket.title.as_str());
            t.insert("body", ticket.body.as_str());
            o.insert("ticket", Value::Object(t));
            o.insert("base", base.as_str());
        }
        RunEvent::TriageFinished {
            verdict,
            usage,
            transcript,
        } => {
            let mut v = Object::with_capacity(2);
            match verdict {
                TriageVerdict::Ready => {
                    v.insert("kind", "Ready");
                }
                TriageVerdict::NeedsInformation { questions } => {
                    v.insert("kind", "NeedsInformation");
                    v.insert("questions", strings(questions));
                }
            }
            o.insert("verdict", Value::Object(v));
            o.insert("usage", usage_value(usage));
            o.insert("transcript", transcript_value(transcript));
        }
        RunEvent::QuestionsPosted { reference } | RunEvent::PullRequestOpened { reference } => {
            o.insert("reference", reference.as_str());
        }
        RunEvent::ReproductionWritten {
            test,
            usage,
            transcript,
        } => {
            o.insert("test", test.as_str());
            o.insert("usage", usage_value(usage));
            o.insert("transcript", transcript_value(transcript));
        }
        RunEvent::ReproductionChecked { status, usage } => {
            o.insert("status", test_status_name(*status));
            o.insert("usage", usage_value(usage));
        }
        RunEvent::RootCauseProposed {
            analysis,
            citations,
            usage,
            transcript,
        } => {
            o.insert("analysis", analysis.as_str());
            let list = citations
                .iter()
                .map(|c| {
                    let mut e = Object::with_capacity(4);
                    e.insert("path", c.path.as_str());
                    e.insert("line", u64::from(c.line));
                    e.insert("sha", c.sha.as_str());
                    e.insert("quote", c.quote.as_str());
                    Value::Object(e)
                })
                .collect();
            o.insert("citations", Value::Array(list));
            o.insert("usage", usage_value(usage));
            o.insert("transcript", transcript_value(transcript));
        }
        RunEvent::CitationsChecked { results, usage } => {
            let list = results
                .iter()
                .map(|s| Value::from(citation_status_name(*s)))
                .collect();
            o.insert("results", Value::Array(list));
            o.insert("usage", usage_value(usage));
        }
        RunEvent::FixWritten {
            diff,
            usage,
            transcript,
        } => {
            o.insert("diff", diff.as_str());
            o.insert("usage", usage_value(usage));
            o.insert("transcript", transcript_value(transcript));
        }
        RunEvent::PatchChecked { check, usage } => {
            o.insert("check", patch_check_value(check));
            o.insert("usage", usage_value(usage));
        }
        RunEvent::FixVerified { checks, usage } => {
            let mut c = Object::with_capacity(5);
            c.insert(
                "reproduction_test",
                test_status_name(checks.reproduction_test),
            );
            c.insert(
                "reproduction_test_unchanged",
                check_status_name(checks.reproduction_test_unchanged),
            );
            c.insert(
                "previously_green_tests",
                check_status_name(checks.previously_green_tests),
            );
            c.insert("lint", code_check_value(checks.lint));
            c.insert("typecheck", code_check_value(checks.typecheck));
            o.insert("checks", Value::Object(c));
            o.insert("usage", usage_value(usage));
        }
        RunEvent::JobFailed {
            detail,
            usage,
            transcript,
        } => {
            o.insert("detail", detail.as_str());
            o.insert("usage", usage_value(usage));
            o.insert("transcript", transcript_value(transcript));
        }
    }
    Value::Object(o)
}

// ------------------------------------------------------------- Decoding

/// The object at `value`, which must hold exactly `keys`.
fn object<'a>(value: &'a Value, at: &'static str, keys: &[&'static str]) -> Decoded<&'a Object> {
    let o = value
        .as_object()
        .ok_or(Malformed::Field(at, "not an object"))?;
    for key in keys {
        if !o.contains_key(key) {
            return Err(Malformed::Missing(key));
        }
    }
    if o.len() != keys.len() {
        return Err(Malformed::UnknownKey);
    }
    Ok(o)
}

/// The member `key`, which `object` has checked to exist.
fn member<'a>(o: &'a Object, key: &'static str) -> Decoded<&'a Value> {
    o.get(key).ok_or(Malformed::Missing(key))
}

fn string(o: &Object, key: &'static str) -> Decoded<String> {
    member(o, key)?
        .as_str()
        .map(String::from)
        .ok_or(Malformed::Field(key, "not a string"))
}

fn number(o: &Object, key: &'static str) -> Decoded<u64> {
    member(o, key)?
        .as_number()
        .and_then(|n| n.as_u64())
        .ok_or(Malformed::Field(key, "not an unsigned 64-bit integer"))
}

fn usage(o: &Object) -> Decoded<Usage> {
    let u = object(
        member(o, "usage")?,
        "usage",
        &["cost_micro_usd", "duration_ms"],
    )?;
    Ok(Usage {
        cost_micro_usd: number(u, "cost_micro_usd")?,
        duration_ms: number(u, "duration_ms")?,
    })
}

fn evidence_ref(o: &Object, key: &'static str) -> Decoded<EvidenceRef> {
    EvidenceRef::parse(&string(o, key)?).map_err(|_| Malformed::Field(key, "a blank reference"))
}

/// The transcript at `"transcript"` (ADR-069, D5): exactly the keys of its
/// kind, and a reference the domain accepts.
pub(super) fn transcript(o: &Object) -> Decoded<Transcript> {
    let value = member(o, "transcript")?;
    let unit = |transcript| object(value, "transcript", &["kind"]).map(|_| transcript);
    match kind_of(value, "transcript")? {
        "Stored" => {
            let t = object(value, "transcript", &["kind", "reference"])?;
            Ok(Transcript::Stored(evidence_ref(t, "reference")?))
        }
        "NotProduced" => unit(Transcript::NotProduced),
        "NotRun" => unit(Transcript::NotRun),
        "NotStored" => unit(Transcript::NotStored),
        _ => Err(UNKNOWN_KIND),
    }
}

fn commit_sha(o: &Object, key: &'static str) -> Decoded<CommitSha> {
    CommitSha::parse(&string(o, key)?).map_err(|_| Malformed::Field(key, "not a commit SHA"))
}

/// The enum value whose name is the string at `key`.
fn named<T: Copy>(
    o: &Object,
    key: &'static str,
    all: &[T],
    name: fn(T) -> &'static str,
) -> Decoded<T> {
    let text = member(o, key)?
        .as_str()
        .ok_or(Malformed::Field(key, "not a string"))?;
    named_value(text, key, all, name)
}

fn named_value<T: Copy>(
    text: &str,
    key: &'static str,
    all: &[T],
    name: fn(T) -> &'static str,
) -> Decoded<T> {
    all.iter()
        .copied()
        .find(|v| name(*v) == text)
        .ok_or(Malformed::Field(key, "an unknown variant"))
}

fn string_list(o: &Object, key: &'static str) -> Decoded<Vec<String>> {
    member(o, key)?
        .as_array()
        .ok_or(Malformed::Field(key, "not an array"))?
        .iter()
        .map(|v| {
            v.as_str()
                .map(String::from)
                .ok_or(Malformed::Field(key, "an element is not a string"))
        })
        .collect()
}

/// The number at `key` as a `usize` (an index or a count).
fn index(o: &Object, key: &'static str) -> Decoded<usize> {
    usize::try_from(number(o, key)?).map_err(|_| Malformed::Field(key, "above usize::MAX"))
}

/// The number at `key` as a `u32`.
fn number_u32(o: &Object, key: &'static str) -> Decoded<u32> {
    u32::try_from(number(o, key)?).map_err(|_| Malformed::Field(key, "above u32::MAX"))
}

/// A patch limit: a `u32` that is not 0, as `PatchLimits` holds it.
fn limit(o: &Object, key: &'static str) -> Decoded<NonZeroU32> {
    NonZeroU32::new(number_u32(o, key)?).ok_or(Malformed::Field(key, "zero"))
}

/// The `kind` of the object at `value`; the caller checks its keys.
fn kind_of<'a>(value: &'a Value, at: &'static str) -> Decoded<&'a str> {
    value
        .as_object()
        .ok_or(Malformed::Field(at, "not an object"))?
        .get("kind")
        .ok_or(Malformed::Missing("kind"))?
        .as_str()
        .ok_or(Malformed::Field("kind", "not a string"))
}

const UNKNOWN_KIND: Malformed = Malformed::Field("kind", "an unknown variant");

const UNKNOWN_CAUSES: [UnknownCause; 4] = [
    UnknownCause::Outcomes,
    UnknownCause::ProbeBroken,
    UnknownCause::TooManyDropped,
    UnknownCause::DroppedUnplantable,
];

const SWITCH_BASES: [SwitchBasis; 2] = [SwitchBasis::Exit, SwitchBasis::Named];

/// A code check's count at `key`: a `u32` other than 0 (ADR-084, D6).
fn count(o: &Object, key: &'static str) -> Decoded<NonZeroU32> {
    NonZeroU32::new(number_u32(o, key)?).ok_or(Malformed::Field(key, "zero"))
}

/// A code check's status at `key` (ADR-084, D6): exactly the keys of its
/// case and reason, counts that fit a `u32` and are not 0, a `NotRead`
/// that missed at most the places it planted, a `SwitchedOff` with its
/// basis and a `TooManyPlaces` that probed fewer places than it counted
/// (ADR-091, D7).
fn code_check(o: &Object, key: &'static str) -> Decoded<CodeCheckStatus> {
    let value = member(o, key)?;
    let status = match kind_of(value, key)? {
        "Passed" => {
            let p = object(value, key, &["kind", "places"])?;
            CodeCheckStatus::Passed {
                places: count(p, "places")?,
            }
        }
        "Failed" => {
            let f = object(value, key, &["kind", "failure"])?;
            let failure = member(f, "failure")?;
            let failure = match kind_of(failure, "failure")? {
                "Findings" => {
                    object(failure, "failure", &["kind"])?;
                    CodeCheckFailure::Findings
                }
                "SwitchedOff" => {
                    let s = object(failure, "failure", &["kind", "missed", "basis"])?;
                    CodeCheckFailure::SwitchedOff {
                        missed: count(s, "missed")?,
                        basis: named(s, "basis", &SWITCH_BASES, switch_basis_name)?,
                    }
                }
                _ => return Err(UNKNOWN_KIND),
            };
            CodeCheckStatus::Failed(failure)
        }
        "Unknown" => {
            let u = object(value, key, &["kind", "cause"])?;
            CodeCheckStatus::Unknown(named(u, "cause", &UNKNOWN_CAUSES, unknown_cause_name)?)
        }
        "NotConfigured" => {
            let n = object(value, key, &["kind", "reason"])?;
            CodeCheckStatus::NotConfigured(not_configured(member(n, "reason")?)?)
        }
        _ => return Err(UNKNOWN_KIND),
    };
    Ok(status)
}

fn not_configured(value: &Value) -> Decoded<NotConfiguredReason> {
    let at = "reason";
    let with = |keys: &[&'static str]| object(value, at, keys);
    let reason = match kind_of(value, at)? {
        "NotDeclared" => {
            with(&["kind"])?;
            NotConfiguredReason::NotDeclared
        }
        "NotProbed" => {
            with(&["kind"])?;
            NotConfiguredReason::NotProbed
        }
        "NoPlace" => {
            with(&["kind"])?;
            NotConfiguredReason::NoPlace
        }
        "Unprobeable" => {
            let o = with(&["kind", "files"])?;
            NotConfiguredReason::Unprobeable {
                files: count(o, "files")?,
            }
        }
        "NotRead" => {
            let o = with(&["kind", "places", "missed"])?;
            let places = count(o, "places")?;
            let missed = count(o, "missed")?;
            // The one rule of `Misses`, which refuses the same values the
            // gate and every other store cannot hold.
            let misses = Misses::new(places, missed)
                .ok_or(Malformed::Field("missed", "more than the places planted"))?;
            NotConfiguredReason::NotRead(misses)
        }
        "SetupChangedPlace" => {
            let o = with(&["kind", "places"])?;
            NotConfiguredReason::SetupChangedPlace {
                places: count(o, "places")?,
            }
        }
        "TooManyPlaces" => {
            let o = with(&["kind", "places", "probed"])?;
            let places = count(o, "places")?;
            let probed = count(o, "probed")?;
            // The one rule of `Sample`, as `Misses` above.
            let sample = Sample::new(places, probed)
                .ok_or(Malformed::Field("probed", "not fewer than the places"))?;
            NotConfiguredReason::TooManyPlaces(sample)
        }
        _ => return Err(UNKNOWN_KIND),
    };
    Ok(reason)
}

fn change_problem(value: &Value, at: &'static str) -> Decoded<ChangeProblem> {
    let unit = |problem| object(value, at, &["kind"]).map(|_| problem);
    match kind_of(value, at)? {
        "OutOfOrder" => unit(ChangeProblem::OutOfOrder),
        "Path" => {
            let o = object(value, at, &["kind", "problem"])?;
            let problem = named(o, "problem", &CITATION_PROBLEMS, citation_problem_name)?;
            Ok(ChangeProblem::Path(problem))
        }
        "NoChange" => unit(ChangeProblem::NoChange),
        "EmptyLinkTarget" => unit(ChangeProblem::EmptyLinkTarget),
        "NulInLinkTarget" => unit(ChangeProblem::NulInLinkTarget),
        "BaseLinkMismatch" => unit(ChangeProblem::BaseLinkMismatch),
        _ => Err(UNKNOWN_KIND),
    }
}

fn link_problem(value: &Value, at: &'static str) -> Decoded<LinkProblem> {
    let unit = |problem| object(value, at, &["kind"]).map(|_| problem);
    let class = || {
        let o = object(value, at, &["kind", "class"])?;
        named(o, "class", &ForbiddenClass::ALL, forbidden_class_name)
    };
    match kind_of(value, at)? {
        "NotUtf8" => unit(LinkProblem::NotUtf8),
        "TooLong" => unit(LinkProblem::TooLong),
        "Absolute" => unit(LinkProblem::Absolute),
        "WindowsForm" => unit(LinkProblem::WindowsForm),
        "Escapes" => unit(LinkProblem::Escapes),
        "ThroughLink" => unit(LinkProblem::ThroughLink),
        "Into" => class().map(LinkProblem::Into),
        "Encloses" => class().map(LinkProblem::Encloses),
        _ => Err(UNKNOWN_KIND),
    }
}

fn test_disabling(value: &Value, at: &'static str) -> Decoded<TestDisabling> {
    let unit = |reason| object(value, at, &["kind"]).map(|_| reason);
    match kind_of(value, at)? {
        "Marker" => {
            let o = object(value, at, &["kind", "marker"])?;
            let marker = named(o, "marker", &Marker::ALL, marker_name)?;
            Ok(TestDisabling::Marker(marker))
        }
        "PyMarker" => {
            let o = object(value, at, &["kind", "marker"])?;
            let marker = named(o, "marker", &PyMarker::ALL, py_marker_name)?;
            Ok(TestDisabling::PyMarker(marker))
        }
        "DeletedTestFile" => unit(TestDisabling::DeletedTestFile),
        "TestsRemoved" => unit(TestDisabling::TestsRemoved),
        "TestConfigChanged" => unit(TestDisabling::TestConfigChanged),
        "UnreadableTests" => unit(TestDisabling::UnreadableTests),
        _ => Err(UNKNOWN_KIND),
    }
}

fn violation(value: &Value) -> Decoded<PatchViolation> {
    let at = "violations";
    let with = |keys: &[&'static str]| object(value, at, keys);
    let violation = match kind_of(value, at)? {
        "TooManyFiles" => {
            let o = with(&["kind", "files", "limit"])?;
            PatchViolation::TooManyFiles {
                files: index(o, "files")?,
                limit: number_u32(o, "limit")?,
            }
        }
        "Empty" => {
            with(&["kind"])?;
            PatchViolation::Empty
        }
        "Malformed" => {
            let o = with(&["kind", "index", "problem"])?;
            PatchViolation::Malformed {
                index: index(o, "index")?,
                problem: change_problem(member(o, "problem")?, "problem")?,
            }
        }
        "BaseLinkMalformed" => {
            let o = with(&["kind", "index", "problem"])?;
            PatchViolation::BaseLinkMalformed {
                index: index(o, "index")?,
                problem: change_problem(member(o, "problem")?, "problem")?,
            }
        }
        "BaseLinksLeftOut" => {
            let o = with(&["kind", "count"])?;
            let count = index(o, "count")?;
            if count == 0 {
                return Err(Malformed::Field("count", "zero"));
            }
            PatchViolation::BaseLinksLeftOut { count }
        }
        "TooManyLines" => {
            let o = with(&["kind", "limit"])?;
            PatchViolation::TooManyLines {
                limit: number_u32(o, "limit")?,
            }
        }
        "TooManyBytes" => {
            let o = with(&["kind", "limit"])?;
            PatchViolation::TooManyBytes {
                limit: number_u32(o, "limit")?,
            }
        }
        "Forbidden" => {
            let o = with(&["kind", "index", "class"])?;
            PatchViolation::Forbidden {
                index: index(o, "index")?,
                class: named(o, "class", &ForbiddenClass::ALL, forbidden_class_name)?,
            }
        }
        "Gitlink" => {
            let o = with(&["kind", "index"])?;
            PatchViolation::Gitlink {
                index: index(o, "index")?,
            }
        }
        "NotText" => {
            let o = with(&["kind", "index", "reason"])?;
            PatchViolation::NotText {
                index: index(o, "index")?,
                reason: named(o, "reason", &NOT_TEXT, not_text_name)?,
            }
        }
        "Link" => {
            let o = with(&["kind", "index", "problem"])?;
            PatchViolation::Link {
                index: index(o, "index")?,
                problem: link_problem(member(o, "problem")?, "problem")?,
            }
        }
        "DisablesTests" => {
            let o = with(&["kind", "index", "reason"])?;
            PatchViolation::DisablesTests {
                index: index(o, "index")?,
                reason: test_disabling(member(o, "reason")?, "reason")?,
            }
        }
        "SuppressesChecks" => {
            let o = with(&["kind", "index", "directive"])?;
            PatchViolation::SuppressesChecks {
                index: index(o, "index")?,
                directive: named(o, "directive", &Directive::ALL, directive_name)?,
            }
        }
        _ => return Err(UNKNOWN_KIND),
    };
    Ok(violation)
}

fn patch_check(value: &Value) -> Decoded<PatchCheck> {
    let at = "check";
    match kind_of(value, at)? {
        "Judged" => {
            let o = object(value, at, &["kind", "limits", "verdict"])?;
            let l = object(
                member(o, "limits")?,
                "limits",
                &[
                    "max_changed_files",
                    "max_changed_lines",
                    "max_changed_bytes",
                ],
            )?;
            let limits = PatchLimits {
                max_changed_files: limit(l, "max_changed_files")?,
                max_changed_lines: limit(l, "max_changed_lines")?,
                max_changed_bytes: limit(l, "max_changed_bytes")?,
            };
            let v = member(o, "verdict")?;
            let verdict = match kind_of(v, "verdict")? {
                "Pass" => {
                    let p = object(v, "verdict", &["kind", "files", "lines"])?;
                    PatchVerdict::Pass {
                        files: number_u32(p, "files")?,
                        lines: number_u32(p, "lines")?,
                    }
                }
                "Reject" => {
                    let r = object(v, "verdict", &["kind", "violations"])?;
                    let violations = member(r, "violations")?
                        .as_array()
                        .ok_or(Malformed::Field("violations", "not an array"))?
                        .iter()
                        .map(violation)
                        .collect::<Decoded<Vec<PatchViolation>>>()?;
                    PatchVerdict::Reject(violations)
                }
                _ => return Err(UNKNOWN_KIND),
            };
            Ok(PatchCheck::Judged { limits, verdict })
        }
        "Unreadable" => {
            let o = object(value, at, &["kind", "path"])?;
            let p = member(o, "path")?;
            let kind = kind_of(p, "path")?;
            let index = index(object(p, "path", &["kind", "index"])?, "index")?;
            let path = match kind {
                "Change" => UnreadablePath::Change { index },
                "BaseLink" => UnreadablePath::BaseLink { index },
                _ => return Err(UNKNOWN_KIND),
            };
            Ok(PatchCheck::Unreadable(path))
        }
        _ => Err(UNKNOWN_KIND),
    }
}

/// The header: the run id and how the run started, in version 6.
pub(crate) fn decode_header(value: &Value) -> Decoded<(RunId, RunStart)> {
    let o = value
        .as_object()
        .ok_or(Malformed::Line("the header is not an object"))?;
    if o.get("format").and_then(Value::as_str) != Some(FORMAT) {
        return Err(Malformed::Line("not a boneli run log"));
    }
    match o
        .get("version")
        .and_then(Value::as_number)
        .map(|n| n.as_str())
    {
        Some("6") => {}
        Some("1" | "2") => {
            return Err(Malformed::Line(
                "a log before version 3, whose events name no transcript",
            ));
        }
        Some("3") => {
            return Err(Malformed::Line(
                "a log before version 4, whose patch checks did not judge suppression directives",
            ));
        }
        Some("4") => {
            return Err(Malformed::Line(
                "a log before version 5, whose lint and typecheck passes were not probed per fix",
            ));
        }
        Some("5") => {
            return Err(Malformed::Line(
                "a log before version 6, whose switch-offs name no basis and whose samples no count",
            ));
        }
        _ => return Err(Malformed::Line("an unsupported log version")),
    }
    let o = object(
        value,
        "header",
        &["format", "version", "run", "budget", "previous"],
    )?;
    let b = object(
        member(o, "budget")?,
        "budget",
        &["cost_micro_usd", "duration_ms"],
    )?;
    let previous = match member(o, "previous")? {
        Value::Null => None,
        Value::String(s) => Some(RunId::new(s.clone())),
        _ => return Err(Malformed::Field("previous", "neither null nor a string")),
    };
    Ok((
        RunId::new(string(o, "run")?),
        RunStart {
            budget: Budget {
                cost_micro_usd: number(b, "cost_micro_usd")?,
                duration_ms: number(b, "duration_ms")?,
            },
            previous,
        },
    ))
}

/// One event. The match over `EventKind` is exhaustive, so a new event
/// kind does not compile until it decodes.
pub(crate) fn decode_event(value: &Value) -> Decoded<RunEvent> {
    let o = value
        .as_object()
        .ok_or(Malformed::Line("an event is not an object"))?;
    let name = o
        .get("event")
        .ok_or(Malformed::Missing("event"))?
        .as_str()
        .ok_or(Malformed::Field("event", "not a string"))?;
    let kind = named_value(name, "event", &EventKind::ALL, kind_name)?;
    let event = match kind {
        EventKind::TicketReceived => {
            let o = object(value, "event", &["event", "ticket", "base"])?;
            let t = object(
                member(o, "ticket")?,
                "ticket",
                &["source", "key", "title", "body"],
            )?;
            RunEvent::TicketReceived {
                ticket: Ticket {
                    source: named(t, "source", &SOURCES, source_name)?,
                    key: string(t, "key")?,
                    title: string(t, "title")?,
                    body: string(t, "body")?,
                },
                base: commit_sha(o, "base")?,
            }
        }
        EventKind::TriageFinished => {
            let o = object(value, "event", &["event", "verdict", "usage", "transcript"])?;
            let verdict = member(o, "verdict")?;
            let kind = verdict
                .as_object()
                .ok_or(Malformed::Field("verdict", "not an object"))?
                .get("kind")
                .ok_or(Malformed::Missing("kind"))?
                .as_str()
                .ok_or(Malformed::Field("kind", "not a string"))?;
            let verdict = match kind {
                "Ready" => {
                    object(verdict, "verdict", &["kind"])?;
                    TriageVerdict::Ready
                }
                "NeedsInformation" => {
                    let v = object(verdict, "verdict", &["kind", "questions"])?;
                    TriageVerdict::NeedsInformation {
                        questions: string_list(v, "questions")?,
                    }
                }
                _ => return Err(Malformed::Field("kind", "an unknown variant")),
            };
            RunEvent::TriageFinished {
                verdict,
                usage: usage(o)?,
                transcript: transcript(o)?,
            }
        }
        EventKind::QuestionsPosted => {
            let o = object(value, "event", &["event", "reference"])?;
            RunEvent::QuestionsPosted {
                reference: string(o, "reference")?,
            }
        }
        EventKind::ReproductionWritten => {
            let o = object(value, "event", &["event", "test", "usage", "transcript"])?;
            RunEvent::ReproductionWritten {
                test: evidence_ref(o, "test")?,
                usage: usage(o)?,
                transcript: transcript(o)?,
            }
        }
        EventKind::ReproductionChecked => {
            let o = object(value, "event", &["event", "status", "usage"])?;
            RunEvent::ReproductionChecked {
                status: named(o, "status", &TEST_STATUSES, test_status_name)?,
                usage: usage(o)?,
            }
        }
        EventKind::RootCauseProposed => {
            let o = object(
                value,
                "event",
                &["event", "analysis", "citations", "usage", "transcript"],
            )?;
            let citations = member(o, "citations")?
                .as_array()
                .ok_or(Malformed::Field("citations", "not an array"))?
                .iter()
                .map(|c| {
                    let c = object(c, "citations", &["path", "line", "sha", "quote"])?;
                    Ok(Citation {
                        path: string(c, "path")?,
                        line: u32::try_from(number(c, "line")?)
                            .map_err(|_| Malformed::Field("line", "above u32::MAX"))?,
                        sha: commit_sha(c, "sha")?,
                        quote: string(c, "quote")?,
                    })
                })
                .collect::<Decoded<Vec<Citation>>>()?;
            RunEvent::RootCauseProposed {
                analysis: evidence_ref(o, "analysis")?,
                citations,
                usage: usage(o)?,
                transcript: transcript(o)?,
            }
        }
        EventKind::CitationsChecked => {
            let o = object(value, "event", &["event", "results", "usage"])?;
            let results = member(o, "results")?
                .as_array()
                .ok_or(Malformed::Field("results", "not an array"))?
                .iter()
                .map(|v| {
                    let text = v
                        .as_str()
                        .ok_or(Malformed::Field("results", "an element is not a string"))?;
                    named_value(text, "results", &CITATION_STATUSES, citation_status_name)
                })
                .collect::<Decoded<Vec<CitationStatus>>>()?;
            RunEvent::CitationsChecked {
                results,
                usage: usage(o)?,
            }
        }
        EventKind::FixWritten => {
            let o = object(value, "event", &["event", "diff", "usage", "transcript"])?;
            RunEvent::FixWritten {
                diff: evidence_ref(o, "diff")?,
                usage: usage(o)?,
                transcript: transcript(o)?,
            }
        }
        EventKind::PatchChecked => {
            let o = object(value, "event", &["event", "check", "usage"])?;
            RunEvent::PatchChecked {
                check: patch_check(member(o, "check")?)?,
                usage: usage(o)?,
            }
        }
        EventKind::FixVerified => {
            let o = object(value, "event", &["event", "checks", "usage"])?;
            let c = object(
                member(o, "checks")?,
                "checks",
                &[
                    "reproduction_test",
                    "reproduction_test_unchanged",
                    "previously_green_tests",
                    "lint",
                    "typecheck",
                ],
            )?;
            let check = |key| named(c, key, &CHECK_STATUSES, check_status_name);
            RunEvent::FixVerified {
                checks: FixChecks {
                    reproduction_test: named(
                        c,
                        "reproduction_test",
                        &TEST_STATUSES,
                        test_status_name,
                    )?,
                    reproduction_test_unchanged: check("reproduction_test_unchanged")?,
                    previously_green_tests: check("previously_green_tests")?,
                    lint: code_check(c, "lint")?,
                    typecheck: code_check(c, "typecheck")?,
                },
                usage: usage(o)?,
            }
        }
        EventKind::PullRequestOpened => {
            let o = object(value, "event", &["event", "reference"])?;
            RunEvent::PullRequestOpened {
                reference: string(o, "reference")?,
            }
        }
        EventKind::JobFailed => {
            let o = object(value, "event", &["event", "detail", "usage", "transcript"])?;
            RunEvent::JobFailed {
                detail: string(o, "detail")?,
                usage: usage(o)?,
                transcript: transcript(o)?,
            }
        }
    };
    Ok(event)
}

// ---------------------------------------------------------------- Lines

/// Why an event or header cannot be written; no content either.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unwritable {
    /// The line would be this many bytes, above [`MAX_LINE_BYTES`].
    TooLong(usize),
    /// The line does not read back as what was encoded: a limit other than
    /// the length (depth, values), or a codec bug.
    SelfCheck(Malformed),
}

impl fmt::Display for Unwritable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Unwritable::TooLong(n) => write!(
                f,
                "the line would be {n} bytes, above the limit of {MAX_LINE_BYTES}"
            ),
            Unwritable::SelfCheck(m) => write!(f, "the line does not read back: {m}"),
        }
    }
}

/// Parses one line (without its `\n`) under [`limits`].
fn parse(line: &[u8]) -> Decoded<Value> {
    let limits = limits().ok_or(Malformed::Line("the log's limits are invalid"))?;
    boneli_json::parse(line, &limits).map_err(|e| Malformed::Json(e.kind()))
}

/// The encoding of `value`, or `None` when the serializer refuses it (only
/// for values nested deeper than boneli-json's `MAX_DEPTH`, which the
/// schema never builds).
fn serialize(value: &Value) -> Option<Vec<u8>> {
    boneli_json::to_vec(value).ok()
}

/// The line of a value the codec built, checked to read back as `want`
/// through `decode`, so whatever is written loads (ADR-012, D3).
fn checked_line<T: PartialEq>(
    value: &Value,
    want: &T,
    decode: fn(&Value) -> Decoded<T>,
) -> Result<Vec<u8>, Unwritable> {
    let line = serialize(value).ok_or(Unwritable::SelfCheck(Malformed::Line(
        "the encoder built a value too deep to serialize",
    )))?;
    if line.len() > MAX_LINE_BYTES {
        return Err(Unwritable::TooLong(line.len()));
    }
    let back = parse(&line).and_then(|v| decode(&v));
    match back {
        Ok(got) if &got == want => Ok(line),
        Ok(_) => Err(Unwritable::SelfCheck(Malformed::Line(
            "the line decodes to another value",
        ))),
        Err(m) => Err(Unwritable::SelfCheck(m)),
    }
}

/// The header line of a new log, without its `\n`.
pub(crate) fn header_line(id: &RunId, start: &RunStart) -> Result<Vec<u8>, Unwritable> {
    let want = (id.clone(), start.clone());
    checked_line(&encode_header(id, start), &want, decode_header)
}

/// The line of an event, without its `\n`.
pub(crate) fn event_line(event: &RunEvent) -> Result<Vec<u8>, Unwritable> {
    checked_line(&encode_event(event), event, decode_event)
}

/// A stored line, without its `\n`, decoded and required to be the
/// canonical encoding of what it decodes to.
fn read_line<T>(
    line: &[u8],
    decode: fn(&Value) -> Decoded<T>,
    encode: impl Fn(&T) -> Value,
) -> Decoded<T> {
    let value = parse(line)?;
    let decoded = decode(&value)?;
    if serialize(&encode(&decoded)).as_deref() != Some(line) {
        return Err(Malformed::Line(
            "not the store's own encoding of its content",
        ));
    }
    Ok(decoded)
}

/// The header of a stored log; one before version 6 is refused.
pub(crate) fn read_header(line: &[u8]) -> Decoded<(RunId, RunStart)> {
    read_line(line, decode_header, |(id, start)| encode_header(id, start))
}

/// One stored event.
pub(crate) fn read_event(line: &[u8]) -> Decoded<RunEvent> {
    read_line(line, decode_event, encode_event)
}

#[cfg(test)]
mod tests {
    use super::*;
    use boneli_app::RunLog;

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    fn sha() -> CommitSha {
        CommitSha::parse(SHA).expect("sha")
    }

    fn reference(text: &str) -> EvidenceRef {
        EvidenceRef::parse(text).expect("reference")
    }

    #[test]
    fn limits_are_valid() {
        let limits = Limits::new(MAX_LINE_BYTES, MAX_DEPTH, MAX_VALUES).expect("valid");
        assert_eq!(Some(limits), super::limits());
    }

    /// Texts a serializer tends to break: NUL, BOM, CR, DEL, the line and
    /// paragraph separators, a quote, a backslash and characters outside
    /// the BMP.
    fn texts() -> Vec<String> {
        [
            "",
            "\u{0}",
            "\u{FEFF}x",
            "a\rb",
            "\u{7F}",
            "\u{2028}\u{2029}",
            "\"",
            "\\",
            "\n",
            "\u{1F600}\u{10FFFF}",
            "plain",
        ]
        .into_iter()
        .map(String::from)
        .collect()
    }

    fn usages() -> [Usage; 3] {
        [
            Usage::default(),
            Usage {
                cost_micro_usd: u64::MAX,
                duration_ms: u64::MAX,
            },
            Usage {
                cost_micro_usd: 1,
                duration_ms: 2,
            },
        ]
    }

    /// The values from `first` on, each giving the next through `next`.
    /// `next` matches every variant, so a new variant does not compile
    /// until it is in the chain.
    fn chain<T>(first: T, next: impl Fn(&T) -> Option<T>) -> Vec<T> {
        let mut all = Vec::new();
        let mut at = Some(first);
        while let Some(value) = at {
            at = next(&value);
            all.push(value);
        }
        all
    }

    fn every_citation_problem() -> Vec<CitationProblem> {
        use CitationProblem as P;
        chain(P::BlankPath, |p| match p {
            P::BlankPath => Some(P::AbsolutePath),
            P::AbsolutePath => Some(P::Backslash),
            P::Backslash => Some(P::Nul),
            P::Nul => Some(P::EmptyComponent),
            P::EmptyComponent => Some(P::DotComponent),
            P::DotComponent => Some(P::ParentComponent),
            P::ParentComponent => Some(P::LineZero),
            P::LineZero => Some(P::BlankQuote),
            P::BlankQuote => Some(P::NotOnBase),
            P::NotOnBase => None,
        })
    }

    fn every_forbidden_class() -> Vec<ForbiddenClass> {
        use ForbiddenClass as C;
        chain(C::RepositoryMetadata, |c| match c {
            C::RepositoryMetadata => Some(C::Ci),
            C::Ci => Some(C::ContainerBuild),
            C::ContainerBuild => Some(C::CodeOwners),
            C::CodeOwners => Some(C::GitConfig),
            C::GitConfig => Some(C::Dependencies),
            C::Dependencies => Some(C::PythonDependencies),
            C::PythonDependencies => None,
        })
    }

    fn every_not_text() -> Vec<NotText> {
        chain(NotText::Nul, |r| match r {
            NotText::Nul => Some(NotText::NotUtf8),
            NotText::NotUtf8 => Some(NotText::BidiControl),
            NotText::BidiControl => None,
        })
    }

    fn every_marker() -> Vec<Marker> {
        use Marker as M;
        chain(M::Skip, |m| match m {
            M::Skip => Some(M::Only),
            M::Only => Some(M::Todo),
            M::Todo => Some(M::Fixme),
            M::Fixme => Some(M::SkipIf),
            M::SkipIf => Some(M::RunIf),
            M::RunIf => Some(M::Fails),
            M::Fails => Some(M::Failing),
            M::Failing => Some(M::Fail),
            M::Fail => Some(M::Xit),
            M::Xit => Some(M::Xtest),
            M::Xtest => Some(M::Xdescribe),
            M::Xdescribe => Some(M::Xcontext),
            M::Xcontext => Some(M::Xspecify),
            M::Xspecify => Some(M::Fit),
            M::Fit => Some(M::Fdescribe),
            M::Fdescribe => Some(M::Fcontext),
            M::Fcontext => None,
        })
    }

    fn every_py_marker() -> Vec<PyMarker> {
        use PyMarker as M;
        chain(M::Skip, |m| match m {
            M::Skip => Some(M::Skipif),
            M::Skipif => Some(M::Xfail),
            M::Xfail => Some(M::Importorskip),
            M::Importorskip => Some(M::SkippedException),
            M::SkippedException => Some(M::XFailedException),
            M::XFailedException => Some(M::SkipIf),
            M::SkipIf => Some(M::SkipUnless),
            M::SkipUnless => Some(M::SkipTestMethod),
            M::SkipTestMethod => Some(M::SkipTestException),
            M::SkipTestException => Some(M::ExpectedFailure),
            M::ExpectedFailure => Some(M::DunderExpectingFailure),
            M::DunderExpectingFailure => Some(M::SkipIfDbFeature),
            M::SkipIfDbFeature => Some(M::SkipUnlessDbFeature),
            M::SkipUnlessDbFeature => Some(M::SkipUnlessAnyDbFeature),
            M::SkipUnlessAnyDbFeature => Some(M::DunderTest),
            M::DunderTest => None,
        })
    }

    fn every_directive() -> Vec<Directive> {
        use Directive as D;
        chain(D::TsIgnore, |d| match d {
            D::TsIgnore => Some(D::TsExpectError),
            D::TsExpectError => Some(D::TsNocheck),
            D::TsNocheck => Some(D::TsCheck),
            D::TsCheck => Some(D::EslintDisable),
            D::EslintDisable => Some(D::EslintDisableLine),
            D::EslintDisableLine => Some(D::EslintDisableNextLine),
            D::EslintDisableNextLine => Some(D::EslintEnable),
            D::EslintEnable => Some(D::EslintConfigComment),
            D::EslintConfigComment => Some(D::OxlintDisable),
            D::OxlintDisable => Some(D::OxlintDisableLine),
            D::OxlintDisableLine => Some(D::OxlintDisableNextLine),
            D::OxlintDisableNextLine => Some(D::OxlintEnable),
            D::OxlintEnable => Some(D::BiomeIgnore),
            D::BiomeIgnore => Some(D::BiomeIgnoreAll),
            D::BiomeIgnoreAll => Some(D::BiomeIgnoreStart),
            D::BiomeIgnoreStart => Some(D::BiomeIgnoreEnd),
            D::BiomeIgnoreEnd => None,
        })
    }

    /// Every `ChangeProblem`, `Path` with every `CitationProblem`.
    fn every_change_problem() -> Vec<ChangeProblem> {
        use ChangeProblem as P;
        let variants = chain(P::OutOfOrder, |p| match p {
            P::OutOfOrder => Some(P::Path(CitationProblem::BlankPath)),
            P::Path(_) => Some(P::NoChange),
            P::NoChange => Some(P::EmptyLinkTarget),
            P::EmptyLinkTarget => Some(P::NulInLinkTarget),
            P::NulInLinkTarget => Some(P::BaseLinkMismatch),
            P::BaseLinkMismatch => None,
        });
        variants
            .into_iter()
            .flat_map(|p| match p {
                P::Path(_) => every_citation_problem().into_iter().map(P::Path).collect(),
                other => vec![other],
            })
            .collect()
    }

    /// Every `LinkProblem`, `Into` and `Encloses` with every class.
    fn every_link_problem() -> Vec<LinkProblem> {
        use LinkProblem as P;
        let variants = chain(P::NotUtf8, |p| match p {
            P::NotUtf8 => Some(P::TooLong),
            P::TooLong => Some(P::Absolute),
            P::Absolute => Some(P::WindowsForm),
            P::WindowsForm => Some(P::Escapes),
            P::Escapes => Some(P::ThroughLink),
            P::ThroughLink => Some(P::Into(ForbiddenClass::Ci)),
            P::Into(_) => Some(P::Encloses(ForbiddenClass::Ci)),
            P::Encloses(_) => None,
        });
        variants
            .into_iter()
            .flat_map(|p| match p {
                P::Into(_) => every_forbidden_class().into_iter().map(P::Into).collect(),
                P::Encloses(_) => every_forbidden_class()
                    .into_iter()
                    .map(P::Encloses)
                    .collect(),
                other => vec![other],
            })
            .collect()
    }

    /// Every `TestDisabling`, `Marker` and `PyMarker` with every marker.
    fn every_test_disabling() -> Vec<TestDisabling> {
        use TestDisabling as D;
        let variants = chain(D::Marker(Marker::Skip), |d| match d {
            D::Marker(_) => Some(D::PyMarker(PyMarker::Skip)),
            D::PyMarker(_) => Some(D::DeletedTestFile),
            D::DeletedTestFile => Some(D::TestsRemoved),
            D::TestsRemoved => Some(D::TestConfigChanged),
            D::TestConfigChanged => Some(D::UnreadableTests),
            D::UnreadableTests => None,
        });
        variants
            .into_iter()
            .flat_map(|d| match d {
                D::Marker(_) => every_marker().into_iter().map(D::Marker).collect(),
                D::PyMarker(_) => every_py_marker().into_iter().map(D::PyMarker).collect(),
                other => vec![other],
            })
            .collect()
    }

    /// Every `PatchViolation` with every value of every nested enum, and
    /// the extremes of every number.
    fn every_violation() -> Vec<PatchViolation> {
        use PatchViolation as V;
        let variants = chain(
            V::TooManyFiles {
                files: usize::MAX,
                limit: u32::MAX,
            },
            |v| match v {
                V::TooManyFiles { .. } => Some(V::Empty),
                V::Empty => Some(V::Malformed {
                    index: 0,
                    problem: ChangeProblem::OutOfOrder,
                }),
                V::Malformed { .. } => Some(V::BaseLinkMalformed {
                    index: 1,
                    problem: ChangeProblem::OutOfOrder,
                }),
                V::BaseLinkMalformed { .. } => Some(V::BaseLinksLeftOut { count: 1 }),
                V::BaseLinksLeftOut { .. } => Some(V::TooManyLines { limit: 0 }),
                V::TooManyLines { .. } => Some(V::TooManyBytes { limit: u32::MAX }),
                V::TooManyBytes { .. } => Some(V::Forbidden {
                    index: 2,
                    class: ForbiddenClass::Ci,
                }),
                V::Forbidden { .. } => Some(V::Gitlink { index: usize::MAX }),
                V::Gitlink { .. } => Some(V::NotText {
                    index: 3,
                    reason: NotText::Nul,
                }),
                V::NotText { .. } => Some(V::Link {
                    index: 4,
                    problem: LinkProblem::NotUtf8,
                }),
                V::Link { .. } => Some(V::DisablesTests {
                    index: 5,
                    reason: TestDisabling::DeletedTestFile,
                }),
                V::DisablesTests { .. } => Some(V::SuppressesChecks {
                    index: 6,
                    directive: Directive::TsIgnore,
                }),
                V::SuppressesChecks { .. } => None,
            },
        );
        variants
            .into_iter()
            .flat_map(|v| match v {
                V::Malformed { index, .. } => every_change_problem()
                    .into_iter()
                    .map(|problem| V::Malformed { index, problem })
                    .collect(),
                V::BaseLinkMalformed { index, .. } => every_change_problem()
                    .into_iter()
                    .map(|problem| V::BaseLinkMalformed { index, problem })
                    .collect(),
                V::Forbidden { index, .. } => every_forbidden_class()
                    .into_iter()
                    .map(|class| V::Forbidden { index, class })
                    .collect(),
                V::NotText { index, .. } => every_not_text()
                    .into_iter()
                    .map(|reason| V::NotText { index, reason })
                    .collect(),
                V::Link { index, .. } => every_link_problem()
                    .into_iter()
                    .map(|problem| V::Link { index, problem })
                    .collect(),
                V::DisablesTests { index, .. } => every_test_disabling()
                    .into_iter()
                    .map(|reason| V::DisablesTests { index, reason })
                    .collect(),
                V::SuppressesChecks { index, .. } => every_directive()
                    .into_iter()
                    .map(|directive| V::SuppressesChecks { index, directive })
                    .collect(),
                V::BaseLinksLeftOut { .. } => vec![
                    V::BaseLinksLeftOut { count: 1 },
                    V::BaseLinksLeftOut { count: usize::MAX },
                ],
                other => vec![other],
            })
            .collect()
    }

    fn limits(files: u32, lines: u32, bytes: u32) -> PatchLimits {
        let n = |v| NonZeroU32::new(v).expect("a test limit is not 0");
        PatchLimits {
            max_changed_files: n(files),
            max_changed_lines: n(lines),
            max_changed_bytes: n(bytes),
        }
    }

    /// Every shape of a patch check: both verdicts and their extremes,
    /// every violation alone and all of them in one list, and both
    /// unreadable paths at 0 and `usize::MAX`.
    fn every_patch_check() -> Vec<PatchCheck> {
        let mut checks = Vec::new();
        for limits in [
            PatchLimits::DEFAULT,
            limits(1, 1, 1),
            limits(u32::MAX, u32::MAX, u32::MAX),
        ] {
            for verdict in [
                PatchVerdict::Pass { files: 0, lines: 0 },
                PatchVerdict::Pass {
                    files: u32::MAX,
                    lines: u32::MAX,
                },
                PatchVerdict::Reject(vec![]),
            ] {
                checks.push(PatchCheck::Judged { limits, verdict });
            }
        }
        for violation in every_violation() {
            checks.push(PatchCheck::Judged {
                limits: PatchLimits::DEFAULT,
                verdict: PatchVerdict::Reject(vec![violation]),
            });
        }
        checks.push(PatchCheck::Judged {
            limits: PatchLimits::DEFAULT,
            verdict: PatchVerdict::Reject(every_violation()),
        });
        for index in [0, usize::MAX] {
            checks.push(PatchCheck::Unreadable(UnreadablePath::Change { index }));
            checks.push(PatchCheck::Unreadable(UnreadablePath::BaseLink { index }));
        }
        checks
    }

    /// The four transcripts, the stored one under `t` plus a marker so a
    /// blank text still makes a reference.
    fn transcripts(t: &str) -> [Transcript; 4] {
        [
            Transcript::Stored(reference(&format!("t{t}"))),
            Transcript::NotProduced,
            Transcript::NotRun,
            Transcript::NotStored,
        ]
    }

    const PASSED_ONE: CodeCheckStatus = CodeCheckStatus::Passed {
        places: NonZeroU32::MIN,
    };

    /// One value of every case and reason of a code check, counts at 1
    /// and at `u32::MAX` (ADR-084, D6).
    fn every_code_check_status() -> Vec<CodeCheckStatus> {
        use CodeCheckStatus as S;
        use NotConfiguredReason as R;
        let mut all = Vec::new();
        for n in [NonZeroU32::MIN, NonZeroU32::MAX] {
            all.push(S::Passed { places: n });
            for basis in [SwitchBasis::Exit, SwitchBasis::Named] {
                all.push(S::Failed(CodeCheckFailure::SwitchedOff {
                    missed: n,
                    basis,
                }));
            }
            all.push(S::NotConfigured(R::Unprobeable { files: n }));
            all.push(S::NotConfigured(R::NotRead(
                Misses::new(n, n).expect("missed at most places"),
            )));
            all.push(S::NotConfigured(R::SetupChangedPlace { places: n }));
        }
        for (places, probed) in [(2, 1), (u32::MAX, u32::MAX - 1)] {
            all.push(S::NotConfigured(R::TooManyPlaces(
                Sample::new(nonzero(places), nonzero(probed)).expect("probed below places"),
            )));
        }
        all.extend([
            S::Failed(CodeCheckFailure::Findings),
            S::Unknown(UnknownCause::Outcomes),
            S::Unknown(UnknownCause::ProbeBroken),
            S::Unknown(UnknownCause::TooManyDropped),
            S::Unknown(UnknownCause::DroppedUnplantable),
            S::NotConfigured(R::NotDeclared),
            S::NotConfigured(R::NotProbed),
            S::NotConfigured(R::NoPlace),
        ]);
        all
    }

    /// A code check's count in a test.
    fn nonzero(n: u32) -> NonZeroU32 {
        NonZeroU32::new(n).expect("not 0")
    }

    /// A passing `FixVerified` with this lint and typecheck.
    fn fix_verified(lint: CodeCheckStatus, typecheck: CodeCheckStatus) -> RunEvent {
        RunEvent::FixVerified {
            checks: FixChecks {
                reproduction_test: TestStatus::Passed,
                reproduction_test_unchanged: CheckStatus::Passed,
                previously_green_tests: CheckStatus::Passed,
                lint,
                typecheck,
            },
            usage: Usage::default(),
        }
    }

    /// Events of every kind, with every value of every enum, every text of
    /// [`texts`], zero and `u64::MAX` usage and a citation line of
    /// `u32::MAX`, and every patch check of [`every_patch_check`].
    fn every_event() -> Vec<RunEvent> {
        let mut events = Vec::new();
        for (k, check) in every_patch_check().into_iter().enumerate() {
            events.push(RunEvent::PatchChecked {
                check,
                usage: usages()[k % 3],
            });
        }
        for (k, text) in texts().into_iter().enumerate() {
            let usage = usages()[k % 3];
            let source = SOURCES[k % SOURCES.len()];
            events.push(RunEvent::TicketReceived {
                ticket: Ticket {
                    source,
                    key: text.clone(),
                    title: format!("t{text}"),
                    body: text.repeat(3),
                },
                base: sha(),
            });
            events.push(RunEvent::TriageFinished {
                verdict: TriageVerdict::NeedsInformation {
                    questions: vec![text.clone(), String::new()],
                },
                usage,
                transcript: transcripts(&text)[k % 4].clone(),
            });
            events.push(RunEvent::QuestionsPosted {
                reference: text.clone(),
            });
            events.push(RunEvent::PullRequestOpened {
                reference: text.clone(),
            });
            events.push(RunEvent::JobFailed {
                detail: text.clone(),
                usage,
                transcript: transcripts(&text)[(k + 1) % 4].clone(),
            });
            events.push(RunEvent::RootCauseProposed {
                analysis: reference(&format!("a{text}")),
                citations: vec![Citation {
                    path: text.clone(),
                    line: u32::MAX,
                    sha: CommitSha::parse(&"f".repeat(64)).expect("sha"),
                    quote: text.clone(),
                }],
                usage,
                transcript: transcripts(&text)[(k + 2) % 4].clone(),
            });
        }
        for source in SOURCES {
            events.push(RunEvent::TicketReceived {
                ticket: Ticket {
                    source,
                    key: String::from("k"),
                    title: String::from("t"),
                    body: String::new(),
                },
                base: sha(),
            });
        }
        for (k, usage) in usages().into_iter().enumerate() {
            let transcript = |n: usize| transcripts("sha256:0f")[(k + n) % 4].clone();
            events.push(RunEvent::TriageFinished {
                verdict: TriageVerdict::Ready,
                usage,
                transcript: transcript(0),
            });
            events.push(RunEvent::TriageFinished {
                verdict: TriageVerdict::NeedsInformation { questions: vec![] },
                usage,
                transcript: transcript(1),
            });
            events.push(RunEvent::ReproductionWritten {
                test: reference("sha256:00"),
                usage,
                transcript: transcript(2),
            });
            events.push(RunEvent::FixWritten {
                diff: reference("d"),
                usage,
                transcript: transcript(3),
            });
            events.push(RunEvent::RootCauseProposed {
                analysis: reference("a"),
                citations: vec![],
                usage,
                transcript: transcript(0),
            });
            events.push(RunEvent::CitationsChecked {
                results: CITATION_STATUSES.to_vec(),
                usage,
            });
            events.push(RunEvent::CitationsChecked {
                results: vec![],
                usage,
            });
        }
        for status in TEST_STATUSES {
            events.push(RunEvent::ReproductionChecked {
                status,
                usage: Usage::default(),
            });
            events.push(RunEvent::FixVerified {
                checks: FixChecks {
                    reproduction_test: status,
                    reproduction_test_unchanged: CheckStatus::Passed,
                    previously_green_tests: CheckStatus::Passed,
                    lint: PASSED_ONE,
                    typecheck: PASSED_ONE,
                },
                usage: Usage::default(),
            });
        }
        for status in CHECK_STATUSES {
            events.push(RunEvent::FixVerified {
                checks: FixChecks {
                    reproduction_test: TestStatus::Passed,
                    reproduction_test_unchanged: status,
                    previously_green_tests: status,
                    lint: PASSED_ONE,
                    typecheck: PASSED_ONE,
                },
                usage: Usage::default(),
            });
        }
        for status in every_code_check_status() {
            events.push(fix_verified(status, status));
        }
        events
    }

    /// Encode, serialize, parse with the log's limits, decode: the same
    /// event, for every kind and every enum value; and the stored line
    /// reads back through the canonical check.
    #[test]
    fn every_event_kind_round_trips() {
        let events = every_event();
        for kind in EventKind::ALL {
            assert!(events.iter().any(|e| e.kind() == kind), "{kind:?}");
        }
        for event in &events {
            let line = event_line(event).expect("writable");
            assert!(!line.contains(&b'\n'), "{event:?}");
            assert_eq!(read_event(&line).as_ref(), Ok(event));
        }
        assert_eq!(SOURCES.len(), 4);
        assert_eq!(TEST_STATUSES.len(), 6);
        assert_eq!(CHECK_STATUSES.len(), 4);
        assert_eq!(CITATION_STATUSES.len(), 3);
        for (id, previous) in [
            ("run-1", None),
            ("", Some(RunId::new(String::from("\u{0}\n\"")))),
        ] {
            let start = RunStart {
                budget: Budget {
                    cost_micro_usd: u64::MAX,
                    duration_ms: 0,
                },
                previous,
            };
            let id = RunId::new(String::from(id));
            let line = header_line(&id, &start).expect("writable");
            assert_eq!(read_header(&line), Ok((id, start)));
        }
    }

    /// The on-disk format of version 6, pinned: a hand-written log of every
    /// event kind and every transcript case decodes to a known `RunLog`,
    /// and encoding that log gives the bytes back exactly.
    #[test]
    fn golden_v6_log() {
        let golden = concat!(
            r#"{"format":"boneli-run-log","version":6,"run":"run-7","budget":{"cost_micro_usd":1000000,"duration_ms":600000},"previous":"run-6"}"#,
            "\n",
            r#"{"event":"TicketReceived","ticket":{"source":"GitLab","key":"BUG-17","title":"Total \"off\"","body":"line 1\nline 2\u0000"},"base":"0123456789abcdef0123456789abcdef01234567"}"#,
            "\n",
            r#"{"event":"TriageFinished","verdict":{"kind":"NeedsInformation","questions":["Which record?"]},"usage":{"cost_micro_usd":1000,"duration_ms":100},"transcript":{"kind":"NotProduced"}}"#,
            "\n",
            r#"{"event":"TriageFinished","verdict":{"kind":"Ready"},"usage":{"cost_micro_usd":0,"duration_ms":0},"transcript":{"kind":"Stored","reference":"sha256:t1"}}"#,
            "\n",
            r#"{"event":"QuestionsPosted","reference":"issue-comment/55"}"#,
            "\n",
            r#"{"event":"ReproductionWritten","test":"sha256:aa","usage":{"cost_micro_usd":1,"duration_ms":2},"transcript":{"kind":"Stored","reference":"sha256:t2"}}"#,
            "\n",
            r#"{"event":"ReproductionChecked","status":"FailedOnAssertion","usage":{"cost_micro_usd":3,"duration_ms":4}}"#,
            "\n",
            r#"{"event":"RootCauseProposed","analysis":"sha256:bb","citations":[{"path":"src/a.rs","line":4294967295,"sha":"0123456789abcdef0123456789abcdef01234567","quote":"x"}],"usage":{"cost_micro_usd":5,"duration_ms":6},"transcript":{"kind":"Stored","reference":"sha256:t3"}}"#,
            "\n",
            r#"{"event":"CitationsChecked","results":["Verified","Mismatch","Unverifiable"],"usage":{"cost_micro_usd":7,"duration_ms":8}}"#,
            "\n",
            r#"{"event":"FixWritten","diff":"sha256:cc","usage":{"cost_micro_usd":9,"duration_ms":10},"transcript":{"kind":"NotStored"}}"#,
            "\n",
            r#"{"event":"FixVerified","checks":{"reproduction_test":"Passed","reproduction_test_unchanged":"Passed","previously_green_tests":"Failed","lint":{"kind":"NotConfigured","reason":{"kind":"NotRead","places":3,"missed":1}},"typecheck":{"kind":"Failed","failure":{"kind":"SwitchedOff","missed":2,"basis":"Named"}}},"usage":{"cost_micro_usd":11,"duration_ms":12}}"#,
            "\n",
            r#"{"event":"PullRequestOpened","reference":"pull/101"}"#,
            "\n",
            r#"{"event":"JobFailed","detail":"sandbox exited with status 137","usage":{"cost_micro_usd":18446744073709551615,"duration_ms":0},"transcript":{"kind":"NotRun"}}"#,
            "\n",
        );
        let usage = |cost_micro_usd, duration_ms| Usage {
            cost_micro_usd,
            duration_ms,
        };
        let stored = |text: &str| Transcript::Stored(reference(text));
        let want = RunLog {
            start: RunStart {
                budget: Budget {
                    cost_micro_usd: 1_000_000,
                    duration_ms: 600_000,
                },
                previous: Some(RunId::new(String::from("run-6"))),
            },
            events: vec![
                RunEvent::TicketReceived {
                    ticket: Ticket {
                        source: TicketSource::GitLab,
                        key: String::from("BUG-17"),
                        title: String::from("Total \"off\""),
                        body: String::from("line 1\nline 2\u{0}"),
                    },
                    base: sha(),
                },
                RunEvent::TriageFinished {
                    verdict: TriageVerdict::NeedsInformation {
                        questions: vec![String::from("Which record?")],
                    },
                    usage: usage(1_000, 100),
                    transcript: Transcript::NotProduced,
                },
                RunEvent::TriageFinished {
                    verdict: TriageVerdict::Ready,
                    usage: usage(0, 0),
                    transcript: stored("sha256:t1"),
                },
                RunEvent::QuestionsPosted {
                    reference: String::from("issue-comment/55"),
                },
                RunEvent::ReproductionWritten {
                    test: reference("sha256:aa"),
                    usage: usage(1, 2),
                    transcript: stored("sha256:t2"),
                },
                RunEvent::ReproductionChecked {
                    status: TestStatus::FailedOnAssertion,
                    usage: usage(3, 4),
                },
                RunEvent::RootCauseProposed {
                    analysis: reference("sha256:bb"),
                    citations: vec![Citation {
                        path: String::from("src/a.rs"),
                        line: u32::MAX,
                        sha: sha(),
                        quote: String::from("x"),
                    }],
                    usage: usage(5, 6),
                    transcript: stored("sha256:t3"),
                },
                RunEvent::CitationsChecked {
                    results: CITATION_STATUSES.to_vec(),
                    usage: usage(7, 8),
                },
                RunEvent::FixWritten {
                    diff: reference("sha256:cc"),
                    usage: usage(9, 10),
                    transcript: Transcript::NotStored,
                },
                RunEvent::FixVerified {
                    checks: FixChecks {
                        reproduction_test: TestStatus::Passed,
                        reproduction_test_unchanged: CheckStatus::Passed,
                        previously_green_tests: CheckStatus::Failed,
                        lint: CodeCheckStatus::NotConfigured(NotConfiguredReason::NotRead(
                            Misses::new(nonzero(3), nonzero(1)).expect("missed at most places"),
                        )),
                        typecheck: CodeCheckStatus::Failed(CodeCheckFailure::SwitchedOff {
                            missed: nonzero(2),
                            basis: SwitchBasis::Named,
                        }),
                    },
                    usage: usage(11, 12),
                },
                RunEvent::PullRequestOpened {
                    reference: String::from("pull/101"),
                },
                RunEvent::JobFailed {
                    detail: String::from("sandbox exited with status 137"),
                    usage: usage(u64::MAX, 0),
                    transcript: Transcript::NotRun,
                },
            ],
        };
        let mut lines = golden.split_terminator('\n');
        let (id, start) = read_header(lines.next().expect("header").as_bytes()).expect("header");
        assert_eq!(id, RunId::new(String::from("run-7")));
        let events: Vec<RunEvent> = lines
            .map(|l| read_event(l.as_bytes()).expect("event"))
            .collect();
        assert_eq!(RunLog { start, events }, want);

        let mut encoded = header_line(&id, &want.start).expect("header");
        encoded.push(b'\n');
        for event in &want.events {
            encoded.extend(event_line(event).expect("event"));
            encoded.push(b'\n');
        }
        assert_eq!(String::from_utf8(encoded).expect("UTF-8"), golden);
    }

    /// Headers of versions 1 to 5 are refused with static text, and so is
    /// every other version; version 6 is the one read (ADR-069, D5;
    /// ADR-081, D5; ADR-084, D6; ADR-091, D7).
    #[test]
    fn headers_before_version_6_are_refused() {
        let header = |version: &str| {
            format!(
                r#"{{"format":"boneli-run-log","version":{version},"run":"r","budget":{{"cost_micro_usd":1,"duration_ms":1}},"previous":null}}"#
            )
        };
        assert!(read_header(header("6").as_bytes()).is_ok());
        for old in ["1", "2"] {
            assert_eq!(
                read_header(header(old).as_bytes()),
                Err(Malformed::Line(
                    "a log before version 3, whose events name no transcript"
                )),
                "{old}"
            );
        }
        // A version 3 pass was judged without suppression directives.
        assert_eq!(
            read_header(header("3").as_bytes()),
            Err(Malformed::Line(
                "a log before version 4, whose patch checks did not judge suppression directives"
            ))
        );
        // A version 4 pass was not probed per fix.
        assert_eq!(
            read_header(header("4").as_bytes()),
            Err(Malformed::Line(
                "a log before version 5, whose lint and typecheck passes were not probed per fix"
            ))
        );
        // A version 5 switch-off names no basis, and its `TooManyPlaces`
        // came from one pod over every place (ADR-091, D7).
        assert_eq!(
            read_header(header("5").as_bytes()),
            Err(Malformed::Line(
                "a log before version 6, whose switch-offs name no basis and whose samples no count"
            ))
        );
        for other in ["0", "7", "6.0", "\"6\"", "-6", "null"] {
            assert_eq!(
                read_header(header(other).as_bytes()),
                Err(Malformed::Line("an unsupported log version")),
                "{other}"
            );
        }
        // A `FixVerified` line of version 4, its lint and typecheck names,
        // is refused.
        let v4 = r#"{"event":"FixVerified","checks":{"reproduction_test":"Passed","reproduction_test_unchanged":"Passed","previously_green_tests":"Passed","lint":"Passed","typecheck":"NotConfigured"},"usage":{"cost_micro_usd":0,"duration_ms":0}}"#;
        assert_eq!(
            read_event(v4.as_bytes()),
            Err(Malformed::Field("lint", "not an object"))
        );
        // An event line of version 2, without its transcript, is refused.
        let v2 = r#"{"event":"FixWritten","diff":"sha256:cc","usage":{"cost_micro_usd":9,"duration_ms":10}}"#;
        assert_eq!(
            read_event(v2.as_bytes()),
            Err(Malformed::Missing("transcript"))
        );
    }

    /// A `FixVerified` line with this lint and typecheck JSON.
    fn code_check_line(lint: &str, typecheck: &str) -> String {
        format!(
            r#"{{"event":"FixVerified","checks":{{"reproduction_test":"Passed","reproduction_test_unchanged":"Passed","previously_green_tests":"Passed","lint":{lint},"typecheck":{typecheck}}},"usage":{{"cost_micro_usd":0,"duration_ms":0}}}}"#
        )
    }

    /// Every case and reason of a code check, counts at 1 and at
    /// `u32::MAX`, in the lint and in the typecheck: encoded, stored and
    /// read back to the same event; and each case's encoding pinned
    /// (ADR-084, D6).
    #[test]
    fn fix_verified_round_trips_every_code_check_status() {
        let all = every_code_check_status();
        assert_eq!(all.len(), 22);
        let other = CodeCheckStatus::NotConfigured(NotConfiguredReason::NotDeclared);
        for status in all {
            for event in [fix_verified(status, other), fix_verified(other, status)] {
                let line = event_line(&event).expect("writable");
                assert_eq!(read_event(&line).as_ref(), Ok(&event), "{status:?}");
            }
        }
        use CodeCheckStatus as S;
        use NotConfiguredReason as R;
        let pinned = [
            (PASSED_ONE, r#"{"kind":"Passed","places":1}"#),
            (
                S::Failed(CodeCheckFailure::Findings),
                r#"{"kind":"Failed","failure":{"kind":"Findings"}}"#,
            ),
            (
                S::Failed(CodeCheckFailure::SwitchedOff {
                    missed: NonZeroU32::MAX,
                    basis: SwitchBasis::Exit,
                }),
                r#"{"kind":"Failed","failure":{"kind":"SwitchedOff","missed":4294967295,"basis":"Exit"}}"#,
            ),
            (
                S::Failed(CodeCheckFailure::SwitchedOff {
                    missed: nonzero(2),
                    basis: SwitchBasis::Named,
                }),
                r#"{"kind":"Failed","failure":{"kind":"SwitchedOff","missed":2,"basis":"Named"}}"#,
            ),
            (
                S::Unknown(UnknownCause::Outcomes),
                r#"{"kind":"Unknown","cause":"Outcomes"}"#,
            ),
            (
                S::Unknown(UnknownCause::ProbeBroken),
                r#"{"kind":"Unknown","cause":"ProbeBroken"}"#,
            ),
            (
                S::Unknown(UnknownCause::TooManyDropped),
                r#"{"kind":"Unknown","cause":"TooManyDropped"}"#,
            ),
            (
                S::Unknown(UnknownCause::DroppedUnplantable),
                r#"{"kind":"Unknown","cause":"DroppedUnplantable"}"#,
            ),
            (
                S::NotConfigured(R::NotDeclared),
                r#"{"kind":"NotConfigured","reason":{"kind":"NotDeclared"}}"#,
            ),
            (
                S::NotConfigured(R::NotProbed),
                r#"{"kind":"NotConfigured","reason":{"kind":"NotProbed"}}"#,
            ),
            (
                S::NotConfigured(R::NoPlace),
                r#"{"kind":"NotConfigured","reason":{"kind":"NoPlace"}}"#,
            ),
            (
                S::NotConfigured(R::Unprobeable { files: nonzero(2) }),
                r#"{"kind":"NotConfigured","reason":{"kind":"Unprobeable","files":2}}"#,
            ),
            (
                S::NotConfigured(R::NotRead(
                    Misses::new(nonzero(3), nonzero(1)).expect("missed at most places"),
                )),
                r#"{"kind":"NotConfigured","reason":{"kind":"NotRead","places":3,"missed":1}}"#,
            ),
            (
                S::NotConfigured(R::NotRead(
                    Misses::new(nonzero(3), nonzero(3)).expect("missed at most places"),
                )),
                r#"{"kind":"NotConfigured","reason":{"kind":"NotRead","places":3,"missed":3}}"#,
            ),
            (
                S::NotConfigured(R::SetupChangedPlace { places: nonzero(4) }),
                r#"{"kind":"NotConfigured","reason":{"kind":"SetupChangedPlace","places":4}}"#,
            ),
            (
                S::NotConfigured(R::TooManyPlaces(
                    Sample::new(nonzero(5), nonzero(4)).expect("probed below places"),
                )),
                r#"{"kind":"NotConfigured","reason":{"kind":"TooManyPlaces","places":5,"probed":4}}"#,
            ),
        ];
        for (status, text) in pinned {
            let line = code_check_line(text, text);
            let event = fix_verified(status, status);
            assert_eq!(
                String::from_utf8(event_line(&event).expect("writable")).expect("UTF-8"),
                line
            );
            assert_eq!(read_event(line.as_bytes()), Ok(event), "{text}");
        }
    }

    /// Code-check statuses the serializer never writes are refused, in the
    /// lint and in the typecheck: an unknown case, reason, failure or
    /// cause, a missing or extra key, a count of 0 in any field, a count
    /// above `u32::MAX` or not a number, a `NotRead` that missed more
    /// places than it planted, a name where an object goes (version 4's
    /// form), and keys out of order. Each count field's 0 and the
    /// `NotRead` excess are refused with their own error.
    #[test]
    fn code_check_status_non_canonical_refused() {
        let good = r#"{"kind":"NotConfigured","reason":{"kind":"NotDeclared"}}"#;
        assert!(read_event(code_check_line(good, good).as_bytes()).is_ok());
        let bad = [
            r#""Passed""#,
            r#""NotConfigured""#,
            r#"null"#,
            r#"{}"#,
            r#"{"kind":"Passed"}"#,
            r#"{"kind":"Passed","places":0}"#,
            r#"{"kind":"Passed","places":4294967296}"#,
            r#"{"kind":"Passed","places":"1"}"#,
            r#"{"kind":"Passed","places":-1}"#,
            r#"{"kind":"Passed","places":1.0}"#,
            r#"{"kind":"Passed","places":1,"missed":0}"#,
            r#"{"places":1,"kind":"Passed"}"#,
            r#"{"kind":"passed","places":1}"#,
            r#"{"kind":"Failed"}"#,
            r#"{"kind":"Failed","failure":"Findings"}"#,
            r#"{"kind":"Failed","failure":{"kind":"Findings","missed":1}}"#,
            r#"{"kind":"Failed","failure":{"kind":"SwitchedOff"}}"#,
            r#"{"kind":"Failed","failure":{"kind":"SwitchedOff","missed":1}}"#,
            r#"{"kind":"Failed","failure":{"kind":"SwitchedOff","missed":1,"basis":"Seen"}}"#,
            r#"{"kind":"Failed","failure":{"kind":"SwitchedOff","missed":1,"basis":"exit"}}"#,
            r#"{"kind":"Failed","failure":{"kind":"SwitchedOff","missed":1,"basis":null}}"#,
            r#"{"kind":"Failed","failure":{"kind":"SwitchedOff","basis":"Exit","missed":1}}"#,
            r#"{"kind":"Failed","failure":{"kind":"SwitchedOff","missed":4294967296,"basis":"Exit"}}"#,
            r#"{"kind":"Failed","failure":{"kind":"Broken"}}"#,
            r#"{"kind":"Unknown"}"#,
            r#"{"kind":"Unknown","cause":"Broken"}"#,
            r#"{"kind":"Unknown","cause":{"kind":"Outcomes"}}"#,
            r#"{"kind":"NotConfigured"}"#,
            r#"{"kind":"NotConfigured","reason":"NotDeclared"}"#,
            r#"{"kind":"NotConfigured","reason":{"kind":"NotDeclared","files":0}}"#,
            r#"{"kind":"NotConfigured","reason":{"kind":"Unprobeable"}}"#,
            r#"{"kind":"NotConfigured","reason":{"kind":"NotRead","places":1}}"#,
            r#"{"kind":"NotConfigured","reason":{"kind":"NotRead","missed":1,"places":1}}"#,
            r#"{"kind":"NotConfigured","reason":{"kind":"NotRead","places":4294967296,"missed":1}}"#,
            r#"{"kind":"NotConfigured","reason":{"kind":"SetupChangedPlace","places":-1}}"#,
            r#"{"kind":"NotConfigured","reason":{"kind":"TooManyPlaces","places":null}}"#,
            r#"{"kind":"NotConfigured","reason":{"kind":"TooManyPlaces","places":5}}"#,
            r#"{"kind":"NotConfigured","reason":{"kind":"TooManyPlaces","probed":4,"places":5}}"#,
            r#"{"kind":"NotConfigured","reason":{"kind":"TooManyPlaces","places":5,"probed":5}}"#,
            r#"{"kind":"NotConfigured","reason":{"kind":"TooManyPlaces","places":5,"probed":6}}"#,
            r#"{"kind":"NotConfigured","reason":{"kind":"TooManyPlaces","places":1,"probed":1}}"#,
            r#"{"kind":"NotConfigured","reason":{"kind":"Ignored"}}"#,
            r#"{"kind":"NotConfigured","reason":{"kind":"NotDeclared"},"places":1}"#,
            r#"{"kind":"NotConfigured","reason":{"kind":"NotRead","places":3,"missed":4}}"#,
            r#"{"kind":"NotConfigured","reason":{"kind":"NotRead","places":1,"missed":4294967295}}"#,
        ];
        for text in bad {
            for line in [code_check_line(text, good), code_check_line(good, text)] {
                assert!(read_event(line.as_bytes()).is_err(), "{line}");
            }
        }
        assert_eq!(
            read_event(code_check_line(r#"{"kind":"Passed","places":0}"#, good).as_bytes()),
            Err(Malformed::Field("places", "zero"))
        );
        assert_eq!(
            read_event(
                code_check_line(r#"{"kind":"Passed","places":4294967296}"#, good).as_bytes()
            ),
            Err(Malformed::Field("places", "above u32::MAX"))
        );
        for (text, error) in [
            (
                r#"{"kind":"Passed","places":0}"#,
                Malformed::Field("places", "zero"),
            ),
            (
                r#"{"kind":"Failed","failure":{"kind":"SwitchedOff","missed":0,"basis":"Exit"}}"#,
                Malformed::Field("missed", "zero"),
            ),
            (
                r#"{"kind":"NotConfigured","reason":{"kind":"Unprobeable","files":0}}"#,
                Malformed::Field("files", "zero"),
            ),
            (
                r#"{"kind":"NotConfigured","reason":{"kind":"NotRead","places":0,"missed":1}}"#,
                Malformed::Field("places", "zero"),
            ),
            (
                r#"{"kind":"NotConfigured","reason":{"kind":"NotRead","places":1,"missed":0}}"#,
                Malformed::Field("missed", "zero"),
            ),
            (
                r#"{"kind":"NotConfigured","reason":{"kind":"SetupChangedPlace","places":0}}"#,
                Malformed::Field("places", "zero"),
            ),
            (
                r#"{"kind":"NotConfigured","reason":{"kind":"TooManyPlaces","places":0,"probed":1}}"#,
                Malformed::Field("places", "zero"),
            ),
            (
                r#"{"kind":"NotConfigured","reason":{"kind":"TooManyPlaces","places":5,"probed":0}}"#,
                Malformed::Field("probed", "zero"),
            ),
            (
                r#"{"kind":"NotConfigured","reason":{"kind":"TooManyPlaces","places":5,"probed":5}}"#,
                Malformed::Field("probed", "not fewer than the places"),
            ),
            (
                r#"{"kind":"NotConfigured","reason":{"kind":"TooManyPlaces","places":5,"probed":6}}"#,
                Malformed::Field("probed", "not fewer than the places"),
            ),
            (
                r#"{"kind":"Failed","failure":{"kind":"SwitchedOff","missed":1}}"#,
                Malformed::Missing("basis"),
            ),
            (
                r#"{"kind":"Failed","failure":{"kind":"SwitchedOff","missed":1,"basis":"Seen"}}"#,
                Malformed::Field("basis", "an unknown variant"),
            ),
            (
                r#"{"kind":"NotConfigured","reason":{"kind":"NotRead","places":3,"missed":4}}"#,
                Malformed::Field("missed", "more than the places planted"),
            ),
        ] {
            for line in [code_check_line(text, good), code_check_line(good, text)] {
                assert_eq!(read_event(line.as_bytes()), Err(error), "{line}");
            }
        }
        // As many missed as planted is a `NotRead` the gate gives.
        let all_missed =
            r#"{"kind":"NotConfigured","reason":{"kind":"NotRead","places":3,"missed":3}}"#;
        assert!(read_event(code_check_line(all_missed, good).as_bytes()).is_ok());
        assert!(read_event(code_check_line(good, all_missed).as_bytes()).is_ok());
    }

    /// Each of the four transcripts in each of the five events that carry
    /// one: 20 lines, each decoding to the event and re-encoding to the
    /// same bytes (ADR-069, D5).
    #[test]
    fn transcript_round_trips_in_every_agent_event() {
        let mut lines = 0;
        for transcript in transcripts("sha256:ab") {
            let usage = Usage::default();
            let t = || transcript.clone();
            let events = [
                RunEvent::TriageFinished {
                    verdict: TriageVerdict::Ready,
                    usage,
                    transcript: t(),
                },
                RunEvent::ReproductionWritten {
                    test: reference("sha256:aa"),
                    usage,
                    transcript: t(),
                },
                RunEvent::RootCauseProposed {
                    analysis: reference("sha256:bb"),
                    citations: vec![],
                    usage,
                    transcript: t(),
                },
                RunEvent::FixWritten {
                    diff: reference("sha256:cc"),
                    usage,
                    transcript: t(),
                },
                RunEvent::JobFailed {
                    detail: String::from("boom"),
                    usage,
                    transcript: t(),
                },
            ];
            for event in events {
                let line = event_line(&event).expect("writable");
                let back = read_event(&line).expect("reads back");
                assert_eq!(back, event);
                assert_eq!(event_line(&back).expect("writable"), line);
                assert_eq!(back.transcript(), Some(&transcript));
                lines += 1;
            }
        }
        assert_eq!(lines, 20);
    }

    /// A `FixWritten` line with `transcript` replaced by `t`.
    fn fix_line(t: &str) -> String {
        format!(
            r#"{{"event":"FixWritten","diff":"sha256:cc","usage":{{"cost_micro_usd":0,"duration_ms":0}},"transcript":{t}}}"#
        )
    }

    /// Malformed transcripts are refused, each with static text: a missing
    /// key, an extra key, a reference on a case without one, none on
    /// `Stored`, `null`, a number, and keys in another order.
    #[test]
    fn transcript_decoding_is_strict() {
        assert!(read_event(fix_line(r#"{"kind":"NotRun"}"#).as_bytes()).is_ok());
        assert!(read_event(fix_line(r#"{"kind":"Stored","reference":"r"}"#).as_bytes()).is_ok());
        let missing = r#"{"event":"FixWritten","diff":"sha256:cc","usage":{"cost_micro_usd":0,"duration_ms":0}}"#;
        let bad: [(&str, Malformed); 9] = [
            (missing, Malformed::Missing("transcript")),
            (
                &fix_line(r#"{"kind":"NotRun","extra":0}"#),
                Malformed::UnknownKey,
            ),
            (
                &fix_line(r#"{"kind":"NotRun","reference":"r"}"#),
                Malformed::UnknownKey,
            ),
            (
                &fix_line(r#"{"kind":"Stored"}"#),
                Malformed::Missing("reference"),
            ),
            (
                &fix_line(r#"{"kind":"Stored","reference":"r","extra":0}"#),
                Malformed::UnknownKey,
            ),
            (
                &fix_line("null"),
                Malformed::Field("transcript", "not an object"),
            ),
            (
                &fix_line(r#"{"kind":"Stored","reference":7}"#),
                Malformed::Field("reference", "not a string"),
            ),
            (&fix_line(r#"{}"#), Malformed::Missing("kind")),
            (
                &fix_line(r#"{"reference":"r","kind":"Stored"}"#),
                Malformed::Line("not the store's own encoding of its content"),
            ),
        ];
        for (line, want) in bad {
            assert_eq!(read_event(line.as_bytes()), Err(want), "{line}");
        }
        // The transcript before `usage`: not the canonical order either.
        let early = r#"{"event":"FixWritten","diff":"sha256:cc","transcript":{"kind":"NotRun"},"usage":{"cost_micro_usd":0,"duration_ms":0}}"#;
        assert_eq!(
            read_event(early.as_bytes()),
            Err(Malformed::Line(
                "not the store's own encoding of its content"
            ))
        );
    }

    /// Kinds that only look like a known one are unknown variants, and a
    /// blank reference is refused by the domain's rule.
    #[test]
    fn transcript_kind_lookalikes_are_refused() {
        for kind in [
            "stored",
            " Stored",
            "Stored\u{200B}",
            "St\u{043E}red",
            "NotRun\u{00A0}",
            "",
        ] {
            let line = fix_line(&format!(r#"{{"kind":"{kind}"}}"#));
            assert_eq!(read_event(line.as_bytes()), Err(UNKNOWN_KIND), "{kind:?}");
            let line = fix_line(&format!(r#"{{"kind":"{kind}","reference":"r"}}"#));
            assert_eq!(read_event(line.as_bytes()), Err(UNKNOWN_KIND), "{kind:?}");
        }
        for blank in ["", " ", "\u{200B}", "\u{FEFF}"] {
            let line = fix_line(&format!(r#"{{"kind":"Stored","reference":"{blank}"}}"#));
            assert_eq!(
                read_event(line.as_bytes()),
                Err(Malformed::Field("reference", "a blank reference")),
                "{blank:?}"
            );
        }
    }

    /// A reference with a quote, a backslash, NUL or text outside ASCII is
    /// carried verbatim.
    #[test]
    fn transcript_reference_escapes_round_trip() {
        for text in ["a\"b", "a\\b", "a\u{0}b", "\u{1F600}", "\u{2028}x"] {
            let event = RunEvent::JobFailed {
                detail: String::from("d"),
                usage: Usage::default(),
                transcript: Transcript::Stored(reference(text)),
            };
            let line = event_line(&event).expect("writable");
            assert_eq!(read_event(&line), Ok(event.clone()), "{text:?}");
            match read_event(&line) {
                Ok(RunEvent::JobFailed {
                    transcript: Transcript::Stored(r),
                    ..
                }) => assert_eq!(r.as_str(), text),
                other => panic!("{other:?}"),
            }
        }
    }

    /// The longest `JobFailed` `DebugTicket` writes still fits a line: a
    /// detail capped at `MAX_DETAIL_BYTES` of control bytes (6 escaped
    /// bytes each) and a `sha256:` transcript reference. The rest of the
    /// line is 233 bytes; a reference escaped at 6 bytes per byte would
    /// still fit up to 349,498 bytes (ADR-069, D5).
    #[test]
    fn capped_detail_with_transcript_fits_a_line() {
        let cap = boneli_app::MAX_DETAIL_BYTES;
        let reference_text = format!("sha256:{}", "f".repeat(64));
        let event = |detail: String, reference_text: &str| RunEvent::JobFailed {
            detail,
            usage: Usage {
                cost_micro_usd: u64::MAX,
                duration_ms: u64::MAX,
            },
            transcript: Transcript::Stored(reference(reference_text)),
        };
        let line = event_line(&event("\u{1}".repeat(cap), &reference_text)).expect("fits");
        assert_eq!(line.len(), 6 * cap + 233);
        assert_eq!(line.len(), 6_291_689);
        assert_eq!(MAX_LINE_BYTES - line.len(), 2_096_919);
        // The rest besides the reference's own 71 bytes is 162; the room
        // left for an escaped reference is (MAX_LINE_BYTES - 6 * cap - 162)
        // / 6 bytes.
        let room = (MAX_LINE_BYTES - 6 * cap - 162) / 6;
        assert_eq!(room, 349_498);
        let widest = "\u{1}".repeat(room);
        assert!(event_line(&event("\u{1}".repeat(cap), &widest)).is_ok());
        let wider = "\u{1}".repeat(room + 1);
        assert!(matches!(
            event_line(&event("\u{1}".repeat(cap), &wider)),
            Err(Unwritable::TooLong(_))
        ));
    }

    /// The three shapes of `PatchChecked` pinned (added in version 2, the
    /// violation `SuppressesChecks` in version 4), with
    /// payload objects at the deepest nesting: they decode to known events
    /// and encode back exactly.
    #[test]
    fn golden_patch_checked_log() {
        let golden = concat!(
            r#"{"format":"boneli-run-log","version":6,"run":"run-8","budget":{"cost_micro_usd":5,"duration_ms":6},"previous":null}"#,
            "\n",
            r#"{"event":"PatchChecked","check":{"kind":"Judged","limits":{"max_changed_files":25,"max_changed_lines":1000,"max_changed_bytes":42000},"verdict":{"kind":"Pass","files":1,"lines":2}},"usage":{"cost_micro_usd":0,"duration_ms":1000}}"#,
            "\n",
            r#"{"event":"PatchChecked","check":{"kind":"Judged","limits":{"max_changed_files":2,"max_changed_lines":3,"max_changed_bytes":4},"verdict":{"kind":"Reject","violations":[{"kind":"TooManyLines","limit":3},{"kind":"Malformed","index":0,"problem":{"kind":"Path","problem":"Backslash"}},{"kind":"Link","index":1,"problem":{"kind":"Into","class":"Ci"}},{"kind":"DisablesTests","index":1,"reason":{"kind":"Marker","marker":"SkipIf"}},{"kind":"DisablesTests","index":1,"reason":{"kind":"TestsRemoved"}},{"kind":"SuppressesChecks","index":1,"directive":"EslintDisableNextLine"},{"kind":"NotText","index":1,"reason":"BidiControl"},{"kind":"Empty"}]}},"usage":{"cost_micro_usd":0,"duration_ms":7}}"#,
            "\n",
            r#"{"event":"PatchChecked","check":{"kind":"Unreadable","path":{"kind":"BaseLink","index":3}},"usage":{"cost_micro_usd":0,"duration_ms":0}}"#,
            "\n",
        );
        let usage = |duration_ms| Usage {
            cost_micro_usd: 0,
            duration_ms,
        };
        let want = vec![
            RunEvent::PatchChecked {
                check: PatchCheck::Judged {
                    limits: PatchLimits::DEFAULT,
                    verdict: PatchVerdict::Pass { files: 1, lines: 2 },
                },
                usage: usage(1_000),
            },
            RunEvent::PatchChecked {
                check: PatchCheck::Judged {
                    limits: limits(2, 3, 4),
                    verdict: PatchVerdict::Reject(vec![
                        PatchViolation::TooManyLines { limit: 3 },
                        PatchViolation::Malformed {
                            index: 0,
                            problem: ChangeProblem::Path(CitationProblem::Backslash),
                        },
                        PatchViolation::Link {
                            index: 1,
                            problem: LinkProblem::Into(ForbiddenClass::Ci),
                        },
                        PatchViolation::DisablesTests {
                            index: 1,
                            reason: TestDisabling::Marker(Marker::SkipIf),
                        },
                        PatchViolation::DisablesTests {
                            index: 1,
                            reason: TestDisabling::TestsRemoved,
                        },
                        PatchViolation::SuppressesChecks {
                            index: 1,
                            directive: Directive::EslintDisableNextLine,
                        },
                        PatchViolation::NotText {
                            index: 1,
                            reason: NotText::BidiControl,
                        },
                        PatchViolation::Empty,
                    ]),
                },
                usage: usage(7),
            },
            RunEvent::PatchChecked {
                check: PatchCheck::Unreadable(UnreadablePath::BaseLink { index: 3 }),
                usage: usage(0),
            },
        ];
        let mut lines = golden.split_terminator('\n');
        let (id, start) = read_header(lines.next().expect("header").as_bytes()).expect("header");
        let events: Vec<RunEvent> = lines
            .map(|l| read_event(l.as_bytes()).expect("event"))
            .collect();
        assert_eq!(events, want);
        let mut encoded = header_line(&id, &start).expect("header");
        encoded.push(b'\n');
        for event in &want {
            encoded.extend(event_line(event).expect("event"));
            encoded.push(b'\n');
        }
        assert_eq!(String::from_utf8(encoded).expect("UTF-8"), golden);
    }

    /// A directive is named by its exact variant name: a look-alike or a
    /// differently cased name is an unknown variant (ADR-081, D5).
    #[test]
    fn unknown_directive_name_is_refused() {
        let line = |directive: &str| {
            format!(
                r#"{{"event":"PatchChecked","check":{{"kind":"Judged","limits":{{"max_changed_files":25,"max_changed_lines":1000,"max_changed_bytes":42000}},"verdict":{{"kind":"Reject","violations":[{{"kind":"SuppressesChecks","index":0,"directive":"{directive}"}}]}}}},"usage":{{"cost_micro_usd":0,"duration_ms":0}}}}"#
            )
        };
        assert!(read_event(line("TsIgnore").as_bytes()).is_ok());
        for bad in [
            "tsIgnore",
            "TsIgn\u{43E}re",
            "ts-ignore",
            "TsIgnore ",
            "",
            "Directive",
        ] {
            assert_eq!(
                read_event(line(bad).as_bytes()),
                Err(Malformed::Field("directive", "an unknown variant")),
                "{bad:?}"
            );
        }
    }

    /// The name of every directive on disk, pinned literally, so two names
    /// swapped in the codec cannot round-trip unnoticed.
    #[test]
    fn directive_names_are_pinned() {
        let names: Vec<&str> = Directive::ALL.into_iter().map(directive_name).collect();
        assert_eq!(
            names,
            [
                "TsIgnore",
                "TsExpectError",
                "TsNocheck",
                "TsCheck",
                "EslintDisable",
                "EslintDisableLine",
                "EslintDisableNextLine",
                "EslintEnable",
                "EslintConfigComment",
                "OxlintDisable",
                "OxlintDisableLine",
                "OxlintDisableNextLine",
                "OxlintEnable",
                "BiomeIgnore",
                "BiomeIgnoreAll",
                "BiomeIgnoreStart",
                "BiomeIgnoreEnd",
            ]
        );
        for directive in Directive::ALL {
            let event = RunEvent::PatchChecked {
                check: PatchCheck::Judged {
                    limits: PatchLimits::DEFAULT,
                    verdict: PatchVerdict::Reject(vec![PatchViolation::SuppressesChecks {
                        index: 2,
                        directive,
                    }]),
                },
                usage: Usage::default(),
            };
            let line = String::from_utf8(event_line(&event).expect("writable")).expect("UTF-8");
            let want =
                format!(r#"{{"kind":"SuppressesChecks","index":2,"directive":"{directive:?}"}}"#);
            assert!(line.contains(&want), "{line}");
        }
    }

    /// Every value of every enum a patch check holds is listed for
    /// decoding: the codec's tables equal the chains, which match every
    /// variant, and every check round-trips as a canonical line.
    #[test]
    fn patch_checked_round_trips_every_variant() {
        assert_eq!(CITATION_PROBLEMS.to_vec(), every_citation_problem());
        assert_eq!(ForbiddenClass::ALL.to_vec(), every_forbidden_class());
        assert_eq!(NOT_TEXT.to_vec(), every_not_text());
        assert_eq!(Marker::ALL.to_vec(), every_marker());
        assert_eq!(PyMarker::ALL.to_vec(), every_py_marker());
        // One change names the markers of one language, so a Python change
        // stays within `MAX_PATCH_FILES`, which counts 17 markers (ADR-124,
        // D7).
        assert!(PyMarker::ALL.len() <= Marker::ALL.len());
        assert_eq!(Directive::ALL.to_vec(), every_directive());
        assert_eq!(every_change_problem().len(), 15);
        assert_eq!(every_link_problem().len(), 20);
        assert_eq!(every_test_disabling().len(), 37);
        // 5 variants without a nested enum, `BaseLinksLeftOut` at 1 and
        // `usize::MAX`, 15 + 15 + 7 + 3 + 20 + 37 + 17 with a nested enum.
        assert_eq!(every_violation().len(), 121);
        for check in every_patch_check() {
            let event = RunEvent::PatchChecked {
                check,
                usage: Usage::default(),
            };
            let line = event_line(&event).expect("writable");
            assert_eq!(read_event(&line), Ok(event.clone()));
        }
    }

    /// A patch check that does not decode exactly fails closed: a zero
    /// limit, a number above `u32::MAX` where the domain holds a `u32`, an
    /// unknown variant at every level, a missing or extra key, and a
    /// payload enum written as a string.
    #[test]
    fn patch_checked_malformed_fails_closed() {
        let line = |check: &str| {
            format!(
                r#"{{"event":"PatchChecked","check":{check},"usage":{{"cost_micro_usd":0,"duration_ms":0}}}}"#
            )
        };
        let judged = |limits: &str, verdict: &str| {
            line(&format!(
                r#"{{"kind":"Judged","limits":{limits},"verdict":{verdict}}}"#
            ))
        };
        let limits =
            r#"{"max_changed_files":25,"max_changed_lines":1000,"max_changed_bytes":42000}"#;
        let reject = |violation: &str| {
            judged(
                limits,
                &format!(r#"{{"kind":"Reject","violations":[{violation}]}}"#),
            )
        };
        let good = [
            judged(limits, r#"{"kind":"Pass","files":1,"lines":2}"#),
            reject(r#"{"kind":"TooManyLines","limit":4294967295}"#),
            reject(r#"{"kind":"Link","index":0,"problem":{"kind":"TooLong"}}"#),
            reject(r#"{"kind":"BaseLinksLeftOut","count":1}"#),
            reject(r#"{"kind":"BaseLinksLeftOut","count":18446744073709551615}"#),
            line(r#"{"kind":"Unreadable","path":{"kind":"Change","index":0}}"#),
        ];
        for text in &good {
            assert!(read_event(text.as_bytes()).is_ok(), "{text}");
        }
        let bad = [
            judged(
                r#"{"max_changed_files":0,"max_changed_lines":1000,"max_changed_bytes":42000}"#,
                r#"{"kind":"Pass","files":1,"lines":2}"#,
            ),
            judged(
                r#"{"max_changed_files":4294967296,"max_changed_lines":1000,"max_changed_bytes":42000}"#,
                r#"{"kind":"Pass","files":1,"lines":2}"#,
            ),
            judged(
                r#"{"max_changed_files":25,"max_changed_lines":1000}"#,
                r#"{"kind":"Pass","files":1,"lines":2}"#,
            ),
            judged(limits, r#"{"kind":"Pass","files":4294967296,"lines":2}"#),
            judged(limits, r#"{"kind":"Pass","files":1,"lines":2,"extra":0}"#),
            judged(limits, r#"{"kind":"Accept","files":1,"lines":2}"#),
            judged(limits, r#"{"kind":"Reject","violations":{}}"#),
            judged(limits, r#""Pass""#),
            reject(r#"{"kind":"TooManyLines","limit":4294967296}"#),
            reject(r#"{"kind":"TooManyLines","limit":-1}"#),
            reject(r#"{"kind":"Gitlink","index":1.5}"#),
            reject(r#"{"kind":"Gitlink"}"#),
            reject(r#"{"kind":"Empty","index":0}"#),
            reject(r#"{"kind":"Bogus","index":0}"#),
            reject(r#""Empty""#),
            reject(r#"{"kind":"Forbidden","index":0,"class":"Docs"}"#),
            // The class is its variant name (ADR-130).
            reject(r#"{"kind":"Forbidden","index":0,"class":"pythonDependencies"}"#),
            reject(r#"{"kind":"NotText","index":0,"reason":{"kind":"Nul"}}"#),
            reject(r#"{"kind":"Link","index":0,"problem":"TooLong"}"#),
            reject(r#"{"kind":"Link","index":0,"problem":{"kind":"Into"}}"#),
            reject(r#"{"kind":"Link","index":0,"problem":{"kind":"TooLong","class":"Ci"}}"#),
            reject(r#"{"kind":"Link","index":0,"problem":{"kind":"Sideways"}}"#),
            reject(r#"{"kind":"Malformed","index":0,"problem":{"kind":"Path","problem":"Tab"}}"#),
            reject(
                r#"{"kind":"DisablesTests","index":0,"reason":{"kind":"Marker","marker":"skip"}}"#,
            ),
            reject(
                r#"{"kind":"DisablesTests","index":0,"reason":{"kind":"PyMarker","marker":"skip"}}"#,
            ),
            reject(
                r#"{"kind":"DisablesTests","index":0,"reason":{"kind":"PyMarker","marker":"Only"}}"#,
            ),
            reject(r#"{"kind":"DisablesTests","index":0,"reason":{"kind":"PyMarker"}}"#),
            reject(
                r#"{"kind":"DisablesTests","index":0,"reason":{"kind":"PyMarker","marker":"Skip","x":0}}"#,
            ),
            reject(
                r#"{"kind":"DisablesTests","index":0,"reason":{"kind":"UnreadableTests","marker":"Skip"}}"#,
            ),
            reject(r#"{"kind":"SuppressesChecks","index":0}"#),
            reject(r#"{"kind":"SuppressesChecks","index":0,"directive":{"kind":"TsIgnore"}}"#),
            reject(r#"{"kind":"SuppressesChecks","index":0,"directive":"TsIgnore","extra":0}"#),
            line(r#"{"kind":"Unreadable","path":{"kind":"Tree","index":0}}"#),
            line(r#"{"kind":"Unreadable","path":{"kind":"Change"}}"#),
            line(r#"{"kind":"Unreadable","path":{"kind":"Change","index":18446744073709551616}}"#),
            line(r#"{"kind":"Unknown"}"#),
            line(r#"{"limits":{},"verdict":{}}"#),
        ];
        for text in &bad {
            assert!(read_event(text.as_bytes()).is_err(), "{text}");
        }
    }

    /// The count of `BaseLinksLeftOut` (#408): the encoding round-trips at
    /// 1 and `usize::MAX` byte for byte, and a count of 0 (which the policy
    /// never writes), a missing or extra key, a count that is not a `u64`
    /// and bytes the serializer never writes fail closed.
    #[test]
    fn base_links_left_out_zero_is_refused() {
        let line = |violation: &str| {
            format!(
                r#"{{"event":"PatchChecked","check":{{"kind":"Judged","limits":{{"max_changed_files":25,"max_changed_lines":1000,"max_changed_bytes":42000}},"verdict":{{"kind":"Reject","violations":[{violation}]}}}},"usage":{{"cost_micro_usd":0,"duration_ms":0}}}}"#
            )
        };
        for count in [1, 10_889, usize::MAX] {
            let event = RunEvent::PatchChecked {
                check: PatchCheck::Judged {
                    limits: PatchLimits::DEFAULT,
                    verdict: PatchVerdict::Reject(vec![PatchViolation::BaseLinksLeftOut { count }]),
                },
                usage: Usage::default(),
            };
            let written = event_line(&event).expect("writable");
            let text = line(&format!(r#"{{"kind":"BaseLinksLeftOut","count":{count}}}"#));
            assert_eq!(written, text.as_bytes(), "{count}");
            assert_eq!(read_event(&written), Ok(event), "{count}");
        }
        assert_eq!(
            read_event(line(r#"{"kind":"BaseLinksLeftOut","count":0}"#).as_bytes()),
            Err(Malformed::Field("count", "zero"))
        );
        for bad in [
            r#"{"kind":"BaseLinksLeftOut"}"#,
            r#"{"kind":"BaseLinksLeftOut","index":1}"#,
            r#"{"kind":"BaseLinksLeftOut","count":1,"index":0}"#,
            r#"{"kind":"BaseLinksLeftOut","count":"1"}"#,
            r#"{"kind":"BaseLinksLeftOut","count":-1}"#,
            r#"{"kind":"BaseLinksLeftOut","count":1.0}"#,
            r#"{"kind":"BaseLinksLeftOut","count":18446744073709551616}"#,
            r#"{"count":1,"kind":"BaseLinksLeftOut"}"#,
            r#"{"kind":"BaseLinksLeftOut", "count":1}"#,
            r#"{"kind":"BaseLinksLeftOut","count":01}"#,
        ] {
            assert!(read_event(line(bad).as_bytes()).is_err(), "{bad}");
        }
    }

    /// The deepest line of every kind, measured on the parser: each parses
    /// at `MAX_DEPTH` and none parses one level lower, so the limit is the
    /// schema's own depth.
    #[test]
    fn schema_depth_is_the_limit() {
        let deepest = |line: &[u8]| {
            (1..=MAX_DEPTH)
                .find(|&d| {
                    let limits = Limits::new(MAX_LINE_BYTES, d, MAX_VALUES).expect("limits");
                    boneli_json::parse(line, &limits).is_ok()
                })
                .expect("parses within MAX_DEPTH")
        };
        let mut max = 0;
        for event in every_event() {
            let line = event_line(&event).expect("writable");
            max = max.max(deepest(&line));
        }
        let header = header_line(
            &RunId::new(String::from("r")),
            &RunStart {
                budget: Budget {
                    cost_micro_usd: 1,
                    duration_ms: 1,
                },
                previous: None,
            },
        )
        .expect("header");
        max = max.max(deepest(&header));
        assert_eq!(max, MAX_DEPTH);
    }

    /// No error of the codec carries content: a marker in a key, a value,
    /// a variant name or a malformed line never reaches its text.
    #[test]
    fn malformed_never_echoes_content() {
        const MARK: &str = "MARK-91c2";
        let lines = [
            format!("{{\"event\":\"{MARK}\"}}"),
            format!("{{\"event\":\"QuestionsPosted\",\"reference\":\"x\",\"{MARK}\":1}}"),
            format!("{{\"event\":\"QuestionsPosted\",\"reference\":{MARK}}}"),
            format!(
                "{{\"event\":\"ReproductionChecked\",\"status\":\"{MARK}\",\"usage\":{{\"cost_micro_usd\":0,\"duration_ms\":0}}}}"
            ),
            MARK.to_owned(),
        ];
        for line in lines {
            let error = read_event(line.as_bytes()).expect_err("malformed");
            let shown = format!("{error} {error:?}");
            assert!(!shown.contains(MARK), "{shown}");
        }
    }
}
