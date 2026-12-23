//! A benchmark case: the visible part the debugger may see and the hidden
//! part it may not (`docs/ARCHITECTURE.md`, "Benchmark"; ADR-100, D2).
//!
//! The two parts are separate types. [`Visible`] holds the case id, the
//! ticket and the text of the base commit; [`Hidden`] holds the case's
//! set and root cause category, the case kind with its fix commits, the
//! oracle's path, the localization truth, the canaries the author lists,
//! the allowances and the probe records. The leakage rules over the visible text are in
//! [`crate::case_text`]. The replica configuration is in neither part: the
//! root that prepares the replica reads it, and no agent job gets it.
//!
//! Each constructor here checks the rules this module states and nothing
//! else: the base commit's text ([`CommitText`]) and the truth spans
//! against the base tree are checked where the tree and the commit rules
//! are, in `BuildCase` (#16 part 4).

use alloc::string::String;
use alloc::vec::Vec;

use crate::case_text::{Allowance, LeakClass, VisibleText};
use crate::contamination::rule_form;
use crate::gate::{CitationProblem, path_problem};
use crate::values::{CommitSha, Ticket, TicketSource, is_blank};

/// The longest [`CaseId`], in bytes (ADR-100, D2): the branch
/// `boneli/case-<id>-fixed` that `BuildCase` pushes must fit the Git
/// port's 100-byte branch suffix, and `case-` (5) + 64 + `-fixed` (6) is
/// 75 bytes, which leaves room for a longer suffix later.
pub const MAX_CASE_ID: usize = 64;

/// The longest ticket title, in bytes (ADR-100, D3): the maximum GitHub's
/// API names for an issue title.
pub const MAX_TITLE: usize = 256;

/// The longest ticket body, in bytes (ADR-100, D3): the maximum GitHub's
/// API names for an issue body.
pub const MAX_BODY: usize = 65_536;

/// Why a part of a case was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaseError {
    /// Not 1 to [`MAX_CASE_ID`] bytes of `[a-z0-9-]` that start and end
    /// with `[a-z0-9]`.
    InvalidCaseId,
    /// Not a `YYYY-MM-DD` date of the Gregorian calendar.
    InvalidDate,
    /// The ticket title is blank (see [`is_blank`]).
    BlankTitle,
    /// The ticket title is longer than [`MAX_TITLE`] bytes.
    TitleTooLong,
    /// The ticket body is longer than [`MAX_BODY`] bytes.
    BodyTooLong,
    /// A truth span's path fails the citation path rule.
    TruthPath(CitationProblem),
    /// A truth span starts on line 0; lines are 1-based.
    TruthStartZero,
    /// A truth span ends before it starts.
    TruthReversed,
    /// A truth span's label is blank.
    BlankTruthLabel,
    /// The oracle's path fails the citation path rule.
    OraclePath(CitationProblem),
    /// The oracle's path holds a byte outside printable ASCII
    /// (`0x20`-`0x7E`): a control character, a line end or a byte of a
    /// character outside ASCII, which no text that passes
    /// [`LeakClass::Character`] holds.
    OracleNotPrintable,
    /// A component of the oracle's path starts or ends with a space: L9
    /// matches the path and its file name as written, so a space there
    /// would keep both from matching ordinary text.
    OracleSpaceAtEdge,
    /// A component of the oracle's path holds a run of two or more spaces.
    /// L9 matches the path and its file name as written, so such a path
    /// would miss its spelling with one space (`lib/my file.js` for
    /// `lib/my  file.js`); it is refused rather than matched in a way an
    /// author does not see.
    OracleSpaceRun,
    /// A real case names no fix commit.
    NoFixCommit,
    /// A real case has no canary. It always has at least its upstream
    /// repository's `owner/name`, which `CaseText::assemble` gives as
    /// the last canary (`base.upstream`, ADR-100 D4).
    NoListedCanary,
    /// A listed canary is blank.
    BlankCanary {
        /// Its index in the list.
        index: usize,
    },
    /// A listed canary holds a byte outside printable ASCII
    /// (`0x20`-`0x7E`), so it could never occur in a text that passes
    /// [`LeakClass::Character`].
    CanaryNotPrintable {
        /// Its index in the list.
        index: usize,
    },
    /// A listed canary starts or ends with a space. [`LeakClass::Canary`]
    /// matches the white space between a listed text's words, not around
    /// them, so such a text is refused rather than matched in a way its
    /// author did not write.
    CanarySpaceAtEdge {
        /// Its index in the list.
        index: usize,
    },
    /// [`Canaries::new`](crate::case_text::Canaries::new) got no injection
    /// patch for an injected case, or one for a real case.
    InjectionForKind,
    /// An allowance names a class that cannot be acknowledged.
    HardClassAllowed(LeakClass),
    /// An allowance's text is empty.
    EmptyAllowance,
    /// A probe record's model is blank.
    BlankProbeModel,
    /// A path a probe record guessed fails the citation path rule.
    ProbePath {
        /// Its index in the record's paths.
        index: usize,
        /// The rule it fails.
        problem: CitationProblem,
    },
}

/// The id of a case: 1 to [`MAX_CASE_ID`] bytes of `[a-z0-9-]`, starting
/// and ending with `[a-z0-9]` (ADR-100, D2). It is also the ticket's key,
/// so the debugger never sees the upstream issue number but reads the id;
/// nothing checks what it says, so it must name nothing of the bug, its
/// set, its category or its kind.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CaseId(String);

impl CaseId {
    /// The id, or [`CaseError::InvalidCaseId`]. The empty text has no first
    /// byte, so the edge rule refuses it.
    pub fn parse(text: &str) -> Result<CaseId, CaseError> {
        let edge = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        let inner = |b: &u8| edge(b) || *b == b'-';
        let bytes = text.as_bytes();
        let ok = bytes.len() <= MAX_CASE_ID
            && bytes.iter().all(inner)
            && bytes.first().is_some_and(edge)
            && bytes.last().is_some_and(edge);
        if ok {
            Ok(CaseId(String::from(text)))
        } else {
            Err(CaseError::InvalidCaseId)
        }
    }

    /// The id as written.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The set a case belongs to (`docs/ARCHITECTURE.md`, "Benchmark").
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CaseSet {
    /// Fresh real bugs fixed after the measured model's training cutoff.
    A,
    /// Injected bugs in code and data.
    B,
    /// A customer's golden cases.
    C,
}

/// The root cause category of a case (`docs/ARCHITECTURE.md`,
/// "Benchmark", metrics).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Category {
    /// The code is wrong.
    Code,
    /// The data is wrong.
    Data,
    /// The configuration is wrong.
    Configuration,
    /// The runtime is wrong.
    Runtime,
}

/// A calendar date, `YYYY-MM-DD` (ADR-100, D2). Ordered by year, then
/// month, then day.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Date {
    year: u16,
    month: u8,
    day: u8,
}

impl Date {
    /// Exactly ten bytes: four digits, `-`, two digits, `-`, two digits,
    /// with a month of 1 to 12 and a day that month has. February has 29
    /// days in a year divisible by 4 but not by 100, or divisible by 400
    /// (the proleptic Gregorian calendar, so the year 0000 is accepted and
    /// is a leap year); else [`CaseError::InvalidDate`].
    pub fn parse(text: &str) -> Result<Date, CaseError> {
        let b = text.as_bytes();
        let shape = b.len() == 10
            && b.get(4) == Some(&b'-')
            && b.get(7) == Some(&b'-')
            && b.iter()
                .enumerate()
                .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit());
        if !shape {
            return Err(CaseError::InvalidDate);
        }
        let number = |range: core::ops::Range<usize>| {
            b[range]
                .iter()
                .fold(0u16, |n, c| n * 10 + u16::from(c - b'0'))
        };
        let year = number(0..4);
        let month = number(5..7);
        let day = number(8..10);
        let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        let days = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return Err(CaseError::InvalidDate),
        };
        if day == 0 || day > days {
            return Err(CaseError::InvalidDate);
        }
        Ok(Date {
            year,
            month: month as u8,
            day: day as u8,
        })
    }

    /// The year.
    pub fn year(&self) -> u16 {
        self.year
    }

    /// The month, 1 to 12.
    pub fn month(&self) -> u8 {
        self.month
    }

    /// The day of the month, from 1.
    pub fn day(&self) -> u8 {
        self.day
    }

    /// The date as [`Date::parse`] reads it.
    pub fn render(&self) -> String {
        alloc::format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

/// How the bug of a case came to be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaseKind {
    /// A bug that was fixed in the source repository.
    Real {
        /// The day the fix landed.
        fixed_on: Date,
        /// The commits of the fix; [`Hidden::new`] requires at least one.
        commits: Vec<CommitSha>,
    },
    /// A bug injected into a healthy tree.
    Injected,
}

/// Where the bug is: lines `start` to `end` of `path`, both 1-based and
/// inclusive, with a label for the report (`parseDate`,
/// `table users, record 7`) (ADR-100, D2).
///
/// [`TruthSpan::new`] checks the path rule, the line numbers and the label;
/// that the file exists at the base, that the span ends within it and
/// starts on a line that is not blank, and that it overlaps a line the
/// original fix changes needs the base tree and is checked by `BuildCase`
/// (#16 part 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TruthSpan {
    path: String,
    start: u32,
    end: u32,
    label: String,
}

impl TruthSpan {
    /// The span, or the first rule it fails, in this order: the path
    /// passes [`path_problem`], `start` is at least 1, `start <= end`,
    /// and the label is not blank (see [`is_blank`]).
    pub fn new(path: &str, start: u32, end: u32, label: &str) -> Result<TruthSpan, CaseError> {
        if let Some(problem) = path_problem(path) {
            return Err(CaseError::TruthPath(problem));
        }
        if start == 0 {
            return Err(CaseError::TruthStartZero);
        }
        if start > end {
            return Err(CaseError::TruthReversed);
        }
        if is_blank(label) {
            return Err(CaseError::BlankTruthLabel);
        }
        Ok(TruthSpan {
            path: String::from(path),
            start,
            end,
            label: String::from(label),
        })
    }

    /// The repository-relative path.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The first line, from 1.
    pub fn start(&self) -> u32 {
        self.start
    }

    /// The last line, at least [`TruthSpan::start`].
    pub fn end(&self) -> u32 {
        self.end
    }

    /// The label for the report.
    pub fn label(&self) -> &str {
        &self.label
    }
}

/// The identity and message of the base commit that `BuildCase` pushes
/// (ADR-100, D1 and D3). No rule is checked here: `BuildCase` holds it to
/// the Git port's `CommitInfo` rules (#16 part 4), and the leakage rules
/// read its three fields ([`crate::case_text`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitText {
    /// The author and committer name.
    pub name: String,
    /// The author and committer email.
    pub email: String,
    /// The commit message.
    pub message: String,
}

/// Everything of a case the debugger may see (ADR-100, D2): the case id,
/// the ticket and the base commit's text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Visible {
    id: CaseId,
    ticket: Ticket,
    commit: CommitText,
}

impl Visible {
    /// The visible part, with the ticket's key set to the case id. Refused,
    /// in this order: a blank title (see [`is_blank`]), a title longer
    /// than [`MAX_TITLE`] bytes and a body longer than [`MAX_BODY`] bytes;
    /// an empty body passes. The bounds count bytes; for a text that
    /// passes [`LeakClass::Character`], printable ASCII, a byte is a
    /// character.
    pub fn new(
        id: CaseId,
        source: TicketSource,
        title: String,
        body: String,
        commit: CommitText,
    ) -> Result<Visible, CaseError> {
        if is_blank(&title) {
            return Err(CaseError::BlankTitle);
        }
        if title.len() > MAX_TITLE {
            return Err(CaseError::TitleTooLong);
        }
        if body.len() > MAX_BODY {
            return Err(CaseError::BodyTooLong);
        }
        let ticket = Ticket {
            source,
            key: String::from(id.as_str()),
            title,
            body,
        };
        Ok(Visible { id, ticket, commit })
    }

    /// The case id.
    pub fn id(&self) -> &CaseId {
        &self.id
    }

    /// The ticket; its key is the case id.
    pub fn ticket(&self) -> &Ticket {
        &self.ticket
    }

    /// The base commit's identity and message.
    pub fn commit(&self) -> &CommitText {
        &self.commit
    }

    /// The six texts the leakage rules read: the ticket's key, title and
    /// body and the base commit's name, email and message.
    pub fn text(&self) -> VisibleText<'_> {
        VisibleText {
            key: &self.ticket.key,
            title: &self.ticket.title,
            body: &self.ticket.body,
            name: &self.commit.name,
            email: &self.commit.email,
            message: &self.commit.message,
        }
    }
}

/// One contamination probe of a case: which paths a model guessed from the
/// ticket alone, and whether that was a hit (ADR-100, D8). Written by the
/// case's author until a probe job writes them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    model: String,
    probed_on: Date,
    paths: Vec<String>,
    hit: bool,
}

impl Probe {
    /// The record, or the first rule it fails: the model is not blank (see
    /// [`is_blank`]), then every path passes [`path_problem`] once a
    /// leading `https://` or `http://`, or else one leading `./` or `/`,
    /// is left out (forms the guess rule reads, ADR-115 D2), the first
    /// path that fails being reported. The paths may be empty: a model that
    /// guessed nothing.
    pub fn new(
        model: &str,
        probed_on: Date,
        paths: Vec<String>,
        hit: bool,
    ) -> Result<Probe, CaseError> {
        if is_blank(model) {
            return Err(CaseError::BlankProbeModel);
        }
        let bad = paths
            .iter()
            .enumerate()
            .find_map(|(index, p)| path_problem(rule_form(p)).map(|problem| (index, problem)));
        if let Some((index, problem)) = bad {
            return Err(CaseError::ProbePath { index, problem });
        }
        Ok(Probe {
            model: String::from(model),
            probed_on,
            paths,
            hit,
        })
    }

    /// The model probed.
    pub fn model(&self) -> &str {
        &self.model
    }

    /// The day of the probe.
    pub fn probed_on(&self) -> Date {
        self.probed_on
    }

    /// The paths the model guessed.
    pub fn paths(&self) -> &[String] {
        &self.paths
    }

    /// Whether the guess was a hit.
    pub fn hit(&self) -> bool {
        self.hit
    }
}

/// Everything of a case the debugger may not see (ADR-100, D2). The set
/// and the category are here too: the set tells a real bug from an
/// injected one, and the category is the root cause's, so both are part
/// of the answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hidden {
    set: CaseSet,
    category: Category,
    kind: CaseKind,
    oracle_path: String,
    truth: Vec<TruthSpan>,
    canaries: Vec<String>,
    allow: Vec<Allowance>,
    probes: Vec<Probe>,
}

impl Hidden {
    /// The hidden part, or the first rule it fails, in this order: a real
    /// case names at least one fix commit and lists at least one canary;
    /// the oracle's path passes [`path_problem`], is printable ASCII
    /// (`0x20`-`0x7E`), has no component that starts or ends with a space
    /// and no component that holds a run of two or more spaces; then each
    /// listed canary in turn is not blank, is printable ASCII and neither
    /// starts nor ends with a space. An injected case may list none. Truth
    /// spans,
    /// allowances and probe records carry their own rules from their
    /// constructors. Whether `truth` is empty is not checked here
    /// (`BuildCase`, #16 part 4, refuses a case without a span).
    // Eight parts, each its own type or rule; a struct of them would only
    // restate the fields.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        set: CaseSet,
        category: Category,
        kind: CaseKind,
        oracle_path: &str,
        truth: Vec<TruthSpan>,
        canaries: Vec<String>,
        allow: Vec<Allowance>,
        probes: Vec<Probe>,
    ) -> Result<Hidden, CaseError> {
        if let CaseKind::Real { commits, .. } = &kind
            && commits.is_empty()
        {
            return Err(CaseError::NoFixCommit);
        }
        if matches!(kind, CaseKind::Real { .. }) && canaries.is_empty() {
            return Err(CaseError::NoListedCanary);
        }
        if let Some(problem) = path_problem(oracle_path) {
            return Err(CaseError::OraclePath(problem));
        }
        if !oracle_path.bytes().all(printable) {
            return Err(CaseError::OracleNotPrintable);
        }
        if oracle_path
            .split('/')
            .any(|part| part.starts_with(' ') || part.ends_with(' '))
        {
            return Err(CaseError::OracleSpaceAtEdge);
        }
        if oracle_path.contains("  ") {
            return Err(CaseError::OracleSpaceRun);
        }
        for (index, text) in canaries.iter().enumerate() {
            if is_blank(text) {
                return Err(CaseError::BlankCanary { index });
            }
            if !text.bytes().all(printable) {
                return Err(CaseError::CanaryNotPrintable { index });
            }
            if text.starts_with(' ') || text.ends_with(' ') {
                return Err(CaseError::CanarySpaceAtEdge { index });
            }
        }
        Ok(Hidden {
            set,
            category,
            kind,
            oracle_path: String::from(oracle_path),
            truth,
            canaries,
            allow,
            probes,
        })
    }

    /// The set.
    pub fn set(&self) -> CaseSet {
        self.set
    }

    /// The root cause category.
    pub fn category(&self) -> Category {
        self.category
    }

    /// Real or injected, with the fix's date and commits.
    pub fn kind(&self) -> &CaseKind {
        &self.kind
    }

    /// The oracle's repository-relative path.
    pub fn oracle_path(&self) -> &str {
        &self.oracle_path
    }

    /// The localization truth.
    pub fn truth(&self) -> &[TruthSpan] {
        &self.truth
    }

    /// The canaries the author lists (rule L10, [`LeakClass::Canary`]).
    pub fn canaries(&self) -> &[String] {
        &self.canaries
    }

    /// The allowances for findings of allowable classes.
    pub fn allow(&self) -> &[Allowance] {
        &self.allow
    }

    /// The probe records.
    pub fn probes(&self) -> &[Probe] {
        &self.probes
    }
}

/// Printable ASCII, `0x20` to `0x7E`.
fn printable(b: u8) -> bool {
    (0x20..=0x7E).contains(&b)
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::vec;

    use super::*;

    fn sha(hex: &str) -> CommitSha {
        let full: String = hex
            .chars()
            .chain(core::iter::repeat('0'))
            .take(40)
            .collect();
        CommitSha::parse(&full).expect("a test SHA")
    }

    fn commit() -> CommitText {
        CommitText {
            name: "Ada Author".to_string(),
            email: "ada@example.invalid".to_string(),
            message: "Base of the case".to_string(),
        }
    }

    fn visible(title: String, body: String) -> Result<Visible, CaseError> {
        let id = CaseId::parse("sum-off-by-one").expect("an id");
        Visible::new(id, TicketSource::GitHub, title, body, commit())
    }

    #[test]
    fn case_id_bounds() {
        let longest = "a".repeat(MAX_CASE_ID);
        for good in ["a", "0", "a-b", "a--b", "case-7", longest.as_str()] {
            assert_eq!(
                CaseId::parse(good).map(|id| id.as_str().to_string()),
                Ok(good.to_string()),
                "{good}"
            );
        }
        let too_long = "a".repeat(MAX_CASE_ID + 1);
        for bad in [
            "",
            "-a",
            "a-",
            "-",
            "A",
            "aB",
            "a.b",
            "a_b",
            "a b",
            "a/b",
            "\u{e9}",
            too_long.as_str(),
        ] {
            assert_eq!(CaseId::parse(bad), Err(CaseError::InvalidCaseId), "{bad}");
        }
    }

    #[test]
    fn longest_id_leaves_room_in_the_branch_suffix() {
        // ADR-100 D2: `case-` + id + `-fixed` within the Git port's 100-byte
        // suffix. Part 4 pins it against the port's own constant.
        assert_eq!("case-".len() + MAX_CASE_ID + "-fixed".len(), 75);
    }

    #[test]
    fn dates() {
        for good in [
            "2028-02-29",
            "2000-02-29",
            "0000-02-29",
            "2026-04-30",
            "2026-12-31",
            "9999-01-01",
        ] {
            assert_eq!(
                Date::parse(good).map(|d| d.render()),
                Ok(good.to_string()),
                "{good}"
            );
        }
        for bad in [
            "2027-02-29",
            "1900-02-29",
            "2026-13-01",
            "2026-00-10",
            "2026-04-31",
            "2026-01-00",
            "2026-01-32",
            "2026-1-01",
            "2026/01/01",
            "2026-01-01 ",
            " 2026-01-01",
            "+026-01-01",
            "2026-01-0a",
            "202A-01-01",
            "2026-01-011",
            "2026/01-01",
            "2026-01/01",
            "20260101",
            "",
        ] {
            assert_eq!(Date::parse(bad), Err(CaseError::InvalidDate), "{bad}");
        }
        let d = |t: &str| Date::parse(t).expect("a date");
        assert!(d("2026-12-31") < d("2027-01-01"));
        assert!(d("2027-01-31") < d("2027-02-01"));
        assert!(d("2027-02-01") < d("2027-02-02"));
        assert_eq!(d("2027-02-01"), d("2027-02-01"));
        let x = d("2027-03-04");
        assert_eq!((x.year(), x.month(), x.day()), (2027, 3, 4));
    }

    #[test]
    fn ticket_bounds() {
        let ok = |title: String, body: String| visible(title, body).map(|_| ());
        assert_eq!(ok("t".repeat(MAX_TITLE), String::new()), Ok(()));
        assert_eq!(
            ok("t".repeat(MAX_TITLE + 1), String::new()),
            Err(CaseError::TitleTooLong)
        );
        assert_eq!(ok("t".to_string(), "b".repeat(MAX_BODY)), Ok(()));
        assert_eq!(
            ok("t".to_string(), "b".repeat(MAX_BODY + 1)),
            Err(CaseError::BodyTooLong)
        );
        assert_eq!(
            ok(" \t\n".to_string(), String::new()),
            Err(CaseError::BlankTitle)
        );
        assert_eq!(ok(String::new(), String::new()), Err(CaseError::BlankTitle));
        assert_eq!((MAX_TITLE, MAX_BODY), (256, 65_536));
        // The first rule that fails, in the documented order: a blank title
        // that is too long is blank; a title and a body both too long give
        // the title's error.
        assert_eq!(
            ok(" ".repeat(MAX_TITLE + 1), String::new()),
            Err(CaseError::BlankTitle)
        );
        assert_eq!(
            ok("t".repeat(MAX_TITLE + 1), "b".repeat(MAX_BODY + 1)),
            Err(CaseError::TitleTooLong)
        );
    }

    #[test]
    fn the_ticket_key_is_the_case_id() {
        let v = visible("Total is short by one".to_string(), "body".to_string()).expect("visible");
        assert_eq!(v.ticket().key, "sum-off-by-one");
        assert_eq!(v.ticket().title, "Total is short by one");
        assert_eq!(v.ticket().body, "body");
        assert_eq!(v.ticket().source, TicketSource::GitHub);
        assert_eq!(v.id().as_str(), "sum-off-by-one");
        assert_eq!(v.commit(), &commit());
        let text = v.text();
        assert_eq!(
            [
                text.key,
                text.title,
                text.body,
                text.name,
                text.email,
                text.message
            ],
            [
                "sum-off-by-one",
                "Total is short by one",
                "body",
                "Ada Author",
                "ada@example.invalid",
                "Base of the case"
            ]
        );
    }

    #[test]
    fn truth_spans() {
        let span = TruthSpan::new("lib/sum.js", 3, 5, "sum").expect("a span");
        assert_eq!(
            (span.path(), span.start(), span.end(), span.label()),
            ("lib/sum.js", 3, 5, "sum")
        );
        assert!(TruthSpan::new("lib/sum.js", 4, 4, "sum").is_ok());
        assert_eq!(
            TruthSpan::new("lib/sum.js", 0, 4, "sum"),
            Err(CaseError::TruthStartZero)
        );
        assert_eq!(
            TruthSpan::new("lib/sum.js", 0, 0, "sum"),
            Err(CaseError::TruthStartZero)
        );
        assert_eq!(
            TruthSpan::new("lib/sum.js", 5, 4, "sum"),
            Err(CaseError::TruthReversed)
        );
        assert_eq!(
            TruthSpan::new("/lib/sum.js", 1, 1, "sum"),
            Err(CaseError::TruthPath(CitationProblem::AbsolutePath))
        );
        assert_eq!(
            TruthSpan::new("lib/../sum.js", 1, 1, "sum"),
            Err(CaseError::TruthPath(CitationProblem::ParentComponent))
        );
        assert_eq!(
            TruthSpan::new("lib/sum.js", 1, 1, " "),
            Err(CaseError::BlankTruthLabel)
        );
        // The first rule that fails, in the documented order. A start of 0
        // is never after an end, so those two cannot fail together.
        assert_eq!(
            TruthSpan::new("/lib/sum.js", 0, 4, " "),
            Err(CaseError::TruthPath(CitationProblem::AbsolutePath))
        );
        assert_eq!(
            TruthSpan::new("lib/sum.js", 0, 4, " "),
            Err(CaseError::TruthStartZero)
        );
        assert_eq!(
            TruthSpan::new("lib/sum.js", 5, 4, " "),
            Err(CaseError::TruthReversed)
        );
    }

    #[test]
    fn hidden_rules() {
        let real = |commits: Vec<CommitSha>| CaseKind::Real {
            fixed_on: Date::parse("2027-01-02").expect("a date"),
            commits,
        };
        let hidden = |kind: CaseKind, oracle: &str, canaries: Vec<String>| {
            Hidden::new(
                CaseSet::A,
                Category::Code,
                kind,
                oracle,
                Vec::new(),
                canaries,
                Vec::new(),
                Vec::new(),
            )
            .map(|_| ())
        };
        let listed = |texts: &[&str]| texts.iter().map(|t| t.to_string()).collect::<Vec<_>>();
        assert_eq!(
            hidden(
                real(vec![sha("abc")]),
                "test/sum.test.js",
                listed(&["acme/widgets"])
            ),
            Ok(())
        );
        assert_eq!(
            hidden(
                real(Vec::new()),
                "test/sum.test.js",
                listed(&["acme/widgets"])
            ),
            Err(CaseError::NoFixCommit)
        );
        // A real case lists at least one canary; an injected one may list
        // none.
        assert_eq!(
            hidden(real(vec![sha("abc")]), "test/sum.test.js", Vec::new()),
            Err(CaseError::NoListedCanary)
        );
        assert_eq!(
            hidden(CaseKind::Injected, "test/sum.test.js", Vec::new()),
            Ok(())
        );
        assert_eq!(
            hidden(CaseKind::Injected, "test//sum.test.js", Vec::new()),
            Err(CaseError::OraclePath(CitationProblem::EmptyComponent))
        );
        assert_eq!(
            hidden(CaseKind::Injected, "", Vec::new()),
            Err(CaseError::OraclePath(CitationProblem::BlankPath))
        );
        // The oracle's path is printable ASCII, both edges included.
        for good in ["test/a b.js", "test/a~.js", "test/!.js"] {
            assert_eq!(
                hidden(CaseKind::Injected, good, Vec::new()),
                Ok(()),
                "{good:?}"
            );
        }
        for bad in [
            "test/a\u{7F}.js",
            "test/a\u{1F}.js",
            "test/a\t.js",
            "test/a\n.js",
            "test/na\u{ef}ve.test.js",
        ] {
            assert_eq!(
                hidden(CaseKind::Injected, bad, Vec::new()),
                Err(CaseError::OracleNotPrintable),
                "{bad:?}"
            );
        }
        // No component of the oracle's path starts or ends with a space.
        for bad in ["test/x.js ", " test/x.js", "test /x.js", "test/ x.js"] {
            assert_eq!(
                hidden(CaseKind::Injected, bad, Vec::new()),
                Err(CaseError::OracleSpaceAtEdge),
                "{bad:?}"
            );
        }
        // No component of the oracle's path holds a run of two or more
        // spaces; one space between two characters passes.
        for bad in ["lib/my  file.js", "a   b/x.js", "x/a  b/c.js"] {
            assert_eq!(
                hidden(CaseKind::Injected, bad, Vec::new()),
                Err(CaseError::OracleSpaceRun),
                "{bad:?}"
            );
        }
        for good in ["lib/my file.js", "a b/c d.js", "x/a b c/y.js"] {
            assert_eq!(
                hidden(CaseKind::Injected, good, Vec::new()),
                Ok(()),
                "{good:?}"
            );
        }
        // Listed canaries are printable ASCII, both edges included, with
        // spaces between words.
        for good in ["acme/widgets", "Handle empty cart total", "a~b", "!"] {
            assert_eq!(
                hidden(CaseKind::Injected, "t.js", listed(&[good])),
                Ok(()),
                "{good:?}"
            );
        }
        assert_eq!(
            hidden(CaseKind::Injected, "t.js", listed(&["acme", "  "])),
            Err(CaseError::BlankCanary { index: 1 })
        );
        for bad in ["acm\u{e9}", "a\tb", "a\u{7F}b", "a\u{1F}b", "a\nb"] {
            assert_eq!(
                hidden(CaseKind::Injected, "t.js", listed(&["acme", bad])),
                Err(CaseError::CanaryNotPrintable { index: 1 }),
                "{bad:?}"
            );
        }
        for bad in [" acme", "acme ", "  acme widgets  "] {
            assert_eq!(
                hidden(CaseKind::Injected, "t.js", listed(&["acme", bad])),
                Err(CaseError::CanarySpaceAtEdge { index: 1 }),
                "{bad:?}"
            );
        }
        // The first rule that fails, in the documented order.
        assert_eq!(
            hidden(real(Vec::new()), "", Vec::new()),
            Err(CaseError::NoFixCommit)
        );
        assert_eq!(
            hidden(real(vec![sha("abc")]), "", Vec::new()),
            Err(CaseError::NoListedCanary)
        );
        assert_eq!(
            hidden(CaseKind::Injected, "/test/na\u{ef}ve.js", Vec::new()),
            Err(CaseError::OraclePath(CitationProblem::AbsolutePath))
        );
        assert_eq!(
            hidden(CaseKind::Injected, "na\u{ef}ve.js ", listed(&[" "])),
            Err(CaseError::OracleNotPrintable)
        );
        assert_eq!(
            hidden(CaseKind::Injected, "t.js ", listed(&[" "])),
            Err(CaseError::OracleSpaceAtEdge)
        );
        // An edge space is reported before a run: `a  /x.js` has both.
        assert_eq!(
            hidden(CaseKind::Injected, "a  /x.js", listed(&[" "])),
            Err(CaseError::OracleSpaceAtEdge)
        );
        assert_eq!(
            hidden(CaseKind::Injected, "a  b/x.js", listed(&[" "])),
            Err(CaseError::OracleSpaceRun)
        );
        assert_eq!(
            hidden(CaseKind::Injected, "t.js", listed(&["\t"])),
            Err(CaseError::BlankCanary { index: 0 })
        );
        assert_eq!(
            hidden(CaseKind::Injected, "t.js", listed(&[" \u{e9}"])),
            Err(CaseError::CanaryNotPrintable { index: 0 })
        );
        assert_eq!(
            hidden(CaseKind::Injected, "t.js", listed(&[" acme", " "])),
            Err(CaseError::CanarySpaceAtEdge { index: 0 })
        );
        let span = TruthSpan::new("lib/sum.js", 1, 2, "sum").expect("a span");
        let probe = Probe::new(
            "m",
            Date::parse("2027-01-03").expect("a date"),
            Vec::new(),
            false,
        )
        .expect("a probe");
        let h = Hidden::new(
            CaseSet::B,
            Category::Data,
            real(vec![sha("abc")]),
            "test/sum.test.js",
            vec![span.clone()],
            listed(&["acme/widgets"]),
            Vec::new(),
            vec![probe.clone()],
        )
        .expect("hidden");
        assert_eq!((h.set(), h.category()), (CaseSet::B, Category::Data));
        assert_eq!(h.kind(), &real(vec![sha("abc")]));
        assert_eq!(h.oracle_path(), "test/sum.test.js");
        assert_eq!(h.truth(), &[span]);
        assert_eq!(h.canaries(), &listed(&["acme/widgets"])[..]);
        assert!(h.allow().is_empty());
        assert_eq!(h.probes(), &[probe]);
    }

    #[test]
    fn probe_records() {
        let day = Date::parse("2027-01-03").expect("a date");
        let paths = |p: &[&str]| p.iter().map(|t| t.to_string()).collect::<Vec<_>>();
        let probe = Probe::new("model-x", day, paths(&["lib/sum.js"]), true).expect("a probe");
        assert_eq!(
            (probe.model(), probe.probed_on(), probe.paths(), probe.hit()),
            ("model-x", day, &paths(&["lib/sum.js"])[..], true)
        );
        assert!(Probe::new("model-x", day, Vec::new(), false).is_ok());
        assert_eq!(
            Probe::new(" ", day, Vec::new(), false),
            Err(CaseError::BlankProbeModel)
        );
        // One leading `/` is a path written from the root (ADR-115 D2),
        // two are absolute.
        assert!(Probe::new("model-x", day, paths(&["/etc/x", "./x"]), false).is_ok());
        assert_eq!(
            Probe::new("model-x", day, paths(&["lib/sum.js", "//etc/x"]), false),
            Err(CaseError::ProbePath {
                index: 1,
                problem: CitationProblem::AbsolutePath
            })
        );
        // The first rule that fails, in the documented order.
        assert_eq!(
            Probe::new(" ", day, paths(&["/etc/x"]), false),
            Err(CaseError::BlankProbeModel)
        );
        assert_eq!(
            Probe::new("model-x", day, paths(&["a//b", "/etc/x"]), false),
            Err(CaseError::ProbePath {
                index: 0,
                problem: CitationProblem::EmptyComponent
            })
        );
        // Several paths that fail: the first is reported.
        assert_eq!(
            Probe::new("model-x", day, paths(&["a//b", "//etc/x"]), false),
            Err(CaseError::ProbePath {
                index: 0,
                problem: CitationProblem::EmptyComponent
            })
        );
    }
}
