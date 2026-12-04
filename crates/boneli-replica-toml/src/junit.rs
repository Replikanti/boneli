//! A strict reader for the JUnit XML report a suite writes inside the pod
//! (ADR-058, D6).
//!
//! The report is written by the code under test, so the reader treats it
//! as hostile: its size is bounded before anything is read, it never
//! panics, it allocates no more than the input plus the cases it returns,
//! and it fails at the first byte it does not accept. A report it cannot
//! read whole is an error, never a partial list of cases.
//!
//! **What it accepts** is a subset of XML 1.0:
//!
//! - UTF-8 only, with an optional byte-order mark, and only XML 1.0
//!   characters (tab, line feed, carriage return, U+0020 to U+D7FF, U+E000
//!   to U+FFFD, U+10000 and above), raw or as references;
//! - an optional XML declaration first, with `version="1.0"` and, if
//!   present, an `encoding` of UTF-8 in any case and `standalone`;
//! - comments, CDATA sections, the five predefined entities and decimal
//!   and hexadecimal character references;
//! - element and attribute names of ASCII letters, digits, `_`, `-`, `.`
//!   and `:`, not starting with a digit, `-` or `.`;
//! - one root element, `<testsuites>` or `<testsuite>`, and below it only
//!   the elements of [`Kind`]: suites nest in suites up to [`MAX_DEPTH`]
//!   elements deep, cases stand in a suite or directly in `<testsuites>`,
//!   a `<testcase>` holds `<failure>`, `<error>`,
//!   `<skipped>`, `<system-out>`, `<system-err>` and `<properties>`.
//!   Unknown attributes are ignored; unknown elements are refused, so an
//!   element that could change a case's outcome is never skipped.
//! - a suite's `failures` and `errors` counts, where it carries either:
//!   their sum must not exceed the failed and errored cases read beneath
//!   it, or the report is refused; a smaller sum passes. This is a
//!   consistency check of the report against itself, not a guard against
//!   failures the report hides: in review run 2 of #13 it caught none of
//!   the measured hidden failures (vitest 3.2.7 and Node 22.22.2 count
//!   none of them) and refused none of 12 real reports. Part 4 saw it
//!   fire on a real one: vitest 4.1.8, with `--no-isolate` and unhandled
//!   errors in the run, counted 2 cases of a suite in `failures` and wrote
//!   no `<failure>` in either (exit 1). What keeps such a
//!   failure from a green run is the exit status, which both runners set
//!   to 1 for it by default, and the green rule, which takes only exit 0
//!   and tolerates no failure (ADR-058, D7). A runner flag in a
//!   configuration's command or exclusion arguments can change what the
//!   exit status means (vitest's `--dangerouslyIgnoreUnhandledErrors`
//!   exits 0 on an unhandled rejection), and no loader can tell; a
//!   configuration is trusted as far as its origin (ADR-058, D5). Its
//!   `tests` count is not read: a difference there shows a case missing,
//!   not a failure, and the reporters' rules for it (nested suites) are
//!   not measured yet.
//!
//! **What it refuses**: a document type declaration (so no entity can be
//! defined or expanded), any other declaration, processing instructions
//! other than the leading XML declaration, an attribute given twice, `<`
//! in an attribute value, `]]>` outside a CDATA section, `--` inside a
//! comment, text other than whitespace between structural elements,
//! anything but whitespace and comments after the root, more than
//! [`MAX_CASES`] cases, and more than [`MAX_ATTRIBUTES`] attributes on one
//! element.
//!
//! **Layout**: where a case's file and name come from is decided in one
//! place, [`case_file`]. Node's built-in `junit` reporter writes
//! `classname="test"` and no `file` on every case (measured in a pod of the
//! pinned `node:22` image, part 3 of #13; ADR-058, D6), so such a case's
//! file is [`NO_FILE`], and the single-test rule of [`crate::verdict`]
//! takes it as the selected file's only where that is sound. vitest's
//! reporter (4.1.8, measured on Cal.diy in part 4) writes the test file,
//! relative to the project root, in `classname` and no `file`, so such a
//! case's file is its `classname`.

use std::fmt;

use boneli_app::{CaseOutcome, TestCase};

/// The most cases one report may hold, inclusive: about 16 times the
/// estimated 6,000 of the first replica (ADR-058, D6).
pub const MAX_CASES: usize = 100_000;

/// The deepest element nesting, inclusive; the root is depth 1.
pub const MAX_DEPTH: usize = 64;

/// The most attributes one element may carry, inclusive.
pub const MAX_ATTRIBUTES: usize = 64;

/// The workspace inside the pod: a case file under it is reported
/// relative to it.
pub const WORKSPACE_PREFIX: &str = "/workspace/";

/// Why a report was refused, and the byte offset into it where the reader
/// stopped (a byte-order mark counts).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JunitError {
    /// The byte offset.
    pub offset: usize,
    /// What was wrong there.
    pub reason: &'static str,
}

impl fmt::Display for JunitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at byte {}", self.reason, self.offset)
    }
}

impl std::error::Error for JunitError {}

/// The elements the reader knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `<testsuites>`, the usual root.
    Testsuites,
    /// `<testsuite>`, a root or nested in a suite.
    Testsuite,
    /// `<testcase>`.
    Testcase,
    /// `<failure>`: an assertion failed.
    Failure,
    /// `<error>`: the case ended with another error.
    Error,
    /// `<skipped>`: the case did not run.
    Skipped,
    /// `<system-out>` or `<system-err>`: output, text only.
    Output,
    /// `<properties>`.
    Properties,
    /// `<property>`, inside `<properties>`.
    Property,
}

impl Kind {
    /// The kind of an element named `name` inside `parent` (`None` for the
    /// root); `None` when it is not allowed there.
    fn child(parent: Option<Kind>, name: &str) -> Option<Kind> {
        let kind = match name {
            "testsuites" => Kind::Testsuites,
            "testsuite" => Kind::Testsuite,
            "testcase" => Kind::Testcase,
            "failure" => Kind::Failure,
            "error" => Kind::Error,
            "skipped" => Kind::Skipped,
            "system-out" | "system-err" => Kind::Output,
            "properties" => Kind::Properties,
            "property" => Kind::Property,
            _ => return None,
        };
        let allowed = match parent {
            None => matches!(kind, Kind::Testsuites | Kind::Testsuite),
            Some(Kind::Testsuites) => {
                matches!(kind, Kind::Testsuite | Kind::Testcase | Kind::Properties)
            }
            Some(Kind::Testsuite) => matches!(
                kind,
                Kind::Testsuite | Kind::Testcase | Kind::Properties | Kind::Output
            ),
            Some(Kind::Testcase) => matches!(
                kind,
                Kind::Failure | Kind::Error | Kind::Skipped | Kind::Output | Kind::Properties
            ),
            Some(Kind::Properties) => kind == Kind::Property,
            Some(Kind::Failure | Kind::Error | Kind::Skipped | Kind::Output | Kind::Property) => {
                false
            }
        };
        allowed.then_some(kind)
    }

    /// Whether text other than whitespace may stand in it.
    fn holds_text(self) -> bool {
        matches!(
            self,
            Kind::Failure | Kind::Error | Kind::Skipped | Kind::Output
        )
    }
}

/// The `classname` Node's built-in `junit` reporter writes on every case
/// (Node 22.23.5 of the pinned `node:22` image, measured in the pod of part
/// 3 of #13, and 22.22.2 on a host): a constant, not a file.
pub const NODE_CLASSNAME: &str = "test";

/// The file of a case whose report names none: Node's reporter writes no
/// `file` attribute and the constant [`NODE_CLASSNAME`] (ADR-058, D6).
pub const NO_FILE: &str = "";

/// The file of a case, from its attributes: `file` if present; else
/// [`NO_FILE`] for Node's constant `classname` [`NODE_CLASSNAME`]; else
/// `classname` (vitest's reporter, measured with vitest 4.1.8 in part 4
/// of #13). A leading
/// [`WORKSPACE_PREFIX`] is removed once. The one place that knows the
/// reporters' layout.
pub fn case_file(file: Option<String>, classname: Option<String>) -> Option<String> {
    let raw = match (file, classname) {
        (Some(file), _) => file,
        (None, Some(classname)) if classname == NODE_CLASSNAME => {
            return Some(String::from(NO_FILE));
        }
        (None, classname) => classname?,
    };
    Some(match raw.strip_prefix(WORKSPACE_PREFIX) {
        Some(rest) => String::from(rest),
        None => raw,
    })
}

/// A case being read.
#[derive(Debug, Default)]
struct Case {
    file: String,
    name: String,
    failed: bool,
    errored: bool,
    skipped: bool,
}

impl Case {
    /// Failure wins over error, error over skipped (ADR-058, D6).
    fn outcome(&self) -> CaseOutcome {
        if self.failed {
            CaseOutcome::Failed
        } else if self.errored {
            CaseOutcome::Errored
        } else if self.skipped {
            CaseOutcome::Skipped
        } else {
            CaseOutcome::Passed
        }
    }
}

struct Frame<'a> {
    kind: Kind,
    name: &'a str,
    /// A suite's `failures` plus `errors`, when it carries either.
    claimed: Option<u64>,
    /// The failed and errored cases read before this element opened.
    bad_before: u64,
}

struct Reader<'a> {
    text: &'a str,
    pos: usize,
    /// The byte-order mark's length, added to every reported offset.
    base: usize,
}

type Res<T> = Result<T, JunitError>;

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..)
}

fn name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b':'
}

fn name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'-' | b'.')
}

impl<'a> Reader<'a> {
    fn fail<T>(&self, reason: &'static str) -> Res<T> {
        Err(JunitError {
            offset: self.base + self.pos,
            reason,
        })
    }

    fn rest(&self) -> &'a str {
        self.text.get(self.pos..).unwrap_or("")
    }

    fn at(&self, literal: &str) -> bool {
        self.rest().starts_with(literal)
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.pos).copied()
    }

    fn skip_space(&mut self) -> bool {
        let start = self.pos;
        while self.peek().is_some_and(is_space) {
            self.pos += 1;
        }
        self.pos > start
    }

    fn expect(&mut self, literal: &str, reason: &'static str) -> Res<()> {
        if self.at(literal) {
            self.pos += literal.len();
            Ok(())
        } else {
            self.fail(reason)
        }
    }

    fn name(&mut self) -> Res<&'a str> {
        let start = self.pos;
        if !self.peek().is_some_and(name_start) {
            return self.fail("a name must start with an ASCII letter, _ or :");
        }
        while self.peek().is_some_and(name_byte) {
            self.pos += 1;
        }
        Ok(&self.text[start..self.pos])
    }

    /// A reference after `&`, appended to `out`.
    fn reference(&mut self, out: &mut String) -> Res<()> {
        self.expect("&", "a reference must start with &")?;
        let rest = self.rest();
        let Some(end) = rest.find(';').filter(|&e| e <= 10) else {
            return self.fail("a reference without ; within 10 bytes");
        };
        let body = &rest[..end];
        let c = match body {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "apos" => '\'',
            "quot" => '"',
            _ => {
                let number = if let Some(hex) = body.strip_prefix("#x") {
                    (!hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()))
                        .then(|| u32::from_str_radix(hex, 16).ok())
                        .flatten()
                } else if let Some(dec) = body.strip_prefix('#') {
                    (!dec.is_empty() && dec.bytes().all(|b| b.is_ascii_digit()))
                        .then(|| dec.parse::<u32>().ok())
                        .flatten()
                } else {
                    return self.fail("an entity other than the five XML predefines");
                };
                match number.and_then(char::from_u32).filter(|c| is_xml_char(*c)) {
                    Some(c) => c,
                    None => return self.fail("a character reference outside XML 1.0's characters"),
                }
            }
        };
        out.push(c);
        self.pos += end + 1;
        Ok(())
    }

    /// An attribute value after its quote, with references decoded and
    /// whitespace normalized as XML 1.0 requires.
    fn value(&mut self) -> Res<String> {
        let quote = match self.peek() {
            Some(q @ (b'"' | b'\'')) => q,
            _ => return self.fail("an attribute value must be quoted"),
        };
        self.pos += 1;
        let mut out = String::new();
        loop {
            match self.peek() {
                None => return self.fail("the input ends inside an attribute value"),
                Some(b) if b == quote => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(b'<') => return self.fail("< inside an attribute value"),
                Some(b'&') => self.reference(&mut out)?,
                Some(b'\r') => {
                    self.pos += if self.at("\r\n") { 2 } else { 1 };
                    out.push(' ');
                }
                Some(b'\n' | b'\t') => {
                    self.pos += 1;
                    out.push(' ');
                }
                Some(_) => {
                    let Some(c) = self.rest().chars().next() else {
                        return self.fail("the input ends inside an attribute value");
                    };
                    out.push(c);
                    self.pos += c.len_utf8();
                }
            }
        }
    }

    /// The attributes of a start tag, and whether it closes itself.
    fn attributes(&mut self) -> Res<(Vec<(&'a str, String)>, bool)> {
        let mut attributes: Vec<(&'a str, String)> = Vec::new();
        loop {
            let spaced = self.skip_space();
            if self.at("/>") {
                self.pos += 2;
                return Ok((attributes, true));
            }
            if self.at(">") {
                self.pos += 1;
                return Ok((attributes, false));
            }
            if self.peek().is_none() {
                return self.fail("the input ends inside a start tag");
            }
            if !spaced {
                return self.fail("attributes must be separated by whitespace");
            }
            let start = self.pos;
            let name = self.name()?;
            if attributes.iter().any(|(n, _)| *n == name) {
                self.pos = start;
                return self.fail("an attribute given twice");
            }
            if attributes.len() == MAX_ATTRIBUTES {
                self.pos = start;
                return self.fail("more attributes on one element than the bound");
            }
            self.skip_space();
            self.expect("=", "an attribute without =")?;
            self.skip_space();
            let value = self.value()?;
            attributes.push((name, value));
        }
    }

    /// The rest of a comment after `<!--`.
    fn comment(&mut self) -> Res<()> {
        let Some(end) = self.rest().find("--") else {
            return self.fail("the input ends inside a comment");
        };
        self.pos += end;
        if self.at("-->") {
            self.pos += 3;
            Ok(())
        } else {
            self.fail("-- inside a comment")
        }
    }

    /// The rest of a CDATA section after `<![CDATA[`.
    fn cdata(&mut self) -> Res<()> {
        match self.rest().find("]]>") {
            Some(end) => {
                self.pos += end + 3;
                Ok(())
            }
            None => self.fail("the input ends inside a CDATA section"),
        }
    }

    /// Text up to the next `<`, checked; whether it is all whitespace.
    fn text(&mut self) -> Res<bool> {
        let mut blank = true;
        let mut scratch = String::new();
        while let Some(b) = self.peek() {
            match b {
                b'<' => break,
                b'&' => {
                    blank = false;
                    scratch.clear();
                    self.reference(&mut scratch)?;
                }
                b']' if self.at("]]>") => return self.fail("]]> outside a CDATA section"),
                _ => {
                    if !is_space(b) {
                        blank = false;
                    }
                    self.pos += 1;
                }
            }
        }
        Ok(blank)
    }

    /// The XML declaration, if the document starts with one.
    fn declaration(&mut self) -> Res<()> {
        if !self.at("<?xml") || !self.rest()[5..].starts_with(|c: char| c.is_ascii_whitespace()) {
            return Ok(());
        }
        self.pos += 5;
        let mut seen: Vec<&str> = Vec::new();
        loop {
            let spaced = self.skip_space();
            if self.at("?>") {
                self.pos += 2;
                break;
            }
            if !spaced {
                return self.fail("declaration fields must be separated by whitespace");
            }
            let name = self.name()?;
            if seen.contains(&name) {
                return self.fail("a declaration field given twice");
            }
            self.skip_space();
            self.expect("=", "a declaration field without =")?;
            self.skip_space();
            let value = self.value()?;
            let ok = match name {
                "version" => seen.is_empty() && value == "1.0",
                "encoding" => seen == ["version"] && value.eq_ignore_ascii_case("utf-8"),
                "standalone" => {
                    seen.first() == Some(&"version") && (value == "yes" || value == "no")
                }
                _ => false,
            };
            if !ok {
                return self.fail("an XML declaration other than version 1.0 in UTF-8");
            }
            seen.push(name);
        }
        if seen.first() != Some(&"version") {
            return self.fail("an XML declaration without a version");
        }
        Ok(())
    }

    /// Markup that may stand outside the root: comments and whitespace.
    /// Returns whether the next byte starts an element.
    fn misc(&mut self) -> Res<bool> {
        loop {
            self.skip_space();
            if self.peek().is_none() {
                return Ok(false);
            }
            if self.at("<!--") {
                self.pos += 4;
                self.comment()?;
                continue;
            }
            if self.at("<!") {
                return self.fail("a document type or other declaration");
            }
            if self.at("<?") {
                return self.fail("a processing instruction");
            }
            if self.at("<") {
                return Ok(true);
            }
            return self.fail("text outside the root element");
        }
    }
}

/// The cases of a JUnit report, in document order, duplicates kept; an
/// error for anything it does not accept whole (see the module
/// documentation). `max_bytes` is inclusive and checked first.
pub fn read(bytes: &[u8], max_bytes: u64) -> Result<Vec<TestCase>, JunitError> {
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(JunitError {
            offset: 0,
            reason: "the report is larger than report_bytes",
        });
    }
    let bom = if bytes.starts_with(b"\xef\xbb\xbf") {
        3
    } else {
        0
    };
    let text = match std::str::from_utf8(&bytes[bom..]) {
        Ok(text) => text,
        Err(e) => {
            return Err(JunitError {
                offset: bom + e.valid_up_to(),
                reason: "the report is not UTF-8",
            });
        }
    };
    if let Some((at, _)) = text.char_indices().find(|(_, c)| !is_xml_char(*c)) {
        return Err(JunitError {
            offset: bom + at,
            reason: "a character outside XML 1.0's characters",
        });
    }
    let mut r = Reader {
        text,
        pos: 0,
        base: bom,
    };
    r.declaration()?;
    if !r.misc()? {
        return r.fail("the report has no root element");
    }
    let mut stack: Vec<Frame<'_>> = Vec::new();
    let mut cases: Vec<TestCase> = Vec::new();
    let mut case: Option<Case> = None;
    // The failed and errored cases read so far.
    let mut bad: u64 = 0;
    loop {
        if r.at("</") {
            let end = r.pos;
            r.pos += 2;
            let name = r.name()?;
            r.skip_space();
            r.expect(">", "an end tag must close with >")?;
            let Some(frame) = stack.pop() else {
                return r.fail("an end tag without a start tag");
            };
            if frame.name != name {
                return r.fail("an end tag that does not match its start tag");
            }
            if frame.kind == Kind::Testcase {
                finish(&r, &mut case, &mut cases, &mut bad)?;
            }
            if frame
                .claimed
                .is_some_and(|n| n > bad.saturating_sub(frame.bad_before))
            {
                r.pos = end;
                return r.fail(OUTSIDE_CASES);
            }
            if stack.is_empty() {
                break;
            }
        } else if r.at("<!--") {
            r.pos += 4;
            r.comment()?;
        } else if r.at("<![CDATA[") {
            if !stack.last().is_some_and(|f| f.kind.holds_text()) {
                return r.fail("a CDATA section outside a text element");
            }
            r.pos += 9;
            r.cdata()?;
        } else if r.at("<!") {
            return r.fail("a document type or other declaration");
        } else if r.at("<?") {
            return r.fail("a processing instruction");
        } else if r.at("<") {
            r.pos += 1;
            let start = r.pos;
            let name = r.name()?;
            if stack.len() == MAX_DEPTH {
                r.pos = start;
                return r.fail("elements nested deeper than the bound");
            }
            let Some(kind) = Kind::child(stack.last().map(|f| f.kind), name) else {
                r.pos = start;
                return r.fail("an element the reader does not know in this place");
            };
            let (attributes, closed) = r.attributes()?;
            let claimed = open(&r, kind, attributes, &mut case)?;
            if closed {
                if kind == Kind::Testcase {
                    finish(&r, &mut case, &mut cases, &mut bad)?;
                }
                if claimed.is_some_and(|n| n > 0) {
                    r.pos = start;
                    return r.fail(OUTSIDE_CASES);
                }
                if stack.is_empty() {
                    break;
                }
            } else {
                stack.push(Frame {
                    kind,
                    name,
                    claimed,
                    bad_before: bad,
                });
            }
        } else if r.peek().is_none() {
            return r.fail("the report ends inside an element");
        } else {
            let in_text = stack.last().is_some_and(|f| f.kind.holds_text());
            let start = r.pos;
            if !r.text()? && !in_text {
                r.pos = start;
                return r.fail("text between structural elements");
            }
        }
    }
    if r.misc()? {
        return r.fail("a second root element");
    }
    Ok(cases)
}

/// Why a report whose suite counts more failures and errors than it holds
/// is refused.
const OUTSIDE_CASES: &str = "a suite counts more failures and errors than its failed and \
                             errored cases: a failure or an error outside every case";

/// A suite count: ASCII decimal digits, at most 20, that fit a `u64`.
fn suite_count(r: &Reader<'_>, value: &str) -> Res<u64> {
    let digits =
        !value.is_empty() && value.len() <= 20 && value.bytes().all(|b| b.is_ascii_digit());
    match digits.then(|| value.parse::<u64>().ok()).flatten() {
        Some(n) => Ok(n),
        None => r.fail("a suite's failures or errors count that is not a decimal integer"),
    }
}

/// What an element's start does to the case being read; for a suite, its
/// `failures` plus `errors` when it carries either.
fn open(
    r: &Reader<'_>,
    kind: Kind,
    attributes: Vec<(&str, String)>,
    case: &mut Option<Case>,
) -> Res<Option<u64>> {
    match kind {
        Kind::Testsuites | Kind::Testsuite => {
            let mut claimed: Option<u64> = None;
            for (key, value) in attributes {
                if key == "failures" || key == "errors" {
                    let n = suite_count(r, &value)?;
                    claimed = Some(claimed.unwrap_or(0).saturating_add(n));
                }
            }
            return Ok(claimed);
        }
        Kind::Testcase => {
            let mut name = None;
            let mut file = None;
            let mut classname = None;
            for (key, value) in attributes {
                match key {
                    "name" => name = Some(value),
                    "file" => file = Some(value),
                    "classname" => classname = Some(value),
                    _ => {}
                }
            }
            let Some(name) = name else {
                return r.fail("a testcase without a name");
            };
            let Some(file) = case_file(file, classname) else {
                return r.fail("a testcase without a file or a classname");
            };
            *case = Some(Case {
                file,
                name,
                ..Case::default()
            });
        }
        Kind::Failure | Kind::Error | Kind::Skipped => {
            let Some(c) = case.as_mut() else {
                return r.fail("an outcome outside a testcase");
            };
            match kind {
                Kind::Failure => c.failed = true,
                Kind::Error => c.errored = true,
                _ => c.skipped = true,
            }
        }
        _ => {}
    }
    Ok(None)
}

/// Ends the case being read and counts it, in `bad` too when it failed or
/// errored.
fn finish(
    r: &Reader<'_>,
    case: &mut Option<Case>,
    cases: &mut Vec<TestCase>,
    bad: &mut u64,
) -> Res<()> {
    let Some(c) = case.take() else {
        return r.fail("a testcase end without its start");
    };
    if cases.len() == MAX_CASES {
        return r.fail("more cases than the bound");
    }
    let outcome = c.outcome();
    if matches!(outcome, CaseOutcome::Failed | CaseOutcome::Errored) {
        *bad = bad.saturating_add(1);
    }
    cases.push(TestCase {
        file: c.file,
        name: c.name,
        outcome,
    });
    Ok(())
}

/// A report in the shape of vitest's `junit` reporter, written by our own
/// code for tests: one `<testsuite>` per file, `classname` = the file.
#[cfg(test)]
pub(crate) fn write_vitest_shape(cases: &[TestCase]) -> String {
    let mut files: Vec<&str> = Vec::new();
    for c in cases {
        if !files.contains(&c.file.as_str()) {
            files.push(&c.file);
        }
    }
    let count =
        |of: &[&TestCase], outcome: CaseOutcome| of.iter().filter(|c| c.outcome == outcome).count();
    let all: Vec<&TestCase> = cases.iter().collect();
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n");
    out.push_str(&format!(
        "<testsuites name=\"vitest tests\" tests=\"{}\" failures=\"{}\" errors=\"{}\" \
         time=\"1.0\">\n",
        cases.len(),
        count(&all, CaseOutcome::Failed),
        count(&all, CaseOutcome::Errored)
    ));
    for file in files {
        let of: Vec<&TestCase> = cases.iter().filter(|c| c.file == file).collect();
        out.push_str(&format!(
            "    <testsuite name=\"{}\" timestamp=\"2026-12-03T00:00:00.000Z\" hostname=\"h\" \
             tests=\"{}\" failures=\"{}\" errors=\"{}\" skipped=\"{}\" time=\"0.1\">\n",
            escape(file),
            of.len(),
            count(&of, CaseOutcome::Failed),
            count(&of, CaseOutcome::Errored),
            count(&of, CaseOutcome::Skipped)
        ));
        for c in cases.iter().filter(|c| c.file == file) {
            out.push_str(&format!(
                "        <testcase classname=\"{}\" name=\"{}\" time=\"0.001\">\n",
                escape(&c.file),
                escape(&c.name)
            ));
            match c.outcome {
                CaseOutcome::Passed => {}
                CaseOutcome::Failed => out.push_str(
                    "            <failure message=\"expected 1 to be 2\" type=\"AssertionError\">\
                     \nAssertionError: expected 1 to be 2 &lt;x&gt;\n            </failure>\n",
                ),
                CaseOutcome::Errored => out.push_str(
                    "            <error message=\"boom\" type=\"Error\"><![CDATA[Error: boom <]]>\
                     </error>\n",
                ),
                CaseOutcome::Skipped => out.push_str("            <skipped/>\n"),
            }
            out.push_str("        </testcase>\n");
        }
        out.push_str("    </testsuite>\n");
    }
    out.push_str("</testsuites>");
    out
}

#[cfg(test)]
fn escape(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' => out.push_str("&#9;"),
            '\n' => out.push_str("&#10;"),
            '\r' => out.push_str("&#13;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOUND: u64 = 1 << 30;

    fn tc(file: &str, name: &str, outcome: CaseOutcome) -> TestCase {
        TestCase {
            file: String::from(file),
            name: String::from(name),
            outcome,
        }
    }

    fn read_str(text: &str) -> Result<Vec<TestCase>, JunitError> {
        read(text.as_bytes(), BOUND)
    }

    fn sample() -> Vec<TestCase> {
        vec![
            tc("src/a.test.ts", "adds", CaseOutcome::Passed),
            tc("src/a.test.ts", "a > b > nested", CaseOutcome::Failed),
            tc("src/b.test.ts", "errs", CaseOutcome::Errored),
            tc("src/b.test.ts", "todo", CaseOutcome::Skipped),
        ]
    }

    #[test]
    fn junit_round_trips() {
        let mut cases = sample();
        cases.push(tc(
            "src/c d.test.ts",
            "quotes \" ' & <tags> \t tab\nline ✓ 😀",
            CaseOutcome::Passed,
        ));
        let text = write_vitest_shape(&cases);
        assert_eq!(read_str(&text), Ok(cases));
    }

    #[test]
    fn junit_prefixes_never_panic() {
        let text = write_vitest_shape(&sample());
        let bytes = text.as_bytes();
        assert!(read(bytes, BOUND).is_ok());
        for end in 0..bytes.len() {
            assert!(read(&bytes[..end], BOUND).is_err(), "prefix of {end} bytes");
        }
        // Every single byte removed or changed to a structural byte also
        // ends in a result, not a panic.
        for k in 0..bytes.len() {
            let mut cut = bytes.to_vec();
            cut.remove(k);
            let _ = read(&cut, BOUND);
            for b in [b'<', b'>', b'&', b'"', b'/', 0xff] {
                let mut changed = bytes.to_vec();
                changed[k] = b;
                let _ = read(&changed, BOUND);
            }
        }
    }

    #[test]
    fn junit_root_forms() {
        let suites = "<testsuites><testsuite name=\"s\"><testcase classname=\"a.ts\" \
                      name=\"x\"/></testsuite></testsuites>";
        let suite = "<testsuite name=\"s\"><testcase classname=\"a.ts\" name=\"x\"/></testsuite>";
        let want = vec![tc("a.ts", "x", CaseOutcome::Passed)];
        assert_eq!(read_str(suites), Ok(want.clone()));
        assert_eq!(read_str(suite), Ok(want));
        assert_eq!(read_str("<testsuites/>"), Ok(vec![]));
        for bad in [
            "",
            "   ",
            "<testcase classname=\"a\" name=\"x\"/>",
            "<report/>",
            "<testsuites/><testsuites/>",
            "<testsuites></testsuites><x/>",
            "<testsuites></testsuites>text",
            "text<testsuites/>",
            "<testsuites><testsuite></testsuites></testsuite>",
            "<testsuites></testsuites >x",
        ] {
            assert!(read_str(bad).is_err(), "{bad:?}");
        }
        // Whitespace and comments around the root are fine.
        assert!(read_str("\n<!-- a -->\n<testsuites/>\n<!-- b -->\n").is_ok());
    }

    fn one(case_body: &str) -> Result<Vec<TestCase>, JunitError> {
        read_str(&format!(
            "<testsuite><testcase classname=\"a.ts\" name=\"x\">{case_body}</testcase></testsuite>"
        ))
    }

    fn outcome(case_body: &str) -> CaseOutcome {
        let cases = one(case_body).expect(case_body);
        assert_eq!(cases.len(), 1);
        cases[0].outcome
    }

    #[test]
    fn junit_outcome_precedence() {
        assert_eq!(outcome(""), CaseOutcome::Passed);
        assert_eq!(outcome("<failure/>"), CaseOutcome::Failed);
        assert_eq!(outcome("<error/>"), CaseOutcome::Errored);
        assert_eq!(outcome("<skipped/>"), CaseOutcome::Skipped);
        assert_eq!(outcome("<skipped/><failure/>"), CaseOutcome::Failed);
        assert_eq!(
            outcome("<failure>x</failure><skipped/>"),
            CaseOutcome::Failed
        );
        assert_eq!(outcome("<error/><failure/>"), CaseOutcome::Failed);
        assert_eq!(outcome("<skipped/><error/>"), CaseOutcome::Errored);
        assert_eq!(
            outcome("<system-out>log</system-out><system-err/>"),
            CaseOutcome::Passed
        );
        assert_eq!(
            outcome("<properties><property name=\"a\" value=\"b\"/></properties>"),
            CaseOutcome::Passed
        );
        // An element that could carry an outcome the reader does not know
        // is refused, not skipped.
        for unknown in [
            "<flakyFailure/>",
            "<rerunFailure/>",
            "<x:failure/>",
            "<Failure/>",
            "<failure><failure/></failure>",
            "<testcase classname=\"a\" name=\"y\"/>",
        ] {
            assert!(one(unknown).is_err(), "{unknown:?}");
        }
    }

    #[test]
    fn junit_testcase_attributes() {
        let read_case =
            |attrs: &str| read_str(&format!("<testsuite><testcase {attrs}/></testsuite>"));
        // `file` wins over `classname`, and the workspace prefix goes once.
        assert_eq!(
            read_case("classname=\"x\" file=\"/workspace/src/a.ts\" name=\"n\""),
            Ok(vec![tc("src/a.ts", "n", CaseOutcome::Passed)])
        );
        assert_eq!(
            read_case("classname=\"/workspace//workspace/a\" name=\"n\""),
            Ok(vec![tc("/workspace/a", "n", CaseOutcome::Passed)])
        );
        assert_eq!(
            read_case("classname=\"/other/a.ts\" name=\"n\" time=\"1\" line=\"3\""),
            Ok(vec![tc("/other/a.ts", "n", CaseOutcome::Passed)])
        );
        for bad in [
            "classname=\"a\"",
            "name=\"n\"",
            "name=\"n\" name=\"m\" classname=\"a\"",
            "name=\"n\"classname=\"a\"",
            "name=n classname=\"a\"",
            "name=\"a<b\" classname=\"a\"",
            "name=\"n\" classname=\"a",
        ] {
            assert!(read_case(bad).is_err(), "{bad:?}");
        }
        let many: String = (0..=MAX_ATTRIBUTES)
            .map(|k| format!(" a{k}=\"\""))
            .collect();
        assert!(read_case(&format!("name=\"n\" classname=\"c\"{many}")).is_err());
        let most: String = (0..MAX_ATTRIBUTES - 2)
            .map(|k| format!(" a{k}=\"\""))
            .collect();
        assert!(read_case(&format!("name=\"n\" classname=\"c\"{most}")).is_ok());
    }

    #[test]
    fn junit_keeps_duplicate_cases() {
        let text = "<testsuite>\
                    <testcase classname=\"a.ts\" name=\"x\"/>\
                    <testcase classname=\"a.ts\" name=\"x\"><failure/></testcase>\
                    <testcase classname=\"a.ts\" name=\"x\"/>\
                    </testsuite>";
        assert_eq!(
            read_str(text),
            Ok(vec![
                tc("a.ts", "x", CaseOutcome::Passed),
                tc("a.ts", "x", CaseOutcome::Failed),
                tc("a.ts", "x", CaseOutcome::Passed),
            ])
        );
    }

    #[test]
    fn single_case_report() {
        let text = "<testsuites><testsuite name=\"a.ts\"><testcase classname=\"a.ts\" \
                    name=\"only\"></testcase></testsuite></testsuites>";
        assert_eq!(
            read_str(text),
            Ok(vec![tc("a.ts", "only", CaseOutcome::Passed)])
        );
    }

    #[test]
    fn junit_entities() {
        let name_of = |raw: &str| {
            read_str(&format!(
                "<testsuite><testcase classname=\"a\" name=\"{raw}\"/></testsuite>"
            ))
            .map(|cases| cases[0].name.clone())
        };
        assert_eq!(
            name_of("&lt;&gt;&amp;&apos;&quot;&#65;&#x41;&#x1F600;&#9;").as_deref(),
            Ok("<>&'\"AA😀\t")
        );
        for bad in [
            "&#0;",
            "&#xD800;",
            "&#xDFFF;",
            "&#x110000;",
            "&#xFFFE;",
            "&#x1;",
            "&#99999999999;",
            "&foo;",
            "&amp",
            "&#;",
            "&#x;",
            "&#-1;",
            "&#x+1;",
            "&LT;",
            "& lt;",
            "&",
        ] {
            assert!(name_of(bad).is_err(), "{bad:?}");
        }
        // References in text are checked too, though the text is dropped.
        assert!(one("<failure>&#65;&lt;</failure>").is_ok());
        assert!(one("<failure>&nbsp;</failure>").is_err());
    }

    #[test]
    fn junit_refuses_doctype() {
        for bad in [
            "<!DOCTYPE testsuites><testsuites/>",
            "<!DOCTYPE testsuites [<!ENTITY x \"y\">]><testsuites/>",
            "<?xml version=\"1.0\"?><!DOCTYPE t SYSTEM \"file:///etc/passwd\"><testsuites/>",
            "<testsuites><!ENTITY x \"y\"></testsuites>",
            "<testsuites><?php x ?></testsuites>",
            "<?xml-stylesheet href=\"x\"?><testsuites/>",
            "<testsuites/><?x?>",
            "<testsuites/><!DOCTYPE x>",
        ] {
            assert!(read_str(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn junit_declaration() {
        for good in [
            "<?xml version=\"1.0\"?><testsuites/>",
            "<?xml version='1.0' encoding='utf-8'?><testsuites/>",
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\" ?>\n<testsuites/>",
            "<?xml version=\"1.0\" standalone=\"no\"?><testsuites/>",
        ] {
            assert!(read_str(good).is_ok(), "{good:?}");
        }
        for bad in [
            "<?xml version=\"1.1\"?><testsuites/>",
            "<?xml encoding=\"UTF-8\"?><testsuites/>",
            "<?xml version=\"1.0\" encoding=\"UTF-16\"?><testsuites/>",
            "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><testsuites/>",
            "<?xml version=\"1.0\" version=\"1.0\"?><testsuites/>",
            "<?xml version=\"1.0\" foo=\"bar\"?><testsuites/>",
            "<?xml version=\"1.0\"encoding=\"UTF-8\"?><testsuites/>",
            " <?xml version=\"1.0\"?><testsuites/>",
            "<?xml version=\"1.0\"",
        ] {
            assert!(read_str(bad).is_err(), "{bad:?}");
        }
    }

    fn nested(depth: usize) -> String {
        // The root is one level, each nested suite another.
        let mut text = String::from("<testsuites>");
        for _ in 1..depth {
            text.push_str("<testsuite>");
        }
        for _ in 1..depth {
            text.push_str("</testsuite>");
        }
        text.push_str("</testsuites>");
        text
    }

    #[test]
    fn junit_depth_bound() {
        assert_eq!(read_str(&nested(MAX_DEPTH)), Ok(vec![]));
        let err = read_str(&nested(MAX_DEPTH + 1)).expect_err("too deep");
        assert_eq!(err.reason, "elements nested deeper than the bound");
        // A case at the deepest level counts.
        let mut deep = String::from("<testsuites>");
        for _ in 2..MAX_DEPTH {
            deep.push_str("<testsuite>");
        }
        deep.push_str("<testcase classname=\"a\" name=\"x\"/>");
        for _ in 2..MAX_DEPTH {
            deep.push_str("</testsuite>");
        }
        deep.push_str("</testsuites>");
        assert_eq!(read_str(&deep).map(|c| c.len()), Ok(1));
    }

    fn cases_report(n: usize) -> String {
        let mut text = String::with_capacity(n * 40 + 40);
        text.push_str("<testsuites><testsuite>");
        for k in 0..n {
            text.push_str(&format!("<testcase classname=\"a\" name=\"{k}\"/>"));
        }
        text.push_str("</testsuite></testsuites>");
        text
    }

    #[test]
    fn junit_case_bound() {
        assert_eq!(
            read_str(&cases_report(MAX_CASES)).map(|c| c.len()),
            Ok(MAX_CASES)
        );
        let err = read_str(&cases_report(MAX_CASES + 1)).expect_err("too many");
        assert_eq!(err.reason, "more cases than the bound");
    }

    #[test]
    fn junit_size_bound() {
        let text = "<testsuites/>";
        let n = u64::try_from(text.len()).expect("small");
        assert!(read(text.as_bytes(), n).is_ok());
        let err = read(text.as_bytes(), n - 1).expect_err("one byte over");
        assert_eq!(err.reason, "the report is larger than report_bytes");
    }

    #[test]
    fn junit_encoding() {
        let mut bom = b"\xef\xbb\xbf".to_vec();
        bom.extend_from_slice(b"<testsuites/>");
        assert!(read(&bom, BOUND).is_ok());
        let err = read(b"<testsuites>\xff</testsuites>", BOUND).expect_err("not UTF-8");
        assert_eq!(err.offset, 12);
        for bad in [
            &b"\xff\xfe<\0t\0"[..],
            b"\xef\xbb<testsuites/>",
            b"\xef\xbb\xbf\xef\xbb\xbf<testsuites/>",
            b"<testsuites>\x01</testsuites>",
            b"<testsuites>\x00</testsuites>",
            b"<testsuites name=\"\x1b[31m\"/>",
            "<testsuites>\u{fffe}</testsuites>".as_bytes(),
        ] {
            assert!(read(bad, BOUND).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn junit_cdata_and_comments() {
        assert_eq!(
            one("<failure><![CDATA[a <b> ]] ]> & ]]><!-- c --></failure>").map(|c| c.len()),
            Ok(1)
        );
        assert!(one("<!-- in a case --><failure/>").is_ok());
        for bad in [
            "<failure><![CDATA[never ends</failure>",
            "<failure>a ]]> b</failure>",
            "<![CDATA[x]]>",
            "<!-- a -- b -->",
            "<!-- a --->",
            "<!-- never ends",
            "<failure><![cdata[x]]></failure>",
        ] {
            assert!(one(bad).is_err(), "{bad:?}");
        }
        assert!(read_str("<testsuites><![CDATA[x]]></testsuites>").is_err());
    }

    #[test]
    fn junit_attribute_quotes() {
        let text = "<testsuite name='s'><testcase classname='a.ts' name=\"it's\"/>\
                    <testcase classname=\"b.ts\" name='say \"hi\"'/>\
                    <testcase classname = 'c.ts'\n\tname\n=\n'multi\r\nline\ttab'/></testsuite>";
        assert_eq!(
            read_str(text),
            Ok(vec![
                tc("a.ts", "it's", CaseOutcome::Passed),
                tc("b.ts", "say \"hi\"", CaseOutcome::Passed),
                tc("c.ts", "multi line tab", CaseOutcome::Passed),
            ])
        );
        assert!(read_str("<testsuite name='s\"/>").is_err());
        assert!(read_str("<testsuite name=\"s'/>").is_err());
    }

    #[test]
    fn junit_text_rules() {
        assert!(read_str("<testsuites> \n\t<testsuite>\r\n</testsuite> </testsuites>").is_ok());
        for bad in [
            "<testsuites>x</testsuites>",
            "<testsuites><testsuite>x</testsuite></testsuites>",
            "<testsuites><testsuite><testcase classname=\"a\" name=\"x\">text</testcase></testsuite></testsuites>",
            "<testsuites>&amp;</testsuites>",
            "<testsuites></testsuitesx>",
            "<testsuites></ testsuites>",
            "<testsuites><1a/></testsuites>",
            "<testsuites><-a/></testsuites>",
        ] {
            assert!(read_str(bad).is_err(), "{bad:?}");
        }
        assert!(one("<system-out>any text &amp; more</system-out>").is_ok());
    }

    /// The shape vitest's `junit` reporter writes, as our own text: the
    /// XML declaration, `<testsuites>`, one `<testsuite>` per file and the
    /// file in `classname`, as measured with vitest 4.1.8 (part 4 of #13,
    /// [`junit_vitest_measured`]).
    #[test]
    fn junit_vitest_shape() {
        let text = "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n\
<testsuites name=\"vitest tests\" tests=\"3\" failures=\"1\" errors=\"0\" time=\"0.52\">\n\
    <testsuite name=\"packages/lib/a.test.ts\" timestamp=\"2026-12-03T10:00:00.000Z\" hostname=\"pod\" tests=\"3\" failures=\"1\" errors=\"0\" skipped=\"1\" time=\"0.01\">\n\
        <testcase classname=\"packages/lib/a.test.ts\" name=\"dates &gt; adds a day\" time=\"0.002\">\n\
        </testcase>\n\
        <testcase classname=\"packages/lib/a.test.ts\" name=\"dates &gt; leap year\" time=\"0.003\">\n\
            <failure message=\"expected 28 to be 29\" type=\"AssertionError\">\n\
AssertionError: expected 28 to be 29\n\
 ❯ packages/lib/a.test.ts:12:5\n\
            </failure>\n\
        </testcase>\n\
        <testcase classname=\"packages/lib/a.test.ts\" name=\"dates &gt; todo\" time=\"0\">\n\
            <skipped/>\n\
        </testcase>\n\
    </testsuite>\n\
</testsuites>\n";
        let f = "packages/lib/a.test.ts";
        assert_eq!(
            read_str(text),
            Ok(vec![
                tc(f, "dates > adds a day", CaseOutcome::Passed),
                tc(f, "dates > leap year", CaseOutcome::Failed),
                tc(f, "dates > todo", CaseOutcome::Skipped),
            ])
        );
    }

    /// vitest 4.1.8's report in a pod (part 4 of #13, Cal.diy), cut to
    /// test names and structure: `classname` relative to the project root,
    /// no `file`, describe blocks joined by ` > ` in `name`, `<skipped/>`
    /// for a case the run left out, `<system-out>` inside a case. The
    /// second report is the inconsistent shape the same vitest wrote for a
    /// suite under `--no-isolate` with unhandled errors in the run: two
    /// cases counted in `failures`, neither holding a `<failure>`.
    #[test]
    fn junit_vitest_measured() {
        let head = "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n\
<testsuites name=\"vitest tests\" tests=\"3\" failures=\"0\" errors=\"0\" time=\"0.77\">\n\
    <testsuite name=\"packages/lib/slugify.test.ts\" timestamp=\"2026-12-04T07:17:45.111Z\" hostname=\"app\" tests=\"3\" failures=\"0\" errors=\"0\" skipped=\"1\" time=\"0.07\">\n\
        <testcase classname=\"packages/lib/slugify.test.ts\" name=\"slugify &gt; should remove unicode\" time=\"0\">\n\
            <skipped/>\n\
        </testcase>\n\
        <testcase classname=\"packages/lib/slugify.test.ts\" name=\"slugify &gt; nested &gt; keeps dashes\" time=\"0.002\">\n\
            <system-out>\n\
a line\n\
            </system-out>\n\
        </testcase>\n\
        <testcase classname=\"packages/lib/slugify.test.ts\" name=\"top level\" time=\"0.001\">\n\
        </testcase>\n\
    </testsuite>\n\
</testsuites>\n";
        let f = "packages/lib/slugify.test.ts";
        assert_eq!(
            read_str(head),
            Ok(vec![
                tc(f, "slugify > should remove unicode", CaseOutcome::Skipped),
                tc(f, "slugify > nested > keeps dashes", CaseOutcome::Passed),
                tc(f, "top level", CaseOutcome::Passed),
            ])
        );
        let inconsistent = "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n\
<testsuites name=\"vitest tests\" tests=\"2\" failures=\"2\" errors=\"0\" time=\"0.1\">\n\
    <testsuite name=\"packages/app-store/office365calendar/lib/__tests__/CalendarService.test.ts\" timestamp=\"2026-12-04T07:29:24.918Z\" hostname=\"app\" tests=\"2\" failures=\"2\" errors=\"0\" skipped=\"0\" time=\"0.10\">\n\
        <testcase classname=\"packages/app-store/office365calendar/lib/__tests__/CalendarService.test.ts\" name=\"Office365CalendarService &gt; getAvailabilityWithTitles returns the busy events with their titles\" time=\"0.09\">\n\
        </testcase>\n\
        <testcase classname=\"packages/app-store/office365calendar/lib/__tests__/CalendarService.test.ts\" name=\"Office365CalendarService &gt; getAvailability doesn&apos;t ask Microsoft for the titles\" time=\"0.01\">\n\
        </testcase>\n\
    </testsuite>\n\
</testsuites>\n";
        let err = read_str(inconsistent).expect_err("refused");
        assert!(err.to_string().contains("outside every case"), "{err}");
    }

    /// The shape Node's built-in `junit` reporter writes, as our own text
    /// in the layout measured in a pod of the pinned `node:22` image (part
    /// 3 of #13) and with Node 22.22.2 on a host: suites nested per
    /// `describe`, tests outside any `describe` directly under the root,
    /// `classname="test"` and no `file` on every case, so every file is
    /// [`NO_FILE`]; a skipped case carries `<skipped type="skipped"
    /// message="true"/>`. A `file` attribute, should a later Node write
    /// one, still wins.
    #[test]
    fn junit_node_test_shape() {
        let text = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
<testsuites>\n\
\t<testcase name=\"top level\" time=\"0.006433\" classname=\"test\"/>\n\
\t<testsuite name=\"outer\" time=\"0.003066\" disabled=\"0\" errors=\"0\" tests=\"2\" failures=\"1\" skipped=\"0\" hostname=\"pod\">\n\
\t\t<testsuite name=\"inner group\" time=\"0.001263\" disabled=\"0\" errors=\"0\" tests=\"1\" failures=\"0\" skipped=\"0\" hostname=\"pod\">\n\
\t\t\t<testcase name=\"deep case\" time=\"0.000793\" classname=\"test\"/>\n\
\t\t</testsuite>\n\
\t\t<testcase name=\"reads\" time=\"0.001\" classname=\"test\" failure=\"boom\">\n\
\t\t\t<failure type=\"testCodeFailure\" message=\"boom\">\n\
Error: boom\n\
    at TestContext.&lt;anonymous&gt; (/workspace/test/db.test.js:9:11)\n\
\t\t\t</failure>\n\
\t\t</testcase>\n\
\t</testsuite>\n\
\t<testcase name=\"skipped one\" time=\"0.000659\" classname=\"test\">\n\
\t\t<skipped type=\"skipped\" message=\"true\"/>\n\
\t</testcase>\n\
\t<testcase name=\"later\" time=\"0.001\" classname=\"test\" file=\"/workspace/test/later.test.js\"/>\n\
\t<!-- tests 5 -->\n\
\t<!-- suites 2 -->\n\
\t<!-- duration_ms 454.241948 -->\n\
</testsuites>\n";
        assert_eq!(
            read_str(text),
            Ok(vec![
                tc(NO_FILE, "top level", CaseOutcome::Passed),
                tc(NO_FILE, "deep case", CaseOutcome::Passed),
                tc(NO_FILE, "reads", CaseOutcome::Failed),
                tc(NO_FILE, "skipped one", CaseOutcome::Skipped),
                tc("test/later.test.js", "later", CaseOutcome::Passed),
            ])
        );
        // Only the exact constant has no file: another classname is one.
        assert_eq!(
            read_str("<testsuites><testcase name=\"n\" classname=\"tests\"/></testsuites>"),
            Ok(vec![tc("tests", "n", CaseOutcome::Passed)])
        );
    }

    /// A suite that counts more failures and errors than its failed and
    /// errored cases saw one outside them: refused, never read as the
    /// cases alone (review of #13 part 2, finding 2).
    #[test]
    fn junit_suite_counts() {
        let fail = "<testcase classname=\"a.ts\" name=\"f\"><failure/></testcase>";
        let err = "<testcase classname=\"a.ts\" name=\"e\"><error/></testcase>";
        let pass = "<testcase classname=\"a.ts\" name=\"p\"/>";
        let suite = |attrs: &str, body: &str| format!("<testsuite {attrs}>{body}</testsuite>");
        let outside = |text: &str| {
            let got = read_str(text);
            assert!(
                matches!(got, Err(JunitError { reason, .. }) if reason == OUTSIDE_CASES),
                "{text}: {got:?}"
            );
        };
        // More than the cases show, on a suite or on the root.
        outside(&suite("failures=\"2\"", &format!("{fail}{pass}")));
        outside(&suite("errors=\"1\"", pass));
        outside(&suite("failures=\"1\" errors=\"1\"", fail));
        outside(&format!(
            "<testsuites failures=\"2\">{}{}</testsuites>",
            suite("failures=\"1\"", fail),
            suite("failures=\"0\"", pass)
        ));
        outside("<testsuites><testsuite errors=\"1\"/></testsuites>");
        outside("<testsuite failures=\"1\"/>");
        // A nested suite's failure counts for its parents too.
        let nested = format!(
            "<testsuites failures=\"1\">{}</testsuites>",
            suite(
                "failures=\"1\"",
                &suite("failures=\"1\"", &format!("{fail}{pass}"))
            )
        );
        assert_eq!(read_str(&nested).map(|c| c.len()), Ok(2));
        // Failures and errors are compared as one sum: a reporter may count
        // an errored case as a failure.
        assert!(
            read_str(&suite(
                "failures=\"2\" errors=\"0\"",
                &format!("{fail}{err}")
            ))
            .is_ok()
        );
        assert!(read_str(&suite("failures=\"1\"", err)).is_ok());
        // Fewer hides nothing, and `tests` is not read.
        assert!(read_str(&suite("failures=\"0\" errors=\"0\"", fail)).is_ok());
        assert!(read_str(&suite("tests=\"99\" failures=\"1\"", fail)).is_ok());
        assert!(read_str("<testsuite failures=\"0\" errors=\"0\"/>").is_ok());
        // A count that is not a decimal integer is refused.
        for bad in [
            "",
            "x",
            "-1",
            "+1",
            "1.0",
            " 1",
            "0x1",
            "18446744073709551616",
        ] {
            let got = read_str(&suite(&format!("failures=\"{bad}\""), pass));
            assert!(
                matches!(got, Err(JunitError { reason, .. }) if reason.contains("decimal integer")),
                "{bad:?}: {got:?}"
            );
        }
        assert!(read_str(&suite("failures=\"00\"", pass)).is_ok());
    }
}
