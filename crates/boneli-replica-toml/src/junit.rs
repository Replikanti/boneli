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
//! **Failures**: every `<failure>` and `<error>` of a case reaches the port
//! as a [`CaseFailure`], with its `type` and `message` attributes and its
//! text (references resolved, CDATA as written, line ends read as `\n`),
//! in report order. The reader judges none of it; the verifier tells an
//! assertion from another error by it (#17, ADR-065 D6).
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

use boneli_app::{CaseFailure, CaseOutcome, FailureKind, TestCase};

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
    /// `<failure>`: the case failed (vitest 4 and Node write every error
    /// inside a case as one; its `type` and text say which).
    Failure,
    /// `<error>`: the case ended with an error.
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
    failures: Vec<CaseFailure>,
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

    /// The rest of a CDATA section after `<![CDATA[`, its content appended
    /// to `sink` if there is one.
    fn cdata(&mut self, sink: Option<&mut String>) -> Res<()> {
        match self.rest().find("]]>") {
            Some(end) => {
                if let Some(sink) = sink {
                    push_text(sink, &self.rest()[..end]);
                }
                self.pos += end + 3;
                Ok(())
            }
            None => self.fail("the input ends inside a CDATA section"),
        }
    }

    /// Text up to the next `<`, checked, and appended to `sink` with its
    /// references resolved if there is one; whether it is all whitespace.
    fn text(&mut self, mut sink: Option<&mut String>) -> Res<bool> {
        let mut blank = true;
        let mut scratch = String::new();
        let mut from = self.pos;
        while let Some(b) = self.peek() {
            match b {
                b'<' => break,
                b'&' => {
                    blank = false;
                    if let Some(sink) = sink.as_deref_mut() {
                        push_text(sink, &self.text[from..self.pos]);
                    }
                    scratch.clear();
                    self.reference(&mut scratch)?;
                    if let Some(sink) = sink.as_deref_mut() {
                        sink.push_str(&scratch);
                    }
                    from = self.pos;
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
        if let Some(sink) = sink {
            push_text(sink, &self.text[from..self.pos]);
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
            r.cdata(failure_text(&stack, &mut case))?;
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
            if !r.text(failure_text(&stack, &mut case))? && !in_text {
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

/// Appends raw text to `sink` with XML 1.0's line-end rule: `\r\n` and a
/// lone `\r` read as `\n`.
fn push_text(sink: &mut String, raw: &str) {
    let mut rest = raw;
    while let Some(at) = rest.find('\r') {
        sink.push_str(&rest[..at]);
        sink.push('\n');
        rest = rest[at + 1..].strip_prefix('\n').unwrap_or(&rest[at + 1..]);
    }
    sink.push_str(rest);
}

/// The text of the failure or error being read, if the innermost open
/// element is one.
fn failure_text<'c>(stack: &[Frame<'_>], case: &'c mut Option<Case>) -> Option<&'c mut String> {
    if !stack
        .last()
        .is_some_and(|f| matches!(f.kind, Kind::Failure | Kind::Error))
    {
        return None;
    }
    case.as_mut()
        .and_then(|c| c.failures.last_mut())
        .map(|f| &mut f.text)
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
            let kind = match kind {
                Kind::Failure => {
                    c.failed = true;
                    FailureKind::Failure
                }
                Kind::Error => {
                    c.errored = true;
                    FailureKind::Error
                }
                _ => {
                    c.skipped = true;
                    return Ok(None);
                }
            };
            let mut failure = CaseFailure {
                kind,
                type_name: None,
                message: None,
                text: String::new(),
            };
            for (key, value) in attributes {
                match key {
                    "type" => failure.type_name = Some(value),
                    "message" => failure.message = Some(value),
                    _ => {}
                }
            }
            c.failures.push(failure);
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
        failures: c.failures,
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
            if c.outcome == CaseOutcome::Skipped {
                out.push_str("            <skipped/>\n");
            }
            for f in &c.failures {
                let element = match f.kind {
                    FailureKind::Failure => "failure",
                    FailureKind::Error => "error",
                };
                out.push_str(&format!("            <{element}"));
                if let Some(message) = &f.message {
                    out.push_str(&format!(" message=\"{}\"", escape(message)));
                }
                if let Some(type_name) = &f.type_name {
                    out.push_str(&format!(" type=\"{}\"", escape(type_name)));
                }
                // vitest writes the text raw; a CDATA section stands for
                // reporters that wrap it in one.
                match f.kind {
                    FailureKind::Failure => {
                        out.push_str(&format!(">{}</{element}>\n", escape_text(&f.text)));
                    }
                    FailureKind::Error => {
                        out.push_str(&format!("><![CDATA[{}]]></{element}>\n", f.text));
                    }
                }
            }
            out.push_str("        </testcase>\n");
        }
        out.push_str("    </testsuite>\n");
    }
    out.push_str("</testsuites>");
    out
}

/// A report in the layout of Node 22's built-in `junit` reporter, written
/// by our own code for tests: every case directly under the root with
/// `classname="test"` and no `file` (ADR-058, D6), so every file reads as
/// [`NO_FILE`]; a failed case carries Node's `testCodeFailure`.
#[cfg(test)]
pub(crate) fn write_node_shape(cases: &[TestCase]) -> String {
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<testsuites>\n");
    for c in cases {
        let body = match c.outcome {
            CaseOutcome::Passed => "",
            CaseOutcome::Failed => {
                "<failure type=\"testCodeFailure\" message=\"test failed\">test failed</failure>"
            }
            CaseOutcome::Errored => "<error message=\"boom\">boom</error>",
            CaseOutcome::Skipped => "<skipped type=\"skipped\" message=\"true\"/>",
        };
        out.push_str(&format!(
            "\t<testcase name=\"{}\" time=\"0.1\" classname=\"{NODE_CLASSNAME}\">{body}</testcase>\n",
            escape(&c.name)
        ));
    }
    out.push_str("</testsuites>\n");
    out
}

/// Text content escaped: `<` and `&`, and `>` so that no `]]>` stands in
/// it; line breaks and tabs stay raw.
#[cfg(test)]
fn escape_text(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The failures a test case of `outcome` carries in this crate's tests: a
/// vitest assertion for a failed case, a vitest error for an errored one,
/// none otherwise. The error's text has `<`, which [`write_vitest_shape`]
/// writes in a CDATA section.
#[cfg(test)]
pub(crate) fn failures_for(outcome: CaseOutcome) -> Vec<CaseFailure> {
    let one = |kind, type_name: &str, message: &str, text: &str| CaseFailure {
        kind,
        type_name: Some(String::from(type_name)),
        message: Some(String::from(message)),
        text: String::from(text),
    };
    match outcome {
        CaseOutcome::Failed => vec![one(
            FailureKind::Failure,
            "AssertionError",
            "expected 1 to be 2",
            "\nAssertionError: expected 1 to be 2 <x>\n",
        )],
        CaseOutcome::Errored => vec![one(FailureKind::Error, "Error", "boom", "Error: boom <")],
        CaseOutcome::Passed | CaseOutcome::Skipped => Vec::new(),
    }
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
            failures: failures_for(outcome),
        }
    }

    /// A failed case with the one `<failure>` the report wrote for it.
    fn failed(
        file: &str,
        name: &str,
        type_name: Option<&str>,
        message: Option<&str>,
        text: &str,
    ) -> TestCase {
        TestCase {
            failures: vec![CaseFailure {
                kind: FailureKind::Failure,
                type_name: type_name.map(String::from),
                message: message.map(String::from),
                text: String::from(text),
            }],
            ..tc(file, name, CaseOutcome::Failed)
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

    /// Every `<failure>` and `<error>` of a case reaches the port with its
    /// `type`, its `message` and its text, so the verifier can tell an
    /// assertion from another error (ADR-065, D6): vitest 4 and Node write
    /// both as a `<failure>`.
    #[test]
    fn junit_carries_failures() {
        let failures = |case_body: &str| {
            let cases = one(case_body).expect(case_body);
            assert_eq!(cases.len(), 1);
            cases[0].failures.clone()
        };
        let f = |kind, type_name: Option<&str>, message: Option<&str>, text: &str| CaseFailure {
            kind,
            type_name: type_name.map(String::from),
            message: message.map(String::from),
            text: String::from(text),
        };
        use FailureKind::{Error, Failure};
        assert_eq!(failures(""), vec![]);
        assert_eq!(failures("<skipped/>"), vec![]);
        assert_eq!(
            failures("<skipped type=\"todo\" message=\"true\"/>"),
            vec![]
        );
        assert_eq!(failures("<failure/>"), vec![f(Failure, None, None, "")]);
        assert_eq!(failures("<error/>"), vec![f(Error, None, None, "")]);
        // References resolved, CDATA taken as written, `\r\n` and a lone
        // `\r` read as `\n`, as XML 1.0 reads them; other attributes left.
        assert_eq!(
            failures(
                "<failure type=\"T&amp;\" message=\"a&#10;b\" x=\"y\">l1\r\nl2\r&lt;\
                 <![CDATA[<raw>\r\n]]>&#13;end</failure>"
            ),
            vec![f(
                Failure,
                Some("T&"),
                Some("a\nb"),
                "l1\nl2\n<<raw>\n\rend"
            )]
        );
        // Every one, in report order, beside a skip and output.
        assert_eq!(
            failures(
                "<system-out>log</system-out><failure type=\"A\">a</failure><skipped/>\
                 <error type=\"B\"><![CDATA[b]]></error><system-err>err</system-err>"
            ),
            vec![
                f(Failure, Some("A"), None, "a"),
                f(Error, Some("B"), None, "b")
            ]
        );
    }

    /// The failures of real reports, cut to a few cases each (ADR-065,
    /// D6): vitest 4.1.12 (4.1.8 writes the same) and Node 24.23.0; paths
    /// rewritten to the pod's workspace.
    #[test]
    fn junit_carries_real_failures() {
        let vitest = "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>
<testsuites name=\"vitest tests\" tests=\"3\" failures=\"3\" errors=\"0\" time=\"0.35\">
    <testsuite name=\"test/a.test.ts\" timestamp=\"2026-12-09T09:25:10.242Z\" hostname=\"h\" tests=\"3\" failures=\"3\" errors=\"0\" skipped=\"0\" time=\"0.35\">
        <testcase classname=\"test/a.test.ts\" name=\"missing export\" time=\"0.000609278\">
            <failure message=\"parseDate2 is not a function\" type=\"TypeError\">
TypeError: parseDate2 is not a function
 \u{276f} test/a.test.ts:11:32
            </failure>
        </testcase>
        <testcase classname=\"test/a.test.ts\" name=\"timeout\" time=\"0.305852668\">
            <failure message=\"Test timed out in 300ms.
If this is a long-running test, pass a timeout value as the last argument or configure it globally with &quot;testTimeout&quot;.\" type=\"Error\">
Error: Test timed out in 300ms.
If this is a long-running test, pass a timeout value as the last argument or configure it globally with &quot;testTimeout&quot;.
 \u{276f} test/a.test.ts:13:1
            </failure>
        </testcase>
        <testcase classname=\"test/a.test.ts\" name=\"throws string\" time=\"0.000275128\">
            <failure message=\"str\">
Unknown Error: str
            </failure>
        </testcase>
    </testsuite>
</testsuites>
";
        let cases = read_str(vitest).expect("vitest");
        let got: Vec<(Option<&str>, Option<&str>, &str)> = cases
            .iter()
            .map(|c| {
                assert_eq!(c.outcome, CaseOutcome::Failed);
                assert_eq!(c.failures.len(), 1);
                let f = &c.failures[0];
                assert_eq!(f.kind, FailureKind::Failure);
                (
                    f.type_name.as_deref(),
                    f.message.as_deref(),
                    f.text.as_str(),
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                (
                    Some("TypeError"),
                    Some("parseDate2 is not a function"),
                    "\nTypeError: parseDate2 is not a function\n \u{276f} test/a.test.ts:11:32\n            "
                ),
                (
                    Some("Error"),
                    // A line break in an attribute reads as a space.
                    Some(
                        "Test timed out in 300ms. If this is a long-running test, pass a \
                         timeout value as the last argument or configure it globally with \
                         \"testTimeout\"."
                    ),
                    "\nError: Test timed out in 300ms.\nIf this is a long-running test, pass a \
                     timeout value as the last argument or configure it globally with \
                     \"testTimeout\".\n \u{276f} test/a.test.ts:13:1\n            "
                ),
                (None, Some("str"), "\nUnknown Error: str\n            "),
            ]
        );
        let node = "<?xml version=\"1.0\" encoding=\"utf-8\"?>
<testsuites>
\t<testcase name=\"assert fails\" time=\"0.002321\" classname=\"test\" file=\"/workspace/t.test.mjs\" failure=\"Expected values to be strictly equal:&#10;&#10;1 !== 2&#10;\">
\t\t<failure type=\"testCodeFailure\" message=\"Expected values to be strictly equal:&#10;&#10;1 !== 2&#10;\">
[Error [ERR_TEST_FAILURE]: Expected values to be strictly equal:

1 !== 2
] {
  code: 'ERR_TEST_FAILURE',
  failureType: 'testCodeFailure',
  cause: AssertionError [ERR_ASSERTION]: Expected values to be strictly equal:
  
  1 !== 2
  
      at TestContext.&lt;anonymous> (file:///workspace/t.test.mjs:4:37) {
    generatedMessage: true,
    code: 'ERR_ASSERTION',
    actual: 1,
    expected: 2,
    operator: 'strictEqual',
    diff: 'simple'
  }
}
\t\t</failure>
\t</testcase>
\t<testcase name=\"timeout\" time=\"0.201663\" classname=\"test\" file=\"/workspace/t.test.mjs\" failure=\"test timed out after 200ms\">
\t\t<failure type=\"testTimeoutFailure\" message=\"test timed out after 200ms\">
[Error [ERR_TEST_FAILURE]: test timed out after 200ms] { code: 'ERR_TEST_FAILURE', failureType: 'testTimeoutFailure', cause: 'test timed out after 200ms' }
\t\t</failure>
\t</testcase>
\t<testsuite name=\"hooked\" time=\"0.001050\" disabled=\"0\" errors=\"0\" tests=\"1\" failures=\"1\" skipped=\"0\" hostname=\"h\">
\t\t<testcase name=\"under beforeEach\" time=\"0.000319\" classname=\"hooked\" file=\"/workspace/t.test.mjs\" failure=\"failed running beforeEach hook\">
\t\t\t<failure type=\"hookFailed\" message=\"failed running beforeEach hook\">
Error [ERR_TEST_FAILURE]: failed running beforeEach hook
    at async Promise.all (index 0) {
  code: 'ERR_TEST_FAILURE',
  failureType: 'hookFailed',
  cause: Error: ECONNREFUSED
}
\t\t\t</failure>
\t\t</testcase>
\t</testsuite>
\t<!-- tests 3 -->
</testsuites>
";
        let cases = read_str(node).expect("node");
        let got: Vec<(&str, Option<&str>)> = cases
            .iter()
            .map(|c| {
                assert_eq!(c.outcome, CaseOutcome::Failed);
                assert_eq!(c.failures.len(), 1);
                (c.name.as_str(), c.failures[0].type_name.as_deref())
            })
            .collect();
        assert_eq!(
            got,
            vec![
                ("assert fails", Some("testCodeFailure")),
                ("timeout", Some("testTimeoutFailure")),
                ("under beforeEach", Some("hookFailed")),
            ]
        );
        // The cause's name is in the text, on the line after the failure
        // type, as written.
        let text = &cases[0].failures[0].text;
        assert!(
            text.contains(
                "\n  failureType: 'testCodeFailure',\n  cause: AssertionError [ERR_ASSERTION]: \
                 Expected values to be strictly equal:\n"
            ),
            "{text}"
        );
        assert!(text.contains("TestContext.<anonymous>"), "{text}");
        assert_eq!(
            cases[0].failures[0].message.as_deref(),
            Some("Expected values to be strictly equal:\n\n1 !== 2\n")
        );
        assert!(
            cases[2].failures[0]
                .text
                .contains("\n  failureType: 'hookFailed',\n  cause: Error: ECONNREFUSED\n")
        );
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
                failed("a.ts", "x", None, None, ""),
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
                failed(
                    f,
                    "dates > leap year",
                    Some("AssertionError"),
                    Some("expected 28 to be 29"),
                    "\nAssertionError: expected 28 to be 29\n\u{276f} packages/lib/a.test.ts:12:5\n"
                ),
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
                failed(
                    NO_FILE,
                    "reads",
                    Some("testCodeFailure"),
                    Some("boom"),
                    "\nError: boom\nat TestContext.<anonymous> (/workspace/test/db.test.js:9:11)\n\t\t\t"
                ),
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

    /// Reports of the jest fixture (`fixtures/replica-jest` of
    /// `boneli-acceptance`, #205), as jest 29.7.0 and jest-junit 17.0.0
    /// wrote them in a `Verify` pod of the pinned `node:22` image under the
    /// configuration's variables (ADR-077, D2), captured by
    /// `replica::jest_fixture_end_to_end` and kept whole.
    const JEST_BASELINE: &str = r##"
<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="jest tests" tests="12" failures="0" errors="0" time="0.728">
  <testsuite name="test/twins.test.js" errors="0" failures="0" skipped="0" timestamp="2026-12-12T02:05:08" time="0.483" tests="2">
    <testcase classname="twins Adds" name="twins Adds" time="0.06" file="test/twins.test.js">
    </testcase>
    <testcase classname="twins adds" name="twins adds" time="0.001" file="test/twins.test.js">
    </testcase>
  </testsuite>
  <testsuite name="test/unit.test.js" errors="0" failures="0" skipped="1" timestamp="2026-12-12T02:05:08" time="0.489" tests="9">
    <testcase classname="outer middle inner deepest case" name="outer middle inner deepest case" time="0.008" file="test/unit.test.js">
    </testcase>
    <testcase classname="outer middle middle case" name="outer middle middle case" time="0.001" file="test/unit.test.js">
    </testcase>
    <testcase classname="outer row 1" name="outer row 1" time="0" file="test/unit.test.js">
    </testcase>
    <testcase classname="outer row 2" name="outer row 2" time="0.001" file="test/unit.test.js">
    </testcase>
    <testcase classname="outer row 3" name="outer row 3" time="0.001" file="test/unit.test.js">
    </testcase>
    <testcase classname="outer keeps &amp; &lt; &quot; &apos; in its name" name="outer keeps &amp; &lt; &quot; &apos; in its name" time="0.001" file="test/unit.test.js">
    </testcase>
    <testcase classname="outer skipped one" name="outer skipped one" time="0" file="test/unit.test.js">
      <skipped/>
    </testcase>
    <testcase classname=" top level first" name=" top level first" time="0" file="test/unit.test.js">
    </testcase>
    <testcase classname=" top level second" name=" top level second" time="0.001" file="test/unit.test.js">
    </testcase>
  </testsuite>
  <testsuite name="test/dollar.test.js" errors="0" failures="0" skipped="0" timestamp="2026-12-12T02:05:08" time="0.036" tests="1">
    <testcase classname="dollar costs {title} more" name="dollar costs {title} more" time="0.001" file="test/dollar.test.js">
    </testcase>
  </testsuite>
</testsuites>
"##;

    /// The fixture's `scratch/assert.test.js` as a file: a passing case,
    /// then a failed `expect(1).toBe(2)`.
    const JEST_ASSERT: &str = r##"
<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="jest tests" tests="2" failures="1" errors="0" time="0.254">
  <testsuite name="scratch/assert.test.js" errors="0" failures="1" skipped="0" timestamp="2026-12-12T02:05:18" time="0.197" tests="2">
    <testcase classname="shape passes first" name="shape passes first" time="0.003" file="scratch/assert.test.js">
    </testcase>
    <testcase classname="shape fails an expect" name="shape fails an expect" time="0.003" file="scratch/assert.test.js">
      <failure>Error: expect(received).toBe(expected) // Object.is equality

Expected: 2
Received: 1
    at Object.&lt;anonymous&gt; (/workspace/scratch/assert.test.js:7:15)
    at Promise.then.completed (/workspace/node_modules/jest-circus/build/utils.js:298:28)
    at new Promise (&lt;anonymous&gt;)
    at callAsyncCircusFn (/workspace/node_modules/jest-circus/build/utils.js:231:10)
    at _callCircusTest (/workspace/node_modules/jest-circus/build/run.js:316:40)
    at processTicksAndRejections (node:internal/process/task_queues:103:5)
    at _runTest (/workspace/node_modules/jest-circus/build/run.js:252:3)
    at _runTestsForDescribeBlock (/workspace/node_modules/jest-circus/build/run.js:126:9)
    at _runTestsForDescribeBlock (/workspace/node_modules/jest-circus/build/run.js:121:9)
    at run (/workspace/node_modules/jest-circus/build/run.js:71:3)
    at runAndTransformResultsToJestFormat (/workspace/node_modules/jest-circus/build/legacy-code-todo-rewrite/jestAdapterInit.js:122:21)
    at jestAdapter (/workspace/node_modules/jest-circus/build/legacy-code-todo-rewrite/jestAdapter.js:79:19)
    at runTestInternal (/workspace/node_modules/jest-runner/build/runTest.js:367:16)
    at runTest (/workspace/node_modules/jest-runner/build/runTest.js:444:34)</failure>
    </testcase>
  </testsuite>
</testsuites>
"##;

    /// A file that does not parse, and one that registers no test.
    const JEST_SYNTAX: &str = r##"
<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="jest tests" tests="0" failures="0" errors="1" time="0.212">
  <testsuite name="scratch/syntax.test.js" errors="1" failures="0" skipped="0" timestamp="1970-01-01T00:00:00" time="0" tests="0">
    <testcase classname="Test suite failed to run" name="scratch/syntax.test.js" time="0" file="scratch/syntax.test.js">
      <error>  ● Test suite failed to run

    Jest encountered an unexpected token

    Jest failed to parse a file. This happens e.g. when your code or its dependencies use non-standard JavaScript syntax, or when Jest is not configured to support such syntax.

    Out of the box Jest supports Babel, which will be used to transform your files into valid JS based on your Babel configuration.

    By default &quot;node_modules&quot; folder is ignored by transformers.

    Here&apos;s what you can do:
     • If you are trying to use ECMAScript Modules, see https://jestjs.io/docs/ecmascript-modules for how to enable it.
     • If you are trying to use TypeScript, see https://jestjs.io/docs/getting-started#using-typescript
     • To have some of your &quot;node_modules&quot; files transformed, you can specify a custom &quot;transformIgnorePatterns&quot; in your config.
     • If you need a custom transformation specify a &quot;transform&quot; option in your config.
     • If you simply want to mock your non-JS modules (e.g. binary assets) you can stub them out with the &quot;moduleNameMapper&quot; config option.

    You&apos;ll find more details and examples of these config options in the docs:
    https://jestjs.io/docs/configuration
    For information about custom transformations, see:
    https://jestjs.io/docs/code-transformation

    Details:

    /workspace/scratch/syntax.test.js:4
    }});
    ^

    SyntaxError: missing ) after argument list

      at Runtime.createScriptFromCode (node_modules/jest-runtime/build/index.js:1505:14)
</error>
    </testcase>
    <testcase classname="Test suite failed to run" name="scratch/syntax.test.js" time="0" file="scratch/syntax.test.js">
      <failure>{}</failure>
    </testcase>
  </testsuite>
</testsuites>
"##;

    const JEST_NONE: &str = r##"
<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="jest tests" tests="0" failures="0" errors="1" time="0.212">
  <testsuite name="scratch/none.test.js" errors="1" failures="0" skipped="0" timestamp="1970-01-01T00:00:00" time="0" tests="0">
    <testcase classname="Test suite failed to run" name="scratch/none.test.js" time="0" file="scratch/none.test.js">
      <error>  ● Test suite failed to run

    Your test suite must contain at least one test.

      at onResult (node_modules/@jest/core/build/TestScheduler.js:133:18)
      at node_modules/@jest/core/build/TestScheduler.js:254:19
      at node_modules/emittery/index.js:363:13
          at Array.map (&lt;anonymous&gt;)
      at Emittery.emit (node_modules/emittery/index.js:361:23)
</error>
    </testcase>
    <testcase classname="Test suite failed to run" name="scratch/none.test.js" time="0" file="scratch/none.test.js">
      <failure>{&quot;message&quot;:&quot;Your test suite must contain at least one test.&quot;,&quot;stack&quot;:&quot;Error: Your test suite must contain at least one test.\n    at onResult (/workspace/node_modules/@jest/core/build/TestScheduler.js:133:18)\n    at /workspace/node_modules/@jest/core/build/TestScheduler.js:254:19\n    at /workspace/node_modules/emittery/index.js:363:13\n    at Array.map (&lt;anonymous&gt;)\n    at Emittery.emit (/workspace/node_modules/emittery/index.js:361:23)&quot;}</failure>
    </testcase>
  </testsuite>
</testsuites>
"##;

    /// A file of two `test.todo`s as jest-junit 17.0.0 writes it alone:
    /// no child element in either case.
    const JEST_TODO_ALONE: &str = r##"
<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="jest tests" tests="0" failures="0" errors="0" time="0.212">
  <testsuite name="scratch/onlytodo.test.js" errors="0" failures="0" skipped="0" timestamp="2026-12-12T03:08:21" time="0.149" tests="0">
    <testcase classname=" one later" name=" one later" time="0" file="scratch/onlytodo.test.js">
    </testcase>
    <testcase classname=" two later" name=" two later" time="0" file="scratch/onlytodo.test.js">
    </testcase>
  </testsuite>
</testsuites>
"##;

    /// The same file with the guard reporter listed before jest-junit.
    const JEST_TODO_SKIPPED: &str = r##"
<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="jest tests" tests="2" failures="0" errors="0" time="0.446">
  <testsuite name="scratch/onlytodo.test.js" errors="0" failures="0" skipped="2" timestamp="2026-12-12T03:10:48" time="0.265" tests="2">
    <testcase classname=" one later" name=" one later" time="0" file="scratch/onlytodo.test.js">
      <skipped/>
    </testcase>
    <testcase classname=" two later" name=" two later" time="0" file="scratch/onlytodo.test.js">
      <skipped/>
    </testcase>
  </testsuite>
</testsuites>
"##;

    /// jest-junit writes a todo with no child element, the form of a
    /// passed case, so the report alone cannot tell a todo from a pass
    /// (ADR-077, D4): both todos read `Passed`. With the guard reporter of
    /// the configuration listed before jest-junit, each is `<skipped/>`.
    #[test]
    fn jest_junit_todo_reads_as_written() {
        let file = "scratch/onlytodo.test.js";
        for (report, outcome) in [
            (JEST_TODO_ALONE, CaseOutcome::Passed),
            (JEST_TODO_SKIPPED, CaseOutcome::Skipped),
        ] {
            assert_eq!(
                read_str(report.trim_start()),
                Ok(vec![
                    tc(file, " one later", outcome),
                    tc(file, " two later", outcome),
                ])
            );
        }
    }

    /// jest-junit's layout under ADR-077 D2: every case carries `file`,
    /// relative to the workspace, which wins over its `classname`; a name
    /// is jest's ancestors and title joined by one space, so a top-level
    /// test's name starts with a space; entities are decoded; `<skipped/>`
    /// is the one skipped case. A failed `expect` is a `<failure>` with no
    /// `type` and no `message`, its text jest's message and stack.
    #[test]
    fn jest_junit_report_reads() {
        let unit = "test/unit.test.js";
        assert_eq!(
            read_str(JEST_BASELINE.trim_start()),
            Ok(vec![
                tc("test/twins.test.js", "twins Adds", CaseOutcome::Passed),
                tc("test/twins.test.js", "twins adds", CaseOutcome::Passed),
                tc(unit, "outer middle inner deepest case", CaseOutcome::Passed),
                tc(unit, "outer middle middle case", CaseOutcome::Passed),
                tc(unit, "outer row 1", CaseOutcome::Passed),
                tc(unit, "outer row 2", CaseOutcome::Passed),
                tc(unit, "outer row 3", CaseOutcome::Passed),
                tc(
                    unit,
                    "outer keeps & < \" ' in its name",
                    CaseOutcome::Passed
                ),
                tc(unit, "outer skipped one", CaseOutcome::Skipped),
                tc(unit, " top level first", CaseOutcome::Passed),
                tc(unit, " top level second", CaseOutcome::Passed),
                tc(
                    "test/dollar.test.js",
                    "dollar costs {title} more",
                    CaseOutcome::Passed
                ),
            ])
        );
        let cases = read_str(JEST_ASSERT.trim_start()).expect("the assert report");
        let file = "scratch/assert.test.js";
        assert_eq!(cases.len(), 2);
        assert_eq!(
            cases[0],
            tc(file, "shape passes first", CaseOutcome::Passed)
        );
        let failed = &cases[1];
        assert_eq!(
            (failed.file.as_str(), failed.name.as_str(), failed.outcome),
            (file, "shape fails an expect", CaseOutcome::Failed)
        );
        assert_eq!(failed.failures.len(), 1);
        let f = &failed.failures[0];
        assert_eq!(
            (f.kind, f.type_name.as_deref(), f.message.as_deref()),
            (FailureKind::Failure, None, None)
        );
        assert!(
            f.text.starts_with(
                "Error: expect(received).toBe(expected) // Object.is equality\n\nExpected: 2\n\
                 Received: 1\n    at Object.<anonymous> (/workspace/scratch/assert.test.js:7:15)\n"
            ),
            "{}",
            f.text
        );
        assert!(
            f.text
                .ends_with("(/workspace/node_modules/jest-runner/build/runTest.js:444:34)"),
            "{}",
            f.text
        );
    }

    /// A case of a load failure: file, name, outcome and each failure's
    /// kind, `type` and `message`.
    type LoadCase<'a> = (
        &'a str,
        &'a str,
        CaseOutcome,
        Vec<(FailureKind, Option<&'a str>, Option<&'a str>)>,
    );

    /// A file that does not load or registers no test is two cases named
    /// after the file (ADR-077, D4): jest-junit's `<error>` with jest's
    /// message (class `Test suite failed to run`), then a `<failure>` whose
    /// text is the suite's execution error as JSON (`{}` for a syntax
    /// error). The suite's `errors="1"` matches the one errored case.
    #[test]
    fn jest_junit_load_failure_is_two_cases_named_after_the_file() {
        for (report, file, error_start, failure_start) in [
            (
                JEST_SYNTAX,
                "scratch/syntax.test.js",
                "  ● Test suite failed to run\n\n    Jest encountered an unexpected token\n",
                "{}",
            ),
            (
                JEST_NONE,
                "scratch/none.test.js",
                "  ● Test suite failed to run\n\n    Your test suite must contain at least one test.\n",
                "{\"message\":\"Your test suite must contain at least one test.\",",
            ),
        ] {
            let cases = read_str(report.trim_start()).expect(file);
            let got: Vec<LoadCase<'_>> = cases
                .iter()
                .map(|c| {
                    (
                        c.file.as_str(),
                        c.name.as_str(),
                        c.outcome,
                        c.failures
                            .iter()
                            .map(|f| (f.kind, f.type_name.as_deref(), f.message.as_deref()))
                            .collect(),
                    )
                })
                .collect();
            assert_eq!(
                got,
                vec![
                    (
                        file,
                        file,
                        CaseOutcome::Errored,
                        vec![(FailureKind::Error, None, None)]
                    ),
                    (
                        file,
                        file,
                        CaseOutcome::Failed,
                        vec![(FailureKind::Failure, None, None)]
                    ),
                ],
                "{file}"
            );
            assert!(
                cases[0].failures[0].text.starts_with(error_start),
                "{}",
                cases[0].failures[0].text
            );
            assert!(
                cases[1].failures[0].text.starts_with(failure_start),
                "{}",
                cases[1].failures[0].text
            );
        }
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
