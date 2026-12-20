//! The leakage rules over a case's visible text (`docs/ARCHITECTURE.md`,
//! "Benchmark", leakage through the environment; ADR-100, D3 and D4).
//!
//! [`findings`] scans the six visible texts of a case ([`VisibleText`]:
//! the ticket's key, title and body and the base commit's name, email and
//! message) with rules L1 to L10 and returns every finding with its
//! class, the text it is in, its byte offset there and the bytes it
//! matched. [`leakage`] refuses every finding that no [`Allowance`]
//! acknowledges, and every allowance that acknowledges nothing.
//!
//! The rules are mechanical: they read bytes, compare letters in ASCII
//! case only where a rule says so, and decode nothing. What each rule does
//! not look at is stated on its class ([`LeakClass`]); the hand check of
//! ARCHITECTURE stays the private process beside them.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::case::{CaseError, CaseKind, Hidden};
use crate::patch::Patch;

/// The shortest canary line, in bytes after normalization (ADR-100, D3,
/// L8): lines shorter than this, such as `return false;` (13 bytes), would
/// match any ticket that quotes code.
pub const MIN_FIX_LINE: usize = 16;

/// The shortest run of hex digits L7 reports (ADR-100, D3): the length git
/// and GitHub use for a short commit id.
pub const MIN_HEX_RUN: usize = 7;

/// The most findings one [`findings`] scan keeps (ADR-100, D4, "Memory").
/// A scan that would keep more stops keeping and is incomplete, and
/// [`leakage`] refuses an incomplete scan, so the cap can only refuse a
/// case, never pass one. Chosen, not derived from what a case needs: one
/// allowance acknowledges every finding of its class and text, and the
/// author of a refused case reads its findings one by one.
pub const MAX_FINDINGS: usize = 4096;

/// The most bytes of finding text one [`findings`] scan keeps, summed over
/// its findings (ADR-100, D4, "Memory"); past it the scan is incomplete,
/// as past [`MAX_FINDINGS`]. Chosen, not derived: 1 MiB holds the most
/// text the six fields hold together (title 256, body 65,536, key 64,
/// name 128, email 254, message 65,536: 131,774 bytes) seven whole times
/// (1,048,576 / 131,774 = 7.96).
pub const MAX_FINDING_BYTES: usize = 1_048_576;

/// The forge host names of L3 (ADR-100, D3): the forges, and the names
/// under which GitHub serves a repository's files (`githubusercontent.com`),
/// its web editor (`github.dev`) and its pages (`github.io`).
pub const FORGE_HOSTS: [&str; 8] = [
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "codeberg.org",
    "gitee.com",
    "githubusercontent.com",
    "github.dev",
    "github.io",
];

/// The words and phrases of L4 (ADR-100, D3). A space in a phrase stands
/// for one or more bytes of space, tab, `-` or `_`.
pub const REFERENCE_WORDS: [&str; 23] = [
    "pr",
    "prs",
    "pull",
    "pulls",
    "pull request",
    "pull requests",
    "merge request",
    "merge requests",
    "mr",
    "mrs",
    "issue",
    "issues",
    "commit",
    "commits",
    "fix",
    "fixes",
    "fixed",
    "close",
    "closes",
    "closed",
    "resolve",
    "resolves",
    "resolved",
];

/// One of the six visible texts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Field {
    /// The ticket's key, which is the case id.
    Key,
    /// The ticket's title.
    Title,
    /// The ticket's body.
    Body,
    /// The base commit's author and committer name.
    CommitName,
    /// The base commit's author and committer email.
    CommitEmail,
    /// The base commit's message.
    CommitMessage,
}

/// The six texts of a case the debugger sees, as
/// [`crate::case::Visible::text`] gives them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VisibleText<'a> {
    /// The ticket's key.
    pub key: &'a str,
    /// The ticket's title.
    pub title: &'a str,
    /// The ticket's body.
    pub body: &'a str,
    /// The base commit's name.
    pub name: &'a str,
    /// The base commit's email.
    pub email: &'a str,
    /// The base commit's message.
    pub message: &'a str,
}

impl<'a> VisibleText<'a> {
    fn fields(&self) -> [(Field, &'a str); 6] {
        [
            (Field::Key, self.key),
            (Field::Title, self.title),
            (Field::Body, self.body),
            (Field::CommitName, self.name),
            (Field::CommitEmail, self.email),
            (Field::CommitMessage, self.message),
        ]
    }
}

/// The class of a finding (ADR-100, D3). Only the classes for which
/// [`LeakClass::allowable`] is true can be acknowledged by an
/// [`Allowance`]; the others always refuse the case.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LeakClass {
    /// L1, hard: a character other than printable ASCII (`0x20`-`0x7E`),
    /// `\n` and `\t`, one finding per character. CR is one, so CRLF is
    /// refused.
    Character,
    /// L2, hard: `://` anywhere, its JSON-escaped form `:\/\/` anywhere,
    /// and `www.` anywhere in ASCII case, also inside a word. Markdown is
    /// not parsed, so code fences, inline code and link forms are scanned
    /// as prose. A scheme without `//` (`mailto:`) and a scheme-relative
    /// `//host/` are not L2.
    Url,
    /// L3, hard: one of [`FORGE_HOSTS`] anywhere in ASCII case, so also
    /// every name under one and every longer name that holds one
    /// (`docs.github.com`, `raw.githubusercontent.com`, `acme.github.io`,
    /// `github.community`), with or without a path. Spelled apart
    /// (`github[.]com`, `github dot com`) it is not L3.
    ForgeHost,
    /// L3, allowable: a `/` right after a run of `[A-Za-z0-9.-]` that
    /// splits at `.` into two or more non-empty parts
    /// (`lodash.debounce/`), unless the run overlaps a [`ForgeHost`]
    /// finding. The text is the run with its `/`. A dotted name not
    /// followed by `/` (`example.com`, `example.com:8080/`) is not L3.
    ///
    /// [`ForgeHost`]: LeakClass::ForgeHost
    HostLike,
    /// L4, hard: `#` or `!` followed by a digit; `gh-` in ASCII case not
    /// preceded by `[A-Za-z0-9_]` and followed by a digit; or one of
    /// [`REFERENCE_WORDS`] in ASCII case, not preceded by `[A-Za-z0-9_]`,
    /// followed by any number of spaces, tabs and ASCII punctuation and
    /// then a digit. `<owner>/<repo>#12` is refused by its `#12`. Each
    /// form is refused wherever it stands, honest text included: in prose,
    /// code, minified code and pasted data (for example `fixed 3 bugs`,
    /// `x.close(1000)`, `return!0`, `"closed": 0` and the decimal entity
    /// `&#35;`, by its `#35`). A line end between the word and the digit,
    /// a word outside the list (`bug 12`, `ticket 12`) and a tracker key
    /// (`ABC-123`) are not L4. The text runs to the end of the digits.
    Reference,
    /// L5, allowable: `&#` with the letters and digits after it and an
    /// optional `;`; `&` with a letter, more letters and digits and `;`;
    /// `%` with two hex digits. A decimal entity is also a hard
    /// [`LeakClass::Reference`]. Backslash escapes (`\x2f`, `\u002f`) and
    /// base64 are not L5.
    Encoded,
    /// L6, hard: `<!--` anywhere.
    HiddenMarkup,
    /// L7, allowable: a run of [`MIN_HEX_RUN`] or more `[0-9A-Fa-f]`, the
    /// whole run as its text, digits alone included. The run is maximal
    /// without regard to word edges, so the `abc1234` of `0xabc1234` is
    /// one.
    HexRun,
    /// L7, hard: a [`HexRun`] that holds, in ASCII case, the first
    /// [`MIN_HEX_RUN`] characters of one of the case's fix commits. A run
    /// that holds a later part of a commit id only is a [`HexRun`].
    ///
    /// [`HexRun`]: LeakClass::HexRun
    KnownCommit,
    /// L8, allowable: a canary line ([`Canaries::new`]) in the text after
    /// the text's runs of spaces and tabs are collapsed to one space. Byte
    /// for byte otherwise: letter case, a space the line has and the text
    /// lacks (`a + b` against `a+b`) and a line end inside the quote make
    /// it no match. The text is the canary line.
    FixLine,
    /// L9, hard: the oracle's path in ASCII case, spaces as written
    /// ([`Hidden::new`] refuses a run of two or more spaces inside a
    /// component, so the path holds single spaces only, and a text that
    /// writes one of them as two misses it).
    OraclePath,
    /// L9, allowable: the oracle's file name, its last path component, in
    /// ASCII case, where it is not part of an [`OraclePath`] finding. The
    /// oracle's directories and its name without its extension are not
    /// looked at.
    ///
    /// [`OraclePath`]: LeakClass::OraclePath
    OracleName,
    /// L10, hard: a listed canary in ASCII case, where each run of spaces
    /// between its words matches any run of space, tab and `\n` in the
    /// text (`Handle empty cart total` matches `handle  empty\ncart
    /// total`). White space the listed text does not have (`acme /
    /// widgets` against `acme/widgets`), or a line prefix at a wrap (`> `,
    /// `// `), makes it no match. The text is the matched bytes as
    /// written, white space included.
    Canary,
}

impl LeakClass {
    /// Whether an [`Allowance`] can acknowledge a finding of this class:
    /// [`LeakClass::HostLike`], [`LeakClass::Encoded`],
    /// [`LeakClass::HexRun`], [`LeakClass::FixLine`] and
    /// [`LeakClass::OracleName`].
    pub fn allowable(self) -> bool {
        matches!(
            self,
            LeakClass::HostLike
                | LeakClass::Encoded
                | LeakClass::HexRun
                | LeakClass::FixLine
                | LeakClass::OracleName
        )
    }
}

/// One finding of the leakage rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// The rule's class.
    pub class: LeakClass,
    /// The text it is in.
    pub field: Field,
    /// The byte offset of the match's first byte in that text as
    /// written; for [`LeakClass::FixLine`] and [`LeakClass::Canary`] not
    /// in the text with its white space collapsed.
    pub offset: usize,
    /// What matched, as written in the text; for [`LeakClass::FixLine`]
    /// the canary line.
    pub text: String,
}

/// The author's acknowledgement of the findings of one allowable class
/// with exactly one text (ADR-100, D3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Allowance {
    class: LeakClass,
    text: String,
}

impl Allowance {
    /// The allowance, or the first rule it fails, in this order:
    /// [`CaseError::HardClassAllowed`] for a class that is not
    /// [`LeakClass::allowable`], then [`CaseError::EmptyAllowance`].
    pub fn new(class: LeakClass, text: &str) -> Result<Allowance, CaseError> {
        if !class.allowable() {
            return Err(CaseError::HardClassAllowed(class));
        }
        if text.is_empty() {
            return Err(CaseError::EmptyAllowance);
        }
        Ok(Allowance {
            class,
            text: String::from(text),
        })
    }

    /// The class it acknowledges.
    pub fn class(&self) -> LeakClass {
        self.class
    }

    /// The exact text it acknowledges.
    pub fn text(&self) -> &str {
        &self.text
    }
}

/// Why [`leakage`] refused a case: every finding no allowance
/// acknowledges, and every allowance that acknowledges no finding.
///
/// It holds hidden values (a finding's text can be a fix commit's short
/// id, a line of the fix, the oracle's path or a listed text), so it is
/// for the case's author only (ADR-100, D3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeakRefusal {
    /// The findings left, in the order [`findings`] gave them.
    pub findings: Vec<Finding>,
    /// The allowances that matched nothing, in their given order; empty
    /// when the scan was incomplete, since an allowance may acknowledge a
    /// finding the scan did not keep.
    pub stale: Vec<Allowance>,
    /// Whether the scan kept every finding; `false` past [`MAX_FINDINGS`]
    /// or [`MAX_FINDING_BYTES`], which refuses whatever the allowances say.
    pub complete: bool,
}

/// What one [`findings`] scan kept. Its findings hold hidden values (a
/// canary, a line of the fix), so its `Debug` prints their number and
/// classes, never their text; the author reads them through `leakage`.
#[derive(Clone, PartialEq, Eq)]
pub struct Scan {
    /// The findings kept, in the order [`findings`] documents.
    pub findings: Vec<Finding>,
    /// `false` when a rule found more than the scan could keep: at most
    /// [`MAX_FINDINGS`] findings holding at most [`MAX_FINDING_BYTES`]
    /// bytes of text. The findings kept are then the first ones the rules
    /// gave, field by field and rule by rule, not the first by offset.
    pub complete: bool,
}

impl fmt::Debug for Scan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scan")
            .field("findings", &self.findings.len())
            .field("complete", &self.complete)
            .finish()
    }
}

/// The hidden values the visible text must not hold (ADR-100, D4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Canaries {
    lines: BTreeSet<String>,
    by_prefix: BTreeMap<Vec<u8>, Vec<String>>,
    commits: Vec<String>,
    oracle_path: String,
    oracle_name: String,
    listed: Vec<String>,
}

impl Canaries {
    /// The canaries of a case, or [`CaseError::InjectionForKind`] when an
    /// injected case gets no injection patch or a real case gets one:
    ///
    /// - Canary lines (L8) from the fix's, the injection's and the
    ///   oracle's patch, with full sides as the Git port gives them: the
    ///   data of every after side, whatever its entry kind, split at `\n`;
    ///   each line normalized: a line that is not UTF-8 is dropped (it
    ///   holds a byte outside ASCII, so no text that passes L1 can hold
    ///   it), spaces, tabs and CR at both ends are trimmed, runs of spaces
    ///   and tabs are collapsed to one space, and every character outside
    ///   ASCII is written `U+` and at least four uppercase hex digits, as
    ///   L1 asks an author to write it. A normalized line is a canary
    ///   line when it is at least [`MIN_FIX_LINE`] bytes long and the
    ///   before side of the same change, normalized the same way, does not
    ///   hold it as a line.
    /// - The fix commits of a real case (L7), by their first
    ///   [`MIN_HEX_RUN`] characters, sorted; an injected case has none.
    /// - The oracle's path and file name (L9).
    /// - The listed texts (L10), each with its runs of spaces collapsed to
    ///   one space.
    ///
    /// The commits, the oracle's path and the listed texts come from a
    /// [`Hidden`], so they passed [`Hidden::new`]'s rules: a real case has
    /// a fix commit and a listed text, and the path and the texts are
    /// printable ASCII. The patches are taken as given: nothing here checks
    /// that they are the case's, or that they change anything.
    pub fn new(
        hidden: &Hidden,
        fix: &Patch,
        injection: Option<&Patch>,
        oracle: &Patch,
    ) -> Result<Canaries, CaseError> {
        if matches!(hidden.kind(), CaseKind::Injected) != injection.is_some() {
            return Err(CaseError::InjectionForKind);
        }
        let mut lines = BTreeSet::new();
        for patch in [Some(fix), injection, Some(oracle)].into_iter().flatten() {
            for change in &patch.changes {
                let Some(after) = &change.after else {
                    continue;
                };
                let before: BTreeSet<String> = change
                    .before
                    .as_ref()
                    .map(|entry| normalized_lines(&entry.data).collect())
                    .unwrap_or_default();
                for line in normalized_lines(&after.data) {
                    if line.len() >= MIN_FIX_LINE && !before.contains(&line) {
                        lines.insert(line);
                    }
                }
            }
        }
        let mut by_prefix: BTreeMap<Vec<u8>, Vec<String>> = BTreeMap::new();
        for line in &lines {
            let prefix = Vec::from(&line.as_bytes()[..MIN_FIX_LINE]);
            by_prefix.entry(prefix).or_default().push(line.clone());
        }
        let mut commits: Vec<String> = match hidden.kind() {
            CaseKind::Real { commits, .. } => commits
                .iter()
                .map(|sha| String::from(&sha.as_str()[..MIN_HEX_RUN]))
                .collect(),
            CaseKind::Injected => Vec::new(),
        };
        commits.sort();
        let oracle_path = hidden.oracle_path();
        let oracle_name = oracle_path.rsplit('/').next().unwrap_or(oracle_path);
        let listed = hidden
            .canaries()
            .iter()
            .map(|text| {
                let (words, _) = collapsed(text.as_bytes(), listed_gap);
                // Printable ASCII in, so ASCII out.
                words.into_iter().map(char::from).collect()
            })
            .collect();
        Ok(Canaries {
            lines,
            by_prefix,
            commits,
            oracle_path: String::from(oracle_path),
            oracle_name: String::from(oracle_name),
            listed,
        })
    }

    /// The canary lines, ascending.
    pub fn lines(&self) -> impl Iterator<Item = &str> {
        self.lines.iter().map(String::as_str)
    }
}

/// Every finding of rules L1 to L10 in the six texts, ordered by field (as
/// in [`Field`]), then by offset; findings at one offset keep the order of
/// the rules, L1 to L10 as [`LeakClass`] lists them. A scan keeps at most
/// [`MAX_FINDINGS`] findings holding at most [`MAX_FINDING_BYTES`] bytes of
/// text; a finding past either is not kept and the scan is incomplete
/// ([`Scan::complete`]), so what a scan holds is bounded whatever the texts
/// and canaries are (ADR-100, D4).
pub fn findings(text: &VisibleText<'_>, canaries: &Canaries) -> Scan {
    let mut all = Vec::new();
    let mut found = Found::default();
    for (field, s) in text.fields() {
        character(s, &mut found);
        url(s, &mut found);
        let forge = forge_host(s, &mut found);
        host_like(s, &forge, &mut found);
        reference(s, &mut found);
        encoded(s, &mut found);
        hidden_markup(s, &mut found);
        hex_run(s, canaries, &mut found);
        fix_line(s, canaries, &mut found);
        oracle(s, canaries, &mut found);
        listed(s, canaries, &mut found);
        found.items.sort_by_key(|f| f.0);
        all.extend(found.items.drain(..).map(|(offset, class, text)| Finding {
            class,
            field,
            offset,
            text,
        }));
    }
    Scan {
        findings: all,
        complete: !found.incomplete,
    }
}

/// Passes when the scan is complete, every finding is acknowledged and
/// every allowance acknowledges at least one finding. An allowance
/// acknowledges a finding when their classes are equal and its text equals
/// the finding's text byte for byte. An incomplete scan is refused with
/// the findings it kept that no allowance acknowledges and no stale
/// allowance.
pub fn leakage(scan: &Scan, allow: &[Allowance]) -> Result<(), LeakRefusal> {
    let findings = &scan.findings;
    let acknowledges =
        |a: &Allowance, f: &Finding| a.class == f.class && a.text.as_str() == f.text.as_str();
    let left: Vec<Finding> = findings
        .iter()
        .filter(|f| !allow.iter().any(|a| acknowledges(a, f)))
        .cloned()
        .collect();
    let stale: Vec<Allowance> = if scan.complete {
        allow
            .iter()
            .filter(|a| !findings.iter().any(|f| acknowledges(a, f)))
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    if scan.complete && left.is_empty() && stale.is_empty() {
        Ok(())
    } else {
        Err(LeakRefusal {
            findings: left,
            stale,
            complete: scan.complete,
        })
    }
}

/// The findings of one field so far, with what the whole scan kept.
#[derive(Debug, Default)]
struct Found {
    /// This field's findings: offset, class, text.
    items: Vec<(usize, LeakClass, String)>,
    /// Findings kept by the whole scan, this field's included.
    kept: usize,
    /// Their bytes of text.
    bytes: usize,
    /// Set once a finding was not kept.
    incomplete: bool,
}

impl Found {
    /// Keeps a finding when the scan has room for it, before its text is
    /// copied; otherwise marks the scan incomplete.
    fn add(&mut self, offset: usize, class: LeakClass, text: &str) {
        let bytes = self.bytes.saturating_add(text.len());
        // Once one finding was not kept, none after it is: the kept ones
        // stay a prefix of what the rules gave.
        if self.incomplete || self.kept >= MAX_FINDINGS || bytes > MAX_FINDING_BYTES {
            self.incomplete = true;
            return;
        }
        self.kept += 1;
        self.bytes = bytes;
        self.items.push((offset, class, String::from(text)));
    }
}

fn push(found: &mut Found, offset: usize, class: LeakClass, s: &str, end: usize) {
    found.add(offset, class, &s[offset..end]);
}

/// Start offsets of every occurrence of `needle` in `hay` in ASCII case,
/// overlapping ones included.
fn find_ascii_case(hay: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return Vec::new();
    }
    (0..=hay.len() - needle.len())
        .filter(|&i| hay[i..i + needle.len()].eq_ignore_ascii_case(needle))
        .collect()
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn word_start(b: &[u8], i: usize) -> bool {
    i == 0 || !is_word_byte(b[i - 1])
}

/// L1.
fn character(s: &str, found: &mut Found) {
    for (i, c) in s.char_indices() {
        if !(c == '\n' || c == '\t' || (' '..='~').contains(&c)) {
            push(found, i, LeakClass::Character, s, i + c.len_utf8());
        }
    }
}

/// L2.
fn url(s: &str, found: &mut Found) {
    let b = s.as_bytes();
    for i in find_ascii_case(b, b"://") {
        push(found, i, LeakClass::Url, s, i + 3);
    }
    for i in find_ascii_case(b, br":\/\/") {
        push(found, i, LeakClass::Url, s, i + 5);
    }
    for i in find_ascii_case(b, b"www.") {
        push(found, i, LeakClass::Url, s, i + 4);
    }
}

/// L3, forge hosts; returns their byte ranges.
fn forge_host(s: &str, found: &mut Found) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    for name in FORGE_HOSTS {
        for i in find_ascii_case(s.as_bytes(), name.as_bytes()) {
            push(found, i, LeakClass::ForgeHost, s, i + name.len());
            ranges.push((i, i + name.len()));
        }
    }
    ranges
}

/// L3, host-like tokens.
fn host_like(s: &str, forge: &[(usize, usize)], found: &mut Found) {
    let b = s.as_bytes();
    for (slash, _) in b.iter().enumerate().filter(|(_, c)| **c == b'/') {
        let mut start = slash;
        while start > 0
            && (b[start - 1].is_ascii_alphanumeric() || matches!(b[start - 1], b'.' | b'-'))
        {
            start -= 1;
        }
        let run = &s[start..slash];
        let dotted = run.split('.').count() >= 2 && run.split('.').all(|part| !part.is_empty());
        let overlaps = forge.iter().any(|&(a, z)| a < slash && start < z);
        if dotted && !overlaps {
            push(found, start, LeakClass::HostLike, s, slash + 1);
        }
    }
}

/// The end of the digit run that starts at `i`, or `None` when `b[i]` is
/// not a digit.
fn digits_end(b: &[u8], i: usize) -> Option<usize> {
    if !b.get(i)?.is_ascii_digit() {
        return None;
    }
    let mut end = i;
    while end < b.len() && b[end].is_ascii_digit() {
        end += 1;
    }
    Some(end)
}

/// The end of `phrase` matched at `i` in ASCII case, a space in it standing
/// for one or more bytes of space, tab, `-` or `_`.
fn phrase_end(b: &[u8], i: usize, phrase: &str) -> Option<usize> {
    let mut at = i;
    for (n, word) in phrase.split(' ').enumerate() {
        if n > 0 {
            let gap = at;
            while at < b.len() && matches!(b[at], b' ' | b'\t' | b'-' | b'_') {
                at += 1;
            }
            if at == gap {
                return None;
            }
        }
        let end = at + word.len();
        if !b.get(at..end)?.eq_ignore_ascii_case(word.as_bytes()) {
            return None;
        }
        at = end;
    }
    Some(at)
}

/// L4.
fn reference(s: &str, found: &mut Found) {
    let b = s.as_bytes();
    for i in 0..b.len() {
        if matches!(b[i], b'#' | b'!')
            && let Some(end) = digits_end(b, i + 1)
        {
            push(found, i, LeakClass::Reference, s, end);
        }
        if !word_start(b, i) {
            continue;
        }
        if b.get(i..i + 3)
            .is_some_and(|w| w.eq_ignore_ascii_case(b"gh-"))
            && let Some(end) = digits_end(b, i + 3)
        {
            push(found, i, LeakClass::Reference, s, end);
        }
        for phrase in REFERENCE_WORDS {
            let Some(mut at) = phrase_end(b, i, phrase) else {
                continue;
            };
            while at < b.len() && (matches!(b[at], b' ' | b'\t') || b[at].is_ascii_punctuation()) {
                at += 1;
            }
            if let Some(end) = digits_end(b, at) {
                push(found, i, LeakClass::Reference, s, end);
            }
        }
    }
}

/// L5.
fn encoded(s: &str, found: &mut Found) {
    let b = s.as_bytes();
    let alnum_end = |mut at: usize| {
        while at < b.len() && b[at].is_ascii_alphanumeric() {
            at += 1;
        }
        at
    };
    for i in 0..b.len() {
        match b[i] {
            b'&' if b.get(i + 1) == Some(&b'#') => {
                let mut end = alnum_end(i + 2);
                if b.get(end) == Some(&b';') {
                    end += 1;
                }
                push(found, i, LeakClass::Encoded, s, end);
            }
            b'&' if b.get(i + 1).is_some_and(u8::is_ascii_alphabetic) => {
                let end = alnum_end(i + 1);
                if b.get(end) == Some(&b';') {
                    push(found, i, LeakClass::Encoded, s, end + 1);
                }
            }
            b'%' if b.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                && b.get(i + 2).is_some_and(u8::is_ascii_hexdigit) =>
            {
                push(found, i, LeakClass::Encoded, s, i + 3);
            }
            _ => {}
        }
    }
}

/// L6.
fn hidden_markup(s: &str, found: &mut Found) {
    for i in find_ascii_case(s.as_bytes(), b"<!--") {
        push(found, i, LeakClass::HiddenMarkup, s, i + 4);
    }
}

/// L7.
fn hex_run(s: &str, canaries: &Canaries, found: &mut Found) {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if !b[i].is_ascii_hexdigit() {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && b[i].is_ascii_hexdigit() {
            i += 1;
        }
        if i - start < MIN_HEX_RUN {
            continue;
        }
        // Each window of the run against the sorted, lowercase prefixes:
        // a window holds a prefix in ASCII case when it equals one once
        // lowered, since both are MIN_HEX_RUN bytes long.
        let known = b[start..i].windows(MIN_HEX_RUN).any(|window| {
            let lowered = window.iter().map(u8::to_ascii_lowercase);
            canaries
                .commits
                .binary_search_by(|prefix| prefix.bytes().cmp(lowered.clone()))
                .is_ok()
        });
        let class = if known {
            LeakClass::KnownCommit
        } else {
            LeakClass::HexRun
        };
        push(found, start, class, s, i);
    }
}

/// The white space L8 collapses: space and tab.
fn fix_line_gap(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}

/// The white space L10 collapses: space, tab and `\n`.
fn listed_gap(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n')
}

/// `b` with every run of bytes for which `gap` holds collapsed to one
/// space, and the offset in `b` of every byte kept.
fn collapsed(b: &[u8], gap: fn(u8) -> bool) -> (Vec<u8>, Vec<usize>) {
    let mut norm = Vec::with_capacity(b.len());
    let mut at = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if gap(b[i]) {
            norm.push(b' ');
            at.push(i);
            while i < b.len() && gap(b[i]) {
                i += 1;
            }
        } else {
            norm.push(b[i]);
            at.push(i);
            i += 1;
        }
    }
    (norm, at)
}

/// L8.
fn fix_line(s: &str, canaries: &Canaries, found: &mut Found) {
    let (norm, at) = collapsed(s.as_bytes(), fix_line_gap);
    for n in 0..norm.len().saturating_sub(MIN_FIX_LINE - 1) {
        let Some(lines) = canaries.by_prefix.get(&norm[n..n + MIN_FIX_LINE]) else {
            continue;
        };
        for line in lines {
            if norm[n..].starts_with(line.as_bytes()) {
                found.add(at[n], LeakClass::FixLine, line);
            }
        }
    }
}

/// L9.
fn oracle(s: &str, canaries: &Canaries, found: &mut Found) {
    let b = s.as_bytes();
    let path = canaries.oracle_path.as_bytes();
    let paths = find_ascii_case(b, path);
    for &i in &paths {
        push(found, i, LeakClass::OraclePath, s, i + path.len());
    }
    let name = canaries.oracle_name.as_bytes();
    for i in find_ascii_case(b, name) {
        // The name lies inside a path match when the last match starting
        // at or before it reaches past its end: `paths` ascends, and a
        // later start that is still at or before `i` reaches further.
        let k = paths.partition_point(|&p| p <= i);
        let inside = k > 0 && i + name.len() <= paths[k - 1] + path.len();
        if !inside {
            push(found, i, LeakClass::OracleName, s, i + name.len());
        }
    }
}

/// L10.
fn listed(s: &str, canaries: &Canaries, found: &mut Found) {
    let (norm, at) = collapsed(s.as_bytes(), listed_gap);
    for text in &canaries.listed {
        // A listed text neither starts nor ends with a space and is ASCII,
        // so a match starts and ends on an ASCII byte of `s` that is no
        // gap, and both ends lie on character boundaries.
        for n in find_ascii_case(&norm, text.as_bytes()) {
            let end = at[n + text.len() - 1] + 1;
            push(found, at[n], LeakClass::Canary, s, end);
        }
    }
}

/// The lines of `data` as [`Canaries::new`] normalizes them; a line that is
/// not UTF-8 is dropped.
fn normalized_lines(data: &[u8]) -> impl Iterator<Item = String> + '_ {
    let data = data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data);
    data.split(|&b| b == b'\n')
        .filter_map(|line| core::str::from_utf8(line).ok())
        .map(normalize_line)
}

fn normalize_line(line: &str) -> String {
    let trimmed = line.trim_matches(|c| matches!(c, ' ' | '\t' | '\r'));
    let mut out = String::with_capacity(trimmed.len());
    let mut in_gap = false;
    for c in trimmed.chars() {
        if matches!(c, ' ' | '\t') {
            if !in_gap {
                out.push(' ');
            }
            in_gap = true;
            continue;
        }
        in_gap = false;
        if c.is_ascii() {
            out.push(c);
        } else {
            out.push_str(&alloc::format!("U+{:04X}", u32::from(c)));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::vec;

    use super::*;
    use crate::case::{CaseSet, Category, Date};
    use crate::patch::{Change, Entry, EntryKind};
    use crate::values::CommitSha;

    const ORACLE: &str = "test/sum.test.js";

    /// The canaries of a case whose fix patch is `fix` (and whose
    /// injection and oracle patches are empty): real when `commits` is not
    /// empty, else injected.
    fn canaries_of(
        fix: &Patch,
        commits: Vec<CommitSha>,
        oracle: &str,
        listed: &[&str],
    ) -> Canaries {
        let kind = if commits.is_empty() {
            CaseKind::Injected
        } else {
            CaseKind::Real {
                fixed_on: Date::parse("2027-01-02").expect("a date"),
                commits,
            }
        };
        let hidden = Hidden::new(
            CaseSet::A,
            Category::Code,
            kind,
            oracle,
            Vec::new(),
            listed.iter().map(|t| t.to_string()).collect(),
            Vec::new(),
            Vec::new(),
        )
        .expect("hidden");
        let empty = patch(Vec::new());
        let injection = matches!(hidden.kind(), CaseKind::Injected).then_some(&empty);
        Canaries::new(&hidden, fix, injection, &empty).expect("canaries")
    }

    fn canaries() -> Canaries {
        canaries_of(&patch(Vec::new()), Vec::new(), ORACLE, &[])
    }

    fn text(body: &str) -> VisibleText<'_> {
        VisibleText {
            key: "sum-off-by-one",
            title: "Total is short by one",
            body,
            name: "Ada Author",
            email: "ada@example.invalid",
            message: "Base of the case",
        }
    }

    /// The findings of a body under `c`, as (class, offset, text).
    fn scan_with(body: &str, c: &Canaries) -> Vec<(LeakClass, usize, String)> {
        findings(&text(body), c)
            .findings
            .into_iter()
            .map(|f| {
                assert_eq!(f.field, Field::Body, "{f:?}");
                (f.class, f.offset, f.text)
            })
            .collect()
    }

    fn scan(body: &str) -> Vec<(LeakClass, usize, String)> {
        scan_with(body, &canaries())
    }

    fn classes(body: &str) -> Vec<LeakClass> {
        scan(body).into_iter().map(|(class, _, _)| class).collect()
    }

    fn one(class: LeakClass, offset: usize, t: &str) -> Vec<(LeakClass, usize, String)> {
        vec![(class, offset, t.to_string())]
    }

    fn file(data: &str) -> Option<Entry> {
        Some(Entry {
            kind: EntryKind::File,
            data: data.as_bytes().to_vec(),
        })
    }

    fn patch(changes: Vec<(&str, Option<Entry>, Option<Entry>)>) -> Patch {
        Patch {
            changes: changes
                .into_iter()
                .map(|(path, before, after)| Change {
                    path: path.to_string(),
                    before,
                    after,
                })
                .collect(),
            base_links: Vec::new(),
        }
    }

    fn lines_of(fix: &Patch) -> Vec<String> {
        canaries_of(fix, Vec::new(), ORACLE, &[])
            .lines()
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn neutral_text_has_no_finding() {
        assert_eq!(
            scan("The total of 2 and 3 is 4.\nSteps: open the page."),
            vec![]
        );
    }

    #[test]
    fn non_ascii_is_refused_at_its_offset() {
        for (body, offset, c) in [
            ("a\u{200B}b", 1, "\u{200B}"),
            ("a\u{00A0}b", 1, "\u{00A0}"),
            ("see \u{FF03}12", 4, "\u{FF03}"),
            ("a\u{2215}b", 1, "\u{2215}"),
            ("end\u{FE52}", 3, "\u{FE52}"),
            ("g\u{0456}thub", 1, "\u{0456}"),
            ("\u{7F}", 0, "\u{7F}"),
            ("a\u{1F}b", 1, "\u{1F}"),
            ("a\u{0}b", 1, "\u{0}"),
        ] {
            assert_eq!(scan(body), one(LeakClass::Character, offset, c), "{body:?}");
        }
        // Both edges of printable ASCII pass.
        assert_eq!(scan("a b~c"), vec![]);
        // A look-alike breaks the forge name, and L1 refuses it.
        let spoofed = classes("g\u{0456}thub.com/o/r");
        assert!(spoofed.contains(&LeakClass::Character));
        assert!(!spoofed.contains(&LeakClass::ForgeHost));
        // One finding per character, each at its own byte offset.
        assert_eq!(
            classes("\u{e9}\u{e9}"),
            vec![LeakClass::Character, LeakClass::Character]
        );
        assert_eq!(scan("\u{e9}\u{e9}")[1].1, 2);
    }

    #[test]
    fn line_ends_and_tabs() {
        assert_eq!(scan("a\rb"), one(LeakClass::Character, 1, "\r"));
        assert_eq!(scan("a\r\nb"), one(LeakClass::Character, 1, "\r"));
        assert_eq!(scan("a\tb\nc\n"), vec![]);
    }

    #[test]
    fn urls_in_every_markdown_form() {
        for body in [
            "see https://x",
            "HTTP://X",
            "ftp://x",
            "www.x",
            "WWW.x",
            "awww.x",
            "```\nhttps://x\n```",
            "`https://x`",
            "<https://x>",
            "[a](https://x)",
            "[a]: https://x",
        ] {
            assert!(classes(body).contains(&LeakClass::Url), "{body:?}");
        }
        assert_eq!(scan("a https://x"), one(LeakClass::Url, 7, "://"));
        assert_eq!(scan("a Www.x"), one(LeakClass::Url, 2, "Www."));
        // The JSON-escaped form of a pasted log.
        assert_eq!(
            scan(r#"{"u":"https:\/\/x"}"#),
            one(LeakClass::Url, 11, r":\/\/")
        );
        // Not L2: a scheme without `//`, a backslash on one side only.
        assert_eq!(scan("mailto:a"), vec![]);
        assert_eq!(scan(r"a:\//x"), vec![]);
        assert_eq!(scan(r"a:/\/x"), vec![]);
    }

    #[test]
    fn host_tokens() {
        for name in [
            "github.com",
            "gitlab.com",
            "bitbucket.org",
            "codeberg.org",
            "gitee.com",
            "githubusercontent.com",
            "github.dev",
            "github.io",
        ] {
            assert_eq!(scan(name), one(LeakClass::ForgeHost, 0, name), "{name}");
        }
        assert_eq!(
            scan("raw.githubusercontent.com/o/r/fix/lib/sum.js"),
            one(LeakClass::ForgeHost, 4, "githubusercontent.com")
        );
        assert_eq!(
            scan("see acme.GitHub.IO"),
            one(LeakClass::ForgeHost, 9, "GitHub.IO")
        );
        for body in [
            "github.com/o/r/pull/1",
            "GitHub.COM/o/r",
            "docs.github.com/x",
            "see github.com.",
            "github.community",
            "a@gitlab.com",
            "github.dev/o/r",
            "o.github.io/r/",
        ] {
            let found = classes(body);
            assert!(found.contains(&LeakClass::ForgeHost), "{body:?}");
            assert!(!found.contains(&LeakClass::HostLike), "{body:?}");
        }
        assert_eq!(
            scan("x GitHub.COM"),
            one(LeakClass::ForgeHost, 2, "GitHub.COM")
        );
        assert_eq!(
            scan("use lodash.debounce/index.js"),
            one(LeakClass::HostLike, 4, "lodash.debounce/")
        );
        assert_eq!(scan("v1.2/"), one(LeakClass::HostLike, 0, "v1.2/"));
        assert_eq!(scan("a.b-c.d/x"), one(LeakClass::HostLike, 0, "a.b-c.d/"));
        // The run takes no `_`, and a run is skipped only where it overlaps
        // a forge name: one after the `/` or elsewhere in the text is no
        // overlap.
        assert_eq!(scan("a_b.c/x"), one(LeakClass::HostLike, 2, "b.c/"));
        assert_eq!(
            scan("foo.bar/github.com"),
            vec![
                (LeakClass::HostLike, 0, "foo.bar/".to_string()),
                (LeakClass::ForgeHost, 8, "github.com".to_string())
            ]
        );
        assert_eq!(
            scan("github.com x lodash.debounce/"),
            vec![
                (LeakClass::ForgeHost, 0, "github.com".to_string()),
                (LeakClass::HostLike, 13, "lodash.debounce/".to_string())
            ]
        );
        // A forge outside the list: a host-like token with a `/` after it,
        // nothing without one.
        assert_eq!(
            scan("git.example.org/acme/widgets"),
            one(LeakClass::HostLike, 0, "git.example.org/")
        );
        for body in [
            "github[.]com",
            "github dot com",
            "git.example.org",
            "example.com",
            "example.com:8080/x",
            "../x",
            "./x",
            "a..b/",
            ".a/",
            "a./",
            "lib/sum.js",
            "/",
        ] {
            assert_eq!(scan(body), vec![], "{body:?}");
        }
    }

    #[test]
    fn references_and_their_neighbours() {
        for body in [
            "#1",
            "#123",
            "#112233",
            "step #1",
            "GH-9",
            "gh-9",
            "!12",
            "o/r#3",
            "PR 12",
            "pr12",
            "Prs 3",
            "pull 4",
            "pulls 4",
            "pull request #12",
            "Pull Request 12",
            "pull-request 12",
            "pull_request 12",
            "pull requests 3",
            "merge  request 4",
            "merge\trequests 4",
            "MR 5",
            "mrs 5",
            "issue 4",
            "issues 3",
            "Fixes: 12",
            "fix-12",
            "fix_12",
            "fixed 1",
            "close 2",
            "closes 2",
            "closed by commit 1234567",
            "commits 7",
            "resolve 1",
            "resolves (12",
            "Resolved: #12",
            "x.fix 1",
            "x.fix(2)",
            "fix\t12",
            // Honest text the rule refuses too (ADR-100, D3): a call, prose.
            "Promise.resolve(1) never settles",
            "ws.close(1000) hangs",
            "fixed 3 bugs",
            "I found 2 issues: 1) the total",
        ] {
            assert!(classes(body).contains(&LeakClass::Reference), "{body:?}");
        }
        assert_eq!(scan("see PR 12."), one(LeakClass::Reference, 4, "PR 12"));
        assert_eq!(scan("a !12"), one(LeakClass::Reference, 2, "!12"));
        assert_eq!(scan("a gh-34"), one(LeakClass::Reference, 2, "gh-34"));
        for body in [
            "step 1",
            "v1.2.3",
            "100%",
            "x != 1",
            "prefix 12",
            "hotfix 12",
            "ugh-1",
            "fixed.\n1. Open the page",
            "bug 12",
            "ticket 12",
            "ABC-123",
            "pullrequest 12",
            "issue: the count is 3",
            "#",
            "! 1",
            "# 1. Steps",
            "my_fix 12",
            "v2fix 3",
        ] {
            assert_eq!(scan(body), vec![], "{body:?}");
        }
    }

    #[test]
    fn encoded_forms_and_allowances() {
        // A decimal entity is also a hard reference by its `#<digits>`; a
        // hex one is not.
        assert_eq!(
            scan("a&#47;b"),
            vec![
                (LeakClass::Encoded, 1, "&#47;".to_string()),
                (LeakClass::Reference, 2, "#47".to_string())
            ]
        );
        assert_eq!(scan("a&#x2F;b"), one(LeakClass::Encoded, 1, "&#x2F;"));
        assert_eq!(scan("a&#x2Fb"), one(LeakClass::Encoded, 1, "&#x2Fb"));
        assert_eq!(scan("a&sol;b"), one(LeakClass::Encoded, 1, "&sol;"));
        assert_eq!(scan("&frac12;"), one(LeakClass::Encoded, 0, "&frac12;"));
        assert_eq!(scan("a%2Fb"), one(LeakClass::Encoded, 1, "%2F"));
        for body in ["&amp", "& x;", "&1;", "100%", "%g1", "%2", "50 %"] {
            assert_eq!(scan(body), vec![], "{body:?}");
        }
        let found = findings(&text("printf(\"%2d\")"), &canaries());
        assert_eq!(found.findings.len(), 1);
        assert!(leakage(&found, &[]).is_err());
        let allow = Allowance::new(LeakClass::Encoded, "%2d").expect("allowable");
        assert_eq!(leakage(&found, &[allow]), Ok(()));
        assert_eq!(
            Allowance::new(LeakClass::Url, "%2d"),
            Err(CaseError::HardClassAllowed(LeakClass::Url))
        );
    }

    #[test]
    fn html_comment_is_refused() {
        assert_eq!(
            scan("a <!-- b -->"),
            one(LeakClass::HiddenMarkup, 2, "<!--")
        );
        assert_eq!(
            Allowance::new(LeakClass::HiddenMarkup, "<!--"),
            Err(CaseError::HardClassAllowed(LeakClass::HiddenMarkup))
        );
        // Not L6 (ADR-100, D3): other markup that hides text when rendered.
        assert_eq!(scan("<details>a</details>"), vec![]);
        assert_eq!(scan("[note]: # (text)"), vec![]);
    }

    #[test]
    fn hex_runs_and_known_commits() {
        assert_eq!(scan("ff00aa"), vec![]);
        assert_eq!(scan("ff00aa1"), one(LeakClass::HexRun, 0, "ff00aa1"));
        assert_eq!(scan("1234567"), one(LeakClass::HexRun, 0, "1234567"));
        assert_eq!(scan("x ABCDEF0"), one(LeakClass::HexRun, 2, "ABCDEF0"));
        assert_eq!(scan("acceded"), one(LeakClass::HexRun, 0, "acceded"));
        let fix = CommitSha::parse(&("abc1234def".to_string() + &"0".repeat(30))).expect("sha");
        let c = canaries_of(&patch(Vec::new()), vec![fix], ORACLE, &["acme/widgets"]);
        assert_eq!(
            scan_with("0xabc1234", &c),
            one(LeakClass::KnownCommit, 2, "abc1234")
        );
        assert_eq!(
            scan_with("at 99ABC1234DE", &c),
            one(LeakClass::KnownCommit, 3, "99ABC1234DE")
        );
        // A later part of the id alone is a hex run.
        assert_eq!(
            scan_with("c1234de", &c),
            one(LeakClass::HexRun, 0, "c1234de")
        );
        // Every fix commit counts, wherever its prefix sorts: given second
        // and sorting first, given third and sorting last, given first and
        // sorting in the middle.
        let ids = ["abc1234", "0001234", "fff1234"];
        let three = canaries_of(
            &patch(Vec::new()),
            ids.iter()
                .map(|p| CommitSha::parse(&(p.to_string() + &"0".repeat(33))).expect("sha"))
                .collect(),
            ORACLE,
            &["acme/widgets"],
        );
        for id in ids {
            assert_eq!(
                scan_with(id, &three),
                one(LeakClass::KnownCommit, 0, id),
                "{id}"
            );
        }
        // The comparison takes the first 7 characters: a run holding only
        // the first 6 is a hex run.
        assert_eq!(
            scan_with("abc1230", &c),
            one(LeakClass::HexRun, 0, "abc1230")
        );
        // Not caught (ADR-100, D3): a prefix shorter than 7 or split.
        assert_eq!(scan_with("abc123", &c), vec![]);
        assert_eq!(scan_with("abc12 34def", &c), vec![]);
        assert_eq!(
            scan_with("abc-1234def", &c),
            one(LeakClass::HexRun, 4, "1234def")
        );
        assert_eq!(
            Allowance::new(LeakClass::KnownCommit, "abc1234"),
            Err(CaseError::HardClassAllowed(LeakClass::KnownCommit))
        );
    }

    #[test]
    fn fix_line_threshold_and_whitespace() {
        let sixteen = "const s = a + b;";
        let fifteen = "const s = a +b;";
        assert_eq!(
            (sixteen.len(), fifteen.len()),
            (MIN_FIX_LINE, MIN_FIX_LINE - 1)
        );
        let fix = patch(vec![(
            "lib/sum.js",
            None,
            file("  const   s = a + b;  \n\tconst s = a +b;\n"),
        )]);
        assert_eq!(lines_of(&fix), vec![sixteen.to_string()]);
        let c = canaries_of(&fix, Vec::new(), ORACLE, &[]);
        assert_eq!(
            scan_with("x const s = a + b; y", &c),
            one(LeakClass::FixLine, 2, sixteen)
        );
        assert_eq!(
            scan_with("x const\ts\t=  a + b;", &c),
            one(LeakClass::FixLine, 2, sixteen)
        );
        assert_eq!(scan_with("const s = a+b;;;;", &c), vec![]);
        assert_eq!(scan_with("const s = a +b;", &c), vec![]);
        assert_eq!(scan_with("const s = a\n+ b;", &c), vec![]);
        // Not caught (ADR-100, D3): a quote of part of a canary line.
        let long = patch(vec![(
            "lib/cart.js",
            None,
            file("if (items.length === 0 && options.allowEmpty !== true) { return 0; }\n"),
        )]);
        let c = canaries_of(&long, Vec::new(), ORACLE, &[]);
        assert_eq!(
            classes_with(
                "if (items.length === 0 && options.allowEmpty !== true) { return 0; }",
                &c
            ),
            vec![LeakClass::FixLine]
        );
        assert_eq!(
            scan_with("items.length === 0 && options.allowEmpty !== true", &c),
            vec![]
        );
        // The offset is in the text as written, also when white space before
        // the quote was collapsed.
        let c = canaries_of(&fix, Vec::new(), ORACLE, &[]);
        assert_eq!(
            scan_with("a  \t b const s = a + b;", &c),
            one(LeakClass::FixLine, 7, sixteen)
        );
        // Lines that share their first 16 bytes are each looked for.
        let pair = patch(vec![(
            "lib/sum.js",
            None,
            file("const total = sum(a);\nconst total = sum(b);\n"),
        )]);
        let c = canaries_of(&pair, Vec::new(), ORACLE, &[]);
        assert_eq!(
            scan_with("const total = sum(b);", &c),
            one(LeakClass::FixLine, 0, "const total = sum(b);")
        );
        // A line the before side already holds, in any indentation, is no
        // canary.
        let edit = patch(vec![(
            "lib/sum.js",
            file("\t\tconst s = a + b;\n"),
            file("const s = a + b;\nconst other = 1 + 2;\n"),
        )]);
        assert_eq!(lines_of(&edit), vec!["const other = 1 + 2;".to_string()]);
        // CR at the end is trimmed; a character outside ASCII is written
        // as L1 asks.
        let crlf = patch(vec![("a.js", None, file("const s = a + b;\r\n"))]);
        assert_eq!(lines_of(&crlf), vec![sixteen.to_string()]);
        let accent = patch(vec![("a.js", None, file("name = \"Zo\u{eb}\";"))]);
        assert_eq!(lines_of(&accent), vec!["name = \"ZoU+00EB\";".to_string()]);
        let c = canaries_of(&accent, Vec::new(), ORACLE, &[]);
        assert_eq!(
            classes_with("name = \"ZoU+00EB\";", &c),
            vec![LeakClass::FixLine]
        );
        // Not UTF-8: dropped. Deleted: no after side. A symlink's target
        // is data like any other.
        let raw = Patch {
            changes: vec![Change {
                path: "bin.dat".to_string(),
                before: None,
                after: Some(Entry {
                    kind: EntryKind::File,
                    data: core::iter::once(0xFFu8)
                        .chain(core::iter::repeat_n(b'x', 20))
                        .collect(),
                }),
            }],
            base_links: Vec::new(),
        };
        assert_eq!(lines_of(&raw), Vec::<String>::new());
        // Not caught (ADR-100, D3): a Latin-1 line quoted in the `U+` form.
        let latin = Patch {
            changes: vec![Change {
                path: "lib/name.js".to_string(),
                before: None,
                after: Some(Entry {
                    kind: EntryKind::File,
                    data: b"const name = \"Jos\xe9 Garcia\";\n".to_vec(),
                }),
            }],
            base_links: Vec::new(),
        };
        let c = canaries_of(&latin, Vec::new(), ORACLE, &[]);
        assert_eq!(scan_with("const name = \"JosU+00E9 Garcia\";", &c), vec![]);
        let gone = patch(vec![("lib/sum.js", file("const s = a + b - 1;\n"), None)]);
        assert_eq!(lines_of(&gone), Vec::<String>::new());
        let link = patch(vec![(
            "lib/link",
            None,
            Some(Entry {
                kind: EntryKind::Symlink,
                data: b"../vendor/sum/index.js".to_vec(),
            }),
        )]);
        assert_eq!(lines_of(&link), vec!["../vendor/sum/index.js".to_string()]);
        // Every patch the case's kind has counts: the fix's, the
        // injection's and the oracle's.
        let injection = patch(vec![("lib/sum.js", None, file("return a - b - 1;\n"))]);
        let oracle = patch(vec![(ORACLE, None, file("expect(sum(2, 3)).toBe(5);\n"))]);
        let injected = Hidden::new(
            CaseSet::B,
            Category::Code,
            CaseKind::Injected,
            ORACLE,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .expect("hidden");
        let all = Canaries::new(&injected, &fix, Some(&injection), &oracle).expect("canaries");
        assert_eq!(
            all.lines().collect::<Vec<_>>(),
            vec![sixteen, "expect(sum(2, 3)).toBe(5);", "return a - b - 1;"]
        );
        // The injection patch goes with the kind: an injected case needs
        // one, a real case takes none.
        let sha = CommitSha::parse(&"abc1234".repeat(6)[..40]).expect("sha");
        let real = Hidden::new(
            CaseSet::A,
            Category::Code,
            CaseKind::Real {
                fixed_on: Date::parse("2027-01-02").expect("a date"),
                commits: vec![sha],
            },
            ORACLE,
            Vec::new(),
            vec!["acme/widgets".to_string()],
            Vec::new(),
            Vec::new(),
        )
        .expect("hidden");
        assert_eq!(
            Canaries::new(&injected, &fix, None, &oracle).map(|_| ()),
            Err(CaseError::InjectionForKind)
        );
        assert_eq!(
            Canaries::new(&real, &fix, Some(&injection), &oracle).map(|_| ()),
            Err(CaseError::InjectionForKind)
        );
        assert!(Canaries::new(&real, &fix, None, &oracle).is_ok());
        // An acknowledged fix line passes.
        let c = canaries_of(&fix, Vec::new(), ORACLE, &[]);
        let found = findings(&text("const s = a + b;"), &c);
        let allow = Allowance::new(LeakClass::FixLine, sixteen).expect("allowable");
        assert_eq!(leakage(&found, &[allow]), Ok(()));
    }

    /// Every string of up to `len` bytes over `alphabet`.
    fn strings(alphabet: &[u8], len: usize) -> Vec<String> {
        let mut all = vec![String::new()];
        let mut last = vec![String::new()];
        for _ in 0..len {
            last = last
                .iter()
                .flat_map(|s| {
                    alphabet.iter().map(move |&c| {
                        let mut t = s.clone();
                        t.push(char::from(c));
                        t
                    })
                })
                .collect();
            all.extend(last.iter().cloned());
        }
        all
    }

    #[test]
    fn known_commits_match_the_plain_definition() {
        // L7's plain definition: a maximal run of 7 or more hex digits is
        // `KnownCommit` when it holds a fix commit's first 7 characters
        // in ASCII case. Prefixes that repeat, share 6 characters and
        // overlap each other, on every string of up to 8 bytes over `a`,
        // `b`, `A` and the non-hex `x`.
        let ids = ["baaaaaa", "aaaaaba", "aaaaaab", "aaaaaab"];
        let commits = ids
            .iter()
            .enumerate()
            .map(|(k, p)| {
                let tail = char::from(b'0' + k as u8).to_string().repeat(33);
                CommitSha::parse(&(p.to_string() + &tail)).expect("sha")
            })
            .collect();
        let c = canaries_of(&patch(Vec::new()), commits, ORACLE, &["acme/widgets"]);
        for s in strings(b"abAx", 8) {
            let mut fast = Found::default();
            hex_run(&s, &c, &mut fast);
            let b = s.as_bytes();
            let mut plain = Vec::new();
            let mut i = 0;
            while i < b.len() {
                let start = i;
                while i < b.len() && b[i].is_ascii_hexdigit() {
                    i += 1;
                }
                if i - start >= MIN_HEX_RUN {
                    let known = ids
                        .iter()
                        .any(|p| !find_ascii_case(&b[start..i], p.as_bytes()).is_empty());
                    let class = if known {
                        LeakClass::KnownCommit
                    } else {
                        LeakClass::HexRun
                    };
                    plain.push((start, class, s[start..i].to_string()));
                }
                i = i.max(start + 1);
            }
            assert_eq!(fast.items, plain, "{s:?}");
        }
    }

    #[test]
    fn oracle_names_match_the_plain_definition() {
        // L9's plain definition: a name match is part of a path finding
        // when some path match covers it. Paths that overlap themselves
        // (`a/a` in `a/a/a`), on every string of up to 7 bytes over `a`,
        // `b`, `A` and `/`.
        for oracle in ["a/a", "ab/ab", "b/a"] {
            let c = canaries_of(&patch(Vec::new()), Vec::new(), oracle, &[]);
            let name = oracle.rsplit('/').next().expect("a name");
            for s in strings(b"abA/", 7) {
                let mut fast = Found::default();
                super::oracle(&s, &c, &mut fast);
                let b = s.as_bytes();
                let paths = find_ascii_case(b, oracle.as_bytes());
                let mut plain: Vec<(usize, LeakClass, String)> = paths
                    .iter()
                    .map(|&p| (p, LeakClass::OraclePath, s[p..p + oracle.len()].to_string()))
                    .collect();
                for i in find_ascii_case(b, name.as_bytes()) {
                    let inside = paths
                        .iter()
                        .any(|&p| p <= i && i + name.len() <= p + oracle.len());
                    if !inside {
                        plain.push((i, LeakClass::OracleName, s[i..i + name.len()].to_string()));
                    }
                }
                assert_eq!(fast.items, plain, "{oracle:?} in {s:?}");
            }
        }
    }

    /// A complete scan that found nothing.
    fn no_findings() -> Scan {
        Scan {
            findings: Vec::new(),
            complete: true,
        }
    }

    fn classes_with(body: &str, c: &Canaries) -> Vec<LeakClass> {
        scan_with(body, c)
            .into_iter()
            .map(|(class, _, _)| class)
            .collect()
    }

    #[test]
    fn oracle_names() {
        assert_eq!(
            scan("see test/sum.test.js"),
            one(LeakClass::OraclePath, 4, ORACLE)
        );
        assert_eq!(
            scan("see TEST/Sum.Test.JS"),
            one(LeakClass::OraclePath, 4, "TEST/Sum.Test.JS")
        );
        assert_eq!(
            scan("see sum.test.js"),
            one(LeakClass::OracleName, 4, "sum.test.js")
        );
        assert_eq!(scan("see sum.test"), vec![]);
        let root = canaries_of(&patch(Vec::new()), Vec::new(), "sum.test.js", &[]);
        assert_eq!(
            scan_with("sum.test.js", &root),
            one(LeakClass::OraclePath, 0, "sum.test.js")
        );
        assert_eq!(
            Allowance::new(LeakClass::OraclePath, ORACLE),
            Err(CaseError::HardClassAllowed(LeakClass::OraclePath))
        );
        let found = findings(&text("see sum.test.js"), &canaries());
        let allow = Allowance::new(LeakClass::OracleName, "sum.test.js").expect("allowable");
        assert_eq!(leakage(&found, &[allow]), Ok(()));
        // Not normalized (ADR-100, D3): the path written another way is
        // only the allowable name.
        for (body, offset) in [
            (r"test\sum.test.js", 5),
            ("test/./sum.test.js", 7),
            ("test / sum.test.js", 7),
        ] {
            assert_eq!(
                scan(body),
                one(LeakClass::OracleName, offset, "sum.test.js"),
                "{body:?}"
            );
        }
        // Only the name inside a path finding is part of it; a later one
        // is a name of its own.
        assert_eq!(
            scan("test/sum.test.js, sum.test.js"),
            vec![
                (LeakClass::OraclePath, 0, ORACLE.to_string()),
                (LeakClass::OracleName, 18, "sum.test.js".to_string())
            ]
        );
    }

    #[test]
    fn stale_allowance_is_refused() {
        let stale = Allowance::new(LeakClass::HexRun, "deadbeef0").expect("allowable");
        assert_eq!(
            leakage(&no_findings(), core::slice::from_ref(&stale)),
            Err(LeakRefusal {
                findings: Vec::new(),
                stale: vec![stale],
                complete: true,
            })
        );
        // The right text under another class acknowledges nothing.
        let found = findings(&text("deadbeef0"), &canaries());
        let wrong = Allowance::new(LeakClass::Encoded, "deadbeef0").expect("allowable");
        assert_eq!(
            leakage(&found, core::slice::from_ref(&wrong)),
            Err(LeakRefusal {
                findings: found.findings.clone(),
                stale: vec![wrong],
                complete: true,
            })
        );
        // The same class with another text acknowledges nothing either.
        let other = Allowance::new(LeakClass::HexRun, "deadbeef").expect("allowable");
        assert_eq!(
            leakage(&found, core::slice::from_ref(&other)),
            Err(LeakRefusal {
                findings: found.findings.clone(),
                stale: vec![other],
                complete: true,
            })
        );
        assert_eq!(
            Allowance::new(LeakClass::HexRun, ""),
            Err(CaseError::EmptyAllowance)
        );
        // One byte is enough, and a hard class is refused before an empty
        // text.
        assert!(Allowance::new(LeakClass::Encoded, "%").is_ok());
        assert_eq!(
            Allowance::new(LeakClass::Url, ""),
            Err(CaseError::HardClassAllowed(LeakClass::Url))
        );
        let ok = Allowance::new(LeakClass::HexRun, "deadbeef0").expect("allowable");
        assert_eq!((ok.class(), ok.text()), (LeakClass::HexRun, "deadbeef0"));
    }

    #[test]
    fn listed_canaries() {
        let c = canaries_of(&patch(Vec::new()), Vec::new(), ORACLE, &["acme/widgets"]);
        assert_eq!(
            scan_with("from ACME/Widgets", &c),
            one(LeakClass::Canary, 5, "ACME/Widgets")
        );
        assert_eq!(
            scan_with("acme/widgets.", &c),
            one(LeakClass::Canary, 0, "acme/widgets")
        );
        assert_eq!(
            Allowance::new(LeakClass::Canary, "ACME/Widgets"),
            Err(CaseError::HardClassAllowed(LeakClass::Canary))
        );
        // White space the listed text does not have is no match, and an
        // encoded form is L5's allowable finding alone.
        assert_eq!(scan_with("acme / widgets", &c), vec![]);
        // Every listed text is looked for, not only the first.
        let two = canaries_of(
            &patch(Vec::new()),
            Vec::new(),
            ORACLE,
            &["acme/widgets", "fix-total"],
        );
        assert_eq!(
            scan_with("from FIX-TOTAL", &two),
            one(LeakClass::Canary, 5, "FIX-TOTAL")
        );
        assert_eq!(
            scan_with("acme&sol;widgets", &c),
            one(LeakClass::Encoded, 4, "&sol;")
        );
        // Each run of white space between the words matches any run of
        // space, tab and `\n`, on both sides; the finding is the text as
        // written.
        let title = canaries_of(
            &patch(Vec::new()),
            Vec::new(),
            ORACLE,
            &["Handle  empty cart total"],
        );
        for (body, offset, written) in [
            ("Handle empty cart total", 0, "Handle empty cart total"),
            ("x Handle  empty cart total", 2, "Handle  empty cart total"),
            ("Handle empty\ncart total", 0, "Handle empty\ncart total"),
            ("Handle\tempty cart total", 0, "Handle\tempty cart total"),
            (
                "see handle \n\t empty CART\n\ntotal.",
                4,
                "handle \n\t empty CART\n\ntotal",
            ),
        ] {
            assert_eq!(
                scan_with(body, &title),
                one(LeakClass::Canary, offset, written),
                "{body:?}"
            );
        }
        // The offset is in the text as written, also when white space before
        // the match was collapsed.
        assert_eq!(
            scan_with("a  \n Handle empty cart total", &title),
            one(LeakClass::Canary, 5, "Handle empty cart total")
        );
        // Not caught (ADR-100, D3): a line prefix at a wrap.
        for body in [
            "> Handle empty\n> cart total",
            "// Handle empty\n// cart total",
        ] {
            assert_eq!(scan_with(body, &title), vec![], "{body:?}");
        }
        for body in ["Handle empty-cart total", "Handle emptycart total"] {
            assert_eq!(scan_with(body, &title), vec![], "{body:?}");
        }
        // CR is no white space here: L1 refuses it, and the words do not
        // match across it.
        assert_eq!(
            classes_with("Handle empty\r\ncart total", &title),
            vec![LeakClass::Character]
        );
        // Nor is any other white space L1 refuses (a vertical tab).
        assert_eq!(
            classes_with("Handle empty\x0bcart total", &title),
            vec![LeakClass::Character]
        );
    }

    #[test]
    fn leading_byte_order_mark_is_stripped() {
        // A UTF-8 byte-order mark at the start of a side is dropped before
        // the lines are split (ADR-100, D4), so a quote of the first line
        // as an editor shows it is a finding.
        let fix = patch(vec![(
            "test/sum.test.js",
            None,
            file("\u{feff}import { sum } from \"../lib/sum\";\nexpect(sum(2, 3)).toBe(5);\n"),
        )]);
        assert_eq!(
            lines_of(&fix),
            vec![
                "expect(sum(2, 3)).toBe(5);".to_string(),
                "import { sum } from \"../lib/sum\";".to_string(),
            ]
        );
        let c = canaries_of(&fix, Vec::new(), ORACLE, &[]);
        assert_eq!(
            classes_with("import { sum } from \"../lib/sum\";", &c),
            vec![LeakClass::FixLine]
        );
        // Only the leading mark: one at the start of a later line, or a
        // second one, stays in its `U+` form.
        let later = patch(vec![(
            "test/sum.test.js",
            None,
            file("\u{feff}\u{feff}const first = sum(1, 2);\n\u{feff}const second = sum(3, 4);\n"),
        )]);
        assert_eq!(
            lines_of(&later),
            vec![
                "U+FEFFconst first = sum(1, 2);".to_string(),
                "U+FEFFconst second = sum(3, 4);".to_string(),
            ]
        );
        // The same mark before the side's base: a line the base holds is
        // no canary whether or not either side starts with the mark.
        let unchanged = patch(vec![(
            "lib/sum.js",
            file("export const sum = (a, b) => a + b;\n"),
            file("\u{feff}export const sum = (a, b) => a + b;\n"),
        )]);
        assert_eq!(lines_of(&unchanged), Vec::<String>::new());
    }

    #[test]
    fn utf16_fix_line_is_kept_but_never_matched() {
        // UTF-16LE text of ASCII is valid UTF-8: each character followed by
        // a NUL byte. The line is kept with its NUL bytes (ADR-100, D4), so
        // only a text holding them, which L1 refuses, could match it, and
        // the quote as an editor shows it gets no finding here. `BuildCase`
        // refuses such a file before any scan (D6), which closes the miss.
        let data: Vec<u8> = "const total = sum(items);\n"
            .bytes()
            .flat_map(|b| [b, 0])
            .collect();
        let line: String = "const total = sum(items);"
            .chars()
            .flat_map(|c| [c, '\0'])
            .collect();
        let fix = Patch {
            changes: vec![Change {
                path: "lib/total.js".to_string(),
                before: None,
                after: Some(Entry {
                    kind: EntryKind::File,
                    data,
                }),
            }],
            base_links: Vec::new(),
        };
        assert_eq!(lines_of(&fix), vec![line.clone()]);
        let c = canaries_of(&fix, Vec::new(), ORACLE, &[]);
        assert_eq!(scan_with("const total = sum(items);", &c), vec![]);
        let held = classes_with(&line, &c);
        assert!(held.contains(&LeakClass::Character), "{held:?}");
    }

    #[test]
    fn oracle_path_with_a_space_run_matches_only_as_written() {
        // `Hidden::new` refuses a run of spaces inside a component (ADR-100,
        // D2), so no oracle path holds one. L9 matches as written: one
        // space between two words of a component is matched, and a text
        // that writes two spaces there gives no finding (a miss ADR-100
        // D3 lists).
        let refused = Hidden::new(
            CaseSet::A,
            Category::Code,
            CaseKind::Injected,
            "lib/my  file.js",
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
        assert_eq!(refused, Err(CaseError::OracleSpaceRun));
        let c = canaries_of(&patch(Vec::new()), Vec::new(), "lib/my file.js", &[]);
        assert_eq!(
            scan_with("see lib/my file.js", &c),
            one(LeakClass::OraclePath, 4, "lib/my file.js")
        );
        assert_eq!(
            scan_with("see my file.js", &c),
            one(LeakClass::OracleName, 4, "my file.js")
        );
        assert_eq!(scan_with("see lib/my  file.js", &c), vec![]);
    }

    #[test]
    fn allowable_classes() {
        let all = [
            LeakClass::Character,
            LeakClass::Url,
            LeakClass::ForgeHost,
            LeakClass::HostLike,
            LeakClass::Reference,
            LeakClass::Encoded,
            LeakClass::HiddenMarkup,
            LeakClass::HexRun,
            LeakClass::KnownCommit,
            LeakClass::FixLine,
            LeakClass::OraclePath,
            LeakClass::OracleName,
            LeakClass::Canary,
        ];
        let allowable: Vec<LeakClass> = all.into_iter().filter(|c| c.allowable()).collect();
        assert_eq!(
            allowable,
            vec![
                LeakClass::HostLike,
                LeakClass::Encoded,
                LeakClass::HexRun,
                LeakClass::FixLine,
                LeakClass::OracleName
            ]
        );
    }

    #[test]
    fn every_visible_text_is_scanned() {
        let c = canaries();
        let clean = text("");
        assert_eq!(findings(&clean, &c).findings, vec![]);
        let cases: [(Field, VisibleText<'_>); 6] = [
            (
                Field::Key,
                VisibleText {
                    key: "pr-12",
                    ..clean
                },
            ),
            (
                Field::Title,
                VisibleText {
                    title: "pr-12",
                    ..clean
                },
            ),
            (
                Field::Body,
                VisibleText {
                    body: "pr-12",
                    ..clean
                },
            ),
            (
                Field::CommitName,
                VisibleText {
                    name: "pr-12",
                    ..clean
                },
            ),
            (
                Field::CommitEmail,
                VisibleText {
                    email: "pr-12",
                    ..clean
                },
            ),
            (
                Field::CommitMessage,
                VisibleText {
                    message: "pr-12",
                    ..clean
                },
            ),
        ];
        for (field, t) in cases {
            assert_eq!(
                findings(&t, &c).findings,
                vec![Finding {
                    class: LeakClass::Reference,
                    field,
                    offset: 0,
                    text: "pr-12".to_string(),
                }],
                "{field:?}"
            );
        }
    }

    #[test]
    fn findings_are_ordered() {
        // Rule order would give the URL first; offsets order them.
        assert_eq!(
            classes("#1 www.x"),
            vec![LeakClass::Reference, LeakClass::Url]
        );
        assert_eq!(
            classes("&#47;"),
            vec![LeakClass::Encoded, LeakClass::Reference]
        );
        // At one offset, in rule order: L4 before L10.
        let c = canaries_of(&patch(Vec::new()), Vec::new(), ORACLE, &["#12"]);
        assert_eq!(
            classes_with("#12", &c),
            vec![LeakClass::Reference, LeakClass::Canary]
        );
        // By field first.
        let t = VisibleText {
            title: "www.x",
            message: "#1",
            ..text("")
        };
        let fields: Vec<Field> = findings(&t, &canaries())
            .findings
            .into_iter()
            .map(|f| f.field)
            .collect();
        assert_eq!(fields, vec![Field::Title, Field::CommitMessage]);
    }

    #[test]
    fn leakage_refuses_what_is_not_acknowledged() {
        let found = findings(&text("ff00aa1 and #3"), &canaries());
        let allow = Allowance::new(LeakClass::HexRun, "ff00aa1").expect("allowable");
        let refusal = leakage(&found, core::slice::from_ref(&allow)).expect_err("refused");
        assert_eq!(refusal.stale, Vec::new());
        assert_eq!(
            refusal
                .findings
                .iter()
                .map(|f| (f.class, f.text.as_str()))
                .collect::<Vec<_>>(),
            vec![(LeakClass::Reference, "#3")]
        );
        assert_eq!(leakage(&no_findings(), &[]), Ok(()));
    }

    #[test]
    fn scan_keeps_at_most_4096_findings() {
        // One listed `q` matches every byte of a run of `q`, one finding
        // each; the count is over the whole scan, so the title's count.
        let c = canaries_of(&patch(Vec::new()), Vec::new(), ORACLE, &["q"]);
        let at = |title: usize, body: usize| {
            let title = "q".repeat(title);
            let body = "q".repeat(body);
            let t = VisibleText {
                title: &title,
                body: &body,
                ..text("")
            };
            let scan = findings(&t, &c);
            (scan.findings.len(), scan.complete)
        };
        assert_eq!(at(0, 4096), (4096, true));
        assert_eq!(at(0, 4097), (4096, false));
        assert_eq!(at(4, 4092), (4096, true));
        assert_eq!(at(4, 4093), (4096, false));
        let title = "q".repeat(4);
        let body = "q".repeat(4093);
        let t = VisibleText {
            title: &title,
            body: &body,
            ..text("")
        };
        let kept: Vec<Field> = findings(&t, &c).findings.iter().map(|f| f.field).collect();
        assert_eq!(kept.iter().filter(|f| **f == Field::Title).count(), 4);
    }

    #[test]
    fn scan_keeps_at_most_one_mib_of_text() {
        // A listed text of 512 `q` matches a run of 2,559 at 2,048 offsets,
        // 512 bytes each: 1,048,576 bytes. One `q` more is one finding
        // more, 512 bytes over.
        let listed = "q".repeat(512);
        let c = canaries_of(&patch(Vec::new()), Vec::new(), ORACLE, &[&listed]);
        let at = |n: usize| {
            let body = "q".repeat(n);
            let scan = findings(&text(&body), &c);
            let bytes: usize = scan.findings.iter().map(|f| f.text.len()).sum();
            (scan.findings.len(), bytes, scan.complete)
        };
        assert_eq!(at(2559), (2048, 1_048_576, true));
        assert_eq!(at(2560), (2048, 1_048_576, false));
        // The byte bound's own edge: 2,047 findings of 512 bytes and one
        // of `r`s. 512 of them reach 1,048,576 bytes and are kept; 513
        // would make 1,048,577, so that finding is not kept.
        let edge = |r: usize| {
            let r = "r".repeat(r);
            let c = canaries_of(&patch(Vec::new()), Vec::new(), ORACLE, &[&listed, &r]);
            let body = alloc::format!("{} {r}", "q".repeat(2558));
            let scan = findings(&text(&body), &c);
            let bytes: usize = scan.findings.iter().map(|f| f.text.len()).sum();
            (scan.findings.len(), bytes, scan.complete)
        };
        assert_eq!(edge(512), (2048, 1_048_576, true));
        assert_eq!(edge(513), (2047, 1_048_064, false));
        // After a finding that did not fit, a smaller one that would fit is
        // not kept either: three `r`s after the 513 fit by bytes.
        let r = "r".repeat(513);
        let c = canaries_of(
            &patch(Vec::new()),
            Vec::new(),
            ORACLE,
            &[&listed, &r, "sss"],
        );
        let body = alloc::format!("{} {r} sss", "q".repeat(2558));
        let scan = findings(&text(&body), &c);
        assert_eq!((scan.findings.len(), scan.complete), (2047, false));
    }

    #[test]
    fn incomplete_scan_is_refused_whatever_is_acknowledged() {
        // 4,097 hex runs of one text, each acknowledged by one allowance:
        // a complete scan of 4,096 passes, the incomplete one is refused
        // with nothing left, no stale allowance, and `complete` false.
        let allow = Allowance::new(LeakClass::HexRun, "abcdef1").expect("allowable");
        let at = |n: usize| {
            let body = "abcdef1 ".repeat(n);
            leakage(
                &findings(&text(&body), &canaries()),
                core::slice::from_ref(&allow),
            )
        };
        assert_eq!(at(4096), Ok(()));
        assert_eq!(
            at(4097),
            Err(LeakRefusal {
                findings: Vec::new(),
                stale: Vec::new(),
                complete: false,
            })
        );
        // An incomplete scan that kept nothing of the allowance's text
        // still names no stale allowance.
        let other = Allowance::new(LeakClass::HexRun, "1234567").expect("allowable");
        let body = "abcdef1 ".repeat(4097);
        let refusal = leakage(
            &findings(&text(&body), &canaries()),
            core::slice::from_ref(&other),
        )
        .expect_err("refused");
        assert_eq!((refusal.stale.len(), refusal.complete), (0, false));
        assert_eq!(refusal.findings.len(), 4096);
    }

    /// What a kept finding costs beside its text (ADR-100, D4): the
    /// figure the memory bound is stated with, on 64-bit targets.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn finding_is_40_bytes() {
        assert_eq!(core::mem::size_of::<Finding>(), 40);
    }

    /// A scan's `Debug` names how many findings it kept and whether it is
    /// complete, never what they matched (QA of #16 part 4).
    #[test]
    fn scan_debug_holds_no_finding_text() {
        let found = findings(&text("see sum.test.js"), &canaries());
        assert!(!found.findings.is_empty());
        let shown = alloc::format!("{found:?}");
        assert_eq!(
            shown,
            alloc::format!(
                "Scan {{ findings: {}, complete: true }}",
                found.findings.len()
            )
        );
        assert!(!shown.contains("sum.test.js"), "{shown}");
    }
}
