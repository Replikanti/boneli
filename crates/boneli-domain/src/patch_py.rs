//! The lexical Python layer of the disabled-test rule (ADR-124; the JS/TS
//! layer is `patch_js`, ADR-013 D7).
//!
//! The authoritative check is the dynamic "previously green" check of the
//! fix gate (#17); this layer refuses too much rather than too little.
//!
//! - A marker is a name in code, wherever it stands, or a string literal
//!   that is exactly the name. Names are compared in the form Python gives
//!   identifiers, NFKC ([`nfkc_ascii`]).
//! - Three kinds of test declarations are counted: functions `test*`,
//!   classes `Test*` and classes whose header names a base with `Test` in
//!   it ([`Declarations`]).
//!
//! Comments and strings hold neither, which is safe because a small lexer
//! tells them from code by CPython's own rules. The one thing it cannot
//! know is the Python version, and the versions read f-strings in three
//! ways ([`Reading`]). Every text is read in all of them and the bound that
//! refuses wins: a marker of the after side counts when any reading puts it
//! in code and one of the base only when all do; declarations run in mirror
//! image. Positions are byte offsets; the work is linear in the text, with
//! no recursion.

use alloc::borrow::Cow;
use alloc::vec::Vec;

/// The number of [`PyMarker`]s.
pub const PY_MARKERS: usize = 16;

/// A name that skips a Python test or expects it to fail (ADR-124, D1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PyMarker {
    /// `skip` (`pytest.mark.skip`, `pytest.skip`, `unittest.skip`).
    Skip,
    /// `skipif` (pytest).
    Skipif,
    /// `xfail` (pytest).
    Xfail,
    /// `importorskip` (pytest).
    Importorskip,
    /// `Skipped`, the exception behind `pytest.skip`.
    SkippedException,
    /// `XFailed`, the exception behind `pytest.xfail`.
    XFailedException,
    /// `skipIf` (unittest).
    SkipIf,
    /// `skipUnless` (unittest).
    SkipUnless,
    /// `skipTest`, the method of `unittest.TestCase`.
    SkipTestMethod,
    /// `SkipTest`, the exception of unittest.
    SkipTestException,
    /// `expectedFailure` (unittest).
    ExpectedFailure,
    /// `__unittest_expecting_failure__`, the attribute `expectedFailure`
    /// sets.
    DunderExpectingFailure,
    /// `skipIfDBFeature` (Django).
    SkipIfDbFeature,
    /// `skipUnlessDBFeature` (Django).
    SkipUnlessDbFeature,
    /// `skipUnlessAnyDBFeature` (Django).
    SkipUnlessAnyDbFeature,
    /// `__test__`, which takes a class or a module out of the collection.
    DunderTest,
}

impl PyMarker {
    /// Every marker, in order.
    pub const ALL: [PyMarker; PY_MARKERS] = [
        PyMarker::Skip,
        PyMarker::Skipif,
        PyMarker::Xfail,
        PyMarker::Importorskip,
        PyMarker::SkippedException,
        PyMarker::XFailedException,
        PyMarker::SkipIf,
        PyMarker::SkipUnless,
        PyMarker::SkipTestMethod,
        PyMarker::SkipTestException,
        PyMarker::ExpectedFailure,
        PyMarker::DunderExpectingFailure,
        PyMarker::SkipIfDbFeature,
        PyMarker::SkipUnlessDbFeature,
        PyMarker::SkipUnlessAnyDbFeature,
        PyMarker::DunderTest,
    ];

    /// The identifier.
    pub fn name(self) -> &'static str {
        self.label().strip_prefix("py-").unwrap_or("")
    }

    /// The identifier with the prefix `py-`, which tells it from the JS/TS
    /// marker of the same name.
    pub fn label(self) -> &'static str {
        match self {
            PyMarker::Skip => "py-skip",
            PyMarker::Skipif => "py-skipif",
            PyMarker::Xfail => "py-xfail",
            PyMarker::Importorskip => "py-importorskip",
            PyMarker::SkippedException => "py-Skipped",
            PyMarker::XFailedException => "py-XFailed",
            PyMarker::SkipIf => "py-skipIf",
            PyMarker::SkipUnless => "py-skipUnless",
            PyMarker::SkipTestMethod => "py-skipTest",
            PyMarker::SkipTestException => "py-SkipTest",
            PyMarker::ExpectedFailure => "py-expectedFailure",
            PyMarker::DunderExpectingFailure => "py-__unittest_expecting_failure__",
            PyMarker::SkipIfDbFeature => "py-skipIfDBFeature",
            PyMarker::SkipUnlessDbFeature => "py-skipUnlessDBFeature",
            PyMarker::SkipUnlessAnyDbFeature => "py-skipUnlessAnyDBFeature",
            PyMarker::DunderTest => "py-__test__",
        }
    }

    /// Its position in [`PyMarker::ALL`].
    pub fn index(self) -> usize {
        self as usize
    }

    /// The marker whose name is exactly `name`.
    fn of(name: &[u8]) -> Option<PyMarker> {
        PyMarker::ALL
            .into_iter()
            .find(|m| m.name().as_bytes() == name)
    }
}

/// The code points outside ASCII that may stand in an identifier and whose
/// NFKC form is ASCII letters: first, last and the form of the first; the
/// others of a row follow it in ASCII order.
///
/// Generated from UnicodeData.txt (the full compatibility decomposition)
/// and DerivedCoreProperties.txt (`XID_Continue`) of Unicode 18.0.0, 864
/// code points (ADR-124, D2 records the method); the test
/// `nfkc_table_matches_unicode` holds their number and checksum.
#[rustfmt::skip]
const NFKC: [(char, char, &str); 179] = [
    ('\u{AA}', '\u{AA}', "a"),
    ('\u{BA}', '\u{BA}', "o"),
    ('\u{132}', '\u{132}', "IJ"),
    ('\u{133}', '\u{133}', "ij"),
    ('\u{17F}', '\u{17F}', "s"),
    ('\u{1C7}', '\u{1C7}', "LJ"),
    ('\u{1C8}', '\u{1C8}', "Lj"),
    ('\u{1C9}', '\u{1C9}', "lj"),
    ('\u{1CA}', '\u{1CA}', "NJ"),
    ('\u{1CB}', '\u{1CB}', "Nj"),
    ('\u{1CC}', '\u{1CC}', "nj"),
    ('\u{1F1}', '\u{1F1}', "DZ"),
    ('\u{1F2}', '\u{1F2}', "Dz"),
    ('\u{1F3}', '\u{1F3}', "dz"),
    ('\u{2B0}', '\u{2B0}', "h"),
    ('\u{2B2}', '\u{2B2}', "j"),
    ('\u{2B3}', '\u{2B3}', "r"),
    ('\u{2B7}', '\u{2B7}', "w"),
    ('\u{2B8}', '\u{2B8}', "y"),
    ('\u{2E1}', '\u{2E1}', "l"),
    ('\u{2E2}', '\u{2E2}', "s"),
    ('\u{2E3}', '\u{2E3}', "x"),
    ('\u{1D2C}', '\u{1D2C}', "A"),
    ('\u{1D2E}', '\u{1D2E}', "B"),
    ('\u{1D30}', '\u{1D31}', "D"),
    ('\u{1D33}', '\u{1D3A}', "G"),
    ('\u{1D3C}', '\u{1D3C}', "O"),
    ('\u{1D3E}', '\u{1D3E}', "P"),
    ('\u{1D3F}', '\u{1D3F}', "R"),
    ('\u{1D40}', '\u{1D41}', "T"),
    ('\u{1D42}', '\u{1D42}', "W"),
    ('\u{1D43}', '\u{1D43}', "a"),
    ('\u{1D47}', '\u{1D47}', "b"),
    ('\u{1D48}', '\u{1D49}', "d"),
    ('\u{1D4D}', '\u{1D4D}', "g"),
    ('\u{1D4F}', '\u{1D4F}', "k"),
    ('\u{1D50}', '\u{1D50}', "m"),
    ('\u{1D52}', '\u{1D52}', "o"),
    ('\u{1D56}', '\u{1D56}', "p"),
    ('\u{1D57}', '\u{1D58}', "t"),
    ('\u{1D5B}', '\u{1D5B}', "v"),
    ('\u{1D62}', '\u{1D62}', "i"),
    ('\u{1D63}', '\u{1D63}', "r"),
    ('\u{1D64}', '\u{1D65}', "u"),
    ('\u{1D9C}', '\u{1D9C}', "c"),
    ('\u{1DA0}', '\u{1DA0}', "f"),
    ('\u{1DBB}', '\u{1DBB}', "z"),
    ('\u{2071}', '\u{2071}', "i"),
    ('\u{207F}', '\u{207F}', "n"),
    ('\u{2090}', '\u{2090}', "a"),
    ('\u{2091}', '\u{2091}', "e"),
    ('\u{2092}', '\u{2092}', "o"),
    ('\u{2093}', '\u{2093}', "x"),
    ('\u{2095}', '\u{2095}', "h"),
    ('\u{2096}', '\u{2099}', "k"),
    ('\u{209A}', '\u{209A}', "p"),
    ('\u{209B}', '\u{209C}', "s"),
    ('\u{209D}', '\u{209D}', "w"),
    ('\u{209E}', '\u{209F}', "y"),
    ('\u{2102}', '\u{2102}', "C"),
    ('\u{210A}', '\u{210A}', "g"),
    ('\u{210B}', '\u{210B}', "H"),
    ('\u{210C}', '\u{210C}', "H"),
    ('\u{210D}', '\u{210D}', "H"),
    ('\u{210E}', '\u{210E}', "h"),
    ('\u{2110}', '\u{2110}', "I"),
    ('\u{2111}', '\u{2111}', "I"),
    ('\u{2112}', '\u{2112}', "L"),
    ('\u{2113}', '\u{2113}', "l"),
    ('\u{2115}', '\u{2115}', "N"),
    ('\u{2119}', '\u{211B}', "P"),
    ('\u{211C}', '\u{211C}', "R"),
    ('\u{211D}', '\u{211D}', "R"),
    ('\u{2124}', '\u{2124}', "Z"),
    ('\u{2128}', '\u{2128}', "Z"),
    ('\u{212A}', '\u{212A}', "K"),
    ('\u{212C}', '\u{212D}', "B"),
    ('\u{212F}', '\u{212F}', "e"),
    ('\u{2130}', '\u{2131}', "E"),
    ('\u{2133}', '\u{2133}', "M"),
    ('\u{2134}', '\u{2134}', "o"),
    ('\u{2139}', '\u{2139}', "i"),
    ('\u{2145}', '\u{2145}', "D"),
    ('\u{2146}', '\u{2147}', "d"),
    ('\u{2148}', '\u{2149}', "i"),
    ('\u{2160}', '\u{2160}', "I"),
    ('\u{2161}', '\u{2161}', "II"),
    ('\u{2162}', '\u{2162}', "III"),
    ('\u{2163}', '\u{2163}', "IV"),
    ('\u{2164}', '\u{2164}', "V"),
    ('\u{2165}', '\u{2165}', "VI"),
    ('\u{2166}', '\u{2166}', "VII"),
    ('\u{2167}', '\u{2167}', "VIII"),
    ('\u{2168}', '\u{2168}', "IX"),
    ('\u{2169}', '\u{2169}', "X"),
    ('\u{216A}', '\u{216A}', "XI"),
    ('\u{216B}', '\u{216B}', "XII"),
    ('\u{216C}', '\u{216C}', "L"),
    ('\u{216D}', '\u{216E}', "C"),
    ('\u{216F}', '\u{216F}', "M"),
    ('\u{2170}', '\u{2170}', "i"),
    ('\u{2171}', '\u{2171}', "ii"),
    ('\u{2172}', '\u{2172}', "iii"),
    ('\u{2173}', '\u{2173}', "iv"),
    ('\u{2174}', '\u{2174}', "v"),
    ('\u{2175}', '\u{2175}', "vi"),
    ('\u{2176}', '\u{2176}', "vii"),
    ('\u{2177}', '\u{2177}', "viii"),
    ('\u{2178}', '\u{2178}', "ix"),
    ('\u{2179}', '\u{2179}', "x"),
    ('\u{217A}', '\u{217A}', "xi"),
    ('\u{217B}', '\u{217B}', "xii"),
    ('\u{217C}', '\u{217C}', "l"),
    ('\u{217D}', '\u{217E}', "c"),
    ('\u{217F}', '\u{217F}', "m"),
    ('\u{2C7C}', '\u{2C7C}', "j"),
    ('\u{2C7D}', '\u{2C7D}', "V"),
    ('\u{A7F1}', '\u{A7F1}', "S"),
    ('\u{A7F2}', '\u{A7F2}', "C"),
    ('\u{A7F3}', '\u{A7F3}', "F"),
    ('\u{A7F4}', '\u{A7F4}', "Q"),
    ('\u{FB00}', '\u{FB00}', "ff"),
    ('\u{FB01}', '\u{FB01}', "fi"),
    ('\u{FB02}', '\u{FB02}', "fl"),
    ('\u{FB03}', '\u{FB03}', "ffi"),
    ('\u{FB04}', '\u{FB04}', "ffl"),
    ('\u{FB05}', '\u{FB05}', "st"),
    ('\u{FB06}', '\u{FB06}', "st"),
    ('\u{FE33}', '\u{FE33}', "_"),
    ('\u{FE34}', '\u{FE34}', "_"),
    ('\u{FE4D}', '\u{FE4D}', "_"),
    ('\u{FE4E}', '\u{FE4E}', "_"),
    ('\u{FE4F}', '\u{FE4F}', "_"),
    ('\u{FF21}', '\u{FF3A}', "A"),
    ('\u{FF3F}', '\u{FF3F}', "_"),
    ('\u{FF41}', '\u{FF5A}', "a"),
    ('\u{107A5}', '\u{107A5}', "q"),
    ('\u{1D400}', '\u{1D419}', "A"),
    ('\u{1D41A}', '\u{1D433}', "a"),
    ('\u{1D434}', '\u{1D44D}', "A"),
    ('\u{1D44E}', '\u{1D454}', "a"),
    ('\u{1D456}', '\u{1D467}', "i"),
    ('\u{1D468}', '\u{1D481}', "A"),
    ('\u{1D482}', '\u{1D49B}', "a"),
    ('\u{1D49C}', '\u{1D49C}', "A"),
    ('\u{1D49E}', '\u{1D49F}', "C"),
    ('\u{1D4A2}', '\u{1D4A2}', "G"),
    ('\u{1D4A5}', '\u{1D4A6}', "J"),
    ('\u{1D4A9}', '\u{1D4AC}', "N"),
    ('\u{1D4AE}', '\u{1D4B5}', "S"),
    ('\u{1D4B6}', '\u{1D4B9}', "a"),
    ('\u{1D4BB}', '\u{1D4BB}', "f"),
    ('\u{1D4BD}', '\u{1D4C3}', "h"),
    ('\u{1D4C5}', '\u{1D4CF}', "p"),
    ('\u{1D4D0}', '\u{1D4E9}', "A"),
    ('\u{1D4EA}', '\u{1D503}', "a"),
    ('\u{1D504}', '\u{1D505}', "A"),
    ('\u{1D507}', '\u{1D50A}', "D"),
    ('\u{1D50D}', '\u{1D514}', "J"),
    ('\u{1D516}', '\u{1D51C}', "S"),
    ('\u{1D51E}', '\u{1D537}', "a"),
    ('\u{1D538}', '\u{1D539}', "A"),
    ('\u{1D53B}', '\u{1D53E}', "D"),
    ('\u{1D540}', '\u{1D544}', "I"),
    ('\u{1D546}', '\u{1D546}', "O"),
    ('\u{1D54A}', '\u{1D550}', "S"),
    ('\u{1D552}', '\u{1D56B}', "a"),
    ('\u{1D56C}', '\u{1D585}', "A"),
    ('\u{1D586}', '\u{1D59F}', "a"),
    ('\u{1D5A0}', '\u{1D5B9}', "A"),
    ('\u{1D5BA}', '\u{1D5D3}', "a"),
    ('\u{1D5D4}', '\u{1D5ED}', "A"),
    ('\u{1D5EE}', '\u{1D607}', "a"),
    ('\u{1D608}', '\u{1D621}', "A"),
    ('\u{1D622}', '\u{1D63B}', "a"),
    ('\u{1D63C}', '\u{1D655}', "A"),
    ('\u{1D656}', '\u{1D66F}', "a"),
    ('\u{1D670}', '\u{1D689}', "A"),
    ('\u{1D68A}', '\u{1D6A3}', "a"),
];

/// Appends the NFKC form of a code point outside ASCII to `out` when that
/// form is ASCII letters or `_` and the code point may stand in an
/// identifier; otherwise appends nothing and returns false (ADR-124, D2).
///
/// NFKC decomposes every code point by itself, and composing the result
/// never gives an ASCII character, so an identifier is ASCII after NFKC
/// exactly when each of its code points is ASCII or in this table.
fn nfkc_ascii(c: char, out: &mut Vec<u8>) -> bool {
    let at = NFKC.partition_point(|(_, last, _)| *last < c);
    let Some((first, _, text)) = NFKC.get(at).filter(|(first, _, _)| *first <= c) else {
        return false;
    };
    let step = u32::from(c).saturating_sub(u32::from(*first));
    match (text.as_bytes(), u8::try_from(step)) {
        ([letter], Ok(step)) => out.push(letter.saturating_add(step)),
        (letters, _) => out.extend_from_slice(letters),
    }
    true
}

/// An identifier as Python compares it. A code point whose NFKC form is not
/// ASCII becomes a 0 byte, which no name here holds. A combining mark
/// (U+0300 to U+036F, the only marks that compose with an ASCII letter)
/// may change the last letter before it (`t` and U+0307 are `\u{1E6B}`):
/// with `sure`, for a lower bound, that letter becomes a 0 byte too.
fn normalized(word: &str, sure: bool) -> Cow<'_, [u8]> {
    if word.is_ascii() {
        return Cow::Borrowed(word.as_bytes());
    }
    let mut out = Vec::with_capacity(word.len());
    let mut letter = None;
    for c in word.chars() {
        if let Ok(byte) = u8::try_from(u32::from(c))
            && byte.is_ascii()
        {
            out.push(byte);
        } else if !nfkc_ascii(c, &mut out) {
            if sure
                && matches!(c, '\u{300}'..='\u{36F}')
                && let Some(slot) = letter.and_then(|at: usize| out.get_mut(at))
            {
                *slot = 0;
            }
            out.push(0);
            continue;
        }
        letter = out.len().checked_sub(1);
    }
    Cow::Owned(out)
}

/// How a Python version reads an f-string (ADR-124, D1).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// Before 3.12: one plain string, whose first unescaped quote ends it.
    Whole,
    /// Early 3.12 (3.12.0 to 3.12.4): replacement fields are code,
    /// and a format spec goes on after a field nested in it, so `{{` there
    /// opens a field and a line end returns to code (3.12.0 refuses the
    /// line end).
    SpecGoesOn,
    /// 3.12.5 and later: as above, but after a nested field `{{` is a
    /// literal brace again.
    SpecEnds,
}

const READINGS: [Reading; 3] = [Reading::Whole, Reading::SpecGoesOn, Reading::SpecEnds];

/// An f-string (or t-string) being read.
struct Open {
    quote: u8,
    triple: bool,
    raw: bool,
    /// The replacement fields open, one nested in the spec of the next.
    fields: usize,
    /// The brackets open in them, the fields' own braces included; equal
    /// to `fields` at the top level of the innermost field.
    depth: usize,
    /// Whether the text is a format spec no nested field interrupted.
    spec: bool,
    /// Whether the position is in a field's expression.
    code: bool,
}

/// What the lexer found.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Token {
    /// A name, a keyword or a number.
    Word { start: usize, end: usize },
    /// A whole string literal without replacement fields; `from..to` is
    /// its raw content.
    Literal {
        start: usize,
        from: usize,
        to: usize,
    },
    /// A part of an f-string outside its fields.
    Part,
    /// A comment.
    Comment,
    /// Any other character of code.
    Mark { at: usize, byte: u8 },
}

/// A lexer for strings, comments and names by the rules of CPython's
/// tokenizer: LF, CR LF and a lone CR end a line, a `\` escapes the next
/// character in every string, raw ones included, a string in single quotes
/// ends at a line end at the latest (an error in Python, code again here),
/// and a `\` before a line end joins the lines.
struct Lexer<'a> {
    text: &'a str,
    at: usize,
    reading: Reading,
    open: Vec<Open>,
    /// Whether a line end that no `\` joins stands right before the token
    /// read last, or before the comment before it.
    line_end: bool,
    /// The steps of every loop, so a test can pin that they grow linearly
    /// without a clock.
    work: usize,
}

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || !byte.is_ascii()
}

fn is_line_end(byte: u8) -> bool {
    matches!(byte, b'\n' | b'\r')
}

/// Whether a word right before a quote is a string prefix: (raw, has
/// replacement fields).
fn prefix(word: &[u8]) -> Option<(bool, bool)> {
    let is = |names: &[&str]| {
        names
            .iter()
            .any(|n| n.as_bytes().eq_ignore_ascii_case(word))
    };
    if is(&["b", "u"]) {
        Some((false, false))
    } else if is(&["r", "br", "rb"]) {
        Some((true, false))
    } else if is(&["f", "t"]) {
        Some((false, true))
    } else if is(&["fr", "rf", "tr", "rt"]) {
        Some((true, true))
    } else {
        None
    }
}

impl<'a> Lexer<'a> {
    fn new(text: &'a str, reading: Reading) -> Lexer<'a> {
        Lexer {
            text,
            at: if text.starts_with('\u{FEFF}') { 3 } else { 0 },
            reading,
            open: Vec::new(),
            line_end: true,
            work: 0,
        }
    }

    fn byte(&self, at: usize) -> Option<u8> {
        self.text.as_bytes().get(at).copied()
    }

    /// Steps over the `\` at the position and what it escapes, CR LF as
    /// one line end.
    fn escape(&mut self) {
        let crlf = self.byte(self.at + 1) == Some(b'\r') && self.byte(self.at + 2) == Some(b'\n');
        self.at += if crlf { 3 } else { 2 };
    }

    /// The closing quotes at the position, if they stand there.
    fn closes(&self, quote: u8, triple: bool) -> Option<usize> {
        let is = |k| self.byte(self.at + k) == Some(quote);
        if triple {
            (is(0) && is(1) && is(2)).then_some(3)
        } else {
            is(0).then_some(1)
        }
    }

    fn next(&mut self) -> Option<Token> {
        if self.open.last().is_some_and(|open| !open.code) {
            self.byte(self.at)?;
            return Some(self.part(None));
        }
        let first = loop {
            let byte = self.byte(self.at)?;
            let joins = byte == b'\\' && self.byte(self.at + 1).is_some_and(is_line_end);
            if joins {
                self.escape();
            } else if is_line_end(byte) {
                self.line_end = true;
                self.at += 1;
            } else if matches!(byte, b' ' | b'\t' | b'\x0C') {
                self.at += 1;
            } else {
                break byte;
            }
            self.work += 1;
        };
        let start = self.at;
        if first == b'#' {
            while self.byte(self.at).is_some_and(|b| !is_line_end(b)) {
                self.at += 1;
                self.work += 1;
            }
            return Some(Token::Comment);
        }
        if matches!(first, b'\'' | b'"') {
            return Some(self.string(start, false, false));
        }
        if is_word(first) {
            while self.byte(self.at).is_some_and(is_word) {
                self.at += 1;
                self.work += 1;
            }
            let end = self.at;
            if matches!(self.byte(end), Some(b'\'' | b'"'))
                && let Some((raw, fields)) = self.text.as_bytes().get(start..end).and_then(prefix)
            {
                return Some(self.string(start, raw, fields));
            }
            return Some(Token::Word { start, end });
        }
        self.at += 1;
        self.work += 1;
        if let Some(open) = self.open.last_mut() {
            open.bracket(first);
        }
        Some(Token::Mark {
            at: start,
            byte: first,
        })
    }

    /// The string whose opening quote is at the position; `start` is where
    /// its prefix starts.
    fn string(&mut self, start: usize, raw: bool, fields: bool) -> Token {
        let quote = self.byte(self.at).unwrap_or(b'"');
        let triple = self.closes(quote, true).is_some();
        self.at += if triple { 3 } else { 1 };
        let from = self.at;
        if fields && self.reading != Reading::Whole {
            self.open.push(Open {
                quote,
                triple,
                raw,
                fields: 0,
                depth: 0,
                spec: false,
                code: false,
            });
            return self.part(Some((start, from)));
        }
        while let Some(byte) = self.byte(self.at) {
            self.work += 1;
            if let Some(width) = self.closes(quote, triple) {
                let to = self.at;
                self.at += width;
                return Token::Literal { start, from, to };
            }
            if byte == b'\\' {
                self.escape();
            } else if !triple && is_line_end(byte) {
                break;
            } else {
                self.at += 1;
            }
        }
        // Never closed: an error in Python.
        Token::Part
    }

    /// The text of the innermost f-string from the position up to the next
    /// field's expression or the end of the string. `whole` is its start
    /// and the start of its content when nothing of it was read yet.
    fn part(&mut self, whole: Option<(usize, usize)>) -> Token {
        // Inside `\N{...}`, whose braces are no field.
        let mut named = false;
        while let Some(byte) = self.byte(self.at) {
            self.work += 1;
            let next = self.byte(self.at + 1);
            let Some(open) = self.open.last_mut() else {
                break;
            };
            let (quote, triple) = (open.quote, open.triple);
            match byte {
                b'{' => {
                    let in_spec =
                        open.fields > 0 && (open.spec || self.reading == Reading::SpecGoesOn);
                    self.at += 1;
                    named = false;
                    if next == Some(b'{') && !in_spec {
                        self.at += 1;
                        continue;
                    }
                    open.fields += 1;
                    open.depth += 1;
                    open.spec = false;
                    open.code = true;
                    return Token::Part;
                }
                b'}' => {
                    self.at += 1;
                    if named {
                        named = false;
                    } else if open.fields == 0 {
                        if next == Some(b'}') {
                            self.at += 1;
                        }
                    } else {
                        open.fields -= 1;
                        open.depth = open.fields;
                        open.spec = false;
                    }
                }
                b'\\' if matches!(next, Some(b'{' | b'}')) => self.at += 1,
                b'\\' => {
                    named |= next == Some(b'N')
                        && !open.raw
                        && self.text.as_bytes().get(self.at + 2) == Some(&b'{');
                    self.escape();
                    if named && self.byte(self.at) == Some(b'{') {
                        self.at += 1;
                    }
                }
                _ if !triple && is_line_end(byte) => {
                    let in_spec =
                        open.spec || (open.fields > 0 && self.reading == Reading::SpecGoesOn);
                    if in_spec {
                        // CPython takes a line end for the end of the spec.
                        open.spec = false;
                        open.code = true;
                    } else {
                        self.open.pop();
                    }
                    return Token::Part;
                }
                _ => {
                    let Some(width) = self.closes(quote, triple) else {
                        self.at += 1;
                        continue;
                    };
                    let to = self.at;
                    self.at += width;
                    self.open.pop();
                    return match whole {
                        Some((start, from)) => Token::Literal { start, from, to },
                        None => Token::Part,
                    };
                }
            }
        }
        Token::Part
    }
}

impl Open {
    /// Follows a character of a field's expression: the brackets, the `:`
    /// that starts its format spec and the `}` that ends it.
    fn bracket(&mut self, byte: u8) {
        match byte {
            b'(' | b'[' | b'{' => self.depth += 1,
            b':' if self.depth == self.fields => {
                self.spec = true;
                self.code = false;
            }
            b')' | b']' => self.depth = self.depth.saturating_sub(1),
            b'}' => {
                self.depth = self.depth.saturating_sub(1);
                if self.depth < self.fields {
                    self.fields -= 1;
                    self.depth = self.fields;
                    self.spec = false;
                    self.code = false;
                }
            }
            _ => {}
        }
    }
}

/// What is known of a logical line that starts with the word `case`, which
/// is also an ordinary name. Python decides by the whole line; here the
/// token after the word does, where it can.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pattern {
    /// No pattern, or past its end.
    No,
    /// Right after the word.
    Starts,
    /// A name or a pattern: `case (`, `case [`, `case -` and `case *`.
    Maybe,
    /// A pattern.
    Yes,
}

impl Pattern {
    /// What the token after `case` says; `word` is its text if it is a
    /// word, `next` the byte after it if it is a single character.
    fn after_case(token: Token, word: &str, next: Option<u8>) -> Pattern {
        const OPERATORS: [&str; 6] = ["and", "if", "in", "is", "not", "or"];
        match token {
            Token::Mark { byte, .. } => match byte {
                b'(' | b'[' | b'-' | b'*' => Pattern::Maybe,
                // No name stands before a `{`.
                b'{' => Pattern::Yes,
                // The number `.5`, not the attribute of a name.
                b'.' if next.is_some_and(|b| b.is_ascii_digit()) => Pattern::Yes,
                _ => Pattern::No,
            },
            Token::Word { .. } if OPERATORS.contains(&word) => Pattern::No,
            // Another word or a string follows no name.
            _ => Pattern::Yes,
        }
    }
}

/// Follows the brackets and the logical lines of the code, to tell a
/// keyword argument of a call from every other name before a `=`.
struct Arguments {
    /// Whether to name only what is a marker for certain, for the base.
    sure: bool,
    /// The open brackets, innermost last: the f-strings open around it, and
    /// whether it holds the arguments of a call.
    open: Vec<(usize, bool)>,
    /// The number of open brackets at which the parameters or bases of a
    /// `def` or `class` would open.
    header: Option<usize>,
    /// Whether this is the pattern of a `case`, where `object(skip=x)`
    /// reads the attribute.
    pattern: Pattern,
    /// Whether the token before can stand before an argument, `(` or `,`.
    separated: bool,
}

impl Arguments {
    /// Follows a token of code. `word` is its text if it is a word, `next`
    /// the byte after it if it is a single character, `strings` the number of f-strings open around it, and `first`
    /// whether a line end stands before it.
    fn follow(&mut self, token: Token, word: &str, next: Option<u8>, strings: usize, first: bool) {
        while self.open.last().is_some_and(|(level, _)| *level > strings) {
            self.open.pop();
        }
        let depth = self.open.len();
        if first && depth == 0 && strings == 0 {
            self.pattern = if word == "case" {
                Pattern::Starts
            } else {
                Pattern::No
            };
            self.header = None;
        } else if self.pattern == Pattern::Starts {
            self.pattern = Pattern::after_case(token, word, next);
        } else if word == "if" && depth == 0 && strings == 0 {
            // The guard after a pattern is an expression.
            self.pattern = Pattern::No;
        }
        self.separated = false;
        match token {
            Token::Word { .. } if matches!(word, "def" | "class") => self.header = Some(depth),
            Token::Mark { byte, .. } => match byte {
                b'(' | b'[' | b'{' => {
                    let header = byte == b'(' && self.header == Some(depth);
                    if header {
                        self.header = None;
                    }
                    self.open.push((strings, byte == b'(' && !header));
                    self.separated = byte == b'(';
                }
                b')' | b']' | b'}' => {
                    // The `}` of a field has no bracket of its own here.
                    if self.open.last().is_some_and(|(level, _)| *level == strings) {
                        self.open.pop();
                    }
                }
                b':' => {
                    if self.header == Some(depth) {
                        self.header = None;
                    }
                    // Outside brackets it ends the pattern of a `case`.
                    if depth == 0 && strings == 0 {
                        self.pattern = Pattern::No;
                    }
                }
                _ => self.separated = byte == b',',
            },
            _ => {}
        }
    }

    /// Whether a name after the last token followed is, before a `=`, a
    /// keyword argument of a call; with `sure`, also whether it may be one.
    fn named(&self) -> bool {
        let pattern = match self.pattern {
            Pattern::Yes => true,
            Pattern::Maybe => !self.sure,
            Pattern::No | Pattern::Starts => false,
        };
        self.separated && !pattern && self.open.last().is_some_and(|(_, call)| *call)
    }
}

/// Something a text is searched for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Item {
    Marker(PyMarker),
    /// A function `test*`.
    Function,
    /// A class `Test*`.
    Class,
    /// A class with a base whose name holds `Test`.
    Based,
}

/// Where the search for declarations is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Declaration {
    None,
    /// After `def`.
    Def,
    /// After `class`.
    Class,
    /// After a class's name, or its type parameters.
    Name,
    /// In the type parameters, with this many brackets open.
    Parameters(usize),
    /// In the bases, with this many brackets open.
    Bases(usize),
}

impl Declaration {
    /// The search after a character of code that is no word.
    fn after(self, byte: u8) -> Declaration {
        let brackets = |open: usize| match byte {
            b'(' | b'[' | b'{' => open + 1,
            b')' | b']' | b'}' => open.saturating_sub(1),
            _ => open,
        };
        match self {
            Declaration::Name if byte == b'[' => Declaration::Parameters(1),
            Declaration::Name if byte == b'(' => Declaration::Bases(1),
            Declaration::Parameters(open) => match brackets(open) {
                0 => Declaration::Name,
                open => Declaration::Parameters(open),
            },
            Declaration::Bases(open) => match brackets(open) {
                0 => Declaration::None,
                open => Declaration::Bases(open),
            },
            _ => Declaration::None,
        }
    }
}

/// Every item one reading of the text puts in code, with its offset, each
/// once, and the steps it took. With `sure`, a `skip=` that may be the
/// keyword of a call is no marker ([`Pattern`]), and a test's name counts only when
/// it is one for certain ([`normalized`]).
fn scan(text: &str, reading: Reading, sure: bool) -> (Vec<(usize, Item)>, usize) {
    let mut lexer = Lexer::new(text, reading);
    let mut found = Vec::new();
    let mut declaration = Declaration::None;
    let mut arguments = Arguments {
        open: Vec::new(),
        header: None,
        sure,
        pattern: Pattern::No,
        separated: false,
    };
    // A `skip` in the place of an argument, whose next token is not known
    // yet: right before a single `=` it is a keyword, not a marker.
    let mut skip = None;
    while let Some(token) = lexer.next() {
        if token == Token::Comment {
            continue;
        }
        let first = core::mem::take(&mut lexer.line_end);
        let word = match token {
            Token::Word { start, end } => text.get(start..end).unwrap_or(""),
            _ => "",
        };
        let next = match token {
            Token::Mark { at, .. } => lexer.byte(at + 1),
            _ => None,
        };
        let named = arguments.named();
        arguments.follow(token, word, next, lexer.open.len(), first);
        if let Some(at) = skip.take() {
            let equals = matches!(token, Token::Mark { at, byte: b'=' }
                if lexer.byte(at + 1) != Some(b'='));
            if !equals {
                found.push((at, Item::Marker(PyMarker::Skip)));
            }
        }
        match token {
            Token::Word { start, .. } => {
                let raw = word;
                let word = normalized(raw, sure);
                lexer.work += word.len();
                match PyMarker::of(&word) {
                    Some(PyMarker::Skip) if named => skip = Some(start),
                    Some(marker) => found.push((start, Item::Marker(marker))),
                    None => {}
                }
                declaration = match declaration {
                    // Keywords are ASCII: Python does not normalize them.
                    _ if raw == "def" => Declaration::Def,
                    _ if raw == "class" => Declaration::Class,
                    Declaration::Def => {
                        if word.starts_with(b"test") {
                            found.push((start, Item::Function));
                        }
                        Declaration::None
                    }
                    Declaration::Class => {
                        if word.starts_with(b"Test") {
                            found.push((start, Item::Class));
                        }
                        Declaration::Name
                    }
                    Declaration::Bases(_) if word.windows(4).any(|w| w == b"Test") => {
                        found.push((start, Item::Based));
                        Declaration::None
                    }
                    Declaration::Parameters(_) | Declaration::Bases(_) => declaration,
                    Declaration::None | Declaration::Name => Declaration::None,
                };
            }
            Token::Literal { start, from, to } => {
                let content = lexer.text.as_bytes().get(from..to);
                if let Some(marker) = content.and_then(PyMarker::of) {
                    found.push((start, Item::Marker(marker)));
                }
            }
            Token::Mark { byte, .. } => declaration = declaration.after(byte),
            Token::Part | Token::Comment => {}
        }
    }
    if let Some(at) = skip {
        found.push((at, Item::Marker(PyMarker::Skip)));
    }
    (found, lexer.work)
}

/// The items that at least one reading puts in code, or with `sure` only
/// those that every reading does.
fn items(text: &str, sure: bool) -> Vec<Item> {
    let mut found: Vec<(usize, Item)> = READINGS
        .into_iter()
        .flat_map(|reading| scan(text, reading, sure).0)
        .collect();
    found.sort_unstable();
    let least = if sure { READINGS.len() } else { 1 };
    found
        .chunk_by(|a, b| a == b)
        .filter(|same| same.len() >= least)
        .filter_map(|same| same.first().map(|(_, item)| *item))
        .collect()
}

fn count(items: &[Item], wanted: Item) -> u32 {
    u32::try_from(items.iter().filter(|item| **item == wanted).count()).unwrap_or(u32::MAX)
}

fn marker_tally(text: &str, sure: bool) -> [u32; PY_MARKERS] {
    let items = items(text, sure);
    PyMarker::ALL.map(|marker| count(&items, Item::Marker(marker)))
}

/// How often each [`PyMarker`] occurs in the code of an after side, by
/// [`PyMarker::index`]: an upper bound (ADR-124, D1). A name counts as a
/// whole identifier wherever it stands, and as a string literal whose raw
/// content is exactly the name (`getattr(mark, "skip")`); `skip` does not
/// count as the name of a keyword argument of a call.
pub fn py_marker_counts(text: &str) -> [u32; PY_MARKERS] {
    marker_tally(text, false)
}

/// The same for a base: a lower bound, so that a marker the base may hold
/// in a string offsets no new one.
pub fn base_py_marker_counts(text: &str) -> [u32; PY_MARKERS] {
    marker_tally(text, true)
}

/// The test declarations of a file (ADR-124, D4), counted apart: in one
/// sum, an added function would hide a class that lost its base.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Declarations {
    /// Functions `def test*`, methods and `async def` included.
    pub functions: u32,
    /// Classes `Test*`.
    pub classes: u32,
    /// Classes whose header names a base with `Test` in it.
    pub based: u32,
}

impl Declarations {
    fn of(items: &[Item]) -> Declarations {
        Declarations {
            functions: count(items, Item::Function),
            classes: count(items, Item::Class),
            based: count(items, Item::Based),
        }
    }

    /// Whether any count is below the one of `base`.
    pub fn fewer_than(self, base: Declarations) -> bool {
        self.functions < base.functions || self.classes < base.classes || self.based < base.based
    }
}

/// A lower bound of an after side's test declarations: those that every
/// reading puts in code (ADR-124, D4).
pub fn py_declarations(text: &str) -> Declarations {
    Declarations::of(&items(text, true))
}

/// An upper bound of a base's test declarations: those that any reading
/// puts in code (ADR-124, D4).
pub fn base_py_declarations(text: &str) -> Declarations {
    Declarations::of(&items(text, false))
}

/// Whether the file declares a source encoding (PEP 263) other than UTF-8
/// or ASCII, so that Python may read other text than this policy does
/// (ADR-124, D3): under `utf-7` a comment can hold a line end written as
/// `+AAo-`, and the code after it runs. A declaration is a comment line
/// with `coding:` or `coding=` among the first two lines.
pub fn foreign_encoding(text: &str) -> bool {
    let mut rest = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    for _ in 0..2 {
        let end = rest.find(['\n', '\r']).unwrap_or(rest.len());
        let (line, after) = rest.split_at_checked(end).unwrap_or((rest, ""));
        if declared_encoding(line).is_some_and(|name| !is_utf8_name(name)) {
            return true;
        }
        rest = after
            .strip_prefix("\r\n")
            .or_else(|| after.strip_prefix(['\n', '\r']))
            .unwrap_or("");
    }
    false
}

fn declared_encoding(line: &str) -> Option<&str> {
    let comment = line
        .trim_start_matches([' ', '\t', '\x0C'])
        .strip_prefix('#')?;
    comment.split("coding").skip(1).find_map(|rest| {
        let value = rest
            .strip_prefix([':', '='])?
            .trim_start_matches([' ', '\t']);
        let end = value
            .find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '.'))
            .unwrap_or(value.len());
        value.get(..end).filter(|name| !name.is_empty())
    })
}

fn is_utf8_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase().replace('_', "-");
    matches!(name.as_str(), "utf-8" | "utf8" | "ascii" | "us-ascii") || name.starts_with("utf-8-")
}

/// Whether a `pyproject.toml`, `tox.ini` or `setup.cfg` configures pytest
/// (ADR-124, D5): a line that starts with `[` and holds `pytest` or a `\`
/// (an escape may spell the name), or a key named `pytest` that is part of
/// a dotted key or whose value starts with `{`. A key in double quotes with
/// a `\u`, `\U` or `\x` escape is taken for that name. A line ends where
/// `str.splitlines()` ends one, as iniconfig reads `tox.ini` and
/// `setup.cfg` for pytest; TOML has fewer line ends, and more of them only
/// find more sections. A byte order mark at the start is skipped, as
/// iniconfig does.
pub fn has_pytest_section(text: &str) -> bool {
    const LINE_ENDS: [char; 10] = [
        '\n', '\r', '\u{B}', '\u{C}', '\u{1C}', '\u{1D}', '\u{1E}', '\u{85}', '\u{2028}',
        '\u{2029}',
    ];
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    text.split(LINE_ENDS).any(|line| {
        let line = line.trim_start();
        if line.starts_with('[') && (line.contains("pytest") || line.contains('\\')) {
            return true;
        }
        // Every run of key characters, with quotes and dots, before a `=`.
        let mut parts = line.split('=').peekable();
        while let Some(part) = parts.next() {
            let Some(value) = parts.peek() else {
                break;
            };
            let key = part.rsplit([',', '[', ']', '{', '}', '#', ':']).next();
            if key.is_some_and(|key| is_pytest_key(key, value.trim_start().starts_with('{'))) {
                return true;
            }
        }
        false
    })
}

fn is_pytest_key(key: &str, table: bool) -> bool {
    let mut segments = 0;
    let mut named = false;
    for segment in key.split('.') {
        let segment = segment.trim();
        segments += 1;
        named |= segment.trim_matches(['"', '\'']) == "pytest"
            || (segment.starts_with('"')
                && segment.ends_with('"')
                && ["\\u", "\\U", "\\x"].iter().any(|e| segment.contains(e)));
    }
    named && (segments > 1 || table)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    fn markers(text: &str, marker: PyMarker) -> u32 {
        py_marker_counts(text)[marker.index()]
    }

    fn base_markers(text: &str, marker: PyMarker) -> u32 {
        base_py_marker_counts(text)[marker.index()]
    }

    #[test]
    fn marker_names_match_the_labels() {
        for (k, marker) in PyMarker::ALL.into_iter().enumerate() {
            assert_eq!(marker.index(), k);
            assert_eq!(marker.label().strip_prefix("py-"), Some(marker.name()));
            assert_eq!(PyMarker::of(marker.name().as_bytes()), Some(marker));
        }
        assert_eq!(PyMarker::of(b""), None);
    }

    /// The table against constants a script derived from UnicodeData.txt
    /// and DerivedCoreProperties.txt of Unicode 18.0.0: the number of code
    /// points, and the FNV-1a checksum of each code point (four bytes, the
    /// lowest first), its text and a 0 byte, in code point order.
    #[test]
    fn nfkc_table_matches_unicode() {
        let mut count = 0;
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        for c in '\u{80}'..=char::MAX {
            let mut out = Vec::new();
            if !nfkc_ascii(c, &mut out) {
                assert!(out.is_empty(), "{c:?}");
                continue;
            }
            assert!(
                !out.is_empty() && out.iter().all(|b| b.is_ascii_alphabetic() || *b == b'_'),
                "{c:?}"
            );
            count += 1;
            for byte in u32::from(c).to_le_bytes().iter().chain(&out).chain(&[0]) {
                hash = (hash ^ u64::from(*byte)).wrapping_mul(0x100_0000_01b3);
            }
        }
        assert_eq!((count, hash), (864, 0x4775_970c_0cbe_4f97));
        // Sorted, without overlap, and every range's text covers its span.
        for pair in NFKC.windows(2) {
            assert!(pair[0].1 < pair[1].0, "{pair:?}");
        }
        for (first, last, text) in NFKC {
            assert!(first <= last && (first == last || text.len() == 1));
            let mut ends = Vec::new();
            assert!(nfkc_ascii(first, &mut ends));
            assert_eq!(ends, text.as_bytes());
            assert!(nfkc_ascii(last, &mut ends));
            // The neighbours belong to another row or to none.
            for (near, side) in [(u32::from(first) - 1, first), (u32::from(last) + 1, last)] {
                let Some(near) = char::from_u32(near) else {
                    continue;
                };
                let row = |c: char| NFKC.iter().position(|(a, b, _)| *a <= c && c <= *b);
                assert_ne!(row(near), row(side), "{near:?}");
                assert_eq!(nfkc_ascii(near, &mut Vec::new()), row(near).is_some());
            }
        }
    }

    #[test]
    fn normalized_names() {
        let sure = |word| normalized(word, true).into_owned();
        assert_eq!(sure("test"), b"test");
        assert_eq!(sure("\u{FF54}e\u{17F}t_\u{FB01}x"), b"test_fix");
        assert_eq!(sure("\u{FB06}x"), b"stx", "a ligature of two letters");
        // A mark that may compose with the letter before it.
        assert_eq!(normalized("t\u{307}est", false).as_ref(), b"t\0est");
        assert_eq!(sure("t\u{307}est"), b"\0\0est");
        assert_eq!(sure("test\u{335}\u{307}"), b"tes\0\0\0");
        assert_eq!(sure("test\u{E9}"), b"test\0");
    }

    /// The three readings of an f-string and the bound each side takes
    /// (ADR-124, D1 and D4).
    #[test]
    fn fstring_readings_bound_both_sides() {
        let skip = PyMarker::Skip;
        // The string ends where it should in every reading that knows
        // fields: the skip after it is code, and `a skip` in it is not.
        for head in [
            "f\"{d[\"a\"]}\"",
            "f\"{x:{w}}\"",
            "f\"{{\"",
            "f\"{{}}\"",
            "rf\"\\{x}\"",
            "f\"\\N{DASH}\"",
            "f\"{x!r:>{w}.{p}}\"",
            "f\"{x:{{a}}}\"",
            "f\"{ {'a': 1}['a'] }\"",
            "f\"{(lambda y: y)(1)}\"",
            "f\"{x:%H:%M}\"",
            "f\"{x=}\"",
            "f\"{f\"{f\"{1}\"}\"}\"",
            "f'''{\n1 # a skip ' }\n}'''",
            "f'{\n1 # a skip '\n}'",
            "f\"\"\"a \"skip\" ' {x} \"\"\"",
            "t\"{x}\"",
            "Rb\"{\"",
            "u'a skip'",
            "f\"a\\\"skip\"",
            "f'a\\\n skip'",
            "f\"}}\"",
        ] {
            let text = alloc::format!("a = {head}\nskip\n");
            assert_eq!(markers(&text, skip), 1, "{head}");
            for reading in [Reading::SpecGoesOn, Reading::SpecEnds] {
                assert_eq!(scan(&text, reading, false).0.len(), 1, "{head}");
            }
        }
        // A marker in a field: only the newer readings call it code, so it
        // counts after and never in the base.
        for text in ["f\"{skip}\"", "f\"{x:{skip}}\"", "f'''{a[skip]:x}'''"] {
            assert_eq!(markers(text, skip), 1, "{text}");
            assert_eq!(base_markers(text, skip), 0, "{text}");
        }
        // After a nested field in a format spec, `{{` opens a field in the
        // first releases of 3.12 and is a brace in the later ones.
        let spec = "f\"{x:{a}{{skip}}}\"";
        assert_eq!(markers(spec, skip), 1);
        assert_eq!(scan(spec, Reading::SpecEnds, false).0, []);
        assert_eq!(scan(spec, Reading::SpecGoesOn, false).0.len(), 1);
        // There a line end after a nested field returns to code, too.
        let line = "f\"{0:{0}\n}\"; skip";
        assert_eq!(markers(line, skip), 1);
        assert_eq!(scan(line, Reading::SpecGoesOn, false).0.len(), 1);
        assert_eq!(
            scan("f'''{0:{0}\n}'''; skip", Reading::SpecGoesOn, false)
                .0
                .len(),
            1
        );
        // The quote inside the field closes the string in the old reading,
        // so only that one sees the function.
        let old = "x = f\"{d[\"]}\\\ndef test_a(): pass\n#\"\"]}\"\n";
        let one = Declarations {
            functions: 1,
            classes: 0,
            based: 0,
        };
        let none = Declarations {
            functions: 0,
            ..one
        };
        assert_eq!(base_py_declarations(old), one);
        assert_eq!(py_declarations(old), none);
        // Seen by every reading.
        let plain = "x = f\"{y}\"\ndef test_a(): pass\n";
        assert_eq!(base_py_declarations(plain), one);
        assert_eq!(py_declarations(plain), one);
        // A name that a combining mark may change is a test in the base
        // only.
        let mark = "def test\u{307}(): pass\n";
        assert_eq!(base_py_declarations(mark), one);
        assert_eq!(py_declarations(mark), none);
    }

    #[test]
    fn declarations_are_counted_apart() {
        let text = "class TestA(Base):\n  def test_a(self): 0\nclass B(\n  x.SimpleTestCase, # c\n  TestMixin,\n): 0\nclass C(metaclass=M): 0\nclass D: 0\ndef tests(): 0\ndef a(test_b): 0\nclass E[TestT: (int, str)](Base): 0\nclass F(f(TestCase)): 0\n";
        let counts = Declarations {
            functions: 2,
            classes: 1,
            based: 2,
        };
        assert_eq!(py_declarations(text), counts);
        assert_eq!(base_py_declarations(text), counts);
        for less in [
            Declarations {
                functions: 1,
                classes: 9,
                based: 9,
            },
            Declarations {
                functions: 9,
                classes: 0,
                based: 9,
            },
            Declarations {
                functions: 9,
                classes: 9,
                based: 1,
            },
        ] {
            assert!(less.fewer_than(counts));
        }
        assert!(!counts.fewer_than(counts));
    }

    /// The scan ends, and counts right, whatever the text starts or stops
    /// with.
    #[test]
    fn python_scanner_ends_cleanly() {
        let skip = PyMarker::Skip;
        for text in [
            "skip",
            "\u{FEFF}skip",
            "skip\n",
            "a.skip",
            "'skip'",
            "\\\nskip",
            "skip#",
            "''skip",
            "''''''skip",
        ] {
            assert_eq!(markers(text, skip), 1, "{text:?}");
            assert_eq!(base_markers(text, skip), 1, "{text:?}");
        }
        for text in [
            "",
            "#",
            "\u{FEFF}",
            "\\",
            "'",
            "\"\"\"",
            "\"\"\"skip",
            "'\\",
            "'skip",
            "f\"",
            "f\"{",
            "f\"{a:",
            "f\"{a:{",
            "f\"\\",
            "f\"\\N{",
            "f\"\\N",
            "f\"}",
            "f'{a:\n",
            "f'\n",
            "}",
            ")",
            "def",
            "class",
            "class A(",
            "class A[",
            "f(skip=",
            "\u{E9}",
        ] {
            assert_eq!(markers(text, skip), 0, "{text:?}");
            assert_eq!(base_markers(text, skip), 0, "{text:?}");
            assert_eq!(py_declarations(text), base_py_declarations(text));
            assert!(!foreign_encoding(text));
            assert!(!has_pytest_section(text));
        }
        // An unclosed string in single quotes ends with its line.
        assert_eq!(markers("'a\nskip", skip), 1);
        assert_eq!(markers("f'a\nskip", skip), 1);
    }

    /// Each reading takes a constant number of steps per byte, counted in
    /// its loops, on the shapes that would make a rescanning lexer
    /// quadratic.
    #[test]
    fn python_scan_is_linear() {
        for (size, shapes) in [
            (1 << 20, &["f\"{", "\"\"\"", ".skip"][..]),
            (
                1 << 16,
                &[
                    "f'''{a:",
                    "f\"{a:{",
                    "'\\\n",
                    "class A(",
                    "\\N{",
                    "\u{FF53}kip",
                ],
            ),
        ] {
            for shape in shapes {
                let text: String = shape.repeat(size / shape.len());
                for reading in READINGS {
                    let (_, work) = scan(&text, reading, true);
                    assert!(work <= 2 * size, "{shape:?}: {work}");
                }
            }
        }
    }
}
